/*
 * DiskDoctor - FFS (Fast File System) checker and repair tool for MorphOS
 *
 * Scans an Amiga/MorphOS FFS (OFS/FFS/INTL/DC/muFS variants) volume image
 * or device and reports/fixes common inconsistencies:
 *   - boot block and root block validation
 *   - block header checksums
 *   - directory/file hash chain integrity
 *   - bitmap consistency (used/free vs. referenced blocks)
 *   - cross-referenced blocks
 *   - parent/link consistency
 *
 * Designed to be portable C (builds on MorphOS and on Linux/Unix hosts for
 * testing against disk images).
 *
 * Copyright (C) 2026
 * License: MIT
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <ctype.h>
#include <stdint.h>
#include <limits.h>

#ifdef __MORPHOS__
#include <exec/types.h>
#include <dos/dos.h>
#include <proto/exec.h>
#include <proto/dos.h>
#endif

/* ---------- constants ---------- */

#define FS_OFS       0x444F5300UL /* DOS\0 */
#define FS_FFS       0x444F5301UL /* DOS\1 */
#define FS_INTLOFS   0x444F5302UL /* DOS\2 */
#define FS_INTLFFS   0x444F5303UL /* DOS\3 */
#define FS_DCOFS     0x444F5304UL /* DOS\4 */
#define FS_DCFFS     0x444F5305UL /* DOS\5 */
#define MUFS_FS      0x6d754653UL /* muFS */
#define MUFS_MASK    0xFFFFFF00UL
#define MUFS_DOSMASK 0x00000007UL

#define T_SHORT      2
#define T_DATA       8
#define T_LIST       16

#define ST_ROOT      1
#define ST_USERDIR   2
#define ST_SOFTLINK  3
#define ST_LINKDIR   4
#define ST_FILE     -3
#define ST_LINKFILE -4

#define AFFS_ROOT_BMAPS 25
#define AFFS_NAMEMAX    30

/* bitmap validity flag value (stored as signed long on disk) */
#define BM_VALID    ((int32_t)-1)

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

/* ---------- on-disk big-endian helpers ---------- */

static uint32_t rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static int32_t rds32(const uint8_t *p)
{
	return (int32_t)rd32(p);
}

static void wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static void wrs32(uint8_t *p, int32_t v)
{
	wr32(p, (uint32_t)v);
}

/* ---------- context ---------- */

typedef struct {
	char     path[PATH_MAX];
	FILE    *fp;
	int      read_only;
	int      verbose;
	int      fix;           /* attempt repairs */
	int      yes;           /* auto-yes to fixes */

	uint32_t bsize;         /* block size in bytes */
	uint32_t total_blocks;
	uint32_t root_block;
	uint32_t hash_size;     /* number of longwords in hash table */

	uint32_t dos_type;
	int      is_ffs;
	int      is_intl;
	int      is_dc;
	int      is_mufs;

	/* block state: 0 = free, 1 = used (by bitmap), 2 = referenced by scan */
	uint8_t *bm_used;       /* as per bitmap */
	uint8_t *seen;          /* reference count / seen flag (0 unseen, 1 seen, 2+ multi) */

	uint32_t errors;
	uint32_t warnings;
	uint32_t fixes;

	/* collected bitmap block numbers (for rewrite) */
	uint32_t *bm_blocks;
	uint32_t  bm_block_count;
	uint32_t  bm_ext_block; /* 0 if none */
	int       bitmap_valid_flag; /* bm_flag from root */

	uint8_t  volname[32];
} DD;

/* ---------- helpers ---------- */

static void dd_msg(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
}

static void dd_warn(DD *dd, const char *fmt, ...)
{
	va_list ap;
	fprintf(stdout, "WARNING: ");
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	dd->warnings++;
}

static void dd_err(DD *dd, const char *fmt, ...)
{
	va_list ap;
	fprintf(stdout, "ERROR: ");
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
	dd->errors++;
}

static int ask_yes(DD *dd, const char *fmt, ...)
{
	char buf[64];
	va_list ap;
	if (!dd->fix)
		return 0;
	if (dd->yes)
		return 1;
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fprintf(stdout, " [y/N]? ");
	fflush(stdout);
	if (!fgets(buf, sizeof(buf), stdin))
		return 0;
	return (buf[0] == 'y' || buf[0] == 'Y');
}


static int is_valid_block(const DD *dd, uint32_t blk)
{
	return blk > 0 && blk < dd->total_blocks;
}

static uint8_t *read_block(const DD *dd, uint32_t blk)
{
	uint8_t *buf;
	long off;
	size_t n;

	if (!is_valid_block(dd, blk)) {
		errno = EINVAL;
		return NULL;
	}
	buf = (uint8_t *)malloc(dd->bsize);
	if (!buf)
		return NULL;
	off = (long)blk * (long)dd->bsize;
	if (fseek(dd->fp, off, SEEK_SET) != 0) {
		free(buf);
		return NULL;
	}
	n = fread(buf, 1, dd->bsize, dd->fp);
	if (n != dd->bsize) {
		free(buf);
		return NULL;
	}
	return buf;
}

static int write_block(DD *dd, uint32_t blk, const uint8_t *buf)
{
	long off;
	size_t n;
	if (dd->read_only)
		return -1;
	if (!is_valid_block(dd, blk))
		return -1;
	off = (long)blk * (long)dd->bsize;
	if (fseek(dd->fp, off, SEEK_SET) != 0)
		return -1;
	n = fwrite(buf, 1, dd->bsize, dd->fp);
	if (n != dd->bsize)
		return -1;
	if (fflush(dd->fp) != 0)
		return -1;
	dd->fixes++;
	return 0;
}

static const char *dos_type_name(uint32_t t)
{
	switch (t) {
	case FS_OFS:     return "OFS (DOS\\0)";
	case FS_FFS:     return "FFS (DOS\\1)";
	case FS_INTLOFS: return "OFS-INTL (DOS\\2)";
	case FS_INTLFFS: return "FFS-INTL (DOS\\3)";
	case FS_DCOFS:   return "OFS-DC (DOS\\4)";
	case FS_DCFFS:   return "FFS-DC (DOS\\5)";
	default:         return "Unknown DOS type";
	}
}

static int is_ffs_dostype(uint32_t t)
{
	/* DOS\1, DOS\3, DOS\5 are FFS variants */
	return (t & 1) != 0;
}
static int is_intl_dostype(uint32_t t)
{
	/* DOS\2, DOS\3, DOS\4, DOS\5 have international/hash variants; DOS\2/3 intl, DOS\4/5 dircache+intl */
	return (t == FS_INTLOFS || t == FS_INTLFFS || t == FS_DCOFS || t == FS_DCFFS);
}
static int is_dc_dostype(uint32_t t)
{
	return (t == FS_DCOFS || t == FS_DCFFS);
}

/* ---------- name / hash ---------- */

/* Amiga/FFS intl toupper as per Linux affs_hash_name:
 * non-intl: (c>='a'&&c<='z') ? c-'a'+'A' : c
 * intl: ((c>='a'&&c<='z') || (c>=0xE0 && c<=0xFE && c!=0xF7)) ? c - ('a'-'A') : c
 */
static unsigned char affs_case(unsigned char c, int intl)
{
	if (c >= 'a' && c <= 'z')
		return (unsigned char)(c - ('a' - 'A'));
	if (intl && c >= 0xE0 && c <= 0xFE && c != 0xF7)
		return (unsigned char)(c - ('a' - 'A'));
	return c;
}

static uint32_t affs_hash_name(int intl, unsigned char hash_size, const uint8_t *name, size_t len)
{
	uint32_t hash = (uint32_t)len;
	size_t i;
	for (i = 0; i < len; i++) {
		unsigned char c = affs_case(name[i], intl);
		hash = (hash * 13u + (uint32_t)c) & 0x7FFu;
	}
	return hash % hash_size;
}

static int get_bstr(const uint8_t *field, uint8_t *out, size_t outsz)
{
	/* BCPL string: first byte is length, followed by chars. Field is 32 bytes total. */
	uint8_t len = field[0];
	size_t i;
	if (len > 30) len = 30;
	if (outsz == 0) return -1;
	if ((size_t)len + 1 > outsz)
		len = (uint8_t)(outsz - 1);
	for (i = 0; i < len; i++)
		out[i] = field[1 + i];
	out[len] = 0;
	return (int)len;
}


/* ---------- checksums ---------- */

static uint32_t block_sum(const uint8_t *buf, uint32_t bsize)
{
	uint32_t sum = 0;
	uint32_t i;
	for (i = 0; i + 4 <= bsize; i += 4)
		sum += rd32(buf + i);
	return sum;
}

/* header-style checksum at byte offset 20 (word index 5) */
static uint32_t header_checksum(const uint8_t *buf, uint32_t bsize)
{
	uint32_t sum = 0;
	uint32_t i;
	for (i = 0; i + 4 <= bsize; i += 4) {
		if (i == 20) continue; /* skip checksum field */
		sum += rd32(buf + i);
	}
	return (uint32_t)(0 - sum);
}

static int header_checksum_ok(const uint8_t *buf, uint32_t bsize)
{
	return block_sum(buf, bsize) == 0;
}

static uint32_t bitmap_checksum(const uint8_t *buf, uint32_t bsize)
{
	uint32_t sum = 0;
	uint32_t i;
	for (i = 4; i + 4 <= bsize; i += 4)
		sum += rd32(buf + i);
	return (uint32_t)(0 - sum);
}

static int bitmap_checksum_ok(const uint8_t *buf, uint32_t bsize)
{
	return block_sum(buf, bsize) == 0;
}

/* ---------- block / fs detection ---------- */

static long file_size_bytes(FILE *fp)
{
	long cur, end;
	cur = ftell(fp);
	if (cur < 0) return -1;
	if (fseek(fp, 0, SEEK_END) != 0) return -1;
	end = ftell(fp);
	if (fseek(fp, cur, SEEK_SET) != 0) return -1;
	return end;
}

static int looks_like_root(const uint8_t *buf, uint32_t bsize, uint32_t *out_hash_size)
{
	uint32_t ptype;
	int32_t stype;
	uint32_t hash_size;
	uint32_t name_len;

	if (bsize < 512) return 0;
	ptype = rd32(buf + 0);
	stype = rds32(buf + bsize - 4);
	if (ptype != T_SHORT) return 0;
	if (stype != ST_ROOT) return 0;
	/* hash_size is at offset 12 */
	hash_size = rd32(buf + 12);
	if (hash_size == 0 || hash_size > (bsize / 4 - 56)) {
		/* sanity: hash table must fit in block; rough bound */
		/* but don't be too strict */
	}
	/* validate name length byte (BCPL) at offset bsize - 20 - 40? Actually root tail layout:
	 * tail is at end of block. Let's compute. */
	/* root name is at bsize - 20 (sizeof tail fixed part from end?) easier check name length */
	name_len = buf[bsize - 20 - 40 + 0]; /* not reliable; skip */
	(void)name_len;

	/* checksum should be ok */
	if (!header_checksum_ok(buf, bsize))
		return 0;

	if (out_hash_size)
		*out_hash_size = hash_size;
	return 1;
}

static int detect_fs(DD *dd)
{
	long fsz;
	static const uint32_t sizes[] = { 512, 1024, 2048, 4096 };
	size_t si;
	uint8_t boot[8];
	uint32_t dos_type = 0;

	fsz = file_size_bytes(dd->fp);
	if (fsz <= 0) {
		fprintf(stderr, "Cannot determine image size\n");
		return -1;
	}

	if (fseek(dd->fp, 0, SEEK_SET) != 0) return -1;
	if (fread(boot, 1, sizeof(boot), dd->fp) != sizeof(boot)) return -1;
	dos_type = rd32(boot);

	/* Accept DOS\x and muFS-masked variants */
	{
		uint32_t base = dos_type;
		int mufs = 0;
		if ((dos_type & MUFS_MASK) == (MUFS_FS & MUFS_MASK)) {
			mufs = 1;
			/* muFS encodes like 'muF' + (dos_type & 7) */
			base = 0x444F5300UL | (dos_type & MUFS_DOSMASK);
		}
		if ((base & 0xFFFFFF00UL) != 0x444F5300UL || (base & 0xFF) > 5) {
			/* not a recognized DOS type - still try to scan for root, but warn */
			fprintf(stderr, "Warning: boot block DOS type 0x%08X not recognized, scanning for root block...\n",
				dos_type);
			base = 0;
		} else {
			dd->dos_type = base;
			dd->is_mufs = mufs;
			dd->is_ffs = is_ffs_dostype(base);
			dd->is_intl = is_intl_dostype(base);
			dd->is_dc = is_dc_dostype(base);
		}
	}

	for (si = 0; si < sizeof(sizes)/sizeof(sizes[0]); si++) {
		uint32_t bsize = sizes[si];
		uint32_t total;
		uint32_t candidates[5];
		int nc = 0;
		int i;

		if ((long)bsize > fsz) continue;
		total = (uint32_t)(fsz / (long)bsize);
		if (total < 10) continue;

		/* common root locations */
		candidates[nc++] = total / 2;
		if (total / 2 + 1 < total) candidates[nc++] = total / 2 + 1;
		/* some geometries use (lowcyl+highcyl)/2 formula giving same as mid */
		/* also try the value from boot block long at offset 8 (in 512-byte terms) */
		{
			uint32_t boot_root = rd32(boot + 4); /* second long; sometimes used */
			(void)boot_root;
		}
		/* also try block 880 for DD floppies */
		if (total == 1760) candidates[nc++] = 880;

		for (i = 0; i < nc; i++) {
			uint8_t *buf;
			uint32_t hash_size = 0;
			uint32_t rb = candidates[i];
			if (rb == 0 || rb >= total) continue;
			/* read candidate */
			dd->bsize = bsize;
			dd->total_blocks = total;
			buf = read_block(dd, rb);
			if (!buf) continue;
			if (looks_like_root(buf, bsize, &hash_size)) {
				dd->root_block = rb;
				dd->hash_size = hash_size;
				/* if dos_type wasn't recognized from boot, infer from root? not stored there */
				if (dd->dos_type == 0) {
					/* guess FFS */
					dd->dos_type = FS_FFS;
					dd->is_ffs = 1;
				}
				free(buf);
				return 0;
			}
			free(buf);
		}
	}

	/* fallback: if dos type was recognized, assume 512 and mid */
	if (dd->dos_type != 0) {
		dd->bsize = 512;
		dd->total_blocks = (uint32_t)(fsz / 512);
		dd->root_block = dd->total_blocks / 2;
		dd->hash_size = (dd->bsize / 4) - 56;
		fprintf(stderr, "Warning: could not validate root block, using defaults (bsize=512 root=%u)\n",
			dd->root_block);
		return 0;
	}

	fprintf(stderr, "Error: not a recognized Amiga FFS/OFS volume\n");
	return -1;
}

/* ---------- bitmap ---------- */

static int load_bitmap(DD *dd)
{
	uint32_t bsize = dd->bsize;
	uint32_t longs_per_bm = bsize / 4 - 1; /* first long is checksum */
	uint32_t bits_per_bm = longs_per_bm * 32;
	uint32_t bm_blocks_needed;
	uint32_t i;
	uint8_t *root;

	dd->bm_used = (uint8_t *)calloc(dd->total_blocks, 1);
	dd->seen    = (uint8_t *)calloc(dd->total_blocks, 1);
	dd->bm_blocks = NULL;
	dd->bm_block_count = 0;
	dd->bm_ext_block = 0;
	if (!dd->bm_used || !dd->seen) {
		fprintf(stderr, "Out of memory\n");
		return -1;
	}

	root = read_block(dd, dd->root_block);
	if (!root) {
		fprintf(stderr, "Cannot read root block %u\n", dd->root_block);
		return -1;
	}

	/* root tail */
	{
		uint32_t tail = bsize - 200;
		dd->bitmap_valid_flag = (rds32(root + tail + 0) == BM_VALID);
		dd->bm_ext_block = rd32(root + tail + 4 + 25*4);
		/* copy name */
		memcpy(dd->volname, root + tail + 4 + 25*4 + 4 + 12, 32);
	}

	bm_blocks_needed = (dd->total_blocks + bits_per_bm - 1) / bits_per_bm;
	dd->bm_blocks = (uint32_t *)calloc(bm_blocks_needed > 0 ? bm_blocks_needed : 1, sizeof(uint32_t));
	if (!dd->bm_blocks) { free(root); return -1; }

	/* collect bitmap block pointers from root */
	{
		uint32_t tail = bsize - 200;
		uint32_t count = 0;
		for (i = 0; i < AFFS_ROOT_BMAPS && count < bm_blocks_needed; i++) {
			uint32_t blk = rd32(root + tail + 4 + i * 4);
			if (blk == 0) continue;
			dd->bm_blocks[count++] = blk;
		}
		dd->bm_block_count = count;
	}

	free(root);

	/* if there is an extension bitmap, read it */
	if (dd->bm_ext_block != 0 && dd->bm_block_count < bm_blocks_needed) {
		uint32_t ext = dd->bm_ext_block;
		uint32_t guard = 0;
		while (ext != 0 && dd->bm_block_count < bm_blocks_needed && guard < dd->total_blocks) {
			uint8_t *eb;
			uint32_t slots;
			uint32_t k;
			guard++;
			if (!is_valid_block(dd, ext)) { dd_err(dd, "Bitmap extension block %u out of range", ext); break; }
			if (dd->seen[ext]) dd_warn(dd, "Bitmap extension block %u already seen", ext);
			dd->seen[ext] = 1;
			eb = read_block(dd, ext);
			if (!eb) {
				dd_err(dd, "Cannot read bitmap extension block %u", ext);
				break;
			}
			/* extension block: pointers fill the block, last one is next extension */
			slots = bsize / 4 - 1; /* last is next ext */
			for (k = 0; k < slots && dd->bm_block_count < bm_blocks_needed; k++) {
				uint32_t blk = rd32(eb + k * 4);
				if (blk == 0) continue;
				dd->bm_blocks[dd->bm_block_count++] = blk;
			}
			ext = rd32(eb + (bsize - 4));
			free(eb);
		}
	}

	if (dd->bm_block_count == 0) {
		dd_warn(dd, "No bitmap blocks found in root block");
		return 0;
	}

	/* read bitmap blocks and fill bm_used */
	/* Amiga bitmap: bit set = FREE, bit clear = USED. Bits are mapped sequentially. */
	for (i = 0; i < dd->bm_block_count; i++) {
		uint32_t blk = dd->bm_blocks[i];
		uint8_t *bb;
		uint32_t j;
		if (!is_valid_block(dd, blk)) {
			dd_err(dd, "Bitmap block pointer %u (index %u) is invalid", blk, i);
			continue;
		}
		bb = read_block(dd, blk);
		if (!bb) {
			dd_err(dd, "Cannot read bitmap block %u", blk);
			continue;
		}
		if (!bitmap_checksum_ok(bb, bsize)) {
			uint32_t oldc = rd32(bb);
			uint32_t newc = bitmap_checksum(bb, bsize);
			dd_err(dd, "Bitmap block %u has bad checksum (stored 0x%08X, computed 0x%08X)",
				blk, oldc, newc);
			if (ask_yes(dd, "Bitmap block %u: fix checksum?", blk)) {
				wr32(bb, newc);
				if (write_block(dd, blk, bb) == 0) dd_msg("Fixed: bitmap block %u checksum", blk);
				else dd_err(dd, "Failed to write bitmap block %u", blk);
			}
		}
		/* mark the bitmap block itself as seen */
		if (dd->seen[blk])
			dd_warn(dd, "Bitmap block %u is referenced more than once", blk);
		dd->seen[blk] = 1;

		for (j = 0; j < longs_per_bm; j++) {
			uint32_t word = rd32(bb + 4 + j * 4);
			uint32_t bit;
			for (bit = 0; bit < 32; bit++) {
				uint32_t blockno = i * bits_per_bm + j * 32 + bit;
				if (blockno >= dd->total_blocks) break;
				if (word & (1UL << bit))
					dd->bm_used[blockno] = 0; /* free */
				else
					dd->bm_used[blockno] = 1; /* used */
			}
		}
		free(bb);
	}

	/* the root block and boot blocks are always implicitly used */
	dd->bm_used[0] = 1;
	if (dd->total_blocks > 1) dd->bm_used[1] = 1;
	dd->bm_used[dd->root_block] = 1;

	return 0;
}

/* ---------- validation ---------- */

static void check_name(DD *dd, const uint8_t *buf, uint32_t blk)
{
	const uint8_t *namefield = buf + dd->bsize - 80;
	uint8_t len = namefield[0];
	if (len > AFFS_NAMEMAX) {
		dd_err(dd, "Block %u: name length %u is invalid (> %d)", blk, (unsigned)len, AFFS_NAMEMAX);
	}
}

static void walk_file_data(DD *dd, uint32_t header_blk, uint8_t *hdr)
{
	uint32_t bsize = dd->bsize;
	uint32_t hash_size = dd->hash_size;
	uint32_t block_count = rd32(hdr + 8);
	uint32_t extension = rd32(hdr + bsize - 8);
	uint32_t file_size = rd32(hdr + bsize - 188);
	uint32_t i;
	uint32_t seen_data = 0;

	/* iterate table slots - for file headers/extensions these hold data block pointers */
	{
	int hdr_dirty = 0;
	for (i = 0; i < hash_size; i++) {
		uint32_t db = rd32(hdr + 24 + i * 4);
		if (db == 0) continue;
		seen_data++;
		if (!is_valid_block(dd, db)) {
			dd_err(dd, "File header %u: data block pointer %u (slot %u) out of range", header_blk, db, i);
			if (ask_yes(dd, "Block %u: clear invalid data pointer slot %u?", header_blk, i)) {
				wr32(hdr + 24 + i * 4, 0);
				hdr_dirty = 1;
				seen_data--;
			}
			continue;
		}
		if (dd->seen[db]) {
			dd_err(dd, "File header %u: data block %u is cross-referenced", header_blk, db);
			dd->seen[db] = 2;
			if (ask_yes(dd, "Block %u: clear cross-referenced data pointer slot %u (block %u)?", header_blk, i, db)) {
				wr32(hdr + 24 + i * 4, 0);
				hdr_dirty = 1;
				seen_data--;
			}
			continue;
		}
		dd->seen[db] = 1;

		if (!dd->is_ffs) {
			/* OFS: data block has a header we can validate */
			uint8_t *dbuf = read_block(dd, db);
			if (!dbuf) {
				dd_err(dd, "File header %u: cannot read OFS data block %u", header_blk, db);
				continue;
			}
			{
				int dirty = 0;
				if (rd32(dbuf + 0) != T_DATA) {
					dd_err(dd, "OFS data block %u: bad type %u (expected %d)", db, rd32(dbuf + 0), T_DATA);
					if (ask_yes(dd, "OFS data block %u: set type to T_DATA?", db)) { wr32(dbuf + 0, T_DATA); dirty = 1; }
				}
				if (rd32(dbuf + 4) != header_blk) {
					dd_warn(dd, "OFS data block %u: points to header %u (expected %u)", db, rd32(dbuf + 4), header_blk);
					if (ask_yes(dd, "OFS data block %u: set owner/header to %u?", db, header_blk)) { wr32(dbuf + 4, header_blk); dirty = 1; }
				}
				if (rd32(dbuf + 8) == 0) {
					/* sequence number 0 is invalid; but we don't know the right one here */
					dd_warn(dd, "OFS data block %u: sequence number is 0", db);
				}
				if (rd32(dbuf + 12) > bsize - 24) {
					dd_warn(dd, "OFS data block %u: data size %u is invalid", db, rd32(dbuf + 12));
					if (ask_yes(dd, "OFS data block %u: set data size to %u?", db, bsize - 24)) { wr32(dbuf + 12, bsize - 24); dirty = 1; }
				}
				if (!header_checksum_ok(dbuf, bsize)) {
					uint32_t oldc = rd32(dbuf + 20);
					uint32_t newc = header_checksum(dbuf, bsize);
					dd_err(dd, "OFS data block %u: bad checksum (stored 0x%08X expected 0x%08X)", db, oldc, newc);
					if (ask_yes(dd, "OFS data block %u: fix checksum?", db)) { wr32(dbuf + 20, newc); dirty = 1; }
				} else if (dirty) {
					wr32(dbuf + 20, header_checksum(dbuf, bsize));
				}
				if (dirty) {
					wr32(dbuf + 20, header_checksum(dbuf, bsize));
					if (write_block(dd, db, dbuf) == 0) dd_msg("Fixed: OFS data block %u", db);
					else dd_err(dd, "Failed to write OFS data block %u", db);
				}
			}
			free(dbuf);
		}
		/* FFS data blocks have no header - nothing to validate individually */
	}

	if (hdr_dirty) {
		/* also update block_count if we cleared pointers */
		if (block_count != seen_data && ask_yes(dd, "Block %u: update block_count from %u to %u?", header_blk, block_count, seen_data)) {
			wr32(hdr + 8, seen_data);
			block_count = seen_data;
		}
		wr32(hdr + 20, header_checksum(hdr, bsize));
		if (write_block(dd, header_blk, hdr) == 0) dd_msg("Fixed: block %u (cleared invalid/cross-linked data pointers)", header_blk);
		else dd_err(dd, "Failed to write block %u", header_blk);
	}
	if (block_count != 0 && seen_data != block_count) {
		dd_warn(dd, "File/extension block %u: block_count=%u but found %u data pointers",
			header_blk, block_count, seen_data);
	}
	}

	(void)file_size;

	/* follow extension chain */
	if (extension != 0) {
		uint32_t ext = extension;
		uint32_t guard = 0;
		while (ext != 0 && guard < dd->total_blocks) {
			uint8_t *eb;
			guard++;
			if (!is_valid_block(dd, ext)) {
				dd_err(dd, "File %u: extension block %u out of range", header_blk, ext);
				break;
			}
			if (dd->seen[ext]) {
				dd_err(dd, "File %u: extension block %u is cross-referenced", header_blk, ext);
				break;
			}
			dd->seen[ext] = 1;
			eb = read_block(dd, ext);
			if (!eb) {
				dd_err(dd, "File %u: cannot read extension block %u", header_blk, ext);
				break;
			}
			{
				int dirty = 0;
				if (rd32(eb + 0) != T_LIST) {
					dd_err(dd, "Extension block %u: bad primary type %u (expected %d)", ext, rd32(eb + 0), T_LIST);
					if (ask_yes(dd, "Extension block %u: set primary type to T_LIST?", ext)) { wr32(eb + 0, T_LIST); dirty = 1; }
				}
				if (rds32(eb + bsize - 4) != ST_FILE) {
					dd_err(dd, "Extension block %u: bad secondary type %d (expected %d)", ext, rds32(eb + bsize - 4), ST_FILE);
					if (ask_yes(dd, "Extension block %u: set secondary type to ST_FILE?", ext)) { wrs32(eb + bsize - 4, ST_FILE); dirty = 1; }
				}
				if (rd32(eb + 4) != ext) {
					dd_err(dd, "Extension block %u: self pointer mismatch (%u, expected %u)", ext, rd32(eb + 4), ext);
					if (ask_yes(dd, "Extension block %u: fix self pointer?", ext)) { wr32(eb + 4, ext); dirty = 1; }
				}
				/* parent pointer for extension blocks should point to file header */
				{
					uint32_t par = rd32(eb + bsize - 12);
					if (par != header_blk) {
						dd_warn(dd, "Extension block %u: parent is %u (expected file header %u)", ext, par, header_blk);
						if (ask_yes(dd, "Extension block %u: set parent to %u?", ext, header_blk)) { wr32(eb + bsize - 12, header_blk); dirty = 1; }
					}
				}
				if (!header_checksum_ok(eb, bsize)) {
					uint32_t oldc = rd32(eb + 20);
					uint32_t newc = header_checksum(eb, bsize);
					dd_err(dd, "Extension block %u: bad checksum (stored 0x%08X expected 0x%08X)", ext, oldc, newc);
					if (ask_yes(dd, "Extension block %u: fix checksum?", ext)) { wr32(eb + 20, newc); dirty = 1; }
				} else if (dirty) {
					wr32(eb + 20, header_checksum(eb, bsize));
				}
				if (dirty) {
					wr32(eb + 20, header_checksum(eb, bsize));
					if (write_block(dd, ext, eb) == 0) dd_msg("Fixed: extension block %u", ext);
					else dd_err(dd, "Failed to write extension block %u", ext);
				}
			}
			/* walk data pointers in extension */
			{
				uint32_t bc = rd32(eb + 8);
				uint32_t sd = 0;
				uint32_t k;
				int ext_dirty = 0;
				for (k = 0; k < hash_size; k++) {
					uint32_t db = rd32(eb + 24 + k * 4);
					if (db == 0) continue;
					sd++;
					if (!is_valid_block(dd, db)) {
						dd_err(dd, "Extension %u: data block %u out of range", ext, db);
						if (ask_yes(dd, "Extension %u: clear invalid data pointer slot %u?", ext, k)) {
							wr32(eb + 24 + k * 4, 0);
							ext_dirty = 1;
							sd--;
						}
						continue;
					}
					if (dd->seen[db]) {
						dd_err(dd, "Extension %u: data block %u cross-referenced", ext, db);
						dd->seen[db] = 2;
						if (ask_yes(dd, "Extension %u: clear cross-referenced data pointer slot %u (block %u)?", ext, k, db)) {
							wr32(eb + 24 + k * 4, 0);
							ext_dirty = 1;
							sd--;
						}
						continue;
					}
					dd->seen[db] = 1;
					if (!dd->is_ffs) {
						uint8_t *dbuf = read_block(dd, db);
						if (dbuf) {
							int dirty = 0;
							if (rd32(dbuf + 0) != T_DATA) {
								dd_err(dd, "OFS data block %u: bad type %u (expected %d)", db, rd32(dbuf + 0), T_DATA);
								if (ask_yes(dd, "OFS data block %u: set type to T_DATA?", db)) { wr32(dbuf + 0, T_DATA); dirty = 1; }
							}
							if (rd32(dbuf + 4) != header_blk) {
								dd_warn(dd, "OFS data block %u: points to header %u (expected %u)", db, rd32(dbuf + 4), header_blk);
								if (ask_yes(dd, "OFS data block %u: set owner/header to %u?", db, header_blk)) { wr32(dbuf + 4, header_blk); dirty = 1; }
							}
							if (rd32(dbuf + 12) > bsize - 24) {
								dd_warn(dd, "OFS data block %u: data size %u is invalid", db, rd32(dbuf + 12));
								if (ask_yes(dd, "OFS data block %u: set data size to %u?", db, bsize - 24)) { wr32(dbuf + 12, bsize - 24); dirty = 1; }
							}
							if (!header_checksum_ok(dbuf, bsize)) {
								uint32_t oldc = rd32(dbuf + 20);
								uint32_t newc = header_checksum(dbuf, bsize);
								dd_err(dd, "OFS data block %u: bad checksum (stored 0x%08X expected 0x%08X)", db, oldc, newc);
								if (ask_yes(dd, "OFS data block %u: fix checksum?", db)) { wr32(dbuf + 20, newc); dirty = 1; }
							} else if (dirty) {
								wr32(dbuf + 20, header_checksum(dbuf, bsize));
							}
							if (dirty) {
								wr32(dbuf + 20, header_checksum(dbuf, bsize));
								if (write_block(dd, db, dbuf) == 0) dd_msg("Fixed: OFS data block %u", db);
								else dd_err(dd, "Failed to write OFS data block %u", db);
							}
							free(dbuf);
						} else {
							dd_err(dd, "Extension %u: cannot read OFS data block %u", ext, db);
						}
					}
				}
				if (ext_dirty) {
					if (bc != sd && ask_yes(dd, "Extension %u: update block_count from %u to %u?", ext, bc, sd)) {
						wr32(eb + 8, sd);
						bc = sd;
					}
					wr32(eb + 20, header_checksum(eb, bsize));
					if (write_block(dd, ext, eb) == 0) dd_msg("Fixed: extension block %u (data pointers)", ext);
					else dd_err(dd, "Failed to write extension block %u", ext);
				}
				if (bc != 0 && sd != bc)
					dd_warn(dd, "Extension block %u: block_count=%u but found %u data pointers", ext, bc, sd);
			}
			{
				uint32_t next = rd32(eb + bsize - 8);
				free(eb);
				ext = next;
			}
		}
		if (guard >= dd->total_blocks && ext != 0)
			dd_err(dd, "File %u: extension chain too long (cycle?)", header_blk);
	}
}

static int unlink_hash_entry(DD *dd, uint32_t dir_blk, uint32_t prev_blk, uint32_t slot, uint32_t bad_blk, uint32_t next_blk)
{
	uint8_t *ob;
	uint32_t off;

	if (!ask_yes(dd, "Unlink bad hash entry %u (replace with %u)?", bad_blk, next_blk))
		return 0;

	if (prev_blk == 0) {
		/* pointer is in directory hash table slot */
		ob = read_block(dd, dir_blk);
		if (!ob) { dd_err(dd, "Cannot read directory block %u for unlink", dir_blk); return -1; }
		off = 24 + slot * 4;
		wr32(ob + off, next_blk);
		wr32(ob + 20, header_checksum(ob, dd->bsize));
		if (write_block(dd, dir_blk, ob) != 0) { free(ob); return -1; }
		free(ob);
		dd_msg("Fixed: unlinked block %u from dir %u slot %u", bad_blk, dir_blk, slot);
		return 1;
	} else {
		/* pointer is in previous entry's hash_chain */
		ob = read_block(dd, prev_blk);
		if (!ob) { dd_err(dd, "Cannot read block %u for unlink", prev_blk); return -1; }
		off = dd->bsize - 16;
		wr32(ob + off, next_blk);
		wr32(ob + 20, header_checksum(ob, dd->bsize));
		if (write_block(dd, prev_blk, ob) != 0) { free(ob); return -1; }
		free(ob);
		dd_msg("Fixed: unlinked block %u from chain after %u", bad_blk, prev_blk);
		return 1;
	}
}

static void walk_directory(DD *dd, uint32_t dir_blk, const uint8_t *buf, const char *path)
{
	uint32_t i;
	uint32_t hash_size = dd->hash_size;

	for (i = 0; i < hash_size; i++) {
		uint32_t entry = rd32(buf + 24 + i * 4);
		uint32_t prev = 0;
		uint32_t cur = entry;
		uint32_t guard = 0;

		while (cur != 0 && guard < dd->total_blocks) {
			uint8_t *eb;
			uint32_t next;
			uint32_t ptype;
			int32_t stype;
			uint8_t name[32];
			uint8_t namelen;
			char child_path[PATH_MAX];
			int skip_entry = 0;

			guard++;
			if (!is_valid_block(dd, cur)) {
				dd_err(dd, "Directory %u (%s): hash chain contains invalid block %u", dir_blk, path, cur);
				if (unlink_hash_entry(dd, dir_blk, prev, i, cur, 0) == 1)
					break; /* caller should rescan, but safe to stop this chain */
				break;
			}
			if (dd->seen[cur]) {
				dd_err(dd, "Block %u: cross-referenced (in hash chain of dir %u '%s')", cur, dir_blk, path);
				/* Try to unlink this duplicate reference from the chain */
				{
					uint8_t *tmp = read_block(dd, cur);
					uint32_t dup_next = 0;
					if (tmp) { dup_next = rd32(tmp + dd->bsize - 16); free(tmp); }
					/* only unlink if it looks like the same chain context; be conservative */
					if (unlink_hash_entry(dd, dir_blk, prev, i, cur, dup_next) == 1) {
						cur = dup_next;
						continue;
					}
				}
				break;
			}
			dd->seen[cur] = 1;

			eb = read_block(dd, cur);
			if (!eb) {
				dd_err(dd, "Cannot read block %u (entry in dir %u '%s')", cur, dir_blk, path);
				if (unlink_hash_entry(dd, dir_blk, prev, i, cur, 0) == 1)
					break;
				break;
			}

			ptype = rd32(eb + 0);
			stype = rds32(eb + dd->bsize - 4);
			namelen = eb[dd->bsize - 80];
			if (namelen > AFFS_NAMEMAX) namelen = AFFS_NAMEMAX;
			memcpy(name, eb + dd->bsize - 80 + 1, namelen);
			name[namelen] = 0;

			/* build child path */
			{
				size_t plen = strlen(path);
				size_t nlen = namelen;
				size_t k;
				size_t pos = 0;
				if (plen + 1 + nlen + 1 < sizeof(child_path)) {
					memcpy(child_path, path, plen);
					pos = plen;
					if (plen > 0 && path[plen-1] != ':' && path[plen-1] != '/')
						child_path[pos++] = '/';
					for (k = 0; k < nlen; k++)
						child_path[pos++] = (char)name[k];
					child_path[pos] = 0;
				} else {
					strncpy(child_path, path, sizeof(child_path)-1);
					child_path[sizeof(child_path)-1] = 0;
				}
			}

			next = rd32(eb + dd->bsize - 16); /* hash_chain */

			if (ptype != T_SHORT) {
				dd_err(dd, "Block %u '%s': bad primary type %u", cur, child_path, ptype);
				if (unlink_hash_entry(dd, dir_blk, prev, i, cur, next) == 1) {
					free(eb);
					/* do not advance prev; cur becomes next */
					/* but we already marked cur as seen - leave it */
					cur = next;
					continue;
				}
				free(eb);
				break;
			}

			/* Fixable field issues (apply before checksum recompute) */
			{
				int dirty = 0;

				if (rd32(eb + 4) != cur) {
					dd_err(dd, "Block %u '%s': self pointer is %u (expected %u)", cur, child_path, rd32(eb + 4), cur);
					if (ask_yes(dd, "Block %u: fix self pointer to %u?", cur, cur)) {
						wr32(eb + 4, cur);
						dirty = 1;
					}
				}

				/* name length check/fix */
				if (eb[dd->bsize - 80] > AFFS_NAMEMAX) {
					uint8_t badlen = eb[dd->bsize - 80];
					dd_err(dd, "Block %u '%s': invalid name length %u", cur, child_path, (unsigned)badlen);
					if (ask_yes(dd, "Block %u: clamp name length to %d?", cur, AFFS_NAMEMAX)) {
						eb[dd->bsize - 80] = AFFS_NAMEMAX;
						namelen = AFFS_NAMEMAX;
						memcpy(name, eb + dd->bsize - 80 + 1, namelen);
						name[namelen] = 0;
						dirty = 1;
					}
				}

				/* parent check */
				{
					uint32_t par = rd32(eb + dd->bsize - 12);
					if (par != dir_blk) {
						dd_err(dd, "Block %u '%s': parent is %u (expected %u)", cur, child_path, par, dir_blk);
						if (ask_yes(dd, "Block %u '%s': set parent to %u?", cur, child_path, dir_blk)) {
							wr32(eb + dd->bsize - 12, dir_blk);
							dirty = 1;
						}
					}
				}

				/* checksum */
				if (!header_checksum_ok(eb, dd->bsize)) {
					uint32_t oldc = rd32(eb + 20);
					uint32_t newc = header_checksum(eb, dd->bsize);
					dd_err(dd, "Block %u '%s': bad checksum (stored 0x%08X expected 0x%08X)", cur, child_path, oldc, newc);
					if (ask_yes(dd, "Block %u: fix header checksum (0x%08X -> 0x%08X)?", cur, oldc, newc)) {
						wr32(eb + 20, newc);
						dirty = 1;
					}
				} else if (dirty) {
					wr32(eb + 20, header_checksum(eb, dd->bsize));
				}

				if (dirty) {
					wr32(eb + 20, header_checksum(eb, dd->bsize));
					if (write_block(dd, cur, eb) == 0)
						dd_msg("Fixed: block %u '%s' (header fields/checksum)", cur, child_path);
					else
						dd_err(dd, "Failed to write fixed block %u '%s'", cur, child_path);
				}
			}

			/* hash slot check (after possible name fix) */
			{
				uint32_t h = affs_hash_name(dd->is_intl, (unsigned char)dd->hash_size, name, namelen);
				if (h != i) {
					dd_warn(dd, "Block %u '%s': name hashes to slot %u but is in slot %u (cannot auto-relocate safely)", cur, child_path, h, i);
				}
			}

			if (dd->verbose) {
				dd_msg("  %s  (block %u, type %d)", child_path, cur, (int)stype);
			}

			if (stype == ST_USERDIR) {
				walk_directory(dd, cur, eb, child_path);
			} else if (stype == ST_FILE) {
				walk_file_data(dd, cur, eb);
			} else if (stype == ST_LINKFILE || stype == ST_LINKDIR || stype == ST_SOFTLINK) {
				/* link blocks: no data blocks */
			} else {
				dd_err(dd, "Block %u '%s': unknown secondary type %d", cur, child_path, (int)stype);
			}

			/* Re-read next in case we modified? we didn't modify next; but be safe */
			next = rd32(eb + dd->bsize - 16);
			free(eb);
			prev = cur;
			cur = next;
			(void)skip_entry;
		}
		if (guard >= dd->total_blocks && cur != 0)
			dd_err(dd, "Directory %u (%s): hash chain too long (cycle?) at slot %u", dir_blk, path, i);
	}
}

static int check_root(DD *dd)
{
	uint8_t *root;
	uint32_t bsize = dd->bsize;
	uint32_t ptype, hash_size;
	int32_t stype;
	int ok = 1;

	root = read_block(dd, dd->root_block);
	if (!root) {
		dd_err(dd, "Cannot read root block %u", dd->root_block);
		return -1;
	}

	ptype = rd32(root + 0);
	hash_size = rd32(root + 12);
	stype = rds32(root + bsize - 4);

	if (ptype != T_SHORT) {
		dd_err(dd, "Root block %u: bad primary type %u", dd->root_block, ptype);
		ok = 0;
	}
	if (stype != ST_ROOT) {
		dd_err(dd, "Root block %u: bad secondary type %d (expected %d)", dd->root_block, stype, ST_ROOT);
		ok = 0;
	}
	{
		int dirty = 0;
		if (!header_checksum_ok(root, bsize)) {
			uint32_t oldc = rd32(root + 20);
			uint32_t newc = header_checksum(root, bsize);
			dd_err(dd, "Root block %u: bad checksum (stored 0x%08X expected 0x%08X)", dd->root_block, oldc, newc);
			if (ask_yes(dd, "Root block %u: fix checksum?", dd->root_block)) { wr32(root + 20, newc); dirty = 1; ok = 1; }
			else ok = 0;
		}
		/* bitmap flag */
		{
			int32_t bm_flag = rds32(root + bsize - 200);
			if (bm_flag != BM_VALID) {
				dd_warn(dd, "Root block: bitmap valid flag is %d (expected -1). Bitmap may be stale.", (int)bm_flag);
				if (ask_yes(dd, "Root block: set bitmap valid flag to -1?")) { wrs32(root + bsize - 200, BM_VALID); dirty = 1; }
			}
		}
		if (dirty) {
			wr32(root + 20, header_checksum(root, bsize));
			if (write_block(dd, dd->root_block, root) == 0) dd_msg("Fixed: root block %u", dd->root_block);
			else dd_err(dd, "Failed to write root block %u", dd->root_block);
		}
	}

	{
		uint32_t expected_hs = bsize / 4 - 56;
		if (hash_size != expected_hs) {
			dd_warn(dd, "Root block %u: hash_size is %u (expected %u for bsize %u)",
				dd->root_block, hash_size, expected_hs, bsize);
			/* use the on-disk value if sane */
			if (hash_size > 0 && hash_size < bsize / 4)
				dd->hash_size = hash_size;
		} else {
			dd->hash_size = hash_size;
		}
	}

	/* bitmap flag handled above */

	/* check bitmap block pointers are in range */
	{
		uint32_t tail = bsize - 200;
		uint32_t i;
		for (i = 0; i < AFFS_ROOT_BMAPS; i++) {
			uint32_t bm = rd32(root + tail + 4 + i * 4);
			if (bm == 0) continue;
			if (!is_valid_block(dd, bm)) {
				dd_err(dd, "Root block: bitmap pointer[%u] = %u is out of range", i, bm);
				ok = 0;
			}
		}
		{
			uint32_t ext = rd32(root + tail + 4 + 25*4);
			if (ext != 0 && !is_valid_block(dd, ext)) {
				dd_err(dd, "Root block: bitmap extension pointer %u is out of range", ext);
				ok = 0;
			}
		}
	}

	/* name */
	check_name(dd, root, dd->root_block);

	/* mark root and boot blocks as seen */
	dd->seen[dd->root_block] = 1;
	dd->seen[0] = 1;
	if (dd->total_blocks > 1) dd->seen[1] = 1;

	/* mark bitmap extension block as seen if present */
	if (dd->bm_ext_block != 0 && is_valid_block(dd, dd->bm_ext_block))
		dd->seen[dd->bm_ext_block] = 1;

	/* walk directory tree */
	{
		char rootname[40];
		uint8_t nm[32];
		int nlen = get_bstr(root + bsize - 80, nm, sizeof(nm));
		if (nlen > 0) {
			size_t k;
			for (k = 0; k < (size_t)nlen && k + 1 < sizeof(rootname); k++)
				rootname[k] = (char)nm[k];
			rootname[k] = ':';
			rootname[k+1] = 0;
		} else {
			strcpy(rootname, "Volume:");
		}
		dd_msg("Volume: %s", rootname);
		dd_msg("Root block: %u", dd->root_block);
		walk_directory(dd, dd->root_block, root, rootname);
	}

	free(root);
	return ok ? 0 : -1;
}

static int rebuild_bitmap(DD *dd)
{
	/* Rebuild bitmap from dd->seen. Keep bitmap block locations as they are. */
	uint32_t bsize = dd->bsize;
	uint32_t longs_per_bm = bsize / 4 - 1;
	uint32_t bits_per_bm = longs_per_bm * 32;
	uint32_t i;
	int wrote_any = 0;

	if (dd->bm_block_count == 0) {
		dd_err(dd, "No bitmap blocks to rebuild");
		return -1;
	}

	for (i = 0; i < dd->bm_block_count; i++) {
		uint32_t blk = dd->bm_blocks[i];
		uint8_t *bb;
		uint32_t j;
		if (!is_valid_block(dd, blk)) continue;
		bb = (uint8_t *)calloc(1, bsize);
		if (!bb) return -1;

		for (j = 0; j < longs_per_bm; j++) {
			uint32_t word = 0;
			uint32_t bit;
			for (bit = 0; bit < 32; bit++) {
				uint32_t blockno = i * bits_per_bm + j * 32 + bit;
				int used;
				if (blockno >= dd->total_blocks) {
					/* beyond end - mark as used (not free) to be safe */
					used = 1;
				} else {
					/* used if seen OR if it's a reserved/system area */
					used = (dd->seen[blockno] != 0);
					/* also keep boot blocks and root marked used */
					if (blockno == 0 || blockno == 1 || blockno == dd->root_block)
						used = 1;
					/* bitmap blocks themselves must be marked used */
					/* (they are in seen[] already) */
				}
				if (!used)
					word |= (1UL << bit); /* free = bit set */
			}
			wr32(bb + 4 + j * 4, word);
		}

		/* checksum */
		wr32(bb + 0, bitmap_checksum(bb, bsize));

		if (write_block(dd, blk, bb) != 0) {
			fprintf(stderr, "Failed to write bitmap block %u\n", blk);
			free(bb);
			return -1;
		}
		wrote_any = 1;
		free(bb);
	}

	/* also set bitmap valid flag in root block */
	if (wrote_any) {
		uint8_t *root = read_block(dd, dd->root_block);
		if (root) {
			uint32_t tail = bsize - 200;
			wrs32(root + tail + 0, BM_VALID);
			/* recompute root checksum */
			wr32(root + 20, header_checksum(root, bsize));
			if (write_block(dd, dd->root_block, root) != 0) {
				fprintf(stderr, "Failed to update root block\n");
				free(root);
				return -1;
			}
			free(root);
		}
	}

	dd_msg("Bitmap rebuilt and written.");
	return 0;
}

static void check_bitmap_consistency(DD *dd)
{
	uint32_t blk;
	uint32_t lost = 0;      /* marked used in bitmap but not seen */
	uint32_t unmarked = 0;  /* seen but marked free in bitmap */
	uint32_t cross = 0;

	for (blk = 2; blk < dd->total_blocks; blk++) {
		int used_by_bm = dd->bm_used[blk] ? 1 : 0;
		int is_seen = dd->seen[blk] ? 1 : 0;

		if (dd->seen[blk] > 1)
			cross++;

		if (is_seen && !used_by_bm) {
			dd_err(dd, "Block %u is referenced but marked FREE in bitmap", blk);
			unmarked++;
		} else if (!is_seen && used_by_bm) {
			/* could be legitimately reserved; but report as lost/allocated-but-unreferenced */
			/* skip bitmap blocks themselves - they are seen */
			dd_warn(dd, "Block %u is marked USED in bitmap but not referenced (lost block)", blk);
			lost++;
		}
	}

	if (cross > 0)
		dd_msg("Cross-referenced blocks: %u", cross);
	if (lost > 0)
		dd_msg("Lost (unreferenced but allocated) blocks: %u", lost);
	if (unmarked > 0)
		dd_msg("Blocks referenced but marked free: %u", unmarked);

	if ((lost > 0 || unmarked > 0) && dd->fix) {
		if (ask_yes(dd, "Rebuild bitmap from scan results?")) {
			if (rebuild_bitmap(dd) == 0) {
				dd_msg("Bitmap repair completed.");
			} else {
				dd_err(dd, "Bitmap repair failed.");
			}
		} else {
			dd_msg("Bitmap not changed.");
		}
	} else if (lost > 0 || unmarked > 0) {
		dd_msg("Run with --fix to rebuild the bitmap.");
	}
}

#define DISKDOCTOR_VERSION "1.0"
#define DISKDOCTOR_DATE    "14.12.2026"

#if defined(__GNUC__)
#define USED_ATTR __attribute__((used))
#else
#define USED_ATTR
#endif

/* Amiga/MorphOS version tag (must remain in the binary for the Version command) */
const char diskdoctor_version_tag[] USED_ATTR = "$VER: DiskDoctor " DISKDOCTOR_VERSION " (" DISKDOCTOR_DATE ")";

/* ---------- main ---------- */

static void usage(const char *prog)
{
	fprintf(stderr,
		"DiskDoctor " DISKDOCTOR_VERSION " - FFS/OFS volume checker for MorphOS\n"
		"\n"
		"Usage: %s [options] <volume-image-or-device>\n"
		"\n"
		"Options:\n"
		"  -f, --fix       Attempt repairs (checksums, pointers, hash chain, bitmap)\n"
		"  -y, --yes       Assume yes to repair prompts\n"
		"  -v, --verbose   Verbose output (list all files)\n"
		"  -n, --dry-run   Check only, never write (default)\n"
		"  -V, --version   Show version\n"
		"  -h, --help      Show this help\n"
		"\n"
		"Examples:\n"
		"  %s Work:Backup/DH0.img\n"
		"  %s --fix DH0.img\n"
		"\n"
		"Exit status:\n"
		"  0  No errors found\n"
		"  1  Errors found\n"
		"  2  Usage / I/O error\n",
		prog, prog, prog);
}

int main(int argc, char **argv)
{
	DD dd;
	int i;
	const char *target = NULL;
	int rc;

	memset(&dd, 0, sizeof(dd));
	dd.read_only = 1;

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else if (strcmp(a, "-V") == 0 || strcmp(a, "--version") == 0) {
			printf("DiskDoctor %s\n", DISKDOCTOR_VERSION);
			return 0;
		} else if (strcmp(a, "-v") == 0 || strcmp(a, "--verbose") == 0) {
			dd.verbose = 1;
		} else if (strcmp(a, "-f") == 0 || strcmp(a, "--fix") == 0) {
			dd.fix = 1;
			dd.read_only = 0;
		} else if (strcmp(a, "-y") == 0 || strcmp(a, "--yes") == 0) {
			dd.yes = 1;
		} else if (strcmp(a, "-n") == 0 || strcmp(a, "--dry-run") == 0) {
			dd.fix = 0;
			dd.read_only = 1;
		} else if (a[0] == '-' && a[1] != '\0') {
			fprintf(stderr, "Unknown option: %s\n", a);
			usage(argv[0]);
			return 2;
		} else {
			if (target) {
				fprintf(stderr, "Unexpected argument: %s\n", a);
				usage(argv[0]);
				return 2;
			}
			target = a;
		}
	}

	if (!target) {
		usage(argv[0]);
		return 2;
	}

	strncpy(dd.path, target, sizeof(dd.path) - 1);
	dd.path[sizeof(dd.path) - 1] = 0;

	dd.fp = fopen(dd.path, dd.read_only ? "rb" : "r+b");
	if (!dd.fp) {
		/* if fix was requested but we can't open r/w, fall back? no - report error */
		fprintf(stderr, "Cannot open '%s': %s\n", dd.path, strerror(errno));
		return 2;
	}

	dd_msg("DiskDoctor %s: checking '%s'%s", DISKDOCTOR_VERSION, dd.path, dd.read_only ? " (read-only)" : " (fix mode)");

	if (detect_fs(&dd) != 0) {
		fclose(dd.fp);
		return 2;
	}

	dd_msg("DOS type:   %s%s", dos_type_name(dd.dos_type), dd.is_mufs ? " (muFS)" : "");
	dd_msg("Block size: %u bytes", dd.bsize);
	dd_msg("Blocks:     %u", dd.total_blocks);
	dd_msg("Root block: %u", dd.root_block);
	dd_msg("Hash size:  %u", dd.hash_size);
	dd_msg("");

	if (load_bitmap(&dd) != 0) {
		fclose(dd.fp);
		free(dd.bm_used);
		free(dd.seen);
		free(dd.bm_blocks);
		return 2;
	}

	/* Mark bitmap blocks as seen was already done in load_bitmap.
	 * Also mark extension bitmap block if present. */
	if (dd.bm_ext_block != 0 && is_valid_block(&dd, dd.bm_ext_block))
		dd.seen[dd.bm_ext_block] = 1;

	rc = check_root(&dd);
	(void)rc;

	check_bitmap_consistency(&dd);

	dd_msg("");
	dd_msg("Summary:");
	dd_msg("  Errors:   %u", dd.errors);
	dd_msg("  Warnings: %u", dd.warnings);
	dd_msg("  Fixes:    %u", dd.fixes);

	if (dd.errors == 0)
		dd_msg("Disk is clean.");
	else
		dd_msg("Disk has errors.");

	fclose(dd.fp);
	free(dd.bm_used);
	free(dd.seen);
	free(dd.bm_blocks);

	return dd.errors > 0 ? 1 : 0;
}
