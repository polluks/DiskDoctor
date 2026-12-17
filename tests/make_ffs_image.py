#!/usr/bin/env python3
import struct, sys, os

def be32(v): return struct.pack('>I', v & 0xFFFFFFFF)
def bes32(v): return struct.pack('>i', v)

def make_image(path, bsize=512, total=1760, dostype=0x444F5301):
    img = bytearray(bsize * total)
    def w32(off, v): struct.pack_into('>I', img, off, v & 0xFFFFFFFF)
    def ws32(off, v): struct.pack_into('>i', img, off, v)
    def blkoff(b): return b * bsize

    root = total // 2
    hash_size = bsize // 4 - 56

    # boot
    w32(0, dostype)

    # allocate blocks
    next_free = 2
    def alloc():
        nonlocal next_free
        # skip root area and bitmap
        b = next_free
        next_free += 1
        if b == root or b == root+1:
            b = next_free
            next_free += 1
        return b

    # reserve root and bitmap block
    bm_blk = root + 1

    def set_checksum(block, is_bitmap=False):
        off = blkoff(block)
        if is_bitmap:
            s = 0
            for i in range(4, bsize, 4):
                s = (s + struct.unpack_from('>I', img, off+i)[0]) & 0xFFFFFFFF
            w32(off, (-s) & 0xFFFFFFFF)
        else:
            s = 0
            for i in range(0, bsize, 4):
                if i == 20: continue
                s = (s + struct.unpack_from('>I', img, off+i)[0]) & 0xFFFFFFFF
            w32(off+20, (-s) & 0xFFFFFFFF)

    def write_name(block, name_bytes):
        off = blkoff(block) + bsize - 80
        if len(name_bytes) > 30: name_bytes = name_bytes[:30]
        img[off] = len(name_bytes)
        for i,c in enumerate(name_bytes): img[off+1+i] = c

    def init_header(block, ptype, stype, own, parent, name=b''):
        off = blkoff(block)
        w32(off+0, ptype)
        w32(off+4, own)
        w32(off+12, hash_size)
        write_name(block, name)
        ws32(off+bsize-4, stype)
        w32(off+bsize-12, parent)

    def hash_name(name):
        h = len(name)
        intl = (dostype in (0x444F5302,0x444F5303,0x444F5304,0x444F5305))
        for c in name:
            if isinstance(c, int): ch = c
            else: ch = ord(c)
            if 97 <= ch <= 122: ch -= 32
            elif intl and 224 <= ch <= 254 and ch != 247: ch -= 32
            h = (h * 13 + ch) & 0x7FF
        return h % hash_size

    def add_hash_entry(dir_block, entry_block, name):
        h = hash_name(name)
        off = blkoff(dir_block) + 24 + h*4
        old = struct.unpack_from('>I', img, off)[0]
        w32(off, entry_block)
        # set hash_chain of entry to old
        eoff = blkoff(entry_block)
        w32(eoff + bsize - 16, old)

    # root
    init_header(root, 2, 1, root, 0, b'TestDisk')
    # root tail fields
    tail = blkoff(root) + bsize - 200
    ws32(tail + 0, -1) # bm_flag
    w32(tail + 4, bm_blk) # first bitmap block
    # create a directory
    dir_blk = alloc()
    init_header(dir_blk, 2, 2, dir_blk, root, b'Docs')
    add_hash_entry(root, dir_blk, b'Docs')

    # create a small file with one FFS data block
    file_blk = alloc()
    data_blk = alloc()
    content = b'Hello MorphOS FFS!\n'
    init_header(file_blk, 2, -3, file_blk, dir_blk, b'readme.txt')
    # file size
    w32(blkoff(file_blk) + bsize - 188, len(content))
    w32(blkoff(file_blk) + 8, 1) # block_count
    w32(blkoff(file_blk) + 16, data_blk) # first_data
    # data block pointer in highest slot
    w32(blkoff(file_blk) + 24 + (hash_size - 1) * 4, data_blk)
    add_hash_entry(dir_blk, file_blk, b'readme.txt')
    # write data (FFS raw data block)
    img[blkoff(data_blk):blkoff(data_blk)+len(content)] = content

    # create a second file (empty)
    file2 = alloc()
    init_header(file2, 2, -3, file2, root, b'Empty')
    add_hash_entry(root, file2, b'Empty')

    # finalize checksums (after all hash table mutations)
    set_checksum(root)
    set_checksum(dir_blk)
    set_checksum(file_blk)
    set_checksum(file2)

    # bitmap
    bm_off = blkoff(bm_blk)
    longs_per_bm = bsize//4 - 1
    # set all free
    for j in range(longs_per_bm):
        w32(bm_off + 4 + j*4, 0xFFFFFFFF)
    # mark used blocks
    used = {0,1,root,bm_blk,dir_blk,file_blk,data_blk,file2}
    for u in used:
        j = u // 32
        bit = u % 32
        if j < longs_per_bm:
            w = struct.unpack_from('>I', img, bm_off + 4 + j*4)[0]
            w &= ~(1<<bit)
            w32(bm_off + 4 + j*4, w)
    # clear bits beyond total blocks
    for blk in range(total, longs_per_bm*32):
        j = blk // 32; bit = blk % 32
        if j < longs_per_bm:
            w = struct.unpack_from('>I', img, bm_off + 4 + j*4)[0]
            w &= ~(1<<bit)
            w32(bm_off + 4 + j*4, w)
    # checksum bitmap
    s = 0
    for i in range(4, bsize, 4):
        s = (s + struct.unpack_from('>I', img, bm_off+i)[0]) & 0xFFFFFFFF
    w32(bm_off, (-s) & 0xFFFFFFFF)

    with open(path, 'wb') as f: f.write(img)
    print(f'Wrote {path} ({len(img)} bytes), root={root}, blocks={total}')

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else 'test.ffs'
    make_image(out)
