#!/bin/sh
set -eu

DD="${DD:-./DiskDoctor}"
TMP="${TMPDIR:-/tmp/opencode}"
mkdir -p "$TMP"

pass=0
fail=0

ok() { pass=$((pass+1)); echo "PASS: $1"; }
bad() { fail=$((fail+1)); echo "FAIL: $1"; }

expect_clean() {
	name="$1"; img="$2"
	if "$DD" "$img" >"$TMP/out.txt" 2>&1; then
		if grep -q "Disk is clean" "$TMP/out.txt"; then ok "$name"; else bad "$name (not clean)"; cat "$TMP/out.txt"; fi
	else
		bad "$name (exit $?)"; cat "$TMP/out.txt"
	fi
}

expect_dirty_then_fix() {
	name="$1"; img="$2"
	if "$DD" "$img" >"$TMP/out.txt" 2>&1; then
		bad "$name (expected dirty)"; cat "$TMP/out.txt"; return
	fi
	cp "$img" "$TMP/fix.ffs"
	if "$DD" --fix --yes "$TMP/fix.ffs" >"$TMP/fix.txt" 2>&1; then
		: # may exit 0 if fixed? our tool exits 1 if errors found even if fixed
	fi
	if "$DD" "$TMP/fix.ffs" >"$TMP/out2.txt" 2>&1; then
		if grep -q "Disk is clean" "$TMP/out2.txt"; then ok "$name"; else bad "$name (not clean after fix)"; cat "$TMP/out2.txt"; fi
	else
		bad "$name (still dirty after fix)"; cat "$TMP/out2.txt"
	fi
}

# 1. clean image
python3 tests/make_ffs_image.py "$TMP/clean.ffs" >/dev/null
expect_clean "clean image" "$TMP/clean.ffs"

# 2. bad root checksum
python3 - "$TMP/clean.ffs" "$TMP/badroot.ffs" <<'PY'
import sys,struct
img=bytearray(open(sys.argv[1],'rb').read())
struct.pack_into('>I',img,880*512+20,0xDEADBEEF)
open(sys.argv[2],'wb').write(img)
PY
expect_dirty_then_fix "bad root checksum" "$TMP/badroot.ffs"

# 3. bad entry checksum (dir block 2)
python3 - "$TMP/clean.ffs" "$TMP/badentry.ffs" <<'PY'
import sys,struct
img=bytearray(open(sys.argv[1],'rb').read())
struct.pack_into('>I',img,2*512+20,0xDEADBEEF)
open(sys.argv[2],'wb').write(img)
PY
expect_dirty_then_fix "bad entry checksum" "$TMP/badentry.ffs"

# 4. wrong parent pointer
python3 - "$TMP/clean.ffs" "$TMP/badparent.ffs" <<'PY'
import sys,struct
img=bytearray(open(sys.argv[1],'rb').read())
# file block 3 parent at bsize-12
off=3*512 + 512-12
struct.pack_into('>I',img,off,999)
open(sys.argv[2],'wb').write(img)
PY
expect_dirty_then_fix "wrong parent pointer" "$TMP/badparent.ffs"

# 5. invalid name length
python3 - "$TMP/clean.ffs" "$TMP/badname.ffs" <<'PY'
import sys,struct
img=bytearray(open(sys.argv[1],'rb').read())
# file block 5 name len at bsize-80
off=5*512 + 512-80
img[off]=99
# fix checksum so name-length is the reported issue? no, leave checksum bad too; fix should handle
open(sys.argv[2],'wb').write(img)
PY
expect_dirty_then_fix "invalid name length" "$TMP/badname.ffs"

# 6. lost bitmap block
python3 - "$TMP/clean.ffs" "$TMP/lost.ffs" <<'PY'
import sys,struct
img=bytearray(open(sys.argv[1],'rb').read())
bm=881*512
blk=100
j=blk//32; bit=blk%32
w=struct.unpack_from('>I',img,bm+4+j*4)[0]
w &= ~(1<<bit)
struct.pack_into('>I',img,bm+4+j*4,w)
# fix bitmap checksum
s=0
for i in range(4,512,4): s=(s+struct.unpack_from('>I',img,bm+i)[0])&0xFFFFFFFF
struct.pack_into('>I',img,bm,(-s)&0xFFFFFFFF)
open(sys.argv[2],'wb').write(img)
PY
# lost block is warning-only in our tool (exit 0)? let's see; but bitmap fix will be prompted
# handle separately
cp "$TMP/lost.ffs" "$TMP/lostfix.ffs"
"$DD" --fix --yes "$TMP/lostfix.ffs" >"$TMP/fix.txt" 2>&1 || true
if "$DD" "$TMP/lostfix.ffs" >"$TMP/out2.txt" 2>&1 && grep -q "Disk is clean" "$TMP/out2.txt"; then ok "lost bitmap block"; else bad "lost bitmap block"; cat "$TMP/out2.txt"; fi

echo ""
echo "Results: $pass passed, $fail failed"
test "$fail" -eq 0
