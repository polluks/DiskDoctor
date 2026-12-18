# DiskDoctor

Amiga/MorphOS FFS/OFS disk checker for volume images (and devices).

DiskDoctor scans FFS/OFS structures, reports inconsistencies, and can apply selected repairs.

## Features

- Detects FFS/OFS DOS types (`DOS\0`..`DOS\5`, including muFS variants)
- Validates root/header blocks, checksums, hash chains, and parent/self pointers
- Checks bitmap consistency (lost blocks, free-but-referenced blocks, cross-references)
- Read-only by default; repairs are prompted in `--fix` mode (`--yes` auto-confirms)
- Repair mode can:
  - recompute/fix block and bitmap checksums
  - fix self/parent pointer mismatches
  - clamp invalid name lengths
  - unlink invalid/cross-referenced hash-chain entries
  - clear invalid/cross-referenced file data pointers (and update block count)
  - rebuild the allocation bitmap

## Build

```sh
make
```

MorphOS cross-compile:

```sh
make CC=ppc-morphos-gcc
```

## Usage

```sh
DiskDoctor [-v] [-n] <volume-image-or-device>
DiskDoctor --fix [--yes] <volume-image-or-device>
DiskDoctor --version
```

## Tests

```sh
make test
```

`tests/make_ffs_image.py` generates small synthetic FFS images, and `tests/run_tests.sh` verifies detection/repair of common corruptions.

## Files

- `DiskDoctor.c` - source
- `DiskDoctor.guide` - AmigaGuide documentation
- `DiskDoctor.info` - icon file
- `tests/` - test image generator and test script

## Credits

- Amiga FFS/OFS on-disk structure documentation
- Linux AFFS conventions for structure/bitmap semantics
- fsck.affs by Ales Smodis (historical layout reference)
- Icon source: https://commons.wikimedia.org/wiki/File:Noto_Emoji_Oreo_1f691.svg

## License

MIT
