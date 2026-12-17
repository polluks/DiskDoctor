# DiskDoctor

Amiga/MorphOS FFS/OFS disk checker for volume images (and devices).

## Features

- Detects FFS/OFS DOS types (`DOS\0`..`DOS\5`, including muFS variants)
- Validates root/header blocks, checksums, hash chains, and parent/self pointers
- Checks bitmap consistency (lost blocks, free-but-referenced blocks, cross-references)
- Repair mode (`--fix`) can:
  - recompute/fix block checksums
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

The test script generates small synthetic FFS images and verifies detection/repair of common corruptions.

## Files

- `DiskDoctor.c` - source
- `DiskDoctor.guide` - AmigaGuide documentation
- `DiskDoctor.info` - icon file
- `tests/` - test image generator and test script
