# Makefile for DiskDoctor (MorphOS FFS/OFS checker)
#
# Native Linux/host build (for testing on disk images):
#   make
#
# MorphOS cross-compile (MorphOS SDK / cross toolchain):
#   make CC=ppc-morphos-gcc

CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic -std=c99
LDFLAGS ?=

TARGET = DiskDoctor
SRC = DiskDoctor.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDFLAGS)

test: $(TARGET)
	TMPDIR=/tmp/opencode bash tests/run_tests.sh

clean:
	rm -f $(TARGET)

.PHONY: all clean test
