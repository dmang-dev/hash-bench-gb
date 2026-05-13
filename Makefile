# hash-bench-gb — GBDK-2020 makefile
#
# Default target builds both DMG (.gb) and GBC (.gbc) variants. The two
# differ only in the cartridge header byte (-Wm-yc enables CGB-aware
# mode) and the GBC_BUILD define that lets main.c switch to double-
# speed mode at boot on real CGB hardware.
#
# Usage:
#   make                      build both
#   make dmg | gbc            build one
#   make GBDK_DIR=/opt/gbdk   override toolchain location
#   make clean
#

GBDK_DIR ?= ../totp-gb/gbdk
CC       := $(GBDK_DIR)/bin/lcc
ARTIFACTS := artifacts

# 18 algos. The 5 banked ones (ripemd160, sha256, blake2s, hmac_sha256,
# aes_cbc_mac) are GB-omitted; see comment near LFLAGS_BASE.
SRCS := \
    src/main.c        src/crc8.c    src/crc16.c    src/crc32.c     \
    src/adler32.c     src/fletcher.c src/tiny_hashes.c             \
    src/djb2.c        src/fnv1a.c   src/pearson.c  src/murmur3.c   \
    src/xxhash32.c    src/md4.c     src/md5.c      src/sha1.c

# Cartridge: MBC1, 64 KiB (4 × 16 KiB banks). 32 KiB ROM-only was
# enough for the original 8-algo set; MD4 + BLAKE2s added in the second
# pass push past bank-0's 0x7FFF cliff, so we need an MBC.
# ROM-only 32 KB. Banking abandoned — SDCC's GB banked-call trampoline
# failed at runtime on every bank we tried (2/3/4), so the 5 algos that
# couldn't fit in bank 0/1 (RMD160, SHA-256, BLAKE2s, HMAC-SHA256,
# AES-CBC-MAC) are now GB-omitted.
LFLAGS_BASE := -Wl-yt0x00 -Wl-yo2

CFLAGS      := -Wf-MMD

DMG_OUT  := hash-bench-gb.gb
GBC_OUT  := hash-bench-gbc.gbc

.PHONY: all dmg gbc clean check-gbdk artifacts

all: dmg gbc

check-gbdk:
	@test -x "$(CC)" || { \
	    echo "ERROR: GBDK-2020 not found at $(GBDK_DIR)/bin/lcc"; \
	    echo "Set GBDK_DIR=<path> or copy a build alongside this repo."; \
	    exit 1; }

artifacts:
	@mkdir -p $(ARTIFACTS)

dmg: check-gbdk artifacts
	@echo "[DMG] Building $(DMG_OUT)..."
	"$(CC)" $(CFLAGS) $(LFLAGS_BASE) -o $(DMG_OUT) $(SRCS)
	cp -f $(DMG_OUT) $(ARTIFACTS)/$(DMG_OUT)

gbc: check-gbdk artifacts
	@echo "[GBC] Building $(GBC_OUT)..."
	"$(CC)" $(CFLAGS) $(LFLAGS_BASE) -Wm-yc -Wf-DGBC_BUILD \
	    -o $(GBC_OUT) $(SRCS)
	cp -f $(GBC_OUT) $(ARTIFACTS)/$(GBC_OUT)

clean:
	rm -f $(DMG_OUT) $(GBC_OUT)
	rm -f *.ihx *.map *.sym *.noi *.cdb *.lst *.rst *.asm
	find src -name '*.o' -delete 2>/dev/null || true
	find src -name '*.d' -delete 2>/dev/null || true
