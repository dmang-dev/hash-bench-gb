/*
 * hashes.h — shared signatures for every hash algorithm exercised by
 * the benchmark. All implementations are plain C with no platform
 * dependencies, so the same .c files compile on GBDK (Z80/SM83) and
 * devkitARM (ARM7TDMI) unchanged.
 *
 * Each algorithm is a one-shot "hash this buffer" function; the
 * benchmark harness times the inner loop, not context setup. Digest
 * size and a short label live in HASH_TABLE (bench_common.c).
 */
#ifndef HASHES_H
#define HASHES_H

#include <stdint.h>

/* Cross-bank call attribute — used on GB only for the few hash functions
 * that don't fit alongside everything else in bank 0/1. SDCC emits an
 * auto-trampoline; on GBA / native this expands to nothing. */
#ifdef __SDCC
#  ifdef __PORT_sm83
#    include <asm/sm83/types.h>   /* defines BANKED as __banked */
#  endif
#  ifndef HBENCH_BANKED
#    define HBENCH_BANKED  BANKED
#  endif
#endif
#ifndef HBENCH_BANKED
#  define HBENCH_BANKED
#endif

/* Largest digest size across all algorithms (SHA-256). */
#define HASH_MAX_DIGEST 32u

/* Workload buffer size — one MD5/SHA1/SHA256 block is 64 B, so 1024
 * exercises 16 blocks per call (a realistic short message). */
#define BENCH_BUF_LEN   1024u

/* Every hash function uses the same calling convention so the dispatcher
 * can hold them in a homogeneous function-pointer table. On GB that's
 * SDCC's banked-call ABI (so BLAKE2s, which lives in bank 2, calls
 * cleanly via the same trampoline as everything else). The per-call
 * overhead is ~25 cycles, dwarfed by 1 KiB of payload work. */

/* ---- non-cryptographic ----------------------------------------------- */
void hash_crc8       (const uint8_t *data, uint16_t len, uint8_t out[1])  HBENCH_BANKED;
void hash_crc16      (const uint8_t *data, uint16_t len, uint8_t out[2])  HBENCH_BANKED;
void hash_crc32      (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_adler32    (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_fletcher16 (const uint8_t *data, uint16_t len, uint8_t out[2])  HBENCH_BANKED;
void hash_fletcher32 (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
/* Fletcher-64 uses uint64_t modulo — too slow on SM83 to be useful. */
void hash_djb2       (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_fnv1a32    (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_pearson    (const uint8_t *data, uint16_t len, uint8_t out[1])  HBENCH_BANKED;
void hash_knuth      (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_jenkins_oat(const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_pjw_elf    (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_sdbm       (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_murmur3    (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;
void hash_xxh32      (const uint8_t *data, uint16_t len, uint8_t out[4])  HBENCH_BANKED;

/* ---- cryptographic --------------------------------------------------- */
void hash_md4        (const uint8_t *data, uint16_t len, uint8_t out[16]) HBENCH_BANKED;
void hash_md5        (const uint8_t *data, uint16_t len, uint8_t out[16]) HBENCH_BANKED;
void hash_ripemd160  (const uint8_t *data, uint16_t len, uint8_t out[20]) HBENCH_BANKED;
void hash_sha1       (const uint8_t *data, uint16_t len, uint8_t out[20]) HBENCH_BANKED;
void hash_sha256     (const uint8_t *data, uint16_t len, uint8_t out[32]) HBENCH_BANKED;
void hash_blake2s    (const uint8_t *data, uint16_t len, uint8_t out[32]) HBENCH_BANKED;
void hash_hmac_sha256(const uint8_t *data, uint16_t len, uint8_t out[32]) HBENCH_BANKED;
void hash_aes_cbc_mac(const uint8_t *data, uint16_t len, uint8_t out[16]) HBENCH_BANKED;
/* NOTE: SHA-512, SHA-3-256, SHA-3-512, xxHash64, SipHash-2-4, CRC-64,
 * Fletcher-64, MurmurHash3-128, PBKDF2-HMAC-SHA256 are GBA/NDS-only.
 * SDCC SM83 supports uint64_t via synthesized 32-bit pairs but each
 * op expands by an order of magnitude in bytes and cycles, making
 * them too slow on the GB to be useful as a benchmark exhibit
 * (estimated: ~30 sec/iter for SHA-512 vs ~50 ms for SHA-256). */

#endif
