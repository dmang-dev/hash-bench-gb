/*
 * hash-bench-gb — Game Boy hashing-algorithm benchmark.
 *
 * 20×18 GBDK stdio screen, 23 algorithms across 3 pages of up to 8 each.
 * The bench harness is split into three phases now:
 *
 *   1. bench_run()    — time each algorithm; show a live "running X/N
 *                       NAME" status on a dedicated status row so the
 *                       user always knows where the sweep is.
 *   2. compute_order  — derive sort_indices[] from sort_mode (default
 *                       category order / by-speed / by-name).
 *   3. render_page()  — draw the current page from results[] indexed
 *                       through sort_indices[], including a '*' suffix
 *                       on the fastest algorithm in each tier.
 *
 * After a sweep, the user can flip pages (L/R), cycle sort mode (A),
 * or kick off a fresh sweep (B).
 *
 * Timing is in real-time (Game Boy frames at ~59.73 Hz), not CPU
 * cycles — sys_time is a uint16_t auto-incremented by GBDK's default
 * VBL handler. One vblank ≈ 16.74 ms.
 */
#include <gb/gb.h>
#include <gb/cgb.h>
#include <gbdk/console.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#include "hashes.h"

extern volatile uint16_t sys_time;

/* ---- workload buffer ------------------------------------------------- */
static uint8_t  buffer[BENCH_BUF_LEN];
static uint8_t  digest[HASH_MAX_DIGEST];

/* ---- algorithm table ------------------------------------------------- */
/* GB-platform NOTE: an earlier attempt to ship all 23 algos via SDCC's
 * banked-call ABI failed reliably — every call into a banked function
 * (RIPEMD-160, SHA-256, BLAKE2s, HMAC-SHA256, AES-CBC-MAC) caused the
 * cartridge to reset. Tried function-pointer dispatch, switch+direct
 * dispatch, banks 2/3/4, ROM size 32/64/128 KB — every variant blanked
 * at the first cross-bank entry. Without a working banked-call mechanism
 * we don't have room for them in the resident 32 KB bank-0/1 region,
 * so those five algos are GB-omitted. The full 23-algo set still runs
 * on GBA / NDS / DSi / 3DS where banking isn't required.
 *
 * Dispatch is by index through a switch — same shape as before, just
 * fewer entries. */
#define TIER_CHECKSUM   0u
#define TIER_NONCRYPTO  1u
#define TIER_CRYPTO     2u
#define NUM_TIERS       3u

typedef struct {
    const char *name;       /* 6 chars                                    */
    uint8_t     digest_len;
    uint8_t     iters;
    uint8_t     tier;
} bench_algo;

/* Algo indices — used both to size ALGOS[] and as cases in call_algo(). */
#define A_CRC8       0u
#define A_CRC16      1u
#define A_CRC32      2u
#define A_ADL32      3u
#define A_FLT16      4u
#define A_FLT32      5u
#define A_PRSN8      6u
#define A_KNUTH      7u
#define A_OAT        8u
#define A_PJW        9u
#define A_SDBM      10u
#define A_DJB2      11u
#define A_FNV1A     12u
#define A_MMUR3     13u
#define A_XXH32     14u
#define A_MD4       15u
#define A_MD5       16u
#define A_SHA1      17u

static const bench_algo ALGOS[] = {
    /* page 0 — tiny checksums + Fletcher */
    [A_CRC8]   = { "CRC8  ",   1,  4u, TIER_CHECKSUM  },
    [A_CRC16]  = { "CRC16 ",   2,  4u, TIER_CHECKSUM  },
    [A_CRC32]  = { "CRC32 ",   4,  4u, TIER_CHECKSUM  },
    [A_ADL32]  = { "ADL32 ",   4,  8u, TIER_CHECKSUM  },
    [A_FLT16]  = { "FLT16 ",   2,  8u, TIER_CHECKSUM  },
    [A_FLT32]  = { "FLT32 ",   4,  8u, TIER_CHECKSUM  },
    [A_PRSN8]  = { "PRSN8 ",   1, 16u, TIER_NONCRYPTO },
    [A_KNUTH]  = { "KNUTH ",   4,  4u, TIER_NONCRYPTO },
    /* page 1 — classical tiny + non-crypto */
    [A_OAT]    = { "OAT   ",   4,  4u, TIER_NONCRYPTO },
    [A_PJW]    = { "PJW   ",   4,  4u, TIER_NONCRYPTO },
    [A_SDBM]   = { "SDBM  ",   4,  4u, TIER_NONCRYPTO },
    [A_DJB2]   = { "DJB2  ",   4,  8u, TIER_NONCRYPTO },
    [A_FNV1A]  = { "FNV1A ",   4,  2u, TIER_NONCRYPTO },
    [A_MMUR3]  = { "MMUR3 ",   4,  4u, TIER_NONCRYPTO },
    [A_XXH32]  = { "XXH32 ",   4,  2u, TIER_NONCRYPTO },
    [A_MD4]    = { "MD4   ",  16,  2u, TIER_CRYPTO    },
    /* page 2 — cryptographic (light) */
    [A_MD5]    = { "MD5   ",  16,  2u, TIER_CRYPTO    },
    [A_SHA1]   = { "SHA1  ",  20,  2u, TIER_CRYPTO    }
};

/* Direct-call dispatch — no banking needed; all functions live in
 * bank 0/1 alongside main. */
static void call_algo(uint8_t idx) {
    switch (idx) {
        case A_CRC8:    hash_crc8        (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_CRC16:   hash_crc16       (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_CRC32:   hash_crc32       (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_ADL32:   hash_adler32     (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_FLT16:   hash_fletcher16  (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_FLT32:   hash_fletcher32  (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_PRSN8:   hash_pearson     (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_KNUTH:   hash_knuth       (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_OAT:     hash_jenkins_oat (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_PJW:     hash_pjw_elf     (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_SDBM:    hash_sdbm        (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_DJB2:    hash_djb2        (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_FNV1A:   hash_fnv1a32     (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_MMUR3:   hash_murmur3     (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_XXH32:   hash_xxh32       (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_MD4:     hash_md4         (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_MD5:     hash_md5         (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
        case A_SHA1:    hash_sha1        (buffer, (uint16_t)BENCH_BUF_LEN, digest); break;
    }
}
#define NUM_ALGOS ((uint8_t)(sizeof(ALGOS) / sizeof(ALGOS[0])))

/* 18 algos / 8 per page = 3 pages (8 + 8 + 2). */
#define ROWS_PER_PAGE 8u
#define NUM_PAGES     ((uint8_t)((NUM_ALGOS + ROWS_PER_PAGE - 1u) / ROWS_PER_PAGE))

typedef struct {
    uint16_t ms_per;
    uint16_t kbs;
    uint8_t  hash[2];           /* first 2 digest bytes                 */
    uint8_t  fastest_in_tier;   /* 0 / 1 — set after sweep              */
} bench_result;

static bench_result results[NUM_ALGOS];

/* Sort mode: 0 = original category order, 1 = by speed ascending,
 *            2 = by name alphabetical. Cycled with A. */
#define SORT_DEFAULT 0u
#define SORT_SPEED   1u
#define SORT_NAME    2u
#define NUM_SORT_MODES 3u
static uint8_t  sort_mode    = SORT_DEFAULT;
static uint8_t  current_page = 0u;

/* sort_indices[i] = which ALGO/result to render in slot i (0..NUM_ALGOS-1). */
static uint8_t sort_indices[NUM_ALGOS];

/* Total sweep wall time in centiseconds (1/100 s) so we can render
 * "3.42" without doing 32-bit division in print code. */
static uint16_t total_cs = 0u;

/* ---- formatting helpers --------------------------------------------- */
static const char HEX[16] = {
    '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F'
};

static void put_str(const char *s) {
    while (*s) { putchar(*s); s++; }
}

static void put_u_right(uint16_t v, uint8_t width) {
    char buf[7];
    uint8_t len = 0;
    uitoa(v, buf, 10);
    while (buf[len] != '\0') len++;
    while (len < width) { putchar(' '); width--; }
    put_str(buf);
}

static void put_hex_byte(uint8_t b) {
    putchar(HEX[(b >> 4) & 0x0Fu]);
    putchar(HEX[b & 0x0Fu]);
}

/* Pad the rest of the current line (up to col 20) with spaces — used to
 * overwrite stale text when we update a status row in place. */
static void pad_to_eol(uint8_t col_now) {
    while (col_now < 20u) { putchar(' '); col_now++; }
}

/* Strncmp for the by-name sort. We only compare the 6-char names. */
static int8_t name_cmp(const char *a, const char *b) {
    uint8_t i;
    for (i = 0; i < 6u; i++) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return  1;
    }
    return 0;
}

/* ---- timing --------------------------------------------------------- */
#define VBL_US_PER_FRAME 16742UL

static uint16_t frames_elapsed(uint16_t t0, uint16_t t1) {
    return (uint16_t)(t1 - t0);
}

/* ---- status row update --------------------------------------------- */
/* Row 11: scratch row for live progress / final total. Always padded
 * to 20 chars to clobber whatever was there last. */
static void status_running(uint8_t cur, uint8_t total, const char *name) {
    gotoxy(0, 11);
    put_str("running ");
    put_u_right(cur, 2u);
    putchar('/');
    put_u_right(total, 2u);
    putchar(' ');
    put_str(name);           /* name is 6 chars trailing-space */
    pad_to_eol(8u + 2u + 1u + 2u + 1u + 6u);   /* = 20 — exactly fills */
}

static void status_total(uint16_t total_cs_val) {
    gotoxy(0, 11);
    put_str("total ");
    /* Render as "X.XXs" or "XX.XXs" — total_cs is centiseconds. */
    {
        uint16_t whole = total_cs_val / 100u;
        uint16_t frac  = total_cs_val % 100u;
        put_u_right(whole, 2u);
        putchar('.');
        if (frac < 10u) putchar('0');
        put_u_right(frac, 1u);
        putchar('s');
    }
    pad_to_eol(6u + 2u + 1u + 2u + 1u);    /* "total " + "XX.XXs" = 13 */
}

/* ---- compute sort indices ------------------------------------------ */
static void compute_order(void) {
    uint8_t i, j, tmp;
    for (i = 0; i < NUM_ALGOS; i++) sort_indices[i] = i;

    if (sort_mode == SORT_SPEED) {
        /* Bubble sort ascending by ms_per — small N, simple code. */
        for (i = 0; i < (uint8_t)(NUM_ALGOS - 1u); i++) {
            for (j = 0; j < (uint8_t)(NUM_ALGOS - 1u - i); j++) {
                if (results[sort_indices[j]].ms_per >
                    results[sort_indices[j + 1u]].ms_per) {
                    tmp = sort_indices[j];
                    sort_indices[j]     = sort_indices[j + 1u];
                    sort_indices[j + 1u] = tmp;
                }
            }
        }
    } else if (sort_mode == SORT_NAME) {
        for (i = 0; i < (uint8_t)(NUM_ALGOS - 1u); i++) {
            for (j = 0; j < (uint8_t)(NUM_ALGOS - 1u - i); j++) {
                if (name_cmp(ALGOS[sort_indices[j]].name,
                             ALGOS[sort_indices[j + 1u]].name) > 0) {
                    tmp = sort_indices[j];
                    sort_indices[j]     = sort_indices[j + 1u];
                    sort_indices[j + 1u] = tmp;
                }
            }
        }
    }
}

/* ---- compute fastest-per-tier flags --------------------------------- */
static void compute_tier_flags(void) {
    uint8_t  i, t;
    uint16_t best[NUM_TIERS];
    uint8_t  best_idx[NUM_TIERS];

    for (t = 0; t < NUM_TIERS; t++) {
        best[t]     = 0xFFFFu;
        best_idx[t] = 0xFFu;
    }
    for (i = 0; i < NUM_ALGOS; i++) {
        results[i].fastest_in_tier = 0u;
        t = ALGOS[i].tier;
        if (results[i].ms_per < best[t]) {
            best[t]     = results[i].ms_per;
            best_idx[t] = i;
        }
    }
    for (t = 0; t < NUM_TIERS; t++) {
        if (best_idx[t] != 0xFFu) {
            results[best_idx[t]].fastest_in_tier = 1u;
        }
    }
}

/* ---- benchmark sweep ------------------------------------------------ */
static void bench_run(void) {
    uint8_t  a, k, d;
    uint16_t i;
    uint16_t t0, t1;
    uint16_t sweep_start;
    uint32_t total_us, ms_per, kbs;

    /* Workload buffer. */
    for (i = 0; i < BENCH_BUF_LEN; i++) {
        buffer[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);
    }

    sweep_start = sys_time;

    for (a = 0; a < NUM_ALGOS; a++) {
        const bench_algo *alg = &ALGOS[a];

        /* Live progress before each algo — show what's about to run. */
        status_running((uint8_t)(a + 1u), NUM_ALGOS, alg->name);

        for (d = 0; d < HASH_MAX_DIGEST; d++) digest[d] = 0u;

        t0 = sys_time;
        for (k = 0; k < alg->iters; k++) {
            call_algo(a);
        }
        t1 = sys_time;

        total_us = (uint32_t)frames_elapsed(t0, t1) * VBL_US_PER_FRAME;
        ms_per   = (total_us / alg->iters + 500u) / 1000u;
        kbs      = (ms_per > 0u) ? (1024u + (ms_per >> 1u)) / ms_per : 9999u;

        results[a].ms_per          = (uint16_t)ms_per;
        results[a].kbs             = (uint16_t)kbs;
        results[a].hash[0]         = digest[0];
        results[a].hash[1]         = digest[1];
        results[a].fastest_in_tier = 0u;
    }

    /* Total wall time in centiseconds. (sys_time delta) × 16.742 ms,
     * divided by 10 → cs. Use 32-bit intermediate to avoid overflow. */
    {
        uint32_t frames = (uint32_t)frames_elapsed(sweep_start, sys_time);
        uint32_t cs     = (frames * 16742UL + 5000UL) / 10000UL;
        total_cs = (cs > 9999UL) ? 9999u : (uint16_t)cs;
    }

    compute_tier_flags();
    compute_order();
}

/* ---- render --------------------------------------------------------- */
static const char *sort_label(void) {
    if (sort_mode == SORT_SPEED) return "spd";
    if (sort_mode == SORT_NAME)  return "abc";
    return "def";
}

static void render_page(uint8_t page) {
    uint8_t start = (uint8_t)(page * ROWS_PER_PAGE);
    uint8_t end   = (uint8_t)(start + ROWS_PER_PAGE);
    uint8_t i;
    uint8_t algo_idx;

    if (end > NUM_ALGOS) end = NUM_ALGOS;

    cls();

    /* Row 0 — title + page indicator. */
    gotoxy(0, 0);
    put_str("hash-bench-gb  P");
    putchar((char)('1' + page));
    putchar('/');
    putchar((char)('0' + NUM_PAGES));

    /* Row 1 — column header. */
    gotoxy(0, 1);
    put_str("ALGO  HASH   MS K/S");

    /* Rows 2..(2 + end-start - 1) — data. */
    for (i = start; i < end; i++) {
        algo_idx = sort_indices[i];
        gotoxy(0, (uint8_t)(2u + (i - start)));
        put_str(ALGOS[algo_idx].name);
        put_hex_byte(results[algo_idx].hash[0]);
        put_hex_byte(results[algo_idx].hash[1]);
        put_u_right(results[algo_idx].ms_per, 5u);
        put_u_right(results[algo_idx].kbs,    4u);
        putchar(results[algo_idx].fastest_in_tier ? '*' : ' ');
    }

    /* Row 11 — total time (post-sweep). */
    status_total(total_cs);

    /* Row 16 — sort + page hint. */
    gotoxy(0, 16);
    put_str("A=sort:");
    put_str(sort_label());
    put_str("  L/R=page");

    /* Row 17 — re-run hint. */
    gotoxy(0, 17);
    put_str("B=rerun sweep");
}

/* ---- input ---------------------------------------------------------- */
static uint8_t wait_for_action(void) {
    /* Return 1 on B (sweep again), 0 on other. */
    uint8_t prev = joypad();

    for (;;) {
        wait_vbl_done();
        uint8_t cur  = joypad();
        uint8_t down = (uint8_t)(cur & ~prev);
        prev = cur;

        if (down & J_B) return 1u;
        if (down & J_A) {
            sort_mode = (uint8_t)((sort_mode + 1u) % NUM_SORT_MODES);
            compute_order();
            render_page(current_page);
        }
        if (NUM_PAGES > 1u) {
            if (down & J_LEFT) {
                current_page = (uint8_t)((current_page + NUM_PAGES - 1u) % NUM_PAGES);
                render_page(current_page);
            } else if (down & J_RIGHT) {
                current_page = (uint8_t)((current_page + 1u) % NUM_PAGES);
                render_page(current_page);
            }
        }
    }
}

/* ---- entry ---------------------------------------------------------- */
void main(void) {
#ifdef GBC_BUILD
    /* On CGB, the cart header's CGB flag (0x80) makes the boot ROM
     * enter CGB native mode. GBDK's stdio uses palette bank 0 for
     * glyphs, which the CGB boot leaves in an indeterminate state for
     * unknown titles — the result is unreadable / invisible text.
     *
     * cgb_compatibility() configures the BG / OBJ palette banks so the
     * BGP/OBP DMG registers control colour on CGB, replicating the
     * DMG visual but keeping the cart in CGB mode for later upgrades. */
    if (_cpu == CGB_TYPE) cgb_compatibility();
#endif

    DISPLAY_ON;
    SHOW_BKG;

#ifdef GBC_BUILD
    /* Double-speed mode disabled until we can verify it doesn't cause
     * the blank-screen issue on CGB. Re-enable with HBENCH_FAST after
     * confirming the rest of the pipeline renders. */
#  ifdef HBENCH_FAST
    if (_cpu == CGB_TYPE) cpu_fast();
#  endif
#endif

    for (;;) {
        cls();
        gotoxy(0, 0); put_str("hash-bench-gb");
        gotoxy(0, 2); put_str("starting sweep...");
        bench_run();
        current_page = 0u;
        render_page(current_page);
        (void)wait_for_action();
    }
}
