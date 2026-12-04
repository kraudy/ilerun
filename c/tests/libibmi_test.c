/* Standalone CPU-agnostic libibmi.a test & benchmark suite.
 *
 * Links ONLY against build/libibmi.a (zero PowerPC-AS emulator headers or
 * symbols).  Exercises every domain of the shared stateless runtime:
 *   1. ibmi_dec: 64-bit & 128-bit packed arithmetic, shifts, overflow/divzero
 *      traps, zoned <-> packed round-trips, zero heap allocations.
 *   2. ibmi_dt: table-driven conversions, duration addition (DAYS/MONTHS/YEARS,
 *      leap-year clamping), DTZ formatting, invalid date rejection.
 *   3. ibmi_msgq: send/receive (RCVM0100/RCVM0200), *REMOVE | *OLD | *SAME,
 *      remove scopes (*ALL | *NEW | *OLD | *BYKEY), two-queue stateless isolation.
 *   4. IbmiTerminalOps + ibmi_ws_*: custom mock terminal vtable (no script
 *      file!), write/exfmt/readc/chain/update + AID->KA/KY + INDDS + destroy.
 *   5. ibmi_sql_exec_script: CREATE TABLE, INSERT, UPDATE, DELETE in a temp
 *      library directory, reopen via ibmi_store_open, verify persisted rows.
 *   6. ibmi_lib_restore_savf + ibmi_lib_list_objects: restore COMPANY_SYS.savf
 *      and INVOICE.savf, verify wrkobj counts/types/rows, and verify ppcrun
 *      runs MYPGM + NEWEMP + EMPLOYEES against the restored writable directory
 *      with mutations persisting on disk across runs.
 *   7. Speed / RSS / hot-alloc benchmark (ops/s, ns/op, rss_kib, hot_allocs=0).
 */
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../src/ebcdic_tables.h"
#include "ibmi_dec.h"
#include "ibmi_dsp.h"
#include "ibmi_dt.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"

/* ------------------------------------------------------------------ */
/* Linker-wrapped allocation counter for zero-hot-alloc verification  */
/* ------------------------------------------------------------------ */

static size_t g_alloc_calls;

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
    g_alloc_calls++;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    g_alloc_calls++;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
    g_alloc_calls++;
    return __real_realloc(ptr, size);
}

/* ------------------------------------------------------------------ */
/* Test harness helpers                                               */
/* ------------------------------------------------------------------ */

static int g_checks;
static int g_failures;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        return -1; \
    } \
} while (0)

static void ascii_to_ebcdic(const char *src, uint8_t *dst, size_t len)
{
    size_t i, j;
    size_t slen = strlen(src);
    for (i = 0; i < len; i++) {
        uint8_t ch = (i < slen) ? (uint8_t)src[i] : (uint8_t)' ';
        uint8_t eb = 0x40u;
        for (j = 0; j < 256u; j++) {
            if (ibmi_cp037[j] == ch) {
                eb = (uint8_t)j;
                break;
            }
        }
        dst[i] = eb;
    }
}

static void ebcdic_to_ascii(const uint8_t *src, size_t len, char *dst,
                            size_t cap)
{
    size_t i;
    size_t n = (len + 1u < cap) ? len : (cap - 1u);
    for (i = 0; i < n; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        dst[i] = (cp >= 0x20u && cp <= 0x7Eu) ? (char)cp : '?';
    }
    dst[n] = '\0';
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        struct dirent *de;
        if (dir == NULL) {
            return -1;
        }
        while ((de = readdir(dir)) != NULL) {
            char child[1024];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name)
                    >= (int)sizeof(child)) {
                closedir(dir);
                return -1;
            }
            if (rm_rf(child) != 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return rmdir(path);
    }
    return unlink(path);
}

static int run_child_exec(const char *const *argv, int *exit_code_out)
{
    pid_t pid = fork();
    int status = 0;
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        FILE *devnull = fopen("/dev/null", "w");
        if (devnull != NULL) {
            (void)dup2(fileno(devnull), STDOUT_FILENO);
            (void)dup2(fileno(devnull), STDERR_FILENO);
            fclose(devnull);
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (!WIFEXITED(status)) {
        return -1;
    }
    if (exit_code_out != NULL) {
        *exit_code_out = WEXITSTATUS(status);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 1. ibmi_dec tests                                                  */
/* ------------------------------------------------------------------ */

static int test_ibmi_dec(void)
{
    static const struct {
        unsigned digits;
        int want_len;
    } len_rows[] = {
        {0u, -1}, {1u, 1}, {2u, 2}, {5u, 3}, {9u, 5},
        {15u, 8}, {16u, 9}, {31u, 16}, {32u, -1}
    };
    static const struct {
        int64_t val;
        unsigned digits;
    } pack_rows[] = {
        {0, 1}, {9, 1}, {-9, 1}, {12345, 5}, {-12345, 5},
        {999999999LL, 9}, {-999999999LL, 9},
        {999999999999999LL, 15}, {-999999999999999LL, 15}
    };
    static const struct {
        IbmiDecArithOp op;
        int64_t a;
        int64_t b;
        int64_t want;
        IbmiDecStatus want_st;
    } arith_rows[] = {
        {IBMI_DEC_OP_ADD, 123456789LL, 987654321LL, 1111111110LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_ADD, -500LL, 125LL, -375LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_SUB, 1000LL, 2500LL, -1500LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_SUB, -100LL, -400LL, 300LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_MUL, 123456LL, -789LL, -97406784LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_MUL, 0LL, 999999999LL, 0LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_DIV, 987654321LL, 12345LL, 80004LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_DIV, -987654321LL, 12345LL, -80004LL, IBMI_DEC_OK},
        {IBMI_DEC_OP_DIV, 42LL, 0LL, 0LL, IBMI_DEC_ERR_DIVZERO}
    };
    size_t alloc_before = g_alloc_calls;
    size_t i;

    for (i = 0; i < sizeof(len_rows) / sizeof(len_rows[0]); i++) {
        CHECK(ibmi_dec_packed_length(len_rows[i].digits) == len_rows[i].want_len,
              "packed_length(%u) mismatch", len_rows[i].digits);
    }

    for (i = 0; i < sizeof(pack_rows) / sizeof(pack_rows[0]); i++) {
        uint8_t buf[16];
        int64_t out = 0;
        int blen = ibmi_dec_packed_length(pack_rows[i].digits);
        CHECK(ibmi_dec_packed_encode_i64(pack_rows[i].val, pack_rows[i].digits,
                                         buf, (size_t)blen) == 0,
              "packed encode failed for row %zu", i);
        CHECK(ibmi_dec_packed_decode_i64(buf, (size_t)blen,
                                         pack_rows[i].digits, &out) == 0,
              "packed decode failed for row %zu", i);
        CHECK(out == pack_rows[i].val,
              "packed round-trip row %zu got %lld want %lld",
              i, (long long)out, (long long)pack_rows[i].val);
    }

    /* 64-bit packed <-> i64 / u64 / zoned15 round-trips */
    {
        static const int64_t vals64[] = {
            0, 1, -1, 42, -987654321012345LL, 999999999999999LL
        };
        for (i = 0; i < sizeof(vals64) / sizeof(vals64[0]); i++) {
            uint64_t packed = 0;
            int64_t back = 0;
            uint64_t uval = 0;
            int neg = 0;
            uint8_t zoned[15];
            uint64_t hi = 0, lo = 0, packed2 = 0;
            size_t k;

            CHECK(ibmi_dec64_from_i64(vals64[i], &packed) == IBMI_DEC_OK,
                  "dec64_from_i64 failed for %lld", (long long)vals64[i]);
            CHECK(ibmi_dec64_to_i64(packed, &back) == IBMI_DEC_OK
                  && back == vals64[i],
                  "dec64_to_i64 mismatch for %lld", (long long)vals64[i]);
            CHECK(ibmi_dec64_to_u64(packed, &uval, &neg) == IBMI_DEC_OK,
                  "dec64_to_u64 failed");
            CHECK(neg == (vals64[i] < 0), "dec64 sign mismatch");

            CHECK(ibmi_dec64_to_zoned15(packed, zoned) == IBMI_DEC_OK,
                  "dec64_to_zoned15 failed");
            /* Pack zoned[0..14] into 16-byte hi/lo (right-aligned, leading 0xF0) */
            hi = ((uint64_t)0xF0u << 56);
            for (k = 0; k < 7u; k++) {
                hi |= ((uint64_t)zoned[k] << (48u - k * 8u));
            }
            for (k = 0; k < 8u; k++) {
                lo |= ((uint64_t)zoned[7u + k] << (56u - k * 8u));
            }
            CHECK(ibmi_dec_zoned15_to_dec64(hi, lo, &packed2) == IBMI_DEC_OK,
                  "zoned15_to_dec64 failed");
            CHECK(ibmi_dec64_to_i64(packed2, &back) == IBMI_DEC_OK
                  && back == vals64[i],
                  "zoned15 round-trip mismatch: got %lld want %lld",
                  (long long)back, (long long)vals64[i]);
        }
        /* Overflow trap on >15 digits for dec64 */
        {
            uint64_t p = 0;
            CHECK(ibmi_dec64_from_i64(1000000000000000LL, &p)
                      == IBMI_DEC_ERR_OVERFLOW,
                  "dec64 overflow not trapped");
            CHECK(ibmi_dec64_from_u64(1000000000000000ULL, &p)
                      == IBMI_DEC_ERR_OVERFLOW,
                  "dec64 u64 overflow not trapped");
        }
    }

    /* 128-bit arithmetic + divzero */
    for (i = 0; i < sizeof(arith_rows) / sizeof(arith_rows[0]); i++) {
        IbmiDec128 da, db, dr;
        IbmiDecStatus st;
        int64_t out = 0;
        ibmi_dec128_from_i64(arith_rows[i].a, &da);
        ibmi_dec128_from_i64(arith_rows[i].b, &db);
        st = ibmi_dec128_arith(arith_rows[i].op, da, db, &dr);
        CHECK(st == arith_rows[i].want_st,
              "dec128 arith row %zu got %s want %s",
              i, ibmi_dec_status_name(st),
              ibmi_dec_status_name(arith_rows[i].want_st));
        if (st == IBMI_DEC_OK) {
            CHECK(ibmi_dec128_to_i64(dr, &out) == IBMI_DEC_OK
                  && out == arith_rows[i].want,
                  "dec128 arith row %zu value got %lld want %lld",
                  i, (long long)out, (long long)arith_rows[i].want);
        }
    }

    /* 128-bit 31-digit shift, overflow trap, and zoned31 round-trip */
    {
        IbmiDec128 base, big, doubled, shifted_back, zback;
        uint8_t zoned31[31];
        uint8_t zoned32[32];
        int64_t back = 0;

        ibmi_dec128_from_i64(123456789012345LL, &base);
        /* Shift left 10 digits -> 25-digit decimal exceeding int64_t */
        CHECK(ibmi_dec128_shift_digits(base, -10, &big) == IBMI_DEC_OK,
              "dec128 left shift failed");
        CHECK(ibmi_dec128_to_i64(big, &back) == IBMI_DEC_ERR_OVERFLOW,
              "25-digit dec128 should overflow i64");
        CHECK(ibmi_dec128_arith(IBMI_DEC_OP_ADD, big, big, &doubled)
                  == IBMI_DEC_OK,
              "25-digit add failed");
        CHECK(ibmi_dec128_shift_digits(doubled, 10, &shifted_back)
                  == IBMI_DEC_OK,
              "dec128 right shift failed");
        CHECK(ibmi_dec128_to_i64(shifted_back, &back) == IBMI_DEC_OK
              && back == 246913578024690LL,
              "25-digit shift/add/shift mismatch: %lld", (long long)back);

        /* Overflow trap: shift left past 31 digits */
        CHECK(ibmi_dec128_shift_digits(big, -10, &doubled)
                  == IBMI_DEC_ERR_OVERFLOW,
              "35-digit shift overflow not trapped");

        /* Negative 25-digit zoned31 <-> dec128 round-trip */
        ibmi_dec128_from_i64(-987654321098765LL, &base);
        CHECK(ibmi_dec128_shift_digits(base, -10, &big) == IBMI_DEC_OK,
              "negative 25-digit shift failed");
        CHECK(ibmi_dec128_to_zoned31(big, zoned31) == IBMI_DEC_OK,
              "dec128_to_zoned31 failed");
        zoned32[0] = 0xF0u;
        memcpy(zoned32 + 1, zoned31, 31u);
        CHECK(ibmi_dec_zoned31_to_dec128(zoned32, &zback) == IBMI_DEC_OK,
              "zoned31_to_dec128 failed");
        CHECK(zback.hi == big.hi && zback.lo == big.lo,
              "zoned31 round-trip bit mismatch");
    }

    CHECK(g_alloc_calls == alloc_before,
          "ibmi_dec performed %zu heap allocations (expected 0)",
          g_alloc_calls - alloc_before);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 2. ibmi_dt tests                                                   */
/* ------------------------------------------------------------------ */

static int test_ibmi_dt(void)
{
    static const IbmiDtFormat f_iso10 = {1u, 3u, 10u, 0x60u};
    static const IbmiDtFormat f_num8  = {1u, 3u, 8u, 0xFFu};
    static const IbmiDtFormat f_eur10 = {1u, 5u, 10u, 0x4Bu};
    static const IbmiDtFormat f_usa10 = {1u, 1u, 10u, 0x61u};
    static const IbmiDtFormat f_ymd8  = {1u, 0x19u, 8u, 0x60u};
    static const IbmiDtFormat f_ymd6  = {1u, 0x19u, 6u, 0xFFu};
    static const IbmiDtFormat f_dmy8  = {1u, 0x18u, 8u, 0x61u};
    static const IbmiDtFormat f_ts26  = {3u, 9u, 26u, 0x00u};

    static const struct {
        const IbmiDtFormat *in;
        const IbmiDtFormat *out;
        const char *src;
        const char *want;
    } cvt_rows[] = {
        {&f_iso10, &f_iso10, "2024-02-29", "2024-02-29"},
        {&f_iso10, &f_num8,  "2024-02-29", "20240229"},
        {&f_num8,  &f_iso10, "20240229",   "2024-02-29"},
        {&f_iso10, &f_eur10, "2024-02-29", "29.02.2024"},
        {&f_eur10, &f_iso10, "29.02.2024", "2024-02-29"},
        {&f_iso10, &f_usa10, "2024-02-29", "02/29/2024"},
        {&f_usa10, &f_iso10, "02/29/2024", "2024-02-29"},
        {&f_iso10, &f_ymd8,  "2024-02-29", "24-02-29"},
        {&f_ymd8,  &f_iso10, "24-02-29",   "2024-02-29"},
        {&f_iso10, &f_ymd6,  "2024-02-29", "240229"},
        {&f_ymd6,  &f_iso10, "240229",     "2024-02-29"},
        {&f_iso10, &f_dmy8,  "2024-02-29", "29/02/24"}
    };
    static const struct {
        const char *src;
        IbmiDtUnit unit;
        int64_t amount;
        const char *want;
    } add_rows[] = {
        {"2024-02-28", IBMI_DT_UNIT_DAYS,    1,  "2024-02-29"},
        {"2024-02-29", IBMI_DT_UNIT_DAYS,    1,  "2024-03-01"},
        {"2023-02-28", IBMI_DT_UNIT_DAYS,    1,  "2023-03-01"},
        {"2024-01-01", IBMI_DT_UNIT_DAYS,   -1,  "2023-12-31"},
        {"2024-01-31", IBMI_DT_UNIT_MONTHS,  1,  "2024-02-29"},
        {"2023-01-31", IBMI_DT_UNIT_MONTHS,  1,  "2023-02-28"},
        {"2024-03-31", IBMI_DT_UNIT_MONTHS, -1,  "2024-02-29"},
        {"2024-02-29", IBMI_DT_UNIT_YEARS,   1,  "2025-02-28"},
        {"2024-02-29", IBMI_DT_UNIT_YEARS,   4,  "2028-02-29"},
        {"2024-02-29", IBMI_DT_UNIT_YEARS,  -1,  "2023-02-28"}
    };
    static const struct {
        uint32_t out_len;
        uint8_t fmt_code;
        const char *want;
    } dtz_rows[] = {
        {10u, 0xD8u, "2026-11-25"},
        {10u, 0xDBu, "2026-11-25"},
        {10u, 0xD9u, "25.11.2026"},
        {10u, 0xDAu, "11/25/2026"},
        {8u,  0xD8u, "14.35.09"},
        {26u, 0xD8u, "2026-11-25-14.35.09.123456"}
    };
    static const char *const bad_iso_dates[] = {
        "2023-02-29", "2024-13-01", "2024-04-31", "0000-01-01", "2024/01/01"
    };
    size_t alloc_before = g_alloc_calls;
    size_t i;
    char err[128];

    for (i = 0; i < sizeof(cvt_rows) / sizeof(cvt_rows[0]); i++) {
        uint8_t src_eb[32], dst_eb[32];
        char got[32];
        ascii_to_ebcdic(cvt_rows[i].src, src_eb, cvt_rows[i].in->length);
        CHECK(ibmi_dt_convert(cvt_rows[i].in, src_eb, cvt_rows[i].out, dst_eb,
                              err, sizeof(err)) == 0,
              "dt_convert row %zu failed: %s", i, err);
        ebcdic_to_ascii(dst_eb, cvt_rows[i].out->length, got, sizeof(got));
        CHECK(strcmp(got, cvt_rows[i].want) == 0,
              "dt_convert row %zu got '%s' want '%s'", i, got, cvt_rows[i].want);
    }

    for (i = 0; i < sizeof(add_rows) / sizeof(add_rows[0]); i++) {
        uint8_t src_eb[10], dst_eb[10];
        char got[16];
        ascii_to_ebcdic(add_rows[i].src, src_eb, 10u);
        CHECK(ibmi_dt_add_iso10(src_eb, add_rows[i].unit, add_rows[i].amount,
                                dst_eb, err, sizeof(err)) == 0,
              "dt_add row %zu failed: %s", i, err);
        ebcdic_to_ascii(dst_eb, 10u, got, sizeof(got));
        CHECK(strcmp(got, add_rows[i].want) == 0,
              "dt_add row %zu got '%s' want '%s'", i, got, add_rows[i].want);
    }

    for (i = 0; i < sizeof(dtz_rows) / sizeof(dtz_rows[0]); i++) {
        uint8_t out_eb[32];
        char got[32];
        CHECK(ibmi_dt_format_dtz_from_iso_ts("2026-11-25-14.35.09.123456",
                                             dtz_rows[i].out_len,
                                             dtz_rows[i].fmt_code,
                                             out_eb, sizeof(out_eb),
                                             err, sizeof(err)) == 0,
              "dtz row %zu failed: %s", i, err);
        ebcdic_to_ascii(out_eb, dtz_rows[i].out_len, got, sizeof(got));
        CHECK(strcmp(got, dtz_rows[i].want) == 0,
              "dtz row %zu got '%s' want '%s'", i, got, dtz_rows[i].want);
    }

    /* Reject invalid dates and unsupported conversion pairs */
    for (i = 0; i < sizeof(bad_iso_dates) / sizeof(bad_iso_dates[0]); i++) {
        uint8_t src_eb[10], dst_eb[16];
        ascii_to_ebcdic(bad_iso_dates[i], src_eb, 10u);
        CHECK(ibmi_dt_convert(&f_iso10, src_eb, &f_eur10, dst_eb,
                              err, sizeof(err)) != 0,
              "bad date '%s' was not rejected by convert", bad_iso_dates[i]);
        CHECK(ibmi_dt_add_iso10(src_eb, IBMI_DT_UNIT_DAYS, 1, dst_eb,
                                err, sizeof(err)) != 0,
              "bad date '%s' was not rejected by add_iso10", bad_iso_dates[i]);
    }
    {
        uint8_t ts_eb[26], dst_eb[32];
        ascii_to_ebcdic("2026-11-25-14.35.09.123456", ts_eb, 26u);
        CHECK(ibmi_dt_convert(&f_ts26, ts_eb, &f_ts26, dst_eb,
                              err, sizeof(err)) != 0,
              "unsupported timestamp pair was not rejected");
    }

    CHECK(g_alloc_calls == alloc_before,
          "ibmi_dt performed %zu heap allocations (expected 0)",
          g_alloc_calls - alloc_before);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 3. ibmi_msgq tests                                                 */
/* ------------------------------------------------------------------ */

static int test_ibmi_msgq(void)
{
    IbmiMsgQueue q1, q2;
    uint32_t k1 = 0, k2 = 0, k3 = 0, k_other = 0;
    uint8_t payload1[8], payload2[8], buf[256];
    char id_ascii[8];
    int found = 0;
    size_t alloc_before = g_alloc_calls;

    ibmi_msgq_init(&q1);
    ibmi_msgq_init(&q2);
    ascii_to_ebcdic("HELLO1", payload1, 6u);
    ascii_to_ebcdic("DIAG02", payload2, 6u);

    CHECK(ibmi_msgq_send(&q1, "CPF9898", "QCPFMSG", "*LIBL", "*INFO",
                         "*", 0, payload1, 6u, &k1) == 0 && k1 > 0u,
          "send #1 failed");
    CHECK(ibmi_msgq_send(&q1, "CPF9897", "QCPFMSG", "*LIBL", "*DIAG",
                         "*", 0, payload2, 6u, &k2) == 0 && k2 > k1,
          "send #2 failed");
    CHECK(ibmi_msgq_send(&q1, "CPF0001", "QCPFMSG", "*LIBL", "*COMP",
                         "*", 0, payload1, 6u, &k3) == 0 && k3 > k2,
          "send #3 failed");
    CHECK(ibmi_msgq_send(&q1, "BAD0001", "QCPFMSG", "*LIBL", "*BOGUS",
                         "*", 0, payload1, 6u, &k_other) != 0,
          "invalid msg_type was not rejected");

    /* Stateless isolation: q2 receives its own independent message */
    CHECK(ibmi_msgq_send(&q2, "USR0001", "QCPFMSG", "*LIBL", "*INFO",
                         "*", 0, payload2, 6u, &k_other) == 0,
          "send to q2 failed");
    CHECK(q2.count == 1u && q1.count == 3u, "queue isolation broken");

    /* Receive RCVM0100 with *SAME (does not consume or mark old) */
    memset(buf, 0, sizeof(buf));
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_FIRST,
                            0u, IBMI_MSG_ACT_SAME, buf, 128u, &found) == 0
          && found == 1,
          "RCVM0100 *FIRST *SAME failed");
    ebcdic_to_ascii(buf + 12u, 7u, id_ascii, sizeof(id_ascii));
    CHECK(strcmp(id_ascii, "CPF9898") == 0, "RCVM0100 msg_id got '%s'", id_ascii);
    CHECK(read_be32(buf + 21u) == k1, "RCVM0100 key mismatch");

    /* Receive RCVM0200 with *OLD (marks k1 as old, preserves active) */
    memset(buf, 0, sizeof(buf));
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0200, IBMI_MSG_TYPE_FIRST,
                            0u, IBMI_MSG_ACT_OLD, buf, 256u, &found) == 0
          && found == 1,
          "RCVM0200 *FIRST *OLD failed");
    ebcdic_to_ascii(buf + 12u, 7u, id_ascii, sizeof(id_ascii));
    CHECK(strcmp(id_ascii, "CPF9898") == 0, "RCVM0200 msg_id got '%s'", id_ascii);
    CHECK(read_be32(buf + 152u) == 6u, "RCVM0200 data_len mismatch");
    CHECK(memcmp(buf + 176u, payload1, 6u) == 0, "RCVM0200 payload mismatch");

    /* Receive *LAST with *REMOVE (removes k3) */
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_LAST,
                            0u, IBMI_MSG_ACT_REMOVE, buf, 128u, &found) == 0
          && found == 1,
          "RCVM0100 *LAST *REMOVE failed");
    ebcdic_to_ascii(buf + 12u, 7u, id_ascii, sizeof(id_ascii));
    CHECK(strcmp(id_ascii, "CPF0001") == 0, "expected CPF0001, got '%s'", id_ascii);

    /* Remove *OLD removes k1, leaving only k2 (which is still NEW) */
    CHECK(ibmi_msgq_remove(&q1, IBMI_MSG_RMV_OLD, 0u) == 0, "remove *OLD failed");
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_FIRST,
                            0u, IBMI_MSG_ACT_SAME, buf, 128u, &found) == 0
          && found == 1 && read_be32(buf + 21u) == k2,
          "expected k2 remaining after *OLD remove");

    /* Remove *BYKEY removes k2; queue now empty */
    CHECK(ibmi_msgq_remove(&q1, IBMI_MSG_RMV_BYKEY, k2) == 0,
          "remove *BYKEY failed");
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_ANY,
                            0u, IBMI_MSG_ACT_SAME, buf, 128u, &found) == 0
          && found == 0,
          "expected empty q1");

    /* Re-populate q1 to test *NEW and *ALL */
    CHECK(ibmi_msgq_send(&q1, "MSG0001", "QCPFMSG", "*LIBL", "*INFO",
                         "*", 0, payload1, 6u, &k1) == 0, "send #4 failed");
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_FIRST,
                            0u, IBMI_MSG_ACT_OLD, buf, 128u, &found) == 0
          && found == 1, "mark MSG0001 old failed");
    CHECK(ibmi_msgq_send(&q1, "MSG0002", "QCPFMSG", "*LIBL", "*INFO",
                         "*", 0, payload2, 6u, &k2) == 0, "send #5 failed");
    CHECK(ibmi_msgq_remove(&q1, IBMI_MSG_RMV_NEW, 0u) == 0, "remove *NEW failed");
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_LAST,
                            0u, IBMI_MSG_ACT_SAME, buf, 128u, &found) == 0
          && found == 1 && read_be32(buf + 21u) == k1,
          "expected k1 surviving *NEW remove");
    CHECK(ibmi_msgq_remove(&q1, IBMI_MSG_RMV_ALL, 0u) == 0, "remove *ALL failed");
    CHECK(ibmi_msgq_receive(&q1, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_ANY,
                            0u, IBMI_MSG_ACT_SAME, buf, 128u, &found) == 0
          && found == 0, "expected empty q1 after *ALL");

    /* Verify q2 was untouched throughout all q1 mutations */
    CHECK(ibmi_msgq_receive(&q2, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_FIRST,
                            0u, IBMI_MSG_ACT_SAME, buf, 128u, &found) == 0
          && found == 1,
          "q2 lost its message");
    ebcdic_to_ascii(buf + 12u, 7u, id_ascii, sizeof(id_ascii));
    CHECK(strcmp(id_ascii, "USR0001") == 0, "q2 msg_id corrupted: '%s'", id_ascii);

    CHECK(g_alloc_calls == alloc_before,
          "ibmi_msgq performed %zu heap allocations (expected 0)",
          g_alloc_calls - alloc_before);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 4. IbmiTerminalOps + ibmi_ws_* tests (custom mock vtable)          */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned write_calls;
    unsigned exfmt_calls;
    unsigned destroyed;
    int step;
} MockTermCtx;

static int mock_term_on_write(void *ctx, IbmiDspSession *session,
                              const char *format, char *err, size_t err_size)
{
    MockTermCtx *m = (MockTermCtx *)ctx;
    (void)session;
    (void)format;
    (void)err;
    (void)err_size;
    m->write_calls++;
    return IBMI_DSP_OK;
}

static int mock_term_on_exfmt(void *ctx, IbmiDspSession *session,
                              const char *format, char *err, size_t err_size)
{
    MockTermCtx *m = (MockTermCtx *)ctx;
    m->exfmt_calls++;
    if (m->step == 0) {
        /* Step 0: display format, operator enters OPT='5' on SFL01 RRN=2 + Enter */
        m->step++;
        if (ibmi_dsp_write(session, format, 0u, err, err_size) != IBMI_DSP_OK) {
            return IBMI_DSP_ERROR;
        }
        if (ibmi_dsp_set_field(session, "SFL01", "OPT", "5", err, err_size)
                != IBMI_DSP_OK) {
            return IBMI_DSP_ERROR;
        }
        if (ibmi_dsp_input(session, "SFL01", 2u, err, err_size) != IBMI_DSP_OK) {
            return IBMI_DSP_ERROR;
        }
        return ibmi_dsp_exfmt(session, format, "Enter", err, err_size);
    }
    /* Step 1+: operator presses F3 (CA03) */
    m->step++;
    return ibmi_dsp_exfmt(session, format, "F3", err, err_size);
}

static void mock_term_destroy(void *ctx)
{
    MockTermCtx *m = (MockTermCtx *)ctx;
    if (m != NULL) {
        m->destroyed++;
    }
}

static const IbmiTerminalOps mock_term_ops = {
    mock_term_on_write,
    mock_term_on_exfmt,
    mock_term_destroy
};

static void build_synthetic_dspf(IbmiDspFile *df)
{
    IbmiDspFormat *sfl, *ctl;
    memset(df, 0, sizeof(*df));
    snprintf(df->name, sizeof(df->name), "MOCKDSPF");
    df->rows = 24;
    df->cols = 80;
    df->indara = 1;
    df->format_count = 2;

    /* File-level CA03 -> IN03 */
    df->key_count = 1;
    df->keys[0].kind = 'A';
    df->keys[0].key = 3;
    df->keys[0].aid = 0x33u;
    df->keys[0].aid_status = IBMI_DSP_PROVEN;
    df->keys[0].response_indicator = 3;

    /* Format 0: SFL01 (1B OPT + 9B TEXT) */
    sfl = &df->formats[0];
    snprintf(sfl->name, sizeof(sfl->name), "SFL01");
    sfl->is_sfl = 1;
    snprintf(sfl->sflctl_name, sizeof(sfl->sflctl_name), "CTL01");
    sfl->buffer_length = 10u;
    sfl->field_count = 2u;
    snprintf(sfl->fields[0].name, sizeof(sfl->fields[0].name), "OPT");
    sfl->fields[0].usage = IBMI_DSP_USAGE_BOTH;
    sfl->fields[0].entry_kind = IBMI_DSP_ENTRY_FIELD;
    sfl->fields[0].row = 5; sfl->fields[0].col = 2;
    sfl->fields[0].length = 1; sfl->fields[0].buffer_length = 1;
    sfl->fields[0].buffer_offset = 0;
    sfl->fields[0].type = 'A'; sfl->fields[0].buffer_type = 'A';
    snprintf(sfl->fields[1].name, sizeof(sfl->fields[1].name), "TEXT");
    sfl->fields[1].usage = IBMI_DSP_USAGE_OUTPUT;
    sfl->fields[1].entry_kind = IBMI_DSP_ENTRY_FIELD;
    sfl->fields[1].row = 5; sfl->fields[1].col = 5;
    sfl->fields[1].length = 9; sfl->fields[1].buffer_length = 9;
    sfl->fields[1].buffer_offset = 1;
    sfl->fields[1].type = 'A'; sfl->fields[1].buffer_type = 'A';
    sfl->effect_count = 1;
    sfl->effects[0].kind = IBMI_DSP_EFFECT_SFLNXTCHG;
    sfl->effects[0].field_index = -1;
    sfl->effects[0].condition.count = 1;
    sfl->effects[0].condition.indicators[0].number = 55;

    /* Format 1: CTL01 */
    ctl = &df->formats[1];
    snprintf(ctl->name, sizeof(ctl->name), "CTL01");
    ctl->is_sflctl = 1;
    snprintf(ctl->sfl_name, sizeof(ctl->sfl_name), "SFL01");
    ctl->sflsiz = 10;
    ctl->sflpag = 4;
    ctl->effect_count = 3;
    ctl->effects[0].kind = IBMI_DSP_EFFECT_SFLCLR;
    ctl->effects[0].field_index = -1;
    ctl->effects[0].condition.count = 1;
    ctl->effects[0].condition.indicators[0].number = 50;
    ctl->effects[1].kind = IBMI_DSP_EFFECT_SFLDSP;
    ctl->effects[1].field_index = -1;
    ctl->effects[1].condition.count = 1;
    ctl->effects[1].condition.indicators[0].number = 51;
    ctl->effects[2].kind = IBMI_DSP_EFFECT_SFLDSPCTL;
    ctl->effects[2].field_index = -1;
    ctl->effects[2].condition.count = 1;
    ctl->effects[2].condition.indicators[0].number = 52;
}

static int test_ws_terminal(void)
{
    IbmiDspFile *df = ibmi_dsp_file_new();
    IbmiDspSession *sess = NULL;
    MockTermCtx mock;
    uint8_t indds[99], out_indds[99];
    uint8_t row_buf[10], in_buf[10];
    uint8_t aid = 0;
    int ka_ky = -1;
    uint16_t rrn = 0;
    char text[16];
    char err[256];

    CHECK(df != NULL, "ibmi_dsp_file_new failed");
    build_synthetic_dspf(df);
    sess = ibmi_dsp_session_create(df, err, sizeof(err));
    CHECK(sess != NULL, "session_create failed: %s", err);

    /* AID -> KA/KY mapping table check */
    CHECK(ibmi_ws_aid_to_kaky(0x31u) == 0, "F1 -> KA(0) mismatch");
    CHECK(ibmi_ws_aid_to_kaky(0x33u) == 2, "F3 -> KC(2) mismatch");
    CHECK(ibmi_ws_aid_to_kaky(0x3Cu) == 11, "F12 -> KL(11) mismatch");
    CHECK(ibmi_ws_aid_to_kaky(0xB1u) == 12, "F13 -> KM(12) mismatch");
    CHECK(ibmi_ws_aid_to_kaky(0xBCu) == 23, "F24 -> KY(23) mismatch");
    CHECK(ibmi_ws_aid_to_kaky(0xF1u) == -1, "Enter should not map to KA..KY");

    /* Plug custom mock terminal */
    memset(&mock, 0, sizeof(mock));
    ibmi_dsp_session_set_terminal(sess, &mock_term_ops, &mock);

    /* SFLCLR via CTL01 (IN50='1') */
    memset(indds, 0xF0, sizeof(indds));
    indds[49] = 0xF1u;
    CHECK(ibmi_ws_write_buf(sess, "CTL01", 0u, indds, NULL, 0u,
                            err, sizeof(err)) == IBMI_DSP_OK,
          "SFLCLR write failed: %s", err);
    CHECK(mock.write_calls == 1u, "mock on_write not invoked on CTL01");

    /* Write 2 subfile rows */
    memset(indds, 0xF0, sizeof(indds));
    ascii_to_ebcdic(" ALPHA    ", row_buf, 10u);
    CHECK(ibmi_ws_write_buf(sess, "SFL01", 1u, indds, row_buf, 10u,
                            err, sizeof(err)) == IBMI_DSP_OK,
          "SFL write row 1 failed: %s", err);
    ascii_to_ebcdic(" BETA     ", row_buf, 10u);
    CHECK(ibmi_ws_write_buf(sess, "SFL01", 2u, indds, row_buf, 10u,
                            err, sizeof(err)) == IBMI_DSP_OK,
          "SFL write row 2 failed: %s", err);

    /* EXFMT CTL01 (IN51='1', IN52='1') -> mock enters OPT='5' on RRN=2 + Enter */
    indds[50] = 0xF1u;
    indds[51] = 0xF1u;
    memset(out_indds, 0xF0, sizeof(out_indds));
    CHECK(ibmi_ws_exfmt_buf(sess, "CTL01", indds, NULL, 0u,
                            &aid, out_indds, NULL, 0u, &ka_ky,
                            err, sizeof(err)) == IBMI_DSP_OK,
          "EXFMT #1 failed: %s", err);
    CHECK(mock.exfmt_calls == 1u && aid == 0xF1u && ka_ky == -1,
          "EXFMT #1 aid=0x%02x ka_ky=%d", (unsigned)aid, ka_ky);

    /* READC returns RRN=2 with OPT='5', then EOF */
    CHECK(ibmi_ws_readc_buf(sess, "SFL01", &rrn, out_indds, in_buf, sizeof(in_buf),
                            err, sizeof(err)) == IBMI_DSP_OK,
          "READC #1 failed: %s", err);
    ebcdic_to_ascii(in_buf, 10u, text, sizeof(text));
    CHECK(rrn == 2u && text[0] == '5' && strncmp(text + 1, "BETA", 4u) == 0,
          "READC #1 rrn=%u buf='%s'", (unsigned)rrn, text);
    CHECK(ibmi_ws_readc_buf(sess, "SFL01", &rrn, out_indds, in_buf, sizeof(in_buf),
                            err, sizeof(err)) == IBMI_DSP_EOF,
          "READC #2 expected EOF");

    /* CHAIN RRN=1 hits ALPHA, CHAIN RRN=99 returns EOF */
    CHECK(ibmi_ws_chain_buf(sess, "SFL01", 1u, out_indds, in_buf, sizeof(in_buf),
                            err, sizeof(err)) == IBMI_DSP_OK,
          "CHAIN RRN=1 failed: %s", err);
    ebcdic_to_ascii(in_buf, 10u, text, sizeof(text));
    CHECK(strncmp(text + 1, "ALPHA", 5u) == 0, "CHAIN RRN=1 got '%s'", text);
    CHECK(ibmi_ws_chain_buf(sess, "SFL01", 99u, out_indds, in_buf, sizeof(in_buf),
                            err, sizeof(err)) == IBMI_DSP_EOF,
          "CHAIN RRN=99 expected EOF");

    /* UPDATE RRN=1 with SFLNXTCHG (IN55='1') */
    memset(indds, 0xF0, sizeof(indds));
    indds[54] = 0xF1u;
    ascii_to_ebcdic("2UPDATED  ", row_buf, 10u);
    CHECK(ibmi_ws_update_buf(sess, "SFL01", 1u, indds, row_buf, 10u,
                             err, sizeof(err)) == IBMI_DSP_OK,
          "UPDATE RRN=1 failed: %s", err);

    /* Second EXFMT -> mock sends F3 (AID 0x33 -> ka_ky=2, IN03='1') */
    memset(indds, 0xF0, sizeof(indds));
    indds[50] = 0xF1u;
    indds[51] = 0xF1u;
    memset(out_indds, 0xF0, sizeof(out_indds));
    CHECK(ibmi_ws_exfmt_buf(sess, "CTL01", indds, NULL, 0u,
                            &aid, out_indds, NULL, 0u, &ka_ky,
                            err, sizeof(err)) == IBMI_DSP_OK,
          "EXFMT #2 failed: %s", err);
    CHECK(aid == 0x33u && ka_ky == 2 && out_indds[2] == 0xF1u,
          "EXFMT #2 F3 check failed (aid=0x%02x ka_ky=%d IN03=0x%02x)",
          (unsigned)aid, ka_ky, (unsigned)out_indds[2]);

    /* Detach terminal -> destroy() called and EXFMT fails closed */
    ibmi_dsp_session_set_terminal(sess, NULL, NULL);
    CHECK(mock.destroyed == 1u, "mock destroy not called on detach");
    CHECK(ibmi_ws_exfmt_buf(sess, "CTL01", indds, NULL, 0u,
                            &aid, out_indds, NULL, 0u, &ka_ky,
                            err, sizeof(err)) == IBMI_DSP_ERROR,
          "EXFMT without terminal must fail closed");
    CHECK(strstr(err, "no terminal") != NULL,
          "unexpected fail-closed message: '%s'", err);

    ibmi_dsp_session_destroy(sess);
    ibmi_dsp_file_free(df);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 5. ibmi_sql_exec_script tests                                      */
/* ------------------------------------------------------------------ */

static int test_sql_exec_script(const char *tmp_root)
{
    char lib_dir[512];
    char table_dir[600];
    char err[256];
    size_t stmts = 0;
    IbmiStore *store = NULL;
    const IbmiStoreLayout *lay = NULL;
    uint8_t rec[256];
    int64_t id_val = 0, price_val = 0, qty_val = 0;
    char code[32], name[64];
    int seen = 0;

    static const char script[] =
        "-- Standalone libibmi SQL DDL/DML test\n"
        "CREATE TABLE ITEMS (\n"
        "  ID INTEGER PRIMARY KEY,\n"
        "  CODE CHAR(6),\n"
        "  NAME VARCHAR(20),\n"
        "  PRICE DECIMAL(9, 2),\n"
        "  QTY SMALLINT,\n"
        "  CREATED DATE\n"
        ");\n"
        "INSERT INTO ITEMS (ID, CODE, NAME, PRICE, QTY, CREATED) "
        "VALUES (1, 'A001', 'WIDGET', 19.95, 5, '2026-11-25');\n"
        "INSERT INTO ITEMS (ID, CODE, NAME, PRICE, QTY, CREATED) "
        "VALUES (2, 'B002', 'GADGET', 49.50, 2, '2026-11-25');\n"
        "INSERT INTO ITEMS (ID, CODE, NAME, PRICE, QTY, CREATED) "
        "VALUES (3, 'C003', 'OBSOLETE', 1.00, 1, '2026-01-01');\n"
        "UPDATE ITEMS SET PRICE = 123.45, QTY = 9 WHERE ID = 2;\n"
        "DELETE FROM ITEMS WHERE ID = 3;\n";

    snprintf(lib_dir, sizeof(lib_dir), "%s/sql_lib", tmp_root);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir sql_lib failed");

    CHECK(ibmi_sql_exec_script(lib_dir, script, &stmts, err, sizeof(err)) == 0,
          "ibmi_sql_exec_script failed: %s", err);
    CHECK(stmts == 6u, "expected 6 SQL statements executed, got %zu", stmts);

    /* Reopen persisted IbmiStore and verify rows */
    snprintf(table_dir, sizeof(table_dir), "%s/ITEMS", lib_dir);
    CHECK(ibmi_store_open(table_dir, IBMI_STORE_INPUT, &store,
                          err, sizeof(err)) == IBMI_STORE_OK,
          "reopen ITEMS failed: %s", err);
    lay = ibmi_store_layout(store);
    CHECK(lay != NULL && lay->field_count == 6u && lay->key_count == 1u,
          "unexpected ITEMS layout");

    while (ibmi_store_read(store, rec, lay->record_length, NULL)
               == IBMI_STORE_OK) {
        CHECK(ibmi_sql_decode_store_field_num(rec, lay->record_length,
                                              &lay->fields[0], &id_val) == 0,
              "decode ID failed");
        CHECK(ibmi_sql_decode_store_field_str(rec, lay->record_length,
                                              &lay->fields[1], code,
                                              sizeof(code)) == 0,
              "decode CODE failed");
        CHECK(ibmi_sql_decode_store_field_str(rec, lay->record_length,
                                              &lay->fields[2], name,
                                              sizeof(name)) == 0,
              "decode NAME failed");
        CHECK(ibmi_sql_decode_store_field_num(rec, lay->record_length,
                                              &lay->fields[3], &price_val) == 0,
              "decode PRICE failed");
        CHECK(ibmi_sql_decode_store_field_num(rec, lay->record_length,
                                              &lay->fields[4], &qty_val) == 0,
              "decode QTY failed");
        if (id_val == 1) {
            CHECK(strcmp(code, "A001") == 0 && strcmp(name, "WIDGET") == 0
                  && price_val == 1995 && qty_val == 5,
                  "row 1 mismatch: code=%s name=%s price=%lld qty=%lld",
                  code, name, (long long)price_val, (long long)qty_val);
        } else if (id_val == 2) {
            CHECK(strcmp(code, "B002") == 0 && strcmp(name, "GADGET") == 0
                  && price_val == 12345 && qty_val == 9,
                  "row 2 mismatch: code=%s name=%s price=%lld qty=%lld",
                  code, name, (long long)price_val, (long long)qty_val);
        } else {
            CHECK(0, "unexpected surviving ID %lld", (long long)id_val);
        }
        seen++;
    }
    ibmi_store_close(store);
    CHECK(seen == 2, "expected 2 surviving rows, got %d", seen);

    /* Negative: malformed SQL and unknown table must fail closed */
    CHECK(ibmi_sql_exec_script(lib_dir, "DROP TABLE ITEMS;", &stmts,
                               err, sizeof(err)) != 0,
          "unsupported SQL was not rejected");
    CHECK(ibmi_sql_exec_script(lib_dir, "DELETE FROM NO_SUCH_TBL;", &stmts,
                               err, sizeof(err)) != 0,
          "unknown table was not rejected");
    return 0;
}

/* ------------------------------------------------------------------ */
/* 6. ibmi_lib_restore_savf + wrkobj + persistent ppcrun E2E          */
/* ------------------------------------------------------------------ */

static const IbmiObjInfo *find_obj_info(const IbmiObjInfo *list, size_t n,
                                        const char *name, IbmiObjKind kind)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (strcmp(list[i].name, name) == 0 && list[i].kind == kind) {
            return &list[i];
        }
    }
    return NULL;
}

static int test_local_lib_restore_and_persist(const char *root,
                                              const char *ppcrun_bin,
                                              const char *tmp_root)
{
    char csys_savf[512], inv_savf[512];
    char csys_dir[512], inv_dir[512];
    char lib_arg[600], script_arg[600], emps_script_arg[600];
    char emp_store_path[600];
    char err[256];
    IbmiRestoreReport rep;
    IbmiObjInfo objs[64];
    size_t count = 0;
    const IbmiObjInfo *emp;
    int rc = 0;

    snprintf(csys_savf, sizeof(csys_savf),
             "%s/objects/company_system/COMPANY_SYS.savf", root);
    snprintf(inv_savf, sizeof(inv_savf),
             "%s/objects/invoice/INVOICE.savf", root);
    if (access(csys_savf, R_OK) != 0 || access(inv_savf, R_OK) != 0) {
        printf("libibmi-test: [skip: external PUB400 SAVF fixtures not mounted; set IBMI_CORPUS_DIR]\n");
        return 0;
    }
    snprintf(csys_dir, sizeof(csys_dir), "%s/company_lib", tmp_root);
    snprintf(inv_dir, sizeof(inv_dir), "%s/invoice_lib", tmp_root);

    /* Restore COMPANY_SYS.savf */
    memset(&rep, 0, sizeof(rep));
    CHECK(ibmi_lib_restore_savf(csys_savf, csys_dir, &rep,
                                err, sizeof(err)) == 0,
          "restore COMPANY_SYS failed: %s", err);
    CHECK(rep.pgms == 4u && rep.srvpgms == 1u && rep.pfs == 2u
          && rep.lfs == 0u && rep.dspfs == 3u && rep.dtaaras == 0u
          && rep.total_rows == 7u,
          "COMPANY_SYS restore counts unexpected");

    /* Verify WRKOBJ on restored COMPANY_SYS directory */
    CHECK(ibmi_lib_list_objects(csys_dir, objs, 64u, &count,
                                err, sizeof(err)) == 0,
          "wrkobj company_lib failed: %s", err);
    CHECK(count == 10u, "COMPANY_SYS expected 10 objects, got %zu", count);
    emp = find_obj_info(objs, count, "EMPLOYEE", IBMI_OBJ_FILE_PF);
    CHECK(emp != NULL && emp->record_count == 4u,
          "EMPLOYEE expected 4 rows after restore");
    CHECK(find_obj_info(objs, count, "MYPGM", IBMI_OBJ_PGM) != NULL,
          "MYPGM missing from restored dir");
    CHECK(find_obj_info(objs, count, "EMPDET", IBMI_OBJ_SRVPGM) != NULL,
          "EMPDET missing from restored dir");
    CHECK(find_obj_info(objs, count, "NEMP", IBMI_OBJ_FILE_DSPF) != NULL,
          "NEMP DSPF missing from restored dir");

    /* Restore INVOICE.savf */
    memset(&rep, 0, sizeof(rep));
    CHECK(ibmi_lib_restore_savf(inv_savf, inv_dir, &rep,
                                err, sizeof(err)) == 0,
          "restore INVOICE failed: %s", err);
    CHECK(rep.pgms == 6u && rep.srvpgms == 1u && rep.pfs == 6u
          && rep.lfs == 0u && rep.dspfs == 5u && rep.dtaaras == 0u
          && rep.total_rows == 45u,
          "INVOICE restore counts unexpected");
    CHECK(ibmi_lib_list_objects(inv_dir, objs, 64u, &count,
                                err, sizeof(err)) == 0 && count == 18u,
          "INVOICE wrkobj expected 18 objects, got %zu", count);

    /* Run ppcrun against restored writable COMPANY directory:
     *   1) MYPGM runs cleanly (exit 0)
     *   2) NEWEMP inserts employee 000150 (ADA LOVELACE) and commits to disk
     *   3) Re-inspecting EMPLOYEE store on disk proves 5 rows persisted
     *   4) Second ppcrun process (EMPLOYEES) reads the persisted 5th row */
    if (ppcrun_bin != NULL && ppcrun_bin[0] != '\0') {
        snprintf(lib_arg, sizeof(lib_arg), "COMPANY=%s", csys_dir);
        {
            const char *argv_mypgm[] = {
                ppcrun_bin, "--lib", lib_arg, "--pgm", "MYPGM", NULL
            };
            CHECK(run_child_exec(argv_mypgm, &rc) == 0 && rc == 0,
                  "ppcrun MYPGM on restored dir failed (rc=%d)", rc);
        }

        snprintf(script_arg, sizeof(script_arg),
                 "NEMP=%s/c/tests/dspf/company-newemp-create.script", root);
        {
            const char *argv_newemp[] = {
                ppcrun_bin, "--lib", lib_arg, "--pgm", "NEWEMP",
                "--pep-arg", "c1f0f0", "--dspf-script", script_arg, NULL
            };
            CHECK(run_child_exec(argv_newemp, &rc) == 0 && rc == 0,
                  "ppcrun NEWEMP on restored dir failed (rc=%d)", rc);
        }

        /* Verify mutation persisted on disk via wrkobj + ibmi_store_open */
        CHECK(ibmi_lib_list_objects(csys_dir, objs, 64u, &count,
                                    err, sizeof(err)) == 0,
              "wrkobj after NEWEMP failed: %s", err);
        emp = find_obj_info(objs, count, "EMPLOYEE", IBMI_OBJ_FILE_PF);
        CHECK(emp != NULL && emp->record_count == 5u,
              "EMPLOYEE expected 5 persisted rows after NEWEMP, got %llu",
              emp ? (unsigned long long)emp->record_count : 0ULL);

        {
            IbmiStore *s = NULL;
            const IbmiStoreLayout *lay;
            uint8_t rec[256];
            int found_ada = 0;
            snprintf(emp_store_path, sizeof(emp_store_path),
                     "%s/EMPLOYEE", csys_dir);
            CHECK(ibmi_store_open(emp_store_path, IBMI_STORE_INPUT, &s,
                                  err, sizeof(err)) == IBMI_STORE_OK,
                  "reopen EMPLOYEE failed: %s", err);
            lay = ibmi_store_layout(s);
            while (ibmi_store_read(s, rec, lay->record_length, NULL)
                       == IBMI_STORE_OK) {
                char row_txt[256];
                ebcdic_to_ascii(rec, lay->record_length, row_txt, sizeof(row_txt));
                if (strstr(row_txt, "LOVELACE") != NULL) {
                    found_ada = 1;
                }
            }
            ibmi_store_close(s);
            CHECK(found_ada == 1, "persisted LOVELACE row not found on disk");
        }

        /* Second run reads persisted mutation across processes */
        snprintf(emps_script_arg, sizeof(emps_script_arg),
                 "EMPS=%s/c/tests/dspf/company-emps-dsply.script", root);
        {
            const char *argv_emps[] = {
                ppcrun_bin, "--lib", lib_arg, "--pgm", "EMPLOYEES",
                "--pep-arg", "c1f0f0", "--dspf-script", emps_script_arg, NULL
            };
            CHECK(run_child_exec(argv_emps, &rc) == 0 && rc == 0,
                  "second ppcrun EMPLOYEES on restored dir failed (rc=%d)", rc);
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 7. Hot-path speed / RSS / zero-alloc benchmark                     */
/* ------------------------------------------------------------------ */

static int run_benchmark(void)
{
    static const IbmiDtFormat f_iso10 = {1u, 3u, 10u, 0x60u};
    static const IbmiDtFormat f_eur10 = {1u, 5u, 10u, 0x4Bu};
    const size_t iters = 20000u;
    const size_t ops_per_iter = 5u;
    IbmiDec128 a, b, res;
    IbmiMsgQueue q;
    IbmiDspFile *df = ibmi_dsp_file_new();
    IbmiDspSession *sess = NULL;
    uint8_t date_in[10], date_out[10], eur_out[10];
    uint8_t msg_data[8], msg_buf[128], row_buf[10], in_buf[10], indds[99];
    struct timespec t0, t1;
    struct rusage ru;
    size_t i, alloc_before, hot_allocs;
    double elapsed_ns, ns_per_op, ops_per_sec;
    uint64_t sink = 0;
    char err[128];

    CHECK(df != NULL, "bench dspf alloc failed");
    build_synthetic_dspf(df);
    sess = ibmi_dsp_session_create(df, err, sizeof(err));
    CHECK(sess != NULL, "bench session_create failed");
    memset(indds, 0xF0, sizeof(indds));
    ascii_to_ebcdic(" BENCHROW ", row_buf, 10u);
    CHECK(ibmi_ws_write_buf(sess, "SFL01", 1u, indds, row_buf, 10u,
                            err, sizeof(err)) == IBMI_DSP_OK,
          "bench seed SFL row failed");

    ibmi_dec128_from_i64(123456789012LL, &a);
    ibmi_dec128_from_i64(987654321LL, &b);
    ascii_to_ebcdic("2026-11-25", date_in, 10u);
    ascii_to_ebcdic("BENCH0", msg_data, 6u);
    ibmi_msgq_init(&q);

    alloc_before = g_alloc_calls;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < iters; i++) {
        uint32_t key = 0;
        int found = 0;
        if (ibmi_dec128_arith(IBMI_DEC_OP_ADD, a, b, &res) != IBMI_DEC_OK) {
            return -1;
        }
        if (ibmi_dt_convert(&f_iso10, date_in, &f_eur10, eur_out,
                            err, sizeof(err)) != 0) {
            return -1;
        }
        if (ibmi_dt_add_iso10(date_in, IBMI_DT_UNIT_DAYS, 15, date_out,
                              err, sizeof(err)) != 0) {
            return -1;
        }
        if (ibmi_msgq_send(&q, "CPF9898", "QCPFMSG", "*LIBL", "*INFO",
                           "*", 0, msg_data, 6u, &key) != 0
                || ibmi_msgq_receive(&q, IBMI_MSG_FMT_RCVM0100,
                                     IBMI_MSG_TYPE_FIRST, 0u,
                                     IBMI_MSG_ACT_REMOVE, msg_buf,
                                     sizeof(msg_buf), &found) != 0
                || !found) {
            return -1;
        }
        if (ibmi_ws_chain_buf(sess, "SFL01", 1u, indds, in_buf, sizeof(in_buf),
                              err, sizeof(err)) != IBMI_DSP_OK) {
            return -1;
        }
        sink ^= res.lo ^ eur_out[0] ^ date_out[9] ^ msg_buf[0] ^ in_buf[1];
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    hot_allocs = g_alloc_calls - alloc_before;

    ibmi_dsp_session_destroy(sess);
    ibmi_dsp_file_free(df);

    elapsed_ns = (double)(t1.tv_sec - t0.tv_sec) * 1e9
               + (double)(t1.tv_nsec - t0.tv_nsec);
    ns_per_op = elapsed_ns / (double)(iters * ops_per_iter);
    ops_per_sec = (ns_per_op > 0.0) ? (1e9 / ns_per_op) : 0.0;
    memset(&ru, 0, sizeof(ru));
    (void)getrusage(RUSAGE_SELF, &ru);

    printf("libibmi-bench: ops=%zu wall_ms=%.2f ns/op=%.1f ops/s=%.0f "
           "rss_kib=%ld hot_allocs=%zu sink=0x%llx\n",
           iters * ops_per_iter, elapsed_ns / 1e6, ns_per_op, ops_per_sec,
           ru.ru_maxrss, hot_allocs, (unsigned long long)sink);

    CHECK(hot_allocs == 0u,
          "benchmark hot loop performed %zu heap allocations (expected 0)",
          hot_allocs);
    return 0;
}

int main(int argc, char **argv)
{
    const char *root = "..";
    const char *ppcrun_bin = "build/ppcrun";
    char tmp_tmpl[] = "/tmp/libibmi-test-XXXXXX";
    char *tmp_root = NULL;
    int i, rc = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            ppcrun_bin = argv[++i];
        } else {
            fprintf(stderr, "usage: %s [--root DIR] [--ppcrun BIN]\n", argv[0]);
            return 2;
        }
    }

    tmp_root = mkdtemp(tmp_tmpl);
    if (tmp_root == NULL) {
        perror("mkdtemp");
        return 1;
    }

    if (test_ibmi_dec() != 0) rc = 1;
    if (rc == 0 && test_ibmi_dt() != 0) rc = 1;
    if (rc == 0 && test_ibmi_msgq() != 0) rc = 1;
    if (rc == 0 && test_ws_terminal() != 0) rc = 1;
    if (rc == 0 && test_sql_exec_script(tmp_root) != 0) rc = 1;
    if (rc == 0 && test_local_lib_restore_and_persist(root, ppcrun_bin,
                                                      tmp_root) != 0) rc = 1;
    if (rc == 0 && run_benchmark() != 0) rc = 1;

    (void)rm_rf(tmp_root);

    if (rc == 0 && g_failures == 0) {
        printf("libibmi-test: PASS (%d checks, 0 failures)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "libibmi-test: FAIL (%d checks, %d failures)\n",
            g_checks, g_failures);
    return 1;
}
