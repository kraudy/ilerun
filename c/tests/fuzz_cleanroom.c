/* Pure MIT Clean-Room Standalone Parser & Translator Fuzz Suite (CI Gate).
 *
 * Exercises untrusted-input boundaries with zero external files:
 *   1. ibmi_obj_parse()            (IBM i *PGM and *SRVPGM binary object parser)
 *   2. ibmi_savf_parse() / find /  (528-byte SAVF container, *FILE DSPF, *DTAARA)
 *      ibmi_savf_parse_dspf_bytes() / ibmi_dtaara_parse()
 *   3. ibmi_dds_parse()            (PF/LF DDS parser on mutated source files)
 *   4. ibmi_pg_translate_select_sql_ex() & ibmi_pg_translate_dml_sql_ex()
 *      (DB2-for-i -> PostgreSQL SQL translator + catalog-guard invariants)
 *
 * Deterministic xorshift64* PRNG ensures reproducible CI runs under both
 * native -O2 and ASan/UBSan/LSan (`make -C c fuzz-cleanroom fuzz-cleanroom-leak`).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_obj.h"
#include "ibmi_savf.h"
#include "ibmi_savf_dspf.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    uint64_t state;
} FuzzRng;

static uint64_t rng_next(FuzzRng *r)
{
    uint64_t x = r->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->state = x;
    return x * 2685821657736338717ULL;
}

static size_t rng_range(FuzzRng *r, size_t lo, size_t hi)
{
    if (hi <= lo) return lo;
    return lo + (size_t)(rng_next(r) % (uint64_t)(hi - lo + 1u));
}

static void fill_random_bytes(FuzzRng *r, uint8_t *buf, size_t len)
{
    size_t i = 0u;
    while (i + 8u <= len) {
        uint64_t v = rng_next(r);
        memcpy(buf + i, &v, 8u);
        i += 8u;
    }
    while (i < len) {
        buf[i++] = (uint8_t)(rng_next(r) & 0xFFu);
    }
}

static void mutate_bytes(FuzzRng *r, uint8_t *buf, size_t len, size_t flips)
{
    size_t k;
    if (len == 0u) return;
    for (k = 0u; k < flips; k++) {
        size_t pos = rng_range(r, 0u, len - 1u);
        unsigned mode = (unsigned)(rng_next(r) & 7u);
        if (mode == 0u) buf[pos] ^= (uint8_t)(1u << (rng_next(r) & 7u));
        else if (mode == 1u) buf[pos] = 0x00u;
        else if (mode == 2u) buf[pos] = 0xFFu;
        else if (mode == 3u) buf[pos] = 0x7Fu;
        else if (mode == 4u) buf[pos] = 0x80u;
        else buf[pos] = (uint8_t)(rng_next(r) & 0xFFu);
    }
}

/* 1. Fuzz ibmi_obj_parse() across crafted + mutated + truncated buffers. */
static size_t fuzz_obj_parser(FuzzRng *r, size_t iters)
{
    uint8_t *buf = (uint8_t *)malloc(8192u);
    size_t i;
    char err[IBMI_ERR_MAX];

    if (buf == NULL) {
        fprintf(stderr, "fuzz_cleanroom: OOM allocating obj buffer\n");
        exit(1);
    }

    for (i = 0u; i < iters; i++) {
        IbmiObj obj;
        size_t len;
        memset(&obj, 0, sizeof(obj));
        err[0] = '\0';

        if (i < 32u) {
            /* Boundary tiny sizes: 0..31 bytes */
            len = i;
            fill_random_bytes(r, buf, len);
        } else if (i % 3u == 0u) {
            /* Synthetic object-like header with crafted page-directory fields */
            len = rng_range(r, 64u, 4096u);
            memset(buf, 0, len);
            buf[0x22] = (i % 2u == 0u) ? 0x02u : 0x02u;
            buf[0x23] = (i % 4u == 0u) ? 0x01u : 0x03u;
            /* Plant huge/boundary counts & offsets in header area */
            mutate_bytes(r, buf, len < 256u ? len : 256u, rng_range(r, 4u, 64u));
            if (len > 256u) {
                mutate_bytes(r, buf + 256u, len - 256u, rng_range(r, 2u, 32u));
            }
        } else {
            /* Pure hostile random bytes */
            len = rng_range(r, 1u, 8192u);
            fill_random_bytes(r, buf, len);
        }

        if (ibmi_obj_parse(buf, len, &obj, err, sizeof(err)) == 0) {
            /* Exercise accessor helpers on any buffer that happened to parse. */
            int64_t off = 0;
            (void)ibmi_obj_file_offset(&obj, (IbmiAddr){ 0u }, &off);
        }
        ibmi_obj_free(&obj);
    }

    free(buf);
    return iters;
}

/* 2. Fuzz ibmi_savf_parse() + ibmi_savf_parse_dspf_bytes() + ibmi_dtaara_parse(). */
static size_t fuzz_savf_and_items(FuzzRng *r, size_t iters)
{
    uint8_t *buf = (uint8_t *)malloc(528u * 16u);
    size_t i;
    char err[IBMI_ERR_MAX];

    if (buf == NULL) {
        fprintf(stderr, "fuzz_cleanroom: OOM allocating savf buffer\n");
        exit(1);
    }

    for (i = 0u; i < iters; i++) {
        IbmiSavf savf;
        IbmiDspFile dspf;
        IbmiDtaara dtaara;
        size_t len;

        memset(&savf, 0, sizeof(savf));
        memset(&dspf, 0, sizeof(dspf));
        memset(&dtaara, 0, sizeof(dtaara));
        err[0] = '\0';

        if (i < 16u) {
            len = i;
            fill_random_bytes(r, buf, len);
        } else if (i % 2u == 0u) {
            /* Sector-aligned (multiple of 528 bytes) mutated SAVF frames */
            size_t nsec = rng_range(r, 1u, 12u);
            size_t s;
            len = nsec * 528u;
            memset(buf, 0, len);
            for (s = 0u; s < nsec; s++) {
                /* Write plausible big-endian sector trailer bytes then mutate */
                buf[s * 528u + 524u] = (uint8_t)((s >> 8) & 0xFFu);
                buf[s * 528u + 525u] = (uint8_t)(s & 0xFFu);
            }
            mutate_bytes(r, buf, len, rng_range(r, 8u, 128u));
        } else {
            len = rng_range(r, 1u, 528u * 8u);
            fill_random_bytes(r, buf, len);
        }

        if (ibmi_savf_parse(buf, len, &savf, err, sizeof(err)) == 0) {
            const uint8_t *view = NULL;
            size_t vlen = 0u;
            (void)ibmi_savf_find_item(&savf, "FUZZ:PGM", NULL, &view, &vlen,
                                      err, sizeof(err));
        }
        ibmi_savf_free(&savf);

        /* Direct DSPF & DTAARA binary parsers on hostile buffers */
        (void)ibmi_savf_parse_dspf_bytes("FUZZDSPF", buf, len, &dspf,
                                         err, sizeof(err));
        (void)ibmi_dtaara_parse(buf, len, &dtaara, err, sizeof(err));
    }

    free(buf);
    return iters;
}

/* 3. Fuzz ibmi_dds_parse() with mutated PF/LF DDS text streams. */
static size_t fuzz_dds_parser(FuzzRng *r, size_t iters)
{
    static const char *const seeds[] = {
        "     A                                      UNIQUE\n"
        "     A          R REC1\n"
        "     A            ID             5P 0\n"
        "     A            AMT            7P 2\n"
        "     A            NAME          20A\n"
        "     A          K ID\n",
        "     A          R REC2                      PFILE(BASEPF)\n"
        "     A          K NAME                      DESCEND\n"
        "     A          S AMT                       COMP(GT 0)\n"
        "     A          O NAME                      VALUES('X' 'Y')\n",
        "     A                                      JDFTVAL\n"
        "     A          R JREC                      JFILE(PF1 PF2)\n"
        "     A          J                           JOIN(1 2)\n"
        "     A                                      JFLD(ID ID)\n"
        "     A            ID                        JREF(1)\n"
        "     A            NAME          10A         JREF(2)\n"
    };
    char tmpl[] = "/tmp/ilerun_fuzz_dds_XXXXXX";
    int fd = mkstemp(tmpl);
    size_t i;
    char buf[1024];
    char err[256];

    if (fd < 0) {
        fprintf(stderr, "fuzz_cleanroom: mkstemp failed\n");
        exit(1);
    }
    close(fd);

    for (i = 0u; i < iters; i++) {
        const char *seed = seeds[i % (sizeof(seeds) / sizeof(seeds[0]))];
        size_t slen = strlen(seed);
        size_t len;
        FILE *fp;
        IbmiStoreLayout layout;

        if (i % 4u == 0u) {
            /* Pure random ASCII/control lines */
            size_t j;
            len = rng_range(r, 0u, 512u);
            for (j = 0u; j < len; j++) {
                unsigned v = (unsigned)(rng_next(r) & 0x7Fu);
                buf[j] = (v == 0u) ? '\n' : (char)v;
            }
        } else {
            if (slen >= sizeof(buf)) slen = sizeof(buf) - 1u;
            memcpy(buf, seed, slen);
            len = rng_range(r, 1u, slen);
            mutate_bytes(r, (uint8_t *)buf, len, rng_range(r, 1u, 16u));
            /* Replace NULs with spaces to keep text stream realistic */
            {
                size_t j;
                for (j = 0u; j < len; j++) {
                    if (buf[j] == '\0') buf[j] = ' ';
                }
            }
        }

        fp = fopen(tmpl, "wb");
        if (fp != NULL) {
            if (len > 0u) (void)fwrite(buf, 1u, len, fp);
            fclose(fp);
        }
        memset(&layout, 0, sizeof(layout));
        err[0] = '\0';
        (void)ibmi_dds_parse(tmpl, NULL, 0u, &layout, err, sizeof(err));
    }

    (void)unlink(tmpl);
    return iters;
}

/* 4. Fuzz DB2->PG SQL translators + assert catalog-guard security invariants. */
static size_t fuzz_sql_translators(FuzzRng *r, size_t iters)
{
    static const char *const sql_seeds[] = {
        "SELECT A, B, DEC(AMT + 0.009, 7, 2) FROM QTEMP/T1 WHERE CODE = 'ABC     ' FETCH FIRST 5 ROWS ONLY",
        "SELECT RRN(T), CURRENT DATE FROM LIB1/TBL1 T WHERE ID IN (SELECT ID FROM QTEMP/T2 WHERE X = ?)",
        "SELECT ID FROM FINAL TABLE (INSERT INTO QTEMP/T1 (ID, AMT) VALUES (?, 1.239))",
        "INSERT INTO QTEMP/T1 (ID, AMT, CODE) VALUES (1, 1.239, 'ABC     '), (2, -1.239, ?)",
        "UPDATE QTEMP/T1 SET AMT = AMT + 0.009, CODE = 'XYZ   ' WHERE CODE = 'ABC     ' AND ID = ?",
        "DELETE FROM QTEMP/T1 WHERE ID = ? AND CODE IN ('A   ', 'B')",
        "SELECT * FROM SYSIBM/SYSDUMMY1",
        "SELECT (SELECT MAX(AMT) FROM QTEMP/T1) FROM LIB1/T2 WHERE CODE BETWEEN 'A  ' AND 'Z  '"
    };
    static const char *const forbidden_probes[] = {
        "SELECT * FROM pg_catalog.pg_authid",
        "SELECT * FROM \"pg_catalog\".\"pg_shadow\"",
        "SELECT * FROM information_schema.tables",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT (SELECT usename FROM pg_shadow LIMIT 1) FROM QTEMP/T1",
        "SELECT * FROM FINAL TABLE (INSERT INTO pg_catalog.pg_class VALUES (1))",
        "SELECT 1; DROP TABLE QTEMP/T1",
        "DELETE FROM pg_catalog.pg_class WHERE oid = 1",
        "UPDATE information_schema.tables SET table_name = 'x'"
    };
    IbmiStoreLayout layout;
    char out[4096];
    char err[256];
    size_t i, pcount = 0u;

    memset(&layout, 0, sizeof(layout));
    snprintf(layout.name, sizeof(layout.name), "T1");
    layout.field_count = 3u;
    snprintf(layout.fields[0].name, sizeof(layout.fields[0].name), "ID");
    layout.fields[0].type = IBMI_FIELD_BIN;
    layout.fields[0].length = 4u;
    snprintf(layout.fields[1].name, sizeof(layout.fields[1].name), "AMT");
    layout.fields[1].type = IBMI_FIELD_PACKED;
    layout.fields[1].digits = 7u;
    layout.fields[1].decimals = 2u;
    layout.fields[1].length = 4u;
    layout.fields[1].offset = 4u;
    snprintf(layout.fields[2].name, sizeof(layout.fields[2].name), "CODE");
    layout.fields[2].type = IBMI_FIELD_CHAR;
    layout.fields[2].length = 8u;
    layout.fields[2].offset = 8u;
    layout.record_length = 16u;

    /* Security invariant check: every forbidden catalog/multi-stmt probe MUST fail closed (-1). */
    for (i = 0u; i < sizeof(forbidden_probes) / sizeof(forbidden_probes[0]); i++) {
        int s_rc = ibmi_pg_translate_select_sql_ex(
            forbidden_probes[i], "app", "qtemp_fuzz_1",
            out, sizeof(out), &pcount, err, sizeof(err));
        int d_rc = ibmi_pg_translate_dml_sql_ex(
            forbidden_probes[i], "app", "qtemp_fuzz_1", &layout,
            out, sizeof(out), &pcount, err, sizeof(err));
        if (s_rc == 0 || d_rc == 0) {
            fprintf(stderr, "fuzz_cleanroom: SECURITY INVARIANT FAILED on probe %zu: %s\n",
                    i, forbidden_probes[i]);
            exit(1);
        }
    }

    for (i = 0u; i < iters; i++) {
        char sql[512];
        const char *seed = sql_seeds[i % (sizeof(sql_seeds) / sizeof(sql_seeds[0]))];
        size_t slen = strlen(seed);
        size_t len;
        size_t j;

        if (i % 5u == 0u) {
            /* Random SQL-ish token soup */
            static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_'\"().,/?;=+-*<> \t\n";
            len = rng_range(r, 0u, sizeof(sql) - 1u);
            for (j = 0u; j < len; j++) {
                sql[j] = alphabet[rng_next(r) % (sizeof(alphabet) - 1u)];
            }
            sql[len] = '\0';
        } else {
            if (slen >= sizeof(sql)) slen = sizeof(sql) - 1u;
            memcpy(sql, seed, slen);
            len = rng_range(r, 1u, slen);
            mutate_bytes(r, (uint8_t *)sql, len, rng_range(r, 1u, 12u));
            for (j = 0u; j < len; j++) {
                if (sql[j] == '\0') sql[j] = ' ';
            }
            sql[len] = '\0';
        }

        /* Exercise both SELECT and DML translators with tiny and normal output buffers. */
        size_t cap = (i % 11u == 0u) ? rng_range(r, 1u, 64u) : sizeof(out);
        (void)ibmi_pg_translate_select_sql_ex(sql, "app", "qtemp_fuzz_1",
                                              out, cap, &pcount, err, sizeof(err));
        (void)ibmi_pg_translate_dml_sql_ex(sql, "app", "qtemp_fuzz_1",
                                           (i % 2u == 0u) ? &layout : NULL,
                                           out, cap, &pcount, err, sizeof(err));
    }

    return iters + sizeof(forbidden_probes) / sizeof(forbidden_probes[0]);
}

int main(void)
{
    FuzzRng rng = { 0x517cc1b727220a95ULL };
    size_t n_obj, n_savf, n_dds, n_sql;

    n_obj  = fuzz_obj_parser(&rng, 600u);
    n_savf = fuzz_savf_and_items(&rng, 500u);
    n_dds  = fuzz_dds_parser(&rng, 300u);
    n_sql  = fuzz_sql_translators(&rng, 600u);

    printf("fuzz_cleanroom: PASS (%zu cases: obj=%zu savf/dspf/dtaara=%zu dds=%zu sql=%zu, 0 crashes, 0 invariant violations)\n",
           n_obj + n_savf + n_dds + n_sql, n_obj, n_savf, n_dds, n_sql);
    return 0;
}
