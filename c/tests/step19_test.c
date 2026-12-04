/* Step 19 Verification Suite — Clean-Room MIT ILE *SRVPGM + NOMAIN SQL *SRVPGM +
 * DB2-for-i -> PostgreSQL SQL Pushdown + Live PUB400 *PGM & *SRVPGM Differential Oracle:
 *
 * 1. Live Clean-Room S19UTL *SRVPGM Execution (tests/step19/S19UTL.module.rpgle):
 *    - Cross-*SRVPGM calls from a bound *PGM covering:
 *      S19_computeTax (LIKEDS by-ref output, PACKED half-adjust, bounds checks),
 *      S19_addWorkDays (TEST(DE) invalid-date rejection without clobbering outDate,
 *      business-day advancement skipping weekends),
 *      S19_sumBuckets (LIKEDS DIM(6) array passing, cap clipping, by-ref count),
 *      S19_formatTag (VARCHAR input/return, blank fallback, zero-padding).
 *
 * 2. DB2-for-i -> PostgreSQL SQL Pushdown Translation:
 *    - SELECT ... FROM FINAL TABLE (INSERT INTO ... VALUES (...)) -> INSERT ... RETURNING
 *    - DEC(expr, p, s) -> CAST(TRUNC(CAST(expr AS NUMERIC), s) AS NUMERIC(p, s))
 *    - DATE('0001-01-01') -> CAST('0001-01-01' AS DATE) + FETCH FIRST 1 ROW ONLY -> LIMIT 1
 *    - Parameterized SELECT / UPDATE / DELETE with NULLIF and schema qualification.
 *
 * 3. Live NOMAIN SQL *SRVPGM + Multi-*SRVPGM Binding E2E (S19DOC):
 *    - Module-level EXEC SQL DECLARE CURSOR ... WITH HOLD initialized in NOMAIN
 *      rpg_ctx_init(), whole-DS SELECT ... INTO :row and FETCH NEXT INTO :row expansion,
 *      INSERT / UPDATE / DELETE / COUNT(*) against real DDS DOCSTORE store,
 *      plus cross-*SRVPGM calls into S19UTL (S19_formatTag).
 *
 * 4. Side-by-Side Live PUB400 *PGM + *SRVPGM Differential Oracle (ppcrun == ibmic):
 *    - Executes real PUB400-compiled S19OR (*PGM) + S19UTL (*SRVPGM) from
 *      objects/step19/ROBKRAUDYB_S19_ORACLE.savf on ppcrun AND ibmic-compiled
 *      S19UTL.srvpgm.so + S19OR.pgm.so, asserting exact byte-for-byte parity.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int g_pass = 0;
static int g_fail = 0;
static char g_ibmic[PATH_MAX] = "build/ibmic";
static char g_ppcrun[PATH_MAX] = "build/ppcrun";
static char g_inc_dir[PATH_MAX] = "include";
static char g_cc[256] = "cc";

static void check_impl(int cond, int line, const char *fmt, ...)
{
    if (cond) {
        g_pass++;
        return;
    }
    g_fail++;
    fprintf(stderr, "FAIL [step19_test.c:%d]: ", line);
    {
        va_list ap;
        va_start(ap, fmt);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
    }
    fputc('\n', stderr);
}

#define CHECK(cond, ...) check_impl((cond) ? 1 : 0, __LINE__, __VA_ARGS__)

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t len;
    if (fp == NULL) return -1;
    len = strlen(text);
    if (len > 0u && fwrite(text, 1u, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int run_proc_quiet(char *const argv[])
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0) return -1;
    if (pid == 0) {
        FILE *dn = fopen("/dev/null", "wb");
        if (dn != NULL) {
            (void)dup2(fileno(dn), STDOUT_FILENO);
            (void)dup2(fileno(dn), STDERR_FILENO);
            fclose(dn);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static void rm_rf(const char *path)
{
    char *argv[] = {(char *)"rm", (char *)"-rf", (char *)path, NULL};
    (void)run_proc_quiet(argv);
}

static char ebcdic_to_ascii_ch(uint8_t b)
{
    if (b == 0x40u) return ' ';
    if (b == 0x60u) return '-';
    if (b == 0x61u) return '/';
    if (b == 0x4Fu || b == 0xBBu) return '|';
    if (b == 0x63u || b == 0xBAu) return '[';
    if (b == 0xFCu) return ']';
    if (b == 0x6Fu) return '?';
    if (b == 0x7Au) return ':';
    if (b == 0x6Bu) return ',';
    if (b == 0x4Bu) return '.';
    if (b == 0x6Du) return '_';
    if (b >= 0xF0u && b <= 0xF9u) return (char)('0' + (b - 0xF0u));
    if (b >= 0xC1u && b <= 0xC9u) return (char)('A' + (b - 0xC1u));
    if (b >= 0xD1u && b <= 0xD9u) return (char)('J' + (b - 0xD1u));
    if (b >= 0xE2u && b <= 0xE9u) return (char)('S' + (b - 0xE2u));
    if (b >= 0x81u && b <= 0x89u) return (char)('a' + (b - 0x81u));
    if (b >= 0x91u && b <= 0x99u) return (char)('j' + (b - 0x91u));
    if (b >= 0xA2u && b <= 0xA9u) return (char)('s' + (b - 0xA2u));
    return '?';
}

static int extract_ppc_pep_bytes(const char *trace_path, uint64_t base_addr,
                                 const uint8_t *init_bytes, size_t len,
                                 uint8_t *out_bytes)
{
    FILE *fp = fopen(trace_path, "rb");
    long sz;
    char *json;
    const char *p;

    if (fp == NULL || len == 0u || out_bytes == NULL) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    sz = ftell(fp);
    if (sz <= 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    json = (char *)malloc((size_t)sz + 1u);
    if (json == NULL) { fclose(fp); return -1; }
    if (fread(json, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(json);
        fclose(fp);
        return -1;
    }
    json[sz] = '\0';
    fclose(fp);
    if (init_bytes != NULL) {
        memcpy(out_bytes, init_bytes, len);
    } else {
        memset(out_bytes, 0x40u, len);
    }

    p = json;
    while ((p = strstr(p, "\"mem_writes\":[")) != NULL) {
        const char *end_arr = strchr(p, ']');
        if (end_arr == NULL) break;
        while (p < end_arr) {
            const char *hx = strstr(p, "\"hex\":\"");
            const char *vx;
            const char *hx_end;
            uint64_t addr;
            size_t j, nbytes;
            if (hx == NULL || hx >= end_arr) break;
            hx += 7;
            hx_end = strchr(hx, '"');
            if (hx_end == NULL || hx_end >= end_arr) break;
            vx = strstr(hx_end, "\"value\":\"0x");
            if (vx == NULL || vx >= end_arr) break;
            vx += 11;
            addr = strtoull(vx, NULL, 16);
            nbytes = (size_t)(hx_end - hx) / 2u;
            for (j = 0u; j < nbytes; j++) {
                uint64_t a = addr + j;
                if (a >= base_addr && a < base_addr + len) {
                    unsigned int bv = 0u;
                    if (sscanf(hx + j * 2u, "%2x", &bv) == 1) {
                        out_bytes[a - base_addr] = (uint8_t)bv;
                    }
                }
            }
            p = vx;
        }
        p = end_arr + 1;
    }
    free(json);
    return 0;
}

static int extract_ppc_pep_str(const char *trace_path, uint64_t base_addr,
                               const uint8_t *init_bytes, size_t len,
                               char *out_str, size_t out_cap)
{
    uint8_t *buf;
    size_t i;
    if (out_str == NULL || out_cap <= len) return -1;
    buf = (uint8_t *)malloc(len);
    if (buf == NULL) return -1;
    if (extract_ppc_pep_bytes(trace_path, base_addr, init_bytes, len, buf) != 0) {
        free(buf);
        return -1;
    }
    for (i = 0u; i < len; i++) {
        out_str[i] = ebcdic_to_ascii_ch(buf[i]);
    }
    out_str[len] = '\0';
    while (len > 0u && out_str[len - 1u] == ' ') out_str[--len] = '\0';
    free(buf);
    return 0;
}

/* ============================================================================
 * 1. Live Clean-Room S19UTL *SRVPGM Execution (TS19UTL unit test suite E2E)
 * ============================================================================ */
static void test_s19utl_srvpgm_live(void)
{
    char dir[] = "/tmp/step19_util_XXXXXX";
    char srv_so[PATH_MAX], drv_src[PATH_MAX], drv_so[PATH_MAX], lib_spec[PATH_MAX];
    char out[128], err[512];
    void *h_srv = NULL;
    IbmiJob job;
    IbmiCallArg args[1];

    static const char *drv_rpg =
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp(*new) datfmt(*iso);\n"
        "/copy S19UTLPR.rpgleinc\n"
        "dcl-pi *n;\n"
        "  pOut char(120);\n"
        "end-pi;\n"
        "dcl-ds tax1 likeds(S19Tax_t) inz;\n"
        "dcl-ds taxBad likeds(S19Tax_t) inz;\n"
        "dcl-s okTax1 ind;\n"
        "dcl-s okTaxBad ind;\n"
        "dcl-s dFri date inz(d'2020-01-01');\n"
        "dcl-s dZero date inz(d'2020-01-01');\n"
        "dcl-s dBad date inz(d'2021-06-15');\n"
        "dcl-s okFri ind;\n"
        "dcl-s okZero ind;\n"
        "dcl-s okBad ind;\n"
        "dcl-s okNeg ind;\n"
        "dcl-ds bk likeds(S19Bucket_t) dim(6) inz;\n"
        "dcl-s clipped int(10) inz(0);\n"
        "dcl-s tot packed(11:2) inz(0);\n"
        "dcl-s t1 varchar(32);\n"
        "dcl-s t2 varchar(32);\n"
        "dcl-s t3 varchar(32);\n"
        "dcl-s flags char(6);\n"
        "\n"
        "okTax1 = S19_computeTax(99.95 : 7.50 : tax1);\n"
        "okTaxBad = S19_computeTax(10.00 : 105.00 : taxBad);\n"
        "okFri = S19_addWorkDays('2026-07-17' : 1 : dFri);\n"
        "okZero = S19_addWorkDays('2026-07-17' : 0 : dZero);\n"
        "okBad = S19_addWorkDays('2026-02-30' : 3 : dBad);\n"
        "okNeg = S19_addWorkDays('2026-07-17' : -1 : dBad);\n"
        "\n"
        "bk(1).amt = 25.00;\n"
        "bk(2).amt = 100.00;\n"
        "bk(3).amt = -10.00;\n"
        "bk(4).amt = 50.00;\n"
        "bk(5).amt = 75.50;\n"
        "bk(6).amt = 0.00;\n"
        "tot = S19_sumBuckets(bk : 50.00 : clipped);\n"
        "\n"
        "t1 = S19_formatTag('LEDGER' : 12345);\n"
        "t2 = S19_formatTag('   ' : -3);\n"
        "t3 = S19_formatTag('PO' : 9);\n"
        "\n"
        "flags = '';\n"
        "if okTax1; flags = %trimr(flags) + '1'; else; flags = %trimr(flags) + '0'; endif;\n"
        "if not okTaxBad and taxBad.grossAmt = 0; flags = %trimr(flags) + '1'; else; flags = %trimr(flags) + '0'; endif;\n"
        "if okFri and dFri = d'2026-07-20'; flags = %trimr(flags) + '1'; else; flags = %trimr(flags) + '0'; endif;\n"
        "if okZero and dZero = d'2026-07-17'; flags = %trimr(flags) + '1'; else; flags = %trimr(flags) + '0'; endif;\n"
        "if not okBad and dBad = d'2021-06-15'; flags = %trimr(flags) + '1'; else; flags = %trimr(flags) + '0'; endif;\n"
        "if not okNeg; flags = %trimr(flags) + '1'; else; flags = %trimr(flags) + '0'; endif;\n"
        "\n"
        "pOut = %trim(flags) + '|'\n"
        "     + %trim(%char(tax1.taxAmt)) + ',' + %trim(%char(tax1.grossAmt)) + '|'\n"
        "     + %trim(%char(tot)) + ':' + %trim(%char(clipped)) + '|'\n"
        "     + t1 + '/' + t2 + '/' + t3;\n"
        "*inlr = *on;\n"
        "return;\n";

    CHECK(mkdtemp(dir) != NULL, "mkdtemp S19UTL live");
    snprintf(srv_so, sizeof(srv_so), "%s/S19UTL.srvpgm.so", dir);
    snprintf(drv_src, sizeof(drv_src), "%s/TS19UTL.pgm.rpgle", dir);
    snprintf(drv_so, sizeof(drv_so), "%s/TS19UTL.pgm.so", dir);
    CHECK(write_text(drv_src, drv_rpg) == 0, "write TS19UTL.pgm.rpgle");

    {
        char *srv_argv[] = {
            g_ibmic, (char *)"--srvpgm",
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", (char *)"tests/step19",
            (char *)"-o", srv_so,
            (char *)"tests/step19/S19UTL.module.rpgle", NULL
        };
        char *drv_argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", (char *)"tests/step19",
            (char *)"--bndsrvpgm", srv_so,
            (char *)"-o", drv_so,
            drv_src, NULL
        };
        CHECK(run_proc_quiet(srv_argv) == 0, "compile S19UTL.module.rpgle -> .srvpgm.so");
        CHECK(run_proc_quiet(drv_argv) == 0, "compile TS19UTL.pgm.rpgle bound to S19UTL");
    }

    h_srv = dlopen(srv_so, RTLD_NOW | RTLD_GLOBAL);
    CHECK(h_srv != NULL, "dlopen S19UTL.srvpgm.so: %s", h_srv ? "" : dlerror());

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S19UT=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add S19UT: %s", err);

    memset(out, ' ', 120u);
    out[120] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out;
    args[0].size = 120u;
    CHECK(ibmi_job_call_native(&job, "S19UT", "TS19UTL", args, 1u, err, sizeof(err)) == 0,
          "call TS19UTL: %s", err);
    {
        size_t n = 120u;
        while (n > 0u && out[n - 1u] == ' ') out[--n] = '\0';
    }
    CHECK(strcmp(out, "111111|7.50,107.45|175.00:2|LEDGER-12345/TAG-0000/PO-0009") == 0,
          "TS19UTL live *SRVPGM output: got '%s'", out);

    ibmi_job_free(&job);
    if (h_srv != NULL) dlclose(h_srv);
    rm_rf(dir);
}

/* ============================================================================
 * 2. DB2-for-i -> PostgreSQL SQL Pushdown Translation
 * ============================================================================ */
static void test_db2_pg_sql_pushdown(void)
{
    char pg[1024], err[256];
    size_t nparams = 0u;

    /* 2A: SELECT ... FROM FINAL TABLE (INSERT INTO ...) */
    nparams = 0u;
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT DOCID FROM FINAL TABLE ("
              "INSERT INTO DOCSTORE (DOCCODE, DOCNOTE) "
              "VALUES (?, NULLIF(?, '')))",
              "ledger", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate FINAL TABLE INSERT: %s", err);
    CHECK(nparams == 2u, "FINAL TABLE INSERT param count == 2 (got %zu)", nparams);
    CHECK(strstr(pg, "INSERT INTO \"ledger\".\"docstore\"") != NULL,
          "FINAL TABLE INSERT schema-qualified: '%s'", pg);
    CHECK(strstr(pg, "VALUES ($1, NULLIF($2, ''))") != NULL,
          "FINAL TABLE INSERT params $1/$2: '%s'", pg);
    CHECK(strstr(pg, "RETURNING docid") != NULL,
          "FINAL TABLE INSERT RETURNING clause: '%s'", pg);

    /* 2B: DEC(ROUND(...), 19, 4) + FOR READ ONLY */
    nparams = 0u;
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT DEC(ROUND(l.RATE * l.UNITS * (1 - l.REBATE), 2), 19, 4) "
              "FROM DOCLINES l WHERE l.DOCID = ? ORDER BY l.LINENO FOR READ ONLY",
              "ledger", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate DEC(ROUND(...), 19, 4): %s", err);
    CHECK(nparams == 1u, "DEC query param count == 1 (got %zu)", nparams);
    CHECK(strstr(pg, "CAST(TRUNC(CAST(round(l.rate * l.units *(1 - l.rebate), 2) AS NUMERIC), 4) AS NUMERIC(19, 4))") != NULL,
          "DEC -> CAST(TRUNC(CAST(... AS NUMERIC), 4) AS NUMERIC(19, 4)): '%s'", pg);
    CHECK(strstr(pg, "\"ledger\".\"doclines\"") != NULL,
          "DOCLINES schema-qualified: '%s'", pg);
    CHECK(strstr(pg, "FOR READ ONLY") == NULL,
          "FOR READ ONLY stripped: '%s'", pg);

    /* 2C: DATE('0001-01-01') + FETCH FIRST 1 ROW ONLY */
    nparams = 0u;
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT d.DOCID, COALESCE(d.POSTDATE, DATE('0001-01-01')) "
              "FROM DOCS d WHERE (? = DATE('0001-01-01') OR d.POSTDATE >= ?) "
              "FETCH FIRST 1 ROW ONLY",
              "ledger", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate DATE('0001-01-01') + FETCH FIRST: %s", err);
    CHECK(nparams == 2u, "DATE query param count == 2 (got %zu)", nparams);
    CHECK(strstr(pg, "CAST('0001-01-01' AS DATE)") != NULL,
          "DATE(...) -> CAST(... AS DATE): '%s'", pg);
    CHECK(strstr(pg, "LIMIT 1") != NULL,
          "FETCH FIRST 1 ROW ONLY -> LIMIT 1: '%s'", pg);

    /* 2D: UPDATE + DELETE parameterized DML pushdown */
    nparams = 0u;
    CHECK(ibmi_pg_translate_dml_sql(
              "UPDATE DOCSTORE SET DOCCODE = ?, DOCNOTE = NULLIF(?, '') "
              "WHERE DOCID = ?",
              "ledger", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate DOCSTORE UPDATE: %s", err);
    CHECK(nparams == 3u && strstr(pg, "UPDATE \"ledger\".\"docstore\"") != NULL
          && strstr(pg, "$3") != NULL,
          "DOCSTORE UPDATE translated: '%s' (n=%zu)", pg, nparams);

    nparams = 0u;
    CHECK(ibmi_pg_translate_dml_sql(
              "DELETE FROM LEDGER/DOCSTORE WHERE DOCID = ?",
              "public", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate DOCSTORE DELETE with system naming: %s", err);
    CHECK(nparams == 1u && strstr(pg, "DELETE FROM \"ledger\".\"docstore\"") != NULL
          && strstr(pg, "$1") != NULL,
          "DOCSTORE DELETE translated: '%s' (n=%zu)", pg, nparams);
}

/* ============================================================================
 * 3. Live NOMAIN SQL *SRVPGM + Multi-*SRVPGM Binding E2E (Clean-Room S19DOC)
 * ============================================================================ */
static void test_nomain_sql_srvpgm_live(void)
{
    char dir[] = "/tmp/step19_sql_XXXXXX";
    char dds_path[PATH_MAX], store_path[PATH_MAX];
    char ut_so[PATH_MAX], doc_inc[PATH_MAX], doc_src[PATH_MAX], doc_so[PATH_MAX];
    char drv_src[PATH_MAX], drv_so[PATH_MAX], lib_spec[PATH_MAX];
    char out[128], err[512];
    IbmiStoreLayout layout;
    void *h_ut = NULL, *h_doc = NULL;
    IbmiJob job;
    IbmiCallArg args[1];

    static const char *doc_dds =
        "     A          R RDOC\n"
        "     A            DOCID          5S 0\n"
        "     A            DOCCODE       15A\n"
        "     A            DOCNOTE       30A\n"
        "     A          K DOCID\n";

    static const char *doc_pr =
        "**free\n"
        "dcl-ds S19Doc_t qualified template;\n"
        "  docId   zoned(5:0);\n"
        "  docCode char(15);\n"
        "  docNote char(30);\n"
        "end-ds;\n"
        "dcl-pr Doc19_put ind;\n"
        "  pId   zoned(5:0) const;\n"
        "  pCode char(15)   const;\n"
        "  pNote char(30)   const;\n"
        "end-pr;\n"
        "dcl-pr Doc19_find ind;\n"
        "  pId   zoned(5:0) const;\n"
        "  pRow  likeds(S19Doc_t);\n"
        "end-pr;\n"
        "dcl-pr Doc19_openScan ind;\n"
        "end-pr;\n"
        "dcl-pr Doc19_nextRow ind;\n"
        "  pRow  likeds(S19Doc_t);\n"
        "end-pr;\n"
        "dcl-pr Doc19_closeScan;\n"
        "end-pr;\n"
        "dcl-pr Doc19_rename ind;\n"
        "  pId   zoned(5:0) const;\n"
        "  pCode char(15)   const;\n"
        "end-pr;\n"
        "dcl-pr Doc19_drop ind;\n"
        "  pId   zoned(5:0) const;\n"
        "end-pr;\n"
        "dcl-pr Doc19_total int(10);\n"
        "end-pr;\n";

    /* Clean-room MIT NOMAIN SQL *SRVPGM testing module-level DECLARE CURSOR WITH HOLD,
     * whole-DS SELECT INTO :row and FETCH NEXT INTO :row, plus cross-*SRVPGM calls
     * into S19UTL (S19_formatTag). */
    static const char *doc_sqlrpg =
        "**free\n"
        "ctl-opt nomain option(*srcstmt);\n"
        "/copy S19UTLPR.rpgleinc\n"
        "/copy S19DOCPR.rpgleinc\n"
        "\n"
        "exec sql set option commit = *none, closqlcsr = *endmod;\n"
        "\n"
        "exec sql declare cDocScan cursor with hold for\n"
        "  select DOCID, DOCCODE, DOCNOTE\n"
        "    from DOCSTORE\n"
        "   order by DOCID;\n"
        "\n"
        "dcl-proc Doc19_put export;\n"
        "  dcl-pi *n ind;\n"
        "    pId   zoned(5:0) const;\n"
        "    pCode char(15)   const;\n"
        "    pNote char(30)   const;\n"
        "  end-pi;\n"
        "  dcl-s tagNote char(30);\n"
        "  tagNote = S19_formatTag(%trim(pCode) : pId);\n"
        "  exec sql insert into DOCSTORE (DOCID, DOCCODE, DOCNOTE)\n"
        "           values (:pId, :pCode, :tagNote);\n"
        "  return sqlstate = '00000' or %subst(sqlstate:1:2) = '01';\n"
        "end-proc;\n"
        "\n"
        "dcl-proc Doc19_find export;\n"
        "  dcl-pi *n ind;\n"
        "    pId   zoned(5:0) const;\n"
        "    pRow  likeds(S19Doc_t);\n"
        "  end-pi;\n"
        "  dcl-ds row likeds(S19Doc_t) inz;\n"
        "  clear pRow;\n"
        "  exec sql select DOCID, DOCCODE, DOCNOTE\n"
        "             into :row\n"
        "             from DOCSTORE\n"
        "            where DOCID = :pId;\n"
        "  if sqlstate <> '00000' and %subst(sqlstate:1:2) <> '01';\n"
        "    return *off;\n"
        "  endif;\n"
        "  pRow = row;\n"
        "  return *on;\n"
        "end-proc;\n"
        "\n"
        "dcl-proc Doc19_openScan export;\n"
        "  dcl-pi *n ind;\n"
        "  end-pi;\n"
        "  exec sql close cDocScan;\n"
        "  exec sql open cDocScan;\n"
        "  return sqlstate = '00000' or %subst(sqlstate:1:2) = '01';\n"
        "end-proc;\n"
        "\n"
        "dcl-proc Doc19_nextRow export;\n"
        "  dcl-pi *n ind;\n"
        "    pRow  likeds(S19Doc_t);\n"
        "  end-pi;\n"
        "  dcl-ds row likeds(S19Doc_t) inz;\n"
        "  clear pRow;\n"
        "  exec sql fetch next from cDocScan into :row;\n"
        "  if sqlstate <> '00000' and %subst(sqlstate:1:2) <> '01';\n"
        "    return *off;\n"
        "  endif;\n"
        "  pRow = row;\n"
        "  return *on;\n"
        "end-proc;\n"
        "\n"
        "dcl-proc Doc19_closeScan export;\n"
        "  dcl-pi *n end-pi;\n"
        "  exec sql close cDocScan;\n"
        "end-proc;\n"
        "\n"
        "dcl-proc Doc19_rename export;\n"
        "  dcl-pi *n ind;\n"
        "    pId   zoned(5:0) const;\n"
        "    pCode char(15)   const;\n"
        "  end-pi;\n"
        "  exec sql update DOCSTORE set DOCCODE = :pCode where DOCID = :pId;\n"
        "  return sqlstate = '00000' or %subst(sqlstate:1:2) = '01';\n"
        "end-proc;\n"
        "\n"
        "dcl-proc Doc19_drop export;\n"
        "  dcl-pi *n ind;\n"
        "    pId   zoned(5:0) const;\n"
        "  end-pi;\n"
        "  exec sql delete from DOCSTORE where DOCID = :pId;\n"
        "  return sqlstate = '00000' or %subst(sqlstate:1:2) = '01';\n"
        "end-proc;\n"
        "\n"
        "dcl-proc Doc19_total export;\n"
        "  dcl-pi *n int(10) end-pi;\n"
        "  dcl-s cnt int(10) inz(0);\n"
        "  exec sql select count(*) into :cnt from DOCSTORE;\n"
        "  return cnt;\n"
        "end-proc;\n";

    static const char *drv_rpg =
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp(*new);\n"
        "/copy S19UTLPR.rpgleinc\n"
        "/copy S19DOCPR.rpgleinc\n"
        "dcl-pi *n;\n"
        "  pOut char(120);\n"
        "end-pi;\n"
        "dcl-ds row  likeds(S19Doc_t) inz;\n"
        "dcl-s ok ind;\n"
        "dcl-s c1 int(10);\n"
        "dcl-s c2 int(10);\n"
        "dcl-s listCodes varchar(80) inz('');\n"
        "dcl-s gotCode char(15);\n"
        "dcl-s updCode char(15);\n"
        "dcl-s gotNote char(30);\n"
        "\n"
        "ok = Doc19_put(10: 'INV-A': 'Primary ledger');\n"
        "ok = Doc19_put(20: 'INV-B': 'Pending batch');\n"
        "ok = Doc19_put(30: 'INV-C': 'Draft entry');\n"
        "c1 = Doc19_total();\n"
        "\n"
        "if Doc19_find(20: row);\n"
        "  gotCode = row.docCode;\n"
        "  gotNote = row.docNote;\n"
        "endif;\n"
        "\n"
        "ok = Doc19_rename(20: 'INV-B2');\n"
        "if Doc19_find(20: row);\n"
        "  updCode = row.docCode;\n"
        "endif;\n"
        "\n"
        "ok = Doc19_drop(30);\n"
        "c2 = Doc19_total();\n"
        "\n"
        "if Doc19_openScan();\n"
        "  dow Doc19_nextRow(row);\n"
        "    if %len(listCodes) > 0;\n"
        "      listCodes += ',';\n"
        "    endif;\n"
        "    listCodes += %trim(%char(row.docId)) + ':' + %trim(row.docCode);\n"
        "  enddo;\n"
        "  Doc19_closeScan();\n"
        "endif;\n"
        "\n"
        "pOut = %trim(%char(c1)) + '/' + %trim(%char(c2)) + '|'\n"
        "     + %trim(gotCode) + '->' + %trim(updCode) + '|'\n"
        "     + %trim(gotNote) + '|' + listCodes;\n"
        "*inlr = *on;\n"
        "return;\n";

    CHECK(mkdtemp(dir) != NULL, "mkdtemp S19DOC SQL *SRVPGM");
    snprintf(dds_path, sizeof(dds_path), "%s/DOCSTORE.pf.dds", dir);
    snprintf(store_path, sizeof(store_path), "%s/DOCSTORE", dir);
    snprintf(ut_so, sizeof(ut_so), "%s/S19UTL.srvpgm.so", dir);
    snprintf(doc_inc, sizeof(doc_inc), "%s/S19DOCPR.rpgleinc", dir);
    snprintf(doc_src, sizeof(doc_src), "%s/S19DOC.sqlrpgle", dir);
    snprintf(doc_so, sizeof(doc_so), "%s/S19DOC.srvpgm.so", dir);
    snprintf(drv_src, sizeof(drv_src), "%s/TS19DOC.pgm.rpgle", dir);
    snprintf(drv_so, sizeof(drv_so), "%s/TS19DOC.pgm.so", dir);

    CHECK(write_text(dds_path, doc_dds) == 0, "write DOCSTORE.pf.dds");
    CHECK(ibmi_dds_parse(dds_path, NULL, 0u, &layout, err, sizeof(err)) == 0,
          "parse DOCSTORE.pf.dds: %s", err);
    CHECK(ibmi_store_create(&layout, store_path, err, sizeof(err)) == 0,
          "create DOCSTORE store: %s", err);

    /* Copy S19UTLPR.rpgleinc into dir so single --src-root resolves both copybooks */
    {
        char ut_copy_dst[PATH_MAX];
        FILE *fin = fopen("tests/step19/S19UTLPR.rpgleinc", "rb");
        FILE *fout;
        char buf[4096];
        size_t nr;
        snprintf(ut_copy_dst, sizeof(ut_copy_dst), "%s/S19UTLPR.rpgleinc", dir);
        CHECK(fin != NULL, "open tests/step19/S19UTLPR.rpgleinc");
        fout = fopen(ut_copy_dst, "wb");
        CHECK(fout != NULL, "create temp S19UTLPR.rpgleinc");
        if (fin != NULL && fout != NULL) {
            while ((nr = fread(buf, 1u, sizeof(buf), fin)) > 0u) {
                (void)fwrite(buf, 1u, nr, fout);
            }
        }
        if (fin != NULL) fclose(fin);
        if (fout != NULL) fclose(fout);
    }
    CHECK(write_text(doc_inc, doc_pr) == 0, "write S19DOCPR.rpgleinc");
    CHECK(write_text(doc_src, doc_sqlrpg) == 0, "write S19DOC.sqlrpgle");
    CHECK(write_text(drv_src, drv_rpg) == 0, "write TS19DOC.pgm.rpgle");

    {
        char *ut_argv[] = {
            g_ibmic, (char *)"--srvpgm",
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", dir,
            (char *)"-o", ut_so,
            (char *)"tests/step19/S19UTL.module.rpgle", NULL
        };
        char *doc_argv[] = {
            g_ibmic, (char *)"--srvpgm", (char *)"--sql",
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", dir,
            (char *)"--lib-dir", dir,
            (char *)"--bndsrvpgm", ut_so,
            (char *)"-o", doc_so,
            doc_src, NULL
        };
        char *drv_argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", dir,
            (char *)"--lib-dir", dir,
            (char *)"--bndsrvpgm", ut_so,
            (char *)"--bndsrvpgm", doc_so,
            (char *)"-o", drv_so,
            drv_src, NULL
        };
        CHECK(run_proc_quiet(ut_argv) == 0, "compile S19UTL.srvpgm.so");
        CHECK(run_proc_quiet(doc_argv) == 0, "compile NOMAIN SQL S19DOC.srvpgm.so");
        CHECK(run_proc_quiet(drv_argv) == 0, "compile TS19DOC.pgm.so bound to S19UTL+S19DOC");
    }

    h_ut = dlopen(ut_so, RTLD_NOW | RTLD_GLOBAL);
    CHECK(h_ut != NULL, "dlopen S19UTL.srvpgm.so: %s", h_ut ? "" : dlerror());
    h_doc = dlopen(doc_so, RTLD_NOW | RTLD_GLOBAL);
    CHECK(h_doc != NULL, "dlopen S19DOC.srvpgm.so: %s", h_doc ? "" : dlerror());

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S19LIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add S19LIB: %s", err);

    memset(out, ' ', 120u);
    out[120] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out;
    args[0].size = 120u;
    CHECK(ibmi_job_call_native(&job, "S19LIB", "TS19DOC", args, 1u, err, sizeof(err)) == 0,
          "call TS19DOC: %s", err);
    {
        size_t n = 120u;
        while (n > 0u && out[n - 1u] == ' ') out[--n] = '\0';
    }
    CHECK(strcmp(out, "3/2|INV-B->INV-B2|INV-B-0020|10:INV-A,20:INV-B2") == 0,
          "TS19DOC live NOMAIN SQL *SRVPGM output: got '%s'", out);

    ibmi_job_free(&job);
    if (h_doc != NULL) dlclose(h_doc);
    if (h_ut != NULL) dlclose(h_ut);
    rm_rf(dir);
}

/* ============================================================================
 * 4. Side-by-Side Live PUB400 *PGM + *SRVPGM Differential Oracle (ppcrun==ibmic)
 * ============================================================================ */
static void test_pub400_oracle_s19or(void)
{
    char dir[] = "/tmp/step19_or_XXXXXX";
    char srv_so[PATH_MAX], pgm_so[PATH_MAX], tr_path[PATH_MAX], lib_spec[PATH_MAX];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char ppc_out[112], ibmic_out[112], err[512];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    int has_savf;
    const char *expected = "1111|12.37,162.32|2026-07-22|140.50:2|INV-0042/TAG-0007";
    char sp96[193];
    void *h_srv = NULL;
    IbmiJob job;
    IbmiCallArg args[1];
    size_t i;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/step19/ROBKRAUDYB_S19_ORACLE.savf",
             (cdir != NULL && cdir[0] != '\0') ? cdir : "..");
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);
    has_savf = (access(savf_path, R_OK) == 0);
    if (!has_savf) {
        printf("  [skip: external PUB400 ppcrun oracle (step19); set IBMI_CORPUS_DIR]\n");
    }

    for (i = 0u; i < 96u; i++) { sp96[i * 2u] = '4'; sp96[i * 2u + 1u] = '0'; }
    sp96[192] = '\0';

    CHECK(mkdtemp(dir) != NULL, "mkdtemp S19OR");
    snprintf(srv_so, sizeof(srv_so), "%s/S19UTL.srvpgm.so", dir);
    snprintf(pgm_so, sizeof(pgm_so), "%s/S19OR.pgm.so", dir);
    snprintf(tr_path, sizeof(tr_path), "%s/S19OR.json", dir);

    ppc_out[0] = '\0';
    if (has_savf) {
        char *ppc_argv[] = {
            g_ppcrun, (char *)"--no-recording",
            (char *)"--lib", savf_arg,
            (char *)"--pgm", (char *)"ROBKRAUDYB/S19OR",
            (char *)"--entry", (char *)"PEP",
            (char *)"--pep-arg", sp96,
            (char *)"--services", (char *)"auto",
            (char *)"--trace", tr_path,
            NULL
        };
        CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 S19OR (*PGM) + S19UTL (*SRVPGM)");
        CHECK(extract_ppc_pep_str(tr_path, 0x00300280ULL, NULL, 96u,
                                  ppc_out, sizeof(ppc_out)) == 0,
              "extract ppcrun S19OR pOut");
    }

    {
        char *srv_argv[] = {
            g_ibmic, (char *)"--srvpgm",
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", (char *)"tests/step19",
            (char *)"-o", srv_so,
            (char *)"tests/step19/S19UTL.module.rpgle", NULL
        };
        char *pgm_argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", (char *)"tests/step19",
            (char *)"--bndsrvpgm", srv_so,
            (char *)"-o", pgm_so,
            (char *)"tests/step19/S19OR.pgm.rpgle", NULL
        };
        CHECK(run_proc_quiet(srv_argv) == 0, "compile tests/step19/S19UTL.module.rpgle -> .srvpgm.so");
        CHECK(run_proc_quiet(pgm_argv) == 0, "compile tests/step19/S19OR.pgm.rpgle -> .pgm.so");
    }

    h_srv = dlopen(srv_so, RTLD_NOW | RTLD_GLOBAL);
    CHECK(h_srv != NULL, "dlopen S19UTL.srvpgm.so: %s", h_srv ? "" : dlerror());

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S19OR=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add S19OR: %s", err);

    memset(ibmic_out, ' ', 96u);
    ibmic_out[96] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = ibmic_out;
    args[0].size = 96u;
    CHECK(ibmi_job_call_native(&job, "S19OR", "S19OR", args, 1u, err, sizeof(err)) == 0,
          "call ibmic S19OR: %s", err);
    {
        size_t n = 96u;
        while (n > 0u && ibmic_out[n - 1u] == ' ') ibmic_out[--n] = '\0';
    }

    CHECK(strcmp(ibmic_out, expected) == 0,
          "S19OR exact ibmic oracle expected '%s', got '%s'", expected, ibmic_out);
    if (has_savf) {
        CHECK(strcmp(ppc_out, ibmic_out) == 0,
              "S19OR *PGM+*SRVPGM zero-drift parity: ppcrun='%s' vs ibmic='%s'",
              ppc_out, ibmic_out);
    }

    ibmi_job_free(&job);
    if (h_srv != NULL) dlclose(h_srv);
    rm_rf(dir);
}

int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            snprintf(g_ibmic, sizeof(g_ibmic), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            snprintf(g_ppcrun, sizeof(g_ppcrun), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            snprintf(g_inc_dir, sizeof(g_inc_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            snprintf(g_cc, sizeof(g_cc), "%s", argv[++i]);
        }
    }

    test_s19utl_srvpgm_live();
    test_db2_pg_sql_pushdown();
    test_nomain_sql_srvpgm_live();
    test_pub400_oracle_s19or();

    printf("step19_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
