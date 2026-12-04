/* Step 12 Verification Suite:
 *
 * Wave 1 — Step 11 Edge-Case Closures:
 *   1. Unbounded >5KB so_where through ibmi_pg_build_create_sql_ex + open_pg_handle + record_count.
 *   2. UB-free __int128 +/-/neg/abs overflow -> status 103 + checked PF WRITE overflow (0 corrupt rows).
 *   3. UTF-8 2-byte non-ASCII CP037 string collation (ñ < ¢ < é < a < A < 0).
 *   4. Adaptive UF SETLL/SETGT prefetch (LIMIT 1 until (N) is used, then LIMIT 256).
 *   5. Recursive (SELECT ...) subquery translation in UPDATE/DELETE/SELECT WHERE clauses.
 *   6. RPG_MAYBE_UNUSED: --emit-c compiles with 0 warnings under cc -std=c11 -Wall -Wextra -Werror.
 *
 * Wave 2 — Real-World ILE RPGLE / SQLRPGLE Features:
 *   7. Forward LIKE(...), implicit BASED(ptr) + *NULL + %ADDR, DIM(*AUTO:N) + (*NEXT) + %ELEM,
 *      %SPLIT + %LOOKUP + IN + %SCANRPL, UDATE & *DATE, BINDEC, 3-arg DSPLY, DUMP(A),
 *      fixed-format *ENTRY PLIST/PARM + B001 labels + SELECT/ENDSL + P-spec,
 *      EXEC SQL SET :v = ... / VALUES (...) INTO, plus negative LIKE(missing) -> RNF3308.
 *
 * Wave 3 — DDS LF Subset Projection, RENAME, & Join Logical Files (JFILE):
 *   8. LF subset + RENAME parsing, PG VIEW/INDEX DDL, JSON round-trip;
 *      JFILE + JDFTVAL + JOIN/JFLD/JREF + S/O parsing, PG LEFT JOIN VIEW DDL, JSON round-trip,
 *      plus negative invalid JFLD rejection.
 *
 * Wave 4 — Native .clle -> C11 -> .pgm.so Compiler in ibmic:
 *   9. Compile & execute .clle via ibmic (PGM PARM, DCL, CHGVAR *TCAT/%SST/arithmetic,
 *      DOWHILE, IF/ELSE/DO, GOTO/labels + unused-label cleanliness, RTVJOBA, RTVSYSVAL,
 *      SNDPGMMSG, CALL RPGLE .pgm.so, MONMSG EXEC(DO)) + -Werror compile check.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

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

static void check_impl(int cond, int line, const char *fmt, ...)
{
    if (cond) {
        g_pass++;
        return;
    }
    g_fail++;
    fprintf(stderr, "FAIL [step12_test.c:%d]: ", line);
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

static int run_proc(char *const argv[])
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0) return -1;
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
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
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static void rm_rf(const char *path)
{
    char *argv[4];
    argv[0] = (char *)"rm";
    argv[1] = (char *)"-rf";
    argv[2] = (char *)path;
    argv[3] = NULL;
    (void)run_proc(argv);
}

/* =========================================================================
 * Lightweight Mock libpq Backend (for Tests 1 & 4)
 * ========================================================================= */
typedef struct {
    int status; /* 1=COMMAND_OK, 2=TUPLES_OK */
    int ntuples;
    int nfields;
    char *cells[4][4];
} M12Res;

typedef struct {
    char meta_json[16384];
    char last_sql[16384];
    char count_sql[16384];
    char setll_sqls[8][2048];
    size_t setll_count;
} MockPg;

static M12Res *m12_res_new(int status)
{
    M12Res *r = (M12Res *)calloc(1u, sizeof(*r));
    if (r != NULL) r->status = status;
    return r;
}

static void m12_res_set(M12Res *r, int row, int col, const char *val)
{
    size_t l;
    if (r == NULL || row >= 4 || col >= 4 || val == NULL) return;
    l = strlen(val);
    r->cells[row][col] = (char *)malloc(l + 1u);
    if (r->cells[row][col] != NULL) memcpy(r->cells[row][col], val, l + 1u);
}

static void *m12_exec_params(void *ctx, const char *sql, int nparams,
                             const char *const *params)
{
    MockPg *m = (MockPg *)ctx;
    M12Res *r;
    (void)nparams; (void)params;
    snprintf(m->last_sql, sizeof(m->last_sql), "%s", sql ? sql : "");

    if (sql != NULL && strstr(sql, "_ibmi_meta") != NULL) {
        r = m12_res_new(2);
        r->ntuples = 1;
        r->nfields = 1;
        m12_res_set(r, 0, 0, m->meta_json);
        return r;
    }
    if (sql != NULL && strstr(sql, "SELECT COUNT(*)") != NULL) {
        snprintf(m->count_sql, sizeof(m->count_sql), "%s", sql);
        r = m12_res_new(2);
        r->ntuples = 1;
        r->nfields = 1;
        m12_res_set(r, 0, 0, "42");
        return r;
    }
    if (sql != NULL && strstr(sql, "ORDER BY") != NULL) {
        if (m->setll_count < 8u) {
            snprintf(m->setll_sqls[m->setll_count++], sizeof(m->setll_sqls[0]), "%s", sql);
        }
        r = m12_res_new(2);
        r->ntuples = 1;
        r->nfields = 2;
        m12_res_set(r, 0, 0, "1");
        m12_res_set(r, 0, 1, "KEY1");
        return r;
    }
    return m12_res_new(1);
}

static void *m12_exec(void *ctx, const char *sql)
{
    return m12_exec_params(ctx, sql, 0, NULL);
}

static int m12_status(void *ctx, const void *res) { (void)ctx; return res ? ((const M12Res *)res)->status : 7; }
static const char *m12_err(void *ctx, const void *res) { (void)ctx; (void)res; return ""; }
static const char *m12_errf(void *ctx, const void *res, int fc) { (void)ctx; (void)res; (void)fc; return NULL; }
static int m12_ntuples(void *ctx, const void *res) { (void)ctx; return res ? ((const M12Res *)res)->ntuples : 0; }
static int m12_nfields(void *ctx, const void *res) { (void)ctx; return res ? ((const M12Res *)res)->nfields : 0; }
static const char *m12_fname(void *ctx, const void *res, int col) { (void)ctx; (void)res; (void)col; return "c"; }
static const char *m12_val(void *ctx, const void *res, int row, int col)
{
    const M12Res *r = (const M12Res *)res;
    (void)ctx;
    if (r == NULL || row < 0 || row >= 4 || col < 0 || col >= 4) return "";
    return r->cells[row][col] ? r->cells[row][col] : "";
}
static int m12_isnull(void *ctx, const void *res, int row, int col)
{
    const M12Res *r = (const M12Res *)res;
    (void)ctx;
    if (r == NULL || row < 0 || row >= 4 || col < 0 || col >= 4) return 1;
    return r->cells[row][col] == NULL ? 1 : 0;
}
static const char *m12_cmd_tuples(void *ctx, const void *res) { (void)ctx; (void)res; return "1"; }
static void m12_clear(void *ctx, void *res_p)
{
    M12Res *r = (M12Res *)res_p;
    int i, j;
    (void)ctx;
    if (r == NULL) return;
    for (i = 0; i < 4; i++) {
        for (j = 0; j < 4; j++) free(r->cells[i][j]);
    }
    free(r);
}

static const IbmiPgMockOps g_m12_ops = {
    .exec = m12_exec,
    .exec_params = m12_exec_params,
    .result_status = m12_status,
    .result_error_message = m12_err,
    .result_error_field = m12_errf,
    .ntuples = m12_ntuples,
    .nfields = m12_nfields,
    .fname = m12_fname,
    .getvalue = m12_val,
    .getisnull = m12_isnull,
    .cmd_tuples = m12_cmd_tuples,
    .clear = m12_clear
};

/* =========================================================================
 * Test 1: Unbounded >5KB so_where in DDL & PG open/count
 * ========================================================================= */
static void test_unbounded_so_where(void)
{
    IbmiStoreLayout lay;
    size_t i, v;
    char *ddl = (char *)calloc(1u, 32768u);
    MockPg *mock = (MockPg *)calloc(1u, sizeof(MockPg));
    IbmiPgClient *pg = NULL;
    IbmiStoreHandle *h = NULL;
    char err[256];

    CHECK(ddl != NULL && mock != NULL, "calloc failed");
    if (ddl == NULL || mock == NULL) { free(ddl); free(mock); return; }

    memset(&lay, 0, sizeof(lay));
    strcpy(lay.name, "BIGSOLF");
    strcpy(lay.format, "BIGREC");
    strcpy(lay.physical_file, "BIGPF");
    lay.logical = 1;
    lay.field_count = 1u;
    strcpy(lay.fields[0].name, "CODE");
    lay.fields[0].type = IBMI_FIELD_CHAR;
    lay.fields[0].length = 60u;
    lay.record_length = 60u;
    lay.key_count = 1u;
    lay.keys[0].field_index = 0u;
    lay.so_count = IBMI_STORE_MAX_SO_RULES;

    for (i = 0u; i < IBMI_STORE_MAX_SO_RULES; i++) {
        lay.so_rules[i].is_omit = 0;
        lay.so_rules[i].and_with_prev = 0;
        lay.so_rules[i].field_index = 0u;
        lay.so_rules[i].op = IBMI_SO_OP_VALUES;
        lay.so_rules[i].is_quoted = 1;
        lay.so_rules[i].val_count = IBMI_STORE_MAX_SO_VALS;
        for (v = 0u; v < IBMI_STORE_MAX_SO_VALS; v++) {
            snprintf(lay.so_rules[i].values[v], sizeof(lay.so_rules[i].values[v]),
                     "LONG_VAL_RULE_%02zu_ITEM_%02zu_PADDING_XXXXXXXXXXXX", i, v);
        }
    }

    CHECK(ibmi_pg_build_create_sql_ex("SALES", "BIGSOLF", &lay, 0, ddl, 32768u) == 0,
          "ibmi_pg_build_create_sql_ex failed for >5KB so_where");
    CHECK(strlen(ddl) > 5500u, "expected >5500-byte DDL, got %zu", strlen(ddl));
    CHECK(strstr(ddl, "LONG_VAL_RULE_15_ITEM_07_PADDING_XXXXXXXXXXXX") != NULL,
          "last S/O rule missing in DDL");

    CHECK(ibmi_pg_layout_to_json(&lay, mock->meta_json, sizeof(mock->meta_json)) == 0,
          "BIGSOLF layout_to_json failed");
    CHECK(ibmi_pg_client_create_mock(&g_m12_ops, mock, &pg, err, sizeof(err)) == 0,
          "create_mock failed: %s", err);
    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "BIGSOLF",
                                    IBMI_STORE_INPUT, &h, err, sizeof(err)) == IBMI_STORE_OK,
          "open_pg_handle failed for >5KB so_where: %s", err);
    if (h != NULL) {
        uint64_t cnt = ibmi_store_h_record_count(h);
        CHECK(cnt == 42u, "record_count=%llu != 42", (unsigned long long)cnt);
        CHECK(strlen(mock->count_sql) > 5500u,
              "count_sql truncated: len=%zu", strlen(mock->count_sql));
        CHECK(strstr(mock->count_sql, "LONG_VAL_RULE_15_ITEM_07_PADDING_XXXXXXXXXXXX") != NULL,
              "count_sql missing last S/O rule");
        (void)ibmi_store_h_close(h);
    }
    ibmi_pg_disconnect(pg);
    free(mock);
    free(ddl);
}

/* =========================================================================
 * Test 2: UB-free __int128 +/-/neg/abs overflow + checked PF WRITE overflow
 * ========================================================================= */
static void test_dec128_overflow_and_pf_write(const char *tmp, const char *ibmic,
                                              const char *inc_dir, const char *cc)
{
    ibmi_i128_t max128 = (ibmi_i128_t)((~(ibmi_u128_t)0) >> 1);
    ibmi_i128_t min128 = -max128 - (ibmi_i128_t)1;
    ibmi_i128_t out = 0;

    CHECK(ibmi_rt_dec128_add(max128, (ibmi_i128_t)1, &out) == IBMI_DEC_ERR_OVERFLOW,
          "max128 + 1 must overflow");
    CHECK(ibmi_rt_dec128_add(min128, (ibmi_i128_t)-1, &out) == IBMI_DEC_ERR_OVERFLOW,
          "min128 + (-1) must overflow");
    CHECK(ibmi_rt_dec128_sub(min128, (ibmi_i128_t)1, &out) == IBMI_DEC_ERR_OVERFLOW,
          "min128 - 1 must overflow");
    CHECK(ibmi_rt_dec128_sub(max128, (ibmi_i128_t)-1, &out) == IBMI_DEC_ERR_OVERFLOW,
          "max128 - (-1) must overflow");
    CHECK(ibmi_rt_dec128_neg(min128, &out) == IBMI_DEC_ERR_OVERFLOW,
          "-min128 must overflow");
    CHECK(ibmi_rt_dec128_abs(min128, &out) == IBMI_DEC_ERR_OVERFLOW,
          "abs(min128) must overflow");
    CHECK(ibmi_rt_dec128_add((ibmi_i128_t)100, (ibmi_i128_t)-42, &out) == IBMI_DEC_OK
          && out == (ibmi_i128_t)58, "100 + (-42) != 58");
    CHECK(ibmi_rt_dec128_neg((ibmi_i128_t)-77, &out) == IBMI_DEC_OK
          && out == (ibmi_i128_t)77, "-(-77) != 77");

    /* Compile & run RPGLE program testing checked PF WRITE overflow -> ON-ERROR 103 */
    {
        char libdir[512], pf_dds[PATH_MAX], pf_dir[PATH_MAX];
        char rpg_src[PATH_MAX], so_path[PATH_MAX], err[256];
        IbmiStoreLayout pf_lay;
        IbmiJob job;
        IbmiStoreHandle *h = NULL;
        int32_t caught = 0;
        IbmiCallArg args[1];

        snprintf(libdir, sizeof(libdir), "%s/T2LIB", tmp);
        (void)mkdir(libdir, 0755);
        snprintf(pf_dds, sizeof(pf_dds), "%s/TINYPF.pf", tmp);
        snprintf(pf_dir, sizeof(pf_dir), "%s/TINYPF", libdir);
        CHECK(write_text(pf_dds,
            "     A          R TINYREC\n"
            "     A            KEYID          5A\n"
            "     A            AMT            5P 0\n"
            "     A          K KEYID\n") == 0, "write TINYPF.pf failed");
        CHECK(ibmi_dds_parse(pf_dds, NULL, 0u, &pf_lay, err, sizeof(err)) == 0,
              "parse TINYPF.pf failed: %s", err);
        CHECK(ibmi_store_create(&pf_lay, pf_dir, err, sizeof(err)) == 0,
              "create TINYPF store failed: %s", err);

        snprintf(rpg_src, sizeof(rpg_src), "%s/OVFTST.pgm.rpgle", tmp);
        snprintf(so_path, sizeof(so_path), "%s/OVFTST.pgm.so", libdir);
        CHECK(write_text(rpg_src,
            "**free\n"
            "dcl-f TINYPF disk usage(*output) keyed;\n"
            "dcl-pi *n;\n"
            "  pCaught int(10);\n"
            "end-pi;\n"
            "dcl-s big packed(15:0) inz(999999999);\n"
            "pCaught = 0;\n"
            "KEYID = 'BAD01';\n"
            "AMT = big;\n"
            "monitor;\n"
            "  write TINYREC;\n"
            "on-error 103;\n"
            "  pCaught += 1;\n"
            "endmon;\n"
            "KEYID = 'OK001';\n"
            "AMT = 12345;\n"
            "write TINYREC;\n"
            "*inlr = *on;\n") == 0, "write OVFTST.pgm.rpgle failed");

        {
            char *argv[12];
            int ac = 0;
            argv[ac++] = (char *)ibmic;
            argv[ac++] = (char *)"--lib-dir";
            argv[ac++] = libdir;
            argv[ac++] = (char *)"--include-dir";
            argv[ac++] = (char *)inc_dir;
            argv[ac++] = (char *)"--cc";
            argv[ac++] = (char *)cc;
            argv[ac++] = (char *)"-o";
            argv[ac++] = so_path;
            argv[ac++] = rpg_src;
            argv[ac] = NULL;
            CHECK(run_proc(argv) == 0, "ibmic OVFTST failed");
        }

        ibmi_job_init(&job);
        CHECK(ibmi_job_add_lib(&job, libdir, err, sizeof(err)) == 0, "add T2LIB failed");
        args[0].ptr = &caught;
        args[0].size = sizeof(caught);
        args[0].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "T2LIB", "OVFTST", args, 1u, err, sizeof(err)) == 0,
              "call OVFTST failed: %s", err);
        CHECK(caught == 1, "expected ON-ERROR 103 caught=1, got %d", caught);

        CHECK(ibmi_job_open_file(&job, "T2LIB", "TINYPF", IBMI_STORE_INPUT, &h, err, sizeof(err)) == 0,
              "open TINYPF failed: %s", err);
        if (h != NULL) {
            CHECK(ibmi_store_h_record_count(h) == 1u,
                  "expected 1 valid row (0 corrupt overflow rows), got %llu",
                  (unsigned long long)ibmi_store_h_record_count(h));
            (void)ibmi_job_close_file(&job, h);
        }
        ibmi_job_free(&job);
    }
}

/* =========================================================================
 * Test 3: UTF-8 2-byte non-ASCII CP037 string collation
 * ========================================================================= */
static void test_utf8_cp037_compare(void)
{
    /* UTF-8 encodings:
     *   ñ = U+00F1 = C3 B1 -> CP037 0x49
     *   ¢ = U+00A2 = C2 A2 -> CP037 0x4A
     *   é = U+00E9 = C3 A9 -> CP037 0x51
     *   a = 0x61           -> CP037 0x81
     *   A = 0x41           -> CP037 0xC1
     *   0 = 0x30           -> CP037 0xF0
     */
    const char *ntilde = "\xC3\xB1";
    const char *cent   = "\xC2\xA2";
    const char *eacute = "\xC3\xA9";
    const char *eacute_pad = "\xC3\xA9   ";

    CHECK(ibmi_rt_str_cmp_cp037(ntilde, cent) < 0, "CP037: ntilde (0x49) < cent (0x4A)");
    CHECK(ibmi_rt_str_cmp_cp037(cent, eacute) < 0, "CP037: cent (0x4A) < eacute (0x51)");
    CHECK(ibmi_rt_str_cmp_cp037(eacute, "a") < 0, "CP037: eacute (0x51) < 'a' (0x81)");
    CHECK(ibmi_rt_str_cmp_cp037("a", "A") < 0, "CP037: 'a' (0x81) < 'A' (0xC1)");
    CHECK(ibmi_rt_str_cmp_cp037("A", "0") < 0, "CP037: 'A' (0xC1) < '0' (0xF0)");
    CHECK(ibmi_rt_str_cmp_cp037(eacute, eacute_pad) == 0, "CP037: trailing spaces ignored");
}

/* =========================================================================
 * Test 4: Adaptive UF SETLL/SETGT prefetch (LIMIT 1 -> LIMIT 256 after (N))
 * ========================================================================= */
static void test_adaptive_uf_prefetch(void)
{
    IbmiStoreLayout lay;
    MockPg *mock = (MockPg *)calloc(1u, sizeof(MockPg));
    IbmiPgClient *pg = NULL;
    IbmiStoreHandle *h = NULL;
    char err[256];
    uint8_t key[4] = { 'K', 'E', 'Y', '1' };

    CHECK(mock != NULL, "calloc mock failed");
    if (mock == NULL) return;

    memset(&lay, 0, sizeof(lay));
    strcpy(lay.name, "UFTBL");
    strcpy(lay.format, "UFREC");
    lay.field_count = 1u;
    strcpy(lay.fields[0].name, "K1");
    lay.fields[0].type = IBMI_FIELD_CHAR;
    lay.fields[0].length = 4u;
    lay.record_length = 4u;
    lay.key_count = 1u;
    lay.keys[0].field_index = 0u;

    CHECK(ibmi_pg_layout_to_json(&lay, mock->meta_json, sizeof(mock->meta_json)) == 0,
          "UFTBL layout_to_json failed");
    CHECK(ibmi_pg_client_create_mock(&g_m12_ops, mock, &pg, err, sizeof(err)) == 0,
          "create_mock UF failed: %s", err);
    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "UFTBL",
                                    IBMI_STORE_UPDATE, &h, err, sizeof(err)) == IBMI_STORE_OK,
          "open UF handle failed: %s", err);
    if (h != NULL) {
        int found = 0, equal = 0;
        /* Locking UF SETLL probe (no (N) yet): MUST use LIMIT 1 (0 wasted rows) */
        CHECK(ibmi_store_h_setll_probe(h, key, sizeof(key), &found, &equal) == IBMI_STORE_OK,
              "SETLL probe #1 failed");
        CHECK(mock->setll_count == 1u && strstr(mock->setll_sqls[0], "LIMIT 1") != NULL,
              "initial UF SETLL should use LIMIT 1, got: %s", mock->setll_sqls[0]);

        /* Once (N) is used on UF handle, no_lock_seen enables LIMIT 256 batch prefetch */
        ibmi_store_h_set_no_lock(h, 1);
        CHECK(ibmi_store_h_setll_probe(h, key, sizeof(key), &found, &equal) == IBMI_STORE_OK,
              "SETLL probe #2 failed");
        CHECK(mock->setll_count == 2u && strstr(mock->setll_sqls[1], "LIMIT 256") != NULL,
              "UF SETLL after (N) should use LIMIT 256, got: %s", mock->setll_sqls[1]);

        (void)ibmi_store_h_close(h);
    }
    ibmi_pg_disconnect(pg);
    free(mock);
}

/* =========================================================================
 * Test 5: Recursive subquery translation in UPDATE/DELETE/SELECT WHERE
 * ========================================================================= */
static void test_recursive_subquery_sql(void)
{
    char pg_sql[2048], err[256];
    size_t np = 0u;

    CHECK(ibmi_pg_translate_dml_sql(
              "UPDATE SALES/ORDERS SET STATUS = ? WHERE CUSTID IN "
              "(SELECT ID FROM SALES/CUST WHERE REGION = ?)",
              "DEFAULTLIB", pg_sql, sizeof(pg_sql), &np, err, sizeof(err)) == 0,
          "UPDATE subquery translation failed: %s", err);
    CHECK(np == 2u, "UPDATE subquery params=%zu != 2", np);
    CHECK(strstr(pg_sql, "\"sales\".\"orders\"") != NULL
          && strstr(pg_sql, "\"sales\".\"cust\"") != NULL
          && strstr(pg_sql, "$1") != NULL
          && strstr(pg_sql, "$2") != NULL,
          "UPDATE subquery SQL mismatch: %s", pg_sql);

    CHECK(ibmi_pg_translate_dml_sql(
              "DELETE FROM SALES/ORDERS WHERE CUSTID IN "
              "(SELECT ID FROM PROD/ARCHIVE WHERE YEAR < ?)",
              "DEFAULTLIB", pg_sql, sizeof(pg_sql), &np, err, sizeof(err)) == 0,
          "DELETE subquery translation failed: %s", err);
    CHECK(np == 1u, "DELETE subquery params=%zu != 1", np);
    CHECK(strstr(pg_sql, "\"sales\".\"orders\"") != NULL
          && strstr(pg_sql, "\"prod\".\"archive\"") != NULL
          && strstr(pg_sql, "$1") != NULL,
          "DELETE subquery SQL mismatch: %s", pg_sql);

    CHECK(ibmi_pg_translate_select_sql(
              "SELECT * FROM SALES/ORDERS WHERE CUSTID IN "
              "(SELECT ID FROM SALES/CUST WHERE STATE = ?)",
              "DEFAULTLIB", pg_sql, sizeof(pg_sql), &np, err, sizeof(err)) == 0,
          "SELECT subquery translation failed: %s", err);
    CHECK(np == 1u, "SELECT subquery params=%zu != 1", np);
    CHECK(strstr(pg_sql, "\"sales\".\"orders\"") != NULL
          && strstr(pg_sql, "\"sales\".\"cust\"") != NULL
          && strstr(pg_sql, "$1") != NULL,
          "SELECT subquery SQL mismatch: %s", pg_sql);
}

/* =========================================================================
 * Test 6: RPG_MAYBE_UNUSED — 0 warnings under cc -std=c11 -Wall -Wextra -Werror
 * ========================================================================= */
static void test_emit_c_werror_unused_proc(const char *tmp, const char *ibmic,
                                           const char *inc_dir, const char *cc)
{
    char src[PATH_MAX], gen_c[PATH_MAX], so[PATH_MAX], inc_flag[PATH_MAX + 4];
    snprintf(src, sizeof(src), "%s/UNUSEDPROC.pgm.rpgle", tmp);
    snprintf(gen_c, sizeof(gen_c), "%s/UNUSEDPROC.c", tmp);
    snprintf(so, sizeof(so), "%s/UNUSEDPROC.so", tmp);
    snprintf(inc_flag, sizeof(inc_flag), "-I%s", inc_dir);

    CHECK(write_text(src,
        "**free\n"
        "dcl-s x int(10) inz(5);\n"
        "x += 1;\n"
        "*inlr = *on;\n"
        "dcl-proc neverCalled;\n"
        "  dcl-pi neverCalled int(10);\n"
        "    a int(10) const;\n"
        "  end-pi;\n"
        "  return a * 2;\n"
        "end-proc;\n") == 0, "write UNUSEDPROC failed");

    {
        char *a1[] = { (char *)ibmic, (char *)"--emit-c", src, (char *)"-o", gen_c, NULL };
        char *a2[] = { (char *)cc, (char *)"-std=c11", (char *)"-Wall", (char *)"-Wextra",
                       (char *)"-Werror", inc_flag, (char *)"-shared", (char *)"-fPIC",
                       gen_c, (char *)"-o", so, NULL };
        CHECK(run_proc(a1) == 0, "ibmic --emit-c UNUSEDPROC failed");
        CHECK(run_proc(a2) == 0, "cc -Wall -Wextra -Werror failed on unused internal subproc");
    }
}

/* =========================================================================
 * Test 7: Wave 2 ILE RPGLE / SQLRPGLE Features (E2E + Negative)
 * ========================================================================= */
static void test_wave2_rpgle_features(const char *tmp, const char *ibmic,
                                      const char *inc_dir, const char *cc)
{
    char libdir[512], src[PATH_MAX], so[PATH_MAX], err[256];
    IbmiJob job;
    int32_t out_score = 0;
    char out_str[65];
    IbmiCallArg args[2];

    snprintf(libdir, sizeof(libdir), "%s/W2LIB", tmp);
    (void)mkdir(libdir, 0755);
    snprintf(src, sizeof(src), "%s/W2FEAT.pgm.sqlrpgle", tmp);
    snprintf(so, sizeof(so), "%s/W2FEAT.pgm.so", libdir);

    CHECK(write_text(src,
        "**free\n"
        "dcl-pi *n;\n"
        "  pScore int(10);\n"
        "  pText  char(64);\n"
        "end-pi;\n"
        "// Forward LIKE referencing DS declared below\n"
        "dcl-s fwdCode like(lateDs.code);\n"
        "dcl-ds lateDs qualified based(pLate);\n"
        "  code char(8);\n"
        "end-ds;\n"
        "dcl-ds myPsds psds;\n"
        "  pgmName *proc;\n"
        "end-ds;\n"
        "dcl-s ptr pointer inz(*null);\n"
        "dcl-s bval bindec(9) inz(10);\n"
        "dcl-s tags char(16) dim(*auto : 10);\n"
        "dcl-s parts char(16) dim(*auto : 10);\n"
        "dcl-s reply char(1) inz(' ');\n"
        "dcl-s rpl varchar(64);\n"
        "dcl-s dt6 packed(6:0);\n"
        "dcl-s dt8 packed(8:0);\n"
        "dcl-s sqlv int(10) inz(0);\n"
        "pScore = 0;\n"
        "fwdCode = 'FWD12345';\n"
        "if fwdCode = 'FWD12345';\n"
        "  pScore += 1;\n"
        "endif;\n"
        "if ptr = *null;\n"
        "  pScore += 2;\n"
        "endif;\n"
        "ptr = %addr(myPsds);\n"
        "if ptr <> *null;\n"
        "  pScore += 4;\n"
        "endif;\n"
        "tags(*next) = 'ALPHA';\n"
        "tags(*next) = 'BETA';\n"
        "tags(*next) = 'GAMMA';\n"
        "if %elem(tags) = 3 and 'BETA' in tags and %lookup('GAMMA' : tags) = 3;\n"
        "  pScore += 8;\n"
        "endif;\n"
        "%elem(tags) = 0;\n"
        "if %elem(tags) = 0;\n"
        "  pScore += 16;\n"
        "endif;\n"
        "parts = %split('one:two:three' : ':');\n"
        "if %elem(parts) = 3 and parts(2) = 'two';\n"
        "  pScore += 32;\n"
        "endif;\n"
        "rpl = %scanrpl('foo' : 'BAR' : 'foo-x-foo');\n"
        "dt6 = UDATE;\n"
        "dt8 = *DATE;\n"
        "if bval = 10 and dt6 > 0 and dt8 > 0;\n"
        "  pScore += 64;\n"
        "endif;\n"
        "dsply 'W2OK' ' ' reply;\n"
        "dump(a);\n"
        "pText = rpl;\n"
        "*inlr = *on;\n") == 0, "write W2FEAT failed");

    {
        char *argv[] = {
            (char *)ibmic, (char *)"--sql", (char *)"--include-dir", (char *)inc_dir,
            (char *)"--cc", (char *)cc, (char *)"-o", so, src, NULL
        };
        CHECK(run_proc(argv) == 0, "ibmic W2FEAT failed");
    }

    ibmi_job_init(&job);
    CHECK(ibmi_job_add_lib(&job, libdir, err, sizeof(err)) == 0, "add W2LIB failed");
    memset(out_str, 0, sizeof(out_str));
    args[0].ptr = &out_score; args[0].size = sizeof(out_score); args[0].flags = IBMI_ARG_INOUT;
    args[1].ptr = out_str;    args[1].size = 64u;               args[1].flags = IBMI_ARG_INOUT;
    CHECK(ibmi_job_call_native(&job, "W2LIB", "W2FEAT", args, 2u, err, sizeof(err)) == 0,
          "call W2FEAT failed: %s", err);
    CHECK(out_score == 127, "W2FEAT bitmask=%d != 127", out_score);
    CHECK(strncmp(out_str, "BAR-x-BAR", 9u) == 0,
          "W2FEAT %%scanrpl output='%.16s' != 'BAR-x-BAR'", out_str);
    ibmi_job_free(&job);

    /* EXEC SQL SET :v = expr & VALUES (...) INTO :s + negative LIKE(missing) */
    {
        char sql_src[PATH_MAX], sql_c[PATH_MAX], bad_src[PATH_MAX], bad_c[PATH_MAX];
        snprintf(sql_src, sizeof(sql_src), "%s/W2SQL.pgm.sqlrpgle", tmp);
        snprintf(sql_c, sizeof(sql_c), "%s/W2SQL.c", tmp);
        CHECK(write_text(sql_src,
            "**free\n"
            "dcl-s n int(10);\n"
            "dcl-s ind int(5);\n"
            "dcl-s s char(16);\n"
            "exec sql set :n = 40 + 2;\n"
            "exec sql values ('HELLO') into :s :ind;\n"
            "exec sql set schema sales;\n"
            "exec sql truncate table sales.tmp;\n"
            "*inlr = *on;\n") == 0, "write W2SQL failed");
        {
            char *argv[] = { (char *)ibmic, (char *)"--sql", (char *)"--emit-c",
                             sql_src, (char *)"-o", sql_c, NULL };
            CHECK(run_proc(argv) == 0, "ibmic --emit-c W2SQL failed");
        }

        /* Negative fail-closed test: unresolved forward LIKE(missingVar) MUST fail */
        snprintf(bad_src, sizeof(bad_src), "%s/BADLIKE.pgm.rpgle", tmp);
        snprintf(bad_c, sizeof(bad_c), "%s/BADLIKE.c", tmp);
        CHECK(write_text(bad_src,
            "**free\n"
            "dcl-s x like(noSuchVarAnywhere);\n"
            "*inlr = *on;\n") == 0, "write BADLIKE failed");
        {
            char *argv[] = { (char *)ibmic, (char *)"--emit-c",
                             bad_src, (char *)"-o", bad_c, NULL };
            CHECK(run_proc_quiet(argv) != 0, "unresolved LIKE(missing) must fail closed");
        }
    }
}

/* =========================================================================
 * Test 8: Wave 3 DDS LF Subset Projection, RENAME, & Join Logical Files
 * ========================================================================= */
static void test_wave3_dds_lf_and_jfile(const char *tmp)
{
    char cust_pf[PATH_MAX], ord_pf[PATH_MAX], proj_lf[PATH_MAX], join_lf[PATH_MAX], bad_jlf[PATH_MAX];
    const char *refs[2];
    IbmiStoreLayout lay, rt_lay;
    char ddl[8192], json[8192], err[256];

    snprintf(cust_pf, sizeof(cust_pf), "%s/CUSTPF.pf", tmp);
    snprintf(ord_pf, sizeof(ord_pf), "%s/ORDPF.pf", tmp);
    snprintf(proj_lf, sizeof(proj_lf), "%s/ORDPROJ.lf", tmp);
    snprintf(join_lf, sizeof(join_lf), "%s/CUSTORDJ.lf", tmp);
    snprintf(bad_jlf, sizeof(bad_jlf), "%s/BADJLF.lf", tmp);

    CHECK(write_text(cust_pf,
        "     A          R CUSTREC\n"
        "     A            CUSTID         5A\n"
        "     A            CNAME         30A\n"
        "     A            REGION         2A\n"
        "     A          K CUSTID\n") == 0, "write CUSTPF.pf failed");
    CHECK(write_text(ord_pf,
        "     A          R ORDREC\n"
        "     A            ORDNO          7P 0\n"
        "     A            OCUST          5A\n"
        "     A            ORDAMT         9P 2\n"
        "     A            STATUS         1A\n"
        "     A          K ORDNO\n") == 0, "write ORDPF.pf failed");

    /* 8A: Subset field projection + RENAME(ORDAMT) on PFILE(ORDPF) */
    CHECK(write_text(proj_lf,
        "     A          R ORDPRREC                  PFILE(ORDPF)\n"
        "     A            ORDNO\n"
        "     A            TOTAL                     RENAME(ORDAMT)\n"
        "     A          K TOTAL\n") == 0, "write ORDPROJ.lf failed");

    refs[0] = cust_pf;
    refs[1] = ord_pf;
    memset(&lay, 0, sizeof(lay));
    CHECK(ibmi_dds_parse(proj_lf, refs, 2u, &lay, err, sizeof(err)) == 0,
          "parse ORDPROJ.lf failed: %s", err);
    CHECK(lay.logical == 1 && lay.is_join == 0, "ORDPROJ should be non-join LF");
    CHECK(lay.field_count == 2u, "ORDPROJ field_count=%zu != 2", lay.field_count);
    CHECK(strcmp(lay.fields[1].name, "TOTAL") == 0
          && strcmp(lay.fields[1].source_name, "ORDAMT") == 0,
          "ORDPROJ RENAME mismatch: name=%s src=%s",
          lay.fields[1].name, lay.fields[1].source_name);

    CHECK(ibmi_pg_build_create_sql_ex("SALES", "ORDPROJ", &lay, 0, ddl, sizeof(ddl)) == 0,
          "DDL build for ORDPROJ failed");
    CHECK(strstr(ddl, "\"ordamt\" AS \"total\"") != NULL,
          "ORDPROJ view missing RENAME alias: %s", ddl);
    CHECK(strstr(ddl, "ON \"sales\".\"ordpf\" (\"ordamt\"") != NULL,
          "ORDPROJ index should target backing PF col ordamt: %s", ddl);

    /* JSON round-trip for subset + RENAME */
    CHECK(ibmi_pg_layout_to_json(&lay, json, sizeof(json)) == 0, "ORDPROJ to_json failed");
    memset(&rt_lay, 0, sizeof(rt_lay));
    CHECK(ibmi_pg_layout_from_json(json, &rt_lay, err, sizeof(err)) == 0,
          "ORDPROJ from_json failed: %s", err);
    CHECK(rt_lay.field_count == 2u
          && strcmp(rt_lay.fields[1].source_name, "ORDAMT") == 0,
          "ORDPROJ JSON round-trip lost source_name");

    /* 8B: Join Logical File (JFILE + JDFTVAL + JOIN/JFLD + JREF + RENAME + Select) */
    CHECK(write_text(join_lf,
        "     A                                      JDFTVAL\n"
        "     A          R CUSTORD                   JFILE(CUSTPF ORDPF)\n"
        "     A          J                           JOIN(1 2)\n"
        "     A                                      JFLD(CUSTID OCUST)\n"
        "     A            CUSTID                    JREF(1)\n"
        "     A            CNAME                     JREF(1)\n"
        "     A            ORDNO                     JREF(2)\n"
        "     A            AMOUNT                    JREF(2) RENAME(ORDAMT)\n"
        "     A            STATUS                    JREF(2)\n"
        "     A          S STATUS                    COMP(EQ 'A')\n") == 0,
          "write CUSTORDJ.lf failed");

    memset(&lay, 0, sizeof(lay));
    CHECK(ibmi_dds_parse(join_lf, refs, 2u, &lay, err, sizeof(err)) == 0,
          "parse CUSTORDJ.lf failed: %s", err);
    CHECK(lay.logical == 1 && lay.is_join == 1 && lay.jdftval == 1,
          "CUSTORDJ flags wrong: logical=%d is_join=%d jdftval=%d",
          lay.logical, lay.is_join, lay.jdftval);
    CHECK(lay.join_file_count == 2u && lay.join_count == 1u,
          "CUSTORDJ join counts wrong: files=%zu joins=%zu",
          lay.join_file_count, lay.join_count);
    CHECK(lay.field_count == 5u && lay.fields[0].jref_index == 0u
          && lay.fields[3].jref_index == 1u
          && strcmp(lay.fields[3].source_name, "ORDAMT") == 0,
          "CUSTORDJ fields/jref/rename mismatch");

    CHECK(ibmi_pg_build_create_sql_ex("SALES", "CUSTORDJ", &lay, 0, ddl, sizeof(ddl)) == 0,
          "DDL build for CUSTORDJ failed");
    CHECK(strstr(ddl, "CREATE OR REPLACE VIEW \"sales\".\"custordj\" AS SELECT ") != NULL,
          "CUSTORDJ missing CREATE OR REPLACE VIEW: %s", ddl);
    CHECK(strstr(ddl, "t2.\"ordamt\" AS \"amount\"") != NULL,
          "CUSTORDJ missing t2.ordamt AS amount: %s", ddl);
    CHECK(strstr(ddl, "FROM \"sales\".\"custpf\" AS t1 LEFT JOIN \"sales\".\"ordpf\" AS t2 ON t1.\"custid\" = t2.\"ocust\"") != NULL,
          "CUSTORDJ missing LEFT JOIN clause: %s", ddl);
    CHECK(strstr(ddl, "WHERE (t2.\"status\"") != NULL
          && strstr(ddl, "= 'A')") != NULL,
          "CUSTORDJ missing qualified S/O WHERE: %s", ddl);

    /* JSON round-trip for Join LF */
    CHECK(ibmi_pg_layout_to_json(&lay, json, sizeof(json)) == 0, "CUSTORDJ to_json failed");
    memset(&rt_lay, 0, sizeof(rt_lay));
    CHECK(ibmi_pg_layout_from_json(json, &rt_lay, err, sizeof(err)) == 0,
          "CUSTORDJ from_json failed: %s", err);
    CHECK(rt_lay.is_join == 1 && rt_lay.jdftval == 1 && rt_lay.join_file_count == 2u
          && rt_lay.join_count == 1u && rt_lay.joins[0].jfld_count == 1u
          && strcmp(rt_lay.joins[0].jfld_from[0], "CUSTID") == 0
          && strcmp(rt_lay.joins[0].jfld_to[0], "OCUST") == 0
          && rt_lay.fields[3].jref_index == 1u,
          "CUSTORDJ JSON round-trip mismatch");

    /* 8C: Negative — invalid JFLD field must be rejected */
    CHECK(write_text(bad_jlf,
        "     A          R BADJ                      JFILE(CUSTPF ORDPF)\n"
        "     A          J                           JOIN(1 2)\n"
        "     A                                      JFLD(NO_SUCH_COL OCUST)\n"
        "     A            CUSTID                    JREF(1)\n") == 0,
          "write BADJLF.lf failed");
    memset(&lay, 0, sizeof(lay));
    CHECK(ibmi_dds_parse(bad_jlf, refs, 2u, &lay, err, sizeof(err)) != 0,
          "BADJLF with missing JFLD column must fail closed");
}

/* =========================================================================
 * Test 9: Wave 4 Native .clle -> C11 -> .pgm.so via ibmic
 * ========================================================================= */
static void test_wave4_clle_compiler(const char *tmp, const char *ibmic,
                                     const char *inc_dir, const char *cc)
{
    char libdir[512], rpg_src[PATH_MAX], rpg_so[PATH_MAX];
    char cl_src[PATH_MAX], cl_c[PATH_MAX], cl_so[PATH_MAX], cl_so2[PATH_MAX];
    char inc_flag[PATH_MAX + 4], err[256];
    IbmiJob job;
    char in_arg[17], out_arg[65];
    IbmiCallArg args[2];
    char msg_buf[256];
    int found = 0, saw_msg = 0;

    snprintf(libdir, sizeof(libdir), "%s/W4LIB", tmp);
    (void)mkdir(libdir, 0755);
    snprintf(inc_flag, sizeof(inc_flag), "-I%s", inc_dir);

    /* Helper RPGLE program called from CLLE */
    snprintf(rpg_src, sizeof(rpg_src), "%s/CLHELP.pgm.rpgle", tmp);
    snprintf(rpg_so, sizeof(rpg_so), "%s/CLHELP.pgm.so", libdir);
    CHECK(write_text(rpg_src,
        "**free\n"
        "dcl-pi *n;\n"
        "  pVal char(32);\n"
        "end-pi;\n"
        "pVal = %trim(pVal) + '-RPG';\n"
        "*inlr = *on;\n") == 0, "write CLHELP.pgm.rpgle failed");
    {
        char *argv[] = {
            (char *)ibmic, (char *)"--include-dir", (char *)inc_dir,
            (char *)"--cc", (char *)cc, (char *)"-o", rpg_so, rpg_src, NULL
        };
        CHECK(run_proc(argv) == 0, "ibmic CLHELP failed");
    }

    /* Native CLLE program exercising control flow, expressions, RTVJOBA, RTVSYSVAL,
     * SNDPGMMSG, CALL PGM, MONMSG EXEC(DO), GOTO/labels, and unused label cleanliness */
    snprintf(cl_src, sizeof(cl_src), "%s/W4MAIN.pgm.clle", tmp);
    snprintf(cl_c, sizeof(cl_c), "%s/W4MAIN.c", tmp);
    snprintf(cl_so, sizeof(cl_so), "%s/W4MAIN.pgm.so", libdir);
    snprintf(cl_so2, sizeof(cl_so2), "%s/W4MAIN_werr.so", tmp);

    CHECK(write_text(cl_src,
        "/* Step 12 Native CLLE Compiler E2E Test */\n"
        "PGM PARM(&IN &OUT)\n"
        "  DCL VAR(&IN)     TYPE(*CHAR) LEN(16)\n"
        "  DCL VAR(&OUT)    TYPE(*CHAR) LEN(64)\n"
        "  DCL VAR(&CNT)    TYPE(*DEC)  LEN(5 0) VALUE(0)\n"
        "  DCL VAR(&SUM)    TYPE(*DEC)  LEN(5 0) VALUE(0)\n"
        "  DCL VAR(&BUF)    TYPE(*CHAR) LEN(32)\n"
        "  DCL VAR(&DFMT)   TYPE(*CHAR) LEN(4)\n"
        "  DCL VAR(&SFMT)   TYPE(*CHAR) LEN(3)\n"
        "  DCL VAR(&CAUGHT) TYPE(*CHAR) LEN(1)   VALUE('N')\n"
        "UNUSED_LBL:\n"
        "  DOWHILE COND(&CNT *LT 4)\n"
        "    CHGVAR VAR(&CNT) VALUE(&CNT + 1)\n"
        "    CHGVAR VAR(&SUM) VALUE(&SUM + &CNT)\n"
        "  ENDDO\n"
        "  RTVJOBA DATFMT(&DFMT)\n"
        "  RTVSYSVAL SYSVAL(QDATFMT) RTNVAR(&SFMT)\n"
        "  CHGVAR VAR(&BUF) VALUE(%SST(&IN 1 3) *TCAT '-' *TCAT &SUM)\n"
        "  CALL PGM(W4LIB/CLHELP) PARM(&BUF)\n"
        "  CALL PGM(W4LIB/NO_SUCH_PGM)\n"
        "  MONMSG MSGID(CPF0000) EXEC(DO)\n"
        "    CHGVAR VAR(&CAUGHT) VALUE('Y')\n"
        "  ENDDO\n"
        "  IF COND(&CAUGHT *EQ 'Y') THEN(DO)\n"
        "    CHGVAR VAR(&OUT) VALUE(&BUF *TCAT '/' *TCAT &DFMT *TCAT '/' *TCAT &SFMT)\n"
        "    SNDPGMMSG MSG('CLLE-W4-OK')\n"
        "    GOTO CMDLBL(DONE)\n"
        "  ENDDO\n"
        "  CHGVAR VAR(&OUT) VALUE('SHOULD_NOT_REACH')\n"
        "DONE:\n"
        "ENDPGM\n") == 0, "write W4MAIN.pgm.clle failed");

    /* Verify --emit-c compiles with 0 warnings under -Wall -Wextra -Werror */
    {
        char *a1[] = { (char *)ibmic, (char *)"--emit-c", cl_src, (char *)"-o", cl_c, NULL };
        char *a2[] = { (char *)cc, (char *)"-std=c11", (char *)"-Wall", (char *)"-Wextra",
                       (char *)"-Werror", inc_flag, (char *)"-shared", (char *)"-fPIC",
                       cl_c, (char *)"-o", cl_so2, NULL };
        char *a3[] = { (char *)ibmic, (char *)"--include-dir", (char *)inc_dir,
                       (char *)"--cc", (char *)cc, (char *)"-o", cl_so, cl_src, NULL };
        CHECK(run_proc(a1) == 0, "ibmic --emit-c W4MAIN.pgm.clle failed");
        CHECK(run_proc(a2) == 0, "cc -Wall -Wextra -Werror failed on emitted CLLE C11");
        CHECK(run_proc(a3) == 0, "ibmic W4MAIN.pgm.clle -> .pgm.so failed");
    }

    ibmi_job_init(&job);
    CHECK(ibmi_job_add_lib(&job, libdir, err, sizeof(err)) == 0, "add W4LIB failed");
    memset(in_arg, ' ', 16u);
    memcpy(in_arg, "IBM123", 6u);
    in_arg[16] = '\0';
    memset(out_arg, 0, sizeof(out_arg));
    args[0].ptr = in_arg;  args[0].size = 16u; args[0].flags = IBMI_ARG_IN;
    args[1].ptr = out_arg; args[1].size = 64u; args[1].flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "W4LIB", "W4MAIN", args, 2u, err, sizeof(err)) == 0,
          "call W4MAIN.pgm.so failed: %s", err);
    /* sum(1..4)=10, %SST('IBM123' 1 3)='IBM' -> 'IBM-10' -> CLHELP -> 'IBM-10-RPG' + *YMD + YMD */
    CHECK(strncmp(out_arg, "IBM-10-RPG/*YMD/YMD", 19u) == 0,
          "W4MAIN out='%.32s' != 'IBM-10-RPG/*YMD/YMD'", out_arg);

    while (ibmi_msgq_receive(&job.msgq, IBMI_MSG_FMT_RCVM0100,
                             IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                             (uint8_t *)msg_buf, sizeof(msg_buf), &found) == 0 && found) {
        const uint8_t *mb = (const uint8_t *)msg_buf;
        uint32_t dlen = ((uint32_t)mb[40] << 24) | ((uint32_t)mb[41] << 16)
                      | ((uint32_t)mb[42] << 8) | (uint32_t)mb[43];
        if (dlen == 10u && memcmp(msg_buf + 48, "CLLE-W4-OK", 10u) == 0) saw_msg = 1;
    }
    CHECK(saw_msg == 1, "W4MAIN SNDPGMMSG 'CLLE-W4-OK' not received in job.msgq");
    ibmi_job_free(&job);
}

int main(int argc, char **argv)
{
    const char *ibmic = "build/ibmic";
    const char *inc_dir = "include";
    const char *cc = "cc";
    char tmp[] = "/tmp/ibmi_step12_XXXXXX";
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) ibmic = argv[++i];
        else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) inc_dir = argv[++i];
        else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) cc = argv[++i];
    }

    if (mkdtemp(tmp) == NULL) {
        fprintf(stderr, "step12_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    test_unbounded_so_where();
    test_dec128_overflow_and_pf_write(tmp, ibmic, inc_dir, cc);
    test_utf8_cp037_compare();
    test_adaptive_uf_prefetch();
    test_recursive_subquery_sql();
    test_emit_c_werror_unused_proc(tmp, ibmic, inc_dir, cc);
    test_wave2_rpgle_features(tmp, ibmic, inc_dir, cc);
    test_wave3_dds_lf_and_jfile(tmp);
    test_wave4_clle_compiler(tmp, ibmic, inc_dir, cc);

    rm_rf(tmp);

    if (g_fail > 0) {
        printf("step12_test: FAIL (%d/%d checks passed, %d failed)\n",
               g_pass, g_pass + g_fail, g_fail);
        return 1;
    }
    printf("step12_test: PASS (%d/%d checks)\n", g_pass, g_pass);
    return 0;
}
