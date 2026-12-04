/* Step 14 Verification Suite:
 *
 * Wave 1 — Multi-Level Nested LIKEDS + Embedded SQL Dotted/Indexed Host Vars:
 *   1. 3-level LIKEDS (resp.article.id, list.items(idx).price), sub-DS copy/CLEAR,
 *      and EXEC SQL SELECT INTO / INSERT VALUES with nested dotted & indexed host vars.
 *
 * Wave 2 — Compile-Time Data Tables (CTDATA / PERRCD) + Mutable VALUE String Params:
 *   2. Named ** CTDATA(escTab) overlaid DS table + unnamed ** PERRCD(2) packed array,
 *      plus VALUE char parameter mutated locally and passed by ref without mutating caller.
 *
 * Wave 3 — PRTF REFFLD + Date/Time + RDi Position-Only Literal Lines E2E:
 *   3. PF + PRTF DDS with REF/REFFLD/DATFMT/LINE/BOX and RDi position-only literal,
 *      compiled RPGLE printing to *SPLF, verifying exact PACKED(9:2) math & spool text.
 *
 * Wave 4 — Copybook Extensions, Fixed F/MOVEL/CAT/Byte-DS DO, Globalization & CL RCVMSG:
 *   4. Case-insensitive /COPY qprotosrc/helper -> QPROTOSRC/HELPER.RPGLEINC,
 *      fixed-format 8F, MOVEL char->num, CAT (:1 and :0), byte-DS DO loop counter,
 *      national variant identifier (§amt), UTF-8 bidi mark (U+200E), DBCS SO/SI fixed
 *      column alignment, and CLLE RCVMSG without MSGID under -Wall -Wextra -Werror.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_dsp.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_savf_dspf.h"
#include "ibmi_splf.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"
#include "ibmi_term.h"
#include "ppc_json.h"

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
static char g_objdump[PATH_MAX] = "build/objdump-json";
static char g_inc_dir[PATH_MAX] = "include";
static char g_cc[256] = "cc";

static void check_impl(int cond, int line, const char *fmt, ...)
{
    if (cond) {
        g_pass++;
        return;
    }
    g_fail++;
    fprintf(stderr, "FAIL [step14_test.c:%d]: ", line);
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

static int read_text_file(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    size_t n;
    if (fp == NULL || cap == 0u) return -1;
    n = fread(buf, 1u, cap - 1u, fp);
    buf[n] = '\0';
    fclose(fp);
    return 0;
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
    (void)run_proc_quiet(argv);
}

static int compile_to_so_ex(const char *src_path, const char *out_so,
                            const char *src_root, const char *lib_dir)
{
    char *argv[14];
    int n = 0;
    argv[n++] = g_ibmic;
    argv[n++] = (char *)"--include-dir";
    argv[n++] = g_inc_dir;
    argv[n++] = (char *)"--cc";
    argv[n++] = g_cc;
    if (src_root != NULL && src_root[0] != '\0') {
        argv[n++] = (char *)"--src-root";
        argv[n++] = (char *)src_root;
    }
    if (lib_dir != NULL && lib_dir[0] != '\0') {
        argv[n++] = (char *)"--lib-dir";
        argv[n++] = (char *)lib_dir;
    }
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)out_so;
    argv[n++] = (char *)src_path;
    argv[n] = NULL;
    return run_proc_quiet(argv);
}

static int compile_to_so(const char *src_path, const char *out_so, const char *src_root)
{
    return compile_to_so_ex(src_path, out_so, src_root, NULL);
}

static void trim_right(char *dst, const char *src, size_t n)
{
    memcpy(dst, src, n);
    dst[n] = '\0';
    while (n > 0u && dst[n - 1u] == ' ') dst[--n] = '\0';
}

/* =========================================================================
 * Lightweight Mock libpq Backend for Nested LIKEDS SQL Host Vars
 * ========================================================================= */
typedef struct {
    int status;
    int ntuples;
    int nfields;
    char *cells[4][4];
} M14Res;

typedef struct {
    int insert_nparams;
    char insert_params[8][128];
    int select_calls;
} MockPg14;

static M14Res *m14_res_new(int status)
{
    M14Res *r = (M14Res *)calloc(1u, sizeof(*r));
    if (r != NULL) r->status = status;
    return r;
}

static void m14_res_set(M14Res *r, int row, int col, const char *val)
{
    size_t l;
    if (r == NULL || row >= 4 || col >= 4 || val == NULL) return;
    l = strlen(val);
    r->cells[row][col] = (char *)malloc(l + 1u);
    if (r->cells[row][col] != NULL) memcpy(r->cells[row][col], val, l + 1u);
}

static void *m14_exec_params(void *ctx, const char *sql, int nparams,
                             const char *const *params)
{
    MockPg14 *m = (MockPg14 *)ctx;
    M14Res *r;
    int i;
    if (sql != NULL && (strstr(sql, "INSERT INTO") != NULL || strstr(sql, "insert into") != NULL)) {
        m->insert_nparams = nparams;
        for (i = 0; i < nparams && i < 8; i++) {
            snprintf(m->insert_params[i], sizeof(m->insert_params[i]), "%s",
                     (params != NULL && params[i] != NULL) ? params[i] : "");
        }
        return m14_res_new(1);
    }
    if (sql != NULL && (strstr(sql, "SELECT ") != NULL || strstr(sql, "select ") != NULL)) {
        m->select_calls++;
        r = m14_res_new(2);
        r->ntuples = 1;
        r->nfields = 3;
        if (m->select_calls == 1) {
            m14_res_set(r, 0, 0, "ART001");
            m14_res_set(r, 0, 1, "WIDGET ALPHA");
            m14_res_set(r, 0, 2, "49.95");
        } else {
            m14_res_set(r, 0, 0, "ART002");
            m14_res_set(r, 0, 1, "BOLT BETA");
            m14_res_set(r, 0, 2, "12.50");
        }
        return r;
    }
    return m14_res_new(1);
}

static void *m14_exec(void *ctx, const char *sql)
{
    return m14_exec_params(ctx, sql, 0, NULL);
}

static int m14_result_status(void *ctx, const void *res)
{
    const M14Res *r = (const M14Res *)res;
    (void)ctx;
    return r ? r->status : 7;
}

static const char *m14_err(void *ctx, const void *res) { (void)ctx; (void)res; return ""; }
static const char *m14_errf(void *ctx, const void *res, int fc) { (void)ctx; (void)res; (void)fc; return NULL; }

static int m14_ntuples(void *ctx, const void *res)
{
    const M14Res *r = (const M14Res *)res;
    (void)ctx;
    return r ? r->ntuples : 0;
}

static int m14_nfields(void *ctx, const void *res)
{
    const M14Res *r = (const M14Res *)res;
    (void)ctx;
    return r ? r->nfields : 0;
}

static const char *m14_fname(void *ctx, const void *res, int col) { (void)ctx; (void)res; (void)col; return "c"; }

static const char *m14_getvalue(void *ctx, const void *res, int row, int col)
{
    const M14Res *r = (const M14Res *)res;
    (void)ctx;
    if (r == NULL || row < 0 || row >= 4 || col < 0 || col >= 4 || r->cells[row][col] == NULL) return "";
    return r->cells[row][col];
}

static int m14_getisnull(void *ctx, const void *res, int row, int col)
{
    const M14Res *r = (const M14Res *)res;
    (void)ctx;
    if (r == NULL || row < 0 || row >= 4 || col < 0 || col >= 4) return 1;
    return r->cells[row][col] == NULL ? 1 : 0;
}

static const char *m14_cmd_tuples(void *ctx, const void *res) { (void)ctx; (void)res; return "1"; }

static void m14_clear(void *ctx, void *res)
{
    M14Res *r = (M14Res *)res;
    int i, j;
    (void)ctx;
    if (r == NULL) return;
    for (i = 0; i < 4; i++) {
        for (j = 0; j < 4; j++) free(r->cells[i][j]);
    }
    free(r);
}

static const IbmiPgMockOps g_m14_ops = {
    .exec = m14_exec,
    .exec_params = m14_exec_params,
    .result_status = m14_result_status,
    .result_error_message = m14_err,
    .result_error_field = m14_errf,
    .ntuples = m14_ntuples,
    .nfields = m14_nfields,
    .fname = m14_fname,
    .getvalue = m14_getvalue,
    .getisnull = m14_getisnull,
    .cmd_tuples = m14_cmd_tuples,
    .clear = m14_clear
};

/* =========================================================================
 * Test 1: Multi-Level Nested LIKEDS + Dotted/Indexed SQL Host Variables
 * ========================================================================= */
static void test_nested_likeds_and_sql_e2e(void)
{
    char dir[] = "/tmp/step14_likeds_XXXXXX";
    char lib_spec[PATH_MAX + 16];
    char src[PATH_MAX], so[PATH_MAX], err[512];
    MockPg14 *mock = (MockPg14 *)calloc(1u, sizeof(MockPg14));
    IbmiPgClient *pg = NULL;
    IbmiJob job;
    char out_buf[160], trimmed[160];
    IbmiCallArg arg;

    if (mock == NULL || mkdtemp(dir) == NULL) {
        CHECK(0, "setup failed");
        free(mock);
        return;
    }
    snprintf(src, sizeof(src), "%s/NESTED14.pgm.sqlrpgle", dir);
    snprintf(so, sizeof(so), "%s/NESTED14.pgm.so", dir);

    CHECK(write_text(src,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-pi *n;\n"
        "  pOut char(150);\n"
        "end-pi;\n"
        "dcl-ds Article_t qualified template;\n"
        "  id char(6);\n"
        "  desc char(16);\n"
        "  price packed(7:2);\n"
        "end-ds;\n"
        "dcl-ds ArticleResponse qualified;\n"
        "  status int(10);\n"
        "  article likeds(Article_t);\n"
        "end-ds;\n"
        "dcl-ds ArticleListResponse qualified;\n"
        "  count int(10);\n"
        "  items likeds(Article_t) dim(3);\n"
        "end-ds;\n"
        "dcl-s idx int(10) inz(2);\n"
        "dcl-s clearedPrice packed(7:2) inz(99.99);\n"
        "\n"
        "exec sql SELECT id, desc, price\n"
        "  INTO :ArticleResponse.article.id,\n"
        "       :ArticleResponse.article.desc,\n"
        "       :ArticleResponse.article.price\n"
        "  FROM articles WHERE id = 'ART001';\n"
        "\n"
        "exec sql SELECT id, desc, price\n"
        "  INTO :ArticleListResponse.items(idx).id,\n"
        "       :ArticleListResponse.items(idx).desc,\n"
        "       :ArticleListResponse.items(idx).price\n"
        "  FROM articles WHERE id = 'ART002';\n"
        "\n"
        "ArticleListResponse.items(1) = ArticleResponse.article;\n"
        "ArticleResponse.article = ArticleListResponse.items(idx);\n"
        "\n"
        "exec sql INSERT INTO audit_log (id, price)\n"
        "  VALUES (:ArticleResponse.article.id, :ArticleResponse.article.price);\n"
        "\n"
        "clear ArticleResponse.article;\n"
        "clearedPrice = ArticleResponse.article.price;\n"
        "\n"
        "pOut = %trim(ArticleListResponse.items(1).id) + ':'\n"
        "     + %trim(ArticleListResponse.items(1).desc) + ':'\n"
        "     + %char(ArticleListResponse.items(1).price) + '|'\n"
        "     + %trim(ArticleListResponse.items(2).id) + ':'\n"
        "     + %char(ArticleListResponse.items(2).price) + '|'\n"
        "     + %char(clearedPrice);\n"
        "*inlr = *on;\n") == 0, "write NESTED14.pgm.sqlrpgle");

    CHECK(compile_to_so(src, so, dir) == 0, "compile NESTED14.pgm.sqlrpgle -> .so");
    CHECK(ibmi_pg_client_create_mock(&g_m14_ops, mock, &pg, err, sizeof(err)) == 0,
          "mock pg for NESTED14: %s", err);

    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SAMCO");
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);

    memset(out_buf, ' ', sizeof(out_buf));
    out_buf[150] = '\0';
    memset(&arg, 0, sizeof(arg));
    arg.ptr = out_buf;
    arg.size = 150u;
    arg.flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "TESTLIB", "NESTED14", &arg, 1u, err, sizeof(err)) == 0,
          "call NESTED14: %s", err);
    trim_right(trimmed, out_buf, 150u);
    CHECK(strcmp(trimmed, "ART001:WIDGET ALPHA:49.95|ART002:12.50|.00") == 0
          || strcmp(trimmed, "ART001:WIDGET ALPHA:49.95|ART002:12.50|0.00") == 0,
          "NESTED14 output matches (got '%s')", trimmed);
    CHECK(mock->insert_nparams == 2, "INSERT passed 2 nested host params (got %d)",
          mock->insert_nparams);
    CHECK(strcmp(mock->insert_params[0], "ART002") == 0,
          "INSERT param 0 == 'ART002' (got '%s')", mock->insert_params[0]);
    CHECK(strcmp(mock->insert_params[1], "12.50") == 0,
          "INSERT param 1 == '12.50' (got '%s')", mock->insert_params[1]);

    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
    free(mock);
    rm_rf(dir);
}

/* =========================================================================
 * Test 2: CTDATA / PERRCD Tables + Mutable VALUE String Parameters
 * ========================================================================= */
static void test_ctdata_and_mutable_value_param_e2e(void)
{
    char dir[] = "/tmp/step14_ctdata_XXXXXX";
    char lib_spec[PATH_MAX + 16];
    char src[PATH_MAX], so[PATH_MAX], err[512];
    IbmiJob job;
    char out_buf[160], trimmed[160];
    IbmiCallArg arg;

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(src, sizeof(src), "%s/CTDATA14.pgm.rpgle", dir);
    snprintf(so, sizeof(so), "%s/CTDATA14.pgm.so", dir);

    CHECK(write_text(src,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-pi *n;\n"
        "  pOut char(150);\n"
        "end-pi;\n"
        "dcl-ds *n;\n"
        "  escTab char(10) dim(3) ctdata perrcd(1);\n"
        "  escCh char(1) overlay(escTab:1);\n"
        "  escRep char(9) overlay(escTab:2);\n"
        "end-ds;\n"
        "dcl-s rates packed(5:2) dim(4) ctdata perrcd(2);\n"
        "dcl-s orig char(16) inz('ORIG');\n"
        "dcl-s res char(16);\n"
        "dcl-s sumRates packed(7:2) inz(0);\n"
        "\n"
        "res = mutateVal(orig);\n"
        "sumRates = rates(1) + rates(2) + rates(3) + rates(4);\n"
        "pOut = escCh(1) + '=' + %trim(escRep(1)) + ','\n"
        "     + escCh(2) + '=' + %trim(escRep(2)) + ','\n"
        "     + escCh(3) + '=' + %trim(escRep(3)) + '|'\n"
        "     + %char(sumRates) + '|'\n"
        "     + %trim(res) + '|' + %trim(orig);\n"
        "*inlr = *on;\n"
        "\n"
        "dcl-proc appendTag;\n"
        "  dcl-pi *n;\n"
        "    s char(16);\n"
        "  end-pi;\n"
        "  s = %trim(s) + '_TAG';\n"
        "end-proc;\n"
        "\n"
        "dcl-proc mutateVal;\n"
        "  dcl-pi *n char(16);\n"
        "    pVal char(16) value;\n"
        "  end-pi;\n"
        "  appendTag(pVal);\n"
        "  return pVal;\n"
        "end-proc;\n"
        "** CTDATA(escTab)\n"
        "&amp;     \n"
        "<lt;      \n"
        ">gt;      \n"
        "** CTDATA(rates)\n"
        "0125002500\n"
        "0052500725\n") == 0, "write CTDATA14.pgm.rpgle");

    CHECK(compile_to_so(src, so, dir) == 0, "compile CTDATA14.pgm.rpgle -> .so");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);

    memset(out_buf, ' ', sizeof(out_buf));
    out_buf[150] = '\0';
    memset(&arg, 0, sizeof(arg));
    arg.ptr = out_buf;
    arg.size = 150u;
    arg.flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "TESTLIB", "CTDATA14", &arg, 1u, err, sizeof(err)) == 0,
          "call CTDATA14: %s", err);
    trim_right(trimmed, out_buf, 150u);
    CHECK(strcmp(trimmed, "&=amp;,<=lt;,>=gt;|50.00|ORIG_TAG|ORIG") == 0,
          "CTDATA14 output == '&=amp;,<=lt;,>=gt;|50.00|ORIG_TAG|ORIG' (got '%s')", trimmed);

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* =========================================================================
 * Test 3: PRTF REFFLD + Date/Time + RDi Position-Only Literal Lines E2E
 * ========================================================================= */
static void test_prtf_reffld_and_rdi_report_e2e(void)
{
    char dir[] = "/tmp/step14_prtf_XXXXXX";
    char spool_dir[PATH_MAX], lib_spec[PATH_MAX + 16];
    char pf_path[PATH_MAX], prtf_path[PATH_MAX], src[PATH_MAX], so[PATH_MAX], err[512];
    IbmiPrtfDef prtf_def;
    IbmiJob job;
    char out_buf[64], trimmed[64], spl_txt[4096];
    IbmiCallArg arg;
    IbmiSplfMeta *splfs = NULL;
    size_t splf_cnt = 0u;

    const char *pf_dds =
        "     A          R ORDFMT\n"
        "     A            ORDID          6A\n"
        "     A            TOTNET         9P 2\n"
        "     A            TOTVAT         9P 2\n"
        "     A            TOTTOT         9P 2\n";

    /* Authentic fixed-column PRTF DDS with file-level REF, REFFLD, DATFMT,
     * COLHDG, LINE, BOX, 'L' date field, and RDi position-only line followed
     * by a literal constant line (SAMCO ORD500O.PRTF pattern). */
    const char *prtf_dds =
        "     A                                      REF(*LIBL/ORDPF)\n"
        "     A          R HEADER                    SKIPB(3)\n"
        "     A                                      BOX(1 1 5 70 *NARROW)\n"
        "     A                                      LINE(2 1 68 *HRZ)\n"
        "     A                                     2\n"
        "     A                                      'INVOICE SUMMARY'\n"
        "     A            PRTDATE         L    2 40\n"
        "     A                                      DATFMT(*ISO)\n"
        "     A          R DETAIL                    SPACEB(1)\n"
        "     A            ORDID     R             1\n"
        "     A                                      REFFLD(ORDFMT/ORDID *LIBL/ORDPF)\n"
        "     A            TOTNET    R            15\n"
        "     A                                      REFFLD(ORDFMT/TOTNET *LIBL/ORDPF)\n"
        "     A                                      EDTCDE(1)\n"
        "     A                                      COLHDG('Net')\n"
        "     A            TOTVAT    R            30\n"
        "     A                                      REFFLD(ORDFMT/TOTVAT *LIBL/ORDPF)\n"
        "     A                                      EDTCDE(1)\n"
        "     A            TOTTOT    R            45\n"
        "     A                                      REFFLD(ORDFMT/TOTTOT *LIBL/ORDPF)\n"
        "     A                                      EDTCDE(1)\n";

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(spool_dir, sizeof(spool_dir), "%s/spool", dir);
    CHECK(mkdir(spool_dir, 0755) == 0, "mkdir spool_dir");
    snprintf(pf_path, sizeof(pf_path), "%s/ORDPF.PF", dir);
    snprintf(prtf_path, sizeof(prtf_path), "%s/INV500O.PRTF", dir);
    snprintf(src, sizeof(src), "%s/PRTF14.pgm.rpgle", dir);
    snprintf(so, sizeof(so), "%s/PRTF14.pgm.so", dir);

    CHECK(write_text(pf_path, pf_dds) == 0, "write ORDPF.PF");
    CHECK(write_text(prtf_path, prtf_dds) == 0, "write INV500O.PRTF");

    /* Verify direct PRTF parser metadata */
    memset(&prtf_def, 0, sizeof(prtf_def));
    CHECK(ibmi_prtf_parse_dds(prtf_dds, "INV500O", &prtf_def, err, sizeof(err)) == 0,
          "parse INV500O.PRTF: %s", err);
    CHECK(strcmp(prtf_def.ref_file, "ORDPF") == 0,
          "PRTF file-level ref_file == 'ORDPF' (got '%s')", prtf_def.ref_file);
    CHECK(prtf_def.fmt_count == 2u, "PRTF fmt_count == 2 (got %zu)", prtf_def.fmt_count);
    CHECK(prtf_def.fmts[0].field_count == 2u
          && prtf_def.fmts[0].fields[0].is_const
          && strcmp(prtf_def.fmts[0].fields[0].text, "INVOICE SUMMARY") == 0,
          "RDi position-only line attached 'INVOICE SUMMARY' constant");
    CHECK(prtf_def.fmts[0].fields[1].data_type == 'L'
          && prtf_def.fmts[0].fields[1].width == 10u,
          "PRTDATE parsed as 'L' width 10");
    CHECK(prtf_def.fmts[1].field_count == 4u
          && strcmp(prtf_def.fmts[1].fields[1].ref_file, "ORDPF") == 0
          && strcmp(prtf_def.fmts[1].fields[1].ref_field, "TOTNET") == 0,
          "TOTNET parsed REFFLD -> ORDPF/TOTNET");

    CHECK(write_text(src,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-f INV500O printer;\n"
        "dcl-pi *n;\n"
        "  pOut char(40);\n"
        "end-pi;\n"
        "PRTDATE = d'2026-11-28';\n"
        "write HEADER;\n"
        "ORDID = 'INV001';\n"
        "TOTNET = 100.00;\n"
        "TOTVAT = 19.50;\n"
        "TOTTOT = TOTNET + TOTVAT;\n"
        "write DETAIL;\n"
        "pOut = %trim(ORDID) + ':' + %char(TOTTOT);\n"
        "*inlr = *on;\n") == 0, "write PRTF14.pgm.rpgle");

    CHECK(compile_to_so(src, so, dir) == 0, "compile PRTF14.pgm.rpgle -> .so");

    ibmi_job_init(&job);
    ibmi_job_set_spool_dir(&job, spool_dir);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);

    memset(out_buf, ' ', sizeof(out_buf));
    out_buf[40] = '\0';
    memset(&arg, 0, sizeof(arg));
    arg.ptr = out_buf;
    arg.size = 40u;
    arg.flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "TESTLIB", "PRTF14", &arg, 1u, err, sizeof(err)) == 0,
          "call PRTF14: %s", err);
    trim_right(trimmed, out_buf, 40u);
    CHECK(strcmp(trimmed, "INV001:119.50") == 0,
          "PRTF14 output == 'INV001:119.50' (got '%s')", trimmed);

    CHECK(ibmi_splf_list(spool_dir, NULL, NULL, NULL, &splfs, &splf_cnt, err, sizeof(err)) == 0
          && splf_cnt == 1u, "PRTF14 persisted 1 *SPLF (got %zu): %s", splf_cnt, err);
    if (splf_cnt >= 1u) {
        memset(spl_txt, 0, sizeof(spl_txt));
        CHECK(read_text_file(splfs[0].text_path, spl_txt, sizeof(spl_txt)) == 0,
              "read spooled text %s", splfs[0].text_path);
        CHECK(strstr(spl_txt, "INVOICE SUMMARY") != NULL,
              "spooled output contains 'INVOICE SUMMARY' (got '%s')", spl_txt);
        CHECK(strstr(spl_txt, "INV001") != NULL,
              "spooled output contains 'INV001' (got '%s')", spl_txt);
    }
    free(splfs);

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* =========================================================================
 * Test 4: Copybook Extension, Fixed F / MOVEL / CAT / Byte-DS DO,
 *         Globalization (§var, U+200E bidi, DBCS SO/SI), & CLLE RCVMSG
 * ========================================================================= */
static void test_fixed_extensions_globalization_and_cl_e2e(void)
{
    char dir[] = "/tmp/step14_glob_XXXXXX";
    char qproto[PATH_MAX], cpy_path[PATH_MAX], lib_spec[PATH_MAX + 16];
    char src[PATH_MAX], so[PATH_MAX], cl_src[PATH_MAX], cl_c[PATH_MAX], cl_o[PATH_MAX];
    char err[512], out_buf[160], trimmed[160];
    IbmiJob job;
    IbmiCallArg arg;

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(qproto, sizeof(qproto), "%s/QPROTOSRC", dir);
    CHECK(mkdir(qproto, 0755) == 0, "mkdir QPROTOSRC");
    snprintf(cpy_path, sizeof(cpy_path), "%s/QPROTOSRC/HELPER.RPGLEINC", dir);
    snprintf(src, sizeof(src), "%s/GLOB14.pgm.rpgle", dir);
    snprintf(so, sizeof(so), "%s/GLOB14.pgm.so", dir);
    snprintf(cl_src, sizeof(cl_src), "%s/CLRCV14.pgm.clle", dir);
    snprintf(cl_c, sizeof(cl_c), "%s/CLRCV14.c", dir);
    snprintf(cl_o, sizeof(cl_o), "%s/CLRCV14.o", dir);

    /* Case-insensitive /COPY qprotosrc/helper -> QPROTOSRC/HELPER.RPGLEINC */
    CHECK(write_text(cpy_path,
        "     D CPY_FACTOR      C                   CONST(3)\n") == 0,
        "write QPROTOSRC/HELPER.RPGLEINC");

    /* Fixed-format RPGLE combining:
     *  - /COPY qprotosrc/helper (extensionless + lowercase)
     *  - D-spec 7P 2 decimal arithmetic
     *  - Unnamed byte-backed DS with loop counter `idx` (BBS400 GETMD5HASH pattern)
     *  - National variant identifier `§amt` + UTF-8 bidi mark U+200E (\xE2\x80\x8E)
     *  - MOVEL char -> numeric (BBS400 CBKHEADER pattern)
     *  - CAT with :1 and :0
     *  - DBCS SO/SI fixed-column CAT (SAMCO CHS.RPGLE pattern)
     *  - Byte-backed DS subfield DO loop counter (1..5 -> sum = 15) */
    CHECK(write_text(src,
        "     H DFTACTGRP(*NO)\n"
        "      /copy qprotosrc/helper\n"
        "     D GLOB14          PR\n"
        "     D   pOut                       150A\n"
        "     D GLOB14          PI\n"
        "     D   pOut                       150A\n"
        "     D decVal          S              7P 2 INZ(2.50)\n"
        "     D numStr          S              5A   INZ('00125')\n"
        "     D numOut          S              5P 0 INZ(0)\n"
        "     D cat1            S             16A\n"
        "     D cat2            S             16A\n"
        "     D dbcsOut         S             20A\n"
        "     D \xC2\xA7" "amt            S              7P 2 INZ(10.00)\n"
        "     D sumLoop         S              5P 0 INZ(0)\n"
        "     D                 DS\n"
        "     D   idx                          5I 0\n"
        "     D   idxByte                      1A   OVERLAY(idx:2)\n"
        "     C                   MOVEL     numStr        numOut\n"
        "     C     'HELLO'       CAT       'WORLD':1     cat1\n"
        "     C     'AB'          CAT       'CD':0        cat2\n"
        "     C     '\xE5\x8D\xB3\xE5\x8F\xAF'      CAT       '\xE5\x8A\xA0'          dbcsOut\n"
        "     C     1             DO        5             idx\n"
        "     C                   EVAL      sumLoop = sumLoop + idx\n"
        "     C                   ENDDO\n"
        "     C                   EVAL      \xC2\xA7" "amt = (\xC2\xA7" "amt + decVal) * CPY_FACTOR\xE2\x80\x8E\n"
        "     C                   EVAL      pOut = %char(numOut) + '|' + %trim(cat1)\n"
        "     C                               + '|' + %trim(cat2) + '|'\n"
        "     C                               + %char(sumLoop) + '|'\n"
        "     C                               + %char(\xC2\xA7" "amt) + '|'\n"
        "     C                               + %trim(dbcsOut)\n"
        "     C                   EVAL      *INLR = *ON\n") == 0,
        "write GLOB14.pgm.rpgle");

    CHECK(compile_to_so(src, so, dir) == 0, "compile GLOB14.pgm.rpgle -> .so");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);

    memset(out_buf, ' ', sizeof(out_buf));
    out_buf[150] = '\0';
    memset(&arg, 0, sizeof(arg));
    arg.ptr = out_buf;
    arg.size = 150u;
    arg.flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "TESTLIB", "GLOB14", &arg, 1u, err, sizeof(err)) == 0,
          "call GLOB14: %s", err);
    trim_right(trimmed, out_buf, 150u);
    CHECK(strcmp(trimmed, "125|HELLO WORLD|ABCD|15|37.50|\xE5\x8D\xB3\xE5\x8F\xAF\xE5\x8A\xA0") == 0,
          "GLOB14 output matches (got '%s')", trimmed);

    /* CLLE RCVMSG without MSGID() must emit clean C under -Wall -Wextra -Werror */
    CHECK(write_text(cl_src,
        "PGM\n"
        "  DCL VAR(&ERRMSG) TYPE(*CHAR) LEN(80)\n"
        "  RCVMSG MSGTYPE(*EXCP) MSG(&ERRMSG)\n"
        "ENDPGM\n") == 0, "write CLRCV14.pgm.clle");
    {
        char *emit_argv[] = {
            g_ibmic, (char *)"--emit-c", (char *)"--src-root", dir,
            (char *)"-o", cl_c, cl_src, NULL
        };
        char inc_flag[PATH_MAX + 4];
        snprintf(inc_flag, sizeof(inc_flag), "-I%s", g_inc_dir);
        CHECK(run_proc_quiet(emit_argv) == 0, "ibmic --emit-c CLRCV14.pgm.clle");
        {
            char *cc_argv[] = {
                g_cc, (char *)"-std=c11", (char *)"-D_POSIX_C_SOURCE=200809L",
                (char *)"-Wall", (char *)"-Wextra", (char *)"-Werror",
                inc_flag, (char *)"-c", cl_c, (char *)"-o", cl_o, NULL
            };
            CHECK(run_proc_quiet(cc_argv) == 0, "cc -Wall -Wextra -Werror CLRCV14.c");
        }
    }

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* =========================================================================
 * Test 5: Differential Ground-Truth Oracle — Real PUB400 *PGM Binary (ppcrun)
 *         vs Native Linux ibmic (.so) Execution (Zero-Drift Verification)
 * ========================================================================= */
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static char decode_ebcdic273_byte(uint8_t b)
{
    if (b == 0x40u) return ' ';
    if (b == 0x4Bu) return '.';
    if (b == 0x4Cu) return '<';
    if (b == 0x50u) return '&';
    if (b == 0x5Cu) return '*';
    if (b == 0x5Eu) return ';';
    if (b == 0x60u) return '-';
    if (b == 0x6Bu) return ',';
    if (b == 0x6Du) return '_';
    if (b == 0x6Eu) return '>';
    if (b == 0x7Au) return ':';
    if (b == 0x7Eu) return '=';
    if (b == 0xBBu || b == 0x4Fu) return '|';
    if (b >= 0x81u && b <= 0x89u) return (char)('a' + (b - 0x81u));
    if (b >= 0x91u && b <= 0x99u) return (char)('j' + (b - 0x91u));
    if (b >= 0xA2u && b <= 0xA9u) return (char)('s' + (b - 0xA2u));
    if (b >= 0xC1u && b <= 0xC9u) return (char)('A' + (b - 0xC1u));
    if (b >= 0xD1u && b <= 0xD9u) return (char)('J' + (b - 0xD1u));
    if (b >= 0xE2u && b <= 0xE9u) return (char)('S' + (b - 0xE2u));
    if (b >= 0xF0u && b <= 0xF9u) return (char)('0' + (b - 0xF0u));
    return '?';
}

/* Parse ppcrun JSON trace mem_writes into [base_addr, base_addr + len),
 * then decode EBCDIC CCSID 273 bytes into trimmed ASCII out_str. */
static int extract_ppc_pep_str(const char *trace_path, uint64_t base_addr,
                               size_t len, char *out_str, size_t out_cap)
{
    FILE *fp = fopen(trace_path, "rb");
    long sz;
    char *json;
    uint8_t *buf;
    const char *p;
    size_t i;

    if (fp == NULL || len == 0u || out_str == NULL || out_cap <= len) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    sz = ftell(fp);
    if (sz <= 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    json = (char *)malloc((size_t)sz + 1u);
    buf = (uint8_t *)malloc(len);
    if (json == NULL || buf == NULL) {
        free(json); free(buf); fclose(fp);
        return -1;
    }
    if (fread(json, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(json); free(buf); fclose(fp);
        return -1;
    }
    json[sz] = '\0';
    fclose(fp);
    memset(buf, 0x40u, len);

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
            if (addr >= base_addr && addr < base_addr + len) {
                size_t off = (size_t)(addr - base_addr);
                for (j = 0u; j < nbytes && off + j < len; j++) {
                    int hi = hex_nibble(hx[j * 2u]);
                    int lo = hex_nibble(hx[j * 2u + 1u]);
                    if (hi >= 0 && lo >= 0) {
                        buf[off + j] = (uint8_t)((hi << 4) | lo);
                    }
                }
            }
            p = vx;
        }
        p = end_arr + 1;
    }

    for (i = 0u; i < len; i++) {
        out_str[i] = decode_ebcdic273_byte(buf[i]);
    }
    out_str[len] = '\0';
    while (len > 0u && out_str[len - 1u] == ' ') out_str[--len] = '\0';

    free(json);
    free(buf);
    return 0;
}

static const char *s14_corpus_root(void)
{
    const char *e = getenv("IBMI_CORPUS_DIR");
    return (e != NULL && e[0] != '\0') ? e : "..";
}

static void test_pub400_ppcrun_vs_ibmic_differential_oracle(void)
{
    char dir[] = "/tmp/step14_oracle_XXXXXX";
    char lib_spec[PATH_MAX + 16];
    char so_s14[PATH_MAX], so_d2[PATH_MAX], tr_path[PATH_MAX], err[512];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char samco_dir[PATH_MAX], src_s14[PATH_MAX + 64], src_d2[PATH_MAX + 64];
    const char *croot = s14_corpus_root();
    IbmiJob job;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/samco/ROBKRAUDYB_SAMCO_ORACLE.savf", croot);
    snprintf(samco_dir, sizeof(samco_dir), "%s/c/tests/samco", croot);
    snprintf(src_s14, sizeof(src_s14), "%s/STEP14OR.pgm.rpgle", samco_dir);
    snprintf(src_d2, sizeof(src_d2), "%s/DAT002.pgm.rpgle", samco_dir);
    if (access(savf_path, R_OK) != 0 || access(src_s14, R_OK) != 0) {
        return;
    }
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(so_s14, sizeof(so_s14), "%s/STEP14OR.pgm.so", dir);
    snprintf(so_d2, sizeof(so_d2), "%s/DAT002.pgm.so", dir);

    CHECK(compile_to_so(src_s14, so_s14, samco_dir) == 0,
          "compile STEP14OR.pgm.rpgle -> .so");
    CHECK(compile_to_so(src_d2, so_d2, samco_dir) == 0,
          "compile DAT002.pgm.rpgle -> .so");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);

    /* 5A: STEP14OR — Real PUB400 *PGM binary on ppcrun vs ibmic native .so */
    {
        char ppc_out[128], ibmic_raw[128], ibmic_out[128];
        IbmiCallArg arg;
        snprintf(tr_path, sizeof(tr_path), "%s/step14or.json", dir);
        {
            char *ppc_argv[] = {
                g_ppcrun, (char *)"--lib", (char *)savf_arg,
                (char *)"--pgm", (char *)"STEP14OR",
                (char *)"--pep-arg", (char *)"40404040404040404040404040404040",
                (char *)"--trace", tr_path, NULL
            };
            CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 STEP14OR *PGM");
        }
        CHECK(extract_ppc_pep_str(tr_path, 0x300090ULL, 100u, ppc_out, sizeof(ppc_out)) == 0,
              "extract ppcrun STEP14OR PEP param 0");

        memset(ibmic_raw, ' ', sizeof(ibmic_raw));
        ibmic_raw[100] = '\0';
        memset(&arg, 0, sizeof(arg));
        arg.ptr = ibmic_raw;
        arg.size = 100u;
        arg.flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "TESTLIB", "STEP14OR", &arg, 1u, err, sizeof(err)) == 0,
              "call ibmic STEP14OR .so: %s", err);
        trim_right(ibmic_out, ibmic_raw, 100u);

        CHECK(strcmp(ppc_out, ibmic_out) == 0,
              "STEP14OR zero-drift parity: ppcrun='%s' vs ibmic='%s'", ppc_out, ibmic_out);
        CHECK(strcmp(ppc_out, "ART001:49.95|ART002:12.50|.00|&=amp;,<=lt;,>=gt;|50.00|ORIG_TAG|ORIG") == 0,
              "STEP14OR exact oracle string (got '%s')", ppc_out);
    }

    /* 5B: Unmodified SAMCO DAT002 — Real PUB400 *PGM binary vs ibmic .so (dat8=0 & *HIVAL) */
    {
        static const struct {
            const char *label;
            const char *pep_hex;
            uint8_t packed5[5];
            const char *expected_date;
        } cases[2] = {
            { "ZERO",  "000000000f", { 0x00u, 0x00u, 0x00u, 0x00u, 0x0Fu }, "1940-01-01" },
            { "HIVAL", "099999999f", { 0x09u, 0x99u, 0x99u, 0x99u, 0x9Fu }, "2039-12-31" }
        };
        size_t ci;
        for (ci = 0u; ci < 2u; ci++) {
            char ppc_date[32], ppc_sqlst[16];
            uint8_t in_pk[5];
            char out_date[16], out_sqlst[8], fn_name[140], sp_name[130], msg_txt[74];
            int16_t dat8_ind = 0, date_ind = 9;
            char ibmic_date[16], ibmic_sqlst[8];
            IbmiCallArg args[8];

            snprintf(tr_path, sizeof(tr_path), "%s/dat002_%s.json", dir, cases[ci].label);
            {
                char *ppc_argv[] = {
                    g_ppcrun, (char *)"--lib", (char *)savf_arg,
                    (char *)"--pgm", (char *)"DAT002",
                    (char *)"--pep-arg", (char *)cases[ci].pep_hex,
                    (char *)"--pep-arg", (char *)"40404040404040404040",
                    (char *)"--pep-arg", (char *)"0000",
                    (char *)"--pep-arg", (char *)"0009",
                    (char *)"--pep-arg", (char *)"4040404040",
                    (char *)"--pep-arg", (char *)"40404040",
                    (char *)"--pep-arg", (char *)"40404040",
                    (char *)"--pep-arg", (char *)"0000",
                    (char *)"--trace", tr_path, NULL
                };
                CHECK(run_proc_quiet(ppc_argv) == 0,
                      "ppcrun PUB400 SAMCO DAT002 (%s)", cases[ci].label);
            }
            CHECK(extract_ppc_pep_str(tr_path, 0x3000B0ULL, 10u, ppc_date, sizeof(ppc_date)) == 0,
                  "extract ppcrun DAT002 (%s) date", cases[ci].label);
            CHECK(extract_ppc_pep_str(tr_path, 0x300110ULL, 5u, ppc_sqlst, sizeof(ppc_sqlst)) == 0,
                  "extract ppcrun DAT002 (%s) SQL_State", cases[ci].label);

            memcpy(in_pk, cases[ci].packed5, 5u);
            memset(out_date, ' ', sizeof(out_date));
            memset(out_sqlst, ' ', sizeof(out_sqlst));
            memset(fn_name, ' ', sizeof(fn_name));
            memset(sp_name, ' ', sizeof(sp_name));
            memset(msg_txt, 0, sizeof(msg_txt));
            memset(args, 0, sizeof(args));
            args[0].ptr = in_pk;    args[0].size = 5u;   args[0].flags = IBMI_ARG_IN;
            args[1].ptr = out_date; args[1].size = 10u;  args[1].flags = IBMI_ARG_INOUT;
            args[2].ptr = &dat8_ind;args[2].size = 2u;   args[2].flags = IBMI_ARG_IN;
            args[3].ptr = &date_ind;args[3].size = 2u;   args[3].flags = IBMI_ARG_INOUT;
            args[4].ptr = out_sqlst;args[4].size = 5u;   args[4].flags = IBMI_ARG_INOUT;
            args[5].ptr = fn_name;  args[5].size = 139u; args[5].flags = IBMI_ARG_IN;
            args[6].ptr = sp_name;  args[6].size = 128u; args[6].flags = IBMI_ARG_IN;
            args[7].ptr = msg_txt;  args[7].size = 72u;  args[7].flags = IBMI_ARG_INOUT;

            CHECK(ibmi_job_call_native(&job, "TESTLIB", "DAT002", args, 8u, err, sizeof(err)) == 0,
                  "call ibmic SAMCO DAT002 (%s): %s", cases[ci].label, err);
            trim_right(ibmic_date, out_date, 10u);
            trim_right(ibmic_sqlst, out_sqlst, 5u);

            CHECK(strcmp(ppc_date, ibmic_date) == 0 && strcmp(ppc_date, cases[ci].expected_date) == 0,
                  "DAT002 (%s) zero-drift date parity: ppcrun='%s' vs ibmic='%s' (expected '%s')",
                  cases[ci].label, ppc_date, ibmic_date, cases[ci].expected_date);
            CHECK(strcmp(ppc_sqlst, ibmic_sqlst) == 0 && strcmp(ppc_sqlst, "00000") == 0,
                  "DAT002 (%s) zero-drift SQL_State parity: ppcrun='%s' vs ibmic='%s'",
                  cases[ci].label, ppc_sqlst, ibmic_sqlst);
            CHECK(date_ind == 0, "DAT002 (%s) date_ind == 0 (got %d)", cases[ci].label, (int)date_ind);
        }
    }

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* =========================================================================
 * Test 6: McOnTobi Differential Oracle — Real PUB400 ORD900 (*PGM) vs ibmic
 *         (Keyed LF SETGT *HIVAL + READP + *LOCK IN/OUT *DTAARA LASTORDNO)
 * ========================================================================= */
static void test_mcontobi_ord900_differential_oracle(void)
{
    const char *croot = s14_corpus_root();
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char dds_ord[PATH_MAX], dds_ord1[PATH_MAX], src_dir[PATH_MAX], src_ord900[PATH_MAX];
    char dir[] = "/tmp/step14_ord900_XXXXXX";
    char ord_dir[PATH_MAX], ord1_dir[PATH_MAX], dta_out[PATH_MAX];
    char so_ord900[PATH_MAX], file_arg[PATH_MAX + 16], lib_spec[PATH_MAX + 16];
    char err[512], dta_buf[256];
    const char *refs[1];
    IbmiStoreLayout pf_lay, lf_lay;
    IbmiStore *st = NULL;
    IbmiJob job;
    int64_t ppc_val = -1, ibmic_val = -1;
    static const int64_t orids[3] = { 7, 14, 31 };
    size_t i;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/mcontobi/ROBKRAUDY2_ORD900.savf", croot);
    snprintf(dds_ord, sizeof(dds_ord), "%s/c/tests/ord900/ORDER.pf.dds", croot);
    snprintf(dds_ord1, sizeof(dds_ord1), "%s/c/tests/ord900/ORDER1.lf.dds", croot);
    snprintf(src_dir, sizeof(src_dir), "%s/c/tests/mcontobi", croot);
    snprintf(src_ord900, sizeof(src_ord900), "%s/c/tests/mcontobi/ORD900.pgm.rpgle", croot);
    if (access(savf_path, R_OK) != 0 || access(src_ord900, R_OK) != 0 ||
        access(dds_ord, R_OK) != 0 || access(dds_ord1, R_OK) != 0) {
        return;
    }
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDY2=%s", savf_path);

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(ord_dir, sizeof(ord_dir), "%s/ORDER", dir);
    snprintf(ord1_dir, sizeof(ord1_dir), "%s/ORDER1", dir);
    snprintf(dta_out, sizeof(dta_out), "%s/lastordno.out", dir);
    snprintf(so_ord900, sizeof(so_ord900), "%s/ORD900.pgm.so", dir);

    memset(&pf_lay, 0, sizeof(pf_lay));
    memset(&lf_lay, 0, sizeof(lf_lay));
    refs[0] = dds_ord;
    CHECK(ibmi_dds_parse(dds_ord, NULL, 0u, &pf_lay, err, sizeof(err)) == 0,
          "parse ORDER.pf.dds: %s", err);
    CHECK(ibmi_dds_parse(dds_ord1, refs, 1u, &lf_lay, err, sizeof(err)) == 0,
          "parse ORDER1.lf.dds: %s", err);
    CHECK(ibmi_store_create(&pf_lay, ord_dir, err, sizeof(err)) == 0, "create ORDER: %s", err);
    CHECK(ibmi_store_open(ord_dir, IBMI_STORE_UPDATE, &st, err, sizeof(err)) == IBMI_STORE_OK,
          "open ORDER: %s", err);
    for (i = 0u; i < 3u; i++) {
        uint8_t rec[64];
        uint64_t rrn = 0u;
        memset(rec, 0x40u, sizeof(rec));
        CHECK(ibmi_dec_packed_encode_i64(orids[i], 6u, rec, 4u) == 0, "pack ORID %zu", i);
        CHECK(ibmi_store_write(st, rec, pf_lay.record_length, &rrn) == IBMI_STORE_OK,
              "write ORDER row %zu", i);
    }
    (void)ibmi_store_close(st);
    st = NULL;
    CHECK(ibmi_store_create(&lf_lay, ord1_dir, err, sizeof(err)) == 0, "create ORDER1: %s", err);

    /* Run real PUB400 McOnTobi ORD900 *PGM via ppcrun */
    snprintf(file_arg, sizeof(file_arg), "ORDER1=%s", ord1_dir);
    {
        char *ppc_argv[] = {
            g_ppcrun,
            (char *)"--lib", savf_arg,
            (char *)"--pgm", (char *)"ORD900",
            (char *)"--file", file_arg,
            (char *)"--data-area", (char *)"LASTORDNO=PACKED:6:0:60719",
            (char *)"--data-area-out", dta_out,
            NULL
        };
        CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 McOnTobi ORD900 *PGM");
    }
    memset(dta_buf, 0, sizeof(dta_buf));
    CHECK(read_text_file(dta_out, dta_buf, sizeof(dta_buf)) == 0, "read ORD900 data-area-out");
    {
        /* Format: "LASTORDNO\t<hex_or_val>" or similar — parse packed hex or decimal */
        char *tab = strchr(dta_buf, '\t');
        if (tab != NULL) {
            char *v = tab + 1;
            char *nl = strpbrk(v, "\r\n");
            if (nl != NULL) *nl = '\0';
            if (strlen(v) == 8u) {
                uint8_t pk[4];
                size_t k;
                for (k = 0u; k < 4u; k++) {
                    pk[k] = (uint8_t)((hex_nibble(v[k * 2u]) << 4) | hex_nibble(v[k * 2u + 1u]));
                }
                (void)ibmi_dec_packed_decode_i64(pk, 4u, 6u, &ppc_val);
            } else {
                ppc_val = strtoll(v, NULL, 10);
            }
        }
    }

    /* Compile unmodified McOnTobi ORD900.pgm.rpgle -> .so and run on identical ORDER1 + LASTORDNO */
    CHECK(compile_to_so_ex(src_ord900, so_ord900, src_dir, dir) == 0,
          "compile tests/mcontobi/ORD900.pgm.rpgle -> .so");
    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);
    CHECK(ibmi_rt_dtaara_out_num(&job, "TESTLIB", "LASTORDNO", 60719, 0u, err, sizeof(err)) == 0,
          "init LASTORDNO=60719: %s", err);
    CHECK(ibmi_job_call_native(&job, "TESTLIB", "ORD900", NULL, 0u, err, sizeof(err)) == 0,
          "call ibmic McOnTobi ORD900 .so: %s", err);
    CHECK(ibmi_rt_dtaara_in_num(&job, "TESTLIB", "LASTORDNO", 0u, &ibmic_val, err, sizeof(err)) == 0,
          "read LASTORDNO after ibmic ORD900: %s", err);

    CHECK(ppc_val == 31 && ibmic_val == 31 && ppc_val == ibmic_val,
          "McOnTobi ORD900 zero-drift parity: ppcrun=%" PRId64 " vs ibmic=%" PRId64 " (expected 31)",
          ppc_val, ibmic_val);

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* =========================================================================
 * Test 7: McOnSJLennon Differential Oracle — Real PUB400 DATEADJC (CLLE) &
 *         DATEADJR (RPGLE) *PGM Binaries vs ibmic Native .so
 * ========================================================================= */
static void test_mconsjlennon_dateadj_differential_oracle(void)
{
    const char *croot = s14_corpus_root();
    char sj_dir[PATH_MAX], src_c[PATH_MAX], src_srv[PATH_MAX], src_r[PATH_MAX];
    char savf_c[PATH_MAX], savf_r[PATH_MAX], savf_r_arg[PATH_MAX + 32];
    char dir[] = "/tmp/step14_sjlennon_XXXXXX";
    char so_c[PATH_MAX], so_r[PATH_MAX], so_srv[PATH_MAX], obj_c[PATH_MAX];
    char tr_path[PATH_MAX], cl_job[PATH_MAX];
    char lib_spec[PATH_MAX + 16], err[512];
    void *h_srv = NULL;
    IbmiJob job;

    snprintf(sj_dir, sizeof(sj_dir), "%s/c/tests/mconsjlennon", croot);
    snprintf(src_c, sizeof(src_c), "%s/c/tests/mconsjlennon/DATEADJC.pgm.clle", croot);
    snprintf(src_srv, sizeof(src_srv), "%s/c/tests/mconsjlennon/SRV_MSG.module.rpgle", croot);
    snprintf(src_r, sizeof(src_r), "%s/c/tests/mconsjlennon/DATEADJR.pgm.rpgle", croot);
    snprintf(savf_c, sizeof(savf_c), "%s/objects/mconsjlennon/ROBKRAUDYB_DATEADJC.savf", croot);
    snprintf(savf_r, sizeof(savf_r), "%s/objects/mconsjlennon/ROBKRAUDYB_DATEADJR.savf", croot);
    if (access(savf_c, R_OK) != 0 || access(savf_r, R_OK) != 0 || access(src_c, R_OK) != 0) {
        return;
    }
    snprintf(savf_r_arg, sizeof(savf_r_arg), "ROBKRAUDYB=%s", savf_r);

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(so_c, sizeof(so_c), "%s/DATEADJC.pgm.so", dir);
    snprintf(so_srv, sizeof(so_srv), "%s/SRV_MSG.srvpgm.so", dir);
    snprintf(so_r, sizeof(so_r), "%s/DATEADJR.pgm.so", dir);
    snprintf(obj_c, sizeof(obj_c), "%s/DATEADJC.obj", dir);
    snprintf(cl_job, sizeof(cl_job), "%s/dateadjc.job", dir);
    {
        char job_txt[PATH_MAX + 32];
        snprintf(job_txt, sizeof(job_txt), "qtemp %s\n", dir);
        CHECK(write_text(cl_job, job_txt) == 0, "write dateadjc.job");
    }

    CHECK(compile_to_so(src_c, so_c, sj_dir) == 0,
          "compile tests/mconsjlennon/DATEADJC.pgm.clle -> .so");
    {
        char *srv_argv[] = {
            g_ibmic, (char *)"--srvpgm", (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc, (char *)"--src-root", sj_dir,
            (char *)"-o", so_srv, src_srv, NULL
        };
        char *dr_argv[] = {
            g_ibmic, (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc, (char *)"--src-root", sj_dir,
            (char *)"--bndsrvpgm", so_srv,
            (char *)"-o", so_r, src_r, NULL
        };
        CHECK(run_proc_quiet(srv_argv) == 0, "compile SRV_MSG.module.rpgle -> .srvpgm.so");
        CHECK(run_proc_quiet(dr_argv) == 0, "compile DATEADJR.pgm.rpgle (bound to SRV_MSG) -> .so");
    }
    h_srv = dlopen(so_srv, RTLD_NOW | RTLD_GLOBAL);
    CHECK(h_srv != NULL, "dlopen SRV_MSG.srvpgm.so: %s", h_srv ? "" : dlerror());

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);

    /* 7A: DATEADJC (CLLE: RTVJOBA DATFMT + RTVSYSVAL QDATFMT) */
    {
        char ppc_jobfmt[16], ppc_sysfmt[16];
        char ib_jobfmt[8], ib_sysfmt[8], ib_jf_t[8], ib_sf_t[8];
        IbmiCallArg args[2];

        char tr_svc[PATH_MAX];
        snprintf(tr_path, sizeof(tr_path), "%s/dateadjc.json", dir);
        snprintf(tr_svc, sizeof(tr_svc), "%s/dateadjc.jsonl", dir);
        {
            char *ext_argv[] = {
                g_objdump, (char *)"--extract", (char *)"DATEADJC:PGM", obj_c,
                savf_c, NULL
            };
            char *ppc_argv[] = {
                g_ppcrun, (char *)"--obj", obj_c, (char *)"--entry", (char *)"PEP",
                (char *)"--no-recording", (char *)"--service", (char *)"cl-command",
                (char *)"--pep-arg", (char *)"40404040",
                (char *)"--pep-arg", (char *)"404040",
                (char *)"--cl-job", cl_job,
                (char *)"--service-log", tr_svc,
                (char *)"--trace", tr_path, NULL
            };
            CHECK(run_proc_quiet(ext_argv) == 0, "extract DATEADJC.obj from SAVF");
            CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 McOnSJLennon DATEADJC *PGM");
        }
        CHECK(extract_ppc_pep_str(tr_path, 0x300090ULL, 4u, ppc_jobfmt, sizeof(ppc_jobfmt)) == 0,
              "extract ppcrun DATEADJC &JOBFMT");
        CHECK(extract_ppc_pep_str(tr_path, 0x3000B0ULL, 3u, ppc_sysfmt, sizeof(ppc_sysfmt)) == 0,
              "extract ppcrun DATEADJC &SYSVALFMT");

        memset(ib_jobfmt, ' ', sizeof(ib_jobfmt));
        memset(ib_sysfmt, ' ', sizeof(ib_sysfmt));
        memset(args, 0, sizeof(args));
        args[0].ptr = ib_jobfmt; args[0].size = 4u; args[0].flags = IBMI_ARG_INOUT;
        args[1].ptr = ib_sysfmt; args[1].size = 3u; args[1].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "TESTLIB", "DATEADJC", args, 2u, err, sizeof(err)) == 0,
              "call ibmic McOnSJLennon DATEADJC .so: %s", err);
        trim_right(ib_jf_t, ib_jobfmt, 4u);
        trim_right(ib_sf_t, ib_sysfmt, 3u);

        CHECK(strcmp(ppc_jobfmt, ib_jf_t) == 0 && strcmp(ppc_jobfmt, "*YMD") == 0,
              "DATEADJC &JOBFMT parity: ppcrun='%s' vs ibmic='%s'", ppc_jobfmt, ib_jf_t);
        CHECK(strcmp(ppc_sysfmt, ib_sf_t) == 0 && strcmp(ppc_sysfmt, "YMD") == 0,
              "DATEADJC &SYSVALFMT parity: ppcrun='%s' vs ibmic='%s'", ppc_sysfmt, ib_sf_t);
    }

    /* 7B: DATEADJR (RPGLE: date arithmetic +10 *DAYS & +1 *MONTHS) */
    {
        static const struct {
            const char *label;
            const char *in_date;
            const char *in_hex;
            const char *adj_hex;
            uint8_t adj_pk[3];
            const char *unit;
            const char *unit_hex;
            const char *expected;
        } cases[2] = {
            { "DAYS10",  "2026-11-22", "f2f0f2f660f1f160f2f2", "00010f",
              { 0x00u, 0x01u, 0x0Fu }, "*DAYS  ", "5cc4c1e8e24040", "2026-12-02" },
            { "MONTH1",  "2026-11-22", "f2f0f2f660f1f160f2f2", "00001f",
              { 0x00u, 0x00u, 0x1Fu }, "*MONTHS", "5cd4d6d5e3c8e2", "2026-12-22" }
        };
        size_t ci;
        for (ci = 0u; ci < 2u; ci++) {
            char ppc_out[32], ib_out[16], ib_t[16];
            char in_date[10], unit[7], in_fmt[10], out_fmt[10];
            uint8_t adj_pk[3];
            IbmiCallArg args[6];

            snprintf(tr_path, sizeof(tr_path), "%s/dateadjr_%s.json", dir, cases[ci].label);
            {
                char *ppc_argv[] = {
                    g_ppcrun,
                    (char *)"--lib", savf_r_arg,
                    (char *)"--pgm", (char *)"DATEADJR",
                    (char *)"--pep-arg", (char *)cases[ci].in_hex,
                    (char *)"--pep-arg", (char *)"40404040404040404040",
                    (char *)"--pep-arg", (char *)cases[ci].adj_hex,
                    (char *)"--pep-arg", (char *)cases[ci].unit_hex,
                    (char *)"--pep-arg", (char *)"5cc9e2d6404040404040",
                    (char *)"--pep-arg", (char *)"5cc9e2d6404040404040",
                    (char *)"--trace", tr_path, NULL
                };
                CHECK(run_proc_quiet(ppc_argv) == 0,
                      "ppcrun PUB400 McOnSJLennon DATEADJR (%s)", cases[ci].label);
            }
            CHECK(extract_ppc_pep_str(tr_path, 0x3000B0ULL, 10u, ppc_out, sizeof(ppc_out)) == 0,
                  "extract ppcrun DATEADJR (%s) poOutDate", cases[ci].label);

            memcpy(in_date, cases[ci].in_date, 10u);
            memset(ib_out, ' ', sizeof(ib_out));
            memcpy(adj_pk, cases[ci].adj_pk, 3u);
            memcpy(unit, cases[ci].unit, 7u);
            memcpy(in_fmt, "*ISO      ", 10u);
            memcpy(out_fmt, "*ISO      ", 10u);
            memset(args, 0, sizeof(args));
            args[0].ptr = in_date; args[0].size = 10u; args[0].flags = IBMI_ARG_IN;
            args[1].ptr = ib_out;  args[1].size = 10u; args[1].flags = IBMI_ARG_INOUT;
            args[2].ptr = adj_pk;  args[2].size = 3u;  args[2].flags = IBMI_ARG_IN;
            args[3].ptr = unit;    args[3].size = 7u;  args[3].flags = IBMI_ARG_IN;
            args[4].ptr = in_fmt;  args[4].size = 10u; args[4].flags = IBMI_ARG_IN;
            args[5].ptr = out_fmt; args[5].size = 10u; args[5].flags = IBMI_ARG_IN;

            CHECK(ibmi_job_call_native(&job, "TESTLIB", "DATEADJR", args, 6u, err, sizeof(err)) == 0,
                  "call ibmic McOnSJLennon DATEADJR (%s): %s", cases[ci].label, err);
            trim_right(ib_t, ib_out, 10u);

            CHECK(strcmp(ppc_out, ib_t) == 0 && strcmp(ppc_out, cases[ci].expected) == 0,
                  "DATEADJR (%s) zero-drift parity: ppcrun='%s' vs ibmic='%s' (expected '%s')",
                  cases[ci].label, ppc_out, ib_t, cases[ci].expected);
        }
    }

    ibmi_job_free(&job);
    if (h_srv != NULL) dlclose(h_srv);
    rm_rf(dir);
}

/* =========================================================================
 * Test 8: Scott Klement INVOICE Differential Oracle — Real PUB400 ITMINQR
 *         Interactive 5250 Subfile (ppcrun) vs Unmodified ITMINQR (ibmic)
 * ========================================================================= */
typedef struct {
    IbmiDspFile *dspf;
    Json *screen;
    int exfmt_calls;
} ItminqTermCtx;

static int itminq_on_write(void *vctx, IbmiDspSession *session,
                           const char *format, char *err, size_t err_size)
{
    (void)vctx; (void)session; (void)format; (void)err; (void)err_size;
    return 0;
}

static int itminq_on_exfmt(void *vctx, IbmiDspSession *session,
                           const char *format, char *err, size_t err_size)
{
    ItminqTermCtx *c = (ItminqTermCtx *)vctx;
    char *jbuf;
    size_t jlen = 0u;
    char jerr[256];

    if (c == NULL || c->exfmt_calls > 0) {
        return ibmi_dsp_exfmt(session, format, "F3", err, err_size);
    }
    c->exfmt_calls++;
    if (ibmi_dsp_write(session, format, 0u, err, err_size) != 0) return -1;
    jbuf = (char *)malloc(65536u);
    if (jbuf == NULL) return -1;
    if (ibmi_term_format_screen_json(session, c->dspf, format, "exfmt",
                                     c->dspf != NULL ? c->dspf->name : "ITMINQD",
                                     jbuf, 65535u, &jlen, err, err_size) != 0) {
        free(jbuf);
        return -1;
    }
    c->screen = json_parse(jbuf, jlen, jerr, sizeof(jerr));
    free(jbuf);
    if (c->screen == NULL) {
        snprintf(err, err_size, "parse ITMINQR screen json failed: %s", jerr);
        return -1;
    }
    return ibmi_dsp_exfmt(session, format, "F3", err, err_size);
}

static int json_screen_has_field_val(const Json *scr, const char *needle)
{
    const Json *fields;
    size_t i, n;
    if (scr == NULL || needle == NULL) return 0;
    fields = json_object_get(scr, "fields");
    if (fields == NULL || json_type(fields) != JSON_ARRAY) return 0;
    n = json_array_size(fields);
    for (i = 0u; i < n; i++) {
        const Json *f = json_array_get(fields, i);
        const char *v = (f != NULL) ? json_object_string(f, "value", "") : "";
        if (strstr(v, needle) != NULL) return 1;
    }
    return 0;
}

static int run_ppcrun_stdin_stdout(char *const argv[], const char *stdin_text,
                                   char *out_buf, size_t out_cap)
{
    int in_p[2], out_p[2];
    pid_t pid;
    size_t pos = 0u;
    int st = 0;

    if (pipe(in_p) != 0) return -1;
    if (pipe(out_p) != 0) { close(in_p[0]); close(in_p[1]); return -1; }
    pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        return -1;
    }
    if (pid == 0) {
        FILE *dn = fopen("/dev/null", "wb");
        (void)dup2(in_p[0], STDIN_FILENO);
        (void)dup2(out_p[1], STDOUT_FILENO);
        if (dn != NULL) { (void)dup2(fileno(dn), STDERR_FILENO); fclose(dn); }
        close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    if (stdin_text != NULL) {
        size_t sl = strlen(stdin_text);
        ssize_t w = write(in_p[1], stdin_text, sl);
        (void)w;
    }
    close(in_p[1]);
    while (pos + 1u < out_cap) {
        ssize_t r = read(out_p[0], out_buf + pos, out_cap - 1u - pos);
        if (r <= 0) break;
        pos += (size_t)r;
    }
    out_buf[pos] = '\0';
    close(out_p[0]);
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static void test_invoice_itminqr_differential_oracle(void)
{
    const char *croot = s14_corpus_root();
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char src_dir[PATH_MAX], src_itm[PATH_MAX];
    char dir[] = "/tmp/step14_invoice_XXXXXX";
    char inv_dir[PATH_MAX], so_path[PATH_MAX], dspf_path[PATH_MAX];
    char lib_spec[PATH_MAX + 16], err[512], jerr[256];
    char *ppc_out = NULL;
    Json *ppc_scr = NULL;
    ItminqTermCtx tctx;
    IbmiTerminalOps tops;
    IbmiJob job;
    IbmiRestoreReport rep;
    static const char *const expected_items[] = {
        "10004", "Expense (Ground Transit)", "Invoices",
        "20001", "Speaking Fee (Single)", "Sessions",
        "70005", "Dell PSeries 27inch Monitor"
    };
    size_t i;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/invoice/INVOICE.savf", croot);
    snprintf(src_dir, sizeof(src_dir), "%s/c/tests/invoice", croot);
    snprintf(src_itm, sizeof(src_itm), "%s/c/tests/invoice/ITMINQR.pgm.rpgle", croot);
    if (access(savf_path, R_OK) != 0 || access(src_itm, R_OK) != 0) {
        return;
    }
    snprintf(savf_arg, sizeof(savf_arg), "INVOICE=%s", savf_path);

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(inv_dir, sizeof(inv_dir), "%s/invlib", dir);
    snprintf(so_path, sizeof(so_path), "%s/invlib/ITMINQR.pgm.so", dir);
    snprintf(dspf_path, sizeof(dspf_path), "%s/invlib/ITMINQD.dspf.obj", dir);

    memset(&rep, 0, sizeof(rep));
    CHECK(ibmi_lib_restore_savf(savf_path, inv_dir, &rep, err, sizeof(err)) == 0,
          "restore INVOICE.savf: %s", err);

    /* 1. Run real PUB400 INVOICE/ITMINQR via ppcrun --dspf-headless */
    ppc_out = (char *)malloc(131072u);
    CHECK(ppc_out != NULL, "alloc ppc_out");
    if (ppc_out != NULL) {
        char *ppc_argv[] = {
            g_ppcrun, (char *)"--lib", savf_arg,
            (char *)"--pgm", (char *)"ITMINQR", (char *)"--dspf-headless", NULL
        };
        CHECK(run_ppcrun_stdin_stdout(ppc_argv, "{\"type\":\"input\",\"aid\":\"F3\"}\n",
                                      ppc_out, 131072u) == 0,
              "ppcrun PUB400 INVOICE ITMINQR --dspf-headless");
        {
            char *nl = strchr(ppc_out, '\n');
            size_t flen = (nl != NULL) ? (size_t)(nl - ppc_out) : strlen(ppc_out);
            ppc_scr = json_parse(ppc_out, flen, jerr, sizeof(jerr));
        }
        CHECK(ppc_scr != NULL, "parse ppcrun ITMINQR screen JSON: %s", jerr);
    }

    /* 2. Compile unmodified ITMINQR.pgm.rpgle -> .so and run natively via IbmiTerminalOps */
    CHECK(compile_to_so_ex(src_itm, so_path, src_dir, inv_dir) == 0,
          "compile tests/invoice/ITMINQR.pgm.rpgle -> .so");

    memset(&tctx, 0, sizeof(tctx));
    {
        FILE *fp = fopen(dspf_path, "rb");
        long sz = 0;
        uint8_t *buf = NULL;
        CHECK(fp != NULL, "open ITMINQD.dspf.obj");
        if (fp != NULL) {
            if (fseek(fp, 0, SEEK_END) == 0 && (sz = ftell(fp)) > 0 && fseek(fp, 0, SEEK_SET) == 0) {
                buf = (uint8_t *)malloc((size_t)sz);
                if (buf != NULL && fread(buf, 1u, (size_t)sz, fp) == (size_t)sz) {
                    tctx.dspf = ibmi_dsp_file_new();
                    if (tctx.dspf != NULL && ibmi_savf_parse_dspf_bytes("ITMINQD", buf, (size_t)sz,
                                                                        tctx.dspf, err, sizeof(err)) != 0) {
                        ibmi_dsp_file_free(tctx.dspf);
                        tctx.dspf = NULL;
                    }
                }
                free(buf);
            }
            fclose(fp);
        }
        CHECK(tctx.dspf != NULL, "parse native ITMINQD.dspf.obj");
    }

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "INVOICE=%s", inv_dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add INVOICE lib: %s", err);
    memset(&tops, 0, sizeof(tops));
    tops.on_write = itminq_on_write;
    tops.on_exfmt = itminq_on_exfmt;
    ibmi_job_set_terminal(&job, &tops, &tctx);

    CHECK(ibmi_job_call_native(&job, "INVOICE", "ITMINQR", NULL, 0u, err, sizeof(err)) == 0,
          "call ibmic INVOICE ITMINQR .so: %s", err);
    CHECK(tctx.screen != NULL, "ibmic ITMINQR rendered Screen 1");

    /* 3. Side-by-side 5250 screen & joined subfile parity check */
    if (ppc_scr != NULL && tctx.screen != NULL) {
        const char *p_fmt = json_object_string(ppc_scr, "format", "");
        const char *i_fmt = json_object_string(tctx.screen, "format", "");
        CHECK(strcmp(p_fmt, "ITMINQ1C") == 0 && strcmp(i_fmt, "ITMINQ1C") == 0,
              "ITMINQR format parity: ppcrun='%s' vs ibmic='%s'", p_fmt, i_fmt);
        for (i = 0u; i < sizeof(expected_items) / sizeof(expected_items[0]); i++) {
            int in_ppc = json_screen_has_field_val(ppc_scr, expected_items[i]);
            int in_ib  = json_screen_has_field_val(tctx.screen, expected_items[i]);
            CHECK(in_ppc && in_ib,
                  "ITMINQR subfile parity for '%s': ppcrun=%d ibmic=%d",
                  expected_items[i], in_ppc, in_ib);
        }
    }

    ibmi_job_free(&job);
    if (tctx.screen != NULL) json_free(tctx.screen);
    if (tctx.dspf != NULL) ibmi_dsp_file_free(tctx.dspf);
    if (ppc_scr != NULL) json_free(ppc_scr);
    free(ppc_out);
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
        } else if (strcmp(argv[i], "--objdump") == 0 && i + 1 < argc) {
            snprintf(g_objdump, sizeof(g_objdump), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            snprintf(g_inc_dir, sizeof(g_inc_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            snprintf(g_cc, sizeof(g_cc), "%s", argv[++i]);
        }
    }

    test_nested_likeds_and_sql_e2e();
    test_ctdata_and_mutable_value_param_e2e();
    test_prtf_reffld_and_rdi_report_e2e();
    test_fixed_extensions_globalization_and_cl_e2e();
    test_pub400_ppcrun_vs_ibmic_differential_oracle();
    test_mcontobi_ord900_differential_oracle();
    test_mconsjlennon_dateadj_differential_oracle();
    test_invoice_itminqr_differential_oracle();

    printf("step14_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
