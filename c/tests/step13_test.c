/* Step 13 Verification Suite:
 *
 * Wave 1 — Runtime RLA Parity for JFILE, RENAME, & Subset LFs (PG + Local) + Local UTF-8 S/O:
 *   1. PG mock RLA on JFILE (t1.rrn AS rrn in DDL, read-only enforcement, view binding,
 *      no t1./t2. so_where leakage) and RENAME+subset LF (PF backing column names).
 *   2. Local IbmiStore runtime RLA on Subset+RENAME LF (READ/CHAIN/UPDATE preserving omitted
 *      PF fields + WRITE populating omitted PF defaults), Inner Join JFILE, JDFTVAL Left Join
 *      JFILE (blank/zero defaults on unmatched right rows + read-only guard), and UTF-8 S/O
 *      literal matching ('Ñandú').
 *
 * Wave 2 — Runtime SQL NULL Indicators + Scalar/DS Decimal Overflow:
 *   3. SQLRPGLE E2E against PG mock: SELECT/FETCH INTO :v :ind (-1 on NULL, 0 on non-NULL),
 *      missing indicator on SQL NULL -> SQLCODE=-305 / SQLSTATE="22002", and input INSERT
 *      with :v :ind where ind=-1 sends real SQL NULL (params[i] == NULL).
 *
 * Wave 3 — Native CLLE Exact Fixed-Point Math, Precedence, Binary CALL ABI, DCLF/RCVF, RCVMSG:
 *   4. Cross-language CLLE -> RPGLE E2E: exact *DEC(9 2) math & mul/paren precedence,
 *      STG(*DEFINED) DEFVAR overlay, CALL PGM(ABIRPG) PARM(&AMT &CNT &TXT) binary ABI,
 *      SNDPGMMSG + RCVMSG round-trip, DCLF + RCVF + MONMSG(CPF0864), SELECT/WHEN/OTHERWISE,
 *      positional IF + ELSE (DO), and unused cl_exit: cleanliness under -Werror.
 *
 * Wave 4 — Scalar/DS Overflow -> Status 103 + SND-MSG + Fixed DO + %PROC() E2E:
 *   5. Compiled RPGLE E2E: scalar PACKED(3:0) overflow & DS ZONED(3:0) overflow -> status 103
 *      caught by MONITOR/ON-ERROR 103, SND-MSG *DIAG / *ESCAPE, fixed-format DO/ENDDO sum,
 *      and %PROC() built-in.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_msgq.h"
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
static char g_ibmic[PATH_MAX] = "build/ibmic";
static char g_inc_dir[PATH_MAX] = "include";
static char g_cc[256] = "cc";

static void check_impl(int cond, int line, const char *fmt, ...)
{
    if (cond) {
        g_pass++;
        return;
    }
    g_fail++;
    fprintf(stderr, "FAIL [step13_test.c:%d]: ", line);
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

static int compile_to_so(const char *src_path, const char *out_so, const char *src_root)
{
    char *argv[12];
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
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)out_so;
    argv[n++] = (char *)src_path;
    argv[n] = NULL;
    return run_proc_quiet(argv);
}

static uint8_t ascii_to_ebcdic(unsigned char c)
{
    if (c == ' ') return 0x40u;
    if (c == '-') return 0x60u;
    if (c >= 'A' && c <= 'I') return (uint8_t)(0xC1u + (c - 'A'));
    if (c >= 'J' && c <= 'R') return (uint8_t)(0xD1u + (c - 'J'));
    if (c >= 'S' && c <= 'Z') return (uint8_t)(0xE2u + (c - 'S'));
    if (c >= 'a' && c <= 'i') return (uint8_t)(0x81u + (c - 'a'));
    if (c >= 'j' && c <= 'r') return (uint8_t)(0x91u + (c - 'j'));
    if (c >= 's' && c <= 'z') return (uint8_t)(0xA2u + (c - 's'));
    if (c >= '0' && c <= '9') return (uint8_t)(0xF0u + (c - '0'));
    return 0x40u;
}

static void put_ebcdic_ascii(uint8_t *dst, size_t len, const char *s)
{
    size_t i, sl = strlen(s);
    memset(dst, 0x40u, len);
    if (sl > len) sl = len;
    for (i = 0u; i < sl; i++) dst[i] = ascii_to_ebcdic((unsigned char)s[i]);
}

static int eq_ebcdic_ascii(const uint8_t *buf, size_t len, const char *expected)
{
    uint8_t tmp[64];
    if (len > sizeof(tmp)) return 0;
    put_ebcdic_ascii(tmp, len, expected);
    return memcmp(buf, tmp, len) == 0;
}

/* =========================================================================
 * Lightweight Mock libpq Backend (supports NULL cells & NULL input params)
 * ========================================================================= */
typedef struct {
    int status; /* 1=COMMAND_OK, 2=TUPLES_OK */
    int ntuples;
    int nfields;
    char *cells[4][4];
    int is_null[4][4];
} M13Res;

typedef struct {
    char meta_json[16384];
    char last_sql[16384];
    char count_sql[16384];
    char read_sql[16384];
    char insert_sql[16384];
    int insert_nparams;
    int insert_param_null[8];
    char insert_param_val[8][128];
    int mode; /* 0 = RLA mock, 1 = SQL NULL mock */
    int fetch_step;
} MockPg13;

static M13Res *m13_res_new(int status)
{
    M13Res *r = (M13Res *)calloc(1u, sizeof(*r));
    if (r != NULL) r->status = status;
    return r;
}

static void m13_res_set(M13Res *r, int row, int col, const char *val)
{
    size_t l;
    if (r == NULL || row >= 4 || col >= 4) return;
    if (val == NULL) {
        r->is_null[row][col] = 1;
        r->cells[row][col] = NULL;
        return;
    }
    l = strlen(val);
    r->cells[row][col] = (char *)malloc(l + 1u);
    if (r->cells[row][col] != NULL) memcpy(r->cells[row][col], val, l + 1u);
    r->is_null[row][col] = 0;
}

static void *m13_exec_params(void *ctx, const char *sql, int nparams,
                             const char *const *params)
{
    MockPg13 *m = (MockPg13 *)ctx;
    M13Res *r;
    int i;
    snprintf(m->last_sql, sizeof(m->last_sql), "%s", sql ? sql : "");

    if (sql != NULL && strstr(sql, "_ibmi_meta") != NULL) {
        r = m13_res_new(2);
        r->ntuples = 1;
        r->nfields = 1;
        m13_res_set(r, 0, 0, m->meta_json);
        return r;
    }

    if (m->mode == 0) {
        if (sql != NULL && strstr(sql, "pg_try_advisory_lock") != NULL) {
            r = m13_res_new(2);
            r->ntuples = 1;
            r->nfields = 1;
            m13_res_set(r, 0, 0, "t");
            return r;
        }
        if (sql != NULL && strstr(sql, "SELECT COUNT(*)") != NULL) {
            snprintf(m->count_sql, sizeof(m->count_sql), "%s", sql);
            r = m13_res_new(2);
            r->ntuples = 1;
            r->nfields = 1;
            m13_res_set(r, 0, 0, "3");
            return r;
        }
        if (sql != NULL && strstr(sql, "SELECT rrn") != NULL) {
            snprintf(m->read_sql, sizeof(m->read_sql), "%s", sql);
            r = m13_res_new(2);
            r->ntuples = 1;
            r->nfields = 4;
            m13_res_set(r, 0, 0, "1");
            m13_res_set(r, 0, 1, "C001");
            m13_res_set(r, 0, 2, "ALICE");
            m13_res_set(r, 0, 3, "125.50");
            return r;
        }
        return m13_res_new(1);
    }

    /* mode == 1: SQL NULL indicator E2E mock */
    if (sql != NULL && (strstr(sql, "INSERT INTO") != NULL || strstr(sql, "insert into") != NULL)) {
        snprintf(m->insert_sql, sizeof(m->insert_sql), "%s", sql);
        m->insert_nparams = nparams;
        for (i = 0; i < nparams && i < 8; i++) {
            if (params == NULL || params[i] == NULL) {
                m->insert_param_null[i] = 1;
                m->insert_param_val[i][0] = '\0';
            } else {
                m->insert_param_null[i] = 0;
                snprintf(m->insert_param_val[i], sizeof(m->insert_param_val[i]), "%s", params[i]);
            }
        }
        return m13_res_new(1);
    }
    if (sql != NULL && (strstr(sql, "DECLARE ") != NULL || strstr(sql, "CLOSE ") != NULL)) {
        if (strstr(sql, "DECLARE ") != NULL) m->fetch_step = 0;
        return m13_res_new(1);
    }
    if (sql != NULL && strstr(sql, "FETCH ") != NULL) {
        r = m13_res_new(2);
        if (m->fetch_step == 0) {
            m->fetch_step = 1;
            r->ntuples = 2;
            r->nfields = 2;
            m13_res_set(r, 0, 0, NULL);
            m13_res_set(r, 0, 1, "19.95");
            m13_res_set(r, 1, 0, "BOB");
            m13_res_set(r, 1, 1, NULL);
        } else {
            r->ntuples = 0;
            r->nfields = 2;
        }
        return r;
    }
    if (sql != NULL && (strstr(sql, "SELECT ") != NULL || strstr(sql, "select ") != NULL)) {
        r = m13_res_new(2);
        r->ntuples = 1;
        if (strstr(sql, "ONLYNULL") != NULL || strstr(sql, "onlynull") != NULL) {
            r->nfields = 1;
            m13_res_set(r, 0, 0, NULL);
        } else {
            r->nfields = 2;
            m13_res_set(r, 0, 0, NULL);
            m13_res_set(r, 0, 1, "42.50");
        }
        return r;
    }
    return m13_res_new(1);
}

static void *m13_exec(void *ctx, const char *sql)
{
    return m13_exec_params(ctx, sql, 0, NULL);
}

static int m13_status(void *ctx, const void *res) { (void)ctx; return res ? ((const M13Res *)res)->status : 7; }
static const char *m13_err(void *ctx, const void *res) { (void)ctx; (void)res; return ""; }
static const char *m13_errf(void *ctx, const void *res, int fc) { (void)ctx; (void)res; (void)fc; return NULL; }
static int m13_ntuples(void *ctx, const void *res) { (void)ctx; return res ? ((const M13Res *)res)->ntuples : 0; }
static int m13_nfields(void *ctx, const void *res) { (void)ctx; return res ? ((const M13Res *)res)->nfields : 0; }
static const char *m13_fname(void *ctx, const void *res, int col) { (void)ctx; (void)res; (void)col; return "c"; }
static const char *m13_val(void *ctx, const void *res, int row, int col)
{
    const M13Res *r = (const M13Res *)res;
    (void)ctx;
    if (r == NULL || row < 0 || row >= 4 || col < 0 || col >= 4) return "";
    return r->cells[row][col] ? r->cells[row][col] : "";
}
static int m13_isnull(void *ctx, const void *res, int row, int col)
{
    const M13Res *r = (const M13Res *)res;
    (void)ctx;
    if (r == NULL || row < 0 || row >= 4 || col < 0 || col >= 4) return 1;
    return r->is_null[row][col];
}
static const char *m13_cmd_tuples(void *ctx, const void *res) { (void)ctx; (void)res; return "1"; }
static void m13_clear(void *ctx, void *res_p)
{
    M13Res *r = (M13Res *)res_p;
    int i, j;
    (void)ctx;
    if (r == NULL) return;
    for (i = 0; i < 4; i++) {
        for (j = 0; j < 4; j++) free(r->cells[i][j]);
    }
    free(r);
}

static const IbmiPgMockOps g_m13_ops = {
    .exec = m13_exec,
    .exec_params = m13_exec_params,
    .result_status = m13_status,
    .result_error_message = m13_err,
    .result_error_field = m13_errf,
    .ntuples = m13_ntuples,
    .nfields = m13_nfields,
    .fname = m13_fname,
    .getvalue = m13_val,
    .getisnull = m13_isnull,
    .cmd_tuples = m13_cmd_tuples,
    .clear = m13_clear
};

/* =========================================================================
 * Test 1: Trap 1 (PG Side) — JFILE + RENAME + Subset LF RLA Parity
 * ========================================================================= */
static void test_pg_jfile_rename_subset_rla(void)
{
    char dir[] = "/tmp/step13_pg_rla_XXXXXX";
    char cust_pf[PATH_MAX], ord_pf[PATH_MAX], join_lf[PATH_MAX], ren_lf[PATH_MAX];
    const char *refs[2];
    IbmiStoreLayout jlay, rlay;
    char err[512];
    char *ddl = (char *)calloc(1u, 16384u);
    MockPg13 *mock = (MockPg13 *)calloc(1u, sizeof(MockPg13));
    IbmiPgClient *pg = NULL;
    IbmiStoreHandle *h = NULL;

    if (ddl == NULL || mock == NULL || mkdtemp(dir) == NULL) {
        CHECK(0, "setup failed");
        free(ddl); free(mock);
        return;
    }
    snprintf(cust_pf, sizeof(cust_pf), "%s/CUSTPF.pf", dir);
    snprintf(ord_pf, sizeof(ord_pf), "%s/ORDPF.pf", dir);
    snprintf(join_lf, sizeof(join_lf), "%s/CUSTORDJ.lf", dir);
    snprintf(ren_lf, sizeof(ren_lf), "%s/CUSTREN.lf", dir);

    CHECK(write_text(cust_pf,
        "     A          R CUSTREC\n"
        "     A            CUSTID         4A\n"
        "     A            CNAME         12A\n"
        "     A            CITY          10A\n"
        "     A          K CUSTID\n") == 0, "write CUSTPF.pf");
    CHECK(write_text(ord_pf,
        "     A          R ORDREC\n"
        "     A            ORDID          4A\n"
        "     A            OCUST          4A\n"
        "     A            AMT            7P 2\n"
        "     A          K ORDID\n") == 0, "write ORDPF.pf");
    CHECK(write_text(join_lf,
        "     A                                      JDFTVAL\n"
        "     A          R JREC                      JFILE(CUSTPF ORDPF)\n"
        "     A          J                           JOIN(1 2)\n"
        "     A                                      JFLD(CUSTID OCUST)\n"
        "     A            JCID                      JREF(1) RENAME(CUSTID)\n"
        "     A            CNAME                     JREF(1)\n"
        "     A            AMT                       JREF(2)\n"
        "     A          K JCID\n"
        "     A          S CNAME                     COMP(NE 'SKIP')\n") == 0, "write CUSTORDJ.lf");
    CHECK(write_text(ren_lf,
        "     A          R RREC                      PFILE(CUSTPF)\n"
        "     A            CID                       RENAME(CUSTID)\n"
        "     A            CNAME\n"
        "     A          K CID\n") == 0, "write CUSTREN.lf");

    refs[0] = cust_pf;
    refs[1] = ord_pf;
    memset(&jlay, 0, sizeof(jlay));
    memset(&rlay, 0, sizeof(rlay));
    CHECK(ibmi_dds_parse(join_lf, refs, 2u, &jlay, err, sizeof(err)) == 0,
          "parse JFILE CUSTORDJ: %s", err);
    CHECK(ibmi_dds_parse(ren_lf, refs, 2u, &rlay, err, sizeof(err)) == 0,
          "parse RENAME LF CUSTREN: %s", err);

    CHECK(ibmi_pg_build_create_sql_ex("SALES", "CUSTORDJ", &jlay, 0, ddl, 16384u) == 0,
          "build JFILE PG DDL");
    CHECK(strstr(ddl, "SELECT t1.rrn AS rrn") != NULL,
          "JFILE view DDL includes t1.rrn AS rrn: %s", ddl);
    CHECK(strstr(ddl, "LEFT JOIN \"sales\".\"ordpf\" AS t2") != NULL,
          "JDFTVAL emits LEFT JOIN");

    /* Open JFILE on PG mock */
    mock->mode = 0;
    CHECK(ibmi_pg_layout_to_json(&jlay, mock->meta_json, sizeof(mock->meta_json)) == 0,
          "serialize JFILE layout");
    CHECK(ibmi_pg_client_create_mock(&g_m13_ops, mock, &pg, err, sizeof(err)) == 0,
          "create mock pg client: %s", err);

    /* Update mode on JFILE MUST fail closed */
    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "CUSTORDJ", IBMI_STORE_UPDATE,
                                    &h, err, sizeof(err)) != IBMI_STORE_OK,
          "PG JFILE rejects UPDATE mode");

    /* Input mode on JFILE succeeds, reads from view with LF column names & no t1./t2. leak */
    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "CUSTORDJ", IBMI_STORE_INPUT,
                                    &h, err, sizeof(err)) == IBMI_STORE_OK && h != NULL,
          "PG JFILE opens INPUT mode: %s", err);
    if (h != NULL) {
        uint64_t cnt = ibmi_store_h_record_count(h);
        uint8_t rec[128];
        uint64_t ord = 0;
        CHECK(cnt == 3u, "PG JFILE record_count == 3 (got %" PRIu64 ")", cnt);
        CHECK(strstr(mock->count_sql, "FROM \"sales\".\"custordj\"") != NULL,
              "PG JFILE COUNT queries view: %s", mock->count_sql);
        CHECK(strstr(mock->count_sql, "t1.") == NULL && strstr(mock->count_sql, "WHERE") == NULL,
              "PG JFILE COUNT omits redundant S/O WHERE: %s", mock->count_sql);

        CHECK(ibmi_store_h_read(h, rec, sizeof(rec), &ord) == IBMI_STORE_OK,
              "PG JFILE read");
        CHECK(strstr(mock->read_sql, "FROM \"sales\".\"custordj\"") != NULL,
              "PG JFILE read queries view: %s", mock->read_sql);
        CHECK(strstr(mock->read_sql, "\"jcid\"") != NULL,
              "PG JFILE read selects view column jcid: %s", mock->read_sql);
        CHECK(strstr(mock->read_sql, "ORDER BY \"jcid\"") != NULL,
              "PG JFILE ORDER BY uses view key column jcid: %s", mock->read_sql);
        CHECK(ord == 0u, "PG JFILE read returned 0-based ordinal 0 (rrn=1)");
        CHECK(eq_ebcdic_ascii(rec, 4u, "C001"), "PG JFILE decoded JCID='C001' in CP037");
        (void)ibmi_store_h_close(h);
        h = NULL;
    }
    ibmi_pg_disconnect(pg);
    pg = NULL;

    /* RENAME + subset LF on PG mock: queries backing PF using PF column names */
    memset(mock, 0, sizeof(*mock));
    mock->mode = 0;
    CHECK(ibmi_pg_layout_to_json(&rlay, mock->meta_json, sizeof(mock->meta_json)) == 0,
          "serialize RENAME LF layout");
    CHECK(ibmi_pg_client_create_mock(&g_m13_ops, mock, &pg, err, sizeof(err)) == 0,
          "create mock pg client 2");

    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "CUSTREN", IBMI_STORE_UPDATE,
                                    &h, err, sizeof(err)) == IBMI_STORE_OK && h != NULL,
          "PG RENAME LF opens UPDATE mode: %s", err);
    if (h != NULL) {
        uint8_t rec[128];
        uint64_t ord = 0;
        CHECK(ibmi_store_h_read(h, rec, sizeof(rec), &ord) == IBMI_STORE_OK,
              "PG RENAME LF read");
        CHECK(strstr(mock->read_sql, "FROM \"sales\".\"custpf\"") != NULL,
              "PG RENAME LF reads backing PF custpf: %s", mock->read_sql);
        CHECK(strstr(mock->read_sql, "\"custid\"") != NULL
              && strstr(mock->read_sql, "\"cid\"") == NULL,
              "PG RENAME LF uses PF source column custid, not cid: %s", mock->read_sql);
        (void)ibmi_store_h_close(h);
    }
    ibmi_pg_disconnect(pg);
    free(ddl);
    free(mock);
    rm_rf(dir);
}

/* =========================================================================
 * Test 2: Trap 1 & 4 (Local IbmiStore) — Subset/RENAME LF, Inner/Left JFILE, UTF-8 S/O
 * ========================================================================= */
static void test_local_lf_projection_join_and_utf8_so(void)
{
    char dir[] = "/tmp/step13_local_lf_XXXXXX";
    char dds_dir[256], lib_dir[256];
    char cust_pf[PATH_MAX], ord_pf[PATH_MAX], ren_lf[PATH_MAX];
    char join_in[PATH_MAX], join_lt[PATH_MAX], utf8_lf[PATH_MAX];
    char s_cust[PATH_MAX], s_ord[PATH_MAX], s_ren[PATH_MAX];
    char s_jin[PATH_MAX], s_jlt[PATH_MAX], s_utf8[PATH_MAX];
    const char *refs[2];
    IbmiStoreLayout clay, olay, rlay, jilay, jllay, ulay;
    IbmiStore *st_c = NULL, *st_o = NULL, *st_r = NULL, *st_ji = NULL, *st_jl = NULL, *st_u = NULL;
    char err[512];
    uint8_t rec[128], got[128];
    uint64_t ord = 0;

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(dds_dir, sizeof(dds_dir), "%s/dds", dir);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib", dir);
    CHECK(mkdir(dds_dir, 0700) == 0 && mkdir(lib_dir, 0700) == 0, "mkdir dirs");

    snprintf(cust_pf, sizeof(cust_pf), "%s/CUSTPF.pf", dds_dir);
    snprintf(ord_pf, sizeof(ord_pf), "%s/ORDPF.pf", dds_dir);
    snprintf(ren_lf, sizeof(ren_lf), "%s/CUSTREN.lf", dds_dir);
    snprintf(join_in, sizeof(join_in), "%s/CUSTORDI.lf", dds_dir);
    snprintf(join_lt, sizeof(join_lt), "%s/CUSTORDL.lf", dds_dir);
    snprintf(utf8_lf, sizeof(utf8_lf), "%s/CUSTUTF8.lf", dds_dir);

    CHECK(write_text(cust_pf,
        "     A          R CUSTREC\n"
        "     A            CUSTID         4A\n"
        "     A            CNAME         12A\n"
        "     A            CITY          10A\n"
        "     A            BAL            7P 2\n"
        "     A          K CUSTID\n") == 0, "write CUSTPF");
    CHECK(write_text(ord_pf,
        "     A          R ORDREC\n"
        "     A            ORDID          4A\n"
        "     A            OCUST          4A\n"
        "     A            AMT            7P 2\n"
        "     A          K ORDID\n") == 0, "write ORDPF");
    CHECK(write_text(ren_lf,
        "     A          R RREC                      PFILE(CUSTPF)\n"
        "     A            CID                       RENAME(CUSTID)\n"
        "     A            CNAME\n"
        "     A          K CID\n") == 0, "write CUSTREN");
    CHECK(write_text(join_in,
        "     A          R JIREC                     JFILE(CUSTPF ORDPF)\n"
        "     A          J                           JOIN(1 2)\n"
        "     A                                      JFLD(CUSTID OCUST)\n"
        "     A            JCID                      JREF(1) RENAME(CUSTID)\n"
        "     A            CNAME                     JREF(1)\n"
        "     A            ORDID                     JREF(2)\n"
        "     A            AMT                       JREF(2)\n"
        "     A          K JCID\n") == 0, "write CUSTORDI");
    CHECK(write_text(join_lt,
        "     A                                      JDFTVAL\n"
        "     A          R JLREC                     JFILE(CUSTPF ORDPF)\n"
        "     A          J                           JOIN(1 2)\n"
        "     A                                      JFLD(CUSTID OCUST)\n"
        "     A            JCID                      JREF(1) RENAME(CUSTID)\n"
        "     A            CNAME                     JREF(1)\n"
        "     A            ORDID                     JREF(2)\n"
        "     A            AMT                       JREF(2)\n"
        "     A          K JCID\n") == 0, "write CUSTORDL");
    CHECK(write_text(utf8_lf,
        "     A          R UREC                      PFILE(CUSTPF)\n"
        "     A          K CUSTID\n"
        "     A          S CNAME                     COMP(EQ '\xC3\x91" "and\xC3\xBA')\n") == 0,
        "write CUSTUTF8");

    refs[0] = cust_pf;
    refs[1] = ord_pf;
    memset(&clay, 0, sizeof(clay)); memset(&olay, 0, sizeof(olay));
    memset(&rlay, 0, sizeof(rlay)); memset(&jilay, 0, sizeof(jilay));
    memset(&jllay, 0, sizeof(jllay)); memset(&ulay, 0, sizeof(ulay));

    CHECK(ibmi_dds_parse(cust_pf, NULL, 0u, &clay, err, sizeof(err)) == 0, "parse CUSTPF: %s", err);
    CHECK(ibmi_dds_parse(ord_pf, NULL, 0u, &olay, err, sizeof(err)) == 0, "parse ORDPF: %s", err);
    CHECK(ibmi_dds_parse(ren_lf, refs, 2u, &rlay, err, sizeof(err)) == 0, "parse CUSTREN: %s", err);
    CHECK(ibmi_dds_parse(join_in, refs, 2u, &jilay, err, sizeof(err)) == 0, "parse CUSTORDI: %s", err);
    CHECK(ibmi_dds_parse(join_lt, refs, 2u, &jllay, err, sizeof(err)) == 0, "parse CUSTORDL: %s", err);
    CHECK(ibmi_dds_parse(utf8_lf, refs, 2u, &ulay, err, sizeof(err)) == 0, "parse CUSTUTF8: %s", err);

    snprintf(s_cust, sizeof(s_cust), "%s/CUSTPF", lib_dir);
    snprintf(s_ord, sizeof(s_ord), "%s/ORDPF", lib_dir);
    snprintf(s_ren, sizeof(s_ren), "%s/CUSTREN", lib_dir);
    snprintf(s_jin, sizeof(s_jin), "%s/CUSTORDI", lib_dir);
    snprintf(s_jlt, sizeof(s_jlt), "%s/CUSTORDL", lib_dir);
    snprintf(s_utf8, sizeof(s_utf8), "%s/CUSTUTF8", lib_dir);

    CHECK(ibmi_store_create(&clay, s_cust, err, sizeof(err)) == 0, "create CUSTPF: %s", err);
    CHECK(ibmi_store_create(&olay, s_ord, err, sizeof(err)) == 0, "create ORDPF: %s", err);
    CHECK(ibmi_store_open(s_cust, IBMI_STORE_UPDATE, &st_c, err, sizeof(err)) == IBMI_STORE_OK, "open CUSTPF");
    CHECK(ibmi_store_open(s_ord, IBMI_STORE_UPDATE, &st_o, err, sizeof(err)) == IBMI_STORE_OK, "open ORDPF");

    /* Insert 3 customers into CUSTPF in EBCDIC CP037: C001 (ALICE), C002 ('Ñandú'), C003 (CAROL) */
    memset(rec, 0, sizeof(rec));
    put_ebcdic_ascii(rec + 0, 4u, "C001"); put_ebcdic_ascii(rec + 4, 12u, "ALICE"); put_ebcdic_ascii(rec + 16, 10u, "AUSTIN");
    CHECK(ibmi_dec_packed_encode_i64(12345, 7u, rec + 26, 4u) == 0, "pack bal 1");
    CHECK(ibmi_store_write(st_c, rec, clay.record_length, &ord) == IBMI_STORE_OK, "write C001");

    memset(rec, 0, sizeof(rec));
    put_ebcdic_ascii(rec + 0, 4u, "C002");
    /* CP037 bytes for 'Ñandú': 0x69 ('Ñ'), 0x81 ('a'), 0x95 ('n'), 0x84 ('d'), 0xDE ('ú') */
    memset(rec + 4, 0x40u, 12u);
    rec[4] = 0x69u; rec[5] = 0x81u; rec[6] = 0x95u; rec[7] = 0x84u; rec[8] = 0xDEu;
    put_ebcdic_ascii(rec + 16, 10u, "MADRID");
    CHECK(ibmi_dec_packed_encode_i64(50000, 7u, rec + 26, 4u) == 0, "pack bal 2");
    CHECK(ibmi_store_write(st_c, rec, clay.record_length, &ord) == IBMI_STORE_OK, "write C002");

    memset(rec, 0, sizeof(rec));
    put_ebcdic_ascii(rec + 0, 4u, "C003"); put_ebcdic_ascii(rec + 4, 12u, "CAROL"); put_ebcdic_ascii(rec + 16, 10u, "DENVER");
    CHECK(ibmi_dec_packed_encode_i64(99999, 7u, rec + 26, 4u) == 0, "pack bal 3");
    CHECK(ibmi_store_write(st_c, rec, clay.record_length, &ord) == IBMI_STORE_OK, "write C003");

    /* Insert 2 orders into ORDPF: both for C001 */
    memset(rec, 0, sizeof(rec));
    put_ebcdic_ascii(rec + 0, 4u, "O101"); put_ebcdic_ascii(rec + 4, 4u, "C001");
    CHECK(ibmi_dec_packed_encode_i64(2500, 7u, rec + 8, 4u) == 0, "pack amt 1");
    CHECK(ibmi_store_write(st_o, rec, olay.record_length, &ord) == IBMI_STORE_OK, "write O101");

    memset(rec, 0, sizeof(rec));
    put_ebcdic_ascii(rec + 0, 4u, "O102"); put_ebcdic_ascii(rec + 4, 4u, "C001");
    CHECK(ibmi_dec_packed_encode_i64(7500, 7u, rec + 8, 4u) == 0, "pack amt 2");
    CHECK(ibmi_store_write(st_o, rec, olay.record_length, &ord) == IBMI_STORE_OK, "write O102");

    (void)ibmi_store_close(st_c); st_c = NULL;
    (void)ibmi_store_close(st_o); st_o = NULL;

    /* 2A: Subset + RENAME LF (CUSTREN: CID(4A) + CNAME(12A) = 16 bytes, omits CITY & BAL) */
    CHECK(ibmi_store_create(&rlay, s_ren, err, sizeof(err)) == 0, "create CUSTREN: %s", err);
    CHECK(ibmi_store_open(s_ren, IBMI_STORE_UPDATE, &st_r, err, sizeof(err)) == IBMI_STORE_OK,
          "open CUSTREN UPDATE: %s", err);
    CHECK(ibmi_store_layout(st_r)->record_length == 16u, "CUSTREN record_length == 16");
    {
        uint8_t kbuf[4];
        put_ebcdic_ascii(kbuf, 4u, "C001");
        CHECK(ibmi_store_chain(st_r, kbuf, 4u, got, 16u, &ord) == IBMI_STORE_OK,
              "CUSTREN CHAIN C001");
        CHECK(eq_ebcdic_ascii(got, 4u, "C001") && eq_ebcdic_ascii(got + 4, 12u, "ALICE"),
              "CUSTREN projected read matches C001/ALICE");

        /* Update CNAME through projected LF -> must preserve omitted CITY='AUSTIN' and BAL=123.45! */
        put_ebcdic_ascii(got + 4, 12u, "ALICE-UPD");
        CHECK(ibmi_store_update(st_r, got, 16u) == IBMI_STORE_OK, "CUSTREN UPDATE C001");

        /* Write new row C004 through projected LF -> must populate omitted PF fields with defaults! */
        memset(rec, 0, sizeof(rec));
        put_ebcdic_ascii(rec + 0, 4u, "C004"); put_ebcdic_ascii(rec + 4, 12u, "DAVE");
        CHECK(ibmi_store_write(st_r, rec, 16u, &ord) == IBMI_STORE_OK, "CUSTREN WRITE C004");
    }
    (void)ibmi_store_close(st_r); st_r = NULL;

    /* Verify CUSTPF directly: C001 kept CITY='AUSTIN' & BAL=123.45, and C004 has valid defaults */
    CHECK(ibmi_store_open(s_cust, IBMI_STORE_INPUT, &st_c, err, sizeof(err)) == IBMI_STORE_OK, "reopen CUSTPF");
    {
        uint8_t k1[4], k4[4];
        int64_t bal = -1;
        put_ebcdic_ascii(k1, 4u, "C001");
        put_ebcdic_ascii(k4, 4u, "C004");
        CHECK(ibmi_store_chain(st_c, k1, 4u, got, clay.record_length, &ord) == IBMI_STORE_OK,
              "CUSTPF CHAIN C001 after LF update");
        CHECK(eq_ebcdic_ascii(got + 4, 12u, "ALICE-UPD"), "CUSTPF C001 CNAME updated");
        CHECK(eq_ebcdic_ascii(got + 16, 10u, "AUSTIN"), "CUSTPF C001 omitted CITY preserved!");
        CHECK(ibmi_dec_packed_decode_i64(got + 26, 4u, 7u, &bal) == 0 && bal == 12345,
              "CUSTPF C001 omitted BAL=123.45 preserved (got %" PRId64 ")", bal);

        CHECK(ibmi_store_chain(st_c, k4, 4u, got, clay.record_length, &ord) == IBMI_STORE_OK,
              "CUSTPF CHAIN C004 after LF write");
        CHECK(eq_ebcdic_ascii(got + 4, 12u, "DAVE"), "CUSTPF C004 CNAME='DAVE'");
        CHECK(eq_ebcdic_ascii(got + 16, 10u, ""), "CUSTPF C004 omitted CITY EBCDIC blank default");
        bal = -1;
        CHECK(ibmi_dec_packed_decode_i64(got + 26, 4u, 7u, &bal) == 0 && bal == 0,
              "CUSTPF C004 omitted BAL=0.00 default (got %" PRId64 ")", bal);
    }
    (void)ibmi_store_close(st_c); st_c = NULL;

    /* 2B: Inner Join JFILE (CUSTORDI) — only C001's 2 orders; UPDATE mode rejected */
    CHECK(ibmi_store_create(&jilay, s_jin, err, sizeof(err)) == 0, "create CUSTORDI: %s", err);
    CHECK(ibmi_store_open(s_jin, IBMI_STORE_UPDATE, &st_ji, err, sizeof(err)) != IBMI_STORE_OK,
          "local JFILE CUSTORDI rejects UPDATE mode");
    CHECK(ibmi_store_open(s_jin, IBMI_STORE_INPUT, &st_ji, err, sizeof(err)) == IBMI_STORE_OK,
          "open CUSTORDI INPUT: %s", err);
    CHECK(ibmi_store_record_count(st_ji) == 2u, "Inner JFILE count == 2 (got %" PRIu64 ")",
          ibmi_store_record_count(st_ji));
    {
        int64_t a1 = 0, a2 = 0;
        CHECK(ibmi_store_read(st_ji, got, jilay.record_length, &ord) == IBMI_STORE_OK,
              "CUSTORDI read 1");
        CHECK(eq_ebcdic_ascii(got, 4u, "C001") && eq_ebcdic_ascii(got + 16, 4u, "O101"),
              "CUSTORDI row 1 = C001/O101");
        CHECK(ibmi_dec_packed_decode_i64(got + 20, 4u, 7u, &a1) == 0 && a1 == 2500, "CUSTORDI row 1 amt=25.00");

        CHECK(ibmi_store_read(st_ji, got, jilay.record_length, &ord) == IBMI_STORE_OK,
              "CUSTORDI read 2");
        CHECK(eq_ebcdic_ascii(got, 4u, "C001") && eq_ebcdic_ascii(got + 16, 4u, "O102"),
              "CUSTORDI row 2 = C001/O102");
        CHECK(ibmi_dec_packed_decode_i64(got + 20, 4u, 7u, &a2) == 0 && a2 == 7500, "CUSTORDI row 2 amt=75.00");
        CHECK(ibmi_store_read(st_ji, got, jilay.record_length, &ord) == IBMI_STORE_EOF,
              "CUSTORDI EOF after 2 rows");
    }
    (void)ibmi_store_close(st_ji); st_ji = NULL;

    /* 2C: Left Join JFILE with JDFTVAL (CUSTORDL) — 2 matched C001 + 3 unmatched (C002, C003, C004) = 5 rows */
    CHECK(ibmi_store_create(&jllay, s_jlt, err, sizeof(err)) == 0, "create CUSTORDL: %s", err);
    CHECK(ibmi_store_open(s_jlt, IBMI_STORE_INPUT, &st_jl, err, sizeof(err)) == IBMI_STORE_OK,
          "open CUSTORDL INPUT: %s", err);
    CHECK(ibmi_store_record_count(st_jl) == 5u, "JDFTVAL Left JFILE count == 5 (got %" PRIu64 ")",
          ibmi_store_record_count(st_jl));
    {
        uint8_t k3[4];
        int64_t a3 = -1;
        put_ebcdic_ascii(k3, 4u, "C003");
        CHECK(ibmi_store_chain(st_jl, k3, 4u, got, jllay.record_length, &ord) == IBMI_STORE_OK,
              "CUSTORDL CHAIN unmatched C003");
        CHECK(eq_ebcdic_ascii(got + 4, 12u, "CAROL"), "CUSTORDL C003 left CNAME='CAROL'");
        CHECK(eq_ebcdic_ascii(got + 16, 4u, ""), "CUSTORDL C003 unmatched ORDID EBCDIC blank default");
        CHECK(ibmi_dec_packed_decode_i64(got + 20, 4u, 7u, &a3) == 0 && a3 == 0,
              "CUSTORDL C003 unmatched AMT=0.00 default (got %" PRId64 ")", a3);
    }
    (void)ibmi_store_close(st_jl); st_jl = NULL;

    /* 2D: Local S/O UTF-8 literal ('Ñandú') parity with CP037 collation */
    CHECK(ibmi_store_create(&ulay, s_utf8, err, sizeof(err)) == 0, "create CUSTUTF8: %s", err);
    CHECK(ibmi_store_open(s_utf8, IBMI_STORE_INPUT, &st_u, err, sizeof(err)) == IBMI_STORE_OK,
          "open CUSTUTF8 INPUT: %s", err);
    CHECK(ibmi_store_record_count(st_u) == 1u,
          "Local UTF-8 S/O LF matched exactly 1 row ('Ñandú') (got %" PRIu64 ")",
          ibmi_store_record_count(st_u));
    CHECK(ibmi_store_read(st_u, got, clay.record_length, &ord) == IBMI_STORE_OK
          && eq_ebcdic_ascii(got, 4u, "C002"), "Local UTF-8 S/O returned C002");
    (void)ibmi_store_close(st_u); st_u = NULL;

    rm_rf(dir);
}

/* =========================================================================
 * Test 3: Trap 2 — Runtime SQL NULL Indicators E2E (:var :ind & SQLCODE -305)
 * ========================================================================= */
static void test_sql_null_indicators_e2e(void)
{
    char dir[] = "/tmp/step13_sqlind_XXXXXX";
    char lib_spec[PATH_MAX + 16];
    char src[PATH_MAX], so[PATH_MAX], err[512];
    MockPg13 *mock = (MockPg13 *)calloc(1u, sizeof(MockPg13));
    IbmiPgClient *pg = NULL;
    IbmiJob job;
    char out_buf[128];
    IbmiCallArg arg;

    if (mock == NULL || mkdtemp(dir) == NULL) {
        CHECK(0, "setup failed");
        free(mock);
        return;
    }
    snprintf(src, sizeof(src), "%s/SQLIND13.pgm.sqlrpgle", dir);
    snprintf(so, sizeof(so), "%s/SQLIND13.pgm.so", dir);

    CHECK(write_text(src,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-pi *n;\n"
        "  pOut char(120);\n"
        "end-pi;\n"
        "dcl-s vName char(10) inz('INIT');\n"
        "dcl-s vAmt packed(7:2) inz(0);\n"
        "dcl-s iName int(5) inz(9);\n"
        "dcl-s iAmt int(5) inz(9);\n"
        "dcl-s f1Name int(5) inz(9);\n"
        "dcl-s f1Amt int(5) inz(9);\n"
        "dcl-s f2Name int(5) inz(9);\n"
        "dcl-s f2Amt int(5) inz(9);\n"
        "dcl-s errCode int(10) inz(0);\n"
        "dcl-s errStt char(5) inz(' ');\n"
        "\n"
        "exec sql SELECT name, amt INTO :vName :iName, :vAmt :iAmt FROM items WHERE id = 1;\n"
        "\n"
        "exec sql SELECT name INTO :vName FROM onlynull;\n"
        "errCode = SQLCODE;\n"
        "errStt = SQLSTATE;\n"
        "\n"
        "exec sql DECLARE c1 CURSOR FOR SELECT name, amt FROM items;\n"
        "exec sql OPEN c1;\n"
        "exec sql FETCH c1 INTO :vName :f1Name, :vAmt :f1Amt;\n"
        "exec sql FETCH c1 INTO :vName :f2Name, :vAmt :f2Amt;\n"
        "exec sql CLOSE c1;\n"
        "\n"
        "iName = -1;\n"
        "iAmt = 0;\n"
        "vAmt = 42.50;\n"
        "exec sql INSERT INTO items (name, amt) VALUES (:vName :iName, :vAmt :iAmt);\n"
        "\n"
        "pOut = %char(iName) + ':' + %char(iAmt) + ':' + %char(errCode) + ':' + errStt\n"
        "     + ':' + %char(f1Name) + ':' + %char(f1Amt) + ':' + %char(f2Name) + ':' + %char(f2Amt)\n"
        "     + ':' + %trim(vName);\n"
        "*inlr = *on;\n") == 0, "write SQLIND13.pgm.sqlrpgle");

    CHECK(compile_to_so(src, so, dir) == 0, "compile SQLIND13.pgm.sqlrpgle -> .so");

    mock->mode = 1;
    CHECK(ibmi_pg_client_create_mock(&g_m13_ops, mock, &pg, err, sizeof(err)) == 0,
          "mock pg for SQLIND13: %s", err);

    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SALES");
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);

    memset(out_buf, ' ', sizeof(out_buf));
    out_buf[120] = '\0';
    memset(&arg, 0, sizeof(arg));
    arg.ptr = out_buf;
    arg.size = 120u;
    arg.flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "TESTLIB", "SQLIND13", &arg, 1u, err, sizeof(err)) == 0,
          "call SQLIND13: %s", err);
    {
        char trimmed[128];
        size_t l = 120u;
        memcpy(trimmed, out_buf, 120u);
        trimmed[120] = '\0';
        while (l > 0u && trimmed[l - 1u] == ' ') trimmed[--l] = '\0';
        CHECK(strcmp(trimmed, "-1:0:-305:22002:-1:0:0:-1:BOB") == 0,
              "SQLIND13 output == '-1:0:-305:22002:-1:0:0:-1:BOB' (got '%s')", trimmed);
    }
    CHECK(mock->insert_nparams == 2, "INSERT passed 2 params (got %d)", mock->insert_nparams);
    CHECK(mock->insert_param_null[0] == 1, "INSERT param 0 sent real SQL NULL when ind=-1");
    CHECK(mock->insert_param_null[1] == 0 && strcmp(mock->insert_param_val[1], "42.50") == 0,
          "INSERT param 1 sent '42.50' when ind=0 (got '%s')", mock->insert_param_val[1]);

    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
    free(mock);
    rm_rf(dir);
}

/* =========================================================================
 * Test 4: Trap 3 — Native CLLE Runtime + Cross-Language RPGLE Binary ABI E2E
 * ========================================================================= */
static void test_clle_runtime_and_rpgle_abi_e2e(void)
{
    char dir[] = "/tmp/step13_clle_XXXXXX";
    char lib_spec[PATH_MAX + 16];
    char rpg_src[PATH_MAX], rpg_so[PATH_MAX];
    char cl_src[PATH_MAX], cl_so[PATH_MAX];
    char cpy_src[PATH_MAX], cpy_c[PATH_MAX], cpy_o[PATH_MAX];
    char pf_dds[PATH_MAX], pf_dir[PATH_MAX];
    char err[512];
    IbmiStoreLayout clay;
    IbmiStore *st = NULL;
    IbmiJob job;
    uint8_t rec[32];
    uint64_t ord = 0;
    char out_buf[128];
    IbmiCallArg arg;

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }

    /* Create a 2-row PF (ITEMPF) for CL DCLF/RCVF testing */
    snprintf(pf_dds, sizeof(pf_dds), "%s/ITEMPF.pf", dir);
    snprintf(pf_dir, sizeof(pf_dir), "%s/ITEMPF", dir);
    CHECK(write_text(pf_dds,
        "     A          R ITEMREC\n"
        "     A            ITMCODE        4A\n"
        "     A            ITMQTY         5P 0\n"
        "     A          K ITMCODE\n") == 0, "write ITEMPF.pf");
    memset(&clay, 0, sizeof(clay));
    CHECK(ibmi_dds_parse(pf_dds, NULL, 0u, &clay, err, sizeof(err)) == 0, "parse ITEMPF");
    CHECK(ibmi_store_create(&clay, pf_dir, err, sizeof(err)) == 0, "create ITEMPF");
    CHECK(ibmi_store_open(pf_dir, IBMI_STORE_UPDATE, &st, err, sizeof(err)) == IBMI_STORE_OK, "open ITEMPF");
    memset(rec, 0, sizeof(rec));
    put_ebcdic_ascii(rec, 4u, "A001");
    (void)ibmi_dec_packed_encode_i64(10, 5u, rec + 4, 3u);
    CHECK(ibmi_store_write(st, rec, clay.record_length, &ord) == IBMI_STORE_OK, "write A001");
    memset(rec, 0, sizeof(rec));
    put_ebcdic_ascii(rec, 4u, "A002");
    (void)ibmi_dec_packed_encode_i64(25, 5u, rec + 4, 3u);
    CHECK(ibmi_store_write(st, rec, clay.record_length, &ord) == IBMI_STORE_OK, "write A002");
    (void)ibmi_store_close(st);

    /* RPGLE callee: receives PACKED(9:2), INT(10), CHAR(16) by binary IBM i ABI */
    snprintf(rpg_src, sizeof(rpg_src), "%s/ABIRPG.pgm.rpgle", dir);
    snprintf(rpg_so, sizeof(rpg_so), "%s/ABIRPG.pgm.so", dir);
    CHECK(write_text(rpg_src,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-pi *n;\n"
        "  pAmt packed(9:2);\n"
        "  pCnt int(10);\n"
        "  pTxt char(16);\n"
        "end-pi;\n"
        "pAmt = pAmt + 10.25;\n"
        "pCnt = pCnt * 2;\n"
        "pTxt = %trim(pTxt) + '-OK';\n"
        "*inlr = *on;\n") == 0, "write ABIRPG.pgm.rpgle");
    CHECK(compile_to_so(rpg_src, rpg_so, dir) == 0, "compile ABIRPG.pgm.rpgle");

    /* CLLE caller: exercises scaled *DEC math, precedence, STG(*DEFINED), binary CALL,
     * SNDPGMMSG/RCVMSG, DCLF/RCVF + MONMSG(CPF0864), SELECT/WHEN, positional IF, ELSE (DO). */
    snprintf(cl_src, sizeof(cl_src), "%s/CLSTEP13.pgm.clle", dir);
    snprintf(cl_so, sizeof(cl_so), "%s/CLSTEP13.pgm.so", dir);
    CHECK(write_text(cl_src,
        "PGM PARM(&OUT)\n"
        "  DCL VAR(&OUT) TYPE(*CHAR) LEN(120)\n"
        "  DCL VAR(&AMT) TYPE(*DEC) LEN(9 2) VALUE(12.34)\n"
        "  DCL VAR(&PREC) TYPE(*DEC) LEN(7 2) VALUE(0)\n"
        "  DCL VAR(&PARN) TYPE(*DEC) LEN(7 2) VALUE(0)\n"
        "  DCL VAR(&CNT) TYPE(*INT) LEN(4) VALUE(7)\n"
        "  DCL VAR(&TXT) TYPE(*CHAR) LEN(16) VALUE('HELLO')\n"
        "  DCL VAR(&LINE) TYPE(*CHAR) LEN(12) VALUE('ABCD1234WXYZ')\n"
        "  DCL VAR(&SUB) TYPE(*CHAR) STG(*DEFINED) LEN(4) DEFVAR(&LINE 5)\n"
        "  DCL VAR(&MDTA) TYPE(*CHAR) LEN(20)\n"
        "  DCL VAR(&MID) TYPE(*CHAR) LEN(7)\n"
        "  DCL VAR(&ROWS) TYPE(*INT) LEN(4) VALUE(0)\n"
        "  DCL VAR(&SEL) TYPE(*CHAR) LEN(4) VALUE('NONE')\n"
        "  DCL VAR(&FLG) TYPE(*CHAR) LEN(1) VALUE(' ')\n"
        "  DCLF FILE(ITEMPF)\n"
        "  CHGVAR VAR(&AMT) VALUE(&AMT + 0.66)\n"
        "  CHGVAR VAR(&PREC) VALUE(1 + 2 * 3)\n"
        "  CHGVAR VAR(&PARN) VALUE(10 - (3 + 2))\n"
        "  CHGVAR VAR(&SUB) VALUE('9999')\n"
        "  CALL PGM(ABIRPG) PARM(&AMT &CNT &TXT)\n"
        "  SNDPGMMSG MSGID(CPF9898) MSGF(QCPFMSG) MSGDTA('PING-CL') MSGTYPE(*DIAG)\n"
        "  RCVMSG MSGDTA(&MDTA) MSGID(&MID)\n"
        "  DOWHILE COND('1')\n"
        "    RCVF\n"
        "    MONMSG MSGID(CPF0864) EXEC(LEAVE)\n"
        "    CHGVAR VAR(&ROWS) VALUE(&ROWS + 1)\n"
        "  ENDDO\n"
        "  SELECT\n"
        "    WHEN COND(&ROWS *EQ 2) THEN(CHGVAR VAR(&SEL) VALUE('TWO'))\n"
        "    OTHERWISE CMD(CHGVAR VAR(&SEL) VALUE('BAD'))\n"
        "  ENDSELECT\n"
        "  IF (&FLG *EQ ' ') CHGVAR VAR(&FLG) VALUE('Y')\n"
        "  IF COND(&FLG *EQ 'N') THEN(CHGVAR VAR(&FLG) VALUE('X'))\n"
        "  ELSE (DO)\n"
        "    CHGVAR VAR(&FLG) VALUE('Z')\n"
        "  ENDDO\n"
        "  CHGVAR VAR(&OUT) VALUE(%CHAR(&AMT) *TCAT '|' *TCAT %CHAR(&CNT) *TCAT '|' *TCAT +\n"
        "         %TRIM(&TXT) *TCAT '|' *TCAT %CHAR(&PREC) *TCAT '|' *TCAT %CHAR(&PARN) *TCAT '|' +\n"
        "         *TCAT %TRIM(&LINE) *TCAT '|' *TCAT %TRIM(&MID) *TCAT ':' *TCAT %TRIM(&MDTA) +\n"
        "         *TCAT '|' *TCAT %TRIM(&SEL) *TCAT '|' *TCAT &FLG)\n"
        "ENDPGM\n") == 0, "write CLSTEP13.pgm.clle");
    CHECK(compile_to_so(cl_src, cl_so, dir) == 0, "compile CLSTEP13.pgm.clle");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);
    memset(out_buf, ' ', sizeof(out_buf));
    out_buf[120] = '\0';
    memset(&arg, 0, sizeof(arg));
    arg.ptr = out_buf;
    arg.size = 120u;
    arg.flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "TESTLIB", "CLSTEP13", &arg, 1u, err, sizeof(err)) == 0,
          "call CLSTEP13: %s", err);
    {
        char trimmed[128];
        size_t l = 120u;
        memcpy(trimmed, out_buf, 120u);
        trimmed[120] = '\0';
        while (l > 0u && trimmed[l - 1u] == ' ') trimmed[--l] = '\0';
        CHECK(strcmp(trimmed, "23.25|14|HELLO-OK|7.00|5.00|ABCD9999WXYZ|CPF9898:PING-CL|TWO|Z") == 0,
              "CLSTEP13 full E2E result (got '%s')", trimmed);
    }
    ibmi_job_free(&job);

    /* Verify CL copybook with NO GOTO/RETURN compiles under -Wall -Wextra -Werror (no unused cl_exit:) */
    snprintf(cpy_src, sizeof(cpy_src), "%s/CLCOPY.clle", dir);
    snprintf(cpy_c, sizeof(cpy_c), "%s/CLCOPY.c", dir);
    snprintf(cpy_o, sizeof(cpy_o), "%s/CLCOPY.o", dir);
    CHECK(write_text(cpy_src,
        "DCL VAR(&X) TYPE(*CHAR) LEN(10)\n"
        "CHGVAR VAR(&X) VALUE('CLEAN')\n") == 0, "write CLCOPY.clle");
    {
        char *em_argv[] = { g_ibmic, (char *)"--emit-c", cpy_src, (char *)"-o", cpy_c, NULL };
        char inc_flag[PATH_MAX + 4];
        snprintf(inc_flag, sizeof(inc_flag), "-I%s", g_inc_dir);
        CHECK(run_proc_quiet(em_argv) == 0, "emit C for CLCOPY.clle");
        {
            char *cc_out[] = { g_cc, inc_flag, (char *)"-D_POSIX_C_SOURCE=200809L",
                               (char *)"-std=c11", (char *)"-Wall", (char *)"-Wextra",
                               (char *)"-Werror", (char *)"-c", cpy_c, (char *)"-o", cpy_o, NULL };
            CHECK(run_proc_quiet(cc_out) == 0,
                  "CLCOPY.clle compiles clean under -Werror (no unused cl_exit)");
        }
    }

    rm_rf(dir);
}

/* =========================================================================
 * Test 5: Trap 4 + Wave 4 — Scalar/DS Overflow (Status 103), SND-MSG, Fixed DO, %PROC()
 * ========================================================================= */
static void test_overflow_sndmsg_fixed_do_e2e(void)
{
    char dir[] = "/tmp/step13_ovf_XXXXXX";
    char lib_spec[PATH_MAX + 16];
    char src[PATH_MAX], so[PATH_MAX], err[512];
    IbmiJob job;
    char out_buf[128];
    IbmiCallArg arg;

    if (mkdtemp(dir) == NULL) { CHECK(0, "mkdtemp failed"); return; }
    snprintf(src, sizeof(src), "%s/OVF13.pgm.rpgle", dir);
    snprintf(so, sizeof(so), "%s/OVF13.pgm.so", dir);

    CHECK(write_text(src,
        "     D pOut            S            120A\n"
        "     D tinyP           S              3P 0 inz(0)\n"
        "     D ovf1            S              5I 0 inz(0)\n"
        "     D ovf2            S              5I 0 inz(0)\n"
        "     D escHit          S              5I 0 inz(0)\n"
        "     D idx             S              5I 0 inz(0)\n"
        "     D total           S              5I 0 inz(0)\n"
        "     D pName           S             20A\n"
        "     D myDs            DS                  qualified\n"
        "     D   smallZ                       3S 0\n"
        "     C     *entry        plist\n"
        "     C                   parm                    pOut\n"
        "     C     1             do        5             idx\n"
        "     C                   eval      total = total + idx\n"
        "     C                   enddo\n"
        "      /free\n"
        "        monitor;\n"
        "          tinyP = 999999;\n"
        "        on-error 103;\n"
        "          ovf1 = %status();\n"
        "        endmon;\n"
        "        monitor;\n"
        "          myDs.smallZ = 12345;\n"
        "        on-error 103;\n"
        "          ovf2 = %status();\n"
        "        endmon;\n"
        "        snd-msg *DIAG 'diag-ok';\n"
        "        monitor;\n"
        "          snd-msg *ESCAPE 'esc-boom';\n"
        "        on-error;\n"
        "          escHit = 1;\n"
        "        endmon;\n"
        "        pName = %proc();\n"
        "        pOut = %char(ovf1) + ':' + %char(ovf2) + ':' + %char(escHit)\n"
        "             + ':' + %char(total) + ':' + %trim(pName);\n"
        "        *inlr = *on;\n"
        "      /end-free\n") == 0, "write OVF13.pgm.rpgle");

    CHECK(compile_to_so(src, so, dir) == 0, "compile OVF13.pgm.rpgle");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add TESTLIB: %s", err);
    memset(out_buf, ' ', sizeof(out_buf));
    out_buf[120] = '\0';
    memset(&arg, 0, sizeof(arg));
    arg.ptr = out_buf;
    arg.size = 120u;
    arg.flags = IBMI_ARG_INOUT;

    CHECK(ibmi_job_call_native(&job, "TESTLIB", "OVF13", &arg, 1u, err, sizeof(err)) == 0,
          "call OVF13: %s", err);
    {
        char trimmed[128];
        size_t l = 120u;
        memcpy(trimmed, out_buf, 120u);
        trimmed[120] = '\0';
        while (l > 0u && trimmed[l - 1u] == ' ') trimmed[--l] = '\0';
        CHECK(strcmp(trimmed, "103:103:1:15:OVF13") == 0,
              "OVF13 result == '103:103:1:15:OVF13' (got '%s')", trimmed);
    }
    /* Verify SND-MSG *DIAG actually landed in job message queue */
    {
        uint8_t rbuf[256];
        int found = 0, saw_diag = 0;
        while (ibmi_msgq_receive(&job.msgq, IBMI_MSG_FMT_RCVM0100,
                                 IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                                 rbuf, sizeof(rbuf), &found) == 0 && found) {
            uint32_t dlen = ((uint32_t)rbuf[40] << 24) | ((uint32_t)rbuf[41] << 16)
                          | ((uint32_t)rbuf[42] << 8) | (uint32_t)rbuf[43];
            if (dlen == 7u && memcmp(rbuf + 48, "diag-ok", 7u) == 0) saw_diag = 1;
        }
        CHECK(saw_diag == 1, "SND-MSG *DIAG delivered 'diag-ok' to job.msgq");
    }

    ibmi_job_free(&job);
    rm_rf(dir);
}

int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            snprintf(g_ibmic, sizeof(g_ibmic), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            snprintf(g_inc_dir, sizeof(g_inc_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            snprintf(g_cc, sizeof(g_cc), "%s", argv[++i]);
        }
    }

    test_pg_jfile_rename_subset_rla();
    test_local_lf_projection_join_and_utf8_so();
    test_sql_null_indicators_e2e();
    test_clle_runtime_and_rpgle_abi_e2e();
    test_overflow_sndmsg_fixed_do_e2e();

    printf("step13_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
