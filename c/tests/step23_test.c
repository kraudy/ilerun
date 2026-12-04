/* Step 23 Verification Suite (MIT):
 *   1. Pure Unit Tests:
 *      - Per-job QTEMP schema rewriting in ibmi_pg_translate_select_sql_ex() &
 *        ibmi_pg_translate_dml_sql_ex() (outer FROM, nested scalar subqueries,
 *        FINAL TABLE, INSERT/UPDATE/DELETE, forbidden pg_catalog rejection).
 *      - Db2 INSERT/UPDATE decimal truncation toward zero via target_layout:
 *        CAST(TRUNC(CAST(<expr> AS NUMERIC), s) AS NUMERIC(p, s)).
 *      - Db2 CHAR trailing-blank normalization on INSERT/UPDATE (RTRIM) and
 *        trailing-blank equality in WHERE (=, <>, IN, BETWEEN) without touching
 *        LIKE patterns.
 *   2. Per-Job Isolated QTEMP (Local IbmiStore + 4-Thread Concurrent TSan):
 *      - Compiles QTEMP23.pgm.sqlrpgle (CREATE TABLE QTEMP/WORK23, INSERT,
 *        UPDATE, SELECT INTO, DROP TABLE QTEMP/WORK23) and runs 4 concurrent
 *        pthreads with distinct IbmiJob instances, verifying distinct
 *        /tmp/ilerun_qtemp_* dirs, zero cross-job collision, and deterministic
 *        directory removal in ibmi_job_free().
 *   3. Per-Job Isolated QTEMP (Mock PostgreSQL Client):
 *      - Verifies 2 concurrent IbmiJob instances generate distinct qtemp_*
 *        schema names, emit CREATE SCHEMA IF NOT EXISTS, isolate DDL/DML/SELECT
 *        per job, and emit DROP SCHEMA IF EXISTS ... CASCADE in ibmi_job_free().
 *   4. Side-by-Side Live PUB400 SQL24OR Differential Oracle (ppcrun == ibmic):
 *      - Compiles tests/step23/SQL24OR.pgm.sqlrpgle with ibmic and runs against
 *        local IbmiStore (tests/step23/S24T.sql), asserting exact live IBM i 7.5
 *        ground truth: "1.23|-1.23|4.55|9.99".
 *      - When IBMI_CORPUS_DIR / objects/step23/ROBKRAUDYB_S24_ORACLE.savf is
 *        present, executes the real PUB400 *PGM binary on ppcrun and asserts
 *        exact byte-for-byte parity (ppcrun == ibmic).
 *   5. Mode B (--pg-conninfo <live PG 18 ibmi_app>):
 *      - Executes unmodified ibmic-compiled SQL24OR.pgm.so directly against live
 *        PostgreSQL 18 (least-privilege ibmi_app role), asserting exact parity:
 *        "1.23|-1.23|4.55|9.99" + exact rows (1, 1.23, 'ABC'), (2, 9.99, 'DEF'),
 *        (3, 4.55, 'GHI').
 *      - Executes two simultaneous live-PG IbmiJobs (Job A & Job B) both
 *        creating & querying QTEMP/WORK23 concurrently while alive, verifying
 *        zero cross-job collision and deterministic DROP SCHEMA ... CASCADE
 *        cleanup (0 lingering qtemp_* schemas in pg_namespace after free).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_build.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;
static pthread_mutex_t g_cnt_mu = PTHREAD_MUTEX_INITIALIZER;

static void check_fn(int cond, int line, const char *fmt, ...)
{
    va_list ap;
    pthread_mutex_lock(&g_cnt_mu);
    if (cond) {
        g_pass++;
        pthread_mutex_unlock(&g_cnt_mu);
        return;
    }
    g_fail++;
    fprintf(stderr, "step23_test: FAIL (line %d): ", line);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    pthread_mutex_unlock(&g_cnt_mu);
}

#define CHECK(cond, ...) check_fn((cond) ? 1 : 0, __LINE__, __VA_ARGS__)

static int write_text_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) return -1;
    if (fputs(content, fp) == EOF) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static void rm_rf(const char *path, int depth)
{
    DIR *d;
    struct dirent *ent;
    if (path == NULL || depth > 8) return;
    d = opendir(path);
    if (d == NULL) {
        (void)unlink(path);
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        char child[1024];
        struct stat st;
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (snprintf(child, sizeof(child), "%s/%s", path, ent->d_name) >= (int)sizeof(child)) continue;
        if (lstat(child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) rm_rf(child, depth + 1);
        else (void)unlink(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static void rtrim_buf(char *s)
{
    size_t n = strlen(s);
    while (n > 0u && (s[n - 1u] == ' ' || s[n - 1u] == '\n' || s[n - 1u] == '\r')) {
        s[--n] = '\0';
    }
}

static int file_exists(const char *path)
{
    struct stat st;
    return (path != NULL && stat(path, &st) == 0) ? 1 : 0;
}

static int run_argv_quiet(char *const argv[])
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

/* =========================================================================
 * 1. Pure Unit Tests: QTEMP Rewrite + Decimal TRUNC + CHAR RTRIM
 * ========================================================================= */
static void test_sql_translator_unit(void)
{
    IbmiStoreLayout layout;
    char out[2048];
    char err[256];
    size_t pcount = 0u;

    memset(&layout, 0, sizeof(layout));
    snprintf(layout.name, sizeof(layout.name), "S24T");
    layout.field_count = 3u;
    snprintf(layout.fields[0].name, sizeof(layout.fields[0].name), "ID");
    layout.fields[0].type = IBMI_FIELD_BIN;
    layout.fields[0].length = 4u;
    layout.fields[0].offset = 0u;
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

    /* 1A. SELECT QTEMP/S24T + trailing-blank literal */
    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT AMT FROM QTEMP/S24T WHERE CODE = 'ABC     '",
              "app", "qtemp_unit_a", out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "translate SELECT QTEMP failed: %s", err);
    CHECK(strstr(out, "\"qtemp_unit_a\".\"s24t\"") != NULL,
          "expected qtemp_unit_a schema in: %s", out);
    CHECK(strstr(out, "RTRIM('ABC     ')") != NULL,
          "expected RTRIM('ABC     ') in: %s", out);

    /* 1B. SELECT default_schema == QTEMP + nested scalar subquery */
    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT (SELECT MAX(AMT) FROM QTEMP/S24T) FROM S24T WHERE CODE IN ('DEF   ', 'GHI')",
              "QTEMP", "qtemp_unit_b", out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "translate nested QTEMP SELECT failed: %s", err);
    CHECK(strstr(out, "FROM \"qtemp_unit_b\".\"s24t\") FROM \"qtemp_unit_b\".\"s24t\"") != NULL,
          "expected nested + outer qtemp_unit_b in: %s", out);
    CHECK(strstr(out, "RTRIM('DEF   ')") != NULL && strstr(out, "'GHI'") != NULL
              && strstr(out, "RTRIM('GHI')") == NULL,
          "expected RTRIM only on trailing-blank literal in: %s", out);

    /* 1C. LIKE must NOT wrap pattern in RTRIM */
    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT AMT FROM QTEMP/S24T WHERE CODE LIKE 'ABC   %'",
              "app", "qtemp_unit_a", out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "translate LIKE failed: %s", err);
    CHECK(strstr(out, "RTRIM(") == NULL && strstr(out, "LIKE 'ABC   %'") != NULL,
          "LIKE must not be RTRIM-wrapped: %s", out);

    /* 1D. FINAL TABLE (INSERT INTO QTEMP/S24T ...) rewrites QTEMP */
    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT ID FROM FINAL TABLE (INSERT INTO QTEMP/S24T (ID) VALUES (1))",
              "app", "qtemp_unit_c", out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "translate FINAL TABLE QTEMP failed: %s", err);
    CHECK(strstr(out, "INSERT INTO \"qtemp_unit_c\".\"s24t\"") != NULL,
          "expected qtemp_unit_c in FINAL TABLE: %s", out);

    /* 1E. INSERT INTO QTEMP/S24T with target_layout wraps PACKED with TRUNC and CHAR with RTRIM */
    CHECK(ibmi_pg_translate_dml_sql_ex(
              "INSERT INTO QTEMP/S24T (ID, AMT, CODE) VALUES (1, 1.239, 'ABC     '), (2, -1.239, ?)",
              "app", "qtemp_unit_a", &layout, out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "translate typed INSERT failed: %s", err);
    CHECK(pcount == 1u, "expected 1 param, got %zu", pcount);
    CHECK(strstr(out, "\"qtemp_unit_a\".\"s24t\"") != NULL,
          "expected qtemp_unit_a in INSERT: %s", out);
    CHECK(strstr(out, "CAST(TRUNC(CAST(1.239 AS NUMERIC), 2) AS NUMERIC(7, 2))") != NULL,
          "expected TRUNC wrapper on 1.239: %s", out);
    CHECK(strstr(out, "CAST(TRUNC(CAST(- 1.239 AS NUMERIC), 2) AS NUMERIC(7, 2))") != NULL,
          "expected TRUNC wrapper on -1.239: %s", out);
    CHECK(strstr(out, "RTRIM(CAST('ABC     ' AS TEXT))") != NULL
              && strstr(out, "RTRIM(CAST($1 AS TEXT))") != NULL,
          "expected RTRIM wrapper on CHAR INSERT values: %s", out);

    /* 1F. UPDATE QTEMP/S24T SET AMT = AMT + 0.009 WHERE CODE = 'DEF     ' */
    CHECK(ibmi_pg_translate_dml_sql_ex(
              "UPDATE QTEMP/S24T SET AMT = AMT + 0.009, CODE = ? WHERE CODE = 'DEF     '",
              "app", "qtemp_unit_a", &layout, out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "translate typed UPDATE failed: %s", err);
    CHECK(pcount == 1u, "expected 1 param in UPDATE, got %zu", pcount);
    CHECK(strstr(out, "amt = CAST(TRUNC(CAST(amt + 0.009 AS NUMERIC), 2) AS NUMERIC(7, 2))") != NULL,
          "expected TRUNC wrapper on UPDATE SET amt: %s", out);
    CHECK(strstr(out, "code = RTRIM(CAST($1 AS TEXT))") != NULL,
          "expected RTRIM wrapper on UPDATE SET code: %s", out);
    CHECK(strstr(out, "WHERE code = RTRIM('DEF     ')") != NULL,
          "expected RTRIM('DEF     ') in UPDATE WHERE: %s", out);

    /* 1G. Forbidden qtemp_schema names fail closed */
    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT 1 FROM QTEMP/S24T", "app", "pg_catalog",
              out, sizeof(out), &pcount, err, sizeof(err)) < 0,
          "pg_catalog as qtemp_schema must fail closed");
    CHECK(ibmi_pg_translate_dml_sql_ex(
              "DELETE FROM QTEMP/S24T", "app", "information_schema", NULL,
              out, sizeof(out), &pcount, err, sizeof(err)) < 0,
          "information_schema as qtemp_schema must fail closed");

    /* 1H. FINAL TABLE (INSERT ...) with dml_layout enforces TRUNC + RTRIM */
    CHECK(ibmi_pg_translate_select_sql_dml(
              "SELECT ID FROM FINAL TABLE (INSERT INTO S24T (ID, AMT, CODE) VALUES (1, 1.239, 'ABC   '))",
              "app", NULL, &layout, out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "FINAL TABLE typed INSERT failed: %s", err);
    CHECK(strstr(out, "CAST(TRUNC(CAST(1.239 AS NUMERIC), 2) AS NUMERIC(7, 2))") != NULL,
          "expected TRUNC inside FINAL TABLE INSERT: %s", out);
    CHECK(strstr(out, "RTRIM(CAST('ABC   ' AS TEXT))") != NULL,
          "expected RTRIM inside FINAL TABLE INSERT: %s", out);

    /* 1I. INSERT INTO ... SELECT ... with target_layout enforces TRUNC + RTRIM */
    CHECK(ibmi_pg_translate_dml_sql_ex(
              "INSERT INTO S24T (ID, AMT, CODE) SELECT ID, AMT + 0.009, CODE FROM S24T",
              "app", NULL, &layout, out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "INSERT SELECT typed failed: %s", err);
    CHECK(strstr(out, "CAST(TRUNC(CAST(amt + 0.009 AS NUMERIC), 2) AS NUMERIC(7, 2))") != NULL,
          "expected TRUNC inside INSERT SELECT: %s", out);
    CHECK(strstr(out, "RTRIM(CAST(code AS TEXT))") != NULL,
          "expected RTRIM inside INSERT SELECT: %s", out);

    /* 1J. Trailing-blank WHERE RTRIM guards: preserve || concat & ILIKE, reject (WITH ...) */
    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT ID FROM S24T WHERE CODE || '   ' = 'ABC   '",
              "app", NULL, out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "concat WHERE failed: %s", err);
    CHECK(strstr(out, "code || '   ' = RTRIM('ABC   ')") != NULL,
          "expected '   ' preserved after || while 'ABC   ' trimmed: %s", out);

    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT ID FROM S24T WHERE CODE ILIKE 'ABC   '",
              "app", NULL, out, sizeof(out), &pcount, err, sizeof(err)) == 0,
          "ILIKE WHERE failed: %s", err);
    CHECK(strstr(out, "RTRIM") == NULL,
          "ILIKE pattern must NOT be wrapped in RTRIM: %s", out);

    CHECK(ibmi_pg_translate_select_sql_ex(
              "SELECT (WITH c AS (SELECT 1) SELECT * FROM c) FROM S24T",
              "app", NULL, out, sizeof(out), &pcount, err, sizeof(err)) < 0,
          "parenthesized (WITH ...) CTE subquery must fail closed");
}

/* =========================================================================
 * 2. Per-Job Isolated QTEMP (Local IbmiStore + 4-Thread Concurrent TSan)
 * ========================================================================= */
typedef struct {
    int tid;
    const char *lib_dir;
    char qtemp_dir[512];
    char out_val[64];
    int ok;
} QtempLocalWorker;

static void *qtemp_local_thread(void *arg)
{
    QtempLocalWorker *w = (QtempLocalWorker *)arg;
    IbmiJob job;
    char lib_spec[544];
    char in_tag[16];
    char out_buf[64];
    char err[256];
    IbmiCallArg args[2];
    int rc;

    ibmi_job_init(&job);
    ibmi_job_set_curlib(&job, "S23LIB");
    snprintf(lib_spec, sizeof(lib_spec), "S23LIB=%s", w->lib_dir);
    if (ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) != 0) {
        ibmi_job_free(&job);
        return NULL;
    }

    memset(in_tag, ' ', sizeof(in_tag));
    snprintf(in_tag, sizeof(in_tag), "JOB%d-DATA", w->tid);
    in_tag[strlen(in_tag)] = ' ';
    memset(out_buf, ' ', sizeof(out_buf));
    args[0] = (IbmiCallArg){ in_tag, 12u, IBMI_ARG_IN };
    args[1] = (IbmiCallArg){ out_buf, 64u, IBMI_ARG_OUT };

    rc = ibmi_job_call_native(&job, "S23LIB", "QTEMP23", args, 2u, err, sizeof(err));
    snprintf(w->qtemp_dir, sizeof(w->qtemp_dir), "%s", job.qtemp_dir);
    memcpy(w->out_val, out_buf, 63u);
    w->out_val[63] = '\0';
    rtrim_buf(w->out_val);
    w->ok = (rc == 0 && w->qtemp_dir[0] != '\0');

    /* Verify QTEMP dir exists while job is alive */
    CHECK(file_exists(w->qtemp_dir) == 1, "worker %d: qtemp_dir missing while alive", w->tid);

    ibmi_job_free(&job);

    /* Verify deterministic teardown deleted private QTEMP dir */
    CHECK(file_exists(w->qtemp_dir) == 0,
          "worker %d: qtemp_dir '%s' leaked after ibmi_job_free()", w->tid, w->qtemp_dir);
    return NULL;
}

static void test_qtemp_local_concurrent(const char *include_dir, const char *cc_bin)
{
    char tmp_dir[] = "/tmp/ilerun_s23_qtemp_XXXXXX";
    char src_dir[512], lib_dir[512], lib_spec[544], src_path[640], err[256];
    IbmiJob build_job;
    IbmiBuildCtx bctx;
    IbmiBuildResult bres;
    QtempLocalWorker workers[4];
    pthread_t tids[4];
    int i, j;

    CHECK(mkdtemp(tmp_dir) != NULL, "mkdtemp local qtemp");
    snprintf(src_dir, sizeof(src_dir), "%s/src", tmp_dir);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib", tmp_dir);
    CHECK(mkdir(src_dir, 0700) == 0 && mkdir(lib_dir, 0700) == 0, "mkdir local qtemp");

    snprintf(src_path, sizeof(src_path), "%s/QTEMP23.pgm.sqlrpgle", src_dir);
    CHECK(write_text_file(src_path,
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp(*new);\n"
        "dcl-pi *n;\n"
        "  pTag char(12);\n"
        "  pOut char(64);\n"
        "end-pi;\n"
        "dcl-s gotTag char(12) inz('');\n"
        "dcl-s gotAmt packed(7:2) inz(0);\n"
        "exec sql set option commit = *none;\n"
        "exec sql create table qtemp/work23 (id integer, amt decimal(7, 2), tag char(12));\n"
        "exec sql insert into qtemp/work23 (id, amt, tag) values (1, 7.899, :pTag);\n"
        "exec sql update qtemp/work23 set amt = amt + 0.009 where id = 1;\n"
        "exec sql select amt, tag into :gotAmt, :gotTag from qtemp/work23 where id = 1;\n"
        "exec sql drop table qtemp/work23;\n"
        "pOut = %trim(gotTag) + '=' + %trim(%char(gotAmt));\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write QTEMP23.pgm.sqlrpgle");

    ibmi_job_init(&build_job);
    ibmi_job_set_curlib(&build_job, "S23LIB");
    snprintf(lib_spec, sizeof(lib_spec), "S23LIB=%s", lib_dir);
    CHECK(ibmi_job_add_lib(&build_job, lib_spec, err, sizeof(err)) == 0, "add_lib: %s", err);
    ibmi_build_ctx_init(&bctx, &build_job);
    bctx.src_root = src_dir;
    bctx.include_dir = include_dir;
    bctx.cc_path = cc_bin;
    CHECK(ibmi_build_exec_cl(&bctx,
                             "CRTSQLRPGI OBJ(S23LIB/QTEMP23) SRCSTMF('QTEMP23.pgm.sqlrpgle')",
                             &bres) == 0 && bres.rc == 0,
          "compile QTEMP23 failed: %s", bres.summary);
    ibmi_job_free(&build_job);

    memset(workers, 0, sizeof(workers));
    for (i = 0; i < 4; i++) {
        workers[i].tid = i;
        workers[i].lib_dir = lib_dir;
        CHECK(pthread_create(&tids[i], NULL, qtemp_local_thread, &workers[i]) == 0,
              "pthread_create worker %d", i);
    }
    for (i = 0; i < 4; i++) {
        (void)pthread_join(tids[i], NULL);
        char expect[64];
        snprintf(expect, sizeof(expect), "JOB%d-DATA=7.89", i);
        CHECK(workers[i].ok && strcmp(workers[i].out_val, expect) == 0,
              "worker %d: expected '%s', got '%s'", i, expect, workers[i].out_val);
    }
    for (i = 0; i < 4; i++) {
        for (j = i + 1; j < 4; j++) {
            CHECK(strcmp(workers[i].qtemp_dir, workers[j].qtemp_dir) != 0,
                  "workers %d and %d collided on QTEMP dir '%s'",
                  i, j, workers[i].qtemp_dir);
        }
    }

    rm_rf(tmp_dir, 0);
}

/* =========================================================================
 * 3. Per-Job Isolated QTEMP (Mock PostgreSQL Client)
 * ========================================================================= */
typedef struct {
    char log[64][512];
    size_t count;
    int saw_create_schema;
    int saw_drop_schema;
    int saw_rollback_before_drop;
    int saw_raw_qtemp_ddl;
    int saw_perjob_qtemp_tbl;
} MockQtempPg;

static void *mq_exec(void *ctx, const char *sql)
{
    MockQtempPg *m = (MockQtempPg *)ctx;
    if (m->count < 64u && sql != NULL) {
        snprintf(m->log[m->count++], sizeof(m->log[0]), "%s", sql);
    }
    if (sql != NULL && strstr(sql, "CREATE SCHEMA IF NOT EXISTS \"qtemp_") != NULL) {
        m->saw_create_schema++;
    }
    if (sql != NULL && strcmp(sql, "ROLLBACK") == 0 && m->saw_drop_schema == 0) {
        m->saw_rollback_before_drop++;
    }
    if (sql != NULL && strstr(sql, "\"qtemp\".") != NULL) {
        m->saw_raw_qtemp_ddl++;
    }
    if (sql != NULL && strstr(sql, "\"qtemp_") != NULL
            && strstr(sql, "CREATE TABLE") != NULL) {
        m->saw_perjob_qtemp_tbl++;
    }
    if (sql != NULL && strstr(sql, "DROP SCHEMA IF EXISTS \"qtemp_") != NULL
            && strstr(sql, "CASCADE") != NULL) {
        m->saw_drop_schema++;
    }
    return (void *)1;
}

static void *mq_exec_params(void *ctx, const char *sql, int n_params,
                            const char *const *vals)
{
    (void)n_params;
    (void)vals;
    return mq_exec(ctx, sql);
}

static int mq_status(void *ctx, const void *res) { (void)ctx; (void)res; return 1; }
static int mq_ntuples(void *ctx, const void *res) { (void)ctx; (void)res; return 0; }
static const char *mq_getvalue(void *ctx, const void *res, int r, int c)
{ (void)ctx; (void)res; (void)r; (void)c; return ""; }
static void mq_clear(void *ctx, void *res) { (void)ctx; (void)res; }

static void test_qtemp_pg_mock(void)
{
    IbmiPgMockOps ops;
    MockQtempPg mA, mB;
    IbmiPgClient *pgA = NULL, *pgB = NULL;
    IbmiJob jobA, jobB;
    char err[256];
    const char *sA, *sB;

    memset(&ops, 0, sizeof(ops));
    ops.exec = mq_exec;
    ops.exec_params = mq_exec_params;
    ops.result_status = mq_status;
    ops.ntuples = mq_ntuples;
    ops.getvalue = mq_getvalue;
    ops.clear = mq_clear;

    memset(&mA, 0, sizeof(mA));
    memset(&mB, 0, sizeof(mB));
    CHECK(ibmi_pg_client_create_mock(&ops, &mA, &pgA, err, sizeof(err)) == 0, "mock pgA");
    CHECK(ibmi_pg_client_create_mock(&ops, &mB, &pgB, err, sizeof(err)) == 0, "mock pgB");

    ibmi_job_init(&jobA);
    ibmi_job_init(&jobB);
    ibmi_job_set_pg(&jobA, pgA, "app");
    ibmi_job_set_pg(&jobB, pgB, "app");

    sA = ibmi_job_ensure_qtemp_pg(&jobA, err, sizeof(err));
    sB = ibmi_job_ensure_qtemp_pg(&jobB, err, sizeof(err));
    CHECK(sA != NULL && sB != NULL, "ensure_qtemp_pg returned non-NULL");
    CHECK(strncmp(sA, "qtemp_", 6u) == 0 && strncmp(sB, "qtemp_", 6u) == 0,
          "expected qtemp_ prefix: A='%s' B='%s'", sA ? sA : "", sB ? sB : "");
    CHECK(strcmp(sA, sB) != 0,
          "Job A and Job B must get distinct PG QTEMP schemas: '%s' vs '%s'", sA, sB);
    CHECK(mA.saw_create_schema == 1 && mB.saw_create_schema == 1,
          "expected 1 CREATE SCHEMA each, got A=%d B=%d",
          mA.saw_create_schema, mB.saw_create_schema);

    /* Second call is idempotent (no duplicate CREATE SCHEMA) */
    CHECK(strcmp(ibmi_job_ensure_qtemp_pg(&jobA, err, sizeof(err)), sA) == 0
              && mA.saw_create_schema == 1,
          "ensure_qtemp_pg must be idempotent");
    CHECK(strlen(sA) == 22u && strlen(sB) == 22u,
          "expected 64-bit CSPRNG qtemp_<16hex> schema names, got '%s' / '%s'",
          sA, sB);

    /* CL CRTPF FILE(QTEMP/CLW1) and RUNSQL CREATE TABLE QTEMP/SQLW1 on PG
     * must route strictly into Job A's per-job qtemp_<16hex> schema, never
     * into the global "qtemp" schema. */
    {
        IbmiBuildCtx bctx;
        IbmiBuildResult bres;
        memset(&bctx, 0, sizeof(bctx));
        bctx.job = &jobA;
        memset(&bres, 0, sizeof(bres));
        CHECK(ibmi_build_exec_cl(&bctx, "CRTPF FILE(QTEMP/CLW1) RCDLEN(40)",
                                 &bres) == 0 && bres.rc == 0,
              "PG CL CRTPF QTEMP/CLW1 failed: %s", bres.summary);
        memset(&bres, 0, sizeof(bres));
        CHECK(ibmi_build_exec_cl(&bctx,
                                 "RUNSQL SQL('CREATE TABLE QTEMP/SQLW1 (ID INT)') COMMIT(*NONE)",
                                 &bres) == 0 && bres.rc == 0,
              "PG CL RUNSQL QTEMP/SQLW1 failed: %s", bres.summary);
        CHECK(mA.saw_raw_qtemp_ddl == 0,
              "CL QTEMP commands must NEVER target shared \"qtemp\" schema");
        CHECK(mA.saw_perjob_qtemp_tbl >= 2,
              "expected >=2 per-job qtemp_ CREATE TABLEs, got %d",
              mA.saw_perjob_qtemp_tbl);
    }

    /* Simulate active/aborted transaction on Job B before teardown:
     * job_cleanup_qtemp_pg() MUST emit ROLLBACK before DROP SCHEMA ... CASCADE. */
    CHECK(ibmi_pg_exec_simple(pgB, "BEGIN", err, sizeof(err)) == 0,
          "pgB BEGIN failed: %s", err);

    ibmi_job_free(&jobA);
    ibmi_job_free(&jobB);
    CHECK(mA.saw_drop_schema == 1 && mB.saw_drop_schema == 1,
          "expected DROP SCHEMA ... CASCADE on teardown, got A=%d B=%d",
          mA.saw_drop_schema, mB.saw_drop_schema);
    CHECK(mB.saw_rollback_before_drop >= 1,
          "expected ROLLBACK before DROP SCHEMA when PG client is in transaction");

    ibmi_pg_disconnect(pgA);
    ibmi_pg_disconnect(pgB);

    /* Local CL CRTPF FILE(QTEMP/...) & RUNSQL CREATE TABLE QTEMP/... on a fresh
     * job must lazily create QTEMP (no CPF9810) and remove it on job_free. */
    {
        char tmp_dir[] = "/tmp/s23_cl_qtemp_XXXXXX";
        char lib_spec[544];
        char qdir_saved[512];
        IbmiJob ljob;
        IbmiBuildCtx bctx;
        IbmiBuildResult bres;
        struct stat st;

        CHECK(mkdtemp(tmp_dir) != NULL, "mkdtemp for local CL QTEMP");
        ibmi_job_init(&ljob);
        ibmi_job_set_curlib(&ljob, "CLTEST");
        snprintf(lib_spec, sizeof(lib_spec), "CLTEST=%s", tmp_dir);
        CHECK(ibmi_job_add_lib(&ljob, lib_spec, err, sizeof(err)) == 0,
              "add CLTEST lib");
        memset(&bctx, 0, sizeof(bctx));
        bctx.job = &ljob;
        memset(&bres, 0, sizeof(bres));
        CHECK(ibmi_build_exec_cl(&bctx, "CRTPF FILE(QTEMP/CLW2) RCDLEN(32)",
                                 &bres) == 0 && bres.rc == 0,
              "local CL CRTPF QTEMP/CLW2 failed: %s", bres.summary);
        memset(&bres, 0, sizeof(bres));
        CHECK(ibmi_build_exec_cl(&bctx,
                                 "RUNSQL SQL('CREATE TABLE QTEMP/SQLW2 (ID INT)') COMMIT(*NONE)",
                                 &bres) == 0 && bres.rc == 0,
              "local CL RUNSQL QTEMP/SQLW2 failed: %s", bres.summary);
        snprintf(qdir_saved, sizeof(qdir_saved), "%s", ljob.qtemp_dir);
        CHECK(strncmp(qdir_saved, "/tmp/ilerun_qtemp_", 18u) == 0,
              "expected /tmp/ilerun_qtemp_* dir, got '%s'", qdir_saved);
        {
            char p1[600], p2[600];
            snprintf(p1, sizeof(p1), "%s/CLW2", qdir_saved);
            snprintf(p2, sizeof(p2), "%s/SQLW2", qdir_saved);
            CHECK(stat(p1, &st) == 0 && stat(p2, &st) == 0,
                  "expected CLW2 and SQLW2 inside per-job QTEMP dir");
        }
        ibmi_job_free(&ljob);
        CHECK(stat(qdir_saved, &st) != 0,
              "local CL QTEMP dir '%s' must be removed on ibmi_job_free()",
              qdir_saved);
        rm_rf(tmp_dir, 0);
    }
}

/* =========================================================================
 * 4. Side-by-Side PUB400 SQL24OR Differential Oracle (ppcrun == ibmic)
 * ========================================================================= */
static int find_s24_savf(char *out, size_t cap)
{
    const char *env = getenv("IBMI_CORPUS_DIR");
    if (env != NULL && env[0] != '\0') {
        snprintf(out, cap, "%s/objects/step23/ROBKRAUDYB_S24_ORACLE.savf", env);
        if (file_exists(out)) return 0;
    }
    snprintf(out, cap, "../objects/step23/ROBKRAUDYB_S24_ORACLE.savf");
    if (file_exists(out)) return 0;
    return -1;
}

static void test_sql24_oracle_local_and_ppcrun(const char *ibmic_bin,
                                               const char *ppcrun_bin,
                                               const char *include_dir,
                                               const char *cc_bin)
{
    static const char *const kExpected = "1.23|-1.23|4.55|9.99";
    char tmp_dir[] = "/tmp/ilerun_s24_oracle_XXXXXX";
    char lib_dir[512], lib_spec[544], so_path[640], err[512];
    char sql_buf[2048];
    FILE *fp;
    size_t nread, stmts_run = 0u;
    IbmiJob job;
    char pout[97];
    IbmiCallArg arg;

    CHECK(mkdtemp(tmp_dir) != NULL, "mkdtemp s24 oracle");
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib", tmp_dir);
    CHECK(mkdir(lib_dir, 0700) == 0, "mkdir s24 lib");

    /* 4A. Create S24T from tests/step23/S24T.sql */
    fp = fopen("tests/step23/S24T.sql", "rb");
    CHECK(fp != NULL, "open tests/step23/S24T.sql");
    if (fp != NULL) {
        nread = fread(sql_buf, 1u, sizeof(sql_buf) - 1u, fp);
        sql_buf[nread] = '\0';
        fclose(fp);
        CHECK(ibmi_sql_exec_script(lib_dir, sql_buf, &stmts_run, err, sizeof(err)) == 0,
              "create local S24T failed: %s", err);
    }

    /* 4B. Compile tests/step23/SQL24OR.pgm.sqlrpgle with ibmic */
    snprintf(so_path, sizeof(so_path), "%s/SQL24OR.pgm.so", lib_dir);
    {
        char *argv[] = {
            (char *)ibmic_bin,
            "tests/step23/SQL24OR.pgm.sqlrpgle",
            "--include-dir", (char *)include_dir,
            "--cc", (char *)cc_bin,
            "-o", so_path,
            NULL
        };
        CHECK(run_argv_quiet(argv) == 0, "ibmic compile SQL24OR.pgm.sqlrpgle failed");
    }

    /* 4C. Execute native Linux SQL24OR.pgm.so on local IbmiStore */
    ibmi_job_init(&job);
    ibmi_job_set_curlib(&job, "S24LIB");
    snprintf(lib_spec, sizeof(lib_spec), "S24LIB=%s", lib_dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add_lib s24");
    memset(pout, ' ', 96u);
    pout[96] = '\0';
    arg = (IbmiCallArg){ pout, 96u, IBMI_ARG_OUT };
    CHECK(ibmi_job_call_native(&job, "S24LIB", "SQL24OR", &arg, 1u, err, sizeof(err)) == 0,
          "ibmic SQL24OR local call failed: %s", err);
    rtrim_buf(pout);
    CHECK(strcmp(pout, kExpected) == 0,
          "ibmic (local) SQL24OR parity: expected '%s', got '%s'", kExpected, pout);
    ibmi_job_free(&job);

    /* 4D. Side-by-side real PUB400 *PGM binary on ppcrun (when corpus mounted) */
    {
        char savf_path[PATH_MAX];
        if (ppcrun_bin != NULL && ppcrun_bin[0] != '\0'
                && find_s24_savf(savf_path, sizeof(savf_path)) == 0) {
            char ppc_dir[512], trace_path[640], svc_path[640];
            char lib_opt[PATH_MAX + 32], file_opt[640];
            char hex96[193];
            size_t k;
            snprintf(ppc_dir, sizeof(ppc_dir), "%s/ppc", tmp_dir);
            CHECK(mkdir(ppc_dir, 0700) == 0, "mkdir s24 ppc");
            CHECK(ibmi_sql_exec_script(ppc_dir, sql_buf, &stmts_run, err, sizeof(err)) == 0,
                  "create ppc S24T failed: %s", err);
            for (k = 0u; k < 96u; k++) {
                hex96[k * 2u] = '4';
                hex96[k * 2u + 1u] = '0';
            }
            hex96[192] = '\0';
            snprintf(lib_opt, sizeof(lib_opt), "ROBKRAUDYB=%s", savf_path);
            snprintf(file_opt, sizeof(file_opt), "S24T=%s/S24T:update", ppc_dir);
            snprintf(trace_path, sizeof(trace_path), "%s/s24_trace.json", tmp_dir);
            snprintf(svc_path, sizeof(svc_path), "%s/s24_svc.jsonl", tmp_dir);
            {
                char *argv[] = {
                    (char *)ppcrun_bin,
                    "--lib", lib_opt,
                    "--pgm", "ROBKRAUDYB/SQL24OR",
                    "--file", file_opt,
                    "--pep-arg", hex96,
                    "--trace", trace_path,
                    "--service-log", svc_path,
                    NULL
                };
                CHECK(run_argv_quiet(argv) == 0, "ppcrun real PUB400 SQL24OR failed");
            }
            /* Assert exact EBCDIC hex of "1.23|-1.23|4.55|9.99" written to PEP arg 0 */
            {
                FILE *tfp = fopen(trace_path, "rb");
                int found_exact = 0;
                if (tfp != NULL) {
                    char *buf = NULL;
                    long sz;
                    if (fseek(tfp, 0, SEEK_END) == 0 && (sz = ftell(tfp)) > 0
                            && fseek(tfp, 0, SEEK_SET) == 0) {
                        buf = (char *)malloc((size_t)sz + 1u);
                        if (buf != NULL) {
                            size_t nr = fread(buf, 1u, (size_t)sz, tfp);
                            buf[nr] = '\0';
                            found_exact = (strstr(buf, "\"0x0000000000300280\"") != NULL
                                           && strstr(buf, "f14bf2f3bb60f14bf2f3bbf44bf5f5bbf94bf9f9") != NULL);
                            free(buf);
                        }
                    }
                    fclose(tfp);
                }
                CHECK(found_exact == 1,
                      "ppcrun PUB400 SQL24OR must match ibmic ('1.23|-1.23|4.55|9.99')");
            }
        } else {
            printf("  [skip: external PUB400 ppcrun oracle (step23 SQL24OR); set IBMI_CORPUS_DIR]\n");
        }
    }

    rm_rf(tmp_dir, 0);
}

/* =========================================================================
 * 5. Mode B (--pg-conninfo): Live PostgreSQL 18 SQL24OR + QTEMP Isolation
 * ========================================================================= */
static void test_live_pg18(const char *pg_conninfo, const char *ibmic_bin,
                           const char *include_dir, const char *cc_bin)
{
    static const char *const kExpected = "1.23|-1.23|4.55|9.99";
    IbmiPgClient *pgA = NULL, *pgB = NULL;
    IbmiJob jobA, jobB;
    char tmp_dir[] = "/tmp/ilerun_s23_pg_XXXXXX";
    char lib_dir[512], lib_spec[544], so_path[640], err[512];
    char sql_buf[2048];
    FILE *fp;
    size_t nread, stmts_run = 0u;
    char pout[97];
    IbmiCallArg arg;
    char schema_a[IBMI_PG_MAX_IDENT], schema_b[IBMI_PG_MAX_IDENT];

    CHECK(mkdtemp(tmp_dir) != NULL, "mkdtemp live pg");
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib", tmp_dir);
    CHECK(mkdir(lib_dir, 0700) == 0, "mkdir live pg lib");

    CHECK(ibmi_pg_connect(pg_conninfo, &pgA, err, sizeof(err)) == 0,
          "live PG connect A failed: %s", err);
    CHECK(ibmi_pg_connect(pg_conninfo, &pgB, err, sizeof(err)) == 0,
          "live PG connect B failed: %s", err);
    if (pgA == NULL || pgB == NULL) {
        ibmi_pg_disconnect(pgA);
        ibmi_pg_disconnect(pgB);
        rm_rf(tmp_dir, 0);
        return;
    }

    /* 5A. Compile SQL24OR.pgm.sqlrpgle & run against live PG 18 (schema=company) */
    snprintf(so_path, sizeof(so_path), "%s/SQL24OR.pgm.so", lib_dir);
    {
        char *argv[] = {
            (char *)ibmic_bin,
            "tests/step23/SQL24OR.pgm.sqlrpgle",
            "--include-dir", (char *)include_dir,
            "--cc", (char *)cc_bin,
            "-o", so_path,
            NULL
        };
        CHECK(run_argv_quiet(argv) == 0, "ibmic compile SQL24OR for live PG");
    }

    (void)ibmi_pg_drop_table(pgA, "company", "s24t", 1, err, sizeof(err));
    fp = fopen("tests/step23/S24T.sql", "rb");
    CHECK(fp != NULL, "open S24T.sql for live PG");
    if (fp != NULL) {
        nread = fread(sql_buf, 1u, sizeof(sql_buf) - 1u, fp);
        sql_buf[nread] = '\0';
        fclose(fp);
        CHECK(ibmi_sql_exec_script_pg(pgA, "company", sql_buf, &stmts_run,
                                      err, sizeof(err)) == 0,
              "create PG company.s24t failed: %s", err);
    }

    ibmi_job_init(&jobA);
    ibmi_job_set_pg(&jobA, pgA, "company");
    snprintf(lib_spec, sizeof(lib_spec), "COMPANY=%s", lib_dir);
    CHECK(ibmi_job_add_lib(&jobA, lib_spec, err, sizeof(err)) == 0, "add_lib pg");
    memset(pout, ' ', 96u);
    pout[96] = '\0';
    arg = (IbmiCallArg){ pout, 96u, IBMI_ARG_OUT };
    CHECK(ibmi_job_call_native(&jobA, "COMPANY", "SQL24OR", &arg, 1u, err, sizeof(err)) == 0,
          "live PG SQL24OR call failed: %s", err);
    rtrim_buf(pout);
    CHECK(strcmp(pout, kExpected) == 0,
          "live PG 18 SQL24OR parity: expected '%s', got '%s'", kExpected, pout);

    /* Assert exact rows stored in live PG 18 company.s24t */
    {
        IbmiPgQueryResult qr;
        memset(&qr, 0, sizeof(qr));
        CHECK(ibmi_pg_query(pgA,
                            "SELECT id, amt, code FROM \"company\".\"s24t\" ORDER BY id",
                            NULL, 0u, &qr, err, sizeof(err)) == 0,
              "select PG s24t rows failed: %s", err);
        CHECK(qr.row_count == 3u && qr.col_count == 3u,
              "expected 3 rows in PG s24t, got %zu", qr.row_count);
        if (qr.row_count == 3u && qr.col_count == 3u) {
            CHECK(strcmp(qr.rows[0][1], "1.23") == 0 && strcmp(qr.rows[0][2], "ABC") == 0,
                  "row 1 expected (1.23, 'ABC'), got (%s, '%s')", qr.rows[0][1], qr.rows[0][2]);
            CHECK(strcmp(qr.rows[1][1], "9.99") == 0 && strcmp(qr.rows[1][2], "DEF") == 0,
                  "row 2 expected (9.99, 'DEF'), got (%s, '%s')", qr.rows[1][1], qr.rows[1][2]);
            CHECK(strcmp(qr.rows[2][1], "4.55") == 0 && strcmp(qr.rows[2][2], "GHI") == 0,
                  "row 3 expected (4.55, 'GHI'), got (%s, '%s')", qr.rows[2][1], qr.rows[2][2]);
        }
        ibmi_pg_query_result_free(&qr);
    }
    (void)ibmi_pg_drop_table(pgA, "company", "s24t", 1, err, sizeof(err));
    ibmi_job_free(&jobA);

    /* 5B. Two simultaneous live-PG IbmiJobs using QTEMP/WORK23 with ZERO cross-talk */
    {
        IbmiRpgSql sqlA, sqlB;
        char valA[32], valB[32];
        IbmiRpgSqlVal outA, outB;
        int64_t amtA = 0, amtB = 0;
        IbmiRpgSqlVal outAmtA, outAmtB;

        ibmi_job_init(&jobA);
        ibmi_job_init(&jobB);
        ibmi_job_set_pg(&jobA, pgA, "company");
        ibmi_job_set_pg(&jobB, pgB, "company");
        ibmi_rt_sql_init(&sqlA, &jobA);
        ibmi_rt_sql_init(&sqlB, &jobB);

        CHECK(ibmi_rt_sql_exec(&sqlA,
                               "CREATE TABLE QTEMP/WORK23 (ID INTEGER, AMT DECIMAL(7, 2), TAG CHAR(12))",
                               NULL, 0u) == 0,
              "Job A CREATE TABLE QTEMP/WORK23 failed: %s", sqlA.last_err);
        CHECK(ibmi_rt_sql_exec(&sqlB,
                               "CREATE TABLE QTEMP/WORK23 (ID INTEGER, AMT DECIMAL(7, 2), TAG CHAR(12))",
                               NULL, 0u) == 0,
              "Job B CREATE TABLE QTEMP/WORK23 failed: %s", sqlB.last_err);

        snprintf(schema_a, sizeof(schema_a), "%s", jobA.qtemp_pg_schema);
        snprintf(schema_b, sizeof(schema_b), "%s", jobB.qtemp_pg_schema);
        CHECK(schema_a[0] != '\0' && schema_b[0] != '\0'
                  && strcmp(schema_a, schema_b) != 0,
              "live PG Job A & Job B must have distinct qtemp schemas: '%s' vs '%s'",
              schema_a, schema_b);

        CHECK(ibmi_rt_sql_exec(&sqlA,
                               "INSERT INTO QTEMP/WORK23 (ID, AMT, TAG) VALUES (1, 11.119, 'ALPHA   ')",
                               NULL, 0u) == 0,
              "Job A INSERT QTEMP failed: %s", sqlA.last_err);
        CHECK(ibmi_rt_sql_exec(&sqlB,
                               "INSERT INTO QTEMP/WORK23 (ID, AMT, TAG) VALUES (1, 22.229, 'BETA    ')",
                               NULL, 0u) == 0,
              "Job B INSERT QTEMP failed: %s", sqlB.last_err);

        memset(valA, 0, sizeof(valA));
        memset(valB, 0, sizeof(valB));
        ibmi_rt_sqlval_out_dec(&outAmtA, &amtA, 2u);
        ibmi_rt_sqlval_out_str(&outA, valA, sizeof(valA));
        {
            IbmiRpgSqlVal outsA[2] = { outAmtA, outA };
            CHECK(ibmi_rt_sql_select_into(&sqlA,
                                          "SELECT AMT, TAG FROM QTEMP/WORK23 WHERE TAG = 'ALPHA'",
                                          NULL, 0u, outsA, 2u) == 0,
                  "Job A SELECT QTEMP failed: %s", sqlA.last_err);
        }
        ibmi_rt_sqlval_out_dec(&outAmtB, &amtB, 2u);
        ibmi_rt_sqlval_out_str(&outB, valB, sizeof(valB));
        {
            IbmiRpgSqlVal outsB[2] = { outAmtB, outB };
            CHECK(ibmi_rt_sql_select_into(&sqlB,
                                          "SELECT AMT, TAG FROM QTEMP/WORK23 WHERE TAG = 'BETA    '",
                                          NULL, 0u, outsB, 2u) == 0,
                  "Job B SELECT QTEMP failed: %s", sqlB.last_err);
        }
        CHECK(amtA == 1111 && strcmp(valA, "ALPHA") == 0,
              "Job A QTEMP isolation mismatch: amt=%lld tag='%s'", (long long)amtA, valA);
        CHECK(amtB == 2222 && strcmp(valB, "BETA") == 0,
              "Job B QTEMP isolation mismatch: amt=%lld tag='%s'", (long long)amtB, valB);

        ibmi_rt_sql_free(&sqlA);
        ibmi_rt_sql_free(&sqlB);
        ibmi_job_free(&jobA);
        ibmi_job_free(&jobB);

        /* Verify BOTH per-job QTEMP schemas were deterministically dropped */
        {
            IbmiPgQueryResult qr;
            const char *p[2] = { schema_a, schema_b };
            memset(&qr, 0, sizeof(qr));
            CHECK(ibmi_pg_query(pgA,
                                "SELECT nspname FROM pg_namespace WHERE nspname = $1 OR nspname = $2",
                                p, 2u, &qr, err, sizeof(err)) == 0,
                  "pg_namespace cleanup check failed: %s", err);
            CHECK(qr.row_count == 0u,
                  "expected 0 lingering QTEMP schemas after ibmi_job_free(), found %zu",
                  qr.row_count);
            ibmi_pg_query_result_free(&qr);
        }
    }

    ibmi_pg_disconnect(pgA);
    ibmi_pg_disconnect(pgB);
    rm_rf(tmp_dir, 0);
}

static void test_buffered_rla_and_cmtctl(void)
{
    char tmp_dir[] = "/tmp/s23_buf_XXXXXX";
    char store_path[512];
    char lib_spec[560];
    char err[256];
    IbmiStoreLayout layout;
    IbmiJob job;
    IbmiStoreHandle *h = NULL;
    uint8_t rec[12], out[12];
    uint8_t key[4];
    uint64_t ord = 0u;

    CHECK(mkdtemp(tmp_dir) != NULL, "mkdtemp for buffered RLA test");
    snprintf(store_path, sizeof(store_path), "%s/BUF1", tmp_dir);

    memset(&layout, 0, sizeof(layout));
    snprintf(layout.name, sizeof(layout.name), "BUF1");
    snprintf(layout.format, sizeof(layout.format), "BUF1R");
    memset(layout.dds_sha256, '0', 64u);
    layout.dds_sha256[64] = '\0';
    snprintf(layout.provenance, sizeof(layout.provenance), "dds-derived-provisional");
    layout.unique = 1;
    layout.field_count = 2u;
    snprintf(layout.fields[0].name, sizeof(layout.fields[0].name), "ID");
    layout.fields[0].type = IBMI_FIELD_PACKED;
    layout.fields[0].digits = 7u;
    layout.fields[0].decimals = 0u;
    layout.fields[0].length = 4u;
    layout.fields[0].offset = 0u;
    snprintf(layout.fields[1].name, sizeof(layout.fields[1].name), "TAG");
    layout.fields[1].type = IBMI_FIELD_CHAR;
    layout.fields[1].length = 8u;
    layout.fields[1].offset = 4u;
    layout.record_length = 12u;
    layout.key_count = 1u;
    layout.keys[0].field_index = 0u;

    CHECK(ibmi_store_create(&layout, store_path, err, sizeof(err)) == 0,
          "create BUF1 store: %s", err);

    ibmi_job_init(&job);
    ibmi_job_set_curlib(&job, "BUFLIB");
    snprintf(lib_spec, sizeof(lib_spec), "BUFLIB=%s", tmp_dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0,
          "add BUFLIB: %s", err);

    /* 1. Buffered WRITE + same-key in-place UPDATE + duplicate-key rejection + close durability */
    CHECK(ibmi_job_open_file(&job, "BUFLIB", "BUF1", IBMI_STORE_UPDATE,
                             &h, err, sizeof(err)) == 0,
          "open BUF1 update: %s", err);
    /* Row 1: ID=1, TAG="INIT    " */
    rec[0] = 0x00; rec[1] = 0x00; rec[2] = 0x00; rec[3] = 0x1F;
    memcpy(rec + 4, "INIT    ", 8u);
    CHECK(ibmi_store_h_write(h, rec, sizeof(rec), &ord) == IBMI_STORE_OK,
          "buffered WRITE row 1");
    /* Duplicate key immediately rejected even while buffered */
    CHECK(ibmi_store_h_write(h, rec, sizeof(rec), &ord) == IBMI_STORE_DUPLICATE_KEY,
          "buffered duplicate WRITE must fail immediately");
    /* Same-key in-place UPDATE */
    memcpy(key, rec, 4u);
    CHECK(ibmi_store_h_chain(h, key, sizeof(key), out, sizeof(out), &ord) == IBMI_STORE_OK,
          "CHAIN row 1");
    memcpy(rec + 4, "UPDATED ", 8u);
    CHECK(ibmi_store_h_update(h, rec, sizeof(rec)) == IBMI_STORE_OK,
          "buffered same-key UPDATE row 1");
    /* Close flushes atomically */
    CHECK(ibmi_job_close_file(&job, h) == 0, "close BUF1");
    h = NULL;

    /* Reopen and verify durable update */
    CHECK(ibmi_job_open_file(&job, "BUFLIB", "BUF1", IBMI_STORE_UPDATE,
                             &h, err, sizeof(err)) == 0,
          "reopen BUF1: %s", err);
    memset(out, 0, sizeof(out));
    CHECK(ibmi_store_h_chain(h, key, sizeof(key), out, sizeof(out), &ord) == IBMI_STORE_OK
              && memcmp(out + 4, "UPDATED ", 8u) == 0,
          "reopened BUF1 must contain durably flushed UPDATED row");

    /* 2. STRCMTCTL + buffered mutation + ROLBK discards dirty writes cleanly */
    CHECK(ibmi_job_strcmtctl(&job, IBMI_CMT_LCKLVL_CHG, IBMI_CMT_SCOPE_JOB,
                             err, sizeof(err)) == 0,
          "STRCMTCTL failed: %s", err);
    memcpy(rec + 4, "ROLLED  ", 8u);
    CHECK(ibmi_store_h_update(h, rec, sizeof(rec)) == IBMI_STORE_OK,
          "buffered UPDATE inside tx");
    CHECK(ibmi_job_rolbk(&job, err, sizeof(err)) == 0,
          "ROLBK failed: %s", err);
    memset(out, 0, sizeof(out));
    CHECK(ibmi_store_h_chain(h, key, sizeof(key), out, sizeof(out), &ord) == IBMI_STORE_OK
              && memcmp(out + 4, "UPDATED ", 8u) == 0,
          "after ROLBK, row 1 must revert to UPDATED (got %.8s)", (char *)(out + 4));

    /* 3. Buffered mutation + COMMIT flushes atomically and survives later ROLBK */
    memcpy(rec + 4, "COMMITTD", 8u);
    CHECK(ibmi_store_h_update(h, rec, sizeof(rec)) == IBMI_STORE_OK,
          "buffered UPDATE before COMMIT");
    CHECK(ibmi_job_commit(&job, err, sizeof(err)) == 0,
          "COMMIT failed: %s", err);
    CHECK(ibmi_store_h_chain(h, key, sizeof(key), out, sizeof(out), &ord) == IBMI_STORE_OK,
          "CHAIN after COMMIT");
    memcpy(rec + 4, "UNCOMMTD", 8u);
    CHECK(ibmi_store_h_update(h, rec, sizeof(rec)) == IBMI_STORE_OK,
          "buffered UPDATE after COMMIT");
    CHECK(ibmi_job_rolbk(&job, err, sizeof(err)) == 0,
          "second ROLBK failed: %s", err);
    memset(out, 0, sizeof(out));
    CHECK(ibmi_store_h_chain(h, key, sizeof(key), out, sizeof(out), &ord) == IBMI_STORE_OK
              && memcmp(out + 4, "COMMITTD", 8u) == 0,
          "after second ROLBK, row 1 must stay COMMITTD (got %.8s)", (char *)(out + 4));

    CHECK(ibmi_job_endcmtctl(&job, err, sizeof(err)) == 0,
          "ENDCMTCTL failed: %s", err);
    ibmi_job_free(&job);
    rm_rf(tmp_dir, 0);
}

int main(int argc, char **argv)
{
    const char *ibmic_bin = "build/ibmic";
    const char *ppcrun_bin = "build/ppcrun";
    const char *include_dir = "include";
    const char *cc_bin = "cc";
    const char *pg_conninfo = NULL;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            ibmic_bin = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            ppcrun_bin = argv[++i];
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            include_dir = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        } else if (strcmp(argv[i], "--pg-conninfo") == 0 && i + 1 < argc) {
            pg_conninfo = argv[++i];
        }
    }

    if (pg_conninfo != NULL && pg_conninfo[0] != '\0') {
        test_live_pg18(pg_conninfo, ibmic_bin, include_dir, cc_bin);
        printf("step23_test (mode=live-pg): %d passed, %d failed\n", g_pass, g_fail);
        return g_fail == 0 ? 0 : 1;
    }

    test_sql_translator_unit();
    test_qtemp_local_concurrent(include_dir, cc_bin);
    test_qtemp_pg_mock();
    test_buffered_rla_and_cmtctl();
    test_sql24_oracle_local_and_ppcrun(ibmic_bin, ppcrun_bin, include_dir, cc_bin);

    printf("step23_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
