/* Step 4 Verification Suite:
 *   PostgreSQL Typed-Column Dual Projection, ICU EBCDIC-37 Collation,
 *   DB2->PG SQL Pushdown Translator, Direct HTTP/JSON RPC Ingress &
 *   Live Loopback TCP HTTP/1.1 Server Integration Tests.
 *
 * Links ONLY against build/libibmi.a + -ldl (ZERO PowerPC-AS headers or
 * symbols).
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_rpc.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"
#include "ppc_json.h"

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

static int file_exists(const char *path)
{
    struct stat st;
    return path != NULL && stat(path, &st) == 0 && S_ISREG(st.st_mode);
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

static int write_text_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t len = strlen(text);
    if (fp == NULL) {
        return -1;
    }
    if (len > 0u && fwrite(text, 1u, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int read_small_file(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    size_t n;
    if (fp == NULL || cap < 2u) {
        return -1;
    }
    n = fread(buf, 1u, cap - 1u, fp);
    fclose(fp);
    buf[n] = '\0';
    return 0;
}

static const char *strcasestr_local(const char *hay, const char *needle)
{
    size_t nlen;
    if (hay == NULL || needle == NULL) {
        return NULL;
    }
    nlen = strlen(needle);
    if (nlen == 0u) {
        return hay;
    }
    for (; *hay != '\0'; hay++) {
        size_t i = 0u;
        while (i < nlen
               && tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return hay;
        }
    }
    return NULL;
}

static size_t count_substr_ci(const char *hay, const char *needle)
{
    size_t count = 0u;
    size_t nlen;
    const char *p = hay;
    if (hay == NULL || needle == NULL) {
        return 0u;
    }
    nlen = strlen(needle);
    if (nlen == 0u) {
        return 0u;
    }
    while ((p = strcasestr_local(p, needle)) != NULL) {
        count++;
        p += nlen;
    }
    return count;
}

static int init_job_and_ctx(IbmiJob *job, IbmiBuildCtx *ctx,
                            const char *lib_dir, const char *lib_name,
                            const char *src_root, const char *inc_dir,
                            const char *cc_bin)
{
    char spec[640], err[256];
    ibmi_job_init(job);
    if (mkdir(lib_dir, 0755) != 0 && errno != EEXIST) {
        ibmi_job_free(job);
        return -1;
    }
    snprintf(spec, sizeof(spec), "%s=%s", lib_name, lib_dir);
    if (ibmi_job_add_lib(job, spec, err, sizeof(err)) != 0) {
        ibmi_job_free(job);
        return -1;
    }
    ibmi_job_set_curlib(job, lib_name);
    ibmi_job_set_user(job, "STEP4USR");
    ibmi_job_set_timestamp(job, "2026-11-25-12.00.00.000000");

    ibmi_build_ctx_init(ctx, job);
    ctx->src_root = src_root;
    ctx->include_dir = inc_dir;
    ctx->cc_path = (cc_bin != NULL && cc_bin[0] != '\0') ? cc_bin : NULL;
    return 0;
}

/* Locate a character's position inside an ICU collation rules string.
 * Supports both literal characters (e.g. "< a", "< ' '", "< 'a'") and
 * Unicode escapes (e.g. "\\u0020", "\\u0061", "\\u0041", "\\u0031"). */
static const char *find_icu_rule_char(const char *rules, char ch)
{
    char esc_lo[16];
    char esc_hi[16];
    char q_pat[8];
    char bare_pat[8];
    const char *p;

    snprintf(esc_lo, sizeof(esc_lo), "\\u%04x", (unsigned)(unsigned char)ch);
    snprintf(esc_hi, sizeof(esc_hi), "\\u%04X", (unsigned)(unsigned char)ch);
    snprintf(q_pat, sizeof(q_pat), "'%c'", ch);
    snprintf(bare_pat, sizeof(bare_pat), "<%c", ch);

    p = strstr(rules, esc_lo);
    if (p != NULL) {
        return p;
    }
    p = strstr(rules, esc_hi);
    if (p != NULL) {
        return p;
    }
    p = strstr(rules, q_pat);
    if (p != NULL) {
        return p;
    }
    p = strstr(rules, bare_pat);
    if (p != NULL) {
        return p;
    }
    {
        char spaced_pat[8];
        snprintf(spaced_pat, sizeof(spaced_pat), "< %c", ch);
        p = strstr(rules, spaced_pat);
        if (p != NULL) {
            return p;
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Test 1: PG Dual-Projection DDL, ICU Collation & SQL Translator     */
/* ------------------------------------------------------------------ */

static int test_pg_dual_projection_and_translator(const char *repo_root,
                                                  const char *tmp_root)
{
    char savf_path[512];
    char csys_dir[512];
    char tbl_dir[640];
    char err[256];
    char sql[16384];
    IbmiRestoreReport rep;
    IbmiStoreHandle *h = NULL;
    const IbmiStoreLayout *lay = NULL;

    snprintf(savf_path, sizeof(savf_path),
             "%s/objects/company_system/COMPANY_SYS.savf", repo_root);
    snprintf(csys_dir, sizeof(csys_dir), "%s/csys_lib", tmp_root);

    CHECK(ibmi_lib_restore_savf(savf_path, csys_dir, &rep,
                                err, sizeof(err)) == 0,
          "restore COMPANY_SYS.savf failed: %s", err);

    /* 1A. EMPLOYEE dual-projection DDL */
    snprintf(tbl_dir, sizeof(tbl_dir), "%s/EMPLOYEE", csys_dir);
    CHECK(ibmi_store_open_local_handle(tbl_dir, IBMI_STORE_INPUT, &h,
                                       err, sizeof(err)) == IBMI_STORE_OK,
          "open EMPLOYEE failed: %s", err);
    lay = ibmi_store_h_layout(h);
    CHECK(lay != NULL && lay->field_count >= 14u,
          "unexpected EMPLOYEE layout field_count=%zu",
          lay ? lay->field_count : (size_t)0u);

    CHECK(ibmi_pg_build_create_sql("company", "EMPLOYEE", lay,
                                   sql, sizeof(sql)) == 0,
          "ibmi_pg_build_create_sql(EMPLOYEE) failed");

    /* Core canonical system column (physical DELETE: no deleted/raw_rec/key_hex) */
    CHECK(strstr(sql, "rrn") != NULL && strcasestr_local(sql, "BIGSERIAL PRIMARY KEY") != NULL,
          "EMPLOYEE DDL missing rrn BIGSERIAL PRIMARY KEY: %s", sql);
    CHECK(strstr(sql, "deleted SMALLINT") == NULL,
          "EMPLOYEE canonical DDL must NOT contain deleted tombstone col: %s", sql);
    CHECK(strstr(sql, "key_hex") == NULL && strstr(sql, "raw_rec") == NULL,
          "EMPLOYEE canonical DDL must NOT contain key_hex/raw_rec: %s", sql);

    /* Projected typed DDS columns */
    CHECK(strstr(sql, "\"empno\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"empno\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"firstnme\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"firstnme\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"midinit\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"midinit\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"lastname\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"lastname\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"workdept\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"workdept\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"phoneno\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"phoneno\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"hiredate\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"hiredate\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"job\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"job\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"edlevel\" SMALLINT") != NULL,
          "EMPLOYEE DDL missing \"edlevel\" SMALLINT: %s", sql);
    CHECK(strstr(sql, "\"sex\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"sex\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"birthdate\" TEXT") != NULL,
          "EMPLOYEE DDL missing \"birthdate\" TEXT: %s", sql);
    CHECK(strstr(sql, "\"salary\" NUMERIC(9,2)") != NULL,
          "EMPLOYEE DDL missing \"salary\" NUMERIC(9,2): %s", sql);
    CHECK(strstr(sql, "\"bonus\" NUMERIC(9,2)") != NULL,
          "EMPLOYEE DDL missing \"bonus\" NUMERIC(9,2): %s", sql);
    CHECK(strstr(sql, "\"comm\" NUMERIC(9,2)") != NULL,
          "EMPLOYEE DDL missing \"comm\" NUMERIC(9,2): %s", sql);

    /* ZERO floating point types in projected business schema */
    CHECK(strcasestr_local(sql, "FLOAT") == NULL
              && strcasestr_local(sql, "DOUBLE") == NULL,
          "EMPLOYEE DDL must NOT contain FLOAT/DOUBLE: %s", sql);

    /* Native composite B-tree index on canonical key column */
    CHECK(strstr(sql, "\"empno\" COLLATE \"C\"") != NULL,
          "EMPLOYEE DDL missing native empno COLLATE \"C\" index: %s", sql);

    (void)ibmi_store_h_close(h);
    h = NULL;

    /* 1B. DEPARTMENT dual-projection DDL */
    snprintf(tbl_dir, sizeof(tbl_dir), "%s/DEPARTMENT", csys_dir);
    CHECK(ibmi_store_open_local_handle(tbl_dir, IBMI_STORE_INPUT, &h,
                                       err, sizeof(err)) == IBMI_STORE_OK,
          "open DEPARTMENT failed: %s", err);
    lay = ibmi_store_h_layout(h);
    CHECK(lay != NULL && lay->field_count >= 5u,
          "unexpected DEPARTMENT layout field_count=%zu",
          lay ? lay->field_count : (size_t)0u);

    CHECK(ibmi_pg_build_create_sql("company", "DEPARTMENT", lay,
                                   sql, sizeof(sql)) == 0,
          "ibmi_pg_build_create_sql(DEPARTMENT) failed");
    CHECK(strstr(sql, "\"deptno\" TEXT") != NULL
              && strstr(sql, "\"deptname\" TEXT") != NULL
              && strstr(sql, "\"mgrno\" TEXT") != NULL
              && strstr(sql, "\"admrdept\" TEXT") != NULL
              && strstr(sql, "\"location\" TEXT") != NULL,
          "DEPARTMENT DDL missing expected projected columns: %s", sql);
    CHECK(strstr(sql, "\"deptno\" COLLATE \"C\"") != NULL,
          "DEPARTMENT DDL missing native deptno COLLATE \"C\" index: %s", sql);
    CHECK(strcasestr_local(sql, "FLOAT") == NULL
              && strcasestr_local(sql, "DOUBLE") == NULL,
          "DEPARTMENT DDL must NOT contain FLOAT/DOUBLE: %s", sql);
    (void)ibmi_store_h_close(h);
    h = NULL;

    /* 1C. Collision protection: synthetic layout with rrn/deleted/key_hex/raw_rec
     *     and duplicate DDS field names must NOT emit duplicate column defs */
    {
        IbmiStoreLayout syn;
        memset(&syn, 0, sizeof(syn));
        snprintf(syn.name, sizeof(syn.name), "COLLIDE");
        snprintf(syn.format, sizeof(syn.format), "COLREC");
        syn.record_length = 43u;
        syn.field_count = 7u;

        snprintf(syn.fields[0].name, sizeof(syn.fields[0].name), "RRN");
        syn.fields[0].type = IBMI_FIELD_BIN;
        syn.fields[0].offset = 0u;
        syn.fields[0].length = 4u;
        syn.fields[0].digits = 9u;

        snprintf(syn.fields[1].name, sizeof(syn.fields[1].name), "DELETED");
        syn.fields[1].type = IBMI_FIELD_BIN;
        syn.fields[1].offset = 4u;
        syn.fields[1].length = 2u;
        syn.fields[1].digits = 4u;

        snprintf(syn.fields[2].name, sizeof(syn.fields[2].name), "KEY_HEX");
        syn.fields[2].type = IBMI_FIELD_CHAR;
        syn.fields[2].offset = 6u;
        syn.fields[2].length = 8u;

        snprintf(syn.fields[3].name, sizeof(syn.fields[3].name), "RAW_REC");
        syn.fields[3].type = IBMI_FIELD_CHAR;
        syn.fields[3].offset = 14u;
        syn.fields[3].length = 8u;

        snprintf(syn.fields[4].name, sizeof(syn.fields[4].name), "CUSTID");
        syn.fields[4].type = IBMI_FIELD_CHAR;
        syn.fields[4].offset = 22u;
        syn.fields[4].length = 8u;

        snprintf(syn.fields[5].name, sizeof(syn.fields[5].name), "CUSTID");
        syn.fields[5].type = IBMI_FIELD_CHAR;
        syn.fields[5].offset = 30u;
        syn.fields[5].length = 8u;

        snprintf(syn.fields[6].name, sizeof(syn.fields[6].name), "AMOUNT");
        syn.fields[6].type = IBMI_FIELD_PACKED;
        syn.fields[6].offset = 38u;
        syn.fields[6].length = 5u;
        syn.fields[6].digits = 9u;
        syn.fields[6].decimals = 2u;

        CHECK(ibmi_pg_build_create_sql("testsch", "COLLIDE", &syn,
                                       sql, sizeof(sql)) == 0,
              "ibmi_pg_build_create_sql(COLLIDE) failed");
        CHECK(strstr(sql, "\"rrn\"") == NULL,
              "collision protection failed; reserved column rrn emitted as quoted col: %s",
              sql);
        CHECK(strstr(sql, "\"deleted\" SMALLINT") != NULL,
              "user DDS field DELETED should be projected normally now: %s", sql);
        CHECK(count_substr_ci(sql, "\"custid\"") == 1u,
              "duplicate DDS field custid emitted %zu times: %s",
              count_substr_ci(sql, "\"custid\""), sql);
        CHECK(strstr(sql, "\"amount\" NUMERIC(9,2)") != NULL,
              "COLLIDE DDL missing \"amount\" NUMERIC(9,2): %s", sql);
    }

    /* 1D. ICU CCSID-37 EBCDIC collation DDL */
    {
        char csql[8192];
        const char *rules;
        const char *pos_sp;
        const char *pos_lo_a;
        const char *pos_hi_a;
        const char *pos_d1;

        CHECK(ibmi_pg_build_ebcdic37_collation_sql("company", csql,
                                                   sizeof(csql)) == 0,
              "ibmi_pg_build_ebcdic37_collation_sql failed");
        CHECK(strcasestr_local(csql, "CREATE COLLATION") != NULL
                  && strstr(csql, "\"company\".\"ebcdic37\"") != NULL,
              "collation DDL missing CREATE COLLATION \"company\".\"ebcdic37\": %s",
              csql);
        CHECK(strcasestr_local(csql, "provider = icu") != NULL,
              "collation DDL missing provider = icu: %s", csql);
        CHECK(strcasestr_local(csql, "locale = 'und'") != NULL,
              "collation DDL missing locale = 'und': %s", csql);

        rules = strcasestr_local(csql, "rules");
        CHECK(rules != NULL, "collation DDL missing rules clause: %s", csql);
        pos_sp = find_icu_rule_char(rules, ' ');
        pos_lo_a = find_icu_rule_char(rules, 'a');
        pos_hi_a = find_icu_rule_char(rules, 'A');
        pos_d1 = find_icu_rule_char(rules, '1');
        CHECK(pos_sp != NULL && pos_lo_a != NULL
                  && pos_hi_a != NULL && pos_d1 != NULL,
              "collation rules missing expected characters (' ', 'a', 'A', '1')");
        CHECK(pos_sp < pos_lo_a && pos_lo_a < pos_hi_a && pos_hi_a < pos_d1,
              "EBCDIC-37 rule ordering violated: sp=%td a=%td A=%td 1=%td",
              pos_sp - rules, pos_lo_a - rules, pos_hi_a - rules,
              pos_d1 - rules);

        /* Negative: invalid schema & tiny buffer */
        CHECK(ibmi_pg_build_ebcdic37_collation_sql("bad;schema", csql,
                                                   sizeof(csql)) == -1,
              "collation builder accepted invalid schema");
        CHECK(ibmi_pg_build_ebcdic37_collation_sql("company", csql, 32u) == -1,
              "collation builder accepted tiny buffer");
    }

    /* 1E. DB2-for-i -> PostgreSQL SELECT pushdown translator */
    {
        char pg_sql[4096];
        size_t n_params = 99u;
        int rc;

        /* Simple SELECT with WHERE ?, ORDER BY, FETCH FIRST 5 ROWS ONLY */
        rc = ibmi_pg_translate_select_sql(
            "SELECT EMPNO, LASTNAME, SALARY FROM EMPLOYEE "
            "WHERE SALARY > ? ORDER BY LASTNAME FETCH FIRST 5 ROWS ONLY",
            "company", pg_sql, sizeof(pg_sql), &n_params, err, sizeof(err));
        CHECK(rc == 0, "translate simple SELECT failed (rc=%d): %s", rc, err);
        CHECK(n_params == 1u, "expected 1 param, got %zu", n_params);
        CHECK(strstr(pg_sql, "\"company\".\"employee\"") != NULL,
              "missing qualified \"company\".\"employee\": %s", pg_sql);
        CHECK(strcasestr_local(pg_sql, "deleted = 0") == NULL,
              "physical DELETE schema must NOT inject deleted = 0: %s", pg_sql);
        CHECK(strstr(pg_sql, "$1") != NULL && strchr(pg_sql, '?') == NULL,
              "missing $1 parameter rewrite: %s", pg_sql);
        CHECK(strcasestr_local(pg_sql, "LIMIT 5") != NULL
                  && strcasestr_local(pg_sql, "FETCH FIRST") == NULL,
              "missing LIMIT 5 rewrite: %s", pg_sql);

        /* System naming LIB/FILE */
        n_params = 99u;
        rc = ibmi_pg_translate_select_sql(
            "SELECT COUNT(*) FROM COMPANY/DEPARTMENT",
            "other", pg_sql, sizeof(pg_sql), &n_params, err, sizeof(err));
        CHECK(rc == 0 && n_params == 0u,
              "translate COMPANY/DEPARTMENT failed (rc=%d n=%zu): %s",
              rc, n_params, err);
        CHECK(strstr(pg_sql, "\"company\".\"department\"") != NULL,
              "unexpected COMPANY/DEPARTMENT SQL: %s", pg_sql);

        /* RRN(E) + table alias E + parameter */
        n_params = 99u;
        rc = ibmi_pg_translate_select_sql(
            "SELECT RRN(E), E.EMPNO FROM EMPLOYEE E WHERE E.WORKDEPT = ?",
            "company", pg_sql, sizeof(pg_sql), &n_params, err, sizeof(err));
        CHECK(rc == 0 && n_params == 1u,
              "translate RRN(E) failed (rc=%d n=%zu): %s", rc, n_params, err);
        CHECK(strstr(pg_sql, "\"company\".\"employee\"") != NULL
                  && strcasestr_local(pg_sql, "e.rrn") != NULL
                  && strstr(pg_sql, "$1") != NULL,
              "unexpected RRN(E) SQL: %s", pg_sql);

        /* SYSIBM.SYSDUMMY1 + CURRENT DATE / CURRENT TIMESTAMP */
        n_params = 99u;
        rc = ibmi_pg_translate_select_sql(
            "SELECT CURRENT DATE, CURRENT TIMESTAMP FROM SYSIBM.SYSDUMMY1",
            "company", pg_sql, sizeof(pg_sql), &n_params, err, sizeof(err));
        CHECK(rc == 0 && n_params == 0u,
              "translate SYSDUMMY1 failed (rc=%d): %s", rc, err);
        CHECK(strcasestr_local(pg_sql, "CURRENT_DATE") != NULL
                  && strcasestr_local(pg_sql, "CURRENT_TIMESTAMP") != NULL,
              "missing CURRENT_DATE/CURRENT_TIMESTAMP rewrite: %s", pg_sql);

        /* Multi-table JOIN */
        n_params = 99u;
        rc = ibmi_pg_translate_select_sql(
            "SELECT E.EMPNO, D.DEPTNAME FROM EMPLOYEE E "
            "JOIN DEPARTMENT D ON E.WORKDEPT = D.DEPTNO WHERE E.SALARY > ?",
            "company", pg_sql, sizeof(pg_sql), &n_params, err, sizeof(err));
        CHECK(rc == 0 && n_params == 1u,
              "translate JOIN failed (rc=%d n=%zu): %s", rc, n_params, err);
        CHECK(strstr(pg_sql, "\"company\".\"employee\"") != NULL
                  && strstr(pg_sql, "\"company\".\"department\"") != NULL
                  && strstr(pg_sql, "$1") != NULL,
              "JOIN missing qualified tables or $1: %s",
              pg_sql);

        /* Non-SELECT returns 1 */
        rc = ibmi_pg_translate_select_sql(
            "INSERT INTO EMPLOYEE (EMPNO) VALUES ('000999')",
            "company", pg_sql, sizeof(pg_sql), &n_params, err, sizeof(err));
        CHECK(rc == 1, "INSERT must return 1 (non-SELECT), got %d", rc);

        /* Fail-closed security: multi-statement SQL injection returns -1 */
        rc = ibmi_pg_translate_select_sql(
            "SELECT * FROM EMPLOYEE; DROP TABLE EMPLOYEE",
            "company", pg_sql, sizeof(pg_sql), &n_params, err, sizeof(err));
        CHECK(rc == -1,
              "multi-statement SQL injection MUST fail closed (-1), got %d", rc);
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 2: Direct ibmi_rpc_handle_http() Unit Tests                   */
/* ------------------------------------------------------------------ */

static int compile_rpc_test_programs(const char *rpclib, const char *rpcsrc,
                                     const char *inc_dir, const char *cc_bin)
{
    char path[640];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;

    CHECK(mkdir(rpcsrc, 0755) == 0 || errno == EEXIST,
          "mkdir rpcsrc failed");
    CHECK(init_job_and_ctx(&job, &ctx, rpclib, "TESTLIB", rpcsrc,
                           inc_dir, cc_bin) == 0,
          "init_job_and_ctx TESTLIB failed");

    /* ADDNUM.rpgle: packed/int IN/OUT args + char OUT + DSPLY */
    snprintf(path, sizeof(path), "%s/ADDNUM.rpgle", rpcsrc);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-pi *n;\n"
              "  pA packed(9:2);\n"
              "  pB int(10);\n"
              "  pSum packed(9:2);\n"
              "  pMsg char(16);\n"
              "end-pi;\n"
              "pSum = pA + pB;\n"
              "pMsg = 'SUM_OK';\n"
              "dsply ('ADDNUM=' + %char(pSum));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write ADDNUM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(TESTLIB/ADDNUM) SRCSTMF('ADDNUM.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG ADDNUM failed: %s", res.summary);

    /* WARMPGM.rpgle: named ACTGRP('WARMAG') + *INLR = *OFF + static counter */
    snprintf(path, sizeof(path), "%s/WARMPGM.rpgle", rpcsrc);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt actgrp('WARMAG');\n"
              "dcl-pi *n;\n"
              "  pCnt int(10);\n"
              "end-pi;\n"
              "dcl-s cnt int(10) inz(0);\n"
              "cnt += 1;\n"
              "pCnt = cnt;\n"
              "dsply ('WARM_CNT=' + %char(cnt));\n"
              "*inlr = *off;\n"
              "return;\n") == 0,
          "write WARMPGM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(TESTLIB/WARMPGM) SRCSTMF('WARMPGM.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG WARMPGM failed: %s", res.summary);

    /* ITEMS.pf DDS for POST /api/cl CRTPF + POST /api/sql INSERT/SELECT */
    snprintf(path, sizeof(path), "%s/ITEMS.pf", rpcsrc);
    CHECK(write_text_file(
              path,
              "     A          R ITEMREC\n"
              "     A            ITEMID         6A\n"
              "     A            ITEMNM        20A\n"
              "     A            PRICE          7P 2\n"
              "     A          K ITEMID\n") == 0,
          "write ITEMS.pf failed");

    ibmi_job_free(&job);
    return 0;
}

static int json_args_str_at(const Json *root, size_t idx, char *out, size_t cap)
{
    const Json *args = json_object_get(root, "args");
    const Json *item;
    const Json *val;
    if (args == NULL || json_type(args) != JSON_ARRAY
            || idx >= json_array_size(args)) {
        return -1;
    }
    item = json_array_get(args, idx);
    if (item == NULL || json_type(item) != JSON_OBJECT) {
        return -1;
    }
    val = json_object_get(item, "value");
    if (val == NULL) {
        return -1;
    }
    if (json_type(val) == JSON_STRING) {
        snprintf(out, cap, "%s", json_string(val));
        return 0;
    }
    if (json_type(val) == JSON_NUMBER) {
        snprintf(out, cap, "%" PRId64, json_number(val));
        return 0;
    }
    return -1;
}

static int test_rpc_direct(const char *tmp_root, const char *rpclib,
                           const char *rpcsrc)
{
    char lib_spec[640];
    const char *libs[1];
    IbmiRpcConfig cfg;
    IbmiRpcMetrics metrics;
    IbmiRpcResponse resp;
    char jerr[256];
    Json *doc = NULL;
    int rc;

    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", rpclib);
    libs[0] = lib_spec;

    memset(&cfg, 0, sizeof(cfg));
    cfg.libs = libs;
    cfg.n_libs = 1u;
    cfg.src_dir = rpcsrc;
    cfg.default_user = "RPCUSER";
    cfg.default_curlib = "TESTLIB";
    cfg.pg_conninfo = NULL;
    cfg.pg_schema = NULL;
    cfg.pg = NULL;

    ibmi_rpc_metrics_init(&metrics);

    /* 2A. GET /healthz and GET /health -> 200 valid JSON */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "GET", "/healthz", NULL, 0u, &resp);
    CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
          "GET /healthz failed: rc=%d status=%d", rc, resp.status_code);
    doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
    CHECK(doc != NULL
              && strcmp(json_object_string(doc, "status", ""), "ok") == 0,
          "GET /healthz JSON invalid: %s (%s)", resp.body, jerr);
    json_free(doc);
    ibmi_rpc_response_free(&resp);

    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "GET", "/health?probe=1",
                              NULL, 0u, &resp);
    CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
          "GET /health failed: rc=%d status=%d", rc, resp.status_code);
    doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
    CHECK(doc != NULL
              && strcmp(json_object_string(doc, "status", ""), "ok") == 0,
          "GET /health JSON invalid: %s (%s)", resp.body, jerr);
    json_free(doc);
    ibmi_rpc_response_free(&resp);

    /* 2B. GET /readyz (local mode -> 200) and (PG configured, pg==NULL -> 503) */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "GET", "/readyz", NULL, 0u, &resp);
    CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
          "GET /readyz local failed: rc=%d status=%d", rc, resp.status_code);
    doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
    CHECK(doc != NULL
              && strcmp(json_object_string(doc, "status", ""), "ready") == 0
              && strcmp(json_object_string(doc, "backend", ""), "local") == 0,
          "GET /readyz local JSON mismatch: %s", resp.body);
    json_free(doc);
    ibmi_rpc_response_free(&resp);

    {
        IbmiRpcConfig pg_cfg = cfg;
        pg_cfg.pg_conninfo = "host=127.0.0.1 dbname=ibmi";
        pg_cfg.pg = NULL;
        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&pg_cfg, &metrics, "GET", "/readyz",
                                  NULL, 0u, &resp);
        CHECK(rc == 1 && resp.status_code == 503 && resp.body != NULL,
              "GET /readyz PG-down expected 503, got rc=%d status=%d",
              rc, resp.status_code);
        doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
        CHECK(doc != NULL
                  && strcmp(json_object_string(doc, "status", ""), "not_ready") == 0,
              "GET /readyz PG-down JSON mismatch: %s", resp.body);
        json_free(doc);
        ibmi_rpc_response_free(&resp);
    }

    /* 2C. POST /api/call/TESTLIB/ADDNUM -> exact packed/int OUT args + DSPLY */
    {
        const char *req_body =
            "{\"args\":["
            "{\"type\":\"packed\",\"digits\":9,\"scale\":2,\"dir\":\"in\",\"value\":\"125.50\"},"
            "{\"type\":\"int\",\"len\":4,\"dir\":\"in\",\"value\":75},"
            "{\"type\":\"packed\",\"digits\":9,\"scale\":2,\"dir\":\"out\",\"value\":\"0\"},"
            "{\"type\":\"char\",\"len\":16,\"dir\":\"out\",\"value\":\"\"}"
            "]}";
        char val_sum[64];
        char val_msg[64];

        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST",
                                  "/api/call/TESTLIB/ADDNUM",
                                  req_body, strlen(req_body), &resp);
        CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
              "POST /api/call/TESTLIB/ADDNUM failed: rc=%d status=%d body=%s",
              rc, resp.status_code, resp.body ? resp.body : "(null)");
        doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
        CHECK(doc != NULL, "ADDNUM response invalid JSON: %s (%s)",
              resp.body, jerr);
        CHECK(strstr(resp.body, "\"ok\":true") != NULL,
              "ADDNUM response not ok: %s", resp.body);
        CHECK(json_args_str_at(doc, 2u, val_sum, sizeof(val_sum)) == 0
                  && strcmp(val_sum, "200.50") == 0,
              "ADDNUM OUT packed arg mismatch: got '%s' body=%s",
              val_sum, resp.body);
        CHECK(json_args_str_at(doc, 3u, val_msg, sizeof(val_msg)) == 0
                  && strstr(val_msg, "SUM_OK") != NULL,
              "ADDNUM OUT char arg mismatch: got '%s' body=%s",
              val_msg, resp.body);
        CHECK(strstr(resp.body, "ADDNUM=200.50") != NULL,
              "ADDNUM missing DSPLY ADDNUM=200.50: %s", resp.body);
        json_free(doc);
        ibmi_rpc_response_free(&resp);
    }

    /* 2D. POST /api/call/TESTLIB/WARMPGM called TWICE -> BOTH return counter=1
     *     (proving strict per-request IbmiJob isolation!) */
    {
        const char *req_body =
            "{\"args\":[{\"type\":\"int\",\"len\":4,\"dir\":\"out\",\"value\":0}]}";
        int call_i;
        for (call_i = 1; call_i <= 2; call_i++) {
            char cnt_str[32];
            memset(&resp, 0, sizeof(resp));
            rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST",
                                      "/api/call/TESTLIB/WARMPGM",
                                      req_body, strlen(req_body), &resp);
            CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
                  "WARMPGM call %d failed: rc=%d status=%d body=%s",
                  call_i, rc, resp.status_code,
                  resp.body ? resp.body : "(null)");
            doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
            CHECK(doc != NULL, "WARMPGM call %d invalid JSON: %s",
                  call_i, resp.body);
            CHECK(json_args_str_at(doc, 0u, cnt_str, sizeof(cnt_str)) == 0
                      && strcmp(cnt_str, "1") == 0,
                  "WARMPGM call %d leaked ACTGRP state! want cnt=1 got '%s' body=%s",
                  call_i, cnt_str, resp.body);
            CHECK(strstr(resp.body, "WARM_CNT=1") != NULL,
                  "WARMPGM call %d missing DSPLY WARM_CNT=1: %s",
                  call_i, resp.body);
            json_free(doc);
            ibmi_rpc_response_free(&resp);
        }
    }

    /* 2E. POST /api/cl -> CRTLIB + CRTPF returning 200 + CPC7301 diagnostic */
    {
        char cl_req[1024];
        char created_lib[640];
        struct stat st;

        snprintf(cl_req, sizeof(cl_req),
                 "{\"cmd\":\"CRTLIB LIB(CLTEST)\"}");
        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/cl",
                                  cl_req, strlen(cl_req), &resp);
        CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
              "POST /api/cl CRTLIB failed: rc=%d status=%d body=%s",
              rc, resp.status_code, resp.body ? resp.body : "(null)");
        doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
        CHECK(doc != NULL && strstr(resp.body, "\"ok\":true") != NULL,
              "POST /api/cl CRTLIB JSON mismatch: %s", resp.body);
        snprintf(created_lib, sizeof(created_lib), "%s/CLTEST", tmp_root);
        CHECK(stat(created_lib, &st) == 0 && S_ISDIR(st.st_mode),
              "POST /api/cl CRTLIB did not create directory %s", created_lib);
        json_free(doc);
        ibmi_rpc_response_free(&resp);

        snprintf(cl_req, sizeof(cl_req),
                 "{\"cmd\":\"CRTPF FILE(TESTLIB/ITEMS) SRCSTMF('ITEMS.pf')\"}");
        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/cl",
                                  cl_req, strlen(cl_req), &resp);
        CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
              "POST /api/cl CRTPF failed: rc=%d status=%d body=%s",
              rc, resp.status_code, resp.body ? resp.body : "(null)");
        doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
        CHECK(doc != NULL
                  && strstr(resp.body, "\"ok\":true") != NULL
                  && json_object_get(doc, "diags") != NULL
                  && json_object_get(doc, "messages") != NULL
                  && strstr(resp.body, "CPC0001") != NULL
                  && strstr(resp.body, "File ITEMS created in library TESTLIB") != NULL,
              "POST /api/cl CRTPF missing ok:true or completion diagnostic: %s",
              resp.body);
        json_free(doc);
        ibmi_rpc_response_free(&resp);
    }

    /* 2F. POST /api/sql -> INSERT + SELECT returning JSON rows and row_count */
    {
        const char *ins1 =
            "{\"sql\":\"INSERT INTO ITEMS (ITEMID, ITEMNM, PRICE) "
            "VALUES ('A00001', 'WIDGET', 19.95)\"}";
        const char *ins2 =
            "{\"sql\":\"INSERT INTO ITEMS (ITEMID, ITEMNM, PRICE) "
            "VALUES ('A00002', 'GADGET', 42.50)\"}";
        const char *sel =
            "{\"sql\":\"SELECT ITEMID, ITEMNM, PRICE FROM ITEMS ORDER BY ITEMID\"}";

        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/sql",
                                  ins1, strlen(ins1), &resp);
        CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL
                  && strstr(resp.body, "\"ok\":true") != NULL,
              "POST /api/sql INSERT 1 failed: rc=%d status=%d body=%s",
              rc, resp.status_code, resp.body ? resp.body : "(null)");
        ibmi_rpc_response_free(&resp);

        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/sql",
                                  ins2, strlen(ins2), &resp);
        CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL
                  && strstr(resp.body, "\"ok\":true") != NULL,
              "POST /api/sql INSERT 2 failed: rc=%d status=%d body=%s",
              rc, resp.status_code, resp.body ? resp.body : "(null)");
        ibmi_rpc_response_free(&resp);

        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/sql",
                                  sel, strlen(sel), &resp);
        CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
              "POST /api/sql SELECT failed: rc=%d status=%d body=%s",
              rc, resp.status_code, resp.body ? resp.body : "(null)");
        doc = json_parse(resp.body, resp.body_len, jerr, sizeof(jerr));
        CHECK(doc != NULL
                  && strstr(resp.body, "\"ok\":true") != NULL
                  && json_object_number(doc, "row_count", -1) == 2
                  && json_object_get(doc, "rows") != NULL
                  && strstr(resp.body, "WIDGET") != NULL
                  && strstr(resp.body, "GADGET") != NULL
                  && strstr(resp.body, "19.95") != NULL
                  && strstr(resp.body, "42.50") != NULL,
              "POST /api/sql SELECT JSON mismatch: %s", resp.body);
        json_free(doc);
        ibmi_rpc_response_free(&resp);
    }

    /* 2G. GET /metrics -> 200 Prometheus counters reflecting prior requests */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "GET", "/metrics", NULL, 0u, &resp);
    CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL,
          "GET /metrics failed: rc=%d status=%d", rc, resp.status_code);
    CHECK(strstr(resp.content_type, "text/plain") != NULL,
          "GET /metrics unexpected content_type: %s", resp.content_type);
    CHECK(strstr(resp.body, "ibmi_rpc_health_total 2") != NULL
              && strstr(resp.body, "ibmi_rpc_ready_total 2") != NULL
              && strstr(resp.body, "ibmi_rpc_calls_total{status=\"ok\"} 3") != NULL
              && strstr(resp.body, "ibmi_rpc_cl_total{status=\"ok\"} 2") != NULL
              && strstr(resp.body, "ibmi_rpc_sql_total{status=\"ok\"} 3") != NULL
              && strstr(resp.body, "ibmi_rpc_pg_checks_total{status=\"error\"} 1") != NULL,
          "GET /metrics counters mismatch:\n%s", resp.body);
    ibmi_rpc_response_free(&resp);

    /* 2H. Negative & security tests */
    /* GET /api/call/A/B -> 405 */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "GET", "/api/call/A/B",
                              NULL, 0u, &resp);
    CHECK(rc == 1 && resp.status_code == 405,
          "GET /api/call/A/B expected 405, got rc=%d status=%d",
          rc, resp.status_code);
    ibmi_rpc_response_free(&resp);

    /* POST /healthz -> 405 */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/healthz",
                              "{}", 2u, &resp);
    CHECK(rc == 1 && resp.status_code == 405,
          "POST /healthz expected 405, got rc=%d status=%d",
          rc, resp.status_code);
    ibmi_rpc_response_free(&resp);

    /* Path traversal POST /api/call/../../etc/passwd -> 400 */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST",
                              "/api/call/../../etc/passwd", "{}", 2u, &resp);
    CHECK(rc == 1 && resp.status_code == 400,
          "path traversal expected 400, got rc=%d status=%d",
          rc, resp.status_code);
    ibmi_rpc_response_free(&resp);

    /* Missing program POST /api/call/TESTLIB/NO_SUCH -> 404 */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST",
                              "/api/call/TESTLIB/NO_SUCH", "{}", 2u, &resp);
    CHECK(rc == 1 && resp.status_code == 404,
          "missing program expected 404, got rc=%d status=%d",
          rc, resp.status_code);
    ibmi_rpc_response_free(&resp);

    /* Malformed JSON -> 400 */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST",
                              "/api/call/TESTLIB/ADDNUM", "{bad json", 9u, &resp);
    CHECK(rc == 1 && resp.status_code == 400,
          "malformed JSON on /api/call expected 400, got rc=%d status=%d",
          rc, resp.status_code);
    ibmi_rpc_response_free(&resp);

    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/cl",
                              "{bad", 4u, &resp);
    CHECK(rc == 1 && resp.status_code == 400,
          "malformed JSON on /api/cl expected 400, got rc=%d status=%d",
          rc, resp.status_code);
    ibmi_rpc_response_free(&resp);

    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/sql",
                              "{bad", 4u, &resp);
    CHECK(rc == 1 && resp.status_code == 400,
          "malformed JSON on /api/sql expected 400, got rc=%d status=%d",
          rc, resp.status_code);
    ibmi_rpc_response_free(&resp);

    /* Invalid CL -> ok:false */
    {
        const char *bad_cl = "{\"cmd\":\"NOSUCHCMD FOO(BAR)\"}";
        memset(&resp, 0, sizeof(resp));
        rc = ibmi_rpc_handle_http(&cfg, &metrics, "POST", "/api/cl",
                                  bad_cl, strlen(bad_cl), &resp);
        CHECK(rc == 1 && resp.status_code == 200 && resp.body != NULL
                  && strstr(resp.body, "\"ok\":false") != NULL,
              "invalid CL expected ok:false, got rc=%d status=%d body=%s",
              rc, resp.status_code, resp.body ? resp.body : "(null)");
        ibmi_rpc_response_free(&resp);
    }

    /* Unhandled paths fall through (rc == 0) */
    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "GET", "/", NULL, 0u, &resp);
    CHECK(rc == 0, "GET / must return 0 (unhandled), got %d", rc);
    ibmi_rpc_response_free(&resp);

    memset(&resp, 0, sizeof(resp));
    rc = ibmi_rpc_handle_http(&cfg, &metrics, "GET", "/ws", NULL, 0u, &resp);
    CHECK(rc == 0, "GET /ws must return 0 (unhandled), got %d", rc);
    ibmi_rpc_response_free(&resp);

    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 3: Live Loopback TCP HTTP/1.1 Integration Tests (ibmitermd)   */
/* ------------------------------------------------------------------ */

static int http_tcp_exchange(uint16_t port, const char *req, size_t req_len,
                             char *resp_buf, size_t resp_cap,
                             size_t *resp_len_out)
{
    int fd;
    struct sockaddr_in sa;
    struct timeval tv;
    size_t sent = 0u;
    size_t total = 0u;

    if (resp_buf == NULL || resp_cap < 2u) {
        return -1;
    }
    resp_buf[0] = '\0';

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }

    while (sent < req_len) {
        ssize_t n = send(fd, req + sent, req_len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            /* Server may reply 413 and close early on oversized Content-Length */
            if (errno == EPIPE || errno == ECONNRESET) {
                break;
            }
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }

    while (total + 1u < resp_cap) {
        ssize_t n = recv(fd, resp_buf + total, resp_cap - 1u - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    resp_buf[total] = '\0';
    close(fd);
    if (resp_len_out != NULL) {
        *resp_len_out = total;
    }
    return total > 0u ? 0 : -1;
}

static void stop_child_clean(pid_t pid)
{
    int status = 0;
    int i;
    if (pid <= 0) {
        return;
    }
    (void)kill(pid, SIGTERM);
    for (i = 0; i < 150; i++) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid || (r < 0 && errno == ECHILD)) {
            return;
        }
        (void)poll(NULL, 0, 20);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, &status, 0);
}

static int test_live_tcp_http_server(const char *ibmitermd_bin,
                                     const char *tmp_root,
                                     const char *rpclib,
                                     const char *rpcsrc)
{
    char err_log[640];
    char lib_spec[640];
    char log_buf[4096];
    char req[4096];
    char resp[16384];
    size_t resp_len = 0u;
    pid_t pid = -1;
    uint16_t port = 0u;
    int i;
    int rc = -1;

    snprintf(err_log, sizeof(err_log), "%s/ibmitermd.stderr", tmp_root);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", rpclib);

    pid = fork();
    CHECK(pid >= 0, "fork ibmitermd failed: %s", strerror(errno));
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        int efd = open(err_log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        char *argv[] = {
            (char *)ibmitermd_bin,
            "--bind", "127.0.0.1",
            "--http", "0",
            "--allow-unauthenticated-dev",
            "--lib", lib_spec,
            "--src-dir", (char *)rpcsrc,
            "--curlib", "TESTLIB",
            NULL
        };
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        if (efd >= 0) {
            dup2(efd, STDERR_FILENO);
            close(efd);
        }
        execv(ibmitermd_bin, argv);
        _exit(127);
    }

    /* Wait up to 5s for ibmitermd to log http=<port> */
    for (i = 0; i < 250; i++) {
        int status = 0;
        if (waitpid(pid, &status, WNOHANG) == pid) {
            pid = -1;
            break;
        }
        if (read_small_file(err_log, log_buf, sizeof(log_buf)) == 0) {
            const char *hp = strstr(log_buf, "http=");
            if (hp != NULL) {
                unsigned long pval = strtoul(hp + 5, NULL, 10);
                if (pval > 0ul && pval <= 65535ul) {
                    port = (uint16_t)pval;
                    break;
                }
            }
        }
        (void)poll(NULL, 0, 20);
    }

    if (port == 0u) {
        (void)read_small_file(err_log, log_buf, sizeof(log_buf));
        stop_child_clean(pid);
        CHECK(0, "ibmitermd did not report bound http port (stderr=%s)",
              log_buf);
    }

    /* 3A. GET /healthz -> 200 */
    {
        int n = snprintf(req, sizeof(req),
                         "GET /healthz HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n");
        if (http_tcp_exchange(port, req, (size_t)n, resp, sizeof(resp),
                              &resp_len) != 0
                || strstr(resp, "HTTP/1.1 200") == NULL
                || strstr(resp, "\"status\":\"ok\"") == NULL) {
            fprintf(stderr, "FAIL: TCP GET /healthz response:\n%s\n", resp);
            goto cleanup;
        }
        g_checks++;
    }

    /* 3B. GET /readyz -> 200 */
    {
        int n = snprintf(req, sizeof(req),
                         "GET /readyz HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n");
        if (http_tcp_exchange(port, req, (size_t)n, resp, sizeof(resp),
                              &resp_len) != 0
                || strstr(resp, "HTTP/1.1 200") == NULL
                || strstr(resp, "\"status\":\"ready\"") == NULL
                || strstr(resp, "\"backend\":\"local\"") == NULL) {
            fprintf(stderr, "FAIL: TCP GET /readyz response:\n%s\n", resp);
            goto cleanup;
        }
        g_checks++;
    }

    /* 3C. POST /api/call/TESTLIB/ADDNUM with JSON Content-Length body */
    {
        const char *body =
            "{\"args\":["
            "{\"type\":\"packed\",\"digits\":9,\"scale\":2,\"dir\":\"in\",\"value\":\"10.25\"},"
            "{\"type\":\"int\",\"len\":4,\"dir\":\"in\",\"value\":30},"
            "{\"type\":\"packed\",\"digits\":9,\"scale\":2,\"dir\":\"out\",\"value\":\"0\"},"
            "{\"type\":\"char\",\"len\":16,\"dir\":\"out\",\"value\":\"\"}"
            "]}";
        int n = snprintf(req, sizeof(req),
                         "POST /api/call/TESTLIB/ADDNUM HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         strlen(body), body);
        if (http_tcp_exchange(port, req, (size_t)n, resp, sizeof(resp),
                              &resp_len) != 0
                || strstr(resp, "HTTP/1.1 200") == NULL
                || strstr(resp, "\"ok\":true") == NULL
                || strstr(resp, "40.25") == NULL
                || strstr(resp, "SUM_OK") == NULL
                || strstr(resp, "ADDNUM=40.25") == NULL) {
            fprintf(stderr, "FAIL: TCP POST /api/call/TESTLIB/ADDNUM response:\n%s\n",
                    resp);
            goto cleanup;
        }
        g_checks++;
    }

    /* 3D. POST /api/sql -> 200 + rows */
    {
        const char *body =
            "{\"sql\":\"SELECT ITEMID, ITEMNM, PRICE FROM ITEMS ORDER BY ITEMID\"}";
        int n = snprintf(req, sizeof(req),
                         "POST /api/sql HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         strlen(body), body);
        if (http_tcp_exchange(port, req, (size_t)n, resp, sizeof(resp),
                              &resp_len) != 0
                || strstr(resp, "HTTP/1.1 200") == NULL
                || strstr(resp, "\"ok\":true") == NULL
                || strstr(resp, "\"row_count\":2") == NULL
                || strstr(resp, "WIDGET") == NULL
                || strstr(resp, "GADGET") == NULL) {
            fprintf(stderr, "FAIL: TCP POST /api/sql response:\n%s\n", resp);
            goto cleanup;
        }
        g_checks++;
    }

    /* 3E. GET /metrics -> 200 + ibmi_rpc_calls_total{status="ok"} 1 */
    {
        int n = snprintf(req, sizeof(req),
                         "GET /metrics HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n");
        if (http_tcp_exchange(port, req, (size_t)n, resp, sizeof(resp),
                              &resp_len) != 0
                || strstr(resp, "HTTP/1.1 200") == NULL
                || strstr(resp, "ibmi_rpc_calls_total{status=\"ok\"} 1") == NULL
                || strstr(resp, "ibmi_rpc_sql_total{status=\"ok\"} 1") == NULL) {
            fprintf(stderr, "FAIL: TCP GET /metrics response:\n%s\n", resp);
            goto cleanup;
        }
        g_checks++;
    }

    /* 3F. Oversized Content-Length: 9999999 -> 413 Payload Too Large */
    {
        int n = snprintf(req, sizeof(req),
                         "POST /api/sql HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: 9999999\r\n"
                         "Connection: close\r\n\r\n");
        if (http_tcp_exchange(port, req, (size_t)n, resp, sizeof(resp),
                              &resp_len) != 0
                || strstr(resp, "HTTP/1.1 413") == NULL) {
            fprintf(stderr, "FAIL: TCP oversized Content-Length expected 413:\n%s\n",
                    resp);
            goto cleanup;
        }
        g_checks++;
    }

    rc = 0;

cleanup:
    stop_child_clean(pid);
    if (rc != 0) {
        g_failures++;
    }
    return rc;
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    const char *repo_root = "..";
    const char *ibmitermd_bin = "build/ibmitermd";
    const char *cc_bin = "";
    char tmp_tmpl[] = "/tmp/ibmi_step4_XXXXXX";
    char *tmp_root = NULL;
    char inc_dir[512];
    char rpclib[512];
    char rpcsrc[512];
    int i;
    int rc = 0;

    (void)signal(SIGPIPE, SIG_IGN);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (strcmp(argv[i], "--ibmitermd") == 0 && i + 1 < argc) {
            ibmitermd_bin = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        } else {
            fprintf(stderr, "usage: %s [--root DIR] [--ibmitermd BIN] [--cc CC]\n",
                    argv[0]);
            return 2;
        }
    }

    tmp_root = mkdtemp(tmp_tmpl);
    if (tmp_root == NULL) {
        fprintf(stderr, "step4_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    snprintf(rpclib, sizeof(rpclib), "%s/TESTLIB", tmp_root);
    snprintf(rpcsrc, sizeof(rpcsrc), "%s/rpcsrc", tmp_root);

    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        const char *croot = (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root;
        char csys_probe[512];
        snprintf(csys_probe, sizeof(csys_probe),
                 "%s/objects/company_system/COMPANY_SYS.savf", croot);
        if (access(csys_probe, R_OK) == 0
                && test_pg_dual_projection_and_translator(croot, tmp_root) != 0) {
            rc = 1;
        }
    }
    if (rc == 0 && compile_rpc_test_programs(rpclib, rpcsrc, inc_dir,
                                             cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_rpc_direct(tmp_root, rpclib, rpcsrc) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_live_tcp_http_server(ibmitermd_bin, tmp_root,
                                             rpclib, rpcsrc) != 0) {
        rc = 1;
    }

    (void)rm_rf(tmp_root);

    if (rc != 0 || g_failures != 0) {
        fprintf(stderr, "step4_test: FAIL (%d checks, %d failures)\n",
                g_checks, g_failures);
        return 1;
    }
    printf("step4_test: PASS (%d checks, 0 failures)\n", g_checks);
    return 0;
}
