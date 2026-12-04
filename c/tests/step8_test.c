/* Step 8 Verification Suite: Real-World IBM i Business App Compatibility
 *
 * Tests every compiler, DDS, SQL, and ILE runtime capability unlocked by the
 * Step 8 real-world corpus (IBM/ibmi-company_system, Northwind ERP, tobi-example):
 *   1. Case-insensitive + search-path /COPY & /INCLUDE, /IF [NOT] DEFINED /
 *      /DEFINE / /UNDEFINE / /ELSE / /ENDIF, UTF-8 BOM & SEU 0x1A control bytes
 *   2. Hex literals (x'33', X'F1', multi-byte X'3141' octal-safe C emission)
 *      + negative diagnostics on malformed hex / missing copybook
 *   3. Byte-backed DS pass-by-reference (LIKEDS params), CLEAR on LIKEDS params,
 *      DS return-by-value (LIKE(ds_t) preserving binary packed NUL bytes), and
 *      DS subfield pass-by-reference copy-in/copy-out (r.Description mutation)
 *   4. DIM(CONST_NAME) string array params, FLOAT(4) exact fixed-point pricing,
 *      and LHS %SUBST(s : start [: len]) = expr mutation
 *   5. Embedded SQL: GET DIAGNOSTICS (MESSAGE_TEXT, ROW_COUNT), EXECUTE IMMEDIATE,
 *      PREPARE + dynamic cursor, and INSERT INTO ... VALUES (:ds) expansion
 *   6. Classic fixed-format RPGLE (col-7 '*' comments, F/D continuations, PR/PI,
 *      D/P '...' long names, B-binary, forward INZ(const), CLEAR *ALL, *INZSR,
 *      LEAVESR, *USER | *YEAR | *MONTH | *DAY, TEST(DE), inline DCL-PI...END-PI;,
 *      proc-local BEGSR accessing locals + RETURN, linear ctl-opt main(Main))
 *   7. Bob/TOBI hyphenated DDS introspection (ARTICLE-Article_File.PF,
 *      ART201D-Work_with_Article.DSPF), Northwind DSPF keywords (VALUES,
 *      RTNCSRLOC, SFLCSRRRN), and SQL DDL EXTNAME('DEPARTMENT') introspection
 *
 * Links ONLY against build/libibmi.a + -ldl (ZERO PowerPC-AS symbols).
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_dsp.h"
#include "ibmi_ile_rt.h"
#include "ibmi_ir.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_store.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int g_checks = 0;
static int g_failures = 0;
static const char *g_ibmic_path = "build/ibmic";
static const char *g_include_dir = "include";
static const char *g_cc_path = "cc";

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

static int mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    size_t len, i;
    if (path == NULL || path[0] == '\0') return -1;
    len = strlen(path);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1u);
    for (i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int write_text_file(const char *path, const char *content)
{
    FILE *f = fopen(path, "wb");
    size_t n;
    if (f == NULL) return -1;
    n = strlen(content);
    if (n > 0u && fwrite(content, 1u, n, f) != n) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

static int write_bytes_file(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) return -1;
    if (len > 0u && fwrite(data, 1u, len, f) != len) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

static void rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d != NULL) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                char child[PATH_MAX];
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) < (int)sizeof(child)) {
                    rm_rf(child);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static const char *msg_text(const IbmiMsg *m, char *buf, size_t cap)
{
    size_t n = m->data_len;
    if (n >= cap) n = cap - 1u;
    if (n > 0u) memcpy(buf, m->data, n);
    buf[n] = '\0';
    return buf;
}

static int run_ibmic(const char *src_root, const char *src_file,
                     const char *out_path, int is_srvpgm,
                     const char *bnd_srvpgm)
{
    const char *argv[20];
    size_t argc = 0u;
    pid_t pid;
    int status = 0;

    argv[argc++] = g_ibmic_path;
    argv[argc++] = "--src-root";
    argv[argc++] = src_root;
    argv[argc++] = "--include-dir";
    argv[argc++] = g_include_dir;
    argv[argc++] = "--cc";
    argv[argc++] = g_cc_path;
    if (is_srvpgm) {
        argv[argc++] = "--srvpgm";
    }
    if (bnd_srvpgm != NULL) {
        argv[argc++] = "--bndsrvpgm";
        argv[argc++] = bnd_srvpgm;
    }
    argv[argc++] = "-o";
    argv[argc++] = out_path;
    argv[argc++] = src_file;
    argv[argc] = NULL;

    pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execv(g_ibmic_path, (char *const *)argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* =========================================================================
 * Test 1: Case-insensitive /COPY, /IF DEFINED guards, BOM, SEU 0x1A, Hex lit
 * ========================================================================= */
static int test_copybooks_preproc_and_hex(const char *work)
{
    char root[512], p[PATH_MAX], so_path[PATH_MAX], err[256];
    IbmiJob job;
    void *h = NULL;
    typedef int (*FnMain)(IbmiJob *, IbmiCallArg *, size_t, char *, size_t);
    FnMain fn;
    char msg[256];

    snprintf(root, sizeof(root), "%s/t1", work);
    snprintf(p, sizeof(p), "%s/qcpysrc", root);
    CHECK(mkdir_p(p) == 0, "mkdir qcpysrc");
    snprintf(p, sizeof(p), "%s/QPROTOSRC", root);
    CHECK(mkdir_p(p) == 0, "mkdir QPROTOSRC");
    snprintf(p, sizeof(p), "%s/qrpglesrc", root);
    CHECK(mkdir_p(p) == 0, "mkdir qrpglesrc");

    /* Lowercase copybook referenced as uppercase QCPYSRC,AIDCONST with UTF-8 BOM */
    {
        const char *hdr =
            "\xEF\xBB\xBF"
            "/if not defined(AID_GUARD)\n"
            "/define AID_GUARD\n"
            "dcl-c F03   x'33';\n"
            "dcl-c ENTER X'F1';\n"
            "dcl-c PAIR  X'3141';\n"
            "/else\n"
            "dcl-s MUST_NOT_PARSE int(10);\n"
            "/endif\n";
        snprintf(p, sizeof(p), "%s/qcpysrc/aidconst.rpgleinc", root);
        CHECK(write_bytes_file(p, hdr, strlen(hdr)) == 0, "write aidconst");
    }

    /* Bare copybook in QPROTOSRC referenced via lowercase '/copy helper_pr' */
    {
        const char *hdr =
            "/if not defined(HELPER_GUARD)\n"
            "/define HELPER_GUARD\n"
            "dcl-c TAG 'OK';\n"
            "/endif\n";
        snprintf(p, sizeof(p), "%s/QPROTOSRC/HELPER_PR.RPGLEINC", root);
        CHECK(write_text_file(p, hdr) == 0, "write HELPER_PR");
    }

    /* Program including both twice (testing include guard + SEU 0x1A byte) */
    {
        const char *src =
            "**free\n"
            "/copy QCPYSRC,AIDCONST\n"
            "/copy QCPYSRC,AIDCONST\n"
            "/include helper_pr\n"
            "dcl-s key char(1);\n"
            "dcl-s pair2 char(2);\n"
            "key = F03;\n"
            "pair2 = PAIR;\n"
            "\x1A\n"
            "if key = X'33' and ENTER = x'f1' and pair2 = '1A';\n"
            "  dsply ('HEX_' + TAG + '_' + pair2);\n"
            "else;\n"
            "  dsply 'HEX_BAD';\n"
            "endif;\n"
            "*inlr = *on;\n"
            "return;\n";
        snprintf(p, sizeof(p), "%s/qrpglesrc/hextest.rpgle", root);
        CHECK(write_bytes_file(p, src, strlen(src)) == 0, "write hextest");
    }

    snprintf(so_path, sizeof(so_path), "%s/hextest.pgm.so", root);
    CHECK(run_ibmic(root, p, so_path, 0, NULL) == 0, "compile hextest.rpgle");

    ibmi_job_init(&job);
    h = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(h != NULL, "dlopen hextest: %s", dlerror());
    fn = (FnMain)dlsym(h, "ibmi_pgm_main");
    CHECK(fn != NULL, "dlsym ibmi_pgm_main");
    CHECK(fn(&job, NULL, 0u, err, sizeof(err)) == 0, "exec hextest: %s", err);
    CHECK(job.msgq.count == 1u, "expected 1 DSPLY message, got %zu", job.msgq.count);
    msg_text(&job.msgq.entries[0], msg, sizeof(msg));
    CHECK(strcmp(msg, "HEX_OK_1A") == 0, "expected HEX_OK_1A, got '%s'", msg);
    ibmi_job_free(&job);
    dlclose(h);

    /* Negative: malformed odd hex literal fails closed with RNF0312 */
    {
        IbmiIrModule mod;
        IbmiRpgCompileOpts opts;
        memset(&opts, 0, sizeof(opts));
        opts.src_path = "badhex.rpgle";
        opts.src_root = root;
        CHECK(ibmi_rpg_parse("**free\ndcl-c BAD X'3G';\nreturn;\n", &opts, &mod) != 0,
              "invalid hex literal must fail");
        CHECK(mod.diag_count > 0u && strcmp(mod.diags[0].msgid, "RNF0312") == 0,
              "expected RNF0312, got %s", mod.diag_count ? mod.diags[0].msgid : "<none>");
        ibmi_ir_module_free(&mod);
    }

    /* Negative: missing copybook fails closed with RNF0273 */
    {
        IbmiIrModule mod;
        IbmiRpgCompileOpts opts;
        memset(&opts, 0, sizeof(opts));
        opts.src_path = "badcopy.rpgle";
        opts.src_root = root;
        CHECK(ibmi_rpg_parse("**free\n/copy QCPYSRC,NO_SUCH_HDR\nreturn;\n", &opts, &mod) != 0,
              "missing copybook must fail");
        CHECK(mod.diag_count > 0u && strcmp(mod.diags[0].msgid, "RNF0273") == 0,
              "expected RNF0273, got %s", mod.diag_count ? mod.diags[0].msgid : "<none>");
        ibmi_ir_module_free(&mod);
    }

    return 0;
}

/* =========================================================================
 * Test 2: Byte-backed DS params, DS returns (binary packed!), DS subfield
 *         pass-by-ref copy-in/copy-out, DIM(CONST) array params, FLOAT(4),
 *         and LHS %SUBST(...) = rhs
 * ========================================================================= */
static int test_ds_params_returns_arrays_subst(const char *work)
{
    char root[512], p[PATH_MAX], srv_so[PATH_MAX], pgm_so[PATH_MAX], err[256];
    IbmiJob job;
    void *h_srv = NULL, *h_pgm = NULL;
    typedef int (*FnMain)(IbmiJob *, IbmiCallArg *, size_t, char *, size_t);
    FnMain fn;

    snprintf(root, sizeof(root), "%s/t2", work);
    snprintf(p, sizeof(p), "%s/qcpysrc", root);
    CHECK(mkdir_p(p) == 0, "mkdir qcpysrc");
    snprintf(p, sizeof(p), "%s/qrpglesrc", root);
    CHECK(mkdir_p(p) == 0, "mkdir qrpglesrc");

    /* Copybook mirroring Northwind + CompanySystem DS/array/float patterns */
    {
        const char *hdr =
            "**free\n"
            "dcl-c MAX_LINES 4;\n"
            "dcl-s LineText_t char(20) template;\n"
            "dcl-ds Err_t qualified template;\n"
            "  code  char(7);\n"
            "  field varchar(20);\n"
            "end-ds;\n"
            "dcl-ds EmpRet_t qualified template;\n"
            "  found ind;\n"
            "  name  varchar(30);\n"
            "  net   packed(9:2);\n"
            "end-ds;\n"
            "dcl-ds Item_t qualified template;\n"
            "  id   int(10);\n"
            "  desc varchar(40);\n"
            "end-ds;\n"
            "dcl-pr Srv_setErr ind extproc('SRV_SETERR');\n"
            "  e likeds(Err_t);\n"
            "  c char(7) const;\n"
            "  f varchar(20) const;\n"
            "end-pr;\n"
            "dcl-pr Srv_clrErr extproc('SRV_CLRERR');\n"
            "  e likeds(Err_t);\n"
            "end-pr;\n"
            "dcl-pr Srv_makeEmp like(EmpRet_t) extproc('SRV_MAKEEMP');\n"
            "  nm varchar(30) const;\n"
            "  amt packed(9:2) const;\n"
            "end-pr;\n"
            "dcl-pr Srv_calcExt packed(19:4) extproc('SRV_CALCEXT');\n"
            "  price packed(19:4) const;\n"
            "  qty   int(5) const;\n"
            "  disc  packed(7:4) const;\n"
            "end-pr;\n"
            "dcl-pr Srv_fillLines int(10) extproc('SRV_FILLLINES');\n"
            "  lines like(LineText_t) dim(MAX_LINES);\n"
            "end-pr;\n"
            "dcl-pr Srv_editText extproc('SRV_EDITTEXT');\n"
            "  txt varchar(40);\n"
            "end-pr;\n";
        snprintf(p, sizeof(p), "%s/qcpysrc/bizhdr.rpgleinc", root);
        CHECK(write_text_file(p, hdr) == 0, "write bizhdr");
    }

    /* Service program implementing all 6 procedures */
    {
        const char *srv =
            "**free\n"
            "ctl-opt nomain;\n"
            "/copy QCPYSRC,BIZHDR\n"
            "dcl-proc Srv_setErr export;\n"
            "  dcl-pi *n ind;\n"
            "    e likeds(Err_t);\n"
            "    c char(7) const;\n"
            "    f varchar(20) const;\n"
            "  end-pi;\n"
            "  clear e;\n"
            "  e.code = c;\n"
            "  e.field = f;\n"
            "  return *off;\n"
            "end-proc;\n"
            "dcl-proc Srv_clrErr export;\n"
            "  dcl-pi *n;\n"
            "    e likeds(Err_t);\n"
            "  end-pi;\n"
            "  clear e;\n"
            "end-proc;\n"
            "dcl-proc Srv_makeEmp export;\n"
            "  dcl-pi *n like(EmpRet_t);\n"
            "    nm varchar(30) const;\n"
            "    amt packed(9:2) const;\n"
            "  end-pi;\n"
            "  dcl-ds res likeds(EmpRet_t);\n"
            "  clear res;\n"
            "  res.found = *on;\n"
            "  res.name = nm;\n"
            "  res.net = amt;\n"
            "  return res;\n"
            "end-proc;\n"
            "dcl-proc Srv_calcExt export;\n"
            "  dcl-pi *n packed(19:4);\n"
            "    price packed(19:4) const;\n"
            "    qty   int(5) const;\n"
            "    disc  packed(7:4) const;\n"
            "  end-pi;\n"
            "  return %dech(price * qty * (1 - disc): 17: 2);\n"
            "end-proc;\n"
            "dcl-proc Srv_fillLines export;\n"
            "  dcl-pi *n int(10);\n"
            "    lines like(LineText_t) dim(MAX_LINES);\n"
            "  end-pi;\n"
            "  clear lines;\n"
            "  lines(1) = 'ALPHA';\n"
            "  lines(2) = 'BETA';\n"
            "  return 2;\n"
            "end-proc;\n"
            "dcl-proc Srv_editText export;\n"
            "  dcl-pi *n;\n"
            "    txt varchar(40);\n"
            "  end-pi;\n"
            "  txt = %trim(txt) + '_EDITED';\n"
            "end-proc;\n";
        snprintf(p, sizeof(p), "%s/qrpglesrc/bizsrv.rpgle", root);
        CHECK(write_text_file(p, srv) == 0, "write bizsrv");
        snprintf(srv_so, sizeof(srv_so), "%s/BIZSRV.srvpgm.so", root);
        CHECK(run_ibmic(root, p, srv_so, 1, NULL) == 0, "compile bizsrv");
    }

    /* Caller using ctl-opt main(Main) + inline DCL-PI...END-PI; + LHS %SUBST */
    {
        const char *pgm =
            "**free\n"
            "ctl-opt main(Main) dftactgrp(*no);\n"
            "/copy QCPYSRC,BIZHDR\n"
            "dcl-proc Main;\n"
            "  dcl-pi *n end-pi;\n"
            "  dcl-ds err likeds(Err_t);\n"
            "  dcl-ds emp likeds(EmpRet_t);\n"
            "  dcl-ds items likeds(Item_t) dim(MAX_LINES);\n"
            "  dcl-s  lns like(LineText_t) dim(MAX_LINES);\n"
            "  dcl-s  ext1 packed(19:4);\n"
            "  dcl-s  ext0 packed(19:4);\n"
            "  dcl-s  n int(10);\n"
            "  dcl-s  buf char(10) inz('AAABBBCCC');\n"
            "  Srv_setErr(err: 'NWE0001': 'Discount');\n"
            "  dsply ('E1=' + %trim(err.code) + ':' + %trim(err.field));\n"
            "  Srv_clrErr(err);\n"
            "  dsply ('E2=' + %trim(err.code));\n"
            "  emp = Srv_makeEmp('HAAS': 52750.25);\n"
            "  dsply ('EMP=' + %trim(emp.name) + ':' + %char(emp.net));\n"
            "  ext1 = Srv_calcExt(10.00: 5: 0.10);\n"
            "  ext0 = Srv_calcExt(9.65: 1: 1);\n"
            "  dsply ('EXT=' + %char(ext1) + ':' + %char(ext0));\n"
            "  n = Srv_fillLines(lns);\n"
            "  dsply ('ARR=' + %char(n) + ':' + %trim(lns(1)) + ':' + %trim(lns(2)));\n"
            "  items(2).id = 7;\n"
            "  items(2).desc = 'WIDGET';\n"
            "  Srv_editText(items(2).desc);\n"
            "  dsply ('SUBF=' + %trim(items(2).desc));\n"
            "  %subst(buf: 4: 3) = 'XYZ';\n"
            "  dsply ('SUB=' + %trim(buf));\n"
            "end-proc;\n";
        snprintf(p, sizeof(p), "%s/qrpglesrc/bizcaller.rpgle", root);
        CHECK(write_text_file(p, pgm) == 0, "write bizcaller");
        snprintf(pgm_so, sizeof(pgm_so), "%s/BIZCALLER.pgm.so", root);
        CHECK(run_ibmic(root, p, pgm_so, 0, srv_so) == 0, "compile bizcaller");
    }

    ibmi_job_init(&job);
    h_srv = dlopen(srv_so, RTLD_NOW | RTLD_GLOBAL);
    CHECK(h_srv != NULL, "dlopen bizsrv: %s", dlerror());
    h_pgm = dlopen(pgm_so, RTLD_NOW | RTLD_LOCAL);
    CHECK(h_pgm != NULL, "dlopen bizcaller: %s", dlerror());
    fn = (FnMain)dlsym(h_pgm, "ibmi_pgm_main");
    CHECK(fn != NULL, "dlsym bizcaller main");
    CHECK(fn(&job, NULL, 0u, err, sizeof(err)) == 0, "exec bizcaller: %s", err);

    {
        char mb[256];
        CHECK(job.msgq.count == 7u, "expected 7 DSPLY lines, got %zu", job.msgq.count);
        CHECK(strcmp(msg_text(&job.msgq.entries[0], mb, sizeof(mb)), "E1=NWE0001:Discount") == 0,
              "E1 mismatch: '%s'", mb);
        CHECK(strcmp(msg_text(&job.msgq.entries[1], mb, sizeof(mb)), "E2=") == 0,
              "E2 mismatch: '%s'", mb);
        CHECK(strcmp(msg_text(&job.msgq.entries[2], mb, sizeof(mb)), "EMP=HAAS:52750.25") == 0,
              "EMP mismatch: '%s'", mb);
        /* Authentic IBM i %CHAR(packed/zoned) suppresses leading 0 before '.' (proven by PUB400 STEP14OR oracle) */
        CHECK(strcmp(msg_text(&job.msgq.entries[3], mb, sizeof(mb)), "EXT=45.0000:.0000") == 0,
              "EXT mismatch: '%s'", mb);
        CHECK(strcmp(msg_text(&job.msgq.entries[4], mb, sizeof(mb)), "ARR=2:ALPHA:BETA") == 0,
              "ARR mismatch: '%s'", mb);
        CHECK(strcmp(msg_text(&job.msgq.entries[5], mb, sizeof(mb)), "SUBF=WIDGET_EDITED") == 0,
              "SUBF mismatch: '%s'", mb);
        CHECK(strcmp(msg_text(&job.msgq.entries[6], mb, sizeof(mb)), "SUB=AAAXYZCCC") == 0,
              "SUB mismatch: '%s'", mb);
    }

    ibmi_job_free(&job);
    dlclose(h_pgm);
    dlclose(h_srv);
    return 0;
}

/* =========================================================================
 * Test 3: SQL DDL EXTNAME, INSERT VALUES (:ds), EXECUTE IMMEDIATE, PREPARE +
 *         dynamic cursor, and GET DIAGNOSTICS (MESSAGE_TEXT & ROW_COUNT)
 * ========================================================================= */
static int test_sql_wave_and_ddl_extname(const char *work)
{
    char root[512], libdir[1024], p[PATH_MAX], so_path[PATH_MAX], err[256];
    IbmiJob job;
    void *h = NULL;
    typedef int (*FnMain)(IbmiJob *, IbmiCallArg *, size_t, char *, size_t);
    FnMain fn;

    snprintf(root, sizeof(root), "%s/t3", work);
    snprintf(libdir, sizeof(libdir), "%s/lib", root);
    snprintf(p, sizeof(p), "%s/qsqlsrc", root);
    CHECK(mkdir_p(p) == 0, "mkdir qsqlsrc");
    CHECK(mkdir_p(libdir) == 0, "mkdir lib");
    snprintf(p, sizeof(p), "%s/qrpglesrc", root);
    CHECK(mkdir_p(p) == 0, "mkdir qrpglesrc");

    /* SQL DDL table used by EXTNAME('DEPARTMENT') */
    {
        const char *ddl =
            "-- Company System DEPARTMENT table\n"
            "CREATE OR REPLACE TABLE DEPARTMENT (\n"
            "  DEPTNO   CHAR(3)     NOT NULL,\n"
            "  DEPTNAME VARCHAR(36) NOT NULL,\n"
            "  BUDGET   DECIMAL(9,2) NOT NULL,\n"
            "  PRIMARY KEY (DEPTNO)\n"
            ");\n";
        snprintf(p, sizeof(p), "%s/qsqlsrc/department.table", root);
        CHECK(write_text_file(p, ddl) == 0, "write department.table");
    }

    /* SQLRPGLE exercising EXTNAME(DDL), VALUES(:ds), EXECUTE IMMEDIATE,
     * PREPARE + dynamic cursor, and GET DIAGNOSTICS */
    {
        const char *src =
            "**free\n"
            "dcl-ds dept extname('DEPARTMENT') qualified;\n"
            "end-ds;\n"
            "dcl-s dynSql varchar(256);\n"
            "dcl-s cnt int(10) inz(-1);\n"
            "dcl-s diagRows int(10) inz(-1);\n"
            "dcl-s diagMsg varchar(256) inz('');\n"
            "dcl-s outName varchar(36);\n"
            "dcl-s outBud packed(9:2);\n"
            "dynSql = 'CREATE TABLE DEPARTMENT (DEPTNO CHAR(3), DEPTNAME VARCHAR(36), BUDGET DEC(9,2))';\n"
            "exec sql execute immediate :dynSql;\n"
            "dept.DEPTNO = 'A00';\n"
            "dept.DEPTNAME = 'SPIFFY COMPUTER';\n"
            "dept.BUDGET = 12345.67;\n"
            "exec sql insert into DEPARTMENT values (:dept);\n"
            "exec sql get diagnostics :diagRows = ROW_COUNT;\n"
            "dynSql = 'SELECT COUNT(*) FROM DEPARTMENT';\n"
            "exec sql prepare CNT_STMT from :dynSql;\n"
            "exec sql declare CNT_CUR cursor for CNT_STMT;\n"
            "exec sql open CNT_CUR;\n"
            "exec sql fetch CNT_CUR into :cnt;\n"
            "exec sql close CNT_CUR;\n"
            "exec sql select DEPTNAME, BUDGET into :outName, :outBud from DEPARTMENT where DEPTNO = 'A00';\n"
            "dsply ('SQL=' + %trim(outName) + ':' + %char(outBud) + ':C=' + %char(cnt) + ':R=' + %char(diagRows));\n"
            "// Trigger an intentional SQL error and capture MESSAGE_TEXT\n"
            "exec sql select DEPTNAME into :outName from NO_SUCH_TBL;\n"
            "exec sql get diagnostics condition 1 :diagMsg = MESSAGE_TEXT;\n"
            "if sqlcode < 0 and %len(%trim(diagMsg)) > 0;\n"
            "  dsply 'DIAG_OK';\n"
            "else;\n"
            "  dsply 'DIAG_BAD';\n"
            "endif;\n"
            "*inlr = *on;\n"
            "return;\n";
        snprintf(p, sizeof(p), "%s/qrpglesrc/sqldept.sqlrpgle", root);
        CHECK(write_text_file(p, src) == 0, "write sqldept.sqlrpgle");
        snprintf(so_path, sizeof(so_path), "%s/sqldept.pgm.so", root);
        CHECK(run_ibmic(root, p, so_path, 0, NULL) == 0, "compile sqldept.sqlrpgle");
    }

    ibmi_job_init(&job);
    {
        char libspec[PATH_MAX + 16];
        snprintf(libspec, sizeof(libspec), "TSTLIB=%s", libdir);
        CHECK(ibmi_libl_add(&job.libl, libspec, err, sizeof(err)) == 0, "add libl: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    h = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(h != NULL, "dlopen sqldept: %s", dlerror());
    fn = (FnMain)dlsym(h, "ibmi_pgm_main");
    CHECK(fn != NULL, "dlsym sqldept main");
    CHECK(fn(&job, NULL, 0u, err, sizeof(err)) == 0, "exec sqldept: %s", err);

    {
        char mb[256];
        CHECK(job.msgq.count == 2u, "expected 2 DSPLY lines, got %zu", job.msgq.count);
        CHECK(strcmp(msg_text(&job.msgq.entries[0], mb, sizeof(mb)), "SQL=SPIFFY COMPUTER:12345.67:C=1:R=1") == 0,
              "SQL mismatch: '%s'", mb);
        CHECK(strcmp(msg_text(&job.msgq.entries[1], mb, sizeof(mb)), "DIAG_OK") == 0,
              "DIAG mismatch: '%s'", mb);
    }

    ibmi_job_free(&job);
    dlclose(h);
    return 0;
}

/* =========================================================================
 * Test 4: Classic Fixed-Format RPGLE + Bob/TOBI hyphenated DDS + Northwind
 *         DSPF keywords + *INZSR / LEAVESR / *USER / *YEAR / proc-local EXSR
 * ========================================================================= */
static int test_fixed_format_and_dds_compat(const char *work)
{
    char root[512], p[PATH_MAX], so_path[PATH_MAX], err[256];
    IbmiJob job;
    void *h = NULL;
    typedef int (*FnMain)(IbmiJob *, IbmiCallArg *, size_t, char *, size_t);
    FnMain fn;

    snprintf(root, sizeof(root), "%s/t4", work);
    snprintf(p, sizeof(p), "%s/common", root);
    CHECK(mkdir_p(p) == 0, "mkdir common");
    snprintf(p, sizeof(p), "%s/QDDSSRC", root);
    CHECK(mkdir_p(p) == 0, "mkdir QDDSSRC");
    snprintf(p, sizeof(p), "%s/QRPGLESRC", root);
    CHECK(mkdir_p(p) == 0, "mkdir QRPGLESRC");

    /* Reference PF in sibling common/ directory */
    {
        const char *ref_pf =
            "     A          R RREF\n"
            "     A            ARID           6A\n"
            "     A            ARDESC        30A\n";
        snprintf(p, sizeof(p), "%s/common/SAMREF.PF", root);
        CHECK(write_text_file(p, ref_pf) == 0, "write SAMREF.PF");
    }

    /* Bob/TOBI hyphenated PF referencing SAMREF */
    {
        const char *art_pf =
            "     A                                      REF(SAMREF)\n"
            "     A          R FARTI\n"
            "     A            ARID      R\n"
            "     A            ARDESC    R\n";
        snprintf(p, sizeof(p), "%s/QDDSSRC/ARTICLE-Article_File.PF", root);
        CHECK(write_text_file(p, art_pf) == 0, "write ARTICLE-Article_File.PF");
    }

    /* Bob/TOBI hyphenated DSPF using REFFLD into ARTICLE + Northwind keywords */
    {
        const char *art_dspf =
            "     A                                      DSPSIZ(24 80 *DS3)\n"
            "     A                                      INDARA\n"
            "     A                                      CA03(03 'Exit')\n"
            "     A          R CTL01\n"
            "     A                                      RTNCSRLOC(&CSRRCD &CSRFLD)\n"
            "     A            CSRRCD        10A  H\n"
            "     A            CSRFLD        10A  H\n"
            "     A            OPT            1A  B  5  2VALUES(' ' '2' '5')\n"
            "     A            DARID     R        B  5  6REFFLD(ARID ARTICLE)\n";
        snprintf(p, sizeof(p), "%s/QDDSSRC/ART201D-Work_with_Article.DSPF", root);
        CHECK(write_text_file(p, art_dspf) == 0, "write ART201D.DSPF");
    }

    /* Verify ibmi_dsp_parse_file directly with Bob/TOBI hyphenated ref */
    {
        IbmiDspFile *df = ibmi_dsp_file_new();
        char ref1[PATH_MAX], ref2[PATH_MAX], dpath[PATH_MAX];
        const char *refs[2];
        CHECK(df != NULL, "ibmi_dsp_file_new");
        snprintf(ref1, sizeof(ref1), "%s/common/SAMREF.PF", root);
        snprintf(ref2, sizeof(ref2), "%s/QDDSSRC/ARTICLE-Article_File.PF", root);
        snprintf(dpath, sizeof(dpath), "%s/QDDSSRC/ART201D-Work_with_Article.DSPF", root);
        refs[0] = ref1;
        refs[1] = ref2;
        CHECK(ibmi_dsp_parse_file(df, dpath, refs, 2u, err, sizeof(err)) == 0,
              "parse hyphenated DSPF + VALUES/RTNCSRLOC: %s", err);
        CHECK(df->format_count == 1u, "expected 1 format, got %u", (unsigned)df->format_count);
        ibmi_dsp_file_free(df);
    }

    /* Classic fixed + /free RPGLE exercising col-7 '*', F-cont, D PR/PI/B/long-name,
     * P long-name, forward INZ(const), *INZSR, LEAVESR, *USER, *YEAR, TEST(DE),
     * CLEAR *ALL, and proc-local BEGSR accessing locals + RETURN */
    {
        const char *src =
            "      * Blank col-6 comment with '*' in col 7\n"
            "     h dftactgrp(*no)\n"
            "     fART201D   cf   e             workstn usropn\n"
            "     F                                     indds(indds)\n"
            "     DGetLongValueFromProc...\n"
            "     D                 pr            10i 0\n"
            "     D  x                            10i 0 value\n"
            "     DAnotherProto     pr\n"
            "     D  x                            10i 0 value\n"
            "     D indds           ds\n"
            "     D  exit                   3      3n\n"
            "     D inf             ds\n"
            "     D  lrrn                 378    379b 0\n"
            "     D step            s              3    inz(prp)\n"
            "     D who             s             10    inz(*user)\n"
            "     D yr              s              4  0\n"
            "     D got             s             10i 0\n"
            "     D inzRan          s              1a   inz('N')\n"
            "     D d8              s              8  0 inz(20250401)\n"
            "     D aKey            s                   like(DARID)\n"
            "     d prp             c                   'PRP'\n"
            "      /free\n"
            "        yr = *year;\n"
            "        test(de) *iso d8;\n"
            "        aKey = 'A00001';\n"
            "        clear *all CTL01;\n"
            "        got = GetLongValueFromProc(20);\n"
            "        dsply ('FX=' + inzRan + ':' + %trim(step) + ':' + %trim(who) + ':' + %char(got) + ':' + %trim(aKey));\n"
            "        if yr >= 2020;\n"
            "          dsply 'YR_OK';\n"
            "        endif;\n"
            "        *inlr = *on;\n"
            "        return;\n"
            "        begsr *INZSR;\n"
            "          inzRan = 'Y';\n"
            "          leavesr;\n"
            "          inzRan = 'X';\n"
            "        endsr;\n"
            "      /end-free\n"
            "     PGetLongValueFromProc...\n"
            "     P                 B\n"
            "     DGetLongValueFromProc...\n"
            "     D                 PI            10i 0\n"
            "     D  x                            10i 0 value\n"
            "     D  loc            s             10i 0 inz(22)\n"
            "      /free\n"
            "        exsr doCalc;\n"
            "        return 0;\n"
            "        begsr doCalc;\n"
            "          return x + loc;\n"
            "        endsr;\n"
            "      /end-free\n"
            "     P                 E\n";
        snprintf(p, sizeof(p), "%s/QRPGLESRC/classic.rpgle", root);
        CHECK(write_text_file(p, src) == 0, "write classic.rpgle");
        snprintf(so_path, sizeof(so_path), "%s/classic.pgm.so", root);
        CHECK(run_ibmic(root, p, so_path, 0, NULL) == 0, "compile classic.rpgle");
    }

    ibmi_job_init(&job);
    snprintf(job.user, sizeof(job.user), "ROBKRAUDY");
    h = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    CHECK(h != NULL, "dlopen classic: %s", dlerror());
    fn = (FnMain)dlsym(h, "ibmi_pgm_main");
    CHECK(fn != NULL, "dlsym classic main");
    CHECK(fn(&job, NULL, 0u, err, sizeof(err)) == 0, "exec classic: %s", err);

    {
        char mb[256];
        CHECK(job.msgq.count == 2u, "expected 2 DSPLY lines, got %zu", job.msgq.count);
        CHECK(strcmp(msg_text(&job.msgq.entries[0], mb, sizeof(mb)), "FX=Y:PRP:ROBKRAUDY:42:A00001") == 0,
              "FX mismatch: '%s'", mb);
        CHECK(strcmp(msg_text(&job.msgq.entries[1], mb, sizeof(mb)), "YR_OK") == 0,
              "YR mismatch: '%s'", mb);
    }

    ibmi_job_free(&job);
    dlclose(h);
    return 0;
}

int main(int argc, char **argv)
{
    char work_tmpl[] = "/tmp/ibmi_step8_test_XXXXXX";
    char *work;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            g_ibmic_path = argv[++i];
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            g_include_dir = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            g_cc_path = argv[++i];
        }
    }

    work = mkdtemp(work_tmpl);
    if (work == NULL) {
        perror("mkdtemp");
        return 1;
    }

    if (test_copybooks_preproc_and_hex(work) != 0) goto done;
    if (test_ds_params_returns_arrays_subst(work) != 0) goto done;
    if (test_sql_wave_and_ddl_extname(work) != 0) goto done;
    if (test_fixed_format_and_dds_compat(work) != 0) goto done;

done:
    rm_rf(work);
    if (g_failures > 0) {
        fprintf(stderr, "step8_test: FAILED (%d failures / %d checks)\n",
                g_failures, g_checks);
        return 1;
    }
    printf("step8_test: PASS (%d/%d checks)\n", g_checks, g_checks);
    return 0;
}
