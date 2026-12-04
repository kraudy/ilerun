/* Step 3A Differential, Build Engine, Portable CL, RPGLE, 5250 & PG Test Suite.
 *
 * Links ONLY against build/libibmi.a + -ldl (ZERO PowerPC-AS headers or
 * symbols).  Exercises every Step 3A workstream:
 *   1. Authentic IBM i CL keyword parser & 21-command table spec coverage.
 *   2. Real DDS & SQL Linux builders (CRTLIB, CRTPF, CRTLF, CRTDSPF on repo
 *      DDS files; MasterCompiler CRTSRCPF+ADDPFM+CPYFRMSTMF->CRTPF staging;
 *      CRTDTAARA (*CHAR, *DEC, *LGL); CRTBNDDIR+ADDBNDDIRE; RUNSQL+RUNSQLSTM).
 *   3. Portable CL Build Program E2E (BUILDAPP.pgm.clle compiled via CRTBNDCL
 *      and executed via ibmi_job_call_native -> builds PF, DTAARA, SQL rows,
 *      C .pgm.so, and RPGLE .pgm.so, then executes compiled programs).
 *   4. CRTCMOD + CRTSRVPGM (EXPORT(*SRCFILE) .bnd) + CRTPGM + CRTBNDRPG Slice 0
 *      (packed/int arithmetic, if/for, dsply->msgq) + fail-closed RNF sev-30
 *      diagnostics with accurate line numbers (and no bogus .so emitted).
 *   5. ibmitermd --headless interactive 5250 E2E (WRKMBRPDM opt 5/14, F4
 *      CRTPF prompt, CALL .pgm.so, DSPJOBLOG, structured stderr logging).
 *   6. ppcrun --pg fail-closed negative checks & ibmilib cl CLI smoke test.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../src/ebcdic_tables.h"
#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_dsp.h"
#include "ibmi_dt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"
#include "ibmi_term.h"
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
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int dir_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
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

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int fd_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static ssize_t fd_read_line(int fd, char *buf, size_t cap)
{
    size_t len = 0;
    if (cap < 2u) return -1;
    for (;;) {
        char ch = 0;
        ssize_t n = read(fd, &ch, 1u);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            buf[len] = '\0';
            return (ssize_t)len;
        }
        if (ch == '\n') {
            buf[len] = '\0';
            return (ssize_t)len;
        }
        if (len + 1u >= cap) return -1;
        buf[len++] = ch;
    }
}

static Json *read_next_ndjson(int fd, char *line_buf, size_t line_cap,
                              char *err, size_t err_size)
{
    ssize_t n = fd_read_line(fd, line_buf, line_cap);
    if (n <= 0) {
        snprintf(err, err_size, "EOF or read error waiting for NDJSON frame");
        return NULL;
    }
    return json_parse(line_buf, (size_t)n, err, err_size);
}

static const char *json_obj_str(const Json *obj, const char *key,
                                const char *dft)
{
    return json_object_string(obj, key, dft);
}

static int json_obj_int(const Json *obj, const char *key, int dft)
{
    return (int)json_object_number(obj, key, (int64_t)dft);
}

static int json_screen_contains(const Json *msg, const char *needle)
{
    const Json *lines = json_object_get(msg, "lines");
    size_t i, n;
    if (lines != NULL && json_type(lines) == JSON_ARRAY) {
        n = json_array_size(lines);
        for (i = 0; i < n; i++) {
            const Json *ln = json_array_get(lines, i);
            if (ln != NULL && json_type(ln) == JSON_STRING) {
                const char *s = json_string(ln);
                if (s != NULL && strstr(s, needle) != NULL) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

/* Find the 1-based subfile RRN on WRKMBRPDM whose line contains member_name.
 * WRKMBRPDM subfile rows start on screen row 7 (index 6 in 0-based lines[]). */
static int find_wrkmbrpdm_rrn(const Json *msg, const char *member_name)
{
    const Json *lines = json_object_get(msg, "lines");
    size_t i, n;
    if (lines == NULL || json_type(lines) != JSON_ARRAY) {
        return -1;
    }
    n = json_array_size(lines);
    for (i = 6u; i < n && i < 18u; i++) {
        const Json *ln = json_array_get(lines, i);
        if (ln != NULL && json_type(ln) == JSON_STRING) {
            const char *s = json_string(ln);
            if (s != NULL && strstr(s, member_name) != NULL) {
                return (int)(i - 6u + 1u);
            }
        }
    }
    return -1;
}

static const IbmiStoreField *find_layout_field(const IbmiStoreLayout *lay,
                                               const char *name)
{
    uint32_t i;
    for (i = 0; i < lay->field_count; i++) {
        if (strcmp(lay->fields[i].name, name) == 0) {
            return &lay->fields[i];
        }
    }
    return NULL;
}

static int run_cmd_capture(char *const argv[], char *out_buf, size_t out_cap,
                           char *err_buf, size_t err_cap, int *exit_code_out)
{
    int out_p[2] = {-1, -1};
    int err_p[2] = {-1, -1};
    pid_t pid;
    int status = 0;
    size_t olen = 0, elen = 0;

    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    if (err_buf && err_cap > 0) err_buf[0] = '\0';

    if (pipe(out_p) != 0) {
        return -1;
    }
    if (pipe(err_p) != 0) {
        close(out_p[0]);
        close(out_p[1]);
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }
        dup2(out_p[1], STDOUT_FILENO);
        dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(out_p[1]);
    close(err_p[1]);

    for (;;) {
        char tmp[512];
        ssize_t n = read(out_p[0], tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (out_buf && olen + 1u < out_cap) {
            size_t cp = (size_t)n;
            if (olen + cp >= out_cap) cp = out_cap - 1u - olen;
            memcpy(out_buf + olen, tmp, cp);
            olen += cp;
            out_buf[olen] = '\0';
        }
    }
    for (;;) {
        char tmp[512];
        ssize_t n = read(err_p[0], tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (err_buf && elen + 1u < err_cap) {
            size_t cp = (size_t)n;
            if (elen + cp >= err_cap) cp = err_cap - 1u - elen;
            memcpy(err_buf + elen, tmp, cp);
            elen += cp;
            err_buf[elen] = '\0';
        }
    }
    close(out_p[0]);
    close(err_p[0]);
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

static int init_job_and_ctx(IbmiJob *job, IbmiBuildCtx *ctx,
                            const char *lib_root, const char *base_lib,
                            const char *src_root, const char *repo_root,
                            const char *cc_bin)
{
    char qgpl_dir[512], spec[600], inc_dir[512], err[256];
    static char s_inc_dirs[4][512];
    static unsigned s_inc_idx;
    char *inc_slot = s_inc_dirs[s_inc_idx++ & 3u];

    ibmi_job_init(job);
    ibmi_job_set_user(job, "STEP3A");
    snprintf(qgpl_dir, sizeof(qgpl_dir), "%s/%s", lib_root, base_lib);
    if (mkdir(lib_root, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    if (mkdir(qgpl_dir, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    snprintf(spec, sizeof(spec), "%s=%s", base_lib, qgpl_dir);
    if (ibmi_job_add_lib(job, spec, err, sizeof(err)) != 0) {
        fprintf(stderr, "init_job_and_ctx add_lib failed: %s\n", err);
        return -1;
    }
    ibmi_job_set_curlib(job, base_lib);
    ibmi_build_ctx_init(ctx, job);
    ctx->src_root = src_root;
    ctx->cc_path = cc_bin;
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    snprintf(inc_slot, 512u, "%s", inc_dir);
    ctx->include_dir = inc_slot;
    return 0;
}

/* ------------------------------------------------------------------ */
/* 1. CL Keyword Parser & 21-Command Table Spec Tests                 */
/* ------------------------------------------------------------------ */

static int test_cl_parser_and_specs(void)
{
    static const char *const expected_cmds[] = {
        "CRTLIB", "CRTPF", "CRTLF", "CRTDSPF", "CRTDTAARA",
        "CRTSRCPF", "ADDPFM", "CPYFRMSTMF", "RUNSQLSTM", "RUNSQL",
        "CRTBNDDIR", "ADDBNDDIRE", "CRTBNDC", "CRTCMOD", "CRTPGM",
        "CRTSRVPGM", "CRTBNDRPG", "CRTRPGMOD", "CRTSQLRPGI",
        "CRTBNDCL", "CRTCLMOD"
    };
    const size_t n_expected = sizeof(expected_cmds) / sizeof(expected_cmds[0]);
    const IbmiClCmdSpec *specs = NULL;
    size_t spec_count = 0, i;
    IbmiBuildClParsed p;
    char err[256];
    char lib[32], obj[32];
    char items[16][256];
    size_t nitems = 0;

    /* Spec table completeness. */
    specs = ibmi_build_all_specs(&spec_count);
    CHECK(specs != NULL && spec_count >= n_expected,
          "expected >= %zu build specs, got %zu", n_expected, spec_count);

    for (i = 0; i < n_expected; i++) {
        char qsys_cmd[64];
        const IbmiClCmdSpec *sp = ibmi_build_find_spec(expected_cmds[i]);
        CHECK(sp != NULL, "missing spec for %s", expected_cmds[i]);
        CHECK(strcmp(sp->name, expected_cmds[i]) == 0,
              "spec name mismatch for %s", expected_cmds[i]);
        CHECK(sp->title != NULL && sp->title[0] != '\0'
                  && sp->usage != NULL && sp->usage[0] != '\0'
                  && sp->n_params > 0u,
              "incomplete spec metadata for %s", expected_cmds[i]);
        CHECK(ibmi_build_is_command(expected_cmds[i]) == 1,
              "is_command(%s) != 1", expected_cmds[i]);
        snprintf(qsys_cmd, sizeof(qsys_cmd), "QSYS/%s", expected_cmds[i]);
        CHECK(ibmi_build_is_command(qsys_cmd) == 1,
              "is_command(%s) != 1", qsys_cmd);
    }
    CHECK(ibmi_build_is_command("NOTACMD") == 0, "unknown command accepted");
    CHECK(ibmi_build_find_spec("NOTACMD") == NULL, "unknown spec returned");
    CHECK(ibmi_build_is_command("crtpf") == 1, "case-insensitive cmd failed");

    /* Qualified command & parameter names. */
    CHECK(ibmi_build_parse_cl(
              "QSYS/CRTPF FILE(*CURLIB/ORDERS) SRCSTMF('dds/DETORD.PF.dds')",
              &p, err, sizeof(err)) == 0,
          "parse QSYS/CRTPF failed: %s", err);
    CHECK(strcmp(p.cmd_lib, "QSYS") == 0 && strcmp(p.command, "CRTPF") == 0,
          "parsed cmd=%s/%s", p.cmd_lib, p.command);
    CHECK(ibmi_build_cl_get(&p, "file") != NULL
              && strcmp(ibmi_build_cl_get(&p, "FILE"), "*CURLIB/ORDERS") == 0,
          "FILE param mismatch");
    CHECK(ibmi_build_cl_get(&p, "SRCSTMF") != NULL
              && strcmp(ibmi_build_cl_get(&p, "SRCSTMF"),
                        "dds/DETORD.PF.dds") == 0,
          "SRCSTMF param mismatch");

    /* ibmi_build_split_qual tests. */
    CHECK(ibmi_build_split_qual("mylib/orders", lib, sizeof(lib),
                                obj, sizeof(obj)) == 0
              && strcmp(lib, "MYLIB") == 0 && strcmp(obj, "ORDERS") == 0,
          "split_qual LIB/OBJ failed");
    CHECK(ibmi_build_split_qual("*curlib/myobj", lib, sizeof(lib),
                                obj, sizeof(obj)) == 0
              && strcmp(lib, "*CURLIB") == 0 && strcmp(obj, "MYOBJ") == 0,
          "split_qual *CURLIB/OBJ failed");
    CHECK(ibmi_build_split_qual("bareobj", lib, sizeof(lib),
                                obj, sizeof(obj)) == 0
              && lib[0] == '\0' && strcmp(obj, "BAREOBJ") == 0,
          "split_qual bare OBJ failed");
    CHECK(ibmi_build_split_qual("", lib, sizeof(lib), obj, sizeof(obj)) != 0
              && ibmi_build_split_qual("A/B/C", lib, sizeof(lib),
                                       obj, sizeof(obj)) != 0
              && ibmi_build_split_qual("/OBJ", lib, sizeof(lib),
                                       obj, sizeof(obj)) != 0,
          "split_qual accepted malformed qualified names");

    /* List parameter MODULE(M1 M2 M3). */
    CHECK(ibmi_build_parse_cl(
              "CRTPGM PGM(MYLIB/APP) MODULE(MYLIB/M1 M2 M3) ACTGRP(*NEW)",
              &p, err, sizeof(err)) == 0,
          "parse CRTPGM list failed: %s", err);
    CHECK(ibmi_build_cl_get(&p, "MODULE") != NULL, "missing MODULE");
    CHECK(ibmi_build_split_list(ibmi_build_cl_get(&p, "MODULE"),
                                items, 16u, &nitems) == 0
              && nitems == 3u
              && strcmp(items[0], "MYLIB/M1") == 0
              && strcmp(items[1], "M2") == 0
              && strcmp(items[2], "M3") == 0,
          "split_list MODULE mismatch (n=%zu)", nitems);

    /* Nested list OBJ((MYLIB/SRV1 *SRVPGM *IMMED) (MYLIB/M2 *MODULE *DEFER)). */
    CHECK(ibmi_build_parse_cl(
              "ADDBNDDIRE BNDDIR(MYLIB/APPDIR) "
              "OBJ((MYLIB/SRV1 *SRVPGM *IMMED) (MYLIB/M2 *MODULE *DEFER))",
              &p, err, sizeof(err)) == 0,
          "parse nested OBJ list failed: %s", err);
    CHECK(ibmi_build_split_list(ibmi_build_cl_get(&p, "OBJ"),
                                items, 16u, &nitems) == 0
              && nitems == 2u
              && strstr(items[0], "MYLIB/SRV1") != NULL
              && strstr(items[1], "MYLIB/M2") != NULL,
          "nested OBJ split_list mismatch (n=%zu, [0]='%s', [1]='%s')",
          nitems, items[0], items[1]);

    /* Single-quoted string with doubled '' quotes. */
    CHECK(ibmi_build_parse_cl(
              "CRTLIB LIB(MYLIB) TEXT('O''Brien''s ''Test'' Library')",
              &p, err, sizeof(err)) == 0,
          "parse doubled single-quote failed: %s", err);
    CHECK(ibmi_build_cl_get(&p, "TEXT") != NULL
              && strcmp(ibmi_build_cl_get(&p, "TEXT"),
                        "O'Brien's 'Test' Library") == 0,
          "unescaped TEXT='%s'",
          ibmi_build_cl_get(&p, "TEXT") ? ibmi_build_cl_get(&p, "TEXT") : "");

    /* Positional shorthand (CRTLIB MYLIB). */
    CHECK(ibmi_build_parse_cl("CRTLIB MYLIB", &p, err, sizeof(err)) == 0
              && strcmp(p.command, "CRTLIB") == 0
              && p.param_count == 1u
              && strcmp(p.params[0].value, "MYLIB") == 0,
          "positional CRTLIB failed");

    /* Invalid syntax must fail closed. */
    CHECK(ibmi_build_parse_cl("", &p, err, sizeof(err)) != 0,
          "empty command accepted");
    CHECK(ibmi_build_parse_cl("   ", &p, err, sizeof(err)) != 0,
          "whitespace command accepted");
    CHECK(ibmi_build_parse_cl("CRTLIB LIB(MYLIB) TEXT('unterminated)",
                              &p, err, sizeof(err)) != 0,
          "unterminated quote accepted");
    CHECK(ibmi_build_parse_cl("CRTPF FILE(MYLIB/ORDERS", &p, err, sizeof(err)) != 0,
          "unbalanced open paren accepted");
    CHECK(ibmi_build_parse_cl("CRTPF FILE(MYLIB/ORDERS))", &p, err, sizeof(err)) != 0,
          "stray close paren accepted");
    CHECK(ibmi_build_split_list("(A B", items, 16u, &nitems) != 0,
          "split_list accepted unbalanced paren");
    CHECK(ibmi_build_split_list("'unterminated", items, 16u, &nitems) != 0,
          "split_list accepted unterminated quote");

    return 0;
}

/* ------------------------------------------------------------------ */
/* 2. Real DDS & SQL Linux Builders + MasterCompiler Staging          */
/* ------------------------------------------------------------------ */

static int test_real_dds_and_sql_builders(const char *repo_root,
                                          const char *tmp_root,
                                          const char *cc_bin)
{
    char lib_root[512], sql_path[512], cmd[1024], path_buf[600], txt[256];
    char err[256];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    IbmiStoreHandle *h_pf = NULL, *h_lf = NULL, *h_pfm = NULL, *h_sql = NULL;
    const IbmiStoreLayout *lay_pf, *lay_lf, *lay_pfm, *lay_sql;
    uint8_t rec[128], out[128], key[32];
    const IbmiStoreField *f_orid, *f_year, *f_line, *f_arid, *f_qty, *f_price;
    uint32_t pf_rec_len = 0;
    size_t pf_field_count = 0;
    char arid_asc[16], owner_asc[32];
    int64_t val = 0;

    snprintf(lib_root, sizeof(lib_root), "%s/t2_libs", tmp_root);
    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        const char *dds_root = (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root;
        CHECK(init_job_and_ctx(&job, &ctx, lib_root, "QGPL", dds_root, repo_root,
                               cc_bin) == 0,
              "init_job_and_ctx failed");
    }

    /* CRTLIB */
    CHECK(ibmi_build_exec_cl(&ctx, "CRTLIB LIB(BLDLIB) TEXT('Step 3A DDS')",
                             &res) == 0 && res.rc == 0,
          "CRTLIB BLDLIB failed: %s", res.summary);
    snprintf(path_buf, sizeof(path_buf), "%s/BLDLIB", lib_root);
    CHECK(dir_exists(path_buf), "BLDLIB dir not created");

    /* CRTPF on real repo DDS: SAMREF + DETORD (resolves REF(SAMREF)) */
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTPF FILE(BLDLIB/SAMREF) SRCSTMF('dds/SAMREF.PF.dds')",
              &res) == 0 && res.rc == 0,
          "CRTPF SAMREF failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTPF FILE(BLDLIB/DETORD) SRCSTMF('dds/DETORD.PF.dds')",
              &res) == 0 && res.rc == 0,
          "CRTPF DETORD failed: %s", res.summary);

    /* Open DETORD, write a record, chain by PF key (ODLINE, ODORID, ODYEAR). */
    CHECK(ibmi_job_open_file(&job, "BLDLIB", "DETORD", IBMI_STORE_UPDATE,
                             &h_pf, err, sizeof(err)) == 0,
          "open DETORD failed: %s", err);
    lay_pf = ibmi_store_h_layout(h_pf);
    CHECK(lay_pf != NULL && lay_pf->record_length > 0u
              && lay_pf->record_length <= sizeof(rec)
              && lay_pf->key_count == 3u,
          "DETORD layout unexpected (rec_len=%u keys=%zu)",
          lay_pf ? lay_pf->record_length : 0u,
          lay_pf ? lay_pf->key_count : (size_t)0u);

    memset(rec, 0, sizeof(rec));
    f_orid = find_layout_field(lay_pf, "ODORID");
    f_year = find_layout_field(lay_pf, "ODYEAR");
    f_line = find_layout_field(lay_pf, "ODLINE");
    f_arid = find_layout_field(lay_pf, "ODARID");
    f_qty = find_layout_field(lay_pf, "ODQTY");
    f_price = find_layout_field(lay_pf, "ODPRICE");
    CHECK(f_orid && f_year && f_line && f_arid && f_qty && f_price,
          "DETORD missing expected REF fields");

    CHECK(ibmi_sql_encode_store_field_num(10042, rec, lay_pf->record_length, f_orid) == 0
              && ibmi_sql_encode_store_field_num(2026, rec, lay_pf->record_length, f_year) == 0
              && ibmi_sql_encode_store_field_num(7, rec, lay_pf->record_length, f_line) == 0
              && ibmi_sql_encode_store_field_str("ART001", 6u, rec, lay_pf->record_length, f_arid) == 0
              && ibmi_sql_encode_store_field_num(5, rec, lay_pf->record_length, f_qty) == 0
              && ibmi_sql_encode_store_field_num(1995, rec, lay_pf->record_length, f_price) == 0,
          "encode DETORD record failed");
    CHECK(ibmi_store_h_write(h_pf, rec, lay_pf->record_length, NULL) == IBMI_STORE_OK,
          "write DETORD failed");

    /* Key for DETORD: ODLINE (f_line), ODORID (f_orid), ODYEAR (f_year). */
    memcpy(key, rec + f_line->offset, f_line->length);
    memcpy(key + f_line->length, rec + f_orid->offset, f_orid->length);
    memcpy(key + f_line->length + f_orid->length, rec + f_year->offset, f_year->length);
    memset(out, 0, sizeof(out));
    CHECK(ibmi_store_h_chain(h_pf, key,
                             f_line->length + f_orid->length + f_year->length,
                             out, sizeof(out), NULL) == IBMI_STORE_OK,
          "chain DETORD failed");
    CHECK(memcmp(out, rec, lay_pf->record_length) == 0,
          "DETORD chained record bytes mismatch");
    pf_field_count = lay_pf->field_count;
    pf_rec_len = lay_pf->record_length;
    CHECK(ibmi_job_close_file(&job, h_pf) == 0, "close DETORD failed");
    lay_pf = NULL;

    /* CRTLF on dds/DETORD1.LF.dds (resolves PFILE(DETORD)), open & chain by (ODORID, ODLINE). */
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTLF FILE(BLDLIB/DETORD1) SRCSTMF('dds/DETORD1.LF.dds')",
              &res) == 0 && res.rc == 0,
          "CRTLF DETORD1 failed: %s", res.summary);
    CHECK(ibmi_job_open_file(&job, "BLDLIB", "DETORD1", IBMI_STORE_INPUT,
                             &h_lf, err, sizeof(err)) == 0,
          "open DETORD1 failed: %s", err);
    lay_lf = ibmi_store_h_layout(h_lf);
    CHECK(lay_lf != NULL && lay_lf->key_count == 2u,
          "DETORD1 key_count=%zu != 2",
          lay_lf ? lay_lf->key_count : (size_t)0u);
    f_orid = find_layout_field(lay_lf, "ODORID");
    f_line = find_layout_field(lay_lf, "ODLINE");
    f_arid = find_layout_field(lay_lf, "ODARID");
    CHECK(f_orid && f_line && f_arid, "DETORD1 missing ODORID/ODLINE/ODARID");
    memcpy(key, rec + f_orid->offset, f_orid->length);
    memcpy(key + f_orid->length, rec + f_line->offset, f_line->length);
    memset(out, 0, sizeof(out));
    CHECK(ibmi_store_h_chain(h_lf, key, f_orid->length + f_line->length,
                             out, sizeof(out), NULL) == IBMI_STORE_OK,
          "chain DETORD1 LF failed");
    CHECK(ibmi_sql_decode_store_field_str(out, lay_lf->record_length, f_arid,
                                          arid_asc, sizeof(arid_asc)) == 0
              && strcmp(arid_asc, "ART001") == 0,
          "DETORD1 chained ODARID='%s' != ART001", arid_asc);
    CHECK(ibmi_job_close_file(&job, h_lf) == 0, "close DETORD1 failed");

    /* CRTDSPF on tests/data/sample.dspf.dds -> verify parses cleanly! */
    {
        char cwd[512];
        char dspf_cmd[1024];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            size_t clen = strlen(cwd);
            if (clen >= 2u && strcmp(cwd + clen - 2u, "/c") == 0) {
                cwd[clen - 2u] = '\0';
            }
            snprintf(dspf_cmd, sizeof(dspf_cmd),
                     "CRTDSPF FILE(BLDLIB/SAMPLEDSP) SRCSTMF('%s/tests/data/sample.dspf.dds')",
                     cwd);
        } else {
            snprintf(dspf_cmd, sizeof(dspf_cmd),
                     "CRTDSPF FILE(BLDLIB/SAMPLEDSP) SRCSTMF('tests/data/sample.dspf.dds')");
        }
        CHECK(ibmi_build_exec_cl(&ctx, dspf_cmd, &res) == 0 && res.rc == 0,
              "CRTDSPF SAMPLEDSP failed: %s", res.summary);
    }
    CHECK(file_exists(res.output_path), "CRTDSPF output missing: %s", res.output_path);
    {
        IbmiDspFile *df = ibmi_dsp_file_new();
        CHECK(df != NULL, "ibmi_dsp_file_new failed");
        CHECK(ibmi_dsp_parse_file(df, res.output_path, NULL, 0u,
                                  err, sizeof(err)) == 0,
              "parse compiled DSPF failed: %s", err);
        CHECK(ibmi_dsp_find_format(df, "CTL01") != NULL
                  && ibmi_dsp_find_format(df, "KEY01") != NULL,
              "compiled DSPF missing CTL01/KEY01 formats");
        ibmi_dsp_file_free(df);
    }

    /* MasterCompiler staging workflow: CRTSRCPF + ADDPFM + CPYFRMSTMF -> CRTPF SRCFILE/SRCMBR. */
    CHECK(ibmi_build_exec_cl(&ctx, "CRTSRCPF FILE(BLDLIB/QDDSSRC) RCDLEN(112)",
                             &res) == 0 && res.rc == 0,
          "CRTSRCPF failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx, "ADDPFM FILE(BLDLIB/QDDSSRC) MBR(DETORDM) SRCTYPE(PF)",
              &res) == 0 && res.rc == 0,
          "ADDPFM failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CPYFRMSTMF FROMSTMF('dds/DETORD.PF.dds') "
              "TOMBR('/QSYS.LIB/BLDLIB.LIB/QDDSSRC.FILE/DETORDM.MBR')",
              &res) == 0 && res.rc == 0,
          "CPYFRMSTMF failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTPF FILE(BLDLIB/DETORDM) SRCFILE(BLDLIB/QDDSSRC) SRCMBR(DETORDM)",
              &res) == 0 && res.rc == 0,
          "CRTPF from staged SRCFILE/SRCMBR failed: %s", res.summary);
    CHECK(ibmi_job_open_file(&job, "BLDLIB", "DETORDM", IBMI_STORE_INPUT,
                             &h_pfm, err, sizeof(err)) == 0,
          "open staged DETORDM failed: %s", err);
    lay_pfm = ibmi_store_h_layout(h_pfm);
    CHECK(lay_pfm != NULL && lay_pfm->field_count == pf_field_count
              && lay_pfm->record_length == pf_rec_len,
          "staged DETORDM layout mismatch");
    CHECK(ibmi_job_close_file(&job, h_pfm) == 0, "close DETORDM failed");

    /* CRTDTAARA: *CHAR, *DEC, *LGL */
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTDTAARA DTAARA(BLDLIB/APPENV) TYPE(*CHAR) LEN(16) VALUE('PROD')",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTDTAARA *CHAR failed: %s", res.summary);
    CHECK(read_small_file(res.output_path, txt, sizeof(txt)) == 0
              && strstr(txt, "PROD") != NULL,
          "*CHAR dtaara content='%s'", txt);

    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTDTAARA DTAARA(BLDLIB/SEQNO) TYPE(*DEC) LEN(7 0) VALUE(1000)",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTDTAARA *DEC failed: %s", res.summary);
    CHECK(read_small_file(res.output_path, txt, sizeof(txt)) == 0
              && strstr(txt, "1000") != NULL,
          "*DEC dtaara content='%s'", txt);

    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTDTAARA DTAARA(BLDLIB/ACTIVE) TYPE(*LGL) LEN(1) VALUE('1')",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTDTAARA *LGL failed: %s", res.summary);
    CHECK(read_small_file(res.output_path, txt, sizeof(txt)) == 0
              && strstr(txt, "1") != NULL,
          "*LGL dtaara content='%s'", txt);

    /* CRTBNDDIR + ADDBNDDIRE */
    CHECK(ibmi_build_exec_cl(&ctx, "CRTBNDDIR BNDDIR(BLDLIB/APPBND)",
                             &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDDIR failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "ADDBNDDIRE BNDDIR(BLDLIB/APPBND) "
              "OBJ((BLDLIB/MATHSRV *SRVPGM *IMMED))",
              &res) == 0 && res.rc == 0,
          "ADDBNDDIRE failed: %s", res.summary);
    CHECK(read_small_file(res.output_path, txt, sizeof(txt)) == 0
              && strstr(txt, "MATHSRV") != NULL,
          "bnddir missing MATHSRV: '%s'", txt);

    /* RUNSQL + RUNSQLSTM */
    ibmi_job_set_curlib(&job, "BLDLIB");
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "RUNSQL SQL('CREATE TABLE ACCOUNTS (ACCT INT, OWNER CHAR(12), "
              "BAL DEC(7,2), PRIMARY KEY (ACCT));') COMMIT(*NONE)",
              &res) == 0 && res.rc == 0,
          "RUNSQL CREATE TABLE failed: %s", res.summary);

    snprintf(sql_path, sizeof(sql_path), "%s/seed_accounts.sql", tmp_root);
    CHECK(write_text_file(
              sql_path,
              "INSERT INTO ACCOUNTS VALUES (101, 'ALICE       ', 250.50);\n"
              "INSERT INTO ACCOUNTS VALUES (102, 'BOB         ', 900.00);\n"
              "UPDATE ACCOUNTS SET OWNER = 'ALICE_VIP   ', BAL = 375.25 "
              "WHERE ACCT = 101;\n") == 0,
          "write seed_accounts.sql failed");
    snprintf(cmd, sizeof(cmd),
             "RUNSQLSTM SRCSTMF('%s') COMMIT(*NONE)", sql_path);
    CHECK(ibmi_build_exec_cl(&ctx, cmd, &res) == 0 && res.rc == 0,
          "RUNSQLSTM failed: %s", res.summary);

    CHECK(ibmi_job_open_file(&job, "BLDLIB", "ACCOUNTS", IBMI_STORE_INPUT,
                             &h_sql, err, sizeof(err)) == 0,
          "open ACCOUNTS failed: %s", err);
    lay_sql = ibmi_store_h_layout(h_sql);
    CHECK(lay_sql != NULL && ibmi_store_h_record_count(h_sql) == 2u,
          "ACCOUNTS row count=%" PRIu64 " != 2",
          ibmi_store_h_record_count(h_sql));
    {
        uint8_t k4[4] = {0, 0, 0, 101};
        const IbmiStoreField *f_own = find_layout_field(lay_sql, "OWNER");
        const IbmiStoreField *f_bal = find_layout_field(lay_sql, "BAL");
        CHECK(f_own && f_bal, "ACCOUNTS missing OWNER/BAL");
        CHECK(ibmi_store_h_chain(h_sql, k4, 4u, out, sizeof(out), NULL)
                  == IBMI_STORE_OK,
              "chain ACCOUNTS 101 failed");
        CHECK(ibmi_sql_decode_store_field_str(out, lay_sql->record_length,
                                              f_own, owner_asc,
                                              sizeof(owner_asc)) == 0
                  && strcmp(owner_asc, "ALICE_VIP") == 0,
              "ACCOUNTS 101 OWNER='%s' != ALICE_VIP", owner_asc);
        CHECK(ibmi_sql_decode_store_field_num(out, lay_sql->record_length,
                                              f_bal, &val) == 0
                  && val == 37525,
              "ACCOUNTS 101 BAL=%" PRId64 " != 37525", val);
    }
    CHECK(ibmi_job_close_file(&job, h_sql) == 0, "close ACCOUNTS failed");

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 3. Portable CL Build Program End-to-End Test (BUILDAPP.pgm.clle)   */
/* ------------------------------------------------------------------ */

static int test_portable_cl_build_program(const char *repo_root,
                                          const char *tmp_root,
                                          const char *cc_bin)
{
    char lib_root[512], src_dir[512], p_clle[600], p_c[600], p_rpg[600];
    char p_sql[600], p_check[600], cmd[1024], err[256];
    char clle_src[4096];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    IbmiStoreHandle *h_pf = NULL, *h_sql = NULL;
    int32_t in_a = 14, in_b = 28, out_c = 0;
    int32_t rpg_n = 5, rpg_out = 0;
    IbmiCallArg c_args[3], r_args[2];
    uint8_t msg_buf[256];
    int found = 0, saw_dsply = 0;

    snprintf(lib_root, sizeof(lib_root), "%s/t3_libs", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t3_src", tmp_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t3_src failed");

    /* Write C program source (ibmi_pgm_main: out = a + b * 2). */
    snprintf(p_c, sizeof(p_c), "%s/CALCC.c", src_dir);
    CHECK(write_text_file(
              p_c,
              "#include \"ibmi_job.h\"\n"
              "#include <stdint.h>\n"
              "#include <string.h>\n"
              "int ibmi_pgm_main(IbmiJob *job, IbmiCallArg *args, size_t n_args,\n"
              "                  char *err, size_t err_size) {\n"
              "    int32_t a = 0, b = 0, r = 0;\n"
              "    (void)job; (void)err; (void)err_size;\n"
              "    if (n_args >= 3u) {\n"
              "        memcpy(&a, args[0].ptr, 4u);\n"
              "        memcpy(&b, args[1].ptr, 4u);\n"
              "        r = a + b * 2;\n"
              "        memcpy(args[2].ptr, &r, 4u);\n"
              "    }\n"
              "    return 0;\n"
              "}\n") == 0,
          "write CALCC.c failed");

    /* Write Slice 0 RPGLE program source (sum 1..n * 10 + dsply). */
    snprintf(p_rpg, sizeof(p_rpg), "%s/CALCRPG.rpgle", src_dir);
    CHECK(write_text_file(
              p_rpg,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-pi *n;\n"
              "  pLim int(10) const;\n"
              "  pOut int(10);\n"
              "end-pi;\n"
              "dcl-s i int(10);\n"
              "dcl-s acc int(10) inz(0);\n"
              "for i = 1 to pLim;\n"
              "  acc += i * 10;\n"
              "endfor;\n"
              "pOut = acc;\n"
              "dsply 'CALCRPG_OK';\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write CALCRPG.rpgle failed");

    /* Write SQL seed script. */
    snprintf(p_sql, sizeof(p_sql), "%s/SEED.sql", src_dir);
    CHECK(write_text_file(
              p_sql,
              "CREATE TABLE CONFIG (K CHAR(8), V CHAR(16), PRIMARY KEY (K));\n"
              "INSERT INTO CONFIG VALUES ('APPMODE ', 'CLOUD_NATIVE    ');\n"
              "INSERT INTO CONFIG VALUES ('VERSION ', 'STEP3A_V1       ');\n") == 0,
          "write SEED.sql failed");

    /* Write authentic portable IBM i CL build program BUILDAPP.pgm.clle! */
    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        const char *dds_root = (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root;
        snprintf(p_clle, sizeof(p_clle), "%s/BUILDAPP.pgm.clle", src_dir);
        snprintf(clle_src, sizeof(clle_src),
                 "/* Portable IBM i / Linux Application Build Program */\n"
                 "PGM\n"
                 "  DCL VAR(&LIB) TYPE(*CHAR) LEN(10) VALUE('MYLIB')\n"
                 "  CRTLIB LIB(&LIB) TEXT('Built by BUILDAPP')\n"
                 "  CRTPF FILE(&LIB/SAMREF) SRCSTMF('%s/dds/SAMREF.PF.dds')\n"
                 "  CRTPF FILE(&LIB/DETORD) SRCSTMF('%s/dds/DETORD.PF.dds')\n"
                 "  CRTDTAARA DTAARA(&LIB/APPVER) TYPE(*CHAR) LEN(8) VALUE('3A-READY')\n"
                 "  RUNSQLSTM SRCSTMF('%s') COMMIT(*NONE)\n"
                 "  CRTBNDC PGM(&LIB/CALCC) SRCSTMF('%s')\n"
                 "  CRTBNDRPG PGM(&LIB/CALCRPG) SRCSTMF('%s')\n"
                 "ENDPGM\n",
                 dds_root, dds_root, p_sql, p_c, p_rpg);
        CHECK(write_text_file(p_clle, clle_src) == 0, "write BUILDAPP.pgm.clle failed");
    }

    CHECK(init_job_and_ctx(&job, &ctx, lib_root, "MYLIB", repo_root, repo_root,
                           cc_bin) == 0,
          "init_job_and_ctx t3 failed");

    /* Compile BUILDAPP.pgm.clle via CRTBNDCL! */
    snprintf(cmd, sizeof(cmd),
             "CRTBNDCL PGM(MYLIB/BUILDAPP) SRCSTMF('%s')", p_clle);
    CHECK(ibmi_build_exec_cl(&ctx, cmd, &res) == 0 && res.rc == 0,
          "CRTBNDCL BUILDAPP failed: %s (diag0=%s)",
          res.summary, res.diag_count > 0 ? res.diags[0].text : "");
    CHECK(file_exists(res.output_path), "BUILDAPP.pgm.so missing");

    /* Execute BUILDAPP via ibmi_job_call_native()! */
    CHECK(ibmi_job_call_native(&job, "MYLIB", "BUILDAPP", NULL, 0u,
                               err, sizeof(err)) == 0,
          "ibmi_job_call_native(MYLIB/BUILDAPP) failed: %s", err);

    /* Assert ALL built objects exist and work! */
    snprintf(p_check, sizeof(p_check), "%s/MYLIB/APPVER.dtaara", lib_root);
    CHECK(file_exists(p_check), "APPVER.dtaara not created by BUILDAPP");
    snprintf(p_check, sizeof(p_check), "%s/MYLIB/CALCC.pgm.so", lib_root);
    CHECK(file_exists(p_check), "CALCC.pgm.so not created by BUILDAPP");
    snprintf(p_check, sizeof(p_check), "%s/MYLIB/CALCRPG.pgm.so", lib_root);
    CHECK(file_exists(p_check), "CALCRPG.pgm.so not created by BUILDAPP");

    CHECK(ibmi_job_open_file(&job, "MYLIB", "DETORD", IBMI_STORE_INPUT,
                             &h_pf, err, sizeof(err)) == 0,
          "DETORD created by BUILDAPP cannot open: %s", err);
    CHECK(ibmi_job_close_file(&job, h_pf) == 0, "close DETORD failed");

    CHECK(ibmi_job_open_file(&job, "MYLIB", "CONFIG", IBMI_STORE_INPUT,
                             &h_sql, err, sizeof(err)) == 0,
          "CONFIG SQL table created by BUILDAPP cannot open: %s", err);
    CHECK(ibmi_store_h_record_count(h_sql) == 2u,
          "CONFIG row count=%" PRIu64 " != 2",
          ibmi_store_h_record_count(h_sql));
    CHECK(ibmi_job_close_file(&job, h_sql) == 0, "close CONFIG failed");

    /* Call compiled C program CALCC: 14 + 28*2 = 70. */
    c_args[0].ptr = &in_a;  c_args[0].size = sizeof(in_a);  c_args[0].flags = IBMI_ARG_IN;
    c_args[1].ptr = &in_b;  c_args[1].size = sizeof(in_b);  c_args[1].flags = IBMI_ARG_IN;
    c_args[2].ptr = &out_c; c_args[2].size = sizeof(out_c); c_args[2].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "MYLIB", "CALCC", c_args, 3u,
                               err, sizeof(err)) == 0,
          "call CALCC failed: %s", err);
    CHECK(out_c == 70, "CALCC returned %" PRId32 " != 70", out_c);

    /* Clear msgq before calling CALCRPG so we verify its DSPLY message. */
    while (ibmi_msgq_receive(&job.msgq, IBMI_MSG_FMT_RCVM0100,
                             IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                             msg_buf, sizeof(msg_buf), &found) == 0 && found) {
    }

    /* Call compiled RPGLE program CALCRPG: (1+2+3+4+5)*10 = 150. */
    r_args[0].ptr = &rpg_n;   r_args[0].size = sizeof(rpg_n);   r_args[0].flags = IBMI_ARG_IN;
    r_args[1].ptr = &rpg_out; r_args[1].size = sizeof(rpg_out); r_args[1].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "MYLIB", "CALCRPG", r_args, 2u,
                               err, sizeof(err)) == 0,
          "call CALCRPG failed: %s", err);
    CHECK(rpg_out == 150, "CALCRPG returned %" PRId32 " != 150", rpg_out);

    while (ibmi_msgq_receive(&job.msgq, IBMI_MSG_FMT_RCVM0100,
                             IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                             msg_buf, sizeof(msg_buf), &found) == 0 && found) {
        uint32_t dlen = read_be32(msg_buf + 40);
        if (dlen == 10u && memcmp(msg_buf + 48, "CALCRPG_OK", 10u) == 0) {
            saw_dsply = 1;
        }
    }
    CHECK(saw_dsply == 1, "CALCRPG dsply 'CALCRPG_OK' not delivered to msgq");

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 4. CRTCMOD + CRTSRVPGM + CRTPGM + RPGLE Slice 0 & Fail-Closed RNF  */
/* ------------------------------------------------------------------ */

static int test_modules_srvpgm_rpgle_and_diagnostics(const char *repo_root,
                                                     const char *tmp_root,
                                                     const char *cc_bin)
{
    char lib_root[512], src_dir[512], p_addc[600], p_mainc[600], p_bnd[600];
    char p_rpg[600], p_bad_rpg[600], bogus_so[600], cmd[1024], err[256];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    int32_t linked_out = 0;
    IbmiCallArg larg;

    snprintf(lib_root, sizeof(lib_root), "%s/t4_libs", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t4_src", tmp_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t4_src failed");

    CHECK(init_job_and_ctx(&job, &ctx, lib_root, "MODLIB", src_dir, repo_root,
                           cc_bin) == 0,
          "init_job_and_ctx t4 failed");

    /* Service program C module + binder source (.bnd) + caller C module. */
    snprintf(p_addc, sizeof(p_addc), "%s/ADDMOD.c", src_dir);
    CHECK(write_text_file(
              p_addc,
              "static int internal_bias(void) { return 7; }\n"
              "int ibmi_add_helper(int x, int y) {\n"
              "    return x + y + internal_bias();\n"
              "}\n") == 0,
          "write ADDMOD.c failed");

    snprintf(p_bnd, sizeof(p_bnd), "%s/ADDSRV.bnd", src_dir);
    CHECK(write_text_file(
              p_bnd,
              "STRPGMEXP PGMLVL(*CURRENT)\n"
              "  EXPORT SYMBOL('ibmi_add_helper')\n"
              "ENDPGMEXP\n") == 0,
          "write ADDSRV.bnd failed");

    snprintf(p_mainc, sizeof(p_mainc), "%s/MAINMOD.c", src_dir);
    CHECK(write_text_file(
              p_mainc,
              "#include \"ibmi_job.h\"\n"
              "#include <stdint.h>\n"
              "#include <string.h>\n"
              "extern int ibmi_add_helper(int x, int y);\n"
              "int ibmi_pgm_main(IbmiJob *job, IbmiCallArg *args, size_t n_args,\n"
              "                  char *err, size_t err_size) {\n"
              "    int32_t r = ibmi_add_helper(19, 16);\n"
              "    (void)job; (void)err; (void)err_size;\n"
              "    if (n_args >= 1u && args[0].ptr != NULL && args[0].size == 4u) {\n"
              "        memcpy(args[0].ptr, &r, 4u);\n"
              "    }\n"
              "    return 0;\n"
              "}\n") == 0,
          "write MAINMOD.c failed");

    CHECK(ibmi_build_exec_cl(
              &ctx, "CRTCMOD MODULE(MODLIB/ADDMOD) SRCSTMF('ADDMOD.c')",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTCMOD ADDMOD failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTSRVPGM SRVPGM(MODLIB/ADDSRV) MODULE(MODLIB/ADDMOD) "
              "EXPORT(*SRCFILE) SRCSTMF('ADDSRV.bnd')",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTSRVPGM ADDSRV failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx, "CRTCMOD MODULE(MODLIB/MAINMOD) SRCSTMF('MAINMOD.c')",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTCMOD MAINMOD failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(
              &ctx,
              "CRTPGM PGM(MODLIB/LINKED) MODULE(MODLIB/MAINMOD) "
              "BNDSRVPGM(MODLIB/ADDSRV)",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTPGM LINKED failed: %s", res.summary);

    larg.ptr = &linked_out;
    larg.size = sizeof(linked_out);
    larg.flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "MODLIB", "LINKED", &larg, 1u,
                               err, sizeof(err)) == 0,
          "call LINKED failed: %s", err);
    CHECK(linked_out == 42, "LINKED returned %" PRId32 " != 42", linked_out);

    /* RPGLE Slice 0: packed(7:2) + int(10) + if/else + for + dsply -> msgq. */
    snprintf(p_rpg, sizeof(p_rpg), "%s/PRICE.rpgle", src_dir);
    CHECK(write_text_file(
              p_rpg,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-pi *n;\n"
              "  pQty int(10) const;\n"
              "  pUnit packed(7:2) const;\n"
              "  pTotal packed(9:2);\n"
              "end-pi;\n"
              "dcl-s i int(10);\n"
              "dcl-s sum packed(9:2) inz(0);\n"
              "for i = 1 to pQty;\n"
              "  sum += pUnit;\n"
              "endfor;\n"
              "if pQty >= 3;\n"
              "  sum -= 5.00;\n"
              "else;\n"
              "  sum += 1.00;\n"
              "endif;\n"
              "pTotal = sum;\n"
              "dsply pTotal;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write PRICE.rpgle failed");

    CHECK(ibmi_build_exec_cl(
              &ctx, "CRTBNDRPG PGM(MODLIB/PRICE) SRCSTMF('PRICE.rpgle')",
              &res) == 0 && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG PRICE failed: %s", res.summary);

    {
        int32_t qty = 4;
        uint8_t unit_bcd[4], total_bcd[5];
        int64_t decoded_total = 0;
        IbmiCallArg pargs[3];
        uint8_t msg_buf[256];
        int found = 0, saw_total_msg = 0;

        CHECK(ibmi_dec_packed_encode_i64(1250, 7u, unit_bcd, 4u) == 0,
              "encode packed unit failed");
        memset(total_bcd, 0, sizeof(total_bcd));
        pargs[0].ptr = &qty;      pargs[0].size = sizeof(qty);       pargs[0].flags = IBMI_ARG_IN;
        pargs[1].ptr = unit_bcd;  pargs[1].size = sizeof(unit_bcd);  pargs[1].flags = IBMI_ARG_IN;
        pargs[2].ptr = total_bcd; pargs[2].size = sizeof(total_bcd); pargs[2].flags = IBMI_ARG_OUT;

        /* Drain msgq first. */
        while (ibmi_msgq_receive(&job.msgq, IBMI_MSG_FMT_RCVM0100,
                                 IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                                 msg_buf, sizeof(msg_buf), &found) == 0 && found) {
        }

        /* 4 * 12.50 - 5.00 = 45.00 (4500 scaled). */
        CHECK(ibmi_job_call_native(&job, "MODLIB", "PRICE", pargs, 3u,
                                   err, sizeof(err)) == 0,
              "call PRICE failed: %s", err);
        CHECK(ibmi_dec_packed_decode_i64(total_bcd, 5u, 9u, &decoded_total) == 0
                  && decoded_total == 4500,
              "PRICE decoded_total=%" PRId64 " != 4500", decoded_total);

        while (ibmi_msgq_receive(&job.msgq, IBMI_MSG_FMT_RCVM0100,
                                 IBMI_MSG_TYPE_FIRST, 0, IBMI_MSG_ACT_REMOVE,
                                 msg_buf, sizeof(msg_buf), &found) == 0 && found) {
            uint32_t dlen = read_be32(msg_buf + 40);
            if (dlen == 5u && memcmp(msg_buf + 48, "45.00", 5u) == 0) {
                saw_total_msg = 1;
            }
        }
        CHECK(saw_total_msg == 1, "PRICE dsply '45.00' not in msgq");
    }

    /* Fail-closed diagnostics on unsupported RPGLE construct (exec sql on line 5). */
    snprintf(p_bad_rpg, sizeof(p_bad_rpg), "%s/BADRPG.rpgle", src_dir);
    CHECK(write_text_file(
              p_bad_rpg,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-s x int(10) inz(1);\n"
              "x += 1;\n"
              "exec sql select 1 from sysibm.sysdummy1;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write BADRPG.rpgle failed");

    snprintf(cmd, sizeof(cmd),
             "CRTBNDRPG PGM(MODLIB/BADRPG) SRCSTMF('BADRPG.rpgle')");
    CHECK(ibmi_build_exec_cl(&ctx, cmd, &res) != 0 && res.rc != 0,
          "CRTBNDRPG unexpectedly accepted unsupported exec sql");
    CHECK(res.diag_count > 0u, "expected RNF diagnostic on unsupported RPGLE");
    CHECK(strncmp(res.diags[0].msgid, "RNF", 3u) == 0
              && res.diags[0].severity >= 30
              && res.diags[0].line == 5u,
          "unexpected diag: msgid='%s' sev=%d line=%u text='%s'",
          res.diags[0].msgid, res.diags[0].severity,
          res.diags[0].line, res.diags[0].text);
    snprintf(bogus_so, sizeof(bogus_so), "%s/MODLIB/BADRPG.pgm.so", lib_root);
    CHECK(!file_exists(bogus_so),
          "bogus .pgm.so emitted on failed RPGLE compile: %s", bogus_so);

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 5. ibmitermd Headless NDJSON Interactive E2E + Structured stderr   */
/* ------------------------------------------------------------------ */

static int test_ibmitermd_headless_e2e(const char *repo_root,
                                       const char *tmp_root,
                                       const char *ibmitermd_bin,
                                       const char *cc_bin)
{
    char lib_root[512], mylib_dir[544], src_dir[512], stderr_path[512];
    char lib_spec[600], inc_dir[512], p_buf[600], clle_buf[2048];
    char samref_src[512], samref_dst[600], samref_data[8192];
    char line[65536], cmd[1024], err[256], stderr_txt[16384];
    int to_p[2] = {-1, -1}, from_p[2] = {-1, -1};
    pid_t pid;
    int status = 0;
    Json *msg = NULL;
    int rrn_hello = -1, rrn_build = -1;

    snprintf(lib_root, sizeof(lib_root), "%s/t5_libs", tmp_root);
    snprintf(mylib_dir, sizeof(mylib_dir), "%s/MYLIB", lib_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t5_src", tmp_root);
    snprintf(stderr_path, sizeof(stderr_path), "%s/t5_termd.stderr", tmp_root);
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);

    CHECK(mkdir(lib_root, 0755) == 0
              && mkdir(mylib_dir, 0755) == 0
              && mkdir(src_dir, 0755) == 0,
          "mkdir t5 dirs failed");

    /* Copy SAMREF.PF.dds from corpus if present, else write a minimal MIT PF DDS. */
    snprintf(samref_src, sizeof(samref_src), "%s/dds/SAMREF.PF.dds",
             (getenv("IBMI_CORPUS_DIR") && getenv("IBMI_CORPUS_DIR")[0])
             ? getenv("IBMI_CORPUS_DIR") : repo_root);
    snprintf(samref_dst, sizeof(samref_dst), "%s/SAMREF.PF.dds", src_dir);
    if (access(samref_src, R_OK) == 0) {
        CHECK(read_small_file(samref_src, samref_data, sizeof(samref_data)) == 0
                  && write_text_file(samref_dst, samref_data) == 0,
              "copy SAMREF.PF.dds failed");
    } else {
        CHECK(write_text_file(samref_dst,
                              "     A          R RSAMREF\n"
                              "     A            REFID          5P 0\n"
                              "     A            REFNAME       20A\n") == 0,
              "write synthetic SAMREF.PF.dds failed");
    }

    /* HELLO.rpgle */
    snprintf(p_buf, sizeof(p_buf), "%s/HELLO.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dsply 'HELLO_FROM_5250';\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write HELLO.rpgle failed");

    /* BADRPG.rpgle (intentional unsupported statement for stderr error check) */
    snprintf(p_buf, sizeof(p_buf), "%s/BADRPG.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-s a int(10) inz(1);\n"
              "exec sql select 1 from sysibm.sysdummy1;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write BADRPG.rpgle failed");

    /* BUILDAPP.pgm.clle (portable CL build program!) */
    snprintf(p_buf, sizeof(p_buf), "%s/BUILDAPP.pgm.clle", src_dir);
    snprintf(clle_buf, sizeof(clle_buf),
             "PGM\n"
             "  DCL VAR(&LIB) TYPE(*CHAR) LEN(10) VALUE('MYLIB')\n"
             "  CRTPF FILE(&LIB/SAMREF) SRCSTMF('SAMREF.PF.dds')\n"
             "  CRTDTAARA DTAARA(&LIB/BUILT5250) TYPE(*CHAR) LEN(8) VALUE('OK5250')\n"
             "  CRTBNDRPG PGM(&LIB/HELLO) SRCSTMF('HELLO.rpgle')\n"
             "ENDPGM\n");
    CHECK(write_text_file(p_buf, clle_buf) == 0,
          "write t5 BUILDAPP.pgm.clle failed");

    CHECK(pipe(to_p) == 0 && pipe(from_p) == 0, "pipe failed");
    pid = fork();
    CHECK(pid >= 0, "fork ibmitermd failed");
    if (pid == 0) {
        int efd = open(stderr_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        dup2(to_p[0], STDIN_FILENO);
        dup2(from_p[1], STDOUT_FILENO);
        if (efd >= 0) {
            dup2(efd, STDERR_FILENO);
            close(efd);
        }
        close(to_p[0]); close(to_p[1]);
        close(from_p[0]); close(from_p[1]);
        setenv("IBMI_CC", cc_bin, 1);
        setenv("IBMI_INCLUDE_DIR", inc_dir, 1);
        snprintf(lib_spec, sizeof(lib_spec), "MYLIB=%s", mylib_dir);
        execlp(ibmitermd_bin, ibmitermd_bin,
               "--headless",
               "--lib", lib_spec,
               "--src-dir", src_dir,
               (char *)NULL);
        _exit(127);
    }
    close(to_p[0]);
    close(from_p[1]);

    /* 1. Initial MAIN screen. */
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL && strcmp(json_obj_str(msg, "format", ""), "MAIN") == 0,
          "expected initial MAIN screen: %s", err);
    json_free(msg);

    /* 2. Open WRKMBRPDM. */
    {
        const char *s = "{\"type\":\"input\",\"aid\":\"Enter\","
                        "\"fields\":{\"CMD\":\"WRKMBRPDM\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write WRKMBRPDM failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "WRKMBRPDM") == 0
              && json_screen_contains(msg, "HELLO")
              && json_screen_contains(msg, "BUILDAPP"),
          "WRKMBRPDM screen missing expected members");
    rrn_hello = find_wrkmbrpdm_rrn(msg, "HELLO");
    rrn_build = find_wrkmbrpdm_rrn(msg, "BUILDAPP");
    CHECK(rrn_hello >= 1 && rrn_build >= 1,
          "could not locate WRKMBRPDM RRNs (hello=%d build=%d)",
          rrn_hello, rrn_build);
    json_free(msg);

    /* 3. Option 5 (Display source) on HELLO -> verify source text -> F3 back. */
    snprintf(cmd, sizeof(cmd),
             "{\"type\":\"input\",\"aid\":\"Enter\","
             "\"sfl\":[{\"rrn\":%d,\"fields\":{\"OPT\":\"5\"}}]}\n",
             rrn_hello);
    CHECK(fd_write_all(to_p[1], cmd, strlen(cmd)) == 0, "write opt 5 failed");
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "DSPOBJ") == 0
              && json_screen_contains(msg, "HELLO_FROM_5250"),
          "WRKMBRPDM opt 5 Display source mismatch");
    json_free(msg);

    {
        const char *s = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write F3 from DSPOBJ failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "WRKMBRPDM") == 0,
          "F3 from DSPOBJ did not return to WRKMBRPDM");
    json_free(msg);

    /* 4. Option 14 (Compile!) on BUILDAPP -> verify .pgm.so created & DSPJOBLOG! */
    snprintf(cmd, sizeof(cmd),
             "{\"type\":\"input\",\"aid\":\"Enter\","
             "\"sfl\":[{\"rrn\":%d,\"fields\":{\"OPT\":\"14\"}}]}\n",
             rrn_build);
    CHECK(fd_write_all(to_p[1], cmd, strlen(cmd)) == 0, "write opt 14 failed");
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "WRKMBRPDM") == 0,
          "WRKMBRPDM opt 14 did not return screen");
    json_free(msg);

    snprintf(p_buf, sizeof(p_buf), "%s/BUILDAPP.pgm.so", mylib_dir);
    CHECK(file_exists(p_buf), "WRKMBRPDM opt 14 did not create BUILDAPP.pgm.so");

    {
        const char *s = "{\"type\":\"input\",\"aid\":\"Enter\","
                        "\"fields\":{\"CMD\":\"DSPJOBLOG\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write DSPJOBLOG failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "DSPJOBLOG") == 0
              && json_screen_contains(msg, "BUILDAPP"),
          "DSPJOBLOG missing BUILDAPP compile entry");
    json_free(msg);

    {
        const char *s = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write F3 from DSPJOBLOG failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "WRKMBRPDM") == 0,
          "F3 from DSPJOBLOG did not return to WRKMBRPDM");
    json_free(msg);

    /* 5. Type CRTPF + F4 -> verify authentic prompt screen -> fill & Enter -> created! */
    {
        const char *s = "{\"type\":\"input\",\"aid\":\"F4\","
                        "\"fields\":{\"CMD\":\"CRTPF\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write CRTPF F4 failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "PROMPT") == 0
              && json_screen_contains(msg, "CRTPF")
              && json_screen_contains(msg, "SRCSTMF"),
          "CRTPF F4 prompt screen mismatch");
    json_free(msg);

    {
        const char *s = "{\"type\":\"input\",\"aid\":\"Enter\","
                        "\"fields\":{\"P1\":\"MYLIB/PROMPF\","
                        "\"P4\":\"SAMREF.PF.dds\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write CRTPF prompt submit failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "WRKMBRPDM") == 0,
          "CRTPF prompt Enter did not return cleanly");
    json_free(msg);

    snprintf(p_buf, sizeof(p_buf), "%s/PROMPF", mylib_dir);
    CHECK(dir_exists(p_buf), "CRTPF via F4 prompt did not create PROMPF");

    /* 6. CALL MYLIB/BUILDAPP -> runs compiled .pgm.so inside 5250 session! */
    {
        const char *s = "{\"type\":\"input\",\"aid\":\"Enter\","
                        "\"fields\":{\"CMD\":\"CALL MYLIB/BUILDAPP\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write CALL BUILDAPP failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL, "CALL BUILDAPP returned no screen");
    json_free(msg);

    snprintf(p_buf, sizeof(p_buf), "%s/BUILT5250.dtaara", mylib_dir);
    CHECK(file_exists(p_buf), "CALL MYLIB/BUILDAPP did not create BUILT5250.dtaara");
    snprintf(p_buf, sizeof(p_buf), "%s/HELLO.pgm.so", mylib_dir);
    CHECK(file_exists(p_buf), "CALL MYLIB/BUILDAPP did not compile HELLO.pgm.so");

    /* Execute HELLO.pgm.so inside 5250 session & verify DSPJOBLOG! */
    {
        const char *s = "{\"type\":\"input\",\"aid\":\"Enter\","
                        "\"fields\":{\"CMD\":\"CALL MYLIB/HELLO\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write CALL HELLO failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL, "CALL HELLO returned no screen");
    json_free(msg);

    {
        const char *s = "{\"type\":\"input\",\"aid\":\"Enter\","
                        "\"fields\":{\"CMD\":\"DSPJOBLOG\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write DSPJOBLOG #2 failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "format", ""), "DSPJOBLOG") == 0
              && json_screen_contains(msg, "HELLO_FROM_5250"),
          "DSPJOBLOG missing HELLO_FROM_5250 message");
    json_free(msg);

    {
        const char *s = "{\"type\":\"input\",\"aid\":\"F3\"}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write F3 #2 failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL, "F3 #2 returned no screen");
    json_free(msg);

    /* 7. Trigger compile error + runtime error -> stdout stays valid NDJSON,
     *    stderr receives structured level=ERROR component=compile & runtime! */
    {
        const char *s =
            "{\"type\":\"input\",\"aid\":\"Enter\","
            "\"fields\":{\"CMD\":\"CRTBNDRPG PGM(MYLIB/BADRPG) SRCSTMF('BADRPG.rpgle')\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write bad compile failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL && strcmp(json_obj_str(msg, "type", ""), "screen") == 0,
          "bad compile corrupted NDJSON stdout: %s", err);
    json_free(msg);

    {
        const char *s =
            "{\"type\":\"input\",\"aid\":\"Enter\","
            "\"fields\":{\"CMD\":\"CALL MYLIB/NOSUCHPGM\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write bad CALL failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL && strcmp(json_obj_str(msg, "type", ""), "screen") == 0,
          "bad CALL corrupted NDJSON stdout: %s", err);
    json_free(msg);

    /* 8. SIGNOFF cleanly exits. */
    {
        const char *s = "{\"type\":\"input\",\"aid\":\"Enter\","
                        "\"fields\":{\"CMD\":\"SIGNOFF\"}}\n";
        CHECK(fd_write_all(to_p[1], s, strlen(s)) == 0, "write SIGNOFF failed");
    }
    msg = read_next_ndjson(from_p[0], line, sizeof(line), err, sizeof(err));
    CHECK(msg != NULL
              && strcmp(json_obj_str(msg, "type", ""), "exit") == 0
              && json_obj_int(msg, "status", -1) == 0,
          "SIGNOFF exit frame mismatch");
    json_free(msg);

    close(to_p[1]);
    close(from_p[0]);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "ibmitermd exited abnormally (status=%d)", status);

    /* 9. Verify structured stderr logs for journald. */
    CHECK(read_small_file(stderr_path, stderr_txt, sizeof(stderr_txt)) == 0,
          "read ibmitermd stderr failed");
    CHECK(strstr(stderr_txt, "level=ERROR component=compile") != NULL,
          "stderr missing 'level=ERROR component=compile':\n%s", stderr_txt);
    CHECK(strstr(stderr_txt, "level=ERROR component=runtime") != NULL,
          "stderr missing 'level=ERROR component=runtime':\n%s", stderr_txt);
    CHECK(strstr(stderr_txt, "level=INFO component=compile") != NULL,
          "stderr missing 'level=INFO component=compile':\n%s", stderr_txt);
    CHECK(strstr(stderr_txt, "level=INFO component=runtime") != NULL,
          "stderr missing 'level=INFO component=runtime':\n%s", stderr_txt);
    CHECK(strstr(stderr_txt, "AddressSanitizer") == NULL
              && strstr(stderr_txt, "LeakSanitizer") == NULL
              && strstr(stderr_txt, "UndefinedBehaviorSanitizer") == NULL,
          "sanitizer diagnostic in ibmitermd stderr:\n%s", stderr_txt);

    return 0;
}

/* ------------------------------------------------------------------ */
/* 6. ppcrun --pg Fail-Closed & ibmilib cl CLI Tests                  */
/* ------------------------------------------------------------------ */

static int test_ppcrun_pg_and_ibmilib_cli(const char *repo_root,
                                          const char *tmp_root,
                                          const char *ppcrun_bin,
                                          const char *ibmilib_bin)
{
    char savf_path[512], cli_lib[512], out_buf[4096], err_buf[4096];
    char cmd_str[512], pf_dir[544];
    int rc = -1;

    snprintf(savf_path, sizeof(savf_path),
             "%s/objects/company_system/COMPANY_SYS.savf", repo_root);

    /* (A) ppcrun --pg with unreachable host fails closed cleanly with 0 leaks. */
    {
        char *argv[] = {
            (char *)ppcrun_bin,
            (char *)"--pg",
            (char *)"host=127.0.0.1 port=1 dbname=nonexistent connect_timeout=1",
            (char *)"--pg-schema",
            (char *)"badschema",
            (char *)"--lib",
            savf_path,
            (char *)"--pgm",
            (char *)"MYPGM",
            NULL
        };
        CHECK(run_cmd_capture(argv, out_buf, sizeof(out_buf),
                              err_buf, sizeof(err_buf), &rc) == 0,
              "run ppcrun --pg unreachable failed to execute");
        CHECK(rc != 0, "ppcrun --pg unreachable exited 0 unexpectedly");
        CHECK(err_buf[0] != '\0',
              "ppcrun --pg unreachable emitted empty stderr");
        CHECK(strstr(err_buf, "AddressSanitizer") == NULL
                  && strstr(err_buf, "LeakSanitizer") == NULL,
              "ppcrun --pg unreachable leaked/sanitized: %s", err_buf);
    }

    /* (B) ppcrun --pg "" (empty conninfo) fails closed with rc=2. */
    {
        char *argv[] = {
            (char *)ppcrun_bin,
            (char *)"--pg",
            (char *)"",
            (char *)"--lib",
            savf_path,
            (char *)"--pgm",
            (char *)"MYPGM",
            NULL
        };
        CHECK(run_cmd_capture(argv, out_buf, sizeof(out_buf),
                              err_buf, sizeof(err_buf), &rc) == 0,
              "run ppcrun --pg empty failed");
        CHECK(rc == 2, "ppcrun --pg empty rc=%d != 2", rc);
    }

    /* (C) ibmilib cl CLI smoke test (CRTPF on real DDS). */
    snprintf(cli_lib, sizeof(cli_lib), "%s/CLILIB", tmp_root);
    CHECK(mkdir(cli_lib, 0755) == 0, "mkdir CLILIB failed");
    snprintf(cmd_str, sizeof(cmd_str),
             "CRTPF FILE(*CURLIB/SAMREF) SRCSTMF('dds/SAMREF.PF.dds')");
    {
        char *argv[] = {
            (char *)ibmilib_bin,
            (char *)"cl",
            (char *)"--src-root",
            (char *)repo_root,
            cli_lib,
            cmd_str,
            NULL
        };
        CHECK(run_cmd_capture(argv, out_buf, sizeof(out_buf),
                              err_buf, sizeof(err_buf), &rc) == 0 && rc == 0,
              "ibmilib cl CRTPF failed (rc=%d, err=%s)", rc, err_buf);
    }
    snprintf(pf_dir, sizeof(pf_dir), "%s/SAMREF", cli_lib);
    CHECK(dir_exists(pf_dir), "ibmilib cl did not create SAMREF store dir");

    return 0;
}

int main(int argc, char **argv)
{
    const char *repo_root = "..";
    const char *ppcrun_bin = "build/ppcrun";
    const char *ibmitermd_bin = "build/ibmitermd";
    const char *ibmilib_bin = "build/ibmilib";
    const char *cc_bin = "cc";
    char tmp_root[128];
    int i, rc = 0;

    signal(SIGPIPE, SIG_IGN);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            ppcrun_bin = argv[++i];
        } else if (strcmp(argv[i], "--ibmitermd") == 0 && i + 1 < argc) {
            ibmitermd_bin = argv[++i];
        } else if (strcmp(argv[i], "--ibmilib") == 0 && i + 1 < argc) {
            ibmilib_bin = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        } else {
            fprintf(stderr,
                    "usage: %s [--root DIR] [--ppcrun BIN] [--ibmitermd BIN] "
                    "[--ibmilib BIN] [--cc CC]\n", argv[0]);
            return 2;
        }
    }

    snprintf(tmp_root, sizeof(tmp_root), "/tmp/step3a_test_XXXXXX");
    if (mkdtemp(tmp_root) == NULL) {
        fprintf(stderr, "step3a_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    {
        const char *corpus_root = getenv("IBMI_CORPUS_DIR");
        char probe_dds[512], probe_savf[512];
        int has_dds, has_savf;
        if (corpus_root == NULL || corpus_root[0] == '\0') corpus_root = repo_root;
        snprintf(probe_dds, sizeof(probe_dds), "%s/dds/SAMREF.PF.dds", corpus_root);
        snprintf(probe_savf, sizeof(probe_savf), "%s/objects/company_system/COMPANY_SYS.savf", corpus_root);
        has_dds = (access(probe_dds, R_OK) == 0);
        has_savf = (access(probe_savf, R_OK) == 0);

        printf("step3a_test: running Step 3A build/CL/RPGLE/PG test suite...\n");
        if (test_cl_parser_and_specs() != 0) rc = 1;
        if (has_dds) {
            if (rc == 0 && test_real_dds_and_sql_builders(repo_root, tmp_root, cc_bin) != 0)
                rc = 1;
            if (rc == 0 && test_portable_cl_build_program(repo_root, tmp_root, cc_bin) != 0)
                rc = 1;
        }
        if (rc == 0 && test_modules_srvpgm_rpgle_and_diagnostics(repo_root, tmp_root, cc_bin) != 0)
            rc = 1;
        if (rc == 0 && test_ibmitermd_headless_e2e(repo_root, tmp_root,
                                                   ibmitermd_bin, cc_bin) != 0)
            rc = 1;
        if (has_savf) {
            if (rc == 0 && test_ppcrun_pg_and_ibmilib_cli(corpus_root, tmp_root,
                                                          ppcrun_bin, ibmilib_bin) != 0)
                rc = 1;
        }
    }

    (void)rm_rf(tmp_root);

    if (rc != 0 || g_failures != 0) {
        fprintf(stderr, "step3a_test: FAILED (%d failures, %d checks)\n",
                g_failures, g_checks);
        return 1;
    }
    printf("step3a_test: PASS (%d checks, 0 failures)\n", g_checks);
    return 0;
}
