/* Step 3B PUB400 Differential Oracle & ILE Compiler Verification Suite.
 *
 * Links ONLY against build/libibmi.a + -ldl (ZERO PowerPC-AS headers or
 * symbols).  Invokes c/build/ppcrun and c/build/ibmic as child processes
 * via POSIX fork/execvp (zero system()/popen()).
 *
 * Tests:
 *   1. Slice 1 Compiler & Differential Oracle:
 *      - PUB400 ADDNUM.obj (ppcrun) vs CRTBNDRPG ADDNUM.rpgle ("Sum of 5 and 7 is 12")
 *      - PUB400 MYPGM (COMPANY_SYS.savf) vs CRTBNDRPG MYPGM.rpgle ("Hello to all you people")
 *      - Free-format /copy, dcl-ds (qualified, likeds, dim), select/when/other,
 *        monitor/on-error, begsr/exsr, eval(h) half-adjust rounding, string BIFs
 *        (%trim, %subst, %scan, %xlate, %editc), and fixed-format H/D/C specs.
 *   2. Slice 1 Record I/O (CRTPF + CRTLF + CRTBNDRPG CRUD):
 *      - WRITE, SETLL, READ, READE, CHAIN, UPDATE, DELETE, SETGT, READP,
 *        %found/%eof/%equal, logical file keyed read, byte-level CP037/packed check.
 *   3. Slice 2 Interactive COMPANY_SYS Full Differential Oracle:
 *      - Restores COMPANY_SYS.savf into oracle_a/ and oracle_b/.
 *      - oracle_a/: runs real PUB400 DEPTS -> NEWEMP -> EMPLOYEES + EMPDET *SRVPGM
 *        via ppcrun --dspf-headless over a 6-step NDJSON 5250 script.
 *      - oracle_b/: compiles Linux RPGLE EMPDET (CRTRPGMOD + CRTSRVPGM), NEWEMP,
 *        EMPLOYEES (bound to EMPDET), and DEPTS (CRTBNDRPG) against the identical
 *        restored PF tables and native 0x1901 DSPFs, and runs DEPTS.pgm.so over
 *        the EXACT same 6-step NDJSON script via IbmiTerminalOps + IbmiJob.
 *      - Asserts differential parity on 5250 screen format sequence, keys,
 *        LOVELACE display, EMPDET *SRVPGM output, and persisted EMPLOYEE rows/fields.
 *   4. Slice 3 Embedded SQL (CRTSQLRPGI) + Date/Time BIFs + *DTAARA + Fail-Closed:
 *      - Verifies CRTBNDRPG STILL fails closed (rc != 0, sev >= 30 RNF5001) on EXEC SQL.
 *      - Compiles SQLRPGLE via CRTSQLRPGI exercising SET OPTION, SELECT INTO
 *        (COUNT/SUM/WHERE, SQLCODE 0 & 100 / SQLSTATE '00000' & '02000'),
 *        DECLARE/OPEN/FETCH/CLOSE cursor with ORDER BY, INSERT/UPDATE/DELETE
 *        with host variables, %date/%days/%months/%diff, and IN/OUT *DTAARA.
 *      - Cross-checks INVOICE.savf ITEMMAS & CUSTMAS SQL queries against direct
 *        IbmiStore reads.
 *   5. ibmic Standalone CLI (--emit-ir, --emit-c, --mode sqlrpg, --srvpgm)
 *      + #line DWARF verification + hot_allocs == 0 check on ibmi_rt_file_* /
 *        ibmi_rt_key_* hot paths.
 */
#define _POSIX_C_SOURCE 200809L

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
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_savf_dspf.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"
#include "ibmi_term.h"
#include "ppc_json.h"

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

static int spawn_piped_child(char *const argv[], pid_t *pid_out,
                             int *to_child_fd, int *from_child_fd)
{
    int p_in[2] = { -1, -1 };
    int p_out[2] = { -1, -1 };
    pid_t pid;

    if (pipe(p_in) != 0) {
        return -1;
    }
    if (pipe(p_out) != 0) {
        close(p_in[0]);
        close(p_in[1]);
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(p_in[0]); close(p_in[1]);
        close(p_out[0]); close(p_out[1]);
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        (void)dup2(p_in[0], STDIN_FILENO);
        (void)dup2(p_out[1], STDOUT_FILENO);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(p_in[0]); close(p_in[1]);
        close(p_out[0]); close(p_out[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(p_in[0]);
    close(p_out[1]);
    *pid_out = pid;
    *to_child_fd = p_in[1];
    *from_child_fd = p_out[0];
    return 0;
}

static int wait_child_clean(pid_t pid, int to_fd, int from_fd, int *rc_out)
{
    int status = 0;
    if (to_fd >= 0) close(to_fd);
    if (from_fd >= 0) close(from_fd);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (!WIFEXITED(status)) return -1;
    if (rc_out != NULL) *rc_out = WEXITSTATUS(status);
    return 0;
}

static int run_execvp_capture(char *const argv[], char *out_buf, size_t out_cap,
                              int *rc_out)
{
    int pipefd[2];
    pid_t pid;
    size_t len = 0;
    int status = 0;

    if (out_buf != NULL && out_cap > 0u) {
        out_buf[0] = '\0';
    }
    if (pipe(pipefd) != 0) {
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);
    for (;;) {
        char drain[256];
        ssize_t n;
        if (out_buf != NULL && out_cap > 1u && len + 1u < out_cap) {
            n = read(pipefd[0], out_buf + len, out_cap - 1u - len);
            if (n > 0) len += (size_t)n;
        } else {
            n = read(pipefd[0], drain, sizeof(drain));
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
    }
    if (out_buf != NULL && out_cap > 0u) {
        out_buf[len] = '\0';
    }
    close(pipefd[0]);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (!WIFEXITED(status)) return -1;
    if (rc_out != NULL) *rc_out = WEXITSTATUS(status);
    return 0;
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

static int json_screen_has_key(const Json *msg, const char *key_name)
{
    const Json *keys = json_object_get(msg, "keys");
    size_t i, n;
    if (keys == NULL || json_type(keys) != JSON_ARRAY) {
        return 0;
    }
    n = json_array_size(keys);
    for (i = 0; i < n; i++) {
        const Json *k = json_array_get(keys, i);
        if (k != NULL && json_type(k) == JSON_OBJECT) {
            const char *name = json_object_string(k, "name", "");
            if (strcmp(name, key_name) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static void drain_msgq(IbmiMsgQueue *q)
{
    uint8_t buf[256];
    int found = 0;
    while (ibmi_msgq_receive(q, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_FIRST,
                             0, IBMI_MSG_ACT_REMOVE, buf, sizeof(buf),
                             &found) == 0 && found) {
    }
}

static size_t collect_msgq_texts(IbmiMsgQueue *q, char out[][256], size_t max_n)
{
    uint8_t buf[320];
    int found = 0;
    size_t count = 0;
    while (ibmi_msgq_receive(q, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_FIRST,
                             0, IBMI_MSG_ACT_REMOVE, buf, sizeof(buf),
                             &found) == 0 && found) {
        uint32_t dlen = read_be32(buf + 40);
        if (count < max_n) {
            size_t cp = dlen < 255u ? (size_t)dlen : 255u;
            memcpy(out[count], buf + 48, cp);
            out[count][cp] = '\0';
            while (cp > 0u && out[count][cp - 1u] == ' ') {
                out[count][--cp] = '\0';
            }
            count++;
        }
    }
    return count;
}

static int msg_list_contains(char msgs[][256], size_t count, const char *needle)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (strstr(msgs[i], needle) != NULL) {
            return 1;
        }
    }
    return 0;
}

static int msg_list_has_exact(char msgs[][256], size_t count, const char *exact)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (strcmp(msgs[i], exact) == 0) {
            return 1;
        }
    }
    return 0;
}

static int init_job_and_ctx(IbmiJob *job, IbmiBuildCtx *ctx,
                            const char *lib_dir, const char *lib_name,
                            const char *src_root, const char *repo_root,
                            const char *cc_bin)
{
    char spec[640], inc_dir[512], err[256];
    ibmi_job_init(job);
    if (mkdir(lib_dir, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    snprintf(spec, sizeof(spec), "%s=%s", lib_name, lib_dir);
    if (ibmi_job_add_lib(job, spec, err, sizeof(err)) != 0) {
        ibmi_job_free(job);
        return -1;
    }
    ibmi_job_set_curlib(job, lib_name);
    ibmi_job_set_user(job, "TESTUSER");
    ibmi_job_set_timestamp(job, "2026-11-25-12.00.00.000000");

    ibmi_build_ctx_init(ctx, job);
    ctx->src_root = src_root;
    ctx->cc_path = (cc_bin != NULL && cc_bin[0] != '\0') ? cc_bin : NULL;
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    ctx->include_dir = NULL;
    (void)inc_dir;
    return 0;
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

static int decode_store_str_field(const IbmiStoreLayout *lay,
                                  const uint8_t *rec, const char *fname,
                                  char *out, size_t cap)
{
    const IbmiStoreField *f = find_layout_field(lay, fname);
    if (f == NULL || cap == 0u) return -1;
    if (ibmi_sql_decode_store_field_str(rec, lay->record_length, f, out, cap) != 0) {
        return -1;
    }
    {
        size_t len = strlen(out);
        while (len > 0u && out[len - 1u] == ' ') {
            out[--len] = '\0';
        }
    }
    return 0;
}

static int decode_store_num_field(const IbmiStoreLayout *lay,
                                  const uint8_t *rec, const char *fname,
                                  int64_t *out_val)
{
    const IbmiStoreField *f = find_layout_field(lay, fname);
    if (f == NULL) return -1;
    return ibmi_sql_decode_store_field_num(rec, lay->record_length, f, out_val);
}

/* ------------------------------------------------------------------ */
/* Test 1: Slice 1 Compiler & PUB400 Differential Oracle              */
/* ------------------------------------------------------------------ */

static int test_slice1_compiler_and_oracle(const char *repo_root,
                                           const char *tmp_root,
                                           const char *ppcrun_bin,
                                           const char *cc_bin)
{
    char lib_dir[512], src_dir[512], inc_dir[512], p_buf[640], err[256];
    char out_buf[4096];
    char msgs[32][256];
    size_t nmsgs;
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    int rc = -1;

    snprintf(lib_dir, sizeof(lib_dir), "%s/t1lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t1src", tmp_root);
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t1src failed");
    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "T1LIB", src_dir, repo_root,
                           cc_bin) == 0,
          "init_job_and_ctx t1 failed");
    ctx.include_dir = inc_dir;

    /* 1A. PUB400 ADDNUM.obj vs Linux-compiled ADDNUM.rpgle */
    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        char mcontobi[512], addnum_obj[576];
        char *argv[6];
        snprintf(mcontobi, sizeof(mcontobi), "%s/objects/mcontobi",
                 (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root);
        snprintf(addnum_obj, sizeof(addnum_obj), "%s/ADDNUM.obj", mcontobi);
        if (access(addnum_obj, R_OK) == 0) {
            argv[0] = (char *)ppcrun_bin;
            argv[1] = (char *)"--lib";
            argv[2] = mcontobi;
            argv[3] = (char *)"--pgm";
            argv[4] = (char *)"ADDNUM";
            argv[5] = NULL;
            CHECK(run_execvp_capture(argv, out_buf, sizeof(out_buf), &rc) == 0
                      && rc == 0 && strstr(out_buf, "0xfffffff0: return sentinel") != NULL,
                  "PUB400 ADDNUM oracle failed (rc=%d): %s", rc, out_buf);
        }
    }

    snprintf(p_buf, sizeof(p_buf), "%s/ADDNUM.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-s num1 int(10) inz(5);\n"
              "dcl-s num2 int(10) inz(7);\n"
              "dcl-s total int(10);\n"
              "dcl-s msg char(40);\n"
              "total = num1 + num2;\n"
              "msg = 'Sum of ' + %char(num1) + ' and ' + %char(num2) + ' is ' + %char(total);\n"
              "dsply msg;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write ADDNUM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(T1LIB/ADDNUM) SRCSTMF('ADDNUM.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG ADDNUM failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "T1LIB", "ADDNUM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call ADDNUM.pgm.so failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "Sum of 5 and 7 is 12"),
          "ADDNUM DSPLY mismatch (count=%zu first='%s')",
          nmsgs, nmsgs > 0 ? msgs[0] : "");

    /* 1B. PUB400 MYPGM (COMPANY_SYS.savf) vs Linux-compiled MYPGM.rpgle */
    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        char csys_savf[512];
        char *argv[6];
        snprintf(csys_savf, sizeof(csys_savf),
                 "%s/objects/company_system/COMPANY_SYS.savf",
                 (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root);
        if (access(csys_savf, R_OK) == 0) {
            argv[0] = (char *)ppcrun_bin;
            argv[1] = (char *)"--lib";
            argv[2] = csys_savf;
            argv[3] = (char *)"--pgm";
            argv[4] = (char *)"MYPGM";
            argv[5] = NULL;
            CHECK(run_execvp_capture(argv, out_buf, sizeof(out_buf), &rc) == 0
                      && rc == 0 && strstr(out_buf, "0xfffffff0: return sentinel") != NULL,
                  "PUB400 MYPGM oracle failed (rc=%d): %s", rc, out_buf);
        }
    }

    snprintf(p_buf, sizeof(p_buf), "%s/MYPGM.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dsply 'Hello to all you people';\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write MYPGM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(T1LIB/MYPGM) SRCSTMF('MYPGM.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG MYPGM failed: %s", res.summary);
    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "T1LIB", "MYPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call MYPGM.pgm.so failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "Hello to all you people"),
          "MYPGM DSPLY mismatch (first='%s')", nmsgs > 0 ? msgs[0] : "");

    /* 1C. Free-format /copy + dcl-ds (qualified, likeds, dim) + select/when/other
     *     + monitor/on-error + begsr/exsr + eval(h) + string BIFs. */
    snprintf(p_buf, sizeof(p_buf), "%s/COMMON_CPY.rpgleinc", src_dir);
    CHECK(write_text_file(
              p_buf,
              "dcl-c BONUS_RATE 10;\n"
              "dcl-ds ItemT qualified template;\n"
              "  code char(6);\n"
              "  qty int(10);\n"
              "  price packed(7:2);\n"
              "end-ds;\n") == 0,
          "write COMMON_CPY.rpgleinc failed");

    snprintf(p_buf, sizeof(p_buf), "%s/SLICE1F.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "/copy COMMON_CPY.rpgleinc\n"
              "dcl-ds items likeds(ItemT) dim(3);\n"
              "dcl-s idx int(10);\n"
              "dcl-s tot packed(9:2) inz(0);\n"
              "dcl-s grade char(10);\n"
              "dcl-s caught ind inz(*off);\n"
              "dcl-s zero int(10) inz(0);\n"
              "dcl-s bad int(10) inz(0);\n"
              "dcl-s raw packed(7:3) inz(10.125);\n"
              "dcl-s rnd packed(7:2) inz(0);\n"
              "dcl-s nraw packed(7:3) inz(-10.125);\n"
              "dcl-s nrnd packed(7:2) inz(0);\n"
              "dcl-s s1 char(20);\n"
              "dcl-s s2 char(20);\n"
              "dcl-s s3 char(20);\n"
              "dcl-s s4 char(20);\n"
              "dcl-s pos int(10);\n"
              "dcl-s subrOut int(10) inz(0);\n"
              "\n"
              "items(1).code = 'ITM001';\n"
              "items(1).qty = 2;\n"
              "items(1).price = 12.50;\n"
              "items(2).code = 'ITM002';\n"
              "items(2).qty = 3;\n"
              "items(2).price = 5.00;\n"
              "items(3).code = 'ITM003';\n"
              "items(3).qty = 1;\n"
              "items(3).price = 20.00;\n"
              "\n"
              "for idx = 1 to 3;\n"
              "  tot += items(idx).qty * items(idx).price;\n"
              "endfor;\n"
              "tot += BONUS_RATE;\n"
              "\n"
              "select;\n"
              "  when tot > 100;\n"
              "    grade = 'HIGH';\n"
              "  when tot >= 70;\n"
              "    grade = 'GOLD';\n"
              "  other;\n"
              "    grade = 'STD';\n"
              "endsl;\n"
              "\n"
              "monitor;\n"
              "  bad = 100 / zero;\n"
              "on-error;\n"
              "  caught = *on;\n"
              "endmon;\n"
              "\n"
              "exsr doSubr;\n"
              "\n"
              "eval(h) rnd = raw;\n"
              "eval(h) nrnd = nraw;\n"
              "\n"
              "s1 = %trim('  Hello  ');\n"
              "s2 = %subst('ABCDEFGH':3:4);\n"
              "pos = %scan('DE':'ABCDEFGH');\n"
              "s3 = %xlate('abc':'ABC':'a1b2c3');\n"
              "s4 = %trim(%editc(12345:'Z'));\n"
              "\n"
              "dsply ('TOT=' + %char(tot));\n"
              "dsply ('GRADE=' + %trim(grade));\n"
              "dsply ('CAUGHT=' + %char(caught));\n"
              "dsply ('SUBR=' + %char(subrOut));\n"
              "dsply ('RND=' + %char(rnd) + ':' + %char(nrnd));\n"
              "dsply ('BIFS=' + %trim(s1) + '|' + %trim(s2) + '|' + %char(pos) + '|' + %trim(s3) + '|' + %trim(s4));\n"
              "*inlr = *on;\n"
              "return;\n"
              "\n"
              "begsr doSubr;\n"
              "  subrOut = 7 * 6;\n"
              "endsr;\n") == 0,
          "write SLICE1F.rpgle failed");

    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(T1LIB/SLICE1F) SRCSTMF('SLICE1F.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG SLICE1F failed: %s", res.summary);
    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "T1LIB", "SLICE1F", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call SLICE1F.pgm.so failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    /* 2*12.50 + 3*5.00 + 1*20.00 + 10 = 70.00 */
    CHECK(msg_list_has_exact(msgs, nmsgs, "TOT=70.00"),
          "SLICE1F TOT mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "GRADE=GOLD"),
          "SLICE1F GRADE mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "CAUGHT=1"),
          "SLICE1F MONITOR/ON-ERROR mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "SUBR=42"),
          "SLICE1F BEGSR/EXSR mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "RND=10.13:-10.13"),
          "SLICE1F EVAL(H) rounding mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "BIFS=Hello|CDEF|4|A1B2C3|12345"),
          "SLICE1F string BIFs mismatch");

    /* 1D. Fixed-format RPGLE (H/D/C specs) */
    snprintf(p_buf, sizeof(p_buf), "%s/FIXED1.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "     H DFTACTGRP(*NO)\n"
              "     D A               S             10I 0 INZ(0)\n"
              "     D B               S             10I 0 INZ(0)\n"
              "     D RES             S             10I 0 INZ(0)\n"
              "     D OUTMSG          S             30A\n"
              "     C                   Z-ADD     8             A\n"
              "     C                   Z-ADD     5             B\n"
              "     C     A             ADD       B             RES\n"
              "     C                   EXSR      DBLSR\n"
              "     C                   EVAL      OUTMSG = 'FIXED=' + %CHAR(RES)\n"
              "     C     OUTMSG        DSPLY\n"
              "     C                   SETON                                        LR\n"
              "     C                   RETURN\n"
              "     C     DBLSR         BEGSR\n"
              "     C     RES           MULT      2             RES\n"
              "     C                   ENDSR\n") == 0,
          "write FIXED1.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(T1LIB/FIXED1) SRCSTMF('FIXED1.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG FIXED1 failed: %s", res.summary);
    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "T1LIB", "FIXED1", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call FIXED1.pgm.so failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "FIXED=26"),
          "FIXED1 DSPLY mismatch (first='%s')", nmsgs > 0 ? msgs[0] : "");

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 2: Slice 1 Record I/O (CRTPF + CRTLF + CRTBNDRPG CRUD)        */
/* ------------------------------------------------------------------ */

static int test_slice1_record_io(const char *repo_root, const char *tmp_root,
                                 const char *cc_bin)
{
    char lib_dir[512], src_dir[512], inc_dir[512], p_buf[640], err[256];
    char msgs[32][256];
    size_t nmsgs;
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;

    snprintf(lib_dir, sizeof(lib_dir), "%s/t2lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t2src", tmp_root);
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t2src failed");
    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "T2LIB", src_dir, repo_root,
                           cc_bin) == 0,
          "init_job_and_ctx t2 failed");
    ctx.include_dir = inc_dir;

    /* Create keyed PF LEDGER */
    snprintf(p_buf, sizeof(p_buf), "%s/LEDGER.pf.dds", src_dir);
    CHECK(write_text_file(
              p_buf,
              "     A                                      UNIQUE\n"
              "     A          R LEDGERR\n"
              "     A            ACCT           4A\n"
              "     A            SEQ            5S 0\n"
              "     A            AMT            9P 2\n"
              "     A            MEMO          16A\n"
              "     A          K ACCT\n"
              "     A          K SEQ\n") == 0,
          "write LEDGER.pf.dds failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTPF FILE(T2LIB/LEDGER) SRCSTMF('LEDGER.pf.dds')", &res) == 0
              && res.rc == 0,
          "CRTPF LEDGER failed: %s", res.summary);

    /* Create keyed LF LEDGERL1 over LEDGER */
    snprintf(p_buf, sizeof(p_buf), "%s/LEDGERL1.lf.dds", src_dir);
    CHECK(write_text_file(
              p_buf,
              "     A          R LEDGERR                   PFILE(LEDGER)\n"
              "     A          K MEMO\n"
              "     A          K ACCT\n") == 0,
          "write LEDGERL1.lf.dds failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTLF FILE(T2LIB/LEDGERL1) SRCSTMF('LEDGERL1.lf.dds')", &res) == 0
              && res.rc == 0,
          "CRTLF LEDGERL1 failed: %s", res.summary);

    /* Compile RPGLE exercising full CRUD + keyed navigation */
    snprintf(p_buf, sizeof(p_buf), "%s/CRUDPGM.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-f LEDGER disk usage(*input:*output:*update:*delete) keyed;\n"
              "dcl-f LEDGERL1 disk usage(*input) keyed;\n"
              "dcl-s cnt int(10) inz(0);\n"
              "dcl-s aSum packed(9:2) inz(0);\n"
              "dcl-s eqFlag ind inz(*off);\n"
              "dcl-s missFlag ind inz(*on);\n"
              "dcl-s lastAcct char(4);\n"
              "dcl-s lastAmt packed(9:2) inz(0);\n"
              "dcl-s lfFirst char(16);\n"
              "\n"
              "// 1. WRITE 4 records\n"
              "ACCT = 'A001'; SEQ = 1; AMT = 100.25; MEMO = 'ALPHA'; write LEDGERR;\n"
              "ACCT = 'A001'; SEQ = 2; AMT = 250.50; MEMO = 'GAMMA'; write LEDGERR;\n"
              "ACCT = 'B002'; SEQ = 1; AMT = 50.00;  MEMO = 'BETA';  write LEDGERR;\n"
              "ACCT = 'C003'; SEQ = 1; AMT = 999.99; MEMO = 'ZETA';  write LEDGERR;\n"
              "\n"
              "// 2. SETLL *start + READ forward loop\n"
              "setll *start LEDGER;\n"
              "read LEDGER;\n"
              "dow not %eof(LEDGER);\n"
              "  cnt += 1;\n"
              "  read LEDGER;\n"
              "enddo;\n"
              "\n"
              "// 3. SETLL + READE on partial key 'A001'\n"
              "setll ('A001') LEDGER;\n"
              "eqFlag = %equal(LEDGER);\n"
              "reade ('A001') LEDGER;\n"
              "dow not %eof(LEDGER);\n"
              "  aSum += AMT;\n"
              "  reade ('A001') LEDGER;\n"
              "enddo;\n"
              "\n"
              "// 4. CHAIN + UPDATE B002/1\n"
              "chain ('B002' : 1) LEDGER;\n"
              "if %found(LEDGER);\n"
              "  AMT = 75.50;\n"
              "  MEMO = 'UPDATED';\n"
              "  update LEDGERR;\n"
              "endif;\n"
              "\n"
              "// 5. CHAIN + DELETE C003/1\n"
              "chain ('C003' : 1) LEDGER;\n"
              "if %found(LEDGER);\n"
              "  delete LEDGERR;\n"
              "endif;\n"
              "\n"
              "// 6. CHAIN missing key Z999/1 -> %found = *off\n"
              "chain ('Z999' : 1) LEDGER;\n"
              "missFlag = %found(LEDGER);\n"
              "\n"
              "// 7. SETGT *end + READP backward read\n"
              "setgt *end LEDGER;\n"
              "readp LEDGER;\n"
              "if not %eof(LEDGER);\n"
              "  lastAcct = ACCT;\n"
              "  lastAmt = AMT;\n"
              "endif;\n"
              "\n"
              "// 8. Logical file LEDGERL1 ordered by MEMO (ALPHA < GAMMA < UPDATED)\n"
              "setll *start LEDGERL1;\n"
              "read LEDGERL1;\n"
              "if not %eof(LEDGERL1);\n"
              "  lfFirst = MEMO;\n"
              "endif;\n"
              "\n"
              "dsply ('CNT=' + %char(cnt));\n"
              "dsply ('EQ=' + %char(eqFlag) + ':ASUM=' + %char(aSum));\n"
              "dsply ('MISS=' + %char(missFlag));\n"
              "dsply ('LAST=' + %trim(lastAcct) + ':' + %char(lastAmt));\n"
              "dsply ('LFFIRST=' + %trim(lfFirst));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write CRUDPGM.rpgle failed");

    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(T2LIB/CRUDPGM) SRCSTMF('CRUDPGM.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG CRUDPGM failed: %s", res.summary);
    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "T2LIB", "CRUDPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call CRUDPGM.pgm.so failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "CNT=4"), "CRUDPGM CNT mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "EQ=1:ASUM=350.75"),
          "CRUDPGM READE/ASUM mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "MISS=0"), "CRUDPGM MISS mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "LAST=B002:75.50"),
          "CRUDPGM READP mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "LFFIRST=ALPHA"),
          "CRUDPGM LF read mismatch");

    /* Verify exact persisted bytes in T2LIB/LEDGER via IbmiStore */
    {
        char store_path[576];
        IbmiStoreHandle *h = NULL;
        const IbmiStoreLayout *lay;
        uint8_t rec[128];
        int active = 0, saw_b002 = 0;

        snprintf(store_path, sizeof(store_path), "%s/LEDGER", lib_dir);
        CHECK(ibmi_store_open_local_handle(store_path, IBMI_STORE_INPUT, &h,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open LEDGER store failed: %s", err);
        lay = ibmi_store_h_layout(h);
        CHECK(ibmi_store_h_rewind(h) == IBMI_STORE_OK, "rewind LEDGER");
        while (ibmi_store_h_read(h, rec, sizeof(rec), NULL) == IBMI_STORE_OK) {
            char acct[16], memo[32];
            int64_t seq = 0, amt = 0;
            active++;
            CHECK(decode_store_str_field(lay, rec, "ACCT", acct, sizeof(acct)) == 0
                      && decode_store_num_field(lay, rec, "SEQ", &seq) == 0
                      && decode_store_num_field(lay, rec, "AMT", &amt) == 0
                      && decode_store_str_field(lay, rec, "MEMO", memo, sizeof(memo)) == 0,
                  "decode LEDGER row failed");
            CHECK(strcmp(acct, "C003") != 0,
                  "deleted row C003 still visible in LEDGER");
            if (strcmp(acct, "B002") == 0) {
                const IbmiStoreField *af = find_layout_field(lay, "AMT");
                /* Packed(9,2) for 75.50 = 0x00 0x00 0x07 0x55 0x0F */
                static const uint8_t want_bcd[5] = { 0x00, 0x00, 0x07, 0x55, 0x0F };
                CHECK(seq == 1 && amt == 7550 && strcmp(memo, "UPDATED") == 0,
                      "B002 row mismatch: seq=%" PRId64 " amt=%" PRId64 " memo='%s'",
                      seq, amt, memo);
                /* Check raw CP037 bytes for ACCT "B002" (0xC2 0xF0 0xF0 0xF2) */
                CHECK(rec[0] == 0xC2u && rec[1] == 0xF0u
                          && rec[2] == 0xF0u && rec[3] == 0xF2u,
                      "B002 CP037 ACCT bytes mismatch");
                CHECK(af != NULL && af->length == 5u
                          && memcmp(rec + af->offset, want_bcd, 5u) == 0,
                      "B002 packed BCD bytes mismatch");
                saw_b002 = 1;
            }
        }
        (void)ibmi_store_h_close(h);
        CHECK(active == 3 && saw_b002 == 1,
              "LEDGER persisted active=%d saw_b002=%d", active, saw_b002);
    }

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 3: Slice 2 Interactive COMPANY_SYS Full Differential Oracle   */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *const *inputs;
    size_t input_count;
    size_t cursor;
    IbmiDspFile *depts_dspf;
    IbmiDspFile *nemp_dspf;
    IbmiDspFile *emps_dspf;
    Json *screens[16];
    size_t screen_count;
} OracleNdjsonBridge;

static const IbmiDspFile *bridge_select_file(const OracleNdjsonBridge *b,
                                             const IbmiDspSession *session,
                                             const char *format)
{
    char tmp[64];
    if (strcmp(format, "DETAIL") == 0) {
        return b->nemp_dspf;
    }
    if (ibmi_dsp_get_field(session, format, "XTOT", tmp, sizeof(tmp)) == 0) {
        return b->emps_dspf;
    }
    return b->depts_dspf;
}

static int bridge_on_write(void *vctx, IbmiDspSession *session,
                           const char *format, char *err, size_t err_size)
{
    (void)vctx;
    (void)session;
    (void)format;
    (void)err;
    (void)err_size;
    return 0;
}

static int bridge_on_exfmt(void *vctx, IbmiDspSession *session,
                           const char *format, char *err, size_t err_size)
{
    OracleNdjsonBridge *b = (OracleNdjsonBridge *)vctx;
    const IbmiDspFile *file;
    char *json_buf = NULL;
    size_t jlen = 0;
    Json *scr = NULL;
    Json *inp = NULL;
    const char *aid_str;
    uint8_t aid_byte;
    int is_ca;
    char jerr[256];

    if (b == NULL || b->cursor >= b->input_count) {
        snprintf(err, err_size, "oracle_b NDJSON input exhausted at cursor=%zu",
                 b != NULL ? b->cursor : 0u);
        return -1;
    }
    if (ibmi_dsp_write(session, format, 0u, err, err_size) != 0) {
        return -1;
    }
    file = bridge_select_file(b, session, format);
    json_buf = (char *)malloc(65536u);
    if (json_buf == NULL) {
        snprintf(err, err_size, "out of memory");
        return -1;
    }
    if (ibmi_term_format_screen_json(session, file, format, "exfmt",
                                     file != NULL ? file->name : "",
                                     json_buf, 65535u, &jlen,
                                     err, err_size) != 0) {
        free(json_buf);
        return -1;
    }
    scr = json_parse(json_buf, jlen, jerr, sizeof(jerr));
    free(json_buf);
    if (scr == NULL) {
        snprintf(err, err_size, "oracle_b screen json parse failed: %s", jerr);
        return -1;
    }
    if (b->screen_count < 16u) {
        b->screens[b->screen_count++] = scr;
    } else {
        json_free(scr);
    }

    /* Parse and apply the exact same NDJSON input frame as oracle_a */
    inp = json_parse(b->inputs[b->cursor], strlen(b->inputs[b->cursor]),
                     jerr, sizeof(jerr));
    b->cursor++;
    if (inp == NULL || json_type(inp) != JSON_OBJECT) {
        json_free(inp);
        snprintf(err, err_size, "oracle_b input json parse failed: %s", jerr);
        return -1;
    }
    aid_str = json_object_string(inp, "aid", "Enter");
    aid_byte = ibmi_dsp_aid_value(aid_str);
    is_ca = (aid_byte != 0u && ibmi_dsp_aid_is_ca(session, format, aid_byte));

    if (!is_ca) {
        const Json *fields = json_object_get(inp, "fields");
        const Json *sfl = json_object_get(inp, "sfl");
        if (fields != NULL && json_type(fields) == JSON_OBJECT) {
            size_t i, n = json_object_size(fields);
            for (i = 0; i < n; i++) {
                const char *k = json_object_key(fields, i);
                const Json *v = json_object_value(fields, i);
                const char *sv = (v != NULL && json_type(v) == JSON_STRING)
                                 ? json_string(v) : "";
                if (k != NULL) {
                    (void)ibmi_dsp_set_field(session, format, k, sv,
                                             err, err_size);
                }
            }
            (void)ibmi_dsp_input(session, format, 0u, err, err_size);
        }
        if (sfl != NULL && json_type(sfl) == JSON_ARRAY && file != NULL) {
            const IbmiDspFormat *ctl = ibmi_dsp_find_format(file, format);
            const char *sfl_fmt = (ctl != NULL && ctl->sfl_name[0] != '\0')
                                  ? ctl->sfl_name : "SFLDTA";
            size_t i, n = json_array_size(sfl);
            for (i = 0; i < n; i++) {
                const Json *row = json_array_get(sfl, i);
                uint16_t rrn;
                const Json *rfields;
                if (row == NULL || json_type(row) != JSON_OBJECT) continue;
                rrn = (uint16_t)json_object_number(row, "rrn", 0);
                rfields = json_object_get(row, "fields");
                if (rrn == 0u || rfields == NULL
                        || json_type(rfields) != JSON_OBJECT) {
                    continue;
                }
                if (ibmi_dsp_chain(session, sfl_fmt, rrn,
                                   err, err_size) == IBMI_DSP_OK) {
                    size_t j, nf = json_object_size(rfields);
                    for (j = 0; j < nf; j++) {
                        const char *k = json_object_key(rfields, j);
                        const Json *v = json_object_value(rfields, j);
                        const char *sv = (v != NULL && json_type(v) == JSON_STRING)
                                         ? json_string(v) : "";
                        if (k != NULL) {
                            (void)ibmi_dsp_set_field(session, sfl_fmt, k, sv,
                                                     err, err_size);
                        }
                    }
                    (void)ibmi_dsp_input(session, sfl_fmt, rrn, err, err_size);
                }
            }
        }
    }

    if (ibmi_dsp_exfmt(session, format, aid_str, err, err_size) != 0) {
        json_free(inp);
        return -1;
    }
    json_free(inp);
    return 0;
}

static const IbmiTerminalOps oracle_bridge_ops = {
    bridge_on_write,
    bridge_on_exfmt,
    NULL /* non-owning: shared across DEPTS -> NEWEMP -> EMPLOYEES */
};

static int load_native_dspf_file(const char *dspf_name, const char *path,
                                 IbmiDspFile **out_file)
{
    FILE *fp = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    IbmiDspFile *f;
    char err[256];

    *out_file = NULL;
    if (fp == NULL) return -1;
    if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) <= 0
            || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    buf = (uint8_t *)malloc((size_t)sz);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }
    if (fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    f = ibmi_dsp_file_new();
    if (f == NULL) {
        free(buf);
        return -1;
    }
    if (ibmi_savf_parse_dspf_bytes(dspf_name, buf, (size_t)sz, f,
                                   err, sizeof(err)) != 0) {
        ibmi_dsp_file_free(f);
        free(buf);
        return -1;
    }
    free(buf);
    *out_file = f;
    return 0;
}

static int test_slice2_company_sys_oracle(const char *repo_root,
                                          const char *tmp_root,
                                          const char *ppcrun_bin,
                                          const char *cc_bin)
{
    static const char *const ndjson_steps[6] = {
        "{\"type\":\"input\",\"aid\":\"Enter\",\"sfl\":[{\"rrn\":1,\"fields\":{\"XSEL\":\"8\"}}]}",
        "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"XFIRST\":\"ADA\",\"XINIT\":\"L\",\"XLAST\":\"LOVELACE\",\"XJOB\":\"ENGINEER\",\"XSAL\":\"95000.50\",\"XTEL\":\"4321\"}}",
        "{\"type\":\"input\",\"aid\":\"Enter\",\"sfl\":[{\"rrn\":1,\"fields\":{\"XSEL\":\"5\"}}]}",
        "{\"type\":\"input\",\"aid\":\"Enter\",\"sfl\":[{\"rrn\":2,\"fields\":{\"XSEL\":\"5\"}}]}",
        "{\"type\":\"input\",\"aid\":\"F12\"}",
        "{\"type\":\"input\",\"aid\":\"F3\"}"
    };
    char savf_path[512], oracle_a[512], oracle_b[512], src_b[512], inc_dir[512];
    char p_buf[640], err[256];
    char *line = NULL;
    IbmiRestoreReport rep_a, rep_b;
    Json *screens_a[16];
    size_t count_a = 0, i;
    OracleNdjsonBridge bridge;
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    char msgs[32][256];
    size_t nmsgs;

    memset(screens_a, 0, sizeof(screens_a));
    memset(&bridge, 0, sizeof(bridge));

    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        snprintf(savf_path, sizeof(savf_path),
                 "%s/objects/company_system/COMPANY_SYS.savf",
                 (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root);
    }
    snprintf(oracle_a, sizeof(oracle_a), "%s/oracle_a", tmp_root);
    snprintf(oracle_b, sizeof(oracle_b), "%s/oracle_b", tmp_root);
    snprintf(src_b, sizeof(src_b), "%s/oracle_b_src", tmp_root);
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    CHECK(mkdir(src_b, 0755) == 0, "mkdir oracle_b_src failed");

    /* Restore IDENTICAL COMPANY_SYS.savf snapshots into oracle_a and oracle_b */
    CHECK(ibmi_lib_restore_savf(savf_path, oracle_a, &rep_a,
                                err, sizeof(err)) == 0,
          "restore oracle_a failed: %s", err);
    CHECK(ibmi_lib_restore_savf(savf_path, oracle_b, &rep_b,
                                err, sizeof(err)) == 0,
          "restore oracle_b failed: %s", err);

    /* ---- TARGET A (oracle_a): Real PUB400 DEPTS via ppcrun --dspf-headless ---- */
    line = (char *)malloc(65536u);
    CHECK(line != NULL, "oom line buffer");
    {
        pid_t pid = -1;
        int to_fd = -1, from_fd = -1, rc = -1;
        Json *exit_msg = NULL;
        char *argv[] = {
            (char *)ppcrun_bin, "--lib", oracle_a,
            "--pgm", "DEPTS", "--dspf-headless", NULL
        };
        CHECK(spawn_piped_child(argv, &pid, &to_fd, &from_fd) == 0,
              "spawn ppcrun oracle_a DEPTS failed");

        for (i = 0; i < 6u; i++) {
            Json *scr = read_next_ndjson(from_fd, line, 65536u,
                                         err, sizeof(err));
            if (scr == NULL) {
                (void)wait_child_clean(pid, to_fd, from_fd, &rc);
                free(line);
                for (size_t k = 0; k < count_a; k++) json_free(screens_a[k]);
                CHECK(0, "oracle_a screen %zu parse failed: %s", i + 1u, err);
            }
            screens_a[count_a++] = scr;
            if (fd_write_all(to_fd, ndjson_steps[i], strlen(ndjson_steps[i])) != 0
                    || fd_write_all(to_fd, "\n", 1u) != 0) {
                (void)wait_child_clean(pid, to_fd, from_fd, &rc);
                free(line);
                for (size_t k = 0; k < count_a; k++) json_free(screens_a[k]);
                CHECK(0, "oracle_a write step %zu failed", i + 1u);
            }
        }
        exit_msg = read_next_ndjson(from_fd, line, 65536u, err, sizeof(err));
        CHECK(exit_msg != NULL
                  && strcmp(json_object_string(exit_msg, "type", ""), "exit") == 0
                  && json_object_number(exit_msg, "status", -1) == 0,
              "oracle_a exit frame mismatch");
        json_free(exit_msg);
        CHECK(wait_child_clean(pid, to_fd, from_fd, &rc) == 0 && rc == 0,
              "oracle_a ppcrun exited rc=%d", rc);
    }
    free(line);

    /* ---- TARGET B (oracle_b): Pure Linux-compiled RPGLE modules ---- */
    CHECK(init_job_and_ctx(&job, &ctx, oracle_b, "ORACLEB", src_b, repo_root,
                           cc_bin) == 0,
          "init_job_and_ctx oracle_b failed");
    ctx.include_dir = inc_dir;

    /* 1. EMPDET *SRVPGM (CRTRPGMOD + CRTSRVPGM) */
    snprintf(p_buf, sizeof(p_buf), "%s/EMPDET.rpgle", src_b);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt nomain;\n"
              "dcl-f EMPLOYEE disk usage(*input) keyed;\n"
              "\n"
              "dcl-proc GetDeptTotal export;\n"
              "  dcl-pi *n packed(9:2);\n"
              "    pDept char(3) const;\n"
              "  end-pi;\n"
              "  dcl-s total packed(9:2) inz(0);\n"
              "  setll *start EMPLOYEE;\n"
              "  read EMPLOYEE;\n"
              "  dow not %eof(EMPLOYEE);\n"
              "    if WORKDEPT = pDept;\n"
              "      total += SALARY + BONUS + COMM;\n"
              "    endif;\n"
              "    read EMPLOYEE;\n"
              "  enddo;\n"
              "  return total;\n"
              "end-proc;\n"
              "\n"
              "dcl-proc GetEmpDetail export;\n"
              "  dcl-pi *n char(80);\n"
              "    pEmpNo char(6) const;\n"
              "  end-pi;\n"
              "  dcl-s detail char(80) inz('NOT FOUND');\n"
              "  dcl-s netInc packed(9:2) inz(0);\n"
              "  chain (pEmpNo) EMPLOYEE;\n"
              "  if %found(EMPLOYEE);\n"
              "    netInc = SALARY + BONUS + COMM;\n"
              "    detail = %trim(FIRSTNME) + ' ' + %trim(MIDINIT) + ' '\n"
              "           + %trim(LASTNAME) + ' ' + %char(netInc);\n"
              "  endif;\n"
              "  return detail;\n"
              "end-proc;\n") == 0,
          "write EMPDET.rpgle failed");

    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTRPGMOD MODULE(ORACLEB/EMPDET) SRCSTMF('EMPDET.rpgle')", &res) == 0
              && res.rc == 0,
          "CRTRPGMOD EMPDET failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTSRVPGM SRVPGM(ORACLEB/EMPDET) MODULE(ORACLEB/EMPDET) EXPORT(*ALL)",
              &res) == 0 && res.rc == 0,
          "CRTSRVPGM EMPDET failed: %s", res.summary);

    /* 2. NEWEMP *PGM (CRTBNDRPG) */
    snprintf(p_buf, sizeof(p_buf), "%s/NEWEMP.rpgle", src_b);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-f NEMP workstn;\n"
              "dcl-f EMPLOYEE disk usage(*input:*output) keyed;\n"
              "dcl-pi *n;\n"
              "  pDept char(3) const;\n"
              "end-pi;\n"
              "dcl-s maxId int(10) inz(0);\n"
              "dcl-s curId int(10) inz(0);\n"
              "dcl-s newId int(10) inz(0);\n"
              "dcl-s idStr char(6);\n"
              "dcl-s todayIso date(*iso);\n"
              "\n"
              "setll *start EMPLOYEE;\n"
              "read EMPLOYEE;\n"
              "dow not %eof(EMPLOYEE);\n"
              "  curId = %int(EMPNO);\n"
              "  if curId > maxId;\n"
              "    maxId = curId;\n"
              "  endif;\n"
              "  read EMPLOYEE;\n"
              "enddo;\n"
              "newId = maxId + 100;\n"
              "idStr = %trim(%editc(newId:'X'));\n"
              "dow %len(%trim(idStr)) < 6;\n"
              "  idStr = '0' + %trim(idStr);\n"
              "enddo;\n"
              "\n"
              "XID = idStr;\n"
              "XDEPT = pDept;\n"
              "XFIRST = '';\n"
              "XINIT = '';\n"
              "XLAST = '';\n"
              "XJOB = '';\n"
              "XSAL = '';\n"
              "XTEL = '';\n"
              "XERR = '';\n"
              "write HEADER_FMT;\n"
              "exfmt DETAIL;\n"
              "if not *in12;\n"
              "  todayIso = %date();\n"
              "  EMPNO = idStr;\n"
              "  FIRSTNME = %trim(XFIRST);\n"
              "  MIDINIT = %trim(XINIT);\n"
              "  LASTNAME = %trim(XLAST);\n"
              "  WORKDEPT = pDept;\n"
              "  PHONENO = %trim(XTEL);\n"
              "  HIREDATE = todayIso;\n"
              "  JOB = %trim(XJOB);\n"
              "  EDLEVEL = 0;\n"
              "  SEX = ' ';\n"
              "  BIRTHDATE = todayIso;\n"
              "  SALARY = %dec(%trim(XSAL):9:2);\n"
              "  BONUS = 0;\n"
              "  COMM = 0;\n"
              "  write EMPLOYEE;\n"
              "endif;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write NEWEMP.rpgle failed");

    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(ORACLEB/NEWEMP) SRCSTMF('NEWEMP.rpgle')", &res) == 0
              && res.rc == 0,
          "CRTBNDRPG NEWEMP failed: %s", res.summary);

    /* 3. EMPLOYEES *PGM bound to *SRVPGM EMPDET */
    snprintf(p_buf, sizeof(p_buf), "%s/EMPLOYEES.rpgle", src_b);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-f EMPS workstn sfile(SFLDTA:rrn);\n"
              "dcl-f EMPLOYEE disk usage(*input) keyed;\n"
              "dcl-pi *n;\n"
              "  pDept char(3) const;\n"
              "end-pi;\n"
              "dcl-pr GetDeptTotal packed(9:2);\n"
              "  pDept char(3) const;\n"
              "end-pr;\n"
              "dcl-pr GetEmpDetail char(80);\n"
              "  pEmpNo char(6) const;\n"
              "end-pr;\n"
              "dcl-s rrn zoned(4:0) inz(0);\n"
              "dcl-s detMsg char(80);\n"
              "\n"
              "dow not *in12;\n"
              "  *in75 = *on;\n"
              "  *in85 = *off;\n"
              "  *in95 = *off;\n"
              "  write SFLCTL;\n"
              "  *in75 = *off;\n"
              "  rrn = 0;\n"
              "  setll *start EMPLOYEE;\n"
              "  read EMPLOYEE;\n"
              "  dow not %eof(EMPLOYEE);\n"
              "    if WORKDEPT = pDept;\n"
              "      rrn += 1;\n"
              "      XSEL = ' ';\n"
              "      XID = EMPNO;\n"
              "      XNAME = %trim(LASTNAME) + ', ' + %trim(FIRSTNME);\n"
              "      XJOB = JOB;\n"
              "      write SFLDTA;\n"
              "    endif;\n"
              "    read EMPLOYEE;\n"
              "  enddo;\n"
              "  XTOT = GetDeptTotal(pDept);\n"
              "  *in85 = *on;\n"
              "  *in95 = *on;\n"
              "  write FOOTER_FMT;\n"
              "  exfmt SFLCTL;\n"
              "  if not *in12;\n"
              "    readc SFLDTA;\n"
              "    dow not %eof(EMPS);\n"
              "      if %trim(XSEL) = '5';\n"
              "        detMsg = GetEmpDetail(XID);\n"
              "        dsply detMsg;\n"
              "      endif;\n"
              "      XSEL = ' ';\n"
              "      update SFLDTA;\n"
              "      readc SFLDTA;\n"
              "    enddo;\n"
              "  endif;\n"
              "enddo;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write EMPLOYEES.rpgle failed");

    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(ORACLEB/EMPLOYEES) SRCSTMF('EMPLOYEES.rpgle') "
              "BNDSRVPGM(ORACLEB/EMPDET)", &res) == 0 && res.rc == 0,
          "CRTBNDRPG EMPLOYEES failed: %s", res.summary);

    /* 4. DEPTS *PGM (CRTBNDRPG) calling NEWEMP & EMPLOYEES */
    snprintf(p_buf, sizeof(p_buf), "%s/DEPTS.rpgle", src_b);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-f DEPTS workstn sfile(SFLDTA:rrn);\n"
              "dcl-f DEPARTMENT disk usage(*input) keyed;\n"
              "dcl-pr CallNewEmp extpgm('NEWEMP');\n"
              "  pDept char(3) const;\n"
              "end-pr;\n"
              "dcl-pr CallEmployees extpgm('EMPLOYEES');\n"
              "  pDept char(3) const;\n"
              "end-pr;\n"
              "dcl-s rrn zoned(4:0) inz(0);\n"
              "\n"
              "dow not *in03;\n"
              "  *in75 = *on;\n"
              "  *in85 = *off;\n"
              "  *in95 = *off;\n"
              "  write SFLCTL;\n"
              "  *in75 = *off;\n"
              "  rrn = 0;\n"
              "  setll *start DEPARTMENT;\n"
              "  read DEPARTMENT;\n"
              "  dow not %eof(DEPARTMENT);\n"
              "    rrn += 1;\n"
              "    XSEL = ' ';\n"
              "    XID = DEPTNO;\n"
              "    XNAME = DEPTNAME;\n"
              "    write SFLDTA;\n"
              "    read DEPARTMENT;\n"
              "  enddo;\n"
              "  *in85 = *on;\n"
              "  *in95 = *on;\n"
              "  write FOOTER_FMT;\n"
              "  exfmt SFLCTL;\n"
              "  if not *in03;\n"
              "    readc SFLDTA;\n"
              "    dow not %eof(DEPTS);\n"
              "      if %trim(XSEL) = '8';\n"
              "        CallNewEmp(XID);\n"
              "      elseif %trim(XSEL) = '5';\n"
              "        CallEmployees(XID);\n"
              "      endif;\n"
              "      XSEL = ' ';\n"
              "      update SFLDTA;\n"
              "      readc SFLDTA;\n"
              "    enddo;\n"
              "  endif;\n"
              "enddo;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write DEPTS.rpgle failed");

    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(ORACLEB/DEPTS) SRCSTMF('DEPTS.rpgle')", &res) == 0
              && res.rc == 0,
          "CRTBNDRPG DEPTS failed: %s", res.summary);

    /* Attach NDJSON bridge to job and execute oracle_b/DEPTS.pgm.so! */
    bridge.inputs = ndjson_steps;
    bridge.input_count = 6u;
    snprintf(p_buf, sizeof(p_buf), "%s/DEPTS.dspf.obj", oracle_b);
    CHECK(load_native_dspf_file("DEPTS", p_buf, &bridge.depts_dspf) == 0,
          "load DEPTS.dspf.obj failed");
    snprintf(p_buf, sizeof(p_buf), "%s/NEMP.dspf.obj", oracle_b);
    CHECK(load_native_dspf_file("NEMP", p_buf, &bridge.nemp_dspf) == 0,
          "load NEMP.dspf.obj failed");
    snprintf(p_buf, sizeof(p_buf), "%s/EMPS.dspf.obj", oracle_b);
    CHECK(load_native_dspf_file("EMPS", p_buf, &bridge.emps_dspf) == 0,
          "load EMPS.dspf.obj failed");

    ibmi_job_set_terminal(&job, &oracle_bridge_ops, &bridge);
    drain_msgq(&job.msgq);

    CHECK(ibmi_job_call_native(&job, "ORACLEB", "DEPTS", NULL, 0u,
                               err, sizeof(err)) == 0,
          "oracle_b DEPTS.pgm.so failed: %s", err);

    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);

    /* ---- DIFFERENTIAL PARITY ASSERTIONS (oracle_a vs oracle_b) ---- */
    CHECK(count_a == 6u && bridge.screen_count == 6u,
          "screen count mismatch: oracle_a=%zu oracle_b=%zu",
          count_a, bridge.screen_count);

    for (i = 0; i < 6u; i++) {
        const char *fa = json_object_string(screens_a[i], "format", "");
        const char *fb = json_object_string(bridge.screens[i], "format", "");
        CHECK(strcmp(fa, fb) == 0,
              "screen %zu format mismatch: oracle_a='%s' oracle_b='%s'",
              i + 1u, fa, fb);
    }
    /* Expected format sequence: SFLCTL -> DETAIL -> SFLCTL -> SFLCTL -> SFLCTL -> SFLCTL */
    CHECK(strcmp(json_object_string(bridge.screens[0], "format", ""), "SFLCTL") == 0
              && strcmp(json_object_string(bridge.screens[1], "format", ""), "DETAIL") == 0
              && strcmp(json_object_string(bridge.screens[2], "format", ""), "SFLCTL") == 0
              && strcmp(json_object_string(bridge.screens[3], "format", ""), "SFLCTL") == 0
              && strcmp(json_object_string(bridge.screens[4], "format", ""), "SFLCTL") == 0
              && strcmp(json_object_string(bridge.screens[5], "format", ""), "SFLCTL") == 0,
          "unexpected 5250 format sequence");

    /* Active F3 on DEPTS screens (0, 2, 5) and F12 on DETAIL/EMPLOYEES (1, 3, 4) */
    CHECK(json_screen_has_key(screens_a[0], "F3")
              && json_screen_has_key(bridge.screens[0], "F3"),
          "DEPTS screen 1 missing F3");
    CHECK(json_screen_has_key(screens_a[1], "F12")
              && json_screen_has_key(bridge.screens[1], "F12"),
          "NEWEMP DETAIL missing F12");
    CHECK(json_screen_has_key(screens_a[3], "F12")
              && json_screen_has_key(bridge.screens[3], "F12"),
          "EMPLOYEES SFLCTL missing F12");

    /* Screen 1 displays all 3 departments on both */
    CHECK(json_screen_contains(screens_a[0], "A00")
              && json_screen_contains(bridge.screens[0], "A00")
              && json_screen_contains(bridge.screens[0], "B01")
              && json_screen_contains(bridge.screens[0], "C01"),
          "DEPTS screen missing departments");

    /* Screen 2 displays auto-generated ID 000150 & A00 on both */
    CHECK(json_screen_contains(screens_a[1], "000150")
              && json_screen_contains(bridge.screens[1], "000150")
              && json_screen_contains(bridge.screens[1], "A00"),
          "NEWEMP DETAIL missing 000150/A00");

    /* Screen 4 (EMPLOYEES SFLCTL) displays HAAS, CHRISTINE + LOVELACE, ADA */
    CHECK(json_screen_contains(screens_a[3], "LOVELACE")
              && json_screen_contains(bridge.screens[3], "LOVELACE")
              && json_screen_contains(bridge.screens[3], "HAAS")
              && json_screen_contains(bridge.screens[3], "ENGINEER"),
          "EMPLOYEES screen missing LOVELACE/HAAS/ENGINEER");

    /* EMPDET *SRVPGM message emitted via DSPLY */
    CHECK(msg_list_contains(msgs, nmsgs, "LOVELACE")
              && msg_list_contains(msgs, nmsgs, "95000.50"),
          "EMPDET *SRVPGM DSPLY missing LOVELACE/95000.50 (nmsgs=%zu)", nmsgs);

    /* Compare persisted EMPLOYEE tables between oracle_a and oracle_b! */
    {
        char emp_a_path[576], emp_b_path[576];
        IbmiStoreHandle *ha = NULL, *hb = NULL;
        const IbmiStoreLayout *la, *lb;
        uint8_t ra[256], rb[256];
        uint64_t cnt_a, cnt_b;
        int row_idx = 0, found_ada_a = 0, found_ada_b = 0;

        snprintf(emp_a_path, sizeof(emp_a_path), "%s/EMPLOYEE", oracle_a);
        snprintf(emp_b_path, sizeof(emp_b_path), "%s/EMPLOYEE", oracle_b);
        CHECK(ibmi_store_open_local_handle(emp_a_path, IBMI_STORE_INPUT, &ha,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open oracle_a EMPLOYEE failed: %s", err);
        CHECK(ibmi_store_open_local_handle(emp_b_path, IBMI_STORE_INPUT, &hb,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open oracle_b EMPLOYEE failed: %s", err);

        cnt_a = ibmi_store_h_record_count(ha);
        cnt_b = ibmi_store_h_record_count(hb);
        CHECK(cnt_a == 5u && cnt_b == 5u,
              "EMPLOYEE count mismatch: oracle_a=%" PRIu64 " oracle_b=%" PRIu64,
              cnt_a, cnt_b);

        la = ibmi_store_h_layout(ha);
        lb = ibmi_store_h_layout(hb);
        CHECK(ibmi_store_h_rewind(ha) == IBMI_STORE_OK
                  && ibmi_store_h_rewind(hb) == IBMI_STORE_OK,
              "rewind EMPLOYEE failed");

        while (ibmi_store_h_read(ha, ra, sizeof(ra), NULL) == IBMI_STORE_OK
               && ibmi_store_h_read(hb, rb, sizeof(rb), NULL) == IBMI_STORE_OK) {
            static const char *const str_fields[] = {
                "EMPNO", "FIRSTNME", "MIDINIT", "LASTNAME",
                "WORKDEPT", "PHONENO", "JOB"
            };
            static const char *const num_fields[] = {
                "EDLEVEL", "SALARY", "BONUS", "COMM"
            };
            size_t fi;
            row_idx++;
            for (fi = 0; fi < sizeof(str_fields) / sizeof(str_fields[0]); fi++) {
                char sa[64], sb[64];
                CHECK(decode_store_str_field(la, ra, str_fields[fi], sa, sizeof(sa)) == 0
                          && decode_store_str_field(lb, rb, str_fields[fi], sb, sizeof(sb)) == 0
                          && strcmp(sa, sb) == 0,
                      "EMPLOYEE row %d field %s mismatch: oracle_a='%s' oracle_b='%s'",
                      row_idx, str_fields[fi], sa, sb);
                if (strcmp(str_fields[fi], "LASTNAME") == 0
                        && strcmp(sa, "LOVELACE") == 0) {
                    found_ada_a = 1;
                    found_ada_b = 1;
                }
            }
            for (fi = 0; fi < sizeof(num_fields) / sizeof(num_fields[0]); fi++) {
                int64_t na = 0, nb = 0;
                const IbmiStoreField *fa = find_layout_field(la, num_fields[fi]);
                const IbmiStoreField *fb = find_layout_field(lb, num_fields[fi]);
                CHECK(decode_store_num_field(la, ra, num_fields[fi], &na) == 0
                          && decode_store_num_field(lb, rb, num_fields[fi], &nb) == 0
                          && na == nb,
                      "EMPLOYEE row %d num field %s mismatch: a=%" PRId64 " b=%" PRId64,
                      row_idx, num_fields[fi], na, nb);
                CHECK(fa != NULL && fb != NULL && fa->length == fb->length
                          && memcmp(ra + fa->offset, rb + fb->offset, fa->length) == 0,
                      "EMPLOYEE row %d raw bytes mismatch on %s",
                      row_idx, num_fields[fi]);
            }
        }
        (void)ibmi_store_h_close(ha);
        (void)ibmi_store_h_close(hb);
        CHECK(row_idx == 5 && found_ada_a == 1 && found_ada_b == 1,
              "EMPLOYEE parity scan incomplete: rows=%d ada=%d/%d",
              row_idx, found_ada_a, found_ada_b);
    }

    for (i = 0; i < count_a; i++) json_free(screens_a[i]);
    for (i = 0; i < bridge.screen_count; i++) json_free(bridge.screens[i]);
    ibmi_dsp_file_free(bridge.depts_dspf);
    ibmi_dsp_file_free(bridge.nemp_dspf);
    ibmi_dsp_file_free(bridge.emps_dspf);
    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 4: Slice 3 Embedded SQL + Date/Time BIFs + *DTAARA + INVOICE  */
/* ------------------------------------------------------------------ */

static int test_slice3_embedded_sql_and_invoice(const char *repo_root,
                                                const char *tmp_root,
                                                const char *cc_bin)
{
    char lib_dir[512], src_dir[512], inv_dir[512], inc_dir[512];
    char p_buf[640], bogus_so[640], err[256];
    char msgs[32][256];
    size_t nmsgs;
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;

    snprintf(lib_dir, sizeof(lib_dir), "%s/t4lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t4src", tmp_root);
    snprintf(inv_dir, sizeof(inv_dir), "%s/t4inv", tmp_root);
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t4src failed");
    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "T4LIB", src_dir, repo_root,
                           cc_bin) == 0,
          "init_job_and_ctx t4 failed");
    ctx.include_dir = inc_dir;

    /* 4A. Fail-closed check: CRTBNDRPG MUST reject EXEC SQL with sev>=30 RNF5001 */
    snprintf(p_buf, sizeof(p_buf), "%s/BADSQL.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-s n int(10) inz(0);\n"
              "exec sql select count(*) into :n from ORDHDR;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write BADSQL.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(T4LIB/BADSQL) SRCSTMF('BADSQL.rpgle')", &res) != 0
              && res.rc != 0,
          "CRTBNDRPG unexpectedly accepted EXEC SQL");
    CHECK(res.diag_count > 0u
              && strcmp(res.diags[0].msgid, "RNF5001") == 0
              && res.diags[0].severity >= 30
              && res.diags[0].line == 4u,
          "unexpected BADSQL diag: msgid='%s' sev=%d line=%u text='%s'",
          res.diag_count > 0 ? res.diags[0].msgid : "",
          res.diag_count > 0 ? res.diags[0].severity : -1,
          res.diag_count > 0 ? res.diags[0].line : 0u,
          res.diag_count > 0 ? res.diags[0].text : "");
    snprintf(bogus_so, sizeof(bogus_so), "%s/BADSQL.pgm.so", lib_dir);
    CHECK(!file_exists(bogus_so), "bogus BADSQL.pgm.so created");

    /* 4A-ii. Fail-closed check: CRTSQLRPGI rejects invalid OBJTYPE(*BOGUS) */
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTSQLRPGI OBJ(T4LIB/BADOBJ) SRCSTMF('BADSQL.rpgle') OBJTYPE(*BOGUS)",
              &res) != 0 && res.rc != 0
              && res.diag_count > 0u
              && strcmp(res.diags[0].msgid, "CPD0043") == 0,
          "CRTSQLRPGI invalid OBJTYPE did not fail closed with CPD0043");

    /* 4B. Create ORDHDR PF + LASTORD *DTAARA */
    snprintf(p_buf, sizeof(p_buf), "%s/ORDHDR.pf.dds", src_dir);
    CHECK(write_text_file(
              p_buf,
              "     A                                      UNIQUE\n"
              "     A          R ORDHDRR\n"
              "     A            ORDNO          6S 0\n"
              "     A            CUST          10A\n"
              "     A            AMT            9P 2\n"
              "     A            STATUS         1A\n"
              "     A          K ORDNO\n") == 0,
          "write ORDHDR.pf.dds failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTPF FILE(T4LIB/ORDHDR) SRCSTMF('ORDHDR.pf.dds')", &res) == 0
              && res.rc == 0,
          "CRTPF ORDHDR failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTDTAARA DTAARA(T4LIB/LASTORD) TYPE(*DEC) LEN(6 0) VALUE(1000)",
              &res) == 0 && res.rc == 0,
          "CRTDTAARA LASTORD failed: %s", res.summary);

    /* 4C. Compile SQLTEST.sqlrpgle via CRTSQLRPGI */
    snprintf(p_buf, sizeof(p_buf), "%s/SQLTEST.sqlrpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-s lastOrd packed(6:0) dtaara('LASTORD');\n"
              "dcl-s ordNo int(10);\n"
              "dcl-s cust char(10);\n"
              "dcl-s amt packed(9:2);\n"
              "dcl-s rowCnt int(10) inz(0);\n"
              "dcl-s sumAmt packed(9:2) inz(0);\n"
              "dcl-s missCust char(10) inz('NONE');\n"
              "dcl-s missCode int(10) inz(0);\n"
              "dcl-s missState char(5);\n"
              "dcl-s hitCode int(10) inz(-1);\n"
              "dcl-s curOrder char(40) inz('');\n"
              "dcl-s d1 date(*iso) inz(d'2026-01-15');\n"
              "dcl-s d2 date(*iso);\n"
              "dcl-s d3 date(*iso);\n"
              "dcl-s diffDays int(10) inz(0);\n"
              "\n"
              "exec sql set option commit = *none;\n"
              "\n"
              "// INSERT 3 orders using host variables\n"
              "ordNo = 1003; cust = 'CHARLIE'; amt = 300.00;\n"
              "exec sql insert into ORDHDR (ORDNO, CUST, AMT, STATUS)\n"
              "         values (:ordNo, :cust, :amt, 'O');\n"
              "ordNo = 1001; cust = 'ALICE'; amt = 150.50;\n"
              "exec sql insert into ORDHDR (ORDNO, CUST, AMT, STATUS)\n"
              "         values (:ordNo, :cust, :amt, 'O');\n"
              "ordNo = 1002; cust = 'BOB'; amt = 50.00;\n"
              "exec sql insert into ORDHDR (ORDNO, CUST, AMT, STATUS)\n"
              "         values (:ordNo, :cust, :amt, 'X');\n"
              "\n"
              "// UPDATE & DELETE with host variables\n"
              "ordNo = 1001; amt = 200.50;\n"
              "exec sql update ORDHDR set AMT = :amt where ORDNO = :ordNo;\n"
              "ordNo = 1002;\n"
              "exec sql delete from ORDHDR where ORDNO = :ordNo;\n"
              "\n"
              "// SELECT COUNT(*), SUM(AMT) INTO (SQLCODE = 0)\n"
              "exec sql select count(*), sum(AMT) into :rowCnt, :sumAmt\n"
              "         from ORDHDR where STATUS = 'O';\n"
              "hitCode = SQLCODE;\n"
              "\n"
              "// SELECT missing row -> SQLCODE = 100, SQLSTATE = '02000'\n"
              "ordNo = 9999;\n"
              "exec sql select CUST into :missCust from ORDHDR where ORDNO = :ordNo;\n"
              "missCode = SQLCODE;\n"
              "missState = SQLSTATE;\n"
              "\n"
              "// DECLARE / OPEN / FETCH / CLOSE cursor with ORDER BY\n"
              "exec sql declare C1 cursor for\n"
              "         select ORDNO, CUST, AMT from ORDHDR order by ORDNO;\n"
              "exec sql open C1;\n"
              "exec sql fetch C1 into :ordNo, :cust, :amt;\n"
              "dow SQLCODE = 0;\n"
              "  if %len(%trim(curOrder)) > 0;\n"
              "    curOrder = %trim(curOrder) + ',';\n"
              "  endif;\n"
              "  curOrder = %trim(curOrder) + %char(ordNo) + ':' + %trim(cust);\n"
              "  exec sql fetch C1 into :ordNo, :cust, :amt;\n"
              "enddo;\n"
              "exec sql close C1;\n"
              "\n"
              "// Date arithmetic BIFs\n"
              "d2 = d1 + %days(20);\n"
              "d3 = d1 + %months(2);\n"
              "diffDays = %diff(d3 : d1 : *days);\n"
              "\n"
              "// *DTAARA IN / OUT\n"
              "in lastOrd;\n"
              "lastOrd += 1;\n"
              "out lastOrd;\n"
              "\n"
              "dsply ('SQLHIT=' + %char(hitCode) + ':' + %char(rowCnt) + ':' + %char(sumAmt));\n"
              "dsply ('SQLMISS=' + %char(missCode) + ':' + %trim(missState));\n"
              "dsply ('CURSOR=' + %trim(curOrder));\n"
              "dsply ('DATES=' + %char(d2) + '|' + %char(d3) + '|' + %char(diffDays));\n"
              "dsply ('DTAARA=' + %char(lastOrd));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write SQLTEST.sqlrpgle failed");

    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTSQLRPGI OBJ(T4LIB/SQLTEST) SRCSTMF('SQLTEST.sqlrpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTSQLRPGI SQLTEST failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "T4LIB", "SQLTEST", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call SQLTEST.pgm.so failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "SQLHIT=0:2:500.50"),
          "SQLTEST SQLHIT mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "SQLMISS=100:02000"),
          "SQLTEST SQLMISS mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "CURSOR=1001:ALICE,1003:CHARLIE"),
          "SQLTEST CURSOR ORDER BY mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "DATES=2026-02-04|2026-03-15|59"),
          "SQLTEST Date BIFs mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "DTAARA=1001"),
          "SQLTEST DTAARA mismatch");

    /* Verify persisted *DTAARA value on disk = 1001 */
    {
        int64_t da_val = 0;
        CHECK(ibmi_rt_dtaara_in_num(&job, "T4LIB", "LASTORD", 0u, &da_val,
                                    err, sizeof(err)) == 0 && da_val == 1001,
              "persisted LASTORD=%" PRId64 " != 1001 (%s)", da_val, err);
    }

    /* 4D. Cross-check real PUB400 INVOICE.savf ITEMMAS & CUSTMAS */
    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        char inv_savf[512], spec[640], item_path[576], cust_path[576];
        IbmiRestoreReport irep;
        IbmiStoreHandle *h = NULL;
        const IbmiStoreLayout *lay;
        uint8_t rec[1024];
        int64_t gt_item_cnt = 0, gt_cust_cnt = 0, gt_price_sum = 0;
        char want_summary[128];

        snprintf(inv_savf, sizeof(inv_savf),
                 "%s/objects/invoice/INVOICE.savf",
                 (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root);
        if (access(inv_savf, R_OK) == 0) {
        CHECK(ibmi_lib_restore_savf(inv_savf, inv_dir, &irep,
                                    err, sizeof(err)) == 0,
              "restore INVOICE.savf failed: %s", err);

        /* Compute ground truth directly via IbmiStore */
        snprintf(item_path, sizeof(item_path), "%s/ITEMMAS", inv_dir);
        CHECK(ibmi_store_open_local_handle(item_path, IBMI_STORE_INPUT, &h,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open ITEMMAS failed: %s", err);
        lay = ibmi_store_h_layout(h);
        CHECK(ibmi_store_h_rewind(h) == IBMI_STORE_OK, "rewind ITEMMAS");
        while (ibmi_store_h_read(h, rec, sizeof(rec), NULL) == IBMI_STORE_OK) {
            int64_t pr = 0;
            CHECK(decode_store_num_field(lay, rec, "PRICE", &pr) == 0,
                  "decode ITEMMAS PRICE failed");
            gt_item_cnt++;
            gt_price_sum += pr; /* scale 3 */
        }
        (void)ibmi_store_h_close(h);

        snprintf(cust_path, sizeof(cust_path), "%s/CUSTMAS", inv_dir);
        CHECK(ibmi_store_open_local_handle(cust_path, IBMI_STORE_INPUT, &h,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open CUSTMAS failed: %s", err);
        gt_cust_cnt = (int64_t)ibmi_store_h_record_count(h);
        (void)ibmi_store_h_close(h);
        CHECK(gt_item_cnt == 17 && gt_cust_cnt == 14,
              "INVOICE counts unexpected: items=%" PRId64 " custs=%" PRId64,
              gt_item_cnt, gt_cust_cnt);

        /* Add INVOICE library to *LIBL and query via CRTSQLRPGI */
        snprintf(spec, sizeof(spec), "INVOICE=%s", inv_dir);
        CHECK(ibmi_job_add_lib(&job, spec, err, sizeof(err)) == 0,
              "add INVOICE to *LIBL failed: %s", err);

        snprintf(p_buf, sizeof(p_buf), "%s/INVQRY.sqlrpgle", src_dir);
        CHECK(write_text_file(
                  p_buf,
                  "**FREE\n"
                  "ctl-opt dftactgrp(*no);\n"
                  "dcl-s itemCnt int(10) inz(0);\n"
                  "dcl-s custCnt int(10) inz(0);\n"
                  "dcl-s sumPrice packed(11:3) inz(0);\n"
                  "exec sql set option commit = *none;\n"
                  "exec sql select count(*), sum(PRICE) into :itemCnt, :sumPrice\n"
                  "         from ITEMMAS;\n"
                  "exec sql select count(*) into :custCnt from CUSTMAS;\n"
                  "dsply ('INV=' + %char(itemCnt) + ':' + %char(custCnt) + ':' + %char(sumPrice));\n"
                  "*inlr = *on;\n"
                  "return;\n") == 0,
              "write INVQRY.sqlrpgle failed");

        CHECK(ibmi_build_exec_cl(&ctx,
                  "CRTSQLRPGI OBJ(T4LIB/INVQRY) SRCSTMF('INVQRY.sqlrpgle')", &res) == 0
                  && res.rc == 0,
              "CRTSQLRPGI INVQRY failed: %s", res.summary);
        drain_msgq(&job.msgq);
        CHECK(ibmi_job_call_native(&job, "T4LIB", "INVQRY", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "call INVQRY.pgm.so failed: %s", err);
        nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
        {
            char pstr[64];
            ibmi_rt_fmt_dec(gt_price_sum, 3u, pstr, sizeof(pstr));
            snprintf(want_summary, sizeof(want_summary),
                     "INV=%" PRId64 ":%" PRId64 ":%s",
                     gt_item_cnt, gt_cust_cnt, pstr);
        }
        CHECK(msg_list_has_exact(msgs, nmsgs, want_summary),
              "INVOICE SQL parity mismatch: want='%s' got='%s'",
              want_summary, nmsgs > 0 ? msgs[0] : "");
        }
    }

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 5: ibmic Standalone CLI + #line DWARF + hot_allocs == 0       */
/* ------------------------------------------------------------------ */

static int test_ibmic_cli_dwarf_and_hot_allocs(const char *repo_root,
                                               const char *tmp_root,
                                               const char *ibmic_bin,
                                               const char *cc_bin)
{
    char src_dir[512], out_dir[512], inc_dir[512], rpg_path[640];
    char sql_path[640], srv_path[640], so_path[640], srv_so[640];
    char out_buf[32768];
    char err[256];
    int rc = -1;

    snprintf(src_dir, sizeof(src_dir), "%s/t5src", tmp_root);
    snprintf(out_dir, sizeof(out_dir), "%s/t5out", tmp_root);
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    CHECK(mkdir(src_dir, 0755) == 0 && mkdir(out_dir, 0755) == 0,
          "mkdir t5 dirs failed");

    snprintf(rpg_path, sizeof(rpg_path), "%s/CLI_DEMO.rpgle", src_dir);
    CHECK(write_text_file(
              rpg_path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-s a int(10) inz(19);\n"
              "dcl-s b int(10) inz(23);\n"
              "dsply ('CLI=' + %char(a + b));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write CLI_DEMO.rpgle failed");

    /* 5A. ibmic --emit-ir */
    {
        char *argv[] = { (char *)ibmic_bin, "--emit-ir", rpg_path, NULL };
        CHECK(run_execvp_capture(argv, out_buf, sizeof(out_buf), &rc) == 0
                  && rc == 0 && strlen(out_buf) > 16u,
              "ibmic --emit-ir failed (rc=%d): %s", rc, out_buf);
    }

    /* 5B. ibmic --emit-c -> verify #line directives referencing CLI_DEMO.rpgle */
    {
        char *argv[] = { (char *)ibmic_bin, "--emit-c", rpg_path, NULL };
        CHECK(run_execvp_capture(argv, out_buf, sizeof(out_buf), &rc) == 0
                  && rc == 0
                  && strstr(out_buf, "#line ") != NULL
                  && strstr(out_buf, "CLI_DEMO.rpgle") != NULL
                  && strstr(out_buf, "ibmi_pgm_main") != NULL,
              "ibmic --emit-c missing #line or ibmi_pgm_main (rc=%d)", rc);
    }

    /* 5C. ibmic --mode sqlrpg -> standalone .pgm.so */
    snprintf(sql_path, sizeof(sql_path), "%s/CLI_SQL.sqlrpgle", src_dir);
    snprintf(so_path, sizeof(so_path), "%s/CLI_SQL.pgm.so", out_dir);
    CHECK(write_text_file(
              sql_path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "exec sql set option commit = *none;\n"
              "dsply 'SQLCLI_OK';\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write CLI_SQL.sqlrpgle failed");
    {
        char *argv[12];
        int k = 0;
        argv[k++] = (char *)ibmic_bin;
        argv[k++] = (char *)"--mode";
        argv[k++] = (char *)"sqlrpg";
        argv[k++] = (char *)"--include-dir";
        argv[k++] = inc_dir;
        if (cc_bin != NULL && cc_bin[0] != '\0') {
            argv[k++] = (char *)"--cc";
            argv[k++] = (char *)cc_bin;
        }
        argv[k++] = (char *)"--out";
        argv[k++] = so_path;
        argv[k++] = sql_path;
        argv[k] = NULL;
        CHECK(run_execvp_capture(argv, out_buf, sizeof(out_buf), &rc) == 0
                  && rc == 0 && file_exists(so_path),
              "ibmic --mode sqlrpg failed (rc=%d): %s", rc, out_buf);
    }

    /* 5C-ii. Verify DWARF .debug_line maps compiled .so back to CLI_SQL.sqlrpgle */
    {
        char *argv[] = {
            (char *)"readelf", (char *)"--debug-dump=decodedline",
            so_path, NULL
        };
        if (run_execvp_capture(argv, out_buf, sizeof(out_buf), &rc) == 0
                && rc == 0) {
            CHECK(strstr(out_buf, "CLI_SQL.sqlrpgle") != NULL,
                  "DWARF decodedline missing CLI_SQL.sqlrpgle mapping");
        }
    }

    /* 5D. ibmic --srvpgm -> standalone .srvpgm.so */
    snprintf(srv_path, sizeof(srv_path), "%s/CLI_SRV.rpgle", src_dir);
    snprintf(srv_so, sizeof(srv_so), "%s/CLI_SRV.srvpgm.so", out_dir);
    CHECK(write_text_file(
              srv_path,
              "**FREE\n"
              "ctl-opt nomain;\n"
              "dcl-proc AddTen export;\n"
              "  dcl-pi *n int(10);\n"
              "    v int(10) const;\n"
              "  end-pi;\n"
              "  return v + 10;\n"
              "end-proc;\n") == 0,
          "write CLI_SRV.rpgle failed");
    {
        char *argv[12];
        int k = 0;
        argv[k++] = (char *)ibmic_bin;
        argv[k++] = (char *)"--srvpgm";
        argv[k++] = (char *)"--include-dir";
        argv[k++] = inc_dir;
        if (cc_bin != NULL && cc_bin[0] != '\0') {
            argv[k++] = (char *)"--cc";
            argv[k++] = (char *)cc_bin;
        }
        argv[k++] = (char *)"--out";
        argv[k++] = srv_so;
        argv[k++] = srv_path;
        argv[k] = NULL;
        CHECK(run_execvp_capture(argv, out_buf, sizeof(out_buf), &rc) == 0
                  && rc == 0 && file_exists(srv_so),
              "ibmic --srvpgm failed (rc=%d): %s", rc, out_buf);
    }

    /* 5E. hot_allocs == 0 on ibmi_rt_file_get_num / set_num / get_str / set_str
     *     and ibmi_rt_key_add_str / ibmi_rt_key_add_num! */
    {
        char hot_lib[512], dds_path[640];
        IbmiJob job;
        IbmiBuildCtx ctx;
        IbmiBuildResult res;
        IbmiRpgFile rf;
        IbmiRpgKeyBuf kb;
        size_t allocs_before, allocs_after;
        int iter;
        int64_t val = 0;
        char sbuf[32];

        snprintf(hot_lib, sizeof(hot_lib), "%s/t5hot", tmp_root);
        CHECK(init_job_and_ctx(&job, &ctx, hot_lib, "HOTLIB", src_dir,
                               repo_root, cc_bin) == 0,
              "init hot job failed");
        snprintf(dds_path, sizeof(dds_path), "%s/HOTF.pf.dds", src_dir);
        CHECK(write_text_file(
                  dds_path,
                  "     A                                      UNIQUE\n"
                  "     A          R HOTFR\n"
                  "     A            KSTR           4A\n"
                  "     A            KNUM           5S 0\n"
                  "     A            AMT            9P 2\n"
                  "     A          K KSTR\n"
                  "     A          K KNUM\n") == 0,
              "write HOTF.pf.dds failed");
        CHECK(ibmi_build_exec_cl(&ctx,
                  "CRTPF FILE(HOTLIB/HOTF) SRCSTMF('HOTF.pf.dds')", &res) == 0
                  && res.rc == 0,
              "CRTPF HOTF failed: %s", res.summary);

        ibmi_rt_file_init(&rf);
        CHECK(ibmi_rt_file_open(&job, "HOTLIB", "HOTF", IBMI_STORE_UPDATE,
                                &rf, err, sizeof(err)) == 0,
              "ibmi_rt_file_open HOTF failed: %s", err);

        allocs_before = g_alloc_calls;
        for (iter = 0; iter < 5000; iter++) {
            if (ibmi_rt_file_clear_rec(&rf) != 0
                    || ibmi_rt_file_set_str(&rf, "KSTR", "H001") != 0
                    || ibmi_rt_file_set_num(&rf, "KNUM", (int64_t)iter, 0u) != 0
                    || ibmi_rt_file_set_num(&rf, "AMT", 123456, 2u) != 0
                    || ibmi_rt_file_get_str(&rf, "KSTR", sbuf, sizeof(sbuf)) != 0
                    || ibmi_rt_file_get_num(&rf, "AMT", 2u, &val) != 0) {
                (void)ibmi_rt_file_close(&rf);
                ibmi_job_free(&job);
                CHECK(0, "hot-path field codec failed at iter %d", iter);
            }
            ibmi_rt_key_reset(&kb);
            if (ibmi_rt_key_add_str(&kb, &rf, "H001") != 0
                    || ibmi_rt_key_add_num(&kb, &rf, (int64_t)iter, 0u) != 0) {
                (void)ibmi_rt_file_close(&rf);
                ibmi_job_free(&job);
                CHECK(0, "hot-path key builder failed at iter %d", iter);
            }
        }
        allocs_after = g_alloc_calls;
        (void)ibmi_rt_file_close(&rf);
        ibmi_job_free(&job);

        CHECK(val == 123456 && strcmp(sbuf, "H001") == 0,
              "hot-path value mismatch: val=%" PRId64 " sbuf='%s'", val, sbuf);
        CHECK(allocs_after == allocs_before,
              "hot-path made %zu heap allocations (must be 0)",
              allocs_after - allocs_before);
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                        */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    const char *repo_root = "..";
    const char *ppcrun_bin = "build/ppcrun";
    const char *ibmic_bin = "build/ibmic";
    const char *cc_bin = "";
    char tmp_root[64];
    int i, rc = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            ppcrun_bin = argv[++i];
        } else if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            ibmic_bin = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        } else {
            fprintf(stderr,
                    "usage: %s --root DIR --ppcrun BIN --ibmic BIN [--cc CC]\n",
                    argv[0]);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    strcpy(tmp_root, "/tmp/ibmi_step3b_XXXXXX");
    if (mkdtemp(tmp_root) == NULL) {
        fprintf(stderr, "step3b_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    if (test_slice1_compiler_and_oracle(repo_root, tmp_root, ppcrun_bin,
                                        cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_slice1_record_io(repo_root, tmp_root, cc_bin) != 0) {
        rc = 1;
    }
    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        char csys_probe[512];
        const char *croot = (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root;
        snprintf(csys_probe, sizeof(csys_probe),
                 "%s/objects/company_system/COMPANY_SYS.savf", croot);
        if (rc == 0 && access(csys_probe, R_OK) == 0
                && test_slice2_company_sys_oracle(repo_root, tmp_root,
                                                  ppcrun_bin, cc_bin) != 0) {
            rc = 1;
        }
    }
    if (rc == 0 && test_slice3_embedded_sql_and_invoice(repo_root, tmp_root,
                                                        cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_ibmic_cli_dwarf_and_hot_allocs(repo_root, tmp_root,
                                                       ibmic_bin, cc_bin) != 0) {
        rc = 1;
    }

    (void)rm_rf(tmp_root);

    if (rc != 0 || g_failures != 0) {
        fprintf(stderr, "step3b_test: FAIL (%d checks, %d failures)\n",
                g_checks, g_failures);
        return 1;
    }
    printf("step3b_test: PASS (%d checks, 0 failures, hot_allocs=0)\n", g_checks);
    return 0;
}
