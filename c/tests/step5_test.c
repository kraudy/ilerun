/* Step 5 Verification Suite:
 *   1. File Overrides (OVRDBF / DLTOVR / *ACTGRPDFN vs *JOB / cycles / RPGLE)
 *   2. QCMDEXC (direct + compiled RPGLE PACKED(15:5) & INT(10) + CALLP(E)/MONITOR)
 *   3. Commitment Control (STRCMTCTL / ENDCMTCTL / COMMIT / ROLBK / RCLACTGRP /
 *      RPGLE DCL-F COMMIT + EXEC SQL COMMIT/ROLLBACK / PG isolation / multi-tenant)
 *   4. Spooled Files & Pure-C11 PDF-1.4 (CRTPRTF / PRTF+OFLIND(*INOF) /
 *      QSYSPRT+OFLIND(inof) / WRKSPLF / CPYSPLF / DLTSPLF / CVTSPLPDF / PG DDL)
 *   5. Batch Job Queues (SBMJOB / WRKSBMJOB / WRKACTJOB / ENDJOB / PG SKIP LOCKED
 *      + SQLi rejection) & Live Loopback TCP HTTP/1.1 Server Integration Tests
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

#include "ibmi_batch.h"
#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_rpc.h"
#include "ibmi_splf.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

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

static int dir_exists(const char *path)
{
    struct stat st;
    return path != NULL && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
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

static int read_whole_bytes(const char *path, uint8_t **out_buf, size_t *out_len)
{
    FILE *fp;
    long sz;
    uint8_t *buf;
    size_t n;

    *out_buf = NULL;
    *out_len = 0u;
    fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    sz = ftell(fp);
    if (sz < 0 || sz > 16 * 1024 * 1024) {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }
    n = (sz > 0) ? fread(buf, 1u, (size_t)sz, fp) : 0u;
    fclose(fp);
    buf[n] = '\0';
    *out_buf = buf;
    *out_len = n;
    return 0;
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

static const uint8_t *find_bytes(const uint8_t *hay, size_t hay_len,
                                 const char *needle)
{
    size_t nlen = strlen(needle);
    size_t i;
    if (hay == NULL || nlen == 0u || nlen > hay_len) {
        return NULL;
    }
    for (i = 0u; i + nlen <= hay_len; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

static int msgq_contains(const IbmiMsgQueue *q, const char *needle)
{
    size_t i;
    if (q == NULL || needle == NULL) {
        return 0;
    }
    for (i = 0u; i < q->count && i < IBMI_MSGQ_MAX_MSGS; i++) {
        const IbmiMsg *m = &q->entries[i];
        char txt[sizeof(m->data) + 1u];
        size_t dlen;
        if (!m->active) {
            continue;
        }
        dlen = m->data_len < sizeof(m->data) ? m->data_len : sizeof(m->data);
        memcpy(txt, m->data, dlen);
        txt[dlen] = '\0';
        if (strstr(txt, needle) != NULL) {
            return 1;
        }
    }
    return 0;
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
    ibmi_job_set_user(job, "STEP5USR");
    ibmi_job_set_timestamp(job, "2026-11-26-04.00.00.000000");

    ibmi_build_ctx_init(ctx, job);
    ctx->src_root = src_root;
    ctx->include_dir = inc_dir;
    ctx->cc_path = (cc_bin != NULL && cc_bin[0] != '\0') ? cc_bin : NULL;
    return 0;
}

static int run_cl(IbmiBuildCtx *ctx, const char *cmd, IbmiBuildResult *res)
{
    memset(res, 0, sizeof(*res));
    return ibmi_build_exec_cl(ctx, cmd, res);
}

static int verify_local_store_dir(const char *store_dir)
{
    char err[256];
    return ibmi_store_verify(store_dir, err, sizeof(err)) == IBMI_STORE_OK ? 0 : -1;
}

/* Programmatic PDF-1.4 structural & byte-exact xref validator. */
static int validate_pdf14(const uint8_t *buf, size_t len,
                          const char *expected_text,
                          size_t min_pages)
{
    const uint8_t *sx;
    const uint8_t *p;
    size_t trim_len = len;
    unsigned long xref_off = 0ul;
    unsigned long first_obj = 0ul;
    unsigned long obj_cnt = 0ul;
    unsigned long i;
    size_t page_hits = 0u;
    const uint8_t *scan;

    CHECK(buf != NULL && len > 64u, "PDF buffer empty or too small (%zu)", len);
    CHECK(memcmp(buf, "%PDF-1.4", 8u) == 0, "PDF missing %%PDF-1.4 header");

    while (trim_len > 0u && (buf[trim_len - 1u] == '\n'
            || buf[trim_len - 1u] == '\r' || buf[trim_len - 1u] == ' ')) {
        trim_len--;
    }
    CHECK(trim_len >= 5u && memcmp(buf + trim_len - 5u, "%%EOF", 5u) == 0,
          "PDF does not end with %%%%EOF");

    CHECK(find_bytes(buf, len, "/Type /Catalog") != NULL,
          "PDF missing /Type /Catalog");
    CHECK(find_bytes(buf, len, "/Type /Pages") != NULL,
          "PDF missing /Type /Pages");
    CHECK(find_bytes(buf, len, "/Courier") != NULL,
          "PDF missing /Courier font");
    CHECK(find_bytes(buf, len, "trailer") != NULL,
          "PDF missing trailer dictionary");

    /* Count /Type /Page occurrences (exclude /Type /Pages) */
    scan = buf;
    while (scan < buf + len) {
        const uint8_t *hit = find_bytes(scan, (size_t)(buf + len - scan), "/Type /Page");
        if (hit == NULL) {
            break;
        }
        if ((size_t)(hit - buf) + 11u < len && hit[11] != 's') {
            page_hits++;
        }
        scan = hit + 11u;
    }
    CHECK(page_hits >= min_pages,
          "PDF page count %zu < expected minimum %zu", page_hits, min_pages);

    if (expected_text != NULL && expected_text[0] != '\0') {
        CHECK(find_bytes(buf, len, expected_text) != NULL,
              "PDF missing expected report text '%s'", expected_text);
    }

    /* Locate startxref and verify byte-exact xref table & every object offset */
    sx = find_bytes(buf, len, "startxref");
    CHECK(sx != NULL, "PDF missing startxref");
    p = sx + 9u;
    while (p < buf + len && (*p == ' ' || *p == '\r' || *p == '\n')) {
        p++;
    }
    CHECK(p < buf + len && isdigit((unsigned char)*p),
          "PDF startxref missing numeric offset");
    xref_off = strtoul((const char *)p, NULL, 10);
    CHECK(xref_off > 0ul && xref_off + 4ul < len,
          "PDF startxref offset %lu out of range (len=%zu)", xref_off, len);
    CHECK(memcmp(buf + xref_off, "xref", 4u) == 0,
          "PDF byte offset %lu does not point to 'xref'", xref_off);

    /* Parse "xref\n<first> <count>\n" */
    p = buf + xref_off + 4u;
    while (p < buf + len && (*p == ' ' || *p == '\r' || *p == '\n')) {
        p++;
    }
    CHECK(sscanf((const char *)p, "%lu %lu", &first_obj, &obj_cnt) == 2
              && first_obj == 0ul && obj_cnt >= 6ul,
          "PDF invalid xref subsection header (first=%lu cnt=%lu)",
          first_obj, obj_cnt);
    while (p < buf + len && *p != '\n') {
        p++;
    }
    if (p < buf + len && *p == '\n') {
        p++;
    }

    for (i = 0ul; i < obj_cnt; i++) {
        unsigned long off = 0ul, gen = 0ul;
        char flag = 0;
        CHECK(p < buf + len, "PDF xref truncated at entry %lu", i);
        CHECK(sscanf((const char *)p, "%lu %lu %c", &off, &gen, &flag) == 3,
              "PDF malformed xref entry %lu", i);
        if (i == 0ul) {
            CHECK(flag == 'f' && gen == 65535ul,
                  "PDF xref[0] must be free head 65535 f");
        } else {
            char hdr[32];
            size_t hlen;
            CHECK(flag == 'n', "PDF xref[%lu] expected 'n', got '%c'", i, flag);
            CHECK(off < len, "PDF xref[%lu] offset %lu out of bounds", i, off);
            snprintf(hdr, sizeof(hdr), "%lu 0 obj", i);
            hlen = strlen(hdr);
            CHECK(off + hlen <= len && memcmp(buf + off, hdr, hlen) == 0,
                  "PDF xref[%lu] offset %lu does not match '%s'", i, off, hdr);
        }
        while (p < buf + len && *p != '\n') {
            p++;
        }
        if (p < buf + len && *p == '\n') {
            p++;
        }
    }
    return 0;
}

static int run_child_exec(char *const argv[], char *out_buf, size_t out_cap)
{
    int pfd[2];
    pid_t pid;
    int status = 0;
    size_t total = 0u;

    if (out_buf != NULL && out_cap > 0u) {
        out_buf[0] = '\0';
    }
    if (pipe(pfd) != 0) {
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    while (out_buf != NULL && total + 1u < out_cap) {
        ssize_t n = read(pfd[0], out_buf + total, out_cap - 1u - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    if (out_buf != NULL && out_cap > 0u) {
        out_buf[total] = '\0';
    }
    close(pfd[0]);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Pillar 1: File Overrides (OVRDBF / DLTOVR / Scopes / RPGLE)        */
/* ------------------------------------------------------------------ */

static int test_overrides(const char *tmp_root, const char *inc_dir,
                          const char *cc_bin)
{
    char lib1[512], lib2[512], src_dir[512], path[640], spec2[640];
    char err[256], olib[32], ofile[32];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    IbmiActGrp *ag = NULL;
    uint32_t prev_ag = 0u;
    int created_new = 0;
    size_t stmts = 0u;

    snprintf(lib1, sizeof(lib1), "%s/ovr_lib1", tmp_root);
    snprintf(lib2, sizeof(lib2), "%s/ovr_lib2", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/ovr_src", tmp_root);
    CHECK(mkdir(lib1, 0755) == 0, "mkdir lib1 failed");
    CHECK(mkdir(lib2, 0755) == 0, "mkdir lib2 failed");
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir ovr_src failed");

    CHECK(init_job_and_ctx(&job, &ctx, lib1, "LIB1", src_dir, inc_dir, cc_bin) == 0,
          "init_job_and_ctx failed");
    snprintf(spec2, sizeof(spec2), "LIB2=%s", lib2);
    CHECK(ibmi_job_add_lib(&job, spec2, err, sizeof(err)) == 0,
          "add LIB2 failed: %s", err);

    /* 1A. No override -> resolve returns 0 */
    CHECK(ibmi_job_resolve_override(&job, "LIB1", "CUSTPF",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 0,
          "expected no override (0)");
    CHECK(strcmp(olib, "LIB1") == 0 && strcmp(ofile, "CUSTPF") == 0,
          "unoverridden resolution mismatch: %s/%s", olib, ofile);

    /* 1B. Single override (JOB scope) */
    CHECK(ibmi_job_add_override(&job, "CUSTPF", "LIB1", "STGCUST", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "add single override failed: %s", err);
    CHECK(ibmi_job_resolve_override(&job, "*LIBL", "CUSTPF",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 1,
          "resolve single override expected 1");
    CHECK(strcmp(olib, "LIB1") == 0 && strcmp(ofile, "STGCUST") == 0,
          "single override target mismatch: %s/%s", olib, ofile);

    /* 1C. Same-name library redirect (CUSTPF -> LIB2/CUSTPF) terminates cleanly */
    CHECK(ibmi_job_add_override(&job, "CUSTPF", "LIB2", "CUSTPF", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "same-name lib redirect add failed: %s", err);
    CHECK(ibmi_job_resolve_override(&job, "LIB1", "CUSTPF",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 1,
          "same-name lib redirect resolve expected 1");
    CHECK(strcmp(olib, "LIB2") == 0 && strcmp(ofile, "CUSTPF") == 0,
          "same-name lib redirect mismatch: %s/%s", olib, ofile);

    /* 1D. Chained overrides (FILE_A -> FILE_B -> LIB2/FILE_C) */
    CHECK(ibmi_job_add_override(&job, "FILE_A", "", "FILE_B", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "chain hop 1 failed");
    CHECK(ibmi_job_add_override(&job, "FILE_B", "LIB2", "FILE_C", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "chain hop 2 failed");
    CHECK(ibmi_job_resolve_override(&job, NULL, "FILE_A",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 1,
          "chained override resolve failed: %s", err);
    CHECK(strcmp(olib, "LIB2") == 0 && strcmp(ofile, "FILE_C") == 0,
          "chained override mismatch: %s/%s", olib, ofile);

    /* 1E. Cycle detection fail-closed (2-node and 3-node cycles) */
    CHECK(ibmi_job_add_override(&job, "CYC1", "", "CYC2", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "cyc1->cyc2 failed");
    CHECK(ibmi_job_add_override(&job, "CYC2", "", "CYC1", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "cyc2->cyc1 failed");
    CHECK(ibmi_job_resolve_override(&job, NULL, "CYC1",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == -1,
          "2-node cycle must fail closed");
    CHECK(strstr(err, "CPF9841") != NULL,
          "2-node cycle expected CPF9841, got: %s", err);

    CHECK(ibmi_job_add_override(&job, "P1", "", "P2", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "p1->p2 failed");
    CHECK(ibmi_job_add_override(&job, "P2", "", "P3", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "p2->p3 failed");
    CHECK(ibmi_job_add_override(&job, "P3", "", "P1", NULL,
                                IBMI_OVR_SCOPE_JOB, err, sizeof(err)) == 0,
          "p3->p1 failed");
    CHECK(ibmi_job_resolve_override(&job, NULL, "P1",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == -1,
          "3-node cycle must fail closed");
    CHECK(strstr(err, "CPF9841") != NULL,
          "3-node cycle expected CPF9841, got: %s", err);

    /* 1F. Missing-override CPF9841 and DLTOVR FILE(*ALL) */
    CHECK(ibmi_job_del_override(&job, "NO_SUCH", IBMI_OVR_SCOPE_JOB, 1,
                                err, sizeof(err)) == 1,
          "deleting missing override expected rc=1");
    CHECK(strstr(err, "CPF9841") != NULL,
          "missing override expected CPF9841, got: %s", err);
    CHECK(run_cl(&ctx, "DLTOVR FILE(NO_SUCH) LVL(*JOB)", &res) != 0
              && res.rc != 0,
          "CL DLTOVR missing file must fail");
    CHECK(run_cl(&ctx, "DLTOVR FILE(*ALL) LVL(*JOB)", &res) == 0 && res.rc == 0,
          "CL DLTOVR FILE(*ALL) LVL(*JOB) failed: %s", res.summary);
    CHECK(job.override_count == 0u,
          "expected override_count==0 after DLTOVR *ALL, got %zu",
          job.override_count);

    /* 1G. *ACTGRPDFN auto-cleanup on RCLACTGRP vs *JOB persistence */
    ag = ibmi_job_enter_actgrp(&job, "AGOVR", &prev_ag, &created_new,
                               err, sizeof(err));
    CHECK(ag != NULL, "enter AGOVR failed: %s", err);
    CHECK(run_cl(&ctx, "OVRDBF FILE(AGFILE) TOFILE(LIB1/AG_TGT) OVRSCOPE(*ACTGRPDFN)",
                 &res) == 0 && res.rc == 0,
          "CL OVRDBF *ACTGRPDFN failed: %s", res.summary);
    CHECK(run_cl(&ctx, "OVRDBF FILE(JOBFILE) TOFILE(LIB2/JOB_TGT) OVRSCOPE(*JOB)",
                 &res) == 0 && res.rc == 0,
          "CL OVRDBF *JOB failed: %s", res.summary);
    CHECK(ibmi_job_resolve_override(&job, NULL, "AGFILE",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 1
              && strcmp(ofile, "AG_TGT") == 0,
          "AGFILE override not active inside AGOVR");
    CHECK(ibmi_job_resolve_override(&job, NULL, "JOBFILE",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 1
              && strcmp(olib, "LIB2") == 0 && strcmp(ofile, "JOB_TGT") == 0,
          "JOBFILE override not active inside AGOVR");
    ibmi_job_leave_actgrp(&job, ag->id, prev_ag, 0);

    CHECK(ibmi_job_reclaim_actgrp(&job, "AGOVR", err, sizeof(err)) == 0,
          "RCLACTGRP AGOVR failed: %s", err);
    /* Re-enter AGOVR: AGFILE must be gone, JOBFILE must persist! */
    ag = ibmi_job_enter_actgrp(&job, "AGOVR", &prev_ag, &created_new,
                               err, sizeof(err));
    CHECK(ag != NULL, "re-enter AGOVR failed");
    CHECK(ibmi_job_resolve_override(&job, NULL, "AGFILE",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 0,
          "AGFILE *ACTGRPDFN override should have been reclaimed by RCLACTGRP");
    CHECK(ibmi_job_resolve_override(&job, NULL, "JOBFILE",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 1
              && strcmp(olib, "LIB2") == 0 && strcmp(ofile, "JOB_TGT") == 0,
          "JOBFILE *JOB override must persist across RCLACTGRP");
    ibmi_job_leave_actgrp(&job, ag->id, prev_ag, 0);
    CHECK(run_cl(&ctx, "DLTOVR FILE(*ALL) LVL(*JOB)", &res) == 0,
          "cleanup DLTOVR *ALL failed");

    /* 1H. Compiled RPGLE opening CUSTPF transparently reads overridden table! */
    CHECK(ibmi_sql_exec_script(
              lib1,
              "CREATE TABLE CUSTPF (CUSTID CHAR(4) PRIMARY KEY, CNAME CHAR(24));"
              "INSERT INTO CUSTPF VALUES ('C001', 'ORIGINAL CORP');"
              "CREATE TABLE STGCUST (CUSTID CHAR(4) PRIMARY KEY, CNAME CHAR(24));"
              "INSERT INTO STGCUST VALUES ('C001', 'STAGING OVERRIDE INC');",
              &stmts, err, sizeof(err)) == 0,
          "create LIB1 tables failed: %s", err);
    CHECK(ibmi_sql_exec_script(
              lib2,
              "CREATE TABLE CUSTPF (CUSTID CHAR(4) PRIMARY KEY, CNAME CHAR(24));"
              "INSERT INTO CUSTPF VALUES ('C001', 'LIB2 OVERRIDE LLC');",
              &stmts, err, sizeof(err)) == 0,
          "create LIB2 CUSTPF failed: %s", err);

    snprintf(path, sizeof(path), "%s/READCUST.rpgle", src_dir);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no) actgrp(*new);\n"
              "dcl-f CUSTPF disk usage(*input) keyed;\n"
              "chain ('C001') CUSTPF;\n"
              "if %found(CUSTPF);\n"
              "  dsply ('CUST=' + %trim(CNAME));\n"
              "else;\n"
              "  dsply 'CUST=NOTFOUND';\n"
              "endif;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write READCUST.rpgle failed");
    CHECK(run_cl(&ctx, "CRTBNDRPG PGM(LIB1/READCUST) SRCSTMF('READCUST.rpgle')",
                 &res) == 0 && res.rc == 0,
          "CRTBNDRPG READCUST failed: %s", res.summary);

    /* Unoverridden -> ORIGINAL CORP */
    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "LIB1", "READCUST", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call READCUST (base) failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "CUST=ORIGINAL CORP"),
          "READCUST base expected ORIGINAL CORP");

    /* Override to LIB1/STGCUST -> STAGING OVERRIDE INC */
    CHECK(run_cl(&ctx, "OVRDBF FILE(CUSTPF) TOFILE(LIB1/STGCUST) OVRSCOPE(*JOB)",
                 &res) == 0 && res.rc == 0,
          "OVRDBF CUSTPF->STGCUST failed: %s", res.summary);
    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "LIB1", "READCUST", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call READCUST (STGCUST) failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "CUST=STAGING OVERRIDE INC"),
          "READCUST overridden to STGCUST expected STAGING OVERRIDE INC");

    /* Same-name library override to LIB2/CUSTPF -> LIB2 OVERRIDE LLC */
    CHECK(run_cl(&ctx, "OVRDBF FILE(CUSTPF) TOFILE(LIB2/CUSTPF) OVRSCOPE(*JOB)",
                 &res) == 0 && res.rc == 0,
          "OVRDBF CUSTPF->LIB2/CUSTPF failed: %s", res.summary);
    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "LIB1", "READCUST", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call READCUST (LIB2/CUSTPF) failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "CUST=LIB2 OVERRIDE LLC"),
          "READCUST overridden to LIB2/CUSTPF expected LIB2 OVERRIDE LLC");

    /* Delete override -> reverts to ORIGINAL CORP */
    CHECK(run_cl(&ctx, "DLTOVR FILE(CUSTPF) LVL(*JOB)", &res) == 0 && res.rc == 0,
          "DLTOVR CUSTPF failed: %s", res.summary);
    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "LIB1", "READCUST", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call READCUST (post-DLTOVR) failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "CUST=ORIGINAL CORP"),
          "READCUST post-DLTOVR expected ORIGINAL CORP");

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Pillar 2: QCMDEXC (Direct + RPGLE PACKED(15:5) / INT(10) / Errors) */
/* ------------------------------------------------------------------ */

static int test_qcmdexc(const char *tmp_root, const char *inc_dir,
                        const char *cc_bin)
{
    char lib_dir[512], src_dir[512], jobq_dir[512], path[640], pf_dir[640];
    char err[256], olib[32], ofile[32];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    IbmiBatchStore bst;
    IbmiBatchJob *jobs = NULL;
    size_t jcnt = 0u, stmts = 0u;

    snprintf(lib_dir, sizeof(lib_dir), "%s/qcmd_lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/qcmd_src", tmp_root);
    snprintf(jobq_dir, sizeof(jobq_dir), "%s/qcmd_jobq", tmp_root);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir qcmd_lib failed");
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir qcmd_src failed");
    CHECK(mkdir(jobq_dir, 0755) == 0, "mkdir qcmd_jobq failed");

    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "QCLIB", src_dir, inc_dir, cc_bin) == 0,
          "init_job_and_ctx failed");
    ibmi_job_set_jobq_dir(&job, jobq_dir);

    /* 2A. Direct ibmi_rt_qcmdexc */
    CHECK(ibmi_rt_qcmdexc(&job, "OVRDBF FILE(SRC1) TOFILE(QCLIB/TGT1) OVRSCOPE(*JOB)  EXTRA_GARBAGE",
                          51u, err, sizeof(err)) == 0,
          "direct QCMDEXC OVRDBF with truncated length failed: %s", err);
    CHECK(ibmi_job_resolve_override(&job, NULL, "SRC1",
                                    olib, sizeof(olib), ofile, sizeof(ofile),
                                    err, sizeof(err)) == 1
              && strcmp(olib, "QCLIB") == 0 && strcmp(ofile, "TGT1") == 0,
          "direct QCMDEXC override not applied (%s/%s)", olib, ofile);
    CHECK(ibmi_rt_qcmdexc(&job, "DLTOVR FILE(SRC1) LVL(*JOB)", 0u,
                          err, sizeof(err)) == 0,
          "direct QCMDEXC DLTOVR failed: %s", err);
    CHECK(ibmi_rt_qcmdexc(&job, "INVALIDCLCMD BAD(1)", 19u,
                          err, sizeof(err)) == -1,
          "direct QCMDEXC invalid CL must fail");

    /* Seed CUSTPF & ALT_CUST for RPGLE dynamic override test */
    CHECK(ibmi_sql_exec_script(
              lib_dir,
              "CREATE TABLE CUSTPF (CUSTID CHAR(4) PRIMARY KEY, CNAME CHAR(24));"
              "INSERT INTO CUSTPF VALUES ('K1', 'BASE_CUST');"
              "CREATE TABLE ALTCUST (CUSTID CHAR(4) PRIMARY KEY, CNAME CHAR(24));"
              "INSERT INTO ALTCUST VALUES ('K1', 'QCMDEXC_ALT_CUST');",
              &stmts, err, sizeof(err)) == 0,
          "seed QCMDEXC tables failed: %s", err);

    /* 2B. Compiled RPGLE using PACKED(15:5) length: OVRDBF, CRTPF, STRCMTCTL,
     *     SBMJOB, plus CALLP(E) + MONITOR error handling */
    snprintf(path, sizeof(path), "%s/QCMDPKD.rpgle", src_dir);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no) actgrp(*new);\n"
              "dcl-pr QCMDEXC extpgm('QCMDEXC');\n"
              "  cmd char(200) const;\n"
              "  len packed(15:5) const;\n"
              "end-pr;\n"
              "dcl-f CUSTPF disk usage(*input) keyed usropn;\n"
              "dcl-s cmdStr varchar(200);\n"
              "dcl-s cmdLen packed(15:5);\n"
              "dcl-s caught int(10) inz(0);\n"
              "dcl-s errFlag int(10) inz(0);\n"
              "\n"
              "cmdStr = 'OVRDBF FILE(CUSTPF) TOFILE(QCLIB/ALTCUST) OVRSCOPE(*JOB)';\n"
              "cmdLen = %len(cmdStr);\n"
              "QCMDEXC(cmdStr: cmdLen);\n"
              "open CUSTPF;\n"
              "chain ('K1') CUSTPF;\n"
              "if %found(CUSTPF);\n"
              "  dsply ('PKD_CUST=' + %trim(CNAME));\n"
              "endif;\n"
              "close CUSTPF;\n"
              "\n"
              "cmdStr = 'CRTPF FILE(QCLIB/PKDPF) RCDLEN(48)';\n"
              "cmdLen = %len(cmdStr);\n"
              "QCMDEXC(cmdStr: cmdLen);\n"
              "\n"
              "cmdStr = 'STRCMTCTL LCKLVL(*CHG) CMTSCOPE(*JOB)';\n"
              "cmdLen = %len(cmdStr);\n"
              "QCMDEXC(cmdStr: cmdLen);\n"
              "\n"
              "cmdStr = 'SBMJOB CMD(WRKSPLF) JOB(PKDJOB) JOBQ(QBATCH)';\n"
              "cmdLen = %len(cmdStr);\n"
              "QCMDEXC(cmdStr: cmdLen);\n"
              "\n"
              "cmdStr = 'BADCLCMD X(1)';\n"
              "cmdLen = %len(cmdStr);\n"
              "callp(e) QCMDEXC(cmdStr: cmdLen);\n"
              "if %error;\n"
              "  errFlag = 1;\n"
              "endif;\n"
              "\n"
              "monitor;\n"
              "  QCMDEXC('NOSUCHCMD Y(2)': 14);\n"
              "on-error;\n"
              "  caught = 1;\n"
              "endmon;\n"
              "\n"
              "dsply ('PKD_ERR=' + %char(errFlag) + ':MON=' + %char(caught));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write QCMDPKD.rpgle failed");
    CHECK(run_cl(&ctx, "CRTBNDRPG PGM(QCLIB/QCMDPKD) SRCSTMF('QCMDPKD.rpgle')",
                 &res) == 0 && res.rc == 0,
          "CRTBNDRPG QCMDPKD failed: %s", res.summary);

    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "QCLIB", "QCMDPKD", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call QCMDPKD failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "PKD_CUST=QCMDEXC_ALT_CUST"),
          "QCMDPKD did not read QCMDEXC-overridden ALTCUST");
    CHECK(msgq_contains(&job.msgq, "PKD_ERR=1:MON=1"),
          "QCMDPKD CALLP(E)/MONITOR error handling failed");
    CHECK(ibmi_job_cmtctl_active(&job) == 1,
          "QCMDPKD STRCMTCTL should have activated commitment control");
    CHECK(ibmi_job_endcmtctl(&job, err, sizeof(err)) == 0,
          "ENDCMTCTL after QCMDPKD failed: %s", err);
    snprintf(pf_dir, sizeof(pf_dir), "%s/PKDPF", lib_dir);
    CHECK(dir_exists(pf_dir), "QCMDPKD CRTPF PKDPF directory missing");

    /* 2C. Compiled RPGLE using INT(10) length parameter */
    snprintf(path, sizeof(path), "%s/QCMDINT.rpgle", src_dir);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no) actgrp(*new);\n"
              "dcl-pr QCMDEXC extpgm('QCMDEXC');\n"
              "  cmd char(200) const;\n"
              "  len int(10) const;\n"
              "end-pr;\n"
              "dcl-s cmdStr varchar(200);\n"
              "dcl-s ilen int(10);\n"
              "cmdStr = 'CRTPF FILE(QCLIB/INTPF) RCDLEN(32)';\n"
              "ilen = %len(cmdStr);\n"
              "QCMDEXC(cmdStr: ilen);\n"
              "cmdStr = 'SBMJOB CMD(WRKSBMJOB) JOB(INTJOB) JOBQ(QBATCH)';\n"
              "ilen = %len(cmdStr);\n"
              "QCMDEXC(cmdStr: ilen);\n"
              "cmdStr = 'DLTOVR FILE(*ALL) LVL(*JOB)';\n"
              "ilen = %len(cmdStr);\n"
              "QCMDEXC(cmdStr: ilen);\n"
              "dsply 'INT_QCMD_OK';\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write QCMDINT.rpgle failed");
    CHECK(run_cl(&ctx, "CRTBNDRPG PGM(QCLIB/QCMDINT) SRCSTMF('QCMDINT.rpgle')",
                 &res) == 0 && res.rc == 0,
          "CRTBNDRPG QCMDINT failed: %s", res.summary);

    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "QCLIB", "QCMDINT", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call QCMDINT failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "INT_QCMD_OK"),
          "QCMDINT did not emit INT_QCMD_OK");
    snprintf(pf_dir, sizeof(pf_dir), "%s/INTPF", lib_dir);
    CHECK(dir_exists(pf_dir), "QCMDINT CRTPF INTPF directory missing");
    CHECK(job.override_count == 0u,
          "QCMDINT DLTOVR *ALL should have cleared overrides");

    /* Verify both SBMJOB submissions landed in jobq_dir */
    ibmi_batch_store_init(&bst, jobq_dir, NULL, NULL);
    CHECK(ibmi_batch_list(&bst, NULL, 0, &jobs, &jcnt, err, sizeof(err)) == 0,
          "batch list failed: %s", err);
    CHECK(jcnt == 2u, "expected 2 jobs submitted via QCMDEXC, got %zu", jcnt);
    CHECK(strcmp(jobs[0].job_name, "PKDJOB") == 0
              && strcmp(jobs[1].job_name, "INTJOB") == 0,
          "unexpected QCMDEXC job names: %s, %s",
          jobs[0].job_name, jobs[1].job_name);
    free(jobs);

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Pillar 3: Commitment Control (STRCMTCTL / COMMIT / ROLBK / SQL)    */
/* ------------------------------------------------------------------ */

static int read_acct_bal(IbmiJob *job, const char *acct_id,
                         int *found_out, int64_t *bal_cents_out)
{
    IbmiRpgFile f;
    IbmiRpgKeyBuf k;
    char err[256];

    ibmi_rt_file_init(&f);
    if (ibmi_rt_file_open(job, NULL, "ACCTPF", IBMI_STORE_INPUT, &f,
                          err, sizeof(err)) != 0) {
        return -1;
    }
    ibmi_rt_key_reset(&k);
    if (ibmi_rt_key_add_str(&k, &f, acct_id) != 0) {
        (void)ibmi_rt_file_close(&f);
        return -1;
    }
    if (ibmi_rt_file_chain(&f, &k) != 0) {
        (void)ibmi_rt_file_close(&f);
        return -1;
    }
    *found_out = f.found;
    if (f.found && bal_cents_out != NULL) {
        if (ibmi_rt_file_get_num(&f, "BAL", 2u, bal_cents_out) != 0) {
            (void)ibmi_rt_file_close(&f);
            return -1;
        }
    }
    (void)ibmi_rt_file_close(&f);
    return 0;
}

static int test_commitment_control(const char *tmp_root, const char *inc_dir,
                                   const char *cc_bin)
{
    char lib_dir[512], src_dir[512], acct_dir[640], path[640];
    char tenant_a[512], tenant_b[512];
    char err[256];
    IbmiJob job, jobA, jobB;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    IbmiRpgFile f;
    IbmiRpgKeyBuf k;
    IbmiCmtLckLvl lvl = IBMI_CMT_LCKLVL_NONE;
    IbmiCmtScope sc = IBMI_CMT_SCOPE_ACTGRP;
    IbmiActGrp *ag = NULL;
    uint32_t prev_ag = 0u;
    int created_new = 0;
    int found = 0;
    int64_t bal = 0;
    size_t stmts = 0u;

    /* 3A. Pure PostgreSQL isolation mapping & parsers */
    CHECK(strcmp(ibmi_cmt_pg_isolation(IBMI_CMT_LCKLVL_NONE), "READ COMMITTED") == 0,
          "NONE isolation mismatch");
    CHECK(strcmp(ibmi_cmt_pg_isolation(IBMI_CMT_LCKLVL_CHG), "READ COMMITTED") == 0,
          "*CHG isolation mismatch");
    CHECK(strcmp(ibmi_cmt_pg_isolation(IBMI_CMT_LCKLVL_CS), "READ COMMITTED") == 0,
          "*CS isolation mismatch");
    CHECK(strcmp(ibmi_cmt_pg_isolation(IBMI_CMT_LCKLVL_ALL), "REPEATABLE READ") == 0,
          "*ALL isolation mismatch");
    CHECK(strcmp(ibmi_cmt_pg_isolation(IBMI_CMT_LCKLVL_RR), "SERIALIZABLE") == 0,
          "*RR isolation mismatch");
    CHECK(strcmp(ibmi_cmt_lcklvl_name(IBMI_CMT_LCKLVL_CHG), "*CHG") == 0
              && strcmp(ibmi_cmt_lcklvl_name(IBMI_CMT_LCKLVL_RR), "*RR") == 0,
          "lcklvl_name mismatch");
    CHECK(ibmi_cmt_lcklvl_parse("*CHG", &lvl) == 0 && lvl == IBMI_CMT_LCKLVL_CHG,
          "parse *CHG failed");
    CHECK(ibmi_cmt_lcklvl_parse("*UR", &lvl) == 0 && lvl == IBMI_CMT_LCKLVL_CHG,
          "parse *UR failed");
    CHECK(ibmi_cmt_lcklvl_parse("*CS", &lvl) == 0 && lvl == IBMI_CMT_LCKLVL_CS,
          "parse *CS failed");
    CHECK(ibmi_cmt_lcklvl_parse("*ALL", &lvl) == 0 && lvl == IBMI_CMT_LCKLVL_ALL,
          "parse *ALL failed");
    CHECK(ibmi_cmt_lcklvl_parse("*RS", &lvl) == 0 && lvl == IBMI_CMT_LCKLVL_ALL,
          "parse *RS failed");
    CHECK(ibmi_cmt_lcklvl_parse("*RR", &lvl) == 0 && lvl == IBMI_CMT_LCKLVL_RR,
          "parse *RR failed");
    CHECK(ibmi_cmt_lcklvl_parse("*BOGUS", &lvl) == -1,
          "invalid lcklvl must fail");
    CHECK(ibmi_cmt_scope_parse("*ACTGRP", &sc) == 0 && sc == IBMI_CMT_SCOPE_ACTGRP,
          "parse *ACTGRP failed");
    CHECK(ibmi_cmt_scope_parse("*JOB", &sc) == 0 && sc == IBMI_CMT_SCOPE_JOB,
          "parse *JOB failed");
    CHECK(ibmi_cmt_scope_parse("*BAD", &sc) == -1,
          "invalid scope must fail");

    snprintf(lib_dir, sizeof(lib_dir), "%s/cmt_lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/cmt_src", tmp_root);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir cmt_lib failed");
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir cmt_src failed");
    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "CMTLIB", src_dir, inc_dir, cc_bin) == 0,
          "init_job_and_ctx failed");

    /* 3B. Negative tests when inactive: CPF8350 */
    CHECK(ibmi_job_cmtctl_active(&job) == 0, "cmtctl should start inactive");
    CHECK(ibmi_job_commit(&job, err, sizeof(err)) == -1 && strstr(err, "CPF8350") != NULL,
          "commit when inactive expected CPF8350, got: %s", err);
    CHECK(ibmi_job_rolbk(&job, err, sizeof(err)) == -1 && strstr(err, "CPF8350") != NULL,
          "rolbk when inactive expected CPF8350, got: %s", err);
    CHECK(ibmi_job_endcmtctl(&job, err, sizeof(err)) == -1 && strstr(err, "CPF8350") != NULL,
          "endcmtctl when inactive expected CPF8350, got: %s", err);
    CHECK(run_cl(&ctx, "COMMIT", &res) != 0 && res.rc != 0, "CL COMMIT inactive must fail");
    CHECK(run_cl(&ctx, "ROLBK", &res) != 0 && res.rc != 0, "CL ROLBK inactive must fail");
    CHECK(run_cl(&ctx, "ENDCMTCTL", &res) != 0 && res.rc != 0, "CL ENDCMTCTL inactive must fail");

    /* Create ACCTPF */
    CHECK(ibmi_sql_exec_script(
              lib_dir,
              "CREATE TABLE ACCTPF (ACCTID CHAR(4) PRIMARY KEY, BAL DECIMAL(9,2));"
              "INSERT INTO ACCTPF VALUES ('A001', 1000.00);"
              "INSERT INTO ACCTPF VALUES ('A002', 500.00);",
              &stmts, err, sizeof(err)) == 0,
          "create ACCTPF failed: %s", err);
    snprintf(acct_dir, sizeof(acct_dir), "%s/ACCTPF", lib_dir);

    /* 3C. STRCMTCTL + double start CPF8351 */
    CHECK(run_cl(&ctx, "STRCMTCTL LCKLVL(*CHG) CMTSCOPE(*JOB)", &res) == 0 && res.rc == 0,
          "CL STRCMTCTL failed: %s", res.summary);
    CHECK(ibmi_job_cmtctl_active(&job) == 1, "cmtctl should be active");
    CHECK(ibmi_job_strcmtctl(&job, IBMI_CMT_LCKLVL_CHG, IBMI_CMT_SCOPE_JOB,
                             err, sizeof(err)) == -1
              && strstr(err, "CPF8351") != NULL,
          "double STRCMTCTL expected CPF8351, got: %s", err);
    CHECK(run_cl(&ctx, "STRCMTCTL LCKLVL(*CHG) CMTSCOPE(*JOB)", &res) != 0 && res.rc != 0,
          "double CL STRCMTCTL must fail");

    /* 3D. Write/update + ROLBK restores original records + ibmi_store_verify passes */
    ibmi_rt_file_init(&f);
    CHECK(ibmi_rt_file_open(&job, NULL, "ACCTPF", IBMI_STORE_UPDATE, &f,
                            err, sizeof(err)) == 0,
          "open ACCTPF update failed: %s", err);
    ibmi_rt_key_reset(&k);
    CHECK(ibmi_rt_key_add_str(&k, &f, "A001") == 0, "key A001 failed");
    CHECK(ibmi_rt_file_chain(&f, &k) == 0 && f.found == 1, "chain A001 failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 999999, 2u) == 0, "set BAL failed");
    CHECK(ibmi_rt_file_update(&f) == 0, "update A001 failed");

    CHECK(ibmi_rt_file_clear_rec(&f) == 0, "clear_rec failed");
    CHECK(ibmi_rt_file_set_str(&f, "ACCTID", "A003") == 0, "set ACCTID A003 failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 25050, 2u) == 0, "set BAL A003 failed");
    CHECK(ibmi_rt_file_write(&f) == 0, "write A003 failed");
    CHECK(ibmi_rt_file_close(&f) == 0, "close ACCTPF failed");

    CHECK(run_cl(&ctx, "ROLBK", &res) == 0 && res.rc == 0, "CL ROLBK failed: %s", res.summary);
    CHECK(verify_local_store_dir(acct_dir) == 0, "ibmi_store_verify failed after ROLBK");
    CHECK(read_acct_bal(&job, "A001", &found, &bal) == 0 && found == 1 && bal == 100000,
          "A001 not restored to 1000.00 after ROLBK (found=%d bal=%" PRId64 ")", found, bal);
    CHECK(read_acct_bal(&job, "A003", &found, &bal) == 0 && found == 0,
          "A003 should not exist after ROLBK");

    /* 3E. Write/update + COMMIT persists permanently */
    ibmi_rt_file_init(&f);
    CHECK(ibmi_rt_file_open(&job, NULL, "ACCTPF", IBMI_STORE_UPDATE, &f,
                            err, sizeof(err)) == 0,
          "reopen ACCTPF failed");
    ibmi_rt_key_reset(&k);
    CHECK(ibmi_rt_key_add_str(&k, &f, "A001") == 0, "key A001 failed");
    CHECK(ibmi_rt_file_chain(&f, &k) == 0 && f.found == 1, "chain A001 failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 75000, 2u) == 0, "set BAL 750.00 failed");
    CHECK(ibmi_rt_file_update(&f) == 0, "update A001 750.00 failed");
    CHECK(ibmi_rt_file_clear_rec(&f) == 0, "clear_rec failed");
    CHECK(ibmi_rt_file_set_str(&f, "ACCTID", "A003") == 0, "set A003 failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 25050, 2u) == 0, "set 250.50 failed");
    CHECK(ibmi_rt_file_write(&f) == 0, "write A003 failed");
    CHECK(ibmi_rt_file_close(&f) == 0, "close failed");

    CHECK(run_cl(&ctx, "COMMIT", &res) == 0 && res.rc == 0, "CL COMMIT failed: %s", res.summary);
    CHECK(verify_local_store_dir(acct_dir) == 0, "ibmi_store_verify failed after COMMIT");

    /* 3F. Uncommitted write + ENDCMTCTL implicitly rolls back */
    ibmi_rt_file_init(&f);
    CHECK(ibmi_rt_file_open(&job, NULL, "ACCTPF", IBMI_STORE_UPDATE, &f,
                            err, sizeof(err)) == 0,
          "open ACCTPF for A002 failed");
    ibmi_rt_key_reset(&k);
    CHECK(ibmi_rt_key_add_str(&k, &f, "A002") == 0, "key A002 failed");
    CHECK(ibmi_rt_file_chain(&f, &k) == 0 && f.found == 1, "chain A002 failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 123456, 2u) == 0, "set A002 1234.56 failed");
    CHECK(ibmi_rt_file_update(&f) == 0, "update A002 failed");
    CHECK(ibmi_rt_file_close(&f) == 0, "close ACCTPF failed");

    CHECK(run_cl(&ctx, "ENDCMTCTL", &res) == 0 && res.rc == 0,
          "CL ENDCMTCTL failed: %s", res.summary);
    CHECK(ibmi_job_cmtctl_active(&job) == 0, "cmtctl should be inactive after ENDCMTCTL");
    CHECK(verify_local_store_dir(acct_dir) == 0, "ibmi_store_verify failed after ENDCMTCTL");
    CHECK(read_acct_bal(&job, "A002", &found, &bal) == 0 && found == 1 && bal == 50000,
          "ENDCMTCTL must implicitly rollback A002 to 500.00 (got %" PRId64 ")", bal);
    CHECK(read_acct_bal(&job, "A001", &found, &bal) == 0 && found == 1 && bal == 75000,
          "committed A001=750.00 must persist (got %" PRId64 ")", bal);
    CHECK(read_acct_bal(&job, "A003", &found, &bal) == 0 && found == 1 && bal == 25050,
          "committed A003=250.50 must persist (got %" PRId64 ")", bal);

    /* 3G. RCLACTGRP automatically rolls back uncommitted *ACTGRP-scoped writes */
    ag = ibmi_job_enter_actgrp(&job, "CMTAG", &prev_ag, &created_new,
                               err, sizeof(err));
    CHECK(ag != NULL, "enter CMTAG failed: %s", err);
    CHECK(ibmi_job_strcmtctl(&job, IBMI_CMT_LCKLVL_CS, IBMI_CMT_SCOPE_ACTGRP,
                             err, sizeof(err)) == 0,
          "STRCMTCTL *ACTGRP failed: %s", err);
    ibmi_rt_file_init(&f);
    CHECK(ibmi_rt_file_open(&job, NULL, "ACCTPF", IBMI_STORE_UPDATE, &f,
                            err, sizeof(err)) == 0,
          "open ACCTPF in CMTAG failed");
    ibmi_rt_key_reset(&k);
    CHECK(ibmi_rt_key_add_str(&k, &f, "A001") == 0, "key A001 failed");
    CHECK(ibmi_rt_file_chain(&f, &k) == 0 && f.found == 1, "chain A001 failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 111111, 2u) == 0, "set A001 1111.11 failed");
    CHECK(ibmi_rt_file_update(&f) == 0, "update A001 failed");
    CHECK(ibmi_rt_file_close(&f) == 0, "close ACCTPF failed");
    ibmi_job_leave_actgrp(&job, ag->id, prev_ag, 0);

    CHECK(ibmi_job_reclaim_actgrp(&job, "CMTAG", err, sizeof(err)) == 0,
          "RCLACTGRP CMTAG failed: %s", err);
    CHECK(verify_local_store_dir(acct_dir) == 0, "verify failed after RCLACTGRP rollback");
    CHECK(read_acct_bal(&job, "A001", &found, &bal) == 0 && found == 1 && bal == 75000,
          "RCLACTGRP must auto-rollback A001 to 750.00 (got %" PRId64 ")", bal);

    /* 3H. Compiled SQLRPGLE using DCL-F ... COMMIT, COMMIT, ROLBK,
     *     EXEC SQL COMMIT & EXEC SQL ROLLBACK */
    snprintf(path, sizeof(path), "%s/CMTRPG.sqlrpgle", src_dir);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no) actgrp(*new);\n"
              "dcl-f ACCTPF disk usage(*input:*output:*update) keyed commit;\n"
              "chain ('A001') ACCTPF;\n"
              "if %found(ACCTPF);\n"
              "  BAL = 444.44;\n"
              "  update ACCTPF;\n"
              "endif;\n"
              "rolbk;\n"
              "chain ('A001') ACCTPF;\n"
              "if %found(ACCTPF);\n"
              "  dsply ('AFTER_ROLBK=' + %char(BAL));\n"
              "  BAL = 888.88;\n"
              "  update ACCTPF;\n"
              "endif;\n"
              "commit;\n"
              "close ACCTPF;\n"
              "exec sql insert into ACCTPF (ACCTID, BAL) values ('A004', 400.00);\n"
              "exec sql rollback;\n"
              "exec sql insert into ACCTPF (ACCTID, BAL) values ('A005', 555.55);\n"
              "exec sql commit;\n"
              "dsply 'CMTRPG_DONE';\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write CMTRPG.sqlrpgle failed");
    CHECK(run_cl(&ctx, "CRTSQLRPGI OBJ(CMTLIB/CMTRPG) SRCSTMF('CMTRPG.sqlrpgle')",
                 &res) == 0 && res.rc == 0,
          "CRTSQLRPGI CMTRPG failed: %s", res.summary);

    CHECK(run_cl(&ctx, "STRCMTCTL LCKLVL(*CHG) CMTSCOPE(*JOB)", &res) == 0 && res.rc == 0,
          "STRCMTCTL before CMTRPG failed: %s", res.summary);
    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "CMTLIB", "CMTRPG", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call CMTRPG failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "AFTER_ROLBK=750.00"),
          "CMTRPG AFTER_ROLBK should see restored 750.00");
    CHECK(msgq_contains(&job.msgq, "CMTRPG_DONE"),
          "CMTRPG missing CMTRPG_DONE");
    CHECK(run_cl(&ctx, "ENDCMTCTL", &res) == 0 && res.rc == 0,
          "ENDCMTCTL after CMTRPG failed: %s", res.summary);

    CHECK(verify_local_store_dir(acct_dir) == 0, "verify ACCTPF failed after CMTRPG");
    CHECK(read_acct_bal(&job, "A001", &found, &bal) == 0 && found == 1 && bal == 88888,
          "CMTRPG committed A001 expected 888.88, got %" PRId64, bal);
    CHECK(read_acct_bal(&job, "A004", &found, &bal) == 0 && found == 0,
          "CMTRPG EXEC SQL ROLLBACK A004 should not exist");
    CHECK(read_acct_bal(&job, "A005", &found, &bal) == 0 && found == 1 && bal == 55555,
          "CMTRPG EXEC SQL COMMIT A005 expected 555.55 (found=%d bal=%" PRId64 ")",
          found, bal);

    ibmi_job_free(&job);

    /* 3I. Multi-tenant dual-IbmiJob isolation */
    snprintf(tenant_a, sizeof(tenant_a), "%s/tenant_a", tmp_root);
    snprintf(tenant_b, sizeof(tenant_b), "%s/tenant_b", tmp_root);
    CHECK(mkdir(tenant_a, 0755) == 0 && mkdir(tenant_b, 0755) == 0,
          "mkdir tenant dirs failed");
    CHECK(ibmi_sql_exec_script(
              tenant_a,
              "CREATE TABLE ACCTPF (ACCTID CHAR(4) PRIMARY KEY, BAL DECIMAL(9,2));"
              "INSERT INTO ACCTPF VALUES ('T001', 1000.00);",
              &stmts, err, sizeof(err)) == 0,
          "seed tenant_a failed");
    CHECK(ibmi_sql_exec_script(
              tenant_b,
              "CREATE TABLE ACCTPF (ACCTID CHAR(4) PRIMARY KEY, BAL DECIMAL(9,2));"
              "INSERT INTO ACCTPF VALUES ('T001', 1000.00);",
              &stmts, err, sizeof(err)) == 0,
          "seed tenant_b failed");

    ibmi_job_init(&jobA);
    ibmi_job_init(&jobB);
    {
        char specA[640], specB[640];
        snprintf(specA, sizeof(specA), "TENA=%s", tenant_a);
        snprintf(specB, sizeof(specB), "TENB=%s", tenant_b);
        CHECK(ibmi_job_add_lib(&jobA, specA, err, sizeof(err)) == 0, "add TENA failed");
        CHECK(ibmi_job_add_lib(&jobB, specB, err, sizeof(err)) == 0, "add TENB failed");
    }
    CHECK(ibmi_job_strcmtctl(&jobA, IBMI_CMT_LCKLVL_CHG, IBMI_CMT_SCOPE_JOB,
                             err, sizeof(err)) == 0, "jobA strcmtctl failed");
    CHECK(ibmi_job_strcmtctl(&jobB, IBMI_CMT_LCKLVL_CHG, IBMI_CMT_SCOPE_JOB,
                             err, sizeof(err)) == 0, "jobB strcmtctl failed");

    /* Job B updates & commits 2222.22 */
    ibmi_rt_file_init(&f);
    CHECK(ibmi_rt_file_open(&jobB, NULL, "ACCTPF", IBMI_STORE_UPDATE, &f,
                            err, sizeof(err)) == 0, "jobB open failed");
    ibmi_rt_key_reset(&k);
    CHECK(ibmi_rt_key_add_str(&k, &f, "T001") == 0 && ibmi_rt_file_chain(&f, &k) == 0 && f.found,
          "jobB chain failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 222222, 2u) == 0 && ibmi_rt_file_update(&f) == 0,
          "jobB update failed");
    CHECK(ibmi_rt_file_close(&f) == 0, "jobB close failed");
    CHECK(ibmi_job_commit(&jobB, err, sizeof(err)) == 0, "jobB commit failed");

    /* Job A updates 3333.33 & rolls back */
    ibmi_rt_file_init(&f);
    CHECK(ibmi_rt_file_open(&jobA, NULL, "ACCTPF", IBMI_STORE_UPDATE, &f,
                            err, sizeof(err)) == 0, "jobA open failed");
    ibmi_rt_key_reset(&k);
    CHECK(ibmi_rt_key_add_str(&k, &f, "T001") == 0 && ibmi_rt_file_chain(&f, &k) == 0 && f.found,
          "jobA chain failed");
    CHECK(ibmi_rt_file_set_num(&f, "BAL", 333333, 2u) == 0 && ibmi_rt_file_update(&f) == 0,
          "jobA update failed");
    CHECK(ibmi_rt_file_close(&f) == 0, "jobA close failed");
    CHECK(ibmi_job_rolbk(&jobA, err, sizeof(err)) == 0, "jobA rolbk failed");

    CHECK(ibmi_job_endcmtctl(&jobA, err, sizeof(err)) == 0, "jobA endcmtctl failed");
    CHECK(ibmi_job_endcmtctl(&jobB, err, sizeof(err)) == 0, "jobB endcmtctl failed");
    CHECK(read_acct_bal(&jobA, "T001", &found, &bal) == 0 && found == 1 && bal == 100000,
          "jobA T001 expected 1000.00 after ROLBK, got %" PRId64, bal);
    CHECK(read_acct_bal(&jobB, "T001", &found, &bal) == 0 && found == 1 && bal == 222222,
          "jobB T001 expected 2222.22 preserved, got %" PRId64, bal);

    ibmi_job_free(&jobA);
    ibmi_job_free(&jobB);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Pillar 4: Spooled Files & PDF-1.4 (PRTF / QSYSPRT / CL / PDF)      */
/* ------------------------------------------------------------------ */

static int test_splf_and_pdf(const char *tmp_root, const char *inc_dir,
                             const char *cc_bin)
{
    char lib_dir[512], src_dir[512], spool_dir[512], path[640], cmd[1024];
    char txt_out[640], pdf_out[640], pf_dir[640];
    char err[256], sql[2048];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    IbmiPrtfDef prtf_def;
    IbmiSplfMeta *items = NULL;
    IbmiSplfMeta meta;
    size_t count = 0u;
    char *content = NULL;
    size_t content_len = 0u;
    uint8_t *pdf_bytes = NULL;
    size_t pdf_len = 0u;

    /* 4A. Pure PG _ibmi_splf DDL SQL builder & identifier rejection */
    CHECK(ibmi_splf_build_pg_ddl_sql("company", sql, sizeof(sql)) == 0,
          "ibmi_splf_build_pg_ddl_sql(company) failed");
    CHECK(strstr(sql, "CREATE SCHEMA IF NOT EXISTS \"company\"") != NULL,
          "SPLF DDL missing schema");
    CHECK(strstr(sql, "CREATE TABLE IF NOT EXISTS \"company\".\"_ibmi_splf\"") != NULL,
          "SPLF DDL missing _ibmi_splf table");
    CHECK(strstr(sql, "id TEXT PRIMARY KEY") != NULL
              && strstr(sql, "splnbr INTEGER NOT NULL") != NULL
              && strstr(sql, "file_name TEXT NOT NULL") != NULL
              && strstr(sql, "content TEXT NOT NULL") != NULL
              && strstr(sql, "_ibmi_splf_user_idx") != NULL,
          "SPLF DDL missing required columns/index: %s", sql);
    CHECK(ibmi_splf_build_pg_ddl_sql("bad;drop", sql, sizeof(sql)) == -1,
          "SPLF DDL must reject SQLi schema");
    CHECK(ibmi_splf_build_pg_ddl_sql("", sql, sizeof(sql)) == -1,
          "SPLF DDL must reject empty schema");

    /* Invalid DDS PRTF fail-closed check */
    CHECK(ibmi_prtf_parse_dds("NOT_A_VALID_DDS_LINE\n", "BAD",
                              &prtf_def, err, sizeof(err)) == -1,
          "invalid DDS PRTF must fail closed");

    snprintf(lib_dir, sizeof(lib_dir), "%s/splf_lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/splf_src", tmp_root);
    snprintf(spool_dir, sizeof(spool_dir), "%s/splf_spool", tmp_root);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir splf_lib failed");
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir splf_src failed");
    CHECK(mkdir(spool_dir, 0755) == 0, "mkdir splf_spool failed");

    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "SPLLIB", src_dir, inc_dir, cc_bin) == 0,
          "init_job_and_ctx failed");
    ibmi_job_set_spool_dir(&job, spool_dir);

    /* 4B. CRTPRTF with DDS PRTF (headers, detail, EDTCDE(1), SPACEB/SKIPB, OVRFLW) */
    snprintf(path, sizeof(path), "%s/INVRPT.prtf", src_dir);
    CHECK(write_text_file(
              path,
              "A* Invoice Summary Printer File\n"
              "A          PAGSIZE(12 132)\n"
              "A          OVRFLW(8)\n"
              "A          R HDR                       SKIPB(1)\n"
              "A                                    2 'INVOICE SUMMARY REPORT'\n"
              "A                                   50 'PAGE:'\n"
              "A                                   56 PAGNBR\n"
              "A          R DTL                       SPACEB(1)\n"
              "A            INVNO          8A       2\n"
              "A            CUSTNM        20A      12\n"
              "A            AMOUNT         9P 2    35 EDTCDE(1)\n"
              "A          R TOT                       SPACEB(2)\n"
              "A                                    2 'GRAND TOTAL'\n"
              "A            TOTAMT        11P 2    33 EDTCDE(1)\n") == 0,
          "write INVRPT.prtf failed");
    CHECK(run_cl(&ctx, "CRTPRTF FILE(SPLLIB/INVRPT) SRCSTMF('INVRPT.prtf')",
                 &res) == 0 && res.rc == 0,
          "CRTPRTF INVRPT failed: %s", res.summary);
    snprintf(path, sizeof(path), "%s/INVRPT.prtf.dds", lib_dir);
    CHECK(file_exists(path), "CRTPRTF did not create INVRPT.prtf.dds");

    /* 4C. Compiled RPGLE for externally-described PRTF + OFLIND(*INOF) */
    snprintf(path, sizeof(path), "%s/GENINV.rpgle", src_dir);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no) actgrp(*new);\n"
              "dcl-f INVRPT printer oflind(*inof);\n"
              "dcl-s i int(10);\n"
              "dcl-s pages int(10) inz(1);\n"
              "dcl-s sum packed(11:2) inz(0);\n"
              "\n"
              "write HDR;\n"
              "for i = 1 to 12;\n"
              "  if *inof = *on;\n"
              "    *inof = *off;\n"
              "    pages += 1;\n"
              "    write HDR;\n"
              "  endif;\n"
              "  INVNO = 'INV' + %char(1000 + i);\n"
              "  CUSTNM = 'CUSTOMER_' + %char(i);\n"
              "  if i = 1;\n"
              "    AMOUNT = 1234.56;\n"
              "  else;\n"
              "    AMOUNT = i * 100.25;\n"
              "  endif;\n"
              "  sum += AMOUNT;\n"
              "  write DTL;\n"
              "endfor;\n"
              "TOTAMT = sum;\n"
              "write TOT;\n"
              "dsply ('GENINV_PAGES=' + %char(pages));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write GENINV.rpgle failed");
    CHECK(run_cl(&ctx, "CRTBNDRPG PGM(SPLLIB/GENINV) SRCSTMF('GENINV.rpgle')",
                 &res) == 0 && res.rc == 0,
          "CRTBNDRPG GENINV failed: %s", res.summary);

    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "SPLLIB", "GENINV", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call GENINV failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "GENINV_PAGES=2")
              || msgq_contains(&job.msgq, "GENINV_PAGES=3"),
          "GENINV OFLIND(*INOF) did not trigger multi-page break");

    /* 4D. Compiled RPGLE for program-described QSYSPRT PRINTER(132) OFLIND(inof) */
    snprintf(path, sizeof(path), "%s/GENQPRT.rpgle", src_dir);
    CHECK(write_text_file(
              path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no) actgrp(*new);\n"
              "dcl-f QSYSPRT printer(132) oflind(inof);\n"
              "dcl-s inof ind inz(*off);\n"
              "dcl-s line char(132);\n"
              "dcl-s i int(10);\n"
              "dcl-s oflHits int(10) inz(0);\n"
              "\n"
              "line = 'QSYSPRT AUDIT LISTING - PAGE 1';\n"
              "write QSYSPRT line;\n"
              "for i = 1 to 70;\n"
              "  if inof = *on;\n"
              "    inof = *off;\n"
              "    oflHits += 1;\n"
              "    line = 'QSYSPRT AUDIT LISTING - CONTINUATION';\n"
              "    write QSYSPRT line;\n"
              "  endif;\n"
              "  line = 'LINE ' + %char(i) + ' AUDIT ENTRY OK';\n"
              "  write QSYSPRT line;\n"
              "endfor;\n"
              "if oflHits >= 1;\n"
              "  dsply 'QPRT_OFL_FIRED=YES';\n"
              "else;\n"
              "  dsply 'QPRT_OFL_FIRED=NO';\n"
              "endif;\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write GENQPRT.rpgle failed");
    CHECK(run_cl(&ctx, "CRTBNDRPG PGM(SPLLIB/GENQPRT) SRCSTMF('GENQPRT.rpgle')",
                 &res) == 0 && res.rc == 0,
          "CRTBNDRPG GENQPRT failed: %s", res.summary);

    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "SPLLIB", "GENQPRT", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call GENQPRT failed: %s", err);
    CHECK(msgq_contains(&job.msgq, "QPRT_OFL_FIRED=YES"),
          "GENQPRT OFLIND(inof) did not fire");

    /* 4E. WRKSPLF */
    CHECK(run_cl(&ctx, "WRKSPLF SELECT(*ALL)", &res) == 0 && res.rc == 0,
          "WRKSPLF failed: %s", res.summary);
    CHECK(strstr(res.summary, "INVRPT") != NULL
              && strstr(res.summary, "QSYSPRT") != NULL,
          "WRKSPLF summary missing INVRPT or QSYSPRT: %s", res.summary);

    CHECK(ibmi_splf_list(spool_dir, NULL, NULL, NULL, &items, &count,
                         err, sizeof(err)) == 0,
          "ibmi_splf_list failed: %s", err);
    CHECK(count == 2u, "expected 2 spooled files, got %zu", count);
    CHECK(items[0].pages >= 2u && items[1].pages >= 2u,
          "expected multi-page spooled files (got %u, %u)",
          (unsigned)items[0].pages, (unsigned)items[1].pages);
    free(items);
    items = NULL;

    /* 4F. CPYSPLF TOSTMF & CPYSPLF TOFILE */
    snprintf(txt_out, sizeof(txt_out), "%s/invrpt.txt", tmp_root);
    snprintf(cmd, sizeof(cmd), "CPYSPLF FILE(INVRPT) TOSTMF('%s')", txt_out);
    CHECK(run_cl(&ctx, cmd, &res) == 0 && res.rc == 0,
          "CPYSPLF TOSTMF failed: %s", res.summary);
    {
        uint8_t *tbuf = NULL;
        size_t tlen = 0u;
        CHECK(read_whole_bytes(txt_out, &tbuf, &tlen) == 0 && tlen > 50u,
              "read invrpt.txt failed");
        CHECK(find_bytes(tbuf, tlen, "INVOICE SUMMARY REPORT") != NULL,
              "invrpt.txt missing header");
        CHECK(find_bytes(tbuf, tlen, "1,234.56") != NULL,
              "invrpt.txt missing EDTCDE(1) formatted 1,234.56");
        CHECK(find_bytes(tbuf, tlen, "GRAND TOTAL") != NULL,
              "invrpt.txt missing GRAND TOTAL");
        free(tbuf);
    }

    CHECK(run_cl(&ctx, "CPYSPLF FILE(INVRPT) TOFILE(SPLLIB/SPLPF)", &res) == 0
              && res.rc == 0,
          "CPYSPLF TOFILE failed: %s", res.summary);
    snprintf(pf_dir, sizeof(pf_dir), "%s/SPLPF", lib_dir);
    CHECK(dir_exists(pf_dir) && verify_local_store_dir(pf_dir) == 0,
          "CPYSPLF TOFILE SPLPF missing or failed verify");

    /* 4G. CVTSPLPDF + programmatic PDF-1.4 validation */
    snprintf(pdf_out, sizeof(pdf_out), "%s/invrpt.pdf", tmp_root);
    snprintf(cmd, sizeof(cmd),
             "CVTSPLPDF FROMFILE(INVRPT) TOSTMF('%s')", pdf_out);
    CHECK(run_cl(&ctx, cmd, &res) == 0 && res.rc == 0,
          "CVTSPLPDF failed: %s", res.summary);
    CHECK(read_whole_bytes(pdf_out, &pdf_bytes, &pdf_len) == 0,
          "read invrpt.pdf failed");
    CHECK(validate_pdf14(pdf_bytes, pdf_len, "INVOICE SUMMARY REPORT", 2u) == 0,
          "invrpt.pdf validation failed");
    CHECK(find_bytes(pdf_bytes, pdf_len, "1,234.56") != NULL,
          "invrpt.pdf missing formatted 1,234.56");
    free(pdf_bytes);
    pdf_bytes = NULL;

    /* 4H. DLTSPLF removes QSYSPRT */
    CHECK(run_cl(&ctx, "DLTSPLF FILE(QSYSPRT)", &res) == 0 && res.rc == 0,
          "DLTSPLF QSYSPRT failed: %s", res.summary);
    CHECK(ibmi_splf_list(spool_dir, NULL, NULL, NULL, &items, &count,
                         err, sizeof(err)) == 0 && count == 1u,
          "expected 1 spooled file after DLTSPLF, got %zu", count);
    free(items);
    CHECK(ibmi_splf_read(spool_dir, NULL, NULL, "QSYSPRT", -1,
                         &meta, &content, &content_len, err, sizeof(err)) == -1,
          "reading deleted QSYSPRT must fail");
    free(content);

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Pillar 5: Batch Job Queues & Live Loopback TCP HTTP/1.1 Server     */
/* ------------------------------------------------------------------ */

static int http_tcp_exchange(uint16_t port, const char *req, size_t req_len,
                             uint8_t *resp_buf, size_t resp_cap,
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
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }

    while (total + 1u < resp_cap) {
        ssize_t n = recv(fd, resp_buf + total, resp_cap - 1u - total, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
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

static int extract_json_str_field(const char *json, const char *key,
                                  char *out, size_t cap)
{
    char pat[64];
    const char *p;
    size_t i = 0u;
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    p = strstr(json, pat);
    if (p == NULL) {
        return -1;
    }
    p += strlen(pat);
    while (*p != '\0' && *p != '"' && i + 1u < cap) {
        out[i++] = *p++;
    }
    out[i] = '\0';
    return (*p == '"' && i > 0u) ? 0 : -1;
}

static int extract_json_u64_field(const char *json, const char *key,
                                  uint64_t *out)
{
    char pat[64];
    const char *p;
    char *ep = NULL;
    unsigned long long v;
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    p = strstr(json, pat);
    if (p == NULL) {
        return -1;
    }
    p += strlen(pat);
    v = strtoull(p, &ep, 10);
    if (ep == p) {
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

static int test_batch_and_live_http(const char *tmp_root,
                                    const char *ibmitermd_bin,
                                    const char *ibmic_bin,
                                    const char *inc_dir,
                                    const char *cc_bin)
{
    char sql[4096], err[256];
    char lib_dir[512], src_dir[512], spool_dir[512], jobq_dir[512];
    char cl_jobq_dir[512], err_log[640], lib_spec[640], log_buf[4096];
    char src_path[640], so_path[640], ibmic_out[4096];
    char req[4096];
    uint8_t *resp = NULL;
    size_t resp_cap = 65536u;
    size_t resp_len = 0u;
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    IbmiBatchStore bst;
    IbmiBatchJob bj;
    pid_t pid = -1;
    uint16_t port = 0u;
    uint64_t submitted_seq = 0u;
    char splf_id[64];
    int i;
    int rc = -1;

    /* 5A. Pure PG _ibmi_jobq DDL & FOR UPDATE SKIP LOCKED + SQLi rejection */
    CHECK(ibmi_batch_build_pg_ddl_sql("company", sql, sizeof(sql)) == 0,
          "batch PG DDL failed");
    CHECK(strstr(sql, "CREATE SCHEMA IF NOT EXISTS \"company\"") != NULL
              && strstr(sql, "CREATE TABLE IF NOT EXISTS \"company\".\"_ibmi_jobq\"") != NULL
              && strstr(sql, "seq BIGSERIAL PRIMARY KEY") != NULL
              && strstr(sql, "status TEXT NOT NULL DEFAULT 'JOBQ'") != NULL
              && strstr(sql, "_ibmi_jobq_status_seq_idx") != NULL,
          "batch PG DDL missing required elements: %s", sql);

    CHECK(ibmi_batch_build_claim_sql("company", NULL, sql, sizeof(sql)) == 0,
          "batch claim SQL (unfiltered) failed");
    CHECK(strstr(sql, "FOR UPDATE SKIP LOCKED") != NULL
              && strstr(sql, "WHERE status = 'JOBQ'") != NULL
              && strstr(sql, "SET status = 'ACTIVE'") != NULL
              && strstr(sql, "RETURNING") != NULL,
          "batch claim SQL missing FOR UPDATE SKIP LOCKED / RETURNING: %s", sql);

    CHECK(ibmi_batch_build_claim_sql("company", "QBATCH", sql, sizeof(sql)) == 0,
          "batch claim SQL (QBATCH) failed");
    CHECK(strstr(sql, "AND jobq = 'QBATCH'") != NULL
              && strstr(sql, "FOR UPDATE SKIP LOCKED") != NULL,
          "batch claim SQL (QBATCH) missing filter: %s", sql);

    /* SQL-injection rejection tests */
    CHECK(ibmi_batch_build_pg_ddl_sql("bad;DROP TABLE x", sql, sizeof(sql)) == -1,
          "PG DDL must reject SQLi schema");
    CHECK(ibmi_batch_build_claim_sql("company", "QBATCH' OR '1'='1", sql, sizeof(sql)) == -1,
          "claim SQL must reject SQLi jobq_filter (quotes)");
    CHECK(ibmi_batch_build_claim_sql("company", "QBATCH;DELETE FROM t", sql, sizeof(sql)) == -1,
          "claim SQL must reject SQLi jobq_filter (semicolon)");
    CHECK(ibmi_batch_build_claim_sql("bad\"schema", "QBATCH", sql, sizeof(sql)) == -1,
          "claim SQL must reject SQLi schema (double quote)");
    CHECK(ibmi_batch_build_claim_sql("company", "A/B/C", sql, sizeof(sql)) == -1,
          "claim SQL must reject multi-slash jobq_filter");

    /* 5B. CL SBMJOB / WRKSBMJOB / WRKACTJOB / ENDJOB */
    snprintf(lib_dir, sizeof(lib_dir), "%s/http_lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/http_src", tmp_root);
    snprintf(spool_dir, sizeof(spool_dir), "%s/http_spool", tmp_root);
    snprintf(jobq_dir, sizeof(jobq_dir), "%s/http_jobq", tmp_root);
    snprintf(cl_jobq_dir, sizeof(cl_jobq_dir), "%s/cl_jobq", tmp_root);
    CHECK(mkdir(lib_dir, 0755) == 0 && mkdir(src_dir, 0755) == 0
              && mkdir(spool_dir, 0755) == 0 && mkdir(jobq_dir, 0755) == 0
              && mkdir(cl_jobq_dir, 0755) == 0,
          "mkdir batch/http dirs failed");

    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "HTTPLIB", src_dir, inc_dir, cc_bin) == 0,
          "init_job_and_ctx failed");
    ibmi_job_set_jobq_dir(&job, cl_jobq_dir);

    CHECK(run_cl(&ctx, "SBMJOB CMD(CALL PGM(HTTPLIB/HTTPINV)) JOB(CLJOB1) JOBQ(QBATCH)",
                 &res) == 0 && res.rc == 0,
          "CL SBMJOB 1 failed: %s", res.summary);
    CHECK(run_cl(&ctx, "SBMJOB CMD(WRKSPLF) JOB(CLJOB2) JOBQ(QBATCH)",
                 &res) == 0 && res.rc == 0,
          "CL SBMJOB 2 failed: %s", res.summary);
    CHECK(run_cl(&ctx, "WRKSBMJOB USER(*ALL)", &res) == 0 && res.rc == 0,
          "CL WRKSBMJOB failed: %s", res.summary);
    CHECK(strstr(res.summary, "CLJOB1") != NULL
              && strstr(res.summary, "CLJOB2") != NULL,
          "WRKSBMJOB missing jobs: %s", res.summary);
    CHECK(run_cl(&ctx, "WRKACTJOB SBS(*ALL)", &res) == 0 && res.rc == 0,
          "CL WRKACTJOB failed: %s", res.summary);
    CHECK(strstr(res.summary, "2 active/queued") != NULL,
          "WRKACTJOB expected 2 active/queued jobs: %s", res.summary);
    CHECK(run_cl(&ctx, "ENDJOB JOB(2) OPTION(*IMMED)", &res) == 0 && res.rc == 0,
          "CL ENDJOB 2 failed: %s", res.summary);

    ibmi_batch_store_init(&bst, cl_jobq_dir, NULL, NULL);
    memset(&bj, 0, sizeof(bj));
    CHECK(ibmi_batch_get(&bst, "2", &bj, err, sizeof(err)) == 0
              && bj.status == IBMI_BATCH_ENDED,
          "job 2 expected ENDED after ENDJOB, got %s",
          ibmi_batch_status_name(bj.status));
    CHECK(run_cl(&ctx, "WRKACTJOB SBS(*ALL)", &res) == 0 && res.rc == 0
              && strstr(res.summary, "1 active/queued") != NULL,
          "WRKACTJOB after ENDJOB expected 1 active/queued: %s", res.summary);

    /* 5C. Compile RPGLE invoice report program via standalone `ibmic` CLI */
    snprintf(src_path, sizeof(src_path), "%s/HTTPINV.rpgle", src_dir);
    snprintf(so_path, sizeof(so_path), "%s/HTTPINV.pgm.so", lib_dir);
    CHECK(write_text_file(
              src_path,
              "**FREE\n"
              "ctl-opt dftactgrp(*no) actgrp(*new);\n"
              "dcl-f QSYSPRT printer(132) oflind(inof);\n"
              "dcl-s inof ind inz(*off);\n"
              "dcl-s line char(132);\n"
              "line = 'ACME CLOUD INVOICE REPORT - BATCH 2026';\n"
              "write QSYSPRT line;\n"
              "line = 'INV-9001   NORTHWIND TRADERS      $4,500.00';\n"
              "write QSYSPRT line;\n"
              "line = 'TOTAL DUE: $4,500.00';\n"
              "write QSYSPRT line;\n"
              "dsply 'HTTPINV_OK';\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write HTTPINV.rpgle failed");

    {
        char *argv[16];
        int k = 0;
        argv[k++] = (char *)ibmic_bin;
        argv[k++] = (char *)"--include-dir";
        argv[k++] = (char *)inc_dir;
        argv[k++] = (char *)"--lib-dir";
        argv[k++] = lib_dir;
        if (cc_bin != NULL && cc_bin[0] != '\0') {
            argv[k++] = (char *)"--cc";
            argv[k++] = (char *)cc_bin;
        }
        argv[k++] = (char *)"-o";
        argv[k++] = so_path;
        argv[k++] = src_path;
        argv[k] = NULL;
        CHECK(run_child_exec(argv, ibmic_out, sizeof(ibmic_out)) == 0,
              "ibmic compile HTTPINV.rpgle failed: %s", ibmic_out);
        CHECK(file_exists(so_path), "HTTPINV.pgm.so not created");
    }

    ibmi_job_free(&job);

    /* 5D. Live loopback TCP HTTP/1.1 server test against ibmitermd */
    resp = (uint8_t *)malloc(resp_cap);
    CHECK(resp != NULL, "oom allocating HTTP response buffer");

    snprintf(err_log, sizeof(err_log), "%s/ibmitermd5.stderr", tmp_root);
    snprintf(lib_spec, sizeof(lib_spec), "HTTPLIB=%s", lib_dir);

    pid = fork();
    if (pid < 0) {
        free(resp);
        CHECK(0, "fork ibmitermd failed: %s", strerror(errno));
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        int efd = open(err_log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        char *argv[] = {
            (char *)ibmitermd_bin,
            (char *)"--bind", (char *)"127.0.0.1",
            (char *)"--http", (char *)"0",
            (char *)"--allow-unauthenticated-dev",
            (char *)"--lib", lib_spec,
            (char *)"--src-dir", src_dir,
            (char *)"--curlib", (char *)"HTTPLIB",
            (char *)"--spool-dir", spool_dir,
            (char *)"--jobq-dir", jobq_dir,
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
        fprintf(stderr, "FAIL: ibmitermd did not bind http port (stderr=%s)\n", log_buf);
        goto cleanup;
    }
    g_checks++;

    /* 1. POST /api/batch/submit -> 202 Accepted */
    {
        const char *body =
            "{\"cmd\":\"CALL PGM(HTTPLIB/HTTPINV)\",\"job\":\"INVJOB\",\"jobq\":\"QBATCH\"}";
        int n = snprintf(req, sizeof(req),
                         "POST /api/batch/submit HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         strlen(body), body);
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0
                || strstr((char *)resp, "HTTP/1.1 202") == NULL
                || strstr((char *)resp, "\"ok\":true") == NULL
                || strstr((char *)resp, "\"status\":\"JOBQ\"") == NULL
                || extract_json_u64_field((char *)resp, "seq", &submitted_seq) != 0
                || submitted_seq == 0u) {
            fprintf(stderr, "FAIL: POST /api/batch/submit:\n%s\n", (char *)resp);
            goto cleanup;
        }
        g_checks += 4;
    }

    /* 2. GET /api/batch/jobs -> shows JOBQ */
    {
        int n = snprintf(req, sizeof(req),
                         "GET /api/batch/jobs HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n");
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0
                || strstr((char *)resp, "HTTP/1.1 200") == NULL
                || strstr((char *)resp, "\"status\":\"JOBQ\"") == NULL
                || strstr((char *)resp, "\"INVJOB\"") == NULL) {
            fprintf(stderr, "FAIL: GET /api/batch/jobs:\n%s\n", (char *)resp);
            goto cleanup;
        }
        g_checks += 3;
    }

    /* 3. POST /api/batch/run -> executes in isolated IbmiJob, OUTQ + splf_count>=1 */
    {
        const char *body = "{\"max\":1}";
        int n = snprintf(req, sizeof(req),
                         "POST /api/batch/run HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         strlen(body), body);
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0
                || strstr((char *)resp, "HTTP/1.1 200") == NULL
                || strstr((char *)resp, "\"ran\":1") == NULL
                || strstr((char *)resp, "\"status\":\"OUTQ\"") == NULL
                || strstr((char *)resp, "\"rc\":0") == NULL
                || strstr((char *)resp, "\"splf_count\":1") == NULL) {
            fprintf(stderr, "FAIL: POST /api/batch/run:\n%s\n", (char *)resp);
            goto cleanup;
        }
        g_checks += 5;
    }

    /* 4. GET /api/batch/jobs/<seq> -> OUTQ + rc:0 */
    {
        int n = snprintf(req, sizeof(req),
                         "GET /api/batch/jobs/%" PRIu64 " HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n",
                         submitted_seq);
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0
                || strstr((char *)resp, "HTTP/1.1 200") == NULL
                || strstr((char *)resp, "\"status\":\"OUTQ\"") == NULL
                || strstr((char *)resp, "\"rc\":0") == NULL
                || strstr((char *)resp, "\"splf_count\":1") == NULL) {
            fprintf(stderr, "FAIL: GET /api/batch/jobs/<seq>:\n%s\n", (char *)resp);
            goto cleanup;
        }
        g_checks += 4;
    }

    /* 5. GET /api/splf -> lists generated spooled file */
    splf_id[0] = '\0';
    {
        int n = snprintf(req, sizeof(req),
                         "GET /api/splf HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n");
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0
                || strstr((char *)resp, "HTTP/1.1 200") == NULL
                || strstr((char *)resp, "\"count\":1") == NULL
                || strstr((char *)resp, "QSYSPRT") == NULL
                || extract_json_str_field((char *)resp, "id", splf_id, sizeof(splf_id)) != 0) {
            fprintf(stderr, "FAIL: GET /api/splf:\n%s\n", (char *)resp);
            goto cleanup;
        }
        g_checks += 4;
    }

    /* 6. GET /api/splf/<id> -> metadata + text content */
    {
        int n = snprintf(req, sizeof(req),
                         "GET /api/splf/%s HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n",
                         splf_id);
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0
                || strstr((char *)resp, "HTTP/1.1 200") == NULL
                || strstr((char *)resp, "\"meta\":") == NULL
                || strstr((char *)resp, "ACME CLOUD INVOICE REPORT") == NULL
                || strstr((char *)resp, "NORTHWIND TRADERS") == NULL) {
            fprintf(stderr, "FAIL: GET /api/splf/<id>:\n%s\n", (char *)resp);
            goto cleanup;
        }
        g_checks += 4;
    }

    /* 7. GET /api/splf/<id>/pdf -> 200 OK, application/pdf, valid PDF-1.4 */
    {
        const uint8_t *sep;
        const uint8_t *pdf_body;
        size_t pdf_body_len;
        int n = snprintf(req, sizeof(req),
                         "GET /api/splf/%s/pdf HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n",
                         splf_id);
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0) {
            fprintf(stderr, "FAIL: TCP exchange for GET /api/splf/<id>/pdf failed\n");
            goto cleanup;
        }
        sep = find_bytes(resp, resp_len, "\r\n\r\n");
        if (sep == NULL
                || find_bytes(resp, (size_t)(sep - resp), "HTTP/1.1 200") == NULL
                || find_bytes(resp, (size_t)(sep - resp), "application/pdf") == NULL) {
            fprintf(stderr, "FAIL: GET /api/splf/<id>/pdf bad headers\n");
            goto cleanup;
        }
        g_checks += 3;
        pdf_body = sep + 4u;
        pdf_body_len = resp_len - (size_t)(pdf_body - resp);
        if (validate_pdf14(pdf_body, pdf_body_len,
                           "ACME CLOUD INVOICE REPORT", 1u) != 0) {
            goto cleanup;
        }
    }

    /* 8. GET /metrics -> exposes batch_submit, batch_run, splf counters */
    {
        int n = snprintf(req, sizeof(req),
                         "GET /metrics HTTP/1.1\r\n"
                         "Host: 127.0.0.1\r\n"
                         "Connection: close\r\n\r\n");
        if (http_tcp_exchange(port, req, (size_t)n, resp, resp_cap, &resp_len) != 0
                || strstr((char *)resp, "HTTP/1.1 200") == NULL
                || strstr((char *)resp, "ibmi_rpc_batch_submit_total 1") == NULL
                || strstr((char *)resp, "ibmi_rpc_batch_run_total 1") == NULL
                || strstr((char *)resp, "ibmi_rpc_splf_total 3") == NULL) {
            fprintf(stderr, "FAIL: GET /metrics:\n%s\n", (char *)resp);
            goto cleanup;
        }
        g_checks += 4;
    }

    rc = 0;

cleanup:
    stop_child_clean(pid);
    free(resp);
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
    const char *ibmic_bin = "build/ibmic";
    const char *cc_bin = "";
    char tmp_tmpl[] = "/tmp/ibmi_step5_XXXXXX";
    char *tmp_root = NULL;
    char inc_dir[512];
    int i;
    int rc = 0;

    (void)signal(SIGPIPE, SIG_IGN);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (strcmp(argv[i], "--ibmitermd") == 0 && i + 1 < argc) {
            ibmitermd_bin = argv[++i];
        } else if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            ibmic_bin = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        } else {
            fprintf(stderr,
                    "usage: %s [--root DIR] [--ibmitermd BIN] [--ibmic BIN] [--cc CC]\n",
                    argv[0]);
            return 2;
        }
    }

    tmp_root = mkdtemp(tmp_tmpl);
    if (tmp_root == NULL) {
        fprintf(stderr, "step5_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);

    if (test_overrides(tmp_root, inc_dir, cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_qcmdexc(tmp_root, inc_dir, cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_commitment_control(tmp_root, inc_dir, cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_splf_and_pdf(tmp_root, inc_dir, cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_batch_and_live_http(tmp_root, ibmitermd_bin,
                                            ibmic_bin, inc_dir, cc_bin) != 0) {
        rc = 1;
    }

    (void)rm_rf(tmp_root);

    if (rc != 0 || g_failures != 0) {
        fprintf(stderr, "step5_test: FAIL (%d checks, %d failures)\n",
                g_checks, g_failures);
        return 1;
    }
    printf("step5_test: PASS (%d checks, 0 failures)\n", g_checks);
    return 0;
}
