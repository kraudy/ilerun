/* Step 3C Activation Group Lifecycle & Byte-Preserving DCL-DS Verification Suite.
 *
 * Links ONLY against build/libibmi.a + -ldl (ZERO PowerPC-AS headers or
 * symbols).  Uses linker-wrapped malloc/calloc/realloc to verify hot_allocs == 0
 * across all DS buffer codecs and file-to-DS copy paths.
 *
 * Tests:
 *   1. Direct Runtime Unit Tests (IbmiActGrp + DS Buffer Codecs + hot_allocs == 0):
 *      - *DFTACTGRP auto-created on ibmi_job_init
 *      - enter_actgrp / leave_actgrp for *DFTACTGRP, *NEW, named AG, *CALLER
 *      - get_or_create_mod reuse vs fresh, destroy_mod dtor invocation
 *      - reclaim_actgrp named & *ELIGIBLE, fail-closed *DFTACTGRP & in-use AG
 *      - RCLACTGRP CL command via ibmi_build_exec_cl() (CPC1651 / CPD1652 / CPF1653)
 *      - DS codecs: clear, get/set_char, get/set_varchar, get/set_packed,
 *        get/set_zoned, get/set_int (1/2/4/8 BE signed & unsigned), copy_raw,
 *        from_str/to_str, file_copy_rec_to_ds/ds_to_rec
 *      - hot_allocs == 0 over 5,000 iterations of all DS codecs & file-to-DS copies
 *   2. Compiled RPGLE Activation Group Lifecycle & Multi-Tenant Isolation:
 *      - *PGM in ACTGRP('WARMAG') with *INLR = *OFF: static counter & PF cursor
 *        persist across calls 1->2->3; RCLACTGRP ACTGRP(WARMAG) resets to 1 & row 1
 *      - *PGM in ACTGRP(*NEW) with *INLR = *OFF: auto-reclaimed on exit (always 1)
 *      - *PGM in ACTGRP('WARMAG') with *INLR = *ON: module torn down (always 1)
 *      - *SRVPGM (NOMAIN, ACTGRP(*CALLER)) called from *PGM in ACTGRP('SRVAG'):
 *        service program state persists across calls and resets on RCLACTGRP(SRVAG)
 *      - Multi-tenant isolation: two independent IbmiJob instances (job_a, job_b)
 *        calling the exact same WARMAG .pgm.so and SRVAG/CTRSRV .srvpgm.so with
 *        zero cross-tenant state leakage even across selective RCLACTGRP
 *   3. Compiled RPGLE Byte-Preserving DCL-DS Overlays & PUB400 COMPANY_SYS Parity:
 *      - POS(n), OVERLAY(parent), OVERLAY(parent:pos), OVERLAY(parent:*NEXT):
 *        ISO date DS mutation, packed/char/DIM array overlays, whole-DS operations
 *        (*BLANKS, string assignment, DS-to-DS copy, CLEAR)
 *      - EXTNAME('EMPLOYEE') and LIKEREC(EMPLOYEE:*ALL) against real PUB400
 *        COMPANY_SYS.savf EMPLOYEE PF (CHAIN, UPDATE, WRITE via DS) + raw EBCDIC,
 *        VARCHAR, BE-INT2, and PACKED(9:2) byte verification in IbmiStore
 *      - Custom PF with distinct record format EMPREC exercising LIKEREC(EMPREC:*ALL)
 *      - Negative fail-closed compiler tests: OVERLAY(BOGUS) -> RNF3732 (sev 30,
 *        no .so emitted), LIKEREC(BOGUSFMT:*ALL) -> RNF3308 (sev 30, no .so)
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "../src/ebcdic_tables.h"
#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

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

static int build_result_has_diag(const IbmiBuildResult *res,
                                 const char *msgid, int min_sev)
{
    size_t i;
    for (i = 0; i < res->diag_count; i++) {
        if (strcmp(res->diags[i].msgid, msgid) == 0
                && res->diags[i].severity >= min_sev) {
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
    ibmi_job_set_user(job, "TESTUSER");
    ibmi_job_set_timestamp(job, "2026-11-25-12.00.00.000000");

    ibmi_build_ctx_init(ctx, job);
    ctx->src_root = src_root;
    ctx->include_dir = inc_dir;
    ctx->cc_path = (cc_bin != NULL && cc_bin[0] != '\0') ? cc_bin : NULL;
    return 0;
}

static void trim_right_spaces(char *s)
{
    size_t len = strlen(s);
    while (len > 0u && s[len - 1u] == ' ') {
        s[--len] = '\0';
    }
}

/* ------------------------------------------------------------------ */
/* Test 1: Direct Runtime Unit Tests (IbmiActGrp + DS Codecs + Alloc) */
/* ------------------------------------------------------------------ */

typedef struct {
    int magic;
    int *dtor_counter;
} TestModCtx;

static void test_mod_ctx_dtor(void *p)
{
    TestModCtx *m = (TestModCtx *)p;
    if (m != NULL && m->dtor_counter != NULL) {
        *(m->dtor_counter) += 1;
    }
}

static int test_runtime_actgrp_and_ds_codecs(const char *tmp_root,
                                             const char *inc_dir,
                                             const char *cc_bin)
{
    char lib_dir[512], src_dir[512], dds_path[640], err[256];
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;
    int dtor_hits = 0;

    snprintf(lib_dir, sizeof(lib_dir), "%s/t1lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t1src", tmp_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t1src failed");
    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "RT1LIB", src_dir,
                           inc_dir, cc_bin) == 0,
          "init_job_and_ctx t1 failed");

    /* 1A. *DFTACTGRP auto-created on ibmi_job_init */
    {
        const IbmiActGrp *dft = ibmi_job_find_actgrp(&job, "*DFTACTGRP");
        CHECK(dft != NULL, "*DFTACTGRP not created on ibmi_job_init");
        CHECK(dft->id == 1u && dft->is_dft == 1 && dft->in_use == 1,
              "unexpected *DFTACTGRP fields: id=%u is_dft=%d in_use=%d",
              dft->id, dft->is_dft, dft->in_use);
        CHECK(job.current_actgrp_id == 1u,
              "initial current_actgrp_id=%u != 1", job.current_actgrp_id);
        CHECK(ibmi_job_active_actgrp_count(&job) == 1u,
              "initial active_actgrp_count=%zu != 1",
              ibmi_job_active_actgrp_count(&job));
    }

    /* 1B. Fail-closed reclaim of *DFTACTGRP */
    {
        err[0] = '\0';
        CHECK(ibmi_job_reclaim_actgrp(&job, "*DFTACTGRP", err, sizeof(err)) < 0,
              "reclaim *DFTACTGRP should fail closed");
        CHECK(strstr(err, "CPD1652") != NULL,
              "expected CPD1652 error, got: '%s'", err);
        CHECK(ibmi_job_active_actgrp_count(&job) == 1u,
              "*DFTACTGRP count changed after rejected reclaim");
    }

    /* 1C. *NEW activation group: creates fresh AG, runs dtor on leave_actgrp */
    {
        uint32_t prev_ag = 0;
        int created_new = 0, is_new_mod = 0;
        IbmiActGrp *ag;
        TestModCtx *mctx;

        ag = ibmi_job_enter_actgrp(&job, "*NEW", &prev_ag, &created_new,
                                   err, sizeof(err));
        CHECK(ag != NULL, "enter *NEW failed: %s", err);
        CHECK(prev_ag == 1u && created_new == 1 && ag->is_new == 1,
              "unexpected *NEW metadata: prev=%u created=%d is_new=%d",
              prev_ag, created_new, ag->is_new);
        CHECK(job.current_actgrp_id == ag->id, "current_actgrp_id not updated");
        CHECK(ibmi_job_active_actgrp_count(&job) == 2u,
              "active count=%zu != 2", ibmi_job_active_actgrp_count(&job));

        mctx = (TestModCtx *)ibmi_job_actgrp_get_or_create_mod(
            &job, ag->id, "MOD_NEW", sizeof(TestModCtx),
            test_mod_ctx_dtor, &is_new_mod, err, sizeof(err));
        CHECK(mctx != NULL && is_new_mod == 1, "create MOD_NEW failed: %s", err);
        mctx->magic = 42;
        mctx->dtor_counter = &dtor_hits;

        ibmi_job_leave_actgrp(&job, ag->id, prev_ag, created_new);
        CHECK(job.current_actgrp_id == 1u, "current_actgrp_id not restored");
        CHECK(dtor_hits == 1, "dtor_hits=%d != 1 after leaving *NEW", dtor_hits);
        CHECK(ibmi_job_active_actgrp_count(&job) == 1u,
              "active count=%zu != 1 after *NEW reclaim",
              ibmi_job_active_actgrp_count(&job));
    }

    /* 1D. Named AG, *CALLER inheritance, get_or_create_mod reuse, destroy_mod,
     *     in-use reclaim rejection, and open-file auto-close on reclaim */
    {
        uint32_t prev1 = 0, prev2 = 0, ag_id = 0;
        int created1 = 0, created2 = 0, is_new1 = 0, is_new2 = 0;
        IbmiActGrp *ag, *ag_caller;
        TestModCtx *m1, *m1_again, *m2;
        IbmiStoreHandle *fh = NULL;

        /* Create a tiny PF to test AG-tagged open file cleanup on reclaim */
        snprintf(dds_path, sizeof(dds_path), "%s/AGF.pf.dds", src_dir);
        CHECK(write_text_file(
                  dds_path,
                  "     A          R AGFR\n"
                  "     A            K1             4A\n"
                  "     A            AMT            7P 2\n"
                  "     A          K K1\n") == 0,
              "write AGF.pf.dds failed");
        CHECK(ibmi_build_exec_cl(&ctx,
                  "CRTPF FILE(RT1LIB/AGF) SRCSTMF('AGF.pf.dds')", &res) == 0
                  && res.rc == 0,
              "CRTPF AGF failed: %s", res.summary);

        ag = ibmi_job_enter_actgrp(&job, "'warmag'", &prev1, &created1,
                                   err, sizeof(err));
        CHECK(ag != NULL, "enter 'warmag' failed: %s", err);
        CHECK(strcmp(ag->name, "WARMAG") == 0 && created1 == 0 && ag->is_new == 0,
              "named AG normalized mismatch: name='%s' created=%d",
              ag->name, created1);
        ag_id = ag->id;

        /* Nested *CALLER must resolve to WARMAG */
        ag_caller = ibmi_job_enter_actgrp(&job, "*CALLER", &prev2, &created2,
                                          err, sizeof(err));
        CHECK(ag_caller != NULL && ag_caller->id == ag_id
                  && prev2 == ag_id && created2 == 0,
              "*CALLER did not inherit WARMAG");

        /* Open file while inside WARMAG -> tagged with ag_id */
        CHECK(ibmi_job_open_file(&job, "RT1LIB", "AGF", IBMI_STORE_UPDATE,
                                 &fh, err, sizeof(err)) == 0 && fh != NULL,
              "ibmi_job_open_file AGF failed: %s", err);
        CHECK(job.open_file_count == 1u,
              "open_file_count=%zu != 1", job.open_file_count);

        /* Reclaiming in-use AG must fail closed */
        err[0] = '\0';
        CHECK(ibmi_job_reclaim_actgrp(&job, "WARMAG", err, sizeof(err)) != 0,
              "reclaim of in-use WARMAG should fail closed");
        CHECK(strstr(err, "CPF1653") != NULL,
              "expected CPF1653 for in-use AG, got: '%s'", err);

        /* Module creation & reuse */
        m1 = (TestModCtx *)ibmi_job_actgrp_get_or_create_mod(
            &job, ag_id, "MOD_A", sizeof(TestModCtx),
            test_mod_ctx_dtor, &is_new1, err, sizeof(err));
        CHECK(m1 != NULL && is_new1 == 1, "create MOD_A failed");
        m1->magic = 777;
        m1->dtor_counter = &dtor_hits;

        m1_again = (TestModCtx *)ibmi_job_actgrp_get_or_create_mod(
            &job, ag_id, "MOD_A", sizeof(TestModCtx),
            test_mod_ctx_dtor, &is_new2, err, sizeof(err));
        CHECK(m1_again == m1 && is_new2 == 0 && m1_again->magic == 777,
              "MOD_A was not reused cleanly");

        m2 = (TestModCtx *)ibmi_job_actgrp_get_or_create_mod(
            &job, ag_id, "MOD_B", sizeof(TestModCtx),
            test_mod_ctx_dtor, &is_new2, err, sizeof(err));
        CHECK(m2 != NULL && m2 != m1 && is_new2 == 1, "create MOD_B failed");
        m2->magic = 888;
        m2->dtor_counter = &dtor_hits;

        /* Explicit destroy_mod invokes dtor for MOD_B only */
        CHECK(ibmi_job_actgrp_destroy_mod(&job, ag_id, "MOD_B") == 0,
              "destroy MOD_B failed");
        CHECK(dtor_hits == 2, "dtor_hits=%d != 2 after destroy MOD_B", dtor_hits);

        /* Leave *CALLER and WARMAG */
        ibmi_job_leave_actgrp(&job, ag_caller->id, prev2, created2);
        ibmi_job_leave_actgrp(&job, ag_id, prev1, created1);
        CHECK(job.current_actgrp_id == 1u, "current_actgrp_id not 1");
        CHECK(ibmi_job_find_actgrp(&job, "WARMAG") != NULL,
              "WARMAG disappeared before reclaim");
        CHECK(job.open_file_count == 1u, "file should stay open in WARMAG");

        /* Named reclaim: destroys MOD_A, closes AGF, removes WARMAG */
        CHECK(ibmi_job_reclaim_actgrp(&job, "WARMAG", err, sizeof(err)) == 0,
              "reclaim WARMAG failed: %s", err);
        CHECK(dtor_hits == 3, "dtor_hits=%d != 3 after reclaim WARMAG", dtor_hits);
        CHECK(job.open_file_count == 0u,
              "open_file_count=%zu != 0 after reclaim WARMAG",
              job.open_file_count);
        CHECK(ibmi_job_find_actgrp(&job, "WARMAG") == NULL,
              "WARMAG still present after reclaim");

        /* Reclaiming missing AG returns non-zero with CPF1653 */
        err[0] = '\0';
        CHECK(ibmi_job_reclaim_actgrp(&job, "NOSUCHAG", err, sizeof(err)) != 0,
              "reclaim NOSUCHAG should return non-zero");
        CHECK(strstr(err, "CPF1653") != NULL,
              "expected CPF1653 for missing AG, got: '%s'", err);
    }

    /* 1E. *ELIGIBLE reclaim & RCLACTGRP CL command via ibmi_build_exec_cl() */
    {
        uint32_t p1 = 0, p2 = 0;
        int c1 = 0, c2 = 0, nm = 0;
        IbmiActGrp *a1, *a2;
        TestModCtx *m1, *m2;

        CHECK(ibmi_build_is_command("RCLACTGRP") == 1
                  && ibmi_build_find_spec("RCLACTGRP") != NULL,
              "RCLACTGRP not registered in ibmi_build");

        a1 = ibmi_job_enter_actgrp(&job, "CLAG1", &p1, &c1, err, sizeof(err));
        CHECK(a1 != NULL, "enter CLAG1 failed");
        m1 = (TestModCtx *)ibmi_job_actgrp_get_or_create_mod(
            &job, a1->id, "M1", sizeof(TestModCtx),
            test_mod_ctx_dtor, &nm, err, sizeof(err));
        CHECK(m1 != NULL, "create M1 failed");
        m1->dtor_counter = &dtor_hits;
        ibmi_job_leave_actgrp(&job, a1->id, p1, c1);

        a2 = ibmi_job_enter_actgrp(&job, "CLAG2", &p2, &c2, err, sizeof(err));
        CHECK(a2 != NULL, "enter CLAG2 failed");
        m2 = (TestModCtx *)ibmi_job_actgrp_get_or_create_mod(
            &job, a2->id, "M2", sizeof(TestModCtx),
            test_mod_ctx_dtor, &nm, err, sizeof(err));
        CHECK(m2 != NULL, "create M2 failed");
        m2->dtor_counter = &dtor_hits;
        ibmi_job_leave_actgrp(&job, a2->id, p2, c2);

        CHECK(ibmi_job_active_actgrp_count(&job) == 3u,
              "expected 3 active AGs, got %zu",
              ibmi_job_active_actgrp_count(&job));

        /* RCLACTGRP ACTGRP(CLAG1) -> CPC1651 */
        CHECK(ibmi_build_exec_cl(&ctx, "RCLACTGRP ACTGRP(CLAG1)", &res) == 0
                  && res.rc == 0 && build_result_has_diag(&res, "CPC1651", 0),
              "RCLACTGRP CLAG1 failed: %s", res.summary);
        CHECK(dtor_hits == 4 && ibmi_job_find_actgrp(&job, "CLAG1") == NULL
                  && ibmi_job_find_actgrp(&job, "CLAG2") != NULL,
              "post-CLAG1 state mismatch (dtor_hits=%d)", dtor_hits);

        /* RCLACTGRP ACTGRP(*ELIGIBLE) -> reclaims CLAG2, keeps *DFTACTGRP */
        CHECK(ibmi_build_exec_cl(&ctx, "RCLACTGRP ACTGRP(*ELIGIBLE)", &res) == 0
                  && res.rc == 0 && build_result_has_diag(&res, "CPC1651", 0),
              "RCLACTGRP *ELIGIBLE failed: %s", res.summary);
        CHECK(dtor_hits == 5 && ibmi_job_active_actgrp_count(&job) == 1u,
              "post-*ELIGIBLE state mismatch (dtor_hits=%d count=%zu)",
              dtor_hits, ibmi_job_active_actgrp_count(&job));

        /* Fail-closed RCLACTGRP ACTGRP(*DFTACTGRP) -> CPD1652 sev 30 */
        CHECK(ibmi_build_exec_cl(&ctx, "RCLACTGRP ACTGRP(*DFTACTGRP)", &res) != 0
                  && res.rc != 0 && build_result_has_diag(&res, "CPD1652", 30),
              "RCLACTGRP *DFTACTGRP did not fail closed with CPD1652");

        /* Fail-closed RCLACTGRP ACTGRP(MISSING) -> CPF1653 sev 30 */
        CHECK(ibmi_build_exec_cl(&ctx, "RCLACTGRP ACTGRP(MISSING)", &res) != 0
                  && res.rc != 0 && build_result_has_diag(&res, "CPF1653", 30),
              "RCLACTGRP MISSING did not fail closed with CPF1653");
    }

    /* 1F. DS Buffer Codecs (exact IBM i EBCDIC/packed/zoned/varchar/BE-int) */
    {
        uint8_t buf[64], buf2[80], raw_expected[5];
        char s[64];
        int64_t v = 0;

        /* clear -> 0x40 EBCDIC spaces */
        memset(buf, 0xFF, sizeof(buf));
        ibmi_rt_ds_clear(buf, sizeof(buf));
        for (size_t i = 0; i < sizeof(buf); i++) {
            CHECK(buf[i] == 0x40u, "ds_clear byte %zu = 0x%02x != 0x40", i, buf[i]);
        }

        /* CHAR */
        ibmi_rt_ds_set_char(buf, sizeof(buf), 0u, 5u, "ABC");
        CHECK(buf[0] == 0xC1u && buf[1] == 0xC2u && buf[2] == 0xC3u
                  && buf[3] == 0x40u && buf[4] == 0x40u,
              "ds_set_char CP037 bytes mismatch");
        ibmi_rt_ds_get_char(buf, sizeof(buf), 0u, 5u, s, sizeof(s));
        trim_right_spaces(s);
        CHECK(strcmp(s, "ABC") == 0, "ds_get_char mismatch: '%s'", s);

        /* VARCHAR (2-byte BE len + CP037 data) */
        ibmi_rt_ds_set_varchar(buf, sizeof(buf), 6u, 10u, "HELLO");
        CHECK(buf[6] == 0x00u && buf[7] == 0x05u
                  && buf[8] == 0xC8u && buf[9] == 0xC5u
                  && buf[10] == 0xD3u && buf[11] == 0xD3u && buf[12] == 0xD6u,
              "ds_set_varchar raw bytes mismatch");
        ibmi_rt_ds_get_varchar(buf, sizeof(buf), 6u, 10u, s, sizeof(s));
        CHECK(strcmp(s, "HELLO") == 0, "ds_get_varchar mismatch: '%s'", s);

        /* VARCHAR empty & clamp */
        ibmi_rt_ds_set_varchar(buf, sizeof(buf), 6u, 4u, "ABCDEFGH");
        CHECK(buf[6] == 0x00u && buf[7] == 0x04u, "varchar clamp len mismatch");
        ibmi_rt_ds_get_varchar(buf, sizeof(buf), 6u, 4u, s, sizeof(s));
        CHECK(strcmp(s, "ABCD") == 0, "varchar clamp text mismatch: '%s'", s);
        ibmi_rt_ds_set_varchar(buf, sizeof(buf), 6u, 4u, "");
        CHECK(buf[6] == 0x00u && buf[7] == 0x00u, "varchar empty len mismatch");
        ibmi_rt_ds_get_varchar(buf, sizeof(buf), 6u, 4u, s, sizeof(s));
        CHECK(strcmp(s, "") == 0, "varchar empty text mismatch: '%s'", s);

        /* PACKED (9:2) positive & negative & rescaling */
        ibmi_rt_ds_set_packed(buf, sizeof(buf), 20u, 9u, 2u, 15275000, 2u);
        raw_expected[0] = 0x01u; raw_expected[1] = 0x52u;
        raw_expected[2] = 0x75u; raw_expected[3] = 0x00u;
        raw_expected[4] = 0x0Fu;
        CHECK(memcmp(buf + 20, raw_expected, 5u) == 0,
              "ds_set_packed 152750.00 raw bytes mismatch");
        v = ibmi_rt_ds_get_packed(buf, sizeof(buf), 20u, 9u, 2u, 2u);
        CHECK(v == 15275000, "ds_get_packed mismatch: %" PRId64, v);
        v = ibmi_rt_ds_get_packed(buf, sizeof(buf), 20u, 9u, 2u, 0u);
        CHECK(v == 152750, "ds_get_packed rescaled mismatch: %" PRId64, v);

        ibmi_rt_ds_set_packed(buf, sizeof(buf), 25u, 7u, 2u, -12345, 2u);
        CHECK(buf[25] == 0x00u && buf[26] == 0x12u
                  && buf[27] == 0x34u && buf[28] == 0x5Du,
              "ds_set_packed -123.45 raw bytes mismatch");
        v = ibmi_rt_ds_get_packed(buf, sizeof(buf), 25u, 7u, 2u, 2u);
        CHECK(v == -12345, "ds_get_packed neg mismatch: %" PRId64, v);

        /* ZONED positive & negative */
        ibmi_rt_ds_set_zoned(buf, sizeof(buf), 30u, 4u, 0u, 2026, 0u);
        CHECK(buf[30] == 0xF2u && buf[31] == 0xF0u
                  && buf[32] == 0xF2u && buf[33] == 0xF6u,
              "ds_set_zoned 2026 raw bytes mismatch");
        v = ibmi_rt_ds_get_zoned(buf, sizeof(buf), 30u, 4u, 0u, 0u);
        CHECK(v == 2026, "ds_get_zoned mismatch: %" PRId64, v);

        ibmi_rt_ds_set_zoned(buf, sizeof(buf), 34u, 5u, 2u, -4567, 2u);
        CHECK(buf[34] == 0xF0u && buf[35] == 0xF4u && buf[36] == 0xF5u
                  && buf[37] == 0xF6u && buf[38] == 0xD7u,
              "ds_set_zoned -45.67 raw bytes mismatch");
        v = ibmi_rt_ds_get_zoned(buf, sizeof(buf), 34u, 5u, 2u, 2u);
        CHECK(v == -4567, "ds_get_zoned neg mismatch: %" PRId64, v);

        /* INT/UNS 1, 2, 4, 8 byte big-endian */
        ibmi_rt_ds_set_int(buf, sizeof(buf), 40u, 1u, -5);
        CHECK(buf[40] == 0xFBu, "ds_set_int1 -5 mismatch");
        CHECK(ibmi_rt_ds_get_int(buf, sizeof(buf), 40u, 1u, 0) == -5,
              "ds_get_int1 signed mismatch");
        CHECK(ibmi_rt_ds_get_int(buf, sizeof(buf), 40u, 1u, 1) == 251,
              "ds_get_int1 unsigned mismatch");

        ibmi_rt_ds_set_int(buf, sizeof(buf), 41u, 2u, 18);
        CHECK(buf[41] == 0x00u && buf[42] == 0x12u, "ds_set_int2 18 BE mismatch");
        CHECK(ibmi_rt_ds_get_int(buf, sizeof(buf), 41u, 2u, 0) == 18,
              "ds_get_int2 18 mismatch");
        ibmi_rt_ds_set_int(buf, sizeof(buf), 41u, 2u, -1);
        CHECK(buf[41] == 0xFFu && buf[42] == 0xFFu, "ds_set_int2 -1 mismatch");
        CHECK(ibmi_rt_ds_get_int(buf, sizeof(buf), 41u, 2u, 0) == -1,
              "ds_get_int2 signed -1 mismatch");
        CHECK(ibmi_rt_ds_get_int(buf, sizeof(buf), 41u, 2u, 1) == 65535,
              "ds_get_int2 unsigned 65535 mismatch");

        ibmi_rt_ds_set_int(buf, sizeof(buf), 44u, 4u, 0x12345678);
        CHECK(buf[44] == 0x12u && buf[45] == 0x34u
                  && buf[46] == 0x56u && buf[47] == 0x78u,
              "ds_set_int4 BE mismatch");
        CHECK(ibmi_rt_ds_get_int(buf, sizeof(buf), 44u, 4u, 0) == 0x12345678,
              "ds_get_int4 mismatch");

        ibmi_rt_ds_set_int(buf, sizeof(buf), 48u, 8u,
                           (int64_t)0x0102030405060708LL);
        CHECK(buf[48] == 0x01u && buf[49] == 0x02u && buf[50] == 0x03u
                  && buf[51] == 0x04u && buf[52] == 0x05u && buf[53] == 0x06u
                  && buf[54] == 0x07u && buf[55] == 0x08u,
              "ds_set_int8 BE mismatch");
        CHECK(ibmi_rt_ds_get_int(buf, sizeof(buf), 48u, 8u, 0)
                  == (int64_t)0x0102030405060708LL,
              "ds_get_int8 mismatch");

        /* copy_raw + tail 0x40 padding */
        ibmi_rt_ds_copy_raw(buf2, sizeof(buf2), buf, sizeof(buf));
        CHECK(memcmp(buf2, buf, sizeof(buf)) == 0, "ds_copy_raw prefix mismatch");
        for (size_t i = sizeof(buf); i < sizeof(buf2); i++) {
            CHECK(buf2[i] == 0x40u, "ds_copy_raw tail pad byte %zu != 0x40", i);
        }

        /* from_str / to_str */
        ibmi_rt_ds_from_str(buf, 8u, "XY12");
        CHECK(buf[0] == 0xE7u && buf[1] == 0xE8u && buf[2] == 0xF1u
                  && buf[3] == 0xF2u && buf[4] == 0x40u && buf[7] == 0x40u,
              "ds_from_str CP037 mismatch");
        ibmi_rt_ds_to_str(buf, 8u, s, sizeof(s));
        trim_right_spaces(s);
        CHECK(strcmp(s, "XY12") == 0, "ds_to_str mismatch: '%s'", s);
    }

    /* 1G. File-to-DS copy + 5,000-iteration hot_allocs == 0 check */
    {
        IbmiRpgFile rf;
        uint8_t ds_raw[64], ds_out[64];
        char sbuf[32];
        size_t allocs_before, allocs_after;
        int64_t pval = 0, zval = 0, ival = 0;
        int iter;

        ibmi_rt_file_init(&rf);
        CHECK(ibmi_rt_file_open(&job, "RT1LIB", "AGF", IBMI_STORE_UPDATE,
                                &rf, err, sizeof(err)) == 0,
              "open AGF failed: %s", err);
        CHECK(rf.rec_len == 8u, "expected AGF rec_len=8, got %u", rf.rec_len);

        /* Verify exact round-trip between IbmiRpgFile.rec[] and ds_raw[] */
        ibmi_rt_ds_clear(ds_raw, sizeof(ds_raw));
        ibmi_rt_ds_set_char(ds_raw, sizeof(ds_raw), 0u, 4u, "K001");
        ibmi_rt_ds_set_packed(ds_raw, sizeof(ds_raw), 4u, 7u, 2u, 54321, 2u);
        ibmi_rt_file_copy_ds_to_rec(&rf, ds_raw, 8u);
        CHECK(ibmi_rt_file_get_str(&rf, "K1", sbuf, sizeof(sbuf)) == 0,
              "file_get_str K1 failed");
        trim_right_spaces(sbuf);
        CHECK(strcmp(sbuf, "K001") == 0, "file K1 mismatch: '%s'", sbuf);
        CHECK(ibmi_rt_file_get_num(&rf, "AMT", 2u, &pval) == 0 && pval == 54321,
              "file AMT mismatch: %" PRId64, pval);

        memset(ds_out, 0, sizeof(ds_out));
        ibmi_rt_file_copy_rec_to_ds(&rf, ds_out, 12u);
        CHECK(memcmp(ds_out, ds_raw, 8u) == 0
                  && ds_out[8] == 0x40u && ds_out[11] == 0x40u,
              "file_copy_rec_to_ds mismatch");

        /* Strict hot_allocs == 0 loop across ALL DS codec & copy functions */
        allocs_before = g_alloc_calls;
        for (iter = 0; iter < 5000; iter++) {
            ibmi_rt_ds_clear(ds_raw, sizeof(ds_raw));
            ibmi_rt_ds_set_char(ds_raw, sizeof(ds_raw), 0u, 4u, "HOT1");
            ibmi_rt_ds_get_char(ds_raw, sizeof(ds_raw), 0u, 4u, sbuf, sizeof(sbuf));
            ibmi_rt_ds_set_varchar(ds_raw, sizeof(ds_raw), 4u, 8u, "VAR");
            ibmi_rt_ds_get_varchar(ds_raw, sizeof(ds_raw), 4u, 8u, sbuf, sizeof(sbuf));
            ibmi_rt_ds_set_packed(ds_raw, sizeof(ds_raw), 16u, 7u, 2u,
                                  (int64_t)iter * 100 + 25, 2u);
            pval = ibmi_rt_ds_get_packed(ds_raw, sizeof(ds_raw), 16u, 7u, 2u, 2u);
            ibmi_rt_ds_set_zoned(ds_raw, sizeof(ds_raw), 20u, 5u, 0u,
                                 (int64_t)iter, 0u);
            zval = ibmi_rt_ds_get_zoned(ds_raw, sizeof(ds_raw), 20u, 5u, 0u, 0u);
            ibmi_rt_ds_set_int(ds_raw, sizeof(ds_raw), 28u, 1u, 7);
            ival = ibmi_rt_ds_get_int(ds_raw, sizeof(ds_raw), 28u, 1u, 0);
            ibmi_rt_ds_set_int(ds_raw, sizeof(ds_raw), 30u, 2u, (int64_t)iter);
            ival += ibmi_rt_ds_get_int(ds_raw, sizeof(ds_raw), 30u, 2u, 0);
            ibmi_rt_ds_set_int(ds_raw, sizeof(ds_raw), 32u, 4u, (int64_t)iter);
            ival += ibmi_rt_ds_get_int(ds_raw, sizeof(ds_raw), 32u, 4u, 0);
            ibmi_rt_ds_set_int(ds_raw, sizeof(ds_raw), 40u, 8u, (int64_t)iter);
            ival += ibmi_rt_ds_get_int(ds_raw, sizeof(ds_raw), 40u, 8u, 0);
            ibmi_rt_ds_copy_raw(ds_out, sizeof(ds_out), ds_raw, sizeof(ds_raw));
            ibmi_rt_ds_from_str(ds_out, 8u, "ABCD");
            ibmi_rt_ds_to_str(ds_out, 8u, sbuf, sizeof(sbuf));
            ibmi_rt_file_copy_ds_to_rec(&rf, ds_raw, 8u);
            ibmi_rt_file_copy_rec_to_ds(&rf, ds_out, 12u);
        }
        allocs_after = g_alloc_calls;
        (void)ibmi_rt_file_close(&rf);

        CHECK(pval == 499925 && zval == 4999 && ival == 7 + 3 * 4999,
              "hot-loop computed value mismatch");
        CHECK(allocs_after == allocs_before,
              "DS codec hot path performed %zu heap allocations (must be 0)",
              allocs_after - allocs_before);
    }

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 2: Compiled RPGLE Activation Group Lifecycle & Multi-Tenant   */
/* ------------------------------------------------------------------ */

static int test_compiled_actgrp_and_multitenant(const char *tmp_root,
                                                const char *inc_dir,
                                                const char *cc_bin)
{
    char lib_dir[512], src_dir[512], p_buf[640], err[256];
    char msgs[32][256];
    size_t nmsgs;
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;

    snprintf(lib_dir, sizeof(lib_dir), "%s/t2lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t2src", tmp_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t2src failed");
    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "AG2LIB", src_dir,
                           inc_dir, cc_bin) == 0,
          "init_job_and_ctx t2 failed");

    /* Create SEQPF with 3 sequential rows: R001, R002, R003 */
    snprintf(p_buf, sizeof(p_buf), "%s/SEQPF.pf.dds", src_dir);
    CHECK(write_text_file(
              p_buf,
              "     A                                      UNIQUE\n"
              "     A          R SEQR\n"
              "     A            CODE           4A\n"
              "     A            LABEL         10A\n"
              "     A          K CODE\n") == 0,
          "write SEQPF.pf.dds failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTPF FILE(AG2LIB/SEQPF) SRCSTMF('SEQPF.pf.dds')", &res) == 0
              && res.rc == 0,
          "CRTPF SEQPF failed: %s", res.summary);

    /* Seed SEQPF using direct IbmiRpgFile writes */
    {
        static const char *const codes[3] = { "R001", "R002", "R003" };
        static const char *const labels[3] = { "FIRST", "SECOND", "THIRD" };
        IbmiRpgFile rf;
        ibmi_rt_file_init(&rf);
        CHECK(ibmi_rt_file_open(&job, "AG2LIB", "SEQPF", IBMI_STORE_UPDATE,
                                &rf, err, sizeof(err)) == 0,
              "open SEQPF for seed failed: %s", err);
        for (int i = 0; i < 3; i++) {
            CHECK(ibmi_rt_file_clear_rec(&rf) == 0
                      && ibmi_rt_file_set_str(&rf, "CODE", codes[i]) == 0
                      && ibmi_rt_file_set_str(&rf, "LABEL", labels[i]) == 0
                      && ibmi_rt_file_write(&rf) == 0,
                  "seed SEQPF row %d failed", i + 1);
        }
        (void)ibmi_rt_file_close(&rf);
    }

    /* 2A. Named AG 'WARMAG' with *INLR = *OFF: persistent static counter & cursor */
    snprintf(p_buf, sizeof(p_buf), "%s/WARMPGM.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt actgrp('WARMAG');\n"
              "dcl-f SEQPF disk usage(*input) keyed;\n"
              "dcl-s ctr int(10) inz(0);\n"
              "ctr += 1;\n"
              "read SEQPF;\n"
              "if not %eof(SEQPF);\n"
              "  dsply ('WARM=' + %char(ctr) + ':' + %trim(CODE) + ':' + %trim(LABEL));\n"
              "else;\n"
              "  dsply ('WARM=' + %char(ctr) + ':EOF');\n"
              "endif;\n"
              "*inlr = *off;\n"
              "return;\n") == 0,
          "write WARMPGM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(AG2LIB/WARMPGM) SRCSTMF('WARMPGM.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG WARMPGM failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "WARMPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "WARMPGM call 1 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=1:R001:FIRST"),
          "WARMPGM call 1 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");
    CHECK(ibmi_job_find_actgrp(&job, "WARMAG") != NULL,
          "WARMAG not active after call 1");

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "WARMPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "WARMPGM call 2 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=2:R002:SECOND"),
          "WARMPGM call 2 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "WARMPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "WARMPGM call 3 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=3:R003:THIRD"),
          "WARMPGM call 3 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

    /* RCLACTGRP ACTGRP(WARMAG) -> cleanly resets counter & rewinds file */
    CHECK(ibmi_build_exec_cl(&ctx, "RCLACTGRP ACTGRP(WARMAG)", &res) == 0
              && res.rc == 0 && build_result_has_diag(&res, "CPC1651", 0),
          "RCLACTGRP WARMAG failed: %s", res.summary);
    CHECK(ibmi_job_find_actgrp(&job, "WARMAG") == NULL,
          "WARMAG still active after RCLACTGRP");

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "WARMPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "WARMPGM call 4 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=1:R001:FIRST"),
          "WARMPGM call 4 (post-reclaim) mismatch: '%s'",
          nmsgs > 0 ? msgs[0] : "");

    /* 2B. ACTGRP(*NEW) with *INLR = *OFF -> auto-reclaimed on exit */
    snprintf(p_buf, sizeof(p_buf), "%s/NEWPGM.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt actgrp(*new);\n"
              "dcl-s ctr int(10) inz(0);\n"
              "ctr += 1;\n"
              "dsply ('NEW=' + %char(ctr));\n"
              "*inlr = *off;\n"
              "return;\n") == 0,
          "write NEWPGM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(AG2LIB/NEWPGM) SRCSTMF('NEWPGM.rpgle')", &res) == 0
              && res.rc == 0,
          "CRTBNDRPG NEWPGM failed: %s", res.summary);

    {
        size_t ag_before = ibmi_job_active_actgrp_count(&job);
        drain_msgq(&job.msgq);
        CHECK(ibmi_job_call_native(&job, "AG2LIB", "NEWPGM", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "NEWPGM call 1 failed: %s", err);
        nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "NEW=1"),
              "NEWPGM call 1 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");
        CHECK(ibmi_job_active_actgrp_count(&job) == ag_before,
              "*NEW AG leaked after call 1");

        drain_msgq(&job.msgq);
        CHECK(ibmi_job_call_native(&job, "AG2LIB", "NEWPGM", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "NEWPGM call 2 failed: %s", err);
        nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "NEW=1"),
              "NEWPGM call 2 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");
        CHECK(ibmi_job_active_actgrp_count(&job) == ag_before,
              "*NEW AG leaked after call 2");
    }

    /* 2C. *INLR = *ON inside WARMAG -> module torn down on exit */
    snprintf(p_buf, sizeof(p_buf), "%s/LRONPGM.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt actgrp('WARMAG');\n"
              "dcl-s ctr int(10) inz(0);\n"
              "ctr += 1;\n"
              "dsply ('LRON=' + %char(ctr));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write LRONPGM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(AG2LIB/LRONPGM) SRCSTMF('LRONPGM.rpgle')", &res) == 0
              && res.rc == 0,
          "CRTBNDRPG LRONPGM failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "LRONPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "LRONPGM call 1 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "LRON=1"),
          "LRONPGM call 1 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "LRONPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "LRONPGM call 2 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "LRON=1"),
          "LRONPGM call 2 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

    /* 2D. *SRVPGM (NOMAIN, default ACTGRP(*CALLER)) called from *PGM in 'SRVAG' */
    snprintf(p_buf, sizeof(p_buf), "%s/CTRSRV.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt nomain;\n"
              "dcl-s gCtr int(10) inz(0);\n"
              "\n"
              "dcl-proc INC_CTR export;\n"
              "  dcl-pi *n int(10);\n"
              "  end-pi;\n"
              "  gCtr += 1;\n"
              "  return gCtr;\n"
              "end-proc;\n"
              "\n"
              "dcl-proc GET_CTR export;\n"
              "  dcl-pi *n int(10);\n"
              "  end-pi;\n"
              "  return gCtr;\n"
              "end-proc;\n") == 0,
          "write CTRSRV.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTRPGMOD MODULE(AG2LIB/CTRSRV) SRCSTMF('CTRSRV.rpgle')", &res) == 0
              && res.rc == 0,
          "CRTRPGMOD CTRSRV failed: %s", res.summary);
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTSRVPGM SRVPGM(AG2LIB/CTRSRV) MODULE(AG2LIB/CTRSRV) EXPORT(*ALL)",
              &res) == 0 && res.rc == 0,
          "CRTSRVPGM CTRSRV failed: %s", res.summary);

    snprintf(p_buf, sizeof(p_buf), "%s/SRVCALL.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt actgrp('SRVAG');\n"
              "dcl-pr INC_CTR int(10);\n"
              "end-pr;\n"
              "dcl-pr GET_CTR int(10);\n"
              "end-pr;\n"
              "dcl-s pre int(10);\n"
              "dcl-s post int(10);\n"
              "dcl-s cur int(10);\n"
              "pre = GET_CTR();\n"
              "post = INC_CTR();\n"
              "cur = GET_CTR();\n"
              "dsply ('SRV=' + %char(pre) + ':' + %char(post) + ':' + %char(cur));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write SRVCALL.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(AG2LIB/SRVCALL) SRCSTMF('SRVCALL.rpgle') "
              "BNDSRVPGM(AG2LIB/CTRSRV)", &res) == 0 && res.rc == 0,
          "CRTBNDRPG SRVCALL failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "SRVCALL", NULL, 0u,
                               err, sizeof(err)) == 0,
          "SRVCALL call 1 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "SRV=0:1:1"),
          "SRVCALL call 1 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "SRVCALL", NULL, 0u,
                               err, sizeof(err)) == 0,
          "SRVCALL call 2 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "SRV=1:2:2"),
          "SRVCALL call 2 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

    CHECK(ibmi_build_exec_cl(&ctx, "RCLACTGRP ACTGRP(SRVAG)", &res) == 0
              && res.rc == 0 && build_result_has_diag(&res, "CPC1651", 0),
          "RCLACTGRP SRVAG failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "AG2LIB", "SRVCALL", NULL, 0u,
                               err, sizeof(err)) == 0,
          "SRVCALL call 3 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "SRV=0:1:1"),
          "SRVCALL call 3 (post-reclaim) mismatch: '%s'",
          nmsgs > 0 ? msgs[0] : "");

    /* 2E. Multi-Tenant Isolation: two independent IbmiJob structs (job_a, job_b)
     *     calling the EXACT same WARMPGM.pgm.so and SRVCALL.pgm.so / CTRSRV.srvpgm.so */
    {
        IbmiJob job_a, job_b;
        IbmiBuildCtx ctx_a, ctx_b;
        IbmiBuildResult res_b;

        CHECK(init_job_and_ctx(&job_a, &ctx_a, lib_dir, "AG2LIB", src_dir,
                               inc_dir, cc_bin) == 0,
              "init job_a failed");
        CHECK(init_job_and_ctx(&job_b, &ctx_b, lib_dir, "AG2LIB", src_dir,
                               inc_dir, cc_bin) == 0,
              "init job_b failed");

        /* job_a calls WARMPGM 3 times -> counter = 1, 2, 3 */
        for (int k = 1; k <= 3; k++) {
            char expect[32];
            static const char *const exp_rows[3] = {
                "R001:FIRST", "R002:SECOND", "R003:THIRD"
            };
            drain_msgq(&job_a.msgq);
            CHECK(ibmi_job_call_native(&job_a, "AG2LIB", "WARMPGM", NULL, 0u,
                                       err, sizeof(err)) == 0,
                  "job_a WARMPGM call %d failed: %s", k, err);
            nmsgs = collect_msgq_texts(&job_a.msgq, msgs, 32u);
            snprintf(expect, sizeof(expect), "WARM=%d:%s", k, exp_rows[k - 1]);
            CHECK(msg_list_has_exact(msgs, nmsgs, expect),
                  "job_a WARMPGM call %d want '%s' got '%s'",
                  k, expect, nmsgs > 0 ? msgs[0] : "");
        }

        /* job_b calls WARMPGM 1 time -> independent counter = 1, row 1 */
        drain_msgq(&job_b.msgq);
        CHECK(ibmi_job_call_native(&job_b, "AG2LIB", "WARMPGM", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_b WARMPGM call 1 failed: %s", err);
        nmsgs = collect_msgq_texts(&job_b.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=1:R001:FIRST"),
              "job_b WARMPGM call 1 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

        /* job_a calls WARMPGM again -> counter = 4 (EOF on 4th read) */
        drain_msgq(&job_a.msgq);
        CHECK(ibmi_job_call_native(&job_a, "AG2LIB", "WARMPGM", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_a WARMPGM call 4 failed: %s", err);
        nmsgs = collect_msgq_texts(&job_a.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=4:EOF"),
              "job_a WARMPGM call 4 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

        /* job_b reclaims WARMAG -> job_b resets to 1, job_a STILL sees 5! */
        CHECK(ibmi_build_exec_cl(&ctx_b, "RCLACTGRP ACTGRP(WARMAG)", &res_b) == 0
                  && res_b.rc == 0,
              "job_b RCLACTGRP WARMAG failed: %s", res_b.summary);

        drain_msgq(&job_b.msgq);
        CHECK(ibmi_job_call_native(&job_b, "AG2LIB", "WARMPGM", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_b WARMPGM post-reclaim failed: %s", err);
        nmsgs = collect_msgq_texts(&job_b.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=1:R001:FIRST"),
              "job_b WARMPGM post-reclaim mismatch: '%s'",
              nmsgs > 0 ? msgs[0] : "");

        drain_msgq(&job_a.msgq);
        CHECK(ibmi_job_call_native(&job_a, "AG2LIB", "WARMPGM", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_a WARMPGM call 5 failed: %s", err);
        nmsgs = collect_msgq_texts(&job_a.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "WARM=5:EOF"),
              "job_a WARMPGM call 5 mismatch (cross-tenant leak!): '%s'",
              nmsgs > 0 ? msgs[0] : "");

        /* Also verify *SRVPGM multi-tenant isolation across job_a and job_b */
        drain_msgq(&job_a.msgq);
        CHECK(ibmi_job_call_native(&job_a, "AG2LIB", "SRVCALL", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_a SRVCALL 1 failed: %s", err);
        drain_msgq(&job_a.msgq);
        CHECK(ibmi_job_call_native(&job_a, "AG2LIB", "SRVCALL", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_a SRVCALL 2 failed: %s", err);
        nmsgs = collect_msgq_texts(&job_a.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "SRV=1:2:2"),
              "job_a SRVCALL 2 mismatch: '%s'", nmsgs > 0 ? msgs[0] : "");

        drain_msgq(&job_b.msgq);
        CHECK(ibmi_job_call_native(&job_b, "AG2LIB", "SRVCALL", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_b SRVCALL 1 failed: %s", err);
        nmsgs = collect_msgq_texts(&job_b.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "SRV=0:1:1"),
              "job_b SRVCALL 1 mismatch (cross-tenant SRVPGM leak!): '%s'",
              nmsgs > 0 ? msgs[0] : "");

        CHECK(ibmi_build_exec_cl(&ctx_b, "RCLACTGRP ACTGRP(SRVAG)", &res_b) == 0
                  && res_b.rc == 0,
              "job_b RCLACTGRP SRVAG failed: %s", res_b.summary);

        drain_msgq(&job_b.msgq);
        CHECK(ibmi_job_call_native(&job_b, "AG2LIB", "SRVCALL", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_b SRVCALL post-reclaim failed: %s", err);
        nmsgs = collect_msgq_texts(&job_b.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "SRV=0:1:1"),
              "job_b SRVCALL post-reclaim mismatch: '%s'",
              nmsgs > 0 ? msgs[0] : "");

        drain_msgq(&job_a.msgq);
        CHECK(ibmi_job_call_native(&job_a, "AG2LIB", "SRVCALL", NULL, 0u,
                                   err, sizeof(err)) == 0,
              "job_a SRVCALL 3 failed: %s", err);
        nmsgs = collect_msgq_texts(&job_a.msgq, msgs, 32u);
        CHECK(msg_list_has_exact(msgs, nmsgs, "SRV=2:3:3"),
              "job_a SRVCALL 3 mismatch (cross-tenant SRVPGM leak!): '%s'",
              nmsgs > 0 ? msgs[0] : "");

        ibmi_job_free(&job_a);
        ibmi_job_free(&job_b);
    }

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Test 3: Compiled Byte-Preserving DCL-DS Overlays & COMPANY_SYS PF  */
/* ------------------------------------------------------------------ */

static int test_compiled_ds_overlays_and_company_sys(const char *repo_root,
                                                     const char *tmp_root,
                                                     const char *inc_dir,
                                                     const char *cc_bin)
{
    char lib_dir[512], src_dir[512], savf_path[512], p_buf[640], err[256];
    char msgs[32][256];
    size_t nmsgs;
    IbmiRestoreReport rep;
    IbmiJob job;
    IbmiBuildCtx ctx;
    IbmiBuildResult res;

    snprintf(savf_path, sizeof(savf_path),
             "%s/objects/company_system/COMPANY_SYS.savf", repo_root);
    snprintf(lib_dir, sizeof(lib_dir), "%s/t3lib", tmp_root);
    snprintf(src_dir, sizeof(src_dir), "%s/t3src", tmp_root);
    CHECK(mkdir(src_dir, 0755) == 0, "mkdir t3src failed");

    /* Restore real PUB400 COMPANY_SYS.savf into lib_dir */
    CHECK(ibmi_lib_restore_savf(savf_path, lib_dir, &rep,
                                err, sizeof(err)) == 0,
          "restore COMPANY_SYS.savf failed: %s", err);
    CHECK(init_job_and_ctx(&job, &ctx, lib_dir, "DS3LIB", src_dir,
                           inc_dir, cc_bin) == 0,
          "init_job_and_ctx t3 failed");

    /* 3A. POS(n), OVERLAY(parent[:pos|*NEXT]), packed/char/DIM array overlays,
     *     and whole-DS operations (*BLANKS, string assign, DS copy, CLEAR) */
    snprintf(p_buf, sizeof(p_buf), "%s/DSOVL.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "\n"
              "dcl-ds isoDS qualified;\n"
              "  fullDate char(8) inz('20261125');\n"
              "  yr zoned(4:0) overlay(fullDate:1);\n"
              "  mo zoned(2:0) overlay(fullDate:*next);\n"
              "  dy zoned(2:0) overlay(fullDate:*next);\n"
              "  yrStr char(4) overlay(fullDate);\n"
              "end-ds;\n"
              "\n"
              "dcl-ds arrDS qualified;\n"
              "  rawStr char(12) pos(1) inz('AAABBBCCCDDD');\n"
              "  parts char(3) dim(4) overlay(rawStr:1);\n"
              "  amt packed(7:2) pos(13) inz(12345.67);\n"
              "  amtCopy packed(7:2) overlay(arrDS:13);\n"
              "end-ds;\n"
              "\n"
              "dcl-ds whole1 qualified;\n"
              "  prefix char(4);\n"
              "  num zoned(4:0);\n"
              "end-ds;\n"
              "\n"
              "dcl-ds whole2 qualified;\n"
              "  prefix char(4);\n"
              "  num zoned(4:0);\n"
              "end-ds;\n"
              "\n"
              "dcl-s outStr char(16);\n"
              "\n"
              "// ISO date DS overlay read & write-through\n"
              "dsply ('ISO1=' + %char(isoDS.yr) + ':' + %char(isoDS.mo) + ':' + %char(isoDS.dy) + ':' + %trim(isoDS.yrStr));\n"
              "isoDS.mo = 12;\n"
              "isoDS.dy = 31;\n"
              "dsply ('ISO2=' + %trim(isoDS.fullDate));\n"
              "\n"
              "// POS + OVERLAY with DIM array & packed decimal\n"
              "dsply ('ARR1=' + %trim(arrDS.parts(1)) + ':' + %trim(arrDS.parts(3)));\n"
              "arrDS.parts(2) = 'XYZ';\n"
              "dsply ('ARR2=' + %trim(arrDS.rawStr));\n"
              "arrDS.rawStr = '111222333444';\n"
              "dsply ('ARR3=' + %trim(arrDS.parts(1)) + ':' + %trim(arrDS.parts(4)));\n"
              "arrDS.amt = 98765.43;\n"
              "dsply ('PKD=' + %char(arrDS.amtCopy));\n"
              "\n"
              "// Whole-DS operations: string assign, DS copy, read as string, *BLANKS, CLEAR\n"
              "whole1 = 'ABCD1234';\n"
              "dsply ('W1=' + %trim(whole1.prefix) + ':' + %char(whole1.num));\n"
              "whole2 = whole1;\n"
              "outStr = whole2;\n"
              "dsply ('W2=' + %trim(outStr));\n"
              "whole1 = *blanks;\n"
              "outStr = whole1;\n"
              "dsply ('W3=[' + %trim(outStr) + ']');\n"
              "clear whole2;\n"
              "outStr = whole2;\n"
              "dsply ('W4=[' + %trim(outStr) + ']');\n"
              "\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write DSOVL.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(DS3LIB/DSOVL) SRCSTMF('DSOVL.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG DSOVL failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "DS3LIB", "DSOVL", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call DSOVL failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "ISO1=2026:11:25:2026"),
          "ISO1 overlay read mismatch (got '%s')", nmsgs > 0 ? msgs[0] : "");
    CHECK(msg_list_has_exact(msgs, nmsgs, "ISO2=20261231"),
          "ISO2 overlay write-through mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "ARR1=AAA:CCC"),
          "ARR1 DIM overlay read mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "ARR2=AAAXYZCCCDDD"),
          "ARR2 DIM overlay write-through mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "ARR3=111:444"),
          "ARR3 string->DIM overlay write-through mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "PKD=98765.43"),
          "PKD POS+OVERLAY packed decimal mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "W1=ABCD:1234"),
          "W1 whole-DS string assignment mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "W2=ABCD1234"),
          "W2 whole-DS copy/read mismatch");
    CHECK(msg_list_has_exact(msgs, nmsgs, "W3=[]"),
          "W3 whole-DS *BLANKS mismatch");
    /* IBM i typed CLEAR ds clears CHAR->blanks and ZONED(4:0)->'0000' */
    CHECK(msg_list_has_exact(msgs, nmsgs, "W4=[0000]"),
          "W4 whole-DS CLEAR mismatch");

    /* 3B. EXTNAME('EMPLOYEE') + LIKEREC(EMPLOYEE:*ALL) against real PUB400
     *     COMPANY_SYS.savf EMPLOYEE PF (CHAIN + UPDATE + WRITE via DS) */
    snprintf(p_buf, sizeof(p_buf), "%s/EMPDSPGM.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-f EMPLOYEE disk usage(*input:*output:*update) keyed;\n"
              "dcl-ds empDS likerec(EMPLOYEE:*all);\n"
              "dcl-ds newEmpDS extname('EMPLOYEE') qualified;\n"
              "\n"
              "chain ('000010') EMPLOYEE empDS;\n"
              "if %found(EMPLOYEE);\n"
              "  dsply ('EMP10=' + %trim(empDS.FIRSTNME) + ':' + %trim(empDS.LASTNAME)\n"
              "       + ':' + %char(empDS.EDLEVEL) + ':' + %char(empDS.SALARY));\n"
              "  empDS.SALARY = 99500.25;\n"
              "  update EMPLOYEE empDS;\n"
              "endif;\n"
              "\n"
              "clear newEmpDS;\n"
              "newEmpDS.EMPNO = '000099';\n"
              "newEmpDS.FIRSTNME = 'GRACE';\n"
              "newEmpDS.MIDINIT = 'M';\n"
              "newEmpDS.LASTNAME = 'HOPPER';\n"
              "newEmpDS.WORKDEPT = 'A00';\n"
              "newEmpDS.PHONENO = '9999';\n"
              "newEmpDS.HIREDATE = '2026-11-25';\n"
              "newEmpDS.JOB = 'ADMIRAL';\n"
              "newEmpDS.EDLEVEL = 20;\n"
              "newEmpDS.SEX = 'F';\n"
              "newEmpDS.BIRTHDATE = '1906-12-09';\n"
              "newEmpDS.SALARY = 125000.75;\n"
              "newEmpDS.BONUS = 5000.00;\n"
              "newEmpDS.COMM = 2500.50;\n"
              "write EMPLOYEE newEmpDS;\n"
              "\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write EMPDSPGM.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(DS3LIB/EMPDSPGM) SRCSTMF('EMPDSPGM.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG EMPDSPGM failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "DS3LIB", "EMPDSPGM", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call EMPDSPGM failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "EMP10=CHRISTINE:HAAS:18:152750.00"),
          "EMP10 PUB400 LIKEREC CHAIN mismatch: '%s'",
          nmsgs > 0 ? msgs[0] : "");

    /* Inspect exact stored IBM i raw EBCDIC / VARCHAR / BE-INT2 / PACKED bytes */
    {
        char emp_path[640];
        IbmiStoreHandle *h = NULL;
        const IbmiStoreLayout *lay;
        uint8_t rec[128];
        uint8_t k10[6] = { 0xF0u, 0xF0u, 0xF0u, 0xF0u, 0xF1u, 0xF0u };
        uint8_t k99[6] = { 0xF0u, 0xF0u, 0xF0u, 0xF0u, 0xF9u, 0xF9u };
        uint8_t want_sal10[5] = { 0x00u, 0x99u, 0x50u, 0x02u, 0x5Fu };
        uint8_t want_bon10[5] = { 0x00u, 0x01u, 0x00u, 0x00u, 0x0Fu };
        uint8_t want_com10[5] = { 0x00u, 0x04u, 0x22u, 0x00u, 0x0Fu };
        uint8_t want_sal99[5] = { 0x01u, 0x25u, 0x00u, 0x07u, 0x5Fu };
        uint8_t want_bon99[5] = { 0x00u, 0x05u, 0x00u, 0x00u, 0x0Fu };
        uint8_t want_com99[5] = { 0x00u, 0x02u, 0x50u, 0x05u, 0x0Fu };
        uint8_t want_grace[7] = { 0x00u, 0x05u, 0xC7u, 0xD9u, 0xC1u, 0xC3u, 0xC5u };
        uint8_t want_hopper[8] = { 0x00u, 0x06u, 0xC8u, 0xD6u, 0xD7u, 0xD7u, 0xC5u, 0xD9u };

        snprintf(emp_path, sizeof(emp_path), "%s/EMPLOYEE", lib_dir);
        CHECK(ibmi_store_open_local_handle(emp_path, IBMI_STORE_INPUT, &h,
                                           err, sizeof(err)) == IBMI_STORE_OK,
              "open EMPLOYEE store failed: %s", err);
        lay = ibmi_store_h_layout(h);
        CHECK(lay != NULL && lay->record_length == 91u,
              "unexpected EMPLOYEE record_length=%u",
              lay ? lay->record_length : 0u);
        CHECK(ibmi_store_h_record_count(h) == 5u,
              "expected 5 EMPLOYEE rows after WRITE, got %" PRIu64,
              ibmi_store_h_record_count(h));

        /* Verify updated row 000010 byte-for-byte */
        CHECK(ibmi_store_h_chain(h, k10, sizeof(k10), rec, sizeof(rec),
                                 NULL) == IBMI_STORE_OK,
              "chain 000010 in EMPLOYEE store failed");
        CHECK(memcmp(rec + 0, k10, 6u) == 0, "row 000010 EMPNO bytes corrupted");
        CHECK(rec[6] == 0x00u && rec[7] == 0x09u
                  && rec[8] == 0xC3u && rec[9] == 0xC8u,
              "row 000010 FIRSTNME VARCHAR bytes corrupted");
        CHECK(rec[20] == 0xC9u, "row 000010 MIDINIT corrupted");
        CHECK(rec[21] == 0x00u && rec[22] == 0x04u
                  && rec[23] == 0xC8u && rec[24] == 0xC1u,
              "row 000010 LASTNAME VARCHAR bytes corrupted");
        CHECK(rec[63] == 0x00u && rec[64] == 0x12u,
              "row 000010 EDLEVEL BE-INT2 corrupted");
        CHECK(memcmp(rec + 76, want_sal10, 5u) == 0,
              "row 000010 SALARY packed bytes != 009950025F");
        CHECK(memcmp(rec + 81, want_bon10, 5u) == 0,
              "row 000010 BONUS packed bytes altered unexpectedly");
        CHECK(memcmp(rec + 86, want_com10, 5u) == 0,
              "row 000010 COMM packed bytes altered unexpectedly");

        /* Verify newly written row 000099 byte-for-byte */
        CHECK(ibmi_store_h_chain(h, k99, sizeof(k99), rec, sizeof(rec),
                                 NULL) == IBMI_STORE_OK,
              "chain 000099 in EMPLOYEE store failed");
        CHECK(memcmp(rec + 0, k99, 6u) == 0, "row 000099 EMPNO bytes mismatch");
        CHECK(memcmp(rec + 6, want_grace, 7u) == 0,
              "row 000099 FIRSTNME VARCHAR bytes mismatch");
        CHECK(rec[20] == 0xD4u, "row 000099 MIDINIT 'M' byte mismatch");
        CHECK(memcmp(rec + 21, want_hopper, 8u) == 0,
              "row 000099 LASTNAME VARCHAR bytes mismatch");
        CHECK(rec[38] == 0xC1u && rec[39] == 0xF0u && rec[40] == 0xF0u,
              "row 000099 WORKDEPT 'A00' bytes mismatch");
        CHECK(rec[63] == 0x00u && rec[64] == 0x14u,
              "row 000099 EDLEVEL=20 BE-INT2 bytes mismatch");
        CHECK(rec[65] == 0xC6u, "row 000099 SEX 'F' byte mismatch");
        CHECK(memcmp(rec + 76, want_sal99, 5u) == 0,
              "row 000099 SALARY packed bytes != 012500075F");
        CHECK(memcmp(rec + 81, want_bon99, 5u) == 0,
              "row 000099 BONUS packed bytes != 000500000F");
        CHECK(memcmp(rec + 86, want_com99, 5u) == 0,
              "row 000099 COMM packed bytes != 000250050F");

        (void)ibmi_store_h_close(h);
    }

    /* 3C. Distinct record format name LIKEREC(EMPREC:*ALL) on custom PF */
    snprintf(p_buf, sizeof(p_buf), "%s/EMPPF2.pf.dds", src_dir);
    CHECK(write_text_file(
              p_buf,
              "     A                                      UNIQUE\n"
              "     A          R EMPREC\n"
              "     A            EID            4A\n"
              "     A            ENAME         10A\n"
              "     A            ESAL           9P 2\n"
              "     A          K EID\n") == 0,
          "write EMPPF2.pf.dds failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTPF FILE(DS3LIB/EMPPF2) SRCSTMF('EMPPF2.pf.dds')", &res) == 0
              && res.rc == 0,
          "CRTPF EMPPF2 failed: %s", res.summary);

    snprintf(p_buf, sizeof(p_buf), "%s/LIKEREC2.rpgle", src_dir);
    CHECK(write_text_file(
              p_buf,
              "**FREE\n"
              "ctl-opt dftactgrp(*no);\n"
              "dcl-f EMPPF2 disk usage(*input:*output:*update) keyed;\n"
              "dcl-ds recIn likerec(EMPREC:*all);\n"
              "dcl-ds recOut likerec(EMPREC:*all);\n"
              "clear recOut;\n"
              "recOut.EID = 'E001';\n"
              "recOut.ENAME = 'TURING';\n"
              "recOut.ESAL = 88000.50;\n"
              "write EMPREC recOut;\n"
              "chain ('E001') EMPPF2 recIn;\n"
              "if %found(EMPPF2);\n"
              "  recIn.ESAL = 91000.75;\n"
              "  update EMPREC recIn;\n"
              "endif;\n"
              "clear recIn;\n"
              "chain ('E001') EMPPF2 recIn;\n"
              "dsply ('LR2=' + %trim(recIn.ENAME) + ':' + %char(recIn.ESAL));\n"
              "*inlr = *on;\n"
              "return;\n") == 0,
          "write LIKEREC2.rpgle failed");
    CHECK(ibmi_build_exec_cl(&ctx,
              "CRTBNDRPG PGM(DS3LIB/LIKEREC2) SRCSTMF('LIKEREC2.rpgle')", &res) == 0
              && res.rc == 0 && file_exists(res.output_path),
          "CRTBNDRPG LIKEREC2 failed: %s", res.summary);

    drain_msgq(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "DS3LIB", "LIKEREC2", NULL, 0u,
                               err, sizeof(err)) == 0,
          "call LIKEREC2 failed: %s", err);
    nmsgs = collect_msgq_texts(&job.msgq, msgs, 32u);
    CHECK(msg_list_has_exact(msgs, nmsgs, "LR2=TURING:91000.75"),
          "LIKEREC(EMPREC:*ALL) round-trip mismatch: '%s'",
          nmsgs > 0 ? msgs[0] : "");

    /* 3D. Negative / fail-closed compiler tests: OVERLAY(BOGUS) -> RNF3732
     *     and LIKEREC(BOGUSFMT:*ALL) -> RNF3308 (no .so emitted) */
    {
        char bad_so[640];

        snprintf(p_buf, sizeof(p_buf), "%s/BADOVL.rpgle", src_dir);
        snprintf(bad_so, sizeof(bad_so), "%s/BADOVL.pgm.so", lib_dir);
        CHECK(write_text_file(
                  p_buf,
                  "**FREE\n"
                  "ctl-opt dftactgrp(*no);\n"
                  "dcl-ds badDS qualified;\n"
                  "  a char(8);\n"
                  "  b char(4) overlay(BOGUS:1);\n"
                  "end-ds;\n"
                  "*inlr = *on;\n"
                  "return;\n") == 0,
              "write BADOVL.rpgle failed");
        CHECK(ibmi_build_exec_cl(&ctx,
                  "CRTBNDRPG PGM(DS3LIB/BADOVL) SRCSTMF('BADOVL.rpgle')",
                  &res) != 0 && res.rc != 0,
              "OVERLAY(BOGUS) should fail compilation");
        CHECK(build_result_has_diag(&res, "RNF3732", 30),
              "OVERLAY(BOGUS) missing RNF3732 sev 30 diagnostic (summary='%s')",
              res.summary);
        CHECK(!file_exists(bad_so),
              "OVERLAY(BOGUS) unexpectedly emitted %s", bad_so);

        snprintf(p_buf, sizeof(p_buf), "%s/BADLR.rpgle", src_dir);
        snprintf(bad_so, sizeof(bad_so), "%s/BADLR.pgm.so", lib_dir);
        CHECK(write_text_file(
                  p_buf,
                  "**FREE\n"
                  "ctl-opt dftactgrp(*no);\n"
                  "dcl-ds badRec likerec(BOGUSFMT:*all);\n"
                  "*inlr = *on;\n"
                  "return;\n") == 0,
              "write BADLR.rpgle failed");
        CHECK(ibmi_build_exec_cl(&ctx,
                  "CRTBNDRPG PGM(DS3LIB/BADLR) SRCSTMF('BADLR.rpgle')",
                  &res) != 0 && res.rc != 0,
              "LIKEREC(BOGUSFMT) should fail compilation");
        CHECK(build_result_has_diag(&res, "RNF3308", 30),
              "LIKEREC(BOGUSFMT) missing RNF3308 sev 30 diagnostic (summary='%s')",
              res.summary);
        CHECK(!file_exists(bad_so),
              "LIKEREC(BOGUSFMT) unexpectedly emitted %s", bad_so);
    }

    ibmi_job_free(&job);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                        */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    const char *repo_root = "..";
    const char *ibmic_bin = "build/ibmic";
    const char *cc_bin = "";
    char inc_dir[512];
    char tmp_root[64];
    int i, rc = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            repo_root = argv[++i];
        } else if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            ibmic_bin = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        } else {
            fprintf(stderr, "usage: %s --root DIR [--ibmic BIN] [--cc CC]\n",
                    argv[0]);
            return 2;
        }
    }
    (void)ibmic_bin;

    signal(SIGPIPE, SIG_IGN);
    snprintf(inc_dir, sizeof(inc_dir), "%s/c/include", repo_root);
    strcpy(tmp_root, "/tmp/ibmi_step3c_XXXXXX");
    if (mkdtemp(tmp_root) == NULL) {
        fprintf(stderr, "step3c_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    if (test_runtime_actgrp_and_ds_codecs(tmp_root, inc_dir, cc_bin) != 0) {
        rc = 1;
    }
    if (rc == 0 && test_compiled_actgrp_and_multitenant(tmp_root, inc_dir,
                                                        cc_bin) != 0) {
        rc = 1;
    }
    {
        const char *cdir = getenv("IBMI_CORPUS_DIR");
        const char *croot = (cdir != NULL && cdir[0] != '\0') ? cdir : repo_root;
        char csys_probe[512];
        snprintf(csys_probe, sizeof(csys_probe),
                 "%s/objects/company_system/COMPANY_SYS.savf", croot);
        if (rc == 0 && access(csys_probe, R_OK) == 0
                && test_compiled_ds_overlays_and_company_sys(croot, tmp_root,
                                                             inc_dir,
                                                             cc_bin) != 0) {
            rc = 1;
        }
    }

    (void)rm_rf(tmp_root);

    if (rc != 0 || g_failures != 0) {
        fprintf(stderr, "step3c_test: FAIL (%d checks, %d failures)\n",
                g_checks, g_failures);
        return 1;
    }
    printf("step3c_test: PASS (%d checks, 0 failures, hot_allocs=0)\n", g_checks);
    return 0;
}
