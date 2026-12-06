/* Cleanroom regression suite covering Part B (B1-B6), Part C (C1-C5),
 * and Part D (D1, D3) fixes.
 *
 * 100% synthetic/self-contained: zero external .savf corpus required.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_image.h"
#include "ibmi_ir.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_savf.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static const char *g_inc_dir = "include";
static const char *g_cc_path = "cc";
static const char *g_ibmic_path = "build/ibmic";
static const char *g_ibmilib_path = "build/ibmilib";
static const char *g_ppcrun_path = "build/ppcrun";

static char g_tmp_dirs[32][PATH_MAX];
static size_t g_n_tmp_dirs = 0u;

static void rm_rf(const char *path)
{
    struct stat st;
    if (path == NULL || path[0] == '\0') return;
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

static char *make_tmp_dir(char *tmpl)
{
    char *r = mkdtemp(tmpl);
    if (r != NULL && g_n_tmp_dirs < 32u) {
        snprintf(g_tmp_dirs[g_n_tmp_dirs++], PATH_MAX, "%s", r);
    }
    return r;
}

static void cleanup_all_tmp_dirs(void)
{
    size_t i;
    for (i = 0u; i < g_n_tmp_dirs; i++) {
        rm_rf(g_tmp_dirs[i]);
    }
    g_n_tmp_dirs = 0u;
}

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (cond) {                                                          \
            g_pass++;                                                        \
        } else {                                                             \
            g_fail++;                                                        \
            fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__);           \
            fprintf(stderr, __VA_ARGS__);                                    \
            fputc('\n', stderr);                                             \
        }                                                                    \
    } while (0)

static int write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) return -1;
    if (text != NULL && text[0] != '\0') {
        size_t len = strlen(text);
        if (fwrite(text, 1, len, f) != len) {
            fclose(f);
            return -1;
        }
    }
    return fclose(f) == 0 ? 0 : -1;
}

static int compile_rpg(IbmiJob *job, const char *src_root,
                       const char *cl_cmd, IbmiBuildResult *res)
{
    IbmiBuildCtx bctx;
    ibmi_build_ctx_init(&bctx, job);
    bctx.src_root = src_root;
    bctx.include_dir = g_inc_dir;
    bctx.cc_path = g_cc_path;
    memset(res, 0, sizeof(*res));
    return ibmi_build_exec_cl(&bctx, cl_cmd, res);
}

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

/* Encode ASCII identifier padded to width in CP037 EBCDIC */
static void put_ebcdic_pad(uint8_t *dst, size_t width, const char *s)
{
    ibmi_rt_ds_set_char(dst, width, 0u, width, s);
}

/* =========================================================================
 * B1: Cycle-main *ENTRY PLIST Data Structure (scalar DS + array-of-DS)
 * ========================================================================= */
static void test_b1_entry_plist_ds(void)
{
    char tmp[] = "/tmp/rpgfix_b1_XXXXXX";
    char lib_dir[PATH_MAX], src_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    uint8_t ds_buf[18];
    IbmiCallArg args[1];
    char code_out[8], flag_out[8];
    ibmi_i128_t out_amt = 0;

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp B1");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB B1");
    snprintf(src_path, sizeof(src_path), "%s/DSPARM1.rpgle", tmp);

    CHECK(write_text(src_path,
        "     D PrmDS           DS\n"
        "     D  InCode                 1      3A\n"
        "     D  InAmt                  4     10S 2\n"
        "     D  OutAmt                11     17S 2\n"
        "     D  OutFlag               18     18A\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    PrmDS\n"
        "     C                   IF        InCode = 'MUL'\n"
        "     C                   EVAL      OutAmt = InAmt * 3\n"
        "     C                   EVAL      OutFlag = 'Y'\n"
        "     C                   ENDIF\n"
        "     C                   EVAL      *INLR = *ON\n") == 0,
        "write DSPARM1.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib B1: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/DSPARM1) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile DSPARM1: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    ibmi_rt_ds_clear(ds_buf, sizeof(ds_buf));
    ibmi_rt_ds_set_char(ds_buf, sizeof(ds_buf), 0u, 3u, "MUL");
    ibmi_rt_ds_set_zoned128(ds_buf, sizeof(ds_buf), 3u, 7u, 2u, (ibmi_i128_t)12345, 2u); /* 123.45 */
    ibmi_rt_ds_set_zoned128(ds_buf, sizeof(ds_buf), 10u, 7u, 2u, (ibmi_i128_t)0, 2u);
    ibmi_rt_ds_set_char(ds_buf, sizeof(ds_buf), 17u, 1u, "N");

    args[0].ptr = ds_buf;
    args[0].size = sizeof(ds_buf);
    args[0].flags = IBMI_ARG_INOUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "DSPARM1", args, 1u, err, sizeof(err)) == 0,
          "call DSPARM1: %s", err);

    ibmi_rt_ds_get_char(ds_buf, sizeof(ds_buf), 0u, 3u, code_out, sizeof(code_out));
    out_amt = ibmi_rt_ds_get_zoned128(ds_buf, sizeof(ds_buf), 10u, 7u, 2u, 2u);
    ibmi_rt_ds_get_char(ds_buf, sizeof(ds_buf), 17u, 1u, flag_out, sizeof(flag_out));

    CHECK(strcmp(code_out, "MUL") == 0, "B1 InCode preserved: got '%s'", code_out);
    CHECK((int64_t)out_amt == 37035, "B1 OutAmt == 370.35 (37035): got %" PRId64, (int64_t)out_amt);
    CHECK(strcmp(flag_out, "Y") == 0, "B1 OutFlag == 'Y': got '%s'", flag_out);

    ibmi_job_free(&job);
}

/* =========================================================================
 * B2: Fixed-form DS subfield From..To with DIM(N) + %SIZE(ARR) / %SIZE(ARR:*ALL)
 * ========================================================================= */
static void test_b2_ds_from_to_dim(void)
{
    char tmp[] = "/tmp/rpgfix_b2_XXXXXX";
    char lib_dir[PATH_MAX], src_path[PATH_MAX], bad_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    char out_str[32];
    int32_t sz_elem = 0, sz_all = 0;
    IbmiCallArg args[3];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp B2");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB B2");
    snprintf(src_path, sizeof(src_path), "%s/ARRSPAN.rpgle", tmp);
    snprintf(bad_path, sizeof(bad_path), "%s/ARRBAD.rpgle", tmp);

    CHECK(write_text(src_path,
        "     D                 DS                  INZ\n"
        "     D ARR                     1      6    DIM(3)\n"
        "     D  C1                     1      2\n"
        "     D  C2                     3      4\n"
        "     D  C3                     5      6\n"
        "     D OutTxt          S             12A\n"
        "     D SzElem          S             10I 0\n"
        "     D SzAll           S             10I 0\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    OutTxt\n"
        "     C                   PARM                    SzElem\n"
        "     C                   PARM                    SzAll\n"
        "     C                   EVAL      C1 = 'AB'\n"
        "     C                   EVAL      C2 = 'CD'\n"
        "     C                   EVAL      C3 = 'EF'\n"
        "     C                   EVAL      OutTxt = ARR(1) + ':' + ARR(2) + ':' + ARR(3)\n"
        "     C                   EVAL      SzElem = %SIZE(ARR)\n"
        "     C                   EVAL      SzAll  = %SIZE(ARR:*ALL)\n"
        "     C                   EVAL      *INLR = *ON\n") == 0,
        "write ARRSPAN.rpgle");

    /* Non-divisible span (7 / 3) must fail with RNF3320 */
    CHECK(write_text(bad_path,
        "     D BadDS           DS\n"
        "     D  BadArr                 1      7    DIM(3)\n"
        "     C                   EVAL      *INLR = *ON\n") == 0,
        "write ARRBAD.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib B2: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/ARRSPAN) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile ARRSPAN: %s", res.diag_count ? res.diags[0].text : res.summary);
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/ARRBAD) SRCSTMF('%s')", bad_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) != 0,
              "ARRBAD non-divisible From..To DIM must fail");
    }

    memset(out_str, ' ', sizeof(out_str));
    out_str[12] = '\0';
    args[0].ptr = out_str; args[0].size = 12u; args[0].flags = IBMI_ARG_OUT;
    args[1].ptr = &sz_elem; args[1].size = sizeof(sz_elem); args[1].flags = IBMI_ARG_OUT;
    args[2].ptr = &sz_all;  args[2].size = sizeof(sz_all);  args[2].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "ARRSPAN", args, 3u, err, sizeof(err)) == 0,
          "call ARRSPAN: %s", err);
    out_str[12] = '\0';
    CHECK(strncmp(out_str, "AB:CD:EF", 8) == 0, "B2 ARR(1..3) overlay: got '%s'", out_str);
    CHECK(sz_elem == 2, "B2 %%SIZE(ARR) == 2: got %d", sz_elem);
    CHECK(sz_all == 6, "B2 %%SIZE(ARR:*ALL) == 6: got %d", sz_all);

    ibmi_job_free(&job);
}

/* =========================================================================
 * B3: Unnamed DS subfields sharing storage with F-spec file fields (READ + UPDATE)
 * ========================================================================= */
static void test_b3_ds_shared_file_fields(void)
{
    char tmp[] = "/tmp/rpgfix_b3_XXXXXX";
    char lib_dir[PATH_MAX], dds_path[PATH_MAX], src_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    size_t stmts = 0u;
    char out_mask[8];
    IbmiCallArg args[1];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp B3");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB B3");
    snprintf(dds_path, sizeof(dds_path), "%s/REC01PF.pf", tmp);
    snprintf(src_path, sizeof(src_path), "%s/SHAREDS.rpgle", tmp);

    CHECK(write_text(dds_path,
        "     A          R REC01R\n"
        "     A            K1             3A\n"
        "     A            COL1           1A\n"
        "     A            COL2           1A\n"
        "     A            COL3           1A\n"
        "     A            COL4           1A\n"
        "     A          K K1\n") == 0, "write REC01PF.pf");

    CHECK(write_text(src_path,
        "     FREC01PF   UF   E           K DISK\n"
        "     D                 DS                  INZ\n"
        "     D MASKARR                 1      4    DIM(4)\n"
        "     D  COL1                   1      1\n"
        "     D  COL2                   2      2\n"
        "     D  COL3                   3      3\n"
        "     D  COL4                   4      4\n"
        "     D OutMask         S              4A\n"
        "     D X               S              3S 0\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    OutMask\n"
        "     C     'FMT'         CHAIN     REC01PF\n"
        "     C                   IF        %FOUND(REC01PF)\n"
        "     C                   EVAL      OutMask = MASKARR(1) + MASKARR(2) +\n"
        "     C                                       MASKARR(3) + MASKARR(4)\n"
        "     C                   EVAL      MASKARR(2) = 'Z'\n"
        "     C                   UPDATE    REC01R\n"
        "     C                   ENDIF\n"
        "     C                   EVAL      *INLR = *ON\n") == 0, "write SHAREDS.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib B3: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTPF FILE(TSTLIB/REC01PF) SRCSTMF('%s')", dds_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "CRTPF REC01PF: %s", res.diag_count ? res.diags[0].text : res.summary);
        CHECK(ibmi_sql_exec_script(lib_dir,
              "INSERT INTO REC01PF (K1, COL1, COL2, COL3, COL4) VALUES ('FMT', '#', '#', '@', '*');",
              &stmts, err, sizeof(err)) == 0, "seed REC01PF: %s", err);
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/SHAREDS) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile SHAREDS: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    memset(out_mask, 0, sizeof(out_mask));
    args[0].ptr = out_mask; args[0].size = 4u; args[0].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "SHAREDS", args, 1u, err, sizeof(err)) == 0,
          "call SHAREDS #1: %s", err);
    out_mask[4] = '\0';
    CHECK(strcmp(out_mask, "##@*") == 0, "B3 CHAIN->DS MASKARR == '##@*': got '%s'", out_mask);

    /* Second call verifies UPDATE wrote MASKARR(2)='Z' back to COL2 on disk */
    memset(out_mask, 0, sizeof(out_mask));
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "SHAREDS", args, 1u, err, sizeof(err)) == 0,
          "call SHAREDS #2: %s", err);
    out_mask[4] = '\0';
    CHECK(strcmp(out_mask, "#Z@*") == 0, "B3 DS->UPDATE persisted '#Z@*': got '%s'", out_mask);

    ibmi_job_free(&job);
}

/* =========================================================================
 * B4: Whole-array scalar & array assignment (clean C without pointer warnings)
 * ========================================================================= */
static void test_b4_whole_array_assign(void)
{
    char tmp[] = "/tmp/rpgfix_b4_XXXXXX";
    char lib_dir[PATH_MAX], src_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    int32_t ok_flag = 0;
    IbmiCallArg args[1];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp B4");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB B4");
    snprintf(src_path, sizeof(src_path), "%s/ARRASGN.rpgle", tmp);

    CHECK(write_text(src_path,
        "     D WRKARR          S              1A   DIM(5)\n"
        "     D ARR2            S              1A   DIM(5)\n"
        "     D NUMARR          S             10I 0 DIM(4)\n"
        "     D Ok              S             10I 0\n"
        "     D I               S             10I 0\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    Ok\n"
        "     C                   EVAL      WRKARR(1) = 'A'\n"
        "     C                   EVAL      WRKARR(2) = 'B'\n"
        "     C                   EVAL      WRKARR(3) = 'C'\n"
        "     C                   EVAL      WRKARR(4) = 'D'\n"
        "     C                   EVAL      WRKARR(5) = 'E'\n"
        "     C                   EVAL      ARR2 = WRKARR\n"
        "     C                   EVAL      WRKARR = *BLANKS\n"
        "     C                   EVAL      NUMARR = 42\n"
        "     C                   EVAL      Ok = 1\n"
        "     C                   FOR       I = 1 TO 5\n"
        "     C                   IF        WRKARR(I) <> ' '\n"
        "     C                   EVAL      Ok = 0\n"
        "     C                   ENDIF\n"
        "     C                   ENDFOR\n"
        "     C                   IF        ARR2(1) <> 'A' OR ARR2(5) <> 'E'\n"
        "     C                   EVAL      Ok = 0\n"
        "     C                   ENDIF\n"
        "     C                   IF        NUMARR(1) <> 42 OR NUMARR(4) <> 42\n"
        "     C                   EVAL      Ok = 0\n"
        "     C                   ENDIF\n"
        "     C                   EVAL      *INLR = *ON\n") == 0,
        "write ARRASGN.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib B4: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/ARRASGN) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile ARRASGN: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    args[0].ptr = &ok_flag; args[0].size = sizeof(ok_flag); args[0].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "ARRASGN", args, 1u, err, sizeof(err)) == 0,
          "call ARRASGN: %s", err);
    CHECK(ok_flag == 1, "B4 whole-array assign ok == 1: got %d", ok_flag);

    ibmi_job_free(&job);
}

/* =========================================================================
 * B5: Fixed-form D-spec '+' and '-' string literal continuation
 * ========================================================================= */
static void test_b5_dspec_str_continuation(void)
{
    char tmp[] = "/tmp/rpgfix_b5_XXXXXX";
    char lib_dir[PATH_MAX], src_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    int32_t len_plus = 0, pos_plus = 0, len_minus = 0, pos_minus = 0;
    IbmiCallArg args[4];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp B5");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB B5");
    snprintf(src_path, sizeof(src_path), "%s/DCONT1.rpgle", tmp);

    /* Col 44 is index 43 (0-based):
     * Line 1: "     D PLUSC           C                   'ABCDEF+"
     * Line 2: "     D                                        012345'" -> '+' skips leading blanks => "ABCDEF012345" (len 12, '0' at 7)
     * Line 3: "     D MINUSC          C                   'AB-"
     * Line 4: "     D                                       XY'"     -> '-' keeps 2 spaces from col 44 => "AB  XY" (len 6, 'X' at 5)
     */
    CHECK(write_text(src_path,
        "     D PLUSC           C                   'ABCDEF+\n"
        "     D                                        012345'\n"
        "     D MINUSC          C                   'AB-\n"
        "     D                                       XY'\n"
        "     D Lp              S             10I 0\n"
        "     D Pp              S             10I 0\n"
        "     D Lm              S             10I 0\n"
        "     D Pm              S             10I 0\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    Lp\n"
        "     C                   PARM                    Pp\n"
        "     C                   PARM                    Lm\n"
        "     C                   PARM                    Pm\n"
        "     C                   EVAL      Lp = %LEN(PLUSC)\n"
        "     C                   EVAL      Pp = %SCAN('0' : PLUSC)\n"
        "     C                   EVAL      Lm = %LEN(MINUSC)\n"
        "     C                   EVAL      Pm = %SCAN('X' : MINUSC)\n"
        "     C                   EVAL      *INLR = *ON\n") == 0,
        "write DCONT1.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib B5: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/DCONT1) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile DCONT1: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    args[0].ptr = &len_plus;  args[0].size = 4u; args[0].flags = IBMI_ARG_OUT;
    args[1].ptr = &pos_plus;  args[1].size = 4u; args[1].flags = IBMI_ARG_OUT;
    args[2].ptr = &len_minus; args[2].size = 4u; args[2].flags = IBMI_ARG_OUT;
    args[3].ptr = &pos_minus; args[3].size = 4u; args[3].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "DCONT1", args, 4u, err, sizeof(err)) == 0,
          "call DCONT1: %s", err);
    CHECK(len_plus == 12 && pos_plus == 7,
          "B5 '+' cont: len=%d (exp 12), pos('0')=%d (exp 7)", len_plus, pos_plus);
    CHECK(len_minus == 6 && pos_minus == 5,
          "B5 '-' cont: len=%d (exp 6), pos('X')=%d (exp 5)", len_minus, pos_minus);

    ibmi_job_free(&job);
}

/* =========================================================================
 * B6: Unquoted fixed-form CALL VARPGM (dynamic runtime target)
 * ========================================================================= */
static void test_b6_dynamic_call_var(void)
{
    char tmp[] = "/tmp/rpgfix_b6_XXXXXX";
    char lib_dir[PATH_MAX], tgt_path[PATH_MAX], clr_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    int32_t val = 10;
    IbmiCallArg args[1];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp B6");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB B6");
    snprintf(tgt_path, sizeof(tgt_path), "%s/TARGETB.rpgle", tmp);
    snprintf(clr_path, sizeof(clr_path), "%s/CALLERA.rpgle", tmp);

    CHECK(write_text(tgt_path,
        "     D Val             S             10I 0\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    Val\n"
        "     C                   EVAL      Val = Val + 77\n"
        "     C                   EVAL      *INLR = *ON\n") == 0, "write TARGETB.rpgle");

    CHECK(write_text(clr_path,
        "     D TargetVar       S             10A   INZ('TARGETB')\n"
        "     D QualVar         S             21A   INZ('TSTLIB/TARGETB')\n"
        "     D Num             S             10I 0\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    Num\n"
        "     C                   CALL      TargetVar\n"
        "     C                   PARM                    Num\n"
        "     C                   CALL      QualVar\n"
        "     C                   PARM                    Num\n"
        "     C                   EVAL      *INLR = *ON\n") == 0, "write CALLERA.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib B6: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/TARGETB) SRCSTMF('%s')", tgt_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile TARGETB: %s", res.diag_count ? res.diags[0].text : res.summary);
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/CALLERA) SRCSTMF('%s')", clr_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile CALLERA: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    args[0].ptr = &val; args[0].size = sizeof(val); args[0].flags = IBMI_ARG_INOUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "CALLERA", args, 1u, err, sizeof(err)) == 0,
          "call CALLERA: %s", err);
    CHECK(val == 164, "B6 dynamic CALL VARPGM + LIB/VARPGM: got %d (exp 164)", val);

    ibmi_job_free(&job);
}

/* =========================================================================
 * C1 & C2: SEU cols 1-5 tags, U+0082 C1 bytes, cols > 80, col-7 D-spec,
 *          and fixed C-specs mixed inside /free ... /end-free
 * ========================================================================= */
static void test_c1_c2_seu_col7_and_hybrid_free(void)
{
    char tmp[] = "/tmp/rpgfix_c12_XXXXXX";
    char lib_dir[PATH_MAX], src_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    int32_t out_n = 0;
    IbmiCallArg args[1];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp C12");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB C12");
    snprintf(src_path, sizeof(src_path), "%s/HYBRID1.rpgle", tmp);

    /* Includes:
     * - U+0082 (0xC2 0x82) in cols 1-5 on comment line
     * - SEU tag 'B01  ' in cols 1-5
     * - Change date beyond col 80
     * - Col-7 DS subfield name (DFIELD1)
     * - Fixed C-spec inside /free ... /end-free
     */
    CHECK(write_text(src_path,
        "\xC2\x82" "    * Comment with C1 attribute byte U+0082                                   20261204\n"
        "B01  D RecDS           DS                  INZ                                 20261204\n"
        "     DFIELD1                        10I 0  INZ(5)\n"
        "     D Res             S             10I 0\n"
        "B01  C     *ENTRY        PLIST                                                 20261204\n"
        "B01  C                   PARM                    Res                           20261204\n"
        "      /free\n"
        "       Res = FIELD1 * 4;\n"
        "     C                   ADD       3             Res\n"
        "       Res += 2;\n"
        "       *inlr = *on;\n"
        "      /end-free\n") == 0, "write HYBRID1.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib C12: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/HYBRID1) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile HYBRID1: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    args[0].ptr = &out_n; args[0].size = sizeof(out_n); args[0].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "HYBRID1", args, 1u, err, sizeof(err)) == 0,
          "call HYBRID1: %s", err);
    CHECK(out_n == 25, "C1+C2 HYBRID1 result == 25 (5*4+3+2): got %d", out_n);

    ibmi_job_free(&job);
}

/* =========================================================================
 * C3: Inline cols 64-70 defs, 2-line IF..OR, SCAN, MOVEA, CHAIN HI ind 80
 * ========================================================================= */
static void test_c3_fixed_cspec_constructs(void)
{
    char tmp[] = "/tmp/rpgfix_c3_XXXXXX";
    char lib_dir[PATH_MAX], dds_path[PATH_MAX], src_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    size_t stmts = 0u;
    int32_t out_sum = 0, out_scan = 0, out_flags = 0;
    char out_str[16];
    IbmiCallArg args[4];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp C3");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB C3");
    snprintf(dds_path, sizeof(dds_path), "%s/LKPF.pf", tmp);
    snprintf(src_path, sizeof(src_path), "%s/FIXEDOP1.rpgle", tmp);

    CHECK(write_text(dds_path,
        "     A          R LKPFR\n"
        "     A            KY             3A\n"
        "     A            VAL            4A\n"
        "     A          K KY\n") == 0, "write LKPF.pf");

    CHECK(write_text(src_path,
        "     FLKPF      IF   E           K DISK\n"
        "     D CARR            S              1A   DIM(4)\n"
        "     D SrcStr          S              4A   INZ('WXYZ')\n"
        "     D OutSum          S             10I 0\n"
        "     D OutScan         S             10I 0\n"
        "     D OutFlags        S             10I 0\n"
        "     D OutStr          S              4A\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    OutSum\n"
        "     C                   PARM                    OutScan\n"
        "     C                   PARM                    OutFlags\n"
        "     C                   PARM                    OutStr\n"
        /* Inline defs: WORK (7 0), IDX (3 0), KEY1 (3A) */
        "     C                   Z-ADD     0             WORK              7 0\n"
        "     C     1             DO        5             IDX               3 0\n"
        "     C                   ADD       IDX           WORK\n"
        "     C                   ENDDO\n"
        "     C                   EVAL      OutSum = WORK\n"
        /* 2-line extended Factor 2 IF ... OR ... */
        "     C                   EVAL      OutFlags = 0\n"
        "     C                   IF        WORK = 99\n"
        "     C                   OR        WORK = 15\n"
        "     C                   EVAL      OutFlags = OutFlags + 1\n"
        "     C                   ENDIF\n"
        /* SCAN with EQ indicator 70 */
        "     C     'YZ'          SCAN      SrcStr        POS               3 0    70\n"
        "     C                   EVAL      OutScan = POS\n"
        "     C   70              EVAL      OutFlags = OutFlags + 2\n"
        /* MOVEA string -> array -> mutate -> array -> string */
        "     C                   MOVEA     SrcStr        CARR\n"
        "     C                   EVAL      CARR(2) = 'Q'\n"
        "     C                   MOVEA     CARR          OutStr\n"
        /* KLIST with inline KFLD + CHAIN HI indicator 80 (not found) */
        "     C     MYKEY         KLIST\n"
        "     C                   KFLD                    KEY1              3\n"
        "     C                   EVAL      KEY1 = 'NO1'\n"
        "     C     MYKEY         CHAIN     LKPF                               80\n"
        "     C   80              EVAL      OutFlags = OutFlags + 4\n"
        "     C                   EVAL      KEY1 = 'YES'\n"
        "     C     MYKEY         CHAIN     LKPF                               80\n"
        "     C  N80              EVAL      OutFlags = OutFlags + 8\n"
        "     C                   EVAL      *INLR = *ON\n") == 0,
        "write FIXEDOP1.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib C3: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTPF FILE(TSTLIB/LKPF) SRCSTMF('%s')", dds_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "CRTPF LKPF: %s", res.diag_count ? res.diags[0].text : res.summary);
        CHECK(ibmi_sql_exec_script(lib_dir,
              "INSERT INTO LKPF (KY, VAL) VALUES ('YES', 'OKAY');",
              &stmts, err, sizeof(err)) == 0, "seed LKPF: %s", err);
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/FIXEDOP1) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile FIXEDOP1: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    memset(out_str, 0, sizeof(out_str));
    args[0].ptr = &out_sum;   args[0].size = 4u; args[0].flags = IBMI_ARG_OUT;
    args[1].ptr = &out_scan;  args[1].size = 4u; args[1].flags = IBMI_ARG_OUT;
    args[2].ptr = &out_flags; args[2].size = 4u; args[2].flags = IBMI_ARG_OUT;
    args[3].ptr = out_str;    args[3].size = 4u; args[3].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "FIXEDOP1", args, 4u, err, sizeof(err)) == 0,
          "call FIXEDOP1: %s", err);
    out_str[4] = '\0';
    CHECK(out_sum == 15, "C3 inline DO/Z-ADD sum == 15: got %d", out_sum);
    CHECK(out_scan == 3, "C3 SCAN 'YZ' in 'WXYZ' == 3: got %d", out_scan);
    CHECK(out_flags == 15, "C3 flags (IF..OR=1 + SCAN_EQ=2 + CHAIN_MISS=4 + CHAIN_HIT=8 == 15): got %d", out_flags);
    CHECK(strcmp(out_str, "WQYZ") == 0, "C3 MOVEA round-trip == 'WQYZ': got '%s'", out_str);

    ibmi_job_free(&job);
}

/* =========================================================================
 * C4: Forward call to local dcl-proc without dcl-pr + /COPY LIB/FILE,MBR (.txt)
 * ========================================================================= */
static void test_c4_forward_proc_and_copy(void)
{
    char tmp[] = "/tmp/rpgfix_c4_XXXXXX";
    char lib_dir[PATH_MAX], cpy_dir[PATH_MAX], hdr_path[PATH_MAX], src_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    int32_t out_n = 0;
    IbmiCallArg args[1];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp C4");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    snprintf(cpy_dir, sizeof(cpy_dir), "%s/QCPYSRC", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0 && mkdir(cpy_dir, 0755) == 0, "mkdir C4");
    snprintf(hdr_path, sizeof(hdr_path), "%s/QCPYSRC/HDR1.txt", tmp);
    snprintf(src_path, sizeof(src_path), "%s/SUBCALL1.rpgle", tmp);

    CHECK(write_text(hdr_path,
        "dcl-c STEP_BONUS 7;\n") == 0, "write HDR1.txt");

    CHECK(write_text(src_path,
        "**FREE\n"
        "/copy LIBA/QCPYSRC,HDR1\n"
        "dcl-pi *n;\n"
        "  outVal int(10);\n"
        "end-pi;\n"
        "outVal = CalcStep(10);\n"
        "*inlr = *on;\n"
        "return;\n"
        "\n"
        "dcl-proc CalcStep;\n"
        "  dcl-pi *n int(10);\n"
        "    x int(10) const;\n"
        "  end-pi;\n"
        "  return x * 3 + STEP_BONUS;\n"
        "end-proc;\n") == 0, "write SUBCALL1.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib C4: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/SUBCALL1) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile SUBCALL1: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    args[0].ptr = &out_n; args[0].size = sizeof(out_n); args[0].flags = IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "SUBCALL1", args, 1u, err, sizeof(err)) == 0,
          "call SUBCALL1: %s", err);
    CHECK(out_n == 37, "C4 forward local proc + /copy LIB/FILE,MBR (.txt) == 37: got %d", out_n);

    ibmi_job_free(&job);
}

/* =========================================================================
 * C5: CLLE ELSE CMD(IF COND(...) THEN(DO)) + RUNSQL BEGIN...END / FOR...END FOR
 * ========================================================================= */
static void test_c5_clle_else_if_and_runsql_begin(void)
{
    char tmp[] = "/tmp/rpgfix_c5_XXXXXX";
    char lib_dir[PATH_MAX], cl_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    size_t stmts = 0u;
    char in_code[4], out_lbl[8];
    IbmiCallArg args[2];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp C5");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB C5");
    snprintf(cl_path, sizeof(cl_path), "%s/IFELSECL.clle", tmp);

    CHECK(write_text(cl_path,
        "PGM PARM(&INCODE &OUTLBL)\n"
        "  DCL VAR(&INCODE) TYPE(*CHAR) LEN(1)\n"
        "  DCL VAR(&OUTLBL) TYPE(*CHAR) LEN(4)\n"
        "  IF COND(&INCODE *EQ 'A') THEN(DO)\n"
        "    CHGVAR VAR(&OUTLBL) VALUE('BR_A')\n"
        "  ENDDO\n"
        "  ELSE CMD(IF COND(&INCODE *EQ 'B') THEN(DO))\n"
        "    CHGVAR VAR(&OUTLBL) VALUE('BR_B')\n"
        "  ENDDO\n"
        "  ELSE CMD(DO)\n"
        "    CHGVAR VAR(&OUTLBL) VALUE('BR_Z')\n"
        "  ENDDO\n"
        "ENDPGM\n") == 0, "write IFELSECL.clle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib C5: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDCL PGM(TSTLIB/IFELSECL) SRCSTMF('%s')", cl_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile IFELSECL: %s", res.diag_count ? res.diags[0].text : res.summary);
    }

    /* Test all 3 branches: A, B, C */
    {
        const char inputs[3] = { 'A', 'B', 'C' };
        const char *expect[3] = { "BR_A", "BR_B", "BR_Z" };
        int bi;
        for (bi = 0; bi < 3; bi++) {
            in_code[0] = inputs[bi]; in_code[1] = '\0';
            memset(out_lbl, ' ', sizeof(out_lbl)); out_lbl[4] = '\0';
            args[0].ptr = in_code; args[0].size = 1u; args[0].flags = IBMI_ARG_IN;
            args[1].ptr = out_lbl; args[1].size = 4u; args[1].flags = IBMI_ARG_OUT;
            CHECK(ibmi_job_call_native(&job, "TSTLIB", "IFELSECL", args, 2u, err, sizeof(err)) == 0,
                  "call IFELSECL(%c): %s", inputs[bi], err);
            out_lbl[4] = '\0';
            CHECK(strcmp(out_lbl, expect[bi]) == 0,
                  "C5 CLLE ELSE CMD(IF) input=%c: got '%s' (exp '%s')",
                  inputs[bi], out_lbl, expect[bi]);
        }
    }

    /* RUNSQL compound BEGIN ... END + FOR R AS C1 CURSOR FOR SELECT ... DO ... END FOR */
    CHECK(ibmi_sql_exec_script(lib_dir,
        "CREATE TABLE SRCTBL (ID INT, AMT DEC(7,2));\n"
        "CREATE TABLE DSTTBL (ID INT, AMT DEC(7,2));\n"
        "INSERT INTO SRCTBL (ID, AMT) VALUES (1, 10.50), (2, 20.25), (3, 5.00);\n",
        &stmts, err, sizeof(err)) == 0, "seed C5 SQL tables: %s", err);

    {
        const char *runsql_cmd =
            "RUNSQL SQL('BEGIN "
            "FOR R AS C1 CURSOR FOR SELECT ID, AMT FROM SRCTBL WHERE ID >= 2 DO "
            "INSERT INTO DSTTBL (ID, AMT) VALUES (R.ID, R.AMT); "
            "END FOR; "
            "UPDATE DSTTBL SET AMT = 99.00 WHERE ID = 3; "
            "END') COMMIT(*NONE)";
        CHECK(compile_rpg(&job, tmp, runsql_cmd, &res) == 0,
              "C5 RUNSQL BEGIN..FOR..END: %s",
              res.diag_count ? res.diags[0].text : res.summary);
    }

    /* Verify DSTTBL has rows (2, 20.25) and (3, 99.00) */
    {
        char dst_path[PATH_MAX + 16];
        IbmiStore *st = NULL;
        uint8_t rec[32];
        int64_t id = 0, amt = 0;
        size_t rows = 0u;
        snprintf(dst_path, sizeof(dst_path), "%s/DSTTBL", lib_dir);
        CHECK(ibmi_store_open(dst_path, IBMI_STORE_INPUT, &st, err, sizeof(err)) == IBMI_STORE_OK,
              "open DSTTBL: %s", err);
        if (st != NULL) {
            const IbmiStoreLayout *lay = ibmi_store_layout(st);
            CHECK(ibmi_store_rewind(st) == IBMI_STORE_OK, "rewind DSTTBL");
            while (ibmi_store_read(st, rec, sizeof(rec), NULL) == IBMI_STORE_OK) {
                (void)ibmi_sql_decode_store_field_num(rec, lay->record_length, &lay->fields[0], &id);
                (void)ibmi_sql_decode_store_field_num(rec, lay->record_length, &lay->fields[1], &amt);
                if (rows == 0u) CHECK(id == 2 && amt == 2025, "C5 DSTTBL row 0: id=%lld amt=%lld", (long long)id, (long long)amt);
                if (rows == 1u) CHECK(id == 3 && amt == 9900, "C5 DSTTBL row 1: id=%lld amt=%lld", (long long)id, (long long)amt);
                rows++;
            }
            CHECK(rows == 2u, "C5 DSTTBL row count == 2: got %zu", rows);
            ibmi_store_close(st);
        }
    }

    ibmi_job_free(&job);
}

/* =========================================================================
 * D1: 200-column IbmiStore + synthetic V7R5 SAVF (0x10 sig & 0x00030148 ds)
 *     + partial SAVF restore resilience (rep.skipped & warnings)
 * ========================================================================= */
static uint8_t *build_synthetic_v7r5_savf(int include_bad_pf, size_t *phys_size_out)
{
    /* Logical SAVF layout (512-byte sectors):
     *   0x0000: SAVF header (first_item = 0x200)
     *   0x0200: QSRDSSPC.1 item (type 0x1934, length = 0x3000 = 24 sectors)
     *   0x3200: Dataspace item for V75PF (type 0x0B90, length = 0x3000 = 24 sectors)
     * Total logical = 0x6200 (49 sectors) -> physical = 49 * 528 bytes
     */
    const size_t n_sectors = 49u;
    const size_t log_size = n_sectors * 512u;
    const size_t phys_size = n_sectors * 528u;
    uint8_t *log = calloc(1u, log_size);
    uint8_t *phys = calloc(1u, phys_size);
    uint8_t *qsr, *fd, *fh, *fp, *ds;
    size_t i;

    if (log == NULL || phys == NULL) {
        free(log); free(phys); return NULL;
    }

    /* Header: first_item = 0x200 */
    put_be32(log + 0x34u, 0x200u);

    /* Item 1: QSRDSSPC.1 at 0x200, length 0x3000 (24 sectors -> length32=23, total=24) */
    qsr = log + 0x200u;
    memset(qsr, 0xFF, 4u);
    put_ebcdic_pad(qsr + 4u, 10u, "QSRDSSPC.1");
    put_be16(qsr + 0x22u, 0x19DBu);
    put_be32(qsr + 0x48u, 23u);
    put_be32(qsr + 0xCCu, 24u);
    /* QSRDSSPC header: entry count at +0x202A, entries at +0x2070 (stride 0x97) */
    put_be32(qsr + 0x202Au, include_bad_pf ? 2u : 1u);

    /* Entry 0: V75PF at descriptor offset d0=0x300 .. d1=0x800 (relative to qsr + 0x2000) */
    put_ebcdic_pad(qsr + 0x2070u, 30u, "V75PF");
    put_be16(qsr + 0x2070u + 0x1Eu, 0x1901u);
    put_be32(qsr + 0x2070u + 0x47u, 0x300u);
    put_be32(qsr + 0x2070u + 0x4Bu, 0x800u);

    fd = qsr + 0x2000u + 0x300u;
    fd[0x1Cu] = 0xFFu;
    fd[0x1Du] = 0x9Cu;
    fd[0x1Eu] = 0x3Fu;
    fd[0x1Fu] = 0x10u; /* V7R5 signature byte 0x10 (previously only 0x40 accepted) */
    fd[0x40u] = 0xC0u; /* PF */
    fd[0x47u] = 1u;    /* 1 format */
    put_be32(fd + 0x10u, 0x3A0u); /* fmt_sec */

    fh = fd + 0x3A0u + 0x60u;
    put_be16(fh + 2u, 8u); /* record_length = 8 (CHAR(4) + PACKED(7,2) = 4 + 4) */
    put_ebcdic_pad(fh + 4u, 10u, "V75R");
    put_be16(fh + 0x4Du, 2u); /* 2 fields */
    fp = fh + 0x4Fu;
    /* Field 0: CODE CHAR(4) at offset 0 (MI type 0x0004) */
    put_be16(fp + 0u, 0x24u);
    put_ebcdic_pad(fp + 2u, 10u, "CODE");
    put_be16(fp + 0x16u, 0x0004u);
    put_be16(fp + 0x19u, 0u);
    put_be16(fp + 0x1Bu, 0u);
    put_be16(fp + 0x1Du, 4u);
    fp += 0x24u;
    /* Field 1: AMT PACKED(7,2) at offset 4 (4 bytes, MI type 0x0003) */
    put_be16(fp + 0u, 0x24u);
    put_ebcdic_pad(fp + 2u, 10u, "AMT");
    put_be16(fp + 0x16u, 0x0003u);
    put_be16(fp + 0x19u, 4u);
    put_be16(fp + 0x1Bu, 4u);
    put_be16(fp + 0x1Du, 4u);
    put_be16(fp + 0x1Fu, 7u);
    put_be16(fp + 0x21u, 2u);

    if (include_bad_pf) {
        /* Entry 1: BADPF with valid V7R5 header bytes so collect_savf_db_entries picks it up,
         * but invalid record_length=0 so restore_one_pf fails -> exercises non-fatal skip! */
        uint8_t *e1 = qsr + 0x2070u + 0x97u;
        uint8_t *fd1 = qsr + 0x2000u + 0x800u;
        put_ebcdic_pad(e1, 30u, "BADPF");
        put_be16(e1 + 0x1Eu, 0x1901u);
        put_be32(e1 + 0x47u, 0x800u);
        put_be32(e1 + 0x4Bu, 0xD00u);
        fd1[0x1Cu] = 0xFFu; fd1[0x1Du] = 0x9Cu; fd1[0x1Eu] = 0x3Fu; fd1[0x1Fu] = 0x10u;
        fd1[0x40u] = 0xC0u; fd1[0x47u] = 1u;
        put_be32(fd1 + 0x10u, 0x3A0u);
        put_be16(fd1 + 0x3A0u + 0x60u + 2u, 0u); /* invalid rlen=0 */
        put_ebcdic_pad(fd1 + 0x3A0u + 0x60u + 4u, 10u, "BADR");
    }

    /* Item 2: Dataspace for V75PF at 0x3200, length 0x3000 (24 sectors) */
    ds = log + 0x3200u;
    memset(ds, 0xFF, 4u);
    put_ebcdic_pad(ds + 4u, 10u, "V75DS");
    put_be16(ds + 0x22u, 0x0B90u);
    put_be32(ds + 0x48u, 23u);
    put_be32(ds + 0xCCu, 24u);
    put_ebcdic_pad(ds + 0x1024u, 10u, "V75PF");
    put_be32(ds + 0x112Cu, 1u); /* alloc_slots = 1 */
    put_be32(ds + 0x1134u, 1u); /* hw_rrn = 1 */
    put_be32(ds + 0x113Cu, 0u); /* del_count = 0 */
    put_be32(ds + 0x117Cu, 9u); /* slot_stride = 1 flag + 8 bytes = 9 */
    put_be32(ds + 0x127Cu, 8u); /* int_row_len = 8 */
    put_be16(ds + 0x1400u, 2u); /* ds_nfld = 2 */
    /* Internal field 0: CODE CHAR(4) at ioff=1 */
    put_be16(ds + 0x1420u + 0u, 0x0004u);
    put_be32(ds + 0x1420u + 4u, 1u);
    /* Internal field 1: AMT PACKED(7,2) at ioff=5 */
    put_be16(ds + 0x1440u + 0u, 0x0003u);
    put_be32(ds + 0x1440u + 4u, 5u);
    /* V7R5 data page header signature 0x00030148 (previously only 0x00030008 accepted) */
    put_be32(ds + 0x2000u, 0x00030148u);
    put_be32(ds + 0x2018u, 9u);
    /* Slot 0: default template */
    ds[0x2020u] = 0x80u;
    put_ebcdic_pad(ds + 0x2021u, 4u, "    ");
    ds[0x2025u] = 0x00u; ds[0x2026u] = 0x00u; ds[0x2027u] = 0x00u; ds[0x2028u] = 0x0Fu;
    /* Slot 1: row 1 ("V7R5", 123.45 -> 00 01 23 45 -> 00 12 34 5F) */
    ds[0x2029u] = 0x80u;
    put_ebcdic_pad(ds + 0x202Au, 4u, "V7R5");
    ds[0x202Eu] = 0x00u; ds[0x202Fu] = 0x12u; ds[0x2030u] = 0x34u; ds[0x2031u] = 0x5Fu;

    for (i = 0u; i < n_sectors; i++) {
        memcpy(phys + i * 528u, log + i * 512u, 512u);
    }
    free(log);
    *phys_size_out = phys_size;
    return phys;
}

static void test_d1_wide_table_and_v7r5_savf(void)
{
    char tmp[] = "/tmp/rpgfix_d1_XXXXXX";
    char store_dir[PATH_MAX], savf_path[PATH_MAX], rst_dir[PATH_MAX], err[512];
    IbmiStoreLayout *lay = NULL;
    IbmiStore *st = NULL;
    uint8_t *rec = NULL, *got = NULL;
    size_t i;

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp D1");
    snprintf(store_dir, sizeof(store_dir), "%s/WIDETBL", tmp);

    /* 1. 200-column IbmiStore table round-trip */
    lay = (IbmiStoreLayout *)calloc(1u, sizeof(*lay));
    CHECK(lay != NULL, "alloc 200-col layout");
    if (lay != NULL) {
        uint32_t off = 0u;
        snprintf(lay->name, sizeof(lay->name), "WIDETBL");
        snprintf(lay->format, sizeof(lay->format), "WIDER");
        snprintf(lay->provenance, sizeof(lay->provenance), "dds-derived-provisional");
        memset(lay->dds_sha256, '0', 64u);
        lay->dds_sha256[64] = '\0';
        lay->field_count = 200u;
        for (i = 0u; i < 200u; i++) {
            IbmiStoreField *f = &lay->fields[i];
            snprintf(f->name, sizeof(f->name), "F%03zu", i + 1u);
            f->offset = off;
            if (i == 0u || (i % 3u) == 0u) {
                f->type = IBMI_FIELD_CHAR;
                f->length = 8u;
            } else if ((i % 3u) == 1u) {
                f->type = IBMI_FIELD_PACKED;
                f->digits = 7u; f->decimals = 2u; f->length = 4u;
            } else {
                f->type = IBMI_FIELD_ZONED;
                f->digits = 5u; f->decimals = 0u; f->length = 5u;
            }
            off += f->length;
        }
        lay->record_length = off;
        lay->key_count = 1u;
        lay->keys[0].field_index = 0u;

        CHECK(ibmi_store_create(lay, store_dir, err, sizeof(err)) == 0,
              "create 200-col WIDETBL: %s", err);
        CHECK(ibmi_store_open(store_dir, IBMI_STORE_UPDATE, &st, err, sizeof(err)) == IBMI_STORE_OK,
              "open 200-col WIDETBL: %s", err);
        rec = calloc(1u, lay->record_length);
        got = calloc(1u, lay->record_length);
        if (st != NULL && rec != NULL && got != NULL) {
            const char *keys[3] = { "KEY00001", "KEY00002", "KEY00003" };
            int r;
            for (r = 0; r < 3; r++) {
                memset(rec, 0x40, lay->record_length);
                for (i = 0u; i < 200u; i++) {
                    if (lay->fields[i].type == IBMI_FIELD_CHAR) {
                        char sval[16];
                        if (i == 0u) snprintf(sval, sizeof(sval), "%s", keys[r]);
                        else snprintf(sval, sizeof(sval), "R%dC%03zu", r + 1, i + 1u);
                        (void)ibmi_sql_encode_store_field_str(sval, strlen(sval), rec, lay->record_length, &lay->fields[i]);
                    } else {
                        (void)ibmi_sql_encode_store_field_num((int64_t)((r + 1) * 1000 + (int)i), rec, lay->record_length, &lay->fields[i]);
                    }
                }
                CHECK(ibmi_store_write(st, rec, lay->record_length, NULL) == IBMI_STORE_OK, "write wide row %d", r);
            }
            ibmi_store_close(st);
            st = NULL;

            /* Re-open and CHAIN key #2, verify fields #1, #129, #200 */
            CHECK(ibmi_store_open(store_dir, IBMI_STORE_INPUT, &st, err, sizeof(err)) == IBMI_STORE_OK,
                  "reopen 200-col WIDETBL: %s", err);
            if (st != NULL) {
                uint8_t kbuf[8];
                char f1[16], f129[16];
                int64_t f200 = 0;
                put_ebcdic_pad(kbuf, sizeof(kbuf), "KEY00002");
                CHECK(ibmi_store_chain(st, kbuf, sizeof(kbuf), got, lay->record_length, NULL) == IBMI_STORE_OK,
                      "CHAIN KEY00002 in 200-col table");
                (void)ibmi_sql_decode_store_field_str(got, lay->record_length, &lay->fields[0], f1, sizeof(f1));
                (void)ibmi_sql_decode_store_field_str(got, lay->record_length, &lay->fields[129], f129, sizeof(f129));
                (void)ibmi_sql_decode_store_field_num(got, lay->record_length, &lay->fields[199], &f200);
                CHECK(strcmp(f1, "KEY00002") == 0, "D1 field #1 == KEY00002: got '%s'", f1);
                CHECK(strcmp(f129, "R2C130") == 0, "D1 field #130 == R2C130: got '%s'", f129);
                CHECK(f200 == 2199, "D1 field #200 == 2199: got %lld", (long long)f200);
                ibmi_store_close(st);
            }
        }
        free(rec);
        free(got);
        free(lay);
    }

    /* 2. Synthetic V7R5 SAVF (sig 0x10, dataspace 0x00030148) + partial restore skip */
    {
        size_t phys_size = 0u;
        uint8_t *phys = build_synthetic_v7r5_savf(1, &phys_size);
        IbmiSavf savf;
        IbmiSavfDbFile *db = calloc(1u, sizeof(*db));
        CHECK(phys != NULL && db != NULL, "build synthetic V7R5 SAVF");
        if (phys != NULL && db != NULL) {
            CHECK(ibmi_savf_parse(phys, phys_size, &savf, err, sizeof(err)) == 0,
                  "ibmi_savf_parse V7R5: %s", err);
            CHECK(ibmi_savf_parse_db_file(&savf, "V75PF", db, err, sizeof(err)) == 0,
                  "ibmi_savf_parse_db_file V75PF: %s", err);
            CHECK(db->layout.field_count == 2u && db->record_count == 1u,
                  "D1 V7R5 V75PF fields=%zu rows=%zu", db->layout.field_count, db->record_count);
            if (db->records != NULL && db->record_count == 1u) {
                char code[16];
                int64_t amt = 0;
                (void)ibmi_sql_decode_store_field_str(db->records, db->layout.record_length,
                                                      &db->layout.fields[0], code, sizeof(code));
                (void)ibmi_sql_decode_store_field_num(db->records, db->layout.record_length,
                                                      &db->layout.fields[1], &amt);
                CHECK(strcmp(code, "V7R5") == 0 && amt == 12345,
                      "D1 V7R5 row decoded: code='%s' amt=%lld", code, (long long)amt);
            }
            ibmi_savf_db_file_free(db);
            ibmi_savf_free(&savf);

            /* Write to file and test non-fatal partial ibmi_lib_restore_savf */
            snprintf(savf_path, sizeof(savf_path), "%s/V75MIX.savf", tmp);
            snprintf(rst_dir, sizeof(rst_dir), "%s/RSTLIB", tmp);
            {
                FILE *f = fopen(savf_path, "wb");
                CHECK(f != NULL && fwrite(phys, 1, phys_size, f) == phys_size && fclose(f) == 0,
                      "write V75MIX.savf");
            }
            {
                IbmiRestoreReport rep;
                memset(&rep, 0, sizeof(rep));
                CHECK(ibmi_lib_restore_savf(savf_path, rst_dir, &rep, err, sizeof(err)) == 0,
                      "partial SAVF restore succeeds: %s", err);
                CHECK(rep.pfs == 1u && rep.total_rows == 1u && rep.skipped == 1u && rep.warning_count == 1u,
                      "D1 partial restore: pfs=%zu rows=%" PRIu64 " skipped=%zu warns=%zu",
                      rep.pfs, rep.total_rows, rep.skipped, rep.warning_count);
            }
        }
        free(db);
        free(phys);
    }
}

/* =========================================================================
 * D3: ibmilib call CLI + large >128B PEP args (4096 bytes) & layout API
 * ========================================================================= */
static void test_d3_ibmilib_call_and_large_pep_args(void)
{
    char tmp[] = "/tmp/rpgfix_d3_XXXXXX";
    char lib_dir[PATH_MAX], src_path[PATH_MAX], out_file[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp D3");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB D3");
    snprintf(src_path, sizeof(src_path), "%s/PGMA.rpgle", tmp);
    snprintf(out_file, sizeof(out_file), "%s/call_out.txt", tmp);

    CHECK(write_text(src_path,
        "**FREE\n"
        "dcl-pi *n;\n"
        "  msg char(4);\n"
        "end-pi;\n"
        "if msg = 'PING';\n"
        "  msg = 'PONG';\n"
        "endif;\n"
        "*inlr = *on;\n") == 0, "write PGMA.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib D3: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/PGMA) SRCSTMF('%s')", src_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile PGMA: %s", res.diag_count ? res.diags[0].text : res.summary);
    }
    ibmi_job_free(&job);

    /* Invoke via `ibmilib call --lib TSTLIB=<dir> TSTLIB/PGMA --arg str:PING --print-args` */
    {
        char cmd[PATH_MAX * 3];
        FILE *f;
        char line[128];
        int rc;
        snprintf(cmd, sizeof(cmd),
                 "\"%s\" call --lib \"TSTLIB=%s\" TSTLIB/PGMA --arg str:PING --print-args > \"%s\"",
                 g_ibmilib_path, lib_dir, out_file);
        rc = system(cmd);
        CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 0, "ibmilib call exited 0 (status=%d)", rc);
        line[0] = '\0';
        f = fopen(out_file, "rb");
        if (f != NULL) {
            if (fgets(line, sizeof(line), f) == NULL) line[0] = '\0';
            fclose(f);
        }
        /* 'PONG' in ASCII hex = 504f4e47 */
        CHECK(strncmp(line, "arg[0]=504f4e47", 15) == 0,
              "D3 ibmilib call --print-args output: got '%s'", line);
    }

    /* Verify ibmi_setup_set_pep_args accepts 4,096-byte argument (> 128B old cap) */
    {
        static const char minimal_setup[] =
            "{\"schema_version\":\"1.1\",\"kind\":\"ibmi-image-setup\","
            "\"program\":\"TEST\",\"object_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\","
            "\"engine\":{\"commit\":\"t\",\"exporter\":\"t\",\"exporter_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"},"
            "\"memory\":{\"size\":4194304,\"runtime_regions\":["
            "{\"address\":\"0x00100000\",\"label\":\"toc\",\"length\":4096},"
            "{\"address\":\"0x00110000\",\"label\":\"activation-descriptor\",\"length\":4096},"
            "{\"address\":\"0x00120000\",\"label\":\"init-descriptor-table\",\"length\":4096},"
            "{\"address\":\"0x00140000\",\"label\":\"import-descriptors\",\"length\":4096},"
            "{\"address\":\"0x00148000\",\"label\":\"data-pool\",\"length\":16384},"
            "{\"address\":\"0x00150000\",\"label\":\"import-stubs\",\"length\":4096}],"
            "\"pep_argument\":{\"address\":\"0x00200000\",\"length\":1024,\"register\":3,\"parameter_count\":0,\"parameters\":[]},"
            "\"init_space\":{\"address\":\"0x00220000\",\"length\":4096}},"
            "\"runtime_layout\":{\"mem_size\":\"0x00400000\",\"toc_base\":\"0x00100000\","
            "\"descriptor_base\":\"0x00110000\",\"fd_table_base\":\"0x00120000\","
            "\"descriptor_pool_base\":\"0x00140000\",\"data_pool_base\":\"0x00148000\","
            "\"stub_base\":\"0x00150000\",\"stack_base\":\"0x00180000\",\"local_base\":\"0x00190000\",\"local_stack_size\":65536},"
            "\"initial_state\":{\"gpr\":[{\"reg\":1,\"value\":\"0x00188000\"},{\"reg\":2,\"value\":\"0x00100000\"}],"
            "\"lr\":\"0xfffffff0\",\"ctr\":\"0x0\",\"cr_unknown\":[],\"cr_so_unknown\":[],\"xer_unknown\":[],\"xer_unmodelled_bits\":[],"
            "\"stack_save\":{\"register\":1,\"offset\":32,\"value\":\"0x00100000\"}},"
            "\"unknown_policy\":{\"object_unmapped_header\":true,\"static_page\":true,\"stacks\":true,\"pep_argument\":false},"
            "\"activation\":{\"static_address\":\"0x00010000\",\"static_size\":4096,"
            "\"known_static_writes\":[],\"init_unknown\":[],\"init_resolved\":[],\"init_space_pointers\":[],\"static_initialized\":false},"
            "\"startup_flags\":{\"source\":\"t\",\"flags\":[]},"
            "\"system_constants\":{\"source\":\"none\",\"constants\":[]}}";
        IbmiSetup *setup = NULL;
        uint8_t *big = malloc(4096u);
        const uint8_t *ptrs[1];
        size_t lens[1] = { 4096u };
        uint64_t addr = 0;
        size_t out_len = 0;

        CHECK(big != NULL, "alloc 4096B pep arg");
        if (big != NULL) {
            memset(big, 0xAB, 4096u);
            ptrs[0] = big;
            CHECK(ibmi_setup_parse(minimal_setup, sizeof(minimal_setup) - 1u, &setup, err, sizeof(err)) == 0,
                  "parse minimal setup: %s", err);
            if (setup != NULL) {
                CHECK(ibmi_setup_set_pep_args(setup, ptrs, lens, 1u, err, sizeof(err)) == 0,
                      "D3 set 4096-byte PEP arg (>128B): %s", err);
                CHECK(ibmi_setup_pep_arg_layout(setup, 0u, &addr, &out_len) == 0
                      && addr == 0x00200280u && out_len == 4096u,
                      "D3 PEP arg layout addr=0x%llx len=%zu",
                      (unsigned long long)addr, out_len);
                ibmi_setup_free(setup);
            }
            free(big);
        }
    }
    /* Verify ppcrun CLI accepts case-insensitive STR: and @file --pep-arg specs and --print-pep-args */
    {
        char arg_file[PATH_MAX], ppc_out[PATH_MAX], cmd[PATH_MAX * 4];
        FILE *f;
        char buf[256];
        int rc;
        snprintf(arg_file, sizeof(arg_file), "%s/arg0.bin", tmp);
        snprintf(ppc_out, sizeof(ppc_out), "%s/ppc_out.txt", tmp);
        CHECK(write_text(arg_file, "ABCD") == 0, "write @file arg");
        /* Missing --obj/--pgm should reject cleanly after parsing --pep-arg STR:... / @file / --print-pep-args
         * (proving STR: case-insensitivity and @file parsing succeed without arg-syntax error). */
        snprintf(cmd, sizeof(cmd),
                 "\"%s\" --pep-arg STR:HELLO --pep-arg \"@%s\" --print-pep-args > \"%s\" 2>&1",
                 g_ppcrun_path, arg_file, ppc_out);
        rc = system(cmd);
        buf[0] = '\0';
        f = fopen(ppc_out, "rb");
        if (f != NULL) {
            size_t nr = fread(buf, 1, sizeof(buf) - 1u, f);
            buf[nr] = '\0';
            fclose(f);
        }
        CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) != 0 && strstr(buf, "--pep-arg") == NULL,
              "D3 ppcrun accepted STR: & @file & --print-pep-args syntax: '%s'", buf);

        /* When external PUB400 corpus is mounted, also verify ppcrun --obj + --lib + --print-pep-args E2E */
        {
            const char *corpus = getenv("IBMI_CORPUS_DIR");
            if (corpus != NULL && corpus[0] != '\0') {
                char obj_p[PATH_MAX], savf_p[PATH_MAX];
                struct stat st1, st2;
                snprintf(obj_p, sizeof(obj_p), "%s/objects/mcontobi/ADDNUM.obj", corpus);
                snprintf(savf_p, sizeof(savf_p), "%s/objects/mcontobi/ROBKRAUDY2_ADDNUM.savf", corpus);
                if (stat(obj_p, &st1) == 0 && stat(savf_p, &st2) == 0) {
                    snprintf(cmd, sizeof(cmd),
                             "\"%s\" --obj \"%s\" --lib \"MCONTOBI=%s\" --entry PEP "
                             "--pep-arg 0000100f --pep-arg 0000200f --pep-arg 0000000f "
                             "--print-pep-args > \"%s\" 2>&1",
                             g_ppcrun_path, obj_p, savf_p, ppc_out);
                    rc = system(cmd);
                    buf[0] = '\0';
                    f = fopen(ppc_out, "rb");
                    if (f != NULL) {
                        size_t nr = fread(buf, 1, sizeof(buf) - 1u, f);
                        buf[nr] = '\0';
                        fclose(f);
                    }
                    CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 0
                          && strstr(buf, "pep_arg[0]=0000100f") != NULL,
                          "D3 ppcrun --obj + --lib auto-no-recording + --print-pep-args: '%s'", buf);
                }
            }
        }
    }
}

/* =========================================================================
 * B1-extra: LIKEDS(TmplDS) (TEMPLATE + QUALIFIED) on DCL-PI *N (2 distinct
 *           params -> zero aliasing) AND CTL-OPT MAIN(DoMain) (zero overflow)
 * ========================================================================= */
static void test_b1_likeds_template_params(void)
{
    char tmp[] = "/tmp/rpgfix_b1t_XXXXXX";
    char lib_dir[PATH_MAX], src1[PATH_MAX], src2[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    uint8_t buf1[16], buf2[16];
    IbmiCallArg args[2];

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp B1T");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB B1T");
    snprintf(src1, sizeof(src1), "%s/LKDPI.rpgle", tmp);
    snprintf(src2, sizeof(src2), "%s/LKDMAIN.rpgle", tmp);

    /* 1. DCL-PI *N with TWO LIKEDS(TmplDS) parameters (TEMPLATE + QUALIFIED) */
    CHECK(write_text(src1,
        "**FREE\n"
        "dcl-ds TmplDS qualified template;\n"
        "  tag char(6);\n"
        "  val int(10);\n"
        "end-ds;\n"
        "dcl-pi *n;\n"
        "  p1 likeds(TmplDS);\n"
        "  p2 likeds(TmplDS);\n"
        "end-pi;\n"
        "p2.tag = p1.tag;\n"
        "p2.val = p1.val + 100;\n"
        "p1.tag = 'SRC_OK';\n"
        "p1.val = p1.val + 1;\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write LKDPI.rpgle");

    /* 2. CTL-OPT MAIN(DoMain) with LIKEDS(TmplDS) parameter (10 bytes > 1 byte -> ASan catches overflow!) */
    CHECK(write_text(src2,
        "**FREE\n"
        "ctl-opt main(DoMain);\n"
        "dcl-ds TmplDS qualified template;\n"
        "  tag char(6);\n"
        "  val int(10);\n"
        "end-ds;\n"
        "dcl-proc DoMain;\n"
        "  dcl-pi *n;\n"
        "    p likeds(TmplDS);\n"
        "  end-pi;\n"
        "  p.tag = 'MAINOK';\n"
        "  p.val = p.val * 2 + 5;\n"
        "end-proc;\n") == 0, "write LKDMAIN.rpgle");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib B1T: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");

    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/LKDPI) SRCSTMF('%s')", src1);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile LKDPI (DCL-PI *N LIKEDS TEMPLATE): %s",
              res.diag_count ? res.diags[0].text : res.summary);

        snprintf(cmd, sizeof(cmd), "CRTBNDRPG PGM(TSTLIB/LKDMAIN) SRCSTMF('%s')", src2);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "compile LKDMAIN (CTL-OPT MAIN LIKEDS TEMPLATE): %s",
              res.diag_count ? res.diags[0].text : res.summary);
    }

    /* Call LKDPI: verify p1 and p2 are independent (no aliasing!) */
    memset(buf1, 0x40, 10u);
    memset(buf2, 0x40, 10u);
    ibmi_rt_ds_set_char(buf1, 10u, 0u, 6u, "ALPHA ");
    ibmi_rt_ds_set_int(buf1, 10u, 6u, 4u, 7);
    args[0].ptr = buf1; args[0].size = 10u; args[0].flags = IBMI_ARG_IN | IBMI_ARG_OUT;
    args[1].ptr = buf2; args[1].size = 10u; args[1].flags = IBMI_ARG_IN | IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "LKDPI", args, 2u, err, sizeof(err)) == 0,
          "call LKDPI: %s", err);
    {
        char t1[16], t2[16];
        int64_t v1 = 0, v2 = 0;
        ibmi_rt_ds_get_char(buf1, 10u, 0u, 6u, t1, sizeof(t1));
        v1 = ibmi_rt_ds_get_int(buf1, 10u, 6u, 4u, 0);
        ibmi_rt_ds_get_char(buf2, 10u, 0u, 6u, t2, sizeof(t2));
        v2 = ibmi_rt_ds_get_int(buf2, 10u, 6u, 4u, 0);
        CHECK(strcmp(t1, "SRC_OK") == 0 && v1 == 8,
              "B1T LKDPI p1 == ('SRC_OK', 8): got ('%s', %lld)", t1, (long long)v1);
        CHECK(strcmp(t2, "ALPHA") == 0 && v2 == 107,
              "B1T LKDPI p2 == ('ALPHA', 107): got ('%s', %lld)", t2, (long long)v2);
    }

    /* Call LKDMAIN: verify full 10-byte LIKEDS marshaling without stack overflow */
    memset(buf1, 0x40, 10u);
    ibmi_rt_ds_set_char(buf1, 10u, 0u, 6u, "INIT  ");
    ibmi_rt_ds_set_int(buf1, 10u, 6u, 4u, 20);
    args[0].ptr = buf1; args[0].size = 10u; args[0].flags = IBMI_ARG_IN | IBMI_ARG_OUT;
    CHECK(ibmi_job_call_native(&job, "TSTLIB", "LKDMAIN", args, 1u, err, sizeof(err)) == 0,
          "call LKDMAIN: %s", err);
    {
        char t1[16];
        int64_t v1 = 0;
        ibmi_rt_ds_get_char(buf1, 10u, 0u, 6u, t1, sizeof(t1));
        v1 = ibmi_rt_ds_get_int(buf1, 10u, 6u, 4u, 0);
        CHECK(strcmp(t1, "MAINOK") == 0 && v1 == 45,
              "B1T LKDMAIN p == ('MAINOK', 45): got ('%s', %lld)", t1, (long long)v1);
    }

    /* Also smoke-test --ibmic CLI binary directly on LKDPI.rpgle */
    {
        char out_c[PATH_MAX], cmd[PATH_MAX * 3];
        int rc;
        snprintf(out_c, sizeof(out_c), "%s/lkdpi.c", tmp);
        snprintf(cmd, sizeof(cmd),
                 "\"%s\" --emit-c --include-dir \"%s\" -o \"%s\" \"%s\" >/dev/null 2>&1",
                 g_ibmic_path, g_inc_dir, out_c, src1);
        rc = system(cmd);
        CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 0, "ibmic --emit-c LKDPI exited 0");
    }

    ibmi_job_free(&job);
}

/* =========================================================================
 * C2-extra: CRTDSPF col-1 unnumbered and col-6 numbered '-' and '+'
 *           continuations (COLHDG token separation & literal joining)
 * ========================================================================= */
static void test_c2_dspf_continuation(void)
{
    char tmp[] = "/tmp/rpgfix_dspc_XXXXXX";
    char lib_dir[PATH_MAX], dspf_path[PATH_MAX], err[512];
    IbmiJob job;
    IbmiBuildResult res;
    IbmiDspFile *df = NULL;

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp DSPC");
    snprintf(lib_dir, sizeof(lib_dir), "%s/LIB", tmp);
    CHECK(mkdir(lib_dir, 0755) == 0, "mkdir LIB DSPC");
    snprintf(dspf_path, sizeof(dspf_path), "%s/CONTDSPF.dspf", tmp);

    /* Mix col-1 unnumbered 'A' and col-6 numbered '     A', '+' inside quotes,
     * '-' between tokens, and interleaved 'A*' comment inside continuation. */
    CHECK(write_text(dspf_path,
        "A                                      DSPSIZ(24 80 *DS3)\n"
        "A          R FMT1\n"
        "A                                  1  2'Customer+\n"
        "A* interleaved comment inside continuation\n"
        "A                                      Maintenance'\n"
        "     A            FLD1          10A  B  3  2DSPATR(HI -\n"
        "     A                                      UL)\n") == 0,
        "write CONTDSPF.dspf");

    ibmi_job_init(&job);
    {
        char lspec[PATH_MAX + 16];
        snprintf(lspec, sizeof(lspec), "TSTLIB=%s", lib_dir);
        CHECK(ibmi_job_add_lib(&job, lspec, err, sizeof(err)) == 0, "add lib DSPC: %s", err);
    }
    ibmi_job_set_curlib(&job, "TSTLIB");
    {
        char cmd[PATH_MAX + 128];
        snprintf(cmd, sizeof(cmd), "CRTDSPF FILE(TSTLIB/CONTDSPF) SRCSTMF('%s')", dspf_path);
        CHECK(compile_rpg(&job, tmp, cmd, &res) == 0,
              "C2 CRTDSPF continuations: %s",
              res.diag_count ? res.diags[0].text : res.summary);
    }
    df = (IbmiDspFile *)calloc(1u, sizeof(*df));
    CHECK(df != NULL, "alloc IbmiDspFile");
    if (df != NULL) {
        CHECK(ibmi_dsp_parse_file(df, dspf_path, NULL, 0u, err, sizeof(err)) == 0,
              "ibmi_dsp_parse_file CONTDSPF: %s", err);
        {
            int found_lit = 0, found_fld = 0;
            uint16_t fi;
            if (df->format_count == 1u) {
                for (fi = 0u; fi < df->formats[0].field_count; fi++) {
                    const IbmiDspField *f = &df->formats[0].fields[fi];
                    if (f->entry_kind == IBMI_DSP_ENTRY_LITERAL
                            && strcmp(f->text, "CustomerMaintenance") == 0) {
                        found_lit = 1;
                    }
                    if (f->entry_kind == IBMI_DSP_ENTRY_FIELD
                            && strcmp(f->name, "FLD1") == 0) {
                        found_fld = 1;
                    }
                }
            }
            CHECK(found_lit, "C2 DSPF '+' continuation literal == 'CustomerMaintenance'");
            CHECK(found_fld, "C2 DSPF '-' COLHDG field FLD1 parsed cleanly");
        }
        free(df);
    }
    ibmi_job_free(&job);
}

static void test_audit_fixes_regression(void)
{
    char tmp[] = "/tmp/rpgfix_aud_XXXXXX";
    char lib_a[PATH_MAX], lib_b[PATH_MAX], src_p[PATH_MAX];
    char pg_sql[2048], err[512];
    size_t pcnt = 0u;

    CHECK(make_tmp_dir(tmp) != NULL, "mkdtemp audit fixes");
    snprintf(lib_a, sizeof(lib_a), "%s/LIBA", tmp);
    snprintf(lib_b, sizeof(lib_b), "%s/LIBB", tmp);
    (void)mkdir(lib_a, 0755);
    (void)mkdir(lib_b, 0755);

    /* 1. Packed decimal even-digit overflow bound (digits=4 -> max 9999, 10000 overflows) */
    {
        uint8_t pk[3];
        CHECK(ibmi_dec_packed_encode_i64(9999, 4u, pk, sizeof(pk)) == 0,
              "packed(4) 9999 must succeed");
        CHECK(ibmi_dec_packed_encode_i64(10000, 4u, pk, sizeof(pk)) != 0,
              "packed(4) 10000 must fail (overflow)");
        CHECK(ibmi_dec_packed_encode_i64(-10000, 4u, pk, sizeof(pk)) != 0,
              "packed(4) -10000 must fail (overflow)");
    }

    /* 2. PG SQL translator: block _ibmi_* & comma-joined pg_*, positional INSERT col list, CAST TRUNC */
    {
        IbmiStoreLayout lay;
        memset(&lay, 0, sizeof(lay));
        snprintf(lay.name, sizeof(lay.name), "ORDERS");
        lay.field_count = 2u;
        snprintf(lay.fields[0].name, sizeof(lay.fields[0].name), "ID");
        lay.fields[0].type = IBMI_FIELD_PACKED; lay.fields[0].digits = 7u; lay.fields[0].length = 4u;
        snprintf(lay.fields[1].name, sizeof(lay.fields[1].name), "CODE");
        lay.fields[1].type = IBMI_FIELD_CHAR; lay.fields[1].length = 8u;

        CHECK(ibmi_pg_translate_select_sql("SELECT * FROM _ibmi_meta", "APP",
                                           pg_sql, sizeof(pg_sql), &pcnt, err, sizeof(err)) < 0,
              "SELECT from _ibmi_meta must be blocked");
        CHECK(ibmi_pg_translate_dml_sql("UPDATE ORDERS SET CODE='X' FROM OTHER, pg_roles", "APP",
                                        pg_sql, sizeof(pg_sql), &pcnt, err, sizeof(err)) < 0,
              "comma-joined pg_roles in UPDATE FROM must be blocked");
        CHECK(ibmi_pg_translate_dml_sql_ex("INSERT INTO ORDERS VALUES (42, 'OK')", "APP", NULL, &lay,
                                           pg_sql, sizeof(pg_sql), &pcnt, err, sizeof(err)) == 0
                  && strstr(pg_sql, "(\"id\",\"code\")") != NULL,
              "positional INSERT with layout must emit explicit column list: %s", pg_sql);
        CHECK(ibmi_pg_translate_select_sql("SELECT CAST(ID AS DECIMAL(5, 2)) FROM ORDERS", "APP",
                                           pg_sql, sizeof(pg_sql), &pcnt, err, sizeof(err)) == 0
                  && strstr(pg_sql, "TRUNC(CAST(") != NULL,
              "CAST AS DECIMAL must use Db2-truncating TRUNC(): %s", pg_sql);
    }

    /* 3. Confined CL build gating & ADDLIBLE path-traversal check */
    {
        IbmiJob cjob;
        IbmiBuildCtx bctx;
        IbmiBuildResult bres;
        ibmi_job_init(&cjob);
        ibmi_build_ctx_init(&bctx, &cjob);
        bctx.confine_paths = 1;
        bctx.disallow_host_build = 1;
        bctx.src_root = tmp;
        CHECK(ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(LIBA/X) SRCSTMF('x.rpgle')", &bres) != 0,
              "disallow_host_build must reject CRTBNDRPG");
        CHECK(ibmi_build_exec_cl(&bctx, "ADDLIBLE LIB('../evil')", &bres) != 0,
              "confine_paths must reject traversal ADDLIBLE");
        ibmi_job_free(&cjob);
    }

    /* 4. BASED(ptr) runtime access rejected with RNF7499 (while LIKE template still works) */
    {
        IbmiIrModule mod;
        IbmiRpgCompileOpts opts;
        memset(&opts, 0, sizeof(opts));
        opts.src_path = "based_fail.rpgle";
        CHECK(ibmi_rpg_parse(
                  "**free\n"
                  "dcl-s p pointer;\n"
                  "dcl-s bx char(8) based(p);\n"
                  "bx = 'BOOM';\n"
                  "*inlr = *on;\n",
                  &opts, &mod) != 0,
              "runtime access to BASED variable must fail with RNF7499");
        ibmi_ir_module_free(&mod);
    }

    /* 5. E2E RPGLE: %LOOKUP* relational + byte-DS CP037, whole-array compound ops,
     *    *INZSR once-per-activation, *LDA, large LIKEDS (>1200B) return, nested DS spills,
     *    and EXEC SQL SELECT INTO :hostDs :ind compilation! */
    {
        IbmiJob job;
        IbmiBuildResult bres;
        IbmiCallArg args[1];
        char out[128];
        char lib_spec[PATH_MAX + 32];
        snprintf(src_p, sizeof(src_p), "%s/AUD01.pgm.sqlrpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "ctl-opt dftactgrp(*no) actgrp('AUDAG');\n"
            "dcl-pi *n;\n"
            "  pOut char(128);\n"
            "end-pi;\n"
            "dcl-ds bigT qualified template;\n"
            "  head char(8);\n"
            "  pad  char(1200);\n"
            "  tail char(8);\n"
            "end-ds;\n"
            "dcl-ds dsArr qualified;\n"
            "  codes char(4) dim(4);\n"
            "  vals  packed(5:0) dim(4);\n"
            "end-ds;\n"
            "dcl-ds spDs qualified;\n"
            "  a int(10);\n"
            "  b int(10);\n"
            "end-ds;\n"
            "dcl-s nums int(10) dim(4);\n"
            "dcl-s strs char(4) dim(3);\n"
            "dcl-s ldaVal char(12) dtaara(*lda);\n"
            "dcl-s inzCnt int(10) inz(0);\n"
            "dcl-s i1 int(10); dcl-s i2 int(10); dcl-s i3 int(10); dcl-s i4 int(10);\n"
            "dcl-ds gotBig likeds(bigT);\n"
            "dcl-ds sqlRec qualified;\n"
            "  c1 int(10);\n"
            "  c2 char(4);\n"
            "end-ds;\n"
            "dcl-s sqlInd int(5) inz(0);\n"
            "if 1 = 0;\n"
            "  exec sql select 1, 'A' into :sqlRec :sqlInd from sysibm.sysdummy1;\n"
            "endif;\n"
            "dsArr.codes(1) = 'B100'; dsArr.codes(2) = 'D200';\n"
            "dsArr.codes(3) = 'F300'; dsArr.codes(4) = 'H400';\n"
            "dsArr.vals(1) = 10; dsArr.vals(2) = 20; dsArr.vals(3) = 30; dsArr.vals(4) = 40;\n"
            "i1 = %lookuplt('E000' : dsArr.codes);\n"
            "i2 = %lookupgt('D200' : dsArr.codes);\n"
            "i3 = %lookuple(25 : dsArr.vals);\n"
            "i4 = %lookupge(30 : dsArr.vals);\n"
            "nums(1) = 1; nums(2) = 2; nums(3) = 3; nums(4) = 4;\n"
            "nums += 10;\n"
            "nums *= 2;\n"
            "strs(1) = 'A'; strs(2) = 'B'; strs(3) = 'C';\n"
            "strs += '!';\n"
            "ldaVal = 'LDA_WORKS';\n"
            "out ldaVal;\n"
            "ldaVal = '';\n"
            "in ldaVal;\n"
            "gotBig = makeBig();\n"
            "spDs.a = 3; spDs.b = 4;\n"
            "bumpBoth(spDs.a : spDs.b);\n"
            "pOut = %char(inzCnt) + '|' + %char(i1) + %char(i2) + %char(i3) + %char(i4)\n"
            "     + '|' + %char(nums(4)) + '|' + %trim(strs(2))\n"
            "     + '|' + %trim(ldaVal) + '|' + %trim(gotBig.tail)\n"
            "     + '|' + %char(spDs.a) + ',' + %char(spDs.b);\n"
            "return;\n"
            "begsr *inzsr;\n"
            "  inzCnt += 1;\n"
            "endsr;\n"
            "dcl-proc makeBig;\n"
            "  dcl-pi *n likeds(bigT); end-pi;\n"
            "  dcl-ds r likeds(bigT);\n"
            "  r.head = 'HDR1';\n"
            "  r.tail = 'TAIL99';\n"
            "  return r;\n"
            "end-proc;\n"
            "dcl-proc bumpBoth;\n"
            "  dcl-pi *n;\n"
            "    x int(10);\n"
            "    y int(10);\n"
            "  end-pi;\n"
            "  x += 10;\n"
            "  y += 20;\n"
            "end-proc;\n") == 0, "write AUD01.pgm.sqlrpgle");
        ibmi_job_init(&job);
        snprintf(lib_spec, sizeof(lib_spec), "LIBA=%s", lib_a);
        CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add LIBA");
        CHECK(compile_rpg(&job, tmp,
                          "CRTSQLRPGI OBJ(LIBA/AUD01) SRCSTMF('AUD01.pgm.sqlrpgle')",
                          &bres) == 0 && bres.rc == 0,
              "compile AUD01: %s", bres.summary);
        memset(out, ' ', sizeof(out));
        args[0].ptr = out; args[0].size = sizeof(out); args[0].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "LIBA", "AUD01", args, 1u, err, sizeof(err)) == 0,
              "call AUD01 #1: %s", err);
        CHECK(strncmp(out, "1|2323|28|B!|LDA_WORKS|TAIL99|13,24", 35u) == 0,
              "AUD01 #1 output mismatch: '%.64s'", out);
        memset(out, ' ', sizeof(out));
        CHECK(ibmi_job_call_native(&job, "LIBA", "AUD01", args, 1u, err, sizeof(err)) == 0,
              "call AUD01 #2: %s", err);
        CHECK(strncmp(out, "1|2323|28|B!|LDA_WORKS|TAIL99|13,24", 35u) == 0,
              "AUD01 #2 (*INZSR once) mismatch: '%.64s'", out);
        ibmi_job_free(&job);
    }

    /* 6. Cross-library IBMI_MOD_KEY isolation (same program name in LIBA vs LIBB) + unhandled div0 */
    {
        IbmiJob job;
        IbmiBuildResult bres;
        IbmiCallArg args[1];
        int32_t v1 = 0, v2 = 0;
        char spec_a[PATH_MAX + 32], spec_b[PATH_MAX + 32];
        ibmi_job_init(&job);
        snprintf(spec_a, sizeof(spec_a), "LIBA=%s", lib_a);
        snprintf(spec_b, sizeof(spec_b), "LIBB=%s", lib_b);
        CHECK(ibmi_job_add_lib(&job, spec_a, err, sizeof(err)) == 0
                  && ibmi_job_add_lib(&job, spec_b, err, sizeof(err)) == 0, "add LIBA+LIBB");

        snprintf(src_p, sizeof(src_p), "%s/SAMEPGM.pgm.rpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "ctl-opt dftactgrp(*no) actgrp('SHAREDAG');\n"
            "dcl-pi *n; pCnt int(10); end-pi;\n"
            "dcl-s c int(10) inz(0);\n"
            "c += 1; pCnt = c;\n"
            "return;\n") == 0, "write SAMEPGM A");
        CHECK(compile_rpg(&job, tmp,
                          "CRTBNDRPG PGM(LIBA/SAMEPGM) SRCSTMF('SAMEPGM.pgm.rpgle')",
                          &bres) == 0 && bres.rc == 0, "compile LIBA/SAMEPGM: %s", bres.summary);
        CHECK(write_text(src_p,
            "**free\n"
            "ctl-opt dftactgrp(*no) actgrp('SHAREDAG');\n"
            "dcl-pi *n; pCnt int(10); end-pi;\n"
            "dcl-s c int(10) inz(100);\n"
            "c += 1; pCnt = c;\n"
            "return;\n") == 0, "write SAMEPGM B");
        CHECK(compile_rpg(&job, tmp,
                          "CRTBNDRPG PGM(LIBB/SAMEPGM) SRCSTMF('SAMEPGM.pgm.rpgle')",
                          &bres) == 0 && bres.rc == 0, "compile LIBB/SAMEPGM: %s", bres.summary);

        args[0].ptr = &v1; args[0].size = sizeof(v1); args[0].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "LIBA", "SAMEPGM", args, 1u, err, sizeof(err)) == 0
                  && v1 == 1, "LIBA/SAMEPGM #1 == 1 (got %d)", v1);
        args[0].ptr = &v2;
        CHECK(ibmi_job_call_native(&job, "LIBB", "SAMEPGM", args, 1u, err, sizeof(err)) == 0
                  && v2 == 101, "LIBB/SAMEPGM #1 == 101 (isolated ctx, got %d)", v2);
        args[0].ptr = &v1;
        CHECK(ibmi_job_call_native(&job, "LIBA", "SAMEPGM", args, 1u, err, sizeof(err)) == 0
                  && v1 == 2, "LIBA/SAMEPGM #2 == 2 (got %d)", v1);

        snprintf(src_p, sizeof(src_p), "%s/DIVBOOM.pgm.rpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "dcl-s x int(10) inz(10);\n"
            "dcl-s z int(10) inz(0);\n"
            "x = x / z;\n"
            "*inlr = *on;\n") == 0, "write DIVBOOM");
        CHECK(compile_rpg(&job, tmp,
                          "CRTBNDRPG PGM(LIBA/DIVBOOM) SRCSTMF('DIVBOOM.pgm.rpgle')",
                          &bres) == 0 && bres.rc == 0, "compile DIVBOOM: %s", bres.summary);
        err[0] = '\0';
        CHECK(ibmi_job_call_native(&job, "LIBA", "DIVBOOM", NULL, 0u, err, sizeof(err)) != 0
                  && strstr(err, "0102") != NULL,
              "unhandled divide-by-zero must abort with RNX0102 (got '%s')", err);
        ibmi_job_free(&job);
    }

    /* 7. Non-DS DIM(4) array CALL/EXTPGM ABI + CTL-OPT MAIN(proc) array param */
    {
        IbmiJob job;
        IbmiBuildResult bres;
        IbmiCallArg args[1];
        int32_t out_sum = 0;
        char spec_a[PATH_MAX + 32];
        ibmi_job_init(&job);
        snprintf(spec_a, sizeof(spec_a), "LIBA=%s", lib_a);
        CHECK(ibmi_job_add_lib(&job, spec_a, err, sizeof(err)) == 0, "add LIBA for array CALL");

        snprintf(src_p, sizeof(src_p), "%s/ARRCALLEE.pgm.rpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "ctl-opt main(runArr) dftactgrp(*no);\n"
            "dcl-proc runArr;\n"
            "  dcl-pi *n;\n"
            "    pNums int(10) dim(4);\n"
            "  end-pi;\n"
            "  dcl-s i int(10);\n"
            "  for i = 1 to 4;\n"
            "    pNums(i) += 100;\n"
            "  endfor;\n"
            "end-proc;\n") == 0, "write ARRCALLEE");
        CHECK(compile_rpg(&job, tmp,
                          "CRTBNDRPG PGM(LIBA/ARRCALLEE) SRCSTMF('ARRCALLEE.pgm.rpgle')",
                          &bres) == 0 && bres.rc == 0, "compile ARRCALLEE: %s", bres.summary);

        snprintf(src_p, sizeof(src_p), "%s/ARRCALLER.pgm.rpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "ctl-opt dftactgrp(*no);\n"
            "dcl-pi *n; pSum int(10); end-pi;\n"
            "dcl-pr arrCallee extpgm('ARRCALLEE');\n"
            "  a int(10) dim(4);\n"
            "end-pr;\n"
            "dcl-s v int(10) dim(4);\n"
            "v(1) = 1; v(2) = 2; v(3) = 3; v(4) = 4;\n"
            "arrCallee(v);\n"
            "pSum = v(1) + v(2) + v(3) + v(4);\n"
            "*inlr = *on;\n") == 0, "write ARRCALLER");
        CHECK(compile_rpg(&job, tmp,
                          "CRTBNDRPG PGM(LIBA/ARRCALLER) SRCSTMF('ARRCALLER.pgm.rpgle')",
                          &bres) == 0 && bres.rc == 0, "compile ARRCALLER: %s", bres.summary);

        args[0].ptr = &out_sum; args[0].size = sizeof(out_sum); args[0].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "LIBA", "ARRCALLER", args, 1u, err, sizeof(err)) == 0
                  && out_sum == 410,
              "non-DS array EXTPGM + CTL-OPT MAIN round-trip == 410 (got %d, err='%s')",
              out_sum, err);
        ibmi_job_free(&job);
    }

    /* 8. EVAL(E) + next statement, handled (E) inside MONITOR, subproc array %LOOKUP + CONST DIM,
     *    CP037 %LOOKUP* collation + count==0, large LIKEDS binary passthrough, and CPYSPLF TOFILE
     *    under confine_paths=1 */
    {
        IbmiJob job;
        IbmiBuildCtx bctx;
        IbmiBuildResult bres;
        IbmiCallArg args[4];
        char spec_a[PATH_MAX + 32];
        int32_t o1 = 0, o2 = 0, o3 = 0, o4 = 0;

        ibmi_job_init(&job);
        snprintf(spec_a, sizeof(spec_a), "LIBA=%s", lib_a);
        CHECK(ibmi_job_add_lib(&job, spec_a, err, sizeof(err)) == 0, "add LIBA for carbon fixes");

        /* 8a. EVAL(E) must clear err_raised so next stmt runs, and handled (E) inside MONITOR must NOT jump to ON-ERROR */
        snprintf(src_p, sizeof(src_p), "%s/EVALEOK.pgm.rpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "dcl-pi *n;\n"
            "  pErr int(10);\n"
            "  pAfter int(10);\n"
            "  pMonCaught int(10);\n"
            "  pMonReal int(10);\n"
            "end-pi;\n"
            "dcl-s a int(10) inz(10);\n"
            "dcl-s z int(10) inz(0);\n"
            "dcl-s r int(10) inz(0);\n"
            "eval(e) r = a / z;\n"
            "if %error();\n"
            "  pErr = %status();\n"
            "endif;\n"
            "pAfter = 42;\n"
            "pMonCaught = 0;\n"
            "monitor;\n"
            "  eval(e) r = a / z;\n"
            "  pAfter = 99;\n"
            "on-error;\n"
            "  pMonCaught = 1;\n"
            "endmon;\n"
            "pMonReal = 0;\n"
            "monitor;\n"
            "  r = a / z;\n"
            "on-error 102;\n"
            "  pMonReal = 102;\n"
            "endmon;\n"
            "*inlr = *on;\n") == 0, "write EVALEOK");
        CHECK(compile_rpg(&job, tmp,
                          "CRTBNDRPG PGM(LIBA/EVALEOK) SRCSTMF('EVALEOK.pgm.rpgle')",
                          &bres) == 0 && bres.rc == 0, "compile EVALEOK: %s", bres.summary);
        args[0].ptr = &o1; args[0].size = sizeof(o1); args[0].flags = IBMI_ARG_INOUT;
        args[1].ptr = &o2; args[1].size = sizeof(o2); args[1].flags = IBMI_ARG_INOUT;
        args[2].ptr = &o3; args[2].size = sizeof(o3); args[2].flags = IBMI_ARG_INOUT;
        args[3].ptr = &o4; args[3].size = sizeof(o4); args[3].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "LIBA", "EVALEOK", args, 4u, err, sizeof(err)) == 0
                  && o1 == 102 && o2 == 99 && o3 == 0 && o4 == 102,
              "EVAL(E) + MONITOR semantics (o1=%d o2=%d o3=%d o4=%d err='%s')",
              o1, o2, o3, o4, err);

        /* 8b. Subprocedure numeric array param + %LOOKUP + CONST DIM + CP037 %LOOKUPLT + count=0 + large binary LIKEDS passthrough */
        snprintf(src_p, sizeof(src_p), "%s/SUBARR.pgm.rpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "ctl-opt dftactgrp(*no);\n"
            "dcl-pi *n;\n"
            "  pIdx int(10);\n"
            "  pZero int(10);\n"
            "  pEbcdic int(10);\n"
            "  pBinOk int(10);\n"
            "end-pi;\n"
            "dcl-ds big_t template qualified;\n"
            "  hdr int(10);\n"
            "  pad char(1200);\n"
            "  tail int(10);\n"
            "end-ds;\n"
            "dcl-s nums int(10) dim(4);\n"
            "dcl-s strs char(4) dim(3);\n"
            "dcl-ds res likeds(big_t);\n"
            "nums(1) = 10; nums(2) = 20; nums(3) = 30; nums(4) = 40;\n"
            "pIdx = findInArr(nums : 30);\n"
            "pZero = %lookup(30 : nums : 1 : 0);\n"
            "strs(1) = 'a'; strs(2) = 'A'; strs(3) = '0';\n"
            "pEbcdic = %lookuplt('A' : strs);\n"
            "res = passthruBig();\n"
            "if res.hdr = 77 and res.tail = 88;\n"
            "  pBinOk = 1;\n"
            "else;\n"
            "  pBinOk = 0;\n"
            "endif;\n"
            "*inlr = *on;\n"
            "dcl-proc findInArr;\n"
            "  dcl-pi *n int(10);\n"
            "    pA int(10) dim(4) const;\n"
            "    pNeedle int(10) const;\n"
            "  end-pi;\n"
            "  return %lookup(pNeedle : pA);\n"
            "end-proc;\n"
            "dcl-proc makeBig;\n"
            "  dcl-pi *n likeds(big_t); end-pi;\n"
            "  dcl-ds b likeds(big_t);\n"
            "  clear b;\n"
            "  b.hdr = 77; b.pad = 'BIG'; b.tail = 88;\n"
            "  return b;\n"
            "end-proc;\n"
            "dcl-proc passthruBig;\n"
            "  dcl-pi *n likeds(big_t); end-pi;\n"
            "  return makeBig();\n"
            "end-proc;\n") == 0, "write SUBARR");
        CHECK(compile_rpg(&job, tmp,
                          "CRTBNDRPG PGM(LIBA/SUBARR) SRCSTMF('SUBARR.pgm.rpgle')",
                          &bres) == 0 && bres.rc == 0, "compile SUBARR: %s", bres.summary);
        o1 = o2 = o3 = o4 = -1;
        CHECK(ibmi_job_call_native(&job, "LIBA", "SUBARR", args, 4u, err, sizeof(err)) == 0
                  && o1 == 3 && o2 == 0 && o3 == 1 && o4 == 1,
              "SUBARR (idx=%d zero=%d ebcdic=%d bin=%d err='%s')",
              o1, o2, o3, o4, err);

        /* 8c. /COPY path traversal under confine_paths=1 must be rejected */
        snprintf(src_p, sizeof(src_p), "%s/BADCOPY.pgm.rpgle", tmp);
        CHECK(write_text(src_p,
            "**free\n"
            "/copy QRPGLESRC,../../../../etc/hosts\n"
            "*inlr = *on;\n") == 0, "write BADCOPY");
        ibmi_build_ctx_init(&bctx, &job);
        bctx.src_root = tmp;
        bctx.include_dir = g_inc_dir;
        bctx.cc_path = g_cc_path;
        bctx.confine_paths = 1;
        memset(&bres, 0, sizeof(bres));
        CHECK(ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(LIBA/BADCOPY) SRCSTMF('BADCOPY.pgm.rpgle')",
                                 &bres) != 0,
              "confined /COPY FILE,../ traversal must fail");

        /* 8d. CPYSPLF TOFILE(...) under confine_paths=1 must succeed (not fail with CPF3303) */
        {
            char spool_d[480];
            snprintf(spool_d, sizeof(spool_d), "%.450s/spool_conf", tmp);
            (void)mkdir(spool_d, 0755);
            snprintf(job.spool_dir, sizeof(job.spool_dir), "%s", spool_d);
            {
                IbmiSplfWriter sw;
                ibmi_splf_writer_init(&sw);
                CHECK(ibmi_splf_open(&sw, spool_d, NULL, NULL, "QSYSPRT", "QUSER", "TESTJOB",
                                     NULL, err, sizeof(err)) == 0
                          && ibmi_splf_write_line(&sw, "LINE1", 0u, 1u, 0u, 0u, NULL) == 0
                          && ibmi_splf_close(&sw, NULL, err, sizeof(err)) == 0,
                      "seed splf for CPYSPLF TOFILE: %s", err);
                ibmi_splf_writer_free(&sw);
            }
            ibmi_build_ctx_init(&bctx, &job);
            bctx.src_root = tmp;
            bctx.tostmf_root = spool_d;
            bctx.confine_paths = 1;
            memset(&bres, 0, sizeof(bres));
            CHECK(ibmi_build_exec_cl(&bctx, "CRTPF FILE(LIBA/SPLOUT) RCDLEN(80)", &bres) == 0,
                  "CRTPF SPLOUT: %s", bres.summary);
            memset(&bres, 0, sizeof(bres));
            CHECK(ibmi_build_exec_cl(&bctx, "CPYSPLF FILE(QSYSPRT) TOFILE(LIBA/SPLOUT)", &bres) == 0,
                  "CPYSPLF TOFILE under confine_paths=1 must succeed: %s", bres.summary);
        }

        /* 8e. ibmilib diff must FAIL (non-zero) when target is missing on both sides */
        if (g_ibmilib_path != NULL && g_ppcrun_path != NULL) {
            char cmd[PATH_MAX * 2 + 256];
            int drc;
            snprintf(cmd, sizeof(cmd),
                     "\"%s\" diff --ppcrun \"%s\" --lib LIBA=\"%s\" LIBA/NOSUCHPGM >/dev/null 2>&1",
                     g_ibmilib_path, g_ppcrun_path, lib_a);
            drc = system(cmd);
            CHECK(drc != 0, "ibmilib diff must fail when program missing on both engines");
        }

        ibmi_job_free(&job);
    }
}

int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            g_inc_dir = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            g_cc_path = argv[++i];
        } else if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            g_ibmic_path = argv[++i];
        } else if (strcmp(argv[i], "--ibmilib") == 0 && i + 1 < argc) {
            g_ibmilib_path = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            g_ppcrun_path = argv[++i];
        }
    }

    test_b1_entry_plist_ds();
    test_b1_likeds_template_params();
    test_b2_ds_from_to_dim();
    test_b3_ds_shared_file_fields();
    test_b4_whole_array_assign();
    test_b5_dspec_str_continuation();
    test_b6_dynamic_call_var();
    test_c1_c2_seu_col7_and_hybrid_free();
    test_c2_dspf_continuation();
    test_c3_fixed_cspec_constructs();
    test_c4_forward_proc_and_copy();
    test_c5_clle_else_if_and_runsql_begin();
    test_d1_wide_table_and_v7r5_savf();
    test_d3_ibmilib_call_and_large_pep_args();
    test_audit_fixes_regression();

    cleanup_all_tmp_dirs();
    printf("rpg_fixes_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
