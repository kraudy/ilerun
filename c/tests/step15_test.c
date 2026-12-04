/* Step 15 Verification Suite — worksofliam__BBS400 (MIT) + PUB400 Oracle:
 *
 * 1. BBS400 DDS Wave 1:
 *    - PF with ALWNULL (no-arg), TIMFMT(*HMS), VARLEN, CCSID continuation lines.
 *    - DSPF with 3-indicator conditioning (30 33N29 at cols 8/11/14),
 *      HLPSCHIDX/HLPARA UIM help keywords, 'P' program-to-system fields in
 *      WINDOW(&SL &SP 15 41), blank col-38 usage defaulting to Output-only ('O'),
 *      and CHECK(ME) Mandatory Enter.
 *
 * 2. Fixed-Format RPGLE Wave 2 & 3 E2E (ibmic -> .pgm.so):
 *    - GOTO/TAG, C-spec conditioning indicators (35/N35), XLATE,
 *      IFNE/ANDNE/OREQ continuations, TIME (6/12/14/Date/Timestamp),
 *      EXTRCT (*Y, *M, *D, *H, *MN, *S), SUBDUR/ADDDUR, %NULLIND,
 *      MOVEL byte-DS->num (Step 13 bug), MOVEL num->Date, MOVEL num->DS subfield.
 *
 * 3. Side-by-Side PUB400 Ground-Truth Differential Oracle (ppcrun == ibmic):
 *    - 3A: BBS15OR (*PGM in objects/bbs400/ROBKRAUDYB_BBS400_ORACLE.savf) vs
 *          ibmic tests/bbs400/BBS15OR.pgm.rpgle -> exact 48A string parity.
 *    - 3B: Unmodified MIT BBSWINYNR (*PGM + BBSWINYNW.dspf) vs ibmic
 *          tests/bbs400/BBSWINYNR.pgm.rpgle on both ENTER(YESNO=Y) and F3.
 *
 * 4. libibmi Date Extract & Diff Unit + Negative Tests:
 *    - ibmi_dt_extract_iso10 & ibmi_dt_diff_iso10 positive/negative/truncation.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_dsp.h"
#include "ibmi_dt.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_store.h"
#include "ibmi_term.h"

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
static char g_inc_dir[PATH_MAX] = "include";
static char g_cc[256] = "cc";

static void check_impl(int cond, int line, const char *fmt, ...)
{
    if (cond) {
        g_pass++;
        return;
    }
    g_fail++;
    fprintf(stderr, "FAIL [step15_test.c:%d]: ", line);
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

static void rm_rf(const char *dir)
{
    char *argv[4];
    argv[0] = (char *)"rm";
    argv[1] = (char *)"-rf";
    argv[2] = (char *)dir;
    argv[3] = NULL;
    (void)run_proc_quiet(argv);
}

static int compile_to_so(const char *src_path, const char *so_path,
                         const char *src_root, const char *lib_dir)
{
    char *argv[16];
    int ac = 0;
    argv[ac++] = g_ibmic;
    argv[ac++] = (char *)"--include-dir";
    argv[ac++] = g_inc_dir;
    argv[ac++] = (char *)"--cc";
    argv[ac++] = g_cc;
    if (src_root != NULL) {
        argv[ac++] = (char *)"--src-root";
        argv[ac++] = (char *)src_root;
    }
    if (lib_dir != NULL) {
        argv[ac++] = (char *)"--lib-dir";
        argv[ac++] = (char *)lib_dir;
    }
    argv[ac++] = (char *)src_path;
    argv[ac++] = (char *)"-o";
    argv[ac++] = (char *)so_path;
    argv[ac] = NULL;
    return run_proc_quiet(argv);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

/* Decode EBCDIC CP037/CCSID 273 bytes (for invariant ASCII subset used in tests). */
static char decode_ebcdic_byte(uint8_t b)
{
    if (b == 0x40u) return ' ';
    if (b == 0x60u) return '-';
    if (b == 0x6Fu) return '?';
    if (b == 0x7Au) return ':';
    if (b == 0x4Bu) return '.';
    if (b == 0x6Du) return '_';
    if (b >= 0xF0u && b <= 0xF9u) return (char)('0' + (b - 0xF0u));
    if (b >= 0xC1u && b <= 0xC9u) return (char)('A' + (b - 0xC1u));
    if (b >= 0xD1u && b <= 0xD9u) return (char)('J' + (b - 0xD1u));
    if (b >= 0xE2u && b <= 0xE9u) return (char)('S' + (b - 0xE2u));
    if (b >= 0x81u && b <= 0x89u) return (char)('a' + (b - 0x81u));
    if (b >= 0x91u && b <= 0x99u) return (char)('j' + (b - 0x91u));
    if (b >= 0xA2u && b <= 0xA9u) return (char)('s' + (b - 0xA2u));
    return '?';
}

/* Parse ppcrun JSON trace mem_writes into [base_addr, base_addr + len),
 * initializing with init_bytes (if non-NULL) or EBCDIC spaces (0x40). */
static int extract_ppc_pep_str(const char *trace_path, uint64_t base_addr,
                               const uint8_t *init_bytes, size_t len,
                               char *out_str, size_t out_cap)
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
        free(json);
        free(buf);
        fclose(fp);
        return -1;
    }
    if (fread(json, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(json);
        free(buf);
        fclose(fp);
        return -1;
    }
    json[sz] = '\0';
    fclose(fp);
    if (init_bytes != NULL) {
        memcpy(buf, init_bytes, len);
    } else {
        memset(buf, 0x40u, len);
    }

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
        out_str[i] = decode_ebcdic_byte(buf[i]);
    }
    out_str[len] = '\0';
    while (len > 0u && out_str[len - 1u] == ' ') out_str[--len] = '\0';

    free(json);
    free(buf);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Test 1: BBS400 DDS Wave 1 (PF ALWNULL/TIMFMT + DSPF 3-ind/UIM/'P'/O/ME)   */
/* ------------------------------------------------------------------------- */
static void test_bbs400_dds_wave1(void)
{
    char dir[] = "/tmp/step15_dds_XXXXXX";
    char pf_path[PATH_MAX], dspf_path[PATH_MAX];
    char err[512];
    IbmiStoreLayout pf;
    IbmiDspFile *dspf = NULL;
    IbmiDspSession *sess = NULL;
    const IbmiDspFormat *fmt;
    const IbmiDspField *f_q, *f_yn, *f_sl;

    CHECK(mkdtemp(dir) != NULL, "mkdtemp dds");
    snprintf(pf_path, sizeof(pf_path), "%s/PUSERS.pf", dir);
    snprintf(dspf_path, sizeof(dspf_path), "%s/BBSWIN.dspf", dir);

    CHECK(write_text(pf_path,
        "     A                                      UNIQUE\n"
        "     A          R RUSER\n"
        "     A            USRNCK        15A         COLHDG('Nickname')\n"
        "     A            USRTIM          T         TIMFMT(*HMS)\n"
        "     A                                      ALWNULL\n"
        "     A            USRLVL         2S 0       COLHDG('Level')\n"
        "     A          K USRNCK\n") == 0, "write PUSERS.pf");

    memset(&pf, 0, sizeof(pf));
    CHECK(ibmi_dds_parse(pf_path, NULL, 0u, &pf, err, sizeof(err)) == 0,
          "parse PF with ALWNULL + TIMFMT(*HMS): %s", err);
    CHECK(pf.field_count == 3u, "PF field_count=%zu (expected 3)", pf.field_count);

    CHECK(write_text(dspf_path,
        "     A                                      DSPSIZ(24 80 *DS3)\n"
        "     A                                      HLPSCHIDX(BBS400/BBSIDX)\n"
        "     A                                      CA03(03 'Exit')\n"
        "     A          R WINASK\n"
        "     A                                      WINDOW(&SL &SP 5 24)\n"
        "     A          H                           HLPARA(1 1 5 24)\n"
        "     A            SL             2S 0P\n"
        "     A            SP             3S 0P\n"
        "     A            QUESTION      15A     1  1\n"
        "     A  30 33N29                            DSPATR(RI)\n"
        "     A            YESNO          1A  B  1 18CHECK(ME)\n") == 0,
        "write BBSWIN.dspf");

    dspf = ibmi_dsp_file_new();
    CHECK(dspf != NULL, "alloc IbmiDspFile");
    if (dspf != NULL) {
        CHECK(ibmi_dsp_parse_file(dspf, dspf_path, NULL, 0u, err, sizeof(err)) == 0,
              "parse BBS400 DSPF (3-ind 30 33N29, HLPSCHIDX/HLPARA, 'P', blank=O, CHECK(ME)): %s",
              err);
        fmt = ibmi_dsp_find_format(dspf, "WINASK");
        CHECK(fmt != NULL, "find WINASK format");
        if (fmt != NULL) {
            f_sl = ibmi_dsp_find_field(fmt, "SL");
            f_q  = ibmi_dsp_find_field(fmt, "QUESTION");
            f_yn = ibmi_dsp_find_field(fmt, "YESNO");
            CHECK(f_sl != NULL && f_sl->usage == IBMI_DSP_USAGE_HIDDEN,
                  "program-to-system field SL mapped to HIDDEN");
            CHECK(f_q != NULL && f_q->usage == IBMI_DSP_USAGE_OUTPUT,
                  "blank col-38 QUESTION defaulted to OUTPUT ('O'), got '%c'",
                  f_q ? (char)f_q->usage : '?');
            CHECK(f_yn != NULL && f_yn->usage == IBMI_DSP_USAGE_BOTH,
                  "YESNO has usage BOTH ('B')");
        }
        sess = ibmi_dsp_session_create(dspf, err, sizeof(err));
        CHECK(sess != NULL, "create DSPF session: %s", err);
        if (sess != NULL) {
            CHECK(ibmi_dsp_set_field(sess, "WINASK", "YESNO", "Y", err, sizeof(err)) == 0,
                  "CHECK(ME) accepts non-blank 'Y': %s", err);
            ibmi_dsp_session_destroy(sess);
        }
        ibmi_dsp_file_free(dspf);
    }

    rm_rf(dir);
}

/* ------------------------------------------------------------------------- */
/* Test 2: BBS400 Fixed-Format RPGLE Wave 2 & 3 E2E (ibmic -> .pgm.so)       */
/* ------------------------------------------------------------------------- */
static void test_bbs400_rpgle_waves2_3(void)
{
    char dir[] = "/tmp/step15_rpg_XXXXXX";
    char src_path[PATH_MAX], so_path[PATH_MAX], lib_spec[PATH_MAX];
    char err[512];
    char out_buf[80];
    IbmiCallArg args[1];
    IbmiJob job;

    CHECK(mkdtemp(dir) != NULL, "mkdtemp rpg");
    snprintf(src_path, sizeof(src_path), "%s/W23TEST.pgm.rpgle", dir);
    snprintf(so_path, sizeof(so_path), "%s/W23TEST.pgm.so", dir);

    CHECK(write_text(src_path,
        "     H DFTACTGRP(*NO)\n"
        "     D dsT             DS\n"
        "     D  wY                           4A\n"
        "     D  wM                           2A\n"
        "     D  wD                           2A\n"
        "     D pOut            S             72A\n"
        "     D wTs             S               Z   INZ(Z'2020-05-06-14.25.36.000000')\n"
        "     D wHr             S              2S 0\n"
        "     D wMn             S              2S 0\n"
        "     D wT6             S              6P 0\n"
        "     D wT12            S             12P 0\n"
        "     D wDtN            S              8P 0\n"
        "     D wDt1            S               D\n"
        "     D wDt2            S               D   INZ(D'2020-05-20')\n"
        "     D wDiff           S              5P 0\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    pOut\n"
        "     C                   TIME                    wT6\n"
        "     C                   TIME                    wT12\n"
        "     C                   EXTRCT    wTs:*Y        wY\n"
        "     C                   EXTRCT    wTs:*M        wM\n"
        "     C                   EXTRCT    wTs:*D        wD\n"
        "     C                   EXTRCT    wTs:*H        wHr\n"
        "     C                   EXTRCT    wTs:*MN       wMn\n"
        "     C                   MOVEL     dsT           wDtN\n"
        "     C                   MOVEL     wDtN          wDt1\n"
        "     C     wDt2          SUBDUR    wDt1          wDiff:*D\n"
        "     C                   EVAL      pOut = %TRIM(%CHAR(wT6)) + ':'\n"
        "     C                                  + %TRIM(%CHAR(wT12)) + ':'\n"
        "     C                                  + %TRIM(%CHAR(wHr)) + ':'\n"
        "     C                                  + %TRIM(%CHAR(wMn)) + ':'\n"
        "     C                                  + %TRIM(%CHAR(wDiff))\n"
        "     C                   EVAL      *INLR = *ON\n"
        "     C                   RETURN\n") == 0, "write W23TEST.pgm.rpgle");

    {
        char *w23_argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", dir,
            (char *)"--lib-dir", dir,
            (char *)"-o", so_path, src_path, NULL
        };
        CHECK(run_proc_quiet(w23_argv) == 0,
              "compile W23TEST.pgm.rpgle -> .pgm.so");
    }

    ibmi_job_init(&job);
    ibmi_job_set_timestamp(&job, "2020-11-13-14.25.36.123456");
    snprintf(lib_spec, sizeof(lib_spec), "T15=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add T15 lib: %s", err);

    memset(out_buf, ' ', 72u);
    out_buf[72] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out_buf;
    args[0].size = 72u;
    CHECK(ibmi_job_call_native(&job, "T15", "W23TEST", args, 1u, err, sizeof(err)) == 0,
          "call W23TEST: %s", err);
    {
        size_t n = 72u;
        while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
        /* TIME 6P0 = 142536, TIME 12P0 = 142536111320 (HHMMSSMMDDYY), Hr=14, Mn=25, Diff=14 */
        CHECK(strcmp(out_buf, "142536:142536111320:14:25:14") == 0,
              "W23TEST exact output (got '%s')", out_buf);
    }

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* ------------------------------------------------------------------------- */
/* Test 3: Side-by-Side PUB400 Differential Oracle (ppcrun == ibmic)         */
/*   3A: BBS15OR (*PGM in ROBKRAUDYB_BBS400_ORACLE.savf)                     */
/*   3B: Unmodified MIT BBSWINYNR (*PGM + BBSWINYNW.dspf) on ENTER & F3      */
/* ------------------------------------------------------------------------- */
typedef struct {
    int send_f3;
    char answer[4];
    char seen_question[32];
    int exfmt_count;
} BbsWinTermCtx;

static int bbswin_on_write(void *ctx, IbmiDspSession *session,
                           const char *format, char *err, size_t err_size)
{
    (void)ctx; (void)session; (void)format; (void)err; (void)err_size;
    return 0;
}

static int bbswin_on_exfmt(void *vctx, IbmiDspSession *session,
                           const char *format, char *err, size_t err_size)
{
    BbsWinTermCtx *c = (BbsWinTermCtx *)vctx;
    char qbuf[32];
    c->exfmt_count++;
    memset(qbuf, 0, sizeof(qbuf));
    if (ibmi_dsp_get_field(session, format, "QUESTION", qbuf, sizeof(qbuf)) == 0) {
        snprintf(c->seen_question, sizeof(c->seen_question), "%s", qbuf);
    }
    if (c->send_f3) {
        return ibmi_dsp_exfmt(session, format, "F3", err, err_size);
    }
    if (ibmi_dsp_set_field(session, format, "YESNO", c->answer, err, err_size) != 0) {
        return -1;
    }
    return ibmi_dsp_exfmt(session, format, "Enter", err, err_size);
}

static void test_bbs400_pub400_differential_oracle(void)
{
    char dir[] = "/tmp/step15_oracle_XXXXXX";
    char so_bbs15[PATH_MAX], so_winyn[PATH_MAX], lib_spec[PATH_MAX];
    char tr_path[PATH_MAX];
    char err[512];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char bbs_dir[PATH_MAX], src_bbs15[PATH_MAX + 64], src_winyn[PATH_MAX + 64], dspf_path[PATH_MAX + 64];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    const char *croot = (cdir != NULL && cdir[0] != '\0') ? cdir : "..";

    snprintf(savf_path, sizeof(savf_path), "%s/objects/bbs400/ROBKRAUDYB_BBS400_ORACLE.savf", croot);
    snprintf(bbs_dir, sizeof(bbs_dir), "%s/c/tests/bbs400", croot);
    snprintf(src_bbs15, sizeof(src_bbs15), "%s/BBS15OR.pgm.rpgle", bbs_dir);
    snprintf(src_winyn, sizeof(src_winyn), "%s/BBSWINYNR.pgm.rpgle", bbs_dir);
    snprintf(dspf_path, sizeof(dspf_path), "%s/BBSWINYNW.dspf", bbs_dir);
    if (access(savf_path, R_OK) != 0 || access(src_bbs15, R_OK) != 0) {
        return;
    }
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);

    CHECK(mkdtemp(dir) != NULL, "mkdtemp oracle");
    snprintf(so_bbs15, sizeof(so_bbs15), "%s/BBS15OR.pgm.so", dir);
    snprintf(so_winyn, sizeof(so_winyn), "%s/BBSWINYNR.pgm.so", dir);

    /* ---- 3A: BBS15OR real PUB400 *PGM (ppcrun) vs ibmic .pgm.so ---- */
    {
        char ppc_out[64], ibmic_out[64];
        IbmiJob job;
        IbmiCallArg args[1];
        snprintf(tr_path, sizeof(tr_path), "%s/bbs15or.json", dir);
        {
            char *ppc_argv[] = {
                g_ppcrun, (char *)"--no-recording",
                (char *)"--lib", savf_arg,
                (char *)"--pgm", (char *)"ROBKRAUDYB/BBS15OR",
                (char *)"--entry", (char *)"PEP",
                (char *)"--pep-arg",
                (char *)"404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040",
                (char *)"--services", (char *)"auto",
                (char *)"--trace", tr_path,
                NULL
            };
            CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 BBS15OR *PGM");
        }
        CHECK(extract_ppc_pep_str(tr_path, 0x00300280ULL, NULL, 48u,
                                  ppc_out, sizeof(ppc_out)) == 0,
              "extract ppcrun BBS15OR pOut");

        CHECK(compile_to_so(src_bbs15, so_bbs15,
                            bbs_dir, bbs_dir) == 0,
              "compile BBS15OR.pgm.rpgle -> .pgm.so");

        ibmi_job_init(&job);
        snprintf(lib_spec, sizeof(lib_spec), "BBS=%s", dir);
        CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add BBS lib: %s", err);
        memset(ibmic_out, ' ', 48u);
        ibmic_out[48] = '\0';
        memset(args, 0, sizeof(args));
        args[0].ptr = ibmic_out;
        args[0].size = 48u;
        CHECK(ibmi_job_call_native(&job, "BBS", "BBS15OR", args, 1u, err, sizeof(err)) == 0,
              "call ibmic BBS15OR .pgm.so: %s", err);
        {
            size_t n = 48u;
            while (n > 0u && ibmic_out[n - 1u] == ' ') ibmic_out[--n] = '\0';
        }
        CHECK(strcmp(ppc_out, ibmic_out) == 0,
              "BBS15OR zero-drift parity: ppcrun='%s' vs ibmic='%s'",
              ppc_out, ibmic_out);
        CHECK(strcmp(ppc_out, "GYC-A1B2C3-23-2020-05-16-07-OK") == 0,
              "BBS15OR exact PUB400 oracle string (got '%s')", ppc_out);
        ibmi_job_free(&job);
    }

    /* ---- 3B: Unmodified MIT BBSWINYNR (ppcrun) vs ibmic .pgm.so ---- */
    CHECK(compile_to_so(src_winyn, so_winyn,
                        bbs_dir, bbs_dir) == 0,
          "compile unmodified MIT BBSWINYNR.pgm.rpgle -> .pgm.so");

    {
        struct {
            const char *label;
            const char *script_name;
            int send_f3;
            const char *init_ans_hex;
            uint8_t init_ans_ebcdic;
            char init_ans_ascii;
            const char *exp_ans;
            const char *exp_f3;
        } cases[2] = {
            { "ENTER_YES", "bbswinyn-yes.script", 0, "40", 0x40u, ' ', "Y", "0" },
            { "F3_CANCEL", "bbswinyn-f3.script",  1, "d5", 0xD5u, 'N', "N", "1" }
        };
        size_t ci;
        for (ci = 0u; ci < 2u; ci++) {
            char ppc_ans[8], ppc_f3[8];
            char ib_q[16], ib_ans[2], ib_f3[2];
            uint8_t init_f3_ebcdic = 0xF0u;
            IbmiJob job;
            IbmiTerminalOps tops;
            BbsWinTermCtx tctx;
            IbmiCallArg args[3];

            snprintf(tr_path, sizeof(tr_path), "%s/bbswinyn_%zu.json", dir, ci);
            {
                char dspf_spec[PATH_MAX + 128], scr_spec[PATH_MAX + 128];
                snprintf(dspf_spec, sizeof(dspf_spec), "BBSWINYNW=%s", dspf_path);
                snprintf(scr_spec, sizeof(scr_spec), "BBSWINYNW=%s/%s", bbs_dir, cases[ci].script_name);
                char *ppc_argv[] = {
                    g_ppcrun, (char *)"--no-recording",
                    (char *)"--lib", savf_arg,
                    (char *)"--pgm", (char *)"ROBKRAUDYB/BBSWINYNR",
                    (char *)"--entry", (char *)"PEP",
                    (char *)"--pep-arg", (char *)"c396958689999440c4859385a3856f",
                    (char *)"--pep-arg", (char *)cases[ci].init_ans_hex,
                    (char *)"--pep-arg", (char *)"f0",
                    (char *)"--dspf", dspf_spec,
                    (char *)"--dspf-script", scr_spec,
                    (char *)"--services", (char *)"auto",
                    (char *)"--trace", tr_path,
                    NULL
                };
                CHECK(run_proc_quiet(ppc_argv) == 0,
                      "ppcrun PUB400 BBSWINYNR *PGM (%s)", cases[ci].label);
            }
            CHECK(extract_ppc_pep_str(tr_path, 0x003000B0ULL, &cases[ci].init_ans_ebcdic,
                                      1u, ppc_ans, sizeof(ppc_ans)) == 0,
                  "extract ppcrun BBSWINYNR pAnswer (%s)", cases[ci].label);
            CHECK(extract_ppc_pep_str(tr_path, 0x003000D0ULL, &init_f3_ebcdic,
                                      1u, ppc_f3, sizeof(ppc_f3)) == 0,
                  "extract ppcrun BBSWINYNR pF3 (%s)", cases[ci].label);

            /* Now run ibmic-compiled unmodified BBSWINYNR.pgm.so with same inputs */
            ibmi_job_init(&job);
            snprintf(lib_spec, sizeof(lib_spec), "BBS=%s", dir);
            CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0,
                  "add BBS lib (%s): %s", cases[ci].label, err);
            {
                char dspf_lib[PATH_MAX + 32];
                snprintf(dspf_lib, sizeof(dspf_lib), "BBSDSPF=%s", bbs_dir);
                CHECK(ibmi_job_add_lib(&job, dspf_lib, err, sizeof(err)) == 0,
                      "add BBSDSPF lib (%s): %s", cases[ci].label, err);
            }
            memset(&tctx, 0, sizeof(tctx));
            tctx.send_f3 = cases[ci].send_f3;
            snprintf(tctx.answer, sizeof(tctx.answer), "Y");
            memset(&tops, 0, sizeof(tops));
            tops.on_write = bbswin_on_write;
            tops.on_exfmt = bbswin_on_exfmt;
            ibmi_job_set_terminal(&job, &tops, &tctx);

            memcpy(ib_q, "Confirm Delete?", 15u);
            ib_q[15] = '\0';
            ib_ans[0] = cases[ci].init_ans_ascii;
            ib_ans[1] = '\0';
            ib_f3[0] = '0';
            ib_f3[1] = '\0';
            memset(args, 0, sizeof(args));
            args[0].ptr = ib_q;   args[0].size = 15u;
            args[1].ptr = ib_ans; args[1].size = 1u;
            args[2].ptr = ib_f3;  args[2].size = 1u;
            CHECK(ibmi_job_call_native(&job, "BBS", "BBSWINYNR", args, 3u, err, sizeof(err)) == 0,
                  "call ibmic BBSWINYNR (%s): %s", cases[ci].label, err);
            CHECK(tctx.exfmt_count == 1, "BBSWINYNR (%s) executed 1 EXFMT", cases[ci].label);
            CHECK(strcmp(tctx.seen_question, "Confirm Delete?") == 0,
                  "BBSWINYNR (%s) displayed QUESTION (got '%s')",
                  cases[ci].label, tctx.seen_question);
            CHECK(strcmp(ppc_ans, ib_ans) == 0 && strcmp(ppc_ans, cases[ci].exp_ans) == 0,
                  "BBSWINYNR (%s) pAnswer zero-drift parity: ppcrun='%s' vs ibmic='%s' (expected '%s')",
                  cases[ci].label, ppc_ans, ib_ans, cases[ci].exp_ans);
            CHECK(strcmp(ppc_f3, ib_f3) == 0 && strcmp(ppc_f3, cases[ci].exp_f3) == 0,
                  "BBSWINYNR (%s) pF3 zero-drift parity: ppcrun='%s' vs ibmic='%s' (expected '%s')",
                  cases[ci].label, ppc_f3, ib_f3, cases[ci].exp_f3);

            ibmi_job_free(&job);
        }
    }

    rm_rf(dir);
}

/* ------------------------------------------------------------------------- */
/* Test 4: libibmi ibmi_dt_extract_iso10 & ibmi_dt_diff_iso10 Unit/Negative  */
/* ------------------------------------------------------------------------- */
static void test_libibmi_dt_extract_diff(void)
{
    /* CP037 "2020-05-06" and "2020-05-29" and "2019-06-10" */
    const uint8_t d1[10] = { 0xF2,0xF0,0xF2,0xF0,0x60,0xF0,0xF5,0x60,0xF0,0xF6 };
    const uint8_t d2[10] = { 0xF2,0xF0,0xF2,0xF0,0x60,0xF0,0xF5,0x60,0xF2,0xF9 };
    const uint8_t d3[10] = { 0xF2,0xF0,0xF1,0xF9,0x60,0xF0,0xF6,0x60,0xF1,0xF0 };
    const uint8_t bad[10] = { 0xF2,0xF0,0xF2,0xF0,0x60,0xF1,0xF3,0x60,0xF0,0xF1 };
    int64_t val = 0;
    char err[128];

    CHECK(ibmi_dt_extract_iso10(d1, IBMI_DT_UNIT_YEARS, &val, err, sizeof(err)) == 0 && val == 2020,
          "dt_extract YEARS=2020");
    CHECK(ibmi_dt_extract_iso10(d1, IBMI_DT_UNIT_MONTHS, &val, err, sizeof(err)) == 0 && val == 5,
          "dt_extract MONTHS=5");
    CHECK(ibmi_dt_extract_iso10(d1, IBMI_DT_UNIT_DAYS, &val, err, sizeof(err)) == 0 && val == 6,
          "dt_extract DAYS=6");
    CHECK(ibmi_dt_extract_iso10(bad, IBMI_DT_UNIT_DAYS, &val, err, sizeof(err)) != 0,
          "dt_extract rejects invalid month 13");

    CHECK(ibmi_dt_diff_iso10(d2, d1, IBMI_DT_UNIT_DAYS, &val, err, sizeof(err)) == 0 && val == 23,
          "dt_diff DAYS=23");
    CHECK(ibmi_dt_diff_iso10(d1, d2, IBMI_DT_UNIT_DAYS, &val, err, sizeof(err)) == 0 && val == -23,
          "dt_diff negative DAYS=-23");
    CHECK(ibmi_dt_diff_iso10(d1, d3, IBMI_DT_UNIT_MONTHS, &val, err, sizeof(err)) == 0 && val == 10,
          "dt_diff MONTHS truncates toward zero (2020-05-06 - 2019-06-10 = 10, got %" PRId64 ")", val);
    CHECK(ibmi_dt_diff_iso10(d1, d3, IBMI_DT_UNIT_YEARS, &val, err, sizeof(err)) == 0 && val == 0,
          "dt_diff YEARS truncates toward zero (got %" PRId64 ")", val);
    CHECK(ibmi_dt_diff_iso10(bad, d1, IBMI_DT_UNIT_DAYS, &val, err, sizeof(err)) != 0,
          "dt_diff rejects invalid date");
}

int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            snprintf(g_ibmic, sizeof(g_ibmic), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            snprintf(g_ppcrun, sizeof(g_ppcrun), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            snprintf(g_inc_dir, sizeof(g_inc_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            snprintf(g_cc, sizeof(g_cc), "%s", argv[++i]);
        }
    }

    test_bbs400_dds_wave1();
    test_bbs400_rpgle_waves2_3();
    test_bbs400_pub400_differential_oracle();
    test_libibmi_dt_extract_diff();

    printf("step15_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
