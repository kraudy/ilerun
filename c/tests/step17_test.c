/* Step 17 Verification Suite — WAOmaster__fc-food-chain-ibmi &
 * Anandhexa__InsurancePro + PUB400 Ground-Truth Differential Oracles:
 *
 * 1. WAOmaster__fc-food-chain-ibmi Features E2E:
 *    - Stream-file col-1 'A' DSPF parsing (ibmi_dsp_parse_file).
 *    - %LEFT(str:n) and %RIGHT(str:n) BIFs (normal, zero, over-length, empty).
 *
 * 2. Anandhexa__InsurancePro Features E2E:
 *    - Empty 'A'-only PF separator lines (ibmi_dds_parse).
 *    - Stream-file DSPF with col-45 shifted literal "<row> <col>'...'",
 *      shifted field columns, file-level keywords at col 17, and VALUE(...).
 *    - Stream-file PRTF DDS with col-1 'A', bare SKIPA, 10S0/11P2 inline
 *      decimals, PRTF 'O' usage token, and col-45 column spill (ibmi_prtf_parse_dds).
 *    - **FREE C-style block comments, PRTF field introspection in ibmic,
 *      and /COPY self-include recursion guard (fail-closed, no infinite loop).
 *
 * 3. Side-by-Side PUB400 Ground-Truth Differential Oracles (ppcrun == ibmic):
 *    - 3A: FC17OR (*PGM in objects/step17/ROBKRAUDYB_S17_ORACLE.savf) vs
 *          ibmic tests/step17/FC17OR.pgm.rpgle -> exact 48A string parity
 *          ("FC-DAIRY-042-100-435.00-2026-04-15").
 *    - 3B: INS17OR (*PGM in objects/step17/ROBKRAUDYB_S17_ORACLE.savf) vs
 *          ibmic tests/step17/INS17OR.pgm.rpgle -> exact 48A string parity
 *          ("2549.53-1200.00-47.07-WATCH").
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dsp.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_splf.h"
#include "ibmi_store.h"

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
    fprintf(stderr, "FAIL [step17_test.c:%d]: ", line);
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
            for (j = 0u; j < nbytes; j++) {
                uint64_t a = addr + (uint64_t)j;
                if (a >= base_addr && a < base_addr + (uint64_t)len) {
                    int hi = hex_nibble(hx[j * 2u]);
                    int lo = hex_nibble(hx[j * 2u + 1u]);
                    if (hi >= 0 && lo >= 0) {
                        buf[a - base_addr] = (uint8_t)((hi << 4) | lo);
                    }
                }
            }
            p = vx + 1;
        }
        p = end_arr + 1;
    }

    for (i = 0u; i < len; i++) {
        out_str[i] = decode_ebcdic_byte(buf[i]);
    }
    out_str[len] = '\0';
    while (len > 0u && out_str[len - 1u] == ' ') {
        out_str[--len] = '\0';
    }
    free(json);
    free(buf);
    return 0;
}

/* ============================================================================
 * 1. WAOmaster__fc-food-chain-ibmi Features E2E (Col-1 DSPF + %LEFT/%RIGHT)
 * ============================================================================ */
static void test_foodchain_features(void)
{
    char dir[] = "/tmp/step17_fc_XXXXXX";
    char dspf_path[PATH_MAX], src_path[PATH_MAX], so_path[PATH_MAX], lib_spec[PATH_MAX];
    char err[512];
    IbmiDspFile *dspf = NULL;
    IbmiJob job;
    IbmiCallArg args[1];
    char out_buf[65];

    CHECK(mkdtemp(dir) != NULL, "mkdtemp foodchain");

    /* 1A: Stream-file DSPF with col-1 'A' on line 1 + standard col-6 'A' below */
    snprintf(dspf_path, sizeof(dspf_path), "%s/FCDSHD17.DSPF", dir);
    CHECK(write_text(dspf_path,
        "A                                      DSPSIZ(24 80 *DS3)\n"
        "     A          R MAINMNU\n"
        "     A                                      CA03(03 'F3=Exit')\n"
        "     A                                  1 25'FOOD CHAIN MENU'\n"
        "     A            OPTION         1A  B 23 15\n") == 0,
        "write FCDSHD17.DSPF");
    dspf = ibmi_dsp_file_new();
    CHECK(dspf != NULL, "alloc IbmiDspFile");
    CHECK(ibmi_dsp_parse_file(dspf, dspf_path, NULL, 0u, err, sizeof(err)) == 0,
          "parse col-1 A FoodChain DSPF: %s", err);
    CHECK(dspf->format_count == 1u, "FCDSHD17 format_count=%zu", dspf->format_count);
    ibmi_dsp_file_free(dspf);

    /* 1B: %LEFT / %RIGHT BIFs (normal, zero, over-length, empty) + WORKSTN field */
    snprintf(src_path, sizeof(src_path), "%s/FCFEAT17.rpgle", dir);
    snprintf(so_path, sizeof(so_path), "%s/FCFEAT17.pgm.so", dir);
    CHECK(write_text(src_path,
        "**FREE\n"
        "ctl-opt dftactgrp(*no) actgrp(*new);\n"
        "dcl-f FCDSHD17 workstn usropn;\n"
        "dcl-pi *n;\n"
        "  pOut char(64);\n"
        "end-pi;\n"
        "dcl-s s varchar(20) inz('FOODCHAIN-2026');\n"
        "dcl-s a varchar(20);\n"
        "dcl-s b varchar(20);\n"
        "dcl-s c varchar(20);\n"
        "dcl-s d varchar(20);\n"
        "OPTION = '1';\n"
        "a = %left(s : 4);\n"
        "b = %right(s : 4);\n"
        "c = %left(s : 99);\n"
        "d = %right(s : 0);\n"
        "pOut = OPTION + '-' + a + '-' + b + '-' + c + '-' + '[' + d + ']';\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write FCFEAT17.rpgle");

    CHECK(compile_to_so(src_path, so_path, dir, dir) == 0,
          "compile FCFEAT17.rpgle -> .pgm.so");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "FCLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add FCLIB: %s", err);
    memset(out_buf, ' ', 64u);
    out_buf[64] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out_buf;
    args[0].size = 64u;
    CHECK(ibmi_job_call_native(&job, "FCLIB", "FCFEAT17", args, 1u, err, sizeof(err)) == 0,
          "call FCFEAT17: %s", err);
    {
        size_t n = 64u;
        while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
    }
    CHECK(strcmp(out_buf, "1-FOOD-2026-FOODCHAIN-2026-[]") == 0,
          "FCFEAT17 expected '1-FOOD-2026-FOODCHAIN-2026-[]', got '%s'", out_buf);
    ibmi_job_free(&job);
    rm_rf(dir);
}

/* ============================================================================
 * 2. Anandhexa__InsurancePro Features E2E (PF, DSPF, PRTF, comments, self-COPY)
 * ============================================================================ */
static void test_insurancepro_features(void)
{
    char dir[] = "/tmp/step17_ins_XXXXXX";
    char pf_path[PATH_MAX], dspf_path[PATH_MAX], prtf_path[PATH_MAX];
    char src_path[PATH_MAX], so_path[PATH_MAX], self_path[PATH_MAX], self_so[PATH_MAX];
    char lib_spec[PATH_MAX], err[512];
    IbmiStoreLayout pf;
    IbmiDspFile *dspf = NULL;
    IbmiPrtfDef pdef;
    IbmiJob job;
    IbmiCallArg args[1];
    char out_buf[65];

    CHECK(mkdtemp(dir) != NULL, "mkdtemp insurancepro");

    /* 2A: PF with empty '     A' separator line */
    snprintf(pf_path, sizeof(pf_path), "%s/AXAPOL17.pf", dir);
    CHECK(write_text(pf_path,
        "     A* Policy file\n"
        "     A          R POLREC\n"
        "     A\n"
        "     A            POLNO         10A\n"
        "     A            PREMIUM       11P 2\n") == 0, "write AXAPOL17.pf");
    memset(&pf, 0, sizeof(pf));
    CHECK(ibmi_dds_parse(pf_path, NULL, 0u, &pf, err, sizeof(err)) == 0,
          "parse InsurancePro PF with blank A line: %s", err);
    CHECK(pf.field_count == 2u, "AXAPOL17 field_count=%zu", pf.field_count);

    /* 2B: Stream-file DSPF with col-1 'A', col-45 shifted literal, shifted fields, VALUE() */
    snprintf(dspf_path, sizeof(dspf_path), "%s/INSDSP17.dspf", dir);
    CHECK(write_text(dspf_path,
        "     A          DSPSIZ(24 80 *DS3)\n"
        "     A          INDARA\n"
        "A          R INSMAP                   CA03(03)\n"
        "A                                      1 25'INSURANCE DASHBOARD'\n"
        "     A            HDR01          50A  O  2 15\n"
        "     A                                      VALUE('ACTIVE')\n"
        "A            PREMAMT       11P 2O  4 20\n") == 0,
        "write INSDSP17.dspf");
    dspf = ibmi_dsp_file_new();
    CHECK(dspf != NULL, "alloc IbmiDspFile ins");
    CHECK(ibmi_dsp_parse_file(dspf, dspf_path, NULL, 0u, err, sizeof(err)) == 0,
          "parse InsurancePro stream-file DSPF: %s", err);
    CHECK(dspf->format_count == 1u && dspf->formats[0].field_count >= 3u,
          "INSDSP17 formats=%zu fields=%zu",
          dspf->format_count, dspf->format_count ? dspf->formats[0].field_count : 0u);
    ibmi_dsp_file_free(dspf);

    /* 2C: Stream-file PRTF with col-1 'A', bare SKIPA, 10S0, 'O' usage, col-45 spill */
    {
        const char *prtf_dds =
            "A*****************************************************************\r\n"
            "A* Report\r\n"
            "A          R RPTHEADER\r\n"
            "A                                      SKIPA\r\n"
            "A            TITLE        80A  O  1  1\r\n"
            "     A            RPTDATE        8A  O  2  60\r\n"
            "A            FILESIZE     10S0 O 13  1\r\n"
            "A            PREMIUM      11P2 O 14  1\r\n";
        snprintf(prtf_path, sizeof(prtf_path), "%s/INSRPT17.prtf", dir);
        CHECK(write_text(prtf_path, prtf_dds) == 0, "write INSRPT17.prtf");
        CHECK(ibmi_prtf_parse_dds(prtf_dds, "INSRPT17", &pdef, err, sizeof(err)) == 0,
              "parse InsurancePro PRTF DDS: %s", err);
        CHECK(pdef.fmt_count == 1u && pdef.fmts[0].field_count == 4u,
              "INSRPT17 fmt=%zu fields=%zu", pdef.fmt_count,
              pdef.fmt_count ? pdef.fmts[0].field_count : 0u);
    }

    /* 2D: **FREE program using block comments + PRTF field introspection */
    snprintf(src_path, sizeof(src_path), "%s/INSRPT17.rpgle", dir);
    snprintf(so_path, sizeof(so_path), "%s/INSRPT17.pgm.so", dir);
    CHECK(write_text(src_path,
        "**FREE\n"
        "ctl-opt dftactgrp(*no) actgrp(*new);\n"
        "/*------------------------------------------------------------*/\n"
        "/* Multi-line block comment in InsurancePro **FREE RPGLE      */\n"
        "/*------------------------------------------------------------*/\n"
        "dcl-f INSRPT17 printer usropn;\n"
        "dcl-pi *n;\n"
        "  pOut char(64);\n"
        "end-pi;\n"
        "TITLE = 'AXA-RPT';\n"
        "RPTDATE = '20260415';\n"
        "FILESIZE = 2048;\n"
        "PREMIUM = 1234.56;\n"
        "pOut = %trim(TITLE) + '-' + %trim(RPTDATE) + '-'\n"
        "     + %trim(%char(FILESIZE)) + '-' + %trim(%char(PREMIUM));\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write INSRPT17.rpgle");
    CHECK(compile_to_so(src_path, so_path, dir, dir) == 0,
          "compile INSRPT17.rpgle (PRTF introspection + /* */ comments)");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "INSLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add INSLIB: %s", err);
    memset(out_buf, ' ', 64u);
    out_buf[64] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out_buf;
    args[0].size = 64u;
    CHECK(ibmi_job_call_native(&job, "INSLIB", "INSRPT17", args, 1u, err, sizeof(err)) == 0,
          "call INSRPT17: %s", err);
    {
        size_t n = 64u;
        while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
    }
    CHECK(strcmp(out_buf, "AXA-RPT-20260415-2048-1234.56") == 0,
          "INSRPT17 expected 'AXA-RPT-20260415-2048-1234.56', got '%s'", out_buf);
    ibmi_job_free(&job);

    /* 2E: Negative test — self-/COPY must fail closed cleanly (never recurse) */
    snprintf(self_path, sizeof(self_path), "%s/SELFCPY17.rpgle", dir);
    snprintf(self_so, sizeof(self_so), "%s/SELFCPY17.pgm.so", dir);
    CHECK(write_text(self_path,
        "**FREE\n"
        "/copy SELFCPY17\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write SELFCPY17.rpgle");
    CHECK(compile_to_so(self_path, self_so, dir, dir) != 0,
          "self-/COPY fails closed instead of infinite recursion");

    rm_rf(dir);
}

/* ============================================================================
 * 3. Side-by-Side PUB400 Ground-Truth Differential Oracles (ppcrun == ibmic)
 * ============================================================================ */
static void run_pub400_oracle_pair(const char *pgm_name,
                                   const char *src_path,
                                   const char *expected)
{
    char dir[] = "/tmp/step17_oracle_XXXXXX";
    char so_path[PATH_MAX], tr_path[PATH_MAX], lib_spec[PATH_MAX];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char ppc_out[64], ibmic_out[64], err[512];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    int has_savf;
    char pgm_spec[64];
    IbmiJob job;
    IbmiCallArg args[1];

    snprintf(savf_path, sizeof(savf_path), "%s/objects/step17/ROBKRAUDYB_S17_ORACLE.savf",
             (cdir != NULL && cdir[0] != '\0') ? cdir : "..");
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);
    has_savf = (access(savf_path, R_OK) == 0);
    if (!has_savf) {
        printf("  [skip: external PUB400 ppcrun oracle (step17); set IBMI_CORPUS_DIR]\n");
    }

    CHECK(mkdtemp(dir) != NULL, "mkdtemp oracle %s", pgm_name);
    snprintf(so_path, sizeof(so_path), "%s/%s.pgm.so", dir, pgm_name);
    snprintf(tr_path, sizeof(tr_path), "%s/%s.json", dir, pgm_name);
    snprintf(pgm_spec, sizeof(pgm_spec), "ROBKRAUDYB/%s", pgm_name);

    ppc_out[0] = '\0';
    if (has_savf) {
        char *ppc_argv[] = {
            g_ppcrun, (char *)"--no-recording",
            (char *)"--lib", savf_arg,
            (char *)"--pgm", pgm_spec,
            (char *)"--entry", (char *)"PEP",
            (char *)"--pep-arg",
            (char *)"404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040",
            (char *)"--services", (char *)"auto",
            (char *)"--trace", tr_path,
            NULL
        };
        CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 %s *PGM", pgm_name);
        CHECK(extract_ppc_pep_str(tr_path, 0x00300280ULL, NULL, 48u,
                                  ppc_out, sizeof(ppc_out)) == 0,
              "extract ppcrun %s pOut", pgm_name);
    }

    CHECK(compile_to_so(src_path, so_path, "tests/step17", "tests/step17") == 0,
          "compile %s -> .pgm.so", src_path);

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S17=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0,
          "add S17 lib for %s: %s", pgm_name, err);
    memset(ibmic_out, ' ', 48u);
    ibmic_out[48] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = ibmic_out;
    args[0].size = 48u;
    CHECK(ibmi_job_call_native(&job, "S17", pgm_name, args, 1u, err, sizeof(err)) == 0,
          "call ibmic %s .pgm.so: %s", pgm_name, err);
    {
        size_t n = 48u;
        while (n > 0u && ibmic_out[n - 1u] == ' ') ibmic_out[--n] = '\0';
    }
    CHECK(strcmp(ibmic_out, expected) == 0,
          "%s exact ibmic oracle string expected '%s', got '%s'",
          pgm_name, expected, ibmic_out);
    if (has_savf) {
        CHECK(strcmp(ppc_out, ibmic_out) == 0,
              "%s zero-drift parity: ppcrun='%s' vs ibmic='%s'",
              pgm_name, ppc_out, ibmic_out);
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
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            snprintf(g_ppcrun, sizeof(g_ppcrun), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            snprintf(g_inc_dir, sizeof(g_inc_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            snprintf(g_cc, sizeof(g_cc), "%s", argv[++i]);
        }
    }

    test_foodchain_features();
    test_insurancepro_features();
    run_pub400_oracle_pair("FC17OR", "tests/step17/FC17OR.pgm.rpgle",
                           "FC-DAIRY-042-100-435.00-2026-04-15");
    run_pub400_oracle_pair("INS17OR", "tests/step17/INS17OR.pgm.rpgle",
                           "2549.53-1200.00-47.07-WATCH");

    printf("step17_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
