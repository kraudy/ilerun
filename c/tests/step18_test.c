/* Step 18 Verification Suite — ChrisSchild9__BCBS_Test_Insurance_System
 * Enterprise DDS/FRF/27x132/RPGLE/CLLE + PUB400 Ground-Truth Differential Oracles:
 *
 * 1. BCBS DDS / FRF / 27x132 *DS4 / PRTF Continuation Features:
 *    - Large >128-field Field Reference File (300 fields) referenced by PF
 *      and 27x132 *DS4 DSPF with >96 fields (IBMI_DSP_MAX_FIELDS = 256).
 *    - Multi-line '-'/'+' continuation joining in PF DDS and PRTF DDS plus
 *      record-level TEXT(...) continuations.
 *
 * 2. BCBS RPGLE & CLLE Language Extensions E2E:
 *    - %EDITW, %MIN, %MAX, %SQRT, FOR ... TO ... BY, CLOSE *ALL, CHAR(32767),
 *      LIKEREC in DCL-PI/DCL-PR, linear-main ZONED PEP output write-back,
 *      and IND subfield passed by reference to helper proc (actual mutation!).
 *    - CLLE DOFOR VAR(&I) FROM(1) TO(19) BY(3) ... ENDDO loop execution.
 *
 * 3. Side-by-Side PUB400 Ground-Truth Differential Oracles (ppcrun == ibmic):
 *    - 3A: BCBS18DT (*PGM in objects/step18/ROBKRAUDYB_S18_ORACLE.savf) vs
 *          ibmic tests/step18/BCBS18DT.pgm.rpgle -> exact 80A CYMD+short-rate parity.
 *    - 3B: BCBS18OR (*PGM in objects/step18/ROBKRAUDYB_S18_ORACLE.savf) vs
 *          ibmic tests/step18/BCBS18OR.pgm.rpgle -> exact 64A + 9S2 ZONED PEP parity.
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
    fprintf(stderr, "FAIL [step18_test.c:%d]: ", line);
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
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static int compile_to_so(const char *src_path, const char *so_path,
                         const char *lib_dir, const char *src_root,
                         const char *mode_opt)
{
    char *argv[16];
    int n = 0;
    argv[n++] = g_ibmic;
    if (mode_opt != NULL) {
        argv[n++] = (char *)"--mode";
        argv[n++] = (char *)mode_opt;
    }
    argv[n++] = (char *)"--include-dir";
    argv[n++] = g_inc_dir;
    argv[n++] = (char *)"--cc";
    argv[n++] = g_cc;
    if (lib_dir != NULL) {
        argv[n++] = (char *)"--lib-dir";
        argv[n++] = (char *)lib_dir;
    }
    if (src_root != NULL) {
        argv[n++] = (char *)"--src-root";
        argv[n++] = (char *)src_root;
    }
    argv[n++] = (char *)"-o";
    argv[n++] = (char *)so_path;
    argv[n++] = (char *)src_path;
    argv[n] = NULL;
    return run_proc_quiet(argv);
}

static void rm_rf(const char *path)
{
    char *argv[] = {(char *)"rm", (char *)"-rf", (char *)path, NULL};
    (void)run_proc_quiet(argv);
}

static char ebcdic_to_ascii_ch(uint8_t b)
{
    if (b == 0x40u) return ' ';
    if (b == 0x60u) return '-';
    if (b == 0x61u) return '/';
    if (b == 0x4Fu || b == 0xBBu) return '|';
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

static int extract_ppc_pep_bytes(const char *trace_path, uint64_t base_addr,
                                 const uint8_t *init_bytes, size_t len,
                                 uint8_t *out_bytes)
{
    FILE *fp = fopen(trace_path, "rb");
    long sz;
    char *json;
    const char *p;

    if (fp == NULL || len == 0u || out_bytes == NULL) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    sz = ftell(fp);
    if (sz <= 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    json = (char *)malloc((size_t)sz + 1u);
    if (json == NULL) { fclose(fp); return -1; }
    if (fread(json, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(json);
        fclose(fp);
        return -1;
    }
    json[sz] = '\0';
    fclose(fp);
    if (init_bytes != NULL) {
        memcpy(out_bytes, init_bytes, len);
    } else {
        memset(out_bytes, 0x40u, len);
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
                uint64_t a = addr + j;
                if (a >= base_addr && a < base_addr + len) {
                    unsigned int bv = 0u;
                    if (sscanf(hx + j * 2u, "%2x", &bv) == 1) {
                        out_bytes[a - base_addr] = (uint8_t)bv;
                    }
                }
            }
            p = vx;
        }
        p = end_arr + 1;
    }
    free(json);
    return 0;
}

static int extract_ppc_pep_str(const char *trace_path, uint64_t base_addr,
                               const uint8_t *init_bytes, size_t len,
                               char *out_str, size_t out_cap)
{
    uint8_t *buf;
    size_t i;
    if (out_str == NULL || out_cap <= len) return -1;
    buf = (uint8_t *)malloc(len);
    if (buf == NULL) return -1;
    if (extract_ppc_pep_bytes(trace_path, base_addr, init_bytes, len, buf) != 0) {
        free(buf);
        return -1;
    }
    for (i = 0u; i < len; i++) {
        out_str[i] = ebcdic_to_ascii_ch(buf[i]);
    }
    out_str[len] = '\0';
    while (len > 0u && out_str[len - 1u] == ' ') out_str[--len] = '\0';
    free(buf);
    return 0;
}

/* ============================================================================
 * 1. BCBS DDS / Large FRF (>128 fields) / 27x132 *DS4 DSPF / PRTF Continuations
 * ============================================================================ */
static void test_bcbs_dds_and_frf(void)
{
    char dir[] = "/tmp/step18_dds_XXXXXX";
    char frf_path[PATH_MAX], pf_path[PATH_MAX], dspf_path[PATH_MAX], prtf_path[PATH_MAX];
    char err[256];
    IbmiStoreLayout layout;
    IbmiDspFile *ddef;
    IbmiPrtfDef pdef;
    const char *refs[1];

    CHECK(mkdtemp(dir) != NULL, "mkdtemp step18_dds");
    snprintf(frf_path, sizeof(frf_path), "%s/BIGFRFP.pf", dir);
    snprintf(pf_path, sizeof(pf_path), "%s/BCBSPOL.pf", dir);
    snprintf(dspf_path, sizeof(dspf_path), "%s/BCBS27D.dspf", dir);
    snprintf(prtf_path, sizeof(prtf_path), "%s/BCBSRPT.prtf", dir);

    /* 1A: Build a 250-field Field Reference File (> IBMI_STORE_MAX_FIELDS=128) */
    {
        FILE *fp = fopen(frf_path, "wb");
        int i;
        CHECK(fp != NULL, "open BIGFRFP.pf");
        if (fp != NULL) {
            fprintf(fp, "     A          R BIGFRFR                   TEXT('Large FRF' -\n");
            fprintf(fp, "     A                                      ' continuation')\n");
            for (i = 1; i <= 248; i++) {
                fprintf(fp, "     A            FRF%03d       10A\n", i);
            }
            fprintf(fp, "     A            POLNO         10A         COLHDG('Policy Number')\n");
            fprintf(fp, "     A            PREMAMT       11P 2       COLHDG('Premium')\n");
            fclose(fp);
        }
    }

    /* 1B: Data PF referencing tail fields 249 & 250 of BIGFRFP + multi-line TEXT */
    CHECK(write_text(pf_path,
        "     A                                      REF(BIGFRFP)\n"
        "     A          R BCBSPOLR                  TEXT('BCBS Policy Master' -\n"
        "     A                                      ' Table')\n"
        "     A            POLNO     R               TEXT('Policy' +\n"
        "     A                                      ' Key')\n"
        "     A            PREMAMT   R\n"
        "     A          K POLNO\n") == 0, "write BCBSPOL.pf");

    refs[0] = frf_path;
    CHECK(ibmi_dds_parse(pf_path, refs, 1u, &layout, err, sizeof(err)) == 0,
          "parse BCBSPOL.pf with 250-field FRF: %s", err);
    CHECK(layout.field_count == 2u, "BCBSPOL field_count=%zu", layout.field_count);
    CHECK(layout.field_count == 2u && layout.fields[0].length == 10u
          && layout.fields[1].type == IBMI_FIELD_PACKED
          && layout.fields[1].digits == 11u && layout.fields[1].decimals == 2u,
          "BCBSPOL resolved FRF tail fields POLNO(10A) & PREMAMT(11P2)");

    /* 1C: 27x132 *DS4 DSPF with >100 fields referencing BIGFRFP */
    {
        FILE *fp = fopen(dspf_path, "wb");
        int i;
        CHECK(fp != NULL, "open BCBS27D.dspf");
        if (fp != NULL) {
            fprintf(fp, "     A                                      DSPSIZ(27 132 *DS4)\n");
            fprintf(fp, "     A                                      REF(BIGFRFP)\n");
            fprintf(fp, "     A          R SCRN27\n");
            fprintf(fp, "     A            POLNO     R        B  2 10\n");
            fprintf(fp, "     A            PREMAMT   R        O  2 30\n");
            for (i = 1; i <= 105; i++) {
                int row = 3 + ((i - 1) / 5);
                int col = 2 + ((i - 1) % 5) * 24;
                fprintf(fp, "     A            F%03d          10A  O %2d%3d\n", i, row, col);
            }
            fclose(fp);
        }
    }
    ddef = (IbmiDspFile *)calloc(1u, sizeof(*ddef));
    CHECK(ddef != NULL, "calloc IbmiDspFile");
    if (ddef != NULL) {
        CHECK(ibmi_dsp_parse_file(ddef, dspf_path, refs, 1u, err, sizeof(err)) == 0,
              "parse 27x132 *DS4 DSPF with 107 fields + 250-field FRF: %s", err);
        CHECK(ddef->rows == 27u && ddef->cols == 132u,
              "DSPF dimensions expected 27x132, got %ux%u", ddef->rows, ddef->cols);
        CHECK(ddef->format_count == 1u && ddef->formats[0].field_count == 107u,
              "DSPF field_count expected 107, got %u",
              ddef->format_count ? (unsigned)ddef->formats[0].field_count : 0u);
        free(ddef);
    }

    /* 1D: PRTF DDS with multi-line '-'/'+' continuation */
    {
        const char *prtf_dds =
            "     A          R RPTHDR                    SKIPB(1)\n"
            "     A                                      TEXT('BCBS Annual' -\n"
            "     A                                      ' Statement')\n"
            "     A                                     2'BLUECROSS INSURANCE REPORT'\n"
            "     A            RPOLNO        10A       50\n"
            "     A            RPREM         11P 2     70\n";
        CHECK(write_text(prtf_path, prtf_dds) == 0, "write BCBSRPT.prtf");
        CHECK(ibmi_prtf_parse_dds(prtf_dds, "BCBSRPT", &pdef, err, sizeof(err)) == 0,
              "parse BCBSRPT.prtf with multi-line continuations: %s", err);
    }
    CHECK(pdef.fmt_count == 1u && pdef.fmts[0].field_count >= 2u,
          "BCBSRPT.prtf parsed %zu fields",
          pdef.fmt_count ? pdef.fmts[0].field_count : 0u);

    rm_rf(dir);
}

/* ============================================================================
 * 2. BCBS RPGLE & CLLE Language Extensions E2E
 * ============================================================================ */
static void test_bcbs_lang_extensions(void)
{
    char dir[] = "/tmp/step18_lang_XXXXXX";
    char pf_path[PATH_MAX], rpg_path[PATH_MAX], rpg_so[PATH_MAX];
    char cl_path[PATH_MAX], cl_so[PATH_MAX];
    char lib_spec[PATH_MAX], err[512];
    char out_buf[80];
    IbmiJob job;
    IbmiCallArg args[1];

    CHECK(mkdtemp(dir) != NULL, "mkdtemp step18_lang");
    snprintf(pf_path, sizeof(pf_path), "%s/CUST18PF.pf", dir);
    snprintf(rpg_path, sizeof(rpg_path), "%s/BCBSLANG.rpgle", dir);
    snprintf(rpg_so, sizeof(rpg_so), "%s/BCBSLANG.pgm.so", dir);
    snprintf(cl_path, sizeof(cl_path), "%s/BCBSCL18.clle", dir);
    snprintf(cl_so, sizeof(cl_so), "%s/BCBSCL18.pgm.so", dir);

    CHECK(write_text(pf_path,
        "     A          R CUST18R\n"
        "     A            CCODE         10A\n"
        "     A            CAMT           9P 2\n") == 0, "write CUST18PF.pf");

    /* 2A: CHAR(32767), LIKEREC in DCL-PI/DCL-PR, CLOSE *ALL, INDDS subfield by-ref */
    CHECK(write_text(rpg_path,
        "**FREE\n"
        "ctl-opt dftactgrp(*no) actgrp(*new);\n"
        "dcl-f CUST18PF usage(*input) usropn;\n"
        "dcl-pi *n;\n"
        "  pOut char(64);\n"
        "end-pi;\n"
        "dcl-ds indDs;\n"
        "  errFlag ind pos(31);\n"
        "end-ds;\n"
        "dcl-ds rec likerec(CUST18R : *all);\n"
        "dcl-s bigBuf char(32767);\n"
        "dcl-s rslt char(20);\n"
        "bigBuf = 'OK32K';\n"
        "rec.CCODE = 'POL-18';\n"
        "rec.CAMT = 425.50;\n"
        "errFlag = *off;\n"
        "tripInd(errFlag);\n"
        "rslt = fmtRec(rec);\n"
        "close *all;\n"
        "if errFlag;\n"
        "  pOut = %trim(bigBuf) + '|' + %trim(rslt) + '|IND=1';\n"
        "else;\n"
        "  pOut = %trim(bigBuf) + '|' + %trim(rslt) + '|IND=0';\n"
        "endif;\n"
        "*inlr = *on;\n"
        "return;\n"
        "dcl-proc tripInd;\n"
        "  dcl-pi *n;\n"
        "    pInd ind;\n"
        "  end-pi;\n"
        "  pInd = *on;\n"
        "end-proc;\n"
        "dcl-proc fmtRec;\n"
        "  dcl-pi *n char(20);\n"
        "    pRec likerec(CUST18R : *all) const;\n"
        "  end-pi;\n"
        "  return %trim(pRec.CCODE) + ':' + %trim(%char(pRec.CAMT));\n"
        "end-proc;\n") == 0, "write BCBSLANG.rpgle");

    CHECK(compile_to_so(rpg_path, rpg_so, dir, dir, NULL) == 0,
          "compile BCBSLANG.rpgle");

    /* 2B: CLLE DOFOR loop (INS850C / INSSETLIB pattern) */
    CHECK(write_text(cl_path,
        "PGM PARM(&OUT)\n"
        "DCL VAR(&OUT) TYPE(*CHAR) LEN(32)\n"
        "DCL VAR(&I) TYPE(*INT) LEN(4)\n"
        "DCL VAR(&SUM) TYPE(*INT) LEN(4) VALUE(0)\n"
        "DCL VAR(&S) TYPE(*CHAR) LEN(10)\n"
        "DOFOR VAR(&I) FROM(1) TO(19) BY(3)\n"
        "  CHGVAR VAR(&SUM) VALUE(&SUM + &I)\n"
        "ENDDO\n"
        "CHGVAR VAR(&S) VALUE(&SUM)\n"
        "CHGVAR VAR(&OUT) VALUE('DOFOR=' *TCAT &S)\n"
        "ENDPGM\n") == 0, "write BCBSCL18.clle");

    CHECK(compile_to_so(cl_path, cl_so, dir, dir, "clle") == 0,
          "compile BCBSCL18.clle (DOFOR)");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S18L=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add S18L: %s", err);

    memset(out_buf, ' ', 64u);
    out_buf[64] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out_buf;
    args[0].size = 64u;
    CHECK(ibmi_job_call_native(&job, "S18L", "BCBSLANG", args, 1u, err, sizeof(err)) == 0,
          "call BCBSLANG: %s", err);
    {
        size_t n = 64u;
        while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
    }
    CHECK(strcmp(out_buf, "OK32K|POL-18:425.50|IND=1") == 0,
          "BCBSLANG expected 'OK32K|POL-18:425.50|IND=1', got '%s'", out_buf);

    memset(out_buf, ' ', 32u);
    out_buf[32] = '\0';
    args[0].ptr = out_buf;
    args[0].size = 32u;
    CHECK(ibmi_job_call_native(&job, "S18L", "BCBSCL18", args, 1u, err, sizeof(err)) == 0,
          "call BCBSCL18: %s", err);
    {
        size_t n = 32u;
        while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
    }
    CHECK(strcmp(out_buf, "DOFOR=70") == 0,
          "BCBSCL18 DOFOR expected 'DOFOR=70', got '%s'", out_buf);

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* ============================================================================
 * 3. Side-by-Side PUB400 Ground-Truth Differential Oracles (ppcrun == ibmic)
 * ============================================================================ */
static void test_pub400_oracle_bcbs18dt(void)
{
    char dir[] = "/tmp/step18_dt_XXXXXX";
    char so_path[PATH_MAX], tr_path[PATH_MAX], lib_spec[PATH_MAX];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char ppc_out[96], ibmic_out[96], err[512];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    int has_savf;
    const char *expected =
        "100-1240229-1250228-1240229-366-1240229-1125.49-1175.52";
    char sp80[161];
    IbmiJob job;
    IbmiCallArg args[1];
    size_t i;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/step18/ROBKRAUDYB_S18_ORACLE.savf",
             (cdir != NULL && cdir[0] != '\0') ? cdir : "..");
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);
    has_savf = (access(savf_path, R_OK) == 0);
    if (!has_savf) {
        printf("  [skip: external PUB400 ppcrun oracle (step18); set IBMI_CORPUS_DIR]\n");
    }

    for (i = 0u; i < 80u; i++) { sp80[i * 2u] = '4'; sp80[i * 2u + 1u] = '0'; }
    sp80[160] = '\0';

    CHECK(mkdtemp(dir) != NULL, "mkdtemp BCBS18DT");
    snprintf(so_path, sizeof(so_path), "%s/BCBS18DT.pgm.so", dir);
    snprintf(tr_path, sizeof(tr_path), "%s/BCBS18DT.json", dir);

    ppc_out[0] = '\0';
    if (has_savf) {
        char *ppc_argv[] = {
            g_ppcrun, (char *)"--no-recording",
            (char *)"--lib", savf_arg,
            (char *)"--pgm", (char *)"ROBKRAUDYB/BCBS18DT",
            (char *)"--entry", (char *)"PEP",
            (char *)"--pep-arg", sp80,
            (char *)"--services", (char *)"auto",
            (char *)"--trace", tr_path,
            NULL
        };
        CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 BCBS18DT *PGM");
        CHECK(extract_ppc_pep_str(tr_path, 0x00300280ULL, NULL, 80u,
                                  ppc_out, sizeof(ppc_out)) == 0,
              "extract ppcrun BCBS18DT pOut");
    }

    CHECK(compile_to_so("tests/step18/BCBS18DT.pgm.rpgle", so_path,
                        "tests/step18", "tests/step18", NULL) == 0,
          "compile tests/step18/BCBS18DT.pgm.rpgle -> .pgm.so");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S18DT=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0,
          "add S18DT: %s", err);
    memset(ibmic_out, ' ', 80u);
    ibmic_out[80] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = ibmic_out;
    args[0].size = 80u;
    CHECK(ibmi_job_call_native(&job, "S18DT", "BCBS18DT", args, 1u, err, sizeof(err)) == 0,
          "call ibmic BCBS18DT: %s", err);
    {
        size_t n = 80u;
        while (n > 0u && ibmic_out[n - 1u] == ' ') ibmic_out[--n] = '\0';
    }
    CHECK(strcmp(ibmic_out, expected) == 0,
          "BCBS18DT exact ibmic oracle expected '%s', got '%s'", expected, ibmic_out);
    if (has_savf) {
        CHECK(strcmp(ppc_out, ibmic_out) == 0,
              "BCBS18DT zero-drift parity: ppcrun='%s' vs ibmic='%s'", ppc_out, ibmic_out);
    }
    ibmi_job_free(&job);
    rm_rf(dir);
}

static void test_pub400_oracle_bcbs18or(void)
{
    char dir[] = "/tmp/step18_or_XXXXXX";
    char so_path[PATH_MAX], tr_path[PATH_MAX], lib_spec[PATH_MAX];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char ppc_out[80], ibmic_out[80], err[512];
    uint8_t ppc_zoned[9], ibmic_zoned[9];
    uint8_t init_zoned[9];
    char ppc_zstr[10], ibmic_zstr[10];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    int has_savf;
    const char *expected = "8/26/26|125.50|890.25|70|120.00|Y";
    char sp64[129];
    IbmiJob job;
    IbmiCallArg args[2];
    size_t i;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/step18/ROBKRAUDYB_S18_ORACLE.savf",
             (cdir != NULL && cdir[0] != '\0') ? cdir : "..");
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);
    has_savf = (access(savf_path, R_OK) == 0);
    if (!has_savf) {
        printf("  [skip: external PUB400 ppcrun oracle (step18); set IBMI_CORPUS_DIR]\n");
    }

    for (i = 0u; i < 64u; i++) { sp64[i * 2u] = '4'; sp64[i * 2u + 1u] = '0'; }
    sp64[128] = '\0';
    memset(init_zoned, 0xF0u, sizeof(init_zoned));

    CHECK(mkdtemp(dir) != NULL, "mkdtemp BCBS18OR");
    snprintf(so_path, sizeof(so_path), "%s/BCBS18OR.pgm.so", dir);
    snprintf(tr_path, sizeof(tr_path), "%s/BCBS18OR.json", dir);

    ppc_out[0] = '\0';
    ppc_zstr[0] = '\0';
    if (has_savf) {
        char *ppc_argv[] = {
            g_ppcrun, (char *)"--no-recording",
            (char *)"--lib", savf_arg,
            (char *)"--pgm", (char *)"ROBKRAUDYB/BCBS18OR",
            (char *)"--entry", (char *)"PEP",
            (char *)"--pep-arg", sp64,
            (char *)"--pep-arg", (char *)"f0f0f0f0f0f0f0f0f0",
            (char *)"--services", (char *)"auto",
            (char *)"--trace", tr_path,
            NULL
        };
        CHECK(run_proc_quiet(ppc_argv) == 0, "ppcrun PUB400 BCBS18OR *PGM");
        CHECK(extract_ppc_pep_str(tr_path, 0x00300280ULL, NULL, 64u,
                                  ppc_out, sizeof(ppc_out)) == 0,
              "extract ppcrun BCBS18OR pOut");
        CHECK(extract_ppc_pep_bytes(tr_path, 0x003000B0ULL, init_zoned, 9u,
                                    ppc_zoned) == 0,
              "extract ppcrun BCBS18OR pZoned");
        for (i = 0u; i < 9u; i++) ppc_zstr[i] = ebcdic_to_ascii_ch(ppc_zoned[i]);
        ppc_zstr[9] = '\0';
    }

    CHECK(compile_to_so("tests/step18/BCBS18OR.pgm.rpgle", so_path,
                        "tests/step18", "tests/step18", NULL) == 0,
          "compile tests/step18/BCBS18OR.pgm.rpgle -> .pgm.so");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S18OR=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0,
          "add S18OR: %s", err);
    memset(ibmic_out, ' ', 64u);
    ibmic_out[64] = '\0';
    memset(ibmic_zoned, '0', 9u);
    memset(args, 0, sizeof(args));
    args[0].ptr = ibmic_out;
    args[0].size = 64u;
    args[1].ptr = ibmic_zoned;
    args[1].size = 9u;
    CHECK(ibmi_job_call_native(&job, "S18OR", "BCBS18OR", args, 2u, err, sizeof(err)) == 0,
          "call ibmic BCBS18OR: %s", err);
    {
        size_t n = 64u;
        while (n > 0u && ibmic_out[n - 1u] == ' ') ibmic_out[--n] = '\0';
    }
    for (i = 0u; i < 9u; i++) {
        uint8_t b = ibmic_zoned[i];
        ibmic_zstr[i] = (b >= 0xF0u && b <= 0xF9u) ? (char)('0' + (b - 0xF0u)) : (char)b;
    }
    ibmic_zstr[9] = '\0';

    CHECK(strcmp(ibmic_out, expected) == 0,
          "BCBS18OR exact ibmic pOut expected '%s', got '%s'", expected, ibmic_out);
    CHECK(strcmp(ibmic_zstr, "000088475") == 0,
          "BCBS18OR ibmic pZoned expected '000088475' (884.75), got '%s'", ibmic_zstr);
    if (has_savf) {
        CHECK(strcmp(ppc_out, ibmic_out) == 0,
              "BCBS18OR pOut zero-drift parity: ppcrun='%s' vs ibmic='%s'", ppc_out, ibmic_out);
        CHECK(strcmp(ppc_zstr, ibmic_zstr) == 0,
              "BCBS18OR pZoned zero-drift parity: ppcrun='%s' vs ibmic='%s'", ppc_zstr, ibmic_zstr);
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

    test_bcbs_dds_and_frf();
    test_bcbs_lang_extensions();
    test_pub400_oracle_bcbs18dt();
    test_pub400_oracle_bcbs18or();

    printf("step18_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
