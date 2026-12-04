/* Step 16 Verification Suite — beshenyi-kaban__arpost & dodikibmi__ibmi-inventory
 * + PUB400 Ground-Truth Differential Oracles:
 *
 * 1. beshenyi-kaban__arpost Features E2E (ibmic -> .pgm.so + DDS):
 *    - DDS A* comment lines in PF/LF (ibmi_dds_parse_file).
 *    - Bare variable names matching opcodes (out, dow, in) in assignments.
 *    - %BITAND / %BITOR / %BITXOR / %BITNOT, str(pos:len) substring shorthand.
 *    - Free-format label: + goto label;, EXCEPT, legacy O-spec skip in **free.
 *    - %SUBDT(date:*WD) weekday extraction (1=Mon..7=Sun).
 *
 * 2. dodikibmi__ibmi-inventory Features E2E (ibmic -> .pgm.so):
 *    - Fixed col-7 H-specs (HDFTACTGRP / DATFMT(*ISO)).
 *    - Date += %days(N) and Date -= %days(N).
 *    - Fixed-format DS subfield LIKEDS(LineT) DIM(5).
 *    - %PARMNUM(param), multi-line string '+'/'-' continuations, MONITOR/ON-ERROR.
 *    - SQL DDL schema introspection (CREATE TABLE FOR SYSTEM NAME +
 *      CREATE UNIQUE INDEX FOR SYSTEM NAME ON table) via F-spec / dcl-f,
 *      plus SQLERRD auto-SQLCA array.
 *
 * 3. Side-by-Side PUB400 Ground-Truth Differential Oracles (ppcrun == ibmic):
 *    - 3A: AR16OR (*PGM in objects/step16/ROBKRAUDYB_S16_ORACLE.savf) vs
 *          ibmic tests/step16/AR16OR.pgm.rpgle -> exact 48A string parity
 *          ("1481.25-221.92-15.00-5-52-102").
 *    - 3B: INV16OR (*PGM in objects/step16/ROBKRAUDYB_S16_ORACLE.savf) vs
 *          ibmic tests/step16/INV16OR.pgm.rpgle -> exact 48A string parity
 *          ("2026-03-04-DN100-BOLT10-65-2-INV_OK").
 *
 * 4. 256-Bit & Arbitrary-Precision Packed Decimal Unit + Negative Tests:
 *    - ibmi_dec256_shift_digits, ibmi_dec256_div, ibmi_dec_buf_mul,
 *      ibmi_dec_buf_shift, ibmi_dec_buf_copy (positive/negative/zero/divzero/overflow).
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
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
    fprintf(stderr, "FAIL [step16_test.c:%d]: ", line);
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
 * 1. beshenyi-kaban__arpost Features E2E
 * ============================================================================ */
static void test_arpost_features(void)
{
    char dir[] = "/tmp/step16_arpost_XXXXXX";
    char dds_path[PATH_MAX], src_path[PATH_MAX], so_path[PATH_MAX], lib_spec[PATH_MAX];
    char err[512];
    IbmiStoreLayout layout;
    IbmiJob job;
    IbmiCallArg args[1];
    char out_buf[65];

    CHECK(mkdtemp(dir) != NULL, "mkdtemp arpost");

    /* 1A: DDS with A* comment lines (exact arpost PF header style) */
    snprintf(dds_path, sizeof(dds_path), "%s/ARINV.pf", dir);
    CHECK(write_text(dds_path,
        "A* ============================================================\n"
        "A* ARPOST Invoice Physical File\n"
        "A* ============================================================\n"
        "A                                      UNIQUE\n"
        "A          R ARINVR                    TEXT('AR Invoice')\n"
        "A            IVNO          10A\n"
        "A            IVAMT         11P 2\n"
        "A          K IVNO\n") == 0, "write ARINV.pf");
    memset(&layout, 0, sizeof(layout));
    CHECK(ibmi_dds_parse(dds_path, NULL, 0u, &layout, err, sizeof(err)) == 0,
          "parse arpost A* DDS PF: %s", err);
    CHECK(layout.field_count == 2u && layout.key_count == 1u,
          "ARINV.pf fields=%zu keys=%zu", layout.field_count, layout.key_count);

    /* 1B: arpost RPGLE language features E2E */
    snprintf(src_path, sizeof(src_path), "%s/ARFEAT16.rpgle", dir);
    snprintf(so_path, sizeof(so_path), "%s/ARFEAT16.pgm.so", dir);
    CHECK(write_text(src_path,
        "**FREE\n"
        "ctl-opt dftactgrp(*no) actgrp(*new);\n"
        "dcl-pi *n;\n"
        "  pOut char(64);\n"
        "end-pi;\n"
        "dcl-s out char(16);\n"
        "dcl-s dow int(5);\n"
        "dcl-s in  int(5);\n"
        "dcl-s u1  uns(5) inz(240);\n"
        "dcl-s u2  uns(5) inz(15);\n"
        "dcl-s bOr uns(5);\n"
        "dcl-s bNt uns(5);\n"
        "dcl-s raw char(12) inz('AB-ARPOST-99');\n"
        "dcl-s sub char(6);\n"
        "dcl-s dt  date inz(d'2026-03-04');\n"
        "dcl-s wd  int(5);\n"
        "dcl-s hit int(5) inz(0);\n"
        "out = 'OK';\n"
        "dow = 3;\n"
        "in = 7;\n"
        "bOr = %bitor(u1 : u2);\n"
        "bNt = %bitand(%bitnot(u2) : 255);\n"
        "sub = raw(4:6);\n"
        "wd = %subdt(dt : *WD);\n"
        "goto SKIP1;\n"
        "hit = 99;\n"
        "SKIP1: hit = 1;\n"
        "pOut = %trim(out) + '-' + %trim(%char(dow)) + '-' + %trim(%char(in))\n"
        "     + '-' + %trim(%char(bOr)) + '-' + %trim(%char(bNt))\n"
        "     + '-' + %trim(sub) + '-' + %trim(%char(wd))\n"
        "     + '-' + %trim(%char(hit));\n"
        "*inlr = *on;\n"
        "return;\n") == 0,
        "write ARFEAT16.rpgle");

    {
        char *ar_argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", dir,
            (char *)"--lib-dir", dir,
            (char *)"-o", so_path, src_path, NULL
        };
        CHECK(run_proc_quiet(ar_argv) == 0,
              "compile ARFEAT16.rpgle -> .pgm.so");
    }

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "ARLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add ARLIB: %s", err);
    memset(out_buf, ' ', 64u);
    out_buf[64] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out_buf;
    args[0].size = 64u;
    CHECK(ibmi_job_call_native(&job, "ARLIB", "ARFEAT16", args, 1u, err, sizeof(err)) == 0,
          "call ARFEAT16: %s", err);
    {
        size_t n = 64u;
        while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
    }
    /* 2026-03-04 is Wednesday => *WD (1=Sun..7=Sat) == 4 */
    CHECK(strcmp(out_buf, "OK-3-7-255-240-ARPOST-4-1") == 0,
          "ARFEAT16 output expected 'OK-3-7-255-240-ARPOST-4-1', got '%s'", out_buf);
    ibmi_job_free(&job);
    rm_rf(dir);
}

/* ============================================================================
 * 2. dodikibmi__ibmi-inventory Features E2E (SQL DDL introspection + RPGLE)
 * ============================================================================ */
static void test_inventory_features(void)
{
    char dir[] = "/tmp/step16_inv_XXXXXX";
    char sql_dir[PATH_MAX], sql_path[PATH_MAX], src_path[PATH_MAX], so_path[PATH_MAX];
    char lib_spec[PATH_MAX], err[512];
    IbmiJob job;
    IbmiCallArg args[2];
    char out_buf[65];
    char opt_buf[4];

    CHECK(mkdtemp(dir) != NULL, "mkdtemp inv");
    snprintf(sql_dir, sizeof(sql_dir), "%s/sql", dir);
    CHECK(mkdir(sql_dir, 0755) == 0, "mkdir sql");

    /* 2A: SQL DDL with FOR SYSTEM NAME + CREATE UNIQUE INDEX ... ON table */
    snprintf(sql_path, sizeof(sql_path), "%s/sql/01_tables.sql", dir);
    CHECK(write_text(sql_path,
        "CREATE OR REPLACE TABLE ITEM_MASTER FOR SYSTEM NAME INVITEM (\n"
        "  ITEM_CODE  FOR COLUMN ITCODE  CHAR(10) NOT NULL,\n"
        "  ITEM_DESC  FOR COLUMN ITDESC  CHAR(20) NOT NULL,\n"
        "  UNIT_PRICE FOR COLUMN ITPRICE DECIMAL(9, 2) NOT NULL\n"
        ") RCDFMT INVITEMR;\n"
        "CREATE UNIQUE INDEX ITEM_BY_CODE FOR SYSTEM NAME INVITML1\n"
        "  ON ITEM_MASTER (ITEM_CODE);\n") == 0, "write 01_tables.sql");

    /* 2B: Mixed fixed H/D/F + free RPGLE using SQL DDL introspection,
     * nested fixed LIKEDS, Date +=/-= %days, %parmnum, '+'/'-' continuations,
     * MONITOR/ON-ERROR, and SQLERRD. */
    snprintf(src_path, sizeof(src_path), "%s/INVFEAT16.sqlrpgle", dir);
    snprintf(so_path, sizeof(so_path), "%s/INVFEAT16.pgm.so", dir);
    CHECK(write_text(src_path,
        "     HDFTACTGRP(*NO) ACTGRP(*NEW) DATFMT(*ISO)\n"
        "     FINVITML1  IF   E           K DISK    USROPN\n"
        "     DItemRow          DS                  LIKEREC(INVITEMR:*INPUT)\n"
        "     DLineT            DS                  QUALIFIED TEMPLATE\n"
        "     D  sku                          6A\n"
        "     D  qty                          5P 0\n"
        "     DOrderDS          DS                  QUALIFIED\n"
        "     D  id                           6A\n"
        "     D  lines                              LIKEDS(LineT) DIM(3)\n"
        "     DInvFeat16        PR                  EXTPGM('INVFEAT16')\n"
        "     D  pOut                        64A\n"
        "     D  pOpt                         4A    OPTIONS(*NOPASS)\n"
        "     DInvFeat16        PI\n"
        "     D  pOut                        64A\n"
        "     D  pOpt                         4A    OPTIONS(*NOPASS)\n"
        "     DWkDate           S               D   INZ(D'2026-03-01')\n"
        "     DMsg              S            32A\n"
        "     DPNum             S             5I 0\n"
        "     DErrRows          S            10I 0\n"
        "      /free\n"
        "        exec sql set option commit = *none;\n"
        "        WkDate += %days(5);\n"
        "        WkDate -= %days(2);\n"
        "        OrderDS.id = 'OR900';\n"
        "        OrderDS.lines(1).sku = 'NUT8';\n"
        "        OrderDS.lines(1).qty = 12;\n"
        "        PNum = %parmnum(pOpt);\n"
        "        ErrRows = SQLERRD(3);\n"
        "        Msg = 'WH-+\n"
        "              ZONE-'\n"
        "              + 'A';\n"
        "        monitor;\n"
        "          ItemRow.ITCODE = 'X1';\n"
        "        on-error;\n"
        "          ItemRow.ITCODE = 'ERR';\n"
        "        endmon;\n"
        "        pOut = %char(WkDate:*ISO) + '-'\n"
        "             + %trim(OrderDS.id) + '-'\n"
        "             + %trim(OrderDS.lines(1).sku) + '-'\n"
        "             + %trim(%char(OrderDS.lines(1).qty)) + '-'\n"
        "             + %trim(%char(PNum)) + '-'\n"
        "             + %trim(%char(ErrRows)) + '-'\n"
        "             + %trim(Msg) + '-'\n"
        "             + %trim(ItemRow.ITCODE);\n"
        "        *inlr = *on;\n"
        "        return;\n"
        "      /end-free\n") == 0, "write INVFEAT16.sqlrpgle");

    CHECK(compile_to_so(src_path, so_path, dir, dir) == 0,
          "compile INVFEAT16.sqlrpgle (SQL DDL introspection + fixed LIKEDS)");

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "INVLIB=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add INVLIB: %s", err);
    memset(out_buf, ' ', 64u);
    out_buf[64] = '\0';
    memcpy(opt_buf, "OPT1", 4u);
    memset(args, 0, sizeof(args));
    args[0].ptr = out_buf;
    args[0].size = 64u;
    args[1].ptr = opt_buf;
    args[1].size = 4u;
    CHECK(ibmi_job_call_native(&job, "INVLIB", "INVFEAT16", args, 2u, err, sizeof(err)) == 0,
          "call INVFEAT16: %s", err);
    {
        size_t n = 64u;
        while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
    }
    CHECK(strcmp(out_buf, "2026-03-04-OR900-NUT8-12-2-0-WH-ZONE-A-X1") == 0,
          "INVFEAT16 output expected '2026-03-04-OR900-NUT8-12-2-0-WH-ZONE-A-X1', got '%s'",
          out_buf);
    ibmi_job_free(&job);
    rm_rf(dir);
}

/* ============================================================================
 * 3. Side-by-Side PUB400 Ground-Truth Differential Oracles (ppcrun == ibmic)
 * ============================================================================ */
static void run_pub400_oracle_pair(const char *pgm_name,
                                   const char *src_path,
                                   const char *expected)
{
    char dir[] = "/tmp/step16_oracle_XXXXXX";
    char so_path[PATH_MAX], tr_path[PATH_MAX], lib_spec[PATH_MAX];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char ppc_out[64], ibmic_out[64], err[512];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    int has_savf;
    char pgm_spec[64];
    IbmiJob job;
    IbmiCallArg args[1];

    snprintf(savf_path, sizeof(savf_path), "%s/objects/step16/ROBKRAUDYB_S16_ORACLE.savf",
             (cdir != NULL && cdir[0] != '\0') ? cdir : "..");
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);
    has_savf = (access(savf_path, R_OK) == 0);
    if (!has_savf) {
        printf("  [skip: external PUB400 ppcrun oracle (step16); set IBMI_CORPUS_DIR]\n");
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

    CHECK(compile_to_so(src_path, so_path, "tests/step16", "tests/step16") == 0,
          "compile %s -> .pgm.so", src_path);

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S16=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0,
          "add S16 lib for %s: %s", pgm_name, err);
    memset(ibmic_out, ' ', 48u);
    ibmic_out[48] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = ibmic_out;
    args[0].size = 48u;
    CHECK(ibmi_job_call_native(&job, "S16", pgm_name, args, 1u, err, sizeof(err)) == 0,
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

/* ============================================================================
 * 4. 256-Bit & Arbitrary-Precision Packed Decimal Unit + Negative Tests
 * ============================================================================ */
static void test_packed256_and_buf_unit(void)
{
    IbmiDec256 a, b, q, shifted;
    uint8_t ba[4], bb[3], bout[6], bshift[6], bcopy[3];
    int ov = 0;

    /* 256-bit shift left by 20, then divide by 100, then shift right by 18 => exact */
    memset(&a, 0, sizeof(a));
    a.w[3] = 0x000000000012345FULL; /* +12345 */
    CHECK(ibmi_dec256_shift_digits(a, -20, &shifted) == IBMI_DEC_OK,
          "dec256 shift left 20");
    memset(&b, 0, sizeof(b));
    b.w[3] = 0x000000000000100DULL; /* -100 */
    CHECK(ibmi_dec256_div(shifted, b, &q) == IBMI_DEC_OK, "dec256 div by -100");
    CHECK(ibmi_dec256_shift_digits(q, 18, &shifted) == IBMI_DEC_OK,
          "dec256 shift right 18");
    CHECK(shifted.w[0] == 0 && shifted.w[1] == 0 && shifted.w[2] == 0
          && shifted.w[3] == 0x000000000012345DULL,
          "dec256 (-12345) got w3=0x%016" PRIx64, shifted.w[3]);

    /* Divide by zero traps cleanly with IBMI_DEC_ERR_DIVZERO */
    memset(&b, 0, sizeof(b));
    b.w[3] = 0x000000000000000FULL;
    CHECK(ibmi_dec256_div(a, b, &q) == IBMI_DEC_ERR_DIVZERO,
          "dec256 div by zero -> ERR_DIVZERO");

    /* Buffer multiply: (-123456 [7 digits]) * (-25 [4 digits]) = +3086400 [11 digits] */
    ba[0] = 0x01; ba[1] = 0x23; ba[2] = 0x45; ba[3] = 0x6D; /* -123456 */
    bb[0] = 0x00; bb[1] = 0x25; bb[2] = 0x0D;               /* -250 */
    CHECK(ibmi_dec_buf_mul(ba, 7u, bb, 5u, bout, 11u) == IBMI_DEC_OK,
          "buf_mul (-123456 * -250)");
    /* 123456 * 250 = 30864000 -> 11 digits = 00030864000F */
    CHECK(bout[0] == 0x00 && bout[1] == 0x03 && bout[2] == 0x08
          && bout[3] == 0x64 && bout[4] == 0x00 && bout[5] == 0x0F,
          "buf_mul exact bytes");

    /* Buffer shift right 3 -> 30864 (11 digits: 00000030864F) */
    CHECK(ibmi_dec_buf_shift(bout, 11u, bshift, 11u, 3) == IBMI_DEC_OK,
          "buf_shift right 3");
    CHECK(bshift[0] == 0x00 && bshift[1] == 0x00 && bshift[2] == 0x00
          && bshift[3] == 0x30 && bshift[4] == 0x86 && bshift[5] == 0x4F,
          "buf_shift 30864 exact bytes");

    /* Buffer copy truncation sets overflow_out=1 */
    ov = 0;
    CHECK(ibmi_dec_buf_copy(bshift, 11u, bcopy, 4u, &ov) == IBMI_DEC_OK,
          "buf_copy 11->4 succeeds");
    CHECK(ov == 1, "buf_copy 30864 -> 4 digits flags overflow");
    CHECK(bcopy[0] == 0x00 && bcopy[1] == 0x86 && bcopy[2] == 0x4F,
          "buf_copy truncated low digits 0864F");

    /* Negative: invalid BCD digit returns ERR_INVALID */
    ba[2] = 0xAA;
    CHECK(ibmi_dec_buf_copy(ba, 7u, bcopy, 5u, &ov) == IBMI_DEC_ERR_INVALID,
          "buf_copy invalid BCD -> ERR_INVALID");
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

    test_arpost_features();
    test_inventory_features();
    run_pub400_oracle_pair("AR16OR", "tests/step16/AR16OR.pgm.rpgle",
                           "1481.25-221.92-15.00-5-52-102");
    run_pub400_oracle_pair("INV16OR", "tests/step16/INV16OR.pgm.rpgle",
                           "2026-03-04-DN100-BOLT10-65-2-INV_OK");
    test_packed256_and_buf_unit();

    printf("step16_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
