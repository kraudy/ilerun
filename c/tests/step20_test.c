/* Step 20 Verification Suite — MIT Release Hardening, Fail-Closed Compiler,
 * Security Auth Enforcement, PostgreSQL Hygiene/Collation, & Negative Oracles:
 *
 * 1. Fail-Closed Compiler Gates (ibmic):
 *    - %NULLIND, XML-INTO, EXCEPT, O-specs, and FLOAT(4|8) MUST fail closed
 *      (exit != 0, RNF7499 sev 30) by default, and succeed ONLY when
 *      --allow-unsupported is explicitly passed.
 *
 * 2. Real IBM i Compiler & Runtime Semantic Fixes E2E:
 *    - LIKE(base : +delta) and LIKE(base : -delta) (immediate & deferred)
 *    - TEST(DE) *ISO / TEST(TE) *HMS / TEST(ZE) on valid & invalid inputs
 *    - Fixed-format MOVE right-adjustment vs MOVEL left-adjustment
 *    - Exact calendar %DIFF(*MONTHS / *YEARS) across leap/month boundaries
 *    - EXEC SQL SET: SET OPTION + SET SCHEMA succeed; unsupported SET fails closed
 *
 * 3. ibmitermd Built-In Authentication & RCE Lockdown (Live HTTP):
 *    - Unconfigured daemon (no token, no --allow-unauthenticated-dev) -> 401 on /api/
 *    - Token-configured daemon (--api-token): missing/wrong token -> 401, valid
 *      Authorization: Bearer <token> -> 200, /healthz -> 200.
 *
 * 4. PostgreSQL Session Hygiene, Collation Parity & DDS DFT Metadata:
 *    - IbmiPgPool release invokes reset_session (CLOSE ALL + pg_advisory_unlock_all)
 *      and discards dirty connections when reset_session fails.
 *    - ibmi_pg_build_create_sql_ex(use_ebcdic37=1) applies COLLATE "<sch>"."ebcdic37"
 *      to character columns directly in CREATE TABLE DDL (RLA == SQL ordering).
 *    - DDS DFT(...) propagates through REFFLD and persists in IbmiStore manifest.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int g_pass = 0;
static int g_fail = 0;
static char g_ibmic[PATH_MAX] = "build/ibmic";
static char g_ibmitermd[PATH_MAX] = "build/ibmitermd";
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
    fprintf(stderr, "FAIL [step20_test.c:%d]: ", line);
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

static void rm_rf(const char *path)
{
    char *argv[] = {(char *)"rm", (char *)"-rf", (char *)path, NULL};
    (void)run_proc_quiet(argv);
}

/* ============================================================================
 * 1. Fail-Closed Compiler Gates (ibmic)
 * ============================================================================ */
static void test_fail_closed_compiler_gates(void)
{
    char dir[] = "/tmp/step20_fc_XXXXXX";
    const struct {
        const char *name;
        const char *src;
    } cases[] = {
        {"NULLIND",
         "**free\n"
         "dcl-s x char(5);\n"
         "if %nullind(x); x = 'Y'; endif;\n"
         "*inlr = *on;\n"},
        {"XMLINTO",
         "**free\n"
         "dcl-s x char(10);\n"
         "xml-into x %xml('<x>hi</x>');\n"
         "*inlr = *on;\n"},
        {"EXCEPT",
         "**free\n"
         "except hdr;\n"
         "*inlr = *on;\n"},
        {"OSPEC",
         "**free\n"
         "*inlr = *on;\n"
         "     OQSYSPRT   E            HDR\n"},
        {"FLOAT4",
         "**free\n"
         "dcl-s f float(4);\n"
         "f = 1.5;\n"
         "*inlr = *on;\n"}
    };
    size_t i;

    CHECK(mkdtemp(dir) != NULL, "mkdtemp fail-closed");
    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char src_p[PATH_MAX], c_p[PATH_MAX];
        snprintf(src_p, sizeof(src_p), "%s/%s.rpgle", dir, cases[i].name);
        snprintf(c_p, sizeof(c_p), "%s/%s.c", dir, cases[i].name);
        CHECK(write_text(src_p, cases[i].src) == 0, "write %s", cases[i].name);
        {
            char *def_argv[] = {
                g_ibmic, (char *)"--emit-c",
                (char *)"--include-dir", g_inc_dir,
                (char *)"-o", c_p, src_p, NULL
            };
            char *opt_argv[] = {
                g_ibmic, (char *)"--emit-c", (char *)"--allow-unsupported",
                (char *)"--include-dir", g_inc_dir,
                (char *)"-o", c_p, src_p, NULL
            };
            CHECK(run_proc_quiet(def_argv) != 0,
                  "%s MUST fail closed by default", cases[i].name);
            CHECK(run_proc_quiet(opt_argv) == 0,
                  "%s succeeds only with --allow-unsupported", cases[i].name);
        }
    }
    rm_rf(dir);
}

/* ============================================================================
 * 2. Real Compiler & Runtime Semantic Fixes E2E
 * ============================================================================ */
static void test_semantic_fixes_e2e(void)
{
    char dir[] = "/tmp/step20_sem_XXXXXX";
    char src_p[PATH_MAX], so_p[PATH_MAX], lib_spec[PATH_MAX];
    char out[128], err[512];
    IbmiJob job;
    IbmiCallArg args[1];

    static const char *sem_rpg =
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp(*new) datfmt(*iso);\n"
        "dcl-pi *n;\n"
        "  pOut char(120);\n"
        "end-pi;\n"
        "dcl-s baseCh   char(5);\n"
        "dcl-s plusCh   like(baseCh : +4);\n"
        "dcl-s minusCh  like(baseCh : -2);\n"
        "dcl-s fwdCh    like(lateCh : +3);\n"
        "dcl-s lateCh   char(6);\n"
        "dcl-s basePk   packed(5:2);\n"
        "dcl-s plusPk   like(basePk : +2);\n"
        "dcl-s dOk      packed(8:0) inz(20261013);\n"
        "dcl-s dBad     packed(8:0) inz(20260230);\n"
        "dcl-s dNeg     packed(8:0) inz(-20261013);\n"
        "dcl-s tOk      char(8) inz('23:59:59');\n"
        "dcl-s tBad     char(8) inz('25:10:00');\n"
        "dcl-s tIsoBad  char(8) inz('12:30:00');\n"
        "dcl-s zBad     char(26) inz('2026-03-01 12.30.00.000000');\n"
        "dcl-s teFlags  char(7) inz('');\n"
        "dcl-s m1       int(10);\n"
        "dcl-s m2       int(10);\n"
        "dcl-s y1       int(10);\n"
        "dcl-s y2       int(10);\n"
        "dcl-s sqlFlags char(4) inz('');\n"
        "\n"
        "plusPk = 12345.67;\n"
        "test(de) *iso dOk;\n"
        "if not %error; teFlags = %trimr(teFlags) + '1'; else; teFlags = %trimr(teFlags) + '0'; endif;\n"
        "test(de) *iso dBad;\n"
        "if %error; teFlags = %trimr(teFlags) + '1'; else; teFlags = %trimr(teFlags) + '0'; endif;\n"
        "test(de) *iso dNeg;\n"
        "if %error; teFlags = %trimr(teFlags) + '1'; else; teFlags = %trimr(teFlags) + '0'; endif;\n"
        "test(te) *hms tOk;\n"
        "if not %error; teFlags = %trimr(teFlags) + '1'; else; teFlags = %trimr(teFlags) + '0'; endif;\n"
        "test(te) *hms tBad;\n"
        "if %error; teFlags = %trimr(teFlags) + '1'; else; teFlags = %trimr(teFlags) + '0'; endif;\n"
        "test(te) *iso tIsoBad;\n"
        "if %error; teFlags = %trimr(teFlags) + '1'; else; teFlags = %trimr(teFlags) + '0'; endif;\n"
        "test(ze) zBad;\n"
        "if %error; teFlags = %trimr(teFlags) + '1'; else; teFlags = %trimr(teFlags) + '0'; endif;\n"
        "\n"
        "m1 = %diff(d'2026-03-01' : d'2025-03-01' : *months);\n"
        "m2 = %diff(d'2026-02-28' : d'2025-03-01' : *months);\n"
        "y1 = %diff(d'2026-03-01' : d'2025-03-01' : *years);\n"
        "y2 = %diff(d'2026-02-28' : d'2025-03-01' : *years);\n"
        "\n"
        "exec sql set option commit = *none;\n"
        "if sqlcode = 0; sqlFlags = %trimr(sqlFlags) + '1'; else; sqlFlags = %trimr(sqlFlags) + '0'; endif;\n"
        "exec sql set schema sales20;\n"
        "if sqlcode = 0; sqlFlags = %trimr(sqlFlags) + '1'; else; sqlFlags = %trimr(sqlFlags) + '0'; endif;\n"
        "exec sql set schema sales20 extra_junk;\n"
        "if sqlcode = -104; sqlFlags = %trimr(sqlFlags) + '1'; else; sqlFlags = %trimr(sqlFlags) + '0'; endif;\n"
        "exec sql set transaction isolation level serializable;\n"
        "if sqlcode = -104; sqlFlags = %trimr(sqlFlags) + '1'; else; sqlFlags = %trimr(sqlFlags) + '0'; endif;\n"
        "\n"
        "pOut = %trim(%char(%len(plusCh))) + ',' + %trim(%char(%len(minusCh))) + ','\n"
        "     + %trim(%char(%len(fwdCh))) + ',' + %trim(%char(plusPk)) + '|'\n"
        "     + %trim(teFlags) + '|'\n"
        "     + %trim(%char(m1)) + ',' + %trim(%char(m2)) + ','\n"
        "     + %trim(%char(y1)) + ',' + %trim(%char(y2)) + '|'\n"
        "     + %trim(sqlFlags);\n"
        "*inlr = *on;\n"
        "return;\n";

    static const char *move_rpg =
        "     H DFTACTGRP(*NO)\n"
        "     D pOut            S            120A\n"
        "     D code6           S              6A\n"
        "     D code6p          S              6A\n"
        "     D dstL            S              6A\n"
        "     D dstR2           S              5A\n"
        "     D keyDs           DS\n"
        "     D  dsSub6                 1      6A\n"
        "     D  dsHi4                  1      4A\n"
        "     D  dsLo2                  5      6A\n"
        "     D  dsSubL                 7     12A\n"
        "     D  dsSubP                13     18A\n"
        "     D dFixBad         S              8P 0 INZ(20261345)\n"
        "     C     *ENTRY        PLIST\n"
        "     C                   PARM                    pOut\n"
        "     C                   MOVEL     '2026'        code6\n"
        "     C                   MOVE      '99'          code6\n"
        "     C                   EVAL      code6p = '202699'\n"
        "     C                   MOVE(P)   '99'          code6p\n"
        "     C                   EVAL      dstL = '123456'\n"
        "     C                   MOVEL     'AB'          dstL\n"
        "     C                   MOVE      '1234567'     dstR2\n"
        "     C                   MOVEL     '2026'        dsSub6\n"
        "     C                   MOVE      '99'          dsSub6\n"
        "     C                   EVAL      dsSubL = '123456'\n"
        "     C                   MOVEL     'AB'          dsSubL\n"
        "     C                   EVAL      dsSubP = '202699'\n"
        "     C                   MOVE(P)   '77'          dsSubP\n"
        "     C     *ISO          TEST(DE)                dFixBad\n"
        "     C                   EVAL      pOut = '[' + code6 + ']|[' + code6p +\n"
        "     C                             ']|[' + dstL + ']|[' + dstR2 + ']|' +\n"
        "     C                             %CHAR(%ERROR) + '|[' + dsSub6 + ':' +\n"
        "     C                             dsHi4 + ':' + dsLo2 + ']|[' +\n"
        "     C                             dsSubL + ']|[' + dsSubP + ']'\n"
        "     C                   EVAL      *INLR = *ON\n"
        "     C                   RETURN\n";

    CHECK(mkdtemp(dir) != NULL, "mkdtemp sem fixes");
    snprintf(src_p, sizeof(src_p), "%s/SEM20.sqlrpgle", dir);
    snprintf(so_p, sizeof(so_p), "%s/SEM20.pgm.so", dir);
    CHECK(write_text(src_p, sem_rpg) == 0, "write SEM20.sqlrpgle");
    {
        char *argv[] = {
            g_ibmic, (char *)"--sql",
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"-o", so_p, src_p, NULL
        };
        CHECK(run_proc_quiet(argv) == 0, "compile SEM20.sqlrpgle");
    }

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S20=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add S20: %s", err);

    memset(out, ' ', 120u);
    out[120] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = out;
    args[0].size = 120u;
    CHECK(ibmi_job_call_native(&job, "S20", "SEM20", args, 1u, err, sizeof(err)) == 0,
          "call SEM20: %s", err);
    {
        size_t n = 120u;
        while (n > 0u && out[n - 1u] == ' ') out[--n] = '\0';
    }
    CHECK(strcmp(out, "9,3,9,12345.67|1111111|12,11,1,0|1111") == 0,
          "SEM20 output expected '9,3,9,12345.67|1111111|12,11,1,0|1111', got '%s'", out);
    CHECK(strcmp(job.pg_schema, "SALES20") == 0 && strcmp(job.curlib, "SALES20") == 0,
          "EXEC SQL SET SCHEMA updated job.pg_schema='%s' and job.curlib='%s' to 'SALES20'",
          job.pg_schema, job.curlib);

    /* Fixed-format MOVE/MOVEL no-pad vs MOVE(P) + fixed-format *ISO TEST(DE) */
    snprintf(src_p, sizeof(src_p), "%s/MOVE20.rpgle", dir);
    snprintf(so_p, sizeof(so_p), "%s/MOVE20.pgm.so", dir);
    CHECK(write_text(src_p, move_rpg) == 0, "write MOVE20.rpgle");
    {
        char *argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"-o", so_p, src_p, NULL
        };
        CHECK(run_proc_quiet(argv) == 0, "compile MOVE20.rpgle");
    }
    memset(out, ' ', 120u);
    out[120] = '\0';
    args[0].ptr = out;
    args[0].size = 120u;
    CHECK(ibmi_job_call_native(&job, "S20", "MOVE20", args, 1u, err, sizeof(err)) == 0,
          "call MOVE20: %s", err);
    {
        size_t n = 120u;
        while (n > 0u && out[n - 1u] == ' ') out[--n] = '\0';
    }
    CHECK(strcmp(out, "[202699]|[    99]|[AB3456]|[34567]|1|[202699:2026:99]|[AB3456]|[    77]") == 0,
          "MOVE/MOVE(P)/MOVEL scalar+DS/TEST got '%s'", out);

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* ============================================================================
 * 3. ibmitermd Built-In Auth & Fail-Closed RCE Protection (Live HTTP)
 * ============================================================================ */
static int tcp_http_exchange(uint16_t port, const char *req, char *resp, size_t cap)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    size_t req_len = strlen(req), sent = 0u, tot = 0u;
    struct timeval tv;
    if (fd < 0) return -1;
    tv.tv_sec = 3;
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
        ssize_t w = send(fd, req + sent, req_len - sent, 0);
        if (w <= 0) { close(fd); return -1; }
        sent += (size_t)w;
    }
    while (tot + 1u < cap) {
        ssize_t r = recv(fd, resp + tot, cap - 1u - tot, 0);
        if (r <= 0) break;
        tot += (size_t)r;
    }
    resp[tot] = '\0';
    close(fd);
    return tot > 0u ? 0 : -1;
}

static uint16_t wait_for_port_key(const char *err_log, const char *key)
{
    int tries;
    size_t klen = strlen(key);
    for (tries = 0; tries < 50; tries++) {
        FILE *fp = fopen(err_log, "rb");
        if (fp != NULL) {
            char buf[4096];
            size_t nr = fread(buf, 1u, sizeof(buf) - 1u, fp);
            const char *p;
            fclose(fp);
            buf[nr] = '\0';
            p = strstr(buf, key);
            if (p != NULL) {
                unsigned long port = strtoul(p + klen, NULL, 10);
                if (port > 0u && port < 65536u) return (uint16_t)port;
            }
        }
        {
            struct timespec ts = {0, 50000000L};
            nanosleep(&ts, NULL);
        }
    }
    return 0u;
}

static uint16_t wait_for_http_port(const char *err_log)
{
    return wait_for_port_key(err_log, "http=");
}

static void test_ibmitermd_auth_fail_closed(void)
{
    char dir[] = "/tmp/step20_auth_XXXXXX";
    char err_log[PATH_MAX], lib_spec[PATH_MAX], resp[4096];
    pid_t pid;
    uint16_t port;

    CHECK(mkdtemp(dir) != NULL, "mkdtemp auth");
    snprintf(lib_spec, sizeof(lib_spec), "AUTHLIB=%s", dir);

    /* 3A: Default daemon (NO --api-token, NO --allow-unauthenticated-dev) -> 401 on /api/ */
    snprintf(err_log, sizeof(err_log), "%s/err_unconf.log", dir);
    pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        int efd = open(err_log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        char *argv[] = {
            g_ibmitermd, (char *)"--bind", (char *)"127.0.0.1",
            (char *)"--http", (char *)"0",
            (char *)"--lib", lib_spec,
            (char *)"--curlib", (char *)"AUTHLIB", NULL
        };
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        if (efd >= 0) { (void)dup2(efd, STDERR_FILENO); close(efd); }
        execv(g_ibmitermd, argv);
        _exit(127);
    }
    CHECK(pid > 0, "spawn unconfigured ibmitermd");
    port = wait_for_http_port(err_log);
    CHECK(port > 0u, "unconfigured ibmitermd listening on port %u", (unsigned)port);
    if (port > 0u) {
        CHECK(tcp_http_exchange(port,
                "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                resp, sizeof(resp)) == 0 && strstr(resp, "200 OK") != NULL,
              "GET /healthz returns 200 OK: %.80s", resp);
        CHECK(tcp_http_exchange(port,
                "POST /api/cl HTTP/1.1\r\nHost: localhost\r\nContent-Length: 19\r\n"
                "Connection: close\r\n\r\n{\"cmd\":\"DSPLIBL\"}  ",
                resp, sizeof(resp)) == 0 && strstr(resp, "401 Unauthorized") != NULL,
              "Unconfigured daemon MUST fail closed with 401 on /api/cl: %.120s", resp);
        CHECK(tcp_http_exchange(port,
                "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                resp, sizeof(resp)) == 0 && strstr(resp, "401 Unauthorized") != NULL,
              "Unconfigured daemon MUST fail closed with 401 on /ws: %.120s", resp);
    }
    if (pid > 0) {
        int st = 0;
        kill(pid, SIGTERM);
        (void)waitpid(pid, &st, 0);
    }

    /* 3B: Token-configured daemon (--api-token secret+step20-tok) + raw TCP 5250 locked down */
    snprintf(err_log, sizeof(err_log), "%s/err_tok.log", dir);
    pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        int efd = open(err_log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        char *argv[] = {
            g_ibmitermd, (char *)"--bind", (char *)"127.0.0.1",
            (char *)"--http", (char *)"0",
            (char *)"--tcp", (char *)"0",
            (char *)"--api-token", (char *)"secret+step20-tok",
            (char *)"--lib", lib_spec,
            (char *)"--curlib", (char *)"AUTHLIB", NULL
        };
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        if (efd >= 0) { (void)dup2(efd, STDERR_FILENO); close(efd); }
        execv(g_ibmitermd, argv);
        _exit(127);
    }
    CHECK(pid > 0, "spawn token-protected ibmitermd");
    port = wait_for_http_port(err_log);
    CHECK(port > 0u, "token-protected ibmitermd listening on port %u", (unsigned)port);
    if (port > 0u) {
        CHECK(tcp_http_exchange(port,
                "POST /api/cl HTTP/1.1\r\nHost: localhost\r\nContent-Length: 17\r\n"
                "Connection: close\r\n\r\n{\"cmd\":\"DSPLIBL\"}",
                resp, sizeof(resp)) == 0 && strstr(resp, "401 Unauthorized") != NULL,
              "Missing Bearer token -> 401: %.120s", resp);
        CHECK(tcp_http_exchange(port,
                "POST /api/cl HTTP/1.1\r\nHost: localhost\r\n"
                "Authorization: Bearer wrong-token\r\nContent-Length: 17\r\n"
                "Connection: close\r\n\r\n{\"cmd\":\"DSPLIBL\"}",
                resp, sizeof(resp)) == 0 && strstr(resp, "401 Unauthorized") != NULL,
              "Wrong Bearer token -> 401: %.120s", resp);
        CHECK(tcp_http_exchange(port,
                "POST /api/cl HTTP/1.1\r\nHost: localhost\r\n"
                "Authorization: Bearer secret+step20-tok\r\nContent-Length: 17\r\n"
                "Connection: close\r\n\r\n{\"cmd\":\"DSPLIBL\"}",
                resp, sizeof(resp)) == 0 && strstr(resp, "200 OK") != NULL,
              "Valid Bearer token -> 200 OK: %.120s", resp);
        CHECK(tcp_http_exchange(port,
                "GET /ws?token=secret%2Bstep20-tok HTTP/1.1\r\n"
                "Host: localhost\r\nConnection: close\r\n\r\n",
                resp, sizeof(resp)) == 0 && strstr(resp, "401 Unauthorized") != NULL,
              "Query-string ?token= MUST be rejected with 401 (no secrets in URL/logs): %.120s", resp);
        CHECK(tcp_http_exchange(port,
                "GET /ws HTTP/1.1\r\nHost: localhost\r\n"
                "Sec-WebSocket-Protocol: ibmi5250, ibmi-auth.secret+step20-tok\r\n"
                "Connection: close\r\n\r\n",
                resp, sizeof(resp)) == 0 && strstr(resp, "400 Bad Request") != NULL,
              "Valid Sec-WebSocket-Protocol ibmi-auth.<token> passes auth (reaches 400 non-upgrade, not 401): %.120s", resp);
        CHECK(tcp_http_exchange(port,
                "GET /ws HTTP/1.1\r\nHost: localhost\r\n"
                "Sec-WebSocket-Protocol: ibmi5250, ibmi-auth-b64u.c2VjcmV0K3N0ZXAyMC10b2s\r\n"
                "Connection: close\r\n\r\n",
                resp, sizeof(resp)) == 0 && strstr(resp, "400 Bad Request") != NULL,
              "Valid Sec-WebSocket-Protocol ibmi-auth-b64u.<b64u> passes auth (reaches 400 non-upgrade, not 401): %.120s", resp);
        CHECK(tcp_http_exchange(port,
                "GET /ws HTTP/1.1\r\nHost: localhost\r\n"
                "Sec-WebSocket-Protocol: ibmi5250, ibmi-auth.wrong-tok\r\n"
                "Connection: close\r\n\r\n",
                resp, sizeof(resp)) == 0 && strstr(resp, "401 Unauthorized") != NULL,
              "Wrong Sec-WebSocket-Protocol token MUST fail closed with 401: %.120s", resp);
        {
            uint16_t tcp_p = wait_for_port_key(err_log, "tcp=");
            CHECK(tcp_p > 0u, "token-protected daemon bound tcp port %u", (unsigned)tcp_p);
            if (tcp_p > 0u) {
                CHECK(tcp_http_exchange(tcp_p, "{\"type\":\"snapshot\"}\n",
                                        resp, sizeof(resp)) == 0
                      && strstr(resp, "unauthenticated raw 5250 TCP disabled") != NULL,
                      "Raw TCP 5250 MUST fail closed without --allow-unauthenticated-dev: %.120s",
                      resp);
            }
        }
    }
    if (pid > 0) {
        int st = 0;
        kill(pid, SIGTERM);
        (void)waitpid(pid, &st, 0);
    }
    rm_rf(dir);
}

/* ============================================================================
 * 4. PostgreSQL Pool Session Reset, Collation Parity & DDS DFT Metadata
 * ============================================================================ */
typedef struct {
    int connects;
    int disconnects;
    int resets;
    int fail_reset;
} MockPgCtx;

static int mock_connect(void *u, const char *ci, unsigned ct, unsigned st,
                        IbmiPgClient **out, char *err, size_t esz)
{
    MockPgCtx *m = (MockPgCtx *)u;
    (void)ci; (void)ct; (void)st; (void)err; (void)esz;
    m->connects++;
    *out = (IbmiPgClient *)(uintptr_t)(0x1000u + (unsigned)m->connects);
    return 0;
}

static int mock_ensure(void *u, IbmiPgClient *c, int *rec, char *err, size_t esz)
{
    (void)u; (void)c; (void)err; (void)esz;
    if (rec != NULL) *rec = 0;
    return 0;
}

static int mock_in_tx(void *u, const IbmiPgClient *c)
{
    (void)u; (void)c;
    return 0;
}

static int mock_rollback(void *u, IbmiPgClient *c, char *err, size_t esz)
{
    (void)u; (void)c; (void)err; (void)esz;
    return 0;
}

static void mock_disconnect(void *u, IbmiPgClient *c)
{
    MockPgCtx *m = (MockPgCtx *)u;
    (void)c;
    m->disconnects++;
}

static int mock_reset_session(void *u, IbmiPgClient *c, char *err, size_t esz)
{
    MockPgCtx *m = (MockPgCtx *)u;
    (void)c;
    m->resets++;
    if (m->fail_reset) {
        snprintf(err, esz, "simulated reset failure");
        return -1;
    }
    return 0;
}

static void test_pg_hygiene_collation_and_dds_dft(void)
{
    char dir[] = "/tmp/step20_pg_XXXXXX";
    char ref_p[PATH_MAX], pf_p[PATH_MAX], st_p[PATH_MAX], ddl[4096], err[256];
    IbmiStoreLayout layout;
    IbmiStore *st = NULL;
    MockPgCtx mctx;
    IbmiPgPoolOps ops;
    IbmiPgPoolConfig pcfg;
    IbmiPgPool *pool = NULL;
    IbmiPgClient *c1 = NULL, *c2 = NULL;
    const char *refs[1];

    /* 4A: IbmiPgPool release invokes reset_session and discards on failure */
    memset(&mctx, 0, sizeof(mctx));
    memset(&ops, 0, sizeof(ops));
    ops.connect = mock_connect;
    ops.ensure_connected = mock_ensure;
    ops.in_transaction = mock_in_tx;
    ops.rollback = mock_rollback;
    ops.disconnect = mock_disconnect;
    ops.reset_session = mock_reset_session;
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.max_conns = 2u;
    CHECK(ibmi_pg_pool_create_with_ops("mock", &pcfg, &ops, &mctx, &pool,
                                       err, sizeof(err)) == 0,
          "create mock pg pool: %s", err);
    CHECK(ibmi_pg_pool_acquire(pool, &c1, NULL, err, sizeof(err)) == 0 && c1 != NULL,
          "acquire c1");
    ibmi_pg_pool_release(pool, c1);
    CHECK(mctx.resets == 1 && mctx.disconnects == 0,
          "release invoked reset_session (resets=%d, disc=%d)", mctx.resets, mctx.disconnects);
    /* Reacquire reuses clean connection; failing reset_session MUST discard it */
    CHECK(ibmi_pg_pool_acquire(pool, &c2, NULL, err, sizeof(err)) == 0 && c2 == c1,
          "reacquire reused clean connection");
    mctx.fail_reset = 1;
    ibmi_pg_pool_release(pool, c2);
    CHECK(mctx.resets == 2 && mctx.disconnects == 1,
          "failed reset_session discarded dirty connection (resets=%d, disc=%d)",
          mctx.resets, mctx.disconnects);
    ibmi_pg_pool_destroy(pool);

    /* 4B: DDS DFT(...) + REFFLD propagation + Store manifest persistence + PG ebcdic37 column collation */
    CHECK(mkdtemp(dir) != NULL, "mkdtemp pg/dds");
    snprintf(ref_p, sizeof(ref_p), "%s/REF20.pf.dds", dir);
    snprintf(pf_p, sizeof(pf_p), "%s/ART20.pf.dds", dir);
    snprintf(st_p, sizeof(st_p), "%s/ART20", dir);
    CHECK(write_text(ref_p,
        "     A          R RREF\n"
        "     A            VATCDE         1A         DFT('2')\n") == 0,
        "write REF20.pf.dds");
    CHECK(write_text(pf_p,
        "     A                                      REF(REF20)\n"
        "     A          R RART\n"
        "     A            ARTID          6A\n"
        "     A            ARVAT     R               REFFLD(VATCDE)\n"
        "     A            ARNOTE        30A         VARLEN(30)\n"
        "     A            ARQTY          7P 0\n"
        "     A          K ARTID\n") == 0,
        "write ART20.pf.dds");
    refs[0] = ref_p;
    CHECK(ibmi_dds_parse(pf_p, refs, 1u, &layout, err, sizeof(err)) == 0,
          "parse ART20 with REF20: %s", err);
    CHECK(layout.field_count == 4u && layout.fields[1].has_dft == 1u
          && strcmp(layout.fields[1].dft_value, "2") == 0,
          "DDS DFT('2') propagated via REFFLD (has_dft=%u val='%s')",
          (unsigned)layout.fields[1].has_dft, layout.fields[1].dft_value);
    CHECK(ibmi_store_create(&layout, st_p, err, sizeof(err)) == 0,
          "create ART20 store: %s", err);
    CHECK(ibmi_store_open(st_p, IBMI_STORE_INPUT, &st, err, sizeof(err)) == IBMI_STORE_OK,
          "open ART20 store: %s", err);
    {
        const IbmiStoreLayout *ly = ibmi_store_layout(st);
        CHECK(ly != NULL && ly->field_count == 4u && ly->fields[1].has_dft == 1u
              && strcmp(ly->fields[1].dft_value, "2") == 0,
              "manifest.json persisted DDS DFT('2')");
    }
    ibmi_store_close(st);

    /* Ensure VARLEN/VARCHAR column explicitly exercises IBMI_FIELD_VARCHAR collation. */
    layout.fields[2].type = IBMI_FIELD_VARCHAR;
    CHECK(ibmi_pg_build_create_sql_ex("nwapp", "ART20", &layout, 1,
                                      ddl, sizeof(ddl)) == 0,
          "build PG CREATE TABLE DDL with use_ebcdic37=1");
    CHECK(strstr(ddl, "\"artid\" TEXT COLLATE \"nwapp\".\"ebcdic37\" NOT NULL") != NULL,
          "CHAR column has ebcdic37 collation for RLA==SQL parity: %s", ddl);
    CHECK(strstr(ddl, "\"arvat\" TEXT COLLATE \"nwapp\".\"ebcdic37\" NOT NULL") != NULL,
          "second CHAR column has ebcdic37 collation: %s", ddl);
    CHECK(strstr(ddl, "\"arnote\" TEXT COLLATE \"nwapp\".\"ebcdic37\" NOT NULL") != NULL,
          "VARCHAR (VARLEN) column has ebcdic37 collation for RLA==SQL parity: %s", ddl);

    rm_rf(dir);
}

/* ============================================================================
 * 5. Unmodified PUB400 SAMCO DAT002 — True Side-by-Side ppcrun == ibmic Parity
 *    (Valid 20261013, Invalid 20261345, Negative -20261013 through _QRNX_DT_CHK)
 * ============================================================================ */
static int extract_ppc_bytes(const char *trace_path, uint64_t base_addr,
                             uint8_t *buf, size_t len, uint8_t init_fill)
{
    FILE *fp = fopen(trace_path, "rb");
    long sz;
    char *json;
    const char *p;
    if (fp == NULL || buf == NULL || len == 0u) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    sz = ftell(fp);
    if (sz <= 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    json = (char *)malloc((size_t)sz + 1u);
    if (json == NULL) { fclose(fp); return -1; }
    if (fread(json, 1u, (size_t)sz, fp) != (size_t)sz) {
        free(json); fclose(fp); return -1;
    }
    json[sz] = '\0';
    fclose(fp);
    memset(buf, init_fill, len);
    p = json;
    while ((p = strstr(p, "\"mem_writes\":[")) != NULL) {
        const char *end_arr = strchr(p, ']');
        if (end_arr == NULL) break;
        while (p < end_arr) {
            const char *hx = strstr(p, "\"hex\":\"");
            const char *hx_end, *vx;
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
                if (addr + j >= base_addr && addr + j < base_addr + len) {
                    char pair[3] = { hx[j * 2u], hx[j * 2u + 1u], '\0' };
                    buf[(addr + j) - base_addr] = (uint8_t)strtoul(pair, NULL, 16);
                }
            }
            p = vx + 1;
        }
        p = end_arr + 1;
    }
    free(json);
    return 0;
}

static void ebcdic_to_ascii_str(const uint8_t *eb, size_t len, char *out)
{
    static const char *digits = "0123456789";
    size_t i;
    for (i = 0u; i < len; i++) {
        uint8_t b = eb[i];
        if (b >= 0xF0u && b <= 0xF9u) out[i] = digits[b - 0xF0u];
        else if (b == 0x60u) out[i] = '-';
        else if (b == 0x40u) out[i] = ' ';
        else out[i] = '?';
    }
    out[len] = '\0';
}

static void test_samco_dat002_test_de_paths(void)
{
    static const struct {
        const char *label;
        const char *pep_hex;
        uint8_t pk[5];
        const char *want_date;
        int16_t want_ind;
    } cases[3] = {
        { "VALID_20261013", "020261013f", { 0x02u, 0x02u, 0x61u, 0x01u, 0x3Fu }, "2026-10-13", 0 },
        { "INVAL_20261345", "020261345f", { 0x02u, 0x02u, 0x61u, 0x34u, 0x5Fu }, "          ", -1 },
        { "NEG_20261013",   "020261013d", { 0x02u, 0x02u, 0x61u, 0x01u, 0x3Du }, "          ", -1 }
    };
    char dir[] = "/tmp/step20_dat002_XXXXXX";
    char so_p[PATH_MAX], tr_p[PATH_MAX], lib_spec[PATH_MAX], err[256];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32], dat002_src[PATH_MAX];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    const char *croot = (cdir != NULL && cdir[0] != '\0') ? cdir : "..";
    IbmiJob job;
    size_t ci;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/samco/ROBKRAUDYB_SAMCO_ORACLE.savf", croot);
    snprintf(dat002_src, sizeof(dat002_src), "%s/c/tests/samco/DAT002.pgm.rpgle", croot);
    if (access(savf_path, R_OK) != 0 || access(dat002_src, R_OK) != 0) {
        printf("  [skip: external PUB400 ppcrun oracle (step20 DAT002); set IBMI_CORPUS_DIR]\n");
        return;
    }
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);

    CHECK(mkdtemp(dir) != NULL, "mkdtemp dat002");
    snprintf(so_p, sizeof(so_p), "%s/DAT002.pgm.so", dir);
    {
        char *argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"-o", so_p,
            dat002_src, NULL
        };
        CHECK(run_proc_quiet(argv) == 0, "compile unmodified DAT002.pgm.rpgle");
    }

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S20D=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add S20D: %s", err);

    for (ci = 0u; ci < 3u; ci++) {
        uint8_t ppc_date_eb[10], ppc_ind_be[2], ppc_sql_eb[5];
        char ppc_date[16], ppc_sql[8];
        int16_t ppc_ind;
        uint8_t in_pk[5];
        char out_date[16], out_sqlst[8], fn_name[140], sp_name[130], msg_txt[74];
        int16_t dat8_ind = 0, date_ind = 9;
        IbmiCallArg args[8];

        snprintf(tr_p, sizeof(tr_p), "%s/dat002_%s.json", dir, cases[ci].label);
        {
            char *ppc_argv[] = {
                g_ppcrun,
                (char *)"--lib", savf_arg,
                (char *)"--pgm", (char *)"DAT002",
                (char *)"--pep-arg", (char *)cases[ci].pep_hex,
                (char *)"--pep-arg", (char *)"40404040404040404040",
                (char *)"--pep-arg", (char *)"0000",
                (char *)"--pep-arg", (char *)"0009",
                (char *)"--pep-arg", (char *)"4040404040",
                (char *)"--pep-arg", (char *)"40404040",
                (char *)"--pep-arg", (char *)"40404040",
                (char *)"--pep-arg", (char *)"0000",
                (char *)"--trace", tr_p, NULL
            };
            CHECK(run_proc_quiet(ppc_argv) == 0,
                  "ppcrun PUB400 DAT002 (%s)", cases[ci].label);
        }
        CHECK(extract_ppc_bytes(tr_p, 0x3000B0ULL, ppc_date_eb, 10u, 0x40u) == 0
              && extract_ppc_bytes(tr_p, 0x3000F0ULL, ppc_ind_be, 2u, 0x00u) == 0
              && extract_ppc_bytes(tr_p, 0x300110ULL, ppc_sql_eb, 5u, 0x40u) == 0,
              "extract ppcrun DAT002 (%s) outputs", cases[ci].label);
        ebcdic_to_ascii_str(ppc_date_eb, 10u, ppc_date);
        ebcdic_to_ascii_str(ppc_sql_eb, 5u, ppc_sql);
        ppc_ind = (int16_t)(((uint16_t)ppc_ind_be[0] << 8) | (uint16_t)ppc_ind_be[1]);

        memcpy(in_pk, cases[ci].pk, 5u);
        memset(out_date, ' ', sizeof(out_date)); out_date[10] = '\0';
        memset(out_sqlst, ' ', sizeof(out_sqlst)); out_sqlst[5] = '\0';
        memset(fn_name, ' ', sizeof(fn_name));
        memset(sp_name, ' ', sizeof(sp_name));
        memset(msg_txt, 0, sizeof(msg_txt));
        memset(args, 0, sizeof(args));
        args[0].ptr = in_pk;     args[0].size = 5u;   args[0].flags = IBMI_ARG_IN;
        args[1].ptr = out_date;  args[1].size = 10u;  args[1].flags = IBMI_ARG_INOUT;
        args[2].ptr = &dat8_ind; args[2].size = 2u;   args[2].flags = IBMI_ARG_IN;
        args[3].ptr = &date_ind; args[3].size = 2u;   args[3].flags = IBMI_ARG_INOUT;
        args[4].ptr = out_sqlst; args[4].size = 5u;   args[4].flags = IBMI_ARG_INOUT;
        args[5].ptr = fn_name;   args[5].size = 139u; args[5].flags = IBMI_ARG_IN;
        args[6].ptr = sp_name;   args[6].size = 128u; args[6].flags = IBMI_ARG_IN;
        args[7].ptr = msg_txt;   args[7].size = 72u;  args[7].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&job, "S20D", "DAT002", args, 8u, err, sizeof(err)) == 0,
              "call ibmic DAT002 (%s): %s", cases[ci].label, err);

        CHECK(memcmp(ppc_date, out_date, 10u) == 0
              && memcmp(ppc_date, cases[ci].want_date, 10u) == 0,
              "DAT002 (%s) date parity: ppcrun='%s' vs ibmic='%.10s' (want '%s')",
              cases[ci].label, ppc_date, out_date, cases[ci].want_date);
        CHECK(ppc_ind == date_ind && ppc_ind == cases[ci].want_ind,
              "DAT002 (%s) date_ind parity: ppcrun=%d vs ibmic=%d (want %d)",
              cases[ci].label, (int)ppc_ind, (int)date_ind, (int)cases[ci].want_ind);
        CHECK(memcmp(ppc_sql, out_sqlst, 5u) == 0 && strcmp(ppc_sql, "00000") == 0,
              "DAT002 (%s) SQL_State parity: ppcrun='%s' vs ibmic='%.5s'",
              cases[ci].label, ppc_sql, out_sqlst);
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
        } else if (strcmp(argv[i], "--ibmitermd") == 0 && i + 1 < argc) {
            snprintf(g_ibmitermd, sizeof(g_ibmitermd), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            snprintf(g_ppcrun, sizeof(g_ppcrun), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            snprintf(g_inc_dir, sizeof(g_inc_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            snprintf(g_cc, sizeof(g_cc), "%s", argv[++i]);
        }
    }

    test_fail_closed_compiler_gates();
    test_semantic_fixes_e2e();
    test_ibmitermd_auth_fail_closed();
    test_pg_hygiene_collation_and_dds_dft();
    test_samco_dat002_test_de_paths();

    printf("step20_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
