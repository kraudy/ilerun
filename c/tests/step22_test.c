/* Step 22 Verification Suite — Security Hardening, Least-Privilege PG,
 * Fixed-Format RPG True Fail-Closed & Exact Money-Math PUB400 Differential Oracle:
 *
 * Mode A (offline / unit + live daemon + live PUB400 oracle):
 *   1. ibmitermd -> ppcrun Process/FD/Credential Isolation:
 *      - Verifies spawn_ppcrun_for_call delivers PostgreSQL conninfo ONLY via
 *        one-shot pipe fd 3 (--pg-fd 3), never in argv / /proc/<pid>/cmdline.
 *      - Verifies child environment has neither IBMI_PG_CONNINFO nor IBMI_API_TOKEN.
 *      - Verifies child inherits ZERO listener/client sockets (FD_CLOEXEC + sweep).
 *      - Verifies ppcrun --pg-fd directly parses pipe-delivered conninfo.
 *   2. WebSocket Sec-WebSocket-Protocol Auth & Log Hygiene:
 *      - Rejects legacy ?token= query param on /ws with 401.
 *      - Rejects wrong ibmi-auth.* / ibmi-auth-b64u.* subprotocols with 401.
 *      - Accepts valid ibmi-auth.<tok> and ibmi-auth-b64u.<b64u>, returning 101
 *        with ONLY "Sec-WebSocket-Protocol: ibmi5250" (never echoing the token).
 *      - Verifies daemon stderr logs contain zero ?token= or secret strings.
 *   3. SQL Pass-Through System-Function Blocklist & Db2 DEC() Truncation:
 *      - Rejects pg_read_file, "pg_read_file", pg_catalog.*, lo_import,
 *        current_setting, set_config, dblink, query_to_xml in SELECT and DML.
 *      - Verifies DEC(1.239, 5, 2) -> CAST(TRUNC(CAST(1.239 AS NUMERIC), 2) AS NUMERIC(5, 2)).
 *   4. Fixed-Format RPG True Fail-Closed (RNF7499 sev 30) & Named PLIST:
 *      - Verifies fixed O-spec, I-spec, D-spec F (scalar/DS/PI), UDS, local STATIC
 *        (free scalar/DS & fixed), KC cond indicator, AN/OR cols 7-8, resulting
 *        HI/LO/EQ indicators on ADD/CALL, PARM F1/F2, and undefined PLIST CALL
 *        all fail closed without --allow-unsupported.
 *      - Verifies valid named PLIST (MYPLIST + CALL 'SUB22' MYPLIST) executes E2E.
 *   5. Side-by-Side Live PUB400 MON22OR Money-Math Oracle (ppcrun == ibmic):
 *      - Executes real PUB400-compiled ROBKRAUDYB/MON22OR on ppcrun AND
 *        ibmic-compiled tests/step22/MON22OR.pgm.rpgle, asserting exact parity:
 *        "100.00|99.99|.333333|.1667|.1666|1.24|-1.24|1.23|1.23|3,-3,2|333333.33".
 *      - Direct unit checks on ibmi_rt_parse_dec128_round and ibmi_rt_dec128_cmp.
 *
 * Mode B (--pg-conninfo <live PG 18 ibmi_app conninfo>):
 *   6. Live PostgreSQL 18 Least-Privilege Role (ibmi_app) & Live DEC() Truncation:
 *      - Asserts current_setting('is_superuser') == 'off'.
 *      - Asserts PostgreSQL denies SELECT pg_read_file('/etc/passwd') (42501).
 *      - Executes translated DEC(1.239, 5, 2) and DEC(-1.239, 5, 2) on live PG 18
 *        and asserts Db2-compatible truncation toward zero ('1.23' and '-1.23').
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_rpc.h"
#include "ibmi_store_ops.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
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
static char g_pg_conninfo[1024] = "";

#define CHECK(cond, ...) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } \
} while (0)

static void rm_rf(const char *dir)
{
    pid_t pid = fork();
    if (pid == 0) {
        execlp("rm", "rm", "-rf", dir, (char *)NULL);
        _exit(127);
    }
    if (pid > 0) {
        int st = 0;
        (void)waitpid(pid, &st, 0);
    }
}

static int write_text_mode(const char *path, const char *text, mode_t mode)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) return -1;
    if (text != NULL && text[0] != '\0') {
        size_t n = strlen(text);
        if (fwrite(text, 1u, n, fp) != n) {
            fclose(fp);
            return -1;
        }
    }
    if (fclose(fp) != 0) return -1;
    if (mode != 0) {
        (void)chmod(path, mode);
    }
    return 0;
}

static int read_text_file(const char *path, char *out, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    size_t nr;
    if (fp == NULL || out == NULL || cap == 0u) {
        if (fp != NULL) fclose(fp);
        return -1;
    }
    nr = fread(out, 1u, cap - 1u, fp);
    out[nr] = '\0';
    fclose(fp);
    return 0;
}

static int run_proc_capture(char *const argv[], char *err_buf, size_t err_cap)
{
    int pfd[2];
    pid_t pid;
    int status = 0;
    size_t pos = 0u;

    if (err_buf != NULL && err_cap > 0u) err_buf[0] = '\0';
    if (pipe(pfd) != 0) return -1;
    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    if (err_buf != NULL && err_cap > 1u) {
        for (;;) {
            ssize_t r = read(pfd[0], err_buf + pos, err_cap - 1u - pos);
            if (r > 0) {
                pos += (size_t)r;
                if (pos >= err_cap - 1u) break;
            } else if (r == 0 || errno != EINTR) {
                break;
            }
        }
        err_buf[pos] = '\0';
    }
    close(pfd[0]);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int pick_free_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    socklen_t slen = (socklen_t)sizeof(sa);
    int port = -1;
    if (fd < 0) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0
            && getsockname(fd, (struct sockaddr *)&sa, &slen) == 0) {
        port = (int)ntohs(sa.sin_port);
    }
    close(fd);
    return port;
}

static int connect_local_port(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    struct timeval tv;
    if (fd < 0) return -1;
    tv.tv_sec = 4;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int wait_port_ready(int port, int max_ms)
{
    int elapsed = 0;
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 25000000L;
    while (elapsed < max_ms) {
        int fd = connect_local_port(port);
        if (fd >= 0) {
            close(fd);
            return 0;
        }
        nanosleep(&ts, NULL);
        elapsed += 25;
    }
    return -1;
}

static int send_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0u;
    while (sent < len) {
        ssize_t w = send(fd, p + sent, len - sent, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static int recv_http_headers(int fd, char *resp, size_t resp_cap)
{
    size_t pos = 0u;
    if (resp_cap == 0u) return -1;
    resp[0] = '\0';
    while (pos + 1u < resp_cap) {
        ssize_t r = recv(fd, resp + pos, resp_cap - 1u - pos, 0);
        if (r > 0) {
            pos += (size_t)r;
            resp[pos] = '\0';
            if (strstr(resp, "\r\n\r\n") != NULL) return 0;
        } else if (r == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    return pos > 0u ? 0 : -1;
}

/* Send a masked client-to-server WebSocket text frame (RFC 6455) */
static int send_ws_text_frame(int fd, const char *text)
{
    size_t n = strlen(text);
    uint8_t hdr[14];
    size_t hlen = 0u;
    uint8_t mask[4] = { 0x37u, 0xFAu, 0x21u, 0x3Du };
    uint8_t *payload;
    size_t i;
    int rc;

    hdr[hlen++] = 0x81u; /* FIN + TEXT */
    if (n < 126u) {
        hdr[hlen++] = (uint8_t)(0x80u | n);
    } else if (n < 65536u) {
        hdr[hlen++] = (uint8_t)(0x80u | 126u);
        hdr[hlen++] = (uint8_t)((n >> 8) & 0xFFu);
        hdr[hlen++] = (uint8_t)(n & 0xFFu);
    } else {
        return -1;
    }
    memcpy(hdr + hlen, mask, 4u);
    hlen += 4u;
    payload = (uint8_t *)malloc(n > 0u ? n : 1u);
    if (payload == NULL) return -1;
    for (i = 0u; i < n; i++) {
        payload[i] = (uint8_t)((uint8_t)text[i] ^ mask[i & 3u]);
    }
    rc = send_all_fd(fd, hdr, hlen);
    if (rc == 0 && n > 0u) rc = send_all_fd(fd, payload, n);
    free(payload);
    return rc;
}

static char ebcdic_to_ascii_ch(uint8_t b)
{
    if (b == 0x40u) return ' ';
    if (b == 0x4Bu) return '.';
    if (b == 0x4Cu) return '<';
    if (b == 0x4Du) return '(';
    if (b == 0x4Eu) return '+';
    if (b == 0x4Fu || b == 0xBBu) return '|';
    if (b == 0x5Bu) return '$';
    if (b == 0x5Cu) return '*';
    if (b == 0x5Du) return ')';
    if (b == 0x5Eu) return ';';
    if (b == 0x60u) return '-';
    if (b == 0x61u) return '/';
    if (b == 0x6Bu) return ',';
    if (b == 0x6Du) return '_';
    if (b == 0x6Eu) return '>';
    if (b == 0x6Fu) return '?';
    if (b == 0x7Au) return ':';
    if (b == 0x7Eu) return '=';
    if (b >= 0x81u && b <= 0x89u) return (char)('a' + (b - 0x81u));
    if (b >= 0x91u && b <= 0x99u) return (char)('j' + (b - 0x91u));
    if (b >= 0xA2u && b <= 0xA9u) return (char)('s' + (b - 0xA2u));
    if (b >= 0xC1u && b <= 0xC9u) return (char)('A' + (b - 0xC1u));
    if (b >= 0xD1u && b <= 0xD9u) return (char)('J' + (b - 0xD1u));
    if (b >= 0xE2u && b <= 0xE9u) return (char)('S' + (b - 0xE2u));
    if (b >= 0xF0u && b <= 0xF9u) return (char)('0' + (b - 0xF0u));
    return '?';
}

static int extract_ppc_pep_str(const char *trace_path, uint64_t base_addr,
                               size_t len, char *out_str, size_t out_cap)
{
    FILE *fp = fopen(trace_path, "rb");
    long fsz;
    char *json;
    const char *p;
    uint8_t *buf;
    size_t i;

    if (fp == NULL || out_str == NULL || out_cap <= len) {
        if (fp != NULL) fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    fsz = ftell(fp);
    if (fsz <= 0) { fclose(fp); return -1; }
    rewind(fp);
    json = (char *)malloc((size_t)fsz + 1u);
    buf = (uint8_t *)malloc(len);
    if (json == NULL || buf == NULL) {
        free(json); free(buf); fclose(fp);
        return -1;
    }
    if (fread(json, 1u, (size_t)fsz, fp) != (size_t)fsz) {
        free(json); free(buf); fclose(fp);
        return -1;
    }
    json[fsz] = '\0';
    fclose(fp);
    memset(buf, 0x40u, len);

    p = json;
    while ((p = strstr(p, "\"mem_writes\":[")) != NULL) {
        const char *end_arr = strchr(p, ']');
        if (end_arr == NULL) break;
        while (p < end_arr) {
            const char *hx = strstr(p, "\"hex\":\"");
            const char *hx_end;
            const char *vx;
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
                        buf[a - base_addr] = (uint8_t)bv;
                    }
                }
            }
            p = vx;
        }
        p = end_arr + 1;
    }
    for (i = 0u; i < len; i++) {
        out_str[i] = ebcdic_to_ascii_ch(buf[i]);
    }
    out_str[len] = '\0';
    while (len > 0u && out_str[len - 1u] == ' ') out_str[--len] = '\0';
    free(json);
    free(buf);
    return 0;
}

/* Minimal PostgreSQL v3 startup/simple-query responder so ibmitermd holds a
 * REAL open libpq TCP socket in its pool while spawning ppcrun (proves BOTH
 * --pg-fd 3 delivery AND zero inherited libpq/listener/WS sockets in child). */
typedef struct {
    int listen_fd;
    volatile int stop;
} MockPgSrv;

static void *mock_pg_thread(void *arg)
{
    MockPgSrv *srv = (MockPgSrv *)arg;
    static const uint8_t auth_ready[] = {
        'R', 0, 0, 0, 8, 0, 0, 0, 0,
        'Z', 0, 0, 0, 5, 'I'
    };
    static const uint8_t cmd_ready[] = {
        'C', 0, 0, 0, 8, 'S', 'E', 'T', 0,
        'Z', 0, 0, 0, 5, 'I'
    };

    while (!srv->stop) {
        struct timeval tv;
        fd_set rfds;
        int cfd;
        uint8_t buf[512];
        ssize_t n;

        FD_ZERO(&rfds);
        FD_SET(srv->listen_fd, &rfds);
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
        if (select(srv->listen_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
        cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        /* Read StartupMessage (sslmode=disable skips SSLRequest) */
        n = recv(cfd, buf, sizeof(buf), 0);
        if (n >= 8) {
            (void)send_all_fd(cfd, auth_ready, sizeof(auth_ready));
            while (!srv->stop) {
                n = recv(cfd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                if (buf[0] == 'X') break;
                if (buf[0] == 'Q') {
                    (void)send_all_fd(cfd, cmd_ready, sizeof(cmd_ready));
                }
            }
        }
        close(cfd);
    }
    return NULL;
}

static int open_local_listener(int *port_out)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    socklen_t slen = (socklen_t)sizeof(sa);
    int opt = 1;
    if (fd < 0) return -1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0
            || listen(fd, 8) != 0
            || getsockname(fd, (struct sockaddr *)&sa, &slen) != 0) {
        close(fd);
        return -1;
    }
    *port_out = (int)ntohs(sa.sin_port);
    return fd;
}

/* ============================================================================
 * 1 & 2. Live ibmitermd Security: FD/Env/Cmdline Isolation + WS Protocol Auth
 * ============================================================================ */
static void test_termd_security_and_ws_auth(void)
{
    char dir[] = "/tmp/step22_sec_XXXXXX";
    char probe_sh[PATH_MAX], dummy_obj[PATH_MAX], dump_file[PATH_MAX], log_file[PATH_MAX];
    char lib_opt[PATH_MAX + 16];
    char pg_secret[256];
    char ws_s[16], req[1024], resp[2048], log_buf[16384];
    char *dump_buf = (char *)malloc(65536u);
    int ws_port, pg_port = -1;
    MockPgSrv pg_srv;
    pthread_t pg_tid;
    int pg_started = 0;
    pid_t dpid;
    const char *api_secret = "step22-ws-secret";
    /* base64url("step22-ws-secret") == "c3RlcDIyLXdzLXNlY3JldA" */
    const char *api_secret_b64u = "c3RlcDIyLXdzLXNlY3JldA";

    CHECK(mkdtemp(dir) != NULL, "mkdtemp step22 security");
    ws_port = pick_free_port();
    memset(&pg_srv, 0, sizeof(pg_srv));
    pg_srv.listen_fd = open_local_listener(&pg_port);
    CHECK(ws_port > 0 && pg_srv.listen_fd >= 0 && pg_port > 0,
          "allocated local ws (%d) and mock PG (%d) ports", ws_port, pg_port);
    if (pg_srv.listen_fd >= 0) {
        pg_started = (pthread_create(&pg_tid, NULL, mock_pg_thread, &pg_srv) == 0);
    }
    snprintf(ws_s, sizeof(ws_s), "%d", ws_port);
    snprintf(pg_secret, sizeof(pg_secret),
             "host=127.0.0.1 port=%d dbname=ibmi user=ibmi_app password=S3CR3T_PG_PASS sslmode=disable",
             pg_port);
    snprintf(lib_opt, sizeof(lib_opt), "S22TEST=%s", dir);
    snprintf(probe_sh, sizeof(probe_sh), "%s/probe_ppcrun.sh", dir);
    snprintf(dummy_obj, sizeof(dummy_obj), "%s/MON22OR.pgm.obj", dir);
    snprintf(dump_file, sizeof(dump_file), "%s/child_dump.txt", dir);
    snprintf(log_file, sizeof(log_file), "%s/termd.log", dir);

    {
        uint8_t fake_pgm[64];
        FILE *fp;
        memset(fake_pgm, 0, sizeof(fake_pgm));
        fake_pgm[0x22] = 0x02u; /* MI *PGM type */
        fake_pgm[0x23] = 0x01u; /* ILE *PGM subtype */
        fp = fopen(dummy_obj, "wb");
        CHECK(fp != NULL && fwrite(fake_pgm, 1u, sizeof(fake_pgm), fp) == sizeof(fake_pgm),
              "write synthetic dummy MON22OR.pgm.obj");
        if (fp != NULL) fclose(fp);
    }
    {
        char script[PATH_MAX + 512];
        snprintf(script, sizeof(script),
            "#!/bin/sh\n"
            "OUT='%s'\n"
            "{\n"
            "  printf 'CMDLINE='\n"
            "  tr '\\0' ' ' < \"/proc/$$/cmdline\"\n"
            "  printf '\\nENV_BEGIN\\n'\n"
            "  env\n"
            "  printf 'ENV_END\\nFD3='\n"
            "  cat <&3 2>/dev/null || true\n"
            "  printf '\\nFDS_BEGIN\\n'\n"
            "  ls -la \"/proc/$$/fd\" 2>/dev/null || true\n"
            "  printf 'FDS_END\\n'\n"
            "} > \"$OUT.tmp\" && mv \"$OUT.tmp\" \"$OUT\"\n"
            "exit 0\n",
            dump_file);
        CHECK(write_text_mode(probe_sh, script, 0755) == 0, "write probe_ppcrun.sh");
    }

    dpid = fork();
    CHECK(dpid >= 0, "fork ibmitermd");
    if (dpid == 0) {
        int lfd = open(log_file, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        int devnull = open("/dev/null", O_RDONLY);
        if (pg_srv.listen_fd >= 0) close(pg_srv.listen_fd);
        if (devnull >= 0) { (void)dup2(devnull, STDIN_FILENO); close(devnull); }
        if (lfd >= 0) {
            (void)dup2(lfd, STDOUT_FILENO);
            (void)dup2(lfd, STDERR_FILENO);
            close(lfd);
        }
        setenv("IBMI_PG_CONNINFO", pg_secret, 1);
        setenv("IBMI_API_TOKEN", api_secret, 1);
        execl(g_ibmitermd, g_ibmitermd,
              "--bind", "127.0.0.1",
              "--http", ws_s,
              "--lib", lib_opt,
              "--ppcrun", probe_sh,
              (char *)NULL);
        _exit(127);
    }

    CHECK(wait_port_ready(ws_port, 3000) == 0, "ibmitermd ws port %d ready", ws_port);

    /* 2A: Legacy ?token= on /ws MUST be rejected with 401 */
    {
        int fd = connect_local_port(ws_port);
        CHECK(fd >= 0, "connect /ws?token=");
        if (fd >= 0) {
            snprintf(req, sizeof(req),
                "GET /ws?token=%s HTTP/1.1\r\n"
                "Host: 127.0.0.1:%d\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Protocol: ibmi5250\r\n\r\n",
                api_secret, ws_port);
            (void)send_all_fd(fd, req, strlen(req));
            CHECK(recv_http_headers(fd, resp, sizeof(resp)) == 0, "recv /ws?token= resp");
            CHECK(strstr(resp, "401 Unauthorized") != NULL,
                  "legacy /ws?token= rejected with 401 (got '%.80s')", resp);
            close(fd);
        }
    }

    /* 2B: Wrong Sec-WebSocket-Protocol token MUST be rejected with 401 */
    {
        int fd = connect_local_port(ws_port);
        CHECK(fd >= 0, "connect /ws wrong subprotocol");
        if (fd >= 0) {
            snprintf(req, sizeof(req),
                "GET /ws HTTP/1.1\r\n"
                "Host: 127.0.0.1:%d\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Protocol: ibmi5250, ibmi-auth.wrong-token\r\n\r\n",
                ws_port);
            (void)send_all_fd(fd, req, strlen(req));
            CHECK(recv_http_headers(fd, resp, sizeof(resp)) == 0, "recv wrong subproto resp");
            CHECK(strstr(resp, "401 Unauthorized") != NULL,
                  "wrong ibmi-auth token rejected with 401 (got '%.80s')", resp);
            close(fd);
        }
    }

    /* 2C: Valid ibmi-auth-b64u.<base64url(token)> succeeds with 101 and echoes ONLY ibmi5250 */
    {
        int fd = connect_local_port(ws_port);
        CHECK(fd >= 0, "connect /ws ibmi-auth-b64u");
        if (fd >= 0) {
            snprintf(req, sizeof(req),
                "GET /ws HTTP/1.1\r\n"
                "Host: 127.0.0.1:%d\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Protocol: ibmi5250, ibmi-auth-b64u.%s\r\n\r\n",
                ws_port, api_secret_b64u);
            (void)send_all_fd(fd, req, strlen(req));
            CHECK(recv_http_headers(fd, resp, sizeof(resp)) == 0, "recv b64u 101 resp");
            CHECK(strstr(resp, "101 Switching Protocols") != NULL,
                  "ibmi-auth-b64u accepted with 101 (got '%.80s')", resp);
            CHECK(strstr(resp, "Sec-WebSocket-Protocol: ibmi5250\r\n") != NULL,
                  "101 echoes ONLY ibmi5250 subprotocol");
            CHECK(strstr(resp, "ibmi-auth") == NULL && strstr(resp, api_secret) == NULL
                  && strstr(resp, api_secret_b64u) == NULL,
                  "101 response NEVER echoes auth subprotocol or token");
            close(fd);
        }
    }

    /* 1A-ml: RFC 6455 multi-line Sec-WebSocket-Protocol headers accepted */
    {
        int fd = connect_local_port(ws_port);
        CHECK(fd >= 0, "connect /ws multi-line Sec-WebSocket-Protocol");
        if (fd >= 0) {
            snprintf(req, sizeof(req),
                "GET /ws HTTP/1.1\r\n"
                "Host: 127.0.0.1:%d\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Protocol: ibmi5250\r\n"
                "Sec-WebSocket-Protocol: ibmi-auth.%s\r\n\r\n",
                ws_port, api_secret);
            (void)send_all_fd(fd, req, strlen(req));
            CHECK(recv_http_headers(fd, resp, sizeof(resp)) == 0,
                  "recv multi-line Sec-WebSocket-Protocol response");
            CHECK(strstr(resp, "101 Switching Protocols") != NULL,
                  "multi-line Sec-WebSocket-Protocol returns 101");
            CHECK(strstr(resp, api_secret) == NULL,
                  "multi-line 101 response never echoes token");
            close(fd);
        }
    }

    /* 1A: Valid ibmi-auth.<token> WS session invokes CALL <dummy_obj> -> spawns probe_ppcrun.sh */
    {
        int fd = connect_local_port(ws_port);
        CHECK(fd >= 0, "connect /ws ibmi-auth for CALL isolation test");
        if (fd >= 0) {
            char cmd_json[PATH_MAX + 128];
            int waited = 0;
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = 25000000L;

            snprintf(req, sizeof(req),
                "GET /ws HTTP/1.1\r\n"
                "Host: 127.0.0.1:%d\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Protocol: ibmi5250, ibmi-auth.%s\r\n\r\n",
                ws_port, api_secret);
            (void)send_all_fd(fd, req, strlen(req));
            CHECK(recv_http_headers(fd, resp, sizeof(resp)) == 0, "recv ibmi-auth 101");
            CHECK(strstr(resp, "101 Switching Protocols") != NULL, "ibmi-auth 101 ok");
            CHECK(strstr(resp, api_secret) == NULL, "ibmi-auth 101 never echoes token");

            snprintf(cmd_json, sizeof(cmd_json),
                     "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CALL S22TEST/MON22OR\"}}\n");
            CHECK(send_ws_text_frame(fd, cmd_json) == 0, "send CALL frame over WS");

            while (waited < 3000) {
                struct stat st;
                if (stat(dump_file, &st) == 0 && st.st_size > 20) break;
                nanosleep(&ts, NULL);
                waited += 25;
            }
            close(fd);
        }
    }

    kill(dpid, SIGTERM);
    {
        int st = 0;
        while (waitpid(dpid, &st, 0) < 0 && errno == EINTR) {}
    }
    pg_srv.stop = 1;
    if (pg_started) {
        (void)pthread_join(pg_tid, NULL);
    }
    if (pg_srv.listen_fd >= 0) {
        close(pg_srv.listen_fd);
    }

    CHECK(read_text_file(log_file, log_buf, sizeof(log_buf)) == 0, "read termd.log");
    CHECK(dump_buf != NULL && read_text_file(dump_file, dump_buf, 65536u) == 0,
          "read child_dump.txt from spawned ppcrun (termd.log:\n%s)", log_buf);
    if (dump_buf != NULL) {
        const char *cmd_ln = strstr(dump_buf, "CMDLINE=");
        const char *env_beg = strstr(dump_buf, "ENV_BEGIN\n");
        const char *env_end = strstr(dump_buf, "ENV_END\n");
        const char *fd3_ln = strstr(dump_buf, "FD3=");
        const char *fds_beg = strstr(dump_buf, "FDS_BEGIN\n");
        CHECK(cmd_ln != NULL && env_beg != NULL && env_end != NULL
              && fd3_ln != NULL && fds_beg != NULL,
              "child_dump.txt contains all sections");
        if (cmd_ln != NULL && env_beg != NULL) {
            size_t clen = (size_t)(env_beg - cmd_ln);
            char cmd_copy[1024];
            if (clen >= sizeof(cmd_copy)) clen = sizeof(cmd_copy) - 1u;
            memcpy(cmd_copy, cmd_ln, clen);
            cmd_copy[clen] = '\0';
            CHECK(strstr(cmd_copy, "--pg-fd 3") != NULL,
                  "child argv passes --pg-fd 3 (got '%s')", cmd_copy);
            CHECK(strstr(cmd_copy, "S3CR3T_PG_PASS") == NULL,
                  "child /proc/pid/cmdline contains ZERO DB password");
            CHECK(strstr(cmd_copy, "--pg ") == NULL,
                  "child /proc/pid/cmdline does NOT pass --pg <conninfo>");
        }
        if (env_beg != NULL && env_end != NULL && env_end > env_beg) {
            size_t elen = (size_t)(env_end - env_beg);
            char *env_copy = (char *)malloc(elen + 1u);
            CHECK(env_copy != NULL, "alloc env_copy");
            if (env_copy != NULL) {
                memcpy(env_copy, env_beg, elen);
                env_copy[elen] = '\0';
                CHECK(strstr(env_copy, "IBMI_PG_CONNINFO") == NULL
                      && strstr(env_copy, "S3CR3T_PG_PASS") == NULL,
                      "child environ scrubbed of IBMI_PG_CONNINFO / DB password");
                CHECK(strstr(env_copy, "IBMI_API_TOKEN") == NULL
                      && strstr(env_copy, api_secret) == NULL,
                      "child environ scrubbed of IBMI_API_TOKEN / bearer token");
                free(env_copy);
            }
        }
        if (fd3_ln != NULL) {
            CHECK(strstr(fd3_ln, pg_secret) != NULL,
                  "child received exact PG conninfo via one-shot pipe fd 3");
        }
        if (fds_beg != NULL) {
            CHECK(strstr(fds_beg, "socket:[") == NULL,
                  "child inherited ZERO listener/client sockets:\n%s", fds_beg);
        }
    }
    free(dump_buf);

    CHECK(read_text_file(log_file, log_buf, sizeof(log_buf)) == 0, "read termd.log");
    CHECK(strstr(log_buf, "?token=") == NULL && strstr(log_buf, api_secret) == NULL,
          "ibmitermd logs contain ZERO ?token= or bearer token secret");

    /* 1B: Direct ppcrun --pg-fd negative check (invalid fd fails closed cleanly) */
    {
        char out[512];
        char *argv[] = {
            g_ppcrun, (char *)"--pg-fd", (char *)"99",
            (char *)"--help", NULL
        };
        /* --pg-fd 99 fails on bad fd or exits cleanly; test bad fd with dummy pgm */
        argv[3] = (char *)"--pgm";
        (void)argv;
        {
            char *bad_argv[] = {
                g_ppcrun, (char *)"--pg-fd", (char *)"99",
                (char *)"--obj", dummy_obj, NULL
            };
            CHECK(run_proc_capture(bad_argv, out, sizeof(out)) != 0,
                  "ppcrun --pg-fd 99 (unopened fd) fails closed");
        }
    }

    rm_rf(dir);
}

/* ============================================================================
 * 3. SQL System-Function Blocklist & Db2 DEC() Truncation Translation
 * ============================================================================ */
static void test_sql_blocklist_and_dec_truncation(void)
{
    char pg[1024], err[256];
    size_t nparams = 0u;
    size_t i;

    static const char *blocked_selects[] = {
        "SELECT pg_read_file('/etc/passwd') FROM SYSIBM.SYSDUMMY1",
        "SELECT \"pg_read_file\"('/etc/passwd') FROM SYSIBM.SYSDUMMY1",
        "SELECT * FROM pg_catalog.pg_authid",
        "SELECT * FROM \"PG_CATALOG\".\"PG_ROLES\"",
        "SELECT lo_import('/etc/passwd') FROM SYSIBM.SYSDUMMY1",
        "SELECT current_setting('is_superuser') FROM SYSIBM.SYSDUMMY1",
        "SELECT set_config('log_statement', 'none', false) FROM SYSIBM.SYSDUMMY1",
        "SELECT dblink('host=127.0.0.1', 'SELECT 1') FROM SYSIBM.SYSDUMMY1",
        "SELECT query_to_xml('SELECT 1', true, true, '') FROM SYSIBM.SYSDUMMY1",
        "SELECT table_to_xml('pg_class', true, true, '') FROM SYSIBM.SYSDUMMY1",
        "SELECT query_to_xmlschema('SELECT 1', true, true, '') FROM SYSIBM.SYSDUMMY1",
        "SELECT database_to_xml(true, true, '') FROM SYSIBM.SYSDUMMY1",
        "SELECT pg_read_file_123456789012345678901234567890123456789012345678901234567890('/etc/passwd') FROM SYSIBM.SYSDUMMY1",
        "SELECT \"pg_read_file\"('/etc/passwd') || '$x' FROM SYSIBM.SYSDUMMY1",
        "SELECT * FROM ts_stat('SELECT ''a''::tsvector')",
        "SELECT * FROM pg_authid",
        "SELECT * FROM public/pg_stat_statements",
        "SELECT * FROM SYSIBM.SYSDUMMY1, public.pg_stat_statements",
        "SELECT * FROM SYSIBM.SYSDUMMY1, pg_roles",
        "SELECT * FROM information_schema.tables",
        "SELECT * FROM information_schema/role_table_grants",
        "SELECT (SELECT rolname FROM LEDGER, pg_roles) FROM SYSIBM.SYSDUMMY1",
        "SELECT (SELECT rolname FROM (SELECT 1) v, pg_roles LIMIT 1) FROM SYSIBM.SYSDUMMY1",
        "SELECT (SELECT (SELECT (SELECT (SELECT (SELECT (SELECT (SELECT (SELECT rolname FROM LEDGER, pg_roles)))))))) FROM SYSIBM.SYSDUMMY1",
        "SELECT id FROM FINAL TABLE (INSERT INTO public/pg_foo VALUES (1))"
    };
    static const char *blocked_dmls[] = {
        "INSERT INTO ITEMS (NAME) VALUES (pg_read_file('/etc/passwd'))",
        "UPDATE ITEMS SET NAME = current_setting('data_directory')",
        "DELETE FROM pg_catalog.pg_class WHERE oid = 1",
        "DELETE FROM public/pg_foo WHERE id = 1",
        "UPDATE public/pg_foo SET x = 1",
        "INSERT INTO information_schema.tables VALUES (1)"
    };

    for (i = 0u; i < sizeof(blocked_selects) / sizeof(blocked_selects[0]); i++) {
        err[0] = '\0';
        CHECK(ibmi_pg_translate_select_sql(blocked_selects[i], "app",
                                           pg, sizeof(pg), &nparams,
                                           err, sizeof(err)) < 0,
              "blocked SELECT #%zu rejected fail-closed (< 0): %s", i, blocked_selects[i]);
    }
    for (i = 0u; i < sizeof(blocked_dmls) / sizeof(blocked_dmls[0]); i++) {
        err[0] = '\0';
        CHECK(ibmi_pg_translate_dml_sql(blocked_dmls[i], "app",
                                        pg, sizeof(pg), &nparams,
                                        err, sizeof(err)) < 0,
              "blocked DML #%zu rejected fail-closed (< 0): %s", i, blocked_dmls[i]);
    }

    /* Db2 DEC(expr, p, s) -> PG TRUNC toward zero */
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT DEC(1.239, 5, 2), DECIMAL(AMT, 7) FROM LEDGER WHERE ID = ?",
              "app", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate DEC/DECIMAL: %s", err);
    CHECK(nparams == 1u, "DEC query nparams == 1");
    CHECK(strstr(pg, "CAST(TRUNC(CAST(1.239 AS NUMERIC), 2) AS NUMERIC(5, 2))") != NULL,
          "DEC(1.239,5,2) uses TRUNC(..., 2): '%s'", pg);
    CHECK(strstr(pg, "CAST(TRUNC(CAST(amt AS NUMERIC), 0) AS NUMERIC(7))") != NULL,
          "DECIMAL(AMT,7) uses TRUNC(..., 0): '%s'", pg);

    /* CAST(x AS DECIMAL(p,s)) rewrites cleanly to Db2-truncating CAST(TRUNC(...));
     * x::DECIMAL(9,2) stays unmangled. */
    nparams = 0u;
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT CAST(AMT AS DECIMAL(5, 2)), AMT::DECIMAL(9, 2) FROM LEDGER WHERE ID = ?",
              "app", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate CAST(... AS DECIMAL) and ::DECIMAL: %s", err);
    CHECK(nparams == 1u, "CAST/::DECIMAL nparams == 1 (got %zu)", nparams);
    CHECK(strstr(pg, "CAST(TRUNC(CAST(amt AS NUMERIC), 2) AS NUMERIC(5, 2))") != NULL
          && strstr(pg, "amt::decimal(9, 2)") != NULL,
          "CAST AS DECIMAL truncates cleanly and ::DECIMAL stays unmangled: '%s'", pg);

    /* Forbidden default_schema (e.g. curlib=PG_CATALOG or information_schema) rejected */
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT rolname FROM SYSIBM.SYSDUMMY1, pg_roles",
              "PG_CATALOG", pg, sizeof(pg), &nparams, err, sizeof(err)) != 0,
          "default_schema PG_CATALOG rejected on SELECT");
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT table_name FROM tables",
              "information_schema", pg, sizeof(pg), &nparams, err, sizeof(err)) != 0,
          "default_schema information_schema rejected on SELECT");
    CHECK(ibmi_pg_translate_dml_sql(
              "DELETE FROM foo WHERE id = 1",
              "PG_CATALOG", pg, sizeof(pg), &nparams, err, sizeof(err)) != 0,
          "default_schema PG_CATALOG rejected on DML");

    /* Legitimate business columns PG_NBR / LO_CODE (incl. comma & slash division) allowed */
    nparams = 0u;
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT LO_CODE, PG_NBR, PG_NBR / 2, A / PG_NBR, t.PG_SEQ FROM LEDGER t WHERE PG_NBR = ?",
              "app", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "legitimate business columns PG_NBR/LO_CODE allowed: %s", err);
    CHECK(nparams == 1u && strstr(pg, "pg_nbr") != NULL && strstr(pg, "lo_code") != NULL,
          "PG_NBR/LO_CODE translated cleanly: '%s'", pg);

    /* Non-literal scale parameter '?' inside DEC() must NOT double-increment nparams */
    nparams = 0u;
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT DEC(AMT, ?, ?) FROM LEDGER WHERE ID = ?",
              "app", pg, sizeof(pg), &nparams, err, sizeof(err)) == 0,
          "translate DEC(AMT, ?, ?): %s", err);
    CHECK(nparams == 3u, "DEC(AMT, ?, ?) nparams == 3 (no double-increment, got %zu)", nparams);
}

/* ============================================================================
 * 3B. /api/sql READ ONLY Fail-Closed & Mutating Fallback Prevention (Mock PG)
 * ============================================================================ */
typedef struct {
    int status;
    char sqlstate[8];
    char errmsg[128];
} S22MockRes;

typedef struct {
    int fail_begin_ro;
    int fail_query_ro_err;
    int query_calls;
} S22RpcMockPg;

static void *s22_mock_exec(void *vctx, const char *sql)
{
    S22RpcMockPg *m = (S22RpcMockPg *)vctx;
    S22MockRes *r = (S22MockRes *)calloc(1u, sizeof(*r));
    if (r == NULL) return NULL;
    if (sql != NULL && strstr(sql, "BEGIN TRANSACTION READ ONLY") != NULL) {
        if (m->fail_begin_ro) {
            r->status = 7; /* PGRES_FATAL_ERROR */
            snprintf(r->sqlstate, sizeof(r->sqlstate), "58004");
            snprintf(r->errmsg, sizeof(r->errmsg), "simulated BEGIN READ ONLY failure");
            return r;
        }
        r->status = 1; /* PGRES_COMMAND_OK */
        return r;
    }
    if (sql != NULL && (strcmp(sql, "ROLLBACK") == 0
                        || strncmp(sql, "SAVEPOINT ", 10u) == 0
                        || strncmp(sql, "RELEASE SAVEPOINT ", 18u) == 0
                        || strncmp(sql, "ROLLBACK TO SAVEPOINT ", 22u) == 0
                        || strstr(sql, "RESET ALL") != NULL
                        || strstr(sql, "CLOSE ALL") != NULL
                        || strstr(sql, "pg_advisory_unlock_all") != NULL)) {
        r->status = 1;
        return r;
    }
    m->query_calls++;
    if (m->fail_query_ro_err) {
        r->status = 7;
        snprintf(r->sqlstate, sizeof(r->sqlstate), "25006");
        snprintf(r->errmsg, sizeof(r->errmsg),
                 "ERROR:  cannot execute INSERT in a read-only transaction (25006)");
        return r;
    }
    r->status = 2; /* PGRES_TUPLES_OK */
    return r;
}

static void *s22_mock_exec_params(void *vctx, const char *sql, int np,
                                  const char *const *pv)
{
    (void)np; (void)pv;
    return s22_mock_exec(vctx, sql);
}
static int s22_mock_status(void *vctx, const void *res)
{
    (void)vctx;
    return res != NULL ? ((const S22MockRes *)res)->status : 7;
}
static const char *s22_mock_errmsg(void *vctx, const void *res)
{
    (void)vctx;
    return res != NULL ? ((const S22MockRes *)res)->errmsg : "";
}
static const char *s22_mock_errfield(void *vctx, const void *res, int fc)
{
    (void)vctx;
    if (res != NULL && fc == 'C') return ((const S22MockRes *)res)->sqlstate;
    return NULL;
}
static int s22_mock_zero2(void *vctx, const void *res) { (void)vctx; (void)res; return 0; }
static const char *s22_mock_fname(void *vctx, const void *res, int c)
{
    (void)vctx; (void)res; (void)c; return "";
}
static const char *s22_mock_getval(void *vctx, const void *res, int r, int c)
{
    (void)vctx; (void)res; (void)r; (void)c; return "";
}
static int s22_mock_getisnull(void *vctx, const void *res, int r, int c)
{
    (void)vctx; (void)res; (void)r; (void)c; return 0;
}
static const char *s22_mock_cmdtup(void *vctx, const void *res)
{
    (void)vctx; (void)res; return "0";
}
static void s22_mock_clear(void *vctx, void *res) { (void)vctx; free(res); }

static const IbmiPgMockOps g_s22_mock_ops = {
    s22_mock_exec, s22_mock_exec_params, s22_mock_status,
    s22_mock_errmsg, s22_mock_errfield,
    s22_mock_zero2, s22_mock_zero2, s22_mock_fname,
    s22_mock_getval, s22_mock_getisnull, s22_mock_cmdtup,
    s22_mock_clear, NULL, NULL, NULL
};

static void test_api_sql_read_only_fail_closed(void)
{
    S22RpcMockPg m;
    IbmiPgClient *pg = NULL;
    IbmiRpcConfig rcfg;
    IbmiRpcMetrics metrics;
    IbmiRpcResponse resp;
    char err[256];

    memset(&m, 0, sizeof(m));
    CHECK(ibmi_pg_client_create_mock(&g_s22_mock_ops, &m, &pg, err, sizeof(err)) == 0
          && pg != NULL,
          "create mock PG client for /api/sql fail-closed tests: %s", err);
    if (pg == NULL) return;

    memset(&rcfg, 0, sizeof(rcfg));
    ibmi_rpc_metrics_init(&metrics);
    rcfg.pg = pg;

    /* 1. curlib=PG_CATALOG + comma-join pg_roles rejected before PG */
    {
        const char *body = "{\"curlib\":\"PG_CATALOG\",\"sql\":\"SELECT rolname FROM SYSIBM.SYSDUMMY1, pg_roles\"}";
        memset(&resp, 0, sizeof(resp));
        m.query_calls = 0;
        CHECK(ibmi_rpc_handle_http(&rcfg, &metrics, "POST", "/api/sql",
                                   body, strlen(body), &resp) == 1,
              "/api/sql curlib=PG_CATALOG handled");
        CHECK(resp.body != NULL && strstr(resp.body, "\"ok\":false") != NULL
              && m.query_calls == 0,
              "/api/sql curlib=PG_CATALOG rejected with 0 PG calls (body='%s')",
              resp.body ? resp.body : "");
        ibmi_rpc_response_free(&resp);
    }

    /* 2. SELECT ... FROM FINAL TABLE (INSERT INTO ...) rejected in SELECT mode */
    {
        const char *body = "{\"sql\":\"SELECT id FROM FINAL TABLE (INSERT INTO items VALUES (1))\"}";
        memset(&resp, 0, sizeof(resp));
        m.query_calls = 0;
        CHECK(ibmi_rpc_handle_http(&rcfg, &metrics, "POST", "/api/sql",
                                   body, strlen(body), &resp) == 1,
              "/api/sql FINAL TABLE handled");
        CHECK(resp.body != NULL && strstr(resp.body, "\"ok\":false") != NULL
              && strstr(resp.body, "25006") != NULL && m.query_calls == 0,
              "/api/sql FINAL TABLE rejected fail-closed with 25006 and 0 PG calls (body='%s')",
              resp.body ? resp.body : "");
        ibmi_rpc_response_free(&resp);
    }

    /* 3. If BEGIN TRANSACTION READ ONLY fails, NEVER run query outside READ ONLY */
    {
        const char *body = "{\"sql\":\"SELECT 1 FROM SYSIBM.SYSDUMMY1\"}";
        memset(&resp, 0, sizeof(resp));
        m.fail_begin_ro = 1;
        m.fail_query_ro_err = 0;
        m.query_calls = 0;
        CHECK(ibmi_rpc_handle_http(&rcfg, &metrics, "POST", "/api/sql",
                                   body, strlen(body), &resp) == 1,
              "/api/sql BEGIN READ ONLY failure handled");
        CHECK(resp.body != NULL && strstr(resp.body, "\"ok\":false") != NULL
              && strstr(resp.body, "58004") != NULL && m.query_calls == 0,
              "/api/sql BEGIN READ ONLY failure fails closed without running query (calls=%d body='%s')",
              m.query_calls, resp.body ? resp.body : "");
        ibmi_rpc_response_free(&resp);
    }

    /* 4. If PG returns 25006 inside READ ONLY tx, NEVER fall through to cursor open */
    {
        const char *body = "{\"sql\":\"SELECT 1 FROM SYSIBM.SYSDUMMY1\"}";
        memset(&resp, 0, sizeof(resp));
        m.fail_begin_ro = 0;
        m.fail_query_ro_err = 1;
        m.query_calls = 0;
        CHECK(ibmi_rpc_handle_http(&rcfg, &metrics, "POST", "/api/sql",
                                   body, strlen(body), &resp) == 1,
              "/api/sql 25006 error handled");
        CHECK(resp.body != NULL && strstr(resp.body, "\"ok\":false") != NULL
              && strstr(resp.body, "25006") != NULL && m.query_calls == 1,
              "/api/sql 25006 fails closed without cursor fallback (calls=%d body='%s')",
              m.query_calls, resp.body ? resp.body : "");
        ibmi_rpc_response_free(&resp);
    }

    ibmi_pg_disconnect(pg);
}

/* ============================================================================
 * 4. Fixed-Format RPG True Fail-Closed (RNF7499) & Named PLIST Execution
 * ============================================================================ */
static void test_fixed_format_fail_closed_and_plist(void)
{
    char dir[] = "/tmp/step22_fe_XXXXXX";
    char src[PATH_MAX], out_c[PATH_MAX], diag[2048];
    size_t i;

    struct {
        const char *name;
        const char *code;
        int allow_with_flag;
    } cases[] = {
        {
            "fixed_o_spec",
            "     D x               S              5P 0 INZ(1)\n"
            "     C                   EVAL      *INLR = *ON\n"
            "     OQSYSPRT   E            HDR            1\n"
            "     O                                           10 'TITLE'\n",
            1
        },
        {
            "fixed_i_spec",
            "     D x               S              5P 0 INZ(1)\n"
            "     IMYFILE    01\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_d_scalar_float",
            "     D f               S              8F   INZ(1.5)\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_d_ds_subf_float",
            "     D rec             DS\n"
            "     D   f                            8F\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_d_pi_param_float",
            "     D TPI             PR\n"
            "     D   f                            8F\n"
            "     D TPI             PI\n"
            "     D   f                            8F\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_uds",
            "     D myda           UDS\n"
            "     D   code                        10A\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "free_local_static_var",
            "**free\n"
            "ctl-opt nomain;\n"
            "dcl-proc foo export;\n"
            "  dcl-pi *n int(10) end-pi;\n"
            "  dcl-s cnt int(10) inz(0) static;\n"
            "  cnt += 1;\n"
            "  return cnt;\n"
            "end-proc;\n",
            1
        },
        {
            "free_local_static_ds",
            "**free\n"
            "ctl-opt nomain;\n"
            "dcl-proc foo export;\n"
            "  dcl-pi *n end-pi;\n"
            "  dcl-ds st qualified static;\n"
            "    a int(10);\n"
            "  end-ds;\n"
            "  st.a = 1;\n"
            "end-proc;\n",
            1
        },
        {
            "fixed_local_static",
            "     H NOMAIN\n"
            "     P foo             B                   EXPORT\n"
            "     D foo             PI            10I 0\n"
            "     D cnt             S             10I 0 INZ(0) STATIC\n"
            "     C                   EVAL      cnt = cnt + 1\n"
            "     C                   RETURN    cnt\n"
            "     P foo             E\n",
            1
        },
        {
            "fixed_cond_kc",
            "     D x               S              5P 0 INZ(0)\n"
            "     C   KC              EVAL      x = 1\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_cond_an_or",
            "     D x               S              5P 0 INZ(0)\n"
            "     C   01\n"
            "     CAN 02              EVAL      x = 1\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_result_ind_cat",
            "     D a               S              5A   INZ('A')\n"
            "     D b               S              5A   INZ('B')\n"
            "     D r               S             10A\n"
            "     C     a             CAT       b:1           r                      10\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_result_ind_call",
            "     C                   CALL      'SUB22'                                99\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_parm_f1_f2",
            "     D a               S              5A   INZ('A')\n"
            "     D b               S              5A   INZ('B')\n"
            "     C     MYPL          PLIST\n"
            "     C     a             PARM                    b\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_undef_plist_call",
            "     C                   CALL      'SUB22'       NO_SUCH_PL\n"
            "     C                   EVAL      *INLR = *ON\n",
            0
        },
        {
            "free_o_spec_no_leak",
            "**free\n"
            "dcl-s x int(10) inz(1);\n"
            "     OQSYSPRT   E            HDR            1\n"
            "*inlr = *on;\n",
            1
        },
        {
            "fixed_d_graphic_g",
            "     D g               S             10G\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_d_ucs2_c",
            "     D u               S             10C\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_d_object_o",
            "     D o               S               O   CLASS(*JAVA:'java.lang.String')\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_cond_parm",
            "     D a               S              5A\n"
            "     C     MYPL          PLIST\n"
            "     C   01              PARM                    a\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_f_cycle_primary",
            "     FCUST      UP   E             DISK\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_cat_dyn_blanks",
            "     D a               S              5A   INZ('AB')\n"
            "     D b               S              5A   INZ('CD')\n"
            "     D n               S              3P 0 INZ(2)\n"
            "     D r               S             10A\n"
            "     C     a             CAT       b:n           r\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        },
        {
            "fixed_cat_gt20_blanks",
            "     D a               S              5A   INZ('AB')\n"
            "     D b               S              5A   INZ('CD')\n"
            "     D r               S             30A\n"
            "     C     a             CAT       b:25          r\n"
            "     C                   EVAL      *INLR = *ON\n",
            1
        }
    };

    CHECK(mkdtemp(dir) != NULL, "mkdtemp step22 fe");
    snprintf(out_c, sizeof(out_c), "%s/out.c", dir);

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char *strict_argv[] = {
            g_ibmic, (char *)"--emit-c",
            (char *)"--include-dir", g_inc_dir,
            (char *)"-o", out_c, src, NULL
        };
        char *allow_argv[] = {
            g_ibmic, (char *)"--emit-c", (char *)"--allow-unsupported",
            (char *)"--include-dir", g_inc_dir,
            (char *)"-o", out_c, src, NULL
        };
        snprintf(src, sizeof(src), "%s/%s.pgm.rpgle", dir, cases[i].name);
        CHECK(write_text_mode(src, cases[i].code, 0644) == 0, "write %s", cases[i].name);
        CHECK(run_proc_capture(strict_argv, diag, sizeof(diag)) != 0,
              "%s fails closed without --allow-unsupported", cases[i].name);
        if (cases[i].allow_with_flag) {
            CHECK(strstr(diag, "RNF7499") != NULL,
                  "%s emits RNF7499 (got '%s')", cases[i].name, diag);
            CHECK(run_proc_capture(allow_argv, diag, sizeof(diag)) == 0,
                  "%s succeeds only with --allow-unsupported (got '%s')",
                  cases[i].name, diag);
        }
    }

    /* Valid named PLIST + CALL 'SUB22' MYPL E2E execution */
    {
        char sub_src[PATH_MAX], sub_so[PATH_MAX], main_src[PATH_MAX], main_so[PATH_MAX];
        char lib_spec[PATH_MAX], out_buf[32], err[256];
        IbmiJob job;
        IbmiCallArg args[1];
        snprintf(sub_src, sizeof(sub_src), "%s/SUB22.pgm.rpgle", dir);
        snprintf(sub_so, sizeof(sub_so), "%s/SUB22.pgm.so", dir);
        snprintf(main_src, sizeof(main_src), "%s/CALL22.pgm.rpgle", dir);
        snprintf(main_so, sizeof(main_so), "%s/CALL22.pgm.so", dir);

        CHECK(write_text_mode(sub_src,
            "     D pIn             S              5P 0\n"
            "     D pOut            S             16A\n"
            "     C     *ENTRY        PLIST\n"
            "     C                   PARM                    pIn\n"
            "     C                   PARM                    pOut\n"
            "     C                   EVAL      pOut = 'VAL=' + %trim(%char(pIn * 2))\n"
            "     C                   EVAL      *INLR = *ON\n", 0644) == 0,
            "write SUB22.pgm.rpgle");
        CHECK(write_text_mode(main_src,
            "     D pRes            S             16A\n"
            "     D wNum            S              5P 0 INZ(21)\n"
            "     C     *ENTRY        PLIST\n"
            "     C                   PARM                    pRes\n"
            "     C                   CALL      'SUB22'       MYPL\n"
            "     C   01              COMMIT\n"
            "     C                   EVAL      *INLR = *ON\n"
            "     C     *INZSR        BEGSR\n"
            "     C     MYPL          PLIST\n"
            "     C                   PARM                    wNum\n"
            "     C                   PARM                    pRes\n"
            "     C                   ENDSR\n", 0644) == 0,
            "write CALL22.pgm.rpgle (forward PLIST in *INZSR + cond COMMIT)");
        {
            char *sub_argv[] = {
                g_ibmic, (char *)"--include-dir", g_inc_dir, (char *)"--cc", g_cc,
                (char *)"--src-root", dir, (char *)"-o", sub_so, sub_src, NULL
            };
            char *main_argv[] = {
                g_ibmic, (char *)"--include-dir", g_inc_dir, (char *)"--cc", g_cc,
                (char *)"--src-root", dir, (char *)"-o", main_so, main_src, NULL
            };
            CHECK(run_proc_capture(sub_argv, diag, sizeof(diag)) == 0,
                  "compile SUB22.pgm.rpgle: %s", diag);
            CHECK(run_proc_capture(main_argv, diag, sizeof(diag)) == 0,
                  "compile CALL22.pgm.rpgle: %s", diag);
        }
        ibmi_job_init(&job);
        snprintf(lib_spec, sizeof(lib_spec), "PL22=%s", dir);
        CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add PL22: %s", err);
        memset(out_buf, ' ', 16u);
        out_buf[16] = '\0';
        memset(args, 0, sizeof(args));
        args[0].ptr = out_buf;
        args[0].size = 16u;
        CHECK(ibmi_job_call_native(&job, "PL22", "CALL22", args, 1u, err, sizeof(err)) == 0,
              "call CALL22 (named PLIST -> SUB22): %s", err);
        {
            size_t n = 16u;
            while (n > 0u && out_buf[n - 1u] == ' ') out_buf[--n] = '\0';
        }
        CHECK(strcmp(out_buf, "VAL=42") == 0,
              "named PLIST CALL passed args correctly (expected 'VAL=42', got '%s')", out_buf);

        /* CAT / CAT(P) / XLATE / XLATE(P) exact fixed-CHAR(N) blank-preservation,
         * padding, and quote-aware Factor 2 colon semantics */
        {
            char cx_src[PATH_MAX], cx_so[PATH_MAX], cx_out[96];
            snprintf(cx_src, sizeof(cx_src), "%s/CATXL22.pgm.rpgle", dir);
            snprintf(cx_so, sizeof(cx_so), "%s/CATXL22.pgm.so", dir);
            CHECK(write_text_mode(cx_src,
                "     D pOut            S             80A\n"
                "     D f1              S              4A   INZ('AB')\n"
                "     D f2              S              4A   INZ('CD')\n"
                "     D r1              S             10A   INZ('0123456789')\n"
                "     D r1b             S             10A   INZ('0123456789')\n"
                "     D r2              S             10A   INZ('0123456789')\n"
                "     D r3              S             10A   INZ('0123456789')\n"
                "     D r4              S             10A   INZ('0123456789')\n"
                "     D r5              S             10A   INZ('0123456789')\n"
                "     D lo              S              3A   INZ('abc')\n"
                "     D hi              S              3A   INZ('ABC')\n"
                "     D src             S              5A   INZ('cab')\n"
                "     C     *ENTRY        PLIST\n"
                "     C                   PARM                    pOut\n"
                "     C     f1            CAT       f2            r1\n"
                "     C     f1            CAT       f2:1          r1b\n"
                "     C     f1            CAT(P)    f2:1          r2\n"
                "     C     lo:hi         XLATE     src           r3\n"
                "     C     lo:hi         XLATE(P)  src           r4\n"
                "     C     lo:hi         XLATE     'a:b'         r5\n"
                "     C                   EVAL      pOut = r1 + '|' + r1b + '|' + r2\n"
                "     C                                  + '|' + r3 + '|' + r4 + '|' + r5\n"
                "     C                   EVAL      *INLR = *ON\n", 0644) == 0,
                "write CATXL22.pgm.rpgle");
            {
                char *cx_argv[] = {
                    g_ibmic, (char *)"--include-dir", g_inc_dir, (char *)"--cc", g_cc,
                    (char *)"--src-root", dir, (char *)"-o", cx_so, cx_src, NULL
                };
                CHECK(run_proc_capture(cx_argv, diag, sizeof(diag)) == 0,
                      "compile CATXL22.pgm.rpgle: %s", diag);
            }
            memset(cx_out, ' ', 80u);
            cx_out[80] = '\0';
            args[0].ptr = cx_out;
            args[0].size = 80u;
            CHECK(ibmi_job_call_native(&job, "PL22", "CATXL22", args, 1u, err, sizeof(err)) == 0,
                  "call CATXL22: %s", err);
            {
                size_t n = 80u;
                while (n > 0u && cx_out[n - 1u] == ' ') cx_out[--n] = '\0';
            }
            /* f1='AB  ' (4A), f2='CD  ' (4A), src='cab  ' (5A):
             * r1  = 'AB  CD  89' (no-colon preserves f1 & f2 declared widths, no-(P) preserves '89')
             * r1b = 'AB CD  789' (:1 trims f1 + 1 space + 4-byte f2, no-(P) preserves '789')
             * r2  = 'AB CD  '    ((P) clears/pads '789' -> 7-byte result)
             * r3  = 'CAB  56789' (5-byte src translated + no-(P) preserves '56789')
             * r4  = 'CAB  '      ((P) clears/pads '56789')
             * r5  = 'A:B3456789' (quote-aware ':' inside Factor 2 literal 'a:b') */
            CHECK(strcmp(cx_out, "AB  CD  89|AB CD  789|AB CD  |CAB  56789|CAB  |A:B3456789") == 0,
                  "CAT/CAT(P)/XLATE/XLATE(P) exact fixed-CHAR semantics (got '%s')", cx_out);
        }

        /* Compiler child process (ibmic --cc) must scrub IBMI_PG_CONNINFO & IBMI_API_TOKEN */
        {
            char probe_cc[PATH_MAX], dump_cc[PATH_MAX], cc_out_so[PATH_MAX];
            char probe_script[PATH_MAX + 512];
            char *dump_txt = (char *)calloc(1u, 16384u);
            int leak_pipe[2] = { -1, -1 };
            pid_t cpid;
            int st = 0;
            snprintf(probe_cc, sizeof(probe_cc), "%s/probe_cc.sh", dir);
            snprintf(dump_cc, sizeof(dump_cc), "%s/cc_env.txt", dir);
            snprintf(cc_out_so, sizeof(cc_out_so), "%s/SUB22_CC.pgm.so", dir);
            snprintf(probe_script, sizeof(probe_script),
                "#!/bin/sh\n"
                "{\n"
                "  echo ENV_BEGIN\n"
                "  env\n"
                "  echo ENV_END\n"
                "  echo FDS_BEGIN\n"
                "  ls /proc/$$/fd\n"
                "  echo FDS_END\n"
                "} > \"%s\"\n"
                "exit 0\n", dump_cc);
            CHECK(write_text_mode(probe_cc, probe_script, 0755) == 0, "write probe_cc.sh");
            CHECK(pipe(leak_pipe) == 0, "open extra pipe before ibmic spawn");
            cpid = fork();
            if (cpid == 0) {
                (void)setenv("IBMI_PG_CONNINFO", "postgresql://ibmi:SuperSecretCC@127.0.0.1/ibmi", 1);
                (void)setenv("IBMI_API_TOKEN", "TokSecretCC_999", 1);
                (void)setenv("MAKEFLAGS", " -- IBMI_PG_CONNINFO=host=127.0.0.1 password=MakeSecretCC_777", 1);
                (void)setenv("WRAPPER_ENV", "prefix PGPASSWORD=WrapSecretCC_888", 1);
                execl(g_ibmic, g_ibmic, "--include-dir", g_inc_dir, "--cc", probe_cc,
                      "-o", cc_out_so, sub_src, (char *)NULL);
                _exit(127);
            }
            if (cpid > 0) {
                while (waitpid(cpid, &st, 0) < 0 && errno == EINTR) {}
            }
            if (leak_pipe[0] >= 0) close(leak_pipe[0]);
            if (leak_pipe[1] >= 0) close(leak_pipe[1]);
            CHECK(dump_txt != NULL && read_text_file(dump_cc, dump_txt, 16384u) == 0,
                  "read cc_env.txt from compiler child");
            if (dump_txt != NULL) {
                CHECK(strstr(dump_txt, "IBMI_PG_CONNINFO") == NULL
                      && strstr(dump_txt, "SuperSecretCC") == NULL,
                      "compiler child env scrubbed of IBMI_PG_CONNINFO");
                CHECK(strstr(dump_txt, "IBMI_API_TOKEN") == NULL
                      && strstr(dump_txt, "TokSecretCC_999") == NULL,
                      "compiler child env scrubbed of IBMI_API_TOKEN");
                CHECK(strstr(dump_txt, "MAKEFLAGS=") == NULL
                      && strstr(dump_txt, "MakeSecretCC_777") == NULL,
                      "compiler child env scrubbed of MAKEFLAGS / embedded PG secret");
                CHECK(strstr(dump_txt, "WrapSecretCC_888") == NULL,
                      "compiler child env scrubbed of embedded PGPASSWORD secret");
                {
                    char bad_fd[32];
                    snprintf(bad_fd, sizeof(bad_fd), "\n%d\n", leak_pipe[0]);
                    CHECK(strstr(dump_txt, bad_fd) == NULL,
                          "compiler child did not inherit extra open pipe fd %d", leak_pipe[0]);
                }
            }
            free(dump_txt);
        }

        ibmi_job_free(&job);
    }

    rm_rf(dir);
}

/* ============================================================================
 * 5. Side-by-Side Live PUB400 MON22OR Money-Math Oracle (ppcrun == ibmic)
 * ============================================================================ */
static void test_money_math_pub400_oracle(void)
{
    char dir[] = "/tmp/step22_mon_XXXXXX";
    char pgm_so[PATH_MAX], tr_path[PATH_MAX], lib_spec[PATH_MAX];
    char savf_path[PATH_MAX], savf_arg[PATH_MAX + 32];
    char ppc_out[112], ibmic_out[112], diag[2048], err[256];
    const char *cdir = getenv("IBMI_CORPUS_DIR");
    int has_savf;
    const char *expected = "100.00|99.99|.333333|.1667|.1666|1.24|-1.24|1.23|1.23|3,-3,2|333333.33";
    char sp96[193];
    IbmiJob job;
    IbmiCallArg args[1];
    size_t i;

    snprintf(savf_path, sizeof(savf_path), "%s/objects/step22/ROBKRAUDYB_S22_ORACLE.savf",
             (cdir != NULL && cdir[0] != '\0') ? cdir : "..");
    snprintf(savf_arg, sizeof(savf_arg), "ROBKRAUDYB=%s", savf_path);
    has_savf = (access(savf_path, R_OK) == 0);
    if (!has_savf) {
        printf("  [skip: external PUB400 ppcrun oracle (step22 MON22OR); set IBMI_CORPUS_DIR]\n");
    }

    /* Direct runtime helper edge checks */
    {
        ibmi_i128_t v = 0;
        CHECK(ibmi_rt_parse_dec128_round("1.235", 2u, 1, &v) == 0 && v == 124,
              "parse_dec128_round('1.235', 2, ha=1) == 124");
        CHECK(ibmi_rt_parse_dec128_round("-1.235", 2u, 1, &v) == 0 && v == -124,
              "parse_dec128_round('-1.235', 2, ha=1) == -124");
        CHECK(ibmi_rt_parse_dec128_round("1.2349", 2u, 1, &v) == 0 && v == 123,
              "parse_dec128_round('1.2349', 2, ha=1) == 123");
        CHECK(ibmi_rt_parse_dec128_round("1.239", 2u, 0, &v) == 0 && v == 123,
              "parse_dec128_round('1.239', 2, ha=0) == 123");
        CHECK(ibmi_rt_parse_dec128_round("-2.5", 0u, 1, &v) == 0 && v == -3,
              "parse_dec128_round('-2.5', 0, ha=1) == -3");
        CHECK(ibmi_rt_parse_dec128_round("+123-", 0u, 0, &v) != 0,
              "parse_dec128_round('+123-') rejected (double sign)");
        CHECK(ibmi_rt_parse_dec128_round("-123-", 0u, 0, &v) != 0,
              "parse_dec128_round('-123-') rejected (double sign)");
        CHECK(ibmi_rt_dec128_cmp((ibmi_i128_t)100, 2u, (ibmi_i128_t)1000000, 6u) == 0,
              "dec128_cmp(1.00, 1.000000) == 0");
        CHECK(ibmi_rt_dec128_cmp((ibmi_i128_t)-105, 2u, (ibmi_i128_t)-1049, 3u) < 0,
              "dec128_cmp(-1.05, -1.049) < 0");
        CHECK(ibmi_rt_dec128_cmp((ibmi_i128_t)1, 1u, (ibmi_i128_t)5, 40u) > 0,
              "dec128_cmp(0.1, 5e-40) > 0 (scale > 38 exact)");
        {
            ibmi_i128_t p10_38 = 1;
            unsigned k;
            for (k = 0u; k < 38u; k++) p10_38 *= 10;
            CHECK(ibmi_rt_dec128_cmp((ibmi_i128_t)4, 1u, p10_38, 39u) > 0,
                  "dec128_cmp(0.4, 10^38 / 10^39 == 0.1) > 0");
            CHECK(ibmi_rt_dec128_cmp((ibmi_i128_t)1, 1u, p10_38 + 1, 39u) < 0,
                  "dec128_cmp(0.1, 0.1 + 10^-39) < 0");
            CHECK(ibmi_rt_dec128_cmp((ibmi_i128_t)1, 1u, p10_38, 39u) == 0,
                  "dec128_cmp(0.1, 10^38 / 10^39) == 0");
        }
    }

    for (i = 0u; i < 96u; i++) { sp96[i * 2u] = '4'; sp96[i * 2u + 1u] = '0'; }
    sp96[192] = '\0';

    CHECK(mkdtemp(dir) != NULL, "mkdtemp MON22OR");
    snprintf(pgm_so, sizeof(pgm_so), "%s/MON22OR.pgm.so", dir);
    snprintf(tr_path, sizeof(tr_path), "%s/MON22OR.json", dir);

    ppc_out[0] = '\0';
    if (has_savf) {
        char *ppc_argv[] = {
            g_ppcrun, (char *)"--no-recording",
            (char *)"--lib", savf_arg,
            (char *)"--pgm", (char *)"ROBKRAUDYB/MON22OR",
            (char *)"--entry", (char *)"PEP",
            (char *)"--pep-arg", sp96,
            (char *)"--services", (char *)"auto",
            (char *)"--trace", tr_path,
            NULL
        };
        CHECK(run_proc_capture(ppc_argv, diag, sizeof(diag)) == 0,
              "ppcrun PUB400 MON22OR: %s", diag);
        CHECK(extract_ppc_pep_str(tr_path, 0x00300280ULL, 96u, ppc_out, sizeof(ppc_out)) == 0,
              "extract ppcrun MON22OR pOut");
    }

    {
        char *ibmic_argv[] = {
            g_ibmic,
            (char *)"--include-dir", g_inc_dir,
            (char *)"--cc", g_cc,
            (char *)"--src-root", (char *)"tests/step22",
            (char *)"-o", pgm_so,
            (char *)"tests/step22/MON22OR.pgm.rpgle", NULL
        };
        CHECK(run_proc_capture(ibmic_argv, diag, sizeof(diag)) == 0,
              "compile tests/step22/MON22OR.pgm.rpgle: %s", diag);
    }

    ibmi_job_init(&job);
    snprintf(lib_spec, sizeof(lib_spec), "S22OR=%s", dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add S22OR: %s", err);
    memset(ibmic_out, ' ', 96u);
    ibmic_out[96] = '\0';
    memset(args, 0, sizeof(args));
    args[0].ptr = ibmic_out;
    args[0].size = 96u;
    CHECK(ibmi_job_call_native(&job, "S22OR", "MON22OR", args, 1u, err, sizeof(err)) == 0,
          "call ibmic MON22OR: %s", err);
    {
        size_t n = 96u;
        while (n > 0u && ibmic_out[n - 1u] == ' ') ibmic_out[--n] = '\0';
    }

    CHECK(strcmp(ibmic_out, expected) == 0,
          "MON22OR exact ibmic money-math expected '%s', got '%s'", expected, ibmic_out);
    if (has_savf) {
        CHECK(strcmp(ppc_out, ibmic_out) == 0,
              "MON22OR zero-drift parity: ppcrun='%s' vs ibmic='%s'", ppc_out, ibmic_out);
    }

    /* Chained wide PACKED(15:2) multiplication, pure-fraction .5 * .5,
     * compound *= with high-scale RHS (256-bit no-overflow), and EVAL(H) string parse */
    {
        char ch_src[PATH_MAX], ch_so[PATH_MAX], ch_out[96];
        snprintf(ch_src, sizeof(ch_src), "%s/MON22CH.pgm.rpgle", dir);
        snprintf(ch_so, sizeof(ch_so), "%s/MON22CH.pgm.so", dir);
        CHECK(write_text_mode(ch_src,
            "**free\n"
            "dcl-pi *n;\n"
            "  pOut char(80);\n"
            "end-pi;\n"
            "dcl-s a packed(15:2) inz(1.50);\n"
            "dcl-s b packed(15:2) inz(1.50);\n"
            "dcl-s c packed(15:2) inz(1.50);\n"
            "dcl-s rH packed(15:2);\n"
            "dcl-s rT packed(15:2);\n"
            "dcl-s pf packed(7:2);\n"
            "dcl-s amt packed(15:2) inz(10000000.00);\n"
            "dcl-s sVal char(10) inz('1.235');\n"
            "dcl-s sH packed(7:2);\n"
            "eval(h) rH = a * b * c;\n"
            "rT = a * b * c;\n"
            "pf = .5 * .5;\n"
            "amt *= (1 / 3);\n"
            "eval(h) sH = sVal;\n"
            "pOut = %trim(%char(rH)) + '|' + %trim(%char(rT)) + '|'\n"
            "     + %trim(%char(pf)) + '|' + %trim(%char(amt)) + '|'\n"
            "     + %trim(%char(sH));\n"
            "*inlr = *on;\n"
            "return;\n", 0644) == 0, "write MON22CH.pgm.rpgle");
        {
            char *ch_argv[] = {
                g_ibmic, (char *)"--include-dir", g_inc_dir, (char *)"--cc", g_cc,
                (char *)"--src-root", dir, (char *)"-o", ch_so, ch_src, NULL
            };
            CHECK(run_proc_capture(ch_argv, diag, sizeof(diag)) == 0,
                  "compile MON22CH.pgm.rpgle: %s", diag);
        }
        memset(ch_out, ' ', 80u);
        ch_out[80] = '\0';
        args[0].ptr = ch_out;
        args[0].size = 80u;
        CHECK(ibmi_job_call_native(&job, "S22OR", "MON22CH", args, 1u, err, sizeof(err)) == 0,
              "call MON22CH: %s", err);
        {
            size_t n = 80u;
            while (n > 0u && ch_out[n - 1u] == ' ') ch_out[--n] = '\0';
        }
        CHECK(strcmp(ch_out, "3.38|3.37|.25|3333333.33|1.24") == 0,
              "MON22CH chained mul / pure-frac / *= / EVAL(H) str: got '%s'", ch_out);
    }

    ibmi_job_free(&job);
    rm_rf(dir);
}

/* ============================================================================
 * 6. Mode B (Live PostgreSQL 18): Least-Privilege ibmi_app + Live DEC() TRUNC
 * ============================================================================ */
static void test_pg_live_least_priv_and_dec(void)
{
    IbmiPgClient *pg = NULL;
    IbmiPgQueryResult res;
    char sql[512], err[256];
    size_t nparams = 0u;
    int rc;

    memset(&res, 0, sizeof(res));
    CHECK(ibmi_pg_connect(g_pg_conninfo, &pg, err, sizeof(err)) == 0 && pg != NULL,
          "connect live PG 18 as least-privilege role: %s", err);
    if (pg == NULL) return;

    /* 6A: Verify connected role is NOT a superuser */
    rc = ibmi_pg_query(pg, "SELECT current_setting('is_superuser')",
                       NULL, 0u, &res, err, sizeof(err));
    CHECK(rc == 0 && res.row_count == 1u && res.col_count >= 1u
          && res.rows[0][0] != NULL && strcmp(res.rows[0][0], "off") == 0,
          "live PG role is_superuser == 'off' (got rc=%d val='%s', err='%s')",
          rc, (res.row_count > 0u && res.col_count > 0u && res.rows[0][0] != NULL)
              ? res.rows[0][0] : "", err);
    ibmi_pg_query_result_free(&res);

    /* 6B: Verify PostgreSQL itself denies pg_read_file('/etc/passwd') (defense in depth) */
    err[0] = '\0';
    rc = ibmi_pg_query(pg, "SELECT pg_read_file('/etc/passwd')",
                       NULL, 0u, &res, err, sizeof(err));
    CHECK(rc != 0, "live PG 18 denies pg_read_file('/etc/passwd') for ibmi_app");
    ibmi_pg_query_result_free(&res);

    /* 6C: Execute translated Db2 DEC(1.239, 5, 2) and DEC(-1.239, 5, 2) on live PG 18 */
    CHECK(ibmi_pg_translate_select_sql(
              "SELECT DEC(1.239, 5, 2), DEC(-1.239, 5, 2)",
              "public", sql, sizeof(sql), &nparams, err, sizeof(err)) == 0,
          "translate live DEC truncation query: %s", err);
    rc = ibmi_pg_query(pg, sql, NULL, 0u, &res, err, sizeof(err));
    CHECK(rc == 0 && res.row_count == 1u && res.col_count >= 2u,
          "execute live DEC truncation query: %s (sql='%s')", err, sql);
    if (rc == 0 && res.row_count == 1u && res.col_count >= 2u) {
        const char *vpos = res.rows[0][0] != NULL ? res.rows[0][0] : "";
        const char *vneg = res.rows[0][1] != NULL ? res.rows[0][1] : "";
        CHECK(strcmp(vpos, "1.23") == 0,
              "live PG 18 DEC(1.239, 5, 2) == '1.23' (Db2 trunc, got '%s')", vpos);
        CHECK(strcmp(vneg, "-1.23") == 0,
              "live PG 18 DEC(-1.239, 5, 2) == '-1.23' (Db2 trunc, got '%s')", vneg);
    }
    ibmi_pg_query_result_free(&res);
    ibmi_pg_disconnect(pg);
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
        } else if (strcmp(argv[i], "--pg-conninfo") == 0 && i + 1 < argc) {
            snprintf(g_pg_conninfo, sizeof(g_pg_conninfo), "%s", argv[++i]);
        }
    }

    test_termd_security_and_ws_auth();
    test_sql_blocklist_and_dec_truncation();
    test_api_sql_read_only_fail_closed();
    test_fixed_format_fail_closed_and_plist();
    test_money_math_pub400_oracle();
    if (g_pg_conninfo[0] != '\0') {
        test_pg_live_least_priv_and_dec();
    }

    printf("step22_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
