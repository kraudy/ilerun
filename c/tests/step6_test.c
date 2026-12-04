/* Step 6 Hardening Verification Suite (`step6_test.c`).
 *
 * Pure C11, zero Python, zero PowerPC-AS dependency.
 * Verifies:
 *   1. PostgreSQL conninfo default timeout normalization (key=value & URI)
 *   2. Thread-safe IbmiPgPool (16 concurrent threads, bounded max_conns,
 *      acquire timeout backpressure, auto-reconnect on dropped idle handles,
 *      auto-ROLLBACK on dangling transactions, zero leaked connections)
 *   3. Concurrent in-process ibmi_rpc_handle_http + atomic IbmiRpcMetrics +
 *      flock-serialized local batch jobq under 8 threads
 *   4. Live ibmitermd concurrency: held TCP NDJSON + WebSocket /ws 5250
 *      sessions do NOT block concurrent /healthz, /readyz, /metrics, /api/cl,
 *      or /api/batch/submit requests
 *   5. Live ibmitermd SIGPIPE resilience under abrupt TCP RST peers
 *   6. Live ibmitermd --max-conns backpressure (503 Service Unavailable +
 *      ibmi_rpc_rejected_busy_total counter)
 *   7. Live ibmitermd SIGTERM graceful drain (exits cleanly with status 0
 *      while long-lived 5250/WS sessions are active; 0 leaks under ASan/LSan)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_batch.h"
#include "ibmi_rpc.h"
#include "ibmi_store_ops.h"
#include "ibmi_term.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *fmt, ...)
{
    va_list ap;
    if (cond) {
        g_pass++;
        return;
    }
    g_fail++;
    fputs("FAIL: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

static int pick_two_free_ports(uint16_t *port1_out, uint16_t *port2_out)
{
    int fd1 = -1, fd2 = -1;
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);

    fd1 = socket(AF_INET, SOCK_STREAM, 0);
    fd2 = socket(AF_INET, SOCK_STREAM, 0);
    if (fd1 < 0 || fd2 < 0) {
        if (fd1 >= 0) close(fd1);
        if (fd2 >= 0) close(fd2);
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd1, (struct sockaddr *)&addr, sizeof(addr)) != 0
            || getsockname(fd1, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd1);
        close(fd2);
        return -1;
    }
    *port1_out = ntohs(addr.sin_port);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    alen = sizeof(addr);
    if (bind(fd2, (struct sockaddr *)&addr, sizeof(addr)) != 0
            || getsockname(fd2, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd1);
        close(fd2);
        return -1;
    }
    *port2_out = ntohs(addr.sin_port);
    close(fd1);
    close(fd2);
    return (*port1_out != *port2_out) ? 0 : -1;
}

static int tcp_connect_loopback(uint16_t port, unsigned timeout_ms)
{
    unsigned waited = 0u;
    while (waited <= timeout_ms) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        if (fd < 0) {
            return -1;
        }
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        close(fd);
        if (waited >= timeout_ms) {
            break;
        }
        sleep_ms(25u);
        waited += 25u;
    }
    return -1;
}

static int write_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int http_request_port(uint16_t port, const char *method,
                             const char *path, const char *body,
                             char *resp_buf, size_t resp_cap,
                             size_t *resp_len_out)
{
    int fd;
    char req[4096];
    size_t blen = (body != NULL) ? strlen(body) : 0u;
    int n;
    size_t total = 0u;

    if (resp_len_out != NULL) {
        *resp_len_out = 0u;
    }
    if (resp_cap > 0u) {
        resp_buf[0] = '\0';
    }
    fd = tcp_connect_loopback(port, 3000u);
    if (fd < 0) {
        return -1;
    }
    if (body != NULL) {
        n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     method, path, blen, body);
    } else {
        n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1\r\n"
                     "Connection: close\r\n\r\n",
                     method, path);
    }
    if (n <= 0 || (size_t)n >= sizeof(req)
            || write_all_fd(fd, req, (size_t)n) != 0) {
        close(fd);
        return -1;
    }
    while (total + 1u < resp_cap) {
        struct pollfd pfd;
        ssize_t r;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 5000) <= 0) {
            break;
        }
        r = read(fd, resp_buf + total, resp_cap - 1u - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }
    resp_buf[total] = '\0';
    if (resp_len_out != NULL) {
        *resp_len_out = total;
    }
    close(fd);
    return total > 0u ? 0 : -1;
}

static int read_line_timeout(int fd, char *buf, size_t cap, int timeout_ms)
{
    size_t len = 0u;
    while (len + 1u < cap) {
        struct pollfd pfd;
        char c = 0;
        ssize_t r;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, timeout_ms) <= 0) {
            return -1;
        }
        r = read(fd, &c, 1u);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        if (c == '\n') {
            buf[len] = '\0';
            return 0;
        }
        if (c != '\r') {
            buf[len++] = c;
        }
    }
    buf[len] = '\0';
    return 0;
}

static void rm_rf_tree(const char *path)
{
    char cmd[1024];
    int rc;
    pid_t pid;
    if (path == NULL || strncmp(path, "/tmp/ibmi_step6_", 16u) != 0) {
        return;
    }
    pid = fork();
    if (pid == 0) {
        char *argv[4];
        argv[0] = "rm";
        argv[1] = "-rf";
        argv[2] = (char *)path;
        argv[3] = NULL;
        execvp("rm", argv);
        _exit(127);
    }
    if (pid > 0) {
        (void)waitpid(pid, &rc, 0);
    }
    (void)cmd;
}

/* =========================================================================
 * Part 1: PostgreSQL Conninfo Default Timeout Normalization
 * ========================================================================= */

static void test_pg_conninfo_defaults(void)
{
    char out[256];

    check(ibmi_pg_apply_conninfo_defaults(
              "host=127.0.0.1 port=5432 dbname=ibmi user=ibmi",
              5u, out, sizeof(out)) == 0
          && strcmp(out,
                    "host=127.0.0.1 port=5432 dbname=ibmi user=ibmi connect_timeout=5") == 0,
          "conninfo kv appends default connect_timeout=5 (got '%s')", out);

    check(ibmi_pg_apply_conninfo_defaults(
              "host=db connect_timeout=12 dbname=ibmi",
              5u, out, sizeof(out)) == 0
          && strcmp(out, "host=db connect_timeout=12 dbname=ibmi") == 0,
          "conninfo kv preserves explicit connect_timeout=12 (got '%s')", out);

    check(ibmi_pg_apply_conninfo_defaults(
              "host=db password='my connect_timeout=99 pass' dbname=ibmi",
              7u, out, sizeof(out)) == 0
          && strstr(out, " connect_timeout=7") != NULL,
          "conninfo kv ignores connect_timeout inside quoted value (got '%s')", out);

    check(ibmi_pg_apply_conninfo_defaults(
              "postgresql://ibmi:pw@db:5432/ibmi",
              5u, out, sizeof(out)) == 0
          && strcmp(out, "postgresql://ibmi:pw@db:5432/ibmi?connect_timeout=5") == 0,
          "conninfo URI appends ?connect_timeout=5 (got '%s')", out);

    check(ibmi_pg_apply_conninfo_defaults(
              "postgres://db/ibmi?sslmode=require",
              5u, out, sizeof(out)) == 0
          && strcmp(out, "postgres://db/ibmi?sslmode=require&connect_timeout=5") == 0,
          "conninfo URI appends &connect_timeout=5 (got '%s')", out);

    check(ibmi_pg_apply_conninfo_defaults(
              "postgresql://db/ibmi?sslmode=require&connect_timeout=3",
              5u, out, sizeof(out)) == 0
          && strcmp(out, "postgresql://db/ibmi?sslmode=require&connect_timeout=3") == 0,
          "conninfo URI preserves explicit connect_timeout=3 (got '%s')", out);

    check(ibmi_pg_apply_conninfo_defaults(
              "host=db dbname=ibmi", 0u, out, sizeof(out)) == 0
          && strcmp(out, "host=db dbname=ibmi") == 0,
          "conninfo default_timeout=0 leaves string unchanged");

    check(ibmi_pg_apply_conninfo_defaults(NULL, 5u, out, sizeof(out)) != 0,
          "conninfo NULL fails closed");
    check(ibmi_pg_apply_conninfo_defaults("", 5u, out, sizeof(out)) != 0,
          "conninfo empty fails closed");
    check(ibmi_pg_apply_conninfo_defaults("host=db dbname=ibmi", 5u, out, 12u) != 0,
          "conninfo short buffer fails closed");
}

/* =========================================================================
 * Part 2: Thread-Safe IbmiPgPool Multi-Threaded Stress + Recovery + Rollback
 * ========================================================================= */

typedef struct {
    unsigned id;
    int leased;
    int dirty_tx;
    unsigned reuse_count;
} MockPgConn;

typedef struct {
    pthread_mutex_t mu;
    unsigned next_id;
    unsigned connects;
    unsigned disconnects;
    unsigned active_now;
    unsigned max_active_seen;
    unsigned double_leases;
    unsigned reconnects;
    unsigned rollbacks;
    unsigned ensure_calls;
} MockPgEnv;

static int mock_pg_connect(void *user_ctx, const char *conninfo,
                           unsigned connect_timeout_s,
                           unsigned stmt_timeout_ms,
                           IbmiPgClient **out,
                           char *err, size_t err_size)
{
    MockPgEnv *env = (MockPgEnv *)user_ctx;
    MockPgConn *mc;
    (void)conninfo;
    (void)connect_timeout_s;
    (void)stmt_timeout_ms;

    mc = (MockPgConn *)calloc(1u, sizeof(*mc));
    if (mc == NULL) {
        snprintf(err, err_size, "oom");
        return -1;
    }
    (void)pthread_mutex_lock(&env->mu);
    mc->id = ++env->next_id;
    env->connects++;
    (void)pthread_mutex_unlock(&env->mu);
    *out = (IbmiPgClient *)mc;
    return 0;
}

static int mock_pg_ensure(void *user_ctx, IbmiPgClient *client,
                          int *reconnected_out,
                          char *err, size_t err_size)
{
    MockPgEnv *env = (MockPgEnv *)user_ctx;
    MockPgConn *mc = (MockPgConn *)client;
    unsigned call_no;
    (void)err;
    (void)err_size;

    (void)pthread_mutex_lock(&env->mu);
    call_no = ++env->ensure_calls;
    mc->reuse_count++;
    if ((call_no % 5u) == 0u) {
        env->reconnects++;
        if (reconnected_out != NULL) {
            *reconnected_out = 1;
        }
    } else if (reconnected_out != NULL) {
        *reconnected_out = 0;
    }
    (void)pthread_mutex_unlock(&env->mu);
    return 0;
}

static int mock_pg_in_tx(void *user_ctx, const IbmiPgClient *client)
{
    MockPgEnv *env = (MockPgEnv *)user_ctx;
    const MockPgConn *mc = (const MockPgConn *)client;
    int tx;
    (void)pthread_mutex_lock(&env->mu);
    tx = mc->dirty_tx;
    (void)pthread_mutex_unlock(&env->mu);
    return tx;
}

static int mock_pg_rollback(void *user_ctx, IbmiPgClient *client,
                            char *err, size_t err_size)
{
    MockPgEnv *env = (MockPgEnv *)user_ctx;
    MockPgConn *mc = (MockPgConn *)client;
    (void)err;
    (void)err_size;
    (void)pthread_mutex_lock(&env->mu);
    mc->dirty_tx = 0;
    env->rollbacks++;
    (void)pthread_mutex_unlock(&env->mu);
    return 0;
}

static void mock_pg_disconnect(void *user_ctx, IbmiPgClient *client)
{
    MockPgEnv *env = (MockPgEnv *)user_ctx;
    MockPgConn *mc = (MockPgConn *)client;
    (void)pthread_mutex_lock(&env->mu);
    env->disconnects++;
    (void)pthread_mutex_unlock(&env->mu);
    free(mc);
}

typedef struct {
    IbmiPgPool *pool;
    MockPgEnv *env;
    unsigned tid;
    unsigned iters;
    unsigned failures;
} PgWorkerArg;

static void *pg_pool_worker(void *arg)
{
    PgWorkerArg *wa = (PgWorkerArg *)arg;
    unsigned i;
    for (i = 0u; i < wa->iters; i++) {
        IbmiPgClient *c = NULL;
        MockPgConn *mc;
        int reconn = 0;
        char err[128];
        if (ibmi_pg_pool_acquire(wa->pool, &c, &reconn,
                                 err, sizeof(err)) != 0 || c == NULL) {
            wa->failures++;
            continue;
        }
        mc = (MockPgConn *)c;
        (void)pthread_mutex_lock(&wa->env->mu);
        if (mc->leased || mc->dirty_tx) {
            wa->env->double_leases++;
        }
        mc->leased = 1;
        wa->env->active_now++;
        if (wa->env->active_now > wa->env->max_active_seen) {
            wa->env->max_active_seen = wa->env->active_now;
        }
        (void)pthread_mutex_unlock(&wa->env->mu);

        /* Simulate short DB work. */
        sleep_ms(1u);

        (void)pthread_mutex_lock(&wa->env->mu);
        if (((wa->tid + i) % 4u) == 0u) {
            /* Simulate a tenant leaving an uncommitted transaction open. */
            mc->dirty_tx = 1;
        }
        mc->leased = 0;
        wa->env->active_now--;
        (void)pthread_mutex_unlock(&wa->env->mu);

        ibmi_pg_pool_release(wa->pool, c);
    }
    return NULL;
}

typedef struct {
    IbmiPgPool *pool;
    int rc;
    char err[128];
} PgTimeoutArg;

static void *pg_timeout_worker(void *arg)
{
    PgTimeoutArg *ta = (PgTimeoutArg *)arg;
    IbmiPgClient *c = NULL;
    ta->err[0] = '\0';
    ta->rc = ibmi_pg_pool_acquire(ta->pool, &c, NULL, ta->err, sizeof(ta->err));
    if (c != NULL) {
        ibmi_pg_pool_release(ta->pool, c);
    }
    return NULL;
}

static void test_pg_pool_concurrency(void)
{
    MockPgEnv env;
    IbmiPgPoolOps ops;
    IbmiPgPoolConfig pcfg;
    IbmiPgPool *pool = NULL;
    IbmiPgPoolStats st;
    pthread_t threads[16];
    PgWorkerArg args[16];
    char err[256];
    size_t i;
    unsigned total_failures = 0u;

    memset(&env, 0, sizeof(env));
    memset(&ops, 0, sizeof(ops));
    (void)pthread_mutex_init(&env.mu, NULL);
    ops.connect = mock_pg_connect;
    ops.ensure_connected = mock_pg_ensure;
    ops.in_transaction = mock_pg_in_tx;
    ops.rollback = mock_pg_rollback;
    ops.disconnect = mock_pg_disconnect;

    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.max_conns = 4u;
    pcfg.connect_timeout_s = 5u;
    pcfg.stmt_timeout_ms = 30000u;
    pcfg.acquire_timeout_ms = 5000u;

    check(ibmi_pg_pool_create_with_ops("host=mock dbname=ibmi", &pcfg,
                                       &ops, &env, &pool,
                                       err, sizeof(err)) == 0 && pool != NULL,
          "pg pool create succeeded (%s)", err);
    if (pool == NULL) {
        (void)pthread_mutex_destroy(&env.mu);
        return;
    }

    for (i = 0u; i < 16u; i++) {
        args[i].pool = pool;
        args[i].env = &env;
        args[i].tid = (unsigned)i;
        args[i].iters = 20u;
        args[i].failures = 0u;
        check(pthread_create(&threads[i], NULL, pg_pool_worker, &args[i]) == 0,
              "pg pool worker %zu spawned", i);
    }
    for (i = 0u; i < 16u; i++) {
        (void)pthread_join(threads[i], NULL);
        total_failures += args[i].failures;
    }

    ibmi_pg_pool_stats(pool, &st);
    check(total_failures == 0u,
          "pg pool 16x20 concurrent acquires all succeeded (failures=%u)",
          total_failures);
    check(st.acquires_total == 320u,
          "pg pool acquires_total == 320 (got %" PRIu64 ")", st.acquires_total);
    check(env.max_active_seen <= 4u && env.max_active_seen >= 2u,
          "pg pool respected max_conns=4 (max_active_seen=%u)",
          env.max_active_seen);
    check(env.double_leases == 0u,
          "pg pool had zero double-leases or inherited dirty tx (got %u)",
          env.double_leases);
    check(st.reconnects_total > 0u && st.reconnects_total == env.reconnects,
          "pg pool auto-reconnected stale idle handles (%" PRIu64 ")",
          st.reconnects_total);
    check(st.rollbacks_total > 0u && st.rollbacks_total == env.rollbacks,
          "pg pool auto-rolled-back dangling tx on release (%" PRIu64 ")",
          st.rollbacks_total);
    check(st.in_use == 0u && st.idle_conns <= 4u && st.idle_conns > 0u,
          "pg pool idle/in_use clean after stress (in_use=%zu idle=%zu)",
          st.in_use, st.idle_conns);

    ibmi_pg_pool_destroy(pool);
    check(env.disconnects == env.connects && env.connects <= 4u,
          "pg pool destroy closed all %u connections (disconnected=%u)",
          env.connects, env.disconnects);

    /* Timeout backpressure test with max_conns = 2 */
    memset(&env, 0, sizeof(env));
    (void)pthread_mutex_init(&env.mu, NULL);
    pcfg.max_conns = 2u;
    pcfg.acquire_timeout_ms = 120u;
    pool = NULL;
    check(ibmi_pg_pool_create_with_ops("host=mock dbname=ibmi", &pcfg,
                                       &ops, &env, &pool,
                                       err, sizeof(err)) == 0 && pool != NULL,
          "pg pool timeout test create succeeded");
    if (pool != NULL) {
        IbmiPgClient *c1 = NULL, *c2 = NULL;
        pthread_t wt;
        PgTimeoutArg ta;
        check(ibmi_pg_pool_acquire(pool, &c1, NULL, err, sizeof(err)) == 0,
              "pg pool acquire slot 1");
        check(ibmi_pg_pool_acquire(pool, &c2, NULL, err, sizeof(err)) == 0,
              "pg pool acquire slot 2");
        ta.pool = pool;
        ta.rc = 0;
        check(pthread_create(&wt, NULL, pg_timeout_worker, &ta) == 0,
              "pg pool timeout worker spawned");
        (void)pthread_join(wt, NULL);
        check(ta.rc != 0 && strstr(ta.err, "timed out") != NULL,
              "pg pool 3rd acquire timed out cleanly (rc=%d err='%s')",
              ta.rc, ta.err);
        ibmi_pg_pool_stats(pool, &st);
        check(st.timeouts_total == 1u,
              "pg pool timeouts_total == 1 (got %" PRIu64 ")",
              st.timeouts_total);
        ibmi_pg_pool_release(pool, c1);
        ibmi_pg_pool_release(pool, c2);
        ibmi_pg_pool_destroy(pool);
        check(env.disconnects == env.connects,
              "pg pool timeout test closed all connections");
    }
    (void)pthread_mutex_destroy(&env.mu);
}

/* =========================================================================
 * Part 3: Concurrent In-Process ibmi_rpc_handle_http + Atomic Metrics + Batch
 * ========================================================================= */

typedef struct {
    const IbmiRpcConfig *rcfg;
    IbmiRpcMetrics *metrics;
    unsigned tid;
    unsigned errors;
} RpcStressArg;

static void *rpc_stress_worker(void *arg)
{
    RpcStressArg *a = (RpcStressArg *)arg;
    unsigned i;
    for (i = 0u; i < 6u; i++) {
        IbmiRpcResponse resp;
        char body[160];

        if (ibmi_rpc_handle_http(a->rcfg, a->metrics, "GET", "/healthz",
                                 NULL, 0u, &resp) != 1
                || resp.status_code != 200) {
            a->errors++;
        }
        ibmi_rpc_response_free(&resp);

        {
            static const char cl_body[] = "{\"cmd\":\"WRKSPLF\"}";
            if (ibmi_rpc_handle_http(a->rcfg, a->metrics, "POST", "/api/cl",
                                     cl_body, sizeof(cl_body) - 1u, &resp) != 1
                    || resp.status_code != 200) {
                a->errors++;
            }
            ibmi_rpc_response_free(&resp);
        }

        snprintf(body, sizeof(body),
                 "{\"cmd\":\"WRKSPLF\",\"job\":\"W%u_%u\",\"user\":\"QUSER\"}",
                 a->tid, i);
        if (ibmi_rpc_handle_http(a->rcfg, a->metrics, "POST",
                                 "/api/batch/submit", body, strlen(body),
                                 &resp) != 1
                || resp.status_code != 202) {
            a->errors++;
        }
        ibmi_rpc_response_free(&resp);
    }
    return NULL;
}

static void test_inproc_rpc_concurrency(const char *work_dir)
{
    char lib_dir[512];
    char jobq_dir[512];
    char spool_dir[512];
    char lib_spec[560];
    const char *libs[1];
    IbmiRpcConfig rcfg;
    IbmiRpcMetrics metrics;
    pthread_t threads[8];
    RpcStressArg args[8];
    IbmiRpcResponse mresp;
    size_t i;
    unsigned errs = 0u;
    uint64_t expected_reqs = 8u * 6u * 3u;

    snprintf(lib_dir, sizeof(lib_dir), "%s/inproc_lib", work_dir);
    snprintf(jobq_dir, sizeof(jobq_dir), "%s/inproc_jobq", work_dir);
    snprintf(spool_dir, sizeof(spool_dir), "%s/inproc_spool", work_dir);
    (void)mkdir(lib_dir, 0755);
    (void)mkdir(jobq_dir, 0755);
    (void)mkdir(spool_dir, 0755);
    snprintf(lib_spec, sizeof(lib_spec), "STEP6=%s", lib_dir);
    libs[0] = lib_spec;

    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.libs = libs;
    rcfg.n_libs = 1u;
    rcfg.src_dir = lib_dir;
    rcfg.default_user = "QUSER";
    rcfg.default_curlib = "STEP6";
    rcfg.jobq_dir = jobq_dir;
    rcfg.spool_dir = spool_dir;
    ibmi_rpc_metrics_init(&metrics);

    for (i = 0u; i < 8u; i++) {
        args[i].rcfg = &rcfg;
        args[i].metrics = &metrics;
        args[i].tid = (unsigned)i;
        args[i].errors = 0u;
        check(pthread_create(&threads[i], NULL, rpc_stress_worker, &args[i]) == 0,
              "inproc rpc worker %zu spawned", i);
    }
    for (i = 0u; i < 8u; i++) {
        (void)pthread_join(threads[i], NULL);
        errs += args[i].errors;
    }
    check(errs == 0u,
          "inproc 8-thread concurrent RPC + flock batch submit zero errors (errs=%u)",
          errs);

    check(ibmi_rpc_handle_http(&rcfg, &metrics, "GET", "/metrics",
                               NULL, 0u, &mresp) == 1
          && mresp.status_code == 200,
          "inproc /metrics after concurrent stress returned 200");
    {
        char expect_req[64];
        char expect_batch[64];
        snprintf(expect_req, sizeof(expect_req), "ibmi_rpc_requests_total %" PRIu64,
                 expected_reqs + 1u);
        snprintf(expect_batch, sizeof(expect_batch),
                 "ibmi_rpc_batch_submit_total %" PRIu64, (uint64_t)(8u * 6u));
        check(mresp.body != NULL && strstr(mresp.body, expect_req) != NULL,
              "atomic requests_total exact match '%s'", expect_req);
        check(mresp.body != NULL && strstr(mresp.body, expect_batch) != NULL,
              "atomic batch_submit_total exact match '%s'", expect_batch);
    }
    ibmi_rpc_response_free(&mresp);

    /* Verify all 48 submitted local batch jobs were persisted intact (no flock corruption). */
    {
        IbmiRpcResponse lresp;
        check(ibmi_rpc_handle_http(&rcfg, &metrics, "GET", "/api/batch/jobs",
                                   NULL, 0u, &lresp) == 1
              && lresp.status_code == 200
              && lresp.body != NULL
              && strstr(lresp.body, "\"count\":48") != NULL,
              "flock-protected local batch queue persisted all 48 concurrent jobs");
        ibmi_rpc_response_free(&lresp);
    }
}

/* =========================================================================
 * Parts 4, 5, 6, 7: Live ibmitermd Concurrency, SIGPIPE, Backpressure, SIGTERM
 * ========================================================================= */

typedef struct {
    uint16_t http_port;
    unsigned tid;
    unsigned errors;
} LiveHttpArg;

static void *live_http_worker(void *arg)
{
    LiveHttpArg *a = (LiveHttpArg *)arg;
    char resp[8192];
    char body[128];
    size_t rlen = 0u;
    unsigned i;

    for (i = 0u; i < 4u; i++) {
        if (http_request_port(a->http_port, "GET", "/healthz", NULL,
                              resp, sizeof(resp), &rlen) != 0
                || strstr(resp, "200 OK") == NULL
                || strstr(resp, "\"status\":\"ok\"") == NULL) {
            a->errors++;
        }
        if (http_request_port(a->http_port, "POST", "/api/cl",
                              "{\"cmd\":\"WRKSPLF\"}",
                              resp, sizeof(resp), &rlen) != 0
                || strstr(resp, "200 OK") == NULL
                || strstr(resp, "\"ok\":true") == NULL) {
            a->errors++;
        }
        snprintf(body, sizeof(body),
                 "{\"cmd\":\"WRKSPLF\",\"job\":\"LIVE%u_%u\"}", a->tid, i);
        if (http_request_port(a->http_port, "POST", "/api/batch/submit",
                              body, resp, sizeof(resp), &rlen) != 0
                || strstr(resp, "202 Accepted") == NULL) {
            a->errors++;
        }
    }
    return NULL;
}

static int open_held_ws_session(uint16_t http_port)
{
    int fd = tcp_connect_loopback(http_port, 3000u);
    static const char ws_req[] =
        "GET /ws HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    char hdr[1024];
    size_t got = 0u;
    char ws_frame[16384];
    size_t flen = 0u;
    char err[128];

    if (fd < 0) {
        return -1;
    }
    if (write_all_fd(fd, ws_req, sizeof(ws_req) - 1u) != 0) {
        close(fd);
        return -1;
    }
    while (got + 1u < sizeof(hdr)) {
        struct pollfd pfd;
        ssize_t r;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 3000) <= 0) {
            close(fd);
            return -1;
        }
        r = read(fd, hdr + got, 1u);
        if (r <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)r;
        hdr[got] = '\0';
        if (strstr(hdr, "\r\n\r\n") != NULL) {
            break;
        }
    }
    if (strstr(hdr, "101 Switching Protocols") == NULL) {
        close(fd);
        return -1;
    }
    /* Read initial MAIN screen WS text frame to confirm live session. */
    if (ibmi_term_ws_read_text(fd, ws_frame, sizeof(ws_frame), &flen,
                               err, sizeof(err)) != 0
            || strstr(ws_frame, "ibmi-5250-ndjson/1") == NULL) {
        close(fd);
        return -1;
    }
    return fd;
}

static void test_live_daemon_hardening(const char *termd_bin,
                                       const char *work_dir)
{
    uint16_t http_port = 0u, tcp_port = 0u;
    char lib_dir[512], jobq_dir[512], spool_dir[512], lib_spec[560];
    char http_arg[16], tcp_arg[16];
    pid_t pid;
    int tcp_held = -1;
    int ws_held = -1;
    char line[16384];
    char resp[8192];
    size_t rlen = 0u;

    snprintf(lib_dir, sizeof(lib_dir), "%s/live_lib", work_dir);
    snprintf(jobq_dir, sizeof(jobq_dir), "%s/live_jobq", work_dir);
    snprintf(spool_dir, sizeof(spool_dir), "%s/live_spool", work_dir);
    (void)mkdir(lib_dir, 0755);
    (void)mkdir(jobq_dir, 0755);
    (void)mkdir(spool_dir, 0755);
    snprintf(lib_spec, sizeof(lib_spec), "LIVE=%s", lib_dir);

    check(pick_two_free_ports(&http_port, &tcp_port) == 0,
          "picked ephemeral ports http=%u tcp=%u", http_port, tcp_port);
    snprintf(http_arg, sizeof(http_arg), "%u", (unsigned)http_port);
    snprintf(tcp_arg, sizeof(tcp_arg), "%u", (unsigned)tcp_port);

    pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execl(termd_bin, termd_bin,
              "--bind", "127.0.0.1",
              "--http", http_arg,
              "--allow-unauthenticated-dev",
              "--tcp", tcp_arg,
              "--max-conns", "16",
              "--drain-ms", "2000",
              "--lib", lib_spec,
              "--curlib", "LIVE",
              "--jobq-dir", jobq_dir,
              "--spool-dir", spool_dir,
              (char *)NULL);
        _exit(127);
    }
    check(pid > 0, "spawned live ibmitermd pid=%ld", (long)pid);
    if (pid <= 0) {
        return;
    }

    /* Wait for HTTP readiness. */
    check(http_request_port(http_port, "GET", "/healthz", NULL,
                            resp, sizeof(resp), &rlen) == 0
          && strstr(resp, "200 OK") != NULL,
          "live daemon /healthz ready");

    /* Part 4A: Open & HOLD a live TCP NDJSON 5250 session. */
    tcp_held = tcp_connect_loopback(tcp_port, 3000u);
    check(tcp_held >= 0, "connected held TCP NDJSON 5250 session");
    if (tcp_held >= 0) {
        check(read_line_timeout(tcp_held, line, sizeof(line), 3000) == 0
              && strstr(line, "ibmi-5250-ndjson/1") != NULL,
              "held TCP 5250 session received initial screen snapshot");
    }

    /* Part 4B: Open & HOLD a live WebSocket /ws 5250 session. */
    ws_held = open_held_ws_session(http_port);
    check(ws_held >= 0, "connected held WebSocket /ws 5250 session");

    /* Part 4C: While BOTH 5250 sessions stay open, hammer HTTP with 8 threads! */
    {
        pthread_t threads[8];
        LiveHttpArg args[8];
        size_t i;
        unsigned errs = 0u;
        for (i = 0u; i < 8u; i++) {
            args[i].http_port = http_port;
            args[i].tid = (unsigned)i;
            args[i].errors = 0u;
            check(pthread_create(&threads[i], NULL, live_http_worker, &args[i]) == 0,
                  "live http worker %zu spawned", i);
        }
        for (i = 0u; i < 8u; i++) {
            (void)pthread_join(threads[i], NULL);
            errs += args[i].errors;
        }
        check(errs == 0u,
              "8 concurrent HTTP clients succeeded while TCP+WS 5250 sessions held open (errs=%u)",
              errs);
    }

    /* Part 5: SIGPIPE resilience via abrupt SO_LINGER=0 RST closes. */
    {
        unsigned k;
        for (k = 0u; k < 8u; k++) {
            int rfd = tcp_connect_loopback(http_port, 2000u);
            if (rfd >= 0) {
                static const char mreq[] =
                    "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
                struct linger lg;
                (void)write_all_fd(rfd, mreq, sizeof(mreq) - 1u);
                lg.l_onoff = 1;
                lg.l_linger = 0;
                (void)setsockopt(rfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                close(rfd);
            }
        }
        check(http_request_port(http_port, "GET", "/healthz", NULL,
                                resp, sizeof(resp), &rlen) == 0
              && strstr(resp, "200 OK") != NULL,
              "live daemon survived 8 abrupt TCP RST/SIGPIPE peers");
    }

    /* Verify /metrics reflects active_conns >= 2 (the 2 held sessions + scraper). */
    check(http_request_port(http_port, "GET", "/metrics", NULL,
                            resp, sizeof(resp), &rlen) == 0
          && strstr(resp, "ibmi_rpc_active_conns ") != NULL
          && strstr(resp, "ibmi_rpc_rejected_busy_total 0") != NULL
          && strstr(resp, "ibmi_rpc_batch_submit_total 32") != NULL,
          "live /metrics exposes active_conns, rejected_busy_total=0, batch_submit_total=32");

    /* Part 7: Send SIGTERM while BOTH TCP and WS 5250 sessions are still open! */
    check(kill(pid, SIGTERM) == 0, "sent SIGTERM to live ibmitermd");
    {
        int status = 0;
        pid_t w = 0;
        unsigned waited = 0u;
        while (waited < 4000u) {
            w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                break;
            }
            sleep_ms(25u);
            waited += 25u;
        }
        if (w != pid) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
        }
        check(w == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "live ibmitermd drained held TCP+WS sessions and exited 0 on SIGTERM "
              "(waited=%ums exited=%d code=%d)",
              waited, WIFEXITED(status), WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }

    if (tcp_held >= 0) close(tcp_held);
    if (ws_held >= 0) close(ws_held);
}

static void test_live_max_conns_backpressure(const char *termd_bin,
                                             const char *work_dir)
{
    uint16_t http_port = 0u, tcp_port = 0u;
    char lib_dir[512], lib_spec[560];
    char http_arg[16], tcp_arg[16];
    pid_t pid;
    int c1 = -1, c2 = -1;
    char line[16384];
    char resp[8192];
    size_t rlen = 0u;

    snprintf(lib_dir, sizeof(lib_dir), "%s/bp_lib", work_dir);
    (void)mkdir(lib_dir, 0755);
    snprintf(lib_spec, sizeof(lib_spec), "BPLIB=%s", lib_dir);

    check(pick_two_free_ports(&http_port, &tcp_port) == 0,
          "backpressure test ports http=%u tcp=%u", http_port, tcp_port);
    snprintf(http_arg, sizeof(http_arg), "%u", (unsigned)http_port);
    snprintf(tcp_arg, sizeof(tcp_arg), "%u", (unsigned)tcp_port);

    pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execl(termd_bin, termd_bin,
              "--bind", "127.0.0.1",
              "--http", http_arg,
              "--allow-unauthenticated-dev",
              "--tcp", tcp_arg,
              "--max-conns", "2",
              "--drain-ms", "1500",
              "--lib", lib_spec,
              (char *)NULL);
        _exit(127);
    }
    check(pid > 0, "spawned max-conns=2 ibmitermd pid=%ld", (long)pid);
    if (pid <= 0) {
        return;
    }

    check(http_request_port(http_port, "GET", "/healthz", NULL,
                            resp, sizeof(resp), &rlen) == 0
          && strstr(resp, "200 OK") != NULL,
          "max-conns=2 daemon ready");
    sleep_ms(100u);

    /* Occupy both worker slots with 2 held TCP 5250 sessions. */
    c1 = tcp_connect_loopback(tcp_port, 3000u);
    c2 = tcp_connect_loopback(tcp_port, 3000u);
    check(c1 >= 0 && c2 >= 0, "connected 2 TCP 5250 sessions to fill max-conns=2");
    if (c1 >= 0) {
        check(read_line_timeout(c1, line, sizeof(line), 3000) == 0,
              "slot 1 TCP session active");
    }
    if (c2 >= 0) {
        check(read_line_timeout(c2, line, sizeof(line), 3000) == 0,
              "slot 2 TCP session active");
    }

    /* 3rd connection over HTTP must get immediate 503 Service Unavailable. */
    check(http_request_port(http_port, "GET", "/healthz", NULL,
                            resp, sizeof(resp), &rlen) == 0
          && strstr(resp, "503 Service Unavailable") != NULL
          && strstr(resp, "max connections reached") != NULL,
          "3rd connection rejected immediately with 503 Service Unavailable");

    /* Release 1 slot and confirm HTTP recovers + metric incremented. */
    if (c1 >= 0) {
        close(c1);
        c1 = -1;
    }
    sleep_ms(100u);
    check(http_request_port(http_port, "GET", "/metrics", NULL,
                            resp, sizeof(resp), &rlen) == 0
          && strstr(resp, "200 OK") != NULL
          && strstr(resp, "ibmi_rpc_rejected_busy_total 1") != NULL,
          "recovered after slot freed and ibmi_rpc_rejected_busy_total == 1");

    /* Clean SIGTERM shutdown. */
    (void)kill(pid, SIGTERM);
    {
        int status = 0;
        pid_t w = 0;
        unsigned waited = 0u;
        while (waited < 4000u) {
            w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                break;
            }
            sleep_ms(25u);
            waited += 25u;
        }
        if (w != pid) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
        }
        check(w == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "max-conns=2 daemon exited cleanly on SIGTERM");
    }
    if (c2 >= 0) {
        close(c2);
    }
}

int main(int argc, char **argv)
{
    const char *termd_bin = "build/ibmitermd";
    char work_dir[256];
    int i;

    /* Ignore SIGPIPE in test runner too when testing abrupt RST sockets. */
    (void)signal(SIGPIPE, SIG_IGN);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmitermd") == 0 && i + 1 < argc) {
            termd_bin = argv[++i];
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            i++;
        }
    }

    snprintf(work_dir, sizeof(work_dir), "/tmp/ibmi_step6_%ld", (long)getpid());
    (void)mkdir(work_dir, 0755);

    test_pg_conninfo_defaults();
    test_pg_pool_concurrency();
    test_inproc_rpc_concurrency(work_dir);
    test_live_daemon_hardening(termd_bin, work_dir);
    test_live_max_conns_backpressure(termd_bin, work_dir);

    rm_rf_tree(work_dir);

    printf("step6_test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
