/* Stateless HTTP/JSON RPC Ingress & Kubernetes Observability Probes.
 *
 * CPU-agnostic, stateless design:
 *   - Pure C11 (`-std=c11 -Wall -Wextra -Werror`)
 *   - ZERO PowerPC-AS headers or symbols
 *   - ZERO hidden process-global mutable state (all config & metrics live in
 *     caller-owned IbmiRpcConfig / IbmiRpcMetrics structs)
 *   - Every RPC request executes inside a fresh isolated IbmiJob with
 *     deterministic ibmi_job_free() teardown on every exit path.
 */
#ifndef IBMI_RPC_H
#define IBMI_RPC_H

#include "ibmi_build.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define IBMI_RPC_MAX_BODY (256u * 1024u)
#define IBMI_RPC_MAX_ARGS 32u

typedef struct {
    const char *const *libs;    /* array of "LIB=DIR" or "DIR" specs */
    size_t n_libs;
    const char *src_dir;
    const char *default_user;
    const char *default_curlib;
    const char *pg_conninfo;    /* optional */
    const char *pg_schema;      /* optional */
    IbmiPgClient *pg;           /* optional caller-owned persistent PG client */
    const char *spool_dir;      /* optional: local *SPLF spool directory */
    const char *jobq_dir;       /* optional: local batch job queue directory */
    const char *ppcrun_path;    /* optional: ppcrun executable for cross-engine *PGM calls */
    int confine_paths;          /* non-zero: enforce path confinement & disallow raw dlopen */
    int enable_cl_build;        /* non-zero: allow compiler CL commands over /api/cl & /api/batch */
    int sql_readonly;           /* non-zero: restrict /api/sql to read-only SELECT/WITH */
} IbmiRpcConfig;

typedef struct {
    _Atomic uint64_t requests_total;
    _Atomic uint64_t health_total;
    _Atomic uint64_t ready_total;
    _Atomic uint64_t metrics_total;
    _Atomic uint64_t calls_total;
    _Atomic uint64_t calls_ok;
    _Atomic uint64_t calls_err;
    _Atomic uint64_t cl_total;
    _Atomic uint64_t cl_ok;
    _Atomic uint64_t cl_err;
    _Atomic uint64_t sql_total;
    _Atomic uint64_t sql_ok;
    _Atomic uint64_t sql_err;
    _Atomic uint64_t pg_checks_ok;
    _Atomic uint64_t pg_checks_err;
    _Atomic uint64_t pg_reconnects_total;
    _Atomic uint64_t batch_submit_total;
    _Atomic uint64_t batch_run_total;
    _Atomic uint64_t splf_total;
    _Atomic uint64_t active_conns;
    _Atomic uint64_t rejected_busy_total;
} IbmiRpcMetrics;

typedef struct {
    int status_code;            /* 200, 400, 404, 405, 413, 500, 503 */
    char status_text[32];       /* "OK", "Bad Request", etc. */
    char content_type[64];      /* "application/json", "text/plain; version=0.0.4" */
    char *body;                 /* heap-allocated NUL-terminated response body */
    size_t body_len;
} IbmiRpcResponse;

void ibmi_rpc_metrics_init(IbmiRpcMetrics *m);
void ibmi_rpc_metrics_inc_active(IbmiRpcMetrics *m);
void ibmi_rpc_metrics_dec_active(IbmiRpcMetrics *m);
void ibmi_rpc_metrics_inc_rejected(IbmiRpcMetrics *m);
void ibmi_rpc_metrics_inc_pg_reconnect(IbmiRpcMetrics *m);
void ibmi_rpc_response_free(IbmiRpcResponse *resp);

/* Route and execute a stateless HTTP RPC or observability probe request.
 * Returns 1 if handled (resp populated; caller frees via ibmi_rpc_response_free),
 * 0 if path is not an RPC/probe route (caller falls through to /, /ws, or 404). */
int ibmi_rpc_handle_http(const IbmiRpcConfig *cfg,
                         IbmiRpcMetrics *metrics,
                         const char *method,
                         const char *path,
                         const char *body,
                         size_t body_len,
                         IbmiRpcResponse *resp);

#endif /* IBMI_RPC_H */
