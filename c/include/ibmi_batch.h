/* Stateless CPU-Agnostic Batch Job Queue (SBMJOB / WRKSBMJOB / WRKACTJOB / ENDJOB).
 *
 * Dual-backend design:
 *   - PostgreSQL backend (when IbmiBatchStore.pg != NULL): atomic worker claiming
 *     via `SELECT ... FOR UPDATE SKIP LOCKED` over `<schema>._ibmi_jobq`.
 *   - Local atomic directory backend (when IbmiBatchStore.pg == NULL): atomic
 *     JSON job records `<queue_dir>/job_<seq>.json` written via temp+rename
 *     under a POSIX fcntl lockfile.
 *
 * Strict invariants:
 *   - Pure C11, ZERO PowerPC-AS (`ppc_`) headers or symbols.
 *   - ZERO hidden process-global mutable state (all configuration lives in
 *     caller-owned IbmiBatchStore handles).
 */
#ifndef IBMI_BATCH_H
#define IBMI_BATCH_H

#include "ibmi_store_ops.h"

#include <stddef.h>
#include <stdint.h>

typedef enum {
    IBMI_BATCH_JOBQ = 0,
    IBMI_BATCH_ACTIVE = 1,
    IBMI_BATCH_OUTQ = 2,
    IBMI_BATCH_FAILED = 3,
    IBMI_BATCH_ENDED = 4
} IbmiBatchStatus;

typedef struct {
    uint64_t seq;
    char job_id[64];
    char job_name[16];
    char user[16];
    char jobq[32];
    char curlib[16];
    char cmd[2048];
    IbmiBatchStatus status;
    int rc;
    uint32_t splf_count;
    char submitted_at[32];
    char started_at[32];
    char finished_at[32];
    char summary[512];
} IbmiBatchJob;

typedef struct {
    char queue_dir[512];
    IbmiPgClient *pg;
    char pg_schema[64];
} IbmiBatchStore;

typedef int (*IbmiBatchExecFn)(const IbmiBatchJob *job_rec, void *ud,
                               int *rc_out, char *summary_out,
                               size_t summary_cap, uint32_t *splf_count_out);

/* Convert between IbmiBatchStatus and canonical uppercase IBM i status name
 * ("JOBQ", "ACTIVE", "OUTQ", "FAILED", "ENDED"). */
const char *ibmi_batch_status_name(IbmiBatchStatus st);
int ibmi_batch_status_parse(const char *name, IbmiBatchStatus *out);

/* Initialize a caller-owned batch store handle.
 * When pg != NULL, queue operations dispatch to PostgreSQL in pg_schema
 * (defaulting to "public"). Otherwise they use atomic JSON files in queue_dir. */
void ibmi_batch_store_init(IbmiBatchStore *st, const char *queue_dir,
                           IbmiPgClient *pg, const char *pg_schema);

/* Pure unit-testable PostgreSQL SQL builders (no DB connection required).
 * Returns 0 on success, -1 on invalid identifier/filter or insufficient sql_cap. */
int ibmi_batch_build_pg_ddl_sql(const char *schema,
                                char *sql_out, size_t sql_cap);

int ibmi_batch_build_claim_sql(const char *schema, const char *jobq_filter,
                               char *sql_out, size_t sql_cap);

/* Submit a batch job (SBMJOB).
 * Validates non-empty cmd; defaults job_name="QDFTJOBD", user="QUSER",
 * jobq="QBATCH"; assigns next monotonic seq and job_id "%06llu/%s/%s".
 * Returns 0 on success, -1 on error. */
int ibmi_batch_submit(const IbmiBatchStore *st, const char *job_name,
                      const char *user, const char *jobq, const char *curlib,
                      const char *cmd, IbmiBatchJob *out,
                      char *err, size_t err_size);

/* Fetch a job by exact job_id ("000001/QUSER/MYJOB") or numeric seq string.
 * Returns 0 if found, 1 if not found, -1 on error. */
int ibmi_batch_get(const IbmiBatchStore *st, const char *job_id_or_seq,
                   IbmiBatchJob *out, char *err, size_t err_size);

/* List jobs sorted by seq ascending (WRKSBMJOB / WRKACTJOB).
 * Caller frees *out_items with free(). Returns 0 on success, -1 on error. */
int ibmi_batch_list(const IbmiBatchStore *st, const char *user_filter,
                    int active_or_queued_only, IbmiBatchJob **out_items,
                    size_t *out_count, char *err, size_t err_size);

/* End a JOBQ or ACTIVE job (ENDJOB), marking it ENDED.
 * Returns 0 on success, 1 if not found or already completed, -1 on error. */
int ibmi_batch_end(const IbmiBatchStore *st, const char *job_id_or_seq,
                   int immediate, char *err, size_t err_size);

/* Atomically claim the lowest-seq JOBQ job (optionally filtered by jobq_filter)
 * and transition it JOBQ -> ACTIVE.
 * Returns 0 if claimed, 1 if queue is empty, -1 on error. */
int ibmi_batch_claim_next(const IbmiBatchStore *st, const char *jobq_filter,
                          IbmiBatchJob *out, char *err, size_t err_size);

/* Persist terminal job completion state (OUTQ / FAILED / ENDED).
 * Returns 0 on success, -1 on error. */
int ibmi_batch_finish(const IbmiBatchStore *st, uint64_t seq,
                      IbmiBatchStatus final_status, int rc,
                      uint32_t splf_count, const char *summary,
                      char *err, size_t err_size);

/* Claim next queued job, run exec_fn, and persist OUTQ (rc == 0) or FAILED.
 * Returns 0 if a job ran, 1 if queue is empty, -1 on error. */
int ibmi_batch_run_next(const IbmiBatchStore *st, const char *jobq_filter,
                        IbmiBatchExecFn exec_fn, void *ud,
                        IbmiBatchJob *out_completed,
                        char *err, size_t err_size);

/* Drain up to max_jobs queued jobs (max_jobs == 0 drains all queued jobs).
 * Returns 0 on success, -1 on error. */
int ibmi_batch_drain(const IbmiBatchStore *st, const char *jobq_filter,
                     size_t max_jobs, IbmiBatchExecFn exec_fn, void *ud,
                     size_t *ran_count_out, char *err, size_t err_size);

#endif /* IBMI_BATCH_H */
