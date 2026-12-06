/* Stateless IBM i Job Context & Native Linux .so Interop Loader.
 *
 * All per-job runtime state (*LIBL, program message queue, open storage
 * handles, optional PostgreSQL client, pluggable workstation terminal, user
 * identity, CCSID, and loaded native .pgm.so modules) lives inside a
 * caller-owned IbmiJob struct with deterministic teardown and zero hidden
 * process-global mutable state.
 */
#ifndef IBMI_JOB_H
#define IBMI_JOB_H

#include "ibmi_dsp.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_store_ops.h"

#include <stddef.h>
#include <stdint.h>

#define IBMI_JOB_MAX_OPEN_FILES 64
#define IBMI_JOB_MAX_LOADED_SOS 32
#define IBMI_JOB_MAX_ACTGRPS 32
#define IBMI_ACTGRP_MAX_MODS 32
#define IBMI_JOB_MAX_OVERRIDES 64
#define IBMI_CMT_MAX_SNAPSHOTS 32
#define IBMI_CMT_MAX_SNAP_FILES 8

#define IBMI_ARG_IN    0x01u
#define IBMI_ARG_OUT   0x02u
#define IBMI_ARG_INOUT (IBMI_ARG_IN | IBMI_ARG_OUT)

typedef void (*IbmiModCtxDtorFn)(void *mod_ctx);

typedef enum {
    IBMI_OVR_SCOPE_ACTGRP = 0,
    IBMI_OVR_SCOPE_JOB    = 1
} IbmiOvrScope;

typedef struct {
    char from_file[32];
    char to_lib[16];
    char to_file[32];
    char mbr[16];
    IbmiOvrScope scope;
    uint32_t actgrp_id;
    uint32_t seq;
    int active;
} IbmiFileOverride;

typedef enum {
    IBMI_CMT_LCKLVL_NONE = 0,
    IBMI_CMT_LCKLVL_CHG  = 1,
    IBMI_CMT_LCKLVL_CS   = 2,
    IBMI_CMT_LCKLVL_ALL  = 3,
    IBMI_CMT_LCKLVL_RR   = 4
} IbmiCmtLckLvl;

typedef enum {
    IBMI_CMT_SCOPE_ACTGRP = 0,
    IBMI_CMT_SCOPE_JOB    = 1
} IbmiCmtScope;

typedef struct {
    char name[256];
    uint8_t *data;
    size_t len;
} IbmiCmtSnapFile;

typedef struct {
    char dir_path[512];
    IbmiCmtSnapFile files[IBMI_CMT_MAX_SNAP_FILES];
    size_t file_count;
    int in_use;
} IbmiCmtDirSnap;

typedef struct {
    int active;
    IbmiCmtLckLvl lcklvl;
    IbmiCmtScope scope;
    int pg_tx_active;
    uint64_t commit_count;
    uint64_t rollback_count;
    IbmiCmtDirSnap *snapshots;
    size_t snapshot_count;
} IbmiCmtCtl;

typedef struct {
    char mod_key[96];
    void *ctx_ptr;
    size_t ctx_size;
    IbmiModCtxDtorFn dtor;
    int active;
} IbmiActGrpMod;

typedef struct {
    uint32_t id;
    char name[32];
    int is_dft;
    int is_new;
    int in_use;
    IbmiActGrpMod mods[IBMI_ACTGRP_MAX_MODS];
    size_t mod_count;
    IbmiCmtCtl cmtctl;
} IbmiActGrp;

typedef struct {
    void *ptr;
    size_t size;
    uint32_t flags;
} IbmiCallArg;

typedef struct IbmiJob IbmiJob;

/* Unified native Linux .so entry-point signature exported as `ibmi_pgm_main`. */
typedef int (*IbmiNativeEntryFn)(IbmiJob *job, IbmiCallArg *args,
                                 size_t n_args, char *err, size_t err_size);

typedef struct {
    char path[512];
    void *dl_handle;
    IbmiNativeEntryFn entry;
} IbmiJobLoadedSo;

struct IbmiJob {
    IbmiLibList libl;
    IbmiMsgQueue msgq;

    IbmiStoreHandle *open_files[IBMI_JOB_MAX_OPEN_FILES];
    char open_file_names[IBMI_JOB_MAX_OPEN_FILES][32];
    char open_file_libs[IBMI_JOB_MAX_OPEN_FILES][16];
    IbmiStoreMode open_file_modes[IBMI_JOB_MAX_OPEN_FILES];
    uint32_t open_file_actgrp_ids[IBMI_JOB_MAX_OPEN_FILES];
    size_t open_file_count;

    IbmiPgClient *pg;
    char pg_schema[IBMI_PG_MAX_IDENT];
    IbmiStoreBackendKind storage_backend;

    const IbmiTerminalOps *term_ops;
    void *term_ctx;

    char user[16];
    char curlib[16];
    char iso_timestamp[27];
    uint32_t ccsid;
    char spool_dir[512];
    char jobq_dir[512];

    char qtemp_dir[512];
    int owns_qtemp_dir;
    char qtemp_pg_schema[IBMI_PG_MAX_IDENT];
    int qtemp_pg_created;

    IbmiJobLoadedSo loaded_sos[IBMI_JOB_MAX_LOADED_SOS];
    size_t loaded_so_count;
    IbmiJobLoadedSo *extra_loaded_sos;
    size_t extra_loaded_so_count;
    size_t extra_loaded_so_cap;

    IbmiActGrp actgrps[IBMI_JOB_MAX_ACTGRPS];
    size_t actgrp_count;
    uint32_t next_actgrp_id;
    uint32_t current_actgrp_id;

    IbmiFileOverride overrides[IBMI_JOB_MAX_OVERRIDES];
    size_t override_count;
    uint32_t next_override_seq;

    IbmiCmtCtl job_cmtctl;

    int disallow_raw_paths; /* non-zero in networked daemons: block '/' raw dlopen bypass */
    int timestamp_explicit; /* non-zero when ibmi_job_set_timestamp() pinned the clock */
    int last_unhandled_err; /* unhandled exception status propagated from *SRVPGM export */
    uint8_t lda[1024];      /* per-job *LDA (Local Data Area, 1024 bytes, EBCDIC blanks) */
    char ppcrun_path[512];  /* optional ppcrun executable for cross-engine *PGM calls */
};

void ibmi_job_init(IbmiJob *job);
void ibmi_job_free(IbmiJob *job);

int ibmi_job_add_lib(IbmiJob *job, const char *spec,
                     char *err, size_t err_size);

/* Attach (or detach with pg == NULL) a caller-owned PostgreSQL client.
 * When pg != NULL, subsequent ibmi_job_open_file() calls use IBMI_BACKEND_POSTGRES
 * against schema (or curlib / "public" if schema is NULL/empty). */
void ibmi_job_set_pg(IbmiJob *job, IbmiPgClient *pg, const char *schema);

/* Attach (or detach) a borrowed pluggable terminal backend on the job. */
void ibmi_job_set_terminal(IbmiJob *job, const IbmiTerminalOps *ops, void *ctx);

void ibmi_job_set_user(IbmiJob *job, const char *user);
void ibmi_job_set_curlib(IbmiJob *job, const char *curlib);
void ibmi_job_set_timestamp(IbmiJob *job, const char *iso_timestamp);
void ibmi_job_set_spool_dir(IbmiJob *job, const char *dir);
void ibmi_job_set_jobq_dir(IbmiJob *job, const char *dir);
void ibmi_job_set_ppcrun(IbmiJob *job, const char *ppcrun_path);

/* Per-job isolated QTEMP helpers (zero process-global mutable state).
 * - ibmi_job_ensure_qtemp_dir: lazily allocates a private 0700 temp directory
 *   for local QTEMP objects (or reuses an explicit QTEMP= entry in job->libl)
 *   and registers it in job->libl; removed recursively in ibmi_job_free().
 * - ibmi_job_qtemp_pg_name: lazily generates the unique lowercase PG schema
 *   name (qtemp_<pid>_<ptr>_<ns>) for this job without executing DDL.
 * - ibmi_job_ensure_qtemp_pg: generates the schema name and creates it via
 *   CREATE SCHEMA IF NOT EXISTS; dropped via DROP SCHEMA ... CASCADE in
 *   ibmi_job_free().
 * - ibmi_job_resolve_pg_schema: resolves effective schema from lib_hint /
 *   job->pg_schema / job->curlib / "public", mapping QTEMP (case-insensitive)
 *   to this job's isolated PG QTEMP schema (ensuring schema creation when
 *   create_if_qtemp != 0). */
const char *ibmi_job_ensure_qtemp_dir(IbmiJob *job, char *err, size_t err_size);
const char *ibmi_job_qtemp_pg_name(IbmiJob *job);
const char *ibmi_job_ensure_qtemp_pg(IbmiJob *job, char *err, size_t err_size);
const char *ibmi_job_resolve_pg_schema(IbmiJob *job, const char *lib_hint,
                                       int create_if_qtemp,
                                       char *err, size_t err_size);

/* Open a database file via the job's active storage backend (local *LIBL or
 * PostgreSQL) and register it in job->open_files[].
 * Returns 0 on success (*handle_out is owned by job), -1 on error. */
int ibmi_job_open_file(IbmiJob *job, const char *lib_hint,
                       const char *file_name, IbmiStoreMode mode,
                       IbmiStoreHandle **handle_out,
                       char *err, size_t err_size);

/* Close a handle previously opened via ibmi_job_open_file().
 * Returns 0 on success, -1 if handle is not open in job. */
int ibmi_job_close_file(IbmiJob *job, IbmiStoreHandle *handle);

/* Look up an open file handle by case-insensitive IBM i file name. */
IbmiStoreHandle *ibmi_job_find_open_file(const IbmiJob *job,
                                         const char *file_name);

/* Suspend/resume all open local IbmiStoreHandles (flushing dirty FRCRATIO(*NONE)
 * buffers and releasing flock) around same-job child CALL / QCMDEXC / local SQL. */
void ibmi_job_suspend_local_files(IbmiJob *job);
void ibmi_job_resume_local_files(IbmiJob *job);

/* Check whether a native Linux <NAME>.pgm.so exists in job->libl.
 * Returns 0 if found (path_out populated when non-NULL), 1 if not found, -1 on error. */
int ibmi_job_resolve_native(const IbmiJob *job, const char *lib_hint,
                            const char *pgm_name,
                            char *path_out, size_t path_cap,
                            char *err, size_t err_size);

/* Resolve a program across *LIBL in strict library order, checking both
 * native Linux <NAME>.pgm.so (*is_native_so_out = 1) and PowerPC-AS *PGM
 * (*is_native_so_out = 0) per library slot.
 * Returns 0 if found, 1 if not found, -1 on error. */
int ibmi_job_resolve_program_kind(const IbmiJob *job, const char *lib_hint,
                                  const char *pgm_name,
                                  int *is_native_so_out,
                                  char *lib_found, size_t lib_found_cap,
                                  char *path_out, size_t path_cap,
                                  char *err, size_t err_size);

/* Resolve <NAME>.pgm.so via *LIBL (or direct .so path), load with dlopen(),
 * look up `ibmi_pgm_main`, and invoke it cleanly with (job, args, n_args).
 * Loaded handles are cached in job and dlclose'd in ibmi_job_free().
 * Returns 0 on success, -1 on resolution/load error, or ibmi_pgm_main's
 * non-zero return status. */
int ibmi_job_call_native(IbmiJob *job, const char *lib_hint,
                         const char *pgm_name,
                         IbmiCallArg *args, size_t n_args,
                         char *err, size_t err_size);

/* Per-job ILE Activation Group lifecycle (stateless, per-IbmiJob isolation). */
IbmiActGrp *ibmi_job_enter_actgrp(IbmiJob *job, const char *actgrp_spec,
                                  uint32_t *prev_ag_id_out,
                                  int *created_new_out,
                                  char *err, size_t err_size);
void ibmi_job_leave_actgrp(IbmiJob *job, uint32_t ag_id,
                           uint32_t prev_ag_id, int destroy_if_new);
void *ibmi_job_actgrp_get_or_create_mod(IbmiJob *job, uint32_t ag_id,
                                        const char *mod_key,
                                        size_t ctx_size,
                                        IbmiModCtxDtorFn dtor,
                                        int *is_new_mod_out,
                                        char *err, size_t err_size);
int ibmi_job_actgrp_destroy_mod(IbmiJob *job, uint32_t ag_id,
                                const char *mod_key);
int ibmi_job_reclaim_actgrp(IbmiJob *job, const char *actgrp_name,
                            char *err, size_t err_size);
const IbmiActGrp *ibmi_job_find_actgrp(const IbmiJob *job, const char *name);
size_t ibmi_job_active_actgrp_count(const IbmiJob *job);

/* Per-job / Activation-Group File Overrides (OVRDBF / DLTOVR). */
int ibmi_job_add_override(IbmiJob *job, const char *from_file,
                          const char *to_lib, const char *to_file,
                          const char *mbr, IbmiOvrScope scope,
                          char *err, size_t err_size);
int ibmi_job_del_override(IbmiJob *job, const char *file_name,
                          IbmiOvrScope scope_filter, int all_scopes,
                          char *err, size_t err_size);
int ibmi_job_resolve_override(const IbmiJob *job, const char *lib_hint,
                              const char *file_name,
                              char *out_lib, size_t out_lib_cap,
                              char *out_file, size_t out_file_cap,
                              char *err, size_t err_size);

/* Per-job / Activation-Group Commitment Control (STRCMTCTL/ENDCMTCTL/COMMIT/ROLBK). */
const char *ibmi_cmt_lcklvl_name(IbmiCmtLckLvl lvl);
const char *ibmi_cmt_pg_isolation(IbmiCmtLckLvl lvl);
int ibmi_cmt_lcklvl_parse(const char *spec, IbmiCmtLckLvl *out);
int ibmi_cmt_scope_parse(const char *spec, IbmiCmtScope *out);

int ibmi_job_strcmtctl(IbmiJob *job, IbmiCmtLckLvl lcklvl, IbmiCmtScope scope,
                       char *err, size_t err_size);
int ibmi_job_endcmtctl(IbmiJob *job, char *err, size_t err_size);
int ibmi_job_commit(IbmiJob *job, char *err, size_t err_size);
int ibmi_job_rolbk(IbmiJob *job, char *err, size_t err_size);
int ibmi_job_cmtctl_active(const IbmiJob *job);
int ibmi_job_cmtctl_snapshot_handle(IbmiJob *job, const IbmiStoreHandle *h,
                                    char *err, size_t err_size);

/* Async-signal-safe child-process isolation helper shared by ibmitermd,
 * ibmi_build, and ibmic: pre-resolves executable path via PATH and builds a
 * scrubbed envp (omitting IBMI_PG_CONNINFO and IBMI_API_TOKEN) BEFORE fork(),
 * and closes all inherited FDs >= min_fd atomically via close_range() in the
 * child before execve(). */
typedef struct {
    char **envp;
    char exe_path[4096];
    int max_fd;
} IbmiSafeSpawn;

int  ibmi_safe_spawn_prepare(const char *cmd, IbmiSafeSpawn *out);
void ibmi_safe_spawn_free(IbmiSafeSpawn *s);
void ibmi_safe_spawn_close_fds_from(int min_fd, int fallback_max_fd);

#endif /* IBMI_JOB_H */
