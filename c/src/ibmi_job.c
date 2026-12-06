/* Stateless IBM i Job Context & Native Linux .so Interop Loader.
 *
 * Strictly CPU-agnostic (zero PowerPC-AS headers/symbols) and stateless
 * (zero hidden process-global mutable state).
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_job.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cmtctl_end_internal(IbmiJob *job, IbmiCmtCtl *cmt,
                               char *err, size_t err_size);

static void seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static int eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static void upper_copy_trunc(const char *src, char *dst, size_t dst_cap)
{
    size_t i = 0;
    if (dst == NULL || dst_cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && i + 1u < dst_cap) {
        dst[i] = (char)toupper((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static void normalize_actgrp_name(const char *spec, char *dst, size_t dst_cap)
{
    const char *s;
    const char *e;
    size_t n = 0u;

    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    dst[0] = '\0';
    if (spec == NULL) {
        return;
    }
    s = spec;
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) {
        e--;
    }
    if (e - s >= 2 && ((s[0] == '\'' && e[-1] == '\'')
            || (s[0] == '"' && e[-1] == '"'))) {
        s++;
        e--;
        while (s < e && isspace((unsigned char)*s)) {
            s++;
        }
        while (e > s && isspace((unsigned char)e[-1])) {
            e--;
        }
    }
    while (s < e && n + 1u < dst_cap) {
        dst[n++] = (char)toupper((unsigned char)*s++);
    }
    dst[n] = '\0';
}

static IbmiActGrp *find_actgrp_by_id(IbmiJob *job, uint32_t ag_id)
{
    size_t i;
    if (job == NULL || ag_id == 0u) {
        return NULL;
    }
    for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
        if (job->actgrps[i].in_use && job->actgrps[i].id == ag_id) {
            return &job->actgrps[i];
        }
    }
    return NULL;
}

static IbmiActGrp *find_dft_actgrp(IbmiJob *job)
{
    size_t i;
    if (job == NULL) {
        return NULL;
    }
    for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
        if (job->actgrps[i].in_use && job->actgrps[i].is_dft) {
            return &job->actgrps[i];
        }
    }
    return NULL;
}

static void reclaim_actgrp_slot(IbmiJob *job, IbmiActGrp *ag)
{
    uint32_t ag_id;
    size_t i;

    if (job == NULL || ag == NULL || !ag->in_use) {
        return;
    }
    ag_id = ag->id;

    /* 1. Roll back and end any active AG-scoped commitment control BEFORE
     *    closing files (IBM i implicit ROLBK on RCLACTGRP). */
    if (ag->cmtctl.active) {
        (void)cmtctl_end_internal(job, &ag->cmtctl, NULL, 0u);
    }

    /* 2. Destroy all registered modules in reverse order before closing files
     *    or unloading .so handles. */
    for (i = IBMI_ACTGRP_MAX_MODS; i > 0u; i--) {
        IbmiActGrpMod *m = &ag->mods[i - 1u];
        if (m->active) {
            IbmiModCtxDtorFn dtor = m->dtor;
            void *ctx_ptr = m->ctx_ptr;
            memset(m, 0, sizeof(*m));
            if (ag->mod_count > 0u) {
                ag->mod_count--;
            }
            if (dtor != NULL && ctx_ptr != NULL) {
                dtor(ctx_ptr);
            }
            free(ctx_ptr);
        }
    }
    ag->mod_count = 0u;

    /* 3. Close any remaining open files tagged with this activation group. */
    i = job->open_file_count;
    while (i > 0u) {
        i--;
        if (job->open_file_actgrp_ids[i] == ag_id
                && job->open_files[i] != NULL) {
            (void)ibmi_job_close_file(job, job->open_files[i]);
        }
    }

    /* 4. Remove AG-scoped file overrides tagged with this activation group. */
    for (i = 0u; i < IBMI_JOB_MAX_OVERRIDES; i++) {
        if (job->overrides[i].active
                && job->overrides[i].scope == IBMI_OVR_SCOPE_ACTGRP
                && job->overrides[i].actgrp_id == ag_id) {
            memset(&job->overrides[i], 0, sizeof(job->overrides[i]));
            if (job->override_count > 0u) {
                job->override_count--;
            }
        }
    }

    /* 5. Release activation group slot. */
    memset(ag, 0, sizeof(*ag));
    if (job->actgrp_count > 0u) {
        job->actgrp_count--;
    }
}

void ibmi_job_init(IbmiJob *job)
{
    struct timespec ts;
    struct tm tm_utc;

    if (job == NULL) {
        return;
    }
    memset(job, 0, sizeof(*job));
    ibmi_libl_init(&job->libl);
    ibmi_msgq_init(&job->msgq);
    job->storage_backend = IBMI_BACKEND_LOCAL;
    snprintf(job->user, sizeof(job->user), "%s", "QUSER");
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0
            && gmtime_r(&ts.tv_sec, &tm_utc) != NULL) {
        char tsbuf[64];
        long usec = ts.tv_nsec / 1000L;
        if (usec < 0L) usec = 0L;
        if (usec > 999999L) usec = 999999L;
        snprintf(tsbuf, sizeof(tsbuf),
                 "%04u-%02u-%02u-%02u.%02u.%02u.%06ld",
                 (unsigned)(tm_utc.tm_year + 1900) % 10000u,
                 (unsigned)(tm_utc.tm_mon + 1) % 100u,
                 (unsigned)tm_utc.tm_mday % 100u,
                 (unsigned)tm_utc.tm_hour % 100u,
                 (unsigned)tm_utc.tm_min % 100u,
                 (unsigned)tm_utc.tm_sec % 100u,
                 usec);
        memcpy(job->iso_timestamp, tsbuf, 26u);
        job->iso_timestamp[26] = '\0';
    } else {
        snprintf(job->iso_timestamp, sizeof(job->iso_timestamp), "%s",
                 "2026-01-01-00.00.00.000000");
    }
    job->timestamp_explicit = 0;
    job->ccsid = 37u;
    memset(job->lda, 0x40, sizeof(job->lda));

    job->actgrps[0].id = 1u;
    snprintf(job->actgrps[0].name, sizeof(job->actgrps[0].name), "%s",
             "*DFTACTGRP");
    job->actgrps[0].is_dft = 1;
    job->actgrps[0].is_new = 0;
    job->actgrps[0].in_use = 1;
    job->actgrps[0].mod_count = 0u;
    job->actgrp_count = 1u;
    job->next_actgrp_id = 2u;
    job->current_actgrp_id = 1u;
}

static void qtemp_rmdir_recursive(const char *path, int depth)
{
    DIR *d;
    struct dirent *ent;

    if (path == NULL || path[0] == '\0' || depth > 8) {
        return;
    }
    d = opendir(path);
    if (d == NULL) {
        (void)unlink(path);
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        char child[1024];
        struct stat st;
        int n;
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            continue;
        }
        if (lstat(child, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            qtemp_rmdir_recursive(child, depth + 1);
        } else {
            (void)unlink(child);
        }
    }
    (void)closedir(d);
    (void)rmdir(path);
}

static void job_cleanup_qtemp_pg(IbmiJob *job)
{
    char drop_sql[IBMI_PG_MAX_IDENT + 48];
    if (job == NULL || !job->qtemp_pg_created || job->pg == NULL
            || job->qtemp_pg_schema[0] == '\0') {
        return;
    }
    /* Ensure an active or aborted transaction (25P02 / open non-hold cursor)
     * cannot block DROP SCHEMA and leak the per-job schema in pg_namespace. */
    if (ibmi_pg_in_transaction(job->pg)) {
        (void)ibmi_pg_exec_simple(job->pg, "ROLLBACK", NULL, 0u);
    }
    snprintf(drop_sql, sizeof(drop_sql),
             "DROP SCHEMA IF EXISTS \"%s\" CASCADE", job->qtemp_pg_schema);
    (void)ibmi_pg_exec_simple(job->pg, drop_sql, NULL, 0u);
    job->qtemp_pg_created = 0;
}

void ibmi_job_free(IbmiJob *job)
{
    size_t i;
    if (job == NULL) {
        return;
    }

    /* Roll back and end any active *JOB-scoped commitment control FIRST while
     * open handles still hold LOCK_EX, so local rollback restores pre-tx
     * snapshots and discards uncommitted FRCRATIO(*NONE) dirty buffers cleanly
     * without flushing uncommitted writes to disk. */
    if (job->job_cmtctl.active) {
        (void)cmtctl_end_internal(job, &job->job_cmtctl, NULL, 0u);
    }

    /* Destroy ALL active activation groups next (before closing remaining
     * open files and BEFORE dlclose() of loaded_sos[], because module dtors
     * live inside .pgm.so / .srvpgm.so). */
    for (i = IBMI_JOB_MAX_ACTGRPS; i > 0u; i--) {
        if (job->actgrps[i - 1u].in_use) {
            reclaim_actgrp_slot(job, &job->actgrps[i - 1u]);
        }
    }
    job->actgrp_count = 0u;
    job->current_actgrp_id = 0u;

    memset(job->overrides, 0, sizeof(job->overrides));
    job->override_count = 0u;

    for (i = 0; i < job->open_file_count; i++) {
        if (job->open_files[i] != NULL) {
            (void)ibmi_store_h_close(job->open_files[i]);
            job->open_files[i] = NULL;
        }
        job->open_file_actgrp_ids[i] = 0u;
    }
    job->open_file_count = 0;

    /* Drop per-job isolated PostgreSQL QTEMP schema (and local QTEMP dir)
     * deterministically on job teardown after all files are closed. */
    job_cleanup_qtemp_pg(job);
    job->qtemp_pg_schema[0] = '\0';

    if (job->owns_qtemp_dir && job->qtemp_dir[0] != '\0'
            && strncmp(job->qtemp_dir, "/tmp/ilerun_qtemp_", 18u) == 0) {
        qtemp_rmdir_recursive(job->qtemp_dir, 0);
    }
    job->owns_qtemp_dir = 0;
    job->qtemp_dir[0] = '\0';

    for (i = 0; i < job->loaded_so_count; i++) {
        if (job->loaded_sos[i].dl_handle != NULL) {
            (void)dlclose(job->loaded_sos[i].dl_handle);
            job->loaded_sos[i].dl_handle = NULL;
            job->loaded_sos[i].entry = NULL;
        }
    }
    job->loaded_so_count = 0;
    for (i = 0; i < job->extra_loaded_so_count; i++) {
        if (job->extra_loaded_sos[i].dl_handle != NULL) {
            (void)dlclose(job->extra_loaded_sos[i].dl_handle);
            job->extra_loaded_sos[i].dl_handle = NULL;
            job->extra_loaded_sos[i].entry = NULL;
        }
    }
    free(job->extra_loaded_sos);
    job->extra_loaded_sos = NULL;
    job->extra_loaded_so_count = 0u;
    job->extra_loaded_so_cap = 0u;

    ibmi_libl_free(&job->libl);
    job->pg = NULL;
    job->term_ops = NULL;
    job->term_ctx = NULL;
}

int ibmi_job_add_lib(IbmiJob *job, const char *spec,
                     char *err, size_t err_size)
{
    if (job == NULL) {
        seterr(err, err_size, "job: NULL job context");
        return -1;
    }
    return ibmi_libl_add(&job->libl, spec, err, err_size);
}

void ibmi_job_set_pg(IbmiJob *job, IbmiPgClient *pg, const char *schema)
{
    if (job == NULL) {
        return;
    }
    if (job->pg != NULL && job->pg != pg && job->qtemp_pg_created) {
        job_cleanup_qtemp_pg(job);
    }
    if (job->pg != pg) {
        job->qtemp_pg_created = 0;
    }
    job->pg = pg;
    if (schema != NULL && schema[0] != '\0') {
        snprintf(job->pg_schema, sizeof(job->pg_schema), "%s", schema);
    } else {
        job->pg_schema[0] = '\0';
    }
    job->storage_backend = (pg != NULL) ? IBMI_BACKEND_POSTGRES
                                        : IBMI_BACKEND_LOCAL;
}

void ibmi_job_set_terminal(IbmiJob *job, const IbmiTerminalOps *ops, void *ctx)
{
    if (job == NULL) {
        return;
    }
    job->term_ops = ops;
    job->term_ctx = ctx;
}

void ibmi_job_set_user(IbmiJob *job, const char *user)
{
    if (job != NULL) {
        upper_copy_trunc(user, job->user, sizeof(job->user));
    }
}

void ibmi_job_set_curlib(IbmiJob *job, const char *curlib)
{
    if (job != NULL) {
        upper_copy_trunc(curlib, job->curlib, sizeof(job->curlib));
    }
}

void ibmi_job_set_timestamp(IbmiJob *job, const char *iso_timestamp)
{
    if (job != NULL && iso_timestamp != NULL && iso_timestamp[0] != '\0') {
        snprintf(job->iso_timestamp, sizeof(job->iso_timestamp), "%s",
                 iso_timestamp);
        job->timestamp_explicit = 1;
    }
}

void ibmi_job_set_spool_dir(IbmiJob *job, const char *dir)
{
    if (job == NULL) {
        return;
    }
    if (dir != NULL && dir[0] != '\0') {
        snprintf(job->spool_dir, sizeof(job->spool_dir), "%s", dir);
    } else {
        job->spool_dir[0] = '\0';
    }
}

void ibmi_job_set_jobq_dir(IbmiJob *job, const char *dir)
{
    if (job == NULL) {
        return;
    }
    if (dir != NULL && dir[0] != '\0') {
        snprintf(job->jobq_dir, sizeof(job->jobq_dir), "%s", dir);
    } else {
        job->jobq_dir[0] = '\0';
    }
}

void ibmi_job_set_ppcrun(IbmiJob *job, const char *ppcrun_path)
{
    if (job == NULL) {
        return;
    }
    if (ppcrun_path != NULL && ppcrun_path[0] != '\0') {
        snprintf(job->ppcrun_path, sizeof(job->ppcrun_path), "%s", ppcrun_path);
    } else {
        job->ppcrun_path[0] = '\0';
    }
}

static uint64_t job_entropy_u64(const void *salt)
{
    static _Atomic uint64_t seq_ctr = 0u;
    uint64_t r = 0u;
    int got_urandom = 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t got = 0u;
        uint8_t *dst = (uint8_t *)&r;
        while (got < sizeof(r)) {
            ssize_t n = read(fd, dst + got, sizeof(r) - got);
            if (n <= 0) {
                break;
            }
            got += (size_t)n;
        }
        (void)close(fd);
        if (got == sizeof(r)) {
            got_urandom = 1;
        }
    }
    {
        struct timespec ts;
        uint64_t seq = atomic_fetch_add_explicit(&seq_ctr, 1u,
                                                 memory_order_relaxed) + 1u;
        uint64_t mix;
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
        mix = ((uint64_t)ts.tv_sec * 0x9e3779b97f4a7c15ULL)
            ^ ((uint64_t)ts.tv_nsec * 0xbf58476d1ce4e5b9ULL)
            ^ ((uint64_t)(uintptr_t)salt * 0x94d049bb133111ebULL)
            ^ ((uint64_t)(uint32_t)getpid() << 32)
            ^ (seq * 0x517cc1b727220a95ULL);
        mix ^= mix >> 30;
        mix *= 0xbf58476d1ce4e5b9ULL;
        mix ^= mix >> 27;
        return got_urandom ? (r ^ mix) : mix;
    }
}

const char *ibmi_job_ensure_qtemp_dir(IbmiJob *job, char *err, size_t err_size)
{
    size_t i;
    char tmpl[64];
    char spec[544];
    uint64_t ent;

    if (job == NULL) {
        seterr(err, err_size, "job: NULL job context for QTEMP");
        return NULL;
    }
    if (job->qtemp_dir[0] != '\0') {
        return job->qtemp_dir;
    }
    /* Reuse an explicit QTEMP=<dir> entry if caller already configured one. */
    for (i = 0; i < job->libl.count; i++) {
        const IbmiLibEntry *e = &job->libl.entries[i];
        if (e->kind == IBMI_LIB_DIR && e->name[0] != '\0'
                && eq_ci(e->name, "QTEMP")) {
            snprintf(job->qtemp_dir, sizeof(job->qtemp_dir), "%s", e->path);
            job->owns_qtemp_dir = 0;
            return job->qtemp_dir;
        }
    }
    ent = job_entropy_u64(job);
    snprintf(tmpl, sizeof(tmpl), "/tmp/ilerun_qtemp_%08x_XXXXXX",
             (unsigned)(ent & 0xFFFFFFFFu));
    if (mkdtemp(tmpl) == NULL) {
        seterr(err, err_size, "job: failed to create QTEMP directory: %s",
               strerror(errno));
        return NULL;
    }
    snprintf(job->qtemp_dir, sizeof(job->qtemp_dir), "%s", tmpl);
    job->owns_qtemp_dir = 1;
    snprintf(spec, sizeof(spec), "QTEMP=%s", job->qtemp_dir);
    if (ibmi_libl_add(&job->libl, spec, err, err_size) != 0) {
        qtemp_rmdir_recursive(job->qtemp_dir, 0);
        job->owns_qtemp_dir = 0;
        job->qtemp_dir[0] = '\0';
        return NULL;
    }
    return job->qtemp_dir;
}

const char *ibmi_job_qtemp_pg_name(IbmiJob *job)
{
    uint64_t ent;

    if (job == NULL) {
        return NULL;
    }
    if (job->qtemp_pg_schema[0] != '\0') {
        return job->qtemp_pg_schema;
    }
    ent = job_entropy_u64(job);
    snprintf(job->qtemp_pg_schema, sizeof(job->qtemp_pg_schema),
             "qtemp_%016" PRIx64, ent);
    return job->qtemp_pg_schema;
}

const char *ibmi_job_ensure_qtemp_pg(IbmiJob *job, char *err, size_t err_size)
{
    const char *schema;
    char sql[IBMI_PG_MAX_IDENT + 40];

    if (job == NULL || job->pg == NULL) {
        seterr(err, err_size, "job: PostgreSQL client not attached for QTEMP");
        return NULL;
    }
    schema = ibmi_job_qtemp_pg_name(job);
    if (schema == NULL || schema[0] == '\0') {
        seterr(err, err_size, "job: failed to generate QTEMP schema name");
        return NULL;
    }
    if (!job->qtemp_pg_created) {
        snprintf(sql, sizeof(sql), "CREATE SCHEMA IF NOT EXISTS \"%s\"", schema);
        if (ibmi_pg_exec_simple(job->pg, sql, err, err_size) != 0) {
            return NULL;
        }
        job->qtemp_pg_created = 1;
    }
    return schema;
}

const char *ibmi_job_resolve_pg_schema(IbmiJob *job, const char *lib_hint,
                                       int create_if_qtemp,
                                       char *err, size_t err_size)
{
    const char *schema = "public";
    if (job == NULL) {
        return "public";
    }
    if (lib_hint != NULL && lib_hint[0] != '\0'
            && !eq_ci(lib_hint, "*LIBL") && !eq_ci(lib_hint, "*CURLIB")) {
        schema = lib_hint;
    } else if (job->pg_schema[0] != '\0') {
        schema = job->pg_schema;
    } else if (job->curlib[0] != '\0') {
        schema = job->curlib;
    }
    if (eq_ci(schema, "QTEMP")) {
        if (create_if_qtemp) {
            return ibmi_job_ensure_qtemp_pg(job, err, err_size);
        }
        return ibmi_job_qtemp_pg_name(job);
    }
    return schema;
}

static int has_explicit_lib(const char *lib_hint)
{
    return lib_hint != NULL && lib_hint[0] != '\0'
        && !eq_ci(lib_hint, "*LIBL")
        && !eq_ci(lib_hint, "*CURLIB");
}

int ibmi_job_open_file(IbmiJob *job, const char *lib_hint,
                       const char *file_name, IbmiStoreMode mode,
                       IbmiStoreHandle **handle_out,
                       char *err, size_t err_size)
{
    IbmiStoreHandle *h = NULL;
    char resolved_lib[IBMI_PG_MAX_IDENT];
    char eff_lib[16];
    char eff_file[32];
    const char *open_lib = lib_hint;
    const char *open_file = file_name;
    int ovr_rc;
    size_t slot;

    if (handle_out != NULL) {
        *handle_out = NULL;
    }
    if (job == NULL || file_name == NULL || file_name[0] == '\0'
            || handle_out == NULL) {
        seterr(err, err_size, "job: invalid arguments to open_file");
        return -1;
    }
    if (job->open_file_count >= IBMI_JOB_MAX_OPEN_FILES) {
        seterr(err, err_size, "job: maximum open files (%d) reached",
               IBMI_JOB_MAX_OPEN_FILES);
        return -1;
    }
    resolved_lib[0] = '\0';
    eff_lib[0] = '\0';
    eff_file[0] = '\0';

    ovr_rc = ibmi_job_resolve_override(job, lib_hint, file_name,
                                       eff_lib, sizeof(eff_lib),
                                       eff_file, sizeof(eff_file),
                                       err, err_size);
    if (ovr_rc < 0) {
        return -1;
    }
    if (ovr_rc > 0) {
        open_lib = (eff_lib[0] != '\0') ? eff_lib : NULL;
        open_file = eff_file;
    }

    if (job->storage_backend == IBMI_BACKEND_POSTGRES && job->pg != NULL) {
        const char *schema;
        IbmiStoreStatus s_rc;
        schema = ibmi_job_resolve_pg_schema(job, open_lib, 0, err, err_size);
        if (schema == NULL) {
            return -1;
        }
        s_rc = ibmi_store_open_pg_handle(job->pg, schema, open_file, mode,
                                         &h, err, err_size);
        if (s_rc != IBMI_STORE_OK) {
            return -1;
        }
        upper_copy_trunc(has_explicit_lib(open_lib) && eq_ci(open_lib, "QTEMP")
                             ? "QTEMP" : schema,
                         resolved_lib, sizeof(resolved_lib));
    } else {
        IbmiStore *mem_store = NULL;
        uint8_t *default_row = NULL;
        int is_native = 0;
        char path_out[512];
        int rc;
        IbmiStoreStatus s_rc;

        if (open_lib != NULL && eq_ci(open_lib, "QTEMP")) {
            if (ibmi_job_ensure_qtemp_dir(job, err, err_size) == NULL) {
                return -1;
            }
        }
        path_out[0] = '\0';
        rc = ibmi_libl_load_db_file(&job->libl, open_lib, open_file, mode,
                                    &mem_store, &default_row, &is_native,
                                    resolved_lib, sizeof(resolved_lib),
                                    path_out, sizeof(path_out),
                                    err, err_size);
        free(default_row);
        if (rc == 1) {
            seterr(err, err_size, "job: file '%s' not found in *LIBL",
                   open_file);
            return -1;
        }
        if (rc < 0) {
            return -1;
        }
        if (is_native) {
            s_rc = ibmi_store_wrap_local(mem_store, 1, &h, err, err_size);
            if (s_rc != IBMI_STORE_OK) {
                (void)ibmi_store_close(mem_store);
                return -1;
            }
        } else {
            s_rc = ibmi_store_open_local_handle(path_out, mode, &h,
                                                err, err_size);
            if (s_rc != IBMI_STORE_OK) {
                return -1;
            }
        }
    }

    if (ibmi_job_cmtctl_active(job)) {
        if (ibmi_job_cmtctl_snapshot_handle(job, h, err, err_size) != 0) {
            (void)ibmi_store_h_close(h);
            return -1;
        }
    }

    slot = job->open_file_count++;
    job->open_files[slot] = h;
    upper_copy_trunc(file_name, job->open_file_names[slot],
                     sizeof(job->open_file_names[slot]));
    upper_copy_trunc(resolved_lib, job->open_file_libs[slot],
                     sizeof(job->open_file_libs[slot]));
    job->open_file_modes[slot] = mode;
    job->open_file_actgrp_ids[slot] = job->current_actgrp_id;
    *handle_out = h;
    return 0;
}

int ibmi_job_close_file(IbmiJob *job, IbmiStoreHandle *handle)
{
    size_t i;
    if (job == NULL || handle == NULL) {
        return -1;
    }
    for (i = 0; i < job->open_file_count; i++) {
        if (job->open_files[i] == handle) {
            size_t j;
            IbmiStoreStatus close_rc = ibmi_store_h_close(handle);
            for (j = i + 1u; j < job->open_file_count; j++) {
                job->open_files[j - 1u] = job->open_files[j];
                memcpy(job->open_file_names[j - 1u], job->open_file_names[j],
                       sizeof(job->open_file_names[0]));
                memcpy(job->open_file_libs[j - 1u], job->open_file_libs[j],
                       sizeof(job->open_file_libs[0]));
                job->open_file_modes[j - 1u] = job->open_file_modes[j];
                job->open_file_actgrp_ids[j - 1u] = job->open_file_actgrp_ids[j];
            }
            job->open_file_count--;
            job->open_files[job->open_file_count] = NULL;
            job->open_file_names[job->open_file_count][0] = '\0';
            job->open_file_libs[job->open_file_count][0] = '\0';
            job->open_file_actgrp_ids[job->open_file_count] = 0u;
            return (close_rc == IBMI_STORE_OK) ? 0 : -1;
        }
    }
    return -1;
}

IbmiStoreHandle *ibmi_job_find_open_file(const IbmiJob *job,
                                         const char *file_name)
{
    size_t i;
    if (job == NULL || file_name == NULL || file_name[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < job->open_file_count; i++) {
        if (eq_ci(job->open_file_names[i], file_name)) {
            return job->open_files[i];
        }
    }
    return NULL;
}

int ibmi_job_resolve_native(const IbmiJob *job, const char *lib_hint,
                            const char *pgm_name,
                            char *path_out, size_t path_cap,
                            char *err, size_t err_size)
{
    char resolved[512];
    int rc;

    if (path_out != NULL && path_cap > 0) {
        path_out[0] = '\0';
    }
    if (job == NULL || pgm_name == NULL || pgm_name[0] == '\0') {
        seterr(err, err_size, "job: invalid arguments to resolve_native");
        return -1;
    }
    if (strchr(pgm_name, '/') != NULL) {
        struct stat st;
        if (job->disallow_raw_paths) {
            seterr(err, err_size,
                   "job: direct filesystem paths are disabled for native CALL");
            return -1;
        }
        if (stat(pgm_name, &st) == 0 && S_ISREG(st.st_mode)) {
            if (path_out != NULL && path_cap > 0) {
                if (snprintf(path_out, path_cap, "%s", pgm_name)
                        >= (int)path_cap) {
                    seterr(err, err_size, "job: native path too long");
                    return -1;
                }
            }
            return 0;
        }
        return 1;
    }
    resolved[0] = '\0';
    rc = ibmi_libl_resolve_path(&job->libl, lib_hint, pgm_name,
                                IBMI_RESOLVE_PGM_SO, NULL, 0,
                                resolved, sizeof(resolved), err, err_size);
    if (rc == 0 && path_out != NULL && path_cap > 0) {
        if (snprintf(path_out, path_cap, "%s", resolved) >= (int)path_cap) {
            seterr(err, err_size, "job: resolved native path too long");
            return -1;
        }
    }
    return rc;
}

int ibmi_job_resolve_program_kind(const IbmiJob *job, const char *lib_hint,
                                  const char *pgm_name,
                                  int *is_native_so_out,
                                  char *lib_found, size_t lib_found_cap,
                                  char *path_out, size_t path_cap,
                                  char *err, size_t err_size)
{
    const char *eff_lib = lib_hint;
    size_t i;
    int explicit_lib;

    if (is_native_so_out != NULL) *is_native_so_out = 1;
    if (lib_found != NULL && lib_found_cap > 0u) lib_found[0] = '\0';
    if (path_out != NULL && path_cap > 0u) path_out[0] = '\0';
    if (job == NULL || pgm_name == NULL || pgm_name[0] == '\0') {
        seterr(err, err_size, "job: invalid arguments to resolve_program_kind");
        return -1;
    }
    if (strchr(pgm_name, '/') != NULL) {
        int rc = ibmi_job_resolve_native(job, lib_hint, pgm_name,
                                         path_out, path_cap, err, err_size);
        if (rc == 0 && is_native_so_out != NULL) *is_native_so_out = 1;
        return rc;
    }
    if (eff_lib != NULL && eq_ci(eff_lib, "*CURLIB")) {
        eff_lib = job->curlib[0] != '\0' ? job->curlib : NULL;
    }
    explicit_lib = (eff_lib != NULL && eff_lib[0] != '\0' && !eq_ci(eff_lib, "*LIBL"));

    for (i = 0u; i < job->libl.count; i++) {
        IbmiLibList one;
        char cand_path[512];
        char cand_lib[32];
        int r_so, r_pgm;
        const IbmiLibEntry *e = &job->libl.entries[i];
        if (explicit_lib) {
            if (e->name[0] == '\0' || !eq_ci(e->name, eff_lib)) {
                continue;
            }
        }
        memset(&one, 0, sizeof(one));
        one.entries[0] = *e;
        one.count = 1u;
        cand_path[0] = '\0';
        cand_lib[0] = '\0';
        r_so = ibmi_libl_resolve_path(&one, explicit_lib ? eff_lib : NULL, pgm_name,
                                      IBMI_RESOLVE_PGM_SO, cand_lib, sizeof(cand_lib),
                                      cand_path, sizeof(cand_path), NULL, 0u);
        if (r_so == 0) {
            if (is_native_so_out != NULL) *is_native_so_out = 1;
            if (lib_found != NULL && lib_found_cap > 0u) {
                snprintf(lib_found, lib_found_cap, "%s", cand_lib[0] ? cand_lib : e->name);
            }
            if (path_out != NULL && path_cap > 0u) {
                snprintf(path_out, path_cap, "%s", cand_path);
            }
            return 0;
        }
        cand_path[0] = '\0';
        cand_lib[0] = '\0';
        r_pgm = ibmi_libl_resolve_path(&one, explicit_lib ? eff_lib : NULL, pgm_name,
                                       IBMI_RESOLVE_PGM, cand_lib, sizeof(cand_lib),
                                       cand_path, sizeof(cand_path), NULL, 0u);
        if (r_pgm != 0 && e->kind == IBMI_LIB_SAVF) {
            uint8_t *savf_data = NULL;
            size_t savf_sz = 0u;
            r_pgm = ibmi_libl_load_object(&one, explicit_lib ? eff_lib : NULL, pgm_name,
                                          IBMI_RESOLVE_PGM, &savf_data, &savf_sz,
                                          cand_lib, sizeof(cand_lib),
                                          cand_path, sizeof(cand_path), NULL, 0u);
            if (e->savf == NULL && one.entries[0].savf != NULL) {
                ibmi_savf_free(one.entries[0].savf);
                free(one.entries[0].savf);
            }
            free(savf_data);
        }
        if (r_pgm == 0) {
            if (is_native_so_out != NULL) *is_native_so_out = 0;
            if (lib_found != NULL && lib_found_cap > 0u) {
                snprintf(lib_found, lib_found_cap, "%s", cand_lib[0] ? cand_lib : e->name);
            }
            if (path_out != NULL && path_cap > 0u) {
                snprintf(path_out, path_cap, "%s", cand_path);
            }
            return 0;
        }
    }
    if (explicit_lib) {
        for (i = 0u; i < job->libl.count; i++) {
            IbmiLibList one;
            char cand_path[512];
            const IbmiLibEntry *e = &job->libl.entries[i];
            if (e->name[0] != '\0') continue;
            memset(&one, 0, sizeof(one));
            one.entries[0] = *e;
            one.count = 1u;
            cand_path[0] = '\0';
            if (ibmi_libl_resolve_path(&one, eff_lib, pgm_name, IBMI_RESOLVE_PGM_SO,
                                       NULL, 0u, cand_path, sizeof(cand_path), NULL, 0u) == 0) {
                if (is_native_so_out != NULL) *is_native_so_out = 1;
                if (lib_found != NULL && lib_found_cap > 0u) snprintf(lib_found, lib_found_cap, "%s", eff_lib);
                if (path_out != NULL && path_cap > 0u) snprintf(path_out, path_cap, "%s", cand_path);
                return 0;
            }
            if (ibmi_libl_resolve_path(&one, eff_lib, pgm_name, IBMI_RESOLVE_PGM,
                                       NULL, 0u, cand_path, sizeof(cand_path), NULL, 0u) == 0) {
                if (is_native_so_out != NULL) *is_native_so_out = 0;
                if (lib_found != NULL && lib_found_cap > 0u) snprintf(lib_found, lib_found_cap, "%s", eff_lib);
                if (path_out != NULL && path_cap > 0u) snprintf(path_out, path_cap, "%s", cand_path);
                return 0;
            }
            if (e->kind == IBMI_LIB_SAVF) {
                uint8_t *savf_data = NULL;
                size_t savf_sz = 0u;
                int s_rc = ibmi_libl_load_object(&one, eff_lib, pgm_name, IBMI_RESOLVE_PGM,
                                                 &savf_data, &savf_sz, NULL, 0u,
                                                 cand_path, sizeof(cand_path), NULL, 0u);
                if (e->savf == NULL && one.entries[0].savf != NULL) {
                    ibmi_savf_free(one.entries[0].savf);
                    free(one.entries[0].savf);
                }
                free(savf_data);
                if (s_rc == 0) {
                    if (is_native_so_out != NULL) *is_native_so_out = 0;
                    if (lib_found != NULL && lib_found_cap > 0u) snprintf(lib_found, lib_found_cap, "%s", eff_lib);
                    if (path_out != NULL && path_cap > 0u) snprintf(path_out, path_cap, "%s", cand_path);
                    return 0;
                }
            }
        }
    }
    return 1;
}

static int job_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int job_call_via_external_runner(IbmiJob *job, const char *lib_found,
                                        const char *pgm_name,
                                        IbmiCallArg *args, size_t n_args,
                                        char *err, size_t err_size)
{
    static const char hex_digits[] = "0123456789abcdef";
    char *argv[256];
    char *allocs[128];
    size_t arg_map[128];
    size_t argc = 0u, n_allocs = 0u, n_sent = 0u, i;
    char target_buf[96];
    int pipefd[2] = { -1, -1 };
    pid_t pid;
    int status = 0;
    char *out_buf = NULL;
    size_t out_len = 0u, out_cap = 0u;
    int rc = -1;
    int timed_out = 0;
    IbmiSafeSpawn sp;
    int sp_ready = 0;
    struct timespec start_ts;

    memset(&sp, 0, sizeof(sp));
    if (job->ppcrun_path[0] == '\0' || access(job->ppcrun_path, X_OK) != 0) {
        seterr(err, err_size, "job: native *PGM '%s' requires executable runner '%s'",
               pgm_name, job->ppcrun_path[0] ? job->ppcrun_path : "(unset)");
        return -1;
    }
    if (ibmi_safe_spawn_prepare(job->ppcrun_path, &sp) != 0) {
        seterr(err, err_size, "job: failed to prepare sanitized spawn env");
        return -1;
    }
    sp_ready = 1;

    argv[argc++] = job->ppcrun_path;
    for (i = 0u; i < job->libl.count && argc + 2u < 240u && n_allocs < 120u; i++) {
        const IbmiLibEntry *e = &job->libl.entries[i];
        char *spec;
        size_t slen;
        if (e->path[0] == '\0') continue;
        slen = strlen(e->name) + strlen(e->path) + 4u;
        spec = (char *)malloc(slen);
        if (spec == NULL) goto cleanup;
        if (e->name[0] != '\0') snprintf(spec, slen, "%s=%s", e->name, e->path);
        else snprintf(spec, slen, "%s", e->path);
        allocs[n_allocs++] = spec;
        argv[argc++] = (char *)"--lib";
        argv[argc++] = spec;
    }
    if (job->curlib[0] != '\0' && argc + 2u < 240u) {
        argv[argc++] = (char *)"--curlib";
        argv[argc++] = job->curlib;
    }
    if (job->user[0] != '\0' && argc + 2u < 240u) {
        argv[argc++] = (char *)"--job-user";
        argv[argc++] = job->user;
    }
    if (job->timestamp_explicit && job->iso_timestamp[0] != '\0' && argc + 2u < 240u) {
        argv[argc++] = (char *)"--job-timestamp";
        argv[argc++] = job->iso_timestamp;
    }
    if (job->qtemp_dir[0] != '\0' && argc + 2u < 240u) {
        argv[argc++] = (char *)"--qtemp";
        argv[argc++] = job->qtemp_dir;
    }
    if (lib_found != NULL && lib_found[0] != '\0') {
        snprintf(target_buf, sizeof(target_buf), "%s/%s", lib_found, pgm_name);
    } else {
        snprintf(target_buf, sizeof(target_buf), "%s", pgm_name);
    }
    argv[argc++] = (char *)"--pgm";
    argv[argc++] = target_buf;

    for (i = 0u; i < n_args && argc + 2u < 248u && n_allocs < 126u && n_sent < 128u; i++) {
        size_t alen = args[i].size;
        char *hspec;
        size_t bi;
        if (alen == 0u || args[i].ptr == NULL) continue;
        hspec = (char *)malloc(alen * 2u + 1u);
        if (hspec == NULL) goto cleanup;
        for (bi = 0u; bi < alen; bi++) {
            uint8_t b = ((const uint8_t *)args[i].ptr)[bi];
            hspec[bi * 2u] = hex_digits[b >> 4];
            hspec[bi * 2u + 1u] = hex_digits[b & 0x0Fu];
        }
        hspec[alen * 2u] = '\0';
        allocs[n_allocs++] = hspec;
        arg_map[n_sent++] = i;
        argv[argc++] = (char *)"--pep-arg";
        argv[argc++] = hspec;
    }
    if (n_sent > 0u && argc + 1u < 254u) {
        argv[argc++] = (char *)"--print-pep-args";
    }
    argv[argc] = NULL;

    if (pipe(pipefd) != 0) {
        seterr(err, err_size, "job: pipe failed spawning external runner");
        goto cleanup;
    }

    (void)clock_gettime(CLOCK_MONOTONIC, &start_ts);
    ibmi_job_suspend_local_files(job);
    pid = fork();
    if (pid < 0) {
        ibmi_job_resume_local_files(job);
        seterr(err, err_size, "job: fork failed spawning external runner");
        goto cleanup;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDONLY);
        (void)setpgid(0, 0);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        ibmi_safe_spawn_close_fds_from(3, 1024);
        execve(sp.exe_path, argv, sp.envp);
        _exit(127);
    }
    close(pipefd[1]);
    pipefd[1] = -1;

    for (;;) {
        struct pollfd pfd;
        struct timespec now_ts;
        long elapsed_ms, rem_ms;
        int prc;
        (void)clock_gettime(CLOCK_MONOTONIC, &now_ts);
        elapsed_ms = (now_ts.tv_sec - start_ts.tv_sec) * 1000L
                   + (now_ts.tv_nsec - start_ts.tv_nsec) / 1000000L;
        rem_ms = 60000L - elapsed_ms;
        if (rem_ms <= 0L) {
            timed_out = 1;
            break;
        }
        pfd.fd = pipefd[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        prc = poll(&pfd, 1u, (int)(rem_ms > 5000L ? 5000L : rem_ms));
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;
        {
            char chunk[4096];
            ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            if (out_len + (size_t)n + 1u > out_cap) {
                size_t ncap = out_cap == 0u ? 8192u : out_cap * 2u;
                while (ncap < out_len + (size_t)n + 1u) ncap *= 2u;
                if (ncap > 2u * 1024u * 1024u) break;
                char *nb = (char *)realloc(out_buf, ncap);
                if (nb == NULL) break;
                out_buf = nb;
                out_cap = ncap;
            }
            memcpy(out_buf + out_len, chunk, (size_t)n);
            out_len += (size_t)n;
            out_buf[out_len] = '\0';
        }
    }
    close(pipefd[0]);
    pipefd[0] = -1;

    if (timed_out) {
        (void)kill(-pid, SIGTERM);
        (void)kill(pid, SIGTERM);
        for (i = 0u; i < 20u; i++) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid || w < 0) break;
            {
                struct timespec sl = { 0, 25000000L };
                (void)nanosleep(&sl, NULL);
            }
        }
        if (waitpid(pid, &status, WNOHANG) == 0) {
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
        ibmi_job_resume_local_files(job);
        seterr(err, err_size, "job: *PGM '%s' timed out after 60s", target_buf);
        goto cleanup;
    }

    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    ibmi_job_resume_local_files(job);

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        const char *msg = (out_buf != NULL && out_len > 0u) ? out_buf : "external runner failed";
        char tail[220];
        size_t start = 0u, j = 0u;
        if (out_len > 200u) start = out_len - 200u;
        while (start + j < out_len && j + 1u < sizeof(tail)) {
            char ch = msg[start + j];
            tail[j++] = (ch == '\n' || ch == '\r') ? ' ' : ch;
        }
        tail[j] = '\0';
        seterr(err, err_size, "job: *PGM '%s' failed (exit=%d): %s",
               target_buf, WIFEXITED(status) ? WEXITSTATUS(status) : -1, tail);
        goto cleanup;
    }

    if (out_buf != NULL && n_sent > 0u) {
        char *p = out_buf;
        while (*p != '\0') {
            char *nl = strchr(p, '\n');
            if (nl != NULL) *nl = '\0';
            if (strncmp(p, "pep_arg[", 8u) == 0) {
                char *endp = NULL;
                unsigned long idx = strtoul(p + 8, &endp, 10);
                if (endp != NULL && endp[0] == ']' && endp[1] == '='
                        && idx < n_sent) {
                    size_t orig = arg_map[idx];
                    if (orig < n_args && args[orig].ptr != NULL
                            && (args[orig].flags == 0u || (args[orig].flags & IBMI_ARG_OUT))) {
                        const char *hx = endp + 2;
                        size_t bi = 0u;
                        uint8_t *dst = (uint8_t *)args[orig].ptr;
                        while (bi < args[orig].size && hx[0] != '\0' && hx[1] != '\0') {
                            int hi = job_hex_nibble(hx[0]);
                            int lo = job_hex_nibble(hx[1]);
                            if (hi < 0 || lo < 0) break;
                            dst[bi++] = (uint8_t)((hi << 4) | lo);
                            hx += 2;
                        }
                    }
                }
            }
            if (nl == NULL) break;
            p = nl + 1;
        }
    }
    rc = 0;

cleanup:
    if (pipefd[0] >= 0) close(pipefd[0]);
    if (pipefd[1] >= 0) close(pipefd[1]);
    if (sp_ready) ibmi_safe_spawn_free(&sp);
    free(out_buf);
    for (i = 0u; i < n_allocs; i++) free(allocs[i]);
    return rc;
}

void ibmi_job_suspend_local_files(IbmiJob *job)
{
    size_t i;
    if (job == NULL) {
        return;
    }
    for (i = 0u; i < job->open_file_count; i++) {
        if (job->open_files[i] != NULL) {
            (void)ibmi_store_h_local_suspend(job->open_files[i], NULL, 0u);
        }
    }
}

void ibmi_job_resume_local_files(IbmiJob *job)
{
    size_t i;
    if (job == NULL) {
        return;
    }
    for (i = 0u; i < job->open_file_count; i++) {
        if (job->open_files[i] != NULL) {
            (void)ibmi_store_h_local_resume(job->open_files[i], NULL, 0u);
        }
    }
}

int ibmi_job_call_native(IbmiJob *job, const char *lib_hint,
                         const char *pgm_name,
                         IbmiCallArg *args, size_t n_args,
                         char *err, size_t err_size)
{
    char so_path[512];
    int rc;
    size_t i;
    void *dl;
    void *sym;
    IbmiNativeEntryFn entry = NULL;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (job == NULL || pgm_name == NULL || pgm_name[0] == '\0'
            || (n_args > 0 && args == NULL)) {
        seterr(err, err_size, "job: invalid arguments to call_native");
        return -1;
    }
    if (job->ppcrun_path[0] != '\0' && strchr(pgm_name, '/') == NULL) {
        int is_so = 1;
        char lib_found[32];
        lib_found[0] = '\0';
        rc = ibmi_job_resolve_program_kind(job, lib_hint, pgm_name,
                                           &is_so, lib_found, sizeof(lib_found),
                                           so_path, sizeof(so_path), err, err_size);
        if (rc == 1) {
            seterr(err, err_size, "job: program '%s' (.pgm.so or *PGM) not found",
                   pgm_name);
            return -1;
        }
        if (rc < 0) {
            return -1;
        }
        if (!is_so) {
            return job_call_via_external_runner(job, lib_found, pgm_name,
                                                args, n_args, err, err_size);
        }
    } else {
        rc = ibmi_job_resolve_native(job, lib_hint, pgm_name,
                                     so_path, sizeof(so_path), err, err_size);
        if (rc == 1) {
            seterr(err, err_size, "job: native program '%s' (.pgm.so) not found",
                   pgm_name);
            return -1;
        }
        if (rc < 0) {
            return -1;
        }
    }

    for (i = 0; i < job->loaded_so_count; i++) {
        if (strcmp(job->loaded_sos[i].path, so_path) == 0
                && job->loaded_sos[i].entry != NULL) {
            ibmi_job_suspend_local_files(job);
            rc = job->loaded_sos[i].entry(job, args, n_args, err, err_size);
            ibmi_job_resume_local_files(job);
            return rc;
        }
    }
    for (i = 0; i < job->extra_loaded_so_count; i++) {
        if (strcmp(job->extra_loaded_sos[i].path, so_path) == 0
                && job->extra_loaded_sos[i].entry != NULL) {
            ibmi_job_suspend_local_files(job);
            rc = job->extra_loaded_sos[i].entry(job, args, n_args, err, err_size);
            ibmi_job_resume_local_files(job);
            return rc;
        }
    }

    dl = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (dl == NULL) {
        const char *dlerr = dlerror();
        seterr(err, err_size, "job: dlopen(%s) failed: %s",
               so_path, dlerr != NULL ? dlerr : "unknown error");
        return -1;
    }
    sym = dlsym(dl, "ibmi_pgm_main");
    if (sym == NULL) {
        const char *dlerr = dlerror();
        seterr(err, err_size, "job: symbol 'ibmi_pgm_main' missing in %s: %s",
               so_path, dlerr != NULL ? dlerr : "not found");
        (void)dlclose(dl);
        return -1;
    }
    memcpy(&entry, &sym, sizeof(entry));

    if (job->loaded_so_count < IBMI_JOB_MAX_LOADED_SOS) {
        IbmiJobLoadedSo *slot = &job->loaded_sos[job->loaded_so_count++];
        snprintf(slot->path, sizeof(slot->path), "%s", so_path);
        slot->dl_handle = dl;
        slot->entry = entry;
        ibmi_job_suspend_local_files(job);
        rc = entry(job, args, n_args, err, err_size);
        ibmi_job_resume_local_files(job);
        return rc;
    }

    /* Retain & cache overflow loaded_sos until ibmi_job_free() (after activation
     * group destructors run) so modules returning *INLR=*OFF never hit
     * use-after-dlclose or redundant dlopen(). */
    if (job->extra_loaded_so_count >= job->extra_loaded_so_cap) {
        size_t ncap = job->extra_loaded_so_cap == 0u ? 16u : job->extra_loaded_so_cap * 2u;
        IbmiJobLoadedSo *grown = (IbmiJobLoadedSo *)realloc(
            job->extra_loaded_sos, ncap * sizeof(*grown));
        if (grown == NULL) {
            (void)dlclose(dl);
            seterr(err, err_size, "job: out of memory tracking loaded .so handle");
            return -1;
        }
        job->extra_loaded_sos = grown;
        job->extra_loaded_so_cap = ncap;
    }
    {
        IbmiJobLoadedSo *slot = &job->extra_loaded_sos[job->extra_loaded_so_count++];
        memset(slot, 0, sizeof(*slot));
        snprintf(slot->path, sizeof(slot->path), "%s", so_path);
        slot->dl_handle = dl;
        slot->entry = entry;
    }
    ibmi_job_suspend_local_files(job);
    rc = entry(job, args, n_args, err, err_size);
    ibmi_job_resume_local_files(job);
    return rc;
}

/* =========================================================================
 * Per-Job ILE Activation Group Lifecycle
 * ========================================================================= */

static IbmiActGrp *alloc_actgrp_slot(IbmiJob *job, char *err, size_t err_size)
{
    size_t i;
    for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
        if (!job->actgrps[i].in_use) {
            return &job->actgrps[i];
        }
    }
    seterr(err, err_size, "job: maximum activation groups (%d) reached",
           IBMI_JOB_MAX_ACTGRPS);
    return NULL;
}

IbmiActGrp *ibmi_job_enter_actgrp(IbmiJob *job, const char *actgrp_spec,
                                  uint32_t *prev_ag_id_out,
                                  int *created_new_out,
                                  char *err, size_t err_size)
{
    char norm[32];
    IbmiActGrp *ag = NULL;

    if (created_new_out != NULL) {
        *created_new_out = 0;
    }
    if (prev_ag_id_out != NULL) {
        *prev_ag_id_out = (job != NULL) ? job->current_actgrp_id : 0u;
    }
    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "job: NULL job context");
        return NULL;
    }

    normalize_actgrp_name(actgrp_spec, norm, sizeof(norm));

    if (norm[0] == '\0' || strcmp(norm, "*DFTACTGRP") == 0) {
        ag = find_dft_actgrp(job);
        if (ag == NULL) {
            seterr(err, err_size, "job: *DFTACTGRP not initialized");
            return NULL;
        }
    } else if (strcmp(norm, "*CALLER") == 0) {
        ag = find_actgrp_by_id(job, job->current_actgrp_id);
        if (ag == NULL) {
            ag = find_dft_actgrp(job);
        }
        if (ag == NULL) {
            seterr(err, err_size, "job: *CALLER activation group unavailable");
            return NULL;
        }
    } else if (strcmp(norm, "*NEW") == 0) {
        uint32_t new_id;
        ag = alloc_actgrp_slot(job, err, err_size);
        if (ag == NULL) {
            return NULL;
        }
        if (job->next_actgrp_id < 2u) {
            job->next_actgrp_id = 2u;
        }
        new_id = job->next_actgrp_id++;
        memset(ag, 0, sizeof(*ag));
        ag->id = new_id;
        snprintf(ag->name, sizeof(ag->name), "*NEW#%u", (unsigned)new_id);
        ag->is_dft = 0;
        ag->is_new = 1;
        ag->in_use = 1;
        job->actgrp_count++;
        if (created_new_out != NULL) {
            *created_new_out = 1;
        }
    } else {
        size_t i;
        for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
            if (job->actgrps[i].in_use && strcmp(job->actgrps[i].name, norm) == 0) {
                ag = &job->actgrps[i];
                break;
            }
        }
        if (ag == NULL) {
            uint32_t new_id;
            ag = alloc_actgrp_slot(job, err, err_size);
            if (ag == NULL) {
                return NULL;
            }
            if (job->next_actgrp_id < 2u) {
                job->next_actgrp_id = 2u;
            }
            new_id = job->next_actgrp_id++;
            memset(ag, 0, sizeof(*ag));
            ag->id = new_id;
            snprintf(ag->name, sizeof(ag->name), "%s", norm);
            ag->is_dft = 0;
            ag->is_new = 0;
            ag->in_use = 1;
            job->actgrp_count++;
        }
    }

    if (prev_ag_id_out != NULL) {
        *prev_ag_id_out = job->current_actgrp_id;
    }
    job->current_actgrp_id = ag->id;
    return ag;
}

void ibmi_job_leave_actgrp(IbmiJob *job, uint32_t ag_id,
                           uint32_t prev_ag_id, int destroy_if_new)
{
    if (job == NULL) {
        return;
    }
    job->current_actgrp_id = prev_ag_id;
    if (destroy_if_new != 0) {
        IbmiActGrp *ag = find_actgrp_by_id(job, ag_id);
        if (ag != NULL && !ag->is_dft) {
            reclaim_actgrp_slot(job, ag);
        }
    }
}

void *ibmi_job_actgrp_get_or_create_mod(IbmiJob *job, uint32_t ag_id,
                                        const char *mod_key,
                                        size_t ctx_size,
                                        IbmiModCtxDtorFn dtor,
                                        int *is_new_mod_out,
                                        char *err, size_t err_size)
{
    IbmiActGrp *ag;
    IbmiActGrpMod *free_slot = NULL;
    size_t i;
    void *ptr;

    if (is_new_mod_out != NULL) {
        *is_new_mod_out = 0;
    }
    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL || mod_key == NULL || mod_key[0] == '\0' || ctx_size == 0u) {
        seterr(err, err_size, "job: invalid arguments to actgrp_get_or_create_mod");
        return NULL;
    }
    ag = find_actgrp_by_id(job, ag_id);
    if (ag == NULL) {
        seterr(err, err_size, "job: activation group id %u not active",
               (unsigned)ag_id);
        return NULL;
    }
    for (i = 0; i < IBMI_ACTGRP_MAX_MODS; i++) {
        if (ag->mods[i].active) {
            if (eq_ci(ag->mods[i].mod_key, mod_key)) {
                if (is_new_mod_out != NULL) {
                    *is_new_mod_out = 0;
                }
                return ag->mods[i].ctx_ptr;
            }
        } else if (free_slot == NULL) {
            free_slot = &ag->mods[i];
        }
    }
    if (free_slot == NULL) {
        seterr(err, err_size, "job: activation group '%s' module limit (%d) reached",
               ag->name, IBMI_ACTGRP_MAX_MODS);
        return NULL;
    }
    ptr = calloc(1u, ctx_size);
    if (ptr == NULL) {
        seterr(err, err_size, "job: out of memory allocating module context (%zu bytes)",
               ctx_size);
        return NULL;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    snprintf(free_slot->mod_key, sizeof(free_slot->mod_key), "%s", mod_key);
    free_slot->ctx_ptr = ptr;
    free_slot->ctx_size = ctx_size;
    free_slot->dtor = dtor;
    free_slot->active = 1;
    ag->mod_count++;
    if (is_new_mod_out != NULL) {
        *is_new_mod_out = 1;
    }
    return ptr;
}

int ibmi_job_actgrp_destroy_mod(IbmiJob *job, uint32_t ag_id,
                                const char *mod_key)
{
    IbmiActGrp *ag;
    size_t i;

    if (job == NULL || mod_key == NULL || mod_key[0] == '\0') {
        return -1;
    }
    ag = find_actgrp_by_id(job, ag_id);
    if (ag == NULL) {
        return -1;
    }
    for (i = 0; i < IBMI_ACTGRP_MAX_MODS; i++) {
        if (ag->mods[i].active && eq_ci(ag->mods[i].mod_key, mod_key)) {
            IbmiModCtxDtorFn dtor = ag->mods[i].dtor;
            void *ctx_ptr = ag->mods[i].ctx_ptr;
            memset(&ag->mods[i], 0, sizeof(ag->mods[i]));
            if (ag->mod_count > 0u) {
                ag->mod_count--;
            }
            if (dtor != NULL && ctx_ptr != NULL) {
                dtor(ctx_ptr);
            }
            free(ctx_ptr);
            return 0;
        }
    }
    return -1;
}

int ibmi_job_reclaim_actgrp(IbmiJob *job, const char *actgrp_name,
                            char *err, size_t err_size)
{
    char norm[32];
    size_t i;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "CPF1653: NULL job context");
        return -1;
    }
    normalize_actgrp_name(actgrp_name, norm, sizeof(norm));
    if (norm[0] == '\0') {
        seterr(err, err_size, "CPD1652: Activation group name required");
        return -1;
    }
    if (strcmp(norm, "*DFTACTGRP") == 0) {
        seterr(err, err_size, "CPD1652: Cannot reclaim *DFTACTGRP");
        return -1;
    }
    if (strcmp(norm, "*ELIGIBLE") == 0) {
        for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
            if (job->actgrps[i].in_use && !job->actgrps[i].is_dft
                    && job->actgrps[i].id != job->current_actgrp_id) {
                reclaim_actgrp_slot(job, &job->actgrps[i]);
            }
        }
        return 0;
    }
    for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
        if (job->actgrps[i].in_use && strcmp(job->actgrps[i].name, norm) == 0) {
            if (job->actgrps[i].is_dft) {
                seterr(err, err_size, "CPD1652: Cannot reclaim *DFTACTGRP");
                return -1;
            }
            if (job->actgrps[i].id == job->current_actgrp_id) {
                seterr(err, err_size, "CPF1653: Activation group in use");
                return -1;
            }
            reclaim_actgrp_slot(job, &job->actgrps[i]);
            return 0;
        }
    }
    seterr(err, err_size, "CPF1653: Activation group not found");
    return 1;
}

const IbmiActGrp *ibmi_job_find_actgrp(const IbmiJob *job, const char *name)
{
    char norm[32];
    size_t i;

    if (job == NULL || name == NULL) {
        return NULL;
    }
    normalize_actgrp_name(name, norm, sizeof(norm));
    if (norm[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
        if (job->actgrps[i].in_use && strcmp(job->actgrps[i].name, norm) == 0) {
            return &job->actgrps[i];
        }
    }
    return NULL;
}

size_t ibmi_job_active_actgrp_count(const IbmiJob *job)
{
    size_t i, n = 0u;
    if (job == NULL) {
        return 0u;
    }
    for (i = 0; i < IBMI_JOB_MAX_ACTGRPS; i++) {
        if (job->actgrps[i].in_use) {
            n++;
        }
    }
    return n;
}

/* =========================================================================
 * Per-Job / Activation-Group File Overrides (OVRDBF / DLTOVR)
 * ========================================================================= */

static const IbmiFileOverride *find_matching_override(const IbmiJob *job,
                                                      const char *from_file)
{
    const IbmiFileOverride *best_ag = NULL;
    const IbmiFileOverride *best_job = NULL;
    size_t i;

    if (job == NULL || from_file == NULL || from_file[0] == '\0') {
        return NULL;
    }
    for (i = 0u; i < IBMI_JOB_MAX_OVERRIDES; i++) {
        const IbmiFileOverride *ov = &job->overrides[i];
        if (!ov->active || !eq_ci(ov->from_file, from_file)) {
            continue;
        }
        if (ov->scope == IBMI_OVR_SCOPE_ACTGRP
                && ov->actgrp_id == job->current_actgrp_id) {
            if (best_ag == NULL || ov->seq > best_ag->seq) {
                best_ag = ov;
            }
        } else if (ov->scope == IBMI_OVR_SCOPE_JOB) {
            if (best_job == NULL || ov->seq > best_job->seq) {
                best_job = ov;
            }
        }
    }
    return (best_ag != NULL) ? best_ag : best_job;
}

int ibmi_job_add_override(IbmiJob *job, const char *from_file,
                          const char *to_lib, const char *to_file,
                          const char *mbr, IbmiOvrScope scope,
                          char *err, size_t err_size)
{
    char norm_from[32];
    char norm_to_lib[16];
    char norm_to_file[32];
    char norm_mbr[16];
    uint32_t ag_id;
    IbmiFileOverride *target = NULL;
    IbmiFileOverride *free_slot = NULL;
    size_t i;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "job: NULL job context");
        return -1;
    }
    if (scope != IBMI_OVR_SCOPE_ACTGRP && scope != IBMI_OVR_SCOPE_JOB) {
        seterr(err, err_size, "job: invalid override scope");
        return -1;
    }
    normalize_actgrp_name(from_file, norm_from, sizeof(norm_from));
    normalize_actgrp_name(to_lib, norm_to_lib, sizeof(norm_to_lib));
    normalize_actgrp_name(to_file, norm_to_file, sizeof(norm_to_file));
    normalize_actgrp_name(mbr, norm_mbr, sizeof(norm_mbr));

    if (norm_from[0] == '\0' || norm_to_file[0] == '\0') {
        seterr(err, err_size, "job: OVRDBF requires non-empty FILE and TOFILE");
        return -1;
    }
    if (strcmp(norm_to_file, "*FILE") == 0) {
        snprintf(norm_to_file, sizeof(norm_to_file), "%s", norm_from);
    }

    ag_id = (scope == IBMI_OVR_SCOPE_ACTGRP) ? job->current_actgrp_id : 0u;
    for (i = 0u; i < IBMI_JOB_MAX_OVERRIDES; i++) {
        IbmiFileOverride *ov = &job->overrides[i];
        if (ov->active) {
            if (eq_ci(ov->from_file, norm_from)
                    && ov->scope == scope
                    && ov->actgrp_id == ag_id) {
                target = ov;
                break;
            }
        } else if (free_slot == NULL) {
            free_slot = ov;
        }
    }

    if (target == NULL) {
        if (free_slot == NULL) {
            seterr(err, err_size, "job: maximum file overrides (%d) reached",
                   IBMI_JOB_MAX_OVERRIDES);
            return -1;
        }
        target = free_slot;
        job->override_count++;
    }

    memset(target, 0, sizeof(*target));
    snprintf(target->from_file, sizeof(target->from_file), "%s", norm_from);
    snprintf(target->to_lib, sizeof(target->to_lib), "%s", norm_to_lib);
    snprintf(target->to_file, sizeof(target->to_file), "%s", norm_to_file);
    snprintf(target->mbr, sizeof(target->mbr), "%s", norm_mbr);
    target->scope = scope;
    target->actgrp_id = ag_id;
    target->seq = ++job->next_override_seq;
    target->active = 1;
    return 0;
}

int ibmi_job_del_override(IbmiJob *job, const char *file_name,
                          IbmiOvrScope scope_filter, int all_scopes,
                          char *err, size_t err_size)
{
    char norm_file[32];
    int is_all_files;
    size_t deleted = 0u;
    size_t i;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "job: NULL job context");
        return -1;
    }
    if (!all_scopes && scope_filter != IBMI_OVR_SCOPE_ACTGRP
            && scope_filter != IBMI_OVR_SCOPE_JOB) {
        seterr(err, err_size, "job: invalid override scope filter");
        return -1;
    }
    normalize_actgrp_name(file_name, norm_file, sizeof(norm_file));
    if (norm_file[0] == '\0') {
        seterr(err, err_size, "job: DLTOVR requires non-empty FILE");
        return -1;
    }
    is_all_files = (strcmp(norm_file, "*ALL") == 0);

    for (i = 0u; i < IBMI_JOB_MAX_OVERRIDES; i++) {
        IbmiFileOverride *ov = &job->overrides[i];
        int scope_match = 0;

        if (!ov->active) {
            continue;
        }
        if (all_scopes) {
            scope_match = (ov->scope == IBMI_OVR_SCOPE_JOB)
                || (ov->scope == IBMI_OVR_SCOPE_ACTGRP
                    && ov->actgrp_id == job->current_actgrp_id);
        } else if (scope_filter == IBMI_OVR_SCOPE_JOB) {
            scope_match = (ov->scope == IBMI_OVR_SCOPE_JOB);
        } else {
            scope_match = (ov->scope == IBMI_OVR_SCOPE_ACTGRP
                           && ov->actgrp_id == job->current_actgrp_id);
        }
        if (!scope_match) {
            continue;
        }
        if (!is_all_files && !eq_ci(ov->from_file, norm_file)) {
            continue;
        }
        memset(ov, 0, sizeof(*ov));
        if (job->override_count > 0u) {
            job->override_count--;
        }
        deleted++;
    }

    if (deleted == 0u) {
        seterr(err, err_size, "CPF9841: Override not found for file '%s'",
               norm_file);
        return 1;
    }
    return 0;
}

int ibmi_job_resolve_override(const IbmiJob *job, const char *lib_hint,
                              const char *file_name,
                              char *out_lib, size_t out_lib_cap,
                              char *out_file, size_t out_file_cap,
                              char *err, size_t err_size)
{
    char cur_lib[16];
    char cur_file[32];
    char visited[9][32];
    size_t visited_count = 0u;
    int overridden = 0;
    unsigned hops;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (out_lib != NULL && out_lib_cap > 0u) {
        out_lib[0] = '\0';
    }
    if (out_file != NULL && out_file_cap > 0u) {
        out_file[0] = '\0';
    }
    if (job == NULL || file_name == NULL || file_name[0] == '\0') {
        seterr(err, err_size, "job: invalid arguments to resolve_override");
        return -1;
    }

    normalize_actgrp_name(lib_hint, cur_lib, sizeof(cur_lib));
    normalize_actgrp_name(file_name, cur_file, sizeof(cur_file));
    if (cur_file[0] == '\0') {
        seterr(err, err_size, "job: empty file name in resolve_override");
        return -1;
    }

    snprintf(visited[visited_count++], sizeof(visited[0]), "%s", cur_file);

    for (hops = 0u; ; hops++) {
        const IbmiFileOverride *ov = find_matching_override(job, cur_file);
        size_t j;

        if (ov == NULL) {
            break;
        }
        if (hops >= 8u) {
            seterr(err, err_size,
                   "CPF9841: Override chain depth exceeded (8) for '%s'",
                   cur_file);
            return -1;
        }
        overridden = 1;
        if (ov->to_lib[0] != '\0') {
            snprintf(cur_lib, sizeof(cur_lib), "%s", ov->to_lib);
        } else {
            cur_lib[0] = '\0';
        }
        if (eq_ci(ov->to_file, cur_file)) {
            /* Same-name library/member redirect override: terminate chain. */
            break;
        }
        for (j = 0u; j < visited_count; j++) {
            if (eq_ci(visited[j], ov->to_file)) {
                seterr(err, err_size,
                       "CPF9841: Circular file override detected involving '%s'",
                       ov->to_file);
                return -1;
            }
        }
        snprintf(cur_file, sizeof(cur_file), "%s", ov->to_file);
        snprintf(visited[visited_count++], sizeof(visited[0]), "%s", cur_file);
    }

    if (out_lib != NULL && out_lib_cap > 0u) {
        if (snprintf(out_lib, out_lib_cap, "%s", cur_lib) >= (int)out_lib_cap) {
            seterr(err, err_size, "job: resolved library buffer too small");
            return -1;
        }
    }
    if (out_file != NULL && out_file_cap > 0u) {
        if (snprintf(out_file, out_file_cap, "%s", cur_file) >= (int)out_file_cap) {
            seterr(err, err_size, "job: resolved file buffer too small");
            return -1;
        }
    }
    return overridden ? 1 : 0;
}

/* =========================================================================
 * Per-Job / Activation-Group Commitment Control
 * ========================================================================= */

const char *ibmi_cmt_lcklvl_name(IbmiCmtLckLvl lvl)
{
    switch (lvl) {
    case IBMI_CMT_LCKLVL_NONE: return "*NONE";
    case IBMI_CMT_LCKLVL_CHG:  return "*CHG";
    case IBMI_CMT_LCKLVL_CS:   return "*CS";
    case IBMI_CMT_LCKLVL_ALL:  return "*ALL";
    case IBMI_CMT_LCKLVL_RR:   return "*RR";
    default:                   return "*NONE";
    }
}

const char *ibmi_cmt_pg_isolation(IbmiCmtLckLvl lvl)
{
    switch (lvl) {
    case IBMI_CMT_LCKLVL_NONE:
    case IBMI_CMT_LCKLVL_CHG:
    case IBMI_CMT_LCKLVL_CS:
        return "READ COMMITTED";
    case IBMI_CMT_LCKLVL_ALL:
        return "REPEATABLE READ";
    case IBMI_CMT_LCKLVL_RR:
        return "SERIALIZABLE";
    default:
        return "READ COMMITTED";
    }
}

int ibmi_cmt_lcklvl_parse(const char *spec, IbmiCmtLckLvl *out)
{
    char norm[32];

    if (spec == NULL || out == NULL) {
        return -1;
    }
    normalize_actgrp_name(spec, norm, sizeof(norm));
    if (strcmp(norm, "*NONE") == 0 || strcmp(norm, "*NC") == 0) {
        *out = IBMI_CMT_LCKLVL_NONE;
        return 0;
    }
    if (strcmp(norm, "*CHG") == 0 || strcmp(norm, "*UR") == 0) {
        *out = IBMI_CMT_LCKLVL_CHG;
        return 0;
    }
    if (strcmp(norm, "*CS") == 0) {
        *out = IBMI_CMT_LCKLVL_CS;
        return 0;
    }
    if (strcmp(norm, "*ALL") == 0 || strcmp(norm, "*RS") == 0) {
        *out = IBMI_CMT_LCKLVL_ALL;
        return 0;
    }
    if (strcmp(norm, "*RR") == 0) {
        *out = IBMI_CMT_LCKLVL_RR;
        return 0;
    }
    return -1;
}

int ibmi_cmt_scope_parse(const char *spec, IbmiCmtScope *out)
{
    char norm[32];

    if (spec == NULL || out == NULL) {
        return -1;
    }
    normalize_actgrp_name(spec, norm, sizeof(norm));
    if (strcmp(norm, "*ACTGRP") == 0) {
        *out = IBMI_CMT_SCOPE_ACTGRP;
        return 0;
    }
    if (strcmp(norm, "*JOB") == 0) {
        *out = IBMI_CMT_SCOPE_JOB;
        return 0;
    }
    return -1;
}

static IbmiCmtCtl *find_active_cmtctl(IbmiJob *job)
{
    IbmiActGrp *ag;

    if (job == NULL) {
        return NULL;
    }
    ag = find_actgrp_by_id(job, job->current_actgrp_id);
    if (ag != NULL && ag->cmtctl.active) {
        return &ag->cmtctl;
    }
    if (job->job_cmtctl.active) {
        return &job->job_cmtctl;
    }
    return NULL;
}

static const IbmiCmtCtl *find_active_cmtctl_const(const IbmiJob *job)
{
    size_t i;

    if (job == NULL) {
        return NULL;
    }
    if (job->current_actgrp_id != 0u) {
        for (i = 0u; i < IBMI_JOB_MAX_ACTGRPS; i++) {
            if (job->actgrps[i].in_use
                    && job->actgrps[i].id == job->current_actgrp_id) {
                if (job->actgrps[i].cmtctl.active) {
                    return &job->actgrps[i].cmtctl;
                }
                break;
            }
        }
    }
    if (job->job_cmtctl.active) {
        return &job->job_cmtctl;
    }
    return NULL;
}

static int cmt_any_pg_tx_active(const IbmiJob *job)
{
    size_t i;
    if (job == NULL) {
        return 0;
    }
    if (job->job_cmtctl.active && job->job_cmtctl.pg_tx_active) {
        return 1;
    }
    for (i = 0u; i < IBMI_JOB_MAX_ACTGRPS; i++) {
        if (job->actgrps[i].in_use && job->actgrps[i].cmtctl.active
                && job->actgrps[i].cmtctl.pg_tx_active) {
            return 1;
        }
    }
    return 0;
}

static void cmt_snap_free_files(IbmiCmtDirSnap *snap)
{
    size_t i;
    if (snap == NULL) {
        return;
    }
    for (i = 0u; i < snap->file_count; i++) {
        free(snap->files[i].data);
        snap->files[i].data = NULL;
        snap->files[i].len = 0u;
        snap->files[i].name[0] = '\0';
    }
    snap->file_count = 0u;
}

static void cmtctl_free_snapshots(IbmiCmtCtl *cmt)
{
    size_t i;
    if (cmt == NULL || cmt->snapshots == NULL) {
        return;
    }
    for (i = 0u; i < IBMI_CMT_MAX_SNAPSHOTS; i++) {
        if (cmt->snapshots[i].in_use) {
            cmt_snap_free_files(&cmt->snapshots[i]);
            cmt->snapshots[i].in_use = 0;
            cmt->snapshots[i].dir_path[0] = '\0';
        }
    }
    free(cmt->snapshots);
    cmt->snapshots = NULL;
    cmt->snapshot_count = 0u;
}

static int cmt_resolve_lf_physical_dir(const char *dir_path,
                                       char *pf_dir_out, size_t pf_dir_cap)
{
    char rec_link[768];
    char target[512];
    struct stat st;
    ssize_t n;
    const char *slash;
    const char *pf_start;
    const char *pf_end;
    size_t pf_len;

    if (dir_path == NULL || pf_dir_out == NULL || pf_dir_cap == 0u) {
        return 0;
    }
    pf_dir_out[0] = '\0';
    if (snprintf(rec_link, sizeof(rec_link), "%s/records.bin", dir_path)
            >= (int)sizeof(rec_link)) {
        return 0;
    }
    if (lstat(rec_link, &st) != 0 || !S_ISLNK(st.st_mode)) {
        return 0;
    }
    n = readlink(rec_link, target, sizeof(target) - 1u);
    if (n <= 0 || n >= (ssize_t)sizeof(target)) {
        return 0;
    }
    target[n] = '\0';
    if (strncmp(target, "../", 3u) != 0) {
        return 0;
    }
    pf_start = target + 3u;
    pf_end = strchr(pf_start, '/');
    if (pf_end == NULL || pf_end == pf_start) {
        return 0;
    }
    pf_len = (size_t)(pf_end - pf_start);
    slash = strrchr(dir_path, '/');
    if (slash != NULL) {
        size_t parent_len = (size_t)(slash - dir_path);
        if (parent_len == 0u) {
            if (snprintf(pf_dir_out, pf_dir_cap, "/%.*s",
                         (int)pf_len, pf_start) >= (int)pf_dir_cap) {
                return 0;
            }
        } else {
            if (snprintf(pf_dir_out, pf_dir_cap, "%.*s/%.*s",
                         (int)parent_len, dir_path,
                         (int)pf_len, pf_start) >= (int)pf_dir_cap) {
                return 0;
            }
        }
    } else {
        if (snprintf(pf_dir_out, pf_dir_cap, "%.*s",
                     (int)pf_len, pf_start) >= (int)pf_dir_cap) {
            return 0;
        }
    }
    return 1;
}

static int cmt_read_file_bytes(const char *path, uint8_t **data_out,
                               size_t *len_out, char *err, size_t err_size)
{
    int fd;
    struct stat st;
    size_t sz;
    uint8_t *buf = NULL;
    size_t got = 0u;

    *data_out = NULL;
    *len_out = 0u;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        seterr(err, err_size, "cmtctl: cannot open '%s': %s",
               path, strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0 || st.st_size < 0
            || (uint64_t)st.st_size > 256u * 1024u * 1024u) {
        (void)close(fd);
        seterr(err, err_size, "cmtctl: invalid file size for '%s'", path);
        return -1;
    }
    sz = (size_t)st.st_size;
    if (sz > 0u) {
        buf = malloc(sz);
        if (buf == NULL) {
            (void)close(fd);
            seterr(err, err_size, "cmtctl: out of memory snapshotting '%s'", path);
            return -1;
        }
        while (got < sz) {
            ssize_t n = read(fd, buf + got, sz - got);
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                free(buf);
                (void)close(fd);
                seterr(err, err_size, "cmtctl: read failed for '%s'", path);
                return -1;
            }
            got += (size_t)n;
        }
    }
    if (close(fd) != 0) {
        free(buf);
        seterr(err, err_size, "cmtctl: close failed for '%s'", path);
        return -1;
    }
    *data_out = buf;
    *len_out = sz;
    return 0;
}

static int cmt_write_file_bytes(const char *path, const uint8_t *data,
                                size_t len, char *err, size_t err_size)
{
    int fd;
    size_t done = 0u;

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        seterr(err, err_size, "cmtctl: cannot restore '%s': %s",
               path, strerror(errno));
        return -1;
    }
    while (done < len) {
        ssize_t n = write(fd, data + done, len - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            (void)close(fd);
            seterr(err, err_size, "cmtctl: write failed restoring '%s'", path);
            return -1;
        }
        done += (size_t)n;
    }
    if (close(fd) != 0) {
        seterr(err, err_size, "cmtctl: close failed restoring '%s'", path);
        return -1;
    }
    return 0;
}

static int cmt_capture_dir_files(const char *dir_path, IbmiCmtDirSnap *snap,
                                 char *err, size_t err_size)
{
    DIR *d;
    struct dirent *ent;
    IbmiCmtDirSnap tmp;

    memset(&tmp, 0, sizeof(tmp));
    if (snprintf(tmp.dir_path, sizeof(tmp.dir_path), "%s", dir_path)
            >= (int)sizeof(tmp.dir_path)) {
        seterr(err, err_size, "cmtctl: directory path too long");
        return -1;
    }

    d = opendir(dir_path);
    if (d == NULL) {
        seterr(err, err_size, "cmtctl: cannot open directory '%s': %s",
               dir_path, strerror(errno));
        return -1;
    }
    while ((ent = readdir(d)) != NULL) {
        char child[1024];
        struct stat st;
        IbmiCmtSnapFile *sf;

        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(child, sizeof(child), "%s/%s", dir_path, ent->d_name)
                >= (int)sizeof(child)) {
            (void)closedir(d);
            cmt_snap_free_files(&tmp);
            seterr(err, err_size, "cmtctl: snapshot file path too long");
            return -1;
        }
        if (lstat(child, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (tmp.file_count >= IBMI_CMT_MAX_SNAP_FILES) {
            (void)closedir(d);
            cmt_snap_free_files(&tmp);
            seterr(err, err_size,
                   "cmtctl: too many files in store directory '%s' (max %d)",
                   dir_path, IBMI_CMT_MAX_SNAP_FILES);
            return -1;
        }
        sf = &tmp.files[tmp.file_count];
        if (snprintf(sf->name, sizeof(sf->name), "%s", ent->d_name)
                >= (int)sizeof(sf->name)) {
            (void)closedir(d);
            cmt_snap_free_files(&tmp);
            seterr(err, err_size, "cmtctl: filename too long in '%s'", dir_path);
            return -1;
        }
        if (cmt_read_file_bytes(child, &sf->data, &sf->len,
                                err, err_size) != 0) {
            (void)closedir(d);
            cmt_snap_free_files(&tmp);
            return -1;
        }
        tmp.file_count++;
    }
    (void)closedir(d);

    cmt_snap_free_files(snap);
    *snap = tmp;
    snap->in_use = 1;
    return 0;
}

static int cmt_restore_dir_files(const IbmiCmtDirSnap *snap,
                                 char *err, size_t err_size)
{
    size_t i;

    if (snap == NULL || !snap->in_use) {
        return 0;
    }
    for (i = 0u; i < snap->file_count; i++) {
        char child[1024];
        if (snprintf(child, sizeof(child), "%s/%s",
                     snap->dir_path, snap->files[i].name)
                >= (int)sizeof(child)) {
            seterr(err, err_size, "cmtctl: restore path too long");
            return -1;
        }
        if (cmt_write_file_bytes(child, snap->files[i].data,
                                 snap->files[i].len, err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static int cmt_dir_in_snapshots(const IbmiCmtCtl *cmt, const char *dir_path)
{
    size_t i;
    if (cmt == NULL || cmt->snapshots == NULL || dir_path == NULL) {
        return 0;
    }
    for (i = 0u; i < IBMI_CMT_MAX_SNAPSHOTS; i++) {
        if (cmt->snapshots[i].in_use
                && strcmp(cmt->snapshots[i].dir_path, dir_path) == 0) {
            return 1;
        }
    }
    return 0;
}

static int cmt_reload_affected_handles(IbmiJob *job, const IbmiCmtCtl *cmt,
                                       char *err, size_t err_size)
{
    size_t i;
    if (job == NULL || cmt == NULL || cmt->snapshots == NULL
            || cmt->snapshot_count == 0u) {
        return 0;
    }
    for (i = 0u; i < job->open_file_count; i++) {
        IbmiStoreHandle *h = job->open_files[i];
        char hdir[512];
        char pf_dir[512];
        int matched = 0;

        if (h == NULL || ibmi_store_h_local_dir(h, hdir, sizeof(hdir)) != 0) {
            continue;
        }
        if (cmt_dir_in_snapshots(cmt, hdir)) {
            matched = 1;
        } else if (cmt_resolve_lf_physical_dir(hdir, pf_dir, sizeof(pf_dir)) == 1
                   && cmt_dir_in_snapshots(cmt, pf_dir)) {
            matched = 1;
        }
        if (matched) {
            int rrc = ibmi_store_h_local_reload(h, err, err_size);
            if (rrc < 0) {
                return -1;
            }
        }
    }
    return 0;
}

static int cmtctl_snapshot_dir(IbmiCmtCtl *cmt, const char *dir_path,
                               char *err, size_t err_size)
{
    char pf_dir[512];
    size_t i;
    IbmiCmtDirSnap *slot = NULL;

    if (cmt == NULL || dir_path == NULL || dir_path[0] == '\0') {
        return 0;
    }
    if (cmt_dir_in_snapshots(cmt, dir_path)) {
        return 0;
    }
    if (cmt->snapshots == NULL) {
        cmt->snapshots = calloc(IBMI_CMT_MAX_SNAPSHOTS,
                                sizeof(IbmiCmtDirSnap));
        if (cmt->snapshots == NULL) {
            seterr(err, err_size,
                   "cmtctl: out of memory allocating snapshot table");
            return -1;
        }
    }
    for (i = 0u; i < IBMI_CMT_MAX_SNAPSHOTS; i++) {
        if (!cmt->snapshots[i].in_use) {
            slot = &cmt->snapshots[i];
            break;
        }
    }
    if (slot == NULL) {
        seterr(err, err_size,
               "cmtctl: maximum snapshotted local files (%d) reached",
               IBMI_CMT_MAX_SNAPSHOTS);
        return -1;
    }
    if (cmt_capture_dir_files(dir_path, slot, err, err_size) != 0) {
        return -1;
    }
    cmt->snapshot_count++;

    /* If dir_path is a logical file, also snapshot its physical file. */
    if (cmt_resolve_lf_physical_dir(dir_path, pf_dir, sizeof(pf_dir)) == 1
            && !cmt_dir_in_snapshots(cmt, pf_dir)) {
        if (cmtctl_snapshot_dir(cmt, pf_dir, err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static int cmtctl_snapshot_handle_into(IbmiCmtCtl *cmt,
                                       const IbmiStoreHandle *h,
                                       char *err, size_t err_size)
{
    char dir[512];
    int rc;

    if (cmt == NULL || h == NULL || h->kind != IBMI_BACKEND_LOCAL) {
        return 0;
    }
    rc = ibmi_store_h_local_dir(h, dir, sizeof(dir));
    if (rc == 1) {
        return 0; /* in-memory local handle */
    }
    if (rc < 0) {
        seterr(err, err_size, "cmtctl: local handle directory path too long");
        return -1;
    }
    return cmtctl_snapshot_dir(cmt, dir, err, err_size);
}

static int cmtctl_restore_local(IbmiJob *job, IbmiCmtCtl *cmt,
                                char *err, size_t err_size)
{
    size_t i;

    if (cmt == NULL || cmt->snapshots == NULL || cmt->snapshot_count == 0u) {
        return 0;
    }
    for (i = 0u; i < IBMI_CMT_MAX_SNAPSHOTS; i++) {
        if (cmt->snapshots[i].in_use) {
            if (cmt_restore_dir_files(&cmt->snapshots[i], err, err_size) != 0) {
                return -1;
            }
        }
    }
    return cmt_reload_affected_handles(job, cmt, err, err_size);
}

static void cmtctl_unlock_pg_open_files(IbmiJob *job, const IbmiCmtCtl *cmt)
{
    size_t i;
    if (job == NULL || cmt == NULL) {
        return;
    }
    for (i = 0u; i < job->open_file_count; i++) {
        if (job->open_files[i] == NULL) {
            continue;
        }
        if (cmt->scope == IBMI_CMT_SCOPE_ACTGRP
                && job->open_file_actgrp_ids[i] != job->current_actgrp_id) {
            continue;
        }
        if (job->open_files[i]->kind == IBMI_BACKEND_POSTGRES) {
            (void)ibmi_store_h_unlock(job->open_files[i]);
        }
    }
}

static int cmtctl_end_internal(IbmiJob *job, IbmiCmtCtl *cmt,
                               char *err, size_t err_size)
{
    int rc = 0;

    if (cmt == NULL || !cmt->active) {
        return 0;
    }
    if (cmt->pg_tx_active && job != NULL && job->pg != NULL) {
        if (ibmi_pg_exec_simple(job->pg, "ROLLBACK", err, err_size) != 0) {
            rc = -1;
        }
        cmt->pg_tx_active = 0;
        cmtctl_unlock_pg_open_files(job, cmt);
    }
    if (cmt->snapshots != NULL && cmt->snapshot_count > 0u) {
        if (cmtctl_restore_local(job, cmt, err, err_size) != 0) {
            rc = -1;
        }
    }
    cmtctl_free_snapshots(cmt);
    memset(cmt, 0, sizeof(*cmt));
    return rc;
}

int ibmi_job_cmtctl_active(const IbmiJob *job)
{
    return find_active_cmtctl_const(job) != NULL ? 1 : 0;
}

int ibmi_job_cmtctl_snapshot_handle(IbmiJob *job, const IbmiStoreHandle *h,
                                    char *err, size_t err_size)
{
    IbmiCmtCtl *cmt;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL || h == NULL) {
        seterr(err, err_size, "cmtctl: invalid arguments to snapshot_handle");
        return -1;
    }
    cmt = find_active_cmtctl(job);
    if (cmt == NULL || cmt->pg_tx_active) {
        return 0;
    }
    return cmtctl_snapshot_handle_into(cmt, h, err, err_size);
}

int ibmi_job_strcmtctl(IbmiJob *job, IbmiCmtLckLvl lcklvl, IbmiCmtScope scope,
                       char *err, size_t err_size)
{
    IbmiCmtCtl *cmt = NULL;
    size_t i;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "cmtctl: NULL job context");
        return -1;
    }
    if (lcklvl < IBMI_CMT_LCKLVL_NONE || lcklvl > IBMI_CMT_LCKLVL_RR) {
        seterr(err, err_size, "cmtctl: invalid lock level");
        return -1;
    }
    if (scope != IBMI_CMT_SCOPE_ACTGRP && scope != IBMI_CMT_SCOPE_JOB) {
        seterr(err, err_size, "cmtctl: invalid commitment scope");
        return -1;
    }

    if (scope == IBMI_CMT_SCOPE_ACTGRP) {
        IbmiActGrp *ag = find_actgrp_by_id(job, job->current_actgrp_id);
        if (ag == NULL) {
            seterr(err, err_size, "CPF8350: Current activation group unavailable");
            return -1;
        }
        cmt = &ag->cmtctl;
    } else {
        cmt = &job->job_cmtctl;
    }

    if (cmt->active) {
        seterr(err, err_size,
               "CPF8351: Commitment definition already active");
        return -1;
    }

    if (job->storage_backend == IBMI_BACKEND_POSTGRES && job->pg != NULL) {
        char sql[128];
        if (cmt_any_pg_tx_active(job)) {
            seterr(err, err_size,
                   "CPF8351: PostgreSQL commitment transaction already active");
            return -1;
        }
        snprintf(sql, sizeof(sql), "BEGIN ISOLATION LEVEL %s",
                 ibmi_cmt_pg_isolation(lcklvl));
        if (ibmi_pg_exec_simple(job->pg, sql, err, err_size) != 0) {
            return -1;
        }
        memset(cmt, 0, sizeof(*cmt));
        cmt->active = 1;
        cmt->lcklvl = lcklvl;
        cmt->scope = scope;
        cmt->pg_tx_active = 1;
        return 0;
    }

    memset(cmt, 0, sizeof(*cmt));
    cmt->active = 1;
    cmt->lcklvl = lcklvl;
    cmt->scope = scope;
    cmt->pg_tx_active = 0;

    for (i = 0u; i < job->open_file_count; i++) {
        if (scope == IBMI_CMT_SCOPE_ACTGRP
                && job->open_file_actgrp_ids[i] != job->current_actgrp_id) {
            continue;
        }
        if (ibmi_store_h_local_flush(job->open_files[i], err, err_size) != 0
                || cmtctl_snapshot_handle_into(cmt, job->open_files[i],
                                               err, err_size) != 0) {
            cmtctl_free_snapshots(cmt);
            memset(cmt, 0, sizeof(*cmt));
            return -1;
        }
    }
    return 0;
}

int ibmi_job_endcmtctl(IbmiJob *job, char *err, size_t err_size)
{
    IbmiCmtCtl *cmt;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "cmtctl: NULL job context");
        return -1;
    }
    cmt = find_active_cmtctl(job);
    if (cmt == NULL) {
        seterr(err, err_size, "CPF8350: Commitment definition not found");
        return -1;
    }
    return cmtctl_end_internal(job, cmt, err, err_size);
}

int ibmi_job_commit(IbmiJob *job, char *err, size_t err_size)
{
    IbmiCmtCtl *cmt;
    size_t i;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "cmtctl: NULL job context");
        return -1;
    }
    cmt = find_active_cmtctl(job);
    if (cmt == NULL) {
        seterr(err, err_size, "CPF8350: Commitment definition not found");
        return -1;
    }

    if (cmt->pg_tx_active && job->pg != NULL) {
        char sql[128];
        if (ibmi_pg_exec_simple(job->pg, "COMMIT", err, err_size) != 0) {
            return -1;
        }
        cmtctl_unlock_pg_open_files(job, cmt);
        snprintf(sql, sizeof(sql), "BEGIN ISOLATION LEVEL %s",
                 ibmi_cmt_pg_isolation(cmt->lcklvl));
        if (ibmi_pg_exec_simple(job->pg, sql, err, err_size) != 0) {
            cmt->pg_tx_active = 0;
            return -1;
        }
        cmt->commit_count++;
        return 0;
    }

    /* Flush all buffered local handles in scope BEFORE refreshing disk snapshots
     * so committed mutations become durable and part of the new commit point. */
    for (i = 0u; i < job->open_file_count; i++) {
        if (cmt->scope == IBMI_CMT_SCOPE_ACTGRP
                && job->open_file_actgrp_ids[i] != job->current_actgrp_id) {
            continue;
        }
        if (ibmi_store_h_local_flush(job->open_files[i], err, err_size) != 0) {
            return -1;
        }
    }
    if (cmt->snapshots != NULL) {
        for (i = 0u; i < IBMI_CMT_MAX_SNAPSHOTS; i++) {
            if (cmt->snapshots[i].in_use) {
                char dir_copy[512];
                snprintf(dir_copy, sizeof(dir_copy), "%s",
                         cmt->snapshots[i].dir_path);
                if (cmt_capture_dir_files(dir_copy, &cmt->snapshots[i],
                                          err, err_size) != 0) {
                    return -1;
                }
            }
        }
    }
    for (i = 0u; i < job->open_file_count; i++) {
        if (cmt->scope == IBMI_CMT_SCOPE_ACTGRP
                && job->open_file_actgrp_ids[i] != job->current_actgrp_id) {
            continue;
        }
        if (cmtctl_snapshot_handle_into(cmt, job->open_files[i],
                                        err, err_size) != 0) {
            return -1;
        }
    }
    cmt->commit_count++;
    return 0;
}

int ibmi_job_rolbk(IbmiJob *job, char *err, size_t err_size)
{
    IbmiCmtCtl *cmt;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL) {
        seterr(err, err_size, "cmtctl: NULL job context");
        return -1;
    }
    cmt = find_active_cmtctl(job);
    if (cmt == NULL) {
        seterr(err, err_size, "CPF8350: Commitment definition not found");
        return -1;
    }

    if (cmt->pg_tx_active && job->pg != NULL) {
        char sql[128];
        if (ibmi_pg_exec_simple(job->pg, "ROLLBACK", err, err_size) != 0) {
            return -1;
        }
        cmtctl_unlock_pg_open_files(job, cmt);
        snprintf(sql, sizeof(sql), "BEGIN ISOLATION LEVEL %s",
                 ibmi_cmt_pg_isolation(cmt->lcklvl));
        if (ibmi_pg_exec_simple(job->pg, sql, err, err_size) != 0) {
            cmt->pg_tx_active = 0;
            return -1;
        }
        cmt->rollback_count++;
        return 0;
    }

    if (cmtctl_restore_local(job, cmt, err, err_size) != 0) {
        return -1;
    }
    cmt->rollback_count++;
    return 0;
}

extern char **environ;

static int safe_spawn_is_secret_env(const char *entry)
{
    if (entry == NULL) {
        return 1;
    }
    return strncmp(entry, "IBMI_PG_CONNINFO=", 17u) == 0
        || strncmp(entry, "IBMI_PG_ADMIN_CONNINFO=", 23u) == 0
        || strncmp(entry, "IBMI_API_TOKEN=", 15u) == 0
        || strncmp(entry, "PGPASSWORD=", 11u) == 0
        || strncmp(entry, "PGPASSFILE=", 11u) == 0
        || strncmp(entry, "PGSSLKEY=", 9u) == 0
        || strncmp(entry, "PGSERVICEFILE=", 14u) == 0
        || strncmp(entry, "DATABASE_URL=", 13u) == 0
        || strncmp(entry, "MAKEFLAGS=", 10u) == 0
        || strncmp(entry, "MFLAGS=", 7u) == 0
        || strncmp(entry, "GNUMAKEFLAGS=", 13u) == 0
        || strstr(entry, "IBMI_PG_CONNINFO=") != NULL
        || strstr(entry, "IBMI_PG_ADMIN_CONNINFO=") != NULL
        || strstr(entry, "IBMI_API_TOKEN=") != NULL
        || strstr(entry, "PGPASSWORD=") != NULL
        || strstr(entry, "PGPASSFILE=") != NULL
        || strstr(entry, "PGSSLKEY=") != NULL
        || strstr(entry, "PGSERVICEFILE=") != NULL
        || strstr(entry, "DATABASE_URL=") != NULL;
}

static int safe_spawn_resolve_cmd(const char *cmd, char *out, size_t cap)
{
    const char *path_env;
    const char *p;
    if (cmd == NULL || cmd[0] == '\0' || out == NULL || cap == 0u) {
        return -1;
    }
    if (strchr(cmd, '/') != NULL) {
        if (strlen(cmd) >= cap) {
            return -1;
        }
        snprintf(out, cap, "%s", cmd);
        return 0;
    }
    path_env = getenv("PATH");
    if (path_env == NULL || path_env[0] == '\0') {
        path_env = "/usr/local/bin:/usr/bin:/bin";
    }
    p = path_env;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t dlen = (colon != NULL) ? (size_t)(colon - p) : strlen(p);
        char cand[4096];
        int n;
        if (dlen == 0u) {
            n = snprintf(cand, sizeof(cand), "./%s", cmd);
        } else {
            n = snprintf(cand, sizeof(cand), "%.*s/%s", (int)dlen, p, cmd);
        }
        if (n > 0 && (size_t)n < sizeof(cand)) {
            struct stat st;
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode) && access(cand, X_OK) == 0) {
                if ((size_t)n >= cap) {
                    return -1;
                }
                memcpy(out, cand, (size_t)n + 1u);
                return 0;
            }
        }
        if (colon == NULL) {
            break;
        }
        p = colon + 1;
    }
    /* Fallback to raw cmd so execve fails cleanly with ENOENT */
    if (strlen(cmd) >= cap) {
        return -1;
    }
    snprintf(out, cap, "%s", cmd);
    return 0;
}

int ibmi_safe_spawn_prepare(const char *cmd, IbmiSafeSpawn *out)
{
    size_t count = 0u, idx = 0u;
    long max_fd;

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (safe_spawn_resolve_cmd(cmd, out->exe_path, sizeof(out->exe_path)) != 0) {
        return -1;
    }
    if (environ != NULL) {
        while (environ[count] != NULL) {
            count++;
        }
    }
    out->envp = (char **)calloc(count + 1u, sizeof(char *));
    if (out->envp == NULL) {
        return -1;
    }
    if (environ != NULL) {
        size_t i;
        for (i = 0u; i < count; i++) {
            if (safe_spawn_is_secret_env(environ[i])) {
                continue;
            }
            out->envp[idx] = strdup(environ[i]);
            if (out->envp[idx] == NULL) {
                ibmi_safe_spawn_free(out);
                return -1;
            }
            idx++;
        }
    }
    out->envp[idx] = NULL;
    max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 256) max_fd = 1024;
    if (max_fd > 65536) max_fd = 65536;
    out->max_fd = (int)max_fd;
    return 0;
}

void ibmi_safe_spawn_free(IbmiSafeSpawn *s)
{
    if (s == NULL) {
        return;
    }
    if (s->envp != NULL) {
        size_t i;
        for (i = 0u; s->envp[i] != NULL; i++) {
            free(s->envp[i]);
        }
        free(s->envp);
        s->envp = NULL;
    }
    s->exe_path[0] = '\0';
}

void ibmi_safe_spawn_close_fds_from(int min_fd, int fallback_max_fd)
{
    int fd;
    if (min_fd < 0) {
        min_fd = 0;
    }
#if defined(__linux__) && defined(__GLIBC__) \
    && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
    if (close_range((unsigned int)min_fd, ~0u, 0u) == 0) {
        return;
    }
#endif
    if (fallback_max_fd < min_fd) {
        fallback_max_fd = 4096;
    }
    for (fd = min_fd; fd < fallback_max_fd; fd++) {
        (void)close(fd);
    }
}
