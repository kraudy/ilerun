/* Step 21 Verification Suite — Live PostgreSQL CI + Multi-Job Concurrent
 * PostgreSQL Record Locking, Savepoint Non-Poisoning & Semantics Parity:
 *
 * Mode A (always runs, deterministic multi-session mutex-protected mock PG):
 *   1. Same-mode COMMIT(*NONE): Job A CHAIN locks row -> Job B CHAIN(E) gets
 *      %ERROR='1' & %STATUS=1218 (IBMI_STORE_LOCKED) -> Job B CHAIN(N) reads
 *      unlocked -> Job A UNLOCK -> Job B CHAIN(E)+UPDATE succeeds.
 *   2. Same-mode STRCMTCTL (FOR UPDATE NOWAIT + SAVEPOINT non-poisoning):
 *      Job A locks row 1 in tx -> Job B in tx inserts row B1, hits 55P03 (1218)
 *      on row 1 via CHAIN(E), stays NON-ABORTED (!25P02!), falls back to
 *      CHAIN(N), and COMMITs B1 cleanly.
 *   3. READE locking inside STRCMTCTL (Bug #1 fix): Job A SETLL+READE locks
 *      key group 'G1' inside tx -> Job B SETLL+READE(E) gets IBMI_STORE_LOCKED.
 *   4. Cross-mode lock parity COMMIT(*NONE) <-> STRCMTCTL (Bug #2 fix):
 *      - Direction A->B: Job A (!in_tx) advisory-locks row 1 -> Job B (in_tx)
 *        CHAIN(E) hits pg_try_advisory_xact_lock conflict, rolls back its
 *        savepoint (no dangling row lock, !25P02), returns IBMI_STORE_LOCKED.
 *      - Direction B->A: Job B (in_tx) locks row 2 (FOR UPDATE NOWAIT + xact
 *        advisory lock) -> Job A (!in_tx) CHAIN(E) gets IBMI_STORE_LOCKED ->
 *        after Job B COMMITs, Job A CHAIN(E) succeeds!
 *   5. 8-thread IbmiPgPool + concurrent RLA lock/rollback stress test (TSan).
 *
 * Mode B (runs live against real PostgreSQL 18 when --pg-conninfo is passed):
 *   6. Live PG 18: ebcdic37 ICU collation parity (CHAR + VARCHAR RLA==SQL),
 *      RRN preservation across DELETE, two-session COMMIT(*NONE) & STRCMTCTL
 *      lock conflicts + !25P02 recovery, READE locking inside STRCMTCTL,
 *      cross-mode COMMIT(*NONE) <-> STRCMTCTL lock parity in BOTH directions,
 *      interleaved RLA + EXEC SQL + DROP TABLE + SET SCHEMA, and live
 *      IbmiPgPool reset_session (CLOSE ALL + pg_advisory_unlock_all + rollback).
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* libpq ExecStatusType constants matching ibmi_store_ops.c */
enum {
    M21_RES_COMMAND_OK  = 1,
    M21_RES_TUPLES_OK   = 2,
    M21_RES_FATAL_ERROR = 7
};

static int g_pass = 0;
static int g_fail = 0;
static char g_ibmic[PATH_MAX] = "build/ibmic";
static char g_inc_dir[PATH_MAX] = "include";
static char g_cc[256] = "cc";
static char g_pg_conninfo[1024] = "";

static void check_impl(int cond, int line, const char *fmt, ...)
{
    va_list ap;
    if (cond) {
        g_pass++;
        return;
    }
    g_fail++;
    fprintf(stderr, "FAIL [step21_test.c:%d]: ", line);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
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

static void rm_rf(const char *path)
{
    pid_t pid = fork();
    if (pid == 0) {
        execlp("rm", "rm", "-rf", path, (char *)NULL);
        _exit(127);
    }
    if (pid > 0) {
        int st = 0;
        (void)waitpid(pid, &st, 0);
    }
}

static void ascii_to_ebcdic_pad(const char *src, uint8_t *dst, size_t len)
{
    static const uint8_t map[128] = {
        [' '] = 0x40, ['-'] = 0x60, ['.'] = 0x4B, ['_'] = 0x6D,
        ['0'] = 0xF0, ['1'] = 0xF1, ['2'] = 0xF2, ['3'] = 0xF3, ['4'] = 0xF4,
        ['5'] = 0xF5, ['6'] = 0xF6, ['7'] = 0xF7, ['8'] = 0xF8, ['9'] = 0xF9,
        ['A'] = 0xC1, ['B'] = 0xC2, ['C'] = 0xC3, ['D'] = 0xC4, ['E'] = 0xC5,
        ['F'] = 0xC6, ['G'] = 0xC7, ['H'] = 0xC8, ['I'] = 0xC9,
        ['J'] = 0xD1, ['K'] = 0xD2, ['L'] = 0xD3, ['M'] = 0xD4, ['N'] = 0xD5,
        ['O'] = 0xD6, ['P'] = 0xD7, ['Q'] = 0xD8, ['R'] = 0xD9,
        ['S'] = 0xE2, ['T'] = 0xE3, ['U'] = 0xE4, ['V'] = 0xE5, ['W'] = 0xE6,
        ['X'] = 0xE7, ['Y'] = 0xE8, ['Z'] = 0xE9,
        ['a'] = 0x81, ['b'] = 0x82, ['c'] = 0x83, ['d'] = 0x84, ['e'] = 0x85,
        ['f'] = 0x86, ['g'] = 0x87, ['h'] = 0x88, ['i'] = 0x89,
        ['j'] = 0x91, ['k'] = 0x92, ['l'] = 0x93, ['m'] = 0x94, ['n'] = 0x95,
        ['o'] = 0x96, ['p'] = 0x97, ['q'] = 0x98, ['r'] = 0x99,
        ['s'] = 0xA2, ['t'] = 0xA3, ['u'] = 0xA4, ['v'] = 0xA5, ['w'] = 0xA6,
        ['x'] = 0xA7, ['y'] = 0xA8, ['z'] = 0xA9
    };
    size_t i, sl = strlen(src);
    memset(dst, 0x40u, len);
    for (i = 0u; i < sl && i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 128u && map[c] != 0u) ? map[c] : 0x40u;
    }
}

static void ebcdic_to_ascii_trim(const uint8_t *src, size_t len, char *dst)
{
    size_t i, n = len;
    while (n > 0u && src[n - 1u] == 0x40u) n--;
    for (i = 0u; i < n; i++) {
        uint8_t b = src[i];
        if (b >= 0xF0u && b <= 0xF9u) dst[i] = (char)('0' + (b - 0xF0u));
        else if (b >= 0xC1u && b <= 0xC9u) dst[i] = (char)('A' + (b - 0xC1u));
        else if (b >= 0xD1u && b <= 0xD9u) dst[i] = (char)('J' + (b - 0xD1u));
        else if (b >= 0xE2u && b <= 0xE9u) dst[i] = (char)('S' + (b - 0xE2u));
        else if (b >= 0x81u && b <= 0x89u) dst[i] = (char)('a' + (b - 0x81u));
        else if (b >= 0x91u && b <= 0x99u) dst[i] = (char)('j' + (b - 0x91u));
        else if (b >= 0xA2u && b <= 0xA9u) dst[i] = (char)('s' + (b - 0xA2u));
        else if (b == 0x60u) dst[i] = '-';
        else if (b == 0x6Du) dst[i] = '_';
        else if (b == 0x4Bu) dst[i] = '.';
        else if (b == 0x40u) dst[i] = ' ';
        else dst[i] = '?';
    }
    dst[n] = '\0';
}

/* ============================================================================
 * Multi-Session Concurrent Mock PostgreSQL Cluster (Mode A)
 * Models real PostgreSQL MVCC, row FOR UPDATE NOWAIT locks (55P03), session &
 * xact advisory locks (shared namespace!), SAVEPOINT / ROLLBACK TO SAVEPOINT,
 * and 25P02 aborted-transaction poisoning.
 * ============================================================================ */
#define M21_MAX_ROWS 64
#define M21_MAX_ADV  64

typedef struct {
    int64_t rrn;
    char grp[16];
    char cid[16];
    char name[32];
    int deleted;
    int uncommitted_owner; /* >0 if inserted in uncommitted tx of session_id */
    int row_lock_owner;    /* >0 if FOR UPDATE locked by session_id */
    int row_lock_sp_depth; /* savepoint depth at which row lock was acquired */
} M21Row;

typedef struct {
    int64_t key;
    int owner;             /* session_id (>0) */
    int is_xact;           /* 1 = pg_try_advisory_xact_lock, 0 = session lock */
    int sp_depth;          /* savepoint depth at which xact lock was acquired */
} M21AdvLock;

typedef struct {
    pthread_mutex_t mu;
    char layout_json[4096];
    M21Row rows[M21_MAX_ROWS];
    size_t row_count;
    int64_t next_rrn;
    M21AdvLock adv[M21_MAX_ADV];
    size_t adv_count;
    int total_for_update;
    int total_savepoints;
    int total_sp_rollbacks;
    int total_sp_releases;
    int total_xact_adv;
    int total_sess_adv;
} M21Cluster;

typedef struct {
    M21Cluster *cl;
    int sid;
    int in_tx;
    int tx_aborted;
    int sp_depth;
} M21Session;

typedef struct {
    int status;
    char sqlstate[8];
    char errmsg[192];
    int nrows;
    int ncols;
    char cols[8][32];
    char vals[16][8][4096];
    char cmd_tuples[16];
} M21Res;

static M21Res *m21_res_ok(int status)
{
    M21Res *r = (M21Res *)calloc(1u, sizeof(*r));
    if (r != NULL) r->status = status;
    return r;
}

static M21Res *m21_res_err(const char *sqlstate, const char *msg)
{
    M21Res *r = (M21Res *)calloc(1u, sizeof(*r));
    if (r != NULL) {
        r->status = M21_RES_FATAL_ERROR;
        snprintf(r->sqlstate, sizeof(r->sqlstate), "%s", sqlstate);
        snprintf(r->errmsg, sizeof(r->errmsg), "%s", msg);
    }
    return r;
}

static void m21_release_xact_state_locked(M21Cluster *cl, int sid, int min_sp_depth, int rollback_inserts)
{
    size_t i, dst;
    for (i = 0u; i < cl->row_count; i++) {
        if (cl->rows[i].row_lock_owner == sid && cl->rows[i].row_lock_sp_depth >= min_sp_depth) {
            cl->rows[i].row_lock_owner = 0;
            cl->rows[i].row_lock_sp_depth = 0;
        }
        if (rollback_inserts && cl->rows[i].uncommitted_owner == sid) {
            cl->rows[i].deleted = 1;
            cl->rows[i].uncommitted_owner = 0;
        } else if (!rollback_inserts && min_sp_depth == 0 && cl->rows[i].uncommitted_owner == sid) {
            cl->rows[i].uncommitted_owner = 0;
        }
    }
    dst = 0u;
    for (i = 0u; i < cl->adv_count; i++) {
        if (cl->adv[i].owner == sid && cl->adv[i].is_xact && cl->adv[i].sp_depth >= min_sp_depth) {
            continue;
        }
        cl->adv[dst++] = cl->adv[i];
    }
    cl->adv_count = dst;
}

static void m21_release_sess_adv_locked(M21Cluster *cl, int sid, int all_keys, int64_t key)
{
    size_t i, dst = 0u;
    for (i = 0u; i < cl->adv_count; i++) {
        if (cl->adv[i].owner == sid && !cl->adv[i].is_xact
                && (all_keys || cl->adv[i].key == key)) {
            continue;
        }
        cl->adv[dst++] = cl->adv[i];
    }
    cl->adv_count = dst;
}

static int m21_try_adv_lock_locked(M21Cluster *cl, int sid, int64_t key, int is_xact, int sp_depth)
{
    size_t i;
    for (i = 0u; i < cl->adv_count; i++) {
        if (cl->adv[i].key == key) {
            if (cl->adv[i].owner != sid) {
                return 0; /* Contended by another session! */
            }
            return 1; /* Re-entrant by same session */
        }
    }
    if (cl->adv_count >= M21_MAX_ADV) return 0;
    cl->adv[cl->adv_count].key = key;
    cl->adv[cl->adv_count].owner = sid;
    cl->adv[cl->adv_count].is_xact = is_xact;
    cl->adv[cl->adv_count].sp_depth = sp_depth;
    cl->adv_count++;
    return 1;
}

static void *m21_exec_impl(void *vctx, const char *sql, int n_params,
                           const char *const *pvals)
{
    M21Session *s = (M21Session *)vctx;
    M21Cluster *cl = s->cl;
    M21Res *res = NULL;

    (void)pthread_mutex_lock(&cl->mu);

    if (strncmp(sql, "BEGIN", 5u) == 0) {
        s->in_tx = 1;
        s->tx_aborted = 0;
        s->sp_depth = 0;
        res = m21_res_ok(M21_RES_COMMAND_OK);
        goto done;
    }
    if (strncmp(sql, "ROLLBACK TO SAVEPOINT", 21u) == 0) {
        if (s->sp_depth > 0) {
            m21_release_xact_state_locked(cl, s->sid, s->sp_depth, 0);
        }
        s->tx_aborted = 0;
        cl->total_sp_rollbacks++;
        res = m21_res_ok(M21_RES_COMMAND_OK);
        goto done;
    }
    if (strncmp(sql, "RELEASE SAVEPOINT", 17u) == 0) {
        if (s->tx_aborted) {
            res = m21_res_err("25P02", "current transaction is aborted");
            goto done;
        }
        if (s->sp_depth > 0) s->sp_depth--;
        cl->total_sp_releases++;
        res = m21_res_ok(M21_RES_COMMAND_OK);
        goto done;
    }
    if (strncmp(sql, "SAVEPOINT ", 10u) == 0) {
        if (s->tx_aborted) {
            res = m21_res_err("25P02", "current transaction is aborted");
            goto done;
        }
        s->sp_depth++;
        cl->total_savepoints++;
        res = m21_res_ok(M21_RES_COMMAND_OK);
        goto done;
    }
    if (strncmp(sql, "COMMIT", 6u) == 0) {
        int was_aborted = s->tx_aborted;
        m21_release_xact_state_locked(cl, s->sid, 0, was_aborted ? 1 : 0);
        s->in_tx = 0;
        s->tx_aborted = 0;
        s->sp_depth = 0;
        res = m21_res_ok(M21_RES_COMMAND_OK);
        goto done;
    }
    if (strncmp(sql, "ROLLBACK", 8u) == 0) {
        m21_release_xact_state_locked(cl, s->sid, 0, 1);
        s->in_tx = 0;
        s->tx_aborted = 0;
        s->sp_depth = 0;
        res = m21_res_ok(M21_RES_COMMAND_OK);
        goto done;
    }
    if (strncmp(sql, "CLOSE ALL", 9u) == 0) {
        res = m21_res_ok(M21_RES_COMMAND_OK);
        goto done;
    }
    if (strstr(sql, "pg_advisory_unlock_all") != NULL) {
        m21_release_sess_adv_locked(cl, s->sid, 1, 0);
        res = m21_res_ok(M21_RES_TUPLES_OK);
        goto done;
    }

    if (s->tx_aborted) {
        res = m21_res_err("25P02", "current transaction is aborted, commands ignored until end of transaction block");
        goto done;
    }

    if (strstr(sql, "pg_try_advisory_xact_lock") != NULL) {
        int64_t k = (n_params >= 1 && pvals != NULL) ? strtoll(pvals[0], NULL, 10) : 0;
        int got = m21_try_adv_lock_locked(cl, s->sid, k, 1, s->sp_depth);
        cl->total_xact_adv++;
        res = m21_res_ok(M21_RES_TUPLES_OK);
        res->nrows = 1; res->ncols = 1;
        snprintf(res->vals[0][0], sizeof(res->vals[0][0]), "%s", got ? "t" : "f");
        goto done;
    }
    if (strstr(sql, "pg_try_advisory_lock") != NULL) {
        int64_t k = (n_params >= 1 && pvals != NULL) ? strtoll(pvals[0], NULL, 10) : 0;
        int got = m21_try_adv_lock_locked(cl, s->sid, k, 0, 0);
        cl->total_sess_adv++;
        res = m21_res_ok(M21_RES_TUPLES_OK);
        res->nrows = 1; res->ncols = 1;
        snprintf(res->vals[0][0], sizeof(res->vals[0][0]), "%s", got ? "t" : "f");
        goto done;
    }
    if (strstr(sql, "pg_advisory_unlock(") != NULL) {
        int64_t k = (n_params >= 1 && pvals != NULL) ? strtoll(pvals[0], NULL, 10) : 0;
        m21_release_sess_adv_locked(cl, s->sid, 0, k);
        res = m21_res_ok(M21_RES_TUPLES_OK);
        res->nrows = 1; res->ncols = 1;
        snprintf(res->vals[0][0], sizeof(res->vals[0][0]), "t");
        goto done;
    }
    if (strstr(sql, "_ibmi_meta") != NULL) {
        res = m21_res_ok(M21_RES_TUPLES_OK);
        res->nrows = 1; res->ncols = 1;
        snprintf(res->vals[0][0], sizeof(res->vals[0][0]), "%s", cl->layout_json);
        goto done;
    }
    if (strstr(sql, "pg_collation") != NULL) {
        res = m21_res_ok(M21_RES_TUPLES_OK);
        res->nrows = 0; res->ncols = 1;
        goto done;
    }
    if (strncmp(sql, "INSERT INTO", 11u) == 0 && n_params >= 3 && pvals != NULL) {
        size_t di;
        for (di = 0u; di < cl->row_count; di++) {
            const M21Row *er = &cl->rows[di];
            if (er->deleted) continue;
            if (er->uncommitted_owner != 0 && er->uncommitted_owner != s->sid) continue;
            if (strcmp(er->grp, pvals[0]) == 0 && strcmp(er->cid, pvals[1]) == 0) {
                if (s->in_tx) s->tx_aborted = 1;
                res = m21_res_err("23505", "duplicate key value violates unique constraint");
                goto done;
            }
        }
        if (cl->row_count >= M21_MAX_ROWS) {
            res = m21_res_err("53100", "mock table full");
            goto done;
        }
        {
            M21Row *rw = &cl->rows[cl->row_count++];
            memset(rw, 0, sizeof(*rw));
            rw->rrn = cl->next_rrn++;
            snprintf(rw->grp, sizeof(rw->grp), "%s", pvals[0]);
            snprintf(rw->cid, sizeof(rw->cid), "%s", pvals[1]);
            snprintf(rw->name, sizeof(rw->name), "%s", pvals[2]);
            rw->uncommitted_owner = s->in_tx ? s->sid : 0;
            res = m21_res_ok(M21_RES_TUPLES_OK);
            res->nrows = 1; res->ncols = 1;
            snprintf(res->vals[0][0], sizeof(res->vals[0][0]), "%" PRId64, rw->rrn);
            snprintf(res->cmd_tuples, sizeof(res->cmd_tuples), "1");
        }
        goto done;
    }
    if (strncmp(sql, "UPDATE ", 7u) == 0 && n_params >= 4 && pvals != NULL) {
        int64_t rrn = strtoll(pvals[3], NULL, 10);
        size_t i;
        for (i = 0u; i < cl->row_count; i++) {
            if (!cl->rows[i].deleted && cl->rows[i].rrn == rrn) {
                if (cl->rows[i].row_lock_owner != 0 && cl->rows[i].row_lock_owner != s->sid) {
                    if (s->in_tx) s->tx_aborted = 1;
                    res = m21_res_err("55P03", "could not obtain lock on row in relation");
                    goto done;
                }
                snprintf(cl->rows[i].grp, sizeof(cl->rows[i].grp), "%s", pvals[0]);
                snprintf(cl->rows[i].cid, sizeof(cl->rows[i].cid), "%s", pvals[1]);
                snprintf(cl->rows[i].name, sizeof(cl->rows[i].name), "%s", pvals[2]);
                break;
            }
        }
        res = m21_res_ok(M21_RES_COMMAND_OK);
        snprintf(res->cmd_tuples, sizeof(res->cmd_tuples), "1");
        goto done;
    }
    if (strncmp(sql, "SELECT ", 7u) == 0) {
        int for_upd = (strstr(sql, "FOR UPDATE NOWAIT") != NULL);
        size_t i;
        if (for_upd) cl->total_for_update++;
        res = m21_res_ok(M21_RES_TUPLES_OK);
        res->ncols = 4;
        for (i = 0u; i < cl->row_count && res->nrows < 16; i++) {
            M21Row *rw = &cl->rows[i];
            int match = 1;
            if (rw->deleted) continue;
            if (rw->uncommitted_owner != 0 && rw->uncommitted_owner != s->sid) continue;
            /* Match key filter(s): sequential READ (3 params), CHAIN (2 params), READE (bound+eq), or rrn */
            if (strstr(sql, "\"grp\"") != NULL && strstr(sql, "\"cid\"") != NULL
                    && strstr(sql, " > ") != NULL && n_params == 3 && pvals != NULL) {
                /* Sequential READ after cursor (grp=$1, cid=$2, rrn=$3) */
                int cg = strcmp(rw->grp, pvals[0]);
                int cc = strcmp(rw->cid, pvals[1]);
                int64_t crrn = strtoll(pvals[2], NULL, 10);
                if (cg < 0 || (cg == 0 && cc < 0)
                        || (cg == 0 && cc == 0 && rw->rrn <= crrn)) {
                    match = 0;
                }
            } else if (strstr(sql, "\"grp\"") != NULL && strstr(sql, "\"cid\"") != NULL
                    && strstr(sql, " = $") != NULL && n_params >= 2 && pvals != NULL) {
                /* Either CHAIN (grp=$1, cid=$2) or READE with bound+eq */
                if (strstr(sql, ">=") != NULL) {
                    /* SETLL+READE: pvals[0]=bound_grp, pvals[n-1]=eq_grp */
                    if (strcmp(rw->grp, pvals[n_params - 1]) != 0) match = 0;
                } else if (strstr(sql, ">") != NULL && n_params >= 4) {
                    /* Subsequent READE after cursor row */
                    if (strcmp(rw->grp, pvals[n_params - 1]) != 0 || rw->rrn <= strtoll(pvals[2], NULL, 10)) {
                        match = 0;
                    }
                } else {
                    if (strcmp(rw->grp, pvals[0]) != 0 || strcmp(rw->cid, pvals[1]) != 0) match = 0;
                }
            } else if (strstr(sql, "\"grp\"") != NULL && n_params >= 1 && pvals != NULL) {
                if (strcmp(rw->grp, pvals[n_params - 1]) != 0) match = 0;
            } else if (strstr(sql, "rrn = $1") != NULL && n_params >= 1 && pvals != NULL) {
                if (rw->rrn != strtoll(pvals[0], NULL, 10)) match = 0;
            }
            if (!match) continue;
            if (for_upd) {
                if (rw->row_lock_owner != 0 && rw->row_lock_owner != s->sid) {
                    free(res);
                    if (s->in_tx) s->tx_aborted = 1;
                    res = m21_res_err("55P03", "could not obtain lock on row in relation \"cust21\"");
                    goto done;
                }
                rw->row_lock_owner = s->sid;
                rw->row_lock_sp_depth = s->sp_depth;
            }
            snprintf(res->vals[res->nrows][0], sizeof(res->vals[0][0]), "%" PRId64, rw->rrn);
            snprintf(res->vals[res->nrows][1], sizeof(res->vals[0][1]), "%s", rw->grp);
            snprintf(res->vals[res->nrows][2], sizeof(res->vals[0][2]), "%s", rw->cid);
            snprintf(res->vals[res->nrows][3], sizeof(res->vals[0][3]), "%s", rw->name);
            res->nrows++;
            if (strstr(sql, "LIMIT 1") != NULL) break;
        }
        goto done;
    }

    res = m21_res_ok(M21_RES_COMMAND_OK);

done:
    (void)pthread_mutex_unlock(&cl->mu);
    return res;
}

static void *m21_exec(void *u, const char *q) { return m21_exec_impl(u, q, 0, NULL); }
static void *m21_exec_params(void *u, const char *q, int n, const char *const *p)
{
    return m21_exec_impl(u, q, n, p);
}
static int m21_status(void *u, const void *r) { (void)u; return ((const M21Res *)r)->status; }
static const char *m21_errmsg(void *u, const void *r) { (void)u; return ((const M21Res *)r)->errmsg; }
static const char *m21_errfield(void *u, const void *r, int fc)
{
    (void)u;
    if (fc == 'C') return ((const M21Res *)r)->sqlstate;
    return "";
}
static int m21_ntuples(void *u, const void *r) { (void)u; return ((const M21Res *)r)->nrows; }
static int m21_nfields(void *u, const void *r) { (void)u; return ((const M21Res *)r)->ncols; }
static const char *m21_fname(void *u, const void *r, int c) { (void)u; return ((const M21Res *)r)->cols[c]; }
static const char *m21_getvalue(void *u, const void *r, int row, int c) { (void)u; return ((const M21Res *)r)->vals[row][c]; }
static int m21_getisnull(void *u, const void *r, int row, int c) { (void)u; (void)r; (void)row; (void)c; return 0; }
static const char *m21_cmdtuples(void *u, const void *r) { (void)u; return ((const M21Res *)r)->cmd_tuples; }
static void m21_clear(void *u, void *r) { (void)u; free(r); }

static const IbmiPgMockOps g_m21_ops = {
    .exec = m21_exec,
    .exec_params = m21_exec_params,
    .result_status = m21_status,
    .result_error_message = m21_errmsg,
    .result_error_field = m21_errfield,
    .ntuples = m21_ntuples,
    .nfields = m21_nfields,
    .fname = m21_fname,
    .getvalue = m21_getvalue,
    .getisnull = m21_getisnull,
    .cmd_tuples = m21_cmdtuples,
    .clear = m21_clear
};

static void make_cust21_layout(IbmiStoreLayout *ly)
{
    memset(ly, 0, sizeof(*ly));
    snprintf(ly->name, sizeof(ly->name), "CUST21");
    snprintf(ly->format, sizeof(ly->format), "RCUST21");
    ly->record_length = 24u;
    ly->field_count = 3u;
    /* GRP 4A @ 0, CID 4A @ 4, NAME 16A @ 8 */
    snprintf(ly->fields[0].name, sizeof(ly->fields[0].name), "GRP");
    ly->fields[0].type = IBMI_FIELD_CHAR; ly->fields[0].offset = 0u; ly->fields[0].length = 4u;
    snprintf(ly->fields[1].name, sizeof(ly->fields[1].name), "CID");
    ly->fields[1].type = IBMI_FIELD_CHAR; ly->fields[1].offset = 4u; ly->fields[1].length = 4u;
    snprintf(ly->fields[2].name, sizeof(ly->fields[2].name), "NAME");
    ly->fields[2].type = IBMI_FIELD_CHAR; ly->fields[2].offset = 8u; ly->fields[2].length = 16u;
    ly->key_count = 2u;
    ly->keys[0].field_index = 0u; ly->keys[0].descending = 0;
    ly->keys[1].field_index = 1u; ly->keys[1].descending = 0;
}

static void init_m21_cluster(M21Cluster *cl, const IbmiStoreLayout *ly)
{
    memset(cl, 0, sizeof(*cl));
    (void)pthread_mutex_init(&cl->mu, NULL);
    (void)ibmi_pg_layout_to_json(ly, cl->layout_json, sizeof(cl->layout_json));
    cl->next_rrn = 4;
    cl->row_count = 3u;
    cl->rows[0] = (M21Row){ .rrn = 1, .grp = "G1", .cid = "C001", .name = "ALPHA" };
    cl->rows[1] = (M21Row){ .rrn = 2, .grp = "G1", .cid = "C002", .name = "BETA" };
    cl->rows[2] = (M21Row){ .rrn = 3, .grp = "G2", .cid = "C003", .name = "GAMMA" };
}

/* ============================================================================
 * Mode A Tests 1–4: Concurrent Multi-Session Lock & Savepoint Semantics
 * ============================================================================ */
static void test_mode_a_concurrent_locks_and_savepoints(void)
{
    IbmiStoreLayout ly;
    M21Cluster cl;
    M21Session sA, sB;
    IbmiPgClient *pgA = NULL, *pgB = NULL;
    IbmiStoreHandle *hA = NULL, *hB = NULL;
    uint8_t key1[8], key2[8], grp1[4], recA[24], recB[24];
    char name_out[32], err[256];

    make_cust21_layout(&ly);
    init_m21_cluster(&cl, &ly);
    memset(&sA, 0, sizeof(sA)); sA.cl = &cl; sA.sid = 1;
    memset(&sB, 0, sizeof(sB)); sB.cl = &cl; sB.sid = 2;
    CHECK(ibmi_pg_client_create_mock(&g_m21_ops, &sA, &pgA, err, sizeof(err)) == 0, "pgA mock");
    CHECK(ibmi_pg_client_create_mock(&g_m21_ops, &sB, &pgB, err, sizeof(err)) == 0, "pgB mock");
    CHECK(ibmi_store_open_pg_handle(pgA, "s21", "CUST21", IBMI_STORE_UPDATE, &hA, err, sizeof(err)) == IBMI_STORE_OK,
          "open hA: %s", err);
    CHECK(ibmi_store_open_pg_handle(pgB, "s21", "CUST21", IBMI_STORE_UPDATE, &hB, err, sizeof(err)) == IBMI_STORE_OK,
          "open hB: %s", err);

    ascii_to_ebcdic_pad("G1", key1, 4u); ascii_to_ebcdic_pad("C001", key1 + 4, 4u);
    ascii_to_ebcdic_pad("G1", key2, 4u); ascii_to_ebcdic_pad("C002", key2 + 4, 4u);
    ascii_to_ebcdic_pad("G1", grp1, 4u);

    /* 1. Same-mode COMMIT(*NONE): CHAIN lock -> LOCKED (sentinel preserved) -> CHAIN(N) ok -> UNLOCK -> CHAIN ok */
    CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "T1: Job A locks G1/C001 in COMMIT(*NONE)");
    {
        uint8_t sentinel[24];
        memset(sentinel, 0xABu, sizeof(sentinel));
        memset(recB, 0xABu, sizeof(recB));
        CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
              "T1: Job B CHAIN on locked G1/C001 MUST return IBMI_STORE_LOCKED");
        CHECK(memcmp(recB, sentinel, sizeof(recB)) == 0,
              "T1: caller recB buffer MUST remain untouched on IBMI_STORE_LOCKED");
    }
    CHECK(ibmi_store_h_set_no_lock(hB, 1) == IBMI_STORE_OK
          && ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "T1: Job B CHAIN(N) succeeds on row locked by Job A");
    ebcdic_to_ascii_trim(recB + 8, 16u, name_out);
    CHECK(strcmp(name_out, "ALPHA") == 0, "T1: CHAIN(N) read 'ALPHA' (got '%s')", name_out);
    CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "T1: Job A UNLOCK");
    CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "T1: Job B CHAIN succeeds after Job A UNLOCK");
    ascii_to_ebcdic_pad("ALPHA_B", recB + 8, 16u);
    CHECK(ibmi_store_h_update(hB, recB, sizeof(recB)) == IBMI_STORE_OK,
          "T1: Job B UPDATE succeeds & releases lock");
    CHECK(cl.adv_count == 0u, "T1: 0 advisory locks leaked after UPDATE (got %zu)", cl.adv_count);

    /* 2. Same-mode STRCMTCTL: FOR UPDATE NOWAIT + SAVEPOINT non-poisoning (!25P02) */
    CHECK(ibmi_store_h_begin_tx(hA) == IBMI_STORE_OK, "T2: Job A BEGIN");
    CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "T2: Job A locks G1/C001 inside STRCMTCTL");
    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "T2: Job B BEGIN");
    /* Job B inserts its own row B1 inside its transaction */
    ascii_to_ebcdic_pad("G9", recB, 4u);
    ascii_to_ebcdic_pad("B001", recB + 4, 4u);
    ascii_to_ebcdic_pad("JOB_B_ROW", recB + 8, 16u);
    CHECK(ibmi_store_h_write(hB, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "T2: Job B writes G9/B001 inside tx");
    /* Job B attempts locked CHAIN on Job A's locked row -> 55P03 -> SAVEPOINT rollback -> NO 25P02! */
    CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
          "T2: Job B CHAIN on Job A tx-locked row MUST return IBMI_STORE_LOCKED");
    CHECK(sB.tx_aborted == 0, "T2: Job B tx MUST NOT be poisoned (25P02) after 55P03");
    /* Job B falls back to CHAIN(N) AND commits G9/B001 cleanly! */
    CHECK(ibmi_store_h_set_no_lock(hB, 1) == IBMI_STORE_OK
          && ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "T2: Job B CHAIN(N) succeeds after SAVEPOINT recovery");
    CHECK(ibmi_store_h_commit_tx(hB) == IBMI_STORE_OK, "T2: Job B COMMIT succeeds");
    CHECK(ibmi_store_h_commit_tx(hA) == IBMI_STORE_OK, "T2: Job A COMMIT succeeds");
    /* Verify G9/B001 is visible to Job A after Job B committed */
    {
        uint8_t keyB1[8];
        ascii_to_ebcdic_pad("G9", keyB1, 4u); ascii_to_ebcdic_pad("B001", keyB1 + 4, 4u);
        CHECK(ibmi_store_h_set_no_lock(hA, 1) == IBMI_STORE_OK
              && ibmi_store_h_chain(hA, keyB1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
              "T2: Job B committed row G9/B001 visible to Job A");
    }

    /* 3. Bug #1 regression: READE inside STRCMTCTL MUST lock with FOR UPDATE NOWAIT */
    CHECK(ibmi_store_h_begin_tx(hA) == IBMI_STORE_OK, "T3: Job A BEGIN");
    CHECK(ibmi_store_h_setll(hA, grp1, 4u) == IBMI_STORE_OK, "T3: Job A SETLL G1");
    CHECK(ibmi_store_h_reade(hA, grp1, 4u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "T3: Job A READE G1 locks first row inside tx");
    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "T3: Job B BEGIN");
    CHECK(ibmi_store_h_setll(hB, grp1, 4u) == IBMI_STORE_OK, "T3: Job B SETLL G1");
    CHECK(ibmi_store_h_reade(hB, grp1, 4u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
          "T3: Job B READE G1 MUST fail with IBMI_STORE_LOCKED (Bug #1 fix)");
    CHECK(sB.tx_aborted == 0, "T3: Job B tx stays healthy (!25P02) after READE lock conflict");
    CHECK(ibmi_store_h_rollback_tx(hB) == IBMI_STORE_OK, "T3: Job B ROLLBACK");
    CHECK(ibmi_store_h_rollback_tx(hA) == IBMI_STORE_OK, "T3: Job A ROLLBACK");

    /* 4A. Bug #2 regression: Cross-mode COMMIT(*NONE) Job A -> STRCMTCTL Job B */
    CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "T4A: Job A (!in_tx) locks G1/C001 via session advisory lock");
    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "T4A: Job B BEGIN");
    CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
          "T4A: Job B (in_tx) CHAIN on Job A (!in_tx) row MUST return IBMI_STORE_LOCKED");
    CHECK(sB.tx_aborted == 0, "T4A: Job B tx stays healthy after cross-mode lock conflict");
    CHECK(cl.rows[0].row_lock_owner == 0,
          "T4A: Job B savepoint rollback released dangling FOR UPDATE row lock (owner=%d)",
          cl.rows[0].row_lock_owner);
    CHECK(ibmi_store_h_rollback_tx(hB) == IBMI_STORE_OK, "T4A: Job B ROLLBACK");
    CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "T4A: Job A UNLOCK");

    /* 4B. Bug #2 regression: Cross-mode STRCMTCTL Job B -> COMMIT(*NONE) Job A */
    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "T4B: Job B BEGIN");
    CHECK(ibmi_store_h_chain(hB, key2, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "T4B: Job B (in_tx) locks G1/C002 via FOR UPDATE + xact advisory lock");
    CHECK(ibmi_store_h_chain(hA, key2, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_LOCKED,
          "T4B: Job A (!in_tx) CHAIN on Job B (in_tx) row MUST return IBMI_STORE_LOCKED");
    CHECK(ibmi_store_h_commit_tx(hB) == IBMI_STORE_OK, "T4B: Job B COMMIT releases xact advisory + row lock");
    CHECK(ibmi_store_h_chain(hA, key2, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "T4B: Job A (!in_tx) CHAIN succeeds immediately after Job B COMMIT");
    CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "T4B: Job A UNLOCK");
    CHECK(cl.adv_count == 0u, "T4B: zero leaked advisory locks (got %zu)", cl.adv_count);

    /* 4C. Compiled RPGLE E2E: CHAIN(E) hitting IBMI_STORE_LOCKED sets %ERROR='1' & %STATUS=1218 */
    {
        char dir[] = "/tmp/step21_rpg_XXXXXX";
        char src_p[PATH_MAX], so_p[PATH_MAX], dds_p[PATH_MAX], lib_spec[PATH_MAX];
        char out[64];
        IbmiJob jobB;
        IbmiCallArg args[1];
        static const char *lck_rpg =
            "**free\n"
            "ctl-opt dftactgrp(*no);\n"
            "dcl-f CUST21 disk usage(*input:*update) keyed;\n"
            "dcl-pi *n;\n"
            "  pOut char(64);\n"
            "end-pi;\n"
            "dcl-s err1 ind inz(*off);\n"
            "dcl-s st1  int(10) inz(0);\n"
            "dcl-s nval char(16) inz('');\n"
            "chain(e) ('G1':'C001') CUST21;\n"
            "err1 = %error();\n"
            "st1 = %status(CUST21);\n"
            "chain(n) ('G1':'C001') CUST21;\n"
            "if %found(CUST21);\n"
            "  nval = %trim(NAME);\n"
            "endif;\n"
            "pOut = %char(err1) + ':' + %trim(%char(st1)) + ':' + %trim(nval);\n"
            "*inlr = *on;\n"
            "return;\n";

        CHECK(mkdtemp(dir) != NULL, "T4C: mkdtemp");
        snprintf(dds_p, sizeof(dds_p), "%s/CUST21.pf.dds", dir);
        snprintf(src_p, sizeof(src_p), "%s/LCK21.rpgle", dir);
        snprintf(so_p, sizeof(so_p), "%s/LCK21.pgm.so", dir);
        CHECK(write_text(dds_p,
            "     A          R RCUST21\n"
            "     A            GRP            4A\n"
            "     A            CID            4A\n"
            "     A            NAME          16A\n"
            "     A          K GRP\n"
            "     A          K CID\n") == 0, "T4C: write CUST21.pf.dds");
        CHECK(write_text(src_p, lck_rpg) == 0, "T4C: write LCK21.rpgle");
        {
            pid_t pid = fork();
            int st = 0;
            if (pid == 0) {
                execl(g_ibmic, g_ibmic,
                      "--include-dir", g_inc_dir,
                      "--src-root", dir,
                      "--cc", g_cc,
                      "-o", so_p, src_p, (char *)NULL);
                _exit(127);
            }
            CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
                  "T4C: compile LCK21.rpgle");
        }
        /* Job A holds lock on G1/C001 while compiled LCK21 runs on Job B */
        CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
              "T4C: Job A locks G1/C001");
        ibmi_job_init(&jobB);
        ibmi_job_set_pg(&jobB, pgB, "s21");
        snprintf(lib_spec, sizeof(lib_spec), "S21=%s", dir);
        CHECK(ibmi_job_add_lib(&jobB, lib_spec, err, sizeof(err)) == 0, "T4C: add lib");
        memset(out, ' ', sizeof(out));
        args[0].ptr = out; args[0].size = 64u; args[0].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&jobB, "S21", "LCK21", args, 1u, err, sizeof(err)) == 0,
              "T4C: call LCK21.pgm.so: %s", err);
        {
            size_t n = 64u;
            while (n > 0u && out[n - 1u] == ' ') out[--n] = '\0';
        }
        CHECK(strcmp(out, "1:1218:ALPHA_B") == 0,
              "T4C: compiled RPGLE CHAIN(E)->1218 + CHAIN(N)->ALPHA_B expected '1:1218:ALPHA_B', got '%s'",
              out);
        CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "T4C: Job A UNLOCK");
        ibmi_job_free(&jobB);
        rm_rf(dir);
    }

    /* 4D. Sequential READ hitting IBMI_STORE_LOCKED preserves recB sentinel AND cursor position (no row skip!) */
    {
        uint8_t sent[24];
        char cid_out[8];
        CHECK(ibmi_store_h_rewind(hB) == IBMI_STORE_OK, "T4D: rewind hB");
        CHECK(ibmi_store_h_read(hB, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
              "T4D: hB sequential READ #1 gets G1/C001");
        ebcdic_to_ascii_trim(recB + 4, 4u, cid_out);
        CHECK(strcmp(cid_out, "C001") == 0, "T4D: READ #1 returned C001 (got '%s')", cid_out);
        /* Job A locks Row 2 (G1/C002) in COMMIT(*NONE) */
        CHECK(ibmi_store_h_chain(hA, key2, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
              "T4D: Job A locks G1/C002");
        memset(sent, 0xCDu, sizeof(sent));
        memset(recB, 0xCDu, sizeof(recB));
        CHECK(ibmi_store_h_read(hB, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
              "T4D: hB sequential READ #2 hits IBMI_STORE_LOCKED on G1/C002");
        CHECK(memcmp(recB, sent, sizeof(recB)) == 0,
              "T4D: recB sentinel bytes untouched on sequential READ IBMI_STORE_LOCKED");
        /* Job A unlocks Row 2 -> hB retries sequential READ -> MUST get C002, NOT skip to C003! */
        CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "T4D: Job A UNLOCK G1/C002");
        CHECK(ibmi_store_h_read(hB, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
              "T4D: hB retry sequential READ succeeds after UNLOCK");
        ebcdic_to_ascii_trim(recB + 4, 4u, cid_out);
        CHECK(strcmp(cid_out, "C002") == 0,
              "T4D: hB retry sequential READ returned C002 without skipping (got '%s')", cid_out);
        CHECK(ibmi_store_h_unlock(hB) == IBMI_STORE_OK, "T4D: hB UNLOCK");
    }

    /* 4E. Real ibmi_job_strcmtctl / ibmi_job_commit / ibmi_job_rolbk / ibmi_job_endcmtctl
     *     MUST invalidate update_eligible, prefetch cache, and release session advisory locks! */
    {
        IbmiJob jobC;
        IbmiStoreHandle *jhU = NULL, *jhI = NULL;
        uint8_t jrec[24], jrec2[24];
        char cid1[8], cid2[8];

        ibmi_job_init(&jobC);
        ibmi_job_set_pg(&jobC, pgB, "s21");
        CHECK(ibmi_job_open_file(&jobC, "S21", "CUST21", IBMI_STORE_UPDATE, &jhU, err, sizeof(err)) == 0,
              "T4E: open UPDATE handle via ibmi_job_open_file: %s", err);
        CHECK(ibmi_job_open_file(&jobC, "S21", "CUST21", IBMI_STORE_INPUT, &jhI, err, sizeof(err)) == 0,
              "T4E: open INPUT handle via ibmi_job_open_file: %s", err);
        /* Lock G1/C001 BEFORE STRCMTCTL (session advisory lock) */
        CHECK(ibmi_store_h_chain(jhU, key1, 8u, jrec, sizeof(jrec), NULL) == IBMI_STORE_OK,
              "T4E: pre-STRCMTCTL session advisory lock on G1/C001");
        CHECK(ibmi_job_strcmtctl(&jobC, IBMI_CMT_LCKLVL_CHG, IBMI_CMT_SCOPE_JOB, err, sizeof(err)) == 0,
              "T4E: ibmi_job_strcmtctl: %s", err);
        /* Commit releases pre-STRCMTCTL session lock via cmtctl_unlock_pg_open_files */
        CHECK(ibmi_job_commit(&jobC, err, sizeof(err)) == 0, "T4E: ibmi_job_commit #1: %s", err);
        CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
              "T4E: Job A can lock G1/C001 after jobC ibmi_job_commit released session lock");
        CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "T4E: Job A UNLOCK");

        /* Now lock G1/C001 INSIDE STRCMTCTL, then COMMIT -> subsequent UPDATE without fresh read MUST fail! */
        CHECK(ibmi_store_h_chain(jhU, key1, 8u, jrec, sizeof(jrec), NULL) == IBMI_STORE_OK,
              "T4E: lock G1/C001 inside STRCMTCTL");
        CHECK(ibmi_job_commit(&jobC, err, sizeof(err)) == 0, "T4E: ibmi_job_commit #2: %s", err);
        CHECK(ibmi_store_h_update(jhU, jrec, sizeof(jrec)) == IBMI_STORE_NOT_FOUND,
              "T4E: UPDATE after ibmi_job_commit without fresh locked read MUST fail (tx_epoch invalidated)");

        /* Prefetch invalidation across ibmi_job_rolbk (WITHOUT calling rewind!):
         * insert G9/Z999 inside tx -> jhI prefetches all rows (C001,C002,C003,B001,Z999),
         * advances to B001 so Z999 is next in RAM prefetch -> ibmi_job_rolbk() ->
         * next READ on jhI MUST invalidate prefetch via tx_epoch and return EOF (NOT stale Z999)! */
        ascii_to_ebcdic_pad("G9", jrec, 4u);
        ascii_to_ebcdic_pad("Z999", jrec + 4, 4u);
        ascii_to_ebcdic_pad("ROLLBACK_ME", jrec + 8, 16u);
        CHECK(ibmi_store_h_write(jhU, jrec, sizeof(jrec), NULL) == IBMI_STORE_OK,
              "T4E: write uncommitted G9/Z999 inside STRCMTCTL");
        CHECK(ibmi_store_h_rewind(jhI) == IBMI_STORE_OK, "T4E: rewind jhI");
        CHECK(ibmi_store_h_read(jhI, jrec2, sizeof(jrec2), NULL) == IBMI_STORE_OK
              && ibmi_store_h_read(jhI, jrec2, sizeof(jrec2), NULL) == IBMI_STORE_OK
              && ibmi_store_h_read(jhI, jrec2, sizeof(jrec2), NULL) == IBMI_STORE_OK
              && ibmi_store_h_read(jhI, jrec2, sizeof(jrec2), NULL) == IBMI_STORE_OK,
              "T4E: jhI prefetches batch and advances to 4th committed row (B001)");
        ebcdic_to_ascii_trim(jrec2 + 4, 4u, cid1);
        CHECK(strcmp(cid1, "B001") == 0, "T4E: 4th row before ROLBK is B001 (got '%s')", cid1);
        CHECK(ibmi_job_rolbk(&jobC, err, sizeof(err)) == 0, "T4E: ibmi_job_rolbk: %s", err);
        /* Do NOT call rewind: next READ MUST drop stale RAM prefetch via tx_epoch and hit EOF! */
        cid2[0] = '\0';
        CHECK(ibmi_store_h_read(jhI, jrec2, sizeof(jrec2), NULL) == IBMI_STORE_EOF,
              "T4E: post-ROLBK READ without rewind invalidated stale prefetch (did not serve Z999)");
        (void)cid2;
        CHECK(ibmi_job_endcmtctl(&jobC, err, sizeof(err)) == 0, "T4E: ibmi_job_endcmtctl: %s", err);
        ibmi_job_free(&jobC);
    }

    /* 4F. Non-HOLD SQL cursor inside active tx (cursor_tx_depth == 1, in_tx == 1):
     *     RLA WRITE hitting 23505 MUST use SAVEPOINT rollback (non-vacuously verified
     *     via cl.total_sp_rollbacks) and MUST NOT poison the cursor tx (25P02)! */
    {
        IbmiPgCursor *cur = NULL;
        uint8_t dup_rec[24];
        int sp_before;
        CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK,
              "T4F: BEGIN tx so ibmi_pg_cursor_open creates non-HOLD cursor");
        CHECK(ibmi_pg_cursor_open(pgB, "c_s21", "SELECT rrn, grp, cid, name FROM \"s21\".\"cust21\"",
                                  NULL, 0u, 16u, &cur, err, sizeof(err)) == 0 && cur != NULL,
              "T4F: open non-HOLD SQL cursor inside tx: %s", err);
        ascii_to_ebcdic_pad("G1", dup_rec, 4u);
        ascii_to_ebcdic_pad("C001", dup_rec + 4, 4u);
        ascii_to_ebcdic_pad("DUP_ROW", dup_rec + 8, 16u);
        sp_before = cl.total_sp_rollbacks;
        CHECK(ibmi_store_h_write(hB, dup_rec, sizeof(dup_rec), NULL) == IBMI_STORE_DUPLICATE_KEY,
              "T4F: RLA WRITE duplicate key inside non-HOLD cursor tx returns DUPLICATE_KEY");
        CHECK(cl.total_sp_rollbacks == sp_before + 1,
              "T4F: RLA WRITE 23505 actually executed SAVEPOINT rollback (%d -> %d)",
              sp_before, cl.total_sp_rollbacks);
        CHECK(sB.tx_aborted == 0,
              "T4F: non-HOLD SQL cursor tx MUST NOT be poisoned (25P02) after RLA 23505");
        ibmi_pg_cursor_close(cur);
        CHECK(ibmi_store_h_commit_tx(hB) == IBMI_STORE_OK && sB.in_tx == 0 && sB.tx_aborted == 0,
              "T4F: non-HOLD cursor closed and tx committed cleanly (in_tx=%d aborted=%d)",
              sB.in_tx, sB.tx_aborted);
    }

    ibmi_store_h_close(hB);
    ibmi_store_h_close(hA);
    ibmi_pg_disconnect(pgB);
    ibmi_pg_disconnect(pgA);
    (void)pthread_mutex_destroy(&cl.mu);
}

/* ============================================================================
 * Mode A Test 5: 8-Thread IbmiPgPool + Concurrent RLA Lock Contention (TSan)
 * ============================================================================ */
typedef struct {
    M21Cluster *cl;
    pthread_mutex_t sid_mu;
    int next_sid;
    int reset_calls;
} M21PoolCtx;

typedef struct {
    M21Session sess;
    IbmiPgClient *client;
} M21PoolConn;

static int m21_pool_connect(void *u, const char *ci, unsigned ct, unsigned st,
                            IbmiPgClient **out, char *err, size_t esz)
{
    M21PoolCtx *pc = (M21PoolCtx *)u;
    M21PoolConn *conn = (M21PoolConn *)calloc(1u, sizeof(*conn));
    (void)ci; (void)ct; (void)st;
    if (conn == NULL) return -1;
    (void)pthread_mutex_lock(&pc->sid_mu);
    conn->sess.sid = ++pc->next_sid;
    (void)pthread_mutex_unlock(&pc->sid_mu);
    conn->sess.cl = pc->cl;
    if (ibmi_pg_client_create_mock(&g_m21_ops, &conn->sess, &conn->client, err, esz) != 0) {
        free(conn);
        return -1;
    }
    *out = (IbmiPgClient *)conn;
    return 0;
}

static int m21_pool_ensure(void *u, IbmiPgClient *c, int *rec, char *err, size_t esz)
{
    (void)u; (void)c; (void)err; (void)esz;
    if (rec != NULL) *rec = 0;
    return 0;
}

static int m21_pool_in_tx(void *u, const IbmiPgClient *c)
{
    const M21PoolConn *conn = (const M21PoolConn *)c;
    (void)u;
    return ibmi_pg_in_transaction(conn->client);
}

static int m21_pool_rollback(void *u, IbmiPgClient *c, char *err, size_t esz)
{
    M21PoolConn *conn = (M21PoolConn *)c;
    (void)u;
    return ibmi_pg_exec_simple(conn->client, "ROLLBACK", err, esz);
}

static int m21_pool_reset(void *u, IbmiPgClient *c, char *err, size_t esz)
{
    M21PoolCtx *pc = (M21PoolCtx *)u;
    M21PoolConn *conn = (M21PoolConn *)c;
    (void)pthread_mutex_lock(&pc->sid_mu);
    pc->reset_calls++;
    (void)pthread_mutex_unlock(&pc->sid_mu);
    if (ibmi_pg_exec_simple(conn->client, "CLOSE ALL", err, esz) != 0) return -1;
    return ibmi_pg_exec_simple(conn->client, "SELECT pg_advisory_unlock_all()", err, esz);
}

static void m21_pool_disconnect(void *u, IbmiPgClient *c)
{
    M21PoolConn *conn = (M21PoolConn *)c;
    (void)u;
    if (conn != NULL) {
        ibmi_pg_disconnect(conn->client);
        free(conn);
    }
}

typedef struct {
    IbmiPgPool *pool;
    unsigned tid;
    unsigned ok_ops;
    unsigned locked_ops;
    unsigned unexpected_errs;
} M21WorkerArg;

static void *m21_pool_worker(void *varg)
{
    M21WorkerArg *wa = (M21WorkerArg *)varg;
    unsigned i;
    uint8_t key[8], rec[24];
    ascii_to_ebcdic_pad("G1", key, 4u);
    ascii_to_ebcdic_pad("C001", key + 4, 4u);

    for (i = 0u; i < 16u; i++) {
        IbmiPgClient *raw = NULL;
        M21PoolConn *conn;
        IbmiStoreHandle *h = NULL;
        char err[256];
        IbmiStoreStatus rc;
        int use_tx = ((wa->tid + i) & 1u) != 0u;

        if (ibmi_pg_pool_acquire(wa->pool, &raw, NULL, err, sizeof(err)) != 0 || raw == NULL) {
            wa->unexpected_errs++;
            continue;
        }
        conn = (M21PoolConn *)raw;
        if (ibmi_store_open_pg_handle(conn->client, "s21", "CUST21", IBMI_STORE_UPDATE,
                                      &h, err, sizeof(err)) != IBMI_STORE_OK) {
            wa->unexpected_errs++;
            ibmi_pg_pool_release(wa->pool, raw);
            continue;
        }
        if (use_tx && ibmi_store_h_begin_tx(h) != IBMI_STORE_OK) {
            wa->unexpected_errs++;
        }
        rc = ibmi_store_h_chain(h, key, 8u, rec, sizeof(rec), NULL);
        if (rc == IBMI_STORE_OK) {
            wa->ok_ops++;
            /* Deliberately leave some locks/txs un-released to stress pool reset_session! */
            if (((wa->tid + i) % 3u) == 0u) {
                (void)ibmi_store_h_update(h, rec, sizeof(rec));
            }
            if (use_tx && ((wa->tid + i) % 2u) == 0u) {
                (void)ibmi_store_h_commit_tx(h);
            }
        } else if (rc == IBMI_STORE_LOCKED) {
            wa->locked_ops++;
            /* Verify tx was NOT poisoned by verifying CHAIN(N) still succeeds! */
            (void)ibmi_store_h_set_no_lock(h, 1);
            if (ibmi_store_h_chain(h, key, 8u, rec, sizeof(rec), NULL) != IBMI_STORE_OK) {
                wa->unexpected_errs++;
            }
            if (use_tx) {
                (void)ibmi_store_h_rollback_tx(h);
            }
        } else {
            wa->unexpected_errs++;
        }
        ibmi_store_h_close(h);
        ibmi_pg_pool_release(wa->pool, raw);
    }
    return NULL;
}

static void test_mode_a_pool_contention_tsan(void)
{
    IbmiStoreLayout ly;
    M21Cluster cl;
    M21PoolCtx pctx;
    IbmiPgPoolOps ops;
    IbmiPgPoolConfig cfg;
    IbmiPgPool *pool = NULL;
    pthread_t th[8];
    M21WorkerArg wa[8];
    char err[256];
    unsigned i, tot_ok = 0u, tot_err = 0u;

    make_cust21_layout(&ly);
    init_m21_cluster(&cl, &ly);
    memset(&pctx, 0, sizeof(pctx));
    pctx.cl = &cl;
    (void)pthread_mutex_init(&pctx.sid_mu, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.connect = m21_pool_connect;
    ops.ensure_connected = m21_pool_ensure;
    ops.in_transaction = m21_pool_in_tx;
    ops.rollback = m21_pool_rollback;
    ops.disconnect = m21_pool_disconnect;
    ops.reset_session = m21_pool_reset;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_conns = 3u;
    cfg.acquire_timeout_ms = 5000u;

    CHECK(ibmi_pg_pool_create_with_ops("mock21", &cfg, &ops, &pctx, &pool, err, sizeof(err)) == 0,
          "T5: create 3-conn pool: %s", err);
    for (i = 0u; i < 8u; i++) {
        memset(&wa[i], 0, sizeof(wa[i]));
        wa[i].pool = pool;
        wa[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, m21_pool_worker, &wa[i]) == 0,
              "T5: spawn worker %u", i);
    }
    for (i = 0u; i < 8u; i++) {
        (void)pthread_join(th[i], NULL);
        tot_ok += wa[i].ok_ops;
        tot_err += wa[i].unexpected_errs;
    }
    CHECK(tot_err == 0u && tot_ok > 0u,
          "T5: 8-thread contention completed cleanly (ok=%u err=%u)", tot_ok, tot_err);
    CHECK(pctx.reset_calls == 128,
          "T5: every pool release ran reset_session (got %d)", pctx.reset_calls);
    CHECK(cl.adv_count == 0u && cl.rows[0].row_lock_owner == 0,
          "T5: zero leaked advisory (%zu) or row (%d) locks after pool teardown",
          cl.adv_count, cl.rows[0].row_lock_owner);

    ibmi_pg_pool_destroy(pool);
    (void)pthread_mutex_destroy(&pctx.sid_mu);
    (void)pthread_mutex_destroy(&cl.mu);
}

/* ============================================================================
 * Mode B: Real Live PostgreSQL 18 Multi-Job Concurrency, Collation & Pool Test
 * ============================================================================ */
static void test_mode_b_live_postgres(const char *conninfo)
{
    static const char *schema = "step21_live";
    IbmiPgClient *pgA = NULL, *pgB = NULL;
    IbmiStoreHandle *hA = NULL, *hB = NULL;
    IbmiStoreLayout ly;
    IbmiPgQueryResult qr;
    char dir[] = "/tmp/step21_live_XXXXXX";
    char src_p[PATH_MAX], so_p[PATH_MAX], lib_spec[PATH_MAX];
    char sql[512], err[256];
    uint8_t key1[8], key2[8], grp1[4], recA[44], recB[44];
    int created_coll = 0;

    CHECK(ibmi_pg_connect(conninfo, &pgA, err, sizeof(err)) == 0,
          "LIVE: connect pgA: %s", err);
    CHECK(ibmi_pg_connect(conninfo, &pgB, err, sizeof(err)) == 0,
          "LIVE: connect pgB: %s", err);
    if (pgA == NULL || pgB == NULL) {
        ibmi_pg_disconnect(pgA);
        ibmi_pg_disconnect(pgB);
        return;
    }

    snprintf(sql, sizeof(sql), "DROP SCHEMA IF EXISTS \"%s\" CASCADE", schema);
    CHECK(ibmi_pg_exec_simple(pgA, sql, err, sizeof(err)) == 0, "LIVE: drop old schema: %s", err);
    snprintf(sql, sizeof(sql), "CREATE SCHEMA \"%s\"", schema);
    CHECK(ibmi_pg_exec_simple(pgA, sql, err, sizeof(err)) == 0, "LIVE: create schema: %s", err);
    CHECK(ibmi_pg_ensure_ebcdic37_collation(pgA, schema, &created_coll, err, sizeof(err)) == 0
          && created_coll == 1,
          "LIVE: create ICU ebcdic37 collation (created=%d err=%s)", created_coll, err);

    /* Build DDS table with CHAR + VARCHAR + KEY to test both locking AND ebcdic37 collation! */
    memset(&ly, 0, sizeof(ly));
    snprintf(ly.name, sizeof(ly.name), "CUST21");
    snprintf(ly.format, sizeof(ly.format), "RCUST21");
    ly.record_length = 44u;
    ly.field_count = 4u;
    snprintf(ly.fields[0].name, sizeof(ly.fields[0].name), "GRP");
    ly.fields[0].type = IBMI_FIELD_CHAR; ly.fields[0].offset = 0u; ly.fields[0].length = 4u;
    snprintf(ly.fields[1].name, sizeof(ly.fields[1].name), "CID");
    ly.fields[1].type = IBMI_FIELD_CHAR; ly.fields[1].offset = 4u; ly.fields[1].length = 4u;
    snprintf(ly.fields[2].name, sizeof(ly.fields[2].name), "NAME");
    ly.fields[2].type = IBMI_FIELD_CHAR; ly.fields[2].offset = 8u; ly.fields[2].length = 16u;
    snprintf(ly.fields[3].name, sizeof(ly.fields[3].name), "NOTE");
    ly.fields[3].type = IBMI_FIELD_VARCHAR; ly.fields[3].offset = 24u; ly.fields[3].length = 20u;
    ly.key_count = 2u;
    ly.keys[0].field_index = 0u; ly.keys[0].descending = 0;
    ly.keys[1].field_index = 1u; ly.keys[1].descending = 0;

    CHECK(ibmi_pg_create_table(pgA, schema, "CUST21", &ly, err, sizeof(err)) == 0,
          "LIVE: create CUST21: %s", err);
    CHECK(ibmi_store_open_pg_handle(pgA, schema, "CUST21", IBMI_STORE_UPDATE, &hA, err, sizeof(err)) == IBMI_STORE_OK,
          "LIVE: open hA: %s", err);
    CHECK(ibmi_store_open_pg_handle(pgB, schema, "CUST21", IBMI_STORE_UPDATE, &hB, err, sizeof(err)) == IBMI_STORE_OK,
          "LIVE: open hB: %s", err);

    /* Insert 3 rows testing EBCDIC-037 order ('a' < 'A' < '0') + RRN preservation */
    {
        static const struct { const char *g; const char *c; const char *nm; const char *nt; } seed[3] = {
            { "G1", "0001", "DIGIT_FIRST", "0note" },
            { "G1", "A001", "UPPER_ALPHA", "Anote" },
            { "G1", "a001", "LOWER_ALPHA", "anote" }
        };
        size_t si;
        for (si = 0u; si < 3u; si++) {
            uint64_t ord = 99u;
            size_t ntlen = strlen(seed[si].nt);
            memset(recA, 0x40u, sizeof(recA));
            ascii_to_ebcdic_pad(seed[si].g, recA, 4u);
            ascii_to_ebcdic_pad(seed[si].c, recA + 4, 4u);
            ascii_to_ebcdic_pad(seed[si].nm, recA + 8, 16u);
            recA[24] = (uint8_t)((ntlen >> 8) & 0xFFu);
            recA[25] = (uint8_t)(ntlen & 0xFFu);
            ascii_to_ebcdic_pad(seed[si].nt, recA + 26, 18u);
            CHECK(ibmi_store_h_write(hA, recA, sizeof(recA), &ord) == IBMI_STORE_OK
                  && ord == (uint64_t)si,
                  "LIVE: write seed row %zu (ord=%" PRIu64 ")", si, ord);
        }
    }

    /* 6A. Live EBCDIC-037 Collation Parity: RLA order == SQL ORDER BY on BOTH CHAR and VARCHAR */
    {
        char rla_order[32] = "";
        char sql_order[32] = "";
        char vch_order[32] = "";
        CHECK(ibmi_store_h_rewind(hA) == IBMI_STORE_OK, "LIVE 6A: rewind hA");
        while (ibmi_store_h_set_no_lock(hA, 1) == IBMI_STORE_OK
               && ibmi_store_h_read(hA, recA, sizeof(recA), NULL) == IBMI_STORE_OK) {
            char cid[8];
            ebcdic_to_ascii_trim(recA + 4, 4u, cid);
            strncat(rla_order, cid, sizeof(rla_order) - strlen(rla_order) - 1u);
            strncat(rla_order, ",", sizeof(rla_order) - strlen(rla_order) - 1u);
        }
        memset(&qr, 0, sizeof(qr));
        snprintf(sql, sizeof(sql),
                 "SELECT cid FROM \"%s\".\"cust21\" ORDER BY cid ASC", schema);
        CHECK(ibmi_pg_query(pgA, sql, NULL, 0u, &qr, err, sizeof(err)) == 0 && qr.row_count == 3u,
              "LIVE 6A: SQL ORDER BY cid (CHAR): %s", err);
        if (qr.row_count == 3u) {
            snprintf(sql_order, sizeof(sql_order), "%s,%s,%s,",
                     qr.rows[0][0], qr.rows[1][0], qr.rows[2][0]);
        }
        ibmi_pg_query_result_free(&qr);
        snprintf(sql, sizeof(sql),
                 "SELECT note FROM \"%s\".\"cust21\" ORDER BY note ASC", schema);
        CHECK(ibmi_pg_query(pgA, sql, NULL, 0u, &qr, err, sizeof(err)) == 0 && qr.row_count == 3u,
              "LIVE 6A: SQL ORDER BY note (VARCHAR): %s", err);
        if (qr.row_count == 3u) {
            snprintf(vch_order, sizeof(vch_order), "%s,%s,%s,",
                     qr.rows[0][0], qr.rows[1][0], qr.rows[2][0]);
        }
        ibmi_pg_query_result_free(&qr);
        CHECK(strcmp(rla_order, "a001,A001,0001,") == 0
              && strcmp(sql_order, rla_order) == 0,
              "LIVE 6A: CHAR EBCDIC-037 parity RLA='%s' == SQL='%s'", rla_order, sql_order);
        CHECK(strcmp(vch_order, "anote,Anote,0note,") == 0,
              "LIVE 6A: VARCHAR EBCDIC-037 parity SQL='%s'", vch_order);
    }

    ascii_to_ebcdic_pad("G1", key1, 4u); ascii_to_ebcdic_pad("a001", key1 + 4, 4u);
    ascii_to_ebcdic_pad("G1", key2, 4u); ascii_to_ebcdic_pad("A001", key2 + 4, 4u);
    ascii_to_ebcdic_pad("G1", grp1, 4u);

    /* 6B. Live Two-Session COMMIT(*NONE) Lock + CHAIN(N) + UNLOCK */
    CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "LIVE 6B: pgA locks G1/a001 (!in_tx)");
    CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
          "LIVE 6B: pgB CHAIN on locked row MUST return IBMI_STORE_LOCKED");
    CHECK(ibmi_store_h_set_no_lock(hB, 1) == IBMI_STORE_OK
          && ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "LIVE 6B: pgB CHAIN(N) succeeds on locked row");
    CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "LIVE 6B: pgA UNLOCK");
    CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "LIVE 6B: pgB CHAIN succeeds after pgA UNLOCK");
    CHECK(ibmi_store_h_unlock(hB) == IBMI_STORE_OK, "LIVE 6B: pgB UNLOCK");

    /* 6C. Live STRCMTCTL FOR UPDATE NOWAIT + SAVEPOINT Non-Poisoning (!25P02) */
    CHECK(ibmi_store_h_begin_tx(hA) == IBMI_STORE_OK, "LIVE 6C: pgA BEGIN");
    CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "LIVE 6C: pgA locks G1/a001 in tx");
    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "LIVE 6C: pgB BEGIN");
    memset(recB, 0x40u, sizeof(recB));
    ascii_to_ebcdic_pad("G9", recB, 4u);
    ascii_to_ebcdic_pad("Z999", recB + 4, 4u);
    ascii_to_ebcdic_pad("TX_SURVIVOR", recB + 8, 16u);
    recB[24] = 0u; recB[25] = 0u;
    CHECK(ibmi_store_h_write(hB, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "LIVE 6C: pgB writes G9/Z999 in tx");
    CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
          "LIVE 6C: pgB CHAIN hits 55P03 -> IBMI_STORE_LOCKED");
    CHECK(ibmi_store_h_set_no_lock(hB, 1) == IBMI_STORE_OK
          && ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "LIVE 6C: pgB NOT poisoned (25P02); CHAIN(N) succeeds in same tx");
    CHECK(ibmi_store_h_commit_tx(hB) == IBMI_STORE_OK, "LIVE 6C: pgB COMMIT succeeds");
    CHECK(ibmi_store_h_commit_tx(hA) == IBMI_STORE_OK, "LIVE 6C: pgA COMMIT succeeds");
    memset(&qr, 0, sizeof(qr));
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM \"%s\".\"cust21\" WHERE cid = 'Z999'", schema);
    CHECK(ibmi_pg_query(pgA, sql, NULL, 0u, &qr, err, sizeof(err)) == 0
          && qr.row_count == 1u && strcmp(qr.rows[0][0], "1") == 0,
          "LIVE 6C: pgB committed G9/Z999 durably persisted in PostgreSQL");
    ibmi_pg_query_result_free(&qr);

    /* 6D. Live READE Locking Inside STRCMTCTL */
    CHECK(ibmi_store_h_begin_tx(hA) == IBMI_STORE_OK, "LIVE 6D: pgA BEGIN");
    CHECK(ibmi_store_h_setll(hA, grp1, 4u) == IBMI_STORE_OK
          && ibmi_store_h_reade(hA, grp1, 4u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "LIVE 6D: pgA SETLL+READE locks first G1 row in tx");
    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "LIVE 6D: pgB BEGIN");
    CHECK(ibmi_store_h_setll(hB, grp1, 4u) == IBMI_STORE_OK
          && ibmi_store_h_reade(hB, grp1, 4u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
          "LIVE 6D: pgB READE G1 MUST return IBMI_STORE_LOCKED");
    CHECK(ibmi_store_h_rollback_tx(hB) == IBMI_STORE_OK, "LIVE 6D: pgB ROLLBACK");
    CHECK(ibmi_store_h_rollback_tx(hA) == IBMI_STORE_OK, "LIVE 6D: pgA ROLLBACK");

    /* 6E. Live Cross-Mode Lock Parity (COMMIT(*NONE) <-> STRCMTCTL BOTH directions!) */
    CHECK(ibmi_store_h_chain(hA, key1, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "LIVE 6E: pgA (!in_tx) locks G1/a001");
    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "LIVE 6E: pgB BEGIN");
    CHECK(ibmi_store_h_chain(hB, key1, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_LOCKED,
          "LIVE 6E: pgB (in_tx) sees pgA (!in_tx) lock via pg_try_advisory_xact_lock");
    CHECK(ibmi_store_h_rollback_tx(hB) == IBMI_STORE_OK, "LIVE 6E: pgB ROLLBACK");
    CHECK(ibmi_store_h_unlock(hA) == IBMI_STORE_OK, "LIVE 6E: pgA UNLOCK");

    CHECK(ibmi_store_h_begin_tx(hB) == IBMI_STORE_OK, "LIVE 6E: pgB BEGIN (reverse)");
    CHECK(ibmi_store_h_chain(hB, key2, 8u, recB, sizeof(recB), NULL) == IBMI_STORE_OK,
          "LIVE 6E: pgB (in_tx) locks G1/A001");
    CHECK(ibmi_store_h_chain(hA, key2, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_LOCKED,
          "LIVE 6E: pgA (!in_tx) sees pgB (in_tx) lock via advisory lock namespace");
    CHECK(ibmi_store_h_commit_tx(hB) == IBMI_STORE_OK, "LIVE 6E: pgB COMMIT");
    CHECK(ibmi_store_h_chain(hA, key2, 8u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "LIVE 6E: pgA (!in_tx) acquires lock after pgB COMMIT");
    /* Test RRN preservation on DELETE (RRN 2 deleted -> RRN 1 & RRN 3 stay intact) */
    CHECK(ibmi_store_h_delete_rec(hA) == IBMI_STORE_OK, "LIVE 6E: pgA DELETE G1/A001 (RRN 2)");
    CHECK(ibmi_store_h_set_no_lock(hA, 1) == IBMI_STORE_OK
          && ibmi_store_h_chain_rrn(hA, 2u, recA, sizeof(recA), NULL) == IBMI_STORE_NOT_FOUND,
          "LIVE 6E: deleted RRN 2 returns NOT_FOUND");
    CHECK(ibmi_store_h_set_no_lock(hA, 1) == IBMI_STORE_OK
          && ibmi_store_h_chain_rrn(hA, 3u, recA, sizeof(recA), NULL) == IBMI_STORE_OK,
          "LIVE 6E: RRN 3 preserved after RRN 2 deleted");

    /* 6F. Live Compiled SQLRPGLE: EXEC SQL SET SCHEMA + SELECT + DROP TABLE */
    CHECK(mkdtemp(dir) != NULL, "LIVE 6F: mkdtemp");
    snprintf(src_p, sizeof(src_p), "%s/SQL21.sqlrpgle", dir);
    snprintf(so_p, sizeof(so_p), "%s/SQL21.pgm.so", dir);
    CHECK(write_text(src_p,
        "**free\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-pi *n;\n"
        "  pOut char(40);\n"
        "end-pi;\n"
        "dcl-s cnt int(10) inz(-1);\n"
        "dcl-s drc int(10) inz(-1);\n"
        "exec sql set schema step21_live;\n"
        "exec sql select count(*) into :cnt from CUST21;\n"
        "exec sql create table TMP21 (K1 char(4));\n"
        "exec sql drop table TMP21;\n"
        "drc = sqlcode;\n"
        "pOut = %trim(%char(cnt)) + ':' + %trim(%char(drc));\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "LIVE 6F: write SQL21.sqlrpgle");
    {
        pid_t pid = fork();
        int st = 0;
        if (pid == 0) {
            execl(g_ibmic, g_ibmic, "--sql",
                  "--include-dir", g_inc_dir,
                  "--cc", g_cc,
                  "-o", so_p, src_p, (char *)NULL);
            _exit(127);
        }
        CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "LIVE 6F: compile SQL21.sqlrpgle");
    }
    {
        IbmiJob jobS;
        char out[44];
        IbmiCallArg args[1];
        ibmi_job_init(&jobS);
        ibmi_job_set_pg(&jobS, pgA, "public"); /* intentionally start in wrong schema */
        snprintf(lib_spec, sizeof(lib_spec), "S21L=%s", dir);
        CHECK(ibmi_job_add_lib(&jobS, lib_spec, err, sizeof(err)) == 0, "LIVE 6F: add lib");
        memset(out, ' ', sizeof(out));
        args[0].ptr = out; args[0].size = 40u; args[0].flags = IBMI_ARG_INOUT;
        CHECK(ibmi_job_call_native(&jobS, "S21L", "SQL21", args, 1u, err, sizeof(err)) == 0,
              "LIVE 6F: call SQL21: %s", err);
        {
            size_t n = 40u;
            while (n > 0u && out[n - 1u] == ' ') out[--n] = '\0';
        }
        CHECK(strcmp(out, "3:0") == 0,
              "LIVE 6F: SQL21 SET SCHEMA + count(3 active rows) + DROP TABLE expected '3:0', got '%s'",
              out);
        ibmi_job_free(&jobS);
    }
    rm_rf(dir);

    /* 6G. Live IbmiPgPool Session Reset Hygiene (CLOSE ALL + pg_advisory_unlock_all + ROLLBACK) */
    {
        IbmiPgPoolConfig pcfg;
        IbmiPgPool *pool = NULL;
        IbmiPgClient *c1 = NULL, *c2 = NULL;
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.max_conns = 1u;
        pcfg.connect_timeout_s = 5u;
        pcfg.stmt_timeout_ms = 10000u;
        pcfg.acquire_timeout_ms = 5000u;
        CHECK(ibmi_pg_pool_create(conninfo, &pcfg, &pool, err, sizeof(err)) == 0,
              "LIVE 6G: create 1-conn real IbmiPgPool: %s", err);
        if (pool != NULL) {
            CHECK(ibmi_pg_pool_acquire(pool, &c1, NULL, err, sizeof(err)) == 0 && c1 != NULL,
                  "LIVE 6G: tenant 1 acquire: %s", err);
            if (c1 != NULL) {
                /* Tenant 1 leaks: WITH HOLD cursor (must DECLARE inside tx) + advisory lock + uncommitted tx */
                CHECK(ibmi_pg_exec_simple(c1, "BEGIN", err, sizeof(err)) == 0
                      && ibmi_pg_exec_simple(c1, "DECLARE c_leak CURSOR WITH HOLD FOR SELECT 1", err, sizeof(err)) == 0
                      && ibmi_pg_exec_simple(c1, "COMMIT", err, sizeof(err)) == 0,
                      "LIVE 6G: tenant 1 declare WITH HOLD cursor: %s", err);
                CHECK(ibmi_pg_exec_simple(c1, "SELECT pg_advisory_lock(99921)", err, sizeof(err)) == 0,
                      "LIVE 6G: tenant 1 acquire advisory lock 99921: %s", err);
                /* Non-vacuously prove leaks exist BEFORE pool release!
                 * Filter name <> '' so extended-query PQexecParams's unnamed
                 * execution portal ("") is excluded from pg_cursors. */
                {
                    int qrc;
                    memset(&qr, 0, sizeof(qr));
                    qrc = ibmi_pg_query(c1,
                            "SELECT count(*) FROM pg_cursors WHERE name <> ''",
                            NULL, 0u, &qr, err, sizeof(err));
                    CHECK(qrc == 0 && qr.row_count == 1u && strcmp(qr.rows[0][0], "1") == 0,
                          "LIVE 6G: pre-release WITH HOLD cursor present (qrc=%d got='%s' err='%s')",
                          qrc, qr.row_count ? qr.rows[0][0] : "?", err);
                    ibmi_pg_query_result_free(&qr);

                    qrc = ibmi_pg_query(c1,
                            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()",
                            NULL, 0u, &qr, err, sizeof(err));
                    CHECK(qrc == 0 && qr.row_count == 1u && strcmp(qr.rows[0][0], "1") == 0,
                          "LIVE 6G: pre-release advisory lock present (qrc=%d got='%s' err='%s')",
                          qrc, qr.row_count ? qr.rows[0][0] : "?", err);
                    ibmi_pg_query_result_free(&qr);
                }
                CHECK(ibmi_pg_exec_simple(c1, "BEGIN", err, sizeof(err)) == 0,
                      "LIVE 6G: tenant 1 BEGIN");
                snprintf(sql, sizeof(sql),
                         "INSERT INTO \"%s\".\"cust21\" (grp, cid, name, note) VALUES ('G0', 'LEAK', 'UNCOMMIT', '')",
                         schema);
                CHECK(ibmi_pg_exec_simple(c1, sql, err, sizeof(err)) == 0,
                      "LIVE 6G: tenant 1 uncommitted INSERT: %s", err);
                ibmi_pg_pool_release(pool, c1);
            }
            /* Tenant 2 acquires the exact same backend connection -> MUST be 100% clean! */
            CHECK(ibmi_pg_pool_acquire(pool, &c2, NULL, err, sizeof(err)) == 0 && c2 == c1,
                  "LIVE 6G: tenant 2 reuses pooled backend: %s", err);
            if (c2 != NULL) {
                int qrc;
                memset(&qr, 0, sizeof(qr));
                qrc = ibmi_pg_query(c2,
                        "SELECT count(*) FROM pg_cursors WHERE name <> ''",
                        NULL, 0u, &qr, err, sizeof(err));
                CHECK(qrc == 0 && qr.row_count == 1u && strcmp(qr.rows[0][0], "0") == 0,
                      "LIVE 6G: CLOSE ALL left 0 named open cursors (qrc=%d got='%s' err='%s')",
                      qrc, qr.row_count ? qr.rows[0][0] : "?", err);
                ibmi_pg_query_result_free(&qr);

                qrc = ibmi_pg_query(c2,
                        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()",
                        NULL, 0u, &qr, err, sizeof(err));
                CHECK(qrc == 0 && qr.row_count == 1u && strcmp(qr.rows[0][0], "0") == 0,
                      "LIVE 6G: pg_advisory_unlock_all left 0 advisory locks (qrc=%d got='%s' err='%s')",
                      qrc, qr.row_count ? qr.rows[0][0] : "?", err);
                ibmi_pg_query_result_free(&qr);

                snprintf(sql, sizeof(sql),
                         "SELECT count(*) FROM \"%s\".\"cust21\" WHERE cid = 'LEAK'", schema);
                qrc = ibmi_pg_query(c2, sql, NULL, 0u, &qr, err, sizeof(err));
                CHECK(qrc == 0 && qr.row_count == 1u && strcmp(qr.rows[0][0], "0") == 0,
                      "LIVE 6G: uncommitted INSERT rolled back on pool release (qrc=%d got='%s' err='%s')",
                      qrc, qr.row_count ? qr.rows[0][0] : "?", err);
                ibmi_pg_query_result_free(&qr);
                ibmi_pg_pool_release(pool, c2);
            }
            ibmi_pg_pool_destroy(pool);
        }
    }

    ibmi_store_h_close(hB);
    ibmi_store_h_close(hA);
    snprintf(sql, sizeof(sql), "DROP SCHEMA IF EXISTS \"%s\" CASCADE", schema);
    CHECK(ibmi_pg_exec_simple(pgA, sql, err, sizeof(err)) == 0,
          "LIVE: cleanup DROP SCHEMA step21_live: %s", err);
    ibmi_pg_disconnect(pgB);
    ibmi_pg_disconnect(pgA);
}

int main(int argc, char **argv)
{
    int i;
    const char *env_pg = getenv("IBMI_PG_CONNINFO");
    if (env_pg != NULL && env_pg[0] != '\0') {
        snprintf(g_pg_conninfo, sizeof(g_pg_conninfo), "%s", env_pg);
    }
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            snprintf(g_ibmic, sizeof(g_ibmic), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            snprintf(g_inc_dir, sizeof(g_inc_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            snprintf(g_cc, sizeof(g_cc), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--pg-conninfo") == 0 && i + 1 < argc) {
            snprintf(g_pg_conninfo, sizeof(g_pg_conninfo), "%s", argv[++i]);
        }
    }

    test_mode_a_concurrent_locks_and_savepoints();
    test_mode_a_pool_contention_tsan();

    if (g_pg_conninfo[0] != '\0') {
        test_mode_b_live_postgres(g_pg_conninfo);
        printf("step21_test (mode=mock+live-pg): %d passed, %d failed\n", g_pass, g_fail);
    } else {
        printf("step21_test (mode=mock): %d passed, %d failed\n", g_pass, g_fail);
    }
    return g_fail == 0 ? 0 : 1;
}
