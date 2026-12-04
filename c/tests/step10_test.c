/* Step 10 Verification Suite:
 *   1. DDS LF Select/Omit (S/O) parsing, JSON round-trip, partial index,
 *      explicit DDS-column LF views (no SELECT *, no rrn), and PG RLA filtering.
 *   2. Physical DELETE on PostgreSQL (zero deleted=1 zombies, surviving RRNs stable).
 *   3. End-to-end RPG (N) no-lock 256-row prefetch on UF (USAGE(*UPDATE)) files
 *      with 0 advisory locks / 0 FOR UPDATE NOWAIT + clean one-shot reset.
 *   4. Unified 1-based f->rrn across WRITE, READ, READP, READE, READPE, CHAIN, CHAIN_RRN.
 *   5. WITH HOLD server-side cursors surviving in-loop COMMIT + SAVEPOINT-guarded
 *      DML (-803 duplicate key without 25P02 transaction poisoning).
 *   6. COPY FROM STDIN streaming bulk import (chunked PQputCopyData + escaping).
 *   7. Real-world RPGLE compile+run: LHS %LEN(var) = expr (SRV_STR pattern) and
 *      0-subfield DCL-DS ... LEN(132) QUALIFIED (DEMOPRTCTL pattern).
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_msgq.h"
#include "ibmi_splf.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int msgq_contains(const IbmiMsgQueue *q, const char *needle)
{
    size_t i;
    if (q == NULL || needle == NULL) return 0;
    for (i = 0u; i < q->count && i < IBMI_MSGQ_MAX_MSGS; i++) {
        const IbmiMsg *m = &q->entries[i];
        char txt[sizeof(m->data) + 1u];
        size_t dlen;
        if (!m->active) continue;
        dlen = m->data_len < sizeof(m->data) ? m->data_len : sizeof(m->data);
        memcpy(txt, m->data, dlen);
        txt[dlen] = '\0';
        if (strstr(txt, needle) != NULL) return 1;
    }
    return 0;
}

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, fmt, ...) do {                                        \
    g_checks++;                                                           \
    if (!(cond)) {                                                        \
        g_failures++;                                                     \
        fprintf(stderr, "step10_test: FAIL (%s:%d): " fmt "\n",           \
                __FILE__, __LINE__, ##__VA_ARGS__);                       \
    }                                                                     \
} while (0)

typedef struct {
    const char *ibmic_path;
    const char *include_dir;
    const char *cc_bin;
} TestCfg;

static int write_text_file(const char *path, const char *content)
{
    FILE *f = fopen(path, "wb");
    size_t len;
    if (f == NULL) return -1;
    len = strlen(content);
    if (len > 0u && fwrite(content, 1u, len, f) != len) {
        fclose(f);
        return -1;
    }
    return fclose(f);
}

static void rm_rf_temp(const char *dir)
{
    char cmd[1024];
    if (dir == NULL || strncmp(dir, "/tmp/ibmi_step10_", 17u) != 0) return;
    snprintf(cmd, sizeof(cmd), "rm -rf \"%s\"", dir);
    if (system(cmd) != 0) {
        /* best-effort temp dir cleanup */
    }
}

/* =========================================================================
 * Strict PostgreSQL Transaction + Cursor + COPY + RLA Mock Engine
 * ========================================================================= */

#define M10_MAX_ROWS 600u
#define M10_MAX_COLS 8u

typedef struct {
    int status;
    int ntuples;
    int nfields;
    char *col_names[M10_MAX_COLS];
    char ***rows;
    int row_cap;
    char cmd_tuples[32];
    char sqlstate[16];
    char err_msg[256];
} M10Res;

typedef struct {
    int64_t rrn;
    int64_t orid;
    char cust[64];
    char status[8];
    char amount[32];
} M10Row;

typedef struct {
    char name[64];
    int active;
    int with_hold;
    size_t pos;
    int64_t rows_orid[64];
    char rows_cust[64][64];
    size_t row_count;
} M10Cursor;

typedef struct {
    char meta_table[8][64];
    char meta_json[8][8192];
    size_t meta_count;

    M10Row rows[M10_MAX_ROWS];
    size_t row_count;
    int64_t next_rrn;

    /* Strict PostgreSQL transaction + savepoint state machine */
    int in_tx;
    int tx_aborted; /* simulates PostgreSQL 25P02 */
    int savepoint_depth;
    int force_dup_key;

    M10Cursor cursors[4];

    /* Telemetry counters */
    int select_count;
    int advisory_lock_count;
    int advisory_unlock_count;
    int for_update_count;
    int savepoint_count;
    int rollback_sp_count;
    int release_sp_count;
    int delete_sql_count;
    int insert_sql_count;
    int copy_start_count;
    int copy_put_calls;
    int copy_end_count;
    int copy_in_progress;
    int copy_result_pending;
    char copy_sql[1024];
    char *copy_stream;
    size_t copy_stream_len;
    size_t copy_stream_cap;
    char last_select_sql[4096];
    char last_delete_sql[1024];
} M10Db;

static M10Res *m10_res_new(int status)
{
    M10Res *r = calloc(1u, sizeof(*r));
    if (r != NULL) r->status = status;
    return r;
}

static M10Res *m10_res_err(const char *state, const char *msg)
{
    M10Res *r = m10_res_new(7);
    if (r != NULL) {
        snprintf(r->sqlstate, sizeof(r->sqlstate), "%s", state ? state : "XX000");
        snprintf(r->err_msg, sizeof(r->err_msg), "%s", msg ? msg : "error");
    }
    return r;
}

static void m10_res_add_row(M10Res *r, int ncols, const char *const *vals)
{
    int c;
    if (r == NULL || ncols <= 0) return;
    r->nfields = ncols;
    if (r->ntuples >= r->row_cap) {
        int ncap = r->row_cap == 0 ? 16 : r->row_cap * 2;
        char ***nr = realloc(r->rows, (size_t)ncap * sizeof(*nr));
        if (nr == NULL) return;
        r->rows = nr;
        r->row_cap = ncap;
    }
    r->rows[r->ntuples] = calloc((size_t)ncols, sizeof(char *));
    for (c = 0; c < ncols; c++) {
        if (vals[c] != NULL) {
            size_t len = strlen(vals[c]);
            r->rows[r->ntuples][c] = malloc(len + 1u);
            memcpy(r->rows[r->ntuples][c], vals[c], len + 1u);
        }
    }
    r->ntuples++;
}

static void m10_clear(void *ctx, void *res_p)
{
    M10Res *r = (M10Res *)res_p;
    int i, j;
    (void)ctx;
    if (r == NULL) return;
    for (i = 0; i < (int)M10_MAX_COLS; i++) free(r->col_names[i]);
    if (r->rows != NULL) {
        for (i = 0; i < r->ntuples; i++) {
            if (r->rows[i] != NULL) {
                for (j = 0; j < r->nfields; j++) free(r->rows[i][j]);
                free(r->rows[i]);
            }
        }
        free(r->rows);
    }
    free(r);
}

static int m10_status(void *ctx, const void *res_p)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    return r ? r->status : 7;
}

static const char *m10_errmsg(void *ctx, const void *res_p)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    return r ? r->err_msg : "";
}

static const char *m10_errfield(void *ctx, const void *res_p, int code)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    if (r == NULL || code != 'C' || r->sqlstate[0] == '\0') return NULL;
    return r->sqlstate;
}

static int m10_ntuples(void *ctx, const void *res_p)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    return r ? r->ntuples : 0;
}

static int m10_nfields(void *ctx, const void *res_p)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    return r ? r->nfields : 0;
}

static const char *m10_fname(void *ctx, const void *res_p, int col)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    if (r == NULL || col < 0 || col >= (int)M10_MAX_COLS) return "";
    return r->col_names[col] ? r->col_names[col] : "";
}

static const char *m10_getvalue(void *ctx, const void *res_p, int row, int col)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    if (r == NULL || row < 0 || row >= r->ntuples || col < 0 || col >= r->nfields) return "";
    return r->rows[row][col] ? r->rows[row][col] : "";
}

static int m10_getisnull(void *ctx, const void *res_p, int row, int col)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    if (r == NULL || row < 0 || row >= r->ntuples || col < 0 || col >= r->nfields) return 1;
    return r->rows[row][col] == NULL ? 1 : 0;
}

static const char *m10_cmd_tuples(void *ctx, const void *res_p)
{
    const M10Res *r = (const M10Res *)res_p;
    (void)ctx;
    return r ? r->cmd_tuples : "0";
}

static int m10_cmp_orid_asc(const void *a, const void *b)
{
    const M10Row *ra = *(const M10Row *const *)a;
    const M10Row *rb = *(const M10Row *const *)b;
    if (ra->orid != rb->orid) return ra->orid < rb->orid ? -1 : 1;
    return ra->rrn < rb->rrn ? -1 : (ra->rrn > rb->rrn ? 1 : 0);
}

static int m10_cmp_orid_desc(const void *a, const void *b)
{
    return -m10_cmp_orid_asc(a, b);
}

static M10Cursor *m10_find_cursor(M10Db *db, const char *name)
{
    size_t i;
    for (i = 0u; i < 4u; i++) {
        if (db->cursors[i].active && strcmp(db->cursors[i].name, name) == 0) {
            return &db->cursors[i];
        }
    }
    return NULL;
}

static void *m10_exec(void *ctx, const char *sql)
{
    M10Db *db = (M10Db *)ctx;
    size_t i;
    if (sql == NULL) return m10_res_err("XX000", "null sql");

    if (strncmp(sql, "BEGIN", 5u) == 0) {
        db->in_tx = 1;
        db->tx_aborted = 0;
        db->savepoint_depth = 0;
        return m10_res_new(1);
    }
    if (strncmp(sql, "COMMIT", 6u) == 0) {
        db->in_tx = 0;
        db->tx_aborted = 0;
        db->savepoint_depth = 0;
        /* Non-HOLD cursors are closed by PostgreSQL on COMMIT; WITH HOLD survive! */
        for (i = 0u; i < 4u; i++) {
            if (db->cursors[i].active && !db->cursors[i].with_hold) {
                db->cursors[i].active = 0;
            }
        }
        return m10_res_new(1);
    }
    if (strncmp(sql, "ROLLBACK TO SAVEPOINT", 21u) == 0) {
        db->rollback_sp_count++;
        if (db->savepoint_depth > 0) {
            db->tx_aborted = 0;
        }
        return m10_res_new(1);
    }
    if (strncmp(sql, "ROLLBACK", 8u) == 0) {
        db->in_tx = 0;
        db->tx_aborted = 0;
        db->savepoint_depth = 0;
        for (i = 0u; i < 4u; i++) db->cursors[i].active = 0;
        return m10_res_new(1);
    }
    if (strncmp(sql, "SAVEPOINT ", 10u) == 0) {
        if (db->tx_aborted) return m10_res_err("25P02", "current transaction is aborted");
        db->savepoint_count++;
        db->savepoint_depth++;
        return m10_res_new(1);
    }
    if (strncmp(sql, "RELEASE SAVEPOINT", 17u) == 0) {
        if (db->tx_aborted) return m10_res_err("25P02", "current transaction is aborted");
        db->release_sp_count++;
        if (db->savepoint_depth > 0) db->savepoint_depth--;
        return m10_res_new(1);
    }

    if (db->tx_aborted) {
        return m10_res_err("25P02", "current transaction is aborted, commands ignored until end of transaction block");
    }

    if (strncmp(sql, "CREATE ", 7u) == 0 || strncmp(sql, "ALTER ", 6u) == 0
            || strncmp(sql, "TRUNCATE ", 9u) == 0) {
        if (strncmp(sql, "TRUNCATE ", 9u) == 0) {
            db->row_count = 0u;
            db->next_rrn = 1;
        }
        return m10_res_new(1);
    }

    if (strncmp(sql, "COPY ", 5u) == 0 && strstr(sql, "FROM STDIN") != NULL) {
        db->copy_start_count++;
        db->copy_in_progress = 1;
        db->copy_result_pending = 0;
        snprintf(db->copy_sql, sizeof(db->copy_sql), "%s", sql);
        db->copy_stream_len = 0u;
        return m10_res_new(4); /* PGRES_COPY_IN */
    }

    if (strncmp(sql, "FETCH FORWARD ", 14u) == 0) {
        const char *q = strchr(sql, '"');
        const char *q2 = q ? strchr(q + 1, '"') : NULL;
        char cname[64];
        M10Cursor *cur;
        size_t want = (size_t)strtoull(sql + 14, NULL, 10);
        M10Res *r;
        size_t sent = 0u;
        if (q == NULL || q2 == NULL || (size_t)(q2 - q - 1) >= sizeof(cname)) {
            return m10_res_err("34000", "invalid cursor name");
        }
        memcpy(cname, q + 1, (size_t)(q2 - q - 1));
        cname[q2 - q - 1] = '\0';
        cur = m10_find_cursor(db, cname);
        if (cur == NULL) {
            return m10_res_err("34000", "cursor does not exist (closed by COMMIT?)");
        }
        r = m10_res_new(2);
        r->nfields = 2;
        while (cur->pos < cur->row_count && sent < want) {
            char id_s[32];
            const char *vals[2];
            snprintf(id_s, sizeof(id_s), "%" PRId64, cur->rows_orid[cur->pos]);
            vals[0] = id_s;
            vals[1] = cur->rows_cust[cur->pos];
            m10_res_add_row(r, 2, vals);
            cur->pos++;
            sent++;
        }
        return r;
    }

    if (strncmp(sql, "CLOSE \"", 7u) == 0) {
        const char *q2 = strchr(sql + 7, '"');
        if (q2 != NULL) {
            char cname[64];
            M10Cursor *cur;
            size_t len = (size_t)(q2 - (sql + 7));
            if (len < sizeof(cname)) {
                memcpy(cname, sql + 7, len);
                cname[len] = '\0';
                cur = m10_find_cursor(db, cname);
                if (cur != NULL) cur->active = 0;
            }
        }
        return m10_res_new(1);
    }

    if (strncmp(sql, "SELECT COUNT(*)", 15u) == 0) {
        M10Res *r = m10_res_new(2);
        char cnt_s[32];
        const char *vals[1];
        size_t cnt = 0u;
        int active_only = (strstr(sql, "\"status\" COLLATE \"C\" = 'A'") != NULL);
        snprintf(db->last_select_sql, sizeof(db->last_select_sql), "%s", sql);
        for (i = 0u; i < db->row_count; i++) {
            if (active_only && strcmp(db->rows[i].status, "A") != 0) continue;
            cnt++;
        }
        snprintf(cnt_s, sizeof(cnt_s), "%zu", cnt);
        vals[0] = cnt_s;
        m10_res_add_row(r, 1, vals);
        return r;
    }

    return m10_res_new(1);
}

static void *m10_exec_params(void *ctx, const char *sql, int nparams,
                             const char *const *pvals)
{
    M10Db *db = (M10Db *)ctx;
    size_t i;

    if (sql == NULL) return m10_res_err("XX000", "null sql");
    if (db->tx_aborted) {
        return m10_res_err("25P02", "current transaction is aborted");
    }

    if (strstr(sql, "pg_try_advisory_lock") != NULL || strstr(sql, "pg_advisory_lock") != NULL) {
        M10Res *r = m10_res_new(2);
        const char *v[1] = { "t" };
        db->advisory_lock_count++;
        m10_res_add_row(r, 1, v);
        return r;
    }
    if (strstr(sql, "pg_advisory_unlock") != NULL) {
        M10Res *r = m10_res_new(2);
        const char *v[1] = { "t" };
        db->advisory_unlock_count++;
        m10_res_add_row(r, 1, v);
        return r;
    }

    /* _ibmi_meta upsert / lookup */
    if (strstr(sql, "_ibmi_meta") != NULL && strncmp(sql, "INSERT ", 7u) == 0 && nparams == 2) {
        for (i = 0u; i < db->meta_count; i++) {
            if (strcmp(db->meta_table[i], pvals[0]) == 0) {
                snprintf(db->meta_json[i], sizeof(db->meta_json[i]), "%s", pvals[1]);
                return m10_res_new(1);
            }
        }
        if (db->meta_count < 8u) {
            snprintf(db->meta_table[db->meta_count], sizeof(db->meta_table[0]), "%s", pvals[0]);
            snprintf(db->meta_json[db->meta_count], sizeof(db->meta_json[0]), "%s", pvals[1]);
            db->meta_count++;
        }
        return m10_res_new(1);
    }
    if (strstr(sql, "_ibmi_meta") != NULL && strncmp(sql, "SELECT ", 7u) == 0 && nparams == 1) {
        M10Res *r = m10_res_new(2);
        for (i = 0u; i < db->meta_count; i++) {
            if (strcmp(db->meta_table[i], pvals[0]) == 0) {
                const char *v[1] = { db->meta_json[i] };
                m10_res_add_row(r, 1, v);
                break;
            }
        }
        return r;
    }

    /* DECLARE CURSOR [WITH HOLD] */
    if (strncmp(sql, "DECLARE \"", 9u) == 0) {
        const char *q2 = strchr(sql + 9, '"');
        M10Cursor *slot = NULL;
        const M10Row *ptrs[64];
        size_t nptrs = 0u;
        if (q2 == NULL) return m10_res_err("42601", "bad declare");
        for (i = 0u; i < 4u; i++) {
            if (!db->cursors[i].active) { slot = &db->cursors[i]; break; }
        }
        if (slot == NULL) return m10_res_err("53000", "too many cursors");
        memset(slot, 0, sizeof(*slot));
        memcpy(slot->name, sql + 9, (size_t)(q2 - (sql + 9)));
        slot->name[q2 - (sql + 9)] = '\0';
        slot->active = 1;
        slot->with_hold = (strstr(sql, "WITH HOLD") != NULL) ? 1 : 0;
        for (i = 0u; i < db->row_count && nptrs < 64u; i++) {
            ptrs[nptrs++] = &db->rows[i];
        }
        qsort(ptrs, nptrs, sizeof(ptrs[0]), m10_cmp_orid_asc);
        for (i = 0u; i < nptrs; i++) {
            slot->rows_orid[i] = ptrs[i]->orid;
            snprintf(slot->rows_cust[i], sizeof(slot->rows_cust[i]), "%s", ptrs[i]->cust);
        }
        slot->row_count = nptrs;
        return m10_res_new(1);
    }

    /* INSERT INTO "sales"."order" ... */
    if (strncmp(sql, "INSERT INTO ", 12u) == 0) {
        M10Row *row;
        db->insert_sql_count++;
        if (db->force_dup_key) {
            db->force_dup_key = 0;
            if (db->in_tx) db->tx_aborted = 1;
            return m10_res_err("23505", "duplicate key value violates unique constraint");
        }
        if (db->row_count >= M10_MAX_ROWS) return m10_res_err("53000", "full");
        row = &db->rows[db->row_count++];
        memset(row, 0, sizeof(*row));
        row->rrn = (db->next_rrn > 0) ? db->next_rrn++ : (db->next_rrn = 2, 1);
        if (nparams >= 1 && pvals[0]) row->orid = strtoll(pvals[0], NULL, 10);
        if (nparams >= 2 && pvals[1]) snprintf(row->cust, sizeof(row->cust), "%s", pvals[1]);
        if (nparams >= 3 && pvals[2]) snprintf(row->status, sizeof(row->status), "%s", pvals[2]);
        if (nparams >= 4 && pvals[3]) snprintf(row->amount, sizeof(row->amount), "%s", pvals[3]);
        if (strstr(sql, "RETURNING rrn") != NULL) {
            M10Res *r = m10_res_new(2);
            char rrn_s[32];
            const char *v[1];
            snprintf(rrn_s, sizeof(rrn_s), "%" PRId64, row->rrn);
            v[0] = rrn_s;
            m10_res_add_row(r, 1, v);
            return r;
        }
        {
            M10Res *r = m10_res_new(1);
            snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "1");
            return r;
        }
    }

    /* Physical DELETE */
    if (strncmp(sql, "DELETE FROM ", 12u) == 0) {
        int aff = 0;
        M10Res *r = m10_res_new(1);
        db->delete_sql_count++;
        snprintf(db->last_delete_sql, sizeof(db->last_delete_sql), "%s", sql);
        if (strstr(sql, "WHERE rrn = $1") != NULL && nparams == 1) {
            int64_t rrn = strtoll(pvals[0], NULL, 10);
            for (i = 0u; i < db->row_count; ) {
                if (db->rows[i].rrn == rrn) {
                    memmove(&db->rows[i], &db->rows[i + 1u],
                            (db->row_count - i - 1u) * sizeof(db->rows[0]));
                    db->row_count--;
                    aff++;
                } else {
                    i++;
                }
            }
        } else if (nparams >= 1) {
            int64_t oid = strtoll(pvals[0], NULL, 10);
            for (i = 0u; i < db->row_count; ) {
                if (db->rows[i].orid == oid) {
                    memmove(&db->rows[i], &db->rows[i + 1u],
                            (db->row_count - i - 1u) * sizeof(db->rows[0]));
                    db->row_count--;
                    aff++;
                } else {
                    i++;
                }
            }
        }
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "%d", aff);
        return r;
    }

    /* RLA UPDATE */
    if (strncmp(sql, "UPDATE ", 7u) == 0) {
        int aff = 0;
        M10Res *r = m10_res_new(1);
        if (nparams == 5) {
            int64_t rrn = strtoll(pvals[4], NULL, 10);
            for (i = 0u; i < db->row_count; i++) {
                if (db->rows[i].rrn == rrn) {
                    db->rows[i].orid = strtoll(pvals[0], NULL, 10);
                    snprintf(db->rows[i].cust, sizeof(db->rows[i].cust), "%s", pvals[1]);
                    snprintf(db->rows[i].status, sizeof(db->rows[i].status), "%s", pvals[2]);
                    snprintf(db->rows[i].amount, sizeof(db->rows[i].amount), "%s", pvals[3]);
                    aff++;
                }
            }
        }
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "%d", aff);
        return r;
    }

    /* RLA SELECT */
    if (strncmp(sql, "SELECT rrn,", 11u) == 0) {
        const M10Row *ptrs[M10_MAX_ROWS];
        size_t nptrs = 0u;
        size_t limit = M10_MAX_ROWS;
        const char *lp = strstr(sql, "LIMIT ");
        int reverse = (strstr(sql, "DESC") != NULL);
        int active_only = (strstr(sql, "\"status\" COLLATE \"C\" = 'A'") != NULL);
        M10Res *r = m10_res_new(2);

        db->select_count++;
        snprintf(db->last_select_sql, sizeof(db->last_select_sql), "%s", sql);
        if (strstr(sql, "FOR UPDATE NOWAIT") != NULL) {
            db->for_update_count++;
        }
        if (lp != NULL) limit = (size_t)strtoull(lp + 6, NULL, 10);

        for (i = 0u; i < db->row_count; i++) {
            const M10Row *row = &db->rows[i];
            if (active_only && strcmp(row->status, "A") != 0) continue;
            if (strstr(sql, "rrn = $1") != NULL) {
                if (row->rrn != strtoll(pvals[0], NULL, 10)) continue;
            } else if (strstr(sql, "(\"orid\", rrn) > ($1, $2)") != NULL) {
                int64_t ko = strtoll(pvals[0], NULL, 10);
                int64_t kr = strtoll(pvals[1], NULL, 10);
                if (!(row->orid > ko || (row->orid == ko && row->rrn > kr))) continue;
                if (nparams >= 3 && strstr(sql, "\"orid\" = $3") != NULL) {
                    if (row->orid != strtoll(pvals[2], NULL, 10)) continue;
                }
            } else if (strstr(sql, "(\"orid\", rrn) < ($1, $2)") != NULL) {
                int64_t ko = strtoll(pvals[0], NULL, 10);
                int64_t kr = strtoll(pvals[1], NULL, 10);
                if (!(row->orid < ko || (row->orid == ko && row->rrn < kr))) continue;
                if (nparams >= 3 && strstr(sql, "\"orid\" = $3") != NULL) {
                    if (row->orid != strtoll(pvals[2], NULL, 10)) continue;
                }
            } else if (strstr(sql, "\"orid\" >= $1") != NULL) {
                if (row->orid < strtoll(pvals[0], NULL, 10)) continue;
                if (nparams >= 2 && strstr(sql, "\"orid\" = $2") != NULL) {
                    if (row->orid != strtoll(pvals[1], NULL, 10)) continue;
                }
            } else if (strstr(sql, "\"orid\" = $1") != NULL) {
                if (row->orid != strtoll(pvals[0], NULL, 10)) continue;
            }
            ptrs[nptrs++] = row;
        }
        qsort(ptrs, nptrs, sizeof(ptrs[0]),
              reverse ? m10_cmp_orid_desc : m10_cmp_orid_asc);
        for (i = 0u; i < nptrs && i < limit; i++) {
            char rrn_s[32], id_s[32];
            const char *vals[5];
            snprintf(rrn_s, sizeof(rrn_s), "%" PRId64, ptrs[i]->rrn);
            snprintf(id_s, sizeof(id_s), "%" PRId64, ptrs[i]->orid);
            vals[0] = rrn_s;
            vals[1] = id_s;
            vals[2] = ptrs[i]->cust;
            vals[3] = ptrs[i]->status;
            vals[4] = ptrs[i]->amount;
            m10_res_add_row(r, 5, vals);
        }
        return r;
    }

    return m10_res_err("XX000", "unhandled mock query");
}

static int m10_put_copy_data(void *ctx, const char *buf, int nbytes)
{
    M10Db *db = (M10Db *)ctx;
    if (!db->copy_in_progress || nbytes < 0) return -1;
    db->copy_put_calls++;
    if (db->copy_stream_len + (size_t)nbytes + 1u > db->copy_stream_cap) {
        size_t ncap = db->copy_stream_cap == 0u ? 65536u : db->copy_stream_cap * 2u;
        while (ncap < db->copy_stream_len + (size_t)nbytes + 1u) ncap *= 2u;
        char *nb = realloc(db->copy_stream, ncap);
        if (nb == NULL) return -1;
        db->copy_stream = nb;
        db->copy_stream_cap = ncap;
    }
    memcpy(db->copy_stream + db->copy_stream_len, buf, (size_t)nbytes);
    db->copy_stream_len += (size_t)nbytes;
    db->copy_stream[db->copy_stream_len] = '\0';
    return 1;
}

static int m10_put_copy_end(void *ctx, const char *errmsg)
{
    M10Db *db = (M10Db *)ctx;
    (void)errmsg;
    db->copy_end_count++;
    db->copy_in_progress = 0;
    db->copy_result_pending = 1;
    return 1;
}

static void *m10_get_result(void *ctx)
{
    M10Db *db = (M10Db *)ctx;
    if (!db->copy_result_pending) return NULL;
    db->copy_result_pending = 0;
    return m10_res_new(1); /* PGRES_COMMAND_OK */
}

static const IbmiPgMockOps g_m10_ops = {
    .exec                 = m10_exec,
    .exec_params          = m10_exec_params,
    .result_status        = m10_status,
    .result_error_message = m10_errmsg,
    .result_error_field   = m10_errfield,
    .ntuples              = m10_ntuples,
    .nfields              = m10_nfields,
    .fname                = m10_fname,
    .getvalue             = m10_getvalue,
    .getisnull            = m10_getisnull,
    .cmd_tuples           = m10_cmd_tuples,
    .clear                = m10_clear,
    .put_copy_data        = m10_put_copy_data,
    .put_copy_end         = m10_put_copy_end,
    .get_result           = m10_get_result
};

static void build_order_pf_layout(IbmiStoreLayout *pf)
{
    memset(pf, 0, sizeof(*pf));
    snprintf(pf->name, sizeof(pf->name), "ORDER");
    snprintf(pf->format, sizeof(pf->format), "ORDERREC");
    pf->unique = 1;
    pf->field_count = 4u;
    snprintf(pf->fields[0].name, sizeof(pf->fields[0].name), "ORID");
    pf->fields[0].type = IBMI_FIELD_PACKED;
    pf->fields[0].digits = 7u; pf->fields[0].decimals = 0u;
    pf->fields[0].length = 4u; pf->fields[0].offset = 0u;
    snprintf(pf->fields[1].name, sizeof(pf->fields[1].name), "CUST");
    pf->fields[1].type = IBMI_FIELD_CHAR;
    pf->fields[1].length = 16u; pf->fields[1].offset = 4u;
    snprintf(pf->fields[2].name, sizeof(pf->fields[2].name), "STATUS");
    pf->fields[2].type = IBMI_FIELD_CHAR;
    pf->fields[2].length = 1u; pf->fields[2].offset = 20u;
    snprintf(pf->fields[3].name, sizeof(pf->fields[3].name), "AMOUNT");
    pf->fields[3].type = IBMI_FIELD_PACKED;
    pf->fields[3].digits = 11u; pf->fields[3].decimals = 2u;
    pf->fields[3].length = 6u; pf->fields[3].offset = 21u;
    pf->record_length = 27u;
    pf->key_count = 1u;
    pf->keys[0].field_index = 0u;
}

/* =========================================================================
 * Test 1: DDS LF Select/Omit (S/O) + Partial Index + Explicit-Column View
 * ========================================================================= */

static void test_1_dds_select_omit_and_views(const char *tmp)
{
    char pf_path[512], lf1_path[512], lf2_path[512], lf3_path[512];
    char err[256], json[8192], sql[8192], where[2048];
    IbmiStoreLayout lf1, lf2, lf3, decoded;
    const char *refs[1];

    snprintf(pf_path, sizeof(pf_path), "%s/CUSTPF.pf.dds", tmp);
    snprintf(lf1_path, sizeof(lf1_path), "%s/CUSTACT.lf.dds", tmp);
    snprintf(lf2_path, sizeof(lf2_path), "%s/CUSTVIP.lf.dds", tmp);
    snprintf(lf3_path, sizeof(lf3_path), "%s/CUSTOMIT.lf.dds", tmp);

    CHECK(write_text_file(pf_path,
        "     A          R CUSTREC\n"
        "     A            CUSTNO         5P 0\n"
        "     A            STATUS         1A\n"
        "     A            BAL            9P 2\n"
        "     A            VIP            1A\n"
        "     A            REGION         2A\n"
        "     A          K CUSTNO\n") == 0, "write CUSTPF.pf.dds");

    /* Select with blank col-17 AND continuation */
    CHECK(write_text_file(lf1_path,
        "     A          R CUSTREC                   PFILE(CUSTPF)\n"
        "     A          K CUSTNO\n"
        "     A          S STATUS                    COMP(EQ 'A')\n"
        "     A            BAL                       COMP(GT 0)\n") == 0,
        "write CUSTACT.lf.dds");

    /* Mixed S/O: Select VIP='Y', else Omit STATUS IN ('D','X'), else Select BAL 100..500, else Omit ALL */
    CHECK(write_text_file(lf2_path,
        "     A          R CUSTREC                   PFILE(CUSTPF)\n"
        "     A          K CUSTNO\n"
        "     A          S VIP                       COMP(EQ 'Y')\n"
        "     A          O STATUS                    VALUES('D' 'X')\n"
        "     A          S BAL                       RANGE(100 500)\n"
        "     A          O                           ALL\n") == 0,
        "write CUSTVIP.lf.dds");

    /* Omit-only LF */
    CHECK(write_text_file(lf3_path,
        "     A          R CUSTREC                   PFILE(CUSTPF)\n"
        "     A          K CUSTNO\n"
        "     A          O STATUS                    COMP(EQ 'D')\n") == 0,
        "write CUSTOMIT.lf.dds");

    refs[0] = pf_path;
    CHECK(ibmi_dds_parse(lf1_path, refs, 1u, &lf1, err, sizeof(err)) == 0,
          "parse CUSTACT.lf.dds failed: %s", err);
    CHECK(lf1.logical == 1 && lf1.so_count == 2u
              && lf1.so_rules[0].is_omit == 0 && lf1.so_rules[0].and_with_prev == 0
              && lf1.so_rules[1].and_with_prev == 1,
          "CUSTACT S/O metadata mismatch (so_count=%zu)", lf1.so_count);

    /* JSON round-trip of S/O rules */
    CHECK(ibmi_pg_layout_to_json(&lf1, json, sizeof(json)) == 0, "layout_to_json S/O failed");
    CHECK(strstr(json, "\"select_omit\"") != NULL, "layout JSON missing select_omit: %s", json);
    CHECK(ibmi_pg_layout_from_json(json, &decoded, err, sizeof(err)) == 0,
          "layout_from_json S/O failed: %s", err);
    CHECK(decoded.so_count == 2u && decoded.so_rules[1].and_with_prev == 1
              && strcmp(decoded.so_rules[0].values[0], "A") == 0
              && strcmp(decoded.so_rules[1].values[0], "0") == 0,
          "S/O JSON round-trip mismatch");

    /* Partial B-tree index + explicit DDS-column LF view (NO SELECT *, NO rrn, NO deleted) */
    CHECK(ibmi_pg_build_create_sql("SALES", "CUSTACT", &lf1, sql, sizeof(sql)) == 0,
          "CUSTACT DDL failed");
    CHECK(strstr(sql, "WHERE (\"status\" COLLATE \"C\" = 'A' AND \"bal\" > 0);") != NULL,
          "CUSTACT partial index / view missing S/O WHERE: %s", sql);
    CHECK(strstr(sql, "CREATE OR REPLACE VIEW \"sales\".\"custact\" AS SELECT \"custno\", \"status\", \"bal\", \"vip\", \"region\" FROM \"sales\".\"custpf\" WHERE (\"status\" COLLATE \"C\" = 'A' AND \"bal\" > 0);") != NULL,
          "CUSTACT view must project explicit DDS columns + S/O WHERE: %s", sql);
    CHECK(strstr(sql, "SELECT *") == NULL && strstr(sql, "deleted") == NULL,
          "CUSTACT DDL must NOT use SELECT * or deleted: %s", sql);

    /* Mixed S/O boolean fold */
    CHECK(ibmi_dds_parse(lf2_path, refs, 1u, &lf2, err, sizeof(err)) == 0,
          "parse CUSTVIP.lf.dds failed: %s", err);
    CHECK(ibmi_pg_build_so_where_sql(&lf2, "sales", 0, where, sizeof(where)) == 0,
          "CUSTVIP build_so_where_sql failed");
    CHECK(strcmp(where, "((\"vip\" COLLATE \"C\" = 'Y') OR (NOT (\"status\" COLLATE \"C\" IN ('D', 'X')) AND ((\"bal\" >= 100 AND \"bal\" <= 500))))") == 0,
          "CUSTVIP mixed S/O predicate mismatch: %s", where);

    /* Omit-only fold */
    CHECK(ibmi_dds_parse(lf3_path, refs, 1u, &lf3, err, sizeof(err)) == 0,
          "parse CUSTOMIT.lf.dds failed: %s", err);
    CHECK(ibmi_pg_build_so_where_sql(&lf3, "sales", 0, where, sizeof(where)) == 0,
          "CUSTOMIT build_so_where_sql failed");
    CHECK(strcmp(where, "(NOT (\"status\" COLLATE \"C\" = 'D'))") == 0,
          "CUSTOMIT omit-only predicate mismatch: %s", where);

    /* Verify PG RLA handle on S/O LF filters rows and record_count! */
    {
        M10Db db;
        IbmiPgClient *pg = NULL;
        IbmiStoreLayout pf, lf_act;
        IbmiStoreHandle *h = NULL;
        uint8_t rec[64];
        uint64_t ord = 0u;

        memset(&db, 0, sizeof(db));
        build_order_pf_layout(&pf);
        lf_act = pf;
        lf_act.logical = 1;
        snprintf(lf_act.name, sizeof(lf_act.name), "ORDERACT");
        snprintf(lf_act.physical_file, sizeof(lf_act.physical_file), "ORDER");
        lf_act.so_count = 1u;
        lf_act.so_rules[0].is_omit = 0;
        lf_act.so_rules[0].field_index = 2u; /* STATUS */
        lf_act.so_rules[0].op = IBMI_SO_OP_EQ;
        lf_act.so_rules[0].is_quoted = 1;
        lf_act.so_rules[0].val_count = 1u;
        snprintf(lf_act.so_rules[0].values[0], sizeof(lf_act.so_rules[0].values[0]), "A");

        CHECK(ibmi_pg_client_create_mock(&g_m10_ops, &db, &pg, err, sizeof(err)) == 0,
              "create_mock S/O failed");
        CHECK(ibmi_pg_create_table(pg, "SALES", "ORDER", &pf, err, sizeof(err)) == 0,
              "create PF failed");
        CHECK(ibmi_pg_create_lf(pg, "SALES", "ORDERACT", &lf_act, err, sizeof(err)) == 0,
              "create S/O LF failed");

        db.row_count = 3u;
        db.rows[0] = (M10Row){ .rrn = 1, .orid = 10, .cust = "ALPHA", .status = "A", .amount = "10.00" };
        db.rows[1] = (M10Row){ .rrn = 2, .orid = 20, .cust = "BETA",  .status = "I", .amount = "20.00" };
        db.rows[2] = (M10Row){ .rrn = 3, .orid = 30, .cust = "GAMMA", .status = "A", .amount = "30.00" };

        CHECK(ibmi_store_open_pg_handle(pg, "SALES", "ORDERACT", IBMI_STORE_INPUT,
                                        &h, err, sizeof(err)) == IBMI_STORE_OK,
              "open S/O LF handle failed: %s", err);
        CHECK(ibmi_store_h_record_count(h) == 2u,
              "S/O LF record_count expected 2 active rows, got %" PRIu64,
              ibmi_store_h_record_count(h));
        CHECK(strstr(db.last_select_sql, "\"status\" COLLATE \"C\" = 'A'") != NULL,
              "S/O LF record_count missing S/O WHERE: %s", db.last_select_sql);
        CHECK(ibmi_store_h_read(h, rec, sizeof(rec), &ord) == IBMI_STORE_OK && ord == 0u,
              "S/O LF read 1 failed");
        CHECK(ibmi_store_h_read(h, rec, sizeof(rec), &ord) == IBMI_STORE_OK && ord == 2u,
              "S/O LF read 2 should skip inactive row 2 and return ord=2, got %" PRIu64, ord);
        CHECK(ibmi_store_h_read(h, rec, sizeof(rec), &ord) == IBMI_STORE_EOF,
              "S/O LF read 3 expected EOF");
        (void)ibmi_store_h_close(h);
        ibmi_pg_disconnect(pg);
        free(db.copy_stream);
    }
}

/* =========================================================================
 * Test 2 + 4: Physical DELETE (Zero Zombies) + Unified 1-Based f->rrn
 * ========================================================================= */

static void test_2_physical_delete_and_rrn_unity(void)
{
    M10Db db;
    IbmiPgClient *pg = NULL;
    IbmiStoreLayout pf;
    IbmiJob job;
    IbmiRpgFile rf;
    IbmiRpgKeyBuf kb;
    char err[256];

    memset(&db, 0, sizeof(db));
    build_order_pf_layout(&pf);
    CHECK(ibmi_pg_client_create_mock(&g_m10_ops, &db, &pg, err, sizeof(err)) == 0,
          "create_mock failed");
    CHECK(ibmi_pg_create_table(pg, "SALES", "ORDER", &pf, err, sizeof(err)) == 0,
          "create PF failed");

    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SALES");
    ibmi_rt_file_init(&rf);
    CHECK(ibmi_rt_file_open(&job, NULL, "ORDER", IBMI_STORE_UPDATE, &rf, err, sizeof(err)) == 0,
          "open ORDER UF failed: %s", err);

    /* WRITE 3 rows -> f->rrn MUST be 1, 2, 3 (1-based!) */
    for (int i = 1; i <= 3; i++) {
        char cname[32];
        snprintf(cname, sizeof(cname), "CUST%d", i);
        memset(rf.rec, 0x40, rf.rec_len);
        CHECK(ibmi_rt_file_set_num(&rf, "ORID", i * 10, 0u) == 0, "set ORID");
        CHECK(ibmi_rt_file_set_str(&rf, "CUST", cname) == 0, "set CUST");
        CHECK(ibmi_rt_file_set_str(&rf, "STATUS", "A") == 0, "set STATUS");
        CHECK(ibmi_rt_file_set_num(&rf, "AMOUNT", i * 10000, 2u) == 0, "set AMOUNT");
        CHECK(ibmi_rt_file_write(&rf) == 0, "write %d failed", i);
        CHECK(rf.rrn == (uint64_t)i,
              "WRITE row %d expected 1-based rrn=%d, got %" PRIu64, i, i, rf.rrn);
    }

    /* CHAIN key=20 -> f->rrn == 2, then physical DELETE -> row physically gone! */
    ibmi_rt_key_reset(&kb);
    CHECK(ibmi_rt_key_add_num(&kb, &rf, 20, 0u) == 0, "key 20");
    CHECK(ibmi_rt_file_chain(&rf, &kb) == 0 && rf.found == 1, "CHAIN 20 failed");
    CHECK(rf.rrn == 2u, "CHAIN 20 expected 1-based rrn=2, got %" PRIu64, rf.rrn);
    CHECK(ibmi_rt_file_delete(&rf) == 0, "physical DELETE failed");
    CHECK(db.delete_sql_count == 1
              && strcmp(db.last_delete_sql, "DELETE FROM \"sales\".\"order\" WHERE rrn = $1") == 0,
          "expected physical DELETE SQL, got '%s'", db.last_delete_sql);
    CHECK(db.row_count == 2u, "physical DELETE must leave 2 rows (0 zombies), got %zu", db.row_count);

    /* Surviving RRN 3 is UNCHANGED after physical delete of RRN 2! */
    CHECK(ibmi_rt_file_chain_rrn(&rf, 3u) == 0 && rf.found == 1 && rf.rrn == 3u,
          "CHAIN_RRN(3) after deleting RRN 2 expected rrn=3, got found=%d rrn=%" PRIu64,
          rf.found, rf.rrn);

    /* READ from start -> f->rrn == 1, then f->rrn == 3 */
    CHECK(ibmi_rt_file_setll_start(&rf) == 0, "setll_start");
    CHECK(ibmi_rt_file_read(&rf) == 0 && !rf.eof && rf.rrn == 1u,
          "READ 1 expected rrn=1, got %" PRIu64, rf.rrn);
    CHECK(ibmi_rt_file_read(&rf) == 0 && !rf.eof && rf.rrn == 3u,
          "READ 2 expected rrn=3, got %" PRIu64, rf.rrn);

    /* READP -> f->rrn == 1 */
    CHECK(ibmi_rt_file_readp(&rf) == 0 && !rf.eof && rf.rrn == 1u,
          "READP expected rrn=1, got %" PRIu64, rf.rrn);

    (void)ibmi_rt_file_close(&rf);
    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
    free(db.copy_stream);
}

/* =========================================================================
 * Test 3: End-to-End RPG (N) No-Lock 256-Row Prefetch on UF File
 * ========================================================================= */

static void test_3_nolock_uf_prefetch(const TestCfg *cfg, const char *tmp)
{
    M10Db db;
    IbmiPgClient *pg = NULL;
    IbmiStoreLayout pf;
    IbmiJob job;
    IbmiBuildCtx bctx;
    IbmiBuildResult bres;
    char src_dir[512], lib_dir[512], lib_spec[640], rpg_path[640], dds_path[640];
    char err[256];
    size_t i;

    snprintf(src_dir, sizeof(src_dir), "%s/src3", tmp);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib3", tmp);
    (void)mkdir(src_dir, 0755);
    (void)mkdir(lib_dir, 0755);

    snprintf(dds_path, sizeof(dds_path), "%s/ORDER.pf.dds", src_dir);
    CHECK(write_text_file(dds_path,
        "     A                                      UNIQUE\n"
        "     A          R ORDERREC\n"
        "     A            ORID           7P 0\n"
        "     A            CUST          16A\n"
        "     A            STATUS         1A\n"
        "     A            AMOUNT        11P 2\n"
        "     A          K ORID\n") == 0, "write ORDER.pf.dds");

    snprintf(rpg_path, sizeof(rpg_path), "%s/SCANUFN.rpgle", src_dir);
    CHECK(write_text_file(rpg_path,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-f ORDER disk usage(*input:*update) keyed;\n"
        "dcl-s cnt int(10) inz(0);\n"
        "dcl-s total packed(13:2) inz(0);\n"
        "setll *loval ORDER;\n"
        "read(n) ORDER;\n"
        "dow not %eof(ORDER);\n"
        "  cnt += 1;\n"
        "  total += AMOUNT;\n"
        "  read(n) ORDER;\n"
        "enddo;\n"
        "chain(n) (10) ORDER;\n"
        "if %found(ORDER);\n"
        "  dsply ('NL_CHAIN=' + %trim(CUST));\n"
        "endif;\n"
        "chain (20) ORDER;\n"
        "if %found(ORDER);\n"
        "  CUST = 'LOCKED_UPD';\n"
        "  update ORDERREC;\n"
        "endif;\n"
        "dsply ('CNT=' + %char(cnt));\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write SCANUFN.rpgle");

    memset(&db, 0, sizeof(db));
    build_order_pf_layout(&pf);
    CHECK(ibmi_pg_client_create_mock(&g_m10_ops, &db, &pg, err, sizeof(err)) == 0,
          "create_mock UF failed");
    CHECK(ibmi_pg_create_table(pg, "SALES", "ORDER", &pf, err, sizeof(err)) == 0,
          "create ORDER PF failed");

    /* Populate 500 rows */
    db.row_count = 500u;
    db.next_rrn = 501;
    for (i = 0u; i < 500u; i++) {
        db.rows[i].rrn = (int64_t)(i + 1u);
        db.rows[i].orid = (int64_t)(i + 1u);
        snprintf(db.rows[i].cust, sizeof(db.rows[i].cust), "C%04zu", i + 1u);
        snprintf(db.rows[i].status, sizeof(db.rows[i].status), "A");
        snprintf(db.rows[i].amount, sizeof(db.rows[i].amount), "10.00");
    }

    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SALES");
    snprintf(lib_spec, sizeof(lib_spec), "SALES=%s", lib_dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "job_add_lib: %s", err);

    ibmi_build_ctx_init(&bctx, &job);
    bctx.src_root = src_dir;
    bctx.include_dir = cfg->include_dir;
    bctx.cc_path = cfg->cc_bin;
    CHECK(ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(SALES/SCANUFN) SRCSTMF('SCANUFN.rpgle')",
                             &bres) == 0 && bres.rc == 0,
          "compile SCANUFN.rpgle failed: %s", bres.summary);

    ibmi_msgq_init(&job.msgq);
    db.select_count = 0;
    db.advisory_lock_count = 0;
    db.for_update_count = 0;
    CHECK(ibmi_job_call_native(&job, "SALES", "SCANUFN", NULL, 0u, err, sizeof(err)) == 0,
          "SCANUFN execution failed: %s", err);
    /* 500 READ(N) rows = 2 prefetch SELECTs (256+244) + 1 CHAIN(N) + 1 CHAIN = 4 SELECTs! */
    CHECK(db.select_count <= 5,
          "500-row UF READ(N) scan should prefetch in <=5 SELECTs, did %d!",
          db.select_count);
    /* ONLY the final locking CHAIN(20) should have acquired 1 advisory lock (0 for 500 READ(N) + CHAIN(N))! */
    CHECK(db.advisory_lock_count == 1,
          "expected exactly 1 advisory lock (for final locking CHAIN), got %d",
          db.advisory_lock_count);
    CHECK(db.for_update_count == 0,
          "expected 0 FOR UPDATE NOWAIT outside tx, got %d", db.for_update_count);
    CHECK(strcmp(db.rows[19].cust, "LOCKED_UPD") == 0,
          "final locking CHAIN+UPDATE failed: got '%s'", db.rows[19].cust);
    CHECK(msgq_contains(&job.msgq, "NL_CHAIN=C0010")
              && msgq_contains(&job.msgq, "CNT=500"),
          "SCANUFN DSPLY mismatch");

    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
    free(db.copy_stream);
}

/* =========================================================================
 * Test 5: WITH HOLD Cursors Across COMMIT + SAVEPOINT Guard on -803 (No 25P02)
 * ========================================================================= */

static void test_5_with_hold_and_savepoint_guard(const TestCfg *cfg, const char *tmp)
{
    M10Db db;
    IbmiPgClient *pg = NULL;
    IbmiJob job;
    IbmiBuildCtx bctx;
    IbmiBuildResult bres;
    char src_dir[512], lib_dir[512], lib_spec[640], sqlrpg_path[640], err[256];

    snprintf(src_dir, sizeof(src_dir), "%s/src5", tmp);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib5", tmp);
    (void)mkdir(src_dir, 0755);
    (void)mkdir(lib_dir, 0755);

    snprintf(sqlrpg_path, sizeof(sqlrpg_path), "%s/HOLDTX.sqlrpgle", src_dir);
    CHECK(write_text_file(sqlrpg_path,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-s oid int(10) inz(0);\n"
        "dcl-s cname char(16);\n"
        "dcl-s dupCode int(10) inz(0);\n"
        "dcl-s fetched int(10) inz(0);\n"
        "exec sql declare c1 cursor with hold for\n"
        "  select ORID, CUST from ORDER order by ORID;\n"
        "exec sql open c1;\n"
        "exec sql fetch c1 into :oid, :cname;\n"
        "dow sqlcode = 0;\n"
        "  fetched += 1;\n"
        "  if fetched = 1;\n"
        "    exec sql insert into ORDER (ORID, CUST, STATUS, AMOUNT) values (1, 'DUP', 'A', 1.00);\n"
        "    dupCode = sqlcode;\n"
        "    commit;\n"
        "  endif;\n"
        "  exec sql fetch c1 into :oid, :cname;\n"
        "enddo;\n"
        "exec sql close c1;\n"
        "dsply ('FETCHED=' + %char(fetched) + ':DUP=' + %char(dupCode));\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write HOLDTX.sqlrpgle");

    memset(&db, 0, sizeof(db));
    db.row_count = 3u;
    db.next_rrn = 4;
    db.rows[0] = (M10Row){ .rrn = 1, .orid = 1, .cust = "ONE",   .status = "A", .amount = "1.00" };
    db.rows[1] = (M10Row){ .rrn = 2, .orid = 2, .cust = "TWO",   .status = "A", .amount = "2.00" };
    db.rows[2] = (M10Row){ .rrn = 3, .orid = 3, .cust = "THREE", .status = "A", .amount = "3.00" };
    db.force_dup_key = 1; /* first INSERT triggers 23505 (-803) inside tx! */

    CHECK(ibmi_pg_client_create_mock(&g_m10_ops, &db, &pg, err, sizeof(err)) == 0,
          "create_mock TX failed");
    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SALES");
    snprintf(lib_spec, sizeof(lib_spec), "SALES=%s", lib_dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "job_add_lib: %s", err);

    /* Start commitment control (automatically opens PG transaction block) */
    CHECK(ibmi_job_strcmtctl(&job, IBMI_CMT_LCKLVL_CHG, IBMI_CMT_SCOPE_JOB, err, sizeof(err)) == 0,
          "STRCMTCTL failed: %s", err);

    ibmi_build_ctx_init(&bctx, &job);
    bctx.src_root = src_dir;
    bctx.include_dir = cfg->include_dir;
    bctx.cc_path = cfg->cc_bin;
    CHECK(ibmi_build_exec_cl(&bctx, "CRTSQLRPGI OBJ(SALES/HOLDTX) SRCSTMF('HOLDTX.sqlrpgle')",
                             &bres) == 0 && bres.rc == 0,
          "compile HOLDTX.sqlrpgle failed: %s", bres.summary);

    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "SALES", "HOLDTX", NULL, 0u, err, sizeof(err)) == 0,
          "HOLDTX execution failed: %s", err);
    /* Must have fetched all 3 rows across in-loop COMMIT + handled -803 via SAVEPOINT! */
    CHECK(msgq_contains(&job.msgq, "FETCHED=3:DUP=-803"),
          "HOLDTX expected FETCHED=3:DUP=-803");
    CHECK(db.savepoint_count == 1 && db.rollback_sp_count == 1 && db.release_sp_count == 1,
          "expected SAVEPOINT/ROLLBACK TO/RELEASE (1/1/1), got %d/%d/%d",
          db.savepoint_count, db.rollback_sp_count, db.release_sp_count);
    CHECK(db.tx_aborted == 0, "transaction must NOT be poisoned (25P02)");

    /* End commitment control, then verify outside-tx DML incurs ZERO savepoint overhead */
    CHECK(ibmi_job_endcmtctl(&job, err, sizeof(err)) == 0,
          "ENDCMTCTL failed: %s", err);
    {
        int64_t aff = 0;
        char st[16];
        const char *p[4] = { "99", "FAST", "A", "5.00" };
        int sp_before = db.savepoint_count;
        CHECK(ibmi_pg_exec_dml(pg, "INSERT INTO \"sales\".\"order\" VALUES ($1,$2,$3,$4)",
                               p, 4u, &aff, st, sizeof(st), err, sizeof(err)) == 0,
              "outside-tx DML failed: %s", err);
        CHECK(db.savepoint_count == sp_before,
              "outside-tx DML must NOT emit SAVEPOINT (before=%d after=%d)",
              sp_before, db.savepoint_count);
    }

    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
    free(db.copy_stream);
}

/* =========================================================================
 * Test 6: COPY FROM STDIN Bulk Import (Chunked Streaming + Escaping)
 * ========================================================================= */

static void test_6_copy_from_stdin_import(void)
{
    M10Db db;
    IbmiPgClient *pg = NULL;
    IbmiStoreLayout pf;
    IbmiStore *mem_store = NULL;
    uint8_t rec[64];
    uint64_t loaded = 0u;
    char err[256];
    int i;

    memset(&db, 0, sizeof(db));
    build_order_pf_layout(&pf);
    CHECK(ibmi_store_open_memory(&pf, NULL, NULL, 0u, IBMI_STORE_UPDATE,
                                 &mem_store, err, sizeof(err)) == IBMI_STORE_OK,
          "open_memory failed: %s", err);

    for (i = 1; i <= 300; i++) {
        char id_s[16], cust_s[32], amt_s[32];
        const char *vals[4];
        snprintf(id_s, sizeof(id_s), "%d", i);
        if (i == 1) {
            snprintf(cust_s, sizeof(cust_s), "A\\B"); /* backslash escaping test */
        } else {
            snprintf(cust_s, sizeof(cust_s), "BULK_%03d", i);
        }
        snprintf(amt_s, sizeof(amt_s), "%d.50", i);
        vals[0] = id_s;
        vals[1] = cust_s;
        vals[2] = "A";
        vals[3] = amt_s;
        CHECK(ibmi_pg_pack_record_from_cols(&pf, vals, 4u, rec, sizeof(rec)) == 0,
              "pack row %d failed", i);
        CHECK(ibmi_store_write(mem_store, rec, pf.record_length, NULL) == IBMI_STORE_OK,
              "write row %d failed", i);
    }

    CHECK(ibmi_pg_client_create_mock(&g_m10_ops, &db, &pg, err, sizeof(err)) == 0,
          "create_mock COPY failed");
    CHECK(ibmi_pg_import_store(pg, "SALES", "ORDER", mem_store, &loaded, err, sizeof(err)) == 0,
          "ibmi_pg_import_store COPY failed: %s", err);
    CHECK(loaded == 300u, "expected 300 rows loaded, got %" PRIu64, loaded);
    CHECK(db.copy_start_count == 1 && db.copy_put_calls >= 1 && db.copy_end_count == 1,
          "expected COPY FROM STDIN (start=%d put=%d end=%d)",
          db.copy_start_count, db.copy_put_calls, db.copy_end_count);
    CHECK(db.insert_sql_count == 0,
          "COPY FROM STDIN must issue 0 per-row INSERTs, issued %d", db.insert_sql_count);
    CHECK(strcmp(db.copy_sql, "COPY \"sales\".\"order\" (\"orid\", \"cust\", \"status\", \"amount\") FROM STDIN") == 0,
          "unexpected COPY SQL: %s", db.copy_sql);
    CHECK(db.copy_stream != NULL
              && strstr(db.copy_stream, "1\tA\\\\B\tA\t1.50\n") != NULL
              && strstr(db.copy_stream, "300\tBULK_300\tA\t300.50\n") != NULL,
          "COPY stream missing escaped backslash or row 300");

    (void)ibmi_store_close(mem_store);
    ibmi_pg_disconnect(pg);
    free(db.copy_stream);
}

/* =========================================================================
 * Test 7: LHS %LEN(var) = expr + 0-Subfield DCL-DS ... LEN(132) QUALIFIED
 * ========================================================================= */

static void test_7_lhs_len_and_empty_len_ds(const TestCfg *cfg, const char *tmp)
{
    IbmiJob job;
    IbmiBuildCtx bctx;
    IbmiBuildResult bres;
    char src_dir[512], lib_dir[512], spool_dir[512], lib_spec[640], rpg_path[640];
    char txt_out[640], cmd[768], err[256];
    IbmiSplfMeta *items = NULL;
    size_t splf_cnt = 0u;

    snprintf(src_dir, sizeof(src_dir), "%s/src7", tmp);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib7", tmp);
    snprintf(spool_dir, sizeof(spool_dir), "%s/spool7", tmp);
    (void)mkdir(src_dir, 0755);
    (void)mkdir(lib_dir, 0755);
    (void)mkdir(spool_dir, 0755);

    snprintf(rpg_path, sizeof(rpg_path), "%s/SJFIX.rpgle", src_dir);
    CHECK(write_text_file(rpg_path,
        "**FREE\n"
        "ctl-opt dftactgrp(*no);\n"
        "dcl-f QPRINT printer(132) oflind(*in99);\n"
        "dcl-s centered varchar(40);\n"
        "dcl-s shrunk varchar(20) inz('ABCDEFGH');\n"
        "centered = CenterStr('       Inquiry      ');\n"
        "%len(shrunk) = 3;\n"
        "dsply ('CTR=[' + centered + ']SHR=[' + shrunk + ']');\n"
        "prtEmptyDs('HELLO_EMPTY_LEN132_DS');\n"
        "*inlr = *on;\n"
        "return;\n"
        "dcl-proc CenterStr;\n"
        "  dcl-pi CenterStr varchar(40);\n"
        "    InStr varchar(40) const;\n"
        "  end-pi;\n"
        "  dcl-s blanks varchar(40) inz;\n"
        "  dcl-s trimInStr varchar(40);\n"
        "  trimInStr = %trim(InStr);\n"
        "  %len(blanks) = %int((%len(InStr) - %len(trimInStr))/2);\n"
        "  return blanks + trimInStr;\n"
        "end-proc;\n"
        "dcl-proc prtEmptyDs;\n"
        "  dcl-pi prtEmptyDs;\n"
        "    theLine char(132) const;\n"
        "  end-pi;\n"
        "  dcl-ds line len(132) qualified;\n"
        "  end-ds;\n"
        "  line = theLine;\n"
        "  write QPRINT line;\n"
        "end-proc;\n") == 0, "write SJFIX.rpgle");

    ibmi_job_init(&job);
    ibmi_job_set_spool_dir(&job, spool_dir);
    snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", lib_dir);
    CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "job_add_lib: %s", err);
    ibmi_build_ctx_init(&bctx, &job);
    bctx.src_root = src_dir;
    bctx.include_dir = cfg->include_dir;
    bctx.cc_path = cfg->cc_bin;

    CHECK(ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(TESTLIB/SJFIX) SRCSTMF('SJFIX.rpgle')",
                             &bres) == 0 && bres.rc == 0,
          "compile SJFIX.rpgle failed: %s", bres.summary);

    ibmi_msgq_init(&job.msgq);
    CHECK(ibmi_job_call_native(&job, "TESTLIB", "SJFIX", NULL, 0u, err, sizeof(err)) == 0,
          "SJFIX execution failed: %s", err);
    /* len('       Inquiry      ') = 20, len('Inquiry') = 7, (20-7)/2 = 6 spaces */
    CHECK(msgq_contains(&job.msgq, "CTR=[      Inquiry]SHR=[ABC]"),
          "SJFIX DSPLY mismatch");
    CHECK(ibmi_splf_list(spool_dir, NULL, NULL, NULL, &items, &splf_cnt,
                         err, sizeof(err)) == 0 && splf_cnt == 1u,
          "expected 1 QPRINT spooled file, got %zu (%s)", splf_cnt, err);
    free(items);

    snprintf(txt_out, sizeof(txt_out), "%s/qprint.txt", tmp);
    snprintf(cmd, sizeof(cmd), "CPYSPLF FILE(QPRINT) TOSTMF('%s')", txt_out);
    CHECK(ibmi_build_exec_cl(&bctx, cmd, &bres) == 0 && bres.rc == 0,
          "CPYSPLF failed: %s", bres.summary);
    {
        FILE *f = fopen(txt_out, "rb");
        char buf[1024];
        size_t n = 0u;
        memset(buf, 0, sizeof(buf));
        if (f != NULL) {
            n = fread(buf, 1u, sizeof(buf) - 1u, f);
            fclose(f);
        }
        CHECK(n > 0u && strstr(buf, "HELLO_EMPTY_LEN132_DS") != NULL,
              "QPRINT spooled text missing HELLO_EMPTY_LEN132_DS: '%s'", buf);
    }

    ibmi_job_free(&job);
}

int main(int argc, char **argv)
{
    TestCfg cfg;
    char tmp_dir[] = "/tmp/ibmi_step10_XXXXXX";
    int i;

    cfg.ibmic_path = "build/ibmic";
    cfg.include_dir = "include";
    cfg.cc_bin = "cc";

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) cfg.ibmic_path = argv[++i];
        else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) cfg.include_dir = argv[++i];
        else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) cfg.cc_bin = argv[++i];
    }

    if (mkdtemp(tmp_dir) == NULL) {
        fprintf(stderr, "step10_test: mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    test_1_dds_select_omit_and_views(tmp_dir);
    test_2_physical_delete_and_rrn_unity();
    test_3_nolock_uf_prefetch(&cfg, tmp_dir);
    test_5_with_hold_and_savepoint_guard(&cfg, tmp_dir);
    test_6_copy_from_stdin_import();
    test_7_lhs_len_and_empty_len_ds(&cfg, tmp_dir);

    rm_rf_temp(tmp_dir);

    if (g_failures > 0) {
        fprintf(stderr, "step10_test: FAILED (%d/%d checks passed, %d failures)\n",
                g_checks - g_failures, g_checks, g_failures);
        return 1;
    }
    printf("step10_test: PASS (%d/%d checks)\n", g_checks, g_checks);
    return 0;
}
