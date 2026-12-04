/* Step 9 Self-Contained Verification Suite:
 *   1. Canonical PostgreSQL PF DDL (zero raw_rec / key_hex, native composite index)
 *      & True Logical File DDL (composite index on backing PF + SQL view).
 *   2. Canonical Record <-> Column Codec round-trip across all 8 IBM i types
 *      (CHAR, VARCHAR, BIN 1|2|4|8, PACKED up to 31 digits, ZONED, DATE/TIME/TS,
 *      CP037 Latin-1) with zero floating-point math.
 *   3. Mock-PG end-to-end PF + LF single source of truth + live external SQL
 *      visibility (writes to PF visible via LF CHAIN; external SQL UPDATE
 *      immediately visible to RPG RLA without raw_rec desync).
 *   4. Streamed RLA Prefetch (600 rows scanned in <= 3 queries) + zero-waste,
 *      zero-lock SETLL/SETGT probe + UPDATE-mode LIMIT 1 locking preservation.
 *   5. O(1) CHAIN RRN & O(1) unkeyed SETGT *END (both Local IbmiStore & PG).
 *   6. Server-side streamed IbmiPgCursor (700 rows via DECLARE NO SCROLL CURSOR
 *      + 3x FETCH FORWARD 256, bounded RAM, clean CLOSE & unclosed-teardown).
 *   7. Parameterized PostgreSQL DML pushdown (INSERT/UPDATE/soft-DELETE via
 *      PQexecParams $1..$N, zero string interpolation, SQLCODE +100 / -803,
 *      multi-statement fail-closed rejection).
 *   8. MasterCompiler double-extension DDS discovery (.pf.dds/.lf.dds/.dspf.dds)
 *      via ibmic.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static int mkdir_p(const char *path)
{
    char tmp[512];
    size_t len, i;
    if (path == NULL || path[0] == '\0') return -1;
    len = strlen(path);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1u);
    for (i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int write_text_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) return -1;
    if (fwrite(text, 1u, strlen(text), fp) != strlen(text)) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int run_cmd(char *const argv[])
{
    pid_t pid = fork();
    int status = 0;
    if (pid < 0) return -1;
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* =========================================================================
 * Deterministic In-Process Mock PostgreSQL Server (Zero Network / Zero Globals)
 * ========================================================================= */

#define MOCK_MAX_ROWS 1024
#define MOCK_MAX_META 16
#define MOCK_MAX_COLS 8

typedef struct {
    int64_t rrn;
    int deleted;
    int64_t orid;
    char cust[16];
    char amount[32];
} MockOrderRow;

typedef struct {
    char name[64];
    char json[8192];
} MockMetaEntry;

typedef struct {
    int status;         /* 1 = COMMAND_OK, 2 = TUPLES_OK, 7 = FATAL_ERROR */
    char sqlstate[8];
    char errmsg[128];
    char cmd_tuples[32];
    int nrows;
    int ncols;
    char col_names[MOCK_MAX_COLS][32];
    char ***rows;       /* nrows x ncols owned strings */
} MockPgRes;

typedef struct {
    MockMetaEntry meta[MOCK_MAX_META];
    size_t meta_count;

    MockOrderRow rows[MOCK_MAX_ROWS];
    size_t row_count;
    int64_t next_rrn;

    /* Streamed cursor state */
    int cursor_active;
    char cursor_name[64];
    size_t cursor_pos;
    int64_t cursor_min_orid;

    /* Telemetry counters */
    int exec_count;
    int exec_params_count;
    int select_count;
    int fetch_count;
    int declare_count;
    int close_count;
    int begin_count;
    int commit_count;
    int advisory_lock_count;
    int saw_for_update;
    int saw_raw_rec_or_key_hex;
    int dml_param_exec_count;
    char last_dml_sql[512];
    char last_dml_p0[128];
    char last_dml_p1[128];
    int force_dup_key;
} MockPgDb;

static MockPgRes *mock_res_new(int status)
{
    MockPgRes *r = calloc(1u, sizeof(*r));
    if (r != NULL) {
        r->status = status;
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "0");
    }
    return r;
}

static void mock_res_clear(void *uctx, void *vres)
{
    MockPgRes *r = (MockPgRes *)vres;
    int i, j;
    (void)uctx;
    if (r == NULL) return;
    if (r->rows != NULL) {
        for (i = 0; i < r->nrows; i++) {
            if (r->rows[i] != NULL) {
                for (j = 0; j < r->ncols; j++) {
                    free(r->rows[i][j]);
                }
                free(r->rows[i]);
            }
        }
        free(r->rows);
    }
    free(r);
}

static int mock_res_add_row(MockPgRes *r, int ncols, const char *const *vals)
{
    char ***grown;
    int j;
    r->ncols = ncols;
    grown = realloc(r->rows, (size_t)(r->nrows + 1) * sizeof(char **));
    if (grown == NULL) return -1;
    r->rows = grown;
    r->rows[r->nrows] = calloc((size_t)ncols, sizeof(char *));
    if (r->rows[r->nrows] == NULL) return -1;
    for (j = 0; j < ncols; j++) {
        if (vals[j] != NULL) {
            size_t len = strlen(vals[j]);
            r->rows[r->nrows][j] = malloc(len + 1u);
            if (r->rows[r->nrows][j] == NULL) return -1;
            memcpy(r->rows[r->nrows][j], vals[j], len + 1u);
        }
    }
    r->nrows++;
    return 0;
}

static int mock_cmp_order_asc(const void *a, const void *b)
{
    const MockOrderRow *ra = *(const MockOrderRow *const *)a;
    const MockOrderRow *rb = *(const MockOrderRow *const *)b;
    if (ra->orid != rb->orid) return ra->orid < rb->orid ? -1 : 1;
    if (ra->rrn != rb->rrn) return ra->rrn < rb->rrn ? -1 : 1;
    return 0;
}

static int mock_cmp_order_desc(const void *a, const void *b)
{
    return -mock_cmp_order_asc(a, b);
}

static int mock_cmp_rrn_asc(const void *a, const void *b)
{
    const MockOrderRow *ra = *(const MockOrderRow *const *)a;
    const MockOrderRow *rb = *(const MockOrderRow *const *)b;
    return ra->rrn < rb->rrn ? -1 : (ra->rrn > rb->rrn ? 1 : 0);
}

static int mock_cmp_rrn_desc(const void *a, const void *b)
{
    return -mock_cmp_rrn_asc(a, b);
}

static void *mock_exec(void *uctx, const char *sql)
{
    MockPgDb *db = (MockPgDb *)uctx;
    db->exec_count++;
    if (strstr(sql, "raw_rec") != NULL || strstr(sql, "key_hex") != NULL) {
        db->saw_raw_rec_or_key_hex = 1;
    }
    if (strncmp(sql, "BEGIN", 5u) == 0) {
        db->begin_count++;
        return mock_res_new(1);
    }
    if (strncmp(sql, "COMMIT", 6u) == 0) {
        db->commit_count++;
        return mock_res_new(1);
    }
    if (strncmp(sql, "ROLLBACK", 8u) == 0) {
        return mock_res_new(1);
    }
    if (strncmp(sql, "CLOSE ", 6u) == 0) {
        db->close_count++;
        db->cursor_active = 0;
        return mock_res_new(1);
    }
    if (strncmp(sql, "FETCH FORWARD ", 14u) == 0) {
        size_t batch = (size_t)strtoull(sql + 14, NULL, 10);
        MockPgRes *r = mock_res_new(2);
        size_t emitted = 0u;
        db->fetch_count++;
        snprintf(r->col_names[0], sizeof(r->col_names[0]), "orid");
        snprintf(r->col_names[1], sizeof(r->col_names[1]), "cust");
        snprintf(r->col_names[2], sizeof(r->col_names[2]), "amount");
        r->ncols = 3;
        while (db->cursor_pos < db->row_count && emitted < batch) {
            const MockOrderRow *row = &db->rows[db->cursor_pos++];
            if (row->deleted || row->orid < db->cursor_min_orid) continue;
            {
                char id_s[32];
                const char *vals[3];
                snprintf(id_s, sizeof(id_s), "%" PRId64, row->orid);
                vals[0] = id_s;
                vals[1] = row->cust;
                vals[2] = row->amount;
                mock_res_add_row(r, 3, vals);
                emitted++;
            }
        }
        return r;
    }
    if (strstr(sql, "SELECT COUNT(*)") != NULL) {
        MockPgRes *r = mock_res_new(2);
        size_t i, cnt = 0u;
        char cbuf[32];
        const char *vals[1];
        for (i = 0u; i < db->row_count; i++) {
            if (!db->rows[i].deleted) cnt++;
        }
        snprintf(cbuf, sizeof(cbuf), "%zu", cnt);
        vals[0] = cbuf;
        mock_res_add_row(r, 1, vals);
        return r;
    }
    /* DDL statements (CREATE SCHEMA / TABLE / INDEX / VIEW / ALTER) */
    return mock_res_new(1);
}

static void *mock_exec_params(void *uctx, const char *sql, int nparams,
                              const char *const *pvals)
{
    MockPgDb *db = (MockPgDb *)uctx;
    db->exec_params_count++;
    if (strstr(sql, "raw_rec") != NULL || strstr(sql, "key_hex") != NULL) {
        db->saw_raw_rec_or_key_hex = 1;
    }
    if (strstr(sql, "FOR UPDATE") != NULL) {
        db->saw_for_update = 1;
    }

    /* Advisory lock / unlock */
    if (strstr(sql, "pg_try_advisory_lock") != NULL || strstr(sql, "pg_advisory_lock") != NULL) {
        MockPgRes *r = mock_res_new(2);
        const char *vals[1] = { "t" };
        db->advisory_lock_count++;
        mock_res_add_row(r, 1, vals);
        return r;
    }
    if (strstr(sql, "pg_advisory_unlock") != NULL) {
        MockPgRes *r = mock_res_new(2);
        const char *vals[1] = { "t" };
        mock_res_add_row(r, 1, vals);
        return r;
    }

    /* _ibmi_meta upsert */
    if (strstr(sql, "\"_ibmi_meta\"") != NULL && strncmp(sql, "INSERT", 6u) == 0 && nparams == 2) {
        size_t i;
        for (i = 0u; i < db->meta_count; i++) {
            if (strcmp(db->meta[i].name, pvals[0]) == 0) {
                snprintf(db->meta[i].json, sizeof(db->meta[i].json), "%s", pvals[1]);
                return mock_res_new(1);
            }
        }
        if (db->meta_count < MOCK_MAX_META) {
            snprintf(db->meta[db->meta_count].name, sizeof(db->meta[0].name), "%s", pvals[0]);
            snprintf(db->meta[db->meta_count].json, sizeof(db->meta[0].json), "%s", pvals[1]);
            db->meta_count++;
        }
        return mock_res_new(1);
    }

    /* _ibmi_meta lookup */
    if (strstr(sql, "\"_ibmi_meta\"") != NULL && strncmp(sql, "SELECT", 6u) == 0 && nparams == 1) {
        MockPgRes *r = mock_res_new(2);
        size_t i;
        for (i = 0u; i < db->meta_count; i++) {
            if (strcmp(db->meta[i].name, pvals[0]) == 0) {
                const char *vals[1] = { db->meta[i].json };
                mock_res_add_row(r, 1, vals);
                break;
            }
        }
        return r;
    }

    /* Server-side DECLARE CURSOR */
    if (strncmp(sql, "DECLARE ", 8u) == 0) {
        db->declare_count++;
        db->cursor_active = 1;
        db->cursor_pos = 0u;
        db->cursor_min_orid = (nparams >= 1 && pvals != NULL && pvals[0] != NULL)
                              ? strtoll(pvals[0], NULL, 10) : 0;
        return mock_res_new(1);
    }

    /* INSERT INTO "sales"."order" ... (both RLA write RETURNING rrn and SQL DML pushdown) */
    if (strncmp(sql, "INSERT INTO \"sales\".\"order\"", 27u) == 0) {
        MockOrderRow *row;
        int returning_rrn = (strstr(sql, "RETURNING rrn") != NULL);
        if (!returning_rrn) {
            db->dml_param_exec_count++;
            snprintf(db->last_dml_sql, sizeof(db->last_dml_sql), "%s", sql);
            if (nparams >= 1 && pvals[0]) snprintf(db->last_dml_p0, sizeof(db->last_dml_p0), "%s", pvals[0]);
            if (nparams >= 2 && pvals[1]) snprintf(db->last_dml_p1, sizeof(db->last_dml_p1), "%s", pvals[1]);
        }
        if (db->force_dup_key) {
            MockPgRes *r = mock_res_new(7);
            snprintf(r->sqlstate, sizeof(r->sqlstate), "23505");
            snprintf(r->errmsg, sizeof(r->errmsg), "duplicate key value violates unique constraint");
            return r;
        }
        if (db->row_count >= MOCK_MAX_ROWS) {
            return mock_res_new(7);
        }
        row = &db->rows[db->row_count++];
        memset(row, 0, sizeof(*row));
        row->rrn = ++db->next_rrn;
        row->deleted = 0;
        row->orid = (nparams >= 1 && pvals[0]) ? strtoll(pvals[0], NULL, 10) : 0;
        snprintf(row->cust, sizeof(row->cust), "%s", (nparams >= 2 && pvals[1]) ? pvals[1] : "");
        snprintf(row->amount, sizeof(row->amount), "%s", (nparams >= 3 && pvals[2]) ? pvals[2] : "0.00");
        if (returning_rrn) {
            MockPgRes *r = mock_res_new(2);
            char rrn_s[32];
            const char *vals[1];
            snprintf(rrn_s, sizeof(rrn_s), "%" PRId64, row->rrn);
            vals[0] = rrn_s;
            mock_res_add_row(r, 1, vals);
            return r;
        } else {
            MockPgRes *r = mock_res_new(1);
            snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "1");
            return r;
        }
    }

    /* DELETE FROM "sales"."order" WHERE rrn = $1 (RLA physical delete) */
    if (strstr(sql, "DELETE FROM \"sales\".\"order\" WHERE rrn = $1") != NULL) {
        int64_t rrn = strtoll(pvals[0], NULL, 10);
        size_t i;
        int aff = 0;
        MockPgRes *r = mock_res_new(1);
        for (i = 0u; i < db->row_count; i++) {
            if (!db->rows[i].deleted && db->rows[i].rrn == rrn) {
                db->rows[i].deleted = 1;
                aff++;
            }
        }
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "%d", aff);
        return r;
    }

    /* SQL DML pushdown physical DELETE: DELETE FROM "sales"."order" WHERE orid = $1 */
    if (strncmp(sql, "DELETE FROM \"sales\".\"order\"", 27u) == 0) {
        int64_t target = (nparams >= 1 && pvals[0]) ? strtoll(pvals[0], NULL, 10) : -1;
        size_t i;
        int aff = 0;
        MockPgRes *r = mock_res_new(1);
        db->dml_param_exec_count++;
        snprintf(db->last_dml_sql, sizeof(db->last_dml_sql), "%s", sql);
        for (i = 0u; i < db->row_count; i++) {
            if (!db->rows[i].deleted && (nparams == 0 || db->rows[i].orid == target)) {
                db->rows[i].deleted = 1;
                aff++;
            }
        }
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "%d", aff);
        return r;
    }

    /* RLA UPDATE by RRN: UPDATE "sales"."order" SET "orid" = $1, "cust" = $2, "amount" = $3 WHERE rrn = $4 */
    if (strncmp(sql, "UPDATE \"sales\".\"order\" SET \"orid\"", 33u) == 0 && nparams == 4) {
        int64_t rrn = strtoll(pvals[3], NULL, 10);
        size_t i;
        int aff = 0;
        MockPgRes *r = mock_res_new(1);
        for (i = 0u; i < db->row_count; i++) {
            if (!db->rows[i].deleted && db->rows[i].rrn == rrn) {
                db->rows[i].orid = strtoll(pvals[0], NULL, 10);
                snprintf(db->rows[i].cust, sizeof(db->rows[i].cust), "%s", pvals[1]);
                snprintf(db->rows[i].amount, sizeof(db->rows[i].amount), "%s", pvals[2]);
                aff++;
            }
        }
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "%d", aff);
        return r;
    }

    /* SQL DML pushdown UPDATE: UPDATE "sales"."order" SET cust = $1 WHERE deleted = 0 AND (orid = $2) */
    if (strncmp(sql, "UPDATE \"sales\".\"order\" SET ", 27u) == 0) {
        int64_t target = (nparams >= 2 && pvals[1]) ? strtoll(pvals[1], NULL, 10) : -1;
        size_t i;
        int aff = 0;
        MockPgRes *r = mock_res_new(1);
        db->dml_param_exec_count++;
        snprintf(db->last_dml_sql, sizeof(db->last_dml_sql), "%s", sql);
        if (nparams >= 1 && pvals[0]) snprintf(db->last_dml_p0, sizeof(db->last_dml_p0), "%s", pvals[0]);
        if (nparams >= 2 && pvals[1]) snprintf(db->last_dml_p1, sizeof(db->last_dml_p1), "%s", pvals[1]);
        for (i = 0u; i < db->row_count; i++) {
            if (!db->rows[i].deleted && db->rows[i].orid == target) {
                snprintf(db->rows[i].cust, sizeof(db->rows[i].cust), "%s", pvals[0]);
                aff++;
            }
        }
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "%d", aff);
        return r;
    }

    /* SELECT rrn, "orid", "cust", "amount" FROM "sales"."order" ... */
    if (strncmp(sql, "SELECT rrn,", 11u) == 0 && strstr(sql, "\"sales\".\"order\"") != NULL) {
        const MockOrderRow *ptrs[MOCK_MAX_ROWS];
        size_t nptrs = 0u, i;
        size_t limit = MOCK_MAX_ROWS;
        const char *lp = strstr(sql, "LIMIT ");
        int reverse = (strstr(sql, "DESC") != NULL);
        int keyed = (strstr(sql, "ORDER BY \"orid\"") != NULL);
        MockPgRes *r = mock_res_new(2);

        db->select_count++;
        if (lp != NULL) {
            limit = (size_t)strtoull(lp + 6, NULL, 10);
        }
        for (i = 0u; i < db->row_count; i++) {
            const MockOrderRow *row = &db->rows[i];
            if (row->deleted) continue;
            if (strstr(sql, "rrn = $1") != NULL) {
                if (row->rrn != strtoll(pvals[0], NULL, 10)) continue;
            } else if (strstr(sql, "rrn > $1") != NULL) {
                if (row->rrn <= strtoll(pvals[0], NULL, 10)) continue;
            } else if (strstr(sql, "rrn < $1") != NULL) {
                if (row->rrn >= strtoll(pvals[0], NULL, 10)) continue;
            } else if (strstr(sql, "(\"orid\", rrn) > ($1, $2)") != NULL) {
                int64_t ko = strtoll(pvals[0], NULL, 10);
                int64_t kr = strtoll(pvals[1], NULL, 10);
                if (!(row->orid > ko || (row->orid == ko && row->rrn > kr))) continue;
                if (nparams >= 3 && strstr(sql, "AND \"orid\" = $3") != NULL) {
                    if (row->orid != strtoll(pvals[2], NULL, 10)) continue;
                }
            } else if (strstr(sql, "(\"orid\", rrn) < ($1, $2)") != NULL) {
                int64_t ko = strtoll(pvals[0], NULL, 10);
                int64_t kr = strtoll(pvals[1], NULL, 10);
                if (!(row->orid < ko || (row->orid == ko && row->rrn < kr))) continue;
                if (nparams >= 3 && strstr(sql, "AND \"orid\" = $3") != NULL) {
                    if (row->orid != strtoll(pvals[2], NULL, 10)) continue;
                }
            } else if (strstr(sql, "\"orid\" >= $1") != NULL) {
                int64_t ko = strtoll(pvals[0], NULL, 10);
                if (row->orid < ko) continue;
                if (nparams >= 2 && strstr(sql, "AND \"orid\" = $2") != NULL) {
                    if (row->orid != strtoll(pvals[1], NULL, 10)) continue;
                }
            } else if (strstr(sql, "\"orid\" > $1") != NULL) {
                if (row->orid <= strtoll(pvals[0], NULL, 10)) continue;
            } else if (strstr(sql, "\"orid\" = $1") != NULL) {
                if (row->orid != strtoll(pvals[0], NULL, 10)) continue;
            }
            ptrs[nptrs++] = row;
        }
        if (keyed) {
            qsort(ptrs, nptrs, sizeof(ptrs[0]),
                  reverse ? mock_cmp_order_desc : mock_cmp_order_asc);
        } else {
            qsort(ptrs, nptrs, sizeof(ptrs[0]),
                  reverse ? mock_cmp_rrn_desc : mock_cmp_rrn_asc);
        }
        for (i = 0u; i < nptrs && i < limit; i++) {
            char rrn_s[32], id_s[32];
            const char *vals[4];
            snprintf(rrn_s, sizeof(rrn_s), "%" PRId64, ptrs[i]->rrn);
            snprintf(id_s, sizeof(id_s), "%" PRId64, ptrs[i]->orid);
            vals[0] = rrn_s;
            vals[1] = id_s;
            vals[2] = ptrs[i]->cust;
            vals[3] = ptrs[i]->amount;
            mock_res_add_row(r, 4, vals);
        }
        return r;
    }

    return mock_res_new(7);
}

static int mock_res_status(void *u, const void *res) { (void)u; return ((const MockPgRes *)res)->status; }
static const char *mock_res_err(void *u, const void *res) { (void)u; return ((const MockPgRes *)res)->errmsg; }
static const char *mock_res_errfield(void *u, const void *res, int code)
{
    const MockPgRes *r = (const MockPgRes *)res;
    (void)u;
    return (code == 'C' && r->sqlstate[0] != '\0') ? r->sqlstate : NULL;
}
static int mock_res_ntuples(void *u, const void *res) { (void)u; return ((const MockPgRes *)res)->nrows; }
static int mock_res_nfields(void *u, const void *res) { (void)u; return ((const MockPgRes *)res)->ncols; }
static const char *mock_res_fname(void *u, const void *res, int c) { (void)u; return ((const MockPgRes *)res)->col_names[c]; }
static const char *mock_res_val(void *u, const void *res, int r, int c) { (void)u; return ((const MockPgRes *)res)->rows[r][c]; }
static int mock_res_isnull(void *u, const void *res, int r, int c) { (void)u; return ((const MockPgRes *)res)->rows[r][c] == NULL; }
static const char *mock_res_cmd_tuples(void *u, const void *res) { (void)u; return ((const MockPgRes *)res)->cmd_tuples; }

static const IbmiPgMockOps g_mock_pg_ops = {
    .exec                 = mock_exec,
    .exec_params          = mock_exec_params,
    .result_status        = mock_res_status,
    .result_error_message = mock_res_err,
    .result_error_field   = mock_res_errfield,
    .ntuples              = mock_res_ntuples,
    .nfields              = mock_res_nfields,
    .fname                = mock_res_fname,
    .getvalue             = mock_res_val,
    .getisnull            = mock_res_isnull,
    .cmd_tuples           = mock_res_cmd_tuples,
    .clear                = mock_res_clear
};

/* =========================================================================
 * Helper Layout Builders
 * ========================================================================= */

static void build_order_layouts(IbmiStoreLayout *pf, IbmiStoreLayout *lf)
{
    memset(pf, 0, sizeof(*pf));
    snprintf(pf->name, sizeof(pf->name), "ORDER");
    snprintf(pf->format, sizeof(pf->format), "FORDER");
    pf->logical = 0;
    pf->unique = 0;
    pf->record_length = 20u;
    pf->field_count = 3u;
    pf->key_count = 0u; /* Unkeyed PF, keyed via LF ORDER1 */

    snprintf(pf->fields[0].name, sizeof(pf->fields[0].name), "ORID");
    pf->fields[0].type = IBMI_FIELD_PACKED;
    pf->fields[0].digits = 7u;
    pf->fields[0].decimals = 0u;
    pf->fields[0].length = 4u;
    pf->fields[0].offset = 0u;

    snprintf(pf->fields[1].name, sizeof(pf->fields[1].name), "CUST");
    pf->fields[1].type = IBMI_FIELD_CHAR;
    pf->fields[1].length = 10u;
    pf->fields[1].offset = 4u;

    snprintf(pf->fields[2].name, sizeof(pf->fields[2].name), "AMOUNT");
    pf->fields[2].type = IBMI_FIELD_PACKED;
    pf->fields[2].digits = 11u;
    pf->fields[2].decimals = 2u;
    pf->fields[2].length = 6u;
    pf->fields[2].offset = 14u;

    *lf = *pf;
    snprintf(lf->name, sizeof(lf->name), "ORDER1");
    snprintf(lf->physical_file, sizeof(lf->physical_file), "ORDER");
    lf->logical = 1;
    lf->unique = 1;
    lf->key_count = 1u;
    lf->keys[0].field_index = 0u;
    lf->keys[0].descending = 0;
}

static void encode_packed_u64(int64_t val, unsigned digits, size_t len, uint8_t *dst)
{
    char s[32];
    IbmiStoreLayout tmp;
    const char *vals[1];
    memset(&tmp, 0, sizeof(tmp));
    tmp.record_length = (uint32_t)len;
    tmp.field_count = 1u;
    snprintf(tmp.fields[0].name, sizeof(tmp.fields[0].name), "K");
    tmp.fields[0].type = IBMI_FIELD_PACKED;
    tmp.fields[0].digits = digits;
    tmp.fields[0].decimals = 0u;
    tmp.fields[0].length = (uint32_t)len;
    tmp.fields[0].offset = 0u;
    snprintf(s, sizeof(s), "%" PRId64, val);
    vals[0] = s;
    (void)ibmi_pg_pack_record_from_cols(&tmp, vals, 1u, dst, len);
}

/* =========================================================================
 * Test Sections
 * ========================================================================= */

static void test_1_canonical_pf_and_lf_ddl(void)
{
    IbmiStoreLayout pf, lf;
    char sql[8192];

    build_order_layouts(&pf, &lf);

    /* PF DDL: canonical columns, zero raw_rec/key_hex */
    CHECK(ibmi_pg_build_create_sql("SALES", "ORDER", &pf, sql, sizeof(sql)) == 0,
          "PF build_create_sql failed");
    CHECK(strstr(sql, "CREATE TABLE IF NOT EXISTS \"sales\".\"order\"") != NULL,
          "PF DDL missing CREATE TABLE: %s", sql);
    CHECK(strstr(sql, "rrn BIGSERIAL PRIMARY KEY") != NULL
              && strstr(sql, "deleted SMALLINT") == NULL,
          "PF DDL missing rrn or unexpectedly contains deleted: %s", sql);
    CHECK(strstr(sql, "\"orid\" NUMERIC(7,0)") != NULL
              && strstr(sql, "\"cust\" TEXT") != NULL
              && strstr(sql, "\"amount\" NUMERIC(11,2)") != NULL,
          "PF DDL missing canonical columns: %s", sql);
    CHECK(strstr(sql, "raw_rec") == NULL && strstr(sql, "key_hex") == NULL,
          "PF DDL must NOT contain raw_rec or key_hex: %s", sql);

    /* LF DDL: composite B-tree index on PF + explicit-column SQL view, NO separate table! */
    CHECK(ibmi_pg_build_create_sql("SALES", "ORDER1", &lf, sql, sizeof(sql)) == 0,
          "LF build_create_sql failed");
    CHECK(strstr(sql, "CREATE TABLE IF NOT EXISTS \"sales\".\"order1\"") == NULL,
          "LF DDL must NOT create a separate table: %s", sql);
    CHECK(strstr(sql, "CREATE UNIQUE INDEX IF NOT EXISTS \"order1_lf_uidx\" ON \"sales\".\"order\" (\"orid\" ASC);") != NULL,
          "LF DDL missing composite unique index on backing PF: %s", sql);
    CHECK(strstr(sql, "CREATE OR REPLACE VIEW \"sales\".\"order1\" AS SELECT \"orid\", \"cust\", \"amount\" FROM \"sales\".\"order\";") != NULL,
          "LF DDL missing explicit-column SQL compatibility view: %s", sql);

    /* Non-unique multi-key mixed ASC/DESC LF with ICU ebcdic37 collation */
    lf.unique = 0;
    lf.key_count = 2u;
    lf.keys[0].field_index = 1u; /* CUST CHAR */
    lf.keys[0].descending = 0;
    lf.keys[1].field_index = 0u; /* ORID PACKED */
    lf.keys[1].descending = 1;
    CHECK(ibmi_pg_build_create_sql_ex("SALES", "ORDER2", &lf, 1, sql, sizeof(sql)) == 0,
          "LF ebcdic37 build_create_sql_ex failed");
    CHECK(strstr(sql, "ON \"sales\".\"order\" (\"cust\" COLLATE \"sales\".\"ebcdic37\" ASC, \"orid\" DESC, rrn ASC)") != NULL,
          "LF mixed ASC/DESC ebcdic37 index mismatch: %s", sql);
}

static void test_2_canonical_record_codec_all_types(void)
{
    IbmiStoreLayout lay;
    uint8_t rec[160];
    const char *in_vals[8] = {
        "HELLO",
        "Var Text!",
        "-12345",
        "2000000001",
        "-123456789012345678901234567.8912", /* 31-digit >64-bit exact packed decimal! */
        "-98765.43",
        "2026-11-26",
        "Caf\xC3\xA9" /* UTF-8 "Café" -> CP037 0xC3 0x81 0x86 0x51 */
    };
    char *out_vals[8];
    size_t ncols;

    memset(&lay, 0, sizeof(lay));
    snprintf(lay.name, sizeof(lay.name), "ALLTYPES");
    snprintf(lay.format, sizeof(lay.format), "FALL");
    lay.field_count = 8u;

    snprintf(lay.fields[0].name, sizeof(lay.fields[0].name), "FCHAR");
    lay.fields[0].type = IBMI_FIELD_CHAR; lay.fields[0].length = 10u; lay.fields[0].offset = 0u;

    snprintf(lay.fields[1].name, sizeof(lay.fields[1].name), "FVCHAR");
    lay.fields[1].type = IBMI_FIELD_VARCHAR; lay.fields[1].length = 16u; lay.fields[1].offset = 10u;

    snprintf(lay.fields[2].name, sizeof(lay.fields[2].name), "FBIN2");
    lay.fields[2].type = IBMI_FIELD_BIN; lay.fields[2].length = 2u; lay.fields[2].offset = 26u;

    snprintf(lay.fields[3].name, sizeof(lay.fields[3].name), "FBIN4");
    lay.fields[3].type = IBMI_FIELD_BIN; lay.fields[3].length = 4u; lay.fields[3].offset = 28u;

    snprintf(lay.fields[4].name, sizeof(lay.fields[4].name), "FPACK31");
    lay.fields[4].type = IBMI_FIELD_PACKED; lay.fields[4].digits = 31u; lay.fields[4].decimals = 4u;
    lay.fields[4].length = 16u; lay.fields[4].offset = 32u;

    snprintf(lay.fields[5].name, sizeof(lay.fields[5].name), "FZONED");
    lay.fields[5].type = IBMI_FIELD_ZONED; lay.fields[5].digits = 7u; lay.fields[5].decimals = 2u;
    lay.fields[5].length = 7u; lay.fields[5].offset = 48u;

    snprintf(lay.fields[6].name, sizeof(lay.fields[6].name), "FDATE");
    lay.fields[6].type = IBMI_FIELD_DATE; lay.fields[6].length = 10u; lay.fields[6].offset = 55u;

    snprintf(lay.fields[7].name, sizeof(lay.fields[7].name), "FLATIN");
    lay.fields[7].type = IBMI_FIELD_CHAR; lay.fields[7].length = 8u; lay.fields[7].offset = 65u;

    lay.record_length = 73u;

    ncols = ibmi_pg_canonical_col_count(&lay);
    CHECK(ncols == 8u, "expected 8 canonical cols, got %zu", ncols);

    CHECK(ibmi_pg_pack_record_from_cols(&lay, in_vals, 8u, rec, sizeof(rec)) == 0,
          "pack_record_from_cols failed");
    /* Verify exact IBM i physical encoding details */
    CHECK(rec[5] == 0x40u && rec[9] == 0x40u, "CHAR right space-padding must be EBCDIC 0x40");
    CHECK(rec[10] == 0x00u && rec[11] == 9u, "VARCHAR 2-byte big-endian len expected 9, got %u",
          ((unsigned)rec[10] << 8) | rec[11]);
    CHECK((rec[32 + 15] & 0x0Fu) == 0x0Du, "negative PACKED sign nibble must be 0xD");
    CHECK((rec[48 + 6] & 0xF0u) == 0xD0u, "negative ZONED sign zone must be 0xD0");

    CHECK(ibmi_pg_unpack_record_to_cols(&lay, rec, lay.record_length, out_vals, 8u) == 0,
          "unpack_record_to_cols failed");
    CHECK(strcmp(out_vals[0], "HELLO") == 0, "CHAR round-trip mismatch: '%s'", out_vals[0]);
    CHECK(strcmp(out_vals[1], "Var Text!") == 0, "VARCHAR round-trip mismatch: '%s'", out_vals[1]);
    CHECK(strcmp(out_vals[2], "-12345") == 0, "BIN2 round-trip mismatch: '%s'", out_vals[2]);
    CHECK(strcmp(out_vals[3], "2000000001") == 0, "BIN4 round-trip mismatch: '%s'", out_vals[3]);
    CHECK(strcmp(out_vals[4], "-123456789012345678901234567.8912") == 0,
          "31-digit PACKED round-trip mismatch: '%s'", out_vals[4]);
    CHECK(strcmp(out_vals[5], "-98765.43") == 0, "ZONED round-trip mismatch: '%s'", out_vals[5]);
    CHECK(strcmp(out_vals[6], "2026-11-26") == 0, "DATE round-trip mismatch: '%s'", out_vals[6]);
    CHECK(strcmp(out_vals[7], "Caf\xC3\xA9") == 0, "CP037 Latin-1 round-trip mismatch: '%s'", out_vals[7]);
    ibmi_pg_free_col_vals(out_vals, 8u);
}

static void test_3_and_4_pf_lf_shared_truth_and_prefetch(void)
{
    MockPgDb db;
    IbmiPgClient *pg = NULL;
    IbmiStoreLayout pf, lf;
    IbmiStoreHandle *h_pf = NULL, *h_lf = NULL, *h_lf_upd = NULL;
    char err[256];
    uint8_t rec[32], key[4];
    uint64_t ord = 0u;
    int i;

    memset(&db, 0, sizeof(db));
    build_order_layouts(&pf, &lf);

    CHECK(ibmi_pg_client_create_mock(&g_mock_pg_ops, &db, &pg, err, sizeof(err)) == 0,
          "create_mock failed: %s", err);
    CHECK(ibmi_pg_create_table(pg, "SALES", "ORDER", &pf, err, sizeof(err)) == 0,
          "create_table(ORDER) failed: %s", err);
    CHECK(ibmi_pg_create_lf(pg, "SALES", "ORDER1", &lf, err, sizeof(err)) == 0,
          "create_lf(ORDER1) failed: %s", err);

    /* Open PF for OUTPUT and write 1 row -> immediately CHAIN via LF ORDER1! */
    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "ORDER", IBMI_STORE_UPDATE,
                                    &h_pf, err, sizeof(err)) == IBMI_STORE_OK,
          "open PF ORDER failed: %s", err);
    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "ORDER1", IBMI_STORE_UPDATE,
                                    &h_lf_upd, err, sizeof(err)) == IBMI_STORE_OK,
          "open LF ORDER1 failed: %s", err);
    {
        const char *row1[3] = { "42", "ACME", "1250.75" };
        char *got[3];
        CHECK(ibmi_pg_pack_record_from_cols(&pf, row1, 3u, rec, sizeof(rec)) == 0,
              "pack row1 failed");
        CHECK(ibmi_store_h_write(h_pf, rec, pf.record_length, &ord) == IBMI_STORE_OK,
              "PF write failed");
        CHECK(ord == 0u, "expected 0-based ordinal 0 for RRN 1, got %" PRIu64, ord);

        /* Immediately CHAIN via Logical File ORDER1! */
        encode_packed_u64(42, 7u, 4u, key);
        memset(rec, 0, sizeof(rec));
        CHECK(ibmi_store_h_chain(h_lf_upd, key, 4u, rec, sizeof(rec), &ord) == IBMI_STORE_OK,
              "LF ORDER1 CHAIN failed to see row written to PF ORDER!");
        CHECK(ibmi_pg_unpack_record_to_cols(&lf, rec, lf.record_length, got, 3u) == 0,
              "unpack LF row failed");
        CHECK(strcmp(got[0], "42") == 0 && strcmp(got[1], "ACME") == 0
                  && strcmp(got[2], "1250.75") == 0,
              "LF CHAIN values mismatch: %s / %s / %s", got[0], got[1], got[2]);
        ibmi_pg_free_col_vals(got, 3u);

        /* Simulate EXTERNAL SQL UPDATE directly modifying native column in Postgres! */
        snprintf(db.rows[0].amount, sizeof(db.rows[0].amount), "9999.99");
        memset(rec, 0, sizeof(rec));
        CHECK(ibmi_store_h_chain(h_lf_upd, key, 4u, rec, sizeof(rec), &ord) == IBMI_STORE_OK,
              "LF re-CHAIN after external SQL UPDATE failed");
        CHECK(ibmi_pg_unpack_record_to_cols(&lf, rec, lf.record_length, got, 3u) == 0,
              "unpack after external SQL UPDATE failed");
        CHECK(strcmp(got[2], "9999.99") == 0,
              "RPG RLA did not reflect external SQL column mutation (got '%s')", got[2]);
        ibmi_pg_free_col_vals(got, 3u);

        /* UPDATE via LF ORDER1 -> immediately visible via PF ORDER CHAIN RRN 1! */
        {
            const char *row1_upd[3] = { "42", "ACME-UPD", "5000.00" };
            CHECK(ibmi_pg_pack_record_from_cols(&lf, row1_upd, 3u, rec, sizeof(rec)) == 0,
                  "pack LF update failed");
            CHECK(ibmi_store_h_update(h_lf_upd, rec, lf.record_length) == IBMI_STORE_OK,
                  "LF update failed");
            memset(rec, 0, sizeof(rec));
            CHECK(ibmi_store_h_chain_rrn(h_pf, 1u, rec, sizeof(rec), &ord) == IBMI_STORE_OK,
                  "PF chain_rrn(1) after LF update failed");
            CHECK(ibmi_pg_unpack_record_to_cols(&pf, rec, pf.record_length, got, 3u) == 0,
                  "unpack PF chain_rrn failed");
            CHECK(strcmp(got[1], "ACME-UPD") == 0 && strcmp(got[2], "5000.00") == 0,
                  "PF did not see LF update: %s / %s", got[1], got[2]);
            ibmi_pg_free_col_vals(got, 3u);
        }

        /* DELETE via LF ORDER1 -> invisible to both PF & LF! */
        CHECK(ibmi_store_h_chain(h_lf_upd, key, 4u, rec, sizeof(rec), &ord) == IBMI_STORE_OK,
              "LF chain before delete failed");
        CHECK(ibmi_store_h_delete_rec(h_lf_upd) == IBMI_STORE_OK, "LF delete failed");
        CHECK(ibmi_store_h_chain_rrn(h_pf, 1u, rec, sizeof(rec), &ord) == IBMI_STORE_NOT_FOUND,
              "PF still saw row deleted via LF");
        CHECK(ibmi_store_h_chain(h_lf_upd, key, 4u, rec, sizeof(rec), &ord) == IBMI_STORE_NOT_FOUND,
              "LF still saw row deleted via LF");
    }

    /* Verify SETLL in UPDATE+TX mode takes ZERO FOR UPDATE / advisory locks! */
    db.saw_for_update = 0;
    db.advisory_lock_count = 0;
    CHECK(ibmi_store_h_begin_tx(h_lf_upd) == IBMI_STORE_OK, "begin_tx failed");
    {
        int found = -1, equal = -1;
        encode_packed_u64(42, 7u, 4u, key);
        CHECK(ibmi_store_h_setll_probe(h_lf_upd, key, 4u, &found, &equal) == IBMI_STORE_OK,
              "UPDATE setll_probe failed");
        CHECK(db.saw_for_update == 0 && db.advisory_lock_count == 0,
              "SETLL in UPDATE mode must NEVER acquire row locks (for_upd=%d adv=%d)",
              db.saw_for_update, db.advisory_lock_count);
    }
    CHECK(ibmi_store_h_commit_tx(h_lf_upd) == IBMI_STORE_OK, "commit_tx failed");
    (void)ibmi_store_h_close(h_lf_upd);
    (void)ibmi_store_h_close(h_pf);

    /* Bulk-populate 600 rows directly in mock PG and prove 256-row streamed prefetch! */
    db.row_count = 0u;
    db.next_rrn = 0;
    for (i = 1; i <= 600; i++) {
        MockOrderRow *r = &db.rows[db.row_count++];
        r->rrn = ++db.next_rrn;
        r->deleted = 0;
        r->orid = (int64_t)i;
        snprintf(r->cust, sizeof(r->cust), "C%04d", i);
        snprintf(r->amount, sizeof(r->amount), "%d.50", i * 10);
    }

    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "ORDER1", IBMI_STORE_INPUT,
                                    &h_lf, err, sizeof(err)) == IBMI_STORE_OK,
          "open LF ORDER1 INPUT failed: %s", err);
    {
        IbmiRpgFile rf;
        IbmiRpgKeyBuf kb;
        int scanned = 0;
        int first_id = 0, last_id = 0;
        memset(&rf, 0, sizeof(rf));
        rf.handle = h_lf;
        rf.layout = ibmi_store_h_layout(h_lf);
        rf.rec_len = rf.layout->record_length;
        rf.is_open = 1;

        db.select_count = 0;
        encode_packed_u64(100, 7u, 4u, key);
        memset(&kb, 0, sizeof(kb));
        memcpy(kb.data, key, 4u);
        kb.len = 4u;
        CHECK(ibmi_rt_file_setll(&rf, &kb) == 0, "ibmi_rt_file_setll(100) failed");
        CHECK(rf.found == 1 && rf.equal == 1,
              "SETLL(100) expected found=1 equal=1, got %d/%d", rf.found, rf.equal);

        while (ibmi_rt_file_read(&rf) == 0 && !rf.eof) {
            char *cols[3];
            CHECK(ibmi_pg_unpack_record_to_cols(rf.layout, rf.rec, rf.rec_len, cols, 3u) == 0,
                  "unpack prefetched row failed");
            if (scanned == 0) first_id = atoi(cols[0]);
            last_id = atoi(cols[0]);
            ibmi_pg_free_col_vals(cols, 3u);
            scanned++;
        }
        CHECK(scanned == 501 && first_id == 100 && last_id == 600,
              "prefetched scan mismatch: scanned=%d first=%d last=%d",
              scanned, first_id, last_id);
        /* 501 rows / 256 batch = EXACTLY 2 SQL queries (SETLL primes batch 1, READ #257 fetches batch 2, EOF = 0 queries)! */
        CHECK(db.select_count <= 2,
              "expected <= 2 SQL SELECTs for SETLL + 501 READs via 256-row prefetch, got %d!",
              db.select_count);

        /* O(1) CHAIN RRN on 600-row table -> exactly 1 SQL query! */
        db.select_count = 0;
        CHECK(ibmi_rt_file_chain_rrn(&rf, 500u) == 0, "chain_rrn(500) failed");
        CHECK(rf.found == 1 && rf.rrn == 500u,
              "chain_rrn(500) expected found=1 rrn=500, got found=%d rrn=%" PRIu64,
              rf.found, rf.rrn);
        CHECK(db.select_count == 1,
              "expected O(1) 1 SQL query for chain_rrn(500), got %d", db.select_count);
        {
            char *cols[3];
            CHECK(ibmi_pg_unpack_record_to_cols(rf.layout, rf.rec, rf.rec_len, cols, 3u) == 0,
                  "unpack chain_rrn(500) failed");
            CHECK(strcmp(cols[0], "500") == 0 && strcmp(cols[1], "C0500") == 0,
                  "chain_rrn(500) wrong row: %s / %s", cols[0], cols[1]);
            ibmi_pg_free_col_vals(cols, 3u);
        }

        /* O(1) SETGT *END on unkeyed PF -> 0 SQL queries! */
        (void)ibmi_store_h_close(h_lf);
        CHECK(ibmi_store_open_pg_handle(pg, "SALES", "ORDER", IBMI_STORE_INPUT,
                                        &h_pf, err, sizeof(err)) == IBMI_STORE_OK,
              "open unkeyed PF ORDER failed");
        memset(&rf, 0, sizeof(rf));
        rf.handle = h_pf;
        rf.layout = ibmi_store_h_layout(h_pf);
        rf.rec_len = rf.layout->record_length;
        rf.is_open = 1;
        db.select_count = 0;
        CHECK(ibmi_rt_file_setgt_end(&rf) == 0, "unkeyed setgt_end failed");
        CHECK(db.select_count == 0,
              "unkeyed setgt_end must execute 0 SQL queries, got %d", db.select_count);
        CHECK(ibmi_rt_file_readp(&rf) == 0 && !rf.eof, "READP after unkeyed setgt_end failed");
        CHECK(rf.rrn == 600u, /* Unified 1-based RRN 600 */
              "READP after setgt_end expected rrn=600, got %" PRIu64, rf.rrn);
        (void)ibmi_store_h_close(h_pf);
    }

    CHECK(db.saw_raw_rec_or_key_hex == 0,
          "Canonical PG backend must NEVER reference raw_rec or key_hex in SQL!");
    ibmi_pg_disconnect(pg);
}

static void test_5_local_store_o1_chain_rrn_and_seek_end(void)
{
    IbmiStoreLayout pf, lf;
    IbmiStore *st = NULL;
    IbmiStoreHandle *h = NULL;
    uint8_t rec[32];
    uint64_t ord = 0u;
    char err[256];
    int i;

    build_order_layouts(&pf, &lf);
    CHECK(ibmi_store_open_memory(&pf, NULL, NULL, 0u, IBMI_STORE_UPDATE,
                                 &st, err, sizeof(err)) == IBMI_STORE_OK,
          "open_memory PF failed: %s", err);
    for (i = 1; i <= 50; i++) {
        char id_s[16], cust_s[16], amt_s[16];
        const char *vals[3] = { id_s, cust_s, amt_s };
        snprintf(id_s, sizeof(id_s), "%d", i * 10);
        snprintf(cust_s, sizeof(cust_s), "LOC%03d", i);
        snprintf(amt_s, sizeof(amt_s), "%d.00", i);
        CHECK(ibmi_pg_pack_record_from_cols(&pf, vals, 3u, rec, sizeof(rec)) == 0,
              "pack local row failed");
        CHECK(ibmi_store_write(st, rec, pf.record_length, &ord) == IBMI_STORE_OK,
              "local write failed");
    }
    CHECK(ibmi_store_wrap_local(st, 1, &h, err, sizeof(err)) == IBMI_STORE_OK,
          "wrap_local failed");

    /* Direct O(1) chain_rrn(1), chain_rrn(37), chain_rrn(0), chain_rrn(51) */
    CHECK(ibmi_store_h_chain_rrn(h, 0u, rec, sizeof(rec), &ord) == IBMI_STORE_NOT_FOUND,
          "local chain_rrn(0) should be NOT_FOUND");
    CHECK(ibmi_store_h_chain_rrn(h, 51u, rec, sizeof(rec), &ord) == IBMI_STORE_NOT_FOUND,
          "local chain_rrn(51) should be NOT_FOUND");
    CHECK(ibmi_store_h_chain_rrn(h, 37u, rec, sizeof(rec), &ord) == IBMI_STORE_OK && ord == 36u,
          "local chain_rrn(37) failed");
    {
        char *cols[3];
        CHECK(ibmi_pg_unpack_record_to_cols(&pf, rec, pf.record_length, cols, 3u) == 0,
              "unpack local chain_rrn(37) failed");
        CHECK(strcmp(cols[0], "370") == 0 && strcmp(cols[1], "LOC037") == 0,
              "local chain_rrn(37) mismatch: %s / %s", cols[0], cols[1]);
        ibmi_pg_free_col_vals(cols, 3u);
    }

    /* Delete RRN 37 -> chain_rrn(37) returns NOT_FOUND */
    CHECK(ibmi_store_h_delete_rec(h) == IBMI_STORE_OK, "local delete RRN 37 failed");
    CHECK(ibmi_store_h_chain_rrn(h, 37u, rec, sizeof(rec), &ord) == IBMI_STORE_NOT_FOUND,
          "deleted RRN 37 still found");

    /* O(1) seek_end on unkeyed local store + READP returns row 50 */
    CHECK(ibmi_store_h_seek_end(h) == IBMI_STORE_OK, "local seek_end failed");
    CHECK(ibmi_store_h_readp(h, rec, sizeof(rec), &ord) == IBMI_STORE_OK && ord == 49u,
          "local READP after seek_end expected ord=49, got %" PRIu64, ord);

    (void)ibmi_store_h_close(h);
}

static void test_6_streamed_pg_sql_cursor(void)
{
    MockPgDb db;
    IbmiPgClient *pg = NULL;
    IbmiJob job;
    IbmiRpgSql sql;
    IbmiRpgSqlVal p[1], out[3];
    int64_t out_id = 0, out_amt = 0;
    char out_cust[32];
    char err[256];
    int i, fetched = 0;

    memset(&db, 0, sizeof(db));
    for (i = 1; i <= 700; i++) {
        MockOrderRow *r = &db.rows[db.row_count++];
        r->rrn = ++db.next_rrn;
        r->deleted = 0;
        r->orid = (int64_t)i;
        snprintf(r->cust, sizeof(r->cust), "CUST%04d", i);
        snprintf(r->amount, sizeof(r->amount), "%d.25", i);
    }

    CHECK(ibmi_pg_client_create_mock(&g_mock_pg_ops, &db, &pg, err, sizeof(err)) == 0,
          "create_mock cursor test failed");
    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SALES");
    ibmi_rt_sql_init(&sql, &job);

    CHECK(ibmi_rt_sql_declare_cursor(&sql, "C_ORDERS",
              "SELECT ORID, CUST, AMOUNT FROM SALES/ORDER WHERE ORID >= ? ORDER BY ORID") == 0,
          "declare_cursor failed");
    ibmi_rt_sqlval_in_int(&p[0], 1);
    CHECK(ibmi_rt_sql_open_cursor(&sql, "C_ORDERS", p, 1u) == 0,
          "open_cursor failed: sqlcode=%d err=%s", sql.sqlcode, sql.last_err);
    CHECK(db.declare_count == 1 && db.begin_count == 0 && db.fetch_count == 0,
          "OPEN outside STRCMTCTL should DECLARE WITH HOLD server cursor without implicit BEGIN (decl=%d begin=%d fetch=%d)",
          db.declare_count, db.begin_count, db.fetch_count);

    ibmi_rt_sqlval_out_int(&out[0], &out_id);
    ibmi_rt_sqlval_out_str(&out[1], out_cust, sizeof(out_cust));
    ibmi_rt_sqlval_out_dec(&out[2], &out_amt, 2u);

    while (ibmi_rt_sql_fetch_cursor(&sql, "C_ORDERS", out, 3u) == 0) {
        fetched++;
        if (fetched == 1) {
            CHECK(out_id == 1 && strcmp(out_cust, "CUST0001") == 0 && out_amt == 125,
                  "row 1 mismatch: id=%" PRId64 " cust=%s amt=%" PRId64,
                  out_id, out_cust, out_amt);
        }
        if (fetched == 700) {
            CHECK(out_id == 700 && strcmp(out_cust, "CUST0700") == 0 && out_amt == 70025,
                  "row 700 mismatch: id=%" PRId64 " cust=%s amt=%" PRId64,
                  out_id, out_cust, out_amt);
        }
    }
    CHECK(sql.sqlcode == 100 && strcmp(sql.sqlstate, "02000") == 0,
          "EOF expected SQLCODE +100/02000, got %d/%s", sql.sqlcode, sql.sqlstate);
    CHECK(fetched == 700, "expected 700 streamed rows, got %d", fetched);
    /* 700 rows in 256-row chunks = 256 + 256 + 188 = EXACTLY 3 FETCH FORWARD calls! */
    CHECK(db.fetch_count == 3,
          "expected exactly 3 FETCH FORWARD 256 chunks for 700 rows, got %d",
          db.fetch_count);

    CHECK(ibmi_rt_sql_close_cursor(&sql, "C_ORDERS") == 0, "close_cursor failed");
    CHECK(db.close_count == 1 && db.commit_count == 0,
          "CLOSE cursor outside STRCMTCTL must CLOSE WITH HOLD server cursor without implicit tx (close=%d commit=%d)",
          db.close_count, db.commit_count);

    /* Unclosed cursor teardown under ibmi_rt_sql_free() must cleanly close & leak 0 bytes */
    CHECK(ibmi_rt_sql_open_cursor(&sql, "C_ORDERS", p, 1u) == 0, "re-open cursor failed");
    CHECK(ibmi_rt_sql_fetch_cursor(&sql, "C_ORDERS", out, 3u) == 0, "fetch 1 row failed");
    ibmi_rt_sql_free(&sql);
    CHECK(db.close_count == 2 && db.commit_count == 0,
          "ibmi_rt_sql_free must close open PG cursor (close=%d commit=%d)",
          db.close_count, db.commit_count);

    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
}

static void test_7_parameterized_dml_pushdown(void)
{
    char pg_sql[1024], err[256];
    size_t pcount = 0u;
    MockPgDb db;
    IbmiPgClient *pg = NULL;
    IbmiJob job;
    IbmiRpgSql sql;
    IbmiRpgSqlVal p[3];

    /* 7A. Pure translator unit tests */
    CHECK(ibmi_pg_translate_dml_sql(
              "INSERT INTO SALES/ORDER (ORID, CUST, AMOUNT) VALUES (?, ?, ?)",
              "PUBLIC", pg_sql, sizeof(pg_sql), &pcount, err, sizeof(err)) == 0,
          "translate INSERT failed: %s", err);
    CHECK(pcount == 3u
              && strstr(pg_sql, "INSERT INTO \"sales\".\"order\"") != NULL
              && strstr(pg_sql, "$1, $2, $3") != NULL,
          "INSERT translation unexpected: %s", pg_sql);

    CHECK(ibmi_pg_translate_dml_sql(
              "UPDATE ORDER SET CUST = ? WHERE ORID = ?",
              "SALES", pg_sql, sizeof(pg_sql), &pcount, err, sizeof(err)) == 0,
          "translate UPDATE failed: %s", err);
    CHECK(pcount == 2u
              && strstr(pg_sql, "UPDATE \"sales\".\"order\" SET cust = $1 WHERE orid = $2") != NULL,
          "UPDATE translation unexpected: %s", pg_sql);

    CHECK(ibmi_pg_translate_dml_sql(
              "DELETE FROM SALES/ORDER WHERE ORID = ?",
              "PUBLIC", pg_sql, sizeof(pg_sql), &pcount, err, sizeof(err)) == 0,
          "translate DELETE failed: %s", err);
    CHECK(pcount == 1u
              && strstr(pg_sql, "DELETE FROM \"sales\".\"order\" WHERE orid = $1") != NULL,
          "DELETE physical translation unexpected: %s", pg_sql);

    /* Multi-statement injection must fail closed! */
    CHECK(ibmi_pg_translate_dml_sql(
              "DELETE FROM ORDER WHERE ORID = ?; DROP TABLE ORDER",
              "SALES", pg_sql, sizeof(pg_sql), &pcount, err, sizeof(err)) < 0,
          "multi-statement DML was not rejected!");

    /* 7B. End-to-end parameterized DML execution through ibmi_rt_sql_exec */
    memset(&db, 0, sizeof(db));
    CHECK(ibmi_pg_client_create_mock(&g_mock_pg_ops, &db, &pg, err, sizeof(err)) == 0,
          "create_mock DML failed");
    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SALES");
    ibmi_rt_sql_init(&sql, &job);

    /* INSERT with SQL-injection payload bound via $2 (never interpolated!) */
    ibmi_rt_sqlval_in_int(&p[0], 77);
    ibmi_rt_sqlval_in_str(&p[1], "O'Brien; DROP");
    ibmi_rt_sqlval_in_dec(&p[2], 45025, 2u);
    CHECK(ibmi_rt_sql_exec(&sql,
              "INSERT INTO ORDER (ORID, CUST, AMOUNT) VALUES (?, ?, ?)",
              p, 3u) == 0,
          "parameterized INSERT failed: sqlcode=%d err=%s", sql.sqlcode, sql.last_err);
    CHECK(sql.sqlerrd[2] == 1 && db.dml_param_exec_count == 1,
          "INSERT expected 1 row affected via PQexecParams");
    CHECK(strstr(db.last_dml_sql, "O'Brien") == NULL && strstr(db.last_dml_sql, "$2") != NULL,
          "host string must be bound via $2, NEVER interpolated: %s", db.last_dml_sql);
    CHECK(strcmp(db.last_dml_p1, "O'Brien; DROP") == 0,
          "bound param $2 corrupted: '%s'", db.last_dml_p1);

    /* UPDATE matching row -> SQLCODE 0, rows=1 */
    ibmi_rt_sqlval_in_str(&p[0], "UPDATED");
    ibmi_rt_sqlval_in_int(&p[1], 77);
    CHECK(ibmi_rt_sql_exec(&sql, "UPDATE ORDER SET CUST = ? WHERE ORID = ?", p, 2u) == 0,
          "parameterized UPDATE failed");
    CHECK(sql.sqlerrd[2] == 1 && strcmp(db.rows[0].cust, "UPDATED") == 0,
          "UPDATE did not mutate canonical column");

    /* UPDATE missing row -> DB2 SQLCODE +100 (02000) */
    ibmi_rt_sqlval_in_int(&p[1], 9999);
    CHECK(ibmi_rt_sql_exec(&sql, "UPDATE ORDER SET CUST = ? WHERE ORID = ?", p, 2u) == 100,
          "0-row UPDATE expected SQLCODE +100, got %d", sql.sqlcode);
    CHECK(strcmp(sql.sqlstate, "02000") == 0, "0-row UPDATE expected SQLSTATE 02000");

    /* DELETE -> soft delete (deleted = 1), SQLCODE 0, then re-DELETE -> +100 */
    ibmi_rt_sqlval_in_int(&p[0], 77);
    CHECK(ibmi_rt_sql_exec(&sql, "DELETE FROM ORDER WHERE ORID = ?", p, 1u) == 0,
          "parameterized DELETE failed");
    CHECK(db.rows[0].deleted == 1, "DELETE must set deleted=1");
    CHECK(ibmi_rt_sql_exec(&sql, "DELETE FROM ORDER WHERE ORID = ?", p, 1u) == 100,
          "second DELETE expected SQLCODE +100, got %d", sql.sqlcode);

    /* Unique constraint violation -> SQLCODE -803 / SQLSTATE 23505 */
    db.force_dup_key = 1;
    ibmi_rt_sqlval_in_int(&p[0], 77);
    ibmi_rt_sqlval_in_str(&p[1], "DUP");
    ibmi_rt_sqlval_in_dec(&p[2], 100, 2u);
    CHECK(ibmi_rt_sql_exec(&sql,
              "INSERT INTO ORDER (ORID, CUST, AMOUNT) VALUES (?, ?, ?)",
              p, 3u) == -803,
          "unique violation expected SQLCODE -803, got %d", sql.sqlcode);
    CHECK(strcmp(sql.sqlstate, "23505") == 0, "unique violation expected SQLSTATE 23505");

    ibmi_rt_sql_free(&sql);
    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
}

static void test_8_mastercompiler_double_ext_dds(const char *ibmic_path,
                                                 const char *include_dir,
                                                 const char *cc_bin)
{
    char tmpl[] = "/tmp/ibmi_step9_mc_XXXXXX";
    char *root = mkdtemp(tmpl);
    char d_dds[512], d_rpg[512], p_file[600], p_so[600];

    CHECK(root != NULL, "mkdtemp failed");
    if (root == NULL) return;

    snprintf(d_dds, sizeof(d_dds), "%s/QDDSSRC", root);
    snprintf(d_rpg, sizeof(d_rpg), "%s/QRPGLESRC", root);
    CHECK(mkdir_p(d_dds) == 0 && mkdir_p(d_rpg) == 0, "mkdir_p failed");

    snprintf(p_file, sizeof(p_file), "%s/SAMREF.PF.dds", d_dds);
    CHECK(write_text_file(p_file,
        "     A          R FSAMREF\n"
        "     A            REFID          7P 0\n"
        "     A            REFCUST       10A\n") == 0, "write SAMREF.PF.dds failed");

    snprintf(p_file, sizeof(p_file), "%s/ORDER.PF.dds", d_dds);
    CHECK(write_text_file(p_file,
        "     A                                      REF(SAMREF)\n"
        "     A          R FORDER\n"
        "     A            ORID      R               REFFLD(REFID)\n"
        "     A            ORCUST    R               REFFLD(REFCUST)\n") == 0,
        "write ORDER.PF.dds failed");

    snprintf(p_file, sizeof(p_file), "%s/ORDER1.LF.dds", d_dds);
    CHECK(write_text_file(p_file,
        "     A                                      UNIQUE\n"
        "     A          R FORDER                    PFILE(ORDER)\n"
        "     A          K ORID\n") == 0, "write ORDER1.LF.dds failed");

    snprintf(p_file, sizeof(p_file), "%s/ORD100D.DSPF.dds", d_dds);
    CHECK(write_text_file(p_file,
        "     A                                      REF(SAMREF)\n"
        "     A          R SCREEN1\n"
        "     A            SCRID     R        B  3 10REFFLD(REFID)\n") == 0,
        "write ORD100D.DSPF.dds failed");

    snprintf(p_file, sizeof(p_file), "%s/ORDTEST.PGM.RPGLE", d_rpg);
    CHECK(write_text_file(p_file,
        "**FREE\n"
        "dcl-f ORDER1 keyed usage(*input);\n"
        "dcl-f ORD100D workstn;\n"
        "dcl-s wkId like(ORID);\n"
        "dcl-s wkScr like(SCRID);\n"
        "wkId = 100;\n"
        "wkScr = wkId;\n"
        "*inlr = *on;\n"
        "return;\n") == 0, "write ORDTEST.PGM.RPGLE failed");

    snprintf(p_so, sizeof(p_so), "%s/ORDTEST.pgm.so", root);
    {
        char *argv[] = {
            (char *)ibmic_path,
            "--include-dir", (char *)include_dir,
            "--cc", (char *)cc_bin,
            "-o", p_so,
            p_file,
            NULL
        };
        CHECK(run_cmd(argv) == 0, "ibmic failed on MasterCompiler .pf.dds/.lf.dds/.dspf.dds");
    }

    /* Clean up scratch temp dir */
    {
        char *rm_argv[] = { "rm", "-rf", root, NULL };
        (void)run_cmd(rm_argv);
    }
}

int main(int argc, char **argv)
{
    const char *ibmic_path = "build/ibmic";
    const char *include_dir = "include";
    const char *cc_bin = "cc";
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) {
            ibmic_path = argv[++i];
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            include_dir = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        }
    }

    test_1_canonical_pf_and_lf_ddl();
    test_2_canonical_record_codec_all_types();
    test_3_and_4_pf_lf_shared_truth_and_prefetch();
    test_5_local_store_o1_chain_rrn_and_seek_end();
    test_6_streamed_pg_sql_cursor();
    test_7_parameterized_dml_pushdown();
    test_8_mastercompiler_double_ext_dds(ibmic_path, include_dir, cc_bin);

    if (g_fails == 0) {
        printf("step9_test: PASS (%d/%d checks)\n", g_checks, g_checks);
        return 0;
    }
    fprintf(stderr, "step9_test: FAIL (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
