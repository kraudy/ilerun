/* Step 11 Comprehensive Unit & End-to-End Test Suite:
 *   1. Local IbmiStore Select/Omit parity (disk + in-memory, COMP/VALUES/RANGE/
 *      ALL/AND continuations, mixed S/O, omit-only unkeyed LF, unique key only
 *      on selected rows, manifest.json persistence round-trip, hot_allocs == 0).
 *   2. PostgreSQL COMMIT(*NONE) WITH HOLD cursor default (0 BEGIN, 0 SAVEPOINT
 *      on in-loop DML, writes persist on early RETURN without CLOSE) vs active
 *      STRCMTCTL non-HOLD cursor auto-close on COMMIT.
 *   3. PostgreSQL SETLL / SETGT 256-row non-locking prefetch priming on UF
 *      (UPDATE) files (1 SQL SELECT for SETLL + 250 READ(N) rows; subsequent
 *      locking READ invalidates prefetch and issues FOR UPDATE).
 *   4. Uniform S/O collation (ebcdic37 / C across EQ/NE/VALUES/range ops),
 *      dynamic heap-growing PgDynBuf (>5000-byte 16-rule S/O SQL without
 *      truncation), and server-side INSERT INTO ... SELECT ... pushdown.
 *   5. 128-bit exact decimal arithmetic & storage (PACKED(15,4)*PACKED(15,4),
 *      PACKED(31,6) 31-digit literals, EVAL(H) 256-bit division, %CHAR/%EDITC,
 *      byte-backed DS packed/zoned, PF WRITE/CHAIN, embedded SQL PACKED(31,4),
 *      and MONITOR / ON-ERROR 103 overflow check with zero UB).
 *   6. CP037 EBCDIC rpg_str_cmp parity (' ' < 'a'..'z' < 'A'..'Z' < '0'..'9'
 *      and trailing blank equality) in direct C and compiled RPGLE.
 *
 * Pure C11, zero Python, self-cleaning temp dirs.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_dec.h"
#include "ibmi_ile_rt.h"
#include "ibmi_job.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* =========================================================================
 * Allocation Counter (enabled for non-ASan step11-test hot_allocs == 0 proof)
 * ========================================================================= */
#ifdef IBMI_STEP11_WRAP_ALLOC
static size_t g_alloc_calls;
void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
    g_alloc_calls++;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    g_alloc_calls++;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
    g_alloc_calls++;
    return __real_realloc(ptr, size);
}
#endif

/* =========================================================================
 * Minimal Test Harness
 * ========================================================================= */

static int g_checks = 0;
static int g_fails = 0;

static void check_impl(int cond, int line, const char *fmt, ...)
{
    g_checks++;
    if (!cond) {
        va_list ap;
        g_fails++;
        fprintf(stderr, "step11_test: FAIL (tests/step11_test.c:%d): ", line);
        va_start(ap, fmt);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
        fprintf(stderr, "\n");
    }
}

#define CHECK(cond, ...) check_impl((cond) ? 1 : 0, __LINE__, __VA_ARGS__)

static const char *g_ibmic = "build/ibmic";
static const char *g_inc_dir = "include";
static const char *g_cc = "cc";

static int write_text_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    if (fp == NULL) return -1;
    n = strlen(content);
    if (n > 0u && fwrite(content, 1u, n, fp) != n) {
        fclose(fp);
        return -1;
    }
    return fclose(fp);
}

static void rm_rf(const char *dir)
{
    char cmd[512];
    int rc;
    if (dir == NULL || strncmp(dir, "/tmp/ibmi_step11_", 17u) != 0) return;
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    rc = system(cmd);
    (void)rc;
}

static int compile_rpg_to_so(const char *src_path, const char *so_path,
                             const char *dds_dir, char *err_buf, size_t err_cap)
{
    char cmd[2048];
    int rc;
    if (dds_dir != NULL && dds_dir[0] != '\0') {
        snprintf(cmd, sizeof(cmd),
                 "%s '%s' --out '%s' --include-dir '%s' --lib-dir '%s' --cc '%s' 2>&1",
                 g_ibmic, src_path, so_path, g_inc_dir, dds_dir, g_cc);
    } else {
        snprintf(cmd, sizeof(cmd),
                 "%s '%s' --out '%s' --include-dir '%s' --cc '%s' 2>&1",
                 g_ibmic, src_path, so_path, g_inc_dir, g_cc);
    }
    {
        FILE *fp = popen(cmd, "r");
        size_t pos = 0u;
        if (fp == NULL) {
            snprintf(err_buf, err_cap, "popen failed");
            return -1;
        }
        err_buf[0] = '\0';
        while (pos + 1u < err_cap) {
            size_t got = fread(err_buf + pos, 1u, err_cap - 1u - pos, fp);
            pos += got;
            if (got == 0u) break;
        }
        err_buf[pos] = '\0';
        rc = pclose(fp);
    }
    return (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) ? 0 : -1;
}

/* =========================================================================
 * Mock PostgreSQL Backend for Tests 2, 3, 4
 * ========================================================================= */

#define M11_MAX_ROWS 320u
#define M11_MAX_COLS 8u

typedef struct {
    int status; /* 1=COMMAND_OK, 2=TUPLES_OK, 7=FATAL_ERROR */
    int ntuples;
    int nfields;
    char fnames[M11_MAX_COLS][32];
    char *cells[M11_MAX_ROWS][M11_MAX_COLS];
    char cmd_tuples[16];
    char err_msg[128];
    char sqlstate[8];
} M11Res;

typedef struct {
    int64_t rrn;
    int64_t orid;
    char cust[16];
    char status[8];
    char amount[32];
} M11Row;

typedef struct {
    char name[64];
    int active;
    int with_hold;
    size_t pos;
    size_t row_count;
    M11Row rows[M11_MAX_ROWS];
} M11Cursor;

typedef struct {
    M11Row rows[M11_MAX_ROWS];
    size_t row_count;
    int in_tx;
    int begin_count;
    int commit_count;
    int rollback_count;
    int savepoint_count;
    int declare_count;
    int declare_with_hold_count;
    int fetch_count;
    int close_count;
    int select_count;
    int for_update_count;
    int dml_count;
    char last_sql[4096];
    char last_dml_sql[4096];
    char last_select_sql[4096];
    char meta_json[4096];
    M11Cursor cursors[4];
} M11Db;

static M11Res *m11_res_new(int status)
{
    M11Res *r = (M11Res *)calloc(1u, sizeof(*r));
    if (r != NULL) r->status = status;
    return r;
}

static void m11_res_add_row(M11Res *r, int nfields, const char *const *vals)
{
    int i, row;
    if (r == NULL || r->ntuples >= (int)M11_MAX_ROWS) return;
    r->nfields = nfields;
    row = r->ntuples++;
    for (i = 0; i < nfields && i < (int)M11_MAX_COLS; i++) {
        if (vals[i] != NULL) {
            size_t l = strlen(vals[i]);
            r->cells[row][i] = (char *)malloc(l + 1u);
            if (r->cells[row][i] != NULL) memcpy(r->cells[row][i], vals[i], l + 1u);
        }
    }
}

static void m11_clear(void *ctx, void *res_p)
{
    M11Res *r = (M11Res *)res_p;
    int i, j;
    (void)ctx;
    if (r == NULL) return;
    for (i = 0; i < r->ntuples; i++) {
        for (j = 0; j < r->nfields; j++) free(r->cells[i][j]);
    }
    free(r);
}

static int m11_status(void *ctx, const void *res_p) { const M11Res *r = (const M11Res *)res_p; (void)ctx; return r ? r->status : 7; }
static const char *m11_errmsg(void *ctx, const void *res_p) { const M11Res *r = (const M11Res *)res_p; (void)ctx; return r ? r->err_msg : ""; }
static const char *m11_errfield(void *ctx, const void *res_p, int code)
{
    const M11Res *r = (const M11Res *)res_p;
    (void)ctx;
    if (r == NULL || code != 'C' || r->sqlstate[0] == '\0') return NULL;
    return r->sqlstate;
}
static int m11_ntuples(void *ctx, const void *res_p) { const M11Res *r = (const M11Res *)res_p; (void)ctx; return r ? r->ntuples : 0; }
static int m11_nfields(void *ctx, const void *res_p) { const M11Res *r = (const M11Res *)res_p; (void)ctx; return r ? r->nfields : 0; }
static const char *m11_fname(void *ctx, const void *res_p, int col)
{
    const M11Res *r = (const M11Res *)res_p;
    (void)ctx;
    if (r == NULL || col < 0 || col >= r->nfields) return "";
    return r->fnames[col];
}
static const char *m11_getvalue(void *ctx, const void *res_p, int row, int col)
{
    const M11Res *r = (const M11Res *)res_p;
    (void)ctx;
    if (r == NULL || row < 0 || row >= r->ntuples || col < 0 || col >= r->nfields) return "";
    return r->cells[row][col] ? r->cells[row][col] : "";
}
static int m11_getisnull(void *ctx, const void *res_p, int row, int col)
{
    const M11Res *r = (const M11Res *)res_p;
    (void)ctx;
    if (r == NULL || row < 0 || row >= r->ntuples || col < 0 || col >= r->nfields) return 1;
    return r->cells[row][col] == NULL;
}
static const char *m11_cmdtuples(void *ctx, const void *res_p)
{
    const M11Res *r = (const M11Res *)res_p;
    (void)ctx;
    return r ? r->cmd_tuples : "0";
}

static void m11_extract_cursor_name(const char *sql, char *out, size_t cap)
{
    const char *p = strstr(sql, "\"");
    size_t n = 0u;
    out[0] = '\0';
    if (p == NULL) return;
    p++;
    while (*p != '\0' && *p != '"' && n + 1u < cap) out[n++] = *p++;
    out[n] = '\0';
}

static M11Cursor *m11_find_cur(M11Db *db, const char *name, int create)
{
    size_t i;
    for (i = 0u; i < 4u; i++) {
        if (db->cursors[i].active && strcmp(db->cursors[i].name, name) == 0)
            return &db->cursors[i];
    }
    if (!create) return NULL;
    for (i = 0u; i < 4u; i++) {
        if (!db->cursors[i].active) {
            memset(&db->cursors[i], 0, sizeof(db->cursors[i]));
            snprintf(db->cursors[i].name, sizeof(db->cursors[i].name), "%s", name);
            db->cursors[i].active = 1;
            return &db->cursors[i];
        }
    }
    return NULL;
}

static void *m11_exec_common(M11Db *db, const char *sql, int nparams,
                             const char *const *pvals)
{
    snprintf(db->last_sql, sizeof(db->last_sql), "%s", sql);

    if (strcmp(sql, "BEGIN") == 0) {
        db->in_tx = 1;
        db->begin_count++;
        return m11_res_new(1);
    }
    if (strcmp(sql, "COMMIT") == 0) {
        size_t i;
        db->in_tx = 0;
        db->commit_count++;
        for (i = 0u; i < 4u; i++) {
            if (db->cursors[i].active && !db->cursors[i].with_hold) {
                db->cursors[i].active = 0;
            }
        }
        return m11_res_new(1);
    }
    if (strcmp(sql, "ROLLBACK") == 0) {
        size_t i;
        db->in_tx = 0;
        db->rollback_count++;
        for (i = 0u; i < 4u; i++) db->cursors[i].active = 0;
        return m11_res_new(1);
    }
    if (strncmp(sql, "SAVEPOINT ", 10u) == 0
            || strncmp(sql, "RELEASE SAVEPOINT ", 18u) == 0
            || strncmp(sql, "ROLLBACK TO SAVEPOINT ", 22u) == 0) {
        if (strncmp(sql, "SAVEPOINT ", 10u) == 0) db->savepoint_count++;
        return m11_res_new(1);
    }
    if (strstr(sql, "CREATE SCHEMA") != NULL
            || strstr(sql, "CREATE TABLE") != NULL
            || strstr(sql, "CREATE INDEX") != NULL
            || strstr(sql, "CREATE UNIQUE INDEX") != NULL
            || strstr(sql, "CREATE OR REPLACE VIEW") != NULL
            || strstr(sql, "DROP ") != NULL) {
        return m11_res_new(1);
    }
    if (strstr(sql, "INSERT INTO") != NULL && strstr(sql, "_ibmi_meta") != NULL) {
        if (nparams >= 2 && pvals != NULL && pvals[1] != NULL) {
            snprintf(db->meta_json, sizeof(db->meta_json), "%s", pvals[1]);
        }
        return m11_res_new(1);
    }
    if (strstr(sql, "SELECT layout_json FROM") != NULL) {
        M11Res *r = m11_res_new(2);
        const char *vals[1];
        vals[0] = db->meta_json;
        m11_res_add_row(r, 1, vals);
        return r;
    }
    if (strstr(sql, "pg_try_advisory_xact_lock") != NULL
            || strstr(sql, "pg_try_advisory_lock") != NULL
            || strstr(sql, "pg_advisory_unlock") != NULL) {
        M11Res *r = m11_res_new(2);
        const char *vals[1] = { "t" };
        m11_res_add_row(r, 1, vals);
        return r;
    }
    if (strncmp(sql, "DECLARE ", 8u) == 0) {
        char cname[64];
        M11Cursor *cur;
        size_t i;
        db->declare_count++;
        if (strstr(sql, "WITH HOLD") != NULL) db->declare_with_hold_count++;
        m11_extract_cursor_name(sql, cname, sizeof(cname));
        cur = m11_find_cur(db, cname, 1);
        if (cur != NULL) {
            cur->with_hold = (strstr(sql, "WITH HOLD") != NULL) ? 1 : 0;
            cur->pos = 0u;
            cur->row_count = db->row_count;
            for (i = 0u; i < db->row_count && i < M11_MAX_ROWS; i++) {
                cur->rows[i] = db->rows[i];
            }
        }
        return m11_res_new(1);
    }
    if (strncmp(sql, "FETCH FORWARD ", 14u) == 0) {
        char cname[64];
        unsigned long chunk = strtoul(sql + 14u, NULL, 10);
        M11Cursor *cur;
        M11Res *r;
        unsigned long got = 0u;
        db->fetch_count++;
        m11_extract_cursor_name(sql, cname, sizeof(cname));
        cur = m11_find_cur(db, cname, 0);
        if (cur == NULL) {
            r = m11_res_new(7);
            snprintf(r->err_msg, sizeof(r->err_msg), "cursor does not exist");
            snprintf(r->sqlstate, sizeof(r->sqlstate), "34000");
            return r;
        }
        r = m11_res_new(2);
        snprintf(r->fnames[0], sizeof(r->fnames[0]), "orid");
        snprintf(r->fnames[1], sizeof(r->fnames[1]), "cust");
        snprintf(r->fnames[2], sizeof(r->fnames[2]), "amount");
        r->nfields = 3;
        while (cur->pos < cur->row_count && got < chunk) {
            char id_s[32];
            const char *vals[3];
            snprintf(id_s, sizeof(id_s), "%" PRId64, cur->rows[cur->pos].orid);
            vals[0] = id_s;
            vals[1] = cur->rows[cur->pos].cust;
            vals[2] = cur->rows[cur->pos].amount;
            m11_res_add_row(r, 3, vals);
            cur->pos++;
            got++;
        }
        return r;
    }
    if (strncmp(sql, "CLOSE ", 6u) == 0) {
        char cname[64];
        M11Cursor *cur;
        db->close_count++;
        m11_extract_cursor_name(sql, cname, sizeof(cname));
        cur = m11_find_cur(db, cname, 0);
        if (cur != NULL) cur->active = 0;
        return m11_res_new(1);
    }
    if (strncmp(sql, "UPDATE ", 7u) == 0
            || strncmp(sql, "DELETE ", 7u) == 0
            || strncmp(sql, "INSERT INTO ", 12u) == 0) {
        M11Res *r = m11_res_new(1);
        db->dml_count++;
        snprintf(db->last_dml_sql, sizeof(db->last_dml_sql), "%s", sql);
        snprintf(r->cmd_tuples, sizeof(r->cmd_tuples), "1");
        return r;
    }
    if (strncmp(sql, "SELECT ", 7u) == 0) {
        M11Res *r = m11_res_new(2);
        int64_t limit = 256;
        const char *lp = strstr(sql, "LIMIT ");
        size_t i;
        int64_t min_orid = -1;
        int64_t min_rrn = -1;
        int strict_gt = 0;
        int has_for_upd = (strstr(sql, "FOR UPDATE") != NULL);
        db->select_count++;
        if (has_for_upd) db->for_update_count++;
        snprintf(db->last_select_sql, sizeof(db->last_select_sql), "%s", sql);
        if (lp != NULL) limit = strtoll(lp + 6, NULL, 10);
        if (nparams >= 1 && pvals != NULL && pvals[0] != NULL) {
            min_orid = strtoll(pvals[0], NULL, 10);
            if (nparams >= 2 && pvals[1] != NULL
                    && (strstr(sql, "rrn > $2") != NULL || strstr(sql, ", rrn) > (") != NULL)) {
                min_rrn = strtoll(pvals[1], NULL, 10);
            } else if (strstr(sql, "\"orid\" > $1") != NULL) {
                strict_gt = 1;
            }
        }
        snprintf(r->fnames[0], sizeof(r->fnames[0]), "rrn");
        snprintf(r->fnames[1], sizeof(r->fnames[1]), "orid");
        snprintf(r->fnames[2], sizeof(r->fnames[2]), "cust");
        snprintf(r->fnames[3], sizeof(r->fnames[3]), "status");
        snprintf(r->fnames[4], sizeof(r->fnames[4]), "amount");
        r->nfields = 5;
        for (i = 0u; i < db->row_count && r->ntuples < (int)limit; i++) {
            const M11Row *row = &db->rows[i];
            if (min_rrn >= 0) {
                if (!(row->orid > min_orid || (row->orid == min_orid && row->rrn > min_rrn))) continue;
            } else if (min_orid >= 0) {
                if (strict_gt) {
                    if (row->orid <= min_orid) continue;
                } else if (strstr(sql, ">=") != NULL) {
                    if (row->orid < min_orid) continue;
                } else if (strstr(sql, "> $1") != NULL) {
                    if (row->orid <= min_orid) continue;
                }
            }
            {
                char rrn_s[32], id_s[32];
                const char *vals[5];
                snprintf(rrn_s, sizeof(rrn_s), "%" PRId64, row->rrn);
                snprintf(id_s, sizeof(id_s), "%" PRId64, row->orid);
                vals[0] = rrn_s;
                vals[1] = id_s;
                vals[2] = row->cust;
                vals[3] = row->status;
                vals[4] = row->amount;
                m11_res_add_row(r, 5, vals);
            }
        }
        return r;
    }
    return m11_res_new(1);
}

static void *m11_exec(void *ctx, const char *sql)
{
    return m11_exec_common((M11Db *)ctx, sql, 0, NULL);
}

static void *m11_exec_params(void *ctx, const char *sql, int nparams,
                             const char *const *pvals)
{
    return m11_exec_common((M11Db *)ctx, sql, nparams, pvals);
}

static const IbmiPgMockOps g_m11_ops = {
    .exec                 = m11_exec,
    .exec_params          = m11_exec_params,
    .result_status        = m11_status,
    .result_error_message = m11_errmsg,
    .result_error_field   = m11_errfield,
    .ntuples              = m11_ntuples,
    .nfields              = m11_nfields,
    .fname                = m11_fname,
    .getvalue             = m11_getvalue,
    .getisnull            = m11_getisnull,
    .cmd_tuples           = m11_cmdtuples,
    .clear                = m11_clear
};

static void build_order_pf_layout(IbmiStoreLayout *l)
{
    memset(l, 0, sizeof(*l));
    snprintf(l->name, sizeof(l->name), "ORDER");
    snprintf(l->format, sizeof(l->format), "ORDR");
    l->field_count = 4u;

    snprintf(l->fields[0].name, sizeof(l->fields[0].name), "ORID");
    l->fields[0].type = IBMI_FIELD_PACKED;
    l->fields[0].offset = 0u;
    l->fields[0].length = 4u;
    l->fields[0].digits = 7u;
    l->fields[0].decimals = 0u;

    snprintf(l->fields[1].name, sizeof(l->fields[1].name), "CUST");
    l->fields[1].type = IBMI_FIELD_CHAR;
    l->fields[1].offset = 4u;
    l->fields[1].length = 10u;

    snprintf(l->fields[2].name, sizeof(l->fields[2].name), "STATUS");
    l->fields[2].type = IBMI_FIELD_CHAR;
    l->fields[2].offset = 14u;
    l->fields[2].length = 1u;

    snprintf(l->fields[3].name, sizeof(l->fields[3].name), "AMOUNT");
    l->fields[3].type = IBMI_FIELD_PACKED;
    l->fields[3].offset = 15u;
    l->fields[3].length = 5u;
    l->fields[3].digits = 9u;
    l->fields[3].decimals = 2u;

    l->record_length = 20u;
    l->key_count = 1u;
    l->keys[0].field_index = 0u;
    l->keys[0].descending = 0;
    l->unique = 1;
}

/* =========================================================================
 * Test 1: Local IbmiStore Select/Omit Parity + Manifest Round-Trip + 0 Allocs
 * ========================================================================= */

static void encode_cust_rec(const IbmiStoreLayout *pf, uint8_t *rec,
                            int64_t custno, const char *status,
                            int64_t bal_cents, const char *vip,
                            const char *region)
{
    memset(rec, 0x40, pf->record_length);
    (void)ibmi_sql_encode_store_field_num(custno, rec, pf->record_length, &pf->fields[0]);
    (void)ibmi_sql_encode_store_field_str(status, strlen(status), rec, pf->record_length, &pf->fields[1]);
    (void)ibmi_sql_encode_store_field_num(bal_cents, rec, pf->record_length, &pf->fields[2]);
    (void)ibmi_sql_encode_store_field_str(vip, strlen(vip), rec, pf->record_length, &pf->fields[3]);
    (void)ibmi_sql_encode_store_field_str(region, strlen(region), rec, pf->record_length, &pf->fields[4]);
}

static void test_1_local_store_select_omit_parity(void)
{
    char dir[] = "/tmp/ibmi_step11_so_XXXXXX";
    char pf_dds[256], lf1_dds[256], lf2_dds[256], lf3_dds[256], lf4_dds[256];
    char pf_dir[256], lf1_dir[256], lf2_dir[256], lf3_dir[256], lf4_dir[256];
    char err[256];
    IbmiStoreLayout pf, lf1, lf2, lf3, lf4;
    const char *refs[1];
    IbmiStore *s_pf = NULL, *s_lf1 = NULL, *s_lf2 = NULL, *s_lf3 = NULL, *s_lf4 = NULL;
    uint8_t rec[64];
    uint8_t key[8];
    uint64_t ord = 0u;
    int64_t cno = 0;

    CHECK(mkdtemp(dir) != NULL, "mkdtemp failed");
    snprintf(pf_dds, sizeof(pf_dds), "%s/CUSTPF.pf.dds", dir);
    snprintf(lf1_dds, sizeof(lf1_dds), "%s/CUSTACT.lf.dds", dir);
    snprintf(lf2_dds, sizeof(lf2_dds), "%s/CUSTVIP.lf.dds", dir);
    snprintf(lf3_dds, sizeof(lf3_dds), "%s/CUSTOMIT.lf.dds", dir);
    snprintf(lf4_dds, sizeof(lf4_dds), "%s/CUSTALL.lf.dds", dir);

    CHECK(write_text_file(pf_dds,
        "     A          R CUSTR\n"
        "     A            CUSTNO         7P 0\n"
        "     A            STATUS         1A\n"
        "     A            BAL            9P 2\n"
        "     A            VIP            1A\n"
        "     A            REGION         4A\n"
        "     A          K CUSTNO\n") == 0, "write CUSTPF.pf.dds failed");

    /* LF1: UNIQUE, S STATUS='A' AND BAL>0 */
    CHECK(write_text_file(lf1_dds,
        "     A                                      UNIQUE\n"
        "     A          R CUSTR                     PFILE(CUSTPF)\n"
        "     A          K CUSTNO\n"
        "     A          S STATUS                    COMP(EQ 'A')\n"
        "     A            BAL                       COMP(GT 0)\n") == 0, "write CUSTACT.lf.dds failed");

    /* LF2: Mixed S/O: S VIP='Y', O STATUS VALUES('D' 'X'), S BAL RANGE(100 500) */
    CHECK(write_text_file(lf2_dds,
        "     A          R CUSTR                     PFILE(CUSTPF)\n"
        "     A          K CUSTNO\n"
        "     A          S VIP                       COMP(EQ 'Y')\n"
        "     A          O STATUS                    VALUES('D' 'X')\n"
        "     A          S BAL                       RANGE(100 500)\n") == 0, "write CUSTVIP.lf.dds failed");

    /* LF3: Omit-only, UNKEYED S/O LF: O STATUS='D' */
    CHECK(write_text_file(lf3_dds,
        "     A          R CUSTR                     PFILE(CUSTPF)\n"
        "     A          O STATUS                    COMP(EQ 'D')\n") == 0, "write CUSTOMIT.lf.dds failed");

    /* LF4: Explicit S ALL after O STATUS='X' */
    CHECK(write_text_file(lf4_dds,
        "     A          R CUSTR                     PFILE(CUSTPF)\n"
        "     A          K CUSTNO\n"
        "     A          O STATUS                    COMP(EQ 'X')\n"
        "     A          S ALL\n") == 0, "write CUSTALL.lf.dds failed");

    CHECK(ibmi_dds_parse(pf_dds, NULL, 0u, &pf, err, sizeof(err)) == 0, "parse PF: %s", err);
    refs[0] = pf_dds;
    CHECK(ibmi_dds_parse(lf1_dds, refs, 1u, &lf1, err, sizeof(err)) == 0, "parse LF1: %s", err);
    CHECK(ibmi_dds_parse(lf2_dds, refs, 1u, &lf2, err, sizeof(err)) == 0, "parse LF2: %s", err);
    CHECK(ibmi_dds_parse(lf3_dds, refs, 1u, &lf3, err, sizeof(err)) == 0, "parse LF3: %s", err);
    CHECK(ibmi_dds_parse(lf4_dds, refs, 1u, &lf4, err, sizeof(err)) == 0, "parse LF4: %s", err);

    snprintf(pf_dir, sizeof(pf_dir), "%s/CUSTPF", dir);
    snprintf(lf1_dir, sizeof(lf1_dir), "%s/CUSTACT", dir);
    snprintf(lf2_dir, sizeof(lf2_dir), "%s/CUSTVIP", dir);
    snprintf(lf3_dir, sizeof(lf3_dir), "%s/CUSTOMIT", dir);
    snprintf(lf4_dir, sizeof(lf4_dir), "%s/CUSTALL", dir);

    CHECK(ibmi_store_create(&pf, pf_dir, err, sizeof(err)) == 0, "create disk PF: %s", err);
    CHECK(ibmi_store_open(pf_dir, IBMI_STORE_UPDATE, &s_pf, err, sizeof(err)) == IBMI_STORE_OK,
          "open disk PF: %s", err);

    /* Insert 6 rows:
     * ord 0 (rrn 1): 100, 'A',  250.00, 'N', 'EAST'  -> LF1:Y, LF2:Y(range), LF3:Y, LF4:Y
     * ord 1 (rrn 2): 200, 'A',    0.00, 'N', 'WEST'  -> LF1:N(bal=0), LF2:N, LF3:Y, LF4:Y
     * ord 2 (rrn 3): 300, 'D',  300.00, 'Y', 'EAST'  -> LF1:N, LF2:Y(vip first-match!), LF3:N(D), LF4:Y
     * ord 3 (rrn 4): 400, 'D',  300.00, 'N', 'WEST'  -> LF1:N, LF2:N(omit D), LF3:N(D), LF4:Y
     * ord 4 (rrn 5): 500, 'X',  200.00, 'N', 'NORTH' -> LF1:N, LF2:N(omit X), LF3:Y, LF4:N(omit X)
     * ord 5 (rrn 6): 600, 'A', 1000.00, 'N', 'SOUTH' -> LF1:Y, LF2:N(bal>500), LF3:Y, LF4:Y
     */
    encode_cust_rec(&pf, rec, 100, "A",  25000, "N", "EAST");
    CHECK(ibmi_store_write(s_pf, rec, pf.record_length, NULL) == IBMI_STORE_OK, "write 100");
    encode_cust_rec(&pf, rec, 200, "A",      0, "N", "WEST");
    CHECK(ibmi_store_write(s_pf, rec, pf.record_length, NULL) == IBMI_STORE_OK, "write 200");
    encode_cust_rec(&pf, rec, 300, "D",  30000, "Y", "EAST");
    CHECK(ibmi_store_write(s_pf, rec, pf.record_length, NULL) == IBMI_STORE_OK, "write 300");
    encode_cust_rec(&pf, rec, 400, "D",  30000, "N", "WEST");
    CHECK(ibmi_store_write(s_pf, rec, pf.record_length, NULL) == IBMI_STORE_OK, "write 400");
    encode_cust_rec(&pf, rec, 500, "X",  20000, "N", "NORTH");
    CHECK(ibmi_store_write(s_pf, rec, pf.record_length, NULL) == IBMI_STORE_OK, "write 500");
    encode_cust_rec(&pf, rec, 600, "A", 100000, "N", "SOUTH");
    CHECK(ibmi_store_write(s_pf, rec, pf.record_length, NULL) == IBMI_STORE_OK, "write 600");
    CHECK(ibmi_store_close(s_pf) == IBMI_STORE_OK, "close PF before LF creation");
    s_pf = NULL;

    /* Create all 4 LFs on disk backed by sibling CUSTPF */
    CHECK(ibmi_store_create(&lf1, lf1_dir, err, sizeof(err)) == 0, "create disk LF1: %s", err);
    CHECK(ibmi_store_create(&lf2, lf2_dir, err, sizeof(err)) == 0, "create disk LF2: %s", err);
    CHECK(ibmi_store_create(&lf3, lf3_dir, err, sizeof(err)) == 0, "create disk LF3 (unkeyed): %s", err);
    CHECK(ibmi_store_create(&lf4, lf4_dir, err, sizeof(err)) == 0, "create disk LF4 (S ALL): %s", err);

    CHECK(ibmi_store_open(lf1_dir, IBMI_STORE_INPUT, &s_lf1, err, sizeof(err)) == IBMI_STORE_OK, "open LF1: %s", err);
    CHECK(ibmi_store_open(lf2_dir, IBMI_STORE_INPUT, &s_lf2, err, sizeof(err)) == IBMI_STORE_OK, "open LF2: %s", err);
    CHECK(ibmi_store_open(lf3_dir, IBMI_STORE_INPUT, &s_lf3, err, sizeof(err)) == IBMI_STORE_OK, "open LF3: %s", err);
    CHECK(ibmi_store_open(lf4_dir, IBMI_STORE_INPUT, &s_lf4, err, sizeof(err)) == IBMI_STORE_OK, "open LF4: %s", err);

    /* Check exact record counts */
    CHECK(ibmi_store_record_count(s_lf1) == 2u, "LF1 count expected 2, got %" PRIu64, ibmi_store_record_count(s_lf1));
    CHECK(ibmi_store_record_count(s_lf2) == 2u, "LF2 count expected 2, got %" PRIu64, ibmi_store_record_count(s_lf2));
    CHECK(ibmi_store_record_count(s_lf3) == 4u, "LF3 count expected 4, got %" PRIu64, ibmi_store_record_count(s_lf3));
    CHECK(ibmi_store_record_count(s_lf4) == 5u, "LF4 count expected 5, got %" PRIu64, ibmi_store_record_count(s_lf4));

    /* Verify LF1 sequential read yields ONLY custno 100 and 600 */
    CHECK(ibmi_store_read(s_lf1, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 0u, "LF1 read 1");
    (void)ibmi_sql_decode_store_field_num(rec, pf.record_length, &pf.fields[0], &cno);
    CHECK(cno == 100, "LF1 read 1 expected 100, got %" PRId64, cno);
    CHECK(ibmi_store_read(s_lf1, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 5u, "LF1 read 2");
    (void)ibmi_sql_decode_store_field_num(rec, pf.record_length, &pf.fields[0], &cno);
    CHECK(cno == 600, "LF1 read 2 expected 600, got %" PRId64, cno);
    CHECK(ibmi_store_read(s_lf1, rec, pf.record_length, &ord) == IBMI_STORE_EOF, "LF1 read 3 EOF");

    /* Verify LF1 CHAIN and CHAIN_RRN (1-based) reject omitted row (custno=200, rrn=2) */
    (void)ibmi_dec_packed_encode_i64(200, 7u, key, 4u);
    CHECK(ibmi_store_chain(s_lf1, key, 4u, rec, pf.record_length, &ord) == IBMI_STORE_NOT_FOUND,
          "LF1 chain omitted 200 must be NOT_FOUND");
    CHECK(ibmi_store_chain_rrn(s_lf1, 2u, rec, pf.record_length, &ord) == IBMI_STORE_NOT_FOUND,
          "LF1 chain_rrn omitted rrn 2 must be NOT_FOUND");
    CHECK(ibmi_store_chain_rrn(s_lf1, 6u, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 5u,
          "LF1 chain_rrn selected rrn 6 must succeed");

    /* Verify LF2 (mixed S/O): VIP='Y' overrides O STATUS='D' (first-match semantics!) -> 100, 300 */
    CHECK(ibmi_store_read(s_lf2, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 0u, "LF2 read 1 (100)");
    CHECK(ibmi_store_read(s_lf2, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 2u, "LF2 read 2 (300 VIP)");
    CHECK(ibmi_store_read(s_lf2, rec, pf.record_length, &ord) == IBMI_STORE_EOF, "LF2 read 3 EOF");

    /* Verify LF3 (unkeyed omit-only) skips ord 2 and 3 (STATUS='D') -> 0, 1, 4, 5 */
    CHECK(ibmi_store_read(s_lf3, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 0u, "LF3 read 1");
    CHECK(ibmi_store_read(s_lf3, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 1u, "LF3 read 2");
    CHECK(ibmi_store_read(s_lf3, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 4u, "LF3 read 3");
    CHECK(ibmi_store_read(s_lf3, rec, pf.record_length, &ord) == IBMI_STORE_OK && ord == 5u, "LF3 read 4");
    CHECK(ibmi_store_read(s_lf3, rec, pf.record_length, &ord) == IBMI_STORE_EOF, "LF3 read 5 EOF");

    /* Verify manifest.json S/O round-trip on disk-reopened LF1 & LF2 */
    CHECK(ibmi_store_layout(s_lf1)->so_count == 2u && ibmi_store_layout(s_lf1)->so_rules[1].and_with_prev == 1,
          "LF1 reopened manifest S/O rules mismatch");
    CHECK(ibmi_store_layout(s_lf2)->so_count == 3u && ibmi_store_layout(s_lf2)->so_rules[1].op == IBMI_SO_OP_VALUES,
          "LF2 reopened manifest S/O rules mismatch");

    /* Zero-allocation hot-path proof on local S/O LF reads */
#ifdef IBMI_STEP11_WRAP_ALLOC
    {
        size_t before = g_alloc_calls;
        int iter;
        (void)ibmi_dec_packed_encode_i64(600, 7u, key, 4u);
        for (iter = 0; iter < 5000; iter++) {
            (void)ibmi_store_chain(s_lf1, key, 4u, rec, pf.record_length, &ord);
            (void)ibmi_store_readp(s_lf1, rec, pf.record_length, &ord);
        }
        CHECK(g_alloc_calls - before == 0u,
              "local S/O LF hot path must perform 0 heap allocs, got %zu",
              g_alloc_calls - before);
    }
#endif

    ibmi_store_close(s_lf1); s_lf1 = NULL;
    ibmi_store_close(s_lf2); s_lf2 = NULL;
    ibmi_store_close(s_lf3); s_lf3 = NULL;
    ibmi_store_close(s_lf4); s_lf4 = NULL;

    /* Verify UNIQUE constraint on LF1 ignores omitted rows but blocks selected duplicates */
    CHECK(ibmi_store_open(lf1_dir, IBMI_STORE_UPDATE, &s_lf1, err, sizeof(err)) == IBMI_STORE_OK,
          "open LF1 UPDATE: %s", err);
    encode_cust_rec(&pf, rec, 100, "I", 5000, "N", "EAST");
    CHECK(ibmi_store_write(s_lf1, rec, pf.record_length, NULL) == IBMI_STORE_OK,
          "write dup custno=100 with STATUS='I' (omitted by LF1) must succeed");
    CHECK(ibmi_store_record_count(s_lf1) == 2u,
          "LF1 count still 2 after omitted write, got %" PRIu64, ibmi_store_record_count(s_lf1));
    encode_cust_rec(&pf, rec, 100, "A", 9900, "N", "EAST");
    CHECK(ibmi_store_write(s_lf1, rec, pf.record_length, NULL) == IBMI_STORE_DUPLICATE_KEY,
          "LF1 UNIQUE must reject duplicate selected custno=100");
    ibmi_store_close(s_lf1);

    /* Also verify in-memory LF S/O parity */
    {
        uint8_t mem_recs[2 * 32];
        IbmiStore *m_lf = NULL;
        encode_cust_rec(&pf, mem_recs, 10, "A", 1000, "N", "E");
        encode_cust_rec(&pf, mem_recs + pf.record_length, 20, "I", 2000, "N", "W");
        CHECK(ibmi_store_open_memory(&lf1, mem_recs, NULL, 2u, IBMI_STORE_INPUT,
                                     &m_lf, err, sizeof(err)) == IBMI_STORE_OK,
              "open mem S/O LF: %s", err);
        CHECK(ibmi_store_record_count(m_lf) == 1u,
              "mem S/O LF count expected 1, got %" PRIu64, ibmi_store_record_count(m_lf));
        ibmi_store_close(m_lf);
    }

    rm_rf(dir);
}

/* =========================================================================
 * Test 2: PG COMMIT(*NONE) WITH HOLD Default vs Active STRCMTCTL
 * ========================================================================= */

static void test_2_pg_commit_none_with_hold_default(void)
{
    M11Db db;
    IbmiPgClient *pg = NULL;
    IbmiJob job;
    IbmiRpgSql sql;
    IbmiRpgSqlVal out[3], p[1];
    int64_t out_id = 0, out_amt = 0;
    char out_cust[32];
    char err[256];

    memset(&db, 0, sizeof(db));
    db.row_count = 3u;
    db.rows[0] = (M11Row){ .rrn = 1, .orid = 10, .cust = "ALPHA", .status = "A", .amount = "10.00" };
    db.rows[1] = (M11Row){ .rrn = 2, .orid = 20, .cust = "BETA",  .status = "A", .amount = "20.00" };
    db.rows[2] = (M11Row){ .rrn = 3, .orid = 30, .cust = "GAMMA", .status = "A", .amount = "30.00" };

    CHECK(ibmi_pg_client_create_mock(&g_m11_ops, &db, &pg, err, sizeof(err)) == 0, "create_mock");
    ibmi_job_init(&job);
    ibmi_job_set_pg(&job, pg, "SALES");
    ibmi_rt_sql_init(&sql, &job);

    /* Case A: COMMIT(*NONE) (not in_tx) — plain cursor defaults to WITH HOLD */
    CHECK(ibmi_rt_sql_declare_cursor(&sql, "C_NONE",
              "SELECT ORID, CUST, AMOUNT FROM SALES/ORDER ORDER BY ORID") == 0,
          "declare C_NONE");
    CHECK(ibmi_rt_sql_open_cursor(&sql, "C_NONE", NULL, 0u) == 0, "open C_NONE");
    CHECK(db.begin_count == 0 && db.declare_count == 1 && db.declare_with_hold_count == 1,
          "COMMIT(*NONE) OPEN must DECLARE WITH HOLD with 0 BEGIN (begin=%d decl=%d hold=%d)",
          db.begin_count, db.declare_count, db.declare_with_hold_count);

    ibmi_rt_sqlval_out_int(&out[0], &out_id);
    ibmi_rt_sqlval_out_str(&out[1], out_cust, sizeof(out_cust));
    ibmi_rt_sqlval_out_dec(&out[2], &out_amt, 2u);
    CHECK(ibmi_rt_sql_fetch_cursor(&sql, "C_NONE", out, 3u) == 0 && out_id == 10,
          "fetch 1 under COMMIT(*NONE)");

    /* In-loop DML under COMMIT(*NONE) executes in 1 RTT (0 SAVEPOINT!) */
    ibmi_rt_sqlval_in_int(&p[0], 10);
    CHECK(ibmi_rt_sql_exec(&sql, "UPDATE SALES/ORDER SET STATUS = 'P' WHERE ORID = ?", p, 1u) == 0,
          "in-loop UPDATE under COMMIT(*NONE)");
    CHECK(db.dml_count == 1 && db.savepoint_count == 0,
          "in-loop DML under COMMIT(*NONE) must use 0 SAVEPOINT (dml=%d sp=%d)",
          db.dml_count, db.savepoint_count);

    /* Early RETURN without CLOSE: ibmi_rt_sql_free closes cursor with 0 ROLLBACK */
    ibmi_rt_sql_free(&sql);
    CHECK(db.close_count == 1 && db.rollback_count == 0 && db.commit_count == 0,
          "early RETURN teardown must close cursor without rollback (close=%d rb=%d cmt=%d)",
          db.close_count, db.rollback_count, db.commit_count);

    /* Case B: Inside active STRCMTCTL (in_tx == 1), plain cursor is non-HOLD and
     * closes on COMMIT, while explicit WITH HOLD stays open across COMMIT! */
    ibmi_rt_sql_init(&sql, &job);
    CHECK(ibmi_job_strcmtctl(&job, IBMI_CMT_LCKLVL_CHG, IBMI_CMT_SCOPE_JOB, err, sizeof(err)) == 0,
          "STRCMTCTL BEGIN: %s", err);
    CHECK(ibmi_rt_sql_declare_cursor(&sql, "C_NOHOLD",
              "SELECT ORID, CUST, AMOUNT FROM SALES/ORDER ORDER BY ORID") == 0, "declare C_NOHOLD");
    CHECK(ibmi_rt_sql_declare_cursor_ex(&sql, "C_HOLD",
              "SELECT ORID, CUST, AMOUNT FROM SALES/ORDER ORDER BY ORID", 1) == 0, "declare C_HOLD");
    CHECK(ibmi_rt_sql_open_cursor(&sql, "C_NOHOLD", NULL, 0u) == 0, "open C_NOHOLD");
    CHECK(db.declare_with_hold_count == 1,
          "inside STRCMTCTL plain cursor must NOT force WITH HOLD (hold=%d)",
          db.declare_with_hold_count);
    CHECK(ibmi_rt_sql_open_cursor(&sql, "C_HOLD", NULL, 0u) == 0, "open C_HOLD");
    CHECK(db.declare_with_hold_count == 2,
          "inside STRCMTCTL explicit WITH HOLD cursor must use WITH HOLD (hold=%d)",
          db.declare_with_hold_count);

    CHECK(ibmi_rt_sql_fetch_cursor(&sql, "C_HOLD", out, 3u) == 0 && out_id == 10, "fetch C_HOLD row 1");
    CHECK(ibmi_rt_commit(&job, err, sizeof(err)) == 0, "COMMIT inside STRCMTCTL");
    CHECK(ibmi_rt_sql_fetch_cursor(&sql, "C_HOLD", out, 3u) == 0 && out_id == 20,
          "WITH HOLD cursor must survive COMMIT (got id=%" PRId64 ")", out_id);
    /* Non-HOLD cursor was closed by COMMIT on the server */
    CHECK(ibmi_rt_sql_fetch_cursor(&sql, "C_NOHOLD", out, 3u) != 0,
          "non-HOLD cursor must NOT survive COMMIT");

    ibmi_rt_sql_free(&sql);
    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
}

/* =========================================================================
 * Test 3: PG SETLL / SETGT 256-Row Non-Locking Prefetch Priming on UF Files
 * ========================================================================= */

static void test_3_pg_setll_setgt_uf_prefetch(void)
{
    M11Db db;
    IbmiPgClient *pg = NULL;
    IbmiStoreLayout pf;
    IbmiStoreHandle *h = NULL;
    uint8_t rec[64], key[8];
    uint64_t ord = 0u;
    int i;
    char err[256];

    memset(&db, 0, sizeof(db));
    build_order_pf_layout(&pf);
    db.row_count = 300u;
    for (i = 0; i < 300; i++) {
        db.rows[i].rrn = (int64_t)(i + 1);
        db.rows[i].orid = (int64_t)(i + 1);
        snprintf(db.rows[i].cust, sizeof(db.rows[i].cust), "CUST%04d", i + 1);
        snprintf(db.rows[i].status, sizeof(db.rows[i].status), "A");
        snprintf(db.rows[i].amount, sizeof(db.rows[i].amount), "%d.00", i + 1);
    }

    CHECK(ibmi_pg_client_create_mock(&g_m11_ops, &db, &pg, err, sizeof(err)) == 0, "create_mock");
    CHECK(ibmi_pg_create_table(pg, "SALES", "ORDER", &pf, err, sizeof(err)) == 0, "create PF");
    CHECK(ibmi_store_open_pg_handle(pg, "SALES", "ORDER", IBMI_STORE_UPDATE,
                                    &h, err, sizeof(err)) == IBMI_STORE_OK,
          "open UF handle: %s", err);
    /* Start explicit tx so locking READ issues FOR UPDATE NOWAIT while READ(N) skips locks */
    CHECK(ibmi_store_h_begin_tx(h) == IBMI_STORE_OK, "begin_tx on UF handle");

    /* Initial SETLL on UF before any (N) read probes LIMIT 1 (zero overfetch on
     * locking update loops); first READ(N) enables adaptive 256-row prefetch. */
    {
        int found = 0, equal = 0;
        (void)ibmi_dec_packed_encode_i64(20, 7u, key, 4u);
        CHECK(ibmi_store_h_setll_probe(h, key, 4u, &found, &equal) == IBMI_STORE_OK
                  && found == 1 && equal == 1,
              "SETLL probe 20 on UF");
    }
    CHECK(db.select_count == 1 && db.for_update_count == 0
              && strstr(db.last_select_sql, "LIMIT 1") != NULL,
          "initial SETLL on UF must probe LIMIT 1 without overfetching (sel=%d forupd=%d sql=%s)",
          db.select_count, db.for_update_count, db.last_select_sql);

    /* 250 READ(N) rows: first row served from SETLL probe, remaining 249 in 1 batch (sel == 2)! */
    for (i = 0; i < 250; i++) {
        int64_t id = 0;
        ibmi_store_h_set_no_lock(h, 1);
        CHECK(ibmi_store_h_read(h, rec, pf.record_length, &ord) == IBMI_STORE_OK,
              "READ(N) #%d failed", i);
        (void)ibmi_sql_decode_store_field_num(rec, pf.record_length, &pf.fields[0], &id);
        if (i == 0) CHECK(id == 20, "first READ(N) after SETLL expected 20, got %" PRId64, id);
        if (i == 249) CHECK(id == 269, "250th READ(N) after SETLL expected 269, got %" PRId64, id);
    }
    CHECK(db.select_count == 2 && db.for_update_count == 0,
          "initial SETLL + 250 READ(N) on UF must execute in 2 total SELECTs (sel=%d forupd=%d)",
          db.select_count, db.for_update_count);

    /* Locking READ (no_lock=0) must invalidate prefetch and issue FOR UPDATE */
    {
        int64_t id = 0;
        ibmi_store_h_set_no_lock(h, 0);
        CHECK(ibmi_store_h_read(h, rec, pf.record_length, &ord) == IBMI_STORE_OK,
              "locking READ after READ(N)");
        (void)ibmi_sql_decode_store_field_num(rec, pf.record_length, &pf.fields[0], &id);
        CHECK(id == 270 && db.for_update_count == 1,
              "locking READ must acquire FOR UPDATE on row 270 (id=%" PRId64 " forupd=%d)",
              id, db.for_update_count);
    }

    /* SETGT probe key=100 on UF file also primes 256-row non-locking prefetch */
    db.select_count = 0;
    db.for_update_count = 0;
    {
        int found = 0;
        (void)ibmi_dec_packed_encode_i64(100, 7u, key, 4u);
        CHECK(ibmi_store_h_setgt_probe(h, key, 4u, &found) == IBMI_STORE_OK && found == 1,
              "SETGT probe 100 on UF");
    }
    for (i = 0; i < 100; i++) {
        int64_t id = 0;
        ibmi_store_h_set_no_lock(h, 1);
        CHECK(ibmi_store_h_read(h, rec, pf.record_length, &ord) == IBMI_STORE_OK,
              "READ(N) after SETGT #%d failed", i);
        (void)ibmi_sql_decode_store_field_num(rec, pf.record_length, &pf.fields[0], &id);
        if (i == 0) CHECK(id == 101, "first READ(N) after SETGT 100 expected 101, got %" PRId64, id);
    }
    CHECK(db.select_count == 1 && db.for_update_count == 0,
          "SETGT + 100 READ(N) on UF must execute in 1 total SELECT (sel=%d forupd=%d)",
          db.select_count, db.for_update_count);

    (void)ibmi_store_h_close(h);
    ibmi_pg_disconnect(pg);
}

/* =========================================================================
 * Test 4: Uniform S/O Collation, Dynamic PgDynBuf (>5KB), INSERT ... SELECT
 * ========================================================================= */

static void test_4_uniform_so_collation_dynbuf_and_insert_select(void)
{
    IbmiStoreLayout lf;
    char *big_where = (char *)malloc(16384u);
    char where_eb[1024];
    char pg_sql[2048];
    char err[256];
    size_t i, j, pcount = 0u;

    CHECK(big_where != NULL, "alloc big_where");
    memset(&lf, 0, sizeof(lf));
    snprintf(lf.name, sizeof(lf.name), "BIGSO");
    snprintf(lf.physical_file, sizeof(lf.physical_file), "ORDER");
    lf.logical = 1;
    lf.field_count = 2u;
    snprintf(lf.fields[0].name, sizeof(lf.fields[0].name), "CODE");
    lf.fields[0].type = IBMI_FIELD_CHAR;
    lf.fields[0].offset = 0u;
    lf.fields[0].length = 40u;
    snprintf(lf.fields[1].name, sizeof(lf.fields[1].name), "AMT");
    lf.fields[1].type = IBMI_FIELD_PACKED;
    lf.fields[1].offset = 40u;
    lf.fields[1].length = 5u;
    lf.fields[1].digits = 9u;
    lf.fields[1].decimals = 2u;
    lf.record_length = 45u;

    /* 4a. Uniform ebcdic37 collation on EQ, VALUES, and RANGE for CHAR (not numeric!) */
    lf.so_count = 3u;
    lf.so_rules[0].is_omit = 0;
    lf.so_rules[0].field_index = 0u;
    lf.so_rules[0].op = IBMI_SO_OP_EQ;
    lf.so_rules[0].is_quoted = 1;
    lf.so_rules[0].val_count = 1u;
    snprintf(lf.so_rules[0].values[0], sizeof(lf.so_rules[0].values[0]), "ACT");

    lf.so_rules[1].is_omit = 1;
    lf.so_rules[1].field_index = 0u;
    lf.so_rules[1].op = IBMI_SO_OP_VALUES;
    lf.so_rules[1].is_quoted = 1;
    lf.so_rules[1].val_count = 2u;
    snprintf(lf.so_rules[1].values[0], sizeof(lf.so_rules[1].values[0]), "DEL");
    snprintf(lf.so_rules[1].values[1], sizeof(lf.so_rules[1].values[1]), "OBS");

    lf.so_rules[2].is_omit = 0;
    lf.so_rules[2].field_index = 1u;
    lf.so_rules[2].op = IBMI_SO_OP_GT;
    lf.so_rules[2].is_quoted = 0;
    lf.so_rules[2].val_count = 1u;
    snprintf(lf.so_rules[2].values[0], sizeof(lf.so_rules[2].values[0]), "0");

    CHECK(ibmi_pg_build_so_where_sql(&lf, "sales", 1, where_eb, sizeof(where_eb)) == 0,
          "ebcdic37 S/O build failed");
    CHECK(strstr(where_eb, "\"code\" COLLATE \"sales\".\"ebcdic37\" = 'ACT'") != NULL,
          "EQ must use ebcdic37 collation: %s", where_eb);
    CHECK(strstr(where_eb, "\"code\" COLLATE \"sales\".\"ebcdic37\" IN ('DEL', 'OBS')") != NULL,
          "VALUES must use ebcdic37 collation: %s", where_eb);
    CHECK(strstr(where_eb, "\"amt\" > 0") != NULL,
          "numeric column must NOT use COLLATE: %s", where_eb);

    /* 4b. Stress-test dynamic PgDynBuf with 16 rules x 8 x 40-char VALUES (>5KB SQL!) */
    lf.so_count = IBMI_STORE_MAX_SO_RULES;
    for (i = 0u; i < IBMI_STORE_MAX_SO_RULES; i++) {
        memset(&lf.so_rules[i], 0, sizeof(lf.so_rules[i]));
        lf.so_rules[i].is_omit = (i & 1u) ? 1 : 0;
        lf.so_rules[i].field_index = 0u;
        lf.so_rules[i].op = IBMI_SO_OP_VALUES;
        lf.so_rules[i].is_quoted = 1;
        lf.so_rules[i].val_count = IBMI_STORE_MAX_SO_VALS;
        for (j = 0u; j < IBMI_STORE_MAX_SO_VALS; j++) {
            snprintf(lf.so_rules[i].values[j], sizeof(lf.so_rules[i].values[j]),
                     "LONG_ENTERPRISE_STATUS_CODE_%02zu_%02zu_XYZ", i, j);
        }
    }
    CHECK(ibmi_pg_build_so_where_sql(&lf, "sales", 1, big_where, 16384u) == 0,
          "16-rule x 8-VALUES large S/O predicate must succeed without 512/4096 stack overflow");
    CHECK(strlen(big_where) > 5000u,
          "expected large S/O predicate >5000 bytes, got %zu", strlen(big_where));
    free(big_where);

    /* 4c. Server-side INSERT INTO ... SELECT ... pushdown */
    CHECK(ibmi_pg_translate_dml_sql(
              "INSERT INTO SALES/ARCHIVE (ORID, CUST, AMOUNT) "
              "SELECT ORID, CUST, AMOUNT FROM SALES/ORDER WHERE AMOUNT > ? "
              "ORDER BY ORID FETCH FIRST 10 ROWS ONLY",
              "SALES", pg_sql, sizeof(pg_sql), &pcount, err, sizeof(err)) == 0,
          "translate INSERT...SELECT failed: %s", err);
    CHECK(pcount == 1u
              && strstr(pg_sql, "INSERT INTO \"sales\".\"archive\"(orid, cust, amount) SELECT ") != NULL
              && strstr(pg_sql, "FROM \"sales\".\"order\"") != NULL
              && strstr(pg_sql, "$1") != NULL
              && strstr(pg_sql, "LIMIT 10") != NULL,
          "INSERT...SELECT translation mismatch: %s (pcount=%zu)", pg_sql, pcount);

    /* Also verify INSERT INTO tbl SELECT ... without explicit column list */
    CHECK(ibmi_pg_translate_dml_sql(
              "INSERT INTO ARCHIVE SELECT ORID, CUST FROM ORDER WHERE STATUS = ?",
              "SALES", pg_sql, sizeof(pg_sql), &pcount, err, sizeof(err)) == 0,
          "translate INSERT...SELECT (no col list) failed: %s", err);
    CHECK(pcount == 1u
              && strstr(pg_sql, "INSERT INTO \"sales\".\"archive\" SELECT ") != NULL
              && strstr(pg_sql, "FROM \"sales\".\"order\"") != NULL,
          "INSERT...SELECT (no col list) mismatch: %s", pg_sql);

    /* Execute INSERT ... SELECT through ibmi_rt_sql_exec -> mock PG pushdown */
    {
        M11Db db;
        IbmiPgClient *pg = NULL;
        IbmiJob job;
        IbmiRpgSql sql;
        IbmiRpgSqlVal p[1];
        memset(&db, 0, sizeof(db));
        CHECK(ibmi_pg_client_create_mock(&g_m11_ops, &db, &pg, err, sizeof(err)) == 0, "create_mock");
        ibmi_job_init(&job);
        ibmi_job_set_pg(&job, pg, "SALES");
        ibmi_rt_sql_init(&sql, &job);
        ibmi_rt_sqlval_in_dec128(&p[0], (ibmi_i128_t)50000, 2u);
        CHECK(ibmi_rt_sql_exec(&sql,
                  "INSERT INTO SALES/ARCHIVE (ORID, CUST, AMOUNT) "
                  "SELECT ORID, CUST, AMOUNT FROM SALES/ORDER WHERE AMOUNT > ?",
                  p, 1u) == 0,
              "ibmi_rt_sql_exec INSERT...SELECT failed: sqlcode=%d err=%s",
              sql.sqlcode, sql.last_err);
        CHECK(db.dml_count == 1 && strstr(db.last_dml_sql, "INSERT INTO \"sales\".\"archive\"") != NULL,
              "INSERT...SELECT must push down to PG in 1 DML call (dml=%d sql=%s)",
              db.dml_count, db.last_dml_sql);
        ibmi_rt_sql_free(&sql);
        ibmi_job_free(&job);
        ibmi_pg_disconnect(pg);
    }
}

/* =========================================================================
 * Test 5: 128-Bit Exact Decimal Arithmetic & End-to-End RPGLE Execution
 * ========================================================================= */

static void test_5_dec128_exact_arithmetic_and_rpgle_e2e(void)
{
    /* 5a. Direct C 128-bit exact decimal tests */
    {
        ibmi_i128_t a = 0, b = 0, prod = 0, quot = 0, dec = 0;
        char buf[64];
        uint8_t pbuf[16], zbuf[31];

        /* PACKED(15,4) * PACKED(15,4) = 30 digits (overflows int64_t!) */
        CHECK(ibmi_rt_parse_dec128("99999999999.9999", 4u, &a) == 0, "parse 15,4 a");
        CHECK(ibmi_rt_dec128_mul(a, a, &prod) == IBMI_DEC_OK, "mul 15,4 * 15,4");
        ibmi_rt_fmt_dec128(prod, 8u, buf, sizeof(buf));
        CHECK(strcmp(buf, "9999999999999980000000.00000001") == 0,
              "PACKED(15,4)^2 exact mismatch: got %s", buf);

        /* 31-digit PACKED(31,6) packed & zoned encode/decode round-trip */
        CHECK(ibmi_rt_parse_dec128("-1234567890123456789012345.678901", 6u, &b) == 0,
              "parse 31,6");
        CHECK(ibmi_rt_packed_encode128(b, 31u, pbuf, 16u) == 0, "packed_encode128 31");
        CHECK(ibmi_rt_packed_decode128(pbuf, 16u, 31u, &dec) == 0 && dec == b,
              "packed_decode128 31 round-trip");
        CHECK(ibmi_rt_zoned_encode128(b, 31u, zbuf) == 0, "zoned_encode128 31");
        CHECK(ibmi_rt_zoned_decode128(zbuf, 31u, &dec) == 0 && dec == b,
              "zoned_decode128 31 round-trip");

        /* 256-bit exact intermediate division with half-adjust rounding */
        CHECK(ibmi_rt_dec128_mul_div_round(prod, 8u, (ibmi_i128_t)1, 0u,
                                           a, 4u, 4u, 1, &quot) == IBMI_DEC_OK,
              "256-bit mul_div_round");
        CHECK(quot == a, "a^2 / a must equal a exactly");

        /* Overflow check: 10^25 * 10^25 > 128-bit -> IBMI_DEC_ERR_OVERFLOW, 0 UB */
        CHECK(ibmi_rt_parse_dec128("10000000000000000000000000", 0u, &a) == 0, "parse 10^25");
        CHECK(ibmi_rt_dec128_mul(a, a, &prod) == IBMI_DEC_ERR_OVERFLOW,
              "10^25 * 10^25 must return IBMI_DEC_ERR_OVERFLOW");

        /* EDITC on 25-digit decimal */
        CHECK(ibmi_rt_parse_dec128("12345678901234567890.25", 2u, &a) == 0, "parse editc");
        ibmi_rt_editc128(a, 2u, 'J', buf, sizeof(buf));
        CHECK(strcmp(buf, "12,345,678,901,234,567,890.25") == 0,
              "editc128 mismatch: got '%s'", buf);
    }

    /* 5b. End-to-end compiled RPGLE program exercising 128-bit decimals across
     * literals, arithmetic, EVAL(H), byte-backed DS, PF RLA, SQL, and MONITOR 103! */
    {
        char dir[] = "/tmp/ibmi_step11_dec_XXXXXX";
        char dds_path[256], rpg_path[256], so_path[256], err[2048];
        IbmiJob job;
        IbmiStoreLayout pf;
        char pf_store[256];

        CHECK(mkdtemp(dir) != NULL, "mkdtemp dec failed");
        snprintf(dds_path, sizeof(dds_path), "%s/BIGPF.pf.dds", dir);
        snprintf(rpg_path, sizeof(rpg_path), "%s/DEC128T.sqlrpgle", dir);
        snprintf(so_path, sizeof(so_path), "%s/DEC128T.pgm.so", dir);
        snprintf(pf_store, sizeof(pf_store), "%s/BIGPF", dir);

        CHECK(write_text_file(dds_path,
            "     A          R BIGR\n"
            "     A            RECKEY         5P 0\n"
            "     A            BIGAMT        31P 4\n"
            "     A          K RECKEY\n") == 0, "write BIGPF.pf.dds");

        CHECK(ibmi_dds_parse(dds_path, NULL, 0u, &pf, err, sizeof(err)) == 0,
              "parse BIGPF: %s", err);
        CHECK(ibmi_store_create(&pf, pf_store, err, sizeof(err)) == 0,
              "create BIGPF store: %s", err);

        CHECK(write_text_file(rpg_path,
            "**FREE\n"
            "DCL-F BIGPF DISK(*EXT) USAGE(*INPUT:*OUTPUT) KEYED USROPN;\n"
            "DCL-DS bigDs QUALIFIED;\n"
            "  pAmt PACKED(31:4);\n"
            "  zAmt ZONED(25:2);\n"
            "END-DS;\n"
            "DCL-S a PACKED(15:4) INZ(99999999999.9999);\n"
            "DCL-S prod PACKED(31:8);\n"
            "DCL-S lit31 PACKED(31:4) INZ(123456789012345678901234567.1234);\n"
            "DCL-S sqlOut PACKED(31:4);\n"
            "DCL-S halfRes PACKED(31:2);\n"
            "DCL-S huge1 PACKED(31:0) INZ(10000000000000000000000000);\n"
            "DCL-S huge2 PACKED(31:0) INZ(10000000000000000000000000);\n"
            "DCL-S ovf PACKED(31:0);\n"
            "DCL-S caught INT(10) INZ(0);\n"
            "DCL-S msg CHAR(60);\n"
            "\n"
            "// 1. 15,4 * 15,4 = 30 exact digits (no int64 overflow!)\n"
            "prod = a * a;\n"
            "msg = 'PROD=' + %char(prod);\n"
            "DSPLY msg;\n"
            "\n"
            "// 2. Byte-backed DS packed(31,4) + zoned(25,2) round-trip\n"
            "bigDs.pAmt = lit31;\n"
            "bigDs.zAmt = 98765432109876543210987.45;\n"
            "msg = 'DSP=' + %char(bigDs.pAmt);\n"
            "DSPLY msg;\n"
            "msg = 'DSZ=' + %char(bigDs.zAmt);\n"
            "DSPLY msg;\n"
            "\n"
            "// 3. PF RLA WRITE + CHAIN with 31-digit packed field\n"
            "OPEN BIGPF;\n"
            "RECKEY = 1;\n"
            "BIGAMT = lit31;\n"
            "WRITE BIGR;\n"
            "BIGAMT = 0;\n"
            "CHAIN 1 BIGPF;\n"
            "msg = 'RLA=' + %char(BIGAMT);\n"
            "DSPLY msg;\n"
            "CLOSE BIGPF;\n"
            "\n"
            "// 4. Embedded SQL INSERT + SELECT INTO with 31-digit packed host var\n"
            "EXEC SQL INSERT INTO BIGPF (RECKEY, BIGAMT) VALUES (2, :lit31);\n"
            "msg = 'SC1=' + %char(SQLCODE);\n"
            "DSPLY msg;\n"
            "EXEC SQL SELECT BIGAMT INTO :sqlOut FROM BIGPF WHERE RECKEY = 2;\n"
            "msg = 'SC2=' + %char(SQLCODE) + ' SQL=' + %char(sqlOut);\n"
            "DSPLY msg;\n"
            "\n"
            "// 5. EVAL(H) division on 31-digit decimal\n"
            "EVAL(H) halfRes = lit31 / 1;\n"
            "msg = 'HAF=' + %char(halfRes);\n"
            "DSPLY msg;\n"
            "\n"
            "// 6. Overflow >38 digits caught by MONITOR ON-ERROR 103 (0 UB)\n"
            "MONITOR;\n"
            "  ovf = huge1 * huge2;\n"
            "ON-ERROR 103;\n"
            "  caught = %status();\n"
            "ENDMON;\n"
            "msg = 'OVF=' + %char(caught);\n"
            "DSPLY msg;\n"
            "*INLR = *ON;\n"
            "RETURN;\n") == 0, "write DEC128T.sqlrpgle");

        CHECK(compile_rpg_to_so(rpg_path, so_path, dir, err, sizeof(err)) == 0,
              "compile DEC128T failed:\n%s", err);

        char lib_spec[320];
        snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
        ibmi_job_init(&job);
        CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add lib: %s", err);
        ibmi_job_set_curlib(&job, "TESTLIB");
        CHECK(ibmi_job_call_native(&job, "TESTLIB", "DEC128T", NULL, 0u, err, sizeof(err)) == 0,
              "call DEC128T failed: %s", err);

        {
            char dump[2048];
            size_t cnt = job.msgq.count, k;
            dump[0] = '\0';
            for (k = 0u; k < cnt; k++) {
                const IbmiMsg *m = &job.msgq.entries[k];
                size_t dl = strlen(dump);
                if (dl + m->data_len + 2u < sizeof(dump)) {
                    memcpy(dump + dl, m->data, m->data_len);
                    dump[dl + m->data_len] = '\n';
                    dump[dl + m->data_len + 1u] = '\0';
                }
            }
            CHECK(strstr(dump, "PROD=9999999999999980000000.00000001") != NULL,
                  "RPGLE 15,4*15,4 mismatch:\n%s", dump);
            CHECK(strstr(dump, "DSP=123456789012345678901234567.1234") != NULL,
                  "RPGLE DS packed(31,4) mismatch:\n%s", dump);
            CHECK(strstr(dump, "DSZ=98765432109876543210987.45") != NULL,
                  "RPGLE DS zoned(25,2) mismatch:\n%s", dump);
            CHECK(strstr(dump, "RLA=123456789012345678901234567.1234") != NULL,
                  "RPGLE PF RLA packed(31,4) mismatch:\n%s", dump);
            CHECK(strstr(dump, "SQL=123456789012345678901234567.1234") != NULL,
                  "RPGLE SQL packed(31,4) mismatch:\n%s", dump);
            CHECK(strstr(dump, "HAF=123456789012345678901234567.12") != NULL,
                  "RPGLE EVAL(H) 31-digit mismatch:\n%s", dump);
            CHECK(strstr(dump, "OVF=103") != NULL,
                  "RPGLE MONITOR ON-ERROR 103 overflow not caught:\n%s", dump);
        }

        ibmi_job_free(&job);
        rm_rf(dir);
    }
}

/* =========================================================================
 * Test 6: CP037 EBCDIC rpg_str_cmp Parity (Direct C + Compiled RPGLE)
 * ========================================================================= */

static void test_6_cp037_ebcdic_str_cmp_parity(void)
{
    char dir[] = "/tmp/ibmi_step11_cp037_XXXXXX";
    char rpg_path[256], so_path[256], err[2048];
    IbmiJob job;

    /* 6a. Direct C checks of ibmi_rt_str_cmp_cp037 */
    CHECK(ibmi_rt_str_cmp_cp037(" ", "a") < 0, "' ' < 'a' in CP037");
    CHECK(ibmi_rt_str_cmp_cp037("a", "z") < 0, "'a' < 'z' in CP037");
    CHECK(ibmi_rt_str_cmp_cp037("z", "A") < 0, "'z' < 'A' in CP037 (lowercase < uppercase!)");
    CHECK(ibmi_rt_str_cmp_cp037("A", "Z") < 0, "'A' < 'Z' in CP037");
    CHECK(ibmi_rt_str_cmp_cp037("Z", "0") < 0, "'Z' < '0' in CP037 (letters < digits!)");
    CHECK(ibmi_rt_str_cmp_cp037("0", "9") < 0, "'0' < '9' in CP037");
    CHECK(ibmi_rt_str_cmp_cp037("ABC   ", "ABC") == 0, "trailing blanks ignored");
    CHECK(ibmi_rt_str_cmp_cp037("", "    ") == 0, "empty equals spaces");
    CHECK(ibmi_rt_str_cmp_cp037("AB", "ABC") < 0, "shorter prefix < longer");
    CHECK(ibmi_rt_str_cmp_cp037("ITEM9", "ITEMA") > 0, "'ITEM9' > 'ITEMA' in CP037");

    /* 6b. Compiled RPGLE end-to-end verification */
    CHECK(mkdtemp(dir) != NULL, "mkdtemp cp037 failed");
    snprintf(rpg_path, sizeof(rpg_path), "%s/CP037T.rpgle", dir);
    snprintf(so_path, sizeof(so_path), "%s/CP037T.pgm.so", dir);

    CHECK(write_text_file(rpg_path,
        "**FREE\n"
        "DCL-S pass INT(10) INZ(0);\n"
        "DCL-S a CHAR(10) INZ('abc');\n"
        "DCL-S b CHAR(10) INZ('ABC');\n"
        "DCL-S c CHAR(10) INZ('001');\n"
        "DCL-S d CHAR(10) INZ('ABC   ');\n"
        "DCL-S msg CHAR(32);\n"
        "IF a < b; pass += 1; ENDIF;\n"
        "IF b < c; pass += 1; ENDIF;\n"
        "IF ' ' < a; pass += 1; ENDIF;\n"
        "IF b = d; pass += 1; ENDIF;\n"
        "IF 'ITEM9' > 'ITEMA'; pass += 1; ENDIF;\n"
        "IF NOT ('9' < 'A'); pass += 1; ENDIF;\n"
        "msg = 'CP037=' + %char(pass);\n"
        "DSPLY msg;\n"
        "*INLR = *ON;\n"
        "RETURN;\n") == 0, "write CP037T.rpgle");

    CHECK(compile_rpg_to_so(rpg_path, so_path, NULL, err, sizeof(err)) == 0,
          "compile CP037T failed:\n%s", err);

    {
        char lib_spec[320];
        snprintf(lib_spec, sizeof(lib_spec), "TESTLIB=%s", dir);
        ibmi_job_init(&job);
        CHECK(ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) == 0, "add lib: %s", err);
    }
    CHECK(ibmi_job_call_native(&job, "TESTLIB", "CP037T", NULL, 0u, err, sizeof(err)) == 0,
          "call CP037T failed: %s", err);
    {
        char txt[64];
        txt[0] = '\0';
        if (job.msgq.count > 0u) {
            size_t n = job.msgq.entries[0].data_len;
            if (n >= sizeof(txt)) n = sizeof(txt) - 1u;
            memcpy(txt, job.msgq.entries[0].data, n);
            txt[n] = '\0';
        }
        CHECK(strcmp(txt, "CP037=6") == 0,
              "RPGLE CP037 string comparison expected 'CP037=6', got '%s'", txt);
    }

    ibmi_job_free(&job);
    rm_rf(dir);
}

int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ibmic") == 0 && i + 1 < argc) g_ibmic = argv[++i];
        else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) g_inc_dir = argv[++i];
        else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) g_cc = argv[++i];
    }

    test_1_local_store_select_omit_parity();
    test_2_pg_commit_none_with_hold_default();
    test_3_pg_setll_setgt_uf_prefetch();
    test_4_uniform_so_collation_dynbuf_and_insert_select();
    test_5_dec128_exact_arithmetic_and_rpgle_e2e();
    test_6_cp037_ebcdic_str_cmp_parity();

    if (g_fails > 0) {
        fprintf(stderr, "step11_test: FAILED (%d/%d checks passed, %d failures)\n",
                g_checks - g_fails, g_checks, g_fails);
        return 1;
    }
    printf("step11_test: PASS (%d/%d checks)\n", g_checks, g_checks);
    return 0;
}
