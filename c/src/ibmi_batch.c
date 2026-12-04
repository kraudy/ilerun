/* Stateless CPU-Agnostic Batch Job Queue (SBMJOB / WRKSBMJOB / WRKACTJOB / ENDJOB).
 *
 * Dual-backend implementation:
 *   - PostgreSQL backend (`st->pg != NULL`) using `ibmi_pg_query()` and
 *     atomic `SELECT ... FOR UPDATE SKIP LOCKED` job claiming.
 *   - Local atomic directory backend (`st->pg == NULL`) storing each job in
 *     `<queue_dir>/job_<seq>.json` via temp+rename under a POSIX fcntl lockfile.
 *
 * Strict invariants:
 *   - Pure C11 (`-std=c11 -Wall -Wextra -Werror`)
 *   - ZERO PowerPC-AS (`ppc_`) headers or symbols
 *   - ZERO hidden process-global mutable state (only `static const` tables)
 *   - ZERO `system()` / `popen()`
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_batch.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define BATCH_MAX_JSON_FILE_BYTES (256u * 1024u)
#define BATCH_JSON_MAX_DEPTH      32u
#define BATCH_PATH_CAP            1024u
#define BATCH_SQL_CAP             4096u

/* =========================================================================
 * 1. Status Table & Common Helpers (zero mutable globals)
 * ========================================================================= */

typedef struct {
    IbmiBatchStatus status;
    char name[8];
} BatchStatusEntry;

static const BatchStatusEntry k_batch_statuses[] = {
    { IBMI_BATCH_JOBQ,   "JOBQ"   },
    { IBMI_BATCH_ACTIVE, "ACTIVE" },
    { IBMI_BATCH_OUTQ,   "OUTQ"   },
    { IBMI_BATCH_FAILED, "FAILED" },
    { IBMI_BATCH_ENDED,  "ENDED"  }
};

static void seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0u) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static int buf_appendf(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (buf == NULL || pos == NULL || *pos >= cap) {
        return -1;
    }
    va_start(ap, fmt);
    n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *pos) {
        return -1;
    }
    *pos += (size_t)n;
    return 0;
}

static int eq_ci_n(const char *a, size_t alen, const char *b)
{
    size_t i;
    if (a == NULL || b == NULL) {
        return 0;
    }
    for (i = 0u; i < alen; i++) {
        if (b[i] == '\0') {
            return 0;
        }
        if (toupper((unsigned char)a[i]) != toupper((unsigned char)b[i])) {
            return 0;
        }
    }
    return b[alen] == '\0';
}

static void trim_bounds(const char *s, const char **start_out, size_t *len_out)
{
    const char *start;
    const char *end;

    if (s == NULL) {
        *start_out = "";
        *len_out = 0u;
        return;
    }
    start = s;
    while (*start != '\0' && isspace((unsigned char)*start)) {
        start++;
    }
    end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1])) {
        end--;
    }
    *start_out = start;
    *len_out = (size_t)(end - start);
}

static void batch_now_iso(char *out, size_t out_cap)
{
    time_t now;
    struct tm tm_utc;

    if (out == NULL || out_cap == 0u) {
        return;
    }
    now = time(NULL);
    if (gmtime_r(&now, &tm_utc) == NULL
            || strftime(out, out_cap, "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0u) {
        (void)snprintf(out, out_cap, "%s", "1970-01-01T00:00:00Z");
    }
}

static void copy_str_trunc(const char *src, char *dst, size_t dst_cap)
{
    size_t len;
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1u;
    }
    if (len > 0u) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static int batch_pg_norm_ident(const char *src, char *dst, size_t dst_cap)
{
    size_t i;
    if (src == NULL || dst == NULL || dst_cap < 2u || src[0] == '\0') {
        return -1;
    }
    for (i = 0u; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if (i + 1u >= dst_cap || i + 1u >= IBMI_PG_MAX_IDENT) {
            return -1;
        }
        if (i == 0u) {
            if (!isalpha(c) && c != '_') {
                return -1;
            }
        } else {
            if (!isalnum(c) && c != '_') {
                return -1;
            }
        }
        dst[i] = (char)tolower(c);
    }
    dst[i] = '\0';
    return 0;
}

static int batch_norm_jobq_filter(const char *src, char *dst, size_t dst_cap,
                                  int *has_filter_out)
{
    const char *start = NULL;
    size_t len = 0u;
    size_t i;
    size_t slash_count = 0u;

    if (dst == NULL || dst_cap < 2u || has_filter_out == NULL) {
        return -1;
    }
    dst[0] = '\0';
    *has_filter_out = 0;

    if (src == NULL) {
        return 0;
    }
    trim_bounds(src, &start, &len);
    if (len == 0u || eq_ci_n(start, len, "*ALL")) {
        return 0;
    }
    if (len >= dst_cap) {
        return -1;
    }
    for (i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)start[i];
        if (c == '/') {
            slash_count++;
            if (slash_count > 1u || i == 0u || i + 1u == len) {
                return -1;
            }
            dst[i] = '/';
        } else if (isalnum(c) || c == '_' || c == '@' || c == '#' || c == '$') {
            dst[i] = (char)toupper(c);
        } else {
            return -1;
        }
    }
    dst[len] = '\0';
    *has_filter_out = 1;
    return 0;
}

static int batch_norm_field(const char *src, const char *fallback,
                            int allow_slash, const char *field_label,
                            char *dst, size_t dst_cap,
                            char *err, size_t err_size)
{
    const char *start = NULL;
    size_t len = 0u;
    size_t i;

    if (dst == NULL || dst_cap == 0u) {
        return -1;
    }
    trim_bounds(src, &start, &len);
    if (len == 0u) {
        copy_str_trunc(fallback != NULL ? fallback : "", dst, dst_cap);
        return 0;
    }
    if (len >= dst_cap) {
        seterr(err, err_size, "batch: %s exceeds maximum length (%zu)",
               field_label, dst_cap - 1u);
        return -1;
    }
    for (i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)start[i];
        if (c < 0x20u || c == 0x7Fu || (!allow_slash && c == '/')) {
            seterr(err, err_size, "batch: invalid character in %s", field_label);
            return -1;
        }
        dst[i] = (char)toupper(c);
    }
    dst[len] = '\0';
    return 0;
}

static int batch_parse_u64_strict(const char *s, uint64_t *out)
{
    unsigned long long val;
    char *end = NULL;
    size_t i;

    if (s == NULL || s[0] == '\0' || out == NULL) {
        return -1;
    }
    for (i = 0u; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i])) {
            return -1;
        }
    }
    errno = 0;
    val = strtoull(s, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)val;
    return 0;
}

static int batch_parse_seq_str(const char *s, uint64_t *seq_out)
{
    uint64_t val = 0u;
    if (batch_parse_u64_strict(s, &val) != 0 || val == 0u) {
        return 0;
    }
    if (seq_out != NULL) {
        *seq_out = val;
    }
    return 1;
}

static int batch_parse_i32_strict(const char *s, int *out)
{
    long val;
    char *end = NULL;

    if (s == NULL || s[0] == '\0' || out == NULL) {
        return -1;
    }
    if (!(isdigit((unsigned char)s[0])
          || ((s[0] == '-' || s[0] == '+') && isdigit((unsigned char)s[1])))) {
        return -1;
    }
    errno = 0;
    val = strtol(s, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0'
            || val < (long)INT_MIN || val > (long)INT_MAX) {
        return -1;
    }
    *out = (int)val;
    return 0;
}

static int batch_format_job_id(uint64_t seq, const char *user,
                               const char *job_name,
                               char *out, size_t out_cap)
{
    int n = snprintf(out, out_cap, "%06llu/%s/%s",
                     (unsigned long long)seq,
                     user != NULL ? user : "QUSER",
                     job_name != NULL ? job_name : "QDFTJOBD");
    return (n < 0 || (size_t)n >= out_cap) ? -1 : 0;
}

static int batch_status_is_terminal(IbmiBatchStatus st)
{
    return st == IBMI_BATCH_OUTQ
        || st == IBMI_BATCH_FAILED
        || st == IBMI_BATCH_ENDED;
}

/* =========================================================================
 * 2. Public Status & Store Initialization API
 * ========================================================================= */

const char *ibmi_batch_status_name(IbmiBatchStatus st)
{
    size_t i;
    for (i = 0u; i < sizeof(k_batch_statuses) / sizeof(k_batch_statuses[0]); i++) {
        if (k_batch_statuses[i].status == st) {
            return k_batch_statuses[i].name;
        }
    }
    return "UNKNOWN";
}

int ibmi_batch_status_parse(const char *name, IbmiBatchStatus *out)
{
    const char *start = NULL;
    size_t len = 0u;
    size_t i;

    if (name == NULL) {
        return -1;
    }
    trim_bounds(name, &start, &len);
    if (len == 0u) {
        return -1;
    }
    for (i = 0u; i < sizeof(k_batch_statuses) / sizeof(k_batch_statuses[0]); i++) {
        if (eq_ci_n(start, len, k_batch_statuses[i].name)) {
            if (out != NULL) {
                *out = k_batch_statuses[i].status;
            }
            return 0;
        }
    }
    return -1;
}

void ibmi_batch_store_init(IbmiBatchStore *st, const char *queue_dir,
                           IbmiPgClient *pg, const char *pg_schema)
{
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    if (queue_dir != NULL && queue_dir[0] != '\0') {
        copy_str_trunc(queue_dir, st->queue_dir, sizeof(st->queue_dir));
    }
    st->pg = pg;
    if (pg_schema != NULL && pg_schema[0] != '\0') {
        copy_str_trunc(pg_schema, st->pg_schema, sizeof(st->pg_schema));
    } else {
        copy_str_trunc("public", st->pg_schema, sizeof(st->pg_schema));
    }
}

/* =========================================================================
 * 3. Pure Unit-Testable PostgreSQL SQL Builders
 * ========================================================================= */

int ibmi_batch_build_pg_ddl_sql(const char *schema,
                                char *sql_out, size_t sql_cap)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    size_t pos = 0u;

    if (sql_out == NULL || sql_cap == 0u) {
        return -1;
    }
    sql_out[0] = '\0';
    if (batch_pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0) {
        return -1;
    }
    if (buf_appendf(sql_out, sql_cap, &pos,
                    "CREATE SCHEMA IF NOT EXISTS \"%s\";\n"
                    "CREATE TABLE IF NOT EXISTS \"%s\".\"_ibmi_jobq\" ("
                    "seq BIGSERIAL PRIMARY KEY, "
                    "job_id TEXT NOT NULL, "
                    "job_name TEXT NOT NULL, "
                    "user_name TEXT NOT NULL, "
                    "jobq TEXT NOT NULL DEFAULT 'QBATCH', "
                    "curlib TEXT NOT NULL DEFAULT '', "
                    "cmd TEXT NOT NULL, "
                    "status TEXT NOT NULL DEFAULT 'JOBQ', "
                    "rc INTEGER NOT NULL DEFAULT 0, "
                    "splf_count INTEGER NOT NULL DEFAULT 0, "
                    "submitted_at TEXT NOT NULL DEFAULT '', "
                    "started_at TEXT NOT NULL DEFAULT '', "
                    "finished_at TEXT NOT NULL DEFAULT '', "
                    "summary TEXT NOT NULL DEFAULT ''"
                    ");\n"
                    "CREATE INDEX IF NOT EXISTS \"_ibmi_jobq_status_seq_idx\" "
                    "ON \"%s\".\"_ibmi_jobq\" (status, seq);\n",
                    norm_schema, norm_schema, norm_schema) != 0) {
        sql_out[0] = '\0';
        return -1;
    }
    return 0;
}

int ibmi_batch_build_claim_sql(const char *schema, const char *jobq_filter,
                               char *sql_out, size_t sql_cap)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_jobq[32];
    int has_filter = 0;
    size_t pos = 0u;

    if (sql_out == NULL || sql_cap == 0u) {
        return -1;
    }
    sql_out[0] = '\0';
    if (batch_pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0) {
        return -1;
    }
    if (batch_norm_jobq_filter(jobq_filter, norm_jobq, sizeof(norm_jobq),
                               &has_filter) != 0) {
        return -1;
    }
    if (buf_appendf(sql_out, sql_cap, &pos,
                    "WITH next_job AS ("
                    "SELECT seq FROM \"%s\".\"_ibmi_jobq\" "
                    "WHERE status = 'JOBQ'",
                    norm_schema) != 0) {
        sql_out[0] = '\0';
        return -1;
    }
    if (has_filter) {
        if (buf_appendf(sql_out, sql_cap, &pos,
                        " AND jobq = '%s'", norm_jobq) != 0) {
            sql_out[0] = '\0';
            return -1;
        }
    }
    if (buf_appendf(sql_out, sql_cap, &pos,
                    " ORDER BY seq ASC FOR UPDATE SKIP LOCKED LIMIT 1) "
                    "UPDATE \"%s\".\"_ibmi_jobq\" j "
                    "SET status = 'ACTIVE', "
                    "started_at = to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', "
                    "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') "
                    "FROM next_job "
                    "WHERE j.seq = next_job.seq "
                    "RETURNING j.seq, j.job_id, j.job_name, j.user_name, "
                    "j.jobq, j.curlib, j.cmd, j.status, j.rc, j.splf_count, "
                    "j.submitted_at, j.started_at, j.finished_at, j.summary",
                    norm_schema) != 0) {
        sql_out[0] = '\0';
        return -1;
    }
    return 0;
}

/* =========================================================================
 * 4. Self-Contained JSON Serializer & Parser (zero ppc_ dependencies)
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} BatchStrBuf;

static void sb_init(BatchStrBuf *b)
{
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static void sb_free(BatchStrBuf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
}

static int sb_reserve(BatchStrBuf *b, size_t extra)
{
    size_t need;
    size_t ncap;
    char *nd;

    if (b->oom) {
        return -1;
    }
    if (extra > SIZE_MAX - b->len - 1u) {
        b->oom = 1;
        return -1;
    }
    need = b->len + extra + 1u;
    if (need <= b->cap) {
        return 0;
    }
    ncap = b->cap > 0u ? b->cap : 512u;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = need;
            break;
        }
        ncap *= 2u;
    }
    nd = (char *)realloc(b->data, ncap);
    if (nd == NULL) {
        b->oom = 1;
        return -1;
    }
    b->data = nd;
    b->cap = ncap;
    return 0;
}

static void sb_append_n(BatchStrBuf *b, const char *s, size_t n)
{
    if (b->oom) {
        return;
    }
    if (n == 0u) {
        if (b->data == NULL && sb_reserve(b, 0u) == 0) {
            b->data[0] = '\0';
        }
        return;
    }
    if (sb_reserve(b, n) != 0) {
        return;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void sb_append(BatchStrBuf *b, const char *s)
{
    if (s != NULL) {
        sb_append_n(b, s, strlen(s));
    }
}

static void sb_append_c(BatchStrBuf *b, char c)
{
    sb_append_n(b, &c, 1u);
}

static void sb_append_json_str(BatchStrBuf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)(s != NULL ? s : "");
    static const char k_hex[] = "0123456789abcdef";

    sb_append_c(b, '"');
    while (*p != '\0') {
        unsigned char c = *p++;
        switch (c) {
        case '"':  sb_append(b, "\\\""); break;
        case '\\': sb_append(b, "\\\\"); break;
        case '\b': sb_append(b, "\\b");  break;
        case '\f': sb_append(b, "\\f");  break;
        case '\n': sb_append(b, "\\n");  break;
        case '\r': sb_append(b, "\\r");  break;
        case '\t': sb_append(b, "\\t");  break;
        default:
            if (c < 0x20u) {
                char esc[6];
                esc[0] = '\\';
                esc[1] = 'u';
                esc[2] = '0';
                esc[3] = '0';
                esc[4] = k_hex[(c >> 4) & 0x0Fu];
                esc[5] = k_hex[c & 0x0Fu];
                sb_append_n(b, esc, 6u);
            } else {
                sb_append_c(b, (char)c);
            }
            break;
        }
    }
    sb_append_c(b, '"');
}

static void sb_append_kv_str(BatchStrBuf *b, const char *key, const char *val,
                             int leading_comma)
{
    if (leading_comma) {
        sb_append(b, ",\n  ");
    } else {
        sb_append(b, "  ");
    }
    sb_append_json_str(b, key);
    sb_append(b, ": ");
    sb_append_json_str(b, val != NULL ? val : "");
}

static void sb_append_kv_u64(BatchStrBuf *b, const char *key, uint64_t val,
                             int leading_comma)
{
    char num[32];
    (void)snprintf(num, sizeof(num), "%llu", (unsigned long long)val);
    if (leading_comma) {
        sb_append(b, ",\n  ");
    } else {
        sb_append(b, "  ");
    }
    sb_append_json_str(b, key);
    sb_append(b, ": ");
    sb_append(b, num);
}

static void sb_append_kv_i32(BatchStrBuf *b, const char *key, int val,
                             int leading_comma)
{
    char num[32];
    (void)snprintf(num, sizeof(num), "%d", val);
    if (leading_comma) {
        sb_append(b, ",\n  ");
    } else {
        sb_append(b, "  ");
    }
    sb_append_json_str(b, key);
    sb_append(b, ": ");
    sb_append(b, num);
}

static int batch_job_to_json(const IbmiBatchJob *job,
                             char **out_json, size_t *out_len)
{
    BatchStrBuf b;

    if (job == NULL || out_json == NULL || out_len == NULL) {
        return -1;
    }
    *out_json = NULL;
    *out_len = 0u;
    sb_init(&b);

    sb_append(&b, "{\n");
    sb_append_kv_u64(&b, "seq", job->seq, 0);
    sb_append_kv_str(&b, "job_id", job->job_id, 1);
    sb_append_kv_str(&b, "job_name", job->job_name, 1);
    sb_append_kv_str(&b, "user", job->user, 1);
    sb_append_kv_str(&b, "jobq", job->jobq, 1);
    sb_append_kv_str(&b, "curlib", job->curlib, 1);
    sb_append_kv_str(&b, "cmd", job->cmd, 1);
    sb_append_kv_str(&b, "status", ibmi_batch_status_name(job->status), 1);
    sb_append_kv_i32(&b, "rc", job->rc, 1);
    sb_append_kv_u64(&b, "splf_count", (uint64_t)job->splf_count, 1);
    sb_append_kv_str(&b, "submitted_at", job->submitted_at, 1);
    sb_append_kv_str(&b, "started_at", job->started_at, 1);
    sb_append_kv_str(&b, "finished_at", job->finished_at, 1);
    sb_append_kv_str(&b, "summary", job->summary, 1);
    sb_append(&b, "\n}\n");

    if (b.oom || b.data == NULL) {
        sb_free(&b);
        return -1;
    }
    *out_json = b.data;
    *out_len = b.len;
    return 0;
}

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
} JsonCursor;

static void jc_skip_ws(JsonCursor *c)
{
    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->src[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            c->pos++;
        } else {
            break;
        }
    }
}

static int hex_val(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

static int jc_parse_hex4(JsonCursor *c, uint32_t *out)
{
    uint32_t v = 0u;
    size_t i;
    if (c->pos + 4u > c->len) {
        return -1;
    }
    for (i = 0u; i < 4u; i++) {
        int d = hex_val(c->src[c->pos + i]);
        if (d < 0) {
            return -1;
        }
        v = (v << 4) | (uint32_t)d;
    }
    c->pos += 4u;
    *out = v;
    return 0;
}

static void sb_append_utf8(BatchStrBuf *b, uint32_t cp)
{
    if (cp <= 0x7Fu) {
        sb_append_c(b, (char)cp);
    } else if (cp <= 0x7FFu) {
        sb_append_c(b, (char)(0xC0u | (cp >> 6)));
        sb_append_c(b, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        sb_append_c(b, (char)(0xE0u | (cp >> 12)));
        sb_append_c(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        sb_append_c(b, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        sb_append_c(b, (char)(0xF0u | (cp >> 18)));
        sb_append_c(b, (char)(0x80u | ((cp >> 12) & 0x3Fu)));
        sb_append_c(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        sb_append_c(b, (char)(0x80u | (cp & 0x3Fu)));
    }
}

static int jc_parse_string(JsonCursor *c, char **out_str)
{
    BatchStrBuf b;

    jc_skip_ws(c);
    if (c->pos >= c->len || c->src[c->pos] != '"') {
        return -1;
    }
    c->pos++;
    sb_init(&b);
    sb_append_n(&b, "", 0u);

    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->src[c->pos++];
        if (ch == '"') {
            if (b.oom || b.data == NULL) {
                sb_free(&b);
                return -1;
            }
            if (out_str != NULL) {
                *out_str = b.data;
            } else {
                sb_free(&b);
            }
            return 0;
        }
        if (ch < 0x20u) {
            sb_free(&b);
            return -1;
        }
        if (ch != '\\') {
            sb_append_c(&b, (char)ch);
            continue;
        }
        if (c->pos >= c->len) {
            sb_free(&b);
            return -1;
        }
        ch = (unsigned char)c->src[c->pos++];
        switch (ch) {
        case '"':  sb_append_c(&b, '"');  break;
        case '\\': sb_append_c(&b, '\\'); break;
        case '/':  sb_append_c(&b, '/');  break;
        case 'b':  sb_append_c(&b, '\b'); break;
        case 'f':  sb_append_c(&b, '\f'); break;
        case 'n':  sb_append_c(&b, '\n'); break;
        case 'r':  sb_append_c(&b, '\r'); break;
        case 't':  sb_append_c(&b, '\t'); break;
        case 'u': {
            uint32_t cp = 0u;
            if (jc_parse_hex4(c, &cp) != 0) {
                sb_free(&b);
                return -1;
            }
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
                uint32_t lo = 0u;
                if (c->pos + 2u <= c->len && c->src[c->pos] == '\\'
                        && c->src[c->pos + 1u] == 'u') {
                    c->pos += 2u;
                    if (jc_parse_hex4(c, &lo) != 0
                            || lo < 0xDC00u || lo > 0xDFFFu) {
                        sb_free(&b);
                        return -1;
                    }
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                } else {
                    sb_free(&b);
                    return -1;
                }
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                sb_free(&b);
                return -1;
            }
            sb_append_utf8(&b, cp);
            break;
        }
        default:
            sb_free(&b);
            return -1;
        }
    }
    sb_free(&b);
    return -1;
}

static int jc_parse_int64(JsonCursor *c, int64_t *out)
{
    size_t start;
    size_t n;
    char tmp[64];
    char *end = NULL;
    long long val;

    jc_skip_ws(c);
    start = c->pos;
    if (c->pos < c->len && c->src[c->pos] == '-') {
        c->pos++;
    }
    if (c->pos >= c->len || !isdigit((unsigned char)c->src[c->pos])) {
        return -1;
    }
    while (c->pos < c->len && isdigit((unsigned char)c->src[c->pos])) {
        c->pos++;
    }
    n = c->pos - start;
    if (n == 0u || n >= sizeof(tmp)) {
        return -1;
    }
    memcpy(tmp, c->src + start, n);
    tmp[n] = '\0';
    errno = 0;
    val = strtoll(tmp, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0') {
        return -1;
    }
    *out = (int64_t)val;
    return 0;
}

static int jc_parse_uint64(JsonCursor *c, uint64_t *out)
{
    size_t start;
    size_t n;
    char tmp[64];

    jc_skip_ws(c);
    start = c->pos;
    if (c->pos >= c->len || !isdigit((unsigned char)c->src[c->pos])) {
        return -1;
    }
    while (c->pos < c->len && isdigit((unsigned char)c->src[c->pos])) {
        c->pos++;
    }
    n = c->pos - start;
    if (n == 0u || n >= sizeof(tmp)) {
        return -1;
    }
    memcpy(tmp, c->src + start, n);
    tmp[n] = '\0';
    return batch_parse_u64_strict(tmp, out);
}

static int jc_skip_value(JsonCursor *c, size_t depth)
{
    char ch;

    if (depth > BATCH_JSON_MAX_DEPTH) {
        return -1;
    }
    jc_skip_ws(c);
    if (c->pos >= c->len) {
        return -1;
    }
    ch = c->src[c->pos];
    if (ch == '"') {
        return jc_parse_string(c, NULL);
    }
    if (ch == '{') {
        c->pos++;
        jc_skip_ws(c);
        if (c->pos < c->len && c->src[c->pos] == '}') {
            c->pos++;
            return 0;
        }
        for (;;) {
            if (jc_parse_string(c, NULL) != 0) {
                return -1;
            }
            jc_skip_ws(c);
            if (c->pos >= c->len || c->src[c->pos] != ':') {
                return -1;
            }
            c->pos++;
            if (jc_skip_value(c, depth + 1u) != 0) {
                return -1;
            }
            jc_skip_ws(c);
            if (c->pos >= c->len) {
                return -1;
            }
            if (c->src[c->pos] == '}') {
                c->pos++;
                return 0;
            }
            if (c->src[c->pos] != ',') {
                return -1;
            }
            c->pos++;
        }
    }
    if (ch == '[') {
        c->pos++;
        jc_skip_ws(c);
        if (c->pos < c->len && c->src[c->pos] == ']') {
            c->pos++;
            return 0;
        }
        for (;;) {
            if (jc_skip_value(c, depth + 1u) != 0) {
                return -1;
            }
            jc_skip_ws(c);
            if (c->pos >= c->len) {
                return -1;
            }
            if (c->src[c->pos] == ']') {
                c->pos++;
                return 0;
            }
            if (c->src[c->pos] != ',') {
                return -1;
            }
            c->pos++;
        }
    }
    if (ch == 't' && c->pos + 4u <= c->len
            && memcmp(c->src + c->pos, "true", 4u) == 0) {
        c->pos += 4u;
        return 0;
    }
    if (ch == 'f' && c->pos + 5u <= c->len
            && memcmp(c->src + c->pos, "false", 5u) == 0) {
        c->pos += 5u;
        return 0;
    }
    if (ch == 'n' && c->pos + 4u <= c->len
            && memcmp(c->src + c->pos, "null", 4u) == 0) {
        c->pos += 4u;
        return 0;
    }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        if (c->src[c->pos] == '-') {
            c->pos++;
        }
        if (c->pos >= c->len || !isdigit((unsigned char)c->src[c->pos])) {
            return -1;
        }
        while (c->pos < c->len && isdigit((unsigned char)c->src[c->pos])) {
            c->pos++;
        }
        if (c->pos < c->len && c->src[c->pos] == '.') {
            c->pos++;
            if (c->pos >= c->len || !isdigit((unsigned char)c->src[c->pos])) {
                return -1;
            }
            while (c->pos < c->len && isdigit((unsigned char)c->src[c->pos])) {
                c->pos++;
            }
        }
        if (c->pos < c->len
                && (c->src[c->pos] == 'e' || c->src[c->pos] == 'E')) {
            c->pos++;
            if (c->pos < c->len
                    && (c->src[c->pos] == '+' || c->src[c->pos] == '-')) {
                c->pos++;
            }
            if (c->pos >= c->len || !isdigit((unsigned char)c->src[c->pos])) {
                return -1;
            }
            while (c->pos < c->len && isdigit((unsigned char)c->src[c->pos])) {
                c->pos++;
            }
        }
        return 0;
    }
    return -1;
}

static int jc_parse_str_into(JsonCursor *c, char *dst, size_t dst_cap)
{
    char *tmp = NULL;
    if (jc_parse_string(c, &tmp) != 0) {
        return -1;
    }
    copy_str_trunc(tmp, dst, dst_cap);
    free(tmp);
    return 0;
}

static int batch_job_from_json(const char *text, size_t len, IbmiBatchJob *out,
                               char *err, size_t err_size)
{
    JsonCursor c;
    IbmiBatchJob job;
    int has_seq = 0;
    int has_status = 0;

    if (text == NULL || out == NULL) {
        seterr(err, err_size, "batch: invalid JSON input");
        return -1;
    }
    memset(&job, 0, sizeof(job));
    c.src = text;
    c.len = len;
    c.pos = 0u;

    jc_skip_ws(&c);
    if (c.pos >= c.len || c.src[c.pos] != '{') {
        seterr(err, err_size, "batch: expected JSON object");
        return -1;
    }
    c.pos++;
    jc_skip_ws(&c);
    if (c.pos < c.len && c.src[c.pos] == '}') {
        seterr(err, err_size, "batch: empty job JSON object");
        return -1;
    }

    for (;;) {
        char *key = NULL;
        int rc = 0;

        if (jc_parse_string(&c, &key) != 0) {
            seterr(err, err_size, "batch: malformed JSON key");
            return -1;
        }
        jc_skip_ws(&c);
        if (c.pos >= c.len || c.src[c.pos] != ':') {
            free(key);
            seterr(err, err_size, "batch: expected ':' in job JSON");
            return -1;
        }
        c.pos++;

        if (strcmp(key, "seq") == 0) {
            rc = jc_parse_uint64(&c, &job.seq);
            if (rc == 0) {
                has_seq = 1;
            }
        } else if (strcmp(key, "job_id") == 0) {
            rc = jc_parse_str_into(&c, job.job_id, sizeof(job.job_id));
        } else if (strcmp(key, "job_name") == 0) {
            rc = jc_parse_str_into(&c, job.job_name, sizeof(job.job_name));
        } else if (strcmp(key, "user") == 0 || strcmp(key, "user_name") == 0) {
            rc = jc_parse_str_into(&c, job.user, sizeof(job.user));
        } else if (strcmp(key, "jobq") == 0) {
            rc = jc_parse_str_into(&c, job.jobq, sizeof(job.jobq));
        } else if (strcmp(key, "curlib") == 0) {
            rc = jc_parse_str_into(&c, job.curlib, sizeof(job.curlib));
        } else if (strcmp(key, "cmd") == 0) {
            rc = jc_parse_str_into(&c, job.cmd, sizeof(job.cmd));
        } else if (strcmp(key, "status") == 0) {
            char st_buf[32];
            rc = jc_parse_str_into(&c, st_buf, sizeof(st_buf));
            if (rc == 0) {
                rc = ibmi_batch_status_parse(st_buf, &job.status);
                if (rc == 0) {
                    has_status = 1;
                }
            }
        } else if (strcmp(key, "rc") == 0) {
            int64_t v = 0;
            rc = jc_parse_int64(&c, &v);
            if (rc == 0) {
                if (v < (int64_t)INT_MIN || v > (int64_t)INT_MAX) {
                    rc = -1;
                } else {
                    job.rc = (int)v;
                }
            }
        } else if (strcmp(key, "splf_count") == 0) {
            uint64_t v = 0u;
            rc = jc_parse_uint64(&c, &v);
            if (rc == 0) {
                if (v > (uint64_t)UINT32_MAX) {
                    rc = -1;
                } else {
                    job.splf_count = (uint32_t)v;
                }
            }
        } else if (strcmp(key, "submitted_at") == 0) {
            rc = jc_parse_str_into(&c, job.submitted_at, sizeof(job.submitted_at));
        } else if (strcmp(key, "started_at") == 0) {
            rc = jc_parse_str_into(&c, job.started_at, sizeof(job.started_at));
        } else if (strcmp(key, "finished_at") == 0) {
            rc = jc_parse_str_into(&c, job.finished_at, sizeof(job.finished_at));
        } else if (strcmp(key, "summary") == 0) {
            rc = jc_parse_str_into(&c, job.summary, sizeof(job.summary));
        } else {
            rc = jc_skip_value(&c, 1u);
        }

        free(key);
        if (rc != 0) {
            seterr(err, err_size, "batch: invalid field value in job JSON");
            return -1;
        }
        jc_skip_ws(&c);
        if (c.pos >= c.len) {
            seterr(err, err_size, "batch: unexpected EOF in job JSON");
            return -1;
        }
        if (c.src[c.pos] == '}') {
            c.pos++;
            break;
        }
        if (c.src[c.pos] != ',') {
            seterr(err, err_size, "batch: expected ',' or '}' in job JSON");
            return -1;
        }
        c.pos++;
    }

    jc_skip_ws(&c);
    if (c.pos != c.len) {
        seterr(err, err_size, "batch: trailing data in job JSON");
        return -1;
    }
    if (!has_seq || job.seq == 0u || !has_status) {
        seterr(err, err_size, "batch: job JSON missing required seq/status");
        return -1;
    }
    *out = job;
    return 0;
}

/* =========================================================================
 * 5. Local Atomic Directory Backend Helpers
 * ========================================================================= */

static int batch_mkdir_p(const char *dir, char *err, size_t err_size)
{
    char tmp[BATCH_PATH_CAP];
    size_t len;
    size_t i;
    struct stat st;

    if (dir == NULL || dir[0] == '\0') {
        seterr(err, err_size, "batch: empty queue directory");
        return -1;
    }
    len = strlen(dir);
    if (len >= sizeof(tmp)) {
        seterr(err, err_size, "batch: queue directory path too long");
        return -1;
    }
    memcpy(tmp, dir, len + 1u);
    while (len > 1u && tmp[len - 1u] == '/') {
        tmp[--len] = '\0';
    }
    for (i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                seterr(err, err_size, "batch: mkdir '%s' failed (errno=%d)",
                       tmp, errno);
                return -1;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0) {
        if (errno != EEXIST) {
            seterr(err, err_size, "batch: mkdir '%s' failed (errno=%d)",
                   tmp, errno);
            return -1;
        }
        if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
            seterr(err, err_size, "batch: '%s' exists and is not a directory",
                   tmp);
            return -1;
        }
    }
    return 0;
}

static int batch_dir_exists(const char *dir, int *exists_out,
                            char *err, size_t err_size)
{
    struct stat st;
    if (dir == NULL || dir[0] == '\0') {
        seterr(err, err_size, "batch: empty queue directory");
        return -1;
    }
    if (stat(dir, &st) != 0) {
        if (errno == ENOENT) {
            *exists_out = 0;
            return 0;
        }
        seterr(err, err_size, "batch: stat '%s' failed (errno=%d)", dir, errno);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        seterr(err, err_size, "batch: '%s' is not a directory", dir);
        return -1;
    }
    *exists_out = 1;
    return 0;
}

static int batch_lock_open(const char *queue_dir, char *err, size_t err_size)
{
    char lock_path[BATCH_PATH_CAP];
    int fd;
    int n;

    n = snprintf(lock_path, sizeof(lock_path), "%s/.jobq.lock", queue_dir);
    if (n < 0 || (size_t)n >= sizeof(lock_path)) {
        seterr(err, err_size, "batch: lock path too long");
        return -1;
    }
    fd = open(lock_path, O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        seterr(err, err_size, "batch: failed to open lock '%s' (errno=%d)",
               lock_path, errno);
        return -1;
    }
    /* Use flock() (open-file-description scoped) rather than fcntl()
     * (process-scoped) so concurrent threads inside ibmitermd properly
     * serialize local jobq updates as well as separate processes. */
    while (flock(fd, LOCK_EX) != 0) {
        if (errno == EINTR) {
            continue;
        }
        seterr(err, err_size, "batch: flock failed on '%s' (errno=%d)",
               lock_path, errno);
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void batch_lock_close(int fd)
{
    if (fd >= 0) {
        (void)flock(fd, LOCK_UN);
        (void)close(fd);
    }
}

static int batch_write_atomic(const char *queue_dir, const char *final_path,
                              const char *tag, const char *data, size_t len,
                              char *err, size_t err_size)
{
    char tmp_path[BATCH_PATH_CAP];
    unsigned long pid = (unsigned long)getpid();
    unsigned attempt;
    int fd = -1;
    size_t written = 0u;

    for (attempt = 0u; attempt < 64u; attempt++) {
        int n = snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp_%s_%lu_%u",
                         queue_dir, tag, pid, attempt);
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
            seterr(err, err_size, "batch: temp file path too long");
            return -1;
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            seterr(err, err_size, "batch: open temp '%s' failed (errno=%d)",
                   tmp_path, errno);
            return -1;
        }
    }
    if (fd < 0) {
        seterr(err, err_size, "batch: unable to allocate unique temp file");
        return -1;
    }

    while (written < len) {
        ssize_t w = write(fd, data + written, len - written);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            seterr(err, err_size, "batch: write '%s' failed (errno=%d)",
                   tmp_path, errno);
            (void)close(fd);
            (void)unlink(tmp_path);
            return -1;
        }
        written += (size_t)w;
    }

    if (fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
        seterr(err, err_size, "batch: fsync '%s' failed (errno=%d)",
               tmp_path, errno);
        (void)close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    if (close(fd) != 0) {
        seterr(err, err_size, "batch: close '%s' failed (errno=%d)",
               tmp_path, errno);
        (void)unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, final_path) != 0) {
        seterr(err, err_size, "batch: rename '%s' -> '%s' failed (errno=%d)",
               tmp_path, final_path, errno);
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
}

/* Returns 0 on success, 1 on ENOENT, -1 on error. */
static int batch_read_file_alloc(const char *path, char **data_out,
                                 size_t *len_out, char *err, size_t err_size)
{
    int fd;
    char *buf = NULL;
    size_t cap = 4096u;
    size_t len = 0u;

    *data_out = NULL;
    *len_out = 0u;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        if (errno == ENOENT) {
            return 1;
        }
        seterr(err, err_size, "batch: open '%s' failed (errno=%d)", path, errno);
        return -1;
    }
    buf = (char *)malloc(cap);
    if (buf == NULL) {
        (void)close(fd);
        seterr(err, err_size, "batch: out of memory reading '%s'", path);
        return -1;
    }
    for (;;) {
        ssize_t r;
        if (len + 1u >= cap) {
            size_t ncap = cap * 2u;
            char *nbuf;
            if (ncap > BATCH_MAX_JSON_FILE_BYTES + 1u) {
                ncap = BATCH_MAX_JSON_FILE_BYTES + 1u;
            }
            if (ncap <= cap) {
                free(buf);
                (void)close(fd);
                seterr(err, err_size, "batch: file '%s' exceeds size limit", path);
                return -1;
            }
            nbuf = (char *)realloc(buf, ncap);
            if (nbuf == NULL) {
                free(buf);
                (void)close(fd);
                seterr(err, err_size, "batch: out of memory reading '%s'", path);
                return -1;
            }
            buf = nbuf;
            cap = ncap;
        }
        r = read(fd, buf + len, cap - 1u - len);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            (void)close(fd);
            seterr(err, err_size, "batch: read '%s' failed (errno=%d)",
                   path, errno);
            return -1;
        }
        if (r == 0) {
            break;
        }
        len += (size_t)r;
    }
    (void)close(fd);
    buf[len] = '\0';
    *data_out = buf;
    *len_out = len;
    return 0;
}

static int batch_parse_job_filename(const char *name, uint64_t *seq_out)
{
    size_t len;
    char digits[32];
    size_t dlen;

    if (name == NULL) {
        return 0;
    }
    len = strlen(name);
    if (len < 10u || memcmp(name, "job_", 4u) != 0
            || memcmp(name + len - 5u, ".json", 5u) != 0) {
        return 0;
    }
    dlen = len - 9u;
    if (dlen == 0u || dlen >= sizeof(digits)) {
        return 0;
    }
    memcpy(digits, name + 4u, dlen);
    digits[dlen] = '\0';
    return batch_parse_seq_str(digits, seq_out);
}

static int batch_job_path(const char *queue_dir, uint64_t seq,
                          char *path_out, size_t path_cap)
{
    int n = snprintf(path_out, path_cap, "%s/job_%llu.json",
                     queue_dir, (unsigned long long)seq);
    return (n < 0 || (size_t)n >= path_cap) ? -1 : 0;
}

static int batch_local_write_job(const char *queue_dir, const IbmiBatchJob *job,
                                 char *err, size_t err_size)
{
    char path[BATCH_PATH_CAP];
    char tag[64];
    char *json = NULL;
    size_t json_len = 0u;
    int rc;

    if (batch_job_path(queue_dir, job->seq, path, sizeof(path)) != 0) {
        seterr(err, err_size, "batch: job file path too long");
        return -1;
    }
    if (batch_job_to_json(job, &json, &json_len) != 0) {
        seterr(err, err_size, "batch: failed to serialize job JSON");
        return -1;
    }
    (void)snprintf(tag, sizeof(tag), "job_%llu", (unsigned long long)job->seq);
    rc = batch_write_atomic(queue_dir, path, tag, json, json_len, err, err_size);
    free(json);
    return rc;
}

/* Returns 0 found, 1 not found, -1 error. */
static int batch_local_read_job_path(const char *path, IbmiBatchJob *out,
                                     char *err, size_t err_size)
{
    char *text = NULL;
    size_t len = 0u;
    int rc;

    rc = batch_read_file_alloc(path, &text, &len, err, err_size);
    if (rc != 0) {
        return rc;
    }
    rc = batch_job_from_json(text, len, out, err, err_size);
    free(text);
    return rc;
}

/* Returns 0 found, 1 not found, -1 error. */
static int batch_local_read_job_by_seq(const char *queue_dir, uint64_t seq,
                                       IbmiBatchJob *out,
                                       char *err, size_t err_size)
{
    char path[BATCH_PATH_CAP];
    if (batch_job_path(queue_dir, seq, path, sizeof(path)) != 0) {
        seterr(err, err_size, "batch: job file path too long");
        return -1;
    }
    return batch_local_read_job_path(path, out, err, err_size);
}

static int batch_local_next_seq(const char *queue_dir, uint64_t *next_seq_out,
                                char *err, size_t err_size)
{
    char seq_path[BATCH_PATH_CAP];
    char *text = NULL;
    size_t len = 0u;
    uint64_t max_seq = 0u;
    DIR *dp;
    struct dirent *de;
    int n;
    int rrc;

    n = snprintf(seq_path, sizeof(seq_path), "%s/.seq", queue_dir);
    if (n < 0 || (size_t)n >= sizeof(seq_path)) {
        seterr(err, err_size, "batch: seq file path too long");
        return -1;
    }
    rrc = batch_read_file_alloc(seq_path, &text, &len, err, err_size);
    if (rrc < 0) {
        return -1;
    }
    if (rrc == 0 && text != NULL) {
        const char *start = NULL;
        size_t tlen = 0u;
        char num[32];
        uint64_t file_seq = 0u;

        trim_bounds(text, &start, &tlen);
        if (tlen > 0u && tlen < sizeof(num)) {
            memcpy(num, start, tlen);
            num[tlen] = '\0';
            if (batch_parse_u64_strict(num, &file_seq) == 0 && file_seq > max_seq) {
                max_seq = file_seq;
            }
        }
        free(text);
    }

    dp = opendir(queue_dir);
    if (dp == NULL) {
        seterr(err, err_size, "batch: opendir '%s' failed (errno=%d)",
               queue_dir, errno);
        return -1;
    }
    while ((de = readdir(dp)) != NULL) {
        uint64_t fseq = 0u;
        if (batch_parse_job_filename(de->d_name, &fseq) && fseq > max_seq) {
            max_seq = fseq;
        }
    }
    (void)closedir(dp);

    if (max_seq == UINT64_MAX) {
        seterr(err, err_size, "batch: sequence counter overflow");
        return -1;
    }
    max_seq++;

    {
        char seq_buf[32];
        int sn = snprintf(seq_buf, sizeof(seq_buf), "%llu\n",
                          (unsigned long long)max_seq);
        if (sn < 0 || (size_t)sn >= sizeof(seq_buf)) {
            seterr(err, err_size, "batch: seq format overflow");
            return -1;
        }
        if (batch_write_atomic(queue_dir, seq_path, "seq",
                               seq_buf, (size_t)sn, err, err_size) != 0) {
            return -1;
        }
    }
    *next_seq_out = max_seq;
    return 0;
}

/* Returns 0 found, 1 not found, -1 error. */
static int batch_local_find_job(const char *queue_dir,
                                const char *job_id_or_seq,
                                IbmiBatchJob *out,
                                char *err, size_t err_size)
{
    uint64_t seq = 0u;
    const char *slash;
    DIR *dp;
    struct dirent *de;
    int exists = 0;

    if (batch_dir_exists(queue_dir, &exists, err, err_size) != 0) {
        return -1;
    }
    if (!exists) {
        return 1;
    }

    if (batch_parse_seq_str(job_id_or_seq, &seq)) {
        return batch_local_read_job_by_seq(queue_dir, seq, out, err, err_size);
    }

    /* Fast path: "000001/QUSER/MYJOB" -> check job_1.json first. */
    slash = strchr(job_id_or_seq, '/');
    if (slash != NULL && slash > job_id_or_seq
            && (size_t)(slash - job_id_or_seq) < 32u) {
        char prefix[32];
        size_t plen = (size_t)(slash - job_id_or_seq);
        memcpy(prefix, job_id_or_seq, plen);
        prefix[plen] = '\0';
        if (batch_parse_seq_str(prefix, &seq)) {
            IbmiBatchJob candidate;
            int rrc = batch_local_read_job_by_seq(queue_dir, seq, &candidate,
                                                  err, err_size);
            if (rrc < 0) {
                return -1;
            }
            if (rrc == 0 && strcmp(candidate.job_id, job_id_or_seq) == 0) {
                if (out != NULL) {
                    *out = candidate;
                }
                return 0;
            }
        }
    }

    /* Full scan fallback for exact job_id match. */
    dp = opendir(queue_dir);
    if (dp == NULL) {
        if (errno == ENOENT) {
            return 1;
        }
        seterr(err, err_size, "batch: opendir '%s' failed (errno=%d)",
               queue_dir, errno);
        return -1;
    }
    while ((de = readdir(dp)) != NULL) {
        uint64_t fseq = 0u;
        char fpath[BATCH_PATH_CAP];
        IbmiBatchJob candidate;
        int rrc;

        if (!batch_parse_job_filename(de->d_name, &fseq)) {
            continue;
        }
        {
            int n = snprintf(fpath, sizeof(fpath), "%s/%s",
                             queue_dir, de->d_name);
            if (n < 0 || (size_t)n >= sizeof(fpath)) {
                continue;
            }
        }
        rrc = batch_local_read_job_path(fpath, &candidate, err, err_size);
        if (rrc < 0) {
            (void)closedir(dp);
            return -1;
        }
        if (rrc == 0 && strcmp(candidate.job_id, job_id_or_seq) == 0) {
            (void)closedir(dp);
            if (out != NULL) {
                *out = candidate;
            }
            return 0;
        }
    }
    (void)closedir(dp);
    return 1;
}

static int cmp_batch_job_seq_asc(const void *a, const void *b)
{
    const IbmiBatchJob *ja = (const IbmiBatchJob *)a;
    const IbmiBatchJob *jb = (const IbmiBatchJob *)b;
    if (ja->seq < jb->seq) return -1;
    if (ja->seq > jb->seq) return 1;
    return 0;
}

/* =========================================================================
 * 6. PostgreSQL Backend Helpers
 * ========================================================================= */

static int batch_pg_resolve_schema(const IbmiBatchStore *st,
                                   char *norm_schema, size_t cap,
                                   char *err, size_t err_size)
{
    const char *raw = (st != NULL && st->pg_schema[0] != '\0')
        ? st->pg_schema : "public";
    if (batch_pg_norm_ident(raw, norm_schema, cap) != 0) {
        seterr(err, err_size, "batch: invalid PostgreSQL schema '%s'", raw);
        return -1;
    }
    return 0;
}

static int batch_pg_ensure_table(IbmiPgClient *pg, const char *norm_schema,
                                 char *err, size_t err_size)
{
    char sql[BATCH_SQL_CAP];
    int n;

    n = snprintf(sql, sizeof(sql),
                 "CREATE SCHEMA IF NOT EXISTS \"%s\"", norm_schema);
    if (n < 0 || (size_t)n >= sizeof(sql)) {
        seterr(err, err_size, "batch: schema DDL overflow");
        return -1;
    }
    if (ibmi_pg_query(pg, sql, NULL, 0u, NULL, err, err_size) != 0) {
        return -1;
    }

    n = snprintf(sql, sizeof(sql),
                 "CREATE TABLE IF NOT EXISTS \"%s\".\"_ibmi_jobq\" ("
                 "seq BIGSERIAL PRIMARY KEY, "
                 "job_id TEXT NOT NULL, "
                 "job_name TEXT NOT NULL, "
                 "user_name TEXT NOT NULL, "
                 "jobq TEXT NOT NULL DEFAULT 'QBATCH', "
                 "curlib TEXT NOT NULL DEFAULT '', "
                 "cmd TEXT NOT NULL, "
                 "status TEXT NOT NULL DEFAULT 'JOBQ', "
                 "rc INTEGER NOT NULL DEFAULT 0, "
                 "splf_count INTEGER NOT NULL DEFAULT 0, "
                 "submitted_at TEXT NOT NULL DEFAULT '', "
                 "started_at TEXT NOT NULL DEFAULT '', "
                 "finished_at TEXT NOT NULL DEFAULT '', "
                 "summary TEXT NOT NULL DEFAULT '')",
                 norm_schema);
    if (n < 0 || (size_t)n >= sizeof(sql)) {
        seterr(err, err_size, "batch: table DDL overflow");
        return -1;
    }
    if (ibmi_pg_query(pg, sql, NULL, 0u, NULL, err, err_size) != 0) {
        return -1;
    }

    n = snprintf(sql, sizeof(sql),
                 "CREATE INDEX IF NOT EXISTS \"_ibmi_jobq_status_seq_idx\" "
                 "ON \"%s\".\"_ibmi_jobq\" (status, seq)",
                 norm_schema);
    if (n < 0 || (size_t)n >= sizeof(sql)) {
        seterr(err, err_size, "batch: index DDL overflow");
        return -1;
    }
    return ibmi_pg_query(pg, sql, NULL, 0u, NULL, err, err_size);
}

static int batch_pg_row_to_job(const IbmiPgQueryResult *res, size_t row,
                               IbmiBatchJob *out, char *err, size_t err_size)
{
    IbmiBatchJob job;
    uint64_t splf64 = 0u;
    const char *v;

    if (res == NULL || row >= res->row_count || res->col_count < 14u
            || res->rows == NULL || res->rows[row] == NULL || out == NULL) {
        seterr(err, err_size, "batch: malformed PostgreSQL job row");
        return -1;
    }
    memset(&job, 0, sizeof(job));

    v = res->rows[row][0];
    if (v == NULL || batch_parse_u64_strict(v, &job.seq) != 0 || job.seq == 0u) {
        seterr(err, err_size, "batch: invalid seq in PostgreSQL row");
        return -1;
    }
    copy_str_trunc(res->rows[row][1], job.job_id, sizeof(job.job_id));
    copy_str_trunc(res->rows[row][2], job.job_name, sizeof(job.job_name));
    copy_str_trunc(res->rows[row][3], job.user, sizeof(job.user));
    copy_str_trunc(res->rows[row][4], job.jobq, sizeof(job.jobq));
    copy_str_trunc(res->rows[row][5], job.curlib, sizeof(job.curlib));
    copy_str_trunc(res->rows[row][6], job.cmd, sizeof(job.cmd));

    v = res->rows[row][7];
    if (v == NULL || ibmi_batch_status_parse(v, &job.status) != 0) {
        seterr(err, err_size, "batch: invalid status in PostgreSQL row");
        return -1;
    }

    v = res->rows[row][8];
    if (v != NULL && v[0] != '\0') {
        if (batch_parse_i32_strict(v, &job.rc) != 0) {
            seterr(err, err_size, "batch: invalid rc in PostgreSQL row");
            return -1;
        }
    }

    v = res->rows[row][9];
    if (v != NULL && v[0] != '\0') {
        if (batch_parse_u64_strict(v, &splf64) != 0
                || splf64 > (uint64_t)UINT32_MAX) {
            seterr(err, err_size, "batch: invalid splf_count in PostgreSQL row");
            return -1;
        }
        job.splf_count = (uint32_t)splf64;
    }

    copy_str_trunc(res->rows[row][10], job.submitted_at, sizeof(job.submitted_at));
    copy_str_trunc(res->rows[row][11], job.started_at, sizeof(job.started_at));
    copy_str_trunc(res->rows[row][12], job.finished_at, sizeof(job.finished_at));
    copy_str_trunc(res->rows[row][13], job.summary, sizeof(job.summary));

    *out = job;
    return 0;
}

/* =========================================================================
 * 7. Public Queue Operations
 * ========================================================================= */

int ibmi_batch_submit(const IbmiBatchStore *st, const char *job_name,
                      const char *user, const char *jobq, const char *curlib,
                      const char *cmd, IbmiBatchJob *out,
                      char *err, size_t err_size)
{
    IbmiBatchJob job;
    const char *cmd_start = NULL;
    size_t cmd_len = 0u;

    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (st == NULL) {
        seterr(err, err_size, "batch: NULL store handle");
        return -1;
    }
    trim_bounds(cmd, &cmd_start, &cmd_len);
    if (cmd_len == 0u) {
        seterr(err, err_size, "batch: SBMJOB requires non-empty CMD");
        return -1;
    }
    if (cmd_len >= sizeof(job.cmd)) {
        seterr(err, err_size, "batch: CMD exceeds maximum length (%zu)",
               sizeof(job.cmd) - 1u);
        return -1;
    }

    memset(&job, 0, sizeof(job));
    if (batch_norm_field(job_name, "QDFTJOBD", 0, "JOB",
                         job.job_name, sizeof(job.job_name),
                         err, err_size) != 0) {
        return -1;
    }
    if (batch_norm_field(user, "QUSER", 0, "USER",
                         job.user, sizeof(job.user),
                         err, err_size) != 0) {
        return -1;
    }
    if (batch_norm_field(jobq, "QBATCH", 1, "JOBQ",
                         job.jobq, sizeof(job.jobq),
                         err, err_size) != 0) {
        return -1;
    }
    if (batch_norm_field(curlib, "", 0, "CURLIB",
                         job.curlib, sizeof(job.curlib),
                         err, err_size) != 0) {
        return -1;
    }
    memcpy(job.cmd, cmd_start, cmd_len);
    job.cmd[cmd_len] = '\0';
    job.status = IBMI_BATCH_JOBQ;
    job.rc = 0;
    job.splf_count = 0u;
    batch_now_iso(job.submitted_at, sizeof(job.submitted_at));

    if (st->pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[BATCH_SQL_CAP];
        char seq_str[32];
        IbmiPgQueryResult res;
        const char *params[8];
        int n;

        if (batch_pg_resolve_schema(st, norm_schema, sizeof(norm_schema),
                                    err, err_size) != 0) {
            return -1;
        }
        if (batch_pg_ensure_table(st->pg, norm_schema, err, err_size) != 0) {
            return -1;
        }

        n = snprintf(sql, sizeof(sql),
                     "SELECT nextval(pg_get_serial_sequence("
                     "'\"%s\".\"_ibmi_jobq\"', 'seq'))",
                     norm_schema);
        if (n < 0 || (size_t)n >= sizeof(sql)) {
            seterr(err, err_size, "batch: nextval SQL overflow");
            return -1;
        }
        memset(&res, 0, sizeof(res));
        if (ibmi_pg_query(st->pg, sql, NULL, 0u, &res, err, err_size) != 0) {
            ibmi_pg_query_result_free(&res);
            return -1;
        }
        if (res.row_count == 0u || res.col_count == 0u
                || res.rows == NULL || res.rows[0] == NULL
                || res.rows[0][0] == NULL
                || batch_parse_u64_strict(res.rows[0][0], &job.seq) != 0
                || job.seq == 0u) {
            ibmi_pg_query_result_free(&res);
            seterr(err, err_size, "batch: failed to obtain next job sequence");
            return -1;
        }
        ibmi_pg_query_result_free(&res);

        if (batch_format_job_id(job.seq, job.user, job.job_name,
                                job.job_id, sizeof(job.job_id)) != 0) {
            seterr(err, err_size, "batch: job_id overflow");
            return -1;
        }
        (void)snprintf(seq_str, sizeof(seq_str), "%llu",
                       (unsigned long long)job.seq);

        n = snprintf(sql, sizeof(sql),
                     "INSERT INTO \"%s\".\"_ibmi_jobq\" "
                     "(seq, job_id, job_name, user_name, jobq, curlib, cmd, "
                     "status, rc, splf_count, submitted_at, started_at, "
                     "finished_at, summary) "
                     "VALUES ($1::bigint, $2, $3, $4, $5, $6, $7, 'JOBQ', 0, 0, "
                     "$8, '', '', '') "
                     "RETURNING seq, job_id, job_name, user_name, jobq, curlib, "
                     "cmd, status, rc, splf_count, submitted_at, started_at, "
                     "finished_at, summary",
                     norm_schema);
        if (n < 0 || (size_t)n >= sizeof(sql)) {
            seterr(err, err_size, "batch: insert SQL overflow");
            return -1;
        }
        params[0] = seq_str;
        params[1] = job.job_id;
        params[2] = job.job_name;
        params[3] = job.user;
        params[4] = job.jobq;
        params[5] = job.curlib;
        params[6] = job.cmd;
        params[7] = job.submitted_at;

        memset(&res, 0, sizeof(res));
        if (ibmi_pg_query(st->pg, sql, params, 8u, &res, err, err_size) != 0) {
            ibmi_pg_query_result_free(&res);
            return -1;
        }
        if (res.row_count == 0u) {
            ibmi_pg_query_result_free(&res);
            seterr(err, err_size, "batch: INSERT returned no row");
            return -1;
        }
        if (out != NULL) {
            if (batch_pg_row_to_job(&res, 0u, out, err, err_size) != 0) {
                ibmi_pg_query_result_free(&res);
                return -1;
            }
        }
        ibmi_pg_query_result_free(&res);
        return 0;
    }

    /* Local atomic directory backend. */
    if (st->queue_dir[0] == '\0') {
        seterr(err, err_size, "batch: queue_dir not configured");
        return -1;
    }
    if (batch_mkdir_p(st->queue_dir, err, err_size) != 0) {
        return -1;
    }
    {
        int lock_fd = batch_lock_open(st->queue_dir, err, err_size);
        if (lock_fd < 0) {
            return -1;
        }
        if (batch_local_next_seq(st->queue_dir, &job.seq, err, err_size) != 0) {
            batch_lock_close(lock_fd);
            return -1;
        }
        if (batch_format_job_id(job.seq, job.user, job.job_name,
                                job.job_id, sizeof(job.job_id)) != 0) {
            batch_lock_close(lock_fd);
            seterr(err, err_size, "batch: job_id overflow");
            return -1;
        }
        if (batch_local_write_job(st->queue_dir, &job, err, err_size) != 0) {
            batch_lock_close(lock_fd);
            return -1;
        }
        batch_lock_close(lock_fd);
    }
    if (out != NULL) {
        *out = job;
    }
    return 0;
}

int ibmi_batch_get(const IbmiBatchStore *st, const char *job_id_or_seq,
                   IbmiBatchJob *out, char *err, size_t err_size)
{
    const char *start = NULL;
    size_t len = 0u;
    char key_buf[64];

    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (st == NULL) {
        seterr(err, err_size, "batch: NULL store handle");
        return -1;
    }
    trim_bounds(job_id_or_seq, &start, &len);
    if (len == 0u || len >= sizeof(key_buf)) {
        seterr(err, err_size, "batch: invalid job_id_or_seq");
        return -1;
    }
    memcpy(key_buf, start, len);
    key_buf[len] = '\0';

    if (st->pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[BATCH_SQL_CAP];
        char seq_str[32];
        const char *param;
        uint64_t seq = 0u;
        IbmiPgQueryResult res;
        int n;

        if (batch_pg_resolve_schema(st, norm_schema, sizeof(norm_schema),
                                    err, err_size) != 0) {
            return -1;
        }
        if (batch_pg_ensure_table(st->pg, norm_schema, err, err_size) != 0) {
            return -1;
        }

        if (batch_parse_seq_str(key_buf, &seq)) {
            (void)snprintf(seq_str, sizeof(seq_str), "%llu",
                           (unsigned long long)seq);
            param = seq_str;
            n = snprintf(sql, sizeof(sql),
                         "SELECT seq, job_id, job_name, user_name, jobq, curlib, "
                         "cmd, status, rc, splf_count, submitted_at, started_at, "
                         "finished_at, summary "
                         "FROM \"%s\".\"_ibmi_jobq\" "
                         "WHERE seq = $1::bigint LIMIT 1",
                         norm_schema);
        } else {
            param = key_buf;
            n = snprintf(sql, sizeof(sql),
                         "SELECT seq, job_id, job_name, user_name, jobq, curlib, "
                         "cmd, status, rc, splf_count, submitted_at, started_at, "
                         "finished_at, summary "
                         "FROM \"%s\".\"_ibmi_jobq\" "
                         "WHERE job_id = $1 LIMIT 1",
                         norm_schema);
        }
        if (n < 0 || (size_t)n >= sizeof(sql)) {
            seterr(err, err_size, "batch: get SQL overflow");
            return -1;
        }

        memset(&res, 0, sizeof(res));
        if (ibmi_pg_query(st->pg, sql, &param, 1u, &res, err, err_size) != 0) {
            ibmi_pg_query_result_free(&res);
            return -1;
        }
        if (res.row_count == 0u) {
            ibmi_pg_query_result_free(&res);
            return 1;
        }
        if (out != NULL) {
            if (batch_pg_row_to_job(&res, 0u, out, err, err_size) != 0) {
                ibmi_pg_query_result_free(&res);
                return -1;
            }
        }
        ibmi_pg_query_result_free(&res);
        return 0;
    }

    if (st->queue_dir[0] == '\0') {
        seterr(err, err_size, "batch: queue_dir not configured");
        return -1;
    }
    return batch_local_find_job(st->queue_dir, key_buf, out, err, err_size);
}

int ibmi_batch_list(const IbmiBatchStore *st, const char *user_filter,
                    int active_or_queued_only, IbmiBatchJob **out_items,
                    size_t *out_count, char *err, size_t err_size)
{
    const char *uf_start = NULL;
    size_t uf_len = 0u;
    int has_user_filter = 0;

    if (out_items == NULL || out_count == NULL) {
        seterr(err, err_size, "batch: NULL output pointers for list");
        return -1;
    }
    *out_items = NULL;
    *out_count = 0u;
    if (st == NULL) {
        seterr(err, err_size, "batch: NULL store handle");
        return -1;
    }

    trim_bounds(user_filter, &uf_start, &uf_len);
    if (uf_len > 0u && !eq_ci_n(uf_start, uf_len, "*ALL")) {
        has_user_filter = 1;
    }

    if (st->pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[BATCH_SQL_CAP];
        char norm_user[64];
        size_t pos = 0u;
        const char *params[1];
        size_t n_params = 0u;
        IbmiPgQueryResult res;
        size_t i;

        if (batch_pg_resolve_schema(st, norm_schema, sizeof(norm_schema),
                                    err, err_size) != 0) {
            return -1;
        }
        if (batch_pg_ensure_table(st->pg, norm_schema, err, err_size) != 0) {
            return -1;
        }
        if (has_user_filter) {
            if (uf_len >= sizeof(norm_user)) {
                return 0; /* Impossible to match any stored user_name. */
            }
            for (i = 0u; i < uf_len; i++) {
                norm_user[i] = (char)toupper((unsigned char)uf_start[i]);
            }
            norm_user[uf_len] = '\0';
            params[0] = norm_user;
            n_params = 1u;
        }

        if (buf_appendf(sql, sizeof(sql), &pos,
                        "SELECT seq, job_id, job_name, user_name, jobq, curlib, "
                        "cmd, status, rc, splf_count, submitted_at, started_at, "
                        "finished_at, summary "
                        "FROM \"%s\".\"_ibmi_jobq\"",
                        norm_schema) != 0) {
            seterr(err, err_size, "batch: list SQL overflow");
            return -1;
        }
        if (active_or_queued_only && has_user_filter) {
            if (buf_appendf(sql, sizeof(sql), &pos,
                            " WHERE status IN ('JOBQ', 'ACTIVE')"
                            " AND user_name = $1") != 0) {
                seterr(err, err_size, "batch: list SQL overflow");
                return -1;
            }
        } else if (active_or_queued_only) {
            if (buf_appendf(sql, sizeof(sql), &pos,
                            " WHERE status IN ('JOBQ', 'ACTIVE')") != 0) {
                seterr(err, err_size, "batch: list SQL overflow");
                return -1;
            }
        } else if (has_user_filter) {
            if (buf_appendf(sql, sizeof(sql), &pos,
                            " WHERE user_name = $1") != 0) {
                seterr(err, err_size, "batch: list SQL overflow");
                return -1;
            }
        }
        if (buf_appendf(sql, sizeof(sql), &pos, " ORDER BY seq ASC") != 0) {
            seterr(err, err_size, "batch: list SQL overflow");
            return -1;
        }

        memset(&res, 0, sizeof(res));
        if (ibmi_pg_query(st->pg, sql, n_params > 0u ? params : NULL, n_params,
                          &res, err, err_size) != 0) {
            ibmi_pg_query_result_free(&res);
            return -1;
        }
        if (res.row_count > 0u) {
            IbmiBatchJob *items = (IbmiBatchJob *)calloc(res.row_count,
                                                         sizeof(IbmiBatchJob));
            if (items == NULL) {
                ibmi_pg_query_result_free(&res);
                seterr(err, err_size, "batch: out of memory listing jobs");
                return -1;
            }
            for (i = 0u; i < res.row_count; i++) {
                if (batch_pg_row_to_job(&res, i, &items[i], err, err_size) != 0) {
                    free(items);
                    ibmi_pg_query_result_free(&res);
                    return -1;
                }
            }
            *out_items = items;
            *out_count = res.row_count;
        }
        ibmi_pg_query_result_free(&res);
        return 0;
    }

    /* Local directory backend. */
    {
        int exists = 0;
        DIR *dp;
        struct dirent *de;
        IbmiBatchJob *items = NULL;
        size_t count = 0u;
        size_t cap = 0u;

        if (st->queue_dir[0] == '\0') {
            seterr(err, err_size, "batch: queue_dir not configured");
            return -1;
        }
        if (batch_dir_exists(st->queue_dir, &exists, err, err_size) != 0) {
            return -1;
        }
        if (!exists) {
            return 0;
        }

        dp = opendir(st->queue_dir);
        if (dp == NULL) {
            if (errno == ENOENT) {
                return 0;
            }
            seterr(err, err_size, "batch: opendir '%s' failed (errno=%d)",
                   st->queue_dir, errno);
            return -1;
        }

        while ((de = readdir(dp)) != NULL) {
            uint64_t fseq = 0u;
            char fpath[BATCH_PATH_CAP];
            IbmiBatchJob job;
            int rrc;

            if (!batch_parse_job_filename(de->d_name, &fseq)) {
                continue;
            }
            {
                int n = snprintf(fpath, sizeof(fpath), "%s/%s",
                                 st->queue_dir, de->d_name);
                if (n < 0 || (size_t)n >= sizeof(fpath)) {
                    continue;
                }
            }
            rrc = batch_local_read_job_path(fpath, &job, err, err_size);
            if (rrc < 0) {
                free(items);
                (void)closedir(dp);
                return -1;
            }
            if (rrc == 1) {
                continue;
            }
            if (active_or_queued_only
                    && job.status != IBMI_BATCH_JOBQ
                    && job.status != IBMI_BATCH_ACTIVE) {
                continue;
            }
            if (has_user_filter && !eq_ci_n(uf_start, uf_len, job.user)) {
                continue;
            }
            if (count == cap) {
                size_t ncap = cap > 0u ? cap * 2u : 16u;
                IbmiBatchJob *nitems;
                if (ncap > SIZE_MAX / sizeof(IbmiBatchJob)) {
                    free(items);
                    (void)closedir(dp);
                    seterr(err, err_size, "batch: list size overflow");
                    return -1;
                }
                nitems = (IbmiBatchJob *)realloc(items,
                                                 ncap * sizeof(IbmiBatchJob));
                if (nitems == NULL) {
                    free(items);
                    (void)closedir(dp);
                    seterr(err, err_size, "batch: out of memory listing jobs");
                    return -1;
                }
                items = nitems;
                cap = ncap;
            }
            items[count++] = job;
        }
        (void)closedir(dp);

        if (count > 1u) {
            qsort(items, count, sizeof(IbmiBatchJob), cmp_batch_job_seq_asc);
        }
        *out_items = items;
        *out_count = count;
        return 0;
    }
}

int ibmi_batch_end(const IbmiBatchStore *st, const char *job_id_or_seq,
                   int immediate, char *err, size_t err_size)
{
    const char *start = NULL;
    size_t len = 0u;
    char key_buf[64];
    char now_iso[32];
    const char *end_summary = immediate ? "Ended (*IMMED)" : "Ended (*CNTRLD)";

    if (st == NULL) {
        seterr(err, err_size, "batch: NULL store handle");
        return -1;
    }
    trim_bounds(job_id_or_seq, &start, &len);
    if (len == 0u || len >= sizeof(key_buf)) {
        seterr(err, err_size, "batch: invalid job_id_or_seq for ENDJOB");
        return -1;
    }
    memcpy(key_buf, start, len);
    key_buf[len] = '\0';
    batch_now_iso(now_iso, sizeof(now_iso));

    if (st->pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[BATCH_SQL_CAP];
        char seq_str[32];
        const char *params[3];
        uint64_t seq = 0u;
        IbmiPgQueryResult res;
        int n;

        if (batch_pg_resolve_schema(st, norm_schema, sizeof(norm_schema),
                                    err, err_size) != 0) {
            return -1;
        }
        if (batch_pg_ensure_table(st->pg, norm_schema, err, err_size) != 0) {
            return -1;
        }

        params[0] = now_iso;
        params[1] = end_summary;
        if (batch_parse_seq_str(key_buf, &seq)) {
            (void)snprintf(seq_str, sizeof(seq_str), "%llu",
                           (unsigned long long)seq);
            params[2] = seq_str;
            n = snprintf(sql, sizeof(sql),
                         "UPDATE \"%s\".\"_ibmi_jobq\" "
                         "SET status = 'ENDED', finished_at = $1, "
                         "summary = CASE WHEN summary = '' THEN $2 ELSE summary END "
                         "WHERE seq = $3::bigint AND status IN ('JOBQ', 'ACTIVE') "
                         "RETURNING seq",
                         norm_schema);
        } else {
            params[2] = key_buf;
            n = snprintf(sql, sizeof(sql),
                         "UPDATE \"%s\".\"_ibmi_jobq\" "
                         "SET status = 'ENDED', finished_at = $1, "
                         "summary = CASE WHEN summary = '' THEN $2 ELSE summary END "
                         "WHERE job_id = $3 AND status IN ('JOBQ', 'ACTIVE') "
                         "RETURNING seq",
                         norm_schema);
        }
        if (n < 0 || (size_t)n >= sizeof(sql)) {
            seterr(err, err_size, "batch: end SQL overflow");
            return -1;
        }
        memset(&res, 0, sizeof(res));
        if (ibmi_pg_query(st->pg, sql, params, 3u, &res, err, err_size) != 0) {
            ibmi_pg_query_result_free(&res);
            return -1;
        }
        {
            int ret = (res.row_count > 0u) ? 0 : 1;
            ibmi_pg_query_result_free(&res);
            return ret;
        }
    }

    /* Local directory backend. */
    {
        int exists = 0;
        int lock_fd;
        IbmiBatchJob job;
        int frc;

        if (st->queue_dir[0] == '\0') {
            seterr(err, err_size, "batch: queue_dir not configured");
            return -1;
        }
        if (batch_dir_exists(st->queue_dir, &exists, err, err_size) != 0) {
            return -1;
        }
        if (!exists) {
            return 1;
        }
        lock_fd = batch_lock_open(st->queue_dir, err, err_size);
        if (lock_fd < 0) {
            return -1;
        }
        frc = batch_local_find_job(st->queue_dir, key_buf, &job, err, err_size);
        if (frc != 0) {
            batch_lock_close(lock_fd);
            return frc;
        }
        if (job.status != IBMI_BATCH_JOBQ && job.status != IBMI_BATCH_ACTIVE) {
            batch_lock_close(lock_fd);
            return 1;
        }
        job.status = IBMI_BATCH_ENDED;
        copy_str_trunc(now_iso, job.finished_at, sizeof(job.finished_at));
        if (job.summary[0] == '\0') {
            copy_str_trunc(end_summary, job.summary, sizeof(job.summary));
        }
        if (batch_local_write_job(st->queue_dir, &job, err, err_size) != 0) {
            batch_lock_close(lock_fd);
            return -1;
        }
        batch_lock_close(lock_fd);
        return 0;
    }
}

int ibmi_batch_claim_next(const IbmiBatchStore *st, const char *jobq_filter,
                          IbmiBatchJob *out, char *err, size_t err_size)
{
    char norm_jobq[32];
    int has_filter = 0;

    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (st == NULL) {
        seterr(err, err_size, "batch: NULL store handle");
        return -1;
    }
    if (batch_norm_jobq_filter(jobq_filter, norm_jobq, sizeof(norm_jobq),
                               &has_filter) != 0) {
        seterr(err, err_size, "batch: invalid jobq filter");
        return -1;
    }

    if (st->pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[BATCH_SQL_CAP];
        IbmiPgQueryResult res;

        if (batch_pg_resolve_schema(st, norm_schema, sizeof(norm_schema),
                                    err, err_size) != 0) {
            return -1;
        }
        if (batch_pg_ensure_table(st->pg, norm_schema, err, err_size) != 0) {
            return -1;
        }
        if (ibmi_batch_build_claim_sql(norm_schema,
                                       has_filter ? norm_jobq : NULL,
                                       sql, sizeof(sql)) != 0) {
            seterr(err, err_size, "batch: failed to build claim SQL");
            return -1;
        }
        memset(&res, 0, sizeof(res));
        if (ibmi_pg_query(st->pg, sql, NULL, 0u, &res, err, err_size) != 0) {
            ibmi_pg_query_result_free(&res);
            return -1;
        }
        if (res.row_count == 0u) {
            ibmi_pg_query_result_free(&res);
            return 1;
        }
        if (out != NULL) {
            if (batch_pg_row_to_job(&res, 0u, out, err, err_size) != 0) {
                ibmi_pg_query_result_free(&res);
                return -1;
            }
        }
        ibmi_pg_query_result_free(&res);
        return 0;
    }

    /* Local atomic directory backend. */
    {
        int exists = 0;
        int lock_fd;
        DIR *dp;
        struct dirent *de;
        IbmiBatchJob best;
        int found = 0;

        if (st->queue_dir[0] == '\0') {
            seterr(err, err_size, "batch: queue_dir not configured");
            return -1;
        }
        if (batch_dir_exists(st->queue_dir, &exists, err, err_size) != 0) {
            return -1;
        }
        if (!exists) {
            return 1;
        }
        lock_fd = batch_lock_open(st->queue_dir, err, err_size);
        if (lock_fd < 0) {
            return -1;
        }

        memset(&best, 0, sizeof(best));
        dp = opendir(st->queue_dir);
        if (dp == NULL) {
            int saved = errno;
            batch_lock_close(lock_fd);
            if (saved == ENOENT) {
                return 1;
            }
            seterr(err, err_size, "batch: opendir '%s' failed (errno=%d)",
                   st->queue_dir, saved);
            return -1;
        }

        while ((de = readdir(dp)) != NULL) {
            uint64_t fseq = 0u;
            char fpath[BATCH_PATH_CAP];
            IbmiBatchJob cand;
            int rrc;

            if (!batch_parse_job_filename(de->d_name, &fseq)) {
                continue;
            }
            if (found && fseq >= best.seq) {
                continue;
            }
            {
                int n = snprintf(fpath, sizeof(fpath), "%s/%s",
                                 st->queue_dir, de->d_name);
                if (n < 0 || (size_t)n >= sizeof(fpath)) {
                    continue;
                }
            }
            rrc = batch_local_read_job_path(fpath, &cand, err, err_size);
            if (rrc < 0) {
                (void)closedir(dp);
                batch_lock_close(lock_fd);
                return -1;
            }
            if (rrc == 1) {
                continue;
            }
            if (cand.status != IBMI_BATCH_JOBQ) {
                continue;
            }
            if (has_filter && !eq_ci_n(norm_jobq, strlen(norm_jobq), cand.jobq)) {
                continue;
            }
            if (!found || cand.seq < best.seq) {
                best = cand;
                found = 1;
            }
        }
        (void)closedir(dp);

        if (!found) {
            batch_lock_close(lock_fd);
            return 1;
        }
        best.status = IBMI_BATCH_ACTIVE;
        batch_now_iso(best.started_at, sizeof(best.started_at));
        if (batch_local_write_job(st->queue_dir, &best, err, err_size) != 0) {
            batch_lock_close(lock_fd);
            return -1;
        }
        batch_lock_close(lock_fd);
        if (out != NULL) {
            *out = best;
        }
        return 0;
    }
}

int ibmi_batch_finish(const IbmiBatchStore *st, uint64_t seq,
                      IbmiBatchStatus final_status, int rc,
                      uint32_t splf_count, const char *summary,
                      char *err, size_t err_size)
{
    char now_iso[32];
    char sum_buf[512];

    if (st == NULL) {
        seterr(err, err_size, "batch: NULL store handle");
        return -1;
    }
    if (seq == 0u) {
        seterr(err, err_size, "batch: invalid seq 0 for finish");
        return -1;
    }
    if (!batch_status_is_terminal(final_status)) {
        seterr(err, err_size, "batch: finish requires terminal status");
        return -1;
    }
    batch_now_iso(now_iso, sizeof(now_iso));
    copy_str_trunc(summary != NULL ? summary : "", sum_buf, sizeof(sum_buf));

    if (st->pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[BATCH_SQL_CAP];
        char rc_str[32];
        char splf_str[32];
        char seq_str[32];
        const char *params[6];
        IbmiPgQueryResult res;
        int n;

        if (batch_pg_resolve_schema(st, norm_schema, sizeof(norm_schema),
                                    err, err_size) != 0) {
            return -1;
        }
        if (batch_pg_ensure_table(st->pg, norm_schema, err, err_size) != 0) {
            return -1;
        }
        (void)snprintf(rc_str, sizeof(rc_str), "%d", rc);
        (void)snprintf(splf_str, sizeof(splf_str), "%u", (unsigned)splf_count);
        (void)snprintf(seq_str, sizeof(seq_str), "%llu", (unsigned long long)seq);

        n = snprintf(sql, sizeof(sql),
                     "UPDATE \"%s\".\"_ibmi_jobq\" "
                     "SET status = $1, rc = $2::integer, "
                     "splf_count = $3::integer, finished_at = $4, summary = $5 "
                     "WHERE seq = $6::bigint RETURNING seq",
                     norm_schema);
        if (n < 0 || (size_t)n >= sizeof(sql)) {
            seterr(err, err_size, "batch: finish SQL overflow");
            return -1;
        }
        params[0] = ibmi_batch_status_name(final_status);
        params[1] = rc_str;
        params[2] = splf_str;
        params[3] = now_iso;
        params[4] = sum_buf;
        params[5] = seq_str;

        memset(&res, 0, sizeof(res));
        if (ibmi_pg_query(st->pg, sql, params, 6u, &res, err, err_size) != 0) {
            ibmi_pg_query_result_free(&res);
            return -1;
        }
        if (res.row_count == 0u) {
            ibmi_pg_query_result_free(&res);
            seterr(err, err_size, "batch: job seq %llu not found",
                   (unsigned long long)seq);
            return -1;
        }
        ibmi_pg_query_result_free(&res);
        return 0;
    }

    /* Local directory backend. */
    {
        int exists = 0;
        int lock_fd;
        IbmiBatchJob job;
        int rrc;

        if (st->queue_dir[0] == '\0') {
            seterr(err, err_size, "batch: queue_dir not configured");
            return -1;
        }
        if (batch_dir_exists(st->queue_dir, &exists, err, err_size) != 0) {
            return -1;
        }
        if (!exists) {
            seterr(err, err_size, "batch: job seq %llu not found",
                   (unsigned long long)seq);
            return -1;
        }
        lock_fd = batch_lock_open(st->queue_dir, err, err_size);
        if (lock_fd < 0) {
            return -1;
        }
        rrc = batch_local_read_job_by_seq(st->queue_dir, seq, &job,
                                          err, err_size);
        if (rrc != 0) {
            batch_lock_close(lock_fd);
            if (rrc == 1) {
                seterr(err, err_size, "batch: job seq %llu not found",
                       (unsigned long long)seq);
            }
            return -1;
        }
        job.status = final_status;
        job.rc = rc;
        job.splf_count = splf_count;
        copy_str_trunc(now_iso, job.finished_at, sizeof(job.finished_at));
        copy_str_trunc(sum_buf, job.summary, sizeof(job.summary));
        if (batch_local_write_job(st->queue_dir, &job, err, err_size) != 0) {
            batch_lock_close(lock_fd);
            return -1;
        }
        batch_lock_close(lock_fd);
        return 0;
    }
}

int ibmi_batch_run_next(const IbmiBatchStore *st, const char *jobq_filter,
                        IbmiBatchExecFn exec_fn, void *ud,
                        IbmiBatchJob *out_completed,
                        char *err, size_t err_size)
{
    IbmiBatchJob job;
    int claim_rc;
    int exec_rc = 0;
    int fn_ret;
    uint32_t splf_count = 0u;
    char summary[sizeof(job.summary)];
    IbmiBatchStatus final_status;

    if (out_completed != NULL) {
        memset(out_completed, 0, sizeof(*out_completed));
    }
    if (st == NULL || exec_fn == NULL) {
        seterr(err, err_size, "batch: invalid arguments to run_next");
        return -1;
    }

    memset(&job, 0, sizeof(job));
    claim_rc = ibmi_batch_claim_next(st, jobq_filter, &job, err, err_size);
    if (claim_rc != 0) {
        return claim_rc;
    }

    summary[0] = '\0';
    fn_ret = exec_fn(&job, ud, &exec_rc, summary, sizeof(summary), &splf_count);
    if (fn_ret != 0 && exec_rc == 0) {
        exec_rc = fn_ret;
    }
    final_status = (exec_rc == 0) ? IBMI_BATCH_OUTQ : IBMI_BATCH_FAILED;

    if (ibmi_batch_finish(st, job.seq, final_status, exec_rc, splf_count,
                          summary, err, err_size) != 0) {
        return -1;
    }
    if (out_completed != NULL) {
        char seq_str[32];
        int grc;
        (void)snprintf(seq_str, sizeof(seq_str), "%llu",
                       (unsigned long long)job.seq);
        grc = ibmi_batch_get(st, seq_str, out_completed, err, err_size);
        if (grc != 0) {
            /* Fallback to in-memory completed snapshot if re-read missed. */
            job.status = final_status;
            job.rc = exec_rc;
            job.splf_count = splf_count;
            copy_str_trunc(summary, job.summary, sizeof(job.summary));
            batch_now_iso(job.finished_at, sizeof(job.finished_at));
            *out_completed = job;
        }
    }
    return 0;
}

int ibmi_batch_drain(const IbmiBatchStore *st, const char *jobq_filter,
                     size_t max_jobs, IbmiBatchExecFn exec_fn, void *ud,
                     size_t *ran_count_out, char *err, size_t err_size)
{
    size_t ran = 0u;

    if (ran_count_out != NULL) {
        *ran_count_out = 0u;
    }
    if (st == NULL || exec_fn == NULL) {
        seterr(err, err_size, "batch: invalid arguments to drain");
        return -1;
    }

    while (max_jobs == 0u || ran < max_jobs) {
        int r = ibmi_batch_run_next(st, jobq_filter, exec_fn, ud, NULL,
                                    err, err_size);
        if (r == 1) {
            break;
        }
        if (r < 0) {
            if (ran_count_out != NULL) {
                *ran_count_out = ran;
            }
            return -1;
        }
        ran++;
    }
    if (ran_count_out != NULL) {
        *ran_count_out = ran;
    }
    return 0;
}
