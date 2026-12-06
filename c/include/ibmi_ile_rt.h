/* Stateless ILE RPGLE / SQLRPGLE Native Linux Runtime Helpers (`libibmi.a`).
 *
 * Called directly by Step 3 native Linux `.pgm.so` and `.srvpgm.so` modules
 * emitted by `ibmic`.
 *
 * Architectural invariants (see ARCHITECTURE.md §4.3):
 *   - Pure C11 (`-std=c11 -Wall -Wextra -Werror`)
 *   - ZERO PowerPC-AS headers or symbols
 *   - ZERO hidden process-global mutable state (all state lives in caller-owned
 *     IbmiJob / IbmiRpgFile / IbmiRpgDspf / IbmiRpgSql structs)
 *   - Strict pointer-passing / scalar-only ABI so both C11 and a future
 *     textual LLVM IR backend can call every entrypoint portably across
 *     x86_64, aarch64, and riscv64.
 */
#ifndef IBMI_ILE_RT_H
#define IBMI_ILE_RT_H

#include "ibmi_dec.h"
#include "ibmi_dt.h"
#include "ibmi_job.h"
#include "ibmi_splf.h"
#include "ibmi_sql.h"

#include <stddef.h>
#include <stdint.h>

/* 128-bit exact fixed-point scalar (up to 38 decimal digits, covering IBM i
 * PACKED(31,s) / ZONED(31,s) and intermediate products without overflow). */
#if defined(__SIZEOF_INT128__)
__extension__ typedef __int128 ibmi_i128_t;
__extension__ typedef unsigned __int128 ibmi_u128_t;
#else
#error "ibmi_ile_rt requires 64-bit compiler with __int128 support"
#endif

#define IBMI_RT_MAX_REC_LEN      8192u
#define IBMI_RT_MAX_KEY_LEN      1024u
#define IBMI_RT_MAX_SQL_CURSORS  16u
#define IBMI_RT_MAX_SQL_COLS     64u
#define IBMI_RT_MAX_SQL_VAL      512u
#define IBMI_RT_IND_COUNT        99u

/* =========================================================================
 * 1. Record I/O (`IbmiRpgFile`, `IbmiRpgKeyBuf`)
 * ========================================================================= */

typedef struct {
    IbmiJob *job;
    IbmiStoreHandle *handle;
    const IbmiStoreLayout *layout;
    char file_name[32];
    char lib_name[32];
    uint8_t rec[IBMI_RT_MAX_REC_LEN];
    uint32_t rec_len;
    uint64_t rrn;
    int found;
    int eof;
    int equal;
    int error;
    int is_open;
    int status; /* IBM i %STATUS (0=ok, 11=EOF, 12=not found, 1021=dup, 1218=lock) */
} IbmiRpgFile;

typedef struct {
    uint8_t data[IBMI_RT_MAX_KEY_LEN];
    size_t len;
    size_t seg_count;
    int error;
} IbmiRpgKeyBuf;

/* Zero-initialize a caller-owned IbmiRpgFile before open/close. */
void ibmi_rt_file_init(IbmiRpgFile *f);

/* Open a PF/LF via ibmi_job_open_file() so local IbmiStore and PostgreSQL
 * (job->pg) work identically. Returns 0 on success, -1 on error. */
int ibmi_rt_file_open(IbmiJob *job, const char *lib_hint,
                      const char *file_name, IbmiStoreMode mode,
                      IbmiRpgFile *f, char *err, size_t err_size);

/* Close handle via ibmi_job_close_file() and reset open state. Safe on closed. */
int ibmi_rt_file_close(IbmiRpgFile *f);

/* Initialize f->rec to EBCDIC blanks (0x40) for CHAR/DATE/TIME/TS, length=0 +
 * 0x40 for VARCHAR, and 0 for PACKED/ZONED/BIN fields using layout metadata.
 * Stack-only, zero heap allocations. */
int ibmi_rt_file_clear_rec(IbmiRpgFile *f);

/* Positioning & keyed/sequential record I/O.
 * Updates f->found, f->eof, f->equal, f->error, f->status, f->rrn, f->rec.
 * Returns 0 on normal completion (including not-found/EOF), -1 on hard error. */
int ibmi_rt_file_setll(IbmiRpgFile *f, const IbmiRpgKeyBuf *key);
int ibmi_rt_file_setgt(IbmiRpgFile *f, const IbmiRpgKeyBuf *key);
int ibmi_rt_file_setll_start(IbmiRpgFile *f); /* *START / *LOVAL */
int ibmi_rt_file_setgt_end(IbmiRpgFile *f);   /* *END / *HIVAL */
int ibmi_rt_file_chain(IbmiRpgFile *f, const IbmiRpgKeyBuf *key);
int ibmi_rt_file_chain_rrn(IbmiRpgFile *f, uint64_t rrn);
int ibmi_rt_file_read(IbmiRpgFile *f);
int ibmi_rt_file_reade(IbmiRpgFile *f, const IbmiRpgKeyBuf *key);
int ibmi_rt_file_readp(IbmiRpgFile *f);
int ibmi_rt_file_readpe(IbmiRpgFile *f, const IbmiRpgKeyBuf *key);
int ibmi_rt_file_write(IbmiRpgFile *f);
int ibmi_rt_file_update(IbmiRpgFile *f);
int ibmi_rt_file_delete(IbmiRpgFile *f);
int ibmi_rt_file_unlock(IbmiRpgFile *f);

/* One-shot RPG (N) no-lock extender hint for the next read/chain on f. */
void ibmi_rt_file_set_no_lock(IbmiRpgFile *f, int no_lock);

/* Stack-only, zero-allocation field codecs by case-insensitive field name. */
int ibmi_rt_file_get_num(const IbmiRpgFile *f, const char *field_name,
                         unsigned target_scale, int64_t *out_i64);
int ibmi_rt_file_set_num(IbmiRpgFile *f, const char *field_name,
                         int64_t val_i64, unsigned src_scale);
int ibmi_rt_file_get_num128(const IbmiRpgFile *f, const char *field_name,
                            unsigned target_scale, ibmi_i128_t *out_i128);
int ibmi_rt_file_set_num128(IbmiRpgFile *f, const char *field_name,
                            ibmi_i128_t val_i128, unsigned src_scale);
int ibmi_rt_file_get_str(const IbmiRpgFile *f, const char *field_name,
                         char *out, size_t cap);
int ibmi_rt_file_set_str(IbmiRpgFile *f, const char *field_name,
                         const char *src);

/* Stack-only composite key builder matching f->layout->keys[0..k-1] in exact
 * IBM i byte order (CP037, packed, zoned, binary, varchar, date/time/ts). */
void ibmi_rt_key_reset(IbmiRpgKeyBuf *k);
int ibmi_rt_key_add_str(IbmiRpgKeyBuf *k, const IbmiRpgFile *f,
                        const char *src);
int ibmi_rt_key_add_num(IbmiRpgKeyBuf *k, const IbmiRpgFile *f,
                        int64_t val_i64, unsigned src_scale);
int ibmi_rt_key_add_num128(IbmiRpgKeyBuf *k, const IbmiRpgFile *f,
                           ibmi_i128_t val_i128, unsigned src_scale);

/* =========================================================================
 * 2. Display File / Workstation (`IbmiRpgDspf`)
 * ========================================================================= */

typedef struct {
    IbmiJob *job;
    IbmiDspFile *file;
    IbmiDspSession *session;
    char dspf_name[32];
    char lib_name[32];
    uint8_t aid;
    int ka_ky_idx; /* 0..23 for F1..F24 (*INKA..*INKY), -1 otherwise */
    char ka_ky[24]; /* ASCII '0'/'1' for *INKA..*INKY */
    int found;
    int eof;
    int error;
    int is_open;
    int status;
    uint16_t last_rrn;
} IbmiRpgDspf;

void ibmi_rt_dspf_init(IbmiRpgDspf *d);

/* Resolve DSPF from job->libl (native 0x1901 .dspf.obj/.savf OR .dspf.dds),
 * create IbmiDspSession, and attach job->term_ops/term_ctx non-owningly.
 * Returns 0 on success, -1 on error. */
int ibmi_rt_dspf_open(IbmiJob *job, const char *lib_hint,
                      const char *dspf_name, IbmiRpgDspf *d,
                      char *err, size_t err_size);

/* Destroy session and IbmiDspFile without destroying borrowed job->term_ctx. */
int ibmi_rt_dspf_close(IbmiRpgDspf *d);

/* Format field accessors (ASCII strings and scaled 64/128-bit numerics). */
int ibmi_rt_dspf_set_str(IbmiRpgDspf *d, const char *fmt,
                         const char *field, const char *val);
int ibmi_rt_dspf_get_str(const IbmiRpgDspf *d, const char *fmt,
                         const char *field, char *out, size_t cap);
int ibmi_rt_dspf_set_num(IbmiRpgDspf *d, const char *fmt,
                         const char *field, int64_t val_i64,
                         unsigned src_scale);
int ibmi_rt_dspf_get_num(const IbmiRpgDspf *d, const char *fmt,
                         const char *field, unsigned target_scale,
                         int64_t *out_i64);
int ibmi_rt_dspf_set_num128(IbmiRpgDspf *d, const char *fmt,
                            const char *field, ibmi_i128_t val_i128,
                            unsigned src_scale);
int ibmi_rt_dspf_get_num128(const IbmiRpgDspf *d, const char *fmt,
                            const char *field, unsigned target_scale,
                            ibmi_i128_t *out_i128);

/* Indicators 1..99 and 99-byte ASCII '0'/'1' INDDS array sync. */
int ibmi_rt_dspf_set_ind(IbmiRpgDspf *d, unsigned ind_num, int on);
int ibmi_rt_dspf_get_ind(const IbmiRpgDspf *d, unsigned ind_num);
void ibmi_rt_dspf_sync_ind_in(IbmiRpgDspf *d, const char *ind99);
void ibmi_rt_dspf_sync_ind_out(const IbmiRpgDspf *d, char *ind99);

/* Workstation record & subfile operations. `ind99` is optional (may be NULL):
 * when non-NULL, points to 99 ASCII '0'/'1' bytes (accepts 1/0xF1 on input). */
int ibmi_rt_dspf_write(IbmiRpgDspf *d, const char *fmt, const char *ind99);
int ibmi_rt_dspf_exfmt(IbmiRpgDspf *d, const char *fmt, char *ind99);
int ibmi_rt_dspf_write_sfl(IbmiRpgDspf *d, const char *sfl_fmt,
                           uint16_t rrn, const char *ind99);
int ibmi_rt_dspf_update_sfl(IbmiRpgDspf *d, const char *sfl_fmt,
                            uint16_t rrn, const char *ind99);
int ibmi_rt_dspf_readc(IbmiRpgDspf *d, const char *sfl_fmt,
                       uint16_t *rrn_out, int *found_out);
int ibmi_rt_dspf_chain_sfl(IbmiRpgDspf *d, const char *sfl_fmt,
                           uint16_t rrn, int *found_out);

/* =========================================================================
 * 2b. Printer Files / Spooled Output (`IbmiRpgPrtf`)
 * ========================================================================= */

typedef struct {
    IbmiJob *job;
    IbmiSplfWriter writer;
    IbmiPrtfDef prtf;
    int has_prtf;
    int is_open;
    int overflow;
    int error;
    int status;
    char file_name[32];
    char lib_name[32];
    char field_names[IBMI_SPLF_MAX_PRTF_FIELDS][32];
    char field_vals[IBMI_SPLF_MAX_PRTF_FIELDS][IBMI_SPLF_MAX_LINE];
    size_t field_count;
} IbmiRpgPrtf;

void ibmi_rt_prtf_init(IbmiRpgPrtf *p);
int ibmi_rt_prtf_open(IbmiJob *job, const char *lib_hint,
                      const char *prtf_name, uint16_t page_cols,
                      IbmiRpgPrtf *p, char *err, size_t err_size);
int ibmi_rt_prtf_close(IbmiRpgPrtf *p);
void ibmi_rt_prtf_clear_fields(IbmiRpgPrtf *p);
int ibmi_rt_prtf_set_str(IbmiRpgPrtf *p, const char *field_name,
                         const char *val);
int ibmi_rt_prtf_set_num(IbmiRpgPrtf *p, const char *field_name,
                         int64_t val_i64, unsigned scale);
int ibmi_rt_prtf_set_num128(IbmiRpgPrtf *p, const char *field_name,
                            ibmi_i128_t val_i128, unsigned scale);
int ibmi_rt_prtf_write_fmt(IbmiRpgPrtf *p, const char *fmt_name,
                           char *err, size_t err_size);
int ibmi_rt_prtf_write_line(IbmiRpgPrtf *p, const char *line,
                            uint16_t spaceb, uint16_t spacea,
                            char *err, size_t err_size);
int ibmi_rt_prtf_overflow(const IbmiRpgPrtf *p);

/* =========================================================================
 * 3. Embedded SQL (`IbmiRpgSql`, `IbmiRpgSqlVal`, `IbmiRpgSqlCursor`)
 * ========================================================================= */

typedef enum {
    IBMI_SQLVAL_INT    = 0, /* int64_t integer (scale = 0) */
    IBMI_SQLVAL_DEC    = 1, /* scaled int64_t decimal (scale = decimal places) */
    IBMI_SQLVAL_STR    = 2, /* NUL-terminated ASCII string */
    IBMI_SQLVAL_DEC128 = 3  /* scaled 128-bit exact decimal (up to 38 digits) */
} IbmiRpgSqlValKind;

typedef struct {
    IbmiRpgSqlValKind kind;
    unsigned scale;
    int is_null;            /* input: non-zero sends SQL NULL (when :ind < 0) */
    int64_t i64_val;        /* input value (INT / DEC) */
    ibmi_i128_t i128_val;   /* input value (DEC128) */
    const char *str_val;    /* input value (STR) */
    int64_t *i64_out;       /* output destination for INTO (INT / DEC) */
    ibmi_i128_t *i128_out;  /* output destination for INTO (DEC128) */
    char *str_out;          /* output destination for INTO (STR) */
    size_t str_cap;         /* output buffer capacity for INTO (STR) */
    int16_t *ind_out;       /* optional output NULL indicator (-1=NULL, 0=not NULL) */
} IbmiRpgSqlVal;

typedef struct {
    IbmiRpgSqlValKind kind;
    unsigned scale;
    int is_null;
    int64_t i64_val;
    ibmi_i128_t i128_val;
    char str_val[IBMI_RT_MAX_SQL_VAL];
} IbmiRpgSqlCell;

typedef struct {
    size_t col_count;
    IbmiRpgSqlCell *cols; /* owned array of col_count cells */
} IbmiRpgSqlRow;

typedef struct {
    char name[32];
    char *sql_text;       /* owned copy of cursor SELECT statement */
    IbmiRpgSqlRow *rows;  /* owned materialized rows (local fallback) */
    size_t row_count;
    size_t pos;
    IbmiPgCursor *pg_cur; /* owned server-side streamed PG cursor (when PG pushdown active) */
    int declared;
    int is_open;
    int with_hold;        /* DECLARE ... CURSOR WITH HOLD (survives COMMIT) */
} IbmiRpgSqlCursor;

typedef struct {
    char name[32];
    char *sql_text;       /* owned copy of prepared dynamic SQL statement */
    int prepared;
} IbmiRpgSqlPrepared;

typedef struct {
    IbmiJob *job;
    int32_t sqlcode;
    char sqlstate[6];
    int32_t sqlerrd[6];
    char last_err[256];
    IbmiRpgSqlCursor cursors[IBMI_RT_MAX_SQL_CURSORS];
    IbmiRpgSqlPrepared prepared[IBMI_RT_MAX_SQL_CURSORS];
} IbmiRpgSql;

/* Lightweight pointer-passing IbmiRpgSqlVal initializer helpers. */
static inline void ibmi_rt_sqlval_in_int(IbmiRpgSqlVal *v, int64_t val)
{
    v->kind = IBMI_SQLVAL_INT;
    v->scale = 0u;
    v->is_null = 0;
    v->i64_val = val;
    v->i128_val = (ibmi_i128_t)val;
    v->str_val = NULL;
    v->i64_out = NULL;
    v->i128_out = NULL;
    v->str_out = NULL;
    v->str_cap = 0u;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_in_dec(IbmiRpgSqlVal *v, int64_t val,
                                         unsigned scale)
{
    v->kind = IBMI_SQLVAL_DEC;
    v->scale = scale;
    v->is_null = 0;
    v->i64_val = val;
    v->i128_val = (ibmi_i128_t)val;
    v->str_val = NULL;
    v->i64_out = NULL;
    v->i128_out = NULL;
    v->str_out = NULL;
    v->str_cap = 0u;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_in_dec128(IbmiRpgSqlVal *v, ibmi_i128_t val,
                                            unsigned scale)
{
    v->kind = IBMI_SQLVAL_DEC128;
    v->scale = scale;
    v->is_null = 0;
    v->i64_val = (int64_t)val;
    v->i128_val = val;
    v->str_val = NULL;
    v->i64_out = NULL;
    v->i128_out = NULL;
    v->str_out = NULL;
    v->str_cap = 0u;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_in_str(IbmiRpgSqlVal *v, const char *s)
{
    v->kind = IBMI_SQLVAL_STR;
    v->scale = 0u;
    v->is_null = 0;
    v->i64_val = 0;
    v->i128_val = 0;
    v->str_val = s;
    v->i64_out = NULL;
    v->i128_out = NULL;
    v->str_out = NULL;
    v->str_cap = 0u;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_out_int(IbmiRpgSqlVal *v, int64_t *out)
{
    v->kind = IBMI_SQLVAL_INT;
    v->scale = 0u;
    v->is_null = 0;
    v->i64_val = 0;
    v->i128_val = 0;
    v->str_val = NULL;
    v->i64_out = out;
    v->i128_out = NULL;
    v->str_out = NULL;
    v->str_cap = 0u;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_out_dec(IbmiRpgSqlVal *v, int64_t *out,
                                          unsigned scale)
{
    v->kind = IBMI_SQLVAL_DEC;
    v->scale = scale;
    v->is_null = 0;
    v->i64_val = 0;
    v->i128_val = 0;
    v->str_val = NULL;
    v->i64_out = out;
    v->i128_out = NULL;
    v->str_out = NULL;
    v->str_cap = 0u;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_out_dec128(IbmiRpgSqlVal *v,
                                             ibmi_i128_t *out,
                                             unsigned scale)
{
    v->kind = IBMI_SQLVAL_DEC128;
    v->scale = scale;
    v->is_null = 0;
    v->i64_val = 0;
    v->i128_val = 0;
    v->str_val = NULL;
    v->i64_out = NULL;
    v->i128_out = out;
    v->str_out = NULL;
    v->str_cap = 0u;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_out_str(IbmiRpgSqlVal *v, char *out,
                                          size_t cap)
{
    v->kind = IBMI_SQLVAL_STR;
    v->scale = 0u;
    v->is_null = 0;
    v->i64_val = 0;
    v->i128_val = 0;
    v->str_val = NULL;
    v->i64_out = NULL;
    v->i128_out = NULL;
    v->str_out = out;
    v->str_cap = cap;
    v->ind_out = NULL;
}

static inline void ibmi_rt_sqlval_set_in_ind(IbmiRpgSqlVal *v, ibmi_i128_t ind)
{
    v->is_null = (ind < 0) ? 1 : 0;
}

static inline void ibmi_rt_sqlval_set_out_ind(IbmiRpgSqlVal *v, int16_t *ind_out)
{
    v->ind_out = ind_out;
}

void ibmi_rt_sql_init(IbmiRpgSql *sql, IbmiJob *job);
void ibmi_rt_sql_free(IbmiRpgSql *sql);

/* Execute DDL/DML (INSERT, UPDATE, DELETE, CREATE TABLE, DROP TABLE, SET OPTION)
 * substituting `?` placeholders safely. Updates sql->sqlcode / sqlstate /
 * sqlerrd[2]. Returns sql->sqlcode (0 on success, < 0 on error). */
int ibmi_rt_sql_exec(IbmiRpgSql *sql, const char *sql_text,
                     const IbmiRpgSqlVal *params, size_t n_params);

/* Execute single-row SELECT ... INTO over local IbmiStore or PostgreSQL.
 * Sets sqlcode = 0 (hit), 100 (no rows), -811 (>1 row), or < 0 (error).
 * Returns sql->sqlcode. */
int ibmi_rt_sql_select_into(IbmiRpgSql *sql, const char *sql_text,
                            const IbmiRpgSqlVal *params, size_t n_params,
                            IbmiRpgSqlVal *outs, size_t n_outs);

/* Cursor lifecycle with IBM i SQLCODE semantics (0, 100, -501, -502). */
int ibmi_rt_sql_declare_cursor_ex(IbmiRpgSql *sql, const char *cursor_name,
                                  const char *sql_text, int with_hold);
int ibmi_rt_sql_declare_cursor(IbmiRpgSql *sql, const char *cursor_name,
                               const char *sql_text);
int ibmi_rt_sql_open_cursor(IbmiRpgSql *sql, const char *cursor_name,
                            const IbmiRpgSqlVal *params, size_t n_params);
int ibmi_rt_sql_fetch_cursor(IbmiRpgSql *sql, const char *cursor_name,
                             IbmiRpgSqlVal *outs, size_t n_outs);
int ibmi_rt_sql_close_cursor(IbmiRpgSql *sql, const char *cursor_name);

/* Dynamic SQL (PREPARE, EXECUTE IMMEDIATE) & GET DIAGNOSTICS. */
int ibmi_rt_sql_prepare(IbmiRpgSql *sql, const char *stmt_name,
                        const char *sql_text);
int ibmi_rt_sql_get_diag(const IbmiRpgSql *sql, const char *item_name,
                         IbmiRpgSqlVal *out);

/* =========================================================================
 * 4. Data Areas, Date/Time, String & Decimal BIFs, DSPLY, Program Calls
 * ========================================================================= */

/* Data Areas (*DTAARA) via *LIBL / curlib (supports CRTDTAARA/RSTLIB text
 * headers PACKED:/CHAR:/LGL:, native 0x190A binary, and raw text). */
int ibmi_rt_dtaara_in(IbmiJob *job, const char *lib_hint, const char *name,
                      char *out, size_t cap, char *err, size_t err_size);
int ibmi_rt_dtaara_out(IbmiJob *job, const char *lib_hint, const char *name,
                       const char *value, char *err, size_t err_size);
int ibmi_rt_dtaara_in_num(IbmiJob *job, const char *lib_hint, const char *name,
                          unsigned target_scale, int64_t *out_i64,
                          char *err, size_t err_size);
int ibmi_rt_dtaara_out_num(IbmiJob *job, const char *lib_hint, const char *name,
                           int64_t val_i64, unsigned src_scale,
                           char *err, size_t err_size);
int ibmi_rt_dtaara_in_num128(IbmiJob *job, const char *lib_hint, const char *name,
                             unsigned target_scale, ibmi_i128_t *out_i128,
                             char *err, size_t err_size);
int ibmi_rt_dtaara_out_num128(IbmiJob *job, const char *lib_hint, const char *name,
                              ibmi_i128_t val_i128, unsigned src_scale,
                              char *err, size_t err_size);

/* Date / Time / Timestamp helpers (ASCII *ISO "YYYY-MM-DD", delegating to
 * ibmi_dt for calendar math and format conversion). */
int ibmi_rt_date_now(const IbmiJob *job, char out[11]);
int ibmi_rt_job_date(const IbmiJob *job, char out[11]);
int ibmi_rt_time_now(const IbmiJob *job, char out[9]);
int ibmi_rt_timestamp_now(const IbmiJob *job, char out[27]);
int ibmi_rt_date_add_days(const char *iso_in, int64_t days, char out[11]);
int ibmi_rt_date_add_months(const char *iso_in, int64_t months, char out[11]);
int ibmi_rt_date_add_years(const char *iso_in, int64_t years, char out[11]);
int ibmi_rt_date_diff_days(const char *iso_a, const char *iso_b,
                           int64_t *days_out);
int ibmi_rt_date_convert(const char *src, const char *from_fmt,
                         const char *to_fmt, char *out, size_t cap);

/* String BIFs (stack-only, zero heap allocations). */
void ibmi_rt_trim(const char *src, char *out, size_t cap);
void ibmi_rt_triml(const char *src, char *out, size_t cap);
void ibmi_rt_trimr(const char *src, char *out, size_t cap);
void ibmi_rt_trim_chars(const char *src, const char *chars,
                        int trim_left, int trim_right,
                        char *out, size_t cap);
void ibmi_rt_subst(const char *src, int64_t start_1based, int64_t len,
                   char *out, size_t cap);
int64_t ibmi_rt_scan(const char *needle, const char *haystack,
                     int64_t start_1based);
void ibmi_rt_xlate(const char *from_chars, const char *to_chars,
                   const char *src, int64_t start_1based,
                   char *out, size_t cap);
/* String comparison in IBM i CCSID-37 (CP037 EBCDIC) sort order with trailing
 * ASCII blank trimming (' ' < 'a'..'z' < 'A'..'Z' < '0'..'9'). Stack-only. */
int ibmi_rt_str_cmp_cp037(const char *a, const char *b);

void ibmi_rt_editc(int64_t val_i64, unsigned scale, char edit_code,
                   char *out, size_t cap);
void ibmi_rt_editc128(ibmi_i128_t val_i128, unsigned scale, char edit_code,
                      char *out, size_t cap);

/* Decimal formatting, parsing, and 31/38-digit exact arithmetic/rounding. */
void ibmi_rt_fmt_dec(int64_t val_i64, unsigned scale, char *out, size_t cap);
int ibmi_rt_parse_dec(const char *src, unsigned target_scale,
                      int64_t *out_i64);
int ibmi_rt_dec_rescale(int64_t val_i64, unsigned from_scale,
                        unsigned to_scale, int half_adjust, int64_t *out_i64);
int ibmi_rt_dec_mul_div_round(int64_t a, unsigned a_scale,
                              int64_t b, unsigned b_scale,
                              int64_t divisor, unsigned div_scale,
                              unsigned out_scale, int half_adjust,
                              int64_t *out_i64);

/* 128-bit exact decimal helpers (up to 38 digits, zero signed-overflow UB). */
void ibmi_rt_fmt_dec128(ibmi_i128_t val, unsigned scale, char *out, size_t cap);
int ibmi_rt_parse_dec128_round(const char *src, unsigned target_scale,
                               int half_adjust, ibmi_i128_t *out);
int ibmi_rt_parse_dec128(const char *src, unsigned target_scale,
                         ibmi_i128_t *out);
int ibmi_rt_dec128_cmp(ibmi_i128_t a, unsigned a_scale,
                       ibmi_i128_t b, unsigned b_scale);
int ibmi_rt_dec128_rescale(ibmi_i128_t val, unsigned from_scale,
                           unsigned to_scale, int half_adjust,
                           ibmi_i128_t *out);
int ibmi_rt_dec128_add(ibmi_i128_t a, ibmi_i128_t b, ibmi_i128_t *out);
int ibmi_rt_dec128_sub(ibmi_i128_t a, ibmi_i128_t b, ibmi_i128_t *out);
int ibmi_rt_dec128_neg(ibmi_i128_t a, ibmi_i128_t *out);
int ibmi_rt_dec128_abs(ibmi_i128_t a, ibmi_i128_t *out);
int ibmi_rt_dec128_mul(ibmi_i128_t a, ibmi_i128_t b, ibmi_i128_t *out);
int ibmi_rt_dec128_mul_div_round(ibmi_i128_t a, unsigned a_scale,
                                 ibmi_i128_t b, unsigned b_scale,
                                 ibmi_i128_t divisor, unsigned div_scale,
                                 unsigned out_scale, int half_adjust,
                                 ibmi_i128_t *out);
int ibmi_rt_packed_encode128(ibmi_i128_t val, unsigned digits,
                             uint8_t *out, size_t out_len);
int ibmi_rt_packed_decode128(const uint8_t *in, size_t in_len,
                             unsigned digits, ibmi_i128_t *out);
int ibmi_rt_zoned_encode128(ibmi_i128_t val, unsigned digits, uint8_t *out);
int ibmi_rt_zoned_decode128(const uint8_t *in, unsigned digits,
                            ibmi_i128_t *out);

/* DSPLY -> job->msgq (*INFO CPF9898), dynamic EXTPGM call -> ibmi_job_call_native,
 * QCMDEXC CL command execution, and Commitment Control (COMMIT / ROLBK). */
int ibmi_rt_dsply(IbmiJob *job, const char *text);
int ibmi_rt_call_pgm(IbmiJob *job, const char *lib_hint, const char *pgm_name,
                     IbmiCallArg *args, size_t n_args,
                     char *err, size_t err_size);
int ibmi_rt_qcmdexc(IbmiJob *job, const char *cmd, size_t cmd_len,
                    char *err, size_t err_size);
int ibmi_rt_commit(IbmiJob *job, char *err, size_t err_size);
int ibmi_rt_rolbk(IbmiJob *job, char *err, size_t err_size);

/* =========================================================================
 * 5. Byte-Preserving DCL-DS Buffer Codecs & File-to-DS I/O (zero allocs)
 * ========================================================================= */

/* Byte-preserving DCL-DS raw EBCDIC/IBM i buffer codecs (stack-only, zero allocs). */
void ibmi_rt_ds_clear(uint8_t *buf, size_t len);
void ibmi_rt_ds_get_char(const uint8_t *buf, size_t buf_len,
                         size_t off, size_t flen, char *out, size_t cap);
void ibmi_rt_ds_set_char(uint8_t *buf, size_t buf_len,
                         size_t off, size_t flen, const char *src);
void ibmi_rt_ds_get_varchar(const uint8_t *buf, size_t buf_len,
                            size_t off, size_t max_len, char *out, size_t cap);
void ibmi_rt_ds_set_varchar(uint8_t *buf, size_t buf_len,
                            size_t off, size_t max_len, const char *src);
int64_t ibmi_rt_ds_get_packed(const uint8_t *buf, size_t buf_len,
                              size_t off, unsigned digits, unsigned scale,
                              unsigned target_scale);
void ibmi_rt_ds_set_packed(uint8_t *buf, size_t buf_len,
                           size_t off, unsigned digits, unsigned scale,
                           int64_t val, unsigned src_scale);
int64_t ibmi_rt_ds_get_zoned(const uint8_t *buf, size_t buf_len,
                             size_t off, unsigned digits, unsigned scale,
                             unsigned target_scale);
void ibmi_rt_ds_set_zoned(uint8_t *buf, size_t buf_len,
                          size_t off, unsigned digits, unsigned scale,
                          int64_t val, unsigned src_scale);
ibmi_i128_t ibmi_rt_ds_get_packed128(const uint8_t *buf, size_t buf_len,
                                     size_t off, unsigned digits,
                                     unsigned scale, unsigned target_scale);
void ibmi_rt_ds_set_packed128(uint8_t *buf, size_t buf_len,
                              size_t off, unsigned digits, unsigned scale,
                              ibmi_i128_t val, unsigned src_scale);
ibmi_i128_t ibmi_rt_ds_get_zoned128(const uint8_t *buf, size_t buf_len,
                                    size_t off, unsigned digits,
                                    unsigned scale, unsigned target_scale);
void ibmi_rt_ds_set_zoned128(uint8_t *buf, size_t buf_len,
                             size_t off, unsigned digits, unsigned scale,
                             ibmi_i128_t val, unsigned src_scale);
int64_t ibmi_rt_ds_get_int(const uint8_t *buf, size_t buf_len,
                           size_t off, size_t byte_len, int is_unsigned);
void ibmi_rt_ds_set_int(uint8_t *buf, size_t buf_len,
                        size_t off, size_t byte_len, int64_t val);
void ibmi_rt_ds_copy_raw(uint8_t *dst, size_t dst_len,
                         const uint8_t *src, size_t src_len);
void ibmi_rt_ds_from_str(uint8_t *dst, size_t dst_len, const char *src);
void ibmi_rt_ds_to_str(const uint8_t *src, size_t src_len,
                       char *out, size_t cap);
void ibmi_rt_file_copy_rec_to_ds(const IbmiRpgFile *f,
                                 uint8_t *ds_raw, size_t ds_len);
void ibmi_rt_file_copy_ds_to_rec(IbmiRpgFile *f,
                                 const uint8_t *ds_raw, size_t ds_len);

ibmi_i128_t ibmi_rt_lookup_str(const char *needle, const char *arr_base,
                               size_t stride, size_t max_elems, int cmp_mode,
                               ibmi_i128_t start_pos, ibmi_i128_t count);
ibmi_i128_t ibmi_rt_lookup_ds_str(const char *needle, const uint8_t *raw,
                                  size_t raw_len, size_t base_off,
                                  size_t elem_len, size_t stride,
                                  size_t max_elems, int is_varchar, int cmp_mode,
                                  ibmi_i128_t start_pos, ibmi_i128_t count);
ibmi_i128_t ibmi_rt_lookup_ds_num(ibmi_i128_t needle, const uint8_t *raw,
                                  size_t raw_len, size_t base_off,
                                  int nkind, unsigned digits, unsigned scale,
                                  size_t elem_len, size_t stride,
                                  size_t max_elems, int cmp_mode,
                                  ibmi_i128_t start_pos, ibmi_i128_t count);
ibmi_i128_t ibmi_rt_lookup_num(ibmi_i128_t needle, const ibmi_i128_t *arr,
                               size_t max_elems, int cmp_mode,
                               ibmi_i128_t start_pos, ibmi_i128_t count);

#endif /* IBMI_ILE_RT_H */
