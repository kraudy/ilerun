/* CPU-agnostic, stateless IBM i SQL runtime: lexer, SQLCA builder, field
 * codecs, and standalone direct SQL DDL/DML script runner over IbmiStore.
 *
 * ZERO dependency on PowerPC-AS emulator internals or headers.
 * All state is stack/call-scoped (zero global mutable state).
 */
#ifndef IBMI_SQL_H
#define IBMI_SQL_H

#include <stddef.h>
#include <stdint.h>

#include "ibmi_store.h"
#include "ibmi_store_ops.h"

/* ---- SQL Lexer ---- */

typedef enum {
    IBMI_SQL_TOK_EOF = 0,
    IBMI_SQL_TOK_IDENT,      /* uppercased identifier (unquoted or "quoted") */
    IBMI_SQL_TOK_STRING,     /* single-quoted string literal ('' unescaped) */
    IBMI_SQL_TOK_NUMBER,     /* numeric literal (value + decimal scale) */
    IBMI_SQL_TOK_LPAREN,     /* ( */
    IBMI_SQL_TOK_RPAREN,     /* ) */
    IBMI_SQL_TOK_COMMA,      /* , */
    IBMI_SQL_TOK_SEMI,       /* ; */
    IBMI_SQL_TOK_DOT,        /* . */
    IBMI_SQL_TOK_SLASH,      /* / */
    IBMI_SQL_TOK_STAR,       /* * */
    IBMI_SQL_TOK_PLUS,       /* + */
    IBMI_SQL_TOK_MINUS,      /* - */
    IBMI_SQL_TOK_EQ,         /* = */
    IBMI_SQL_TOK_NE,         /* <> or != */
    IBMI_SQL_TOK_LT,         /* < */
    IBMI_SQL_TOK_LE,         /* <= */
    IBMI_SQL_TOK_GT,         /* > */
    IBMI_SQL_TOK_GE,         /* >= */
    IBMI_SQL_TOK_CONCAT,     /* || */
    IBMI_SQL_TOK_QMARK,      /* ? */
    IBMI_SQL_TOK_COLON,      /* : */
    IBMI_SQL_TOK_ERROR
} IbmiSqlTokKind;

typedef struct {
    IbmiSqlTokKind kind;
    char text[256];
    int64_t num_val;
    unsigned num_scale;
    const char *start;
    size_t raw_len;
} IbmiSqlTok;

typedef enum {
    IBMI_SQL_CMP_EQ = 1,
    IBMI_SQL_CMP_NE,
    IBMI_SQL_CMP_LT,
    IBMI_SQL_CMP_LE,
    IBMI_SQL_CMP_GT,
    IBMI_SQL_CMP_GE,
    IBMI_SQL_CMP_LIKE
} IbmiSqlCmpOp;

/* Advance *cursor past whitespace and comments (-- ... and block comments)
 * and decode the next SQL token into *tok_out (if non-NULL). */
IbmiSqlTokKind ibmi_sql_lex_next(const char **cursor, IbmiSqlTok *tok_out);

/* Lightweight cursor helpers shared by standalone SQL and QSQROUTE. */
void ibmi_sql_skip_ws(const char **p);
int ibmi_sql_is_ident_char(char c);
int ibmi_sql_read_ident(const char **p, char *out, size_t out_cap);
int ibmi_sql_peek_kw(const char *p, const char *kw);
int ibmi_sql_expect_kw(const char **p, const char *kw);
int ibmi_sql_read_string_lit(const char **p, char *out, size_t out_cap);
int ibmi_sql_read_decimal_lit(const char **p, int64_t *val_out,
                              unsigned *scale_out);
int ibmi_sql_read_cmp_op(const char **p, IbmiSqlCmpOp *op_out);
int ibmi_sql_eval_cmp_int(int cmp, IbmiSqlCmpOp op);
int ibmi_sql_like_match(const char *str, const char *pat,
                        int case_insensitive);

/* ---- SQLCA Builder ---- */

/* Build a standard 136-byte IBM i EBCDIC SQLCA block. */
void ibmi_sql_build_sqlca(uint8_t out[136], int32_t sqlcode,
                          const uint8_t errp[8], uint32_t errd1,
                          uint32_t errd2, uint32_t errd3,
                          const uint8_t sqlstate[5]);

/* ---- CP037 / Packed / Zoned / Varchar / Binary Field Codecs ---- */

int ibmi_sql_ascii_to_cp037(const char *src, size_t len, uint8_t *dst,
                            size_t width);
int ibmi_sql_cp037_to_ascii_trimmed(const uint8_t *src, size_t len,
                                    char *out, size_t cap);
int ibmi_sql_encode_zoned(int64_t value, unsigned digits, uint8_t *out);
int ibmi_sql_decode_zoned(const uint8_t *in, unsigned digits, int64_t *out);
int ibmi_sql_check_digits_fit(int64_t value, unsigned digits);
int ibmi_sql_rescale_int64(int64_t val, unsigned from_scale,
                           unsigned to_scale, int64_t *out);
int ibmi_sql_encode_bin(int64_t value, uint8_t *out, uint32_t length);
int ibmi_sql_decode_bin(const uint8_t *in, uint32_t length, int64_t *out);
int ibmi_sql_encode_varchar(const char *src, size_t len, uint8_t *out,
                            uint32_t field_length);
int ibmi_sql_decode_varchar(const uint8_t *in, uint32_t field_length,
                            char *out, size_t out_cap);

int ibmi_sql_encode_store_field_num(int64_t value, uint8_t *rec,
                                    uint32_t rec_len,
                                    const IbmiStoreField *fld);
int ibmi_sql_decode_store_field_num(const uint8_t *rec, uint32_t rec_len,
                                    const IbmiStoreField *fld, int64_t *out);
int ibmi_sql_encode_store_field_str(const char *src, size_t len,
                                    uint8_t *rec, uint32_t rec_len,
                                    const IbmiStoreField *fld);
int ibmi_sql_decode_store_field_str(const uint8_t *rec, uint32_t rec_len,
                                    const IbmiStoreField *fld,
                                    char *out, size_t out_cap);

/* ---- Standalone Direct SQL DDL/DML Runner ---- */

/* Execute a semicolon-separated SQL script (CREATE TABLE, INSERT INTO,
 * UPDATE, DELETE FROM) directly against a local library directory (`lib_dir`)
 * backed by atomic IbmiStore bundles.
 *
 * Returns 0 on success (writing executed statement count to *stmts_run_out
 * when non-NULL), or -1 on parse/validation/storage error with reason in err. */
int ibmi_sql_exec_script(const char *lib_dir, const char *sql_text,
                         size_t *stmts_run_out, char *err, size_t err_size);

/* Extended local script executor that routes QTEMP-qualified table statements
 * (`QTEMP/TBL` or `QTEMP.TBL`) to `qtemp_dir` when non-NULL/non-empty. */
int ibmi_sql_exec_script_ex(const char *lib_dir, const char *qtemp_dir,
                            const char *sql_text, size_t *stmts_run_out,
                            char *err, size_t err_size);

/* Execute a semicolon-separated SQL script (CREATE TABLE, INSERT INTO,
 * UPDATE, DELETE FROM) directly against PostgreSQL via IbmiPgClient in the
 * named schema (defaults to "public" when schema is NULL or empty).
 *
 * Returns 0 on success (writing executed statement count to *stmts_run_out
 * when non-NULL), or -1 on parse/validation/PG error with reason in err. */
int ibmi_sql_exec_script_pg(IbmiPgClient *pg, const char *schema,
                            const char *sql_text, size_t *stmts_run_out,
                            char *err, size_t err_size);

/* Extended PostgreSQL script executor that routes QTEMP-qualified table
 * statements (`QTEMP/TBL` or `QTEMP.TBL`) to the per-job `qtemp_schema`
 * (and rejects system schemas pg_* / information_schema fail-closed). */
int ibmi_sql_exec_script_pg_ex(IbmiPgClient *pg, const char *schema,
                               const char *qtemp_schema,
                               const char *sql_text, size_t *stmts_run_out,
                               char *err, size_t err_size);

#endif /* IBMI_SQL_H */
