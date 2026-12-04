/* CPU-agnostic, stateless IBM i Spooled Files (*SPLF), DDS PRTF parser,
 * and Pure-C11 PDF-1.4 generator (CVTSPLPDF).
 *
 * Strictly CPU-agnostic (zero PowerPC-AS headers/symbols), stateless (zero
 * hidden process-global mutable state), and zero floating-point arithmetic.
 */
#ifndef IBMI_SPLF_H
#define IBMI_SPLF_H

#include "ibmi_store_ops.h"

#include <stddef.h>
#include <stdint.h>

#define IBMI_SPLF_MAX_NAME        32
#define IBMI_SPLF_MAX_USER        16
#define IBMI_SPLF_MAX_LINE        256
#define IBMI_SPLF_MAX_PRTF_FMTS   32
#define IBMI_SPLF_MAX_PRTF_FIELDS 64
#define IBMI_SPLF_MAX_ID          64

typedef struct {
    char     name[IBMI_SPLF_MAX_NAME];
    int      is_const;
    char     text[128];
    uint16_t row;
    uint16_t col;
    uint16_t width;
    uint16_t decimals;
    char     data_type; /* 'A', 'S', 'P', 'B' */
    char     edtcde;    /* 0 or '1','2','3','4','J','Z', etc. */
    uint16_t spaceb;
    uint16_t spacea;
    uint16_t skipb;
    uint16_t skipa;
    char     ref_file[IBMI_SPLF_MAX_NAME];
    char     ref_field[IBMI_SPLF_MAX_NAME];
} IbmiPrtfField;

typedef struct {
    char          name[IBMI_SPLF_MAX_NAME];
    uint16_t      spaceb;
    uint16_t      spacea;
    uint16_t      skipb;
    uint16_t      skipa;
    size_t        field_count;
    IbmiPrtfField fields[IBMI_SPLF_MAX_PRTF_FIELDS];
} IbmiPrtfFormat;

typedef struct {
    char           name[IBMI_SPLF_MAX_NAME];
    char           ref_file[IBMI_SPLF_MAX_NAME];
    uint16_t       page_lines;    /* default 66 */
    uint16_t       page_cols;     /* default 132 */
    uint16_t       overflow_line; /* default 60 */
    size_t         fmt_count;
    IbmiPrtfFormat fmts[IBMI_SPLF_MAX_PRTF_FMTS];
} IbmiPrtfDef;

typedef struct {
    char     id[IBMI_SPLF_MAX_ID];         /* e.g. "000001" */
    uint32_t splnbr;
    char     file_name[IBMI_SPLF_MAX_NAME]; /* e.g. "QSYSPRT" */
    char     user[IBMI_SPLF_MAX_USER];
    char     job_name[IBMI_SPLF_MAX_NAME];
    char     user_data[IBMI_SPLF_MAX_USER];
    char     status[16];                   /* "RDY" / "OPN" */
    uint32_t pages;
    uint32_t lines;
    uint16_t page_lines;
    uint16_t page_cols;
    char     created_at[32];
    char     text_path[512];
} IbmiSplfMeta;

typedef struct {
    char          spool_dir[512];
    IbmiPgClient *pg;
    char          pg_schema[64];
    IbmiSplfMeta  meta;
    char         *buf;
    size_t        len;
    size_t        cap;
    uint32_t      cur_line;
    uint32_t      cur_page;
    int           overflow;
    int           is_open;
    IbmiPrtfDef   prtf;
    int           has_prtf;
} IbmiSplfWriter;

/* ---- DDS PRTF Parser & Formatter ---- */

/* Parse IBM i PRTF DDS source (fixed-column or compact A-spec) into *out.
 * Supports R <fmt>, SPACEB(n), SPACEA(n), SKIPB(n), SKIPA(n), EDTCDE(x),
 * PAGSIZE(l [w]), OVRFLW(n), line/col positioning, field lengths/decimals,
 * single-quoted constants, and '*' comments. Fails closed on invalid syntax.
 * Returns 0 on success, -1 on error. */
int ibmi_prtf_parse_dds(const char *dds_text, const char *name,
                        IbmiPrtfDef *out, char *err, size_t err_size);

/* Format a PRTF record format into 1..N '\n'-separated lines in out_buf
 * with exact column positioning and IBM i edit codes (1/2/3/4/J/Z, etc.).
 * Returns 0 on success, -1 on invalid arguments or insufficient out_cap. */
int ibmi_prtf_format_line(const IbmiPrtfFormat *fmt,
                          const char *const *field_names,
                          const char *const *field_vals,
                          size_t n_fields,
                          char *out_buf, size_t out_cap);

/* ---- Spooled File (*SPLF) Streaming Writer ---- */

/* Zero-initialize a caller-owned writer. Safe to call with NULL. */
void ibmi_splf_writer_init(IbmiSplfWriter *w);

/* Open a new spooled file for streaming writes.
 * At least one of spool_dir (non-empty) or pg (non-NULL) must be provided.
 * Returns 0 on success, -1 on error. */
int ibmi_splf_open(IbmiSplfWriter *w, const char *spool_dir,
                   IbmiPgClient *pg, const char *pg_schema,
                   const char *file_name, const char *user,
                   const char *job_name, const IbmiPrtfDef *prtf_opt,
                   char *err, size_t err_size);

/* Append one printed line with carriage control (spaceb/spacea/skipb/skipa).
 * Tracks line/page counters, emits '\f' on page breaks/skipb wrap, and sets
 * w->overflow = 1 (and *overflow_out if non-NULL) when cur_line >= overflow_line.
 * Returns 0 on success, -1 on error. */
int ibmi_splf_write_line(IbmiSplfWriter *w, const char *line,
                         uint16_t spaceb, uint16_t spacea,
                         uint16_t skipb, uint16_t skipa,
                         int *overflow_out);

/* Format and write a named PRTF record format to an open writer.
 * Returns 0 on success, -1 on error. */
int ibmi_splf_write_prtf(IbmiSplfWriter *w, const char *fmt_name,
                         const char *const *field_names,
                         const char *const *field_vals,
                         size_t n_fields, int *overflow_out,
                         char *err, size_t err_size);

/* Finalize and atomically persist the spooled file to spool_dir (temp+rename
 * for splf_<id>.txt and splf_<id>.json) and/or PostgreSQL (<schema>._ibmi_splf).
 * Populates *meta_out if non-NULL. Returns 0 on success, -1 on error. */
int ibmi_splf_close(IbmiSplfWriter *w, IbmiSplfMeta *meta_out,
                    char *err, size_t err_size);

/* Release writer buffer memory. Safe on NULL, zero-init, or closed writer. */
void ibmi_splf_writer_free(IbmiSplfWriter *w);

/* ---- Spooled File (*SPLF) Inspection & Management ---- */

/* List spooled files sorted by splnbr ascending. Caller free()s *out_items.
 * user_filter NULL/empty/"*ALL" returns all users.
 * Returns 0 on success, -1 on error. */
int ibmi_splf_list(const char *spool_dir, IbmiPgClient *pg,
                   const char *pg_schema, const char *user_filter,
                   IbmiSplfMeta **out_items, size_t *out_count,
                   char *err, size_t err_size);

/* Read spooled file metadata and content.
 * splnbr == 0 or -1 selects *LAST (highest splnbr matching id_or_file) or
 * exact id match. Caller free()s *content_out (if non-NULL).
 * Returns 0 on success, -1 on not found or error. */
int ibmi_splf_read(const char *spool_dir, IbmiPgClient *pg,
                   const char *pg_schema, const char *id_or_file,
                   int splnbr, IbmiSplfMeta *meta_out,
                   char **content_out, size_t *content_len_out,
                   char *err, size_t err_size);

/* Delete a spooled file from spool_dir and/or PostgreSQL.
 * Returns 0 on success, -1 on not found or error. */
int ibmi_splf_delete(const char *spool_dir, IbmiPgClient *pg,
                     const char *pg_schema, const char *id_or_file,
                     int splnbr, char *err, size_t err_size);

/* Pure unit-testable DDL builder for "<schema>"."_ibmi_splf".
 * Returns 0 on success, -1 on invalid schema or insufficient sql_cap. */
int ibmi_splf_build_pg_ddl_sql(const char *schema, char *sql_out,
                               size_t sql_cap);

/* ---- Pure-C11 PDF-1.4 Generator (CVTSPLPDF) ---- */

/* Convert spooled text to a valid PDF-1.4 byte buffer using Type1 Courier.
 * Landscape (792x612 pt) when page_cols > 80, else Portrait (612x792 pt).
 * Caller free()s *pdf_out. Returns 0 on success, -1 on error. */
int ibmi_splf_to_pdf_buf(const char *title, const char *text, size_t text_len,
                         uint16_t page_lines, uint16_t page_cols,
                         uint8_t **pdf_out, size_t *pdf_len_out,
                         char *err, size_t err_size);

/* Read a spooled file and convert it atomically to a PDF-1.4 file at pdf_path.
 * Returns 0 on success, -1 on error. */
int ibmi_splf_to_pdf_file(const char *spool_dir, IbmiPgClient *pg,
                          const char *pg_schema, const char *id_or_file,
                          int splnbr, const char *pdf_path,
                          char *err, size_t err_size);

#endif /* IBMI_SPLF_H */
