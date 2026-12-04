/* CPU-agnostic, stateless IBM i date/time/timestamp runtime.
 *
 * Driven by static format/pair tables and enums; performs zero heap
 * allocations on every hot path.  Shared by PowerPC-AS _QRNX_DT_CVT /
 * _QRNX_DT_INC / _QRNX_TIME_DTZ shims, libibmi SQL/store, and Linux-compiled
 * RPGLE/CLLE programs.
 */
#ifndef IBMI_DT_H
#define IBMI_DT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint16_t type;
    uint16_t format;
    uint32_t length;
    uint8_t separator;
} IbmiDtFormat;

typedef enum {
    IBMI_DT_OP_COPY = 0,
    IBMI_DT_OP_NUMERIC_TO_ISO,
    IBMI_DT_OP_ISO10_TO_NUMERIC8,
    IBMI_DT_OP_ISO10_TO_DMY8,
    IBMI_DT_OP_ISO10_TO_YMD8,
    IBMI_DT_OP_ISO10_TO_YMD6,
    IBMI_DT_OP_YMD6_TO_ISO10,
    IBMI_DT_OP_YMD8_TO_ISO10,
    IBMI_DT_OP_ISO10_TO_EUR10,
    IBMI_DT_OP_EUR10_TO_ISO10,
    IBMI_DT_OP_ISO10_TO_USA10,
    IBMI_DT_OP_USA10_TO_ISO10,
    IBMI_DT_OP_UNSUPPORTED
} IbmiDtOp;

typedef enum {
    IBMI_DT_UNIT_YEARS = 0x000Du,
    IBMI_DT_UNIT_MONTHS = 0x000Eu,
    IBMI_DT_UNIT_DAYS = 0x000Fu
} IbmiDtUnit;

typedef struct {
    IbmiDtFormat in;
    IbmiDtFormat out;
    IbmiDtOp op;
    const char *name;
    const char *reason;
} IbmiDtPair;

int ibmi_dt_days_in_month(int year, int month);
int ibmi_dt_valid_date(int year, int month, int day);
int ibmi_dt_valid_iso_timestamp(const char *s);
int ibmi_dt_is_iso10(const IbmiDtFormat *fmt);

/* Proleptic Gregorian civil <-> days since 1970-01-01 (Howard Hinnant). */
int64_t ibmi_dt_days_from_civil(int y, int m, int d);
void ibmi_dt_civil_from_days(int64_t z, int *y, int *m, int *d);

/* Table lookup for a (source, destination) date/time format pair. */
const IbmiDtPair *ibmi_dt_pair_lookup(const IbmiDtFormat *in,
                                      const IbmiDtFormat *out);

/* Convert EBCDIC date bytes according to `in` -> `out` using the table.
 * Writes `out->length` bytes into `dst` (must be >= 32 bytes or >= out->length).
 * Returns 0 on success, -1 on error (reason written to err). */
int ibmi_dt_convert(const IbmiDtFormat *in, const uint8_t *src,
                    const IbmiDtFormat *out, uint8_t *dst,
                    char *err, size_t err_size);

/* Add a signed duration (`IBMI_DT_UNIT_DAYS`/`MONTHS`/`YEARS`) to a 10-byte
 * EBCDIC *ISO date (`src`) and format the resulting 10-byte EBCDIC *ISO date
 * into `dst`.  Returns 0 on success, -1 on range or parse error. */
int ibmi_dt_add_iso10(const uint8_t src[10], IbmiDtUnit unit, int64_t amount,
                      uint8_t dst[10], char *err, size_t err_size);

/* Extract a calendar component (`IBMI_DT_UNIT_YEARS`/`MONTHS`/`DAYS`) from a
 * 10-byte EBCDIC *ISO date (`src`).  Returns 0 on success, -1 on parse error. */
int ibmi_dt_extract_iso10(const uint8_t src[10], IbmiDtUnit unit,
                          int64_t *value_out, char *err, size_t err_size);

/* Compute signed difference `a - b` between two 10-byte EBCDIC *ISO dates in
 * `IBMI_DT_UNIT_DAYS`/`MONTHS`/`YEARS` (IBM i SUBDUR / %DIFF semantics,
 * truncated toward zero).  Returns 0 on success, -1 on parse error. */
int ibmi_dt_diff_iso10(const uint8_t a[10], const uint8_t b[10],
                       IbmiDtUnit unit, int64_t *diff_out,
                       char *err, size_t err_size);

/* Format a 26-byte ASCII ISO timestamp ("YYYY-MM-DD-HH.MM.SS.mmmmmm") into
 * EBCDIC according to _QRNX_TIME_DTZ (out_len, fmt_code).
 * Returns 0 on success, -1 on unsupported format or encoding failure. */
int ibmi_dt_format_dtz_from_iso_ts(const char iso_ts[27], uint32_t out_len,
                                   uint8_t fmt_code, uint8_t *out_buf,
                                   size_t out_cap, char *err, size_t err_size);

/* Format individual EBCDIC date representations directly. */
void ibmi_dt_format_iso10(int year, int month, int day, uint8_t out[10]);
void ibmi_dt_format_eur10(int year, int month, int day, uint8_t sep,
                          uint8_t out[10]);
void ibmi_dt_format_usa10(int year, int month, int day, uint8_t sep,
                          uint8_t out[10]);

#endif /* IBMI_DT_H */
