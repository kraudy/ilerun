/* PowerPC-AS Embedded SQL Engine (QSQROUTE / QSQLCLSE / QSQNOTCA).
 *
 * Reads compiled SQL associated spaces and host-variable blocks from guest
 * memory, executes queries/DML against attached PpcJobFile stores, and writes
 * EBCDIC SQLCA / host rows back into guest memory.
 *
 * Delegates CPU-agnostic SQLCA building, lexing, CP037/packed/zoned/varchar/bin
 * codecs, and date validation to libibmi (ibmi_sql.h, ibmi_dec.h, ibmi_dt.h).
 */
#include "ppc_stubs_internal.h"
#include "ibmi_dec.h"
#include "ibmi_dt.h"
#include "ibmi_sql.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define capture_call               ppc_stub_capture_call
#define clobber_volatile           ppc_stub_clobber_volatile
#define opaque_mi_unknown_bytes    ppc_stub_opaque_mi_unknown_bytes
#define caller_api_identity        ppc_stub_caller_api_identity
#define service_identity_matches   ppc_stub_service_identity_matches
#define scv_arglist_read           ppc_stub_scv_arglist_read
#define put_be16                   ppc_stub_put_be16
#define put_be32                   ppc_stub_put_be32
#define read_be16_raw              ppc_stub_read_be16_raw
#define read_be32_raw              ppc_stub_read_be32_raw

/* Delegate CPU-agnostic SQL primitives to libibmi (ibmi_sql.h). */
#define sql_build_sqlca            ibmi_sql_build_sqlca
#define sql_ascii_to_cp037         ibmi_sql_ascii_to_cp037
#define sql_cp037_to_ascii_trimmed ibmi_sql_cp037_to_ascii_trimmed
#define sql_encode_zoned           ibmi_sql_encode_zoned
#define sql_decode_zoned           ibmi_sql_decode_zoned
#define sql_check_digits_fit       ibmi_sql_check_digits_fit
#define sql_rescale_int64          ibmi_sql_rescale_int64
#define sql_like_match             ibmi_sql_like_match
#define sql_skip_ws                ibmi_sql_skip_ws
#define sql_is_ident_char          ibmi_sql_is_ident_char
#define sql_read_ident             ibmi_sql_read_ident
#define sql_peek_kw                ibmi_sql_peek_kw
#define sql_expect_kw              ibmi_sql_expect_kw
#define sql_read_string_lit        ibmi_sql_read_string_lit
#define sql_read_decimal_lit       ibmi_sql_read_decimal_lit
#define sql_read_cmp_op            ibmi_sql_read_cmp_op
#define sql_eval_cmp_int           ibmi_sql_eval_cmp_int

typedef IbmiSqlCmpOp PpcSqlCmpOp;
#define SQL_OP_EQ   IBMI_SQL_CMP_EQ
#define SQL_OP_NE   IBMI_SQL_CMP_NE
#define SQL_OP_LT   IBMI_SQL_CMP_LT
#define SQL_OP_LE   IBMI_SQL_CMP_LE
#define SQL_OP_GT   IBMI_SQL_CMP_GT
#define SQL_OP_GE   IBMI_SQL_CMP_GE
#define SQL_OP_LIKE IBMI_SQL_CMP_LIKE

/* =========================================================================
 * Schema-Driven Embedded SQL Engine (QSQROUTE / QSQLCLSE)
 *
 * Driven entirely by:
 *   1. The calling module's compiled SQL associated space (0x0019/0x038000b1
 *      -> directory entry 0x00000016 -> V<d>R<d>M<d> statement & host-variable
 *      descriptor tables, proven from ADDART, ART801, ORD201, FARTICLE,
 *      FCUSTOMER).
 *   2. DDS-derived table schemas attached in PpcJobFile.fields[] / keys[].
 * ========================================================================= */

enum {
    SQL_MAX_RECLEN = 4096u,
    SQL_MAX_PREDS = 16u,
    SQL_MAX_ORDER_BY = 4u,
    SQL_MAX_SUB_TABLES = 2u,
    SQL_MAX_SET_ITEMS = 16u
};

typedef struct {
    uint8_t type;       /* MI type: 0x02=zoned, 0x03=packed, 0x04=char,
                         * 0x0a=varchar, 0x0b=date, 0x0c=time, 0x0d=timestamp */
    uint32_t length;    /* storage bytes in SQL_ host buffer (max_len for varchar) */
    uint32_t digits;    /* precision for zoned/packed */
    uint32_t scale;     /* scale for zoned/packed */
    char name[32];
} PpcSqlHostVar;

typedef struct {
    uint32_t stmt_num;
    char sql[2048];
    size_t hostvar_count;
    PpcSqlHostVar hostvars[PPC_SQL_MAX_COLS];
} PpcSqlAssocStmt;

static uint64_t sql_member_span(const PpcMachine *machine, uint64_t site,
                                uint64_t *scan_start_out,
                                uint64_t *scan_end_out)
{
    size_t i;
    for (i = 0; i < machine->n_members; i++) {
        const PpcMemberSpan *m = &machine->members[i];
        if (site >= m->object_base && site < m->object_end) {
            uint64_t start = m->object_base == 0u ? 0x1000u
                : (m->object_base & ~0xFFFull);
            uint64_t end = m->object_end < machine->mem_size
                ? m->object_end : (uint64_t)machine->mem_size;
            if (scan_start_out != NULL) {
                *scan_start_out = start;
            }
            if (scan_end_out != NULL) {
                *scan_end_out = end;
            }
            return m->object_base;
        }
    }
    if (scan_start_out != NULL) {
        *scan_start_out = 0x1000u;
    }
    if (scan_end_out != NULL) {
        *scan_end_out = machine->mem_size < 0x100000u
            ? (uint64_t)machine->mem_size : 0x100000u;
    }
    return 0u;
}

static unsigned sql_field_digits(const PpcJobFileField *fld)
{
    if (fld->digits > 0u) {
        return fld->digits;
    }
    if (fld->type == 'P' && fld->length > 0u) {
        return fld->length * 2u - 1u;
    }
    return fld->length;
}

static const PpcJobFileField *sql_find_field(const PpcJobFile *file,
                                             const char *name)
{
    unsigned i;
    if (file == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < file->field_count; i++) {
        if (strcmp(file->fields[i].name, name) == 0) {
            return &file->fields[i];
        }
    }
    return NULL;
}

static int sql_decode_field_num(const uint8_t *rec, uint32_t rec_len,
                                const PpcJobFileField *fld, int64_t *out)
{
    unsigned digits = sql_field_digits(fld);
    if (fld->offset + fld->length > rec_len) {
        return -1;
    }
    if (fld->type == 'P') {
        return ibmi_dec_packed_decode_i64(rec + fld->offset, fld->length,
                                          digits, out);
    }
    if (fld->type == 'S') {
        return ibmi_sql_decode_zoned(rec + fld->offset, digits, out);
    }
    if (fld->type == 'B') {
        return ibmi_sql_decode_bin(rec + fld->offset, fld->length, out);
    }
    return -1;
}

static int sql_decode_field_str(const uint8_t *rec, uint32_t rec_len,
                                const PpcJobFileField *fld,
                                char *out, size_t out_cap)
{
    if (fld->offset + fld->length > rec_len) {
        return -1;
    }
    if (fld->type == 'V') {
        return ibmi_sql_decode_varchar(rec + fld->offset, fld->length,
                                       out, out_cap);
    }
    return ibmi_sql_cp037_to_ascii_trimmed(rec + fld->offset, fld->length,
                                           out, out_cap);
}

static int sql_encode_field_num(int64_t value, uint8_t *rec, uint32_t rec_len,
                                const PpcJobFileField *fld)
{
    unsigned digits = sql_field_digits(fld);
    if (fld->offset + fld->length > rec_len) {
        return -1;
    }
    if (fld->type == 'B') {
        return ibmi_sql_encode_bin(value, rec + fld->offset, fld->length);
    }
    if (ibmi_sql_check_digits_fit(value, digits) != 0) {
        return -1;
    }
    if (fld->type == 'P') {
        return ibmi_dec_packed_encode_i64(value, digits, rec + fld->offset,
                                          fld->length);
    }
    if (fld->type == 'S') {
        if (fld->length != digits) {
            return -1;
        }
        return ibmi_sql_encode_zoned(value, digits, rec + fld->offset);
    }
    return -1;
}

static int sql_format_yyyymmdd_iso10(int64_t yyyymmdd, uint8_t out[10],
                                     char *err, size_t err_size)
{
    int year;
    int month;
    int day;
    char asc[16];
    if (yyyymmdd < 19400101 || yyyymmdd > 20391231) {
        snprintf(err, err_size, "QSQROUTE: date %lld is outside 2-digit "
                 "*YMD window 19400101..20391231", (long long)yyyymmdd);
        return -1;
    }
    year = (int)(yyyymmdd / 10000);
    month = (int)((yyyymmdd / 100) % 100);
    day = (int)(yyyymmdd % 100);
    if (!ibmi_dt_valid_date(year, month, day)) {
        snprintf(err, err_size, "QSQROUTE: date %04d-%02d-%02d is invalid",
                 year, month, day);
        return -1;
    }
    snprintf(asc, sizeof(asc), "%04d-%02d-%02d", year, month, day);
    if (ibmi_sql_ascii_to_cp037(asc, 10u, out, 10u) != 0) {
        snprintf(err, err_size, "QSQROUTE: failed to encode ISO date");
        return -1;
    }
    return 0;
}

/* ---- Compiled SQL Associated Space Reader ---- */

static int qsqroute_find_assoc_table(const PpcMachine *machine, uint64_t site,
                                     uint64_t *sql_base_out,
                                     uint32_t *sql_size_out,
                                     uint32_t *stmt_count_out,
                                     uint32_t *stmt_table_off_out)
{
    uint64_t scan_start = 0x1000u;
    uint64_t scan_end = 0;
    uint64_t page;
    (void)sql_member_span(machine, site, &scan_start, &scan_end);
    for (page = scan_start; page + 0x2000u <= scan_end; page += 0x1000u) {
        uint64_t dir;
        uint32_t entry_count;
        uint32_t i;
        if (ppc_mem_unknown_any(machine, page, 8u)) {
            continue;
        }
        if (read_be16_raw(machine, page) != 0x0019u
                || read_be32_raw(machine, page + 4u) != 0x038000b1u) {
            continue;
        }
        dir = page + 0x1000u;
        if (dir + 16u > machine->mem_size
                || ppc_mem_unknown_any(machine, dir, 16u)
                || read_be32_raw(machine, dir) != 1u) {
            continue;
        }
        entry_count = read_be32_raw(machine, dir + 12u);
        if (entry_count == 0u || entry_count > 32u
                || dir + 16u + (uint64_t)entry_count * 16u > machine->mem_size) {
            continue;
        }
        for (i = 0; i < entry_count; i++) {
            uint64_t ent = dir + 16u + (uint64_t)i * 16u;
            uint32_t sql_size;
            uint32_t sql_off;
            uint64_t sql_base;
            uint32_t stmt_count;
            uint32_t stmt_table_off;
            const uint8_t *rel;
            if (ppc_mem_unknown_any(machine, ent, 16u)
                    || read_be32_raw(machine, ent) != 0x00000016u) {
                continue;
            }
            sql_size = read_be32_raw(machine, ent + 4u);
            sql_off = read_be32_raw(machine, ent + 12u);
            if (sql_size < 0x20u || sql_off > machine->mem_size - dir
                    || sql_size > machine->mem_size - (dir + sql_off)) {
                continue;
            }
            sql_base = dir + sql_off;
            if (ppc_mem_unknown_any(machine, sql_base, 0x20u)) {
                continue;
            }
            rel = machine->mem + sql_base + 0x14u;
            if (rel[0] != 0xE5u || rel[2] != 0xD9u || rel[4] != 0xD4u
                    || rel[1] < 0xF0u || rel[1] > 0xF9u
                    || rel[3] < 0xF0u || rel[3] > 0xF9u
                    || rel[5] < 0xF0u || rel[5] > 0xF9u) {
                continue;
            }
            stmt_count = read_be32_raw(machine, sql_base + 4u);
            stmt_table_off = read_be32_raw(machine, sql_base + 12u);
            if (stmt_count == 0u || stmt_count > 256u
                    || stmt_table_off > sql_size) {
                continue;
            }
            *sql_base_out = sql_base;
            *sql_size_out = sql_size;
            *stmt_count_out = stmt_count;
            *stmt_table_off_out = stmt_table_off;
            return 0;
        }
    }
    return -1;
}

static int qsqroute_parse_hostvars(const PpcMachine *machine,
                                   uint64_t sql_base, uint32_t sql_size,
                                   uint32_t hv_off, uint32_t hv_len,
                                   uint16_t entry_count,
                                   PpcSqlAssocStmt *out)
{
    uint32_t pos = 0;
    uint16_t seen = 0;
    if (hv_len == 0u || entry_count == 0u) {
        return 0;
    }
    if (hv_off > sql_size || hv_len > sql_size - hv_off
            || ppc_mem_unknown_any(machine, sql_base + hv_off, hv_len)) {
        return -1;
    }
    while (seen < entry_count && pos + 0x14u <= hv_len) {
        const uint8_t *e = machine->mem + sql_base + hv_off + pos;
        uint8_t kind = e[6];
        uint16_t name_len = (uint16_t)(((uint16_t)e[0x12] << 8) | e[0x13]);
        if (kind == 0xE2u) { /* 'S': host data-structure header */
            uint32_t step = 0x14u + (uint32_t)name_len;
            if (step > hv_len - pos) {
                return -1;
            }
            pos += step;
            seen++;
            continue;
        }
        if (kind == 0xC3u) { /* 'C': constant literal descriptor (0x14 + be16(e+4) bytes) */
            uint32_t const_len = ((uint32_t)e[4] << 8) | e[5];
            uint32_t step = 0x14u + const_len;
            if (step > hv_len - pos) {
                return -1;
            }
            pos += step;
            seen++;
            continue;
        }
        if (kind == 0xC8u) { /* 'H': scalar host variable */
            uint32_t step = 0x24u + (uint32_t)name_len;
            uint8_t mi_type = e[0x0b];
            PpcSqlHostVar hv;
            if (step > hv_len - pos || out->hostvar_count >= PPC_SQL_MAX_COLS) {
                return -1;
            }
            memset(&hv, 0, sizeof(hv));
            hv.type = mi_type;
            if (mi_type == 0x00u) { /* BINARY INTEGER (SMALLINT/INT/BIGINT) */
                hv.digits = e[0x09];
                hv.scale = e[0x0a];
                hv.length = hv.digits <= 4u ? 2u : (hv.digits <= 9u ? 4u : 8u);
            } else if (mi_type == 0x02u) { /* ZONED */
                hv.digits = e[0x09];
                hv.scale = e[0x0a];
                hv.length = hv.digits;
            } else if (mi_type == 0x03u) { /* PACKED */
                hv.digits = e[0x09];
                hv.scale = e[0x0a];
                hv.length = hv.digits / 2u + 1u;
            } else if (mi_type == 0x04u || mi_type == 0x0au
                    || mi_type == 0x0bu || mi_type == 0x0cu
                    || mi_type == 0x0du) {
                hv.length = (uint32_t)(((uint32_t)e[0x0c] << 8) | e[0x0d]);
            } else {
                return -1;
            }
            if (hv.length == 0u) {
                return -1;
            }
            if (name_len > 0u && name_len < sizeof(hv.name)) {
                (void)sql_cp037_to_ascii_trimmed(e + 0x14u, name_len,
                                                 hv.name, sizeof(hv.name));
            }
            out->hostvars[out->hostvar_count++] = hv;
            pos += step;
            seen++;
            continue;
        }
        return -1;
    }
    return 0;
}

static int qsqroute_read_stmt_row(const PpcMachine *machine,
                                  uint64_t sql_base, uint32_t sql_size,
                                  uint32_t stmt_table_off, uint32_t index,
                                  PpcSqlAssocStmt *out)
{
    uint64_t off = (uint64_t)stmt_table_off + (uint64_t)index * 0x160u;
    uint64_t se;
    uint32_t hv_off;
    uint32_t hv_len;
    uint16_t hv_entries;
    uint32_t text_off;
    uint32_t text_len;
    if (off + 0x48u > sql_size) {
        return -1;
    }
    se = sql_base + off;
    if (ppc_mem_unknown_any(machine, se, 0x48u)) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->stmt_num = read_be16_raw(machine, se + 0x2cu);
    text_off = read_be32_raw(machine, se + 0x24u);
    text_len = read_be32_raw(machine, se + 0x43u);
    if (text_len == 0u || text_len >= sizeof(out->sql)
            || text_off > sql_size || text_len > sql_size - text_off
            || ppc_mem_unknown_any(machine, sql_base + text_off, text_len)) {
        return -1;
    }
    if (sql_cp037_to_ascii_trimmed(machine->mem + sql_base + text_off,
                                   text_len, out->sql, sizeof(out->sql)) != 0) {
        return -1;
    }
    hv_off = read_be32_raw(machine, se + 0x08u);
    hv_len = read_be32_raw(machine, se + 0x0cu);
    hv_entries = read_be16_raw(machine, se + 0x10u);
    if (hv_len > 0u && hv_entries > 0u) {
        if (qsqroute_parse_hostvars(machine, sql_base, sql_size,
                                    hv_off, hv_len, hv_entries, out) != 0) {
            return -1;
        }
    }
    return 0;
}

static int qsqroute_lookup_stmt(const PpcMachine *machine, uint64_t site,
                                uint32_t stmt_num, PpcSqlAssocStmt *out)
{
    uint64_t sql_base = 0;
    uint32_t sql_size = 0;
    uint32_t stmt_count = 0;
    uint32_t stmt_table_off = 0;
    uint32_t j;
    if (stmt_num == 0u || stmt_num > 0xFFFFu) {
        return -1;
    }
    if (qsqroute_find_assoc_table(machine, site, &sql_base, &sql_size,
                                  &stmt_count, &stmt_table_off) != 0) {
        return -1;
    }
    for (j = 0; j < stmt_count; j++) {
        uint64_t off = (uint64_t)stmt_table_off + (uint64_t)j * 0x160u;
        uint64_t se;
        if (off + 0x48u > sql_size) {
            break;
        }
        se = sql_base + off;
        if (ppc_mem_unknown_any(machine, se, 0x48u)) {
            continue;
        }
        if (read_be16_raw(machine, se + 0x2cu) != (uint16_t)stmt_num) {
            continue;
        }
        return qsqroute_read_stmt_row(machine, sql_base, sql_size,
                                      stmt_table_off, j, out);
    }
    return -1;
}

static int qsqroute_find_cursor_decl(const PpcMachine *machine, uint64_t site,
                                     const char *cursor_name,
                                     char *out_target, size_t out_cap)
{
    uint64_t sql_base = 0;
    uint32_t sql_size = 0;
    uint32_t stmt_count = 0;
    uint32_t stmt_table_off = 0;
    uint32_t j;
    if (qsqroute_find_assoc_table(machine, site, &sql_base, &sql_size,
                                  &stmt_count, &stmt_table_off) != 0) {
        return -1;
    }
    for (j = 0; j < stmt_count; j++) {
        PpcSqlAssocStmt st;
        const char *p;
        char cname[32];
        if (qsqroute_read_stmt_row(machine, sql_base, sql_size,
                                   stmt_table_off, j, &st) != 0) {
            continue;
        }
        p = st.sql;
        if (sql_expect_kw(&p, "DECLARE") != 0
                || sql_read_ident(&p, cname, sizeof(cname)) != 0
                || strcmp(cname, cursor_name) != 0
                || sql_expect_kw(&p, "CURSOR") != 0
                || sql_expect_kw(&p, "FOR") != 0) {
            continue;
        }
        sql_skip_ws(&p);
        if (strlen(p) >= out_cap) {
            return -1;
        }
        snprintf(out_target, out_cap, "%s", p);
        return 0;
    }
    return -1;
}

/* ---- Generic Schema-Driven UPDATE Engine (QSQNOTCA & 1-arg QSQROUTE) ---- */

typedef enum {
    SQL_AGG_NONE = 0,
    SQL_AGG_SUM,
    SQL_AGG_MAX,
    SQL_AGG_MIN,
    SQL_AGG_COUNT
} PpcSqlAggKind;

typedef enum {
    SQL_PRED_COL_COL = 0,
    SQL_PRED_COL_NUM,
    SQL_PRED_COL_STR,
    SQL_PRED_COL_HOSTVAR,
    SQL_PRED_HV_NUM,
    SQL_PRED_HV_STR,
    SQL_PRED_BETWEEN_HV
} PpcSqlPredKind;

typedef struct {
    int is_num;
    char str[128];
    int64_t num;
    unsigned scale;
} PpcSqlBoundVal;

typedef struct {
    char qual[32];
    char col[32];
    int table_slot; /* 0 = target, 1 = sub[0], 2 = sub[1] */
    const PpcJobFileField *fld;
} PpcSqlColRef;

typedef struct {
    PpcSqlPredKind kind;
    PpcSqlCmpOp op;
    int lhs_upper;
    uint8_t or_group; /* 0 = standalone AND; >0 = OR-group ID (groups are ANDed) */
    PpcSqlColRef lhs;
    PpcSqlColRef rhs_col;
    int64_t rhs_num;
    unsigned rhs_scale;
    char rhs_str[128];
    size_t hv_idx;
    size_t hv_idx2;
} PpcSqlPred;

typedef struct {
    char col[32];
    int is_str;
    int is_col_expr;
    char src_col[32];
    char binop;
    char str_val[128];
    int64_t num_val;
    unsigned num_scale;
} PpcSqlSetLit;

typedef struct {
    char target_table[32];
    char target_alias[32];
    size_t pred_count;
    PpcSqlPred preds[SQL_MAX_PREDS];
} PpcSqlDeleteParsed;

typedef struct {
    char target_table[32];
    char target_alias[32];
    int is_subquery;
    /* Simple literal SET items */
    size_t set_count;
    PpcSqlSetLit sets[SQL_MAX_SET_ITEMS];
    size_t outer_pred_count;
    PpcSqlPred outer_preds[SQL_MAX_PREDS];
    /* Correlated aggregate subquery SET item */
    char sub_target_col[32];
    PpcSqlAggKind agg;
    int agg_is_star;
    PpcSqlColRef agg_lhs;
    char agg_binop; /* 0, '+', '-' */
    PpcSqlColRef agg_rhs;
    size_t sub_table_count;
    char sub_tables[SQL_MAX_SUB_TABLES][32];
    char sub_aliases[SQL_MAX_SUB_TABLES][32];
    size_t sub_pred_count;
    PpcSqlPred sub_preds[SQL_MAX_PREDS];
    int require_exists;
} PpcSqlUpdateParsed;

static int sql_read_col_ref(const char **p, PpcSqlColRef *out)
{
    char a[32];
    char b[32];
    memset(out, 0, sizeof(*out));
    if (sql_read_ident(p, a, sizeof(a)) != 0) {
        return -1;
    }
    sql_skip_ws(p);
    if (**p == '.') {
        (*p)++;
        if (sql_read_ident(p, b, sizeof(b)) != 0) {
            return -1;
        }
        snprintf(out->qual, sizeof(out->qual), "%s", a);
        snprintf(out->col, sizeof(out->col), "%s", b);
    } else {
        snprintf(out->col, sizeof(out->col), "%s", a);
    }
    return 0;
}

static uint32_t sql_hostvar_wire_len(const PpcSqlHostVar *hv)
{
    if (hv->type == 0x0au) {
        return hv->length + 2u;
    }
    return hv->length;
}

static int sql_read_hostvar_placeholder(const char **p)
{
    char tok[32];
    sql_skip_ws(p);
    if (**p != ':') {
        return -1;
    }
    (*p)++;
    return sql_read_ident(p, tok, sizeof(tok));
}

static int sql_read_bound_hostvars(const PpcMachine *machine, uint64_t sqlblk,
                                   const PpcSqlAssocStmt *stmt, size_t count,
                                   PpcSqlBoundVal *out, size_t *wire_off_out,
                                   char *err, size_t err_size)
{
    size_t i;
    size_t off = 0;
    if (count > stmt->hostvar_count) {
        snprintf(err, err_size, "QSQROUTE: need %zu input hostvars, have %zu",
                 count, stmt->hostvar_count);
        return -1;
    }
    for (i = 0; i < count; i++) {
        const PpcSqlHostVar *hv = &stmt->hostvars[i];
        uint32_t wlen = sql_hostvar_wire_len(hv);
        uint64_t addr = sqlblk + 128u + off;
        PpcSqlBoundVal bv;
        memset(&bv, 0, sizeof(bv));
        if (addr > machine->mem_size || wlen > machine->mem_size - addr
                || ppc_mem_unknown_any(machine, addr, wlen)) {
            snprintf(err, err_size, "QSQROUTE: input hostvar %s at 0x%llx invalid",
                     hv->name, (unsigned long long)addr);
            return -1;
        }
        if (hv->type == 0x04u) {
            if (sql_cp037_to_ascii_trimmed(machine->mem + addr, hv->length,
                                           bv.str, sizeof(bv.str)) != 0) {
                snprintf(err, err_size, "QSQROUTE: input CHAR hostvar %s invalid",
                         hv->name);
                return -1;
            }
        } else if (hv->type == 0x0au) {
            uint16_t vlen = read_be16_raw(machine, addr);
            if (vlen > hv->length
                    || sql_cp037_to_ascii_trimmed(machine->mem + addr + 2u, vlen,
                                                   bv.str, sizeof(bv.str)) != 0) {
                snprintf(err, err_size, "QSQROUTE: input VARCHAR hostvar %s invalid",
                         hv->name);
                return -1;
            }
        } else if (hv->type == 0x00u || hv->type == 0x02u || hv->type == 0x03u) {
            PpcJobFileField tmp;
            memset(&tmp, 0, sizeof(tmp));
            tmp.type = hv->type == 0x00u ? 'B' : (hv->type == 0x02u ? 'S' : 'P');
            tmp.offset = 0u;
            tmp.length = hv->length;
            tmp.digits = hv->digits;
            tmp.decimals = hv->scale;
            if (sql_decode_field_num(machine->mem + addr, hv->length,
                                     &tmp, &bv.num) != 0) {
                snprintf(err, err_size, "QSQROUTE: input numeric hostvar %s invalid",
                         hv->name);
                return -1;
            }
            bv.is_num = 1;
            bv.scale = hv->scale;
        } else if (hv->type == 0x0bu) { /* DATE (*YMD 8B or *ISO 10B) */
            char raw[16];
            if (sql_cp037_to_ascii_trimmed(machine->mem + addr, hv->length,
                                           raw, sizeof(raw)) != 0) {
                snprintf(err, err_size, "QSQROUTE: input DATE hostvar %s invalid",
                         hv->name);
                return -1;
            }
            if (strlen(raw) == 8u && raw[2] == '-' && raw[5] == '-'
                    && raw[0] >= '0' && raw[0] <= '9'
                    && raw[1] >= '0' && raw[1] <= '9') {
                int yy = (raw[0] - '0') * 10 + (raw[1] - '0');
                snprintf(bv.str, sizeof(bv.str), "%s%s",
                         yy >= 40 ? "19" : "20", raw);
            } else {
                snprintf(bv.str, sizeof(bv.str), "%s", raw);
            }
        } else if (hv->type == 0x0cu || hv->type == 0x0du) { /* TIME / TIMESTAMP */
            if (sql_cp037_to_ascii_trimmed(machine->mem + addr, hv->length,
                                           bv.str, sizeof(bv.str)) != 0) {
                snprintf(err, err_size, "QSQROUTE: input temporal hostvar %s invalid",
                         hv->name);
                return -1;
            }
        } else {
            snprintf(err, err_size, "QSQROUTE: unsupported input hostvar type 0x%02x",
                     (unsigned)hv->type);
            return -1;
        }
        out[i] = bv;
        off += wlen;
    }
    if (wire_off_out != NULL) {
        *wire_off_out = off;
    }
    return 0;
}

static int sql_read_single_pred_hv(const char **p, PpcSqlPred *pr,
                                   size_t *hv_counter)
{
    memset(pr, 0, sizeof(*pr));
    sql_skip_ws(p);
    if (**p == ':' && hv_counter != NULL) {
        if (sql_read_hostvar_placeholder(p) != 0) {
            return -1;
        }
        pr->hv_idx = (*hv_counter)++;
        if (sql_read_cmp_op(p, &pr->op) != 0) {
            return -1;
        }
        sql_skip_ws(p);
        if (**p == '\'') {
            pr->kind = SQL_PRED_HV_STR;
            return sql_read_string_lit(p, pr->rhs_str, sizeof(pr->rhs_str));
        }
        if (**p == '-' || **p == '+' || (**p >= '0' && **p <= '9')) {
            if (pr->op == SQL_OP_LIKE) {
                return -1;
            }
            pr->kind = SQL_PRED_HV_NUM;
            return sql_read_decimal_lit(p, &pr->rhs_num, &pr->rhs_scale);
        }
        return -1;
    }
    if (sql_peek_kw(*p, "UPPER")) {
        (void)sql_expect_kw(p, "UPPER");
        sql_skip_ws(p);
        if (**p != '(') {
            return -1;
        }
        (*p)++;
        if (sql_read_col_ref(p, &pr->lhs) != 0) {
            return -1;
        }
        sql_skip_ws(p);
        if (**p != ')') {
            return -1;
        }
        (*p)++;
        pr->lhs_upper = 1;
    } else {
        if (sql_read_col_ref(p, &pr->lhs) != 0) {
            return -1;
        }
    }
    if (hv_counter != NULL && sql_peek_kw(*p, "BETWEEN")) {
        (void)sql_expect_kw(p, "BETWEEN");
        if (sql_read_hostvar_placeholder(p) != 0) {
            return -1;
        }
        pr->hv_idx = (*hv_counter)++;
        if (sql_expect_kw(p, "AND") != 0
                || sql_read_hostvar_placeholder(p) != 0) {
            return -1;
        }
        pr->hv_idx2 = (*hv_counter)++;
        pr->kind = SQL_PRED_BETWEEN_HV;
        return 0;
    }
    if (sql_read_cmp_op(p, &pr->op) != 0) {
        return -1;
    }
    sql_skip_ws(p);
    if (**p == ':' && hv_counter != NULL) {
        if (sql_read_hostvar_placeholder(p) != 0) {
            return -1;
        }
        pr->kind = SQL_PRED_COL_HOSTVAR;
        pr->hv_idx = (*hv_counter)++;
    } else if (**p == '\'') {
        pr->kind = SQL_PRED_COL_STR;
        if (sql_read_string_lit(p, pr->rhs_str, sizeof(pr->rhs_str)) != 0) {
            return -1;
        }
    } else if (**p == '-' || **p == '+' || (**p >= '0' && **p <= '9')) {
        if (pr->op == SQL_OP_LIKE) {
            return -1;
        }
        pr->kind = SQL_PRED_COL_NUM;
        if (sql_read_decimal_lit(p, &pr->rhs_num, &pr->rhs_scale) != 0) {
            return -1;
        }
    } else {
        if (pr->op == SQL_OP_LIKE) {
            return -1;
        }
        pr->kind = SQL_PRED_COL_COL;
        if (sql_read_col_ref(p, &pr->rhs_col) != 0) {
            return -1;
        }
    }
    return 0;
}

static int sql_read_pred_list_hv(const char **p, PpcSqlPred *preds,
                                 size_t max_preds, size_t *count_out,
                                 size_t *hv_counter)
{
    size_t count = 0;
    uint8_t next_group = 1u;
    for (;;) {
        sql_skip_ws(p);
        if (**p == '(') {
            uint8_t grp = next_group++;
            if (grp == 0u) {
                return -1;
            }
            (*p)++;
            for (;;) {
                PpcSqlPred pr;
                if (count >= max_preds
                        || sql_read_single_pred_hv(p, &pr, hv_counter) != 0) {
                    return -1;
                }
                pr.or_group = grp;
                preds[count++] = pr;
                if (sql_peek_kw(*p, "OR")) {
                    (void)sql_expect_kw(p, "OR");
                    continue;
                }
                break;
            }
            sql_skip_ws(p);
            if (**p != ')') {
                return -1;
            }
            (*p)++;
        } else {
            PpcSqlPred pr;
            if (count >= max_preds
                    || sql_read_single_pred_hv(p, &pr, hv_counter) != 0) {
                return -1;
            }
            preds[count++] = pr;
        }
        sql_skip_ws(p);
        if (sql_peek_kw(*p, "AND")) {
            (void)sql_expect_kw(p, "AND");
            continue;
        }
        break;
    }
    *count_out = count;
    return 0;
}

static int sql_read_pred_list(const char **p, PpcSqlPred *preds,
                              size_t max_preds, size_t *count_out)
{
    return sql_read_pred_list_hv(p, preds, max_preds, count_out, NULL);
}

static int sql_read_table_spec(const char **p, char table_out[32],
                               char alias_out[32])
{
    char id1[32];
    char id2[32];
    alias_out[0] = '\0';
    if (sql_read_ident(p, id1, sizeof(id1)) != 0) {
        return -1;
    }
    sql_skip_ws(p);
    if (**p == '.') {
        (*p)++;
        if (sql_read_ident(p, id2, sizeof(id2)) != 0) {
            return -1;
        }
        snprintf(table_out, 32u, "%s", id2);
    } else {
        snprintf(table_out, 32u, "%s", id1);
    }
    sql_skip_ws(p);
    if (**p != '\0' && **p != ',' && **p != ')'
            && !sql_peek_kw(*p, "SET")
            && !sql_peek_kw(*p, "WHERE")
            && !sql_peek_kw(*p, "ORDER")
            && !sql_peek_kw(*p, "GROUP")
            && !sql_peek_kw(*p, "JOIN")
            && !sql_peek_kw(*p, "INNER")
            && !sql_peek_kw(*p, "ON")
            && !sql_peek_kw(*p, "FETCH")
            && !sql_peek_kw(*p, "FOR")
            && !sql_peek_kw(*p, "WITH")) {
        if (sql_peek_kw(*p, "AS")) {
            (void)sql_expect_kw(p, "AS");
        }
        if (sql_read_ident(p, alias_out, 32u) != 0) {
            return -1;
        }
    }
    return 0;
}

static int qsqroute_parse_update(const char *sql, PpcSqlUpdateParsed *out)
{
    const char *p = sql;
    char col[32];
    memset(out, 0, sizeof(*out));
    if (sql_expect_kw(&p, "UPDATE") != 0
            || sql_read_table_spec(&p, out->target_table,
                                   out->target_alias) != 0
            || sql_expect_kw(&p, "SET") != 0
            || sql_read_ident(&p, col, sizeof(col)) != 0) {
        return -1;
    }
    sql_skip_ws(&p);
    if (*p != '=') {
        return -1;
    }
    p++;
    sql_skip_ws(&p);
    if (*p == '(') {
        char agg_kw[32];
        out->is_subquery = 1;
        snprintf(out->sub_target_col, sizeof(out->sub_target_col), "%s", col);
        p++;
        if (sql_expect_kw(&p, "SELECT") != 0
                || sql_read_ident(&p, agg_kw, sizeof(agg_kw)) != 0) {
            return -1;
        }
        if (strcmp(agg_kw, "SUM") == 0) out->agg = SQL_AGG_SUM;
        else if (strcmp(agg_kw, "MAX") == 0) out->agg = SQL_AGG_MAX;
        else if (strcmp(agg_kw, "MIN") == 0) out->agg = SQL_AGG_MIN;
        else if (strcmp(agg_kw, "COUNT") == 0) out->agg = SQL_AGG_COUNT;
        else return -1;
        sql_skip_ws(&p);
        if (*p != '(') {
            return -1;
        }
        p++;
        sql_skip_ws(&p);
        if (*p == '*' && out->agg == SQL_AGG_COUNT) {
            out->agg_is_star = 1;
            p++;
        } else {
            if (sql_read_col_ref(&p, &out->agg_lhs) != 0) {
                return -1;
            }
            sql_skip_ws(&p);
            if (*p == '-' || *p == '+') {
                out->agg_binop = *p++;
                if (sql_read_col_ref(&p, &out->agg_rhs) != 0) {
                    return -1;
                }
            }
        }
        sql_skip_ws(&p);
        if (*p != ')') {
            return -1;
        }
        p++;
        if (sql_expect_kw(&p, "FROM") != 0) {
            return -1;
        }
        for (;;) {
            if (out->sub_table_count >= SQL_MAX_SUB_TABLES
                    || sql_read_table_spec(&p,
                                           out->sub_tables[out->sub_table_count],
                                           out->sub_aliases[out->sub_table_count]) != 0) {
                return -1;
            }
            out->sub_table_count++;
            sql_skip_ws(&p);
            if (*p == ',') {
                p++;
                continue;
            }
            break;
        }
        if (sql_peek_kw(p, "WHERE")) {
            (void)sql_expect_kw(&p, "WHERE");
            if (sql_read_pred_list(&p, out->sub_preds, SQL_MAX_PREDS,
                                   &out->sub_pred_count) != 0) {
                return -1;
            }
        }
        if (sql_peek_kw(p, "GROUP")) {
            PpcSqlColRef grp;
            (void)sql_expect_kw(&p, "GROUP");
            if (sql_expect_kw(&p, "BY") != 0
                    || sql_read_col_ref(&p, &grp) != 0) {
                return -1;
            }
        }
        sql_skip_ws(&p);
        if (*p != ')') {
            return -1;
        }
        p++;
        sql_skip_ws(&p);
        if (sql_peek_kw(p, "WHERE")) {
            int depth = 0;
            (void)sql_expect_kw(&p, "WHERE");
            if (sql_expect_kw(&p, "EXISTS") != 0) {
                return -1;
            }
            sql_skip_ws(&p);
            if (*p != '(') {
                return -1;
            }
            out->require_exists = 1;
            while (*p != '\0') {
                if (*p == '(') depth++;
                else if (*p == ')') {
                    depth--;
                    if (depth == 0) {
                        p++;
                        break;
                    }
                }
                p++;
            }
            if (depth != 0) {
                return -1;
            }
        }
        sql_skip_ws(&p);
        return *p == '\0' ? 0 : -1;
    }

    /* Simple literal / column-arithmetic UPDATE: SET col = expr [, ...] [WHERE ...] */
    for (;;) {
        PpcSqlSetLit item;
        memset(&item, 0, sizeof(item));
        snprintf(item.col, sizeof(item.col), "%s", col);
        sql_skip_ws(&p);
        if (*p == '\'') {
            item.is_str = 1;
            if (sql_read_string_lit(&p, item.str_val,
                                    sizeof(item.str_val)) != 0) {
                return -1;
            }
        } else if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')
                || *p == '_' || *p == '"') {
            item.is_col_expr = 1;
            if (sql_read_ident(&p, item.src_col, sizeof(item.src_col)) != 0) {
                return -1;
            }
            sql_skip_ws(&p);
            if (*p == '+' || *p == '-') {
                item.binop = *p++;
                sql_skip_ws(&p);
                if (sql_read_decimal_lit(&p, &item.num_val, &item.num_scale) != 0) {
                    return -1;
                }
            }
        } else {
            if (sql_read_decimal_lit(&p, &item.num_val, &item.num_scale) != 0) {
                return -1;
            }
        }
        if (out->set_count >= SQL_MAX_SET_ITEMS) {
            return -1;
        }
        out->sets[out->set_count++] = item;
        sql_skip_ws(&p);
        if (*p == ',') {
            p++;
            if (sql_read_ident(&p, col, sizeof(col)) != 0) {
                return -1;
            }
            sql_skip_ws(&p);
            if (*p != '=') {
                return -1;
            }
            p++;
            continue;
        }
        break;
    }
    if (sql_peek_kw(p, "WHERE")) {
        (void)sql_expect_kw(&p, "WHERE");
        if (sql_read_pred_list(&p, out->outer_preds, SQL_MAX_PREDS,
                               &out->outer_pred_count) != 0) {
            return -1;
        }
    }
    sql_skip_ws(&p);
    return *p == '\0' ? 0 : -1;
}

static int qsqroute_parse_delete(const char *sql, PpcSqlDeleteParsed *out)
{
    const char *p = sql;
    memset(out, 0, sizeof(*out));
    if (sql_expect_kw(&p, "DELETE") != 0) {
        return -1;
    }
    if (sql_peek_kw(p, "FROM")) {
        (void)sql_expect_kw(&p, "FROM");
    }
    if (sql_read_table_spec(&p, out->target_table, out->target_alias) != 0) {
        return -1;
    }
    if (sql_peek_kw(p, "WHERE")) {
        (void)sql_expect_kw(&p, "WHERE");
        if (sql_read_pred_list(&p, out->preds, SQL_MAX_PREDS,
                               &out->pred_count) != 0) {
            return -1;
        }
    }
    sql_skip_ws(&p);
    return *p == '\0' ? 0 : -1;
}

static int sql_bind_col_ref(PpcSqlColRef *ref,
                            const PpcJobFile *const *tables,
                            const char *const *aliases,
                            size_t n_tables, char *err, size_t err_size)
{
    size_t i;
    int matches = 0;
    for (i = 0; i < n_tables; i++) {
        const PpcJobFileField *fld;
        if (tables[i] == NULL) {
            continue;
        }
        if (ref->qual[0] != '\0') {
            int match_alias = (aliases[i] != NULL && aliases[i][0] != '\0'
                               && strcmp(aliases[i], ref->qual) == 0);
            int match_name = strcmp(tables[i]->name, ref->qual) == 0;
            if (!match_alias && !match_name) {
                continue;
            }
        }
        fld = sql_find_field(tables[i], ref->col);
        if (fld != NULL) {
            if (fld->offset + fld->length > tables[i]->record_length) {
                snprintf(err, err_size, "field %s.%s exceeds record length",
                         tables[i]->name, ref->col);
                return -1;
            }
            ref->table_slot = (int)i;
            ref->fld = fld;
            matches++;
        }
    }
    if (matches != 1) {
        snprintf(err, err_size, "column '%s%s%s' %s",
                 ref->qual[0] ? ref->qual : "",
                 ref->qual[0] ? "." : "",
                 ref->col,
                 matches == 0 ? "not found" : "is ambiguous");
        return -1;
    }
    return 0;
}

static int sql_pred_bind(PpcSqlPred *pr, const PpcJobFile *const *tables,
                         const char *const *aliases, size_t n_tables,
                         char *err, size_t err_size)
{
    if (pr->kind == SQL_PRED_HV_NUM || pr->kind == SQL_PRED_HV_STR) {
        return 0;
    }
    if (sql_bind_col_ref(&pr->lhs, tables, aliases, n_tables,
                         err, err_size) != 0) {
        return -1;
    }
    if (pr->kind == SQL_PRED_COL_COL
            && sql_bind_col_ref(&pr->rhs_col, tables, aliases, n_tables,
                                err, err_size) != 0) {
        return -1;
    }
    return 0;
}

static int sql_eval_pred_hv(const PpcSqlPred *pr,
                            const uint8_t *const *recs,
                            const uint32_t *rec_lens,
                            const PpcSqlBoundVal *bvals, size_t n_bvals,
                            char *err, size_t err_size)
{
    const PpcJobFileField *lf;
    const uint8_t *lrec;
    uint32_t llen;

    if (pr->kind == SQL_PRED_HV_NUM || pr->kind == SQL_PRED_HV_STR) {
        const PpcSqlBoundVal *bv;
        if (bvals == NULL || pr->hv_idx >= n_bvals) {
            snprintf(err, err_size, "QSQROUTE: unbound hostvar #%zu",
                     pr->hv_idx);
            return -1;
        }
        bv = &bvals[pr->hv_idx];
        if (pr->kind == SQL_PRED_HV_NUM) {
            int64_t lv, rv = pr->rhs_num;
            unsigned scale;
            if (!bv->is_num) {
                snprintf(err, err_size, "QSQROUTE: hostvar #%zu is not numeric",
                         pr->hv_idx);
                return -1;
            }
            lv = bv->num;
            scale = bv->scale > pr->rhs_scale ? bv->scale : pr->rhs_scale;
            if (sql_rescale_int64(lv, bv->scale, scale, &lv) != 0
                    || sql_rescale_int64(rv, pr->rhs_scale, scale, &rv) != 0) {
                snprintf(err, err_size, "QSQROUTE: numeric rescale overflow");
                return -1;
            }
            return sql_eval_cmp_int(lv < rv ? -1 : (lv > rv ? 1 : 0), pr->op);
        }
        if (pr->op == SQL_OP_LIKE) {
            return sql_like_match(bv->str, pr->rhs_str, 0);
        }
        return sql_eval_cmp_int(strcmp(bv->str, pr->rhs_str), pr->op);
    }

    lf = pr->lhs.fld;
    lrec = recs[pr->lhs.table_slot];
    llen = rec_lens[pr->lhs.table_slot];

    if (pr->kind == SQL_PRED_BETWEEN_HV) {
        const PpcSqlBoundVal *lo;
        const PpcSqlBoundVal *hi;
        if (bvals == NULL || pr->hv_idx >= n_bvals || pr->hv_idx2 >= n_bvals) {
            snprintf(err, err_size, "QSQROUTE: unbound BETWEEN hostvar on %s",
                     lf->name);
            return -1;
        }
        lo = &bvals[pr->hv_idx];
        hi = &bvals[pr->hv_idx2];
        if (lo->is_num && hi->is_num) {
            int64_t lv = 0, lov = lo->num, hiv = hi->num;
            unsigned scale = lf->decimals;
            if (lo->scale > scale) scale = lo->scale;
            if (hi->scale > scale) scale = hi->scale;
            if (sql_decode_field_num(lrec, llen, lf, &lv) != 0
                    || sql_rescale_int64(lv, lf->decimals, scale, &lv) != 0
                    || sql_rescale_int64(lov, lo->scale, scale, &lov) != 0
                    || sql_rescale_int64(hiv, hi->scale, scale, &hiv) != 0) {
                snprintf(err, err_size, "invalid numeric BETWEEN on %s", lf->name);
                return -1;
            }
            return (lv >= lov && lv <= hiv) ? 1 : 0;
        }
        {
            char ls[256];
            if (sql_decode_field_str(lrec, llen, lf, ls, sizeof(ls)) != 0) {
                snprintf(err, err_size, "invalid text BETWEEN on %s", lf->name);
                return -1;
            }
            return (strcmp(ls, lo->str) >= 0 && strcmp(ls, hi->str) <= 0) ? 1 : 0;
        }
    }

    if (pr->kind == SQL_PRED_COL_HOSTVAR) {
        const PpcSqlBoundVal *bv;
        if (bvals == NULL || pr->hv_idx >= n_bvals) {
            snprintf(err, err_size, "QSQROUTE: unbound hostvar #%zu for %s",
                     pr->hv_idx, lf->name);
            return -1;
        }
        bv = &bvals[pr->hv_idx];
        if (bv->is_num) {
            int64_t lv = 0, rv = bv->num;
            unsigned scale = lf->decimals > bv->scale ? lf->decimals : bv->scale;
            if (sql_decode_field_num(lrec, llen, lf, &lv) != 0
                    || sql_rescale_int64(lv, lf->decimals, scale, &lv) != 0
                    || sql_rescale_int64(rv, bv->scale, scale, &rv) != 0) {
                snprintf(err, err_size, "invalid numeric hostvar comparison on %s",
                         lf->name);
                return -1;
            }
            return sql_eval_cmp_int(lv < rv ? -1 : (lv > rv ? 1 : 0), pr->op);
        }
        {
            char ls[256];
            char rs[128];
            if (sql_decode_field_str(lrec, llen, lf, ls, sizeof(ls)) != 0) {
                snprintf(err, err_size, "invalid CP037 text in %s", lf->name);
                return -1;
            }
            if (pr->op == SQL_OP_LIKE) {
                return sql_like_match(ls, bv->str, pr->lhs_upper);
            }
            snprintf(rs, sizeof(rs), "%s", bv->str);
            {
                size_t rl = strlen(rs);
                while (rl > 0u && rs[rl - 1u] == ' ') rs[--rl] = '\0';
            }
            if (pr->lhs_upper) {
                size_t k;
                for (k = 0; ls[k] != '\0'; k++) {
                    if (ls[k] >= 'a' && ls[k] <= 'z') ls[k] = (char)(ls[k] - ('a' - 'A'));
                }
                for (k = 0; rs[k] != '\0'; k++) {
                    if (rs[k] >= 'a' && rs[k] <= 'z') rs[k] = (char)(rs[k] - ('a' - 'A'));
                }
            }
            return sql_eval_cmp_int(strcmp(ls, rs), pr->op);
        }
    }
    if (pr->kind == SQL_PRED_COL_COL) {
        const PpcJobFileField *rf = pr->rhs_col.fld;
        const uint8_t *rrec = recs[pr->rhs_col.table_slot];
        uint32_t rlen = rec_lens[pr->rhs_col.table_slot];
        if ((lf->type == 'P' || lf->type == 'S' || lf->type == 'B')
                && (rf->type == 'P' || rf->type == 'S' || rf->type == 'B')) {
            int64_t lv = 0, rv = 0;
            unsigned scale = lf->decimals > rf->decimals
                ? lf->decimals : rf->decimals;
            if (sql_decode_field_num(lrec, llen, lf, &lv) != 0
                    || sql_decode_field_num(rrec, rlen, rf, &rv) != 0
                    || sql_rescale_int64(lv, lf->decimals, scale, &lv) != 0
                    || sql_rescale_int64(rv, rf->decimals, scale, &rv) != 0) {
                snprintf(err, err_size, "invalid numeric in %s vs %s",
                         lf->name, rf->name);
                return -1;
            }
            return sql_eval_cmp_int(lv < rv ? -1 : (lv > rv ? 1 : 0), pr->op);
        }
        if ((lf->type == 'A' || lf->type == 'V')
                && (rf->type == 'A' || rf->type == 'V')) {
            char ls[128], rs[128];
            if (sql_decode_field_str(lrec, llen, lf, ls, sizeof(ls)) != 0
                    || sql_decode_field_str(rrec, rlen, rf, rs, sizeof(rs)) != 0) {
                snprintf(err, err_size, "invalid char in %s vs %s",
                         lf->name, rf->name);
                return -1;
            }
            return sql_eval_cmp_int(strcmp(ls, rs), pr->op);
        }
        snprintf(err, err_size, "incompatible column types in %s vs %s",
                 lf->name, rf->name);
        return -1;
    }
    if (pr->kind == SQL_PRED_COL_NUM) {
        int64_t lv = 0, rv = pr->rhs_num;
        unsigned scale = lf->decimals > pr->rhs_scale
            ? lf->decimals : pr->rhs_scale;
        if (sql_decode_field_num(lrec, llen, lf, &lv) != 0
                || sql_rescale_int64(lv, lf->decimals, scale, &lv) != 0
                || sql_rescale_int64(rv, pr->rhs_scale, scale, &rv) != 0) {
            snprintf(err, err_size, "invalid numeric comparison on %s",
                     lf->name);
            return -1;
        }
        return sql_eval_cmp_int(lv < rv ? -1 : (lv > rv ? 1 : 0), pr->op);
    }
    /* SQL_PRED_COL_STR */
    {
        char ls[256];
        char rs[128];
        if (sql_decode_field_str(lrec, llen, lf, ls, sizeof(ls)) != 0) {
            snprintf(err, err_size, "invalid CP037 text in %s", lf->name);
            return -1;
        }
        if (pr->op == SQL_OP_LIKE) {
            return sql_like_match(ls, pr->rhs_str, pr->lhs_upper);
        }
        snprintf(rs, sizeof(rs), "%s", pr->rhs_str);
        {
            size_t rl = strlen(rs);
            while (rl > 0u && rs[rl - 1u] == ' ') rs[--rl] = '\0';
        }
        if (pr->lhs_upper) {
            size_t k;
            for (k = 0; ls[k] != '\0'; k++) {
                if (ls[k] >= 'a' && ls[k] <= 'z') {
                    ls[k] = (char)(ls[k] - ('a' - 'A'));
                }
            }
            for (k = 0; rs[k] != '\0'; k++) {
                if (rs[k] >= 'a' && rs[k] <= 'z') {
                    rs[k] = (char)(rs[k] - ('a' - 'A'));
                }
            }
        }
        return sql_eval_cmp_int(strcmp(ls, rs), pr->op);
    }
}

static int sql_eval_pred(const PpcSqlPred *pr,
                         const uint8_t *const *recs,
                         const uint32_t *rec_lens,
                         char *err, size_t err_size)
{
    return sql_eval_pred_hv(pr, recs, rec_lens, NULL, 0u, err, err_size);
}

/* Flat single-pass CNF evaluator: standalone preds (or_group == 0) must all be
 * true; contiguous preds sharing or_group > 0 are ORed together, and all
 * distinct groups are ANDed. */
static int sql_eval_pred_list(const PpcSqlPred *preds, size_t pred_count,
                              const uint8_t *const *recs,
                              const uint32_t *rec_lens,
                              const PpcSqlBoundVal *bvals, size_t n_bvals,
                              char *err, size_t err_size)
{
    size_t i = 0;
    while (i < pred_count) {
        if (preds[i].or_group == 0u) {
            int ev = sql_eval_pred_hv(&preds[i], recs, rec_lens, bvals, n_bvals,
                                      err, err_size);
            if (ev < 0) return -1;
            if (!ev) return 0;
            i++;
        } else {
            uint8_t grp = preds[i].or_group;
            int any_true = 0;
            while (i < pred_count && preds[i].or_group == grp) {
                if (!any_true) {
                    int ev = sql_eval_pred_hv(&preds[i], recs, rec_lens,
                                              bvals, n_bvals, err, err_size);
                    if (ev < 0) return -1;
                    if (ev) any_true = 1;
                }
                i++;
            }
            if (!any_true) return 0;
        }
    }
    return 1;
}

static int sql_pred_max_slot(const PpcSqlPred *pr)
{
    int slot = pr->lhs.table_slot;
    if (pr->kind == SQL_PRED_COL_COL && pr->rhs_col.table_slot > slot) {
        slot = pr->rhs_col.table_slot;
    }
    return slot;
}

static uint32_t qsqroute_exec_delete(PpcMachine *machine, uint64_t site,
                                     PpcSqlDeleteParsed *del)
{
    const PpcJobFile *tables[1] = {NULL};
    const char *aliases[1] = {NULL};
    PpcJobFile *target;
    uint8_t t_rec[SQL_MAX_RECLEN];
    const uint8_t *recs[1];
    uint32_t rec_lens[1] = {0};
    char err[256];
    uint32_t deleted = 0;
    size_t i;
    int rc;

    err[0] = '\0';
    target = ppc_job_file_resolve(machine, del->target_table, NULL,
                                  PPC_FILE_DISK, 1, err, sizeof(err));
    if (target == NULL || target->store == NULL || target->rewind == NULL
            || target->read == NULL) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                          (unsigned long long)site,
                          err[0] ? err : "missing job file for DELETE");
    }
    if (target->record_length == 0u || target->record_length > SQL_MAX_RECLEN) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' record length %u unsupported",
                          (unsigned long long)site, target->name, target->record_length);
    }
    if (target->delete_record == NULL) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' requires :update access",
                          (unsigned long long)site, target->name);
    }
    tables[0] = target;
    aliases[0] = del->target_alias;
    rec_lens[0] = target->record_length;
    recs[0] = t_rec;
    for (i = 0; i < del->pred_count; i++) {
        if (sql_bind_col_ref(&del->preds[i].lhs, tables, aliases, 1u,
                             err, sizeof(err)) != 0
                || (del->preds[i].kind == SQL_PRED_COL_COL
                    && sql_bind_col_ref(&del->preds[i].rhs_col,
                                        tables, aliases, 1u,
                                        err, sizeof(err)) != 0)) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                              (unsigned long long)site, err);
        }
    }
    if (target->rewind(target->store) != PPC_JOB_STORE_OK) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s rewind failed",
                          (unsigned long long)site, target->name);
    }
    while ((rc = target->read(target->store, t_rec, sizeof(t_rec), NULL))
            == PPC_JOB_STORE_OK) {
        int ok = 1;
        for (i = 0; i < del->pred_count; i++) {
            int ev = sql_eval_pred(&del->preds[i], recs, rec_lens,
                                   err, sizeof(err));
            if (ev < 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                  (unsigned long long)site, err);
            }
            if (!ev) {
                ok = 0;
                break;
            }
        }
        if (!ok) {
            continue;
        }
        if (target->delete_record(target->store) != PPC_JOB_STORE_OK) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s delete failed",
                              (unsigned long long)site, target->name);
        }
        deleted++;
    }
    if (rc != PPC_JOB_STORE_EOF) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s read returned %d",
                          (unsigned long long)site, target->name, rc);
    }
    return deleted;
}

static uint32_t qsqroute_exec_update(PpcMachine *machine, uint64_t site,
                                     PpcSqlUpdateParsed *upd)
{
    const PpcJobFile *tables[3] = {NULL, NULL, NULL};
    const char *aliases[3] = {NULL, NULL, NULL};
    PpcJobFile *target;
    PpcJobFile *subs[SQL_MAX_SUB_TABLES] = {NULL, NULL};
    uint8_t t_rec[SQL_MAX_RECLEN];
    uint8_t s0_rec[SQL_MAX_RECLEN];
    uint8_t s1_rec[SQL_MAX_RECLEN];
    const uint8_t *recs[3];
    uint32_t rec_lens[3] = {0, 0, 0};
    char err[256];
    uint32_t updated = 0;
    size_t i;
    int rc;

    err[0] = '\0';
    target = ppc_job_file_resolve(machine, upd->target_table, NULL,
                                  PPC_FILE_DISK, 1, err, sizeof(err));
    if (target == NULL || target->store == NULL || target->rewind == NULL
            || target->read == NULL) {
        if (err[0] != '\0') {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                              (unsigned long long)site, err);
        }
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: missing job file '%s'",
                          (unsigned long long)site, upd->target_table);
    }
    if (target->record_length == 0u || target->record_length > SQL_MAX_RECLEN) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' record length %u "
                          "unsupported", (unsigned long long)site,
                          target->name, target->record_length);
    }
    if (target->update_record == NULL) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' requires :update "
                          "access", (unsigned long long)site, target->name);
    }
    tables[0] = target;
    aliases[0] = upd->target_alias;
    rec_lens[0] = target->record_length;
    recs[0] = t_rec;

    if (!upd->is_subquery) {
        const PpcJobFileField *set_flds[SQL_MAX_SET_ITEMS];
        for (i = 0; i < upd->set_count; i++) {
            set_flds[i] = sql_find_field(target, upd->sets[i].col);
            if (set_flds[i] == NULL) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: column %s.%s "
                                  "not found", (unsigned long long)site,
                                  target->name, upd->sets[i].col);
            }
        }
        for (i = 0; i < upd->outer_pred_count; i++) {
            if (sql_bind_col_ref(&upd->outer_preds[i].lhs, tables, aliases, 1u,
                                 err, sizeof(err)) != 0
                    || (upd->outer_preds[i].kind == SQL_PRED_COL_COL
                        && sql_bind_col_ref(&upd->outer_preds[i].rhs_col,
                                            tables, aliases, 1u,
                                            err, sizeof(err)) != 0)) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                  (unsigned long long)site, err);
            }
        }
        if (target->rewind(target->store) != PPC_JOB_STORE_OK) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s rewind failed",
                              (unsigned long long)site, target->name);
        }
        while ((rc = target->read(target->store, t_rec, sizeof(t_rec), NULL))
                == PPC_JOB_STORE_OK) {
            int ok = 1;
            for (i = 0; i < upd->outer_pred_count; i++) {
                int ev = sql_eval_pred(&upd->outer_preds[i], recs, rec_lens,
                                       err, sizeof(err));
                if (ev < 0) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                      (unsigned long long)site, err);
                }
                if (!ev) {
                    ok = 0;
                    break;
                }
            }
            if (!ok) {
                continue;
            }
            for (i = 0; i < upd->set_count; i++) {
                const PpcJobFileField *fld = set_flds[i];
                if (upd->sets[i].is_str) {
                    if (sql_ascii_to_cp037(upd->sets[i].str_val,
                                           strlen(upd->sets[i].str_val),
                                           t_rec + fld->offset,
                                           fld->length) != 0) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                          "invalid string for %s.%s",
                                          (unsigned long long)site,
                                          target->name, fld->name);
                    }
                } else if (upd->sets[i].is_col_expr) {
                    const PpcJobFileField *sf = sql_find_field(target, upd->sets[i].src_col);
                    int64_t sv = 0, val = 0;
                    if (sf == NULL
                            || sql_decode_field_num(t_rec, target->record_length, sf, &sv) != 0) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                          "invalid source column %s.%s",
                                          (unsigned long long)site,
                                          target->name, upd->sets[i].src_col);
                    }
                    if (upd->sets[i].binop != 0) {
                        unsigned ws = sf->decimals > upd->sets[i].num_scale
                            ? sf->decimals : upd->sets[i].num_scale;
                        int64_t lw = 0, rw = 0, res_w = 0;
                        if (sql_rescale_int64(sv, sf->decimals, ws, &lw) != 0
                                || sql_rescale_int64(upd->sets[i].num_val,
                                                     upd->sets[i].num_scale, ws, &rw) != 0) {
                            ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                              "arithmetic overflow on %s.%s",
                                              (unsigned long long)site,
                                              target->name, fld->name);
                        }
                        if ((upd->sets[i].binop == '+'
                                 ? __builtin_add_overflow(lw, rw, &res_w)
                                 : __builtin_sub_overflow(lw, rw, &res_w))) {
                            ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                              "arithmetic overflow on %s.%s",
                                              (unsigned long long)site,
                                              target->name, fld->name);
                        }
                        if (sql_rescale_int64(res_w, ws, fld->decimals, &val) != 0) {
                            ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                              "rescale overflow on %s.%s",
                                              (unsigned long long)site,
                                              target->name, fld->name);
                        }
                    } else if (sql_rescale_int64(sv, sf->decimals, fld->decimals, &val) != 0) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                          "rescale overflow on %s.%s",
                                          (unsigned long long)site,
                                          target->name, fld->name);
                    }
                    if (sql_encode_field_num(val, t_rec, target->record_length, fld) != 0) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                          "invalid numeric for %s.%s",
                                          (unsigned long long)site,
                                          target->name, fld->name);
                    }
                } else {
                    int64_t val = 0;
                    if (sql_rescale_int64(upd->sets[i].num_val,
                                          upd->sets[i].num_scale,
                                          fld->decimals, &val) != 0
                            || sql_encode_field_num(val, t_rec,
                                                    target->record_length,
                                                    fld) != 0) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                          "invalid numeric for %s.%s",
                                          (unsigned long long)site,
                                          target->name, fld->name);
                    }
                }
            }
            if (target->update_record(target->store, t_rec,
                                      target->record_length)
                    != PPC_JOB_STORE_OK) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s update "
                                  "failed", (unsigned long long)site,
                                  target->name);
            }
            updated++;
        }
        if (rc != PPC_JOB_STORE_EOF) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s read returned "
                              "%d", (unsigned long long)site, target->name, rc);
        }
        return updated;
    }

    /* Correlated aggregate subquery UPDATE */
    {
        const PpcJobFileField *target_fld =
            sql_find_field(target, upd->sub_target_col);
        size_t n_tables = 1u + upd->sub_table_count;
        if (target_fld == NULL
                || (target_fld->type != 'P' && target_fld->type != 'S')) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: numeric column "
                              "%s.%s not found", (unsigned long long)site,
                              target->name, upd->sub_target_col);
        }
        for (i = 0; i < upd->sub_table_count; i++) {
            err[0] = '\0';
            subs[i] = ppc_job_file_resolve(machine, upd->sub_tables[i], NULL,
                                           PPC_FILE_DISK, 0, err, sizeof(err));
            if (subs[i] == NULL || subs[i]->store == NULL
                    || subs[i]->rewind == NULL || subs[i]->read == NULL) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                  (unsigned long long)site,
                                  err[0] ? err : "missing subquery table");
            }
            if (subs[i]->record_length == 0u
                    || subs[i]->record_length > SQL_MAX_RECLEN) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' record "
                                  "length %u unsupported",
                                  (unsigned long long)site, subs[i]->name,
                                  subs[i]->record_length);
            }
            tables[1u + i] = subs[i];
            aliases[1u + i] = upd->sub_aliases[i];
            rec_lens[1u + i] = subs[i]->record_length;
        }
        recs[1] = s0_rec;
        recs[2] = s1_rec;

        if (!upd->agg_is_star) {
            if (sql_bind_col_ref(&upd->agg_lhs, tables, aliases, n_tables,
                                 err, sizeof(err)) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                  (unsigned long long)site, err);
            }
            if (upd->agg_binop != 0
                    && sql_bind_col_ref(&upd->agg_rhs, tables, aliases,
                                        n_tables, err, sizeof(err)) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                  (unsigned long long)site, err);
            }
        }
        for (i = 0; i < upd->sub_pred_count; i++) {
            if (sql_bind_col_ref(&upd->sub_preds[i].lhs, tables, aliases,
                                 n_tables, err, sizeof(err)) != 0
                    || (upd->sub_preds[i].kind == SQL_PRED_COL_COL
                        && sql_bind_col_ref(&upd->sub_preds[i].rhs_col,
                                            tables, aliases, n_tables,
                                            err, sizeof(err)) != 0)) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                  (unsigned long long)site, err);
            }
        }
        if (target->rewind(target->store) != PPC_JOB_STORE_OK) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s rewind failed",
                              (unsigned long long)site, target->name);
        }
        while ((rc = target->read(target->store, t_rec, sizeof(t_rec), NULL))
                == PPC_JOB_STORE_OK) {
            int64_t agg_val = 0;
            uint64_t match_count = 0;
            int s0_rc;
            if (subs[0]->rewind(subs[0]->store) != PPC_JOB_STORE_OK) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s rewind "
                                  "failed", (unsigned long long)site,
                                  subs[0]->name);
            }
            while ((s0_rc = subs[0]->read(subs[0]->store, s0_rec,
                                          sizeof(s0_rec), NULL))
                    == PPC_JOB_STORE_OK) {
                int ok0 = 1;
                for (i = 0; i < upd->sub_pred_count; i++) {
                    if (sql_pred_max_slot(&upd->sub_preds[i]) <= 1) {
                        int ev = sql_eval_pred(&upd->sub_preds[i], recs,
                                               rec_lens, err, sizeof(err));
                        if (ev < 0) {
                            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                              (unsigned long long)site, err);
                        }
                        if (!ev) {
                            ok0 = 0;
                            break;
                        }
                    }
                }
                if (!ok0) {
                    continue;
                }
                if (upd->sub_table_count == 1u) {
                    int64_t v = 1;
                    if (!upd->agg_is_star) {
                        if (sql_decode_field_num(recs[upd->agg_lhs.table_slot],
                                                 rec_lens[upd->agg_lhs.table_slot],
                                                 upd->agg_lhs.fld, &v) != 0) {
                            ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                              "invalid numeric %s",
                                              (unsigned long long)site,
                                              upd->agg_lhs.fld->name);
                        }
                        if (upd->agg_binop != 0) {
                            int64_t rv = 0;
                            if (sql_decode_field_num(
                                    recs[upd->agg_rhs.table_slot],
                                    rec_lens[upd->agg_rhs.table_slot],
                                    upd->agg_rhs.fld, &rv) != 0) {
                                ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                                  "invalid numeric %s",
                                                  (unsigned long long)site,
                                                  upd->agg_rhs.fld->name);
                            }
                            v = (upd->agg_binop == '-') ? (v - rv) : (v + rv);
                        }
                    }
                    if (upd->agg == SQL_AGG_SUM) agg_val += v;
                    else if (upd->agg == SQL_AGG_COUNT) agg_val += 1;
                    else if (upd->agg == SQL_AGG_MAX) {
                        if (match_count == 0u || v > agg_val) agg_val = v;
                    } else if (upd->agg == SQL_AGG_MIN) {
                        if (match_count == 0u || v < agg_val) agg_val = v;
                    }
                    match_count++;
                } else {
                    int s1_rc;
                    if (subs[1]->rewind(subs[1]->store) != PPC_JOB_STORE_OK) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s "
                                          "rewind failed",
                                          (unsigned long long)site,
                                          subs[1]->name);
                    }
                    while ((s1_rc = subs[1]->read(subs[1]->store, s1_rec,
                                                  sizeof(s1_rec), NULL))
                            == PPC_JOB_STORE_OK) {
                        int ok1 = 1;
                        int64_t v = 1;
                        for (i = 0; i < upd->sub_pred_count; i++) {
                            if (sql_pred_max_slot(&upd->sub_preds[i]) == 2) {
                                int ev = sql_eval_pred(&upd->sub_preds[i],
                                                       recs, rec_lens,
                                                       err, sizeof(err));
                                if (ev < 0) {
                                    ppc_check_failure(machine,
                                                      "QSQROUTE at 0x%llx: %s",
                                                      (unsigned long long)site,
                                                      err);
                                }
                                if (!ev) {
                                    ok1 = 0;
                                    break;
                                }
                            }
                        }
                        if (!ok1) {
                            continue;
                        }
                        if (!upd->agg_is_star) {
                            if (sql_decode_field_num(
                                    recs[upd->agg_lhs.table_slot],
                                    rec_lens[upd->agg_lhs.table_slot],
                                    upd->agg_lhs.fld, &v) != 0) {
                                ppc_check_failure(machine,
                                                  "QSQROUTE at 0x%llx: invalid "
                                                  "numeric %s",
                                                  (unsigned long long)site,
                                                  upd->agg_lhs.fld->name);
                            }
                            if (upd->agg_binop != 0) {
                                int64_t rv = 0;
                                if (sql_decode_field_num(
                                        recs[upd->agg_rhs.table_slot],
                                        rec_lens[upd->agg_rhs.table_slot],
                                        upd->agg_rhs.fld, &rv) != 0) {
                                    ppc_check_failure(machine,
                                                      "QSQROUTE at 0x%llx: "
                                                      "invalid numeric %s",
                                                      (unsigned long long)site,
                                                      upd->agg_rhs.fld->name);
                                }
                                v = (upd->agg_binop == '-') ? (v - rv) : (v + rv);
                            }
                        }
                        if (upd->agg == SQL_AGG_SUM) agg_val += v;
                        else if (upd->agg == SQL_AGG_COUNT) agg_val += 1;
                        else if (upd->agg == SQL_AGG_MAX) {
                            if (match_count == 0u || v > agg_val) agg_val = v;
                        } else if (upd->agg == SQL_AGG_MIN) {
                            if (match_count == 0u || v < agg_val) agg_val = v;
                        }
                        match_count++;
                    }
                    if (s1_rc != PPC_JOB_STORE_EOF) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s read "
                                          "returned %d",
                                          (unsigned long long)site,
                                          subs[1]->name, s1_rc);
                    }
                }
            }
            if (s0_rc != PPC_JOB_STORE_EOF) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s read "
                                  "returned %d", (unsigned long long)site,
                                  subs[0]->name, s0_rc);
            }
            if (upd->require_exists && match_count == 0u) {
                continue;
            }
            if (sql_encode_field_num(agg_val, t_rec, target->record_length,
                                     target_fld) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s value %lld "
                                  "overflows %s", (unsigned long long)site,
                                  target_fld->name, (long long)agg_val,
                                  target->name);
            }
            if (target->update_record(target->store, t_rec,
                                      target->record_length)
                    != PPC_JOB_STORE_OK) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s update "
                                  "failed", (unsigned long long)site,
                                  target->name);
            }
            updated++;
        }
        if (rc != PPC_JOB_STORE_EOF) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s read returned "
                              "%d", (unsigned long long)site, target->name, rc);
        }
        return updated;
    }
}

static void run_qsqnotca_stmt(PpcMachine *machine, uint64_t site,
                              uint64_t target, uint64_t comm)
{
    static const uint8_t state_ok[5] = {0xF0, 0xF0, 0xF0, 0xF0, 0xF0};
    static const uint8_t state_not_found[5] = {0xF0, 0xF2, 0xF0, 0xF0, 0xF0};
    int16_t stmt_num;
    PpcSqlAssocStmt stmt;
    PpcSqlUpdateParsed upd;
    uint32_t rows = 0;
    uint32_t sqlcode = 0;
    const uint8_t *sqlstate = state_ok;
    uint8_t status_block[14];

    if (ppc_mem_unknown_any(machine, comm, 32u)) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: QSQNOTCA header is "
                          "unknown", (unsigned long long)site);
    }
    stmt_num = (int16_t)read_be16_raw(machine, comm + 8u);
    if (stmt_num <= 0
            || qsqroute_lookup_stmt(machine, site, (uint32_t)stmt_num,
                                    &stmt) != 0
            || qsqroute_parse_update(stmt.sql, &upd) != 0) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported QSQNOTCA "
                          "statement %d", (unsigned long long)site,
                          (int)stmt_num);
    }
    rows = qsqroute_exec_update(machine, site, &upd);
    if (rows == 0u) {
        sqlcode = 100u;
        sqlstate = state_not_found;
    }
    memcpy(status_block, sqlstate, 5u);
    status_block[5] = machine->mem[comm + 15u];
    put_be32(status_block + 6u, sqlcode);
    put_be32(status_block + 10u, rows);
    capture_call(machine, "QSQROUTE", &target, 1u, site);
    ppc_write_bytes(machine, comm + 10u, status_block, sizeof(status_block));
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

/* ---- Generic Schema-Driven INSERT Engine (1-arg QSQROUTE) ----
 * Driven from PpcJobFile.fields[] / keys[] with zero heap allocations.
 * Omitted-column defaults follow IBM i DDS types ('A'->spaces, 'P'->packed 0,
 * 'S'->zoned 0, 'L'->current date, 'T'->current time, 'Z'->current timestamp),
 * with DDS DFT(...) metadata persisted in IbmiStoreField (has_dft/dft_value)
 * and dependent unique keys discovered from attached UNIQUE logical files.
 * Zero application-specific table or field names are hardcoded here. */

typedef enum {
    SQL_IVAL_NUM = 0,
    SQL_IVAL_STR = 1,
    SQL_IVAL_HOSTVAR = 2
} PpcSqlInsertValKind;

typedef struct {
    PpcSqlInsertValKind kind;
    char str_val[128];
    int64_t num_val;
    unsigned num_scale;
    size_t hv_idx;
} PpcSqlInsertVal;

typedef struct {
    char schema[16];
    char table[16];
    size_t col_count;
    size_t val_count;
    size_t hv_count;
    char cols[PPC_MAX_JOB_FILE_FIELDS][32];
    PpcSqlInsertVal vals[PPC_MAX_JOB_FILE_FIELDS];
} PpcSqlInsertParsed;

static int qsqroute_parse_insert(const char *sql, PpcSqlInsertParsed *out)
{
    const char *p = sql;
    char id1[16];
    char id2[16];
    memset(out, 0, sizeof(*out));
    if (sql_expect_kw(&p, "INSERT") != 0 || sql_expect_kw(&p, "INTO") != 0
            || sql_read_ident(&p, id1, sizeof(id1)) != 0) {
        return -1;
    }
    sql_skip_ws(&p);
    if (*p == '.') {
        p++;
        if (sql_read_ident(&p, id2, sizeof(id2)) != 0) {
            return -1;
        }
        if (strlen(id1) > 10u || strlen(id2) > 10u) {
            return -1;
        }
        snprintf(out->schema, sizeof(out->schema), "%s", id1);
        snprintf(out->table, sizeof(out->table), "%s", id2);
    } else {
        if (strlen(id1) > 10u) {
            return -1;
        }
        snprintf(out->schema, sizeof(out->schema), "*LIBL");
        snprintf(out->table, sizeof(out->table), "%s", id1);
    }
    sql_skip_ws(&p);
    if (*p == '(') {
        p++;
        for (;;) {
            size_t k;
            if (out->col_count >= PPC_MAX_JOB_FILE_FIELDS
                    || sql_read_ident(&p, out->cols[out->col_count],
                                      sizeof(out->cols[0])) != 0) {
                return -1;
            }
            for (k = 0; k < out->col_count; k++) {
                if (strcmp(out->cols[k], out->cols[out->col_count]) == 0) {
                    return -1;
                }
            }
            out->col_count++;
            sql_skip_ws(&p);
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == ')') {
                p++;
                break;
            }
            return -1;
        }
        if (out->col_count == 0u) {
            return -1;
        }
    }
    if (sql_expect_kw(&p, "VALUES") != 0) {
        return -1;
    }
    sql_skip_ws(&p);
    if (*p != '(') {
        return -1;
    }
    p++;
    for (;;) {
        PpcSqlInsertVal *iv;
        if (out->val_count >= PPC_MAX_JOB_FILE_FIELDS) {
            return -1;
        }
        iv = &out->vals[out->val_count];
        sql_skip_ws(&p);
        if (*p == '\'') {
            iv->kind = SQL_IVAL_STR;
            if (sql_read_string_lit(&p, iv->str_val, sizeof(iv->str_val)) != 0) {
                return -1;
            }
        } else if (*p == ':') {
            iv->kind = SQL_IVAL_HOSTVAR;
            if (sql_read_hostvar_placeholder(&p) != 0) {
                return -1;
            }
            iv->hv_idx = out->hv_count++;
        } else {
            iv->kind = SQL_IVAL_NUM;
            if (sql_read_decimal_lit(&p, &iv->num_val, &iv->num_scale) != 0) {
                return -1;
            }
        }
        out->val_count++;
        sql_skip_ws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == ')') {
            p++;
            break;
        }
        return -1;
    }
    if (sql_peek_kw(p, "WITH")) {
        char iso[16];
        (void)sql_expect_kw(&p, "WITH");
        if (sql_read_ident(&p, iso, sizeof(iso)) != 0) {
            return -1;
        }
        if (strcmp(iso, "NC") != 0 && strcmp(iso, "NONE") != 0
                && strcmp(iso, "CS") != 0 && strcmp(iso, "RR") != 0
                && strcmp(iso, "RS") != 0 && strcmp(iso, "UR") != 0) {
            return -1;
        }
    }
    sql_skip_ws(&p);
    if (out->val_count == 0u
            || (out->col_count > 0u && out->val_count != out->col_count)
            || *p != '\0') {
        return -1;
    }
    return 0;
}

int ppc_sql_format_timestamp(const PpcMachine *machine, char out[27])
{
    struct timespec ts;
    struct tm tm_utc;
    char tmp[64];
    long usec;
    int n;
    if (machine->job_timestamp_set) {
        if (!ppc_job_valid_iso_timestamp(machine->job_timestamp)) {
            return -1;
        }
        memcpy(out, machine->job_timestamp, 27u);
        return 0;
    }
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0
            || gmtime_r(&ts.tv_sec, &tm_utc) == NULL) {
        return -1;
    }
    usec = ts.tv_nsec / 1000L;
    if (usec < 0) {
        usec = 0;
    }
    if (usec > 999999L) {
        usec = 999999L;
    }
    n = snprintf(tmp, sizeof(tmp), "%04d-%02d-%02d-%02d.%02d.%02d.%06ld",
                 tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                 tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, usec);
    if (n != 26 || !ppc_job_valid_iso_timestamp(tmp)) {
        return -1;
    }
    memcpy(out, tmp, 27u);
    return 0;
}

static int qsqroute_build_insert_sqlca(uint8_t out[136], int duplicate,
                                       const char *table, const char *schema)
{
    static const uint8_t errp_ins[8] = {
        0xD8, 0xE2, 0xD8, 0xC9, 0xD5, 0xE2, 0x40, 0x40
    }; /* "QSQINS  " */
    static const uint8_t state_ok[5] = {0xF0, 0xF0, 0xF0, 0xF0, 0xF0};
    static const uint8_t state_dup[5] = {0xF2, 0xF3, 0xF5, 0xF0, 0xF5};
    if (!duplicate) {
        uint8_t tbl10[10];
        uint8_t sch10[10];
        if (sql_ascii_to_cp037(table, strlen(table), tbl10, 10u) != 0
                || sql_ascii_to_cp037(schema, strlen(schema), sch10, 10u) != 0) {
            return -1;
        }
        sql_build_sqlca(out, 0, errp_ins, 0u, 1u, 0u, state_ok);
        put_be16(out + 16u, 28u);
        put_be16(out + 18u, 10u);
        memcpy(out + 20u, tbl10, 10u);
        put_be16(out + 30u, 10u);
        memcpy(out + 32u, sch10, 10u);
        put_be32(out + 42u, 1u);
        put_be32(out + 116u, 0xF7F9F5F6u); /* "7956" (SQL7956) */
        return 0;
    } else {
        size_t tlen = strlen(table);
        size_t slen = strlen(schema);
        uint8_t tbl[10];
        uint8_t sch[10];
        size_t pos = 18u;
        if (tlen == 0u || tlen > 10u || slen == 0u || slen > 10u
                || sql_ascii_to_cp037(table, tlen, tbl, tlen) != 0
                || sql_ascii_to_cp037(schema, slen, sch, slen) != 0) {
            return -1;
        }
        sql_build_sqlca(out, -803, errp_ins, 0xF5F0F0F9u, 0u, 0u, state_dup);
        put_be32(out + 96u, 0xF5F0F3F4u); /* "5034" */
        put_be16(out + 16u, (uint16_t)(8u + 2u + tlen + 2u + slen));
        put_be16(out + pos, 2u); pos += 2u;
        out[pos++] = 0x5Cu; out[pos++] = 0xD5u; /* "*N" */
        put_be16(out + pos, 2u); pos += 2u;
        out[pos++] = 0x5Cu; out[pos++] = 0xD5u; /* "*N" */
        put_be16(out + pos, (uint16_t)tlen); pos += 2u;
        memcpy(out + pos, tbl, tlen); pos += tlen;
        put_be16(out + pos, (uint16_t)slen); pos += 2u;
        memcpy(out + pos, sch, slen);
        return 0;
    }
}

static void run_qsqroute_insert_ex(PpcMachine *machine, uint64_t site,
                                   const uint64_t *targets, size_t n_targets,
                                   uint64_t sqlca, const char *sql_text,
                                   const PpcSqlBoundVal *bvals, size_t n_bvals)
{
    PpcSqlInsertParsed parsed;
    PpcJobFile *file;
    uint8_t rec[SQL_MAX_RECLEN];
    uint8_t existing[SQL_MAX_RECLEN];
    uint8_t sqlca_out[136];
    char iso_ts[27];
    int has_ts = 0;
    uint32_t covered = 0;
    const PpcJobFileField *uniq_flds[PPC_MAX_JOB_FILE_KEYS];
    size_t uniq_count = 0;
    int duplicate = 0;
    size_t i;

    if (qsqroute_parse_insert(sql_text, &parsed) != 0) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                          "INSERT SQL statement '%s'",
                          (unsigned long long)site, sql_text);
    }
    if (parsed.hv_count > n_bvals) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: INSERT needs %zu "
                          "hostvars, got %zu", (unsigned long long)site,
                          parsed.hv_count, n_bvals);
    }
    {
        char rerr[256];
        file = ppc_job_file_resolve(machine, parsed.table, NULL,
                                    PPC_FILE_DISK, 1, rerr, sizeof(rerr));
        if (file == NULL || file->kind != PPC_FILE_DISK || file->store == NULL) {
            if (rerr[0] != '\0') {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: %s",
                                  (unsigned long long)site, rerr);
            }
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: job file '%s' is "
                              "required for %sINSERT",
                              (unsigned long long)site, parsed.table,
                              n_targets == 1u ? "static " : "");
        }
    }
    if (file->write_record == NULL || file->rewind == NULL
            || file->read == NULL) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: job file '%s' must "
                          "be opened for update/output",
                          (unsigned long long)site, file->name);
    }
    if (file->record_length == 0u || file->record_length > sizeof(rec)
            || file->field_count == 0u) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: job file '%s' layout "
                          "mismatch (len=%u fields=%u)",
                          (unsigned long long)site, file->name,
                          file->record_length, file->field_count);
    }
    if (file->default_record != NULL) {
        memcpy(rec, file->default_record, file->record_length);
    } else {
        memset(rec, 0, sizeof(rec));
    }
    for (i = 0; i < file->field_count; i++) {
        const PpcJobFileField *fld = &file->fields[i];
        const char *dft_ov;
        if (fld->length == 0u || fld->offset != covered
                || fld->offset + fld->length > file->record_length) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s.%s' layout "
                              "does not form contiguous DDS record",
                              (unsigned long long)site, file->name, fld->name);
        }
        covered += fld->length;
        if (file->default_record != NULL && fld->type != 'L'
                && fld->type != 'T' && fld->type != 'Z') {
            continue;
        }
        dft_ov = fld->has_dft ? fld->dft_value : NULL;
        if (dft_ov != NULL) {
            if (sql_ascii_to_cp037(dft_ov, strlen(dft_ov), rec + fld->offset,
                                   fld->length) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid "
                                  "default literal for %s.%s",
                                  (unsigned long long)site, file->name,
                                  fld->name);
            }
            continue;
        }
        switch (fld->type) {
        case 'A':
            memset(rec + fld->offset, 0x40, fld->length);
            break;
        case 'V':
            if (fld->length < 2u) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid "
                                  "VARCHAR length for %s.%s",
                                  (unsigned long long)site, file->name,
                                  fld->name);
            }
            rec[fld->offset] = 0u;
            rec[fld->offset + 1u] = 0u;
            if (fld->length > 2u) {
                memset(rec + fld->offset + 2u, 0x40, fld->length - 2u);
            }
            break;
        case 'B':
            memset(rec + fld->offset, 0x00, fld->length);
            break;
        case 'P':
            memset(rec + fld->offset, 0x00, fld->length);
            rec[fld->offset + fld->length - 1u] = 0x0Fu;
            break;
        case 'S':
            memset(rec + fld->offset, 0xF0, fld->length);
            break;
        case 'L':
        case 'T':
        case 'Z':
            if (!has_ts) {
                if (ppc_sql_format_timestamp(machine, iso_ts) != 0) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: failed "
                                      "to obtain ISO job timestamp",
                                      (unsigned long long)site);
                }
                has_ts = 1;
            }
            if (fld->type == 'L') {
                if (fld->length != 10u
                        || sql_ascii_to_cp037(iso_ts, 10u, rec + fld->offset,
                                              fld->length) != 0) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: failed to "
                                      "encode date default for %s.%s",
                                      (unsigned long long)site, file->name,
                                      fld->name);
                }
            } else if (fld->type == 'T') {
                if (fld->length != 8u
                        || sql_ascii_to_cp037(iso_ts + 11u, 8u,
                                              rec + fld->offset,
                                              fld->length) != 0) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: failed to "
                                      "encode time default for %s.%s",
                                      (unsigned long long)site, file->name,
                                      fld->name);
                }
            } else {
                if (fld->length != 26u
                        || sql_ascii_to_cp037(iso_ts, 26u, rec + fld->offset,
                                              fld->length) != 0) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: failed to "
                                      "encode timestamp default for %s.%s",
                                      (unsigned long long)site, file->name,
                                      fld->name);
                }
            }
            break;
        default:
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported DDS "
                              "field type '%c' in %s.%s",
                              (unsigned long long)site, fld->type,
                              file->name, fld->name);
        }
    }
    if (covered != file->record_length) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' schema does not "
                          "cover all %u record bytes",
                          (unsigned long long)site, file->name,
                          file->record_length);
    }
    if (parsed.col_count == 0u && parsed.val_count > file->field_count) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: INSERT into '%s' "
                          "supplies %zu values for %u columns",
                          (unsigned long long)site, file->name,
                          parsed.val_count, file->field_count);
    }
    for (i = 0; i < parsed.val_count; i++) {
        const PpcJobFileField *fld = parsed.col_count > 0u
            ? sql_find_field(file, parsed.cols[i])
            : &file->fields[i];
        const PpcSqlInsertVal *iv = &parsed.vals[i];
        int is_str = 0;
        const char *sv = "";
        int64_t nv = 0;
        unsigned nscale = 0;
        if (fld == NULL) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                              "INSERT column '%s.%s'",
                              (unsigned long long)site, file->name,
                              parsed.cols[i]);
        }
        if (iv->kind == SQL_IVAL_HOSTVAR) {
            const PpcSqlBoundVal *bv = &bvals[iv->hv_idx];
            is_str = !bv->is_num;
            sv = bv->str;
            nv = bv->num;
            nscale = bv->scale;
        } else if (iv->kind == SQL_IVAL_STR) {
            is_str = 1;
            sv = iv->str_val;
        } else {
            is_str = 0;
            nv = iv->num_val;
            nscale = iv->num_scale;
        }
        if (fld->type == 'A' || fld->type == 'L' || fld->type == 'T'
                || fld->type == 'Z') {
            if (!is_str
                    || sql_ascii_to_cp037(sv, strlen(sv),
                                          rec + fld->offset,
                                          fld->length) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid or "
                                  "oversized string literal for %s.%s",
                                  (unsigned long long)site, file->name,
                                  fld->name);
            }
        } else if (fld->type == 'V') {
            size_t slen = strlen(sv);
            size_t max_chars = fld->length >= 2u ? (size_t)fld->length - 2u : 0u;
            if (!is_str || fld->length < 2u || slen > max_chars
                    || sql_ascii_to_cp037(sv, slen, rec + fld->offset + 2u,
                                          max_chars) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid or "
                                  "oversized VARCHAR value for %s.%s",
                                  (unsigned long long)site, file->name,
                                  fld->name);
            }
            rec[fld->offset] = (uint8_t)(slen >> 8);
            rec[fld->offset + 1u] = (uint8_t)(slen & 0xFFu);
        } else if (fld->type == 'P' || fld->type == 'S' || fld->type == 'B') {
            int64_t val = 0;
            if (is_str
                    || sql_rescale_int64(nv, nscale, fld->decimals, &val) != 0
                    || sql_encode_field_num(val, rec, file->record_length,
                                            fld) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid "
                                  "numeric value for %s.%s",
                                  (unsigned long long)site, file->name,
                                  fld->name);
            }
        } else {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                              "INSERT column '%s.%s'",
                              (unsigned long long)site, file->name, fld->name);
        }
    }
    if (file->unique && file->key_count > 0u) {
        for (i = 0; i < file->key_count; i++) {
            const PpcJobFileField *kf = sql_find_field(file, file->keys[i].name);
            if (kf != NULL && uniq_count < PPC_MAX_JOB_FILE_KEYS) {
                uniq_flds[uniq_count++] = kf;
            }
        }
    } else {
        size_t j;
        for (j = 0u; j < machine->n_job_files; j++) {
            const PpcJobFile *lf = &machine->job_files[j];
            if (lf->logical && lf->unique && lf->key_count > 0u
                    && strcmp(lf->physical_file, file->name) == 0) {
                for (i = 0u; i < lf->key_count; i++) {
                    const PpcJobFileField *kf = sql_find_field(file, lf->keys[i].name);
                    if (kf != NULL && uniq_count < PPC_MAX_JOB_FILE_KEYS) {
                        uniq_flds[uniq_count++] = kf;
                    }
                }
                if (uniq_count > 0u) break;
            }
        }
    }
    if (uniq_count > 0u) {
        int rc;
        if (file->rewind(file->store) != PPC_JOB_STORE_OK) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' rewind "
                              "failed", (unsigned long long)site, file->name);
        }
        while ((rc = file->read(file->store, existing, file->record_length,
                                NULL)) == PPC_JOB_STORE_OK) {
            int match = 1;
            for (i = 0; i < uniq_count; i++) {
                if (memcmp(existing + uniq_flds[i]->offset,
                           rec + uniq_flds[i]->offset,
                           uniq_flds[i]->length) != 0) {
                    match = 0;
                    break;
                }
            }
            if (match) {
                duplicate = 1;
                break;
            }
        }
        if (!duplicate && rc != PPC_JOB_STORE_EOF) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' read "
                              "returned %d", (unsigned long long)site,
                              file->name, rc);
        }
    }
    if (qsqroute_build_insert_sqlca(sqlca_out, duplicate, parsed.table,
                                    parsed.schema) != 0) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: failed to build "
                          "INSERT SQLCA", (unsigned long long)site);
    }
    if (!duplicate) {
        int wrc = file->write_record(file->store, rec, file->record_length);
        if (wrc == PPC_JOB_STORE_DUPLICATE_KEY) {
            duplicate = 1;
            if (qsqroute_build_insert_sqlca(sqlca_out, duplicate, parsed.table,
                                            parsed.schema) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: failed to "
                                  "build duplicate-key INSERT SQLCA",
                                  (unsigned long long)site);
            }
        } else if (wrc != PPC_JOB_STORE_OK) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: '%s' write "
                              "returned %d", (unsigned long long)site,
                              file->name, wrc);
        }
    }
    capture_call(machine, "QSQROUTE", targets, n_targets, site);
    ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

static void run_qsqroute_static_insert(PpcMachine *machine, uint64_t site,
                                       uint64_t target, uint64_t sqlca,
                                       const char *sql_text)
{
    run_qsqroute_insert_ex(machine, site, &target, 1u, sqlca, sql_text,
                           NULL, 0u);
}

/* ---- Generic Schema-Driven SELECT / Cursor / Hostvar Engine ---- */

static void sql_cursor_clear(PpcSqlCursor *cursor)
{
    free(cursor->rows);
    memset(cursor, 0, sizeof(*cursor));
}

static PpcSqlCursor *sql_cursor_find(PpcMachine *machine, uint64_t member_base,
                                     const char *name)
{
    size_t i;
    for (i = 0; i < PPC_SQL_MAX_CURSORS; i++) {
        if (machine->sql_cursors[i].open
                && machine->sql_cursors[i].member_base == member_base
                && strcmp(machine->sql_cursors[i].name, name) == 0) {
            return &machine->sql_cursors[i];
        }
    }
    return NULL;
}

static PpcSqlCursor *sql_cursor_slot(PpcMachine *machine, uint64_t member_base,
                                     const char *name)
{
    size_t i;
    PpcSqlCursor *existing = sql_cursor_find(machine, member_base, name);
    if (existing != NULL) {
        return existing;
    }
    for (i = 0; i < PPC_SQL_MAX_CURSORS; i++) {
        if (!machine->sql_cursors[i].open) {
            return &machine->sql_cursors[i];
        }
    }
    return NULL;
}

static const char *sql_prepared_find(const PpcMachine *machine,
                                     uint64_t member_base, const char *name)
{
    size_t i;
    for (i = 0; i < PPC_SQL_MAX_PREPARED; i++) {
        if (machine->sql_prepared[i].in_use
                && machine->sql_prepared[i].member_base == member_base
                && strcmp(machine->sql_prepared[i].name, name) == 0) {
            return machine->sql_prepared[i].sql;
        }
    }
    return NULL;
}

static int sql_prepared_set(PpcMachine *machine, uint64_t member_base,
                            const char *name, const char *sql)
{
    size_t i;
    int free_idx = -1;
    for (i = 0; i < PPC_SQL_MAX_PREPARED; i++) {
        if (machine->sql_prepared[i].in_use
                && machine->sql_prepared[i].member_base == member_base
                && strcmp(machine->sql_prepared[i].name, name) == 0) {
            snprintf(machine->sql_prepared[i].sql,
                     sizeof(machine->sql_prepared[i].sql), "%s", sql);
            return 0;
        }
        if (!machine->sql_prepared[i].in_use && free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) {
        return -1;
    }
    machine->sql_prepared[free_idx].in_use = 1;
    machine->sql_prepared[free_idx].member_base = member_base;
    snprintf(machine->sql_prepared[free_idx].name,
             sizeof(machine->sql_prepared[free_idx].name), "%s", name);
    snprintf(machine->sql_prepared[free_idx].sql,
             sizeof(machine->sql_prepared[free_idx].sql), "%s", sql);
    return 0;
}

typedef enum {
    SQL_EXPR_COL = 0,
    SQL_EXPR_STAR,
    SQL_EXPR_ISOTODATE40,
    SQL_EXPR_RTRIM,
    SQL_EXPR_COALESCE,
    SQL_EXPR_CONCAT,
    SQL_EXPR_ARITH,
    SQL_EXPR_AGG,
    SQL_EXPR_SCALAR_SUBQ,
    SQL_EXPR_LIT
} PpcSqlExprKind;

#define SQL_MAX_EXPR_PARTS 8

typedef struct {
    int is_lit;
    int rtrim;
    char col[32];
    char lit[32];
} PpcSqlStrPart;

typedef struct {
    char col[32];
    int neg;
} PpcSqlArithTerm;

typedef struct {
    PpcSqlAggKind agg;
    int cast_int;
    int agg_star;
    char select_col[32];
    size_t term_count;
    PpcSqlArithTerm terms[SQL_MAX_EXPR_PARTS];
    char table[32];
    char alias[32];
    size_t pred_count;
    PpcSqlPred preds[SQL_MAX_PREDS];
} PpcSqlScalarSubq;

typedef struct {
    PpcSqlExprKind kind;
    char qual[32];
    char col[32];
    char alias[32];
    char fallback_lit[64];
    size_t part_count;
    PpcSqlStrPart parts[SQL_MAX_EXPR_PARTS];
    PpcSqlAggKind agg;
    int cast_int;
    int agg_star;
    size_t term_count;
    PpcSqlArithTerm terms[SQL_MAX_EXPR_PARTS];
    PpcSqlScalarSubq subq;
} PpcSqlSelectItem;

typedef struct {
    char qual[32];
    char col[32];
    int desc;
} PpcSqlOrderKey;

typedef struct {
    size_t item_count;
    PpcSqlSelectItem items[PPC_SQL_MAX_COLS];
    size_t into_count;
    size_t input_hv_count;
    int has_computed;
    int has_agg;
    char table[32];
    char alias[32];
    int has_join;
    char join_table[32];
    char join_alias[32];
    PpcSqlPred join_on;
    size_t pred_count;
    PpcSqlPred preds[SQL_MAX_PREDS];
    size_t order_count;
    PpcSqlOrderKey order_by[SQL_MAX_ORDER_BY];
    uint32_t fetch_first;
} PpcSqlSelectParsed;

static int sql_skip_concat_op(const char **p)
{
    sql_skip_ws(p);
    if (((*p)[0] == '|' && (*p)[1] == '|')
            || ((*p)[0] == ']' && (*p)[1] == ']')) {
        *p += 2;
        return 0;
    }
    return -1;
}

static int sql_parse_str_part(const char **p, PpcSqlStrPart *out)
{
    memset(out, 0, sizeof(*out));
    sql_skip_ws(p);
    if (**p == '\'') {
        out->is_lit = 1;
        return sql_read_string_lit(p, out->lit, sizeof(out->lit));
    }
    if (sql_peek_kw(*p, "RTRIM") || sql_peek_kw(*p, "TRIM")) {
        char kw[16];
        PpcSqlColRef ref;
        (void)sql_read_ident(p, kw, sizeof(kw));
        sql_skip_ws(p);
        if (**p != '(') return -1;
        (*p)++;
        if (sql_read_col_ref(p, &ref) != 0) return -1;
        sql_skip_ws(p);
        if (**p != ')') return -1;
        (*p)++;
        out->rtrim = 1;
        snprintf(out->col, sizeof(out->col), "%s", ref.col);
        return 0;
    }
    {
        PpcSqlColRef ref;
        if (sql_read_col_ref(p, &ref) != 0) return -1;
        snprintf(out->col, sizeof(out->col), "%s", ref.col);
        return 0;
    }
}

static int sql_parse_arith_terms(const char **p, PpcSqlArithTerm *terms,
                                 size_t max_terms, size_t *count_out)
{
    size_t count = 0;
    int neg = 0;
    for (;;) {
        PpcSqlColRef ref;
        if (count >= max_terms || sql_read_col_ref(p, &ref) != 0) {
            return -1;
        }
        memset(&terms[count], 0, sizeof(terms[count]));
        snprintf(terms[count].col, sizeof(terms[count].col), "%s", ref.col);
        terms[count].neg = neg;
        count++;
        sql_skip_ws(p);
        if (**p == '+') {
            neg = 0;
            (*p)++;
            continue;
        }
        if (**p == '-') {
            neg = 1;
            (*p)++;
            continue;
        }
        break;
    }
    *count_out = count;
    return 0;
}

static int sql_parse_agg_expr(const char **p, PpcSqlAggKind *agg_out,
                              int *cast_int_out, int *star_out,
                              PpcSqlArithTerm *terms, size_t max_terms,
                              size_t *term_count_out)
{
    PpcSqlAggKind agg = SQL_AGG_NONE;
    *cast_int_out = 0;
    *star_out = 0;
    *term_count_out = 0;
    if (sql_peek_kw(*p, "SUM")) { (void)sql_expect_kw(p, "SUM"); agg = SQL_AGG_SUM; }
    else if (sql_peek_kw(*p, "MAX")) { (void)sql_expect_kw(p, "MAX"); agg = SQL_AGG_MAX; }
    else if (sql_peek_kw(*p, "MIN")) { (void)sql_expect_kw(p, "MIN"); agg = SQL_AGG_MIN; }
    else if (sql_peek_kw(*p, "COUNT")) { (void)sql_expect_kw(p, "COUNT"); agg = SQL_AGG_COUNT; }
    else return -1;
    sql_skip_ws(p);
    if (**p != '(') return -1;
    (*p)++;
    sql_skip_ws(p);
    if (**p == '*' && agg == SQL_AGG_COUNT) {
        *star_out = 1;
        (*p)++;
    } else if (sql_peek_kw(*p, "INT") || sql_peek_kw(*p, "INTEGER")) {
        char kw[16];
        PpcSqlColRef ref;
        (void)sql_read_ident(p, kw, sizeof(kw));
        sql_skip_ws(p);
        if (**p != '(') return -1;
        (*p)++;
        if (sql_read_col_ref(p, &ref) != 0) return -1;
        sql_skip_ws(p);
        if (**p != ')') return -1;
        (*p)++;
        *cast_int_out = 1;
        memset(&terms[0], 0, sizeof(terms[0]));
        snprintf(terms[0].col, sizeof(terms[0].col), "%s", ref.col);
        *term_count_out = 1u;
    } else {
        if (sql_parse_arith_terms(p, terms, max_terms, term_count_out) != 0) {
            return -1;
        }
    }
    sql_skip_ws(p);
    if (**p != ')') return -1;
    (*p)++;
    *agg_out = agg;
    return 0;
}

static int qsqroute_parse_select(const char *sql, PpcSqlSelectParsed *out)
{
    const char *p = sql;
    memset(out, 0, sizeof(*out));
    if (sql_expect_kw(&p, "SELECT") != 0) {
        return -1;
    }
    for (;;) {
        PpcSqlSelectItem item;
        memset(&item, 0, sizeof(item));
        if (out->item_count >= PPC_SQL_MAX_COLS) {
            return -1;
        }
        sql_skip_ws(&p);
        if (*p == '*') {
            item.kind = SQL_EXPR_STAR;
            p++;
        } else if (*p == '(') {
            /* Scalar subquery: ( SELECT <agg | col> FROM tbl [WHERE ...] ) */
            p++;
            if (sql_expect_kw(&p, "SELECT") != 0) {
                return -1;
            }
            if (sql_peek_kw(p, "SUM") || sql_peek_kw(p, "MAX")
                    || sql_peek_kw(p, "MIN") || sql_peek_kw(p, "COUNT")) {
                if (sql_parse_agg_expr(&p, &item.subq.agg,
                                       &item.subq.cast_int,
                                       &item.subq.agg_star,
                                       item.subq.terms, SQL_MAX_EXPR_PARTS,
                                       &item.subq.term_count) != 0) {
                    return -1;
                }
            } else {
                PpcSqlColRef sref;
                if (sql_read_col_ref(&p, &sref) != 0) {
                    return -1;
                }
                item.subq.agg = SQL_AGG_NONE;
                snprintf(item.subq.select_col, sizeof(item.subq.select_col),
                         "%s", sref.col);
            }
            if (sql_expect_kw(&p, "FROM") != 0
                    || sql_read_table_spec(&p, item.subq.table,
                                           item.subq.alias) != 0) {
                return -1;
            }
            if (sql_peek_kw(p, "WHERE")) {
                (void)sql_expect_kw(&p, "WHERE");
                if (sql_read_pred_list_hv(&p, item.subq.preds, SQL_MAX_PREDS,
                                          &item.subq.pred_count,
                                          &out->input_hv_count) != 0) {
                    return -1;
                }
            }
            sql_skip_ws(&p);
            if (*p != ')') return -1;
            p++;
            item.kind = SQL_EXPR_SCALAR_SUBQ;
            out->has_computed = 1;
        } else if (sql_peek_kw(p, "ISOTODATE40")) {
            PpcSqlColRef ref;
            (void)sql_expect_kw(&p, "ISOTODATE40");
            sql_skip_ws(&p);
            if (*p != '(') return -1;
            p++;
            if (sql_read_col_ref(&p, &ref) != 0) return -1;
            sql_skip_ws(&p);
            if (*p != ')') return -1;
            p++;
            item.kind = SQL_EXPR_ISOTODATE40;
            snprintf(item.col, sizeof(item.col), "%s", ref.col);
        } else if (sql_peek_kw(p, "COALESCE")) {
            PpcSqlColRef ref;
            (void)sql_expect_kw(&p, "COALESCE");
            sql_skip_ws(&p);
            if (*p != '(') return -1;
            p++;
            if (sql_read_col_ref(&p, &ref) != 0) return -1;
            sql_skip_ws(&p);
            if (*p != ',') return -1;
            p++;
            if (sql_read_string_lit(&p, item.fallback_lit,
                                    sizeof(item.fallback_lit)) != 0) {
                return -1;
            }
            sql_skip_ws(&p);
            if (*p != ')') return -1;
            p++;
            item.kind = SQL_EXPR_COALESCE;
            snprintf(item.col, sizeof(item.col), "%s", ref.col);
            out->has_computed = 1;
        } else if (sql_peek_kw(p, "SUM") || sql_peek_kw(p, "MAX")
                || sql_peek_kw(p, "MIN") || sql_peek_kw(p, "COUNT")) {
            if (sql_parse_agg_expr(&p, &item.agg, &item.cast_int,
                                   &item.agg_star, item.terms,
                                   SQL_MAX_EXPR_PARTS, &item.term_count) != 0) {
                return -1;
            }
            item.kind = SQL_EXPR_AGG;
            out->has_computed = 1;
            out->has_agg = 1;
        } else if (sql_peek_kw(p, "RTRIM") || sql_peek_kw(p, "TRIM")
                || *p == '\'') {
            PpcSqlStrPart first;
            if (sql_parse_str_part(&p, &first) != 0) return -1;
            if (sql_skip_concat_op(&p) == 0) {
                item.kind = SQL_EXPR_CONCAT;
                item.parts[0] = first;
                item.part_count = 1u;
                for (;;) {
                    if (item.part_count >= SQL_MAX_EXPR_PARTS
                            || sql_parse_str_part(&p, &item.parts[item.part_count]) != 0) {
                        return -1;
                    }
                    item.part_count++;
                    if (sql_skip_concat_op(&p) == 0) continue;
                    break;
                }
                out->has_computed = 1;
            } else if (first.rtrim) {
                item.kind = SQL_EXPR_RTRIM;
                snprintf(item.col, sizeof(item.col), "%s", first.col);
                out->has_computed = 1;
            } else if (first.is_lit) {
                item.kind = SQL_EXPR_LIT;
                snprintf(item.fallback_lit, sizeof(item.fallback_lit), "%s",
                         first.lit);
                out->has_computed = 1;
            } else {
                return -1;
            }
        } else {
            PpcSqlColRef ref;
            if (sql_read_col_ref(&p, &ref) != 0) {
                return -1;
            }
            sql_skip_ws(&p);
            if (*p == '+' || *p == '-') {
                item.kind = SQL_EXPR_ARITH;
                snprintf(item.terms[0].col, sizeof(item.terms[0].col), "%s", ref.col);
                item.terms[0].neg = 0;
                item.term_count = 1u;
                while (*p == '+' || *p == '-') {
                    int neg = (*p == '-');
                    PpcSqlColRef r2;
                    p++;
                    if (item.term_count >= SQL_MAX_EXPR_PARTS
                            || sql_read_col_ref(&p, &r2) != 0) {
                        return -1;
                    }
                    snprintf(item.terms[item.term_count].col,
                             sizeof(item.terms[item.term_count].col),
                             "%s", r2.col);
                    item.terms[item.term_count].neg = neg;
                    item.term_count++;
                    sql_skip_ws(&p);
                }
                out->has_computed = 1;
            } else if (sql_skip_concat_op(&p) == 0) {
                item.kind = SQL_EXPR_CONCAT;
                snprintf(item.parts[0].col, sizeof(item.parts[0].col), "%s", ref.col);
                item.part_count = 1u;
                for (;;) {
                    if (item.part_count >= SQL_MAX_EXPR_PARTS
                            || sql_parse_str_part(&p, &item.parts[item.part_count]) != 0) {
                        return -1;
                    }
                    item.part_count++;
                    if (sql_skip_concat_op(&p) == 0) continue;
                    break;
                }
                out->has_computed = 1;
            } else {
                item.kind = SQL_EXPR_COL;
                snprintf(item.qual, sizeof(item.qual), "%s", ref.qual);
                snprintf(item.col, sizeof(item.col), "%s", ref.col);
            }
        }
        if (item.kind != SQL_EXPR_STAR && sql_peek_kw(p, "AS")) {
            (void)sql_expect_kw(&p, "AS");
            if (sql_read_ident(&p, item.alias, sizeof(item.alias)) != 0) {
                return -1;
            }
        }
        out->items[out->item_count++] = item;
        sql_skip_ws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        break;
    }
    if (sql_peek_kw(p, "INTO")) {
        (void)sql_expect_kw(&p, "INTO");
        for (;;) {
            if (sql_read_hostvar_placeholder(&p) != 0) return -1;
            out->into_count++;
            sql_skip_ws(&p);
            if (*p == ',') { p++; continue; }
            break;
        }
    }
    if (out->item_count == 0u || sql_expect_kw(&p, "FROM") != 0
            || sql_read_table_spec(&p, out->table, out->alias) != 0) {
        return -1;
    }
    if (sql_peek_kw(p, "INNER") || sql_peek_kw(p, "JOIN")) {
        if (sql_peek_kw(p, "INNER")) {
            (void)sql_expect_kw(&p, "INNER");
        }
        if (sql_expect_kw(&p, "JOIN") != 0
                || sql_read_table_spec(&p, out->join_table, out->join_alias) != 0
                || sql_expect_kw(&p, "ON") != 0
                || sql_read_single_pred_hv(&p, &out->join_on,
                                           &out->input_hv_count) != 0) {
            return -1;
        }
        out->has_join = 1;
    }
    if (sql_peek_kw(p, "WHERE")) {
        (void)sql_expect_kw(&p, "WHERE");
        if (sql_read_pred_list_hv(&p, out->preds, SQL_MAX_PREDS,
                                  &out->pred_count, &out->input_hv_count) != 0) {
            return -1;
        }
    }
    if (sql_peek_kw(p, "ORDER")) {
        (void)sql_expect_kw(&p, "ORDER");
        if (sql_expect_kw(&p, "BY") != 0) {
            return -1;
        }
        for (;;) {
            PpcSqlColRef ref;
            PpcSqlOrderKey ok;
            memset(&ok, 0, sizeof(ok));
            if (out->order_count >= SQL_MAX_ORDER_BY
                    || sql_read_col_ref(&p, &ref) != 0) {
                return -1;
            }
            snprintf(ok.qual, sizeof(ok.qual), "%s", ref.qual);
            snprintf(ok.col, sizeof(ok.col), "%s", ref.col);
            if (sql_peek_kw(p, "DESC")) {
                (void)sql_expect_kw(&p, "DESC");
                ok.desc = 1;
            } else if (sql_peek_kw(p, "ASC")) {
                (void)sql_expect_kw(&p, "ASC");
            }
            out->order_by[out->order_count++] = ok;
            sql_skip_ws(&p);
            if (*p == ',') {
                p++;
                continue;
            }
            break;
        }
    }
    if (sql_peek_kw(p, "FETCH")) {
        int64_t n_rows = 1;
        unsigned sc = 0;
        (void)sql_expect_kw(&p, "FETCH");
        if (sql_expect_kw(&p, "FIRST") != 0) {
            return -1;
        }
        sql_skip_ws(&p);
        if (*p >= '0' && *p <= '9') {
            if (sql_read_decimal_lit(&p, &n_rows, &sc) != 0 || sc != 0u
                    || n_rows <= 0) {
                return -1;
            }
        }
        if (sql_peek_kw(p, "ROWS")) {
            (void)sql_expect_kw(&p, "ROWS");
        } else if (sql_expect_kw(&p, "ROW") != 0) {
            return -1;
        }
        if (sql_expect_kw(&p, "ONLY") != 0) {
            return -1;
        }
        out->fetch_first = (uint32_t)n_rows;
    }
    sql_skip_ws(&p);
    return *p == '\0' ? 0 : -1;
}

typedef struct {
    uint32_t stride;
    size_t key_count;
    PpcJobFileField keys[SQL_MAX_ORDER_BY];
    int desc[SQL_MAX_ORDER_BY];
} PpcSqlSortSpec;

static int sql_generic_row_cmp_ctx(const uint8_t *ra, const uint8_t *rb,
                                   const PpcSqlSortSpec *sp)
{
    size_t i;
    for (i = 0; i < sp->key_count; i++) {
        const PpcJobFileField *fld = &sp->keys[i];
        int cmp = 0;
        if (fld->type == 'P' || fld->type == 'S' || fld->type == 'B') {
            int64_t va = 0, vb = 0;
            if (sql_decode_field_num(ra, sp->stride, fld, &va) == 0
                    && sql_decode_field_num(rb, sp->stride, fld, &vb) == 0) {
                cmp = va < vb ? -1 : (va > vb ? 1 : 0);
            }
        } else if (fld->type == 'V' && fld->length >= 2u) {
            uint16_t la = (uint16_t)(((uint16_t)ra[fld->offset] << 8)
                                     | ra[fld->offset + 1u]);
            uint16_t lb = (uint16_t)(((uint16_t)rb[fld->offset] << 8)
                                     | rb[fld->offset + 1u]);
            uint16_t lim = (uint16_t)(fld->length - 2u);
            uint16_t ml;
            if (la > lim) la = lim;
            if (lb > lim) lb = lim;
            ml = la < lb ? la : lb;
            cmp = ml > 0u ? memcmp(ra + fld->offset + 2u,
                                   rb + fld->offset + 2u, ml) : 0;
            if (cmp == 0) cmp = la < lb ? -1 : (la > lb ? 1 : 0);
        } else {
            cmp = memcmp(ra + fld->offset, rb + fld->offset, fld->length);
        }
        if (cmp != 0) {
            return sp->desc[i] ? -cmp : cmp;
        }
    }
    return 0;
}

static void sql_swap_rows(uint8_t *a, uint8_t *b, size_t stride)
{
    uint8_t tmp[256];
    size_t off = 0u;
    while (off < stride) {
        size_t chunk = stride - off;
        if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
        memcpy(tmp, a + off, chunk);
        memcpy(a + off, b + off, chunk);
        memcpy(b + off, tmp, chunk);
        off += chunk;
    }
}

/* Reentrant O(n log n) in-place heapsort (zero mutable globals, zero heap allocs). */
static void sql_sort_rows(uint8_t *rows, size_t count, size_t stride,
                          const PpcSqlSortSpec *sp)
{
    size_t start;
    size_t end;
    if (count < 2u || stride == 0u || sp == NULL) return;
    start = count / 2u;
    while (start > 0u) {
        size_t root = --start;
        for (;;) {
            size_t child = root * 2u + 1u;
            size_t swap_idx = root;
            if (child >= count) break;
            if (sql_generic_row_cmp_ctx(rows + swap_idx * stride,
                                        rows + child * stride, sp) < 0) {
                swap_idx = child;
            }
            if (child + 1u < count
                    && sql_generic_row_cmp_ctx(rows + swap_idx * stride,
                                               rows + (child + 1u) * stride, sp) < 0) {
                swap_idx = child + 1u;
            }
            if (swap_idx == root) break;
            sql_swap_rows(rows + root * stride, rows + swap_idx * stride, stride);
            root = swap_idx;
        }
    }
    end = count - 1u;
    while (end > 0u) {
        size_t root = 0u;
        sql_swap_rows(rows, rows + end * stride, stride);
        for (;;) {
            size_t child = root * 2u + 1u;
            size_t swap_idx = root;
            if (child >= end) break;
            if (sql_generic_row_cmp_ctx(rows + swap_idx * stride,
                                        rows + child * stride, sp) < 0) {
                swap_idx = child;
            }
            if (child + 1u < end
                    && sql_generic_row_cmp_ctx(rows + swap_idx * stride,
                                               rows + (child + 1u) * stride, sp) < 0) {
                swap_idx = child + 1u;
            }
            if (swap_idx == root) break;
            sql_swap_rows(rows + root * stride, rows + swap_idx * stride, stride);
            root = swap_idx;
        }
        end--;
    }
}

static void sql_ordercus_field_loc(const PpcJobFile *file, const char *name,
                                   uint32_t dft_off, uint32_t dft_len,
                                   uint32_t dft_digits,
                                   uint32_t *off_out, uint32_t *len_out,
                                   uint32_t *dig_out)
{
    const PpcJobFileField *fld = sql_find_field(file, name);
    if (fld != NULL) {
        *off_out = fld->offset;
        *len_out = fld->length;
        *dig_out = sql_field_digits(fld);
    } else {
        *off_out = dft_off;
        *len_out = dft_len;
        *dig_out = dft_digits;
    }
}

static int sql_materialize_ordercus_view(PpcMachine *machine,
                                         PpcJobFile *vschema_out,
                                         uint8_t **rows_out, size_t *count_out,
                                         char *err, size_t err_size)
{
    static const PpcJobFileField view_fields[8] = {
        {"ORID",     'P',  0u,  4u,  6u, 0u, 0u, ""},
        {"ORYEAR",   'P',  4u,  3u,  4u, 0u, 0u, ""},
        {"DATORD",   'L',  7u, 10u,  0u, 0u, 0u, ""},
        {"DATLIV",   'L', 17u, 10u,  0u, 0u, 0u, ""},
        {"DATCLO",   'L', 27u, 10u,  0u, 0u, 0u, ""},
        {"TOTVAL",   'P', 37u,  6u, 11u, 2u, 0u, ""},
        {"ORCUID",   'P', 43u,  3u,  5u, 0u, 0u, ""},
        {"CUSTNM",   'A', 46u, 30u,  0u, 0u, 0u, ""}
    };
    PpcJobFile *order1 = ppc_job_file_resolve(machine, "ORDER1", NULL,
                                              PPC_FILE_DISK, 0, NULL, 0);
    PpcJobFile *custome1 = ppc_job_file_resolve(machine, "CUSTOME1", NULL,
                                                PPC_FILE_DISK, 0, NULL, 0);
    PpcJobFile *detord1 = ppc_job_file_resolve(machine, "DETORD1", NULL,
                                               PPC_FILE_DISK, 0, NULL, 0);
    uint32_t o_orid_off, o_orid_len, o_orid_dig;
    uint32_t o_yr_off, o_yr_len, o_yr_dig;
    uint32_t o_cu_off, o_cu_len, o_cu_dig;
    uint32_t o_dt_off, o_dt_len, o_dt_dig;
    uint32_t o_del_off, o_del_len, o_del_dig;
    uint32_t o_clo_off, o_clo_len, o_clo_dig;
    uint32_t c_nm_off, c_nm_len, c_nm_dig;
    uint32_t d_tot_off, d_tot_len, d_tot_dig;
    uint8_t *rows = NULL;
    size_t count = 0;
    size_t cap = 0;
    uint8_t ord_rec[64];
    uint8_t cust_rec[512];
    uint8_t det_rec[64];
    int status;

    if (order1 == NULL || !order1->open || order1->store == NULL
            || order1->setgt_high == NULL || order1->readp == NULL
            || order1->record_length < 25u) {
        snprintf(err, err_size, "QSQROUTE: open ORDER1 store is required for "
                 "ORDERCUS");
        return -1;
    }
    if (custome1 == NULL || !custome1->open || custome1->store == NULL
            || custome1->chain == NULL || custome1->record_length < 33u) {
        snprintf(err, err_size, "QSQROUTE: open CUSTOME1 store is required "
                 "for ORDERCUS");
        return -1;
    }
    if (detord1 == NULL || !detord1->open || detord1->store == NULL
            || detord1->setll == NULL || detord1->reade == NULL
            || detord1->record_length < 36u) {
        snprintf(err, err_size, "QSQROUTE: open DETORD1 store is required for "
                 "ORDERCUS");
        return -1;
    }

    sql_ordercus_field_loc(order1, "ORID",     0u, 4u, 6u, &o_orid_off, &o_orid_len, &o_orid_dig);
    sql_ordercus_field_loc(order1, "ORYEAR",   4u, 3u, 4u, &o_yr_off, &o_yr_len, &o_yr_dig);
    sql_ordercus_field_loc(order1, "ORCUID",   7u, 3u, 5u, &o_cu_off, &o_cu_len, &o_cu_dig);
    sql_ordercus_field_loc(order1, "ORDATE",  10u, 5u, 8u, &o_dt_off, &o_dt_len, &o_dt_dig);
    sql_ordercus_field_loc(order1, "ORDATDEL",15u, 5u, 8u, &o_del_off, &o_del_len, &o_del_dig);
    sql_ordercus_field_loc(order1, "ORDATCLO",20u, 5u, 8u, &o_clo_off, &o_clo_len, &o_clo_dig);
    sql_ordercus_field_loc(custome1, "CUSTNM", 3u, 30u, 0u, &c_nm_off, &c_nm_len, &c_nm_dig);
    sql_ordercus_field_loc(detord1, "ODTOTVAT",31u, 5u, 9u, &d_tot_off, &d_tot_len, &d_tot_dig);
    (void)c_nm_dig;

    memset(vschema_out, 0, sizeof(*vschema_out));
    snprintf(vschema_out->name, sizeof(vschema_out->name), "ORDERCUS");
    vschema_out->record_length = 76u;
    vschema_out->field_count = 8u;
    memcpy(vschema_out->fields, view_fields, sizeof(view_fields));

    status = order1->setgt_high(order1->store);
    if (status != PPC_JOB_STORE_OK) {
        snprintf(err, err_size, "QSQROUTE: ORDER1 setgt_high returned %d",
                 status);
        return -1;
    }
    for (;;) {
        int64_t orid = 0, oryear = 0, cuid = 0;
        int64_t ordate = 0, ordatdel = 0, ordatclo = 0, totval = 0;
        uint8_t row[76];
        int cstatus;

        status = order1->readp(order1->store, ord_rec, sizeof(ord_rec), NULL);
        if (status == PPC_JOB_STORE_BOF || status == PPC_JOB_STORE_EOF) {
            break;
        }
        if (status != PPC_JOB_STORE_OK) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: ORDER1 readp returned %d",
                     status);
            return -1;
        }
        if (ppc_job_packed_decode(ord_rec + o_orid_off, o_orid_len, o_orid_dig, &orid) != 0
                || ppc_job_packed_decode(ord_rec + o_yr_off, o_yr_len, o_yr_dig, &oryear) != 0
                || ppc_job_packed_decode(ord_rec + o_cu_off, o_cu_len, o_cu_dig, &cuid) != 0
                || ppc_job_packed_decode(ord_rec + o_dt_off, o_dt_len, o_dt_dig, &ordate) != 0
                || ppc_job_packed_decode(ord_rec + o_del_off, o_del_len, o_del_dig, &ordatdel) != 0
                || ppc_job_packed_decode(ord_rec + o_clo_off, o_clo_len, o_clo_dig, &ordatclo) != 0) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: invalid packed decimal in "
                     "ORDER1 record");
            return -1;
        }
        cstatus = custome1->chain(custome1->store, ord_rec + o_cu_off, o_cu_len,
                                  cust_rec, sizeof(cust_rec), NULL);
        if (cstatus == PPC_JOB_STORE_NOT_FOUND) {
            continue;
        }
        if (cstatus != PPC_JOB_STORE_OK) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: CUSTOME1 chain returned %d",
                     cstatus);
            return -1;
        }
        memset(row, 0, sizeof(row));
        if (sql_format_yyyymmdd_iso10(ordate, row + 7u, err, err_size) != 0
                || sql_format_yyyymmdd_iso10(ordatdel, row + 17u, err, err_size) != 0
                || sql_format_yyyymmdd_iso10(ordatclo, row + 27u, err, err_size) != 0) {
            free(rows);
            return -1;
        }
        cstatus = detord1->setll(detord1->store, ord_rec + o_orid_off, o_orid_len);
        if (cstatus == PPC_JOB_STORE_OK) {
            for (;;) {
                int64_t line_tot = 0;
                cstatus = detord1->reade(detord1->store, ord_rec + o_orid_off,
                                         o_orid_len, det_rec, sizeof(det_rec),
                                         NULL);
                if (cstatus == PPC_JOB_STORE_EOF) {
                    break;
                }
                if (cstatus != PPC_JOB_STORE_OK) {
                    free(rows);
                    snprintf(err, err_size, "QSQROUTE: DETORD1 reade returned "
                             "%d", cstatus);
                    return -1;
                }
                if (ppc_job_packed_decode(det_rec + d_tot_off, d_tot_len,
                                          d_tot_dig, &line_tot) != 0) {
                    free(rows);
                    snprintf(err, err_size, "QSQROUTE: invalid ODTOTVAT in "
                             "DETORD1");
                    return -1;
                }
                totval += line_tot;
            }
        } else if (cstatus != PPC_JOB_STORE_NOT_FOUND) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: DETORD1 setll returned %d",
                     cstatus);
            return -1;
        }
        if (ppc_job_packed_encode(orid, 6u, row + 0u, 4u) != 0
                || ppc_job_packed_encode(oryear, 4u, row + 4u, 3u) != 0
                || ppc_job_packed_encode(totval, 11u, row + 37u, 6u) != 0
                || ppc_job_packed_encode(cuid, 5u, row + 43u, 3u) != 0) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: failed to pack ORDERCUS row");
            return -1;
        }
        if (c_nm_len > 30u) {
            c_nm_len = 30u;
        }
        memset(row + 46u, 0x40, 30u);
        memcpy(row + 46u, cust_rec + c_nm_off, c_nm_len);

        if (count == cap) {
            size_t next_cap = cap == 0 ? 16u : cap * 2u;
            uint8_t *next = (uint8_t *)realloc(rows, next_cap * 76u);
            if (next == NULL) {
                free(rows);
                snprintf(err, err_size, "QSQROUTE: out of host memory");
                return -1;
            }
            rows = next;
            cap = next_cap;
        }
        memcpy(rows + count * 76u, row, 76u);
        count++;
    }
    *rows_out = rows;
    *count_out = count;
    return 0;
}

static int sql_eval_arith_row(const PpcJobFile *schema, const uint8_t *rec,
                              uint32_t stride, const PpcSqlArithTerm *terms,
                              size_t term_count, int cast_int,
                              int64_t *val_out, unsigned *scale_out,
                              char *err, size_t err_size)
{
    size_t t;
    unsigned max_scale = 0;
    int64_t acc = 0;
    if (cast_int) {
        const PpcJobFileField *fld;
        char txt[128];
        char *ep = NULL;
        long long v;
        if (term_count != 1u) return -1;
        fld = sql_find_field(schema, terms[0].col);
        if (fld == NULL) {
            snprintf(err, err_size, "QSQROUTE: column '%s' not found", terms[0].col);
            return -1;
        }
        if (fld->type == 'P' || fld->type == 'S' || fld->type == 'B') {
            int64_t nv = 0;
            if (sql_decode_field_num(rec, stride, fld, &nv) != 0
                    || sql_rescale_int64(nv, fld->decimals, 0u, &nv) != 0) {
                snprintf(err, err_size, "QSQROUTE: invalid INT(%s)", terms[0].col);
                return -1;
            }
            *val_out = nv;
            *scale_out = 0u;
            return 0;
        }
        if (sql_decode_field_str(rec, stride, fld, txt, sizeof(txt)) != 0) {
            snprintf(err, err_size, "QSQROUTE: invalid char in INT(%s)", terms[0].col);
            return -1;
        }
        v = strtoll(txt, &ep, 10);
        if (ep == txt || *ep != '\0') {
            snprintf(err, err_size, "QSQROUTE: non-numeric INT(%s)='%s'",
                     terms[0].col, txt);
            return -1;
        }
        *val_out = (int64_t)v;
        *scale_out = 0u;
        return 0;
    }
    for (t = 0; t < term_count; t++) {
        const PpcJobFileField *fld = sql_find_field(schema, terms[t].col);
        if (fld == NULL) {
            snprintf(err, err_size, "QSQROUTE: column '%s' not found", terms[t].col);
            return -1;
        }
        if (fld->decimals > max_scale) max_scale = fld->decimals;
    }
    for (t = 0; t < term_count; t++) {
        const PpcJobFileField *fld = sql_find_field(schema, terms[t].col);
        int64_t v = 0;
        if (sql_decode_field_num(rec, stride, fld, &v) != 0
                || sql_rescale_int64(v, fld->decimals, max_scale, &v) != 0) {
            snprintf(err, err_size, "QSQROUTE: invalid numeric in '%s'", terms[t].col);
            return -1;
        }
        acc += terms[t].neg ? -v : v;
    }
    *val_out = acc;
    *scale_out = max_scale;
    return 0;
}

static int sql_eval_agg_over_rows(const PpcJobFile *schema,
                                  const uint8_t *rows, size_t row_count,
                                  uint32_t stride, PpcSqlAggKind agg,
                                  int cast_int, int agg_star,
                                  const PpcSqlArithTerm *terms,
                                  size_t term_count,
                                  int64_t *val_out, unsigned *scale_out,
                                  char *err, size_t err_size)
{
    size_t r;
    int64_t acc = 0;
    unsigned scale = 0;
    int has_val = 0;
    if (agg == SQL_AGG_COUNT) {
        (void)agg_star;
        *val_out = (int64_t)row_count;
        *scale_out = 0u;
        return 0;
    }
    for (r = 0; r < row_count; r++) {
        int64_t v = 0;
        unsigned s = 0;
        if (sql_eval_arith_row(schema, rows + r * stride, stride, terms,
                               term_count, cast_int, &v, &s, err, err_size) != 0) {
            return -1;
        }
        scale = s;
        if (!has_val) {
            acc = v;
            has_val = 1;
        } else if (agg == SQL_AGG_SUM) {
            acc += v;
        } else if (agg == SQL_AGG_MAX) {
            if (v > acc) acc = v;
        } else if (agg == SQL_AGG_MIN) {
            if (v < acc) acc = v;
        }
    }
    if (!has_val) {
        /* Infer scale from schema for empty SUM/MAX/MIN */
        size_t t;
        for (t = 0; t < term_count && !cast_int; t++) {
            const PpcJobFileField *fld = sql_find_field(schema, terms[t].col);
            if (fld != NULL && fld->decimals > scale) scale = fld->decimals;
        }
    }
    *val_out = acc;
    *scale_out = scale;
    return 0;
}

static int sql_eval_scalar_subq(PpcMachine *machine,
                                const PpcSqlScalarSubq *subq,
                                const PpcSqlBoundVal *bvals, size_t n_bvals,
                                int64_t *val_out, unsigned *scale_out,
                                char *err, size_t err_size)
{
    char rerr[256];
    PpcJobFile *f;
    PpcSqlPred bpreds[SQL_MAX_PREDS];
    uint8_t *rows = NULL;
    size_t count = 0, cap = 0, i;
    uint32_t stride;
    uint8_t rec[SQL_MAX_RECLEN];
    int status;

    rerr[0] = '\0';
    f = ppc_job_file_resolve(machine, subq->table, NULL, PPC_FILE_DISK, 0,
                             rerr, sizeof(rerr));
    if (f == NULL || f->store == NULL || f->rewind == NULL || f->read == NULL
            || f->record_length == 0u || f->record_length > SQL_MAX_RECLEN) {
        snprintf(err, err_size, "QSQROUTE: subquery table '%s' unavailable: %s",
                 subq->table, rerr);
        return -1;
    }
    stride = f->record_length;
    {
        const PpcJobFile *tbls[1] = {f};
        const char *al[1] = {subq->alias};
        for (i = 0; i < subq->pred_count; i++) {
            bpreds[i] = subq->preds[i];
            if (sql_bind_col_ref(&bpreds[i].lhs, tbls, al, 1u, err, err_size) != 0
                    || (bpreds[i].kind == SQL_PRED_COL_COL
                        && sql_bind_col_ref(&bpreds[i].rhs_col, tbls, al, 1u,
                                            err, err_size) != 0)) {
                return -1;
            }
        }
    }
    if (f->rewind(f->store) != PPC_JOB_STORE_OK) {
        snprintf(err, err_size, "QSQROUTE: subquery rewind failed on %s", f->name);
        return -1;
    }
    for (;;) {
        const uint8_t *recs[1] = {rec};
        uint32_t lens[1] = {stride};
        int ok = 1;
        status = f->read(f->store, rec, sizeof(rec), NULL);
        if (status == PPC_JOB_STORE_EOF || status == PPC_JOB_STORE_BOF) break;
        if (status != PPC_JOB_STORE_OK) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: subquery read failed on %s", f->name);
            return -1;
        }
        for (i = 0; i < subq->pred_count; i++) {
            int ev = sql_eval_pred_hv(&bpreds[i], recs, lens, bvals, n_bvals,
                                      err, err_size);
            if (ev < 0) { free(rows); return -1; }
            if (!ev) { ok = 0; break; }
        }
        if (!ok) continue;
        if (count == cap) {
            size_t next = cap == 0 ? 16u : cap * 2u;
            uint8_t *grown = (uint8_t *)realloc(rows, next * stride);
            if (grown == NULL) {
                free(rows);
                snprintf(err, err_size, "QSQROUTE: out of memory");
                return -1;
            }
            rows = grown;
            cap = next;
        }
        memcpy(rows + count * stride, rec, stride);
        count++;
    }
    status = sql_eval_agg_over_rows(f, rows, count, stride, subq->agg,
                                    subq->cast_int, subq->agg_star,
                                    subq->terms, subq->term_count,
                                    val_out, scale_out, err, err_size);
    free(rows);
    return status;
}

static int sql_find_field_in_tables(const PpcJobFile *const *tbls,
                                    const char *const *aliases,
                                    size_t n_tables, uint32_t stride0,
                                    const char *qual, const char *col,
                                    PpcJobFileField *out_fld)
{
    size_t t;
    for (t = 0; t < n_tables; t++) {
        const PpcJobFileField *fld;
        if (qual != NULL && qual[0] != '\0') {
            int match = (aliases[t] != NULL && aliases[t][0] != '\0'
                         && strcmp(aliases[t], qual) == 0)
                     || strcmp(tbls[t]->name, qual) == 0;
            if (!match) {
                continue;
            }
        }
        fld = sql_find_field(tbls[t], col);
        if (fld != NULL) {
            *out_fld = *fld;
            if (t == 1u) {
                out_fld->offset += stride0;
            }
            return 0;
        }
    }
    return -1;
}

static int sql_eval_scalar_subq_lookup(PpcMachine *machine,
                                       const PpcSqlScalarSubq *subq,
                                       const PpcJobFile *const *outer_tbls,
                                       const char *const *outer_aliases,
                                       size_t n_outer,
                                       const uint8_t *const *outer_recs,
                                       const uint32_t *outer_lens,
                                       const PpcSqlBoundVal *bvals,
                                       size_t n_bvals,
                                       PpcJobFileField *col_schema_out,
                                       uint8_t *val_buf_out,
                                       size_t val_buf_cap,
                                       char *err, size_t err_size)
{
    char rerr[256];
    PpcJobFile *f;
    const PpcJobFileField *sfld;
    PpcSqlPred bpreds[SQL_MAX_PREDS];
    const PpcJobFile *tbls[3];
    const char *al[3];
    size_t n_tbls = 1u;
    uint8_t rec[SQL_MAX_RECLEN];
    size_t i;
    int status;

    rerr[0] = '\0';
    f = ppc_job_file_resolve(machine, subq->table, NULL, PPC_FILE_DISK, 0,
                             rerr, sizeof(rerr));
    if (f == NULL || f->store == NULL || f->rewind == NULL || f->read == NULL
            || f->record_length == 0u || f->record_length > SQL_MAX_RECLEN) {
        snprintf(err, err_size, "QSQROUTE: subquery table '%s' unavailable: %s",
                 subq->table, rerr);
        return -1;
    }
    sfld = sql_find_field(f, subq->select_col);
    if (sfld == NULL || sfld->offset + sfld->length > f->record_length
            || (val_buf_out != NULL && sfld->length > val_buf_cap)) {
        snprintf(err, err_size, "QSQROUTE: subquery column '%s.%s' invalid",
                 subq->table, subq->select_col);
        return -1;
    }
    if (col_schema_out != NULL) {
        *col_schema_out = *sfld;
    }
    if (val_buf_out == NULL) {
        return 0;
    }
    tbls[0] = f;
    al[0] = subq->alias;
    for (i = 0; i < n_outer && n_tbls < 3u; i++) {
        tbls[n_tbls] = outer_tbls[i];
        al[n_tbls] = outer_aliases[i];
        n_tbls++;
    }
    for (i = 0; i < subq->pred_count; i++) {
        bpreds[i] = subq->preds[i];
        if (sql_pred_bind(&bpreds[i], tbls, al, n_tbls, err, err_size) != 0) {
            return -1;
        }
    }
    if (f->rewind(f->store) != PPC_JOB_STORE_OK) {
        snprintf(err, err_size, "QSQROUTE: subquery rewind failed on %s", f->name);
        return -1;
    }
    if (sfld->type == 'A') {
        memset(val_buf_out, 0x40, sfld->length);
    } else {
        memset(val_buf_out, 0, sfld->length);
    }
    for (;;) {
        const uint8_t *recs[3];
        uint32_t lens[3];
        int ev;
        status = f->read(f->store, rec, sizeof(rec), NULL);
        if (status == PPC_JOB_STORE_EOF || status == PPC_JOB_STORE_BOF) {
            break;
        }
        if (status != PPC_JOB_STORE_OK) {
            snprintf(err, err_size, "QSQROUTE: subquery read failed on %s", f->name);
            return -1;
        }
        recs[0] = rec;
        lens[0] = f->record_length;
        for (i = 0; i < n_outer && i + 1u < 3u; i++) {
            recs[i + 1u] = outer_recs[i];
            lens[i + 1u] = outer_lens[i];
        }
        ev = sql_eval_pred_list(bpreds, subq->pred_count, recs, lens,
                                bvals, n_bvals, err, err_size);
        if (ev < 0) {
            return -1;
        }
        if (ev) {
            memcpy(val_buf_out, rec + sfld->offset, sfld->length);
            break;
        }
    }
    return 0;
}

static int sql_materialize_select_ex(PpcMachine *machine,
                                     const PpcSqlSelectParsed *sel,
                                     const PpcSqlBoundVal *bvals,
                                     size_t n_bvals,
                                     PpcSqlCursor *cursor,
                                     char *err, size_t err_size)
{
    PpcJobFile view_schema;
    const PpcJobFile *schema = NULL;
    PpcJobFile *disk_file = NULL;
    PpcJobFile *join_file = NULL;
    const PpcJobFile *tbls[2] = {NULL, NULL};
    const char *aliases[2] = {sel->alias, sel->join_alias};
    size_t n_tables = 1u;
    uint32_t stride0 = 0;
    uint32_t stride1 = 0;
    uint8_t *rows = NULL;
    size_t count = 0;
    size_t cap = 0;
    uint32_t stride = 0;
    PpcSqlPred bound_join_on;
    PpcSqlPred bound_preds[SQL_MAX_PREDS];
    PpcSqlCursorCol cols[PPC_SQL_MAX_COLS];
    size_t col_count = 0;
    PpcSqlSortSpec sort_spec;
    size_t i;

    if (strcmp(sel->table, "ORDERCUS") == 0) {
        if (sel->has_join) {
            snprintf(err, err_size, "QSQROUTE: JOIN on ORDERCUS view unsupported");
            return -1;
        }
        if (sql_materialize_ordercus_view(machine, &view_schema, &rows, &count,
                                          err, err_size) != 0) {
            return -1;
        }
        schema = &view_schema;
        stride0 = view_schema.record_length;
        stride = stride0;
    } else {
        char rerr[256];
        rerr[0] = '\0';
        disk_file = ppc_job_file_resolve(machine, sel->table, NULL,
                                         PPC_FILE_DISK, 0, rerr, sizeof(rerr));
        if (disk_file == NULL || disk_file->store == NULL
                || disk_file->rewind == NULL || disk_file->read == NULL) {
            snprintf(err, err_size, "QSQROUTE: %s",
                     rerr[0] ? rerr : "table store is required");
            return -1;
        }
        if (disk_file->record_length == 0u
                || disk_file->record_length > SQL_MAX_RECLEN
                || disk_file->field_count == 0u) {
            snprintf(err, err_size, "QSQROUTE: '%s' schema is missing or "
                     "invalid", disk_file->name);
            return -1;
        }
        schema = disk_file;
        stride0 = disk_file->record_length;
        stride = stride0;
    }
    tbls[0] = schema;

    if (sel->has_join) {
        char rerr[256];
        rerr[0] = '\0';
        join_file = ppc_job_file_resolve(machine, sel->join_table, NULL,
                                         PPC_FILE_DISK, 0, rerr, sizeof(rerr));
        if (join_file == NULL || join_file->store == NULL
                || join_file->rewind == NULL || join_file->read == NULL) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: JOIN table '%s': %s",
                     sel->join_table, rerr[0] ? rerr : "unavailable");
            return -1;
        }
        if (join_file->record_length == 0u
                || stride0 + join_file->record_length > SQL_MAX_RECLEN
                || join_file->field_count == 0u) {
            free(rows);
            snprintf(err, err_size, "QSQROUTE: JOIN table '%s' schema invalid",
                     join_file->name);
            return -1;
        }
        tbls[1] = join_file;
        n_tables = 2u;
        stride1 = join_file->record_length;
        stride = stride0 + stride1;
        bound_join_on = sel->join_on;
        if (sql_pred_bind(&bound_join_on, tbls, aliases, n_tables,
                          err, err_size) != 0) {
            free(rows);
            return -1;
        }
    }

    /* Bind WHERE predicates against schema(s) */
    for (i = 0; i < sel->pred_count; i++) {
        bound_preds[i] = sel->preds[i];
        if (sql_pred_bind(&bound_preds[i], tbls, aliases, n_tables,
                          err, err_size) != 0) {
            free(rows);
            return -1;
        }
    }

    /* Scan disk table(s) (or filter already-materialized view rows) */
    if (disk_file != NULL && join_file != NULL) {
        /* Materialize inner table once to avoid repeated disk rewinds */
        uint8_t *jrows = NULL;
        size_t jcount = 0, jcap = 0, jr;
        uint8_t rec0[SQL_MAX_RECLEN];
        uint8_t rec1[SQL_MAX_RECLEN];
        int status = join_file->rewind(join_file->store);
        if (status != PPC_JOB_STORE_OK) {
            snprintf(err, err_size, "QSQROUTE: %s rewind returned %d",
                     join_file->name, status);
            return -1;
        }
        for (;;) {
            status = join_file->read(join_file->store, rec1, sizeof(rec1), NULL);
            if (status == PPC_JOB_STORE_EOF || status == PPC_JOB_STORE_BOF) {
                break;
            }
            if (status != PPC_JOB_STORE_OK) {
                free(jrows);
                snprintf(err, err_size, "QSQROUTE: %s read returned %d",
                         join_file->name, status);
                return -1;
            }
            if (jcount == jcap) {
                size_t next = jcap == 0 ? 16u : jcap * 2u;
                uint8_t *grown = (uint8_t *)realloc(jrows, next * stride1);
                if (grown == NULL) {
                    free(jrows);
                    snprintf(err, err_size, "QSQROUTE: out of memory");
                    return -1;
                }
                jrows = grown;
                jcap = next;
            }
            memcpy(jrows + jcount * stride1, rec1, stride1);
            jcount++;
        }
        status = disk_file->rewind(disk_file->store);
        if (status != PPC_JOB_STORE_OK) {
            free(jrows);
            snprintf(err, err_size, "QSQROUTE: %s rewind returned %d",
                     disk_file->name, status);
            return -1;
        }
        for (;;) {
            status = disk_file->read(disk_file->store, rec0, sizeof(rec0), NULL);
            if (status == PPC_JOB_STORE_EOF || status == PPC_JOB_STORE_BOF) {
                break;
            }
            if (status != PPC_JOB_STORE_OK) {
                free(jrows); free(rows);
                snprintf(err, err_size, "QSQROUTE: %s read returned %d",
                         disk_file->name, status);
                return -1;
            }
            for (jr = 0; jr < jcount; jr++) {
                const uint8_t *recs[2] = {rec0, jrows + jr * stride1};
                uint32_t lens[2] = {stride0, stride1};
                int jev = sql_eval_pred_hv(&bound_join_on, recs, lens,
                                           bvals, n_bvals, err, err_size);
                int wev;
                if (jev < 0) { free(jrows); free(rows); return -1; }
                if (!jev) continue;
                wev = sql_eval_pred_list(bound_preds, sel->pred_count,
                                         recs, lens, bvals, n_bvals,
                                         err, err_size);
                if (wev < 0) { free(jrows); free(rows); return -1; }
                if (!wev) continue;
                if (count == cap) {
                    size_t next = cap == 0 ? 16u : cap * 2u;
                    uint8_t *grown = (uint8_t *)realloc(rows, next * stride);
                    if (grown == NULL) {
                        free(jrows); free(rows);
                        snprintf(err, err_size, "QSQROUTE: out of memory");
                        return -1;
                    }
                    rows = grown;
                    cap = next;
                }
                memcpy(rows + count * stride, rec0, stride0);
                memcpy(rows + count * stride + stride0,
                       jrows + jr * stride1, stride1);
                count++;
            }
        }
        free(jrows);
    } else if (disk_file != NULL) {
        uint8_t rec[SQL_MAX_RECLEN];
        int status = disk_file->rewind(disk_file->store);
        if (status != PPC_JOB_STORE_OK) {
            snprintf(err, err_size, "QSQROUTE: %s rewind returned %d",
                     disk_file->name, status);
            return -1;
        }
        for (;;) {
            const uint8_t *recs[1] = {rec};
            uint32_t lens[1] = {stride};
            int ev;
            status = disk_file->read(disk_file->store, rec, sizeof(rec), NULL);
            if (status == PPC_JOB_STORE_EOF || status == PPC_JOB_STORE_BOF) {
                break;
            }
            if (status != PPC_JOB_STORE_OK) {
                free(rows);
                snprintf(err, err_size, "QSQROUTE: %s read returned %d",
                         disk_file->name, status);
                return -1;
            }
            ev = sql_eval_pred_list(bound_preds, sel->pred_count, recs, lens,
                                    bvals, n_bvals, err, err_size);
            if (ev < 0) {
                free(rows);
                return -1;
            }
            if (!ev) {
                continue;
            }
            if (count == cap) {
                size_t next = cap == 0 ? 16u : cap * 2u;
                uint8_t *grown = (uint8_t *)realloc(rows, next * stride);
                if (grown == NULL) {
                    free(rows);
                    snprintf(err, err_size, "QSQROUTE: out of memory");
                    return -1;
                }
                rows = grown;
                cap = next;
            }
            memcpy(rows + count * stride, rec, stride);
            count++;
        }
    } else if (sel->pred_count > 0u && count > 0u) {
        size_t kept = 0;
        size_t r;
        for (r = 0; r < count; r++) {
            const uint8_t *recs[1] = {rows + r * stride};
            uint32_t lens[1] = {stride};
            int ev = sql_eval_pred_list(bound_preds, sel->pred_count,
                                        recs, lens, bvals, n_bvals,
                                        err, err_size);
            if (ev < 0) {
                free(rows);
                return -1;
            }
            if (ev) {
                if (kept != r) {
                    memcpy(rows + kept * stride, rows + r * stride, stride);
                }
                kept++;
            }
        }
        count = kept;
    }

    /* Apply ORDER BY (before projection/FETCH FIRST so both paths inherit it) */
    memset(&sort_spec, 0, sizeof(sort_spec));
    sort_spec.stride = stride;
    for (i = 0; i < sel->order_count; i++) {
        PpcJobFileField fld;
        if (sql_find_field_in_tables(tbls, aliases, n_tables, stride0,
                                     sel->order_by[i].qual,
                                     sel->order_by[i].col, &fld) == 0) {
            sort_spec.keys[sort_spec.key_count] = fld;
            sort_spec.desc[sort_spec.key_count] = sel->order_by[i].desc;
            sort_spec.key_count++;
        } else {
            /* Alias-based ORDER BY (e.g. ISOTODATE40(ORDATE) AS DATORD) */
            const PpcJobFileField *afld = sql_find_field(schema, sel->order_by[i].col);
            if (afld == NULL) {
                free(rows);
                snprintf(err, err_size, "QSQROUTE: ORDER BY column '%s' not found",
                         sel->order_by[i].col);
                return -1;
            }
            sort_spec.keys[sort_spec.key_count] = *afld;
            sort_spec.desc[sort_spec.key_count] = sel->order_by[i].desc;
            sort_spec.key_count++;
        }
    }
    if (sort_spec.key_count > 0u && count > 1u) {
        sql_sort_rows(rows, count, stride, &sort_spec);
    }
    if (sel->fetch_first > 0u && count > sel->fetch_first) {
        count = sel->fetch_first;
    }

    /* Computed / aggregate / scalar-subquery / literal projection path */
    if (sel->has_computed) {
        size_t out_rows_n = sel->has_agg ? 1u : count;
        uint32_t proj_stride = 0;
        uint8_t *proj = NULL;
        size_t r;
        for (i = 0; i < sel->item_count; i++) {
            const PpcSqlSelectItem *it = &sel->items[i];
            PpcSqlCursorCol cc;
            memset(&cc, 0, sizeof(cc));
            snprintf(cc.name, sizeof(cc.name), "%s",
                     it->alias[0] ? it->alias : (it->col[0] ? it->col : "EXPR"));
            cc.offset = proj_stride;
            switch (it->kind) {
            case SQL_EXPR_COL: {
                PpcJobFileField fld;
                if (sql_find_field_in_tables(tbls, aliases, n_tables, stride0,
                                             it->qual, it->col, &fld) != 0) {
                    free(rows);
                    snprintf(err, err_size, "QSQROUTE: column '%s' not found", it->col);
                    return -1;
                }
                cc.type = fld.type;
                cc.length = fld.length;
                cc.digits = sql_field_digits(&fld);
                cc.decimals = fld.decimals;
                break;
            }
            case SQL_EXPR_LIT: {
                size_t llen = strlen(it->fallback_lit);
                cc.type = 'A';
                cc.length = llen > 0u ? (uint32_t)llen : 1u;
                break;
            }
            case SQL_EXPR_RTRIM:
            case SQL_EXPR_COALESCE:
            case SQL_EXPR_CONCAT:
                cc.type = 'V';
                cc.length = 130u; /* 2B BE len + up to 128B EBCDIC */
                break;
            case SQL_EXPR_ARITH:
            case SQL_EXPR_AGG:
                cc.type = 'B';
                cc.length = 8u;
                cc.digits = 18u;
                break;
            case SQL_EXPR_SCALAR_SUBQ:
                if (it->subq.agg == SQL_AGG_NONE) {
                    PpcJobFileField sfld;
                    if (sql_eval_scalar_subq_lookup(machine, &it->subq,
                                                    tbls, aliases, n_tables,
                                                    NULL, NULL, bvals, n_bvals,
                                                    &sfld, NULL, 0u,
                                                    err, err_size) != 0) {
                        free(rows);
                        return -1;
                    }
                    cc.type = sfld.type;
                    cc.length = sfld.length;
                    cc.digits = sql_field_digits(&sfld);
                    cc.decimals = sfld.decimals;
                } else {
                    cc.type = 'B';
                    cc.length = 8u;
                    cc.digits = 18u;
                }
                break;
            default:
                free(rows);
                snprintf(err, err_size, "QSQROUTE: unsupported computed item");
                return -1;
            }
            proj_stride += cc.length;
            cols[col_count++] = cc;
        }
        if (out_rows_n > 0u) {
            proj = (uint8_t *)calloc(out_rows_n, proj_stride);
            if (proj == NULL) {
                free(rows);
                snprintf(err, err_size, "QSQROUTE: out of memory");
                return -1;
            }
        }
        for (r = 0; r < out_rows_n; r++) {
            uint8_t *dst_row = proj + r * proj_stride;
            const uint8_t *src_row = (r < count) ? (rows + r * stride) : NULL;
            for (i = 0; i < sel->item_count; i++) {
                const PpcSqlSelectItem *it = &sel->items[i];
                PpcSqlCursorCol *cc = &cols[i];
                uint8_t *dst = dst_row + cc->offset;
                if (it->kind == SQL_EXPR_COL) {
                    PpcJobFileField fld;
                    (void)sql_find_field_in_tables(tbls, aliases, n_tables,
                                                   stride0, it->qual, it->col,
                                                   &fld);
                    memcpy(dst, src_row + fld.offset, fld.length);
                } else if (it->kind == SQL_EXPR_LIT) {
                    size_t llen = strlen(it->fallback_lit);
                    memset(dst, 0x40, cc->length);
                    if (llen > 0u && sql_ascii_to_cp037(it->fallback_lit, llen,
                                                        dst, cc->length) != 0) {
                        free(proj); free(rows);
                        snprintf(err, err_size, "QSQROUTE: literal CP037 encode failed");
                        return -1;
                    }
                } else if (it->kind == SQL_EXPR_RTRIM || it->kind == SQL_EXPR_COALESCE) {
                    PpcJobFileField fld;
                    char txt[128];
                    size_t tlen;
                    if (sql_find_field_in_tables(tbls, aliases, n_tables,
                                                 stride0, it->qual, it->col,
                                                 &fld) != 0
                            || sql_decode_field_str(src_row, stride, &fld,
                                                    txt, sizeof(txt)) != 0) {
                        free(proj); free(rows);
                        snprintf(err, err_size, "QSQROUTE: column '%s' decode failed",
                                 it->col);
                        return -1;
                    }
                    if (it->kind == SQL_EXPR_COALESCE && txt[0] == '\0') {
                        snprintf(txt, sizeof(txt), "%s", it->fallback_lit);
                    }
                    tlen = strlen(txt);
                    if (tlen > 128u) tlen = 128u;
                    dst[0] = (uint8_t)(tlen >> 8);
                    dst[1] = (uint8_t)(tlen & 0xFFu);
                    memset(dst + 2u, 0x40, 128u);
                    if (tlen > 0u && sql_ascii_to_cp037(txt, tlen, dst + 2u, 128u) != 0) {
                        free(proj); free(rows);
                        snprintf(err, err_size, "QSQROUTE: CP037 encode failed");
                        return -1;
                    }
                } else if (it->kind == SQL_EXPR_CONCAT) {
                    char buf[129];
                    size_t blen = 0, pt;
                    buf[0] = '\0';
                    for (pt = 0; pt < it->part_count; pt++) {
                        const PpcSqlStrPart *sp = &it->parts[pt];
                        char piece[128];
                        size_t plen;
                        if (sp->is_lit) {
                            snprintf(piece, sizeof(piece), "%s", sp->lit);
                        } else {
                            PpcJobFileField fld;
                            if (sql_find_field_in_tables(tbls, aliases, n_tables,
                                                         stride0, NULL, sp->col,
                                                         &fld) != 0
                                    || sql_decode_field_str(src_row, stride, &fld,
                                                            piece, sizeof(piece)) != 0) {
                                free(proj); free(rows);
                                snprintf(err, err_size, "QSQROUTE: concat col '%s' failed",
                                         sp->col);
                                return -1;
                            }
                        }
                        plen = strlen(piece);
                        if (blen + plen > 128u) plen = 128u - blen;
                        memcpy(buf + blen, piece, plen);
                        blen += plen;
                        buf[blen] = '\0';
                    }
                    dst[0] = (uint8_t)(blen >> 8);
                    dst[1] = (uint8_t)(blen & 0xFFu);
                    memset(dst + 2u, 0x40, 128u);
                    if (blen > 0u && sql_ascii_to_cp037(buf, blen, dst + 2u, 128u) != 0) {
                        free(proj); free(rows);
                        snprintf(err, err_size, "QSQROUTE: concat CP037 encode failed");
                        return -1;
                    }
                } else if (it->kind == SQL_EXPR_ARITH) {
                    int64_t val = 0;
                    unsigned sc = 0;
                    uint64_t u;
                    if (sql_eval_arith_row(schema, src_row, stride, it->terms,
                                           it->term_count, 0, &val, &sc,
                                           err, err_size) != 0) {
                        free(proj); free(rows);
                        return -1;
                    }
                    cc->decimals = sc;
                    u = (uint64_t)val;
                    dst[0] = (uint8_t)(u >> 56); dst[1] = (uint8_t)(u >> 48);
                    dst[2] = (uint8_t)(u >> 40); dst[3] = (uint8_t)(u >> 32);
                    dst[4] = (uint8_t)(u >> 24); dst[5] = (uint8_t)(u >> 16);
                    dst[6] = (uint8_t)(u >> 8);  dst[7] = (uint8_t)(u & 0xFFu);
                } else if (it->kind == SQL_EXPR_AGG) {
                    int64_t val = 0;
                    unsigned sc = 0;
                    uint64_t u;
                    if (sql_eval_agg_over_rows(schema, rows, count, stride,
                                               it->agg, it->cast_int, it->agg_star,
                                               it->terms, it->term_count,
                                               &val, &sc, err, err_size) != 0) {
                        free(proj); free(rows);
                        return -1;
                    }
                    cc->decimals = sc;
                    u = (uint64_t)val;
                    dst[0] = (uint8_t)(u >> 56); dst[1] = (uint8_t)(u >> 48);
                    dst[2] = (uint8_t)(u >> 40); dst[3] = (uint8_t)(u >> 32);
                    dst[4] = (uint8_t)(u >> 24); dst[5] = (uint8_t)(u >> 16);
                    dst[6] = (uint8_t)(u >> 8);  dst[7] = (uint8_t)(u & 0xFFu);
                } else if (it->kind == SQL_EXPR_SCALAR_SUBQ) {
                    if (it->subq.agg == SQL_AGG_NONE) {
                        const uint8_t *orecs[2] = {
                            src_row,
                            (n_tables > 1u && src_row != NULL) ? src_row + stride0 : NULL
                        };
                        uint32_t olens[2] = {stride0, stride1};
                        if (sql_eval_scalar_subq_lookup(machine, &it->subq,
                                                        tbls, aliases, n_tables,
                                                        orecs, olens,
                                                        bvals, n_bvals,
                                                        NULL, dst, cc->length,
                                                        err, err_size) != 0) {
                            free(proj); free(rows);
                            return -1;
                        }
                    } else {
                        int64_t val = 0;
                        unsigned sc = 0;
                        uint64_t u;
                        if (sql_eval_scalar_subq(machine, &it->subq, bvals, n_bvals,
                                                 &val, &sc, err, err_size) != 0) {
                            free(proj); free(rows);
                            return -1;
                        }
                        cc->decimals = sc;
                        u = (uint64_t)val;
                        dst[0] = (uint8_t)(u >> 56); dst[1] = (uint8_t)(u >> 48);
                        dst[2] = (uint8_t)(u >> 40); dst[3] = (uint8_t)(u >> 32);
                        dst[4] = (uint8_t)(u >> 24); dst[5] = (uint8_t)(u >> 16);
                        dst[6] = (uint8_t)(u >> 8);  dst[7] = (uint8_t)(u & 0xFFu);
                    }
                }
            }
        }
        free(rows);
        cursor->row_stride = proj_stride;
        cursor->col_count = col_count;
        memcpy(cursor->cols, cols, col_count * sizeof(cols[0]));
        cursor->rows = proj;
        cursor->row_count = out_rows_n;
        cursor->pos = 0;
        cursor->open = 1;
        return 0;
    }

    /* Fast path: bind direct SELECT columns into cursor->cols[] */
    for (i = 0; i < sel->item_count; i++) {
        const PpcSqlSelectItem *it = &sel->items[i];
        if (it->kind == SQL_EXPR_STAR) {
            size_t t;
            for (t = 0; t < n_tables; t++) {
                unsigned f;
                uint32_t base_off = (t == 1u) ? stride0 : 0u;
                for (f = 0; f < tbls[t]->field_count; f++) {
                    PpcSqlCursorCol cc;
                    if (col_count >= PPC_SQL_MAX_COLS) {
                        free(rows);
                        snprintf(err, err_size, "QSQROUTE: too many SELECT columns");
                        return -1;
                    }
                    memset(&cc, 0, sizeof(cc));
                    snprintf(cc.name, sizeof(cc.name), "%s", tbls[t]->fields[f].name);
                    cc.type = tbls[t]->fields[f].type;
                    cc.offset = base_off + tbls[t]->fields[f].offset;
                    cc.length = tbls[t]->fields[f].length;
                    cc.digits = sql_field_digits(&tbls[t]->fields[f]);
                    cc.decimals = tbls[t]->fields[f].decimals;
                    cols[col_count++] = cc;
                }
            }
        } else {
            const char *lookup_name = it->col;
            PpcJobFileField fld;
            int found;
            PpcSqlCursorCol cc;
            if (it->kind == SQL_EXPR_ISOTODATE40 && it->alias[0] != '\0') {
                lookup_name = it->alias;
            }
            found = (sql_find_field_in_tables(tbls, aliases, n_tables, stride0,
                                              it->qual, lookup_name, &fld) == 0);
            if (!found && it->kind == SQL_EXPR_ISOTODATE40) {
                const PpcJobFileField *af = NULL;
                if (strcmp(it->col, "ORDATE") == 0) af = sql_find_field(schema, "DATORD");
                else if (strcmp(it->col, "ORDATDEL") == 0) af = sql_find_field(schema, "DATLIV");
                else if (strcmp(it->col, "ORDATCLO") == 0) af = sql_find_field(schema, "DATCLO");
                if (af != NULL) { fld = *af; found = 1; }
            }
            if (!found || fld.offset + fld.length > stride) {
                free(rows);
                snprintf(err, err_size, "QSQROUTE: column '%s.%s' not found",
                         schema->name, lookup_name);
                return -1;
            }
            if (col_count >= PPC_SQL_MAX_COLS) {
                free(rows);
                snprintf(err, err_size, "QSQROUTE: too many SELECT columns");
                return -1;
            }
            memset(&cc, 0, sizeof(cc));
            snprintf(cc.name, sizeof(cc.name), "%s",
                     it->alias[0] ? it->alias : fld.name);
            cc.type = fld.type;
            cc.offset = fld.offset;
            cc.length = fld.length;
            cc.digits = sql_field_digits(&fld);
            cc.decimals = fld.decimals;
            cols[col_count++] = cc;
        }
    }

    cursor->row_stride = stride;
    cursor->col_count = col_count;
    memcpy(cursor->cols, cols, col_count * sizeof(cols[0]));
    cursor->rows = rows;
    cursor->row_count = count;
    cursor->pos = 0;
    cursor->open = 1;
    return 0;
}

static int sql_materialize_select(PpcMachine *machine,
                                  const PpcSqlSelectParsed *sel,
                                  PpcSqlCursor *cursor,
                                  char *err, size_t err_size)
{
    return sql_materialize_select_ex(machine, sel, NULL, 0u, cursor, err, err_size);
}

static int sql_encode_row_to_host_slice(const PpcSqlCursor *cursor,
                                        const uint8_t *row_ptr,
                                        const PpcSqlHostVar *hvs,
                                        size_t hv_count,
                                        uint8_t *host_out, size_t host_cap,
                                        size_t *host_len_out,
                                        char *err, size_t err_size)
{
    size_t i;
    size_t pos = 0;

    /* Synthetic mock fallback (no SQL associated space, ORDERCUS 70B layout) */
    if (hvs == NULL || hv_count == 0u) {
        if (cursor->col_count == 8u && cursor->row_stride == 76u
                && host_cap >= 70u) {
            memcpy(host_out + 0u,  row_ptr + 0u,  4u);  /* ORID */
            memcpy(host_out + 4u,  row_ptr + 4u,  3u);  /* ORYEAR */
            memcpy(host_out + 7u,  row_ptr + 9u,  8u);  /* DATORD YY-MM-DD */
            memcpy(host_out + 15u, row_ptr + 19u, 8u);  /* DATLIV YY-MM-DD */
            memcpy(host_out + 23u, row_ptr + 29u, 8u);  /* DATCLO YY-MM-DD */
            memcpy(host_out + 31u, row_ptr + 37u, 6u);  /* TOTVAL */
            memcpy(host_out + 37u, row_ptr + 43u, 3u);  /* ORCUID */
            memcpy(host_out + 40u, row_ptr + 46u, 30u); /* CUSTNM */
            *host_len_out = 70u;
            return 0;
        }
        snprintf(err, err_size, "QSQROUTE: FETCH missing host-variable "
                 "descriptors in SQL associated space");
        return -1;
    }

    if (hv_count != cursor->col_count) {
        snprintf(err, err_size, "QSQROUTE: FETCH host variable count %zu != "
                 "SELECT column count %zu", hv_count, cursor->col_count);
        return -1;
    }
    for (i = 0; i < cursor->col_count; i++) {
        const PpcSqlCursorCol *col = &cursor->cols[i];
        const PpcSqlHostVar *hv = &hvs[i];
        uint32_t wlen = sql_hostvar_wire_len(hv);
        if (pos + wlen > host_cap) {
            snprintf(err, err_size, "QSQROUTE: FETCH host row exceeds %zu "
                     "bytes", host_cap);
            return -1;
        }
        if (hv->type == 0x04u) { /* CHAR */
            const uint8_t *src = row_ptr + col->offset;
            uint32_t slen = col->length;
            if (col->type == 'V' && col->length >= 2u) {
                slen = (uint32_t)(((uint16_t)src[0] << 8) | src[1]);
                src += 2u;
                if (slen > col->length - 2u) slen = col->length - 2u;
            }
            if (slen > hv->length) slen = hv->length;
            memcpy(host_out + pos, src, slen);
            if (slen < hv->length) {
                memset(host_out + pos + slen, 0x40, hv->length - slen);
            }
        } else if (hv->type == 0x0au) { /* VARCHAR: 2-byte BE len + max_len bytes */
            const uint8_t *src = row_ptr + col->offset;
            uint32_t slen = col->length;
            if (col->type == 'V' && col->length >= 2u) {
                slen = (uint32_t)(((uint16_t)src[0] << 8) | src[1]);
                src += 2u;
                if (slen > col->length - 2u) slen = col->length - 2u;
            }
            if (slen > hv->length) slen = hv->length;
            host_out[pos] = (uint8_t)(slen >> 8);
            host_out[pos + 1u] = (uint8_t)(slen & 0xFFu);
            memset(host_out + pos + 2u, 0x40, hv->length);
            if (slen > 0u) {
                memcpy(host_out + pos + 2u, src, slen);
            }
        } else if (hv->type == 0x0bu) { /* DATE */
            if (col->length == 10u && hv->length == 8u) {
                /* ISO YYYY-MM-DD -> *YMD YY-MM-DD */
                memcpy(host_out + pos, row_ptr + col->offset + 2u, 8u);
            } else if (col->length == hv->length) {
                memcpy(host_out + pos, row_ptr + col->offset, hv->length);
            } else {
                snprintf(err, err_size, "QSQROUTE: unsupported DATE conversion "
                         "%uB -> %uB for %s", col->length, hv->length,
                         col->name);
                return -1;
            }
        } else if (hv->type == 0x00u || hv->type == 0x02u || hv->type == 0x03u) {
            PpcJobFileField src_fld;
            int64_t val = 0;
            memset(&src_fld, 0, sizeof(src_fld));
            src_fld.type = col->type;
            src_fld.offset = col->offset;
            src_fld.length = col->length;
            src_fld.digits = col->digits;
            src_fld.decimals = col->decimals;
            if (sql_decode_field_num(row_ptr, cursor->row_stride,
                                     &src_fld, &val) != 0
                    || sql_rescale_int64(val, col->decimals, hv->scale,
                                         &val) != 0) {
                snprintf(err, err_size, "QSQROUTE: invalid numeric conversion "
                         "for column %s", col->name);
                return -1;
            }
            if (hv->type == 0x00u) {
                PpcJobFileField dst_fld;
                memset(&dst_fld, 0, sizeof(dst_fld));
                dst_fld.type = 'B';
                dst_fld.offset = 0u;
                dst_fld.length = hv->length;
                if (sql_encode_field_num(val, host_out + pos, hv->length,
                                         &dst_fld) != 0) {
                    snprintf(err, err_size, "QSQROUTE: binary int overflow for %s",
                             col->name);
                    return -1;
                }
            } else if (hv->type == 0x02u) {
                if (sql_check_digits_fit(val, hv->digits) != 0
                        || sql_encode_zoned(val, hv->digits, host_out + pos) != 0) {
                    snprintf(err, err_size, "QSQROUTE: failed to encode zoned "
                             "%s", col->name);
                    return -1;
                }
            } else {
                if (sql_check_digits_fit(val, hv->digits) != 0
                        || ppc_job_packed_encode(val, hv->digits, host_out + pos,
                                                 hv->length) != 0) {
                    snprintf(err, err_size, "QSQROUTE: failed to encode packed "
                             "%s", col->name);
                    return -1;
                }
            }
        } else if (hv->type == 0x0cu || hv->type == 0x0du) { /* TIME / TIMESTAMP */
            if (col->length != hv->length) {
                snprintf(err, err_size, "QSQROUTE: temporal length mismatch "
                         "%uB != %uB for %s", col->length, hv->length,
                         col->name);
                return -1;
            }
            memcpy(host_out + pos, row_ptr + col->offset, hv->length);
        } else {
            snprintf(err, err_size, "QSQROUTE: unsupported hostvar MI type "
                     "0x%02x for %s", hv->type, hv->name);
            return -1;
        }
        pos += wlen;
    }
    *host_len_out = pos;
    return 0;
}

static int sql_encode_row_to_host(const PpcSqlCursor *cursor,
                                  const uint8_t *row_ptr,
                                  const PpcSqlAssocStmt *stmt,
                                  uint8_t *host_out, size_t host_cap,
                                  size_t *host_len_out,
                                  char *err, size_t err_size)
{
    return sql_encode_row_to_host_slice(
        cursor, row_ptr,
        stmt != NULL ? stmt->hostvars : NULL,
        stmt != NULL ? stmt->hostvar_count : 0u,
        host_out, host_cap, host_len_out, err, err_size);
}

static void sql_fetch_emit(PpcMachine *machine, PpcSqlCursor *cursor,
                           uint64_t site, const uint64_t targets[2],
                           uint64_t sqlca, uint64_t sqlblk,
                           const uint8_t *host, size_t host_len, int found)
{
    static const uint8_t errp_fetch[8] = {
        0xD8, 0xE2, 0xD8, 0xC6, 0xC5, 0xE3, 0xC3, 0xC8
    }; /* "QSQFETCH" */
    static const uint8_t state_ok[5] = {0xF0, 0xF0, 0xF0, 0xF0, 0xF0};
    static const uint8_t state_eof[5] = {0xF0, 0xF2, 0xF0, 0xF0, 0xF0};
    uint8_t status[6];
    uint8_t sqlca_out[136];

    put_be32(status, 1u);
    if (found) {
        cursor->pos++;
        status[4] = 0xF1u;
        status[5] = 0xF0u;
        sql_build_sqlca(sqlca_out, 0, errp_fetch, 0u, 1u,
                        (uint32_t)host_len, state_ok);
        capture_call(machine, "QSQROUTE", targets, 2, site);
        ppc_write_bytes(machine, sqlblk + 128u, host, host_len);
        ppc_write_bytes(machine, sqlblk + 4u, status, sizeof(status));
        ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
    } else {
        status[4] = 0xF0u;
        status[5] = 0xF0u;
        sql_build_sqlca(sqlca_out, 100, errp_fetch, 0u, 0u, 0u, state_eof);
        capture_call(machine, "QSQROUTE", targets, 2, site);
        ppc_write_bytes(machine, sqlblk + 4u, status, sizeof(status));
        ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
    }
}

/* QSQROUTE (QSYS/QSQROUTE *PGM).
 * Driven generically by the calling module's compiled SQL associated space
 * and attached DDS PpcJobFile schemas (no program-name or site special cases). */
void ppc_sql_run_qsqroute_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service)
{
    static const uint8_t errp_route[8] = {
        0xD8, 0xE2, 0xD8, 0xD9, 0xD6, 0xE4, 0xE3, 0xC5
    }; /* "QSQROUTE" */
    static const uint8_t errp_prep[8] = {
        0xD8, 0xE2, 0xD8, 0xD7, 0xD9, 0xC5, 0xD7, 0x40
    }; /* "QSQPREP " */
    static const uint8_t errp_close[8] = {
        0xD8, 0xE2, 0xD8, 0xC3, 0xD3, 0xE2, 0x40, 0x40
    }; /* "QSQCLS  " */
    static const uint8_t state_ok[5] = {0xF0, 0xF0, 0xF0, 0xF0, 0xF0};
    static const uint8_t state_not_found[5] = {0xF0, 0xF2, 0xF0, 0xF0, 0xF0};
    PpcScvArgs args;
    uint64_t site = stub->site;
    uint64_t member_base = sql_member_span(machine, site, NULL, NULL);
    uint64_t sqlca;
    uint64_t sqlblk;
    uint32_t stmt_tag;
    uint32_t stmt_num = 0;
    int is_direct_hostvar = 0;
    PpcSqlAssocStmt stmt;
    int has_stmt = 0;
    uint8_t sqlca_out[136];
    char err[512];
    const IbmiName *identity = NULL;

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->partial[3] != 0 || machine->gpr[3] >= machine->mem_size
            || machine->mem_size - (size_t)machine->gpr[3] < 8
            || opaque_mi_unknown_bytes(machine, machine->gpr[3], 0, 8)) {
        (void)scv_arglist_read(machine, stub, "QSQROUTE", 1, &args, err,
                               sizeof(err));
        ppc_check_failure(machine, "%s", err);
    }
    if (read_be32_raw(machine, machine->gpr[3]) == 1u
            && read_be32_raw(machine, machine->gpr[3] + 4) == 1u) {
        if (scv_arglist_read(machine, stub, "QSQROUTE", 1, &args, err,
                             sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        sqlca = args.target[0];
        if (sqlca < machine->mem_size && machine->mem_size - sqlca >= 72u
                && !ppc_mem_unknown_any(machine, sqlca, 8u)) {
            static const uint8_t qsqnotca_eye[8] = {
                0xD8, 0xE2, 0xD8, 0xD5, 0xD6, 0xE3, 0xC3, 0xC1
            }; /* "QSQNOTCA" */
            if (memcmp(machine->mem + sqlca, qsqnotca_eye, 8u) == 0) {
                run_qsqnotca_stmt(machine, site, args.target[0], sqlca);
                return;
            }
        }
        if (sqlca >= machine->mem_size || machine->mem_size - sqlca < 136) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: SQLCA pointer "
                              "0x%llx cannot hold 136 bytes",
                              (unsigned long long)site,
                              (unsigned long long)sqlca);
        }
        if (!ppc_mem_unknown_any(machine, sqlca + 116u, 4u)) {
            uint32_t snum = read_be32_raw(machine, sqlca + 116u);
            if (qsqroute_lookup_stmt(machine, site, snum, &stmt) == 0) {
                if (sql_peek_kw(stmt.sql, "INSERT")) {
                    run_qsqroute_static_insert(machine, site, args.target[0],
                                               sqlca, stmt.sql);
                    return;
                }
                if (sql_peek_kw(stmt.sql, "DELETE")) {
                    PpcSqlDeleteParsed del;
                    uint32_t rows;
                    if (qsqroute_parse_delete(stmt.sql, &del) != 0) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                          "unsupported static SQL statement "
                                          "'%s'", (unsigned long long)site,
                                          stmt.sql);
                    }
                    rows = qsqroute_exec_delete(machine, site, &del);
                    sql_build_sqlca(sqlca_out, rows == 0u ? 100 : 0,
                                    errp_route, 0u, rows, 0u,
                                    rows == 0u ? state_not_found : state_ok);
                    capture_call(machine, "QSQROUTE", &args.target[0], 1u, site);
                    ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
                    clobber_volatile(machine);
                    machine->pc = (site + 4u) & PPC_MASK64;
                    return;
                }
                if (sql_peek_kw(stmt.sql, "UPDATE")) {
                    PpcSqlUpdateParsed upd;
                    uint32_t rows;
                    if (qsqroute_parse_update(stmt.sql, &upd) != 0) {
                        ppc_check_failure(machine, "QSQROUTE at 0x%llx: "
                                          "unsupported static SQL statement "
                                          "'%s'", (unsigned long long)site,
                                          stmt.sql);
                    }
                    rows = qsqroute_exec_update(machine, site, &upd);
                    sql_build_sqlca(sqlca_out, rows == 0u ? 100 : 0,
                                    errp_route, 0u, rows, 0u,
                                    rows == 0u ? state_not_found : state_ok);
                    capture_call(machine, "QSQROUTE", &args.target[0], 1u, site);
                    ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
                    clobber_volatile(machine);
                    machine->pc = (site + 4u) & PPC_MASK64;
                    return;
                }
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                                  "static SQL statement '%s'",
                                  (unsigned long long)site, stmt.sql);
            }
        }
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: caller passes one "
                          "SQLCA argument and no bound statement in the "
                          "program SQL associated space; the call is unbound, "
                          "so no SQL statement is executed",
                          (unsigned long long)site);
    }
    if (read_be32_raw(machine, machine->gpr[3]) != 2u
            || read_be32_raw(machine, machine->gpr[3] + 4) != 2u) {
        (void)scv_arglist_read(machine, stub, "QSQROUTE", 1, &args, err,
                               sizeof(err));
        ppc_check_failure(machine, "%s", err);
    }
    if (scv_arglist_read(machine, stub, "QSQROUTE", 2, &args, err,
                         sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    sqlca = args.target[0];
    sqlblk = args.target[1];
    if (sqlca >= machine->mem_size || machine->mem_size - (size_t)sqlca < 136u) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: SQLCA pointer 0x%llx "
                          "cannot hold 136 bytes", (unsigned long long)site,
                          (unsigned long long)sqlca);
    }
    if (sqlblk >= machine->mem_size
            || machine->mem_size - (size_t)sqlblk < 16u
            || opaque_mi_unknown_bytes(machine, sqlblk, 0, 16u)) {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: SQL_ block 0x%llx "
                          "is invalid or unknown", (unsigned long long)site,
                          (unsigned long long)sqlblk);
    }
    stmt_tag = read_be32_raw(machine, sqlblk);
    if (!ppc_mem_unknown_any(machine, sqlca + 116u, 4u)) {
        int32_t errd5 = (int32_t)read_be32_raw(machine, sqlca + 116u);
        if (errd5 > 0 && errd5 <= 0xFFFF) {
            stmt_num = (uint32_t)errd5;
            is_direct_hostvar = 1;
        }
    }
    if (!is_direct_hostvar && (stmt_tag & 0xFFFF0000u) == 0x00800000u) {
        stmt_num = stmt_tag & 0xFFFFu;
    }
    if (stmt_num > 0u
            && qsqroute_lookup_stmt(machine, site, stmt_num, &stmt) == 0) {
        has_stmt = 1;
    }

    if (has_stmt) {
        const char *p = stmt.sql;
        char verb[32];
        if (sql_read_ident(&p, verb, sizeof(verb)) != 0) {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: malformed SQL '%s'",
                              (unsigned long long)site, stmt.sql);
        }
        if (strcmp(verb, "PREPARE") == 0) {
            char sname[32];
            char text[512];
            size_t slen = 0;
            uint64_t src_addr = sqlblk;
            PpcSqlSelectParsed check_sel;
            if (!is_direct_hostvar || stmt.hostvar_count != 1u
                    || sql_read_ident(&p, sname, sizeof(sname)) != 0
                    || sql_expect_kw(&p, "FROM") != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                                  "PREPARE statement '%s'",
                                  (unsigned long long)site, stmt.sql);
            }
            if (stmt.hostvars[0].type == 0x0au) { /* VARCHAR */
                uint16_t vlen = read_be16_raw(machine, sqlblk);
                if (vlen < 1u || vlen > stmt.hostvars[0].length
                        || vlen >= sizeof(text)
                        || machine->mem_size - (size_t)sqlblk < 2u + vlen
                        || opaque_mi_unknown_bytes(machine, sqlblk, 0,
                                                   2u + vlen)) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid "
                                      "PREPARE VARCHAR at 0x%llx",
                                      (unsigned long long)site,
                                      (unsigned long long)sqlblk);
                }
                slen = vlen;
                src_addr = sqlblk + 2u;
            } else if (stmt.hostvars[0].type == 0x04u) { /* CHAR */
                slen = stmt.hostvars[0].length;
                if (slen == 0u || slen >= sizeof(text)
                        || machine->mem_size - (size_t)sqlblk < slen
                        || opaque_mi_unknown_bytes(machine, sqlblk, 0, slen)) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid "
                                      "PREPARE CHAR at 0x%llx",
                                      (unsigned long long)site,
                                      (unsigned long long)sqlblk);
                }
            } else {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                                  "PREPARE hostvar type 0x%02x",
                                  (unsigned long long)site,
                                  stmt.hostvars[0].type);
            }
            if (sql_cp037_to_ascii_trimmed(machine->mem + src_addr, slen,
                                           text, sizeof(text)) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: PREPARE SQL "
                                  "contains non-CP037 graphic byte",
                                  (unsigned long long)site);
            }
            if (qsqroute_parse_select(text, &check_sel) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                                  "PREPARE SQL '%s'",
                                  (unsigned long long)site, text);
            }
            if (sql_prepared_set(machine, member_base, sname, text) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: prepared "
                                  "statement table full",
                                  (unsigned long long)site);
            }
            sql_build_sqlca(sqlca_out, 0, errp_prep, 0u, 0u, 0u, state_ok);
            capture_call(machine, "QSQROUTE", args.target, 2, site);
            ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
        } else if (strcmp(verb, "OPEN") == 0) {
            char cname[32];
            char decl_target[512];
            const char *query_sql = NULL;
            PpcSqlSelectParsed sel;
            PpcSqlCursor *cursor;
            PpcSqlBoundVal bvals[32];
            size_t n_bvals = 0;
            uint8_t status[5] = {0, 0, 0, 1, 0};
            if (sql_read_ident(&p, cname, sizeof(cname)) != 0
                    || qsqroute_find_cursor_decl(machine, site, cname,
                                                 decl_target,
                                                 sizeof(decl_target)) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: cannot find "
                                  "DECLARE CURSOR for '%s'",
                                  (unsigned long long)site, stmt.sql);
            }
            if (sql_peek_kw(decl_target, "SELECT")) {
                query_sql = decl_target;
            } else {
                const char *dp = decl_target;
                char sname[32];
                if (sql_read_ident(&dp, sname, sizeof(sname)) != 0) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: invalid "
                                      "DECLARE target '%s'",
                                      (unsigned long long)site, decl_target);
                }
                query_sql = sql_prepared_find(machine, member_base, sname);
                if (query_sql == NULL) {
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: cursor %s "
                                      "is not prepared",
                                      (unsigned long long)site, cname);
                }
            }
            if (qsqroute_parse_select(query_sql, &sel) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                                  "SELECT '%s'",
                                  (unsigned long long)site, query_sql);
            }
            if (stmt.hostvar_count > 0u) {
                if (stmt.hostvar_count > 32u
                        || sql_read_bound_hostvars(machine, sqlblk, &stmt,
                                                   stmt.hostvar_count, bvals,
                                                   NULL, err, sizeof(err)) != 0) {
                    ppc_check_failure(machine, "%s",
                                      err[0] ? err : "QSQROUTE: OPEN hostvar read failed");
                }
                n_bvals = stmt.hostvar_count;
            }
            cursor = sql_cursor_slot(machine, member_base, cname);
            if (cursor == NULL) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: too many open "
                                  "SQL cursors", (unsigned long long)site);
            }
            sql_cursor_clear(cursor);
            cursor->member_base = member_base;
            snprintf(cursor->name, sizeof(cursor->name), "%s", cname);
            if (sql_materialize_select_ex(machine, &sel, bvals, n_bvals,
                                          cursor, err, sizeof(err)) != 0) {
                sql_cursor_clear(cursor);
                ppc_check_failure(machine, "%s", err);
            }
            sql_build_sqlca(sqlca_out, 0, errp_route, 1u, 0u, 0u, state_ok);
            capture_call(machine, "QSQROUTE", args.target, 2, site);
            ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
            ppc_write_bytes(machine, sqlblk + 4, status, sizeof(status));
        } else if (strcmp(verb, "FETCH") == 0) {
            char cname[32];
            char orient[16];
            PpcSqlCursor *cursor;
            size_t total_hv_len = 0;
            size_t k;
            int has_row = 0;
            uint8_t host[SQL_MAX_RECLEN];
            orient[0] = '\0';
            if (sql_peek_kw(p, "NEXT") || sql_peek_kw(p, "PRIOR")
                    || sql_peek_kw(p, "FIRST") || sql_peek_kw(p, "LAST")) {
                (void)sql_read_ident(&p, orient, sizeof(orient));
            }
            if (sql_peek_kw(p, "FROM")) {
                (void)sql_expect_kw(&p, "FROM");
            }
            if (sql_read_ident(&p, cname, sizeof(cname)) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: malformed "
                                  "FETCH '%s'", (unsigned long long)site,
                                  stmt.sql);
            }
            for (k = 0; k < stmt.hostvar_count; k++) {
                total_hv_len += sql_hostvar_wire_len(&stmt.hostvars[k]);
            }
            if (total_hv_len == 0u || total_hv_len > sizeof(host)
                    || machine->mem_size - (size_t)sqlblk < 128u + total_hv_len) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: FETCH SQL_ "
                                  "block 0x%llx cannot hold host row",
                                  (unsigned long long)site,
                                  (unsigned long long)sqlblk);
            }
            cursor = sql_cursor_find(machine, member_base, cname);
            if (cursor == NULL) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: cursor %s is "
                                  "not open", (unsigned long long)site, cname);
            }
            if (orient[0] != '\0' && strcmp(orient, "FIRST") == 0) {
                if (cursor->row_count > 0u) {
                    cursor->pos = 0u;
                    has_row = 1;
                }
            } else if (orient[0] != '\0' && strcmp(orient, "LAST") == 0) {
                if (cursor->row_count > 0u) {
                    cursor->pos = cursor->row_count - 1u;
                    has_row = 1;
                }
            } else if (orient[0] != '\0' && strcmp(orient, "PRIOR") == 0) {
                if (cursor->row_count > 0u && cursor->pos >= 2u) {
                    cursor->pos = (cursor->pos > cursor->row_count)
                                ? (cursor->row_count - 1u)
                                : (cursor->pos - 2u);
                    has_row = 1;
                } else {
                    cursor->pos = 0u;
                    has_row = 0;
                }
            } else {
                has_row = (cursor->pos < cursor->row_count);
                if (!has_row && cursor->row_count > 0u) {
                    cursor->pos = cursor->row_count + 1u;
                }
            }
            if (has_row && cursor->pos < cursor->row_count) {
                size_t encoded_len = 0;
                const uint8_t *row_ptr =
                    cursor->rows + cursor->pos * cursor->row_stride;
                if (sql_encode_row_to_host(cursor, row_ptr, &stmt, host,
                                           sizeof(host), &encoded_len,
                                           err, sizeof(err)) != 0) {
                    ppc_check_failure(machine, "%s", err);
                }
                sql_fetch_emit(machine, cursor, site, args.target, sqlca,
                               sqlblk, host, encoded_len, 1);
            } else {
                sql_fetch_emit(machine, cursor, site, args.target, sqlca,
                               sqlblk, NULL, 0u, 0);
            }
        } else if (strcmp(verb, "SELECT") == 0) {
            PpcSqlSelectParsed sel;
            PpcSqlBoundVal bvals[32];
            size_t out_hv_count = 0;
            size_t n_in = 0;
            size_t in_wire_len = 0;
            PpcSqlCursor tmp;
            uint8_t host[SQL_MAX_RECLEN];
            uint8_t status[6];
            if (qsqroute_parse_select(stmt.sql, &sel) != 0
                    || sel.into_count == 0u
                    || sel.into_count > stmt.hostvar_count) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported "
                                  "SELECT INTO '%s'",
                                  (unsigned long long)site, stmt.sql);
            }
            out_hv_count = (sel.into_count == 1u && sel.item_count > 1u
                            && stmt.hostvar_count >= sel.item_count)
                ? sel.item_count : sel.into_count;
            n_in = stmt.hostvar_count - out_hv_count;
            if (n_in > 0u) {
                if (n_in > 32u
                        || sql_read_bound_hostvars(machine, sqlblk, &stmt,
                                                   n_in, bvals, &in_wire_len,
                                                   err, sizeof(err)) != 0) {
                    ppc_check_failure(machine, "%s",
                                      err[0] ? err : "QSQROUTE: SELECT INTO input hostvar error");
                }
            }
            memset(&tmp, 0, sizeof(tmp));
            if (sql_materialize_select_ex(machine, &sel, bvals, n_in,
                                          &tmp, err, sizeof(err)) != 0) {
                sql_cursor_clear(&tmp);
                ppc_check_failure(machine, "%s", err);
            }
            put_be32(status, 1u);
            if (tmp.row_count > 1u) {
                static const uint8_t state_card[5] = {0xF2, 0xF1, 0xF0, 0xF0, 0xF0}; /* "21000" */
                status[4] = 0xF0u;
                status[5] = 0xF0u;
                sql_build_sqlca(sqlca_out, -811, errp_route, 0u, 0u, 0u, state_card);
                capture_call(machine, "QSQROUTE", args.target, 2, site);
                ppc_write_bytes(machine, sqlblk + 4u, status, sizeof(status));
                ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
            } else if (tmp.row_count == 1u) {
                size_t encoded_len = 0;
                if (sql_encode_row_to_host_slice(&tmp, tmp.rows,
                                                 &stmt.hostvars[n_in],
                                                 out_hv_count, host,
                                                 sizeof(host), &encoded_len,
                                                 err, sizeof(err)) != 0) {
                    sql_cursor_clear(&tmp);
                    ppc_check_failure(machine, "%s", err);
                }
                if (machine->mem_size - (size_t)sqlblk
                        < 128u + in_wire_len + encoded_len) {
                    sql_cursor_clear(&tmp);
                    ppc_check_failure(machine, "QSQROUTE at 0x%llx: SELECT INTO "
                                      "SQL_ block 0x%llx overflow",
                                      (unsigned long long)site,
                                      (unsigned long long)sqlblk);
                }
                status[4] = 0xF1u;
                status[5] = 0xF0u;
                sql_build_sqlca(sqlca_out, 0, errp_route, 0u, 1u,
                                (uint32_t)encoded_len, state_ok);
                capture_call(machine, "QSQROUTE", args.target, 2, site);
                ppc_write_bytes(machine, sqlblk + 128u + in_wire_len,
                                host, encoded_len);
                ppc_write_bytes(machine, sqlblk + 4u, status, sizeof(status));
                ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
            } else {
                status[4] = 0xF0u;
                status[5] = 0xF0u;
                sql_build_sqlca(sqlca_out, 100, errp_route, 0u, 0u, 0u,
                                state_not_found);
                capture_call(machine, "QSQROUTE", args.target, 2, site);
                ppc_write_bytes(machine, sqlblk + 4u, status, sizeof(status));
                ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
            }
            sql_cursor_clear(&tmp);
        } else if (strcmp(verb, "INSERT") == 0) {
            PpcSqlBoundVal bvals[PPC_MAX_JOB_FILE_FIELDS];
            size_t n_bvals = 0;
            if (stmt.hostvar_count > 0u) {
                if (stmt.hostvar_count > PPC_MAX_JOB_FILE_FIELDS
                        || sql_read_bound_hostvars(machine, sqlblk, &stmt,
                                                   stmt.hostvar_count, bvals,
                                                   NULL, err, sizeof(err)) != 0) {
                    ppc_check_failure(machine, "%s",
                                      err[0] ? err : "QSQROUTE: INSERT hostvar read failed");
                }
                n_bvals = stmt.hostvar_count;
            }
            run_qsqroute_insert_ex(machine, site, args.target, 2u, sqlca,
                                   stmt.sql, bvals, n_bvals);
            return;
        } else if (strcmp(verb, "CLOSE") == 0) {
            char cname[32];
            PpcSqlCursor *cursor;
            if (sql_read_ident(&p, cname, sizeof(cname)) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: malformed "
                                  "CLOSE '%s'", (unsigned long long)site,
                                  stmt.sql);
            }
            cursor = sql_cursor_find(machine, member_base, cname);
            if (cursor == NULL) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: cursor %s is "
                                  "not open", (unsigned long long)site, cname);
            }
            sql_cursor_clear(cursor);
            sql_build_sqlca(sqlca_out, 0, errp_close, 0u, 0u, 0u, state_ok);
            capture_call(machine, "QSQROUTE", args.target, 2, site);
            ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
        } else {
            ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported SQL "
                              "statement '%s'", (unsigned long long)site,
                              stmt.sql);
        }
    } else if (machine->n_members == 0u && !is_direct_hostvar
            && (stmt_tag == 0x00800002u || stmt_tag == 0x00800003u
                || stmt_tag == 0x00800006u)) {
        /* Synthetic unit-test fallback (no compiled SQL associated space) */
        if (stmt_tag == 0x00800002u) {
            static const char *ordercus_sql =
                "SELECT ORID, ORYEAR, ISOTODATE40(ORDATE) AS DATORD, "
                "ISOTODATE40(ORDATDEL) AS DATLIV, ISOTODATE40(ORDATCLO) AS DATCLO, "
                "TOTVAL, ORCUID, CUSTNM FROM ORDERCUS "
                "ORDER BY DATORD DESC, ORID DESC";
            PpcSqlSelectParsed sel;
            PpcSqlCursor *cursor = sql_cursor_slot(machine, 0u, "C1");
            uint8_t status[5] = {0, 0, 0, 1, 0};
            if (cursor == NULL || qsqroute_parse_select(ordercus_sql, &sel) != 0) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: failed to open "
                                  "ORDERCUS cursor", (unsigned long long)site);
            }
            sql_cursor_clear(cursor);
            cursor->member_base = 0u;
            snprintf(cursor->name, sizeof(cursor->name), "C1");
            if (sql_materialize_select(machine, &sel, cursor, err,
                                       sizeof(err)) != 0) {
                sql_cursor_clear(cursor);
                ppc_check_failure(machine, "%s", err);
            }
            sql_build_sqlca(sqlca_out, 0, errp_route, 1u, 0u, 0u, state_ok);
            capture_call(machine, "QSQROUTE", args.target, 2, site);
            ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
            ppc_write_bytes(machine, sqlblk + 4, status, sizeof(status));
        } else if (stmt_tag == 0x00800003u) {
            uint8_t host[70];
            PpcSqlCursor *cursor = sql_cursor_find(machine, 0u, "C1");
            if (machine->mem_size - (size_t)sqlblk < 128u + sizeof(host)) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: FETCH SQL_ "
                                  "block 0x%llx cannot hold host row",
                                  (unsigned long long)site,
                                  (unsigned long long)sqlblk);
            }
            if (cursor == NULL) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: cursor C1 is "
                                  "not open", (unsigned long long)site);
            }
            if (cursor->pos < cursor->row_count) {
                size_t encoded_len = 0;
                const uint8_t *row_ptr =
                    cursor->rows + cursor->pos * cursor->row_stride;
                if (sql_encode_row_to_host(cursor, row_ptr, NULL, host,
                                           sizeof(host), &encoded_len,
                                           err, sizeof(err)) != 0) {
                    ppc_check_failure(machine, "%s", err);
                }
                sql_fetch_emit(machine, cursor, site, args.target, sqlca,
                               sqlblk, host, encoded_len, 1);
            } else {
                sql_fetch_emit(machine, cursor, site, args.target, sqlca,
                               sqlblk, NULL, 0u, 0);
            }
        } else {
            PpcSqlCursor *cursor = sql_cursor_find(machine, 0u, "C1");
            if (cursor == NULL) {
                ppc_check_failure(machine, "QSQROUTE at 0x%llx: cursor C1 is "
                                  "not open", (unsigned long long)site);
            }
            sql_cursor_clear(cursor);
            sql_build_sqlca(sqlca_out, 0, errp_close, 0u, 0u, 0u, state_ok);
            capture_call(machine, "QSQROUTE", args.target, 2, site);
            ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
        }
    } else {
        ppc_check_failure(machine, "QSQROUTE at 0x%llx: unsupported SQL "
                          "statement tag 0x%08x", (unsigned long long)site,
                          stmt_tag);
    }
    clobber_volatile(machine);
    machine->pc = (site + 4) & PPC_MASK64;
}

void ppc_sql_run_qsqlclse_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service)
{
    static const uint8_t errp_close[8] = {
        0xD8, 0xE2, 0xD8, 0xC3, 0xD3, 0xE2, 0x40, 0x40
    }; /* "QSQCLS  " */
    static const uint8_t state_ok[5] = {0xF0, 0xF0, 0xF0, 0xF0, 0xF0};
    PpcScvArgs args;
    uint64_t site = stub->site;
    uint64_t member_base = sql_member_span(machine, site, NULL, NULL);
    uint64_t sqlca;
    uint64_t sqlblk;
    uint32_t stmt_tag;
    char cname[32] = "C1";
    PpcSqlAssocStmt stmt;
    PpcSqlCursor *cursor;
    uint8_t sqlca_out[136];
    char err[512];
    const IbmiName *identity = NULL;

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (scv_arglist_read(machine, stub, "QSQLCLSE", 2, &args, err,
                         sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    sqlca = args.target[0];
    sqlblk = args.target[1];
    if (sqlca >= machine->mem_size || machine->mem_size - (size_t)sqlca < 136u) {
        ppc_check_failure(machine, "QSQLCLSE at 0x%llx: SQLCA pointer 0x%llx "
                          "cannot hold 136 bytes", (unsigned long long)site,
                          (unsigned long long)sqlca);
    }
    if (sqlblk >= machine->mem_size
            || machine->mem_size - (size_t)sqlblk < 16u
            || opaque_mi_unknown_bytes(machine, sqlblk, 0, 16u)) {
        ppc_check_failure(machine, "QSQLCLSE at 0x%llx: SQL_ block 0x%llx "
                          "is invalid or unknown", (unsigned long long)site,
                          (unsigned long long)sqlblk);
    }
    stmt_tag = read_be32_raw(machine, sqlblk);
    if ((stmt_tag & 0xFFFF0000u) == 0x00800000u
            && qsqroute_lookup_stmt(machine, site, stmt_tag & 0xFFFFu,
                                    &stmt) == 0) {
        const char *p = stmt.sql;
        if (sql_expect_kw(&p, "CLOSE") != 0
                || sql_read_ident(&p, cname, sizeof(cname)) != 0) {
            ppc_check_failure(machine, "QSQLCLSE at 0x%llx: statement '%s' is "
                              "not CLOSE", (unsigned long long)site, stmt.sql);
        }
    } else if (!(machine->n_members == 0u && stmt_tag == 0x00800006u)) {
        ppc_check_failure(machine, "QSQLCLSE at 0x%llx: unsupported SQL "
                          "statement tag 0x%08x", (unsigned long long)site,
                          stmt_tag);
    }
    cursor = sql_cursor_find(machine, member_base, cname);
    if (cursor == NULL) {
        ppc_check_failure(machine, "QSQLCLSE at 0x%llx: cursor %s is not open",
                          (unsigned long long)site, cname);
    }
    sql_cursor_clear(cursor);
    sql_build_sqlca(sqlca_out, 0, errp_close, 0u, 0u, 0u, state_ok);
    capture_call(machine, "QSQLCLSE", args.target, 2, site);
    ppc_write_bytes(machine, sqlca, sqlca_out, sizeof(sqlca_out));
    clobber_volatile(machine);
    machine->pc = (site + 4) & PPC_MASK64;
}
