/* Typed IBM i Mid-IR lifecycle, lookup helpers, diagnostics, and IR dumper.
 *
 * ZERO PowerPC-AS headers or symbols.
 * ZERO hidden process-global mutable state.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_ir.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static int ir_eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/* =========================================================================
 * Static Name Descriptor Tables
 * ========================================================================= */

typedef struct {
    int id;
    const char *name;
} IrNameEntry;

static const IrNameEntry ir_type_names[] = {
    { IBMI_IR_TY_VOID,       "VOID"       },
    { IBMI_IR_TY_INT,        "INT"        },
    { IBMI_IR_TY_PACKED,     "PACKED"     },
    { IBMI_IR_TY_ZONED,      "ZONED"      },
    { IBMI_IR_TY_CHAR,       "CHAR"       },
    { IBMI_IR_TY_VARCHAR,    "VARCHAR"    },
    { IBMI_IR_TY_IND,        "IND"        },
    { IBMI_IR_TY_DATE,       "DATE"       },
    { IBMI_IR_TY_TIME,       "TIME"       },
    { IBMI_IR_TY_TIMESTAMP,  "TIMESTAMP"  },
    { IBMI_IR_TY_DS,         "DS"         },
    { IBMI_IR_TY_FILE,       "FILE"       },
    { IBMI_IR_TY_SQL_CURSOR, "SQL_CURSOR" }
};

static const IrNameEntry ir_bif_names[] = {
    { IBMI_IR_BIF_UNKNOWN,   "%UNKNOWN"   },
    { IBMI_IR_BIF_FOUND,     "%FOUND"     },
    { IBMI_IR_BIF_EOF,       "%EOF"       },
    { IBMI_IR_BIF_EQUAL,     "%EQUAL"     },
    { IBMI_IR_BIF_ERROR,     "%ERROR"     },
    { IBMI_IR_BIF_STATUS,    "%STATUS"    },
    { IBMI_IR_BIF_OPEN,      "%OPEN"      },
    { IBMI_IR_BIF_CHAR,      "%CHAR"      },
    { IBMI_IR_BIF_INT,       "%INT"       },
    { IBMI_IR_BIF_INTH,      "%INTH"      },
    { IBMI_IR_BIF_DEC,       "%DEC"       },
    { IBMI_IR_BIF_DECH,      "%DECH"      },
    { IBMI_IR_BIF_UNS,       "%UNS"       },
    { IBMI_IR_BIF_ABS,       "%ABS"       },
    { IBMI_IR_BIF_REM,       "%REM"       },
    { IBMI_IR_BIF_DIV,       "%DIV"       },
    { IBMI_IR_BIF_EDITC,     "%EDITC"     },
    { IBMI_IR_BIF_TRIM,      "%TRIM"      },
    { IBMI_IR_BIF_TRIMR,     "%TRIMR"     },
    { IBMI_IR_BIF_TRIML,     "%TRIML"     },
    { IBMI_IR_BIF_LEN,       "%LEN"       },
    { IBMI_IR_BIF_SIZE,      "%SIZE"      },
    { IBMI_IR_BIF_SUBST,     "%SUBST"     },
    { IBMI_IR_BIF_SCAN,      "%SCAN"      },
    { IBMI_IR_BIF_SCANR,     "%SCANR"     },
    { IBMI_IR_BIF_XLATE,     "%XLATE"     },
    { IBMI_IR_BIF_CHECK,     "%CHECK"     },
    { IBMI_IR_BIF_CHECKR,    "%CHECKR"    },
    { IBMI_IR_BIF_REPLACE,   "%REPLACE"   },
    { IBMI_IR_BIF_LOWER,     "%LOWER"     },
    { IBMI_IR_BIF_UPPER,     "%UPPER"     },
    { IBMI_IR_BIF_ELEM,      "%ELEM"      },
    { IBMI_IR_BIF_PARMS,     "%PARMS"     },
    { IBMI_IR_BIF_DATE,      "%DATE"      },
    { IBMI_IR_BIF_TIME,      "%TIME"      },
    { IBMI_IR_BIF_TIMESTAMP, "%TIMESTAMP" },
    { IBMI_IR_BIF_DAYS,      "%DAYS"      },
    { IBMI_IR_BIF_MONTHS,    "%MONTHS"    },
    { IBMI_IR_BIF_YEARS,     "%YEARS"     },
    { IBMI_IR_BIF_DIFF,      "%DIFF"      },
    { IBMI_IR_BIF_SUBDT,     "%SUBDT"     },
    { IBMI_IR_BIF_BITAND,    "%BITAND"    },
    { IBMI_IR_BIF_BITOR,     "%BITOR"     },
    { IBMI_IR_BIF_BITXOR,    "%BITXOR"    },
    { IBMI_IR_BIF_BITNOT,    "%BITNOT"    },
    { IBMI_IR_BIF_LEFT,      "%LEFT"      },
    { IBMI_IR_BIF_RIGHT,     "%RIGHT"     },
    { IBMI_IR_BIF_EDITW,     "%EDITW"     },
    { IBMI_IR_BIF_MIN,       "%MIN"       },
    { IBMI_IR_BIF_MAX,       "%MAX"       },
    { IBMI_IR_BIF_SQRT,      "%SQRT"      }
};

static const IrNameEntry ir_io_names[] = {
    { IBMI_IR_IO_OPEN,   "OPEN"   },
    { IBMI_IR_IO_CLOSE,  "CLOSE"  },
    { IBMI_IR_IO_SETLL,  "SETLL"  },
    { IBMI_IR_IO_SETGT,  "SETGT"  },
    { IBMI_IR_IO_CHAIN,  "CHAIN"  },
    { IBMI_IR_IO_READ,   "READ"   },
    { IBMI_IR_IO_READE,  "READE"  },
    { IBMI_IR_IO_READP,  "READP"  },
    { IBMI_IR_IO_READPE, "READPE" },
    { IBMI_IR_IO_WRITE,  "WRITE"  },
    { IBMI_IR_IO_UPDATE, "UPDATE" },
    { IBMI_IR_IO_DELETE, "DELETE" },
    { IBMI_IR_IO_UNLOCK, "UNLOCK" },
    { IBMI_IR_IO_EXFMT,  "EXFMT"  },
    { IBMI_IR_IO_READC,  "READC"  }
};

static const IrNameEntry ir_bop_names[] = {
    { IBMI_IR_BOP_ADD, "+"   },
    { IBMI_IR_BOP_SUB, "-"   },
    { IBMI_IR_BOP_MUL, "*"   },
    { IBMI_IR_BOP_DIV, "/"   },
    { IBMI_IR_BOP_EQ,  "="   },
    { IBMI_IR_BOP_NE,  "<>"  },
    { IBMI_IR_BOP_LT,  "<"   },
    { IBMI_IR_BOP_LE,  "<="  },
    { IBMI_IR_BOP_GT,  ">"   },
    { IBMI_IR_BOP_GE,  ">="  },
    { IBMI_IR_BOP_AND, "AND" },
    { IBMI_IR_BOP_OR,  "OR"  }
};

static const IrNameEntry ir_sql_names[] = {
    { IBMI_IR_SQL_SET_OPTION,     "SET_OPTION"     },
    { IBMI_IR_SQL_EXEC_DML,       "EXEC_DML"       },
    { IBMI_IR_SQL_SELECT_INTO,    "SELECT_INTO"    },
    { IBMI_IR_SQL_DECLARE_CURSOR, "DECLARE_CURSOR" },
    { IBMI_IR_SQL_OPEN_CURSOR,    "OPEN_CURSOR"    },
    { IBMI_IR_SQL_FETCH_CURSOR,   "FETCH_CURSOR"   },
    { IBMI_IR_SQL_CLOSE_CURSOR,   "CLOSE_CURSOR"   }
};

static const char *ir_lookup_name(const IrNameEntry *tbl, size_t n, int id,
                                  const char *fallback)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (tbl[i].id == id) {
            return tbl[i].name;
        }
    }
    return fallback;
}

const char *ibmi_ir_type_kind_name(IbmiIrTypeKind kind)
{
    return ir_lookup_name(ir_type_names,
                          sizeof(ir_type_names) / sizeof(ir_type_names[0]),
                          (int)kind, "UNKNOWN");
}

const char *ibmi_ir_bif_kind_name(IbmiIrBifKind kind)
{
    return ir_lookup_name(ir_bif_names,
                          sizeof(ir_bif_names) / sizeof(ir_bif_names[0]),
                          (int)kind, "%UNKNOWN");
}

const char *ibmi_ir_file_io_name(IbmiIrFileIoOp op)
{
    return ir_lookup_name(ir_io_names,
                          sizeof(ir_io_names) / sizeof(ir_io_names[0]),
                          (int)op, "IO_UNKNOWN");
}

int ibmi_ir_type_is_numeric(const IbmiIrType *t)
{
    if (t == NULL) {
        return 0;
    }
    return t->kind == IBMI_IR_TY_INT
        || t->kind == IBMI_IR_TY_PACKED
        || t->kind == IBMI_IR_TY_ZONED;
}

int ibmi_ir_type_is_string(const IbmiIrType *t)
{
    if (t == NULL) {
        return 0;
    }
    return t->kind == IBMI_IR_TY_CHAR
        || t->kind == IBMI_IR_TY_VARCHAR
        || t->kind == IBMI_IR_TY_DATE
        || t->kind == IBMI_IR_TY_TIME
        || t->kind == IBMI_IR_TY_TIMESTAMP;
}

size_t ibmi_ir_type_byte_size(const IbmiIrType *t)
{
    if (t == NULL) {
        return 0u;
    }
    switch (t->kind) {
    case IBMI_IR_TY_CHAR:
        return t->length > 0u ? (size_t)t->length : 1u;
    case IBMI_IR_TY_IND:
        return 1u;
    case IBMI_IR_TY_DATE:
        return 10u;
    case IBMI_IR_TY_TIME:
        return 8u;
    case IBMI_IR_TY_TIMESTAMP:
        return 26u;
    case IBMI_IR_TY_VARCHAR:
        return 2u + (t->length > 0u ? (size_t)t->length : 1u);
    case IBMI_IR_TY_PACKED:
        return ((t->digits > 0u ? (size_t)t->digits : 1u) / 2u) + 1u;
    case IBMI_IR_TY_ZONED:
        return t->digits > 0u ? (size_t)t->digits : 1u;
    case IBMI_IR_TY_INT: {
        uint32_t d = t->digits > 0u ? t->digits : t->length;
        if (d <= 3u) return 1u;
        if (d <= 5u) return 2u;
        if (d <= 10u) return 4u;
        return 8u;
    }
    default:
        return 0u;
    }
}

int ibmi_ir_compute_ds_layout(IbmiIrModule *m, IbmiIrDs *ds,
                              const char *file, unsigned line)
{
    uint32_t stack_next[256];
    uint32_t *subf_next = stack_next;
    int heap_next = 0;
    uint32_t ds_next_cursor = 0u;
    uint32_t ds_overlay_next = 0u;
    uint32_t max_end;
    size_t i, j;

    if (ds == NULL) {
        return 0;
    }
    if (ds->is_indds) {
        ds->is_byte_backed = 0u;
        return 0;
    }
    if (ds->n_fields == 0u) {
        ds->is_byte_backed = (ds->byte_size > 0u) ? 1u : 0u;
        return 0;
    }

    if (ds->n_fields > 256u) {
        subf_next = (uint32_t *)calloc(ds->n_fields, sizeof(uint32_t));
        if (subf_next == NULL) {
            return ibmi_ir_add_diag(m, "RNF0099", 40, line, file, "out of memory");
        }
        heap_next = 1;
    } else {
        memset(stack_next, 0, ds->n_fields * sizeof(uint32_t));
    }

    max_end = ds->byte_size;

    for (i = 0u; i < ds->n_fields; i++) {
        IbmiIrDsField *f = &ds->fields[i];
        uint32_t elem_len = (f->has_byte_offset && f->byte_len > 0u)
                            ? f->byte_len
                            : (uint32_t)ibmi_ir_type_byte_size(&f->type);
        uint32_t count = (f->dim > 0u) ? f->dim : 1u;
        uint32_t total_len;
        uint32_t end_off;

        if (f->type.kind == IBMI_IR_TY_DS && f->type.ds_name[0] != '\0') {
            const IbmiIrDs *sub_ds = ibmi_ir_find_ds(m, NULL, f->type.ds_name);
            if (sub_ds != NULL && sub_ds->byte_size > 0u) {
                elem_len = sub_ds->byte_size;
                f->type.length = sub_ds->byte_size;
            }
        }
        if (elem_len == 0u) {
            elem_len = 1u;
        }
        f->byte_len = elem_len;
        f->array_stride = elem_len;
        total_len = elem_len * count;

        if (f->overlay_target[0] != '\0') {
            if (ds->name[0] != '\0' && ir_eq_ci(f->overlay_target, ds->name)) {
                if (f->overlay_pos == IBMI_IR_OVERLAY_NEXT) {
                    f->byte_offset = ds_overlay_next;
                } else if (f->overlay_pos > 0u) {
                    f->byte_offset = f->overlay_pos - 1u;
                } else {
                    f->byte_offset = 0u;
                }
                f->has_byte_offset = 1u;
                end_off = f->byte_offset + total_len;
                ds_overlay_next = end_off;
                if (end_off > ds_next_cursor) {
                    ds_next_cursor = end_off;
                }
            } else {
                size_t parent_idx = ds->n_fields;
                for (j = 0u; j < i; j++) {
                    if (ir_eq_ci(ds->fields[j].name, f->overlay_target)) {
                        parent_idx = j;
                        break;
                    }
                }
                if (parent_idx >= ds->n_fields) {
                    if (heap_next) free(subf_next);
                    return ibmi_ir_add_diag(
                        m, "RNF3732", 30, f->line ? f->line : line, file,
                        "OVERLAY target '%s' is not defined in data structure '%s'",
                        f->overlay_target, ds->name);
                }
                if (f->overlay_pos == IBMI_IR_OVERLAY_NEXT) {
                    f->byte_offset = subf_next[parent_idx];
                } else if (f->overlay_pos > 0u) {
                    f->byte_offset = ds->fields[parent_idx].byte_offset + (f->overlay_pos - 1u);
                } else {
                    f->byte_offset = ds->fields[parent_idx].byte_offset;
                }
                if (f->dim == 0u && ds->fields[parent_idx].dim > 0u) {
                    f->dim = ds->fields[parent_idx].dim;
                    f->array_stride = ds->fields[parent_idx].array_stride > 0u
                                    ? ds->fields[parent_idx].array_stride
                                    : ds->fields[parent_idx].byte_len;
                }
                f->has_byte_offset = 1u;
                end_off = f->byte_offset + total_len;
                subf_next[parent_idx] = end_off;
                if (end_off > ds_next_cursor) {
                    ds_next_cursor = end_off;
                }
            }
        } else if (f->has_byte_offset) {
            end_off = f->byte_offset + total_len;
            ds_overlay_next = end_off;
            if (end_off > ds_next_cursor) {
                ds_next_cursor = end_off;
            }
        } else if (f->pos_start > 0u) {
            f->byte_offset = f->pos_start - 1u;
            f->has_byte_offset = 1u;
            end_off = f->byte_offset + total_len;
            ds_overlay_next = end_off;
            if (end_off > ds_next_cursor) {
                ds_next_cursor = end_off;
            }
        } else {
            f->byte_offset = ds_next_cursor;
            end_off = f->byte_offset + total_len;
            ds_next_cursor = end_off;
            ds_overlay_next = end_off;
        }

        subf_next[i] = f->byte_offset;
        if (end_off > max_end) {
            max_end = end_off;
        }
    }

    ds->byte_size = max_end;
    ds->is_byte_backed = (!ds->is_indds && ds->byte_size > 0u) ? 1u : 0u;

    if (heap_next) {
        free(subf_next);
    }
    return 0;
}

/* =========================================================================
 * Module Lifecycle & Arena Pool
 * ========================================================================= */

void ibmi_ir_module_init(IbmiIrModule *m)
{
    if (m == NULL) {
        return;
    }
    memset(m, 0, sizeof(*m));
}

void ibmi_ir_module_free(IbmiIrModule *m)
{
    size_t i;
    if (m == NULL) {
        return;
    }
    for (i = 0; i < m->arena_count; i++) {
        free(m->arena_ptrs[i]);
    }
    free(m->arena_ptrs);
    free(m->globals);
    free(m->main_subrs);
    for (i = 0; i < m->n_procs; i++) {
        free(m->procs[i].vars);
        free(m->procs[i].structs);
        free(m->procs[i].subrs);
    }
    memset(m, 0, sizeof(*m));
}

void *ibmi_ir_alloc(IbmiIrModule *m, size_t size)
{
    void *ptr;
    if (m == NULL || size == 0u) {
        return NULL;
    }
    if (m->arena_count >= m->arena_cap) {
        size_t new_cap = (m->arena_cap == 0u) ? 64u : m->arena_cap * 2u;
        void **np = (void **)realloc(m->arena_ptrs, new_cap * sizeof(void *));
        if (np == NULL) {
            return NULL;
        }
        m->arena_ptrs = np;
        m->arena_cap = new_cap;
    }
    ptr = calloc(1u, size);
    if (ptr == NULL) {
        return NULL;
    }
    m->arena_ptrs[m->arena_count++] = ptr;
    return ptr;
}

char *ibmi_ir_strndup(IbmiIrModule *m, const char *s, size_t n)
{
    char *copy;
    if (m == NULL || s == NULL) {
        return NULL;
    }
    copy = (char *)ibmi_ir_alloc(m, n + 1u);
    if (copy == NULL) {
        return NULL;
    }
    if (n > 0u) {
        memcpy(copy, s, n);
    }
    copy[n] = '\0';
    return copy;
}

char *ibmi_ir_strdup(IbmiIrModule *m, const char *s)
{
    if (s == NULL) {
        return NULL;
    }
    return ibmi_ir_strndup(m, s, strlen(s));
}

int ibmi_ir_add_diag(IbmiIrModule *m, const char *msgid, int severity,
                     unsigned line, const char *file, const char *fmt, ...)
{
    va_list ap;
    if (m == NULL) {
        return -1;
    }
    if (severity >= 20) {
        m->error_count++;
    }
    if (m->diag_count < IBMI_IR_MAX_DIAGS) {
        IbmiIrDiag *d = &m->diags[m->diag_count++];
        memset(d, 0, sizeof(*d));
        snprintf(d->msgid, sizeof(d->msgid), "%s", msgid != NULL ? msgid : "RNF0099");
        d->severity = severity;
        d->line = line;
        if (file != NULL) {
            size_t fl = strlen(file);
            if (fl >= sizeof(d->file)) fl = sizeof(d->file) - 1u;
            memcpy(d->file, file, fl);
            d->file[fl] = '\0';
        } else if (m->source_file[0] != '\0') {
            size_t fl = strlen(m->source_file);
            if (fl >= sizeof(d->file)) fl = sizeof(d->file) - 1u;
            memcpy(d->file, m->source_file, fl);
            d->file[fl] = '\0';
        }
        va_start(ap, fmt);
        vsnprintf(d->text, sizeof(d->text), fmt != NULL ? fmt : "", ap);
        va_end(ap);
    }
    return -1;
}

int ibmi_ir_stmt_list_push(IbmiIrModule *m, IbmiIrStmtList *list,
                           IbmiIrStmt *stmt)
{
    if (m == NULL || list == NULL || stmt == NULL) {
        return -1;
    }
    if (list->count >= list->cap) {
        size_t new_cap = (list->cap == 0u) ? 8u : list->cap * 2u;
        IbmiIrStmt **ni = (IbmiIrStmt **)ibmi_ir_alloc(m, new_cap * sizeof(*ni));
        if (ni == NULL) {
            return -1;
        }
        if (list->items != NULL && list->count > 0u) {
            memcpy(ni, list->items, list->count * sizeof(*ni));
        }
        list->items = ni;
        list->cap = new_cap;
    }
    list->items[list->count++] = stmt;
    return 0;
}

/* =========================================================================
 * Symbol & File Lookups
 * ========================================================================= */

const IbmiIrFile *ibmi_ir_find_file(const IbmiIrModule *m, const char *name)
{
    size_t i;
    if (m == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < m->n_files; i++) {
        if (ir_eq_ci(m->files[i].name, name)) {
            return &m->files[i];
        }
    }
    return NULL;
}

const IbmiIrFile *ibmi_ir_find_file_by_target(const IbmiIrModule *m,
                                              const char *target,
                                              int *is_fmt_out)
{
    size_t i, j;
    if (is_fmt_out != NULL) {
        *is_fmt_out = 0;
    }
    if (m == NULL || target == NULL) {
        return NULL;
    }
    for (i = 0; i < m->n_files; i++) {
        const IbmiIrFile *f = &m->files[i];
        if (ir_eq_ci(f->name, target)) {
            return f;
        }
        if (f->renamed_fmt[0] != '\0' && ir_eq_ci(f->renamed_fmt, target)) {
            if (is_fmt_out != NULL) *is_fmt_out = 1;
            return f;
        }
        if (f->record_fmt[0] != '\0' && ir_eq_ci(f->record_fmt, target)) {
            if (is_fmt_out != NULL) *is_fmt_out = 1;
            return f;
        }
        for (j = 0; j < f->n_sfiles; j++) {
            if (ir_eq_ci(f->sfiles[j].sfl_fmt, target)) {
                if (is_fmt_out != NULL) *is_fmt_out = 1;
                return f;
            }
        }
        for (j = 0; j < f->n_formats; j++) {
            if (ir_eq_ci(f->formats[j].name, target)) {
                if (is_fmt_out != NULL) *is_fmt_out = 1;
                return f;
            }
        }
    }
    return NULL;
}

const IbmiIrDs *ibmi_ir_find_ds(const IbmiIrModule *m, const IbmiIrProc *proc,
                                const char *name)
{
    size_t i;
    if (m == NULL || name == NULL) {
        return NULL;
    }
    if (proc != NULL) {
        for (i = 0; i < proc->n_structs; i++) {
            if (ir_eq_ci(proc->structs[i].name, name)) {
                return &proc->structs[i];
            }
        }
    }
    for (i = 0; i < m->n_structs; i++) {
        if (ir_eq_ci(m->structs[i].name, name)) {
            return &m->structs[i];
        }
    }
    return NULL;
}

const IbmiIrVar *ibmi_ir_find_var(const IbmiIrModule *m, const IbmiIrProc *proc,
                                  const char *name)
{
    size_t i;
    if (m == NULL || name == NULL) {
        return NULL;
    }
    if (proc != NULL) {
        for (i = 0; i < proc->n_vars; i++) {
            if (ir_eq_ci(proc->vars[i].name, name)) {
                return &proc->vars[i];
            }
        }
    }
    for (i = 0; i < m->n_globals; i++) {
        if (ir_eq_ci(m->globals[i].name, name)) {
            return &m->globals[i];
        }
    }
    return NULL;
}

const IbmiIrProto *ibmi_ir_find_proto(const IbmiIrModule *m, const char *name)
{
    size_t i;
    if (m == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < m->n_protos; i++) {
        if (ir_eq_ci(m->protos[i].name, name)) {
            return &m->protos[i];
        }
    }
    return NULL;
}

const IbmiIrProc *ibmi_ir_find_proc(const IbmiIrModule *m, const char *name)
{
    size_t i;
    if (m == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < m->n_procs; i++) {
        if (ir_eq_ci(m->procs[i].name, name)) {
            return &m->procs[i];
        }
    }
    return NULL;
}

const IbmiIrSqlCursor *ibmi_ir_find_cursor(const IbmiIrModule *m,
                                           const char *name)
{
    size_t i;
    if (m == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < m->n_cursors; i++) {
        if (ir_eq_ci(m->cursors[i].name, name)) {
            return &m->cursors[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * Human-Readable IR Dumper (`ibmic --emit-ir`)
 * ========================================================================= */

static void dump_indent(FILE *out, int depth)
{
    int i;
    for (i = 0; i < depth; i++) {
        fputs("  ", out);
    }
}

static void dump_type(const IbmiIrType *t, FILE *out)
{
    if (t == NULL) {
        fputs("VOID", out);
        return;
    }
    switch (t->kind) {
    case IBMI_IR_TY_INT:
        fprintf(out, "%s(%u)", t->is_unsigned ? "UNS" : "INT", t->digits);
        break;
    case IBMI_IR_TY_PACKED:
        fprintf(out, "PACKED(%u:%u)", t->digits, t->scale);
        break;
    case IBMI_IR_TY_ZONED:
        fprintf(out, "ZONED(%u:%u)", t->digits, t->scale);
        break;
    case IBMI_IR_TY_CHAR:
        fprintf(out, "CHAR(%u)", t->length);
        break;
    case IBMI_IR_TY_VARCHAR:
        fprintf(out, "VARCHAR(%u)", t->length);
        break;
    case IBMI_IR_TY_DATE:
        fprintf(out, "DATE(%s)", t->fmt[0] ? t->fmt : "*ISO");
        break;
    case IBMI_IR_TY_TIME:
        fprintf(out, "TIME(%s)", t->fmt[0] ? t->fmt : "*ISO");
        break;
    case IBMI_IR_TY_DS:
        fprintf(out, "DS(%s)", t->ds_name[0] ? t->ds_name : "anon");
        break;
    default:
        fputs(ibmi_ir_type_kind_name(t->kind), out);
        break;
    }
}

static void dump_expr(const IbmiIrExpr *e, FILE *out)
{
    size_t i;
    if (e == NULL) {
        fputs("<null>", out);
        return;
    }
    switch (e->kind) {
    case IBMI_IR_EXPR_INT_LIT:
        if (e->u.int_lit.scale > 0u) {
            fprintf(out, "%" PRId64 "e-%u", e->u.int_lit.val, e->u.int_lit.scale);
        } else {
            fprintf(out, "%" PRId64, e->u.int_lit.val);
        }
        break;
    case IBMI_IR_EXPR_STR_LIT:
        fprintf(out, "'%s'", e->u.str_lit.data ? e->u.str_lit.data : "");
        break;
    case IBMI_IR_EXPR_BOOL_LIT:
        fputs(e->u.bool_lit.val ? "*ON" : "*OFF", out);
        break;
    case IBMI_IR_EXPR_FIG_CONST:
        switch (e->u.fig.kind) {
        case IBMI_IR_FIG_BLANK: fputs("*BLANKS", out); break;
        case IBMI_IR_FIG_ZERO:  fputs("*ZEROS", out); break;
        case IBMI_IR_FIG_LOVAL: fputs("*LOVAL", out); break;
        case IBMI_IR_FIG_HIVAL: fputs("*HIVAL", out); break;
        case IBMI_IR_FIG_START: fputs("*START", out); break;
        case IBMI_IR_FIG_END:   fputs("*END", out); break;
        case IBMI_IR_FIG_ALL:   fprintf(out, "*ALL'%s'", e->u.fig.all_str ? e->u.fig.all_str : ""); break;
        default:                fputs("*FIG", out); break;
        }
        break;
    case IBMI_IR_EXPR_VAR:
        fputs(e->u.var.name, out);
        if (e->u.var.index != NULL) {
            fputc('(', out);
            dump_expr(e->u.var.index, out);
            fputc(')', out);
        }
        if (e->u.var.field[0] != '\0') {
            fprintf(out, ".%s", e->u.var.field);
            if (e->u.var.field_index != NULL) {
                fputc('(', out);
                dump_expr(e->u.var.field_index, out);
                fputc(')', out);
            }
        }
        break;
    case IBMI_IR_EXPR_IND:
        if (e->u.ind.index != NULL) {
            fputs("*IN(", out);
            dump_expr(e->u.ind.index, out);
            fputc(')', out);
        } else if (e->u.ind.ind_num == 0) {
            fputs("*INLR", out);
        } else if (e->u.ind.ind_num >= 130 && e->u.ind.ind_num <= 137) {
            static const char of_letters[8] = { 'A','B','C','D','E','F','G','V' };
            fprintf(out, "*INO%c", of_letters[e->u.ind.ind_num - 130]);
        } else {
            fprintf(out, "*IN%02d", e->u.ind.ind_num);
        }
        break;
    case IBMI_IR_EXPR_UNARY:
        fputc('(', out);
        if (e->u.unary.op == IBMI_IR_UOP_NEG) fputc('-', out);
        else if (e->u.unary.op == IBMI_IR_UOP_POS) fputc('+', out);
        else fputs("NOT ", out);
        dump_expr(e->u.unary.operand, out);
        fputc(')', out);
        break;
    case IBMI_IR_EXPR_BINARY:
        fputc('(', out);
        dump_expr(e->u.binary.lhs, out);
        fprintf(out, " %s ",
                ir_lookup_name(ir_bop_names,
                               sizeof(ir_bop_names) / sizeof(ir_bop_names[0]),
                               (int)e->u.binary.op, "?"));
        dump_expr(e->u.binary.rhs, out);
        fputc(')', out);
        break;
    case IBMI_IR_EXPR_BIF:
        fputs(ibmi_ir_bif_kind_name(e->u.bif.kind), out);
        fputc('(', out);
        for (i = 0; i < e->u.bif.n_args; i++) {
            if (i > 0u) fputs(" : ", out);
            dump_expr(e->u.bif.args[i], out);
        }
        if (e->u.bif.special_arg[0] != '\0') {
            if (e->u.bif.n_args > 0u) fputs(" : ", out);
            fputs(e->u.bif.special_arg, out);
        }
        fputc(')', out);
        break;
    case IBMI_IR_EXPR_CALL:
        fprintf(out, "%s(", e->u.call.callee);
        for (i = 0; i < e->u.call.n_args; i++) {
            if (i > 0u) fputs(" : ", out);
            dump_expr(e->u.call.args[i], out);
        }
        fputc(')', out);
        break;
    case IBMI_IR_EXPR_KEYLIST:
        fputc('(', out);
        for (i = 0; i < e->u.keylist.n_items; i++) {
            if (i > 0u) fputs(" : ", out);
            dump_expr(e->u.keylist.items[i], out);
        }
        fputc(')', out);
        break;
    }
}

static void dump_stmt_list(const IbmiIrStmtList *list, int depth, FILE *out);

static void dump_stmt(const IbmiIrStmt *s, int depth, FILE *out)
{
    size_t i;
    if (s == NULL) {
        return;
    }
    dump_indent(out, depth);
    fprintf(out, "[L%u] ", s->line);
    switch (s->kind) {
    case IBMI_IR_STMT_NOP:
        fputs("NOP\n", out);
        break;
    case IBMI_IR_STMT_ASSIGN: {
        static const char *const op_str[] = { "=", "+=", "-=", "*=", "/=" };
        fputs(s->u.assign.half_adjust ? "EVAL(H) " :
              (s->u.assign.right_adjust ? "EVALR " : "ASSIGN "), out);
        dump_expr(s->u.assign.lhs, out);
        fprintf(out, " %s ", op_str[(unsigned)s->u.assign.op % 5u]);
        dump_expr(s->u.assign.rhs, out);
        fputc('\n', out);
        break;
    }
    case IBMI_IR_STMT_IF:
        fputs("IF ", out);
        dump_expr(s->u.if_s.cond, out);
        fputs(":\n", out);
        dump_stmt_list(&s->u.if_s.then_body, depth + 1, out);
        for (i = 0; i < s->u.if_s.n_elseifs; i++) {
            dump_indent(out, depth);
            fprintf(out, "[L%u] ELSEIF ", s->u.if_s.elseifs[i].line);
            dump_expr(s->u.if_s.elseifs[i].cond, out);
            fputs(":\n", out);
            dump_stmt_list(&s->u.if_s.elseifs[i].body, depth + 1, out);
        }
        if (s->u.if_s.else_body.count > 0u) {
            dump_indent(out, depth);
            fputs("ELSE:\n", out);
            dump_stmt_list(&s->u.if_s.else_body, depth + 1, out);
        }
        break;
    case IBMI_IR_STMT_SELECT:
        fputs("SELECT:\n", out);
        for (i = 0; i < s->u.select_s.n_whens; i++) {
            dump_indent(out, depth + 1);
            fprintf(out, "[L%u] WHEN ", s->u.select_s.whens[i].line);
            dump_expr(s->u.select_s.whens[i].cond, out);
            fputs(":\n", out);
            dump_stmt_list(&s->u.select_s.whens[i].body, depth + 2, out);
        }
        if (s->u.select_s.other_body.count > 0u) {
            dump_indent(out, depth + 1);
            fputs("OTHER:\n", out);
            dump_stmt_list(&s->u.select_s.other_body, depth + 2, out);
        }
        break;
    case IBMI_IR_STMT_DOW:
        fputs("DOW ", out);
        dump_expr(s->u.loop_s.cond, out);
        fputs(":\n", out);
        dump_stmt_list(&s->u.loop_s.body, depth + 1, out);
        break;
    case IBMI_IR_STMT_DOU:
        fputs("DOU ", out);
        dump_expr(s->u.loop_s.cond, out);
        fputs(":\n", out);
        dump_stmt_list(&s->u.loop_s.body, depth + 1, out);
        break;
    case IBMI_IR_STMT_FOR:
        fputs("FOR ", out);
        dump_expr(s->u.for_s.var, out);
        fputs(" = ", out);
        dump_expr(s->u.for_s.start, out);
        if (s->u.for_s.step != NULL) {
            fputs(" BY ", out);
            dump_expr(s->u.for_s.step, out);
        }
        fprintf(out, " %s ", s->u.for_s.is_downto ? "DOWNTO" : "TO");
        dump_expr(s->u.for_s.end, out);
        fputs(":\n", out);
        dump_stmt_list(&s->u.for_s.body, depth + 1, out);
        break;
    case IBMI_IR_STMT_LEAVE:
        fputs("LEAVE\n", out);
        break;
    case IBMI_IR_STMT_ITER:
        fputs("ITER\n", out);
        break;
    case IBMI_IR_STMT_EXSR:
        fprintf(out, "EXSR %s\n", s->u.exsr.subr_name);
        break;
    case IBMI_IR_STMT_LEAVESR:
        fputs("LEAVESR\n", out);
        break;
    case IBMI_IR_STMT_MONITOR:
        fputs("MONITOR:\n", out);
        dump_stmt_list(&s->u.monitor.try_body, depth + 1, out);
        for (i = 0; i < s->u.monitor.n_handlers; i++) {
            dump_indent(out, depth);
            fprintf(out, "[L%u] ON-ERROR:\n", s->u.monitor.handlers[i].line);
            dump_stmt_list(&s->u.monitor.handlers[i].body, depth + 1, out);
        }
        break;
    case IBMI_IR_STMT_CALL:
        fprintf(out, "CALL%s %s(", s->u.call.is_dynamic_pgm ? "[PGM]" : "P",
                s->u.call.callee);
        for (i = 0; i < s->u.call.n_args; i++) {
            if (i > 0u) fputs(" : ", out);
            dump_expr(s->u.call.args[i], out);
        }
        fputs(")\n", out);
        break;
    case IBMI_IR_STMT_DSPLY:
        fputs("DSPLY ", out);
        dump_expr(s->u.dsply.expr, out);
        fputc('\n', out);
        break;
    case IBMI_IR_STMT_SND_MSG:
        fprintf(out, "SND-MSG %s ", s->u.snd_msg.msg_type);
        dump_expr(s->u.snd_msg.expr, out);
        fputc('\n', out);
        break;
    case IBMI_IR_STMT_RETURN:
        fputs("RETURN", out);
        if (s->u.ret.expr != NULL) {
            fputc(' ', out);
            dump_expr(s->u.ret.expr, out);
        }
        fputc('\n', out);
        break;
    case IBMI_IR_STMT_CLEAR:
        fprintf(out, "CLEAR %s\n", s->u.clear_reset.target);
        break;
    case IBMI_IR_STMT_RESET:
        fprintf(out, "RESET %s\n", s->u.clear_reset.target);
        break;
    case IBMI_IR_STMT_FILE_IO:
        fprintf(out, "%s ", ibmi_ir_file_io_name(s->u.file_io.op));
        if (s->u.file_io.key != NULL) {
            dump_expr(s->u.file_io.key, out);
            fputc(' ', out);
        }
        fputs(s->u.file_io.target, out);
        if (s->u.file_io.ds_target != NULL) {
            fputc(' ', out);
            dump_expr(s->u.file_io.ds_target, out);
        }
        fputc('\n', out);
        break;
    case IBMI_IR_STMT_DTAARA:
        fprintf(out, "%s%s %s\n", s->u.dtaara.is_out ? "OUT" : "IN",
                s->u.dtaara.lock_flag ? " *LOCK" : "", s->u.dtaara.var_name);
        break;
    case IBMI_IR_STMT_SQL:
        fprintf(out, "SQL %s",
                ir_lookup_name(ir_sql_names,
                               sizeof(ir_sql_names) / sizeof(ir_sql_names[0]),
                               (int)s->u.sql.kind, "SQL"));
        if (s->u.sql.cursor_name[0] != '\0') {
            fprintf(out, " cursor=%s", s->u.sql.cursor_name);
        }
        if (s->u.sql.sql_text != NULL) {
            fprintf(out, " \"%s\"", s->u.sql.sql_text);
        }
        if (s->u.sql.n_in_params > 0u) {
            fputs(" params=(", out);
            for (i = 0; i < s->u.sql.n_in_params; i++) {
                if (i > 0u) fputs(", ", out);
                dump_expr(s->u.sql.in_params[i], out);
            }
            fputc(')', out);
        }
        if (s->u.sql.n_into_vars > 0u) {
            fputs(" into=(", out);
            for (i = 0; i < s->u.sql.n_into_vars; i++) {
                if (i > 0u) fputs(", ", out);
                dump_expr(s->u.sql.into_vars[i], out);
            }
            fputc(')', out);
        }
        fputc('\n', out);
        break;
    case IBMI_IR_STMT_COMMIT:
        fprintf(out, "COMMIT%s\n", s->u.cmt.err_ext ? "(E)" : "");
        break;
    case IBMI_IR_STMT_ROLBK:
        fprintf(out, "ROLBK%s\n", s->u.cmt.err_ext ? "(E)" : "");
        break;
    case IBMI_IR_STMT_GOTO:
        fprintf(out, "GOTO %s\n", s->u.lbl.name);
        break;
    case IBMI_IR_STMT_LABEL:
        fprintf(out, "LABEL %s\n", s->u.lbl.name);
        break;
    case IBMI_IR_STMT_TEST:
        fprintf(out, "TEST(%c%s) %s ", s->u.test_op.test_kind ? s->u.test_op.test_kind : 'D',
                s->u.test_op.err_ext ? "E" : "", s->u.test_op.fmt);
        if (s->u.test_op.expr != NULL) dump_expr(s->u.test_op.expr, out);
        fputc('\n', out);
        break;
    case IBMI_IR_STMT_MOVEA:
        fprintf(out, "MOVEA%s ", s->u.movea.pad_p ? "(P)" : "");
        if (s->u.movea.src != NULL) dump_expr(s->u.movea.src, out);
        fprintf(out, " -> ");
        if (s->u.movea.dst != NULL) dump_expr(s->u.movea.dst, out);
        fputc('\n', out);
        break;
    }
}

static void dump_stmt_list(const IbmiIrStmtList *list, int depth, FILE *out)
{
    size_t i;
    for (i = 0; i < list->count; i++) {
        dump_stmt(list->items[i], depth, out);
    }
}

static void dump_var_list(const IbmiIrVar *vars, size_t n, int depth, FILE *out)
{
    size_t i;
    for (i = 0; i < n; i++) {
        const IbmiIrVar *v = &vars[i];
        dump_indent(out, depth);
        fprintf(out, "VAR %s : ", v->name);
        dump_type(&v->type, out);
        if (v->dim > 0u) fprintf(out, " DIM(%u)", v->dim);
        if (v->is_const) fputs(" CONST", out);
        if (v->is_param) fprintf(out, " PARAM#%d", v->param_idx);
        if (v->is_file_field) fputs(" FILE_FIELD", out);
        if (v->is_dtaara) fprintf(out, " DTAARA(%s)", v->dtaara_name);
        if (v->init_expr != NULL) {
            fputs(" INZ(", out);
            dump_expr(v->init_expr, out);
            fputc(')', out);
        }
        fputc('\n', out);
    }
}

void ibmi_ir_dump(const IbmiIrModule *m, FILE *out)
{
    size_t i, j;
    if (m == NULL || out == NULL) {
        return;
    }
    fprintf(out, "IBMI_IR_MODULE file=\"%s\" nomain=%d sql=%d\n",
            m->source_file, (int)m->ctl_opt.nomain, m->uses_sql);

    for (i = 0; i < m->n_files; i++) {
        const IbmiIrFile *f = &m->files[i];
        const char *kname = (f->kind == IBMI_IR_FILE_WORKSTN) ? "WORKSTN"
                          : (f->kind == IBMI_IR_FILE_PRINTER) ? "PRINTER"
                          : "DISK";
        fprintf(out, "  FILE %s %s keyed=%d usropn=%d commit=%d usage=0x%x",
                f->name, kname,
                (int)f->keyed, (int)f->usropn, (int)f->commit_ctl, f->usage);
        if (f->extfile[0]) fprintf(out, " extfile=%s", f->extfile);
        if (f->indds_name[0]) fprintf(out, " indds=%s", f->indds_name);
        if (f->page_cols > 0u) fprintf(out, " cols=%u", (unsigned)f->page_cols);
        if (f->oflind[0]) fprintf(out, " oflind=%s", f->oflind);
        for (j = 0; j < f->n_sfiles; j++) {
            fprintf(out, " sfile(%s:%s)",
                    f->sfiles[j].sfl_fmt, f->sfiles[j].rrn_var);
        }
        fprintf(out, " fields=%zu\n", f->n_fields);
    }

    for (i = 0; i < m->n_structs; i++) {
        const IbmiIrDs *ds = &m->structs[i];
        fprintf(out, "  DS %s qualified=%d template=%d indds=%d dim=%u bytes=%u byte_backed=%d\n",
                ds->name, (int)ds->is_qualified, (int)ds->is_template,
                (int)ds->is_indds, ds->dim, ds->byte_size, (int)ds->is_byte_backed);
        for (j = 0; j < ds->n_fields; j++) {
            fprintf(out, "    SUBF %s : ", ds->fields[j].name);
            dump_type(&ds->fields[j].type, out);
            fprintf(out, " [off=%u len=%u]", ds->fields[j].byte_offset, ds->fields[j].byte_len);
            if (ds->fields[j].pos_start > 0u) {
                fprintf(out, " POS(%u)", ds->fields[j].pos_start);
            }
            if (ds->fields[j].overlay_target[0] != '\0') {
                if (ds->fields[j].overlay_pos == IBMI_IR_OVERLAY_NEXT) {
                    fprintf(out, " OVERLAY(%s:*NEXT)", ds->fields[j].overlay_target);
                } else if (ds->fields[j].overlay_pos > 0u) {
                    fprintf(out, " OVERLAY(%s:%u)", ds->fields[j].overlay_target, ds->fields[j].overlay_pos);
                } else {
                    fprintf(out, " OVERLAY(%s)", ds->fields[j].overlay_target);
                }
            }
            if (ds->fields[j].dim > 0u) {
                fprintf(out, " DIM(%u)", ds->fields[j].dim);
            }
            fputc('\n', out);
        }
    }

    dump_var_list(m->globals, m->n_globals, 1, out);

    for (i = 0; i < m->n_protos; i++) {
        const IbmiIrProto *pr = &m->protos[i];
        fprintf(out, "  PROTO %s %s(%s) -> ",
                pr->name,
                pr->ext_kind == IBMI_IR_EXT_PGM ? "EXTPGM" : "EXTPROC",
                pr->ext_name);
        dump_type(&pr->ret_type, out);
        fprintf(out, " params=%zu\n", pr->n_params);
    }

    for (i = 0; i < m->n_cursors; i++) {
        fprintf(out, "  CURSOR %s \"%s\"\n",
                m->cursors[i].name,
                m->cursors[i].sql_text ? m->cursors[i].sql_text : "");
    }

    for (i = 0; i < m->n_procs; i++) {
        const IbmiIrProc *pr = &m->procs[i];
        fprintf(out, "  PROC %s main=%d export=%d -> ",
                pr->name, (int)pr->is_main, (int)pr->is_export);
        dump_type(&pr->ret_type, out);
        fputc('\n', out);
        dump_var_list(pr->vars, pr->n_vars, 2, out);
        dump_stmt_list(&pr->body, 2, out);
        for (j = 0; j < pr->n_subrs; j++) {
            fprintf(out, "    SUBR %s:\n", pr->subrs[j].name);
            dump_stmt_list(&pr->subrs[j].body, 3, out);
        }
    }

    for (i = 0; i < m->n_main_subrs; i++) {
        fprintf(out, "  MAIN_SUBR %s:\n", m->main_subrs[i].name);
        dump_stmt_list(&m->main_subrs[i].body, 2, out);
    }
}
