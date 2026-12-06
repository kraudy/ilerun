/* Structured C11 Backend Emitter (Typed IBM i Mid-IR -> Warning-Free C11).
 *
 * Emits stateless, pure C11 modules targeting `ibmi_ile_rt.h` with `#line`
 * directives for DWARF source-level debugging.
 *
 * ZERO PowerPC-AS headers or symbols.
 * ZERO hidden process-global mutable state (all module state lives in a
 * caller-stack-allocated RpgModCtx struct).
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_ir.h"
#include "ibmi_dec.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Section 1: Growable String Buffer & Identifier Helpers
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} EmitBuf;

static void eb_init(EmitBuf *b)
{
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static void eb_free(EmitBuf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static void eb_append_n(EmitBuf *b, const char *s, size_t n)
{
    if (b->oom || n == 0u) return;
    if (b->len + n + 1u > b->cap) {
        size_t ncap = b->cap == 0u ? 1024u : b->cap * 2u;
        char *nd;
        while (ncap < b->len + n + 1u) ncap *= 2u;
        nd = (char *)realloc(b->data, ncap);
        if (nd == NULL) {
            b->oom = 1;
            return;
        }
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void eb_append(EmitBuf *b, const char *s)
{
    if (s != NULL) eb_append_n(b, s, strlen(s));
}

static void eb_printf(EmitBuf *b, const char *fmt, ...)
{
    va_list ap, ap2;
    int n;
    if (b->oom) return;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0u, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return;
    }
    if (b->len + (size_t)n + 1u > b->cap) {
        size_t ncap = b->cap == 0u ? 1024u : b->cap * 2u;
        char *nd;
        while (ncap < b->len + (size_t)n + 1u) ncap *= 2u;
        nd = (char *)realloc(b->data, ncap);
        if (nd == NULL) {
            b->oom = 1;
            va_end(ap2);
            return;
        }
        b->data = nd;
        b->cap = ncap;
    }
    vsnprintf(b->data + b->len, (size_t)n + 1u, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
}

static void eb_append_cstr(EmitBuf *b, const char *s)
{
    eb_append_n(b, "\"", 1u);
    if (s != NULL) {
        while (*s != '\0') {
            unsigned char c = (unsigned char)*s++;
            if (c == '\\') eb_append_n(b, "\\\\", 2u);
            else if (c == '"') eb_append_n(b, "\\\"", 2u);
            else if (c == '\n') eb_append_n(b, "\\n", 2u);
            else if (c == '\r') eb_append_n(b, "\\r", 2u);
            else if (c == '\t') eb_append_n(b, "\\t", 2u);
            else if (c < 0x20u || c >= 0x7fu) eb_printf(b, "\\%03o", (unsigned)c);
            else eb_append_n(b, (const char *)&c, 1u);
        }
    }
    eb_append_n(b, "\"", 1u);
}

static int em_eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return 0;
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/* Sanitize RPG identifier (@, #, $, or non-ASCII national variant chars) into valid C identifier */
static void em_c_ident(const char *rpg_name, char *out, size_t cap)
{
    size_t i = 0u, o = 0u;
    static const char hex[] = "0123456789ABCDEF";
    if (cap == 0u) return;
    if (rpg_name == NULL) { out[0] = '\0'; return; }
    while (rpg_name[i] != '\0' && o + 5u < cap) {
        unsigned char raw = (unsigned char)rpg_name[i++];
        if (raw >= 0x80u) {
            out[o++] = '_'; out[o++] = 'x';
            out[o++] = hex[(raw >> 4) & 0x0Fu];
            out[o++] = hex[raw & 0x0Fu];
        } else {
            char c = (char)toupper(raw);
            if (isalnum((unsigned char)c) || c == '_') {
                out[o++] = c;
            } else if (c == '@') {
                out[o++] = '_'; out[o++] = 'A';
            } else if (c == '#') {
                out[o++] = '_'; out[o++] = 'H';
            } else if (c == '$') {
                out[o++] = '_'; out[o++] = 'D';
            } else {
                out[o++] = '_';
            }
        }
    }
    out[o] = '\0';
}

static void em_indent(EmitBuf *b, int depth)
{
    int i;
    for (i = 0; i < depth; i++) eb_append_n(b, "    ", 4u);
}

static void em_emit_line_dir(EmitBuf *b, unsigned line, const char *file)
{
    if (line > 0u && file != NULL && file[0] != '\0') {
        eb_printf(b, "#line %u ", line);
        eb_append_cstr(b, file);
        eb_append_n(b, "\n", 1u);
    }
}

typedef struct {
    const IbmiIrModule *m;
    const IbmiIrProc *proc; /* current proc (NULL or main_proc -> global scope) */
    EmitBuf *out;
    EmitBuf *proc_decls;    /* stack-local call spill / temp declarations for current function */
    unsigned tmp_seq;
    int monitor_depth;
    int loop_mon_depth;
    unsigned monitor_id;
    int in_main_subr;
    unsigned inline_subr_id;
} EmitCtx;

static int em_is_str_or_ds(const IbmiIrType *t);

static uint32_t em_ret_buf_need(const EmitCtx *ec, const IbmiIrProc *callee_proc,
                                const IbmiIrType *ret_ty)
{
    if (ret_ty == NULL) return 1024u;
    if (ret_ty->kind == IBMI_IR_TY_DS) {
        const IbmiIrDs *ds = NULL;
        if (callee_proc != NULL) ds = ibmi_ir_find_ds(ec->m, callee_proc, ret_ty->ds_name);
        if (ds == NULL) ds = ibmi_ir_find_ds(ec->m, ec->proc, ret_ty->ds_name);
        if (ds == NULL) ds = ibmi_ir_find_ds(ec->m, NULL, ret_ty->ds_name);
        if (ds != NULL && ds->byte_size > 0u) return ds->byte_size + 1u;
        return ret_ty->length > 0u ? ret_ty->length + 1u : 1024u;
    }
    if (ibmi_ir_type_is_string(ret_ty) && ret_ty->length > 0u) {
        return ret_ty->length + 1u;
    }
    return 1024u;
}

static void em_emit_err_check(EmitCtx *ec, EmitBuf *o, int depth, int is_err_ext)
{
    em_indent(o, depth);
    eb_append(o, "if (ctx->job != NULL && ctx->job->last_unhandled_err != 0) { "
                 "ctx->last_error = 1; ctx->last_status = ctx->job->last_unhandled_err; "
                 "ctx->err_raised = 1; ctx->job->last_unhandled_err = 0; }\n");
    if (is_err_ext) {
        em_indent(o, depth);
        eb_append(o, "ctx->err_raised = 0;\n");
        return;
    }
    em_indent(o, depth);
    if (ec->monitor_depth > 0) {
        eb_printf(o, "if (ctx->err_raised) { goto rpg_mon_%u; }\n",
                  ec->monitor_id);
    } else if (ec->in_main_subr) {
        eb_append(o, "if (ctx->err_raised) { if (ctx->mon_active == 0) ctx->unhandled_err = ctx->last_status ? ctx->last_status : 9999; return; }\n");
    } else if (ec->proc == NULL || ec->proc->is_main) {
        eb_append(o, "if (ctx->err_raised) { if (ctx->mon_active == 0) ctx->unhandled_err = ctx->last_status ? ctx->last_status : 9999; goto rpg_exit; }\n");
    } else if (ec->proc->ret_type.kind == IBMI_IR_TY_VOID) {
        eb_append(o, "if (ctx->err_raised) { if (ctx->mon_active == 0) ctx->unhandled_err = ctx->last_status ? ctx->last_status : 9999; return; }\n");
    } else if (em_is_str_or_ds(&ec->proc->ret_type)) {
        eb_append(o, "if (ctx->err_raised) { if (ctx->mon_active == 0) ctx->unhandled_err = ctx->last_status ? ctx->last_status : 9999; rpg_str_assign(ret_buf, ret_cap, \"\"); return ret_buf; }\n");
    } else {
        eb_append(o, "if (ctx->err_raised) { if (ctx->mon_active == 0) ctx->unhandled_err = ctx->last_status ? ctx->last_status : 9999; return 0LL; }\n");
    }
}

static int em_ds_field_overlaps_prior(const IbmiIrDs *ds, size_t fi)
{
    size_t pj;
    uint32_t f_start, f_len, f_end;
    if (ds == NULL || fi >= ds->n_fields) return 0;
    if (ds->fields[fi].overlay_target[0] != '\0') return 1;
    f_start = ds->fields[fi].byte_offset;
    f_len = ds->fields[fi].byte_len > 0u ? ds->fields[fi].byte_len : 1u;
    if (ds->fields[fi].dim > 1u) {
        uint32_t stride = ds->fields[fi].array_stride > 0u ? ds->fields[fi].array_stride : f_len;
        f_len = stride * ds->fields[fi].dim;
    }
    f_end = f_start + f_len;
    for (pj = 0u; pj < fi; pj++) {
        uint32_t p_start, p_len, p_end;
        if (ds->fields[pj].overlay_target[0] != '\0') continue;
        p_start = ds->fields[pj].byte_offset;
        p_len = ds->fields[pj].byte_len > 0u ? ds->fields[pj].byte_len : 1u;
        if (ds->fields[pj].dim > 1u) {
            uint32_t stride = ds->fields[pj].array_stride > 0u ? ds->fields[pj].array_stride : p_len;
            p_len = stride * ds->fields[pj].dim;
        }
        p_end = p_start + p_len;
        if (f_start < p_end && p_start < f_end) return 1;
    }
    return 0;
}

/* =========================================================================
 * Section 2: Variable & Expression Code Generation
 * ========================================================================= */

static const IbmiIrVar *em_find_local_var(const IbmiIrProc *proc, const char *name)
{
    size_t i;
    if (proc == NULL || proc->is_main) return NULL;
    for (i = 0u; i < proc->n_vars; i++) {
        if (em_eq_ci(proc->vars[i].name, name)) return &proc->vars[i];
    }
    return NULL;
}

static const IbmiIrDs *em_find_local_ds(const IbmiIrProc *proc, const char *name)
{
    size_t i;
    if (proc == NULL || proc->is_main) return NULL;
    for (i = 0u; i < proc->n_structs; i++) {
        if (em_eq_ci(proc->structs[i].name, name)) return &proc->structs[i];
    }
    return NULL;
}

static int em_is_str_or_ds(const IbmiIrType *t)
{
    return ibmi_ir_type_is_string(t) || (t != NULL && t->kind == IBMI_IR_TY_DS);
}

static const IbmiIrDsField *em_find_ds_field_ci(const IbmiIrDs *ds, const char *name)
{
    size_t i;
    if (ds == NULL || name == NULL) return NULL;
    for (i = 0u; i < ds->n_fields; i++) {
        if (em_eq_ci(ds->fields[i].name, name)) return &ds->fields[i];
    }
    return NULL;
}

typedef struct {
    const IbmiIrDs *ds;          /* non-NULL if byte-backed DS or subfield of one */
    const IbmiIrDsField *field;  /* NULL if whole-DS reference; leaf field otherwise */
    int is_local;                /* 1 if local DS in current proc */
    const IbmiIrVar *param_var;  /* non-NULL if DS is a procedure parameter (p_<name>) */
    const IbmiIrExpr *ds_index;  /* 1-based DS array subscript or NULL */
    const IbmiIrExpr *fld_index; /* 1-based leaf subfield array subscript or NULL */
    const IbmiIrDsField *path_fields[5]; /* full nested path from root DS to leaf */
    const IbmiIrExpr *path_indices[5];   /* corresponding subscripts per path hop */
    size_t n_path;
    const IbmiIrExpr *ind_arg;           /* non-NULL for non-byte-DS char/IND by-ref spill */
    int ind_is_char;                     /* 1 if lvalue is scalar char (ctx->in_arr[N]) */
} EmByteDsRef;

static int em_resolve_byte_ds(EmitCtx *ec, const IbmiIrExpr *e, EmByteDsRef *out)
{
    const IbmiIrVar *lv, *gv, *v;
    const IbmiIrDs *lds, *gds, *ds;

    memset(out, 0, sizeof(*out));
    if (e == NULL || e->kind != IBMI_IR_EXPR_VAR) return 0;

    lv = em_find_local_var(ec->proc, e->u.var.name);
    gv = (lv == NULL) ? ibmi_ir_find_var(ec->m, NULL, e->u.var.name) : NULL;
    v = (lv != NULL) ? lv : gv;

    /* 1. Unqualified subfield alias of a byte-backed DS */
    if (v != NULL && v->is_ds_alias && v->parent_ds[0] != '\0' && e->u.var.field[0] == '\0') {
        if (v->indds_pos >= 1u) return 0;
        lds = (lv != NULL) ? em_find_local_ds(ec->proc, v->parent_ds) : NULL;
        gds = (lds == NULL) ? ibmi_ir_find_ds(ec->m, NULL, v->parent_ds) : NULL;
        ds = (lds != NULL) ? lds : gds;
        if (ds == NULL || ds->is_indds || !ds->is_byte_backed) return 0;
        out->ds = ds;
        out->field = em_find_ds_field_ci(ds, v->name);
        if (out->field == NULL) return 0;
        out->is_local = (lds != NULL);
        out->ds_index = NULL;
        out->fld_index = e->u.var.index;
        out->path_fields[0] = out->field;
        out->path_indices[0] = e->u.var.index;
        out->n_path = 1u;
        return 1;
    }

    lds = em_find_local_ds(ec->proc, e->u.var.name);
    gds = (lds == NULL) ? ibmi_ir_find_ds(ec->m, NULL, e->u.var.name) : NULL;
    ds = (lds != NULL) ? lds : gds;
    if (ds == NULL && v != NULL && v->type.kind == IBMI_IR_TY_DS && v->type.ds_name[0] != '\0') {
        lds = em_find_local_ds(ec->proc, v->type.ds_name);
        gds = (lds == NULL) ? ibmi_ir_find_ds(ec->m, NULL, v->type.ds_name) : NULL;
        ds = (lds != NULL) ? lds : gds;
        if (lv != NULL && lv->is_param) {
            out->param_var = lv;
        }
    }
    if (ds == NULL || ds->is_indds || !ds->is_byte_backed) return 0;

    /* 2. Qualified subfield (1 to 5 nesting levels): ds[(i)].f1[(j)].f2[(k)]... */
    if (e->u.var.field[0] != '\0') {
        const IbmiIrDsField *f = em_find_ds_field_ci(ds, e->u.var.field);
        size_t si;
        if (f == NULL) return 0;
        out->ds = ds;
        out->is_local = (lds != NULL);
        out->ds_index = e->u.var.index;
        out->path_fields[0] = f;
        out->path_indices[0] = e->u.var.field_index;
        out->n_path = 1u;
        for (si = 0u; si < e->u.var.n_sub_fields && out->n_path < 5u; si++) {
            const IbmiIrDs *sub_ds = NULL;
            if (f->type.kind == IBMI_IR_TY_DS && f->type.ds_name[0] != '\0') {
                sub_ds = ibmi_ir_find_ds(ec->m, ec->proc, f->type.ds_name);
            }
            f = em_find_ds_field_ci(sub_ds, e->u.var.sub_fields[si]);
            if (f == NULL) return 0;
            out->path_fields[out->n_path] = f;
            out->path_indices[out->n_path] = e->u.var.sub_indices[si];
            out->n_path++;
        }
        out->field = out->path_fields[out->n_path - 1u];
        out->fld_index = out->path_indices[out->n_path - 1u];
        return 1;
    }

    /* 3. Whole byte-backed DS: ds[(i)] */
    out->ds = ds;
    out->field = NULL;
    out->is_local = (lds != NULL);
    out->ds_index = e->u.var.index;
    out->fld_index = NULL;
    return 1;
}

static int em_is_fig_extreme(const IbmiIrExpr *e, int *is_hival_out)
{
    if (e != NULL && e->kind == IBMI_IR_EXPR_FIG_CONST
            && (e->u.fig.kind == IBMI_IR_FIG_HIVAL || e->u.fig.kind == IBMI_IR_FIG_LOVAL)) {
        if (is_hival_out != NULL) *is_hival_out = (e->u.fig.kind == IBMI_IR_FIG_HIVAL);
        return 1;
    }
    return 0;
}

static void em_emit_fig_extreme(const IbmiIrType *ty, int is_hival, EmitBuf *b)
{
    if (ty != NULL) {
        if (ty->kind == IBMI_IR_TY_PACKED || ty->kind == IBMI_IR_TY_ZONED) {
            unsigned d = ty->digits > 0u ? ty->digits : 9u;
            if (d > 38u) d = 38u;
            if (d <= 18u) {
                int64_t v = 0;
                unsigned i;
                for (i = 0u; i < d; i++) v = v * 10 + 9;
                if (!is_hival) v = -v;
                eb_printf(b, "((ibmi_i128_t)%lldLL)", (long long)v);
            } else {
                char nines[48];
                size_t pos = 0u;
                unsigned i;
                if (!is_hival) nines[pos++] = '-';
                for (i = 0u; i < d; i++) nines[pos++] = '9';
                nines[pos] = '\0';
                eb_append(b, "rpg_parse_dec(");
                eb_append_cstr(b, nines);
                eb_append(b, ", 0u)");
            }
            return;
        }
        if (ty->kind == IBMI_IR_TY_INT) {
            unsigned d = ty->digits > 0u ? ty->digits : 10u;
            if (ty->is_unsigned) {
                if (!is_hival) eb_append(b, "((ibmi_i128_t)0)");
                else if (d <= 3u) eb_append(b, "((ibmi_i128_t)255)");
                else if (d <= 5u) eb_append(b, "((ibmi_i128_t)65535)");
                else if (d <= 10u) eb_append(b, "((ibmi_i128_t)4294967295ULL)");
                else eb_append(b, "((ibmi_i128_t)UINT64_MAX)");
            } else {
                if (d <= 3u) eb_append(b, is_hival ? "((ibmi_i128_t)127)" : "((ibmi_i128_t)-128)");
                else if (d <= 5u) eb_append(b, is_hival ? "((ibmi_i128_t)32767)" : "((ibmi_i128_t)-32768)");
                else if (d <= 10u) eb_append(b, is_hival ? "((ibmi_i128_t)2147483647LL)" : "((ibmi_i128_t)-2147483648LL)");
                else eb_append(b, is_hival ? "((ibmi_i128_t)INT64_MAX)" : "((ibmi_i128_t)INT64_MIN)");
            }
            return;
        }
        if (ty->kind == IBMI_IR_TY_DATE) {
            eb_append(b, is_hival ? "\"9999-12-31\"" : "\"0001-01-01\"");
            return;
        }
        if (ty->kind == IBMI_IR_TY_TIME) {
            eb_append(b, is_hival ? "\"24.00.00\"" : "\"00.00.00\"");
            return;
        }
        if (ty->kind == IBMI_IR_TY_TIMESTAMP) {
            eb_append(b, is_hival ? "\"9999-12-31-24.00.00.000000\"" : "\"0001-01-01-00.00.00.000000\"");
            return;
        }
        if (ibmi_ir_type_is_string(ty)) {
            eb_append(b, is_hival ? "\"\\xFF\"" : "\"\"");
            return;
        }
    }
    eb_append(b, is_hival ? "((ibmi_i128_t)INT64_MAX)" : "((ibmi_i128_t)INT64_MIN)");
}

static void em_emit_expr(EmitCtx *ec, const IbmiIrExpr *e, EmitBuf *b);
static void em_emit_rescaled(EmitCtx *ec, const IbmiIrExpr *e, unsigned target_scale,
                             int half_adjust, EmitBuf *b);

static void em_emit_ds_raw_ptr(EmitCtx *ec, const EmByteDsRef *ref, EmitBuf *b)
{
    char dcn[96];
    if (ref->param_var != NULL) {
        em_c_ident(ref->param_var->name, dcn, sizeof(dcn));
        if (ref->ds_index != NULL) {
            eb_printf(b, "(((uint8_t *)(uintptr_t)p_%s) + rpg_arr_idx(", dcn);
            em_emit_expr(ec, ref->ds_index, b);
            eb_printf(b, ", %uu) * (size_t)%uu)",
                      ref->param_var->dim > 0u ? ref->param_var->dim : 1024u,
                      ref->ds->byte_size > 0u ? ref->ds->byte_size : 1u);
        } else {
            eb_printf(b, "((uint8_t *)(uintptr_t)p_%s)", dcn);
        }
        return;
    }
    em_c_ident(ref->ds->name, dcn, sizeof(dcn));
    eb_printf(b, "%sds_%s", ref->is_local ? "l_" : "ctx->", dcn);
    if (ref->ds_index != NULL) {
        eb_append(b, "[rpg_arr_idx(");
        em_emit_expr(ec, ref->ds_index, b);
        eb_printf(b, ", %uu)]", ref->ds->dim > 0u ? ref->ds->dim : 1u);
    } else if (ref->ds->dim > 0u) {
        eb_append(b, "[0]");
    }
    eb_append(b, ".raw");
}

static void em_emit_ds_field_off(EmitCtx *ec, const EmByteDsRef *ref, EmitBuf *b)
{
    size_t k;
    if (ref->n_path > 1u) {
        eb_append(b, "(");
        for (k = 0u; k < ref->n_path; k++) {
            const IbmiIrDsField *f = ref->path_fields[k];
            const IbmiIrExpr *idx = ref->path_indices[k];
            uint32_t stride = f->array_stride > 0u ? f->array_stride
                            : (f->byte_len > 0u ? f->byte_len : 1u);
            if (k > 0u) eb_append(b, " + ");
            if (idx != NULL) {
                eb_printf(b, "((size_t)%uu + rpg_arr_idx(", f->byte_offset);
                em_emit_expr(ec, idx, b);
                eb_printf(b, ", %uu) * (size_t)%uu)",
                          f->dim > 0u ? f->dim : 1u, stride);
            } else {
                eb_printf(b, "(size_t)%uu", f->byte_offset);
            }
        }
        eb_append(b, ")");
        return;
    }
    {
        const IbmiIrDsField *f = ref->field;
        uint32_t stride = f->array_stride > 0u ? f->array_stride
                        : (f->byte_len > 0u ? f->byte_len : 1u);
        if (ref->fld_index != NULL) {
            eb_printf(b, "((size_t)%uu + rpg_arr_idx(", f->byte_offset);
            em_emit_expr(ec, ref->fld_index, b);
            eb_printf(b, ", %uu) * (size_t)%uu)",
                      f->dim > 0u ? f->dim : 1u, stride);
        } else {
            eb_printf(b, "(size_t)%uu", f->byte_offset);
        }
    }
}

static void em_emit_byte_ds_read(EmitCtx *ec, const EmByteDsRef *ref, EmitBuf *b)
{
    EmitBuf raw_b, off_b;
    uint32_t raw_len = ref->ds->byte_size;

    eb_init(&raw_b);
    em_emit_ds_raw_ptr(ec, ref, &raw_b);

    if (ref->field == NULL) {
        eb_printf(b, "rpg_ds_to_str_tmp(&ctx->sb, %s, %uu)", raw_b.data, raw_len);
        eb_free(&raw_b);
        return;
    }

    eb_init(&off_b);
    em_emit_ds_field_off(ec, ref, &off_b);

    switch (ref->field->type.kind) {
    case IBMI_IR_TY_VARCHAR:
        eb_printf(b, "rpg_ds_get_vchar_tmp(&ctx->sb, %s, %uu, %s, %uu)",
                  raw_b.data, raw_len, off_b.data,
                  ref->field->type.length > 0u ? ref->field->type.length : 1u);
        break;
    case IBMI_IR_TY_CHAR:
    case IBMI_IR_TY_DATE:
    case IBMI_IR_TY_TIME:
    case IBMI_IR_TY_TIMESTAMP:
        eb_printf(b, "rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu)",
                  raw_b.data, raw_len, off_b.data,
                  ref->field->byte_len > 0u ? ref->field->byte_len : 1u);
        break;
    case IBMI_IR_TY_IND:
        eb_printf(b, "((ibmi_i128_t)(rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, 1u)[0] == '1'))",
                  raw_b.data, raw_len, off_b.data);
        break;
    case IBMI_IR_TY_PACKED:
        eb_printf(b, "ibmi_rt_ds_get_packed128(%s, %uu, %s, %uu, %uu, %uu)",
                  raw_b.data, raw_len, off_b.data,
                  ref->field->type.digits, ref->field->type.scale,
                  ref->field->type.scale);
        break;
    case IBMI_IR_TY_ZONED:
        eb_printf(b, "ibmi_rt_ds_get_zoned128(%s, %uu, %s, %uu, %uu, %uu)",
                  raw_b.data, raw_len, off_b.data,
                  ref->field->type.digits, ref->field->type.scale,
                  ref->field->type.scale);
        break;
    case IBMI_IR_TY_INT:
        eb_printf(b, "((ibmi_i128_t)ibmi_rt_ds_get_int(%s, %uu, %s, %uu, %d))",
                  raw_b.data, raw_len, off_b.data,
                  ref->field->byte_len > 0u ? ref->field->byte_len : 4u,
                  ref->field->type.is_unsigned ? 1 : 0);
        break;
    case IBMI_IR_TY_DS:
        eb_printf(b, "rpg_ds_to_str_tmp(&ctx->sb, (%s) + (%s), %uu)",
                  raw_b.data, off_b.data,
                  ref->field->byte_len > 0u ? ref->field->byte_len : 1u);
        break;
    default:
        eb_append(b, "((ibmi_i128_t)0)");
        break;
    }

    eb_free(&off_b);
    eb_free(&raw_b);
}

static void em_emit_byte_ds_set_val(const char *raw_expr, uint32_t raw_len,
                                    const char *off_expr, const IbmiIrDsField *f,
                                    const char *val_expr, EmitBuf *o)
{
    switch (f->type.kind) {
    case IBMI_IR_TY_VARCHAR:
        eb_printf(o, "ibmi_rt_ds_set_varchar(%s, %uu, %s, %uu, %s);\n",
                  raw_expr, raw_len, off_expr,
                  f->type.length > 0u ? f->type.length : 1u, val_expr);
        break;
    case IBMI_IR_TY_CHAR:
    case IBMI_IR_TY_DATE:
    case IBMI_IR_TY_TIME:
    case IBMI_IR_TY_TIMESTAMP:
        eb_printf(o, "ibmi_rt_ds_set_char(%s, %uu, %s, %uu, %s);\n",
                  raw_expr, raw_len, off_expr,
                  f->byte_len > 0u ? f->byte_len : 1u, val_expr);
        break;
    case IBMI_IR_TY_IND:
        eb_printf(o, "ibmi_rt_ds_set_char(%s, %uu, %s, 1u, (%s) ? \"1\" : \"0\");\n",
                  raw_expr, raw_len, off_expr, val_expr);
        break;
    case IBMI_IR_TY_PACKED:
        eb_printf(o, "ibmi_rt_ds_set_packed128(%s, %uu, %s, %uu, %uu, "
                     "rpg_check_digits_ctx(ctx, (%s), %uu), %uu);\n",
                  raw_expr, raw_len, off_expr,
                  f->type.digits, f->type.scale, val_expr, f->type.digits, f->type.scale);
        break;
    case IBMI_IR_TY_ZONED:
        eb_printf(o, "ibmi_rt_ds_set_zoned128(%s, %uu, %s, %uu, %uu, "
                     "rpg_check_digits_ctx(ctx, (%s), %uu), %uu);\n",
                  raw_expr, raw_len, off_expr,
                  f->type.digits, f->type.scale, val_expr, f->type.digits, f->type.scale);
        break;
    case IBMI_IR_TY_INT:
        eb_printf(o, "ibmi_rt_ds_set_int(%s, %uu, %s, %uu, (int64_t)(%s));\n",
                  raw_expr, raw_len, off_expr,
                  f->byte_len > 0u ? f->byte_len : 4u, val_expr);
        break;
    default:
        eb_append(o, "(void)0;\n");
        break;
    }
}

static void em_emit_str_rhs(EmitCtx *ec, const IbmiIrType *lhs_ty,
                            const IbmiIrExpr *rhs, EmitBuf *o)
{
    if (rhs->type.kind == IBMI_IR_TY_IND) {
        eb_append(o, "((");
        em_emit_expr(ec, rhs, o);
        eb_append(o, ") ? \"1\" : \"0\")");
    } else if (ibmi_ir_type_is_numeric(&rhs->type)) {
        unsigned digs = (rhs->kind == IBMI_IR_EXPR_BIF && rhs->u.bif.kind == IBMI_IR_BIF_SUBDT
                         && lhs_ty != NULL && lhs_ty->length > 0u)
                      ? lhs_ty->length
                      : (rhs->type.digits > 0u ? rhs->type.digits
                         : (lhs_ty != NULL && lhs_ty->length > 0u ? lhs_ty->length : 1u));
        if (lhs_ty != NULL && lhs_ty->kind == IBMI_IR_TY_DATE) {
            const char *ff = (digs <= 6u) ? "\"*YMD0\"" : "\"*ISO0\"";
            eb_append(o, "rpg_date_cvt(&ctx->sb, rpg_fmt_zdigits(&ctx->sb, ");
            em_emit_expr(ec, rhs, o);
            eb_printf(o, ", %uu), %s, \"*ISO\", &ctx->last_error, &ctx->last_status, &ctx->err_raised)", digs <= 6u ? 6u : 8u, ff);
        } else {
            eb_append(o, "rpg_fmt_zdigits(&ctx->sb, ");
            em_emit_expr(ec, rhs, o);
            eb_printf(o, ", %uu)", digs);
        }
    } else {
        em_emit_expr(ec, rhs, o);
    }
}

static void em_emit_byte_ds_write(EmitCtx *ec, const EmByteDsRef *ref,
                                  IbmiIrAssignOp op, const IbmiIrExpr *rhs,
                                  uint8_t half_adjust, uint8_t right_adjust,
                                  uint8_t move_no_pad, int depth)
{
    EmitBuf *o = ec->out;
    EmitBuf raw_b, off_b, val_b;
    uint32_t raw_len = ref->ds->byte_size;

    eb_init(&raw_b);
    em_emit_ds_raw_ptr(ec, ref, &raw_b);

    /* Whole-DS assignment */
    if (ref->field == NULL) {
        EmByteDsRef rref;
        em_indent(o, depth);
        if (rhs->kind == IBMI_IR_EXPR_FIG_CONST && rhs->u.fig.kind == IBMI_IR_FIG_BLANK) {
            eb_printf(o, "ibmi_rt_ds_clear(%s, %uu);\n", raw_b.data, raw_len);
        } else if (em_resolve_byte_ds(ec, rhs, &rref) && rref.field == NULL) {
            EmitBuf rraw_b;
            eb_init(&rraw_b);
            em_emit_ds_raw_ptr(ec, &rref, &rraw_b);
            eb_printf(o, "ibmi_rt_ds_copy_raw(%s, %uu, %s, %uu);\n",
                      raw_b.data, raw_len, rraw_b.data, rref.ds->byte_size);
            eb_free(&rraw_b);
        } else if (rhs->type.kind == IBMI_IR_TY_DS) {
            uint32_t src_len = raw_len;
            if (rhs->type.ds_name[0] != '\0') {
                const IbmiIrDs *rds = ibmi_ir_find_ds(ec->m, ec->proc, rhs->type.ds_name);
                if (rds == NULL) rds = ibmi_ir_find_ds(ec->m, NULL, rhs->type.ds_name);
                if (rds != NULL && rds->byte_size > 0u) src_len = rds->byte_size;
            } else if (rhs->type.length > 0u) {
                src_len = rhs->type.length;
            }
            if (src_len > raw_len) src_len = raw_len;
            eb_printf(o, "ibmi_rt_ds_copy_raw(%s, %uu, (const uint8_t *)(", raw_b.data, raw_len);
            em_emit_expr(ec, rhs, o);
            eb_printf(o, "), %uu);\n", src_len);
        } else if (ibmi_ir_type_is_numeric(&rhs->type)) {
            eb_printf(o, "ibmi_rt_ds_from_str(%s, %uu, rpg_fmt_zdigits(&ctx->sb, ", raw_b.data, raw_len);
            em_emit_expr(ec, rhs, o);
            eb_printf(o, ", %uu));\n", rhs->type.digits > 0u ? rhs->type.digits : raw_len);
        } else {
            eb_printf(o, "ibmi_rt_ds_from_str(%s, %uu, ", raw_b.data, raw_len);
            em_emit_expr(ec, rhs, o);
            eb_append(o, ");\n");
        }
        eb_free(&raw_b);
        return;
    }

    eb_init(&off_b);
    eb_init(&val_b);
    em_emit_ds_field_off(ec, ref, &off_b);

    /* Whole-array assignment to unsubscripted DS subfield array (e.g. MASKARR = *BLANKS / ARR1 = ARR2) */
    if (ref->field->dim > 0u && ref->fld_index == NULL) {
        uint32_t dim = ref->field->dim;
        uint32_t stride = ref->field->array_stride > 0u ? ref->field->array_stride
                        : (ref->field->byte_len > 0u ? ref->field->byte_len : 1u);
        EmByteDsRef rref;
        const IbmiIrVar *rlv = (rhs->kind == IBMI_IR_EXPR_VAR && rhs->u.var.index == NULL && rhs->u.var.field[0] == '\0')
            ? em_find_local_var(ec->proc, rhs->u.var.name) : NULL;
        const IbmiIrVar *rv = (rhs->kind == IBMI_IR_EXPR_VAR && rhs->u.var.index == NULL && rhs->u.var.field[0] == '\0')
            ? (rlv != NULL ? rlv : ibmi_ir_find_var(ec->m, NULL, rhs->u.var.name)) : NULL;
        int rhs_is_ds_arr = (em_resolve_byte_ds(ec, rhs, &rref) && rref.field != NULL
                             && rref.field->dim > 0u && rref.fld_index == NULL);
        int rhs_is_var_arr = (!rhs_is_ds_arr && rv != NULL && rv->dim > 0u);
        char elem_off[256];
        snprintf(elem_off, sizeof(elem_off), "((size_t)(%s) + ai_ * %uu)", off_b.data, stride);
        em_indent(o, depth);
        if (rhs_is_ds_arr) {
            uint32_t rdim = rref.field->dim;
            uint32_t cnt = dim < rdim ? dim : rdim;
            uint32_t rstride = rref.field->array_stride > 0u ? rref.field->array_stride
                             : (rref.field->byte_len > 0u ? rref.field->byte_len : 1u);
            EmitBuf rraw_b, roff_b;
            char relem_off[256];
            eb_init(&rraw_b);
            eb_init(&roff_b);
            em_emit_ds_raw_ptr(ec, &rref, &rraw_b);
            em_emit_ds_field_off(ec, &rref, &roff_b);
            snprintf(relem_off, sizeof(relem_off), "((size_t)(%s) + ai_ * %uu)", roff_b.data, rstride);
            eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", cnt);
            em_indent(o, depth + 1);
            if (ibmi_ir_type_is_string(&ref->field->type)) {
                char rv_expr[768];
                if (op == IBMI_IR_ASSIGN_ADD) {
                    snprintf(rv_expr, sizeof(rv_expr),
                             "rpg_str_cat(&ctx->sb, rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu), "
                             "rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu))",
                             raw_b.data, raw_len, elem_off,
                             ref->field->byte_len > 0u ? ref->field->byte_len : 1u,
                             rraw_b.data, rref.ds->byte_size, relem_off,
                             rref.field->byte_len > 0u ? rref.field->byte_len : 1u);
                } else {
                    snprintf(rv_expr, sizeof(rv_expr),
                             "rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu)",
                             rraw_b.data, rref.ds->byte_size, relem_off,
                             rref.field->byte_len > 0u ? rref.field->byte_len : 1u);
                }
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, rv_expr, o);
            } else {
                char rv_expr[512], cur_expr[512], comb_expr[1280];
                if (rref.field->type.kind == IBMI_IR_TY_PACKED) {
                    snprintf(rv_expr, sizeof(rv_expr),
                             "ibmi_rt_ds_get_packed128(%s, %uu, %s, %uu, %uu, %uu)",
                             rraw_b.data, rref.ds->byte_size, relem_off,
                             rref.field->type.digits, rref.field->type.scale, rref.field->type.scale);
                } else if (rref.field->type.kind == IBMI_IR_TY_ZONED) {
                    snprintf(rv_expr, sizeof(rv_expr),
                             "ibmi_rt_ds_get_zoned128(%s, %uu, %s, %uu, %uu, %uu)",
                             rraw_b.data, rref.ds->byte_size, relem_off,
                             rref.field->type.digits, rref.field->type.scale, rref.field->type.scale);
                } else {
                    snprintf(rv_expr, sizeof(rv_expr),
                             "(ibmi_i128_t)ibmi_rt_ds_get_int(%s, %uu, %s, %uu, %d)",
                             rraw_b.data, rref.ds->byte_size, relem_off,
                             rref.field->byte_len > 0u ? rref.field->byte_len : 4u,
                             rref.field->type.is_unsigned ? 1 : 0);
                }
                if (op == IBMI_IR_ASSIGN_EQ) {
                    snprintf(comb_expr, sizeof(comb_expr), "rpg_rescale(%s, %uu, %uu, %d)",
                             rv_expr, rref.field->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                } else {
                    if (ref->field->type.kind == IBMI_IR_TY_PACKED) {
                        snprintf(cur_expr, sizeof(cur_expr),
                                 "ibmi_rt_ds_get_packed128(%s, %uu, %s, %uu, %uu, %uu)",
                                 raw_b.data, raw_len, elem_off,
                                 ref->field->type.digits, ref->field->type.scale, ref->field->type.scale);
                    } else if (ref->field->type.kind == IBMI_IR_TY_ZONED) {
                        snprintf(cur_expr, sizeof(cur_expr),
                                 "ibmi_rt_ds_get_zoned128(%s, %uu, %s, %uu, %uu, %uu)",
                                 raw_b.data, raw_len, elem_off,
                                 ref->field->type.digits, ref->field->type.scale, ref->field->type.scale);
                    } else {
                        snprintf(cur_expr, sizeof(cur_expr),
                                 "(ibmi_i128_t)ibmi_rt_ds_get_int(%s, %uu, %s, %uu, %d)",
                                 raw_b.data, raw_len, elem_off,
                                 ref->field->byte_len > 0u ? ref->field->byte_len : 4u,
                                 ref->field->type.is_unsigned ? 1 : 0);
                    }
                    if (op == IBMI_IR_ASSIGN_ADD || op == IBMI_IR_ASSIGN_SUB) {
                        snprintf(comb_expr, sizeof(comb_expr),
                                 "rpg_safe_%s(ctx, %s, rpg_rescale(%s, %uu, %uu, %d))",
                                 op == IBMI_IR_ASSIGN_ADD ? "add" : "sub", cur_expr, rv_expr,
                                 rref.field->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                    } else if (op == IBMI_IR_ASSIGN_MUL) {
                        snprintf(comb_expr, sizeof(comb_expr),
                                 "rpg_safe_mul_round(ctx, %s, %uu, %s, %uu, %uu, %d)",
                                 cur_expr, ref->field->type.scale, rv_expr,
                                 rref.field->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                    } else {
                        snprintf(comb_expr, sizeof(comb_expr),
                                 "rpg_safe_div(ctx, %s, %uu, %s, %uu, %uu, %d)",
                                 cur_expr, ref->field->type.scale, rv_expr,
                                 rref.field->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                    }
                }
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, comb_expr, o);
            }
            em_indent(o, depth);
            eb_append(o, "}\n");
            eb_free(&roff_b);
            eb_free(&rraw_b);
        } else if (rhs_is_var_arr) {
            uint32_t cnt = dim < rv->dim ? dim : rv->dim;
            char rcn[96], rel_expr[256];
            em_c_ident(rv->name, rcn, sizeof(rcn));
            if (rlv != NULL && rlv->is_param && ibmi_ir_type_is_string(&rv->type)) {
                unsigned rstride = rv->type.length > 0u ? rv->type.length + 1u : 256u;
                snprintf(rel_expr, sizeof(rel_expr), "(p_%s + ai_ * %uu)", rcn, rstride);
            } else if (rlv != NULL && rlv->is_param) {
                snprintf(rel_expr, sizeof(rel_expr), "p_%s[ai_]", rcn);
            } else {
                snprintf(rel_expr, sizeof(rel_expr), "%s%s[ai_]", rlv != NULL ? "l_" : "ctx->g_", rcn);
            }
            eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", cnt);
            em_indent(o, depth + 1);
            if (ibmi_ir_type_is_string(&ref->field->type)) {
                if (op == IBMI_IR_ASSIGN_ADD) {
                    char cat_e[640];
                    snprintf(cat_e, sizeof(cat_e),
                             "rpg_str_cat(&ctx->sb, rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu), %s)",
                             raw_b.data, raw_len, elem_off,
                             ref->field->byte_len > 0u ? ref->field->byte_len : 1u, rel_expr);
                    em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, cat_e, o);
                } else {
                    em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, rel_expr, o);
                }
            } else if (op == IBMI_IR_ASSIGN_EQ) {
                char scaled[320];
                snprintf(scaled, sizeof(scaled), "rpg_rescale(%s, %uu, %uu, %d)",
                         rel_expr, rv->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, scaled, o);
            } else {
                char cur_expr[512], comb_expr[1024];
                if (ref->field->type.kind == IBMI_IR_TY_PACKED) {
                    snprintf(cur_expr, sizeof(cur_expr),
                             "ibmi_rt_ds_get_packed128(%s, %uu, %s, %uu, %uu, %uu)",
                             raw_b.data, raw_len, elem_off,
                             ref->field->type.digits, ref->field->type.scale, ref->field->type.scale);
                } else if (ref->field->type.kind == IBMI_IR_TY_ZONED) {
                    snprintf(cur_expr, sizeof(cur_expr),
                             "ibmi_rt_ds_get_zoned128(%s, %uu, %s, %uu, %uu, %uu)",
                             raw_b.data, raw_len, elem_off,
                             ref->field->type.digits, ref->field->type.scale, ref->field->type.scale);
                } else {
                    snprintf(cur_expr, sizeof(cur_expr),
                             "(ibmi_i128_t)ibmi_rt_ds_get_int(%s, %uu, %s, %uu, %d)",
                             raw_b.data, raw_len, elem_off,
                             ref->field->byte_len > 0u ? ref->field->byte_len : 4u,
                             ref->field->type.is_unsigned ? 1 : 0);
                }
                if (op == IBMI_IR_ASSIGN_ADD || op == IBMI_IR_ASSIGN_SUB) {
                    snprintf(comb_expr, sizeof(comb_expr),
                             "rpg_safe_%s(ctx, %s, rpg_rescale(%s, %uu, %uu, %d))",
                             op == IBMI_IR_ASSIGN_ADD ? "add" : "sub", cur_expr, rel_expr,
                             rv->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                } else if (op == IBMI_IR_ASSIGN_MUL) {
                    snprintf(comb_expr, sizeof(comb_expr),
                             "rpg_safe_mul_round(ctx, %s, %uu, %s, %uu, %uu, %d)",
                             cur_expr, ref->field->type.scale, rel_expr,
                             rv->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                } else {
                    snprintf(comb_expr, sizeof(comb_expr),
                             "rpg_safe_div(ctx, %s, %uu, %s, %uu, %uu, %d)",
                             cur_expr, ref->field->type.scale, rel_expr,
                             rv->type.scale, ref->field->type.scale, half_adjust ? 1 : 0);
                }
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, comb_expr, o);
            }
            em_indent(o, depth);
            eb_append(o, "}\n");
        } else if (ibmi_ir_type_is_string(&ref->field->type)) {
            eb_append(o, "{ char arhs_buf_[2048]; rpg_str_assign(arhs_buf_, sizeof(arhs_buf_), ");
            em_emit_str_rhs(ec, &ref->field->type, rhs, o);
            eb_printf(o, "); for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", dim);
            em_indent(o, depth + 1);
            if (op == IBMI_IR_ASSIGN_ADD) {
                char cat_e[640];
                snprintf(cat_e, sizeof(cat_e),
                         "rpg_str_cat(&ctx->sb, rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu), arhs_buf_)",
                         raw_b.data, raw_len, elem_off,
                         ref->field->byte_len > 0u ? ref->field->byte_len : 1u);
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, cat_e, o);
            } else {
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, "arhs_buf_", o);
            }
            em_indent(o, depth);
            eb_append(o, "} }\n");
        } else if (ref->field->type.kind == IBMI_IR_TY_IND) {
            eb_append(o, "{ ibmi_i128_t arhs_ = (");
            em_emit_expr(ec, rhs, o);
            eb_printf(o, "); for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", dim);
            em_indent(o, depth + 1);
            em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, "arhs_", o);
            em_indent(o, depth);
            eb_append(o, "} }\n");
        } else {
            if (op == IBMI_IR_ASSIGN_EQ) {
                eb_append(o, "{ ibmi_i128_t arhs_ = ");
                em_emit_rescaled(ec, rhs, ref->field->type.scale, half_adjust ? 1 : 0, o);
                eb_printf(o, "; for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", dim);
                em_indent(o, depth + 1);
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, "arhs_", o);
                em_indent(o, depth);
                eb_append(o, "} }\n");
            } else {
                char cur_expr[512], comb_expr[800];
                if (ref->field->type.kind == IBMI_IR_TY_PACKED) {
                    snprintf(cur_expr, sizeof(cur_expr),
                             "ibmi_rt_ds_get_packed128(%s, %uu, %s, %uu, %uu, %uu)",
                             raw_b.data, raw_len, elem_off,
                             ref->field->type.digits, ref->field->type.scale, ref->field->type.scale);
                } else if (ref->field->type.kind == IBMI_IR_TY_ZONED) {
                    snprintf(cur_expr, sizeof(cur_expr),
                             "ibmi_rt_ds_get_zoned128(%s, %uu, %s, %uu, %uu, %uu)",
                             raw_b.data, raw_len, elem_off,
                             ref->field->type.digits, ref->field->type.scale, ref->field->type.scale);
                } else {
                    snprintf(cur_expr, sizeof(cur_expr),
                             "(ibmi_i128_t)ibmi_rt_ds_get_int(%s, %uu, %s, %uu, %d)",
                             raw_b.data, raw_len, elem_off,
                             ref->field->byte_len > 0u ? ref->field->byte_len : 4u,
                             ref->field->type.is_unsigned ? 1 : 0);
                }
                eb_append(o, "{ ibmi_i128_t arhs_ = ");
                if (op == IBMI_IR_ASSIGN_ADD || op == IBMI_IR_ASSIGN_SUB) {
                    em_emit_rescaled(ec, rhs, ref->field->type.scale, half_adjust ? 1 : 0, o);
                    snprintf(comb_expr, sizeof(comb_expr), "rpg_safe_%s(ctx, %s, arhs_)",
                             op == IBMI_IR_ASSIGN_ADD ? "add" : "sub", cur_expr);
                } else {
                    em_emit_expr(ec, rhs, o);
                    snprintf(comb_expr, sizeof(comb_expr), "%s(ctx, %s, %uu, arhs_, %uu, %uu, %d)",
                             op == IBMI_IR_ASSIGN_MUL ? "rpg_safe_mul_round" : "rpg_safe_div",
                             cur_expr, ref->field->type.scale, rhs->type.scale,
                             ref->field->type.scale, half_adjust ? 1 : 0);
                }
                eb_printf(o, "; for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", dim);
                em_indent(o, depth + 1);
                em_emit_byte_ds_set_val(raw_b.data, raw_len, elem_off, ref->field, comb_expr, o);
                em_indent(o, depth);
                eb_append(o, "} }\n");
            }
        }
        eb_free(&val_b);
        eb_free(&off_b);
        eb_free(&raw_b);
        return;
    }

    if (ref->field->type.kind == IBMI_IR_TY_DS) {
        uint32_t flen = ref->field->byte_len > 0u ? ref->field->byte_len : 1u;
        EmByteDsRef rref;
        em_indent(o, depth);
        if (rhs->kind == IBMI_IR_EXPR_FIG_CONST && rhs->u.fig.kind == IBMI_IR_FIG_BLANK) {
            eb_printf(o, "ibmi_rt_ds_clear((%s) + (%s), %uu);\n", raw_b.data, off_b.data, flen);
        } else if (em_resolve_byte_ds(ec, rhs, &rref)) {
            EmitBuf rraw_b, roff_b;
            eb_init(&rraw_b);
            em_emit_ds_raw_ptr(ec, &rref, &rraw_b);
            if (rref.field != NULL) {
                uint32_t rflen = rref.field->byte_len > 0u ? rref.field->byte_len : 1u;
                eb_init(&roff_b);
                em_emit_ds_field_off(ec, &rref, &roff_b);
                eb_printf(o, "ibmi_rt_ds_copy_raw((%s) + (%s), %uu, (%s) + (%s), %uu);\n",
                          raw_b.data, off_b.data, flen, rraw_b.data, roff_b.data, rflen);
                eb_free(&roff_b);
            } else {
                eb_printf(o, "ibmi_rt_ds_copy_raw((%s) + (%s), %uu, %s, %uu);\n",
                          raw_b.data, off_b.data, flen, rraw_b.data, rref.ds->byte_size);
            }
            eb_free(&rraw_b);
        } else {
            eb_printf(o, "ibmi_rt_ds_copy_raw((%s) + (%s), %uu, (const uint8_t *)(",
                      raw_b.data, off_b.data, flen);
            em_emit_expr(ec, rhs, o);
            eb_printf(o, "), %uu);\n", flen);
        }
        eb_free(&val_b);
        eb_free(&off_b);
        eb_free(&raw_b);
        return;
    }

    if (ibmi_ir_type_is_string(&ref->field->type)) {
        if (op == IBMI_IR_ASSIGN_ADD) {
            eb_append(&val_b, "rpg_str_cat(&ctx->sb, ");
            em_emit_byte_ds_read(ec, ref, &val_b);
            eb_append(&val_b, ", ");
            em_emit_expr(ec, rhs, &val_b);
            eb_append(&val_b, ")");
            em_indent(o, depth);
            em_emit_byte_ds_set_val(raw_b.data, raw_len, off_b.data, ref->field, val_b.data, o);
        } else if ((right_adjust || move_no_pad) && ref->field->type.kind != IBMI_IR_TY_VARCHAR) {
            uint32_t flen = ref->field->byte_len > 0u ? ref->field->byte_len : 1u;
            const char *fn = right_adjust
                ? (move_no_pad ? "rpg_str_move_r" : "rpg_str_assign_r")
                : "rpg_str_move_l";
            em_indent(o, depth);
            eb_printf(o, "{ char ra_[%u]; ", flen + 1u);
            if (move_no_pad) {
                eb_append(o, "rpg_str_assign(ra_, sizeof(ra_), ");
                em_emit_byte_ds_read(ec, ref, o);
                eb_append(o, "); ");
            }
            eb_printf(o, "%s(ra_, sizeof(ra_), ", fn);
            em_emit_str_rhs(ec, &ref->field->type, rhs, o);
            eb_printf(o, "); ibmi_rt_ds_set_char(%s, %uu, %s, %uu, ra_); }\n",
                      raw_b.data, raw_len, off_b.data, flen);
        } else {
            em_emit_str_rhs(ec, &ref->field->type, rhs, &val_b);
            em_indent(o, depth);
            em_emit_byte_ds_set_val(raw_b.data, raw_len, off_b.data, ref->field, val_b.data, o);
        }
    } else if (ref->field->type.kind == IBMI_IR_TY_IND) {
        em_emit_expr(ec, rhs, &val_b);
        em_indent(o, depth);
        em_emit_byte_ds_set_val(raw_b.data, raw_len, off_b.data, ref->field, val_b.data, o);
    } else {
        unsigned lscale = ref->field->type.scale;
        int ha = half_adjust ? 1 : 0;
        if (op == IBMI_IR_ASSIGN_EQ) {
            if (rhs->kind == IBMI_IR_EXPR_BINARY && rhs->u.binary.op == IBMI_IR_BOP_DIV) {
                const IbmiIrExpr *rl = rhs->u.binary.lhs;
                const IbmiIrExpr *rr = rhs->u.binary.rhs;
                eb_append(&val_b, "rpg_safe_div(ctx, ");
                em_emit_expr(ec, rl, &val_b);
                eb_printf(&val_b, ", %uu, ", rl->type.scale);
                em_emit_expr(ec, rr, &val_b);
                eb_printf(&val_b, ", %uu, %uu, %d)", rr->type.scale, lscale, ha);
            } else if (rhs->kind == IBMI_IR_EXPR_BINARY && rhs->u.binary.op == IBMI_IR_BOP_MUL) {
                const IbmiIrExpr *rl = rhs->u.binary.lhs;
                const IbmiIrExpr *rr = rhs->u.binary.rhs;
                eb_append(&val_b, "rpg_safe_mul_round(ctx, ");
                em_emit_expr(ec, rl, &val_b);
                eb_printf(&val_b, ", %uu, ", rl->type.scale);
                em_emit_expr(ec, rr, &val_b);
                eb_printf(&val_b, ", %uu, %uu, %d)", rr->type.scale, lscale, ha);
            } else {
                em_emit_rescaled(ec, rhs, lscale, ha, &val_b);
            }
        } else if (op == IBMI_IR_ASSIGN_ADD || op == IBMI_IR_ASSIGN_SUB) {
            eb_printf(&val_b, "rpg_safe_%s(ctx, ", op == IBMI_IR_ASSIGN_ADD ? "add" : "sub");
            em_emit_byte_ds_read(ec, ref, &val_b);
            eb_append(&val_b, ", ");
            em_emit_rescaled(ec, rhs, lscale, ha, &val_b);
            eb_append(&val_b, ")");
        } else if (op == IBMI_IR_ASSIGN_MUL) {
            eb_append(&val_b, "rpg_safe_mul_round(ctx, ");
            em_emit_byte_ds_read(ec, ref, &val_b);
            eb_printf(&val_b, ", %uu, ", lscale);
            em_emit_expr(ec, rhs, &val_b);
            eb_printf(&val_b, ", %uu, %uu, %d)", rhs->type.scale, lscale, ha);
        } else if (op == IBMI_IR_ASSIGN_DIV) {
            eb_append(&val_b, "rpg_safe_div(ctx, ");
            em_emit_byte_ds_read(ec, ref, &val_b);
            eb_printf(&val_b, ", %uu, ", lscale);
            em_emit_expr(ec, rhs, &val_b);
            eb_printf(&val_b, ", %uu, %uu, %d)", rhs->type.scale, lscale, ha);
        }
        em_indent(o, depth);
        em_emit_byte_ds_set_val(raw_b.data, raw_len, off_b.data, ref->field, val_b.data, o);
    }

    eb_free(&val_b);
    eb_free(&off_b);
    eb_free(&raw_b);
}

static void em_emit_ds_clear_fields(const IbmiIrDs *ds,
                                    const char *raw_expr, uint32_t raw_len,
                                    int depth, EmitBuf *o)
{
    size_t j;
    if (ds == NULL || !ds->is_byte_backed || raw_len == 0u) return;
    em_indent(o, depth);
    eb_printf(o, "ibmi_rt_ds_clear(%s, %uu);\n", raw_expr, raw_len);
    for (j = 0u; j < ds->n_fields; j++) {
        const IbmiIrDsField *f = &ds->fields[j];
        const char *zero_val = NULL;
        if (f->overlay_target[0] != '\0') continue;
        switch (f->type.kind) {
        case IBMI_IR_TY_VARCHAR:   zero_val = "\"\""; break;
        case IBMI_IR_TY_INT:
        case IBMI_IR_TY_PACKED:
        case IBMI_IR_TY_ZONED:
        case IBMI_IR_TY_IND:       zero_val = "0LL"; break;
        case IBMI_IR_TY_DATE:      zero_val = "\"0001-01-01\""; break;
        case IBMI_IR_TY_TIME:      zero_val = "\"00.00.00\""; break;
        case IBMI_IR_TY_TIMESTAMP: zero_val = "\"0001-01-01-00.00.00.000000\""; break;
        default: break;
        }
        if (zero_val == NULL) continue;
        if (f->dim > 0u) {
            char off_expr[128];
            uint32_t stride = f->array_stride > 0u ? f->array_stride
                            : (f->byte_len > 0u ? f->byte_len : 1u);
            em_indent(o, depth);
            eb_printf(o, "for (size_t fi_ = 0u; fi_ < %uu; fi_++) {\n", f->dim);
            snprintf(off_expr, sizeof(off_expr), "((size_t)%uu + fi_ * (size_t)%uu)",
                     f->byte_offset, stride);
            em_indent(o, depth + 1);
            em_emit_byte_ds_set_val(raw_expr, raw_len, off_expr, f, zero_val, o);
            em_indent(o, depth);
            eb_append(o, "}\n");
        } else {
            char off_expr[64];
            snprintf(off_expr, sizeof(off_expr), "(size_t)%uu", f->byte_offset);
            em_indent(o, depth);
            em_emit_byte_ds_set_val(raw_expr, raw_len, off_expr, f, zero_val, o);
        }
    }
}

static void em_emit_ds_init_fields(EmitCtx *ec, const IbmiIrDs *ds,
                                   const char *raw_expr, int depth)
{
    EmitBuf *o = ec->out;
    size_t j;
    if (ds == NULL || !ds->is_byte_backed || ds->byte_size == 0u) return;
    em_emit_ds_clear_fields(ds, raw_expr, ds->byte_size, depth, o);
    for (j = 0u; j < ds->n_fields; j++) {
        const IbmiIrDsField *f = &ds->fields[j];
        EmitBuf val_b;
        if (f->init_expr == NULL) continue;
        eb_init(&val_b);
        if (ibmi_ir_type_is_string(&f->type) || f->type.kind == IBMI_IR_TY_IND) {
            em_emit_expr(ec, f->init_expr, &val_b);
        } else {
            em_emit_rescaled(ec, f->init_expr, f->type.scale, 0, &val_b);
        }
        if (f->dim > 0u) {
            char off_expr[128];
            em_indent(o, depth);
            eb_printf(o, "for (size_t fi_ = 0u; fi_ < %uu; fi_++) {\n", f->dim);
            snprintf(off_expr, sizeof(off_expr), "((size_t)%uu + fi_ * (size_t)%uu)",
                     f->byte_offset, f->byte_len > 0u ? f->byte_len : 1u);
            em_indent(o, depth + 1);
            em_emit_byte_ds_set_val(raw_expr, ds->byte_size, off_expr, f, val_b.data, o);
            em_indent(o, depth);
            eb_append(o, "}\n");
        } else {
            char off_expr[64];
            snprintf(off_expr, sizeof(off_expr), "(size_t)%uu", f->byte_offset);
            em_indent(o, depth);
            em_emit_byte_ds_set_val(raw_expr, ds->byte_size, off_expr, f, val_b.data, o);
        }
        eb_free(&val_b);
    }
}

/* Emit C lvalue expression for a variable / DS.field / array element.
 * Sets *is_str_out = 1 if char buffer, *is_ind_char_out = 1 if ctx->inds[k] char '0'/'1'. */
static void em_emit_lvalue(EmitCtx *ec, const IbmiIrExpr *e, EmitBuf *b,
                           int *is_str_out, int *is_ind_char_out, size_t *cap_out)
{
    *is_str_out = 0;
    *is_ind_char_out = 0;
    if (cap_out != NULL) *cap_out = 0u;

    if (e->kind == IBMI_IR_EXPR_IND) {
        if (e->u.ind.index != NULL) {
            eb_append(b, "ctx->inds[rpg_ind_idx(");
            em_emit_expr(ec, e->u.ind.index, b);
            eb_append(b, ")]");
            *is_ind_char_out = 1;
        } else if (e->u.ind.ind_num == 0) {
            eb_append(b, "ctx->inlr");
        } else if (e->u.ind.ind_num >= 1 && e->u.ind.ind_num <= 99) {
            eb_printf(b, "ctx->inds[%d]", e->u.ind.ind_num - 1);
            *is_ind_char_out = 1;
        } else if (e->u.ind.ind_num >= 101 && e->u.ind.ind_num <= 124) {
            eb_printf(b, "ctx->ka_ky[%d]", e->u.ind.ind_num - 101);
            *is_ind_char_out = 1;
        } else if (e->u.ind.ind_num >= 130 && e->u.ind.ind_num <= 137) {
            eb_printf(b, "ctx->of_inds[%d]", e->u.ind.ind_num - 130);
            *is_ind_char_out = 1;
        }
        return;
    }

    if (e->kind == IBMI_IR_EXPR_VAR) {
        const IbmiIrVar *lv = em_find_local_var(ec->proc, e->u.var.name);
        const IbmiIrVar *gv = (lv == NULL) ? ibmi_ir_find_var(ec->m, NULL, e->u.var.name) : NULL;
        const IbmiIrVar *v = (lv != NULL) ? lv : gv;
        const IbmiIrDs *lds = em_find_local_ds(ec->proc, e->u.var.name);
        const IbmiIrDs *gds = (lds == NULL) ? ibmi_ir_find_ds(ec->m, NULL, e->u.var.name) : NULL;
        const IbmiIrDs *ds = (lds != NULL) ? lds : gds;
        char cname[96], fname[96];

        /* Unqualified INDDS indicator alias */
        if (v != NULL && v->indds_pos >= 1u && v->indds_pos <= 99u && e->u.var.field[0] == '\0') {
            eb_printf(b, "ctx->inds[%u]", (unsigned)(v->indds_pos - 1u));
            *is_ind_char_out = 1;
            return;
        }

        /* Qualified INDDS subfield: indds_name.field */
        if (ds != NULL && ds->is_indds && e->u.var.field[0] != '\0') {
            size_t i;
            for (i = 0u; i < ds->n_fields; i++) {
                if (em_eq_ci(ds->fields[i].name, e->u.var.field) && ds->fields[i].ind_num >= 1u) {
                    eb_printf(b, "ctx->inds[%u]", (unsigned)(ds->fields[i].ind_num - 1u));
                    *is_ind_char_out = 1;
                    return;
                }
            }
        }

        /* Unqualified DS subfield alias */
        if (v != NULL && v->is_ds_alias && v->parent_ds[0] != '\0' && e->u.var.field[0] == '\0') {
            char pds[96];
            em_c_ident(v->parent_ds, pds, sizeof(pds));
            em_c_ident(v->name, fname, sizeof(fname));
            eb_printf(b, "%sds_%s.f_%s", lv != NULL ? "l_" : "ctx->", pds, fname);
            if (e->u.var.index != NULL) {
                eb_append(b, "[rpg_arr_idx(");
                em_emit_expr(ec, e->u.var.index, b);
                eb_printf(b, ", %uu)]", v->dim > 0u ? v->dim : 1u);
            }
            *is_str_out = ibmi_ir_type_is_string(&v->type);
            if (cap_out != NULL && *is_str_out) *cap_out = v->type.length + 1u;
            return;
        }

        em_c_ident(e->u.var.name, cname, sizeof(cname));

        /* Qualified DS access: ds[(i)].field[(j)] */
        if (e->u.var.field[0] != '\0') {
            int is_local_ds = (lds != NULL);
            uint32_t ddim = ds != NULL ? ds->dim : 0u;
            em_c_ident(e->u.var.field, fname, sizeof(fname));
            eb_printf(b, "%sds_%s", is_local_ds ? "l_" : "ctx->", cname);
            if (e->u.var.index != NULL) {
                if (e->u.var.index->kind == IBMI_IR_EXPR_FIG_CONST
                        && e->u.var.index->u.fig.kind == IBMI_IR_FIG_NEXT
                        && ds != NULL && ds->is_auto_dim) {
                    eb_printf(b, "[rpg_arr_idx((ibmi_i128_t)(%salen_ds_%s < %uu ? ++%salen_ds_%s : %uu), %uu)]",
                              is_local_ds ? "l_" : "ctx->", cname, ddim > 0u ? ddim : 1u,
                              is_local_ds ? "l_" : "ctx->", cname, ddim > 0u ? ddim : 1u,
                              ddim > 0u ? ddim : 1u);
                } else {
                    eb_append(b, "[rpg_arr_idx(");
                    em_emit_expr(ec, e->u.var.index, b);
                    eb_printf(b, ", %uu)]", ddim > 0u ? ddim : 1u);
                }
            }
            eb_printf(b, ".f_%s", fname);
            if (e->u.var.field_index != NULL) {
                eb_append(b, "[rpg_arr_idx(");
                em_emit_expr(ec, e->u.var.field_index, b);
                eb_append(b, ", 1024u)]");
            }
            *is_str_out = ibmi_ir_type_is_string(&e->type);
            if (cap_out != NULL && *is_str_out) *cap_out = e->type.length + 1u;
            return;
        }

        /* Whole byte-backed DS lvalue (e.g. passed by reference to LIKEDS parameter) */
        if (e->u.var.field[0] == '\0') {
            EmByteDsRef bref;
            if (em_resolve_byte_ds(ec, e, &bref) && bref.field == NULL) {
                eb_append(b, "(char *)");
                em_emit_ds_raw_ptr(ec, &bref, b);
                *is_str_out = 1;
                if (cap_out != NULL) *cap_out = bref.ds->byte_size > 0u ? bref.ds->byte_size : 1u;
                return;
            }
            /* Non-byte-backed DS lvalue (e.g. %ADDR(myPSDS)) */
            if (ds != NULL && (v == NULL || v->type.kind == IBMI_IR_TY_DS)) {
                eb_printf(b, "%sds_%s", lds != NULL ? "l_" : "ctx->", cname);
                if (e->u.var.index != NULL) {
                    eb_append(b, "[rpg_arr_idx(");
                    em_emit_expr(ec, e->u.var.index, b);
                    eb_printf(b, ", %uu)]", ds->dim > 0u ? ds->dim : 1u);
                }
                return;
            }
        }

        /* Plain variable (local param, local var, or global var) */
        if (lv != NULL) {
            if (lv->is_param && !lv->is_const && !lv->is_value && !em_is_str_or_ds(&lv->type)) {
                if (e->u.var.index != NULL || lv->dim > 0u) {
                    eb_printf(b, "p_%s", cname);
                } else {
                    eb_printf(b, "(*p_%s)", cname);
                }
            } else if (lv->is_param) {
                if (lv->is_value && lv->dim > 0u) {
                    eb_printf(b, "lv_%s", cname);
                    if (e->u.var.index != NULL) {
                        eb_append(b, "[rpg_arr_idx(");
                        em_emit_expr(ec, e->u.var.index, b);
                        eb_printf(b, ", %uu)]", lv->dim);
                    }
                    *is_str_out = ibmi_ir_type_is_string(&e->type);
                    if (cap_out != NULL && *is_str_out) {
                        unsigned cap = lv->type.length > 0u ? lv->type.length + 1u : 256u;
                        *cap_out = (e->u.var.index != NULL) ? cap : (size_t)lv->dim * cap;
                    }
                    return;
                }
                if (lv->dim > 0u && ibmi_ir_type_is_string(&lv->type) && e->u.var.index != NULL) {
                    unsigned stride = lv->type.length > 0u ? lv->type.length + 1u : 256u;
                    eb_printf(b, "(p_%s + rpg_arr_idx(", cname);
                    em_emit_expr(ec, e->u.var.index, b);
                    eb_printf(b, ", %uu) * %uu)", lv->dim, stride);
                    *is_str_out = 1;
                    if (cap_out != NULL) *cap_out = stride;
                    return;
                }
                if (lv->is_value && ibmi_ir_type_is_string(&lv->type) && lv->dim == 0u) {
                    eb_printf(b, "lv_%s", cname);
                    *is_str_out = 1;
                    if (cap_out != NULL) *cap_out = lv->type.length > 0u ? lv->type.length + 1u : 256u;
                    return;
                }
                eb_printf(b, "p_%s", cname);
            } else {
                eb_printf(b, "l_%s", cname);
            }
        } else {
            eb_printf(b, "ctx->g_%s", cname);
        }
        if (e->u.var.index != NULL) {
            uint32_t vdim = (v != NULL && v->dim > 0u) ? v->dim : 1u;
            if (e->u.var.index->kind == IBMI_IR_EXPR_FIG_CONST
                    && e->u.var.index->u.fig.kind == IBMI_IR_FIG_NEXT
                    && v != NULL && v->is_auto_dim && !(lv != NULL && lv->is_param)) {
                const char *apfx = (lv != NULL) ? "l_" : "ctx->";
                eb_printf(b, "[rpg_arr_idx((ibmi_i128_t)(%salen_%s < %uu ? ++%salen_%s : %uu), %uu)]",
                          apfx, cname, vdim, apfx, cname, vdim, vdim);
            } else {
                eb_append(b, "[rpg_arr_idx(");
                em_emit_expr(ec, e->u.var.index, b);
                eb_printf(b, ", %uu)]", vdim);
            }
        }
        *is_str_out = ibmi_ir_type_is_string(&e->type);
        if (cap_out != NULL && *is_str_out) {
            if (lv != NULL && lv->is_param && !lv->is_const && !lv->is_value && e->u.var.index == NULL) {
                *cap_out = 0u; /* use p_<name>_cap */
            } else if (v != NULL && v->dim > 0u && e->u.var.index == NULL) {
                *cap_out = (size_t)v->dim * (size_t)(v->type.length > 0u ? v->type.length + 1u : 256u);
            } else {
                *cap_out = e->type.length + 1u;
            }
        }
    }
}

static void em_emit_rescaled(EmitCtx *ec, const IbmiIrExpr *e, unsigned target_scale,
                             int half_adjust, EmitBuf *b)
{
    unsigned src_scale = e->type.scale;
    if (em_is_str_or_ds(&e->type)) {
        eb_append(b, half_adjust ? "rpg_parse_dec_h(" : "rpg_parse_dec(");
        em_emit_expr(ec, e, b);
        eb_printf(b, ", %uu)", target_scale);
        return;
    }
    if (src_scale == target_scale && !half_adjust) {
        em_emit_expr(ec, e, b);
        return;
    }
    eb_append(b, "rpg_rescale(");
    em_emit_expr(ec, e, b);
    eb_printf(b, ", %uu, %uu, %d)", src_scale, target_scale, half_adjust ? 1 : 0);
}

static void em_emit_bif(EmitCtx *ec, const IbmiIrExpr *e, EmitBuf *b)
{
    const IbmiIrBifKind bk = e->u.bif.kind;
    size_t na = e->u.bif.n_args;
    IbmiIrExpr *const *a = e->u.bif.args;
    char cname[96];

    switch (bk) {
    case IBMI_IR_BIF_FOUND:
    case IBMI_IR_BIF_EOF:
    case IBMI_IR_BIF_EQUAL:
    case IBMI_IR_BIF_OPEN:
    case IBMI_IR_BIF_STATUS: {
        const char *field = (bk == IBMI_IR_BIF_FOUND) ? "found" :
                            (bk == IBMI_IR_BIF_EOF) ? "eof" :
                            (bk == IBMI_IR_BIF_EQUAL) ? "equal" :
                            (bk == IBMI_IR_BIF_OPEN) ? "is_open" : "status";
        if (e->u.bif.special_arg[0] != '\0') {
            int is_fmt = 0;
            const IbmiIrFile *f = ibmi_ir_find_file_by_target(ec->m, e->u.bif.special_arg, &is_fmt);
            if (f != NULL) {
                em_c_ident(f->name, cname, sizeof(cname));
                if (f->kind == IBMI_IR_FILE_WORKSTN) {
                    eb_printf(b, "((int64_t)ctx->d_%s.%s)", cname,
                              bk == IBMI_IR_BIF_EQUAL ? "found" : field);
                } else if (f->kind == IBMI_IR_FILE_PRINTER) {
                    if (bk == IBMI_IR_BIF_OPEN) {
                        eb_printf(b, "((int64_t)ctx->p_%s.is_open)", cname);
                    } else if (bk == IBMI_IR_BIF_STATUS) {
                        eb_printf(b, "((int64_t)ctx->p_%s.status)", cname);
                    } else {
                        eb_append(b, "0LL");
                    }
                } else {
                    eb_printf(b, "((int64_t)ctx->f_%s.%s)", cname, field);
                }
                return;
            }
        }
        eb_printf(b, "((int64_t)ctx->last_%s)",
                  bk == IBMI_IR_BIF_OPEN ? "found" : field);
        return;
    }
    case IBMI_IR_BIF_ERROR:
        eb_append(b, "((int64_t)ctx->last_error)");
        return;
    case IBMI_IR_BIF_PARMS:
        eb_append(b, "((int64_t)ctx->n_parms)");
        return;
    case IBMI_IR_BIF_ELEM:
        if (na >= 1u && a[0]->kind == IBMI_IR_EXPR_VAR) {
            const IbmiIrVar *lv = em_find_local_var(ec->proc, a[0]->u.var.name);
            const IbmiIrVar *v = (lv != NULL) ? lv : ibmi_ir_find_var(ec->m, NULL, a[0]->u.var.name);
            const IbmiIrDs *lds = em_find_local_ds(ec->proc, a[0]->u.var.name);
            const IbmiIrDs *ds = (lds != NULL) ? lds : ibmi_ir_find_ds(ec->m, NULL, a[0]->u.var.name);
            uint32_t dim = (v != NULL && v->dim > 0u) ? v->dim :
                           (ds != NULL && ds->dim > 0u) ? ds->dim : 1u;
            if (!em_eq_ci(e->u.bif.special_arg, "*MAX")) {
                if (v != NULL && v->is_auto_dim && !(lv != NULL && lv->is_param)) {
                    em_c_ident(v->name, cname, sizeof(cname));
                    eb_printf(b, "((ibmi_i128_t)%salen_%s)", lv != NULL ? "l_" : "ctx->", cname);
                    return;
                }
                if (ds != NULL && ds->is_auto_dim) {
                    em_c_ident(ds->name, cname, sizeof(cname));
                    eb_printf(b, "((ibmi_i128_t)%salen_ds_%s)", lds != NULL ? "l_" : "ctx->", cname);
                    return;
                }
            }
            eb_printf(b, "%" PRId64 "LL", (int64_t)dim);
        } else {
            eb_append(b, "1LL");
        }
        return;
    case IBMI_IR_BIF_SIZE:
        if (na >= 1u && a[0]->kind == IBMI_IR_EXPR_VAR) {
            int is_all = em_eq_ci(e->u.bif.special_arg, "*ALL");
            EmByteDsRef sbref;
            if (a[0]->type.kind == IBMI_IR_TY_DS) {
                const IbmiIrDs *ds = ibmi_ir_find_ds(ec->m, ec->proc,
                    a[0]->type.ds_name[0] ? a[0]->type.ds_name : a[0]->u.var.name);
                uint64_t sz = (ds != NULL && ds->byte_size > 0u) ? ds->byte_size : a[0]->type.length;
                if (sz == 0u) sz = 8u;
                if (is_all && ds != NULL && ds->dim > 0u && a[0]->u.var.index == NULL) {
                    sz *= (uint64_t)ds->dim;
                }
                eb_printf(b, "%" PRId64 "LL", (int64_t)sz);
            } else if (em_resolve_byte_ds(ec, a[0], &sbref) && sbref.field != NULL) {
                uint64_t bsz = sbref.field->byte_len > 0u
                             ? (uint64_t)sbref.field->byte_len
                             : (uint64_t)ibmi_ir_type_byte_size(&sbref.field->type);
                if (bsz == 0u) bsz = 1u;
                if (is_all && sbref.field->dim > 0u && sbref.fld_index == NULL) {
                    bsz *= (uint64_t)sbref.field->dim;
                }
                eb_printf(b, "%" PRId64 "LL", (int64_t)bsz);
            } else {
                const IbmiIrVar *sv = ibmi_ir_find_var(ec->m, ec->proc, a[0]->u.var.name);
                uint64_t bsz = (uint64_t)ibmi_ir_type_byte_size(&a[0]->type);
                if (bsz == 0u) bsz = a[0]->type.length ? a[0]->type.length : 8u;
                if (is_all && sv != NULL && sv->dim > 0u && a[0]->u.var.index == NULL) {
                    bsz *= (uint64_t)sv->dim;
                }
                eb_printf(b, "%" PRId64 "LL", (int64_t)bsz);
            }
        } else {
            eb_append(b, "8LL");
        }
        return;
    case IBMI_IR_BIF_CHAR:
        if (na >= 1u) {
            if (a[0]->type.kind == IBMI_IR_TY_DATE && e->u.bif.special_arg[0] != '\0') {
                eb_append(b, "rpg_date_cvt(&ctx->sb, ");
                em_emit_expr(ec, a[0], b);
                eb_append(b, ", \"*ISO\", ");
                eb_append_cstr(b, e->u.bif.special_arg);
                eb_append(b, ", NULL, NULL, NULL)");
            } else if (em_is_str_or_ds(&a[0]->type)) {
                em_emit_expr(ec, a[0], b);
            } else if (a[0]->type.kind == IBMI_IR_TY_IND) {
                eb_append(b, "((");
                em_emit_expr(ec, a[0], b);
                eb_append(b, ") ? \"1\" : \"0\")");
            } else {
                eb_append(b, "rpg_fmt_char_num(&ctx->sb, ");
                em_emit_expr(ec, a[0], b);
                eb_printf(b, ", %uu)", a[0]->type.scale);
            }
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_INT:
    case IBMI_IR_BIF_INTH:
    case IBMI_IR_BIF_UNS:
        if (na >= 1u) {
            int ha = (bk == IBMI_IR_BIF_INTH) ? 1 : 0;
            if (ibmi_ir_type_is_string(&a[0]->type)) {
                eb_append(b, ha ? "rpg_parse_dec_h(" : "rpg_parse_dec(");
                em_emit_expr(ec, a[0], b);
                eb_append(b, ", 0u)");
            } else if (a[0]->kind == IBMI_IR_EXPR_BINARY && a[0]->u.binary.op == IBMI_IR_BOP_DIV) {
                const IbmiIrExpr *rl = a[0]->u.binary.lhs;
                const IbmiIrExpr *rr = a[0]->u.binary.rhs;
                eb_append(b, "rpg_safe_div(ctx, ");
                em_emit_expr(ec, rl, b);
                eb_printf(b, ", %uu, ", rl->type.scale);
                em_emit_expr(ec, rr, b);
                eb_printf(b, ", %uu, 0u, %d)", rr->type.scale, ha);
            } else {
                em_emit_rescaled(ec, a[0], 0u, ha, b);
            }
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_DEC:
    case IBMI_IR_BIF_DECH: {
        unsigned scale = e->type.scale;
        if (na >= 1u) {
            int ha = (bk == IBMI_IR_BIF_DECH) ? 1 : 0;
            if (ibmi_ir_type_is_string(&a[0]->type)) {
                eb_append(b, ha ? "rpg_parse_dec_h(" : "rpg_parse_dec(");
                em_emit_expr(ec, a[0], b);
                eb_printf(b, ", %uu)", scale);
            } else if (a[0]->kind == IBMI_IR_EXPR_BINARY && a[0]->u.binary.op == IBMI_IR_BOP_DIV) {
                const IbmiIrExpr *rl = a[0]->u.binary.lhs;
                const IbmiIrExpr *rr = a[0]->u.binary.rhs;
                eb_append(b, "rpg_safe_div(ctx, ");
                em_emit_expr(ec, rl, b);
                eb_printf(b, ", %uu, ", rl->type.scale);
                em_emit_expr(ec, rr, b);
                eb_printf(b, ", %uu, %uu, %d)", rr->type.scale, scale, ha);
            } else {
                em_emit_rescaled(ec, a[0], scale, ha, b);
            }
        } else {
            eb_append(b, "0LL");
        }
        return;
    }
    case IBMI_IR_BIF_ABS:
        if (na >= 1u) {
            eb_append(b, "rpg_safe_abs(ctx, ");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ")");
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_REM:
    case IBMI_IR_BIF_DIV:
        if (na >= 2u) {
            eb_append(b, bk == IBMI_IR_BIF_REM ? "rpg_rem(ctx, " : "rpg_idiv(ctx, ");
            em_emit_rescaled(ec, a[0], 0u, 0, b);
            eb_append(b, ", ");
            em_emit_rescaled(ec, a[1], 0u, 0, b);
            eb_append(b, ")");
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_EDITC:
        if (na >= 2u) {
            char ec_ch = 'J';
            if (a[1]->kind == IBMI_IR_EXPR_STR_LIT && a[1]->u.str_lit.len > 0u) {
                ec_ch = a[1]->u.str_lit.data[0];
            }
            if ((ec_ch == 'X' || ec_ch == 'x')
                    && (a[0]->type.kind == IBMI_IR_TY_PACKED
                        || a[0]->type.kind == IBMI_IR_TY_ZONED)
                    && a[0]->type.digits > 0u) {
                eb_append(b, "rpg_fmt_zdigits(&ctx->sb, ");
                em_emit_expr(ec, a[0], b);
                eb_printf(b, ", %uu)", a[0]->type.digits);
            } else {
                eb_append(b, "rpg_editc(&ctx->sb, ");
                em_emit_expr(ec, a[0], b);
                eb_printf(b, ", %uu, '%c')", a[0]->type.scale, ec_ch);
            }
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_EDITW:
        if (na >= 2u) {
            unsigned digs = a[0]->type.digits > 0u ? a[0]->type.digits : 10u;
            eb_append(b, "rpg_editw(&ctx->sb, ");
            em_emit_expr(ec, a[0], b);
            eb_printf(b, ", %uu, ", digs);
            em_emit_expr(ec, a[1], b);
            eb_append(b, ")");
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_MIN:
    case IBMI_IR_BIF_MAX:
        if (na >= 1u) {
            const char *fn = (bk == IBMI_IR_BIF_MIN) ? "rpg_min2" : "rpg_max2";
            unsigned sc = e->type.scale;
            size_t ai;
            for (ai = 1u; ai < na; ai++) {
                eb_printf(b, "%s(", fn);
            }
            em_emit_rescaled(ec, a[0], sc, 0, b);
            for (ai = 1u; ai < na; ai++) {
                eb_append(b, ", ");
                em_emit_rescaled(ec, a[ai], sc, 0, b);
                eb_append(b, ")");
            }
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_SQRT:
        if (na >= 1u) {
            eb_append(b, "rpg_sqrt_i128(");
            em_emit_expr(ec, a[0], b);
            eb_printf(b, ", %uu)", a[0]->type.scale);
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_TRIM:
    case IBMI_IR_BIF_TRIMR:
    case IBMI_IR_BIF_TRIML:
        if (na >= 2u) {
            eb_append(b, "rpg_trim_chars(&ctx->sb, ");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            em_emit_expr(ec, a[1], b);
            eb_printf(b, ", %d, %d)",
                      bk != IBMI_IR_BIF_TRIMR ? 1 : 0,
                      bk != IBMI_IR_BIF_TRIML ? 1 : 0);
        } else if (na >= 1u) {
            const char *fn = (bk == IBMI_IR_BIF_TRIM) ? "rpg_trim" :
                             (bk == IBMI_IR_BIF_TRIML) ? "rpg_triml" : "rpg_trimr";
            eb_printf(b, "%s(&ctx->sb, ", fn);
            em_emit_expr(ec, a[0], b);
            eb_append(b, ")");
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_LEN:
        if (na >= 1u) {
            if (a[0]->kind == IBMI_IR_EXPR_VAR && a[0]->type.kind == IBMI_IR_TY_CHAR) {
                eb_printf(b, "%" PRId64 "LL", (int64_t)a[0]->type.length);
            } else if (a[0]->kind == IBMI_IR_EXPR_VAR && a[0]->type.kind == IBMI_IR_TY_DS) {
                const IbmiIrDs *ds = ibmi_ir_find_ds(ec->m, ec->proc,
                    a[0]->type.ds_name[0] ? a[0]->type.ds_name : a[0]->u.var.name);
                uint32_t sz = (ds != NULL && ds->byte_size > 0u) ? ds->byte_size : a[0]->type.length;
                eb_printf(b, "%" PRId64 "LL", (int64_t)sz);
            } else {
                eb_append(b, "((int64_t)strlen(");
                em_emit_expr(ec, a[0], b);
                eb_append(b, "))");
            }
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_SUBST:
        if (na >= 2u) {
            if (a[0]->kind != IBMI_IR_EXPR_STR_LIT
                    && a[0]->type.kind == IBMI_IR_TY_CHAR
                    && a[0]->type.length > 0u) {
                eb_append(b, "rpg_subst_fixed(&ctx->sb, ");
                em_emit_expr(ec, a[0], b);
                eb_printf(b, ", %uu, ", (unsigned)a[0]->type.length);
            } else {
                eb_append(b, "rpg_subst(&ctx->sb, ");
                em_emit_expr(ec, a[0], b);
                eb_append(b, ", ");
            }
            em_emit_rescaled(ec, a[1], 0u, 0, b);
            eb_append(b, ", ");
            if (na >= 3u) em_emit_rescaled(ec, a[2], 0u, 0, b);
            else eb_append(b, "-1LL");
            eb_append(b, ")");
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_LEFT:
        if (na >= 2u) {
            eb_append(b, "rpg_left(&ctx->sb, ");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            em_emit_rescaled(ec, a[1], 0u, 0, b);
            eb_append(b, ")");
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_RIGHT:
        if (na >= 2u) {
            eb_append(b, "rpg_right(&ctx->sb, ");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            em_emit_rescaled(ec, a[1], 0u, 0, b);
            eb_append(b, ")");
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_SCAN:
        if (na >= 2u) {
            eb_append(b, "((ibmi_i128_t)ibmi_rt_scan(");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            em_emit_expr(ec, a[1], b);
            eb_append(b, ", (int64_t)(");
            if (na >= 3u) em_emit_rescaled(ec, a[2], 0u, 0, b);
            else eb_append(b, "1LL");
            eb_append(b, ")))");
        } else {
            eb_append(b, "((ibmi_i128_t)0)");
        }
        return;
    case IBMI_IR_BIF_XLATE:
        if (na >= 3u) {
            eb_append(b, "rpg_xlate(&ctx->sb, ");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            em_emit_expr(ec, a[1], b);
            eb_append(b, ", ");
            em_emit_expr(ec, a[2], b);
            eb_append(b, ", ");
            if (na >= 4u) em_emit_rescaled(ec, a[3], 0u, 0, b);
            else eb_append(b, "1LL");
            eb_append(b, ")");
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_LOWER:
    case IBMI_IR_BIF_UPPER:
        if (na >= 1u) {
            eb_printf(b, "rpg_case(&ctx->sb, ");
            em_emit_expr(ec, a[0], b);
            eb_printf(b, ", %d)", bk == IBMI_IR_BIF_UPPER ? 1 : 0);
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_DATE:
        if (na == 0u) {
            eb_append(b, "rpg_date_now(&ctx->sb, ctx->job)");
        } else {
            const char *fmt = e->u.bif.special_arg[0] ? e->u.bif.special_arg : "*ISO";
            char fmt_buf[32];
            const char *use_fmt = fmt;
            eb_append(b, "rpg_date_cvt(&ctx->sb, ");
            if (ibmi_ir_type_is_numeric(&a[0]->type)) {
                size_t fl = strlen(fmt);
                unsigned zdigs = 8u;
                if (fl > 0u && fmt[fl - 1u] != '0' && fl + 1u < sizeof(fmt_buf)) {
                    memcpy(fmt_buf, fmt, fl);
                    fmt_buf[fl] = '0';
                    fmt_buf[fl + 1u] = '\0';
                    use_fmt = fmt_buf;
                }
                if (em_eq_ci(use_fmt, "*YMD0") || em_eq_ci(use_fmt, "*MDY0")
                        || em_eq_ci(use_fmt, "*DMY0")) {
                    zdigs = 6u;
                }
                eb_append(b, "rpg_fmt_zdigits(&ctx->sb, ");
                em_emit_rescaled(ec, a[0], 0u, 0, b);
                eb_printf(b, ", %uu)", zdigs);
            } else {
                em_emit_expr(ec, a[0], b);
            }
            eb_append(b, ", ");
            eb_append_cstr(b, use_fmt);
            eb_append(b, ", \"*ISO\", &ctx->last_error, &ctx->last_status, &ctx->err_raised)");
        }
        return;
    case IBMI_IR_BIF_TIME:
        eb_append(b, "rpg_time_now(&ctx->sb, ctx->job)");
        return;
    case IBMI_IR_BIF_TIMESTAMP:
        eb_append(b, "rpg_ts_now(&ctx->sb, ctx->job)");
        return;
    case IBMI_IR_BIF_DAYS:
    case IBMI_IR_BIF_MONTHS:
    case IBMI_IR_BIF_YEARS:
        if (na >= 1u) em_emit_rescaled(ec, a[0], 0u, 0, b);
        else eb_append(b, "0LL");
        return;
    case IBMI_IR_BIF_DIFF:
        if (na >= 2u) {
            eb_append(b, "rpg_date_diff(");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            em_emit_expr(ec, a[1], b);
            eb_append(b, ", ");
            eb_append_cstr(b, e->u.bif.special_arg[0] ? e->u.bif.special_arg : "*DAYS");
            eb_append(b, ")");
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_SUBDT:
        if (na >= 1u) {
            eb_append(b, "rpg_subdt(");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            eb_append_cstr(b, e->u.bif.special_arg[0] ? e->u.bif.special_arg : "*DAYS");
            eb_append(b, ")");
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_BITAND:
    case IBMI_IR_BIF_BITOR:
    case IBMI_IR_BIF_BITXOR:
    case IBMI_IR_BIF_BITNOT: {
        const char *op = (bk == IBMI_IR_BIF_BITAND) ? "&"
                       : (bk == IBMI_IR_BIF_BITOR) ? "|" : "^";
        if (bk == IBMI_IR_BIF_BITNOT && na >= 1u) {
            eb_append(b, "((ibmi_i128_t)(~(uint64_t)(");
            if (ibmi_ir_type_is_string(&a[0]->type)) {
                eb_append(b, "(unsigned char)(");
                em_emit_expr(ec, a[0], b);
                eb_append(b, ")[0]");
            } else {
                em_emit_rescaled(ec, a[0], 0u, 0, b);
            }
            eb_append(b, ")))");
        } else if (na >= 2u) {
            size_t bi;
            eb_append(b, "((ibmi_i128_t)(");
            for (bi = 0u; bi < na; bi++) {
                if (bi > 0u) eb_printf(b, " %s ", op);
                eb_append(b, "(uint64_t)(");
                if (ibmi_ir_type_is_string(&a[bi]->type)) {
                    eb_append(b, "(unsigned char)(");
                    em_emit_expr(ec, a[bi], b);
                    eb_append(b, ")[0]");
                } else {
                    em_emit_rescaled(ec, a[bi], 0u, 0, b);
                }
                eb_append(b, ")");
            }
            eb_append(b, "))");
        } else {
            eb_append(b, "0LL");
        }
        return;
    }
    case IBMI_IR_BIF_ADDR:
        if (na >= 1u) {
            EmByteDsRef bref;
            if (a[0]->kind == IBMI_IR_EXPR_VAR && em_resolve_byte_ds(ec, a[0], &bref)) {
                eb_append(b, "((ibmi_i128_t)(uintptr_t)(");
                em_emit_ds_raw_ptr(ec, &bref, b);
                if (bref.field != NULL && bref.field->byte_offset > 0u) {
                    eb_printf(b, " + %uu", bref.field->byte_offset);
                }
                eb_append(b, "))");
            } else {
                int is_s = 0, is_ic = 0;
                EmitBuf lv;
                eb_init(&lv);
                em_emit_lvalue(ec, a[0], &lv, &is_s, &is_ic, NULL);
                eb_printf(b, "((ibmi_i128_t)(uintptr_t)&(%s))", lv.data != NULL ? lv.data : "ctx->last_status");
                eb_free(&lv);
            }
        } else {
            eb_append(b, "((ibmi_i128_t)0)");
        }
        return;
    case IBMI_IR_BIF_SCANRPL:
        if (na >= 3u) {
            eb_append(b, "rpg_scanrpl(&ctx->sb, ");
            em_emit_expr(ec, a[0], b);
            eb_append(b, ", ");
            em_emit_expr(ec, a[1], b);
            eb_append(b, ", ");
            em_emit_expr(ec, a[2], b);
            eb_append(b, ", ");
            if (na >= 4u) em_emit_rescaled(ec, a[3], 0u, 0, b);
            else eb_append(b, "1LL");
            eb_append(b, ", ");
            if (na >= 5u) em_emit_rescaled(ec, a[4], 0u, 0, b);
            else eb_append(b, "-1LL");
            eb_append(b, ")");
        } else {
            eb_append(b, "\"\"");
        }
        return;
    case IBMI_IR_BIF_LOOKUP:
        if (na >= 2u && a[1]->kind == IBMI_IR_EXPR_VAR) {
            const IbmiIrVar *lv = em_find_local_var(ec->proc, a[1]->u.var.name);
            const IbmiIrVar *v = (lv != NULL) ? lv : ibmi_ir_find_var(ec->m, NULL, a[1]->u.var.name);
            const IbmiIrDs *lds = em_find_local_ds(ec->proc, a[1]->u.var.name);
            const IbmiIrDs *ds = (lds != NULL) ? lds : ibmi_ir_find_ds(ec->m, NULL, a[1]->u.var.name);
            const IbmiIrDsField *dsf = NULL;
            const IbmiIrType *elem_ty = &a[1]->type;
            uint32_t dim = 1u;
            int cmp_mode = 0; /* 0=EQ, 1=LT, 2=LE, 3=GT, 4=GE */
            int is_s = 0, is_ic = 0;
            EmitBuf alv;
            if (em_eq_ci(e->u.bif.name, "LOOKUPLT") || em_eq_ci(e->u.bif.name, "%LOOKUPLT")) cmp_mode = 1;
            else if (em_eq_ci(e->u.bif.name, "LOOKUPLE") || em_eq_ci(e->u.bif.name, "%LOOKUPLE")) cmp_mode = 2;
            else if (em_eq_ci(e->u.bif.name, "LOOKUPGT") || em_eq_ci(e->u.bif.name, "%LOOKUPGT")) cmp_mode = 3;
            else if (em_eq_ci(e->u.bif.name, "LOOKUPGE") || em_eq_ci(e->u.bif.name, "%LOOKUPGE")) cmp_mode = 4;
            if (a[1]->u.var.field[0] != '\0' && ds != NULL) {
                size_t fi;
                for (fi = 0u; fi < ds->n_fields; fi++) {
                    if (em_eq_ci(ds->fields[fi].name, a[1]->u.var.field)) {
                        dsf = &ds->fields[fi];
                        break;
                    }
                }
                if (dsf != NULL) {
                    dim = dsf->dim > 0u ? dsf->dim : 1u;
                    elem_ty = &dsf->type;
                }
            } else if (v != NULL) {
                dim = v->dim > 0u ? v->dim : 1u;
                elem_ty = &v->type;
            }
            if (ds != NULL && ds->is_byte_backed && dsf != NULL) {
                EmByteDsRef bref;
                if (em_resolve_byte_ds(ec, a[1], &bref)) {
                    uint32_t elem_len = dsf->byte_len > 0u ? dsf->byte_len
                                      : (elem_ty->length > 0u ? elem_ty->length : 1u);
                    uint32_t stride = dsf->array_stride > 0u ? dsf->array_stride : elem_len;
                    EmitBuf raw_b, off_b;
                    eb_init(&raw_b);
                    eb_init(&off_b);
                    em_emit_ds_raw_ptr(ec, &bref, &raw_b);
                    em_emit_ds_field_off(ec, &bref, &off_b);
                    if (ibmi_ir_type_is_string(elem_ty) || elem_ty->kind == IBMI_IR_TY_IND) {
                        int is_vc = (elem_ty->kind == IBMI_IR_TY_VARCHAR) ? 1 : 0;
                        eb_append(b, "ibmi_rt_lookup_ds_str(");
                        em_emit_expr(ec, a[0], b);
                        eb_printf(b, ", %s, %uu, (size_t)(%s), %uu, %uu, %uu, %d, %d, ",
                                  raw_b.data, bref.ds->byte_size, off_b.data,
                                  elem_len, stride, dim, is_vc, cmp_mode);
                    } else {
                        int nkind = (elem_ty->kind == IBMI_IR_TY_PACKED) ? 1
                                  : (elem_ty->kind == IBMI_IR_TY_ZONED) ? 2
                                  : (elem_ty->is_unsigned ? 4 : 3);
                        eb_append(b, "ibmi_rt_lookup_ds_num(");
                        em_emit_rescaled(ec, a[0], elem_ty->scale, 0, b);
                        eb_printf(b, ", %s, %uu, (size_t)(%s), %d, %uu, %uu, %uu, %uu, %uu, %d, ",
                                  raw_b.data, bref.ds->byte_size, off_b.data,
                                  nkind, elem_ty->digits, elem_ty->scale,
                                  elem_len, stride, dim, cmp_mode);
                    }
                    if (na >= 3u) em_emit_rescaled(ec, a[2], 0u, 0, b);
                    else eb_append(b, "1LL");
                    eb_append(b, ", ");
                    if (na >= 4u) em_emit_rescaled(ec, a[3], 0u, 0, b);
                    else eb_printf(b, "%" PRId64 "LL", (int64_t)dim);
                    eb_append(b, ")");
                    eb_free(&off_b);
                    eb_free(&raw_b);
                    return;
                }
            }
            eb_init(&alv);
            em_emit_lvalue(ec, a[1], &alv, &is_s, &is_ic, NULL);
            if (ibmi_ir_type_is_string(elem_ty)) {
                unsigned stride = elem_ty->length > 0u ? elem_ty->length + 1u : 256u;
                eb_append(b, "ibmi_rt_lookup_str(");
                em_emit_expr(ec, a[0], b);
                eb_printf(b, ", (const char *)(%s), %uu, %uu, %d, ", alv.data, stride, dim, cmp_mode);
            } else {
                eb_append(b, "ibmi_rt_lookup_num(");
                em_emit_rescaled(ec, a[0], elem_ty->scale, 0, b);
                eb_printf(b, ", (const ibmi_i128_t *)(%s), %uu, %d, ", alv.data, dim, cmp_mode);
            }
            if (na >= 3u) em_emit_rescaled(ec, a[2], 0u, 0, b);
            else eb_append(b, "1LL");
            eb_append(b, ", ");
            if (na >= 4u) em_emit_rescaled(ec, a[3], 0u, 0, b);
            else if (dsf == NULL && v != NULL && v->is_auto_dim && !(lv != NULL && lv->is_param)) {
                em_c_ident(v->name, cname, sizeof(cname));
                eb_printf(b, "(ibmi_i128_t)%salen_%s", lv != NULL ? "l_" : "ctx->", cname);
            } else {
                eb_printf(b, "%" PRId64 "LL", (int64_t)dim);
            }
            eb_append(b, ")");
            eb_free(&alv);
        } else {
            eb_append(b, "0LL");
        }
        return;
    case IBMI_IR_BIF_SPLIT:
        eb_append(b, "\"\"");
        return;
    default:
        eb_append(b, "0LL");
        return;
    }
}

static void em_emit_call_arg_by_ref(EmitCtx *ec, const IbmiIrExpr *arg,
                                    const IbmiIrType *param_type,
                                    int is_str_param, unsigned call_id,
                                    EmByteDsRef *spill_refs, size_t *n_spills,
                                    EmitBuf *pre_b, EmitBuf *arg_b)
{
    EmByteDsRef abref;
    if (em_resolve_byte_ds(ec, arg, &abref) && abref.field != NULL && *n_spills < 32u) {
        size_t slot = (*n_spills)++;
        spill_refs[slot] = abref;
        if (is_str_param) {
            size_t cap = abref.field->byte_len > 0u ? (size_t)abref.field->byte_len + 1u : 1024u;
            if (param_type != NULL && param_type->length + 1u > cap) cap = (size_t)param_type->length + 1u;
            if (cap < 1024u) cap = 1024u;
            if (ec->proc_decls != NULL) {
                eb_printf(ec->proc_decls, "    char *csp_%u_%zu = NULL; (void)csp_%u_%zu;\n",
                          call_id, slot, call_id, slot);
                if (pre_b->len > 0u) eb_append(pre_b, ", ");
                eb_printf(pre_b, "(csp_%u_%zu = rpg_sbuf_alloc(&ctx->sb, %zuu), "
                                 "rpg_str_assign(csp_%u_%zu, %zuu, ",
                          call_id, slot, cap, call_id, slot, cap);
                em_emit_byte_ds_read(ec, &abref, pre_b);
                eb_append(pre_b, "))");
                eb_printf(arg_b, "csp_%u_%zu, %zuu", call_id, slot, cap);
            } else {
                size_t fallback = slot & 3u;
                if (pre_b->len > 0u) eb_append(pre_b, ", ");
                eb_printf(pre_b, "rpg_str_assign(ctx->ds_arg_buf[%zu], sizeof(ctx->ds_arg_buf[%zu]), ", fallback, fallback);
                em_emit_byte_ds_read(ec, &abref, pre_b);
                eb_append(pre_b, ")");
                eb_printf(arg_b, "ctx->ds_arg_buf[%zu], sizeof(ctx->ds_arg_buf[%zu])", fallback, fallback);
            }
        } else {
            if (ec->proc_decls != NULL) {
                eb_printf(ec->proc_decls, "    ibmi_i128_t cnp_%u_%zu = 0; (void)cnp_%u_%zu;\n",
                          call_id, slot, call_id, slot);
                if (pre_b->len > 0u) eb_append(pre_b, ", ");
                eb_printf(pre_b, "(cnp_%u_%zu = ", call_id, slot);
                em_emit_byte_ds_read(ec, &abref, pre_b);
                eb_append(pre_b, ")");
                eb_printf(arg_b, "&cnp_%u_%zu", call_id, slot);
            } else {
                size_t fallback = slot & 3u;
                if (pre_b->len > 0u) eb_append(pre_b, ", ");
                eb_printf(pre_b, "(ctx->ds_arg_i64[%zu] = ", fallback);
                em_emit_byte_ds_read(ec, &abref, pre_b);
                eb_append(pre_b, ")");
                eb_printf(arg_b, "&ctx->ds_arg_i64[%zu]", fallback);
            }
        }
        return;
    }
    if (is_str_param) {
        int is_s = 0, is_ic = 0;
        size_t cap = 0u;
        EmitBuf lv;
        eb_init(&lv);
        em_emit_lvalue(ec, arg, &lv, &is_s, &is_ic, &cap);
        /* Cast 2D char array char[dim][cap] to (char *) when passed to char * param */
        if (arg->kind == IBMI_IR_EXPR_VAR && arg->u.var.field[0] == '\0' && arg->u.var.index == NULL) {
            const IbmiIrVar *av = ibmi_ir_find_var(ec->m, ec->proc, arg->u.var.name);
            if (av != NULL && av->dim > 0u && !av->is_param && ibmi_ir_type_is_string(&av->type)) {
                eb_printf(arg_b, "(char *)%s, sizeof(%s)", lv.data, lv.data);
                eb_free(&lv);
                return;
            }
            const IbmiIrVar *lav = em_find_local_var(ec->proc, arg->u.var.name);
            if (lav != NULL && lav->is_param && !lav->is_const && !lav->is_value && em_is_str_or_ds(&lav->type)) {
                char pvn[96];
                em_c_ident(lav->name, pvn, sizeof(pvn));
                eb_printf(arg_b, "%s, p_%s_cap", lv.data, pvn);
                eb_free(&lv);
                return;
            }
        }
        eb_printf(arg_b, "%s, %zuu", lv.data, cap > 0u ? cap : (size_t)(param_type->length + 1u));
        eb_free(&lv);
    } else {
        int is_s = 0, is_ic = 0;
        EmitBuf lv;
        eb_init(&lv);
        em_emit_lvalue(ec, arg, &lv, &is_s, &is_ic, NULL);
        if ((is_s || is_ic) && *n_spills < 32u) {
            /* Non-byte-DS char/IND lvalue passed by ref to ibmi_i128_t * param */
            size_t slot = (*n_spills)++;
            memset(&spill_refs[slot], 0, sizeof(spill_refs[slot]));
            spill_refs[slot].ind_arg = arg;
            spill_refs[slot].ind_is_char = is_ic;
            if (ec->proc_decls != NULL) {
                eb_printf(ec->proc_decls, "    ibmi_i128_t cnp_%u_%zu = 0; (void)cnp_%u_%zu;\n",
                          call_id, slot, call_id, slot);
                if (pre_b->len > 0u) eb_append(pre_b, ", ");
                if (is_ic) {
                    eb_printf(pre_b, "(cnp_%u_%zu = (ibmi_i128_t)((%s) == '1'))",
                              call_id, slot, lv.data);
                } else {
                    eb_printf(pre_b, "(cnp_%u_%zu = (ibmi_i128_t)((%s)[0] == '1'))",
                              call_id, slot, lv.data);
                }
                eb_printf(arg_b, "&cnp_%u_%zu", call_id, slot);
            } else {
                size_t fallback = slot & 3u;
                if (pre_b->len > 0u) eb_append(pre_b, ", ");
                if (is_ic) {
                    eb_printf(pre_b, "(ctx->ds_arg_i64[%zu] = (ibmi_i128_t)((%s) == '1'))",
                              fallback, lv.data);
                } else {
                    eb_printf(pre_b, "(ctx->ds_arg_i64[%zu] = (ibmi_i128_t)((%s)[0] == '1'))",
                              fallback, lv.data);
                }
                eb_printf(arg_b, "&ctx->ds_arg_i64[%zu]", fallback);
            }
        } else {
            eb_printf(arg_b, "&(%s)", lv.data);
        }
        eb_free(&lv);
    }
}

static void em_emit_ds_spill_writeback(EmitCtx *ec, const EmByteDsRef *ref,
                                       unsigned call_id, size_t slot, EmitBuf *b)
{
    EmitBuf raw_b, off_b;
    char svar[48], nvar[48];
    if (ec->proc_decls != NULL) {
        snprintf(svar, sizeof(svar), "csp_%u_%zu", call_id, slot);
        snprintf(nvar, sizeof(nvar), "cnp_%u_%zu", call_id, slot);
    } else {
        snprintf(svar, sizeof(svar), "ctx->ds_arg_buf[%zu]", slot & 3u);
        snprintf(nvar, sizeof(nvar), "ctx->ds_arg_i64[%zu]", slot & 3u);
    }
    if (ref == NULL || ref->ds == NULL || ref->field == NULL) {
        if (ref != NULL && ref->ind_arg != NULL) {
            int is_s = 0, is_ic = 0;
            EmitBuf lv;
            eb_init(&lv);
            em_emit_lvalue(ec, ref->ind_arg, &lv, &is_s, &is_ic, NULL);
            if (ref->ind_is_char) {
                eb_printf(b, "((%s) = (%s != 0) ? '1' : '0')", lv.data, nvar);
            } else {
                eb_printf(b, "rpg_str_assign(%s, sizeof(%s), (%s != 0) ? \"1\" : \"0\")",
                          lv.data, lv.data, nvar);
            }
            eb_free(&lv);
            return;
        }
        eb_append(b, "(void)0");
        return;
    }
    eb_init(&raw_b);
    eb_init(&off_b);
    em_emit_ds_raw_ptr(ec, ref, &raw_b);
    em_emit_ds_field_off(ec, ref, &off_b);
    if (ref->field->type.kind == IBMI_IR_TY_VARCHAR) {
        eb_printf(b, "ibmi_rt_ds_set_varchar(%s, %uu, %s, %uu, %s)",
                  raw_b.data, ref->ds->byte_size, off_b.data,
                  ref->field->type.length > 0u ? ref->field->type.length : 1u, svar);
    } else if (ibmi_ir_type_is_string(&ref->field->type)) {
        eb_printf(b, "ibmi_rt_ds_set_char(%s, %uu, %s, %uu, %s)",
                  raw_b.data, ref->ds->byte_size, off_b.data,
                  ref->field->byte_len > 0u ? ref->field->byte_len : 1u, svar);
    } else if (ref->field->type.kind == IBMI_IR_TY_IND) {
        eb_printf(b, "ibmi_rt_ds_set_char(%s, %uu, %s, 1u, (%s != 0) ? \"1\" : \"0\")",
                  raw_b.data, ref->ds->byte_size, off_b.data, nvar);
    } else if (ref->field->type.kind == IBMI_IR_TY_PACKED) {
        eb_printf(b, "ibmi_rt_ds_set_packed128(%s, %uu, %s, %uu, %uu, %s, %uu)",
                  raw_b.data, ref->ds->byte_size, off_b.data,
                  ref->field->type.digits, ref->field->type.scale, nvar,
                  ref->field->type.scale);
    } else if (ref->field->type.kind == IBMI_IR_TY_ZONED) {
        eb_printf(b, "ibmi_rt_ds_set_zoned128(%s, %uu, %s, %uu, %uu, %s, %uu)",
                  raw_b.data, ref->ds->byte_size, off_b.data,
                  ref->field->type.digits, ref->field->type.scale, nvar,
                  ref->field->type.scale);
    } else {
        eb_printf(b, "ibmi_rt_ds_set_int(%s, %uu, %s, %uu, (int64_t)%s)",
                  raw_b.data, ref->ds->byte_size, off_b.data,
                  ref->field->byte_len > 0u ? ref->field->byte_len : 4u, nvar);
    }
    eb_free(&raw_b);
    eb_free(&off_b);
}

static void em_emit_call_expr(EmitCtx *ec, const char *callee,
                              IbmiIrExpr *const *args, size_t n_args, EmitBuf *b)
{
    const IbmiIrProc *target_proc = ibmi_ir_find_proc(ec->m, callee);
    const IbmiIrProto *pr = ibmi_ir_find_proto(ec->m, callee);
    char cname[96];
    size_t i;
    int returns_str = 0;
    int returns_void = 0;
    unsigned call_id = ++ec->tmp_seq;
    EmByteDsRef spills[32];
    size_t n_spills = 0u;
    EmitBuf pre_b, call_b;

    eb_init(&pre_b);
    eb_init(&call_b);

    if (target_proc != NULL && !target_proc->is_main) {
        em_c_ident(target_proc->name, cname, sizeof(cname));
        returns_void = (target_proc->ret_type.kind == IBMI_IR_TY_VOID);
        returns_str = em_is_str_or_ds(&target_proc->ret_type);
        eb_printf(&call_b, "rpg_impl_%s(ctx", cname);
        for (i = 0u; i < target_proc->n_vars; i++) {
            const IbmiIrVar *pv = &target_proc->vars[i];
            if (!pv->is_param) continue;
            if ((size_t)pv->param_idx < n_args) {
                const IbmiIrExpr *arg = args[pv->param_idx];
                eb_append(&call_b, ", ");
                if (em_is_str_or_ds(&pv->type)) {
                    if (pv->is_const || pv->is_value) {
                        EmByteDsRef abref;
                        if (pv->type.kind == IBMI_IR_TY_DS && em_resolve_byte_ds(ec, arg, &abref) && abref.field == NULL) {
                            eb_append(&call_b, "(const char *)");
                            em_emit_ds_raw_ptr(ec, &abref, &call_b);
                        } else if (arg->kind == IBMI_IR_EXPR_VAR && arg->u.var.field[0] == '\0' && arg->u.var.index == NULL) {
                            const IbmiIrVar *av = ibmi_ir_find_var(ec->m, ec->proc, arg->u.var.name);
                            if (av != NULL && av->dim > 0u && !av->is_param && ibmi_ir_type_is_string(&av->type)) {
                                eb_append(&call_b, "(const char *)");
                                em_emit_expr(ec, arg, &call_b);
                            } else {
                                em_emit_expr(ec, arg, &call_b);
                            }
                        } else {
                            em_emit_expr(ec, arg, &call_b);
                        }
                    } else {
                        em_emit_call_arg_by_ref(ec, arg, &pv->type, 1, call_id, spills, &n_spills, &pre_b, &call_b);
                    }
                } else {
                    if (pv->dim > 0u) {
                        int is_s = 0, is_ic = 0;
                        EmitBuf alv;
                        eb_init(&alv);
                        em_emit_lvalue(ec, arg, &alv, &is_s, &is_ic, NULL);
                        eb_append(&call_b, alv.data);
                        eb_free(&alv);
                    } else if (pv->is_const || pv->is_value) {
                        em_emit_rescaled(ec, arg, pv->type.scale, 0, &call_b);
                    } else {
                        em_emit_call_arg_by_ref(ec, arg, &pv->type, 0, call_id, spills, &n_spills, &pre_b, &call_b);
                    }
                }
            } else {
                if (em_is_str_or_ds(&pv->type)) {
                    if (pv->is_const || pv->is_value) eb_append(&call_b, ", \"\"");
                    else {
                        uint32_t need = em_ret_buf_need(ec, target_proc, &pv->type);
                        if (need < 1024u) need = 1024u;
                        eb_printf(&call_b, ", rpg_sbuf_alloc(&ctx->sb, %uu), %uu", need, need);
                    }
                } else {
                    if (pv->dim > 0u) {
                        size_t need = (size_t)pv->dim * sizeof(int64_t) * 2u;
                        eb_printf(&call_b, ", (ibmi_i128_t *)rpg_sbuf_alloc(&ctx->sb, %zuu)", need);
                    }
                    else if (pv->is_const || pv->is_value) eb_append(&call_b, ", 0LL");
                    else eb_append(&call_b, ", &ctx->dummy_i64");
                }
            }
        }
        if (returns_str) {
            uint32_t need = em_ret_buf_need(ec, target_proc, &target_proc->ret_type);
            if (need < 1024u) need = 1024u;
            eb_printf(&call_b, ", rpg_sbuf_alloc(&ctx->sb, %uu), %uu", need, need);
        }
        eb_append(&call_b, ")");
    } else if (pr != NULL && pr->ext_kind == IBMI_IR_EXT_BOUND
               && em_eq_ci(pr->ext_name[0] ? pr->ext_name : pr->name, "QP0ZLPRINTF")) {
        returns_void = (pr->ret_type.kind == IBMI_IR_TY_VOID);
        returns_str = 0;
        if (n_args >= 1u && em_is_str_or_ds(&args[0]->type)) {
            eb_append(&call_b, "((ibmi_i128_t)ibmi_rt_dsply(ctx->job, ");
            em_emit_expr(ec, args[0], &call_b);
            eb_append(&call_b, "))");
        } else {
            eb_append(&call_b, "((ibmi_i128_t)ibmi_rt_dsply(ctx->job, \"\"))");
        }
    } else if (pr != NULL && pr->ext_kind == IBMI_IR_EXT_BOUND) {
        em_c_ident(pr->ext_name[0] ? pr->ext_name : pr->name, cname, sizeof(cname));
        returns_void = (pr->ret_type.kind == IBMI_IR_TY_VOID);
        returns_str = em_is_str_or_ds(&pr->ret_type);
        eb_printf(&call_b, "ibmi_proc_%s(ctx->job", cname);
        for (i = 0u; i < pr->n_params; i++) {
            const IbmiIrParam *pp = &pr->params[i];
            if (i < n_args) {
                const IbmiIrExpr *arg = args[i];
                eb_append(&call_b, ", ");
                if (em_is_str_or_ds(&pp->type)) {
                    if (pp->is_const || pp->is_value) {
                        EmByteDsRef abref;
                        if (pp->type.kind == IBMI_IR_TY_DS && em_resolve_byte_ds(ec, arg, &abref) && abref.field == NULL) {
                            eb_append(&call_b, "(const char *)");
                            em_emit_ds_raw_ptr(ec, &abref, &call_b);
                        } else if (arg->kind == IBMI_IR_EXPR_VAR && arg->u.var.field[0] == '\0' && arg->u.var.index == NULL) {
                            const IbmiIrVar *av = ibmi_ir_find_var(ec->m, ec->proc, arg->u.var.name);
                            if (av != NULL && av->dim > 0u && !av->is_param && ibmi_ir_type_is_string(&av->type)) {
                                eb_append(&call_b, "(const char *)");
                                em_emit_expr(ec, arg, &call_b);
                            } else {
                                em_emit_expr(ec, arg, &call_b);
                            }
                        } else {
                            em_emit_expr(ec, arg, &call_b);
                        }
                    } else {
                        em_emit_call_arg_by_ref(ec, arg, &pp->type, 1, call_id, spills, &n_spills, &pre_b, &call_b);
                    }
                } else {
                    if (pp->dim > 0u) {
                        int is_s = 0, is_ic = 0;
                        EmitBuf alv;
                        eb_init(&alv);
                        em_emit_lvalue(ec, arg, &alv, &is_s, &is_ic, NULL);
                        eb_append(&call_b, alv.data);
                        eb_free(&alv);
                    } else if (pp->is_const || pp->is_value) {
                        em_emit_rescaled(ec, arg, pp->type.scale, 0, &call_b);
                    } else {
                        em_emit_call_arg_by_ref(ec, arg, &pp->type, 0, call_id, spills, &n_spills, &pre_b, &call_b);
                    }
                }
            } else {
                if (em_is_str_or_ds(&pp->type)) {
                    if (pp->is_const || pp->is_value) eb_append(&call_b, ", \"\"");
                    else {
                        uint32_t need = em_ret_buf_need(ec, NULL, &pp->type);
                        if (need < 1024u) need = 1024u;
                        eb_printf(&call_b, ", rpg_sbuf_alloc(&ctx->sb, %uu), %uu", need, need);
                    }
                } else {
                    if (pp->dim > 0u) {
                        size_t need = (size_t)pp->dim * sizeof(int64_t) * 2u;
                        eb_printf(&call_b, ", (ibmi_i128_t *)rpg_sbuf_alloc(&ctx->sb, %zuu)", need);
                    }
                    else if (pp->is_const || pp->is_value) eb_append(&call_b, ", 0LL");
                    else eb_append(&call_b, ", &ctx->dummy_i64");
                }
            }
        }
        if (returns_str) {
            uint32_t need = em_ret_buf_need(ec, NULL, &pr->ret_type);
            if (need < 1024u) need = 1024u;
            eb_printf(&call_b, ", rpg_sbuf_alloc(&ctx->sb, %uu), %uu", need, need);
        }
        eb_append(&call_b, ")");
    } else {
        eb_append(b, "0LL");
        eb_free(&pre_b);
        eb_free(&call_b);
        return;
    }

    if (n_spills == 0u) {
        eb_append(b, call_b.data != NULL ? call_b.data : "0LL");
    } else {
        char tsv[48], tnv[48];
        if (ec->proc_decls != NULL) {
            if (!returns_void && returns_str) {
                eb_printf(ec->proc_decls, "    const char *ctmp_s_%u = NULL; (void)ctmp_s_%u;\n", call_id, call_id);
            } else if (!returns_void) {
                eb_printf(ec->proc_decls, "    ibmi_i128_t ctmp_n_%u = 0; (void)ctmp_n_%u;\n", call_id, call_id);
            }
            snprintf(tsv, sizeof(tsv), "ctmp_s_%u", call_id);
            snprintf(tnv, sizeof(tnv), "ctmp_n_%u", call_id);
        } else {
            snprintf(tsv, sizeof(tsv), "ctx->tmp_str");
            snprintf(tnv, sizeof(tnv), "ctx->tmp_i64");
        }
        eb_append(b, "(");
        eb_append(b, pre_b.data);
        eb_append(b, ", ");
        if (returns_void) {
            eb_append(b, call_b.data);
        } else if (returns_str) {
            eb_printf(b, "(%s = ", tsv);
            eb_append(b, call_b.data);
            eb_append(b, ")");
        } else {
            eb_printf(b, "(%s = ", tnv);
            eb_append(b, call_b.data);
            eb_append(b, ")");
        }
        for (i = 0u; i < n_spills; i++) {
            eb_append(b, ", ");
            em_emit_ds_spill_writeback(ec, &spills[i], call_id, i, b);
        }
        if (returns_void) {
            eb_append(b, ", (void)0)");
        } else if (returns_str) {
            eb_printf(b, ", %s)", tsv);
        } else {
            eb_printf(b, ", %s)", tnv);
        }
    }
    eb_free(&pre_b);
    eb_free(&call_b);
}

static void em_emit_expr(EmitCtx *ec, const IbmiIrExpr *e, EmitBuf *b)
{
    if (e == NULL) {
        eb_append(b, "0LL");
        return;
    }
    switch (e->kind) {
    case IBMI_IR_EXPR_INT_LIT:
        if (e->u.int_lit.raw_text != NULL) {
            eb_append(b, "rpg_parse_dec(");
            eb_append_cstr(b, e->u.int_lit.raw_text);
            eb_printf(b, ", %uu)", e->u.int_lit.scale);
        } else {
            eb_printf(b, "((ibmi_i128_t)%" PRId64 "LL)", e->u.int_lit.val);
        }
        return;
    case IBMI_IR_EXPR_STR_LIT:
        eb_append_cstr(b, e->u.str_lit.data);
        return;
    case IBMI_IR_EXPR_BOOL_LIT:
        eb_printf(b, "%dLL", e->u.bool_lit.val ? 1 : 0);
        return;
    case IBMI_IR_EXPR_FIG_CONST:
        if (e->u.fig.kind == IBMI_IR_FIG_BLANK) eb_append(b, "\"\"");
        else if (e->u.fig.kind == IBMI_IR_FIG_ALL) eb_append_cstr(b, e->u.fig.all_str);
        else if (e->u.fig.kind == IBMI_IR_FIG_USER) eb_append(b, "(ctx->job != NULL ? ctx->job->user : \"IBMIUSER\")");
        else if (e->u.fig.kind == IBMI_IR_FIG_YEAR) eb_append(b, "rpg_subdt(rpg_date_now(&ctx->sb, ctx->job), \"*YEARS\")");
        else if (e->u.fig.kind == IBMI_IR_FIG_MONTH) eb_append(b, "rpg_subdt(rpg_date_now(&ctx->sb, ctx->job), \"*MONTHS\")");
        else if (e->u.fig.kind == IBMI_IR_FIG_DAY) eb_append(b, "rpg_subdt(rpg_date_now(&ctx->sb, ctx->job), \"*DAYS\")");
        else if (e->u.fig.kind == IBMI_IR_FIG_UDATE) eb_append(b, "rpg_udate(ctx->job, 0)");
        else if (e->u.fig.kind == IBMI_IR_FIG_DATE8) eb_append(b, "rpg_udate(ctx->job, 1)");
        else if (e->u.fig.kind == IBMI_IR_FIG_TIME6) eb_append(b, "rpg_time_num(ctx->job, 6)");
        else if (e->u.fig.kind == IBMI_IR_FIG_TIME12) eb_append(b, "rpg_time_num(ctx->job, 12)");
        else if (e->u.fig.kind == IBMI_IR_FIG_TIME14) eb_append(b, "rpg_time_num(ctx->job, 14)");
        else if (e->u.fig.kind == IBMI_IR_FIG_NULL) eb_append(b, "((ibmi_i128_t)0)");
        else eb_append(b, "0LL");
        return;
    case IBMI_IR_EXPR_IND:
    case IBMI_IR_EXPR_VAR: {
        EmByteDsRef bref;
        if (e->kind == IBMI_IR_EXPR_VAR && em_resolve_byte_ds(ec, e, &bref)) {
            em_emit_byte_ds_read(ec, &bref, b);
            return;
        }
        {
            int is_str = 0, is_ind_ch = 0;
            EmitBuf lv;
            eb_init(&lv);
            em_emit_lvalue(ec, e, &lv, &is_str, &is_ind_ch, NULL);
            if (is_ind_ch) {
                eb_printf(b, "((int64_t)(%s == '1'))", lv.data != NULL ? lv.data : "'0'");
            } else {
                eb_append(b, lv.data != NULL ? lv.data : "0LL");
            }
            eb_free(&lv);
        }
        return;
    }
    case IBMI_IR_EXPR_UNARY:
        if (e->u.unary.op == IBMI_IR_UOP_NEG) {
            eb_append(b, "rpg_safe_neg(ctx, ");
            em_emit_expr(ec, e->u.unary.operand, b);
            eb_append(b, ")");
        } else if (e->u.unary.op == IBMI_IR_UOP_POS) {
            em_emit_expr(ec, e->u.unary.operand, b);
        } else {
            eb_append(b, "((ibmi_i128_t)(!(");
            em_emit_expr(ec, e->u.unary.operand, b);
            eb_append(b, ")))");
        }
        return;
    case IBMI_IR_EXPR_BINARY: {
        const IbmiIrExpr *l = e->u.binary.lhs;
        const IbmiIrExpr *r = e->u.binary.rhs;
        IbmiIrBinaryOp op = e->u.binary.op;

        /* Date + %DAYS/%MONTHS/%YEARS */
        if ((op == IBMI_IR_BOP_ADD || op == IBMI_IR_BOP_SUB)
                && l->type.kind == IBMI_IR_TY_DATE
                && r->kind == IBMI_IR_EXPR_BIF
                && (r->u.bif.kind == IBMI_IR_BIF_DAYS
                    || r->u.bif.kind == IBMI_IR_BIF_MONTHS
                    || r->u.bif.kind == IBMI_IR_BIF_YEARS)) {
            const char *fn = (r->u.bif.kind == IBMI_IR_BIF_DAYS) ? "rpg_date_add_days" :
                             (r->u.bif.kind == IBMI_IR_BIF_MONTHS) ? "rpg_date_add_months" :
                             "rpg_date_add_years";
            eb_printf(b, "%s(&ctx->sb, ", fn);
            em_emit_expr(ec, l, b);
            eb_append(b, ", ");
            if (op == IBMI_IR_BOP_SUB) eb_append(b, "-(");
            em_emit_expr(ec, r, b);
            if (op == IBMI_IR_BOP_SUB) eb_append(b, ")");
            eb_append(b, ")");
            return;
        }

        /* String concatenation (+) */
        if (op == IBMI_IR_BOP_ADD
                && (em_is_str_or_ds(&l->type) || em_is_str_or_ds(&r->type))) {
            eb_append(b, "rpg_str_cat(&ctx->sb, ");
            em_emit_expr(ec, l, b);
            eb_append(b, ", ");
            em_emit_expr(ec, r, b);
            eb_append(b, ")");
            return;
        }

        /* Logical AND / OR */
        if (op == IBMI_IR_BOP_AND || op == IBMI_IR_BOP_OR) {
            eb_append(b, "((int64_t)((");
            em_emit_expr(ec, l, b);
            eb_printf(b, ") %s (", op == IBMI_IR_BOP_AND ? "&&" : "||");
            em_emit_expr(ec, r, b);
            eb_append(b, ")))");
            return;
        }

        /* Comparisons */
        if (op >= IBMI_IR_BOP_EQ && op <= IBMI_IR_BOP_GE) {
            static const char *const cops[] = { "==", "!=", "<", "<=", ">", ">=" };
            const char *cop = cops[(unsigned)(op - IBMI_IR_BOP_EQ)];
            int l_hi = 0, r_hi = 0;
            int l_ext = em_is_fig_extreme(l, &l_hi);
            int r_ext = em_is_fig_extreme(r, &r_hi);
            if (em_is_str_or_ds(&l->type) || em_is_str_or_ds(&r->type)) {
                eb_append(b, "((int64_t)(rpg_str_cmp(");
                if (l_ext) em_emit_fig_extreme(&r->type, l_hi, b);
                else em_emit_expr(ec, l, b);
                eb_append(b, ", ");
                if (r_ext) em_emit_fig_extreme(&l->type, r_hi, b);
                else em_emit_expr(ec, r, b);
                eb_printf(b, ") %s 0))", cop);
            } else if (!l_ext && !r_ext) {
                eb_append(b, "((int64_t)(ibmi_rt_dec128_cmp(");
                em_emit_expr(ec, l, b);
                eb_printf(b, ", %uu, ", l->type.scale);
                em_emit_expr(ec, r, b);
                eb_printf(b, ", %uu) %s 0))", r->type.scale, cop);
            } else {
                unsigned ms = l->type.scale > r->type.scale ? l->type.scale : r->type.scale;
                eb_append(b, "((int64_t)(");
                if (l_ext) em_emit_fig_extreme(&r->type, l_hi, b);
                else em_emit_rescaled(ec, l, ms, 0, b);
                eb_printf(b, " %s ", cop);
                if (r_ext) em_emit_fig_extreme(&l->type, r_hi, b);
                else em_emit_rescaled(ec, r, ms, 0, b);
                eb_append(b, "))");
            }
            return;
        }

        /* Numeric arithmetic: +, -, *, / (all 128-bit/256-bit overflow-checked, 0 UB) */
        if (op == IBMI_IR_BOP_ADD || op == IBMI_IR_BOP_SUB) {
            unsigned ms = e->type.scale;
            eb_printf(b, "rpg_safe_%s(ctx, ", op == IBMI_IR_BOP_ADD ? "add" : "sub");
            em_emit_rescaled(ec, l, ms, 0, b);
            eb_append(b, ", ");
            em_emit_rescaled(ec, r, ms, 0, b);
            eb_append(b, ")");
            return;
        }
        if (op == IBMI_IR_BOP_MUL) {
            if (e->type.scale < l->type.scale + r->type.scale) {
                eb_append(b, "rpg_safe_mul_scale(ctx, ");
                em_emit_expr(ec, l, b);
                eb_printf(b, ", %uu, ", l->type.scale);
                em_emit_expr(ec, r, b);
                eb_printf(b, ", %uu, %uu)", r->type.scale, e->type.scale);
            } else {
                eb_append(b, "rpg_safe_mul(ctx, ");
                em_emit_expr(ec, l, b);
                eb_append(b, ", ");
                em_emit_expr(ec, r, b);
                eb_append(b, ")");
            }
            return;
        }
        if (op == IBMI_IR_BOP_DIV) {
            unsigned out_s = e->type.scale;
            eb_append(b, "rpg_safe_div(ctx, ");
            em_emit_expr(ec, l, b);
            eb_printf(b, ", %uu, ", l->type.scale);
            em_emit_expr(ec, r, b);
            eb_printf(b, ", %uu, %uu, 0)", r->type.scale, out_s);
            return;
        }
        return;
    }
    case IBMI_IR_EXPR_BIF:
        em_emit_bif(ec, e, b);
        return;
    case IBMI_IR_EXPR_CALL:
        em_emit_call_expr(ec, e->u.call.callee, e->u.call.args, e->u.call.n_args, b);
        return;
    case IBMI_IR_EXPR_KEYLIST:
        eb_append(b, "0LL");
        return;
    }
}

/* =========================================================================
 * Section 3: Statement Code Generation
 * ========================================================================= */

static void em_emit_stmt_list(EmitCtx *ec, const IbmiIrStmtList *list, int depth);

static void em_emit_key_build(EmitCtx *ec, const char *file_cname,
                              const IbmiIrExpr *key, int depth)
{
    EmitBuf *o = ec->out;
    em_indent(o, depth);
    eb_append(o, "ibmi_rt_key_reset(&key_);\n");
    if (key->kind == IBMI_IR_EXPR_KEYLIST) {
        size_t i;
        for (i = 0u; i < key->u.keylist.n_items; i++) {
            const IbmiIrExpr *it = key->u.keylist.items[i];
            em_indent(o, depth);
            if (ibmi_ir_type_is_string(&it->type)) {
                eb_printf(o, "(void)ibmi_rt_key_add_str(&key_, &ctx->f_%s, ", file_cname);
                em_emit_expr(ec, it, o);
                eb_append(o, ");\n");
            } else {
                eb_printf(o, "(void)ibmi_rt_key_add_num128(&key_, &ctx->f_%s, ", file_cname);
                em_emit_expr(ec, it, o);
                eb_printf(o, ", %uu);\n", it->type.scale);
            }
        }
    } else {
        em_indent(o, depth);
        if (ibmi_ir_type_is_string(&key->type)) {
            eb_printf(o, "(void)ibmi_rt_key_add_str(&key_, &ctx->f_%s, ", file_cname);
            em_emit_expr(ec, key, o);
            eb_append(o, ");\n");
        } else {
            eb_printf(o, "(void)ibmi_rt_key_add_num128(&key_, &ctx->f_%s, ", file_cname);
            em_emit_expr(ec, key, o);
            eb_printf(o, ", %uu);\n", key->type.scale);
        }
    }
}

static void em_emit_sql_sync(EmitCtx *ec, int depth)
{
    EmitBuf *o = ec->out;
    em_indent(o, depth);
    eb_append(o, "ctx->g_SQLCODE = (int64_t)ctx->sql.sqlcode; "
                 "ctx->g_SQLCOD = (int64_t)ctx->sql.sqlcode;\n");
    em_indent(o, depth);
    eb_append(o, "rpg_str_assign(ctx->g_SQLSTATE, sizeof(ctx->g_SQLSTATE), ctx->sql.sqlstate); "
                 "rpg_str_assign(ctx->g_SQLSTT, sizeof(ctx->g_SQLSTT), ctx->sql.sqlstate);\n");
}

static void em_emit_sql_stmt(EmitCtx *ec, const IbmiIrStmt *s, int depth)
{
    EmitBuf *o = ec->out;
    size_t i;

    em_indent(o, depth);
    eb_append(o, "{\n");

    if (s->u.sql.kind == IBMI_IR_SQL_SET_OPTION) {
        em_indent(o, depth + 1);
        eb_append(o, "ctx->sql.sqlcode = 0; memcpy(ctx->sql.sqlstate, \"00000\", 6u);\n");
        em_emit_sql_sync(ec, depth + 1);
        em_indent(o, depth);
        eb_append(o, "}\n");
        return;
    }

    if (s->u.sql.n_in_params > 0u) {
        em_indent(o, depth + 1);
        eb_printf(o, "IbmiRpgSqlVal p_[%zu];\n", s->u.sql.n_in_params);
        for (i = 0u; i < s->u.sql.n_in_params; i++) {
            const IbmiIrExpr *pe = s->u.sql.in_params[i];
            em_indent(o, depth + 1);
            if (ibmi_ir_type_is_string(&pe->type)) {
                eb_printf(o, "ibmi_rt_sqlval_in_str(&p_[%zu], ", i);
                em_emit_expr(ec, pe, o);
                eb_append(o, ");\n");
            } else {
                eb_printf(o, "ibmi_rt_sqlval_in_dec128(&p_[%zu], ", i);
                em_emit_expr(ec, pe, o);
                eb_printf(o, ", %uu);\n", pe->type.scale);
            }
            if (s->u.sql.in_inds != NULL && s->u.sql.in_inds[i] != NULL) {
                em_indent(o, depth + 1);
                eb_printf(o, "ibmi_rt_sqlval_set_in_ind(&p_[%zu], ", i);
                em_emit_expr(ec, s->u.sql.in_inds[i], o);
                eb_append(o, ");\n");
            }
        }
    }

    size_t total_outs = 0u;
    if (s->u.sql.n_into_vars > 0u) {
        size_t oi = 0u;
        for (i = 0u; i < s->u.sql.n_into_vars; i++) {
            EmByteDsRef bref;
            if (em_resolve_byte_ds(ec, s->u.sql.into_vars[i], &bref)
                    && bref.field == NULL && bref.ds != NULL && bref.ds->n_fields > 0u) {
                size_t fi;
                for (fi = 0u; fi < bref.ds->n_fields; fi++) {
                    if (em_ds_field_overlaps_prior(bref.ds, fi)) continue;
                    total_outs += 1u;
                }
            } else {
                total_outs += 1u;
            }
        }
        em_indent(o, depth + 1);
        eb_printf(o, "IbmiRpgSqlVal o_[%zu];\n", total_outs > 0u ? total_outs : 1u);
        for (i = 0u; i < s->u.sql.n_into_vars; i++) {
            const IbmiIrExpr *oe = s->u.sql.into_vars[i];
            EmByteDsRef bref;
            if (em_resolve_byte_ds(ec, oe, &bref) && bref.field != NULL) {
                em_indent(o, depth + 1);
                if (ibmi_ir_type_is_string(&bref.field->type)) {
                    uint32_t cap = bref.field->type.length > 0u ? bref.field->type.length + 1u : 256u;
                    eb_printf(o, "char sqlo_%zu[%u]; sqlo_%zu[0] = '\\0'; "
                                 "ibmi_rt_sqlval_out_str(&o_[%zu], sqlo_%zu, sizeof(sqlo_%zu));\n",
                              oi, cap, oi, oi, oi, oi);
                } else {
                    eb_printf(o, "ibmi_i128_t sqlo_%zu = 0; "
                                 "ibmi_rt_sqlval_out_dec128(&o_[%zu], &sqlo_%zu, %uu);\n",
                              oi, oi, oi, bref.field->type.scale);
                }
                if (s->u.sql.into_inds != NULL && s->u.sql.into_inds[i] != NULL) {
                    em_indent(o, depth + 1);
                    eb_printf(o, "int16_t sqli_%zu = 0; ibmi_rt_sqlval_set_out_ind(&o_[%zu], &sqli_%zu);\n",
                              i, oi, i);
                }
                oi++;
            } else if (em_resolve_byte_ds(ec, oe, &bref)
                    && bref.field == NULL && bref.ds != NULL && bref.ds->n_fields > 0u) {
                size_t fi;
                const IbmiIrVar *ind_arr = NULL;
                int has_ind = (s->u.sql.into_inds != NULL && s->u.sql.into_inds[i] != NULL);
                if (has_ind && s->u.sql.into_inds[i]->kind == IBMI_IR_EXPR_VAR
                        && s->u.sql.into_inds[i]->u.var.index == NULL
                        && s->u.sql.into_inds[i]->u.var.field[0] == '\0') {
                    const IbmiIrVar *iv = ibmi_ir_find_var(ec->m, ec->proc, s->u.sql.into_inds[i]->u.var.name);
                    if (iv != NULL && iv->dim > 0u && !iv->is_ds_alias) ind_arr = iv;
                }
                if (has_ind && ind_arr == NULL) {
                    em_indent(o, depth + 1);
                    eb_printf(o, "int16_t sqli_%zu = 0;\n", i);
                }
                for (fi = 0u; fi < bref.ds->n_fields; fi++) {
                    const IbmiIrDsField *df = &bref.ds->fields[fi];
                    if (em_ds_field_overlaps_prior(bref.ds, fi)) continue;
                    em_indent(o, depth + 1);
                    if (ibmi_ir_type_is_string(&df->type)) {
                        uint32_t cap = df->type.length > 0u ? df->type.length + 1u : 256u;
                        eb_printf(o, "char sqlo_%zu[%u]; sqlo_%zu[0] = '\\0'; "
                                     "ibmi_rt_sqlval_out_str(&o_[%zu], sqlo_%zu, sizeof(sqlo_%zu));\n",
                                  oi, cap, oi, oi, oi, oi);
                    } else {
                        eb_printf(o, "ibmi_i128_t sqlo_%zu = 0; "
                                     "ibmi_rt_sqlval_out_dec128(&o_[%zu], &sqlo_%zu, %uu);\n",
                                  oi, oi, oi, df->type.scale);
                    }
                    if (has_ind) {
                        em_indent(o, depth + 1);
                        if (ind_arr != NULL) {
                            eb_printf(o, "int16_t sqli_%zu_%zu = 0; ibmi_rt_sqlval_set_out_ind(&o_[%zu], &sqli_%zu_%zu);\n",
                                      i, oi, oi, i, oi);
                        } else if (fi == 0u) {
                            eb_printf(o, "ibmi_rt_sqlval_set_out_ind(&o_[%zu], &sqli_%zu);\n", oi, i);
                        }
                    }
                    oi++;
                }
            } else {
                int is_s = 0, is_ic = 0;
                size_t cap = 0u;
                EmitBuf lv;
                eb_init(&lv);
                em_emit_lvalue(ec, oe, &lv, &is_s, &is_ic, &cap);
                em_indent(o, depth + 1);
                if (is_s) {
                    eb_printf(o, "ibmi_rt_sqlval_out_str(&o_[%zu], %s, sizeof(%s));\n",
                              oi, lv.data, lv.data);
                } else {
                    eb_printf(o, "ibmi_rt_sqlval_out_dec128(&o_[%zu], &(%s), %uu);\n",
                              oi, lv.data, oe->type.scale);
                }
                eb_free(&lv);
                if (s->u.sql.into_inds != NULL && s->u.sql.into_inds[i] != NULL) {
                    em_indent(o, depth + 1);
                    eb_printf(o, "int16_t sqli_%zu = 0; ibmi_rt_sqlval_set_out_ind(&o_[%zu], &sqli_%zu);\n",
                              i, oi, i);
                }
                oi++;
            }
        }
    }

    em_indent(o, depth + 1);
    switch (s->u.sql.kind) {
    case IBMI_IR_SQL_EXEC_DML:
        eb_append(o, "(void)ibmi_rt_sql_exec(&ctx->sql, ");
        eb_append_cstr(o, s->u.sql.sql_text);
        eb_printf(o, ", %s, %zuu);\n",
                  s->u.sql.n_in_params > 0u ? "p_" : "NULL", s->u.sql.n_in_params);
        break;
    case IBMI_IR_SQL_SELECT_INTO:
        eb_append(o, "(void)ibmi_rt_sql_select_into(&ctx->sql, ");
        eb_append_cstr(o, s->u.sql.sql_text);
        eb_printf(o, ", %s, %zuu, %s, %zuu);\n",
                  s->u.sql.n_in_params > 0u ? "p_" : "NULL", s->u.sql.n_in_params,
                  total_outs > 0u ? "o_" : "NULL", total_outs);
        break;
    case IBMI_IR_SQL_DECLARE_CURSOR:
        if (s->u.sql.with_hold) {
            eb_append(o, "(void)ibmi_rt_sql_declare_cursor_ex(&ctx->sql, ");
            eb_append_cstr(o, s->u.sql.cursor_name);
            eb_append(o, ", ");
            eb_append_cstr(o, s->u.sql.sql_text);
            eb_append(o, ", 1);\n");
        } else {
            eb_append(o, "(void)ibmi_rt_sql_declare_cursor(&ctx->sql, ");
            eb_append_cstr(o, s->u.sql.cursor_name);
            eb_append(o, ", ");
            eb_append_cstr(o, s->u.sql.sql_text);
            eb_append(o, ");\n");
        }
        break;
    case IBMI_IR_SQL_OPEN_CURSOR:
        eb_append(o, "(void)ibmi_rt_sql_open_cursor(&ctx->sql, ");
        eb_append_cstr(o, s->u.sql.cursor_name);
        eb_printf(o, ", %s, %zuu);\n",
                  s->u.sql.n_in_params > 0u ? "p_" : "NULL", s->u.sql.n_in_params);
        break;
    case IBMI_IR_SQL_FETCH_CURSOR:
        eb_append(o, "(void)ibmi_rt_sql_fetch_cursor(&ctx->sql, ");
        eb_append_cstr(o, s->u.sql.cursor_name);
        eb_printf(o, ", %s, %zuu);\n",
                  total_outs > 0u ? "o_" : "NULL", total_outs);
        break;
    case IBMI_IR_SQL_CLOSE_CURSOR:
        eb_append(o, "(void)ibmi_rt_sql_close_cursor(&ctx->sql, ");
        eb_append_cstr(o, s->u.sql.cursor_name);
        eb_append(o, ");\n");
        break;
    case IBMI_IR_SQL_GET_DIAG:
        if (total_outs > 0u) {
            eb_append(o, "(void)ibmi_rt_sql_get_diag(&ctx->sql, ");
            eb_append_cstr(o, s->u.sql.cursor_name);
            eb_append(o, ", &o_[0]);\n");
        }
        break;
    case IBMI_IR_SQL_EXEC_IMMEDIATE:
        if (s->u.sql.n_in_params > 0u) {
            eb_append(o, "(void)ibmi_rt_sql_exec(&ctx->sql, p_[0].str_val != NULL ? p_[0].str_val : \"\", NULL, 0u);\n");
        }
        break;
    case IBMI_IR_SQL_PREPARE:
        if (s->u.sql.n_in_params > 0u) {
            eb_append(o, "(void)ibmi_rt_sql_prepare(&ctx->sql, ");
            eb_append_cstr(o, s->u.sql.cursor_name);
            eb_append(o, ", p_[0].str_val != NULL ? p_[0].str_val : \"\");\n");
        }
        break;
    default:
        break;
    }
    if (s->u.sql.n_into_vars > 0u) {
        int has_post_into = 0;
        for (i = 0u; i < s->u.sql.n_into_vars; i++) {
            EmByteDsRef bref;
            if ((em_resolve_byte_ds(ec, s->u.sql.into_vars[i], &bref)
                    && (bref.field != NULL || (bref.ds != NULL && bref.ds->n_fields > 0u)))
                    || (s->u.sql.into_inds != NULL && s->u.sql.into_inds[i] != NULL)) {
                has_post_into = 1;
                break;
            }
        }
        if (has_post_into) {
            size_t oi = 0u;
            em_indent(o, depth + 1);
            eb_append(o, "if (ctx->sql.sqlcode == 0) {\n");
            for (i = 0u; i < s->u.sql.n_into_vars; i++) {
                EmByteDsRef bref;
                if (em_resolve_byte_ds(ec, s->u.sql.into_vars[i], &bref) && bref.field != NULL) {
                    EmitBuf raw_b, off_b;
                    char vbuf[32];
                    eb_init(&raw_b);
                    eb_init(&off_b);
                    em_emit_ds_raw_ptr(ec, &bref, &raw_b);
                    em_emit_ds_field_off(ec, &bref, &off_b);
                    snprintf(vbuf, sizeof(vbuf), "sqlo_%zu", oi);
                    em_indent(o, depth + 2);
                    em_emit_byte_ds_set_val(raw_b.data, bref.ds->byte_size, off_b.data,
                                            bref.field, vbuf, o);
                    eb_free(&off_b);
                    eb_free(&raw_b);
                    oi++;
                } else if (em_resolve_byte_ds(ec, s->u.sql.into_vars[i], &bref)
                        && bref.field == NULL && bref.ds != NULL && bref.ds->n_fields > 0u) {
                    EmitBuf raw_b;
                    size_t fi, dsi = 0u;
                    const IbmiIrVar *ind_arr = NULL;
                    int has_ind = (s->u.sql.into_inds != NULL && s->u.sql.into_inds[i] != NULL);
                    if (has_ind && s->u.sql.into_inds[i]->kind == IBMI_IR_EXPR_VAR
                            && s->u.sql.into_inds[i]->u.var.index == NULL
                            && s->u.sql.into_inds[i]->u.var.field[0] == '\0') {
                        const IbmiIrVar *iv = ibmi_ir_find_var(ec->m, ec->proc, s->u.sql.into_inds[i]->u.var.name);
                        if (iv != NULL && iv->dim > 0u && !iv->is_ds_alias) ind_arr = iv;
                    }
                    eb_init(&raw_b);
                    em_emit_ds_raw_ptr(ec, &bref, &raw_b);
                    for (fi = 0u; fi < bref.ds->n_fields; fi++) {
                        char off_s[32], vbuf[32];
                        if (em_ds_field_overlaps_prior(bref.ds, fi)) continue;
                        snprintf(off_s, sizeof(off_s), "%uu", bref.ds->fields[fi].byte_offset);
                        snprintf(vbuf, sizeof(vbuf), "sqlo_%zu", oi);
                        em_indent(o, depth + 2);
                        em_emit_byte_ds_set_val(raw_b.data, bref.ds->byte_size, off_s,
                                                &bref.ds->fields[fi], vbuf, o);
                        if (ind_arr != NULL && dsi < ind_arr->dim) {
                            int is_s = 0, is_ic = 0;
                            EmitBuf ilv;
                            eb_init(&ilv);
                            em_emit_lvalue(ec, s->u.sql.into_inds[i], &ilv, &is_s, &is_ic, NULL);
                            em_indent(o, depth + 2);
                            eb_printf(o, "%s[%zu] = (ibmi_i128_t)sqli_%zu_%zu;\n",
                                      ilv.data, dsi, i, oi);
                            eb_free(&ilv);
                        }
                        dsi++;
                        oi++;
                    }
                    eb_free(&raw_b);
                    if (ind_arr != NULL) continue;
                } else {
                    oi++;
                }
                if (s->u.sql.into_inds != NULL && s->u.sql.into_inds[i] != NULL) {
                    EmByteDsRef ibref;
                    if (em_resolve_byte_ds(ec, s->u.sql.into_inds[i], &ibref) && ibref.field != NULL) {
                        EmitBuf raw_b, off_b;
                        char ibuf[48];
                        eb_init(&raw_b);
                        eb_init(&off_b);
                        em_emit_ds_raw_ptr(ec, &ibref, &raw_b);
                        em_emit_ds_field_off(ec, &ibref, &off_b);
                        snprintf(ibuf, sizeof(ibuf), "(ibmi_i128_t)sqli_%zu", i);
                        em_indent(o, depth + 2);
                        em_emit_byte_ds_set_val(raw_b.data, ibref.ds->byte_size, off_b.data,
                                                ibref.field, ibuf, o);
                        eb_free(&off_b);
                        eb_free(&raw_b);
                    } else {
                        int is_s = 0, is_ic = 0;
                        EmitBuf ilv;
                        eb_init(&ilv);
                        em_emit_lvalue(ec, s->u.sql.into_inds[i], &ilv, &is_s, &is_ic, NULL);
                        em_indent(o, depth + 2);
                        eb_printf(o, "%s = (ibmi_i128_t)sqli_%zu;\n", ilv.data, i);
                        eb_free(&ilv);
                    }
                }
            }
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
        }
    }
    em_emit_sql_sync(ec, depth + 1);
    em_indent(o, depth);
    eb_append(o, "}\n");
}

static const char *em_find_sfile_rrn_var(const IbmiIrFile *f, const char *fmt)
{
    size_t i;
    for (i = 0u; i < f->n_sfiles; i++) {
        if (em_eq_ci(f->sfiles[i].sfl_fmt, fmt)) return f->sfiles[i].rrn_var;
    }
    return NULL;
}

static int em_file_has_pf_conflict(const IbmiIrModule *m, size_t idx)
{
    const IbmiIrFile *f = &m->files[idx];
    const char *pf_a;
    size_t j;
    if (f->kind != IBMI_IR_FILE_DISK) return 0;
    pf_a = (f->is_logical && f->physical_file[0] != '\0') ? f->physical_file : f->name;
    for (j = 0u; j < m->n_files; j++) {
        const IbmiIrFile *o = &m->files[j];
        const char *pf_b;
        if (j == idx || o->kind != IBMI_IR_FILE_DISK) continue;
        pf_b = (o->is_logical && o->physical_file[0] != '\0') ? o->physical_file : o->name;
        if (em_eq_ci(pf_a, pf_b)) {
            if ((f->usage & (IBMI_IR_USAGE_UPDATE | IBMI_IR_USAGE_OUTPUT | IBMI_IR_USAGE_DELETE))
                    || (o->usage & (IBMI_IR_USAGE_UPDATE | IBMI_IR_USAGE_OUTPUT | IBMI_IR_USAGE_DELETE))) {
                return 1;
            }
        }
    }
    return 0;
}

static void em_emit_ensure_disk_open(EmitCtx *ec, const IbmiIrFile *f, int depth)
{
    EmitBuf *o = ec->out;
    size_t self_idx = (size_t)(f - ec->m->files);
    const char *pf_a = (f->is_logical && f->physical_file[0] != '\0') ? f->physical_file : f->name;
    char fcname[96];
    const char *mode;
    size_t j;

    if (f->usropn || !em_file_has_pf_conflict(ec->m, self_idx)) return;
    em_c_ident(f->name, fcname, sizeof(fcname));
    mode = (f->usage & (IBMI_IR_USAGE_UPDATE | IBMI_IR_USAGE_DELETE)) ? "IBMI_STORE_UPDATE" :
           (f->usage & IBMI_IR_USAGE_OUTPUT) && !(f->usage & IBMI_IR_USAGE_INPUT) ? "IBMI_STORE_OUTPUT" :
           (f->usage & IBMI_IR_USAGE_OUTPUT) ? "IBMI_STORE_UPDATE" : "IBMI_STORE_INPUT";

    em_indent(o, depth);
    eb_printf(o, "if (!ctx->f_%s.is_open) {\n", fcname);
    for (j = 0u; j < ec->m->n_files; j++) {
        const IbmiIrFile *sib = &ec->m->files[j];
        const char *pf_b;
        char sib_c[96];
        if (j == self_idx || sib->kind != IBMI_IR_FILE_DISK) continue;
        pf_b = (sib->is_logical && sib->physical_file[0] != '\0') ? sib->physical_file : sib->name;
        if (em_eq_ci(pf_a, pf_b)) {
            em_c_ident(sib->name, sib_c, sizeof(sib_c));
            em_indent(o, depth + 1);
            eb_printf(o, "if (ctx->f_%s.is_open) (void)ibmi_rt_file_close(&ctx->f_%s);\n", sib_c, sib_c);
        }
    }
    em_indent(o, depth + 1);
    eb_append(o, "char eoerr_[256]; (void)ibmi_rt_file_open(ctx->job, ");
    if (f->lib_hint[0]) eb_append_cstr(o, f->lib_hint);
    else eb_append(o, "NULL");
    eb_append(o, ", ");
    eb_append_cstr(o, f->extfile[0] ? f->extfile : f->name);
    eb_printf(o, ", %s, &ctx->f_%s, eoerr_, sizeof(eoerr_));\n", mode, fcname);
    em_indent(o, depth);
    eb_append(o, "}\n");
}

static int em_prtf_of_letter_idx(char c)
{
    char u = (char)toupper((unsigned char)c);
    if (u >= 'A' && u <= 'G') return u - 'A';
    if (u == 'V') return 7;
    return -1;
}

static void em_emit_prtf_sync_oflind(EmitCtx *ec, const IbmiIrFile *f,
                                     const char *fcname, int depth)
{
    EmitBuf *o = ec->out;
    const char *ofl;
    size_t len;

    if (f == NULL || f->oflind[0] == '\0') return;
    ofl = f->oflind;
    len = strlen(ofl);

    /* *IN01..*IN99 or 01..99 */
    if (len == 5u && ofl[0] == '*' && toupper((unsigned char)ofl[1]) == 'I'
            && toupper((unsigned char)ofl[2]) == 'N'
            && isdigit((unsigned char)ofl[3]) && isdigit((unsigned char)ofl[4])) {
        int num = (ofl[3] - '0') * 10 + (ofl[4] - '0');
        if (num >= 1 && num <= 99) {
            em_indent(o, depth);
            eb_printf(o, "ctx->inds[%d] = ibmi_rt_prtf_overflow(&ctx->p_%s) ? '1' : '0';\n",
                      num - 1, fcname);
            return;
        }
    }
    if (len == 2u && isdigit((unsigned char)ofl[0]) && isdigit((unsigned char)ofl[1])) {
        int num = (ofl[0] - '0') * 10 + (ofl[1] - '0');
        if (num >= 1 && num <= 99) {
            em_indent(o, depth);
            eb_printf(o, "ctx->inds[%d] = ibmi_rt_prtf_overflow(&ctx->p_%s) ? '1' : '0';\n",
                      num - 1, fcname);
            return;
        }
    }

    /* *INOA..*INOG, *INOV */
    if (len == 5u && ofl[0] == '*' && toupper((unsigned char)ofl[1]) == 'I'
            && toupper((unsigned char)ofl[2]) == 'N'
            && toupper((unsigned char)ofl[3]) == 'O') {
        int oidx = em_prtf_of_letter_idx(ofl[4]);
        if (oidx >= 0) {
            em_indent(o, depth);
            eb_printf(o, "ctx->of_inds[%d] = ibmi_rt_prtf_overflow(&ctx->p_%s) ? '1' : '0';\n",
                      oidx, fcname);
            return;
        }
    }

    /* Declared RPG indicator variable (DCL-S inof IND;) */
    {
        const IbmiIrVar *v = ibmi_ir_find_var(ec->m, NULL, ofl);
        if (v != NULL) {
            if (v->indds_pos >= 1u && v->indds_pos <= 99u) {
                em_indent(o, depth);
                eb_printf(o, "ctx->inds[%u] = ibmi_rt_prtf_overflow(&ctx->p_%s) ? '1' : '0';\n",
                          (unsigned)(v->indds_pos - 1u), fcname);
            } else if (!v->is_ds_alias) {
                char vn[96];
                em_c_ident(v->name, vn, sizeof(vn));
                em_indent(o, depth);
                eb_printf(o, "ctx->g_%s = ibmi_rt_prtf_overflow(&ctx->p_%s) ? 1LL : 0LL;\n",
                          vn, fcname);
            }
            return;
        }
    }

    /* Fallback OA..OG, OV without explicit DCL-S */
    if (len == 2u && toupper((unsigned char)ofl[0]) == 'O') {
        int oidx = em_prtf_of_letter_idx(ofl[1]);
        if (oidx >= 0) {
            em_indent(o, depth);
            eb_printf(o, "ctx->of_inds[%d] = ibmi_rt_prtf_overflow(&ctx->p_%s) ? '1' : '0';\n",
                      oidx, fcname);
            return;
        }
    }
}

static int em_file_has_format(const IbmiIrFile *f, const char *fmt_name)
{
    size_t i;
    if (f == NULL || fmt_name == NULL) return 0;
    for (i = 0u; i < f->n_formats; i++) {
        if (em_eq_ci(f->formats[i].name, fmt_name)) return 1;
    }
    return 0;
}

static void em_emit_file_io_stmt(EmitCtx *ec, const IbmiIrStmt *s, int depth)
{
    EmitBuf *o = ec->out;
    int is_fmt = 0;
    const IbmiIrFile *f;
    char fcname[96], fmt_cname[96];

    if (s->u.file_io.op == IBMI_IR_IO_CLOSE && em_eq_ci(s->u.file_io.target, "*ALL")) {
        size_t fi;
        for (fi = 0u; fi < ec->m->n_files; fi++) {
            const IbmiIrFile *af = &ec->m->files[fi];
            em_c_ident(af->name, fcname, sizeof(fcname));
            em_indent(o, depth);
            if (af->kind == IBMI_IR_FILE_PRINTER) {
                eb_printf(o, "(void)ibmi_rt_prtf_close(&ctx->p_%s);\n", fcname);
            } else if (af->kind == IBMI_IR_FILE_WORKSTN) {
                eb_printf(o, "(void)ibmi_rt_dspf_close(&ctx->d_%s);\n", fcname);
            } else {
                eb_printf(o, "(void)ibmi_rt_file_close(&ctx->f_%s);\n", fcname);
            }
        }
        return;
    }
    f = ibmi_ir_find_file_by_target(ec->m, s->u.file_io.target, &is_fmt);

    if (f == NULL) {
        em_indent(o, depth);
        eb_printf(o, "/* unresolved file/format %s */\n", s->u.file_io.target);
        return;
    }
    em_c_ident(f->name, fcname, sizeof(fcname));
    em_c_ident(s->u.file_io.target, fmt_cname, sizeof(fmt_cname));

    /* PRINTER (PRTF / QSYSPRT) operations */
    if (f->kind == IBMI_IR_FILE_PRINTER) {
        em_indent(o, depth);
        eb_append(o, "{\n");
        switch (s->u.file_io.op) {
        case IBMI_IR_IO_OPEN:
            em_indent(o, depth + 1);
            eb_append(o, "char perr_[256]; (void)ibmi_rt_prtf_open(ctx->job, ");
            if (f->lib_hint[0]) eb_append_cstr(o, f->lib_hint);
            else eb_append(o, "NULL");
            eb_append(o, ", ");
            eb_append_cstr(o, f->extfile[0] ? f->extfile : f->name);
            eb_printf(o, ", %uu, &ctx->p_%s, perr_, sizeof(perr_));\n",
                      (unsigned)f->page_cols, fcname);
            break;
        case IBMI_IR_IO_CLOSE:
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_prtf_close(&ctx->p_%s);\n", fcname);
            break;
        case IBMI_IR_IO_WRITE:
            em_indent(o, depth + 1);
            eb_append(o, "char perr_[256];\n");
            if (s->u.file_io.ds_target != NULL) {
                EmByteDsRef dref;
                if (em_resolve_byte_ds(ec, s->u.file_io.ds_target, &dref) && dref.field == NULL) {
                    EmitBuf raw_b;
                    eb_init(&raw_b);
                    em_emit_ds_raw_ptr(ec, &dref, &raw_b);
                    em_indent(o, depth + 1);
                    eb_append(o, "char pline_[IBMI_SPLF_MAX_LINE + 1];\n");
                    em_indent(o, depth + 1);
                    eb_printf(o, "ibmi_rt_ds_to_str(%s, %uu, pline_, sizeof(pline_));\n",
                              raw_b.data, dref.ds->byte_size);
                    em_indent(o, depth + 1);
                    eb_printf(o, "(void)ibmi_rt_prtf_write_line(&ctx->p_%s, pline_, 0u, 1u, perr_, sizeof(perr_));\n",
                              fcname);
                    eb_free(&raw_b);
                } else if (em_is_str_or_ds(&s->u.file_io.ds_target->type)) {
                    em_indent(o, depth + 1);
                    eb_printf(o, "(void)ibmi_rt_prtf_write_line(&ctx->p_%s, ", fcname);
                    em_emit_expr(ec, s->u.file_io.ds_target, o);
                    eb_append(o, ", 0u, 1u, perr_, sizeof(perr_));\n");
                } else {
                    em_indent(o, depth + 1);
                    eb_printf(o, "(void)ibmi_rt_prtf_write_line(&ctx->p_%s, rpg_fmt_num(&ctx->sb, ",
                              fcname);
                    em_emit_expr(ec, s->u.file_io.ds_target, o);
                    eb_printf(o, ", %uu), 0u, 1u, perr_, sizeof(perr_));\n",
                              s->u.file_io.ds_target->type.scale);
                }
            } else if (is_fmt) {
                if (em_file_has_format(f, s->u.file_io.target)) {
                    em_indent(o, depth + 1);
                    eb_printf(o, "rpg_prtf_to_%s_%s(ctx);\n", fcname, fmt_cname);
                }
                em_indent(o, depth + 1);
                eb_printf(o, "(void)ibmi_rt_prtf_write_fmt(&ctx->p_%s, ", fcname);
                eb_append_cstr(o, s->u.file_io.target);
                eb_append(o, ", perr_, sizeof(perr_));\n");
            } else {
                em_indent(o, depth + 1);
                eb_printf(o, "(void)ibmi_rt_prtf_write_line(&ctx->p_%s, \"\", 0u, 1u, perr_, sizeof(perr_));\n",
                          fcname);
            }
            em_emit_prtf_sync_oflind(ec, f, fcname, depth + 1);
            break;
        default:
            break;
        }
        em_indent(o, depth + 1);
        eb_printf(o, "ctx->last_error = ctx->p_%s.error; ctx->last_status = ctx->p_%s.status;\n",
                  fcname, fcname);
        if (ec->monitor_depth > 0 && !s->u.file_io.err_ext) {
            em_indent(o, depth + 1);
            eb_printf(o, "if (ctx->last_error) { ctx->err_raised = 1; goto rpg_mon_%u; }\n", ec->monitor_id);
        }
        em_indent(o, depth);
        eb_append(o, "}\n");
        return;
    }

    /* WORKSTN (Display File) operations */
    if (f->kind == IBMI_IR_FILE_WORKSTN) {
        const char *rrn_var = em_find_sfile_rrn_var(f, s->u.file_io.target);
        char rrn_c[96];
        if (rrn_var != NULL) em_c_ident(rrn_var, rrn_c, sizeof(rrn_c));
        else rrn_c[0] = '\0';

        em_indent(o, depth);
        eb_append(o, "{\n");
        switch (s->u.file_io.op) {
        case IBMI_IR_IO_OPEN:
            em_indent(o, depth + 1);
            eb_append(o, "char derr_[256]; (void)ibmi_rt_dspf_open(ctx->job, ");
            if (f->lib_hint[0]) eb_append_cstr(o, f->lib_hint);
            else eb_append(o, "NULL");
            eb_append(o, ", ");
            eb_append_cstr(o, f->extfile[0] ? f->extfile : f->name);
            eb_printf(o, ", &ctx->d_%s, derr_, sizeof(derr_));\n", fcname);
            break;
        case IBMI_IR_IO_CLOSE:
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_dspf_close(&ctx->d_%s);\n", fcname);
            break;
        case IBMI_IR_IO_EXFMT:
            em_indent(o, depth + 1);
            eb_printf(o, "rpg_dspf_to_%s_%s(ctx);\n", fcname, fmt_cname);
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_dspf_exfmt(&ctx->d_%s, ", fcname);
            eb_append_cstr(o, s->u.file_io.target);
            eb_append(o, ", ctx->inds);\n");
            em_indent(o, depth + 1);
            eb_printf(o, "memcpy(ctx->ka_ky, ctx->d_%s.ka_ky, 24u);\n", fcname);
            em_indent(o, depth + 1);
            eb_printf(o, "ctx->last_error = ctx->d_%s.error; ctx->last_status = ctx->d_%s.status;\n",
                      fcname, fcname);
            em_indent(o, depth + 1);
            eb_printf(o, "rpg_dspf_from_%s_%s(ctx);\n", fcname, fmt_cname);
            break;
        case IBMI_IR_IO_WRITE:
            em_indent(o, depth + 1);
            eb_printf(o, "rpg_dspf_to_%s_%s(ctx);\n", fcname, fmt_cname);
            em_indent(o, depth + 1);
            if (rrn_var != NULL) {
                eb_printf(o, "(void)ibmi_rt_dspf_write_sfl(&ctx->d_%s, ", fcname);
                eb_append_cstr(o, s->u.file_io.target);
                eb_printf(o, ", (uint16_t)ctx->g_%s, ctx->inds);\n", rrn_c);
            } else {
                eb_printf(o, "(void)ibmi_rt_dspf_write(&ctx->d_%s, ", fcname);
                eb_append_cstr(o, s->u.file_io.target);
                eb_append(o, ", ctx->inds);\n");
            }
            em_indent(o, depth + 1);
            eb_printf(o, "ctx->last_error = ctx->d_%s.error; ctx->last_status = ctx->d_%s.status;\n",
                      fcname, fcname);
            break;
        case IBMI_IR_IO_UPDATE:
            em_indent(o, depth + 1);
            eb_printf(o, "rpg_dspf_to_%s_%s(ctx);\n", fcname, fmt_cname);
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_dspf_update_sfl(&ctx->d_%s, ", fcname);
            eb_append_cstr(o, s->u.file_io.target);
            if (rrn_var != NULL) eb_printf(o, ", (uint16_t)ctx->g_%s, ctx->inds);\n", rrn_c);
            else eb_append(o, ", 0u, ctx->inds);\n");
            break;
        case IBMI_IR_IO_READC:
            em_indent(o, depth + 1);
            eb_printf(o, "uint16_t rrn_ = 0u; int fnd_ = 0;\n");
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_dspf_readc(&ctx->d_%s, ", fcname);
            eb_append_cstr(o, s->u.file_io.target);
            eb_append(o, ", &rrn_, &fnd_);\n");
            em_indent(o, depth + 1);
            eb_printf(o, "ctx->last_found = fnd_; ctx->last_eof = !fnd_; ctx->d_%s.found = fnd_; ctx->d_%s.eof = !fnd_;\n",
                      fcname, fcname);
            em_indent(o, depth + 1);
            eb_append(o, "if (fnd_) {\n");
            if (rrn_var != NULL) {
                em_indent(o, depth + 2);
                eb_printf(o, "ctx->g_%s = (int64_t)rrn_;\n", rrn_c);
            }
            em_indent(o, depth + 2);
            eb_printf(o, "rpg_dspf_from_%s_%s(ctx);\n", fcname, fmt_cname);
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
            break;
        case IBMI_IR_IO_CHAIN:
            em_indent(o, depth + 1);
            eb_append(o, "int fnd_ = 0; uint16_t rrn_ = (uint16_t)(");
            em_emit_expr(ec, s->u.file_io.key, o);
            eb_append(o, ");\n");
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_dspf_chain_sfl(&ctx->d_%s, ", fcname);
            eb_append_cstr(o, s->u.file_io.target);
            eb_append(o, ", rrn_, &fnd_);\n");
            em_indent(o, depth + 1);
            eb_printf(o, "ctx->last_found = fnd_; ctx->last_eof = !fnd_; ctx->d_%s.found = fnd_; ctx->d_%s.eof = !fnd_;\n",
                      fcname, fcname);
            em_indent(o, depth + 1);
            eb_append(o, "if (fnd_) {\n");
            if (rrn_var != NULL) {
                em_indent(o, depth + 2);
                eb_printf(o, "ctx->g_%s = (int64_t)rrn_;\n", rrn_c);
            }
            em_indent(o, depth + 2);
            eb_printf(o, "rpg_dspf_from_%s_%s(ctx);\n", fcname, fmt_cname);
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
            break;
        default:
            break;
        }
        em_indent(o, depth);
        eb_append(o, "}\n");
        return;
    }

    /* DISK (PF/LF) Record I/O operations */
    em_indent(o, depth);
    eb_append(o, "{\n");
    if (s->u.file_io.op != IBMI_IR_IO_OPEN && s->u.file_io.op != IBMI_IR_IO_CLOSE) {
        em_emit_ensure_disk_open(ec, f, depth + 1);
    }
    switch (s->u.file_io.op) {
    case IBMI_IR_IO_OPEN: {
        const char *mode = (f->usage & (IBMI_IR_USAGE_UPDATE | IBMI_IR_USAGE_DELETE)) ? "IBMI_STORE_UPDATE" :
                           (f->usage & IBMI_IR_USAGE_OUTPUT) && !(f->usage & IBMI_IR_USAGE_INPUT) ? "IBMI_STORE_OUTPUT" :
                           (f->usage & IBMI_IR_USAGE_OUTPUT) ? "IBMI_STORE_UPDATE" : "IBMI_STORE_INPUT";
        em_indent(o, depth + 1);
        eb_append(o, "char ferr_[256]; (void)ibmi_rt_file_open(ctx->job, ");
        if (f->lib_hint[0]) eb_append_cstr(o, f->lib_hint);
        else eb_append(o, "NULL");
        eb_append(o, ", ");
        eb_append_cstr(o, f->extfile[0] ? f->extfile : f->name);
        eb_printf(o, ", %s, &ctx->f_%s, ferr_, sizeof(ferr_));\n", mode, fcname);
        break;
    }
    case IBMI_IR_IO_CLOSE:
        em_indent(o, depth + 1);
        eb_printf(o, "(void)ibmi_rt_file_close(&ctx->f_%s);\n", fcname);
        break;
    case IBMI_IR_IO_SETLL:
        if (s->u.file_io.key != NULL && s->u.file_io.key->kind == IBMI_IR_EXPR_FIG_CONST
                && (s->u.file_io.key->u.fig.kind == IBMI_IR_FIG_START
                    || s->u.file_io.key->u.fig.kind == IBMI_IR_FIG_LOVAL)) {
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_setll_start(&ctx->f_%s);\n", fcname);
        } else {
            em_indent(o, depth + 1);
            eb_append(o, "IbmiRpgKeyBuf key_;\n");
            em_emit_key_build(ec, fcname, s->u.file_io.key, depth + 1);
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_setll(&ctx->f_%s, &key_);\n", fcname);
        }
        break;
    case IBMI_IR_IO_SETGT:
        if (s->u.file_io.key != NULL && s->u.file_io.key->kind == IBMI_IR_EXPR_FIG_CONST
                && (s->u.file_io.key->u.fig.kind == IBMI_IR_FIG_END
                    || s->u.file_io.key->u.fig.kind == IBMI_IR_FIG_HIVAL)) {
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_setgt_end(&ctx->f_%s);\n", fcname);
        } else {
            em_indent(o, depth + 1);
            eb_append(o, "IbmiRpgKeyBuf key_;\n");
            em_emit_key_build(ec, fcname, s->u.file_io.key, depth + 1);
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_setgt(&ctx->f_%s, &key_);\n", fcname);
        }
        break;
    case IBMI_IR_IO_CHAIN: {
        EmByteDsRef dref;
        int has_ds = (s->u.file_io.ds_target != NULL
                      && em_resolve_byte_ds(ec, s->u.file_io.ds_target, &dref)
                      && dref.field == NULL);
        if (!f->keyed) {
            if (s->u.file_io.no_lock) {
                em_indent(o, depth + 1);
                eb_printf(o, "ibmi_rt_file_set_no_lock(&ctx->f_%s, 1);\n", fcname);
            }
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_chain_rrn(&ctx->f_%s, (uint64_t)(", fcname);
            em_emit_expr(ec, s->u.file_io.key, o);
            eb_append(o, "));\n");
        } else {
            em_indent(o, depth + 1);
            eb_append(o, "IbmiRpgKeyBuf key_;\n");
            em_emit_key_build(ec, fcname, s->u.file_io.key, depth + 1);
            if (s->u.file_io.no_lock) {
                em_indent(o, depth + 1);
                eb_printf(o, "ibmi_rt_file_set_no_lock(&ctx->f_%s, 1);\n", fcname);
            }
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_chain(&ctx->f_%s, &key_);\n", fcname);
        }
        em_indent(o, depth + 1);
        if (has_ds) {
            EmitBuf raw_b;
            eb_init(&raw_b);
            em_emit_ds_raw_ptr(ec, &dref, &raw_b);
            eb_printf(o, "if (ctx->f_%s.found) { ibmi_rt_file_copy_rec_to_ds(&ctx->f_%s, %s, %uu); }\n",
                      fcname, fcname, raw_b.data, dref.ds->byte_size);
            eb_free(&raw_b);
        } else {
            eb_printf(o, "if (ctx->f_%s.found) { rpg_sync_from_%s(ctx); }\n", fcname, fcname);
        }
        break;
    }
    case IBMI_IR_IO_READ: {
        EmByteDsRef dref;
        int has_ds = (s->u.file_io.ds_target != NULL
                      && em_resolve_byte_ds(ec, s->u.file_io.ds_target, &dref)
                      && dref.field == NULL);
        if (s->u.file_io.no_lock) {
            em_indent(o, depth + 1);
            eb_printf(o, "ibmi_rt_file_set_no_lock(&ctx->f_%s, 1);\n", fcname);
        }
        em_indent(o, depth + 1);
        eb_printf(o, "(void)ibmi_rt_file_read(&ctx->f_%s);\n", fcname);
        em_indent(o, depth + 1);
        if (has_ds) {
            EmitBuf raw_b;
            eb_init(&raw_b);
            em_emit_ds_raw_ptr(ec, &dref, &raw_b);
            eb_printf(o, "if (!ctx->f_%s.eof) { ibmi_rt_file_copy_rec_to_ds(&ctx->f_%s, %s, %uu); }\n",
                      fcname, fcname, raw_b.data, dref.ds->byte_size);
            eb_free(&raw_b);
        } else {
            eb_printf(o, "if (!ctx->f_%s.eof) { rpg_sync_from_%s(ctx); }\n", fcname, fcname);
        }
        break;
    }
    case IBMI_IR_IO_READP: {
        EmByteDsRef dref;
        int has_ds = (s->u.file_io.ds_target != NULL
                      && em_resolve_byte_ds(ec, s->u.file_io.ds_target, &dref)
                      && dref.field == NULL);
        if (s->u.file_io.no_lock) {
            em_indent(o, depth + 1);
            eb_printf(o, "ibmi_rt_file_set_no_lock(&ctx->f_%s, 1);\n", fcname);
        }
        em_indent(o, depth + 1);
        eb_printf(o, "(void)ibmi_rt_file_readp(&ctx->f_%s);\n", fcname);
        em_indent(o, depth + 1);
        if (has_ds) {
            EmitBuf raw_b;
            eb_init(&raw_b);
            em_emit_ds_raw_ptr(ec, &dref, &raw_b);
            eb_printf(o, "if (!ctx->f_%s.eof) { ibmi_rt_file_copy_rec_to_ds(&ctx->f_%s, %s, %uu); }\n",
                      fcname, fcname, raw_b.data, dref.ds->byte_size);
            eb_free(&raw_b);
        } else {
            eb_printf(o, "if (!ctx->f_%s.eof) { rpg_sync_from_%s(ctx); }\n", fcname, fcname);
        }
        break;
    }
    case IBMI_IR_IO_READE:
    case IBMI_IR_IO_READPE: {
        EmByteDsRef dref;
        int has_ds = (s->u.file_io.ds_target != NULL
                      && em_resolve_byte_ds(ec, s->u.file_io.ds_target, &dref)
                      && dref.field == NULL);
        em_indent(o, depth + 1);
        eb_append(o, "IbmiRpgKeyBuf key_;\n");
        em_emit_key_build(ec, fcname, s->u.file_io.key, depth + 1);
        if (s->u.file_io.no_lock) {
            em_indent(o, depth + 1);
            eb_printf(o, "ibmi_rt_file_set_no_lock(&ctx->f_%s, 1);\n", fcname);
        }
        em_indent(o, depth + 1);
        eb_printf(o, "(void)ibmi_rt_file_%s(&ctx->f_%s, &key_);\n",
                  s->u.file_io.op == IBMI_IR_IO_READE ? "reade" : "readpe", fcname);
        em_indent(o, depth + 1);
        if (has_ds) {
            EmitBuf raw_b;
            eb_init(&raw_b);
            em_emit_ds_raw_ptr(ec, &dref, &raw_b);
            eb_printf(o, "if (!ctx->f_%s.eof) { ibmi_rt_file_copy_rec_to_ds(&ctx->f_%s, %s, %uu); }\n",
                      fcname, fcname, raw_b.data, dref.ds->byte_size);
            eb_free(&raw_b);
        } else {
            eb_printf(o, "if (!ctx->f_%s.eof) { rpg_sync_from_%s(ctx); }\n", fcname, fcname);
        }
        break;
    }
    case IBMI_IR_IO_WRITE: {
        EmByteDsRef dref;
        int has_ds = (s->u.file_io.ds_target != NULL
                      && em_resolve_byte_ds(ec, s->u.file_io.ds_target, &dref)
                      && dref.field == NULL);
        em_indent(o, depth + 1);
        if (has_ds) {
            EmitBuf raw_b;
            eb_init(&raw_b);
            em_emit_ds_raw_ptr(ec, &dref, &raw_b);
            eb_printf(o, "ibmi_rt_file_copy_ds_to_rec(&ctx->f_%s, %s, %uu);\n",
                      fcname, raw_b.data, dref.ds->byte_size);
            eb_free(&raw_b);
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_write(&ctx->f_%s);\n", fcname);
        } else {
            eb_printf(o, "if (rpg_sync_to_%s(ctx) == 0) { (void)ibmi_rt_file_write(&ctx->f_%s); }\n",
                      fcname, fcname);
        }
        break;
    }
    case IBMI_IR_IO_UPDATE: {
        EmByteDsRef dref;
        int has_ds = (s->u.file_io.ds_target != NULL
                      && em_resolve_byte_ds(ec, s->u.file_io.ds_target, &dref)
                      && dref.field == NULL);
        em_indent(o, depth + 1);
        if (has_ds) {
            EmitBuf raw_b;
            eb_init(&raw_b);
            em_emit_ds_raw_ptr(ec, &dref, &raw_b);
            eb_printf(o, "ibmi_rt_file_copy_ds_to_rec(&ctx->f_%s, %s, %uu);\n",
                      fcname, raw_b.data, dref.ds->byte_size);
            eb_free(&raw_b);
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_update(&ctx->f_%s);\n", fcname);
        } else {
            eb_printf(o, "if (rpg_sync_to_%s(ctx) == 0) { (void)ibmi_rt_file_update(&ctx->f_%s); }\n",
                      fcname, fcname);
        }
        break;
    }
    case IBMI_IR_IO_DELETE:
        if (s->u.file_io.key != NULL) {
            em_indent(o, depth + 1);
            eb_append(o, "IbmiRpgKeyBuf key_;\n");
            em_emit_key_build(ec, fcname, s->u.file_io.key, depth + 1);
            em_indent(o, depth + 1);
            eb_printf(o, "if (ibmi_rt_file_chain(&ctx->f_%s, &key_) == 0 && ctx->f_%s.found) { "
                         "(void)ibmi_rt_file_delete(&ctx->f_%s); }\n",
                      fcname, fcname, fcname);
        } else {
            em_indent(o, depth + 1);
            eb_printf(o, "(void)ibmi_rt_file_delete(&ctx->f_%s);\n", fcname);
        }
        break;
    case IBMI_IR_IO_UNLOCK:
        em_indent(o, depth + 1);
        eb_printf(o, "(void)ibmi_rt_file_unlock(&ctx->f_%s);\n", fcname);
        break;
    default:
        break;
    }

    em_indent(o, depth + 1);
    eb_printf(o, "ctx->last_found = ctx->f_%s.found; ctx->last_eof = ctx->f_%s.eof; "
                 "ctx->last_equal = ctx->f_%s.equal; ctx->last_error = ctx->f_%s.error; "
                 "ctx->last_status = ctx->f_%s.status;\n",
              fcname, fcname, fcname, fcname, fcname);
    em_indent(o, depth);
    eb_append(o, "}\n");
    if (ec->monitor_depth > 0 && !s->u.file_io.err_ext) {
        em_indent(o, depth);
        eb_printf(o, "if (ctx->last_error) { ctx->err_raised = 1; goto rpg_mon_%u; }\n", ec->monitor_id);
    }
}

static void em_emit_extpgm_call(EmitCtx *ec, const IbmiIrStmt *s,
                                const IbmiIrProto *pr, int depth)
{
    EmitBuf *o = ec->out;
    size_t na = s->u.call.n_args;
    size_t i;
    const char *ext_lib = (pr != NULL && pr->ext_lib[0] != '\0') ? pr->ext_lib : NULL;
    const char *ext_name = (pr != NULL && pr->ext_name[0] != '\0') ? pr->ext_name : s->u.call.callee;

    if (em_eq_ci(ext_name, "QCMDEXC")
            && (ext_lib == NULL || ext_lib[0] == '\0'
                || em_eq_ci(ext_lib, "*LIBL") || em_eq_ci(ext_lib, "QSYS"))) {
        em_indent(o, depth);
        eb_append(o, "{\n");
        em_indent(o, depth + 1);
        eb_append(o, "char cerr_[256];\n");
        if (na >= 1u) {
            em_indent(o, depth + 1);
            eb_append(o, "const char *qcmd_ = ");
            if (em_is_str_or_ds(&s->u.call.args[0]->type)) {
                em_emit_expr(ec, s->u.call.args[0], o);
            } else {
                eb_append(o, "rpg_fmt_num(&ctx->sb, ");
                em_emit_expr(ec, s->u.call.args[0], o);
                eb_printf(o, ", %uu)", s->u.call.args[0]->type.scale);
            }
            eb_append(o, ";\n");
            if (na >= 2u) {
                em_indent(o, depth + 1);
                eb_append(o, "int64_t qlen_ = ");
                em_emit_rescaled(ec, s->u.call.args[1], 0u, 0, o);
                eb_append(o, ";\n");
                em_indent(o, depth + 1);
                eb_append(o, "if (qlen_ < 0 || ibmi_rt_qcmdexc(ctx->job, qcmd_, (size_t)qlen_, cerr_, sizeof(cerr_)) != 0) {\n");
            } else {
                em_indent(o, depth + 1);
                eb_append(o, "if (ibmi_rt_qcmdexc(ctx->job, qcmd_, 0u, cerr_, sizeof(cerr_)) != 0) {\n");
            }
        } else {
            em_indent(o, depth + 1);
            eb_append(o, "if (ibmi_rt_qcmdexc(ctx->job, \"\", 0u, cerr_, sizeof(cerr_)) != 0) {\n");
        }
        em_indent(o, depth + 2);
        eb_append(o, "ctx->last_error = 1; ctx->last_status = 202;");
        if (!s->u.call.err_ext) eb_append(o, " ctx->err_raised = 1;");
        eb_append(o, "\n");
        em_indent(o, depth + 1);
        eb_append(o, "} else {\n");
        em_indent(o, depth + 2);
        eb_append(o, "ctx->last_error = 0; ctx->last_status = 0;\n");
        em_indent(o, depth + 1);
        eb_append(o, "}\n");
        em_emit_err_check(ec, o, depth + 1, s->u.call.err_ext);
        em_indent(o, depth);
        eb_append(o, "}\n");
        return;
    }

    em_indent(o, depth);
    eb_append(o, "{\n");
    if (na > 0u) {
        em_indent(o, depth + 1);
        eb_printf(o, "IbmiCallArg cargs_[%zu];\n", na);
        for (i = 0u; i < na; i++) {
            const IbmiIrExpr *arg = s->u.call.args[i];
            const IbmiIrType *pt = (pr != NULL && i < pr->n_params) ? &pr->params[i].type : &arg->type;
            int is_const = (pr != NULL && i < pr->n_params) ? (pr->params[i].is_const || pr->params[i].is_value) : 0;

            EmByteDsRef dref;
            em_indent(o, depth + 1);
            if (arg->kind == IBMI_IR_EXPR_VAR && arg->u.var.index == NULL && arg->u.var.field[0] == '\0') {
                const IbmiIrVar *av = ibmi_ir_find_var(ec->m, ec->proc, arg->u.var.name);
                if (av != NULL && av->dim > 0u && !av->is_ds_alias) {
                    int is_s = 0, is_ic = 0;
                    EmitBuf alv;
                    eb_init(&alv);
                    em_emit_lvalue(ec, arg, &alv, &is_s, &is_ic, NULL);
                    if (av->type.kind == IBMI_IR_TY_DS) {
                        eb_printf(o, "cargs_[%zu].ptr = (void *)(%s); cargs_[%zu].size = sizeof(%s);\n",
                                  i, alv.data, i, alv.data);
                    } else if (av->type.kind == IBMI_IR_TY_PACKED) {
                        int plen = ibmi_dec_packed_length(av->type.digits);
                        if (plen < 1) plen = 4;
                        eb_printf(o, "uint8_t ca_%zu[%u]; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { "
                                     "(void)ibmi_rt_packed_encode128(%s[ai_], %uu, ca_%zu + ai_ * %du, %du); } "
                                     "cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = %uu;\n",
                                  i, av->dim * (unsigned)plen, av->dim,
                                  alv.data, av->type.digits, i, plen, plen,
                                  i, i, i, av->dim * (unsigned)plen);
                    } else if (av->type.kind == IBMI_IR_TY_ZONED) {
                        unsigned zlen = av->type.digits > 0u ? av->type.digits : 5u;
                        eb_printf(o, "uint8_t ca_%zu[%u]; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { "
                                     "(void)ibmi_rt_zoned_encode128(%s[ai_], %uu, ca_%zu + ai_ * %uu); } "
                                     "cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = %uu;\n",
                                  i, av->dim * zlen, av->dim,
                                  alv.data, zlen, i, zlen,
                                  i, i, i, av->dim * zlen);
                    } else if (av->type.kind == IBMI_IR_TY_INT) {
                        if (av->type.digits <= 5u) {
                            eb_printf(o, "int16_t ca_%zu[%u]; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { ca_%zu[ai_] = (int16_t)%s[ai_]; } "
                                         "cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = sizeof(ca_%zu);\n",
                                      i, av->dim, av->dim, i, alv.data, i, i, i, i);
                        } else if (av->type.digits <= 10u) {
                            eb_printf(o, "int32_t ca_%zu[%u]; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { ca_%zu[ai_] = (int32_t)%s[ai_]; } "
                                         "cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = sizeof(ca_%zu);\n",
                                      i, av->dim, av->dim, i, alv.data, i, i, i, i);
                        } else {
                            eb_printf(o, "int64_t ca_%zu[%u]; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { ca_%zu[ai_] = (int64_t)%s[ai_]; } "
                                         "cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = sizeof(ca_%zu);\n",
                                      i, av->dim, av->dim, i, alv.data, i, i, i, i);
                        }
                    } else if (av->type.kind == IBMI_IR_TY_IND) {
                        eb_printf(o, "char ca_%zu[%u]; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { ca_%zu[ai_] = %s[ai_] ? '1' : '0'; } "
                                     "cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = %uu;\n",
                                  i, av->dim, av->dim, i, alv.data, i, i, i, av->dim);
                    } else {
                        unsigned clen = av->type.length > 0u ? av->type.length : 1u;
                        unsigned ccap = clen + 1u;
                        const IbmiIrVar *lav = em_find_local_var(ec->proc, arg->u.var.name);
                        int is_pstr = (lav != NULL && lav->is_param);
                        eb_printf(o, "char ca_%zu[%u]; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { "
                                     "rpg_copy_pad(ca_%zu + ai_ * %uu, %uu, ",
                                  i, av->dim * clen, av->dim, i, clen, clen);
                        if (is_pstr) eb_printf(o, "(%s + ai_ * %uu)", alv.data, ccap);
                        else eb_printf(o, "%s[ai_]", alv.data);
                        eb_printf(o, "); } cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = %uu;\n",
                                  i, i, i, av->dim * clen);
                    }
                    eb_free(&alv);
                    em_indent(o, depth + 1);
                    eb_printf(o, "cargs_[%zu].flags = %s;\n", i, is_const ? "IBMI_ARG_IN" : "IBMI_ARG_INOUT");
                    continue;
                }
            }
            if (em_resolve_byte_ds(ec, arg, &dref) && dref.field == NULL) {
                EmitBuf raw_b;
                eb_init(&raw_b);
                em_emit_ds_raw_ptr(ec, &dref, &raw_b);
                eb_printf(o, "cargs_[%zu].ptr = %s; cargs_[%zu].size = %uu;\n",
                          i, raw_b.data, i, dref.ds->byte_size);
                eb_free(&raw_b);
            } else if (pt->kind == IBMI_IR_TY_INT) {
                if (pt->digits <= 10u) {
                    eb_printf(o, "int32_t ca_%zu = (int32_t)(", i);
                    if (em_is_str_or_ds(&arg->type)) { eb_append(o, "rpg_parse_dec("); em_emit_expr(ec, arg, o); eb_append(o, ", 0u)"); }
                    else em_emit_rescaled(ec, arg, 0u, 0, o);
                    eb_printf(o, "); cargs_[%zu].ptr = &ca_%zu; cargs_[%zu].size = 4u;\n", i, i, i);
                } else {
                    eb_printf(o, "int64_t ca_%zu = (int64_t)(", i);
                    if (em_is_str_or_ds(&arg->type)) { eb_append(o, "rpg_parse_dec("); em_emit_expr(ec, arg, o); eb_append(o, ", 0u)"); }
                    else em_emit_rescaled(ec, arg, 0u, 0, o);
                    eb_printf(o, "); cargs_[%zu].ptr = &ca_%zu; cargs_[%zu].size = 8u;\n", i, i, i);
                }
            } else if (pt->kind == IBMI_IR_TY_PACKED) {
                int plen = ibmi_dec_packed_length(pt->digits);
                if (plen < 1) plen = 4;
                eb_printf(o, "uint8_t ca_%zu[%d]; (void)ibmi_rt_packed_encode128(", i, plen);
                if (em_is_str_or_ds(&arg->type)) { eb_append(o, "rpg_parse_dec("); em_emit_expr(ec, arg, o); eb_printf(o, ", %uu)", pt->scale); }
                else em_emit_rescaled(ec, arg, pt->scale, 0, o);
                eb_printf(o, ", %uu, ca_%zu, %du); cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = %du;\n",
                          pt->digits, i, plen, i, i, i, plen);
            } else if (pt->kind == IBMI_IR_TY_ZONED) {
                unsigned zlen = pt->digits > 0u ? pt->digits : 5u;
                eb_printf(o, "uint8_t ca_%zu[%u]; (void)ibmi_rt_zoned_encode128(", i, zlen);
                if (em_is_str_or_ds(&arg->type)) { eb_append(o, "rpg_parse_dec("); em_emit_expr(ec, arg, o); eb_printf(o, ", %uu)", pt->scale); }
                else em_emit_rescaled(ec, arg, pt->scale, 0, o);
                eb_printf(o, ", %uu, ca_%zu); cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = %uu;\n",
                          zlen, i, i, i, i, zlen);
            } else if (pt->kind == IBMI_IR_TY_IND) {
                eb_printf(o, "char ca_%zu[1]; ca_%zu[0] = (", i, i);
                em_emit_expr(ec, arg, o);
                eb_printf(o, ") ? '1' : '0'; cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = 1u;\n",
                          i, i, i);
            } else {
                unsigned clen = pt->length > 0u ? pt->length : 64u;
                eb_printf(o, "char ca_%zu[%u]; memset(ca_%zu, ' ', %uu); ", i, clen + 1u, i, clen);
                eb_printf(o, "rpg_copy_pad(ca_%zu, %uu, ", i, clen);
                em_emit_expr(ec, arg, o);
                eb_printf(o, "); ca_%zu[%u] = '\\0'; cargs_[%zu].ptr = ca_%zu; cargs_[%zu].size = %uu;\n",
                          i, clen, i, i, i, clen);
            }
            em_indent(o, depth + 1);
            eb_printf(o, "cargs_[%zu].flags = %s;\n", i, is_const ? "IBMI_ARG_IN" : "IBMI_ARG_INOUT");
        }
    }

    em_indent(o, depth + 1);
    eb_append(o, "char cerr_[256];\n");
    if (s->u.call.pgm_expr != NULL) {
        em_indent(o, depth + 1);
        eb_append(o, "const char *dpgm_raw_ = ");
        em_emit_expr(ec, s->u.call.pgm_expr, o);
        eb_append(o, ";\n");
        em_indent(o, depth + 1);
        eb_append(o, "char dpgm_buf_[64]; const char *dpgm_lib_ = NULL; const char *dpgm_name_ = dpgm_buf_;\n");
        em_indent(o, depth + 1);
        eb_append(o, "{ const char *sp_ = dpgm_raw_ ? dpgm_raw_ : \"\"; size_t dl_ = 0u;\n");
        em_indent(o, depth + 2);
        eb_append(o, "while (*sp_ == ' ' || *sp_ == '\\t') sp_++;\n");
        em_indent(o, depth + 2);
        eb_append(o, "while (sp_[dl_] != '\\0' && dl_ + 1u < sizeof(dpgm_buf_)) { dpgm_buf_[dl_] = sp_[dl_]; dl_++; }\n");
        em_indent(o, depth + 2);
        eb_append(o, "while (dl_ > 0u && (dpgm_buf_[dl_ - 1u] == ' ' || dpgm_buf_[dl_ - 1u] == '\\t')) dl_--;\n");
        em_indent(o, depth + 2);
        eb_append(o, "dpgm_buf_[dl_] = '\\0';\n");
        em_indent(o, depth + 2);
        eb_append(o, "for (size_t di_ = 0u; di_ < dl_; di_++) { if (dpgm_buf_[di_] == '/') { dpgm_buf_[di_] = '\\0'; dpgm_lib_ = dpgm_buf_; dpgm_name_ = dpgm_buf_ + di_ + 1u; break; } }\n");
        em_indent(o, depth + 1);
        eb_append(o, "}\n");
        em_indent(o, depth + 1);
        eb_printf(o, "if (ibmi_rt_call_pgm(ctx->job, dpgm_lib_, dpgm_name_, %s, %zuu, cerr_, sizeof(cerr_)) != 0) {\n",
                  na > 0u ? "cargs_" : "NULL", na);
    } else {
        const char *slash = (ext_lib == NULL && ext_name != NULL) ? strchr(ext_name, '/') : NULL;
        em_indent(o, depth + 1);
        eb_append(o, "if (ibmi_rt_call_pgm(ctx->job, ");
        if (ext_lib != NULL) {
            eb_append_cstr(o, ext_lib);
            eb_append(o, ", ");
            eb_append_cstr(o, ext_name);
        } else if (slash != NULL && slash != ext_name && slash[1] != '\0') {
            char qlib[64];
            size_t ll = (size_t)(slash - ext_name);
            if (ll >= sizeof(qlib)) ll = sizeof(qlib) - 1u;
            memcpy(qlib, ext_name, ll);
            qlib[ll] = '\0';
            eb_append_cstr(o, qlib);
            eb_append(o, ", ");
            eb_append_cstr(o, slash + 1);
        } else {
            eb_append(o, "NULL, ");
            eb_append_cstr(o, ext_name);
        }
        eb_printf(o, ", %s, %zuu, cerr_, sizeof(cerr_)) != 0) {\n",
                  na > 0u ? "cargs_" : "NULL", na);
    }
    em_indent(o, depth + 2);
    eb_append(o, "ctx->last_error = 1; ctx->last_status = 202;");
    if (!s->u.call.err_ext) eb_append(o, " ctx->err_raised = 1;");
    eb_append(o, "\n");
    em_indent(o, depth + 1);
    eb_append(o, "} else {\n");
    em_indent(o, depth + 2);
    eb_append(o, "ctx->last_error = 0; ctx->last_status = 0;\n");

    /* Copy back non-const OUT params */
    for (i = 0u; i < na; i++) {
        const IbmiIrExpr *arg = s->u.call.args[i];
        const IbmiIrType *pt = (pr != NULL && i < pr->n_params) ? &pr->params[i].type : &arg->type;
        int is_const = (pr != NULL && i < pr->n_params) ? (pr->params[i].is_const || pr->params[i].is_value) : 0;
        if (is_const || (arg->kind != IBMI_IR_EXPR_VAR && arg->kind != IBMI_IR_EXPR_IND)) continue;
        if (arg->kind == IBMI_IR_EXPR_VAR && arg->u.var.index == NULL && arg->u.var.field[0] == '\0') {
            const IbmiIrVar *av = ibmi_ir_find_var(ec->m, ec->proc, arg->u.var.name);
            if (av != NULL && av->dim > 0u && !av->is_ds_alias) {
                if (av->type.kind != IBMI_IR_TY_DS) {
                    int is_s = 0, is_ic = 0;
                    EmitBuf alv;
                    eb_init(&alv);
                    em_emit_lvalue(ec, arg, &alv, &is_s, &is_ic, NULL);
                    em_indent(o, depth + 2);
                    if (av->type.kind == IBMI_IR_TY_PACKED) {
                        int plen = ibmi_dec_packed_length(av->type.digits);
                        if (plen < 1) plen = 4;
                        eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) { "
                                     "(void)ibmi_rt_packed_decode128(ca_%zu + ai_ * %du, %du, %uu, &%s[ai_]); }\n",
                                  av->dim, i, plen, plen, av->type.digits, alv.data);
                    } else if (av->type.kind == IBMI_IR_TY_ZONED) {
                        unsigned zlen = av->type.digits > 0u ? av->type.digits : 5u;
                        eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) { "
                                     "(void)ibmi_rt_zoned_decode128(ca_%zu + ai_ * %uu, %uu, &%s[ai_]); }\n",
                                  av->dim, i, zlen, zlen, alv.data);
                    } else if (av->type.kind == IBMI_IR_TY_INT) {
                        eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) { %s[ai_] = (ibmi_i128_t)ca_%zu[ai_]; }\n",
                                  av->dim, alv.data, i);
                    } else if (av->type.kind == IBMI_IR_TY_IND) {
                        eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) { %s[ai_] = (ca_%zu[ai_] == '1' || ca_%zu[ai_] == 1) ? 1LL : 0LL; }\n",
                                  av->dim, alv.data, i, i);
                    } else {
                        unsigned clen = av->type.length > 0u ? av->type.length : 1u;
                        unsigned ccap = clen + 1u;
                        const IbmiIrVar *lav = em_find_local_var(ec->proc, arg->u.var.name);
                        int is_pstr = (lav != NULL && lav->is_param);
                        eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) { char tb_[%u]; "
                                     "memcpy(tb_, ca_%zu + ai_ * %uu, %uu); tb_[%u] = '\\0'; ",
                                  av->dim, ccap, i, clen, clen, clen);
                        if (is_pstr) eb_printf(o, "rpg_str_assign(%s + ai_ * %uu, %uu, tb_); }\n", alv.data, ccap, ccap);
                        else eb_printf(o, "rpg_str_assign(%s[ai_], %uu, tb_); }\n", alv.data, ccap);
                    }
                    eb_free(&alv);
                }
                continue;
            }
        }
        {
            EmByteDsRef dref;
            if (em_resolve_byte_ds(ec, arg, &dref)) {
                if (dref.field != NULL) {
                    EmitBuf raw_b, off_b;
                    char vbuf[96];
                    eb_init(&raw_b);
                    eb_init(&off_b);
                    em_emit_ds_raw_ptr(ec, &dref, &raw_b);
                    em_emit_ds_field_off(ec, &dref, &off_b);
                    em_indent(o, depth + 2);
                    if (ibmi_ir_type_is_string(&dref.field->type)) {
                        unsigned clen = pt->length > 0u ? pt->length : 64u;
                        eb_printf(o, "{ ca_%zu[%u] = '\\0'; ", i, clen);
                        snprintf(vbuf, sizeof(vbuf), "ca_%zu", i);
                        em_emit_byte_ds_set_val(raw_b.data, dref.ds->byte_size, off_b.data,
                                                dref.field, vbuf, o);
                        em_indent(o, depth + 2);
                        eb_append(o, "}\n");
                    } else if (pt->kind == IBMI_IR_TY_PACKED) {
                        int plen = ibmi_dec_packed_length(pt->digits);
                        if (plen < 1) plen = 4;
                        eb_printf(o, "{ ibmi_i128_t dv_ = 0; (void)ibmi_rt_packed_decode128(ca_%zu, %du, %uu, &dv_); ",
                                  i, plen, pt->digits);
                        snprintf(vbuf, sizeof(vbuf), "rpg_rescale(dv_, %uu, %uu, 0)",
                                 pt->scale, dref.field->type.scale);
                        em_emit_byte_ds_set_val(raw_b.data, dref.ds->byte_size, off_b.data,
                                                dref.field, vbuf, o);
                        em_indent(o, depth + 2);
                        eb_append(o, "}\n");
                    } else if (pt->kind == IBMI_IR_TY_ZONED) {
                        unsigned zlen = pt->digits > 0u ? pt->digits : 5u;
                        eb_printf(o, "{ ibmi_i128_t dv_ = 0; (void)ibmi_rt_zoned_decode128(ca_%zu, %uu, &dv_); ",
                                  i, zlen);
                        snprintf(vbuf, sizeof(vbuf), "rpg_rescale(dv_, %uu, %uu, 0)",
                                 pt->scale, dref.field->type.scale);
                        em_emit_byte_ds_set_val(raw_b.data, dref.ds->byte_size, off_b.data,
                                                dref.field, vbuf, o);
                        em_indent(o, depth + 2);
                        eb_append(o, "}\n");
                    } else if (pt->kind == IBMI_IR_TY_IND) {
                        snprintf(vbuf, sizeof(vbuf), "(ca_%zu[0] == '1' || ca_%zu[0] == 1) ? 1LL : 0LL", i, i);
                        em_emit_byte_ds_set_val(raw_b.data, dref.ds->byte_size, off_b.data,
                                                dref.field, vbuf, o);
                    } else {
                        snprintf(vbuf, sizeof(vbuf), "(ibmi_i128_t)ca_%zu", i);
                        em_emit_byte_ds_set_val(raw_b.data, dref.ds->byte_size, off_b.data,
                                                dref.field, vbuf, o);
                    }
                    eb_free(&off_b);
                    eb_free(&raw_b);
                }
                continue;
            }
            {
                int is_s = 0, is_ic = 0;
                EmitBuf lv;
                eb_init(&lv);
                em_emit_lvalue(ec, arg, &lv, &is_s, &is_ic, NULL);
                em_indent(o, depth + 2);
                if (is_s) {
                    unsigned clen = pt->length > 0u ? pt->length : 64u;
                    eb_printf(o, "ca_%zu[%u] = '\\0'; rpg_str_assign(%s, sizeof(%s), ca_%zu);\n",
                              i, clen, lv.data, lv.data, i);
                } else if (pt->kind == IBMI_IR_TY_PACKED) {
                    int plen = ibmi_dec_packed_length(pt->digits);
                    if (plen < 1) plen = 4;
                    eb_printf(o, "{ ibmi_i128_t dv_ = 0; (void)ibmi_rt_packed_decode128(ca_%zu, %du, %uu, &dv_); %s = rpg_rescale(dv_, %uu, %uu, 0); }\n",
                              i, plen, pt->digits, lv.data, pt->scale, arg->type.scale);
                } else if (pt->kind == IBMI_IR_TY_ZONED) {
                    unsigned zlen = pt->digits > 0u ? pt->digits : 5u;
                    eb_printf(o, "{ ibmi_i128_t dv_ = 0; (void)ibmi_rt_zoned_decode128(ca_%zu, %uu, &dv_); %s = rpg_rescale(dv_, %uu, %uu, 0); }\n",
                              i, zlen, lv.data, pt->scale, arg->type.scale);
                } else if (pt->kind == IBMI_IR_TY_IND) {
                    if (is_ic) eb_printf(o, "%s = (ca_%zu[0] == '1' || ca_%zu[0] == 1) ? '1' : '0';\n", lv.data, i, i);
                    else eb_printf(o, "%s = (ca_%zu[0] == '1' || ca_%zu[0] == 1) ? 1LL : 0LL;\n", lv.data, i, i);
                } else {
                    eb_printf(o, "%s = (ibmi_i128_t)ca_%zu;\n", lv.data, i);
                }
                eb_free(&lv);
            }
        }
    }
    em_indent(o, depth + 1);
    eb_append(o, "}\n");
    em_emit_err_check(ec, o, depth + 1, s->u.call.err_ext);
    em_indent(o, depth);
    eb_append(o, "}\n");
}

static void em_emit_stmt(EmitCtx *ec, const IbmiIrStmt *s, int depth)
{
    EmitBuf *o = ec->out;
    size_t i;

    if (s == NULL || s->kind == IBMI_IR_STMT_NOP) return;
    em_emit_line_dir(o, s->line, s->file);

    switch (s->kind) {
    case IBMI_IR_STMT_ASSIGN: {
        EmByteDsRef bref;
        /* LHS %SUBST(target : start [: len]) = rhs */
        if (s->u.assign.lhs->kind == IBMI_IR_EXPR_BIF
                && s->u.assign.lhs->u.bif.kind == IBMI_IR_BIF_SUBST
                && s->u.assign.lhs->u.bif.n_args >= 2u) {
            const IbmiIrExpr *tgt = s->u.assign.lhs->u.bif.args[0];
            const IbmiIrExpr *start_e = s->u.assign.lhs->u.bif.args[1];
            const IbmiIrExpr *len_e = s->u.assign.lhs->u.bif.n_args >= 3u
                                      ? s->u.assign.lhs->u.bif.args[2] : NULL;
            int is_s = 0, is_ic = 0;
            size_t cap = 0u;
            EmByteDsRef sbref;
            if (em_resolve_byte_ds(ec, tgt, &sbref) && sbref.field != NULL) {
                EmitBuf raw_b, off_b;
                eb_init(&raw_b);
                eb_init(&off_b);
                em_emit_ds_raw_ptr(ec, &sbref, &raw_b);
                em_emit_ds_field_off(ec, &sbref, &off_b);
                em_indent(o, depth);
                eb_printf(o, "{ char stmp_[%u]; rpg_str_assign(stmp_, sizeof(stmp_), rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu)); ",
                          sbref.field->type.length > 0u ? sbref.field->type.length + 1u : 256u,
                          raw_b.data, sbref.ds->byte_size, off_b.data,
                          sbref.field->type.length > 0u ? sbref.field->type.length : 1u);
                eb_append(o, "rpg_subst_assign(stmp_, sizeof(stmp_), ");
                em_emit_rescaled(ec, start_e, 0u, 0, o);
                eb_append(o, ", ");
                if (len_e != NULL) em_emit_rescaled(ec, len_e, 0u, 0, o);
                else eb_append(o, "-1LL");
                eb_append(o, ", ");
                em_emit_expr(ec, s->u.assign.rhs, o);
                eb_append(o, "); ");
                em_emit_byte_ds_set_val(raw_b.data, sbref.ds->byte_size, off_b.data,
                                        sbref.field, "stmp_", o);
                em_indent(o, depth);
                eb_append(o, "}\n");
                eb_free(&raw_b);
                eb_free(&off_b);
                break;
            }
            EmitBuf lv;
            eb_init(&lv);
            em_emit_lvalue(ec, tgt, &lv, &is_s, &is_ic, &cap);
            em_indent(o, depth);
            eb_printf(o, "rpg_subst_assign(%s, sizeof(%s), ", lv.data, lv.data);
            em_emit_rescaled(ec, start_e, 0u, 0, o);
            eb_append(o, ", ");
            if (len_e != NULL) em_emit_rescaled(ec, len_e, 0u, 0, o);
            else eb_append(o, "-1LL");
            eb_append(o, ", ");
            em_emit_expr(ec, s->u.assign.rhs, o);
            eb_append(o, ");\n");
            eb_free(&lv);
            break;
        }
        /* LHS %LEN(target) = rhs */
        if (s->u.assign.lhs->kind == IBMI_IR_EXPR_BIF
                && s->u.assign.lhs->u.bif.kind == IBMI_IR_BIF_LEN
                && s->u.assign.lhs->u.bif.n_args >= 1u) {
            const IbmiIrExpr *tgt = s->u.assign.lhs->u.bif.args[0];
            int is_s = 0, is_ic = 0;
            size_t cap = 0u;
            const IbmiIrVar *lvar = (tgt->kind == IBMI_IR_EXPR_VAR)
                ? em_find_local_var(ec->proc, tgt->u.var.name) : NULL;
            char cap_s[512];
            EmitBuf lv;
            eb_init(&lv);
            em_emit_lvalue(ec, tgt, &lv, &is_s, &is_ic, &cap);
            if (lvar != NULL && lvar->is_param && !lvar->is_const && !lvar->is_value) {
                if (tgt->u.var.index != NULL && lvar->dim > 0u) {
                    snprintf(cap_s, sizeof(cap_s), "%uu",
                             lvar->type.length > 0u ? lvar->type.length + 1u : 256u);
                } else {
                    char cn[64];
                    em_c_ident(lvar->name, cn, sizeof(cn));
                    snprintf(cap_s, sizeof(cap_s), "p_%s_cap", cn);
                }
            } else if (cap > 0u) {
                snprintf(cap_s, sizeof(cap_s), "%zuu", cap);
            } else {
                snprintf(cap_s, sizeof(cap_s), "sizeof(%s)", lv.data);
            }
            em_indent(o, depth);
            eb_printf(o, "rpg_len_assign(%s, %s, ", lv.data, cap_s);
            em_emit_rescaled(ec, s->u.assign.rhs, 0u, 0, o);
            eb_append(o, ");\n");
            eb_free(&lv);
            break;
        }
        /* LHS %ELEM(arr) = rhs (for DIM(*AUTO:N) dynamic arrays) */
        if (s->u.assign.lhs->kind == IBMI_IR_EXPR_BIF
                && s->u.assign.lhs->u.bif.kind == IBMI_IR_BIF_ELEM
                && s->u.assign.lhs->u.bif.n_args >= 1u
                && s->u.assign.lhs->u.bif.args[0]->kind == IBMI_IR_EXPR_VAR) {
            const IbmiIrExpr *tgt = s->u.assign.lhs->u.bif.args[0];
            const IbmiIrVar *lv = em_find_local_var(ec->proc, tgt->u.var.name);
            const IbmiIrVar *v = (lv != NULL) ? lv : ibmi_ir_find_var(ec->m, NULL, tgt->u.var.name);
            const IbmiIrDs *lds = em_find_local_ds(ec->proc, tgt->u.var.name);
            const IbmiIrDs *ds = (lds != NULL) ? lds : ibmi_ir_find_ds(ec->m, NULL, tgt->u.var.name);
            char cn[96];
            em_indent(o, depth);
            if (v != NULL && v->is_auto_dim && !(lv != NULL && lv->is_param)) {
                em_c_ident(v->name, cn, sizeof(cn));
                eb_printf(o, "{ ibmi_i128_t ne_ = ");
                em_emit_rescaled(ec, s->u.assign.rhs, 0u, 0, o);
                eb_printf(o, "; if (ne_ < 0) ne_ = 0; if (ne_ > %uu) ne_ = %uu; %salen_%s = (size_t)ne_; }\n",
                          v->dim, v->dim, lv != NULL ? "l_" : "ctx->", cn);
            } else if (ds != NULL && ds->is_auto_dim) {
                em_c_ident(ds->name, cn, sizeof(cn));
                eb_printf(o, "{ ibmi_i128_t ne_ = ");
                em_emit_rescaled(ec, s->u.assign.rhs, 0u, 0, o);
                eb_printf(o, "; if (ne_ < 0) ne_ = 0; if (ne_ > %uu) ne_ = %uu; %salen_ds_%s = (size_t)ne_; }\n",
                          ds->dim, ds->dim, lds != NULL ? "l_" : "ctx->", cn);
            } else {
                eb_append(o, "(void)0;\n");
            }
            break;
        }
        /* arr = %SPLIT(str [: seps]) */
        if (s->u.assign.rhs->kind == IBMI_IR_EXPR_BIF
                && s->u.assign.rhs->u.bif.kind == IBMI_IR_BIF_SPLIT
                && s->u.assign.rhs->u.bif.n_args >= 1u
                && s->u.assign.lhs->kind == IBMI_IR_EXPR_VAR) {
            const IbmiIrExpr *tgt = s->u.assign.lhs;
            const IbmiIrVar *lv = em_find_local_var(ec->proc, tgt->u.var.name);
            const IbmiIrVar *v = (lv != NULL) ? lv : ibmi_ir_find_var(ec->m, NULL, tgt->u.var.name);
            if (v != NULL && v->dim > 0u && ibmi_ir_type_is_string(&v->type)) {
                char cn[96];
                unsigned stride = v->type.length > 0u ? v->type.length + 1u : 256u;
                int is_s = 0, is_ic = 0;
                EmitBuf alv;
                eb_init(&alv);
                em_emit_lvalue(ec, tgt, &alv, &is_s, &is_ic, NULL);
                em_c_ident(v->name, cn, sizeof(cn));
                em_indent(o, depth);
                eb_printf(o, "rpg_split_arr((char *)(%s), %uu, %uu, ", alv.data, stride, v->dim);
                if (v->is_auto_dim && !(lv != NULL && lv->is_param)) {
                    eb_printf(o, "&%salen_%s, ", lv != NULL ? "l_" : "ctx->", cn);
                } else {
                    eb_append(o, "NULL, ");
                }
                em_emit_expr(ec, s->u.assign.rhs->u.bif.args[0], o);
                eb_append(o, ", ");
                if (s->u.assign.rhs->u.bif.n_args >= 2u) {
                    em_emit_expr(ec, s->u.assign.rhs->u.bif.args[1], o);
                } else {
                    eb_append(o, "\" \"");
                }
                eb_append(o, ");\n");
                eb_free(&alv);
                break;
            }
        }
        if (em_resolve_byte_ds(ec, s->u.assign.lhs, &bref)) {
            em_emit_byte_ds_write(ec, &bref, s->u.assign.op, s->u.assign.rhs,
                                  s->u.assign.half_adjust, s->u.assign.right_adjust,
                                  s->u.assign.move_no_pad, depth);
            em_emit_err_check(ec, o, depth, s->u.assign.err_ext);
            break;
        }
        /* Whole-array assignment for standalone arrays (e.g. ARR = *BLANKS / ARR = val / ARR1 = ARR2) */
        if (s->u.assign.lhs->kind == IBMI_IR_EXPR_VAR
                && s->u.assign.lhs->u.var.index == NULL
                && s->u.assign.lhs->u.var.field[0] == '\0') {
            const IbmiIrVar *alv = em_find_local_var(ec->proc, s->u.assign.lhs->u.var.name);
            const IbmiIrVar *av = (alv != NULL) ? alv : ibmi_ir_find_var(ec->m, NULL, s->u.assign.lhs->u.var.name);
            if (av != NULL && av->dim > 0u && !av->is_ds_alias && av->type.kind != IBMI_IR_TY_DS) {
                char acn[96], lhs_elem[192];
                unsigned dim = av->dim;
                int a_is_str = ibmi_ir_type_is_string(&av->type);
                unsigned acap = av->type.length > 0u ? av->type.length + 1u : 256u;
                const IbmiIrExpr *rhs = s->u.assign.rhs;
                const IbmiIrVar *rlv = (rhs->kind == IBMI_IR_EXPR_VAR && rhs->u.var.index == NULL && rhs->u.var.field[0] == '\0')
                    ? em_find_local_var(ec->proc, rhs->u.var.name) : NULL;
                const IbmiIrVar *rv = (rhs->kind == IBMI_IR_EXPR_VAR && rhs->u.var.index == NULL && rhs->u.var.field[0] == '\0')
                    ? (rlv != NULL ? rlv : ibmi_ir_find_var(ec->m, NULL, rhs->u.var.name)) : NULL;
                EmByteDsRef rbref;
                int rhs_is_ds_arr = (em_resolve_byte_ds(ec, rhs, &rbref) && rbref.field != NULL
                                     && rbref.field->dim > 0u && rbref.fld_index == NULL);
                int rhs_is_var_arr = (!rhs_is_ds_arr && rv != NULL && rv->dim > 0u);
                em_c_ident(av->name, acn, sizeof(acn));
                if (alv != NULL && alv->is_param && a_is_str) {
                    snprintf(lhs_elem, sizeof(lhs_elem), "(p_%s + ai_ * %uu)", acn, acap);
                } else if (alv != NULL && alv->is_param) {
                    snprintf(lhs_elem, sizeof(lhs_elem), "p_%s[ai_]", acn);
                } else {
                    snprintf(lhs_elem, sizeof(lhs_elem), "%s%s[ai_]", alv != NULL ? "l_" : "ctx->g_", acn);
                }
                em_indent(o, depth);
                if (rhs_is_var_arr) {
                    unsigned cnt = dim < rv->dim ? dim : rv->dim;
                    char rcn[96], rhs_elem[192];
                    em_c_ident(rv->name, rcn, sizeof(rcn));
                    if (rlv != NULL && rlv->is_param && ibmi_ir_type_is_string(&rv->type)) {
                        unsigned rcap = rv->type.length > 0u ? rv->type.length + 1u : 256u;
                        snprintf(rhs_elem, sizeof(rhs_elem), "(p_%s + ai_ * %uu)", rcn, rcap);
                    } else if (rlv != NULL && rlv->is_param) {
                        snprintf(rhs_elem, sizeof(rhs_elem), "p_%s[ai_]", rcn);
                    } else {
                        snprintf(rhs_elem, sizeof(rhs_elem), "%s%s[ai_]", rlv != NULL ? "l_" : "ctx->g_", rcn);
                    }
                    eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", cnt);
                    em_indent(o, depth + 1);
                    if (a_is_str) {
                        if (s->u.assign.op == IBMI_IR_ASSIGN_ADD) {
                            eb_printf(o, "rpg_str_assign(%s, %uu, rpg_str_cat(&ctx->sb, %s, %s));\n",
                                      lhs_elem, acap, lhs_elem, rhs_elem);
                        } else {
                            eb_printf(o, "rpg_str_assign(%s, %uu, %s);\n", lhs_elem, acap, rhs_elem);
                        }
                    } else if (s->u.assign.op == IBMI_IR_ASSIGN_ADD || s->u.assign.op == IBMI_IR_ASSIGN_SUB) {
                        eb_printf(o, "%s = rpg_safe_%s(ctx, %s, rpg_rescale(%s, %uu, %uu, %d));\n",
                                  lhs_elem, s->u.assign.op == IBMI_IR_ASSIGN_ADD ? "add" : "sub",
                                  lhs_elem, rhs_elem, rv->type.scale, av->type.scale,
                                  s->u.assign.half_adjust ? 1 : 0);
                    } else if (s->u.assign.op == IBMI_IR_ASSIGN_MUL) {
                        eb_printf(o, "%s = rpg_safe_mul_round(ctx, %s, %uu, %s, %uu, %uu, %d);\n",
                                  lhs_elem, lhs_elem, av->type.scale, rhs_elem, rv->type.scale,
                                  av->type.scale, s->u.assign.half_adjust ? 1 : 0);
                    } else if (s->u.assign.op == IBMI_IR_ASSIGN_DIV) {
                        eb_printf(o, "%s = rpg_safe_div(ctx, %s, %uu, %s, %uu, %uu, %d);\n",
                                  lhs_elem, lhs_elem, av->type.scale, rhs_elem, rv->type.scale,
                                  av->type.scale, s->u.assign.half_adjust ? 1 : 0);
                    } else {
                        eb_printf(o, "%s = rpg_rescale(%s, %uu, %uu, %d);\n",
                                  lhs_elem, rhs_elem, rv->type.scale, av->type.scale,
                                  s->u.assign.half_adjust ? 1 : 0);
                    }
                    em_indent(o, depth);
                    eb_append(o, "}\n");
                } else if (rhs_is_ds_arr) {
                    unsigned cnt = dim < rbref.field->dim ? dim : rbref.field->dim;
                    uint32_t rstride = rbref.field->array_stride > 0u ? rbref.field->array_stride
                                     : (rbref.field->byte_len > 0u ? rbref.field->byte_len : 1u);
                    EmitBuf rraw_b, roff_b;
                    eb_init(&rraw_b);
                    eb_init(&roff_b);
                    em_emit_ds_raw_ptr(ec, &rbref, &rraw_b);
                    em_emit_ds_field_off(ec, &rbref, &roff_b);
                    eb_printf(o, "for (size_t ai_ = 0u; ai_ < %uu; ai_++) {\n", cnt);
                    em_indent(o, depth + 1);
                    if (a_is_str) {
                        if (s->u.assign.op == IBMI_IR_ASSIGN_ADD) {
                            eb_printf(o, "rpg_str_assign(%s, %uu, rpg_str_cat(&ctx->sb, %s, rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, (size_t)(%s) + ai_ * %uu, %uu)));\n",
                                      lhs_elem, acap, lhs_elem, rraw_b.data, rbref.ds->byte_size, roff_b.data,
                                      rstride, rbref.field->byte_len > 0u ? rbref.field->byte_len : 1u);
                        } else {
                            eb_printf(o, "rpg_str_assign(%s, %uu, rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, (size_t)(%s) + ai_ * %uu, %uu));\n",
                                      lhs_elem, acap, rraw_b.data, rbref.ds->byte_size, roff_b.data,
                                      rstride, rbref.field->byte_len > 0u ? rbref.field->byte_len : 1u);
                        }
                    } else {
                        char rel_v[512];
                        if (rbref.field->type.kind == IBMI_IR_TY_PACKED) {
                            snprintf(rel_v, sizeof(rel_v),
                                     "ibmi_rt_ds_get_packed128(%s, %uu, (size_t)(%s) + ai_ * %uu, %uu, %uu, %uu)",
                                     rraw_b.data, rbref.ds->byte_size, roff_b.data, rstride,
                                     rbref.field->type.digits, rbref.field->type.scale, rbref.field->type.scale);
                        } else if (rbref.field->type.kind == IBMI_IR_TY_ZONED) {
                            snprintf(rel_v, sizeof(rel_v),
                                     "ibmi_rt_ds_get_zoned128(%s, %uu, (size_t)(%s) + ai_ * %uu, %uu, %uu, %uu)",
                                     rraw_b.data, rbref.ds->byte_size, roff_b.data, rstride,
                                     rbref.field->type.digits, rbref.field->type.scale, rbref.field->type.scale);
                        } else {
                            snprintf(rel_v, sizeof(rel_v),
                                     "(ibmi_i128_t)ibmi_rt_ds_get_int(%s, %uu, (size_t)(%s) + ai_ * %uu, %uu, %d)",
                                     rraw_b.data, rbref.ds->byte_size, roff_b.data, rstride,
                                     rbref.field->byte_len > 0u ? rbref.field->byte_len : 4u,
                                     rbref.field->type.is_unsigned ? 1 : 0);
                        }
                        if (s->u.assign.op == IBMI_IR_ASSIGN_ADD || s->u.assign.op == IBMI_IR_ASSIGN_SUB) {
                            eb_printf(o, "%s = rpg_safe_%s(ctx, %s, rpg_rescale(%s, %uu, %uu, %d));\n",
                                      lhs_elem, s->u.assign.op == IBMI_IR_ASSIGN_ADD ? "add" : "sub",
                                      lhs_elem, rel_v, rbref.field->type.scale, av->type.scale,
                                      s->u.assign.half_adjust ? 1 : 0);
                        } else if (s->u.assign.op == IBMI_IR_ASSIGN_MUL) {
                            eb_printf(o, "%s = rpg_safe_mul_round(ctx, %s, %uu, %s, %uu, %uu, %d);\n",
                                      lhs_elem, lhs_elem, av->type.scale, rel_v, rbref.field->type.scale,
                                      av->type.scale, s->u.assign.half_adjust ? 1 : 0);
                        } else if (s->u.assign.op == IBMI_IR_ASSIGN_DIV) {
                            eb_printf(o, "%s = rpg_safe_div(ctx, %s, %uu, %s, %uu, %uu, %d);\n",
                                      lhs_elem, lhs_elem, av->type.scale, rel_v, rbref.field->type.scale,
                                      av->type.scale, s->u.assign.half_adjust ? 1 : 0);
                        } else {
                            eb_printf(o, "%s = rpg_rescale(%s, %uu, %uu, %d);\n",
                                      lhs_elem, rel_v, rbref.field->type.scale, av->type.scale,
                                      s->u.assign.half_adjust ? 1 : 0);
                        }
                    }
                    em_indent(o, depth);
                    eb_append(o, "}\n");
                    eb_free(&roff_b);
                    eb_free(&rraw_b);
                } else if (a_is_str) {
                    const char *fn = "rpg_str_assign";
                    if (s->u.assign.right_adjust || s->u.assign.move_no_pad) {
                        fn = s->u.assign.right_adjust
                            ? (s->u.assign.move_no_pad ? "rpg_str_move_r" : "rpg_str_assign_r")
                            : "rpg_str_move_l";
                    }
                    eb_append(o, "{ char arhs_buf_[2048]; rpg_str_assign(arhs_buf_, sizeof(arhs_buf_), ");
                    em_emit_str_rhs(ec, &av->type, rhs, o);
                    eb_printf(o, "); for (size_t ai_ = 0u; ai_ < %uu; ai_++) { ", dim);
                    if (s->u.assign.op == IBMI_IR_ASSIGN_ADD) {
                        eb_printf(o, "rpg_str_assign(%s, %uu, rpg_str_cat(&ctx->sb, %s, arhs_buf_));",
                                  lhs_elem, acap, lhs_elem);
                    } else {
                        eb_printf(o, "%s(%s, %uu, arhs_buf_);", fn, lhs_elem, acap);
                    }
                    eb_append(o, " } }\n");
                } else {
                    unsigned lscale = av->type.scale;
                    int ha = s->u.assign.half_adjust ? 1 : 0;
                    eb_append(o, "{ ibmi_i128_t arhs_ = ");
                    if (s->u.assign.op == IBMI_IR_ASSIGN_MUL || s->u.assign.op == IBMI_IR_ASSIGN_DIV) {
                        em_emit_expr(ec, rhs, o);
                    } else {
                        em_emit_rescaled(ec, rhs, lscale, ha, o);
                    }
                    eb_printf(o, "; for (size_t ai_ = 0u; ai_ < %uu; ai_++) { ", dim);
                    if (s->u.assign.op == IBMI_IR_ASSIGN_ADD) {
                        eb_printf(o, "%s = rpg_safe_add(ctx, %s, arhs_);", lhs_elem, lhs_elem);
                    } else if (s->u.assign.op == IBMI_IR_ASSIGN_SUB) {
                        eb_printf(o, "%s = rpg_safe_sub(ctx, %s, arhs_);", lhs_elem, lhs_elem);
                    } else if (s->u.assign.op == IBMI_IR_ASSIGN_MUL) {
                        eb_printf(o, "%s = rpg_safe_mul_round(ctx, %s, %uu, arhs_, %uu, %uu, %d);",
                                  lhs_elem, lhs_elem, lscale, rhs->type.scale, lscale, ha);
                    } else if (s->u.assign.op == IBMI_IR_ASSIGN_DIV) {
                        eb_printf(o, "%s = rpg_safe_div(ctx, %s, %uu, arhs_, %uu, %uu, %d);",
                                  lhs_elem, lhs_elem, lscale, rhs->type.scale, lscale, ha);
                    } else {
                        eb_printf(o, "%s = arhs_;", lhs_elem);
                    }
                    eb_append(o, " } }\n");
                }
                em_emit_err_check(ec, o, depth, s->u.assign.err_ext);
                break;
            }
        }
        {
            int is_str = 0, is_ind_ch = 0;
            size_t cap = 0u;
            EmitBuf lv;
            eb_init(&lv);
            em_emit_lvalue(ec, s->u.assign.lhs, &lv, &is_str, &is_ind_ch, &cap);
            em_indent(o, depth);

            if (is_ind_ch) {
                eb_printf(o, "%s = (", lv.data);
                em_emit_expr(ec, s->u.assign.rhs, o);
                eb_append(o, ") ? '1' : '0';\n");
            } else if (is_str) {
                const IbmiIrVar *lvar = (s->u.assign.lhs->kind == IBMI_IR_EXPR_VAR)
                    ? em_find_local_var(ec->proc, s->u.assign.lhs->u.var.name) : NULL;
                char cap_s[512];
                if (lvar != NULL && lvar->is_param && !lvar->is_const && !lvar->is_value) {
                    if (s->u.assign.lhs->u.var.index != NULL && lvar->dim > 0u) {
                        snprintf(cap_s, sizeof(cap_s), "%uu",
                                 lvar->type.length > 0u ? lvar->type.length + 1u : 256u);
                    } else {
                        char cn[64];
                        em_c_ident(lvar->name, cn, sizeof(cn));
                        snprintf(cap_s, sizeof(cap_s), "p_%s_cap", cn);
                    }
                } else if (cap > 0u) {
                    snprintf(cap_s, sizeof(cap_s), "%zuu", cap);
                } else {
                    snprintf(cap_s, sizeof(cap_s), "sizeof(%s)", lv.data);
                }
                if ((s->u.assign.op == IBMI_IR_ASSIGN_ADD || s->u.assign.op == IBMI_IR_ASSIGN_SUB)
                        && s->u.assign.lhs->type.kind == IBMI_IR_TY_DATE
                        && s->u.assign.rhs->kind == IBMI_IR_EXPR_BIF
                        && (s->u.assign.rhs->u.bif.kind == IBMI_IR_BIF_DAYS
                            || s->u.assign.rhs->u.bif.kind == IBMI_IR_BIF_MONTHS
                            || s->u.assign.rhs->u.bif.kind == IBMI_IR_BIF_YEARS)) {
                    const char *fn = (s->u.assign.rhs->u.bif.kind == IBMI_IR_BIF_MONTHS)
                        ? "rpg_date_add_months"
                        : (s->u.assign.rhs->u.bif.kind == IBMI_IR_BIF_YEARS)
                        ? "rpg_date_add_years" : "rpg_date_add_days";
                    eb_printf(o, "rpg_str_assign(%s, %s, %s(&ctx->sb, %s, %s(",
                              lv.data, cap_s, fn, lv.data,
                              s->u.assign.op == IBMI_IR_ASSIGN_SUB ? "-" : "");
                    if (s->u.assign.rhs->u.bif.n_args >= 1u) {
                        em_emit_rescaled(ec, s->u.assign.rhs->u.bif.args[0], 0u, 0, o);
                    } else {
                        eb_append(o, "0LL");
                    }
                    eb_append(o, ")));\n");
                } else if (s->u.assign.op == IBMI_IR_ASSIGN_ADD) {
                    eb_printf(o, "rpg_str_assign(%s, %s, rpg_str_cat(&ctx->sb, %s, ",
                              lv.data, cap_s, lv.data);
                    if (s->u.assign.rhs->type.kind == IBMI_IR_TY_IND) {
                        eb_append(o, "((");
                        em_emit_expr(ec, s->u.assign.rhs, o);
                        eb_append(o, ") ? \"1\" : \"0\")");
                    } else {
                        em_emit_expr(ec, s->u.assign.rhs, o);
                    }
                    eb_append(o, "));\n");
                } else if (s->u.assign.right_adjust || s->u.assign.move_no_pad) {
                    const char *fn = s->u.assign.right_adjust
                        ? (s->u.assign.move_no_pad ? "rpg_str_move_r" : "rpg_str_assign_r")
                        : "rpg_str_move_l";
                    if (ec->monitor_depth > 0) {
                        eb_append(o, "{ const char *mrhs_ = ");
                        em_emit_str_rhs(ec, &s->u.assign.lhs->type, s->u.assign.rhs, o);
                        eb_printf(o, "; if (!ctx->err_raised) %s(%s, %s, mrhs_); }\n",
                                  fn, lv.data, cap_s);
                    } else {
                        eb_printf(o, "%s(%s, %s, ", fn, lv.data, cap_s);
                        em_emit_str_rhs(ec, &s->u.assign.lhs->type, s->u.assign.rhs, o);
                        eb_append(o, ");\n");
                    }
                } else {
                    if (ec->monitor_depth > 0) {
                        eb_append(o, "{ const char *mrhs_ = ");
                        em_emit_str_rhs(ec, &s->u.assign.lhs->type, s->u.assign.rhs, o);
                        eb_printf(o, "; if (!ctx->err_raised) rpg_str_assign(%s, %s, mrhs_); }\n",
                                  lv.data, cap_s);
                    } else {
                        eb_printf(o, "rpg_str_assign(%s, %s, ", lv.data, cap_s);
                        em_emit_str_rhs(ec, &s->u.assign.lhs->type, s->u.assign.rhs, o);
                        eb_append(o, ");\n");
                    }
                }
            } else {
                unsigned lscale = s->u.assign.lhs->type.scale;
                unsigned ldigits = (s->u.assign.lhs->type.kind == IBMI_IR_TY_PACKED
                                    || s->u.assign.lhs->type.kind == IBMI_IR_TY_ZONED)
                                 ? s->u.assign.lhs->type.digits : 0u;
                int ha = s->u.assign.half_adjust ? 1 : 0;
                const IbmiIrVar *lhsv = (s->u.assign.lhs->kind == IBMI_IR_EXPR_VAR
                                         && s->u.assign.lhs->u.var.field[0] == '\0')
                    ? ibmi_ir_find_var(ec->m, ec->proc, s->u.assign.lhs->u.var.name) : NULL;
                int chk = (ldigits > 0u && ldigits <= 38u
                           && !(lhsv != NULL && lhsv->is_file_field));
                if (s->u.assign.op == IBMI_IR_ASSIGN_EQ) {
                    /* Direct EVAL / EVAL(H) lhs = a / b or a * b uses 256-bit helper straight to lscale */
                    if (s->u.assign.rhs->kind == IBMI_IR_EXPR_BINARY
                            && s->u.assign.rhs->u.binary.op == IBMI_IR_BOP_DIV) {
                        const IbmiIrExpr *rl = s->u.assign.rhs->u.binary.lhs;
                        const IbmiIrExpr *rr = s->u.assign.rhs->u.binary.rhs;
                        eb_printf(o, "%s = %srpg_safe_div(ctx, ", lv.data,
                                  chk ? "rpg_check_digits_ctx(ctx, " : "");
                        em_emit_expr(ec, rl, o);
                        eb_printf(o, ", %uu, ", rl->type.scale);
                        em_emit_expr(ec, rr, o);
                        eb_printf(o, ", %uu, %uu, %d)", rr->type.scale, lscale, ha);
                        if (chk) eb_printf(o, ", %uu)", ldigits);
                        eb_append(o, ";\n");
                    } else if (s->u.assign.rhs->kind == IBMI_IR_EXPR_BINARY
                            && s->u.assign.rhs->u.binary.op == IBMI_IR_BOP_MUL) {
                        const IbmiIrExpr *rl = s->u.assign.rhs->u.binary.lhs;
                        const IbmiIrExpr *rr = s->u.assign.rhs->u.binary.rhs;
                        eb_printf(o, "%s = %srpg_safe_mul_round(ctx, ", lv.data,
                                  chk ? "rpg_check_digits_ctx(ctx, " : "");
                        em_emit_expr(ec, rl, o);
                        eb_printf(o, ", %uu, ", rl->type.scale);
                        em_emit_expr(ec, rr, o);
                        eb_printf(o, ", %uu, %uu, %d)", rr->type.scale, lscale, ha);
                        if (chk) eb_printf(o, ", %uu)", ldigits);
                        eb_append(o, ";\n");
                    } else {
                        eb_printf(o, "%s = %s", lv.data, chk ? "rpg_check_digits_ctx(ctx, " : "");
                        em_emit_rescaled(ec, s->u.assign.rhs, lscale, ha, o);
                        if (chk) eb_printf(o, ", %uu)", ldigits);
                        eb_append(o, ";\n");
                    }
                } else if (s->u.assign.op == IBMI_IR_ASSIGN_ADD || s->u.assign.op == IBMI_IR_ASSIGN_SUB) {
                    eb_printf(o, "%s = %srpg_safe_%s(ctx, %s, ",
                              lv.data, chk ? "rpg_check_digits_ctx(ctx, " : "",
                              s->u.assign.op == IBMI_IR_ASSIGN_ADD ? "add" : "sub", lv.data);
                    em_emit_rescaled(ec, s->u.assign.rhs, lscale, ha, o);
                    eb_append(o, ")");
                    if (chk) eb_printf(o, ", %uu)", ldigits);
                    eb_append(o, ";\n");
                } else if (s->u.assign.op == IBMI_IR_ASSIGN_MUL) {
                    eb_printf(o, "%s = %srpg_safe_mul_round(ctx, %s, %uu, ",
                              lv.data, chk ? "rpg_check_digits_ctx(ctx, " : "", lv.data, lscale);
                    em_emit_expr(ec, s->u.assign.rhs, o);
                    eb_printf(o, ", %uu, %uu, %d)", s->u.assign.rhs->type.scale, lscale, ha);
                    if (chk) eb_printf(o, ", %uu)", ldigits);
                    eb_append(o, ";\n");
                } else if (s->u.assign.op == IBMI_IR_ASSIGN_DIV) {
                    eb_printf(o, "%s = %srpg_safe_div(ctx, %s, %uu, ",
                              lv.data, chk ? "rpg_check_digits_ctx(ctx, " : "", lv.data, lscale);
                    em_emit_expr(ec, s->u.assign.rhs, o);
                    eb_printf(o, ", %uu, %uu, %d)", s->u.assign.rhs->type.scale, lscale, ha);
                    if (chk) eb_printf(o, ", %uu)", ldigits);
                    eb_append(o, ";\n");
                }
            }
            eb_free(&lv);
        }
        em_emit_err_check(ec, o, depth, s->u.assign.err_ext);
        break;
    }
    case IBMI_IR_STMT_IF:
        em_indent(o, depth);
        eb_append(o, "if (");
        if (ibmi_ir_type_is_string(&s->u.if_s.cond->type)) {
            eb_append(o, "(("); em_emit_expr(ec, s->u.if_s.cond, o); eb_append(o, ")[0] == '1')");
        } else {
            em_emit_expr(ec, s->u.if_s.cond, o);
        }
        eb_append(o, ") {\n");
        em_emit_stmt_list(ec, &s->u.if_s.then_body, depth + 1);
        for (i = 0u; i < s->u.if_s.n_elseifs; i++) {
            em_emit_line_dir(o, s->u.if_s.elseifs[i].line, s->file);
            em_indent(o, depth);
            eb_append(o, "} else if (");
            if (ibmi_ir_type_is_string(&s->u.if_s.elseifs[i].cond->type)) {
                eb_append(o, "(("); em_emit_expr(ec, s->u.if_s.elseifs[i].cond, o); eb_append(o, ")[0] == '1')");
            } else {
                em_emit_expr(ec, s->u.if_s.elseifs[i].cond, o);
            }
            eb_append(o, ") {\n");
            em_emit_stmt_list(ec, &s->u.if_s.elseifs[i].body, depth + 1);
        }
        if (s->u.if_s.else_body.count > 0u) {
            em_indent(o, depth);
            eb_append(o, "} else {\n");
            em_emit_stmt_list(ec, &s->u.if_s.else_body, depth + 1);
        }
        em_indent(o, depth);
        eb_append(o, "}\n");
        break;
    case IBMI_IR_STMT_SELECT:
        if (s->u.select_s.n_whens > 0u) {
            for (i = 0u; i < s->u.select_s.n_whens; i++) {
                em_emit_line_dir(o, s->u.select_s.whens[i].line, s->file);
                em_indent(o, depth);
                eb_append(o, i == 0u ? "if (" : "} else if (");
                if (ibmi_ir_type_is_string(&s->u.select_s.whens[i].cond->type)) {
                    eb_append(o, "(("); em_emit_expr(ec, s->u.select_s.whens[i].cond, o); eb_append(o, ")[0] == '1')");
                } else {
                    em_emit_expr(ec, s->u.select_s.whens[i].cond, o);
                }
                eb_append(o, ") {\n");
                em_emit_stmt_list(ec, &s->u.select_s.whens[i].body, depth + 1);
            }
            if (s->u.select_s.other_body.count > 0u) {
                em_indent(o, depth);
                eb_append(o, "} else {\n");
                em_emit_stmt_list(ec, &s->u.select_s.other_body, depth + 1);
            }
            em_indent(o, depth);
            eb_append(o, "}\n");
        } else if (s->u.select_s.other_body.count > 0u) {
            em_emit_stmt_list(ec, &s->u.select_s.other_body, depth);
        }
        break;
    case IBMI_IR_STMT_DOW: {
        int saved_lmd = ec->loop_mon_depth;
        ec->loop_mon_depth = ec->monitor_depth;
        em_indent(o, depth);
        eb_append(o, "while (");
        if (ibmi_ir_type_is_string(&s->u.loop_s.cond->type)) {
            eb_append(o, "(("); em_emit_expr(ec, s->u.loop_s.cond, o); eb_append(o, ")[0] == '1')");
        } else {
            em_emit_expr(ec, s->u.loop_s.cond, o);
        }
        eb_append(o, ") {\n");
        em_emit_stmt_list(ec, &s->u.loop_s.body, depth + 1);
        ec->loop_mon_depth = saved_lmd;
        em_indent(o, depth);
        eb_append(o, "}\n");
        break;
    }
    case IBMI_IR_STMT_DOU: {
        int saved_lmd = ec->loop_mon_depth;
        ec->loop_mon_depth = ec->monitor_depth;
        em_indent(o, depth);
        eb_append(o, "do {\n");
        em_emit_stmt_list(ec, &s->u.loop_s.body, depth + 1);
        ec->loop_mon_depth = saved_lmd;
        em_indent(o, depth);
        eb_append(o, "} while (!(");
        if (ibmi_ir_type_is_string(&s->u.loop_s.cond->type)) {
            eb_append(o, "(("); em_emit_expr(ec, s->u.loop_s.cond, o); eb_append(o, ")[0] == '1')");
        } else {
            em_emit_expr(ec, s->u.loop_s.cond, o);
        }
        eb_append(o, "));\n");
        break;
    }
    case IBMI_IR_STMT_FOR: {
        EmByteDsRef fref;
        unsigned vscale = s->u.for_s.var->type.scale;
        int saved_lmd = ec->loop_mon_depth;
        ec->loop_mon_depth = ec->monitor_depth;
        if (em_resolve_byte_ds(ec, s->u.for_s.var, &fref) && fref.field != NULL) {
            EmitBuf raw_b, off_b;
            eb_init(&raw_b);
            eb_init(&off_b);
            em_emit_ds_raw_ptr(ec, &fref, &raw_b);
            em_emit_ds_field_off(ec, &fref, &off_b);
            em_indent(o, depth);
            eb_append(o, "for (ibmi_i128_t fds_ = ");
            em_emit_rescaled(ec, s->u.for_s.start, vscale, 0, o);
            eb_printf(o, "; fds_ %s ", s->u.for_s.is_downto ? ">=" : "<=");
            em_emit_rescaled(ec, s->u.for_s.end, vscale, 0, o);
            eb_printf(o, "; fds_ %s ", s->u.for_s.is_downto ? "-=" : "+=");
            if (s->u.for_s.step != NULL) em_emit_rescaled(ec, s->u.for_s.step, vscale, 0, o);
            else eb_printf(o, "rpg_rescale(1LL, 0u, %uu, 0)", vscale);
            eb_append(o, ") {\n");
            em_indent(o, depth + 1);
            em_emit_byte_ds_set_val(raw_b.data, fref.ds->byte_size, off_b.data,
                                    fref.field, "fds_", o);
            em_emit_stmt_list(ec, &s->u.for_s.body, depth + 1);
            em_indent(o, depth + 1);
            eb_append(o, "fds_ = ");
            em_emit_byte_ds_read(ec, &fref, o);
            eb_append(o, ";\n");
            em_indent(o, depth);
            eb_append(o, "}\n");
            eb_free(&off_b);
            eb_free(&raw_b);
            ec->loop_mon_depth = saved_lmd;
            break;
        }
        {
            int is_s = 0, is_ic = 0;
            EmitBuf lv;
            eb_init(&lv);
            em_emit_lvalue(ec, s->u.for_s.var, &lv, &is_s, &is_ic, NULL);
            em_indent(o, depth);
            eb_printf(o, "for (%s = ", lv.data);
            em_emit_rescaled(ec, s->u.for_s.start, vscale, 0, o);
            eb_printf(o, "; %s %s ", lv.data, s->u.for_s.is_downto ? ">=" : "<=");
            em_emit_rescaled(ec, s->u.for_s.end, vscale, 0, o);
            eb_printf(o, "; %s %s ", lv.data, s->u.for_s.is_downto ? "-=" : "+=");
            if (s->u.for_s.step != NULL) em_emit_rescaled(ec, s->u.for_s.step, vscale, 0, o);
            else eb_printf(o, "rpg_rescale(1LL, 0u, %uu, 0)", vscale);
            eb_append(o, ") {\n");
            em_emit_stmt_list(ec, &s->u.for_s.body, depth + 1);
            em_indent(o, depth);
            eb_append(o, "}\n");
            eb_free(&lv);
        }
        ec->loop_mon_depth = saved_lmd;
        break;
    }
    case IBMI_IR_STMT_LEAVE:
        em_indent(o, depth);
        if (ec->monitor_depth > ec->loop_mon_depth) {
            eb_printf(o, "{ ctx->mon_active -= %d; if (ctx->mon_active < 0) ctx->mon_active = 0; break; }\n",
                      ec->monitor_depth - ec->loop_mon_depth);
        } else {
            eb_append(o, "break;\n");
        }
        break;
    case IBMI_IR_STMT_ITER:
        em_indent(o, depth);
        if (ec->monitor_depth > ec->loop_mon_depth) {
            eb_printf(o, "{ ctx->mon_active -= %d; if (ctx->mon_active < 0) ctx->mon_active = 0; continue; }\n",
                      ec->monitor_depth - ec->loop_mon_depth);
        } else {
            eb_append(o, "continue;\n");
        }
        break;
    case IBMI_IR_STMT_EXSR: {
        char sr_c[96];
        em_c_ident(s->u.exsr.subr_name, sr_c, sizeof(sr_c));
        if (ec->proc != NULL && !ec->proc->is_main) {
            size_t si;
            for (si = 0u; si < ec->proc->n_subrs; si++) {
                if (em_eq_ci(ec->proc->subrs[si].name, s->u.exsr.subr_name)) {
                    unsigned saved_sid = ec->inline_subr_id;
                    unsigned sid = ++ec->tmp_seq;
                    ec->inline_subr_id = sid;
                    em_indent(o, depth);
                    eb_printf(o, "{ /* EXSR %s */\n", sr_c);
                    em_emit_stmt_list(ec, &ec->proc->subrs[si].body, depth + 1);
                    em_indent(o, depth);
                    eb_printf(o, "if (0) goto rpg_sr_end_%u;\n", sid);
                    em_indent(o, depth);
                    eb_printf(o, "rpg_sr_end_%u: (void)0;\n", sid);
                    em_indent(o, depth);
                    eb_append(o, "}\n");
                    ec->inline_subr_id = saved_sid;
                    break;
                }
            }
        } else {
            em_indent(o, depth);
            eb_printf(o, "rpg_sr_MAIN_%s(ctx);\n", sr_c);
            em_emit_err_check(ec, o, depth, 0);
        }
        break;
    }
    case IBMI_IR_STMT_LEAVESR:
        em_indent(o, depth);
        if (ec->monitor_depth > 0) {
            eb_printf(o, "ctx->mon_active -= %d; if (ctx->mon_active < 0) ctx->mon_active = 0; ",
                      ec->monitor_depth);
        }
        if (ec->inline_subr_id > 0u) {
            eb_printf(o, "goto rpg_sr_end_%u;\n", ec->inline_subr_id);
        } else {
            eb_append(o, "return;\n");
        }
        break;
    case IBMI_IR_STMT_GOTO: {
        char lcn[96];
        em_c_ident(s->u.lbl.name, lcn, sizeof(lcn));
        em_indent(o, depth);
        if (ec->monitor_depth > 0) {
            eb_printf(o, "ctx->mon_active -= %d; if (ctx->mon_active < 0) ctx->mon_active = 0; ",
                      ec->monitor_depth);
        }
        eb_printf(o, "goto rpg_lbl_%s;\n", lcn);
        break;
    }
    case IBMI_IR_STMT_LABEL: {
        char lcn[96];
        em_c_ident(s->u.lbl.name, lcn, sizeof(lcn));
        em_indent(o, depth);
        eb_printf(o, "if (0) goto rpg_lbl_%s;\nrpg_lbl_%s: ;\n", lcn, lcn);
        break;
    }
    case IBMI_IR_STMT_TEST: {
        const IbmiIrExpr *te = s->u.test_op.expr;
        char fmt_buf[24];
        em_indent(o, depth);
        if (te != NULL && ibmi_ir_type_is_numeric(&te->type)) {
            unsigned digs = te->type.digits > 0u ? te->type.digits : 8u;
            size_t fl = strlen(s->u.test_op.fmt);
            snprintf(fmt_buf, sizeof(fmt_buf), "%s", s->u.test_op.fmt);
            if (fl > 0u && fmt_buf[fl - 1u] != '0' && fl + 1u < sizeof(fmt_buf)) {
                fmt_buf[fl] = '0';
                fmt_buf[fl + 1u] = '\0';
            }
            eb_append(o, "{ ibmi_i128_t tv_ = ");
            em_emit_expr(ec, te, o);
            eb_append(o, "; if (tv_ < 0) { ctx->last_error = 1; ctx->last_status = 112; } else { "
                         "rpg_test_dtz(rpg_fmt_zdigits(&ctx->sb, tv_, ");
            eb_printf(o, "%uu), ", digs);
            eb_append_cstr(o, fmt_buf);
            eb_printf(o, ", '%c', &ctx->last_error, &ctx->last_status); } }\n",
                      s->u.test_op.test_kind ? s->u.test_op.test_kind : 'D');
        } else {
            eb_append(o, "rpg_test_dtz(");
            if (te != NULL) em_emit_expr(ec, te, o);
            else eb_append(o, "\"\"");
            eb_append(o, ", ");
            eb_append_cstr(o, s->u.test_op.fmt);
            eb_printf(o, ", '%c', &ctx->last_error, &ctx->last_status);\n",
                      s->u.test_op.test_kind ? s->u.test_op.test_kind : 'D');
        }
        if (ec->monitor_depth > 0 && !s->u.test_op.err_ext) {
            em_indent(o, depth);
            eb_printf(o, "if (ctx->last_error) { ctx->err_raised = 1; goto rpg_mon_%u; }\n", ec->monitor_id);
        }
        break;
    }
    case IBMI_IR_STMT_MOVEA: {
        const IbmiIrExpr *src = s->u.movea.src;
        const IbmiIrExpr *dst = s->u.movea.dst;
        int pad_p = s->u.movea.pad_p ? 1 : 0;
        EmByteDsRef sbref, dbref;
        const IbmiIrVar *slv = (src != NULL && src->kind == IBMI_IR_EXPR_VAR && src->u.var.field[0] == '\0')
            ? em_find_local_var(ec->proc, src->u.var.name) : NULL;
        const IbmiIrVar *sv = (src != NULL && src->kind == IBMI_IR_EXPR_VAR && src->u.var.field[0] == '\0')
            ? (slv != NULL ? slv : ibmi_ir_find_var(ec->m, NULL, src->u.var.name)) : NULL;
        const IbmiIrVar *dlv = (dst != NULL && dst->kind == IBMI_IR_EXPR_VAR && dst->u.var.field[0] == '\0')
            ? em_find_local_var(ec->proc, dst->u.var.name) : NULL;
        const IbmiIrVar *dv = (dst != NULL && dst->kind == IBMI_IR_EXPR_VAR && dst->u.var.field[0] == '\0')
            ? (dlv != NULL ? dlv : ibmi_ir_find_var(ec->m, NULL, dst->u.var.name)) : NULL;
        int src_ds_arr = (em_resolve_byte_ds(ec, src, &sbref) && sbref.field != NULL && sbref.field->dim > 0u);
        int dst_ds_arr = (em_resolve_byte_ds(ec, dst, &dbref) && dbref.field != NULL && dbref.field->dim > 0u);
        int src_var_arr = (!src_ds_arr && sv != NULL && sv->dim > 0u && !sv->is_ds_alias && sv->type.kind != IBMI_IR_TY_DS);
        int dst_var_arr = (!dst_ds_arr && dv != NULL && dv->dim > 0u && !dv->is_ds_alias && dv->type.kind != IBMI_IR_TY_DS);
        em_indent(o, depth);
        eb_append(o, "{\n");
        /* 1. Flatten source into contiguous ASCII bytes in ma_src_[] (size ma_slen_) */
        em_indent(o, depth + 1);
        eb_append(o, "char ma_src_[8192]; size_t ma_slen_ = 0u; int ma_fig_ = 0; char ma_fch_ = ' ';\n");
        if (src != NULL && src->kind == IBMI_IR_EXPR_FIG_CONST && src->u.fig.kind == IBMI_IR_FIG_BLANK) {
            em_indent(o, depth + 1);
            eb_append(o, "ma_fig_ = 1; ma_fch_ = ' ';\n");
        } else if (src != NULL && src->kind == IBMI_IR_EXPR_FIG_CONST && src->u.fig.kind == IBMI_IR_FIG_ZERO) {
            em_indent(o, depth + 1);
            eb_append(o, "ma_fig_ = 1; ma_fch_ = '0';\n");
        } else if (src_ds_arr) {
            uint32_t sdim = sbref.field->dim;
            uint32_t selen = sbref.field->byte_len > 0u ? sbref.field->byte_len : 1u;
            uint32_t sstride = sbref.field->array_stride > 0u ? sbref.field->array_stride : selen;
            EmitBuf sraw_b, soff_b;
            EmByteDsRef base_ref = sbref;
            base_ref.fld_index = NULL;
            base_ref.path_indices[base_ref.n_path - 1u] = NULL;
            eb_init(&sraw_b); eb_init(&soff_b);
            em_emit_ds_raw_ptr(ec, &base_ref, &sraw_b);
            em_emit_ds_field_off(ec, &base_ref, &soff_b);
            em_indent(o, depth + 1);
            eb_append(o, "size_t ma_si0_ = ");
            if (sbref.fld_index != NULL) {
                eb_append(o, "rpg_arr_idx(");
                em_emit_expr(ec, sbref.fld_index, o);
                eb_printf(o, ", %uu);\n", sdim);
            } else {
                eb_append(o, "0u;\n");
            }
            em_indent(o, depth + 1);
            eb_printf(o, "for (size_t ai_ = ma_si0_; ai_ < %uu && ma_slen_ + %uu < sizeof(ma_src_); ai_++) {\n", sdim, selen);
            em_indent(o, depth + 2);
            eb_printf(o, "const char *el_ = rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, (size_t)(%s) + ai_ * %uu, %uu);\n",
                      sraw_b.data, sbref.ds->byte_size, soff_b.data, sstride, selen);
            em_indent(o, depth + 2);
            eb_printf(o, "rpg_copy_pad(ma_src_ + ma_slen_, %uu, el_); ma_slen_ += %uu;\n", selen, selen);
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
            eb_free(&soff_b); eb_free(&sraw_b);
        } else if (src_var_arr && ibmi_ir_type_is_string(&sv->type)) {
            uint32_t sdim = sv->dim;
            uint32_t selen = sv->type.length > 0u ? sv->type.length : 1u;
            unsigned scap = selen + 1u;
            char scn[96];
            em_c_ident(sv->name, scn, sizeof(scn));
            em_indent(o, depth + 1);
            eb_append(o, "size_t ma_si0_ = ");
            if (src->u.var.index != NULL) {
                eb_append(o, "rpg_arr_idx(");
                em_emit_expr(ec, src->u.var.index, o);
                eb_printf(o, ", %uu);\n", sdim);
            } else {
                eb_append(o, "0u;\n");
            }
            em_indent(o, depth + 1);
            eb_printf(o, "for (size_t ai_ = ma_si0_; ai_ < %uu && ma_slen_ + %uu < sizeof(ma_src_); ai_++) {\n", sdim, selen);
            em_indent(o, depth + 2);
            if (slv != NULL && slv->is_param) {
                eb_printf(o, "rpg_copy_pad(ma_src_ + ma_slen_, %uu, p_%s + ai_ * %uu); ma_slen_ += %uu;\n",
                          selen, scn, scap, selen);
            } else {
                eb_printf(o, "rpg_copy_pad(ma_src_ + ma_slen_, %uu, %s%s[ai_]); ma_slen_ += %uu;\n",
                          selen, slv != NULL ? "l_" : "ctx->g_", scn, selen);
            }
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
        } else if (src != NULL) {
            unsigned flen = (src->kind == IBMI_IR_EXPR_STR_LIT) ? 0u
                          : (src->type.length > 0u ? src->type.length : 0u);
            em_indent(o, depth + 1);
            eb_append(o, "{ const char *ms_ = ");
            em_emit_expr(ec, src, o);
            eb_append(o, "; if (ms_ == NULL) ms_ = \"\";\n");
            em_indent(o, depth + 2);
            if (flen > 0u && src->type.kind == IBMI_IR_TY_CHAR) {
                eb_printf(o, "ma_slen_ = %uu < sizeof(ma_src_) - 1u ? %uu : sizeof(ma_src_) - 1u; rpg_copy_pad(ma_src_, ma_slen_, ms_);\n", flen, flen);
            } else {
                eb_append(o, "ma_slen_ = strlen(ms_); if (ma_slen_ >= sizeof(ma_src_)) ma_slen_ = sizeof(ma_src_) - 1u; memcpy(ma_src_, ms_, ma_slen_);\n");
            }
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
        }
        em_indent(o, depth + 1);
        eb_append(o, "ma_src_[ma_slen_] = '\\0';\n");

        /* 2. Scatter into destination (array or scalar string) */
        if (dst_ds_arr) {
            uint32_t ddim = dbref.field->dim;
            uint32_t delen = dbref.field->byte_len > 0u ? dbref.field->byte_len : 1u;
            uint32_t dstride = dbref.field->array_stride > 0u ? dbref.field->array_stride : delen;
            EmitBuf draw_b, doff_b;
            EmByteDsRef base_ref = dbref;
            base_ref.fld_index = NULL;
            base_ref.path_indices[base_ref.n_path - 1u] = NULL;
            eb_init(&draw_b); eb_init(&doff_b);
            em_emit_ds_raw_ptr(ec, &base_ref, &draw_b);
            em_emit_ds_field_off(ec, &base_ref, &doff_b);
            em_indent(o, depth + 1);
            eb_append(o, "size_t ma_di0_ = ");
            if (dbref.fld_index != NULL) {
                eb_append(o, "rpg_arr_idx(");
                em_emit_expr(ec, dbref.fld_index, o);
                eb_printf(o, ", %uu);\n", ddim);
            } else {
                eb_append(o, "0u;\n");
            }
            em_indent(o, depth + 1);
            eb_printf(o, "for (size_t ai_ = ma_di0_, pos_ = 0u; ai_ < %uu; ai_++, pos_ += %uu) {\n", ddim, delen);
            em_indent(o, depth + 2);
            eb_printf(o, "char piece_[%u];\n", delen + 1u);
            em_indent(o, depth + 2);
            eb_printf(o, "if (ma_fig_) { memset(piece_, ma_fch_, %uu); piece_[%uu] = '\\0'; ibmi_rt_ds_set_char(%s, %uu, (size_t)(%s) + ai_ * %uu, %uu, piece_); }\n",
                      delen, delen, draw_b.data, dbref.ds->byte_size, doff_b.data, dstride, delen);
            em_indent(o, depth + 2);
            eb_printf(o, "else if (pos_ < ma_slen_) { size_t rem_ = ma_slen_ - pos_; size_t cp_ = rem_ < %uu ? rem_ : %uu;\n", delen, delen);
            em_indent(o, depth + 3);
            if (!pad_p) {
                eb_printf(o, "const char *cur_ = rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, (size_t)(%s) + ai_ * %uu, %uu); rpg_copy_pad(piece_, %uu, cur_);\n",
                          draw_b.data, dbref.ds->byte_size, doff_b.data, dstride, delen, delen);
            } else {
                eb_printf(o, "memset(piece_, ' ', %uu);\n", delen);
            }
            em_indent(o, depth + 3);
            eb_printf(o, "memcpy(piece_, ma_src_ + pos_, cp_); piece_[%uu] = '\\0'; ibmi_rt_ds_set_char(%s, %uu, (size_t)(%s) + ai_ * %uu, %uu, piece_); }\n",
                      delen, draw_b.data, dbref.ds->byte_size, doff_b.data, dstride, delen);
            if (pad_p) {
                em_indent(o, depth + 2);
                eb_printf(o, "else { ibmi_rt_ds_set_char(%s, %uu, (size_t)(%s) + ai_ * %uu, %uu, \"\"); }\n",
                          draw_b.data, dbref.ds->byte_size, doff_b.data, dstride, delen);
            }
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
            eb_free(&doff_b); eb_free(&draw_b);
        } else if (dst_var_arr && ibmi_ir_type_is_string(&dv->type)) {
            uint32_t ddim = dv->dim;
            uint32_t delen = dv->type.length > 0u ? dv->type.length : 1u;
            unsigned dcap = delen + 1u;
            char dcn[96], delem[192];
            em_c_ident(dv->name, dcn, sizeof(dcn));
            if (dlv != NULL && dlv->is_param) snprintf(delem, sizeof(delem), "(p_%s + ai_ * %uu)", dcn, dcap);
            else snprintf(delem, sizeof(delem), "%s%s[ai_]", dlv != NULL ? "l_" : "ctx->g_", dcn);
            em_indent(o, depth + 1);
            eb_append(o, "size_t ma_di0_ = ");
            if (dst->u.var.index != NULL) {
                eb_append(o, "rpg_arr_idx(");
                em_emit_expr(ec, dst->u.var.index, o);
                eb_printf(o, ", %uu);\n", ddim);
            } else {
                eb_append(o, "0u;\n");
            }
            em_indent(o, depth + 1);
            eb_printf(o, "for (size_t ai_ = ma_di0_, pos_ = 0u; ai_ < %uu; ai_++, pos_ += %uu) {\n", ddim, delen);
            em_indent(o, depth + 2);
            eb_printf(o, "if (ma_fig_) { if (ma_fch_ == ' ') rpg_str_assign(%s, %uu, \"\"); else { char pf_[%u]; memset(pf_, ma_fch_, %uu); pf_[%uu] = '\\0'; rpg_str_assign(%s, %uu, pf_); } }\n",
                      delem, dcap, delen + 1u, delen, delen, delem, dcap);
            em_indent(o, depth + 2);
            eb_printf(o, "else if (pos_ < ma_slen_) { size_t rem_ = ma_slen_ - pos_; size_t cp_ = rem_ < %uu ? rem_ : %uu; char piece_[%u];\n",
                      delen, delen, delen + 1u);
            em_indent(o, depth + 3);
            if (!pad_p) {
                eb_printf(o, "rpg_copy_pad(piece_, %uu, %s); memcpy(piece_, ma_src_ + pos_, cp_); piece_[%uu] = '\\0'; rpg_str_assign(%s, %uu, piece_); }\n",
                          delen, delem, delen, delem, dcap);
            } else {
                eb_printf(o, "memcpy(piece_, ma_src_ + pos_, cp_); piece_[cp_] = '\\0'; rpg_str_assign(%s, %uu, piece_); }\n",
                          delem, dcap);
            }
            if (pad_p) {
                em_indent(o, depth + 2);
                eb_printf(o, "else { rpg_str_assign(%s, %uu, \"\"); }\n", delem, dcap);
            }
            em_indent(o, depth + 1);
            eb_append(o, "}\n");
        } else if (dst != NULL) {
            EmByteDsRef dsb;
            if (em_resolve_byte_ds(ec, dst, &dsb) && dsb.field != NULL) {
                EmitBuf draw_b, doff_b;
                uint32_t flen = dsb.field->byte_len > 0u ? dsb.field->byte_len : 1u;
                eb_init(&draw_b); eb_init(&doff_b);
                em_emit_ds_raw_ptr(ec, &dsb, &draw_b);
                em_emit_ds_field_off(ec, &dsb, &doff_b);
                em_indent(o, depth + 1);
                eb_printf(o, "if (ma_fig_) { char pf_[%u]; memset(pf_, ma_fch_, %uu); pf_[%uu] = '\\0'; ibmi_rt_ds_set_char(%s, %uu, %s, %uu, pf_); }\n",
                          flen + 1u, flen, flen, draw_b.data, dsb.ds->byte_size, doff_b.data, flen);
                em_indent(o, depth + 1);
                if (pad_p) {
                    eb_printf(o, "else { ibmi_rt_ds_set_char(%s, %uu, %s, %uu, ma_src_); }\n",
                              draw_b.data, dsb.ds->byte_size, doff_b.data, flen);
                } else {
                    eb_printf(o, "else { char ra_[%u]; rpg_str_assign(ra_, sizeof(ra_), rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu)); rpg_str_move_l(ra_, sizeof(ra_), ma_src_); ibmi_rt_ds_set_char(%s, %uu, %s, %uu, ra_); }\n",
                              flen + 1u, draw_b.data, dsb.ds->byte_size, doff_b.data, flen,
                              draw_b.data, dsb.ds->byte_size, doff_b.data, flen);
                }
                eb_free(&doff_b); eb_free(&draw_b);
            } else {
                int is_s = 0, is_ic = 0;
                size_t cap = 0u;
                EmitBuf dlv_b;
                eb_init(&dlv_b);
                em_emit_lvalue(ec, dst, &dlv_b, &is_s, &is_ic, &cap);
                em_indent(o, depth + 1);
                if (cap == 0u) cap = dst->type.length > 0u ? (size_t)dst->type.length + 1u : 256u;
                eb_printf(o, "if (ma_fig_) { if (ma_fch_ == ' ') rpg_str_assign(%s, %zuu, \"\"); else { char pf_[%zu]; memset(pf_, ma_fch_, %zuu); pf_[%zuu] = '\\0'; rpg_str_assign(%s, %zuu, pf_); } }\n",
                          dlv_b.data, cap, cap, cap - 1u, cap - 1u, dlv_b.data, cap);
                em_indent(o, depth + 1);
                eb_printf(o, "else { %s(%s, %zuu, ma_src_); }\n",
                          pad_p ? "rpg_str_assign" : "rpg_str_move_l", dlv_b.data, cap);
                eb_free(&dlv_b);
            }
        }
        em_indent(o, depth);
        eb_append(o, "}\n");
        break;
    }
    case IBMI_IR_STMT_MONITOR: {
        unsigned mid = ++ec->tmp_seq;
        unsigned prev_id = ec->monitor_id;
        int has_catch_all = 0;
        ec->monitor_depth++;
        ec->monitor_id = mid;
        em_indent(o, depth);
        eb_append(o, "{\n");
        em_indent(o, depth + 1);
        eb_append(o, "ctx->last_error = 0; ctx->last_status = 0; ctx->err_raised = 0; ctx->mon_active++;\n");
        em_emit_stmt_list(ec, &s->u.monitor.try_body, depth + 1);
        ec->monitor_depth--;
        ec->monitor_id = prev_id;
        em_indent(o, depth);
        eb_printf(o, "if (0) goto rpg_mon_%u;\n", mid);
        em_indent(o, depth);
        eb_printf(o, "rpg_mon_%u:\n", mid);
        em_indent(o, depth + 1);
        eb_append(o, "if (ctx->mon_active > 0) ctx->mon_active--;\n");
        em_indent(o, depth + 1);
        eb_append(o, "if (ctx->err_raised) {\n");
        em_indent(o, depth + 2);
        eb_append(o, "int mstat_ = ctx->last_status; ctx->last_error = 0; ctx->err_raised = 0; (void)mstat_;\n");
        for (i = 0u; i < s->u.monitor.n_handlers; i++) {
            const IbmiIrOnError *h = &s->u.monitor.handlers[i];
            em_indent(o, depth + 2);
            if (h->n_codes == 0u) {
                has_catch_all = 1;
                eb_append(o, i == 0u ? "if (1) {\n" : "} else {\n");
            } else {
                size_t k;
                eb_append(o, i == 0u ? "if (" : "} else if (");
                for (k = 0u; k < h->n_codes; k++) {
                    if (k > 0u) eb_append(o, " || ");
                    eb_printf(o, "mstat_ == %d", h->codes[k]);
                }
                eb_append(o, ") {\n");
            }
            em_emit_stmt_list(ec, &h->body, depth + 3);
        }
        if (s->u.monitor.n_handlers > 0u) {
            if (!has_catch_all) {
                em_indent(o, depth + 2);
                eb_append(o, "} else {\n");
                em_indent(o, depth + 3);
                eb_append(o, "ctx->last_error = 1; ctx->last_status = mstat_; ctx->err_raised = 1;\n");
                em_emit_err_check(ec, o, depth + 3, 0);
            }
            em_indent(o, depth + 2);
            eb_append(o, "}\n");
        } else {
            em_indent(o, depth + 2);
            eb_append(o, "ctx->last_error = 1; ctx->last_status = mstat_; ctx->err_raised = 1;\n");
            em_emit_err_check(ec, o, depth + 2, 0);
        }
        em_indent(o, depth + 1);
        eb_append(o, "}\n");
        em_indent(o, depth);
        eb_append(o, "}\n");
        break;
    }
    case IBMI_IR_STMT_CALL: {
        const IbmiIrProto *pr = ibmi_ir_find_proto(ec->m, s->u.call.callee);
        if (s->u.call.is_dynamic_pgm || (pr != NULL && pr->ext_kind == IBMI_IR_EXT_PGM)) {
            em_emit_extpgm_call(ec, s, pr, depth);
        } else {
            em_indent(o, depth);
            eb_append(o, "(void)");
            em_emit_call_expr(ec, s->u.call.callee, s->u.call.args, s->u.call.n_args, o);
            eb_append(o, ";\n");
            em_emit_err_check(ec, o, depth, s->u.call.err_ext);
        }
        break;
    }
    case IBMI_IR_STMT_DSPLY:
        em_indent(o, depth);
        if (em_is_str_or_ds(&s->u.dsply.expr->type)) {
            eb_append(o, "(void)ibmi_rt_dsply(ctx->job, ");
            em_emit_expr(ec, s->u.dsply.expr, o);
            eb_append(o, ");\n");
        } else {
            eb_append(o, "(void)ibmi_rt_dsply(ctx->job, rpg_fmt_num(&ctx->sb, ");
            em_emit_expr(ec, s->u.dsply.expr, o);
            eb_printf(o, ", %uu));\n", s->u.dsply.expr->type.scale);
        }
        break;
    case IBMI_IR_STMT_RETURN:
        em_indent(o, depth);
        if (ec->monitor_depth > 0) {
            eb_printf(o, "ctx->mon_active -= %d; if (ctx->mon_active < 0) ctx->mon_active = 0; ",
                      ec->monitor_depth);
        }
        if (ec->in_main_subr) {
            eb_append(o, "return;\n");
        } else if (ec->proc == NULL || ec->proc->is_main) {
            eb_append(o, "goto rpg_exit;\n");
        } else if (ec->proc->ret_type.kind == IBMI_IR_TY_VOID) {
            eb_append(o, "return;\n");
        } else if (ec->proc->ret_type.kind == IBMI_IR_TY_DS) {
            EmByteDsRef rbref;
            if (s->u.ret.expr != NULL && em_resolve_byte_ds(ec, s->u.ret.expr, &rbref) && rbref.field == NULL) {
                EmitBuf raw_b;
                eb_init(&raw_b);
                em_emit_ds_raw_ptr(ec, &rbref, &raw_b);
                eb_printf(o, "{ size_t n_ = %uu; if (ret_cap < n_) n_ = ret_cap; if (ret_buf != NULL) memcpy(ret_buf, %s, n_); } return ret_buf;\n",
                          rbref.ds->byte_size, raw_b.data);
                eb_free(&raw_b);
            } else if (s->u.ret.expr != NULL && s->u.ret.expr->type.kind == IBMI_IR_TY_DS) {
                const IbmiIrDs *ret_ds = ibmi_ir_find_ds(ec->m, ec->proc, ec->proc->ret_type.ds_name);
                const IbmiIrDs *expr_ds = (s->u.ret.expr->type.ds_name[0] != '\0')
                                        ? ibmi_ir_find_ds(ec->m, ec->proc, s->u.ret.expr->type.ds_name)
                                        : NULL;
                uint32_t ret_sz, src_sz;
                if (ret_ds == NULL) ret_ds = ibmi_ir_find_ds(ec->m, NULL, ec->proc->ret_type.ds_name);
                if (expr_ds == NULL && s->u.ret.expr->type.ds_name[0] != '\0') {
                    expr_ds = ibmi_ir_find_ds(ec->m, NULL, s->u.ret.expr->type.ds_name);
                }
                ret_sz = (ret_ds != NULL && ret_ds->byte_size > 0u) ? ret_ds->byte_size
                       : (ec->proc->ret_type.length > 0u ? ec->proc->ret_type.length : 1024u);
                src_sz = (expr_ds != NULL && expr_ds->byte_size > 0u) ? expr_ds->byte_size
                       : (s->u.ret.expr->type.length > 0u ? s->u.ret.expr->type.length : ret_sz);
                eb_printf(o, "{ const char *rsrc_ = ");
                em_emit_expr(ec, s->u.ret.expr, o);
                eb_printf(o, "; size_t rn_ = %uu, sn_ = %uu; if (ret_cap < rn_) rn_ = ret_cap; "
                             "if (sn_ > rn_) sn_ = rn_; if (ret_buf != NULL) { "
                             "if (rsrc_ != NULL && sn_ > 0u) memcpy(ret_buf, rsrc_, sn_); "
                             "if (rn_ > sn_) memset(ret_buf + sn_, 0x40, rn_ - sn_); } } return ret_buf;\n",
                          ret_sz, src_sz);
            } else {
                eb_append(o, "rpg_str_assign(ret_buf, ret_cap, ");
                if (s->u.ret.expr != NULL) em_emit_expr(ec, s->u.ret.expr, o);
                else eb_append(o, "\"\"");
                eb_append(o, "); return ret_buf;\n");
            }
        } else if (ibmi_ir_type_is_string(&ec->proc->ret_type)) {
            eb_append(o, "rpg_str_assign(ret_buf, ret_cap, ");
            if (s->u.ret.expr != NULL) em_emit_expr(ec, s->u.ret.expr, o);
            else eb_append(o, "\"\"");
            eb_append(o, "); return ret_buf;\n");
        } else {
            eb_append(o, "return ");
            if (s->u.ret.expr != NULL) {
                em_emit_rescaled(ec, s->u.ret.expr, ec->proc->ret_type.scale, 0, o);
            } else {
                eb_append(o, "0LL");
            }
            eb_append(o, ";\n");
        }
        break;
    case IBMI_IR_STMT_CLEAR:
    case IBMI_IR_STMT_RESET: {
        int is_fmt = 0;
        const IbmiIrFile *f = ibmi_ir_find_file_by_target(ec->m, s->u.clear_reset.target, &is_fmt);
        const IbmiIrDs *ds = ibmi_ir_find_ds(ec->m, ec->proc, s->u.clear_reset.target);
        const IbmiIrVar *v = ibmi_ir_find_var(ec->m, ec->proc, s->u.clear_reset.target);
        char cn[96];

        if (s->u.clear_reset.target_expr != NULL) {
            EmByteDsRef bref;
            if (em_resolve_byte_ds(ec, s->u.clear_reset.target_expr, &bref)) {
                EmitBuf raw_b;
                eb_init(&raw_b);
                em_emit_ds_raw_ptr(ec, &bref, &raw_b);
                if (bref.field == NULL) {
                    if (s->kind == IBMI_IR_STMT_RESET) {
                        em_emit_ds_init_fields(ec, bref.ds, raw_b.data, depth);
                    } else {
                        em_indent(o, depth);
                        eb_printf(o, "ibmi_rt_ds_clear(%s, %uu);\n", raw_b.data, bref.ds->byte_size);
                    }
                } else {
                    EmitBuf off_b;
                    eb_init(&off_b);
                    em_emit_ds_field_off(ec, &bref, &off_b);
                    if (bref.field->type.kind == IBMI_IR_TY_DS) {
                        const IbmiIrDs *sub_ds = ibmi_ir_find_ds(ec->m, ec->proc, bref.field->type.ds_name);
                        char sub_raw[256];
                        snprintf(sub_raw, sizeof(sub_raw), "(%s + (%s))", raw_b.data, off_b.data);
                        if (s->kind == IBMI_IR_STMT_RESET && sub_ds != NULL) {
                            em_emit_ds_init_fields(ec, sub_ds, sub_raw, depth);
                        } else {
                            em_indent(o, depth);
                            eb_printf(o, "ibmi_rt_ds_clear(%s, %uu);\n", sub_raw, bref.field->byte_len);
                            if (sub_ds != NULL) {
                                size_t sfi;
                                for (sfi = 0u; sfi < sub_ds->n_fields; sfi++) {
                                    const IbmiIrDsField *sf = &sub_ds->fields[sfi];
                                    if (ibmi_ir_type_is_numeric(&sf->type)) {
                                        char sf_off[64];
                                        snprintf(sf_off, sizeof(sf_off), "(size_t)%uu", sf->byte_offset);
                                        em_indent(o, depth);
                                        em_emit_byte_ds_set_val(sub_raw, sub_ds->byte_size, sf_off, sf, "0LL", o);
                                    }
                                }
                            }
                        }
                    } else {
                        em_indent(o, depth);
                        em_emit_byte_ds_set_val(raw_b.data, bref.ds->byte_size, off_b.data, bref.field,
                                                ibmi_ir_type_is_string(&bref.field->type) ? "\"\"" : "0LL", o);
                    }
                    eb_free(&off_b);
                }
                eb_free(&raw_b);
                break;
            }
        }

        if (f != NULL) {
            size_t fi;
            em_c_ident(f->name, cn, sizeof(cn));
            if (f->kind == IBMI_IR_FILE_DISK) {
                em_indent(o, depth);
                eb_printf(o, "(void)ibmi_rt_file_clear_rec(&ctx->f_%s);\n", cn);
            } else if (f->kind == IBMI_IR_FILE_PRINTER) {
                em_indent(o, depth);
                eb_printf(o, "ibmi_rt_prtf_clear_fields(&ctx->p_%s);\n", cn);
            }
            for (fi = 0u; fi < f->n_fields; fi++) {
                if ((f->kind == IBMI_IR_FILE_WORKSTN || f->kind == IBMI_IR_FILE_PRINTER) && is_fmt
                        && !em_eq_ci(f->fields[fi].fmt_name, s->u.clear_reset.target)) {
                    continue;
                }
                {
                    const IbmiIrVar *fv = ibmi_ir_find_var(ec->m, NULL, f->fields[fi].name);
                    if (fv != NULL) {
                        char fvn[96];
                        em_c_ident(fv->name, fvn, sizeof(fvn));
                        em_indent(o, depth);
                        if (ibmi_ir_type_is_string(&fv->type)) {
                            eb_printf(o, "ctx->g_%s[0] = '\\0';\n", fvn);
                        } else {
                            eb_printf(o, "ctx->g_%s = 0LL;\n", fvn);
                        }
                    }
                }
            }
        } else if (ds != NULL) {
            em_c_ident(ds->name, cn, sizeof(cn));
            if (ds->is_indds) {
                em_indent(o, depth);
                eb_append(o, "memset(ctx->inds, '0', 99u);\n");
            } else if (ds->is_byte_backed) {
                const IbmiIrDs *lds = em_find_local_ds(ec->proc, ds->name);
                const char *pfx = (lds != NULL) ? "l_" : "ctx->";
                char raw_expr[160];
                if (ds->dim > 0u) {
                    em_indent(o, depth);
                    eb_printf(o, "for (size_t dsi_ = 0u; dsi_ < %uu; dsi_++) {\n", ds->dim);
                    snprintf(raw_expr, sizeof(raw_expr), "%sds_%s[dsi_].raw", pfx, cn);
                    if (s->kind == IBMI_IR_STMT_RESET) {
                        em_emit_ds_init_fields(ec, ds, raw_expr, depth + 1);
                    } else {
                        em_emit_ds_clear_fields(ds, raw_expr, ds->byte_size, depth + 1, o);
                    }
                    em_indent(o, depth);
                    eb_append(o, "}\n");
                } else {
                    snprintf(raw_expr, sizeof(raw_expr), "%sds_%s.raw", pfx, cn);
                    if (s->kind == IBMI_IR_STMT_RESET) {
                        em_emit_ds_init_fields(ec, ds, raw_expr, depth);
                    } else {
                        em_emit_ds_clear_fields(ds, raw_expr, ds->byte_size, depth, o);
                    }
                }
            } else {
                const IbmiIrDs *lds = em_find_local_ds(ec->proc, ds->name);
                em_indent(o, depth);
                eb_printf(o, "memset(&%sds_%s, 0, sizeof(%sds_%s));\n",
                          lds != NULL ? "l_" : "ctx->", cn,
                          lds != NULL ? "l_" : "ctx->", cn);
            }
        } else if (v != NULL) {
            if (v->is_param && v->type.kind == IBMI_IR_TY_DS) {
                const IbmiIrDs *pds = (v->type.ds_name[0] != '\0')
                    ? ibmi_ir_find_ds(ec->m, ec->proc, v->type.ds_name) : NULL;
                em_c_ident(v->name, cn, sizeof(cn));
                if (pds != NULL && pds->is_byte_backed && pds->byte_size > 0u) {
                    char raw_p[128];
                    snprintf(raw_p, sizeof(raw_p), "(uint8_t *)p_%s", cn);
                    em_emit_ds_clear_fields(pds, raw_p, pds->byte_size, depth, o);
                } else {
                    em_indent(o, depth);
                    eb_printf(o, "ibmi_rt_ds_clear((uint8_t *)p_%s, p_%s_cap);\n", cn, cn);
                }
                break;
            }
            if (v->is_ds_alias && v->indds_pos >= 1u && v->indds_pos <= 99u) {
                unsigned start_i = (unsigned)(v->indds_pos - 1u);
                unsigned span = (ibmi_ir_type_is_string(&v->type) && v->type.length > 0u)
                                ? v->type.length : 1u;
                unsigned end_i = start_i + span;
                if (end_i > 99u) end_i = 99u;
                em_indent(o, depth);
                if (end_i - start_i <= 1u) {
                    eb_printf(o, "ctx->inds[%u] = 0;\n", start_i);
                } else {
                    eb_printf(o, "for (size_t ii_ = %uu; ii_ < %uu; ii_++) ctx->inds[ii_] = 0;\n",
                              start_i, end_i);
                }
                break;
            }
            if (v->is_ds_alias && v->parent_ds[0] != '\0' && v->indds_pos == 0u) {
                const IbmiIrVar *lv = em_find_local_var(ec->proc, v->name);
                const IbmiIrDs *pds = (lv != NULL) ? em_find_local_ds(ec->proc, v->parent_ds) : NULL;
                int is_loc = (pds != NULL);
                if (pds == NULL) pds = ibmi_ir_find_ds(ec->m, NULL, v->parent_ds);
                if (pds != NULL && pds->is_byte_backed) {
                    const IbmiIrDsField *f = em_find_ds_field_ci(pds, v->name);
                    if (f != NULL) {
                        char pcn[96], raw_expr[160], off_expr[128];
                        em_c_ident(pds->name, pcn, sizeof(pcn));
                        snprintf(raw_expr, sizeof(raw_expr), "%sds_%s.raw", is_loc ? "l_" : "ctx->", pcn);
                        if (f->dim > 0u) {
                            em_indent(o, depth);
                            eb_printf(o, "for (size_t fi_ = 0u; fi_ < %uu; fi_++) {\n", f->dim);
                            snprintf(off_expr, sizeof(off_expr), "((size_t)%uu + fi_ * (size_t)%uu)",
                                     f->byte_offset, f->byte_len > 0u ? f->byte_len : 1u);
                            em_indent(o, depth + 1);
                            em_emit_byte_ds_set_val(raw_expr, pds->byte_size, off_expr, f,
                                                    ibmi_ir_type_is_string(&f->type) ? "\"\"" : "0LL", o);
                            em_indent(o, depth);
                            eb_append(o, "}\n");
                        } else {
                            snprintf(off_expr, sizeof(off_expr), "(size_t)%uu", f->byte_offset);
                            em_indent(o, depth);
                            em_emit_byte_ds_set_val(raw_expr, pds->byte_size, off_expr, f,
                                                    ibmi_ir_type_is_string(&f->type) ? "\"\"" : "0LL", o);
                        }
                        break;
                    }
                }
            }
            {
                const IbmiIrVar *lv = em_find_local_var(ec->proc, v->name);
                em_c_ident(v->name, cn, sizeof(cn));
                em_indent(o, depth);
                if (lv != NULL && lv->is_param) {
                    if (lv->is_value) {
                        if (v->dim > 0u || ibmi_ir_type_is_string(&v->type)) {
                            eb_printf(o, "memset(lv_%s, 0, sizeof(lv_%s));\n", cn, cn);
                        } else {
                            eb_printf(o, "p_%s = 0LL;\n", cn);
                        }
                    } else if (!lv->is_const) {
                        if (em_is_str_or_ds(&v->type)) {
                            eb_printf(o, "memset(p_%s, 0, p_%s_cap);\n", cn, cn);
                        } else if (v->dim > 0u) {
                            eb_printf(o, "memset(p_%s, 0, (size_t)%uu * sizeof(ibmi_i128_t));\n", cn, v->dim);
                        } else {
                            eb_printf(o, "(*p_%s) = 0LL;\n", cn);
                        }
                    } else {
                        eb_append(o, "(void)0;\n");
                    }
                } else if (v->dim > 0u || ibmi_ir_type_is_string(&v->type)) {
                    eb_printf(o, "memset(%s%s, 0, sizeof(%s%s));\n",
                              lv != NULL ? "l_" : "ctx->g_", cn,
                              lv != NULL ? "l_" : "ctx->g_", cn);
                } else {
                    eb_printf(o, "%s%s = 0LL;\n", lv != NULL ? "l_" : "ctx->g_", cn);
                }
            }
        }
        break;
    }
    case IBMI_IR_STMT_FILE_IO:
        em_emit_file_io_stmt(ec, s, depth);
        break;
    case IBMI_IR_STMT_DTAARA: {
        const IbmiIrVar *v = ibmi_ir_find_var(ec->m, ec->proc, s->u.dtaara.var_name);
        const IbmiIrDs *ds = ibmi_ir_find_ds(ec->m, ec->proc, s->u.dtaara.var_name);
        const char *dname = (v != NULL && v->dtaara_name[0] != '\0')
                            ? v->dtaara_name : s->u.dtaara.var_name;
        const IbmiIrVar *lv = em_find_local_var(ec->proc, s->u.dtaara.var_name);
        char cn[96];
        em_c_ident(s->u.dtaara.var_name, cn, sizeof(cn));
        em_indent(o, depth);
        eb_append(o, "{ char dae_[256]; ");
        if (ds != NULL && ds->is_byte_backed) {
            const IbmiIrDs *lds = em_find_local_ds(ec->proc, ds->name);
            const char *pfx = (lds != NULL) ? "l_" : "ctx->";
            if (s->u.dtaara.is_out) {
                eb_append(o, "(void)ibmi_rt_dtaara_out(ctx->job, NULL, ");
                eb_append_cstr(o, dname);
                eb_printf(o, ", rpg_ds_to_str_tmp(&ctx->sb, %sds_%s.raw, %uu), dae_, sizeof(dae_));",
                          pfx, cn, ds->byte_size);
            } else {
                eb_printf(o, "char dab_[%u]; dab_[0] = '\\0'; (void)ibmi_rt_dtaara_in(ctx->job, NULL, ",
                          ds->byte_size + 1u);
                eb_append_cstr(o, dname);
                eb_printf(o, ", dab_, sizeof(dab_), dae_, sizeof(dae_)); "
                             "ibmi_rt_ds_from_str(%sds_%s.raw, %uu, dab_);",
                          pfx, cn, ds->byte_size);
            }
        } else if (v != NULL && ibmi_ir_type_is_numeric(&v->type)) {
            if (s->u.dtaara.is_out) {
                eb_append(o, "(void)ibmi_rt_dtaara_out_num128(ctx->job, NULL, ");
                eb_append_cstr(o, dname);
                eb_printf(o, ", %s%s, %uu, dae_, sizeof(dae_));",
                          lv != NULL ? "l_" : "ctx->g_", cn, v->type.scale);
            } else {
                eb_append(o, "(void)ibmi_rt_dtaara_in_num128(ctx->job, NULL, ");
                eb_append_cstr(o, dname);
                eb_printf(o, ", %uu, &%s%s, dae_, sizeof(dae_));",
                          v->type.scale, lv != NULL ? "l_" : "ctx->g_", cn);
            }
        } else {
            if (s->u.dtaara.is_out) {
                eb_append(o, "(void)ibmi_rt_dtaara_out(ctx->job, NULL, ");
                eb_append_cstr(o, dname);
                eb_printf(o, ", %s%s, dae_, sizeof(dae_));",
                          lv != NULL ? "l_" : "ctx->g_", cn);
            } else {
                eb_append(o, "(void)ibmi_rt_dtaara_in(ctx->job, NULL, ");
                eb_append_cstr(o, dname);
                eb_printf(o, ", %s%s, sizeof(%s%s), dae_, sizeof(dae_));",
                          lv != NULL ? "l_" : "ctx->g_", cn,
                          lv != NULL ? "l_" : "ctx->g_", cn);
            }
        }
        eb_append(o, " }\n");
        break;
    }
    case IBMI_IR_STMT_SQL:
        em_emit_sql_stmt(ec, s, depth);
        break;
    case IBMI_IR_STMT_COMMIT:
    case IBMI_IR_STMT_ROLBK: {
        int is_rolbk = (s->kind == IBMI_IR_STMT_ROLBK);
        em_indent(o, depth);
        eb_printf(o, "{ char cmte_[256]; if (ibmi_rt_%s(ctx->job, cmte_, sizeof(cmte_)) != 0) { "
                     "ctx->last_error = 1; ctx->last_status = 805; } else { "
                     "ctx->last_error = 0; ctx->last_status = 0; } }\n",
                  is_rolbk ? "rolbk" : "commit");
        if (ec->monitor_depth > 0 && !s->u.cmt.err_ext) {
            em_indent(o, depth);
            eb_printf(o, "if (ctx->last_error) { ctx->err_raised = 1; goto rpg_mon_%u; }\n", ec->monitor_id);
        }
        break;
    }
    case IBMI_IR_STMT_SND_MSG: {
        const char *mt = s->u.snd_msg.msg_type[0] ? s->u.snd_msg.msg_type : "*INFO";
        em_indent(o, depth);
        eb_append(o, "{ const char *sm_ = ");
        if (s->u.snd_msg.expr != NULL) {
            if (ibmi_ir_type_is_string(&s->u.snd_msg.expr->type)) {
                em_emit_expr(ec, s->u.snd_msg.expr, o);
            } else {
                eb_append(o, "rpg_fmt_num(&ctx->sb, ");
                em_emit_expr(ec, s->u.snd_msg.expr, o);
                eb_printf(o, ", %uu)", s->u.snd_msg.expr->type.scale);
            }
        } else {
            eb_append(o, "\"\"");
        }
        eb_append(o, "; (void)ibmi_msgq_send(&ctx->job->msgq, \"CPF9898\", \"QCPFMSG\", \"QSYS\", ");
        eb_append_cstr(o, mt);
        eb_append(o, ", \"*EXT\", 0, (const uint8_t *)sm_, (uint32_t)strlen(sm_), NULL); ");
        if (em_eq_ci(mt, "*ESCAPE")) {
            eb_append(o, "ctx->last_error = 1; ctx->last_status = 9999; ctx->err_raised = 1; ");
        }
        eb_append(o, "}\n");
        if (em_eq_ci(mt, "*ESCAPE")) {
            em_emit_err_check(ec, o, depth, 0);
        }
        break;
    }
    default:
        break;
    }
}

static void em_emit_stmt_list(EmitCtx *ec, const IbmiIrStmtList *list, int depth)
{
    size_t i;
    for (i = 0u; i < list->count; i++) {
        em_emit_stmt(ec, list->items[i], depth);
    }
}

/* =========================================================================
 * Section 4: Declarations, Sync Helpers, Procedures & Main Entry
 * ========================================================================= */

static void em_emit_preamble(EmitBuf *o)
{
    eb_append(o,
        "/* Auto-generated by ibmic Step 3C C11 Backend (stateless, zero mutable globals) */\n"
        "#define _POSIX_C_SOURCE 200809L\n"
        "#include \"ibmi_ile_rt.h\"\n"
        "#include <ctype.h>\n"
        "#include <inttypes.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n\n"
        "#define RPG_SBUF_CAP 1024u\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "#define RPG_MAYBE_UNUSED __attribute__((unused))\n"
        "#else\n"
        "#define RPG_MAYBE_UNUSED\n"
        "#endif\n\n"
        "typedef struct {\n"
        "    char slots[128][RPG_SBUF_CAP];\n"
        "    unsigned idx;\n"
        "    char *big_slots[64];\n"
        "    size_t big_caps[64];\n"
        "    unsigned big_idx;\n"
        "} RpgStrPool;\n\n"
        "static char *rpg_sbuf_next(RpgStrPool *p) {\n"
        "    char *s = p->slots[p->idx++ & 127u];\n"
        "    s[0] = '\\0';\n"
        "    return s;\n"
        "}\n"
        "static char *rpg_sbuf_alloc(RpgStrPool *p, size_t need_cap) {\n"
        "    unsigned sl;\n"
        "    if (need_cap <= RPG_SBUF_CAP) {\n"
        "        char *s = rpg_sbuf_next(p);\n"
        "        memset(s, 0, need_cap);\n"
        "        return s;\n"
        "    }\n"
        "    sl = p->big_idx++ & 63u;\n"
        "    if (p->big_caps[sl] < need_cap) {\n"
        "        char *nb = (char *)realloc(p->big_slots[sl], need_cap);\n"
        "        if (nb == NULL) return NULL;\n"
        "        p->big_slots[sl] = nb;\n"
        "        p->big_caps[sl] = need_cap;\n"
        "    }\n"
        "    memset(p->big_slots[sl], 0, need_cap);\n"
        "    return p->big_slots[sl];\n"
        "}\n"
        "static void rpg_sbuf_free(RpgStrPool *p) {\n"
        "    size_t i;\n"
        "    if (p == NULL) return;\n"
        "    for (i = 0u; i < 64u; i++) {\n"
        "        free(p->big_slots[i]);\n"
        "        p->big_slots[i] = NULL;\n"
        "        p->big_caps[i] = 0u;\n"
        "    }\n"
        "    p->big_idx = 0u;\n"
        "}\n"
        "static const char *rpg_ds_get_str_tmp(RpgStrPool *p, const uint8_t *raw,\n"
        "                                      size_t raw_len, size_t off, size_t flen) {\n"
        "    size_t need = flen + 1u;\n"
        "    char *b = rpg_sbuf_alloc(p, need);\n"
        "    ibmi_rt_ds_get_char(raw, raw_len, off, flen, b, need > RPG_SBUF_CAP ? need : RPG_SBUF_CAP);\n"
        "    return b;\n"
        "}\n"
        "static const char *rpg_ds_get_vchar_tmp(RpgStrPool *p, const uint8_t *raw,\n"
        "                                        size_t raw_len, size_t off, size_t max_len) {\n"
        "    size_t need = max_len + 1u;\n"
        "    char *b = rpg_sbuf_alloc(p, need);\n"
        "    ibmi_rt_ds_get_varchar(raw, raw_len, off, max_len, b, need > RPG_SBUF_CAP ? need : RPG_SBUF_CAP);\n"
        "    return b;\n"
        "}\n"
        "static const char *rpg_ds_to_str_tmp(RpgStrPool *p, const uint8_t *raw,\n"
        "                                     size_t raw_len) {\n"
        "    size_t need = raw_len + 1u;\n"
        "    char *b = rpg_sbuf_alloc(p, need);\n"
        "    ibmi_rt_ds_to_str(raw, raw_len, b, need > RPG_SBUF_CAP ? need : RPG_SBUF_CAP);\n"
        "    return b;\n"
        "}\n"
        "static size_t rpg_arr_idx(ibmi_i128_t idx1, uint32_t dim) {\n"
        "    if (idx1 < 1) return 0u;\n"
        "    if (idx1 > (ibmi_i128_t)dim) return (size_t)(dim > 0u ? dim - 1u : 0u);\n"
        "    return (size_t)(idx1 - 1);\n"
        "}\n"
        "static size_t rpg_ind_idx(ibmi_i128_t idx1) {\n"
        "    if (idx1 < 1) return 0u;\n"
        "    if (idx1 > 99) return 98u;\n"
        "    return (size_t)(idx1 - 1);\n"
        "}\n"
        "static ibmi_i128_t rpg_abs(ibmi_i128_t v) {\n"
        "    if (v < 0) {\n"
        "        ibmi_u128_t mag = (ibmi_u128_t)(-(v + 1)) + (ibmi_u128_t)1u;\n"
        "        const ibmi_u128_t i128_max = (~(ibmi_u128_t)0) >> 1;\n"
        "        return (mag > i128_max) ? (ibmi_i128_t)i128_max : (ibmi_i128_t)mag;\n"
        "    }\n"
        "    return v;\n"
        "}\n"
        "static RPG_MAYBE_UNUSED ibmi_i128_t rpg_check_digits(ibmi_i128_t v, unsigned digits,\n"
        "                                                     int *err, int *status) {\n"
        "    if (digits > 0u && digits <= 38u) {\n"
        "        ibmi_u128_t mag = (v < 0) ? ((ibmi_u128_t)(-(v + 1)) + 1u) : (ibmi_u128_t)v;\n"
        "        ibmi_u128_t lim = 1u;\n"
        "        unsigned d;\n"
        "        if (digits == 38u) {\n"
        "            for (d = 0u; d < 37u; d++) lim *= 10u;\n"
        "            if (mag / 10u >= lim) { *err = 1; *status = 103; }\n"
        "        } else {\n"
        "            for (d = 0u; d < digits; d++) lim *= 10u;\n"
        "            if (mag >= lim) { *err = 1; *status = 103; }\n"
        "        }\n"
        "    }\n"
        "    return v;\n"
        "}\n"
        "static ibmi_i128_t rpg_rescale(ibmi_i128_t v, unsigned fs, unsigned ts, int ha) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    (void)ibmi_rt_dec128_rescale(v, fs, ts, ha, &out);\n"
        "    return out;\n"
        "}\n"
        "static ibmi_i128_t rpg_parse_dec(const char *s, unsigned ts) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    (void)ibmi_rt_parse_dec128(s != NULL ? s : \"\", ts, &out);\n"
        "    return out;\n"
        "}\n"
        "static ibmi_i128_t rpg_parse_dec_h(const char *s, unsigned ts) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    (void)ibmi_rt_parse_dec128_round(s != NULL ? s : \"\", ts, 1, &out);\n"
        "    return out;\n"
        "}\n"
        "static const char *rpg_fmt_num(RpgStrPool *p, ibmi_i128_t v, unsigned sc) {\n"
        "    char *b = rpg_sbuf_next(p);\n"
        "    ibmi_rt_fmt_dec128(v, sc, b, RPG_SBUF_CAP);\n"
        "    return b;\n"
        "}\n"
        "static const char *rpg_fmt_char_num(RpgStrPool *p, ibmi_i128_t v, unsigned sc) {\n"
        "    char *b = rpg_sbuf_next(p);\n"
        "    ibmi_rt_fmt_dec128(v, sc, b, RPG_SBUF_CAP);\n"
        "    if (sc > 0u) {\n"
        "        if (b[0] == '0' && b[1] == '.') memmove(b, b + 1, strlen(b));\n"
        "        else if (b[0] == '-' && b[1] == '0' && b[2] == '.') memmove(b + 1, b + 2, strlen(b + 1));\n"
        "    }\n"
        "    return b;\n"
        "}\n"
        "static const char *rpg_fmt_zdigits(RpgStrPool *p, ibmi_i128_t v, unsigned digits) {\n"
        "    char *b = rpg_sbuf_next(p);\n"
        "    unsigned __int128 m = (v < 0) ? (unsigned __int128)(-(v + 1)) + 1u : (unsigned __int128)v;\n"
        "    char tmp[64]; size_t nd = 0u, i;\n"
        "    if (digits == 0u) digits = 1u;\n"
        "    if (digits > 38u) digits = 38u;\n"
        "    for (i = 0u; i < digits; i++) { tmp[nd++] = (char)('0' + (unsigned)(m % 10u)); m /= 10u; }\n"
        "    for (i = 0u; i < nd; i++) b[i] = tmp[nd - 1u - i];\n"
        "    b[nd] = '\\0';\n"
        "    return b;\n"
        "}\n"
        "static const char *rpg_trim(RpgStrPool *p, const char *s) {\n"
        "    char *b = rpg_sbuf_next(p); ibmi_rt_trim(s ? s : \"\", b, RPG_SBUF_CAP); return b;\n"
        "}\n"
        "static const char *rpg_triml(RpgStrPool *p, const char *s) {\n"
        "    char *b = rpg_sbuf_next(p); ibmi_rt_triml(s ? s : \"\", b, RPG_SBUF_CAP); return b;\n"
        "}\n"
        "static const char *rpg_trimr(RpgStrPool *p, const char *s) {\n"
        "    char *b = rpg_sbuf_next(p); ibmi_rt_trimr(s ? s : \"\", b, RPG_SBUF_CAP); return b;\n"
        "}\n"
        "static const char *rpg_left(RpgStrPool *p, const char *s, ibmi_i128_t n) {\n"
        "    char *b = rpg_sbuf_next(p); const char *src = s ? s : \"\";\n"
        "    size_t slen = strlen(src); int64_t cnt = (int64_t)n;\n"
        "    if (cnt <= 0) { b[0] = '\\0'; return b; }\n"
        "    if ((size_t)cnt > slen) cnt = (int64_t)slen;\n"
        "    if ((size_t)cnt >= RPG_SBUF_CAP) cnt = (int64_t)(RPG_SBUF_CAP - 1u);\n"
        "    memcpy(b, src, (size_t)cnt); b[cnt] = '\\0'; return b;\n"
        "}\n"
        "static const char *rpg_right(RpgStrPool *p, const char *s, ibmi_i128_t n) {\n"
        "    char *b = rpg_sbuf_next(p); const char *src = s ? s : \"\";\n"
        "    size_t slen = strlen(src); int64_t cnt = (int64_t)n; size_t off;\n"
        "    if (cnt <= 0) { b[0] = '\\0'; return b; }\n"
        "    if ((size_t)cnt > slen) cnt = (int64_t)slen;\n"
        "    off = slen - (size_t)cnt;\n"
        "    if ((size_t)cnt >= RPG_SBUF_CAP) cnt = (int64_t)(RPG_SBUF_CAP - 1u);\n"
        "    memcpy(b, src + off, (size_t)cnt); b[cnt] = '\\0'; return b;\n"
        "}\n"
        "static ibmi_i128_t rpg_min2(ibmi_i128_t a, ibmi_i128_t b) { return a < b ? a : b; }\n"
        "static ibmi_i128_t rpg_max2(ibmi_i128_t a, ibmi_i128_t b) { return a > b ? a : b; }\n"
        "static ibmi_i128_t rpg_sqrt_i128(ibmi_i128_t v, unsigned scale) {\n"
        "    unsigned __int128 n, x, y; unsigned i;\n"
        "    if (v <= 0) return (ibmi_i128_t)0;\n"
        "    n = (unsigned __int128)v;\n"
        "    for (i = 0u; i < scale; i++) n *= 10u;\n"
        "    x = n; y = (x + 1u) >> 1;\n"
        "    while (y < x) { x = y; y = (x + n / x) >> 1; }\n"
        "    return (ibmi_i128_t)x;\n"
        "}\n"
        "static const char *rpg_editw(RpgStrPool *p, ibmi_i128_t val, unsigned digits, const char *word) {\n"
        "    char *b = rpg_sbuf_next(p); char dstr[48]; unsigned __int128 mag;\n"
        "    int neg = (val < 0); size_t wlen = word ? strlen(word) : 0u;\n"
        "    size_t slots = 0u, wi, di, suppress_end, first_nz; int has_stop = 0;\n"
        "    if (wlen >= RPG_SBUF_CAP) wlen = RPG_SBUF_CAP - 1u;\n"
        "    suppress_end = wlen;\n"
        "    mag = neg ? (unsigned __int128)(-(val + 1)) + 1u : (unsigned __int128)val;\n"
        "    if (digits == 0u || digits > 38u) digits = 15u;\n"
        "    for (wi = 0u; wi < wlen; wi++) {\n"
        "        if (word[wi] == ' ' || word[wi] == '0') slots++;\n"
        "        if ((word[wi] == '0' || word[wi] == '*') && !has_stop) { suppress_end = wi + 1u; has_stop = 1; }\n"
        "    }\n"
        "    if (slots == 0u) slots = digits;\n"
        "    if (slots > 38u) slots = 38u;\n"
        "    for (di = slots; di > 0u; di--) { dstr[di - 1u] = (char)('0' + (unsigned)(mag % 10u)); mag /= 10u; }\n"
        "    dstr[slots] = '\\0';\n"
        "    first_nz = 0u;\n"
        "    while (first_nz < slots && dstr[first_nz] == '0') first_nz++;\n"
        "    di = 0u;\n"
        "    for (wi = 0u; wi < wlen; wi++) {\n"
        "        char ch = word[wi];\n"
        "        if (ch == ' ' || ch == '0') {\n"
        "            char d = (di < slots) ? dstr[di] : '0';\n"
        "            if (suppress_end > 0u && wi < suppress_end && di < first_nz) b[wi] = ' ';\n"
        "            else b[wi] = d;\n"
        "            di++;\n"
        "        } else if (ch == '&') { b[wi] = ' '; }\n"
        "        else if ((ch == '-' || ch == 'C' || ch == 'R') && wi >= suppress_end && di >= slots && !neg) { b[wi] = ' '; }\n"
        "        else if (suppress_end > 0u && wi < suppress_end && di <= first_nz && (ch == ',' || ch == '/')) { b[wi] = ' '; }\n"
        "        else { b[wi] = ch; }\n"
        "    }\n"
        "    b[wlen] = '\\0'; return b;\n"
        "}\n"
        "static const char *rpg_trim_chars(RpgStrPool *p, const char *s, const char *ch, int tl, int tr) {\n"
        "    char *b = rpg_sbuf_next(p); ibmi_rt_trim_chars(s ? s : \"\", ch ? ch : \" \", tl, tr, b, RPG_SBUF_CAP); return b;\n"
        "}\n"
        "static const char *rpg_subst(RpgStrPool *p, const char *s, ibmi_i128_t st, ibmi_i128_t ln) {\n"
        "    char *b = rpg_sbuf_next(p); ibmi_rt_subst(s ? s : \"\", (int64_t)st, (int64_t)ln, b, RPG_SBUF_CAP); return b;\n"
        "}\n"
        "static const char *rpg_subst_fixed(RpgStrPool *p, const char *s, size_t flen, ibmi_i128_t st, ibmi_i128_t ln) {\n"
        "    char *b = rpg_sbuf_next(p); size_t sl = s ? strlen(s) : 0u;\n"
        "    int64_t pos = (int64_t)st, req = (int64_t)ln;\n"
        "    size_t start, avail, cnt, i;\n"
        "    if (pos < 1 || (size_t)(pos - 1) >= flen) { b[0] = '\\0'; return b; }\n"
        "    start = (size_t)(pos - 1); avail = flen - start;\n"
        "    cnt = (req < 0) ? avail : ((size_t)req < avail ? (size_t)req : avail);\n"
        "    if (cnt >= RPG_SBUF_CAP) cnt = RPG_SBUF_CAP - 1u;\n"
        "    for (i = 0u; i < cnt; i++) b[i] = (start + i < sl) ? s[start + i] : ' ';\n"
        "    b[cnt] = '\\0'; return b;\n"
        "}\n"
        "static const char *rpg_xlate(RpgStrPool *p, const char *fr, const char *to, const char *s, ibmi_i128_t st) {\n"
        "    char *b = rpg_sbuf_next(p); ibmi_rt_xlate(fr ? fr : \"\", to ? to : \"\", s ? s : \"\", (int64_t)st, b, RPG_SBUF_CAP); return b;\n"
        "}\n"
        "static const char *rpg_editc(RpgStrPool *p, ibmi_i128_t v, unsigned sc, char ec) {\n"
        "    char *b = rpg_sbuf_next(p); ibmi_rt_editc128(v, sc, ec, b, RPG_SBUF_CAP); return b;\n"
        "}\n"
        "static const char *rpg_case(RpgStrPool *p, const char *s, int up) {\n"
        "    char *b = rpg_sbuf_next(p); size_t i = 0u;\n"
        "    if (s != NULL) { while (s[i] != '\\0' && i + 1u < RPG_SBUF_CAP) {\n"
        "        b[i] = (char)(up ? toupper((unsigned char)s[i]) : tolower((unsigned char)s[i])); i++; } }\n"
        "    b[i] = '\\0'; return b;\n"
        "}\n"
        "static const char *rpg_str_cat(RpgStrPool *p, const char *a, const char *b) {\n"
        "    char *o = rpg_sbuf_next(p);\n"
        "    size_t la = a != NULL ? strlen(a) : 0u;\n"
        "    size_t lb = b != NULL ? strlen(b) : 0u;\n"
        "    if (la >= RPG_SBUF_CAP) la = RPG_SBUF_CAP - 1u;\n"
        "    if (la > 0u) memmove(o, a, la);\n"
        "    if (la + lb >= RPG_SBUF_CAP) lb = RPG_SBUF_CAP - 1u - la;\n"
        "    if (lb > 0u) memmove(o + la, b, lb);\n"
        "    o[la + lb] = '\\0';\n"
        "    return o;\n"
        "}\n"
        "static int rpg_str_cmp(const char *a, const char *b) {\n"
        "    return ibmi_rt_str_cmp_cp037(a, b);\n"
        "}\n"
        "static void rpg_str_assign(char *dst, size_t cap, const char *src) {\n"
        "    size_t l;\n"
        "    if (dst == NULL || cap == 0u) return;\n"
        "    if (src == NULL) { dst[0] = '\\0'; return; }\n"
        "    l = strlen(src); if (l >= cap) l = cap - 1u;\n"
        "    memmove(dst, src, l); dst[l] = '\\0';\n"
        "}\n"
        "static inline void rpg_str_assign_r(char *dst, size_t cap, const char *src) {\n"
        "    size_t l, w, pad;\n"
        "    if (dst == NULL || cap < 2u) return;\n"
        "    w = cap - 1u;\n"
        "    if (src == NULL) src = \"\";\n"
        "    l = strlen(src);\n"
        "    if (l >= w) { memmove(dst, src + (l - w), w); dst[w] = '\\0'; return; }\n"
        "    pad = w - l; memset(dst, ' ', pad); memcpy(dst + pad, src, l); dst[w] = '\\0';\n"
        "}\n"
        "static inline void rpg_str_move_r(char *dst, size_t cap, const char *src) {\n"
        "    size_t l, w, cur;\n"
        "    if (dst == NULL || cap < 2u) return;\n"
        "    w = cap - 1u;\n"
        "    cur = strlen(dst);\n"
        "    if (cur < w) { memset(dst + cur, ' ', w - cur); dst[w] = '\\0'; }\n"
        "    if (src == NULL) src = \"\";\n"
        "    l = strlen(src);\n"
        "    if (l >= w) { memmove(dst, src + (l - w), w); dst[w] = '\\0'; return; }\n"
        "    memmove(dst + (w - l), src, l); dst[w] = '\\0';\n"
        "}\n"
        "static inline void rpg_str_move_l(char *dst, size_t cap, const char *src) {\n"
        "    size_t l, w, cur;\n"
        "    if (dst == NULL || cap < 2u) return;\n"
        "    w = cap - 1u;\n"
        "    cur = strlen(dst);\n"
        "    if (cur < w) { memset(dst + cur, ' ', w - cur); dst[w] = '\\0'; }\n"
        "    if (src == NULL) src = \"\";\n"
        "    l = strlen(src); if (l > w) l = w;\n"
        "    memmove(dst, src, l); dst[w] = '\\0';\n"
        "}\n"
        "static inline void rpg_subst_assign(char *dst, size_t cap, ibmi_i128_t pos1_128, ibmi_i128_t len_128, const char *src) {\n"
        "    int64_t pos1 = (int64_t)pos1_128, len = (int64_t)len_128;\n"
        "    size_t w, start, avail, sl, n, cur;\n"
        "    if (dst == NULL || cap < 2u || pos1 < 1) return;\n"
        "    w = cap - 1u;\n"
        "    start = (size_t)(pos1 - 1);\n"
        "    if (start >= w) return;\n"
        "    avail = w - start;\n"
        "    cur = strlen(dst);\n"
        "    if (cur < start) { memset(dst + cur, ' ', start - cur); dst[start] = '\\0'; cur = start; }\n"
        "    if (src == NULL) src = \"\";\n"
        "    sl = strlen(src);\n"
        "    n = (len >= 0 && (size_t)len < avail) ? (size_t)len : avail;\n"
        "    if (len < 0) { if (sl < n) n = sl; }\n"
        "    else { memset(dst + start, ' ', n); if (sl < n) n = sl; }\n"
        "    memcpy(dst + start, src, n);\n"
        "    if (start + (len >= 0 && (size_t)len < avail ? (size_t)len : n) > cur) {\n"
        "        size_t end = start + (len >= 0 && (size_t)len < avail ? (size_t)len : n);\n"
        "        dst[end] = '\\0';\n"
        "    }\n"
        "}\n"
        "static inline void rpg_len_assign(char *dst, size_t cap, ibmi_i128_t new_len_128) {\n"
        "    int64_t new_len = (int64_t)new_len_128;\n"
        "    size_t cur, target;\n"
        "    if (dst == NULL || cap < 1u) return;\n"
        "    if (new_len < 0) new_len = 0;\n"
        "    target = (size_t)new_len;\n"
        "    if (target >= cap) target = cap - 1u;\n"
        "    cur = strlen(dst);\n"
        "    if (target > cur) { memset(dst + cur, ' ', target - cur); }\n"
        "    dst[target] = '\\0';\n"
        "}\n"
        "static void rpg_copy_pad(char *dst, size_t len, const char *src) {\n"
        "    size_t l;\n"
        "    memset(dst, ' ', len);\n"
        "    if (src == NULL) return;\n"
        "    l = strlen(src); if (l > len) l = len;\n"
        "    memcpy(dst, src, l);\n"
        "}\n"
        "static const char *rpg_date_now(RpgStrPool *p, const IbmiJob *job) {\n"
        "    char *b = rpg_sbuf_next(p); char d[11];\n"
        "    (void)ibmi_rt_date_now(job, d); rpg_str_assign(b, RPG_SBUF_CAP, d); return b;\n"
        "}\n"
        "static const char *rpg_time_now(RpgStrPool *p, const IbmiJob *job) {\n"
        "    char *b = rpg_sbuf_next(p); char t[9];\n"
        "    (void)ibmi_rt_time_now(job, t); rpg_str_assign(b, RPG_SBUF_CAP, t); return b;\n"
        "}\n"
        "static const char *rpg_ts_now(RpgStrPool *p, const IbmiJob *job) {\n"
        "    char *b = rpg_sbuf_next(p); char ts[27];\n"
        "    (void)ibmi_rt_timestamp_now(job, ts); rpg_str_assign(b, RPG_SBUF_CAP, ts); return b;\n"
        "}\n"
        "static const char *rpg_date_cvt(RpgStrPool *p, const char *s, const char *ff, const char *tf, int *eo, int *so, int *ero) {\n"
        "    char *b = rpg_sbuf_next(p);\n"
        "    if (ibmi_rt_date_convert(s ? s : \"\", ff, tf, b, RPG_SBUF_CAP) != 0) {\n"
        "        if (eo != NULL) *eo = 1;\n"
        "        if (so != NULL) *so = 112;\n"
        "        if (ero != NULL) *ero = 1;\n"
        "    }\n"
        "    return b;\n"
        "}\n"
        "static const char *rpg_date_add_days(RpgStrPool *p, const char *s, ibmi_i128_t n) {\n"
        "    char *b = rpg_sbuf_next(p); char d[11];\n"
        "    (void)ibmi_rt_date_add_days(s ? s : \"1970-01-01\", (int64_t)n, d); rpg_str_assign(b, RPG_SBUF_CAP, d); return b;\n"
        "}\n"
        "static const char *rpg_date_add_months(RpgStrPool *p, const char *s, ibmi_i128_t n) {\n"
        "    char *b = rpg_sbuf_next(p); char d[11];\n"
        "    (void)ibmi_rt_date_add_months(s ? s : \"1970-01-01\", (int64_t)n, d); rpg_str_assign(b, RPG_SBUF_CAP, d); return b;\n"
        "}\n"
        "static const char *rpg_date_add_years(RpgStrPool *p, const char *s, ibmi_i128_t n) {\n"
        "    char *b = rpg_sbuf_next(p); char d[11];\n"
        "    (void)ibmi_rt_date_add_years(s ? s : \"1970-01-01\", (int64_t)n, d); rpg_str_assign(b, RPG_SBUF_CAP, d); return b;\n"
        "}\n"
        "static ibmi_i128_t rpg_date_diff(const char *a, const char *b, const char *unit) {\n"
        "    int64_t days = 0;\n"
        "    if (unit != NULL && (strcmp(unit, \"*MONTHS\") == 0 || strcmp(unit, \"*M\") == 0\n"
        "                         || strcmp(unit, \"*YEARS\") == 0 || strcmp(unit, \"*Y\") == 0)) {\n"
        "        int ya = 1970, ma = 1, da = 1, yb = 1970, mb = 1, db = 1;\n"
        "        if (a != NULL) (void)sscanf(a, \"%d-%d-%d\", &ya, &ma, &da);\n"
        "        if (b != NULL) (void)sscanf(b, \"%d-%d-%d\", &yb, &mb, &db);\n"
        "        if (strcmp(unit, \"*MONTHS\") == 0 || strcmp(unit, \"*M\") == 0) {\n"
        "            int64_t m = (int64_t)(ya - yb) * 12 + (int64_t)(ma - mb);\n"
        "            if (m > 0 && da < db) m--;\n"
        "            else if (m < 0 && da > db) m++;\n"
        "            return (ibmi_i128_t)m;\n"
        "        }\n"
        "        {\n"
        "            int64_t y = (int64_t)(ya - yb);\n"
        "            if (y > 0 && (ma < mb || (ma == mb && da < db))) y--;\n"
        "            else if (y < 0 && (ma > mb || (ma == mb && da > db))) y++;\n"
        "            return (ibmi_i128_t)y;\n"
        "        }\n"
        "    }\n"
        "    (void)ibmi_rt_date_diff_days(a ? a : \"1970-01-01\", b ? b : \"1970-01-01\", &days);\n"
        "    return (ibmi_i128_t)days;\n"
        "}\n"
        "static inline int rpg_is_2d(const char *p, int *out) {\n"
        "    if (!isdigit((unsigned char)p[0]) || !isdigit((unsigned char)p[1])) return 0;\n"
        "    *out = (p[0] - '0') * 10 + (p[1] - '0'); return 1;\n"
        "}\n"
        "static inline void rpg_test_dtz(const char *s, const char *fmt, char kind, int *eo, int *so) {\n"
        "    int ok = 0;\n"
        "    const char *f = (fmt != NULL && fmt[0] != '\\0') ? fmt : \"*ISO\";\n"
        "    size_t sl;\n"
        "    if (s == NULL) s = \"\";\n"
        "    sl = strlen(s);\n"
        "    if (kind == 'T') {\n"
        "        int hh = -1, mi = -1, ss = -1;\n"
        "        size_t fl = strlen(f);\n"
        "        int nosep = (fl > 0u && f[fl - 1u] == '0');\n"
        "        if (nosep) {\n"
        "            if (sl == 6u && rpg_is_2d(s, &hh) && rpg_is_2d(s + 2, &mi) && rpg_is_2d(s + 4, &ss)) {\n"
        "                ok = ((hh >= 0 && hh <= 23 && mi >= 0 && mi <= 59 && ss >= 0 && ss <= 59)\n"
        "                      || (hh == 24 && mi == 0 && ss == 0));\n"
        "            }\n"
        "        } else if (strcmp(f, \"*USA\") == 0) {\n"
        "            if (sl == 8u && rpg_is_2d(s, &hh) && s[2] == ':' && rpg_is_2d(s + 3, &mi) && s[5] == ' '\n"
        "                    && (memcmp(s + 6, \"AM\", 2u) == 0 || memcmp(s + 6, \"PM\", 2u) == 0)) {\n"
        "                ok = (mi >= 0 && mi <= 59 && ((hh >= 1 && hh <= 12) || (hh == 0 && mi == 0 && s[6] == 'A')));\n"
        "            }\n"
        "        } else {\n"
        "            char sep = (strcmp(f, \"*ISO\") == 0 || strcmp(f, \"*EUR\") == 0) ? '.' : ':';\n"
        "            if (sl == 8u && rpg_is_2d(s, &hh) && s[2] == sep && rpg_is_2d(s + 3, &mi)\n"
        "                    && s[5] == sep && rpg_is_2d(s + 6, &ss)) {\n"
        "                ok = ((hh >= 0 && hh <= 23 && mi >= 0 && mi <= 59 && ss >= 0 && ss <= 59)\n"
        "                      || (hh == 24 && mi == 0 && ss == 0 && sep == '.'));\n"
        "            }\n"
        "        }\n"
        "    } else if (kind == 'Z') {\n"
        "        char dbuf[11], out[16]; int hh = -1, mi = -1, ss = -1; size_t ui;\n"
        "        if (sl == 26u && s[4] == '-' && s[7] == '-' && s[10] == '-'\n"
        "                && s[13] == '.' && s[16] == '.' && s[19] == '.') {\n"
        "            int uok = 1;\n"
        "            for (ui = 20u; ui < 26u; ui++) { if (!isdigit((unsigned char)s[ui])) uok = 0; }\n"
        "            memcpy(dbuf, s, 10u); dbuf[10] = '\\0';\n"
        "            if (uok && ibmi_rt_date_convert(dbuf, \"*ISO\", \"*ISO\", out, sizeof(out)) == 0\n"
        "                    && rpg_is_2d(s + 11, &hh) && rpg_is_2d(s + 14, &mi) && rpg_is_2d(s + 17, &ss)) {\n"
        "                ok = ((hh >= 0 && hh <= 23 && mi >= 0 && mi <= 59 && ss >= 0 && ss <= 59)\n"
        "                      || (hh == 24 && mi == 0 && ss == 0 && memcmp(s + 20, \"000000\", 6u) == 0));\n"
        "            }\n"
        "        }\n"
        "    } else {\n"
        "        char out[16];\n"
        "        ok = (ibmi_rt_date_convert(s, f, \"*ISO\", out, sizeof(out)) == 0);\n"
        "    }\n"
        "    if (eo != NULL) *eo = ok ? 0 : 1;\n"
        "    if (so != NULL) *so = ok ? 0 : 112;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_subdt(const char *iso, const char *unit) {\n"
        "    int y = 0, mo = 0, d = 0, hh = 0, mi = 0, ss = 0, us = 0;\n"
        "    if (iso != NULL) {\n"
        "        if (sscanf(iso, \"%d-%d-%d-%d.%d.%d.%d\", &y, &mo, &d, &hh, &mi, &ss, &us) < 4) {\n"
        "            if (sscanf(iso, \"%d-%d-%d\", &y, &mo, &d) < 3) {\n"
        "                if (sscanf(iso, \"%d:%d:%d\", &hh, &mi, &ss) < 2) (void)sscanf(iso, \"%d.%d.%d\", &hh, &mi, &ss);\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    if (unit != NULL && (strcmp(unit, \"*YEARS\") == 0 || strcmp(unit, \"*Y\") == 0)) return (ibmi_i128_t)y;\n"
        "    if (unit != NULL && (strcmp(unit, \"*MONTHS\") == 0 || strcmp(unit, \"*M\") == 0)) return (ibmi_i128_t)mo;\n"
        "    if (unit != NULL && (strcmp(unit, \"*DAYS\") == 0 || strcmp(unit, \"*D\") == 0)) return (ibmi_i128_t)d;\n"
        "    if (unit != NULL && (strcmp(unit, \"*HOURS\") == 0 || strcmp(unit, \"*H\") == 0)) return (ibmi_i128_t)hh;\n"
        "    if (unit != NULL && (strcmp(unit, \"*MINUTES\") == 0 || strcmp(unit, \"*MN\") == 0)) return (ibmi_i128_t)mi;\n"
        "    if (unit != NULL && (strcmp(unit, \"*SECONDS\") == 0 || strcmp(unit, \"*S\") == 0)) return (ibmi_i128_t)ss;\n"
        "    if (unit != NULL && (strcmp(unit, \"*MSECONDS\") == 0 || strcmp(unit, \"*MS\") == 0)) return (ibmi_i128_t)us;\n"
        "    if (unit != NULL && (strcmp(unit, \"*WD\") == 0 || strcmp(unit, \"*WEEKDAY\") == 0)) {\n"
        "        int64_t z = ibmi_dt_days_from_civil(y, mo, d);\n"
        "        int wd = (int)(((z + 4) % 7 + 7) % 7) + 1;\n"
        "        return (ibmi_i128_t)wd;\n"
        "    }\n"
        "    return (ibmi_i128_t)0;\n"
        "}\n"
        "static ibmi_i128_t rpg_udate(const IbmiJob *job, int is_8digit) {\n"
        "    char d[11]; int y = 1970, mo = 1, dd = 1;\n"
        "    (void)ibmi_rt_job_date(job, d);\n"
        "    (void)sscanf(d, \"%d-%d-%d\", &y, &mo, &dd);\n"
        "    if (is_8digit) return (ibmi_i128_t)((int64_t)mo * 1000000LL + (int64_t)dd * 10000LL + (int64_t)y);\n"
        "    return (ibmi_i128_t)((int64_t)mo * 10000LL + (int64_t)dd * 100LL + (int64_t)(y % 100));\n"
        "}\n"
        "static ibmi_i128_t rpg_time_num(const IbmiJob *job, int digits) {\n"
        "    char d[11], t[9]; int y = 1970, mo = 1, dd = 1, hh = 0, mi = 0, ss = 0;\n"
        "    int64_t hms;\n"
        "    (void)ibmi_rt_date_now(job, d);\n"
        "    (void)ibmi_rt_time_now(job, t);\n"
        "    (void)sscanf(d, \"%d-%d-%d\", &y, &mo, &dd);\n"
        "    (void)sscanf(t, \"%d.%d.%d\", &hh, &mi, &ss);\n"
        "    hms = (int64_t)hh * 10000LL + (int64_t)mi * 100LL + (int64_t)ss;\n"
        "    if (digits >= 14) return (ibmi_i128_t)(hms * 100000000LL + (int64_t)mo * 1000000LL + (int64_t)dd * 10000LL + (int64_t)y);\n"
        "    if (digits >= 12) return (ibmi_i128_t)(hms * 1000000LL + (int64_t)mo * 10000LL + (int64_t)dd * 100LL + (int64_t)(y % 100));\n"
        "    return (ibmi_i128_t)hms;\n"
        "}\n"
        "static const char *rpg_scanrpl(RpgStrPool *p, const char *from_s, const char *to_s,\n"
        "                               const char *src, ibmi_i128_t start_pos, ibmi_i128_t len_val) {\n"
        "    char *b = rpg_sbuf_next(p);\n"
        "    size_t sl, fl, tl, sp, ep, oi = 0u, i;\n"
        "    if (src == NULL) { b[0] = '\\0'; return b; }\n"
        "    sl = strlen(src); fl = from_s ? strlen(from_s) : 0u; tl = to_s ? strlen(to_s) : 0u;\n"
        "    if (fl == 0u) { rpg_str_assign(b, RPG_SBUF_CAP, src); return b; }\n"
        "    sp = (start_pos > 1) ? (size_t)(start_pos - 1) : 0u;\n"
        "    if (sp > sl) sp = sl;\n"
        "    ep = (len_val >= 0 && sp + (size_t)len_val < sl) ? sp + (size_t)len_val : sl;\n"
        "    for (i = 0u; i < sp && oi + 1u < RPG_SBUF_CAP; i++) b[oi++] = src[i];\n"
        "    i = sp;\n"
        "    while (i < ep && oi + 1u < RPG_SBUF_CAP) {\n"
        "        if (i + fl <= ep && memcmp(src + i, from_s, fl) == 0) {\n"
        "            size_t k;\n"
        "            for (k = 0u; k < tl && oi + 1u < RPG_SBUF_CAP; k++) b[oi++] = to_s[k];\n"
        "            i += fl;\n"
        "        } else {\n"
        "            b[oi++] = src[i++];\n"
        "        }\n"
        "    }\n"
        "    while (i < sl && oi + 1u < RPG_SBUF_CAP) b[oi++] = src[i++];\n"
        "    b[oi] = '\\0';\n"
        "    return b;\n"
        "}\n"
        "static void rpg_split_arr(char *arr_base, size_t stride, size_t max_elems,\n"
        "                          size_t *out_len, const char *src, const char *seps) {\n"
        "    size_t idx = 0u, i;\n"
        "    const char *p = (src != NULL) ? src : \"\";\n"
        "    const char *sp = (seps != NULL && seps[0] != '\\0') ? seps : \" \";\n"
        "    for (i = 0u; i < max_elems; i++) arr_base[i * stride] = '\\0';\n"
        "    while (*p != '\\0' && idx < max_elems) {\n"
        "        const char *tok;\n"
        "        size_t tl;\n"
        "        while (*p != '\\0' && strchr(sp, *p) != NULL) p++;\n"
        "        if (*p == '\\0') break;\n"
        "        tok = p;\n"
        "        while (*p != '\\0' && strchr(sp, *p) == NULL) p++;\n"
        "        tl = (size_t)(p - tok);\n"
        "        if (tl >= stride) tl = stride - 1u;\n"
        "        memcpy(arr_base + idx * stride, tok, tl);\n"
        "        arr_base[idx * stride + tl] = '\\0';\n"
        "        idx++;\n"
        "    }\n"
        "    if (out_len != NULL) *out_len = idx;\n"
        "}\n\n");
}

static void em_emit_ds_typedef(EmitBuf *o, const IbmiIrDs *ds, const char *prefix)
{
    size_t i;
    char dcn[96];
    if (ds->is_indds || ds->name[0] == '\0') return;
    em_c_ident(ds->name, dcn, sizeof(dcn));
    eb_printf(o, "typedef struct {\n");
    if (ds->is_byte_backed && ds->byte_size > 0u) {
        eb_printf(o, "    uint8_t raw[%u];\n", ds->byte_size);
    } else if (ds->n_fields == 0u) {
        eb_append(o, "    int _empty;\n");
    } else {
        for (i = 0u; i < ds->n_fields; i++) {
            const IbmiIrDsField *f = &ds->fields[i];
            char fcn[96];
            em_c_ident(f->name, fcn, sizeof(fcn));
            if (ibmi_ir_type_is_string(&f->type)) {
                unsigned cap = f->type.length > 0u ? f->type.length + 1u : 2u;
                if (f->dim > 0u) eb_printf(o, "    char f_%s[%u][%u];\n", fcn, f->dim, cap);
                else eb_printf(o, "    char f_%s[%u];\n", fcn, cap);
            } else {
                if (f->dim > 0u) eb_printf(o, "    ibmi_i128_t f_%s[%u];\n", fcn, f->dim);
                else eb_printf(o, "    ibmi_i128_t f_%s;\n", fcn);
            }
        }
    }
    eb_printf(o, "} RpgDs_%s%s;\n\n", prefix, dcn);
}

static uint32_t em_fnv1a_str(uint32_t h, const char *s)
{
    if (s == NULL) return h;
    while (*s != '\0') {
        h ^= (uint32_t)(unsigned char)*s++;
        h *= 16777619u;
    }
    h ^= 0xffu;
    h *= 16777619u;
    return h;
}

static void em_build_mod_key(const IbmiIrModule *m, char *out, size_t cap)
{
    const char *src = (m->source_file[0] != '\0') ? m->source_file : "<mod>";
    const char *first_sym = m->ctl_opt.nomain ? "NOMAIN" : "MAIN";
    uint32_t h = 2166136261u;
    size_t i;

    for (i = 0u; i < m->n_procs; i++) {
        if (!m->procs[i].is_main && m->procs[i].is_export) {
            first_sym = m->procs[i].name;
            break;
        }
    }
    h = em_fnv1a_str(h, src);
    h = em_fnv1a_str(h, m->ctl_opt.actgrp);
    h = em_fnv1a_str(h, m->ctl_opt.nomain ? "1" : "0");
    for (i = 0u; i < m->n_procs; i++) {
        h = em_fnv1a_str(h, m->procs[i].name);
    }
    for (i = 0u; i < m->n_files; i++) {
        h = em_fnv1a_str(h, m->files[i].name);
    }
    for (i = 0u; i < m->n_globals; i++) {
        h = em_fnv1a_str(h, m->globals[i].name);
    }
    snprintf(out, cap, "%s::%s::%08x", src, first_sym, h);
}

static void em_emit_proc_sig(EmitBuf *o, const IbmiIrProc *pr, int is_exported_wrapper)
{
    char pcn[96];
    size_t i;
    int ret_str = em_is_str_or_ds(&pr->ret_type);
    em_c_ident(pr->name, pcn, sizeof(pcn));

    if (!is_exported_wrapper) eb_append(o, "static RPG_MAYBE_UNUSED ");
    if (pr->ret_type.kind == IBMI_IR_TY_VOID) eb_append(o, "void ");
    else if (ret_str) eb_append(o, "const char *");
    else eb_append(o, "ibmi_i128_t ");

    if (is_exported_wrapper) eb_printf(o, "ibmi_proc_%s(IbmiJob *job", pcn);
    else eb_printf(o, "rpg_impl_%s(RpgModCtx *ctx", pcn);

    for (i = 0u; i < pr->n_vars; i++) {
        const IbmiIrVar *v = &pr->vars[i];
        char vn[96];
        if (!v->is_param) continue;
        em_c_ident(v->name, vn, sizeof(vn));
        if (em_is_str_or_ds(&v->type)) {
            if (v->is_const || v->is_value) eb_printf(o, ", const char *p_%s", vn);
            else eb_printf(o, ", char *p_%s, size_t p_%s_cap", vn, vn);
        } else if (v->dim > 0u) {
            if (v->is_const || v->is_value) eb_printf(o, ", const ibmi_i128_t *p_%s", vn);
            else eb_printf(o, ", ibmi_i128_t *p_%s", vn);
        } else {
            if (v->is_const || v->is_value) eb_printf(o, ", ibmi_i128_t p_%s", vn);
            else eb_printf(o, ", ibmi_i128_t *p_%s", vn);
        }
    }
    if (ret_str) eb_append(o, ", char *ret_buf, size_t ret_cap");
    eb_append(o, ")");
}

static void em_emit_extern_proto(EmitBuf *o, const IbmiIrProto *pr)
{
    char pcn[96];
    size_t i;
    int ret_str = em_is_str_or_ds(&pr->ret_type);
    if (em_eq_ci(pr->ext_name[0] ? pr->ext_name : pr->name, "QP0ZLPRINTF")) {
        return;
    }
    em_c_ident(pr->ext_name[0] ? pr->ext_name : pr->name, pcn, sizeof(pcn));

    eb_append(o, "extern ");
    if (pr->ret_type.kind == IBMI_IR_TY_VOID) eb_append(o, "void ");
    else if (ret_str) eb_append(o, "const char *");
    else eb_append(o, "ibmi_i128_t ");
    eb_printf(o, "ibmi_proc_%s(IbmiJob *job", pcn);
    for (i = 0u; i < pr->n_params; i++) {
        const IbmiIrParam *pp = &pr->params[i];
        if (em_is_str_or_ds(&pp->type)) {
            if (pp->is_const || pp->is_value) eb_printf(o, ", const char *p%zu", i);
            else eb_printf(o, ", char *p%zu, size_t p%zu_cap", i, i);
        } else if (pp->dim > 0u) {
            if (pp->is_const || pp->is_value) eb_printf(o, ", const ibmi_i128_t *p%zu", i);
            else eb_printf(o, ", ibmi_i128_t *p%zu", i);
        } else {
            if (pp->is_const || pp->is_value) eb_printf(o, ", ibmi_i128_t p%zu", i);
            else eb_printf(o, ", ibmi_i128_t *p%zu", i);
        }
    }
    if (ret_str) eb_append(o, ", char *ret_buf, size_t ret_cap");
    eb_append(o, ");\n");
}

static int em_find_global_ds_alias_field(const IbmiIrModule *m, const IbmiIrVar *v,
                                         const IbmiIrDs **ds_out,
                                         const IbmiIrDsField **fld_out)
{
    const IbmiIrDs *ds;
    const IbmiIrDsField *fld;
    if (v == NULL || !v->is_ds_alias || v->parent_ds[0] == '\0' || v->indds_pos != 0u) {
        return 0;
    }
    ds = ibmi_ir_find_ds(m, NULL, v->parent_ds);
    if (ds == NULL || ds->is_indds || !ds->is_byte_backed || ds->byte_size == 0u) {
        return 0;
    }
    fld = em_find_ds_field_ci(ds, v->name);
    if (fld == NULL) return 0;
    *ds_out = ds;
    *fld_out = fld;
    return 1;
}

static void em_emit_global_ds_field_read(EmitBuf *o, const char *dcn,
                                         const IbmiIrDs *ds,
                                         const IbmiIrDsField *fld)
{
    char raw_expr[160], off_expr[32];
    snprintf(raw_expr, sizeof(raw_expr), "ctx->ds_%s.raw", dcn);
    snprintf(off_expr, sizeof(off_expr), "%uu", fld->byte_offset);
    switch (fld->type.kind) {
    case IBMI_IR_TY_VARCHAR:
        eb_printf(o, "rpg_ds_get_vchar_tmp(&ctx->sb, %s, %uu, %s, %uu)",
                  raw_expr, ds->byte_size, off_expr,
                  fld->type.length > 0u ? fld->type.length : 1u);
        break;
    case IBMI_IR_TY_CHAR:
    case IBMI_IR_TY_DATE:
    case IBMI_IR_TY_TIME:
    case IBMI_IR_TY_TIMESTAMP:
        eb_printf(o, "rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, %uu)",
                  raw_expr, ds->byte_size, off_expr,
                  fld->byte_len > 0u ? fld->byte_len : 1u);
        break;
    case IBMI_IR_TY_IND:
        eb_printf(o, "((ibmi_i128_t)(rpg_ds_get_str_tmp(&ctx->sb, %s, %uu, %s, 1u)[0] == '1'))",
                  raw_expr, ds->byte_size, off_expr);
        break;
    case IBMI_IR_TY_PACKED:
        eb_printf(o, "ibmi_rt_ds_get_packed128(%s, %uu, %s, %uu, %uu, %uu)",
                  raw_expr, ds->byte_size, off_expr,
                  fld->type.digits, fld->type.scale, fld->type.scale);
        break;
    case IBMI_IR_TY_ZONED:
        eb_printf(o, "ibmi_rt_ds_get_zoned128(%s, %uu, %s, %uu, %uu, %uu)",
                  raw_expr, ds->byte_size, off_expr,
                  fld->type.digits, fld->type.scale, fld->type.scale);
        break;
    case IBMI_IR_TY_INT:
        eb_printf(o, "((ibmi_i128_t)ibmi_rt_ds_get_int(%s, %uu, %s, %uu, %d))",
                  raw_expr, ds->byte_size, off_expr,
                  fld->byte_len > 0u ? fld->byte_len : 4u,
                  fld->type.is_unsigned ? 1 : 0);
        break;
    default:
        eb_append(o, "((ibmi_i128_t)0)");
        break;
    }
}

static void em_emit_file_sync_helpers(EmitBuf *o, const IbmiIrModule *m)
{
    size_t i, j, k;
    for (i = 0u; i < m->n_files; i++) {
        const IbmiIrFile *f = &m->files[i];
        char fcn[96];
        em_c_ident(f->name, fcn, sizeof(fcn));

        if (f->kind == IBMI_IR_FILE_DISK) {
            eb_printf(o, "static inline void rpg_sync_from_%s(RpgModCtx *ctx) {\n    (void)ctx;\n", fcn);
            for (j = 0u; j < f->n_fields; j++) {
                const IbmiIrVar *v = ibmi_ir_find_var(m, NULL, f->fields[j].name);
                const IbmiIrDs *ads = NULL;
                const IbmiIrDsField *afld = NULL;
                const char *ext_fn = f->fields[j].ext_name[0] ? f->fields[j].ext_name : f->fields[j].name;
                char vn[96];
                if (v == NULL) continue;
                if (v->is_ds_alias) {
                    if (em_find_global_ds_alias_field(m, v, &ads, &afld)) {
                        char dcn[96], raw_expr[160], off_expr[32];
                        em_c_ident(ads->name, dcn, sizeof(dcn));
                        snprintf(raw_expr, sizeof(raw_expr), "ctx->ds_%s.raw", dcn);
                        snprintf(off_expr, sizeof(off_expr), "%uu", afld->byte_offset);
                        if (ibmi_ir_type_is_string(&afld->type)) {
                            unsigned cap = afld->type.length > 0u ? afld->type.length + 1u
                                         : (afld->byte_len > 0u ? afld->byte_len + 1u : 256u);
                            eb_printf(o, "    { char dtmp_[%u]; dtmp_[0] = '\\0'; (void)ibmi_rt_file_get_str(&ctx->f_%s, ",
                                      cap, fcn);
                            eb_append_cstr(o, ext_fn);
                            eb_append(o, ", dtmp_, sizeof(dtmp_)); ");
                            em_emit_byte_ds_set_val(raw_expr, ads->byte_size, off_expr, afld, "dtmp_", o);
                            eb_append(o, "    }\n");
                        } else {
                            eb_printf(o, "    { ibmi_i128_t ntmp_ = 0; (void)ibmi_rt_file_get_num128(&ctx->f_%s, ", fcn);
                            eb_append_cstr(o, ext_fn);
                            eb_printf(o, ", %uu, &ntmp_); ", afld->type.scale);
                            em_emit_byte_ds_set_val(raw_expr, ads->byte_size, off_expr, afld, "ntmp_", o);
                            eb_append(o, "    }\n");
                        }
                    }
                    continue;
                }
                em_c_ident(v->name, vn, sizeof(vn));
                if (ibmi_ir_type_is_string(&v->type)) {
                    eb_printf(o, "    (void)ibmi_rt_file_get_str(&ctx->f_%s, ", fcn);
                    eb_append_cstr(o, ext_fn);
                    eb_printf(o, ", ctx->g_%s, sizeof(ctx->g_%s));\n", vn, vn);
                } else {
                    eb_printf(o, "    (void)ibmi_rt_file_get_num128(&ctx->f_%s, ", fcn);
                    eb_append_cstr(o, ext_fn);
                    eb_printf(o, ", %uu, &ctx->g_%s);\n", v->type.scale, vn);
                }
            }
            eb_append(o, "}\n");

            eb_printf(o, "static inline int rpg_sync_to_%s(RpgModCtx *ctx) {\n    (void)ctx;\n", fcn);
            for (j = 0u; j < f->n_fields; j++) {
                const IbmiIrVar *v = ibmi_ir_find_var(m, NULL, f->fields[j].name);
                const IbmiIrDs *ads = NULL;
                const IbmiIrDsField *afld = NULL;
                const char *ext_fn = f->fields[j].ext_name[0] ? f->fields[j].ext_name : f->fields[j].name;
                char vn[96];
                if (v == NULL) continue;
                if (v->is_ds_alias) {
                    if (em_find_global_ds_alias_field(m, v, &ads, &afld)) {
                        char dcn[96];
                        em_c_ident(ads->name, dcn, sizeof(dcn));
                        if (ibmi_ir_type_is_string(&afld->type)) {
                            eb_printf(o, "    (void)ibmi_rt_file_set_str(&ctx->f_%s, ", fcn);
                            eb_append_cstr(o, ext_fn);
                            eb_append(o, ", ");
                            em_emit_global_ds_field_read(o, dcn, ads, afld);
                            eb_append(o, ");\n");
                        } else {
                            eb_printf(o, "    if (ibmi_rt_file_set_num128(&ctx->f_%s, ", fcn);
                            eb_append_cstr(o, ext_fn);
                            eb_append(o, ", ");
                            em_emit_global_ds_field_read(o, dcn, ads, afld);
                            eb_printf(o, ", %uu) != 0) { "
                                         "ctx->f_%s.error = 1; ctx->f_%s.status = 103; return -1; }\n",
                                      afld->type.scale, fcn, fcn);
                        }
                    }
                    continue;
                }
                em_c_ident(v->name, vn, sizeof(vn));
                if (ibmi_ir_type_is_string(&v->type)) {
                    eb_printf(o, "    (void)ibmi_rt_file_set_str(&ctx->f_%s, ", fcn);
                    eb_append_cstr(o, ext_fn);
                    eb_printf(o, ", ctx->g_%s);\n", vn);
                } else {
                    eb_printf(o, "    if (ibmi_rt_file_set_num128(&ctx->f_%s, ", fcn);
                    eb_append_cstr(o, ext_fn);
                    eb_printf(o, ", ctx->g_%s, %uu) != 0) { "
                                 "ctx->f_%s.error = 1; ctx->f_%s.status = 103; return -1; }\n",
                              vn, v->type.scale, fcn, fcn);
                }
            }
            eb_append(o, "    return 0;\n}\n\n");
        } else if (f->kind == IBMI_IR_FILE_PRINTER) {
            for (k = 0u; k < f->n_formats; k++) {
                char fmcn[96];
                em_c_ident(f->formats[k].name, fmcn, sizeof(fmcn));

                eb_printf(o, "static inline void rpg_prtf_to_%s_%s(RpgModCtx *ctx) {\n", fcn, fmcn);
                eb_printf(o, "    ibmi_rt_prtf_clear_fields(&ctx->p_%s);\n", fcn);
                for (j = 0u; j < f->n_fields; j++) {
                    const IbmiIrVar *v;
                    const IbmiIrDs *ads = NULL;
                    const IbmiIrDsField *afld = NULL;
                    char vn[96];
                    if (!em_eq_ci(f->fields[j].fmt_name, f->formats[k].name)) continue;
                    v = ibmi_ir_find_var(m, NULL, f->fields[j].name);
                    if (v == NULL) continue;
                    if (v->is_ds_alias) {
                        if (em_find_global_ds_alias_field(m, v, &ads, &afld)) {
                            char dcn[96];
                            em_c_ident(ads->name, dcn, sizeof(dcn));
                            if (ibmi_ir_type_is_string(&afld->type)) {
                                eb_printf(o, "    (void)ibmi_rt_prtf_set_str(&ctx->p_%s, ", fcn);
                                eb_append_cstr(o, f->fields[j].name);
                                eb_append(o, ", ");
                                em_emit_global_ds_field_read(o, dcn, ads, afld);
                                eb_append(o, ");\n");
                            } else {
                                eb_printf(o, "    (void)ibmi_rt_prtf_set_num128(&ctx->p_%s, ", fcn);
                                eb_append_cstr(o, f->fields[j].name);
                                eb_append(o, ", ");
                                em_emit_global_ds_field_read(o, dcn, ads, afld);
                                eb_printf(o, ", %uu);\n", afld->type.scale);
                            }
                        }
                        continue;
                    }
                    em_c_ident(v->name, vn, sizeof(vn));
                    if (ibmi_ir_type_is_string(&v->type)) {
                        eb_printf(o, "    (void)ibmi_rt_prtf_set_str(&ctx->p_%s, ", fcn);
                        eb_append_cstr(o, f->fields[j].name);
                        eb_printf(o, ", ctx->g_%s);\n", vn);
                    } else {
                        eb_printf(o, "    (void)ibmi_rt_prtf_set_num128(&ctx->p_%s, ", fcn);
                        eb_append_cstr(o, f->fields[j].name);
                        eb_printf(o, ", ctx->g_%s, %uu);\n", vn, v->type.scale);
                    }
                }
                eb_append(o, "}\n\n");
            }
        } else {
            for (k = 0u; k < f->n_formats; k++) {
                char fmcn[96];
                em_c_ident(f->formats[k].name, fmcn, sizeof(fmcn));

                eb_printf(o, "static inline void rpg_dspf_to_%s_%s(RpgModCtx *ctx) {\n    (void)ctx;\n", fcn, fmcn);
                for (j = 0u; j < f->n_fields; j++) {
                    const IbmiIrVar *v;
                    const IbmiIrDs *ads = NULL;
                    const IbmiIrDsField *afld = NULL;
                    char vn[96];
                    if (!em_eq_ci(f->fields[j].fmt_name, f->formats[k].name)) continue;
                    v = ibmi_ir_find_var(m, NULL, f->fields[j].name);
                    if (v == NULL) continue;
                    if (v->is_ds_alias) {
                        if (em_find_global_ds_alias_field(m, v, &ads, &afld)) {
                            char dcn[96];
                            em_c_ident(ads->name, dcn, sizeof(dcn));
                            if (ibmi_ir_type_is_string(&afld->type)) {
                                eb_printf(o, "    (void)ibmi_rt_dspf_set_str(&ctx->d_%s, ", fcn);
                                eb_append_cstr(o, f->formats[k].name);
                                eb_append(o, ", ");
                                eb_append_cstr(o, f->fields[j].name);
                                eb_append(o, ", ");
                                em_emit_global_ds_field_read(o, dcn, ads, afld);
                                eb_append(o, ");\n");
                            } else {
                                eb_printf(o, "    (void)ibmi_rt_dspf_set_num128(&ctx->d_%s, ", fcn);
                                eb_append_cstr(o, f->formats[k].name);
                                eb_append(o, ", ");
                                eb_append_cstr(o, f->fields[j].name);
                                eb_append(o, ", ");
                                em_emit_global_ds_field_read(o, dcn, ads, afld);
                                eb_printf(o, ", %uu);\n", afld->type.scale);
                            }
                        }
                        continue;
                    }
                    em_c_ident(v->name, vn, sizeof(vn));
                    if (ibmi_ir_type_is_string(&v->type)) {
                        eb_printf(o, "    (void)ibmi_rt_dspf_set_str(&ctx->d_%s, ", fcn);
                        eb_append_cstr(o, f->formats[k].name);
                        eb_append(o, ", ");
                        eb_append_cstr(o, f->fields[j].name);
                        eb_printf(o, ", ctx->g_%s);\n", vn);
                    } else {
                        eb_printf(o, "    (void)ibmi_rt_dspf_set_num128(&ctx->d_%s, ", fcn);
                        eb_append_cstr(o, f->formats[k].name);
                        eb_append(o, ", ");
                        eb_append_cstr(o, f->fields[j].name);
                        eb_printf(o, ", ctx->g_%s, %uu);\n", vn, v->type.scale);
                    }
                }
                eb_append(o, "}\n");

                eb_printf(o, "static inline void rpg_dspf_from_%s_%s(RpgModCtx *ctx) {\n    (void)ctx;\n", fcn, fmcn);
                for (j = 0u; j < f->n_fields; j++) {
                    const IbmiIrVar *v;
                    const IbmiIrDs *ads = NULL;
                    const IbmiIrDsField *afld = NULL;
                    char vn[96];
                    if (!em_eq_ci(f->fields[j].fmt_name, f->formats[k].name)) continue;
                    if (!f->formats[k].is_sfl && f->fields[j].dsp_usage == 'O') continue; /* non-SFL output-only */
                    v = ibmi_ir_find_var(m, NULL, f->fields[j].name);
                    if (v == NULL) continue;
                    if (v->is_ds_alias) {
                        if (em_find_global_ds_alias_field(m, v, &ads, &afld)) {
                            char dcn[96], raw_expr[160], off_expr[32];
                            em_c_ident(ads->name, dcn, sizeof(dcn));
                            snprintf(raw_expr, sizeof(raw_expr), "ctx->ds_%s.raw", dcn);
                            snprintf(off_expr, sizeof(off_expr), "%uu", afld->byte_offset);
                            if (ibmi_ir_type_is_string(&afld->type)) {
                                unsigned cap = afld->type.length > 0u ? afld->type.length + 1u
                                             : (afld->byte_len > 0u ? afld->byte_len + 1u : 256u);
                                eb_printf(o, "    { char dtmp_[%u]; dtmp_[0] = '\\0'; (void)ibmi_rt_dspf_get_str(&ctx->d_%s, ",
                                          cap, fcn);
                                eb_append_cstr(o, f->formats[k].name);
                                eb_append(o, ", ");
                                eb_append_cstr(o, f->fields[j].name);
                                eb_append(o, ", dtmp_, sizeof(dtmp_)); ");
                                em_emit_byte_ds_set_val(raw_expr, ads->byte_size, off_expr, afld, "dtmp_", o);
                                eb_append(o, "    }\n");
                            } else {
                                eb_printf(o, "    { ibmi_i128_t ntmp_ = 0; (void)ibmi_rt_dspf_get_num128(&ctx->d_%s, ", fcn);
                                eb_append_cstr(o, f->formats[k].name);
                                eb_append(o, ", ");
                                eb_append_cstr(o, f->fields[j].name);
                                eb_printf(o, ", %uu, &ntmp_); ", afld->type.scale);
                                em_emit_byte_ds_set_val(raw_expr, ads->byte_size, off_expr, afld, "ntmp_", o);
                                eb_append(o, "    }\n");
                            }
                        }
                        continue;
                    }
                    em_c_ident(v->name, vn, sizeof(vn));
                    if (ibmi_ir_type_is_string(&v->type)) {
                        eb_printf(o, "    (void)ibmi_rt_dspf_get_str(&ctx->d_%s, ", fcn);
                        eb_append_cstr(o, f->formats[k].name);
                        eb_append(o, ", ");
                        eb_append_cstr(o, f->fields[j].name);
                        eb_printf(o, ", ctx->g_%s, sizeof(ctx->g_%s));\n", vn, vn);
                    } else {
                        eb_printf(o, "    (void)ibmi_rt_dspf_get_num128(&ctx->d_%s, ", fcn);
                        eb_append_cstr(o, f->formats[k].name);
                        eb_append(o, ", ");
                        eb_append_cstr(o, f->fields[j].name);
                        eb_printf(o, ", %uu, &ctx->g_%s);\n", v->type.scale, vn);
                    }
                }
                eb_append(o, "}\n\n");
            }
        }
    }
}

/* =========================================================================
 * Section 5: Public Entry Point (`ibmi_c_emit_module`)
 * ========================================================================= */

int ibmi_c_emit_module(const IbmiIrModule *m, char **c_out, size_t *c_len_out,
                       char *err, size_t err_size)
{
    EmitBuf o;
    EmitCtx ec;
    size_t i, j;

    if (m == NULL || c_out == NULL) {
        if (err != NULL && err_size > 0u) snprintf(err, err_size, "NULL IR module or output");
        return -1;
    }

    eb_init(&o);
    em_emit_preamble(&o);

    /* 1. Data Structure typedefs (module-level and proc-level) */
    for (i = 0u; i < m->n_structs; i++) {
        em_emit_ds_typedef(&o, &m->structs[i], "");
    }
    for (i = 0u; i < m->n_procs; i++) {
        char pfx[80];
        if (m->procs[i].is_main) continue;
        em_c_ident(m->procs[i].name, pfx, sizeof(pfx) - 2u);
        strcat(pfx, "_");
        for (j = 0u; j < m->procs[i].n_structs; j++) {
            em_emit_ds_typedef(&o, &m->procs[i].structs[j], pfx);
        }
    }

    /* 2. Stateless Module Context struct RpgModCtx */
    eb_append(&o, "typedef struct RpgModCtx {\n"
                  "    IbmiJob *job;\n"
                  "    RpgStrPool sb;\n"
                  "    ibmi_i128_t inlr;\n"
                  "    char inds[99];\n"
                  "    char ka_ky[24];\n"
                  "    char of_inds[8];\n"
                  "    int last_found;\n"
                  "    int last_eof;\n"
                  "    int last_equal;\n"
                  "    int last_error;\n"
                  "    int last_status;\n"
                  "    int mon_active;\n"
                  "    int err_raised;\n"
                  "    int unhandled_err;\n"
                  "    size_t n_parms;\n"
                  "    ibmi_i128_t dummy_i64;\n"
                  "    char ds_arg_buf[4][2048];\n"
                  "    ibmi_i128_t ds_arg_i64[4];\n"
                  "    ibmi_i128_t tmp_i64;\n"
                  "    const char *tmp_str;\n");
    for (i = 0u; i < m->n_files; i++) {
        char fcn[96];
        em_c_ident(m->files[i].name, fcn, sizeof(fcn));
        if (m->files[i].kind == IBMI_IR_FILE_WORKSTN) {
            eb_printf(&o, "    IbmiRpgDspf d_%s;\n", fcn);
        } else if (m->files[i].kind == IBMI_IR_FILE_PRINTER) {
            eb_printf(&o, "    IbmiRpgPrtf p_%s;\n", fcn);
        } else {
            eb_printf(&o, "    IbmiRpgFile f_%s;\n", fcn);
        }
    }
    if (m->uses_sql) {
        eb_append(&o, "    IbmiRpgSql sql;\n");
    }
    for (i = 0u; i < m->n_structs; i++) {
        const IbmiIrDs *ds = &m->structs[i];
        char dcn[96];
        if (ds->is_template || ds->is_indds || ds->name[0] == '\0') continue;
        em_c_ident(ds->name, dcn, sizeof(dcn));
        if (ds->dim > 0u) eb_printf(&o, "    RpgDs_%s ds_%s[%u];\n", dcn, dcn, ds->dim);
        else eb_printf(&o, "    RpgDs_%s ds_%s;\n", dcn, dcn);
        if (ds->is_auto_dim && ds->dim > 0u) eb_printf(&o, "    size_t alen_ds_%s;\n", dcn);
    }
    for (i = 0u; i < m->n_globals; i++) {
        const IbmiIrVar *v = &m->globals[i];
        char vn[96];
        if (v->is_ds_alias || v->type.kind == IBMI_IR_TY_DS) continue;
        em_c_ident(v->name, vn, sizeof(vn));
        if (ibmi_ir_type_is_string(&v->type)) {
            unsigned cap = v->type.length > 0u ? v->type.length + 1u : 256u;
            if (v->dim > 0u) eb_printf(&o, "    char g_%s[%u][%u];\n", vn, v->dim, cap);
            else eb_printf(&o, "    char g_%s[%u];\n", vn, cap);
        } else {
            if (v->dim > 0u) eb_printf(&o, "    ibmi_i128_t g_%s[%u];\n", vn, v->dim);
            else eb_printf(&o, "    ibmi_i128_t g_%s;\n", vn);
        }
        if (v->is_auto_dim && v->dim > 0u) eb_printf(&o, "    size_t alen_%s;\n", vn);
    }
    eb_append(&o, "} RpgModCtx;\n\n");

    /* Safe 128-bit add/sub/neg/abs/mul/divide/rem helpers (zero signed overflow UB) */
    eb_append(&o,
        "static inline ibmi_i128_t rpg_check_digits_ctx(RpgModCtx *ctx, ibmi_i128_t v, unsigned digits) {\n"
        "    int pe = 0, ps = 0;\n"
        "    ibmi_i128_t r = rpg_check_digits(v, digits, &pe, &ps);\n"
        "    if (pe) { ctx->last_error = 1; ctx->last_status = ps; ctx->err_raised = 1; }\n"
        "    return r;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_add(RpgModCtx *ctx, ibmi_i128_t a, ibmi_i128_t b) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    if (ibmi_rt_dec128_add(a, b, &out) != IBMI_DEC_OK) {\n"
        "        ctx->last_error = 1; ctx->last_status = 103; ctx->err_raised = 1; return 0;\n"
        "    }\n"
        "    return out;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_sub(RpgModCtx *ctx, ibmi_i128_t a, ibmi_i128_t b) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    if (ibmi_rt_dec128_sub(a, b, &out) != IBMI_DEC_OK) {\n"
        "        ctx->last_error = 1; ctx->last_status = 103; ctx->err_raised = 1; return 0;\n"
        "    }\n"
        "    return out;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_neg(RpgModCtx *ctx, ibmi_i128_t a) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    if (ibmi_rt_dec128_neg(a, &out) != IBMI_DEC_OK) {\n"
        "        ctx->last_error = 1; ctx->last_status = 103; ctx->err_raised = 1; return 0;\n"
        "    }\n"
        "    return out;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_abs(RpgModCtx *ctx, ibmi_i128_t a) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    if (ibmi_rt_dec128_abs(a, &out) != IBMI_DEC_OK) {\n"
        "        ctx->last_error = 1; ctx->last_status = 103; ctx->err_raised = 1; return 0;\n"
        "    }\n"
        "    return out;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_mul(RpgModCtx *ctx, ibmi_i128_t a, ibmi_i128_t b) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    if (ibmi_rt_dec128_mul(a, b, &out) != IBMI_DEC_OK) {\n"
        "        ctx->last_error = 1; ctx->last_status = 103; ctx->err_raised = 1; return 0;\n"
        "    }\n"
        "    return out;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_mul_round(RpgModCtx *ctx, ibmi_i128_t a, unsigned as, "
        "ibmi_i128_t b, unsigned bs, unsigned os, int ha) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    if (ibmi_rt_dec128_mul_div_round(a, as, b, bs, (ibmi_i128_t)1, 0u, os, ha, &out) != IBMI_DEC_OK) {\n"
        "        ctx->last_error = 1; ctx->last_status = 103; ctx->err_raised = 1; return 0;\n"
        "    }\n"
        "    return out;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_mul_scale(RpgModCtx *ctx, ibmi_i128_t a, unsigned as, "
        "ibmi_i128_t b, unsigned bs, unsigned os) {\n"
        "    return rpg_safe_mul_round(ctx, a, as, b, bs, os, 0);\n"
        "}\n"
        "static inline ibmi_i128_t rpg_safe_div(RpgModCtx *ctx, ibmi_i128_t a, unsigned as, "
        "ibmi_i128_t b, unsigned bs, unsigned os, int ha) {\n"
        "    ibmi_i128_t out = 0;\n"
        "    int rc;\n"
        "    if (b == 0) { ctx->last_error = 1; ctx->last_status = 102; ctx->err_raised = 1; return 0; }\n"
        "    rc = ibmi_rt_dec128_mul_div_round(a, as, (ibmi_i128_t)1, 0u, b, bs, os, ha, &out);\n"
        "    if (rc != IBMI_DEC_OK) {\n"
        "        ctx->last_error = 1; ctx->last_status = (rc == IBMI_DEC_ERR_DIVZERO) ? 102 : 103; ctx->err_raised = 1; return 0;\n"
        "    }\n"
        "    return out;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_idiv(RpgModCtx *ctx, ibmi_i128_t a, ibmi_i128_t b) {\n"
        "    const ibmi_i128_t i128_min = (ibmi_i128_t)((ibmi_u128_t)1u << 127);\n"
        "    if (b == 0) { ctx->last_error = 1; ctx->last_status = 102; ctx->err_raised = 1; return 0; }\n"
        "    if (a == i128_min && b == (ibmi_i128_t)-1) { ctx->last_error = 1; ctx->last_status = 103; ctx->err_raised = 1; return 0; }\n"
        "    return a / b;\n"
        "}\n"
        "static inline ibmi_i128_t rpg_rem(RpgModCtx *ctx, ibmi_i128_t a, ibmi_i128_t b) {\n"
        "    const ibmi_i128_t i128_min = (ibmi_i128_t)((ibmi_u128_t)1u << 127);\n"
        "    if (b == 0) { ctx->last_error = 1; ctx->last_status = 102; ctx->err_raised = 1; return 0; }\n"
        "    if (a == i128_min && b == (ibmi_i128_t)-1) { return 0; }\n"
        "    return a % b;\n"
        "}\n\n");

    /* 2b. Immutable .rodata module identity key (ZERO mutable process globals) */
    {
        char mod_key[512];
        em_build_mod_key(m, mod_key, sizeof(mod_key));
        eb_append(&o, "static const char IBMI_MOD_KEY[] = ");
        eb_append_cstr(&o, mod_key);
        eb_append(&o, ";\n"
                      "static const char *rpg_mod_key(char *buf, size_t cap) {\n"
                      "    snprintf(buf, cap, \"%.64s@%p\", IBMI_MOD_KEY, (const void *)IBMI_MOD_KEY);\n"
                      "    return buf;\n"
                      "}\n\n");
    }

    /* 3. Context init / open / free helpers */
    memset(&ec, 0, sizeof(ec));
    ec.m = m;
    ec.proc = NULL;
    ec.out = &o;

    eb_append(&o, "static void rpg_ctx_free(RpgModCtx *ctx);\n"
                  "static void rpg_mod_ctx_dtor(void *p) {\n"
                  "    if (p != NULL) {\n"
                  "        rpg_ctx_free((RpgModCtx *)p);\n"
                  "    }\n"
                  "}\n\n");

    eb_append(&o, "static void rpg_ctx_init(RpgModCtx *ctx, IbmiJob *job) {\n"
                  "    memset(ctx, 0, sizeof(*ctx));\n"
                  "    ctx->job = job;\n"
                  "    memset(ctx->inds, '0', 99u);\n"
                  "    memset(ctx->ka_ky, '0', 24u);\n"
                  "    memset(ctx->of_inds, '0', 8u);\n"
                  "    (void)IBMI_MOD_KEY; (void)rpg_mod_key; (void)rpg_mod_ctx_dtor;\n"
                  "    (void)rpg_sbuf_next; (void)rpg_sbuf_alloc; (void)rpg_sbuf_free; (void)rpg_arr_idx; (void)rpg_ind_idx;\n"
                  "    (void)rpg_ds_get_str_tmp; (void)rpg_ds_get_vchar_tmp; (void)rpg_ds_to_str_tmp;\n"
                  "    (void)rpg_abs; (void)rpg_rescale; (void)rpg_parse_dec; (void)rpg_parse_dec_h;\n"
                  "    (void)rpg_fmt_num; (void)rpg_fmt_char_num; (void)rpg_fmt_zdigits; (void)rpg_trim; (void)rpg_triml;\n"
                  "    (void)rpg_trimr; (void)rpg_left; (void)rpg_right; (void)rpg_min2; (void)rpg_max2; (void)rpg_sqrt_i128; (void)rpg_editw; (void)rpg_trim_chars; (void)rpg_subst; (void)rpg_subst_fixed;\n"
                  "    (void)rpg_xlate; (void)rpg_editc; (void)rpg_case;\n"
                  "    (void)rpg_str_cat; (void)rpg_str_cmp; (void)rpg_str_assign;\n"
                  "    (void)rpg_str_assign_r; (void)rpg_copy_pad;\n"
                  "    (void)rpg_date_now; (void)rpg_time_now; (void)rpg_ts_now;\n"
                  "    (void)rpg_date_cvt; (void)rpg_date_add_days;\n"
                  "    (void)rpg_date_add_months; (void)rpg_date_add_years;\n"
                  "    (void)rpg_date_diff; (void)rpg_test_dtz; (void)rpg_udate; (void)rpg_time_num; (void)rpg_scanrpl; (void)rpg_split_arr;\n"
                  "    (void)rpg_check_digits_ctx; (void)rpg_safe_div; (void)rpg_safe_mul_scale; (void)rpg_idiv; (void)rpg_rem;\n");
    for (i = 0u; i < m->n_files; i++) {
        char fcn[96];
        em_c_ident(m->files[i].name, fcn, sizeof(fcn));
        if (m->files[i].kind == IBMI_IR_FILE_WORKSTN) {
            eb_printf(&o, "    ibmi_rt_dspf_init(&ctx->d_%s);\n", fcn);
        } else if (m->files[i].kind == IBMI_IR_FILE_PRINTER) {
            eb_printf(&o, "    ibmi_rt_prtf_init(&ctx->p_%s);\n", fcn);
        } else {
            eb_printf(&o, "    ibmi_rt_file_init(&ctx->f_%s);\n", fcn);
        }
    }
    if (m->uses_sql) {
        size_t ci;
        eb_append(&o, "    ibmi_rt_sql_init(&ctx->sql, job);\n");
        for (ci = 0u; ci < m->n_cursors; ci++) {
            const IbmiIrSqlCursor *c = &m->cursors[ci];
            if (c->name[0] != '\0' && c->sql_text != NULL && c->sql_text[0] != '\0') {
                eb_append(&o, "    (void)ibmi_rt_sql_declare_cursor_ex(&ctx->sql, ");
                eb_append_cstr(&o, c->name);
                eb_append(&o, ", ");
                eb_append_cstr(&o, c->sql_text);
                eb_printf(&o, ", %d);\n", c->with_hold ? 1 : 0);
            }
        }
    }
    for (i = 0u; i < m->n_globals; i++) {
        const IbmiIrVar *v = &m->globals[i];
        char vn[96];
        if (v->is_ds_alias || v->type.kind == IBMI_IR_TY_DS || v->init_expr == NULL || v->dim > 0u) continue;
        em_c_ident(v->name, vn, sizeof(vn));
        if (ibmi_ir_type_is_string(&v->type)) {
            eb_printf(&o, "    rpg_str_assign(ctx->g_%s, sizeof(ctx->g_%s), ", vn, vn);
            em_emit_expr(&ec, v->init_expr, &o);
            eb_append(&o, ");\n");
        } else {
            eb_printf(&o, "    ctx->g_%s = ", vn);
            em_emit_rescaled(&ec, v->init_expr, v->type.scale, 0, &o);
            eb_append(&o, ";\n");
        }
    }
    for (i = 0u; i < m->n_structs; i++) {
        const IbmiIrDs *ds = &m->structs[i];
        char dcn[96], raw_expr[160];
        if (ds->is_template || ds->is_indds || !ds->is_byte_backed || ds->name[0] == '\0') continue;
        em_c_ident(ds->name, dcn, sizeof(dcn));
        if (ds->dim > 0u) {
            eb_printf(&o, "    for (size_t dsi_ = 0u; dsi_ < %uu; dsi_++) {\n", ds->dim);
            snprintf(raw_expr, sizeof(raw_expr), "ctx->ds_%s[dsi_].raw", dcn);
            em_emit_ds_init_fields(&ec, ds, raw_expr, 2);
            eb_append(&o, "    }\n");
        } else {
            snprintf(raw_expr, sizeof(raw_expr), "ctx->ds_%s.raw", dcn);
            em_emit_ds_init_fields(&ec, ds, raw_expr, 1);
        }
    }
    /* Compile-time data tables (** / ** CTDATA(arr)) initialization */
    for (i = 0u; i < m->n_ctdata; i++) {
        const IbmiIrCtData *ct = &m->ctdata[i];
        const IbmiIrDs *tds = NULL;
        const IbmiIrDsField *tfld = NULL;
        const IbmiIrVar *tvar = NULL;
        size_t si, fi, li, elem_idx = 0u;
        uint32_t dim = 0u, elem_len = 0u;
        uint16_t perrcd = 1u;

        /* 1. Match DS subfield by name (or first CTDATA DS subfield if unnamed **) */
        for (si = 0u; si < m->n_structs && tfld == NULL; si++) {
            const IbmiIrDs *ds = &m->structs[si];
            if (ds->is_template || ds->is_indds || !ds->is_byte_backed || ds->name[0] == '\0') continue;
            for (fi = 0u; fi < ds->n_fields; fi++) {
                if ((ct->arr_name[0] != '\0' && em_eq_ci(ds->fields[fi].name, ct->arr_name))
                        || (ct->arr_name[0] == '\0' && ds->fields[fi].is_ctdata)) {
                    tds = ds;
                    tfld = &ds->fields[fi];
                    dim = tfld->dim > 0u ? tfld->dim : 1u;
                    elem_len = tfld->byte_len > 0u ? tfld->byte_len : 1u;
                    perrcd = tfld->perrcd > 0u ? tfld->perrcd : 1u;
                    break;
                }
            }
        }
        /* 2. Fallback to standalone global array variable */
        if (tfld == NULL) {
            for (si = 0u; si < m->n_globals; si++) {
                const IbmiIrVar *v = &m->globals[si];
                if (v->is_ds_alias || v->type.kind == IBMI_IR_TY_DS) continue;
                if ((ct->arr_name[0] != '\0' && em_eq_ci(v->name, ct->arr_name))
                        || (ct->arr_name[0] == '\0' && v->is_ctdata)) {
                    tvar = v;
                    dim = v->dim > 0u ? v->dim : 1u;
                    elem_len = v->type.length > 0u ? v->type.length
                             : (v->type.digits > 0u ? v->type.digits : 1u);
                    perrcd = v->perrcd > 0u ? v->perrcd : 1u;
                    break;
                }
            }
        }
        if (tfld == NULL && tvar == NULL) continue;
        for (li = 0u; li < ct->n_lines && elem_idx < dim; li++) {
            const char *ln = ct->lines[li] != NULL ? ct->lines[li] : "";
            size_t llen = strlen(ln);
            uint16_t pi;
            for (pi = 0u; pi < perrcd && elem_idx < dim; pi++, elem_idx++) {
                char slice[512];
                size_t start = (size_t)pi * (size_t)elem_len;
                size_t slen = 0u;
                if (start < llen) {
                    slen = llen - start;
                    if (slen > elem_len) slen = elem_len;
                    if (slen >= sizeof(slice)) slen = sizeof(slice) - 1u;
                    memcpy(slice, ln + start, slen);
                }
                slice[slen] = '\0';
                if (tfld != NULL && tds != NULL) {
                    char dcn[96];
                    size_t off = (size_t)tfld->byte_offset + elem_idx * (size_t)elem_len;
                    em_c_ident(tds->name, dcn, sizeof(dcn));
                    if (ibmi_ir_type_is_string(&tfld->type)) {
                        eb_printf(&o, "    ibmi_rt_ds_set_char(ctx->ds_%s.raw, %uu, %zuu, %uu, ",
                                  dcn, tds->byte_size, off, elem_len);
                        eb_append_cstr(&o, slice);
                        eb_append(&o, ");\n");
                    } else if (tfld->type.kind == IBMI_IR_TY_PACKED) {
                        uint16_t pscale = (strchr(slice, '.') != NULL) ? tfld->type.scale : 0u;
                        eb_printf(&o, "    ibmi_rt_ds_set_packed128(ctx->ds_%s.raw, %uu, %zuu, %uu, %uu, rpg_parse_dec(",
                                  dcn, tds->byte_size, off, tfld->type.digits, tfld->type.scale);
                        eb_append_cstr(&o, slice);
                        eb_printf(&o, ", %uu), %uu);\n", pscale, tfld->type.scale);
                    } else if (tfld->type.kind == IBMI_IR_TY_ZONED) {
                        uint16_t pscale = (strchr(slice, '.') != NULL) ? tfld->type.scale : 0u;
                        eb_printf(&o, "    ibmi_rt_ds_set_zoned128(ctx->ds_%s.raw, %uu, %zuu, %uu, %uu, rpg_parse_dec(",
                                  dcn, tds->byte_size, off, tfld->type.digits, tfld->type.scale);
                        eb_append_cstr(&o, slice);
                        eb_printf(&o, ", %uu), %uu);\n", pscale, tfld->type.scale);
                    } else {
                        eb_printf(&o, "    ibmi_rt_ds_set_int(ctx->ds_%s.raw, %uu, %zuu, %uu, (int64_t)rpg_parse_dec(",
                                  dcn, tds->byte_size, off, elem_len);
                        eb_append_cstr(&o, slice);
                        eb_append(&o, ", 0u));\n");
                    }
                } else if (tvar != NULL) {
                    char vn[96];
                    em_c_ident(tvar->name, vn, sizeof(vn));
                    if (ibmi_ir_type_is_string(&tvar->type)) {
                        eb_printf(&o, "    rpg_str_assign(ctx->g_%s[%zu], sizeof(ctx->g_%s[%zu]), ",
                                  vn, elem_idx, vn, elem_idx);
                        eb_append_cstr(&o, slice);
                        eb_append(&o, ");\n");
                    } else {
                        uint16_t pscale = (strchr(slice, '.') != NULL) ? tvar->type.scale : 0u;
                        eb_printf(&o, "    ctx->g_%s[%zu] = rpg_parse_dec(", vn, elem_idx);
                        eb_append_cstr(&o, slice);
                        eb_printf(&o, ", %uu);\n", pscale);
                    }
                }
            }
        }
    }
    eb_append(&o, "}\n\n");

    eb_append(&o, "static int rpg_open_auto_files(RpgModCtx *ctx, char *err, size_t err_size) {\n"
                  "    (void)ctx; (void)err; (void)err_size;\n");
    for (i = 0u; i < m->n_files; i++) {
        const IbmiIrFile *f = &m->files[i];
        char fcn[96];
        if (f->usropn) continue;
        if (f->kind == IBMI_IR_FILE_DISK && em_file_has_pf_conflict(m, i)) continue;
        em_c_ident(f->name, fcn, sizeof(fcn));
        if (f->kind == IBMI_IR_FILE_WORKSTN) {
            eb_append(&o, "    if (ibmi_rt_dspf_open(ctx->job, ");
            if (f->lib_hint[0]) eb_append_cstr(&o, f->lib_hint);
            else eb_append(&o, "NULL");
            eb_append(&o, ", ");
            eb_append_cstr(&o, f->extfile[0] ? f->extfile : f->name);
            eb_printf(&o, ", &ctx->d_%s, err, err_size) != 0) return -1;\n", fcn);
        } else if (f->kind == IBMI_IR_FILE_PRINTER) {
            eb_append(&o, "    if (ibmi_rt_prtf_open(ctx->job, ");
            if (f->lib_hint[0]) eb_append_cstr(&o, f->lib_hint);
            else eb_append(&o, "NULL");
            eb_append(&o, ", ");
            eb_append_cstr(&o, f->extfile[0] ? f->extfile : f->name);
            eb_printf(&o, ", %uu, &ctx->p_%s, err, err_size) != 0) return -1;\n",
                      (unsigned)f->page_cols, fcn);
        } else {
            const char *mode = (f->usage & (IBMI_IR_USAGE_UPDATE | IBMI_IR_USAGE_DELETE)) ? "IBMI_STORE_UPDATE" :
                               (f->usage & IBMI_IR_USAGE_OUTPUT) && !(f->usage & IBMI_IR_USAGE_INPUT) ? "IBMI_STORE_OUTPUT" :
                               (f->usage & IBMI_IR_USAGE_OUTPUT) ? "IBMI_STORE_UPDATE" : "IBMI_STORE_INPUT";
            eb_append(&o, "    if (ibmi_rt_file_open(ctx->job, ");
            if (f->lib_hint[0]) eb_append_cstr(&o, f->lib_hint);
            else eb_append(&o, "NULL");
            eb_append(&o, ", ");
            eb_append_cstr(&o, f->extfile[0] ? f->extfile : f->name);
            eb_printf(&o, ", %s, &ctx->f_%s, err, err_size) != 0) return -1;\n", mode, fcn);
        }
    }
    eb_append(&o, "    return 0;\n}\n\n");

    eb_append(&o, "static void rpg_ctx_free(RpgModCtx *ctx) {\n    (void)ctx;\n");
    for (i = 0u; i < m->n_files; i++) {
        char fcn[96];
        em_c_ident(m->files[i].name, fcn, sizeof(fcn));
        if (m->files[i].kind == IBMI_IR_FILE_WORKSTN) {
            eb_printf(&o, "    (void)ibmi_rt_dspf_close(&ctx->d_%s);\n", fcn);
        } else if (m->files[i].kind == IBMI_IR_FILE_PRINTER) {
            eb_printf(&o, "    (void)ibmi_rt_prtf_close(&ctx->p_%s);\n", fcn);
        } else {
            eb_printf(&o, "    (void)ibmi_rt_file_close(&ctx->f_%s);\n", fcn);
        }
    }
    if (m->uses_sql) {
        eb_append(&o, "    ibmi_rt_sql_free(&ctx->sql);\n");
    }
    eb_append(&o, "    rpg_sbuf_free(&ctx->sb);\n}\n\n");

    /* 4. File / DSPF sync helpers */
    em_emit_file_sync_helpers(&o, m);

    /* 5. External bound (*SRVPGM) prototype declarations */
    for (i = 0u; i < m->n_protos; i++) {
        const IbmiIrProto *pr = &m->protos[i];
        if (pr->ext_kind != IBMI_IR_EXT_BOUND) continue;
        if (ibmi_ir_find_proc(m, pr->name) != NULL) continue;
        em_emit_extern_proto(&o, pr);
    }
    eb_append(&o, "\n");

    /* 6. Forward declarations for local procedures & subroutines */
    for (i = 0u; i < m->n_procs; i++) {
        if (m->procs[i].is_main) continue;
        em_emit_proc_sig(&o, &m->procs[i], 0);
        eb_append(&o, ";\n");
    }
    for (i = 0u; i < m->n_main_subrs; i++) {
        char srn[96];
        em_c_ident(m->main_subrs[i].name, srn, sizeof(srn));
        eb_printf(&o, "static inline void rpg_sr_MAIN_%s(RpgModCtx *ctx);\n", srn);
    }
    eb_append(&o, "\n");

    /* 7. Main subroutines */
    for (i = 0u; i < m->n_main_subrs; i++) {
        char srn[96];
        EmitBuf sr_decls, sr_body;
        eb_init(&sr_decls);
        eb_init(&sr_body);
        em_c_ident(m->main_subrs[i].name, srn, sizeof(srn));
        ec.proc = NULL;
        ec.in_main_subr = 1;
        ec.out = &sr_body;
        ec.proc_decls = &sr_decls;
        em_emit_stmt_list(&ec, &m->main_subrs[i].body, 1);
        ec.out = &o;
        ec.proc_decls = NULL;
        ec.in_main_subr = 0;
        eb_printf(&o, "static inline void rpg_sr_MAIN_%s(RpgModCtx *ctx) {\n    (void)ctx;\n", srn);
        if (sr_decls.len > 0u) eb_append_n(&o, sr_decls.data, sr_decls.len);
        if (sr_body.len > 0u) eb_append_n(&o, sr_body.data, sr_body.len);
        eb_append(&o, "}\n\n");
        eb_free(&sr_decls);
        eb_free(&sr_body);
    }

    /* 8. Procedures (internal implementation + optional EXPORT wrapper) */
    for (i = 0u; i < m->n_procs; i++) {
        const IbmiIrProc *pr = &m->procs[i];
        char pcn[96];
        if (pr->is_main) continue;
        em_c_ident(pr->name, pcn, sizeof(pcn));
        ec.proc = pr;

        em_emit_proc_sig(&o, pr, 0);
        eb_append(&o, " {\n    (void)ctx;\n");
        if (em_is_str_or_ds(&pr->ret_type)) {
            eb_append(&o, "    (void)ret_buf; (void)ret_cap;\n");
        }
        /* Suppress unused-param warnings */
        for (j = 0u; j < pr->n_vars; j++) {
            const IbmiIrVar *v = &pr->vars[j];
            char vn[96];
            if (!v->is_param) continue;
            em_c_ident(v->name, vn, sizeof(vn));
            eb_printf(&o, "    (void)p_%s;\n", vn);
            if (em_is_str_or_ds(&v->type) && !v->is_const && !v->is_value) {
                eb_printf(&o, "    (void)p_%s_cap;\n", vn);
            } else if (v->is_value && ibmi_ir_type_is_string(&v->type) && v->dim == 0u) {
                unsigned cap = v->type.length > 0u ? v->type.length + 1u : 256u;
                eb_printf(&o, "    char lv_%s[%u]; rpg_str_assign(lv_%s, sizeof(lv_%s), p_%s ? p_%s : \"\"); (void)lv_%s;\n",
                          vn, cap, vn, vn, vn, vn, vn);
            } else if (v->is_value && v->dim > 0u && ibmi_ir_type_is_string(&v->type)) {
                unsigned cap = v->type.length > 0u ? v->type.length + 1u : 256u;
                eb_printf(&o, "    char lv_%s[%u][%u]; memset(lv_%s, 0, sizeof(lv_%s)); "
                              "if (p_%s != NULL) memcpy(lv_%s, p_%s, sizeof(lv_%s)); (void)lv_%s;\n",
                          vn, v->dim, cap, vn, vn, vn, vn, vn, vn, vn);
            } else if (v->is_value && v->dim > 0u && !em_is_str_or_ds(&v->type)) {
                eb_printf(&o, "    ibmi_i128_t lv_%s[%u]; memset(lv_%s, 0, sizeof(lv_%s)); "
                              "if (p_%s != NULL) memcpy(lv_%s, p_%s, sizeof(lv_%s)); (void)lv_%s;\n",
                          vn, v->dim, vn, vn, vn, vn, vn, vn, vn);
            }
        }
        /* Local DSs */
        for (j = 0u; j < pr->n_structs; j++) {
            const IbmiIrDs *ds = &pr->structs[j];
            char dcn[96], raw_expr[160];
            if (ds->is_template || ds->is_indds || ds->name[0] == '\0') continue;
            em_c_ident(ds->name, dcn, sizeof(dcn));
            if (ds->is_byte_backed) {
                if (ds->dim > 0u) {
                    eb_printf(&o, "    RpgDs_%s_%s l_ds_%s[%u]; (void)l_ds_%s;\n",
                              pcn, dcn, dcn, ds->dim, dcn);
                    eb_printf(&o, "    for (size_t dsi_ = 0u; dsi_ < %uu; dsi_++) {\n", ds->dim);
                    snprintf(raw_expr, sizeof(raw_expr), "l_ds_%s[dsi_].raw", dcn);
                    em_emit_ds_init_fields(&ec, ds, raw_expr, 2);
                    eb_append(&o, "    }\n");
                } else {
                    eb_printf(&o, "    RpgDs_%s_%s l_ds_%s; (void)l_ds_%s;\n",
                              pcn, dcn, dcn, dcn);
                    snprintf(raw_expr, sizeof(raw_expr), "l_ds_%s.raw", dcn);
                    em_emit_ds_init_fields(&ec, ds, raw_expr, 1);
                }
            } else {
                if (ds->dim > 0u) eb_printf(&o, "    RpgDs_%s_%s l_ds_%s[%u]; memset(l_ds_%s, 0, sizeof(l_ds_%s)); (void)l_ds_%s;\n",
                                            pcn, dcn, dcn, ds->dim, dcn, dcn, dcn);
                else eb_printf(&o, "    RpgDs_%s_%s l_ds_%s; memset(&l_ds_%s, 0, sizeof(l_ds_%s)); (void)l_ds_%s;\n",
                               pcn, dcn, dcn, dcn, dcn, dcn);
            }
            if (ds->is_auto_dim && ds->dim > 0u) {
                eb_printf(&o, "    size_t l_alen_ds_%s = 0u; (void)l_alen_ds_%s;\n", dcn, dcn);
            }
        }
        /* Local variables */
        for (j = 0u; j < pr->n_vars; j++) {
            const IbmiIrVar *v = &pr->vars[j];
            char vn[96];
            if (v->is_param || v->is_ds_alias || v->type.kind == IBMI_IR_TY_DS) continue;
            em_c_ident(v->name, vn, sizeof(vn));
            if (ibmi_ir_type_is_string(&v->type)) {
                unsigned cap = v->type.length > 0u ? v->type.length + 1u : 256u;
                if (v->dim > 0u) eb_printf(&o, "    char l_%s[%u][%u]; memset(l_%s, 0, sizeof(l_%s));\n", vn, v->dim, cap, vn, vn);
                else {
                    eb_printf(&o, "    char l_%s[%u]; memset(l_%s, 0, sizeof(l_%s));\n", vn, cap, vn, vn);
                    if (v->init_expr != NULL) {
                        eb_printf(&o, "    rpg_str_assign(l_%s, sizeof(l_%s), ", vn, vn);
                        em_emit_expr(&ec, v->init_expr, &o);
                        eb_append(&o, ");\n");
                    }
                }
            } else {
                if (v->dim > 0u) eb_printf(&o, "    ibmi_i128_t l_%s[%u]; memset(l_%s, 0, sizeof(l_%s));\n", vn, v->dim, vn, vn);
                else {
                    eb_printf(&o, "    ibmi_i128_t l_%s = ", vn);
                    if (v->init_expr != NULL) em_emit_rescaled(&ec, v->init_expr, v->type.scale, 0, &o);
                    else eb_append(&o, "0");
                    eb_append(&o, ";\n");
                }
            }
            eb_printf(&o, "    (void)l_%s;\n", vn);
            if (v->is_auto_dim && v->dim > 0u) {
                eb_printf(&o, "    size_t l_alen_%s = 0u; (void)l_alen_%s;\n", vn, vn);
            }
        }
        {
            EmitBuf p_decls, p_body;
            eb_init(&p_decls);
            eb_init(&p_body);
            ec.out = &p_body;
            ec.proc_decls = &p_decls;
            em_emit_stmt_list(&ec, &pr->body, 1);
            ec.out = &o;
            ec.proc_decls = NULL;
            if (p_decls.len > 0u) eb_append_n(&o, p_decls.data, p_decls.len);
            if (p_body.len > 0u) eb_append_n(&o, p_body.data, p_body.len);
            eb_free(&p_decls);
            eb_free(&p_body);
        }
        if (pr->ret_type.kind != IBMI_IR_TY_VOID) {
            if (em_is_str_or_ds(&pr->ret_type)) {
                eb_append(&o, "    rpg_str_assign(ret_buf, ret_cap, \"\"); return ret_buf;\n");
            } else {
                eb_append(&o, "    return 0LL;\n");
            }
        }
        eb_append(&o, "}\n\n");

        /* Public EXPORT wrapper for *SRVPGM */
        if (pr->is_export) {
            int ret_str = em_is_str_or_ds(&pr->ret_type);
            const char *srv_ag = m->ctl_opt.actgrp[0] != '\0' ? m->ctl_opt.actgrp : "*CALLER";
            em_emit_proc_sig(&o, pr, 1);
            eb_append(&o, " {\n"
                          "    char err_[256];\n"
                          "    char mkey_[96];\n"
                          "    uint32_t prev_ag_ = 0u;\n"
                          "    int created_new_ = 0;\n"
                          "    int is_new_mod_ = 0;\n"
                          "    IbmiActGrp *ag_;\n"
                          "    RpgModCtx *ctx_;\n"
                          "    ag_ = ibmi_job_enter_actgrp(job, ");
            eb_append_cstr(&o, srv_ag);
            eb_append(&o, ", &prev_ag_, &created_new_, err_, sizeof(err_));\n");
            if (pr->ret_type.kind == IBMI_IR_TY_VOID) {
                eb_append(&o, "    if (ag_ == NULL) return;\n");
            } else if (ret_str) {
                eb_append(&o, "    if (ag_ == NULL) { rpg_str_assign(ret_buf, ret_cap, \"\"); return ret_buf; }\n");
            } else {
                eb_append(&o, "    if (ag_ == NULL) return 0LL;\n");
            }
            eb_append(&o, "    ctx_ = (RpgModCtx *)ibmi_job_actgrp_get_or_create_mod("
                          "job, ag_->id, rpg_mod_key(mkey_, sizeof(mkey_)), sizeof(RpgModCtx), "
                          "rpg_mod_ctx_dtor, &is_new_mod_, err_, sizeof(err_));\n");
            if (pr->ret_type.kind == IBMI_IR_TY_VOID) {
                eb_append(&o, "    if (ctx_ == NULL) { ibmi_job_leave_actgrp(job, ag_->id, prev_ag_, created_new_); return; }\n");
            } else if (ret_str) {
                eb_append(&o, "    if (ctx_ == NULL) { ibmi_job_leave_actgrp(job, ag_->id, prev_ag_, created_new_); rpg_str_assign(ret_buf, ret_cap, \"\"); return ret_buf; }\n");
            } else {
                eb_append(&o, "    if (ctx_ == NULL) { ibmi_job_leave_actgrp(job, ag_->id, prev_ag_, created_new_); return 0LL; }\n");
            }
            eb_append(&o, "    if (is_new_mod_) {\n"
                          "        rpg_ctx_init(ctx_, job);\n"
                          "        (void)rpg_open_auto_files(ctx_, err_, sizeof(err_));\n"
                          "    } else {\n"
                          "        ctx_->job = job;\n"
                          "        ctx_->sb.idx = 0u;\n"
                          "    }\n"
                          "    ctx_->err_raised = 0; ctx_->unhandled_err = 0; ctx_->mon_active = 0;\n"
                          "    if (job != NULL) job->last_unhandled_err = 0;\n");
            if (pr->ret_type.kind == IBMI_IR_TY_VOID) {
                eb_printf(&o, "    rpg_impl_%s(ctx_", pcn);
            } else if (ret_str) {
                eb_printf(&o, "    const char *r_ = rpg_impl_%s(ctx_", pcn);
            } else {
                eb_printf(&o, "    ibmi_i128_t r_ = rpg_impl_%s(ctx_", pcn);
            }
            for (j = 0u; j < pr->n_vars; j++) {
                const IbmiIrVar *v = &pr->vars[j];
                char vn[96];
                if (!v->is_param) continue;
                em_c_ident(v->name, vn, sizeof(vn));
                if (em_is_str_or_ds(&v->type) && !v->is_const && !v->is_value) {
                    eb_printf(&o, ", p_%s, p_%s_cap", vn, vn);
                } else {
                    eb_printf(&o, ", p_%s", vn);
                }
            }
            if (ret_str) eb_append(&o, ", ret_buf, ret_cap");
            eb_append(&o, ");\n"
                          "    if (ctx_->unhandled_err != 0 && job != NULL) job->last_unhandled_err = ctx_->unhandled_err;\n"
                          "    ibmi_job_leave_actgrp(job, ag_->id, prev_ag_, created_new_);\n");
            if (pr->ret_type.kind != IBMI_IR_TY_VOID) eb_append(&o, "    return r_;\n");
            eb_append(&o, "}\n\n");
        }
    }

    /* 9. Main entry point ibmi_pgm_main() (omitted for NOMAIN modules) */
    if (!m->ctl_opt.nomain) {
        const IbmiIrProc *main_proc = (m->n_procs > 0u && m->procs[0].is_main) ? &m->procs[0] : NULL;
        const char *actgrp_spec = m->ctl_opt.actgrp[0] != '\0'
                                  ? m->ctl_opt.actgrp
                                  : (m->ctl_opt.dftactgrp_no ? "QILE" : "*DFTACTGRP");
        ec.proc = NULL;
        eb_append(&o,
            "int ibmi_pgm_main(IbmiJob *job, IbmiCallArg *args, size_t n_args,\n"
            "                  char *err, size_t err_size) {\n"
            "    char mkey_[96];\n"
            "    uint32_t prev_ag = 0u;\n"
            "    int created_new = 0;\n"
            "    int is_new_mod = 0;\n"
            "    int uerr_ = 0;\n"
            "    IbmiActGrp *ag;\n"
            "    RpgModCtx *ctx;\n"
            "    (void)args; (void)n_args; (void)err; (void)err_size;\n"
            "    (void)rpg_mod_key(mkey_, sizeof(mkey_));\n"
            "    ag = ibmi_job_enter_actgrp(job, ");
        eb_append_cstr(&o, actgrp_spec);
        eb_append(&o,
            ", &prev_ag, &created_new, err, err_size);\n"
            "    if (ag == NULL) {\n"
            "        return -1;\n"
            "    }\n"
            "    ctx = (RpgModCtx *)ibmi_job_actgrp_get_or_create_mod(\n"
            "        job, ag->id, mkey_, sizeof(RpgModCtx),\n"
            "        rpg_mod_ctx_dtor, &is_new_mod, err, err_size);\n"
            "    if (ctx == NULL) {\n"
            "        ibmi_job_leave_actgrp(job, ag->id, prev_ag, created_new);\n"
            "        return -1;\n"
            "    }\n"
            "    if (is_new_mod) {\n"
            "        rpg_ctx_init(ctx, job);\n"
            "        if (rpg_open_auto_files(ctx, err, err_size) != 0) {\n"
            "            (void)ibmi_job_actgrp_destroy_mod(job, ag->id, mkey_);\n"
            "            ibmi_job_leave_actgrp(job, ag->id, prev_ag, created_new);\n"
            "            return -1;\n"
            "        }\n"
            "    } else {\n"
            "        ctx->job = job;\n"
            "        ctx->sb.idx = 0u;\n"
            "        ctx->inlr = 0;\n"
            "    }\n"
            "    ctx->err_raised = 0; ctx->unhandled_err = 0; ctx->mon_active = 0;\n"
            "    if (job != NULL) job->last_unhandled_err = 0;\n"
            "    ctx->n_parms = n_args;\n");

        /* Marshal IN parameters from IbmiCallArg[] */
        for (i = 0u; i < m->n_globals; i++) {
            const IbmiIrVar *v = &m->globals[i];
            char vn[96];
            if (!v->is_param || v->param_idx < 0) continue;
            em_c_ident(v->name, vn, sizeof(vn));
            eb_printf(&o,
                "    if (n_args > %du && args[%d].ptr != NULL "
                "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_IN))) {\n",
                v->param_idx, v->param_idx, v->param_idx, v->param_idx);
            if (v->dim > 0u) {
                /* Array entry parameter: unpack contiguous IBM i binary elements */
                if (v->type.kind == IBMI_IR_TY_PACKED) {
                    int plen = ibmi_dec_packed_length(v->type.digits);
                    if (plen < 1) plen = 4;
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %du <= args[%d].size; ai_++) {\n"
                        "            (void)ibmi_rt_packed_decode128((const uint8_t *)args[%d].ptr + ai_ * %du, %du, %uu, &ctx->g_%s[ai_]);\n"
                        "        }\n",
                        v->dim, plen, v->param_idx,
                        v->param_idx, plen, plen, v->type.digits, vn);
                } else if (v->type.kind == IBMI_IR_TY_ZONED) {
                    unsigned zlen = v->type.digits > 0u ? v->type.digits : 1u;
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%d].size; ai_++) {\n"
                        "            (void)ibmi_rt_zoned_decode128((const uint8_t *)args[%d].ptr + ai_ * %uu, %uu, &ctx->g_%s[ai_]);\n"
                        "        }\n",
                        v->dim, zlen, v->param_idx,
                        v->param_idx, zlen, zlen, vn);
                } else if (v->type.kind == IBMI_IR_TY_INT) {
                    unsigned elen = (v->type.digits <= 5u) ? 2u : (v->type.digits <= 10u ? 4u : 8u);
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%d].size; ai_++) {\n"
                        "            int64_t t_ = 0;\n"
                        "            if (%uu == 2u) { int16_t s_; memcpy(&s_, (const uint8_t *)args[%d].ptr + ai_ * 2u, 2u); t_ = s_; }\n"
                        "            else if (%uu == 4u) { int32_t s_; memcpy(&s_, (const uint8_t *)args[%d].ptr + ai_ * 4u, 4u); t_ = s_; }\n"
                        "            else { memcpy(&t_, (const uint8_t *)args[%d].ptr + ai_ * 8u, 8u); }\n"
                        "            ctx->g_%s[ai_] = (ibmi_i128_t)t_;\n"
                        "        }\n",
                        v->dim, elen, v->param_idx,
                        elen, v->param_idx,
                        elen, v->param_idx,
                        v->param_idx, vn);
                } else if (ibmi_ir_type_is_string(&v->type)) {
                    unsigned slen = v->type.length > 0u ? v->type.length : 1u;
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && ai_ * %uu < args[%d].size; ai_++) {\n"
                        "            size_t rem_ = args[%d].size - ai_ * %uu;\n"
                        "            size_t cp_ = rem_ < %uu ? rem_ : %uu;\n"
                        "            memcpy(ctx->g_%s[ai_], (const uint8_t *)args[%d].ptr + ai_ * %uu, cp_);\n"
                        "            ctx->g_%s[ai_][cp_] = '\\0';\n"
                        "        }\n",
                        v->dim, slen, v->param_idx,
                        v->param_idx, slen, slen, slen,
                        vn, v->param_idx, slen, vn);
                } else if (v->type.kind == IBMI_IR_TY_IND) {
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && ai_ < args[%d].size; ai_++) {\n"
                        "            unsigned char b_ = ((const unsigned char *)args[%d].ptr)[ai_];\n"
                        "            ctx->g_%s[ai_] = (b_ == '1' || b_ == 1u || b_ == 0xF1u) ? 1LL : 0LL;\n"
                        "        }\n",
                        v->dim, v->param_idx, v->param_idx, vn);
                } else if (v->type.kind == IBMI_IR_TY_DS) {
                    const IbmiIrDs *pds = ibmi_ir_find_ds(m, NULL, v->name);
                    if (pds == NULL && v->type.ds_name[0] != '\0') {
                        pds = ibmi_ir_find_ds(m, NULL, v->type.ds_name);
                    }
                    if (pds != NULL && pds->is_byte_backed && pds->byte_size > 0u) {
                        char dcn[96];
                        em_c_ident(pds->name, dcn, sizeof(dcn));
                        eb_printf(&o,
                            "        for (size_t ai_ = 0u; ai_ < %uu && ai_ * %uu < args[%d].size; ai_++) {\n"
                            "            size_t rem_ = args[%d].size - ai_ * %uu;\n"
                            "            size_t cp_ = rem_ < %uu ? rem_ : %uu;\n"
                            "            if (cp_ < %uu) memset(ctx->ds_%s[ai_].raw + cp_, 0x40, %uu - cp_);\n"
                            "            memcpy(ctx->ds_%s[ai_].raw, (const uint8_t *)args[%d].ptr + ai_ * %uu, cp_);\n"
                            "        }\n",
                            v->dim, pds->byte_size, v->param_idx,
                            v->param_idx, pds->byte_size,
                            pds->byte_size, pds->byte_size,
                            pds->byte_size, dcn, pds->byte_size,
                            dcn, v->param_idx, pds->byte_size);
                    }
                }
            } else if (v->type.kind == IBMI_IR_TY_DS) {
                const IbmiIrDs *pds = ibmi_ir_find_ds(m, NULL, v->name);
                if (pds == NULL && v->type.ds_name[0] != '\0') {
                    pds = ibmi_ir_find_ds(m, NULL, v->type.ds_name);
                }
                if (pds != NULL && pds->is_byte_backed && pds->byte_size > 0u) {
                    char dcn[96];
                    em_c_ident(pds->name, dcn, sizeof(dcn));
                    eb_printf(&o,
                        "        { size_t cp_ = args[%d].size < %uu ? args[%d].size : %uu;\n"
                        "          if (cp_ < %uu) memset(ctx->ds_%s.raw + cp_, 0x40, %uu - cp_);\n"
                        "          memcpy(ctx->ds_%s.raw, args[%d].ptr, cp_); }\n",
                        v->param_idx, pds->byte_size, v->param_idx, pds->byte_size,
                        pds->byte_size, dcn, pds->byte_size,
                        dcn, v->param_idx);
                }
            } else if (v->type.kind == IBMI_IR_TY_INT) {
                eb_printf(&o,
                    "        if (args[%d].size == 2u) { int16_t t_; memcpy(&t_, args[%d].ptr, 2u); ctx->g_%s = (ibmi_i128_t)t_; }\n"
                    "        else if (args[%d].size == 4u) { int32_t t_; memcpy(&t_, args[%d].ptr, 4u); ctx->g_%s = (ibmi_i128_t)t_; }\n"
                    "        else if (args[%d].size == 8u) { int64_t t_; memcpy(&t_, args[%d].ptr, 8u); ctx->g_%s = (ibmi_i128_t)t_; }\n"
                    "        else if (args[%d].size == 16u) { memcpy(&ctx->g_%s, args[%d].ptr, 16u); }\n",
                    v->param_idx, v->param_idx, vn,
                    v->param_idx, v->param_idx, vn,
                    v->param_idx, v->param_idx, vn,
                    v->param_idx, vn, v->param_idx);
            } else if (v->type.kind == IBMI_IR_TY_PACKED) {
                int plen = ibmi_dec_packed_length(v->type.digits);
                if (plen < 1) plen = 4;
                eb_printf(&o,
                    "        if (args[%d].size == %du) { (void)ibmi_rt_packed_decode128((const uint8_t *)args[%d].ptr, %du, %uu, &ctx->g_%s); }\n"
                    "        else if (args[%d].size == 8u) { int64_t t_; memcpy(&t_, args[%d].ptr, 8u); ctx->g_%s = (ibmi_i128_t)t_; }\n"
                    "        else if (args[%d].size == 16u) { memcpy(&ctx->g_%s, args[%d].ptr, 16u); }\n",
                    v->param_idx, plen, v->param_idx, plen, v->type.digits, vn,
                    v->param_idx, v->param_idx, vn,
                    v->param_idx, vn, v->param_idx);
            } else if (v->type.kind == IBMI_IR_TY_ZONED) {
                eb_printf(&o,
                    "        if (args[%d].size == %uu) { (void)ibmi_rt_zoned_decode128((const uint8_t *)args[%d].ptr, %uu, &ctx->g_%s); }\n"
                    "        else if (args[%d].size == 8u) { int64_t t_; memcpy(&t_, args[%d].ptr, 8u); ctx->g_%s = (ibmi_i128_t)t_; }\n"
                    "        else if (args[%d].size == 16u) { memcpy(&ctx->g_%s, args[%d].ptr, 16u); }\n",
                    v->param_idx, v->type.digits, v->param_idx, v->type.digits, vn,
                    v->param_idx, v->param_idx, vn,
                    v->param_idx, vn, v->param_idx);
            } else if (ibmi_ir_type_is_string(&v->type)) {
                eb_printf(&o,
                    "        { size_t cp_ = args[%d].size < %uu ? args[%d].size : %uu;\n"
                    "          memcpy(ctx->g_%s, args[%d].ptr, cp_); ctx->g_%s[cp_] = '\\0'; }\n",
                    v->param_idx, v->type.length, v->param_idx, v->type.length,
                    vn, v->param_idx, vn);
            } else if (v->type.kind == IBMI_IR_TY_IND) {
                eb_printf(&o,
                    "        if (args[%d].size >= 1u) { unsigned char b_ = ((const unsigned char *)args[%d].ptr)[0]; "
                    "ctx->g_%s = (b_ == '1' || b_ == 1u || b_ == 0xF1u) ? 1LL : 0LL; }\n",
                    v->param_idx, v->param_idx, vn);
            }
            eb_append(&o, "    }\n");
        }

        /* Auto-invoke *INZSR once per activation on cycle-main modules (never linear MAIN) */
        if (m->ctl_opt.main_proc[0] == '\0') {
            for (i = 0u; i < m->n_main_subrs; i++) {
                if (em_eq_ci(m->main_subrs[i].name, "*INZSR")) {
                    char srn[96];
                    em_c_ident(m->main_subrs[i].name, srn, sizeof(srn));
                    eb_printf(&o, "    if (is_new_mod) { rpg_sr_MAIN_%s(ctx); if (ctx->err_raised) { if (ctx->mon_active == 0) ctx->unhandled_err = ctx->last_status ? ctx->last_status : 9999; goto rpg_exit; } }\n", srn);
                    break;
                }
            }
        }

        if (m->ctl_opt.main_proc[0] != '\0') {
            const IbmiIrProc *mp = ibmi_ir_find_proc(m, m->ctl_opt.main_proc);
            if (mp != NULL && !mp->is_main) {
                char mcn[96];
                size_t pj, pidx = 0u;
                em_c_ident(mp->name, mcn, sizeof(mcn));
                eb_append(&o, "    {\n");
                /* Declare and marshal IN parameters for CTL-OPT MAIN(proc) */
                for (pj = 0u, pidx = 0u; pj < mp->n_vars; pj++) {
                    const IbmiIrVar *pv = &mp->vars[pj];
                    if (!pv->is_param) continue;
                    if (pv->dim > 0u && pv->type.kind != IBMI_IR_TY_DS) {
                        if (ibmi_ir_type_is_string(&pv->type)) {
                            unsigned clen = pv->type.length > 0u ? pv->type.length : 1u;
                            unsigned ccap = clen + 1u;
                            eb_printf(&o, "        char mp_s_%zu[%u][%u]; memset(mp_s_%zu, 0, sizeof(mp_s_%zu));\n",
                                      pidx, pv->dim, ccap, pidx, pidx);
                            eb_printf(&o,
                                "        if (n_args > %zuu && args[%zu].ptr != NULL "
                                "&& (args[%zu].flags == 0u || (args[%zu].flags & IBMI_ARG_IN))) {\n"
                                "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%zu].size; ai_++) {\n"
                                "                memcpy(mp_s_%zu[ai_], (const char *)args[%zu].ptr + ai_ * %uu, %uu);\n"
                                "                mp_s_%zu[ai_][%uu] = '\\0';\n"
                                "            }\n"
                                "        }\n",
                                pidx, pidx, pidx, pidx, pv->dim, clen, pidx,
                                pidx, pidx, clen, clen, pidx, clen);
                        } else {
                            eb_printf(&o, "        ibmi_i128_t mp_n_%zu[%u]; memset(mp_n_%zu, 0, sizeof(mp_n_%zu));\n",
                                      pidx, pv->dim, pidx, pidx);
                            eb_printf(&o,
                                "        if (n_args > %zuu && args[%zu].ptr != NULL "
                                "&& (args[%zu].flags == 0u || (args[%zu].flags & IBMI_ARG_IN))) {\n",
                                pidx, pidx, pidx, pidx);
                            if (pv->type.kind == IBMI_IR_TY_PACKED) {
                                int plen = ibmi_dec_packed_length(pv->type.digits);
                                if (plen < 1) plen = 4;
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %du <= args[%zu].size; ai_++) {\n"
                                    "                (void)ibmi_rt_packed_decode128((const uint8_t *)args[%zu].ptr + ai_ * %du, %du, %uu, &mp_n_%zu[ai_]);\n"
                                    "            }\n",
                                    pv->dim, plen, pidx, pidx, plen, plen, pv->type.digits, pidx);
                            } else if (pv->type.kind == IBMI_IR_TY_ZONED) {
                                unsigned zlen = pv->type.digits > 0u ? pv->type.digits : 5u;
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%zu].size; ai_++) {\n"
                                    "                (void)ibmi_rt_zoned_decode128((const uint8_t *)args[%zu].ptr + ai_ * %uu, %uu, &mp_n_%zu[ai_]);\n"
                                    "            }\n",
                                    pv->dim, zlen, pidx, pidx, zlen, zlen, pidx);
                            } else if (pv->type.kind == IBMI_IR_TY_INT) {
                                unsigned esz = pv->type.digits <= 5u ? 2u : (pv->type.digits <= 10u ? 4u : 8u);
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%zu].size; ai_++) {\n"
                                    "                int%u_t t_; memcpy(&t_, (const uint8_t *)args[%zu].ptr + ai_ * %uu, %uu); mp_n_%zu[ai_] = (ibmi_i128_t)t_;\n"
                                    "            }\n",
                                    pv->dim, esz, pidx, esz * 8u, pidx, esz, esz, pidx);
                            } else if (pv->type.kind == IBMI_IR_TY_IND) {
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && ai_ < args[%zu].size; ai_++) {\n"
                                    "                unsigned char b_ = ((const unsigned char *)args[%zu].ptr)[ai_];\n"
                                    "                mp_n_%zu[ai_] = (b_ == '1' || b_ == 1u || b_ == 0xF1u) ? 1LL : 0LL;\n"
                                    "            }\n",
                                    pv->dim, pidx, pidx, pidx);
                            }
                            eb_append(&o, "        }\n");
                        }
                    } else if (em_is_str_or_ds(&pv->type)) {
                        size_t ds_bytes = pv->type.length > 0u ? (size_t)pv->type.length : 1u;
                        size_t cap;
                        if (pv->type.kind == IBMI_IR_TY_DS) {
                            const IbmiIrDs *pds = ibmi_ir_find_ds(m, mp, pv->type.ds_name);
                            if (pds == NULL) pds = ibmi_ir_find_ds(m, NULL, pv->type.ds_name);
                            if (pds != NULL && pds->byte_size > 0u) ds_bytes = (size_t)pds->byte_size;
                            if (pv->dim > 0u) ds_bytes *= (size_t)pv->dim;
                        }
                        cap = ds_bytes + 1u;
                        if (pv->type.kind == IBMI_IR_TY_DS) {
                            eb_printf(&o, "        char mp_s_%zu[%zu]; memset(mp_s_%zu, 0x40, %zuu); mp_s_%zu[%zuu] = '\\0';\n",
                                      pidx, cap, pidx, ds_bytes, pidx, ds_bytes);
                        } else {
                            eb_printf(&o, "        char mp_s_%zu[%zu]; memset(mp_s_%zu, 0, sizeof(mp_s_%zu));\n",
                                      pidx, cap, pidx, pidx);
                        }
                        eb_printf(&o,
                            "        if (n_args > %zuu && args[%zu].ptr != NULL "
                            "&& (args[%zu].flags == 0u || (args[%zu].flags & IBMI_ARG_IN))) {\n"
                            "            size_t cp_ = args[%zu].size < %zuu ? args[%zu].size : %zuu;\n"
                            "            memcpy(mp_s_%zu, args[%zu].ptr, cp_);\n"
                            "        }\n",
                            pidx, pidx, pidx, pidx,
                            pidx, ds_bytes, pidx, ds_bytes,
                            pidx, pidx);
                    } else {
                        eb_printf(&o, "        ibmi_i128_t mp_n_%zu = 0;\n", pidx);
                        eb_printf(&o,
                            "        if (n_args > %zuu && args[%zu].ptr != NULL "
                            "&& (args[%zu].flags == 0u || (args[%zu].flags & IBMI_ARG_IN))) {\n",
                            pidx, pidx, pidx, pidx);
                        if (pv->type.kind == IBMI_IR_TY_PACKED) {
                            int plen = ibmi_dec_packed_length(pv->type.digits);
                            if (plen < 1) plen = 4;
                            eb_printf(&o,
                                "            if (args[%zu].size == %du) { (void)ibmi_rt_packed_decode128((const uint8_t *)args[%zu].ptr, %du, %uu, &mp_n_%zu); }\n"
                                "            else if (args[%zu].size == 8u) { int64_t t_; memcpy(&t_, args[%zu].ptr, 8u); mp_n_%zu = (ibmi_i128_t)t_; }\n"
                                "            else if (args[%zu].size == 16u) { memcpy(&mp_n_%zu, args[%zu].ptr, 16u); }\n",
                                pidx, plen, pidx, plen, pv->type.digits, pidx,
                                pidx, pidx, pidx, pidx, pidx, pidx);
                        } else if (pv->type.kind == IBMI_IR_TY_ZONED) {
                            eb_printf(&o,
                                "            if (args[%zu].size == %uu) { (void)ibmi_rt_zoned_decode128((const uint8_t *)args[%zu].ptr, %uu, &mp_n_%zu); }\n"
                                "            else if (args[%zu].size == 8u) { int64_t t_; memcpy(&t_, args[%zu].ptr, 8u); mp_n_%zu = (ibmi_i128_t)t_; }\n"
                                "            else if (args[%zu].size == 16u) { memcpy(&mp_n_%zu, args[%zu].ptr, 16u); }\n",
                                pidx, pv->type.digits, pidx, pv->type.digits, pidx,
                                pidx, pidx, pidx, pidx, pidx, pidx);
                        } else if (pv->type.kind == IBMI_IR_TY_INT) {
                            eb_printf(&o,
                                "            if (args[%zu].size == 2u) { int16_t t_; memcpy(&t_, args[%zu].ptr, 2u); mp_n_%zu = (ibmi_i128_t)t_; }\n"
                                "            else if (args[%zu].size == 4u) { int32_t t_; memcpy(&t_, args[%zu].ptr, 4u); mp_n_%zu = (ibmi_i128_t)t_; }\n"
                                "            else if (args[%zu].size == 8u) { int64_t t_; memcpy(&t_, args[%zu].ptr, 8u); mp_n_%zu = (ibmi_i128_t)t_; }\n"
                                "            else if (args[%zu].size == 16u) { memcpy(&mp_n_%zu, args[%zu].ptr, 16u); }\n",
                                pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx);
                        } else if (pv->type.kind == IBMI_IR_TY_IND) {
                            eb_printf(&o,
                                "            if (args[%zu].size >= 1u) { unsigned char b_ = ((const unsigned char *)args[%zu].ptr)[0]; "
                                "mp_n_%zu = (b_ == '1' || b_ == 1u || b_ == 0xF1u) ? 1LL : 0LL; }\n",
                                pidx, pidx, pidx);
                        }
                        eb_append(&o, "        }\n");
                    }
                    pidx++;
                }
                eb_printf(&o, "        (void)rpg_impl_%s(ctx", mcn);
                for (pj = 0u, pidx = 0u; pj < mp->n_vars; pj++) {
                    const IbmiIrVar *pv = &mp->vars[pj];
                    if (!pv->is_param) continue;
                    if (pv->dim > 0u && pv->type.kind != IBMI_IR_TY_DS) {
                        if (ibmi_ir_type_is_string(&pv->type)) {
                            if (pv->is_const || pv->is_value) eb_printf(&o, ", (const char *)mp_s_%zu", pidx);
                            else eb_printf(&o, ", (char *)mp_s_%zu, sizeof(mp_s_%zu)", pidx, pidx);
                        } else {
                            eb_printf(&o, ", mp_n_%zu", pidx);
                        }
                    } else if (em_is_str_or_ds(&pv->type)) {
                        if (pv->is_const || pv->is_value) eb_printf(&o, ", mp_s_%zu", pidx);
                        else eb_printf(&o, ", mp_s_%zu, sizeof(mp_s_%zu)", pidx, pidx);
                    } else {
                        if (pv->is_const || pv->is_value) eb_printf(&o, ", mp_n_%zu", pidx);
                        else eb_printf(&o, ", &mp_n_%zu", pidx);
                    }
                    pidx++;
                }
                if (em_is_str_or_ds(&mp->ret_type)) {
                    uint32_t need = em_ret_buf_need(&ec, mp, &mp->ret_type);
                    if (need < 1024u) need = 1024u;
                    eb_printf(&o, ", rpg_sbuf_alloc(&ctx->sb, %uu), %uu", need, need);
                }
                eb_append(&o, ");\n");
                /* Marshal OUT parameters back to args[] */
                for (pj = 0u, pidx = 0u; pj < mp->n_vars; pj++) {
                    const IbmiIrVar *pv = &mp->vars[pj];
                    if (!pv->is_param) continue;
                    if (!pv->is_const && !pv->is_value) {
                        eb_printf(&o,
                            "        if (n_args > %zuu && args[%zu].ptr != NULL "
                            "&& (args[%zu].flags == 0u || (args[%zu].flags & IBMI_ARG_OUT))) {\n",
                            pidx, pidx, pidx, pidx);
                        if (pv->dim > 0u && pv->type.kind != IBMI_IR_TY_DS) {
                            if (ibmi_ir_type_is_string(&pv->type)) {
                                unsigned clen = pv->type.length > 0u ? pv->type.length : 1u;
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%zu].size; ai_++) {\n"
                                    "                rpg_copy_pad((char *)args[%zu].ptr + ai_ * %uu, %uu, mp_s_%zu[ai_]);\n"
                                    "            }\n",
                                    pv->dim, clen, pidx, pidx, clen, clen, pidx);
                            } else if (pv->type.kind == IBMI_IR_TY_PACKED) {
                                int plen = ibmi_dec_packed_length(pv->type.digits);
                                if (plen < 1) plen = 4;
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %du <= args[%zu].size; ai_++) {\n"
                                    "                (void)ibmi_rt_packed_encode128(mp_n_%zu[ai_], %uu, (uint8_t *)args[%zu].ptr + ai_ * %du, %du);\n"
                                    "            }\n",
                                    pv->dim, plen, pidx, pidx, pv->type.digits, pidx, plen, plen);
                            } else if (pv->type.kind == IBMI_IR_TY_ZONED) {
                                unsigned zlen = pv->type.digits > 0u ? pv->type.digits : 5u;
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%zu].size; ai_++) {\n"
                                    "                (void)ibmi_rt_zoned_encode128(mp_n_%zu[ai_], %uu, (uint8_t *)args[%zu].ptr + ai_ * %uu);\n"
                                    "            }\n",
                                    pv->dim, zlen, pidx, pidx, zlen, pidx, zlen);
                            } else if (pv->type.kind == IBMI_IR_TY_INT) {
                                unsigned esz = pv->type.digits <= 5u ? 2u : (pv->type.digits <= 10u ? 4u : 8u);
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%zu].size; ai_++) {\n"
                                    "                int%u_t t_ = (int%u_t)mp_n_%zu[ai_]; memcpy((uint8_t *)args[%zu].ptr + ai_ * %uu, &t_, %uu);\n"
                                    "            }\n",
                                    pv->dim, esz, pidx, esz * 8u, esz * 8u, pidx, pidx, esz, esz);
                            } else if (pv->type.kind == IBMI_IR_TY_IND) {
                                eb_printf(&o,
                                    "            for (size_t ai_ = 0u; ai_ < %uu && ai_ < args[%zu].size; ai_++) {\n"
                                    "                ((char *)args[%zu].ptr)[ai_] = mp_n_%zu[ai_] ? '1' : '0';\n"
                                    "            }\n",
                                    pv->dim, pidx, pidx, pidx);
                            }
                        } else if (pv->type.kind == IBMI_IR_TY_DS) {
                            const IbmiIrDs *pds = ibmi_ir_find_ds(m, mp, pv->type.ds_name);
                            size_t ds_len = pv->type.length > 0u ? (size_t)pv->type.length : 1u;
                            if (pds == NULL) pds = ibmi_ir_find_ds(m, NULL, pv->type.ds_name);
                            if (pds != NULL && pds->byte_size > 0u) ds_len = (size_t)pds->byte_size;
                            if (pv->dim > 0u) ds_len *= (size_t)pv->dim;
                            eb_printf(&o,
                                "            { size_t cp_ = args[%zu].size < %zuu ? args[%zu].size : %zuu;\n"
                                "              memcpy(args[%zu].ptr, mp_s_%zu, cp_); }\n",
                                pidx, ds_len, pidx, ds_len, pidx, pidx);
                        } else if (em_is_str_or_ds(&pv->type)) {
                            eb_printf(&o, "            rpg_copy_pad((char *)args[%zu].ptr, args[%zu].size, mp_s_%zu);\n",
                                      pidx, pidx, pidx);
                        } else if (pv->type.kind == IBMI_IR_TY_PACKED) {
                            int plen = ibmi_dec_packed_length(pv->type.digits);
                            if (plen < 1) plen = 4;
                            eb_printf(&o,
                                "            if (args[%zu].size == %du) { (void)ibmi_rt_packed_encode128(mp_n_%zu, %uu, (uint8_t *)args[%zu].ptr, %du); }\n"
                                "            else if (args[%zu].size == 8u) { int64_t t_ = (int64_t)mp_n_%zu; memcpy(args[%zu].ptr, &t_, 8u); }\n"
                                "            else if (args[%zu].size == 16u) { memcpy(args[%zu].ptr, &mp_n_%zu, 16u); }\n",
                                pidx, plen, pidx, pv->type.digits, pidx, plen,
                                pidx, pidx, pidx, pidx, pidx, pidx);
                        } else if (pv->type.kind == IBMI_IR_TY_ZONED) {
                            eb_printf(&o,
                                "            if (args[%zu].size == %uu) { (void)ibmi_rt_zoned_encode128(mp_n_%zu, %uu, (uint8_t *)args[%zu].ptr); }\n"
                                "            else if (args[%zu].size == 8u) { int64_t t_ = (int64_t)mp_n_%zu; memcpy(args[%zu].ptr, &t_, 8u); }\n"
                                "            else if (args[%zu].size == 16u) { memcpy(args[%zu].ptr, &mp_n_%zu, 16u); }\n",
                                pidx, pv->type.digits, pidx, pv->type.digits, pidx,
                                pidx, pidx, pidx, pidx, pidx, pidx);
                        } else if (pv->type.kind == IBMI_IR_TY_INT) {
                            eb_printf(&o,
                                "            if (args[%zu].size == 2u) { int16_t t_ = (int16_t)mp_n_%zu; memcpy(args[%zu].ptr, &t_, 2u); }\n"
                                "            else if (args[%zu].size == 4u) { int32_t t_ = (int32_t)mp_n_%zu; memcpy(args[%zu].ptr, &t_, 4u); }\n"
                                "            else if (args[%zu].size == 8u) { int64_t t_ = (int64_t)mp_n_%zu; memcpy(args[%zu].ptr, &t_, 8u); }\n"
                                "            else if (args[%zu].size == 16u) { memcpy(args[%zu].ptr, &mp_n_%zu, 16u); }\n",
                                pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx, pidx);
                        } else if (pv->type.kind == IBMI_IR_TY_IND) {
                            eb_printf(&o,
                                "            if (args[%zu].size >= 1u) { ((char *)args[%zu].ptr)[0] = mp_n_%zu ? '1' : '0'; }\n",
                                pidx, pidx, pidx);
                        }
                        eb_append(&o, "        }\n");
                    }
                    pidx++;
                }
                eb_append(&o, "    }\n");
            }
        } else if (main_proc != NULL) {
            EmitBuf m_decls, m_body;
            eb_init(&m_decls);
            eb_init(&m_body);
            ec.out = &m_body;
            ec.proc_decls = &m_decls;
            em_emit_stmt_list(&ec, &main_proc->body, 1);
            ec.out = &o;
            ec.proc_decls = NULL;
            if (m_decls.len > 0u) eb_append_n(&o, m_decls.data, m_decls.len);
            if (m_body.len > 0u) eb_append_n(&o, m_body.data, m_body.len);
            eb_free(&m_decls);
            eb_free(&m_body);
        }
        eb_append(&o, "    if (0) goto rpg_exit;\nrpg_exit:\n");

        /* Marshal OUT parameters back to IbmiCallArg[] */
        for (i = 0u; i < m->n_globals; i++) {
            const IbmiIrVar *v = &m->globals[i];
            char vn[96];
            if (!v->is_param || v->param_idx < 0 || v->is_const || v->is_value) continue;
            em_c_ident(v->name, vn, sizeof(vn));
            eb_printf(&o,
                "    if (n_args > %du && args[%d].ptr != NULL "
                "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_OUT))) {\n",
                v->param_idx, v->param_idx, v->param_idx, v->param_idx);
            if (v->dim > 0u) {
                /* Array entry parameter: pack contiguous IBM i binary elements back out */
                if (v->type.kind == IBMI_IR_TY_PACKED) {
                    int plen = ibmi_dec_packed_length(v->type.digits);
                    if (plen < 1) plen = 4;
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %du <= args[%d].size; ai_++) {\n"
                        "            (void)ibmi_rt_packed_encode128(ctx->g_%s[ai_], %uu, (uint8_t *)args[%d].ptr + ai_ * %du, %du);\n"
                        "        }\n",
                        v->dim, plen, v->param_idx,
                        vn, v->type.digits, v->param_idx, plen, plen);
                } else if (v->type.kind == IBMI_IR_TY_ZONED) {
                    unsigned zlen = v->type.digits > 0u ? v->type.digits : 1u;
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%d].size; ai_++) {\n"
                        "            (void)ibmi_rt_zoned_encode128(ctx->g_%s[ai_], %uu, (uint8_t *)args[%d].ptr + ai_ * %uu);\n"
                        "        }\n",
                        v->dim, zlen, v->param_idx,
                        vn, zlen, v->param_idx, zlen);
                } else if (v->type.kind == IBMI_IR_TY_INT) {
                    unsigned elen = (v->type.digits <= 5u) ? 2u : (v->type.digits <= 10u ? 4u : 8u);
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%d].size; ai_++) {\n"
                        "            if (%uu == 2u) { int16_t s_ = (int16_t)ctx->g_%s[ai_]; memcpy((uint8_t *)args[%d].ptr + ai_ * 2u, &s_, 2u); }\n"
                        "            else if (%uu == 4u) { int32_t s_ = (int32_t)ctx->g_%s[ai_]; memcpy((uint8_t *)args[%d].ptr + ai_ * 4u, &s_, 4u); }\n"
                        "            else { int64_t s_ = (int64_t)ctx->g_%s[ai_]; memcpy((uint8_t *)args[%d].ptr + ai_ * 8u, &s_, 8u); }\n"
                        "        }\n",
                        v->dim, elen, v->param_idx,
                        elen, vn, v->param_idx,
                        elen, vn, v->param_idx,
                        vn, v->param_idx);
                } else if (ibmi_ir_type_is_string(&v->type)) {
                    unsigned slen = v->type.length > 0u ? v->type.length : 1u;
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && (ai_ + 1u) * %uu <= args[%d].size; ai_++) {\n"
                        "            rpg_copy_pad((char *)args[%d].ptr + ai_ * %uu, %uu, ctx->g_%s[ai_]);\n"
                        "        }\n",
                        v->dim, slen, v->param_idx,
                        v->param_idx, slen, slen, vn);
                } else if (v->type.kind == IBMI_IR_TY_IND) {
                    eb_printf(&o,
                        "        for (size_t ai_ = 0u; ai_ < %uu && ai_ < args[%d].size; ai_++) {\n"
                        "            ((unsigned char *)args[%d].ptr)[ai_] = ctx->g_%s[ai_] ? '1' : '0';\n"
                        "        }\n",
                        v->dim, v->param_idx, v->param_idx, vn);
                } else if (v->type.kind == IBMI_IR_TY_DS) {
                    const IbmiIrDs *pds = ibmi_ir_find_ds(m, NULL, v->name);
                    if (pds == NULL && v->type.ds_name[0] != '\0') {
                        pds = ibmi_ir_find_ds(m, NULL, v->type.ds_name);
                    }
                    if (pds != NULL && pds->is_byte_backed && pds->byte_size > 0u) {
                        char dcn[96];
                        em_c_ident(pds->name, dcn, sizeof(dcn));
                        eb_printf(&o,
                            "        for (size_t ai_ = 0u; ai_ < %uu && ai_ * %uu < args[%d].size; ai_++) {\n"
                            "            size_t rem_ = args[%d].size - ai_ * %uu;\n"
                            "            size_t cp_ = rem_ < %uu ? rem_ : %uu;\n"
                            "            memcpy((uint8_t *)args[%d].ptr + ai_ * %uu, ctx->ds_%s[ai_].raw, cp_);\n"
                            "        }\n",
                            v->dim, pds->byte_size, v->param_idx,
                            v->param_idx, pds->byte_size,
                            pds->byte_size, pds->byte_size,
                            v->param_idx, pds->byte_size, dcn);
                    }
                }
            } else if (v->type.kind == IBMI_IR_TY_DS) {
                const IbmiIrDs *pds = ibmi_ir_find_ds(m, NULL, v->name);
                if (pds == NULL && v->type.ds_name[0] != '\0') {
                    pds = ibmi_ir_find_ds(m, NULL, v->type.ds_name);
                }
                if (pds != NULL && pds->is_byte_backed && pds->byte_size > 0u) {
                    char dcn[96];
                    em_c_ident(pds->name, dcn, sizeof(dcn));
                    eb_printf(&o,
                        "        { size_t cp_ = args[%d].size < %uu ? args[%d].size : %uu;\n"
                        "          memcpy(args[%d].ptr, ctx->ds_%s.raw, cp_); }\n",
                        v->param_idx, pds->byte_size, v->param_idx, pds->byte_size,
                        v->param_idx, dcn);
                }
            } else if (v->type.kind == IBMI_IR_TY_INT) {
                eb_printf(&o,
                    "        if (args[%d].size == 2u) { int16_t t_ = (int16_t)ctx->g_%s; memcpy(args[%d].ptr, &t_, 2u); }\n"
                    "        else if (args[%d].size == 4u) { int32_t t_ = (int32_t)ctx->g_%s; memcpy(args[%d].ptr, &t_, 4u); }\n"
                    "        else if (args[%d].size == 8u) { int64_t t_ = (int64_t)ctx->g_%s; memcpy(args[%d].ptr, &t_, 8u); }\n"
                    "        else if (args[%d].size == 16u) { memcpy(args[%d].ptr, &ctx->g_%s, 16u); }\n",
                    v->param_idx, vn, v->param_idx,
                    v->param_idx, vn, v->param_idx,
                    v->param_idx, vn, v->param_idx,
                    v->param_idx, v->param_idx, vn);
            } else if (v->type.kind == IBMI_IR_TY_PACKED) {
                int plen = ibmi_dec_packed_length(v->type.digits);
                if (plen < 1) plen = 4;
                eb_printf(&o,
                    "        if (args[%d].size == %du) { (void)ibmi_rt_packed_encode128(ctx->g_%s, %uu, (uint8_t *)args[%d].ptr, %du); }\n"
                    "        else if (args[%d].size == 8u) { int64_t t_ = (int64_t)ctx->g_%s; memcpy(args[%d].ptr, &t_, 8u); }\n"
                    "        else if (args[%d].size == 16u) { memcpy(args[%d].ptr, &ctx->g_%s, 16u); }\n",
                    v->param_idx, plen, vn, v->type.digits, v->param_idx, plen,
                    v->param_idx, vn, v->param_idx,
                    v->param_idx, v->param_idx, vn);
            } else if (v->type.kind == IBMI_IR_TY_ZONED) {
                eb_printf(&o,
                    "        if (args[%d].size == %uu) { (void)ibmi_rt_zoned_encode128(ctx->g_%s, %uu, (uint8_t *)args[%d].ptr); }\n"
                    "        else if (args[%d].size == 8u) { int64_t t_ = (int64_t)ctx->g_%s; memcpy(args[%d].ptr, &t_, 8u); }\n"
                    "        else if (args[%d].size == 16u) { memcpy(args[%d].ptr, &ctx->g_%s, 16u); }\n",
                    v->param_idx, v->type.digits, vn, v->type.digits, v->param_idx,
                    v->param_idx, vn, v->param_idx,
                    v->param_idx, v->param_idx, vn);
            } else if (ibmi_ir_type_is_string(&v->type)) {
                eb_printf(&o,
                    "        rpg_copy_pad((char *)args[%d].ptr, args[%d].size, ctx->g_%s);\n",
                    v->param_idx, v->param_idx, vn);
            } else if (v->type.kind == IBMI_IR_TY_IND) {
                eb_printf(&o,
                    "        if (args[%d].size >= 1u) { ((unsigned char *)args[%d].ptr)[0] = ctx->g_%s ? '1' : '0'; }\n",
                    v->param_idx, v->param_idx, vn);
            }
            eb_append(&o, "    }\n");
        }
        eb_append(&o,
            "    uerr_ = ctx->unhandled_err;\n"
            "    if (job != NULL && job->last_unhandled_err != 0) {\n"
            "        if (uerr_ == 0) uerr_ = job->last_unhandled_err;\n"
            "        job->last_unhandled_err = 0;\n"
            "    }\n"
            "    if (ctx->inlr != 0 || uerr_ != 0) {\n"
            "        (void)ibmi_job_actgrp_destroy_mod(job, ag->id, mkey_);\n"
            "    }\n"
            "    ibmi_job_leave_actgrp(job, ag->id, prev_ag, created_new);\n"
            "    if (uerr_ != 0) {\n"
            "        if (err != NULL && err_size > 0u) snprintf(err, err_size, \"RNX%04d: unhandled RPG runtime exception (status %05d)\", uerr_, uerr_);\n"
            "        return -1;\n"
            "    }\n"
            "    return 0;\n}\n");
    }

    if (o.oom) {
        eb_free(&o);
        if (err != NULL && err_size > 0u) snprintf(err, err_size, "out of memory emitting C11");
        return -1;
    }

    *c_out = o.data;
    if (c_len_out != NULL) *c_len_out = o.len;
    return 0;
}
