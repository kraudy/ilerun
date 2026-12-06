/* Pluggable IBM i storage backend vtable: Local IbmiStore + PostgreSQL (libpq).
 *
 * Strictly CPU-agnostic (zero PowerPC-AS headers/symbols) and stateless
 * (zero hidden process-global mutable state).  libpq is loaded lazily via
 * dlopen("libpq.so.5") / dlopen("libpq.so") inside caller-owned IbmiPgClient.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_store_ops.h"
#include "ebcdic_tables.h"
#include "ppc_json.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

const char *ibmi_store_backend_name(IbmiStoreBackendKind kind)
{
    switch (kind) {
    case IBMI_BACKEND_LOCAL:    return "local";
    case IBMI_BACKEND_POSTGRES: return "postgres";
    default:                    return "unknown";
    }
}

IbmiStoreStatus ibmi_store_h_close(IbmiStoreHandle *h)
{
    IbmiStoreStatus rc = IBMI_STORE_NOT_OPEN;
    if (h == NULL) {
        return IBMI_STORE_OK;
    }
    if (h->ops != NULL && h->ops->close != NULL) {
        rc = h->ops->close(h->ctx);
    }
    h->ops = NULL;
    h->ctx = NULL;
    free(h);
    return rc;
}

/* =========================================================================
 * Local Backend (delegates to IbmiStore, zero hot-path allocations)
 * ========================================================================= */

typedef struct {
    IbmiStore *store;
    int owns_store;
    char dir_path[512];
    IbmiStoreMode mode;
    IbmiStoreLayout layout_cache;
    int has_layout_cache;
} LocalStoreCtx;

static IbmiStoreStatus local_close(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    IbmiStoreStatus rc = IBMI_STORE_OK;
    if (c == NULL) {
        return IBMI_STORE_OK;
    }
    if (c->owns_store && c->store != NULL) {
        rc = ibmi_store_close(c->store);
    }
    c->store = NULL;
    free(c);
    return rc;
}

static const IbmiStoreLayout *local_layout(const void *ctx)
{
    const LocalStoreCtx *c = (const LocalStoreCtx *)ctx;
    if (c == NULL) {
        return NULL;
    }
    if (c->has_layout_cache) {
        return &c->layout_cache;
    }
    return ibmi_store_layout(c->store);
}

static uint64_t local_record_count(const void *ctx)
{
    const LocalStoreCtx *c = (const LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_record_count(c->store) : 0u;
}

static IbmiStoreStatus local_setll(void *ctx, const uint8_t *key, size_t key_size)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_setll(c->store, key, key_size) : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_setll_probe(void *ctx, const uint8_t *key, size_t key_size,
                                         int *found_out, int *equal_out)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_setll_probe(c->store, key, key_size, found_out, equal_out)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_setgt(void *ctx, const uint8_t *key, size_t key_size)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_setgt(c->store, key, key_size) : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_setgt_probe(void *ctx, const uint8_t *key, size_t key_size,
                                         int *found_out)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_setgt_probe(c->store, key, key_size, found_out)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_setgt_high(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_setgt_high(c->store) : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_seek_end(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_seek_end(c->store) : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_rewind(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_rewind(c->store) : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_read(void *ctx, uint8_t *record,
                                  size_t record_capacity, uint64_t *ordinal)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_read(c->store, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_readp(void *ctx, uint8_t *record,
                                   size_t record_capacity, uint64_t *ordinal)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_readp(c->store, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_chain(void *ctx, const uint8_t *key, size_t key_size,
                                   uint8_t *record, size_t record_capacity,
                                   uint64_t *ordinal)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_chain(c->store, key, key_size, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_chain_rrn(void *ctx, uint64_t rrn,
                                       uint8_t *record, size_t record_capacity,
                                       uint64_t *ordinal)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_chain_rrn(c->store, rrn, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_reade(void *ctx, const uint8_t *key, size_t key_size,
                                   uint8_t *record, size_t record_capacity,
                                   uint64_t *ordinal)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_reade(c->store, key, key_size, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_readpe(void *ctx, const uint8_t *key, size_t key_size,
                                    uint8_t *record, size_t record_capacity,
                                    uint64_t *ordinal)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_readpe(c->store, key, key_size, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_write(void *ctx, const uint8_t *record,
                                   size_t record_size, uint64_t *ordinal)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_write(c->store, record, record_size, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_update(void *ctx, const uint8_t *record,
                                    size_t record_size)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL
        ? ibmi_store_update(c->store, record, record_size)
        : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_delete_rec(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_delete(c->store) : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_unlock(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return c != NULL ? ibmi_store_unlock(c->store) : IBMI_STORE_NOT_OPEN;
}

static IbmiStoreStatus local_commit_tx(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    if (c == NULL || c->store == NULL) {
        return IBMI_STORE_NOT_OPEN;
    }
    return ibmi_store_flush(c->store, NULL, 0u);
}

static IbmiStoreStatus local_noop_tx(void *ctx)
{
    LocalStoreCtx *c = (LocalStoreCtx *)ctx;
    return (c != NULL && c->store != NULL) ? IBMI_STORE_OK : IBMI_STORE_NOT_OPEN;
}

static const IbmiStoreOps local_store_ops = {
    .close        = local_close,
    .layout       = local_layout,
    .record_count = local_record_count,
    .setll        = local_setll,
    .setll_probe  = local_setll_probe,
    .setgt        = local_setgt,
    .setgt_probe  = local_setgt_probe,
    .setgt_high   = local_setgt_high,
    .seek_end     = local_seek_end,
    .rewind       = local_rewind,
    .read         = local_read,
    .readp        = local_readp,
    .chain        = local_chain,
    .chain_rrn    = local_chain_rrn,
    .reade        = local_reade,
    .readpe       = local_readpe,
    .write        = local_write,
    .update       = local_update,
    .delete_rec   = local_delete_rec,
    .unlock       = local_unlock,
    .begin_tx     = local_noop_tx,
    .commit_tx    = local_commit_tx,
    .rollback_tx  = local_noop_tx
};

IbmiStoreStatus ibmi_store_wrap_local(IbmiStore *store, int take_ownership,
                                      IbmiStoreHandle **out,
                                      char *err, size_t err_size)
{
    IbmiStoreHandle *h;
    LocalStoreCtx *ctx;

    if (out != NULL) {
        *out = NULL;
    }
    if (store == NULL || out == NULL) {
        seterr(err, err_size, "store_ops: invalid arguments to wrap_local");
        return IBMI_STORE_NOT_OPEN;
    }
    h = calloc(1, sizeof(*h));
    ctx = calloc(1, sizeof(*ctx));
    if (h == NULL || ctx == NULL) {
        free(h);
        free(ctx);
        seterr(err, err_size, "store_ops: out of memory allocating local handle");
        return IBMI_STORE_IO_ERROR;
    }
    ctx->store = store;
    ctx->owns_store = take_ownership ? 1 : 0;
    {
        const IbmiStoreLayout *lay = ibmi_store_layout(store);
        if (lay != NULL) {
            ctx->layout_cache = *lay;
            ctx->has_layout_cache = 1;
        }
    }
    h->ops = &local_store_ops;
    h->ctx = ctx;
    h->kind = IBMI_BACKEND_LOCAL;
    *out = h;
    return IBMI_STORE_OK;
}

IbmiStoreStatus ibmi_store_open_local_handle(const char *directory,
                                             IbmiStoreMode mode,
                                             IbmiStoreHandle **out,
                                             char *err, size_t err_size)
{
    IbmiStore *store = NULL;
    IbmiStoreStatus rc;
    size_t dlen;

    if (out != NULL) {
        *out = NULL;
    }
    if (directory == NULL || directory[0] == '\0' || out == NULL) {
        seterr(err, err_size, "store_ops: invalid arguments to open_local_handle");
        return IBMI_STORE_NOT_OPEN;
    }
    dlen = strlen(directory);
    while (dlen > 1u && directory[dlen - 1u] == '/') {
        dlen--;
    }
    if (dlen >= 512u) {
        seterr(err, err_size, "store_ops: directory path too long");
        return IBMI_STORE_IO_ERROR;
    }
    rc = ibmi_store_open(directory, mode, &store, err, err_size);
    if (rc != IBMI_STORE_OK) {
        return rc;
    }
    /* Match IBM i default CRTPF FRCRATIO(*NONE) ODP buffering on mutable local
     * handles: validate keys/unique immediately in memory and publish atomically
     * on close, commit, or suspend instead of fsync-per-row. */
    if (mode != IBMI_STORE_INPUT) {
        (void)ibmi_store_set_buffered(store, 1);
    }
    rc = ibmi_store_wrap_local(store, 1, out, err, err_size);
    if (rc != IBMI_STORE_OK) {
        (void)ibmi_store_close(store);
        return rc;
    }
    {
        LocalStoreCtx *c = (LocalStoreCtx *)(*out)->ctx;
        memcpy(c->dir_path, directory, dlen);
        c->dir_path[dlen] = '\0';
        c->mode = mode;
    }
    return IBMI_STORE_OK;
}

int ibmi_store_h_local_dir(const IbmiStoreHandle *h,
                           char *dir_out, size_t dir_cap)
{
    const LocalStoreCtx *c;

    if (dir_out != NULL && dir_cap > 0u) {
        dir_out[0] = '\0';
    }
    if (h == NULL || h->kind != IBMI_BACKEND_LOCAL || h->ctx == NULL) {
        return 1;
    }
    c = (const LocalStoreCtx *)h->ctx;
    if (c->dir_path[0] == '\0') {
        return 1;
    }
    if (dir_out != NULL) {
        if (dir_cap == 0u
                || snprintf(dir_out, dir_cap, "%s", c->dir_path) >= (int)dir_cap) {
            return -1;
        }
    }
    return 0;
}

int ibmi_store_h_local_reload(IbmiStoreHandle *h, char *err, size_t err_size)
{
    LocalStoreCtx *c;
    IbmiStore *reopened = NULL;
    IbmiStoreStatus rc;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (h == NULL || h->kind != IBMI_BACKEND_LOCAL || h->ctx == NULL) {
        return 1;
    }
    c = (LocalStoreCtx *)h->ctx;
    if (c->dir_path[0] == '\0' || !c->owns_store) {
        return 1;
    }
    if (c->store != NULL) {
        /* Discard buffered in-memory mutations before close so reload does not
         * overwrite a rolled-back snapshot on disk. */
        ibmi_store_discard_dirty(c->store);
        (void)ibmi_store_close(c->store);
        c->store = NULL;
    }
    rc = ibmi_store_open(c->dir_path, c->mode, &reopened, err, err_size);
    if (rc != IBMI_STORE_OK) {
        return -1;
    }
    if (c->mode != IBMI_STORE_INPUT) {
        (void)ibmi_store_set_buffered(reopened, 1);
    }
    c->store = reopened;
    {
        const IbmiStoreLayout *lay = ibmi_store_layout(reopened);
        if (lay != NULL) {
            c->layout_cache = *lay;
            c->has_layout_cache = 1;
        }
    }
    return 0;
}

int ibmi_store_h_local_flush(IbmiStoreHandle *h, char *err, size_t err_size)
{
    LocalStoreCtx *c;
    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (h == NULL || h->kind != IBMI_BACKEND_LOCAL || h->ctx == NULL) {
        return 0;
    }
    c = (LocalStoreCtx *)h->ctx;
    if (c->store == NULL) {
        return 0;
    }
    return ibmi_store_flush(c->store, err, err_size) == IBMI_STORE_OK ? 0 : -1;
}

int ibmi_store_h_local_suspend(IbmiStoreHandle *h, char *err, size_t err_size)
{
    LocalStoreCtx *c;
    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (h == NULL || h->kind != IBMI_BACKEND_LOCAL || h->ctx == NULL) {
        return 0;
    }
    c = (LocalStoreCtx *)h->ctx;
    if (c->store == NULL) {
        return 0;
    }
    if (ibmi_store_flush(c->store, err, err_size) != IBMI_STORE_OK) {
        return -1;
    }
    return ibmi_store_suspend(c->store) == IBMI_STORE_OK ? 0 : -1;
}

int ibmi_store_h_local_resume(IbmiStoreHandle *h, char *err, size_t err_size)
{
    LocalStoreCtx *c;
    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (h == NULL || h->kind != IBMI_BACKEND_LOCAL || h->ctx == NULL) {
        return 0;
    }
    c = (LocalStoreCtx *)h->ctx;
    if (c->store == NULL) {
        return 0;
    }
    return ibmi_store_resume(c->store, err, err_size) == IBMI_STORE_OK ? 0 : -1;
}

/* =========================================================================
 * Pure Key-Encoding, Layout JSON, and SQL DDL Helpers (Unit-Testable)
 * ========================================================================= */

static const char pg_hex_digits[] = "0123456789abcdef";

static int pg_norm_ident(const char *src, char *dst, size_t dst_cap)
{
    size_t i;
    if (src == NULL || dst == NULL || dst_cap < 2u || src[0] == '\0') {
        return -1;
    }
    for (i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if (i + 1u >= dst_cap || i + 1u >= IBMI_PG_MAX_IDENT) {
            return -1;
        }
        if (i == 0) {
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

static uint8_t pg_nibble(const uint8_t *p, size_t i)
{
    return (i & 1u) ? (uint8_t)(p[i / 2u] & 0x0Fu) : (uint8_t)(p[i / 2u] >> 4);
}

static int pg_decimal_sign(const IbmiStoreField *f, const uint8_t *p, int *s)
{
    size_t i;
    if (f->type == IBMI_FIELD_PACKED) {
        size_t n = (size_t)f->length * 2u;
        size_t start;
        uint8_t sign;
        if (f->digits == 0 || n < (size_t)f->digits + 1u) {
            return -1;
        }
        start = n - f->digits - 1u;
        if (start != 0 && pg_nibble(p, start - 1u) != 0) {
            return -1;
        }
        for (i = 0; i < f->digits; i++) {
            if (pg_nibble(p, start + i) > 9u) {
                return -1;
            }
        }
        sign = pg_nibble(p, n - 1u);
        if (sign == 0xBu || sign == 0xDu) {
            *s = -1;
        } else if (sign == 0xAu || sign == 0xCu || sign == 0xEu || sign == 0xFu) {
            *s = 1;
        } else {
            return -1;
        }
    } else if (f->type == IBMI_FIELD_ZONED) {
        if (f->digits == 0 || f->digits > f->length) {
            return -1;
        }
        for (i = 0; i < f->digits; i++) {
            uint8_t hi = (uint8_t)(p[i] >> 4);
            if ((p[i] & 0x0Fu) > 9u || (i + 1u < f->digits && hi != 0xFu)) {
                return -1;
            }
            if (i + 1u == f->digits) {
                if (hi == 0xDu) {
                    *s = -1;
                } else if (hi == 0xCu || hi == 0xFu) {
                    *s = 1;
                } else {
                    return -1;
                }
            }
        }
    } else {
        *s = 1;
    }
    return 0;
}

static uint8_t pg_decimal_digit(const IbmiStoreField *f, const uint8_t *p,
                                size_t i)
{
    if (f->type == IBMI_FIELD_PACKED) {
        return pg_nibble(p, (size_t)f->length * 2u - f->digits - 1u + i);
    }
    return (uint8_t)(p[i] & 0x0Fu);
}

static int pg_resolve_key_prefix(const IbmiStoreLayout *l, size_t size,
                                 size_t *out_fields)
{
    size_t off = 0, i;
    if (l == NULL || size == 0 || l->key_count == 0) {
        return -1;
    }
    for (i = 0; i < l->key_count; i++) {
        uint16_t fi = l->keys[i].field_index;
        if (fi >= l->field_count) {
            return -1;
        }
        off += l->fields[fi].length;
        if (off == size) {
            *out_fields = i + 1u;
            return 0;
        }
        if (off > size) {
            break;
        }
    }
    return -1;
}

static int emit_hex_byte(char *hex_out, size_t hex_cap, size_t *pos, uint8_t b)
{
    if (*pos + 2u >= hex_cap) {
        return -1;
    }
    hex_out[(*pos)++] = pg_hex_digits[b >> 4];
    hex_out[(*pos)++] = pg_hex_digits[b & 0x0Fu];
    return 0;
}

static int encode_one_key_field(const IbmiStoreField *f, int descending,
                                const uint8_t *src, char *hex_out,
                                size_t hex_cap, size_t *pos)
{
    uint8_t inv = descending ? 0xFFu : 0x00u;
    size_t j;

    if (f->type == IBMI_FIELD_BIN) {
        if (f->length != 2u && f->length != 4u && f->length != 8u) {
            return -1;
        }
        for (j = 0; j < f->length; j++) {
            uint8_t b = src[j];
            if (j == 0) {
                b ^= 0x80u;
            }
            if (emit_hex_byte(hex_out, hex_cap, pos, (uint8_t)(b ^ inv)) != 0) {
                return -1;
            }
        }
        return 0;
    }

    if (f->type == IBMI_FIELD_VARCHAR) {
        uint16_t vlen;
        uint32_t max_len;
        if (f->length < 2u) {
            return -1;
        }
        vlen = (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
        max_len = f->length - 2u;
        if (vlen > max_len) {
            return -1;
        }
        for (j = 0; j < max_len; j++) {
            uint8_t b = (j < vlen) ? src[2u + j] : 0x40u;
            if (emit_hex_byte(hex_out, hex_cap, pos, (uint8_t)(b ^ inv)) != 0) {
                return -1;
            }
        }
        return 0;
    }

    if (f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED) {
        int sign = 1;
        int all_zero = 1;
        uint8_t sign_byte;
        if (pg_decimal_sign(f, src, &sign) != 0) {
            return -1;
        }
        for (j = 0; j < f->digits; j++) {
            if (pg_decimal_digit(f, src, j) != 0) {
                all_zero = 0;
                break;
            }
        }
        if (all_zero) {
            sign = 1;
        }
        sign_byte = (sign < 0) ? 0x7Fu : 0x80u;
        if (emit_hex_byte(hex_out, hex_cap, pos, (uint8_t)(sign_byte ^ inv)) != 0) {
            return -1;
        }
        for (j = 0; j < f->digits; j++) {
            uint8_t d = pg_decimal_digit(f, src, j);
            uint8_t b = (sign < 0) ? (uint8_t)(0x39u - d) : (uint8_t)(0x30u + d);
            if (emit_hex_byte(hex_out, hex_cap, pos, (uint8_t)(b ^ inv)) != 0) {
                return -1;
            }
        }
        return 0;
    }

    /* IBMI_FIELD_CHAR, DATE, TIME, TIMESTAMP: raw unsigned byte order. */
    for (j = 0; j < f->length; j++) {
        if (emit_hex_byte(hex_out, hex_cap, pos, (uint8_t)(src[j] ^ inv)) != 0) {
            return -1;
        }
    }
    return 0;
}

int ibmi_pg_encode_key_hex(const IbmiStoreLayout *layout,
                           const uint8_t *key, size_t key_size,
                           char *hex_out, size_t hex_cap,
                           size_t *hex_len_out)
{
    size_t n_fields = 0, off = 0, pos = 0, i;

    if (layout == NULL || key == NULL || hex_out == NULL || hex_cap == 0) {
        return -1;
    }
    if (pg_resolve_key_prefix(layout, key_size, &n_fields) != 0) {
        return -1;
    }
    for (i = 0; i < n_fields; i++) {
        const IbmiStoreKeyField *k = &layout->keys[i];
        const IbmiStoreField *f = &layout->fields[k->field_index];
        if (encode_one_key_field(f, k->descending, key + off,
                                 hex_out, hex_cap, &pos) != 0) {
            return -1;
        }
        off += f->length;
    }
    hex_out[pos] = '\0';
    if (hex_len_out != NULL) {
        *hex_len_out = pos;
    }
    return 0;
}

int ibmi_pg_encode_record_key_hex(const IbmiStoreLayout *layout,
                                  const uint8_t *record, size_t record_size,
                                  char *hex_out, size_t hex_cap,
                                  size_t *hex_len_out)
{
    size_t pos = 0, i;

    if (layout == NULL || record == NULL || hex_out == NULL || hex_cap == 0
            || record_size != layout->record_length) {
        return -1;
    }
    if (layout->key_count == 0) {
        hex_out[0] = '\0';
        if (hex_len_out != NULL) {
            *hex_len_out = 0;
        }
        return 0;
    }
    for (i = 0; i < layout->key_count; i++) {
        const IbmiStoreKeyField *k = &layout->keys[i];
        const IbmiStoreField *f;
        if (k->field_index >= layout->field_count) {
            return -1;
        }
        f = &layout->fields[k->field_index];
        if ((uint64_t)f->offset + f->length > record_size) {
            return -1;
        }
        if (encode_one_key_field(f, k->descending, record + f->offset,
                                 hex_out, hex_cap, &pos) != 0) {
            return -1;
        }
    }
    hex_out[pos] = '\0';
    if (hex_len_out != NULL) {
        *hex_len_out = pos;
    }
    return 0;
}

/* Fixed-buffer formatted append helper for SQL/JSON builders (zero allocs). */
static int buf_appendf(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
{
    va_list ap;
    int n;
    if (*pos >= cap) {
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

static int buf_append_json_str(char *buf, size_t cap, size_t *pos, const char *s)
{
    const unsigned char *p = (const unsigned char *)(s != NULL ? s : "");
    if (buf_appendf(buf, cap, pos, "\"") != 0) {
        return -1;
    }
    while (*p != '\0') {
        if (*p == '"' || *p == '\\') {
            if (buf_appendf(buf, cap, pos, "\\%c", (char)*p) != 0) {
                return -1;
            }
        } else if (*p < 0x20u) {
            if (buf_appendf(buf, cap, pos, "\\u%04x", (unsigned)*p) != 0) {
                return -1;
            }
        } else {
            if (buf_appendf(buf, cap, pos, "%c", (char)*p) != 0) {
                return -1;
            }
        }
        p++;
    }
    return buf_appendf(buf, cap, pos, "\"");
}

int ibmi_pg_layout_to_json(const IbmiStoreLayout *layout,
                           char *json_out, size_t json_cap)
{
    size_t pos = 0, i;

    if (layout == NULL || json_out == NULL || json_cap == 0) {
        return -1;
    }
    if (buf_appendf(json_out, json_cap, &pos, "{\"name\":") != 0
            || buf_append_json_str(json_out, json_cap, &pos, layout->name) != 0
            || buf_appendf(json_out, json_cap, &pos, ",\"format\":") != 0
            || buf_append_json_str(json_out, json_cap, &pos, layout->format) != 0
            || buf_appendf(json_out, json_cap, &pos, ",\"physical_file\":") != 0
            || buf_append_json_str(json_out, json_cap, &pos, layout->physical_file) != 0
            || buf_appendf(json_out, json_cap, &pos,
                           ",\"logical\":%d,\"unique\":%d,\"record_length\":%u,\"fields\":[",
                           layout->logical ? 1 : 0,
                           layout->unique ? 1 : 0,
                           layout->record_length) != 0) {
        return -1;
    }
    for (i = 0; i < layout->field_count; i++) {
        const IbmiStoreField *f = &layout->fields[i];
        if (i > 0 && buf_appendf(json_out, json_cap, &pos, ",") != 0) {
            return -1;
        }
        if (buf_appendf(json_out, json_cap, &pos, "{\"name\":") != 0
                || buf_append_json_str(json_out, json_cap, &pos, f->name) != 0
                || buf_appendf(json_out, json_cap, &pos,
                               ",\"type\":\"%c\",\"digits\":%u,\"decimals\":%u,"
                               "\"length\":%u,\"offset\":%u",
                               (char)f->type, f->digits, f->decimals,
                               f->length, f->offset) != 0) {
            return -1;
        }
        if (f->source_name[0] != '\0') {
            if (buf_appendf(json_out, json_cap, &pos, ",\"source_name\":") != 0
                    || buf_append_json_str(json_out, json_cap, &pos, f->source_name) != 0) {
                return -1;
            }
        }
        if (layout->is_join) {
            if (buf_appendf(json_out, json_cap, &pos, ",\"jref_index\":%u",
                            (unsigned)f->jref_index) != 0) {
                return -1;
            }
        }
        if (buf_appendf(json_out, json_cap, &pos, "}") != 0) {
            return -1;
        }
    }
    if (buf_appendf(json_out, json_cap, &pos, "],\"keys\":[") != 0) {
        return -1;
    }
    for (i = 0; i < layout->key_count; i++) {
        const IbmiStoreKeyField *k = &layout->keys[i];
        if (i > 0 && buf_appendf(json_out, json_cap, &pos, ",") != 0) {
            return -1;
        }
        if (buf_appendf(json_out, json_cap, &pos,
                        "{\"field_index\":%u,\"descending\":%d}",
                        (unsigned)k->field_index, k->descending ? 1 : 0) != 0) {
            return -1;
        }
    }
    if (layout->so_count > 0u) {
        size_t v;
        if (buf_appendf(json_out, json_cap, &pos, "],\"select_omit\":[") != 0) {
            return -1;
        }
        for (i = 0; i < layout->so_count; i++) {
            const IbmiStoreSelectOmit *r = &layout->so_rules[i];
            if (i > 0 && buf_appendf(json_out, json_cap, &pos, ",") != 0) {
                return -1;
            }
            if (buf_appendf(json_out, json_cap, &pos,
                            "{\"omit\":%d,\"and\":%d,\"field_index\":%u,"
                            "\"op\":%d,\"quoted\":%d,\"values\":[",
                            r->is_omit ? 1 : 0,
                            r->and_with_prev ? 1 : 0,
                            (unsigned)r->field_index,
                            (int)r->op,
                            r->is_quoted ? 1 : 0) != 0) {
                return -1;
            }
            for (v = 0; v < r->val_count; v++) {
                if (v > 0 && buf_appendf(json_out, json_cap, &pos, ",") != 0) {
                    return -1;
                }
                if (buf_append_json_str(json_out, json_cap, &pos, r->values[v]) != 0) {
                    return -1;
                }
            }
            if (buf_appendf(json_out, json_cap, &pos, "]}") != 0) {
                return -1;
            }
        }
    }
    if (layout->is_join && layout->join_file_count > 0u) {
        size_t k;
        if (buf_appendf(json_out, json_cap, &pos,
                        "],\"is_join\":1,\"jdftval\":%d,\"join_files\":[",
                        layout->jdftval ? 1 : 0) != 0) {
            return -1;
        }
        for (i = 0u; i < layout->join_file_count; i++) {
            if (i > 0u && buf_appendf(json_out, json_cap, &pos, ",") != 0) return -1;
            if (buf_append_json_str(json_out, json_cap, &pos, layout->join_files[i]) != 0) return -1;
        }
        if (buf_appendf(json_out, json_cap, &pos, "],\"joins\":[") != 0) return -1;
        for (i = 0u; i < layout->join_count; i++) {
            const IbmiStoreJoinSpec *js = &layout->joins[i];
            if (i > 0u && buf_appendf(json_out, json_cap, &pos, ",") != 0) return -1;
            if (buf_appendf(json_out, json_cap, &pos,
                            "{\"from\":%u,\"to\":%u,\"jflds\":[",
                            (unsigned)js->from_file, (unsigned)js->to_file) != 0) {
                return -1;
            }
            for (k = 0u; k < js->jfld_count; k++) {
                if (k > 0u && buf_appendf(json_out, json_cap, &pos, ",") != 0) return -1;
                if (buf_appendf(json_out, json_cap, &pos, "[") != 0
                        || buf_append_json_str(json_out, json_cap, &pos, js->jfld_from[k]) != 0
                        || buf_appendf(json_out, json_cap, &pos, ",") != 0
                        || buf_append_json_str(json_out, json_cap, &pos, js->jfld_to[k]) != 0
                        || buf_appendf(json_out, json_cap, &pos, "]") != 0) {
                    return -1;
                }
            }
            if (buf_appendf(json_out, json_cap, &pos, "]}") != 0) return -1;
        }
    }
    return buf_appendf(json_out, json_cap, &pos, "]}");
}

static int valid_field_type_char(char c)
{
    switch ((IbmiFieldType)c) {
    case IBMI_FIELD_CHAR:
    case IBMI_FIELD_BIN:
    case IBMI_FIELD_PACKED:
    case IBMI_FIELD_ZONED:
    case IBMI_FIELD_VARCHAR:
    case IBMI_FIELD_DATE:
    case IBMI_FIELD_TIME:
    case IBMI_FIELD_TIMESTAMP:
        return 1;
    default:
        return 0;
    }
}

int ibmi_pg_layout_from_json(const char *json_text, IbmiStoreLayout *out,
                             char *err, size_t err_size)
{
    Json *root, *fields, *keys;
    const char *name, *fmt, *pf;
    int64_t rec_len, logical_v, unique_v;
    size_t i, nf, nk;
    char jerr[256];

    if (json_text == NULL || out == NULL) {
        seterr(err, err_size, "pg: NULL layout JSON or output");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    jerr[0] = '\0';
    root = json_parse(json_text, strlen(json_text), jerr, sizeof(jerr));
    if (root == NULL || json_type(root) != JSON_OBJECT) {
        json_free(root);
        seterr(err, err_size, "pg: invalid layout JSON: %s",
               jerr[0] ? jerr : "expected object");
        return -1;
    }
    name = json_object_string(root, "name", NULL);
    fmt = json_object_string(root, "format", NULL);
    pf = json_object_string(root, "physical_file", "");
    rec_len = json_object_number(root, "record_length", -1);
    logical_v = json_object_number(root, "logical", 0);
    unique_v = json_object_number(root, "unique", 0);
    fields = json_object_get(root, "fields");
    keys = json_object_get(root, "keys");

    if (name == NULL || name[0] == '\0' || fmt == NULL || fmt[0] == '\0'
            || rec_len <= 0 || rec_len > IBMI_STORE_MAX_RECORD_LENGTH
            || fields == NULL || json_type(fields) != JSON_ARRAY
            || keys == NULL || json_type(keys) != JSON_ARRAY) {
        json_free(root);
        seterr(err, err_size, "pg: layout JSON missing required fields");
        return -1;
    }
    nf = json_array_size(fields);
    nk = json_array_size(keys);
    if (nf == 0 || nf > IBMI_STORE_MAX_FIELDS || nk > IBMI_STORE_MAX_KEYS) {
        json_free(root);
        seterr(err, err_size, "pg: layout JSON field/key count out of range");
        return -1;
    }
    snprintf(out->name, sizeof(out->name), "%s", name);
    snprintf(out->format, sizeof(out->format), "%s", fmt);
    snprintf(out->physical_file, sizeof(out->physical_file), "%s", pf ? pf : "");
    snprintf(out->provenance, sizeof(out->provenance), "%s", "postgres-meta");
    out->logical = logical_v != 0 ? 1 : 0;
    out->unique = unique_v != 0 ? 1 : 0;
    out->record_length = (uint32_t)rec_len;
    out->field_count = nf;
    out->key_count = nk;

    for (i = 0; i < nf; i++) {
        Json *jf = json_array_get(fields, i);
        const char *fname, *ftype;
        int64_t digits, decimals, length, offset;
        if (jf == NULL || json_type(jf) != JSON_OBJECT) {
            json_free(root);
            seterr(err, err_size, "pg: invalid field entry %zu in layout JSON", i);
            return -1;
        }
        fname = json_object_string(jf, "name", NULL);
        ftype = json_object_string(jf, "type", NULL);
        digits = json_object_number(jf, "digits", 0);
        decimals = json_object_number(jf, "decimals", 0);
        length = json_object_number(jf, "length", -1);
        offset = json_object_number(jf, "offset", -1);
        if (fname == NULL || fname[0] == '\0'
                || ftype == NULL || ftype[0] == '\0' || ftype[1] != '\0'
                || !valid_field_type_char(ftype[0])
                || length <= 0 || offset < 0
                || digits < 0 || decimals < 0
                || offset + length > rec_len) {
            json_free(root);
            seterr(err, err_size, "pg: invalid field metadata for field %zu", i);
            return -1;
        }
        snprintf(out->fields[i].name, sizeof(out->fields[i].name), "%s", fname);
        out->fields[i].type = (IbmiFieldType)ftype[0];
        out->fields[i].digits = (uint32_t)digits;
        out->fields[i].decimals = (uint32_t)decimals;
        out->fields[i].length = (uint32_t)length;
        out->fields[i].offset = (uint32_t)offset;
        {
            const char *sname = json_object_string(jf, "source_name", NULL);
            int64_t jref = json_object_number(jf, "jref_index", 0);
            if (sname != NULL && sname[0] != '\0') {
                snprintf(out->fields[i].source_name, sizeof(out->fields[i].source_name), "%s", sname);
            }
            if (jref >= 0 && jref < IBMI_STORE_MAX_JFILES) {
                out->fields[i].jref_index = (uint8_t)jref;
            }
        }
    }

    for (i = 0; i < nk; i++) {
        Json *jk = json_array_get(keys, i);
        int64_t fi, desc;
        if (jk == NULL || json_type(jk) != JSON_OBJECT) {
            json_free(root);
            seterr(err, err_size, "pg: invalid key entry %zu in layout JSON", i);
            return -1;
        }
        fi = json_object_number(jk, "field_index", -1);
        desc = json_object_number(jk, "descending", 0);
        if (fi < 0 || (size_t)fi >= nf) {
            json_free(root);
            seterr(err, err_size, "pg: key field_index out of range");
            return -1;
        }
        out->keys[i].field_index = (uint16_t)fi;
        out->keys[i].descending = desc != 0 ? 1 : 0;
    }

    {
        Json *so_arr = json_object_get(root, "select_omit");
        if (so_arr != NULL) {
            size_t nso;
            if (json_type(so_arr) != JSON_ARRAY) {
                json_free(root);
                seterr(err, err_size, "pg: select_omit must be a JSON array");
                return -1;
            }
            nso = json_array_size(so_arr);
            if (nso > IBMI_STORE_MAX_SO_RULES) {
                json_free(root);
                seterr(err, err_size, "pg: select_omit rule count out of range");
                return -1;
            }
            out->so_count = nso;
            for (i = 0; i < nso; i++) {
                Json *jr = json_array_get(so_arr, i);
                Json *jvals;
                int64_t omit_v, and_v, fi, op_v, q_v;
                size_t nv, v;
                if (jr == NULL || json_type(jr) != JSON_OBJECT) {
                    json_free(root);
                    seterr(err, err_size, "pg: invalid select_omit entry %zu", i);
                    return -1;
                }
                omit_v = json_object_number(jr, "omit", 0);
                and_v = json_object_number(jr, "and", 0);
                fi = json_object_number(jr, "field_index", 0);
                op_v = json_object_number(jr, "op", -1);
                q_v = json_object_number(jr, "quoted", 0);
                if (op_v < (int64_t)IBMI_SO_OP_EQ || op_v > (int64_t)IBMI_SO_OP_ALL) {
                    json_free(root);
                    seterr(err, err_size, "pg: invalid select_omit op");
                    return -1;
                }
                if (op_v != (int64_t)IBMI_SO_OP_ALL && (fi < 0 || (size_t)fi >= nf)) {
                    json_free(root);
                    seterr(err, err_size, "pg: select_omit field_index out of range");
                    return -1;
                }
                out->so_rules[i].is_omit = omit_v != 0 ? 1 : 0;
                out->so_rules[i].and_with_prev = and_v != 0 ? 1 : 0;
                out->so_rules[i].field_index = (uint16_t)fi;
                out->so_rules[i].op = (IbmiStoreSoOp)op_v;
                out->so_rules[i].is_quoted = q_v != 0 ? 1 : 0;
                jvals = json_object_get(jr, "values");
                if (jvals != NULL && json_type(jvals) == JSON_ARRAY) {
                    nv = json_array_size(jvals);
                    if (nv > IBMI_STORE_MAX_SO_VALS) {
                        json_free(root);
                        seterr(err, err_size, "pg: select_omit value count out of range");
                        return -1;
                    }
                    out->so_rules[i].val_count = nv;
                    for (v = 0; v < nv; v++) {
                        Json *jv = json_array_get(jvals, v);
                        const char *sv = (jv != NULL && json_type(jv) == JSON_STRING)
                                       ? json_string(jv) : NULL;
                        if (sv == NULL) {
                            json_free(root);
                            seterr(err, err_size, "pg: invalid select_omit value");
                            return -1;
                        }
                        snprintf(out->so_rules[i].values[v],
                                 sizeof(out->so_rules[i].values[v]), "%s", sv);
                    }
                }
            }
        }
    }

    {
        int64_t is_join_v = json_object_number(root, "is_join", 0);
        if (is_join_v != 0) {
            Json *jfiles = json_object_get(root, "join_files");
            Json *joins = json_object_get(root, "joins");
            out->is_join = 1;
            out->jdftval = json_object_number(root, "jdftval", 0) != 0 ? 1 : 0;
            if (jfiles != NULL && json_type(jfiles) == JSON_ARRAY) {
                size_t njf = json_array_size(jfiles);
                if (njf > IBMI_STORE_MAX_JFILES) njf = IBMI_STORE_MAX_JFILES;
                out->join_file_count = njf;
                for (i = 0u; i < njf; i++) {
                    Json *je = json_array_get(jfiles, i);
                    const char *sv = (je != NULL && json_type(je) == JSON_STRING) ? json_string(je) : NULL;
                    if (sv != NULL) {
                        snprintf(out->join_files[i], sizeof(out->join_files[i]), "%s", sv);
                    }
                }
            }
            if (joins != NULL && json_type(joins) == JSON_ARRAY) {
                size_t nj = json_array_size(joins);
                if (nj > IBMI_STORE_MAX_JOINS) nj = IBMI_STORE_MAX_JOINS;
                out->join_count = nj;
                for (i = 0u; i < nj; i++) {
                    Json *jj = json_array_get(joins, i);
                    Json *jflds;
                    if (jj == NULL || json_type(jj) != JSON_OBJECT) continue;
                    out->joins[i].from_file = (uint8_t)json_object_number(jj, "from", 0);
                    out->joins[i].to_file = (uint8_t)json_object_number(jj, "to", 1);
                    jflds = json_object_get(jj, "jflds");
                    if (jflds != NULL && json_type(jflds) == JSON_ARRAY) {
                        size_t nk2 = json_array_size(jflds), k2;
                        if (nk2 > IBMI_STORE_MAX_JFLDS) nk2 = IBMI_STORE_MAX_JFLDS;
                        out->joins[i].jfld_count = nk2;
                        for (k2 = 0u; k2 < nk2; k2++) {
                            Json *pair = json_array_get(jflds, k2);
                            if (pair != NULL && json_type(pair) == JSON_ARRAY
                                    && json_array_size(pair) >= 2u) {
                                const char *s1 = json_string(json_array_get(pair, 0u));
                                const char *s2 = json_string(json_array_get(pair, 1u));
                                if (s1 != NULL) snprintf(out->joins[i].jfld_from[k2],
                                                         sizeof(out->joins[i].jfld_from[k2]), "%s", s1);
                                if (s2 != NULL) snprintf(out->joins[i].jfld_to[k2],
                                                         sizeof(out->joins[i].jfld_to[k2]), "%s", s2);
                            }
                        }
                    }
                }
            }
        }
    }

    json_free(root);
    return 0;
}

typedef struct {
    size_t field_index;
    char col_name[IBMI_PG_MAX_IDENT];
} PgProjCol;

static int pg_is_reserved_col(const char *norm)
{
    return strcmp(norm, "rrn") == 0;
}

static size_t pg_collect_projected_cols_ex(const IbmiStoreLayout *layout,
                                           PgProjCol *out, size_t max_out,
                                           int use_source_name)
{
    size_t i, j, count = 0;
    if (layout == NULL || out == NULL || max_out == 0) {
        return 0;
    }
    for (i = 0; i < layout->field_count && count < max_out; i++) {
        char norm[IBMI_PG_MAX_IDENT];
        const char *raw = (use_source_name && layout->fields[i].source_name[0] != '\0')
                        ? layout->fields[i].source_name
                        : layout->fields[i].name;
        int dup = 0;
        if (pg_norm_ident(raw, norm, sizeof(norm)) != 0) {
            continue;
        }
        if (pg_is_reserved_col(norm)) {
            continue;
        }
        for (j = 0; j < count; j++) {
            if (strcmp(out[j].col_name, norm) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) {
            continue;
        }
        out[count].field_index = i;
        snprintf(out[count].col_name, sizeof(out[count].col_name), "%s", norm);
        count++;
    }
    return count;
}

static size_t pg_collect_projected_cols(const IbmiStoreLayout *layout,
                                        PgProjCol *out, size_t max_out)
{
    return pg_collect_projected_cols_ex(layout, out, max_out, 0);
}

static int pg_field_is_text_type(IbmiFieldType t)
{
    return t == IBMI_FIELD_CHAR || t == IBMI_FIELD_VARCHAR
        || t == IBMI_FIELD_DATE || t == IBMI_FIELD_TIME
        || t == IBMI_FIELD_TIMESTAMP;
}

static int pg_field_col_name(const IbmiStoreLayout *layout, size_t field_index,
                             char *col_out, size_t col_cap)
{
    const char *raw;
    if (layout == NULL || field_index >= layout->field_count) {
        return -1;
    }
    raw = layout->fields[field_index].source_name[0] != '\0'
        ? layout->fields[field_index].source_name
        : layout->fields[field_index].name;
    if (pg_norm_ident(raw, col_out, col_cap) != 0) {
        return -1;
    }
    if (pg_is_reserved_col(col_out)) {
        return -1;
    }
    return 0;
}

static int pg_format_col_coll_expr(const IbmiStoreField *f,
                                   const char *norm_schema,
                                   const char *col_name,
                                   int use_ebcdic37,
                                   char *out, size_t cap)
{
    int n;
    if (pg_field_is_text_type(f->type)) {
        if (use_ebcdic37 && norm_schema != NULL && norm_schema[0] != '\0') {
            n = snprintf(out, cap, "\"%s\" COLLATE \"%s\".\"ebcdic37\"",
                         col_name, norm_schema);
        } else {
            n = snprintf(out, cap, "\"%s\" COLLATE \"C\"", col_name);
        }
    } else {
        n = snprintf(out, cap, "\"%s\"", col_name);
    }
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static void pg_format_col_ddl(const IbmiStoreField *f,
                              char *type_out, size_t type_cap,
                              const char **default_out)
{
    switch (f->type) {
    case IBMI_FIELD_PACKED:
    case IBMI_FIELD_ZONED: {
        unsigned digits = f->digits;
        unsigned decimals = f->decimals;
        if (digits == 0u) {
            if (f->type == IBMI_FIELD_PACKED) {
                digits = f->length > 0u ? (f->length * 2u - 1u) : 1u;
            } else {
                digits = f->length > 0u ? f->length : 1u;
            }
        }
        if (digits < 1u) {
            digits = 1u;
        }
        if (decimals > digits) {
            decimals = digits;
        }
        snprintf(type_out, type_cap, "NUMERIC(%u,%u)", digits, decimals);
        *default_out = "0";
        break;
    }
    case IBMI_FIELD_BIN:
        if (f->length <= 2u) {
            snprintf(type_out, type_cap, "SMALLINT");
        } else if (f->length <= 4u) {
            snprintf(type_out, type_cap, "INTEGER");
        } else {
            snprintf(type_out, type_cap, "BIGINT");
        }
        *default_out = "0";
        break;
    case IBMI_FIELD_CHAR:
    case IBMI_FIELD_VARCHAR:
    case IBMI_FIELD_DATE:
    case IBMI_FIELD_TIME:
    case IBMI_FIELD_TIMESTAMP:
    default:
        snprintf(type_out, type_cap, "TEXT");
        *default_out = "''";
        break;
    }
}

static int pg_decode_cp037_utf8(const uint8_t *src, size_t len, int trim_right,
                                char **out_str)
{
    char *buf;
    size_t i, pos = 0;

    if (out_str == NULL) {
        return -1;
    }
    *out_str = NULL;
    buf = malloc(len * 2u + 1u);
    if (buf == NULL) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        if (cp == 0u) {
            buf[pos++] = ' ';
        } else if (cp < 0x80u) {
            buf[pos++] = (char)cp;
        } else {
            buf[pos++] = (char)(0xC0u | (cp >> 6));
            buf[pos++] = (char)(0x80u | (cp & 0x3Fu));
        }
    }
    if (trim_right) {
        while (pos > 0u && buf[pos - 1u] == ' ') {
            pos--;
        }
    }
    buf[pos] = '\0';
    *out_str = buf;
    return 0;
}

static void pg_decode_packed_zoned_str(const IbmiStoreField *f,
                                       const uint8_t *src,
                                       char *out, size_t cap)
{
    unsigned d = f->digits;
    unsigned s = f->decimals;
    uint8_t dig[64];
    int sign = 1;
    int valid = 1;
    int all_zero = 1;
    size_t i, pos = 0;
    unsigned int_digits;

    if (out == NULL || cap < 2u) {
        return;
    }
    if (d == 0u) {
        d = (f->type == IBMI_FIELD_PACKED)
            ? (f->length > 0u ? (f->length * 2u - 1u) : 1u)
            : (f->length > 0u ? f->length : 1u);
    }
    if (d > sizeof(dig)) {
        d = (unsigned)sizeof(dig);
    }
    if (s > d) {
        s = d;
    }

    if (f->type == IBMI_FIELD_PACKED) {
        size_t n = (size_t)f->length * 2u;
        size_t start;
        uint8_t sn;
        if (n < (size_t)d + 1u) {
            valid = 0;
        } else {
            start = n - d - 1u;
            for (i = 0; i < d; i++) {
                uint8_t nib = pg_nibble(src, start + i);
                if (nib > 9u) {
                    valid = 0;
                    break;
                }
                dig[i] = nib;
                if (nib != 0u) {
                    all_zero = 0;
                }
            }
            sn = pg_nibble(src, n - 1u);
            if (sn == 0xBu || sn == 0xDu) {
                sign = -1;
            } else if (sn == 0xAu || sn == 0xCu || sn == 0xEu || sn == 0xFu) {
                sign = 1;
            } else {
                valid = 0;
            }
        }
    } else {
        if (d > f->length) {
            valid = 0;
        } else {
            for (i = 0; i < d; i++) {
                uint8_t hi = (uint8_t)(src[i] >> 4);
                uint8_t lo = (uint8_t)(src[i] & 0x0Fu);
                if (lo > 9u) {
                    valid = 0;
                    break;
                }
                if (i + 1u < d) {
                    if (hi != 0xFu) {
                        valid = 0;
                        break;
                    }
                } else {
                    if (hi == 0xBu || hi == 0xDu) {
                        sign = -1;
                    } else if (hi == 0xAu || hi == 0xCu
                            || hi == 0xEu || hi == 0xFu) {
                        sign = 1;
                    } else {
                        valid = 0;
                        break;
                    }
                }
                dig[i] = lo;
                if (lo != 0u) {
                    all_zero = 0;
                }
            }
        }
    }

    if (!valid) {
        snprintf(out, cap, "0");
        return;
    }
    if (all_zero) {
        sign = 1;
    }
    if (sign < 0 && pos + 1u < cap) {
        out[pos++] = '-';
    }
    int_digits = d - s;
    if (int_digits == 0u) {
        if (pos + 1u < cap) {
            out[pos++] = '0';
        }
    } else {
        size_t first_nz = 0;
        while (first_nz + 1u < int_digits && dig[first_nz] == 0u) {
            first_nz++;
        }
        for (i = first_nz; i < int_digits && pos + 1u < cap; i++) {
            out[pos++] = (char)('0' + dig[i]);
        }
    }
    if (s > 0u) {
        if (pos + 1u < cap) {
            out[pos++] = '.';
        }
        for (i = int_digits; i < d && pos + 1u < cap; i++) {
            out[pos++] = (char)('0' + dig[i]);
        }
    }
    out[pos] = '\0';
}

static void pg_decode_bin_str(const IbmiStoreField *f, const uint8_t *src,
                              char *out, size_t cap)
{
    int64_t val = 0;
    if (f->length == 1u) {
        val = (int8_t)src[0];
    } else if (f->length == 2u) {
        uint16_t u = (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
        val = (int16_t)u;
    } else if (f->length == 4u) {
        uint32_t u = ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16)
                   | ((uint32_t)src[2] << 8)  | (uint32_t)src[3];
        val = (int32_t)u;
    } else if (f->length == 8u) {
        uint64_t u = ((uint64_t)src[0] << 56) | ((uint64_t)src[1] << 48)
                   | ((uint64_t)src[2] << 40) | ((uint64_t)src[3] << 32)
                   | ((uint64_t)src[4] << 24) | ((uint64_t)src[5] << 16)
                   | ((uint64_t)src[6] << 8)  | (uint64_t)src[7];
        val = (int64_t)u;
    }
    snprintf(out, cap, "%" PRId64, val);
}

static uint8_t pg_cp_to_cp037(uint32_t cp)
{
    unsigned b;
    if (cp == ' ') return 0x40u;
    if (cp >= '0' && cp <= '9') return (uint8_t)(0xF0u + (cp - '0'));
    if (cp >= 'A' && cp <= 'I') return (uint8_t)(0xC1u + (cp - 'A'));
    if (cp >= 'J' && cp <= 'R') return (uint8_t)(0xD1u + (cp - 'J'));
    if (cp >= 'S' && cp <= 'Z') return (uint8_t)(0xE2u + (cp - 'S'));
    if (cp >= 'a' && cp <= 'i') return (uint8_t)(0x81u + (cp - 'a'));
    if (cp >= 'j' && cp <= 'r') return (uint8_t)(0x91u + (cp - 'j'));
    if (cp >= 's' && cp <= 'z') return (uint8_t)(0xA2u + (cp - 's'));
    if (cp <= 0xFFu) {
        for (b = 0u; b < 256u; b++) {
            if (ibmi_cp037[b] == cp) {
                return (uint8_t)b;
            }
        }
    }
    return 0x40u;
}

static size_t pg_encode_utf8_cp037(const char *src, uint8_t *dst, size_t max_bytes,
                                   int pad_spaces)
{
    const unsigned char *p = (const unsigned char *)(src != NULL ? src : "");
    size_t out_len = 0u;

    while (*p != '\0' && out_len < max_bytes) {
        uint32_t cp = 0u;
        if (*p < 0x80u) {
            cp = *p++;
        } else if ((*p & 0xE0u) == 0xC0u && (p[1] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(p[0] & 0x1Fu) << 6) | (uint32_t)(p[1] & 0x3Fu);
            p += 2;
        } else if ((*p & 0xF0u) == 0xE0u && (p[1] & 0xC0u) == 0x80u
                && (p[2] & 0xC0u) == 0x80u) {
            cp = ((uint32_t)(p[0] & 0x0Fu) << 12)
               | ((uint32_t)(p[1] & 0x3Fu) << 6)
               | (uint32_t)(p[2] & 0x3Fu);
            p += 3;
        } else if ((*p & 0xF8u) == 0xF0u && (p[1] & 0xC0u) == 0x80u
                && (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) {
            cp = 0x20u;
            p += 4;
        } else {
            cp = *p++;
        }
        dst[out_len++] = pg_cp_to_cp037(cp);
    }
    if (pad_spaces) {
        while (out_len < max_bytes) {
            dst[out_len++] = 0x40u;
        }
    }
    return out_len;
}

/* Parse decimal string "[-]INT[.FRAC]" into exact scaled digits[0..d-1]
 * (up to 63 digits, zero floating point). */
static void pg_parse_decimal_digits(const char *s, unsigned d, unsigned scale,
                                    uint8_t *digits_out, int *neg_out)
{
    const char *p = s != NULL ? s : "0";
    char int_buf[128];
    char frac_buf[128];
    size_t ni = 0u, nf = 0u;
    int neg = 0;
    unsigned int_d;
    unsigned i;
    int all_zero = 1;

    memset(digits_out, 0, d);
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '-') {
        neg = 1;
        p++;
    } else if (*p == '+') {
        p++;
    }
    while (*p == '0' && isdigit((unsigned char)p[1])) {
        p++;
    }
    while (isdigit((unsigned char)*p)) {
        if (ni < sizeof(int_buf)) {
            int_buf[ni++] = *p;
        }
        p++;
    }
    if (*p == '.') {
        p++;
        while (isdigit((unsigned char)*p)) {
            if (nf < sizeof(frac_buf)) {
                frac_buf[nf++] = *p;
            }
            p++;
        }
    }
    int_d = (scale <= d) ? (d - scale) : 0u;
    if (int_d > 0u) {
        size_t copy_i = ni < (size_t)int_d ? ni : (size_t)int_d;
        size_t src_off = ni > (size_t)int_d ? (ni - (size_t)int_d) : 0u;
        size_t dst_off = (size_t)int_d - copy_i;
        for (i = 0u; i < (unsigned)copy_i; i++) {
            uint8_t dig = (uint8_t)(int_buf[src_off + i] - '0');
            digits_out[dst_off + i] = dig;
            if (dig != 0u) all_zero = 0;
        }
    }
    for (i = 0u; i < scale && int_d + i < d; i++) {
        uint8_t dig = (i < nf) ? (uint8_t)(frac_buf[i] - '0') : 0u;
        digits_out[int_d + i] = dig;
        if (dig != 0u) all_zero = 0;
    }
    if (all_zero) {
        neg = 0;
    }
    if (neg_out != NULL) {
        *neg_out = neg;
    }
}

static void pg_encode_packed_from_str(const IbmiStoreField *f, const char *s,
                                      uint8_t *dst)
{
    unsigned d = f->digits;
    unsigned scale = f->decimals;
    uint8_t dig[64];
    int neg = 0;
    size_t n_nibbles = (size_t)f->length * 2u;
    size_t start, i;

    memset(dst, 0, f->length);
    if (f->length == 0u) {
        return;
    }
    if (d == 0u) {
        d = f->length * 2u - 1u;
    }
    if (d > sizeof(dig)) {
        d = (unsigned)sizeof(dig);
    }
    if (scale > d) {
        scale = d;
    }
    pg_parse_decimal_digits(s, d, scale, dig, &neg);
    start = (n_nibbles > (size_t)d + 1u) ? (n_nibbles - (size_t)d - 1u) : 0u;
    for (i = 0u; i < d && start + i + 1u < n_nibbles; i++) {
        size_t nib_idx = start + i;
        if ((nib_idx & 1u) == 0u) {
            dst[nib_idx / 2u] = (uint8_t)((dst[nib_idx / 2u] & 0x0Fu)
                                          | (uint8_t)(dig[i] << 4));
        } else {
            dst[nib_idx / 2u] = (uint8_t)((dst[nib_idx / 2u] & 0xF0u) | dig[i]);
        }
    }
    dst[f->length - 1u] = (uint8_t)((dst[f->length - 1u] & 0xF0u)
                                    | (neg ? 0x0Du : 0x0Fu));
}

static void pg_encode_zoned_from_str(const IbmiStoreField *f, const char *s,
                                     uint8_t *dst)
{
    unsigned d = f->digits;
    unsigned scale = f->decimals;
    uint8_t dig[64];
    int neg = 0;
    size_t i;

    if (f->length == 0u) {
        return;
    }
    if (d == 0u || d > f->length) {
        d = f->length;
    }
    if (d > sizeof(dig)) {
        d = (unsigned)sizeof(dig);
    }
    if (scale > d) {
        scale = d;
    }
    pg_parse_decimal_digits(s, d, scale, dig, &neg);
    for (i = 0u; i < f->length; i++) {
        dst[i] = 0xF0u;
    }
    for (i = 0u; i < d; i++) {
        uint8_t zone = (i + 1u == d && neg) ? 0xD0u : 0xF0u;
        dst[i] = (uint8_t)(zone | (dig[i] & 0x0Fu));
    }
}

static void pg_encode_bin_from_str(const IbmiStoreField *f, const char *s,
                                   uint8_t *dst)
{
    int64_t val = (s != NULL && s[0] != '\0') ? strtoll(s, NULL, 10) : 0;
    if (f->length == 1u) {
        dst[0] = (uint8_t)(int8_t)val;
    } else if (f->length == 2u) {
        uint16_t u = (uint16_t)(int16_t)val;
        dst[0] = (uint8_t)(u >> 8);
        dst[1] = (uint8_t)(u & 0xFFu);
    } else if (f->length == 4u) {
        uint32_t u = (uint32_t)(int32_t)val;
        dst[0] = (uint8_t)(u >> 24);
        dst[1] = (uint8_t)((u >> 16) & 0xFFu);
        dst[2] = (uint8_t)((u >> 8) & 0xFFu);
        dst[3] = (uint8_t)(u & 0xFFu);
    } else if (f->length == 8u) {
        uint64_t u = (uint64_t)val;
        dst[0] = (uint8_t)(u >> 56);
        dst[1] = (uint8_t)((u >> 48) & 0xFFu);
        dst[2] = (uint8_t)((u >> 40) & 0xFFu);
        dst[3] = (uint8_t)((u >> 32) & 0xFFu);
        dst[4] = (uint8_t)((u >> 24) & 0xFFu);
        dst[5] = (uint8_t)((u >> 16) & 0xFFu);
        dst[6] = (uint8_t)((u >> 8) & 0xFFu);
        dst[7] = (uint8_t)(u & 0xFFu);
    } else {
        memset(dst, 0, f->length);
    }
}

static void pg_free_projected_vals(char **vals, size_t count)
{
    size_t i;
    if (vals == NULL) {
        return;
    }
    for (i = 0; i < count; i++) {
        free(vals[i]);
        vals[i] = NULL;
    }
}

static int pg_decode_projected_row(const IbmiStoreLayout *layout,
                                   const PgProjCol *cols, size_t nproj,
                                   const uint8_t *record, size_t record_size,
                                   char **vals_out)
{
    size_t i;
    for (i = 0; i < nproj; i++) {
        vals_out[i] = NULL;
    }
    for (i = 0; i < nproj; i++) {
        const IbmiStoreField *f = &layout->fields[cols[i].field_index];
        if ((uint64_t)f->offset + f->length > record_size) {
            pg_free_projected_vals(vals_out, i);
            return -1;
        }
        if (f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED) {
            char num[96];
            pg_decode_packed_zoned_str(f, record + f->offset, num, sizeof(num));
            vals_out[i] = malloc(strlen(num) + 1u);
            if (vals_out[i] == NULL) {
                pg_free_projected_vals(vals_out, i);
                return -1;
            }
            strcpy(vals_out[i], num);
        } else if (f->type == IBMI_FIELD_BIN) {
            char num[32];
            pg_decode_bin_str(f, record + f->offset, num, sizeof(num));
            vals_out[i] = malloc(strlen(num) + 1u);
            if (vals_out[i] == NULL) {
                pg_free_projected_vals(vals_out, i);
                return -1;
            }
            strcpy(vals_out[i], num);
        } else if (f->type == IBMI_FIELD_VARCHAR) {
            uint16_t vlen = 0;
            const uint8_t *src = record + f->offset;
            if (f->length >= 2u) {
                uint32_t max_len = f->length - 2u;
                vlen = (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
                if (vlen > max_len) {
                    vlen = (uint16_t)max_len;
                }
            }
            if (pg_decode_cp037_utf8(f->length >= 2u ? (src + 2u) : src,
                                     vlen, 0, &vals_out[i]) != 0) {
                pg_free_projected_vals(vals_out, i);
                return -1;
            }
        } else {
            if (pg_decode_cp037_utf8(record + f->offset, f->length,
                                     1, &vals_out[i]) != 0) {
                pg_free_projected_vals(vals_out, i);
                return -1;
            }
        }
    }
    return 0;
}

static int pg_pack_projected_row(const IbmiStoreLayout *layout,
                                 const PgProjCol *cols, size_t nproj,
                                 const char *const *col_vals,
                                 uint8_t *record_out, size_t record_cap)
{
    size_t i;
    if (layout == NULL || cols == NULL || record_out == NULL
            || record_cap < layout->record_length) {
        return -1;
    }
    memset(record_out, 0x40, layout->record_length);
    for (i = 0u; i < nproj; i++) {
        const IbmiStoreField *f = &layout->fields[cols[i].field_index];
        const char *val = (col_vals != NULL && col_vals[i] != NULL)
                          ? col_vals[i] : "";
        uint8_t *dst;
        if ((uint64_t)f->offset + f->length > layout->record_length) {
            return -1;
        }
        dst = record_out + f->offset;
        if (f->type == IBMI_FIELD_PACKED) {
            pg_encode_packed_from_str(f, val, dst);
        } else if (f->type == IBMI_FIELD_ZONED) {
            pg_encode_zoned_from_str(f, val, dst);
        } else if (f->type == IBMI_FIELD_BIN) {
            pg_encode_bin_from_str(f, val, dst);
        } else if (f->type == IBMI_FIELD_VARCHAR) {
            if (f->length >= 2u) {
                size_t max_len = f->length - 2u;
                size_t vlen = pg_encode_utf8_cp037(val, dst + 2u, max_len, 0);
                dst[0] = (uint8_t)((vlen >> 8) & 0xFFu);
                dst[1] = (uint8_t)(vlen & 0xFFu);
                if (vlen < max_len) {
                    memset(dst + 2u + vlen, 0x40, max_len - vlen);
                }
            }
        } else {
            (void)pg_encode_utf8_cp037(val, dst, f->length, 1);
        }
    }
    return 0;
}

size_t ibmi_pg_canonical_col_count(const IbmiStoreLayout *layout)
{
    PgProjCol cols[IBMI_STORE_MAX_FIELDS];
    return pg_collect_projected_cols(layout, cols, IBMI_STORE_MAX_FIELDS);
}

int ibmi_pg_pack_record_from_cols(const IbmiStoreLayout *layout,
                                  const char *const *col_vals,
                                  size_t n_cols,
                                  uint8_t *record_out,
                                  size_t record_cap)
{
    PgProjCol cols[IBMI_STORE_MAX_FIELDS];
    size_t nproj;
    if (layout == NULL || record_out == NULL) {
        return -1;
    }
    nproj = pg_collect_projected_cols(layout, cols, IBMI_STORE_MAX_FIELDS);
    if (n_cols != nproj) {
        return -1;
    }
    return pg_pack_projected_row(layout, cols, nproj, col_vals,
                                 record_out, record_cap);
}

int ibmi_pg_unpack_record_to_cols(const IbmiStoreLayout *layout,
                                  const uint8_t *record,
                                  size_t record_size,
                                  char **col_vals_out,
                                  size_t n_cols)
{
    PgProjCol cols[IBMI_STORE_MAX_FIELDS];
    size_t nproj;
    if (layout == NULL || record == NULL || col_vals_out == NULL) {
        return -1;
    }
    nproj = pg_collect_projected_cols(layout, cols, IBMI_STORE_MAX_FIELDS);
    if (n_cols != nproj) {
        return -1;
    }
    return pg_decode_projected_row(layout, cols, nproj, record, record_size,
                                   col_vals_out);
}

void ibmi_pg_free_col_vals(char **col_vals, size_t n_cols)
{
    pg_free_projected_vals(col_vals, n_cols);
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} PgDynBuf;

static int pg_dyn_ensure(PgDynBuf *b, size_t extra)
{
    size_t need = b->len + extra + 1u;
    size_t ncap;
    char *p;
    if (need <= b->cap) return 0;
    ncap = b->cap == 0u ? 256u : b->cap;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) return -1;
        ncap *= 2u;
    }
    p = realloc(b->data, ncap);
    if (p == NULL) return -1;
    b->data = p;
    b->cap = ncap;
    return 0;
}

static int pg_dyn_appendf(PgDynBuf *b, const char *fmt, ...)
{
    va_list ap, ap2;
    int n;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0u, fmt, ap);
    va_end(ap);
    if (n < 0 || pg_dyn_ensure(b, (size_t)n) != 0) {
        va_end(ap2);
        return -1;
    }
    (void)vsnprintf(b->data + b->len, b->cap - b->len, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
    return 0;
}

static int pg_dyn_append_sql_literal(PgDynBuf *b, const char *val, int is_quoted)
{
    const char *p;
    if (val == NULL) return -1;
    if (!is_quoted) {
        int has_digit = 0, has_dot = 0;
        p = val;
        if (*p == '+' || *p == '-') p++;
        while (*p != '\0') {
            if (isdigit((unsigned char)*p)) has_digit = 1;
            else if (*p == '.' && !has_dot) has_dot = 1;
            else return -1;
            p++;
        }
        if (!has_digit) return -1;
        return pg_dyn_appendf(b, "%s", val);
    }
    if (pg_dyn_appendf(b, "'") != 0) return -1;
    for (p = val; *p != '\0'; p++) {
        if (*p == '\'') {
            if (pg_dyn_appendf(b, "''") != 0) return -1;
        } else {
            if (pg_dyn_appendf(b, "%c", *p) != 0) return -1;
        }
    }
    return pg_dyn_appendf(b, "'");
}

static int pg_format_so_atom(const IbmiStoreLayout *layout,
                             const char *norm_schema, int use_ebcdic37,
                             const IbmiStoreSelectOmit *r,
                             PgDynBuf *out)
{
    static const char *const cmp_str[] = { "=", "<>", ">", ">=", "<", "<=" };
    char cname[IBMI_PG_MAX_IDENT];
    char cexpr[IBMI_PG_MAX_IDENT * 2 + 64];
    const IbmiStoreField *f;
    size_t v;

    if (r->op == IBMI_SO_OP_ALL) {
        return pg_dyn_appendf(out, "TRUE");
    }
    if (r->field_index >= layout->field_count
            || pg_field_col_name(layout, r->field_index, cname, sizeof(cname)) != 0) {
        return -1;
    }
    f = &layout->fields[r->field_index];
    /* Apply uniform collation across EQ/NE/VALUES and range ops so PostgreSQL
     * matches collated B-tree & partial indexes without collation mismatch. */
    if (pg_format_col_coll_expr(f, norm_schema, cname, use_ebcdic37,
                                cexpr, sizeof(cexpr)) != 0) {
        return -1;
    }
    if (layout->is_join) {
        char qexpr[IBMI_PG_MAX_IDENT * 2 + 64];
        int qn = snprintf(qexpr, sizeof(qexpr), "t%u.%s",
                          (unsigned)(f->jref_index + 1u), cexpr);
        if (qn < 0 || (size_t)qn >= sizeof(qexpr)) {
            return -1;
        }
        memcpy(cexpr, qexpr, (size_t)qn + 1u);
    }
    if (r->op >= IBMI_SO_OP_EQ && r->op <= IBMI_SO_OP_LE) {
        if (r->val_count < 1u) return -1;
        if (pg_dyn_appendf(out, "%s %s ", cexpr, cmp_str[r->op]) != 0) return -1;
        return pg_dyn_append_sql_literal(out, r->values[0], r->is_quoted);
    }
    if (r->op == IBMI_SO_OP_VALUES) {
        if (r->val_count == 0u) return -1;
        if (pg_dyn_appendf(out, "%s IN (", cexpr) != 0) return -1;
        for (v = 0u; v < r->val_count; v++) {
            if (v > 0u && pg_dyn_appendf(out, ", ") != 0) return -1;
            if (pg_dyn_append_sql_literal(out, r->values[v], r->is_quoted) != 0) return -1;
        }
        return pg_dyn_appendf(out, ")");
    }
    if (r->op == IBMI_SO_OP_RANGE) {
        if (r->val_count < 2u) return -1;
        if (pg_dyn_appendf(out, "(%s >= ", cexpr) != 0
                || pg_dyn_append_sql_literal(out, r->values[0], r->is_quoted) != 0
                || pg_dyn_appendf(out, " AND %s <= ", cexpr) != 0
                || pg_dyn_append_sql_literal(out, r->values[1], r->is_quoted) != 0
                || pg_dyn_appendf(out, ")") != 0) {
            return -1;
        }
        return 0;
    }
    return -1;
}

int ibmi_pg_build_so_where_sql(const IbmiStoreLayout *layout,
                               const char *norm_schema,
                               int use_ebcdic37,
                               char *where_out, size_t where_cap)
{
    typedef struct {
        int is_omit;
        int is_all;
        PgDynBuf expr;
    } SoGroup;
    SoGroup groups[IBMI_STORE_MAX_SO_RULES];
    size_t ngroups = 0u, alloc_groups = 0u, i;
    int default_select;
    PgDynBuf acc = { NULL, 0u, 0u };
    int acc_is_const; /* 0 = expr in acc, 1 = TRUE, -1 = FALSE */
    int rc = -1;

    memset(groups, 0, sizeof(groups));
    if (where_out == NULL || where_cap == 0u) {
        return -1;
    }
    where_out[0] = '\0';
    if (layout == NULL || layout->so_count == 0u) {
        return 0;
    }

    for (i = 0u; i < layout->so_count; i++) {
        const IbmiStoreSelectOmit *r = &layout->so_rules[i];
        PgDynBuf atom = { NULL, 0u, 0u };
        if (pg_format_so_atom(layout, norm_schema, use_ebcdic37, r, &atom) != 0) {
            free(atom.data);
            goto cleanup;
        }
        if (r->and_with_prev && ngroups > 0u) {
            if (pg_dyn_appendf(&groups[ngroups - 1u].expr, " AND %s",
                               atom.data ? atom.data : "") != 0) {
                free(atom.data);
                goto cleanup;
            }
            free(atom.data);
        } else {
            SoGroup *g = &groups[ngroups++];
            alloc_groups = ngroups;
            g->is_omit = r->is_omit ? 1 : 0;
            g->is_all = (r->op == IBMI_SO_OP_ALL) ? 1 : 0;
            g->expr = atom;
        }
    }
    if (ngroups == 0u) {
        rc = 0;
        goto cleanup;
    }

    /* Determine default outcome when no earlier rule matches (IBM i DDS rules). */
    if (groups[ngroups - 1u].is_all) {
        default_select = groups[ngroups - 1u].is_omit ? 0 : 1;
        ngroups--;
    } else {
        default_select = groups[ngroups - 1u].is_omit ? 1 : 0;
    }
    acc_is_const = default_select ? 1 : -1;

    /* Fold groups bottom-up so top-to-bottom first-match semantics hold exactly. */
    for (i = ngroups; i > 0u; i--) {
        const SoGroup *g = &groups[i - 1u];
        PgDynBuf next = { NULL, 0u, 0u };
        if (g->is_all) {
            acc_is_const = g->is_omit ? -1 : 1;
            free(acc.data);
            memset(&acc, 0, sizeof(acc));
            continue;
        }
        if (!g->is_omit) {
            if (acc_is_const == 1) {
                continue;
            } else if (acc_is_const == -1) {
                if (pg_dyn_appendf(&next, "(%s)", g->expr.data ? g->expr.data : "") != 0) {
                    free(next.data);
                    goto cleanup;
                }
            } else {
                if (pg_dyn_appendf(&next, "((%s) OR %s)",
                                   g->expr.data ? g->expr.data : "",
                                   acc.data ? acc.data : "") != 0) {
                    free(next.data);
                    goto cleanup;
                }
            }
        } else {
            if (acc_is_const == -1) {
                continue;
            } else if (acc_is_const == 1) {
                if (pg_dyn_appendf(&next, "(NOT (%s))", g->expr.data ? g->expr.data : "") != 0) {
                    free(next.data);
                    goto cleanup;
                }
            } else {
                if (pg_dyn_appendf(&next, "(NOT (%s) AND %s)",
                                   g->expr.data ? g->expr.data : "",
                                   acc.data ? acc.data : "") != 0) {
                    free(next.data);
                    goto cleanup;
                }
            }
        }
        free(acc.data);
        acc = next;
        acc_is_const = 0;
    }

    if (acc_is_const == 1) {
        where_out[0] = '\0';
        rc = 0;
    } else if (acc_is_const == -1) {
        size_t pos = 0u;
        rc = buf_appendf(where_out, where_cap, &pos, "FALSE");
    } else {
        size_t pos = 0u;
        rc = buf_appendf(where_out, where_cap, &pos, "%s", acc.data ? acc.data : "");
    }

cleanup:
    free(acc.data);
    for (i = 0u; i < alloc_groups; i++) {
        free(groups[i].expr.data);
    }
    return rc;
}

static int pg_build_so_where_alloc(const IbmiStoreLayout *layout,
                                   const char *norm_schema,
                                   int use_ebcdic37,
                                   char **out_str)
{
    size_t cap = 1024u;
    if (out_str == NULL) return -1;
    *out_str = NULL;
    if (layout == NULL || layout->so_count == 0u) {
        *out_str = calloc(1u, 1u);
        return *out_str != NULL ? 0 : -1;
    }
    while (cap <= 65536u) {
        char *buf = malloc(cap);
        if (buf == NULL) return -1;
        if (ibmi_pg_build_so_where_sql(layout, norm_schema, use_ebcdic37,
                                       buf, cap) == 0) {
            *out_str = buf;
            return 0;
        }
        free(buf);
        cap *= 2u;
    }
    return -1;
}

static int pg_append_key_index_ddl(const char *norm_schema,
                                   const char *idx_prefix,
                                   const char *norm_target_table,
                                   const IbmiStoreLayout *layout,
                                   int use_ebcdic37,
                                   const char *so_where,
                                   char *sql_out, size_t sql_cap,
                                   size_t *pos)
{
    size_t i;
    const char *suffix;
    if (layout->key_count == 0u) {
        return 0;
    }
    suffix = layout->logical ? (layout->unique ? "lf_uidx" : "lf_idx")
                             : (layout->unique ? "key_uidx" : "key_idx");
    if (buf_appendf(sql_out, sql_cap, pos,
                    "CREATE %sINDEX IF NOT EXISTS \"%.48s_%s\" "
                    "ON \"%s\".\"%s\" (",
                    layout->unique ? "UNIQUE " : "",
                    idx_prefix, suffix,
                    norm_schema, norm_target_table) != 0) {
        return -1;
    }
    for (i = 0u; i < layout->key_count; i++) {
        size_t fi = layout->keys[i].field_index;
        char cname[IBMI_PG_MAX_IDENT];
        char cexpr[IBMI_PG_MAX_IDENT * 2 + 32];
        if (fi >= layout->field_count
                || pg_field_col_name(layout, fi, cname, sizeof(cname)) != 0
                || pg_format_col_coll_expr(&layout->fields[fi], norm_schema,
                                           cname, use_ebcdic37,
                                           cexpr, sizeof(cexpr)) != 0) {
            return -1;
        }
        if (buf_appendf(sql_out, sql_cap, pos, "%s%s %s",
                        i > 0u ? ", " : "",
                        cexpr,
                        layout->keys[i].descending ? "DESC" : "ASC") != 0) {
            return -1;
        }
    }
    if (!layout->unique) {
        if (buf_appendf(sql_out, sql_cap, pos, ", rrn ASC") != 0) {
            return -1;
        }
    }
    if (so_where != NULL && so_where[0] != '\0') {
        return buf_appendf(sql_out, sql_cap, pos, ") WHERE %s;\n", so_where);
    }
    return buf_appendf(sql_out, sql_cap, pos, ");\n");
}

int ibmi_pg_build_create_sql_ex(const char *schema, const char *table,
                                const IbmiStoreLayout *layout,
                                int use_ebcdic37,
                                char *sql_out, size_t sql_cap)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    PgProjCol cols[IBMI_STORE_MAX_FIELDS];
    size_t nproj, i;
    size_t pos = 0;

    if (layout == NULL || sql_out == NULL || sql_cap == 0) {
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        return -1;
    }
    if (buf_appendf(sql_out, sql_cap, &pos,
                    "CREATE SCHEMA IF NOT EXISTS \"%s\";\n"
                    "CREATE TABLE IF NOT EXISTS \"%s\".\"_ibmi_meta\" ("
                    "table_name TEXT PRIMARY KEY, "
                    "layout_json TEXT NOT NULL);\n",
                    norm_schema, norm_schema) != 0) {
        return -1;
    }

    /* Join Logical File (JFILE): SQL JOIN view over backing physical files. */
    if (layout->logical && layout->is_join && layout->join_file_count >= 2u) {
        char norm_pf0[IBMI_PG_MAX_IDENT];
        char *so_where = NULL;
        int jrc = -1;
        if (pg_norm_ident(layout->join_files[0], norm_pf0, sizeof(norm_pf0)) != 0) {
            return -1;
        }
        if (pg_build_so_where_alloc(layout, norm_schema, use_ebcdic37, &so_where) != 0) {
            return -1;
        }
        nproj = pg_collect_projected_cols(layout, cols, IBMI_STORE_MAX_FIELDS);
        if (buf_appendf(sql_out, sql_cap, &pos,
                        "CREATE OR REPLACE VIEW \"%s\".\"%s\" AS SELECT t1.rrn AS rrn",
                        norm_schema, norm_table) != 0) {
            goto jlf_ddl_done;
        }
        for (i = 0u; i < nproj; i++) {
            const IbmiStoreField *f = &layout->fields[cols[i].field_index];
            char src_col[IBMI_PG_MAX_IDENT];
            if (pg_field_col_name(layout, cols[i].field_index, src_col, sizeof(src_col)) != 0) {
                goto jlf_ddl_done;
            }
            if (strcmp(src_col, cols[i].col_name) != 0) {
                if (buf_appendf(sql_out, sql_cap, &pos, ", t%u.\"%s\" AS \"%s\"",
                                (unsigned)(f->jref_index + 1u),
                                src_col, cols[i].col_name) != 0) {
                    goto jlf_ddl_done;
                }
            } else {
                if (buf_appendf(sql_out, sql_cap, &pos, ", t%u.\"%s\"",
                                (unsigned)(f->jref_index + 1u),
                                src_col) != 0) {
                    goto jlf_ddl_done;
                }
            }
        }
        if (buf_appendf(sql_out, sql_cap, &pos,
                        " FROM \"%s\".\"%s\" AS t1",
                        norm_schema, norm_pf0) != 0) {
            goto jlf_ddl_done;
        }
        for (i = 0u; i < layout->join_count; i++) {
            const IbmiStoreJoinSpec *js = &layout->joins[i];
            char norm_to[IBMI_PG_MAX_IDENT];
            size_t k;
            if (js->to_file >= layout->join_file_count
                    || pg_norm_ident(layout->join_files[js->to_file], norm_to, sizeof(norm_to)) != 0) {
                goto jlf_ddl_done;
            }
            if (buf_appendf(sql_out, sql_cap, &pos,
                            " %sJOIN \"%s\".\"%s\" AS t%u ON ",
                            layout->jdftval ? "LEFT " : "",
                            norm_schema, norm_to, (unsigned)(js->to_file + 1u)) != 0) {
                goto jlf_ddl_done;
            }
            for (k = 0u; k < js->jfld_count; k++) {
                char nf1[IBMI_PG_MAX_IDENT], nf2[IBMI_PG_MAX_IDENT];
                if (pg_norm_ident(js->jfld_from[k], nf1, sizeof(nf1)) != 0
                        || pg_norm_ident(js->jfld_to[k], nf2, sizeof(nf2)) != 0) {
                    goto jlf_ddl_done;
                }
                if (buf_appendf(sql_out, sql_cap, &pos,
                                "%st%u.\"%s\" = t%u.\"%s\"",
                                k > 0u ? " AND " : "",
                                (unsigned)(js->from_file + 1u), nf1,
                                (unsigned)(js->to_file + 1u), nf2) != 0) {
                    goto jlf_ddl_done;
                }
            }
        }
        if (so_where[0] != '\0') {
            if (buf_appendf(sql_out, sql_cap, &pos, " WHERE %s", so_where) != 0) {
                goto jlf_ddl_done;
            }
        }
        if (buf_appendf(sql_out, sql_cap, &pos, ";\n") != 0) {
            goto jlf_ddl_done;
        }
        jrc = 0;
jlf_ddl_done:
        free(so_where);
        return jrc;
    }

    /* Logical File: composite B-tree index (partial if S/O) + explicit-column SQL view. */
    if (layout->logical && layout->physical_file[0] != '\0') {
        char norm_pf[IBMI_PG_MAX_IDENT];
        char *so_where = NULL;
        int lrc = -1;
        if (pg_norm_ident(layout->physical_file, norm_pf, sizeof(norm_pf)) != 0) {
            return -1;
        }
        if (pg_build_so_where_alloc(layout, norm_schema, use_ebcdic37, &so_where) != 0) {
            return -1;
        }
        if (pg_append_key_index_ddl(norm_schema, norm_table, norm_pf,
                                    layout, use_ebcdic37, so_where,
                                    sql_out, sql_cap, &pos) != 0) {
            goto lf_ddl_done;
        }
        if (strcmp(norm_table, norm_pf) != 0) {
            nproj = pg_collect_projected_cols(layout, cols, IBMI_STORE_MAX_FIELDS);
            if (buf_appendf(sql_out, sql_cap, &pos,
                            "CREATE OR REPLACE VIEW \"%s\".\"%s\" AS SELECT ",
                            norm_schema, norm_table) != 0) {
                goto lf_ddl_done;
            }
            if (nproj == 0u) {
                if (buf_appendf(sql_out, sql_cap, &pos, "rrn") != 0) {
                    goto lf_ddl_done;
                }
            } else {
                for (i = 0u; i < nproj; i++) {
                    char src_col[IBMI_PG_MAX_IDENT];
                    if (pg_field_col_name(layout, cols[i].field_index, src_col, sizeof(src_col)) != 0) {
                        goto lf_ddl_done;
                    }
                    if (strcmp(src_col, cols[i].col_name) != 0) {
                        if (buf_appendf(sql_out, sql_cap, &pos, "%s\"%s\" AS \"%s\"",
                                        i > 0u ? ", " : "", src_col, cols[i].col_name) != 0) {
                            goto lf_ddl_done;
                        }
                    } else {
                        if (buf_appendf(sql_out, sql_cap, &pos, "%s\"%s\"",
                                        i > 0u ? ", " : "", cols[i].col_name) != 0) {
                            goto lf_ddl_done;
                        }
                    }
                }
            }
            if (buf_appendf(sql_out, sql_cap, &pos,
                            " FROM \"%s\".\"%s\"",
                            norm_schema, norm_pf) != 0) {
                goto lf_ddl_done;
            }
            if (so_where[0] != '\0') {
                if (buf_appendf(sql_out, sql_cap, &pos,
                                " WHERE %s", so_where) != 0) {
                    goto lf_ddl_done;
                }
            }
            if (buf_appendf(sql_out, sql_cap, &pos, ";\n") != 0) {
                goto lf_ddl_done;
            }
        }
        lrc = 0;
lf_ddl_done:
        free(so_where);
        return lrc;
    }

    /* Physical File: canonical native columns only (physical DELETE; no deleted tombstone). */
    nproj = pg_collect_projected_cols(layout, cols, IBMI_STORE_MAX_FIELDS);
    if (buf_appendf(sql_out, sql_cap, &pos,
                    "CREATE TABLE IF NOT EXISTS \"%s\".\"%s\" ("
                    "rrn BIGSERIAL PRIMARY KEY",
                    norm_schema, norm_table) != 0) {
        return -1;
    }
    for (i = 0; i < nproj; i++) {
        const IbmiStoreField *f = &layout->fields[cols[i].field_index];
        char pg_type[48];
        const char *pg_def = "''";
        pg_format_col_ddl(f, pg_type, sizeof(pg_type), &pg_def);
        if (use_ebcdic37 && pg_field_is_text_type(f->type)) {
            if (buf_appendf(sql_out, sql_cap, &pos,
                            ", \"%s\" %s COLLATE \"%s\".\"ebcdic37\" NOT NULL DEFAULT %s",
                            cols[i].col_name, pg_type, norm_schema, pg_def) != 0) {
                return -1;
            }
        } else if (buf_appendf(sql_out, sql_cap, &pos,
                               ", \"%s\" %s NOT NULL DEFAULT %s",
                               cols[i].col_name, pg_type, pg_def) != 0) {
            return -1;
        }
    }
    if (buf_appendf(sql_out, sql_cap, &pos, ");\n") != 0) {
        return -1;
    }
    return pg_append_key_index_ddl(norm_schema, norm_table, norm_table,
                                   layout, use_ebcdic37, NULL,
                                   sql_out, sql_cap, &pos);
}

int ibmi_pg_build_create_sql(const char *schema, const char *table,
                             const IbmiStoreLayout *layout,
                             char *sql_out, size_t sql_cap)
{
    return ibmi_pg_build_create_sql_ex(schema, table, layout, 0,
                                       sql_out, sql_cap);
}

int ibmi_pg_build_ebcdic37_collation_sql(const char *schema,
                                         char *sql_out, size_t sql_cap)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    size_t pos = 0;
    unsigned b;

    if (sql_out == NULL || sql_cap == 0) {
        return -1;
    }
    sql_out[0] = '\0';
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0) {
        return -1;
    }
    if (buf_appendf(sql_out, sql_cap, &pos,
                    "CREATE COLLATION \"%s\".\"ebcdic37\" "
                    "(provider = icu, locale = 'und', rules = '&[first regular]",
                    norm_schema) != 0) {
        return -1;
    }
    for (b = 1u; b < 256u; b++) {
        uint32_t cp = ibmi_cp037[b];
        if ((cp >= '0' && cp <= '9')
                || (cp >= 'A' && cp <= 'Z')
                || (cp >= 'a' && cp <= 'z')) {
            if (buf_appendf(sql_out, sql_cap, &pos, "<%c", (char)cp) != 0) {
                return -1;
            }
        } else if (cp == 0x20u) {
            if (buf_appendf(sql_out, sql_cap, &pos, "<'' ''") != 0) {
                return -1;
            }
        } else {
            if (buf_appendf(sql_out, sql_cap, &pos, "<\\u%04X",
                            (unsigned)cp) != 0) {
                return -1;
            }
        }
    }
    return buf_appendf(sql_out, sql_cap, &pos, "');");
}

/* =========================================================================
 * Pure DB2-for-i -> PostgreSQL SELECT Pushdown Translator
 * ========================================================================= */

typedef enum {
    PGT_EOF = 0,
    PGT_IDENT,
    PGT_QIDENT,
    PGT_STRING,
    PGT_NUMBER,
    PGT_QMARK,
    PGT_SEMI,
    PGT_LPAREN,
    PGT_RPAREN,
    PGT_COMMA,
    PGT_DOT,
    PGT_SLASH,
    PGT_STAR,
    PGT_OP
} PgTokKind;

typedef struct {
    PgTokKind kind;
    const char *start;
    size_t len;
} PgTok;

typedef struct {
    size_t tok_start;
    size_t tok_end;
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char norm_alias[IBMI_PG_MAX_IDENT];
    int has_alias;
    int is_sysdummy;
    int is_left_join_rhs;
    size_t on_start;
    size_t on_end;
} PgFromTable;

static int pg_tok_ieq(const PgTok *t, const char *kw)
{
    size_t i;
    if (t == NULL || t->kind != PGT_IDENT || kw == NULL) {
        return 0;
    }
    for (i = 0; i < t->len; i++) {
        if (kw[i] == '\0') {
            return 0;
        }
        if (toupper((unsigned char)t->start[i])
                != toupper((unsigned char)kw[i])) {
            return 0;
        }
    }
    return kw[t->len] == '\0';
}

static int pg_tok_norm_ident(const PgTok *t, char *out, size_t cap)
{
    char tmp[IBMI_PG_MAX_IDENT];
    const char *s;
    size_t n;

    if (t == NULL || (t->kind != PGT_IDENT && t->kind != PGT_QIDENT)) {
        return -1;
    }
    s = t->start;
    n = t->len;
    if (t->kind == PGT_QIDENT) {
        if (n < 2u || s[0] != '"' || s[n - 1u] != '"') {
            return -1;
        }
        s++;
        n -= 2u;
    }
    if (n == 0u || n >= sizeof(tmp)) {
        return -1;
    }
    memcpy(tmp, s, n);
    tmp[n] = '\0';
    return pg_norm_ident(tmp, out, cap);
}

static int pg_is_sql_keyword(const PgTok *t)
{
    static const char *const kws[] = {
        "SELECT", "DISTINCT", "ALL", "FROM", "WHERE", "AND", "OR", "NOT",
        "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE",
        "IN", "IS", "NULL", "LIKE", "ILIKE", "BETWEEN", "AS", "JOIN",
        "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "OUTER", "NATURAL",
        "ON", "USING", "GROUP", "HAVING", "ORDER", "BY", "ASC", "DESC",
        "LIMIT", "OFFSET", "FETCH", "FIRST", "NEXT", "ROW", "ROWS", "ONLY",
        "CASE", "WHEN", "THEN", "ELSE", "END", "COUNT", "SUM", "AVG",
        "MIN", "MAX", "COALESCE", "NULLIF", "CAST", "EXISTS", "TRUE",
        "FALSE", "UPPER", "LOWER", "TRIM", "LTRIM", "RTRIM", "SUBSTR",
        "SUBSTRING", "LENGTH", "CHAR_LENGTH", "CURRENT", "DATE", "TIME",
        "TIMESTAMP", "FOR", "READ", "WITH", "OPTIMIZE", "NULLS", "LAST"
    };
    size_t i;
    if (t == NULL || t->kind != PGT_IDENT) {
        return 0;
    }
    for (i = 0; i < sizeof(kws) / sizeof(kws[0]); i++) {
        if (pg_tok_ieq(t, kws[i])) {
            return 1;
        }
    }
    return 0;
}

static int pg_is_from_clause_stop_at(const PgTok *toks, size_t ntoks, size_t i)
{
    const PgTok *t = &toks[i];
    if (i > 0u && (toks[i - 1u].kind == PGT_DOT || toks[i - 1u].kind == PGT_SLASH)) {
        return 0; /* Qualified table name like SALES/ORDER or SALES.ORDER */
    }
    if (pg_tok_ieq(t, "GROUP") || pg_tok_ieq(t, "ORDER")) {
        return (i + 1u < ntoks && pg_tok_ieq(&toks[i + 1u], "BY")) ? 1 : 0;
    }
    return pg_tok_ieq(t, "WHERE") || pg_tok_ieq(t, "HAVING")
        || pg_tok_ieq(t, "FETCH") || pg_tok_ieq(t, "LIMIT")
        || pg_tok_ieq(t, "OFFSET") || pg_tok_ieq(t, "FOR")
        || pg_tok_ieq(t, "WITH") || pg_tok_ieq(t, "OPTIMIZE");
}

static int pg_is_from_clause_stop(const PgTok *t)
{
    return pg_tok_ieq(t, "WHERE") || pg_tok_ieq(t, "GROUP")
        || pg_tok_ieq(t, "HAVING") || pg_tok_ieq(t, "ORDER")
        || pg_tok_ieq(t, "FETCH") || pg_tok_ieq(t, "LIMIT")
        || pg_tok_ieq(t, "OFFSET") || pg_tok_ieq(t, "FOR")
        || pg_tok_ieq(t, "WITH") || pg_tok_ieq(t, "OPTIMIZE");
}

static int pg_is_join_start(const PgTok *t)
{
    return pg_tok_ieq(t, "JOIN") || pg_tok_ieq(t, "INNER")
        || pg_tok_ieq(t, "LEFT") || pg_tok_ieq(t, "RIGHT")
        || pg_tok_ieq(t, "FULL") || pg_tok_ieq(t, "CROSS")
        || pg_tok_ieq(t, "NATURAL");
}

static int pg_is_alias_forbidden(const PgTok *t)
{
    return pg_is_from_clause_stop(t) || pg_is_join_start(t)
        || pg_tok_ieq(t, "OUTER") || pg_tok_ieq(t, "ON")
        || pg_tok_ieq(t, "USING") || pg_tok_ieq(t, "UNION")
        || pg_tok_ieq(t, "INTERSECT") || pg_tok_ieq(t, "EXCEPT");
}

static int pg_tokenize_sql(const char *sql, PgTok **toks_out, size_t *count_out,
                           char *err, size_t err_size)
{
    PgTok *toks = NULL;
    size_t count = 0, cap = 0;
    const char *p = sql;

    *toks_out = NULL;
    *count_out = 0;

    while (*p != '\0') {
        PgTok tk;
        unsigned char c;

        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (p[0] == '-' && p[1] == '-') {
            p += 2;
            while (*p != '\0' && *p != '\n') {
                p++;
            }
            continue;
        }
        if (p[0] == '/' && p[1] == '*') {
            p += 2;
            while (*p != '\0' && !(p[0] == '*' && p[1] == '/')) {
                p++;
            }
            if (*p == '\0') {
                free(toks);
                seterr(err, err_size, "pg sql: unterminated block comment");
                return -1;
            }
            p += 2;
            continue;
        }

        c = (unsigned char)*p;
        tk.start = p;
        tk.len = 1u;

        if (c == '\'') {
            p++;
            while (*p != '\0') {
                if (*p == '\'') {
                    p++;
                    if (*p == '\'') {
                        p++;
                        continue;
                    }
                    break;
                }
                p++;
            }
            if (p == tk.start + 1u || *(p - 1) != '\'') {
                free(toks);
                seterr(err, err_size, "pg sql: unterminated string literal");
                return -1;
            }
            tk.kind = PGT_STRING;
            tk.len = (size_t)(p - tk.start);
        } else if (c == '"') {
            p++;
            while (*p != '\0') {
                if (*p == '"') {
                    p++;
                    if (*p == '"') {
                        p++;
                        continue;
                    }
                    break;
                }
                p++;
            }
            if (p == tk.start + 1u || *(p - 1) != '"') {
                free(toks);
                seterr(err, err_size, "pg sql: unterminated quoted identifier");
                return -1;
            }
            tk.kind = PGT_QIDENT;
            tk.len = (size_t)(p - tk.start);
        } else if (isalpha(c) || c == '_') {
            p++;
            while (isalnum((unsigned char)*p) || *p == '_') {
                p++;
            }
            tk.kind = PGT_IDENT;
            tk.len = (size_t)(p - tk.start);
        } else if (isdigit(c)) {
            p++;
            while (isdigit((unsigned char)*p)) {
                p++;
            }
            if (*p == '.' && isdigit((unsigned char)p[1])) {
                p++;
                while (isdigit((unsigned char)*p)) {
                    p++;
                }
            }
            tk.kind = PGT_NUMBER;
            tk.len = (size_t)(p - tk.start);
        } else if (c == '?') {
            tk.kind = PGT_QMARK;
            p++;
        } else if (c == ';') {
            tk.kind = PGT_SEMI;
            p++;
        } else if (c == '(') {
            tk.kind = PGT_LPAREN;
            p++;
        } else if (c == ')') {
            tk.kind = PGT_RPAREN;
            p++;
        } else if (c == ',') {
            tk.kind = PGT_COMMA;
            p++;
        } else if (c == '.') {
            tk.kind = PGT_DOT;
            p++;
        } else if (c == '/') {
            tk.kind = PGT_SLASH;
            p++;
        } else if (c == '*') {
            tk.kind = PGT_STAR;
            p++;
        } else if ((c == '<' && (p[1] == '=' || p[1] == '>'))
                || (c == '>' && p[1] == '=')
                || (c == '!' && p[1] == '=')
                || (c == '|' && p[1] == '|')
                || (c == ':' && p[1] == ':')) {
            tk.kind = PGT_OP;
            tk.len = 2u;
            p += 2;
        } else if (c == '=' || c == '<' || c == '>'
                || c == '+' || c == '-' || c == '%') {
            tk.kind = PGT_OP;
            p++;
        } else {
            free(toks);
            seterr(err, err_size, "pg sql: invalid token character '%c'", (char)c);
            return -1;
        }

        if (count == cap) {
            size_t ncap = cap == 0u ? 64u : cap * 2u;
            PgTok *grown = realloc(toks, ncap * sizeof(*toks));
            if (grown == NULL) {
                free(toks);
                seterr(err, err_size, "pg sql: out of memory tokenizing SQL");
                return -1;
            }
            toks = grown;
            cap = ncap;
        }
        toks[count++] = tk;
    }

    *toks_out = toks;
    *count_out = count;
    return 0;
}

typedef struct {
    char *buf;
    size_t cap;
    size_t pos;
    int need_space;
    int prev_was_ident_or_num;
    const char *def_schema;
    const char *qtemp_schema;
    int subq_depth;
} PgSqlEmit;

static int pg_translate_select_sql_base(const char *db2_sql,
                                        const char *default_schema,
                                        const char *qtemp_schema,
                                        const IbmiStoreLayout *dml_layout,
                                        const IbmiStoreField *const *select_cast_fields,
                                        size_t select_cast_count,
                                        char *pg_sql_out, size_t pg_sql_cap,
                                        size_t *param_count_io,
                                        int subq_depth,
                                        char *err, size_t err_size);

static int pg_tok_is_cmp_op(const PgTok *t)
{
    if (t == NULL || t->kind != PGT_OP) {
        return 0;
    }
    if (t->len == 1u) {
        return t->start[0] == '=' || t->start[0] == '<' || t->start[0] == '>';
    }
    if (t->len == 2u) {
        return (t->start[0] == '<' && (t->start[1] == '=' || t->start[1] == '>'))
            || (t->start[0] == '>' && t->start[1] == '=')
            || (t->start[0] == '!' && t->start[1] == '=');
    }
    return 0;
}

static int pg_str_lit_has_trailing_space(const PgTok *t)
{
    return t != NULL && t->kind == PGT_STRING && t->len >= 3u
        && t->start[0] == '\'' && t->start[t->len - 1u] == '\''
        && t->start[t->len - 2u] == ' ';
}

static int pg_tok_is_expr_op(const PgTok *t)
{
    if (t == NULL) {
        return 0;
    }
    if (t->kind == PGT_OP) {
        return (t->len == 2u && memcmp(t->start, "||", 2u) == 0)
            || (t->len == 1u && (t->start[0] == '+' || t->start[0] == '-'
                                 || t->start[0] == '*' || t->start[0] == '/'
                                 || t->start[0] == '%'));
    }
    if (t->kind == PGT_SLASH || t->kind == PGT_STAR) {
        return 1;
    }
    if (pg_tok_ieq(t, "CONCAT")) {
        return 1;
    }
    return 0;
}

static int pg_tok_in_trailing_blank_cmp(const PgTok *toks,
                                        size_t start, size_t end, size_t i)
{
    if (i > start && (pg_tok_ieq(&toks[i - 1u], "LIKE")
                      || pg_tok_ieq(&toks[i - 1u], "ILIKE"))) {
        return 0;
    }
    if ((i > start && pg_tok_is_expr_op(&toks[i - 1u]))
            || (i + 1u < end && pg_tok_is_expr_op(&toks[i + 1u]))) {
        return 0;
    }
    if (i > start && pg_tok_is_cmp_op(&toks[i - 1u])) {
        return 1;
    }
    if (i + 1u < end && pg_tok_is_cmp_op(&toks[i + 1u])) {
        return 1;
    }
    if (i > start && pg_tok_ieq(&toks[i - 1u], "BETWEEN")) {
        return 1;
    }
    if (i >= start + 3u && pg_tok_ieq(&toks[i - 1u], "AND")
            && pg_tok_ieq(&toks[i - 3u], "BETWEEN")) {
        return 1;
    }
    if (i > start && (toks[i - 1u].kind == PGT_LPAREN
                      || toks[i - 1u].kind == PGT_COMMA)) {
        size_t k = i;
        int d = 0;
        while (k > start) {
            k--;
            if (toks[k].kind == PGT_RPAREN) {
                d++;
            } else if (toks[k].kind == PGT_LPAREN) {
                if (d == 0) {
                    return (k > start && pg_tok_ieq(&toks[k - 1u], "IN")) ? 1 : 0;
                }
                d--;
            }
        }
    }
    return 0;
}

static int pg_emit_raw(PgSqlEmit *e, const char *s, size_t len,
                       int space_before, int space_after,
                       int is_ident_or_num)
{
    if (e->pos > 0u && e->need_space && space_before) {
        if (e->pos + 1u >= e->cap) {
            return -1;
        }
        e->buf[e->pos++] = ' ';
    }
    if (e->pos + len >= e->cap) {
        return -1;
    }
    if (len > 0u) {
        memcpy(e->buf + e->pos, s, len);
        e->pos += len;
    }
    e->buf[e->pos] = '\0';
    e->need_space = space_after;
    e->prev_was_ident_or_num = is_ident_or_num;
    return 0;
}

static int pg_emit_cstr(PgSqlEmit *e, const char *s,
                        int space_before, int space_after,
                        int is_ident_or_num)
{
    return pg_emit_raw(e, s, strlen(s), space_before, space_after,
                       is_ident_or_num);
}

static int pg_emit_ident_case(PgSqlEmit *e, const PgTok *t, int upper)
{
    size_t i;
    if (e->pos > 0u && e->need_space) {
        if (e->pos + 1u >= e->cap) {
            return -1;
        }
        e->buf[e->pos++] = ' ';
    }
    if (e->pos + t->len >= e->cap) {
        return -1;
    }
    for (i = 0; i < t->len; i++) {
        unsigned char c = (unsigned char)t->start[i];
        e->buf[e->pos++] = (char)(upper ? toupper(c) : tolower(c));
    }
    e->buf[e->pos] = '\0';
    e->need_space = 1;
    e->prev_was_ident_or_num = 1;
    return 0;
}

static int pg_emit_tok_range(PgSqlEmit *e, const PgTok *toks,
                             size_t start, size_t end,
                             const PgFromTable *tables, size_t ntables,
                             size_t *param_count, int depth_base)
{
    size_t i = start;
    int depth = depth_base;

    while (i < end) {
        const PgTok *t = &toks[i];

        /* Rewrite CURRENT DATE / CURRENT TIME / CURRENT TIMESTAMP */
        if (pg_tok_ieq(t, "CURRENT") && i + 1u < end) {
            if (pg_tok_ieq(&toks[i + 1u], "DATE")) {
                if (pg_emit_cstr(e, "CURRENT_DATE", 1, 1, 1) != 0) return -1;
                i += 2u;
                continue;
            }
            if (pg_tok_ieq(&toks[i + 1u], "TIME")) {
                if (pg_emit_cstr(e, "CURRENT_TIME", 1, 1, 1) != 0) return -1;
                i += 2u;
                continue;
            }
            if (pg_tok_ieq(&toks[i + 1u], "TIMESTAMP")) {
                if (pg_emit_cstr(e, "CURRENT_TIMESTAMP", 1, 1, 1) != 0) return -1;
                i += 2u;
                continue;
            }
        }

        /* Rewrite RRN(t) -> rrn (single unaliased table) or <alias>.rrn */
        if (pg_tok_ieq(t, "RRN") && i + 3u < end
                && toks[i + 1u].kind == PGT_LPAREN
                && (toks[i + 2u].kind == PGT_IDENT
                    || toks[i + 2u].kind == PGT_QIDENT)
                && toks[i + 3u].kind == PGT_RPAREN) {
            char ref[IBMI_PG_MAX_IDENT];
            char expr[IBMI_PG_MAX_IDENT * 2 + 16];
            size_t ti;
            int matched = 0;

            if (pg_tok_norm_ident(&toks[i + 2u], ref, sizeof(ref)) != 0) {
                return -1;
            }
            for (ti = 0; ti < ntables; ti++) {
                if (tables[ti].has_alias
                        && strcmp(tables[ti].norm_alias, ref) == 0) {
                    snprintf(expr, sizeof(expr), "%s.rrn", tables[ti].norm_alias);
                    matched = 1;
                    break;
                }
                if (strcmp(tables[ti].norm_table, ref) == 0) {
                    if (tables[ti].has_alias) {
                        snprintf(expr, sizeof(expr), "%s.rrn",
                                 tables[ti].norm_alias);
                    } else if (ntables == 1u) {
                        snprintf(expr, sizeof(expr), "rrn");
                    } else {
                        snprintf(expr, sizeof(expr), "\"%s\".\"%s\".rrn",
                                 tables[ti].norm_schema, tables[ti].norm_table);
                    }
                    matched = 1;
                    break;
                }
            }
            if (!matched) {
                snprintf(expr, sizeof(expr), "%s.rrn", ref);
            }
            if (pg_emit_cstr(e, expr, 1, 1, 1) != 0) {
                return -1;
            }
            i += 4u;
            continue;
        }

        /* Rewrite DB2 DATE(expr) -> CAST(expr AS DATE) */
        if (pg_tok_ieq(t, "DATE") && i + 2u < end && toks[i + 1u].kind == PGT_LPAREN) {
            size_t j = i + 2u;
            int sd = 1;
            while (j < end && sd > 0) {
                if (toks[j].kind == PGT_LPAREN) sd++;
                else if (toks[j].kind == PGT_RPAREN) sd--;
                if (sd > 0) j++;
            }
            if (sd == 0 && j > i + 2u) {
                if (pg_emit_cstr(e, "CAST(", 1, 0, 0) != 0
                        || pg_emit_tok_range(e, toks, i + 2u, j, tables, ntables,
                                             param_count, depth + 1) != 0
                        || pg_emit_cstr(e, " AS DATE)", 0, 1, 1) != 0) {
                    return -1;
                }
                i = j + 1u;
                continue;
            }
        }

        /* Rewrite DB2 CAST(expr AS DEC[IMAL]/NUMERIC(p[, s])) ->
         * CAST(TRUNC(CAST(expr AS NUMERIC), s) AS NUMERIC(p[, s])) for exact
         * Db2 truncation-toward-zero parity (PostgreSQL CAST rounds half-up). */
        if (pg_tok_ieq(t, "CAST") && i + 4u < end && toks[i + 1u].kind == PGT_LPAREN) {
            size_t j = i + 2u;
            size_t as_idx = SIZE_MAX;
            int sd = 1;
            while (j < end && sd > 0) {
                if (toks[j].kind == PGT_LPAREN) sd++;
                else if (toks[j].kind == PGT_RPAREN) sd--;
                else if (sd == 1 && pg_tok_ieq(&toks[j], "AS")) {
                    as_idx = j;
                }
                if (sd > 0) j++;
            }
            if (sd == 0 && as_idx != SIZE_MAX && as_idx > i + 2u
                    && as_idx + 4u <= j
                    && (pg_tok_ieq(&toks[as_idx + 1u], "DEC")
                        || pg_tok_ieq(&toks[as_idx + 1u], "DECIMAL")
                        || pg_tok_ieq(&toks[as_idx + 1u], "NUMERIC"))
                    && toks[as_idx + 2u].kind == PGT_LPAREN
                    && toks[j - 1u].kind == PGT_RPAREN) {
                size_t p_tok = as_idx + 3u;
                size_t s_tok = SIZE_MAX;
                int ok_ps = 0;
                if (p_tok + 1u == j - 1u && toks[p_tok].kind == PGT_NUMBER) {
                    ok_ps = 1;
                } else if (p_tok + 3u == j - 1u
                           && toks[p_tok].kind == PGT_NUMBER
                           && toks[p_tok + 1u].kind == PGT_COMMA
                           && toks[p_tok + 2u].kind == PGT_NUMBER) {
                    s_tok = p_tok + 2u;
                    ok_ps = 1;
                }
                if (ok_ps) {
                    if (pg_emit_cstr(e, "CAST(TRUNC(CAST(", 1, 0, 0) != 0
                            || pg_emit_tok_range(e, toks, i + 2u, as_idx, tables, ntables,
                                                 param_count, depth + 1) != 0
                            || pg_emit_cstr(e, " AS NUMERIC), ", 0, 0, 0) != 0) {
                        return -1;
                    }
                    if (s_tok != SIZE_MAX) {
                        if (pg_emit_raw(e, toks[s_tok].start, toks[s_tok].len,
                                        0, 0, 1) != 0) {
                            return -1;
                        }
                    } else if (pg_emit_cstr(e, "0", 0, 0, 1) != 0) {
                        return -1;
                    }
                    if (pg_emit_cstr(e, ") AS NUMERIC(", 0, 0, 0) != 0
                            || pg_emit_raw(e, toks[p_tok].start, toks[p_tok].len,
                                           0, 0, 1) != 0) {
                        return -1;
                    }
                    if (s_tok != SIZE_MAX) {
                        if (pg_emit_cstr(e, ", ", 0, 0, 0) != 0
                                || pg_emit_raw(e, toks[s_tok].start, toks[s_tok].len,
                                               0, 0, 1) != 0) {
                            return -1;
                        }
                    }
                    if (pg_emit_cstr(e, "))", 0, 1, 1) != 0) {
                        return -1;
                    }
                    i = j + 1u;
                    continue;
                }
            }
        }

        /* Rewrite DB2 DEC(expr, p[, s]) / DECIMAL(expr, p[, s]) ->
         * CAST(TRUNC(CAST(expr AS NUMERIC), s) AS NUMERIC(p[, s]))
         * Db2 for i truncates toward zero on DEC()/DECIMAL(); PostgreSQL's bare
         * CAST(... AS NUMERIC(p, s)) rounds half-up, so TRUNC(..., s) enforces
         * exact Db2 money-math parity.
         * Guard against type-name positions: CAST(x AS DECIMAL(p, s)) and x::DECIMAL(p, s). */
        if ((pg_tok_ieq(t, "DEC") || pg_tok_ieq(t, "DECIMAL"))
                && !(i > start
                     && (pg_tok_ieq(&toks[i - 1u], "AS")
                         || (toks[i - 1u].kind == PGT_OP && toks[i - 1u].len == 2u
                             && strncmp(toks[i - 1u].start, "::", 2u) == 0)))
                && i + 2u < end && toks[i + 1u].kind == PGT_LPAREN) {
            size_t j = i + 2u;
            size_t c1 = SIZE_MAX;
            size_t c2 = SIZE_MAX;
            int sd = 1;
            while (j < end && sd > 0) {
                if (toks[j].kind == PGT_LPAREN) sd++;
                else if (toks[j].kind == PGT_RPAREN) sd--;
                else if (sd == 1 && toks[j].kind == PGT_COMMA) {
                    if (c1 == SIZE_MAX) c1 = j;
                    else if (c2 == SIZE_MAX) c2 = j;
                }
                if (sd > 0) j++;
            }
            if (sd == 0 && c1 != SIZE_MAX && c1 > i + 2u) {
                /* Require numeric literals for precision p and optional scale s
                 * so a parameter '?' inside scale can never double-increment *param_count. */
                int p_ok = (c2 != SIZE_MAX)
                    ? (c2 == c1 + 2u && toks[c1 + 1u].kind == PGT_NUMBER)
                    : (j == c1 + 2u && toks[c1 + 1u].kind == PGT_NUMBER);
                int s_ok = (c2 == SIZE_MAX)
                    || (j == c2 + 2u && toks[c2 + 1u].kind == PGT_NUMBER);
                if (p_ok && s_ok) {
                    if (pg_emit_cstr(e, "CAST(TRUNC(CAST(", 1, 0, 0) != 0
                            || pg_emit_tok_range(e, toks, i + 2u, c1, tables, ntables,
                                                 param_count, depth + 1) != 0
                            || pg_emit_cstr(e, " AS NUMERIC), ", 0, 0, 0) != 0) {
                        return -1;
                    }
                    if (c2 != SIZE_MAX) {
                        if (pg_emit_raw(e, toks[c2 + 1u].start, toks[c2 + 1u].len,
                                        0, 0, 1) != 0) {
                            return -1;
                        }
                    } else {
                        if (pg_emit_cstr(e, "0", 0, 0, 1) != 0) {
                            return -1;
                        }
                    }
                    if (pg_emit_cstr(e, ") AS NUMERIC(", 0, 0, 0) != 0
                            || pg_emit_raw(e, toks[c1 + 1u].start, toks[c1 + 1u].len,
                                           0, 0, 1) != 0) {
                        return -1;
                    }
                    if (c2 != SIZE_MAX) {
                        if (pg_emit_cstr(e, ", ", 0, 0, 0) != 0
                                || pg_emit_raw(e, toks[c2 + 1u].start, toks[c2 + 1u].len,
                                               0, 0, 1) != 0) {
                            return -1;
                        }
                    }
                    if (pg_emit_cstr(e, "))", 0, 1, 1) != 0) {
                        return -1;
                    }
                    i = j + 1u;
                    continue;
                }
            }
        }

        /* Rewrite FETCH FIRST [n] ROW[S] [ONLY] -> LIMIT n */
        if (depth == 0 && pg_tok_ieq(t, "FETCH") && i + 1u < end
                && (pg_tok_ieq(&toks[i + 1u], "FIRST")
                    || pg_tok_ieq(&toks[i + 1u], "NEXT"))) {
            size_t k = i + 2u;
            char lim_buf[64];
            if (k < end && toks[k].kind == PGT_NUMBER) {
                size_t nlen = toks[k].len < 48u ? toks[k].len : 48u;
                snprintf(lim_buf, sizeof(lim_buf), "LIMIT %.*s",
                         (int)nlen, toks[k].start);
                k++;
            } else {
                snprintf(lim_buf, sizeof(lim_buf), "LIMIT 1");
            }
            if (k < end && (pg_tok_ieq(&toks[k], "ROW")
                            || pg_tok_ieq(&toks[k], "ROWS"))) {
                k++;
            }
            if (k < end && pg_tok_ieq(&toks[k], "ONLY")) {
                k++;
            }
            if (pg_emit_cstr(e, lim_buf, 1, 1, 1) != 0) {
                return -1;
            }
            i = k;
            continue;
        }

        /* Strip DB2-only trailing clauses at depth 0 */
        if (depth == 0 && pg_tok_ieq(t, "FOR") && i + 2u < end
                && (pg_tok_ieq(&toks[i + 1u], "READ")
                    || pg_tok_ieq(&toks[i + 1u], "FETCH"))
                && pg_tok_ieq(&toks[i + 2u], "ONLY")) {
            i += 3u;
            continue;
        }
        if (depth == 0 && pg_tok_ieq(t, "WITH") && i + 1u < end
                && (pg_tok_ieq(&toks[i + 1u], "UR")
                    || pg_tok_ieq(&toks[i + 1u], "CS")
                    || pg_tok_ieq(&toks[i + 1u], "RS")
                    || pg_tok_ieq(&toks[i + 1u], "RR"))) {
            i += 2u;
            continue;
        }
        if (depth == 0 && pg_tok_ieq(t, "OPTIMIZE") && i + 3u < end
                && pg_tok_ieq(&toks[i + 1u], "FOR")
                && toks[i + 2u].kind == PGT_NUMBER
                && (pg_tok_ieq(&toks[i + 3u], "ROW")
                    || pg_tok_ieq(&toks[i + 3u], "ROWS"))) {
            i += 4u;
            continue;
        }

        if (t->kind == PGT_QMARK) {
            char pbuf[24];
            (*param_count)++;
            snprintf(pbuf, sizeof(pbuf), "$%zu", *param_count);
            if (pg_emit_cstr(e, pbuf, 1, 1, 1) != 0) {
                return -1;
            }
            i++;
            continue;
        }
        if (t->kind == PGT_LPAREN) {
            int sp_before = !e->prev_was_ident_or_num;
            if (i > start && toks[i - 1u].kind == PGT_IDENT
                    && (pg_tok_ieq(&toks[i - 1u], "IN")
                        || pg_tok_ieq(&toks[i - 1u], "AND")
                        || pg_tok_ieq(&toks[i - 1u], "OR")
                        || pg_tok_ieq(&toks[i - 1u], "NOT")
                        || pg_tok_ieq(&toks[i - 1u], "WHERE")
                        || pg_tok_ieq(&toks[i - 1u], "ON")
                        || pg_tok_ieq(&toks[i - 1u], "VALUES"))) {
                sp_before = 1;
            }
            /* Fail closed on parenthesized CTE subqueries (WITH cte AS (...) SELECT ...). */
            if (i + 1u < end && pg_tok_ieq(&toks[i + 1u], "WITH")) {
                return -1;
            }
            /* Translate nested (SELECT ...) subqueries recursively (preserving
             * LIB/TABLE qualification, FETCH FIRST, and sequential $N numbering).
             * Fail closed: never emit raw unqualified tokens for a (SELECT ...)
             * subquery that exceeds nesting depth or fails translation. */
            if (i + 1u < end && pg_tok_ieq(&toks[i + 1u], "SELECT")) {
                size_t j = i + 1u;
                int sd = 1;
                if (e->def_schema == NULL || e->subq_depth >= 8) {
                    return -1;
                }
                while (j < end && sd > 0) {
                    if (toks[j].kind == PGT_LPAREN) sd++;
                    else if (toks[j].kind == PGT_RPAREN) sd--;
                    if (sd > 0) j++;
                }
                if (sd != 0 || j <= i + 1u) {
                    return -1;
                }
                {
                    const char *sub_start = toks[i + 1u].start;
                    const char *sub_end_p = toks[j].start;
                    size_t sub_len = (size_t)(sub_end_p - sub_start);
                    char *sub_src = malloc(sub_len + 1u);
                    char *sub_out = malloc(e->cap > 4096u ? e->cap : 4096u);
                    char sub_err[128];
                    size_t sub_p = *param_count;
                    int s_rc;
                    if (sub_src == NULL || sub_out == NULL) {
                        free(sub_src);
                        free(sub_out);
                        return -1;
                    }
                    memcpy(sub_src, sub_start, sub_len);
                    sub_src[sub_len] = '\0';
                    sub_err[0] = '\0';
                    s_rc = pg_translate_select_sql_base(sub_src, e->def_schema,
                                                        e->qtemp_schema,
                                                        NULL, NULL, 0u,
                                                        sub_out, e->cap > 4096u ? e->cap : 4096u,
                                                        &sub_p, e->subq_depth + 1,
                                                        sub_err, sizeof(sub_err));
                    if (s_rc != 0) {
                        free(sub_src);
                        free(sub_out);
                        return -1;
                    }
                    {
                        int ok = (pg_emit_cstr(e, "(", sp_before, 0, 0) == 0
                                  && pg_emit_cstr(e, sub_out, 0, 0, 1) == 0
                                  && pg_emit_cstr(e, ")", 0, 1, 1) == 0);
                        free(sub_src);
                        free(sub_out);
                        if (!ok) return -1;
                        *param_count = sub_p;
                        i = j + 1u;
                        continue;
                    }
                }
            }
            if (pg_emit_cstr(e, "(", sp_before, 0, 0) != 0) return -1;
            depth++;
            i++;
            continue;
        }
        if (t->kind == PGT_RPAREN) {
            if (depth > 0) {
                depth--;
            }
            if (pg_emit_cstr(e, ")", 0, 1, 1) != 0) return -1;
            i++;
            continue;
        }
        if (t->kind == PGT_COMMA) {
            if (pg_emit_cstr(e, ",", 0, 1, 0) != 0) return -1;
            i++;
            continue;
        }
        if (t->kind == PGT_DOT) {
            if (pg_emit_cstr(e, ".", 0, 0, 0) != 0) return -1;
            i++;
            continue;
        }
        if (t->kind == PGT_STAR) {
            int sp_before = (i > start && toks[i - 1u].kind == PGT_DOT) ? 0 : 1;
            if (pg_emit_cstr(e, "*", sp_before, 1, 1) != 0) return -1;
            i++;
            continue;
        }
        if (t->kind == PGT_SLASH) {
            if (pg_emit_cstr(e, "/", 1, 1, 0) != 0) return -1;
            i++;
            continue;
        }
        if (t->kind == PGT_OP) {
            int is_cast = (t->len == 2u && t->start[0] == ':' && t->start[1] == ':');
            if (pg_emit_raw(e, t->start, t->len, !is_cast, !is_cast, 0) != 0) {
                return -1;
            }
            i++;
            continue;
        }
        if (t->kind == PGT_IDENT) {
            int upper = pg_is_sql_keyword(t);
            if (pg_emit_ident_case(e, t, upper) != 0) return -1;
            i++;
            continue;
        }
        if (t->kind == PGT_STRING && pg_str_lit_has_trailing_space(t)
                && pg_tok_in_trailing_blank_cmp(toks, start, end, i)) {
            if (pg_emit_cstr(e, "RTRIM(", 1, 0, 0) != 0
                    || pg_emit_raw(e, t->start, t->len, 0, 0, 1) != 0
                    || pg_emit_cstr(e, ")", 0, 1, 1) != 0) {
                return -1;
            }
            i++;
            continue;
        }
        /* PGT_QIDENT, PGT_STRING, PGT_NUMBER */
        if (pg_emit_raw(e, t->start, t->len, 1, 1, 1) != 0) {
            return -1;
        }
        i++;
    }
    return 0;
}

/* Fail-closed blocklist for PostgreSQL system catalogs & admin/filesystem
 * functions (`pg_*`, `lo_*`, `dblink*`, `current_setting`, `set_config`,
 * `*_to_xml*`, `ts_stat`, `xmlparse`, `txid_*`) so untrusted/application SQL
 * translated via /api/sql or EXEC SQL can never invoke PostgreSQL server-side
 * admin routines or read system catalogs, while still permitting legitimate
 * business column/table names such as PG_NBR or LO_CODE.
 * Unquotes/unescapes `""` and lowercases the first 63 bytes (matching PG's
 * NAMEDATALEN - 1 identifier truncation) so >63-byte or `$`-containing
 * identifiers can NEVER bypass this check fail-open. */
static int pg_norm_sys_tok(const PgTok *tok, char norm[64])
{
    size_t i = 0u, end, out = 0u;
    int quoted;

    if (tok == NULL || (tok->kind != PGT_IDENT && tok->kind != PGT_QIDENT)) {
        norm[0] = '\0';
        return 0;
    }
    quoted = (tok->kind == PGT_QIDENT && tok->len >= 2u
              && tok->start[0] == '"' && tok->start[tok->len - 1u] == '"');
    i = quoted ? 1u : 0u;
    end = quoted ? (tok->len - 1u) : tok->len;
    while (i < end && out < 63u) {
        unsigned char c = (unsigned char)tok->start[i++];
        if (quoted && c == '"' && i < end && tok->start[i] == '"') {
            i++;
        }
        norm[out++] = (char)tolower(c);
    }
    norm[out] = '\0';
    return 1;
}

static int pg_is_table_intro_kw(const PgTok *tok)
{
    return pg_tok_ieq(tok, "FROM") || pg_tok_ieq(tok, "JOIN")
        || pg_tok_ieq(tok, "INTO") || pg_tok_ieq(tok, "UPDATE")
        || pg_tok_ieq(tok, "TABLE") || pg_tok_ieq(tok, "ONLY")
        || pg_tok_ieq(tok, "LATERAL") || pg_tok_ieq(tok, "USING");
}

static int pg_is_forbidden_schema_or_table(const char *norm)
{
    if (norm == NULL || norm[0] == '\0') {
        return 0;
    }
    return strncmp(norm, "pg_", 3u) == 0
        || strncmp(norm, "_ibmi_", 6u) == 0
        || strcmp(norm, "information_schema") == 0;
}

static int pg_is_forbidden_sys_tok_at(const PgTok *toks, size_t ntoks, size_t i,
                                      int in_from_clause)
{
    char norm[64];
    int is_call;
    int is_schema_or_rel;

    if (!pg_norm_sys_tok(&toks[i], norm)) {
        return 0;
    }
    /* Always reject PostgreSQL internal catalog/temp/information schemas and
     * ilerun internal metadata/queue/spool tables (_ibmi_*) anywhere. */
    if (strcmp(norm, "pg_catalog") == 0 || strcmp(norm, "pg_toast") == 0
            || strcmp(norm, "pg_temp") == 0 || strcmp(norm, "pg_global") == 0
            || strncmp(norm, "pg_temp_", 8u) == 0
            || strncmp(norm, "pg_toast_temp_", 14u) == 0
            || strncmp(norm, "_ibmi_", 6u) == 0
            || strcmp(norm, "information_schema") == 0) {
        return 1;
    }

    is_call = (i + 1u < ntoks && toks[i + 1u].kind == PGT_LPAREN);
    is_schema_or_rel = (i + 1u < ntoks && toks[i + 1u].kind == PGT_DOT)
                    || (i > 0u && pg_is_table_intro_kw(&toks[i - 1u]))
                    || (in_from_clause && i > 0u && toks[i - 1u].kind == PGT_COMMA)
                    || (i >= 3u
                        && (toks[i - 1u].kind == PGT_DOT
                            || toks[i - 1u].kind == PGT_SLASH)
                        && (pg_is_table_intro_kw(&toks[i - 3u])
                            || (in_from_clause && toks[i - 3u].kind == PGT_COMMA)));

    /* Reject pg_* system tables/views in schema/relation position (e.g. FROM pg_authid
     * or comma-joined FROM t1, pg_roles). */
    if (is_schema_or_rel && strncmp(norm, "pg_", 3u) == 0) {
        return 1;
    }

    /* Reject dangerous server-side/admin/dynamic-SQL functions in function-call position. */
    if (is_call) {
        if (strncmp(norm, "pg_", 3u) == 0 || strncmp(norm, "lo_", 3u) == 0
                || strncmp(norm, "dblink", 6u) == 0
                || strncmp(norm, "txid_", 5u) == 0
                || strcmp(norm, "current_setting") == 0
                || strcmp(norm, "set_config") == 0
                || strcmp(norm, "ts_stat") == 0
                || strcmp(norm, "xmlparse") == 0
                || strstr(norm, "_to_xml") != NULL) {
            return 1;
        }
    }
    return 0;
}

static int pg_check_forbidden_sys_tokens(const PgTok *toks, size_t ntoks,
                                         char *err, size_t err_size)
{
    size_t i;
    int from_depth[32];
    int depth = 0;
    memset(from_depth, 0, sizeof(from_depth));
    for (i = 0u; i < ntoks; i++) {
        int cur_in_from = (depth >= 0 && depth < 32) ? from_depth[depth] : 0;
        if (toks[i].kind == PGT_LPAREN) {
            depth++;
            if (depth > 0 && depth < 32) {
                from_depth[depth] = 0;
            }
        } else if (toks[i].kind == PGT_RPAREN) {
            if (depth > 0) {
                if (depth < 32) from_depth[depth] = 0;
                depth--;
            }
        } else if (depth >= 0 && depth < 32) {
            if (pg_tok_ieq(&toks[i], "FROM") || pg_tok_ieq(&toks[i], "USING")) {
                from_depth[depth] = 1;
                cur_in_from = 1;
            } else if (pg_tok_ieq(&toks[i], "WHERE") || pg_tok_ieq(&toks[i], "GROUP")
                    || pg_tok_ieq(&toks[i], "ORDER") || pg_tok_ieq(&toks[i], "HAVING")
                    || pg_tok_ieq(&toks[i], "LIMIT") || pg_tok_ieq(&toks[i], "OFFSET")
                    || pg_tok_ieq(&toks[i], "FETCH") || pg_tok_ieq(&toks[i], "UNION")
                    || pg_tok_ieq(&toks[i], "INTERSECT") || pg_tok_ieq(&toks[i], "EXCEPT")
                    || pg_tok_ieq(&toks[i], "RETURNING") || pg_tok_ieq(&toks[i], "SET")
                    || pg_tok_ieq(&toks[i], "VALUES") || pg_tok_ieq(&toks[i], "SELECT")) {
                from_depth[depth] = 0;
                cur_in_from = 0;
            }
        }
        if (pg_is_forbidden_sys_tok_at(toks, ntoks, i, cur_in_from)) {
            seterr(err, err_size,
                   "pg sql: forbidden PostgreSQL system catalog or admin function '%.*s'",
                   (int)(toks[i].len < 48u ? toks[i].len : 48u), toks[i].start);
            return -1;
        }
    }
    return 0;
}

static int pg_emit_typed_expr_for_field(PgSqlEmit *e, const IbmiStoreField *f,
                                        const PgTok *toks,
                                        size_t rstart, size_t rend,
                                        const PgFromTable *tables, size_t ntables,
                                        size_t *param_count, int dml_mode)
{
    if (rstart >= rend) {
        return -1;
    }
    if (f == NULL || (rend == rstart + 1u && pg_tok_ieq(&toks[rstart], "DEFAULT"))) {
        return pg_emit_tok_range(e, toks, rstart, rend, tables, ntables,
                                 param_count, dml_mode);
    }
    if (f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED) {
        unsigned digits = f->digits;
        unsigned decimals = f->decimals;
        char suf[64];
        if (digits == 0u) {
            if (f->type == IBMI_FIELD_PACKED) {
                digits = f->length > 0u ? (f->length * 2u - 1u) : 1u;
            } else {
                digits = f->length > 0u ? f->length : 1u;
            }
        }
        if (digits < 1u) {
            digits = 1u;
        }
        if (decimals > digits) {
            decimals = digits;
        }
        snprintf(suf, sizeof(suf), " AS NUMERIC), %u) AS NUMERIC(%u, %u))",
                 decimals, digits, decimals);
        if (pg_emit_cstr(e, "CAST(TRUNC(CAST(", 1, 0, 0) != 0
                || pg_emit_tok_range(e, toks, rstart, rend, tables, ntables,
                                     param_count, dml_mode) != 0
                || pg_emit_cstr(e, suf, 0, 1, 1) != 0) {
            return -1;
        }
        return 0;
    }
    if (f->type == IBMI_FIELD_CHAR) {
        if (pg_emit_cstr(e, "RTRIM(CAST(", 1, 0, 0) != 0
                || pg_emit_tok_range(e, toks, rstart, rend, tables, ntables,
                                     param_count, dml_mode) != 0
                || pg_emit_cstr(e, " AS TEXT))", 0, 1, 1) != 0) {
            return -1;
        }
        return 0;
    }
    return pg_emit_tok_range(e, toks, rstart, rend, tables, ntables,
                             param_count, dml_mode);
}

static int pg_emit_typed_select_list(PgSqlEmit *e, const PgTok *toks,
                                     size_t sel_end,
                                     const PgFromTable *tables, size_t ntables,
                                     const IbmiStoreField *const *cast_fields,
                                     size_t cast_count,
                                     size_t *param_count)
{
    size_t list_start = 1u;
    size_t *starts = NULL;
    size_t *ends = NULL;
    size_t nitems = 0u;
    size_t k;
    int d = 0;
    int ret = 1;

    if (cast_fields == NULL || cast_count == 0u || sel_end <= 1u) {
        return 1;
    }
    if (list_start < sel_end && (pg_tok_ieq(&toks[list_start], "DISTINCT")
                                 || pg_tok_ieq(&toks[list_start], "ALL"))) {
        list_start++;
    }
    if (list_start >= sel_end) {
        return 1;
    }
    starts = (size_t *)malloc(IBMI_STORE_MAX_FIELDS * sizeof(*starts));
    ends = (size_t *)malloc(IBMI_STORE_MAX_FIELDS * sizeof(*ends));
    if (starts == NULL || ends == NULL) {
        free(starts);
        free(ends);
        return -1;
    }
    k = list_start;
    starts[0] = k;
    while (k < sel_end) {
        if (toks[k].kind == PGT_LPAREN) {
            d++;
        } else if (toks[k].kind == PGT_RPAREN) {
            if (d == 0) {
                goto out;
            }
            d--;
        } else if (d == 0 && toks[k].kind == PGT_STAR) {
            goto out;
        } else if (d == 0 && toks[k].kind == PGT_COMMA) {
            if (k <= starts[nitems] || nitems + 1u >= IBMI_STORE_MAX_FIELDS) {
                goto out;
            }
            ends[nitems++] = k;
            starts[nitems] = k + 1u;
        }
        k++;
    }
    if (d != 0 || sel_end <= starts[nitems]) {
        goto out;
    }
    ends[nitems++] = sel_end;
    if (nitems != cast_count) {
        goto out;
    }

    if (pg_emit_tok_range(e, toks, 0u, list_start, tables, ntables,
                          param_count, 0) != 0) {
        ret = -1;
        goto out;
    }
    for (k = 0u; k < nitems; k++) {
        size_t expr_end = ends[k];
        if (k > 0u && pg_emit_cstr(e, ",", 0, 1, 0) != 0) {
            ret = -1;
            goto out;
        }
        /* Strip trailing AS <alias> if present so alias doesn't land inside CAST(...). */
        if (expr_end >= starts[k] + 2u && pg_tok_ieq(&toks[expr_end - 2u], "AS")) {
            expr_end -= 2u;
        }
        if (pg_emit_typed_expr_for_field(e, cast_fields[k], toks,
                                         starts[k], expr_end,
                                         tables, ntables, param_count, 0) != 0) {
            ret = -1;
            goto out;
        }
    }
    ret = 0;
out:
    free(starts);
    free(ends);
    return ret;
}

static int pg_translate_select_sql_base(const char *db2_sql,
                                        const char *default_schema,
                                        const char *qtemp_schema,
                                        const IbmiStoreLayout *dml_layout,
                                        const IbmiStoreField *const *select_cast_fields,
                                        size_t select_cast_count,
                                        char *pg_sql_out, size_t pg_sql_cap,
                                        size_t *param_count_io,
                                        int subq_depth,
                                        char *err, size_t err_size)
{
    char norm_def_schema[IBMI_PG_MAX_IDENT];
    char norm_qtemp[IBMI_PG_MAX_IDENT];
    PgTok *toks = NULL;
    size_t ntoks = 0, i;
    int depth = 0;
    size_t from_idx = SIZE_MAX, from_end = SIZE_MAX;
    PgFromTable tables[16];
    size_t ntables = 0;
    PgSqlEmit emit;
    size_t param_count = (param_count_io != NULL) ? *param_count_io : 0u;
    int rc = -1;

    if (pg_sql_out != NULL && pg_sql_cap > 0u) {
        pg_sql_out[0] = '\0';
    }
    memset(tables, 0, sizeof(tables));
    norm_qtemp[0] = '\0';
    if (db2_sql == NULL || pg_sql_out == NULL || pg_sql_cap == 0u) {
        seterr(err, err_size, "pg sql: invalid arguments");
        return -1;
    }
    if (qtemp_schema != NULL && qtemp_schema[0] != '\0') {
        if (pg_norm_ident(qtemp_schema, norm_qtemp, sizeof(norm_qtemp)) != 0
                || pg_is_forbidden_schema_or_table(norm_qtemp)) {
            seterr(err, err_size, "pg sql: invalid QTEMP schema '%s'",
                   qtemp_schema);
            return -1;
        }
    }
    if (default_schema == NULL || default_schema[0] == '\0') {
        snprintf(norm_def_schema, sizeof(norm_def_schema), "public");
    } else if (pg_norm_ident(default_schema, norm_def_schema,
                             sizeof(norm_def_schema)) != 0) {
        seterr(err, err_size, "pg sql: invalid default schema '%s'",
               default_schema);
        return -1;
    }
    if (norm_qtemp[0] != '\0' && strcmp(norm_def_schema, "qtemp") == 0) {
        snprintf(norm_def_schema, sizeof(norm_def_schema), "%s", norm_qtemp);
    }
    if (pg_is_forbidden_schema_or_table(norm_def_schema)) {
        seterr(err, err_size,
               "pg sql: forbidden PostgreSQL system schema '%s'",
               norm_def_schema);
        return -1;
    }

    if (pg_tokenize_sql(db2_sql, &toks, &ntoks, err, err_size) != 0) {
        return -1;
    }
    if (ntoks == 0u) {
        free(toks);
        return 1;
    }

    /* Fail closed on multi-statement ';' or unbalanced parens. */
    for (i = 0; i < ntoks; i++) {
        if (toks[i].kind == PGT_SEMI) {
            if (i + 1u < ntoks) {
                seterr(err, err_size,
                       "pg sql: multi-statement SQL is rejected");
                goto done;
            }
            ntoks--;
            break;
        }
        if (toks[i].kind == PGT_LPAREN) {
            depth++;
        } else if (toks[i].kind == PGT_RPAREN) {
            if (depth == 0) {
                seterr(err, err_size, "pg sql: unbalanced parentheses");
                goto done;
            }
            depth--;
        }
    }
    if (depth != 0) {
        seterr(err, err_size, "pg sql: unbalanced parentheses");
        goto done;
    }
    if (pg_check_forbidden_sys_tokens(toks, ntoks, err, err_size) != 0) {
        goto done;
    }
    if (ntoks == 0u || !pg_tok_ieq(&toks[0], "SELECT")) {
        rc = 1;
        goto done;
    }

    /* Locate depth-0 FROM clause and reject unsupported set ops / INTO. */
    depth = 0;
    for (i = 1u; i < ntoks; i++) {
        if (toks[i].kind == PGT_LPAREN) {
            depth++;
            continue;
        }
        if (toks[i].kind == PGT_RPAREN) {
            depth--;
            continue;
        }
        if (depth != 0) {
            continue;
        }
        if (pg_tok_ieq(&toks[i], "UNION")
                || pg_tok_ieq(&toks[i], "INTERSECT")
                || pg_tok_ieq(&toks[i], "EXCEPT")) {
            rc = 1;
            goto done;
        }
        if (from_idx == SIZE_MAX && pg_tok_ieq(&toks[i], "INTO")) {
            rc = 1;
            goto done;
        }
        if (from_idx == SIZE_MAX && pg_tok_ieq(&toks[i], "FROM")) {
            from_idx = i;
            continue;
        }
        if (from_idx != SIZE_MAX && from_end == SIZE_MAX
                && pg_is_from_clause_stop_at(toks, ntoks, i)) {
            from_end = i;
        }
    }
    if (from_idx != SIZE_MAX && from_end == SIZE_MAX) {
        from_end = ntoks;
    }

    /* Rewrite DB2 SELECT <cols> FROM FINAL TABLE ( INSERT INTO ... ) ->
     * PostgreSQL INSERT INTO ... RETURNING <cols>. */
    if (from_idx != SIZE_MAX && from_idx + 4u < ntoks
            && pg_tok_ieq(&toks[from_idx + 1u], "FINAL")
            && pg_tok_ieq(&toks[from_idx + 2u], "TABLE")
            && toks[from_idx + 3u].kind == PGT_LPAREN) {
        size_t j = from_idx + 4u;
        int sd = 1;
        while (j < ntoks && sd > 0) {
            if (toks[j].kind == PGT_LPAREN) sd++;
            else if (toks[j].kind == PGT_RPAREN) sd--;
            if (sd > 0) j++;
        }
        if (sd == 0 && j > from_idx + 4u) {
            const char *ins_start = toks[from_idx + 4u].start;
            const char *ins_end = toks[j].start;
            size_t ins_len = (size_t)(ins_end - ins_start);
            char *ins_src = (char *)malloc(ins_len + 1u);
            char *ins_pg = (char *)malloc(pg_sql_cap);
            size_t ins_p = 0u;
            if (ins_src != NULL && ins_pg != NULL) {
                memcpy(ins_src, ins_start, ins_len);
                ins_src[ins_len] = '\0';
                {
                    int drc = ibmi_pg_translate_dml_sql_ex(ins_src, default_schema,
                                                           norm_qtemp[0] ? norm_qtemp : NULL,
                                                           dml_layout,
                                                           ins_pg, pg_sql_cap,
                                                           &ins_p, err, err_size);
                    if (drc < 0) {
                        free(ins_src);
                        free(ins_pg);
                        rc = -1;
                        goto done;
                    }
                    if (drc == 0) {
                        size_t ret_p = param_count + ins_p;
                        memset(&emit, 0, sizeof(emit));
                        emit.buf = pg_sql_out;
                        emit.cap = pg_sql_cap;
                        emit.def_schema = norm_def_schema;
                        emit.qtemp_schema = norm_qtemp[0] ? norm_qtemp : NULL;
                        emit.subq_depth = subq_depth;
                        if (pg_emit_cstr(&emit, ins_pg, 0, 1, 1) == 0
                                && pg_emit_cstr(&emit, "RETURNING", 1, 1, 1) == 0
                                && pg_emit_tok_range(&emit, toks, 1u, from_idx,
                                                     NULL, 0u, &ret_p, 0) == 0) {
                            if (param_count_io != NULL) *param_count_io = ret_p;
                            free(ins_src);
                            free(ins_pg);
                            rc = 0;
                            goto done;
                        }
                        free(ins_src);
                        free(ins_pg);
                        seterr(err, err_size, "pg sql: FINAL TABLE output buffer too small or rejected");
                        rc = -1;
                        goto done;
                    }
                }
            }
            free(ins_src);
            free(ins_pg);
            rc = 1;
            goto done;
        }
    }

    /* Parse FROM / JOIN tables inside [from_idx + 1 .. from_end - 1]. */
    if (from_idx != SIZE_MAX) {
        int next_is_left = 0;
        int next_is_join = 0;
        i = from_idx + 1u;
        if (i >= from_end) {
            seterr(err, err_size, "pg sql: missing table after FROM");
            goto done;
        }
        while (i < from_end) {
            PgFromTable tbl;
            int explicit_schema = 0;

            if (ntables >= sizeof(tables) / sizeof(tables[0])) {
                rc = 1;
                goto done;
            }
            memset(&tbl, 0, sizeof(tbl));
            tbl.is_left_join_rhs = next_is_left;

            if (toks[i].kind == PGT_LPAREN) {
                /* Subquery in FROM -> fallback. */
                rc = 1;
                goto done;
            }
            if (toks[i].kind != PGT_IDENT && toks[i].kind != PGT_QIDENT) {
                seterr(err, err_size, "pg sql: invalid table identifier");
                goto done;
            }
            tbl.tok_start = i;
            if (i + 2u < from_end
                    && (toks[i + 1u].kind == PGT_DOT
                        || toks[i + 1u].kind == PGT_SLASH)) {
                if (pg_tok_norm_ident(&toks[i], tbl.norm_schema,
                                      sizeof(tbl.norm_schema)) != 0
                        || pg_tok_norm_ident(&toks[i + 2u], tbl.norm_table,
                                             sizeof(tbl.norm_table)) != 0) {
                    seterr(err, err_size,
                           "pg sql: invalid qualified table identifier");
                    goto done;
                }
                explicit_schema = 1;
                tbl.tok_end = i + 3u;
                i += 3u;
            } else {
                if (pg_tok_norm_ident(&toks[i], tbl.norm_table,
                                      sizeof(tbl.norm_table)) != 0) {
                    seterr(err, err_size, "pg sql: invalid table identifier");
                    goto done;
                }
                snprintf(tbl.norm_schema, sizeof(tbl.norm_schema), "%s",
                         norm_def_schema);
                tbl.tok_end = i + 1u;
                i += 1u;
            }
            if (norm_qtemp[0] != '\0' && strcmp(tbl.norm_schema, "qtemp") == 0) {
                snprintf(tbl.norm_schema, sizeof(tbl.norm_schema), "%s",
                         norm_qtemp);
            }
            if (pg_is_forbidden_schema_or_table(tbl.norm_schema)
                    || pg_is_forbidden_schema_or_table(tbl.norm_table)) {
                seterr(err, err_size,
                       "pg sql: forbidden PostgreSQL system schema or table '%s.%s'",
                       tbl.norm_schema, tbl.norm_table);
                goto done;
            }

            if ((strcmp(tbl.norm_table, "sysdummy1") == 0
                    && (!explicit_schema
                        || strcmp(tbl.norm_schema, "sysibm") == 0))
                    || (strcmp(tbl.norm_table, "qsqptabl") == 0
                        && strcmp(tbl.norm_schema, "qsys2") == 0)) {
                tbl.is_sysdummy = 1;
            }

            /* Optional table alias: [AS] <alias> */
            if (i < from_end && pg_tok_ieq(&toks[i], "AS")) {
                if (i + 1u >= from_end
                        || pg_tok_norm_ident(&toks[i + 1u], tbl.norm_alias,
                                             sizeof(tbl.norm_alias)) != 0) {
                    seterr(err, err_size, "pg sql: invalid table alias");
                    goto done;
                }
                tbl.has_alias = 1;
                i += 2u;
            } else if (i < from_end
                    && (toks[i].kind == PGT_IDENT || toks[i].kind == PGT_QIDENT)
                    && !pg_is_alias_forbidden(&toks[i])) {
                if (pg_tok_norm_ident(&toks[i], tbl.norm_alias,
                                      sizeof(tbl.norm_alias)) != 0) {
                    seterr(err, err_size, "pg sql: invalid table alias");
                    goto done;
                }
                tbl.has_alias = 1;
                i += 1u;
            }

            /* Optional ON / USING predicate for JOIN */
            if (next_is_join && i < from_end) {
                if (pg_tok_ieq(&toks[i], "ON")) {
                    int jd = 0;
                    i++;
                    tbl.on_start = i;
                    while (i < from_end) {
                        if (toks[i].kind == PGT_LPAREN) {
                            jd++;
                        } else if (toks[i].kind == PGT_RPAREN) {
                            jd--;
                        } else if (jd == 0 && (toks[i].kind == PGT_COMMA
                                               || pg_is_join_start(&toks[i]))) {
                            break;
                        }
                        i++;
                    }
                    tbl.on_end = i;
                    if (tbl.on_end == tbl.on_start) {
                        seterr(err, err_size, "pg sql: empty JOIN ON clause");
                        goto done;
                    }
                } else if (pg_tok_ieq(&toks[i], "USING")) {
                    int jd = 0;
                    i++;
                    if (i >= from_end || toks[i].kind != PGT_LPAREN) {
                        seterr(err, err_size, "pg sql: expected ( after USING");
                        goto done;
                    }
                    while (i < from_end) {
                        if (toks[i].kind == PGT_LPAREN) jd++;
                        else if (toks[i].kind == PGT_RPAREN) {
                            jd--;
                            i++;
                            if (jd == 0) break;
                            continue;
                        }
                        i++;
                    }
                }
            }

            tables[ntables++] = tbl;
            if (i >= from_end) {
                break;
            }
            if (toks[i].kind == PGT_COMMA) {
                next_is_left = 0;
                next_is_join = 0;
                i++;
                if (i >= from_end) {
                    seterr(err, err_size, "pg sql: trailing comma in FROM");
                    goto done;
                }
                continue;
            }
            if (pg_is_join_start(&toks[i])) {
                int is_left = 0;
                int is_right_or_full = 0;
                if (pg_tok_ieq(&toks[i], "LEFT")) {
                    is_left = 1;
                    i++;
                    if (i < from_end && pg_tok_ieq(&toks[i], "OUTER")) i++;
                } else if (pg_tok_ieq(&toks[i], "RIGHT")
                        || pg_tok_ieq(&toks[i], "FULL")) {
                    is_right_or_full = 1;
                    i++;
                    if (i < from_end && pg_tok_ieq(&toks[i], "OUTER")) i++;
                } else if (pg_tok_ieq(&toks[i], "INNER")
                        || pg_tok_ieq(&toks[i], "CROSS")
                        || pg_tok_ieq(&toks[i], "NATURAL")) {
                    i++;
                }
                if (i >= from_end || !pg_tok_ieq(&toks[i], "JOIN")) {
                    seterr(err, err_size, "pg sql: expected JOIN keyword");
                    goto done;
                }
                if (is_right_or_full) {
                    rc = 1;
                    goto done;
                }
                i++;
                next_is_left = is_left;
                next_is_join = 1;
                if (i >= from_end) {
                    seterr(err, err_size, "pg sql: missing table after JOIN");
                    goto done;
                }
                continue;
            }
            seterr(err, err_size, "pg sql: unexpected token in FROM clause");
            goto done;
        }
    }

    /* Emit rewritten PostgreSQL SELECT statement (physical DELETE -> zero deleted=0 bloat). */
    memset(&emit, 0, sizeof(emit));
    emit.buf = pg_sql_out;
    emit.cap = pg_sql_cap;
    emit.def_schema = norm_def_schema;
    emit.qtemp_schema = norm_qtemp[0] ? norm_qtemp : NULL;
    emit.subq_depth = subq_depth;

    if (from_idx == SIZE_MAX) {
        int tsel_rc = pg_emit_typed_select_list(&emit, toks, ntoks,
                                                tables, ntables,
                                                select_cast_fields, select_cast_count,
                                                &param_count);
        if (tsel_rc < 0
                || (tsel_rc > 0
                    && pg_emit_tok_range(&emit, toks, 0u, ntoks, tables, ntables,
                                         &param_count, 0) != 0)) {
            seterr(err, err_size, "pg sql: output buffer too small");
            goto done;
        }
    } else {
        /* 1. SELECT list (before FROM) */
        int tsel_rc = pg_emit_typed_select_list(&emit, toks, from_idx,
                                                tables, ntables,
                                                select_cast_fields, select_cast_count,
                                                &param_count);
        if (tsel_rc < 0
                || (tsel_rc > 0
                    && pg_emit_tok_range(&emit, toks, 0u, from_idx, tables, ntables,
                                         &param_count, 0) != 0)) {
            seterr(err, err_size, "pg sql: output buffer too small");
            goto done;
        }

        /* 2. FROM clause (omit bare FROM SYSIBM.SYSDUMMY1 so PG executes it!) */
        if (ntables == 1u && tables[0].is_sysdummy && !tables[0].has_alias) {
            /* Omit FROM SYSIBM.SYSDUMMY1 cleanly. */
        } else {
            size_t cur = from_idx;
            size_t ti;
            for (ti = 0; ti < ntables; ti++) {
                char qtbl[IBMI_PG_MAX_IDENT * 2 + 8];
                if (pg_emit_tok_range(&emit, toks, cur, tables[ti].tok_start,
                                      tables, ntables, &param_count, 0) != 0) {
                    seterr(err, err_size, "pg sql: output buffer too small");
                    goto done;
                }
                if (tables[ti].is_sysdummy) {
                    if (pg_emit_cstr(&emit, "(VALUES (1))", 1, 1, 1) != 0) {
                        seterr(err, err_size, "pg sql: output buffer too small");
                        goto done;
                    }
                } else {
                    snprintf(qtbl, sizeof(qtbl), "\"%s\".\"%s\"",
                             tables[ti].norm_schema, tables[ti].norm_table);
                    if (pg_emit_cstr(&emit, qtbl, 1, 1, 1) != 0) {
                        seterr(err, err_size, "pg sql: output buffer too small");
                        goto done;
                    }
                }
                cur = tables[ti].tok_end;
            }
            if (pg_emit_tok_range(&emit, toks, cur, from_end, tables, ntables,
                                  &param_count, 0) != 0) {
                seterr(err, err_size, "pg sql: output buffer too small");
                goto done;
            }
        }

        /* 3. WHERE + remaining clauses */
        if (from_end < ntoks) {
            if (pg_emit_tok_range(&emit, toks, from_end, ntoks, tables, ntables,
                                  &param_count, 0) != 0) {
                seterr(err, err_size, "pg sql: output buffer too small");
                goto done;
            }
        }
    }

    if (param_count_io != NULL) {
        *param_count_io = param_count;
    }
    rc = 0;

done:
    free(toks);
    return rc;
}

int ibmi_pg_translate_select_sql_dml(const char *db2_sql,
                                     const char *default_schema,
                                     const char *qtemp_schema,
                                     const IbmiStoreLayout *dml_layout,
                                     char *pg_sql_out, size_t pg_sql_cap,
                                     size_t *param_count_out,
                                     char *err, size_t err_size)
{
    size_t p = 0u;
    int rc = pg_translate_select_sql_base(db2_sql, default_schema, qtemp_schema,
                                          dml_layout, NULL, 0u,
                                          pg_sql_out, pg_sql_cap,
                                          &p, 0, err, err_size);
    if (param_count_out != NULL) {
        *param_count_out = (rc == 0) ? p : 0u;
    }
    return rc;
}

int ibmi_pg_translate_select_sql_ex(const char *db2_sql,
                                    const char *default_schema,
                                    const char *qtemp_schema,
                                    char *pg_sql_out, size_t pg_sql_cap,
                                    size_t *param_count_out,
                                    char *err, size_t err_size)
{
    return ibmi_pg_translate_select_sql_dml(db2_sql, default_schema, qtemp_schema,
                                            NULL, pg_sql_out, pg_sql_cap,
                                            param_count_out, err, err_size);
}

int ibmi_pg_translate_select_sql(const char *db2_sql,
                                 const char *default_schema,
                                 char *pg_sql_out, size_t pg_sql_cap,
                                 size_t *param_count_out,
                                 char *err, size_t err_size)
{
    return ibmi_pg_translate_select_sql_ex(db2_sql, default_schema, NULL,
                                           pg_sql_out, pg_sql_cap,
                                           param_count_out, err, err_size);
}

/* =========================================================================
 * Pure DB2-for-i -> PostgreSQL Parameterized DML Pushdown Translator
 * ========================================================================= */

static const IbmiStoreField *pg_find_layout_field(const IbmiStoreLayout *layout,
                                                  const char *norm_col)
{
    size_t i;
    if (layout == NULL || norm_col == NULL || norm_col[0] == '\0') {
        return NULL;
    }
    for (i = 0u; i < layout->field_count; i++) {
        char fname[IBMI_PG_MAX_IDENT];
        if (pg_norm_ident(layout->fields[i].name, fname, sizeof(fname)) == 0
                && strcmp(fname, norm_col) == 0) {
            return &layout->fields[i];
        }
        if (layout->fields[i].source_name[0] != '\0'
                && pg_norm_ident(layout->fields[i].source_name, fname, sizeof(fname)) == 0
                && strcmp(fname, norm_col) == 0) {
            return &layout->fields[i];
        }
    }
    return NULL;
}

static int pg_emit_dml_rhs_for_field(PgSqlEmit *e, const IbmiStoreField *f,
                                     const PgTok *toks,
                                     size_t rstart, size_t rend,
                                     size_t *param_count)
{
    return pg_emit_typed_expr_for_field(e, f, toks, rstart, rend,
                                        NULL, 0u, param_count, 1);
}

int ibmi_pg_translate_dml_sql_ex(const char *db2_sql,
                                 const char *default_schema,
                                 const char *qtemp_schema,
                                 const IbmiStoreLayout *target_layout,
                                 char *pg_sql_out, size_t pg_sql_cap,
                                 size_t *param_count_out,
                                 char *err, size_t err_size)
{
    char norm_def_schema[IBMI_PG_MAX_IDENT];
    char norm_qtemp[IBMI_PG_MAX_IDENT];
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char norm_alias[IBMI_PG_MAX_IDENT];
    char qtbl[IBMI_PG_MAX_IDENT * 2 + 8];
    PgTok *toks = NULL;
    size_t ntoks = 0u, i;
    int depth = 0;
    int has_alias = 0;
    PgSqlEmit emit;
    size_t param_count = 0u;
    int rc = -1;

    if (pg_sql_out != NULL && pg_sql_cap > 0u) {
        pg_sql_out[0] = '\0';
    }
    if (param_count_out != NULL) {
        *param_count_out = 0u;
    }
    norm_qtemp[0] = '\0';
    if (db2_sql == NULL || pg_sql_out == NULL || pg_sql_cap == 0u) {
        seterr(err, err_size, "pg dml: invalid arguments");
        return -1;
    }
    if (qtemp_schema != NULL && qtemp_schema[0] != '\0') {
        if (pg_norm_ident(qtemp_schema, norm_qtemp, sizeof(norm_qtemp)) != 0
                || pg_is_forbidden_schema_or_table(norm_qtemp)) {
            seterr(err, err_size, "pg dml: invalid QTEMP schema '%s'",
                   qtemp_schema);
            return -1;
        }
    }
    if (default_schema == NULL || default_schema[0] == '\0') {
        snprintf(norm_def_schema, sizeof(norm_def_schema), "public");
    } else if (pg_norm_ident(default_schema, norm_def_schema,
                             sizeof(norm_def_schema)) != 0) {
        seterr(err, err_size, "pg dml: invalid default schema '%s'", default_schema);
        return -1;
    }
    if (norm_qtemp[0] != '\0' && strcmp(norm_def_schema, "qtemp") == 0) {
        snprintf(norm_def_schema, sizeof(norm_def_schema), "%s", norm_qtemp);
    }
    if (pg_is_forbidden_schema_or_table(norm_def_schema)) {
        seterr(err, err_size,
               "pg dml: forbidden PostgreSQL system schema '%s'",
               norm_def_schema);
        return -1;
    }
    if (pg_tokenize_sql(db2_sql, &toks, &ntoks, err, err_size) != 0) {
        return -1;
    }
    if (ntoks == 0u) {
        free(toks);
        return 1;
    }
    for (i = 0u; i < ntoks; i++) {
        if (toks[i].kind == PGT_SEMI) {
            if (i + 1u < ntoks) {
                seterr(err, err_size, "pg dml: multi-statement SQL is rejected");
                goto done;
            }
            ntoks--;
            break;
        }
        if (toks[i].kind == PGT_LPAREN) depth++;
        else if (toks[i].kind == PGT_RPAREN) {
            if (depth == 0) {
                seterr(err, err_size, "pg dml: unbalanced parentheses");
                goto done;
            }
            depth--;
        }
    }
    if (depth != 0) {
        seterr(err, err_size, "pg dml: unbalanced parentheses");
        goto done;
    }
    if (pg_check_forbidden_sys_tokens(toks, ntoks, err, err_size) != 0) {
        goto done;
    }
    if (ntoks < 3u) {
        rc = 1;
        goto done;
    }

    memset(&emit, 0, sizeof(emit));
    emit.buf = pg_sql_out;
    emit.cap = pg_sql_cap;
    emit.def_schema = norm_def_schema;
    emit.qtemp_schema = norm_qtemp[0] ? norm_qtemp : NULL;
    emit.subq_depth = 0;
    norm_alias[0] = '\0';

    if (pg_tok_ieq(&toks[0], "INSERT")) {
        size_t pos = 1u;
        size_t j;
        if (pos >= ntoks || !pg_tok_ieq(&toks[pos], "INTO")) {
            rc = 1;
            goto done;
        }
        pos++;
        if (pos >= ntoks) {
            seterr(err, err_size, "pg dml: missing table after INSERT INTO");
            goto done;
        }
        if (pos + 2u < ntoks
                && (toks[pos + 1u].kind == PGT_DOT || toks[pos + 1u].kind == PGT_SLASH)) {
            if (pg_tok_norm_ident(&toks[pos], norm_schema, sizeof(norm_schema)) != 0
                    || pg_tok_norm_ident(&toks[pos + 2u], norm_table, sizeof(norm_table)) != 0) {
                seterr(err, err_size, "pg dml: invalid qualified INSERT target");
                goto done;
            }
            pos += 3u;
        } else {
            if (pg_tok_norm_ident(&toks[pos], norm_table, sizeof(norm_table)) != 0) {
                seterr(err, err_size, "pg dml: invalid INSERT target");
                goto done;
            }
            snprintf(norm_schema, sizeof(norm_schema), "%s", norm_def_schema);
            pos += 1u;
        }
        if (norm_qtemp[0] != '\0' && strcmp(norm_schema, "qtemp") == 0) {
            snprintf(norm_schema, sizeof(norm_schema), "%s", norm_qtemp);
        }
        if (pg_is_forbidden_schema_or_table(norm_schema)
                || pg_is_forbidden_schema_or_table(norm_table)) {
            seterr(err, err_size,
                   "pg dml: forbidden PostgreSQL system target '%s.%s'",
                   norm_schema, norm_table);
            goto done;
        }
        /* Support server-side INSERT INTO [lib/]tbl [(cols)] SELECT ... pushdown! */
        {
            size_t sel_idx = SIZE_MAX;
            int sd = 0;
            for (j = pos; j < ntoks; j++) {
                if (toks[j].kind == PGT_LPAREN) sd++;
                else if (toks[j].kind == PGT_RPAREN) sd--;
                else if (sd == 0 && pg_tok_ieq(&toks[j], "SELECT")) {
                    sel_idx = j;
                    break;
                }
            }
            snprintf(qtbl, sizeof(qtbl), "\"%s\".\"%s\"", norm_schema, norm_table);
            if (sel_idx != SIZE_MAX) {
                const IbmiStoreField **ins_fields = NULL;
                PgProjCol *proj = NULL;
                size_t ins_col_count = 0u;
                size_t nproj = 0u;
                int have_ins_fields = 0;
                char *sel_pg = malloc(pg_sql_cap);
                size_t sel_params = 0u;
                int src;
                ins_fields = (const IbmiStoreField **)calloc(IBMI_STORE_MAX_FIELDS,
                                                             sizeof(*ins_fields));
                if (sel_pg == NULL || ins_fields == NULL) {
                    free(sel_pg);
                    free(ins_fields);
                    seterr(err, err_size, "pg dml: out of memory translating INSERT SELECT");
                    goto done;
                }
                if (target_layout != NULL) {
                    if (pos < sel_idx && toks[pos].kind == PGT_LPAREN) {
                        size_t k = pos + 1u;
                        int col_ok = 1;
                        while (k < sel_idx && toks[k].kind != PGT_RPAREN) {
                            char cname[IBMI_PG_MAX_IDENT];
                            if (ins_col_count >= IBMI_STORE_MAX_FIELDS
                                    || pg_tok_norm_ident(&toks[k], cname, sizeof(cname)) != 0) {
                                col_ok = 0;
                                break;
                            }
                            ins_fields[ins_col_count++] = pg_find_layout_field(target_layout, cname);
                            k++;
                            if (k < sel_idx && toks[k].kind == PGT_COMMA) {
                                k++;
                            } else if (k < sel_idx && toks[k].kind != PGT_RPAREN) {
                                col_ok = 0;
                                break;
                            }
                        }
                        if (col_ok && k < sel_idx && toks[k].kind == PGT_RPAREN
                                && ins_col_count > 0u) {
                            have_ins_fields = 1;
                        }
                    } else if (pos == sel_idx) {
                        size_t k;
                        proj = (PgProjCol *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*proj));
                        if (proj == NULL) {
                            free(sel_pg);
                            free(ins_fields);
                            seterr(err, err_size, "pg dml: out of memory translating INSERT SELECT");
                            goto done;
                        }
                        nproj = pg_collect_projected_cols_ex(
                            target_layout, proj, IBMI_STORE_MAX_FIELDS, 0);
                        for (k = 0u; k < nproj; k++) {
                            ins_fields[k] = &target_layout->fields[proj[k].field_index];
                        }
                        ins_col_count = nproj;
                        have_ins_fields = (nproj > 0u);
                    }
                }
                src = pg_translate_select_sql_base(toks[sel_idx].start, default_schema,
                                                   norm_qtemp[0] ? norm_qtemp : NULL,
                                                   NULL,
                                                   have_ins_fields ? ins_fields : NULL,
                                                   have_ins_fields ? ins_col_count : 0u,
                                                   sel_pg, pg_sql_cap, &sel_params,
                                                   0, err, err_size);
                if (src != 0) {
                    free(proj);
                    free(ins_fields);
                    free(sel_pg);
                    rc = src;
                    goto done;
                }
                if (pg_emit_cstr(&emit, "INSERT INTO", 1, 1, 1) != 0
                        || pg_emit_cstr(&emit, qtbl, 1, 1, 1) != 0) {
                    free(proj);
                    free(ins_fields);
                    free(sel_pg);
                    seterr(err, err_size, "pg dml: output buffer too small");
                    goto done;
                }
                if (sel_idx > pos) {
                    if (pg_emit_tok_range(&emit, toks, pos, sel_idx, NULL, 0u,
                                          &param_count, 0) != 0) {
                        free(proj);
                        free(ins_fields);
                        free(sel_pg);
                        seterr(err, err_size, "pg dml: output buffer too small");
                        goto done;
                    }
                } else if (proj != NULL && nproj > 0u) {
                    size_t k;
                    if (pg_emit_cstr(&emit, "(", 1, 0, 0) != 0) {
                        free(proj);
                        free(ins_fields);
                        free(sel_pg);
                        seterr(err, err_size, "pg dml: output buffer too small");
                        goto done;
                    }
                    for (k = 0u; k < nproj; k++) {
                        char qcol[IBMI_PG_MAX_IDENT + 4];
                        snprintf(qcol, sizeof(qcol), "\"%s\"", proj[k].col_name);
                        if ((k > 0u && pg_emit_cstr(&emit, ",", 0, 1, 0) != 0)
                                || pg_emit_cstr(&emit, qcol, 0, 0, 1) != 0) {
                            free(proj);
                            free(ins_fields);
                            free(sel_pg);
                            seterr(err, err_size, "pg dml: output buffer too small");
                            goto done;
                        }
                    }
                    if (pg_emit_cstr(&emit, ")", 0, 1, 1) != 0) {
                        free(proj);
                        free(ins_fields);
                        free(sel_pg);
                        seterr(err, err_size, "pg dml: output buffer too small");
                        goto done;
                    }
                }
                if (pg_emit_cstr(&emit, sel_pg, 1, 1, 1) != 0) {
                    free(proj);
                    free(ins_fields);
                    free(sel_pg);
                    seterr(err, err_size, "pg dml: output buffer too small");
                    goto done;
                }
                free(proj);
                free(ins_fields);
                free(sel_pg);
                param_count += sel_params;
            } else {
                int handled_typed = 0;
                if (target_layout != NULL && pos < ntoks) {
                    const IbmiStoreField **ins_fields = (const IbmiStoreField **)calloc(
                        IBMI_STORE_MAX_FIELDS, sizeof(*ins_fields));
                    PgProjCol *proj = NULL;
                    size_t ins_col_count = 0u;
                    size_t nproj = 0u;
                    size_t vals_idx = pos;
                    if (ins_fields == NULL) {
                        seterr(err, err_size, "pg dml: out of memory translating INSERT VALUES");
                        goto done;
                    }
                    if (toks[pos].kind == PGT_LPAREN) {
                        size_t k = pos + 1u;
                        int col_ok = 1;
                        while (k < ntoks && toks[k].kind != PGT_RPAREN) {
                            char cname[IBMI_PG_MAX_IDENT];
                            if (ins_col_count >= IBMI_STORE_MAX_FIELDS
                                    || pg_tok_norm_ident(&toks[k], cname, sizeof(cname)) != 0) {
                                col_ok = 0;
                                break;
                            }
                            ins_fields[ins_col_count++] = pg_find_layout_field(target_layout, cname);
                            k++;
                            if (k < ntoks && toks[k].kind == PGT_COMMA) {
                                k++;
                            } else if (k < ntoks && toks[k].kind != PGT_RPAREN) {
                                col_ok = 0;
                                break;
                            }
                        }
                        if (col_ok && k < ntoks && toks[k].kind == PGT_RPAREN) {
                            vals_idx = k + 1u;
                        } else {
                            vals_idx = ntoks;
                        }
                    } else {
                        size_t k;
                        proj = (PgProjCol *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*proj));
                        if (proj == NULL) {
                            free(ins_fields);
                            seterr(err, err_size, "pg dml: out of memory translating INSERT VALUES");
                            goto done;
                        }
                        nproj = pg_collect_projected_cols_ex(
                            target_layout, proj, IBMI_STORE_MAX_FIELDS, 0);
                        for (k = 0u; k < nproj; k++) {
                            ins_fields[k] = &target_layout->fields[proj[k].field_index];
                        }
                        ins_col_count = nproj;
                    }
                    if (vals_idx + 2u < ntoks
                            && pg_tok_ieq(&toks[vals_idx], "VALUES")
                            && toks[vals_idx + 1u].kind == PGT_LPAREN) {
                        size_t cur = vals_idx + 1u;
                        if (pg_emit_cstr(&emit, "INSERT INTO", 1, 1, 1) != 0
                                || pg_emit_cstr(&emit, qtbl, 1, 1, 1) != 0) {
                            free(proj);
                            free(ins_fields);
                            seterr(err, err_size, "pg dml: output buffer too small");
                            goto done;
                        }
                        if (vals_idx > pos) {
                            if (pg_emit_tok_range(&emit, toks, pos, vals_idx, NULL, 0u,
                                                  &param_count, 0) != 0) {
                                free(proj);
                                free(ins_fields);
                                seterr(err, err_size, "pg dml: output buffer too small");
                                goto done;
                            }
                        } else if (proj != NULL && nproj > 0u) {
                            size_t k;
                            if (pg_emit_cstr(&emit, "(", 1, 0, 0) != 0) {
                                free(proj);
                                free(ins_fields);
                                seterr(err, err_size, "pg dml: output buffer too small");
                                goto done;
                            }
                            for (k = 0u; k < nproj; k++) {
                                char qcol[IBMI_PG_MAX_IDENT + 4];
                                snprintf(qcol, sizeof(qcol), "\"%s\"", proj[k].col_name);
                                if ((k > 0u && pg_emit_cstr(&emit, ",", 0, 1, 0) != 0)
                                        || pg_emit_cstr(&emit, qcol, 0, 0, 1) != 0) {
                                    free(proj);
                                    free(ins_fields);
                                    seterr(err, err_size, "pg dml: output buffer too small");
                                    goto done;
                                }
                            }
                            if (pg_emit_cstr(&emit, ")", 0, 1, 1) != 0) {
                                free(proj);
                                free(ins_fields);
                                seterr(err, err_size, "pg dml: output buffer too small");
                                goto done;
                            }
                        }
                        if (pg_emit_cstr(&emit, "VALUES", 1, 1, 1) != 0) {
                            free(proj);
                            free(ins_fields);
                            seterr(err, err_size, "pg dml: output buffer too small");
                            goto done;
                        }
                        while (cur < ntoks && toks[cur].kind == PGT_LPAREN) {
                            size_t vi = 0u;
                            size_t epos = cur + 1u;
                            int td = 1;
                            size_t tup_end = epos;
                            while (tup_end < ntoks && td > 0) {
                                if (toks[tup_end].kind == PGT_LPAREN) td++;
                                else if (toks[tup_end].kind == PGT_RPAREN) td--;
                                if (td > 0) tup_end++;
                            }
                            if (td != 0) {
                                free(proj);
                                free(ins_fields);
                                seterr(err, err_size, "pg dml: unbalanced VALUES tuple");
                                goto done;
                            }
                            if (pg_emit_cstr(&emit, "(", 1, 0, 0) != 0) {
                                free(proj);
                                free(ins_fields);
                                seterr(err, err_size, "pg dml: output buffer too small");
                                goto done;
                            }
                            while (epos < tup_end) {
                                size_t eend = epos;
                                int ed = 0;
                                while (eend < tup_end) {
                                    if (toks[eend].kind == PGT_LPAREN) ed++;
                                    else if (toks[eend].kind == PGT_RPAREN) ed--;
                                    else if (ed == 0 && toks[eend].kind == PGT_COMMA) break;
                                    eend++;
                                }
                                if (vi > 0u && pg_emit_cstr(&emit, ",", 0, 1, 0) != 0) {
                                    free(proj);
                                    free(ins_fields);
                                    seterr(err, err_size, "pg dml: output buffer too small");
                                    goto done;
                                }
                                if (pg_emit_dml_rhs_for_field(
                                        &emit,
                                        (vi < ins_col_count) ? ins_fields[vi] : NULL,
                                        toks, epos, eend, &param_count) != 0) {
                                    free(proj);
                                    free(ins_fields);
                                    seterr(err, err_size, "pg dml: output buffer too small");
                                    goto done;
                                }
                                vi++;
                                epos = (eend < tup_end) ? (eend + 1u) : tup_end;
                            }
                            if (pg_emit_cstr(&emit, ")", 0, 1, 1) != 0) {
                                free(proj);
                                free(ins_fields);
                                seterr(err, err_size, "pg dml: output buffer too small");
                                goto done;
                            }
                            cur = tup_end + 1u;
                            if (cur < ntoks && toks[cur].kind == PGT_COMMA
                                    && cur + 1u < ntoks && toks[cur + 1u].kind == PGT_LPAREN) {
                                if (pg_emit_cstr(&emit, ",", 0, 1, 0) != 0) {
                                    free(proj);
                                    free(ins_fields);
                                    seterr(err, err_size, "pg dml: output buffer too small");
                                    goto done;
                                }
                                cur++;
                                continue;
                            }
                            break;
                        }
                        if (cur < ntoks
                                && pg_emit_tok_range(&emit, toks, cur, ntoks, NULL, 0u,
                                                     &param_count, 0) != 0) {
                            free(proj);
                            free(ins_fields);
                            seterr(err, err_size, "pg dml: output buffer too small");
                            goto done;
                        }
                        handled_typed = 1;
                    }
                    free(proj);
                    free(ins_fields);
                }
                if (!handled_typed) {
                    if (pg_emit_cstr(&emit, "INSERT INTO", 1, 1, 1) != 0
                            || pg_emit_cstr(&emit, qtbl, 1, 1, 1) != 0
                            || pg_emit_tok_range(&emit, toks, pos, ntoks, NULL, 0u,
                                                 &param_count, 0) != 0) {
                        seterr(err, err_size, "pg dml: output buffer too small");
                        goto done;
                    }
                }
            }
        }
    } else if (pg_tok_ieq(&toks[0], "UPDATE")) {
        size_t pos = 1u;
        size_t where_idx = SIZE_MAX;
        size_t j;
        int d = 0;
        if (pos + 2u < ntoks
                && (toks[pos + 1u].kind == PGT_DOT || toks[pos + 1u].kind == PGT_SLASH)) {
            if (pg_tok_norm_ident(&toks[pos], norm_schema, sizeof(norm_schema)) != 0
                    || pg_tok_norm_ident(&toks[pos + 2u], norm_table, sizeof(norm_table)) != 0) {
                seterr(err, err_size, "pg dml: invalid qualified UPDATE target");
                goto done;
            }
            pos += 3u;
        } else {
            if (pg_tok_norm_ident(&toks[pos], norm_table, sizeof(norm_table)) != 0) {
                seterr(err, err_size, "pg dml: invalid UPDATE target");
                goto done;
            }
            snprintf(norm_schema, sizeof(norm_schema), "%s", norm_def_schema);
            pos += 1u;
        }
        if (norm_qtemp[0] != '\0' && strcmp(norm_schema, "qtemp") == 0) {
            snprintf(norm_schema, sizeof(norm_schema), "%s", norm_qtemp);
        }
        if (pg_is_forbidden_schema_or_table(norm_schema)
                || pg_is_forbidden_schema_or_table(norm_table)) {
            seterr(err, err_size,
                   "pg dml: forbidden PostgreSQL system target '%s.%s'",
                   norm_schema, norm_table);
            goto done;
        }
        if (pos < ntoks && pg_tok_ieq(&toks[pos], "AS")) {
            if (pos + 1u >= ntoks
                    || pg_tok_norm_ident(&toks[pos + 1u], norm_alias, sizeof(norm_alias)) != 0) {
                seterr(err, err_size, "pg dml: invalid UPDATE alias");
                goto done;
            }
            has_alias = 1;
            pos += 2u;
        } else if (pos < ntoks && !pg_tok_ieq(&toks[pos], "SET")
                && (toks[pos].kind == PGT_IDENT || toks[pos].kind == PGT_QIDENT)) {
            if (pg_tok_norm_ident(&toks[pos], norm_alias, sizeof(norm_alias)) != 0) {
                seterr(err, err_size, "pg dml: invalid UPDATE alias");
                goto done;
            }
            has_alias = 1;
            pos += 1u;
        }
        if (pos >= ntoks || !pg_tok_ieq(&toks[pos], "SET")) {
            rc = 1;
            goto done;
        }
        for (j = pos + 1u; j < ntoks; j++) {
            if (toks[j].kind == PGT_LPAREN) d++;
            else if (toks[j].kind == PGT_RPAREN) d--;
            else if (d == 0 && pg_tok_ieq(&toks[j], "WHERE")) {
                where_idx = j;
                break;
            }
        }
        snprintf(qtbl, sizeof(qtbl), "\"%s\".\"%s\"", norm_schema, norm_table);
        if (pg_emit_cstr(&emit, "UPDATE", 1, 1, 1) != 0
                || pg_emit_cstr(&emit, qtbl, 1, 1, 1) != 0) {
            seterr(err, err_size, "pg dml: output buffer too small");
            goto done;
        }
        if (has_alias && pg_emit_cstr(&emit, norm_alias, 1, 1, 1) != 0) {
            seterr(err, err_size, "pg dml: output buffer too small");
            goto done;
        }
        if (where_idx != SIZE_MAX && where_idx + 1u >= ntoks) {
            seterr(err, err_size, "pg dml: empty WHERE clause in UPDATE");
            goto done;
        }
        if (target_layout != NULL) {
            size_t set_end = (where_idx != SIZE_MAX) ? where_idx : ntoks;
            size_t cur = pos + 1u;
            size_t ai = 0u;
            if (pg_emit_cstr(&emit, "SET", 1, 1, 1) != 0) {
                seterr(err, err_size, "pg dml: output buffer too small");
                goto done;
            }
            while (cur < set_end) {
                size_t aend = cur;
                int ad = 0;
                while (aend < set_end) {
                    if (toks[aend].kind == PGT_LPAREN) ad++;
                    else if (toks[aend].kind == PGT_RPAREN) ad--;
                    else if (ad == 0 && toks[aend].kind == PGT_COMMA) break;
                    aend++;
                }
                if (ai > 0u && pg_emit_cstr(&emit, ",", 0, 1, 0) != 0) {
                    seterr(err, err_size, "pg dml: output buffer too small");
                    goto done;
                }
                if (aend >= cur + 3u
                        && (toks[cur].kind == PGT_IDENT || toks[cur].kind == PGT_QIDENT)
                        && toks[cur + 1u].kind == PGT_OP && toks[cur + 1u].len == 1u
                        && toks[cur + 1u].start[0] == '=') {
                    char cname[IBMI_PG_MAX_IDENT];
                    const IbmiStoreField *fld = NULL;
                    if (pg_tok_norm_ident(&toks[cur], cname, sizeof(cname)) == 0) {
                        fld = pg_find_layout_field(target_layout, cname);
                    }
                    if (pg_emit_tok_range(&emit, toks, cur, cur + 1u, NULL, 0u,
                                          &param_count, 0) != 0
                            || pg_emit_cstr(&emit, "=", 1, 1, 0) != 0
                            || pg_emit_dml_rhs_for_field(&emit, fld, toks,
                                                         cur + 2u, aend,
                                                         &param_count) != 0) {
                        seterr(err, err_size, "pg dml: output buffer too small");
                        goto done;
                    }
                } else if (pg_emit_tok_range(&emit, toks, cur, aend, NULL, 0u,
                                             &param_count, 0) != 0) {
                    seterr(err, err_size, "pg dml: output buffer too small");
                    goto done;
                }
                ai++;
                cur = (aend < set_end) ? (aend + 1u) : set_end;
            }
            if (where_idx != SIZE_MAX
                    && pg_emit_tok_range(&emit, toks, where_idx, ntoks, NULL, 0u,
                                         &param_count, 0) != 0) {
                seterr(err, err_size, "pg dml: output buffer too small");
                goto done;
            }
        } else if (pg_emit_tok_range(&emit, toks, pos, ntoks, NULL, 0u,
                                     &param_count, 0) != 0) {
            seterr(err, err_size, "pg dml: output buffer too small");
            goto done;
        }
    } else if (pg_tok_ieq(&toks[0], "DELETE")) {
        size_t pos = 1u;
        size_t where_idx = SIZE_MAX;
        if (pos < ntoks && pg_tok_ieq(&toks[pos], "FROM")) {
            pos++;
        }
        if (pos >= ntoks) {
            seterr(err, err_size, "pg dml: missing table in DELETE");
            goto done;
        }
        if (pos + 2u < ntoks
                && (toks[pos + 1u].kind == PGT_DOT || toks[pos + 1u].kind == PGT_SLASH)) {
            if (pg_tok_norm_ident(&toks[pos], norm_schema, sizeof(norm_schema)) != 0
                    || pg_tok_norm_ident(&toks[pos + 2u], norm_table, sizeof(norm_table)) != 0) {
                seterr(err, err_size, "pg dml: invalid qualified DELETE target");
                goto done;
            }
            pos += 3u;
        } else {
            if (pg_tok_norm_ident(&toks[pos], norm_table, sizeof(norm_table)) != 0) {
                seterr(err, err_size, "pg dml: invalid DELETE target");
                goto done;
            }
            snprintf(norm_schema, sizeof(norm_schema), "%s", norm_def_schema);
            pos += 1u;
        }
        if (norm_qtemp[0] != '\0' && strcmp(norm_schema, "qtemp") == 0) {
            snprintf(norm_schema, sizeof(norm_schema), "%s", norm_qtemp);
        }
        if (pg_is_forbidden_schema_or_table(norm_schema)
                || pg_is_forbidden_schema_or_table(norm_table)) {
            seterr(err, err_size,
                   "pg dml: forbidden PostgreSQL system target '%s.%s'",
                   norm_schema, norm_table);
            goto done;
        }
        if (pos < ntoks && pg_tok_ieq(&toks[pos], "AS")) {
            if (pos + 1u >= ntoks
                    || pg_tok_norm_ident(&toks[pos + 1u], norm_alias, sizeof(norm_alias)) != 0) {
                seterr(err, err_size, "pg dml: invalid DELETE alias");
                goto done;
            }
            has_alias = 1;
            pos += 2u;
        } else if (pos < ntoks && !pg_tok_ieq(&toks[pos], "WHERE")
                && (toks[pos].kind == PGT_IDENT || toks[pos].kind == PGT_QIDENT)) {
            if (pg_tok_norm_ident(&toks[pos], norm_alias, sizeof(norm_alias)) != 0) {
                seterr(err, err_size, "pg dml: invalid DELETE alias");
                goto done;
            }
            has_alias = 1;
            pos += 1u;
        }
        if (pos < ntoks) {
            if (!pg_tok_ieq(&toks[pos], "WHERE")) {
                rc = 1;
                goto done;
            }
            where_idx = pos;
        }
        snprintf(qtbl, sizeof(qtbl), "\"%s\".\"%s\"", norm_schema, norm_table);
        /* Physical DELETE: BIGSERIAL rrn preserves every surviving row's RRN
         * without soft-delete tombstones leaking to external SQL/BI views. */
        if (pg_emit_cstr(&emit, "DELETE FROM", 1, 1, 1) != 0
                || pg_emit_cstr(&emit, qtbl, 1, 1, 1) != 0) {
            seterr(err, err_size, "pg dml: output buffer too small");
            goto done;
        }
        if (has_alias && pg_emit_cstr(&emit, norm_alias, 1, 1, 1) != 0) {
            seterr(err, err_size, "pg dml: output buffer too small");
            goto done;
        }
        if (where_idx != SIZE_MAX) {
            if (where_idx + 1u >= ntoks) {
                seterr(err, err_size, "pg dml: empty WHERE clause in DELETE");
                goto done;
            }
            if (pg_emit_cstr(&emit, "WHERE", 1, 1, 1) != 0
                    || pg_emit_tok_range(&emit, toks, where_idx + 1u, ntoks,
                                         NULL, 0u, &param_count, 0) != 0) {
                seterr(err, err_size, "pg dml: output buffer too small");
                goto done;
            }
        }
    } else {
        rc = 1;
        goto done;
    }

    if (param_count_out != NULL) {
        *param_count_out = param_count;
    }
    rc = 0;

done:
    free(toks);
    return rc;
}

int ibmi_pg_translate_dml_sql(const char *db2_sql,
                              const char *default_schema,
                              char *pg_sql_out, size_t pg_sql_cap,
                              size_t *param_count_out,
                              char *err, size_t err_size)
{
    return ibmi_pg_translate_dml_sql_ex(db2_sql, default_schema, NULL, NULL,
                                        pg_sql_out, pg_sql_cap,
                                        param_count_out, err, err_size);
}

/* =========================================================================
 * Lazy libpq Dynamic Loader (Zero Hard -lpq Dependency, Zero Globals)
 * ========================================================================= */

typedef struct pg_conn PGconn;
typedef struct pg_result PGresult;

enum {
    IBMI_PG_CONN_OK = 0,
    IBMI_PG_RES_COMMAND_OK = 1,
    IBMI_PG_RES_TUPLES_OK = 2,
    IBMI_PG_RES_COPY_IN = 4,
    IBMI_PG_DIAG_SQLSTATE = 'C',
    IBMI_PG_TRANS_IDLE = 0,
    IBMI_PG_TRANS_ACTIVE = 1,
    IBMI_PG_TRANS_INTRANS = 2,
    IBMI_PG_TRANS_INERROR = 3,
    IBMI_PG_TRANS_UNKNOWN = 4
};

typedef PGconn *(*FnPQconnectdb)(const char *conninfo);
typedef int (*FnPQstatus)(const PGconn *conn);
typedef int (*FnPQtransactionStatus)(const PGconn *conn);
typedef void (*FnPQreset)(PGconn *conn);
typedef char *(*FnPQerrorMessage)(const PGconn *conn);
typedef void (*FnPQfinish)(PGconn *conn);
typedef PGresult *(*FnPQexec)(PGconn *conn, const char *query);
typedef PGresult *(*FnPQexecParams)(PGconn *conn, const char *command,
                                    int nParams, const unsigned int *paramTypes,
                                    const char *const *paramValues,
                                    const int *paramLengths,
                                    const int *paramFormats, int resultFormat);
typedef int (*FnPQresultStatus)(const PGresult *res);
typedef char *(*FnPQresultErrorMessage)(const PGresult *res);
typedef char *(*FnPQresultErrorField)(const PGresult *res, int fieldcode);
typedef int (*FnPQntuples)(const PGresult *res);
typedef int (*FnPQnfields)(const PGresult *res);
typedef char *(*FnPQfname)(const PGresult *res, int column_number);
typedef char *(*FnPQgetvalue)(const PGresult *res, int tup_num, int field_num);
typedef int (*FnPQgetlength)(const PGresult *res, int tup_num, int field_num);
typedef int (*FnPQgetisnull)(const PGresult *res, int tup_num, int field_num);
typedef char *(*FnPQcmdTuples)(PGresult *res);
typedef void (*FnPQclear)(PGresult *res);
typedef int (*FnPQputCopyData)(PGconn *conn, const char *buffer, int nbytes);
typedef int (*FnPQputCopyEnd)(PGconn *conn, const char *errormsg);
typedef PGresult *(*FnPQgetResult)(PGconn *conn);
typedef int (*FnPQsocket)(const PGconn *conn);

#define IBMI_PG_META_CACHE_CAP 16u

typedef struct {
    int valid;
    char schema[IBMI_PG_MAX_IDENT];
    char table[IBMI_PG_MAX_IDENT];
    IbmiStoreLayout layout;
} PgMetaCacheEntry;

struct IbmiPgClient {
    void *dl;
    PGconn *conn;
    char *conninfo;
    unsigned stmt_timeout_ms;
    int in_tx;
    int cursor_tx_depth;
    uint64_t tx_epoch;
    uint64_t next_cursor_seq;
    PgMetaCacheEntry *meta_cache;
    size_t meta_cache_next;
    int is_mock;
    IbmiPgMockOps mock_ops;
    void *mock_ctx;
    FnPQconnectdb          p_connectdb;
    FnPQstatus             p_status;
    FnPQtransactionStatus  p_transactionStatus;
    FnPQreset              p_reset;
    FnPQerrorMessage       p_errorMessage;
    FnPQfinish             p_finish;
    FnPQexec               p_exec;
    FnPQexecParams         p_execParams;
    FnPQresultStatus       p_resultStatus;
    FnPQresultErrorMessage p_resultErrorMessage;
    FnPQresultErrorField   p_resultErrorField;
    FnPQntuples            p_ntuples;
    FnPQnfields            p_nfields;
    FnPQfname              p_fname;
    FnPQgetvalue           p_getvalue;
    FnPQgetlength          p_getlength;
    FnPQgetisnull          p_getisnull;
    FnPQcmdTuples          p_cmdTuples;
    FnPQclear              p_clear;
    FnPQputCopyData        p_putCopyData;
    FnPQputCopyEnd         p_putCopyEnd;
    FnPQgetResult          p_getResult;
    FnPQsocket             p_socket;
};

static int pg_meta_cache_get(const IbmiPgClient *c, const char *norm_schema,
                             const char *norm_table, IbmiStoreLayout *out)
{
    size_t i;
    if (c == NULL || c->meta_cache == NULL || out == NULL) {
        return 0;
    }
    for (i = 0u; i < IBMI_PG_META_CACHE_CAP; i++) {
        if (c->meta_cache[i].valid
                && strcmp(c->meta_cache[i].schema, norm_schema) == 0
                && strcmp(c->meta_cache[i].table, norm_table) == 0) {
            *out = c->meta_cache[i].layout;
            return 1;
        }
    }
    return 0;
}

static void pg_meta_cache_put(IbmiPgClient *c, const char *norm_schema,
                              const char *norm_table,
                              const IbmiStoreLayout *layout)
{
    size_t i, slot;
    if (c == NULL || layout == NULL) {
        return;
    }
    if (c->meta_cache == NULL) {
        c->meta_cache = calloc(IBMI_PG_META_CACHE_CAP, sizeof(*c->meta_cache));
        if (c->meta_cache == NULL) {
            return;
        }
    }
    for (i = 0u; i < IBMI_PG_META_CACHE_CAP; i++) {
        if (c->meta_cache[i].valid
                && strcmp(c->meta_cache[i].schema, norm_schema) == 0
                && strcmp(c->meta_cache[i].table, norm_table) == 0) {
            c->meta_cache[i].layout = *layout;
            return;
        }
    }
    slot = c->meta_cache_next % IBMI_PG_META_CACHE_CAP;
    c->meta_cache_next = (slot + 1u) % IBMI_PG_META_CACHE_CAP;
    c->meta_cache[slot].valid = 1;
    snprintf(c->meta_cache[slot].schema, sizeof(c->meta_cache[slot].schema),
             "%s", norm_schema);
    snprintf(c->meta_cache[slot].table, sizeof(c->meta_cache[slot].table),
             "%s", norm_table);
    c->meta_cache[slot].layout = *layout;
}

static void pg_meta_cache_evict(IbmiPgClient *c, const char *norm_schema,
                                const char *norm_table)
{
    size_t i;
    if (c == NULL || c->meta_cache == NULL) {
        return;
    }
    for (i = 0u; i < IBMI_PG_META_CACHE_CAP; i++) {
        if (c->meta_cache[i].valid
                && strcmp(c->meta_cache[i].schema, norm_schema) == 0
                && strcmp(c->meta_cache[i].table, norm_table) == 0) {
            c->meta_cache[i].valid = 0;
        }
    }
}

static void pg_meta_cache_clear(IbmiPgClient *c)
{
    size_t i;
    if (c == NULL || c->meta_cache == NULL) {
        return;
    }
    for (i = 0u; i < IBMI_PG_META_CACHE_CAP; i++) {
        c->meta_cache[i].valid = 0;
    }
}

static int pgc_ready(const IbmiPgClient *c)
{
    if (c == NULL) return 0;
    if (c->is_mock) return c->mock_ops.exec != NULL && c->mock_ops.exec_params != NULL;
    return c->conn != NULL;
}

static PGresult *pgc_exec(IbmiPgClient *c, const char *sql)
{
    if (c->is_mock) {
        return (PGresult *)c->mock_ops.exec(c->mock_ctx, sql);
    }
    return c->p_exec(c->conn, sql);
}

static PGresult *pgc_exec_params(IbmiPgClient *c, const char *sql,
                                 int nparams, const char *const *pvals)
{
    if (c->is_mock) {
        return (PGresult *)c->mock_ops.exec_params(c->mock_ctx, sql, nparams, pvals);
    }
    return c->p_execParams(c->conn, sql, nparams, NULL,
                           nparams > 0 ? pvals : NULL, NULL, NULL, 0);
}

static int pgc_result_status(const IbmiPgClient *c, const PGresult *res)
{
    if (c->is_mock) {
        return c->mock_ops.result_status(c->mock_ctx, res);
    }
    return c->p_resultStatus(res);
}

static const char *pgc_result_error_message(const IbmiPgClient *c, const PGresult *res)
{
    if (c->is_mock) {
        return c->mock_ops.result_error_message != NULL
            ? c->mock_ops.result_error_message(c->mock_ctx, res) : "";
    }
    return c->p_resultErrorMessage(res);
}

static const char *pgc_result_error_field(const IbmiPgClient *c, const PGresult *res, int code)
{
    if (c->is_mock) {
        return c->mock_ops.result_error_field != NULL
            ? c->mock_ops.result_error_field(c->mock_ctx, res, code) : NULL;
    }
    return c->p_resultErrorField(res, code);
}

static int pgc_ntuples(const IbmiPgClient *c, const PGresult *res)
{
    if (c->is_mock) {
        return c->mock_ops.ntuples(c->mock_ctx, res);
    }
    return c->p_ntuples(res);
}

static int pgc_nfields(const IbmiPgClient *c, const PGresult *res)
{
    if (c->is_mock) {
        return c->mock_ops.nfields != NULL ? c->mock_ops.nfields(c->mock_ctx, res) : 0;
    }
    return c->p_nfields(res);
}

static const char *pgc_fname(const IbmiPgClient *c, const PGresult *res, int col)
{
    if (c->is_mock) {
        return c->mock_ops.fname != NULL ? c->mock_ops.fname(c->mock_ctx, res, col) : "";
    }
    return c->p_fname != NULL ? c->p_fname(res, col) : "";
}

static const char *pgc_getvalue(const IbmiPgClient *c, const PGresult *res, int row, int col)
{
    if (c->is_mock) {
        return c->mock_ops.getvalue(c->mock_ctx, res, row, col);
    }
    return c->p_getvalue(res, row, col);
}

static int pgc_getisnull(const IbmiPgClient *c, const PGresult *res, int row, int col)
{
    if (c->is_mock) {
        return c->mock_ops.getisnull != NULL
            ? c->mock_ops.getisnull(c->mock_ctx, res, row, col)
            : (c->mock_ops.getvalue(c->mock_ctx, res, row, col) == NULL);
    }
    return c->p_getisnull(res, row, col);
}

static const char *pgc_cmd_tuples(const IbmiPgClient *c, PGresult *res)
{
    if (c->is_mock) {
        return c->mock_ops.cmd_tuples != NULL
            ? c->mock_ops.cmd_tuples(c->mock_ctx, res) : "0";
    }
    return c->p_cmdTuples != NULL ? c->p_cmdTuples(res) : "0";
}

static void pgc_clear(const IbmiPgClient *c, PGresult *res)
{
    if (res == NULL) return;
    if (c->is_mock) {
        if (c->mock_ops.clear != NULL) {
            c->mock_ops.clear(c->mock_ctx, res);
        }
        return;
    }
    c->p_clear(res);
}

static int pgc_has_copy(const IbmiPgClient *c)
{
    if (c == NULL) return 0;
    if (c->is_mock) {
        return c->mock_ops.put_copy_data != NULL
            && c->mock_ops.put_copy_end != NULL
            && c->mock_ops.get_result != NULL;
    }
    return c->p_putCopyData != NULL
        && c->p_putCopyEnd != NULL
        && c->p_getResult != NULL;
}

static int pgc_put_copy_data(IbmiPgClient *c, const char *buf, int nbytes)
{
    if (c->is_mock) {
        return c->mock_ops.put_copy_data(c->mock_ctx, buf, nbytes);
    }
    return c->p_putCopyData(c->conn, buf, nbytes);
}

static int pgc_put_copy_end(IbmiPgClient *c, const char *errmsg)
{
    if (c->is_mock) {
        return c->mock_ops.put_copy_end(c->mock_ctx, errmsg);
    }
    return c->p_putCopyEnd(c->conn, errmsg);
}

static PGresult *pgc_get_result(IbmiPgClient *c)
{
    if (c->is_mock) {
        return (PGresult *)c->mock_ops.get_result(c->mock_ctx);
    }
    return c->p_getResult(c->conn);
}

static void *pg_open_libpq(void)
{
    static const char *const candidates[] = { "libpq.so.5", "libpq.so" };
    size_t i;
    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        void *h = dlopen(candidates[i], RTLD_LAZY | RTLD_LOCAL);
        if (h != NULL) {
            return h;
        }
    }
    return NULL;
}

static int pg_load_sym(void *dl, const char *name, void *dst_fn)
{
    void *sym = dlsym(dl, name);
    if (sym == NULL) {
        return -1;
    }
    memcpy(dst_fn, &sym, sizeof(sym));
    return 0;
}

int ibmi_pg_available(void)
{
    void *h = pg_open_libpq();
    if (h != NULL) {
        (void)dlclose(h);
        return 1;
    }
    return 0;
}

static int pg_bind_symbols(IbmiPgClient *c, char *err, size_t err_size)
{
    struct {
        const char *name;
        void *dst;
    } syms[] = {
        { "PQconnectdb",          &c->p_connectdb          },
        { "PQstatus",             &c->p_status             },
        { "PQtransactionStatus",  &c->p_transactionStatus  },
        { "PQreset",              &c->p_reset              },
        { "PQerrorMessage",       &c->p_errorMessage       },
        { "PQfinish",             &c->p_finish             },
        { "PQexec",               &c->p_exec               },
        { "PQexecParams",         &c->p_execParams         },
        { "PQresultStatus",       &c->p_resultStatus       },
        { "PQresultErrorMessage", &c->p_resultErrorMessage },
        { "PQresultErrorField",   &c->p_resultErrorField   },
        { "PQntuples",            &c->p_ntuples            },
        { "PQnfields",            &c->p_nfields            },
        { "PQfname",              &c->p_fname              },
        { "PQgetvalue",           &c->p_getvalue           },
        { "PQgetlength",          &c->p_getlength          },
        { "PQgetisnull",          &c->p_getisnull          },
        { "PQcmdTuples",          &c->p_cmdTuples          },
        { "PQclear",              &c->p_clear              },
    };
    size_t i;
    for (i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
        if (pg_load_sym(c->dl, syms[i].name, syms[i].dst) != 0) {
            seterr(err, err_size, "pg: missing libpq symbol '%s'", syms[i].name);
            return -1;
        }
    }
    /* Optional COPY FROM STDIN bulk-import & socket symbols. */
    (void)pg_load_sym(c->dl, "PQputCopyData", &c->p_putCopyData);
    (void)pg_load_sym(c->dl, "PQputCopyEnd", &c->p_putCopyEnd);
    (void)pg_load_sym(c->dl, "PQgetResult", &c->p_getResult);
    (void)pg_load_sym(c->dl, "PQsocket", &c->p_socket);
    return 0;
}

static void pg_mark_socket_cloexec(const IbmiPgClient *c)
{
    int sock, fl;
    if (c == NULL || c->conn == NULL || c->p_socket == NULL) {
        return;
    }
    sock = c->p_socket(c->conn);
    if (sock < 0) {
        return;
    }
    fl = fcntl(sock, F_GETFD);
    if (fl >= 0) {
        (void)fcntl(sock, F_SETFD, fl | FD_CLOEXEC);
    }
}

static int pg_conninfo_has_key(const char *conninfo, int is_uri, const char *key)
{
    size_t klen = strlen(key);
    const char *p = conninfo;

    if (is_uri) {
        const char *q = strchr(conninfo, '?');
        if (q == NULL) {
            return 0;
        }
        p = q + 1;
        while (*p != '\0') {
            if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
                return 1;
            }
            p = strchr(p, '&');
            if (p == NULL) {
                break;
            }
            p++;
        }
        return 0;
    }

    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (strncmp(p, key, klen) == 0) {
            const char *eq = p + klen;
            while (*eq != '\0' && isspace((unsigned char)*eq)) {
                eq++;
            }
            if (*eq == '=') {
                return 1;
            }
        }
        /* Skip to next key=value token, respecting single-quoted values. */
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            if (*p == '\'') {
                p++;
                while (*p != '\0') {
                    if (*p == '\\' && p[1] != '\0') {
                        p += 2;
                    } else if (*p == '\'') {
                        p++;
                        break;
                    } else {
                        p++;
                    }
                }
            } else {
                p++;
            }
        }
    }
    return 0;
}

int ibmi_pg_apply_conninfo_defaults(const char *conninfo,
                                    unsigned default_connect_timeout_s,
                                    char *out, size_t out_cap)
{
    int is_uri;
    size_t clen;
    int n;

    if (conninfo == NULL || conninfo[0] == '\0' || out == NULL || out_cap == 0u) {
        return -1;
    }
    clen = strlen(conninfo);
    is_uri = (strncmp(conninfo, "postgres://", 11u) == 0
              || strncmp(conninfo, "postgresql://", 13u) == 0);

    if (default_connect_timeout_s == 0u
            || pg_conninfo_has_key(conninfo, is_uri, "connect_timeout")) {
        if (clen + 1u > out_cap) {
            return -1;
        }
        memcpy(out, conninfo, clen + 1u);
        return 0;
    }

    if (is_uri) {
        char sep = (strchr(conninfo, '?') != NULL) ? '&' : '?';
        n = snprintf(out, out_cap, "%s%cconnect_timeout=%u",
                     conninfo, sep, default_connect_timeout_s);
    } else {
        n = snprintf(out, out_cap, "%s connect_timeout=%u",
                     conninfo, default_connect_timeout_s);
    }
    if (n < 0 || (size_t)n >= out_cap) {
        return -1;
    }
    return 0;
}

static int pg_apply_session_timeouts(IbmiPgClient *c, char *err, size_t err_size)
{
    char sql[96];
    if (c == NULL || c->conn == NULL || c->stmt_timeout_ms == 0u) {
        return 0;
    }
    snprintf(sql, sizeof(sql), "SET statement_timeout = %u", c->stmt_timeout_ms);
    return ibmi_pg_exec_simple(c, sql, err, err_size);
}

int ibmi_pg_connect_ex(const char *conninfo,
                       unsigned connect_timeout_s,
                       unsigned stmt_timeout_ms,
                       IbmiPgClient **out,
                       char *err, size_t err_size)
{
    IbmiPgClient *c;
    char norm_buf[2048];
    size_t norm_len;

    if (out != NULL) {
        *out = NULL;
    }
    if (conninfo == NULL || conninfo[0] == '\0' || out == NULL) {
        seterr(err, err_size, "pg: empty conninfo or NULL output");
        return -1;
    }
    if (ibmi_pg_apply_conninfo_defaults(conninfo, connect_timeout_s,
                                        norm_buf, sizeof(norm_buf)) != 0) {
        seterr(err, err_size, "pg: conninfo too long or invalid");
        return -1;
    }
    c = calloc(1, sizeof(*c));
    if (c == NULL) {
        seterr(err, err_size, "pg: out of memory allocating client");
        return -1;
    }
    norm_len = strlen(norm_buf);
    c->conninfo = (char *)malloc(norm_len + 1u);
    if (c->conninfo == NULL) {
        free(c);
        seterr(err, err_size, "pg: out of memory copying conninfo");
        return -1;
    }
    memcpy(c->conninfo, norm_buf, norm_len + 1u);
    c->stmt_timeout_ms = stmt_timeout_ms;

    c->dl = pg_open_libpq();
    if (c->dl == NULL) {
        free(c->conninfo);
        free(c);
        seterr(err, err_size,
               "pg: libpq.so.5 / libpq.so not available on this host");
        return -1;
    }
    if (pg_bind_symbols(c, err, err_size) != 0) {
        (void)dlclose(c->dl);
        free(c->conninfo);
        free(c);
        return -1;
    }
    c->conn = c->p_connectdb(c->conninfo);
    if (c->conn == NULL || c->p_status(c->conn) != IBMI_PG_CONN_OK) {
        const char *msg = c->conn != NULL ? c->p_errorMessage(c->conn)
                                          : "PQconnectdb returned NULL";
        seterr(err, err_size, "pg: connect failed: %s",
               msg != NULL ? msg : "unknown error");
        if (c->conn != NULL) {
            c->p_finish(c->conn);
        }
        (void)dlclose(c->dl);
        free(c->conninfo);
        free(c);
        return -1;
    }
    pg_mark_socket_cloexec(c);
    if (pg_apply_session_timeouts(c, err, err_size) != 0) {
        c->p_finish(c->conn);
        (void)dlclose(c->dl);
        free(c->conninfo);
        free(c);
        return -1;
    }
    *out = c;
    return 0;
}

int ibmi_pg_connect(const char *conninfo, IbmiPgClient **out,
                    char *err, size_t err_size)
{
    return ibmi_pg_connect_ex(conninfo, 5u, 0u, out, err, err_size);
}

int ibmi_pg_client_create_mock(const IbmiPgMockOps *ops, void *user_ctx,
                               IbmiPgClient **out,
                               char *err, size_t err_size)
{
    IbmiPgClient *c;
    if (out != NULL) {
        *out = NULL;
    }
    if (ops == NULL || ops->exec == NULL || ops->exec_params == NULL
            || ops->result_status == NULL || ops->ntuples == NULL
            || ops->getvalue == NULL || out == NULL) {
        seterr(err, err_size, "pg mock: incomplete mock ops or NULL output");
        return -1;
    }
    c = calloc(1u, sizeof(*c));
    if (c == NULL) {
        seterr(err, err_size, "pg mock: out of memory");
        return -1;
    }
    c->is_mock = 1;
    c->mock_ops = *ops;
    c->mock_ctx = user_ctx;
    *out = c;
    return 0;
}

int ibmi_pg_is_connected(const IbmiPgClient *client)
{
    if (client == NULL) {
        return 0;
    }
    if (client->is_mock) {
        return pgc_ready(client);
    }
    if (client->conn == NULL || client->p_status == NULL) {
        return 0;
    }
    return client->p_status(client->conn) == IBMI_PG_CONN_OK ? 1 : 0;
}

int ibmi_pg_in_transaction(const IbmiPgClient *client)
{
    int ts;
    if (client == NULL) {
        return 0;
    }
    if (!client->is_mock && client->conn != NULL && client->p_transactionStatus != NULL) {
        ts = client->p_transactionStatus(client->conn);
        if (ts == IBMI_PG_TRANS_INTRANS || ts == IBMI_PG_TRANS_INERROR) {
            return 1;
        }
        if (ts == IBMI_PG_TRANS_IDLE) {
            return 0;
        }
    }
    return (client->in_tx || client->cursor_tx_depth > 0) ? 1 : 0;
}

int ibmi_pg_reconnect(IbmiPgClient *client, char *err, size_t err_size)
{
    if (client == NULL || client->p_status == NULL) {
        seterr(err, err_size, "pg: NULL client for reconnect");
        return -1;
    }
    client->in_tx = 0;
    client->cursor_tx_depth = 0;
    client->tx_epoch++;
    pg_meta_cache_clear(client);
    if (client->conn != NULL && client->p_reset != NULL) {
        client->p_reset(client->conn);
    } else if (client->conninfo != NULL && client->p_connectdb != NULL) {
        if (client->conn != NULL && client->p_finish != NULL) {
            client->p_finish(client->conn);
        }
        client->conn = client->p_connectdb(client->conninfo);
    } else {
        seterr(err, err_size, "pg: cannot reconnect without conninfo");
        return -1;
    }
    if (client->conn == NULL || client->p_status(client->conn) != IBMI_PG_CONN_OK) {
        const char *msg = client->conn != NULL ? client->p_errorMessage(client->conn)
                                               : "PQreset/PQconnectdb failed";
        seterr(err, err_size, "pg: reconnect failed: %s",
               msg != NULL ? msg : "unknown error");
        return -1;
    }
    pg_mark_socket_cloexec(client);
    if (pg_apply_session_timeouts(client, err, err_size) != 0) {
        return -1;
    }
    return 0;
}

void ibmi_pg_disconnect(IbmiPgClient *client)
{
    if (client == NULL) {
        return;
    }
    if (client->conn != NULL && client->p_finish != NULL) {
        client->p_finish(client->conn);
        client->conn = NULL;
    }
    if (client->dl != NULL) {
        (void)dlclose(client->dl);
        client->dl = NULL;
    }
    free(client->conninfo);
    client->conninfo = NULL;
    free(client->meta_cache);
    client->meta_cache = NULL;
    free(client);
}

static IbmiStoreStatus pg_classify_error(IbmiPgClient *c, const PGresult *res)
{
    const char *state;
    if (c == NULL || res == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    state = pgc_result_error_field(c, res, IBMI_PG_DIAG_SQLSTATE);
    if (state != NULL) {
        if (strcmp(state, "23505") == 0) {
            return IBMI_STORE_DUPLICATE_KEY;
        }
        if (strcmp(state, "55P03") == 0) {
            return IBMI_STORE_LOCKED;
        }
    }
    return IBMI_STORE_IO_ERROR;
}

static int pg_sql_starts_kw(const char *sql, const char *kw)
{
    const char *p = sql;
    size_t klen = strlen(kw);
    size_t i;

    if (p == NULL) {
        return 0;
    }
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    for (i = 0; i < klen; i++) {
        if (p[i] == '\0'
                || toupper((unsigned char)p[i]) != toupper((unsigned char)kw[i])) {
            return 0;
        }
    }
    return p[klen] == '\0' || isspace((unsigned char)p[klen]) || p[klen] == ';';
}

int ibmi_pg_exec_simple(IbmiPgClient *client, const char *sql,
                        char *err, size_t err_size)
{
    PGresult *res;
    int st;
    if (!pgc_ready(client) || sql == NULL || sql[0] == '\0') {
        seterr(err, err_size, "pg: client not connected or empty SQL");
        return -1;
    }
    res = pgc_exec(client, sql);
    if (res == NULL) {
        seterr(err, err_size, "pg: PQexec returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: SQL failed: %s", msg ? msg : "unknown error");
        pgc_clear(client, res);
        return -1;
    }
    pgc_clear(client, res);
    if (pg_sql_starts_kw(sql, "DROP")) {
        pg_meta_cache_clear(client);
    }
    if (pg_sql_starts_kw(sql, "BEGIN")) {
        client->in_tx = 1;
        client->tx_epoch++;
    } else if (pg_sql_starts_kw(sql, "COMMIT")
               || pg_sql_starts_kw(sql, "ROLLBACK")) {
        /* Avoid clearing in_tx on ROLLBACK TO SAVEPOINT. */
        const char *p = sql;
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (toupper((unsigned char)p[0]) == 'R') {
            p += 8; /* strlen("ROLLBACK") */
            while (*p != '\0' && isspace((unsigned char)*p)) {
                p++;
            }
            if (!(toupper((unsigned char)p[0]) == 'T'
                    && toupper((unsigned char)p[1]) == 'O'
                    && (p[2] == '\0' || isspace((unsigned char)p[2])))) {
                client->in_tx = 0;
                client->cursor_tx_depth = 0;
                client->tx_epoch++;
            }
        } else {
            client->in_tx = 0;
            client->cursor_tx_depth = 0;
            client->tx_epoch++;
        }
    }
    return 0;
}

static int pg_exec_simple(IbmiPgClient *c, const char *sql,
                          char *err, size_t err_size)
{
    return ibmi_pg_exec_simple(c, sql, err, err_size);
}

static int pg_ping_once(IbmiPgClient *client, char *err, size_t err_size)
{
    PGresult *res;
    int st;

    if (client == NULL || client->conn == NULL) {
        seterr(err, err_size, "pg: client not connected");
        return -1;
    }
    if (client->p_status(client->conn) != IBMI_PG_CONN_OK) {
        const char *msg = client->p_errorMessage(client->conn);
        seterr(err, err_size, "pg: connection unhealthy: %s",
               msg != NULL ? msg : "status not OK");
        return -1;
    }
    res = client->p_exec(client->conn, "SELECT 1");
    if (res == NULL) {
        seterr(err, err_size, "pg: SELECT 1 returned NULL");
        return -1;
    }
    st = client->p_resultStatus(res);
    if (st != IBMI_PG_RES_TUPLES_OK || client->p_ntuples(res) != 1) {
        const char *msg = client->p_resultErrorMessage(res);
        seterr(err, err_size, "pg: SELECT 1 failed: %s",
               msg != NULL ? msg : "unexpected result");
        client->p_clear(res);
        return -1;
    }
    client->p_clear(res);
    return 0;
}

int ibmi_pg_ensure_connected(IbmiPgClient *client, int *reconnected_out,
                             char *err, size_t err_size)
{
    if (reconnected_out != NULL) {
        *reconnected_out = 0;
    }
    if (client == NULL) {
        seterr(err, err_size, "pg: NULL client");
        return -1;
    }
    if (pg_ping_once(client, err, err_size) == 0) {
        return 0;
    }
    /* Never silently reset mid-transaction; doing so would discard uncommitted
     * work and violate ACID expectations. */
    if (ibmi_pg_in_transaction(client)) {
        return -1;
    }
    if (ibmi_pg_reconnect(client, err, err_size) != 0) {
        return -1;
    }
    if (pg_ping_once(client, err, err_size) != 0) {
        return -1;
    }
    if (reconnected_out != NULL) {
        *reconnected_out = 1;
    }
    return 0;
}

int ibmi_pg_ping(IbmiPgClient *client, char *err, size_t err_size)
{
    return ibmi_pg_ensure_connected(client, NULL, err, err_size);
}

void ibmi_pg_query_result_free(IbmiPgQueryResult *res)
{
    size_t i, j;
    if (res == NULL) {
        return;
    }
    if (res->col_names != NULL) {
        for (i = 0; i < res->col_count; i++) {
            free(res->col_names[i]);
        }
        free(res->col_names);
    }
    if (res->rows != NULL) {
        for (i = 0; i < res->row_count; i++) {
            if (res->rows[i] != NULL) {
                for (j = 0; j < res->col_count; j++) {
                    free(res->rows[i][j]);
                }
                free(res->rows[i]);
            }
        }
        free(res->rows);
    }
    memset(res, 0, sizeof(*res));
}

static int pg_client_sp_begin(IbmiPgClient *client, const char *sp_name)
{
    char sql[96];
    PGresult *sp;
    int ok = 0;
    if (client == NULL || !(client->in_tx || client->cursor_tx_depth > 0)) {
        return 0;
    }
    snprintf(sql, sizeof(sql), "SAVEPOINT %s", sp_name);
    sp = pgc_exec(client, sql);
    if (sp != NULL) {
        int st = pgc_result_status(client, sp);
        ok = (st == IBMI_PG_RES_COMMAND_OK || st == IBMI_PG_RES_TUPLES_OK);
        pgc_clear(client, sp);
    }
    return ok;
}

static void pg_client_sp_abort(IbmiPgClient *client, const char *sp_name, int active)
{
    char sql[128];
    PGresult *rb;
    if (!active || client == NULL) return;
    snprintf(sql, sizeof(sql), "ROLLBACK TO SAVEPOINT %s", sp_name);
    rb = pgc_exec(client, sql);
    pgc_clear(client, rb);
    snprintf(sql, sizeof(sql), "RELEASE SAVEPOINT %s", sp_name);
    rb = pgc_exec(client, sql);
    pgc_clear(client, rb);
}

static void pg_client_sp_release(IbmiPgClient *client, const char *sp_name, int active)
{
    char sql[128];
    PGresult *rel;
    if (!active || client == NULL) return;
    snprintf(sql, sizeof(sql), "RELEASE SAVEPOINT %s", sp_name);
    rel = pgc_exec(client, sql);
    pgc_clear(client, rel);
}

int ibmi_pg_query(IbmiPgClient *client, const char *sql,
                  const char *const *params, size_t n_params,
                  IbmiPgQueryResult *out,
                  char *err, size_t err_size)
{
    PGresult *res;
    int st;
    int nrows, ncols;
    int r, c;
    int sp_active = 0;

    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!pgc_ready(client) || sql == NULL || sql[0] == '\0') {
        seterr(err, err_size, "pg: invalid arguments to ibmi_pg_query");
        return -1;
    }
    if ((n_params > 0u && params == NULL) || n_params > (size_t)INT_MAX) {
        seterr(err, err_size, "pg: invalid parameter array for ibmi_pg_query");
        return -1;
    }
    sp_active = pg_client_sp_begin(client, "ibmi_qry_sp");
    res = pgc_exec_params(client, sql, (int)n_params,
                          n_params > 0u ? params : NULL);
    if (res == NULL) {
        pg_client_sp_abort(client, "ibmi_qry_sp", sp_active);
        seterr(err, err_size, "pg: PQexecParams returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_TUPLES_OK && st != IBMI_PG_RES_COMMAND_OK) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: query failed: %s",
               msg != NULL ? msg : "unknown error");
        pgc_clear(client, res);
        pg_client_sp_abort(client, "ibmi_qry_sp", sp_active);
        return -1;
    }
    pg_client_sp_release(client, "ibmi_qry_sp", sp_active);
    if (out == NULL || st != IBMI_PG_RES_TUPLES_OK) {
        pgc_clear(client, res);
        return 0;
    }

    ncols = pgc_nfields(client, res);
    nrows = pgc_ntuples(client, res);
    if (ncols < 0) ncols = 0;
    if (nrows < 0) nrows = 0;
    out->col_count = (size_t)ncols;
    out->row_count = (size_t)nrows;

    if (ncols > 0) {
        out->col_names = calloc((size_t)ncols, sizeof(char *));
        if (out->col_names == NULL) {
            goto oom;
        }
        for (c = 0; c < ncols; c++) {
            const char *fn = pgc_fname(client, res, c);
            size_t flen = fn != NULL ? strlen(fn) : 0u;
            out->col_names[c] = malloc(flen + 1u);
            if (out->col_names[c] == NULL) {
                goto oom;
            }
            if (flen > 0u) {
                memcpy(out->col_names[c], fn, flen);
            }
            out->col_names[c][flen] = '\0';
        }
    }

    if (nrows > 0) {
        out->rows = calloc((size_t)nrows, sizeof(char **));
        if (out->rows == NULL) {
            goto oom;
        }
        for (r = 0; r < nrows; r++) {
            if (ncols == 0) {
                continue;
            }
            out->rows[r] = calloc((size_t)ncols, sizeof(char *));
            if (out->rows[r] == NULL) {
                goto oom;
            }
            for (c = 0; c < ncols; c++) {
                const char *val;
                size_t vlen;
                if (pgc_getisnull(client, res, r, c)) {
                    out->rows[r][c] = NULL;
                    continue;
                }
                val = pgc_getvalue(client, res, r, c);
                vlen = val != NULL ? strlen(val) : 0u;
                out->rows[r][c] = malloc(vlen + 1u);
                if (out->rows[r][c] == NULL) {
                    goto oom;
                }
                if (val != NULL && vlen > 0u) {
                    memcpy(out->rows[r][c], val, vlen);
                }
                out->rows[r][c][vlen] = '\0';
            }
        }
    }

    pgc_clear(client, res);
    return 0;

oom:
    pgc_clear(client, res);
    ibmi_pg_query_result_free(out);
    seterr(err, err_size, "pg: out of memory materializing query result");
    return -1;
}

int ibmi_pg_exec_dml(IbmiPgClient *client, const char *pg_sql,
                     const char *const *params, size_t n_params,
                     int64_t *rows_affected_out,
                     char *sqlstate_out, size_t sqlstate_cap,
                     char *err, size_t err_size)
{
    PGresult *res;
    int st;
    int use_savepoint = 0;
    const char *ct;

    if (rows_affected_out != NULL) *rows_affected_out = 0;
    if (sqlstate_out != NULL && sqlstate_cap > 0u) sqlstate_out[0] = '\0';

    if (!pgc_ready(client) || pg_sql == NULL || pg_sql[0] == '\0') {
        seterr(err, err_size, "pg dml: invalid arguments");
        return -1;
    }
    if ((n_params > 0u && params == NULL) || n_params > (size_t)INT_MAX) {
        seterr(err, err_size, "pg dml: invalid parameter array");
        return -1;
    }

    /* Inside an active transaction (STRCMTCTL or open non-HOLD cursor), guard
     * DML with a savepoint so handled errors (e.g., 23505 / SQLCODE -803)
     * never poison the PostgreSQL transaction with 25P02. Outside transactions,
     * zero extra round-trips. */
    if (client->in_tx || client->cursor_tx_depth > 0) {
        PGresult *sp_res = pgc_exec(client, "SAVEPOINT ibmi_dml_sp");
        if (sp_res != NULL) {
            int sp_st = pgc_result_status(client, sp_res);
            pgc_clear(client, sp_res);
            if (sp_st == IBMI_PG_RES_COMMAND_OK || sp_st == IBMI_PG_RES_TUPLES_OK) {
                use_savepoint = 1;
            }
        }
    }

    res = pgc_exec_params(client, pg_sql, (int)n_params,
                          n_params > 0u ? params : NULL);
    if (res == NULL) {
        if (use_savepoint) {
            PGresult *rb = pgc_exec(client, "ROLLBACK TO SAVEPOINT ibmi_dml_sp");
            pgc_clear(client, rb);
            rb = pgc_exec(client, "RELEASE SAVEPOINT ibmi_dml_sp");
            pgc_clear(client, rb);
        }
        seterr(err, err_size, "pg dml: PQexecParams returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
        const char *state = pgc_result_error_field(client, res, IBMI_PG_DIAG_SQLSTATE);
        const char *msg = pgc_result_error_message(client, res);
        if (sqlstate_out != NULL && sqlstate_cap > 0u && state != NULL) {
            snprintf(sqlstate_out, sqlstate_cap, "%s", state);
        }
        seterr(err, err_size, "pg dml failed: %s", msg != NULL ? msg : "unknown error");
        pgc_clear(client, res);
        if (use_savepoint) {
            PGresult *rb = pgc_exec(client, "ROLLBACK TO SAVEPOINT ibmi_dml_sp");
            pgc_clear(client, rb);
            rb = pgc_exec(client, "RELEASE SAVEPOINT ibmi_dml_sp");
            pgc_clear(client, rb);
        }
        return -1;
    }
    ct = pgc_cmd_tuples(client, res);
    if (rows_affected_out != NULL) {
        *rows_affected_out = (ct != NULL && ct[0] != '\0') ? strtoll(ct, NULL, 10) : 0;
    }
    if (sqlstate_out != NULL && sqlstate_cap > 0u) {
        snprintf(sqlstate_out, sqlstate_cap, "00000");
    }
    pgc_clear(client, res);
    if (use_savepoint) {
        PGresult *rel = pgc_exec(client, "RELEASE SAVEPOINT ibmi_dml_sp");
        pgc_clear(client, rel);
    }
    return 0;
}

/* =========================================================================
 * Step 9/10: Server-Side Streamed PostgreSQL Cursor (DECLARE + FETCH FORWARD)
 * ========================================================================= */

struct IbmiPgCursor {
    IbmiPgClient *client;
    char pg_cur_name[64];
    size_t batch_size;
    int with_hold;
    int owns_tx;
    int eof;
    PGresult *batch_res;
    int batch_rows;
    int batch_cols;
    int batch_pos;
    const char **row_ptrs;
    size_t row_ptrs_cap;
};

int ibmi_pg_cursor_open_ex(IbmiPgClient *client, const char *cursor_name,
                           const char *pg_sql,
                           const char *const *params, size_t n_params,
                           size_t fetch_batch_size, int with_hold,
                           IbmiPgCursor **out,
                           char *err, size_t err_size)
{
    IbmiPgCursor *cur;
    char norm_cur[IBMI_PG_MAX_IDENT];
    char *decl_sql;
    size_t decl_cap;
    PGresult *res;
    int st;
    int started_tx = 0;

    if (out != NULL) *out = NULL;
    if (!pgc_ready(client) || pg_sql == NULL || pg_sql[0] == '\0' || out == NULL) {
        seterr(err, err_size, "pg cursor: invalid arguments");
        return -1;
    }
    if ((n_params > 0u && params == NULL) || n_params > (size_t)INT_MAX) {
        seterr(err, err_size, "pg cursor: invalid parameters");
        return -1;
    }
    cur = calloc(1u, sizeof(*cur));
    if (cur == NULL) {
        seterr(err, err_size, "pg cursor: out of memory");
        return -1;
    }
    cur->client = client;
    cur->batch_size = (fetch_batch_size > 0u) ? fetch_batch_size : 256u;
    /* Outside STRCMTCTL (COMMIT(*NONE), !client->in_tx), default cursors to
     * WITH HOLD so we never open an implicit BEGIN that traps autocommit DML
     * (losing writes on early RETURN and paying 3-RTT savepoints per DML).
     * Inside an active STRCMTCTL transaction, honor explicit with_hold cleanly. */
    cur->with_hold = (with_hold || (!client->in_tx && client->cursor_tx_depth == 0)) ? 1 : 0;
    if (cursor_name != NULL && cursor_name[0] != '\0'
            && pg_norm_ident(cursor_name, norm_cur, sizeof(norm_cur)) == 0) {
        snprintf(cur->pg_cur_name, sizeof(cur->pg_cur_name),
                 "ibmi_c_%.24s_%" PRIu64, norm_cur, ++client->next_cursor_seq);
    } else {
        snprintf(cur->pg_cur_name, sizeof(cur->pg_cur_name),
                 "ibmi_c_%" PRIu64, ++client->next_cursor_seq);
    }

    /* Non-HOLD cursors require an active transaction block (zero server
     * materialization). WITH HOLD cursors survive COMMIT and work both inside
     * an explicit STRCMTCTL transaction and directly outside a transaction. */
    if (!cur->with_hold) {
        if (!client->in_tx && client->cursor_tx_depth == 0) {
            PGresult *bres = pgc_exec(client, "BEGIN");
            if (bres == NULL) {
                free(cur);
                seterr(err, err_size, "pg cursor: BEGIN returned NULL");
                return -1;
            }
            st = pgc_result_status(client, bres);
            if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
                const char *msg = pgc_result_error_message(client, bres);
                seterr(err, err_size, "pg cursor: BEGIN failed: %s", msg ? msg : "error");
                pgc_clear(client, bres);
                free(cur);
                return -1;
            }
            pgc_clear(client, bres);
            started_tx = 1;
        }
        client->cursor_tx_depth++;
        cur->owns_tx = 1;
    }

    decl_cap = strlen(pg_sql) + 144u;
    decl_sql = malloc(decl_cap);
    if (decl_sql == NULL) {
        if (started_tx) {
            PGresult *r = pgc_exec(client, "ROLLBACK");
            pgc_clear(client, r);
        }
        if (cur->owns_tx && client->cursor_tx_depth > 0) {
            client->cursor_tx_depth--;
        }
        free(cur);
        seterr(err, err_size, "pg cursor: out of memory building DECLARE");
        return -1;
    }
    snprintf(decl_sql, decl_cap,
             "DECLARE \"%s\" NO SCROLL CURSOR %sFOR %s",
             cur->pg_cur_name,
             cur->with_hold ? "WITH HOLD " : "",
             pg_sql);
    {
        int decl_sp = (!started_tx) ? pg_client_sp_begin(client, "ibmi_cur_sp") : 0;
        res = pgc_exec_params(client, decl_sql, (int)n_params,
                              n_params > 0u ? params : NULL);
        free(decl_sql);
        if (res == NULL) {
            pg_client_sp_abort(client, "ibmi_cur_sp", decl_sp);
            if (started_tx) {
                PGresult *r = pgc_exec(client, "ROLLBACK");
                pgc_clear(client, r);
            }
            if (cur->owns_tx && client->cursor_tx_depth > 0) {
                client->cursor_tx_depth--;
            }
            free(cur);
            seterr(err, err_size, "pg cursor: DECLARE returned NULL");
            return -1;
        }
        st = pgc_result_status(client, res);
        if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
            const char *msg = pgc_result_error_message(client, res);
            seterr(err, err_size, "pg cursor: DECLARE failed: %s", msg ? msg : "error");
            pgc_clear(client, res);
            pg_client_sp_abort(client, "ibmi_cur_sp", decl_sp);
            if (started_tx) {
                PGresult *r = pgc_exec(client, "ROLLBACK");
                pgc_clear(client, r);
            }
            if (cur->owns_tx && client->cursor_tx_depth > 0) {
                client->cursor_tx_depth--;
            }
            free(cur);
            return -1;
        }
        pgc_clear(client, res);
        pg_client_sp_release(client, "ibmi_cur_sp", decl_sp);
    }
    *out = cur;
    return 0;
}

int ibmi_pg_cursor_open(IbmiPgClient *client, const char *cursor_name,
                        const char *pg_sql,
                        const char *const *params, size_t n_params,
                        size_t fetch_batch_size,
                        IbmiPgCursor **out,
                        char *err, size_t err_size)
{
    return ibmi_pg_cursor_open_ex(client, cursor_name, pg_sql, params, n_params,
                                  fetch_batch_size, 0, out, err, err_size);
}

int ibmi_pg_cursor_fetch(IbmiPgCursor *cur,
                         const char *const **vals_out,
                         size_t *col_count_out,
                         char *err, size_t err_size)
{
    int c;
    if (vals_out != NULL) *vals_out = NULL;
    if (col_count_out != NULL) *col_count_out = 0u;
    if (cur == NULL || !pgc_ready(cur->client)) {
        seterr(err, err_size, "pg cursor: invalid cursor");
        return -1;
    }
    if (cur->batch_res == NULL || cur->batch_pos >= cur->batch_rows) {
        char sql[128];
        PGresult *res;
        int st;
        if (cur->batch_res != NULL) {
            pgc_clear(cur->client, cur->batch_res);
            cur->batch_res = NULL;
            cur->batch_rows = 0;
            cur->batch_pos = 0;
        }
        if (cur->eof) {
            return 1;
        }
        snprintf(sql, sizeof(sql), "FETCH FORWARD %zu FROM \"%s\"",
                 cur->batch_size, cur->pg_cur_name);
        res = pgc_exec(cur->client, sql);
        if (res == NULL) {
            seterr(err, err_size, "pg cursor: FETCH returned NULL");
            return -1;
        }
        st = pgc_result_status(cur->client, res);
        if (st != IBMI_PG_RES_TUPLES_OK) {
            const char *msg = pgc_result_error_message(cur->client, res);
            seterr(err, err_size, "pg cursor: FETCH failed: %s", msg ? msg : "error");
            pgc_clear(cur->client, res);
            return -1;
        }
        cur->batch_rows = pgc_ntuples(cur->client, res);
        cur->batch_cols = pgc_nfields(cur->client, res);
        if (cur->batch_rows < 0) cur->batch_rows = 0;
        if (cur->batch_cols < 0) cur->batch_cols = 0;
        cur->batch_pos = 0;
        if ((size_t)cur->batch_rows < cur->batch_size) {
            cur->eof = 1;
        }
        if (cur->batch_rows == 0) {
            pgc_clear(cur->client, res);
            return 1;
        }
        cur->batch_res = res;
    }

    if ((size_t)cur->batch_cols > cur->row_ptrs_cap) {
        const char **grown = realloc(cur->row_ptrs,
                                     (size_t)cur->batch_cols * sizeof(const char *));
        if (grown == NULL) {
            seterr(err, err_size, "pg cursor: out of memory for row pointers");
            return -1;
        }
        cur->row_ptrs = grown;
        cur->row_ptrs_cap = (size_t)cur->batch_cols;
    }
    for (c = 0; c < cur->batch_cols; c++) {
        if (pgc_getisnull(cur->client, cur->batch_res, cur->batch_pos, c)) {
            cur->row_ptrs[c] = NULL;
        } else {
            cur->row_ptrs[c] = pgc_getvalue(cur->client, cur->batch_res,
                                            cur->batch_pos, c);
        }
    }
    cur->batch_pos++;
    if (vals_out != NULL) *vals_out = cur->row_ptrs;
    if (col_count_out != NULL) *col_count_out = (size_t)cur->batch_cols;
    return 0;
}

void ibmi_pg_cursor_close(IbmiPgCursor *cur)
{
    if (cur == NULL) {
        return;
    }
    if (cur->batch_res != NULL && cur->client != NULL) {
        pgc_clear(cur->client, cur->batch_res);
        cur->batch_res = NULL;
    }
    if (cur->client != NULL && pgc_ready(cur->client)) {
        char sql[96];
        PGresult *res;
        snprintf(sql, sizeof(sql), "CLOSE \"%s\"", cur->pg_cur_name);
        res = pgc_exec(cur->client, sql);
        pgc_clear(cur->client, res);
        if (cur->owns_tx && cur->client->cursor_tx_depth > 0) {
            cur->client->cursor_tx_depth--;
            if (cur->client->cursor_tx_depth == 0 && !cur->client->in_tx) {
                PGresult *cres = pgc_exec(cur->client, "COMMIT");
                pgc_clear(cur->client, cres);
            }
        }
    }
    free(cur->row_ptrs);
    free(cur);
}

static int64_t pg_advisory_key(const char *norm_schema, const char *norm_table,
                               uint64_t rrn)
{
    uint64_t h = 14695981039346656037ULL;
    const unsigned char *p;
    int i;

    for (p = (const unsigned char *)norm_schema; *p != '\0'; p++) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    h ^= (uint64_t)'.';
    h *= 1099511628211ULL;
    for (p = (const unsigned char *)norm_table; *p != '\0'; p++) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    h ^= (uint64_t)':';
    h *= 1099511628211ULL;
    for (i = 0; i < 8; i++) {
        h ^= (rrn >> (i * 8)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    return (int64_t)h;
}

int ibmi_pg_advisory_lock_rrn(IbmiPgClient *client,
                              const char *schema, const char *table,
                              uint64_t rrn, int wait_lock,
                              int *acquired_out,
                              char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char key_str[32];
    const char *pvals[1];
    const char *sql;
    PGresult *res;
    int st;

    if (acquired_out != NULL) {
        *acquired_out = 0;
    }
    if (!pgc_ready(client)) {
        seterr(err, err_size, "pg: client not connected");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return -1;
    }
    if (pg_is_forbidden_schema_or_table(norm_schema)
            || pg_is_forbidden_schema_or_table(norm_table)) {
        seterr(err, err_size, "pg: forbidden system or internal target '%s.%s'",
               norm_schema, norm_table);
        return -1;
    }
    snprintf(key_str, sizeof(key_str), "%" PRId64,
             pg_advisory_key(norm_schema, norm_table, rrn));
    pvals[0] = key_str;
    sql = wait_lock ? "SELECT pg_advisory_lock($1::bigint)"
                    : "SELECT pg_try_advisory_lock($1::bigint)";
    res = pgc_exec_params(client, sql, 1, pvals);
    if (res == NULL) {
        seterr(err, err_size, "pg: advisory lock returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_TUPLES_OK || pgc_ntuples(client, res) != 1) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: advisory lock failed: %s",
               msg != NULL ? msg : "unknown error");
        pgc_clear(client, res);
        return -1;
    }
    if (wait_lock) {
        if (acquired_out != NULL) {
            *acquired_out = 1;
        }
    } else {
        const char *v = pgc_getvalue(client, res, 0, 0);
        int got = (v != NULL && (v[0] == 't' || v[0] == 'T' || v[0] == '1'));
        if (acquired_out != NULL) {
            *acquired_out = got;
        }
    }
    pgc_clear(client, res);
    return 0;
}

int ibmi_pg_advisory_xact_lock_rrn(IbmiPgClient *client,
                                   const char *schema, const char *table,
                                   uint64_t rrn,
                                   int *acquired_out,
                                   char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char key_str[32];
    const char *pvals[1];
    PGresult *res;
    int st;
    const char *v;

    if (acquired_out != NULL) {
        *acquired_out = 0;
    }
    if (!pgc_ready(client)) {
        seterr(err, err_size, "pg: client not connected");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return -1;
    }
    if (pg_is_forbidden_schema_or_table(norm_schema)
            || pg_is_forbidden_schema_or_table(norm_table)) {
        seterr(err, err_size, "pg: forbidden system or internal target '%s.%s'",
               norm_schema, norm_table);
        return -1;
    }
    snprintf(key_str, sizeof(key_str), "%" PRId64,
             pg_advisory_key(norm_schema, norm_table, rrn));
    pvals[0] = key_str;
    res = pgc_exec_params(client, "SELECT pg_try_advisory_xact_lock($1::bigint)",
                          1, pvals);
    if (res == NULL) {
        seterr(err, err_size, "pg: xact advisory lock returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_TUPLES_OK || pgc_ntuples(client, res) != 1) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: xact advisory lock failed: %s",
               msg != NULL ? msg : "unknown error");
        pgc_clear(client, res);
        return -1;
    }
    v = pgc_getvalue(client, res, 0, 0);
    if (acquired_out != NULL) {
        *acquired_out = (v != NULL && (v[0] == 't' || v[0] == 'T' || v[0] == '1'));
    }
    pgc_clear(client, res);
    return 0;
}

int ibmi_pg_advisory_unlock_rrn(IbmiPgClient *client,
                                const char *schema, const char *table,
                                uint64_t rrn,
                                char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char key_str[32];
    const char *pvals[1];
    PGresult *res;
    int st;

    if (!pgc_ready(client)) {
        seterr(err, err_size, "pg: client not connected");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return -1;
    }
    if (pg_is_forbidden_schema_or_table(norm_schema)
            || pg_is_forbidden_schema_or_table(norm_table)) {
        seterr(err, err_size, "pg: forbidden system or internal target '%s.%s'",
               norm_schema, norm_table);
        return -1;
    }
    snprintf(key_str, sizeof(key_str), "%" PRId64,
             pg_advisory_key(norm_schema, norm_table, rrn));
    pvals[0] = key_str;
    res = pgc_exec_params(client,
                          "SELECT pg_advisory_unlock($1::bigint)",
                          1, pvals);
    if (res == NULL) {
        seterr(err, err_size, "pg: advisory unlock returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: advisory unlock failed: %s",
               msg != NULL ? msg : "unknown error");
        pgc_clear(client, res);
        return -1;
    }
    pgc_clear(client, res);
    return 0;
}

int ibmi_pg_ensure_ebcdic37_collation(IbmiPgClient *client,
                                      const char *schema,
                                      int *created_out,
                                      char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char sql[256];
    char ddl[4096];
    const char *pvals[1];
    PGresult *res;
    int st;

    if (created_out != NULL) {
        *created_out = 0;
    }
    if (!pgc_ready(client)) {
        seterr(err, err_size, "pg: client not connected");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0) {
        seterr(err, err_size, "pg: invalid schema identifier");
        return -1;
    }
    snprintf(sql, sizeof(sql), "CREATE SCHEMA IF NOT EXISTS \"%s\"", norm_schema);
    if (pg_exec_simple(client, sql, err, err_size) != 0) {
        return -1;
    }
    pvals[0] = norm_schema;
    res = pgc_exec_params(
        client,
        "SELECT 1 FROM pg_collation c "
        "JOIN pg_namespace n ON n.oid = c.collnamespace "
        "WHERE n.nspname = $1 AND c.collname = 'ebcdic37'",
        1, pvals);
    if (res == NULL) {
        seterr(err, err_size, "pg: collation check returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st == IBMI_PG_RES_TUPLES_OK && pgc_ntuples(client, res) > 0) {
        pgc_clear(client, res);
        if (created_out != NULL) {
            *created_out = 1;
        }
        return 0;
    }
    pgc_clear(client, res);

    if (ibmi_pg_build_ebcdic37_collation_sql(norm_schema, ddl, sizeof(ddl)) != 0) {
        seterr(err, err_size, "pg: failed to build ebcdic37 collation DDL");
        return -1;
    }
    {
        int coll_sp = pg_client_sp_begin(client, "ibmi_coll_sp");
        res = pgc_exec(client, ddl);
        if (res == NULL) {
            pg_client_sp_abort(client, "ibmi_coll_sp", coll_sp);
            seterr(err, err_size, "pg: CREATE COLLATION returned NULL");
            return -1;
        }
        st = pgc_result_status(client, res);
        if (st == IBMI_PG_RES_COMMAND_OK || st == IBMI_PG_RES_TUPLES_OK) {
            pgc_clear(client, res);
            pg_client_sp_release(client, "ibmi_coll_sp", coll_sp);
            if (created_out != NULL) {
                *created_out = 1;
            }
            return 0;
        }
        {
            const char *state = pgc_result_error_field(client, res, IBMI_PG_DIAG_SQLSTATE);
            const char *msg = pgc_result_error_message(client, res);
            if (state != NULL && strcmp(state, "42710") == 0) {
                /* Duplicate object (created concurrently by another pod). */
                pgc_clear(client, res);
                pg_client_sp_abort(client, "ibmi_coll_sp", coll_sp);
                if (created_out != NULL) {
                    *created_out = 1;
                }
                return 0;
            }
            if ((state != NULL
                    && (strcmp(state, "0A000") == 0
                        || strcmp(state, "42601") == 0
                        || strcmp(state, "22023") == 0))
                    || (msg != NULL
                        && (strstr(msg, "ICU") != NULL
                            || strstr(msg, "icu") != NULL
                            || strstr(msg, "rules") != NULL))) {
                /* Graceful fallback when PG lacks ICU or ICU rules support. */
                pgc_clear(client, res);
                pg_client_sp_abort(client, "ibmi_coll_sp", coll_sp);
                if (created_out != NULL) {
                    *created_out = 0;
                }
                return 0;
            }
            seterr(err, err_size, "pg: CREATE COLLATION failed: %s",
                   msg != NULL ? msg : "unknown error");
            pgc_clear(client, res);
            pg_client_sp_abort(client, "ibmi_coll_sp", coll_sp);
            return -1;
        }
    }
}

static int pg_upsert_meta(IbmiPgClient *client, const char *norm_schema,
                          const char *norm_table, const IbmiStoreLayout *layout,
                          int use_ebcdic37, char *err, size_t err_size)
{
    char meta_sql[256];
    char *layout_json = NULL;
    const char *params[2];
    PGresult *res;
    int st;

    size_t json_cap = 32768u + layout->field_count * 256u;
    layout_json = malloc(json_cap);
    if (layout_json == NULL) {
        seterr(err, err_size, "pg: out of memory serializing layout JSON");
        return -1;
    }
    if (ibmi_pg_layout_to_json(layout, layout_json, json_cap - 64u) != 0) {
        free(layout_json);
        seterr(err, err_size, "pg: layout JSON exceeds buffer limit");
        return -1;
    }
    if (use_ebcdic37) {
        size_t len = strlen(layout_json);
        if (len > 1u && layout_json[len - 1u] == '}' && len + 20u < json_cap) {
            snprintf(layout_json + len - 1u, json_cap - (len - 1u),
                     ",\"ebcdic37\":1}");
        }
    }
    snprintf(meta_sql, sizeof(meta_sql),
             "INSERT INTO \"%s\".\"_ibmi_meta\" (table_name, layout_json) "
             "VALUES ($1, $2) "
             "ON CONFLICT (table_name) DO UPDATE SET layout_json = EXCLUDED.layout_json",
             norm_schema);
    params[0] = norm_table;
    params[1] = layout_json;
    res = pgc_exec_params(client, meta_sql, 2, params);
    free(layout_json);
    if (res == NULL) {
        seterr(err, err_size, "pg: metadata upsert returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: metadata upsert failed: %s",
               msg ? msg : "unknown error");
        pgc_clear(client, res);
        return -1;
    }
    pgc_clear(client, res);
    return 0;
}

int ibmi_pg_create_lf(IbmiPgClient *client, const char *schema,
                      const char *lf_name, const IbmiStoreLayout *layout,
                      char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_lf[IBMI_PG_MAX_IDENT];
    char *ddl = NULL;
    int use_ebcdic37 = 0;

    if (!pgc_ready(client) || layout == NULL
            || !layout->logical || layout->physical_file[0] == '\0') {
        seterr(err, err_size, "pg: invalid arguments to create_lf");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(lf_name, norm_lf, sizeof(norm_lf)) != 0) {
        seterr(err, err_size, "pg: invalid schema or logical file identifier");
        return -1;
    }
    if (!client->is_mock) {
        (void)ibmi_pg_ensure_ebcdic37_collation(client, norm_schema,
                                                &use_ebcdic37, NULL, 0);
    }
    size_t ddl_cap = 32768u + layout->field_count * 256u;
    ddl = malloc(ddl_cap);
    if (ddl == NULL) {
        seterr(err, err_size, "pg: out of memory building LF DDL");
        return -1;
    }
    if (ibmi_pg_build_create_sql_ex(norm_schema, norm_lf, layout, use_ebcdic37,
                                    ddl, ddl_cap) != 0) {
        free(ddl);
        seterr(err, err_size, "pg: failed to build LF index/view DDL");
        return -1;
    }
    if (pg_exec_simple(client, ddl, err, err_size) != 0) {
        free(ddl);
        return -1;
    }
    free(ddl);
    if (pg_upsert_meta(client, norm_schema, norm_lf, layout, use_ebcdic37,
                       err, err_size) != 0) {
        return -1;
    }
    pg_meta_cache_put(client, norm_schema, norm_lf, layout);
    return 0;
}

int ibmi_pg_create_table(IbmiPgClient *client, const char *schema,
                         const char *table, const IbmiStoreLayout *layout,
                         char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char *ddl = NULL;
    PgProjCol *cols = NULL;
    size_t ddl_cap;
    size_t nproj, i;
    int use_ebcdic37 = 0;

    if (!pgc_ready(client) || layout == NULL) {
        seterr(err, err_size, "pg: invalid arguments to create_table");
        return -1;
    }
    if (layout->logical && layout->physical_file[0] != '\0') {
        return ibmi_pg_create_lf(client, schema, table, layout, err, err_size);
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return -1;
    }
    if (pg_is_forbidden_schema_or_table(norm_schema)
            || pg_is_forbidden_schema_or_table(norm_table)) {
        seterr(err, err_size, "pg: forbidden system or internal target '%s.%s'",
               norm_schema, norm_table);
        return -1;
    }
    if (!client->is_mock) {
        (void)ibmi_pg_ensure_ebcdic37_collation(client, norm_schema,
                                                &use_ebcdic37, NULL, 0);
    }
    ddl_cap = 32768u + layout->field_count * 256u;
    ddl = malloc(ddl_cap);
    cols = (PgProjCol *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*cols));
    if (ddl == NULL || cols == NULL) {
        free(ddl);
        free(cols);
        seterr(err, err_size, "pg: out of memory building CREATE TABLE DDL");
        return -1;
    }
    if (ibmi_pg_build_create_sql_ex(norm_schema, norm_table, layout, use_ebcdic37,
                                    ddl, ddl_cap) != 0) {
        free(ddl);
        free(cols);
        seterr(err, err_size, "pg: failed to build CREATE TABLE DDL");
        return -1;
    }
    if (pg_exec_simple(client, ddl, err, err_size) != 0) {
        free(ddl);
        free(cols);
        return -1;
    }

    /* Idempotently add any missing canonical columns on pre-existing tables. */
    nproj = pg_collect_projected_cols(layout, cols, IBMI_STORE_MAX_FIELDS);
    if (nproj > 0u) {
        size_t pos = 0u;
        ddl[0] = '\0';
        for (i = 0; i < nproj; i++) {
            const IbmiStoreField *f = &layout->fields[cols[i].field_index];
            char pg_type[48];
            const char *pg_def = "''";
            pg_format_col_ddl(f, pg_type, sizeof(pg_type), &pg_def);
            if (use_ebcdic37 && pg_field_is_text_type(f->type)) {
                if (buf_appendf(ddl, ddl_cap, &pos,
                                "ALTER TABLE \"%s\".\"%s\" "
                                "ADD COLUMN IF NOT EXISTS \"%s\" %s COLLATE \"%s\".\"ebcdic37\" NOT NULL DEFAULT %s;\n",
                                norm_schema, norm_table,
                                cols[i].col_name, pg_type, norm_schema, pg_def) != 0) {
                    free(ddl);
                    free(cols);
                    seterr(err, err_size, "pg: ALTER TABLE DDL exceeds buffer limit");
                    return -1;
                }
            } else if (buf_appendf(ddl, ddl_cap, &pos,
                                   "ALTER TABLE \"%s\".\"%s\" "
                                   "ADD COLUMN IF NOT EXISTS \"%s\" %s NOT NULL DEFAULT %s;\n",
                                   norm_schema, norm_table,
                                   cols[i].col_name, pg_type, pg_def) != 0) {
                free(ddl);
                free(cols);
                seterr(err, err_size, "pg: ALTER TABLE DDL exceeds buffer limit");
                return -1;
            }
        }
        if (pg_exec_simple(client, ddl, err, err_size) != 0) {
            free(ddl);
            free(cols);
            return -1;
        }
    }
    free(ddl);
    free(cols);

    {
        int urc = pg_upsert_meta(client, norm_schema, norm_table, layout,
                                 use_ebcdic37, err, err_size);
        if (urc == 0) {
            pg_meta_cache_put(client, norm_schema, norm_table, layout);
        }
        return urc;
    }
}

int ibmi_pg_drop_table(IbmiPgClient *client, const char *schema,
                       const char *table, int if_exists,
                       char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char sql[512];
    char sqlstate[16];
    int64_t rows = 0;
    const char *params[1];

    if (client == NULL || schema == NULL || table == NULL) {
        seterr(err, err_size, "pg: invalid arguments to drop_table");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return -1;
    }
    if (pg_is_forbidden_schema_or_table(norm_schema)
            || pg_is_forbidden_schema_or_table(norm_table)) {
        seterr(err, err_size, "pg: forbidden system or internal target '%s.%s'",
               norm_schema, norm_table);
        return -1;
    }
    snprintf(sql, sizeof(sql), "DROP TABLE %s\"%s\".\"%s\"",
             if_exists ? "IF EXISTS " : "", norm_schema, norm_table);
    sqlstate[0] = '\0';
    if (ibmi_pg_exec_dml(client, sql, NULL, 0u, &rows,
                         sqlstate, sizeof(sqlstate), err, err_size) != 0) {
        if (!if_exists && strcmp(sqlstate, "42P01") == 0) {
            return 1;
        }
        return -1;
    }
    snprintf(sql, sizeof(sql),
             "DELETE FROM \"%s\".\"_ibmi_meta\" WHERE lower(table_name) = lower($1)",
             norm_schema);
    params[0] = norm_table;
    (void)ibmi_pg_exec_dml(client, sql, params, 1u, &rows,
                           sqlstate, sizeof(sqlstate), NULL, 0u);
    pg_meta_cache_evict(client, norm_schema, norm_table);
    return 0;
}

static int pg_build_insert_sql(const char *norm_schema, const char *norm_table,
                               const PgProjCol *cols, size_t nproj,
                               int returning_rrn, char *sql_out, size_t sql_cap)
{
    size_t pos = 0u, i;
    if (nproj == 0u) {
        return buf_appendf(sql_out, sql_cap, &pos,
                           "INSERT INTO \"%s\".\"%s\" DEFAULT VALUES%s",
                           norm_schema, norm_table,
                           returning_rrn ? " RETURNING rrn" : "");
    }
    if (buf_appendf(sql_out, sql_cap, &pos,
                    "INSERT INTO \"%s\".\"%s\" (",
                    norm_schema, norm_table) != 0) {
        return -1;
    }
    for (i = 0; i < nproj; i++) {
        if (buf_appendf(sql_out, sql_cap, &pos, "%s\"%s\"",
                        i > 0u ? ", " : "", cols[i].col_name) != 0) {
            return -1;
        }
    }
    if (buf_appendf(sql_out, sql_cap, &pos, ") VALUES (") != 0) {
        return -1;
    }
    for (i = 0; i < nproj; i++) {
        if (buf_appendf(sql_out, sql_cap, &pos, "%s$%zu",
                        i > 0u ? ", " : "", i + 1u) != 0) {
            return -1;
        }
    }
    return buf_appendf(sql_out, sql_cap, &pos,
                       returning_rrn ? ") RETURNING rrn" : ")");
}

static int pg_build_update_sql(const char *norm_schema, const char *norm_table,
                               const PgProjCol *cols, size_t nproj,
                               char *sql_out, size_t sql_cap)
{
    size_t pos = 0u, i;
    if (nproj == 0u) {
        return buf_appendf(sql_out, sql_cap, &pos,
                           "UPDATE \"%s\".\"%s\" SET rrn = rrn WHERE rrn = $1",
                           norm_schema, norm_table);
    }
    if (buf_appendf(sql_out, sql_cap, &pos,
                    "UPDATE \"%s\".\"%s\" SET ",
                    norm_schema, norm_table) != 0) {
        return -1;
    }
    for (i = 0; i < nproj; i++) {
        if (buf_appendf(sql_out, sql_cap, &pos, "%s\"%s\" = $%zu",
                        i > 0u ? ", " : "",
                        cols[i].col_name, i + 1u) != 0) {
            return -1;
        }
    }
    return buf_appendf(sql_out, sql_cap, &pos,
                       " WHERE rrn = $%zu", nproj + 1u);
}

static int pg_copy_buf_flush(IbmiPgClient *client, char *buf, size_t *used,
                             char *err, size_t err_size)
{
    if (*used == 0u) return 0;
    if (pgc_put_copy_data(client, buf, (int)*used) != 1) {
        seterr(err, err_size, "pg: PQputCopyData failed during COPY FROM STDIN");
        return -1;
    }
    *used = 0u;
    return 0;
}

static int pg_copy_buf_write(IbmiPgClient *client, char *buf, size_t cap,
                             size_t *used, const char *data, size_t len,
                             char *err, size_t err_size)
{
    size_t off = 0u;
    while (off < len) {
        size_t avail = cap - *used;
        size_t chunk;
        if (avail == 0u) {
            if (pg_copy_buf_flush(client, buf, used, err, err_size) != 0) {
                return -1;
            }
            avail = cap;
        }
        chunk = (len - off < avail) ? (len - off) : avail;
        memcpy(buf + *used, data + off, chunk);
        *used += chunk;
        off += chunk;
    }
    return 0;
}

static int pg_copy_buf_write_escaped(IbmiPgClient *client, char *buf, size_t cap,
                                     size_t *used, const char *val,
                                     char *err, size_t err_size)
{
    const char *p = (val != NULL) ? val : "";
    const char *run = p;
    while (*p != '\0') {
        const char *esc = NULL;
        if (*p == '\\') esc = "\\\\";
        else if (*p == '\t') esc = "\\t";
        else if (*p == '\n') esc = "\\n";
        else if (*p == '\r') esc = "\\r";
        if (esc != NULL) {
            if (p > run
                    && pg_copy_buf_write(client, buf, cap, used, run,
                                         (size_t)(p - run), err, err_size) != 0) {
                return -1;
            }
            if (pg_copy_buf_write(client, buf, cap, used, esc, 2u,
                                  err, err_size) != 0) {
                return -1;
            }
            p++;
            run = p;
        } else {
            p++;
        }
    }
    if (p > run) {
        return pg_copy_buf_write(client, buf, cap, used, run,
                                 (size_t)(p - run), err, err_size);
    }
    return 0;
}

static int pg_import_via_copy(IbmiPgClient *client, const char *norm_schema,
                              const char *norm_table, const IbmiStoreLayout *l,
                              const PgProjCol *cols, size_t nproj,
                              IbmiStore *store, uint8_t *rec_buf,
                              uint64_t *loaded_out,
                              char *err, size_t err_size)
{
    char *copy_sql = NULL;
    char *copy_buf = NULL;
    size_t pos = 0u, i, used = 0u;
    const size_t copy_cap = 65536u;
    PGresult *res = NULL;
    int st;
    int in_copy = 0;
    uint64_t loaded = 0u;
    char *proj_vals[IBMI_STORE_MAX_FIELDS];

    copy_sql = malloc(16384u);
    copy_buf = malloc(copy_cap);
    if (copy_sql == NULL || copy_buf == NULL) {
        free(copy_sql);
        free(copy_buf);
        seterr(err, err_size, "pg: out of memory allocating COPY buffers");
        return -1;
    }
    if (buf_appendf(copy_sql, 16384u, &pos,
                    "COPY \"%s\".\"%s\" (", norm_schema, norm_table) != 0) {
        goto fail_copy;
    }
    for (i = 0u; i < nproj; i++) {
        if (buf_appendf(copy_sql, 16384u, &pos, "%s\"%s\"",
                        i > 0u ? ", " : "", cols[i].col_name) != 0) {
            goto fail_copy;
        }
    }
    if (buf_appendf(copy_sql, 16384u, &pos, ") FROM STDIN") != 0) {
        goto fail_copy;
    }

    res = pgc_exec(client, copy_sql);
    if (res == NULL) {
        seterr(err, err_size, "pg: COPY FROM STDIN returned NULL");
        goto fail_copy;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_COPY_IN) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: COPY FROM STDIN failed: %s",
               msg ? msg : "expected PGRES_COPY_IN");
        pgc_clear(client, res);
        goto fail_copy;
    }
    pgc_clear(client, res);
    in_copy = 1;

    for (;;) {
        IbmiStoreStatus s_rc = ibmi_store_read(store, rec_buf, l->record_length, NULL);
        if (s_rc == IBMI_STORE_EOF) {
            break;
        }
        if (s_rc != IBMI_STORE_OK) {
            seterr(err, err_size, "pg: source store read failed (%s)",
                   ibmi_store_status_name(s_rc));
            goto fail_copy;
        }
        if (pg_decode_projected_row(l, cols, nproj, rec_buf, l->record_length,
                                    proj_vals) != 0) {
            seterr(err, err_size, "pg: failed to decode canonical columns at row %" PRIu64,
                   loaded);
            goto fail_copy;
        }
        for (i = 0u; i < nproj; i++) {
            if (i > 0u && pg_copy_buf_write(client, copy_buf, copy_cap, &used,
                                            "\t", 1u, err, err_size) != 0) {
                pg_free_projected_vals(proj_vals, nproj);
                goto fail_copy;
            }
            if (pg_copy_buf_write_escaped(client, copy_buf, copy_cap, &used,
                                          proj_vals[i], err, err_size) != 0) {
                pg_free_projected_vals(proj_vals, nproj);
                goto fail_copy;
            }
        }
        pg_free_projected_vals(proj_vals, nproj);
        if (pg_copy_buf_write(client, copy_buf, copy_cap, &used,
                              "\n", 1u, err, err_size) != 0) {
            goto fail_copy;
        }
        loaded++;
    }

    if (pg_copy_buf_flush(client, copy_buf, &used, err, err_size) != 0) {
        goto fail_copy;
    }
    if (pgc_put_copy_end(client, NULL) != 1) {
        seterr(err, err_size, "pg: PQputCopyEnd failed");
        in_copy = 0;
        goto fail_copy;
    }
    in_copy = 0;

    {
        int final_ok = 0;
        while ((res = pgc_get_result(client)) != NULL) {
            st = pgc_result_status(client, res);
            if (st == IBMI_PG_RES_COMMAND_OK || st == IBMI_PG_RES_TUPLES_OK) {
                final_ok = 1;
            } else {
                const char *msg = pgc_result_error_message(client, res);
                seterr(err, err_size, "pg: COPY FROM STDIN finalize failed: %s",
                       msg ? msg : "unknown error");
                final_ok = 0;
                pgc_clear(client, res);
                while ((res = pgc_get_result(client)) != NULL) {
                    pgc_clear(client, res);
                }
                goto fail_copy;
            }
            pgc_clear(client, res);
        }
        if (!final_ok) {
            seterr(err, err_size, "pg: COPY FROM STDIN returned no final result");
            goto fail_copy;
        }
    }

    free(copy_sql);
    free(copy_buf);
    *loaded_out = loaded;
    return 0;

fail_copy:
    if (in_copy) {
        (void)pgc_put_copy_end(client, "ibmi import aborted");
        while ((res = pgc_get_result(client)) != NULL) {
            pgc_clear(client, res);
        }
    }
    free(copy_sql);
    free(copy_buf);
    return -1;
}

int ibmi_pg_import_store(IbmiPgClient *client, const char *schema,
                         const char *table, IbmiStore *store,
                         uint64_t *rows_loaded_out,
                         char *err, size_t err_size)
{
    const IbmiStoreLayout *l;
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char trunc_sql[256];
    char *insert_sql = NULL;
    PgProjCol cols[IBMI_STORE_MAX_FIELDS];
    size_t nproj = 0u;
    uint8_t *rec_buf = NULL;
    char *proj_vals[IBMI_STORE_MAX_FIELDS];
    const char *pvals[IBMI_STORE_MAX_FIELDS];
    uint64_t loaded = 0;
    IbmiStoreStatus s_rc;
    int started_tx = 0;

    if (rows_loaded_out != NULL) {
        *rows_loaded_out = 0;
    }
    if (!pgc_ready(client) || store == NULL) {
        seterr(err, err_size, "pg: invalid arguments to import_store");
        return -1;
    }
    l = ibmi_store_layout(store);
    if (l == NULL || l->record_length == 0) {
        seterr(err, err_size, "pg: source store has invalid layout");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return -1;
    }
    if (pg_is_forbidden_schema_or_table(norm_schema)
            || pg_is_forbidden_schema_or_table(norm_table)) {
        seterr(err, err_size, "pg: forbidden system or internal target '%s.%s'",
               norm_schema, norm_table);
        return -1;
    }
    if (l->logical && l->physical_file[0] != '\0') {
        /* Logical files share rows with their backing PF; create index + view only. */
        return ibmi_pg_create_lf(client, norm_schema, norm_table, l, err, err_size);
    }
    if (ibmi_pg_create_table(client, norm_schema, norm_table, l,
                             err, err_size) != 0) {
        return -1;
    }
    nproj = pg_collect_projected_cols(l, cols, IBMI_STORE_MAX_FIELDS);
    rec_buf = malloc(l->record_length);
    if (rec_buf == NULL) {
        seterr(err, err_size, "pg: out of memory allocating import buffer");
        return -1;
    }
    if (!client->in_tx) {
        if (pg_exec_simple(client, "BEGIN", err, err_size) != 0) {
            free(rec_buf);
            return -1;
        }
        started_tx = 1;
        client->in_tx = 1;
    }
    snprintf(trunc_sql, sizeof(trunc_sql),
             "TRUNCATE \"%s\".\"%s\" RESTART IDENTITY",
             norm_schema, norm_table);
    if (pg_exec_simple(client, trunc_sql, err, err_size) != 0) {
        goto fail;
    }
    if (ibmi_store_rewind(store) != IBMI_STORE_OK) {
        seterr(err, err_size, "pg: failed to rewind source store");
        goto fail;
    }

    /* Fast streaming path: COPY FROM STDIN (64 KiB chunks, single round-trip). */
    if (pgc_has_copy(client) && nproj > 0u) {
        if (pg_import_via_copy(client, norm_schema, norm_table, l, cols, nproj,
                               store, rec_buf, &loaded, err, err_size) != 0) {
            goto fail;
        }
    } else {
        insert_sql = malloc(16384u);
        if (insert_sql == NULL) {
            seterr(err, err_size, "pg: out of memory allocating INSERT SQL");
            goto fail;
        }
        if (pg_build_insert_sql(norm_schema, norm_table, cols, nproj, 0,
                                insert_sql, 16384u) != 0) {
            seterr(err, err_size, "pg: INSERT SQL exceeds 16 KiB limit");
            goto fail;
        }
        for (;;) {
            PGresult *res;
            int st;
            size_t i;

            s_rc = ibmi_store_read(store, rec_buf, l->record_length, NULL);
            if (s_rc == IBMI_STORE_EOF) {
                break;
            }
            if (s_rc != IBMI_STORE_OK) {
                seterr(err, err_size, "pg: source store read failed (%s)",
                       ibmi_store_status_name(s_rc));
                goto fail;
            }
            if (pg_decode_projected_row(l, cols, nproj, rec_buf, l->record_length,
                                        proj_vals) != 0) {
                seterr(err, err_size, "pg: failed to decode canonical columns at row %" PRIu64,
                       loaded);
                goto fail;
            }
            for (i = 0; i < nproj; i++) {
                pvals[i] = proj_vals[i];
            }
            res = pgc_exec_params(client, insert_sql, (int)nproj,
                                  nproj > 0u ? pvals : NULL);
            pg_free_projected_vals(proj_vals, nproj);
            if (res == NULL) {
                seterr(err, err_size, "pg: INSERT returned NULL");
                goto fail;
            }
            st = pgc_result_status(client, res);
            if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
                const char *msg = pgc_result_error_message(client, res);
                seterr(err, err_size, "pg: INSERT failed at row %" PRIu64 ": %s",
                       loaded, msg ? msg : "unknown error");
                pgc_clear(client, res);
                goto fail;
            }
            pgc_clear(client, res);
            loaded++;
        }
    }

    if (started_tx) {
        if (pg_exec_simple(client, "COMMIT", err, err_size) != 0) {
            client->in_tx = 0;
            client->cursor_tx_depth = 0;
            client->tx_epoch++;
            free(insert_sql);
            free(rec_buf);
            return -1;
        }
    }
    free(insert_sql);
    free(rec_buf);
    if (rows_loaded_out != NULL) {
        *rows_loaded_out = loaded;
    }
    return 0;

fail:
    if (started_tx) {
        (void)pg_exec_simple(client, "ROLLBACK", NULL, 0);
        client->in_tx = 0;
        client->cursor_tx_depth = 0;
        client->tx_epoch++;
    }
    free(insert_sql);
    free(rec_buf);
    return -1;
}

/* =========================================================================
 * PostgreSQL IbmiStoreOps Backend Implementation (Canonical + LF + Prefetch)
 * ========================================================================= */

#define PG_RLA_PREFETCH_BATCH 256u

typedef enum {
    PG_POS_START = 0,
    PG_POS_END = 1,
    PG_POS_AT_ROW = 2,
    PG_POS_BEFORE_KEY = 3,
    PG_POS_AFTER_KEY = 4
} PgCursorPos;

typedef struct {
    IbmiPgClient *client;
    char schema[IBMI_PG_MAX_IDENT];
    char meta_name[IBMI_PG_MAX_IDENT]; /* Opened PF or LF name */
    char table[IBMI_PG_MAX_IDENT];     /* Backing Physical File table name */
    int use_ebcdic37;
    IbmiStoreLayout layout;
    PgProjCol proj_cols[IBMI_STORE_MAX_FIELDS];
    size_t proj_col_count;
    size_t key_proj_idx[IBMI_STORE_MAX_KEYS];
    char key_col_expr[IBMI_STORE_MAX_KEYS][IBMI_PG_MAX_IDENT * 2 + 32];
    char *select_list;
    char *order_asc;
    char *order_desc;
    char *so_where; /* Logical File Select/Omit SQL predicate (empty if none) */
    /* Pre-built SQL templates & reusable scratch (0 per-call SQL mallocs!) */
    char *count_sql;
    char *insert_sql;
    char *update_sql;
    char *chain_rrn_sql;
    char *chain_rrn_lock_sql;
    char *delete_sql;
    char *sql_scratch;
    size_t sql_scratch_cap;
    IbmiStoreMode mode;
    int next_no_lock; /* One-shot RPG (N) no-lock extender flag */
    int no_lock_seen; /* Adaptive hint: handle has used (N) non-locking reads */
    PgCursorPos pos;
    char *bound_vals[IBMI_STORE_MAX_KEYS];
    size_t bound_nkeys;
    char *cursor_key_vals[IBMI_STORE_MAX_KEYS];
    int cursor_keys_in_prefetch;
    size_t cursor_prefetch_idx;
    int64_t cursor_rrn;
    int64_t current_rrn;
    int current_valid;
    int update_eligible;
    int update_eligible_tx;
    uint64_t lock_tx_epoch;
    int has_locked_rrn;
    uint64_t locked_rrn;

    /* Streamed RLA prefetch buffer (active in non-locking INPUT scans) */
    uint8_t *prefetch_recs;
    int64_t prefetch_rrns[PG_RLA_PREFETCH_BATCH];
    char **prefetch_keys; /* PG_RLA_PREFETCH_BATCH * layout.key_count */
    size_t prefetch_count;
    size_t prefetch_idx;
    int prefetch_dir;     /* 0 = invalid, +1 = forward, -1 = reverse */
    int prefetch_eof;
    int prefetch_has_eq;
    uint64_t prefetch_tx_epoch;
    char *prefetch_eq_vals[IBMI_STORE_MAX_KEYS];
    size_t prefetch_eq_nkeys;
} PgStoreCtx;

static void pg_free_str_array(char **arr, size_t n)
{
    size_t i;
    if (arr == NULL) return;
    for (i = 0u; i < n; i++) {
        free(arr[i]);
        arr[i] = NULL;
    }
}

static char *pg_strdup_local(const char *s)
{
    size_t n = (s != NULL) ? strlen(s) : 0u;
    char *p = malloc(n + 1u);
    if (p == NULL) return NULL;
    if (n > 0u) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static void pg_prefetch_invalidate(PgStoreCtx *c)
{
    size_t total_k;
    if (c == NULL) return;
    /* Materialize cursor keys lazily ONLY when leaving a prefetched batch. */
    if (c->cursor_keys_in_prefetch && c->layout.key_count > 0u
            && c->prefetch_keys != NULL
            && c->cursor_prefetch_idx < c->prefetch_count) {
        size_t i;
        char **src = c->prefetch_keys + c->cursor_prefetch_idx * c->layout.key_count;
        pg_free_str_array(c->cursor_key_vals, c->layout.key_count);
        for (i = 0u; i < c->layout.key_count; i++) {
            c->cursor_key_vals[i] = src[i];
            src[i] = NULL; /* Move ownership: zero malloc/free! */
        }
    }
    c->cursor_keys_in_prefetch = 0;
    c->cursor_prefetch_idx = 0u;
    total_k = c->prefetch_count * c->layout.key_count;
    if (c->prefetch_keys != NULL && total_k > 0u) {
        pg_free_str_array(c->prefetch_keys, total_k);
    }
    pg_free_str_array(c->prefetch_eq_vals, c->prefetch_eq_nkeys);
    c->prefetch_eq_nkeys = 0u;
    c->prefetch_has_eq = 0;
    c->prefetch_count = 0u;
    c->prefetch_idx = 0u;
    c->prefetch_dir = 0;
    c->prefetch_eof = 0;
}

static void pg_release_advisory_lock(PgStoreCtx *c)
{
    if (c == NULL) {
        return;
    }
    if (c->has_locked_rrn && pgc_ready(c->client)) {
        (void)ibmi_pg_advisory_unlock_rrn(c->client, c->schema, c->table,
                                          c->locked_rrn, NULL, 0);
    }
    c->has_locked_rrn = 0;
    c->locked_rrn = 0;
}

static int pg_decode_key_segment(const IbmiStoreField *f, const uint8_t *src,
                                 char **out_val)
{
    *out_val = NULL;
    if (f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED) {
        char num[96];
        /* Validate BCD nibbles strictly before formatting. */
        if (f->type == IBMI_FIELD_PACKED) {
            size_t n = (size_t)f->length * 2u;
            size_t i;
            uint8_t sn;
            if (f->length == 0u) return -1;
            for (i = 0u; i + 1u < n; i++) {
                if (pg_nibble(src, i) > 9u) return -1;
            }
            sn = pg_nibble(src, n - 1u);
            if (sn < 0xAu) return -1;
        } else {
            size_t i;
            if (f->length == 0u) return -1;
            for (i = 0u; i < f->length; i++) {
                if ((src[i] & 0x0Fu) > 9u) return -1;
                if (i + 1u == f->length && (src[i] >> 4) < 0xAu) return -1;
            }
        }
        pg_decode_packed_zoned_str(f, src, num, sizeof(num));
        *out_val = pg_strdup_local(num);
        return *out_val != NULL ? 0 : -1;
    }
    if (f->type == IBMI_FIELD_BIN) {
        char num[32];
        pg_decode_bin_str(f, src, num, sizeof(num));
        *out_val = pg_strdup_local(num);
        return *out_val != NULL ? 0 : -1;
    }
    if (f->type == IBMI_FIELD_VARCHAR) {
        uint16_t vlen = 0u;
        if (f->length >= 2u) {
            uint32_t max_len = f->length - 2u;
            vlen = (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
            if (vlen > max_len) vlen = (uint16_t)max_len;
        }
        return pg_decode_cp037_utf8(f->length >= 2u ? (src + 2u) : src,
                                    vlen, 0, out_val);
    }
    return pg_decode_cp037_utf8(src, f->length, 1, out_val);
}

static int pg_decode_key_vals(const IbmiStoreLayout *l,
                              const uint8_t *key, size_t key_size,
                              char **vals_out, size_t *nkeys_out)
{
    size_t n_fields = 0u, i, off = 0u;
    if (nkeys_out != NULL) *nkeys_out = 0u;
    if (l == NULL || key == NULL || l->key_count == 0u
            || pg_resolve_key_prefix(l, key_size, &n_fields) != 0) {
        return -1;
    }
    for (i = 0u; i < n_fields; i++) {
        uint16_t fi = l->keys[i].field_index;
        const IbmiStoreField *f;
        if (fi >= l->field_count) {
            pg_free_str_array(vals_out, i);
            return -1;
        }
        f = &l->fields[fi];
        if (pg_decode_key_segment(f, key + off, &vals_out[i]) != 0) {
            pg_free_str_array(vals_out, i);
            return -1;
        }
        off += f->length;
    }
    if (nkeys_out != NULL) *nkeys_out = n_fields;
    return 0;
}

static int pg_decode_key_vals_from_record(const IbmiStoreLayout *l,
                                          const uint8_t *record,
                                          char **vals_out)
{
    size_t i;
    for (i = 0u; i < l->key_count; i++) {
        uint16_t fi = l->keys[i].field_index;
        const IbmiStoreField *f = &l->fields[fi];
        if (pg_decode_key_segment(f, record + f->offset, &vals_out[i]) != 0) {
            pg_free_str_array(vals_out, i);
            return -1;
        }
    }
    return 0;
}

static int pg_key_vals_equal(char *const *a, char *const *b, size_t n)
{
    size_t i;
    for (i = 0u; i < n; i++) {
        const char *sa = a[i] != NULL ? a[i] : "";
        const char *sb = b[i] != NULL ? b[i] : "";
        if (strcmp(sa, sb) != 0) {
            return 0;
        }
    }
    return 1;
}

static int pg_set_bound_vals(PgStoreCtx *c, char **vals, size_t nkeys)
{
    size_t i;
    pg_free_str_array(c->bound_vals, c->bound_nkeys);
    c->bound_nkeys = 0u;
    for (i = 0u; i < nkeys; i++) {
        c->bound_vals[i] = vals[i];
        vals[i] = NULL;
    }
    c->bound_nkeys = nkeys;
    return 0;
}

static int pg_set_cursor_key_vals(PgStoreCtx *c, char *const *vals)
{
    size_t i;
    pg_free_str_array(c->cursor_key_vals, c->layout.key_count);
    for (i = 0u; i < c->layout.key_count; i++) {
        c->cursor_key_vals[i] = pg_strdup_local(vals[i]);
        if (c->cursor_key_vals[i] == NULL) {
            pg_free_str_array(c->cursor_key_vals, i);
            return -1;
        }
    }
    return 0;
}

/* Append lexicographic comparison predicate on keys[0..nkeys-1] (plus optional
 * rrn tie-breaker) using parameter indices $pbase .. $(pbase + nkeys [+ 1] - 1). */
static int pg_append_key_cmp(const PgStoreCtx *c, size_t nkeys,
                             int include_rrn, int reverse, int inclusive,
                             size_t pbase, char *sql, size_t cap, size_t *pos)
{
    size_t total = nkeys + (include_rrn ? 1u : 0u);
    size_t lvl, j;
    int all_asc = 1;

    if (total == 0u) {
        return -1;
    }
    for (j = 0u; j < nkeys; j++) {
        if (c->layout.keys[j].descending) {
            all_asc = 0;
            break;
        }
    }

    /* Fast path: single part or all-ASC native PostgreSQL tuple comparison. */
    if (all_asc) {
        const char *op = reverse ? (inclusive ? "<=" : "<")
                                 : (inclusive ? ">=" : ">");
        if (total == 1u) {
            if (nkeys == 1u) {
                return buf_appendf(sql, cap, pos, "%s %s $%zu",
                                   c->key_col_expr[0], op, pbase);
            }
            return buf_appendf(sql, cap, pos, "rrn %s $%zu", op, pbase);
        }
        if (buf_appendf(sql, cap, pos, "(") != 0) return -1;
        for (j = 0u; j < nkeys; j++) {
            if (buf_appendf(sql, cap, pos, "%s%s",
                            j > 0u ? ", " : "", c->key_col_expr[j]) != 0) {
                return -1;
            }
        }
        if (include_rrn) {
            if (buf_appendf(sql, cap, pos, "%srrn", nkeys > 0u ? ", " : "") != 0) {
                return -1;
            }
        }
        if (buf_appendf(sql, cap, pos, ") %s (", op) != 0) return -1;
        for (j = 0u; j < total; j++) {
            if (buf_appendf(sql, cap, pos, "%s$%zu",
                            j > 0u ? ", " : "", pbase + j) != 0) {
                return -1;
            }
        }
        return buf_appendf(sql, cap, pos, ")");
    }

    /* Mixed ASC/DESC exact lexicographic expansion. */
    if (buf_appendf(sql, cap, pos, "(") != 0) return -1;
    for (lvl = 0u; lvl < total; lvl++) {
        int is_last = (lvl + 1u == total);
        int eff_desc = (lvl < nkeys) ? (c->layout.keys[lvl].descending != 0) : 0;
        int want_lt = reverse ? !eff_desc : eff_desc;
        const char *op = want_lt ? ((is_last && inclusive) ? "<=" : "<")
                                 : ((is_last && inclusive) ? ">=" : ">");
        if (buf_appendf(sql, cap, pos, "%s(", lvl > 0u ? " OR " : "") != 0) {
            return -1;
        }
        for (j = 0u; j < lvl; j++) {
            if (buf_appendf(sql, cap, pos, "%s = $%zu AND ",
                            c->key_col_expr[j], pbase + j) != 0) {
                return -1;
            }
        }
        if (lvl < nkeys) {
            if (buf_appendf(sql, cap, pos, "%s %s $%zu)",
                            c->key_col_expr[lvl], op, pbase + lvl) != 0) {
                return -1;
            }
        } else {
            if (buf_appendf(sql, cap, pos, "rrn %s $%zu)", op, pbase + lvl) != 0) {
                return -1;
            }
        }
    }
    return buf_appendf(sql, cap, pos, ")");
}

static int pg_unpack_result_row(const PgStoreCtx *c, const PGresult *res,
                                int row_idx, int64_t *rrn_out,
                                uint8_t *record_out)
{
    const char *col_vals[IBMI_STORE_MAX_FIELDS];
    size_t i;
    const char *rrn_s = pgc_getvalue(c->client, res, row_idx, 0);
    if (rrn_s == NULL) {
        return -1;
    }
    *rrn_out = strtoll(rrn_s, NULL, 10);
    for (i = 0u; i < c->proj_col_count; i++) {
        if (pgc_getisnull(c->client, res, row_idx, (int)(i + 1u))) {
            col_vals[i] = "";
        } else {
            col_vals[i] = pgc_getvalue(c->client, res, row_idx, (int)(i + 1u));
        }
    }
    return pg_pack_projected_row(&c->layout, c->proj_cols, c->proj_col_count,
                                 col_vals, record_out, c->layout.record_length);
}

static IbmiStoreStatus pg_close(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL) {
        return IBMI_STORE_OK;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    pg_free_str_array(c->bound_vals, c->bound_nkeys);
    pg_free_str_array(c->cursor_key_vals, c->layout.key_count);
    free(c->prefetch_recs);
    free(c->prefetch_keys);
    free(c->select_list);
    free(c->order_asc);
    free(c->order_desc);
    free(c->so_where);
    free(c->count_sql);
    free(c->insert_sql);
    free(c->update_sql);
    free(c->chain_rrn_sql);
    free(c->chain_rrn_lock_sql);
    free(c->delete_sql);
    free(c->sql_scratch);
    free(c);
    return IBMI_STORE_OK;
}

static const IbmiStoreLayout *pg_layout(const void *ctx)
{
    const PgStoreCtx *c = (const PgStoreCtx *)ctx;
    return c != NULL ? &c->layout : NULL;
}

static int pg_append_where_sep(char *sql, size_t cap, size_t *pos, int *has_where)
{
    if (*has_where) {
        return buf_appendf(sql, cap, pos, " AND ");
    }
    *has_where = 1;
    return buf_appendf(sql, cap, pos, " WHERE ");
}

static uint64_t pg_record_count(const void *ctx)
{
    const PgStoreCtx *c = (const PgStoreCtx *)ctx;
    PGresult *res;
    uint64_t cnt = 0;

    if (c == NULL || !pgc_ready(c->client) || c->count_sql == NULL) {
        return 0;
    }
    res = pgc_exec(c->client, c->count_sql);
    if (res == NULL) {
        return 0;
    }
    if (pgc_result_status(c->client, res) == IBMI_PG_RES_TUPLES_OK
            && pgc_ntuples(c->client, res) == 1) {
        const char *v = pgc_getvalue(c->client, res, 0, 0);
        if (v != NULL) {
            cnt = strtoull(v, NULL, 10);
        }
    }
    pgc_clear(c->client, res);
    return cnt;
}

static int pg_ensure_prefetch_alloc(PgStoreCtx *c)
{
    if (c->prefetch_recs == NULL) {
        c->prefetch_recs = malloc((size_t)PG_RLA_PREFETCH_BATCH * c->layout.record_length);
        if (c->prefetch_recs == NULL) {
            return -1;
        }
    }
    if (c->layout.key_count > 0u && c->prefetch_keys == NULL) {
        c->prefetch_keys = calloc((size_t)PG_RLA_PREFETCH_BATCH * c->layout.key_count,
                                  sizeof(char *));
        if (c->prefetch_keys == NULL) {
            return -1;
        }
    }
    return 0;
}

static IbmiStoreStatus pg_load_prefetch_from_res(PgStoreCtx *c, PGresult *res,
                                                 int reverse, size_t batch_limit,
                                                 char *const *eq_vals,
                                                 size_t eq_nkeys)
{
    int nrows = pgc_ntuples(c->client, res);
    int r;
    size_t i;

    pg_prefetch_invalidate(c);
    if (nrows < 0) nrows = 0;
    if ((size_t)nrows > PG_RLA_PREFETCH_BATCH) {
        nrows = (int)PG_RLA_PREFETCH_BATCH;
    }
    if (nrows > 0 && pg_ensure_prefetch_alloc(c) != 0) {
        return IBMI_STORE_IO_ERROR;
    }
    for (r = 0; r < nrows; r++) {
        uint8_t *dst = c->prefetch_recs + (size_t)r * c->layout.record_length;
        int64_t rrn = 0;
        if (pg_unpack_result_row(c, res, r, &rrn, dst) != 0) {
            c->prefetch_count = (size_t)r;
            pg_prefetch_invalidate(c);
            return IBMI_STORE_IO_ERROR;
        }
        c->prefetch_rrns[r] = rrn;
        if (c->layout.key_count > 0u) {
            if (pg_decode_key_vals_from_record(
                    &c->layout, dst,
                    c->prefetch_keys + (size_t)r * c->layout.key_count) != 0) {
                c->prefetch_count = (size_t)r;
                pg_prefetch_invalidate(c);
                return IBMI_STORE_IO_ERROR;
            }
        }
    }
    c->prefetch_count = (size_t)nrows;
    c->prefetch_idx = 0u;
    c->prefetch_dir = reverse ? -1 : 1;
    c->prefetch_eof = ((size_t)nrows < batch_limit) ? 1 : 0;
    c->prefetch_tx_epoch = c->client->tx_epoch;
    if (eq_vals != NULL && eq_nkeys > 0u) {
        c->prefetch_has_eq = 1;
        c->prefetch_eq_nkeys = eq_nkeys;
        for (i = 0u; i < eq_nkeys; i++) {
            c->prefetch_eq_vals[i] = pg_strdup_local(eq_vals[i]);
        }
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_setll(void *ctx, const uint8_t *key, size_t key_size)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char *kvals[IBMI_STORE_MAX_KEYS];
    size_t nk = 0u;
    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (c->layout.key_count == 0u
            || pg_decode_key_vals(&c->layout, key, key_size, kvals, &nk) != 0) {
        return IBMI_STORE_BAD_KEY;
    }
    pg_set_bound_vals(c, kvals, nk);
    c->pos = PG_POS_BEFORE_KEY;
    c->current_valid = 0;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_setll_probe(void *ctx, const uint8_t *key, size_t key_size,
                                      int *found_out, int *equal_out)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char *kvals[IBMI_STORE_MAX_KEYS];
    const char *pvals[IBMI_STORE_MAX_KEYS];
    size_t nk = 0u, i, pos = 0u;
    size_t limit;
    char *sql;
    PGresult *res;
    int st;

    if (found_out != NULL) *found_out = 0;
    if (equal_out != NULL) *equal_out = 0;
    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (c->layout.key_count == 0u
            || pg_decode_key_vals(&c->layout, key, key_size, kvals, &nk) != 0) {
        return IBMI_STORE_BAD_KEY;
    }
    pg_set_bound_vals(c, kvals, nk);
    c->pos = PG_POS_BEFORE_KEY;
    c->current_valid = 0;

    /* Adaptive UF prefetch: INPUT files always prime 256 rows; UPDATE (UF)
     * files probe LIMIT 1 until non-locking (N) reads are used on this handle
     * so locking SETLL + READE + UPDATE loops waste 0 rows while READ(N) loops
     * stream 256-row batches. */
    limit = (c->mode == IBMI_STORE_INPUT || c->next_no_lock || c->no_lock_seen)
            ? PG_RLA_PREFETCH_BATCH : 1u;
    sql = c->sql_scratch;
    if (sql == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    {
        int has_where = 0;
        if (buf_appendf(sql, c->sql_scratch_cap, &pos,
                        "SELECT %s FROM \"%s\".\"%s\"",
                        c->select_list, c->schema, c->table) != 0) {
            return IBMI_STORE_IO_ERROR;
        }
        if (c->so_where != NULL && c->so_where[0] != '\0') {
            if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                    || buf_appendf(sql, c->sql_scratch_cap, &pos, "(%s)", c->so_where) != 0) {
                return IBMI_STORE_IO_ERROR;
            }
        }
        if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                || pg_append_key_cmp(c, nk, 0, 0, 1, 1u, sql, c->sql_scratch_cap, &pos) != 0
                || buf_appendf(sql, c->sql_scratch_cap, &pos, " ORDER BY %s LIMIT %zu",
                               c->order_asc, limit) != 0) {
            return IBMI_STORE_IO_ERROR;
        }
    }
    for (i = 0u; i < nk; i++) {
        pvals[i] = c->bound_vals[i];
    }
    res = pgc_exec_params(c->client, sql, (int)nk, pvals);
    if (res == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    st = pgc_result_status(c->client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
        pgc_clear(c->client, res);
        return err_rc;
    }
    {
        IbmiStoreStatus lrc = pg_load_prefetch_from_res(c, res, 0, limit, NULL, 0u);
        pgc_clear(c->client, res);
        if (lrc != IBMI_STORE_OK) {
            return lrc;
        }
        if (c->prefetch_count > 0u) {
            if (found_out != NULL) *found_out = 1;
            if (equal_out != NULL) {
                *equal_out = pg_key_vals_equal(c->prefetch_keys, c->bound_vals, nk);
            }
        }
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_setgt(void *ctx, const uint8_t *key, size_t key_size)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char *kvals[IBMI_STORE_MAX_KEYS];
    size_t nk = 0u;
    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (c->layout.key_count == 0u
            || pg_decode_key_vals(&c->layout, key, key_size, kvals, &nk) != 0) {
        return IBMI_STORE_BAD_KEY;
    }
    pg_set_bound_vals(c, kvals, nk);
    c->pos = PG_POS_AFTER_KEY;
    c->current_valid = 0;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_setgt_probe(void *ctx, const uint8_t *key, size_t key_size,
                                      int *found_out)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char *kvals[IBMI_STORE_MAX_KEYS];
    const char *pvals[IBMI_STORE_MAX_KEYS];
    size_t nk = 0u, i, pos = 0u;
    size_t limit;
    char *sql;
    PGresult *res;
    int st;

    if (found_out != NULL) *found_out = 0;
    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (c->layout.key_count == 0u
            || pg_decode_key_vals(&c->layout, key, key_size, kvals, &nk) != 0) {
        return IBMI_STORE_BAD_KEY;
    }
    pg_set_bound_vals(c, kvals, nk);
    c->pos = PG_POS_AFTER_KEY;
    c->current_valid = 0;

    limit = (c->mode == IBMI_STORE_INPUT || c->next_no_lock || c->no_lock_seen)
            ? PG_RLA_PREFETCH_BATCH : 1u;
    sql = c->sql_scratch;
    if (sql == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    {
        int has_where = 0;
        if (buf_appendf(sql, c->sql_scratch_cap, &pos,
                        "SELECT %s FROM \"%s\".\"%s\"",
                        c->select_list, c->schema, c->table) != 0) {
            return IBMI_STORE_IO_ERROR;
        }
        if (c->so_where != NULL && c->so_where[0] != '\0') {
            if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                    || buf_appendf(sql, c->sql_scratch_cap, &pos, "(%s)", c->so_where) != 0) {
                return IBMI_STORE_IO_ERROR;
            }
        }
        if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                || pg_append_key_cmp(c, nk, 0, 0, 0, 1u, sql, c->sql_scratch_cap, &pos) != 0
                || buf_appendf(sql, c->sql_scratch_cap, &pos, " ORDER BY %s LIMIT %zu",
                               c->order_asc, limit) != 0) {
            return IBMI_STORE_IO_ERROR;
        }
    }
    for (i = 0u; i < nk; i++) {
        pvals[i] = c->bound_vals[i];
    }
    res = pgc_exec_params(c->client, sql, (int)nk, pvals);
    if (res == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    st = pgc_result_status(c->client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
        pgc_clear(c->client, res);
        return err_rc;
    }
    {
        IbmiStoreStatus lrc = pg_load_prefetch_from_res(c, res, 0, limit, NULL, 0u);
        pgc_clear(c->client, res);
        if (lrc != IBMI_STORE_OK) {
            return lrc;
        }
        if (found_out != NULL && c->prefetch_count > 0u) {
            *found_out = 1;
        }
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_setgt_high(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (c->layout.key_count == 0u) {
        return IBMI_STORE_BAD_KEY;
    }
    c->pos = PG_POS_END;
    c->current_valid = 0;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_seek_end(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->pos = PG_POS_END;
    c->current_valid = 0;
    c->update_eligible = 0;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_rewind(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->pos = PG_POS_START;
    c->current_valid = 0;
    c->update_eligible = 0;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_deliver_prefetched(PgStoreCtx *c,
                                             char *const *eq_vals,
                                             size_t eq_nkeys,
                                             uint8_t *record,
                                             uint64_t *ordinal)
{
    size_t idx = c->prefetch_idx;
    char **row_keys = (c->layout.key_count > 0u)
                      ? (c->prefetch_keys + idx * c->layout.key_count)
                      : NULL;
    int64_t rrn = c->prefetch_rrns[idx];

    /* READE / READPE: do not advance cursor if next/prev key differs. */
    if (eq_vals != NULL && eq_nkeys > 0u && row_keys != NULL
            && !pg_key_vals_equal(row_keys, eq_vals, eq_nkeys)) {
        return IBMI_STORE_EOF;
    }
    /* Zero-allocation hot path: copy record bytes, defer cursor key materialization. */
    memcpy(record, c->prefetch_recs + idx * c->layout.record_length,
           c->layout.record_length);
    if (c->layout.key_count > 0u && row_keys != NULL) {
        c->cursor_keys_in_prefetch = 1;
        c->cursor_prefetch_idx = idx;
    }
    c->prefetch_idx++;
    c->pos = PG_POS_AT_ROW;
    c->cursor_rrn = rrn;
    c->current_rrn = rrn;
    c->current_valid = 1;
    c->update_eligible = 0;
    if (ordinal != NULL) {
        *ordinal = rrn > 0 ? (uint64_t)(rrn - 1) : 0u;
    }
    return IBMI_STORE_OK;
}

/* Savepoint helpers protecting active PostgreSQL transactions (STRCMTCTL or
 * open non-HOLD SQL cursors) from 25P02 transaction poisoning when RLA FOR
 * UPDATE NOWAIT hits 55P03 (lock_not_available), cross-mode advisory lock
 * contention, or constraint errors on WRITE/UPDATE/DELETE. */
static int pg_rla_sp_begin(PgStoreCtx *c)
{
    PGresult *sp;
    int ok;
    if (c == NULL || c->client == NULL
            || !(c->client->in_tx || c->client->cursor_tx_depth > 0)) {
        return 0;
    }
    sp = pgc_exec(c->client, "SAVEPOINT ibmi_rla_sp");
    ok = (sp != NULL && pgc_result_status(c->client, sp) == IBMI_PG_RES_COMMAND_OK);
    if (sp != NULL) {
        pgc_clear(c->client, sp);
    }
    return ok;
}

static void pg_rla_sp_abort(PgStoreCtx *c, int sp_active)
{
    PGresult *r;
    if (!sp_active || c == NULL || c->client == NULL) {
        return;
    }
    r = pgc_exec(c->client, "ROLLBACK TO SAVEPOINT ibmi_rla_sp");
    if (r != NULL) {
        pgc_clear(c->client, r);
    }
    r = pgc_exec(c->client, "RELEASE SAVEPOINT ibmi_rla_sp");
    if (r != NULL) {
        pgc_clear(c->client, r);
    }
}

static void pg_rla_sp_release(PgStoreCtx *c, int sp_active)
{
    PGresult *r;
    if (!sp_active || c == NULL || c->client == NULL) {
        return;
    }
    r = pgc_exec(c->client, "RELEASE SAVEPOINT ibmi_rla_sp");
    if (r != NULL) {
        pgc_clear(c->client, r);
    }
}

static IbmiStoreStatus pg_read_step(PgStoreCtx *c, int reverse,
                                    char *const *eq_vals, size_t eq_nkeys,
                                    uint8_t *record, size_t cap,
                                    uint64_t *ordinal)
{
    char *sql;
    char rrn_str[32];
    const char *pvals[IBMI_STORE_MAX_KEYS * 2 + 2];
    size_t nparams = 0u, i, pos = 0u;
    const char *lock_clause = "";
    int keyed;
    int no_lock;
    int can_prefetch;
    int has_where = 0;
    int use_tx_lock = 0;
    int sp_active = 0;
    size_t batch_limit;
    PGresult *res;
    int st;
    int64_t rrn = 0;

    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    no_lock = c->next_no_lock;
    c->next_no_lock = 0;
    pg_release_advisory_lock(c);
    c->update_eligible = 0;
    c->update_eligible_tx = 0;
    if (record == NULL || cap < c->layout.record_length) {
        return IBMI_STORE_BAD_KEY;
    }
    if (!reverse && c->pos == PG_POS_END) {
        return IBMI_STORE_EOF;
    }
    if (reverse && c->pos == PG_POS_START) {
        return IBMI_STORE_BOF;
    }

    if (c->prefetch_dir != 0 && c->prefetch_tx_epoch != c->client->tx_epoch) {
        pg_prefetch_invalidate(c);
    }
    can_prefetch = (c->mode == IBMI_STORE_INPUT || no_lock != 0);
    if (can_prefetch && c->prefetch_dir == (reverse ? -1 : 1)) {
        int eq_ok = 1;
        if (c->prefetch_has_eq) {
            eq_ok = (eq_vals != NULL && eq_nkeys == c->prefetch_eq_nkeys
                     && pg_key_vals_equal(c->prefetch_eq_vals, eq_vals, eq_nkeys));
        }
        if (eq_ok) {
            if (c->prefetch_idx < c->prefetch_count) {
                return pg_deliver_prefetched(c, eq_vals, eq_nkeys, record, ordinal);
            }
            if (c->prefetch_eof) {
                if (eq_vals == NULL) {
                    c->pos = reverse ? PG_POS_START : PG_POS_END;
                    c->current_valid = 0;
                }
                return reverse ? (eq_vals != NULL ? IBMI_STORE_EOF : IBMI_STORE_BOF)
                               : IBMI_STORE_EOF;
            }
        }
    }
    pg_prefetch_invalidate(c);

    keyed = (c->layout.key_count > 0u);
    use_tx_lock = (c->mode == IBMI_STORE_UPDATE && !no_lock && c->client->in_tx);
    if (use_tx_lock) {
        lock_clause = " FOR UPDATE NOWAIT";
    }
    batch_limit = can_prefetch ? PG_RLA_PREFETCH_BATCH : 1u;

    sql = c->sql_scratch;
    if (sql == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    if (buf_appendf(sql, c->sql_scratch_cap, &pos,
                    "SELECT %s FROM \"%s\".\"%s\"",
                    c->select_list, c->schema, c->table) != 0) {
        return IBMI_STORE_IO_ERROR;
    }
    if (c->so_where != NULL && c->so_where[0] != '\0') {
        if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                || buf_appendf(sql, c->sql_scratch_cap, &pos, "(%s)", c->so_where) != 0) {
            return IBMI_STORE_IO_ERROR;
        }
    }

    /* Position predicate */
    if (!reverse) {
        if (c->pos == PG_POS_START) {
            /* No cursor bound */
        } else if (c->pos == PG_POS_AT_ROW) {
            snprintf(rrn_str, sizeof(rrn_str), "%" PRId64, c->cursor_rrn);
            if (keyed) {
                if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                        || pg_append_key_cmp(c, c->layout.key_count, 1, 0, 0,
                                             nparams + 1u, sql, c->sql_scratch_cap, &pos) != 0) {
                    return IBMI_STORE_IO_ERROR;
                }
                for (i = 0u; i < c->layout.key_count; i++) {
                    pvals[nparams++] = c->cursor_key_vals[i];
                }
                pvals[nparams++] = rrn_str;
            } else {
                if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                        || buf_appendf(sql, c->sql_scratch_cap, &pos, "rrn > $%zu",
                                       nparams + 1u) != 0) {
                    return IBMI_STORE_IO_ERROR;
                }
                pvals[nparams++] = rrn_str;
            }
        } else if (c->pos == PG_POS_BEFORE_KEY) {
            if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                    || pg_append_key_cmp(c, c->bound_nkeys, 0, 0, 1,
                                         nparams + 1u, sql, c->sql_scratch_cap, &pos) != 0) {
                return IBMI_STORE_IO_ERROR;
            }
            for (i = 0u; i < c->bound_nkeys; i++) {
                pvals[nparams++] = c->bound_vals[i];
            }
        } else { /* PG_POS_AFTER_KEY */
            if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                    || pg_append_key_cmp(c, c->bound_nkeys, 0, 0, 0,
                                         nparams + 1u, sql, c->sql_scratch_cap, &pos) != 0) {
                return IBMI_STORE_IO_ERROR;
            }
            for (i = 0u; i < c->bound_nkeys; i++) {
                pvals[nparams++] = c->bound_vals[i];
            }
        }
    } else {
        if (c->pos == PG_POS_END) {
            /* No cursor bound */
        } else if (c->pos == PG_POS_AT_ROW) {
            snprintf(rrn_str, sizeof(rrn_str), "%" PRId64, c->cursor_rrn);
            if (keyed) {
                if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                        || pg_append_key_cmp(c, c->layout.key_count, 1, 1, 0,
                                             nparams + 1u, sql, c->sql_scratch_cap, &pos) != 0) {
                    return IBMI_STORE_IO_ERROR;
                }
                for (i = 0u; i < c->layout.key_count; i++) {
                    pvals[nparams++] = c->cursor_key_vals[i];
                }
                pvals[nparams++] = rrn_str;
            } else {
                if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                        || buf_appendf(sql, c->sql_scratch_cap, &pos, "rrn < $%zu",
                                       nparams + 1u) != 0) {
                    return IBMI_STORE_IO_ERROR;
                }
                pvals[nparams++] = rrn_str;
            }
        } else if (c->pos == PG_POS_BEFORE_KEY) {
            if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                    || pg_append_key_cmp(c, c->bound_nkeys, 0, 1, 0,
                                         nparams + 1u, sql, c->sql_scratch_cap, &pos) != 0) {
                return IBMI_STORE_IO_ERROR;
            }
            for (i = 0u; i < c->bound_nkeys; i++) {
                pvals[nparams++] = c->bound_vals[i];
            }
        } else { /* PG_POS_AFTER_KEY */
            if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                    || pg_append_key_cmp(c, c->bound_nkeys, 0, 1, 1,
                                         nparams + 1u, sql, c->sql_scratch_cap, &pos) != 0) {
                return IBMI_STORE_IO_ERROR;
            }
            for (i = 0u; i < c->bound_nkeys; i++) {
                pvals[nparams++] = c->bound_vals[i];
            }
        }
    }

    /* READE / READPE equality filter pushed directly into PostgreSQL index scan! */
    if (eq_vals != NULL && eq_nkeys > 0u) {
        for (i = 0u; i < eq_nkeys; i++) {
            if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                    || buf_appendf(sql, c->sql_scratch_cap, &pos, "%s = $%zu",
                                   c->key_col_expr[i], nparams + 1u) != 0) {
                return IBMI_STORE_IO_ERROR;
            }
            pvals[nparams++] = eq_vals[i];
        }
    }

    if (buf_appendf(sql, c->sql_scratch_cap, &pos, " ORDER BY %s LIMIT %zu%s",
                    reverse ? c->order_desc : c->order_asc,
                    batch_limit, lock_clause) != 0) {
        return IBMI_STORE_IO_ERROR;
    }

    if (use_tx_lock) {
        sp_active = pg_rla_sp_begin(c);
    }
    res = pgc_exec_params(c->client, sql, (int)nparams,
                          nparams > 0u ? pvals : NULL);
    if (res == NULL) {
        pg_rla_sp_abort(c, sp_active);
        return IBMI_STORE_IO_ERROR;
    }
    st = pgc_result_status(c->client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
        pgc_clear(c->client, res);
        pg_rla_sp_abort(c, sp_active);
        return err_rc;
    }
    if (pgc_ntuples(c->client, res) == 0) {
        pgc_clear(c->client, res);
        pg_rla_sp_release(c, sp_active);
        if (eq_vals == NULL) {
            c->pos = reverse ? PG_POS_START : PG_POS_END;
            c->current_valid = 0;
        }
        return (reverse && eq_vals == NULL) ? IBMI_STORE_BOF : IBMI_STORE_EOF;
    }

    if (can_prefetch) {
        IbmiStoreStatus lrc = pg_load_prefetch_from_res(c, res, reverse,
                                                        batch_limit,
                                                        eq_vals, eq_nkeys);
        pgc_clear(c->client, res);
        pg_rla_sp_release(c, sp_active);
        if (lrc != IBMI_STORE_OK) {
            return lrc;
        }
        return pg_deliver_prefetched(c, eq_vals, eq_nkeys, record, ordinal);
    }

    /* Single-row locked / UPDATE path: acquire lock BEFORE unpacking into
     * caller's record buffer or mutating c->cursor_key_vals so IBMI_STORE_LOCKED
     * leaves both the caller's buffer and cursor position 100% untouched. */
    {
        const char *rrn_s = pgc_getvalue(c->client, res, 0, 0);
        if (rrn_s == NULL) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            return IBMI_STORE_IO_ERROR;
        }
        rrn = strtoll(rrn_s, NULL, 10);
    }

    if (use_tx_lock && rrn > 0) {
        int acquired = 0;
        if (ibmi_pg_advisory_xact_lock_rrn(c->client, c->schema, c->table,
                                           (uint64_t)rrn, &acquired,
                                           NULL, 0) != 0) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_IO_ERROR;
        }
        if (!acquired) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_LOCKED;
        }
    } else if (c->mode == IBMI_STORE_UPDATE && !no_lock && !c->client->in_tx && rrn > 0) {
        int acquired = 0;
        if (ibmi_pg_advisory_lock_rrn(c->client, c->schema, c->table,
                                      (uint64_t)rrn, 0, &acquired,
                                      NULL, 0) != 0) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_IO_ERROR;
        }
        if (!acquired) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_LOCKED;
        }
        c->has_locked_rrn = 1;
        c->locked_rrn = (uint64_t)rrn;
    }

    if (pg_unpack_result_row(c, res, 0, &rrn, record) != 0) {
        pgc_clear(c->client, res);
        pg_rla_sp_abort(c, sp_active);
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    pgc_clear(c->client, res);
    pg_rla_sp_release(c, sp_active);

    if (keyed) {
        char *row_k[IBMI_STORE_MAX_KEYS];
        if (pg_decode_key_vals_from_record(&c->layout, record, row_k) != 0) {
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        if (pg_set_cursor_key_vals(c, row_k) != 0) {
            pg_free_str_array(row_k, c->layout.key_count);
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        pg_free_str_array(row_k, c->layout.key_count);
    }

    c->pos = PG_POS_AT_ROW;
    c->cursor_rrn = rrn;
    c->current_rrn = rrn;
    c->current_valid = 1;
    c->update_eligible = (c->mode == IBMI_STORE_UPDATE && !no_lock) ? 1 : 0;
    c->update_eligible_tx = (c->update_eligible && use_tx_lock) ? 1 : 0;
    c->lock_tx_epoch = c->client->tx_epoch;
    if (ordinal != NULL) {
        *ordinal = rrn > 0 ? (uint64_t)(rrn - 1) : 0u;
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_read(void *ctx, uint8_t *record,
                               size_t record_capacity, uint64_t *ordinal)
{
    return pg_read_step((PgStoreCtx *)ctx, 0, NULL, 0u,
                        record, record_capacity, ordinal);
}

static IbmiStoreStatus pg_readp(void *ctx, uint8_t *record,
                                size_t record_capacity, uint64_t *ordinal)
{
    return pg_read_step((PgStoreCtx *)ctx, 1, NULL, 0u,
                        record, record_capacity, ordinal);
}

static IbmiStoreStatus pg_chain(void *ctx, const uint8_t *key, size_t key_size,
                                uint8_t *record, size_t record_capacity,
                                uint64_t *ordinal)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char *kvals[IBMI_STORE_MAX_KEYS];
    const char *pvals[IBMI_STORE_MAX_KEYS];
    size_t nk = 0u, i, pos = 0u;
    char *sql;
    const char *lock_clause = "";
    int no_lock;
    int has_where = 0;
    int use_tx_lock = 0;
    int sp_active = 0;
    PGresult *res;
    int st;
    int64_t rrn = 0;

    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    no_lock = c->next_no_lock;
    c->next_no_lock = 0;
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (record == NULL || record_capacity < c->layout.record_length) {
        return IBMI_STORE_BAD_KEY;
    }
    if (c->layout.key_count == 0u
            || pg_decode_key_vals(&c->layout, key, key_size, kvals, &nk) != 0) {
        return IBMI_STORE_BAD_KEY;
    }
    use_tx_lock = (c->mode == IBMI_STORE_UPDATE && !no_lock && c->client->in_tx);
    if (use_tx_lock) {
        lock_clause = " FOR UPDATE NOWAIT";
    }
    sql = c->sql_scratch;
    if (sql == NULL) {
        pg_free_str_array(kvals, nk);
        return IBMI_STORE_IO_ERROR;
    }
    if (buf_appendf(sql, c->sql_scratch_cap, &pos,
                    "SELECT %s FROM \"%s\".\"%s\"",
                    c->select_list, c->schema, c->table) != 0) {
        pg_free_str_array(kvals, nk);
        return IBMI_STORE_IO_ERROR;
    }
    if (c->so_where != NULL && c->so_where[0] != '\0') {
        if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                || buf_appendf(sql, c->sql_scratch_cap, &pos, "(%s)", c->so_where) != 0) {
            pg_free_str_array(kvals, nk);
            return IBMI_STORE_IO_ERROR;
        }
    }
    for (i = 0u; i < nk; i++) {
        if (pg_append_where_sep(sql, c->sql_scratch_cap, &pos, &has_where) != 0
                || buf_appendf(sql, c->sql_scratch_cap, &pos, "%s = $%zu",
                               c->key_col_expr[i], i + 1u) != 0) {
            pg_free_str_array(kvals, nk);
            return IBMI_STORE_IO_ERROR;
        }
        pvals[i] = kvals[i];
    }
    if (buf_appendf(sql, c->sql_scratch_cap, &pos, " ORDER BY %s LIMIT 1%s",
                    c->order_asc, lock_clause) != 0) {
        pg_free_str_array(kvals, nk);
        return IBMI_STORE_IO_ERROR;
    }
    if (use_tx_lock) {
        sp_active = pg_rla_sp_begin(c);
    }
    res = pgc_exec_params(c->client, sql, (int)nk, pvals);
    pg_free_str_array(kvals, nk);
    if (res == NULL) {
        pg_rla_sp_abort(c, sp_active);
        return IBMI_STORE_IO_ERROR;
    }
    st = pgc_result_status(c->client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
        pgc_clear(c->client, res);
        pg_rla_sp_abort(c, sp_active);
        return err_rc;
    }
    if (pgc_ntuples(c->client, res) == 0) {
        pgc_clear(c->client, res);
        pg_rla_sp_release(c, sp_active);
        c->current_valid = 0;
        c->update_eligible = 0;
        c->update_eligible_tx = 0;
        return IBMI_STORE_NOT_FOUND;
    }
    {
        const char *rrn_s = pgc_getvalue(c->client, res, 0, 0);
        if (rrn_s == NULL) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            return IBMI_STORE_IO_ERROR;
        }
        rrn = strtoll(rrn_s, NULL, 10);
    }

    if (use_tx_lock && rrn > 0) {
        int acquired = 0;
        if (ibmi_pg_advisory_xact_lock_rrn(c->client, c->schema, c->table,
                                           (uint64_t)rrn, &acquired,
                                           NULL, 0) != 0) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_IO_ERROR;
        }
        if (!acquired) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_LOCKED;
        }
    } else if (c->mode == IBMI_STORE_UPDATE && !no_lock && !c->client->in_tx && rrn > 0) {
        int acquired = 0;
        if (ibmi_pg_advisory_lock_rrn(c->client, c->schema, c->table,
                                      (uint64_t)rrn, 0, &acquired,
                                      NULL, 0) != 0) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_IO_ERROR;
        }
        if (!acquired) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_LOCKED;
        }
        c->has_locked_rrn = 1;
        c->locked_rrn = (uint64_t)rrn;
    }

    if (pg_unpack_result_row(c, res, 0, &rrn, record) != 0) {
        pgc_clear(c->client, res);
        pg_rla_sp_abort(c, sp_active);
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    pgc_clear(c->client, res);
    pg_rla_sp_release(c, sp_active);

    {
        char *row_k[IBMI_STORE_MAX_KEYS];
        if (pg_decode_key_vals_from_record(&c->layout, record, row_k) != 0) {
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        if (pg_set_cursor_key_vals(c, row_k) != 0) {
            pg_free_str_array(row_k, c->layout.key_count);
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        pg_free_str_array(row_k, c->layout.key_count);
    }

    c->pos = PG_POS_AT_ROW;
    c->cursor_rrn = rrn;
    c->current_rrn = rrn;
    c->current_valid = 1;
    c->update_eligible = (c->mode == IBMI_STORE_UPDATE && !no_lock) ? 1 : 0;
    c->update_eligible_tx = (c->update_eligible && use_tx_lock) ? 1 : 0;
    c->lock_tx_epoch = c->client->tx_epoch;
    if (ordinal != NULL) {
        *ordinal = rrn > 0 ? (uint64_t)(rrn - 1) : 0u;
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_chain_rrn(void *ctx, uint64_t rrn_arg,
                                    uint8_t *record, size_t record_capacity,
                                    uint64_t *ordinal)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    const char *sql;
    char rrn_str[32];
    const char *pvals[1];
    int no_lock;
    int use_tx_lock = 0;
    int sp_active = 0;
    PGresult *res;
    int st;
    int64_t rrn = 0;

    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    no_lock = c->next_no_lock;
    c->next_no_lock = 0;
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (record == NULL || record_capacity < c->layout.record_length) {
        return IBMI_STORE_BAD_KEY;
    }
    if (rrn_arg == 0u) {
        c->current_valid = 0;
        return IBMI_STORE_NOT_FOUND;
    }
    use_tx_lock = (c->mode == IBMI_STORE_UPDATE && !no_lock && c->client->in_tx);
    sql = use_tx_lock ? c->chain_rrn_lock_sql : c->chain_rrn_sql;
    if (sql == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    snprintf(rrn_str, sizeof(rrn_str), "%" PRIu64, rrn_arg);
    pvals[0] = rrn_str;
    if (use_tx_lock) {
        sp_active = pg_rla_sp_begin(c);
    }
    res = pgc_exec_params(c->client, sql, 1, pvals);
    if (res == NULL) {
        pg_rla_sp_abort(c, sp_active);
        return IBMI_STORE_IO_ERROR;
    }
    st = pgc_result_status(c->client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
        pgc_clear(c->client, res);
        pg_rla_sp_abort(c, sp_active);
        return err_rc;
    }
    if (pgc_ntuples(c->client, res) == 0) {
        pgc_clear(c->client, res);
        pg_rla_sp_release(c, sp_active);
        c->current_valid = 0;
        c->update_eligible = 0;
        c->update_eligible_tx = 0;
        return IBMI_STORE_NOT_FOUND;
    }
    {
        const char *rrn_s = pgc_getvalue(c->client, res, 0, 0);
        if (rrn_s == NULL) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            return IBMI_STORE_IO_ERROR;
        }
        rrn = strtoll(rrn_s, NULL, 10);
    }

    if (use_tx_lock && rrn > 0) {
        int acquired = 0;
        if (ibmi_pg_advisory_xact_lock_rrn(c->client, c->schema, c->table,
                                           (uint64_t)rrn, &acquired,
                                           NULL, 0) != 0) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_IO_ERROR;
        }
        if (!acquired) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_LOCKED;
        }
    } else if (c->mode == IBMI_STORE_UPDATE && !no_lock && !c->client->in_tx && rrn > 0) {
        int acquired = 0;
        if (ibmi_pg_advisory_lock_rrn(c->client, c->schema, c->table,
                                      (uint64_t)rrn, 0, &acquired,
                                      NULL, 0) != 0) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_IO_ERROR;
        }
        if (!acquired) {
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            c->current_valid = 0;
            c->update_eligible = 0;
            c->update_eligible_tx = 0;
            return IBMI_STORE_LOCKED;
        }
        c->has_locked_rrn = 1;
        c->locked_rrn = (uint64_t)rrn;
    }

    if (pg_unpack_result_row(c, res, 0, &rrn, record) != 0) {
        pgc_clear(c->client, res);
        pg_rla_sp_abort(c, sp_active);
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    pgc_clear(c->client, res);
    pg_rla_sp_release(c, sp_active);

    if (c->layout.key_count > 0u) {
        char *row_k[IBMI_STORE_MAX_KEYS];
        if (pg_decode_key_vals_from_record(&c->layout, record, row_k) != 0) {
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        if (pg_set_cursor_key_vals(c, row_k) != 0) {
            pg_free_str_array(row_k, c->layout.key_count);
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        pg_free_str_array(row_k, c->layout.key_count);
    }

    c->pos = PG_POS_AT_ROW;
    c->cursor_rrn = rrn;
    c->current_rrn = rrn;
    c->current_valid = 1;
    c->update_eligible = (c->mode == IBMI_STORE_UPDATE && !no_lock) ? 1 : 0;
    c->update_eligible_tx = (c->update_eligible && use_tx_lock) ? 1 : 0;
    c->lock_tx_epoch = c->client->tx_epoch;
    if (ordinal != NULL) {
        *ordinal = rrn > 0 ? (uint64_t)(rrn - 1) : 0u;
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_group_read(void *ctx, const uint8_t *key,
                                     size_t key_size, uint8_t *record,
                                     size_t record_capacity,
                                     uint64_t *ordinal, int reverse)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char *kvals[IBMI_STORE_MAX_KEYS];
    size_t nk = 0u;
    IbmiStoreStatus rc;

    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_OUTPUT) {
        return IBMI_STORE_NOT_OPEN;
    }
    if (c->layout.key_count == 0u
            || pg_decode_key_vals(&c->layout, key, key_size, kvals, &nk) != 0) {
        c->update_eligible = 0;
        return IBMI_STORE_BAD_KEY;
    }
    rc = pg_read_step(c, reverse, kvals, nk, record, record_capacity, ordinal);
    pg_free_str_array(kvals, nk);
    return rc;
}

static IbmiStoreStatus pg_reade(void *ctx, const uint8_t *key, size_t key_size,
                                uint8_t *record, size_t record_capacity,
                                uint64_t *ordinal)
{
    return pg_group_read(ctx, key, key_size, record, record_capacity, ordinal, 0);
}

static IbmiStoreStatus pg_readpe(void *ctx, const uint8_t *key, size_t key_size,
                                 uint8_t *record, size_t record_capacity,
                                 uint64_t *ordinal)
{
    return pg_group_read(ctx, key, key_size, record, record_capacity, ordinal, 1);
}

static IbmiStoreStatus pg_write(void *ctx, const uint8_t *record,
                                size_t record_size, uint64_t *ordinal)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char *proj_vals[IBMI_STORE_MAX_FIELDS];
    const char *pvals[IBMI_STORE_MAX_FIELDS];
    size_t i;
    PGresult *res;
    int st;
    int64_t rrn;

    if (c == NULL || !pgc_ready(c->client) || c->mode == IBMI_STORE_INPUT
            || c->layout.is_join) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    if (record == NULL || record_size != c->layout.record_length) {
        return IBMI_STORE_BAD_KEY;
    }
    if (c->insert_sql == NULL) {
        return IBMI_STORE_IO_ERROR;
    }
    if (pg_decode_projected_row(&c->layout, c->proj_cols, c->proj_col_count,
                                record, record_size, proj_vals) != 0) {
        return IBMI_STORE_IO_ERROR;
    }
    for (i = 0; i < c->proj_col_count; i++) {
        pvals[i] = proj_vals[i];
    }
    {
        int sp_active = pg_rla_sp_begin(c);
        res = pgc_exec_params(c->client, c->insert_sql, (int)c->proj_col_count, pvals);
        pg_free_projected_vals(proj_vals, c->proj_col_count);
        if (res == NULL) {
            pg_rla_sp_abort(c, sp_active);
            return IBMI_STORE_IO_ERROR;
        }
        st = pgc_result_status(c->client, res);
        if (st != IBMI_PG_RES_TUPLES_OK || pgc_ntuples(c->client, res) != 1) {
            IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            return err_rc;
        }
        rrn = strtoll(pgc_getvalue(c->client, res, 0, 0), NULL, 10);
        pgc_clear(c->client, res);
        pg_rla_sp_release(c, sp_active);
    }

    c->current_rrn = rrn;
    c->current_valid = 1;
    c->update_eligible = 0;
    c->update_eligible_tx = 0;
    if (ordinal != NULL) {
        *ordinal = rrn > 0 ? (uint64_t)(rrn - 1) : 0u;
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_update(void *ctx, const uint8_t *record,
                                 size_t record_size)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char rrn_str[32];
    char *proj_vals[IBMI_STORE_MAX_FIELDS];
    const char *pvals[IBMI_STORE_MAX_FIELDS + 1];
    size_t i;
    PGresult *res;
    int st;

    if (c == NULL || !pgc_ready(c->client) || c->mode != IBMI_STORE_UPDATE
            || c->layout.is_join) {
        return IBMI_STORE_NOT_OPEN;
    }
    if (c->update_eligible_tx && c->client->tx_epoch != c->lock_tx_epoch) {
        c->update_eligible = 0;
        c->update_eligible_tx = 0;
    }
    if (!c->current_valid || !c->update_eligible) {
        return IBMI_STORE_NOT_FOUND;
    }
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    c->update_eligible_tx = 0;
    if (record == NULL || record_size != c->layout.record_length) {
        pg_release_advisory_lock(c);
        return IBMI_STORE_BAD_KEY;
    }
    if (c->update_sql == NULL) {
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    if (pg_decode_projected_row(&c->layout, c->proj_cols, c->proj_col_count,
                                record, record_size, proj_vals) != 0) {
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    snprintf(rrn_str, sizeof(rrn_str), "%" PRId64, c->current_rrn);
    for (i = 0; i < c->proj_col_count; i++) {
        pvals[i] = proj_vals[i];
    }
    pvals[c->proj_col_count] = rrn_str;
    {
        int sp_active = pg_rla_sp_begin(c);
        res = pgc_exec_params(c->client, c->update_sql, (int)(1u + c->proj_col_count), pvals);
        pg_free_projected_vals(proj_vals, c->proj_col_count);
        if (res == NULL) {
            pg_rla_sp_abort(c, sp_active);
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        st = pgc_result_status(c->client, res);
        if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
            IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            pg_release_advisory_lock(c);
            return err_rc;
        }
        pgc_clear(c->client, res);
        pg_rla_sp_release(c, sp_active);
        pg_release_advisory_lock(c);
    }

    c->pos = PG_POS_AT_ROW;
    c->cursor_rrn = c->current_rrn;
    if (c->layout.key_count > 0u) {
        char *row_k[IBMI_STORE_MAX_KEYS];
        if (pg_decode_key_vals_from_record(&c->layout, record, row_k) == 0) {
            (void)pg_set_cursor_key_vals(c, row_k);
            pg_free_str_array(row_k, c->layout.key_count);
        }
    }
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_delete_rec(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    char rrn_str[32];
    const char *pvals[1];
    PGresult *res;
    int st;

    if (c == NULL || !pgc_ready(c->client) || c->mode != IBMI_STORE_UPDATE
            || c->layout.is_join) {
        return IBMI_STORE_NOT_OPEN;
    }
    if (c->update_eligible_tx && c->client->tx_epoch != c->lock_tx_epoch) {
        c->update_eligible = 0;
        c->update_eligible_tx = 0;
    }
    if (!c->current_valid || !c->update_eligible) {
        return IBMI_STORE_NOT_FOUND;
    }
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    c->update_eligible_tx = 0;
    if (c->delete_sql == NULL) {
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    snprintf(rrn_str, sizeof(rrn_str), "%" PRId64, c->current_rrn);
    pvals[0] = rrn_str;
    {
        int sp_active = pg_rla_sp_begin(c);
        res = pgc_exec_params(c->client, c->delete_sql, 1, pvals);
        if (res == NULL) {
            pg_rla_sp_abort(c, sp_active);
            pg_release_advisory_lock(c);
            return IBMI_STORE_IO_ERROR;
        }
        st = pgc_result_status(c->client, res);
        if (st != IBMI_PG_RES_COMMAND_OK && st != IBMI_PG_RES_TUPLES_OK) {
            IbmiStoreStatus err_rc = pg_classify_error(c->client, res);
            pgc_clear(c->client, res);
            pg_rla_sp_abort(c, sp_active);
            pg_release_advisory_lock(c);
            return err_rc;
        }
        pgc_clear(c->client, res);
        pg_rla_sp_release(c, sp_active);
        pg_release_advisory_lock(c);
    }
    c->current_valid = 0;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_unlock(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL || c->client == NULL) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_release_advisory_lock(c);
    c->update_eligible = 0;
    c->update_eligible_tx = 0;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_begin_tx(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL || !pgc_ready(c->client)) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_prefetch_invalidate(c);
    if (pg_exec_simple(c->client, "BEGIN", NULL, 0) != 0) {
        return IBMI_STORE_IO_ERROR;
    }
    c->client->in_tx = 1;
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_commit_tx(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL || !pgc_ready(c->client)) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    c->update_eligible_tx = 0;
    if (pg_exec_simple(c->client, "COMMIT", NULL, 0) != 0) {
        c->client->in_tx = 0;
        c->client->cursor_tx_depth = 0;
        c->client->tx_epoch++;
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    pg_release_advisory_lock(c);
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_rollback_tx(void *ctx)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL || !pgc_ready(c->client)) {
        return IBMI_STORE_NOT_OPEN;
    }
    pg_prefetch_invalidate(c);
    c->update_eligible = 0;
    c->update_eligible_tx = 0;
    if (pg_exec_simple(c->client, "ROLLBACK", NULL, 0) != 0) {
        c->client->in_tx = 0;
        c->client->cursor_tx_depth = 0;
        c->client->tx_epoch++;
        pg_release_advisory_lock(c);
        return IBMI_STORE_IO_ERROR;
    }
    pg_release_advisory_lock(c);
    return IBMI_STORE_OK;
}

static IbmiStoreStatus pg_set_no_lock(void *ctx, int no_lock)
{
    PgStoreCtx *c = (PgStoreCtx *)ctx;
    if (c == NULL) {
        return IBMI_STORE_NOT_OPEN;
    }
    c->next_no_lock = no_lock ? 1 : 0;
    if (no_lock) {
        c->no_lock_seen = 1;
    }
    return IBMI_STORE_OK;
}

static const IbmiStoreOps pg_store_ops = {
    .close        = pg_close,
    .layout       = pg_layout,
    .record_count = pg_record_count,
    .setll        = pg_setll,
    .setll_probe  = pg_setll_probe,
    .setgt        = pg_setgt,
    .setgt_probe  = pg_setgt_probe,
    .setgt_high   = pg_setgt_high,
    .seek_end     = pg_seek_end,
    .rewind       = pg_rewind,
    .read         = pg_read,
    .readp        = pg_readp,
    .chain        = pg_chain,
    .chain_rrn    = pg_chain_rrn,
    .reade        = pg_reade,
    .readpe       = pg_readpe,
    .write        = pg_write,
    .update       = pg_update,
    .delete_rec   = pg_delete_rec,
    .unlock       = pg_unlock,
    .begin_tx     = pg_begin_tx,
    .commit_tx    = pg_commit_tx,
    .rollback_tx  = pg_rollback_tx,
    .set_no_lock  = pg_set_no_lock
};

static int pg_ctx_build_sql_clauses(PgStoreCtx *ctx)
{
    size_t pos = 0u, i, j;
    ctx->select_list = malloc(8192u);
    ctx->order_asc = malloc(4096u);
    ctx->order_desc = malloc(4096u);
    if (ctx->select_list == NULL || ctx->order_asc == NULL || ctx->order_desc == NULL) {
        return -1;
    }
    if (buf_appendf(ctx->select_list, 8192u, &pos, "rrn") != 0) {
        return -1;
    }
    for (i = 0u; i < ctx->proj_col_count; i++) {
        if (buf_appendf(ctx->select_list, 8192u, &pos, ", \"%s\"",
                        ctx->proj_cols[i].col_name) != 0) {
            return -1;
        }
    }

    for (i = 0u; i < ctx->layout.key_count; i++) {
        size_t fi = ctx->layout.keys[i].field_index;
        char cname[IBMI_PG_MAX_IDENT];
        int cname_rc = ctx->layout.is_join
            ? pg_norm_ident(ctx->layout.fields[fi].name, cname, sizeof(cname))
            : pg_field_col_name(&ctx->layout, fi, cname, sizeof(cname));
        if (cname_rc != 0
                || pg_format_col_coll_expr(&ctx->layout.fields[fi], ctx->schema,
                                           cname, ctx->use_ebcdic37,
                                           ctx->key_col_expr[i],
                                           sizeof(ctx->key_col_expr[i])) != 0) {
            return -1;
        }
        ctx->key_proj_idx[i] = 0u;
        for (j = 0u; j < ctx->proj_col_count; j++) {
            if (ctx->proj_cols[j].field_index == fi) {
                ctx->key_proj_idx[i] = j;
                break;
            }
        }
    }

    pos = 0u;
    for (i = 0u; i < ctx->layout.key_count; i++) {
        if (buf_appendf(ctx->order_asc, 4096u, &pos, "%s%s %s",
                        i > 0u ? ", " : "",
                        ctx->key_col_expr[i],
                        ctx->layout.keys[i].descending ? "DESC" : "ASC") != 0) {
            return -1;
        }
    }
    if (buf_appendf(ctx->order_asc, 4096u, &pos, "%srrn ASC",
                    ctx->layout.key_count > 0u ? ", " : "") != 0) {
        return -1;
    }

    pos = 0u;
    for (i = 0u; i < ctx->layout.key_count; i++) {
        if (buf_appendf(ctx->order_desc, 4096u, &pos, "%s%s %s",
                        i > 0u ? ", " : "",
                        ctx->key_col_expr[i],
                        ctx->layout.keys[i].descending ? "ASC" : "DESC") != 0) {
            return -1;
        }
    }
    if (buf_appendf(ctx->order_desc, 4096u, &pos, "%srrn DESC",
                    ctx->layout.key_count > 0u ? ", " : "") != 0) {
        return -1;
    }

    /* Pre-build static hot-path SQL templates + reusable scratch buffer once at open.
     * Join Logical Files query their SQL JOIN view directly, which already embeds S/O WHERE. */
    if (ctx->layout.is_join) {
        ctx->so_where = calloc(1u, 1u);
        if (ctx->so_where == NULL) {
            return -1;
        }
    } else if (pg_build_so_where_alloc(&ctx->layout, ctx->schema, ctx->use_ebcdic37,
                                       &ctx->so_where) != 0) {
        return -1;
    }
    {
        size_t so_len = strlen(ctx->so_where);
        size_t count_cap = 256u + so_len;
        size_t chain_cap = 13200u + so_len;
        ctx->sql_scratch_cap = 16384u + so_len;
        ctx->count_sql = malloc(count_cap);
        ctx->insert_sql = malloc(16384u);
        ctx->update_sql = malloc(16384u);
        ctx->chain_rrn_sql = malloc(chain_cap);
        ctx->chain_rrn_lock_sql = malloc(chain_cap);
        ctx->delete_sql = malloc(256u);
        ctx->sql_scratch = malloc(ctx->sql_scratch_cap);
        if (ctx->count_sql == NULL || ctx->insert_sql == NULL || ctx->update_sql == NULL
                || ctx->chain_rrn_sql == NULL || ctx->chain_rrn_lock_sql == NULL
                || ctx->delete_sql == NULL || ctx->sql_scratch == NULL) {
            return -1;
        }
        if (ctx->so_where[0] != '\0') {
            snprintf(ctx->count_sql, count_cap,
                     "SELECT COUNT(*) FROM \"%s\".\"%s\" WHERE %s",
                     ctx->schema, ctx->table, ctx->so_where);
        } else {
            snprintf(ctx->count_sql, count_cap,
                     "SELECT COUNT(*) FROM \"%s\".\"%s\"",
                     ctx->schema, ctx->table);
        }
        if (pg_build_insert_sql(ctx->schema, ctx->table, ctx->proj_cols,
                                ctx->proj_col_count, 1, ctx->insert_sql, 16384u) != 0
                || pg_build_update_sql(ctx->schema, ctx->table, ctx->proj_cols,
                                       ctx->proj_col_count, ctx->update_sql, 16384u) != 0) {
            return -1;
        }
        if (ctx->so_where[0] != '\0') {
            snprintf(ctx->chain_rrn_sql, chain_cap,
                     "SELECT %s FROM \"%s\".\"%s\" WHERE (%s) AND rrn = $1 LIMIT 1",
                     ctx->select_list, ctx->schema, ctx->table, ctx->so_where);
            snprintf(ctx->chain_rrn_lock_sql, chain_cap,
                     "SELECT %s FROM \"%s\".\"%s\" WHERE (%s) AND rrn = $1 LIMIT 1 FOR UPDATE NOWAIT",
                     ctx->select_list, ctx->schema, ctx->table, ctx->so_where);
        } else {
            snprintf(ctx->chain_rrn_sql, chain_cap,
                     "SELECT %s FROM \"%s\".\"%s\" WHERE rrn = $1 LIMIT 1",
                     ctx->select_list, ctx->schema, ctx->table);
            snprintf(ctx->chain_rrn_lock_sql, chain_cap,
                     "SELECT %s FROM \"%s\".\"%s\" WHERE rrn = $1 LIMIT 1 FOR UPDATE NOWAIT",
                     ctx->select_list, ctx->schema, ctx->table);
        }
    }
    snprintf(ctx->delete_sql, 256u,
             "DELETE FROM \"%s\".\"%s\" WHERE rrn = $1",
             ctx->schema, ctx->table);
    return 0;
}

int ibmi_pg_load_meta(IbmiPgClient *client, const char *schema,
                      const char *table, IbmiStoreLayout *out,
                      char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char sql[256];
    const char *pvals[1];
    PGresult *res;
    int st;
    const char *meta_json;

    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!pgc_ready(client) || out == NULL) {
        seterr(err, err_size, "pg: invalid arguments to ibmi_pg_load_meta");
        return -1;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return -1;
    }
    if (pg_is_forbidden_schema_or_table(norm_schema)
            || pg_is_forbidden_schema_or_table(norm_table)) {
        seterr(err, err_size, "pg: forbidden system or internal target '%s.%s'",
               norm_schema, norm_table);
        return -1;
    }
    if (pg_meta_cache_get(client, norm_schema, norm_table, out)) {
        return 0;
    }
    /* On real PostgreSQL, verify _ibmi_meta exists via pg_class BEFORE
     * querying it so a missing schema/_ibmi_meta never raises 42P01 or
     * requires a SAVEPOINT inside an active transaction. */
    if (!client->is_mock) {
        pvals[0] = norm_schema;
        res = pgc_exec_params(
            client,
            "SELECT 1 FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = $1 AND c.relname = '_ibmi_meta'",
            1, pvals);
        if (res == NULL) {
            seterr(err, err_size, "pg: metadata catalog check returned NULL");
            return -1;
        }
        st = pgc_result_status(client, res);
        if (st != IBMI_PG_RES_TUPLES_OK) {
            const char *msg = pgc_result_error_message(client, res);
            seterr(err, err_size, "pg: metadata catalog check failed: %s",
                   msg ? msg : "unknown error");
            pgc_clear(client, res);
            return -1;
        }
        if (pgc_ntuples(client, res) == 0) {
            pgc_clear(client, res);
            return 1;
        }
        pgc_clear(client, res);
    }
    snprintf(sql, sizeof(sql),
             "SELECT layout_json FROM \"%s\".\"_ibmi_meta\" "
             "WHERE table_name = $1",
             norm_schema);
    pvals[0] = norm_table;
    res = pgc_exec_params(client, sql, 1, pvals);
    if (res == NULL) {
        seterr(err, err_size, "pg: metadata lookup returned NULL");
        return -1;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        const char *state = pgc_result_error_field(client, res, IBMI_PG_DIAG_SQLSTATE);
        const char *msg = pgc_result_error_message(client, res);
        int is_missing = (state != NULL
                          && (strcmp(state, "42P01") == 0
                              || strcmp(state, "3F000") == 0));
        seterr(err, err_size, "pg: metadata lookup failed: %s",
               msg ? msg : "unknown error");
        pgc_clear(client, res);
        return is_missing ? 1 : -1;
    }
    if (pgc_ntuples(client, res) == 0) {
        pgc_clear(client, res);
        return 1;
    }
    meta_json = pgc_getvalue(client, res, 0, 0);
    if (ibmi_pg_layout_from_json(meta_json, out, err, err_size) != 0) {
        pgc_clear(client, res);
        return -1;
    }
    pgc_clear(client, res);
    pg_meta_cache_put(client, norm_schema, norm_table, out);
    return 0;
}

IbmiStoreStatus ibmi_store_open_pg_handle(IbmiPgClient *client,
                                          const char *schema,
                                          const char *table,
                                          IbmiStoreMode mode,
                                          IbmiStoreHandle **out,
                                          char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char norm_table[IBMI_PG_MAX_IDENT];
    char sql[256];
    const char *pvals[1];
    PGresult *res;
    int st;
    PgStoreCtx *ctx;
    IbmiStoreHandle *h;
    const char *meta_json;

    if (out != NULL) {
        *out = NULL;
    }
    if (!pgc_ready(client) || out == NULL) {
        seterr(err, err_size, "pg: invalid arguments to open_pg_handle");
        return IBMI_STORE_NOT_OPEN;
    }
    if (pg_norm_ident(schema, norm_schema, sizeof(norm_schema)) != 0
            || pg_norm_ident(table, norm_table, sizeof(norm_table)) != 0) {
        seterr(err, err_size, "pg: invalid schema or table identifier");
        return IBMI_STORE_BAD_KEY;
    }
    snprintf(sql, sizeof(sql),
             "SELECT layout_json FROM \"%s\".\"_ibmi_meta\" "
             "WHERE table_name = $1",
             norm_schema);
    pvals[0] = norm_table;
    res = pgc_exec_params(client, sql, 1, pvals);
    if (res == NULL) {
        seterr(err, err_size, "pg: metadata lookup returned NULL");
        return IBMI_STORE_IO_ERROR;
    }
    st = pgc_result_status(client, res);
    if (st != IBMI_PG_RES_TUPLES_OK) {
        const char *msg = pgc_result_error_message(client, res);
        seterr(err, err_size, "pg: metadata lookup failed: %s",
               msg ? msg : "unknown error");
        pgc_clear(client, res);
        return IBMI_STORE_IO_ERROR;
    }
    if (pgc_ntuples(client, res) == 0) {
        pgc_clear(client, res);
        seterr(err, err_size, "pg: table %s.%s not found in _ibmi_meta",
               norm_schema, norm_table);
        return IBMI_STORE_NOT_FOUND;
    }
    ctx = calloc(1, sizeof(*ctx));
    h = calloc(1, sizeof(*h));
    if (ctx == NULL || h == NULL) {
        free(ctx);
        free(h);
        pgc_clear(client, res);
        seterr(err, err_size, "pg: out of memory allocating PG handle");
        return IBMI_STORE_IO_ERROR;
    }
    meta_json = pgc_getvalue(client, res, 0, 0);
    if (ibmi_pg_layout_from_json(meta_json, &ctx->layout, err, err_size) != 0) {
        free(ctx);
        free(h);
        pgc_clear(client, res);
        return IBMI_STORE_IO_ERROR;
    }
    ctx->use_ebcdic37 = (meta_json != NULL
                         && strstr(meta_json, "\"ebcdic37\":1") != NULL) ? 1 : 0;
    pgc_clear(client, res);
    pg_meta_cache_put(client, norm_schema, norm_table, &ctx->layout);

    ctx->client = client;
    snprintf(ctx->schema, sizeof(ctx->schema), "%s", norm_schema);
    snprintf(ctx->meta_name, sizeof(ctx->meta_name), "%s", norm_table);
    /* Join Logical Files are read-only and query their SQL JOIN view directly;
     * non-join Logical Files bind directly to their backing Physical File table
     * using source_name (backing PF column names) so RENAME and subset LFs work! */
    if (ctx->layout.logical && ctx->layout.is_join) {
        if (mode != IBMI_STORE_INPUT) {
            seterr(err, err_size, "pg: join logical file %s.%s is read-only",
                   norm_schema, norm_table);
            free(ctx);
            free(h);
            return IBMI_STORE_IO_ERROR;
        }
        snprintf(ctx->table, sizeof(ctx->table), "%s", norm_table);
        ctx->proj_col_count = pg_collect_projected_cols_ex(&ctx->layout,
                                                           ctx->proj_cols,
                                                           IBMI_STORE_MAX_FIELDS, 0);
    } else if (ctx->layout.logical && ctx->layout.physical_file[0] != '\0') {
        if (pg_norm_ident(ctx->layout.physical_file, ctx->table,
                          sizeof(ctx->table)) != 0) {
            seterr(err, err_size, "pg: invalid backing physical_file '%s'",
                   ctx->layout.physical_file);
            free(ctx);
            free(h);
            return IBMI_STORE_IO_ERROR;
        }
        ctx->proj_col_count = pg_collect_projected_cols_ex(&ctx->layout,
                                                           ctx->proj_cols,
                                                           IBMI_STORE_MAX_FIELDS, 1);
    } else {
        snprintf(ctx->table, sizeof(ctx->table), "%s", norm_table);
        ctx->proj_col_count = pg_collect_projected_cols_ex(&ctx->layout,
                                                           ctx->proj_cols,
                                                           IBMI_STORE_MAX_FIELDS, 0);
    }
    ctx->mode = mode;
    ctx->pos = PG_POS_START;

    if (pg_ctx_build_sql_clauses(ctx) != 0) {
        (void)pg_close(ctx);
        free(h);
        seterr(err, err_size, "pg: failed building canonical SQL clauses");
        return IBMI_STORE_IO_ERROR;
    }

    h->ops = &pg_store_ops;
    h->ctx = ctx;
    h->kind = IBMI_BACKEND_POSTGRES;
    *out = h;
    return IBMI_STORE_OK;
}

/* =========================================================================
 * Step 6: Caller-Owned Thread-Safe PostgreSQL Connection Pool (Zero Globals)
 * ========================================================================= */

#define IBMI_PG_POOL_MAX_LIMIT 128u

static int pg_pool_def_connect(void *user_ctx, const char *conninfo,
                               unsigned connect_timeout_s,
                               unsigned stmt_timeout_ms,
                               IbmiPgClient **out,
                               char *err, size_t err_size)
{
    (void)user_ctx;
    return ibmi_pg_connect_ex(conninfo, connect_timeout_s, stmt_timeout_ms,
                              out, err, err_size);
}

static int pg_pool_def_ensure(void *user_ctx, IbmiPgClient *client,
                              int *reconnected_out,
                              char *err, size_t err_size)
{
    (void)user_ctx;
    return ibmi_pg_ensure_connected(client, reconnected_out, err, err_size);
}

static int pg_pool_def_in_tx(void *user_ctx, const IbmiPgClient *client)
{
    (void)user_ctx;
    return ibmi_pg_in_transaction(client);
}

static int pg_pool_def_rollback(void *user_ctx, IbmiPgClient *client,
                                char *err, size_t err_size)
{
    (void)user_ctx;
    return ibmi_pg_exec_simple(client, "ROLLBACK", err, err_size);
}

static void pg_pool_def_disconnect(void *user_ctx, IbmiPgClient *client)
{
    (void)user_ctx;
    ibmi_pg_disconnect(client);
}

static int pg_pool_def_reset_session(void *user_ctx, IbmiPgClient *client,
                                     char *err, size_t err_size)
{
    (void)user_ctx;
    pg_meta_cache_clear(client);
    if (ibmi_pg_exec_simple(client, "RESET ALL", err, err_size) != 0) {
        return -1;
    }
    if (ibmi_pg_exec_simple(client, "CLOSE ALL", err, err_size) != 0) {
        return -1;
    }
    if (ibmi_pg_exec_simple(client, "SELECT pg_advisory_unlock_all()",
                            err, err_size) != 0) {
        return -1;
    }
    if (client != NULL && !client->is_mock && client->stmt_timeout_ms > 0u) {
        if (pg_apply_session_timeouts(client, err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static const IbmiPgPoolOps pg_pool_default_ops = {
    pg_pool_def_connect,
    pg_pool_def_ensure,
    pg_pool_def_in_tx,
    pg_pool_def_rollback,
    pg_pool_def_disconnect,
    pg_pool_def_reset_session
};

struct IbmiPgPool {
    pthread_mutex_t mu;
    pthread_cond_t cond;
    clockid_t cond_clock;
    char *conninfo;
    size_t max_conns;
    unsigned connect_timeout_s;
    unsigned stmt_timeout_ms;
    unsigned acquire_timeout_ms;
    IbmiPgPoolOps ops;
    void *user_ctx;

    IbmiPgClient *idle[IBMI_PG_POOL_MAX_LIMIT];
    size_t idle_count;
    size_t in_use;
    size_t connecting;
    int closing;

    uint64_t acquires_total;
    uint64_t reconnects_total;
    uint64_t rollbacks_total;
    uint64_t timeouts_total;
    uint64_t errors_total;
};

int ibmi_pg_pool_create_with_ops(const char *conninfo,
                                 const IbmiPgPoolConfig *cfg,
                                 const IbmiPgPoolOps *ops,
                                 void *user_ctx,
                                 IbmiPgPool **out,
                                 char *err, size_t err_size)
{
    IbmiPgPool *p;
    pthread_condattr_t cattr;
    size_t clen;
    size_t max_conns = 16u;
    unsigned connect_timeout_s = 5u;
    unsigned stmt_timeout_ms = 30000u;
    unsigned acquire_timeout_ms = 5000u;

    if (out != NULL) {
        *out = NULL;
    }
    if (conninfo == NULL || conninfo[0] == '\0' || out == NULL) {
        seterr(err, err_size, "pg pool: empty conninfo or NULL output");
        return -1;
    }
    if (cfg != NULL) {
        if (cfg->max_conns > 0u) {
            max_conns = cfg->max_conns;
            if (max_conns > IBMI_PG_POOL_MAX_LIMIT) {
                max_conns = IBMI_PG_POOL_MAX_LIMIT;
            }
        }
        if (cfg->connect_timeout_s > 0u) {
            connect_timeout_s = cfg->connect_timeout_s;
        }
        stmt_timeout_ms = cfg->stmt_timeout_ms;
        if (cfg->acquire_timeout_ms > 0u) {
            acquire_timeout_ms = cfg->acquire_timeout_ms;
        }
    }

    p = (IbmiPgPool *)calloc(1u, sizeof(*p));
    if (p == NULL) {
        seterr(err, err_size, "pg pool: out of memory");
        return -1;
    }
    clen = strlen(conninfo);
    p->conninfo = (char *)malloc(clen + 1u);
    if (p->conninfo == NULL) {
        free(p);
        seterr(err, err_size, "pg pool: out of memory copying conninfo");
        return -1;
    }
    memcpy(p->conninfo, conninfo, clen + 1u);

    p->max_conns = max_conns;
    p->connect_timeout_s = connect_timeout_s;
    p->stmt_timeout_ms = stmt_timeout_ms;
    p->acquire_timeout_ms = acquire_timeout_ms;
    p->ops = (ops != NULL) ? *ops : pg_pool_default_ops;
    p->user_ctx = user_ctx;

    if (p->ops.connect == NULL || p->ops.ensure_connected == NULL
            || p->ops.disconnect == NULL) {
        free(p->conninfo);
        free(p);
        seterr(err, err_size, "pg pool: incomplete lifecycle ops");
        return -1;
    }

    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        free(p->conninfo);
        free(p);
        seterr(err, err_size, "pg pool: pthread_mutex_init failed");
        return -1;
    }
    (void)pthread_condattr_init(&cattr);
    if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) == 0) {
        p->cond_clock = CLOCK_MONOTONIC;
    } else {
        p->cond_clock = CLOCK_REALTIME;
    }
    if (pthread_cond_init(&p->cond, &cattr) != 0) {
        (void)pthread_condattr_destroy(&cattr);
        (void)pthread_mutex_destroy(&p->mu);
        free(p->conninfo);
        free(p);
        seterr(err, err_size, "pg pool: pthread_cond_init failed");
        return -1;
    }
    (void)pthread_condattr_destroy(&cattr);

    *out = p;
    return 0;
}

int ibmi_pg_pool_create(const char *conninfo,
                        const IbmiPgPoolConfig *cfg,
                        IbmiPgPool **out,
                        char *err, size_t err_size)
{
    return ibmi_pg_pool_create_with_ops(conninfo, cfg, NULL, NULL,
                                        out, err, err_size);
}

void ibmi_pg_pool_destroy(IbmiPgPool *pool)
{
    IbmiPgClient *to_close[IBMI_PG_POOL_MAX_LIMIT];
    size_t n_close = 0u;
    size_t i;

    if (pool == NULL) {
        return;
    }
    (void)pthread_mutex_lock(&pool->mu);
    pool->closing = 1;
    while (pool->idle_count > 0u && n_close < IBMI_PG_POOL_MAX_LIMIT) {
        to_close[n_close++] = pool->idle[--pool->idle_count];
    }
    (void)pthread_cond_broadcast(&pool->cond);
    (void)pthread_mutex_unlock(&pool->mu);

    for (i = 0u; i < n_close; i++) {
        pool->ops.disconnect(pool->user_ctx, to_close[i]);
    }
    (void)pthread_cond_destroy(&pool->cond);
    (void)pthread_mutex_destroy(&pool->mu);
    free(pool->conninfo);
    free(pool);
}

static void pg_pool_calc_deadline(clockid_t clk, unsigned timeout_ms,
                                  struct timespec *ts)
{
    (void)clock_gettime(clk, ts);
    ts->tv_sec += (time_t)(timeout_ms / 1000u);
    ts->tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

int ibmi_pg_pool_acquire(IbmiPgPool *pool, IbmiPgClient **client_out,
                         int *reconnected_out,
                         char *err, size_t err_size)
{
    struct timespec deadline;
    int has_deadline = 0;

    if (client_out != NULL) {
        *client_out = NULL;
    }
    if (reconnected_out != NULL) {
        *reconnected_out = 0;
    }
    if (pool == NULL || client_out == NULL) {
        seterr(err, err_size, "pg pool: NULL pool or output");
        return -1;
    }

    (void)pthread_mutex_lock(&pool->mu);
    for (;;) {
        if (pool->closing) {
            (void)pthread_mutex_unlock(&pool->mu);
            seterr(err, err_size, "pg pool: pool is shutting down");
            return -1;
        }
        if (pool->idle_count > 0u) {
            IbmiPgClient *c = pool->idle[--pool->idle_count];
            int reconn = 0;
            pool->in_use++;
            (void)pthread_mutex_unlock(&pool->mu);

            if (pool->ops.ensure_connected(pool->user_ctx, c, &reconn,
                                           err, err_size) == 0) {
                (void)pthread_mutex_lock(&pool->mu);
                pool->acquires_total++;
                if (reconn) {
                    pool->reconnects_total++;
                }
                (void)pthread_mutex_unlock(&pool->mu);
                if (reconnected_out != NULL) {
                    *reconnected_out = reconn;
                }
                *client_out = c;
                return 0;
            }
            /* Stale connection could not be recovered; drop and free slot. */
            pool->ops.disconnect(pool->user_ctx, c);
            (void)pthread_mutex_lock(&pool->mu);
            if (pool->in_use > 0u) {
                pool->in_use--;
            }
            pool->errors_total++;
            (void)pthread_cond_signal(&pool->cond);
            (void)pthread_mutex_unlock(&pool->mu);
            return -1;
        }
        if (pool->in_use + pool->connecting < pool->max_conns) {
            IbmiPgClient *c = NULL;
            int rc;
            pool->connecting++;
            (void)pthread_mutex_unlock(&pool->mu);

            rc = pool->ops.connect(pool->user_ctx, pool->conninfo,
                                   pool->connect_timeout_s,
                                   pool->stmt_timeout_ms,
                                   &c, err, err_size);

            (void)pthread_mutex_lock(&pool->mu);
            if (pool->connecting > 0u) {
                pool->connecting--;
            }
            if (rc == 0 && c != NULL) {
                if (pool->closing) {
                    (void)pthread_cond_signal(&pool->cond);
                    (void)pthread_mutex_unlock(&pool->mu);
                    pool->ops.disconnect(pool->user_ctx, c);
                    seterr(err, err_size, "pg pool: pool is shutting down");
                    return -1;
                }
                pool->in_use++;
                pool->acquires_total++;
                (void)pthread_mutex_unlock(&pool->mu);
                *client_out = c;
                return 0;
            }
            pool->errors_total++;
            (void)pthread_cond_signal(&pool->cond);
            (void)pthread_mutex_unlock(&pool->mu);
            return -1;
        }

        if (!has_deadline) {
            pg_pool_calc_deadline(pool->cond_clock, pool->acquire_timeout_ms,
                                  &deadline);
            has_deadline = 1;
        }
        {
            int wrc = pthread_cond_timedwait(&pool->cond, &pool->mu, &deadline);
            if (wrc == ETIMEDOUT) {
                pool->timeouts_total++;
                (void)pthread_mutex_unlock(&pool->mu);
                seterr(err, err_size,
                       "pg pool: acquire timed out after %ums (max_conns=%zu)",
                       pool->acquire_timeout_ms, pool->max_conns);
                return -1;
            }
        }
    }
}

void ibmi_pg_pool_release(IbmiPgPool *pool, IbmiPgClient *client)
{
    int discard = 0;
    int rolled_back = 0;
    char rb_err[128];

    if (pool == NULL || client == NULL) {
        return;
    }
    if (pool->ops.in_transaction != NULL
            && pool->ops.in_transaction(pool->user_ctx, client)) {
        if (pool->ops.rollback != NULL
                && pool->ops.rollback(pool->user_ctx, client,
                                      rb_err, sizeof(rb_err)) == 0) {
            rolled_back = 1;
        } else {
            discard = 1;
        }
    }
    if (!discard && pool->ops.reset_session != NULL) {
        if (pool->ops.reset_session(pool->user_ctx, client,
                                    rb_err, sizeof(rb_err)) != 0) {
            discard = 1;
        }
    }

    (void)pthread_mutex_lock(&pool->mu);
    if (rolled_back) {
        pool->rollbacks_total++;
    }
    if (pool->in_use > 0u) {
        pool->in_use--;
    }
    if (!discard && !pool->closing && pool->idle_count < pool->max_conns) {
        pool->idle[pool->idle_count++] = client;
        client = NULL;
    }
    (void)pthread_cond_signal(&pool->cond);
    (void)pthread_mutex_unlock(&pool->mu);

    if (client != NULL) {
        pool->ops.disconnect(pool->user_ctx, client);
    }
}

void ibmi_pg_pool_stats(IbmiPgPool *pool, IbmiPgPoolStats *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (pool == NULL) {
        return;
    }
    (void)pthread_mutex_lock(&pool->mu);
    out->max_conns = pool->max_conns;
    out->idle_conns = pool->idle_count;
    out->in_use = pool->in_use;
    out->total_conns = pool->idle_count + pool->in_use + pool->connecting;
    out->acquires_total = pool->acquires_total;
    out->reconnects_total = pool->reconnects_total;
    out->rollbacks_total = pool->rollbacks_total;
    out->timeouts_total = pool->timeouts_total;
    out->errors_total = pool->errors_total;
    (void)pthread_mutex_unlock(&pool->mu);
}
