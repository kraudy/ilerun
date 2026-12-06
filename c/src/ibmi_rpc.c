/* Stateless HTTP/JSON RPC Ingress & Kubernetes Observability Probes.
 *
 * Pure C11, zero PowerPC-AS headers/symbols, zero hidden mutable globals.
 * Every RPC request executes inside a fresh isolated IbmiJob with
 * deterministic teardown on every exit path.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_rpc.h"
#include "ibmi_batch.h"
#include "ebcdic_tables.h"
#include "ibmi_dec.h"
#include "ibmi_splf.h"
#include "ibmi_sql.h"

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define RPC_JSON_MAX_DEPTH   32u
#define RPC_MAX_CHAR_LEN   4096u
#define RPC_PG_SQL_CAP    16384u

/* =========================================================================
 * 1. Dynamic String / JSON Builder (no globals, overflow-checked)
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} RpcBuf;

static void rpc_buf_init(RpcBuf *b)
{
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static void rpc_buf_free(RpcBuf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
}

static int rpc_buf_reserve(RpcBuf *b, size_t extra)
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
    ncap = b->cap > 0u ? b->cap : 256u;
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

static void rpc_buf_append_n(RpcBuf *b, const char *s, size_t n)
{
    if (b->oom) {
        return;
    }
    if (n == 0u) {
        if (b->data == NULL && rpc_buf_reserve(b, 0u) == 0) {
            b->data[0] = '\0';
        }
        return;
    }
    if (rpc_buf_reserve(b, n) != 0) {
        return;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void rpc_buf_append(RpcBuf *b, const char *s)
{
    if (s != NULL) {
        rpc_buf_append_n(b, s, strlen(s));
    }
}

static void rpc_buf_append_c(RpcBuf *b, char c)
{
    rpc_buf_append_n(b, &c, 1u);
}

static void rpc_buf_printf(RpcBuf *b, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;

    if (b->oom) {
        return;
    }
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        b->oom = 1;
        return;
    }
    if ((size_t)n < sizeof(tmp)) {
        rpc_buf_append_n(b, tmp, (size_t)n);
        return;
    }
    if (rpc_buf_reserve(b, (size_t)n) != 0) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(b->data + b->len, (size_t)n + 1u, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

static void rpc_buf_append_json_str(RpcBuf *b, const char *s, size_t len)
{
    size_t i;
    static const char hex[] = "0123456789abcdef";

    rpc_buf_append_c(b, '"');
    if (s != NULL) {
        for (i = 0u; i < len; i++) {
            unsigned char c = (unsigned char)s[i];
            switch (c) {
            case '"':  rpc_buf_append_n(b, "\\\"", 2u); break;
            case '\\': rpc_buf_append_n(b, "\\\\", 2u); break;
            case '\b': rpc_buf_append_n(b, "\\b", 2u);  break;
            case '\f': rpc_buf_append_n(b, "\\f", 2u);  break;
            case '\n': rpc_buf_append_n(b, "\\n", 2u);  break;
            case '\r': rpc_buf_append_n(b, "\\r", 2u);  break;
            case '\t': rpc_buf_append_n(b, "\\t", 2u);  break;
            default:
                if (c < 0x20u) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = hex[(c >> 4) & 0x0Fu];
                    esc[5] = hex[c & 0x0Fu];
                    rpc_buf_append_n(b, esc, 6u);
                } else {
                    rpc_buf_append_c(b, (char)c);
                }
                break;
            }
        }
    }
    rpc_buf_append_c(b, '"');
}

static void rpc_buf_append_json_cstr(RpcBuf *b, const char *s)
{
    rpc_buf_append_json_str(b, s != NULL ? s : "", s != NULL ? strlen(s) : 0u);
}

/* =========================================================================
 * 2. Self-Contained RFC 8259 JSON Parser (supports exact decimal numbers)
 * ========================================================================= */

typedef enum {
    RPC_JNULL = 0,
    RPC_JBOOL,
    RPC_JNUM,
    RPC_JSTR,
    RPC_JARR,
    RPC_JOBJ
} RpcJsonKind;

typedef struct RpcJson RpcJson;

typedef struct {
    char *key;
    RpcJson *val;
} RpcJsonPair;

struct RpcJson {
    RpcJsonKind kind;
    int bool_val;
    int is_int;
    int64_t i64_val;
    char *str;      /* string value OR raw decimal text for RPC_JNUM */
    size_t str_len;
    RpcJson **items;
    RpcJsonPair *pairs;
    size_t count;
};

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    char *err;
    size_t err_cap;
} RpcJsonParser;

static void rpc_jerr(RpcJsonParser *p, const char *msg)
{
    if (p->err != NULL && p->err_cap > 0u && p->err[0] == '\0') {
        snprintf(p->err, p->err_cap, "%s at byte %zu", msg, p->pos);
    }
}

static void rpc_json_free(RpcJson *v)
{
    size_t i;
    if (v == NULL) {
        return;
    }
    free(v->str);
    if (v->kind == RPC_JARR && v->items != NULL) {
        for (i = 0u; i < v->count; i++) {
            rpc_json_free(v->items[i]);
        }
        free(v->items);
    } else if (v->kind == RPC_JOBJ && v->pairs != NULL) {
        for (i = 0u; i < v->count; i++) {
            free(v->pairs[i].key);
            rpc_json_free(v->pairs[i].val);
        }
        free(v->pairs);
    }
    free(v);
}

static void rpc_jp_skip_ws(RpcJsonParser *p)
{
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static int rpc_hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int rpc_jp_parse_hex4(RpcJsonParser *p, uint32_t *out)
{
    uint32_t v = 0u;
    size_t i;
    if (p->pos + 4u > p->len) {
        rpc_jerr(p, "truncated \\u escape");
        return -1;
    }
    for (i = 0u; i < 4u; i++) {
        int d = rpc_hex_digit(p->src[p->pos++]);
        if (d < 0) {
            rpc_jerr(p, "invalid hex digit in \\u escape");
            return -1;
        }
        v = (v << 4) | (uint32_t)d;
    }
    *out = v;
    return 0;
}

static void rpc_buf_append_utf8(RpcBuf *b, uint32_t cp)
{
    char u[4];
    if (cp <= 0x7Fu) {
        u[0] = (char)cp;
        rpc_buf_append_n(b, u, 1u);
    } else if (cp <= 0x7FFu) {
        u[0] = (char)(0xC0u | (cp >> 6));
        u[1] = (char)(0x80u | (cp & 0x3Fu));
        rpc_buf_append_n(b, u, 2u);
    } else if (cp <= 0xFFFFu) {
        u[0] = (char)(0xE0u | (cp >> 12));
        u[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u[2] = (char)(0x80u | (cp & 0x3Fu));
        rpc_buf_append_n(b, u, 3u);
    } else {
        u[0] = (char)(0xF0u | (cp >> 18));
        u[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        u[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u[3] = (char)(0x80u | (cp & 0x3Fu));
        rpc_buf_append_n(b, u, 4u);
    }
}

static int rpc_jp_parse_string_raw(RpcJsonParser *p, char **out_str,
                                   size_t *out_len)
{
    RpcBuf b;
    rpc_buf_init(&b);

    if (p->pos >= p->len || p->src[p->pos] != '"') {
        rpc_jerr(p, "expected string");
        return -1;
    }
    p->pos++; /* skip opening quote */

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            if (b.oom) {
                rpc_buf_free(&b);
                rpc_jerr(p, "out of memory");
                return -1;
            }
            if (b.data == NULL) {
                b.data = (char *)malloc(1u);
                if (b.data == NULL) {
                    rpc_jerr(p, "out of memory");
                    return -1;
                }
                b.data[0] = '\0';
            }
            *out_str = b.data;
            if (out_len != NULL) {
                *out_len = b.len;
            }
            return 0;
        }
        if (c < 0x20u) {
            rpc_buf_free(&b);
            rpc_jerr(p, "unescaped control character in string");
            return -1;
        }
        if (c == '\\') {
            unsigned char e;
            if (p->pos >= p->len) {
                rpc_buf_free(&b);
                rpc_jerr(p, "unterminated string escape");
                return -1;
            }
            e = (unsigned char)p->src[p->pos++];
            switch (e) {
            case '"':  rpc_buf_append_c(&b, '"');  break;
            case '\\': rpc_buf_append_c(&b, '\\'); break;
            case '/':  rpc_buf_append_c(&b, '/');  break;
            case 'b':  rpc_buf_append_c(&b, '\b'); break;
            case 'f':  rpc_buf_append_c(&b, '\f'); break;
            case 'n':  rpc_buf_append_c(&b, '\n'); break;
            case 'r':  rpc_buf_append_c(&b, '\r'); break;
            case 't':  rpc_buf_append_c(&b, '\t'); break;
            case 'u': {
                uint32_t cp = 0u;
                if (rpc_jp_parse_hex4(p, &cp) != 0) {
                    rpc_buf_free(&b);
                    return -1;
                }
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    uint32_t lo = 0u;
                    if (p->pos + 2u <= p->len && p->src[p->pos] == '\\'
                            && p->src[p->pos + 1u] == 'u') {
                        p->pos += 2u;
                        if (rpc_jp_parse_hex4(p, &lo) != 0) {
                            rpc_buf_free(&b);
                            return -1;
                        }
                        if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + (((cp - 0xD800u) << 10)
                                             | (lo - 0xDC00u));
                        } else {
                            rpc_buf_free(&b);
                            rpc_jerr(p, "invalid unicode surrogate pair");
                            return -1;
                        }
                    } else {
                        rpc_buf_free(&b);
                        rpc_jerr(p, "unpaired high unicode surrogate");
                        return -1;
                    }
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    rpc_buf_free(&b);
                    rpc_jerr(p, "unpaired low unicode surrogate");
                    return -1;
                }
                rpc_buf_append_utf8(&b, cp);
                break;
            }
            default:
                rpc_buf_free(&b);
                rpc_jerr(p, "invalid escape sequence");
                return -1;
            }
        } else {
            rpc_buf_append_c(&b, (char)c);
        }
    }

    rpc_buf_free(&b);
    rpc_jerr(p, "unterminated string");
    return -1;
}

static RpcJson *rpc_jp_parse_value(RpcJsonParser *p, unsigned depth);

static RpcJson *rpc_jp_parse_number(RpcJsonParser *p)
{
    size_t start = p->pos;
    int is_int = 1;
    int neg = 0;
    size_t nlen;
    RpcJson *v;

    if (p->pos < p->len && p->src[p->pos] == '-') {
        neg = 1;
        p->pos++;
    }
    if (p->pos >= p->len) {
        rpc_jerr(p, "invalid number");
        return NULL;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            rpc_jerr(p, "leading zero in number");
            return NULL;
        }
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            p->pos++;
        }
    } else {
        rpc_jerr(p, "invalid number");
        return NULL;
    }

    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_int = 0;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            rpc_jerr(p, "expected digit after decimal point");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            p->pos++;
        }
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_int = 0;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            rpc_jerr(p, "expected digit in exponent");
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) {
            p->pos++;
        }
    }

    nlen = p->pos - start;
    v = (RpcJson *)calloc(1u, sizeof(*v));
    if (v == NULL) {
        rpc_jerr(p, "out of memory");
        return NULL;
    }
    v->kind = RPC_JNUM;
    v->str = (char *)malloc(nlen + 1u);
    if (v->str == NULL) {
        free(v);
        rpc_jerr(p, "out of memory");
        return NULL;
    }
    memcpy(v->str, p->src + start, nlen);
    v->str[nlen] = '\0';
    v->str_len = nlen;

    if (is_int) {
        uint64_t acc = 0u;
        size_t i = neg ? 1u : 0u;
        uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
        int ok = 1;
        for (; i < nlen; i++) {
            uint64_t d = (uint64_t)(v->str[i] - '0');
            if (acc > (limit - d) / 10u) {
                ok = 0;
                break;
            }
            acc = acc * 10u + d;
        }
        if (ok) {
            v->is_int = 1;
            if (neg) {
                v->i64_val = (acc == (uint64_t)INT64_MAX + 1u)
                             ? INT64_MIN : -(int64_t)acc;
            } else {
                v->i64_val = (int64_t)acc;
            }
        }
    }
    return v;
}

static RpcJson *rpc_jp_parse_array(RpcJsonParser *p, unsigned depth)
{
    RpcJson *arr;
    size_t cap = 0u;

    p->pos++; /* skip '[' */
    arr = (RpcJson *)calloc(1u, sizeof(*arr));
    if (arr == NULL) {
        rpc_jerr(p, "out of memory");
        return NULL;
    }
    arr->kind = RPC_JARR;

    rpc_jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return arr;
    }

    for (;;) {
        RpcJson *item;
        rpc_jp_skip_ws(p);
        item = rpc_jp_parse_value(p, depth + 1u);
        if (item == NULL) {
            rpc_json_free(arr);
            return NULL;
        }
        if (arr->count == cap) {
            size_t ncap = cap == 0u ? 8u : cap * 2u;
            RpcJson **ni = (RpcJson **)realloc(arr->items,
                                               ncap * sizeof(*ni));
            if (ni == NULL) {
                rpc_json_free(item);
                rpc_json_free(arr);
                rpc_jerr(p, "out of memory");
                return NULL;
            }
            arr->items = ni;
            cap = ncap;
        }
        arr->items[arr->count++] = item;
        rpc_jp_skip_ws(p);
        if (p->pos >= p->len) {
            rpc_json_free(arr);
            rpc_jerr(p, "unterminated array");
            return NULL;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            return arr;
        }
        if (p->src[p->pos] != ',') {
            rpc_json_free(arr);
            rpc_jerr(p, "expected ',' or ']' in array");
            return NULL;
        }
        p->pos++;
    }
}

static RpcJson *rpc_jp_parse_object(RpcJsonParser *p, unsigned depth)
{
    RpcJson *obj;
    size_t cap = 0u;

    p->pos++; /* skip '{' */
    obj = (RpcJson *)calloc(1u, sizeof(*obj));
    if (obj == NULL) {
        rpc_jerr(p, "out of memory");
        return NULL;
    }
    obj->kind = RPC_JOBJ;

    rpc_jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return obj;
    }

    for (;;) {
        char *key = NULL;
        RpcJson *val = NULL;

        rpc_jp_skip_ws(p);
        if (rpc_jp_parse_string_raw(p, &key, NULL) != 0) {
            rpc_json_free(obj);
            return NULL;
        }
        rpc_jp_skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            rpc_json_free(obj);
            rpc_jerr(p, "expected ':' after object key");
            return NULL;
        }
        p->pos++;
        rpc_jp_skip_ws(p);
        val = rpc_jp_parse_value(p, depth + 1u);
        if (val == NULL) {
            free(key);
            rpc_json_free(obj);
            return NULL;
        }
        if (obj->count == cap) {
            size_t ncap = cap == 0u ? 8u : cap * 2u;
            RpcJsonPair *np = (RpcJsonPair *)realloc(obj->pairs,
                                                     ncap * sizeof(*np));
            if (np == NULL) {
                free(key);
                rpc_json_free(val);
                rpc_json_free(obj);
                rpc_jerr(p, "out of memory");
                return NULL;
            }
            obj->pairs = np;
            cap = ncap;
        }
        obj->pairs[obj->count].key = key;
        obj->pairs[obj->count].val = val;
        obj->count++;

        rpc_jp_skip_ws(p);
        if (p->pos >= p->len) {
            rpc_json_free(obj);
            rpc_jerr(p, "unterminated object");
            return NULL;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            return obj;
        }
        if (p->src[p->pos] != ',') {
            rpc_json_free(obj);
            rpc_jerr(p, "expected ',' or '}' in object");
            return NULL;
        }
        p->pos++;
    }
}

static RpcJson *rpc_jp_parse_value(RpcJsonParser *p, unsigned depth)
{
    char c;
    if (depth > RPC_JSON_MAX_DEPTH) {
        rpc_jerr(p, "JSON nesting too deep");
        return NULL;
    }
    rpc_jp_skip_ws(p);
    if (p->pos >= p->len) {
        rpc_jerr(p, "unexpected end of JSON");
        return NULL;
    }
    c = p->src[p->pos];
    if (c == '{') {
        return rpc_jp_parse_object(p, depth);
    }
    if (c == '[') {
        return rpc_jp_parse_array(p, depth);
    }
    if (c == '"') {
        char *s = NULL;
        size_t slen = 0u;
        RpcJson *v;
        if (rpc_jp_parse_string_raw(p, &s, &slen) != 0) {
            return NULL;
        }
        v = (RpcJson *)calloc(1u, sizeof(*v));
        if (v == NULL) {
            free(s);
            rpc_jerr(p, "out of memory");
            return NULL;
        }
        v->kind = RPC_JSTR;
        v->str = s;
        v->str_len = slen;
        return v;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return rpc_jp_parse_number(p);
    }
    if (p->pos + 4u <= p->len && memcmp(p->src + p->pos, "true", 4u) == 0) {
        RpcJson *v = (RpcJson *)calloc(1u, sizeof(*v));
        if (v == NULL) {
            rpc_jerr(p, "out of memory");
            return NULL;
        }
        p->pos += 4u;
        v->kind = RPC_JBOOL;
        v->bool_val = 1;
        return v;
    }
    if (p->pos + 5u <= p->len && memcmp(p->src + p->pos, "false", 5u) == 0) {
        RpcJson *v = (RpcJson *)calloc(1u, sizeof(*v));
        if (v == NULL) {
            rpc_jerr(p, "out of memory");
            return NULL;
        }
        p->pos += 5u;
        v->kind = RPC_JBOOL;
        v->bool_val = 0;
        return v;
    }
    if (p->pos + 4u <= p->len && memcmp(p->src + p->pos, "null", 4u) == 0) {
        RpcJson *v = (RpcJson *)calloc(1u, sizeof(*v));
        if (v == NULL) {
            rpc_jerr(p, "out of memory");
            return NULL;
        }
        p->pos += 4u;
        v->kind = RPC_JNULL;
        return v;
    }
    rpc_jerr(p, "unexpected token in JSON");
    return NULL;
}

static RpcJson *rpc_json_parse(const char *src, size_t len,
                               char *err, size_t err_cap)
{
    RpcJsonParser p;
    RpcJson *root;

    if (err != NULL && err_cap > 0u) {
        err[0] = '\0';
    }
    p.src = src != NULL ? src : "";
    p.len = len;
    p.pos = 0u;
    p.err = err;
    p.err_cap = err_cap;

    root = rpc_jp_parse_value(&p, 0u);
    if (root == NULL) {
        return NULL;
    }
    rpc_jp_skip_ws(&p);
    if (p.pos != p.len) {
        rpc_jerr(&p, "trailing characters after JSON value");
        rpc_json_free(root);
        return NULL;
    }
    return root;
}

static const RpcJson *rpc_jobj_get(const RpcJson *obj, const char *key)
{
    size_t i;
    if (obj == NULL || obj->kind != RPC_JOBJ || key == NULL) {
        return NULL;
    }
    for (i = 0u; i < obj->count; i++) {
        if (strcmp(obj->pairs[i].key, key) == 0) {
            return obj->pairs[i].val;
        }
    }
    return NULL;
}

/* =========================================================================
 * 3. Public Metrics & Response Helpers
 * ========================================================================= */

void ibmi_rpc_metrics_init(IbmiRpcMetrics *m)
{
    if (m != NULL) {
        atomic_init(&m->requests_total, 0u);
        atomic_init(&m->health_total, 0u);
        atomic_init(&m->ready_total, 0u);
        atomic_init(&m->metrics_total, 0u);
        atomic_init(&m->calls_total, 0u);
        atomic_init(&m->calls_ok, 0u);
        atomic_init(&m->calls_err, 0u);
        atomic_init(&m->cl_total, 0u);
        atomic_init(&m->cl_ok, 0u);
        atomic_init(&m->cl_err, 0u);
        atomic_init(&m->sql_total, 0u);
        atomic_init(&m->sql_ok, 0u);
        atomic_init(&m->sql_err, 0u);
        atomic_init(&m->pg_checks_ok, 0u);
        atomic_init(&m->pg_checks_err, 0u);
        atomic_init(&m->pg_reconnects_total, 0u);
        atomic_init(&m->batch_submit_total, 0u);
        atomic_init(&m->batch_run_total, 0u);
        atomic_init(&m->splf_total, 0u);
        atomic_init(&m->active_conns, 0u);
        atomic_init(&m->rejected_busy_total, 0u);
    }
}

void ibmi_rpc_metrics_inc_active(IbmiRpcMetrics *m)
{
    if (m != NULL) {
        (void)atomic_fetch_add_explicit(&m->active_conns, 1u, memory_order_relaxed);
    }
}

void ibmi_rpc_metrics_dec_active(IbmiRpcMetrics *m)
{
    if (m != NULL) {
        (void)atomic_fetch_sub_explicit(&m->active_conns, 1u, memory_order_relaxed);
    }
}

void ibmi_rpc_metrics_inc_rejected(IbmiRpcMetrics *m)
{
    if (m != NULL) {
        (void)atomic_fetch_add_explicit(&m->rejected_busy_total, 1u, memory_order_relaxed);
    }
}

void ibmi_rpc_metrics_inc_pg_reconnect(IbmiRpcMetrics *m)
{
    if (m != NULL) {
        (void)atomic_fetch_add_explicit(&m->pg_reconnects_total, 1u, memory_order_relaxed);
    }
}

void ibmi_rpc_response_free(IbmiRpcResponse *resp)
{
    if (resp != NULL) {
        free(resp->body);
        memset(resp, 0, sizeof(*resp));
    }
}

static void rpc_set_response_buf(IbmiRpcResponse *resp,
                                 int status_code,
                                 const char *status_text,
                                 const char *content_type,
                                 RpcBuf *b)
{
    memset(resp, 0, sizeof(*resp));
    if (b->oom) {
        rpc_buf_free(b);
        resp->status_code = 500;
        snprintf(resp->status_text, sizeof(resp->status_text),
                 "Internal Server Error");
        snprintf(resp->content_type, sizeof(resp->content_type),
                 "application/json");
        resp->body = (char *)malloc(38u);
        if (resp->body != NULL) {
            static const char oom_json[] = "{\"ok\":false,\"error\":\"out of memory\"}";
            memcpy(resp->body, oom_json, sizeof(oom_json));
            resp->body_len = sizeof(oom_json) - 1u;
        }
        return;
    }
    resp->status_code = status_code;
    snprintf(resp->status_text, sizeof(resp->status_text), "%s", status_text);
    snprintf(resp->content_type, sizeof(resp->content_type), "%s", content_type);
    if (b->data == NULL) {
        resp->body = (char *)calloc(1u, 1u);
        resp->body_len = 0u;
    } else {
        resp->body = b->data;
        resp->body_len = b->len;
        b->data = NULL;
        b->len = 0u;
        b->cap = 0u;
    }
}

static void rpc_set_static_json(IbmiRpcResponse *resp,
                                int status_code,
                                const char *status_text,
                                const char *json_literal)
{
    RpcBuf b;
    rpc_buf_init(&b);
    rpc_buf_append(&b, json_literal);
    rpc_set_response_buf(resp, status_code, status_text, "application/json", &b);
}

static void rpc_set_error_json(IbmiRpcResponse *resp,
                               int status_code,
                               const char *status_text,
                               const char *err_msg)
{
    RpcBuf b;
    rpc_buf_init(&b);
    rpc_buf_append(&b, "{\"ok\":false,\"error\":");
    rpc_buf_append_json_cstr(&b, err_msg != NULL ? err_msg : "error");
    rpc_buf_append_c(&b, '}');
    rpc_set_response_buf(resp, status_code, status_text, "application/json", &b);
}

/* =========================================================================
 * 4. Stateless Job Lifecycle & Common Marshaling Helpers
 * ========================================================================= */

static int rpc_is_valid_ident_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9')
        || c == '_' || c == '@' || c == '#' || c == '$';
}

static int rpc_copy_upper_ident(const char *src, size_t len,
                                char *dst, size_t dst_cap)
{
    size_t i;
    if (src == NULL || len == 0u || len > 10u || len + 1u > dst_cap) {
        return -1;
    }
    for (i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (!rpc_is_valid_ident_char(c)) {
            return -1;
        }
        dst[i] = (char)toupper(c);
    }
    dst[len] = '\0';
    return 0;
}

static int rpc_setup_job(IbmiJob *job, const IbmiRpcConfig *cfg,
                         const char *req_user, const char *req_curlib,
                         char *err, size_t err_size)
{
    size_t i;
    const char *user = NULL;
    const char *curlib = NULL;

    ibmi_job_init(job);
    if (cfg != NULL) {
        for (i = 0u; i < cfg->n_libs; i++) {
            if (cfg->libs != NULL && cfg->libs[i] != NULL
                    && cfg->libs[i][0] != '\0') {
                if (ibmi_job_add_lib(job, cfg->libs[i], err, err_size) != 0) {
                    ibmi_job_free(job);
                    return -1;
                }
            }
        }
    }

    if (req_user != NULL && req_user[0] != '\0') {
        user = req_user;
    } else if (cfg != NULL && cfg->default_user != NULL
               && cfg->default_user[0] != '\0') {
        user = cfg->default_user;
    } else {
        user = "QUSER";
    }
    ibmi_job_set_user(job, user);

    if (req_curlib != NULL && req_curlib[0] != '\0') {
        curlib = req_curlib;
    } else if (cfg != NULL && cfg->default_curlib != NULL
               && cfg->default_curlib[0] != '\0') {
        curlib = cfg->default_curlib;
    }
    if (curlib != NULL) {
        ibmi_job_set_curlib(job, curlib);
    }

    if (cfg != NULL && cfg->pg_conninfo != NULL && cfg->pg_conninfo[0] != '\0'
            && cfg->pg == NULL) {
        /* Fail closed: never silently fall back to ephemeral local disk when
         * PostgreSQL persistence is configured but no PG connection is available. */
        ibmi_job_free(job);
        snprintf(err, err_size, "PostgreSQL connection unavailable");
        return -1;
    }
    if (cfg != NULL && cfg->confine_paths) {
        job->disallow_raw_paths = 1;
    }
    if (cfg != NULL && cfg->pg != NULL) {
        ibmi_job_set_pg(job, cfg->pg, cfg->pg_schema);
    }
    if (cfg != NULL && cfg->spool_dir != NULL && cfg->spool_dir[0] != '\0') {
        ibmi_job_set_spool_dir(job, cfg->spool_dir);
    }
    if (cfg != NULL && cfg->jobq_dir != NULL && cfg->jobq_dir[0] != '\0') {
        ibmi_job_set_jobq_dir(job, cfg->jobq_dir);
    }
    if (cfg != NULL && cfg->ppcrun_path != NULL && cfg->ppcrun_path[0] != '\0') {
        ibmi_job_set_ppcrun(job, cfg->ppcrun_path);
    }
    return 0;
}

static void rpc_append_msgq_json(RpcBuf *b, const IbmiMsgQueue *q)
{
    size_t i;
    size_t emitted = 0u;

    rpc_buf_append(b, "\"messages\":[");
    if (q != NULL) {
        for (i = 0u; i < q->count && i < IBMI_MSGQ_MAX_MSGS; i++) {
            const IbmiMsg *m = &q->entries[i];
            size_t dlen;
            if (!m->active) {
                continue;
            }
            if (emitted > 0u) {
                rpc_buf_append_c(b, ',');
            }
            dlen = m->data_len;
            if (dlen > sizeof(m->data)) {
                dlen = sizeof(m->data);
            }
            while (dlen > 0u && m->data[dlen - 1u] == 0u) {
                dlen--;
            }
            rpc_buf_append(b, "{\"msgid\":");
            rpc_buf_append_json_cstr(b, m->msg_id);
            rpc_buf_append(b, ",\"type\":");
            rpc_buf_append_json_cstr(b, m->msg_type);
            rpc_buf_append(b, ",\"text\":");
            rpc_buf_append_json_str(b, (const char *)m->data, dlen);
            rpc_buf_append_c(b, '}');
            emitted++;
        }
    }
    rpc_buf_append_c(b, ']');
}

static int rpc_extract_opt_str(const RpcJson *obj, const char *key,
                               const char **out, char *err, size_t err_cap)
{
    const RpcJson *v = rpc_jobj_get(obj, key);
    *out = NULL;
    if (v == NULL || v->kind == RPC_JNULL) {
        return 0;
    }
    if (v->kind != RPC_JSTR) {
        snprintf(err, err_cap, "field '%s' must be a string", key);
        return -1;
    }
    *out = v->str;
    return 0;
}

/* =========================================================================
 * 5. Observability Probe Handlers (/healthz, /health, /readyz, /metrics)
 * ========================================================================= */

static void rpc_handle_health(IbmiRpcMetrics *metrics, const char *method,
                              IbmiRpcResponse *resp)
{
    if (strcmp(method, "GET") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->health_total++;
    }
    rpc_set_static_json(resp, 200, "OK",
                        "{\"status\":\"ok\",\"service\":\"ibmi-runtime\"}");
}

static void rpc_handle_ready(const IbmiRpcConfig *cfg, IbmiRpcMetrics *metrics,
                             const char *method, IbmiRpcResponse *resp)
{
    char err[256];
    RpcBuf b;

    if (strcmp(method, "GET") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->ready_total++;
    }
    if (cfg == NULL) {
        rpc_set_static_json(
            resp, 503, "Service Unavailable",
            "{\"status\":\"not_ready\",\"backend\":\"local\","
            "\"error\":\"missing configuration\"}");
        return;
    }
    if (cfg->pg != NULL) {
        err[0] = '\0';
        if (ibmi_pg_ping(cfg->pg, err, sizeof(err)) == 0) {
            if (metrics != NULL) {
                metrics->pg_checks_ok++;
            }
            rpc_set_static_json(
                resp, 200, "OK",
                "{\"status\":\"ready\",\"backend\":\"postgres\",\"pg\":\"ok\"}");
            return;
        }
        if (metrics != NULL) {
            metrics->pg_checks_err++;
        }
        rpc_buf_init(&b);
        rpc_buf_append(&b, "{\"status\":\"not_ready\",\"backend\":\"postgres\",\"error\":");
        rpc_buf_append_json_cstr(&b, err[0] ? err : "postgresql ping failed");
        rpc_buf_append_c(&b, '}');
        rpc_set_response_buf(resp, 503, "Service Unavailable",
                             "application/json", &b);
        return;
    }
    if (cfg->pg_conninfo != NULL && cfg->pg_conninfo[0] != '\0') {
        if (metrics != NULL) {
            metrics->pg_checks_err++;
        }
        rpc_set_static_json(
            resp, 503, "Service Unavailable",
            "{\"status\":\"not_ready\",\"backend\":\"postgres\","
            "\"error\":\"postgresql client not connected\"}");
        return;
    }
    rpc_set_static_json(
        resp, 200, "OK",
        "{\"status\":\"ready\",\"backend\":\"local\",\"pg\":\"disabled\"}");
}

static void rpc_handle_metrics(IbmiRpcMetrics *metrics, const char *method,
                               IbmiRpcResponse *resp)
{
    IbmiRpcMetrics zero;
    IbmiRpcMetrics *m;
    RpcBuf b;

    if (strcmp(method, "GET") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->metrics_total++;
        m = metrics;
    } else {
        ibmi_rpc_metrics_init(&zero);
        m = &zero;
    }

    rpc_buf_init(&b);
    rpc_buf_printf(
        &b,
        "# HELP ibmi_rpc_requests_total Total HTTP RPC and probe requests handled\n"
        "# TYPE ibmi_rpc_requests_total counter\n"
        "ibmi_rpc_requests_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_health_total Total health probe requests\n"
        "# TYPE ibmi_rpc_health_total counter\n"
        "ibmi_rpc_health_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_ready_total Total readiness probe requests\n"
        "# TYPE ibmi_rpc_ready_total counter\n"
        "ibmi_rpc_ready_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_metrics_total Total metrics scrape requests\n"
        "# TYPE ibmi_rpc_metrics_total counter\n"
        "ibmi_rpc_metrics_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_calls_total Total program call RPC requests by status\n"
        "# TYPE ibmi_rpc_calls_total counter\n"
        "ibmi_rpc_calls_total{status=\"ok\"} %" PRIu64 "\n"
        "ibmi_rpc_calls_total{status=\"error\"} %" PRIu64 "\n"
        "# HELP ibmi_rpc_cl_total Total CL command RPC requests by status\n"
        "# TYPE ibmi_rpc_cl_total counter\n"
        "ibmi_rpc_cl_total{status=\"ok\"} %" PRIu64 "\n"
        "ibmi_rpc_cl_total{status=\"error\"} %" PRIu64 "\n"
        "# HELP ibmi_rpc_sql_total Total SQL RPC requests by status\n"
        "# TYPE ibmi_rpc_sql_total counter\n"
        "ibmi_rpc_sql_total{status=\"ok\"} %" PRIu64 "\n"
        "ibmi_rpc_sql_total{status=\"error\"} %" PRIu64 "\n"
        "# HELP ibmi_rpc_pg_checks_total Total PostgreSQL readiness checks by status\n"
        "# TYPE ibmi_rpc_pg_checks_total counter\n"
        "ibmi_rpc_pg_checks_total{status=\"ok\"} %" PRIu64 "\n"
        "ibmi_rpc_pg_checks_total{status=\"error\"} %" PRIu64 "\n"
        "# HELP ibmi_rpc_pg_reconnects_total Total PostgreSQL automatic reconnections\n"
        "# TYPE ibmi_rpc_pg_reconnects_total counter\n"
        "ibmi_rpc_pg_reconnects_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_batch_submit_total Total batch job submit RPC requests\n"
        "# TYPE ibmi_rpc_batch_submit_total counter\n"
        "ibmi_rpc_batch_submit_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_batch_run_total Total batch job run RPC requests\n"
        "# TYPE ibmi_rpc_batch_run_total counter\n"
        "ibmi_rpc_batch_run_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_splf_total Total spooled file RPC requests\n"
        "# TYPE ibmi_rpc_splf_total counter\n"
        "ibmi_rpc_splf_total %" PRIu64 "\n"
        "# HELP ibmi_rpc_active_conns Current active client worker connections\n"
        "# TYPE ibmi_rpc_active_conns gauge\n"
        "ibmi_rpc_active_conns %" PRIu64 "\n"
        "# HELP ibmi_rpc_rejected_busy_total Total connections rejected with 503 due to max_conns\n"
        "# TYPE ibmi_rpc_rejected_busy_total counter\n"
        "ibmi_rpc_rejected_busy_total %" PRIu64 "\n",
        (uint64_t)atomic_load_explicit(&m->requests_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->health_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->ready_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->metrics_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->calls_ok, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->calls_err, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->cl_ok, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->cl_err, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->sql_ok, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->sql_err, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->pg_checks_ok, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->pg_checks_err, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->pg_reconnects_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->batch_submit_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->batch_run_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->splf_total, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->active_conns, memory_order_relaxed),
        (uint64_t)atomic_load_explicit(&m->rejected_busy_total, memory_order_relaxed));

    rpc_set_response_buf(resp, 200, "OK",
                         "text/plain; version=0.0.4; charset=utf-8", &b);
}

/* =========================================================================
 * 6. POST /api/call/<LIB>/<PGM> and POST /api/call/<PGM>
 * ========================================================================= */

typedef enum {
    RPC_ARG_CHAR = 0,
    RPC_ARG_PACKED,
    RPC_ARG_ZONED,
    RPC_ARG_INT
} RpcArgKind;

typedef struct {
    RpcArgKind kind;
    uint32_t flags;
    const char *type_name;
    const char *dir_name;
    size_t byte_len;
    unsigned digits;
    unsigned scale;
    uint8_t *buf;
} RpcArgSlot;

static void rpc_free_arg_slots(RpcArgSlot *slots, size_t n)
{
    size_t i;
    for (i = 0u; i < n; i++) {
        free(slots[i].buf);
        slots[i].buf = NULL;
    }
}

static int rpc_parse_call_arg(const RpcJson *item, RpcArgSlot *slot,
                              IbmiCallArg *carg, char *err, size_t err_cap)
{
    const RpcJson *jtype;
    const RpcJson *jdir;
    const RpcJson *jval;
    const RpcJson *jlen;
    const RpcJson *jdigits;
    const RpcJson *jscale;
    const char *type_str = "char";
    const char *dir_str = "inout";
    const char *val_str = "";

    memset(slot, 0, sizeof(*slot));
    memset(carg, 0, sizeof(*carg));

    if (item == NULL || item->kind != RPC_JOBJ) {
        snprintf(err, err_cap, "each arg must be a JSON object");
        return -1;
    }

    jtype = rpc_jobj_get(item, "type");
    if (jtype != NULL && jtype->kind != RPC_JNULL) {
        if (jtype->kind != RPC_JSTR) {
            snprintf(err, err_cap, "arg 'type' must be a string");
            return -1;
        }
        type_str = jtype->str;
    }
    if (strcasecmp(type_str, "char") == 0) {
        slot->kind = RPC_ARG_CHAR;
        slot->type_name = "char";
    } else if (strcasecmp(type_str, "packed") == 0) {
        slot->kind = RPC_ARG_PACKED;
        slot->type_name = "packed";
    } else if (strcasecmp(type_str, "zoned") == 0) {
        slot->kind = RPC_ARG_ZONED;
        slot->type_name = "zoned";
    } else if (strcasecmp(type_str, "int") == 0) {
        slot->kind = RPC_ARG_INT;
        slot->type_name = "int";
    } else {
        snprintf(err, err_cap, "unsupported arg type '%s'", type_str);
        return -1;
    }

    jdir = rpc_jobj_get(item, "dir");
    if (jdir != NULL && jdir->kind != RPC_JNULL) {
        if (jdir->kind != RPC_JSTR) {
            snprintf(err, err_cap, "arg 'dir' must be a string");
            return -1;
        }
        dir_str = jdir->str;
    }
    if (strcasecmp(dir_str, "in") == 0) {
        slot->flags = IBMI_ARG_IN;
        slot->dir_name = "in";
    } else if (strcasecmp(dir_str, "out") == 0) {
        slot->flags = IBMI_ARG_OUT;
        slot->dir_name = "out";
    } else if (strcasecmp(dir_str, "inout") == 0) {
        slot->flags = IBMI_ARG_INOUT;
        slot->dir_name = "inout";
    } else {
        snprintf(err, err_cap, "unsupported arg dir '%s'", dir_str);
        return -1;
    }

    jval = rpc_jobj_get(item, "value");
    if (jval != NULL && jval->kind != RPC_JNULL) {
        if (jval->kind == RPC_JSTR || jval->kind == RPC_JNUM) {
            val_str = jval->str;
        } else {
            snprintf(err, err_cap, "arg 'value' must be a string or number");
            return -1;
        }
    }

    jlen = rpc_jobj_get(item, "len");
    jdigits = rpc_jobj_get(item, "digits");
    jscale = rpc_jobj_get(item, "scale");

    if (slot->kind == RPC_ARG_CHAR) {
        size_t vlen = strlen(val_str);
        size_t clen = vlen > 0u ? vlen : 1u;
        if (jlen != NULL && jlen->kind != RPC_JNULL) {
            if (jlen->kind != RPC_JNUM || !jlen->is_int
                    || jlen->i64_val <= 0
                    || jlen->i64_val > (int64_t)RPC_MAX_CHAR_LEN) {
                snprintf(err, err_cap, "char arg 'len' must be 1..%u",
                         RPC_MAX_CHAR_LEN);
                return -1;
            }
            clen = (size_t)jlen->i64_val;
        } else if (clen > RPC_MAX_CHAR_LEN) {
            snprintf(err, err_cap, "char arg exceeds max length %u",
                     RPC_MAX_CHAR_LEN);
            return -1;
        }
        slot->buf = (uint8_t *)malloc(clen + 1u);
        if (slot->buf == NULL) {
            snprintf(err, err_cap, "out of memory");
            return -1;
        }
        memset(slot->buf, ' ', clen);
        if ((slot->flags & IBMI_ARG_IN) != 0u && vlen > 0u) {
            size_t cp = vlen < clen ? vlen : clen;
            memcpy(slot->buf, val_str, cp);
        }
        slot->buf[clen] = '\0';
        slot->byte_len = clen;
        carg->ptr = slot->buf;
        carg->size = clen;
        carg->flags = slot->flags;
        return 0;
    }

    if (slot->kind == RPC_ARG_INT) {
        size_t ilen = 8u;
        int64_t ival = 0;
        if (jlen != NULL && jlen->kind != RPC_JNULL) {
            if (jlen->kind != RPC_JNUM || !jlen->is_int
                    || (jlen->i64_val != 2 && jlen->i64_val != 4
                        && jlen->i64_val != 8)) {
                snprintf(err, err_cap, "int arg 'len' must be 2, 4, or 8");
                return -1;
            }
            ilen = (size_t)jlen->i64_val;
        }
        if ((slot->flags & IBMI_ARG_IN) != 0u && val_str[0] != '\0') {
            if (jval != NULL && jval->kind == RPC_JNUM && jval->is_int) {
                ival = jval->i64_val;
            } else if (ibmi_rt_parse_dec(val_str, 0u, &ival) != 0) {
                snprintf(err, err_cap, "invalid int arg value '%s'", val_str);
                return -1;
            }
            if (ilen == 2u && (ival < INT16_MIN || ival > INT16_MAX)) {
                snprintf(err, err_cap, "int16 arg out of range");
                return -1;
            }
            if (ilen == 4u && (ival < INT32_MIN || ival > INT32_MAX)) {
                snprintf(err, err_cap, "int32 arg out of range");
                return -1;
            }
        }
        slot->buf = (uint8_t *)calloc(1u, ilen);
        if (slot->buf == NULL) {
            snprintf(err, err_cap, "out of memory");
            return -1;
        }
        if (ilen == 2u) {
            int16_t v16 = (int16_t)ival;
            memcpy(slot->buf, &v16, 2u);
        } else if (ilen == 4u) {
            int32_t v32 = (int32_t)ival;
            memcpy(slot->buf, &v32, 4u);
        } else {
            memcpy(slot->buf, &ival, 8u);
        }
        slot->byte_len = ilen;
        carg->ptr = slot->buf;
        carg->size = ilen;
        carg->flags = slot->flags;
        return 0;
    }

    /* PACKED or ZONED */
    {
        unsigned digits = 15u;
        unsigned scale = 0u;
        int64_t scaled_val = 0;

        if (jdigits != NULL && jdigits->kind != RPC_JNULL) {
            if (jdigits->kind != RPC_JNUM || !jdigits->is_int
                    || jdigits->i64_val < 1 || jdigits->i64_val > 18) {
                snprintf(err, err_cap, "decimal arg 'digits' must be 1..18");
                return -1;
            }
            digits = (unsigned)jdigits->i64_val;
        }
        if (jscale != NULL && jscale->kind != RPC_JNULL) {
            if (jscale->kind != RPC_JNUM || !jscale->is_int
                    || jscale->i64_val < 0
                    || jscale->i64_val > (int64_t)digits) {
                snprintf(err, err_cap, "decimal arg 'scale' must be 0..digits");
                return -1;
            }
            scale = (unsigned)jscale->i64_val;
        }
        if ((slot->flags & IBMI_ARG_IN) != 0u && val_str[0] != '\0') {
            if (ibmi_rt_parse_dec(val_str, scale, &scaled_val) != 0) {
                snprintf(err, err_cap, "invalid decimal arg value '%s'",
                         val_str);
                return -1;
            }
            if (ibmi_sql_check_digits_fit(scaled_val, digits) != 0) {
                snprintf(err, err_cap, "decimal arg value overflows %u digits",
                         digits);
                return -1;
            }
        }
        slot->digits = digits;
        slot->scale = scale;

        if (slot->kind == RPC_ARG_PACKED) {
            int plen = ibmi_dec_packed_length(digits);
            if (plen <= 0) {
                snprintf(err, err_cap, "invalid packed digits %u", digits);
                return -1;
            }
            slot->buf = (uint8_t *)calloc(1u, (size_t)plen);
            if (slot->buf == NULL) {
                snprintf(err, err_cap, "out of memory");
                return -1;
            }
            if (digits <= 15u) {
                if (ibmi_dec_packed_encode_i64(scaled_val, digits,
                                               slot->buf, (size_t)plen) != 0) {
                    snprintf(err, err_cap, "packed decimal encode failed");
                    return -1;
                }
            } else {
                ibmi_rt_ds_set_packed(slot->buf, (size_t)plen, 0u,
                                      digits, scale, scaled_val, scale);
            }
            slot->byte_len = (size_t)plen;
        } else {
            slot->buf = (uint8_t *)calloc(1u, (size_t)digits);
            if (slot->buf == NULL) {
                snprintf(err, err_cap, "out of memory");
                return -1;
            }
            if (ibmi_sql_encode_zoned(scaled_val, digits, slot->buf) != 0) {
                snprintf(err, err_cap, "zoned decimal encode failed");
                return -1;
            }
            slot->byte_len = (size_t)digits;
        }
        carg->ptr = slot->buf;
        carg->size = slot->byte_len;
        carg->flags = slot->flags;
        return 0;
    }
}

static void rpc_append_call_args_json(RpcBuf *b, const RpcArgSlot *slots,
                                      size_t n_args)
{
    size_t i;
    rpc_buf_append(b, "\"args\":[");
    for (i = 0u; i < n_args; i++) {
        const RpcArgSlot *s = &slots[i];
        if (i > 0u) {
            rpc_buf_append_c(b, ',');
        }
        rpc_buf_printf(b, "{\"index\":%zu,\"type\":\"%s\",\"dir\":\"%s\",\"value\":",
                       i, s->type_name, s->dir_name);
        if (s->kind == RPC_ARG_CHAR) {
            size_t slen = 0u;
            while (slen < s->byte_len && s->buf[slen] != '\0') {
                slen++;
            }
            while (slen > 0u && s->buf[slen - 1u] == ' ') {
                slen--;
            }
            rpc_buf_append_json_str(b, (const char *)s->buf, slen);
        } else if (s->kind == RPC_ARG_INT) {
            int64_t ival = 0;
            if (s->byte_len == 2u) {
                int16_t v16 = 0;
                memcpy(&v16, s->buf, 2u);
                ival = v16;
            } else if (s->byte_len == 4u) {
                int32_t v32 = 0;
                memcpy(&v32, s->buf, 4u);
                ival = v32;
            } else {
                memcpy(&ival, s->buf, 8u);
            }
            rpc_buf_printf(b, "%" PRId64, ival);
        } else {
            int64_t val = 0;
            char numbuf[64];
            if (s->kind == RPC_ARG_PACKED) {
                if (s->digits <= 15u) {
                    (void)ibmi_dec_packed_decode_i64(s->buf, s->byte_len,
                                                     s->digits, &val);
                } else {
                    val = ibmi_rt_ds_get_packed(s->buf, s->byte_len, 0u,
                                                s->digits, s->scale, s->scale);
                }
            } else {
                (void)ibmi_sql_decode_zoned(s->buf, s->digits, &val);
            }
            ibmi_rt_fmt_dec(val, s->scale, numbuf, sizeof(numbuf));
            rpc_buf_append_json_cstr(b, numbuf);
        }
        rpc_buf_append_c(b, '}');
    }
    rpc_buf_append_c(b, ']');
}

static void rpc_handle_call(const IbmiRpcConfig *cfg, IbmiRpcMetrics *metrics,
                            const char *method, const char *clean_path,
                            const char *body, size_t body_len,
                            IbmiRpcResponse *resp)
{
    char lib[16];
    char pgm[16];
    char err[256];
    const char *rest;
    const char *slash;
    RpcJson *doc = NULL;
    const char *req_user = NULL;
    const char *req_curlib = NULL;
    RpcArgSlot slots[IBMI_RPC_MAX_ARGS];
    IbmiCallArg cargs[IBMI_RPC_MAX_ARGS];
    size_t n_args = 0u;
    IbmiJob job;
    int job_init = 0;
    int rrc;
    int crc;
    RpcBuf out;

    memset(slots, 0, sizeof(slots));
    memset(cargs, 0, sizeof(cargs));
    lib[0] = '\0';
    pgm[0] = '\0';
    err[0] = '\0';

    if (strcmp(method, "POST") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->calls_total++;
    }
    if (body_len > IBMI_RPC_MAX_BODY) {
        if (metrics != NULL) metrics->calls_err++;
        rpc_set_error_json(resp, 413, "Payload Too Large",
                           "request body exceeds limit");
        return;
    }

    if (strncmp(clean_path, "/api/call/", 10u) != 0) {
        if (metrics != NULL) metrics->calls_err++;
        rpc_set_error_json(resp, 400, "Bad Request",
                           "expected /api/call/<PGM> or /api/call/<LIB>/<PGM>");
        return;
    }
    rest = clean_path + 10u;
    if (*rest == '\0') {
        if (metrics != NULL) metrics->calls_err++;
        rpc_set_error_json(resp, 400, "Bad Request", "missing program name");
        return;
    }
    slash = strchr(rest, '/');
    if (slash == NULL) {
        if (rpc_copy_upper_ident(rest, strlen(rest), pgm, sizeof(pgm)) != 0) {
            if (metrics != NULL) metrics->calls_err++;
            rpc_set_error_json(resp, 400, "Bad Request",
                               "invalid program name");
            return;
        }
    } else {
        const char *seg2 = slash + 1;
        if (strchr(seg2, '/') != NULL) {
            if (metrics != NULL) metrics->calls_err++;
            rpc_set_error_json(resp, 400, "Bad Request",
                               "invalid path segments in /api/call");
            return;
        }
        if (rpc_copy_upper_ident(rest, (size_t)(slash - rest),
                                 lib, sizeof(lib)) != 0
                || rpc_copy_upper_ident(seg2, strlen(seg2),
                                        pgm, sizeof(pgm)) != 0) {
            if (metrics != NULL) metrics->calls_err++;
            rpc_set_error_json(resp, 400, "Bad Request",
                               "invalid library or program name");
            return;
        }
    }

    /* Optional JSON body (empty or whitespace-only -> 0 args). */
    if (body != NULL && body_len > 0u) {
        size_t ws = 0u;
        while (ws < body_len && isspace((unsigned char)body[ws])) {
            ws++;
        }
        if (ws < body_len) {
            doc = rpc_json_parse(body, body_len, err, sizeof(err));
            if (doc == NULL || doc->kind != RPC_JOBJ) {
                rpc_json_free(doc);
                if (metrics != NULL) metrics->calls_err++;
                rpc_set_error_json(resp, 400, "Bad Request",
                                   err[0] ? err : "request body must be a JSON object");
                return;
            }
            if (rpc_extract_opt_str(doc, "user", &req_user,
                                    err, sizeof(err)) != 0
                    || rpc_extract_opt_str(doc, "curlib", &req_curlib,
                                           err, sizeof(err)) != 0) {
                rpc_json_free(doc);
                if (metrics != NULL) metrics->calls_err++;
                rpc_set_error_json(resp, 400, "Bad Request", err);
                return;
            }
            {
                const RpcJson *jargs = rpc_jobj_get(doc, "args");
                if (jargs != NULL && jargs->kind != RPC_JNULL) {
                    size_t i;
                    if (jargs->kind != RPC_JARR) {
                        rpc_json_free(doc);
                        if (metrics != NULL) metrics->calls_err++;
                        rpc_set_error_json(resp, 400, "Bad Request",
                                           "'args' must be a JSON array");
                        return;
                    }
                    if (jargs->count > IBMI_RPC_MAX_ARGS) {
                        rpc_json_free(doc);
                        if (metrics != NULL) metrics->calls_err++;
                        rpc_set_error_json(resp, 400, "Bad Request",
                                           "too many arguments");
                        return;
                    }
                    for (i = 0u; i < jargs->count; i++) {
                        if (rpc_parse_call_arg(jargs->items[i], &slots[n_args],
                                               &cargs[n_args],
                                               err, sizeof(err)) != 0) {
                            rpc_free_arg_slots(slots, n_args + 1u);
                            rpc_json_free(doc);
                            if (metrics != NULL) metrics->calls_err++;
                            rpc_set_error_json(resp, 400, "Bad Request", err);
                            return;
                        }
                        n_args++;
                    }
                }
            }
        }
    }

    if (rpc_setup_job(&job, cfg, req_user, req_curlib, err, sizeof(err)) != 0) {
        rpc_free_arg_slots(slots, n_args);
        rpc_json_free(doc);
        if (metrics != NULL) metrics->calls_err++;
        rpc_set_error_json(resp, 500, "Internal Server Error", err);
        return;
    }
    job_init = 1;

    int is_so = 1;
    if (job.ppcrun_path[0] != '\0') {
        rrc = ibmi_job_resolve_program_kind(&job, lib[0] ? lib : NULL, pgm,
                                            &is_so, NULL, 0u, NULL, 0u,
                                            err, sizeof(err));
    } else {
        rrc = ibmi_job_resolve_native(&job, lib[0] ? lib : NULL, pgm,
                                      NULL, 0u, err, sizeof(err));
    }
    if (rrc == 1) {
        char nf_err[128];
        snprintf(nf_err, sizeof(nf_err), "program %s/%s not found",
                 lib[0] ? lib : "*LIBL", pgm);
        if (job_init) ibmi_job_free(&job);
        rpc_free_arg_slots(slots, n_args);
        rpc_json_free(doc);
        if (metrics != NULL) metrics->calls_err++;
        rpc_set_error_json(resp, 404, "Not Found", nf_err);
        return;
    }
    if (rrc < 0) {
        if (job_init) ibmi_job_free(&job);
        rpc_free_arg_slots(slots, n_args);
        rpc_json_free(doc);
        if (metrics != NULL) metrics->calls_err++;
        rpc_set_error_json(resp, 500, "Internal Server Error",
                           err[0] ? err : "program resolution error");
        return;
    }

    if (!is_so) {
        /* Marshal CHAR (ASCII -> CP037) and INT (host -> big-endian) for native *PGM */
        size_t ai;
        for (ai = 0u; ai < n_args; ai++) {
            RpcArgSlot *sl = &slots[ai];
            if (sl->buf == NULL || sl->byte_len == 0u) continue;
            if (sl->kind == RPC_ARG_CHAR) {
                size_t bi;
                for (bi = 0u; bi < sl->byte_len; bi++) {
                    uint8_t eb = ibmi_latin1_to_cp037[sl->buf[bi]];
                    sl->buf[bi] = eb ? eb : 0x40u;
                }
            } else if (sl->kind == RPC_ARG_INT) {
                if (sl->byte_len == 2u) {
                    uint16_t v;
                    memcpy(&v, sl->buf, 2u);
                    sl->buf[0] = (uint8_t)(v >> 8);
                    sl->buf[1] = (uint8_t)(v & 0xFFu);
                } else if (sl->byte_len == 4u) {
                    uint32_t v;
                    memcpy(&v, sl->buf, 4u);
                    sl->buf[0] = (uint8_t)(v >> 24);
                    sl->buf[1] = (uint8_t)(v >> 16);
                    sl->buf[2] = (uint8_t)(v >> 8);
                    sl->buf[3] = (uint8_t)(v & 0xFFu);
                } else if (sl->byte_len == 8u) {
                    uint64_t v;
                    memcpy(&v, sl->buf, 8u);
                    sl->buf[0] = (uint8_t)(v >> 56);
                    sl->buf[1] = (uint8_t)(v >> 48);
                    sl->buf[2] = (uint8_t)(v >> 40);
                    sl->buf[3] = (uint8_t)(v >> 32);
                    sl->buf[4] = (uint8_t)(v >> 24);
                    sl->buf[5] = (uint8_t)(v >> 16);
                    sl->buf[6] = (uint8_t)(v >> 8);
                    sl->buf[7] = (uint8_t)(v & 0xFFu);
                }
            }
        }
    }

    crc = ibmi_job_call_native(&job, lib[0] ? lib : NULL, pgm,
                               n_args > 0u ? cargs : NULL, n_args,
                               err, sizeof(err));
    if (crc == 0 && !is_so) {
        size_t ai;
        for (ai = 0u; ai < n_args; ai++) {
            RpcArgSlot *sl = &slots[ai];
            if (sl->buf == NULL || sl->byte_len == 0u) continue;
            if (sl->kind == RPC_ARG_CHAR) {
                size_t bi;
                for (bi = 0u; bi < sl->byte_len; bi++) {
                    uint32_t cp = ibmi_cp037[sl->buf[bi]];
                    sl->buf[bi] = (cp >= 0x20u && cp <= 0x7Eu) ? (uint8_t)cp : (uint8_t)' ';
                }
            } else if (sl->kind == RPC_ARG_INT) {
                if (sl->byte_len == 2u) {
                    uint16_t v = ((uint16_t)sl->buf[0] << 8) | (uint16_t)sl->buf[1];
                    memcpy(sl->buf, &v, 2u);
                } else if (sl->byte_len == 4u) {
                    uint32_t v = ((uint32_t)sl->buf[0] << 24) | ((uint32_t)sl->buf[1] << 16)
                               | ((uint32_t)sl->buf[2] << 8) | (uint32_t)sl->buf[3];
                    memcpy(sl->buf, &v, 4u);
                } else if (sl->byte_len == 8u) {
                    uint64_t v = ((uint64_t)sl->buf[0] << 56) | ((uint64_t)sl->buf[1] << 48)
                               | ((uint64_t)sl->buf[2] << 40) | ((uint64_t)sl->buf[3] << 32)
                               | ((uint64_t)sl->buf[4] << 24) | ((uint64_t)sl->buf[5] << 16)
                               | ((uint64_t)sl->buf[6] << 8) | (uint64_t)sl->buf[7];
                    memcpy(sl->buf, &v, 8u);
                }
            }
        }
    }
    if (crc != 0) {
        rpc_buf_init(&out);
        rpc_buf_append(&out, "{\"ok\":false,\"lib\":");
        rpc_buf_append_json_cstr(&out, lib[0] ? lib : "*LIBL");
        rpc_buf_append(&out, ",\"pgm\":");
        rpc_buf_append_json_cstr(&out, pgm);
        rpc_buf_printf(&out, ",\"rc\":%d,\"error\":", crc);
        rpc_buf_append_json_cstr(&out, err[0] ? err : "program execution failed");
        rpc_buf_append_c(&out, ',');
        rpc_append_msgq_json(&out, &job.msgq);
        rpc_buf_append_c(&out, '}');
        ibmi_job_free(&job);
        rpc_free_arg_slots(slots, n_args);
        rpc_json_free(doc);
        if (metrics != NULL) metrics->calls_err++;
        rpc_set_response_buf(resp, 500, "Internal Server Error",
                             "application/json", &out);
        return;
    }

    rpc_buf_init(&out);
    rpc_buf_append(&out, "{\"ok\":true,\"lib\":");
    rpc_buf_append_json_cstr(&out, lib[0] ? lib : "*LIBL");
    rpc_buf_append(&out, ",\"pgm\":");
    rpc_buf_append_json_cstr(&out, pgm);
    rpc_buf_append_c(&out, ',');
    rpc_append_call_args_json(&out, slots, n_args);
    rpc_buf_append_c(&out, ',');
    rpc_append_msgq_json(&out, &job.msgq);
    rpc_buf_append_c(&out, '}');

    ibmi_job_free(&job);
    rpc_free_arg_slots(slots, n_args);
    rpc_json_free(doc);
    if (metrics != NULL) metrics->calls_ok++;
    rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
}

/* =========================================================================
 * 7. POST /api/cl
 * ========================================================================= */

static void rpc_handle_cl(const IbmiRpcConfig *cfg, IbmiRpcMetrics *metrics,
                          const char *method,
                          const char *body, size_t body_len,
                          IbmiRpcResponse *resp)
{
    char err[256];
    RpcJson *doc = NULL;
    const RpcJson *jcmd;
    const char *req_user = NULL;
    const char *req_curlib = NULL;
    IbmiJob job;
    IbmiBuildCtx bctx;
    IbmiBuildResult bres;
    RpcBuf out;
    size_t i;

    err[0] = '\0';
    if (strcmp(method, "POST") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->cl_total++;
    }
    if (body_len > IBMI_RPC_MAX_BODY) {
        if (metrics != NULL) metrics->cl_err++;
        rpc_set_error_json(resp, 413, "Payload Too Large",
                           "request body exceeds limit");
        return;
    }
    if (body == NULL || body_len == 0u) {
        if (metrics != NULL) metrics->cl_err++;
        rpc_set_error_json(resp, 400, "Bad Request", "missing JSON body");
        return;
    }

    doc = rpc_json_parse(body, body_len, err, sizeof(err));
    if (doc == NULL || doc->kind != RPC_JOBJ) {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->cl_err++;
        rpc_set_error_json(resp, 400, "Bad Request",
                           err[0] ? err : "request body must be a JSON object");
        return;
    }
    jcmd = rpc_jobj_get(doc, "cmd");
    if (jcmd == NULL || jcmd->kind != RPC_JSTR || jcmd->str[0] == '\0') {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->cl_err++;
        rpc_set_error_json(resp, 400, "Bad Request",
                           "missing or empty 'cmd' string");
        return;
    }
    if (rpc_extract_opt_str(doc, "user", &req_user, err, sizeof(err)) != 0
            || rpc_extract_opt_str(doc, "curlib", &req_curlib,
                                   err, sizeof(err)) != 0) {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->cl_err++;
        rpc_set_error_json(resp, 400, "Bad Request", err);
        return;
    }

    if (rpc_setup_job(&job, cfg, req_user, req_curlib, err, sizeof(err)) != 0) {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->cl_err++;
        rpc_set_error_json(resp, 500, "Internal Server Error", err);
        return;
    }

    ibmi_build_ctx_init(&bctx, &job);
    if (cfg != NULL && cfg->src_dir != NULL && cfg->src_dir[0] != '\0') {
        bctx.src_root = cfg->src_dir;
    }
    if (cfg != NULL && cfg->confine_paths) {
        bctx.confine_paths = 1;
        bctx.disallow_host_build = cfg->enable_cl_build ? 0 : 1;
        bctx.tostmf_root = (cfg->spool_dir != NULL && cfg->spool_dir[0] != '\0')
                           ? cfg->spool_dir : job.spool_dir;
    }
    (void)ibmi_build_exec_cl(&bctx, jcmd->str, &bres);

    if (bres.rc == 0) {
        if (metrics != NULL) metrics->cl_ok++;
    } else {
        if (metrics != NULL) metrics->cl_err++;
    }

    rpc_buf_init(&out);
    rpc_buf_printf(&out, "{\"ok\":%s,\"rc\":%d,\"command\":",
                   bres.rc == 0 ? "true" : "false", bres.rc);
    rpc_buf_append_json_cstr(&out, bres.command);
    rpc_buf_append(&out, ",\"target_lib\":");
    rpc_buf_append_json_cstr(&out, bres.target_lib);
    rpc_buf_append(&out, ",\"target_obj\":");
    rpc_buf_append_json_cstr(&out, bres.target_obj);
    rpc_buf_append(&out, ",\"summary\":");
    rpc_buf_append_json_cstr(&out, bres.summary);
    rpc_buf_append(&out, ",\"diags\":[");
    for (i = 0u; i < bres.diag_count && i < IBMI_BUILD_MAX_DIAGS; i++) {
        const IbmiBuildDiag *d = &bres.diags[i];
        if (i > 0u) {
            rpc_buf_append_c(&out, ',');
        }
        rpc_buf_append(&out, "{\"msgid\":");
        rpc_buf_append_json_cstr(&out, d->msgid);
        rpc_buf_printf(&out, ",\"severity\":%d,\"line\":%u,\"file\":",
                       d->severity, d->line);
        rpc_buf_append_json_cstr(&out, d->file);
        rpc_buf_append(&out, ",\"text\":");
        rpc_buf_append_json_cstr(&out, d->text);
        rpc_buf_append_c(&out, '}');
    }
    rpc_buf_append(&out, "],");
    rpc_append_msgq_json(&out, &job.msgq);
    rpc_buf_append_c(&out, '}');

    ibmi_job_free(&job);
    rpc_json_free(doc);
    rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
}

/* =========================================================================
 * 8. POST /api/sql
 * ========================================================================= */

static void rpc_sql_skip_ws_and_comments(const char **pp)
{
    const char *p = *pp;
    while (p != NULL && *p != '\0') {
        ibmi_sql_skip_ws(&p);
        if (p[0] == '-' && p[1] == '-') {
            p += 2;
            while (*p != '\0' && *p != '\n') p++;
            continue;
        }
        if (p[0] == '/' && p[1] == '*') {
            p += 2;
            while (*p != '\0' && !(p[0] == '*' && p[1] == '/')) p++;
            if (*p != '\0') p += 2;
            continue;
        }
        break;
    }
    *pp = p;
}

static const char *strcasestr_ascii(const char *hay, const char *needle)
{
    size_t nlen;
    if (hay == NULL || needle == NULL || needle[0] == '\0') return NULL;
    nlen = strlen(needle);
    for (; *hay != '\0'; hay++) {
        if (strncasecmp(hay, needle, nlen) == 0) return hay;
    }
    return NULL;
}

static int rpc_sql_is_select(const char *sql)
{
    const char *p = sql;
    if (p == NULL) {
        return 0;
    }
    rpc_sql_skip_ws_and_comments(&p);
    return ibmi_sql_peek_kw(p, "SELECT");
}

static int rpc_sql_refs_internal_table(const char *sql)
{
    const char *p = sql;
    if (p == NULL) return 0;
    while (*p != '\0') {
        if (*p == '\'') {
            p++;
            while (*p != '\0') {
                if (*p == '\'' && p[1] == '\'') { p += 2; continue; }
                if (*p == '\'') { p++; break; }
                p++;
            }
            continue;
        }
        if (*p == '_'
                && strncasecmp(p, "_ibmi_", 6u) == 0
                && (p == sql || (!isalnum((unsigned char)p[-1]) && p[-1] != '_'))) {
            return 1;
        }
        p++;
    }
    return 0;
}

static void rpc_handle_sql(const IbmiRpcConfig *cfg, IbmiRpcMetrics *metrics,
                           const char *method,
                           const char *body, size_t body_len,
                           IbmiRpcResponse *resp)
{
    char err[256];
    RpcJson *doc = NULL;
    const RpcJson *jsql;
    const char *req_user = NULL;
    const char *req_curlib = NULL;
    IbmiJob job;
    IbmiRpgSql sql_ctx;
    RpcBuf out;

    err[0] = '\0';
    if (strcmp(method, "POST") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->sql_total++;
    }
    if (body_len > IBMI_RPC_MAX_BODY) {
        if (metrics != NULL) metrics->sql_err++;
        rpc_set_error_json(resp, 413, "Payload Too Large",
                           "request body exceeds limit");
        return;
    }
    if (body == NULL || body_len == 0u) {
        if (metrics != NULL) metrics->sql_err++;
        rpc_set_error_json(resp, 400, "Bad Request", "missing JSON body");
        return;
    }

    doc = rpc_json_parse(body, body_len, err, sizeof(err));
    if (doc == NULL || doc->kind != RPC_JOBJ) {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->sql_err++;
        rpc_set_error_json(resp, 400, "Bad Request",
                           err[0] ? err : "request body must be a JSON object");
        return;
    }
    jsql = rpc_jobj_get(doc, "sql");
    if (jsql == NULL || jsql->kind != RPC_JSTR || jsql->str[0] == '\0') {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->sql_err++;
        rpc_set_error_json(resp, 400, "Bad Request",
                           "missing or empty 'sql' string");
        return;
    }
    if (rpc_extract_opt_str(doc, "user", &req_user, err, sizeof(err)) != 0
            || rpc_extract_opt_str(doc, "curlib", &req_curlib,
                                   err, sizeof(err)) != 0) {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->sql_err++;
        rpc_set_error_json(resp, 400, "Bad Request", err);
        return;
    }

    if (rpc_setup_job(&job, cfg, req_user, req_curlib, err, sizeof(err)) != 0) {
        rpc_json_free(doc);
        if (metrics != NULL) metrics->sql_err++;
        rpc_set_error_json(resp, 500, "Internal Server Error", err);
        return;
    }

    ibmi_rt_sql_init(&sql_ctx, &job);
    rpc_buf_init(&out);

    if (rpc_sql_refs_internal_table(jsql->str)) {
        if (metrics != NULL) metrics->sql_err++;
        rpc_buf_append(&out, "{\"ok\":false,\"sqlcode\":-551,"
                             "\"sqlstate\":\"42501\",\"error\":"
                             "\"access to internal _ibmi_* tables is forbidden\"}");
    } else if (rpc_sql_is_select(jsql->str)) {
        int handled_pg = 0;

        /* Prefer native PostgreSQL SQL pushdown when PG is attached. */
        if (job.pg != NULL) {
            char *pg_sql = (char *)malloc(RPC_PG_SQL_CAP);
            size_t param_count = 0u;
            const char *def_schema = ibmi_job_resolve_pg_schema(&job, NULL, 0,
                                                                NULL, 0u);
            const char *qtemp_schema = ibmi_job_qtemp_pg_name(&job);
            if (def_schema == NULL) {
                def_schema = "public";
            }
            if (pg_sql != NULL) {
                int trc = ibmi_pg_translate_select_sql_ex(
                    jsql->str, def_schema, qtemp_schema, pg_sql, RPC_PG_SQL_CAP,
                    &param_count, err, sizeof(err));
                if (trc != 0 && strcasestr_ascii(jsql->str, "FINAL") != NULL
                        && strcasestr_ascii(jsql->str, "TABLE") != NULL) {
                    if (metrics != NULL) metrics->sql_err++;
                    rpc_buf_append(&out, "{\"ok\":false,\"sqlcode\":-104,"
                                         "\"sqlstate\":\"25006\",\"error\":"
                                         "\"mutating FINAL TABLE statement rejected in read-only SELECT mode\"}");
                    handled_pg = 1;
                } else if (trc < 0) {
                    /* Fail-closed on rejected / multi-statement SQL. */
                    if (metrics != NULL) metrics->sql_err++;
                    rpc_buf_append(&out, "{\"ok\":false,\"sqlcode\":-104,"
                                         "\"sqlstate\":\"42601\",\"error\":");
                    rpc_buf_append_json_cstr(&out, err[0] ? err : "invalid SQL");
                    rpc_buf_append_c(&out, '}');
                    handled_pg = 1;
                } else if (trc == 0 && param_count == 0u) {
                    if (strncasecmp(pg_sql, "INSERT ", 7u) == 0
                            || strncasecmp(pg_sql, "UPDATE ", 7u) == 0
                            || strncasecmp(pg_sql, "DELETE ", 7u) == 0) {
                        /* Reject mutating SELECT ... FROM FINAL TABLE (...) in read-only SELECT mode. */
                        if (metrics != NULL) metrics->sql_err++;
                        rpc_buf_append(&out, "{\"ok\":false,\"sqlcode\":-104,"
                                             "\"sqlstate\":\"25006\",\"error\":"
                                             "\"mutating FINAL TABLE statement rejected in read-only SELECT mode\"}");
                        handled_pg = 1;
                    } else {
                        IbmiPgQueryResult pgr;
                        int started_ro_tx = 0;
                        int ro_ok = 1;
                        int qrc = -1;
                        char tx_err[128];
                        memset(&pgr, 0, sizeof(pgr));
                        tx_err[0] = '\0';
                        if (!ibmi_pg_in_transaction(job.pg)) {
                            if (ibmi_pg_exec_simple(job.pg,
                                                    "BEGIN TRANSACTION READ ONLY",
                                                    tx_err, sizeof(tx_err)) == 0) {
                                started_ro_tx = 1;
                            } else {
                                ro_ok = 0;
                            }
                        }
                        if (!ro_ok) {
                            /* Fail closed: never execute /api/sql SELECT outside READ ONLY tx. */
                            if (metrics != NULL) metrics->sql_err++;
                            rpc_buf_append(&out, "{\"ok\":false,\"sqlcode\":-901,"
                                                 "\"sqlstate\":\"58004\",\"error\":");
                            rpc_buf_append_json_cstr(
                                &out, tx_err[0] ? tx_err
                                                : "failed to begin read-only transaction");
                            rpc_buf_append_c(&out, '}');
                            handled_pg = 1;
                        } else {
                            qrc = ibmi_pg_query(job.pg, pg_sql, NULL, 0u, &pgr,
                                                err, sizeof(err));
                            if (started_ro_tx) {
                                (void)ibmi_pg_exec_simple(job.pg, "ROLLBACK",
                                                          tx_err, sizeof(tx_err));
                            }
                            if (qrc == 0) {
                                size_t c, r;
                                rpc_buf_append(&out,
                                    "{\"ok\":true,\"sqlcode\":0,\"sqlstate\":\"00000\","
                                    "\"columns\":[");
                                for (c = 0u; c < pgr.col_count; c++) {
                                    if (c > 0u) rpc_buf_append_c(&out, ',');
                                    rpc_buf_append_json_cstr(
                                        &out, pgr.col_names != NULL
                                              && pgr.col_names[c] != NULL
                                              ? pgr.col_names[c] : "");
                                }
                                rpc_buf_append(&out, "],\"rows\":[");
                                for (r = 0u; r < pgr.row_count; r++) {
                                    if (r > 0u) rpc_buf_append_c(&out, ',');
                                    rpc_buf_append_c(&out, '[');
                                    for (c = 0u; c < pgr.col_count; c++) {
                                        const char *cell = (pgr.rows != NULL
                                                            && pgr.rows[r] != NULL)
                                                           ? pgr.rows[r][c] : NULL;
                                        if (c > 0u) rpc_buf_append_c(&out, ',');
                                        if (cell == NULL) {
                                            rpc_buf_append(&out, "null");
                                        } else {
                                            rpc_buf_append_json_cstr(&out, cell);
                                        }
                                    }
                                    rpc_buf_append_c(&out, ']');
                                }
                                rpc_buf_printf(&out, "],\"row_count\":%zu}",
                                               pgr.row_count);
                                ibmi_pg_query_result_free(&pgr);
                                if (metrics != NULL) metrics->sql_ok++;
                                handled_pg = 1;
                            } else {
                                /* Only fall back to local IbmiStore when PG reports missing
                                 * relation (42P01 / "relation ... does not exist"). Never fall
                                 * through on read-only (25006), permission, or SQL errors. */
                                int is_missing_rel = (strstr(err, "42P01") != NULL)
                                    || (strstr(err, "relation") != NULL
                                        && strstr(err, "does not exist") != NULL);
                                if (!is_missing_rel) {
                                    const char *st = (strstr(err, "read-only") != NULL
                                                      || strstr(err, "25006") != NULL)
                                                     ? "25006" : "42601";
                                    if (metrics != NULL) metrics->sql_err++;
                                    rpc_buf_printf(&out,
                                        "{\"ok\":false,\"sqlcode\":-104,\"sqlstate\":\"%s\",\"error\":",
                                        st);
                                    rpc_buf_append_json_cstr(
                                        &out, err[0] ? err : "PostgreSQL query failed");
                                    rpc_buf_append_c(&out, '}');
                                    handled_pg = 1;
                                }
                            }
                        }
                    }
                }
                free(pg_sql);
            }
        }

        if (!handled_pg) {
            int rc = ibmi_rt_sql_declare_cursor(&sql_ctx, "RPCCUR", jsql->str);
            if (rc == 0) {
                rc = ibmi_rt_sql_open_cursor(&sql_ctx, "RPCCUR", NULL, 0u);
            }
            if (rc == 0) {
                const IbmiRpgSqlCursor *cur = &sql_ctx.cursors[0];
                size_t col_count = (cur->row_count > 0u && cur->rows != NULL)
                                   ? cur->rows[0].col_count : 0u;
                size_t r, c;
                rpc_buf_append(&out,
                    "{\"ok\":true,\"sqlcode\":0,\"sqlstate\":\"00000\","
                    "\"columns\":[");
                for (c = 0u; c < col_count; c++) {
                    if (c > 0u) rpc_buf_append_c(&out, ',');
                    rpc_buf_printf(&out, "\"col%zu\"", c + 1u);
                }
                rpc_buf_append(&out, "],\"rows\":[");
                for (r = 0u; r < cur->row_count; r++) {
                    const IbmiRpgSqlRow *row = &cur->rows[r];
                    if (r > 0u) rpc_buf_append_c(&out, ',');
                    rpc_buf_append_c(&out, '[');
                    for (c = 0u; c < row->col_count; c++) {
                        const IbmiRpgSqlCell *cell = &row->cols[c];
                        if (c > 0u) rpc_buf_append_c(&out, ',');
                        if (cell->is_null) {
                            rpc_buf_append(&out, "null");
                        } else if (cell->kind == IBMI_SQLVAL_INT) {
                            rpc_buf_printf(&out, "%" PRId64, cell->i64_val);
                        } else if (cell->kind == IBMI_SQLVAL_DEC) {
                            char numbuf[64];
                            ibmi_rt_fmt_dec(cell->i64_val, cell->scale,
                                            numbuf, sizeof(numbuf));
                            rpc_buf_append_json_cstr(&out, numbuf);
                        } else if (cell->kind == IBMI_SQLVAL_DEC128) {
                            char numbuf[80];
                            ibmi_rt_fmt_dec128(cell->i128_val, cell->scale,
                                               numbuf, sizeof(numbuf));
                            rpc_buf_append_json_cstr(&out, numbuf);
                        } else {
                            rpc_buf_append_json_cstr(&out, cell->str_val);
                        }
                    }
                    rpc_buf_append_c(&out, ']');
                }
                rpc_buf_printf(&out, "],\"row_count\":%zu}", cur->row_count);
                if (metrics != NULL) metrics->sql_ok++;
            } else {
                rpc_buf_printf(&out, "{\"ok\":false,\"sqlcode\":%" PRId32
                                     ",\"sqlstate\":",
                               sql_ctx.sqlcode);
                rpc_buf_append_json_cstr(&out, sql_ctx.sqlstate);
                rpc_buf_append(&out, ",\"error\":");
                rpc_buf_append_json_cstr(&out,
                    sql_ctx.last_err[0] ? sql_ctx.last_err : "SQL query failed");
                rpc_buf_append_c(&out, '}');
                if (metrics != NULL) metrics->sql_err++;
            }
        }
    } else if (cfg != NULL && cfg->sql_readonly) {
        if (metrics != NULL) metrics->sql_err++;
        rpc_buf_append(&out, "{\"ok\":false,\"sqlcode\":-104,"
                             "\"sqlstate\":\"25006\",\"error\":"
                             "\"mutating SQL rejected: /api/sql is configured read-only\"}");
    } else {
        int rc = ibmi_rt_sql_exec(&sql_ctx, jsql->str, NULL, 0u);
        int ok = (rc >= 0);
        if (ok) {
            if (metrics != NULL) metrics->sql_ok++;
        } else {
            if (metrics != NULL) metrics->sql_err++;
        }
        rpc_buf_printf(&out, "{\"ok\":%s,\"sqlcode\":%d,\"sqlstate\":",
                       ok ? "true" : "false", rc);
        rpc_buf_append_json_cstr(&out, sql_ctx.sqlstate);
        rpc_buf_printf(&out, ",\"rows_affected\":%" PRId32,
                       sql_ctx.sqlerrd[2]);
        if (!ok) {
            rpc_buf_append(&out, ",\"error\":");
            rpc_buf_append_json_cstr(&out,
                sql_ctx.last_err[0] ? sql_ctx.last_err : "SQL statement failed");
        }
        rpc_buf_append_c(&out, '}');
    }

    ibmi_rt_sql_free(&sql_ctx);
    ibmi_job_free(&job);
    rpc_json_free(doc);
    rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
}

/* =========================================================================
 * 8B. Batch Job Queue & Spooled-File (*SPLF) HTTP/JSON RPC Endpoints
 * ========================================================================= */

static void rpc_derive_sub_dir(const IbmiRpcConfig *cfg,
                               const char *explicit_dir,
                               const char *env_name,
                               const char *sub_name,
                               char *out, size_t cap)
{
    const char *env_dir;
    const char *env_root;

    if (out == NULL || cap == 0u) {
        return;
    }
    out[0] = '\0';

    if (explicit_dir != NULL && explicit_dir[0] != '\0') {
        snprintf(out, cap, "%s", explicit_dir);
        return;
    }
    env_dir = (env_name != NULL) ? getenv(env_name) : NULL;
    if (env_dir != NULL && env_dir[0] != '\0') {
        snprintf(out, cap, "%s", env_dir);
        return;
    }
    env_root = getenv("IBMI_LIB_ROOT");
    if (env_root != NULL && env_root[0] != '\0') {
        snprintf(out, cap, "%s/%s", env_root, sub_name);
        return;
    }
    if (cfg != NULL && cfg->libs != NULL && cfg->n_libs > 0u) {
        size_t i;
        for (i = 0u; i < cfg->n_libs; i++) {
            const char *spec = cfg->libs[i];
            const char *eq;
            const char *path;
            char lib_name[64];
            if (spec == NULL || spec[0] == '\0') {
                continue;
            }
            eq = strchr(spec, '=');
            if (eq != NULL) {
                size_t nlen = (size_t)(eq - spec);
                if (nlen >= sizeof(lib_name)) {
                    nlen = sizeof(lib_name) - 1u;
                }
                memcpy(lib_name, spec, nlen);
                lib_name[nlen] = '\0';
                path = eq + 1;
            } else {
                lib_name[0] = '\0';
                path = spec;
            }
            if (path[0] == '\0') {
                continue;
            }
            if (lib_name[0] != '\0') {
                const char *slash = strrchr(path, '/');
                const char *base = (slash != NULL) ? (slash + 1) : path;
                if (strcasecmp(base, lib_name) == 0) {
                    if (slash == NULL) {
                        snprintf(out, cap, "./%s", sub_name);
                    } else if (slash == path) {
                        snprintf(out, cap, "/%s", sub_name);
                    } else {
                        size_t plen = (size_t)(slash - path);
                        snprintf(out, cap, "%.*s/%s",
                                 (int)plen, path, sub_name);
                    }
                    return;
                }
            }
            snprintf(out, cap, "%s/%s", path, sub_name);
            return;
        }
    }
    snprintf(out, cap, "./%s", sub_name);
}

static const char *rpc_resolve_pg_schema(const IbmiRpcConfig *cfg)
{
    if (cfg != NULL && cfg->pg_schema != NULL && cfg->pg_schema[0] != '\0') {
        return cfg->pg_schema;
    }
    if (cfg != NULL && cfg->default_curlib != NULL
            && cfg->default_curlib[0] != '\0') {
        return cfg->default_curlib;
    }
    return "public";
}

static int rpc_url_decode(const char *src, size_t src_len, int plus_as_space,
                          char *dst, size_t dst_cap)
{
    size_t i = 0u, o = 0u;
    if (dst == NULL || dst_cap == 0u) {
        return -1;
    }
    while (i < src_len) {
        char c = src[i];
        if (c == '%') {
            int hi, lo;
            if (i + 2u >= src_len) {
                return -1;
            }
            hi = rpc_hex_digit(src[i + 1u]);
            lo = rpc_hex_digit(src[i + 2u]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            c = (char)((hi << 4) | lo);
            if (c == '\0') {
                return -1;
            }
            i += 3u;
        } else if (plus_as_space && c == '+') {
            c = ' ';
            i++;
        } else {
            i++;
        }
        if (o + 1u >= dst_cap) {
            return -1;
        }
        dst[o++] = c;
    }
    dst[o] = '\0';
    return 0;
}

static int rpc_query_get_param(const char *query, const char *key,
                               char *out, size_t cap)
{
    const char *p;
    size_t klen;

    if (out != NULL && cap > 0u) {
        out[0] = '\0';
    }
    if (query == NULL || query[0] == '\0' || key == NULL || key[0] == '\0') {
        return 0;
    }
    klen = strlen(key);
    p = query;
    while (*p != '\0') {
        const char *amp = strchr(p, '&');
        size_t seg_len = (amp != NULL) ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', seg_len);
        if (eq != NULL) {
            size_t pklen = (size_t)(eq - p);
            if (pklen == klen && strncasecmp(p, key, klen) == 0) {
                const char *val = eq + 1;
                size_t vlen = seg_len - pklen - 1u;
                if (rpc_url_decode(val, vlen, 1, out, cap) == 0) {
                    return 1;
                }
                return 0;
            }
        }
        if (amp == NULL) {
            break;
        }
        p = amp + 1;
    }
    return 0;
}

static void rpc_append_batch_job_fields(RpcBuf *b, const IbmiBatchJob *bj)
{
    rpc_buf_printf(b, "\"seq\":%" PRIu64 ",\"job_id\":", bj->seq);
    rpc_buf_append_json_cstr(b, bj->job_id);
    rpc_buf_append(b, ",\"job_name\":");
    rpc_buf_append_json_cstr(b, bj->job_name);
    rpc_buf_append(b, ",\"user\":");
    rpc_buf_append_json_cstr(b, bj->user);
    rpc_buf_append(b, ",\"jobq\":");
    rpc_buf_append_json_cstr(b, bj->jobq);
    rpc_buf_append(b, ",\"curlib\":");
    rpc_buf_append_json_cstr(b, bj->curlib);
    rpc_buf_append(b, ",\"cmd\":");
    rpc_buf_append_json_cstr(b, bj->cmd);
    rpc_buf_append(b, ",\"status\":");
    rpc_buf_append_json_cstr(b, ibmi_batch_status_name(bj->status));
    rpc_buf_printf(b, ",\"rc\":%d,\"splf_count\":%" PRIu32 ",\"submitted_at\":",
                   bj->rc, bj->splf_count);
    rpc_buf_append_json_cstr(b, bj->submitted_at);
    rpc_buf_append(b, ",\"started_at\":");
    rpc_buf_append_json_cstr(b, bj->started_at);
    rpc_buf_append(b, ",\"finished_at\":");
    rpc_buf_append_json_cstr(b, bj->finished_at);
    rpc_buf_append(b, ",\"summary\":");
    rpc_buf_append_json_cstr(b, bj->summary);
}

static void rpc_append_batch_job_json(RpcBuf *b, const IbmiBatchJob *bj)
{
    rpc_buf_append_c(b, '{');
    rpc_append_batch_job_fields(b, bj);
    rpc_buf_append_c(b, '}');
}

static void rpc_append_splf_meta_json(RpcBuf *b, const IbmiSplfMeta *m)
{
    rpc_buf_append(b, "{\"id\":");
    rpc_buf_append_json_cstr(b, m->id);
    rpc_buf_printf(b, ",\"splnbr\":%" PRIu32 ",\"file_name\":", m->splnbr);
    rpc_buf_append_json_cstr(b, m->file_name);
    rpc_buf_append(b, ",\"user\":");
    rpc_buf_append_json_cstr(b, m->user);
    rpc_buf_append(b, ",\"job_name\":");
    rpc_buf_append_json_cstr(b, m->job_name);
    rpc_buf_append(b, ",\"user_data\":");
    rpc_buf_append_json_cstr(b, m->user_data);
    rpc_buf_append(b, ",\"status\":");
    rpc_buf_append_json_cstr(b, m->status);
    rpc_buf_printf(b, ",\"pages\":%" PRIu32 ",\"lines\":%" PRIu32
                      ",\"page_lines\":%u,\"page_cols\":%u,\"created_at\":",
                   m->pages, m->lines,
                   (unsigned)m->page_lines, (unsigned)m->page_cols);
    rpc_buf_append_json_cstr(b, m->created_at);
    rpc_buf_append_c(b, '}');
}

static void rpc_handle_batch_submit(const IbmiRpcConfig *cfg,
                                    IbmiRpcMetrics *metrics,
                                    const char *method,
                                    const char *body, size_t body_len,
                                    IbmiRpcResponse *resp)
{
    char err[256];
    char jobq_dir[512];
    RpcJson *doc = NULL;
    const RpcJson *jcmd;
    const char *req_job = NULL;
    const char *req_jobq = NULL;
    const char *req_curlib = NULL;
    const char *req_user = NULL;
    IbmiBatchStore st;
    IbmiBatchJob bj;
    RpcBuf out;

    err[0] = '\0';
    if (strcmp(method, "POST") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->batch_submit_total++;
    }
    if (body_len > IBMI_RPC_MAX_BODY) {
        rpc_set_error_json(resp, 413, "Payload Too Large",
                           "request body exceeds limit");
        return;
    }
    if (body == NULL || body_len == 0u) {
        rpc_set_error_json(resp, 400, "Bad Request", "missing JSON body");
        return;
    }

    doc = rpc_json_parse(body, body_len, err, sizeof(err));
    if (doc == NULL || doc->kind != RPC_JOBJ) {
        rpc_json_free(doc);
        rpc_set_error_json(resp, 400, "Bad Request",
                           err[0] ? err : "request body must be a JSON object");
        return;
    }
    jcmd = rpc_jobj_get(doc, "cmd");
    if (jcmd == NULL || jcmd->kind != RPC_JSTR || jcmd->str[0] == '\0') {
        rpc_json_free(doc);
        rpc_set_error_json(resp, 400, "Bad Request",
                           "missing or empty 'cmd' string");
        return;
    }
    if (rpc_extract_opt_str(doc, "job", &req_job, err, sizeof(err)) != 0
            || rpc_extract_opt_str(doc, "jobq", &req_jobq,
                                   err, sizeof(err)) != 0
            || rpc_extract_opt_str(doc, "curlib", &req_curlib,
                                   err, sizeof(err)) != 0
            || rpc_extract_opt_str(doc, "user", &req_user,
                                   err, sizeof(err)) != 0) {
        rpc_json_free(doc);
        rpc_set_error_json(resp, 400, "Bad Request", err);
        return;
    }
    if (req_job == NULL) {
        if (rpc_extract_opt_str(doc, "job_name", &req_job,
                                err, sizeof(err)) != 0) {
            rpc_json_free(doc);
            rpc_set_error_json(resp, 400, "Bad Request", err);
            return;
        }
    }
    if ((req_user == NULL || req_user[0] == '\0')
            && cfg != NULL && cfg->default_user != NULL
            && cfg->default_user[0] != '\0') {
        req_user = cfg->default_user;
    }
    if ((req_curlib == NULL || req_curlib[0] == '\0')
            && cfg != NULL && cfg->default_curlib != NULL
            && cfg->default_curlib[0] != '\0') {
        req_curlib = cfg->default_curlib;
    }

    rpc_derive_sub_dir(cfg, cfg != NULL ? cfg->jobq_dir : NULL,
                       "IBMI_JOBQ_DIR", "_jobq", jobq_dir, sizeof(jobq_dir));
    ibmi_batch_store_init(&st, jobq_dir, cfg != NULL ? cfg->pg : NULL,
                          rpc_resolve_pg_schema(cfg));

    memset(&bj, 0, sizeof(bj));
    if (ibmi_batch_submit(&st, req_job, req_user, req_jobq, req_curlib,
                          jcmd->str, &bj, err, sizeof(err)) != 0) {
        rpc_json_free(doc);
        rpc_set_error_json(resp, 500, "Internal Server Error",
                           err[0] ? err : "batch job submission failed");
        return;
    }

    rpc_buf_init(&out);
    rpc_buf_printf(&out, "{\"ok\":true,\"seq\":%" PRIu64 ",\"job_id\":",
                   bj.seq);
    rpc_buf_append_json_cstr(&out, bj.job_id);
    rpc_buf_append(&out, ",\"status\":");
    rpc_buf_append_json_cstr(&out, ibmi_batch_status_name(bj.status));
    rpc_buf_append(&out, ",\"jobq\":");
    rpc_buf_append_json_cstr(&out, bj.jobq);
    rpc_buf_append(&out, ",\"job_name\":");
    rpc_buf_append_json_cstr(&out, bj.job_name);
    rpc_buf_append(&out, ",\"user\":");
    rpc_buf_append_json_cstr(&out, bj.user);
    rpc_buf_append(&out, ",\"curlib\":");
    rpc_buf_append_json_cstr(&out, bj.curlib);
    rpc_buf_append_c(&out, '}');

    rpc_json_free(doc);
    rpc_set_response_buf(resp, 202, "Accepted", "application/json", &out);
}

typedef struct {
    const IbmiRpcConfig *cfg;
    const char *spool_dir;
    const char *jobq_dir;
    const char *pg_schema;
} RpcBatchExecCtx;

static int rpc_batch_exec_cb(const IbmiBatchJob *bj, void *ud,
                             int *rc_out, char *summary_out,
                             size_t summary_cap, uint32_t *splf_count_out)
{
    const RpcBatchExecCtx *bctx = (const RpcBatchExecCtx *)ud;
    IbmiJob job;
    IbmiBuildCtx build_ctx;
    IbmiBuildResult bres;
    IbmiSplfMeta *before_items = NULL;
    IbmiSplfMeta *after_items = NULL;
    size_t before_cnt = 0u;
    size_t after_cnt = 0u;
    char err[256];
    int s_rc;
    int final_rc;

    if (rc_out != NULL) {
        *rc_out = 0;
    }
    if (splf_count_out != NULL) {
        *splf_count_out = 0u;
    }
    if (summary_out != NULL && summary_cap > 0u) {
        summary_out[0] = '\0';
    }
    if (bj == NULL || bctx == NULL) {
        if (rc_out != NULL) *rc_out = -1;
        if (summary_out != NULL && summary_cap > 0u) {
            snprintf(summary_out, summary_cap, "invalid batch execution context");
        }
        return -1;
    }

    err[0] = '\0';
    if (rpc_setup_job(&job, bctx->cfg, bj->user, bj->curlib,
                      err, sizeof(err)) != 0) {
        if (rc_out != NULL) *rc_out = -1;
        if (summary_out != NULL && summary_cap > 0u) {
            snprintf(summary_out, summary_cap, "%s",
                     err[0] ? err : "failed initializing batch job");
        }
        return -1;
    }
    if (bctx->spool_dir != NULL && bctx->spool_dir[0] != '\0') {
        ibmi_job_set_spool_dir(&job, bctx->spool_dir);
    }
    if (bctx->jobq_dir != NULL && bctx->jobq_dir[0] != '\0') {
        ibmi_job_set_jobq_dir(&job, bctx->jobq_dir);
    }

    if (ibmi_splf_list(bctx->spool_dir, job.pg, bctx->pg_schema, NULL,
                       &before_items, &before_cnt, NULL, 0u) == 0) {
        free(before_items);
        before_items = NULL;
    }

    ibmi_build_ctx_init(&build_ctx, &job);
    if (bctx->cfg != NULL && bctx->cfg->src_dir != NULL
            && bctx->cfg->src_dir[0] != '\0') {
        build_ctx.src_root = bctx->cfg->src_dir;
    }
    if (bctx->cfg != NULL && bctx->cfg->confine_paths) {
        build_ctx.confine_paths = 1;
        build_ctx.disallow_host_build = bctx->cfg->enable_cl_build ? 0 : 1;
        build_ctx.tostmf_root = (bctx->spool_dir != NULL && bctx->spool_dir[0] != '\0')
                                ? bctx->spool_dir : job.spool_dir;
    }
    memset(&bres, 0, sizeof(bres));
    s_rc = ibmi_build_exec_cl_script(&build_ctx, bj->cmd, &bres, NULL, NULL);

    if (ibmi_splf_list(bctx->spool_dir, job.pg, bctx->pg_schema, NULL,
                       &after_items, &after_cnt, NULL, 0u) == 0) {
        free(after_items);
        after_items = NULL;
    }

    if (splf_count_out != NULL) {
        *splf_count_out = (after_cnt > before_cnt)
                          ? (uint32_t)(after_cnt - before_cnt) : 0u;
    }

    final_rc = (s_rc == 0 && bres.rc == 0) ? 0 : (bres.rc != 0 ? bres.rc : -1);
    if (rc_out != NULL) {
        *rc_out = final_rc;
    }
    if (summary_out != NULL && summary_cap > 0u) {
        if (bres.summary[0] != '\0') {
            snprintf(summary_out, summary_cap, "%s", bres.summary);
        } else {
            snprintf(summary_out, summary_cap, "%s",
                     final_rc == 0 ? "Batch job completed" : "Batch job failed");
        }
    }

    ibmi_job_free(&job);
    return final_rc;
}

static void rpc_handle_batch_run(const IbmiRpcConfig *cfg,
                                 IbmiRpcMetrics *metrics,
                                 const char *method,
                                 const char *body, size_t body_len,
                                 IbmiRpcResponse *resp)
{
    char err[256];
    char spool_dir[512];
    char jobq_dir[512];
    RpcJson *doc = NULL;
    const char *jobq_filter = NULL;
    size_t max_jobs = 1u;
    IbmiBatchStore st;
    RpcBatchExecCtx exec_ctx;
    IbmiBatchJob *ran_jobs = NULL;
    size_t ran_count = 0u;
    size_t ran_cap = 0u;
    size_t i;
    RpcBuf out;

    err[0] = '\0';
    if (strcmp(method, "POST") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->batch_run_total++;
    }
    if (body_len > IBMI_RPC_MAX_BODY) {
        rpc_set_error_json(resp, 413, "Payload Too Large",
                           "request body exceeds limit");
        return;
    }

    if (body != NULL && body_len > 0u) {
        size_t ws = 0u;
        while (ws < body_len && isspace((unsigned char)body[ws])) {
            ws++;
        }
        if (ws < body_len) {
            const RpcJson *jmax;
            doc = rpc_json_parse(body, body_len, err, sizeof(err));
            if (doc == NULL || doc->kind != RPC_JOBJ) {
                rpc_json_free(doc);
                rpc_set_error_json(resp, 400, "Bad Request",
                                   err[0] ? err : "request body must be a JSON object");
                return;
            }
            if (rpc_extract_opt_str(doc, "jobq", &jobq_filter,
                                    err, sizeof(err)) != 0) {
                rpc_json_free(doc);
                rpc_set_error_json(resp, 400, "Bad Request", err);
                return;
            }
            jmax = rpc_jobj_get(doc, "max");
            if (jmax != NULL && jmax->kind != RPC_JNULL) {
                if (jmax->kind != RPC_JNUM || !jmax->is_int
                        || jmax->i64_val < 0 || jmax->i64_val > 10000) {
                    rpc_json_free(doc);
                    rpc_set_error_json(resp, 400, "Bad Request",
                                       "'max' must be an integer 0..10000");
                    return;
                }
                max_jobs = (size_t)jmax->i64_val;
            }
        }
    }

    rpc_derive_sub_dir(cfg, cfg != NULL ? cfg->spool_dir : NULL,
                       "IBMI_SPOOL_DIR", "_spool",
                       spool_dir, sizeof(spool_dir));
    rpc_derive_sub_dir(cfg, cfg != NULL ? cfg->jobq_dir : NULL,
                       "IBMI_JOBQ_DIR", "_jobq", jobq_dir, sizeof(jobq_dir));
    ibmi_batch_store_init(&st, jobq_dir, cfg != NULL ? cfg->pg : NULL,
                          rpc_resolve_pg_schema(cfg));

    exec_ctx.cfg = cfg;
    exec_ctx.spool_dir = spool_dir;
    exec_ctx.jobq_dir = jobq_dir;
    exec_ctx.pg_schema = rpc_resolve_pg_schema(cfg);

    while (max_jobs == 0u || ran_count < max_jobs) {
        IbmiBatchJob completed;
        int rrc;
        memset(&completed, 0, sizeof(completed));
        err[0] = '\0';
        rrc = ibmi_batch_run_next(&st, jobq_filter, rpc_batch_exec_cb,
                                  &exec_ctx, &completed, err, sizeof(err));
        if (rrc == 1) {
            break;
        }
        if (rrc < 0) {
            free(ran_jobs);
            rpc_json_free(doc);
            rpc_set_error_json(resp, 500, "Internal Server Error",
                               err[0] ? err : "batch job execution failed");
            return;
        }
        if (ran_count == ran_cap) {
            size_t ncap = ran_cap == 0u ? 4u : ran_cap * 2u;
            IbmiBatchJob *grown = (IbmiBatchJob *)realloc(
                ran_jobs, ncap * sizeof(*grown));
            if (grown == NULL) {
                free(ran_jobs);
                rpc_json_free(doc);
                rpc_set_error_json(resp, 500, "Internal Server Error",
                                   "out of memory");
                return;
            }
            ran_jobs = grown;
            ran_cap = ncap;
        }
        ran_jobs[ran_count++] = completed;
    }

    rpc_buf_init(&out);
    rpc_buf_printf(&out, "{\"ok\":true,\"ran\":%zu,\"jobs\":[", ran_count);
    for (i = 0u; i < ran_count; i++) {
        if (i > 0u) {
            rpc_buf_append_c(&out, ',');
        }
        rpc_append_batch_job_json(&out, &ran_jobs[i]);
    }
    rpc_buf_append(&out, "]}");

    free(ran_jobs);
    rpc_json_free(doc);
    rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
}

static void rpc_handle_batch_jobs(const IbmiRpcConfig *cfg,
                                  const char *method,
                                  const char *clean_path,
                                  const char *query,
                                  IbmiRpcResponse *resp)
{
    char err[256];
    char jobq_dir[512];
    IbmiBatchStore st;
    RpcBuf out;

    err[0] = '\0';
    if (strcmp(method, "GET") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }

    rpc_derive_sub_dir(cfg, cfg != NULL ? cfg->jobq_dir : NULL,
                       "IBMI_JOBQ_DIR", "_jobq", jobq_dir, sizeof(jobq_dir));
    ibmi_batch_store_init(&st, jobq_dir, cfg != NULL ? cfg->pg : NULL,
                          rpc_resolve_pg_schema(cfg));

    if (strcmp(clean_path, "/api/batch/jobs") == 0) {
        char user_buf[64];
        char active_buf[16];
        const char *user_filter = NULL;
        int active_only = 0;
        IbmiBatchJob *items = NULL;
        size_t count = 0u, i;

        if (rpc_query_get_param(query, "user", user_buf, sizeof(user_buf))
                && user_buf[0] != '\0') {
            user_filter = user_buf;
        }
        if (rpc_query_get_param(query, "active",
                                active_buf, sizeof(active_buf))) {
            if (strcmp(active_buf, "1") == 0
                    || strcasecmp(active_buf, "true") == 0) {
                active_only = 1;
            }
        }
        if (ibmi_batch_list(&st, user_filter, active_only, &items, &count,
                            err, sizeof(err)) != 0) {
            rpc_set_error_json(resp, 500, "Internal Server Error",
                               err[0] ? err : "failed listing batch jobs");
            return;
        }
        rpc_buf_init(&out);
        rpc_buf_printf(&out, "{\"ok\":true,\"count\":%zu,\"jobs\":[", count);
        for (i = 0u; i < count; i++) {
            if (i > 0u) {
                rpc_buf_append_c(&out, ',');
            }
            rpc_append_batch_job_json(&out, &items[i]);
        }
        rpc_buf_append(&out, "]}");
        free(items);
        rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
        return;
    }

    /* GET /api/batch/jobs/<id> */
    {
        const char *raw_id = clean_path + 16u; /* strlen("/api/batch/jobs/") */
        char decoded_id[128];
        IbmiBatchJob bj;
        int grc;

        if (*raw_id == '\0'
                || rpc_url_decode(raw_id, strlen(raw_id), 0,
                                  decoded_id, sizeof(decoded_id)) != 0
                || decoded_id[0] == '\0') {
            rpc_set_error_json(resp, 400, "Bad Request", "invalid batch job id");
            return;
        }
        memset(&bj, 0, sizeof(bj));
        grc = ibmi_batch_get(&st, decoded_id, &bj, err, sizeof(err));
        if (grc == 1) {
            rpc_set_error_json(resp, 404, "Not Found", "batch job not found");
            return;
        }
        if (grc < 0) {
            rpc_set_error_json(resp, 500, "Internal Server Error",
                               err[0] ? err : "failed fetching batch job");
            return;
        }
        rpc_buf_init(&out);
        rpc_buf_append(&out, "{\"ok\":true,");
        rpc_append_batch_job_fields(&out, &bj);
        rpc_buf_append_c(&out, '}');
        rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
    }
}

static void rpc_handle_splf(const IbmiRpcConfig *cfg,
                            IbmiRpcMetrics *metrics,
                            const char *method,
                            const char *clean_path,
                            const char *query,
                            IbmiRpcResponse *resp)
{
    char err[256];
    char spool_dir[512];
    IbmiPgClient *pg = cfg != NULL ? cfg->pg : NULL;
    const char *pg_schema = rpc_resolve_pg_schema(cfg);
    RpcBuf out;

    err[0] = '\0';
    if (strcmp(method, "GET") != 0) {
        rpc_set_error_json(resp, 405, "Method Not Allowed",
                           "method not allowed");
        return;
    }
    if (metrics != NULL) {
        metrics->splf_total++;
    }

    rpc_derive_sub_dir(cfg, cfg != NULL ? cfg->spool_dir : NULL,
                       "IBMI_SPOOL_DIR", "_spool",
                       spool_dir, sizeof(spool_dir));

    if (strcmp(clean_path, "/api/splf") == 0) {
        char user_buf[64];
        const char *user_filter = NULL;
        IbmiSplfMeta *items = NULL;
        size_t count = 0u, i;

        if (rpc_query_get_param(query, "user", user_buf, sizeof(user_buf))
                && user_buf[0] != '\0') {
            user_filter = user_buf;
        }
        if (ibmi_splf_list(spool_dir, pg, pg_schema, user_filter,
                           &items, &count, err, sizeof(err)) != 0) {
            rpc_set_error_json(resp, 500, "Internal Server Error",
                               err[0] ? err : "failed listing spooled files");
            return;
        }
        rpc_buf_init(&out);
        rpc_buf_printf(&out, "{\"ok\":true,\"count\":%zu,\"files\":[", count);
        for (i = 0u; i < count; i++) {
            if (i > 0u) {
                rpc_buf_append_c(&out, ',');
            }
            rpc_append_splf_meta_json(&out, &items[i]);
        }
        rpc_buf_append(&out, "]}");
        free(items);
        rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
        return;
    }

    /* GET /api/splf/<id> or GET /api/splf/<id>/pdf */
    {
        const char *rest = clean_path + 10u; /* strlen("/api/splf/") */
        size_t rlen = strlen(rest);
        int want_pdf = 0;
        char decoded_id[128];
        IbmiSplfMeta meta;
        char *content = NULL;
        size_t content_len = 0u;

        if (rlen > 4u && strcmp(rest + rlen - 4u, "/pdf") == 0) {
            want_pdf = 1;
            rlen -= 4u;
        }
        if (rlen == 0u
                || rpc_url_decode(rest, rlen, 0,
                                  decoded_id, sizeof(decoded_id)) != 0
                || decoded_id[0] == '\0'
                || strchr(decoded_id, '/') != NULL) {
            rpc_set_error_json(resp, 400, "Bad Request",
                               "invalid spooled file id");
            return;
        }

        memset(&meta, 0, sizeof(meta));
        if (ibmi_splf_read(spool_dir, pg, pg_schema, decoded_id, -1,
                           &meta, &content, &content_len,
                           err, sizeof(err)) != 0) {
            rpc_set_error_json(resp, 404, "Not Found",
                               err[0] ? err : "spooled file not found");
            return;
        }

        if (want_pdf) {
            uint8_t *pdf_buf = NULL;
            size_t pdf_len = 0u;
            char title[128];
            char *pdf_copy;

            snprintf(title, sizeof(title), "%s #%u",
                     meta.file_name, (unsigned)meta.splnbr);
            if (ibmi_splf_to_pdf_buf(title, content != NULL ? content : "",
                                     content_len, meta.page_lines,
                                     meta.page_cols, &pdf_buf, &pdf_len,
                                     err, sizeof(err)) != 0) {
                free(content);
                rpc_set_error_json(resp, 500, "Internal Server Error",
                                   err[0] ? err : "PDF generation failed");
                return;
            }
            free(content);
            pdf_copy = (char *)malloc(pdf_len + 1u);
            if (pdf_copy == NULL) {
                free(pdf_buf);
                rpc_set_error_json(resp, 500, "Internal Server Error",
                                   "out of memory");
                return;
            }
            if (pdf_len > 0u) {
                memcpy(pdf_copy, pdf_buf, pdf_len);
            }
            pdf_copy[pdf_len] = '\0';
            free(pdf_buf);

            memset(resp, 0, sizeof(*resp));
            resp->status_code = 200;
            snprintf(resp->status_text, sizeof(resp->status_text), "OK");
            snprintf(resp->content_type, sizeof(resp->content_type),
                     "application/pdf");
            resp->body = pdf_copy;
            resp->body_len = pdf_len;
            return;
        }

        rpc_buf_init(&out);
        rpc_buf_append(&out, "{\"ok\":true,\"meta\":");
        rpc_append_splf_meta_json(&out, &meta);
        rpc_buf_append(&out, ",\"content\":");
        rpc_buf_append_json_str(&out, content != NULL ? content : "",
                                content_len);
        rpc_buf_append_c(&out, '}');
        free(content);
        rpc_set_response_buf(resp, 200, "OK", "application/json", &out);
    }
}

/* =========================================================================
 * 9. Top-Level HTTP Router
 * ========================================================================= */

int ibmi_rpc_handle_http(const IbmiRpcConfig *cfg,
                         IbmiRpcMetrics *metrics,
                         const char *method,
                         const char *path,
                         const char *body,
                         size_t body_len,
                         IbmiRpcResponse *resp)
{
    char clean_path[512];
    const char *q;
    const char *query;
    size_t plen;

    if (resp == NULL) {
        return 0;
    }
    memset(resp, 0, sizeof(*resp));
    if (method == NULL || path == NULL) {
        return 0;
    }

    q = strchr(path, '?');
    query = (q != NULL) ? (q + 1) : NULL;
    plen = q != NULL ? (size_t)(q - path) : strlen(path);
    if (plen >= sizeof(clean_path)) {
        if (strncmp(path, "/api/", 5u) == 0) {
            if (metrics != NULL) metrics->requests_total++;
            rpc_set_error_json(resp, 400, "Bad Request", "request path too long");
            return 1;
        }
        return 0;
    }
    memcpy(clean_path, path, plen);
    clean_path[plen] = '\0';

    if (strcmp(clean_path, "/healthz") == 0
            || strcmp(clean_path, "/health") == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_health(metrics, method, resp);
        return 1;
    }
    if (strcmp(clean_path, "/readyz") == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_ready(cfg, metrics, method, resp);
        return 1;
    }
    if (strcmp(clean_path, "/metrics") == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_metrics(metrics, method, resp);
        return 1;
    }
    if (strcmp(clean_path, "/api/call") == 0
            || strncmp(clean_path, "/api/call/", 10u) == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_call(cfg, metrics, method, clean_path,
                        body, body_len, resp);
        return 1;
    }
    if (strcmp(clean_path, "/api/cl") == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_cl(cfg, metrics, method, body, body_len, resp);
        return 1;
    }
    if (strcmp(clean_path, "/api/sql") == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_sql(cfg, metrics, method, body, body_len, resp);
        return 1;
    }
    if (strcmp(clean_path, "/api/batch/submit") == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_batch_submit(cfg, metrics, method, body, body_len, resp);
        return 1;
    }
    if (strcmp(clean_path, "/api/batch/run") == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_batch_run(cfg, metrics, method, body, body_len, resp);
        return 1;
    }
    if (strcmp(clean_path, "/api/batch/jobs") == 0
            || strncmp(clean_path, "/api/batch/jobs/", 16u) == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_batch_jobs(cfg, method, clean_path, query, resp);
        return 1;
    }
    if (strcmp(clean_path, "/api/splf") == 0
            || strncmp(clean_path, "/api/splf/", 10u) == 0) {
        if (metrics != NULL) metrics->requests_total++;
        rpc_handle_splf(cfg, metrics, method, clean_path, query, resp);
        return 1;
    }
    return 0;
}
