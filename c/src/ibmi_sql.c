/* CPU-agnostic, stateless IBM i SQL runtime: lexer, SQLCA builder, field
 * codecs, and standalone direct SQL DDL/DML script runner over IbmiStore.
 *
 * ZERO dependency on PowerPC-AS headers or emulator internals.
 * ZERO hidden global mutable state.
 */
#include "ibmi_sql.h"
#include "ibmi_dec.h"
#include "ibmi_dt.h"
#include "ebcdic_tables.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

/* ---- Internal helpers ---- */

static void sql_seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0u) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static void sql_put_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)((value >> 8) & 0xFFu);
    out[1] = (uint8_t)(value & 0xFFu);
}

static void sql_put_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)((value >> 24) & 0xFFu);
    out[1] = (uint8_t)((value >> 16) & 0xFFu);
    out[2] = (uint8_t)((value >> 8) & 0xFFu);
    out[3] = (uint8_t)(value & 0xFFu);
}

/* Self-contained FIPS 180-4 SHA-256 hex digest for DDL manifest identity
 * (keeps ibmi_sql.c completely independent of PowerPC headers). */
static uint32_t sql_rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static void sql_sha256_block(uint32_t state[8], const uint8_t blk[64])
{
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24)
             | ((uint32_t)blk[i * 4 + 1] << 16)
             | ((uint32_t)blk[i * 4 + 2] << 8)
             | (uint32_t)blk[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = sql_rotr32(w[i - 15], 7) ^ sql_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = sql_rotr32(w[i - 2], 17) ^ sql_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];
    for (i = 0; i < 64; i++) {
        uint32_t s1 = sql_rotr32(e, 6) ^ sql_rotr32(e, 11) ^ sql_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + k[i] + w[i];
        uint32_t s0 = sql_rotr32(a, 2) ^ sql_rotr32(a, 13) ^ sql_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void sql_sha256_hex(const void *data, size_t len, char hex[65])
{
    static const char digits[] = "0123456789abcdef";
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    const uint8_t *p = (const uint8_t *)data;
    uint8_t blk[64];
    size_t rem = len;
    uint64_t bits = (uint64_t)len * 8u;
    int i;
    while (rem >= 64u) {
        sql_sha256_block(state, p);
        p += 64u;
        rem -= 64u;
    }
    memset(blk, 0, sizeof(blk));
    if (rem > 0u) {
        memcpy(blk, p, rem);
    }
    blk[rem] = 0x80u;
    if (rem >= 56u) {
        sql_sha256_block(state, blk);
        memset(blk, 0, sizeof(blk));
    }
    for (i = 0; i < 8; i++) {
        blk[56 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xFFu);
    }
    sql_sha256_block(state, blk);
    for (i = 0; i < 8; i++) {
        int j;
        for (j = 0; j < 8; j++) {
            hex[i * 8 + j] = digits[(state[i] >> (28 - j * 4)) & 0xFu];
        }
    }
    hex[64] = '\0';
}

/* ---- SQLCA Builder ---- */

void ibmi_sql_build_sqlca(uint8_t out[136], int32_t sqlcode,
                          const uint8_t errp[8], uint32_t errd1,
                          uint32_t errd2, uint32_t errd3,
                          const uint8_t sqlstate[5])
{
    static const uint8_t sqlcaid[8] = {
        0xE2, 0xD8, 0xD3, 0xC3, 0xC1, 0x40, 0x40, 0x40
    }; /* "SQLCA   " */
    memset(out, 0, 136u);
    memcpy(out, sqlcaid, 8u);
    sql_put_be32(out + 8u, 136u);
    sql_put_be32(out + 12u, (uint32_t)sqlcode);
    memcpy(out + 88u, errp, 8u);
    sql_put_be32(out + 100u, errd1);
    sql_put_be32(out + 104u, errd2);
    sql_put_be32(out + 108u, errd3);
    memset(out + 120u, 0x40, 11u);
    memcpy(out + 131u, sqlstate, 5u);
}

/* ---- CP037 / Packed / Zoned / Varchar / Binary Field Codecs ---- */

int ibmi_sql_ascii_to_cp037(const char *src, size_t len, uint8_t *dst,
                            size_t width)
{
    size_t i;
    if (len > width || (len > 0u && src == NULL) || dst == NULL) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        uint8_t c = (uint8_t)src[i];
        int ebcdic = -1;
        size_t j;
        if (c < 0x20u || c > 0x7Eu) {
            return -1;
        }
        for (j = 0; j < 256u; j++) {
            if (ibmi_cp037[j] == c) {
                ebcdic = (int)j;
                break;
            }
        }
        if (ebcdic < 0) {
            return -1;
        }
        dst[i] = (uint8_t)ebcdic;
    }
    if (len < width) {
        memset(dst + len, 0x40, width - len);
    }
    return 0;
}

int ibmi_sql_cp037_to_ascii_trimmed(const uint8_t *src, size_t len,
                                    char *out, size_t cap)
{
    size_t i;
    size_t n = 0;
    if (src == NULL || out == NULL || cap == 0u || len >= cap) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        uint32_t ch = ibmi_cp037[src[i]];
        if (ch < 0x20u || ch > 0x7Eu) {
            return -1;
        }
        out[n++] = (char)ch;
    }
    while (n > 0u && out[n - 1u] == ' ') {
        n--;
    }
    out[n] = '\0';
    return 0;
}

int ibmi_sql_encode_zoned(int64_t value, unsigned digits, uint8_t *out)
{
    uint64_t mag = value < 0
        ? (uint64_t)(-(value + 1)) + 1u : (uint64_t)value;
    unsigned i;
    if (out == NULL || digits == 0u || digits > 31u) {
        return -1;
    }
    for (i = digits; i > 0u; i--) {
        out[i - 1u] = (uint8_t)(0xF0u | (mag % 10u));
        mag /= 10u;
    }
    if (mag != 0u) {
        return -1;
    }
    if (value < 0) {
        out[digits - 1u] = (uint8_t)((out[digits - 1u] & 0x0Fu) | 0xD0u);
    }
    return 0;
}

int ibmi_sql_decode_zoned(const uint8_t *in, unsigned digits, int64_t *out)
{
    uint64_t mag = 0;
    unsigned i;
    int neg = 0;
    if (in == NULL || out == NULL || digits == 0u || digits > 18u) {
        return -1;
    }
    for (i = 0; i < digits; i++) {
        uint8_t b = in[i];
        uint8_t zone = (uint8_t)(b & 0xF0u);
        uint8_t dig = (uint8_t)(b & 0x0Fu);
        if (dig > 9u) {
            return -1;
        }
        if (i + 1u < digits) {
            if (zone != 0xF0u) {
                return -1;
            }
        } else {
            if (zone == 0xD0u || zone == 0xB0u) {
                neg = 1;
            } else if (zone != 0xF0u && zone != 0xC0u && zone != 0xA0u
                    && zone != 0xE0u) {
                return -1;
            }
        }
        mag = mag * 10u + dig;
    }
    *out = neg ? -(int64_t)mag : (int64_t)mag;
    return 0;
}

int ibmi_sql_check_digits_fit(int64_t value, unsigned digits)
{
    uint64_t mag = value < 0
        ? (uint64_t)(-(value + 1)) + 1u : (uint64_t)value;
    uint64_t limit = 1u;
    unsigned i;
    if (digits == 0u || digits > 63u) {
        return -1;
    }
    if (digits >= 19u) {
        /* Any signed 64-bit integer fits in >= 19 decimal digits. */
        return 0;
    }
    for (i = 0; i < digits; i++) {
        limit *= 10u;
    }
    return mag < limit ? 0 : -1;
}

int ibmi_sql_rescale_int64(int64_t val, unsigned from_scale,
                           unsigned to_scale, int64_t *out)
{
    int64_t cur = val;
    if (out == NULL) {
        return -1;
    }
    while (from_scale < to_scale) {
        if (cur > INT64_MAX / 10 || cur < INT64_MIN / 10) {
            return -1;
        }
        cur *= 10;
        from_scale++;
    }
    while (from_scale > to_scale) {
        cur /= 10;
        from_scale--;
    }
    *out = cur;
    return 0;
}

int ibmi_sql_encode_bin(int64_t value, uint8_t *out, uint32_t length)
{
    if (out == NULL) {
        return -1;
    }
    if (length == 2u) {
        if (value < INT16_MIN || value > INT16_MAX) {
            return -1;
        }
        sql_put_be16(out, (uint16_t)(int16_t)value);
        return 0;
    }
    if (length == 4u) {
        if (value < INT32_MIN || value > INT32_MAX) {
            return -1;
        }
        sql_put_be32(out, (uint32_t)(int32_t)value);
        return 0;
    }
    if (length == 8u) {
        uint64_t u = (uint64_t)value;
        out[0] = (uint8_t)(u >> 56); out[1] = (uint8_t)(u >> 48);
        out[2] = (uint8_t)(u >> 40); out[3] = (uint8_t)(u >> 32);
        out[4] = (uint8_t)(u >> 24); out[5] = (uint8_t)(u >> 16);
        out[6] = (uint8_t)(u >> 8);  out[7] = (uint8_t)(u & 0xFFu);
        return 0;
    }
    return -1;
}

int ibmi_sql_decode_bin(const uint8_t *in, uint32_t length, int64_t *out)
{
    if (in == NULL || out == NULL) {
        return -1;
    }
    if (length == 2u) {
        *out = (int16_t)(((uint16_t)in[0] << 8) | in[1]);
        return 0;
    }
    if (length == 4u) {
        *out = (int32_t)(((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16)
                         | ((uint32_t)in[2] << 8) | in[3]);
        return 0;
    }
    if (length == 8u) {
        *out = (int64_t)(((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48)
                         | ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32)
                         | ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16)
                         | ((uint64_t)in[6] << 8) | in[7]);
        return 0;
    }
    return -1;
}

int ibmi_sql_encode_varchar(const char *src, size_t len, uint8_t *out,
                            uint32_t field_length)
{
    uint32_t max_len;
    if (out == NULL || field_length < 2u) {
        return -1;
    }
    max_len = field_length - 2u;
    if (len > max_len || len > UINT16_MAX) {
        return -1;
    }
    sql_put_be16(out, (uint16_t)len);
    return ibmi_sql_ascii_to_cp037(src, len, out + 2u, max_len);
}

int ibmi_sql_decode_varchar(const uint8_t *in, uint32_t field_length,
                            char *out, size_t out_cap)
{
    uint16_t vlen;
    if (in == NULL || field_length < 2u) {
        return -1;
    }
    vlen = (uint16_t)(((uint16_t)in[0] << 8) | in[1]);
    if (vlen > field_length - 2u) {
        return -1;
    }
    return ibmi_sql_cp037_to_ascii_trimmed(in + 2u, vlen, out, out_cap);
}

static unsigned store_field_digits(const IbmiStoreField *fld)
{
    if (fld->digits > 0u) {
        return fld->digits;
    }
    if (fld->type == IBMI_FIELD_PACKED && fld->length > 0u) {
        return fld->length * 2u - 1u;
    }
    return fld->length;
}

int ibmi_sql_encode_store_field_num(int64_t value, uint8_t *rec,
                                    uint32_t rec_len,
                                    const IbmiStoreField *fld)
{
    unsigned digits;
    if (rec == NULL || fld == NULL || fld->offset > rec_len
            || fld->length > rec_len - fld->offset) {
        return -1;
    }
    if (fld->type == IBMI_FIELD_BIN) {
        return ibmi_sql_encode_bin(value, rec + fld->offset, fld->length);
    }
    digits = store_field_digits(fld);
    if (ibmi_sql_check_digits_fit(value, digits) != 0) {
        return -1;
    }
    if (fld->type == IBMI_FIELD_PACKED) {
        return ibmi_dec_packed_encode_i64(value, digits, rec + fld->offset,
                                          fld->length);
    }
    if (fld->type == IBMI_FIELD_ZONED) {
        if (fld->length != digits) {
            return -1;
        }
        return ibmi_sql_encode_zoned(value, digits, rec + fld->offset);
    }
    return -1;
}

int ibmi_sql_decode_store_field_num(const uint8_t *rec, uint32_t rec_len,
                                    const IbmiStoreField *fld, int64_t *out)
{
    unsigned digits;
    if (rec == NULL || fld == NULL || out == NULL || fld->offset > rec_len
            || fld->length > rec_len - fld->offset) {
        return -1;
    }
    if (fld->type == IBMI_FIELD_BIN) {
        return ibmi_sql_decode_bin(rec + fld->offset, fld->length, out);
    }
    digits = store_field_digits(fld);
    if (fld->type == IBMI_FIELD_PACKED) {
        return ibmi_dec_packed_decode_i64(rec + fld->offset, fld->length,
                                          digits, out);
    }
    if (fld->type == IBMI_FIELD_ZONED) {
        return ibmi_sql_decode_zoned(rec + fld->offset, digits, out);
    }
    return -1;
}

int ibmi_sql_encode_store_field_str(const char *src, size_t len,
                                    uint8_t *rec, uint32_t rec_len,
                                    const IbmiStoreField *fld)
{
    if (rec == NULL || fld == NULL || fld->offset > rec_len
            || fld->length > rec_len - fld->offset) {
        return -1;
    }
    if (fld->type == IBMI_FIELD_VARCHAR) {
        return ibmi_sql_encode_varchar(src, len, rec + fld->offset,
                                       fld->length);
    }
    return ibmi_sql_ascii_to_cp037(src, len, rec + fld->offset, fld->length);
}

int ibmi_sql_decode_store_field_str(const uint8_t *rec, uint32_t rec_len,
                                    const IbmiStoreField *fld,
                                    char *out, size_t out_cap)
{
    if (rec == NULL || fld == NULL || fld->offset > rec_len
            || fld->length > rec_len - fld->offset) {
        return -1;
    }
    if (fld->type == IBMI_FIELD_VARCHAR) {
        return ibmi_sql_decode_varchar(rec + fld->offset, fld->length,
                                       out, out_cap);
    }
    return ibmi_sql_cp037_to_ascii_trimmed(rec + fld->offset, fld->length,
                                           out, out_cap);
}

/* ---- SQL Lexer & Cursor Helpers ---- */

void ibmi_sql_skip_ws(const char **p)
{
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') {
        (*p)++;
    }
}

static int sql_skip_ws_and_comments(const char **p)
{
    for (;;) {
        ibmi_sql_skip_ws(p);
        if ((*p)[0] == '-' && (*p)[1] == '-') {
            *p += 2;
            while (**p != '\0' && **p != '\n') {
                (*p)++;
            }
            continue;
        }
        if ((*p)[0] == '/' && (*p)[1] == '*') {
            *p += 2;
            while (**p != '\0' && !((*p)[0] == '*' && (*p)[1] == '/')) {
                (*p)++;
            }
            if (**p == '\0') {
                return -1; /* unterminated block comment */
            }
            *p += 2;
            continue;
        }
        return 0;
    }
}

int ibmi_sql_is_ident_char(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9') || c == '_';
}

int ibmi_sql_read_ident(const char **p, char *out, size_t out_cap)
{
    size_t n = 0;
    int quoted = 0;
    ibmi_sql_skip_ws(p);
    if (**p == '"') {
        quoted = 1;
        (*p)++;
    }
    if (!ibmi_sql_is_ident_char(**p) || (**p >= '0' && **p <= '9')) {
        return -1;
    }
    while (ibmi_sql_is_ident_char(**p)) {
        char c = *(*p)++;
        if (c >= 'a' && c <= 'z') {
            c = (char)(c - ('a' - 'A'));
        }
        if (n + 1u >= out_cap) {
            return -1;
        }
        out[n++] = c;
    }
    if (quoted) {
        if (**p != '"') {
            return -1;
        }
        (*p)++;
    }
    out[n] = '\0';
    return 0;
}

int ibmi_sql_peek_kw(const char *p, const char *kw)
{
    char tok[32];
    const char *save = p;
    if (ibmi_sql_read_ident(&save, tok, sizeof(tok)) == 0
            && strcmp(tok, kw) == 0) {
        return 1;
    }
    return 0;
}

int ibmi_sql_expect_kw(const char **p, const char *kw)
{
    char tok[32];
    if (ibmi_sql_read_ident(p, tok, sizeof(tok)) != 0
            || strcmp(tok, kw) != 0) {
        return -1;
    }
    return 0;
}

int ibmi_sql_read_string_lit(const char **p, char *out, size_t out_cap)
{
    size_t n = 0;
    ibmi_sql_skip_ws(p);
    if (**p != '\'') {
        return -1;
    }
    (*p)++;
    while (**p != '\0') {
        char c = *(*p)++;
        if (c == '\'') {
            if (**p == '\'') {
                (*p)++;
            } else {
                out[n] = '\0';
                return 0;
            }
        }
        if (n + 1u >= out_cap) {
            return -1;
        }
        out[n++] = c;
    }
    return -1;
}

int ibmi_sql_read_decimal_lit(const char **p, int64_t *val_out,
                              unsigned *scale_out)
{
    const char *s;
    int neg = 0;
    uint64_t mag = 0;
    unsigned digits = 0;
    unsigned frac = 0;
    int seen_dot = 0;
    ibmi_sql_skip_ws(p);
    s = *p;
    if (*s == '-') {
        neg = 1;
        s++;
        while (*s == ' ' || *s == '\t') {
            s++;
        }
    } else if (*s == '+') {
        s++;
        while (*s == ' ' || *s == '\t') {
            s++;
        }
    }
    while ((*s >= '0' && *s <= '9') || (*s == '.' && !seen_dot)) {
        if (*s == '.') {
            seen_dot = 1;
            s++;
            continue;
        }
        if (digits >= 18u) {
            return -1;
        }
        mag = mag * 10u + (uint64_t)(*s - '0');
        digits++;
        if (seen_dot) {
            frac++;
        }
        s++;
    }
    if (digits == 0u) {
        return -1;
    }
    *p = s;
    *val_out = neg ? -(int64_t)mag : (int64_t)mag;
    if (scale_out != NULL) {
        *scale_out = frac;
    }
    return 0;
}

int ibmi_sql_read_cmp_op(const char **p, IbmiSqlCmpOp *op_out)
{
    ibmi_sql_skip_ws(p);
    if (ibmi_sql_peek_kw(*p, "LIKE")) {
        (void)ibmi_sql_expect_kw(p, "LIKE");
        *op_out = IBMI_SQL_CMP_LIKE;
        return 0;
    }
    if (**p == '=') {
        (*p)++;
        *op_out = IBMI_SQL_CMP_EQ;
        return 0;
    }
    if (**p == '!' && (*p)[1] == '=') {
        *p += 2;
        *op_out = IBMI_SQL_CMP_NE;
        return 0;
    }
    if (**p == '<') {
        if ((*p)[1] == '>') {
            *p += 2;
            *op_out = IBMI_SQL_CMP_NE;
        } else if ((*p)[1] == '=') {
            *p += 2;
            *op_out = IBMI_SQL_CMP_LE;
        } else {
            (*p)++;
            *op_out = IBMI_SQL_CMP_LT;
        }
        return 0;
    }
    if (**p == '>') {
        if ((*p)[1] == '=') {
            *p += 2;
            *op_out = IBMI_SQL_CMP_GE;
        } else {
            (*p)++;
            *op_out = IBMI_SQL_CMP_GT;
        }
        return 0;
    }
    return -1;
}

int ibmi_sql_eval_cmp_int(int cmp, IbmiSqlCmpOp op)
{
    switch (op) {
    case IBMI_SQL_CMP_EQ: return cmp == 0;
    case IBMI_SQL_CMP_NE: return cmp != 0;
    case IBMI_SQL_CMP_LT: return cmp < 0;
    case IBMI_SQL_CMP_LE: return cmp <= 0;
    case IBMI_SQL_CMP_GT: return cmp > 0;
    case IBMI_SQL_CMP_GE: return cmp >= 0;
    case IBMI_SQL_CMP_LIKE: return 0;
    }
    return 0;
}

int ibmi_sql_like_match(const char *str, const char *pat, int ci)
{
    const char *s = str;
    const char *p = pat;
    const char *star_p = NULL;
    const char *star_s = NULL;
    while (*s != '\0') {
        char sc = *s;
        char pc = *p;
        if (ci) {
            if (sc >= 'a' && sc <= 'z') sc = (char)(sc - ('a' - 'A'));
            if (pc >= 'a' && pc <= 'z') pc = (char)(pc - ('a' - 'A'));
        }
        if (*p == '%') {
            star_p = p++;
            star_s = s;
        } else if (*p == '_' || (*p != '\0' && pc == sc)) {
            p++;
            s++;
        } else if (star_p != NULL) {
            p = star_p + 1;
            s = ++star_s;
        } else {
            return 0;
        }
    }
    while (*p == '%') {
        p++;
    }
    return *p == '\0';
}

IbmiSqlTokKind ibmi_sql_lex_next(const char **cursor, IbmiSqlTok *tok_out)
{
    IbmiSqlTok local;
    IbmiSqlTok *t = tok_out != NULL ? tok_out : &local;
    const char *s;

    memset(t, 0, sizeof(*t));
    if (cursor == NULL || *cursor == NULL) {
        t->kind = IBMI_SQL_TOK_EOF;
        return t->kind;
    }
    if (sql_skip_ws_and_comments(cursor) != 0) {
        t->kind = IBMI_SQL_TOK_ERROR;
        t->start = *cursor;
        return t->kind;
    }
    s = *cursor;
    t->start = s;
    if (*s == '\0') {
        t->kind = IBMI_SQL_TOK_EOF;
        return t->kind;
    }
    /* Single-quoted string literal */
    if (*s == '\'') {
        if (ibmi_sql_read_string_lit(cursor, t->text, sizeof(t->text)) != 0) {
            t->kind = IBMI_SQL_TOK_ERROR;
            return t->kind;
        }
        t->kind = IBMI_SQL_TOK_STRING;
        t->raw_len = (size_t)(*cursor - s);
        return t->kind;
    }
    /* Double-quoted or unquoted identifier */
    if (*s == '"' || (ibmi_sql_is_ident_char(*s) && !(*s >= '0' && *s <= '9'))) {
        if (ibmi_sql_read_ident(cursor, t->text, sizeof(t->text)) != 0) {
            t->kind = IBMI_SQL_TOK_ERROR;
            return t->kind;
        }
        t->kind = IBMI_SQL_TOK_IDENT;
        t->raw_len = (size_t)(*cursor - s);
        return t->kind;
    }
    /* Unsigned numeric literal (leading digits or .digit, up to 63 digits) */
    if ((*s >= '0' && *s <= '9')
            || (*s == '.' && s[1] >= '0' && s[1] <= '9')) {
        const char *num_p = s;
        if (ibmi_sql_read_decimal_lit(&num_p, &t->num_val, &t->num_scale) != 0) {
            /* Fall back to wide decimal literal (19..63 digits): preserve text
             * and scale for BCD/128-bit encoders. */
            const char *wp = s;
            unsigned digs = 0u, sc = 0u;
            while (*wp >= '0' && *wp <= '9') {
                digs++;
                wp++;
            }
            if (*wp == '.') {
                wp++;
                while (*wp >= '0' && *wp <= '9') {
                    digs++;
                    sc++;
                    wp++;
                }
            }
            if (digs == 0u || digs > 63u) {
                t->kind = IBMI_SQL_TOK_ERROR;
                return t->kind;
            }
            num_p = wp;
            t->num_val = 0;
            t->num_scale = sc;
        }
        t->raw_len = (size_t)(num_p - s);
        if (t->raw_len < sizeof(t->text)) {
            memcpy(t->text, s, t->raw_len);
            t->text[t->raw_len] = '\0';
        }
        *cursor = num_p;
        t->kind = IBMI_SQL_TOK_NUMBER;
        return t->kind;
    }
    /* Two-character operators */
    if ((s[0] == '<' && s[1] == '>') || (s[0] == '!' && s[1] == '=')) {
        t->kind = IBMI_SQL_TOK_NE;
        t->raw_len = 2u;
        memcpy(t->text, s, 2u);
        *cursor = s + 2;
        return t->kind;
    }
    if (s[0] == '<' && s[1] == '=') {
        t->kind = IBMI_SQL_TOK_LE;
        t->raw_len = 2u;
        memcpy(t->text, s, 2u);
        *cursor = s + 2;
        return t->kind;
    }
    if (s[0] == '>' && s[1] == '=') {
        t->kind = IBMI_SQL_TOK_GE;
        t->raw_len = 2u;
        memcpy(t->text, s, 2u);
        *cursor = s + 2;
        return t->kind;
    }
    if (s[0] == '|' && s[1] == '|') {
        t->kind = IBMI_SQL_TOK_CONCAT;
        t->raw_len = 2u;
        memcpy(t->text, s, 2u);
        *cursor = s + 2;
        return t->kind;
    }
    /* Single-character punctuation / operators */
    t->raw_len = 1u;
    t->text[0] = *s;
    t->text[1] = '\0';
    *cursor = s + 1;
    switch (*s) {
    case '(': t->kind = IBMI_SQL_TOK_LPAREN; break;
    case ')': t->kind = IBMI_SQL_TOK_RPAREN; break;
    case ',': t->kind = IBMI_SQL_TOK_COMMA;  break;
    case ';': t->kind = IBMI_SQL_TOK_SEMI;   break;
    case '.': t->kind = IBMI_SQL_TOK_DOT;    break;
    case '/': t->kind = IBMI_SQL_TOK_SLASH;  break;
    case '*': t->kind = IBMI_SQL_TOK_STAR;   break;
    case '+': t->kind = IBMI_SQL_TOK_PLUS;   break;
    case '-': t->kind = IBMI_SQL_TOK_MINUS;  break;
    case '=': t->kind = IBMI_SQL_TOK_EQ;     break;
    case '<': t->kind = IBMI_SQL_TOK_LT;     break;
    case '>': t->kind = IBMI_SQL_TOK_GT;     break;
    case '?': t->kind = IBMI_SQL_TOK_QMARK;  break;
    case ':': t->kind = IBMI_SQL_TOK_COLON;  break;
    default:  t->kind = IBMI_SQL_TOK_ERROR;  break;
    }
    return t->kind;
}

/* =========================================================================
 * Standalone Direct SQL DDL/DML Runner (ibmi_sql_exec_script)
 * ========================================================================= */

typedef enum {
    SQL_TYPE_CHAR = 0,
    SQL_TYPE_VARCHAR,
    SQL_TYPE_DECIMAL,
    SQL_TYPE_NUMERIC,
    SQL_TYPE_SMALLINT,
    SQL_TYPE_INT,
    SQL_TYPE_BIGINT,
    SQL_TYPE_DATE,
    SQL_TYPE_TIME,
    SQL_TYPE_TIMESTAMP
} SqlDdlTypeKind;

typedef struct {
    const char *name;
    SqlDdlTypeKind kind;
    IbmiFieldType field_type;
    uint32_t default_len;
    uint32_t default_digits;
} SqlTypeDesc;

static const SqlTypeDesc sql_type_descs[] = {
    {"CHAR",      SQL_TYPE_CHAR,      IBMI_FIELD_CHAR,      1u,  0u},
    {"CHARACTER", SQL_TYPE_CHAR,      IBMI_FIELD_CHAR,      1u,  0u},
    {"VARCHAR",   SQL_TYPE_VARCHAR,   IBMI_FIELD_VARCHAR,   0u,  0u},
    {"DEC",       SQL_TYPE_DECIMAL,   IBMI_FIELD_PACKED,    3u,  5u},
    {"DECIMAL",   SQL_TYPE_DECIMAL,   IBMI_FIELD_PACKED,    3u,  5u},
    {"NUMERIC",   SQL_TYPE_NUMERIC,   IBMI_FIELD_ZONED,     5u,  5u},
    {"SMALLINT",  SQL_TYPE_SMALLINT,  IBMI_FIELD_BIN,       2u,  4u},
    {"INT",       SQL_TYPE_INT,       IBMI_FIELD_BIN,       4u,  9u},
    {"INTEGER",   SQL_TYPE_INT,       IBMI_FIELD_BIN,       4u,  9u},
    {"BIGINT",    SQL_TYPE_BIGINT,    IBMI_FIELD_BIN,       8u,  18u},
    {"DATE",      SQL_TYPE_DATE,      IBMI_FIELD_DATE,      10u, 0u},
    {"TIME",      SQL_TYPE_TIME,      IBMI_FIELD_TIME,      8u,  0u},
    {"TIMESTAMP", SQL_TYPE_TIMESTAMP, IBMI_FIELD_TIMESTAMP, 26u, 0u}
};

static const SqlTypeDesc *sql_lookup_type(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(sql_type_descs) / sizeof(sql_type_descs[0]); i++) {
        if (strcmp(sql_type_descs[i].name, name) == 0) {
            return &sql_type_descs[i];
        }
    }
    return NULL;
}

static IbmiSqlTokKind sql_peek_tok(const char *cursor, IbmiSqlTok *tok_out)
{
    const char *save = cursor;
    return ibmi_sql_lex_next(&save, tok_out);
}

static int sql_parse_table_name_qual(const char **p,
                                     char *qual_out, size_t qual_cap,
                                     char table_out[IBMI_STORE_MAX_NAME],
                                     char *err, size_t err_size)
{
    IbmiSqlTok t1, t2;
    if (qual_out != NULL && qual_cap > 0u) {
        qual_out[0] = '\0';
    }
    if (ibmi_sql_lex_next(p, &t1) != IBMI_SQL_TOK_IDENT) {
        sql_seterr(err, err_size, "expected table name");
        return -1;
    }
    if (sql_peek_tok(*p, &t2) == IBMI_SQL_TOK_DOT
            || t2.kind == IBMI_SQL_TOK_SLASH) {
        if (qual_out != NULL && qual_cap > 0u) {
            size_t qlen = strlen(t1.text);
            if (qlen >= qual_cap) {
                sql_seterr(err, err_size, "schema/library qualifier '%s' too long",
                           t1.text);
                return -1;
            }
            memcpy(qual_out, t1.text, qlen + 1u);
        }
        (void)ibmi_sql_lex_next(p, &t2);
        if (ibmi_sql_lex_next(p, &t1) != IBMI_SQL_TOK_IDENT) {
            sql_seterr(err, err_size, "expected table name after qualifier");
            return -1;
        }
    }
    {
        size_t tlen = strlen(t1.text);
        if (tlen == 0u || tlen >= IBMI_STORE_MAX_NAME) {
            sql_seterr(err, err_size, "table name '%s' is invalid or too long",
                       t1.text);
            return -1;
        }
        memcpy(table_out, t1.text, tlen + 1u);
    }
    return 0;
}

static int sql_store_path(const char *lib_dir, const char *table_name,
                          char *out, size_t out_size)
{
    int n = snprintf(out, out_size, "%s/%s", lib_dir, table_name);
    if (n < 0 || (size_t)n >= out_size) {
        return -1;
    }
    return 0;
}

static int sql_find_store_field_idx(const IbmiStoreLayout *layout,
                                    const char *name)
{
    size_t i;
    for (i = 0; i < layout->field_count; i++) {
        if (strcmp(layout->fields[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int sql_add_pk_field(IbmiStoreLayout *layout, uint16_t field_idx,
                            int descending, char *err, size_t err_size)
{
    size_t i;
    for (i = 0; i < layout->key_count; i++) {
        if (layout->keys[i].field_index == field_idx) {
            sql_seterr(err, err_size, "duplicate PRIMARY KEY column '%s'",
                       layout->fields[field_idx].name);
            return -1;
        }
    }
    if (layout->key_count >= IBMI_STORE_MAX_KEYS) {
        sql_seterr(err, err_size, "PRIMARY KEY exceeds %d columns",
                   IBMI_STORE_MAX_KEYS);
        return -1;
    }
    layout->keys[layout->key_count].field_index = field_idx;
    layout->keys[layout->key_count].descending = descending;
    layout->key_count++;
    layout->unique = 1;
    return 0;
}

static int sql_now_iso_timestamp(char out[27])
{
    struct timespec ts;
    struct tm tm_utc;
    long usec;
    int n;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0
            || gmtime_r(&ts.tv_sec, &tm_utc) == NULL) {
        return -1;
    }
    usec = ts.tv_nsec / 1000L;
    if (usec < 0) usec = 0;
    if (usec > 999999L) usec = 999999L;
    n = snprintf(out, 27u, "%04d-%02d-%02d-%02d.%02d.%02d.%06ld",
                 tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                 tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, usec);
    return (n == 26 && ibmi_dt_valid_iso_timestamp(out)) ? 0 : -1;
}

static int sql_init_default_record(const IbmiStoreLayout *layout, uint8_t *rec)
{
    size_t i;
    memset(rec, 0, layout->record_length);
    for (i = 0; i < layout->field_count; i++) {
        const IbmiStoreField *f = &layout->fields[i];
        switch (f->type) {
        case IBMI_FIELD_CHAR:
            memset(rec + f->offset, 0x40, f->length);
            break;
        case IBMI_FIELD_VARCHAR:
            if (f->length >= 2u) {
                rec[f->offset] = 0u;
                rec[f->offset + 1u] = 0u;
                memset(rec + f->offset + 2u, 0x40, f->length - 2u);
            }
            break;
        case IBMI_FIELD_PACKED:
            if (f->length > 0u) {
                memset(rec + f->offset, 0, f->length);
                rec[f->offset + f->length - 1u] = 0x0Fu;
            }
            break;
        case IBMI_FIELD_ZONED:
            if (f->length > 0u) {
                memset(rec + f->offset, 0xF0, f->length);
            }
            break;
        case IBMI_FIELD_BIN:
            if (ibmi_sql_encode_store_field_num(0, rec, layout->record_length, f) != 0) {
                return -1;
            }
            break;
        case IBMI_FIELD_DATE:
            if (ibmi_sql_ascii_to_cp037("0001-01-01", 10u,
                                        rec + f->offset, f->length) != 0) {
                return -1;
            }
            break;
        case IBMI_FIELD_TIME:
            if (ibmi_sql_ascii_to_cp037("00.00.00", 8u,
                                        rec + f->offset, f->length) != 0) {
                return -1;
            }
            break;
        case IBMI_FIELD_TIMESTAMP:
            if (ibmi_sql_ascii_to_cp037("0001-01-01-00.00.00.000000", 26u,
                                        rec + f->offset, f->length) != 0) {
                return -1;
            }
            break;
        default:
            return -1;
        }
    }
    return 0;
}

typedef enum {
    SQL_VAL_DEFAULT = 0,
    SQL_VAL_STRING,
    SQL_VAL_NUMBER,
    SQL_VAL_CUR_DATE,
    SQL_VAL_CUR_TIME,
    SQL_VAL_CUR_TS,
    SQL_VAL_COL_REF
} SqlValKind;

typedef struct {
    SqlValKind kind;
    char str[256];
    int64_t num_val;
    unsigned num_scale;
    char col_name[IBMI_STORE_MAX_NAME];
    char binop; /* 0, '+', or '-' when kind == SQL_VAL_COL_REF */
} SqlValExpr;

static int sql_parse_val_expr(const char **p, int allow_col_ref,
                              SqlValExpr *out, char *err, size_t err_size)
{
    IbmiSqlTok t;
    memset(out, 0, sizeof(*out));
    if (ibmi_sql_lex_next(p, &t) == IBMI_SQL_TOK_EOF) {
        sql_seterr(err, err_size, "unexpected end of SQL while parsing value");
        return -1;
    }
    if (t.kind == IBMI_SQL_TOK_STRING) {
        out->kind = SQL_VAL_STRING;
        snprintf(out->str, sizeof(out->str), "%s", t.text);
        return 0;
    }
    if (t.kind == IBMI_SQL_TOK_NUMBER) {
        out->kind = SQL_VAL_NUMBER;
        out->num_val = t.num_val;
        out->num_scale = t.num_scale;
        snprintf(out->str, sizeof(out->str), "%s", t.text);
        return 0;
    }
    if (t.kind == IBMI_SQL_TOK_MINUS || t.kind == IBMI_SQL_TOK_PLUS) {
        int neg = (t.kind == IBMI_SQL_TOK_MINUS);
        IbmiSqlTok nt;
        if (ibmi_sql_lex_next(p, &nt) != IBMI_SQL_TOK_NUMBER) {
            sql_seterr(err, err_size, "expected number after '%c'",
                       neg ? '-' : '+');
            return -1;
        }
        out->kind = SQL_VAL_NUMBER;
        out->num_val = neg ? -nt.num_val : nt.num_val;
        out->num_scale = nt.num_scale;
        snprintf(out->str, sizeof(out->str), "%s%.127s", neg ? "-" : "", nt.text);
        return 0;
    }
    if (t.kind == IBMI_SQL_TOK_IDENT) {
        if (strcmp(t.text, "DEFAULT") == 0) {
            out->kind = SQL_VAL_DEFAULT;
            return 0;
        }
        if (strcmp(t.text, "CURRENT_TIMESTAMP") == 0) {
            out->kind = SQL_VAL_CUR_TS;
            return 0;
        }
        if (strcmp(t.text, "CURRENT_DATE") == 0) {
            out->kind = SQL_VAL_CUR_DATE;
            return 0;
        }
        if (strcmp(t.text, "CURRENT_TIME") == 0) {
            out->kind = SQL_VAL_CUR_TIME;
            return 0;
        }
        if (strcmp(t.text, "CURRENT") == 0) {
            IbmiSqlTok next;
            if (ibmi_sql_lex_next(p, &next) == IBMI_SQL_TOK_IDENT) {
                if (strcmp(next.text, "TIMESTAMP") == 0) {
                    out->kind = SQL_VAL_CUR_TS;
                    return 0;
                }
                if (strcmp(next.text, "DATE") == 0) {
                    out->kind = SQL_VAL_CUR_DATE;
                    return 0;
                }
                if (strcmp(next.text, "TIME") == 0) {
                    out->kind = SQL_VAL_CUR_TIME;
                    return 0;
                }
            }
            sql_seterr(err, err_size, "unsupported CURRENT special register");
            return -1;
        }
        if (allow_col_ref) {
            size_t clen = strlen(t.text);
            if (clen > 0u && clen < IBMI_STORE_MAX_NAME) {
                IbmiSqlTok op;
                out->kind = SQL_VAL_COL_REF;
                memcpy(out->col_name, t.text, clen + 1u);
                if (sql_peek_tok(*p, &op) == IBMI_SQL_TOK_PLUS
                        || op.kind == IBMI_SQL_TOK_MINUS) {
                    IbmiSqlTok rhs;
                    (void)ibmi_sql_lex_next(p, &op);
                    if (ibmi_sql_lex_next(p, &rhs) != IBMI_SQL_TOK_NUMBER) {
                        sql_seterr(err, err_size,
                                   "expected numeric literal after '%s %c'",
                                   out->col_name,
                                   op.kind == IBMI_SQL_TOK_PLUS ? '+' : '-');
                        return -1;
                    }
                    out->binop = (op.kind == IBMI_SQL_TOK_PLUS) ? '+' : '-';
                    out->num_val = rhs.num_val;
                    out->num_scale = rhs.num_scale;
                }
                return 0;
            }
        }
    }
    sql_seterr(err, err_size, "unexpected token '%s' in value expression",
               t.text[0] ? t.text : "(eof)");
    return -1;
}

static int sql_encode_expr_to_field(const IbmiStoreLayout *layout,
                                    const uint8_t *orig_rec,
                                    uint8_t *dst_rec,
                                    const IbmiStoreField *fld,
                                    const SqlValExpr *expr,
                                    char *err, size_t err_size)
{
    int is_num = (fld->type == IBMI_FIELD_PACKED
                  || fld->type == IBMI_FIELD_ZONED
                  || fld->type == IBMI_FIELD_BIN);
    if (expr->kind == SQL_VAL_DEFAULT) {
        return 0;
    }
    if (expr->kind == SQL_VAL_CUR_DATE || expr->kind == SQL_VAL_CUR_TIME
            || expr->kind == SQL_VAL_CUR_TS) {
        char ts[27];
        if (sql_now_iso_timestamp(ts) != 0) {
            sql_seterr(err, err_size, "failed to read system clock");
            return -1;
        }
        if (expr->kind == SQL_VAL_CUR_DATE && fld->type == IBMI_FIELD_DATE) {
            return ibmi_sql_ascii_to_cp037(ts, 10u, dst_rec + fld->offset,
                                           fld->length);
        }
        if (expr->kind == SQL_VAL_CUR_TIME && fld->type == IBMI_FIELD_TIME) {
            return ibmi_sql_ascii_to_cp037(ts + 11u, 8u, dst_rec + fld->offset,
                                           fld->length);
        }
        if (expr->kind == SQL_VAL_CUR_TS
                && fld->type == IBMI_FIELD_TIMESTAMP) {
            return ibmi_sql_ascii_to_cp037(ts, 26u, dst_rec + fld->offset,
                                           fld->length);
        }
        sql_seterr(err, err_size,
                   "CURRENT date/time register incompatible with column '%s'",
                   fld->name);
        return -1;
    }
    if (expr->kind == SQL_VAL_COL_REF) {
        int src_idx = sql_find_store_field_idx(layout, expr->col_name);
        const IbmiStoreField *sf;
        if (src_idx < 0 || orig_rec == NULL) {
            sql_seterr(err, err_size, "unknown source column '%s'",
                       expr->col_name);
            return -1;
        }
        sf = &layout->fields[src_idx];
        if (is_num) {
            int64_t val = 0, scaled = 0;
            if (ibmi_sql_decode_store_field_num(orig_rec, layout->record_length,
                                                sf, &val) != 0) {
                sql_seterr(err, err_size,
                           "failed to evaluate numeric column '%s'", sf->name);
                return -1;
            }
            if (expr->binop != 0) {
                unsigned work_scale = sf->decimals > expr->num_scale
                    ? sf->decimals : expr->num_scale;
                int64_t lhs_w = 0, rhs_w = 0, res_w = 0;
                if (ibmi_sql_rescale_int64(val, sf->decimals, work_scale, &lhs_w) != 0
                        || ibmi_sql_rescale_int64(expr->num_val, expr->num_scale,
                                                  work_scale, &rhs_w) != 0) {
                    sql_seterr(err, err_size, "numeric literal overflow");
                    return -1;
                }
                if ((expr->binop == '+'
                         ? __builtin_add_overflow(lhs_w, rhs_w, &res_w)
                         : __builtin_sub_overflow(lhs_w, rhs_w, &res_w))) {
                    sql_seterr(err, err_size, "numeric arithmetic overflow");
                    return -1;
                }
                if (ibmi_sql_rescale_int64(res_w, work_scale, fld->decimals,
                                           &scaled) != 0) {
                    sql_seterr(err, err_size,
                               "failed to rescale numeric column '%s'",
                               fld->name);
                    return -1;
                }
            } else if (ibmi_sql_rescale_int64(val, sf->decimals, fld->decimals,
                                              &scaled) != 0) {
                sql_seterr(err, err_size,
                           "failed to evaluate numeric column '%s'", sf->name);
                return -1;
            }
            if (ibmi_sql_encode_store_field_num(scaled, dst_rec,
                                                layout->record_length,
                                                fld) != 0) {
                sql_seterr(err, err_size,
                           "value %lld out of range for column '%s'",
                           (long long)scaled, fld->name);
                return -1;
            }
            return 0;
        } else {
            char buf[512];
            if (expr->binop != 0
                    || ibmi_sql_decode_store_field_str(
                           orig_rec, layout->record_length, sf,
                           buf, sizeof(buf)) != 0
                    || ibmi_sql_encode_store_field_str(
                           buf, strlen(buf), dst_rec, layout->record_length,
                           fld) != 0) {
                sql_seterr(err, err_size,
                           "failed to copy string column '%s' into '%s'",
                           sf->name, fld->name);
                return -1;
            }
            return 0;
        }
    }
    if (is_num) {
        int64_t val = 0, scaled = 0;
        unsigned scale = 0;
        if (expr->kind != SQL_VAL_NUMBER) {
            sql_seterr(err, err_size,
                       "non-numeric value for numeric column '%s'", fld->name);
            return -1;
        }
        val = expr->num_val;
        scale = expr->num_scale;
        if ((fld->type == IBMI_FIELD_PACKED || fld->type == IBMI_FIELD_ZONED)
                && expr->str[0] != '\0') {
            /* Exact BCD encode from decimal string (supports up to 63 digits). */
            unsigned digits = store_field_digits(fld);
            unsigned dec = fld->decimals;
            const char *sp = expr->str;
            int neg = 0;
            char int_d[64], frac_d[64];
            size_t n_int = 0u, n_frac = 0u;
            uint8_t all_d[64];
            size_t total_d, i;
            int nonzero = 0;
            if (*sp == '-') { neg = 1; sp++; } else if (*sp == '+') { sp++; }
            while (*sp == '0') { sp++; }
            while (*sp >= '0' && *sp <= '9') {
                if (n_int >= sizeof(int_d)) {
                    sql_seterr(err, err_size, "numeric value out of range for column '%s'", fld->name);
                    return -1;
                }
                int_d[n_int++] = (char)(*sp - '0');
                nonzero = 1;
                sp++;
            }
            if (*sp == '.') {
                sp++;
                while (*sp >= '0' && *sp <= '9') {
                    if (n_frac < dec) {
                        if (*sp != '0') nonzero = 1;
                        frac_d[n_frac++] = (char)(*sp - '0');
                    }
                    sp++;
                }
            }
            if (digits == 0u || digits > 63u || dec > digits || n_int > (size_t)(digits - dec)) {
                sql_seterr(err, err_size, "numeric value out of range for column '%s'", fld->name);
                return -1;
            }
            memset(all_d, 0, sizeof(all_d));
            for (i = 0u; i < n_int; i++) {
                all_d[(size_t)(digits - dec) - n_int + i] = (uint8_t)int_d[i];
            }
            for (i = 0u; i < n_frac; i++) {
                all_d[(size_t)(digits - dec) + i] = (uint8_t)frac_d[i];
            }
            if (fld->type == IBMI_FIELD_PACKED) {
                size_t plen = fld->length;
                size_t total_nib = plen * 2u - 1u;
                size_t pad = total_nib - (size_t)digits;
                uint8_t *dst = dst_rec + fld->offset;
                if (plen != (size_t)(digits / 2u) + 1u) {
                    sql_seterr(err, err_size, "invalid packed field length for '%s'", fld->name);
                    return -1;
                }
                memset(dst, 0, plen);
                for (i = 0u; i < (size_t)digits; i++) {
                    size_t nib = pad + i;
                    if ((nib & 1u) == 0u) dst[nib >> 1] = (uint8_t)((all_d[i] & 0x0Fu) << 4);
                    else dst[nib >> 1] |= (uint8_t)(all_d[i] & 0x0Fu);
                }
                dst[plen - 1u] = (uint8_t)((dst[plen - 1u] & 0xF0u)
                                           | ((neg && nonzero) ? 0x0Du : 0x0Fu));
                return 0;
            } else {
                uint8_t *dst = dst_rec + fld->offset;
                if (fld->length != digits) {
                    sql_seterr(err, err_size, "invalid zoned field length for '%s'", fld->name);
                    return -1;
                }
                total_d = (size_t)digits;
                for (i = 0u; i < total_d; i++) {
                    dst[i] = (uint8_t)(0xF0u | (all_d[i] & 0x0Fu));
                }
                if (neg && nonzero) {
                    dst[total_d - 1u] = (uint8_t)((dst[total_d - 1u] & 0x0Fu) | 0xD0u);
                }
                return 0;
            }
        }
        if (ibmi_sql_rescale_int64(val, scale, fld->decimals, &scaled) != 0
                || ibmi_sql_encode_store_field_num(scaled, dst_rec,
                                                   layout->record_length,
                                                   fld) != 0) {
            sql_seterr(err, err_size,
                       "numeric value out of range for column '%s'", fld->name);
            return -1;
        }
        return 0;
    }
    if (expr->kind != SQL_VAL_STRING) {
        sql_seterr(err, err_size,
                   "expected string literal for column '%s'", fld->name);
        return -1;
    }
    if (fld->type == IBMI_FIELD_DATE) {
        int y, m, d;
        if (strlen(expr->str) != 10u || expr->str[4] != '-' || expr->str[7] != '-'
                || sscanf(expr->str, "%4d-%2d-%2d", &y, &m, &d) != 3
                || !ibmi_dt_valid_date(y, m, d)) {
            sql_seterr(err, err_size,
                       "invalid ISO DATE literal '%s' for column '%s'",
                       expr->str, fld->name);
            return -1;
        }
        if (ibmi_sql_ascii_to_cp037(expr->str, 10u, dst_rec + fld->offset,
                                    fld->length) != 0) {
            sql_seterr(err, err_size, "failed to encode DATE '%s'", expr->str);
            return -1;
        }
        return 0;
    }
    if (fld->type == IBMI_FIELD_TIME) {
        char norm[9];
        int hh, mm, ss;
        if (strlen(expr->str) != 8u
                || !((expr->str[2] == '.' && expr->str[5] == '.')
                     || (expr->str[2] == ':' && expr->str[5] == ':'))) {
            sql_seterr(err, err_size,
                       "invalid TIME literal '%s' for column '%s'",
                       expr->str, fld->name);
            return -1;
        }
        if (sscanf(expr->str, "%2d%*c%2d%*c%2d", &hh, &mm, &ss) != 3
                || hh < 0 || hh > 23 || mm < 0 || mm > 59
                || ss < 0 || ss > 59) {
            sql_seterr(err, err_size,
                       "invalid TIME value '%s' for column '%s'",
                       expr->str, fld->name);
            return -1;
        }
        snprintf(norm, sizeof(norm), "%02d.%02d.%02d", hh, mm, ss);
        if (ibmi_sql_ascii_to_cp037(norm, 8u, dst_rec + fld->offset,
                                    fld->length) != 0) {
            sql_seterr(err, err_size, "failed to encode TIME '%s'", expr->str);
            return -1;
        }
        return 0;
    }
    if (fld->type == IBMI_FIELD_TIMESTAMP) {
        char norm[27];
        size_t slen = strlen(expr->str);
        if (slen == 26u && ibmi_dt_valid_iso_timestamp(expr->str)) {
            memcpy(norm, expr->str, 27u);
        } else if (slen == 19u) {
            int y, mo, d, hh, mm, ss;
            if (sscanf(expr->str, "%4d-%2d-%2d%*c%2d%*c%2d%*c%2d",
                       &y, &mo, &d, &hh, &mm, &ss) != 6) {
                sql_seterr(err, err_size,
                           "invalid TIMESTAMP literal '%s' for column '%s'",
                           expr->str, fld->name);
                return -1;
            }
            snprintf(norm, sizeof(norm), "%04d-%02d-%02d-%02d.%02d.%02d.000000",
                     y, mo, d, hh, mm, ss);
            if (!ibmi_dt_valid_iso_timestamp(norm)) {
                sql_seterr(err, err_size,
                           "invalid TIMESTAMP value '%s' for column '%s'",
                           expr->str, fld->name);
                return -1;
            }
        } else {
            sql_seterr(err, err_size,
                       "invalid TIMESTAMP literal '%s' for column '%s'",
                       expr->str, fld->name);
            return -1;
        }
        if (ibmi_sql_ascii_to_cp037(norm, 26u, dst_rec + fld->offset,
                                    fld->length) != 0) {
            sql_seterr(err, err_size, "failed to encode TIMESTAMP '%s'",
                       expr->str);
            return -1;
        }
        return 0;
    }
    if (ibmi_sql_encode_store_field_str(expr->str, strlen(expr->str),
                                        dst_rec, layout->record_length,
                                        fld) != 0) {
        sql_seterr(err, err_size,
                   "string value '%s' exceeds length or cannot encode for column '%s'",
                   expr->str, fld->name);
        return -1;
    }
    return 0;
}

/* ---- WHERE Predicate Parsing & Evaluation ---- */

#define SQL_SCRIPT_MAX_PREDS 32u

typedef struct {
    int field_idx;
    IbmiSqlCmpOp op;
    SqlValExpr rhs;
    int or_with_prev; /* 0 = AND, 1 = starts new OR group */
} SqlWherePred;

static int sql_parse_where_clause(const char **p, const IbmiStoreLayout *layout,
                                  SqlWherePred *preds, size_t *pred_count_out,
                                  char *err, size_t err_size)
{
    IbmiSqlTok t;
    size_t count = 0;
    int next_or = 0;
    *pred_count_out = 0u;
    if (sql_peek_tok(*p, &t) != IBMI_SQL_TOK_IDENT
            || strcmp(t.text, "WHERE") != 0) {
        return 0;
    }
    (void)ibmi_sql_lex_next(p, &t);
    for (;;) {
        SqlWherePred *pr;
        IbmiSqlTok col_tok, op_tok, conj;
        int fidx;
        if (count >= SQL_SCRIPT_MAX_PREDS) {
            sql_seterr(err, err_size, "WHERE clause exceeds %u predicates",
                       SQL_SCRIPT_MAX_PREDS);
            return -1;
        }
        pr = &preds[count];
        memset(pr, 0, sizeof(*pr));
        pr->or_with_prev = next_or;
        next_or = 0;
        if (ibmi_sql_lex_next(p, &col_tok) != IBMI_SQL_TOK_IDENT) {
            sql_seterr(err, err_size, "expected column name in WHERE clause");
            return -1;
        }
        fidx = sql_find_store_field_idx(layout, col_tok.text);
        if (fidx < 0) {
            sql_seterr(err, err_size, "unknown column '%s' in WHERE clause",
                       col_tok.text);
            return -1;
        }
        pr->field_idx = fidx;
        if (ibmi_sql_lex_next(p, &op_tok) == IBMI_SQL_TOK_IDENT
                && strcmp(op_tok.text, "LIKE") == 0) {
            pr->op = IBMI_SQL_CMP_LIKE;
        } else {
            switch (op_tok.kind) {
            case IBMI_SQL_TOK_EQ: pr->op = IBMI_SQL_CMP_EQ; break;
            case IBMI_SQL_TOK_NE: pr->op = IBMI_SQL_CMP_NE; break;
            case IBMI_SQL_TOK_LT: pr->op = IBMI_SQL_CMP_LT; break;
            case IBMI_SQL_TOK_LE: pr->op = IBMI_SQL_CMP_LE; break;
            case IBMI_SQL_TOK_GT: pr->op = IBMI_SQL_CMP_GT; break;
            case IBMI_SQL_TOK_GE: pr->op = IBMI_SQL_CMP_GE; break;
            default:
                sql_seterr(err, err_size,
                           "expected comparison operator after '%s'",
                           col_tok.text);
                return -1;
            }
        }
        if (sql_parse_val_expr(p, 1, &pr->rhs, err, err_size) != 0) {
            return -1;
        }
        count++;
        if (sql_peek_tok(*p, &conj) == IBMI_SQL_TOK_IDENT
                && (strcmp(conj.text, "AND") == 0
                    || strcmp(conj.text, "OR") == 0)) {
            (void)ibmi_sql_lex_next(p, &conj);
            next_or = (strcmp(conj.text, "OR") == 0);
            continue;
        }
        break;
    }
    *pred_count_out = count;
    return 0;
}

static int sql_eval_single_pred(const IbmiStoreLayout *layout,
                                const uint8_t *rec, const SqlWherePred *pr,
                                char *err, size_t err_size)
{
    const IbmiStoreField *lf = &layout->fields[pr->field_idx];
    int l_is_num = (lf->type == IBMI_FIELD_PACKED
                    || lf->type == IBMI_FIELD_ZONED
                    || lf->type == IBMI_FIELD_BIN);
    if (l_is_num) {
        int64_t lv = 0, rv = 0;
        if (ibmi_sql_decode_store_field_num(rec, layout->record_length,
                                            lf, &lv) != 0) {
            sql_seterr(err, err_size, "corrupt numeric value in column '%s'",
                       lf->name);
            return -1;
        }
        if (pr->rhs.kind == SQL_VAL_NUMBER) {
            unsigned max_s = lf->decimals > pr->rhs.num_scale
                ? lf->decimals : pr->rhs.num_scale;
            if (ibmi_sql_rescale_int64(lv, lf->decimals, max_s, &lv) != 0
                    || ibmi_sql_rescale_int64(pr->rhs.num_val, pr->rhs.num_scale,
                                              max_s, &rv) != 0) {
                sql_seterr(err, err_size, "numeric overflow comparing '%s'",
                           lf->name);
                return -1;
            }
        } else if (pr->rhs.kind == SQL_VAL_COL_REF) {
            int ridx = sql_find_store_field_idx(layout, pr->rhs.col_name);
            const IbmiStoreField *rf;
            unsigned max_s;
            if (ridx < 0) {
                sql_seterr(err, err_size, "unknown column '%s' in WHERE",
                           pr->rhs.col_name);
                return -1;
            }
            rf = &layout->fields[ridx];
            if (ibmi_sql_decode_store_field_num(rec, layout->record_length,
                                                rf, &rv) != 0) {
                sql_seterr(err, err_size, "incompatible numeric compare '%s'",
                           rf->name);
                return -1;
            }
            max_s = lf->decimals > rf->decimals ? lf->decimals : rf->decimals;
            if (ibmi_sql_rescale_int64(lv, lf->decimals, max_s, &lv) != 0
                    || ibmi_sql_rescale_int64(rv, rf->decimals, max_s, &rv) != 0) {
                sql_seterr(err, err_size, "numeric overflow comparing '%s'",
                           lf->name);
                return -1;
            }
        } else {
            sql_seterr(err, err_size,
                       "incompatible comparison value for numeric column '%s'",
                       lf->name);
            return -1;
        }
        return ibmi_sql_eval_cmp_int(lv < rv ? -1 : (lv > rv ? 1 : 0), pr->op);
    } else {
        char ls[512], rs[512];
        if (ibmi_sql_decode_store_field_str(rec, layout->record_length, lf,
                                            ls, sizeof(ls)) != 0) {
            sql_seterr(err, err_size, "corrupt string value in column '%s'",
                       lf->name);
            return -1;
        }
        if (pr->rhs.kind == SQL_VAL_STRING) {
            snprintf(rs, sizeof(rs), "%s", pr->rhs.str);
        } else if (pr->rhs.kind == SQL_VAL_COL_REF) {
            int ridx = sql_find_store_field_idx(layout, pr->rhs.col_name);
            if (ridx < 0
                    || ibmi_sql_decode_store_field_str(
                           rec, layout->record_length, &layout->fields[ridx],
                           rs, sizeof(rs)) != 0) {
                sql_seterr(err, err_size, "incompatible string compare '%s'",
                           pr->rhs.col_name);
                return -1;
            }
        } else {
            sql_seterr(err, err_size,
                       "expected string literal comparing column '%s'",
                       lf->name);
            return -1;
        }
        if (pr->op == IBMI_SQL_CMP_LIKE) {
            return ibmi_sql_like_match(ls, rs, 0);
        }
        /* Db2 SQL CHAR/VARCHAR equality & ordering ignore trailing blanks. */
        {
            size_t rl = strlen(rs);
            while (rl > 0u && rs[rl - 1u] == ' ') {
                rs[--rl] = '\0';
            }
        }
        return ibmi_sql_eval_cmp_int(strcmp(ls, rs), pr->op);
    }
}

static int sql_eval_where(const IbmiStoreLayout *layout, const uint8_t *rec,
                          const SqlWherePred *preds, size_t pred_count,
                          char *err, size_t err_size)
{
    size_t i;
    int group_ok = 1;
    if (pred_count == 0u) {
        return 1;
    }
    for (i = 0; i < pred_count; i++) {
        int ev;
        if (i > 0u && preds[i].or_with_prev) {
            if (group_ok) {
                return 1;
            }
            group_ok = 1;
        }
        if (!group_ok) {
            continue;
        }
        ev = sql_eval_single_pred(layout, rec, &preds[i], err, err_size);
        if (ev < 0) {
            return -1;
        }
        if (!ev) {
            group_ok = 0;
        }
    }
    return group_ok;
}

/* ---- Statement Executors ---- */

typedef struct {
    const char *lib_dir;
    const char *qtemp_dir;
    IbmiPgClient *pg;
    const char *pg_schema;
    const char *qtemp_pg_schema;
} SqlExecTarget;

static int sql_eq_ci_local(const char *a, const char *b)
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

static int sql_is_forbidden_pg_schema(const char *s)
{
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    if ((s[0] == 'p' || s[0] == 'P') && (s[1] == 'g' || s[1] == 'G')
            && s[2] == '_') {
        return 1;
    }
    if (sql_eq_ci_local(s, "information_schema")) {
        return 1;
    }
    return 0;
}

static const char *sql_target_schema(const SqlExecTarget *target,
                                     const char *qual,
                                     char *err, size_t err_size)
{
    const char *res = "public";
    if (qual != NULL && qual[0] != '\0') {
        if (sql_is_forbidden_pg_schema(qual)) {
            sql_seterr(err, err_size,
                       "access to system schema '%s' is forbidden", qual);
            return NULL;
        }
        if (sql_eq_ci_local(qual, "QTEMP") && target != NULL
                && target->qtemp_pg_schema != NULL
                && target->qtemp_pg_schema[0] != '\0') {
            res = target->qtemp_pg_schema;
        } else {
            res = qual;
        }
    } else if (target != NULL && target->pg_schema != NULL
            && target->pg_schema[0] != '\0') {
        res = target->pg_schema;
    }
    if (sql_is_forbidden_pg_schema(res)) {
        sql_seterr(err, err_size,
                   "access to system schema '%s' is forbidden", res);
        return NULL;
    }
    return res;
}

static const char *sql_target_dir(const SqlExecTarget *target, const char *qual)
{
    if (qual != NULL && sql_eq_ci_local(qual, "QTEMP")
            && target != NULL && target->qtemp_dir != NULL
            && target->qtemp_dir[0] != '\0') {
        return target->qtemp_dir;
    }
    return target != NULL ? target->lib_dir : NULL;
}

static int sql_target_create_table(const SqlExecTarget *target,
                                   const char *qual,
                                   const IbmiStoreLayout *layout,
                                   char *err, size_t err_size)
{
    if (target->pg != NULL) {
        const char *schema = sql_target_schema(target, qual, err, err_size);
        if (schema == NULL) {
            return -1;
        }
        return ibmi_pg_create_table(target->pg, schema,
                                    layout->name, layout, err, err_size);
    }
    {
        char store_path[PATH_MAX];
        const char *dir = sql_target_dir(target, qual);
        if (dir == NULL || dir[0] == '\0'
                || sql_store_path(dir, layout->name, store_path,
                                  sizeof(store_path)) != 0) {
            sql_seterr(err, err_size, "CREATE TABLE %s: path too long",
                       layout->name);
            return -1;
        }
        return ibmi_store_create(layout, store_path, err, err_size);
    }
}

static int sql_target_open_mode(const SqlExecTarget *target,
                                const char *qual,
                                const char *table, const char *verb,
                                IbmiStoreMode mode,
                                IbmiStoreHandle **handle_out,
                                char *err, size_t err_size)
{
    IbmiStoreStatus st;
    if (target->pg != NULL) {
        const char *schema = sql_target_schema(target, qual, err, err_size);
        if (schema == NULL) {
            return -1;
        }
        st = ibmi_store_open_pg_handle(target->pg, schema,
                                       table, mode,
                                       handle_out, err, err_size);
        return st == IBMI_STORE_OK ? 0 : -1;
    }
    {
        char store_path[PATH_MAX];
        const char *dir = sql_target_dir(target, qual);
        if (dir == NULL || dir[0] == '\0'
                || sql_store_path(dir, table, store_path,
                                  sizeof(store_path)) != 0) {
            sql_seterr(err, err_size, "%s %s: path too long", verb, table);
            return -1;
        }
        st = ibmi_store_open_local_handle(store_path, mode,
                                          handle_out, err, err_size);
        return st == IBMI_STORE_OK ? 0 : -1;
    }
}

static int sql_target_open_update(const SqlExecTarget *target,
                                  const char *qual,
                                  const char *table, const char *verb,
                                  IbmiStoreHandle **handle_out,
                                  char *err, size_t err_size)
{
    return sql_target_open_mode(target, qual, table, verb, IBMI_STORE_UPDATE,
                                handle_out, err, err_size);
}

static int sql_exec_create_table_buf(const SqlExecTarget *target,
                                     IbmiStoreLayout *layout_p,
                                     const char *stmt_start,
                                     const char **p, char *err, size_t err_size)
{
    IbmiSqlTok t;
    char qual[IBMI_PG_MAX_IDENT];
    uint32_t offset = 0u;
    const char *stmt_end;

    memset(layout_p, 0, sizeof(*layout_p));
    qual[0] = '\0';
    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT
            || strcmp(t.text, "TABLE") != 0) {
        sql_seterr(err, err_size, "CREATE: only CREATE TABLE is supported");
        return -1;
    }
    if (sql_parse_table_name_qual(p, qual, sizeof(qual), layout_p->name,
                                  err, err_size) != 0) {
        return -1;
    }
    snprintf(layout_p->format, sizeof(layout_p->format), "%s", layout_p->name);
    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_LPAREN) {
        sql_seterr(err, err_size, "CREATE TABLE %s: expected '('", layout_p->name);
        return -1;
    }

    for (;;) {
        IbmiSqlTok first;
        if (ibmi_sql_lex_next(p, &first) != IBMI_SQL_TOK_IDENT) {
            sql_seterr(err, err_size,
                       "CREATE TABLE %s: expected column definition or constraint",
                       layout_p->name);
            return -1;
        }
        /* Table-level [CONSTRAINT name] PRIMARY KEY (col, ...) */
        if (strcmp(first.text, "CONSTRAINT") == 0) {
            IbmiSqlTok cname;
            if (ibmi_sql_lex_next(p, &cname) != IBMI_SQL_TOK_IDENT
                    || ibmi_sql_lex_next(p, &first) != IBMI_SQL_TOK_IDENT) {
                sql_seterr(err, err_size,
                           "CREATE TABLE %s: malformed CONSTRAINT clause",
                           layout_p->name);
                return -1;
            }
        }
        if (strcmp(first.text, "PRIMARY") == 0) {
            IbmiSqlTok kw;
            if (ibmi_sql_lex_next(p, &kw) != IBMI_SQL_TOK_IDENT
                    || strcmp(kw.text, "KEY") != 0
                    || ibmi_sql_lex_next(p, &kw) != IBMI_SQL_TOK_LPAREN) {
                sql_seterr(err, err_size,
                           "CREATE TABLE %s: expected PRIMARY KEY (...)",
                           layout_p->name);
                return -1;
            }
            for (;;) {
                IbmiSqlTok kcol, next;
                int fidx, desc = 0;
                if (ibmi_sql_lex_next(p, &kcol) != IBMI_SQL_TOK_IDENT) {
                    sql_seterr(err, err_size,
                               "CREATE TABLE %s: expected column in PRIMARY KEY",
                               layout_p->name);
                    return -1;
                }
                fidx = sql_find_store_field_idx(layout_p, kcol.text);
                if (fidx < 0) {
                    sql_seterr(err, err_size,
                               "CREATE TABLE %s: PRIMARY KEY column '%s' not found",
                               layout_p->name, kcol.text);
                    return -1;
                }
                if (sql_peek_tok(*p, &next) == IBMI_SQL_TOK_IDENT
                        && (strcmp(next.text, "ASC") == 0
                            || strcmp(next.text, "DESC") == 0)) {
                    (void)ibmi_sql_lex_next(p, &next);
                    desc = (strcmp(next.text, "DESC") == 0);
                }
                if (sql_add_pk_field(layout_p, (uint16_t)fidx, desc,
                                     err, err_size) != 0) {
                    return -1;
                }
                if (ibmi_sql_lex_next(p, &next) == IBMI_SQL_TOK_COMMA) {
                    continue;
                }
                if (next.kind == IBMI_SQL_TOK_RPAREN) {
                    break;
                }
                sql_seterr(err, err_size,
                           "CREATE TABLE %s: expected ',' or ')' in PRIMARY KEY",
                           layout_p->name);
                return -1;
            }
        } else {
            /* Column definition */
            IbmiStoreField *fld;
            IbmiSqlTok type_tok, peek;
            const SqlTypeDesc *td;
            uint32_t fld_idx;

            if (layout_p->field_count >= IBMI_STORE_MAX_FIELDS) {
                sql_seterr(err, err_size,
                           "CREATE TABLE %s: exceeds %d columns",
                           layout_p->name, IBMI_STORE_MAX_FIELDS);
                return -1;
            }
            {
                size_t flen = strlen(first.text);
                if (flen == 0u || flen >= IBMI_STORE_MAX_NAME) {
                    sql_seterr(err, err_size,
                               "CREATE TABLE %s: column name '%s' too long",
                               layout_p->name, first.text);
                    return -1;
                }
                if (sql_find_store_field_idx(layout_p, first.text) >= 0) {
                    sql_seterr(err, err_size,
                               "CREATE TABLE %s: duplicate column '%s'",
                               layout_p->name, first.text);
                    return -1;
                }
                fld_idx = (uint32_t)layout_p->field_count;
                fld = &layout_p->fields[fld_idx];
                memset(fld, 0, sizeof(*fld));
                memcpy(fld->name, first.text, flen + 1u);
            }

            /* Optional FOR COLUMN <sysname> */
            if (sql_peek_tok(*p, &peek) == IBMI_SQL_TOK_IDENT
                    && strcmp(peek.text, "FOR") == 0) {
                IbmiSqlTok c1, c2;
                (void)ibmi_sql_lex_next(p, &peek);
                if (ibmi_sql_lex_next(p, &c1) != IBMI_SQL_TOK_IDENT
                        || strcmp(c1.text, "COLUMN") != 0
                        || ibmi_sql_lex_next(p, &c2) != IBMI_SQL_TOK_IDENT) {
                    sql_seterr(err, err_size,
                               "CREATE TABLE %s: malformed FOR COLUMN clause",
                               layout_p->name);
                    return -1;
                }
            }

            if (ibmi_sql_lex_next(p, &type_tok) != IBMI_SQL_TOK_IDENT) {
                sql_seterr(err, err_size,
                           "CREATE TABLE %s: expected type for column '%s'",
                           layout_p->name, fld->name);
                return -1;
            }
            /* Handle CHAR VARYING / CHARACTER VARYING */
            if ((strcmp(type_tok.text, "CHAR") == 0
                    || strcmp(type_tok.text, "CHARACTER") == 0)
                    && sql_peek_tok(*p, &peek) == IBMI_SQL_TOK_IDENT
                    && strcmp(peek.text, "VARYING") == 0) {
                (void)ibmi_sql_lex_next(p, &peek);
                snprintf(type_tok.text, sizeof(type_tok.text), "VARCHAR");
            }
            td = sql_lookup_type(type_tok.text);
            if (td == NULL) {
                sql_seterr(err, err_size,
                           "CREATE TABLE %s: unsupported type '%s' on column '%s'",
                           layout_p->name, type_tok.text, fld->name);
                return -1;
            }
            fld->type = td->field_type;
            fld->length = td->default_len;
            fld->digits = td->default_digits;
            fld->decimals = 0u;

            if (td->kind == SQL_TYPE_CHAR || td->kind == SQL_TYPE_VARCHAR) {
                if (sql_peek_tok(*p, &peek) == IBMI_SQL_TOK_LPAREN) {
                    IbmiSqlTok ntok, rpar;
                    (void)ibmi_sql_lex_next(p, &peek);
                    if (ibmi_sql_lex_next(p, &ntok) != IBMI_SQL_TOK_NUMBER
                            || ntok.num_scale != 0u || ntok.num_val <= 0
                            || ntok.num_val > 32740
                            || ibmi_sql_lex_next(p, &rpar) != IBMI_SQL_TOK_RPAREN) {
                        sql_seterr(err, err_size,
                                   "CREATE TABLE %s: invalid length on column '%s'",
                                   layout_p->name, fld->name);
                        return -1;
                    }
                    fld->length = (td->kind == SQL_TYPE_VARCHAR)
                        ? (uint32_t)ntok.num_val + 2u
                        : (uint32_t)ntok.num_val;
                } else if (td->kind == SQL_TYPE_VARCHAR) {
                    sql_seterr(err, err_size,
                               "CREATE TABLE %s: VARCHAR column '%s' requires (length)",
                               layout_p->name, fld->name);
                    return -1;
                }
            } else if (td->kind == SQL_TYPE_DECIMAL
                    || td->kind == SQL_TYPE_NUMERIC) {
                uint32_t max_prec = (td->kind == SQL_TYPE_DECIMAL) ? 15u : 18u;
                if (sql_peek_tok(*p, &peek) == IBMI_SQL_TOK_LPAREN) {
                    IbmiSqlTok ptok, sep;
                    uint32_t prec, scale = 0u;
                    (void)ibmi_sql_lex_next(p, &peek);
                    if (ibmi_sql_lex_next(p, &ptok) != IBMI_SQL_TOK_NUMBER
                            || ptok.num_scale != 0u || ptok.num_val < 1
                            || (uint64_t)ptok.num_val > max_prec) {
                        sql_seterr(err, err_size,
                                   "CREATE TABLE %s: invalid precision on '%s'",
                                   layout_p->name, fld->name);
                        return -1;
                    }
                    prec = (uint32_t)ptok.num_val;
                    if (ibmi_sql_lex_next(p, &sep) == IBMI_SQL_TOK_COMMA) {
                        IbmiSqlTok stok, rpar;
                        if (ibmi_sql_lex_next(p, &stok) != IBMI_SQL_TOK_NUMBER
                                || stok.num_scale != 0u || stok.num_val < 0
                                || (uint32_t)stok.num_val > prec
                                || ibmi_sql_lex_next(p, &rpar) != IBMI_SQL_TOK_RPAREN) {
                            sql_seterr(err, err_size,
                                       "CREATE TABLE %s: invalid scale on '%s'",
                                       layout_p->name, fld->name);
                            return -1;
                        }
                        scale = (uint32_t)stok.num_val;
                    } else if (sep.kind != IBMI_SQL_TOK_RPAREN) {
                        sql_seterr(err, err_size,
                                   "CREATE TABLE %s: expected ',' or ')' on '%s'",
                                   layout_p->name, fld->name);
                        return -1;
                    }
                    fld->digits = prec;
                    fld->decimals = scale;
                }
                fld->length = (td->kind == SQL_TYPE_DECIMAL)
                    ? (uint32_t)((fld->digits + 2u) / 2u)
                    : fld->digits;
            }

            if (offset + fld->length > IBMI_STORE_MAX_RECORD_LENGTH) {
                sql_seterr(err, err_size,
                           "CREATE TABLE %s: record length exceeds %d",
                           layout_p->name, IBMI_STORE_MAX_RECORD_LENGTH);
                return -1;
            }
            fld->offset = offset;
            offset += fld->length;
            layout_p->field_count++;

            /* Optional inline column qualifiers: NOT NULL, NULL, PRIMARY KEY,
             * DEFAULT <lit>, CCSID <n> */
            while (sql_peek_tok(*p, &peek) == IBMI_SQL_TOK_IDENT) {
                if (strcmp(peek.text, "NOT") == 0) {
                    IbmiSqlTok nul;
                    (void)ibmi_sql_lex_next(p, &peek);
                    if (ibmi_sql_lex_next(p, &nul) != IBMI_SQL_TOK_IDENT
                            || strcmp(nul.text, "NULL") != 0) {
                        sql_seterr(err, err_size,
                                   "CREATE TABLE %s: expected NULL after NOT",
                                   layout_p->name);
                        return -1;
                    }
                } else if (strcmp(peek.text, "NULL") == 0) {
                    (void)ibmi_sql_lex_next(p, &peek);
                } else if (strcmp(peek.text, "PRIMARY") == 0) {
                    IbmiSqlTok key_tok;
                    (void)ibmi_sql_lex_next(p, &peek);
                    if (ibmi_sql_lex_next(p, &key_tok) != IBMI_SQL_TOK_IDENT
                            || strcmp(key_tok.text, "KEY") != 0) {
                        sql_seterr(err, err_size,
                                   "CREATE TABLE %s: expected KEY after PRIMARY",
                                   layout_p->name);
                        return -1;
                    }
                    if (sql_add_pk_field(layout_p, (uint16_t)fld_idx, 0,
                                         err, err_size) != 0) {
                        return -1;
                    }
                } else if (strcmp(peek.text, "DEFAULT") == 0) {
                    SqlValExpr dummy;
                    (void)ibmi_sql_lex_next(p, &peek);
                    if (sql_parse_val_expr(p, 0, &dummy, err, err_size) != 0) {
                        return -1;
                    }
                } else if (strcmp(peek.text, "CCSID") == 0) {
                    IbmiSqlTok ccsid;
                    (void)ibmi_sql_lex_next(p, &peek);
                    if (ibmi_sql_lex_next(p, &ccsid) != IBMI_SQL_TOK_NUMBER) {
                        sql_seterr(err, err_size,
                                   "CREATE TABLE %s: expected CCSID number",
                                   layout_p->name);
                        return -1;
                    }
                } else {
                    sql_seterr(err, err_size,
                               "CREATE TABLE %s: unexpected column qualifier '%s'",
                               layout_p->name, peek.text);
                    return -1;
                }
            }
        }

        if (ibmi_sql_lex_next(p, &t) == IBMI_SQL_TOK_COMMA) {
            continue;
        }
        if (t.kind == IBMI_SQL_TOK_RPAREN) {
            break;
        }
        sql_seterr(err, err_size,
                   "CREATE TABLE %s: expected ',' or ')' after column list",
                   layout_p->name);
        return -1;
    }

    if (layout_p->field_count == 0u) {
        sql_seterr(err, err_size, "CREATE TABLE %s: table has no columns",
                   layout_p->name);
        return -1;
    }
    layout_p->record_length = offset;
    stmt_end = *p;
    sql_sha256_hex(stmt_start, (size_t)(stmt_end - stmt_start),
                   layout_p->dds_sha256);

    if (sql_target_create_table(target, qual, layout_p, err, err_size) != 0) {
        return -1;
    }
    return 0;
}

static int sql_exec_create_table(const SqlExecTarget *target,
                                 const char *stmt_start,
                                 const char **p, char *err, size_t err_size)
{
    IbmiStoreLayout *layout_p = (IbmiStoreLayout *)calloc(1u, sizeof(*layout_p));
    int rc;
    if (layout_p == NULL) {
        sql_seterr(err, err_size, "CREATE TABLE: out of memory");
        return -1;
    }
    rc = sql_exec_create_table_buf(target, layout_p, stmt_start, p, err, err_size);
    free(layout_p);
    return rc;
}

static int sql_exec_insert(const SqlExecTarget *target, const char **p,
                           char *err, size_t err_size)
{
    IbmiSqlTok t;
    char table[IBMI_STORE_MAX_NAME];
    IbmiStoreHandle *store = NULL;
    const IbmiStoreLayout *layout;
    int col_map[IBMI_STORE_MAX_FIELDS];
    size_t col_count = 0u;
    uint8_t *rec = NULL;
    int rc = -1;

    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT
            || strcmp(t.text, "INTO") != 0) {
        sql_seterr(err, err_size, "INSERT: expected INTO");
        return -1;
    }
    {
        char qual[IBMI_PG_MAX_IDENT];
        if (sql_parse_table_name_qual(p, qual, sizeof(qual), table,
                                      err, err_size) != 0) {
            return -1;
        }
        if (sql_target_open_update(target, qual, table, "INSERT INTO", &store,
                                   err, err_size) != 0) {
            return -1;
        }
    }
    layout = ibmi_store_h_layout(store);

    if (sql_peek_tok(*p, &t) == IBMI_SQL_TOK_LPAREN) {
        (void)ibmi_sql_lex_next(p, &t);
        for (;;) {
            IbmiSqlTok col;
            int idx;
            if (col_count >= IBMI_STORE_MAX_FIELDS) {
                sql_seterr(err, err_size, "INSERT INTO %s: too many columns",
                           table);
                goto done;
            }
            if (ibmi_sql_lex_next(p, &col) != IBMI_SQL_TOK_IDENT) {
                sql_seterr(err, err_size, "INSERT INTO %s: expected column name",
                           table);
                goto done;
            }
            idx = sql_find_store_field_idx(layout, col.text);
            if (idx < 0) {
                sql_seterr(err, err_size, "INSERT INTO %s: unknown column '%s'",
                           table, col.text);
                goto done;
            }
            col_map[col_count++] = idx;
            if (ibmi_sql_lex_next(p, &t) == IBMI_SQL_TOK_COMMA) {
                continue;
            }
            if (t.kind == IBMI_SQL_TOK_RPAREN) {
                break;
            }
            sql_seterr(err, err_size,
                       "INSERT INTO %s: expected ',' or ')' in column list",
                       table);
            goto done;
        }
    } else {
        size_t i;
        for (i = 0; i < layout->field_count; i++) {
            col_map[i] = (int)i;
        }
        col_count = layout->field_count;
    }

    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT
            || strcmp(t.text, "VALUES") != 0) {
        sql_seterr(err, err_size, "INSERT INTO %s: expected VALUES", table);
        goto done;
    }

    rec = (uint8_t *)malloc(layout->record_length);
    if (rec == NULL) {
        sql_seterr(err, err_size, "INSERT INTO %s: out of memory", table);
        goto done;
    }

    for (;;) {
        size_t vi = 0u;
        IbmiStoreStatus st;
        if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_LPAREN) {
            sql_seterr(err, err_size,
                       "INSERT INTO %s: expected '(' for VALUES tuple", table);
            goto done;
        }
        if (sql_init_default_record(layout, rec) != 0) {
            sql_seterr(err, err_size,
                       "INSERT INTO %s: failed to initialize default row", table);
            goto done;
        }
        for (;;) {
            SqlValExpr expr;
            if (vi >= col_count) {
                sql_seterr(err, err_size,
                           "INSERT INTO %s: too many values (expected %zu)",
                           table, col_count);
                goto done;
            }
            if (sql_parse_val_expr(p, 0, &expr, err, err_size) != 0) {
                goto done;
            }
            if (sql_encode_expr_to_field(layout, NULL, rec,
                                         &layout->fields[col_map[vi]],
                                         &expr, err, err_size) != 0) {
                goto done;
            }
            vi++;
            if (ibmi_sql_lex_next(p, &t) == IBMI_SQL_TOK_COMMA) {
                continue;
            }
            if (t.kind == IBMI_SQL_TOK_RPAREN) {
                break;
            }
            sql_seterr(err, err_size,
                       "INSERT INTO %s: expected ',' or ')' in VALUES", table);
            goto done;
        }
        if (vi != col_count) {
            sql_seterr(err, err_size,
                       "INSERT INTO %s: got %zu values, expected %zu",
                       table, vi, col_count);
            goto done;
        }
        st = ibmi_store_h_write(store, rec, layout->record_length, NULL);
        if (st != IBMI_STORE_OK) {
            sql_seterr(err, err_size, "INSERT INTO %s: write failed (%s)",
                       table, ibmi_store_status_name(st));
            goto done;
        }
        if (sql_peek_tok(*p, &t) == IBMI_SQL_TOK_COMMA) {
            (void)ibmi_sql_lex_next(p, &t);
            continue;
        }
        break;
    }
    rc = 0;

done:
    free(rec);
    if (store != NULL) {
        IbmiStoreStatus cst = ibmi_store_h_close(store);
        if (rc == 0 && cst != IBMI_STORE_OK) {
            sql_seterr(err, err_size, "INSERT INTO %s: close failed (%s)",
                       table, ibmi_store_status_name(cst));
            rc = -1;
        }
    }
    return rc;
}

typedef struct {
    int field_idx;
    SqlValExpr expr;
} SqlSetItem;

static int sql_ordinal_seen(const uint64_t *seen, size_t count, uint64_t ord)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (seen[i] == ord) {
            return 1;
        }
    }
    return 0;
}

static int sql_exec_update(const SqlExecTarget *target, const char **p,
                           char *err, size_t err_size)
{
    IbmiSqlTok t;
    char table[IBMI_STORE_MAX_NAME];
    IbmiStoreHandle *store = NULL;
    const IbmiStoreLayout *layout;
    SqlSetItem *sets = NULL;
    size_t set_count = 0u;
    SqlWherePred preds[SQL_SCRIPT_MAX_PREDS];
    size_t pred_count = 0u;
    uint8_t *orig = NULL;
    uint8_t *next = NULL;
    uint64_t *seen = NULL;
    size_t seen_count = 0u, seen_cap = 0u;
    int touches_key = 0;
    int rc = -1;

    sets = (SqlSetItem *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*sets));
    if (sets == NULL) {
        sql_seterr(err, err_size, "UPDATE: out of memory");
        return -1;
    }

    {
        char qual[IBMI_PG_MAX_IDENT];
        if (sql_parse_table_name_qual(p, qual, sizeof(qual), table,
                                      err, err_size) != 0) {
            goto done;
        }
        if (sql_target_open_update(target, qual, table, "UPDATE", &store,
                                   err, err_size) != 0) {
            goto done;
        }
    }
    layout = ibmi_store_h_layout(store);

    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT
            || strcmp(t.text, "SET") != 0) {
        sql_seterr(err, err_size, "UPDATE %s: expected SET", table);
        goto done;
    }
    for (;;) {
        IbmiSqlTok col, eq;
        int fidx;
        size_t k;
        if (set_count >= IBMI_STORE_MAX_FIELDS) {
            sql_seterr(err, err_size, "UPDATE %s: too many SET assignments",
                       table);
            goto done;
        }
        if (ibmi_sql_lex_next(p, &col) != IBMI_SQL_TOK_IDENT) {
            sql_seterr(err, err_size, "UPDATE %s: expected column in SET",
                       table);
            goto done;
        }
        fidx = sql_find_store_field_idx(layout, col.text);
        if (fidx < 0) {
            sql_seterr(err, err_size, "UPDATE %s: unknown column '%s'",
                       table, col.text);
            goto done;
        }
        if (ibmi_sql_lex_next(p, &eq) != IBMI_SQL_TOK_EQ) {
            sql_seterr(err, err_size, "UPDATE %s: expected '=' after '%s'",
                       table, col.text);
            goto done;
        }
        sets[set_count].field_idx = fidx;
        if (sql_parse_val_expr(p, 1, &sets[set_count].expr,
                               err, err_size) != 0) {
            goto done;
        }
        for (k = 0; k < layout->key_count; k++) {
            if (layout->keys[k].field_index == (uint16_t)fidx) {
                touches_key = 1;
            }
        }
        set_count++;
        if (sql_peek_tok(*p, &t) == IBMI_SQL_TOK_COMMA) {
            (void)ibmi_sql_lex_next(p, &t);
            continue;
        }
        break;
    }
    if (sql_parse_where_clause(p, layout, preds, &pred_count,
                               err, err_size) != 0) {
        goto done;
    }

    orig = (uint8_t *)malloc(layout->record_length);
    next = (uint8_t *)malloc(layout->record_length);
    if (orig == NULL || next == NULL) {
        sql_seterr(err, err_size, "UPDATE %s: out of memory", table);
        goto done;
    }

    for (;;) {
        int restarted = 0;
        uint64_t ord = 0u;
        IbmiStoreStatus st;
        if (ibmi_store_h_rewind(store) != IBMI_STORE_OK) {
            sql_seterr(err, err_size, "UPDATE %s: rewind failed", table);
            goto done;
        }
        while ((st = ibmi_store_h_read(store, orig, layout->record_length,
                                       &ord)) == IBMI_STORE_OK) {
            int match;
            size_t i;
            if (touches_key && sql_ordinal_seen(seen, seen_count, ord)) {
                continue;
            }
            match = sql_eval_where(layout, orig, preds, pred_count,
                                   err, err_size);
            if (match < 0) {
                goto done;
            }
            if (!match) {
                continue;
            }
            memcpy(next, orig, layout->record_length);
            for (i = 0; i < set_count; i++) {
                if (sql_encode_expr_to_field(layout, orig, next,
                                             &layout->fields[sets[i].field_idx],
                                             &sets[i].expr,
                                             err, err_size) != 0) {
                    goto done;
                }
            }
            st = ibmi_store_h_update(store, next, layout->record_length);
            if (st != IBMI_STORE_OK) {
                sql_seterr(err, err_size, "UPDATE %s: update failed (%s)",
                           table, ibmi_store_status_name(st));
                goto done;
            }
            if (touches_key) {
                if (seen_count == seen_cap) {
                    size_t ncap = seen_cap == 0u ? 16u : seen_cap * 2u;
                    uint64_t *grown = (uint64_t *)realloc(seen,
                                                          ncap * sizeof(*seen));
                    if (grown == NULL) {
                        sql_seterr(err, err_size, "UPDATE %s: out of memory",
                                   table);
                        goto done;
                    }
                    seen = grown;
                    seen_cap = ncap;
                }
                seen[seen_count++] = ord;
                restarted = 1;
                break;
            }
        }
        if (st != IBMI_STORE_OK && st != IBMI_STORE_EOF) {
            sql_seterr(err, err_size, "UPDATE %s: read failed (%s)",
                       table, ibmi_store_status_name(st));
            goto done;
        }
        if (!restarted) {
            break;
        }
    }
    rc = 0;

done:
    free(sets);
    free(seen);
    free(orig);
    free(next);
    if (store != NULL) {
        IbmiStoreStatus cst = ibmi_store_h_close(store);
        if (rc == 0 && cst != IBMI_STORE_OK) {
            sql_seterr(err, err_size, "UPDATE %s: close failed (%s)",
                       table, ibmi_store_status_name(cst));
            rc = -1;
        }
    }
    return rc;
}

static int sql_exec_delete(const SqlExecTarget *target, const char **p,
                           char *err, size_t err_size)
{
    IbmiSqlTok t;
    char table[IBMI_STORE_MAX_NAME];
    IbmiStoreHandle *store = NULL;
    const IbmiStoreLayout *layout;
    SqlWherePred preds[SQL_SCRIPT_MAX_PREDS];
    size_t pred_count = 0u;
    uint8_t *rec = NULL;
    IbmiStoreStatus st;
    int rc = -1;

    if (sql_peek_tok(*p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "FROM") == 0) {
        (void)ibmi_sql_lex_next(p, &t);
    }
    {
        char qual[IBMI_PG_MAX_IDENT];
        if (sql_parse_table_name_qual(p, qual, sizeof(qual), table,
                                      err, err_size) != 0) {
            return -1;
        }
        if (sql_target_open_update(target, qual, table, "DELETE FROM", &store,
                                   err, err_size) != 0) {
            return -1;
        }
    }
    layout = ibmi_store_h_layout(store);

    if (sql_parse_where_clause(p, layout, preds, &pred_count,
                               err, err_size) != 0) {
        goto done;
    }
    rec = (uint8_t *)malloc(layout->record_length);
    if (rec == NULL) {
        sql_seterr(err, err_size, "DELETE FROM %s: out of memory", table);
        goto done;
    }
    if (ibmi_store_h_rewind(store) != IBMI_STORE_OK) {
        sql_seterr(err, err_size, "DELETE FROM %s: rewind failed", table);
        goto done;
    }
    while ((st = ibmi_store_h_read(store, rec, layout->record_length, NULL))
            == IBMI_STORE_OK) {
        int match = sql_eval_where(layout, rec, preds, pred_count,
                                   err, err_size);
        if (match < 0) {
            goto done;
        }
        if (!match) {
            continue;
        }
        st = ibmi_store_h_delete_rec(store);
        if (st != IBMI_STORE_OK) {
            sql_seterr(err, err_size, "DELETE FROM %s: delete failed (%s)",
                       table, ibmi_store_status_name(st));
            goto done;
        }
    }
    if (st != IBMI_STORE_EOF) {
        sql_seterr(err, err_size, "DELETE FROM %s: read failed (%s)",
                   table, ibmi_store_status_name(st));
        goto done;
    }
    rc = 0;

done:
    free(rec);
    if (store != NULL) {
        IbmiStoreStatus cst = ibmi_store_h_close(store);
        if (rc == 0 && cst != IBMI_STORE_OK) {
            sql_seterr(err, err_size, "DELETE FROM %s: close failed (%s)",
                       table, ibmi_store_status_name(cst));
            rc = -1;
        }
    }
    return rc;
}

typedef enum {
    SQL_STMT_CREATE = 1,
    SQL_STMT_INSERT,
    SQL_STMT_UPDATE,
    SQL_STMT_DELETE,
    SQL_STMT_BEGIN
} SqlStmtKind;

typedef struct {
    const char *verb;
    SqlStmtKind kind;
} SqlStmtDesc;

static const SqlStmtDesc sql_stmt_descs[] = {
    {"CREATE", SQL_STMT_CREATE},
    {"INSERT", SQL_STMT_INSERT},
    {"UPDATE", SQL_STMT_UPDATE},
    {"DELETE", SQL_STMT_DELETE},
    {"BEGIN",  SQL_STMT_BEGIN}
};

static SqlStmtKind sql_lookup_stmt_kind(const char *verb)
{
    size_t i;
    for (i = 0; i < sizeof(sql_stmt_descs) / sizeof(sql_stmt_descs[0]); i++) {
        if (strcmp(sql_stmt_descs[i].verb, verb) == 0) {
            return sql_stmt_descs[i].kind;
        }
    }
    return (SqlStmtKind)0;
}

static int sql_exec_begin_block(const SqlExecTarget *target, const char **p,
                                unsigned depth, char *err, size_t err_size);

static int sql_sb_append_n(char **buf, size_t *len, size_t *cap,
                           const char *s, size_t n)
{
    if (*len + n + 1u > *cap) {
        size_t ncap = (*cap == 0u) ? 512u : (*cap * 2u);
        char *nb;
        while (ncap < *len + n + 1u) ncap *= 2u;
        nb = (char *)realloc(*buf, ncap);
        if (nb == NULL) return -1;
        *buf = nb;
        *cap = ncap;
    }
    if (n > 0u) memcpy(*buf + *len, s, n);
    *len += n;
    (*buf)[*len] = '\0';
    return 0;
}

static char *sql_format_field_literal_alloc(const IbmiStoreLayout *layout,
                                            const uint8_t *rec, int field_idx)
{
    const IbmiStoreField *fld;
    if (field_idx < 0 || (size_t)field_idx >= layout->field_count) {
        return NULL;
    }
    fld = &layout->fields[field_idx];
    if (fld->type == IBMI_FIELD_PACKED || fld->type == IBMI_FIELD_ZONED) {
        /* Exact BCD digit formatting supporting full 1..63 precision without 64-bit overflow */
        char digits[128];
        size_t nd = 0u, first_nz = 0u, i;
        int neg = 0;
        const uint8_t *fp;
        char *res;
        size_t rpos = 0u;
        if ((uint64_t)fld->offset + fld->length > layout->record_length || fld->length == 0u) {
            return NULL;
        }
        fp = rec + fld->offset;
        if (fld->type == IBMI_FIELD_PACKED) {
            uint8_t sign = (uint8_t)(fp[fld->length - 1u] & 0x0Fu);
            if (sign == 0x0Du || sign == 0x0Bu) neg = 1;
            for (i = 0u; i < fld->length; i++) {
                uint8_t hi = (uint8_t)((fp[i] >> 4) & 0x0Fu);
                uint8_t lo = (uint8_t)(fp[i] & 0x0Fu);
                if (hi > 9u) return NULL;
                if (nd < sizeof(digits) - 1u) digits[nd++] = (char)('0' + hi);
                if (i + 1u < fld->length) {
                    if (lo > 9u) return NULL;
                    if (nd < sizeof(digits) - 1u) digits[nd++] = (char)('0' + lo);
                }
            }
        } else {
            uint8_t sign = (uint8_t)((fp[fld->length - 1u] >> 4) & 0x0Fu);
            if (sign == 0x0Du || sign == 0x0Bu) neg = 1;
            for (i = 0u; i < fld->length; i++) {
                uint8_t d = (uint8_t)(fp[i] & 0x0Fu);
                if (d > 9u) return NULL;
                if (nd < sizeof(digits) - 1u) digits[nd++] = (char)('0' + d);
            }
        }
        digits[nd] = '\0';
        res = (char *)malloc(nd + fld->decimals + 8u);
        if (res == NULL) return NULL;
        {
            int all_zero = 1;
            for (i = 0u; i < nd; i++) {
                if (digits[i] != '0') { all_zero = 0; break; }
            }
            if (all_zero) neg = 0;
        }
        if (neg) res[rpos++] = '-';
        if (fld->decimals == 0u) {
            while (first_nz + 1u < nd && digits[first_nz] == '0') first_nz++;
            memcpy(res + rpos, digits + first_nz, nd - first_nz);
            rpos += nd - first_nz;
        } else if (fld->decimals >= nd) {
            size_t pad = (size_t)fld->decimals - nd;
            res[rpos++] = '0';
            res[rpos++] = '.';
            memset(res + rpos, '0', pad);
            rpos += pad;
            memcpy(res + rpos, digits, nd);
            rpos += nd;
        } else {
            size_t int_end = nd - (size_t)fld->decimals;
            while (first_nz + 1u < int_end && digits[first_nz] == '0') first_nz++;
            memcpy(res + rpos, digits + first_nz, int_end - first_nz);
            rpos += int_end - first_nz;
            res[rpos++] = '.';
            memcpy(res + rpos, digits + int_end, (size_t)fld->decimals);
            rpos += (size_t)fld->decimals;
        }
        res[rpos] = '\0';
        return res;
    }
    if (fld->type == IBMI_FIELD_BIN) {
        int64_t val = 0;
        char *res;
        if (ibmi_sql_decode_store_field_num(rec, layout->record_length, fld, &val) != 0) {
            return NULL;
        }
        res = (char *)malloc(32u);
        if (res == NULL) return NULL;
        snprintf(res, 32u, "%lld", (long long)val);
        return res;
    }
    {
        size_t raw_cap = (size_t)fld->length + 32u;
        char *raw = (char *)malloc(raw_cap);
        char *out;
        size_t rlen, ocap, i, o = 0u;
        if (raw == NULL) return NULL;
        if (ibmi_sql_decode_store_field_str(rec, layout->record_length, fld,
                                            raw, raw_cap) != 0) {
            free(raw);
            return NULL;
        }
        rlen = strlen(raw);
        ocap = rlen * 2u + 4u;
        out = (char *)malloc(ocap);
        if (out == NULL) {
            free(raw);
            return NULL;
        }
        out[o++] = '\'';
        for (i = 0u; i < rlen; i++) {
            if (raw[i] == '\'') out[o++] = '\'';
            out[o++] = raw[i];
        }
        out[o++] = '\'';
        out[o] = '\0';
        free(raw);
        return out;
    }
}

typedef struct {
    char col_name[IBMI_STORE_MAX_NAME];
    char alias[IBMI_STORE_MAX_NAME];
    int field_idx;
} SqlForCol;

static char *sql_subst_for_row(const char *body, size_t body_len,
                               const char *row_var,
                               const IbmiStoreLayout *layout,
                               const uint8_t *rec,
                               const SqlForCol *cols, size_t ncol,
                               char *err, size_t err_size)
{
    char *out = NULL;
    size_t olen = 0u, ocap = 0u;
    size_t i = 0u;
    size_t rv_len = strlen(row_var);

    if (sql_sb_append_n(&out, &olen, &ocap, "", 0u) != 0) {
        sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
        return NULL;
    }
    while (i < body_len) {
        /* Copy -- line comments verbatim */
        if (body[i] == '-' && i + 1u < body_len && body[i + 1u] == '-') {
            size_t start = i;
            i += 2u;
            while (i < body_len && body[i] != '\n') i++;
            if (i < body_len && body[i] == '\n') i++;
            if (sql_sb_append_n(&out, &olen, &ocap, body + start, i - start) != 0) {
                free(out);
                sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
                return NULL;
            }
            continue;
        }
        /* Copy block comments verbatim */
        if (body[i] == '/' && i + 1u < body_len && body[i + 1u] == '*') {
            size_t start = i;
            i += 2u;
            while (i + 1u < body_len && !(body[i] == '*' && body[i + 1u] == '/')) i++;
            if (i + 1u < body_len) i += 2u;
            else i = body_len;
            if (sql_sb_append_n(&out, &olen, &ocap, body + start, i - start) != 0) {
                free(out);
                sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
                return NULL;
            }
            continue;
        }
        /* Copy single-quoted strings and double-quoted identifiers verbatim */
        if (body[i] == '\'' || body[i] == '"') {
            char q = body[i];
            size_t start = i++;
            while (i < body_len) {
                if (body[i] == q) {
                    i++;
                    if (i < body_len && body[i] == q) { i++; continue; }
                    break;
                }
                i++;
            }
            if (sql_sb_append_n(&out, &olen, &ocap, body + start, i - start) != 0) {
                free(out);
                sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
                return NULL;
            }
            continue;
        }
        /* Match <row_var>.<col> outside identifiers */
        if (i + rv_len + 1u < body_len
                && (i == 0u || !ibmi_sql_is_ident_char(body[i - 1u]))
                && body[i + rv_len] == '.') {
            size_t k;
            int eq = 1;
            for (k = 0u; k < rv_len; k++) {
                if (toupper((unsigned char)body[i + k]) != (unsigned char)row_var[k]) {
                    eq = 0; break;
                }
            }
            if (eq) {
                size_t cstart = i + rv_len + 1u;
                size_t cend = cstart;
                char cname[IBMI_STORE_MAX_NAME];
                size_t clen;
                int fidx = -1;
                while (cend < body_len && ibmi_sql_is_ident_char(body[cend])) cend++;
                clen = cend - cstart;
                if (clen > 0u && clen < sizeof(cname)) {
                    for (k = 0u; k < clen; k++) {
                        cname[k] = (char)toupper((unsigned char)body[cstart + k]);
                    }
                    cname[clen] = '\0';
                    for (k = 0u; k < ncol; k++) {
                        if (strcmp(cols[k].alias, cname) == 0) {
                            fidx = cols[k].field_idx;
                            break;
                        }
                    }
                    if (fidx < 0) {
                        fidx = sql_find_store_field_idx(layout, cname);
                    }
                    if (fidx < 0) {
                        free(out);
                        sql_seterr(err, err_size, "FOR %s: unknown row field '%s.%s'",
                                   row_var, row_var, cname);
                        return NULL;
                    }
                    {
                        char *lit = sql_format_field_literal_alloc(layout, rec, fidx);
                        if (lit == NULL
                                || sql_sb_append_n(&out, &olen, &ocap, lit, strlen(lit)) != 0) {
                            free(lit);
                            free(out);
                            sql_seterr(err, err_size, "FOR %s: failed formatting field '%s'",
                                       row_var, cname);
                            return NULL;
                        }
                        free(lit);
                        i = cend;
                        continue;
                    }
                }
            }
        }
        if (sql_sb_append_n(&out, &olen, &ocap, body + i, 1u) != 0) {
            free(out);
            sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
            return NULL;
        }
        i++;
    }
    return out;
}

static int sql_exec_for_loop(const SqlExecTarget *target, const char **p,
                             unsigned depth, char *err, size_t err_size)
{
    IbmiSqlTok t;
    char row_var[IBMI_STORE_MAX_NAME];
    char table[IBMI_STORE_MAX_NAME];
    char qual[IBMI_PG_MAX_IDENT];
    IbmiStoreHandle *store = NULL;
    IbmiStoreLayout *layout_copy = NULL;
    SqlForCol *cols = NULL;
    size_t ncol = 0u;
    int select_all = 0;
    SqlWherePred preds[SQL_SCRIPT_MAX_PREDS];
    size_t pred_count = 0u;
    const char *body_start = NULL, *body_end = NULL;
    uint8_t *rows_buf = NULL;
    size_t n_rows = 0u, rows_cap = 0u;
    uint8_t *rec = NULL;
    IbmiStoreStatus st;
    int rc = -1;
    size_t ri;

    if (depth > 16u) {
        sql_seterr(err, err_size, "FOR loop nesting too deep");
        return -1;
    }
    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT || strlen(t.text) >= sizeof(row_var)) {
        sql_seterr(err, err_size, "FOR: expected valid loop variable name");
        return -1;
    }
    memcpy(row_var, t.text, strlen(t.text) + 1u);
    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT || strcmp(t.text, "AS") != 0) {
        sql_seterr(err, err_size, "FOR %s: expected AS", row_var);
        return -1;
    }
    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT) {
        sql_seterr(err, err_size, "FOR %s: expected cursor name or SELECT", row_var);
        return -1;
    }
    if (strcmp(t.text, "SELECT") != 0) {
        /* <cursor_name> CURSOR FOR SELECT */
        if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT || strcmp(t.text, "CURSOR") != 0
                || ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT || strcmp(t.text, "FOR") != 0
                || ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT || strcmp(t.text, "SELECT") != 0) {
            sql_seterr(err, err_size, "FOR %s: expected CURSOR FOR SELECT", row_var);
            return -1;
        }
    }

    /* Parse select list */
    cols = (SqlForCol *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*cols));
    if (cols == NULL) {
        sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
        return -1;
    }
    if (sql_peek_tok(*p, &t) == IBMI_SQL_TOK_STAR) {
        (void)ibmi_sql_lex_next(p, &t);
        select_all = 1;
    } else {
        for (;;) {
            IbmiSqlTok cname, next;
            if (ncol >= IBMI_STORE_MAX_FIELDS) {
                sql_seterr(err, err_size, "FOR %s: too many SELECT columns", row_var);
                goto done;
            }
            if (ibmi_sql_lex_next(p, &cname) != IBMI_SQL_TOK_IDENT) {
                sql_seterr(err, err_size, "FOR %s: expected column name in SELECT", row_var);
                goto done;
            }
            /* Skip optional qualifier prefix tbl.col */
            if (sql_peek_tok(*p, &next) == IBMI_SQL_TOK_DOT) {
                (void)ibmi_sql_lex_next(p, &next);
                if (ibmi_sql_lex_next(p, &cname) != IBMI_SQL_TOK_IDENT) {
                    sql_seterr(err, err_size, "FOR %s: expected column name after '.'", row_var);
                    goto done;
                }
            }
            if (strlen(cname.text) >= sizeof(cols[ncol].col_name)) {
                sql_seterr(err, err_size, "FOR %s: column name too long", row_var);
                goto done;
            }
            memcpy(cols[ncol].col_name, cname.text, strlen(cname.text) + 1u);
            memcpy(cols[ncol].alias, cname.text, strlen(cname.text) + 1u);
            cols[ncol].field_idx = -1;
            if (sql_peek_tok(*p, &next) == IBMI_SQL_TOK_IDENT && strcmp(next.text, "AS") == 0) {
                (void)ibmi_sql_lex_next(p, &next);
                if (ibmi_sql_lex_next(p, &next) != IBMI_SQL_TOK_IDENT
                        || strlen(next.text) >= sizeof(cols[ncol].alias)) {
                    sql_seterr(err, err_size, "FOR %s: expected valid alias after AS", row_var);
                    goto done;
                }
                memcpy(cols[ncol].alias, next.text, strlen(next.text) + 1u);
            }
            ncol++;
            if (sql_peek_tok(*p, &next) == IBMI_SQL_TOK_COMMA) {
                (void)ibmi_sql_lex_next(p, &next);
                continue;
            }
            break;
        }
    }

    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT || strcmp(t.text, "FROM") != 0) {
        sql_seterr(err, err_size, "FOR %s: expected FROM", row_var);
        goto done;
    }
    if (sql_parse_table_name_qual(p, qual, sizeof(qual), table, err, err_size) != 0) {
        goto done;
    }
    if (sql_target_open_mode(target, qual, table, "FOR SELECT", IBMI_STORE_INPUT,
                             &store, err, err_size) != 0) {
        goto done;
    }
    layout_copy = (IbmiStoreLayout *)malloc(sizeof(*layout_copy));
    if (layout_copy == NULL) {
        sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
        goto done;
    }
    *layout_copy = *ibmi_store_h_layout(store);

    if (select_all) {
        size_t fi;
        ncol = layout_copy->field_count;
        for (fi = 0u; fi < ncol; fi++) {
            snprintf(cols[fi].col_name, sizeof(cols[fi].col_name), "%s", layout_copy->fields[fi].name);
            snprintf(cols[fi].alias, sizeof(cols[fi].alias), "%s", layout_copy->fields[fi].name);
            cols[fi].field_idx = (int)fi;
        }
    } else {
        size_t ci;
        for (ci = 0u; ci < ncol; ci++) {
            int fidx = sql_find_store_field_idx(layout_copy, cols[ci].col_name);
            if (fidx < 0) {
                sql_seterr(err, err_size, "FOR %s: unknown column '%s' in %s",
                           row_var, cols[ci].col_name, table);
                goto done;
            }
            cols[ci].field_idx = fidx;
        }
    }

    if (sql_parse_where_clause(p, layout_copy, preds, &pred_count, err, err_size) != 0) {
        goto done;
    }
    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT || strcmp(t.text, "DO") != 0) {
        sql_seterr(err, err_size, "FOR %s: expected DO", row_var);
        goto done;
    }

    /* Scan body tokens up to matching END FOR */
    body_start = *p;
    {
        unsigned for_depth = 1u;
        unsigned beg_depth = 0u;
        unsigned case_depth = 0u;
        for (;;) {
            IbmiSqlTok bt;
            const char *tok_pos = *p;
            if (ibmi_sql_lex_next(p, &bt) == IBMI_SQL_TOK_EOF) {
                sql_seterr(err, err_size, "FOR %s: missing END FOR", row_var);
                goto done;
            }
            if (bt.kind == IBMI_SQL_TOK_IDENT) {
                if (strcmp(bt.text, "BEGIN") == 0) {
                    beg_depth++;
                } else if (strcmp(bt.text, "FOR") == 0) {
                    /* Only count loop-starting FOR (not CURSOR FOR) */
                    IbmiSqlTok nxt;
                    if (sql_peek_tok(*p, &nxt) == IBMI_SQL_TOK_IDENT
                            && strcmp(nxt.text, "SELECT") != 0) {
                        const char *sp2 = *p;
                        IbmiSqlTok t1, t2;
                        (void)ibmi_sql_lex_next(&sp2, &t1);
                        if (ibmi_sql_lex_next(&sp2, &t2) == IBMI_SQL_TOK_IDENT
                                && strcmp(t2.text, "AS") == 0) {
                            for_depth++;
                        }
                    }
                } else if (strcmp(bt.text, "CASE") == 0) {
                    case_depth++;
                } else if (strcmp(bt.text, "END") == 0) {
                    IbmiSqlTok nxt;
                    if (sql_peek_tok(*p, &nxt) == IBMI_SQL_TOK_IDENT
                            && strcmp(nxt.text, "FOR") == 0) {
                        if (for_depth == 1u && beg_depth == 0u && case_depth == 0u) {
                            body_end = tok_pos;
                            (void)ibmi_sql_lex_next(p, &nxt); /* consume FOR */
                            break;
                        }
                        if (for_depth > 1u) for_depth--;
                        (void)ibmi_sql_lex_next(p, &nxt);
                    } else if (case_depth > 0u) {
                        case_depth--;
                    } else if (beg_depth > 0u) {
                        beg_depth--;
                    }
                }
            }
        }
    }

    /* Materialize matching rows and close source store before executing body DML */
    rec = (uint8_t *)malloc(layout_copy->record_length);
    if (rec == NULL) {
        sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
        goto done;
    }
    if (ibmi_store_h_rewind(store) != IBMI_STORE_OK) {
        sql_seterr(err, err_size, "FOR %s: rewind failed", row_var);
        goto done;
    }
    while ((st = ibmi_store_h_read(store, rec, layout_copy->record_length, NULL)) == IBMI_STORE_OK) {
        int match = sql_eval_where(layout_copy, rec, preds, pred_count, err, err_size);
        if (match < 0) goto done;
        if (!match) continue;
        if (n_rows == rows_cap) {
            size_t ncap = (rows_cap == 0u) ? 16u : (rows_cap * 2u);
            uint8_t *nb = (uint8_t *)realloc(rows_buf, ncap * (size_t)layout_copy->record_length);
            if (nb == NULL) {
                sql_seterr(err, err_size, "FOR %s: out of memory", row_var);
                goto done;
            }
            rows_buf = nb;
            rows_cap = ncap;
        }
        memcpy(rows_buf + n_rows * (size_t)layout_copy->record_length, rec, layout_copy->record_length);
        n_rows++;
    }
    if (st != IBMI_STORE_EOF) {
        sql_seterr(err, err_size, "FOR %s: read failed (%s)", row_var, ibmi_store_status_name(st));
        goto done;
    }
    (void)ibmi_store_h_close(store);
    store = NULL;

    /* Execute loop body once per materialized row */
    for (ri = 0u; ri < n_rows; ri++) {
        const uint8_t *row_rec = rows_buf + ri * (size_t)layout_copy->record_length;
        char *subst = sql_subst_for_row(body_start, (size_t)(body_end - body_start),
                                        row_var, layout_copy, row_rec, cols, ncol,
                                        err, err_size);
        const char *bp;
        if (subst == NULL) {
            goto done;
        }
        bp = subst;
        /* Execute body statements until EOF */
        for (;;) {
            IbmiSqlTok bv, bsep;
            const char *bstmt;
            SqlStmtKind bkind;
            int brc = -1;
            if (sql_skip_ws_and_comments(&bp) != 0) {
                free(subst);
                sql_seterr(err, err_size, "FOR %s: unterminated comment", row_var);
                goto done;
            }
            bstmt = bp;
            if (ibmi_sql_lex_next(&bp, &bv) == IBMI_SQL_TOK_EOF) break;
            if (bv.kind == IBMI_SQL_TOK_SEMI) continue;
            if (bv.kind != IBMI_SQL_TOK_IDENT) {
                free(subst);
                sql_seterr(err, err_size, "FOR %s: expected SQL keyword, got '%s'", row_var, bv.text);
                goto done;
            }
            if (strcmp(bv.text, "FOR") == 0) {
                brc = sql_exec_for_loop(target, &bp, depth + 1u, err, err_size);
            } else {
                bkind = sql_lookup_stmt_kind(bv.text);
                switch (bkind) {
                case SQL_STMT_CREATE: brc = sql_exec_create_table(target, bstmt, &bp, err, err_size); break;
                case SQL_STMT_INSERT: brc = sql_exec_insert(target, &bp, err, err_size); break;
                case SQL_STMT_UPDATE: brc = sql_exec_update(target, &bp, err, err_size); break;
                case SQL_STMT_DELETE: brc = sql_exec_delete(target, &bp, err, err_size); break;
                case SQL_STMT_BEGIN:  brc = sql_exec_begin_block(target, &bp, depth + 1u, err, err_size); break;
                default:
                    sql_seterr(err, err_size, "FOR %s: unsupported SQL statement '%s'", row_var, bv.text);
                    brc = -1;
                    break;
                }
            }
            if (brc != 0) {
                free(subst);
                goto done;
            }
            if (sql_peek_tok(bp, &bsep) == IBMI_SQL_TOK_SEMI) {
                (void)ibmi_sql_lex_next(&bp, &bsep);
            }
        }
        free(subst);
    }
    rc = 0;

done:
    free(layout_copy);
    free(rec);
    free(rows_buf);
    free(cols);
    if (store != NULL) {
        (void)ibmi_store_h_close(store);
    }
    return rc;
}

static int sql_exec_begin_block(const SqlExecTarget *target, const char **p,
                                unsigned depth, char *err, size_t err_size)
{
    IbmiSqlTok peek;
    int is_atomic = 0;
    int started_pg_tx = 0;
    int used_pg_sp = 0;
    if (depth > 16u) {
        sql_seterr(err, err_size, "BEGIN block nesting too deep");
        return -1;
    }
    char sp_name[48];
    snprintf(sp_name, sizeof(sp_name), "ibmi_atomic_sp_%u", depth);
    if (sql_peek_tok(*p, &peek) == IBMI_SQL_TOK_IDENT && strcmp(peek.text, "ATOMIC") == 0) {
        (void)ibmi_sql_lex_next(p, &peek);
        is_atomic = 1;
        if (target == NULL || target->pg == NULL) {
            sql_seterr(err, err_size,
                       "BEGIN ATOMIC requires transactional PostgreSQL backend");
            return -1;
        }
        if (ibmi_pg_in_transaction(target->pg)) {
            char sp_sql[96];
            snprintf(sp_sql, sizeof(sp_sql), "SAVEPOINT %s", sp_name);
            if (ibmi_pg_exec_simple(target->pg, sp_sql, err, err_size) != 0) {
                return -1;
            }
            used_pg_sp = 1;
        } else {
            if (ibmi_pg_exec_simple(target->pg, "BEGIN", err, err_size) != 0) {
                return -1;
            }
            started_pg_tx = 1;
        }
    }
    for (;;) {
        IbmiSqlTok verb, sep;
        const char *stmt_start;
        SqlStmtKind kind;
        int rc = -1;
        if (sql_skip_ws_and_comments(p) != 0) {
            sql_seterr(err, err_size, "BEGIN: unterminated block comment");
            goto atomic_fail;
        }
        stmt_start = *p;
        if (ibmi_sql_lex_next(p, &verb) == IBMI_SQL_TOK_EOF) {
            sql_seterr(err, err_size, "BEGIN: missing END");
            goto atomic_fail;
        }
        if (verb.kind == IBMI_SQL_TOK_SEMI) continue;
        if (verb.kind != IBMI_SQL_TOK_IDENT) {
            sql_seterr(err, err_size, "BEGIN: expected SQL keyword, got '%s'", verb.text);
            goto atomic_fail;
        }
        if (strcmp(verb.text, "END") == 0) {
            if (is_atomic) {
                if (used_pg_sp) {
                    char sp_sql[96];
                    snprintf(sp_sql, sizeof(sp_sql), "RELEASE SAVEPOINT %s", sp_name);
                    (void)ibmi_pg_exec_simple(target->pg, sp_sql, NULL, 0u);
                } else if (started_pg_tx) {
                    if (ibmi_pg_exec_simple(target->pg, "COMMIT",
                                            err, err_size) != 0) {
                        return -1;
                    }
                }
            }
            return 0;
        }
        if (strcmp(verb.text, "FOR") == 0) {
            rc = sql_exec_for_loop(target, p, depth + 1u, err, err_size);
        } else {
            kind = sql_lookup_stmt_kind(verb.text);
            switch (kind) {
            case SQL_STMT_CREATE: rc = sql_exec_create_table(target, stmt_start, p, err, err_size); break;
            case SQL_STMT_INSERT: rc = sql_exec_insert(target, p, err, err_size); break;
            case SQL_STMT_UPDATE: rc = sql_exec_update(target, p, err, err_size); break;
            case SQL_STMT_DELETE: rc = sql_exec_delete(target, p, err, err_size); break;
            case SQL_STMT_BEGIN:  rc = sql_exec_begin_block(target, p, depth + 1u, err, err_size); break;
            default:
                sql_seterr(err, err_size, "BEGIN: unsupported SQL statement '%s'", verb.text);
                goto atomic_fail;
            }
        }
        if (rc != 0) goto atomic_fail;
        if (sql_peek_tok(*p, &sep) == IBMI_SQL_TOK_SEMI) {
            (void)ibmi_sql_lex_next(p, &sep);
        }
    }
atomic_fail:
    if (is_atomic && target != NULL && target->pg != NULL) {
        if (used_pg_sp) {
            char sp_sql[96];
            snprintf(sp_sql, sizeof(sp_sql), "ROLLBACK TO SAVEPOINT %s", sp_name);
            (void)ibmi_pg_exec_simple(target->pg, sp_sql, NULL, 0u);
            snprintf(sp_sql, sizeof(sp_sql), "RELEASE SAVEPOINT %s", sp_name);
            (void)ibmi_pg_exec_simple(target->pg, sp_sql, NULL, 0u);
        } else if (started_pg_tx) {
            (void)ibmi_pg_exec_simple(target->pg, "ROLLBACK", NULL, 0u);
        }
    }
    return -1;
}

static int sql_exec_script_target(const SqlExecTarget *target,
                                  const char *sql_text,
                                  size_t *stmts_run_out,
                                  char *err, size_t err_size)
{
    const char *p = sql_text;
    size_t executed = 0u;

    if (stmts_run_out != NULL) {
        *stmts_run_out = 0u;
    }
    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (target == NULL || sql_text == NULL) {
        sql_seterr(err, err_size, "invalid NULL or empty argument");
        return -1;
    }

    for (;;) {
        IbmiSqlTok verb, sep;
        const char *stmt_start;
        SqlStmtKind kind;
        int rc = -1;
        char local_err[384];

        if (sql_skip_ws_and_comments(&p) != 0) {
            sql_seterr(err, err_size, "unterminated block comment in SQL");
            return -1;
        }
        stmt_start = p;
        if (ibmi_sql_lex_next(&p, &verb) == IBMI_SQL_TOK_EOF) {
            break;
        }
        if (verb.kind == IBMI_SQL_TOK_SEMI) {
            continue;
        }
        if (verb.kind != IBMI_SQL_TOK_IDENT) {
            sql_seterr(err, err_size,
                       "statement %zu: expected SQL keyword, got '%s'",
                       executed + 1u, verb.text);
            return -1;
        }
        kind = sql_lookup_stmt_kind(verb.text);
        local_err[0] = '\0';
        switch (kind) {
        case SQL_STMT_CREATE:
            rc = sql_exec_create_table(target, stmt_start, &p,
                                       local_err, sizeof(local_err));
            break;
        case SQL_STMT_INSERT:
            rc = sql_exec_insert(target, &p, local_err, sizeof(local_err));
            break;
        case SQL_STMT_UPDATE:
            rc = sql_exec_update(target, &p, local_err, sizeof(local_err));
            break;
        case SQL_STMT_DELETE:
            rc = sql_exec_delete(target, &p, local_err, sizeof(local_err));
            break;
        case SQL_STMT_BEGIN:
            rc = sql_exec_begin_block(target, &p, 0u, local_err, sizeof(local_err));
            break;
        default:
            sql_seterr(err, err_size,
                       "statement %zu: unsupported SQL statement '%s'",
                       executed + 1u, verb.text);
            return -1;
        }
        if (rc != 0) {
            sql_seterr(err, err_size, "statement %zu: %s",
                       executed + 1u,
                       local_err[0] ? local_err : "execution failed");
            return -1;
        }
        executed++;
        if (sql_peek_tok(p, &sep) == IBMI_SQL_TOK_SEMI) {
            (void)ibmi_sql_lex_next(&p, &sep);
        } else if (sep.kind != IBMI_SQL_TOK_EOF) {
            sql_seterr(err, err_size,
                       "statement %zu: unexpected trailing token '%s'",
                       executed, sep.text);
            return -1;
        }
    }

    if (stmts_run_out != NULL) {
        *stmts_run_out = executed;
    }
    return 0;
}

int ibmi_sql_exec_script_ex(const char *lib_dir, const char *qtemp_dir,
                            const char *sql_text, size_t *stmts_run_out,
                            char *err, size_t err_size)
{
    SqlExecTarget target;
    if (lib_dir == NULL || lib_dir[0] == '\0' || sql_text == NULL) {
        if (stmts_run_out != NULL) {
            *stmts_run_out = 0u;
        }
        sql_seterr(err, err_size, "invalid NULL or empty argument");
        return -1;
    }
    memset(&target, 0, sizeof(target));
    target.lib_dir = lib_dir;
    target.qtemp_dir = (qtemp_dir != NULL && qtemp_dir[0] != '\0') ? qtemp_dir : NULL;
    return sql_exec_script_target(&target, sql_text, stmts_run_out,
                                  err, err_size);
}

int ibmi_sql_exec_script(const char *lib_dir, const char *sql_text,
                         size_t *stmts_run_out, char *err, size_t err_size)
{
    return ibmi_sql_exec_script_ex(lib_dir, NULL, sql_text, stmts_run_out,
                                   err, err_size);
}

int ibmi_sql_exec_script_pg_ex(IbmiPgClient *pg, const char *schema,
                               const char *qtemp_schema,
                               const char *sql_text, size_t *stmts_run_out,
                               char *err, size_t err_size)
{
    SqlExecTarget target;
    if (pg == NULL || sql_text == NULL) {
        if (stmts_run_out != NULL) {
            *stmts_run_out = 0u;
        }
        sql_seterr(err, err_size, "invalid NULL PostgreSQL client or SQL text");
        return -1;
    }
    memset(&target, 0, sizeof(target));
    target.pg = pg;
    target.pg_schema = (schema != NULL && schema[0] != '\0') ? schema : "public";
    target.qtemp_pg_schema = (qtemp_schema != NULL && qtemp_schema[0] != '\0')
        ? qtemp_schema : NULL;
    return sql_exec_script_target(&target, sql_text, stmts_run_out,
                                  err, err_size);
}

int ibmi_sql_exec_script_pg(IbmiPgClient *pg, const char *schema,
                            const char *sql_text, size_t *stmts_run_out,
                            char *err, size_t err_size)
{
    return ibmi_sql_exec_script_pg_ex(pg, schema, NULL, sql_text, stmts_run_out,
                                      err, err_size);
}
