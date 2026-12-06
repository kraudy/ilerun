/* CPU-agnostic IBM i fixed-point decimal runtime (packed & zoned, 1..31 digits). */
#include "ibmi_dec.h"

#include <limits.h>
#include <string.h>

static int sign_is_valid(uint8_t sign)
{
    return sign >= 0xAu && sign <= 0xFu;
}

static int sign_is_negative(uint8_t sign)
{
    return sign == 0xBu || sign == 0xDu;
}

const char *ibmi_dec_status_name(IbmiDecStatus status)
{
    switch (status) {
    case IBMI_DEC_OK:           return "ok";
    case IBMI_DEC_ERR_INVALID:  return "invalid packed decimal";
    case IBMI_DEC_ERR_OVERFLOW: return "decimal overflow";
    case IBMI_DEC_ERR_DIVZERO:  return "division by zero";
    case IBMI_DEC_ERR_RANGE:    return "decimal range error";
    default:                    return "unknown decimal error";
    }
}

int ibmi_dec_packed_length(unsigned digits)
{
    if (digits == 0u || digits > 31u) {
        return -1;
    }
    return (int)((digits + 2u) / 2u);
}

int ibmi_dec_packed_encode_i64(int64_t value, unsigned digits,
                               uint8_t *out, size_t out_size)
{
    int length;
    uint64_t magnitude;
    int position;
    uint8_t sign;

    if (digits == 0u || digits > 15u || out == NULL) {
        return -1;
    }
    length = ibmi_dec_packed_length(digits);
    if (length < 0 || out_size != (size_t)length) {
        return -1;
    }
    magnitude = value < 0
        ? (uint64_t)(-(value + 1)) + 1u : (uint64_t)value;
    {
        uint64_t limit = 1u;
        unsigned di;
        for (di = 0u; di < digits; di++) {
            limit *= 10u;
        }
        if (magnitude >= limit) {
            return -1;
        }
    }
    position = length * 2 - 2;
    sign = value < 0 ? 0xDu : 0xFu;
    memset(out, 0, out_size);
    while (magnitude != 0u) {
        uint8_t digit = (uint8_t)(magnitude % 10u);
        if (position < 0) {
            return -1;
        }
        magnitude /= 10u;
        if ((position & 1) == 0) {
            out[position / 2] |= (uint8_t)(digit << 4);
        } else {
            out[position / 2] |= digit;
        }
        position--;
    }
    out[length - 1] |= sign;
    return 0;
}

int ibmi_dec_packed_decode_i64(const uint8_t *in, size_t in_size,
                               unsigned digits, int64_t *value_out)
{
    int length;
    uint64_t magnitude = 0;
    uint64_t limit = 1;
    uint8_t sign;
    unsigned i;
    int negative;

    if (digits == 0u || digits > 15u || in == NULL || value_out == NULL) {
        return -1;
    }
    length = ibmi_dec_packed_length(digits);
    if (length < 0 || in_size != (size_t)length) {
        return -1;
    }
    for (i = 0; i < (unsigned)length; i++) {
        uint8_t high = (uint8_t)(in[i] >> 4);
        if (high > 9u) {
            return -1;
        }
        magnitude = magnitude * 10u + high;
        if (i + 1u < (unsigned)length) {
            uint8_t low = (uint8_t)(in[i] & 0xFu);
            if (low > 9u) {
                return -1;
            }
            magnitude = magnitude * 10u + low;
        }
    }
    sign = (uint8_t)(in[length - 1] & 0xFu);
    if (!sign_is_valid(sign)) {
        return -1;
    }
    negative = sign_is_negative(sign);
    for (i = 0; i < digits; i++) {
        limit *= 10u;
    }
    if (magnitude >= limit) {
        return -1;
    }
    *value_out = negative ? -(int64_t)magnitude : (int64_t)magnitude;
    return 0;
}

IbmiDecStatus ibmi_dec64_unpack_digits(uint64_t packed, uint8_t digits[15],
                                       int *negative_out)
{
    uint8_t sign = (uint8_t)(packed & 0xFu);
    int i;
    if (!sign_is_valid(sign)) {
        return IBMI_DEC_ERR_INVALID;
    }
    for (i = 0; i < 15; i++) {
        uint8_t d = (uint8_t)((packed >> (4 * (15 - i))) & 0xFu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        digits[i] = d;
    }
    if (negative_out != NULL) {
        *negative_out = sign_is_negative(sign);
    }
    return IBMI_DEC_OK;
}

static IbmiDecStatus pack_u64_15(uint64_t mag, int negative,
                                 uint64_t *packed_out)
{
    uint8_t digits[32];
    int count = 0;
    uint64_t packed = 0;
    int i;

    do {
        digits[count++] = (uint8_t)(mag % 10u);
        mag /= 10u;
    } while (mag != 0u);
    if (count > 15) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    for (i = count - 1; i >= 0; i--) {
        packed = (packed << 4) | (uint64_t)digits[i];
    }
    packed = (packed << 4) | (negative ? 0xDu : 0xFu);
    *packed_out = packed;
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec64_from_i64(int64_t value, uint64_t *packed_out)
{
    uint64_t mag = value < 0
        ? (uint64_t)(-(value + 1)) + 1u : (uint64_t)value;
    if (packed_out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    return pack_u64_15(mag, value < 0, packed_out);
}

IbmiDecStatus ibmi_dec64_from_u64(uint64_t value, uint64_t *packed_out)
{
    if (packed_out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    return pack_u64_15(value, 0, packed_out);
}

IbmiDecStatus ibmi_dec64_to_i64(uint64_t packed, int64_t *value_out)
{
    uint8_t digits[15];
    int negative = 0;
    int64_t value = 0;
    int i;
    IbmiDecStatus st;

    if (value_out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = ibmi_dec64_unpack_digits(packed, digits, &negative);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    for (i = 0; i < 15; i++) {
        value = value * 10 + (int64_t)digits[i];
    }
    *value_out = negative ? -value : value;
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec64_to_u64(uint64_t packed, uint64_t *value_out,
                                int *negative_out)
{
    uint8_t digits[15];
    int negative = 0;
    uint64_t value = 0;
    int i;
    IbmiDecStatus st;

    if (value_out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = ibmi_dec64_unpack_digits(packed, digits, &negative);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    for (i = 0; i < 15; i++) {
        value = value * 10u + (uint64_t)digits[i];
    }
    *value_out = value;
    if (negative_out != NULL) {
        *negative_out = negative;
    }
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec64_to_zoned15(uint64_t packed, uint8_t zoned[15])
{
    uint8_t digits[15];
    int negative = 0;
    int i;
    IbmiDecStatus st = ibmi_dec64_unpack_digits(packed, digits, &negative);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    for (i = 0; i < 15; i++) {
        zoned[i] = (uint8_t)(0xF0u | digits[i]);
    }
    if (negative) {
        zoned[14] = (uint8_t)(0xD0u | digits[14]);
    }
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec_zoned15_to_dec64(uint64_t hi, uint64_t lo,
                                        uint64_t *packed_out)
{
    uint64_t packed = 0;
    uint8_t sign_zone;
    uint8_t sign_nib;
    int i;

    if (packed_out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    for (i = 6; i >= 0; i--) {
        uint8_t b = (uint8_t)((hi >> (i * 8)) & 0xFFu);
        uint8_t d = (uint8_t)(b & 0x0Fu);
        if (b != 0u && d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        packed = (packed << 4) | (b == 0u ? 0u : (uint64_t)d);
    }
    for (i = 7; i >= 0; i--) {
        uint8_t b = (uint8_t)((lo >> (i * 8)) & 0xFFu);
        uint8_t d = (uint8_t)(b & 0x0Fu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        packed = (packed << 4) | (uint64_t)d;
    }
    sign_zone = (uint8_t)((lo >> 4) & 0x0Fu);
    sign_nib = sign_is_negative(sign_zone) ? 0xDu : 0xFu;
    *packed_out = (packed << 4) | (uint64_t)sign_nib;
    return IBMI_DEC_OK;
}

static IbmiDecStatus dec128_to_u128(IbmiDec128 in, unsigned __int128 *mag_out,
                                    int *neg_out)
{
    uint8_t sign = (uint8_t)(in.lo & 0xFu);
    unsigned __int128 mag = 0;
    int i;
    if (!sign_is_valid(sign)) {
        return IBMI_DEC_ERR_INVALID;
    }
    for (i = 15; i >= 0; i--) {
        uint8_t d = (uint8_t)((in.hi >> (i * 4)) & 0xFu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        mag = mag * 10u + d;
    }
    for (i = 15; i >= 1; i--) {
        uint8_t d = (uint8_t)((in.lo >> (i * 4)) & 0xFu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        mag = mag * 10u + d;
    }
    *mag_out = mag;
    *neg_out = sign_is_negative(sign);
    return IBMI_DEC_OK;
}

static IbmiDecStatus u128_to_dec128(unsigned __int128 mag, int neg,
                                    IbmiDec128 *out)
{
    uint64_t hi = 0;
    uint64_t lo = (neg && mag != 0u) ? 0xDu : 0xFu;
    unsigned pos = 1;
    while (mag != 0u) {
        uint64_t d = (uint64_t)(mag % 10u);
        mag /= 10u;
        if (pos >= 32u) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        if (pos < 16u) {
            lo |= (d << (pos * 4u));
        } else {
            hi |= (d << ((pos - 16u) * 4u));
        }
        pos++;
    }
    out->hi = hi;
    out->lo = lo;
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec128_to_i64(IbmiDec128 in, int64_t *value_out)
{
    uint8_t sign = (uint8_t)(in.lo & 0xFu);
    int negative;
    uint64_t mag = 0;
    uint64_t limit;
    int i;

    if (value_out == NULL || !sign_is_valid(sign)) {
        return IBMI_DEC_ERR_INVALID;
    }
    negative = sign_is_negative(sign);
    limit = negative ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    for (i = 15; i >= 0; i--) {
        uint8_t d = (uint8_t)((in.hi >> (i * 4)) & 0xFu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        if (mag > (limit - d) / 10u) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        mag = mag * 10u + d;
    }
    for (i = 15; i >= 1; i--) {
        uint8_t d = (uint8_t)((in.lo >> (i * 4)) & 0xFu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        if (mag > (limit - d) / 10u) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        mag = mag * 10u + d;
    }
    if (negative) {
        *value_out = (mag == (uint64_t)INT64_MAX + 1u)
            ? INT64_MIN : -(int64_t)mag;
    } else {
        *value_out = (int64_t)mag;
    }
    return IBMI_DEC_OK;
}

void ibmi_dec128_from_i64(int64_t value, IbmiDec128 *out)
{
    uint64_t mag = value < 0
        ? (uint64_t)(-(value + 1)) + 1u : (uint64_t)value;
    uint64_t hi = 0;
    uint64_t lo = (value < 0) ? 0xDu : 0xFu;
    unsigned pos = 1;
    while (mag != 0u) {
        uint64_t d = mag % 10u;
        mag /= 10u;
        if (pos < 16u) {
            lo |= (d << (pos * 4u));
        } else {
            hi |= (d << ((pos - 16u) * 4u));
        }
        pos++;
    }
    out->hi = hi;
    out->lo = lo;
}

IbmiDecStatus ibmi_dec128_arith(IbmiDecArithOp op, IbmiDec128 a, IbmiDec128 b,
                                IbmiDec128 *out)
{
    unsigned __int128 ma = 0, mb = 0, res = 0;
    int neg_a = 0, neg_b = 0, neg_res = 0;
    IbmiDecStatus st;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = dec128_to_u128(a, &ma, &neg_a);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    st = dec128_to_u128(b, &mb, &neg_b);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    switch (op) {
    case IBMI_DEC_OP_SUB:
        neg_b = !neg_b;
        /* fall through */
    case IBMI_DEC_OP_ADD:
        if (neg_a == neg_b) {
            res = ma + mb;
            neg_res = neg_a;
        } else if (ma >= mb) {
            res = ma - mb;
            neg_res = neg_a;
        } else {
            res = mb - ma;
            neg_res = neg_b;
        }
        break;
    case IBMI_DEC_OP_MUL:
        if (ma != 0u && mb != 0u && ma > ((~(unsigned __int128)0u) / mb)) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        res = ma * mb;
        neg_res = neg_a ^ neg_b;
        break;
    case IBMI_DEC_OP_DIV:
        if (mb == 0u) {
            return IBMI_DEC_ERR_DIVZERO;
        }
        res = ma / mb;
        neg_res = neg_a ^ neg_b;
        break;
    default:
        return IBMI_DEC_ERR_INVALID;
    }
    return u128_to_dec128(res, neg_res, out);
}

IbmiDecStatus ibmi_dec128_shift_digits(IbmiDec128 in, int64_t right_digits,
                                       IbmiDec128 *out)
{
    unsigned __int128 mag = 0;
    int neg = 0;
    int64_t i;
    IbmiDecStatus st;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = dec128_to_u128(in, &mag, &neg);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    if (right_digits > 31) {
        mag = 0;
    } else if (right_digits > 0) {
        for (i = 0; i < right_digits; i++) {
            mag /= 10u;
        }
    } else if (right_digits < 0) {
        if (right_digits < -31) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        for (i = 0; i < -right_digits; i++) {
            if (mag > ((~(unsigned __int128)0u) / 10u)) {
                return IBMI_DEC_ERR_OVERFLOW;
            }
            mag *= 10u;
        }
    }
    return u128_to_dec128(mag, neg, out);
}

IbmiDecStatus ibmi_dec128_to_zoned31(IbmiDec128 in, uint8_t zoned[31])
{
    uint8_t sign = (uint8_t)(in.lo & 0xFu);
    int negative;
    int i;
    if (!sign_is_valid(sign)) {
        return IBMI_DEC_ERR_INVALID;
    }
    negative = sign_is_negative(sign);
    for (i = 0; i < 16; i++) {
        uint8_t d = (uint8_t)((in.hi >> ((15 - i) * 4)) & 0xFu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        zoned[i] = (uint8_t)(0xF0u | d);
    }
    for (i = 0; i < 15; i++) {
        uint8_t d = (uint8_t)((in.lo >> ((15 - i) * 4)) & 0xFu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        zoned[16 + i] = (uint8_t)(0xF0u | d);
    }
    if (negative) {
        zoned[30] = (uint8_t)(0xD0u | (zoned[30] & 0x0Fu));
    }
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec_zoned31_to_dec128(const uint8_t zoned32[32],
                                         IbmiDec128 *out)
{
    uint64_t hi = 0;
    uint64_t lo = 0;
    uint8_t sign_zone;
    uint8_t sign_nib;
    int idx;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    for (idx = 1; idx <= 31; idx++) {
        uint8_t zb = zoned32[idx];
        uint8_t d = (uint8_t)(zb & 0x0Fu);
        if (zb != 0u && d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        if (idx <= 16) {
            hi = (hi << 4) | (zb == 0u ? 0u : (uint64_t)d);
        } else {
            lo = (lo << 4) | (zb == 0u ? 0u : (uint64_t)d);
        }
    }
    sign_zone = (uint8_t)((zoned32[31] >> 4) & 0x0Fu);
    sign_nib = sign_is_negative(sign_zone) ? 0xDu : 0xFu;
    out->hi = hi;
    out->lo = (lo << 4) | (uint64_t)sign_nib;
    return IBMI_DEC_OK;
}

#define IBMI_DEC_MAX_BUF_DIGITS 127u

static IbmiDecStatus unpack_buf_lsd(const uint8_t *buf, unsigned digits,
                                    uint8_t *lsd_out, int *neg_out)
{
    unsigned nbytes;
    uint8_t sign;
    unsigned k;

    if (buf == NULL || lsd_out == NULL || neg_out == NULL
            || digits == 0u || digits > IBMI_DEC_MAX_BUF_DIGITS) {
        return IBMI_DEC_ERR_INVALID;
    }
    nbytes = (digits / 2u) + 1u;
    sign = (uint8_t)(buf[nbytes - 1u] & 0x0Fu);
    if (!sign_is_valid(sign)) {
        return IBMI_DEC_ERR_INVALID;
    }
    *neg_out = sign_is_negative(sign);
    for (k = 0u; k < digits; k++) {
        unsigned nib_from_right = k + 1u;
        unsigned byte_idx = nbytes - 1u - (nib_from_right / 2u);
        uint8_t d = (nib_from_right & 1u)
            ? (uint8_t)((buf[byte_idx] >> 4) & 0x0Fu)
            : (uint8_t)(buf[byte_idx] & 0x0Fu);
        if (d > 9u) {
            return IBMI_DEC_ERR_INVALID;
        }
        lsd_out[k] = d;
    }
    return IBMI_DEC_OK;
}

static void pack_buf_lsd(const uint8_t *lsd_in, unsigned n_in, int neg,
                         uint8_t *buf, unsigned out_digits, int *overflow_out)
{
    unsigned nbytes = (out_digits / 2u) + 1u;
    int overflow = 0;
    int all_zero = 1;
    unsigned k;
    uint8_t sign;

    memset(buf, 0, nbytes);
    for (k = out_digits; k < n_in; k++) {
        if (lsd_in[k] != 0u) {
            overflow = 1;
            break;
        }
    }
    for (k = 0u; k < out_digits; k++) {
        uint8_t d = (k < n_in) ? lsd_in[k] : 0u;
        unsigned nib_from_right = k + 1u;
        unsigned byte_idx = nbytes - 1u - (nib_from_right / 2u);
        if (d != 0u) {
            all_zero = 0;
        }
        if (nib_from_right & 1u) {
            buf[byte_idx] |= (uint8_t)(d << 4);
        } else {
            buf[byte_idx] |= d;
        }
    }
    sign = (neg && !all_zero) ? 0xDu : 0xFu;
    buf[nbytes - 1u] |= sign;
    if (overflow_out != NULL) {
        *overflow_out = overflow;
    }
}

static void dec256_to_buf32(IbmiDec256 v, uint8_t buf[32])
{
    int w, b;
    for (w = 0; w < 4; w++) {
        for (b = 0; b < 8; b++) {
            buf[w * 8 + b] = (uint8_t)((v.w[w] >> ((7 - b) * 8)) & 0xFFu);
        }
    }
}

static void buf32_to_dec256(const uint8_t buf[32], IbmiDec256 *out)
{
    int w, b;
    for (w = 0; w < 4; w++) {
        uint64_t val = 0;
        for (b = 0; b < 8; b++) {
            val = (val << 8) | (uint64_t)buf[w * 8 + b];
        }
        out->w[w] = val;
    }
}

IbmiDecStatus ibmi_dec_buf_mul(const uint8_t *a, unsigned a_digits,
                               const uint8_t *b, unsigned b_digits,
                               uint8_t *out, unsigned out_digits)
{
    uint8_t da[IBMI_DEC_MAX_BUF_DIGITS];
    uint8_t db[IBMI_DEC_MAX_BUF_DIGITS];
    uint32_t acc[IBMI_DEC_MAX_BUF_DIGITS * 2u + 2u];
    uint8_t res[IBMI_DEC_MAX_BUF_DIGITS * 2u + 2u];
    int neg_a = 0, neg_b = 0, ov = 0;
    unsigned i, j, prod_len;
    IbmiDecStatus st;

    if (out == NULL || out_digits == 0u || out_digits > IBMI_DEC_MAX_BUF_DIGITS) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = unpack_buf_lsd(a, a_digits, da, &neg_a);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    st = unpack_buf_lsd(b, b_digits, db, &neg_b);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    prod_len = a_digits + b_digits;
    memset(acc, 0, (prod_len + 1u) * sizeof(acc[0]));
    for (i = 0u; i < a_digits; i++) {
        if (da[i] == 0u) {
            continue;
        }
        for (j = 0u; j < b_digits; j++) {
            acc[i + j] += (uint32_t)da[i] * (uint32_t)db[j];
        }
    }
    for (i = 0u; i < prod_len; i++) {
        acc[i + 1u] += acc[i] / 10u;
        res[i] = (uint8_t)(acc[i] % 10u);
    }
    pack_buf_lsd(res, prod_len, neg_a ^ neg_b, out, out_digits, &ov);
    return ov ? IBMI_DEC_ERR_OVERFLOW : IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec_buf_shift(const uint8_t *src, unsigned src_digits,
                                 uint8_t *dst, unsigned dst_digits,
                                 int64_t right_digits)
{
    uint8_t ds[IBMI_DEC_MAX_BUF_DIGITS];
    uint8_t res[IBMI_DEC_MAX_BUF_DIGITS];
    int neg = 0;
    int ov = 0;
    unsigned k;
    IbmiDecStatus st;

    if (dst == NULL || dst_digits == 0u || dst_digits > IBMI_DEC_MAX_BUF_DIGITS) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = unpack_buf_lsd(src, src_digits, ds, &neg);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    memset(res, 0, sizeof(res));
    if (right_digits >= 0) {
        for (k = 0u; k < src_digits; k++) {
            if ((int64_t)k >= right_digits) {
                unsigned pos = (unsigned)((int64_t)k - right_digits);
                if (pos < dst_digits) {
                    res[pos] = ds[k];
                } else if (ds[k] != 0u) {
                    ov = 1;
                }
            }
        }
    } else {
        int64_t left = -right_digits;
        for (k = 0u; k < src_digits; k++) {
            if (ds[k] == 0u) {
                continue;
            }
            if ((int64_t)k + left >= (int64_t)dst_digits) {
                ov = 1;
            } else {
                res[(unsigned)((int64_t)k + left)] = ds[k];
            }
        }
    }
    pack_buf_lsd(res, dst_digits, neg, dst, dst_digits, NULL);
    return ov ? IBMI_DEC_ERR_OVERFLOW : IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec_buf_copy(const uint8_t *src, unsigned src_digits,
                                uint8_t *dst, unsigned dst_digits,
                                int *overflow_out)
{
    uint8_t ds[IBMI_DEC_MAX_BUF_DIGITS];
    int neg = 0;
    IbmiDecStatus st;

    if (dst == NULL || dst_digits == 0u || dst_digits > IBMI_DEC_MAX_BUF_DIGITS) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = unpack_buf_lsd(src, src_digits, ds, &neg);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    pack_buf_lsd(ds, src_digits, neg, dst, dst_digits, overflow_out);
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec256_shift_digits(IbmiDec256 in, int64_t right_digits,
                                       IbmiDec256 *out)
{
    uint8_t in_buf[32];
    uint8_t out_buf[32];
    IbmiDecStatus st;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    dec256_to_buf32(in, in_buf);
    st = ibmi_dec_buf_shift(in_buf, 63u, out_buf, 63u, right_digits);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    buf32_to_dec256(out_buf, out);
    return IBMI_DEC_OK;
}

static int dec64_ge_dec63(const uint8_t rem[64], const uint8_t div[63])
{
    int i;
    if (rem[0] != 0u) {
        return 1;
    }
    for (i = 0; i < 63; i++) {
        if (rem[i + 1] != div[i]) {
            return rem[i + 1] > div[i];
        }
    }
    return 1;
}

static void dec64_sub_dec63(uint8_t rem[64], const uint8_t div[63])
{
    int i;
    int borrow = 0;
    for (i = 62; i >= 0; i--) {
        int diff = (int)rem[i + 1] - (int)div[i] - borrow;
        if (diff < 0) {
            diff += 10;
            borrow = 1;
        } else {
            borrow = 0;
        }
        rem[i + 1] = (uint8_t)diff;
    }
    rem[0] = (uint8_t)((int)rem[0] - borrow);
}

IbmiDecStatus ibmi_dec256_div(IbmiDec256 a, IbmiDec256 b, IbmiDec256 *out)
{
    uint8_t a_buf[32], b_buf[32], out_buf[32];
    uint8_t a_lsd[63], b_lsd[63], q_lsd[63];
    uint8_t b_msd[63], rem[64];
    int neg_a = 0, neg_b = 0;
    int b_zero = 1;
    int i;
    IbmiDecStatus st;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    dec256_to_buf32(a, a_buf);
    dec256_to_buf32(b, b_buf);
    st = unpack_buf_lsd(a_buf, 63u, a_lsd, &neg_a);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    st = unpack_buf_lsd(b_buf, 63u, b_lsd, &neg_b);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    for (i = 0; i < 63; i++) {
        b_msd[i] = b_lsd[62 - i];
        if (b_msd[i] != 0u) {
            b_zero = 0;
        }
    }
    if (b_zero) {
        return IBMI_DEC_ERR_DIVZERO;
    }
    memset(rem, 0, sizeof(rem));
    memset(q_lsd, 0, sizeof(q_lsd));
    for (i = 0; i < 63; i++) {
        uint8_t qd = 0u;
        memmove(rem, rem + 1, 63);
        rem[63] = a_lsd[62 - i];
        while (dec64_ge_dec63(rem, b_msd)) {
            dec64_sub_dec63(rem, b_msd);
            qd++;
        }
        q_lsd[62 - i] = qd;
    }
    pack_buf_lsd(q_lsd, 63u, neg_a ^ neg_b, out_buf, 63u, NULL);
    buf32_to_dec256(out_buf, out);
    return IBMI_DEC_OK;
}

static int dec_n_ge(const uint8_t *rem, const uint8_t *div, unsigned n)
{
    unsigned i;
    if (rem[0] != 0u) return 1;
    for (i = 0u; i < n; i++) {
        if (rem[i + 1u] != div[i]) return rem[i + 1u] > div[i];
    }
    return 1;
}

static void dec_n_sub(uint8_t *rem, const uint8_t *div, unsigned n)
{
    int i, borrow = 0;
    for (i = (int)n - 1; i >= 0; i--) {
        int diff = (int)rem[i + 1] - (int)div[i] - borrow;
        if (diff < 0) { diff += 10; borrow = 1; }
        else { borrow = 0; }
        rem[i + 1] = (uint8_t)diff;
    }
    rem[0] = (uint8_t)((int)rem[0] - borrow);
}

IbmiDecStatus ibmi_dec_buf_div(const uint8_t *a, unsigned a_digits,
                               const uint8_t *b, unsigned b_digits,
                               uint8_t *q_out, unsigned q_digits,
                               uint8_t *r_out, unsigned r_digits)
{
    uint8_t a_lsd[IBMI_DEC_MAX_BUF_DIGITS], b_lsd[IBMI_DEC_MAX_BUF_DIGITS];
    uint8_t b_msd[IBMI_DEC_MAX_BUF_DIGITS], rem[IBMI_DEC_MAX_BUF_DIGITS + 1u];
    uint8_t q_lsd[IBMI_DEC_MAX_BUF_DIGITS], r_lsd[IBMI_DEC_MAX_BUF_DIGITS];
    int neg_a = 0, neg_b = 0, b_zero = 1, ov = 0;
    unsigned i;
    IbmiDecStatus st;

    if (q_out == NULL || q_digits == 0u || q_digits > IBMI_DEC_MAX_BUF_DIGITS) {
        return IBMI_DEC_ERR_INVALID;
    }
    st = unpack_buf_lsd(a, a_digits, a_lsd, &neg_a);
    if (st != IBMI_DEC_OK) return st;
    st = unpack_buf_lsd(b, b_digits, b_lsd, &neg_b);
    if (st != IBMI_DEC_OK) return st;

    for (i = 0u; i < b_digits; i++) {
        b_msd[i] = b_lsd[b_digits - 1u - i];
        if (b_msd[i] != 0u) b_zero = 0;
    }
    if (b_zero) return IBMI_DEC_ERR_DIVZERO;

    memset(rem, 0, b_digits + 1u);
    memset(q_lsd, 0, sizeof(q_lsd));
    for (i = 0u; i < a_digits; i++) {
        uint8_t qd = 0u;
        memmove(rem, rem + 1, b_digits);
        rem[b_digits] = a_lsd[a_digits - 1u - i];
        while (dec_n_ge(rem, b_msd, b_digits)) {
            dec_n_sub(rem, b_msd, b_digits);
            qd++;
        }
        q_lsd[a_digits - 1u - i] = qd;
    }
    pack_buf_lsd(q_lsd, a_digits, neg_a ^ neg_b, q_out, q_digits, &ov);
    if (ov) return IBMI_DEC_ERR_OVERFLOW;
    if (r_out != NULL && r_digits > 0u) {
        if (r_digits > IBMI_DEC_MAX_BUF_DIGITS) return IBMI_DEC_ERR_INVALID;
        memset(r_lsd, 0, sizeof(r_lsd));
        for (i = 0u; i < b_digits; i++) {
            r_lsd[i] = rem[b_digits - i];
        }
        pack_buf_lsd(r_lsd, b_digits, neg_a, r_out, r_digits, &ov);
        if (ov) return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

IbmiDecStatus ibmi_dec_buf_addsub(const uint8_t *a, unsigned a_digits,
                                  const uint8_t *b, unsigned b_digits,
                                  int is_sub,
                                  uint8_t *out, unsigned out_digits)
{
    uint8_t a_lsd[IBMI_DEC_MAX_BUF_DIGITS], b_lsd[IBMI_DEC_MAX_BUF_DIGITS];
    uint8_t res_lsd[IBMI_DEC_MAX_BUF_DIGITS + 1u];
    int neg_a = 0, neg_b = 0, eff_neg_b, res_neg = 0, ov = 0;
    unsigned nmax, i;
    IbmiDecStatus st;

    if (out == NULL || out_digits == 0u || out_digits > IBMI_DEC_MAX_BUF_DIGITS) {
        return IBMI_DEC_ERR_INVALID;
    }
    memset(a_lsd, 0, sizeof(a_lsd));
    memset(b_lsd, 0, sizeof(b_lsd));
    memset(res_lsd, 0, sizeof(res_lsd));
    st = unpack_buf_lsd(a, a_digits, a_lsd, &neg_a);
    if (st != IBMI_DEC_OK) return st;
    st = unpack_buf_lsd(b, b_digits, b_lsd, &neg_b);
    if (st != IBMI_DEC_OK) return st;

    eff_neg_b = is_sub ? !neg_b : neg_b;
    nmax = a_digits > b_digits ? a_digits : b_digits;
    if (neg_a == eff_neg_b) {
        unsigned carry = 0u;
        for (i = 0u; i < nmax; i++) {
            unsigned sum = (unsigned)a_lsd[i] + (unsigned)b_lsd[i] + carry;
            res_lsd[i] = (uint8_t)(sum % 10u);
            carry = sum / 10u;
        }
        res_lsd[nmax] = (uint8_t)carry;
        res_neg = neg_a;
    } else {
        int cmp = 0;
        for (i = nmax; i > 0u; i--) {
            if (a_lsd[i - 1u] != b_lsd[i - 1u]) {
                cmp = (a_lsd[i - 1u] > b_lsd[i - 1u]) ? 1 : -1;
                break;
            }
        }
        if (cmp == 0) {
            res_neg = 0;
        } else {
            const uint8_t *hi = (cmp > 0) ? a_lsd : b_lsd;
            const uint8_t *lo = (cmp > 0) ? b_lsd : a_lsd;
            int borrow = 0;
            res_neg = (cmp > 0) ? neg_a : eff_neg_b;
            for (i = 0u; i < nmax; i++) {
                int diff = (int)hi[i] - (int)lo[i] - borrow;
                if (diff < 0) { diff += 10; borrow = 1; }
                else { borrow = 0; }
                res_lsd[i] = (uint8_t)diff;
            }
        }
    }
    pack_buf_lsd(res_lsd, nmax + 1u, res_neg, out, out_digits, &ov);
    return ov ? IBMI_DEC_ERR_OVERFLOW : IBMI_DEC_OK;
}
