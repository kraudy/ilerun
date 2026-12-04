/* CPU-agnostic IBM i fixed-point decimal runtime (packed & zoned, 1..31 digits).
 *
 * Pure stack-only implementation (zero heap allocations) shared by:
 *   - PowerPC-AS system-helper ABI shims (bla 0x4B80xxxx)
 *   - Standalone libibmi SQL/store/CL runtimes
 *   - Future Linux-native RPGLE/CLLE compiled binaries (C / LLVM IR)
 */
#ifndef IBMI_DEC_H
#define IBMI_DEC_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    IBMI_DEC_OK = 0,
    IBMI_DEC_ERR_INVALID = -1,
    IBMI_DEC_ERR_OVERFLOW = -2,
    IBMI_DEC_ERR_DIVZERO = -3,
    IBMI_DEC_ERR_RANGE = -4
} IbmiDecStatus;

typedef enum {
    IBMI_DEC_OP_ADD = 0,
    IBMI_DEC_OP_SUB = 1,
    IBMI_DEC_OP_MUL = 2,
    IBMI_DEC_OP_DIV = 3
} IbmiDecArithOp;

/* 128-bit packed decimal pair: 31 BCD digits + sign nibble in low 4 bits of lo. */
typedef struct {
    uint64_t hi;
    uint64_t lo;
} IbmiDec128;

/* 256-bit packed decimal quad: 63 BCD digits + sign nibble in low 4 bits of w[3]. */
typedef struct {
    uint64_t w[4];
} IbmiDec256;

/* Byte length of an IBM i packed decimal with `digits` (1..31) total digits;
 * returns -1 if out of range (1..15 for legacy 64-bit helper when digits<=15). */
int ibmi_dec_packed_length(unsigned digits);

/* Encode/decode signed i64 <-> packed byte buffer (1..15 digits). */
int ibmi_dec_packed_encode_i64(int64_t value, unsigned digits,
                               uint8_t *out, size_t out_size);
int ibmi_dec_packed_decode_i64(const uint8_t *in, size_t in_size,
                               unsigned digits, int64_t *value_out);

/* 64-bit packed decimal (15 digits + sign nibble in low 4 bits). */
IbmiDecStatus ibmi_dec64_unpack_digits(uint64_t packed, uint8_t digits[15],
                                       int *negative_out);
IbmiDecStatus ibmi_dec64_from_i64(int64_t value, uint64_t *packed_out);
IbmiDecStatus ibmi_dec64_from_u64(uint64_t value, uint64_t *packed_out);
IbmiDecStatus ibmi_dec64_to_i64(uint64_t packed, int64_t *value_out);
IbmiDecStatus ibmi_dec64_to_u64(uint64_t packed, uint64_t *value_out,
                                int *negative_out);
IbmiDecStatus ibmi_dec64_to_zoned15(uint64_t packed, uint8_t zoned[15]);
IbmiDecStatus ibmi_dec_zoned15_to_dec64(uint64_t hi, uint64_t lo,
                                        uint64_t *packed_out);

/* 128-bit packed decimal (31 digits + sign nibble in low 4 bits of lo). */
IbmiDecStatus ibmi_dec128_to_i64(IbmiDec128 in, int64_t *value_out);
void ibmi_dec128_from_i64(int64_t value, IbmiDec128 *out);
IbmiDecStatus ibmi_dec128_arith(IbmiDecArithOp op, IbmiDec128 a, IbmiDec128 b,
                                IbmiDec128 *out);
IbmiDecStatus ibmi_dec128_shift_digits(IbmiDec128 in, int64_t right_digits,
                                       IbmiDec128 *out);
IbmiDecStatus ibmi_dec128_to_zoned31(IbmiDec128 in, uint8_t zoned[31]);
IbmiDecStatus ibmi_dec_zoned31_to_dec128(const uint8_t zoned32[32],
                                         IbmiDec128 *out);

/* 256-bit packed decimal (63 digits + sign nibble in low 4 bits of w[3]). */
IbmiDecStatus ibmi_dec256_shift_digits(IbmiDec256 in, int64_t right_digits,
                                       IbmiDec256 *out);
IbmiDecStatus ibmi_dec256_div(IbmiDec256 a, IbmiDec256 b, IbmiDec256 *out);

/* Arbitrary-precision packed decimal byte buffers (1..127 digits, stack-only).
 * Byte length for D digits is (D / 2) + 1. */
IbmiDecStatus ibmi_dec_buf_mul(const uint8_t *a, unsigned a_digits,
                               const uint8_t *b, unsigned b_digits,
                               uint8_t *out, unsigned out_digits);
IbmiDecStatus ibmi_dec_buf_shift(const uint8_t *src, unsigned src_digits,
                                 uint8_t *dst, unsigned dst_digits,
                                 int64_t right_digits);
IbmiDecStatus ibmi_dec_buf_copy(const uint8_t *src, unsigned src_digits,
                                uint8_t *dst, unsigned dst_digits,
                                int *overflow_out);
IbmiDecStatus ibmi_dec_buf_div(const uint8_t *a, unsigned a_digits,
                               const uint8_t *b, unsigned b_digits,
                               uint8_t *q_out, unsigned q_digits,
                               uint8_t *r_out, unsigned r_digits);
IbmiDecStatus ibmi_dec_buf_addsub(const uint8_t *a, unsigned a_digits,
                                  const uint8_t *b, unsigned b_digits,
                                  int is_sub,
                                  uint8_t *out, unsigned out_digits);

const char *ibmi_dec_status_name(IbmiDecStatus status);

#endif /* IBMI_DEC_H */
