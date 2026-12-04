#include "ppc_sha256.h"

#include <string.h>

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) \
    && !defined(PPC_SHA256_SCALAR_ONLY)
#define PPC_SHA256_X86 1
#include <cpuid.h>
#include <immintrin.h>
#endif

static const uint32_t K[64] = {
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

static uint32_t rotr32(uint32_t value, unsigned bits)
{
    return (value >> bits) | (value << (32 - bits));
}

/* Message schedule shared by both transforms. */
static void schedule_words(const uint8_t block[64], uint32_t w[64])
{
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24)
             | ((uint32_t)block[i * 4 + 1] << 16)
             | ((uint32_t)block[i * 4 + 2] << 8)
             | (uint32_t)block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18)
                    ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19)
                    ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
}

static void compress_scalar(Sha256 *ctx, const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    schedule_words(block, w);
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];
    for (i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + K[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

#ifdef PPC_SHA256_X86
/* SHA round instructions: only this function is compiled for the SHA
 * extension, so the rest of the program (and the fallback) still runs on
 * CPUs without it.  The scalar schedule feeds the hardware rounds; the
 * state permutation (ABEF/CDGH) is the one the instruction expects. */
__attribute__((target("sha,ssse3,sse4.1")))
static void compress_shani(Sha256 *ctx, const uint8_t block[64])
{
    const __m128i mask = _mm_set_epi64x(0x0c0d0e0f08090a0bULL,
                                        0x0405060700010203ULL);
    __m128i state0, state1, saved0, saved1, msg, tmp;
    __m128i m0, m1, m2, m3;

#define SHANI_ROUND4(group, value) do { \
        msg = _mm_add_epi32((value), _mm_loadu_si128( \
            (const __m128i *)&K[4 * (group)])); \
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg); \
        msg = _mm_shuffle_epi32(msg, 0x0E); \
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg); \
    } while (0)

/* The message schedule keeps four vectors in flight; each group feeds the
 * one computed four groups later.  Same order as the Intel SHA-NI sample
 * (sha256msg1/msg2), expressed as a small fixed sequence instead of a
 * control-flow ladder. */
#define SHANI_SCHEDULE(next, prev, prev2) do { \
        tmp = _mm_alignr_epi8((prev), (prev2), 4); \
        (next) = _mm_add_epi32((next), tmp); \
        (next) = _mm_sha256msg2_epu32((next), (prev)); \
        (prev2) = _mm_sha256msg1_epu32((prev2), (prev)); \
    } while (0)

    tmp = _mm_loadu_si128((const __m128i *)&ctx->state[0]);
    state1 = _mm_loadu_si128((const __m128i *)&ctx->state[4]);
    tmp = _mm_shuffle_epi32(tmp, 0xB1);            /* CDAB */
    state1 = _mm_shuffle_epi32(state1, 0x1B);      /* EFGH */
    state0 = _mm_alignr_epi8(tmp, state1, 8);      /* ABEF */
    state1 = _mm_blend_epi16(state1, tmp, 0xF0);   /* CDGH */
    saved0 = state0;
    saved1 = state1;

    m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 0)),
                          mask);
    m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 16)),
                          mask);
    m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 32)),
                          mask);
    m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(block + 48)),
                          mask);

    SHANI_ROUND4(0, m0);
    SHANI_ROUND4(1, m1);
    m0 = _mm_sha256msg1_epu32(m0, m1);
    SHANI_ROUND4(2, m2);
    m1 = _mm_sha256msg1_epu32(m1, m2);
    SHANI_ROUND4(3, m3);
    tmp = _mm_alignr_epi8(m3, m2, 4);
    m0 = _mm_add_epi32(m0, tmp);
    m0 = _mm_sha256msg2_epu32(m0, m3);
    m2 = _mm_sha256msg1_epu32(m2, m3);

    SHANI_ROUND4(4, m0);
    SHANI_SCHEDULE(m1, m0, m3);
    SHANI_ROUND4(5, m1);
    SHANI_SCHEDULE(m2, m1, m0);
    SHANI_ROUND4(6, m2);
    SHANI_SCHEDULE(m3, m2, m1);
    SHANI_ROUND4(7, m3);
    SHANI_SCHEDULE(m0, m3, m2);

    SHANI_ROUND4(8, m0);
    SHANI_SCHEDULE(m1, m0, m3);
    SHANI_ROUND4(9, m1);
    SHANI_SCHEDULE(m2, m1, m0);
    SHANI_ROUND4(10, m2);
    SHANI_SCHEDULE(m3, m2, m1);
    SHANI_ROUND4(11, m3);
    SHANI_SCHEDULE(m0, m3, m2);

    SHANI_ROUND4(12, m0);
    SHANI_SCHEDULE(m1, m0, m3);
    SHANI_ROUND4(13, m1);
    SHANI_SCHEDULE(m2, m1, m0);
    SHANI_ROUND4(14, m2);
    SHANI_SCHEDULE(m3, m2, m1);
    SHANI_ROUND4(15, m3);

#undef SHANI_ROUND4
#undef SHANI_SCHEDULE

    state0 = _mm_add_epi32(state0, saved0);
    state1 = _mm_add_epi32(state1, saved1);
    tmp = _mm_shuffle_epi32(state0, 0x1B);         /* ABEF -> FEBA */
    state1 = _mm_shuffle_epi32(state1, 0xB1);      /* CDGH -> DCHG */
    state0 = _mm_blend_epi16(tmp, state1, 0xF0);   /* A B C D */
    state1 = _mm_alignr_epi8(state1, tmp, 8);      /* E F G H */
    _mm_storeu_si128((__m128i *)&ctx->state[0], state0);
    _mm_storeu_si128((__m128i *)&ctx->state[4], state1);
}

static int shani_available(void)
{
    unsigned int eax, ebx, ecx, edx;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        return 0;
    }
    if ((ecx & (bit_SSSE3 | bit_SSE4_1)) != (bit_SSSE3 | bit_SSE4_1)) {
        return 0;
    }
    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        return 0;
    }
    return (ebx & bit_SHA) != 0;
}
#endif /* PPC_SHA256_X86 */

static void compress(Sha256 *ctx, const uint8_t block[64])
{
#ifdef PPC_SHA256_X86
    if (ctx->use_shani) {
        compress_shani(ctx, block);
        return;
    }
#endif
    compress_scalar(ctx, block);
}

void sha256_init(Sha256 *ctx)
{
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->length = 0;
    ctx->used = 0;
    ctx->use_shani = 0;
#ifdef PPC_SHA256_X86
    ctx->use_shani = shani_available();
#endif
}

int sha256_shani_available(void)
{
#ifdef PPC_SHA256_X86
    return shani_available();
#else
    return 0;
#endif
}

/* Test hooks: select one transform for a context so both implementations
 * can be checked against the same vectors.  Returning zero from
 * sha256_force_shani() means this build or CPU has no SHA extension and
 * the scalar path stays selected. */
void sha256_force_scalar(Sha256 *ctx)
{
    ctx->use_shani = 0;
}

int sha256_force_shani(Sha256 *ctx)
{
#ifdef PPC_SHA256_X86
    if (!shani_available()) {
        return 0;
    }
    ctx->use_shani = 1;
    return 1;
#else
    (void)ctx;
    return 0;
#endif
}

void sha256_update(Sha256 *ctx, const void *data, size_t length)
{
    const uint8_t *bytes = data;
    ctx->length += (uint64_t)length;
    while (length > 0) {
        size_t take = 64 - ctx->used;
        if (take > length) {
            take = length;
        }
        if (ctx->used == 0 && take == 64) {
            /* Whole block: hash in place instead of copying through the
             * staging buffer. */
            compress(ctx, bytes);
            bytes += 64;
            length -= 64;
            continue;
        }
        memcpy(ctx->block + ctx->used, bytes, take);
        ctx->used += take;
        bytes += take;
        length -= take;
        if (ctx->used == 64) {
            compress(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}

void sha256_final(Sha256 *ctx, uint8_t out[32])
{
    uint64_t bits = ctx->length * 8u;
    uint8_t padding[72];
    size_t pad;
    int i;

    padding[0] = 0x80;
    pad = (ctx->used < 56) ? (56 - ctx->used) : (120 - ctx->used);
    memset(padding + 1, 0, pad - 1);
    for (i = 0; i < 8; i++) {
        padding[pad + (size_t)i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha256_update(ctx, padding, pad + 8);
    for (i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)ctx->state[i];
    }
}

void sha256_hex(const void *data, size_t length, char hex[65])
{
    static const char digits[] = "0123456789abcdef";
    Sha256 ctx;
    uint8_t digest[32];
    int i;
    sha256_init(&ctx);
    sha256_update(&ctx, data, length);
    sha256_final(&ctx, digest);
    for (i = 0; i < 32; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 0xF];
    }
    hex[64] = '\0';
}
