/* SHA-256 (FIPS 180-4), used to verify the reference manifest.
 *
 * sha256_init() selects the implementation once per context: x86-64 CPUs
 * with the SHA extension use the hardware round/schedule instructions,
 * everything else (and toolchains without GCC-style target attributes)
 * uses the portable scalar transform.  Both paths produce identical
 * digests; the image/state comparisons and manifest checks fail on any
 * mismatch.
 */
#ifndef PPC_SHA256_H
#define PPC_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t length;
    uint8_t block[64];
    size_t used;
    int use_shani;
} Sha256;

void sha256_init(Sha256 *ctx);
void sha256_update(Sha256 *ctx, const void *data, size_t length);
void sha256_final(Sha256 *ctx, uint8_t out[32]);
void sha256_hex(const void *data, size_t length, char hex[65]);

/* Test hooks: force one transform for a context.  sha256_shani_available()
 * is zero in scalar-only builds (-DPPC_SHA256_SCALAR_ONLY) and on CPUs
 * without the SHA extension; sha256_force_shani() then returns zero and
 * leaves the scalar transform selected. */
int sha256_shani_available(void);
void sha256_force_scalar(Sha256 *ctx);
int sha256_force_shani(Sha256 *ctx);

#endif /* PPC_SHA256_H */
