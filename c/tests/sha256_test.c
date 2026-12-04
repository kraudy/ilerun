/* SHA-256 known-answer and streaming test for both transforms.
 *
 * The digests below were computed independently with Python hashlib at
 * test-generation time (the NIST vectors are the FIPS 180-4 examples).
 * Data for the boundary and seeded cases is xorshift32(0x9e3779b9 + len);
 * the seeded lengths and offsets come from LCG 0x5eed1234.  The test runs
 * the scalar transform, the forced SHA-NI transform when the CPU has it,
 * and the auto-selected transform, at several pointer alignments and with
 * several streaming split patterns.
 *
 * Built by `make sha-test`; also runs in the ASan and UBSan targets and
 * with -DPPC_SHA256_SCALAR_ONLY (make scalar-check).
 */
#include "ppc_sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    size_t length;
    const char *hex;
} PinnedCase;

typedef enum {
    IMPL_SCALAR = 0,
    IMPL_SHANI = 1,
    IMPL_AUTO = 2
} Impl;

/* generated with hashlib.sha256, data = xorshift32(0x9e3779b9 + length) */
static const PinnedCase boundary_cases[] = {
    { 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
    { 1, "4ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260" },
    { 2, "a972a69b9a6ebdb52fdc3917bc0762b75fbdbc7532b040487cc46c6e2d7d9279" },
    { 3, "19b337228cc99b5709f6661e97772cf51e00df64d87600cc868049d36ebc8a59" },
    { 7, "26485a5ed34817b312e2a6549f00918e107555292b0510f5af7211122582e130" },
    { 15, "c11c71ddb3c0e57fcc37b4536256af4c2845498c2571421d76b114d5f90572bc" },
    { 31, "447a4b59321a5ccecb30a07a8b5dbf5ff106ee8d58f63c4bb8673274b875a8a6" },
    { 32, "0263a0b73a46697dbd5c63b7d14325207d932f134903fff4c2de3f9c7eb5aae2" },
    { 33, "9a6666ba2ea910e1880e4c4b9c55c551a5a4dba35b55404842b0ac90d8926577" },
    { 55, "885e7e119158414f3e6def805892452e4ecdd1277b7c4246e33a83d551c39130" },
    { 56, "5081d150ef13c27dac687525c17170d7a1633636b50f615d2b8d3b69ef3d04ef" },
    { 57, "a678662cf9c0ef28d994cd219bab22bc6ef07283a360995d4f6210fc75e65f39" },
    { 63, "42a699812b9a80dbdfe68abd1e523935b43c81e6843928e9583487acc3a8b90d" },
    { 64, "b3d094f9759f14d1079dcc8ba369eea6260caae2317ee37e4f708123949240f6" },
    { 65, "a2a669c92856be5d4f9fbde55a70dbcd51b4eca4e8ad505bd917ea9bbc74303f" },
    { 119, "c2b7db5226767b32a942ddbfa97a7c4293ada2882d1c988d0f727c09f34c2942" },
    { 120, "84bc75d2b53f0808ca98db54e43d9c09f0b7436ad7899ede1504b1b05071b8fe" },
    { 121, "67bedce1d8c12ba4c63a1c63513092c496e10b95ff9fd6797ea1299cae4e4ccd" },
    { 127, "f97b28ac417ad2b236426abbcf084c2436d21b96301677aa40633a426e73628e" },
    { 128, "a63cef5b14ee4cc39cb0337b527bd1064c8376b72058a8e927e0769d8858e5c5" },
    { 129, "7f62fa8f5e267d9fb571529d5f411731f59457bf7c983cf50feb6239cf472948" },
    { 191, "2a0043ca7558e26d6596e60ba80f6f342a7018eb7803d6ecb7faa3b10decfdb4" },
    { 192, "d882796a4963112dd7635a311a3c9771abd2559743034c2c44df039b0d235e44" },
    { 193, "117e889324974bde567e4abe63b8efb589bfdb30aab48f337a2c78c6e7e745b3" },
    { 255, "1cbceed80a192456a680fd3a0fa1ffca6daa6fa2487282798f8f76d2ff9d9776" },
    { 256, "c2f19b6c0cbbe0163d0cc697de37cc7c564539d03f3cc16c9e43c9042dcb74cc" },
    { 257, "43343000600064f87d3f58fcaddd78ffe4485e6f954187759f4739186356bf35" },
    { 447, "d66082d4180aaf179a6803569b0b013e8caa3f88f68406cc8a20a621574d0f6a" },
    { 448, "bb4958ef6cc9a61ba987bbaea7867a3f5e2f0635771681e466765d9e9ccdea5e" },
    { 449, "08d2865f707473746ad22e4d0f34723a18beb0d1a786cf42236921d662cadcc7" },
    { 512, "63d4888b391e366c797d16676812bd35f3530adf1678ec972c173eb4ed338985" },
    { 1000, "367ddfbd0a5be0024c31e38cbffed9cd360ff79c502f26b1f44812bec08fa960" },
};

static const PinnedCase seeded_cases[] = {
    { 479, "034c24b3d7f9e3cb07b3ead3bf2c1c96bf26def797049e1850cb6f1ad81a1d39" },
    { 25, "e43da220e8a7a26a2c8883dbae9a2e9cf6f8eeef44c7552e37555bdb3e016fc8" },
    { 231, "13e893e386996ab7122029d35b4566a94b9e8e683088da7d5a7b36d43bd6599d" },
    { 585, "6fc26d2cefa583eff0a4d2ef7fda4d69b9494dd4c70a0f3ca4ec7725ed96cff7" },
    { 403, "fd7c846e88735683f6bf727ec89748788c761f9f0aa341121332e9a256619356" },
    { 641, "49de575a1e329b5ad3d13c8405139aaa95d01151394557e20b664e4e141ac57b" },
    { 307, "b1332d4accbef674496839373b134e768b31a8fbabbf30f8da8e0cd5b3907834" },
    { 389, "b67c80098683b348a349d985a418c1bca2a414d9e388d686f8a43db655f09ab4" },
    { 279, "fa48485b8067d2eb375eabedf6c034236d13dc652020d036ab246d13403bce0c" },
    { 513, "547e92a45b9506e700608067673a8990a875013a17c1372727ae8ac0d47ad3e7" },
    { 159, "05964a073f34a3a3a7372803c31abbea9e64e2522e83da5308c3f082d1bbe888" },
    { 153, "e6b50fe1ccd4c7d6cde892840a584bb1ecf046458aad12fd3dcad944dfbffa30" },
    { 315, "4c0555619bc96eb7e686d77e0a951e925dfb5984915c9119bd47f1b559341873" },
    { 81, "4e49b4731423ddcd14bedd9c01bb4e3822b4ab4768666e1fa68b5acb98497fd8" },
    { 459, "6a44374eea2bd02dd168a0189379e85264d3be6c256ab971c8557ed17e509582" },
    { 305, "c5044ca7351319d1c7924017c936bbd9107d758f6f2499c11334da7b1cd423a5" },
    { 307, "b1332d4accbef674496839373b134e768b31a8fbabbf30f8da8e0cd5b3907834" },
    { 33, "9a6666ba2ea910e1880e4c4b9c55c551a5a4dba35b55404842b0ac90d8926577" },
    { 319, "0b895db6bfedfa0e127a7900eb6f6ca8c041d2bf4e5b1c3baac520dcdf0bca3e" },
    { 421, "af44be57322b2f0d84e2bf32f57f4e6b262ad964a883743fbc432096c9f5d7ee" },
    { 571, "5c43c467a7119577e498e12c655adc5166d70a7c8dcf25a98a01ebf4007e303d" },
    { 541, "4be7477fda3c9be04476c587372b4059767f565421b404f1771544305a7ebc15" },
    { 283, "ed4e481a8932b5bb8dc8577b86c55e78e16a32f06736ed2c52ac3504a706144a" },
    { 225, "d1a8e85bd8757bf7c9d933d284f64f23a6bd00071df9a7778a15cbe46bb62ca0" },
};

/* seeded (length, offset) pairs from LCG 0x5eed1234 */
static const size_t seeded_lengths[] = {
    479, 25, 231, 585, 403, 641, 307, 389, 279, 513, 159, 153,
    315, 81, 459, 305, 307, 33, 319, 421, 571, 541, 283, 225
};
static const unsigned seeded_offsets[] = {
    13, 14, 6, 8, 13, 3, 9, 3, 11, 12, 8, 3,
    5, 11, 5, 8, 13, 15, 15, 2, 1, 7, 6, 2
};

static const size_t split_chunks[] = {
    55, 1, 8, 1, 63, 1, 64, 65, 1, 127, 1, 128, 1
};
static const size_t cyclic_chunks[] = { 1, 2, 3, 5, 8, 13, 21, 34, 55 };

static unsigned long long checks;
static int failures;

static const char *impl_name(Impl impl)
{
    switch (impl) {
    case IMPL_SCALAR:
        return "scalar";
    case IMPL_SHANI:
        return "shani";
    default:
        return "auto";
    }
}

static void digest_hex(const uint8_t digest[32], char hex[65])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < 32; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 0xF];
    }
    hex[64] = '\0';
}

static void fail_check(const char *name, Impl impl, const char *mode,
                       const char *got, const char *expected)
{
    failures++;
    printf("sha-test: FAIL: %s %s %s: got %s expected %s\n",
           name, impl_name(impl), mode, got, expected);
}

static int start_context(Impl impl, Sha256 *ctx, const char *name)
{
    sha256_init(ctx);
    if (impl == IMPL_SCALAR) {
        sha256_force_scalar(ctx);
    } else if (impl == IMPL_SHANI && !sha256_force_shani(ctx)) {
        failures++;
        printf("sha-test: FAIL: %s: forced SHA-NI unavailable\n", name);
        return 0;
    }
    return 1;
}

static void check_digest(const char *name, Impl impl, const char *mode,
                         const uint8_t digest[32], const char *expected)
{
    char hex[65];
    checks++;
    digest_hex(digest, hex);
    if (strcmp(hex, expected) != 0) {
        fail_check(name, impl, mode, hex, expected);
    }
}

static void hash_once(Impl impl, const uint8_t *data, size_t length,
                      uint8_t out[32])
{
    Sha256 ctx;
    if (!start_context(impl, &ctx, "hash_once")) {
        memset(out, 0, 32);
        return;
    }
    sha256_update(&ctx, data, length);
    sha256_final(&ctx, out);
}

static void hash_stream(Impl impl, const uint8_t *data, size_t length,
                        const size_t *chunks, size_t chunk_count,
                        uint8_t out[32])
{
    Sha256 ctx;
    size_t position = 0;
    size_t index = 0;
    if (!start_context(impl, &ctx, "hash_stream")) {
        memset(out, 0, 32);
        return;
    }
    while (position < length) {
        size_t take = chunks[index % chunk_count];
        if (take > length - position) {
            take = length - position;
        }
        sha256_update(&ctx, data + position, take);
        position += take;
        index++;
    }
    sha256_final(&ctx, out);
}

static void fill_data(uint8_t *buffer, size_t length, uint32_t seed)
{
    uint32_t x = seed;
    size_t i;
    if (x == 0) {
        x = 0x6d2b79f5u;
    }
    for (i = 0; i < length; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buffer[i] = (uint8_t)(x >> 24);
    }
}

static void check_case(const char *name, const uint8_t *data, size_t length,
                       unsigned primary_offset, const char *expected,
                       int shani_ok)
{
    static const unsigned alignments[] = { 0, 1, 3, 7, 15 };
    uint8_t *padded;
    uint8_t digest[32];
    size_t seed_chunks[64];
    uint32_t state = 0x51ed5eedu;
    size_t i;
    Impl impl;

    padded = malloc(length + 32);
    if (padded == NULL) {
        failures++;
        printf("sha-test: FAIL: out of memory for %s\n", name);
        return;
    }

    for (impl = IMPL_SCALAR; impl <= IMPL_AUTO; impl++) {
        if (impl == IMPL_SHANI && !shani_ok) {
            continue;
        }

        for (i = 0; i < sizeof(alignments) / sizeof(alignments[0]); i++) {
            char mode[32];
            memcpy(padded + alignments[i], data, length);
            hash_once(impl, padded + alignments[i], length, digest);
            snprintf(mode, sizeof(mode), "align%u", alignments[i]);
            check_digest(name, impl, mode, digest, expected);
        }
        memcpy(padded + primary_offset, data, length);
        hash_once(impl, padded + primary_offset, length, digest);
        check_digest(name, impl, "seeded-align", digest, expected);

        hash_stream(impl, data, length, split_chunks,
                    sizeof(split_chunks) / sizeof(split_chunks[0]), digest);
        check_digest(name, impl, "split-chunks", digest, expected);

        hash_stream(impl, data, length, cyclic_chunks,
                    sizeof(cyclic_chunks) / sizeof(cyclic_chunks[0]), digest);
        check_digest(name, impl, "cyclic-chunks", digest, expected);

        state = 0x51ed5eedu;
        for (i = 0; i < sizeof(seed_chunks) / sizeof(seed_chunks[0]); i++) {
            state = state * 1664525u + 1013904223u;
            seed_chunks[i] = 1 + (size_t)(state % 97);
        }
        hash_stream(impl, data, length, seed_chunks,
                    sizeof(seed_chunks) / sizeof(seed_chunks[0]), digest);
        check_digest(name, impl, "seeded-chunks", digest, expected);

        {
            const size_t block = 64;
            hash_stream(impl, data, length, &block, 1, digest);
            check_digest(name, impl, "chunk64", digest, expected);
        }
        if (length <= 2048) {
            const size_t byte = 1;
            hash_stream(impl, data, length, &byte, 1, digest);
            check_digest(name, impl, "byte-at-a-time", digest, expected);
        }
    }
    free(padded);
}

static void check_text_vector(const char *name, const char *text,
                              const char *expected, int shani_ok)
{
    check_case(name, (const uint8_t *)text, strlen(text), 0, expected,
               shani_ok);
}

static void check_pinned(const char *group, const PinnedCase *cases,
                         size_t count, const size_t *lengths,
                         const unsigned *offsets, int shani_ok)
{
    size_t i;
    for (i = 0; i < count; i++) {
        size_t length = (lengths != NULL) ? lengths[i] : cases[i].length;
        unsigned offset = (offsets != NULL) ? offsets[i]
                                            : (unsigned)(length % 16);
        uint8_t *data = malloc(length + 1);
        char name[96];
        if (data == NULL) {
            failures++;
            printf("sha-test: FAIL: out of memory for %s[%zu]\n",
                   group, length);
            return;
        }
        fill_data(data, length, 0x9e3779b9u + (uint32_t)length);
        snprintf(name, sizeof(name), "%s[%zu]", group, length);
        check_case(name, data, length, offset, cases[i].hex, shani_ok);
        free(data);
    }
}

static void check_million_a(int shani_ok)
{
    const size_t length = 1000000;
    uint8_t *data = malloc(length);
    if (data == NULL) {
        failures++;
        printf("sha-test: FAIL: out of memory for million-a\n");
        return;
    }
    memset(data, 'a', length);
    check_case("nist-million-a", data, length, 0,
               "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
               shani_ok);
    free(data);
}

int main(void)
{
    int shani_ok = sha256_shani_available();
    Sha256 probe;

    printf("sha-test: scalar transform: always\n");
#ifdef PPC_SHA256_SCALAR_ONLY
    printf("sha-test: build selects scalar only (-DPPC_SHA256_SCALAR_ONLY)\n");
#endif
    if (shani_ok) {
        printf("sha-test: forced SHA-NI transform: available\n");
        sha256_init(&probe);
        if (!sha256_force_shani(&probe) || !probe.use_shani) {
            failures++;
            printf("sha-test: FAIL: SHA-NI reported available but cannot "
                   "be forced\n");
            shani_ok = 0;
        }
    } else {
#ifdef PPC_SHA256_SCALAR_ONLY
        printf("sha-test: SKIP forced SHA-NI path (scalar-only build)\n");
#else
        printf("sha-test: SKIP forced SHA-NI path (CPU lacks SHA extension)\n");
#endif
    }
    sha256_init(&probe);
    if (shani_ok && !probe.use_shani) {
        failures++;
        printf("sha-test: FAIL: auto selection did not pick SHA-NI\n");
    }
    if (!shani_ok && probe.use_shani) {
        failures++;
        printf("sha-test: FAIL: auto selection picked unavailable SHA-NI\n");
    }
    sha256_force_scalar(&probe);
    if (probe.use_shani) {
        failures++;
        printf("sha-test: FAIL: forced scalar left SHA-NI selected\n");
    }

    check_text_vector("nist-empty", "",
                      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                      shani_ok);
    check_text_vector("nist-abc", "abc",
                      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                      shani_ok);
    check_text_vector("nist-two-block",
                      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                      shani_ok);

    check_pinned("boundary", boundary_cases,
                 sizeof(boundary_cases) / sizeof(boundary_cases[0]), NULL,
                 NULL, shani_ok);
    check_pinned("seeded", seeded_cases,
                 sizeof(seeded_cases) / sizeof(seeded_cases[0]),
                 seeded_lengths, seeded_offsets, shani_ok);
    check_million_a(shani_ok);

    {
        char hex[65];
        sha256_hex("abc", 3, hex);
        checks++;
        if (strcmp(hex,
                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0) {
            fail_check("sha256-hex", IMPL_AUTO, "abc", hex,
                       "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        }
    }

    printf("sha-test: %llu checks, %d failure(s)\n", checks, failures);
    if (failures != 0) {
        printf("sha-test: FAIL\n");
        return 1;
    }
    printf("sha-test: PASS\n");
    return 0;
}
