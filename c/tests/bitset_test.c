/* Packed bitset units (task 122).
 *
 * Exercises the raw PpcBitSet API at word and chunk boundaries: partial
 * final words, empty and out-of-range ranges, overflow-sized requests,
 * zero-word iteration, ascending next, count/any, equality and the
 * shift-by-64 edges.  bitset_alloc_test is the same source built with
 * -DBITSET_TEST_WRAP_CALLOC and -Wl,--wrap=calloc to prove a failed bitset
 * allocation is reported and cleans up (run under LSan by leakcheck).
 *
 * Test/support code only.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_machine.h"

#ifdef BITSET_TEST_WRAP_CALLOC
static int fail_calloc_after = -1;
static int calloc_calls;

void *__real_calloc(size_t count, size_t size);

void *__wrap_calloc(size_t count, size_t size)
{
    if (fail_calloc_after >= 0) {
        if (calloc_calls++ == fail_calloc_after) {
            return NULL;
        }
    }
    return __real_calloc(count, size);
}
#endif

#ifdef BITSET_TEST_WRAP_MMAP
#include <sys/mman.h>
#include <sys/types.h>

static long mmap_calls;
static long munmap_calls;
static long live_maps;
static int fail_mmap_after = -1;

void *__real_mmap(void *addr, size_t length, int prot, int flags, int fd,
                 off_t offset);
int __real_munmap(void *addr, size_t length);

void *__wrap_mmap(void *addr, size_t length, int prot, int flags, int fd,
                 off_t offset)
{
    mmap_calls++;
    if (fail_mmap_after >= 0) {
        if (fail_mmap_after == 0) {
            return MAP_FAILED;
        }
        if (--fail_mmap_after == 0) {
            return MAP_FAILED;
        }
    }
    {
        void *map = __real_mmap(addr, length, prot, flags, fd, offset);
        if (map != MAP_FAILED) {
            live_maps++;
        }
        return map;
    }
}

int __wrap_munmap(void *addr, size_t length)
{
    int result = __real_munmap(addr, length);
    if (result == 0) {
        munmap_calls++;
        if (live_maps > 0) {
            live_maps--;
        }
    }
    return result;
}

static void reset_mmap_counters(void)
{
    mmap_calls = 0;
    munmap_calls = 0;
    live_maps = 0;
    fail_mmap_after = -1;
}
#endif

static int checks;
static int failures;

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        fprintf(stderr, "bitset_test: FAIL: %s\n", label);
        failures++;
    }
}

static int all_set(const PpcBitSet *set, size_t start, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (!ppc_bitset_test(set, start + i)) {
            return 0;
        }
    }
    return 1;
}

static int all_clear(const PpcBitSet *set, size_t start, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (ppc_bitset_test(set, start + i)) {
            return 0;
        }
    }
    return 1;
}

static void boundary_cases(void)
{
    PpcBitSet set;
    PpcBitSet other;

    check(ppc_bitset_words(0) == 0, "words(0)");
    check(ppc_bitset_words(1) == 1, "words(1)");
    check(ppc_bitset_words(64) == 1, "words(64)");
    check(ppc_bitset_words(65) == 2, "words(65)");
    check(ppc_bitset_words(SIZE_MAX) == SIZE_MAX / 64 + 1,
          "words(SIZE_MAX) does not overflow");
    check(ppc_bitset_init(&set, SIZE_MAX) == -1,
          "oversized map is rejected");
    check(set.words == NULL && set.nbits == 0,
          "rejected map leaves an empty set");

    check(ppc_bitset_init(&set, 130) == 0, "init 130");
    check(ppc_bitset_count(&set) == 0, "empty count");
    check(!ppc_bitset_test(&set, 0), "initial clear");

    ppc_bitset_set(&set, 0);
    ppc_bitset_set(&set, 63);
    ppc_bitset_set(&set, 64);
    ppc_bitset_set(&set, 127);
    ppc_bitset_set(&set, 129);
    ppc_bitset_set(&set, 130);
    ppc_bitset_set(&set, 1000);
    check(ppc_bitset_count(&set) == 5, "single-bit count");
    check(ppc_bitset_test(&set, 63) && ppc_bitset_test(&set, 64)
              && ppc_bitset_test(&set, 129), "high bit and word boundary");
    check(!ppc_bitset_test(&set, 130), "past-end set ignored");

    ppc_bitset_clear(&set, 0);
    ppc_bitset_clear(&set, 130);
    check(!ppc_bitset_test(&set, 0), "clear bit 0");
    check(ppc_bitset_count(&set) == 4, "count after clear");

    /* Empty and fully out-of-range requests are no-ops, including requests
       whose start+count would overflow. */
    check(ppc_bitset_set_range(&set, 130, 0) == 0, "empty set range");
    check(ppc_bitset_set_range(&set, 130, SIZE_MAX) == 0,
          "start at nbits");
    check(ppc_bitset_set_range(&set, SIZE_MAX, SIZE_MAX) == 0,
          "overflow-sized range");
    check(ppc_bitset_clear_range(&set, SIZE_MAX, 1) == 0,
          "clear past end");
    check(ppc_bitset_any_range(&set, 130, SIZE_MAX) == 0,
          "any past end");
    check(ppc_bitset_count_range(&set, 130, SIZE_MAX) == 0,
          "count past end");

    /* A range crossing a word boundary counts only newly set bits. */
    check(ppc_bitset_set_range(&set, 62, 6) == 4,
          "cross-word set returns newly set");
    check(all_set(&set, 62, 6), "cross-word set covers 62..67");
    check(!ppc_bitset_test(&set, 61) && !ppc_bitset_test(&set, 68),
          "cross-word set does not overrun");
    check(ppc_bitset_any_range(&set, 62, 6), "any inside range");
    check(!ppc_bitset_any_range(&set, 58, 4), "any outside range");
    check(ppc_bitset_count_range(&set, 62, 6) == 6, "count_range six");
    check(ppc_bitset_clear_range(&set, 62, 6) == 6,
          "cross-word clear returns newly cleared");
    check(all_clear(&set, 62, 6), "cross-word clear");
    check(ppc_bitset_clear_range(&set, 62, 6) == 0,
          "second clear changes nothing");

    /* Set everything through a SIZE_MAX count; it clamps to nbits and the
       final partial word keeps its high bits clear. */
    check(ppc_bitset_set_range(&set, 0, SIZE_MAX) == 128,
          "clamped full set counts only free bits");
    check(ppc_bitset_count(&set) == 130, "full count");
    check(set.words[2] >> 2 == 0, "partial final word stays masked");
    check(ppc_bitset_clear_range(&set, 0, SIZE_MAX) == 130,
          "clamped full clear");
    check(ppc_bitset_count(&set) == 0, "cleared count");
    ppc_bitset_set(&set, 5);
    ppc_bitset_zero(&set);
    check(ppc_bitset_count(&set) == 0 && ppc_bitset_next(&set, 0) == 130,
          "zero clears every word");

    /* Ascending iteration, including zero words and the partial last word. */
    ppc_bitset_set(&set, 0);
    ppc_bitset_set(&set, 63);
    ppc_bitset_set(&set, 64);
    ppc_bitset_set(&set, 128);
    ppc_bitset_set(&set, 129);
    check(ppc_bitset_next(&set, 0) == 0, "next 0");
    check(ppc_bitset_next(&set, 1) == 63, "next after bit 0");
    check(ppc_bitset_next(&set, 63) == 63, "next at bit 63");
    check(ppc_bitset_next(&set, 64) == 64, "next after word 0");
    check(ppc_bitset_next(&set, 65) == 128, "next skips zero words");
    check(ppc_bitset_next(&set, 128) == 128, "next at 128");
    check(ppc_bitset_next(&set, 129) == 129, "next at 129");
    check(ppc_bitset_next(&set, 130) == 130, "next past end");
    check(ppc_bitset_next(&set, SIZE_MAX) == 130, "next huge index");

    check(ppc_bitset_init(&other, 130) == 0, "init other");
    check(!ppc_bitset_equals(&set, &other), "different sets unequal");
    ppc_bitset_set(&other, 0);
    ppc_bitset_set(&other, 63);
    ppc_bitset_set(&other, 64);
    ppc_bitset_set(&other, 128);
    ppc_bitset_set(&other, 129);
    check(ppc_bitset_equals(&set, &other), "same bits equal");
    ppc_bitset_clear(&other, 129);
    check(!ppc_bitset_equals(&set, &other), "one-bit difference unequal");
    ppc_bitset_free(&other);
    ppc_bitset_free(&set);

    /* Zero-length and single-bit maps. */
    check(ppc_bitset_init(&set, 0) == 0, "init zero");
    check(ppc_bitset_count(&set) == 0, "zero count");
    ppc_bitset_set(&set, 0);
    check(ppc_bitset_count(&set) == 0, "zero map ignores set");
    check(!ppc_bitset_any_range(&set, 0, SIZE_MAX), "zero map any");
    check(ppc_bitset_next(&set, 0) == 0, "zero map next");
    ppc_bitset_free(&set);

    check(ppc_bitset_init(&set, 1) == 0, "init one");
    check(ppc_bitset_set_range(&set, 0, 1) == 1, "one-bit range");
    check(ppc_bitset_count(&set) == 1, "one-bit count");
    check(ppc_bitset_next(&set, 0) == 0, "one-bit next");
    check(ppc_bitset_next(&set, 1) == 1, "one-bit next past end");
    check(set.words[0] == 1, "one-bit final word");
    ppc_bitset_free(&set);

    /* The large-map path is an anonymous mapping, not the small calloc path. */
    check(ppc_bitset_init(&set, 1u << 20) == 0, "init large map");
    ppc_bitset_set(&set, 0);
    ppc_bitset_set(&set, (1u << 20) - 1);
    check(ppc_bitset_count(&set) == 2, "large map count");
    check(ppc_bitset_next(&set, 1) == (1u << 20) - 1, "large map next");
    ppc_bitset_zero(&set);
    check(ppc_bitset_count(&set) == 0, "large map zero");
    ppc_bitset_free(&set);
}

static void alloc_failure_case(void)
{
#ifdef BITSET_TEST_WRAP_CALLOC
    PpcBitSet set;

    fail_calloc_after = 0;
    calloc_calls = 0;
    memset(&set, 0xff, sizeof(set));
    check(ppc_bitset_init(&set, 4096) == -1,
          "failed allocation is reported");
    check(set.words == NULL && set.nbits == 0,
          "failed allocation leaves an empty set");
    fail_calloc_after = -1;
    check(ppc_bitset_init(&set, 4096) == 0,
          "allocation succeeds after the injected failure");
    check(ppc_bitset_set_range(&set, 0, 4096) == 4096,
          "recovered set works");
    ppc_bitset_free(&set);
#else
    check(1, "allocation failure covered by bitset_alloc_test");
#endif
}

#ifdef BITSET_TEST_WRAP_MMAP
/* Sizes below the mmap threshold, exactly at it, and partial-page sizes
 * above it.  The wrappers count every mapping and unmap, so a missed
 * cleanup is visible even when the bitset itself has no leak. */
static void mmap_size_cases(void)
{
    static const struct {
        size_t nbits;
        int mapped;
    } cases[] = {
        {8191u * 64u, 0},
        {8192u * 64u, 1},
        {8192u * 64u + 1u, 1},
        {8192u * 64u + 4096u, 1}
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PpcBitSet set;
        reset_mmap_counters();
        memset(&set, 0, sizeof(set));
        check(ppc_bitset_init(&set, cases[i].nbits) == 0,
              "mmap size init");
        check(set.words != NULL, "mmap size words");
        ppc_bitset_set(&set, 0);
        ppc_bitset_set(&set, cases[i].nbits - 1);
        check(ppc_bitset_count(&set) == 2, "mmap size count");
        check(ppc_bitset_next(&set, 1) == cases[i].nbits - 1,
              "mmap size next");
        ppc_bitset_free(&set);
        check(set.words == NULL && set.nbits == 0, "mmap size free reset");
        check(mmap_calls == cases[i].mapped, "mmap size call count");
        check(munmap_calls == cases[i].mapped, "mmap size unmap count");
        check(live_maps == 0, "mmap size no live mapping");
    }
}

/* Fail every mmap call index once across a three-map scenario.  The failed
 * init must leave an empty object, free must be a no-op, and the same object
 * must initialize and free successfully afterwards.  Every successful map
 * is unmapped on the normal and recovery paths. */
static void mmap_failure_sweep(void)
{
    static const size_t sizes[] = {
        8192u * 64u,
        8192u * 64u + 1u,
        8192u * 64u + 4096u
    };
    const size_t count = sizeof(sizes) / sizeof(sizes[0]);
    long total;
    long n;

    reset_mmap_counters();
    {
        PpcBitSet sets[3];
        size_t i;
        for (i = 0; i < count; i++) {
            memset(&sets[i], 0, sizeof(sets[i]));
            check(ppc_bitset_init(&sets[i], sizes[i]) == 0,
                  "mmap sweep dry init");
        }
        total = mmap_calls;
        check(total == (long)count, "mmap sweep dry call count");
        for (i = 0; i < count; i++) {
            ppc_bitset_free(&sets[i]);
        }
        check(live_maps == 0, "mmap sweep dry cleanup");
    }

    for (n = 1; n <= total; n++) {
        PpcBitSet sets[3];
        size_t i;
        int failed = 0;
        reset_mmap_counters();
        fail_mmap_after = (int)n;
        for (i = 0; i < count; i++) {
            long live_before;
            long unmaps_before;
            memset(&sets[i], 0, sizeof(sets[i]));
            live_before = live_maps;
            if (ppc_bitset_init(&sets[i], sizes[i]) != 0) {
                check(!failed, "mmap sweep one failure");
                failed = 1;
                check(sets[i].words == NULL && sets[i].nbits == 0,
                      "failed mmap leaves empty state");
                check(live_maps == live_before,
                      "failed mmap adds no live mapping");
                unmaps_before = munmap_calls;
                ppc_bitset_free(&sets[i]);
                check(munmap_calls == unmaps_before,
                      "failed mmap free is a no-op");
                check(sets[i].words == NULL && sets[i].nbits == 0,
                      "failed mmap stays empty after free");
                fail_mmap_after = -1;
                check(ppc_bitset_init(&sets[i], sizes[i]) == 0,
                      "failed mmap object is reusable");
                check(sets[i].words != NULL, "retry has storage");
            }
        }
        fail_mmap_after = -1;
        check(failed == 1, "mmap sweep exercised the index");
        for (i = 0; i < count; i++) {
            ppc_bitset_free(&sets[i]);
        }
        check(live_maps == 0, "mmap sweep unmaps every mapping");
        check(munmap_calls == (long)count, "mmap sweep unmap count");
    }
}
#endif

int main(void)
{
    boundary_cases();
    alloc_failure_case();
#ifdef BITSET_TEST_WRAP_MMAP
    mmap_size_cases();
    mmap_failure_sweep();
#endif
    if (failures != 0) {
        fprintf(stderr, "bitset_test: FAIL (%d/%d checks)\n", failures,
                checks);
        return 1;
    }
    printf("bitset_test: PASS (%d checks)\n", checks);
    return 0;
}
