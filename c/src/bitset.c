/* Packed bit maps for the machine's per-byte boolean sets (task 122).
 *
 * Bit i is bit (i & 63) of words[i >> 6], LSB-first.  Every range operation
 * works a word at a time, masks the first and last partial words and never
 * lets start+count wrap.  Bits at or above nbits stay clear, so a final
 * partial word is safe to iterate, count and compare.
 *
 * These are raw storage operations; machine.c's semantic setters own the
 * counts, trace dirty lists and original-state history.
 */
#define _GNU_SOURCE
#include "ppc_machine.h"

#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/* Large maps are backed by an anonymous mapping so freeing them returns the
 * pages to the system; the smaller maps keep calloc's lazy zero pages.  The
 * threshold is the usual glibc mmap threshold. */
#define PPC_BITSET_MMAP_MIN (64u * 1024u)

int ppc_bitset_init(PpcBitSet *set, size_t nbits)
{
    size_t words = ppc_bitset_words(nbits);
    size_t bytes;

    if (words > SIZE_MAX / sizeof(uint64_t)) {
        set->words = NULL;
        set->nbits = 0;
        return -1;
    }
    bytes = words * sizeof(uint64_t);
    if (bytes >= PPC_BITSET_MMAP_MIN) {
        void *map = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED) {
            set->words = NULL;
            set->nbits = 0;
            return -1;
        }
        set->words = map;
    } else {
        set->words = calloc(words == 0 ? 1 : words, sizeof(uint64_t));
        if (set->words == NULL) {
            set->nbits = 0;
            return -1;
        }
    }
    set->nbits = nbits;
    return 0;
}

void ppc_bitset_free(PpcBitSet *set)
{
    size_t bytes = ppc_bitset_words(set->nbits) * sizeof(uint64_t);
    if (set->words != NULL) {
        if (bytes >= PPC_BITSET_MMAP_MIN) {
            (void)munmap(set->words, bytes);
        } else {
            free(set->words);
        }
    }
    set->words = NULL;
    set->nbits = 0;
}

void ppc_bitset_zero(PpcBitSet *set)
{
    size_t words = ppc_bitset_words(set->nbits);
    if (words != 0) {
        memset(set->words, 0, words * sizeof(uint64_t));
    }
}

/* Empty or fully out-of-range requests are no-ops.  A request that starts
 * inside [0, nbits) is shortened to the end; start+count therefore cannot
 * overflow size_t. */
static int clamp_range(const PpcBitSet *set, size_t start, size_t count,
                       size_t *begin, size_t *end)
{
    if (count == 0 || start >= set->nbits) {
        return 0;
    }
    if (count > set->nbits - start) {
        count = set->nbits - start;
    }
    *begin = start;
    *end = start + count;
    return 1;
}

/* Mask for one word of [begin, end).  Shifts of 0..63 are defined; a whole
 * final word (end aligned to 64) keeps its full mask. */
static uint64_t range_word_mask(size_t begin, size_t end, size_t word)
{
    size_t first_word = begin >> 6;
    size_t last_word = (end - 1) >> 6;
    uint64_t mask = ~0ull;

    if (word == first_word) {
        mask &= ~0ull << (begin & 63);
    }
    if (word == last_word) {
        size_t tail = end & 63;
        if (tail != 0) {
            mask &= (1ull << tail) - 1;
        }
    }
    return mask;
}

/* Apply a range and optionally visit every changed bit in ascending order.
 * Returns the number of changed bits. */
static size_t range_apply(PpcBitSet *map, size_t start, size_t count,
                          int add, PpcBitVisitor visit, void *context)
{
    size_t begin;
    size_t end;
    size_t first_word;
    size_t last_word;
    size_t word;
    size_t changed_count = 0;

    if (!clamp_range(map, start, count, &begin, &end)) {
        return 0;
    }
    first_word = begin >> 6;
    last_word = (end - 1) >> 6;
    for (word = first_word; word <= last_word; word++) {
        uint64_t mask = range_word_mask(begin, end, word);
        uint64_t old = map->words[word];
        uint64_t next = add ? (old | mask) : (old & ~mask);
        uint64_t changed = add ? (next & ~old) : (old & ~next);

        if (changed == 0) {
            continue;
        }
        map->words[word] = next;
        changed_count += (size_t)__builtin_popcountll(changed);
        if (visit != NULL) {
            size_t base = word * 64;
            uint64_t bits = changed;
            while (bits != 0) {
                unsigned bit = (unsigned)__builtin_ctzll(bits);
                visit(base + bit, context);
                bits &= bits - 1;
            }
        }
    }
    return changed_count;
}

size_t ppc_bitset_set_range(PpcBitSet *set, size_t start, size_t count)
{
    return range_apply(set, start, count, 1, NULL, NULL);
}

size_t ppc_bitset_clear_range(PpcBitSet *set, size_t start, size_t count)
{
    return range_apply(set, start, count, 0, NULL, NULL);
}

size_t ppc_bitset_set_range_visit(PpcBitSet *set, size_t start, size_t count,
                                  PpcBitVisitor visit, void *context)
{
    return range_apply(set, start, count, 1, visit, context);
}

size_t ppc_bitset_clear_range_visit(PpcBitSet *set, size_t start,
                                    size_t count, PpcBitVisitor visit,
                                    void *context)
{
    return range_apply(set, start, count, 0, visit, context);
}

int ppc_bitset_any_range(const PpcBitSet *set, size_t start, size_t count)
{
    size_t begin;
    size_t end;
    size_t word;

    if (!clamp_range(set, start, count, &begin, &end)) {
        return 0;
    }
    for (word = begin >> 6; word <= (end - 1) >> 6; word++) {
        if ((set->words[word] & range_word_mask(begin, end, word)) != 0) {
            return 1;
        }
    }
    return 0;
}

size_t ppc_bitset_count_range(const PpcBitSet *set, size_t start,
                              size_t count)
{
    size_t begin;
    size_t end;
    size_t word;
    size_t total = 0;

    if (!clamp_range(set, start, count, &begin, &end)) {
        return 0;
    }
    for (word = begin >> 6; word <= (end - 1) >> 6; word++) {
        total += (size_t)__builtin_popcountll(
            set->words[word] & range_word_mask(begin, end, word));
    }
    return total;
}

size_t ppc_bitset_count(const PpcBitSet *set)
{
    return ppc_bitset_count_range(set, 0, set->nbits);
}

size_t ppc_bitset_next(const PpcBitSet *set, size_t from)
{
    size_t word;
    uint64_t bits;

    if (from >= set->nbits) {
        return set->nbits;
    }
    word = from >> 6;
    bits = set->words[word] & (~0ull << (from & 63));
    if (word == (set->nbits - 1) >> 6) {
        size_t tail = set->nbits & 63;
        if (tail != 0) {
            bits &= (1ull << tail) - 1;
        }
    }
    for (;;) {
        if (bits != 0) {
            return word * 64 + (size_t)__builtin_ctzll(bits);
        }
        word++;
        if (word > (set->nbits - 1) >> 6) {
            return set->nbits;
        }
        bits = set->words[word];
        if (word == (set->nbits - 1) >> 6) {
            size_t tail = set->nbits & 63;
            if (tail != 0) {
                bits &= (1ull << tail) - 1;
            }
        }
    }
}

int ppc_bitset_equals(const PpcBitSet *left, const PpcBitSet *right)
{
    size_t words;

    if (left->nbits != right->nbits) {
        return 0;
    }
    words = ppc_bitset_words(left->nbits);
    return words == 0 || memcmp(left->words, right->words,
                               words * sizeof(uint64_t)) == 0;
}
