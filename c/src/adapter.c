#include "ibmi_adapter.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_sha256.h"

static int fail(char *err, size_t err_len, const char *fmt, ...)
{
    if (err != NULL && err_len > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, err_len, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static size_t count_unknown(const uint8_t *unknown, size_t size)
{
    size_t i;
    size_t count = 0;
    for (i = 0; i < size; i++) {
        if (unknown[i] != 0) {
            count++;
        }
    }
    return count;
}

static const uint8_t zero_block[64];

/* Pack the image's byte-per-byte unknown map into the machine's bitset.
 * Every nonzero byte is one unknown bit; words that are entirely zero stay
 * as the calloc'd zero.  Returns the number of unknown bytes. */
static size_t pack_unknown_map(PpcBitSet *map, const uint8_t *bytes,
                               size_t size)
{
    size_t words = ppc_bitset_words(size);
    size_t word;
    size_t count = 0;

    for (word = 0; word < words; word++) {
        size_t base = word * 64;
        size_t limit = size - base < 64 ? size - base : 64;
        uint64_t bits = 0;
        size_t bit;
        if (memcmp(bytes + base, zero_block, limit) != 0) {
            for (bit = 0; bit < limit; bit++) {
                if (bytes[base + bit] != 0) {
                    bits |= 1ull << bit;
                }
            }
        }
        if (bits != 0) {
            map->words[word] = bits;
        }
        count += (size_t)__builtin_popcountll(bits);
    }
    return count;
}

/* Exact logical comparison: every image byte is unknown iff the machine bit
 * is set.  Counts alone cannot prove equality, so this packs one expected
 * word at a time and compares it with the machine's word; the image count is
 * returned for the separate cached-count check. */
static int unknown_map_matches(const PpcBitSet *map, const uint8_t *bytes,
                               size_t size, size_t *image_count)
{
    size_t words = ppc_bitset_words(size);
    size_t word;
    size_t count = 0;

    for (word = 0; word < words; word++) {
        size_t base = word * 64;
        size_t limit = size - base < 64 ? size - base : 64;
        uint64_t bits = 0;
        size_t bit;
        if (memcmp(bytes + base, zero_block, limit) != 0) {
            for (bit = 0; bit < limit; bit++) {
                if (bytes[base + bit] != 0) {
                    bits |= 1ull << bit;
                }
            }
        }
        if (map->words[word] != bits) {
            return 0;
        }
        count += (size_t)__builtin_popcountll(bits);
    }
    *image_count = count;
    return 1;
}

/* The machine arrays come from ppc_machine_init()'s calloc, so they are
 * already zero.  Copy only 64-byte chunks that are not all zero: a 4 MiB
 * image is mostly zero, and writing the zeros again makes one private
 * resident page per 4 KiB of sparse image (measured ~8 MiB extra RSS and
 * ~10 ms of page faults for ADDART).  Returns the number of nonzero bytes
 * when counting is requested. */
static void copy_sparse(uint8_t *dst, const uint8_t *src, size_t size,
                        size_t *count_out)
{
    size_t i = 0;
    size_t count = 0;
    while (i < size) {
        size_t chunk = size - i < sizeof(zero_block) ? size - i
                                                     : sizeof(zero_block);
        if (memcmp(src + i, zero_block, chunk) != 0) {
            size_t j;
            memcpy(dst + i, src + i, chunk);
            if (count_out != NULL) {
                for (j = 0; j < chunk; j++) {
                    if (src[i + j] != 0) {
                        count++;
                    }
                }
            }
        }
        i += chunk;
    }
    if (count_out != NULL) {
        *count_out = count;
    }
}

typedef struct {
    uint8_t *bits;
    size_t nbits;
} BitSet;

static int bitset_init(BitSet *set, size_t nbits, const char *what,
                       char *err, size_t err_len)
{
    set->nbits = nbits;
    set->bits = calloc(nbits / 8 + 1, 1);
    if (set->bits == NULL) {
        return fail(err, err_len, "out of memory verifying %s set", what);
    }
    return 0;
}

static void bitset_free(BitSet *set)
{
    free(set->bits);
    set->bits = NULL;
    set->nbits = 0;
}

static int bitset_get(const BitSet *set, size_t index)
{
    return (set->bits[index / 8] >> (index % 8)) & 1;
}

static void bitset_put(BitSet *set, size_t index)
{
    set->bits[index / 8] |= (uint8_t)(1u << (index % 8));
}

/* Validate a block list into a bitset.  Duplicate entries are rejected so
 * the expected membership is exact. */
static int build_block_bits(BitSet *set, const uint64_t *blocks, size_t n_list,
                            size_t *count, const char *what,
                            char *err, size_t err_len)
{
    size_t i;
    size_t marked = 0;
    for (i = 0; i < n_list; i++) {
        uint64_t block = blocks[i];
        size_t index;
        if ((block & 15u) != 0 || (block >> 4) >= set->nbits) {
            return fail(err, err_len, "%s block 0x%llx is outside the image",
                        what, (unsigned long long)block);
        }
        index = (size_t)(block >> 4);
        if (bitset_get(set, index)) {
            return fail(err, err_len, "duplicate %s block 0x%llx", what,
                        (unsigned long long)block);
        }
        bitset_put(set, index);
        marked++;
    }
    if (count != NULL) {
        *count = marked;
    }
    return 0;
}

/* Validate byte ranges into a bitset; overlapping ranges are allowed and
 * the marked-bit count is the size of the union. */
static int build_range_bits(BitSet *set, const IbmiImageRange *ranges,
                            size_t n_ranges, size_t *count, const char *what,
                            char *err, size_t err_len)
{
    size_t i;
    size_t marked = 0;
    for (i = 0; i < n_ranges; i++) {
        uint64_t at = ranges[i].start;
        uint64_t end = ranges[i].end;
        if (at >= end || end > set->nbits) {
            return fail(err, err_len, "%s range 0x%llx..0x%llx is outside "
                        "the image", what, (unsigned long long)at,
                        (unsigned long long)end);
        }
        while (at < end) {
            if (!bitset_get(set, (size_t)at)) {
                bitset_put(set, (size_t)at);
                marked++;
            }
            at++;
        }
    }
    if (count != NULL) {
        *count = marked;
    }
    return 0;
}

/* Validate a block list and set the corresponding flags.  Duplicate
 * entries are rejected: the machine's own set can then be compared with
 * the image by membership, not by count alone. */
static int build_block_set(uint8_t *flags, size_t n_blocks,
                           const uint64_t *blocks, size_t n_list,
                           size_t *count, const char *what,
                           char *err, size_t err_len)
{
    size_t i;
    size_t marked = 0;
    for (i = 0; i < n_list; i++) {
        uint64_t block = blocks[i];
        size_t index;
        if ((block & 15u) != 0 || (block >> 4) >= n_blocks) {
            return fail(err, err_len, "%s block 0x%llx is outside the image",
                        what, (unsigned long long)block);
        }
        index = (size_t)(block >> 4);
        if (flags[index]) {
            return fail(err, err_len, "duplicate %s block 0x%llx", what,
                        (unsigned long long)block);
        }
        flags[index] = 1;
        marked++;
    }
    if (count != NULL) {
        *count = marked;
    }
    return 0;
}

/* Validate byte ranges and pack them into the machine bitset.  Overlapping
 * ranges are allowed; the caller takes the union count from the bitset. */
static int build_range_map(PpcBitSet *map, size_t size,
                           const IbmiImageRange *ranges, size_t n_ranges,
                           const char *what, char *err, size_t err_len)
{
    size_t i;
    for (i = 0; i < n_ranges; i++) {
        uint64_t at = ranges[i].start;
        uint64_t end = ranges[i].end;
        if (at >= end || end > size) {
            return fail(err, err_len, "%s range 0x%llx..0x%llx is outside "
                        "the image", what, (unsigned long long)at,
                        (unsigned long long)end);
        }
        (void)ppc_bitset_set_range(map, (size_t)at, (size_t)(end - at));
    }
    return 0;
}

static int fill_machine(PpcMachine *machine, const IbmiImageView *view,
                        char *err, size_t err_len)
{
    size_t i;

    if (view->mem == NULL || view->unknown == NULL || view->mem_size == 0) {
        return fail(err, err_len, "image view has no memory");
    }
    if (view->gpr == NULL) {
        return fail(err, err_len, "image view has no GPRs");
    }
    if (view->n_tags != 0 && view->tags == NULL) {
        return fail(err, err_len, "image view has no tag array");
    }
    if (view->n_constants != 0 && view->constants == NULL) {
        return fail(err, err_len, "image view has no system constants");
    }
    if (view->program_name == NULL || view->program_kind == NULL
            || view->object_sha256 == NULL) {
        return fail(err, err_len, "image view has no program identity");
    }
    if (view->xer_unknown_mask & view->xer_unmodelled_mask) {
        return fail(err, err_len, "XER bit is both unknown and unmodelled");
    }

    copy_sparse(machine->mem, view->mem, view->mem_size, NULL);
    machine->unknown_mem_count = pack_unknown_map(&machine->unknown_mem,
                                                  view->unknown,
                                                  view->mem_size);

    for (i = 0; i < view->n_tags; i++) {
        uint64_t block = view->tags[i].block;
        size_t index;
        if ((block & 15u) != 0) {
            return fail(err, err_len, "tag block 0x%llx is not 16-byte "
                        "aligned", (unsigned long long)block);
        }
        index = (size_t)(block >> 4);
        if (index >= machine->n_blocks) {
            return fail(err, err_len, "tag block 0x%llx is outside the image",
                        (unsigned long long)block);
        }
        if (machine->tag_known[index]) {
            return fail(err, err_len, "duplicate tag for block 0x%llx",
                        (unsigned long long)block);
        }
        machine->tag_known[index] = 1;
        machine->mem_tags[index] = view->tags[i].tag;
    }

    if (build_block_set(machine->unknown_tags, machine->n_blocks,
                        view->unknown_tag_blocks, view->n_unknown_tags,
                        &machine->unknown_tags_count, "unknown tag",
                        err, err_len) != 0) {
        return -1;
    }
    if (build_range_map(&machine->prot, machine->mem_size, view->protected,
                        view->n_protected, "protected", err, err_len) != 0) {
        return -1;
    }
    machine->prot_count = ppc_bitset_count(&machine->prot);
    if (build_block_set(machine->opaque, machine->n_blocks,
                        view->opaque_blocks, view->n_opaque,
                        &machine->opaque_count, "opaque", err, err_len) != 0) {
        return -1;
    }

    memcpy(machine->gpr, view->gpr, 32 * sizeof(uint64_t));
    memset(machine->partial, 0, sizeof(machine->partial));
    memset(machine->sysconst_src, 0, sizeof(machine->sysconst_src));
    machine->lr = view->lr;
    machine->ctr = view->ctr;
    memset(machine->cr, 0, sizeof(machine->cr));
    machine->cr_unknown = (uint16_t)(view->cr_unknown_mask & 0xFFu);
    machine->cr_so_unknown = (uint16_t)(view->cr_so_unknown_mask & 0xFFu);

    machine->xer_so = 0;
    machine->xer_ov = 0;
    machine->fxcc = 0;
    machine->xer_41 = 0;
    machine->xer_type = 0;
    machine->xer_tag = 0;
    machine->ca = (view->xer_unmodelled_mask >> (34 - 32)) & 1u ? -1 : 0;
    machine->oc = (view->xer_unmodelled_mask >> (35 - 32)) & 1u ? -1 : 0;
    machine->ds = (view->xer_unmodelled_mask >> (40 - 32)) & 1u ? -1 : 0;
    machine->xer_unknown = (uint16_t)(view->xer_unknown_mask & 0xFFFu);

    machine->n_sysconst = view->n_constants;
    if (view->n_constants != 0) {
        machine->sysconst = calloc(view->n_constants,
                                   sizeof(*machine->sysconst));
        if (machine->sysconst == NULL) {
            return fail(err, err_len, "out of memory for system constants");
        }
        for (i = 0; i < view->n_constants; i++) {
            machine->sysconst[i].address = view->constants[i].address;
            machine->sysconst[i].value = view->constants[i].value;
            machine->sysconst[i].mask = view->constants[i].mask;
        }
        ppc_sysconst_apply_bounds_all(machine->sysconst, machine->n_sysconst);
    }

    if (view->n_boundaries != 0) {
        machine->stubs = calloc(view->n_boundaries, sizeof(*machine->stubs));
        if (machine->stubs == NULL) {
            return fail(err, err_len, "out of memory for runtime boundaries");
        }
        machine->n_stubs = view->n_boundaries;
        for (i = 0; i < view->n_boundaries; i++) {
            const IbmiImageBoundary *boundary = &view->boundaries[i];
            PpcStub *stub = &machine->stubs[i];
            stub->site = boundary->address;
            stub->word = boundary->word;
            stub->kind = boundary->kind;
            stub->rule = -1;
            if (stub->kind == PPC_STUB_COMPILER_HELPER) {
                stub->helper_copy = (boundary->word == 0x4b800c43u
                                     || boundary->word == 0x4b800c33u);
                stub->max_len = 1048576u;
            }
            snprintf(stub->name, sizeof(stub->name), "%s", boundary->name);
            snprintf(stub->label, sizeof(stub->label), "%s", boundary->name);
        }
    }

    machine->tag_reg_known = view->tag_reg_known;
    machine->tag_reg = view->tag_reg_known ? view->tag_reg : 0;
    machine->image_build_allocations = view->build_allocations;
    machine->image_build_peak_storage_bytes = view->build_peak_storage_bytes;
    machine->static_base = view->static_base;
    machine->code_base = view->code_base;
    machine->pc = view->entry_pc;
    for (i = 0; i < view->n_load_spans; i++) {
        const IbmiImageRange *span = &view->load_spans[i];
        uint64_t length;
        if (span->end <= span->start) {
            continue;
        }
        length = span->end - span->start;
        if (ppc_machine_add_owned_span(machine, span->start, length) != 0) {
            return fail(err, err_len, "image: too many ownership spans");
        }
    }
    if (view->static_page_end > view->static_base
            && ppc_machine_add_owned_span(machine, view->static_base,
                                          view->static_page_end
                                          - view->static_base) != 0) {
        return fail(err, err_len, "image: too many ownership spans");
    }

    snprintf(machine->program_name, sizeof(machine->program_name), "%s",
             view->program_name);
    snprintf(machine->program_kind, sizeof(machine->program_kind), "%s",
             view->program_kind);
    return 0;
}

typedef struct {
    const char *name;
    uint64_t actual;
    uint64_t expected;
} ScalarCheck;

static int verify_scalars(const ScalarCheck *checks, size_t n_checks,
                          char *err, size_t err_len)
{
    size_t i;
    for (i = 0; i < n_checks; i++) {
        if (checks[i].actual != checks[i].expected) {
            return fail(err, err_len, "%s 0x%llx != image 0x%llx",
                        checks[i].name,
                        (unsigned long long)checks[i].actual,
                        (unsigned long long)checks[i].expected);
        }
    }
    return 0;
}

typedef struct {
    const char *name;
    const uint8_t *actual;
    size_t actual_count;
    const uint64_t *blocks;
    size_t n_blocks;
} BlockSetCheck;

/* Compare each machine block set with the exact set named by the image:
 * same members in the same blocks, and a consistent cached count.  The
 * expected set is a bitset (8x smaller than the byte set the machine
 * keeps); equality follows from equal counts plus every expected member
 * being marked, so no image-sized second byte array is needed. */
static int verify_block_sets(const BlockSetCheck *checks, size_t n_checks,
                             size_t n_blocks, char *err, size_t err_len)
{
    size_t i;
    for (i = 0; i < n_checks; i++) {
        const BlockSetCheck *check = &checks[i];
        BitSet expected = {NULL, 0};
        size_t expected_count = 0;
        size_t marked;
        int result = bitset_init(&expected, n_blocks == 0 ? 1 : n_blocks,
                                 check->name, err, err_len);
        if (result != 0) {
            return -1;
        }
        result = build_block_bits(&expected, check->blocks, check->n_blocks,
                                  &expected_count, check->name, err, err_len);
        if (result == 0 && check->actual_count != expected_count) {
            result = fail(err, err_len, "%s count %zu != image %zu",
                          check->name, check->actual_count, expected_count);
        }
        marked = count_unknown(check->actual, n_blocks);
        if (result == 0 && marked != expected_count) {
            result = fail(err, err_len, "%s set has %zu members, image %zu",
                          check->name, marked, expected_count);
        }
        for (marked = 0; result == 0 && marked < check->n_blocks; marked++) {
            size_t block = (size_t)(check->blocks[marked] >> 4);
            if (check->actual[block] != 1) {
                result = fail(err, err_len,
                              "%s set is missing image block 0x%llx",
                              check->name,
                              (unsigned long long)check->blocks[marked]);
            }
        }
        bitset_free(&expected);
        if (result != 0) {
            return -1;
        }
    }
    return 0;
}

static int verify_protected(const PpcMachine *machine,
                            const IbmiImageView *view,
                            char *err, size_t err_len)
{
    BitSet expected = {NULL, 0};
    size_t expected_count = 0;
    size_t marked;
    int result = bitset_init(&expected, machine->mem_size == 0
                                         ? 1 : machine->mem_size,
                             "protected", err, err_len);
    if (result != 0) {
        return -1;
    }
    result = build_range_bits(&expected, view->protected, view->n_protected,
                              &expected_count, "protected", err, err_len);
    if (result == 0 && machine->prot_count != expected_count) {
        result = fail(err, err_len, "protected byte count %zu != image %zu",
                      machine->prot_count, expected_count);
    }
    marked = ppc_bitset_count(&machine->prot);
    if (result == 0 && marked != expected_count) {
        result = fail(err, err_len, "protected set has %zu bytes, image %zu",
                      marked, expected_count);
    }
    for (marked = 0; result == 0 && marked < view->n_protected; marked++) {
        uint64_t at = view->protected[marked].start;
        while (at < view->protected[marked].end) {
            if (!ppc_bitset_test(&machine->prot, (size_t)at)) {
                result = fail(err, err_len, "protected byte 0x%llx is "
                              "missing from the image", (unsigned long long)at);
                break;
            }
            at++;
        }
    }
    bitset_free(&expected);
    return result;
}

static uint64_t nullable_field(uint64_t mask, unsigned bit)
{
    return (uint64_t)(int64_t)(((mask >> bit) & 1u) ? -1 : 0);
}

int ibmi_machine_matches_image(const IbmiMachineOwner *owner,
                               const IbmiImageView *view,
                               char *err, size_t err_len)
{
    const PpcMachine *machine = &owner->machine;
    char digest[65];
    size_t i;

    if (!owner->initialized) {
        return fail(err, err_len, "machine owner is not initialized");
    }
    if (machine->mem_size != view->mem_size) {
        return fail(err, err_len, "memory size %zu != image %zu",
                    machine->mem_size, view->mem_size);
    }
    if (memcmp(machine->mem, view->mem, view->mem_size) != 0) {
        return fail(err, err_len, "memory bytes differ from the image");
    }
    sha256_hex(machine->mem, machine->mem_size, digest);
    if (strcmp(digest, view->mem_sha256) != 0) {
        return fail(err, err_len, "memory sha256 %s != image %s", digest,
                    view->mem_sha256);
    }
    {
        size_t image_unknown = 0;
        if (!unknown_map_matches(&machine->unknown_mem, view->unknown,
                                 view->mem_size, &image_unknown)) {
            return fail(err, err_len,
                        "unknown-memory map differs from the image");
        }
        if (machine->unknown_mem_count != image_unknown) {
            return fail(err, err_len,
                        "unknown-memory count %zu != image %zu",
                        machine->unknown_mem_count, image_unknown);
        }
    }
    {
        size_t known = 0;
        for (i = 0; i < machine->n_blocks; i++) {
            if (machine->tag_known[i]) {
                known++;
            }
        }
        if (known != view->n_tags) {
            return fail(err, err_len, "known tag count %zu != image %zu",
                        known, view->n_tags);
        }
    }
    for (i = 0; i < view->n_tags; i++) {
        size_t index = (size_t)(view->tags[i].block >> 4);
        if (index >= machine->n_blocks
                || !machine->tag_known[index]
                || machine->mem_tags[index] != view->tags[i].tag) {
            return fail(err, err_len, "tag at block 0x%llx differs",
                        (unsigned long long)view->tags[i].block);
        }
    }
    {
        const BlockSetCheck block_sets[] = {
            {"unknown tag", machine->unknown_tags,
             machine->unknown_tags_count, view->unknown_tag_blocks,
             view->n_unknown_tags},
            {"opaque", machine->opaque, machine->opaque_count,
             view->opaque_blocks, view->n_opaque},
        };
        if (verify_block_sets(block_sets,
                              sizeof(block_sets) / sizeof(block_sets[0]),
                              machine->n_blocks, err, err_len) != 0) {
            return -1;
        }
    }
    if (verify_protected(machine, view, err, err_len) != 0) {
        return -1;
    }
    if (memcmp(machine->gpr, view->gpr, 32 * sizeof(uint64_t)) != 0) {
        return fail(err, err_len, "GPRs differ from the image");
    }
    for (i = 0; i < 32; i++) {
        if (machine->partial[i] != 0) {
            return fail(err, err_len, "GPR r%zu has a nonzero unknown mask",
                        i);
        }
    }
    {
        const ScalarCheck scalars[] = {
            {"LR", machine->lr, view->lr},
            {"CTR", machine->ctr, view->ctr},
            {"CR unknown mask", machine->cr_unknown,
             view->cr_unknown_mask & 0xFFu},
            {"CR SO unknown mask", machine->cr_so_unknown,
             view->cr_so_unknown_mask & 0xFFu},
            {"XER unknown mask", machine->xer_unknown,
             view->xer_unknown_mask & 0xFFFu},
            {"XER CA", (uint64_t)(int64_t)machine->ca,
             nullable_field(view->xer_unmodelled_mask, 2)},
            {"XER OC", (uint64_t)(int64_t)machine->oc,
             nullable_field(view->xer_unmodelled_mask, 3)},
            {"XER DS", (uint64_t)(int64_t)machine->ds,
             nullable_field(view->xer_unmodelled_mask, 8)},
            {"static base", machine->static_base, view->static_base},
            {"code base", machine->code_base, view->code_base},
            {"pc", machine->pc, view->entry_pc},
            {"tag register known", (uint64_t)machine->tag_reg_known,
             (uint64_t)view->tag_reg_known},
            {"tag register", machine->tag_reg,
             view->tag_reg_known ? view->tag_reg : 0},
        };
        if (verify_scalars(scalars,
                           sizeof(scalars) / sizeof(scalars[0]),
                           err, err_len) != 0) {
            return -1;
        }
    }
    for (i = 0; i < 8; i++) {
        if (machine->cr[i] != 0) {
            return fail(err, err_len, "CR field %zu is not zero", i);
        }
    }
    {
        const ScalarCheck defaults[] = {
            {"XER SO", machine->xer_so, 0},
            {"XER OV", machine->xer_ov, 0},
            {"FXCC", machine->fxcc, 0},
            {"XER bit 41", machine->xer_41, 0},
            {"XER type", machine->xer_type, 0},
            {"XER tag", machine->xer_tag, 0},
            {"steps", machine->steps, 0},
            {"halted", (uint64_t)machine->halted, 0},
            {"unknown count", machine->unknown_count, 0},
            {"load count", machine->load_count, 0},
            {"store count", machine->store_count, 0},
            {"branch count", machine->branch_count, 0},
            {"opcode count entries", (uint64_t)machine->n_opcode_counts, 0},
            {"stub count entries", (uint64_t)machine->n_stub_counts, 0},
            {"call count", (uint64_t)machine->n_calls, 0},
        };
        if (verify_scalars(defaults,
                           sizeof(defaults) / sizeof(defaults[0]),
                           err, err_len) != 0) {
            return -1;
        }
    }
    if (machine->n_sysconst != view->n_constants) {
        return fail(err, err_len, "system constant count %zu != image %zu",
                    machine->n_sysconst, view->n_constants);
    }
    for (i = 0; i < view->n_constants; i++) {
        if (machine->sysconst[i].address != view->constants[i].address
                || machine->sysconst[i].value != view->constants[i].value
                || machine->sysconst[i].mask != view->constants[i].mask) {
            return fail(err, err_len, "system constant %zu differs", i);
        }
    }
    if (strcmp(machine->program_name, view->program_name) != 0
            || strcmp(machine->program_kind, view->program_kind) != 0) {
        return fail(err, err_len, "program identity differs from the image");
    }
    return 0;
}

int ibmi_machine_from_image_deferred(IbmiMachineOwner *owner,
                                     const IbmiImageView *view,
                                     char *err, size_t err_len)
{
    if (owner == NULL || view == NULL) {
        return fail(err, err_len, "missing machine owner or image view");
    }
    memset(owner, 0, sizeof(*owner));
    if (view->mem_size == 0) {
        return fail(err, err_len, "image has no memory");
    }
    ppc_machine_init(&owner->machine, view->mem_size);
    owner->initialized = 1;
    if (fill_machine(&owner->machine, view, err, err_len) != 0) {
        ibmi_machine_cleanup(owner);
        return -1;
    }
    return 0;
}

int ibmi_machine_from_image(IbmiMachineOwner *owner,
                            const IbmiImageView *view,
                            char *err, size_t err_len)
{
    if (ibmi_machine_from_image_deferred(owner, view, err, err_len) != 0) {
        return -1;
    }
    if (ibmi_machine_matches_image(owner, view, err, err_len) != 0) {
        ibmi_machine_cleanup(owner);
        return -1;
    }
    return 0;
}

void ibmi_machine_cleanup(IbmiMachineOwner *owner)
{
    if (owner == NULL || !owner->initialized) {
        return;
    }
    ppc_machine_free(&owner->machine);
    owner->initialized = 0;
}
