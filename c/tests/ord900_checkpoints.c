/* Compare native ORD900Y checkpoint dumps with the C run's mapped static.
 *
 * The native dumps are the probe's 16 KiB static window (r30 = tag+0x170).
 * The probe's static layout is not ORD900's absolute layout, so this gate
 * compares the fields the task mapped in report §3, not a uniform 16 KiB
 * copy:
 *
 *   native 0x180 +0x18 -> ORD900 static 0x010 +0x18  IN value buffer
 *   native 0x240 +0x04 -> ORD900 static 0x0D0 +0x04  ORID work field
 *   native 0x900 +0x64 -> ORD900 static 0x760 +0x64  data-area descriptor A
 *   native 0x1030 +0xD0 -> ORD900 static 0x2F0 +0xD0 ORDER1 FCB (status at +0xB4)
 *
 * The whole descriptor A is mapped, not only its digits/type/lock and
 * name: its 20-byte resolved name/library copy at +0x2A is the span that
 * IN *LOCK changes, and every other C-known descriptor byte is compared
 * too.  Within each field, every byte the C state knows is compared with
 * the native byte.  Native-known/C-unknown bytes are reported as ranges; a
 * mismatch is a failure.  Pointer/handle bytes (descriptor +0x0..+0xF and
 * FCB +0x90..+0x9F) are not byte-comparable across the native and
 * emulator pointer spaces and are reported as pointer-skipped.
 *
 * The C state is folded from the entry image through the trace up to the
 * matching checkpoint.  Raw mem_writes always carry the value; knownness is
 * tracked separately from the step's unknown delta, so a byte written while
 * unknown that becomes known later with no new write folds to the raw write
 * (exercised by the built-in self-test before every run).
 *   901  step before _QRNX_DB_SETLL   (post-OPEN, pre-SETGT)
 *   902  step before _QRNX_DB_READP   (post-SETGT, pre-READP)
 *   903  step before scv@0x433c       (post-READP, pre-IN)
 *   904  scv@0x433c step              (post-IN *LOCK)
 *   905  first _QRNX_CLOSE step       (post-CLOSE)
 *
 * Usage:
 *   ord900_checkpoints --image-json FILE --image-bin FILE --trace FILE
 *       --native DIR --case A|B|C
 *   ord900_checkpoints --self-test
 * The native directory has 901.bin .. 905.bin, each 16384 bytes.
 */
#include "ppc_json.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STATIC_BASE 0x9200u
#define STATIC_SIZE 16384u

static void fail(const char *msg)
{
    fprintf(stderr, "ord900-checkpoints: %s\n", msg);
    exit(1);
}

static void *xmalloc(size_t size)
{
    void *ptr = malloc(size == 0 ? 1 : size);
    if (ptr == NULL) {
        fail("out of memory");
    }
    return ptr;
}

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *data;

    if (file == NULL) {
        fprintf(stderr, "ord900-checkpoints: cannot open %s\n", path);
        exit(1);
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        fail("cannot size input");
    }
    if ((unsigned long)length > (64u << 20)) {
        fclose(file);
        fail("input too large");
    }
    data = xmalloc((size_t)length + 1);
    if ((size_t)length != 0
            && fread(data, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        free(data);
        fail("cannot read input");
    }
    fclose(file);
    data[length] = '\0';
    *size = (size_t)length;
    return data;
}

static Json *parse_file(const char *path)
{
    size_t size = 0;
    uint8_t *text = read_file(path, &size);
    char error[256];
    Json *doc = json_parse((char *)text, size, error, sizeof(error));
    free(text);
    if (doc == NULL) {
        fprintf(stderr, "ord900-checkpoints: %s: %s\n", path, error);
        exit(1);
    }
    return doc;
}

static int parse_hex_u64(const char *text, uint64_t *out)
{
    uint64_t value = 0;
    size_t i;
    if (text == NULL || text[0] == '\0') {
        return -1;
    }
    for (i = 0; text[i] != '\0'; i++) {
        int digit;
        if (text[i] >= '0' && text[i] <= '9') {
            digit = text[i] - '0';
        } else if (text[i] >= 'a' && text[i] <= 'f') {
            digit = text[i] - 'a' + 10;
        } else if (text[i] >= 'A' && text[i] <= 'F') {
            digit = text[i] - 'A' + 10;
        } else {
            return -1;
        }
        if (value > (UINT64_MAX >> 4)) {
            return -1;
        }
        value = (value << 4) | (uint64_t)digit;
    }
    *out = value;
    return 0;
}

static int addr_value(Json *addr, uint64_t *out)
{
    const char *text;
    const char *hex;
    if (addr == NULL) {
        return -1;
    }
    text = json_object_string(addr, "value", NULL);
    if (text == NULL) {
        return -1;
    }
    hex = text;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
        hex += 2;
    }
    return parse_hex_u64(hex, out);
}

typedef struct {
    uint8_t *mem;
    uint8_t *unknown;
    size_t size;
} Image;

static void image_init(Image *image, size_t size)
{
    image->size = size;
    image->mem = xmalloc(size);
    image->unknown = xmalloc(size);
    memset(image->mem, 0, size);
    memset(image->unknown, 1, size);
}

static void image_free(Image *image)
{
    free(image->mem);
    free(image->unknown);
    image->mem = NULL;
    image->unknown = NULL;
    image->size = 0;
}

static void image_copy(Image *dst, const Image *src)
{
    if (dst->size != src->size) {
        fail("image size mismatch");
    }
    memcpy(dst->mem, src->mem, src->size);
    memcpy(dst->unknown, src->unknown, src->size);
}

static void mark_unknown(Image *image, uint64_t start, uint64_t end)
{
    uint64_t i;
    if (start > image->size) {
        return;
    }
    if (end > image->size) {
        end = image->size;
    }
    for (i = start; i < end; i++) {
        /* Keep the last raw value: a later unknown_removed makes the byte
         * known again with no new write, and that fold must not rebuild it
         * from a zeroed stale cell. */
        image->unknown[i] = 1;
    }
}

static void mark_known(Image *image, uint64_t start, uint64_t end)
{
    uint64_t i;
    if (start > image->size) {
        return;
    }
    if (end > image->size) {
        end = image->size;
    }
    for (i = start; i < end; i++) {
        image->unknown[i] = 0;
    }
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void load_segments(Image *image, Json *image_json, const uint8_t *bin,
                          size_t bin_size)
{
    Json *memory = json_object_get(image_json, "memory");
    Json *segments;
    Json *unknown;
    size_t i;
    size_t mem_size;

    if (memory == NULL) {
        fail("image json has no memory");
    }
    mem_size = (size_t)json_object_number(memory, "size", 0);
    if (mem_size == 0) {
        fail("image json has no memory.size");
    }
    image_init(image, mem_size);
    memset(image->unknown, 0, mem_size);

    segments = json_object_get(memory, "segments");
    if (segments == NULL) {
        fail("image json has no segments");
    }
    for (i = 0; i < json_array_size(segments); i++) {
        Json *seg = json_array_get(segments, i);
        uint64_t start = 0;
        int64_t bin_offset = json_object_number(seg, "bin_offset", -1);
        int64_t length = json_object_number(seg, "length", -1);

        if (addr_value(json_object_get(seg, "start"), &start) != 0
                || bin_offset < 0 || length <= 0) {
            fail("bad image segment");
        }
        if ((uint64_t)bin_offset + (uint64_t)length > bin_size) {
            fail("segment overruns image bin");
        }
        if (start + (uint64_t)length > image->size) {
            fail("segment overruns memory size");
        }
        memcpy(image->mem + start, bin + (size_t)bin_offset, (size_t)length);
    }

    unknown = json_object_get(memory, "unknown_ranges");
    if (unknown == NULL) {
        fail("image json has no unknown_ranges");
    }
    for (i = 0; i < json_array_size(unknown); i++) {
        Json *range = json_array_get(unknown, i);
        uint64_t start = 0;
        uint64_t end = 0;
        if (addr_value(json_object_get(range, "start"), &start) != 0
                || addr_value(json_object_get(range, "end"), &end) != 0) {
            fail("bad unknown range");
        }
        mark_unknown(image, start, end);
    }
}

static void apply_range_list(Image *image, Json *list, int make_unknown);

static void apply_start_state(Image *image, const uint8_t *start,
                              size_t start_size)
{
    size_t i;
    if (start_size != 2 * STATIC_SIZE) {
        fail("static-start image is not 16384 bytes plus a mask");
    }
    memcpy(image->mem + STATIC_BASE, start, STATIC_SIZE);
    for (i = 0; i < STATIC_SIZE; i++) {
        image->unknown[STATIC_BASE + i] = start[STATIC_SIZE + i] ? 1 : 0;
    }
}

static void apply_range_list(Image *image, Json *list, int make_unknown)
{
    size_t i;
    if (list == NULL) {
        return;
    }
    for (i = 0; i < json_array_size(list); i++) {
        Json *range = json_array_get(list, i);
        uint64_t start = 0;
        uint64_t end = 0;
        if (addr_value(json_object_get(range, "start"), &start) != 0
                || addr_value(json_object_get(range, "end"), &end) != 0) {
            fail("bad trace unknown range");
        }
        if (make_unknown) {
            mark_unknown(image, start, end);
        } else {
            mark_known(image, start, end);
        }
    }
}

static void write_hex(Image *image, uint64_t start, const char *hex)
{
    size_t i;
    size_t n;

    if (hex == NULL) {
        return;
    }
    n = strlen(hex);
    if ((n % 2) != 0) {
        fail("odd hex write");
    }
    for (i = 0; i < n; i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        uint64_t addr = start + i / 2;
        if (hi < 0 || lo < 0) {
            fail("bad hex write");
        }
        if (addr >= image->size) {
            fail("write outside image");
        }
        /* The trace's mem_write is the raw byte the memory holds after the
         * step, even when the byte stays unknown.  Value and knownness are
         * tracked separately: only the step's unknown delta changes
         * knownness, so a byte that becomes known later with no new write
         * folds to this raw write rather than to a stale value. */
        image->mem[addr] = (uint8_t)((hi << 4) | lo);
    }
}

static void apply_step(Image *image, Json *step)
{
    Json *after = json_object_get(step, "after");
    Json *writes;
    size_t j;

    if (after == NULL) {
        return;
    }
    /* Apply every raw write first.  write_hex() never changes knownness;
     * the step's unknown delta is the only knownness source, so a byte
     * written while unknown keeps the raw value for a later
     * unknown_removed with no new write. */
    writes = json_object_get(after, "mem_writes");
    if (writes != NULL) {
        for (j = 0; j < json_array_size(writes); j++) {
            Json *write = json_array_get(writes, j);
            uint64_t start = 0;
            const char *hex = json_object_string(write, "hex", NULL);
            if (addr_value(json_object_get(write, "start"), &start) != 0) {
                fail("bad mem_write start");
            }
            write_hex(image, start, hex);
        }
    }
    apply_range_list(image, json_object_get(after, "unknown_added"), 1);
    apply_range_list(image, json_object_get(after, "unknown_removed"), 0);
}

/* Fold the trace through the step whose index is <= target.  Steps are in
 * trace order and index order. */
static void fold_until(Image *image, Json *trace, uint64_t target)
{
    Json *steps = json_object_get(trace, "steps");
    size_t i;
    if (steps == NULL) {
        fail("trace has no steps");
    }
    for (i = 0; i < json_array_size(steps); i++) {
        Json *step = json_array_get(steps, i);
        int64_t index = json_object_number(step, "index", -1);
        if (index < 0) {
            fail("trace step has no index");
        }
        if ((uint64_t)index > target) {
            break;
        }
        apply_step(image, step);
    }
}

typedef struct {
    const char *name;
    const char *trace;
    uint64_t addr;
    int want_unknown;
    uint8_t want_value;
} FoldRow;

/* Fold rows for this checkpoint folder.  The row the review found: a raw
 * write while the byte is unknown must survive; when a later step makes
 * the byte known with no new write, the folded value is that raw write,
 * not a zero left by mark_unknown(). */
static const FoldRow fold_rows[] = {
    {
        "write while unknown, then known with no new write",
        "{\"steps\":["
        "{\"index\":0,\"after\":{\"mem_writes\":[{\"hex\":\"a5\","
        "\"start\":{\"value\":\"0x0002\"}}],\"unknown_added\":[],"
        "\"unknown_removed\":[]}},"
        "{\"index\":1,\"after\":{\"mem_writes\":[],\"unknown_added\":[],"
        "\"unknown_removed\":[{\"start\":{\"value\":\"0x0002\"},"
        "\"end\":{\"value\":\"0x0003\"}}]}}"
        "]}",
        0x0002u, 0, 0xa5
    },
    {
        "write while unknown, stays unknown",
        "{\"steps\":["
        "{\"index\":0,\"after\":{\"mem_writes\":[{\"hex\":\"5a\","
        "\"start\":{\"value\":\"0x0003\"}}],\"unknown_added\":[],"
        "\"unknown_removed\":[]}}"
        "]}",
        0x0003u, 1, 0x5a
    },
    {
        "raw write, unknown, then known with no new write",
        "{\"steps\":["
        "{\"index\":0,\"after\":{\"mem_writes\":[{\"hex\":\"3c\","
        "\"start\":{\"value\":\"0x0001\"}}],\"unknown_added\":[],"
        "\"unknown_removed\":[]}},"
        "{\"index\":1,\"after\":{\"mem_writes\":[],\"unknown_added\":["
        "{\"start\":{\"value\":\"0x0001\"},\"end\":{\"value\":\"0x0002\"}}],"
        "\"unknown_removed\":[]}},"
        "{\"index\":2,\"after\":{\"mem_writes\":[],\"unknown_added\":[],"
        "\"unknown_removed\":[{\"start\":{\"value\":\"0x0001\"},"
        "\"end\":{\"value\":\"0x0002\"}}]}}"
        "]}",
        0x0001u, 0, 0x3c
    }
};

static int run_self_test(void)
{
    size_t r;
    for (r = 0; r < sizeof(fold_rows) / sizeof(fold_rows[0]); r++) {
        const FoldRow *row = &fold_rows[r];
        Image image;
        Json *trace;
        char text[1024];
        char error[256];
        size_t length = strlen(row->trace);

        if (length + 1 > sizeof(text)) {
            fail("self-test trace is too long");
        }
        memcpy(text, row->trace, length + 1);
        image_init(&image, 4);
        trace = json_parse(text, length, error, sizeof(error));
        if (trace == NULL) {
            fprintf(stderr, "ord900-checkpoints: self-test '%s': %s\n",
                    row->name, error);
            image_free(&image);
            return 1;
        }
        fold_until(&image, trace, (uint64_t)-1);
        json_free(trace);
        if (image.unknown[row->addr] != row->want_unknown
                || image.mem[row->addr] != row->want_value) {
            fprintf(stderr, "ord900-checkpoints: self-test '%s': mem=%02x "
                    "unknown=%d, want mem=%02x unknown=%d\n", row->name,
                    image.mem[row->addr], image.unknown[row->addr],
                    row->want_value, row->want_unknown);
            image_free(&image);
            return 1;
        }
        printf("ord900-checkpoints self-test: %s: mem=%02x unknown=%d\n",
               row->name, image.mem[row->addr], image.unknown[row->addr]);
        image_free(&image);
    }
    printf("ord900-checkpoints self-test: PASS (%zu rows)\n",
           sizeof(fold_rows) / sizeof(fold_rows[0]));
    return 0;
}

static int find_boundary(Json *trace, const char *name, uint64_t *out)
{
    Json *steps = json_object_get(trace, "steps");
    size_t i;
    if (steps == NULL) {
        fail("trace has no steps");
    }
    for (i = 0; i < json_array_size(steps); i++) {
        Json *step = json_array_get(steps, i);
        const char *kind = json_object_string(step, "kind", NULL);
        const char *step_name = json_object_string(step, "name", NULL);
        if (kind != NULL && step_name != NULL
                && strcmp(kind, "boundary") == 0
                && strcmp(step_name, name) == 0) {
            int64_t index = json_object_number(step, "index", -1);
            if (index < 0) {
                fail("boundary step has no index");
            }
            *out = (uint64_t)index;
            return 0;
        }
    }
    return -1;
}

typedef struct {
    const char *name;
    uint32_t native;
    uint32_t stat;
    uint32_t length;
    uint32_t skip_start; /* pointer/handle bytes, not byte-comparable */
    uint32_t skip_end;
} Field;

static const Field fields[] = {
    {"IN value buffer", 0x180u, 0x010u, 0x18u, 0u, 0u},
    {"ORID work field", 0x240u, 0x0D0u, 0x04u, 0u, 0u},
    /* The whole descriptor A (dump 0x900 = ORD900 static+0x760): tagged
     * value pointer, digits/decimals/type/lock, the resolved name/library
     * copy at +0x2A, and the qualified name/library at +0x50.
     * Descriptor A+0x0..+0xF is the tagged value pointer; its handle is
     * emulator-owned and not byte-comparable with the native pointer. */
    {"data-area descriptor A", 0x900u, 0x760u, 0x64u, 0x00u, 0x10u},
    /* FCB+0x90..+0x9F is a tagged pointer/handle the emulator writes; the
     * native probe's block has spaces there.  Pointer bytes are not
     * comparable across the native and emulator pointer spaces. */
    {"ORDER1 FCB", 0x1030u, 0x2F0u, 0xD0u, 0x90u, 0xA0u}
};

typedef struct {
    int id;
    const char *boundary;
    int before;
    const char *what;
} Checkpoint;

static const Checkpoint checkpoints[] = {
    {901, "_QRNX_DB_SETLL", 1, "post-OPEN, pre-SETGT"},
    {902, "_QRNX_DB_READP", 1, "post-SETGT, pre-READP"},
    {903, "scv@0x433c", 1, "post-READP, pre-IN"},
    {904, "scv@0x433c", 0, "post-IN *LOCK"},
    {905, "_QRNX_CLOSE", 0, "post-CLOSE"}
};

static int field_contains(uint64_t stat, uint64_t length, uint64_t addr)
{
    uint64_t start = STATIC_BASE + stat;
    return addr >= start && addr < start + length;
}

static int c_known_unmapped(const Image *image)
{
    uint64_t addr;
    int count = 0;
    int shown = 0;
    uint64_t run_start = 0;
    int in_run = 0;
    for (addr = STATIC_BASE; addr < STATIC_BASE + STATIC_SIZE; addr++) {
        size_t i;
        int mapped = 0;
        if (image->unknown[addr]) {
            if (in_run && shown < 20) {
                printf("  c-known-unmapped static+0x%llx..+0x%llx\n",
                       (unsigned long long)(run_start - STATIC_BASE),
                       (unsigned long long)(addr - STATIC_BASE - 1));
                shown++;
            }
            in_run = 0;
            continue;
        }
        for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            if (field_contains(fields[i].stat, fields[i].length, addr)) {
                mapped = 1;
                break;
            }
        }
        if (!mapped) {
            if (!in_run) {
                run_start = addr;
                in_run = 1;
            }
            count++;
        } else if (in_run) {
            if (shown < 20) {
                printf("  c-known-unmapped static+0x%llx..+0x%llx\n",
                       (unsigned long long)(run_start - STATIC_BASE),
                       (unsigned long long)(addr - STATIC_BASE - 1));
                shown++;
            }
            in_run = 0;
        }
    }
    if (in_run && shown < 20) {
        printf("  c-known-unmapped static+0x%llx..+0x%llx\n",
               (unsigned long long)(run_start - STATIC_BASE),
               (unsigned long long)(STATIC_SIZE - 1));
    }
    return count;
}

/* Finding 2 proof: the activation init_entries, not OPEN, must supply the
 * two descriptor fields before IN.  At 901 (post-OPEN, pre-SETGT) the C
 * static must already know both fields and equal native 901. */
static int check_init_descriptor(const Image *image, const uint8_t *native)
{
    static const struct {
        const char *what;
        uint32_t stat;
        uint32_t native;
        uint32_t length;
    } parts[] = {
        {"digits/type", 0x780u, 0x920u, 0x0Au},
        {"name+library", 0x7B0u, 0x950u, 0x14u}
    };
    size_t p;
    for (p = 0; p < sizeof(parts) / sizeof(parts[0]); p++) {
        uint32_t i;
        for (i = 0; i < parts[p].length; i++) {
            uint64_t stat_addr = STATIC_BASE + parts[p].stat + i;
            uint64_t native_addr = parts[p].native + i;
            if (image->unknown[stat_addr]) {
                printf("init-descriptor 901: %s+0x%x is unknown\n",
                       parts[p].what, i);
                return -1;
            }
            if (image->mem[stat_addr] != native[native_addr]) {
                printf("init-descriptor 901: %s+0x%x native=%02x c=%02x\n",
                       parts[p].what, i, native[native_addr],
                       image->mem[stat_addr]);
                return -1;
            }
        }
    }
    printf("init-descriptor 901: digits/type 10 bytes and name 20 bytes "
           "known and native-equal before IN\n");
    return 0;
}

static int compare_checkpoint(const Image *image, const uint8_t *native,
                              unsigned long *total_compared,
                              unsigned long *total_mismatches,
                              unsigned long *total_native_unknown)
{
    size_t f;
    unsigned long compared = 0;
    unsigned long mismatches = 0;
    unsigned long native_unknown = 0;
    unsigned long skipped = 0;
    unsigned long shown = 0;

    for (f = 0; f < sizeof(fields) / sizeof(fields[0]); f++) {
        const Field *field = &fields[f];
        uint32_t i;
        int run_start = -1;
        for (i = 0; i < field->length; i++) {
            uint64_t native_addr = field->native + i;
            uint64_t stat_addr = STATIC_BASE + field->stat + i;
            if (i >= field->skip_start && i < field->skip_end) {
                skipped++;
                continue;
            }
            if (image->unknown[stat_addr]) {
                native_unknown++;
                if (run_start < 0) {
                    run_start = (int)i;
                }
                continue;
            }
            if (run_start >= 0) {
                printf("  native-only %s native+0x%x..+0x%x\n",
                       field->name, run_start, (int)i - 1);
                run_start = -1;
            }
            if (native_addr >= 16384u) {
                printf("  mismatch %s native+0x%x beyond dump\n",
                       field->name, i);
                mismatches++;
                continue;
            }
            compared++;
            if (image->mem[stat_addr] != native[native_addr]) {
                if (shown < 20) {
                    printf("  mismatch %s native+0x%x static+0x%x "
                           "native=%02x c=%02x\n",
                           field->name, (unsigned)i, (unsigned)stat_addr,
                           native[native_addr], image->mem[stat_addr]);
                    shown++;
                }
                mismatches++;
            }
        }
        if (run_start >= 0) {
            printf("  native-only %s native+0x%x..+0x%x\n",
                   field->name, run_start, (int)field->length - 1);
        }
    }
    printf("  compared %lu mismatches %lu native-known-c-unknown %lu "
           "pointer-skipped %lu\n",
           compared, mismatches, native_unknown, skipped);
    *total_compared += compared;
    *total_mismatches += mismatches;
    *total_native_unknown += native_unknown;
    return mismatches == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
    const char *image_json_path = NULL;
    const char *image_bin_path = NULL;
    const char *trace_path = NULL;
    const char *native_dir = NULL;
    const char *case_name = NULL;
    const char *start_bin_path = NULL;
    Json *image_json;
    Json *trace;
    uint8_t *bin;
    size_t bin_size = 0;
    uint8_t *start_bin;
    size_t start_size = 0;
    Image base;
    int arg;
    size_t c;
    unsigned long total_compared = 0;
    unsigned long total_mismatches = 0;
    unsigned long total_native_unknown = 0;
    unsigned long last_unmapped = 0;
    int failed = 0;

    memset(&base, 0, sizeof(base));
    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--image-json") == 0 && arg + 1 < argc) {
            image_json_path = argv[++arg];
        } else if (strcmp(argv[arg], "--image-bin") == 0 && arg + 1 < argc) {
            image_bin_path = argv[++arg];
        } else if (strcmp(argv[arg], "--trace") == 0 && arg + 1 < argc) {
            trace_path = argv[++arg];
        } else if (strcmp(argv[arg], "--native") == 0 && arg + 1 < argc) {
            native_dir = argv[++arg];
        } else if (strcmp(argv[arg], "--case") == 0 && arg + 1 < argc) {
            case_name = argv[++arg];
        } else if (strcmp(argv[arg], "--start-bin") == 0 && arg + 1 < argc) {
            start_bin_path = argv[++arg];
        } else if (strcmp(argv[arg], "--self-test") == 0) {
            return run_self_test();
        } else {
            fail("usage: ord900_checkpoints --image-json FILE --image-bin "
                 "FILE --start-bin FILE --trace FILE --native DIR "
                 "--case A|B|C, or ord900_checkpoints --self-test");
        }
    }
    /* Exercise the folder's own folding on the write-while-unknown
     * regression row before touching any trace or image. */
    if (run_self_test() != 0) {
        return 1;
    }
    if (image_json_path == NULL || image_bin_path == NULL
            || start_bin_path == NULL
            || trace_path == NULL || native_dir == NULL
            || case_name == NULL) {
        fail("usage: ord900_checkpoints --image-json FILE --image-bin FILE "
             "--start-bin FILE --trace FILE --native DIR --case A|B|C, "
             "or ord900_checkpoints --self-test");
    }

    image_json = parse_file(image_json_path);
    bin = read_file(image_bin_path, &bin_size);
    load_segments(&base, image_json, bin, bin_size);
    free(bin);
    json_free(image_json);
    start_bin = read_file(start_bin_path, &start_size);
    apply_start_state(&base, start_bin, start_size);
    free(start_bin);
    trace = parse_file(trace_path);

    for (c = 0; c < sizeof(checkpoints) / sizeof(checkpoints[0]); c++) {
        const Checkpoint *cp = &checkpoints[c];
        Image state;
        uint64_t boundary_index = 0;
        uint64_t target;
        char path[1024];
        uint8_t *native;
        size_t native_size = 0;

        if (find_boundary(trace, cp->boundary, &boundary_index) != 0) {
            printf("checkpoint %d: boundary %s missing (case %s)\n",
                   cp->id, cp->boundary, case_name);
            failed = 1;
            continue;
        }
        target = cp->before ? boundary_index - 1 : boundary_index;
        snprintf(path, sizeof(path), "%s/%d.bin", native_dir, cp->id);
        native = read_file(path, &native_size);
        if (native_size != 16384u) {
            fprintf(stderr, "ord900-checkpoints: %s is %zu bytes, expected "
                    "16384\n", path, native_size);
            free(native);
            failed = 1;
            continue;
        }
        image_init(&state, base.size);
        image_copy(&state, &base);
        fold_until(&state, trace, target);
        printf("checkpoint %d (%s) case %s, trace step %llu:\n",
               cp->id, cp->what, case_name,
               (unsigned long long)target);
        if (compare_checkpoint(&state, native,
                               &total_compared, &total_mismatches,
                               &total_native_unknown) != 0) {
            failed = 1;
        }
        if (cp->id == 901
                && check_init_descriptor(&state, native) != 0) {
            failed = 1;
        }
        last_unmapped = (unsigned long)c_known_unmapped(&state);
        image_free(&state);
        free(native);
    }

    printf("ord900-checkpoints %s: compared %lu mismatches %lu "
           "native-known-c-unknown %lu, c-known-unmapped (905) %lu\n",
           case_name, total_compared, total_mismatches,
           total_native_unknown, last_unmapped);
    image_free(&base);
    json_free(trace);
    return failed ? 1 : 0;
}
