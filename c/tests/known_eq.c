/* Compare known bytes of two traces folded onto the same starting image.
 *
 * Folding a 4 MiB image from traces in sh+jq is not feasible, so this C
 * folder is the generic known-in-both check: --a is the frozen baseline
 * (the reference trace of the recorded run, or LOG100's committed
 * recorded-OPEN trace) and --b is the all-C run.  A mismatch is a lie: a
 * byte both runs still claim to know, with different values.
 *
 * The two runs are folded from their own initial states: --a from the
 * image the baseline was recorded from, --b from the image the all-C run
 * emitted at step 0 (activation init applied).  --b-image-json/--b-image-bin
 * default to the --a pair.
 *
 * Usage: known_eq --image-json FILE --image-bin FILE --a TRACE --b TRACE
 *                 [--b-image-json FILE --b-image-bin FILE]
 *        known_eq --self-test
 */
#include "ppc_json.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fail(const char *msg)
{
    fprintf(stderr, "known-eq: %s\n", msg);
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
        fail("cannot open input");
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
        fprintf(stderr, "known-eq: %s: %s\n", path, error);
        exit(1);
    }
    return doc;
}

static int parse_hex_u64(const char *text, uint64_t *out)
{
    char *end = NULL;
    unsigned long long value;

    if (text == NULL) {
        return -1;
    }
    errno = 0;
    value = strtoull(text, &end, 16);
    if (errno != 0 || end == text || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

static int addr_value(const Json *node, uint64_t *out)
{
    const char *text;
    const char *hex;

    if (node == NULL) {
        return -1;
    }
    text = json_object_string(node, "value", NULL);
    if (text == NULL) {
        return -1;
    }
    hex = text;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
        hex += 2;
    }
    return parse_hex_u64(hex, out);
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

static void fold_trace(Image *image, Json *trace)
{
    Json *steps = json_object_get(trace, "steps");
    size_t i;
    size_t j;

    if (steps == NULL) {
        fail("trace has no steps");
    }
    for (i = 0; i < json_array_size(steps); i++) {
        Json *step = json_array_get(steps, i);
        Json *after = json_object_get(step, "after");
        Json *writes;
        if (after == NULL) {
            continue;
        }
        /* Apply every raw write first.  write_hex() never changes
         * knownness; the step's unknown delta is the only knownness
         * source, so a byte written while unknown keeps the raw value for
         * a later unknown_removed with no new write. */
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
}

typedef struct {
    const char *name;
    const char *trace;
    uint64_t addr;
    int want_unknown;
    uint8_t want_value;
} FoldRow;

/* Fold rows for the known-in-both folder.  The row the review found: a
 * raw write while the byte is unknown must survive; when a later step
 * makes the byte known with no new write, the folded value is that raw
 * write, not a zero left by mark_unknown(). */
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
            fprintf(stderr, "known-eq: self-test '%s': %s\n", row->name,
                    error);
            image_free(&image);
            return 1;
        }
        fold_trace(&image, trace);
        json_free(trace);
        if (image.unknown[row->addr] != row->want_unknown
                || image.mem[row->addr] != row->want_value) {
            fprintf(stderr, "known-eq: self-test '%s': mem=%02x unknown=%d, "
                    "want mem=%02x unknown=%d\n", row->name,
                    image.mem[row->addr], image.unknown[row->addr],
                    row->want_value, row->want_unknown);
            image_free(&image);
            return 1;
        }
        printf("known-eq self-test: %s: mem=%02x unknown=%d\n",
               row->name, image.mem[row->addr], image.unknown[row->addr]);
        image_free(&image);
    }
    printf("known-eq self-test: PASS (%zu rows)\n",
           sizeof(fold_rows) / sizeof(fold_rows[0]));
    return 0;
}

int main(int argc, char **argv)
{
    const char *image_json_path = NULL;
    const char *image_bin_path = NULL;
    const char *b_image_json_path = NULL;
    const char *b_image_bin_path = NULL;
    const char *a_path = NULL;
    const char *b_path = NULL;
    Json *image_json;
    Json *a_trace;
    Json *b_trace;
    uint8_t *bin;
    size_t bin_size = 0;
    Image base;
    Image a;
    Image b;
    size_t i;
    unsigned long known_both = 0;
    unsigned long mismatches = 0;
    int arg;

    memset(&base, 0, sizeof(base));
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));

    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--image-json") == 0 && arg + 1 < argc) {
            image_json_path = argv[++arg];
        } else if (strcmp(argv[arg], "--image-bin") == 0 && arg + 1 < argc) {
            image_bin_path = argv[++arg];
        } else if (strcmp(argv[arg], "--b-image-json") == 0
                   && arg + 1 < argc) {
            b_image_json_path = argv[++arg];
        } else if (strcmp(argv[arg], "--b-image-bin") == 0
                   && arg + 1 < argc) {
            b_image_bin_path = argv[++arg];
        } else if (strcmp(argv[arg], "--a") == 0 && arg + 1 < argc) {
            a_path = argv[++arg];
        } else if (strcmp(argv[arg], "--b") == 0 && arg + 1 < argc) {
            b_path = argv[++arg];
        } else if (strcmp(argv[arg], "--self-test") == 0) {
            return run_self_test();
        } else {
            fail("usage: known_eq --image-json FILE --image-bin FILE "
                 "--a TRACE --b TRACE "
                 "[--b-image-json FILE --b-image-bin FILE], or "
                 "known_eq --self-test");
        }
    }
    if (b_image_json_path == NULL) {
        b_image_json_path = image_json_path;
    }
    if (b_image_bin_path == NULL) {
        b_image_bin_path = image_bin_path;
    }
    if (image_json_path == NULL || image_bin_path == NULL || a_path == NULL
            || b_path == NULL) {
        fail("usage: known_eq --image-json FILE --image-bin FILE "
             "--a TRACE --b TRACE "
             "[--b-image-json FILE --b-image-bin FILE], or "
             "known_eq --self-test");
    }

    /* The baseline and the all-C run are folded from their own initial
     * states: the image the baseline was recorded from, and the post-init
     * image the all-C run emitted at step 0. */
    image_json = parse_file(image_json_path);
    bin = read_file(image_bin_path, &bin_size);
    load_segments(&base, image_json, bin, bin_size);
    free(bin);
    json_free(image_json);

    image_init(&a, base.size);
    image_copy(&a, &base);
    image_free(&base);

    image_json = parse_file(b_image_json_path);
    bin = read_file(b_image_bin_path, &bin_size);
    load_segments(&base, image_json, bin, bin_size);
    free(bin);
    json_free(image_json);

    image_init(&b, base.size);
    image_copy(&b, &base);
    image_free(&base);

    if (a.size != b.size) {
        fail("initial images have different sizes");
    }

    a_trace = parse_file(a_path);
    fold_trace(&a, a_trace);
    json_free(a_trace);

    b_trace = parse_file(b_path);
    fold_trace(&b, b_trace);
    json_free(b_trace);

    for (i = 0; i < a.size; i++) {
        if (a.unknown[i] || b.unknown[i]) {
            continue;
        }
        known_both++;
        if (a.mem[i] != b.mem[i]) {
            if (mismatches < 128) {
                printf("mismatch 0x%llx a=%02x b=%02x\n",
                       (unsigned long long)i, a.mem[i], b.mem[i]);
            }
            mismatches++;
        }
    }

    printf("known-eq: known-in-both %lu mismatches %lu\n",
           known_both, mismatches);
    image_free(&a);
    image_free(&b);
    return mismatches == 0 ? 0 : 1;
}
