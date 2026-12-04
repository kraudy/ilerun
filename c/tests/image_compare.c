/* Image/state comparator for the frozen reference trees (task 103).
 *
 * Replaces the former Python exact (1.0) and projected (1.1 fixture vs
 * 1.0 C document) comparators with one C driver.  It reads JSON through the
 * public src/json.c API and hashes with
 * src/sha256.c; there is no second parser.
 *
 * Modes
 *   exact       byte-identical .bin streams and every JSON leaf/type/shape
 *               of two 1.0 trees.
 *   projected   a 1.1 fixture compared with a 1.0 C document.  Document
 *               shape is checked before any equality shortcut, unexpected
 *               keys fail, binary length is part of the verdict, and the
 *               only permitted differences are the registered projection
 *               rules below (each value is validated).
 *   self-test   projects the pinned ADDNUM fixture and replays every planted
 *               former projected self-test case with the same verdict.
 *
 * Integrity is separate from semantic difference: a missing file, a
 * malformed document or a manifest mismatch fails even with --expect-diff.
 *
 * Binary streams are read in bounded chunks; diagnostics retain at most
 * --max-fields lines and map every differing blob offset through the
 * expected memory segments back to guest addresses.
 *
 * Test/support code only; no Python and no subprocess.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#include "ppc_json.h"
#include "ppc_sha256.h"
#include "json_edit.h"

#define SHORT_LIMIT 96
#define REPR_LIMIT 512
#define DEFAULT_MAX_FIELDS 200
#define MAX_BIN_RUNS 16
#define STREAM_CHUNK (64u * 1024u)
#define FILE_LIMIT (64u * 1024u * 1024u)
#define PATH_LIMIT 4096

/* ------------------------------------------------------------------ */
/* bounded string buffer                                               */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buf;

static void *xmalloc(size_t size)
{
    void *p = malloc(size == 0 ? 1 : size);
    if (p == NULL) {
        fprintf(stderr, "image-compare: out of memory\n");
        exit(1);
    }
    return p;
}

static void *xrealloc(void *old, size_t size)
{
    void *p = realloc(old, size == 0 ? 1 : size);
    if (p == NULL) {
        fprintf(stderr, "image-compare: out of memory\n");
        exit(1);
    }
    return p;
}

static void buf_reserve(Buf *b, size_t extra)
{
    size_t need = b->len + extra + 1;
    if (need <= b->cap) {
        return;
    }
    if (b->cap == 0) {
        b->cap = 128;
    }
    while (b->cap < need) {
        b->cap *= 2;
    }
    b->data = xrealloc(b->data, b->cap);
}

static void buf_append(Buf *b, const char *text, size_t length)
{
    buf_reserve(b, length);
    memcpy(b->data + b->len, text, length);
    b->len += length;
    b->data[b->len] = '\0';
}

static void buf_puts(Buf *b, const char *text)
{
    buf_append(b, text, strlen(text));
}

static void buf_putc(Buf *b, char c)
{
    buf_reserve(b, 1);
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
}

static void buf_printf(Buf *b, const char *fmt, ...)
{
    va_list args;
    char stack[1024];
    int n;
    va_start(args, fmt);
    n = vsnprintf(stack, sizeof(stack), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    if ((size_t)n < sizeof(stack)) {
        buf_append(b, stack, (size_t)n);
        return;
    }
    buf_reserve(b, (size_t)n);
    va_start(args, fmt);
    vsnprintf(b->data + b->len, b->cap - b->len, fmt, args);
    va_end(args);
    b->len += (size_t)n;
}

static char *xstrdup(const char *text)
{
    size_t n = strlen(text) + 1;
    char *p = xmalloc(n);
    memcpy(p, text, n);
    return p;
}

/* ------------------------------------------------------------------ */
/* output lines with a retention cap                                   */

typedef struct {
    char **items;
    size_t count;
    size_t cap;
} Lines;

static void lines_add(Lines *lines, const char *text)
{
    if (lines->count == lines->cap) {
        lines->cap = lines->cap == 0 ? 16 : lines->cap * 2;
        lines->items = xrealloc(lines->items, lines->cap * sizeof(*lines->items));
    }
    lines->items[lines->count++] = xstrdup(text);
}

static void lines_addf(Lines *lines, const char *fmt, ...)
{
    va_list args;
    char stack[2048];
    int n;
    va_start(args, fmt);
    n = vsnprintf(stack, sizeof(stack), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    if ((size_t)n < sizeof(stack)) {
        lines_add(lines, stack);
        return;
    }
    {
        char *big = xmalloc((size_t)n + 1);
        va_start(args, fmt);
        vsnprintf(big, (size_t)n + 1, fmt, args);
        va_end(args);
        lines_add(lines, big);
        free(big);
    }
}

static void lines_extend(Lines *to, const Lines *from)
{
    size_t i;
    for (i = 0; i < from->count; i++) {
        lines_add(to, from->items[i]);
    }
}

static void lines_free(Lines *lines)
{
    size_t i;
    for (i = 0; i < lines->count; i++) {
        free(lines->items[i]);
    }
    free(lines->items);
    memset(lines, 0, sizeof(*lines));
}

/* A difference set: count is the full number found, lines retains at most
 * max lines so a corrupt document cannot exhaust memory. */
typedef struct {
    size_t count;
    size_t max;
    Lines lines;
} Diffs;

static void diffs_init(Diffs *d, size_t max)
{
    memset(d, 0, sizeof(*d));
    d->max = max == 0 ? DEFAULT_MAX_FIELDS : max;
}

static void diffs_add(Diffs *d, const char *fmt, ...)
{
    va_list args;
    char stack[2048];
    int n;
    d->count++;
    if (d->lines.count >= d->max) {
        return;
    }
    va_start(args, fmt);
    n = vsnprintf(stack, sizeof(stack), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    if ((size_t)n < sizeof(stack)) {
        lines_add(&d->lines, stack);
        return;
    }
    {
        char *big = xmalloc((size_t)n + 1);
        va_start(args, fmt);
        vsnprintf(big, (size_t)n + 1, fmt, args);
        va_end(args);
        lines_add(&d->lines, big);
        free(big);
    }
}

static void diffs_free(Diffs *d)
{
    lines_free(&d->lines);
    d->count = 0;
}

/* ------------------------------------------------------------------ */
/* JSON values: names, repr and short form                             */

static const char *type_name(JsonType type)
{
    switch (type) {
    case JSON_NULL: return "NoneType";
    case JSON_BOOL: return "bool";
    case JSON_NUMBER: return "int";
    case JSON_STRING: return "str";
    case JSON_ARRAY: return "list";
    case JSON_OBJECT: return "dict";
    }
    return "unknown";
}

static void repr_string(Buf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    buf_putc(b, '\'');
    while (*p != '\0') {
        unsigned char c = *p++;
        switch (c) {
        case '\\': buf_puts(b, "\\\\"); break;
        case '\'': buf_puts(b, "\\'"); break;
        case '\n': buf_puts(b, "\\n"); break;
        case '\r': buf_puts(b, "\\r"); break;
        case '\t': buf_puts(b, "\\t"); break;
        default:
            if (c < 0x20 || c == 0x7f) {
                buf_printf(b, "\\x%02x", c);
            } else {
                buf_putc(b, (char)c);
            }
            break;
        }
        if (b->len > REPR_LIMIT) {
            break;
        }
    }
    buf_putc(b, '\'');
}

static void repr_value(Buf *b, Json *value)
{
    size_t i;
    if (b->len > REPR_LIMIT) {
        return;
    }
    switch (json_type(value)) {
    case JSON_NULL:
        buf_puts(b, "None");
        break;
    case JSON_BOOL:
        buf_puts(b, json_bool(value) ? "True" : "False");
        break;
    case JSON_NUMBER:
        buf_printf(b, "%lld", (long long)json_number(value));
        break;
    case JSON_STRING:
        repr_string(b, json_string(value) == NULL ? "" : json_string(value));
        break;
    case JSON_ARRAY:
        buf_putc(b, '[');
        for (i = 0; i < json_array_size(value); i++) {
            if (i != 0) {
                buf_puts(b, ", ");
            }
            repr_value(b, json_array_get(value, i));
            if (b->len > REPR_LIMIT) {
                break;
            }
        }
        buf_putc(b, ']');
        break;
    case JSON_OBJECT:
        buf_putc(b, '{');
        for (i = 0; i < json_object_size(value); i++) {
            const char *key = json_object_key(value, i);
            if (i != 0) {
                buf_puts(b, ", ");
            }
            repr_string(b, key == NULL ? "" : key);
            buf_puts(b, ": ");
            repr_value(b, json_object_value(value, i));
            if (b->len > REPR_LIMIT) {
                break;
            }
        }
        buf_putc(b, '}');
        break;
    }
}

static void short_repr(Json *value, char *out, size_t size)
{
    Buf b = {0};
    repr_value(&b, value);
    if (b.data == NULL) {
        buf_puts(&b, "None");
    }
    if (b.len > SHORT_LIMIT) {
        memcpy(out, b.data, SHORT_LIMIT);
        out[SHORT_LIMIT] = '\0';
        snprintf(out + SHORT_LIMIT, size - SHORT_LIMIT, "...");
    } else {
        snprintf(out, size, "%s", b.data);
    }
    free(b.data);
}

/* Python str(value.get("value", value)) for pointer objects. */
static void pointer_text(Json *value, char *out, size_t size)
{
    Json *inner;
    if (json_type(value) == JSON_OBJECT) {
        inner = json_object_get(value, "value");
        if (json_type(inner) == JSON_STRING) {
            snprintf(out, size, "%s", json_string(inner));
            return;
        }
        if (inner != NULL) {
            value = inner;
        }
    }
    short_repr(value, out, size);
}

/* ------------------------------------------------------------------ */
/* paths                                                               */

typedef struct {
    char data[PATH_LIMIT];
    size_t len;
} Path;

static void path_child(Path *path, const char *key)
{
    size_t n = strlen(key);
    if (path->len + n + 2 >= PATH_LIMIT) {
        fprintf(stderr, "image-compare: JSON path too long\n");
        exit(1);
    }
    path->data[path->len++] = '/';
    memcpy(path->data + path->len, key, n);
    path->len += n;
    path->data[path->len] = '\0';
}

static void path_init(Path *path)
{
    path->len = 0;
    path->data[0] = '\0';
}

static void path_child_index(Path *path, size_t index)
{
    char number[32];
    snprintf(number, sizeof(number), "%zu", index);
    path_child(path, number);
}

static void path_push(Path *saved, Path *path, const char *key)
{
    *saved = *path;
    path_child(path, key);
}

static void path_push_index(Path *saved, Path *path, size_t index)
{
    *saved = *path;
    path_child_index(path, index);
}

static void path_restore(Path *path, const Path *saved)
{
    *path = *saved;
}

/* Compare a JSON path string such as "/activation/static_base". */
static bool path_equals(const Path *path, const char *text)
{
    return strcmp(path->data, text) == 0;
}

/* Traverse an object by a slash path.  Returns NULL when absent or when an
 * intermediate value is not an object. */
static Json *json_path(Json *doc, const char *path)
{
    Json *target = doc;
    const char *p = path;
    while (*p != '\0' && target != NULL) {
        const char *start;
        size_t n;
        char key[256];
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        n = (size_t)(p - start);
        if (n >= sizeof(key)) {
            return NULL;
        }
        memcpy(key, start, n);
        key[n] = '\0';
        if (json_type(target) != JSON_OBJECT) {
            return NULL;
        }
        target = json_object_get(target, key);
    }
    return target;
}

/* ------------------------------------------------------------------ */
/* key table validation                                                */

typedef struct {
    const char *path;
    const char *const *allowed;
} Section;

static const char *const IMAGE_KEYS_10[] = {
    "activation", "initial_state", "kind", "memory", "program",
    "relocations", "runtime_layout", "schema_version", "toc", NULL
};
static const char *const IMAGE_KEYS_11[] = {
    "activation", "entry", "initial_state", "kind", "memory", "program",
    "relocations", "runtime_layout", "schema_version", "toc", NULL
};
static const char *const ACTIVATION_KEYS_10[] = {
    "descriptor", "init_resolved", "init_space_pointers", "init_unknown",
    "known_static_writes", "page_end", "static_base", "static_size", NULL
};
static const char *const ACTIVATION_KEYS_11[] = {
    "descriptor", "init_resolved", "init_space_pointers", "init_static_base",
    "init_unknown", "known_static_writes", "nomain_static_base", "page_end",
    "static_base", "static_size", NULL
};
static const char *const PROGRAM_KEYS_10[] = {
    "bindings", "code_base", "entry_points", "export_aux", "exports",
    "file_size", "imports", "kind", "name", "procedures", "sha256",
    "static_base", NULL
};
static const char *const PROGRAM_KEYS_11[] = {
    "bindings", "code_base", "entry_points", "export_aux", "exports",
    "file_size", "imports", "kind", "loaded_static_base", "name",
    "procedures", "runtime_imports_called", "sha256", "static_base", NULL
};
static const char *const MEMORY_KEYS[] = {
    "bin", "bin_sha256", "segments", "sha256", "size", "tags",
    "unknown_ranges", "unknown_tags", NULL
};
static const char *const TOC_KEYS[] = {
    "base", "descriptor", "descriptor_slot", "function_descriptors",
    "slots", NULL
};
static const char *const LAYOUT_KEYS[] = {
    "data_pool_base", "descriptor_base", "descriptor_pool_base",
    "fd_table_base", "local_base", "mem_size", "stack_base", "stub_base",
    "toc_base", NULL
};
static const char *const SEGMENT_KEYS[] = {
    "bin_offset", "length", "provenance", "sha256", "source", "start", NULL
};
static const char *const POINTER_KEYS[] = {
    "space", "type", "value", NULL
};

static const char *const STATE_KEYS[] = {
    "cr", "image", "kind", "memory", "memory_sha256", "memory_size", "pc",
    "registers", "schema_version", "steps", "system_constants", "xer", NULL
};
static const char *const STATE_MEMORY_KEYS[] = {
    "opaque_pointer_results", "pointer_protected", "tag_reg", "tags",
    "unknown_ranges", "unknown_tags", NULL
};
static const char *const REGISTER_KEYS[] = {
    "ctr", "gpr", "lr", NULL
};
static const char *const CR_KEYS[] = {
    "fields", "so_unknown", "unknown", NULL
};
static const char *const XER_KEYS[] = {
    "bit32_so", "bit33_ov", "bit34_ca", "bit35_oc", "bit40_ds", "bit41",
    "bit42", "bit43", "fxcc_bits36_39", "unknown_bits", NULL
};

static const Section IMAGE_SECTIONS_10[] = {
    {"", IMAGE_KEYS_10},
    {"/activation", ACTIVATION_KEYS_10},
    {"/program", PROGRAM_KEYS_10},
    {"/memory", MEMORY_KEYS},
    {"/toc", TOC_KEYS},
    {"/runtime_layout", LAYOUT_KEYS},
};
static const Section IMAGE_SECTIONS_11[] = {
    {"", IMAGE_KEYS_11},
    {"/activation", ACTIVATION_KEYS_11},
    {"/program", PROGRAM_KEYS_11},
    {"/memory", MEMORY_KEYS},
    {"/toc", TOC_KEYS},
    {"/runtime_layout", LAYOUT_KEYS},
};
static const Section STATE_SECTIONS[] = {
    {"", STATE_KEYS},
    {"/memory", STATE_MEMORY_KEYS},
    {"/registers", REGISTER_KEYS},
    {"/cr", CR_KEYS},
    {"/xer", XER_KEYS},
};

typedef struct {
    const char *path;
} ListPath;

static const ListPath IMAGE_LISTS[] = {
    {"/program/bindings"}, {"/program/entry_points"},
    {"/program/export_aux"}, {"/program/exports"},
    {"/program/imports"}, {"/program/procedures"},
    {"/activation/init_resolved"}, {"/activation/init_space_pointers"},
    {"/activation/init_unknown"}, {"/activation/known_static_writes"},
    {"/memory/segments"}, {"/memory/tags"},
    {"/memory/unknown_ranges"}, {"/memory/unknown_tags"},
    {"/toc/function_descriptors"}, {"/toc/slots"},
    {"/relocations"},
};
static const ListPath STATE_LISTS[] = {
    {"/memory/opaque_pointer_results"}, {"/memory/pointer_protected"},
    {"/memory/tags"}, {"/memory/unknown_ranges"},
    {"/memory/unknown_tags"}, {"/registers/gpr"},
    {"/cr/fields"}, {"/cr/so_unknown"}, {"/cr/unknown"},
    {"/xer/unknown_bits"}, {"/system_constants"},
};

static bool key_allowed(const char *const *allowed, const char *key)
{
    size_t i;
    for (i = 0; allowed[i] != NULL; i++) {
        if (strcmp(allowed[i], key) == 0) {
            return true;
        }
    }
    return false;
}

static int cmp_string_ptr(const void *left, const void *right)
{
    const char *const *a = left;
    const char *const *b = right;
    return strcmp(*a, *b);
}

/* Collect object keys not present in allowed, sorted. */
static char **extra_keys(Json *object, const char *const *allowed,
                         size_t *out_n)
{
    size_t n = json_object_size(object);
    char **extra = xmalloc((n == 0 ? 1 : n) * sizeof(*extra));
    size_t count = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        const char *key = json_object_key(object, i);
        if (key != NULL && !key_allowed(allowed, key)) {
            extra[count++] = (char *)key;
        }
    }
    qsort(extra, count, sizeof(*extra), cmp_string_ptr);
    *out_n = count;
    return extra;
}

static void section_errors(Json *doc, const Section *section, Diffs *out)
{
    Json *target = doc;
    const char *const *allowed = section->allowed;
    const char *path = section->path;
    if (*path != '\0') {
        const char *p = path;
        while (*p != '\0' && target != NULL) {
            const char *start;
            size_t n;
            char key[256];
            while (*p == '/') {
                p++;
            }
            if (*p == '\0') {
                break;
            }
            start = p;
            while (*p != '\0' && *p != '/') {
                p++;
            }
            n = (size_t)(p - start);
            if (n >= sizeof(key) || json_type(target) != JSON_OBJECT) {
                target = NULL;
                break;
            }
            memcpy(key, start, n);
            key[n] = '\0';
            target = json_object_get(target, key);
            if (target == NULL) {
                break;
            }
        }
        if (target == NULL) {
            diffs_add(out, "%s: missing required section", path);
            return;
        }
    }
    if (json_type(target) != JSON_OBJECT) {
        diffs_add(out, "%s: expected an object, got %s",
                  *path == '\0' ? "/" : path, type_name(json_type(target)));
        return;
    }
    {
        size_t i;
        for (i = 0; allowed[i] != NULL; i++) {
            if (json_object_get(target, allowed[i]) == NULL) {
                if (*path == '\0') {
                    diffs_add(out, "/%s: missing required key", allowed[i]);
                } else {
                    diffs_add(out, "%s/%s: missing required key", path,
                              allowed[i]);
                }
            }
        }
    }
    {
        size_t n = 0;
        char **extra = extra_keys(target, allowed, &n);
        size_t i;
        for (i = 0; i < n; i++) {
            char short_value[REPR_LIMIT];
            Json *value = json_object_get(target, extra[i]);
            short_repr(value, short_value, sizeof(short_value));
            if (*path == '\0') {
                diffs_add(out, "/%s: unexpected key (%s)", extra[i],
                          short_value);
            } else {
                diffs_add(out, "%s/%s: unexpected key (%s)", path, extra[i],
                          short_value);
            }
        }
        free(extra);
    }
}

static void list_errors(Json *doc, const ListPath *lists, size_t n,
                        Diffs *out)
{
    size_t i;
    for (i = 0; i < n; i++) {
        Json *target = json_path(doc, lists[i].path);
        JsonType type;
        if (target == NULL) {
            continue;
        }
        type = json_type(target);
        if (type == JSON_NULL) {
            continue;
        }
        if (type != JSON_ARRAY) {
            diffs_add(out, "%s: expected an array, got %s", lists[i].path,
                      type_name(type));
        }
    }
}

static void segment_errors(Json *doc, Diffs *out)
{
    Json *memory = json_object_get(doc, "memory");
    Json *segments;
    size_t i;
    if (json_type(memory) != JSON_OBJECT) {
        return;
    }
    segments = json_object_get(memory, "segments");
    if (json_type(segments) != JSON_ARRAY) {
        return;
    }
    for (i = 0; i < json_array_size(segments); i++) {
        Json *segment = json_array_get(segments, i);
        Path path;
        size_t k;
        char **extra;
        size_t n;
        path_init(&path);
        path_child(&path, "memory");
        path_child(&path, "segments");
        path_child_index(&path, i);
        if (json_type(segment) != JSON_OBJECT) {
            diffs_add(out, "%s: expected an object", path.data);
            continue;
        }
        for (k = 0; SEGMENT_KEYS[k] != NULL; k++) {
            if (json_object_get(segment, SEGMENT_KEYS[k]) == NULL) {
                diffs_add(out, "%s/%s: missing required key", path.data,
                          SEGMENT_KEYS[k]);
            }
        }
        extra = extra_keys(segment, SEGMENT_KEYS, &n);
        for (k = 0; k < n; k++) {
            diffs_add(out, "%s/%s: unexpected key", path.data, extra[k]);
        }
        free(extra);
        {
            Json *start = json_object_get(segment, "start");
            if (json_type(start) != JSON_OBJECT) {
                diffs_add(out, "%s/start: expected an object", path.data);
            } else {
                for (k = 0; POINTER_KEYS[k] != NULL; k++) {
                    if (json_object_get(start, POINTER_KEYS[k]) == NULL) {
                        diffs_add(out, "%s/start/%s: missing required key",
                                  path.data, POINTER_KEYS[k]);
                    }
                }
                extra = extra_keys(start, POINTER_KEYS, &n);
                for (k = 0; k < n; k++) {
                    diffs_add(out, "%s/start/%s: unexpected key", path.data,
                              extra[k]);
                }
                free(extra);
            }
        }
        if (json_type(json_object_get(segment, "bin_offset")) != JSON_NUMBER) {
            diffs_add(out, "%s/bin_offset: expected an integer", path.data);
        }
        if (json_type(json_object_get(segment, "length")) != JSON_NUMBER) {
            diffs_add(out, "%s/length: expected an integer", path.data);
        }
        if (json_type(json_object_get(segment, "provenance")) != JSON_STRING) {
            diffs_add(out, "%s/provenance: expected a string", path.data);
        }
        if (json_type(json_object_get(segment, "sha256")) != JSON_STRING) {
            diffs_add(out, "%s/sha256: expected a string", path.data);
        }
        if (json_type(json_object_get(segment, "source")) != JSON_STRING) {
            diffs_add(out, "%s/source: expected a string", path.data);
        }
    }
}

static bool string_is(Json *value, const char *want)
{
    return json_type(value) == JSON_STRING
        && strcmp(json_string(value), want) == 0;
}

static void validate_document(Json *doc, const char *version, const char *entry,
                              const char *program, bool is_state, Diffs *out)
{
    const Section *sections;
    size_t section_count;
    size_t i;
    const char *name = is_state ? "state" : "image";
    char label[64];
    Json *field;
    snprintf(label, sizeof(label), "%s %s", name, version);
    if (json_type(doc) != JSON_OBJECT) {
        diffs_add(out, "%s: document is not a JSON object", label);
        return;
    }
    if (is_state) {
        sections = STATE_SECTIONS;
        section_count = sizeof(STATE_SECTIONS) / sizeof(STATE_SECTIONS[0]);
    } else if (strcmp(version, "1.0") == 0) {
        sections = IMAGE_SECTIONS_10;
        section_count = sizeof(IMAGE_SECTIONS_10) / sizeof(IMAGE_SECTIONS_10[0]);
    } else {
        sections = IMAGE_SECTIONS_11;
        section_count = sizeof(IMAGE_SECTIONS_11) / sizeof(IMAGE_SECTIONS_11[0]);
    }
    for (i = 0; i < section_count; i++) {
        section_errors(doc, &sections[i], out);
    }
    field = json_object_get(doc, "schema_version");
    if (!string_is(field, version)) {
        char short_value[REPR_LIMIT];
        short_repr(field, short_value, sizeof(short_value));
        diffs_add(out, "/schema_version: expected '%s', got %s", version,
                  short_value);
    }
    field = json_object_get(doc, "kind");
    if (!string_is(field, is_state ? "machine-state" : "loaded-image")) {
        char short_value[REPR_LIMIT];
        short_repr(field, short_value, sizeof(short_value));
        diffs_add(out, "/kind: expected '%s', got %s",
                  is_state ? "machine-state" : "loaded-image", short_value);
    }
    if (is_state) {
        char expected_name[256];
        snprintf(expected_name, sizeof(expected_name), "image-%s.json", entry);
        field = json_object_get(doc, "image");
        if (!string_is(field, expected_name)) {
            char short_value[REPR_LIMIT];
            short_repr(field, short_value, sizeof(short_value));
            diffs_add(out, "/image: expected image-%s.json, got %s", entry,
                      short_value);
        }
    } else {
        char expected_name[256];
        snprintf(expected_name, sizeof(expected_name), "state-%s.json", entry);
        field = json_object_get(doc, "initial_state");
        if (!string_is(field, expected_name)) {
            char short_value[REPR_LIMIT];
            short_repr(field, short_value, sizeof(short_value));
            diffs_add(out,
                      "/initial_state: expected state-%s.json, got %s",
                      entry, short_value);
        }
        if (strcmp(version, "1.1") == 0) {
            field = json_object_get(doc, "entry");
            if (!string_is(field, entry)) {
                char short_value[REPR_LIMIT];
                short_repr(field, short_value, sizeof(short_value));
                diffs_add(out, "/entry: expected '%s', got %s", entry,
                          short_value);
            }
        }
        segment_errors(doc, out);
    }
    if (is_state) {
        list_errors(doc, STATE_LISTS,
                    sizeof(STATE_LISTS) / sizeof(STATE_LISTS[0]), out);
    } else {
        list_errors(doc, IMAGE_LISTS,
                    sizeof(IMAGE_LISTS) / sizeof(IMAGE_LISTS[0]), out);
    }
    if (!is_state) {
        Json *memory = json_object_get(doc, "memory");
        Json *prog = json_object_get(doc, "program");
        if (json_type(memory) == JSON_OBJECT
                && json_type(json_object_get(memory, "size")) != JSON_NUMBER) {
            diffs_add(out, "/memory/size: expected an integer");
        }
        if (json_type(prog) == JSON_OBJECT
                && !string_is(json_object_get(prog, "name"), program)) {
            Json *name_value = json_object_get(prog, "name");
            char short_value[REPR_LIMIT];
            short_repr(name_value, short_value, sizeof(short_value));
            diffs_add(out, "/program/name: expected '%s', got %s", program,
                      short_value);
        }
    }
}

/* ------------------------------------------------------------------ */
/* file helpers                                                        */

static bool file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int read_whole(const char *path, char **out, size_t *out_len,
                      char *err, size_t err_len)
{
    FILE *file;
    long end;
    char *data;
    *out = NULL;
    *out_len = 0;
    file = fopen(path, "rb");
    if (file == NULL) {
        snprintf(err, err_len, "%s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (end = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        snprintf(err, err_len, "%s: cannot size", path);
        fclose(file);
        return -1;
    }
    if ((unsigned long)end > FILE_LIMIT) {
        snprintf(err, err_len, "%s: file too large (%ld bytes)", path, end);
        fclose(file);
        return -1;
    }
    data = xmalloc((size_t)end + 1);
    if (end != 0 && fread(data, 1, (size_t)end, file) != (size_t)end) {
        snprintf(err, err_len, "%s: short read", path);
        free(data);
        fclose(file);
        return -1;
    }
    if (fclose(file) != 0) {
        snprintf(err, err_len, "%s: cannot close", path);
        free(data);
        return -1;
    }
    data[end] = '\0';
    *out = data;
    *out_len = (size_t)end;
    return 0;
}

static int write_whole(const char *path, const void *data, size_t length)
{
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    if (length != 0 && fwrite(data, 1, length, file) != length) {
        fclose(file);
        return -1;
    }
    return fclose(file) == 0 ? 0 : -1;
}

static bool mkdir_p(const char *path)
{
    char *copy = xstrdup(path);
    char *p;
    bool ok = true;
    for (p = copy + 1; *p != '\0'; p++) {
        if (*p != '/') {
            continue;
        }
        *p = '\0';
        if (mkdir(copy, 0777) != 0 && errno != EEXIST) {
            ok = false;
            *p = '/';
            break;
        }
        *p = '/';
    }
    if (ok && mkdir(copy, 0777) != 0 && errno != EEXIST) {
        ok = false;
    }
    free(copy);
    return ok;
}

static bool copy_file(const char *from, const char *to)
{
    char *data;
    size_t size;
    char err[512];
    if (read_whole(from, &data, &size, err, sizeof(err)) != 0) {
        return false;
    }
    if (write_whole(to, data, size) != 0) {
        free(data);
        return false;
    }
    free(data);
    return true;
}

static bool hash_file(const char *path, char hex[65])
{
    char *data;
    size_t size;
    char err[512];
    if (read_whole(path, &data, &size, err, sizeof(err)) != 0) {
        return false;
    }
    sha256_hex(data, size, hex);
    free(data);
    return true;
}

/* ------------------------------------------------------------------ */
/* exact 1.0 comparison                                                */

static void leaf_diff(Json *expected, Json *actual, Path *path, size_t max,
                      Diffs *out)
{
    JsonType left = json_type(expected);
    JsonType right = json_type(actual);
    size_t i;
    if (out->lines.count >= max) {
        return;
    }
    if (left != right) {
        diffs_add(out, "%s: type %s != %s", path->data, type_name(left),
                  type_name(right));
        return;
    }
    if (left == JSON_OBJECT) {
        size_t n_left = json_object_size(expected);
        size_t n_right = json_object_size(actual);
        const char **keys = xmalloc((n_left + n_right + 1) * sizeof(*keys));
        size_t count = 0;
        size_t k;
        for (i = 0; i < n_left; i++) {
            keys[count++] = json_object_key(expected, i);
        }
        for (i = 0; i < n_right; i++) {
            const char *key = json_object_key(actual, i);
            size_t j;
            bool found = false;
            for (j = 0; j < count; j++) {
                if (strcmp(keys[j], key) == 0) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                keys[count++] = key;
            }
        }
        qsort(keys, count, sizeof(*keys), cmp_string_ptr);
        for (k = 0; k < count; k++) {
            Json *left_value = json_object_get(expected, keys[k]);
            Json *right_value = json_object_get(actual, keys[k]);
            Path saved;
            char short_value[REPR_LIMIT];
            path_push(&saved, path, keys[k]);
            if (right_value == NULL) {
                short_repr(left_value, short_value, sizeof(short_value));
                diffs_add(out, "%s: missing (expected %s)", path->data,
                          short_value);
            } else if (left_value == NULL) {
                short_repr(right_value, short_value, sizeof(short_value));
                diffs_add(out, "%s: unexpected %s", path->data, short_value);
            } else {
                leaf_diff(left_value, right_value, path, max, out);
            }
            path_restore(path, &saved);
        }
        free(keys);
        return;
    }
    if (left == JSON_ARRAY) {
        size_t n_left = json_array_size(expected);
        size_t n_right = json_array_size(actual);
        size_t shared = n_left < n_right ? n_left : n_right;
        if (n_left != n_right) {
            diffs_add(out, "%s: length %zu != %zu", path->data, n_left,
                      n_right);
        }
        for (i = 0; i < shared; i++) {
            Path saved;
            path_push_index(&saved, path, i);
            leaf_diff(json_array_get(expected, i), json_array_get(actual, i),
                      path, max, out);
            path_restore(path, &saved);
        }
        return;
    }
    {
        bool equal = false;
        if (left == JSON_NULL) {
            equal = true;
        } else if (left == JSON_BOOL) {
            equal = json_bool(expected) == json_bool(actual);
        } else if (left == JSON_NUMBER) {
            equal = json_number(expected) == json_number(actual);
        } else if (left == JSON_STRING) {
            equal = strcmp(json_string(expected), json_string(actual)) == 0;
        }
        if (!equal) {
            char left_text[REPR_LIMIT];
            char right_text[REPR_LIMIT];
            short_repr(expected, left_text, sizeof(left_text));
            short_repr(actual, right_text, sizeof(right_text));
            diffs_add(out, "%s: expected %s actual %s", path->data, left_text,
                      right_text);
        }
    }
}

/* Returns the number of field differences and sets *integrity when the
 * pair could not be read or parsed. */
static size_t compare_json_exact(const char *expected_path,
                                 const char *actual_path, const char *name,
                                 size_t max, Lines *lines, bool *integrity)
{
    char *left_raw = NULL;
    char *right_raw = NULL;
    size_t left_len = 0;
    size_t right_len = 0;
    char err[512];
    Json *left = NULL;
    Json *right = NULL;
    Diffs diff;
    diffs_init(&diff, max);
    if (!file_exists(expected_path)) {
        lines_addf(lines, "%s: missing expected file %s", name, expected_path);
        *integrity = true;
        return 1;
    }
    if (read_whole(expected_path, &left_raw, &left_len, err, sizeof(err)) != 0
            || read_whole(actual_path, &right_raw, &right_len, err,
                          sizeof(err)) != 0) {
        lines_addf(lines, "%s: not comparable JSON: %s", name, err);
        *integrity = true;
        free(left_raw);
        free(right_raw);
        return 1;
    }
    left = json_parse(left_raw, left_len, err, sizeof(err));
    if (left == NULL) {
        lines_addf(lines, "%s: not comparable JSON: %s", name, err);
        *integrity = true;
        free(left_raw);
        free(right_raw);
        return 1;
    }
    right = json_parse(right_raw, right_len, err, sizeof(err));
    if (right == NULL) {
        lines_addf(lines, "%s: not comparable JSON: %s", name, err);
        *integrity = true;
        json_free(left);
        free(left_raw);
        free(right_raw);
        return 1;
    }
    /* Only after both documents parsed: a byte-identical malformed pair is
     * an integrity failure, not an identity success. */
    if (left_len == right_len && memcmp(left_raw, right_raw, left_len) == 0) {
        json_free(left);
        json_free(right);
        free(left_raw);
        free(right_raw);
        return 0;
    }
    {
        Path path;
        path_init(&path);
        leaf_diff(left, right, &path, max, &diff);
    }
    if (diff.count == 0) {
        diffs_add(&diff, "%s: bytes differ without a JSON leaf difference",
                  name);
    }
    lines_extend(lines, &diff.lines);
    json_free(left);
    json_free(right);
    free(left_raw);
    free(right_raw);
    {
        size_t count = diff.count;
        diffs_free(&diff);
        return count;
    }
}

/* ------------------------------------------------------------------ */
/* binary streaming comparison                                         */

typedef struct {
    uint64_t start;
    uint64_t length;
    uint64_t bin_offset;
    const char *source;
} Segment;

static void load_segments(Json *doc, Segment **out, size_t *out_n)
{
    Json *memory;
    Json *segments;
    size_t i;
    size_t n;
    Segment *list;
    *out = NULL;
    *out_n = 0;
    if (json_type(doc) != JSON_OBJECT) {
        return;
    }
    memory = json_object_get(doc, "memory");
    if (json_type(memory) != JSON_OBJECT) {
        return;
    }
    segments = json_object_get(memory, "segments");
    if (json_type(segments) != JSON_ARRAY) {
        return;
    }
    n = json_array_size(segments);
    list = xmalloc((n == 0 ? 1 : n) * sizeof(*list));
    for (i = 0; i < n; i++) {
        Json *segment = json_array_get(segments, i);
        Json *start;
        Json *source;
        const char *text;
        char *end = NULL;
        if (json_type(segment) != JSON_OBJECT) {
            continue;
        }
        start = json_object_get(segment, "start");
        if (json_type(start) != JSON_OBJECT) {
            continue;
        }
        text = json_string(json_object_get(start, "value"));
        if (text == NULL) {
            continue;
        }
        errno = 0;
        list[*out_n].start = strtoull(text, &end, 16);
        if (errno != 0 || end == text) {
            continue;
        }
        list[*out_n].length = (uint64_t)json_number(
            json_object_get(segment, "length"));
        list[*out_n].bin_offset = (uint64_t)json_number(
            json_object_get(segment, "bin_offset"));
        source = json_object_get(segment, "source");
        list[*out_n].source = json_type(source) == JSON_STRING
            ? json_string(source) : "unknown";
        (*out_n)++;
    }
    *out = list;
}

static bool segment_for(const Segment *segments, size_t n, uint64_t offset,
                        const char **source, uint64_t *address)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (segments[i].bin_offset <= offset
                && offset < segments[i].bin_offset + segments[i].length) {
            *source = segments[i].source;
            *address = segments[i].start
                + (offset - segments[i].bin_offset);
            return true;
        }
    }
    return false;
}

static void hex_bytes(char *out, size_t out_size, const unsigned char *data,
                      size_t n)
{
    size_t i;
    size_t used = 0;
    out[0] = '\0';
    for (i = 0; i < n && used + 4 < out_size; i++) {
        int written = snprintf(out + used, out_size - used, "%s%02x",
                               i == 0 ? "" : " ", data[i]);
        if (written < 0) {
            break;
        }
        used += (size_t)written;
    }
}

static bool read_at(FILE *file, uint64_t offset, unsigned char *out,
                    size_t want, size_t *got)
{
    if (fseeko(file, (off_t)offset, SEEK_SET) != 0) {
        return false;
    }
    *got = fread(out, 1, want, file);
    return true;
}

/* Stream both files in bounded chunks.  Returns runs + size difference and
 * sets *integrity on an I/O failure. */
static size_t compare_bin(const char *name, const char *expected_path,
                          const char *actual_path, Json *expected_doc,
                          size_t max_runs, Lines *lines, bool *integrity)
{
    FILE *left_file;
    FILE *right_file;
    struct stat left_stat;
    struct stat right_stat;
    uint64_t left_size;
    uint64_t right_size;
    uint64_t limit;
    uint64_t pos = 0;
    unsigned char left_buf[STREAM_CHUNK];
    unsigned char right_buf[STREAM_CHUNK];
    size_t run_count = 0;
    bool run_open = false;
    uint64_t run_start = 0;
    unsigned char run_left[8];
    unsigned char run_right[8];
    size_t run_prefix = 0;
    Segment *segments = NULL;
    size_t segment_count = 0;
    bool size_diff;
    left_file = fopen(expected_path, "rb");
    right_file = fopen(actual_path, "rb");
    if (left_file == NULL || right_file == NULL) {
        lines_addf(lines, "%s: cannot read %s: %s", name,
                   left_file == NULL ? expected_path : actual_path,
                   strerror(errno));
        *integrity = true;
        if (left_file != NULL) {
            fclose(left_file);
        }
        if (right_file != NULL) {
            fclose(right_file);
        }
        return 0;
    }
    if (fstat(fileno(left_file), &left_stat) != 0
            || fstat(fileno(right_file), &right_stat) != 0) {
        lines_addf(lines, "%s: cannot stat stream: %s", name, strerror(errno));
        *integrity = true;
        fclose(left_file);
        fclose(right_file);
        return 0;
    }
    left_size = (uint64_t)left_stat.st_size;
    right_size = (uint64_t)right_stat.st_size;
    limit = left_size < right_size ? left_size : right_size;
    size_diff = left_size != right_size;
    load_segments(expected_doc, &segments, &segment_count);
    while (pos < limit) {
        size_t chunk = (size_t)(limit - pos);
        size_t left_got;
        size_t right_got;
        size_t i;
        if (chunk > STREAM_CHUNK) {
            chunk = STREAM_CHUNK;
        }
        if (fseeko(left_file, (off_t)pos, SEEK_SET) != 0
                || fseeko(right_file, (off_t)pos, SEEK_SET) != 0) {
            lines_addf(lines, "%s: seek failed: %s", name, strerror(errno));
            *integrity = true;
            break;
        }
        left_got = fread(left_buf, 1, chunk, left_file);
        right_got = fread(right_buf, 1, chunk, right_file);
        if (left_got != chunk || right_got != chunk) {
            lines_addf(lines, "%s: short read on a binary stream", name);
            *integrity = true;
            break;
        }
        for (i = 0; i < chunk; i++) {
            if (left_buf[i] == right_buf[i]) {
                if (run_open) {
                    const char *source = NULL;
                    uint64_t address = 0;
                    char left_hex[64];
                    char right_hex[64];
                    uint64_t end = pos + i;
                    hex_bytes(left_hex, sizeof(left_hex), run_left, run_prefix);
                    hex_bytes(right_hex, sizeof(right_hex), run_right,
                              run_prefix);
                    if (segment_for(segments, segment_count, run_start,
                                    &source, &address)) {
                        lines_addf(lines,
                            "%s: blob 0x%llx..0x%llx (%s @ 0x%llx): "
                            "expected %s actual %s", name,
                            (unsigned long long)run_start,
                            (unsigned long long)end, source,
                            (unsigned long long)address, left_hex, right_hex);
                    } else {
                        lines_addf(lines,
                            "%s: blob 0x%llx..0x%llx (outside every expected "
                            "segment): expected %s actual %s", name,
                            (unsigned long long)run_start,
                            (unsigned long long)end, left_hex, right_hex);
                    }
                    run_count++;
                    run_open = false;
                    run_prefix = 0;
                    if (run_count >= max_runs) {
                        break;
                    }
                }
            } else {
                if (!run_open) {
                    run_open = true;
                    run_start = pos + i;
                    run_prefix = 0;
                }
                if (run_prefix < sizeof(run_left)) {
                    run_left[run_prefix] = left_buf[i];
                    run_right[run_prefix] = right_buf[i];
                    run_prefix++;
                }
            }
        }
        if (run_count >= max_runs) {
            break;
        }
        pos += chunk;
    }
    if (run_open) {
        const char *source = NULL;
        uint64_t address = 0;
        char left_hex[64];
        char right_hex[64];
        hex_bytes(left_hex, sizeof(left_hex), run_left, run_prefix);
        hex_bytes(right_hex, sizeof(right_hex), run_right, run_prefix);
        if (segment_for(segments, segment_count, run_start, &source,
                        &address)) {
            lines_addf(lines,
                "%s: blob 0x%llx..0x%llx (%s @ 0x%llx): expected %s "
                "actual %s", name, (unsigned long long)run_start,
                (unsigned long long)limit, source,
                (unsigned long long)address, left_hex, right_hex);
        } else {
            lines_addf(lines,
                "%s: blob 0x%llx..0x%llx (outside every expected segment): "
                "expected %s actual %s", name,
                (unsigned long long)run_start, (unsigned long long)limit,
                left_hex, right_hex);
        }
        run_count++;
    }
    if (size_diff) {
        FILE *longer = left_size > right_size ? left_file : right_file;
        unsigned char tail[8];
        size_t got = 0;
        const char *source = NULL;
        uint64_t address = 0;
        char tail_hex[64];
        lines_addf(lines, "%s: size %llu != %llu", name,
                   (unsigned long long)left_size,
                   (unsigned long long)right_size);
        if (read_at(longer, limit, tail, sizeof(tail), &got)) {
            hex_bytes(tail_hex, sizeof(tail_hex), tail, got);
        } else {
            tail_hex[0] = '\0';
        }
        if (segment_for(segments, segment_count, limit, &source, &address)) {
            lines_addf(lines,
                "%s: tail at blob 0x%llx (%s @ 0x%llx) belongs to %s: %s",
                name, (unsigned long long)limit, source,
                (unsigned long long)address,
                left_size > right_size ? "expected" : "actual", tail_hex);
        } else {
            lines_addf(lines,
                "%s: tail at blob 0x%llx (outside every expected segment) "
                "belongs to %s: %s", name, (unsigned long long)limit,
                left_size > right_size ? "expected" : "actual", tail_hex);
        }
        run_count++;
    }
    free(segments);
    fclose(left_file);
    fclose(right_file);
    return run_count;
}

/* ------------------------------------------------------------------ */
/* projected 1.1 vs 1.0 comparison                                     */

typedef enum {
    RULE_ENTRY,
    RULE_STATIC_BASE,
    RULE_NOMAIN,
    RULE_RUNTIME_IMPORTS
} RuleKind;

typedef struct {
    const char *path;
    RuleKind kind;
    const char *source_path;
} ProjectionRule;

static const ProjectionRule PROJECTIONS[] = {
    {"/entry", RULE_ENTRY, NULL},
    {"/activation/init_static_base", RULE_STATIC_BASE,
     "/activation/static_base"},
    {"/activation/nomain_static_base", RULE_NOMAIN, NULL},
    {"/program/loaded_static_base", RULE_STATIC_BASE,
     "/activation/static_base"},
    {"/program/runtime_imports_called", RULE_RUNTIME_IMPORTS, NULL},
};

typedef struct {
    Diffs diffs;
    Lines notes;
    size_t projections;
    const char *entry;
    const char *program;
    Json *actual_doc;
} Walk;

static const ProjectionRule *projection_for(Path *path)
{
    size_t i;
    for (i = 0; i < sizeof(PROJECTIONS) / sizeof(PROJECTIONS[0]); i++) {
        if (path_equals(path, PROJECTIONS[i].path)) {
            return &PROJECTIONS[i];
        }
    }
    return NULL;
}

static void add_projection(Walk *walk, const char *fmt, ...)
{
    va_list args;
    char stack[2048];
    int n;
    va_start(args, fmt);
    n = vsnprintf(stack, sizeof(stack), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    lines_add(&walk->notes, stack);
    walk->projections++;
}

static Json *walk_value(Json *doc, const char *path)
{
    return json_path(doc, path);
}

/* Return a malloc'd, sorted, unique list of C procedure import names. */
static char **actual_import_names(Json *doc, size_t *out_n)
{
    Json *imports = walk_value(doc, "/program/imports");
    size_t n = json_type(imports) == JSON_ARRAY ? json_array_size(imports) : 0;
    char **names = xmalloc((n == 0 ? 1 : n) * sizeof(*names));
    size_t count = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        Json *item = json_array_get(imports, i);
        Json *kind;
        Json *name;
        if (json_type(item) != JSON_OBJECT) {
            continue;
        }
        kind = json_object_get(item, "kind");
        name = json_object_get(item, "name");
        if (json_type(kind) != JSON_STRING
                || strcmp(json_string(kind), "procedure") != 0) {
            continue;
        }
        if (json_type(name) != JSON_STRING) {
            continue;
        }
        names[count++] = (char *)json_string(name);
    }
    qsort(names, count, sizeof(*names), cmp_string_ptr);
    {
        size_t unique = 0;
        size_t j;
        for (j = 0; j < count; j++) {
            if (unique == 0 || strcmp(names[j], names[unique - 1]) != 0) {
                names[unique++] = names[j];
            }
        }
        *out_n = unique;
    }
    return names;
}

static void validate_entry_rule(Json *fixture_value, Walk *walk)
{
    Json *points;
    size_t i;
    bool found = false;
    size_t before = walk->diffs.count;
    if (!string_is(fixture_value, walk->entry)) {
        char short_value[REPR_LIMIT];
        short_repr(fixture_value, short_value, sizeof(short_value));
        diffs_add(&walk->diffs, "/entry: expected '%s', entry is %s",
                  walk->entry, short_value);
    }
    points = walk_value(walk->actual_doc, "/program/entry_points");
    if (json_type(points) == JSON_ARRAY) {
        for (i = 0; i < json_array_size(points); i++) {
            Json *point = json_array_get(points, i);
            if (json_type(point) == JSON_OBJECT
                    && string_is(json_object_get(point, "entry"),
                                 walk->entry)) {
                found = true;
                break;
            }
        }
    }
    if (!found) {
        diffs_add(&walk->diffs,
                  "/entry: '%s' is not in the C entry_points", walk->entry);
    }
    if (walk->diffs.count == before) {
        add_projection(walk, "/entry: verified '%s'", walk->entry);
    }
}

static bool pointer_value_equal(Json *left, Json *right)
{
    if (json_type(left) == JSON_OBJECT && json_type(right) == JSON_OBJECT) {
        Json *a = json_object_get(left, "value");
        Json *b = json_object_get(right, "value");
        if (json_type(a) == JSON_STRING && json_type(b) == JSON_STRING) {
            return strcmp(json_string(a), json_string(b)) == 0;
        }
        return false;
    }
    if (json_type(left) == JSON_STRING && json_type(right) == JSON_STRING) {
        return strcmp(json_string(left), json_string(right)) == 0;
    }
    return false;
}

static void validate_static_rule(Json *fixture_value, Walk *walk,
                                 const ProjectionRule *rule)
{
    Json *source = walk_value(walk->actual_doc, rule->source_path);
    char expected_text[REPR_LIMIT];
    char actual_text[REPR_LIMIT];
    if (source == NULL) {
        diffs_add(&walk->diffs, "%s: missing from the C document",
                  rule->source_path);
        return;
    }
    pointer_text(fixture_value, expected_text, sizeof(expected_text));
    pointer_text(source, actual_text, sizeof(actual_text));
    if (!pointer_value_equal(fixture_value, source)) {
        diffs_add(&walk->diffs,
                  "%s: expected %s but the C %s is %s", rule->path,
                  expected_text, rule->source_path, actual_text);
        return;
    }
    add_projection(walk, "%s: verified %s (== %s)", rule->path,
                   expected_text, rule->source_path);
}

static void validate_nomain_rule(Json *fixture_value, Walk *walk)
{
    if (json_type(fixture_value) != JSON_NULL) {
        char short_value[REPR_LIMIT];
        short_repr(fixture_value, short_value, sizeof(short_value));
        diffs_add(&walk->diffs,
                  "/activation/nomain_static_base: expected null, fixture "
                  "has %s", short_value);
        return;
    }
    add_projection(walk, "/activation/nomain_static_base: verified null");
}

static void validate_imports_rule(Json *fixture_value, Walk *walk)
{
    size_t count = 0;
    char **names = actual_import_names(walk->actual_doc, &count);
    size_t fixture_count = json_type(fixture_value) == JSON_ARRAY
        ? json_array_size(fixture_value) : 0;
    bool equal = json_type(fixture_value) == JSON_ARRAY
        && fixture_count == count;
    size_t i;
    if (equal) {
        for (i = 0; i < count; i++) {
            if (!string_is(json_array_get(fixture_value, i), names[i])) {
                equal = false;
                break;
            }
        }
    }
    if (!equal) {
        Buf fixture_text = {0};
        Buf names_text = {0};
        repr_value(&fixture_text, fixture_value);
        buf_putc(&names_text, '[');
        for (i = 0; i < count; i++) {
            if (i != 0) {
                buf_puts(&names_text, ", ");
            }
            repr_string(&names_text, names[i]);
        }
        buf_putc(&names_text, ']');
        diffs_add(&walk->diffs,
                  "/program/runtime_imports_called: fixture %s does not "
                  "match the C named procedure imports %s",
                  fixture_text.data == NULL ? "None" : fixture_text.data,
                  names_text.data);
        free(fixture_text.data);
        free(names_text.data);
        free(names);
        return;
    }
    {
        bool sorted_unique = true;
        for (i = 0; i < fixture_count; i++) {
            Json *item = json_array_get(fixture_value, i);
            if (json_type(item) != JSON_STRING
                    || (i > 0 && strcmp(json_string(
                                json_array_get(fixture_value, i - 1)),
                            json_string(item)) >= 0)) {
                sorted_unique = false;
                break;
            }
        }
        if (!sorted_unique) {
            diffs_add(&walk->diffs,
                      "/program/runtime_imports_called: fixture list is not "
                      "sorted and unique");
            free(names);
            return;
        }
    }
    add_projection(walk, "/program/runtime_imports_called: verified %zu "
                         "object-derived names", count);
    free(names);
}

/* ------------------------------------------------------------------ */
/* projected leaf walk                                                 */

static void walk_projected(Json *expected, Json *actual, Path *path, Walk *walk)
{
    JsonType left = json_type(expected);
    JsonType right = json_type(actual);
    size_t i;
    if (path_equals(path, "/schema_version")) {
        if (!string_is(expected, "1.1") || !string_is(actual, "1.0")) {
            char left_text[REPR_LIMIT];
            char right_text[REPR_LIMIT];
            short_repr(expected, left_text, sizeof(left_text));
            short_repr(actual, right_text, sizeof(right_text));
            diffs_add(&walk->diffs,
                      "/schema_version: unsupported pair %s -> %s; only "
                      "'1.1' -> '1.0' is permitted", left_text, right_text);
        } else {
            add_projection(walk,
                           "/schema_version: '1.1' fixture compared with "
                           "'1.0' C image");
        }
        return;
    }
    if (left != right) {
        diffs_add(&walk->diffs, "%s: type %s != %s", path->data,
                  type_name(left), type_name(right));
        return;
    }
    if (left == JSON_OBJECT) {
        size_t n_left = json_object_size(expected);
        size_t n_right = json_object_size(actual);
        const char **keys = xmalloc((n_left + n_right + 1) * sizeof(*keys));
        size_t count = 0;
        size_t k;
        for (i = 0; i < n_left; i++) {
            keys[count++] = json_object_key(expected, i);
        }
        for (i = 0; i < n_right; i++) {
            const char *key = json_object_key(actual, i);
            size_t j;
            bool found = false;
            for (j = 0; j < count; j++) {
                if (strcmp(keys[j], key) == 0) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                keys[count++] = key;
            }
        }
        qsort(keys, count, sizeof(*keys), cmp_string_ptr);
        for (k = 0; k < count; k++) {
            const ProjectionRule *rule;
            Json *left_value = json_object_get(expected, keys[k]);
            Json *right_value = json_object_get(actual, keys[k]);
            Path saved;
            char short_value[REPR_LIMIT];
            path_push(&saved, path, keys[k]);
            rule = projection_for(path);
            if (rule != NULL) {
                if (left_value == NULL) {
                    diffs_add(&walk->diffs,
                              "%s: registered projection but the fixture has "
                              "no such key", path->data);
                } else if (right_value != NULL) {
                    diffs_add(&walk->diffs,
                              "%s: unexpected in the 1.0 C document",
                              path->data);
                } else {
                    switch (rule->kind) {
                    case RULE_ENTRY:
                        validate_entry_rule(left_value, walk);
                        break;
                    case RULE_STATIC_BASE:
                        validate_static_rule(left_value, walk, rule);
                        break;
                    case RULE_NOMAIN:
                        validate_nomain_rule(left_value, walk);
                        break;
                    case RULE_RUNTIME_IMPORTS:
                        validate_imports_rule(left_value, walk);
                        break;
                    }
                }
            } else if (right_value == NULL) {
                short_repr(left_value, short_value, sizeof(short_value));
                diffs_add(&walk->diffs,
                          "%s: missing from the C document (fixture %s)",
                          path->data, short_value);
            } else if (left_value == NULL) {
                short_repr(right_value, short_value, sizeof(short_value));
                diffs_add(&walk->diffs,
                          "%s: unexpected in the C document (%s)", path->data,
                          short_value);
            } else {
                walk_projected(left_value, right_value, path, walk);
            }
            path_restore(path, &saved);
        }
        free(keys);
        return;
    }
    if (left == JSON_ARRAY) {
        size_t n_left = json_array_size(expected);
        size_t n_right = json_array_size(actual);
        size_t shared = n_left < n_right ? n_left : n_right;
        if (n_left != n_right) {
            diffs_add(&walk->diffs, "%s: length %zu != %zu", path->data,
                      n_left, n_right);
        }
        for (i = 0; i < shared; i++) {
            Path saved;
            path_push_index(&saved, path, i);
            walk_projected(json_array_get(expected, i),
                           json_array_get(actual, i), path, walk);
            path_restore(path, &saved);
        }
        return;
    }
    {
        bool equal = false;
        if (left == JSON_NULL) {
            equal = true;
        } else if (left == JSON_BOOL) {
            equal = json_bool(expected) == json_bool(actual);
        } else if (left == JSON_NUMBER) {
            equal = json_number(expected) == json_number(actual);
        } else if (left == JSON_STRING) {
            equal = strcmp(json_string(expected), json_string(actual)) == 0;
        }
        if (!equal) {
            char left_text[REPR_LIMIT];
            char right_text[REPR_LIMIT];
            short_repr(expected, left_text, sizeof(left_text));
            short_repr(actual, right_text, sizeof(right_text));
            diffs_add(&walk->diffs, "%s: expected %s actual %s", path->data,
                      left_text, right_text);
        }
    }
}

/* ------------------------------------------------------------------ */
/* projected entry and directory comparison                            */

typedef struct {
    size_t fields;
    size_t runs;
    size_t projections;
    bool integrity;
    Lines lines;
} CompareResult;

static void compare_bin_entry(const char *entry, const char *expected_dir,
                              const char *actual_dir, const char *name,
                              Lines *lines, size_t *runs, bool *integrity)
{
    char expected_path[PATH_LIMIT];
    char actual_path[PATH_LIMIT];
    char json_path[PATH_LIMIT];
    Json *expected_doc = NULL;
    char *raw = NULL;
    size_t raw_len = 0;
    char err[512];
    size_t count;
    snprintf(expected_path, sizeof(expected_path), "%s/%s", expected_dir,
             name);
    snprintf(actual_path, sizeof(actual_path), "%s/%s", actual_dir, name);
    snprintf(json_path, sizeof(json_path), "%s/image-%s.json", expected_dir,
             entry);
    if (!file_exists(actual_path)) {
        lines_addf(lines, "%s: missing in %s", name, actual_dir);
        *runs += 1;
        *integrity = true;
        return;
    }
    if (!file_exists(expected_path)) {
        lines_addf(lines, "%s: missing expected file %s", name, expected_path);
        *integrity = true;
        *runs += 1;
        return;
    }
    if (read_whole(json_path, &raw, &raw_len, err, sizeof(err)) == 0) {
        expected_doc = json_parse(raw, raw_len, err, sizeof(err));
    }
    count = compare_bin(name, expected_path, actual_path, expected_doc,
                        MAX_BIN_RUNS, lines, integrity);
    json_free(expected_doc);
    free(raw);
    *runs += count;
    if (count == 0) {
        lines_addf(lines, "%s: IDENTICAL", name);
    } else {
        lines_addf(lines, "%s: %zu byte run(s) differ", name, count);
    }
}

static void compare_projected_entry(const char *expected_dir,
                                    const char *actual_dir, const char *entry,
                                    const char *program, size_t max_fields,
                                    CompareResult *result)
{
    const char *names[2] = {"image", "state"};
    size_t n;
    for (n = 0; n < 2; n++) {
        char expected_path[PATH_LIMIT];
        char actual_path[PATH_LIMIT];
        char name[256];
        bool is_state = n == 1;
        char *expected_raw = NULL;
        char *actual_raw = NULL;
        size_t expected_len = 0;
        size_t actual_len = 0;
        char err[512];
        Json *expected = NULL;
        Json *actual = NULL;
        Diffs shape;
        snprintf(name, sizeof(name), "%s-%s.json", names[n], entry);
        snprintf(expected_path, sizeof(expected_path), "%s/%s", expected_dir,
                 name);
        snprintf(actual_path, sizeof(actual_path), "%s/%s", actual_dir, name);
        if (!file_exists(actual_path)) {
            lines_addf(&result->lines, "%s: missing in %s", name, actual_dir);
            result->fields += 1;
            result->integrity = true;
            continue;
        }
        if (!file_exists(expected_path)) {
            lines_addf(&result->lines, "%s: missing expected file %s", name,
                       expected_path);
            result->fields += 1;
            result->integrity = true;
            continue;
        }
        if (read_whole(expected_path, &expected_raw, &expected_len, err,
                       sizeof(err)) != 0
                || read_whole(actual_path, &actual_raw, &actual_len, err,
                              sizeof(err)) != 0) {
            lines_addf(&result->lines, "%s: not comparable JSON: %s", name,
                       err);
            result->fields += 1;
            result->integrity = true;
            free(expected_raw);
            free(actual_raw);
            continue;
        }
        expected = json_parse(expected_raw, expected_len, err, sizeof(err));
        if (expected == NULL) {
            lines_addf(&result->lines, "%s: not comparable JSON: %s", name,
                       err);
            result->fields += 1;
            result->integrity = true;
            free(expected_raw);
            free(actual_raw);
            continue;
        }
        actual = json_parse(actual_raw, actual_len, err, sizeof(err));
        if (actual == NULL) {
            lines_addf(&result->lines, "%s: not comparable JSON: %s", name,
                       err);
            result->fields += 1;
            result->integrity = true;
            json_free(expected);
            free(expected_raw);
            free(actual_raw);
            continue;
        }
        diffs_init(&shape, max_fields);
        validate_document(expected, "1.1", entry, program, is_state, &shape);
        validate_document(actual, "1.0", entry, program, is_state, &shape);
        if (shape.count != 0) {
            size_t i;
            result->fields += shape.count;
            result->integrity = true;
            lines_addf(&result->lines, "%s: %zu shape error(s)", name,
                       shape.count);
            for (i = 0; i < shape.lines.count; i++) {
                lines_addf(&result->lines, "  shape %s", shape.lines.items[i]);
            }
            diffs_free(&shape);
            json_free(expected);
            json_free(actual);
            free(expected_raw);
            free(actual_raw);
            continue;
        }
        {
            Walk walk;
            Path path;
            size_t i;
            memset(&walk, 0, sizeof(walk));
            diffs_init(&walk.diffs, max_fields);
            walk.entry = entry;
            walk.program = program;
            walk.actual_doc = actual;
            path_init(&path);
            walk_projected(expected, actual, &path, &walk);
            result->fields += walk.diffs.count;
            result->projections += walk.projections;
            if (walk.diffs.count != 0) {
                lines_addf(&result->lines, "%s: %zu field difference(s)",
                           name, walk.diffs.count);
                for (i = 0; i < walk.diffs.lines.count; i++) {
                    lines_add(&result->lines, walk.diffs.lines.items[i]);
                }
            } else {
                lines_addf(&result->lines, "%s: PASS (%zu schema "
                                           "projection(s))", name,
                           walk.projections);
                for (i = 0; i < walk.notes.count; i++) {
                    lines_addf(&result->lines, "  projection %s",
                               walk.notes.items[i]);
                }
            }
            diffs_free(&walk.diffs);
            lines_free(&walk.notes);
        }
        diffs_free(&shape);
        json_free(expected);
        json_free(actual);
        free(expected_raw);
        free(actual_raw);
    }
    {
        char name[256];
        snprintf(name, sizeof(name), "image-%s.bin", entry);
        compare_bin_entry(entry, expected_dir, actual_dir, name,
                          &result->lines, &result->runs, &result->integrity);
    }
}

static void compare_projected_dirs(const char *expected_dir,
                                   const char *actual_dir, char **entries,
                                   size_t entry_count, const char *program,
                                   size_t max_fields, CompareResult *result)
{
    size_t i;
    for (i = 0; i < entry_count; i++) {
        compare_projected_entry(expected_dir, actual_dir, entries[i], program,
                                max_fields, result);
    }
}

static void compare_exact_entry(const char *expected_dir,
                                const char *actual_dir, const char *entry,
                                size_t max_fields, CompareResult *result)
{
    const char *names[2] = {"image", "state"};
    size_t n;
    for (n = 0; n < 2; n++) {
        char name[256];
        char expected_path[PATH_LIMIT];
        char actual_path[PATH_LIMIT];
        size_t count;
        Lines body = {0};
        bool integrity = false;
        size_t i;
        snprintf(name, sizeof(name), "%s-%s.json", names[n], entry);
        snprintf(expected_path, sizeof(expected_path), "%s/%s", expected_dir,
                 name);
        snprintf(actual_path, sizeof(actual_path), "%s/%s", actual_dir, name);
        if (!file_exists(actual_path)) {
            lines_addf(&result->lines, "%s: missing in %s", name, actual_dir);
            result->fields += 1;
            result->integrity = true;
            continue;
        }
        count = compare_json_exact(expected_path, actual_path, name,
                                   max_fields, &body, &integrity);
        result->fields += count;
        result->integrity = result->integrity || integrity;
        if (count == 0) {
            lines_addf(&result->lines, "%s: IDENTICAL", name);
        } else {
            lines_addf(&result->lines, "%s: %zu field difference(s)", name,
                       count);
        }
        for (i = 0; i < body.count; i++) {
            lines_add(&result->lines, body.items[i]);
        }
        lines_free(&body);
    }
    {
        char name[256];
        char expected_path[PATH_LIMIT];
        char actual_path[PATH_LIMIT];
        char json_path[PATH_LIMIT];
        Json *expected_doc = NULL;
        char *raw = NULL;
        size_t raw_len = 0;
        char err[512];
        size_t count;
        Lines body = {0};
        bool integrity = false;
        size_t i;
        snprintf(name, sizeof(name), "image-%s.bin", entry);
        snprintf(expected_path, sizeof(expected_path), "%s/%s", expected_dir,
                 name);
        snprintf(actual_path, sizeof(actual_path), "%s/%s", actual_dir, name);
        snprintf(json_path, sizeof(json_path), "%s/image-%s.json",
                 expected_dir, entry);
        if (!file_exists(actual_path)) {
            lines_addf(&result->lines, "%s: missing in %s", name, actual_dir);
            result->runs += 1;
            result->integrity = true;
            return;
        }
        if (read_whole(json_path, &raw, &raw_len, err, sizeof(err)) == 0) {
            expected_doc = json_parse(raw, raw_len, err, sizeof(err));
        }
        count = compare_bin(name, expected_path, actual_path, expected_doc,
                            MAX_BIN_RUNS, &body, &integrity);
        json_free(expected_doc);
        free(raw);
        result->runs += count;
        result->integrity = result->integrity || integrity;
        if (count == 0) {
            lines_addf(&result->lines, "%s: IDENTICAL", name);
        } else {
            lines_addf(&result->lines, "%s: %zu byte run(s) differ", name,
                       count);
        }
        for (i = 0; i < body.count; i++) {
            lines_add(&result->lines, body.items[i]);
        }
        lines_free(&body);
    }
}

static void compare_exact_dirs(const char *expected_dir, const char *actual_dir,
                               char **entries, size_t entry_count,
                               size_t max_fields, CompareResult *result)
{
    size_t i;
    for (i = 0; i < entry_count; i++) {
        compare_exact_entry(expected_dir, actual_dir, entries[i], max_fields,
                            result);
    }
}

/* ------------------------------------------------------------------ */
/* manifest verification                                               */

static size_t verify_manifest(const char *directory, const char *manifest_path,
                              const char *label, Lines *errors)
{
    char *raw = NULL;
    size_t raw_len = 0;
    char err[512];
    Json *manifest;
    Json *files;
    size_t i;
    size_t count = 0;
    if (!file_exists(manifest_path)) {
        lines_addf(errors, "%s manifest missing: %s", label, manifest_path);
        return 1;
    }
    if (read_whole(manifest_path, &raw, &raw_len, err, sizeof(err)) != 0) {
        lines_addf(errors, "%s manifest unreadable: %s", label, err);
        return 1;
    }
    manifest = json_parse(raw, raw_len, err, sizeof(err));
    if (manifest == NULL) {
        lines_addf(errors, "%s manifest invalid: %s", label, err);
        free(raw);
        return 1;
    }
    files = json_object_get(manifest, "files");
    if (json_type(files) != JSON_ARRAY) {
        lines_addf(errors, "%s manifest has no files array: %s", label,
                   manifest_path);
        json_free(manifest);
        free(raw);
        return 1;
    }
    for (i = 0; i < json_array_size(files); i++) {
        Json *item = json_array_get(files, i);
        Json *name_value = json_object_get(item, "name");
        Json *hash_value = json_object_get(item, "sha256");
        Json *size_value = json_object_get(item, "size");
        char path[PATH_LIMIT];
        char hex[65];
        struct stat st;
        if (json_type(name_value) != JSON_STRING
                || json_type(hash_value) != JSON_STRING) {
            lines_addf(errors, "%s manifest entry %zu is invalid", label, i);
            count++;
            continue;
        }
        snprintf(path, sizeof(path), "%s/%s", directory,
                 json_string(name_value));
        if (!file_exists(path)) {
            lines_addf(errors, "%s file missing: %s", label, path);
            count++;
            continue;
        }
        if (stat(path, &st) == 0 && json_type(size_value) == JSON_NUMBER
                && (uint64_t)st.st_size
                    != (uint64_t)json_number(size_value)) {
            lines_addf(errors, "%s size changed: %s", label, path);
            count++;
            continue;
        }
        if (!hash_file(path, hex)) {
            lines_addf(errors, "%s file unreadable: %s", label, path);
            count++;
            continue;
        }
        if (strcmp(hex, json_string(hash_value)) != 0) {
            lines_addf(errors, "%s hash changed: %s", label, path);
            count++;
        }
    }
    json_free(manifest);
    free(raw);
    return count;
}

/* ------------------------------------------------------------------ */
/* self-test cases                                                     */

#define SELF_PROGRAM "ADDNUM"
#define SELF_ENTRY "PEP"

typedef struct {
    const char *name;
    void (*mutate)(JsonEdit *exp_img, JsonEdit *act_img, JsonEdit *exp_state,
                   JsonEdit *act_state);
    const char *markers[3];
    bool identical;
    bool integrity;
} SelfCase;

static void pair_paths(const char *work, const char *name, char *expected,
                       char *actual)
{
    snprintf(expected, PATH_LIMIT, "%s/%s/expected", work, name);
    snprintf(actual, PATH_LIMIT, "%s/%s/actual", work, name);
}

static bool write_pair(const char *work, const char *name, JsonEdit *expected_image,
                       JsonEdit *actual_image, JsonEdit *expected_state,
                       JsonEdit *actual_state, const char *fixture, bool identical)
{
    char expected_dir[PATH_LIMIT];
    char actual_dir[PATH_LIMIT];
    char path[PATH_LIMIT * 2];
    char source[PATH_LIMIT * 2];
    char *expected_image_bytes;
    char *actual_image_bytes;
    char *expected_state_bytes;
    char *actual_state_bytes;
    size_t expected_image_len;
    size_t actual_image_len;
    size_t expected_state_len;
    size_t actual_state_len;
    bool ok = true;
    pair_paths(work, name, expected_dir, actual_dir);
    if (!mkdir_p(expected_dir) || !mkdir_p(actual_dir)) {
        return false;
    }
    expected_image_bytes = json_edit_serialize(expected_image,
                                               &expected_image_len);
    actual_image_bytes = json_edit_serialize(actual_image, &actual_image_len);
    expected_state_bytes = json_edit_serialize(expected_state,
                                               &expected_state_len);
    actual_state_bytes = json_edit_serialize(actual_state, &actual_state_len);
    snprintf(source, sizeof(source), "%s/image-%s.bin", fixture, SELF_ENTRY);
    snprintf(path, sizeof(path), "%s/image-%s.bin", expected_dir, SELF_ENTRY);
    ok = ok && copy_file(source, path);
    snprintf(path, sizeof(path), "%s/image-%s.bin", actual_dir, SELF_ENTRY);
    ok = ok && copy_file(source, path);
    snprintf(path, sizeof(path), "%s/image-%s.json", expected_dir, SELF_ENTRY);
    ok = ok && write_whole(path, expected_image_bytes,
                           expected_image_len) == 0;
    snprintf(path, sizeof(path), "%s/image-%s.json", actual_dir, SELF_ENTRY);
    ok = ok && write_whole(path,
                           identical ? expected_image_bytes
                                     : actual_image_bytes,
                           identical ? expected_image_len
                                     : actual_image_len) == 0;
    snprintf(path, sizeof(path), "%s/state-%s.json", expected_dir, SELF_ENTRY);
    ok = ok && write_whole(path, expected_state_bytes,
                           expected_state_len) == 0;
    snprintf(path, sizeof(path), "%s/state-%s.json", actual_dir, SELF_ENTRY);
    ok = ok && write_whole(path,
                           identical ? expected_state_bytes
                                     : actual_state_bytes,
                           identical ? expected_state_len
                                     : actual_state_len) == 0;
    free(expected_image_bytes);
    free(actual_image_bytes);
    free(expected_state_bytes);
    free(actual_state_bytes);
    return ok;
}

static Json *load_json_file(const char *path)
{
    char *raw = NULL;
    size_t raw_len = 0;
    char err[512];
    Json *value;
    if (read_whole(path, &raw, &raw_len, err, sizeof(err)) != 0) {
        fprintf(stderr, "image-compare: %s\n", err);
        return NULL;
    }
    value = json_parse(raw, raw_len, err, sizeof(err));
    if (value == NULL) {
        fprintf(stderr, "image-compare: %s: %s\n", path, err);
    }
    free(raw);
    return value;
}

static void mutate_missing_entry(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    json_edit_object_del(e, "entry");
}

static void mutate_missing_imports(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    json_edit_object_del(json_edit_object_get(e, "program"), "runtime_imports_called");
}

static void mutate_missing_init_base(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    json_edit_object_del(json_edit_object_get(e, "activation"), "init_static_base");
}

static void mutate_wrong_entry(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    json_edit_object_set(e, "entry", json_edit_string("LOG100"));
}

static void set_pointer_value(JsonEdit *object, const char *value)
{
    json_edit_object_set(object, "value", json_edit_string(value));
}

static void mutate_wrong_init_base(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    set_pointer_value(json_edit_object_get(json_edit_object_get(e, "activation"),
                                   "init_static_base"),
                      "0x0000000000007000");
}

static void mutate_wrong_loaded_base(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    set_pointer_value(json_edit_object_get(json_edit_object_get(e, "program"),
                                   "loaded_static_base"),
                      "0x0000000000007000");
}

static void mutate_wrong_imports(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    JsonEdit *array = json_edit_array();
    (void)a; (void)es; (void)as;
    json_edit_array_push(array, json_edit_string("BOGUS"));
    json_edit_object_set(json_edit_object_get(e, "program"),
                         "runtime_imports_called", array);
}

static void mutate_wrong_nomain(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    JsonEdit *object = json_edit_object();
    (void)a; (void)es; (void)as;
    json_edit_object_set(object, "space", json_edit_string("emulator"));
    json_edit_object_set(object, "type", json_edit_string("address"));
    json_edit_object_set(object, "value", json_edit_string("0x0000000000000000"));
    json_edit_object_set(json_edit_object_get(e, "activation"), "nomain_static_base", object);
}

static JsonEdit *module_segment(JsonEdit *image)
{
    JsonEdit *segments = json_edit_get_path(image, "memory", "segments", NULL);
    size_t i;
    if (segments == NULL || segments->type != JSON_EDIT_ARRAY) {
        return NULL;
    }
    for (i = 0; i < segments->item_count; i++) {
        JsonEdit *segment = segments->items[i];
        JsonEdit *provenance;
        if (segment == NULL || segment->type != JSON_EDIT_OBJECT) {
            continue;
        }
        provenance = json_edit_object_get(segment, "provenance");
        if (provenance != NULL && provenance->type == JSON_EDIT_STRING
                && strcmp(provenance->string,
                          "object-module-constants") == 0) {
            return segment;
        }
    }
    return NULL;
}

static void mutate_wrong_source(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    JsonEdit *segment = module_segment(a);
    (void)e; (void)es; (void)as;
    if (segment != NULL) {
        json_edit_object_set(segment, "source", json_edit_string("WRONG.obj module constants"));
    }
}

static void mutate_wrong_pin(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    JsonEdit *segment = module_segment(e);
    (void)a; (void)es; (void)as;
    if (segment != NULL) {
        json_edit_object_set(segment, "source", json_edit_string("OTHER.obj module constants"));
    }
}

static void mutate_unexpected_top(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    json_edit_object_set(e, "surprise", json_edit_number(1));
}

static void mutate_unexpected_nested(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    (void)a; (void)es; (void)as;
    json_edit_object_set(json_edit_object_get(e, "activation"), "surprise", json_edit_number(1));
}

static void mutate_altered_mask(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    JsonEdit *unknown = json_edit_get_path(as, "cr", "unknown", NULL);
    (void)e; (void)a; (void)es;
    if (unknown != NULL && unknown->type == JSON_EDIT_ARRAY
            && unknown->item_count > 0) {
        unknown->items[0]->number ^= 1;
    }
}

static void mutate_altered_tag(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    JsonEdit *tags = json_edit_get_path(as, "memory", "tags", NULL);
    (void)e; (void)a; (void)es;
    if (tags != NULL && tags->type == JSON_EDIT_ARRAY && tags->item_count > 0) {
        JsonEdit *tag = tags->items[0];
        json_edit_object_set(tag, "pointer_unknown_mask",
                     json_edit_string("0x0000000000000000"));
    }
}

static void mutate_altered_image_tag(JsonEdit *e, JsonEdit *a, JsonEdit *es, JsonEdit *as)
{
    JsonEdit *tags = json_edit_get_path(a, "memory", "tags", NULL);
    (void)e; (void)es; (void)as;
    if (tags != NULL && tags->type == JSON_EDIT_ARRAY && tags->item_count > 0) {
        JsonEdit *tag = tags->items[0];
        json_edit_object_set(tag, "tag", json_edit_string("0x0000000000000001"));
    }
}

static const SelfCase SELF_CASES[] = {
    {"missing-entry", mutate_missing_entry, {"/entry", NULL, NULL}, false, false},
    {"missing-imports", mutate_missing_imports,
     {"/program/runtime_imports_called", NULL, NULL}, false, false},
    {"missing-init-static-base", mutate_missing_init_base,
     {"/activation/init_static_base", NULL, NULL}, false, false},
    {"wrong-entry", mutate_wrong_entry, {"/entry", NULL, NULL}, false, false},
    {"wrong-init-static-base", mutate_wrong_init_base,
     {"/activation/init_static_base", NULL, NULL}, false, false},
    {"wrong-loaded-static-base", mutate_wrong_loaded_base,
     {"/program/loaded_static_base", NULL, NULL}, false, false},
    {"wrong-runtime-imports", mutate_wrong_imports,
     {"/program/runtime_imports_called", NULL, NULL}, false, false},
    {"wrong-nomain-static-base", mutate_wrong_nomain,
     {"nomain_static_base", NULL, NULL}, false, false},
    {"wrong-module-source", mutate_wrong_source,
     {"/memory/segments", NULL, NULL}, false, false},
    {"wrong-module-pin", mutate_wrong_pin,
     {"/memory/segments", NULL, NULL}, false, false},
    {"unexpected-top-key", mutate_unexpected_top,
     {"/surprise", NULL, NULL}, false, false},
    {"unexpected-nested-key", mutate_unexpected_nested,
     {"/activation/surprise", NULL, NULL}, false, false},
    {"identical-malformed", NULL,
     {"/schema_version", NULL, NULL}, true, true},
    {"altered-cr-mask", mutate_altered_mask,
     {"/cr/unknown/0", NULL, NULL}, false, false},
    {"altered-state-tag", mutate_altered_tag,
     {"/memory/tags/0/pointer_unknown_mask", NULL, NULL}, false, false},
    {"altered-image-tag", mutate_altered_image_tag,
     {"/memory/tags/0/tag", NULL, NULL}, false, false},
};

static void join_lines(const Lines *lines, Buf *text)
{
    size_t i;
    for (i = 0; i < lines->count; i++) {
        if (i != 0) {
            buf_putc(text, '\n');
        }
        buf_puts(text, lines->items[i]);
    }
}

static bool case_passed(const CompareResult *result, const SelfCase *test,
                        const char *expected_dir, const char *actual_dir)
{
    Buf text = {0};
    size_t i;
    bool ok;
    join_lines(&result->lines, &text);
    ok = result->fields + result->runs > 0;
    if (test->integrity) {
        ok = ok && result->integrity;
    }
    for (i = 0; i < sizeof(test->markers) / sizeof(test->markers[0]); i++) {
        if (test->markers[i] != NULL
                && (text.data == NULL
                    || strstr(text.data, test->markers[i]) == NULL)) {
            ok = false;
        }
    }
    if (test->identical) {
        char left_path[PATH_LIMIT * 2];
        char right_path[PATH_LIMIT * 2];
        char *left = NULL;
        char *right = NULL;
        size_t left_len = 0;
        size_t right_len = 0;
        char err[512];
        bool same = false;
        snprintf(left_path, sizeof(left_path), "%s/image-%s.json",
                 expected_dir, SELF_ENTRY);
        snprintf(right_path, sizeof(right_path), "%s/image-%s.json",
                 actual_dir, SELF_ENTRY);
        if (read_whole(left_path, &left, &left_len, err, sizeof(err)) == 0
                && read_whole(right_path, &right, &right_len, err,
                              sizeof(err)) == 0) {
            same = left_len == right_len
                && memcmp(left, right, left_len) == 0;
        }
        ok = ok && same;
        if (!same) {
            buf_puts(&text, "\ncase setup error: the two documents are not "
                            "equal");
        }
        free(left);
        free(right);
    }
    if (!ok && text.data != NULL) {
        printf("%s\n", text.data);
    }
    free(text.data);
    return ok;
}

static bool run_self_case(const char *work, const char *fixture,
                          const JsonEdit *fixture_image, const JsonEdit *fixture_state,
                          const SelfCase *test)
{
    JsonEdit *expected_image = json_edit_clone(fixture_image);
    JsonEdit *actual_image = json_edit_clone(fixture_image);
    JsonEdit *expected_state = json_edit_clone(fixture_state);
    JsonEdit *actual_state = json_edit_clone(fixture_state);
    char expected_dir[PATH_LIMIT];
    char actual_dir[PATH_LIMIT];
    CompareResult result;
    bool ok;
    json_edit_project_image(actual_image);
    json_edit_project_state(actual_state);
    if (test->identical) {
        json_edit_free(expected_image);
        json_edit_free(expected_state);
        expected_image = json_edit_clone(actual_image);
        expected_state = json_edit_clone(actual_state);
    } else if (test->mutate != NULL) {
        test->mutate(expected_image, actual_image, expected_state,
                     actual_state);
    }
    memset(&result, 0, sizeof(result));
    if (!write_pair(work, test->name, expected_image, actual_image,
                    expected_state, actual_state, fixture, test->identical)) {
        printf("comparator-negative/%s: FAIL (case setup error)\n",
               test->name);
        json_edit_free(expected_image);
        json_edit_free(actual_image);
        json_edit_free(expected_state);
        json_edit_free(actual_state);
        return false;
    }
    pair_paths(work, test->name, expected_dir, actual_dir);
    compare_projected_entry(expected_dir, actual_dir, SELF_ENTRY, SELF_PROGRAM,
                            200, &result);
    ok = case_passed(&result, test, expected_dir, actual_dir);
    printf("comparator-negative/%s: %s (%zu field(s), %zu byte run(s), "
           "%zu projection(s))\n", test->name, ok ? "PASS" : "FAIL",
           result.fields, result.runs, result.projections);
    lines_free(&result.lines);
    json_edit_free(expected_image);
    json_edit_free(actual_image);
    json_edit_free(expected_state);
    json_edit_free(actual_state);
    return ok;
}

static bool run_self_control(const char *work, const char *fixture,
                             const JsonEdit *fixture_image,
                             const JsonEdit *fixture_state)
{
    JsonEdit *expected_image = json_edit_clone(fixture_image);
    JsonEdit *actual_image = json_edit_clone(fixture_image);
    JsonEdit *expected_state = json_edit_clone(fixture_state);
    JsonEdit *actual_state = json_edit_clone(fixture_state);
    char expected_dir[PATH_LIMIT];
    char actual_dir[PATH_LIMIT];
    CompareResult result;
    bool ok;
    json_edit_project_image(actual_image);
    json_edit_project_state(actual_state);
    memset(&result, 0, sizeof(result));
    if (!write_pair(work, "control", expected_image, actual_image,
                    expected_state, actual_state, fixture, false)) {
        printf("comparator-negative/control: FAIL (case setup error)\n");
        json_edit_free(expected_image);
        json_edit_free(actual_image);
        json_edit_free(expected_state);
        json_edit_free(actual_state);
        return false;
    }
    pair_paths(work, "control", expected_dir, actual_dir);
    compare_projected_entry(expected_dir, actual_dir, SELF_ENTRY, SELF_PROGRAM,
                            200, &result);
    ok = result.fields == 0 && result.runs == 0
        && result.projections > 0 && !result.integrity;
    printf("comparator-negative/control: %s (%zu field(s), %zu byte run(s), "
           "%zu projection(s))\n", ok ? "PASS" : "FAIL", result.fields,
           result.runs, result.projections);
    if (!ok) {
        Buf text = {0};
        join_lines(&result.lines, &text);
        if (text.data != NULL) {
            printf("%s\n", text.data);
        }
        free(text.data);
    }
    lines_free(&result.lines);
    json_edit_free(expected_image);
    json_edit_free(actual_image);
    json_edit_free(expected_state);
    json_edit_free(actual_state);
    return ok;
}

/* Exact mode must not trust a byte-identical pair before parsing it. */
static bool run_self_exact_malformed(const char *work, const char *fixture)
{
    char expected_dir[PATH_LIMIT];
    char actual_dir[PATH_LIMIT];
    char path[PATH_LIMIT * 2];
    char source[PATH_LIMIT * 2];
    static const char malformed[] = "{\"schema_version\":";
    CompareResult result;
    bool ok;
    snprintf(expected_dir, sizeof(expected_dir), "%s/exact-identical-malformed/"
             "expected", work);
    snprintf(actual_dir, sizeof(actual_dir), "%s/exact-identical-malformed/"
             "actual", work);
    if (!mkdir_p(expected_dir) || !mkdir_p(actual_dir)) {
        printf("comparator-negative/exact-identical-malformed: FAIL "
               "(case setup error)\n");
        return false;
    }
    snprintf(source, sizeof(source), "%s/state-%s.json", fixture, SELF_ENTRY);
    snprintf(path, sizeof(path), "%s/state-%s.json", expected_dir, SELF_ENTRY);
    if (!copy_file(source, path)) {
        return false;
    }
    snprintf(path, sizeof(path), "%s/state-%s.json", actual_dir, SELF_ENTRY);
    if (!copy_file(source, path)) {
        return false;
    }
    snprintf(source, sizeof(source), "%s/image-%s.bin", fixture, SELF_ENTRY);
    snprintf(path, sizeof(path), "%s/image-%s.bin", expected_dir, SELF_ENTRY);
    if (!copy_file(source, path)) {
        return false;
    }
    snprintf(path, sizeof(path), "%s/image-%s.bin", actual_dir, SELF_ENTRY);
    if (!copy_file(source, path)) {
        return false;
    }
    snprintf(path, sizeof(path), "%s/image-%s.json", expected_dir, SELF_ENTRY);
    if (write_whole(path, malformed, strlen(malformed)) != 0) {
        return false;
    }
    snprintf(path, sizeof(path), "%s/image-%s.json", actual_dir, SELF_ENTRY);
    if (write_whole(path, malformed, strlen(malformed)) != 0) {
        return false;
    }
    memset(&result, 0, sizeof(result));
    compare_exact_entry(expected_dir, actual_dir, SELF_ENTRY, 200, &result);
    ok = result.integrity && result.fields >= 1;
    printf("comparator-negative/exact-identical-malformed: %s "
           "(%zu field(s), %zu byte run(s))\n", ok ? "PASS" : "FAIL",
           result.fields, result.runs);
    if (!ok) {
        Buf text = {0};
        join_lines(&result.lines, &text);
        if (text.data != NULL) {
            printf("%s\n", text.data);
        }
        free(text.data);
    }
    lines_free(&result.lines);
    return ok;
}

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int self_test(const char *root, const char *reference_raw,
                     const char *work)
{
    char fixture[PATH_LIMIT];
    char manifest[PATH_LIMIT * 2];
    char image_path[PATH_LIMIT * 2];
    char state_path[PATH_LIMIT * 2];
    char state_file[PATH_LIMIT * 2];
    Lines errors = {0};
    Json *image_json = NULL;
    Json *state_json = NULL;
    JsonEdit *fixture_image;
    JsonEdit *fixture_state;
    size_t i;
    size_t failures = 0;
    size_t case_count = sizeof(SELF_CASES) / sizeof(SELF_CASES[0]) + 1;
    double started;
    (void)root;
    snprintf(fixture, sizeof(fixture), "%s/%s", reference_raw, SELF_PROGRAM);
    snprintf(manifest, sizeof(manifest), "%s/manifest.json", fixture);
    if (verify_manifest(fixture, manifest, "fixture", &errors) != 0) {
        printf("comparator-negative: FAIL, fixture manifest mismatch:\n");
        for (i = 0; i < errors.count; i++) {
            printf("%s\n", errors.items[i]);
        }
        lines_free(&errors);
        return 1;
    }
    lines_free(&errors);
    snprintf(state_file, sizeof(state_file), "%s/state-%s.json", fixture,
             SELF_ENTRY);
    if (!file_exists(state_file)) {
        printf("comparator-negative: FAIL, missing fixture %s\n", fixture);
        return 1;
    }
    snprintf(image_path, sizeof(image_path), "%s/image-%s.json", fixture,
             SELF_ENTRY);
    snprintf(state_path, sizeof(state_path), "%s/state-%s.json", fixture,
             SELF_ENTRY);
    image_json = load_json_file(image_path);
    state_json = load_json_file(state_path);
    if (image_json == NULL || state_json == NULL) {
        json_free(image_json);
        json_free(state_json);
        printf("comparator-negative: FAIL, fixture is not valid JSON\n");
        return 1;
    }
    fixture_image = json_edit_from_json(image_json);
    fixture_state = json_edit_from_json(state_json);
    json_free(image_json);
    json_free(state_json);
    started = now_seconds();
    if (!run_self_control(work, fixture, fixture_image, fixture_state)) {
        failures++;
    }
    if (!run_self_exact_malformed(work, fixture)) {
        failures++;
    }
    for (i = 0; i < sizeof(SELF_CASES) / sizeof(SELF_CASES[0]); i++) {
        if (!run_self_case(work, fixture, fixture_image, fixture_state,
                           &SELF_CASES[i])) {
            failures++;
        }
    }
    {
        double wall = now_seconds() - started;
        if (failures != 0) {
            printf("comparator-negative: FAIL (%zu case(s)); wall %.3fs\n",
                   failures, wall);
            json_edit_free(fixture_image);
            json_edit_free(fixture_state);
            return 1;
        }
        printf("comparator-negative: PASS (%zu cases, shape checked before "
               "the byte shortcut); wall %.3fs\n", case_count, wall);
    }
    json_edit_free(fixture_image);
    json_edit_free(fixture_state);
    return 0;
}

/* ------------------------------------------------------------------ */
/* command line                                                        */

typedef struct {
    const char *expected;
    const char *actual;
    const char *entries;
    const char *program;
    const char *manifest;
    const char *root;
    const char *reference_raw;
    const char *work;
    bool projected;
    bool expect_diff;
    bool self_test;
    size_t max_fields;
} Options;

static void usage(const char *program)
{
    fprintf(stderr,
        "usage: %s --expected DIR --actual DIR [--entries PEP,ADDART]\n"
        "          [--program NAME] [--manifest FILE] [--projected]\n"
        "          [--expect-diff] [--max-fields N]\n"
        "       %s --self-test [--root DIR] [--reference-raw DIR] "
        "[--work DIR]\n", program, program);
}

static int parse_options(int argc, char **argv, Options *options)
{
    int i;
    memset(options, 0, sizeof(*options));
    options->entries = "PEP,ADDART";
    options->max_fields = DEFAULT_MAX_FIELDS;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--expected") == 0 && i + 1 < argc) {
            options->expected = argv[++i];
        } else if (strcmp(argv[i], "--actual") == 0 && i + 1 < argc) {
            options->actual = argv[++i];
        } else if (strcmp(argv[i], "--entries") == 0 && i + 1 < argc) {
            options->entries = argv[++i];
        } else if (strcmp(argv[i], "--program") == 0 && i + 1 < argc) {
            options->program = argv[++i];
        } else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
            options->manifest = argv[++i];
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            options->root = argv[++i];
        } else if (strcmp(argv[i], "--reference-raw") == 0 && i + 1 < argc) {
            options->reference_raw = argv[++i];
        } else if (strcmp(argv[i], "--work") == 0 && i + 1 < argc) {
            options->work = argv[++i];
        } else if (strcmp(argv[i], "--projected") == 0) {
            options->projected = true;
        } else if (strcmp(argv[i], "--expect-diff") == 0) {
            options->expect_diff = true;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            options->self_test = true;
        } else if (strcmp(argv[i], "--max-fields") == 0 && i + 1 < argc) {
            long value = strtol(argv[++i], NULL, 10);
            if (value <= 0) {
                return -1;
            }
            options->max_fields = (size_t)value;
        } else if (strcmp(argv[i], "--help") == 0
                || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            exit(0);
        } else {
            return -1;
        }
    }
    return 0;
}

static size_t split_entries(const char *text, char ***out)
{
    char *copy = xstrdup(text);
    size_t count = 0;
    size_t cap = 4;
    char **items = xmalloc(cap * sizeof(*items));
    char *p = copy;
    while (*p != '\0') {
        char *start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        if (p != start) {
            if (count == cap) {
                cap *= 2;
                items = xrealloc(items, cap * sizeof(*items));
            }
            items[count] = xmalloc((size_t)(p - start) + 1);
            memcpy(items[count], start, (size_t)(p - start));
            items[count][(size_t)(p - start)] = '\0';
            count++;
        }
        if (*p == ',') {
            p++;
        }
    }
    free(copy);
    *out = items;
    return count;
}

static void free_entries(char **entries, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        free(entries[i]);
    }
    free(entries);
}

int main(int argc, char **argv)
{
    Options options;
    char **entries;
    size_t entry_count;
    CompareResult result;
    size_t i;
    int status;
    if (parse_options(argc, argv, &options) != 0) {
        usage(argv[0]);
        return 2;
    }
    if (options.self_test) {
        const char *reference = options.reference_raw != NULL
            ? options.reference_raw : "reference-raw";
        const char *work = options.work != NULL
            ? options.work : "build/comparator-negative";
        return self_test(options.root == NULL ? "." : options.root, reference,
                         work);
    }
    if (options.expected == NULL || options.actual == NULL) {
        usage(argv[0]);
        return 2;
    }
    if (options.projected && options.program == NULL) {
        fprintf(stderr, "image-compare: --projected needs --program\n");
        return 2;
    }
    if (options.manifest != NULL) {
        Lines errors = {0};
        if (verify_manifest(options.expected, options.manifest, "reference",
                            &errors) != 0) {
            printf("FAIL: manifest mismatch:\n");
            for (i = 0; i < errors.count; i++) {
                printf("%s\n", errors.items[i]);
            }
            lines_free(&errors);
            return 1;
        }
        lines_free(&errors);
    }
    entries = NULL;
    entry_count = split_entries(options.entries, &entries);
    memset(&result, 0, sizeof(result));
    if (options.projected) {
        compare_projected_dirs(options.expected, options.actual, entries,
                               entry_count, options.program,
                               options.max_fields, &result);
    } else {
        compare_exact_dirs(options.expected, options.actual, entries,
                           entry_count, options.max_fields, &result);
    }
    for (i = 0; i < result.lines.count; i++) {
        printf("%s\n", result.lines.items[i]);
    }
    if (result.integrity) {
        printf("FAIL: %zu field(s), %zu byte run(s), integrity error(s); "
               "missing or malformed input is not a semantic difference\n",
               result.fields, result.runs);
        status = 1;
    } else if (options.expect_diff) {
        if (result.fields + result.runs == 0) {
            printf("FAIL: expected a difference, found none\n");
            status = 1;
        } else {
            printf("differences as expected: %zu field(s), %zu byte run(s)\n",
                   result.fields, result.runs);
            status = 0;
        }
    } else if (result.fields + result.runs != 0) {
        printf("FAIL: %zu field(s) and %zu byte run(s) differ\n",
               result.fields, result.runs);
        status = 1;
    } else if (options.projected) {
        printf("PASS: every image and state file matches its fixture\n");
        status = 0;
    } else {
        printf("PASS: every image and state file is byte-identical\n");
        status = 0;
    }
    free_entries(entries, entry_count);
    lines_free(&result.lines);
    return status;
}
