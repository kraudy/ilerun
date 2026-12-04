#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_json.h"
#include "ppc_sha256.h"

typedef struct {
    char *data;
    size_t length;
    size_t capacity;
} Buffer;

static void *xmalloc(size_t size)
{
    void *ptr = malloc(size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "tracecmp: out of memory\n");
        exit(2);
    }
    return ptr;
}

static void buffer_reserve(Buffer *buffer, size_t extra)
{
    if (buffer->length + extra + 1 > buffer->capacity) {
        size_t next = buffer->capacity ? buffer->capacity * 2 : 256;
        while (next < buffer->length + extra + 1) {
            next *= 2;
        }
        buffer->data = realloc(buffer->data, next);
        if (buffer->data == NULL) {
            fprintf(stderr, "tracecmp: out of memory\n");
            exit(2);
        }
        buffer->capacity = next;
    }
}

static void buffer_puts(Buffer *buffer, const char *text)
{
    size_t length = strlen(text);
    buffer_reserve(buffer, length);
    memcpy(buffer->data + buffer->length, text, length);
    buffer->length += length;
}

static void buffer_printf(Buffer *buffer, const char *fmt, ...)
{
    va_list args;
    int needed;
    va_start(args, fmt);
    needed = vsnprintf(NULL, 0, fmt, args);
    va_end(args);
    if (needed < 0) {
        return;
    }
    buffer_reserve(buffer, (size_t)needed);
    va_start(args, fmt);
    vsnprintf(buffer->data + buffer->length,
              buffer->capacity - buffer->length, fmt, args);
    va_end(args);
    buffer->length += (size_t)needed;
}

#define RENDER_LIMIT 4000

static void render(Buffer *buffer, const Json *value)
{
    size_t i;
    if (buffer->length >= RENDER_LIMIT) {
        return;
    }
    switch (json_type(value)) {
    case JSON_NULL:
        buffer_puts(buffer, "null");
        break;
    case JSON_BOOL:
        buffer_puts(buffer, json_bool(value) ? "true" : "false");
        break;
    case JSON_NUMBER:
        buffer_printf(buffer, "%lld", (long long)json_number(value));
        break;
    case JSON_STRING: {
        const char *text = json_string(value);
        buffer_puts(buffer, "\"");
        while (text != NULL && *text) {
            char c = *text++;
            if (c == '"' || c == '\\') {
                buffer_printf(buffer, "\\%c", c);
            } else if ((unsigned char)c < 0x20) {
                buffer_printf(buffer, "\\u%04x", (unsigned char)c);
            } else {
                buffer_printf(buffer, "%c", c);
            }
        }
        buffer_puts(buffer, "\"");
        break;
    }
    case JSON_ARRAY:
        buffer_puts(buffer, "[");
        for (i = 0; i < json_array_size(value); i++) {
            if (i != 0) {
                buffer_puts(buffer, ",");
            }
            render(buffer, json_array_get(value, i));
            if (buffer->length >= RENDER_LIMIT) {
                buffer_puts(buffer, "...");
                break;
            }
        }
        buffer_puts(buffer, "]");
        break;
    case JSON_OBJECT:
        buffer_puts(buffer, "{");
        for (i = 0; i < json_object_size(value); i++) {
            if (i != 0) {
                buffer_puts(buffer, ",");
            }
            buffer_printf(buffer, "\"%s\":", json_object_key(value, i));
            render(buffer, json_object_value(value, i));
            if (buffer->length >= RENDER_LIMIT) {
                buffer_puts(buffer, "...");
                break;
            }
        }
        buffer_puts(buffer, "}");
        break;
    }
    if (buffer->length >= RENDER_LIMIT
            && buffer->data[buffer->length - 1] != '.') {
        buffer_puts(buffer, "...");
    }
}

static int compare_keys(const void *left, const void *right)
{
    const char *const *a = left;
    const char *const *b = right;
    return strcmp(*a, *b);
}

static const char *type_name(JsonType type)
{
    switch (type) {
    case JSON_NULL: return "null";
    case JSON_BOOL: return "bool";
    case JSON_NUMBER: return "number";
    case JSON_STRING: return "string";
    case JSON_ARRAY: return "array";
    case JSON_OBJECT: return "object";
    }
    return "?";
}

static int compare_value(const Json *expected, const Json *actual,
                         const char *path, int *reported);

static void report(const char *path, const Json *expected, const Json *actual)
{
    Buffer e = {0};
    Buffer a = {0};
    render(&e, expected);
    render(&a, actual);
    printf("first difference at %s\n", path);
    printf("  expected: %.*s\n", (int)e.length, e.data ? e.data : "");
    printf("  actual:   %.*s\n", (int)a.length, a.data ? a.data : "");
    free(e.data);
    free(a.data);
}

static int compare_value(const Json *expected, const Json *actual,
                         const char *path, int *reported)
{
    if (*reported) {
        return 1;
    }
    if (json_type(expected) != json_type(actual)) {
        printf("type mismatch at %s: expected %s, actual %s\n", path,
               type_name(json_type(expected)), type_name(json_type(actual)));
        report(path, expected, actual);
        *reported = 1;
        return 1;
    }
    if (json_type(expected) == JSON_OBJECT) {
        size_t ne = json_object_size(expected);
        size_t na = json_object_size(actual);
        const char **keys = xmalloc((ne + na) * sizeof(char *));
        size_t count = 0;
        size_t i;
        int result = 0;
        for (i = 0; i < ne; i++) {
            keys[count++] = json_object_key(expected, i);
        }
        for (i = 0; i < na; i++) {
            const char *key = json_object_key(actual, i);
            size_t k;
            int found = 0;
            for (k = 0; k < count; k++) {
                if (strcmp(keys[k], key) == 0) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                keys[count++] = key;
            }
        }
        qsort(keys, count, sizeof(char *), compare_keys);
        for (i = 0; i < count && !*reported; i++) {
            Json *e = json_object_get(expected, keys[i]);
            Json *a = json_object_get(actual, keys[i]);
            char child[512];
            snprintf(child, sizeof(child), "%s/%s", path, keys[i]);
            if (e == NULL) {
                printf("unexpected field at %s\n", child);
                report(child, e, a);
                *reported = 1;
                result = 1;
            } else if (a == NULL) {
                printf("missing field at %s\n", child);
                report(child, e, a);
                *reported = 1;
                result = 1;
            } else {
                result |= compare_value(e, a, child, reported);
            }
        }
        free(keys);
        return result;
    }
    if (json_type(expected) == JSON_ARRAY) {
        size_t ne = json_array_size(expected);
        size_t na = json_array_size(actual);
        size_t i;
        int result = 0;
        if (ne != na) {
            printf("array length differs at %s: expected %zu, actual %zu\n",
                   path, ne, na);
            report(path, expected, actual);
            *reported = 1;
            return 1;
        }
        for (i = 0; i < ne && !*reported; i++) {
            char child[512];
            snprintf(child, sizeof(child), "%s[%zu]", path, i);
            result |= compare_value(json_array_get(expected, i),
                                    json_array_get(actual, i), child,
                                    reported);
        }
        return result;
    }
    {
        int same;
        switch (json_type(expected)) {
        case JSON_NULL:
            same = 1;
            break;
        case JSON_BOOL:
            same = json_bool(expected) == json_bool(actual);
            break;
        case JSON_NUMBER:
            same = json_number(expected) == json_number(actual);
            break;
        case JSON_STRING:
            same = strcmp(json_string(expected), json_string(actual)) == 0;
            break;
        default:
            same = 0;
            break;
        }
        if (!same) {
            printf("value differs at %s\n", path);
            report(path, expected, actual);
            *reported = 1;
            return 1;
        }
    }
    return 0;
}

static int read_all(const char *path, char **data, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    char *buffer;
    if (file == NULL) {
        fprintf(stderr, "tracecmp: cannot open %s\n", path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "tracecmp: canonical read failed for %s\n", path);
        fclose(file);
        return -1;
    }
    buffer = xmalloc((size_t)length + 1);
    if ((size_t)length != 0
            && fread(buffer, 1, (size_t)length, file) != (size_t)length) {
        fprintf(stderr, "tracecmp: short read on %s\n", path);
        free(buffer);
        fclose(file);
        return -1;
    }
    buffer[length] = '\0';
    fclose(file);
    *data = buffer;
    *size = (size_t)length;
    return 0;
}

static int verify_expected_manifest(const char *expected_path,
                                   const char *data, size_t size)
{
    const char *slash = strrchr(expected_path, '/');
    const char *base = slash != NULL ? slash + 1 : expected_path;
    size_t dir_length = slash != NULL ? (size_t)(slash - expected_path) : 0;
    char *manifest_path = xmalloc(dir_length + sizeof("/manifest.json") + 1);
    FILE *file;
    long length;
    char *text;
    Json *manifest;
    Json *files;
    char error[256];
    char digest[65];
    size_t i;
    int found = 0;
    memcpy(manifest_path, expected_path, dir_length);
    memcpy(manifest_path + dir_length, "/manifest.json",
           sizeof("/manifest.json"));
    file = fopen(manifest_path, "rb");
    if (file == NULL) {
        free(manifest_path);
        return 0; /* no manifest next to this trace: nothing to verify */
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "tracecmp: cannot read %s\n", manifest_path);
        fclose(file);
        free(manifest_path);
        return -1;
    }
    text = xmalloc((size_t)length + 1);
    if ((size_t)length != 0
            && fread(text, 1, (size_t)length, file) != (size_t)length) {
        fprintf(stderr, "tracecmp: short read on %s\n", manifest_path);
        free(text);
        fclose(file);
        free(manifest_path);
        return -1;
    }
    fclose(file);
    text[length] = '\0';
    manifest = json_parse(text, (size_t)length, error, sizeof(error));
    free(text);
    if (manifest == NULL) {
        fprintf(stderr, "tracecmp: %s: JSON error: %s\n", manifest_path,
                error);
        free(manifest_path);
        return -1;
    }
    files = json_object_get(manifest, "files");
    for (i = 0; i < json_array_size(files); i++) {
        Json *item = json_array_get(files, i);
        const char *name = json_object_string(item, "name", NULL);
        const char *sha = json_object_string(item, "sha256", NULL);
        int64_t declared = json_object_number(item, "size", -1);
        if (name != NULL && strcmp(name, base) == 0) {
            found = 1;
            sha256_hex(data, size, digest);
            if (declared != (int64_t)size) {
                fprintf(stderr, "tracecmp: %s: size %zu != manifest %lld\n",
                        expected_path, size, (long long)declared);
                json_free(manifest);
                free(manifest_path);
                return -1;
            }
            if (sha == NULL || strcmp(digest, sha) != 0) {
                fprintf(stderr, "tracecmp: %s: sha256 %s != manifest %s\n",
                        expected_path, digest, sha != NULL ? sha : "(null)");
                json_free(manifest);
                free(manifest_path);
                return -1;
            }
            break;
        }
    }
    json_free(manifest);
    free(manifest_path);
    if (!found) {
        fprintf(stderr, "tracecmp: %s is not listed in the manifest\n",
                base);
        return -1;
    }
    return 0;
}

/* The prefix mode only means "steps [0, prefix) exist and match": both
 * traces must hold the whole prefix before any fast path or comparison. */
static int prefix_floor(Json *expected, Json *actual, size_t prefix)
{
    Json *expected_steps = json_object_get(expected, "steps");
    Json *actual_steps = json_object_get(actual, "steps");
    if (expected_steps == NULL || actual_steps == NULL
            || json_type(expected_steps) != JSON_ARRAY
            || json_type(actual_steps) != JSON_ARRAY) {
        printf("tracecmp: both traces must have a steps array\n");
        return -1;
    }
    if (json_array_size(expected_steps) < prefix
            || json_array_size(actual_steps) < prefix) {
        printf("tracecmp: prefix %zu exceeds steps (%zu expected, %zu "
               "actual)\n", prefix, json_array_size(expected_steps),
               json_array_size(actual_steps));
        return -1;
    }
    return 0;
}

/* An object run may legitimately continue past an expected terminal stop
 * once a runtime service is implemented.  This mode compares the recorded
 * prefix exactly (top-level identity plus steps [0, prefix)) and leaves the
 * new suffix to explicit stop checks; it never falls back to value equality
 * for a mismatching prefix. */
static int compare_prefix(Json *expected, Json *actual, size_t prefix)
{
    static const char *const top[] = {"schema_version", "kind", "entry",
                                      "config", "initial_state"};
    Json *expected_steps = json_object_get(expected, "steps");
    Json *actual_steps = json_object_get(actual, "steps");
    size_t i;
    int reported = 0;
    int differences = 0;
    if (prefix_floor(expected, actual, prefix) != 0) {
        return 1;
    }
    for (i = 0; i < sizeof(top) / sizeof(top[0]) && !reported; i++) {
        char path[64];
        snprintf(path, sizeof(path), "$/%s", top[i]);
        differences |= compare_value(json_object_get(expected, top[i]),
                                     json_object_get(actual, top[i]),
                                     path, &reported);
    }
    for (i = 0; i < prefix && !reported; i++) {
        char path[64];
        snprintf(path, sizeof(path), "$/steps[%zu]", i);
        differences |= compare_value(json_array_get(expected_steps, i),
                                     json_array_get(actual_steps, i),
                                     path, &reported);
    }
    if (differences == 0) {
        printf("tracecmp: prefix of %zu steps matches; stop not compared\n",
               prefix);
    }
    return differences == 0 ? 0 : 1;
}

static void report_identical(const char *actual_path,
                             const char *expected_path,
                             const char *actual_data, size_t actual_size)
{
    char hex[65];
    sha256_hex(actual_data, actual_size, hex);
    printf("tracecmp: %s is byte-identical to %s (sha256 %s)\n",
           actual_path, expected_path, hex);
}

/* --prefix-steps takes one positive decimal count that fits size_t.  An
 * empty or non-numeric string used to become 0 through strtoull, and an
 * overflow silently became ULLONG_MAX; both are load errors for this mode. */
static int parse_prefix_steps(const char *text, size_t *out)
{
    const char *p;
    char *end = NULL;
    unsigned long long value;
    if (text == NULL || text[0] == '\0') {
        return -1;
    }
    for (p = text; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno == ERANGE || end == text || *end != '\0' || value == 0
            || (unsigned long long)(size_t)value != value) {
        return -1;
    }
    *out = (size_t)value;
    return 0;
}

int main(int argc, char **argv)
{
    const char *expected_path;
    const char *actual_path;
    size_t prefix_steps = 0;
    int prefix_mode = 0;
    char *expected_data = NULL;
    char *actual_data = NULL;
    size_t expected_size = 0;
    size_t actual_size = 0;
    char error[512];
    Json *expected;
    Json *actual;
    int reported = 0;
    int differences = 0;

    if (argc == 5 && strcmp(argv[1], "--prefix-steps") == 0) {
        if (parse_prefix_steps(argv[2], &prefix_steps) != 0) {
            fprintf(stderr, "tracecmp: invalid prefix step count '%s' "
                    "(expected a positive integer)\n", argv[2]);
            return 2;
        }
        prefix_mode = 1;
        expected_path = argv[3];
        actual_path = argv[4];
    } else if (argc == 3) {
        expected_path = argv[1];
        actual_path = argv[2];
    } else {
        fprintf(stderr, "usage: %s [--prefix-steps N] EXPECTED.json "
                "ACTUAL.json\n", argv[0]);
        return 2;
    }
    if (read_all(expected_path, &expected_data, &expected_size) != 0
            || read_all(actual_path, &actual_data, &actual_size) != 0) {
        free(expected_data);
        free(actual_data);
        return 2;
    }
    if (verify_expected_manifest(expected_path, expected_data,
                                 expected_size) != 0) {
        free(expected_data);
        free(actual_data);
        return 2;
    }
    if (!prefix_mode && expected_size == actual_size
            && memcmp(expected_data, actual_data, expected_size) == 0) {
        report_identical(actual_path, expected_path, actual_data, actual_size);
        free(expected_data);
        free(actual_data);
        return 0;
    }
    expected = json_parse(expected_data, expected_size, error, sizeof(error));
    if (expected == NULL) {
        fprintf(stderr, "tracecmp: %s: JSON error: %s\n", expected_path,
                error);
        free(expected_data);
        free(actual_data);
        return 2;
    }
    actual = json_parse(actual_data, actual_size, error, sizeof(error));
    if (actual == NULL) {
        fprintf(stderr, "tracecmp: %s: JSON error: %s\n", actual_path, error);
        json_free(expected);
        free(expected_data);
        free(actual_data);
        return 2;
    }
    if (prefix_mode) {
        /* The byte-identical fast path is below the floor check: an
         * oversized prefix must fail even when the files are the same. */
        if (prefix_floor(expected, actual, prefix_steps) != 0) {
            json_free(expected);
            json_free(actual);
            free(expected_data);
            free(actual_data);
            return 1;
        }
        if (expected_size == actual_size
                && memcmp(expected_data, actual_data, expected_size) == 0) {
            report_identical(actual_path, expected_path, actual_data,
                             actual_size);
            json_free(expected);
            json_free(actual);
            free(expected_data);
            free(actual_data);
            return 0;
        }
        differences = compare_prefix(expected, actual, prefix_steps);
    } else {
        differences = compare_value(expected, actual, "$", &reported);
        if (differences == 0) {
            printf("tracecmp: JSON values equal but byte layouts differ\n");
        }
    }
    json_free(expected);
    json_free(actual);
    free(expected_data);
    free(actual_data);
    return differences == 0 ? 0 : 1;
}
