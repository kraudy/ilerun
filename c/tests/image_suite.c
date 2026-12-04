/* Image-builder suite driver for task 103 Phase B.
 *
 * Replaces the former Python image harnesses.  Programs, entries and
 * reference kinds are one
 * descriptor table; every child (mkimage, image_compare) goes through the
 * shared tests/run_child.c runner with a deadline, a bounded capture and
 * SIGKILL cleanup.  Object mutations use the C object parser, so no
 * objdump JSON is read.  JSON documents are read through src/json.c
 * and mutated through tests/json_edit.c; no Python and no second parser.
 *
 * Modes:
 *   image-all          build every program/entry, verify setup pins and
 *                      reference manifests, compare against reference-raw.
 *   image-negative     ADDART exact mutation proof (reloc, code, setup,
 *                      appended/truncated .bin, truncated object).
 *   image-negative-all per-program 1.1 digest, object-binding and field
 *                      negatives with a clean control build.
 *
 * Test/support code only.
 */
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "ibmi_obj.h"
#include "json_edit.h"
#include "ppc_json.h"
#include "ppc_sha256.h"
#include "run_child.h"

#define ARCHIVAL_ADDART_SHA256 \
    "e101d7b19ea3af92c1df52fb13cc12960d1500387c3eb7e24ff7ba614bcd08f7"
#define DEFAULT_TIMEOUT_MS 300000
#define NEG_TIMEOUT_MS 120000
#define PATH_SPACE 4096
#define CAPTURE_CAP (1024u * 1024u)
#define MAX_ENTRIES 2

typedef enum {
    REF_LEGACY,
    REF_PROJECTED
} RefKind;

typedef struct {
    const char *name;
    const char *entries[MAX_ENTRIES];
    size_t entry_count;
    const char *setup;
    const char *manifest_sha256;
    RefKind kind;
} Program;

static const Program PROGRAMS[] = {
    {"ADDART", {"PEP", "ADDART"}, 2, "reference/ADDART/setup.json",
     "63b79c33b146138c7956c8d89135fd5342b00b2fc6407a79124d089ceb48af94",
     REF_LEGACY},
    {"ADDNUM", {"PEP", "ADDNUM"}, 2, "reference/ADDNUM/setup.json",
     "897f0bb4eddeffa11b8a634ef7b07555247cac56ce3c8e742400af6a6f290b38",
     REF_PROJECTED},
    {"LOG100", {"PEP", "LOG100"}, 2, "reference/LOG100/setup.json",
     "df62a791e7ec76d0eee3a0b62161080292b4c98107dcd825816ffed13283b321",
     REF_PROJECTED},
    {"ORD900", {"PEP", "ORD900"}, 2, "reference/ORD900/setup.json",
     "8e9f143f7956fa7dc437a45597fe3ff0b1ab0a99c53eca423361454b13b522ca",
     REF_PROJECTED},
    {"ORD100C", {"PEP", "ORD100C"}, 2, "reference/ORD100C/setup.json",
     "7a564a726459e3ee19ef2dfc9c2fee934ec79bfb1dd9bb2d3e74a1120a066153",
     REF_PROJECTED},
    {"ORD100C2", {"PEP", "ORD100C2"}, 2, "reference/ORD100C2/setup.json",
     "ace50c2672d02e098b677b256b1880dd602b09308a5c0105c9b8d794c8fff5c6",
     REF_PROJECTED},
    {"ORD500C", {"PEP", "ORD500C"}, 2, "reference/ORD500C/setup.json",
     "084837e52615066d02159c775dabe1b6bc01d22081cf83e82a419cbe44dc8c5f",
     REF_PROJECTED},
    {"COU200", {"PEP"}, 1, "reference/COU200/setup.json",
     "cc0d1e61f92e7467d068ef050729e3ef64ccbb000b1a575702801e992c8c7790",
     REF_PROJECTED},
    {"ART202", {"PEP", "ART202"}, 2, "reference/ART202/setup.json",
     "5edc46bbf5075eb2ce31e9d6a62c52a7640bb41cf5193f872a04eac905cddd10",
     REF_PROJECTED},
    {"ORD201", {"PEP", "ORD201"}, 2, "reference/ORD201/setup.json",
     "54559bfea42d3ef61d2390e0d2939820629728023a38dbdfc29b2eff5c11a30a",
     REF_PROJECTED},
    {"ART201", {"PEP", "ART201"}, 2, "reference/ART201/setup.json",
     "e825f913875f9b86654c5ec1e63d8747d82a0d27072cc3be27bd2c3e5eb7dad1",
     REF_PROJECTED},
    {"ORD100", {"PEP", "ORD100"}, 2, "reference/ORD100/setup.json",
     "202fb71c8f66c27e45be5f0082c3ade472e1bfd6afed40676b8b72a391aed441",
     REF_PROJECTED},
    {"ART801", {"PEP", "main"}, 2, "reference/ART801/setup.json",
     "1856c92874265e9947d9fe15a05d1b61e6d4ea3fa18457f9158d373d296b361f",
     REF_PROJECTED},
    {"OPM", {"PEP"}, 1, "reference/OPM/setup.json",
     "fdefdf746e5ba5e279e9955f75bfa4a125727de5805294187355dd8a5054de85",
     REF_PROJECTED},
    {"ORD101", {"PEP", "ORD101"}, 2, "reference/ORD101/setup.json",
     "9bb429a0e72e34f4a662bc00082ec8ae9a85a4fd968e00de9206e17f306afbf2",
     REF_PROJECTED},
    {"ORD202", {"PEP", "ORD202"}, 2, "reference/ORD202/setup.json",
     "3812920b8dbdeb66b7fff27bbea67646a6596f030ab41a943dc4a9a8f30b7cea",
     REF_PROJECTED},
};

typedef struct {
    const char *mkimage;
    const char *comparator;
    const char *obj;
    const char *setup;
    const char *expected;
    const char *root;
    const char *reference_raw;
    const char *out;
    const char *work;
    const char *mode;
} Options;

static void __attribute__((noreturn, format(printf, 1, 2)))
fail(const char *fmt, ...)
{
    va_list args;
    fprintf(stderr, "image_suite: ");
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
    exit(1);
}

static void *xmalloc(size_t size)
{
    void *p = malloc(size == 0 ? 1 : size);
    if (p == NULL) {
        fail("out of memory");
    }
    return p;
}

static char *xstrdup(const char *text)
{
    size_t n = strlen(text) + 1;
    char *p = xmalloc(n);
    memcpy(p, text, n);
    return p;
}

static void path_join(char *out, size_t size, const char *left,
                      const char *right)
{
    int n = snprintf(out, size, "%s/%s", left, right);
    if (n < 0 || (size_t)n >= size) {
        fail("path too long: %s/%s", left, right);
    }
}

static bool file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int read_whole(const char *path, char **out, size_t *out_len)
{
    FILE *file = fopen(path, "rb");
    long length;
    char *data;
    if (file == NULL) {
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    data = xmalloc((size_t)length + 1);
    if (length != 0 && fread(data, 1, (size_t)length, file) != (size_t)length) {
        free(data);
        fclose(file);
        return -1;
    }
    if (fclose(file) != 0) {
        free(data);
        return -1;
    }
    data[length] = '\0';
    *out = data;
    *out_len = (size_t)length;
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

static bool copy_file(const char *from, const char *to)
{
    char *data;
    size_t size;
    if (read_whole(from, &data, &size) != 0) {
        return false;
    }
    if (write_whole(to, data, size) != 0) {
        free(data);
        return false;
    }
    free(data);
    return true;
}

static void mkdir_p(const char *path)
{
    char *copy = xstrdup(path);
    char *p;
    for (p = copy + 1; *p != '\0'; p++) {
        if (*p != '/') {
            continue;
        }
        *p = '\0';
        if (mkdir(copy, 0777) != 0 && errno != EEXIST) {
            fail("cannot create %s: %s", copy, strerror(errno));
        }
        *p = '/';
    }
    if (mkdir(copy, 0777) != 0 && errno != EEXIST) {
        fail("cannot create %s: %s", copy, strerror(errno));
    }
    free(copy);
}

static void remove_tree(const char *path)
{
    DIR *dir;
    struct dirent *entry;
    struct stat st;
    char child[PATH_SPACE * 2];
    if (lstat(path, &st) != 0) {
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (unlink(path) != 0) {
            fail("cannot remove %s: %s", path, strerror(errno));
        }
        return;
    }
    dir = opendir(path);
    if (dir == NULL) {
        fail("cannot open %s: %s", path, strerror(errno));
    }
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0
                || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        path_join(child, sizeof(child), path, entry->d_name);
        remove_tree(child);
    }
    closedir(dir);
    if (rmdir(path) != 0) {
        fail("cannot remove %s: %s", path, strerror(errno));
    }
}

static void list_dir(const char *path, char *out, size_t size)
{
    DIR *dir = opendir(path);
    struct dirent *entry;
    size_t used = 0;
    out[0] = '\0';
    if (dir == NULL) {
        snprintf(out, size, "nothing");
        return;
    }
    while ((entry = readdir(dir)) != NULL) {
        int n;
        if (strcmp(entry->d_name, ".") == 0
                || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        n = snprintf(out + used, size - used, "%s%s",
                     used == 0 ? "" : ", ", entry->d_name);
        if (n < 0 || (size_t)n >= size - used) {
            break;
        }
        used += (size_t)n;
    }
    closedir(dir);
    if (used == 0) {
        snprintf(out, size, "nothing");
    }
}

static void hash_file(const char *path, char hex[65])
{
    char *data;
    size_t size;
    if (read_whole(path, &data, &size) != 0) {
        fail("cannot read %s", path);
    }
    sha256_hex(data, size, hex);
    free(data);
}

static void read_setup_pin(const char *setup_path, char pin[65])
{
    char path[PATH_SPACE * 2];
    char *text;
    size_t size;
    char *copy;
    const char *dir_end = strrchr(setup_path, '/');
    size_t base;
    if (dir_end == NULL) {
        snprintf(path, sizeof(path), "setup.sha256");
    } else {
        base = (size_t)(dir_end - setup_path);
        if (base + 16 >= sizeof(path)) {
            fail("setup path too long: %s", setup_path);
        }
        memcpy(path, setup_path, base);
        path[base] = '\0';
        snprintf(path + base, sizeof(path) - base, "/setup.sha256");
    }
    if (read_whole(path, &text, &size) != 0) {
        fail("cannot read %s", path);
    }
    copy = text;
    while (*copy != '\0' && *copy != ' ' && *copy != '\t'
            && *copy != '\n' && *copy != '\r') {
        copy++;
    }
    *copy = '\0';
    if (strlen(text) != 64) {
        free(text);
        fail("invalid setup pin in %s", path);
    }
    memcpy(pin, text, 65);
    free(text);
}

static const char *sanitizer_marker(const char *stderr_text)
{
    static const char *const markers[] = {
        "LeakSanitizer", "AddressSanitizer", "UndefinedBehaviorSanitizer",
        "runtime error:",
    };
    size_t i;
    if (stderr_text == NULL) {
        return NULL;
    }
    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (strstr(stderr_text, markers[i]) != NULL) {
            return markers[i];
        }
    }
    return NULL;
}

static int run_tool(const char *const *argv, int timeout_ms,
                    RunChildResult *result)
{
    RunChildOptions options;
    char error[256];
    memset(&options, 0, sizeof(options));
    options.argv = argv;
    options.timeout_ms = timeout_ms;
    options.output_cap = CAPTURE_CAP;
    if (run_child(&options, result, error, sizeof(error)) != 0) {
        fail("cannot run %s: %s", argv[0], error);
    }
    if (result->timed_out) {
        return -2;
    }
    if (result->launch_stage != RUN_CHILD_LAUNCH_NONE
            || result->output_overflow || result->read_error
            || result->signaled || !result->exited) {
        return -3;
    }
    /* A sanitizer diagnostic is a failure even when the child exits 0.
     * Every child in this driver goes through here, so no call site can
     * miss the check. */
    if (sanitizer_marker(result->err) != NULL) {
        return -4;
    }
    return result->exit_code;
}

static void print_comparator_body(const char *text)
{
    const char *p = text;
    while (p != NULL && *p != '\0') {
        const char *end = strchr(p, '\n');
        size_t length = end == NULL ? strlen(p) : (size_t)(end - p);
        bool summary = (length >= 17
                        && strncmp(p, "PASS: every image", 17) == 0)
                    || (length >= 24
                        && strncmp(p, "differences as expected:", 24) == 0)
                    || (length >= 6 && strncmp(p, "FAIL: ", 6) == 0);
        if (!summary) {
            fwrite(p, 1, length, stdout);
            fputc('\n', stdout);
        }
        if (end == NULL) {
            break;
        }
        p = end + 1;
    }
}

static void print_child_failure(const char *label,
                                const RunChildResult *result, int status)
{
    char description[160];
    const char *marker = sanitizer_marker(result->err);
    run_child_describe(result, description, sizeof(description));
    if (marker != NULL) {
        fprintf(stderr, "%s: FAIL: sanitizer diagnostic (%s): %s\n", label,
                marker, result->err);
    } else if (status == -2) {
        fprintf(stderr, "%s: FAIL: timeout: %s\n", label, description);
    } else {
        fprintf(stderr, "%s: FAIL: %s: %s\n", label, description,
                result->err);
    }
}

/* ------------------------------------------------------------------ */
/* manifest / setup verification                                       */

typedef struct {
    char **items;
    size_t count;
    size_t cap;
} Errors;

static void errors_add(Errors *errors, const char *fmt, ...)
{
    va_list args;
    char stack[2048];
    int n;
    if (errors->count == errors->cap) {
        errors->cap = errors->cap == 0 ? 4 : errors->cap * 2;
        errors->items = realloc(errors->items,
                                errors->cap * sizeof(*errors->items));
        if (errors->items == NULL) {
            fail("out of memory");
        }
    }
    va_start(args, fmt);
    n = vsnprintf(stack, sizeof(stack), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    errors->items[errors->count++] = xstrdup(stack);
}

static void errors_free(Errors *errors)
{
    size_t i;
    for (i = 0; i < errors->count; i++) {
        free(errors->items[i]);
    }
    free(errors->items);
    memset(errors, 0, sizeof(*errors));
}

static size_t verify_manifest(const char *directory, const char *manifest_path,
                              const char *label, Errors *errors)
{
    char *raw = NULL;
    size_t raw_len = 0;
    char err[512];
    Json *manifest;
    Json *files;
    size_t i;
    size_t count = 0;
    if (!file_exists(manifest_path)) {
        errors_add(errors, "%s manifest missing: %s", label, manifest_path);
        return 1;
    }
    if (read_whole(manifest_path, &raw, &raw_len) != 0) {
        errors_add(errors, "%s manifest unreadable: %s", label,
                   manifest_path);
        return 1;
    }
    manifest = json_parse(raw, raw_len, err, sizeof(err));
    if (manifest == NULL) {
        errors_add(errors, "%s manifest invalid: %s", label, err);
        free(raw);
        return 1;
    }
    files = json_object_get(manifest, "files");
    if (json_type(files) != JSON_ARRAY) {
        errors_add(errors, "%s manifest has no files array: %s", label,
                   manifest_path);
        json_free(manifest);
        free(raw);
        return 1;
    }
    for (i = 0; i < json_array_size(files); i++) {
        Json *item = json_array_get(files, i);
        Json *name = json_object_get(item, "name");
        Json *hash = json_object_get(item, "sha256");
        Json *size = json_object_get(item, "size");
        char path[PATH_SPACE * 2];
        char hex[65];
        struct stat st;
        if (json_type(name) != JSON_STRING
                || json_type(hash) != JSON_STRING) {
            errors_add(errors, "%s manifest entry %zu is invalid", label, i);
            count++;
            continue;
        }
        path_join(path, sizeof(path), directory, json_string(name));
        if (!file_exists(path)) {
            errors_add(errors, "%s file missing: %s", label, path);
            count++;
            continue;
        }
        if (stat(path, &st) == 0 && json_type(size) == JSON_NUMBER
                && (uint64_t)st.st_size != (uint64_t)json_number(size)) {
            errors_add(errors, "%s size changed: %s", label, path);
            count++;
            continue;
        }
        hash_file(path, hex);
        if (strcmp(hex, json_string(hash)) != 0) {
            errors_add(errors, "%s hash changed: %s", label, path);
            count++;
        }
    }
    json_free(manifest);
    free(raw);
    return count;
}

/* ------------------------------------------------------------------ */
/* comparator invocation                                               */

typedef struct {
    int fields;
    int runs;
    int projections;
} Counts;

static void parse_counts(const char *text, Counts *counts)
{
    const char *p = text;
    memset(counts, 0, sizeof(*counts));
    while ((p = strstr(p, "schema projection(s)")) != NULL) {
        const char *start = p;
        int value = 0;
        while (start > text && start[-1] != '(') {
            start--;
        }
        if (start > text && sscanf(start, "%d schema projection(s)",
                                   &value) == 1) {
            counts->projections += value;
        }
        p += strlen("schema projection(s)");
    }
    p = strstr(text, "differences as expected: ");
    if (p == NULL) {
        p = strstr(text, "FAIL: ");
    }
    if (p != NULL) {
        int fields = 0;
        int runs = 0;
        if (sscanf(p, "differences as expected: %d field(s), %d byte run(s)",
                   &fields, &runs) == 2
                || sscanf(p, "FAIL: %d field(s) and %d byte run(s) differ",
                          &fields, &runs) == 2) {
            counts->fields = fields;
            counts->runs = runs;
        }
    }
}

static int run_comparator(const Options *options, const Program *program,
                          const char *expected_dir, const char *actual_dir,
                          const char *entries_override, bool projected,
                          bool expect_diff, RunChildResult *result,
                          Counts *counts)
{
    const char *argv[24];
    size_t n = 0;
    char entries[64];
    size_t used = 0;
    size_t i;
    int status;
    if (entries_override != NULL) {
        snprintf(entries, sizeof(entries), "%s", entries_override);
    } else {
        for (i = 0; i < program->entry_count; i++) {
            int written = snprintf(entries + used, sizeof(entries) - used,
                                   "%s%s", i == 0 ? "" : ",",
                                   program->entries[i]);
            if (written < 0 || (size_t)written >= sizeof(entries) - used) {
                fail("entry list too long");
            }
            used += (size_t)written;
        }
    }
    argv[n++] = options->comparator;
    argv[n++] = "--expected";
    argv[n++] = expected_dir;
    argv[n++] = "--actual";
    argv[n++] = actual_dir;
    argv[n++] = "--entries";
    argv[n++] = entries;
    if (projected) {
        char manifest[PATH_SPACE * 2];
        path_join(manifest, sizeof(manifest), expected_dir, "manifest.json");
        /* manifest is a local buffer; copy into a stable slot below. */
        argv[n++] = "--projected";
        argv[n++] = "--program";
        argv[n++] = program->name;
        argv[n++] = "--manifest";
        {
            char *stable = xstrdup(manifest);
            argv[n++] = stable;
            if (expect_diff) {
                argv[n++] = "--expect-diff";
            }
            argv[n] = NULL;
            status = run_tool(argv, DEFAULT_TIMEOUT_MS, result);
            free(stable);
            goto done;
        }
    }
    if (expect_diff) {
        argv[n++] = "--expect-diff";
    }
    argv[n] = NULL;
    status = run_tool(argv, DEFAULT_TIMEOUT_MS, result);
done:
    if (status < 0) {
        print_child_failure("image_compare", result, status);
        counts->fields = 0;
        counts->runs = 0;
        counts->projections = 0;
        return status;
    }
    parse_counts(result->out, counts);
    return status;
}

/* ------------------------------------------------------------------ */
/* image-all                                                           */

static int run_mkimage(const char *mkimage, const char *obj,
                       const char *setup, const char *pin, const char *entry,
                       const char *out, int timeout_ms,
                       RunChildResult *result)
{
    const char *argv[16];
    size_t n = 0;
    int status;
    argv[n++] = mkimage;
    argv[n++] = "--obj";
    argv[n++] = obj;
    argv[n++] = "--setup";
    argv[n++] = setup;
    if (pin != NULL) {
        argv[n++] = "--setup-sha256";
        argv[n++] = pin;
    }
    argv[n++] = "--entry";
    argv[n++] = entry;
    argv[n++] = "--out";
    argv[n++] = out;
    argv[n] = NULL;
    status = run_tool(argv, timeout_ms, result);
    return status;
}

static int image_all(const Options *options)
{
    size_t failures = 0;
    size_t entries_done = 0;
    size_t projections = 0;
    size_t p;
    double started = 0.0;
    struct timespec start;
    struct timespec end;
    struct rusage usage;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (p = 0; p < sizeof(PROGRAMS) / sizeof(PROGRAMS[0]); p++) {
        const Program *program = &PROGRAMS[p];
        char setup[PATH_SPACE * 2];
        char expected[PATH_SPACE * 2];
        char actual[PATH_SPACE * 2];
        char manifest[PATH_SPACE * 2];
        char obj[PATH_SPACE * 2];
        char pin[65];
        char sha[65];
        Errors errors = {0};
        size_t e;
        bool program_failed = false;
        printf("--- %s ---\n", program->name);
        path_join(setup, sizeof(setup), options->root, program->setup);
        if (!file_exists(setup)) {
            printf("%s: FAIL, missing setup %s\n", program->name, setup);
            failures++;
            continue;
        }
        hash_file(setup, sha);
        if (program->kind == REF_LEGACY
                && strcmp(sha, ARCHIVAL_ADDART_SHA256) != 0) {
            printf("%s: FAIL, setup bytes are not archival\n", program->name);
            failures++;
            continue;
        }
        read_setup_pin(setup, pin);
        if (strcmp(sha, pin) != 0) {
            printf("%s: FAIL, setup sha256 %s != pin %s\n", program->name,
                   sha, pin);
            failures++;
            continue;
        }
        path_join(expected, sizeof(expected), options->reference_raw,
                  program->name);
        path_join(manifest, sizeof(manifest), expected, "manifest.json");
        if (verify_manifest(expected, manifest, "reference", &errors) != 0) {
            size_t i;
            for (i = 0; i < errors.count; i++) {
                printf("%s: FAIL, %s\n", program->name, errors.items[i]);
            }
            errors_free(&errors);
            failures++;
            continue;
        }
        errors_free(&errors);
        {
            char manifest_sha[65];
            hash_file(manifest, manifest_sha);
            if (program->manifest_sha256 != NULL
                    && strcmp(manifest_sha, program->manifest_sha256) != 0) {
                printf("%s: FAIL, manifest sha256 %s != pin %s\n",
                       program->name, manifest_sha,
                       program->manifest_sha256);
                failures++;
                continue;
            }
        }
        {
            char pep[PATH_SPACE * 2];
            path_join(pep, sizeof(pep), expected, "image-PEP.json");
            if (!file_exists(pep)) {
                printf("%s: FAIL, missing expected fixture in %s\n",
                       program->name, expected);
                failures++;
                continue;
            }
        }
        path_join(actual, sizeof(actual), options->out, program->name);
        mkdir_p(actual);
        {
            char objects_dir[PATH_SPACE * 2];
            char name[256];
            path_join(objects_dir, sizeof(objects_dir), options->root,
                      "objects/mcontobi");
            snprintf(name, sizeof(name), "%s.obj", program->name);
            path_join(obj, sizeof(obj), objects_dir, name);
        }
        for (e = 0; e < program->entry_count; e++) {
            RunChildResult run;
            int status;
            memset(&run, 0, sizeof(run));
            status = run_mkimage(options->mkimage, obj, setup, pin,
                                 program->entries[e], actual,
                                 DEFAULT_TIMEOUT_MS, &run);
            if (status != 0) {
                print_child_failure(program->name, &run, status);
                program_failed = true;
                failures++;
            }
            run_child_result_free(&run);
        }
        if (program_failed) {
            continue;
        }
        {
            RunChildResult run;
            Counts counts;
            int status;
            memset(&run, 0, sizeof(run));
            status = run_comparator(options, program, expected, actual,
                                    NULL, program->kind == REF_PROJECTED,
                                    false, &run, &counts);
            print_comparator_body(run.out);
            if (status != 0) {
                printf("%s: FAIL, %d field(s), %d byte run(s)\n",
                       program->name, counts.fields, counts.runs);
                failures++;
            } else {
                if (program->kind == REF_PROJECTED) {
                    printf("%s: PASS (%zu entries, %d validated schema "
                           "projection(s))\n", program->name,
                           program->entry_count, counts.projections);
                    projections += (size_t)counts.projections;
                } else {
                    printf("%s: PASS (%zu entries)\n", program->name,
                           program->entry_count);
                }
                entries_done += program->entry_count;
            }
            run_child_result_free(&run);
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &end);
    started = (double)(end.tv_sec - start.tv_sec)
            + (double)(end.tv_nsec - start.tv_nsec) / 1e9;
    getrusage(RUSAGE_CHILDREN, &usage);
    if (failures != 0) {
        printf("image-all: FAIL (%zu program(s)/run(s) failed); wall %.3fs, "
               "peak child RSS %ld KiB\n", failures, started,
               usage.ru_maxrss);
        return 1;
    }
    printf("image-all: PASS (%zu entries, %zu validated schema "
           "projections); wall %.3fs, peak child RSS %ld KiB\n",
           entries_done, projections, started, usage.ru_maxrss);
    return 0;
}

/* ------------------------------------------------------------------ */
/* setup/object mutation helpers                                       */

static JsonEdit *load_setup_doc(const char *path)
{
    char err[512];
    JsonEdit *doc = json_edit_load(path, err, sizeof(err));
    if (doc == NULL) {
        fail("cannot load %s: %s", path, err);
    }
    return doc;
}

static void write_setup_doc(const char *path, JsonEdit *doc)
{
    if (!json_edit_write(path, doc)) {
        fail("cannot write %s", path);
    }
}

static const char *node_string_value(JsonEdit *node)
{
    if (node == NULL || node->type != JSON_EDIT_STRING) {
        fail("expected a JSON string");
    }
    return node->string;
}

static int64_t node_number_value(JsonEdit *node)
{
    if (node == NULL || node->type != JSON_EDIT_NUMBER) {
        fail("expected a JSON integer");
    }
    return node->number;
}

static JsonEdit *setup_writes(JsonEdit *setup)
{
    JsonEdit *activation = json_edit_object_get(setup, "activation");
    JsonEdit *writes = json_edit_object_get(activation, "known_static_writes");
    if (writes == NULL || writes->type != JSON_EDIT_ARRAY
            || writes->item_count == 0) {
        fail("setup has no activation writes");
    }
    return writes;
}

static void flip_hex_first_byte(char *hex)
{
    unsigned value;
    char converted[3];
    if (strlen(hex) < 2
            || sscanf(hex, "%2x", &value) != 1) {
        fail("invalid hex byte string");
    }
    value ^= 1;
    snprintf(converted, sizeof(converted), "%02x", value);
    memcpy(hex, converted, 2);
}

static void setup_set_object_sha(JsonEdit *setup, const char *digest)
{
    json_edit_object_set(setup, "object_sha256",
                         json_edit_string(digest));
}

static void flip_object_byte(const char *path, int64_t offset)
{
    char *data;
    size_t size;
    if (read_whole(path, &data, &size) != 0
            || offset < 0 || (uint64_t)offset >= size) {
        fail("cannot flip object byte %lld in %s", (long long)offset, path);
    }
    data[offset] = (char)(data[offset] ^ 1);
    if (write_whole(path, data, size) != 0) {
        fail("cannot write %s", path);
    }
    free(data);
}

static void sha256_file_hex(const char *path, char hex[65])
{
    hash_file(path, hex);
}

/* ------------------------------------------------------------------ */
/* C object parser and exact negative cases                           */

static bool reloc_covered(JsonEdit *setup, int64_t static_offset)
{
    JsonEdit *writes = setup_writes(setup);
    size_t i;
    for (i = 0; i < writes->item_count; i++) {
        JsonEdit *write = writes->items[i];
        JsonEdit *offset = json_edit_object_get(write, "offset");
        JsonEdit *bytes = json_edit_object_get(write, "bytes");
        int64_t start = node_number_value(offset);
        int64_t end = start + (int64_t)(strlen(node_string_value(bytes)) / 2);
        if (start < static_offset + 8 && static_offset < end) {
            return true;
        }
    }
    return false;
}

static bool choose_relocation(const IbmiObj *objdoc, JsonEdit *setup,
                              int64_t *file_offset, int64_t *static_offset)
{
    size_t i;
    for (i = 0; i < objdoc->npointer_relocs; i++) {
        const IbmiPointerRelocation *reloc = &objdoc->pointer_relocs[i];
        *file_offset = (int64_t)reloc->file_offset;
        *static_offset = (int64_t)reloc->static_offset;
        if (!reloc_covered(setup, *static_offset)) {
            return true;
        }
    }
    return false;
}

static bool choose_code_offset(const IbmiObj *objdoc, int64_t *code_offset)
{
    size_t i;
    for (i = 0; i < objdoc->nprocedures; i++) {
        const IbmiProcedure *proc = &objdoc->procedures[i];
        if (proc->proc_type != 3 && proc->code_file_offset >= 0) {
            *code_offset = proc->code_file_offset;
            return true;
        }
    }
    return false;
}

static bool has_marker(const char *text, const char *marker)
{
    return text != NULL && strstr(text, marker) != NULL;
}

static bool run_exact_case(const Options *options, const char *name,
                           const char *obj, const char *setup,
                           const char *expected, const char *work,
                           const char *const *markers, size_t marker_count,
                           Counts *counts_out)
{
    char outdir[PATH_SPACE * 2];
    const char *entries[2] = {"PEP", "ADDART"};
    size_t e;
    RunChildResult run;
    Counts counts;
    bool ok = true;
    memset(counts_out, 0, sizeof(*counts_out));
    path_join(outdir, sizeof(outdir), work, name);
    mkdir_p(outdir);
    for (e = 0; e < 2; e++) {
        int status;
        memset(&run, 0, sizeof(run));
        status = run_mkimage(options->mkimage, obj, setup, NULL, entries[e],
                             outdir, NEG_TIMEOUT_MS, &run);
        if (status != 0 || sanitizer_marker(run.err) != NULL) {
            print_child_failure(name, &run, status);
            run_child_result_free(&run);
            return false;
        }
        run_child_result_free(&run);
    }
    {
        const char *argv[16];
        size_t n = 0;
        int status;
        char entry_list[32];
        snprintf(entry_list, sizeof(entry_list), "PEP,ADDART");
        argv[n++] = options->comparator;
        argv[n++] = "--expected";
        argv[n++] = expected;
        argv[n++] = "--actual";
        argv[n++] = outdir;
        argv[n++] = "--entries";
        argv[n++] = entry_list;
        argv[n++] = "--expect-diff";
        argv[n] = NULL;
        memset(&run, 0, sizeof(run));
        status = run_tool(argv, DEFAULT_TIMEOUT_MS, &run);
        printf("--- %s ---\n", name);
        print_comparator_body(run.out);
        parse_counts(run.out, &counts);
        if (status != 0 || sanitizer_marker(run.err) != NULL) {
            print_child_failure(name, &run, status);
            ok = false;
        } else if (counts.fields + counts.runs == 0) {
            printf("%s: FAIL, no difference was reported\n", name);
            ok = false;
        }
        for (e = 0; e < marker_count; e++) {
            if (!has_marker(run.out, markers[e])) {
                printf("%s: FAIL, expected to see '%s' in the diff\n", name,
                       markers[e]);
                ok = false;
            }
        }
        printf("%s: %s: %d field(s), %d byte run(s) reported\n", name,
               ok ? "PASS" : "FAIL", counts.fields, counts.runs);
        run_child_result_free(&run);
    }
    *counts_out = counts;
    return ok;
}

static bool bin_length_case(const Options *options, const char *name,
                            const char *entry, const char *expected,
                            const char *work, bool append)
{
    char case_dir[PATH_SPACE * 2];
    char from[PATH_SPACE * 2];
    char to[PATH_SPACE * 3];
    char bin[PATH_SPACE * 3];
    char *data;
    size_t size;
    const char *argv[14];
    size_t n = 0;
    RunChildResult run;
    Counts counts;
    int status;
    bool ok;
    path_join(case_dir, sizeof(case_dir), work, name);
    mkdir_p(case_dir);
    snprintf(to, sizeof(to), "%s/image-%s.json", case_dir, entry);
    path_join(from, sizeof(from), expected, "image-PEP.json");
    snprintf(to, sizeof(to), "%s/image-%s.json", case_dir, entry);
    {
        char source[PATH_SPACE * 3];
        snprintf(source, sizeof(source), "%s/image-%s.json", expected, entry);
        if (!copy_file(source, to)) {
            fail("cannot copy %s", source);
        }
        snprintf(source, sizeof(source), "%s/state-%s.json", expected, entry);
        snprintf(to, sizeof(to), "%s/state-%s.json", case_dir, entry);
        if (!copy_file(source, to)) {
            fail("cannot copy %s", source);
        }
    }
    snprintf(bin, sizeof(bin), "%s/image-%s.bin", case_dir, entry);
    path_join(from, sizeof(from), expected, "image-PEP.bin");
    {
        char source[PATH_SPACE * 3];
        snprintf(source, sizeof(source), "%s/image-%s.bin", expected, entry);
        if (read_whole(source, &data, &size) != 0) {
            fail("cannot read %s", source);
        }
    }
    if (append) {
        data = realloc(data, size + 4);
        if (data == NULL) {
            fail("out of memory");
        }
        memset(data + size, 0, 4);
        size += 4;
    } else {
        if (size < 4) {
            fail("bin too small");
        }
        size -= 4;
    }
    if (write_whole(bin, data, size) != 0) {
        fail("cannot write %s", bin);
    }
    free(data);
    argv[n++] = options->comparator;
    argv[n++] = "--expected";
    argv[n++] = expected;
    argv[n++] = "--actual";
    argv[n++] = case_dir;
    argv[n++] = "--entries";
    argv[n++] = entry;
    argv[n++] = "--expect-diff";
    argv[n] = NULL;
    memset(&run, 0, sizeof(run));
    status = run_tool(argv, DEFAULT_TIMEOUT_MS, &run);
    printf("--- %s ---\n", name);
    if (status < 0) {
        print_child_failure(name, &run, status);
    }
    print_comparator_body(run.out);
    parse_counts(run.out, &counts);
    ok = status == 0 && counts.fields == 0 && counts.runs >= 1
        && has_marker(run.out, "IDENTICAL") && has_marker(run.out, "size");
    printf("%s: %s: JSON unchanged, %d length/byte difference(s)\n", name,
           ok ? "PASS" : "FAIL", counts.runs);
    run_child_result_free(&run);
    (void)from;
    return ok;
}

static bool truncated_case(const Options *options, const char *expected,
                           const char *work, JsonEdit *setup,
                           const char *obj_data, size_t obj_size)
{
    char case_dir[PATH_SPACE * 2];
    char obj_path[PATH_SPACE * 2];
    char setup_path[PATH_SPACE * 2];
    char out_dir[PATH_SPACE * 2];
    char sha[65];
    char listing[512];
    RunChildResult run;
    int status;
    size_t shortened;
    bool ok;
    path_join(case_dir, sizeof(case_dir), work, "truncated");
    mkdir_p(case_dir);
    path_join(obj_path, sizeof(obj_path), case_dir, "ADDART.obj");
    shortened = obj_size > 0x2000 ? obj_size - 0x2000 : obj_size / 2;
    if (write_whole(obj_path, obj_data, shortened) != 0) {
        fail("cannot write truncated object");
    }
    sha256_hex(obj_data, shortened, sha);
    setup_set_object_sha(setup, sha);
    path_join(setup_path, sizeof(setup_path), case_dir, "setup.json");
    write_setup_doc(setup_path, setup);
    path_join(out_dir, sizeof(out_dir), case_dir, "out");
    mkdir_p(out_dir);
    memset(&run, 0, sizeof(run));
    status = run_mkimage(options->mkimage, obj_path, setup_path, NULL, "PEP",
                         out_dir, NEG_TIMEOUT_MS, &run);
    list_dir(out_dir, listing, sizeof(listing));
    ok = status == 1 && sanitizer_marker(run.err) == NULL
        && has_marker(run.err, "mkimage:") && strcmp(listing, "nothing") == 0;
    printf("--- truncated ---\n%s%s", run.err == NULL ? "" : run.err,
           run.err != NULL && run.err[0] != '\0'
               && run.err[strlen(run.err) - 1] != '\n' ? "\n" : "");
    printf("truncated: %s: exit %d, wrote %s\n", ok ? "PASS" : "FAIL",
           status, listing);
    run_child_result_free(&run);
    (void)options;
    (void)expected;
    return ok;
}

static int image_negative(const Options *options)
{
    IbmiObj objdoc;
    char parse_error[IBMI_ERR_MAX];
    JsonEdit *setup;
    char work_obj[PATH_SPACE * 2];
    char work_setup[PATH_SPACE * 2];
    char copied[PATH_SPACE * 2];
    char sha[65];
    char *obj_data;
    size_t obj_size;
    bool ok = true;
    Counts counts;
    static const char *reloc_markers[] = {"/relocations/", "/old", "/new",
                                          "/loaded"};
    static const char *code_markers[] = {"blob 0x", "ADDART.obj",
                                         "/memory/sha256"};
    static const char *setup_markers[] = {
        "/activation/known_static_writes/0/bytes", "/memory/sha256"};
    int64_t file_offset = 0;
    int64_t static_offset = 0;
    int64_t code_offset = 0;
    remove_tree(options->work);
    mkdir_p(options->work);
    if (read_whole(options->obj, &obj_data, &obj_size) != 0) {
        fail("cannot read %s", options->obj);
    }
    setup = load_setup_doc(options->setup);
    memset(&objdoc, 0, sizeof(objdoc));
    if (ibmi_obj_parse((const uint8_t *)obj_data, obj_size, &objdoc,
                       parse_error, sizeof(parse_error)) != 0) {
        printf("object: FAIL: %s\n", parse_error);
        free(obj_data);
        json_edit_free(setup);
        return 1;
    }
    /* 1. relocation target slot outside the activation writes. */
    if (!choose_relocation(&objdoc, setup, &file_offset, &static_offset)) {
        printf("reloc: FAIL, no relocation slot outside the activation "
               "writes\n");
        ok = false;
    } else {
        path_join(work_obj, sizeof(work_obj), options->work, "reloc");
        path_join(work_setup, sizeof(work_setup), work_obj, "setup.json");
        mkdir_p(work_obj);
        path_join(copied, sizeof(copied), work_obj, "ADDART.obj");
        if (write_whole(copied, obj_data, obj_size) != 0) {
            fail("cannot write %s", copied);
        }
        flip_object_byte(copied, file_offset + 7);
        {
            char *mutated;
            size_t mutated_size;
            if (read_whole(copied, &mutated, &mutated_size) != 0) {
                fail("cannot read %s", copied);
            }
            sha256_hex(mutated, mutated_size, sha);
            free(mutated);
        }
        setup_set_object_sha(setup, sha);
        write_setup_doc(work_setup, setup);
        printf("reloc: object byte 0x%llx flips relocation static+0x%llx\n",
               (long long)(file_offset + 7), (long long)static_offset);
        ok = run_exact_case(options, "reloc", copied, work_setup,
                            options->expected, options->work, reloc_markers,
                            sizeof(reloc_markers) / sizeof(reloc_markers[0]),
                            &counts) && ok;
    }
    /* 2. first mapped code byte of the user entry. */
    if (!choose_code_offset(&objdoc, &code_offset)) {
        printf("code: FAIL, no mapped code entry\n");
        ok = false;
    } else {
        path_join(work_obj, sizeof(work_obj), options->work, "code");
        path_join(work_setup, sizeof(work_setup), work_obj, "setup.json");
        mkdir_p(work_obj);
        path_join(copied, sizeof(copied), work_obj, "ADDART.obj");
        if (write_whole(copied, obj_data, obj_size) != 0) {
            fail("cannot write %s", copied);
        }
        flip_object_byte(copied, code_offset);
        {
            char *mutated;
            size_t mutated_size;
            if (read_whole(copied, &mutated, &mutated_size) != 0) {
                fail("cannot read %s", copied);
            }
            sha256_hex(mutated, mutated_size, sha);
            free(mutated);
        }
        setup_set_object_sha(setup, sha);
        write_setup_doc(work_setup, setup);
        printf("code: object byte 0x%llx (user entry) flips\n",
               (long long)code_offset);
        ok = run_exact_case(options, "code", copied, work_setup,
                            options->expected, options->work, code_markers,
                            sizeof(code_markers) / sizeof(code_markers[0]),
                            &counts) && ok;
    }
    /* 3. first activation write byte. */
    json_edit_free(setup);
    setup = load_setup_doc(options->setup);
    {
        JsonEdit *writes = setup_writes(setup);
        JsonEdit *first = writes->items[0];
        JsonEdit *bytes = json_edit_object_get(first, "bytes");
        path_join(work_obj, sizeof(work_obj), options->work, "setup");
        path_join(work_setup, sizeof(work_setup), work_obj, "setup.json");
        mkdir_p(work_obj);
        flip_hex_first_byte(bytes->string);
        write_setup_doc(work_setup, setup);
        printf("setup: activation write 0x%llx byte 0 flips\n",
               (long long)node_number_value(
                   json_edit_object_get(first, "offset")));
        ok = run_exact_case(options, "setup", options->obj, work_setup,
                            options->expected, options->work, setup_markers,
                            sizeof(setup_markers) / sizeof(setup_markers[0]),
                            &counts) && ok;
    }
    /* 4. length-only changes with unchanged JSON. */
    ok = bin_length_case(options, "bin-append", "PEP", options->expected,
                         options->work, true) && ok;
    ok = bin_length_case(options, "bin-truncate", "ADDART", options->expected,
                         options->work, false) && ok;
    /* 5. truncated object. */
    json_edit_free(setup);
    setup = load_setup_doc(options->setup);
    ok = truncated_case(options, options->expected, options->work, setup,
                        obj_data, obj_size) && ok;
    ibmi_obj_free(&objdoc);
    json_edit_free(setup);
    free(obj_data);
    printf("negative proof: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

/* ------------------------------------------------------------------ */
/* per-program 1.1 negatives                                           */

static bool setup_object_sha_matches(JsonEdit *doc_sha, const char *obj_path)
{
    char actual[65];
    hash_file(obj_path, actual);
    return strcmp(node_string_value(doc_sha), actual) == 0;
}

static bool produced_empty(const char *out)
{
    char listing[512];
    list_dir(out, listing, sizeof(listing));
    return strcmp(listing, "nothing") == 0;
}

static JsonEdit *record_buffer_entry(const char *address, int64_t length)
{
    JsonEdit *entry = json_edit_object();
    json_edit_object_set(entry, "address", json_edit_string(address));
    json_edit_object_set(entry, "length", json_edit_number(length));
    return entry;
}

static JsonEdit *setup_record_buffers(JsonEdit *setup)
{
    JsonEdit *memory = json_edit_object_get(setup, "memory");
    return json_edit_object_get(memory, "record_buffers");
}

/* A structural record-buffer defect must fail the setup load and leave the
 * output directory empty. */
static bool record_buffer_rejection_case(const Options *options,
                                         const char *program_name,
                                         const char *program_work,
                                         const char *obj_path,
                                         const char *label, JsonEdit *doc,
                                         const char *marker)
{
    char case_dir[PATH_SPACE * 2];
    char case_setup[PATH_SPACE * 2];
    char case_out[PATH_SPACE * 2];
    char pin[65];
    RunChildResult run;
    int status;
    bool ok;
    path_join(case_dir, sizeof(case_dir), program_work, label);
    mkdir_p(case_dir);
    path_join(case_setup, sizeof(case_setup), case_dir, "setup.json");
    write_setup_doc(case_setup, doc);
    sha256_file_hex(case_setup, pin);
    path_join(case_out, sizeof(case_out), case_dir, "out");
    mkdir_p(case_out);
    memset(&run, 0, sizeof(run));
    status = run_mkimage(options->mkimage, obj_path, case_setup, pin, "PEP",
                         case_out, NEG_TIMEOUT_MS, &run);
    ok = status == 1 && sanitizer_marker(run.err) == NULL
        && has_marker(run.err, marker) && produced_empty(case_out);
    printf("%s/%s: %s: %s", program_name, label, ok ? "PASS" : "FAIL",
           run.err == NULL ? "" : run.err);
    if (run.err != NULL && run.err[0] != '\0'
            && run.err[strlen(run.err) - 1] != '\n') {
        putchar('\n');
    }
    run_child_result_free(&run);
    return ok;
}

/* A structurally valid but wrong/absent region must build and then be
 * caught by the projected comparison. */
static bool record_buffer_comparison_case(const Options *options,
                                          const Program *program,
                                          const char *program_work,
                                          const char *obj_path,
                                          const char *label, JsonEdit *doc,
                                          const char *marker)
{
    char case_dir[PATH_SPACE * 2];
    char case_setup[PATH_SPACE * 2];
    char case_out[PATH_SPACE * 2];
    char expected[PATH_SPACE * 2];
    char pin[65];
    RunChildResult run;
    Counts counts;
    int status;
    bool ok;
    path_join(case_dir, sizeof(case_dir), program_work, label);
    mkdir_p(case_dir);
    path_join(case_setup, sizeof(case_setup), case_dir, "setup.json");
    write_setup_doc(case_setup, doc);
    sha256_file_hex(case_setup, pin);
    path_join(case_out, sizeof(case_out), case_dir, "out");
    mkdir_p(case_out);
    memset(&run, 0, sizeof(run));
    status = run_mkimage(options->mkimage, obj_path, case_setup, pin, "PEP",
                         case_out, NEG_TIMEOUT_MS, &run);
    if (status != 0 || sanitizer_marker(run.err) != NULL) {
        print_child_failure(label, &run, status);
        run_child_result_free(&run);
        return false;
    }
    run_child_result_free(&run);
    path_join(expected, sizeof(expected), options->reference_raw,
              program->name);
    memset(&run, 0, sizeof(run));
    status = run_comparator(options, program, expected, case_out, "PEP", true,
                            true, &run, &counts);
    ok = status == 0 && counts.fields + counts.runs > 0
        && has_marker(run.out, marker);
    printf("%s/%s: %s: %d field(s), %d byte run(s)\n", program->name, label,
           ok ? "PASS" : "FAIL", counts.fields, counts.runs);
    if (!ok) {
        print_comparator_body(run.out);
    }
    run_child_result_free(&run);
    return ok;
}

static bool object_has_static_pbv(const IbmiObj *obj)
{
    size_t i;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (strcmp(imp->kind, "static") == 0 && imp->target_file >= 0) {
            return true;
        }
    }
    return false;
}

static void zero_object_u32(const char *path, int64_t offset)
{
    char *data;
    size_t size;
    if (read_whole(path, &data, &size) != 0
            || offset < 0 || (uint64_t)offset + 4 > size) {
        fail("cannot zero object word 0x%llx in %s", (long long)offset, path);
    }
    memset(data + offset, 0, 4);
    if (write_whole(path, data, size) != 0) {
        fail("cannot write %s", path);
    }
    free(data);
}

static int image_negative_all(const Options *options)
{
    size_t failures = 0;
    size_t programs = 0;
    size_t p;
    struct timespec start;
    struct timespec end;
    struct rusage usage;
    double wall;
    clock_gettime(CLOCK_MONOTONIC, &start);
    remove_tree(options->work);
    mkdir_p(options->work);
    for (p = 0; p < sizeof(PROGRAMS) / sizeof(PROGRAMS[0]); p++) {
        const Program *program = &PROGRAMS[p];
        char setup_path[PATH_SPACE * 2];
        char obj_path[PATH_SPACE * 2];
        char objects_dir[PATH_SPACE * 2];
        char expected[PATH_SPACE * 2];
        char manifest[PATH_SPACE * 2];
        char program_work[PATH_SPACE * 2];
        char control_out[PATH_SPACE * 2];
        char pin[65];
        char setup_sha[65];
        JsonEdit *setup;
        JsonEdit *doc_sha;
        char original_sha[65];
        IbmiObj objdoc;
        char parse_error[IBMI_ERR_MAX];
        char *obj_data = NULL;
        size_t obj_size = 0;
        Errors errors = {0};
        RunChildResult run;
        Counts counts;
        int status;
        bool ok;
        if (program->kind != REF_PROJECTED) {
            continue;
        }
        programs++;
        printf("--- %s ---\n", program->name);
        path_join(setup_path, sizeof(setup_path), options->root,
                  program->setup);
        path_join(objects_dir, sizeof(objects_dir), options->root,
                  "objects/mcontobi");
        {
            char name[256];
            snprintf(name, sizeof(name), "%s.obj", program->name);
            path_join(obj_path, sizeof(obj_path), objects_dir, name);
        }
        path_join(expected, sizeof(expected), options->reference_raw,
                  program->name);
        path_join(manifest, sizeof(manifest), expected, "manifest.json");
        path_join(program_work, sizeof(program_work), options->work,
                  program->name);
        mkdir_p(program_work);
        if (!file_exists(setup_path)) {
            printf("%s: FAIL, missing setup %s\n", program->name, setup_path);
            failures++;
            continue;
        }
        hash_file(setup_path, setup_sha);
        read_setup_pin(setup_path, pin);
        if (strcmp(setup_sha, pin) != 0) {
            printf("%s: FAIL, setup digest does not match setup.sha256\n",
                   program->name);
            failures++;
            continue;
        }
        if (verify_manifest(expected, manifest, "reference", &errors) != 0) {
            size_t i;
            for (i = 0; i < errors.count; i++) {
                printf("%s: FAIL, %s\n", program->name, errors.items[i]);
            }
            errors_free(&errors);
            failures++;
            continue;
        }
        errors_free(&errors);
        {
            char manifest_sha[65];
            hash_file(manifest, manifest_sha);
            if (program->manifest_sha256 != NULL
                    && strcmp(manifest_sha, program->manifest_sha256) != 0) {
                printf("%s: FAIL, manifest sha256 %s != pin %s\n",
                       program->name, manifest_sha,
                       program->manifest_sha256);
                failures++;
                continue;
            }
        }
        {
            char pep[PATH_SPACE * 2];
            path_join(pep, sizeof(pep), expected, "image-PEP.json");
            if (!file_exists(pep)) {
                printf("%s: FAIL, expected fixture unavailable\n",
                       program->name);
                failures++;
                continue;
            }
        }
        setup = load_setup_doc(setup_path);
        doc_sha = json_edit_object_get(setup, "object_sha256");
        snprintf(original_sha, sizeof(original_sha), "%s",
                 node_string_value(doc_sha));
        if (!setup_object_sha_matches(doc_sha, obj_path)) {
            printf("%s: FAIL, object digest does not match the setup\n",
                   program->name);
            json_edit_free(setup);
            failures++;
            continue;
        }
        /* Control: pinned setup builds and compares cleanly. */
        {
            char control_dir[PATH_SPACE * 2];
            path_join(control_dir, sizeof(control_dir), program_work,
                      "control");
            path_join(control_out, sizeof(control_out), control_dir, "out");
        }
        mkdir_p(control_out);
        memset(&run, 0, sizeof(run));
        status = run_mkimage(options->mkimage, obj_path, setup_path, pin,
                             "PEP", control_out, NEG_TIMEOUT_MS, &run);
        if (status != 0 || sanitizer_marker(run.err) != NULL) {
            print_child_failure(program->name, &run, status);
            run_child_result_free(&run);
            json_edit_free(setup);
            failures++;
            continue;
        }
        run_child_result_free(&run);
        memset(&run, 0, sizeof(run));
        status = run_comparator(options, program, expected, control_out,
                                "PEP", true, false, &run, &counts);
        if (status != 0 || counts.fields != 0 || counts.runs != 0) {
            print_comparator_body(run.out);
            printf("%s/control: FAIL, %d field(s), %d byte run(s)\n",
                   program->name, counts.fields, counts.runs);
            run_child_result_free(&run);
            json_edit_free(setup);
            failures++;
            continue;
        }
        printf("%s/control: PASS\n", program->name);
        run_child_result_free(&run);
        /* digest: mutate object_sha256, keep the pinned digest. */
        {
            char case_dir[PATH_SPACE * 2];
            char case_setup[PATH_SPACE * 2];
            char case_out[PATH_SPACE * 2];
            char mutated[65];
            snprintf(mutated, sizeof(mutated), "%s", original_sha);
            mutated[0] = mutated[0] == '0' ? '1' : '0';
            setup_set_object_sha(setup, mutated);
            path_join(case_dir, sizeof(case_dir), program_work, "digest");
            mkdir_p(case_dir);
            path_join(case_setup, sizeof(case_setup), case_dir, "setup.json");
            write_setup_doc(case_setup, setup);
            path_join(case_out, sizeof(case_out), case_dir, "out");
            mkdir_p(case_out);
            memset(&run, 0, sizeof(run));
            status = run_mkimage(options->mkimage, obj_path, case_setup, pin,
                                 "PEP", case_out, NEG_TIMEOUT_MS, &run);
            ok = status == 1 && sanitizer_marker(run.err) == NULL
                && has_marker(run.err,
                              "setup sha256 does not match the trusted "
                              "digest") && produced_empty(case_out);
            printf("%s/digest: %s: %s", program->name, ok ? "PASS" : "FAIL",
                   run.err == NULL ? "" : run.err);
            if (run.err != NULL && run.err[0] != '\0'
                    && run.err[strlen(run.err) - 1] != '\n') {
                putchar('\n');
            }
            if (!ok) {
                failures++;
            }
            run_child_result_free(&run);
            setup_set_object_sha(setup, original_sha);
        }
        /* wrong-object: another program's object digest, self-consistent. */
        {
            const Program *other = NULL;
            size_t q;
            char case_dir[PATH_SPACE * 2];
            char case_setup[PATH_SPACE * 2];
            char case_out[PATH_SPACE * 2];
            JsonEdit *other_setup;
            char other_sha[65];
            for (q = 0; q < sizeof(PROGRAMS) / sizeof(PROGRAMS[0]); q++) {
                if (strcmp(PROGRAMS[q].name, program->name) != 0
                        && PROGRAMS[q].kind == REF_PROJECTED) {
                    other = &PROGRAMS[q];
                    break;
                }
            }
            if (other == NULL) {
                printf("%s/wrong-object: FAIL, no other 1.1 program\n",
                       program->name);
                failures++;
            } else {
                char other_path[PATH_SPACE * 2];
                path_join(other_path, sizeof(other_path), options->root,
                          other->setup);
                other_setup = load_setup_doc(other_path);
                snprintf(other_sha, sizeof(other_sha), "%s",
                         node_string_value(json_edit_object_get(
                             other_setup, "object_sha256")));
                json_edit_free(other_setup);
                setup_set_object_sha(setup, other_sha);
                path_join(case_dir, sizeof(case_dir), program_work,
                          "wrong-object");
                mkdir_p(case_dir);
                path_join(case_setup, sizeof(case_setup), case_dir,
                          "setup.json");
                write_setup_doc(case_setup, setup);
                sha256_file_hex(case_setup, pin);
                path_join(case_out, sizeof(case_out), case_dir, "out");
                mkdir_p(case_out);
                memset(&run, 0, sizeof(run));
                status = run_mkimage(options->mkimage, obj_path, case_setup,
                                     pin, "PEP", case_out, NEG_TIMEOUT_MS,
                                     &run);
                ok = status == 1 && sanitizer_marker(run.err) == NULL
                    && has_marker(run.err,
                                  "setup object_sha256 does not match the "
                                  ".obj") && produced_empty(case_out);
                printf("%s/wrong-object: %s: %s", program->name,
                       ok ? "PASS" : "FAIL",
                       run.err == NULL ? "" : run.err);
                if (run.err != NULL && run.err[0] != '\0'
                        && run.err[strlen(run.err) - 1] != '\n') {
                    putchar('\n');
                }
                if (!ok) {
                    failures++;
                }
                run_child_result_free(&run);
                setup_set_object_sha(setup, original_sha);
            }
        }
        /* field: first activation byte, or r31 for the four no-write
         * programs, with a self-consistent digest. */
        {
            char case_dir[PATH_SPACE * 2];
            char case_setup[PATH_SPACE * 2];
            char case_out[PATH_SPACE * 2];
            char address[96];
            char marker[96];
            JsonEdit *activation;
            JsonEdit *writes;
            uint64_t static_address;
            bool activation_case;
            path_join(case_dir, sizeof(case_dir), program_work, "field");
            mkdir_p(case_dir);
            path_join(case_setup, sizeof(case_setup), case_dir, "setup.json");
            activation = json_edit_object_get(setup, "activation");
            static_address = strtoull(
                node_string_value(json_edit_object_get(activation,
                                                       "static_address")),
                NULL, 16);
            writes = json_edit_object_get(activation, "known_static_writes");
            activation_case = writes != NULL
                && writes->type == JSON_EDIT_ARRAY && writes->item_count > 0;
            if (activation_case) {
                JsonEdit *first = writes->items[0];
                JsonEdit *bytes = json_edit_object_get(first, "bytes");
                uint64_t offset = (uint64_t)node_number_value(
                    json_edit_object_get(first, "offset"));
                flip_hex_first_byte(bytes->string);
                snprintf(marker, sizeof(marker),
                         "/activation/known_static_writes/0/bytes");
                snprintf(address, sizeof(address), "@ 0x%llx",
                         (unsigned long long)(static_address + offset));
            } else {
                JsonEdit *state = json_edit_object_get(setup, "initial_state");
                JsonEdit *gpr = json_edit_object_get(state, "gpr");
                JsonEdit *entry = NULL;
                char value[32];
                uint64_t old;
                size_t i;
                if (gpr == NULL || gpr->type != JSON_EDIT_ARRAY) {
                    fail("%s: setup has no initial_state.gpr array",
                         program->name);
                }
                for (i = 0; i < gpr->item_count; i++) {
                    if (node_number_value(json_edit_object_get(
                            gpr->items[i], "reg")) == 31) {
                        entry = gpr->items[i];
                        break;
                    }
                }
                if (entry == NULL) {
                    fail("%s: setup has no gpr r31", program->name);
                }
                old = strtoull(node_string_value(json_edit_object_get(
                        entry, "value")), NULL, 16);
                snprintf(value, sizeof(value), "0x%016llx",
                         (unsigned long long)(old + 0x1000));
                json_edit_object_set(entry, "value",
                                     json_edit_string(value));
                snprintf(marker, sizeof(marker),
                         "/registers/gpr/31/value/value");
                snprintf(address, sizeof(address),
                         "gpr r31 0x%llx -> 0x%llx",
                         (unsigned long long)old,
                         (unsigned long long)(old + 0x1000));
            }
            write_setup_doc(case_setup, setup);
            sha256_file_hex(case_setup, pin);
            path_join(case_out, sizeof(case_out), case_dir, "out");
            mkdir_p(case_out);
            memset(&run, 0, sizeof(run));
            status = run_mkimage(options->mkimage, obj_path, case_setup, pin,
                                 "PEP", case_out, NEG_TIMEOUT_MS, &run);
            if (status != 0 || sanitizer_marker(run.err) != NULL) {
                print_child_failure(program->name, &run, status);
                run_child_result_free(&run);
                failures++;
            } else {
                run_child_result_free(&run);
                memset(&run, 0, sizeof(run));
                status = run_comparator(options, program, expected, case_out,
                                        "PEP", true, true, &run, &counts);
                ok = status == 0 && counts.fields + counts.runs > 0
                    && has_marker(run.out, marker);
                if (activation_case) {
                    ok = ok && has_marker(run.out, address);
                }
                printf("%s/field: %s: %d field(s), %d byte run(s), %s\n",
                       program->name, ok ? "PASS" : "FAIL",
                       counts.fields, counts.runs, address);
                if (!ok) {
                    print_comparator_body(run.out);
                }
                if (!ok) {
                    failures++;
                }
                run_child_result_free(&run);
            }
        }
        /* static address: the setup page must match the object's PBV
         * target or fallback static base. */
        memset(&objdoc, 0, sizeof(objdoc));
        if (read_whole(obj_path, &obj_data, &obj_size) != 0) {
            fail("cannot read %s", obj_path);
        }
        if (ibmi_obj_parse((const uint8_t *)obj_data, obj_size, &objdoc,
                           parse_error, sizeof(parse_error)) != 0) {
            fail("%s: %s", obj_path, parse_error);
        }
        {
            char case_dir[PATH_SPACE * 2];
            char case_setup[PATH_SPACE * 2];
            char case_out[PATH_SPACE * 2];
            char original[64];
            char mutated[64];
            uint64_t address;
            JsonEdit *activation = json_edit_object_get(setup, "activation");
            JsonEdit *address_node = json_edit_object_get(activation,
                                                          "static_address");
            snprintf(original, sizeof(original), "%s",
                     node_string_value(address_node));
            address = strtoull(original, NULL, 16);
            snprintf(mutated, sizeof(mutated), "0x%016llx",
                     (unsigned long long)(address + 0x1000));
            json_edit_object_set(activation, "static_address",
                                 json_edit_string(mutated));
            path_join(case_dir, sizeof(case_dir), program_work,
                      "static-address");
            mkdir_p(case_dir);
            path_join(case_setup, sizeof(case_setup), case_dir, "setup.json");
            write_setup_doc(case_setup, setup);
            sha256_file_hex(case_setup, pin);
            path_join(case_out, sizeof(case_out), case_dir, "out");
            mkdir_p(case_out);
            memset(&run, 0, sizeof(run));
            status = run_mkimage(options->mkimage, obj_path, case_setup, pin,
                                 "PEP", case_out, NEG_TIMEOUT_MS, &run);
            ok = status == 1 && sanitizer_marker(run.err) == NULL
                && has_marker(run.err, "activation.static_address")
                && has_marker(run.err, "does not match the object's")
                && produced_empty(case_out);
            printf("%s/static-address: %s: %s", program->name,
                   ok ? "PASS" : "FAIL", run.err == NULL ? "" : run.err);
            if (run.err != NULL && run.err[0] != '\0'
                    && run.err[strlen(run.err) - 1] != '\n') {
                putchar('\n');
            }
            if (!ok) {
                failures++;
            }
            run_child_result_free(&run);
            json_edit_object_set(activation, "static_address",
                                 json_edit_string(original));
        }
        /* static initialization: the setup flag must match the object's
         * PBV presence, independent of the static page address. */
        {
            char case_dir[PATH_SPACE * 2];
            char case_setup[PATH_SPACE * 2];
            char case_out[PATH_SPACE * 2];
            JsonEdit *activation = json_edit_object_get(setup, "activation");
            JsonEdit *flag = json_edit_object_get(activation,
                                                  "static_initialized");
            bool had_flag = flag != NULL;
            bool original = !had_flag || flag->boolean;
            json_edit_object_set(activation, "static_initialized",
                                 json_edit_bool(!original));
            path_join(case_dir, sizeof(case_dir), program_work,
                      "static-initialized");
            mkdir_p(case_dir);
            path_join(case_setup, sizeof(case_setup), case_dir, "setup.json");
            write_setup_doc(case_setup, setup);
            sha256_file_hex(case_setup, pin);
            path_join(case_out, sizeof(case_out), case_dir, "out");
            mkdir_p(case_out);
            memset(&run, 0, sizeof(run));
            status = run_mkimage(options->mkimage, obj_path, case_setup, pin,
                                 "PEP", case_out, NEG_TIMEOUT_MS, &run);
            ok = status == 1 && sanitizer_marker(run.err) == NULL
                && has_marker(run.err, "static_initialized")
                && has_marker(run.err, "does not match the object")
                && produced_empty(case_out);
            printf("%s/static-initialized: %s (object PBV %s, declared %s, "
                   "setup %s)\n", program->name, ok ? "PASS" : "FAIL",
                   object_has_static_pbv(&objdoc) ? "yes" : "no",
                   original ? "true" : "false",
                   !original ? "true" : "false");
            if (!ok) {
                printf("%s", run.err == NULL ? "" : run.err);
                failures++;
            }
            run_child_result_free(&run);
            if (had_flag) {
                json_edit_object_set(activation, "static_initialized",
                                     json_edit_bool(original));
            } else {
                json_edit_object_del(activation, "static_initialized");
            }
        }
        /* Module constants: zero pointer records with a nonzero size still
         * list the descriptor-base segment; a zero size must not. */
        if (objdoc.module_constants_offset >= 0
                && objdoc.module_constants_size != 0
                && objdoc.n_module_constant_pointers == 0) {
            char control_image[PATH_SPACE * 3];
            char case_dir[PATH_SPACE * 2];
            char case_obj[PATH_SPACE * 2];
            char case_setup[PATH_SPACE * 2];
            char case_out[PATH_SPACE * 2];
            char image_path[PATH_SPACE * 3];
            char *text = NULL;
            size_t text_len = 0;
            bool control_has;
            bool built;
            bool no_segment = false;
            bool compared = false;
            path_join(control_image, sizeof(control_image), control_out,
                      "image-PEP.json");
            if (read_whole(control_image, &text, &text_len) != 0) {
                fail("cannot read %s", control_image);
            }
            control_has = has_marker(text, "object-module-constants");
            free(text);
            text = NULL;
            path_join(case_dir, sizeof(case_dir), program_work,
                      "module-constants-zero-size");
            mkdir_p(case_dir);
            {
                char name[256];
                snprintf(name, sizeof(name), "%s.obj", program->name);
                path_join(case_obj, sizeof(case_obj), case_dir, name);
            }
            if (!copy_file(obj_path, case_obj)) {
                fail("cannot copy %s", obj_path);
            }
            zero_object_u32(case_obj, objdoc.module_constants_offset);
            {
                char *mutated = NULL;
                size_t mutated_size = 0;
                if (read_whole(case_obj, &mutated, &mutated_size) != 0) {
                    fail("cannot read %s", case_obj);
                }
                sha256_hex(mutated, mutated_size, pin);
                free(mutated);
            }
            setup_set_object_sha(setup, pin);
            path_join(case_setup, sizeof(case_setup), case_dir, "setup.json");
            write_setup_doc(case_setup, setup);
            sha256_file_hex(case_setup, pin);
            path_join(case_out, sizeof(case_out), case_dir, "out");
            mkdir_p(case_out);
            memset(&run, 0, sizeof(run));
            status = run_mkimage(options->mkimage, case_obj, case_setup, pin,
                                 "PEP", case_out, NEG_TIMEOUT_MS, &run);
            built = status == 0 && sanitizer_marker(run.err) == NULL;
            if (!built) {
                print_child_failure(program->name, &run, status);
                run_child_result_free(&run);
            } else {
                run_child_result_free(&run);
                path_join(image_path, sizeof(image_path), case_out,
                          "image-PEP.json");
                if (read_whole(image_path, &text, &text_len) != 0) {
                    fail("cannot read %s", image_path);
                }
                no_segment = !has_marker(text, "object-module-constants");
                free(text);
                text = NULL;
                memset(&run, 0, sizeof(run));
                status = run_comparator(options, program, expected, case_out,
                                        "PEP", true, true, &run, &counts);
                compared = status == 0 && counts.fields + counts.runs > 0
                    && has_marker(run.out, "/memory/segments")
                    && has_marker(run.out, "object-module-constants");
                printf("%s/module-constants-zero-size: %s: control segment "
                       "%s, zero-size segment %s, %d field(s), %d byte "
                       "run(s)\n", program->name,
                       (control_has && no_segment && compared)
                           ? "PASS" : "FAIL",
                       control_has ? "present" : "MISSING",
                       no_segment ? "absent" : "PRESENT",
                       counts.fields, counts.runs);
                if (!compared) {
                    print_comparator_body(run.out);
                }
                run_child_result_free(&run);
            }
            if (!built || !control_has || !no_segment || !compared) {
                failures++;
            }
            setup_set_object_sha(setup, original_sha);
        }
        /* Record buffers: memory.record_buffers is an optional initial
         * unknown region.  Programs whose recording has emulator-owned
         * buffers carry it; everything else must omit it.  Structural
         * defects are rejected by the setup loader, while a valid but
         * wrong/absent region builds and is caught by the comparison.
         * Reload the pinned document: the field case above mutates its
         * first activation byte and does not restore it. */
        json_edit_free(setup);
        setup = load_setup_doc(setup_path);
        {
            JsonEdit *buffers = setup_record_buffers(setup);
            bool has_buffers = buffers != NULL
                && buffers->type == JSON_EDIT_ARRAY
                && buffers->item_count > 0;
            bool rb_ok = true;
            if (has_buffers) {
                JsonEdit *doc;
                JsonEdit *memory;
                JsonEdit *first;
                doc = json_edit_clone(setup);
                memory = json_edit_object_get(doc, "memory");
                json_edit_object_set(memory, "record_buffers",
                                     json_edit_null());
                rb_ok = record_buffer_rejection_case(
                    options, program->name, program_work, obj_path,
                    "record-buffers-null", doc,
                    "record_buffers is not an array") && rb_ok;
                json_edit_free(doc);

                doc = json_edit_clone(setup);
                buffers = setup_record_buffers(doc);
                first = buffers->items[0];
                json_edit_object_set(first, "address", json_edit_null());
                rb_ok = record_buffer_rejection_case(
                    options, program->name, program_work, obj_path,
                    "record-buffers-address", doc,
                    "address is missing or not a hex value") && rb_ok;
                json_edit_free(doc);

                doc = json_edit_clone(setup);
                buffers = setup_record_buffers(doc);
                first = buffers->items[0];
                json_edit_object_del(first, "length");
                rb_ok = record_buffer_rejection_case(
                    options, program->name, program_work, obj_path,
                    "record-buffers-length", doc,
                    "length is missing or not an integer") && rb_ok;
                json_edit_free(doc);

                doc = json_edit_clone(setup);
                buffers = setup_record_buffers(doc);
                json_edit_array_push(buffers,
                                     json_edit_clone(buffers->items[0]));
                rb_ok = record_buffer_rejection_case(
                    options, program->name, program_work, obj_path,
                    "record-buffers-duplicate", doc, "overlaps region")
                    && rb_ok;
                json_edit_free(doc);

                doc = json_edit_clone(setup);
                memory = json_edit_object_get(doc, "memory");
                buffers = json_edit_object_get(memory, "record_buffers");
                first = buffers->items[0];
                {
                    uint64_t memory_size = (uint64_t)node_number_value(
                        json_edit_object_get(memory, "size"));
                    char address[32];
                    if (memory_size < 0x800) {
                        fail("setup memory is too small for the record-"
                             "buffer case");
                    }
                    snprintf(address, sizeof(address), "0x%016llx",
                             (unsigned long long)(memory_size - 0x800));
                    json_edit_object_set(first, "address",
                                         json_edit_string(address));
                }
                json_edit_object_set(first, "length",
                                     json_edit_number(0x1000));
                rb_ok = record_buffer_rejection_case(
                    options, program->name, program_work, obj_path,
                    "record-buffers-outside", doc,
                    "record-buffer region 0 is outside the image") && rb_ok;
                json_edit_free(doc);

                doc = json_edit_clone(setup);
                memory = json_edit_object_get(doc, "memory");
                json_edit_object_del(memory, "record_buffers");
                rb_ok = record_buffer_comparison_case(
                    options, program, program_work, obj_path,
                    "record-buffers-absent", doc, "/memory/unknown_ranges")
                    && rb_ok;
                json_edit_free(doc);

                doc = json_edit_clone(setup);
                buffers = setup_record_buffers(doc);
                first = buffers->items[0];
                {
                    const char *text = node_string_value(
                        json_edit_object_get(first, "address"));
                    uint64_t address = strtoull(text, NULL, 16);
                    char shifted[32];
                    snprintf(shifted, sizeof(shifted), "0x%016llx",
                             (unsigned long long)(address + 0x1000));
                    json_edit_object_set(first, "address",
                                         json_edit_string(shifted));
                }
                rb_ok = record_buffer_comparison_case(
                    options, program, program_work, obj_path,
                    "record-buffers-wrong-address", doc,
                    "/memory/unknown_ranges") && rb_ok;
                json_edit_free(doc);

                doc = json_edit_clone(setup);
                buffers = setup_record_buffers(doc);
                first = buffers->items[0];
                {
                    int64_t length = node_number_value(
                        json_edit_object_get(first, "length"));
                    if (length < 2) {
                        fail("record-buffer case length is too small");
                    }
                    json_edit_object_set(first, "length",
                                         json_edit_number(length / 2));
                }
                rb_ok = record_buffer_comparison_case(
                    options, program, program_work, obj_path,
                    "record-buffers-wrong-length", doc,
                    "/memory/unknown_ranges") && rb_ok;
                json_edit_free(doc);
            } else {
                JsonEdit *doc = json_edit_clone(setup);
                JsonEdit *memory = json_edit_object_get(doc, "memory");
                JsonEdit *array = json_edit_array();
                json_edit_array_push(array,
                                     record_buffer_entry(
                                         "0x0000000000330000", 0x1000));
                json_edit_object_set(memory, "record_buffers", array);
                rb_ok = record_buffer_comparison_case(
                    options, program, program_work, obj_path,
                    "record-buffers-unexpected", doc,
                    "/memory/unknown_ranges");
                json_edit_free(doc);
            }
            if (!rb_ok) {
                failures++;
            }
        }
        ibmi_obj_free(&objdoc);
        free(obj_data);
        json_edit_free(setup);
    }
    clock_gettime(CLOCK_MONOTONIC, &end);
    wall = (double)(end.tv_sec - start.tv_sec)
         + (double)(end.tv_nsec - start.tv_nsec) / 1e9;
    getrusage(RUSAGE_CHILDREN, &usage);
    if (failures != 0) {
        printf("image-negative-all: FAIL (%zu case(s)); wall %.3fs, peak "
               "child RSS %ld KiB\n", failures, wall, usage.ru_maxrss);
        return 1;
    }
    printf("image-negative-all: PASS (%zu programs; digest, object binding, "
           "static, module-constant and record-buffer mutations); wall "
           "%.3fs, peak child RSS %ld KiB\n", programs, wall,
           usage.ru_maxrss);
    return 0;
}

/* ------------------------------------------------------------------ */
/* command line                                                        */

static void usage(const char *program)
{
    fprintf(stderr,
        "usage: %s image-all --mkimage FILE --comparator FILE --root DIR\n"
        "          [--reference-raw DIR] [--out DIR]\n"
        "       %s image-negative --mkimage FILE --comparator FILE\n"
        "          --obj FILE --setup FILE --expected DIR\n"
        "          --work DIR\n"
        "       %s image-negative-all --mkimage FILE --comparator FILE\n"
        "          [--root DIR] [--reference-raw DIR] [--work DIR]\n",
        program, program, program);
}

static int parse_options(int argc, char **argv, Options *options)
{
    int i;
    memset(options, 0, sizeof(*options));
    if (argc < 2) {
        return -1;
    }
    options->mode = argv[1];
    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--mkimage") == 0 && i + 1 < argc) {
            options->mkimage = argv[++i];
        } else if (strcmp(argv[i], "--comparator") == 0 && i + 1 < argc) {
            options->comparator = argv[++i];
        } else if (strcmp(argv[i], "--obj") == 0 && i + 1 < argc) {
            options->obj = argv[++i];
        } else if (strcmp(argv[i], "--setup") == 0 && i + 1 < argc) {
            options->setup = argv[++i];
        } else if (strcmp(argv[i], "--expected") == 0 && i + 1 < argc) {
            options->expected = argv[++i];
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            options->root = argv[++i];
        } else if (strcmp(argv[i], "--reference-raw") == 0
                && i + 1 < argc) {
            options->reference_raw = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            options->out = argv[++i];
        } else if (strcmp(argv[i], "--work") == 0 && i + 1 < argc) {
            options->work = argv[++i];
        } else {
            return -1;
        }
    }
    if (options->mkimage == NULL || options->comparator == NULL) {
        return -1;
    }
    if (options->root == NULL) {
        options->root = "..";
    }
    if (options->reference_raw == NULL) {
        static char reference[PATH_SPACE];
        path_join(reference, sizeof(reference), options->root,
                  "reference-raw");
        options->reference_raw = reference;
    }
    if (strcmp(options->mode, "image-all") == 0) {
        if (options->out == NULL) {
            options->out = "build/image-all";
        }
        return 0;
    }
    if (strcmp(options->mode, "image-negative") == 0) {
        if (options->obj == NULL || options->setup == NULL
                || options->expected == NULL || options->work == NULL) {
            return -1;
        }
        return 0;
    }
    if (strcmp(options->mode, "image-negative-all") == 0) {
        if (options->work == NULL) {
            options->work = "build/image-negative-all";
        }
        return 0;
    }
    return -1;
}

int main(int argc, char **argv)
{
    Options options;
    if (parse_options(argc, argv, &options) != 0) {
        usage(argv[0]);
        return 2;
    }
    if (strcmp(options.mode, "image-all") == 0) {
        return image_all(&options);
    }
    if (strcmp(options.mode, "image-negative") == 0) {
        return image_negative(&options);
    }
    if (strcmp(options.mode, "image-negative-all") == 0) {
        return image_negative_all(&options);
    }
    usage(argv[0]);
    return 2;
}
