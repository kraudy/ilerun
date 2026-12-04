/* Frozen instruction-differential runner (task 98).
 *
 * Replaces c/tests/diff_cases.py in make diff.  It reads the compact golden
 * stream (c/tests/golden/diff/), verifies the pinned SHA-256 of every golden
 * file, validates each word with the current C decoder, executes 200-case
 * batches through exec_case with the shared bounded child runner, and
 * compares the complete state text for every case against the frozen
 * initial-state hash plus the frozen line delta.
 *
 * Nothing is skipped: a missing/modified golden, a malformed batch marker,
 * a missing/extra/reordered case, a signal, a timeout, an output overflow, a
 * nonempty stderr or a state difference fails the run.
 */
#define _POSIX_C_SOURCE 200809L

#include "diff_input.h"
#include "exec_state.h"
#include "ppc_decode.h"
#include "ppc_json.h"
#include "ppc_machine.h"
#include "ppc_sha256.h"
#include "run_child.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_PATH 512
#define MAX_DERIVED (MAX_PATH + 64)
#define MAX_CASES 30000
#define MAX_FORMS 128
#define MAX_GOLDEN_FILES 8
#define MAX_LINE 1024
#define DEFAULT_BATCH 200
#define DEFAULT_TIMEOUT_MS 60000
#define DEFAULT_OUTPUT_CAP (4u * 1024u * 1024u)
#define MAX_ARTIFACTS 10
#define MASK64 ((uint64_t)-1)

typedef struct {
    char name[64];
    char sha[65];
    unsigned long long size;
} GoldenFile;

typedef struct {
    char name[64];
    int fixed;
    int random;
    int legacy;
    int pinned;
    int total;
    int ok;
    int trap;
    int guard;
    int handler;
    int fetch;
    int sentinel;
} FormStat;

typedef struct {
    char name[64];
    char class_name[32];
    uint8_t mnemonic;
    uint8_t kind;
    uint8_t stop;
    size_t offset;
    size_t length;
    size_t delta_offset;
    size_t delta_length;
} Case;

typedef struct {
    char manifest[MAX_PATH];
    char golden_dir[MAX_PATH];
    char root[MAX_PATH];
    char exe[MAX_PATH];
    char work[MAX_DERIVED];
    char schema[64];
    char oracle_commit[64];
    uint32_t seed;
    uint16_t fixed_per;
    uint16_t random_per;
    uint32_t cases;
    uint16_t forms;
    uint32_t categories_legacy;
    uint32_t categories_random;
    uint32_t categories_fixed;
    uint32_t categories_pinned;
    GoldenFile files[MAX_GOLDEN_FILES];
    int nfiles;
    FormStat form[MAX_FORMS];
    int nform;
    int batch;
    int timeout_ms;
    size_t output_cap;
    int limit;
    int has_limit;
    int progress;
    int keep;
    int branch_policy;
} Options;

typedef struct {
    unsigned char *inputs;
    size_t inputs_len;
    unsigned char *initial;
    size_t initial_len;
    unsigned char *delta;
    size_t delta_len;
    Case *cases;
    size_t ncases;
} Goldens;

typedef struct {
    char **line;
    size_t count;
    size_t cap;
} Lines;

typedef struct {
    const char *p;
    const char *end;
} Cursor;

static int g_failures;
static int g_artifacts;

static void usage(FILE *out, const char *argv0)
{
    fprintf(out,
            "usage: %s --exe PATH [options]\n"
            "       %s --exe PATH --branch-policy [options]\n"
            "  --manifest FILE      goldens manifest "
            "(default tests/golden/diff/MANIFEST)\n"
            "  --root DIR           repository root (default ..)\n"
            "  --work DIR           scratch/failure directory "
            "(default build/diff-golden)\n"
            "  --batch N            cases per child batch (default 200)\n"
            "  --timeout-ms N       per-batch deadline (default 60000)\n"
            "  --output-cap N       per-stream child cap (default 4 MiB)\n"
            "  --limit N            run at most N frozen cases\n"
            "  --keep               keep batch files and failure artifacts\n"
            "  --progress           print a progress line every 2000 cases\n"
            "  --delta-test         run the delta unit tests (test hook)\n",
            argv0, argv0);
}

static void copy_text(char *dst, size_t size, const char *src)
{
    size_t n;
    if (size == 0) {
        return;
    }
    if (src == NULL) {
        src = "";
    }
    n = strlen(src);
    if (n >= size) {
        n = size - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void join_path(char *out, size_t size, const char *dir,
                      const char *name)
{
    size_t n;
    if (dir == NULL || dir[0] == '\0') {
        copy_text(out, size, name);
        return;
    }
    n = strlen(dir);
    if (dir[n - 1] == '/') {
        snprintf(out, size, "%s%s", dir, name);
    } else {
        snprintf(out, size, "%s/%s", dir, name);
    }
}

static void dir_of(const char *path, char *out, size_t size)
{
    const char *slash = strrchr(path, '/');
    size_t n;
    if (slash == NULL) {
        copy_text(out, size, ".");
        return;
    }
    if (slash == path) {
        copy_text(out, size, "/");
        return;
    }
    n = (size_t)(slash - path);
    if (n >= size) {
        n = size - 1;
    }
    memcpy(out, path, n);
    out[n] = '\0';
}

static void hex_digest(const uint8_t digest[32], char hex[65])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < 32; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 0xF];
    }
    hex[64] = '\0';
}

static int hash_file(const char *path, char hex[65], unsigned long long *size)
{
    FILE *file = fopen(path, "rb");
    Sha256 context;
    uint8_t buffer[65536];
    uint8_t digest[32];
    size_t got;
    unsigned long long total = 0;

    if (file == NULL) {
        return -1;
    }
    sha256_init(&context);
    while ((got = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        sha256_update(&context, buffer, got);
        total += got;
    }
    if (ferror(file)) {
        fclose(file);
        return -1;
    }
    fclose(file);
    sha256_final(&context, digest);
    hex_digest(digest, hex);
    if (size != NULL) {
        *size = total;
    }
    return 0;
}

static unsigned char *read_file(const char *path, size_t max, size_t *length,
                                char *error, size_t error_size)
{
    FILE *file = fopen(path, "rb");
    long end;
    unsigned char *data;
    size_t got;

    if (file == NULL) {
        snprintf(error, error_size, "%s: %s", path, strerror(errno));
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (end = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        snprintf(error, error_size, "%s: cannot size", path);
        fclose(file);
        return NULL;
    }
    if ((unsigned long)end > max) {
        snprintf(error, error_size, "%s: too large", path);
        fclose(file);
        return NULL;
    }
    data = malloc((size_t)end + 1);
    if (data == NULL) {
        snprintf(error, error_size, "out of memory");
        fclose(file);
        return NULL;
    }
    got = fread(data, 1, (size_t)end, file);
    if (got != (size_t)end) {
        snprintf(error, error_size, "%s: short read", path);
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    data[got] = '\0';
    *length = got;
    return data;
}

static int write_file(const char *path, const void *data, size_t length)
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

static void put_be16(unsigned char *out, uint16_t value)
{
    out[0] = (unsigned char)(value >> 8);
    out[1] = (unsigned char)value;
}

static void put_be32(unsigned char *out, uint32_t value)
{
    out[0] = (unsigned char)(value >> 24);
    out[1] = (unsigned char)(value >> 16);
    out[2] = (unsigned char)(value >> 8);
    out[3] = (unsigned char)value;
}

static uint64_t parse_hex(const char *text)
{
    uint64_t value = 0;
    if (text == NULL) {
        return 0;
    }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text += 2;
    }
    while (*text != '\0') {
        int digit;
        if (*text >= '0' && *text <= '9') {
            digit = *text - '0';
        } else if (*text >= 'a' && *text <= 'f') {
            digit = *text - 'a' + 10;
        } else if (*text >= 'A' && *text <= 'F') {
            digit = *text - 'A' + 10;
        } else {
            return 0;
        }
        value = (value << 4) | (uint64_t)digit;
        text++;
    }
    return value;
}

static const char *json_string_field(Json *object, const char *key)
{
    Json *value = json_object_get(object, key);
    return value != NULL && json_type(value) == JSON_STRING
               ? json_string(value) : NULL;
}

static int json_number_field(Json *object, const char *key, int64_t *out)
{
    Json *value = json_object_get(object, key);
    if (value == NULL || json_type(value) != JSON_NUMBER) {
        return -1;
    }
    *out = json_number(value);
    return 0;
}

static int parse_form_line(char *line, FormStat *out)
{
    char *save = NULL;
    char *name = strtok_r(line, " \t", &save);

    if (name == NULL || strcmp(name, "form") != 0) {
        return -1;
    }
    name = strtok_r(NULL, " \t", &save);
    if (name == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    copy_text(out->name, sizeof(out->name), name);
    while (1) {
        char *token = strtok_r(NULL, " \t", &save);
        char *equals;
        char *end;
        long value;
        if (token == NULL) {
            break;
        }
        equals = strchr(token, '=');
        if (equals == NULL) {
            return -1;
        }
        *equals = '\0';
        value = strtol(equals + 1, &end, 10);
        if (*end != '\0' || value < 0 || value > 1000000) {
            return -1;
        }
        if (strcmp(token, "fixed") == 0) {
            out->fixed = (int)value;
        } else if (strcmp(token, "random") == 0) {
            out->random = (int)value;
        } else if (strcmp(token, "legacy") == 0) {
            out->legacy = (int)value;
        } else if (strcmp(token, "pinned") == 0) {
            out->pinned = (int)value;
        } else if (strcmp(token, "total") == 0) {
            out->total = (int)value;
        } else if (strcmp(token, "ok") == 0) {
            out->ok = (int)value;
        } else if (strcmp(token, "trap") == 0) {
            out->trap = (int)value;
        } else if (strcmp(token, "guard") == 0) {
            out->guard = (int)value;
        } else if (strcmp(token, "handler") == 0) {
            out->handler = (int)value;
        } else if (strcmp(token, "fetch") == 0) {
            out->fetch = (int)value;
        } else if (strcmp(token, "sentinel") == 0) {
            out->sentinel = (int)value;
        } else {
            return -1;
        }
    }
    return 0;
}

static GoldenFile *find_file(Options *options, const char *name)
{
    int i;
    for (i = 0; i < options->nfiles; i++) {
        if (strcmp(options->files[i].name, name) == 0) {
            return &options->files[i];
        }
    }
    return NULL;
}

typedef struct {
    int have_schema;
    int have_cases;
    int have_forms;
    int have_seed;
    int have_fixed;
    int have_random;
    int have_categories;
} ManifestState;

/* Handlers return 0 on success, 1 for a malformed line, and 2 when they
 * already printed a fatal diagnostic. */
typedef struct {
    const char *name;
    int (*parse)(Options *options, ManifestState *state, char **save);
} ManifestKeyDesc;

static int manifest_schema(Options *options, ManifestState *state,
                           char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    if (value == NULL) {
        return 1;
    }
    copy_text(options->schema, sizeof(options->schema), value);
    if (strcmp(options->schema, "diff-goldens-v1") != 0) {
        fprintf(stderr, "diff-golden: FAIL: unsupported schema %s\n",
                options->schema);
        return 2;
    }
    state->have_schema = 1;
    return 0;
}

static int manifest_oracle_commit(Options *options, ManifestState *state,
                                  char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    (void)state;
    if (value == NULL) {
        return 1;
    }
    copy_text(options->oracle_commit, sizeof(options->oracle_commit), value);
    return 0;
}

static int manifest_seed(Options *options, ManifestState *state, char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    char *end;
    unsigned long parsed;
    if (value == NULL) {
        return 1;
    }
    parsed = strtoul(value, &end, 10);
    if (*end != '\0' || parsed > 0xFFFFFFFFu) {
        return 1;
    }
    options->seed = (uint32_t)parsed;
    state->have_seed = 1;
    return 0;
}

static int manifest_per_opcode(Options *options, ManifestState *state,
                               char **save, int fixed)
{
    const char *value = strtok_r(NULL, " \t", save);
    char *end;
    unsigned long parsed;
    if (value == NULL) {
        return 1;
    }
    parsed = strtoul(value, &end, 10);
    if (*end != '\0' || parsed > 0xFFFFu) {
        return 1;
    }
    if (fixed) {
        options->fixed_per = (uint16_t)parsed;
        state->have_fixed = 1;
    } else {
        options->random_per = (uint16_t)parsed;
        state->have_random = 1;
    }
    return 0;
}

static int manifest_fixed_per_opcode(Options *options, ManifestState *state,
                                     char **save)
{
    return manifest_per_opcode(options, state, save, 1);
}

static int manifest_random_per_opcode(Options *options, ManifestState *state,
                                      char **save)
{
    return manifest_per_opcode(options, state, save, 0);
}

static int manifest_cases(Options *options, ManifestState *state, char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    char *end;
    unsigned long parsed;
    if (value == NULL) {
        return 1;
    }
    parsed = strtoul(value, &end, 10);
    if (*end != '\0' || parsed > MAX_CASES) {
        return 1;
    }
    options->cases = (uint32_t)parsed;
    state->have_cases = 1;
    return 0;
}

static int manifest_forms(Options *options, ManifestState *state, char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    char *end;
    unsigned long parsed;
    if (value == NULL) {
        return 1;
    }
    parsed = strtoul(value, &end, 10);
    if (*end != '\0' || parsed == 0 || parsed > MAX_FORMS) {
        return 1;
    }
    options->forms = (uint16_t)parsed;
    state->have_forms = 1;
    return 0;
}

static int manifest_categories(Options *options, ManifestState *state,
                               char **save)
{
    unsigned legacy = 0, pinned = 0, fixed = 0, random = 0;
    if (*save == NULL || sscanf(*save, "legacy=%u pinned=%u "
                                "fixed=%u random=%u",
                                &legacy, &pinned, &fixed, &random) != 4) {
        return 1;
    }
    options->categories_legacy = legacy;
    options->categories_pinned = pinned;
    options->categories_fixed = fixed;
    options->categories_random = random;
    state->have_categories = 1;
    return 0;
}

static int manifest_form(Options *options, ManifestState *state, char **save)
{
    char copy[MAX_LINE];
    (void)state;
    if (options->nform >= MAX_FORMS) {
        return 1;
    }
    snprintf(copy, sizeof(copy), "form %s", *save != NULL ? *save : "");
    if (parse_form_line(copy, &options->form[options->nform]) != 0) {
        return 1;
    }
    options->nform++;
    return 0;
}

static int manifest_file(Options *options, ManifestState *state, char **save)
{
    const char *name = strtok_r(NULL, " \t", save);
    const char *sha = strtok_r(NULL, " \t", save);
    const char *size = strtok_r(NULL, " \t", save);
    GoldenFile *entry;
    (void)state;
    if (name == NULL || sha == NULL || size == NULL
            || strlen(sha) != 64
            || options->nfiles >= MAX_GOLDEN_FILES) {
        return 1;
    }
    entry = &options->files[options->nfiles++];
    copy_text(entry->name, sizeof(entry->name), name);
    copy_text(entry->sha, sizeof(entry->sha), sha);
    entry->size = strtoull(size, NULL, 10);
    return 0;
}

static int manifest_ignore(Options *options, ManifestState *state,
                           char **save)
{
    (void)options;
    (void)state;
    (void)save;
    return 0;
}

static const ManifestKeyDesc manifest_key_table[] = {
    {"schema", manifest_schema},
    {"oracle-commit", manifest_oracle_commit},
    {"seed", manifest_seed},
    {"fixed-per-opcode", manifest_fixed_per_opcode},
    {"random-per-opcode", manifest_random_per_opcode},
    {"cases", manifest_cases},
    {"forms", manifest_forms},
    {"categories", manifest_categories},
    {"form", manifest_form},
    {"file", manifest_file},
    {"oracle-script", manifest_ignore},
    {"generator", manifest_ignore},
    {"unreachable", manifest_ignore},
    {"branch-policy", manifest_ignore},
    {"format", manifest_ignore}
};

static const ManifestKeyDesc *find_manifest_key(const char *name)
{
    size_t i;
    for (i = 0; i < ARRAY_LEN(manifest_key_table); i++) {
        if (strcmp(manifest_key_table[i].name, name) == 0) {
            return &manifest_key_table[i];
        }
    }
    return NULL;
}

static int load_manifest(Options *options)
{
    FILE *file = fopen(options->manifest, "r");
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    ManifestState state = {0, 0, 0, 0, 0, 0, 0};

    if (file == NULL) {
        fprintf(stderr, "diff-golden: FAIL: missing manifest %s: %s\n",
                options->manifest, strerror(errno));
        return -1;
    }
    while ((got = getline(&line, &cap, file)) >= 0) {
        char *save = NULL;
        char *key;
        const ManifestKeyDesc *desc;
        int rc;
        (void)got;
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r')) {
            line[--got] = '\0';
        }
        key = strtok_r(line, " \t", &save);
        if (key == NULL || key[0] == '#') {
            continue;
        }
        desc = find_manifest_key(key);
        if (desc == NULL) {
            fprintf(stderr, "diff-golden: FAIL: unknown manifest key %s\n",
                    key);
            free(line);
            fclose(file);
            return -1;
        }
        rc = desc->parse(options, &state, &save);
        if (rc == 1) {
            goto bad;
        }
        if (rc != 0) {
            free(line);
            fclose(file);
            return -1;
        }
    }
    free(line);
    fclose(file);
    if (!state.have_schema || !state.have_cases || !state.have_forms
            || !state.have_seed || !state.have_fixed || !state.have_random
            || !state.have_categories || options->nfiles == 0
            || options->nform != options->forms
            || options->oracle_commit[0] == '\0') {
        fprintf(stderr, "diff-golden: FAIL: incomplete manifest\n");
        return -1;
    }
    return 0;

bad:
    fprintf(stderr, "diff-golden: FAIL: malformed manifest line\n");
    free(line);
    fclose(file);
    return -1;
}

static int verify_goldens(Options *options)
{
    int i;
    for (i = 0; i < options->nfiles; i++) {
        char path[MAX_DERIVED];
        char sha[65];
        unsigned long long size = 0;
        join_path(path, sizeof(path), options->golden_dir,
                  options->files[i].name);
        if (hash_file(path, sha, &size) != 0) {
            fprintf(stderr, "diff-golden: FAIL: missing golden %s\n", path);
            return -1;
        }
        if (strcmp(sha, options->files[i].sha) != 0
                || size != options->files[i].size) {
            fprintf(stderr,
                    "diff-golden: FAIL: golden %s changed (sha256 %s, "
                    "%llu bytes)\n", path, sha, size);
            return -1;
        }
    }
    if (find_file(options, "inputs.bin") == NULL
            || find_file(options, "initial.sha256") == NULL
            || find_file(options, "expected.delta") == NULL
            || find_file(options, "branch_policy.jsonl") == NULL
            || find_file(options, "unreachable.jsonl") == NULL) {
        fprintf(stderr, "diff-golden: FAIL: manifest misses a golden file\n");
        return -1;
    }
    return 0;
}

static void form_stats_add(FormStat *stats, int nform, const Case *entry)
{
    FormStat *stat;
    if (entry->mnemonic >= nform) {
        return;
    }
    stat = &stats[entry->mnemonic];
    switch (entry->kind) {
    case 0: stat->legacy++; break;
    case 1: stat->pinned++; break;
    case 2: stat->fixed++; break;
    case 3: stat->random++; break;
    default: break;
    }
    stat->total++;
    if (entry->stop == 0) {
        stat->ok++;
    } else {
        stat->trap++;
    }
    if (strncmp(entry->class_name, "guard", 5) == 0) {
        stat->guard++;
    } else if (strncmp(entry->class_name, "handler", 7) == 0) {
        stat->handler++;
    } else if (strcmp(entry->class_name, "fetch-stop") == 0) {
        stat->fetch++;
    } else if (strcmp(entry->class_name, "sentinel") == 0) {
        stat->sentinel++;
    }
}

static int check_form_stats(Options *options, FormStat *computed)
{
    int i;
    int failures = 0;
    for (i = 0; i < options->nform; i++) {
        FormStat *want = &options->form[i];
        FormStat *got = &computed[i];
        if (strcmp(want->name, got->name) != 0
                || want->fixed != got->fixed
                || want->random != got->random
                || want->legacy != got->legacy
                || want->pinned != got->pinned
                || want->total != got->total
                || want->ok != got->ok
                || want->trap != got->trap
                || want->guard != got->guard
                || want->handler != got->handler
                || want->fetch != got->fetch
                || want->sentinel != got->sentinel) {
            fprintf(stderr,
                    "diff-golden: FAIL: form count drift for %s "
                    "(manifest %d/%d/%d/%d total %d, inputs %d/%d/%d/%d "
                    "total %d)\n",
                    want->name, want->fixed, want->random, want->legacy,
                    want->pinned, want->total, got->fixed, got->random,
                    got->legacy, got->pinned, got->total);
            failures++;
        }
    }
    return failures == 0 ? 0 : -1;
}

static int load_goldens(Options *options, Goldens *goldens)
{
    char path[MAX_DERIVED];
    char error[256];
    uint32_t count;
    uint16_t fixed;
    uint16_t random;
    uint32_t seed;
    size_t pos;
    size_t i;
    FormStat computed[MAX_FORMS];
    uint32_t cats[4] = {0, 0, 0, 0};

    memset(goldens, 0, sizeof(*goldens));
    join_path(path, sizeof(path), options->golden_dir, "inputs.bin");
    goldens->inputs = read_file(path, 64u * 1024u * 1024u,
                                &goldens->inputs_len, error, sizeof(error));
    if (goldens->inputs == NULL) {
        fprintf(stderr, "diff-golden: FAIL: %s\n", error);
        return -1;
    }
    if (diff_header(goldens->inputs, goldens->inputs_len, &count, &fixed,
                    &random, &seed) != 0) {
        fprintf(stderr, "diff-golden: FAIL: malformed inputs header\n");
        return -1;
    }
    if (count != options->cases || fixed != options->fixed_per
            || random != options->random_per || seed != options->seed) {
        fprintf(stderr, "diff-golden: FAIL: inputs header disagrees with "
                        "the manifest\n");
        return -1;
    }
    join_path(path, sizeof(path), options->golden_dir, "initial.sha256");
    goldens->initial = read_file(path, 64u * 1024u * 1024u,
                                 &goldens->initial_len, error, sizeof(error));
    if (goldens->initial == NULL
            || goldens->initial_len != (size_t)count * 32) {
        fprintf(stderr, "diff-golden: FAIL: initial hash file\n");
        return -1;
    }
    join_path(path, sizeof(path), options->golden_dir, "expected.delta");
    goldens->delta = read_file(path, 64u * 1024u * 1024u,
                               &goldens->delta_len, error, sizeof(error));
    if (goldens->delta == NULL) {
        fprintf(stderr, "diff-golden: FAIL: %s\n", error);
        return -1;
    }
    goldens->cases = calloc(count, sizeof(*goldens->cases));
    if (goldens->cases == NULL) {
        fprintf(stderr, "diff-golden: FAIL: out of memory\n");
        return -1;
    }
    memset(computed, 0, sizeof(computed));
    for (i = 0; i < (size_t)options->nform; i++) {
        copy_text(computed[i].name, sizeof(computed[i].name),
                  options->form[i].name);
    }
    pos = DIFF_HEADER_SIZE;
    {
        size_t delta_pos = 0;
        for (i = 0; i < count; i++) {
            DiffMeta meta;
            Case *entry_case = &goldens->cases[i];
            PpcInsn insn;
            size_t delta_start = delta_pos;
            uint16_t ops;
            size_t op;
            if (diff_scan_record(goldens->inputs, goldens->inputs_len, pos,
                                 &meta) != 0
                    || meta.name_len >= sizeof(entry_case->name)
                    || meta.class_len >= sizeof(entry_case->class_name)
                    || meta.mnemonic_id >= options->nform
                    || meta.kind > 3 || meta.stop > 2) {
                fprintf(stderr, "diff-golden: FAIL: bad case record %zu\n", i);
                return -1;
            }
            if (delta_pos + 2 > goldens->delta_len) {
                fprintf(stderr, "diff-golden: FAIL: truncated delta file\n");
                return -1;
            }
            ops = (uint16_t)((goldens->delta[delta_pos] << 8)
                             | goldens->delta[delta_pos + 1]);
            delta_pos += 2;
            for (op = 0; op < ops; op++) {
                uint8_t kind;
                uint8_t count;
                size_t k;
                if (delta_pos + 3 > goldens->delta_len) {
                    fprintf(stderr, "diff-golden: FAIL: truncated delta\n");
                    return -1;
                }
                kind = goldens->delta[delta_pos];
                count = goldens->delta[delta_pos + 2];
                delta_pos += 3;
                if (kind == 0 || kind == 1) {
                    for (k = 0; k < count; k++) {
                        size_t length;
                        if (delta_pos + 2 > goldens->delta_len) {
                            fprintf(stderr,
                                    "diff-golden: FAIL: truncated delta\n");
                            return -1;
                        }
                        length = (size_t)((goldens->delta[delta_pos] << 8)
                                          | goldens->delta[delta_pos + 1]);
                        delta_pos += 2;
                        if (delta_pos + length > goldens->delta_len) {
                            fprintf(stderr,
                                    "diff-golden: FAIL: truncated delta\n");
                            return -1;
                        }
                        delta_pos += length;
                    }
                } else if (kind != 2) {
                    fprintf(stderr, "diff-golden: FAIL: bad delta op\n");
                    return -1;
                }
            }
            memcpy(entry_case->name, meta.name, meta.name_len);
            entry_case->name[meta.name_len] = '\0';
            memcpy(entry_case->class_name, meta.class_name, meta.class_len);
            entry_case->class_name[meta.class_len] = '\0';
            entry_case->mnemonic = meta.mnemonic_id;
            entry_case->kind = meta.kind;
            entry_case->stop = meta.stop;
            entry_case->offset = pos;
            entry_case->length = meta.record_end - pos;
            entry_case->delta_offset = delta_start;
            entry_case->delta_length = delta_pos - delta_start;
            ppc_decode(meta.pc, meta.word, &insn);
            if (strcmp(insn.mnemonic, options->form[meta.mnemonic_id].name)
                    != 0) {
                fprintf(stderr,
                        "diff-golden: FAIL: decode drift for %s: word "
                        "0x%08x decodes as %s, golden form %s\n",
                        entry_case->name, meta.word, insn.mnemonic,
                        options->form[meta.mnemonic_id].name);
                return -1;
            }
            form_stats_add(computed, options->nform, entry_case);
            if (meta.kind == 0) {
                cats[0]++;
            } else if (meta.kind == 1) {
                cats[1]++;
            } else if (meta.kind == 2) {
                cats[2]++;
            } else {
                cats[3]++;
            }
            pos = meta.record_end;
        }
        if (delta_pos != goldens->delta_len) {
            fprintf(stderr, "diff-golden: FAIL: trailing delta bytes\n");
            return -1;
        }
    }
    if (pos != goldens->inputs_len) {
        fprintf(stderr, "diff-golden: FAIL: trailing input bytes\n");
        return -1;
    }
    goldens->ncases = count;
    if (cats[0] != options->categories_legacy
            || cats[1] != options->categories_pinned
            || cats[2] != options->categories_fixed
            || cats[3] != options->categories_random) {
        fprintf(stderr, "diff-golden: FAIL: category count drift\n");
        return -1;
    }
    if (check_form_stats(options, computed) != 0) {
        return -1;
    }
    return 0;
}

static void free_goldens(Goldens *goldens)
{
    free(goldens->inputs);
    free(goldens->initial);
    free(goldens->delta);
    free(goldens->cases);
    memset(goldens, 0, sizeof(*goldens));
}

static void lines_free(Lines *lines)
{
    size_t i;
    for (i = 0; i < lines->count; i++) {
        free(lines->line[i]);
    }
    free(lines->line);
    memset(lines, 0, sizeof(*lines));
}

/* Test-only allocation hooks for the delta unit tests.  Normal runs leave
 * them disabled; --delta-test fails one allocation at a time. */
static int delta_test_active;
static size_t delta_test_calls;
static size_t delta_test_fail = SIZE_MAX;

static void delta_test_reset(void)
{
    delta_test_calls = 0;
    delta_test_fail = SIZE_MAX;
}

static void *delta_alloc(size_t size)
{
    if (delta_test_active) {
        size_t index = delta_test_calls++;
        if (index == delta_test_fail) {
            return NULL;
        }
    }
    return malloc(size);
}

static void *delta_realloc(void *pointer, size_t size)
{
    if (delta_test_active) {
        size_t index = delta_test_calls++;
        if (index == delta_test_fail) {
            return NULL;
        }
    }
    return realloc(pointer, size);
}

static void free_fresh(char **fresh, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        free(fresh[i]);
    }
    free(fresh);
}

static int lines_push(Lines *lines, const char *data, size_t length)
{
    char *copy;
    char **grown;
    if (lines->count == lines->cap) {
        size_t next = lines->cap != 0 ? lines->cap * 2 : 64;
        grown = realloc(lines->line, next * sizeof(*grown));
        if (grown == NULL) {
            return -1;
        }
        lines->line = grown;
        lines->cap = next;
    }
    copy = malloc(length + 1);
    if (copy == NULL) {
        return -1;
    }
    memcpy(copy, data, length);
    copy[length] = '\0';
    lines->line[lines->count++] = copy;
    return 0;
}

static int lines_from_text(Lines *lines, const char *text, size_t length)
{
    size_t start = 0;
    while (start < length) {
        size_t end = start;
        while (end < length && text[end] != '\n') {
            end++;
        }
        if (lines_push(lines, text + start, end - start) != 0) {
            return -1;
        }
        start = end < length ? end + 1 : end;
    }
    return 0;
}

static int apply_delta(Lines *lines, const unsigned char *data, size_t length)
{
    size_t pos = 0;
    uint16_t count;
    size_t offset = 0;
    size_t op;

    if (length < 2) {
        return -1;
    }
    count = (uint16_t)((data[0] << 8) | data[1]);
    pos = 2;
    for (op = 0; op < count; op++) {
        uint8_t kind;
        size_t index;
        size_t n;
        size_t k;
        if (pos + 3 > length) {
            return -1;
        }
        kind = data[pos];
        index = data[pos + 1];
        n = data[pos + 2];
        pos += 3;
        if (kind == 0) {
            size_t at = index + offset;
            if (at > lines->count || n > lines->count - at) {
                return -1;
            }
            for (k = 0; k < n; k++) {
                size_t size;
                char *copy;
                if (pos + 2 > length) {
                    return -1;
                }
                size = (size_t)((data[pos] << 8) | data[pos + 1]);
                pos += 2;
                if (pos + size > length) {
                    return -1;
                }
                copy = delta_alloc(size + 1);
                if (copy == NULL) {
                    return -1;
                }
                memcpy(copy, data + pos, size);
                copy[size] = '\0';
                pos += size;
                free(lines->line[at + k]);
                lines->line[at + k] = copy;
            }
        } else if (kind == 1) {
            size_t at = index + offset;
            char **fresh = NULL;
            size_t made = 0;
            if (at > lines->count) {
                return -1;
            }
            if (n != 0) {
                fresh = delta_alloc(n * sizeof(*fresh));
                if (fresh == NULL) {
                    return -1;
                }
            }
            /* Parse and allocate every inserted line before touching the
             * existing array, so a failure leaves the state unchanged. */
            for (k = 0; k < n; k++) {
                size_t size;
                char *copy;
                if (pos + 2 > length) {
                    free_fresh(fresh, made);
                    return -1;
                }
                size = (size_t)((data[pos] << 8) | data[pos + 1]);
                pos += 2;
                if (pos + size > length) {
                    free_fresh(fresh, made);
                    return -1;
                }
                copy = delta_alloc(size + 1);
                if (copy == NULL) {
                    free_fresh(fresh, made);
                    return -1;
                }
                memcpy(copy, data + pos, size);
                copy[size] = '\0';
                pos += size;
                fresh[made++] = copy;
            }
            if (lines->count + n > lines->cap) {
                size_t want = lines->cap != 0 ? lines->cap : 64;
                char **grown;
                while (want < lines->count + n) {
                    want *= 2;
                }
                grown = delta_realloc(lines->line, want * sizeof(*grown));
                if (grown == NULL) {
                    free_fresh(fresh, made);
                    return -1;
                }
                lines->line = grown;
                lines->cap = want;
            }
            memmove(lines->line + at + n, lines->line + at,
                    (lines->count - at) * sizeof(*lines->line));
            for (k = 0; k < n; k++) {
                lines->line[at + k] = fresh[k];
            }
            lines->count += n;
            offset += n;
            free(fresh);
        } else if (kind == 2) {
            size_t at = index + offset;
            if (at > lines->count || n > lines->count - at) {
                return -1;
            }
            for (k = 0; k < n; k++) {
                free(lines->line[at + k]);
            }
            memmove(lines->line + at, lines->line + at + n,
                    (lines->count - at - n) * sizeof(*lines->line));
            lines->count -= n;
            offset -= n;
        } else {
            return -1;
        }
    }
    return pos == length ? 0 : -1;
}

typedef struct {
    unsigned char data[512];
    size_t length;
} DeltaBuilder;

static void delta_put_u8(DeltaBuilder *builder, unsigned value)
{
    builder->data[builder->length++] = (unsigned char)value;
}

static void delta_put_u16(DeltaBuilder *builder, unsigned value)
{
    builder->data[builder->length++] = (unsigned char)(value >> 8);
    builder->data[builder->length++] = (unsigned char)value;
}

static void delta_start(DeltaBuilder *builder, unsigned ops)
{
    builder->length = 0;
    delta_put_u16(builder, ops);
}

static void delta_insert(DeltaBuilder *builder, unsigned index,
                         const char *const *text, unsigned count)
{
    unsigned i;
    delta_put_u8(builder, 1);
    delta_put_u8(builder, index);
    delta_put_u8(builder, count);
    for (i = 0; i < count; i++) {
        size_t length = strlen(text[i]);
        delta_put_u16(builder, (unsigned)length);
        memcpy(builder->data + builder->length, text[i], length);
        builder->length += length;
    }
}

static void delta_replace(DeltaBuilder *builder, unsigned index,
                          const char *const *text, unsigned count)
{
    unsigned i;
    delta_put_u8(builder, 0);
    delta_put_u8(builder, index);
    delta_put_u8(builder, count);
    for (i = 0; i < count; i++) {
        size_t length = strlen(text[i]);
        delta_put_u16(builder, (unsigned)length);
        memcpy(builder->data + builder->length, text[i], length);
        builder->length += length;
    }
}

static void delta_delete(DeltaBuilder *builder, unsigned index,
                         unsigned count)
{
    delta_put_u8(builder, 2);
    delta_put_u8(builder, index);
    delta_put_u8(builder, count);
}

static int set_lines(Lines *lines, const char *const *text, size_t count)
{
    size_t i;
    memset(lines, 0, sizeof(*lines));
    for (i = 0; i < count; i++) {
        if (lines_push(lines, text[i], strlen(text[i])) != 0) {
            lines_free(lines);
            return -1;
        }
    }
    return 0;
}

static int lines_match(const Lines *lines, const char *const *want,
                       size_t count)
{
    size_t i;
    if (lines->count != count) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (strcmp(lines->line[i], want[i]) != 0) {
            return 0;
        }
    }
    return 1;
}

static void dump_lines(const char *label, const Lines *lines)
{
    size_t i;
    fprintf(stderr, "  %s:", label);
    for (i = 0; i < lines->count; i++) {
        fprintf(stderr, " [%s]", lines->line[i]);
    }
    fputc('\n', stderr);
}

/* Unit tests for the index+offset replacement rule and the transactional
 * insertion path.  The insertion sweep forces every allocation (temporary
 * array, line copies and capacity growth) to fail once; LSan checks that no
 * copy leaks and the original lines remain intact. */
static int run_delta_tests(void)
{
    static const char *const abc[] = {"a", "b", "c"};
    static const char *const abcd[] = {"a", "b", "c", "d"};
    static const char *const xy[] = {"x", "y"};
    static const char *const big_b[] = {"B"};
    static const char *const big_d[] = {"D"};
    static const char *const insert_expect[] = {"a", "x", "B", "b", "c"};
    static const char *const insert_only_expect[] = {"a", "x", "y", "b", "c"};
    static const char *const delete_expect[] = {"a", "D"};
    DeltaBuilder builder;
    Lines lines;
    size_t total;
    size_t i;
    int failures = 0;

    /* Insert two lines, then replace using the original index: the
     * replacement must land at index + offset, after the insertion. */
    if (set_lines(&lines, abc, 3) != 0) {
        return 1;
    }
    delta_start(&builder, 2);
    delta_insert(&builder, 1, xy, 2);
    delta_replace(&builder, 0, big_b, 1);
    if (apply_delta(&lines, builder.data, builder.length) != 0
            || !lines_match(&lines, insert_expect, 5)) {
        failures++;
        fprintf(stderr, "diff-golden delta: insert then replace failed\n");
        dump_lines("got", &lines);
    }
    lines_free(&lines);

    /* Delete two lines, then replace the original last line. */
    if (set_lines(&lines, abcd, 4) != 0) {
        return 1;
    }
    delta_start(&builder, 2);
    delta_delete(&builder, 1, 2);
    delta_replace(&builder, 3, big_d, 1);
    if (apply_delta(&lines, builder.data, builder.length) != 0
            || !lines_match(&lines, delete_expect, 2)) {
        failures++;
        fprintf(stderr, "diff-golden delta: delete then replace failed\n");
        dump_lines("got", &lines);
    }
    lines_free(&lines);

    /* Count every allocation of one successful insertion, forcing the
     * capacity growth as well. */
    if (set_lines(&lines, abc, 3) != 0) {
        return 1;
    }
    lines.cap = lines.count;
    delta_start(&builder, 1);
    delta_insert(&builder, 1, xy, 2);
    delta_test_reset();
    delta_test_active = 1;
    if (apply_delta(&lines, builder.data, builder.length) != 0) {
        failures++;
        fprintf(stderr, "diff-golden delta: insertion baseline failed\n");
    }
    total = delta_test_calls;
    delta_test_active = 0;
    lines_free(&lines);
    if (total < 4) {
        failures++;
        fprintf(stderr, "diff-golden delta: expected four allocations, "
                "got %zu\n", total);
    }

    for (i = 0; i < total; i++) {
        if (set_lines(&lines, abc, 3) != 0) {
            return 1;
        }
        lines.cap = lines.count;
        delta_test_reset();
        delta_test_fail = i;
        delta_test_active = 1;
        if (apply_delta(&lines, builder.data, builder.length) != -1) {
            failures++;
            fprintf(stderr,
                    "diff-golden delta: allocation %zu failure was ignored\n",
                    i);
        }
        delta_test_active = 0;
        if (!lines_match(&lines, abc, 3)) {
            failures++;
            fprintf(stderr,
                    "diff-golden delta: allocation %zu changed the state\n",
                    i);
            dump_lines("got", &lines);
        }
        lines_free(&lines);
    }

    if (set_lines(&lines, abc, 3) != 0) {
        return 1;
    }
    delta_test_reset();
    if (apply_delta(&lines, builder.data, builder.length) != 0
            || !lines_match(&lines, insert_only_expect, 5)) {
        failures++;
        fprintf(stderr, "diff-golden delta: insertion after sweep failed\n");
        dump_lines("got", &lines);
    }
    lines_free(&lines);

    if (failures != 0) {
        fprintf(stderr, "diff-golden delta: FAIL (%d failure(s))\n", failures);
        return 1;
    }
    printf("diff-golden delta: PASS allocations=%zu\n", total);
    return 0;
}

static int state_machine(const Goldens *goldens, const Case *entry,
                         PpcMachine *machine)
{
    const char *name;
    size_t name_len;
    if (diff_build_machine(goldens->inputs, goldens->inputs_len,
                           entry->offset, &name, &name_len, machine) != 0) {
        return -1;
    }
    if (name_len != strlen(entry->name)
            || memcmp(name, entry->name, name_len) != 0) {
        ppc_machine_free(machine);
        return -1;
    }
    return 0;
}

static char *capture_state(PpcMachine *machine, const char *name, size_t *length)
{
    char *buffer = NULL;
    size_t size = 0;
    FILE *stream = open_memstream(&buffer, &size);
    if (stream == NULL) {
        return NULL;
    }
    exec_write_state(stream, machine, name, 0);
    if (fclose(stream) != 0) {
        free(buffer);
        return NULL;
    }
    *length = size;
    return buffer;
}

static void safe_label(const char *name, char *out, size_t size)
{
    size_t i, j = 0;
    for (i = 0; name[i] != '\0' && j + 1 < size; i++) {
        unsigned char c = (unsigned char)name[i];
        out[j++] = (isalnum(c) || c == '-' || c == '_' || c == '.')
                       ? (char)c : '_';
    }
    out[j] = '\0';
}

static void record_failure(Options *options, const Goldens *goldens,
                           const Case *entry, size_t index,
                           const char *format, ...)
{
    va_list args;
    char reason[512];
    char safe[128];
    char path[1024];
    va_start(args, format);
    vsnprintf(reason, sizeof(reason), format, args);
    va_end(args);
    g_failures++;
    fprintf(stderr, "diff-golden: MISMATCH %s (case %zu): %s\n",
            entry->name, index, reason);
    if (g_artifacts < MAX_ARTIFACTS) {
        safe_label(entry->name, safe, sizeof(safe));
        snprintf(path, sizeof(path), "%s/fail-%02d-%s.bin",
                 options->work, g_artifacts + 1, safe);
        (void)write_file(path, goldens->inputs + entry->offset,
                         entry->length);
        fprintf(stderr, "diff-golden: input: %s\n", path);
        g_artifacts++;
    }
}

static int compare_lines(Options *options, const Goldens *goldens,
                         const Case *entry, size_t index,
                         Lines *expected, Cursor *cursor)
{
    size_t i;
    for (i = 0; i < expected->count; i++) {
        const char *line;
        size_t length;
        const char *start = cursor->p;
        while (cursor->p < cursor->end && *cursor->p != '\n') {
            cursor->p++;
        }
        line = start;
        length = (size_t)(cursor->p - start);
        if (cursor->p < cursor->end) {
            cursor->p++;
        }
        if (length != strlen(expected->line[i])
                || memcmp(line, expected->line[i], length) != 0) {
            record_failure(options, goldens, entry, index,
                           "state line %zu differs\n  expected: %s\n"
                           "  actual:   %.*s",
                           i + 1, expected->line[i], (int)length, line);
            return -1;
        }
    }
    if (cursor->p < cursor->end) {
        const char *start = cursor->p;
        size_t length;
        while (cursor->p < cursor->end && *cursor->p != '\n') {
            cursor->p++;
        }
        length = (size_t)(cursor->p - start);
        if (length < 9 || memcmp(start, "== case ", 8) != 0) {
            record_failure(options, goldens, entry, index,
                           "extra state line: %.*s", (int)length, start);
            return -1;
        }
        cursor->p = start;
    }
    return 0;
}

static int run_batch(Options *options, Goldens *goldens, size_t start,
                     size_t count, size_t *completed)
{
    char batch_path[MAX_DERIVED];
    unsigned char header[18];
    FILE *file;
    size_t i;
    RunChildOptions child_options;
    RunChildResult result;
    char error[256];
    const char *argv[4];
    int rc;

    snprintf(batch_path, sizeof(batch_path), "%s/batch-%04zu.bin",
             options->work, start / (size_t)options->batch);
    file = fopen(batch_path, "wb");
    if (file == NULL) {
        fprintf(stderr, "diff-golden: FAIL: cannot create %s: %s\n",
                batch_path, strerror(errno));
        return -1;
    }
    memcpy(header, DIFF_MAGIC, 4);
    put_be16(header + 4, DIFF_VERSION);
    put_be16(header + 6, options->fixed_per);
    put_be16(header + 8, options->random_per);
    put_be32(header + 10, options->seed);
    put_be32(header + 14, (uint32_t)count);
    if (fwrite(header, 1, sizeof(header), file) != sizeof(header)) {
        fclose(file);
        return -1;
    }
    for (i = 0; i < count; i++) {
        const Case *entry = &goldens->cases[start + i];
        if (fwrite(goldens->inputs + entry->offset, 1, entry->length, file)
                != entry->length) {
            fclose(file);
            return -1;
        }
    }
    if (fclose(file) != 0) {
        return -1;
    }

    argv[0] = options->exe;
    argv[1] = "--packed";
    argv[2] = batch_path;
    argv[3] = NULL;
    memset(&child_options, 0, sizeof(child_options));
    child_options.argv = argv;
    child_options.timeout_ms = options->timeout_ms;
    child_options.output_cap = options->output_cap;
    memset(&result, 0, sizeof(result));
    rc = run_child(&child_options, &result, error, sizeof(error));
    if (rc != 0) {
        fprintf(stderr, "diff-golden: FAIL: batch %zu: %s\n",
                start / (size_t)options->batch, error);
        if (!options->keep) {
            (void)remove(batch_path);
        }
        return -1;
    }
    if (!result.exited || result.exit_code != 0 || result.signaled
            || result.timed_out || result.output_overflow
            || result.read_error || result.err_size != 0) {
        char describe[512];
        run_child_describe(&result, describe, sizeof(describe));
        fprintf(stderr, "diff-golden: FAIL: batch %zu: %s\n",
                start / (size_t)options->batch, describe);
        if (result.err_size != 0) {
            fprintf(stderr, "  stderr: %.240s\n", result.err);
        }
        run_child_result_free(&result);
        if (!options->keep) {
            (void)remove(batch_path);
        }
        return -1;
    }

    {
        Cursor cursor;
        cursor.p = result.out;
        cursor.end = result.out + result.out_size;
        for (i = 0; i < count; i++) {
            const Case *entry = &goldens->cases[start + i];
            const char *line;
            size_t length;
            unsigned long index;
            char name[128];
            int consumed = 0;
            Lines expected;
            PpcMachine machine;
            char *initial;
            size_t initial_length;
            uint8_t digest[32];
            Sha256 sha;
            char hex[65];

            if (cursor.p >= cursor.end) {
                record_failure(options, goldens, entry, start + i,
                               "missing batch block");
                run_child_result_free(&result);
                return -1;
            }
            line = cursor.p;
            while (cursor.p < cursor.end && *cursor.p != '\n') {
                cursor.p++;
            }
            length = (size_t)(cursor.p - line);
            if (cursor.p < cursor.end) {
                cursor.p++;
            }
            if (sscanf(line, "== case %lu %127s%n", &index, name,
                       &consumed) != 2
                    || consumed != (int)length
                    || index != i || strcmp(name, entry->name) != 0) {
                record_failure(options, goldens, entry, start + i,
                               "bad batch marker: %.*s", (int)length, line);
                run_child_result_free(&result);
                return -1;
            }
            if (state_machine(goldens, entry, &machine) != 0) {
                record_failure(options, goldens, entry, start + i,
                               "cannot rebuild initial machine");
                run_child_result_free(&result);
                return -1;
            }
            initial = capture_state(&machine, entry->name, &initial_length);
            ppc_machine_free(&machine);
            if (initial == NULL) {
                record_failure(options, goldens, entry, start + i,
                               "initial state capture failed");
                run_child_result_free(&result);
                return -1;
            }
            sha256_init(&sha);
            sha256_update(&sha, initial, initial_length);
            sha256_final(&sha, digest);
            hex_digest(digest, hex);
            if (memcmp(digest, goldens->initial + (start + i) * 32, 32)
                    != 0) {
                record_failure(options, goldens, entry, start + i,
                               "initial state hash differs (sha256 %s)", hex);
                free(initial);
                run_child_result_free(&result);
                return -1;
            }
            memset(&expected, 0, sizeof(expected));
            if (lines_from_text(&expected, initial, initial_length) != 0
                    || apply_delta(&expected,
                                   goldens->delta + entry->delta_offset,
                                   entry->delta_length) != 0) {
                lines_free(&expected);
                free(initial);
                record_failure(options, goldens, entry, start + i,
                               "cannot apply golden delta");
                run_child_result_free(&result);
                return -1;
            }
            free(initial);
            if (compare_lines(options, goldens, entry, start + i,
                              &expected, &cursor) != 0) {
                lines_free(&expected);
                run_child_result_free(&result);
                return -1;
            }
            lines_free(&expected);
        }
        if (cursor.p < cursor.end) {
            record_failure(options, goldens, &goldens->cases[start],
                           start, "extra output after the last case");
            run_child_result_free(&result);
            return -1;
        }
    }
    run_child_result_free(&result);
    *completed = count;
    if (!options->keep) {
        (void)remove(batch_path);
    }
    return 0;
}

static int run_cases(Options *options, Goldens *goldens)
{
    size_t total = goldens->ncases;
    size_t done = 0;
    if (options->has_limit && (size_t)options->limit < total) {
        total = (size_t)options->limit;
    }
    while (done < total) {
        size_t count = total - done;
        size_t completed = 0;
        if (count > (size_t)options->batch) {
            count = (size_t)options->batch;
        }
        if (run_batch(options, goldens, done, count, &completed) != 0) {
            return -1;
        }
        done += completed;
        if (options->progress && done % 2000 == 0) {
            fprintf(stderr, "diff-golden: %zu/%zu cases, %d failure(s)\n",
                    done, total, g_failures);
        }
    }
    return 0;
}

static int run_branch_policy(Options *options)
{
    char path[MAX_DERIVED];
    char error[256];
    size_t length = 0;
    unsigned char *data;
    char *line;
    char *save = NULL;
    int failures = 0;

    join_path(path, sizeof(path), options->golden_dir, "branch_policy.jsonl");
    data = read_file(path, 1024u * 1024u, &length, error, sizeof(error));
    if (data == NULL) {
        fprintf(stderr, "diff-golden: FAIL: %s\n", error);
        return -1;
    }
    line = strtok_r((char *)data, "\n", &save);
    while (line != NULL) {
        Json *row;
        char parse_error[256];
        const char *name = NULL;
        const char *word_text = NULL;
        const char *reason_text = NULL;
        int64_t cr0 = 0;
        int64_t python_pc = 0;
        int64_t c_stop = 0;
        Json *value;
        char case_path[1024];
        FILE *case_file;
        RunChildOptions child_options;
        RunChildResult result;
        const char *argv[3];
        int rc;
        int c_stop_seen = -1;
        char c_reason[256] = "";
        int ok;

        while (*line == ' ' || *line == '\t') {
            line++;
        }
        if (*line == '\0') {
            line = strtok_r(NULL, "\n", &save);
            continue;
        }
        row = json_parse(line, strlen(line), parse_error,
                         sizeof(parse_error));
        if (row == NULL) {
            fprintf(stderr, "diff-golden: FAIL: branch JSON: %s\n",
                    parse_error);
            free(data);
            return -1;
        }
        name = json_string_field(row, "case");
        word_text = json_string_field(row, "word");
        reason_text = json_string_field(row, "c_reason_contains");
        value = json_object_get(row, "cr0");
        if (value != NULL && json_type(value) == JSON_NUMBER) {
            cr0 = json_number(value);
        }
        (void)json_number_field(row, "python_pc", &python_pc);
        (void)json_number_field(row, "c_stop", &c_stop);
        if (name == NULL || word_text == NULL || reason_text == NULL) {
            fprintf(stderr, "diff-golden: FAIL: malformed branch row\n");
            json_free(row);
            free(data);
            return -1;
        }
        snprintf(case_path, sizeof(case_path), "%s/branch-%s.json",
                 options->work, name);
        case_file = fopen(case_path, "w");
        if (case_file == NULL) {
            fprintf(stderr, "diff-golden: FAIL: cannot write %s\n",
                    case_path);
            json_free(row);
            free(data);
            return -1;
        }
        fprintf(case_file,
                "{\"name\":\"%s\",\"mem_size\":64,"
                "\"pc\":\"0x0000000000000010\",\"word\":\"%s\","
                "\"gpr\":[],\"lr\":\"0x00000000fffffff0\","
                "\"ctr\":\"0x0000000000000000\","
                "\"cr\":[%lld,0,0,0,0,0,0,0],\"cr_unknown\":[],"
                "\"cr_so_unknown\":[],\"xer\":{\"so\":0,\"ov\":0,\"ca\":0,"
                "\"oc\":0,\"ds\":0,\"fxcc\":0,\"b41\":0,\"b42\":0,"
                "\"b43\":0,\"unknown\":[]},\"memory\":[],\"unknown\":[],"
                "\"unknown_tags\":[],\"tags\":[],\"prot\":[],\"opaque\":[],"
                "\"sysconst\":[],\"max_steps\":1}\n",
                name, word_text, (long long)cr0);
        fclose(case_file);
        argv[0] = options->exe;
        argv[1] = case_path;
        argv[2] = NULL;
        memset(&child_options, 0, sizeof(child_options));
        child_options.argv = argv;
        child_options.timeout_ms = options->timeout_ms;
        child_options.output_cap = options->output_cap;
        memset(&result, 0, sizeof(result));
        rc = run_child(&child_options, &result, error, sizeof(error));
        if (rc != 0 || !result.exited || result.exit_code != 0
                || result.signaled || result.timed_out
                || result.output_overflow || result.read_error
                || result.err_size != 0) {
            char describe[512];
            run_child_describe(&result, describe, sizeof(describe));
            fprintf(stderr, "diff-golden: branch-policy %s: FAIL %s\n",
                    name, rc != 0 ? error : describe);
            failures++;
        } else {
            char *out = result.out;
            char *out_save = NULL;
            char *out_line = strtok_r(out, "\n", &out_save);
            while (out_line != NULL) {
                if (strncmp(out_line, "stop ", 5) == 0) {
                    c_stop_seen = atoi(out_line + 5);
                } else if (strncmp(out_line, "reason ", 7) == 0) {
                    copy_text(c_reason, sizeof(c_reason), out_line + 7);
                }
                out_line = strtok_r(NULL, "\n", &out_save);
            }
            ok = c_stop_seen == (int)c_stop
                 && strstr(c_reason, reason_text) != NULL
                 && python_pc < 0;
            printf("branch-policy %s: python_pc=%lld c_stop=%d "
                   "c_reason='%s' %s\n", name, (long long)python_pc,
                   c_stop_seen, c_reason, ok ? "PASS" : "FAIL");
            if (!ok) {
                failures++;
            }
        }
        run_child_result_free(&result);
        json_free(row);
        line = strtok_r(NULL, "\n", &save);
    }
    free(data);
    printf("branch-policy target_high: same branch_to() path "
           "(decode.c target_high); it needs pc near 2^64, which a 64-bit "
           "memory image cannot fetch, so only the negative targets are "
           "executable in this harness\n");
    return failures == 0 ? 0 : -1;
}

static int run_unreachable(Options *options)
{
    char path[MAX_DERIVED];
    char error[256];
    size_t length = 0;
    unsigned char *data;
    char *line;
    char *save = NULL;
    int failures = 0;
    char last_form[64] = "";

    join_path(path, sizeof(path), options->golden_dir, "unreachable.jsonl");
    data = read_file(path, 1024u * 1024u, &length, error, sizeof(error));
    if (data == NULL) {
        fprintf(stderr, "diff-golden: FAIL: %s\n", error);
        return -1;
    }
    line = strtok_r((char *)data, "\n", &save);
    while (line != NULL) {
        Json *row;
        char parse_error[256];
        const char *form = NULL;
        const char *word_text = NULL;
        const char *decodes = NULL;
        const char *text = NULL;
        const char *why = NULL;
        int64_t xo = 0;
        PpcInsn insn;
        uint64_t word;

        while (*line == ' ' || *line == '\t') {
            line++;
        }
        if (*line == '\0') {
            line = strtok_r(NULL, "\n", &save);
            continue;
        }
        row = json_parse(line, strlen(line), parse_error,
                         sizeof(parse_error));
        if (row == NULL) {
            fprintf(stderr, "diff-golden: FAIL: unreachable JSON: %s\n",
                    parse_error);
            free(data);
            return -1;
        }
        form = json_string_field(row, "form");
        word_text = json_string_field(row, "word");
        decodes = json_string_field(row, "decodes");
        text = json_string_field(row, "text");
        why = json_string_field(row, "why");
        (void)json_number_field(row, "xo", &xo);
        if (form == NULL || word_text == NULL || decodes == NULL
                || text == NULL) {
            fprintf(stderr, "diff-golden: FAIL: malformed unreachable row\n");
            json_free(row);
            free(data);
            return -1;
        }
        if (why != NULL && strcmp(form, last_form) != 0) {
            printf("op %s fixed=0 random=0 total=0 reachable=no %s\n",
                   form, why);
            copy_text(last_form, sizeof(last_form), form);
        }
        word = parse_hex(word_text);
        ppc_decode(0x10, (uint32_t)word, &insn);
        if (strcmp(insn.mnemonic, decodes) != 0
                || strcmp(insn.text, text) != 0) {
            fprintf(stderr,
                    "diff-golden: unreachable %s: FAIL decoder drift "
                    "(golden %s \"%s\", actual %s \"%s\")\n",
                    form, decodes, text, insn.mnemonic, insn.text);
            failures++;
        } else {
            printf("unreachable %s xo=%lld example_word=%s decodes=%s "
                   "text=\"%s\"\n", form, (long long)xo, word_text,
                   insn.mnemonic, insn.text);
        }
        json_free(row);
        line = strtok_r(NULL, "\n", &save);
    }
    free(data);
    return failures == 0 ? 0 : -1;
}

static void print_report(Options *options, Goldens *goldens)
{
    int i;
    uint32_t legacy = 0, pinned = 0, fixed = 0, random = 0;
    size_t index;
    printf("seed %u\n", options->seed);
    printf("opcodes %u implemented + 2 unreachable\n", options->forms);
    for (index = 0; index < goldens->ncases; index++) {
        switch (goldens->cases[index].kind) {
        case 0: legacy++; break;
        case 1: pinned++; break;
        case 2: fixed++; break;
        case 3: random++; break;
        default: break;
        }
    }
    printf("cases %zu (legacy %u, fixed %u, pinned %u, random %u)\n",
           goldens->ncases, legacy, fixed, pinned, random);
    printf("decode_word verified for every generated word\n");
    for (i = 0; i < options->nform; i++) {
        FormStat *stat = &options->form[i];
        printf("op %s fixed=%d random=%d legacy=%d pinned=%d total=%d "
               "ok=%d trap=%d guard=%d handler=%d fetch=%d sentinel=%d\n",
               stat->name, stat->fixed, stat->random, stat->legacy,
               stat->pinned, stat->total, stat->ok, stat->trap,
               stat->guard, stat->handler, stat->fetch, stat->sentinel);
    }
}

typedef struct {
    const char *name;
    int takes_value;
    int (*apply)(Options *options, const char *value);
} OptionDesc;

static int option_exe(Options *options, const char *value)
{
    copy_text(options->exe, sizeof(options->exe), value);
    return 0;
}

static int option_manifest(Options *options, const char *value)
{
    copy_text(options->manifest, sizeof(options->manifest), value);
    return 0;
}

static int option_root(Options *options, const char *value)
{
    copy_text(options->root, sizeof(options->root), value);
    return 0;
}

static int option_work(Options *options, const char *value)
{
    copy_text(options->work, sizeof(options->work), value);
    return 0;
}

static int option_batch(Options *options, const char *value)
{
    options->batch = atoi(value);
    if (options->batch <= 0) {
        options->batch = DEFAULT_BATCH;
    }
    return 0;
}

static int option_timeout_ms(Options *options, const char *value)
{
    options->timeout_ms = atoi(value);
    return 0;
}

static int option_output_cap(Options *options, const char *value)
{
    options->output_cap = (size_t)strtoull(value, NULL, 10);
    return 0;
}

static int option_limit(Options *options, const char *value)
{
    options->limit = atoi(value);
    options->has_limit = 1;
    return 0;
}

static int option_keep(Options *options, const char *value)
{
    (void)value;
    options->keep = 1;
    return 0;
}

static int option_progress(Options *options, const char *value)
{
    (void)value;
    options->progress = 1;
    return 0;
}

static int option_branch_policy(Options *options, const char *value)
{
    (void)value;
    options->branch_policy = 1;
    return 0;
}

static const OptionDesc option_table[] = {
    {"--exe", 1, option_exe},
    {"--manifest", 1, option_manifest},
    {"--root", 1, option_root},
    {"--work", 1, option_work},
    {"--batch", 1, option_batch},
    {"--timeout-ms", 1, option_timeout_ms},
    {"--output-cap", 1, option_output_cap},
    {"--limit", 1, option_limit},
    {"--keep", 0, option_keep},
    {"--progress", 0, option_progress},
    {"--branch-policy", 0, option_branch_policy}
};

static const OptionDesc *find_option(const char *name)
{
    size_t i;
    for (i = 0; i < ARRAY_LEN(option_table); i++) {
        if (strcmp(option_table[i].name, name) == 0) {
            return &option_table[i];
        }
    }
    return NULL;
}

static int parse_options(Options *options, int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) {
        const OptionDesc *desc = find_option(argv[i]);
        const char *value = NULL;
        if (desc == NULL || (desc->takes_value && i + 1 >= argc)) {
            usage(stderr, argv[0]);
            return -1;
        }
        if (desc->takes_value) {
            value = argv[++i];
        }
        if (desc->apply(options, value) != 0) {
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    Options options;
    Goldens goldens;
    int rc = 0;
    struct stat st;

    memset(&options, 0, sizeof(options));
    copy_text(options.manifest, sizeof(options.manifest),
              "tests/golden/diff/MANIFEST");
    copy_text(options.root, sizeof(options.root), "..");
    copy_text(options.work, sizeof(options.work), "build/diff-golden");
    options.batch = DEFAULT_BATCH;
    options.timeout_ms = DEFAULT_TIMEOUT_MS;
    options.output_cap = DEFAULT_OUTPUT_CAP;

    if (argc == 2 && strcmp(argv[1], "--delta-test") == 0) {
        return run_delta_tests();
    }
    if (parse_options(&options, argc, argv) != 0) {
        return 2;
    }
    if (options.exe[0] == '\0') {
        fprintf(stderr, "diff-golden: FAIL: --exe is required\n");
        return 2;
    }
    dir_of(options.manifest, options.golden_dir,
           sizeof(options.golden_dir));
    if (load_manifest(&options) != 0) {
        return 1;
    }
    if (verify_goldens(&options) != 0) {
        return 1;
    }
    if (stat(options.work, &st) != 0) {
        if (mkdir(options.work, 0777) != 0 && errno != EEXIST) {
            fprintf(stderr, "diff-golden: FAIL: cannot create %s: %s\n",
                    options.work, strerror(errno));
            return 1;
        }
    }
    if (load_goldens(&options, &goldens) != 0) {
        free_goldens(&goldens);
        return 1;
    }
    if (options.branch_policy) {
        if (run_branch_policy(&options) != 0) {
            rc = 1;
        }
    } else {
        if (run_cases(&options, &goldens) != 0) {
            rc = 1;
            if (g_failures == 0) {
                g_failures = 1;
            }
        }
        print_report(&options, &goldens);
        if (run_unreachable(&options) != 0) {
            rc = 1;
            g_failures++;
        }
        if (g_failures != 0) {
            rc = 1;
        }
        printf("mismatches %d\n", g_failures);
    }
    free_goldens(&goldens);
    if (g_failures != 0) {
        rc = 1;
    }
    return rc;
}
