/* obj_golden: C-only runner for the frozen object-parser goldens (task 97).
 *
 * It replaces the live Python calls to compare_obj.py, truncate_tables.py and
 * fuzz_obj.py in `make test`, `make truncate` and `make fuzz`.  The goldens
 * are generated once by tools/regen_obj_goldens.py (outside make) and carry:
 * the pinned input sha256, a compact mutation recipe with literal offsets,
 * the oracle outcome, the exact normal status and the sha256/length of
 * accepted canonical JSON.  A missing or modified golden file is a failure,
 * never a skip.
 *
 * Outcome categories are explicit in the data:
 *   permitted "accept"             C must exit 0 with the golden digest;
 *   permitted "reject"             C must exit 1, write no stdout and start
 *                                  stderr with the golden diagnostic prefix;
 *   permitted "accept-or-reject"   Python rejected the mutant; the existing
 *                                  fuzz harness permitted C to accept it as
 *                                  canonical JSON or to reject it cleanly.
 *
 * Accepted output is compared by streaming sha256, not by retaining the
 * JSON.  Only an accepted output whose digest is not pinned (the
 * accept-or-reject category) and the C-only invariant mutator are parsed and
 * re-serialized to prove canonical round-tripping.
 *
 * Usage:
 *   obj_golden valid    --objdump build/objdump-json [--root ..]
 *   obj_golden truncate --objdump build/objdump-json [--root ..]
 *   obj_golden fuzz     --objdump build/objdump-json [--root ..]
 *                       [--limit N] [--invariant N] [--disable-class NAME]
 *
 * The `fuzz` mode also runs a C-only seeded mutator whose cases have no
 * oracle; its output is labelled "invariant-only".
 */
#define _POSIX_C_SOURCE 200809L

#include "ppc_json.h"
#include "ppc_sha256.h"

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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "run_child.h"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_PATH 512
#define MAX_DERIVED (MAX_PATH + 64)
#define MAX_LABEL 192
#define MAX_CLASS_NAME 64
#define MAX_GOLDEN_FILES 8
#define MAX_CLASSES 64
#define MAX_OPS 24
#define MAX_ARTIFACTS 20
#define MAX_FILE (64u * 1024u * 1024u)
#define MAX_ERR_SCAN (1024u * 1024u)

typedef struct {
    char name[64];
    char sha[65];
    unsigned long long size;
} GoldenFile;

typedef struct {
    char schema[64];
    char oracle_commit[64];
    char reject_prefix[64];
    int reject_status;
    unsigned long long fuzz_seed;
    char manifest_path[MAX_PATH];
    char golden_dir[MAX_PATH];
    char corpus_path[MAX_PATH];
    char corpus_sha[65];
    int have_corpus;
    GoldenFile files[MAX_GOLDEN_FILES];
    int nfiles;
    char classes[MAX_CLASSES][MAX_CLASS_NAME];
    int nclasses;
    char root[MAX_PATH];
    char objdump[MAX_PATH];
    char work[MAX_PATH];
    int timeout_s;
    int limit;
    int has_limit;
    int fuzz_stride;
    unsigned long long invariant;
    char obj_base[MAX_PATH];
    char savf_base[MAX_PATH];
    char savf_name[MAX_CLASS_NAME];
    const char *disabled[MAX_CLASSES];
    int ndisabled;
    int progress;
} Options;

enum FileKind {
    FK_VALID,
    FK_TRUNC,
    FK_FUZZ,
    FK_TARGETED,
    FK_SAVF
};

enum CaseKind {
    CK_VALID,
    CK_TRUNC,
    CK_FUZZ,
    CK_TARGETED,
    CK_SAVF_MISSING,
    CK_SAVF_DUP,
    CK_SAVF_COMPRESSED,
    CK_INVARIANT
};

enum Permitted {
    PERM_ACCEPT,
    PERM_REJECT,
    PERM_EITHER
};

typedef struct {
    unsigned long long off;
    unsigned nbytes;
    unsigned char bytes[32];
} Mutation;

typedef struct {
    char label[MAX_LABEL];
    char input[MAX_PATH];
    char input_sha[65];
    char savf[MAX_CLASS_NAME];
    char class_name[MAX_CLASS_NAME];
    enum CaseKind kind;
    enum Permitted permitted;
    int status;
    char out_sha[65];
    unsigned long long out_len;
    char extract_sha[65];
    unsigned long long extract_len;
    char op[16];
    unsigned long long cut;
    unsigned long long offset;
    unsigned long long value;
    unsigned width;
    unsigned nops;
    Mutation ops[MAX_OPS];
} Case;

typedef struct {
    int exited;
    int status;
    int signaled;
    int sig;
    int timed_out;
    unsigned long long out_len;
    char out_sha[65];
    int out_hash_bad;
    int stderr_bad;
    char stderr_problem[256];
    int has_sanitizer;
    int prefix_ok;
    char err_head[241];
} RunResult;

static unsigned long long g_cases;
static unsigned long long g_accept;
static unsigned long long g_reject;
static unsigned long long g_extracted;
static unsigned long long g_bytes;
static unsigned long long g_targeted_cases;
static unsigned long long g_frozen_cases;
static unsigned long long g_frozen_accept;
static unsigned long long g_frozen_reject;
static unsigned long long g_invariant_cases;
static unsigned long long g_invariant_accept;
static unsigned long long g_invariant_reject;
static int g_artifacts;
static int g_failures;
static int g_class_seen[MAX_CLASSES];
static char g_unexpected_class[MAX_CLASSES][MAX_CLASS_NAME];
static int g_unexpected_count;
static char g_reject_prefix[64] = "objdump-json:";

typedef struct {
    char rel[MAX_PATH];
    unsigned char *data;
    size_t len;
} BaseCache;

static BaseCache g_bases[4];
static int g_nbases;

static void usage(FILE *out, const char *argv0)
{
    fprintf(out,
            "usage: %s valid|truncate|fuzz --objdump PATH [options]\n"
            "  --manifest FILE      goldens manifest "
            "(default tests/golden/obj/MANIFEST)\n"
            "  --root DIR          repository root for input paths (default ..)\n"
            "  --work DIR          scratch/artifact directory "
            "(default build/obj-golden)\n"
            "  --limit N           fuzz: run at most N frozen mutation cases\n"
            "  --stride N          fuzz: run each Nth frozen mutation case\n"
            "  --invariant N       fuzz: run N C-only invariant flips "
            "(default 200, 0 disables)\n"
            "  --disable-class C   fuzz: skip a targeted class and require the\n"
            "                      missing-class failure (test hook)\n"
            "  --timeout SEC       per-child timeout (default 10)\n"
            "  --progress          print a progress line every 2000 cases\n"
            "  mini-alloc          run the mini parser allocation-failure "
            "sweep (test hook)\n",
            argv0);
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
    if (n != 0 && dir[n - 1] == '/') {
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
        hex[i * 2 + 1] = digits[digest[i] & 0x0F];
    }
    hex[64] = '\0';
}

static int hash_file(const char *path, char hex[65], unsigned long long *length)
{
    FILE *f;
    Sha256 ctx;
    uint8_t buf[65536];
    uint8_t digest[32];
    size_t n;
    unsigned long long total = 0;

    f = fopen(path, "rb");
    if (f == NULL) {
        return -1;
    }
    sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        sha256_update(&ctx, buf, n);
        total += (unsigned long long)n;
    }
    if (ferror(f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    sha256_final(&ctx, digest);
    hex_digest(digest, hex);
    if (length != NULL) {
        *length = total;
    }
    return 0;
}

static unsigned char *read_file(const char *path, size_t max,
                                size_t *out_len, char *err, size_t err_size)
{
    FILE *f;
    long end;
    unsigned char *data;
    size_t got;

    f = fopen(path, "rb");
    if (f == NULL) {
        snprintf(err, err_size, "%s: %s", path, strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        snprintf(err, err_size, "%s: seek failed", path);
        fclose(f);
        return NULL;
    }
    end = ftell(f);
    if (end < 0) {
        snprintf(err, err_size, "%s: tell failed", path);
        fclose(f);
        return NULL;
    }
    if ((unsigned long)end > max) {
        snprintf(err, err_size, "%s: too large", path);
        fclose(f);
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        snprintf(err, err_size, "%s: rewind failed", path);
        fclose(f);
        return NULL;
    }
    data = malloc((size_t)end + 1);
    if (data == NULL) {
        snprintf(err, err_size, "out of memory");
        fclose(f);
        return NULL;
    }
    got = fread(data, 1, (size_t)end, f);
    if (got != (size_t)end) {
        snprintf(err, err_size, "%s: short read", path);
        free(data);
        fclose(f);
        return NULL;
    }
    fclose(f);
    data[got] = '\0';
    *out_len = got;
    return data;
}

static int write_file(const char *path, const unsigned char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return -1;
    }
    if (len != 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

static int copy_file(const char *from, const char *to)
{
    FILE *in = fopen(from, "rb");
    FILE *out;
    unsigned char buf[65536];
    size_t n;
    int ok = 1;

    if (in == NULL) {
        return -1;
    }
    out = fopen(to, "wb");
    if (out == NULL) {
        fclose(in);
        return -1;
    }
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            ok = 0;
            break;
        }
    }
    if (ferror(in)) {
        ok = 0;
    }
    fclose(in);
    if (fclose(out) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

static void sanitize_label(const char *label, char *out, size_t size)
{
    size_t i;
    size_t j = 0;
    for (i = 0; label[i] != '\0' && j + 1 < size; i++) {
        unsigned char c = (unsigned char)label[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == ':') {
            out[j++] = (char)c;
        } else {
            out[j++] = '_';
        }
    }
    out[j] = '\0';
}

static void record_failure(const Options *o, const Case *c,
                           const char *input_path, const char *out_path,
                           const char *err_path, const char *fmt, ...)
{
    char reason[512];
    va_list args;

    va_start(args, fmt);
    vsnprintf(reason, sizeof(reason), fmt, args);
    va_end(args);
    g_failures++;
    fprintf(stderr, "obj-golden: FAIL: %s: %s\n", c->label, reason);
    if (g_artifacts < MAX_ARTIFACTS) {
        char safe[MAX_LABEL];
        char dst[1100];
        char prefix[1024];
        sanitize_label(c->label, safe, sizeof(safe));
        snprintf(prefix, sizeof(prefix), "%s/fail-%02d-%s",
                 o->work, g_artifacts + 1, safe);
        snprintf(dst, sizeof(dst), "%s.input", prefix);
        if (input_path != NULL) {
            (void)copy_file(input_path, dst);
        }
        snprintf(dst, sizeof(dst), "%s.stdout", prefix);
        (void)copy_file(out_path, dst);
        snprintf(dst, sizeof(dst), "%s.stderr", prefix);
        (void)copy_file(err_path, dst);
        fprintf(stderr, "obj-golden: artifacts: %s.{input,stdout,stderr}\n",
                prefix);
        g_artifacts++;
    }
}

typedef struct {
    int have_schema;
    int have_prefix;
} ManifestState;

/* Handlers return 0 on success, 1 for a malformed line, and 2 when they
 * already printed a fatal diagnostic. */
typedef struct {
    const char *name;
    int (*parse)(Options *o, ManifestState *state, char **save);
} ManifestKeyDesc;

static int manifest_schema(Options *o, ManifestState *state, char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    if (value == NULL) {
        return 1;
    }
    copy_text(o->schema, sizeof(o->schema), value);
    if (strcmp(o->schema, "obj-goldens-v1") != 0) {
        fprintf(stderr, "obj-golden: FAIL: unsupported schema %s\n",
                o->schema);
        return 2;
    }
    state->have_schema = 1;
    return 0;
}

static int manifest_oracle_commit(Options *o, ManifestState *state,
                                  char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    (void)state;
    copy_text(o->oracle_commit, sizeof(o->oracle_commit), value);
    return 0;
}

static int manifest_corpus(Options *o, ManifestState *state, char **save)
{
    const char *path = strtok_r(NULL, " \t", save);
    const char *sha = strtok_r(NULL, " \t", save);
    (void)state;
    if (o->have_corpus || path == NULL || sha == NULL
            || strlen(sha) != 64) {
        return 1;
    }
    copy_text(o->corpus_path, sizeof(o->corpus_path), path);
    copy_text(o->corpus_sha, sizeof(o->corpus_sha), sha);
    o->have_corpus = 1;
    return 0;
}

static int manifest_oracle_script(Options *o, ManifestState *state,
                                  char **save)
{
    (void)o;
    (void)state;
    if (strtok_r(NULL, " \t", save) == NULL
            || strtok_r(NULL, " \t", save) == NULL) {
        return 1;
    }
    return 0;
}

static int manifest_reject_status(Options *o, ManifestState *state,
                                  char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    (void)state;
    if (value == NULL) {
        return 1;
    }
    o->reject_status = atoi(value);
    return 0;
}

static int manifest_reject_prefix(Options *o, ManifestState *state,
                                  char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    if (value == NULL) {
        return 1;
    }
    copy_text(o->reject_prefix, sizeof(o->reject_prefix), value);
    state->have_prefix = 1;
    return 0;
}

static int manifest_fuzz_seed(Options *o, ManifestState *state, char **save)
{
    const char *value = strtok_r(NULL, " \t", save);
    (void)state;
    o->fuzz_seed = value != NULL ? strtoull(value, NULL, 10) : 0;
    return 0;
}

static int manifest_classes(Options *o, ManifestState *state, char **save)
{
    char *value = strtok_r(NULL, " \t", save);
    char *item;
    char *class_save = NULL;
    (void)state;
    if (value == NULL) {
        return 1;
    }
    for (item = strtok_r(value, ",", &class_save); item != NULL;
         item = strtok_r(NULL, ",", &class_save)) {
        if (o->nclasses >= MAX_CLASSES) {
            fprintf(stderr, "obj-golden: FAIL: too many classes\n");
            return 2;
        }
        copy_text(o->classes[o->nclasses], MAX_CLASS_NAME, item);
        o->nclasses++;
    }
    return 0;
}

static int manifest_file(Options *o, ManifestState *state, char **save)
{
    const char *name = strtok_r(NULL, " \t", save);
    const char *sha = strtok_r(NULL, " \t", save);
    const char *size = strtok_r(NULL, " \t", save);
    GoldenFile *gf;
    (void)state;
    if (name == NULL || sha == NULL || size == NULL
            || o->nfiles >= MAX_GOLDEN_FILES) {
        return 1;
    }
    gf = &o->files[o->nfiles++];
    copy_text(gf->name, sizeof(gf->name), name);
    copy_text(gf->sha, sizeof(gf->sha), sha);
    gf->size = strtoull(size, NULL, 10);
    return 0;
}

static const ManifestKeyDesc manifest_key_table[] = {
    {"schema", manifest_schema},
    {"oracle-commit", manifest_oracle_commit},
    {"corpus", manifest_corpus},
    {"oracle-script", manifest_oracle_script},
    {"reject-status", manifest_reject_status},
    {"reject-prefix", manifest_reject_prefix},
    {"fuzz-seed", manifest_fuzz_seed},
    {"classes", manifest_classes},
    {"file", manifest_file}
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

static int load_manifest(Options *o)
{
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    ManifestState state = {0, 0};

    f = fopen(o->manifest_path, "r");
    if (f == NULL) {
        fprintf(stderr, "obj-golden: FAIL: missing manifest %s: %s\n",
                o->manifest_path, strerror(errno));
        return -1;
    }
    while ((got = getline(&line, &cap, f)) >= 0) {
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
            fprintf(stderr, "obj-golden: FAIL: unknown manifest key %s\n",
                    key);
            free(line);
            fclose(f);
            return -1;
        }
        rc = desc->parse(o, &state, &save);
        if (rc == 1) {
            goto bad_manifest;
        }
        if (rc != 0) {
            free(line);
            fclose(f);
            return -1;
        }
    }
    free(line);
    fclose(f);
    if (!state.have_schema || !state.have_prefix || !o->have_corpus
            || o->nfiles == 0 || o->nclasses == 0
            || o->reject_status == 0) {
        fprintf(stderr, "obj-golden: FAIL: incomplete manifest\n");
        return -1;
    }
    return 0;

bad_manifest:
    fprintf(stderr, "obj-golden: FAIL: malformed manifest line\n");
    free(line);
    fclose(f);
    return -1;
}

static GoldenFile *find_golden(Options *o, const char *name)
{
    int i;
    for (i = 0; i < o->nfiles; i++) {
        if (strcmp(o->files[i].name, name) == 0) {
            return &o->files[i];
        }
    }
    return NULL;
}

static int verify_corpus(Options *o)
{
    char path[MAX_DERIVED];
    char sha[65];

    join_path(path, sizeof(path), o->root, o->corpus_path);
    if (hash_file(path, sha, NULL) != 0) {
        fprintf(stderr,
                "obj-golden: FAIL: corpus %s is missing; the goldens were "
                "generated from a different corpus. Regenerate them with "
                "expectations are frozen at tag python-reference\n",
                path);
        return -1;
    }
    if (strcmp(sha, o->corpus_sha) != 0) {
        fprintf(stderr,
                "obj-golden: FAIL: corpus %s changed (sha256 %s, expected "
                "%s); a corpus addition or removal requires explicit golden "
                "new expectations require native evidence\n",
                path, sha, o->corpus_sha);
        return -1;
    }
    return 0;
}

static int verify_goldens(Options *o)
{
    int i;
    for (i = 0; i < o->nfiles; i++) {
        char path[MAX_PATH];
        char sha[65];
        unsigned long long size = 0;
        join_path(path, sizeof(path), o->golden_dir, o->files[i].name);
        if (hash_file(path, sha, &size) != 0) {
            fprintf(stderr, "obj-golden: FAIL: missing golden %s\n", path);
            return -1;
        }
        if (strcmp(sha, o->files[i].sha) != 0
                || size != o->files[i].size) {
            fprintf(stderr,
                    "obj-golden: FAIL: golden %s changed "
                    "(sha256 %s, %llu bytes)\n",
                    path, sha, size);
            return -1;
        }
    }
    return 0;
}

static const char *json_field_string(Json *object, const char *key)
{
    Json *value = json_object_get(object, key);
    if (value == NULL || json_type(value) != JSON_STRING) {
        return NULL;
    }
    return json_string(value);
}

static int json_field_number(Json *object, const char *key,
                             unsigned long long *out)
{
    Json *value = json_object_get(object, key);
    if (value == NULL || json_type(value) != JSON_NUMBER) {
        return -1;
    }
    *out = (unsigned long long)json_number(value);
    return 0;
}

static int class_index(const Options *o, const char *name)
{
    int i;
    for (i = 0; i < o->nclasses; i++) {
        if (strcmp(o->classes[i], name) == 0) {
            return i;
        }
    }
    return -1;
}

static void note_class(Options *o, const char *name)
{
    int index = class_index(o, name);
    int i;
    if (index >= 0) {
        g_class_seen[index]++;
        return;
    }
    for (i = 0; i < g_unexpected_count; i++) {
        if (strcmp(g_unexpected_class[i], name) == 0) {
            return;
        }
    }
    if (g_unexpected_count < MAX_CLASSES) {
        copy_text(g_unexpected_class[g_unexpected_count], MAX_CLASS_NAME,
                  name);
        g_unexpected_count++;
    }
}

static int is_disabled(const Options *o, const char *name)
{
    int i;
    for (i = 0; i < o->ndisabled; i++) {
        if (strcmp(o->disabled[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

static void check_classes(Options *o)
{
    char line[1024];
    size_t used;
    int i;

    used = 0;
    line[0] = '\0';
    for (i = 0; i < o->nclasses; i++) {
        if (g_class_seen[i] == 0) {
            used += (size_t)snprintf(line + used, sizeof(line) - used,
                                     "%s%s", used != 0 ? ", " : "",
                                     o->classes[i]);
        }
    }
    if (used != 0) {
        fprintf(stderr, "TARGETED CLASS MISSING: %s\n", line);
        g_failures++;
    }
    used = 0;
    line[0] = '\0';
    for (i = 0; i < g_unexpected_count; i++) {
        used += (size_t)snprintf(line + used, sizeof(line) - used,
                                 "%s%s", used != 0 ? ", " : "",
                                 g_unexpected_class[i]);
    }
    if (used != 0) {
        fprintf(stderr, "TARGETED CLASS UNEXPECTED: %s\n", line);
        g_failures++;
    }
}

static int parse_case(Options *o, enum FileKind fk, Json *row, Case *c)
{
    const char *value;
    const char *oracle;
    const char *permitted;
    unsigned long long number = 0;

    (void)o;

    memset(c, 0, sizeof(*c));
    value = json_field_string(row, "case");
    if (value == NULL) {
        fprintf(stderr, "obj-golden: FAIL: golden row without case\n");
        return -1;
    }
    copy_text(c->label, sizeof(c->label), value);
    value = json_field_string(row, "input");
    if (value == NULL) {
        fprintf(stderr, "obj-golden: FAIL: %s: golden without input\n",
                c->label);
        return -1;
    }
    copy_text(c->input, sizeof(c->input), value);
    value = json_field_string(row, "input_sha256");
    if (value == NULL) {
        fprintf(stderr, "obj-golden: FAIL: %s: golden without input sha256\n",
                c->label);
        return -1;
    }
    copy_text(c->input_sha, sizeof(c->input_sha), value);
    value = json_field_string(row, "savf");
    if (value == NULL) {
        value = json_field_string(row, "name");
    }
    if (value != NULL) {
        copy_text(c->savf, sizeof(c->savf), value);
    }
    oracle = json_field_string(row, "oracle");
    permitted = json_field_string(row, "permitted");
    c->permitted = PERM_ACCEPT;
    if (permitted != NULL) {
        if (strcmp(permitted, "accept") == 0) {
            c->permitted = PERM_ACCEPT;
        } else if (strcmp(permitted, "reject") == 0) {
            c->permitted = PERM_REJECT;
        } else if (strcmp(permitted, "accept-or-reject") == 0) {
            c->permitted = PERM_EITHER;
        } else {
            fprintf(stderr, "obj-golden: FAIL: %s: unknown permitted %s\n",
                    c->label, permitted);
            return -1;
        }
    } else if (oracle != NULL && strcmp(oracle, "reject") == 0) {
        c->permitted = (fk == FK_FUZZ || fk == FK_TARGETED)
                           ? PERM_EITHER : PERM_REJECT;
    }
    if (json_field_number(row, "status", &number) == 0) {
        c->status = (int)number;
    }
    value = json_field_string(row, "out_sha256");
    if (value != NULL) {
        copy_text(c->out_sha, sizeof(c->out_sha), value);
    }
    (void)json_field_number(row, "out_len", &c->out_len);
    value = json_field_string(row, "extract_sha256");
    if (value != NULL) {
        copy_text(c->extract_sha, sizeof(c->extract_sha), value);
    }
    (void)json_field_number(row, "extract_len", &c->extract_len);
    value = json_field_string(row, "op");
    if (value != NULL) {
        copy_text(c->op, sizeof(c->op), value);
    }
    (void)json_field_number(row, "cut", &c->cut);
    (void)json_field_number(row, "offset", &c->offset);
    (void)json_field_number(row, "value", &c->value);
    (void)json_field_number(row, "width", &number);
    c->width = (unsigned)number;
    value = json_field_string(row, "class");
    if (value != NULL) {
        copy_text(c->class_name, sizeof(c->class_name), value);
    }

    switch (fk) {
    case FK_VALID:
        c->kind = CK_VALID;
        c->permitted = PERM_ACCEPT;
        break;
    case FK_TRUNC:
        c->kind = CK_TRUNC;
        break;
    case FK_FUZZ:
        c->kind = CK_FUZZ;
        break;
    case FK_TARGETED:
        c->kind = CK_TARGETED;
        if (c->class_name[0] == '\0') {
            fprintf(stderr, "obj-golden: FAIL: %s: targeted without class\n",
                    c->label);
            return -1;
        }
        break;
    case FK_SAVF:
        value = json_field_string(row, "proof");
        if (value == NULL) {
            fprintf(stderr, "obj-golden: FAIL: %s: savf proof without kind\n",
                    c->label);
            return -1;
        }
        if (strcmp(value, "missing_name") == 0) {
            c->kind = CK_SAVF_MISSING;
            c->permitted = PERM_REJECT;
        } else if (strcmp(value, "duplicate_first_match") == 0) {
            c->kind = CK_SAVF_DUP;
        } else if (strcmp(value, "compressed_item") == 0) {
            c->kind = CK_SAVF_COMPRESSED;
            c->permitted = PERM_REJECT;
        } else {
            fprintf(stderr, "obj-golden: FAIL: %s: unknown proof %s\n",
                    c->label, value);
            return -1;
        }
        break;
    }

    {
        Json *ops = json_object_get(row, "ops");
        size_t count = json_array_size(ops);
        size_t i;
        if (count > MAX_OPS) {
            fprintf(stderr, "obj-golden: FAIL: %s: too many mutations\n",
                    c->label);
            return -1;
        }
        c->nops = (unsigned)count;
        for (i = 0; i < count; i++) {
            Json *item = json_array_get(ops, i);
            const char *hex;
            size_t bytes;
            size_t j;
            if (json_array_size(item) != 2
                    || json_type(json_array_get(item, 0)) != JSON_NUMBER
                    || json_type(json_array_get(item, 1)) != JSON_STRING) {
                fprintf(stderr,
                        "obj-golden: FAIL: %s: malformed mutation recipe\n",
                        c->label);
                return -1;
            }
            hex = json_string(json_array_get(item, 1));
            bytes = strlen(hex) / 2;
            if (strlen(hex) % 2 != 0 || bytes > sizeof(c->ops[i].bytes)) {
                fprintf(stderr,
                        "obj-golden: FAIL: %s: bad mutation bytes\n",
                        c->label);
                return -1;
            }
            c->ops[i].off = (unsigned long long)
                                json_number(json_array_get(item, 0));
            c->ops[i].nbytes = (unsigned)bytes;
            for (j = 0; j < bytes; j++) {
                unsigned value;
                char pair[3];
                pair[0] = hex[j * 2];
                pair[1] = hex[j * 2 + 1];
                pair[2] = '\0';
                if (sscanf(pair, "%x", &value) != 1 || value > 0xFF) {
                    fprintf(stderr,
                            "obj-golden: FAIL: %s: bad mutation hex\n",
                            c->label);
                    return -1;
                }
                c->ops[i].bytes[j] = (unsigned char)value;
            }
        }
    }
    if (c->op[0] != '\0' && strcmp(c->op, "flip") != 0
            && strcmp(c->op, "truncate") != 0) {
        fprintf(stderr, "obj-golden: FAIL: %s: unknown mutation %s\n",
                c->label, c->op);
        return -1;
    }
    if (c->kind == CK_TRUNC && c->cut == 0 && c->status == 0
            && c->out_sha[0] == '\0') {
        fprintf(stderr, "obj-golden: FAIL: %s: malformed truncation\n",
                c->label);
        return -1;
    }
    return 0;
}

static unsigned char *cached_base(Options *o, const char *rel,
                                  const char *sha, size_t *out_len)
{
    char path[MAX_PATH];
    char err[256];
    char got[65];
    unsigned char *data;
    size_t len;
    int i;

    for (i = 0; i < g_nbases; i++) {
        if (strcmp(g_bases[i].rel, rel) == 0) {
            *out_len = g_bases[i].len;
            return g_bases[i].data;
        }
    }
    if (g_nbases >= (int)ARRAY_LEN(g_bases)) {
        fprintf(stderr, "obj-golden: FAIL: too many mutation bases\n");
        return NULL;
    }
    join_path(path, sizeof(path), o->root, rel);
    data = read_file(path, MAX_FILE, &len, err, sizeof(err));
    if (data == NULL) {
        fprintf(stderr, "obj-golden: FAIL: %s\n", err);
        return NULL;
    }
    (void)hash_file(path, got, NULL);
    if (sha != NULL && sha[0] != '\0' && strcmp(got, sha) != 0) {
        fprintf(stderr, "obj-golden: FAIL: input sha256 changed %s\n", rel);
        free(data);
        return NULL;
    }
    copy_text(g_bases[g_nbases].rel, sizeof(g_bases[g_nbases].rel), rel);
    g_bases[g_nbases].data = data;
    g_bases[g_nbases].len = len;
    g_nbases++;
    *out_len = len;
    return data;
}

static int verify_input_sha(const Options *o, const Case *c)
{
    char path[MAX_PATH];
    char sha[65];
    join_path(path, sizeof(path), o->root, c->input);
    if (hash_file(path, sha, NULL) != 0) {
        fprintf(stderr, "obj-golden: FAIL: missing input %s\n", path);
        return -1;
    }
    if (strcmp(sha, c->input_sha) != 0) {
        fprintf(stderr, "obj-golden: FAIL: input sha256 changed %s\n",
                c->input);
        return -1;
    }
    return 0;
}

static int apply_ops(unsigned char *data, size_t len,
                     const Mutation *ops, unsigned nops)
{
    unsigned i;
    for (i = 0; i < nops; i++) {
        unsigned long long off = ops[i].off;
        unsigned nbytes = ops[i].nbytes;
        if (nbytes == 0 || off + nbytes > len) {
            return -1;
        }
        memcpy(data + off, ops[i].bytes, nbytes);
    }
    return 0;
}

static int materialize(Options *o, const Case *c, char *out_path,
                       size_t out_size)
{
    size_t len;
    unsigned char *base;
    unsigned char *copy;
    const char *ext = c->savf[0] != '\0' ? "savf" : "obj";

    base = cached_base(o, c->input, c->input_sha, &len);
    if (base == NULL) {
        return -1;
    }
    if (c->kind == CK_TRUNC && c->cut > len) {
        fprintf(stderr, "obj-golden: FAIL: %s: cut %llu past EOF %zu\n",
                c->label, c->cut, len);
        return -1;
    }
    copy = malloc(len != 0 ? len : 1);
    if (copy == NULL) {
        fprintf(stderr, "obj-golden: FAIL: out of memory\n");
        return -1;
    }
    memcpy(copy, base, len);
    if (c->kind == CK_TRUNC) {
        len = (size_t)c->cut;
    } else if (strcmp(c->op, "flip") == 0) {
        if (c->offset >= len || c->value > 0xFF) {
            fprintf(stderr, "obj-golden: FAIL: %s: flip outside file\n",
                    c->label);
            free(copy);
            return -1;
        }
        copy[c->offset] = (unsigned char)c->value;
    } else if (strcmp(c->op, "truncate") == 0) {
        if (c->cut > len) {
            fprintf(stderr, "obj-golden: FAIL: %s: truncate past EOF\n",
                    c->label);
            free(copy);
            return -1;
        }
        len = (size_t)c->cut;
    } else if (c->nops != 0) {
        if (apply_ops(copy, len, c->ops, c->nops) != 0) {
            fprintf(stderr, "obj-golden: FAIL: %s: mutation outside file\n",
                    c->label);
            free(copy);
            return -1;
        }
    }
    {
        char suffix[32];
        snprintf(suffix, sizeof(suffix), "current.%s", ext);
        join_path(out_path, out_size, o->work, suffix);
    }
    if (write_file(out_path, copy, len) != 0) {
        fprintf(stderr, "obj-golden: FAIL: cannot write %s\n", out_path);
        free(copy);
        return -1;
    }
    free(copy);
    return 0;
}

static int run_tool(const char *tool, char *const argv[],
                    const char *out_path, const char *err_path,
                    int timeout_s, RunResult *result)
{
    RunChildOptions options;
    RunChildResult child;
    char error[256];
    int64_t timeout_ms;

    memset(result, 0, sizeof(*result));
    memset(&options, 0, sizeof(options));
    memset(&child, 0, sizeof(child));
    timeout_ms = (int64_t)timeout_s * 1000;
    if (timeout_ms <= 0 || timeout_ms > INT32_MAX) {
        fprintf(stderr, "obj-golden: bad timeout %d s\n", timeout_s);
        return -1;
    }
    options.argv = (const char *const *)argv;
    options.timeout_ms = (int)timeout_ms;
    options.output_cap = MAX_FILE;
    if (run_child(&options, &child, error, sizeof(error)) != 0) {
        fprintf(stderr, "obj-golden: %s: %s\n", tool, error);
        return -1;
    }
    if (child.launch_stage != RUN_CHILD_LAUNCH_NONE) {
        fprintf(stderr, "obj-golden: exec %s: %s\n", tool,
                child.launch_error != 0 ? strerror(child.launch_error)
                                        : "launch failed");
        run_child_result_free(&child);
        return -1;
    }
    result->exited = child.exited;
    result->status = child.exit_code;
    result->signaled = child.signaled;
    result->sig = child.term_signal;
    result->timed_out = child.timed_out;

    /* The shared runner owns the deadline, the process group and the byte
     * caps; the driver keeps its file-based artifacts after the fact. */
    if (write_file(out_path, (const unsigned char *)child.out,
                   child.out_size) != 0) {
        result->out_hash_bad = 1;
    } else if (hash_file(out_path, result->out_sha, &result->out_len) != 0) {
        result->out_len = 0;
        result->out_hash_bad = 1;
    }
    if (write_file(err_path, (const unsigned char *)child.err,
                   child.err_size) != 0) {
        result->stderr_bad = 1;
        snprintf(result->stderr_problem, sizeof(result->stderr_problem),
                 "cannot write %s", err_path);
    }
    if (child.output_overflow) {
        if (child.err_size == child.output_cap
                && child.out_size < child.output_cap) {
            result->stderr_bad = 1;
            snprintf(result->stderr_problem, sizeof(result->stderr_problem),
                     "stderr exceeded %zu bytes", child.output_cap);
        } else {
            result->out_hash_bad = 1;
        }
    }
    if (child.read_error) {
        result->out_hash_bad = 1;
        result->stderr_bad = 1;
        snprintf(result->stderr_problem, sizeof(result->stderr_problem),
                 "cannot read captured output: %s",
                 strerror(child.read_errno));
    }
    if (!result->stderr_bad && child.err_size > MAX_ERR_SCAN) {
        result->stderr_bad = 1;
        snprintf(result->stderr_problem, sizeof(result->stderr_problem),
                 "stderr is %zu bytes, limit is %u", child.err_size,
                 MAX_ERR_SCAN);
    }
    if (!result->stderr_bad) {
        static const char *const markers[] = {
            "AddressSanitizer", "LeakSanitizer",
            "UndefinedBehaviorSanitizer", "runtime error"
        };
        size_t i;
        for (i = 0; i < ARRAY_LEN(markers); i++) {
            if (strstr(child.err, markers[i]) != NULL) {
                result->has_sanitizer = 1;
                break;
            }
        }
        result->prefix_ok =
            strncmp(child.err, g_reject_prefix,
                    strlen(g_reject_prefix)) == 0;
        {
            size_t head = child.err_size < sizeof(result->err_head) - 1
                              ? child.err_size
                              : sizeof(result->err_head) - 1;
            size_t j;
            for (j = 0; j < head; j++) {
                unsigned char ch = (unsigned char)child.err[j];
                result->err_head[j] =
                    (ch == '\n' || ch == '\r') ? ' ' : (char)ch;
            }
            result->err_head[head] = '\0';
        }
    }
    run_child_result_free(&child);
    return 0;
}

/* ---- canonical JSON round-trip ---------------------------------------- */
/*
 * The golden rows and the fixture JSON use the production ppc_json reader,
 * whose numbers are signed 64-bit.  Object dumps also contain raw 64-bit
 * pointer values (for example an entry descriptor's self pointer), so the
 * canonicality check below has its own small reader that keeps any uint64
 * magnitude, and a writer that reproduces Python's json.dumps(sort_keys=True,
 * ensure_ascii=True, separators=(",",":")) byte for byte.
 */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} Buffer;

static void buffer_reserve(Buffer *buffer, size_t extra)
{
    size_t want;
    char *grown;
    if (buffer->oom) {
        return;
    }
    want = buffer->len + extra + 1;
    if (want <= buffer->cap) {
        return;
    }
    while (buffer->cap < want) {
        buffer->cap = buffer->cap != 0 ? buffer->cap * 2 : 256;
    }
    grown = realloc(buffer->data, buffer->cap);
    if (grown == NULL) {
        buffer->oom = 1;
        return;
    }
    buffer->data = grown;
}

static void buffer_putc(Buffer *buffer, char c)
{
    buffer_reserve(buffer, 1);
    if (!buffer->oom) {
        buffer->data[buffer->len++] = c;
    }
}

static void buffer_puts(Buffer *buffer, const char *text)
{
    size_t n = strlen(text);
    buffer_reserve(buffer, n);
    if (!buffer->oom) {
        memcpy(buffer->data + buffer->len, text, n);
        buffer->len += n;
    }
}

typedef enum {
    MINI_NULL,
    MINI_BOOL,
    MINI_NUMBER,
    MINI_STRING,
    MINI_ARRAY,
    MINI_OBJECT
} MiniType;

typedef struct Mini Mini;

struct Mini {
    MiniType type;
    union {
        int boolean;
        struct {
            int negative;
            unsigned long long magnitude;
        } number;
        struct {
            char *data;
            size_t length;
        } string;
        struct {
            Mini **items;
            size_t count;
        } array;
        struct {
            char **keys;
            size_t *key_lengths;
            Mini **values;
            size_t count;
        } object;
    } u;
};

typedef struct {
    const char *start;
    const char *p;
    const char *end;
    int depth;
    char *err;
    size_t err_size;
} MiniParser;

/* Test-only allocation hooks.  The mini-alloc sweep enables them to fail
 * one backing allocation at a time; ordinary runs leave them disabled. */
static int mini_test_active;
static size_t mini_test_calls;
static size_t mini_test_fail = SIZE_MAX;
static size_t mini_test_pos[1024];
static MiniParser *mini_test_parser;

static void mini_test_reset(void)
{
    mini_test_calls = 0;
    mini_test_fail = SIZE_MAX;
}

static int mini_test_note(void)
{
    size_t index = mini_test_calls++;
    if (mini_test_parser != NULL && index < ARRAY_LEN(mini_test_pos)) {
        mini_test_pos[index] =
            (size_t)(mini_test_parser->p - mini_test_parser->start);
    }
    return index == mini_test_fail;
}

static void *mini_alloc(size_t size)
{
    if (mini_test_active && mini_test_note()) {
        return NULL;
    }
    return malloc(size);
}

static void *mini_realloc(void *pointer, size_t size)
{
    if (mini_test_active && mini_test_note()) {
        return NULL;
    }
    return realloc(pointer, size);
}

static void mini_error(MiniParser *parser, const char *message)
{
    if (parser->err != NULL && parser->err_size != 0
            && parser->err[0] == '\0') {
        snprintf(parser->err, parser->err_size, "%s at byte %zu", message,
                 (size_t)(parser->p - parser->start));
    }
}

static void mini_free(Mini *value);

static Mini *mini_new(MiniType type)
{
    Mini *value = mini_alloc(sizeof(*value));
    if (value != NULL) {
        memset(value, 0, sizeof(*value));
        value->type = type;
    }
    return value;
}

static void mini_free(Mini *value)
{
    size_t i;
    if (value == NULL) {
        return;
    }
    if (value->type == MINI_STRING) {
        free(value->u.string.data);
    } else if (value->type == MINI_ARRAY) {
        for (i = 0; i < value->u.array.count; i++) {
            mini_free(value->u.array.items[i]);
        }
        free(value->u.array.items);
    } else if (value->type == MINI_OBJECT) {
        for (i = 0; i < value->u.object.count; i++) {
            free(value->u.object.keys[i]);
            mini_free(value->u.object.values[i]);
        }
        free(value->u.object.keys);
        free(value->u.object.key_lengths);
        free(value->u.object.values);
    }
    free(value);
}

static int mini_utf8_put(char **data, size_t *length, size_t *capacity,
                         uint32_t codepoint)
{
    unsigned char bytes[4];
    size_t n;
    size_t i;
    char *grown;

    if (codepoint < 0x80) {
        bytes[0] = (unsigned char)codepoint;
        n = 1;
    } else if (codepoint < 0x800) {
        bytes[0] = (unsigned char)(0xC0 | (codepoint >> 6));
        bytes[1] = (unsigned char)(0x80 | (codepoint & 0x3F));
        n = 2;
    } else if (codepoint < 0x10000) {
        bytes[0] = (unsigned char)(0xE0 | (codepoint >> 12));
        bytes[1] = (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F));
        bytes[2] = (unsigned char)(0x80 | (codepoint & 0x3F));
        n = 3;
    } else {
        bytes[0] = (unsigned char)(0xF0 | (codepoint >> 18));
        bytes[1] = (unsigned char)(0x80 | ((codepoint >> 12) & 0x3F));
        bytes[2] = (unsigned char)(0x80 | ((codepoint >> 6) & 0x3F));
        bytes[3] = (unsigned char)(0x80 | (codepoint & 0x3F));
        n = 4;
    }
    if (*length + n + 1 > *capacity) {
        size_t want = *capacity != 0 ? *capacity : 32;
        while (want < *length + n + 1) {
            want *= 2;
        }
        grown = mini_realloc(*data, want);
        if (grown == NULL) {
            return -1;
        }
        *data = grown;
        *capacity = want;
    }
    for (i = 0; i < n; i++) {
        (*data)[(*length)++] = (char)bytes[i];
    }
    return 0;
}

static int mini_hex4(MiniParser *parser, uint32_t *out)
{
    uint32_t value = 0;
    int i;
    for (i = 0; i < 4; i++) {
        int digit;
        char c;
        if (parser->p >= parser->end) {
            mini_error(parser, "truncated \\u escape");
            return -1;
        }
        c = *parser->p++;
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            mini_error(parser, "bad \\u escape");
            return -1;
        }
        value = (value << 4) | (uint32_t)digit;
    }
    *out = value;
    return 0;
}

static Mini *mini_parse_string(MiniParser *parser)
{
    Mini *value;
    char *data = NULL;
    size_t length = 0;
    size_t capacity = 0;

    if (parser->p >= parser->end || *parser->p != '"') {
        mini_error(parser, "expected string");
        return NULL;
    }
    parser->p++;
    while (parser->p < parser->end) {
        unsigned char c = (unsigned char)*parser->p++;
        if (c == '"') {
            value = mini_new(MINI_STRING);
            if (value == NULL) {
                free(data);
                mini_error(parser, "out of memory");
                return NULL;
            }
            {
                char *grown = mini_realloc(data, length + 1);
                if (grown == NULL) {
                    free(data);
                    mini_free(value);
                    mini_error(parser, "out of memory");
                    return NULL;
                }
                data = grown;
            }
            data[length] = '\0';
            value->u.string.data = data;
            value->u.string.length = length;
            return value;
        }
        if (c < 0x20) {
            mini_error(parser, "control byte in string");
            free(data);
            return NULL;
        }
        if (c == '\\') {
            uint32_t codepoint;
            if (parser->p >= parser->end) {
                mini_error(parser, "truncated escape");
                free(data);
                return NULL;
            }
            c = (unsigned char)*parser->p++;
            switch (c) {
            case '"': codepoint = '"'; break;
            case '\\': codepoint = '\\'; break;
            case '/': codepoint = '/'; break;
            case 'b': codepoint = '\b'; break;
            case 'f': codepoint = '\f'; break;
            case 'n': codepoint = '\n'; break;
            case 'r': codepoint = '\r'; break;
            case 't': codepoint = '\t'; break;
            case 'u': {
                uint32_t high;
                if (mini_hex4(parser, &high) != 0) {
                    free(data);
                    return NULL;
                }
                if (high >= 0xD800 && high <= 0xDBFF
                        && parser->end - parser->p >= 6
                        && parser->p[0] == '\\' && parser->p[1] == 'u') {
                    uint32_t low;
                    const char *saved = parser->p;
                    parser->p += 2;
                    if (mini_hex4(parser, &low) != 0) {
                        free(data);
                        return NULL;
                    }
                    if (low >= 0xDC00 && low <= 0xDFFF) {
                        high = 0x10000 + ((high - 0xD800) << 10)
                             + (low - 0xDC00);
                    } else {
                        parser->p = saved;
                    }
                }
                codepoint = high;
                break;
            }
            default:
                mini_error(parser, "bad escape");
                free(data);
                return NULL;
            }
            if (mini_utf8_put(&data, &length, &capacity, codepoint) != 0) {
                mini_error(parser, "out of memory");
                free(data);
                return NULL;
            }
        } else {
            if (mini_utf8_put(&data, &length, &capacity, c) != 0) {
                mini_error(parser, "out of memory");
                free(data);
                return NULL;
            }
        }
    }
    mini_error(parser, "unterminated string");
    free(data);
    return NULL;
}

static Mini *mini_parse_number(MiniParser *parser)
{
    int negative = 0;
    unsigned long long magnitude = 0;
    size_t digits = 0;
    Mini *value;

    if (parser->p < parser->end && *parser->p == '-') {
        negative = 1;
        parser->p++;
    }
    while (parser->p < parser->end && *parser->p >= '0' && *parser->p <= '9') {
        unsigned digit = (unsigned)(*parser->p - '0');
        if (magnitude > (UINT64_MAX - digit) / 10) {
            mini_error(parser, "number too large");
            return NULL;
        }
        magnitude = magnitude * 10 + digit;
        parser->p++;
        digits++;
    }
    if (digits == 0) {
        mini_error(parser, "expected number");
        return NULL;
    }
    if (parser->p < parser->end
            && (*parser->p == '.' || *parser->p == 'e'
                || *parser->p == 'E')) {
        mini_error(parser, "non-integer number");
        return NULL;
    }
    value = mini_new(MINI_NUMBER);
    if (value == NULL) {
        mini_error(parser, "out of memory");
        return NULL;
    }
    value->u.number.negative = negative;
    value->u.number.magnitude = magnitude;
    return value;
}

static Mini *mini_parse_value(MiniParser *parser);

static void mini_skip_ws(MiniParser *parser)
{
    while (parser->p < parser->end
            && (*parser->p == ' ' || *parser->p == '\t'
                || *parser->p == '\n' || *parser->p == '\r')) {
        parser->p++;
    }
}

static Mini *mini_parse_array(MiniParser *parser)
{
    Mini *value = mini_new(MINI_ARRAY);
    if (value == NULL) {
        mini_error(parser, "out of memory");
        return NULL;
    }
    parser->p++;
    mini_skip_ws(parser);
    if (parser->p < parser->end && *parser->p == ']') {
        parser->p++;
        return value;
    }
    for (;;) {
        Mini *item;
        Mini **grown;
        mini_skip_ws(parser);
        item = mini_parse_value(parser);
        if (item == NULL) {
            mini_free(value);
            return NULL;
        }
        grown = mini_realloc(value->u.array.items,
                             (value->u.array.count + 1) * sizeof(*grown));
        if (grown == NULL) {
            mini_free(item);
            mini_free(value);
            mini_error(parser, "out of memory");
            return NULL;
        }
        value->u.array.items = grown;
        value->u.array.items[value->u.array.count++] = item;
        mini_skip_ws(parser);
        if (parser->p >= parser->end) {
            mini_error(parser, "unterminated array");
            mini_free(value);
            return NULL;
        }
        if (*parser->p == ',') {
            parser->p++;
            continue;
        }
        if (*parser->p == ']') {
            parser->p++;
            return value;
        }
        mini_error(parser, "expected ',' or ']'");
        mini_free(value);
        return NULL;
    }
}

static Mini *mini_parse_object(MiniParser *parser)
{
    Mini *value = mini_new(MINI_OBJECT);
    if (value == NULL) {
        mini_error(parser, "out of memory");
        return NULL;
    }
    parser->p++;
    mini_skip_ws(parser);
    if (parser->p < parser->end && *parser->p == '}') {
        parser->p++;
        return value;
    }
    for (;;) {
        Mini *key;
        Mini *item;
        char **grown_keys;
        size_t *grown_lengths;
        Mini **grown_values;
        mini_skip_ws(parser);
        key = mini_parse_string(parser);
        if (key == NULL) {
            mini_free(value);
            return NULL;
        }
        mini_skip_ws(parser);
        if (parser->p >= parser->end || *parser->p != ':') {
            mini_error(parser, "expected ':'");
            mini_free(key);
            mini_free(value);
            return NULL;
        }
        parser->p++;
        mini_skip_ws(parser);
        item = mini_parse_value(parser);
        if (item == NULL) {
            mini_free(key);
            mini_free(value);
            return NULL;
        }
        /* Each realloc is committed to the object as soon as it succeeds:
         * a later failure must not leave an owned pointer stale. */
        grown_keys = mini_realloc(value->u.object.keys,
                                  (value->u.object.count + 1)
                                      * sizeof(*grown_keys));
        if (grown_keys == NULL) {
            mini_free(key);
            mini_free(item);
            mini_free(value);
            mini_error(parser, "out of memory");
            return NULL;
        }
        value->u.object.keys = grown_keys;
        grown_lengths = mini_realloc(value->u.object.key_lengths,
                                     (value->u.object.count + 1)
                                         * sizeof(*grown_lengths));
        if (grown_lengths == NULL) {
            mini_free(key);
            mini_free(item);
            mini_free(value);
            mini_error(parser, "out of memory");
            return NULL;
        }
        value->u.object.key_lengths = grown_lengths;
        grown_values = mini_realloc(value->u.object.values,
                                    (value->u.object.count + 1)
                                        * sizeof(*grown_values));
        if (grown_values == NULL) {
            mini_free(key);
            mini_free(item);
            mini_free(value);
            mini_error(parser, "out of memory");
            return NULL;
        }
        value->u.object.values = grown_values;
        value->u.object.keys[value->u.object.count] = key->u.string.data;
        value->u.object.key_lengths[value->u.object.count] =
            key->u.string.length;
        value->u.object.values[value->u.object.count] = item;
        value->u.object.count++;
        key->u.string.data = NULL;
        mini_free(key);
        mini_skip_ws(parser);
        if (parser->p >= parser->end) {
            mini_error(parser, "unterminated object");
            mini_free(value);
            return NULL;
        }
        if (*parser->p == ',') {
            parser->p++;
            continue;
        }
        if (*parser->p == '}') {
            parser->p++;
            return value;
        }
        mini_error(parser, "expected ',' or '}'");
        mini_free(value);
        return NULL;
    }
}

static Mini *mini_parse_value(MiniParser *parser)
{
    Mini *value;
    if (parser->depth >= 128) {
        mini_error(parser, "nesting too deep");
        return NULL;
    }
    parser->depth++;
    mini_skip_ws(parser);
    if (parser->p >= parser->end) {
        mini_error(parser, "unexpected end");
        value = NULL;
    } else if (*parser->p == '{') {
        value = mini_parse_object(parser);
    } else if (*parser->p == '[') {
        value = mini_parse_array(parser);
    } else if (*parser->p == '"') {
        value = mini_parse_string(parser);
    } else if (*parser->p == 't'
               && parser->end - parser->p >= 4
               && memcmp(parser->p, "true", 4) == 0) {
        parser->p += 4;
        value = mini_new(MINI_BOOL);
        if (value != NULL) {
            value->u.boolean = 1;
        }
    } else if (*parser->p == 'f'
               && parser->end - parser->p >= 5
               && memcmp(parser->p, "false", 5) == 0) {
        parser->p += 5;
        value = mini_new(MINI_BOOL);
        if (value != NULL) {
            value->u.boolean = 0;
        }
    } else if (*parser->p == 'n'
               && parser->end - parser->p >= 4
               && memcmp(parser->p, "null", 4) == 0) {
        parser->p += 4;
        value = mini_new(MINI_NULL);
    } else if (*parser->p == '-' || (*parser->p >= '0'
                                    && *parser->p <= '9')) {
        value = mini_parse_number(parser);
    } else {
        mini_error(parser, "unexpected byte");
        value = NULL;
    }
    parser->depth--;
    if (value == NULL) {
        mini_error(parser, "out of memory");
    }
    return value;
}

static Mini *mini_parse(const char *text, size_t length, char *err,
                        size_t err_size)
{
    MiniParser parser;
    Mini *value;
    parser.start = text;
    parser.p = text;
    parser.end = text + length;
    parser.depth = 0;
    parser.err = err;
    parser.err_size = err_size;
    if (err != NULL && err_size != 0) {
        err[0] = '\0';
    }
    mini_test_parser = &parser;
    value = mini_parse_value(&parser);
    mini_test_parser = NULL;
    if (value == NULL) {
        return NULL;
    }
    mini_skip_ws(&parser);
    if (parser.p != parser.end) {
        mini_free(value);
        snprintf(err, err_size, "trailing data");
        return NULL;
    }
    return value;
}

static int mini_utf8_next(const unsigned char *data, size_t length,
                          size_t *index, uint32_t *codepoint)
{
    unsigned char c;
    if (*index >= length) {
        return -1;
    }
    c = data[(*index)++];
    if (c < 0x80) {
        *codepoint = c;
        return 0;
    }
    if (c >= 0xC2 && c <= 0xDF) {
        if (*index >= length || (data[*index] & 0xC0) != 0x80) {
            return -1;
        }
        *codepoint = ((uint32_t)(c & 0x1F) << 6)
                     | (data[(*index)++] & 0x3F);
        return 0;
    }
    if (c >= 0xE0 && c <= 0xEF) {
        uint32_t value;
        if (*index + 1 >= length || (data[*index] & 0xC0) != 0x80
                || (data[*index + 1] & 0xC0) != 0x80) {
            return -1;
        }
        value = ((uint32_t)(c & 0x0F) << 12)
                | ((uint32_t)(data[(*index)++] & 0x3F) << 6);
        value |= data[(*index)++] & 0x3F;
        if (value < 0x800 || (value >= 0xD800 && value <= 0xDFFF)) {
            return -1;
        }
        *codepoint = value;
        return 0;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        uint32_t value;
        if (*index + 2 >= length || (data[*index] & 0xC0) != 0x80
                || (data[*index + 1] & 0xC0) != 0x80
                || (data[*index + 2] & 0xC0) != 0x80) {
            return -1;
        }
        value = (uint32_t)(c & 0x07) << 18;
        value |= (uint32_t)(data[(*index)++] & 0x3F) << 12;
        value |= (uint32_t)(data[(*index)++] & 0x3F) << 6;
        value |= data[(*index)++] & 0x3F;
        if (value < 0x10000 || value > 0x10FFFF) {
            return -1;
        }
        *codepoint = value;
        return 0;
    }
    return -1;
}

static void mini_write_string(Buffer *buffer, const char *text, size_t length)
{
    const unsigned char *data = (const unsigned char *)text;
    size_t index = 0;
    buffer_putc(buffer, '"');
    while (index < length) {
        uint32_t codepoint;
        char escaped[16];
        if (mini_utf8_next(data, length, &index, &codepoint) != 0) {
            buffer->oom = 1;
            return;
        }
        if (codepoint == '"') {
            buffer_puts(buffer, "\\\"");
        } else if (codepoint == '\\') {
            buffer_puts(buffer, "\\\\");
        } else if (codepoint == '\b') {
            buffer_puts(buffer, "\\b");
        } else if (codepoint == '\f') {
            buffer_puts(buffer, "\\f");
        } else if (codepoint == '\n') {
            buffer_puts(buffer, "\\n");
        } else if (codepoint == '\r') {
            buffer_puts(buffer, "\\r");
        } else if (codepoint == '\t') {
            buffer_puts(buffer, "\\t");
        } else if (codepoint < 0x20 || codepoint >= 0x7F) {
            if (codepoint <= 0xFFFF) {
                snprintf(escaped, sizeof(escaped), "\\u%04x",
                         (unsigned)codepoint);
            } else {
                uint32_t v = codepoint - 0x10000;
                snprintf(escaped, sizeof(escaped), "\\u%04x\\u%04x",
                         (unsigned)(0xD800 + (v >> 10)),
                         (unsigned)(0xDC00 + (v & 0x3FF)));
            }
            buffer_puts(buffer, escaped);
        } else {
            buffer_putc(buffer, (char)codepoint);
        }
    }
    buffer_putc(buffer, '"');
}

typedef struct {
    const char *key;
    size_t key_length;
    Mini *value;
} MiniEntry;

static int compare_mini_entry(const void *a, const void *b)
{
    const MiniEntry *left = a;
    const MiniEntry *right = b;
    size_t common = left->key_length < right->key_length
                        ? left->key_length : right->key_length;
    int result = memcmp(left->key, right->key, common);
    if (result != 0) {
        return result;
    }
    if (left->key_length < right->key_length) {
        return -1;
    }
    if (left->key_length > right->key_length) {
        return 1;
    }
    return 0;
}

static int mini_write(Buffer *buffer, const Mini *value)
{
    size_t i;
    switch (value->type) {
    case MINI_NULL:
        buffer_puts(buffer, "null");
        break;
    case MINI_BOOL:
        buffer_puts(buffer, value->u.boolean ? "true" : "false");
        break;
    case MINI_NUMBER: {
        char number[32];
        if (value->u.number.negative && value->u.number.magnitude != 0) {
            snprintf(number, sizeof(number), "-%llu",
                     value->u.number.magnitude);
        } else {
            snprintf(number, sizeof(number), "%llu",
                     value->u.number.magnitude);
        }
        buffer_puts(buffer, number);
        break;
    }
    case MINI_STRING:
        mini_write_string(buffer, value->u.string.data,
                          value->u.string.length);
        break;
    case MINI_ARRAY:
        buffer_putc(buffer, '[');
        for (i = 0; i < value->u.array.count; i++) {
            if (i != 0) {
                buffer_putc(buffer, ',');
            }
            if (mini_write(buffer, value->u.array.items[i]) != 0) {
                return -1;
            }
        }
        buffer_putc(buffer, ']');
        break;
    case MINI_OBJECT: {
        size_t count = value->u.object.count;
        MiniEntry *entries = count != 0
            ? malloc(count * sizeof(*entries)) : NULL;
        if (count != 0 && entries == NULL) {
            return -1;
        }
        for (i = 0; i < count; i++) {
            entries[i].key = value->u.object.keys[i];
            entries[i].key_length = value->u.object.key_lengths[i];
            entries[i].value = value->u.object.values[i];
        }
        qsort(entries, count, sizeof(*entries), compare_mini_entry);
        buffer_putc(buffer, '{');
        for (i = 0; i < count; i++) {
            if (i != 0) {
                buffer_putc(buffer, ',');
            }
            mini_write_string(buffer, entries[i].key, entries[i].key_length);
            buffer_putc(buffer, ':');
            if (mini_write(buffer, entries[i].value) != 0) {
                free(entries);
                return -1;
            }
        }
        buffer_putc(buffer, '}');
        free(entries);
        break;
    }
    default:
        return -1;
    }
    return buffer->oom ? -1 : 0;
}

static int canonical_roundtrip(const char *path, char *err, size_t err_size)
{
    size_t len = 0;
    unsigned char *data;
    char read_err[256];
    Mini *value;
    Buffer buffer;
    int ok;

    data = read_file(path, MAX_FILE, &len, read_err, sizeof(read_err));
    if (data == NULL) {
        snprintf(err, err_size, "%s", read_err);
        return -1;
    }
    value = mini_parse((const char *)data, len, err, err_size);
    if (value == NULL) {
        free(data);
        return -1;
    }
    memset(&buffer, 0, sizeof(buffer));
    if (mini_write(&buffer, value) != 0) {
        snprintf(err, err_size, "canonical serialization failed");
        mini_free(value);
        free(data);
        free(buffer.data);
        return -1;
    }
    buffer_putc(&buffer, '\n');
    ok = buffer.len == len && memcmp(buffer.data, data, len) == 0;
    if (!ok) {
        snprintf(err, err_size, "output is not canonical JSON");
    }
    mini_free(value);
    free(buffer.data);
    free(data);
    return ok ? 0 : -1;
}

/* ---- evaluation ------------------------------------------------------- */

static int evaluate_run(Options *o, const Case *c, const RunResult *r,
                        const char *input_path, const char *out_path,
                        const char *err_path, const char *extract_path)
{
    char reason[512];

    if (r->timed_out) {
        record_failure(o, c, input_path, out_path, err_path,
                       "timed out after %d s", o->timeout_s);
        return -1;
    }
    if (r->signaled) {
        record_failure(o, c, input_path, out_path, err_path,
                       "killed by signal %d", r->sig);
        return -1;
    }
    if (r->out_hash_bad) {
        record_failure(o, c, input_path, out_path, err_path,
                       "cannot read child stdout");
        return -1;
    }
    if (r->stderr_bad) {
        record_failure(o, c, input_path, out_path, err_path,
                       "cannot inspect child stderr: %s",
                       r->stderr_problem);
        return -1;
    }
    if (r->has_sanitizer) {
        record_failure(o, c, input_path, out_path, err_path,
                       "sanitizer diagnostics in stderr: %.160s",
                       r->err_head);
        return -1;
    }
    if (c->kind == CK_SAVF_DUP) {
        char sha[65];
        unsigned long long len = 0;
        if (!r->exited || r->status != 0) {
            snprintf(reason, sizeof(reason),
                     "extract exit %d, expected 0", r->status);
            record_failure(o, c, input_path, out_path, err_path, "%s", reason);
            return -1;
        }
        if (hash_file(extract_path, sha, &len) != 0) {
            record_failure(o, c, input_path, out_path, err_path,
                           "extract wrote no output");
            return -1;
        }
        if (strcmp(sha, c->extract_sha) != 0 || len != c->extract_len) {
            record_failure(o, c, input_path, out_path, err_path,
                           "duplicate first-match differs "
                           "(sha256 %s, %llu bytes)", sha, len);
            return -1;
        }
        g_extracted++;
        return 1;
    }
    if (r->exited && r->status == 0) {
        if (c->permitted == PERM_REJECT) {
            record_failure(o, c, input_path, out_path, err_path,
                           "accepted (exit 0) but the oracle rejected");
            return -1;
        }
        if (c->out_sha[0] != '\0') {
            if (r->out_len != c->out_len
                    || strcmp(r->out_sha, c->out_sha) != 0) {
                record_failure(o, c, input_path, out_path, err_path,
                               "output differs (sha256 %s, %llu bytes; "
                               "expected %s, %llu bytes)",
                               r->out_sha, r->out_len,
                               c->out_sha, c->out_len);
                return -1;
            }
        } else {
            char cerr[256];
            if (canonical_roundtrip(out_path, cerr, sizeof(cerr)) != 0) {
                record_failure(o, c, input_path, out_path, err_path,
                               "accepted output: %s", cerr);
                return -1;
            }
        }
        g_bytes += r->out_len;
        return 1;
    }
    if (r->exited && r->status == o->reject_status) {
        if (c->permitted == PERM_ACCEPT) {
            record_failure(o, c, input_path, out_path, err_path,
                           "rejected (exit %d) but the oracle accepted",
                           r->status);
            return -1;
        }
        if (r->out_len != 0) {
            record_failure(o, c, input_path, out_path, err_path,
                           "rejection wrote %llu bytes to stdout",
                           r->out_len);
            return -1;
        }
        if (!r->prefix_ok) {
            record_failure(o, c, input_path, out_path, err_path,
                           "rejection lacks the '%s' diagnostic (stderr: "
                           "%.120s)", o->reject_prefix, r->err_head);
            return -1;
        }
        return 0;
    }
    record_failure(o, c, input_path, out_path, err_path,
                   "exit %d, expected 0 or %d (stderr: %.120s)",
                   r->status, o->reject_status, r->err_head);
    return -1;
}

static void execute_case(Options *o, const Case *c)
{
    char input_path[MAX_PATH];
    char target[MAX_PATH];
    char out_path[MAX_DERIVED];
    char err_path[MAX_DERIVED];
    char extract_path[MAX_DERIVED];
    const char *target_arg;
    char *args[10];
    int nargs = 0;
    RunResult result;
    int state;
    int is_extract = c->kind == CK_SAVF_DUP;
    int needs_material = c->kind == CK_TRUNC || c->kind == CK_FUZZ
                         || c->kind == CK_TARGETED
                         || c->kind == CK_SAVF_COMPRESSED;

    join_path(input_path, sizeof(input_path), o->root, c->input);
    if (needs_material) {
        if (materialize(o, c, target, sizeof(target)) != 0) {
            return;
        }
        target_arg = target;
    } else {
        if (verify_input_sha(o, c) != 0) {
            return;
        }
        target_arg = input_path;
    }
    snprintf(out_path, sizeof(out_path), "%s/out.txt", o->work);
    snprintf(err_path, sizeof(err_path), "%s/err.txt", o->work);
    snprintf(extract_path, sizeof(extract_path), "%s/extract.bin", o->work);

    args[nargs++] = o->objdump;
    if (is_extract) {
        args[nargs++] = "--extract";
        args[nargs++] = (char *)c->savf;
        args[nargs++] = extract_path;
        args[nargs++] = (char *)target_arg;
    } else {
        if (c->savf[0] != '\0') {
            args[nargs++] = "--savf";
            args[nargs++] = (char *)c->savf;
        }
        args[nargs++] = (char *)target_arg;
    }
    args[nargs] = NULL;

    if (run_tool(o->objdump, args, out_path, err_path, o->timeout_s,
                 &result) != 0) {
        g_failures++;
        return;
    }
    g_cases++;
    state = evaluate_run(o, c, &result, target_arg, out_path, err_path,
                         extract_path);
    if (state == 1) {
        g_accept++;
    } else if (state == 0) {
        g_reject++;
    }
    if (c->kind == CK_FUZZ) {
        g_frozen_cases++;
        if (state == 1) {
            g_frozen_accept++;
        } else if (state == 0) {
            g_frozen_reject++;
        }
    }
    if (state == 1 && c->kind == CK_VALID && c->extract_sha[0] != '\0') {
        RunResult ex;
        nargs = 0;
        args[nargs++] = o->objdump;
        args[nargs++] = "--extract";
        args[nargs++] = (char *)c->savf;
        args[nargs++] = extract_path;
        args[nargs++] = (char *)target_arg;
        args[nargs] = NULL;
        snprintf(out_path, sizeof(out_path), "%s/extract-out.txt", o->work);
        if (run_tool(o->objdump, args, out_path, err_path, o->timeout_s,
                     &ex) == 0) {
            char sha[65];
            unsigned long long len = 0;
            if (ex.timed_out || ex.signaled || ex.has_sanitizer
                    || ex.out_hash_bad || ex.stderr_bad
                    || !ex.exited || ex.status != 0
                    || hash_file(extract_path, sha, &len) != 0
                    || strcmp(sha, c->extract_sha) != 0
                    || len != c->extract_len) {
                record_failure(o, c, target_arg, out_path, err_path,
                               "SAVF extraction differs");
            } else {
                g_extracted++;
            }
        } else {
            g_failures++;
        }
    }
    if (o->progress && g_cases % 2000 == 0) {
        fprintf(stderr, "obj-golden: %llu cases, %d failure(s)\n",
                g_cases, g_failures);
    }
}

/* ---- invariant-only fuzz supplement ----------------------------------- */

static int invariant_case(Options *o, const char *label,
                          const unsigned char *data, size_t len,
                          const char *savf)
{
    Case c;
    char path[MAX_DERIVED];
    char out_path[MAX_DERIVED];
    char err_path[MAX_DERIVED];
    char extract_path[MAX_DERIVED];
    char *args[8];
    int nargs = 0;
    RunResult result;
    int state;
    const char *ext = savf != NULL && savf[0] != '\0' ? "savf" : "obj";

    memset(&c, 0, sizeof(c));
    copy_text(c.label, sizeof(c.label), label);
    c.kind = CK_INVARIANT;
    c.permitted = PERM_EITHER;
    c.status = -1;
    if (savf != NULL) {
        copy_text(c.savf, sizeof(c.savf), savf);
    }
    snprintf(path, sizeof(path), "%s/invariant.%s", o->work, ext);
    if (write_file(path, data, len) != 0) {
        fprintf(stderr, "obj-golden: FAIL: invariant write\n");
        g_failures++;
        return -1;
    }
    snprintf(out_path, sizeof(out_path), "%s/invariant-out.txt", o->work);
    snprintf(err_path, sizeof(err_path), "%s/invariant-err.txt", o->work);
    snprintf(extract_path, sizeof(extract_path), "%s/invariant-extract.bin",
             o->work);
    args[nargs++] = o->objdump;
    if (c.savf[0] != '\0') {
        args[nargs++] = "--savf";
        args[nargs++] = (char *)c.savf;
    }
    args[nargs++] = path;
    args[nargs] = NULL;
    if (run_tool(o->objdump, args, out_path, err_path, o->timeout_s,
                 &result) != 0) {
        g_failures++;
        return -1;
    }
    g_invariant_cases++;
    g_cases++;
    state = evaluate_run(o, &c, &result, path, out_path, err_path,
                         extract_path);
    if (state == 1) {
        g_invariant_accept++;
    } else if (state == 0) {
        g_invariant_reject++;
    }
    return state;
}

static void run_invariant(Options *o)
{
    unsigned long long want = o->invariant;
    char path[MAX_PATH];
    char err[256];
    size_t len = 0;
    unsigned char *base;
    unsigned char *copy;
    uint32_t state;
    unsigned long long i;

    if (want == 0) {
        return;
    }
    join_path(path, sizeof(path), o->root, o->obj_base);
    base = read_file(path, MAX_FILE, &len, err, sizeof(err));
    if (base == NULL) {
        fprintf(stderr, "obj-golden: FAIL: invariant base: %s\n", err);
        g_failures++;
        return;
    }
    copy = malloc(len != 0 ? len : 1);
    if (copy == NULL) {
        fprintf(stderr, "obj-golden: FAIL: out of memory\n");
        g_failures++;
        free(base);
        return;
    }
    state = (uint32_t)o->fuzz_seed ^ 0x9E3779B9u;
    for (i = 0; i < want; i++) {
        char label[MAX_LABEL];
        state = state * 1664525u + 1013904223u;
        {
            size_t pos = (size_t)(state % len);
            state = state * 1664525u + 1013904223u;
            memcpy(copy, base, len);
            copy[pos] = (unsigned char)((state >> 16) & 0xFFu);
        }
        snprintf(label, sizeof(label), "invariant-obj-flip-%llu", i);
        (void)invariant_case(o, label, copy, len, NULL);
    }
    for (i = 1; i <= 13; i++) {
        char label[MAX_LABEL];
        size_t cut = len * i / 14;
        snprintf(label, sizeof(label), "invariant-obj-truncate-%zu", cut);
        (void)invariant_case(o, label, base, cut, NULL);
    }
    free(copy);
    free(base);

    join_path(path, sizeof(path), o->root, o->savf_base);
    base = read_file(path, MAX_FILE, &len, err, sizeof(err));
    if (base == NULL) {
        fprintf(stderr, "obj-golden: FAIL: invariant SAVF base: %s\n", err);
        g_failures++;
        return;
    }
    copy = malloc(len != 0 ? len : 1);
    if (copy == NULL) {
        fprintf(stderr, "obj-golden: FAIL: out of memory\n");
        g_failures++;
        free(base);
        return;
    }
    for (i = 0; i < want / 4; i++) {
        char label[MAX_LABEL];
        state = state * 1664525u + 1013904223u;
        {
            size_t pos = (size_t)(state % len);
            state = state * 1664525u + 1013904223u;
            memcpy(copy, base, len);
            copy[pos] = (unsigned char)((state >> 16) & 0xFFu);
        }
        snprintf(label, sizeof(label), "invariant-savf-flip-%llu", i);
        (void)invariant_case(o, label, copy, len, o->savf_name);
    }
    for (i = 1; i <= 7; i++) {
        char label[MAX_LABEL];
        size_t cut = len * i / 8;
        snprintf(label, sizeof(label), "invariant-savf-truncate-%zu", cut);
        (void)invariant_case(o, label, base, cut, o->savf_name);
    }
    free(copy);
    free(base);
    fprintf(stderr,
            "obj-golden: invariant-only (no oracle): %llu cases, "
            "%llu accepted, %llu cleanly rejected\n",
            g_invariant_cases, g_invariant_accept, g_invariant_reject);
}

/* ---- golden file driver ----------------------------------------------- */

static int process_file(Options *o, const char *name, enum FileKind fk)
{
    GoldenFile *golden = find_golden(o, name);
    char path[MAX_PATH];
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    unsigned long long seen = 0;
    unsigned long long position = 0;

    if (golden == NULL) {
        fprintf(stderr, "obj-golden: FAIL: manifest does not list %s\n", name);
        return -1;
    }
    join_path(path, sizeof(path), o->golden_dir, name);
    f = fopen(path, "r");
    if (f == NULL) {
        fprintf(stderr, "obj-golden: FAIL: missing golden %s\n", path);
        return -1;
    }
    while ((got = getline(&line, &cap, f)) >= 0) {
        Case c;
        Json *row;
        char err[256];
        (void)got;
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r')) {
            line[--got] = '\0';
        }
        if (got == 0 || line[0] == '#') {
            continue;
        }
        if (fk == FK_FUZZ && o->has_limit && (int)seen >= o->limit) {
            break;
        }
        row = json_parse(line, (size_t)got, err, sizeof(err));
        if (row == NULL) {
            fprintf(stderr, "obj-golden: FAIL: %s: %s\n", name, err);
            free(line);
            fclose(f);
            return -1;
        }
        if (parse_case(o, fk, row, &c) != 0) {
            json_free(row);
            free(line);
            fclose(f);
            return -1;
        }
        json_free(row);
        if (fk == FK_FUZZ
                && position++ % (unsigned long long)o->fuzz_stride != 0) {
            continue;
        }
        if (fk == FK_TARGETED) {
            if (is_disabled(o, c.class_name)) {
                continue;
            }
            note_class(o, c.class_name);
            g_targeted_cases++;
        }
        execute_case(o, &c);
        seen++;
    }
    free(line);
    fclose(f);
    if (fk == FK_TARGETED) {
        check_classes(o);
    }
    return 0;
}

/* Fail every allocation of one object parse in turn.  Ownership of the
 * three object arrays must stay consistent: each failure has to report the
 * exact "out of memory at byte N" diagnostic for the allocation's parser
 * position, and ASan/LSan must see no leak or double free. */
static int run_mini_alloc_test(void)
{
    static const char text[] =
        "{\"alpha\":1,\"beta\":[2,3,4],\"gamma\":"
        "{\"delta\":\"epsilon\",\"zeta\":true},\"eta\":null}";
    char err[256];
    Mini *value;
    size_t total;
    size_t i;
    int failures = 0;

    mini_test_reset();
    mini_test_active = 1;
    value = mini_parse(text, sizeof(text) - 1, err, sizeof(err));
    total = mini_test_calls;
    mini_test_active = 0;
    if (value == NULL) {
        fprintf(stderr, "obj-golden mini-alloc: baseline parse failed: %s\n",
                err);
        return 1;
    }
    mini_free(value);
    if (total == 0) {
        fprintf(stderr, "obj-golden mini-alloc: no allocations observed\n");
        return 1;
    }
    for (i = 0; i < total; i++) {
        char expected[64];
        size_t position = mini_test_pos[i];
        mini_test_reset();
        mini_test_fail = i;
        mini_test_active = 1;
        err[0] = '\0';
        value = mini_parse(text, sizeof(text) - 1, err, sizeof(err));
        mini_test_active = 0;
        if (value != NULL) {
            failures++;
            fprintf(stderr,
                    "obj-golden mini-alloc: allocation %zu failure ignored\n",
                    i);
            mini_free(value);
            continue;
        }
        snprintf(expected, sizeof(expected), "out of memory at byte %zu",
                 position);
        if (strcmp(err, expected) != 0) {
            failures++;
            fprintf(stderr,
                    "obj-golden mini-alloc: allocation %zu expected [%s], "
                    "got [%s]\n", i, expected, err);
        }
    }
    mini_test_reset();
    value = mini_parse(text, sizeof(text) - 1, err, sizeof(err));
    if (value == NULL) {
        failures++;
        fprintf(stderr, "obj-golden mini-alloc: parse after sweep failed: %s\n",
                err);
    } else {
        mini_free(value);
    }
    if (failures != 0) {
        fprintf(stderr, "obj-golden mini-alloc: FAIL (%d failure(s))\n",
                failures);
        return 1;
    }
    printf("obj-golden mini-alloc: PASS allocations=%zu\n", total);
    return 0;
}

static int option_disabled_known(const Options *o)
{
    int i;
    for (i = 0; i < o->ndisabled; i++) {
        if (class_index(o, o->disabled[i]) < 0) {
            fprintf(stderr,
                    "obj-golden: FAIL: unknown targeted class %s\n",
                    o->disabled[i]);
            return -1;
        }
    }
    return 0;
}

typedef struct {
    const char *name;
    int takes_value;
    int (*apply)(Options *o, const char *value);
} OptionDesc;

static int option_objdump(Options *o, const char *value)
{
    copy_text(o->objdump, sizeof(o->objdump), value);
    return 0;
}

static int option_manifest(Options *o, const char *value)
{
    copy_text(o->manifest_path, sizeof(o->manifest_path), value);
    return 0;
}

static int option_root(Options *o, const char *value)
{
    copy_text(o->root, sizeof(o->root), value);
    return 0;
}

static int option_work(Options *o, const char *value)
{
    copy_text(o->work, sizeof(o->work), value);
    return 0;
}

static int option_limit(Options *o, const char *value)
{
    o->limit = atoi(value);
    o->has_limit = 1;
    return 0;
}

static int option_stride(Options *o, const char *value)
{
    int stride = atoi(value);
    if (stride < 1) {
        fprintf(stderr, "obj-golden: FAIL: fuzz stride must be positive\n");
        return -1;
    }
    o->fuzz_stride = stride;
    return 0;
}

static int option_invariant(Options *o, const char *value)
{
    o->invariant = strtoull(value, NULL, 10);
    return 0;
}

static int option_timeout(Options *o, const char *value)
{
    o->timeout_s = atoi(value);
    return 0;
}

static int option_disable_class(Options *o, const char *value)
{
    if (o->ndisabled >= MAX_CLASSES) {
        fprintf(stderr, "obj-golden: too many disabled classes\n");
        return -1;
    }
    o->disabled[o->ndisabled++] = value;
    return 0;
}

static int option_obj_base(Options *o, const char *value)
{
    copy_text(o->obj_base, sizeof(o->obj_base), value);
    return 0;
}

static int option_savf_base(Options *o, const char *value)
{
    copy_text(o->savf_base, sizeof(o->savf_base), value);
    return 0;
}

static int option_savf_name(Options *o, const char *value)
{
    copy_text(o->savf_name, sizeof(o->savf_name), value);
    return 0;
}

static int option_progress(Options *o, const char *value)
{
    (void)value;
    o->progress = 1;
    return 0;
}

static const OptionDesc option_table[] = {
    {"--objdump", 1, option_objdump},
    {"--manifest", 1, option_manifest},
    {"--root", 1, option_root},
    {"--work", 1, option_work},
    {"--limit", 1, option_limit},
    {"--stride", 1, option_stride},
    {"--invariant", 1, option_invariant},
    {"--timeout", 1, option_timeout},
    {"--disable-class", 1, option_disable_class},
    {"--obj-base", 1, option_obj_base},
    {"--savf-base", 1, option_savf_base},
    {"--savf-name", 1, option_savf_name},
    {"--progress", 0, option_progress}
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

static int parse_options(Options *o, int argc, char **argv)
{
    int i;
    for (i = 2; i < argc; i++) {
        const OptionDesc *desc = find_option(argv[i]);
        const char *value = NULL;
        if (desc == NULL || (desc->takes_value && i + 1 >= argc)) {
            usage(stderr, argv[0]);
            return -1;
        }
        if (desc->takes_value) {
            value = argv[++i];
        }
        if (desc->apply(o, value) != 0) {
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    Options o;
    const char *mode;
    int rc = 0;
    struct stat st;

    memset(&o, 0, sizeof(o));
    copy_text(o.root, sizeof(o.root), "..");
    copy_text(o.manifest_path, sizeof(o.manifest_path),
              "tests/golden/obj/MANIFEST");
    copy_text(o.work, sizeof(o.work), "build/obj-golden");
    copy_text(o.obj_base, sizeof(o.obj_base),
              "objects/mcontobi/ADDART.obj");
    copy_text(o.savf_base, sizeof(o.savf_base),
              "objects/mcontobi/ROBKRAUDY2_ADDART.savf");
    copy_text(o.savf_name, sizeof(o.savf_name), "ADDART");
    o.timeout_s = 10;
    o.limit = 0;
    o.fuzz_stride = 1;
    o.invariant = 200;

    if (argc == 2 && strcmp(argv[1], "mini-alloc") == 0) {
        return run_mini_alloc_test();
    }
    if (argc < 2) {
        usage(stderr, argv[0]);
        return 2;
    }
    mode = argv[1];
    if (strcmp(mode, "valid") != 0 && strcmp(mode, "truncate") != 0
            && strcmp(mode, "fuzz") != 0) {
        usage(stderr, argv[0]);
        return 2;
    }
    if (parse_options(&o, argc, argv) != 0) {
        return 2;
    }
    if (o.objdump[0] == '\0') {
        fprintf(stderr, "obj-golden: FAIL: --objdump is required\n");
        return 2;
    }
    dir_of(o.manifest_path, o.golden_dir, sizeof(o.golden_dir));
    if (load_manifest(&o) != 0) {
        return 1;
    }
    copy_text(g_reject_prefix, sizeof(g_reject_prefix), o.reject_prefix);
    if (option_disabled_known(&o) != 0) {
        return 2;
    }
    if (verify_corpus(&o) != 0) {
        return 1;
    }
    if (verify_goldens(&o) != 0) {
        return 1;
    }
    if (stat(o.work, &st) != 0) {
        if (mkdir(o.work, 0777) != 0 && errno != EEXIST) {
            fprintf(stderr, "obj-golden: FAIL: cannot create %s: %s\n",
                    o.work, strerror(errno));
            return 1;
        }
    }
    printf("obj-golden: schema %s, oracle commit %s\n",
           o.schema, o.oracle_commit);

    if (strcmp(mode, "valid") == 0) {
        if (process_file(&o, "valid.jsonl", FK_VALID) != 0
                || process_file(&o, "savf.jsonl", FK_SAVF) != 0) {
            rc = 1;
        }
        printf("obj-golden valid: cases=%llu accepted=%llu extracted=%llu "
               "bytes=%llu failures=%d\n",
               g_cases, g_accept, g_extracted, g_bytes, g_failures);
    } else if (strcmp(mode, "truncate") == 0) {
        if (process_file(&o, "truncate.jsonl", FK_TRUNC) != 0) {
            rc = 1;
        }
        printf("obj-golden truncate: cases=%llu accept=%llu reject=%llu "
               "failures=%d\n",
               g_cases, g_accept, g_reject, g_failures);
    } else {
        if (process_file(&o, "fuzz.jsonl", FK_FUZZ) != 0
                || process_file(&o, "targeted.jsonl", FK_TARGETED) != 0) {
            rc = 1;
        }
        {
            unsigned long long frozen = g_frozen_cases;
            unsigned long long frozen_accept = g_frozen_accept;
            unsigned long long frozen_reject = g_frozen_reject;
            int observed = 0;
            int index;
            for (index = 0; index < o.nclasses; index++) {
                if (g_class_seen[index] != 0) {
                    observed++;
                }
            }
            run_invariant(&o);
            printf("obj-golden fuzz: frozen=%llu (accept=%llu reject=%llu) "
                   "targeted=%llu classes=%d/%d invariant-only=%llu "
                   "(accept=%llu reject=%llu) failures=%d\n",
                   frozen, frozen_accept, frozen_reject, g_targeted_cases,
                   observed, o.nclasses, g_invariant_cases,
                   g_invariant_accept, g_invariant_reject, g_failures);
        }
    }
    if (g_failures != 0) {
        rc = 1;
    }
    return rc;
}
