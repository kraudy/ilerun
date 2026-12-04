#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
/* Negative proof for ppcrun --obj (task 104).
 *
 * C replacement for the former tests/negative_obj.py.  Integrity cases keep the
 * published hashes unchanged and must fail before execution, with no trace
 * written.  Semantic cases rehash the mutated object into the setup and must
 * show the mutated word at the entry pc or the relocation delta consumed at
 * the first diverging executed step.  Every child goes through
 * tests/run_child.c with an exact status, a deadline, bounded capture and a
 * sanitizer check even on exit 0.
 *
 * Test/support code only.
 */
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "neg_util.h"

#define ENTRY_CODE_OFFSET 0x33D0u
#define RELOCATION_OFFSET 0x7218u
#define RELOCATION_DELTA 8u

enum {
    CASE_FLAG_MODE_CONFLICT = 1u << 0,
    CASE_FLAG_PRINT_OPENS = 1u << 1,
};

typedef struct {
    const char *ppcrun;
    const char *obj;
    const char *setup;
    const char *recording;
    const char *work;
    char *self;
    int timeout_ms;
    int ok;
    NegBuffer original_obj;
    NegBuffer original_setup;
} ObjHarness;

/* Per-case paths and buffers.  Every string here is owned by the case and
 * freed once, after either preparation, execution or verification fails. */
typedef struct {
    char *case_dir;
    char *trace;
    char *object_path;
    char *setup_path;
    char *setup_sha;
    char *recording_path;
    NegBuffer mutated;
} CaseState;

typedef struct ObjCase ObjCase;
struct ObjCase {
    const char *name;
    const char *entry;
    int expected_status;
    const char *needle1;
    const char *needle2;
    int trace_expect;          /* -1 absent, 0 not passed, 1 present */
    unsigned flags;
    const char *pass_detail;   /* used when verify is NULL */
    int (*prepare)(ObjHarness *harness, const ObjCase *item,
                   CaseState *state, char *error, size_t error_size);
    int (*verify)(ObjHarness *harness, const ObjCase *item,
                  const CaseState *state, const RunChildResult *result,
                  char *detail, size_t detail_size);
};

static int prepare_integrity_setup(ObjHarness *harness, const ObjCase *item,
                                   CaseState *state, char *error,
                                   size_t error_size);
static int prepare_integrity_object(ObjHarness *harness, const ObjCase *item,
                                    CaseState *state, char *error,
                                    size_t error_size);
static int prepare_integrity_plan(ObjHarness *harness, const ObjCase *item,
                                  CaseState *state, char *error,
                                  size_t error_size);
static int prepare_semantic_code(ObjHarness *harness, const ObjCase *item,
                                 CaseState *state, char *error,
                                 size_t error_size);
static int prepare_semantic_reloc(ObjHarness *harness, const ObjCase *item,
                                  CaseState *state, char *error,
                                  size_t error_size);
static int verify_semantic_code_case(ObjHarness *harness, const ObjCase *item,
                                     const CaseState *state,
                                     const RunChildResult *result,
                                     char *detail, size_t detail_size);
static int verify_semantic_reloc_case(ObjHarness *harness, const ObjCase *item,
                                      const CaseState *state,
                                      const RunChildResult *result,
                                      char *detail, size_t detail_size);
static int verify_audit_case(ObjHarness *harness, const ObjCase *item,
                             const CaseState *state,
                             const RunChildResult *result, char *detail,
                             size_t detail_size);

static const ObjCase cases[] = {
    {"integrity-setup", "PEP", 1, "sha256", NULL, -1, 0,
     "altered setup rejected by sha256", prepare_integrity_setup, NULL},
    {"integrity-object", "ADDART", 1, "object_sha256", NULL, -1, 0,
     "object hash mismatch rejected", prepare_integrity_object, NULL},
    {"integrity-plan", "PEP", 1, "sha256", NULL, -1, 0,
     "altered plan rejected by manifest", prepare_integrity_plan, NULL},
    {"semantic-code", "ADDART", 1, NULL, NULL, 1, 0, NULL,
     prepare_semantic_code, verify_semantic_code_case},
    {"semantic-reloc", "ADDART", 0, NULL, NULL, 1, 0, NULL,
     prepare_semantic_reloc, verify_semantic_reloc_case},
    {"mode-conflict", NULL, 2, "conflicting modes", NULL, 0,
     CASE_FLAG_MODE_CONFLICT, "--fixture and --obj rejected", NULL, NULL},
    {"audit", "PEP", 0, NULL, NULL, 0, CASE_FLAG_PRINT_OPENS, NULL, NULL,
     verify_audit_case},
};

static void fail_case(ObjHarness *harness, const char *name,
                      const char *message)
{
    printf("%s: FAIL: %s\n", name, message);
    harness->ok = 0;
}

static int copy_bytes(NegBuffer *target, const NegBuffer *source)
{
    target->data = malloc(source->size == 0 ? 1 : source->size);
    if (target->data == NULL) {
        return -1;
    }
    memcpy(target->data, source->data, source->size);
    target->size = source->size;
    return 0;
}

static uint32_t be32(const unsigned char *data)
{
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16)
           | ((uint32_t)data[2] << 8) | (uint32_t)data[3];
}

static uint64_t be64(const unsigned char *data)
{
    uint64_t value = 0;
    size_t i;

    for (i = 0; i < 8; i++) {
        value = (value << 8) | data[i];
    }
    return value;
}

static void put_be64(unsigned char *data, uint64_t value)
{
    size_t i;

    for (i = 0; i < 8; i++) {
        data[7 - i] = (unsigned char)(value & 0xFF);
        value >>= 8;
    }
}

static int parse_hex_u64(const char *text, uint64_t *value)
{
    char *end;
    unsigned long long parsed;

    if (text == NULL || text[0] != '0'
            || (text[1] != 'x' && text[1] != 'X')) {
        return -1;
    }
    errno = 0;
    parsed = strtoull(text + 2, &end, 16);
    if (errno != 0 || *end != '\0') {
        return -1;
    }
    *value = (uint64_t)parsed;
    return 0;
}

static Json *get_object(Json *parent, const char *key)
{
    Json *value = json_object_get(parent, key);

    return value != NULL && json_type(value) == JSON_OBJECT ? value : NULL;
}

static Json *get_array(Json *parent, const char *key)
{
    Json *value = json_object_get(parent, key);

    return value != NULL && json_type(value) == JSON_ARRAY ? value : NULL;
}

static const char *get_string(Json *parent, const char *key)
{
    Json *value = json_object_get(parent, key);

    return value != NULL && json_type(value) == JSON_STRING
               ? json_string(value) : NULL;
}

/* First differing step index, or the shorter length when one trace is a
 * prefix of the other; -1 when the steps are identical. */
static long first_difference(Json *left, Json *right)
{
    Json *left_steps = get_array(left, "steps");
    Json *right_steps = get_array(right, "steps");
    size_t left_count;
    size_t right_count;
    size_t i;

    if (left_steps == NULL || right_steps == NULL) {
        return -2;
    }
    left_count = json_array_size(left_steps);
    right_count = json_array_size(right_steps);
    for (i = 0; i < left_count && i < right_count; i++) {
        if (!neg_json_equal(json_array_get(left_steps, i),
                            json_array_get(right_steps, i))) {
            return (long)i;
        }
    }
    if (left_count != right_count) {
        return (long)(left_count < right_count ? left_count : right_count);
    }
    return -1;
}

typedef struct {
    int shape_error;
    int count;
    int bad_delta;
    char before[64];
    char after[64];
} RelocDiff;

static int walk_scalar_diff(const Json *before, const Json *after,
                            const char *path, RelocDiff *diff)
{
    JsonType type = json_type(before);
    size_t i;

    if (type != json_type(after)) {
        diff->shape_error = 1;
        return -1;
    }
    switch (type) {
    case JSON_OBJECT:
        if (json_object_size(before) != json_object_size(after)) {
            diff->shape_error = 1;
            return -1;
        }
        for (i = 0; i < json_object_size(before); i++) {
            const char *key = json_object_key(before, i);
            Json *other = json_object_get(after, key);
            if (other == NULL
                    || walk_scalar_diff(json_object_value(before, i), other,
                                        path, diff) != 0) {
                return -1;
            }
        }
        return 0;
    case JSON_ARRAY:
        if (json_array_size(before) != json_array_size(after)) {
            diff->shape_error = 1;
            return -1;
        }
        for (i = 0; i < json_array_size(before); i++) {
            if (walk_scalar_diff(json_array_get(before, i),
                                 json_array_get(after, i), path,
                                 diff) != 0) {
                return -1;
            }
        }
        return 0;
    case JSON_NULL:
    case JSON_BOOL:
    case JSON_NUMBER:
    case JSON_STRING:
        if (neg_json_equal(before, after)) {
            return 0;
        }
        diff->count++;
        if (type == JSON_STRING) {
            const char *left = json_string(before);
            const char *right = json_string(after);
            uint64_t left_value;
            uint64_t right_value;
            if (parse_hex_u64(left, &left_value) == 0
                    && parse_hex_u64(right, &right_value) == 0
                    && right_value == left_value + RELOCATION_DELTA) {
                if (diff->count == 1) {
                    snprintf(diff->before, sizeof(diff->before), "%s", left);
                    snprintf(diff->after, sizeof(diff->after), "%s", right);
                }
                return 0;
            }
        }
        diff->bad_delta = 1;
        return 0;
    }
    diff->shape_error = 1;
    return -1;
}

static int verify_semantic_code(ObjHarness *harness,
                                const char *reference_path,
                                const char *got_path,
                                const unsigned char *object, size_t object_size,
                                char *message, size_t message_size)
{
    NegBuffer reference_raw = {0};
    NegBuffer got_raw = {0};
    Json *reference = NULL;
    Json *got = NULL;
    Json *reference_steps;
    Json *got_steps;
    Json *reference_step;
    Json *got_step;
    Json *stop;
    const char *reference_word_text;
    const char *reference_pc_text;
    const char *got_word_text;
    const char *got_pc_text;
    const char *kind;
    const char *reason;
    Json *halted;
    int64_t stop_steps;
    uint64_t reference_word;
    uint64_t reference_pc;
    uint64_t got_word;
    uint64_t got_pc;
    uint32_t mutated_word;
    long index;
    int result = -1;

    (void)harness;
    if (object_size < ENTRY_CODE_OFFSET + 4) {
        snprintf(message, message_size, "object is too small");
        return -1;
    }
    mutated_word = be32(object + ENTRY_CODE_OFFSET);
    reference = neg_json_load(reference_path, &reference_raw, message,
                              message_size);
    got = neg_json_load(got_path, &got_raw, message, message_size);
    if (reference == NULL || got == NULL) {
        goto done;
    }
    index = first_difference(reference, got);
    reference_steps = get_array(reference, "steps");
    got_steps = get_array(got, "steps");
    if (reference_steps == NULL || got_steps == NULL
            || json_array_size(got_steps) == 0) {
        snprintf(message, message_size, "trace has no steps");
        goto done;
    }
    reference_step = json_array_get(reference_steps, 0);
    got_step = json_array_get(got_steps, 0);
    reference_word_text = get_string(get_object(reference_step, "word"),
                                     "value");
    reference_pc_text = get_string(get_object(reference_step, "pc"), "value");
    got_word_text = get_string(get_object(got_step, "word"), "value");
    got_pc_text = get_string(get_object(got_step, "pc"), "value");
    kind = get_string(got_step, "kind");
    stop = get_object(got, "stop");
    halted = stop == NULL ? NULL : json_object_get(stop, "halted");
    reason = stop == NULL ? NULL : get_string(stop, "reason");
    stop_steps = stop == NULL ? -1 : neg_json_number(stop, "steps", -1);
    if (reference_word_text == NULL || reference_pc_text == NULL
            || got_word_text == NULL || got_pc_text == NULL
            || kind == NULL || halted == NULL || reason == NULL
            || parse_hex_u64(reference_word_text, &reference_word) != 0
            || parse_hex_u64(reference_pc_text, &reference_pc) != 0
            || parse_hex_u64(got_word_text, &got_word) != 0
            || parse_hex_u64(got_pc_text, &got_pc) != 0) {
        snprintf(message, message_size, "trace step fields are malformed");
        goto done;
    }
    if (mutated_word == reference_word || index != 0
            || strcmp(kind, "instruction") != 0
            || got_pc != reference_pc || got_word != mutated_word
            || json_type(halted) != JSON_BOOL || json_bool(halted)
            || strstr(reason, "trap") == NULL) {
        snprintf(message, message_size,
                 "word 0x%08x ref 0x%08llx index %ld pc 0x%llx "
                 "word 0x%llx reason %s", mutated_word,
                 (unsigned long long)reference_word, index,
                 (unsigned long long)got_pc, (unsigned long long)got_word,
                 reason);
        goto done;
    }
    snprintf(message, message_size,
             "fetched mutated word 0x%08x at pc 0x%llx; stop '%s' after "
             "%lld steps", mutated_word, (unsigned long long)got_pc, reason,
             (long long)stop_steps);
    result = 0;
done:
    json_free(reference);
    json_free(got);
    neg_buffer_free(&reference_raw);
    neg_buffer_free(&got_raw);
    return result;
}

static int verify_semantic_reloc(ObjHarness *harness,
                                 const char *reference_path,
                                 const char *got_path,
                                 char *message, size_t message_size)
{
    NegBuffer reference_raw = {0};
    NegBuffer got_raw = {0};
    Json *reference = NULL;
    Json *got = NULL;
    Json *reference_steps;
    Json *got_steps;
    Json *reference_step;
    Json *got_step;
    Json *reference_stop;
    Json *got_stop;
    const char *kind;
    const char *pc_text;
    RelocDiff diff;
    long index;
    int result = -1;

    (void)harness;
    reference = neg_json_load(reference_path, &reference_raw, message,
                              message_size);
    got = neg_json_load(got_path, &got_raw, message, message_size);
    if (reference == NULL || got == NULL) {
        goto done;
    }
    index = first_difference(reference, got);
    if (index == -1) {
        snprintf(message, message_size, "trace is unchanged");
        goto done;
    }
    if (index < 0) {
        snprintf(message, message_size, "trace has no steps");
        goto done;
    }
    reference_steps = get_array(reference, "steps");
    got_steps = get_array(got, "steps");
    if (reference_steps == NULL || got_steps == NULL
            || (size_t)index >= json_array_size(reference_steps)
            || (size_t)index >= json_array_size(got_steps)) {
        snprintf(message, message_size, "first difference is out of range");
        goto done;
    }
    reference_step = json_array_get(reference_steps, (size_t)index);
    got_step = json_array_get(got_steps, (size_t)index);
    reference_stop = get_object(reference, "stop");
    got_stop = get_object(got, "stop");
    if (reference_stop == NULL || got_stop == NULL
            || !neg_json_equal(reference_stop, got_stop)) {
        snprintf(message, message_size,
                 "run did not complete normally: stop changed");
        goto done;
    }
    kind = get_string(got_step, "kind");
    pc_text = get_string(get_object(got_step, "pc"), "value");
    if (kind == NULL || strcmp(kind, "instruction") != 0
            || pc_text == NULL
            || !neg_json_equal(json_object_get(reference_step, "pc"),
                               json_object_get(got_step, "pc"))) {
        snprintf(message, message_size,
                 "step %ld is not the instruction at the same pc", index);
        goto done;
    }
    memset(&diff, 0, sizeof(diff));
    if (walk_scalar_diff(reference_step, got_step, "$", &diff) != 0
            || diff.shape_error || diff.count == 0 || diff.bad_delta) {
        snprintf(message, message_size,
                 "step %ld does not show the +%u relocation delta", index,
                 RELOCATION_DELTA);
        goto done;
    }
    snprintf(message, message_size,
             "relocation +0x%x used at step %ld (pc %s; %s -> %s)",
             RELOCATION_DELTA, index, pc_text, diff.before, diff.after);
    result = 0;
done:
    json_free(reference);
    json_free(got);
    neg_buffer_free(&reference_raw);
    neg_buffer_free(&got_raw);
    return result;
}

static int verify_audit(const RunChildResult *result, char *message,
                        size_t message_size)
{
    static const char *const expected[] = {
        "ADDART.obj", "entry-PEP.json", "manifest.json", "recording.json",
        "setup.json",
    };
    int found[sizeof(expected) / sizeof(expected[0])] = {0};
    char *copy = strdup(result->out);
    char *save = NULL;
    char *line;
    size_t count = 0;
    size_t i;

    if (copy == NULL) {
        snprintf(message, message_size, "out of memory");
        return -1;
    }
    line = strtok_r(copy, "\n", &save);
    while (line != NULL) {
        if (strncmp(line, "open: ", 6) == 0) {
            const char *name = neg_basename(line + 6);
            size_t match = sizeof(expected) / sizeof(expected[0]);
            count++;
            if (strncmp(name, "image-", 6) == 0
                    || strncmp(name, "state-", 6) == 0
                    || strncmp(name, "trace-", 6) == 0) {
                snprintf(message, message_size, "forbidden open: %s", name);
                free(copy);
                return -1;
            }
            for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
                if (strcmp(name, expected[i]) == 0) {
                    match = i;
                }
            }
            if (match == sizeof(expected) / sizeof(expected[0])) {
                snprintf(message, message_size, "unexpected open: %s", name);
                free(copy);
                return -1;
            }
            found[match] = 1;
        }
        line = strtok_r(NULL, "\n", &save);
    }
    free(copy);
    if (count != sizeof(expected) / sizeof(expected[0])) {
        snprintf(message, message_size, "opened %zu entries, expected %zu",
                 count, sizeof(expected) / sizeof(expected[0]));
        return -1;
    }
    for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        if (!found[i]) {
            snprintf(message, message_size, "missing open: %s", expected[i]);
            return -1;
        }
    }
    snprintf(message, message_size,
             "exactly the .obj, setup, plan and manifest were opened");
    return 0;
}

static int copy_plan_files(ObjHarness *harness, const char *case_dir,
                           const char *entry, char *error, size_t error_size)
{
    const char *names[2];
    size_t i;

    names[0] = "manifest.json";
    names[1] = "recording.json";
    for (i = 0; i < 2; i++) {
        char *source = neg_join(harness->recording, names[i]);
        char *target = neg_join(case_dir, names[i]);
        int result = source == NULL || target == NULL
                         ? -1
                         : neg_copy_file(source, target, error, error_size);
        free(source);
        free(target);
        if (result != 0) {
            return -1;
        }
    }
    {
        char name[128];
        char *source;
        char *target;
        int result;
        snprintf(name, sizeof(name), "entry-%s.json", entry);
        source = neg_join(harness->recording, name);
        target = neg_join(case_dir, name);
        result = source == NULL || target == NULL
                     ? -1
                     : neg_copy_file(source, target, error, error_size);
        free(source);
        free(target);
        return result;
    }
}

static int write_setup_with_object_sha(ObjHarness *harness,
                                       const void *object, size_t object_size,
                                       const char *case_dir, char **path_out,
                                       char **sha_out, char *error,
                                       size_t error_size)
{
    char object_sha[65];
    char setup_sha[65];
    char *mutated = NULL;
    size_t mutated_size = 0;
    char *path = neg_join(case_dir, "setup.json");

    if (path == NULL) {
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    neg_sha256_hex(object, object_size, object_sha);
    if (neg_setup_object_sha(harness->original_setup.data,
                             harness->original_setup.size, object_sha,
                             &mutated, &mutated_size, error,
                             error_size) != 0) {
        free(path);
        return -1;
    }
    if (neg_write_file_atomic(path, mutated, mutated_size, error,
                              error_size) != 0) {
        free(path);
        free(mutated);
        return -1;
    }
    neg_sha256_hex(mutated, mutated_size, setup_sha);
    free(mutated);
    *sha_out = strdup(setup_sha);
    if (*sha_out == NULL) {
        free(path);
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    *path_out = path;
    return 0;
}

static int prepare_integrity_setup(ObjHarness *harness, const ObjCase *item,
                                   CaseState *state, char *error,
                                   size_t error_size)
{
    NegBuffer setup = {0};
    char *path;

    (void)item;
    if (neg_read_file(harness->setup, &setup, error, error_size) != 0) {
        return -1;
    }
    if (setup.size <= 100) {
        neg_buffer_free(&setup);
        snprintf(error, error_size, "setup is too small");
        return -1;
    }
    setup.data[100] = (char)((unsigned char)setup.data[100] ^ 1);
    path = neg_join(state->case_dir, "setup.json");
    if (path == NULL
            || neg_write_file_atomic(path, setup.data, setup.size, error,
                                     error_size) != 0) {
        free(path);
        neg_buffer_free(&setup);
        return -1;
    }
    neg_buffer_free(&setup);
    free(state->setup_path);
    state->setup_path = path;
    return 0;
}

static int prepare_integrity_object(ObjHarness *harness, const ObjCase *item,
                                    CaseState *state, char *error,
                                    size_t error_size)
{
    NegBuffer mutated = {0};
    char *path;

    (void)item;
    if (copy_bytes(&mutated, &harness->original_obj) != 0) {
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    if (mutated.size < ENTRY_CODE_OFFSET + 4) {
        neg_buffer_free(&mutated);
        snprintf(error, error_size, "object is too small");
        return -1;
    }
    mutated.data[ENTRY_CODE_OFFSET + 3] =
        (char)((unsigned char)mutated.data[ENTRY_CODE_OFFSET + 3] ^ 1);
    path = neg_join(state->case_dir, "ADDART.obj");
    if (path == NULL
            || neg_write_file_atomic(path, mutated.data, mutated.size, error,
                                     error_size) != 0) {
        free(path);
        neg_buffer_free(&mutated);
        return -1;
    }
    free(state->object_path);
    state->object_path = path;
    neg_buffer_free(&state->mutated);
    state->mutated = mutated;
    return 0;
}

static int prepare_integrity_plan(ObjHarness *harness, const ObjCase *item,
                                  CaseState *state, char *error,
                                  size_t error_size)
{
    char name[128];
    char *plan_path;
    NegBuffer plan = {0};
    char *recording;

    if (copy_plan_files(harness, state->case_dir, item->entry, error,
                        error_size) != 0) {
        return -1;
    }
    snprintf(name, sizeof(name), "entry-%s.json", item->entry);
    plan_path = neg_join(state->case_dir, name);
    if (plan_path == NULL
            || neg_read_file(plan_path, &plan, error, error_size) != 0) {
        free(plan_path);
        neg_buffer_free(&plan);
        return -1;
    }
    if (plan.size <= 50) {
        free(plan_path);
        neg_buffer_free(&plan);
        snprintf(error, error_size, "plan is too small");
        return -1;
    }
    plan.data[50] = (char)((unsigned char)plan.data[50] ^ 1);
    if (neg_write_file_atomic(plan_path, plan.data, plan.size, error,
                              error_size) != 0) {
        free(plan_path);
        neg_buffer_free(&plan);
        return -1;
    }
    free(plan_path);
    neg_buffer_free(&plan);
    recording = strdup(state->case_dir);
    if (recording == NULL) {
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    free(state->recording_path);
    state->recording_path = recording;
    return 0;
}

static int prepare_semantic_code(ObjHarness *harness, const ObjCase *item,
                                 CaseState *state, char *error,
                                 size_t error_size)
{
    NegBuffer mutated = {0};
    char *object_path;
    char *setup_path = NULL;
    char *setup_sha = NULL;

    (void)item;
    if (copy_bytes(&mutated, &harness->original_obj) != 0) {
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    if (mutated.size < ENTRY_CODE_OFFSET + 4) {
        neg_buffer_free(&mutated);
        snprintf(error, error_size, "object is too small");
        return -1;
    }
    mutated.data[ENTRY_CODE_OFFSET + 3] =
        (char)((unsigned char)mutated.data[ENTRY_CODE_OFFSET + 3] ^ 1);
    object_path = neg_join(state->case_dir, "ADDART.obj");
    if (object_path == NULL
            || neg_write_file_atomic(object_path, mutated.data, mutated.size,
                                     error, error_size) != 0
            || write_setup_with_object_sha(harness, mutated.data,
                                           mutated.size, state->case_dir,
                                           &setup_path, &setup_sha, error,
                                           error_size) != 0) {
        free(object_path);
        free(setup_path);
        free(setup_sha);
        neg_buffer_free(&mutated);
        return -1;
    }
    free(state->object_path);
    state->object_path = object_path;
    free(state->setup_path);
    state->setup_path = setup_path;
    free(state->setup_sha);
    state->setup_sha = setup_sha;
    neg_buffer_free(&state->mutated);
    state->mutated = mutated;
    return 0;
}

static int prepare_semantic_reloc(ObjHarness *harness, const ObjCase *item,
                                  CaseState *state, char *error,
                                  size_t error_size)
{
    NegBuffer mutated = {0};
    char *object_path;
    char *setup_path = NULL;
    char *setup_sha = NULL;
    uint64_t raw;
    uint64_t page;
    uint64_t offset;

    (void)item;
    if (copy_bytes(&mutated, &harness->original_obj) != 0) {
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    if (mutated.size < RELOCATION_OFFSET + 8) {
        neg_buffer_free(&mutated);
        snprintf(error, error_size, "object is too small");
        return -1;
    }
    raw = be64((unsigned char *)mutated.data + RELOCATION_OFFSET);
    page = raw >> 24;
    offset = (raw & 0xFFFFFFu) + RELOCATION_DELTA;
    put_be64((unsigned char *)mutated.data + RELOCATION_OFFSET,
             (page << 24) | offset);
    object_path = neg_join(state->case_dir, "ADDART.obj");
    if (object_path == NULL
            || neg_write_file_atomic(object_path, mutated.data, mutated.size,
                                     error, error_size) != 0
            || write_setup_with_object_sha(harness, mutated.data,
                                           mutated.size, state->case_dir,
                                           &setup_path, &setup_sha, error,
                                           error_size) != 0) {
        free(object_path);
        free(setup_path);
        free(setup_sha);
        neg_buffer_free(&mutated);
        return -1;
    }
    free(state->object_path);
    state->object_path = object_path;
    free(state->setup_path);
    state->setup_path = setup_path;
    free(state->setup_sha);
    state->setup_sha = setup_sha;
    neg_buffer_free(&state->mutated);
    state->mutated = mutated;
    return 0;
}

static int verify_semantic_code_case(ObjHarness *harness, const ObjCase *item,
                                     const CaseState *state,
                                     const RunChildResult *result,
                                     char *detail, size_t detail_size)
{
    char *reference;
    int status;

    (void)item;
    (void)result;
    reference = neg_join(harness->recording, "trace-ADDART.json");
    if (reference == NULL) {
        snprintf(detail, detail_size, "out of memory");
        return -1;
    }
    status = verify_semantic_code(harness, reference, state->trace,
                                  (unsigned char *)state->mutated.data,
                                  state->mutated.size, detail, detail_size);
    free(reference);
    return status;
}

static int verify_semantic_reloc_case(ObjHarness *harness, const ObjCase *item,
                                      const CaseState *state,
                                      const RunChildResult *result,
                                      char *detail, size_t detail_size)
{
    char *reference;
    int status;

    (void)item;
    (void)result;
    reference = neg_join(harness->recording, "trace-ADDART.json");
    if (reference == NULL) {
        snprintf(detail, detail_size, "out of memory");
        return -1;
    }
    status = verify_semantic_reloc(harness, reference, state->trace, detail,
                                   detail_size);
    free(reference);
    return status;
}

static int verify_audit_case(ObjHarness *harness, const ObjCase *item,
                             const CaseState *state,
                             const RunChildResult *result, char *detail,
                             size_t detail_size)
{
    (void)harness;
    (void)item;
    (void)state;
    return verify_audit(result, detail, detail_size);
}

static void run_obj_case(ObjHarness *harness, const ObjCase *item)
{
    CaseState state;
    char error[512] = "";
    char detail[512] = "";
    RunChildResult result;
    char *argv[20];
    const char *needles[2];
    size_t needle_count = 0;
    int status;

    memset(&state, 0, sizeof(state));
    memset(&result, 0, sizeof(result));
    state.case_dir = neg_join(harness->work, item->name);
    state.trace = state.case_dir == NULL
                      ? NULL : neg_join(state.case_dir, "trace.json");
    state.object_path = strdup(harness->obj);
    state.setup_path = strdup(harness->setup);
    state.recording_path = strdup(harness->recording);
    if (state.case_dir == NULL || state.trace == NULL
            || state.object_path == NULL || state.setup_path == NULL
            || state.recording_path == NULL) {
        fail_case(harness, item->name, "out of memory");
        goto done;
    }
    if (neg_mkdir_p(state.case_dir, error, sizeof(error)) != 0) {
        fail_case(harness, item->name, error);
        goto done;
    }
    if (item->prepare != NULL
            && item->prepare(harness, item, &state, error,
                             sizeof(error)) != 0) {
        fail_case(harness, item->name,
                  error[0] == '\0' ? "case preparation failed" : error);
        goto done;
    }

    {
        size_t count = 0;
        argv[count++] = (char *)harness->ppcrun;
        if ((item->flags & CASE_FLAG_MODE_CONFLICT) != 0) {
            argv[count++] = "--fixture";
            argv[count++] = (char *)harness->recording;
            argv[count++] = "--obj";
            argv[count++] = (char *)harness->obj;
            argv[count++] = "--setup";
            argv[count++] = (char *)harness->setup;
            argv[count++] = "--recording";
            argv[count++] = (char *)harness->recording;
            argv[count++] = "--entry";
            argv[count++] = "PEP";
        } else if ((item->flags & CASE_FLAG_PRINT_OPENS) != 0) {
            argv[count++] = "--obj";
            argv[count++] = (char *)harness->obj;
            argv[count++] = "--setup";
            argv[count++] = (char *)harness->setup;
            argv[count++] = "--recording";
            argv[count++] = (char *)harness->recording;
            argv[count++] = "--entry";
            argv[count++] = "PEP";
            argv[count++] = "--print-opens";
        } else {
            argv[count++] = "--obj";
            argv[count++] = state.object_path;
            argv[count++] = "--setup";
            argv[count++] = state.setup_path;
            argv[count++] = "--recording";
            argv[count++] = state.recording_path;
            argv[count++] = "--entry";
            argv[count++] = (char *)item->entry;
            argv[count++] = "--trace";
            argv[count++] = state.trace;
            if (state.setup_sha != NULL) {
                argv[count++] = "--setup-sha256";
                argv[count++] = state.setup_sha;
            }
        }
        argv[count] = NULL;
    }
    if (item->needle1 != NULL) {
        needles[needle_count++] = item->needle1;
    }
    if (item->needle2 != NULL) {
        needles[needle_count++] = item->needle2;
    }
    status = neg_run(item->name, argv, harness->timeout_ms,
                     item->expected_status, needles, needle_count, &result,
                     error, sizeof(error));
    if (status != 0) {
        fail_case(harness, item->name, error);
        goto done;
    }
    if (item->trace_expect < 0 && access(state.trace, F_OK) == 0) {
        fail_case(harness, item->name, "a trace was written");
        goto done;
    }
    if (item->trace_expect > 0 && access(state.trace, F_OK) != 0) {
        fail_case(harness, item->name, "trace was not written");
        goto done;
    }
    if (item->verify != NULL) {
        if (item->verify(harness, item, &state, &result, detail,
                         sizeof(detail)) != 0) {
            fail_case(harness, item->name,
                      detail[0] == '\0' ? "verification failed" : detail);
            goto done;
        }
    } else if (item->pass_detail != NULL) {
        snprintf(detail, sizeof(detail), "%s", item->pass_detail);
    }
    printf("%s: PASS: %s\n", item->name, detail);
done:
    free(state.case_dir);
    free(state.trace);
    free(state.object_path);
    free(state.setup_path);
    free(state.setup_sha);
    free(state.recording_path);
    neg_buffer_free(&state.mutated);
    run_child_result_free(&result);
}

static char *shell_quote(const char *text)
{
    size_t size = 3;
    const char *cursor;
    char *quoted;
    char *out;

    for (cursor = text; *cursor != '\0'; cursor++) {
        size += *cursor == '\'' ? 4 : 1;
    }
    quoted = malloc(size);
    if (quoted == NULL) {
        return NULL;
    }
    out = quoted;
    *out++ = '\'';
    for (cursor = text; *cursor != '\0'; cursor++) {
        if (*cursor == '\'') {
            memcpy(out, "'\\''", 4);
            out += 4;
        } else {
            *out++ = *cursor;
        }
    }
    *out++ = '\'';
    *out = '\0';
    return quoted;
}

static void run_selftest(ObjHarness *harness)
{
    const char *name = "selftest";
    char *case_dir = neg_join(harness->work, name);
    char *substitute = case_dir == NULL ? NULL
                                        : neg_join(case_dir, "crash-ppcrun");
    char *nested_work = case_dir == NULL ? NULL
                                         : neg_join(case_dir, "nested");
    char *quoted = shell_quote(harness->ppcrun);
    char *script = NULL;
    size_t script_size;
    char error[512] = "";
    char timeout_arg[32];
    RunChildResult result;
    char *argv[20];
    const char *needles[1] = {"FAIL"};
    int status;

    memset(&result, 0, sizeof(result));
    if (case_dir == NULL || substitute == NULL || nested_work == NULL
            || quoted == NULL) {
        fail_case(harness, name, "out of memory");
        goto done;
    }
    if (neg_mkdir_p(case_dir, error, sizeof(error)) != 0) {
        fail_case(harness, name, error);
        goto done;
    }
    script_size = strlen(quoted) + 64;
    script = malloc(script_size);
    if (script == NULL) {
        fail_case(harness, name, "out of memory");
        goto done;
    }
    snprintf(script, script_size,
             "#!/bin/sh\nulimit -c 0\n%s \"$@\"\nkill -KILL $$\n", quoted);
    if (neg_write_file_atomic(substitute, script, strlen(script), error,
                              sizeof(error)) != 0
            || chmod(substitute, 0755) != 0) {
        fail_case(harness, name,
                  error[0] == '\0' ? "cannot chmod substitute" : error);
        goto done;
    }
    snprintf(timeout_arg, sizeof(timeout_arg), "%d",
             harness->timeout_ms / 1000);
    {
        size_t count = 0;
        argv[count++] = harness->self;
        argv[count++] = "--ppcrun";
        argv[count++] = substitute;
        argv[count++] = "--obj";
        argv[count++] = (char *)harness->obj;
        argv[count++] = "--setup";
        argv[count++] = (char *)harness->setup;
        argv[count++] = "--recording";
        argv[count++] = (char *)harness->recording;
        argv[count++] = "--work";
        argv[count++] = nested_work;
        argv[count++] = "--only";
        argv[count++] = "semantic-reloc";
        argv[count++] = "--timeout";
        argv[count++] = timeout_arg;
        argv[count] = NULL;
    }
    status = neg_run(name, argv, harness->timeout_ms * 3, 1, needles, 1,
                     &result, error, sizeof(error));
    if (status != 0) {
        fail_case(harness, name,
                  error[0] == '\0' ? "nested driver did not reject" : error);
        goto done;
    }
    printf("%s: PASS: killed substitute rejected (semantic-reloc)\n", name);
done:
    free(case_dir);
    free(substitute);
    free(nested_work);
    free(quoted);
    free(script);
    run_child_result_free(&result);
}

int main(int argc, char **argv)
{
    ObjHarness harness;
    const char *only = NULL;
    int arg;
    size_t i;

    memset(&harness, 0, sizeof(harness));
    harness.timeout_ms = 120000;
    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--ppcrun") == 0 && arg + 1 < argc) {
            harness.ppcrun = argv[++arg];
        } else if (strcmp(argv[arg], "--obj") == 0 && arg + 1 < argc) {
            harness.obj = argv[++arg];
        } else if (strcmp(argv[arg], "--setup") == 0 && arg + 1 < argc) {
            harness.setup = argv[++arg];
        } else if (strcmp(argv[arg], "--recording") == 0 && arg + 1 < argc) {
            harness.recording = argv[++arg];
        } else if (strcmp(argv[arg], "--work") == 0 && arg + 1 < argc) {
            harness.work = argv[++arg];
        } else if (strcmp(argv[arg], "--only") == 0 && arg + 1 < argc) {
            only = argv[++arg];
        } else if (strcmp(argv[arg], "--timeout") == 0 && arg + 1 < argc) {
            harness.timeout_ms = atoi(argv[++arg]) * 1000;
            if (harness.timeout_ms <= 0) {
                fprintf(stderr, "negative_obj: bad --timeout\n");
                return 2;
            }
        } else {
            fprintf(stderr,
                    "usage: %s --ppcrun RUN --obj OBJ --setup SETUP "
                    "--recording DIR --work DIR [--only CASE] "
                    "[--timeout SECONDS]\n", argv[0]);
            return 2;
        }
    }
    if (harness.ppcrun == NULL || harness.obj == NULL || harness.setup == NULL
            || harness.recording == NULL || harness.work == NULL) {
        fprintf(stderr, "negative_obj: missing required argument\n");
        return 2;
    }
    if (only != NULL) {
        int known = 0;
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            if (strcmp(cases[i].name, only) == 0) {
                known = 1;
            }
        }
        if (!known) {
            fprintf(stderr, "negative_obj: unknown case %s\n", only);
            return 2;
        }
    }
    if (neg_read_file(harness.obj, &harness.original_obj, NULL, 0) != 0) {
        fprintf(stderr, "negative_obj: cannot read %s\n", harness.obj);
        goto cleanup;
    }
    if (neg_read_file(harness.setup, &harness.original_setup, NULL, 0) != 0) {
        fprintf(stderr, "negative_obj: cannot read %s\n", harness.setup);
        goto cleanup;
    }
    {
        char resolved[PATH_MAX];
        if (realpath(argv[0], resolved) == NULL) {
            fprintf(stderr, "negative_obj: cannot resolve %s\n", argv[0]);
            goto cleanup;
        }
        harness.self = strdup(resolved);
        if (harness.self == NULL) {
            fprintf(stderr, "negative_obj: out of memory\n");
            goto cleanup;
        }
    }
    {
        char error[512];
        if (neg_remove_tree(harness.work, error, sizeof(error)) != 0
                || neg_mkdir_p(harness.work, error, sizeof(error)) != 0) {
            fprintf(stderr, "negative_obj: %s\n", error);
            goto cleanup;
        }
    }
    harness.ok = 1;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (only == NULL || strcmp(cases[i].name, only) == 0) {
            run_obj_case(&harness, &cases[i]);
        }
    }
    if (only == NULL) {
        run_selftest(&harness);
    }
    printf("negative proof: %s\n", harness.ok ? "PASS" : "FAIL");
cleanup:
    free(harness.self);
    neg_buffer_free(&harness.original_obj);
    neg_buffer_free(&harness.original_setup);
    return harness.ok == 1 ? 0 : 1;
}
