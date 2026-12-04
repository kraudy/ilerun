/* Negative gates for the ADDNUM fixture path (task 104).
 *
 * C replacement for the former tests/addnum_negative.py.  Every case copies the
 * materialized fixture into a fresh directory, applies one pinned mutation,
 * updates that file's manifest entry, and runs the C binaries only.  Every
 * child goes through tests/run_child.c with exact statuses, a deadline,
 * bounded capture and a sanitizer check even on exit 0.
 *
 * Test/support code only.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "neg_util.h"

#define STEP_COUNT_OLD "\"step_count\":1459"
#define STEP_COUNT_NEW "\"step_count\":1458"
#define RULES_EMPTY "\"rules\":[]"
#define DSPLY_KIND "\"kind\":\"dsply\""
#define BOUNDARY_KIND "\"kind\":\"boundary\""
#define CONVERSION_OLD "0x4b8001c3"
#define CONVERSION_NEW "0x4b800999"

enum {
    MUT_NONE,
    MUT_BYTE,
    MUT_TEXT,
    MUT_RULES,
    MUT_ACTIVATION
};

typedef struct {
    const char *name;
    const char *file;
    int mutation;
    long offset;
    int xor_byte;
    const char *old_text;
    const char *new_text;       /* text replacement or rules value */
    int update_manifest;
    int expected_status;
    const char *needle1;
    const char *needle2;
    const char *forbidden;      /* must not appear in stdout/stderr */
    int trace_expect;           /* -1 absent, 0 not passed, 1 present */
    int compare_reference;      /* tracecmp mutated trace vs reference */
} FixtureCase;

typedef struct {
    const char *name;
    long offset;
    int xor_byte;
    const char *old_text;
    const char *new_text;
    int update_manifest;
    int expected_status;
    const char *needle1;
    const char *needle2;
} CompareCase;

typedef struct {
    const char *ppcrun;
    const char *tracecmp;
    const char *reference;
    const char *work;
    int timeout_ms;
    int ok;
    char *valid_trace;
} AddnumHarness;

static const FixtureCase fixture_cases[] = {
    {"baseline", NULL, MUT_NONE, 0, 0, NULL, NULL, 0, 0,
     "return sentinel", NULL, NULL, 1, 0},
    {"integrity", "image-PEP.bin", MUT_BYTE, 0, 1, NULL, NULL, 0, 1,
     "image-PEP.bin", "sha256", NULL, -1, 0},
    {"plan-boundary", "entry-PEP.json", MUT_TEXT, 0, 0, DSPLY_KIND,
     BOUNDARY_KIND, 1, 1, "_QRNX_DSPLY", NULL, "return sentinel", 1, 1},
    {"conversion-word", "entry-PEP.json", MUT_TEXT, 0, 0,
     CONVERSION_OLD, CONVERSION_NEW, 1, 1,
     "unimplemented conversion-helper word 0x4b800999", NULL, NULL, -1, 0},
    {"rule-returns", "recording.json", MUT_RULES, 0, 0, NULL,
     "[{\"id\":\"synthetic\",\"returns\":{\"register\":\"r3\"}}]", 1, 1,
     "synthetic", "returns.kind", NULL, -1, 0},
    {"rule-buffers", "recording.json", MUT_RULES, 0, 0, NULL,
     "[{\"id\":\"synthetic\",\"returns\":null,"
     "\"record_buffers\":[{\"pointer\":\"0x0\"}]}]", 1, 1,
     "synthetic", "record_buffers[0].pointer", NULL, -1, 0},
    {"rules-missing", "recording.json", MUT_RULES, 0, 0, NULL, "", 1, 1,
     "rules must be an array", NULL, NULL, -1, 0},
    {"rules-null", "recording.json", MUT_RULES, 0, 0, NULL, "null", 1, 1,
     "rules must be an array", NULL, NULL, -1, 0},
    {"rules-object", "recording.json", MUT_RULES, 0, 0, NULL,
     "{\"id\":\"synthetic\"}", 1, 1, "rules must be an array", NULL, NULL,
     -1, 0},
    {"rules-string", "recording.json", MUT_RULES, 0, 0, NULL,
     "\"synthetic\"", 1, 1, "rules must be an array", NULL, NULL, -1, 0},
    {"activation", "entry-PEP.json", MUT_ACTIVATION, 0, 0, NULL, NULL, 1, 1,
     "activation phases are not supported", NULL, NULL, -1, 0},
};

static const CompareCase compare_cases[] = {
    {"trace-integrity", 100, 1, NULL, NULL, 0, 2, "sha256",
     "trace-PEP.json"},
    {"trace-semantic", 0, 0, STEP_COUNT_OLD, STEP_COUNT_NEW, 1, 1, "at $/",
     NULL},
};

static void fail_case(AddnumHarness *harness, const char *name,
                      const char *message)
{
    printf("addnum-negative: %s: FAIL: %s\n", name, message);
    harness->ok = 0;
}

static char *find_array_end(const char *text, size_t size, size_t start)
{
    int depth = 1;
    int in_string = 0;
    int escaped = 0;
    size_t i;

    for (i = start; i < size; i++) {
        char c = text[i];
        if (in_string != 0) {
            if (escaped != 0) {
                escaped = 0;
            } else if (c == '\\') {
                escaped = 1;
            } else if (c == '"') {
                in_string = 0;
            }
            continue;
        }
        if (c == '"') {
            in_string = 1;
        } else if (c == '[') {
            depth++;
        } else if (c == ']') {
            depth--;
            if (depth == 0) {
                return (char *)text + i;
            }
        }
    }
    return NULL;
}

static char *find_object_end(const char *text, size_t size, size_t start)
{
    int depth = 1;
    int in_string = 0;
    int escaped = 0;
    size_t i;

    for (i = start; i < size; i++) {
        char c = text[i];
        if (in_string != 0) {
            if (escaped != 0) {
                escaped = 0;
            } else if (c == '\\') {
                escaped = 1;
            } else if (c == '"') {
                in_string = 0;
            }
            continue;
        }
        if (c == '"') {
            in_string = 1;
        } else if (c == '{') {
            depth++;
        } else if (c == '}') {
            depth--;
            if (depth == 0) {
                return (char *)text + i;
            }
        }
    }
    return NULL;
}

/* Append {"name":"activation","pc":<entry pc>} to entry-PEP's phases. */
static char *mutate_activation(const NegBuffer *plan, char *error,
                               size_t error_size)
{
    long phases = neg_find(plan->data, plan->size, "\"phases\":[");
    char *array_end;
    long pc_key;
    char *pc_start;
    char *pc_end;
    size_t pc_size;
    char *insertion;
    size_t insertion_size;
    size_t insertion_length;
    char *out;
    size_t out_size;
    size_t at;

    if (phases < 0) {
        snprintf(error, error_size, "plan has no phases array");
        return NULL;
    }
    array_end = find_array_end(plan->data, plan->size,
                               (size_t)phases + strlen("\"phases\":["));
    if (array_end == NULL) {
        snprintf(error, error_size, "plan phases array is unterminated");
        return NULL;
    }
    pc_key = neg_find(plan->data, plan->size, ",\"pc\":");
    if (pc_key < 0) {
        snprintf(error, error_size, "plan has no pc field");
        return NULL;
    }
    pc_start = strchr(plan->data + pc_key + strlen(",\"pc\":"), '{');
    if (pc_start == NULL) {
        snprintf(error, error_size, "plan pc is not an object");
        return NULL;
    }
    pc_end = find_object_end(plan->data, plan->size,
                             (size_t)(pc_start - plan->data) + 1);
    if (pc_end == NULL) {
        snprintf(error, error_size, "plan pc object is unterminated");
        return NULL;
    }
    pc_size = (size_t)(pc_end - pc_start) + 1;
    insertion_size = pc_size + 64;
    insertion = malloc(insertion_size);
    if (insertion == NULL) {
        snprintf(error, error_size, "out of memory");
        return NULL;
    }
    snprintf(insertion, insertion_size, ",{\"name\":\"activation\",\"pc\":%.*s}",
             (int)pc_size, pc_start);
    insertion_length = strlen(insertion);
    at = (size_t)(array_end - plan->data);
    out_size = plan->size + insertion_length;
    out = malloc(out_size + 1);
    if (out == NULL) {
        free(insertion);
        snprintf(error, error_size, "out of memory");
        return NULL;
    }
    memcpy(out, plan->data, at);
    memcpy(out + at, insertion, insertion_length);
    memcpy(out + at + insertion_length, plan->data + at,
           plan->size - at);
    out[out_size] = '\0';
    free(insertion);
    return out;
}

static int mutate_file(AddnumHarness *harness, const FixtureCase *item,
                       const char *root, NegBuffer *mutated, char *error,
                       size_t error_size)
{
    char *path;
    NegBuffer original = {0};
    char *text = NULL;
    size_t text_size = 0;
    int result = -1;

    (void)harness;
    if (item->file == NULL) {
        return 0;
    }
    path = neg_join(root, item->file);
    if (path == NULL) {
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    if (neg_read_file(path, &original, error, error_size) != 0) {
        goto done;
    }
    if (item->mutation == MUT_BYTE) {
        if ((size_t)item->offset >= original.size) {
            snprintf(error, error_size, "%s is too small for offset %ld",
                     item->file, item->offset);
            goto done;
        }
        original.data[item->offset] =
            (char)((unsigned char)original.data[item->offset]
                   ^ item->xor_byte);
        if (neg_write_file_atomic(path, original.data, original.size, error,
                                  error_size) != 0) {
            goto done;
        }
        mutated->data = malloc(original.size == 0 ? 1 : original.size);
        if (mutated->data == NULL) {
            snprintf(error, error_size, "out of memory");
            goto done;
        }
        memcpy(mutated->data, original.data, original.size);
        mutated->size = original.size;
        result = 0;
    } else {
        if (item->mutation == MUT_TEXT) {
            text = neg_replace_first(original.data, original.size,
                                     item->old_text, item->new_text,
                                     &text_size);
            if (text == NULL) {
                snprintf(error, error_size, "%s: marker %s not found",
                         item->file, item->old_text);
                goto done;
            }
        } else if (item->mutation == MUT_RULES) {
            char *replacement;
            size_t replacement_size = strlen(item->new_text) + 9;
            replacement = malloc(replacement_size);
            if (replacement == NULL) {
                snprintf(error, error_size, "out of memory");
                goto done;
            }
            const char *needle = RULES_EMPTY;
            if (item->new_text[0] == '\0') {
                replacement[0] = '\0';
                needle = "," RULES_EMPTY;
            } else {
                snprintf(replacement, replacement_size, "\"rules\":%s",
                         item->new_text);
            }
            text = neg_replace_first(original.data, original.size, needle,
                                     replacement, &text_size);
            free(replacement);
            if (text == NULL) {
                snprintf(error, error_size, "%s: empty rules not found",
                         item->file);
                goto done;
            }
        } else {
            text = mutate_activation(&original, error, error_size);
            text_size = text == NULL ? 0 : strlen(text);
            if (text == NULL) {
                goto done;
            }
        }
        if (neg_write_file_atomic(path, text, text_size, error,
                                  error_size) != 0) {
            goto done;
        }
        mutated->data = text;
        mutated->size = text_size;
        text = NULL;
        result = 0;
    }
done:
    free(path);
    free(text);
    neg_buffer_free(&original);
    return result;
}

static int update_manifest_for(AddnumHarness *harness, const char *root,
                               const char *file, const void *data,
                               size_t data_size, char *error,
                               size_t error_size)
{
    char *path = neg_join(root, "manifest.json");
    NegBuffer manifest = {0};
    char *updated = NULL;
    size_t updated_size = 0;
    int result = -1;

    (void)harness;
    if (path == NULL) {
        snprintf(error, error_size, "out of memory");
        return -1;
    }
    if (neg_read_file(path, &manifest, error, error_size) != 0) {
        goto done;
    }
    if (neg_manifest_update(manifest.data, manifest.size, file, data,
                            data_size, &updated, &updated_size, error,
                            error_size) != 0) {
        goto done;
    }
    if (neg_write_file_atomic(path, updated, updated_size, error,
                              error_size) != 0) {
        goto done;
    }
    result = 0;
done:
    free(path);
    free(updated);
    neg_buffer_free(&manifest);
    return result;
}

static void run_fixture_case(AddnumHarness *harness, const FixtureCase *item)
{
    char *root = NULL;
    char *trace = NULL;
    NegBuffer mutated = {0};
    char error[512] = "";
    RunChildResult result;
    char *argv[16];
    const char *needles[2];
    size_t needle_count = 0;
    int status;
    int is_baseline = item->mutation == MUT_NONE;

    memset(&result, 0, sizeof(result));
    if (!is_baseline) {
        root = neg_join(harness->work, item->name);
        if (root == NULL
                || neg_copy_tree(harness->reference, root, error,
                                 sizeof(error)) != 0) {
            fail_case(harness, item->name,
                      error[0] == '\0' ? "out of memory" : error);
            goto done;
        }
        if (mutate_file(harness, item, root, &mutated, error,
                        sizeof(error)) != 0) {
            fail_case(harness, item->name, error);
            goto done;
        }
        if (item->update_manifest != 0
                && update_manifest_for(harness, root, item->file,
                                       mutated.data, mutated.size, error,
                                       sizeof(error)) != 0) {
            fail_case(harness, item->name, error);
            goto done;
        }
        trace = neg_join(root, "trace.c.json");
    } else {
        trace = neg_join(harness->work, "valid-PEP.json");
    }
    if (trace == NULL) {
        fail_case(harness, item->name, "out of memory");
        goto done;
    }
    {
        size_t count = 0;
        argv[count++] = (char *)harness->ppcrun;
        argv[count++] = "--fixture";
        argv[count++] = is_baseline ? (char *)harness->reference : root;
        argv[count++] = "--entry";
        argv[count++] = "PEP";
        argv[count++] = "--trace";
        argv[count++] = trace;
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
    if (item->forbidden != NULL
            && (strstr(result.out, item->forbidden) != NULL
                || strstr(result.err, item->forbidden) != NULL)) {
        fail_case(harness, item->name, "forbidden text appeared");
        goto done;
    }
    if (item->trace_expect < 0 && access(trace, F_OK) == 0) {
        fail_case(harness, item->name, "a trace was written");
        goto done;
    }
    if (item->trace_expect > 0 && access(trace, F_OK) != 0) {
        fail_case(harness, item->name, "trace was not written");
        goto done;
    }
    if (item->compare_reference != 0) {
        char *reference_trace = neg_join(harness->reference,
                                         "trace-PEP.json");
        char *compare_argv[5];
        RunChildResult compare_result;
        const char *compare_needle[1] = {"at $/"};
        int compare_status;

        memset(&compare_result, 0, sizeof(compare_result));
        compare_argv[0] = (char *)harness->tracecmp;
        compare_argv[1] = reference_trace;
        compare_argv[2] = trace;
        compare_argv[3] = NULL;
        compare_status = reference_trace == NULL
                             ? -1
                             : neg_run("plan-compare", compare_argv,
                                       harness->timeout_ms, 1, compare_needle,
                                       1, &compare_result, error,
                                       sizeof(error));
        run_child_result_free(&compare_result);
        free(reference_trace);
        if (compare_status != 0) {
            fail_case(harness, item->name,
                      error[0] == '\0' ? "reference trace did not diverge"
                                       : error);
            goto done;
        }
        printf("addnum-negative: plan-compare: OK\n");
    }
    printf("addnum-negative: %s: OK\n", item->name);
done:
    free(root);
    free(trace);
    neg_buffer_free(&mutated);
    run_child_result_free(&result);
}

static void run_compare_case(AddnumHarness *harness, const CompareCase *item)
{
    char *root = neg_join(harness->work, item->name);
    char *trace = root == NULL ? NULL : neg_join(root, "trace-PEP.json");
    char *manifest_source = neg_join(harness->reference, "manifest.json");
    char *trace_source = neg_join(harness->reference, "trace-PEP.json");
    char *manifest_target = NULL;
    NegBuffer trace_data = {0};
    NegBuffer changed = {0};
    char error[512] = "";
    RunChildResult result;
    char *argv[5];
    const char *needles[2];
    size_t needle_count = 0;
    int status;

    memset(&result, 0, sizeof(result));
    manifest_target = root == NULL ? NULL : neg_join(root, "manifest.json");
    if (root == NULL || trace == NULL || manifest_source == NULL
            || trace_source == NULL || manifest_target == NULL) {
        fail_case(harness, item->name, "out of memory");
        goto done;
    }
    if (neg_mkdir_p(root, error, sizeof(error)) != 0
            || neg_copy_file(manifest_source, manifest_target, error,
                             sizeof(error)) != 0
            || neg_copy_file(trace_source, trace, error,
                             sizeof(error)) != 0) {
        fail_case(harness, item->name,
                  error[0] == '\0' ? "out of memory" : error);
        goto done;
    }
    if (neg_read_file(trace, &trace_data, error, sizeof(error)) != 0) {
        fail_case(harness, item->name, error);
        goto done;
    }
    if (item->old_text == NULL) {
        if ((size_t)item->offset >= trace_data.size) {
            fail_case(harness, item->name, "trace is too small");
            goto done;
        }
        trace_data.data[item->offset] =
            (char)((unsigned char)trace_data.data[item->offset]
                   ^ item->xor_byte);
        changed.data = malloc(trace_data.size == 0 ? 1 : trace_data.size);
        if (changed.data == NULL) {
            fail_case(harness, item->name, "out of memory");
            goto done;
        }
        memcpy(changed.data, trace_data.data, trace_data.size);
        changed.size = trace_data.size;
    } else {
        changed.data = neg_replace_first(trace_data.data, trace_data.size,
                                         item->old_text, item->new_text,
                                         &changed.size);
        if (changed.data == NULL) {
            fail_case(harness, item->name, "step_count marker not found");
            goto done;
        }
    }
    if (neg_write_file_atomic(trace, changed.data, changed.size, error,
                              sizeof(error)) != 0
            || (item->update_manifest != 0
                && update_manifest_for(harness, root, "trace-PEP.json",
                                       changed.data, changed.size, error,
                                       sizeof(error)) != 0)) {
        fail_case(harness, item->name, error);
        goto done;
    }
    argv[0] = (char *)harness->tracecmp;
    argv[1] = trace;
    argv[2] = harness->valid_trace;
    argv[3] = NULL;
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
    printf("addnum-negative: %s: OK\n", item->name);
done:
    free(root);
    free(trace);
    free(manifest_source);
    free(trace_source);
    free(manifest_target);
    neg_buffer_free(&trace_data);
    neg_buffer_free(&changed);
    run_child_result_free(&result);
}

int main(int argc, char **argv)
{
    AddnumHarness harness;
    int arg;
    size_t i;

    memset(&harness, 0, sizeof(harness));
    harness.timeout_ms = 120000;
    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--ppcrun") == 0 && arg + 1 < argc) {
            harness.ppcrun = argv[++arg];
        } else if (strcmp(argv[arg], "--tracecmp") == 0 && arg + 1 < argc) {
            harness.tracecmp = argv[++arg];
        } else if (strcmp(argv[arg], "--reference") == 0 && arg + 1 < argc) {
            harness.reference = argv[++arg];
        } else if (strcmp(argv[arg], "--work") == 0 && arg + 1 < argc) {
            harness.work = argv[++arg];
        } else if (strcmp(argv[arg], "--timeout") == 0 && arg + 1 < argc) {
            harness.timeout_ms = atoi(argv[++arg]) * 1000;
            if (harness.timeout_ms <= 0) {
                fprintf(stderr, "addnum_negative: bad --timeout\n");
                return 2;
            }
        } else {
            fprintf(stderr,
                    "usage: %s --ppcrun RUN --tracecmp CMP --reference DIR "
                    "--work DIR [--timeout SECONDS]\n", argv[0]);
            return 2;
        }
    }
    if (harness.ppcrun == NULL || harness.tracecmp == NULL
            || harness.reference == NULL || harness.work == NULL) {
        fprintf(stderr, "addnum_negative: missing required argument\n");
        return 2;
    }
    {
        char error[512];
        if (neg_remove_tree(harness.work, error, sizeof(error)) != 0
                || neg_mkdir_p(harness.work, error, sizeof(error)) != 0) {
            fprintf(stderr, "addnum_negative: %s\n", error);
            return 1;
        }
    }
    harness.valid_trace = neg_join(harness.work, "valid-PEP.json");
    if (harness.valid_trace == NULL) {
        fprintf(stderr, "addnum_negative: out of memory\n");
        return 1;
    }
    harness.ok = 1;
    for (i = 0; i < sizeof(fixture_cases) / sizeof(fixture_cases[0]); i++) {
        run_fixture_case(&harness, &fixture_cases[i]);
    }
    for (i = 0; i < sizeof(compare_cases) / sizeof(compare_cases[0]); i++) {
        run_compare_case(&harness, &compare_cases[i]);
    }
    printf("addnum-negative: %s\n", harness.ok ? "PASS" : "FAIL");
    free(harness.valid_trace);
    return harness.ok ? 0 : 1;
}
