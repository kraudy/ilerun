/* Frozen stub / recording-call golden runner (task 105).
 *
 * Replaces c/tests/stub_cases.py and c/tests/recording_call_cases.py.  The
 * goldens under tests/golden/stub/ freeze every case input, the Python-
 * derived canonical state text, the twelve canonical trace checks with the
 * Python-derived calls_added arrays, and the four C-only rejection-policy
 * cases.  The runner verifies both golden streams against MANIFEST, runs the
 * whole selected suite in this process (one gzip child through
 * tests/run_child.c, never one child per case) and compares the complete
 * state text byte for byte.
 *
 * Case classes are a descriptor table; selections (all/state/trace/cleanup/
 * reject) are a descriptor table too.  Diagnostics are bounded: the first
 * differing line or byte is printed, never a whole state dump.
 *
 * Test/support code only.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ppc_json.h"
#include "ppc_sha256.h"
#include "run_child.h"
#include "stub_case.h"

#define MANIFEST_LIMIT (1u << 20)
#define COMPRESSED_LIMIT (16u << 20)
#define TRACE_LIMIT (4u << 20)
#define DIAG_LIMIT 200
#define MAX_REPORTED 8

typedef struct {
    const char *golden;
    const char *work;
    const char *suite;
    const char *select;
} Options;

typedef struct {
    unsigned long python_count;
    unsigned long c_only_count;
    unsigned long trace_count;
    unsigned long total_count;
    char trace_commit[65];
    char trace_sha[65];
    bool have_state_source;
    bool have_trace_source;
    bool have_trace_check;
} SuiteCounts;

typedef struct {
    char name[64];
    char sha[65];
    unsigned long size;
    char raw_sha[65];
    unsigned long raw_size;
    unsigned long cases;
} FileInfo;

typedef struct {
    const Json *doc;
    const Json *input;
    const char *class_name;
    const char *name;
} Row;

typedef struct {
    size_t state;
    size_t trace;
    size_t reject;
    size_t cleanup;
    size_t conversion;
    size_t dsply;
    size_t recording_call;
    size_t recording_scv;
} Counts;

typedef int (*ClassRun)(const Options *options, const Row *row, size_t index,
                        Counts *counts, char *error, size_t error_size);
typedef bool (*SelectMatch)(const char *class_name, const char *name);

typedef struct {
    const char *name;
    ClassRun run;
} ClassDesc;

typedef struct {
    const char *name;
    SelectMatch match;
} SelectDesc;

typedef struct {
    const char *name;
    const char *label;
    const char *file;
} SuiteDesc;

static const SuiteDesc suite_descs[] = {
    {"stub", "stub-diff", "stub.jsonl.gz"},
    {"recording", "recording-call-diff", "recording.jsonl.gz"},
};

static bool select_all(const char *class_name, const char *name)
{
    (void)class_name;
    (void)name;
    return true;
}

static bool select_state(const char *class_name, const char *name)
{
    (void)name;
    return strcmp(class_name, "stub-state") == 0
           || strcmp(class_name, "recording-state") == 0;
}

static bool select_trace(const char *class_name, const char *name)
{
    (void)name;
    return strcmp(class_name, "stub-trace") == 0;
}

static bool select_cleanup(const char *class_name, const char *name)
{
    return strcmp(class_name, "stub-state") == 0
           && strncmp(name, "asan-dsply", 10) == 0;
}

static bool select_reject(const char *class_name, const char *name)
{
    (void)name;
    return strcmp(class_name, "recording-reject") == 0;
}

static const SelectDesc select_descs[] = {
    {"all", select_all},
    {"state", select_state},
    {"trace", select_trace},
    {"cleanup", select_cleanup},
    {"reject", select_reject},
};

static int usage(const char *program)
{
    fprintf(stderr,
            "usage: %s --golden DIR --work DIR [--suite stub|recording|all]"
            " [--select all|state|trace|cleanup|reject]\n", program);
    return 2;
}

static int read_file(const char *path, size_t limit, char **out, size_t *size,
                     char *error, size_t error_size)
{
    FILE *file;
    long length;
    char *data;

    *out = NULL;
    *size = 0;
    file = fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_size, "cannot open %s: %s", path,
                 strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0
            || (length = ftell(file)) < 0
            || (size_t)length > limit
            || fseek(file, 0, SEEK_SET) != 0) {
        snprintf(error, error_size, "cannot size %s (limit %zu)", path,
                 limit);
        fclose(file);
        return -1;
    }
    data = malloc((size_t)length + 1);
    if (data == NULL) {
        snprintf(error, error_size, "out of memory reading %s", path);
        fclose(file);
        return -1;
    }
    if ((size_t)length != 0
            && fread(data, 1, (size_t)length, file) != (size_t)length) {
        snprintf(error, error_size, "cannot read %s", path);
        free(data);
        fclose(file);
        return -1;
    }
    fclose(file);
    data[length] = '\0';
    *out = data;
    *size = (size_t)length;
    return 0;
}

static int mkdir_p(const char *path, char *error, size_t error_size)
{
    char buffer[PATH_MAX];
    size_t i;
    size_t length = strlen(path);

    if (length == 0 || length >= sizeof(buffer)) {
        snprintf(error, error_size, "bad directory %s", path);
        return -1;
    }
    memcpy(buffer, path, length + 1);
    for (i = 1; i < length; i++) {
        if (buffer[i] != '/') {
            continue;
        }
        buffer[i] = '\0';
        if (mkdir(buffer, 0777) != 0 && errno != EEXIST) {
            snprintf(error, error_size, "cannot create %.200s: %.200s",
                     buffer, strerror(errno));
            buffer[i] = '/';
            return -1;
        }
        buffer[i] = '/';
    }
    if (mkdir(buffer, 0777) != 0 && errno != EEXIST) {
        snprintf(error, error_size, "cannot create %.200s: %.200s",
                 buffer, strerror(errno));
        return -1;
    }
    return 0;
}

static bool sanitizer_text(const char *text)
{
    static const char *const markers[] = {
        "LeakSanitizer", "AddressSanitizer", "UndefinedBehaviorSanitizer",
        "runtime error:",
    };
    size_t i;
    if (text == NULL) {
        return false;
    }
    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (strstr(text, markers[i]) != NULL) {
            return true;
        }
    }
    return false;
}

static bool is_hex_string(const char *text, size_t length)
{
    size_t i;

    if (text == NULL || strlen(text) != length) {
        return false;
    }
    for (i = 0; i < length; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

static void digest_hex(const uint8_t digest[32], char hex[65])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < 32; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 0x0f];
    }
    hex[64] = '\0';
}

/* One gzip child per suite through the accepted bounded runner. */
static int decompress_gzip(const char *path, char **out, size_t *size,
                           char *error, size_t error_size)
{
    const char *argv[4];
    RunChildOptions options;
    RunChildResult result;
    char detail[512];

    argv[0] = "gzip";
    argv[1] = "-dc";
    argv[2] = path;
    argv[3] = NULL;
    memset(&options, 0, sizeof(options));
    memset(&result, 0, sizeof(result));
    options.argv = argv;
    options.timeout_ms = 120000;
    options.output_cap = RUN_CHILD_MAX_CAP;
    if (run_child(&options, &result, error, error_size) != 0) {
        return -1;
    }
    if (result.launch_stage != RUN_CHILD_LAUNCH_NONE
            || result.output_overflow || result.read_error
            || result.signaled || result.timed_out || !result.exited
            || result.exit_code != 0) {
        run_child_describe(&result, detail, sizeof(detail));
        snprintf(error, error_size, "gzip %.200s failed: %.200s", path,
                 detail);
        run_child_result_free(&result);
        return -1;
    }
    if (result.err_size != 0 || sanitizer_text(result.err)) {
        snprintf(error, error_size, "gzip %.200s wrote stderr: %.200s",
                 path, result.err);
        run_child_result_free(&result);
        return -1;
    }
    *out = result.out;
    *size = result.out_size;
    result.out = NULL;
    run_child_result_free(&result);
    return 0;
}

static const SuiteDesc *find_suite(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(suite_descs) / sizeof(suite_descs[0]); i++) {
        if (strcmp(suite_descs[i].name, name) == 0) {
            return &suite_descs[i];
        }
    }
    return NULL;
}

static const SelectDesc *find_select(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(select_descs) / sizeof(select_descs[0]); i++) {
        if (strcmp(select_descs[i].name, name) == 0) {
            return &select_descs[i];
        }
    }
    return NULL;
}

static int parse_manifest(const char *golden, const SuiteDesc *suite,
                          SuiteCounts *counts, FileInfo *file, char *error,
                          size_t error_size)
{
    char path[PATH_MAX];
    char *text = NULL;
    size_t size = 0;
    char *line;
    char *save = NULL;
    bool have_schema = false;
    bool have_suite = false;
    bool have_file = false;

    memset(counts, 0, sizeof(*counts));
    memset(file, 0, sizeof(*file));
    snprintf(path, sizeof(path), "%s/MANIFEST", golden);
    if (read_file(path, MANIFEST_LIMIT, &text, &size, error, error_size) != 0) {
        return -1;
    }
    (void)size;
    line = strtok_r(text, "\n", &save);
    while (line != NULL) {
        char keyword[16];
        if (sscanf(line, "%15s", keyword) != 1) {
            snprintf(error, error_size, "malformed MANIFEST line: %.80s",
                     line);
            free(text);
            return -1;
        }
        if (strcmp(keyword, "schema") == 0) {
            if (strcmp(line, "schema stub-goldens-v1") != 0) {
                snprintf(error, error_size, "unsupported golden schema");
                free(text);
                return -1;
            }
            have_schema = true;
        } else if (strcmp(keyword, "suite") == 0) {
            char name[64];
            unsigned long python_count;
            unsigned long c_only_count;
            unsigned long trace_count;
            unsigned long total_count;
            if (sscanf(line, "suite %63s python %lu c-only %lu trace %lu "
                       "total %lu", name, &python_count, &c_only_count,
                       &trace_count, &total_count) == 5
                    && strcmp(name, suite->name) == 0) {
                counts->python_count = python_count;
                counts->c_only_count = c_only_count;
                counts->trace_count = trace_count;
                counts->total_count = total_count;
                have_suite = true;
            }
        } else if (strcmp(keyword, "state-source") == 0) {
            char source[16];
            char commit[65];
            if (sscanf(line, "state-source %15s %64s", source, commit) == 2
                    && strcmp(source, "python") == 0
                    && is_hex_string(commit, 40)) {
                counts->have_state_source = true;
            }
        } else if (strcmp(keyword, "trace-source") == 0) {
            char source[16];
            char commit[65];
            char sha[65];
            if (sscanf(line, "trace-source %15s %64s %64s", source, commit,
                       sha) == 3
                    && strcmp(source, "c") == 0
                    && is_hex_string(commit, 40)
                    && is_hex_string(sha, 64)) {
                snprintf(counts->trace_commit, sizeof(counts->trace_commit),
                         "%s", commit);
                snprintf(counts->trace_sha, sizeof(counts->trace_sha), "%s",
                         sha);
                counts->have_trace_source = true;
            }
        } else if (strcmp(keyword, "trace-check") == 0) {
            if (strcmp(line, "trace-check python-calls schema-invariants")
                    == 0) {
                counts->have_trace_check = true;
            }
        } else if (strcmp(keyword, "file") == 0) {
            char name[64];
            char sha[65];
            char raw_sha[65];
            unsigned long packed_size;
            unsigned long raw_size;
            unsigned long cases;
            if (sscanf(line, "file %63s %64s %lu raw %64s %lu "
                       "cases %lu", name, sha, &packed_size, raw_sha,
                       &raw_size, &cases) == 6
                    && strcmp(name, suite->file) == 0) {
                snprintf(file->name, sizeof(file->name), "%s", name);
                snprintf(file->sha, sizeof(file->sha), "%s", sha);
                snprintf(file->raw_sha, sizeof(file->raw_sha), "%s",
                         raw_sha);
                file->size = packed_size;
                file->raw_size = raw_size;
                file->cases = cases;
                have_file = true;
            }
        }
        line = strtok_r(NULL, "\n", &save);
    }
    free(text);
    if (!have_schema) {
        snprintf(error, error_size, "MANIFEST has no schema line");
        return -1;
    }
    if (!have_suite) {
        snprintf(error, error_size, "MANIFEST has no suite %s line",
                 suite->name);
        return -1;
    }
    if (!have_file) {
        snprintf(error, error_size, "MANIFEST has no file %s", suite->file);
        return -1;
    }
    if (!counts->have_state_source || !counts->have_trace_source
            || !counts->have_trace_check) {
        snprintf(error, error_size,
                 "MANIFEST lacks the state/trace provenance lines");
        return -1;
    }
    return 0;
}

static bool json_equal(const Json *left, const Json *right)
{
    JsonType type;
    size_t i;

    if (left == NULL || right == NULL) {
        return left == right;
    }
    type = json_type(left);
    if (type != json_type(right)) {
        return false;
    }
    switch (type) {
    case JSON_NULL:
        return true;
    case JSON_BOOL:
        return json_bool(left) == json_bool(right);
    case JSON_NUMBER:
        return json_number(left) == json_number(right);
    case JSON_STRING:
        return strcmp(json_string(left), json_string(right)) == 0;
    case JSON_ARRAY:
        if (json_array_size(left) != json_array_size(right)) {
            return false;
        }
        for (i = 0; i < json_array_size(left); i++) {
            if (!json_equal(json_array_get(left, i),
                            json_array_get(right, i))) {
                return false;
            }
        }
        return true;
    case JSON_OBJECT:
        if (json_object_size(left) != json_object_size(right)) {
            return false;
        }
        for (i = 0; i < json_object_size(left); i++) {
            const char *key = json_object_key(left, i);
            if (!json_equal(json_object_value(left, i),
                            json_object_get(right, key))) {
                return false;
            }
        }
        return true;
    }
    return false;
}

static const char *address_value(const Json *object)
{
    Json *value;
    if (object == NULL || json_type(object) != JSON_OBJECT) {
        return NULL;
    }
    value = json_object_get(object, "value");
    return value != NULL && json_type(value) == JSON_STRING
               ? json_string(value) : NULL;
}

/* The trace checks the Python driver made, now enforced on the frozen
 * canonical trace: schema, one step, phase structure and stop placement. */
static int check_trace_shape(const Json *trace, int minor, char *error,
                             size_t error_size)
{
    char want[8];
    Json *steps;
    Json *transitions;
    Json *phases;
    Json *stop;

    snprintf(want, sizeof(want), "1.%d", minor);
    if (strcmp(json_object_string(trace, "schema_version", ""), want) != 0) {
        snprintf(error, error_size, "trace schema is not %s", want);
        return -1;
    }
    if (json_object_number(trace, "step_count", -1) != 1) {
        snprintf(error, error_size, "trace step_count is not 1");
        return -1;
    }
    steps = json_object_get(trace, "steps");
    if (steps == NULL || json_array_size(steps) != 1) {
        snprintf(error, error_size, "trace does not have one step");
        return -1;
    }
    transitions = json_object_get(trace, "phase_transitions");
    phases = json_object_get(trace, "phases");
    stop = json_object_get(trace, "stop");
    if (stop == NULL) {
        snprintf(error, error_size, "trace has no stop");
        return -1;
    }
    if (minor == 1) {
        Json *phase;
        if (transitions == NULL || json_array_size(transitions) != 0) {
            snprintf(error, error_size, "1.1 trace has phase transitions");
            return -1;
        }
        if (phases == NULL || json_array_size(phases) != 1) {
            snprintf(error, error_size, "1.1 trace phase count is not 1");
            return -1;
        }
        phase = json_array_get(phases, 0);
        if (strcmp(json_object_string(phase, "name", ""), "main") != 0
                || json_object_number(phase, "first_step", -1) != 0) {
            snprintf(error, error_size, "1.1 trace phase identity");
            return -1;
        }
        if (address_value(json_object_get(phase, "pc")) == NULL
                || address_value(json_object_get(trace, "pc")) == NULL
                || strcmp(address_value(json_object_get(phase, "pc")),
                          address_value(json_object_get(trace, "pc"))) != 0) {
            snprintf(error, error_size, "1.1 trace phase pc differs");
            return -1;
        }
        if (!json_equal(json_object_get(phase, "stop"), stop)
                || strcmp(json_object_string(stop, "phase", ""), "main")
                       != 0) {
            snprintf(error, error_size, "1.1 trace stop phase differs");
            return -1;
        }
    } else {
        if (phases != NULL || transitions != NULL) {
            snprintf(error, error_size, "1.0 trace has phase fields");
            return -1;
        }
        if (json_object_get(stop, "phase") != NULL) {
            snprintf(error, error_size, "1.0 trace stop has a phase");
            return -1;
        }
    }
    return 0;
}

static void print_snippet(const char *label, const char *text, size_t length,
                          size_t offset)
{
    size_t start = offset;
    size_t end = offset;
    size_t i;
    size_t printed = 0;

    if (length == 0) {
        printf("  %s: <empty>\n", label);
        return;
    }
    if (offset >= length) {
        offset = length - 1;
        start = end = offset;
    }
    while (start > 0 && text[start - 1] != '\n') {
        start--;
    }
    while (end < length && text[end] != '\n') {
        end++;
    }
    printf("  %s: ", label);
    for (i = start; i < end && printed < DIAG_LIMIT; i++, printed++) {
        unsigned char c = (unsigned char)text[i];
        putchar(c >= 32 && c < 127 ? (int)c : '.');
    }
    if (end - start > (size_t)printed) {
        printf("...");
    }
    printf("\n");
}

static size_t line_number(const char *text, size_t offset)
{
    size_t line = 1;
    size_t i;
    for (i = 0; i < offset; i++) {
        if (text[i] == '\n') {
            line++;
        }
    }
    return line;
}

static void report_text_mismatch(const char *name, const char *expected,
                                 size_t expected_size, const char *actual,
                                 size_t actual_size)
{
    size_t limit = expected_size < actual_size ? expected_size : actual_size;
    size_t offset = 0;
    while (offset < limit && expected[offset] == actual[offset]) {
        offset++;
    }
    printf("golden %s: FAIL: state differs at byte %zu "
           "(expected %zu, actual %zu)\n", name, offset, expected_size,
           actual_size);
    printf("  expected line %zu / actual line %zu\n",
           line_number(expected, offset), line_number(actual, offset));
    print_snippet("expected", expected, expected_size, offset);
    print_snippet("actual  ", actual, actual_size, offset);
}

static void note_kind(const Row *row, Counts *counts)
{
    Json *stub = json_object_get(row->input, "stub");
    Json *plan = json_object_get(row->input, "plan");
    Json *stubs;
    size_t i;

    if (stub != NULL) {
        const char *kind = json_object_string(stub, "kind", "");
        if (strcmp(kind, "conversion-helper") == 0) {
            counts->conversion++;
        } else if (strcmp(kind, "dsply") == 0) {
            counts->dsply++;
        }
        return;
    }
    stubs = plan == NULL ? NULL : json_object_get(plan, "stubs");
    {
        int saw_call = 0;
        int saw_scv = 0;
        for (i = 0; i < json_array_size(stubs); i++) {
            const char *kind = json_object_string(json_array_get(stubs, i),
                                                  "kind", "");
            if (strcmp(kind, "recording-call") == 0) {
                saw_call = 1;
            } else if (strcmp(kind, "recording-scv") == 0) {
                saw_scv = 1;
            }
        }
        if (saw_scv) {
            counts->recording_scv++;
        } else if (saw_call) {
            counts->recording_call++;
        }
    }
}

static int run_state(const Options *options, const Row *row, size_t index,
                     Counts *counts, char *error, size_t error_size)
{
    char *buffer = NULL;
    size_t size = 0;
    FILE *stream;
    char run_error[512] = "";
    const char *expected;
    int64_t repeats;
    int64_t repeat;
    int status = 0;

    (void)options;
    (void)index;
    (void)error;
    (void)error_size;
    repeats = json_object_number(row->input, "repeats", 1);
    if (repeats < 1 || repeats > 100) {
        printf("golden %s: FAIL: bad repeats %lld\n", row->name,
               (long long)repeats);
        return -1;
    }
    stream = open_memstream(&buffer, &size);
    if (stream == NULL) {
        printf("golden %s: FAIL: open_memstream failed\n", row->name);
        return -1;
    }
    for (repeat = 0; repeat < repeats; repeat++) {
        status = stub_case_execute(row->input, NULL, stream, run_error,
                                   sizeof(run_error));
        if (status != 0) {
            break;
        }
    }
    fclose(stream);
    if (status != 0) {
        printf("golden %s: FAIL: executor exit %d: %s\n", row->name, status,
               run_error);
        free(buffer);
        return -1;
    }
    expected = json_object_string(row->doc, "expected", NULL);
    if (expected == NULL) {
        printf("golden %s: FAIL: row has no expected state\n", row->name);
        free(buffer);
        return -1;
    }
    if (strlen(expected) != size || memcmp(expected, buffer, size) != 0) {
        report_text_mismatch(row->name, expected, strlen(expected), buffer,
                             size);
        free(buffer);
        return -1;
    }
    free(buffer);
    counts->state++;
    if (strncmp(row->name, "asan-dsply", 10) == 0) {
        counts->cleanup++;
    }
    note_kind(row, counts);
    return 0;
}

static int run_trace(const Options *options, const Row *row, size_t index,
                     Counts *counts, char *error, size_t error_size)
{
    char path[PATH_MAX];
    char *actual = NULL;
    size_t actual_size = 0;
    char *state = NULL;
    size_t state_size = 0;
    FILE *stream;
    char run_error[512] = "";
    const char *expected;
    const char *calls;
    const char *found;
    size_t offset;
    int minor;
    int status;
    int result = -1;

    (void)error;
    (void)error_size;
    snprintf(path, sizeof(path), "%s/trace-%zu.json", options->work, index);
    stream = open_memstream(&state, &state_size);
    if (stream == NULL) {
        printf("golden %s: FAIL: open_memstream failed\n", row->name);
        return -1;
    }
    minor = (int)json_object_number(row->input, "trace_schema", 0);
    status = stub_case_execute(row->input, path, stream, run_error,
                               sizeof(run_error));
    fclose(stream);
    free(state);
    if (status != 0) {
        printf("golden %s: FAIL: executor exit %d: %s\n", row->name, status,
               run_error);
        unlink(path);
        return -1;
    }
    if (read_file(path, TRACE_LIMIT, &actual, &actual_size, run_error,
                  sizeof(run_error)) != 0) {
        printf("golden %s: FAIL: %s\n", row->name, run_error);
        unlink(path);
        return -1;
    }
    expected = json_object_string(row->doc, "expected_trace", NULL);
    calls = json_object_string(row->doc, "expected_calls", NULL);
    if (expected == NULL || calls == NULL) {
        printf("golden %s: FAIL: row has no trace expectation\n", row->name);
        goto done;
    }
    if (strlen(expected) != actual_size
            || memcmp(expected, actual, actual_size) != 0) {
        size_t limit = strlen(expected) < actual_size
                           ? strlen(expected) : actual_size;
        offset = 0;
        while (offset < limit && expected[offset] == actual[offset]) {
            offset++;
        }
        printf("golden %s: FAIL: trace differs at byte %zu\n", row->name,
               offset);
        print_snippet("expected", expected, strlen(expected), offset);
        print_snippet("actual  ", actual, actual_size, offset);
        goto done;
    }
    {
        char json_error[256];
        Json *trace = json_parse(actual, actual_size, json_error,
                                 sizeof(json_error));
        if (trace == NULL) {
            printf("golden %s: FAIL: trace JSON: %s\n", row->name,
                   json_error);
            goto done;
        }
        if (check_trace_shape(trace, minor, json_error,
                              sizeof(json_error)) != 0) {
            printf("golden %s: FAIL: %s\n", row->name, json_error);
            json_free(trace);
            goto done;
        }
        json_free(trace);
    }
    found = strstr(actual, "\"calls_added\":");
    if (found == NULL) {
        printf("golden %s: FAIL: trace has no calls_added\n", row->name);
        goto done;
    }
    found += strlen("\"calls_added\":");
    if (strncmp(found, calls, strlen(calls)) != 0
            || (found[strlen(calls)] != ',' && found[strlen(calls)] != '}')) {
        printf("golden %s: FAIL: calls_added differs from the Python "
               "oracle\n", row->name);
        goto done;
    }
    counts->trace++;
    result = 0;
done:
    free(actual);
    unlink(path);
    return result;
}

static int run_reject(const Options *options, const Row *row, size_t index,
                      Counts *counts, char *error, size_t error_size)
{
    char *state = NULL;
    size_t state_size = 0;
    FILE *stream;
    char run_error[512] = "";
    const char *needle = json_object_string(row->doc, "needle", NULL);
    int expected = (int)json_object_number(row->doc, "expect_status", -1);
    int status;

    (void)options;
    (void)index;
    (void)error;
    (void)error_size;
    stream = open_memstream(&state, &state_size);
    if (stream == NULL) {
        printf("golden %s: FAIL: open_memstream failed\n", row->name);
        return -1;
    }
    status = stub_case_execute(row->input, NULL, stream, run_error,
                               sizeof(run_error));
    fclose(stream);
    if (status != expected) {
        printf("golden %s: FAIL: exit %d, expected %d%s%s\n", row->name,
               status, expected, run_error[0] ? ": " : "", run_error);
        free(state);
        return -1;
    }
    if (needle == NULL || strstr(run_error, needle) == NULL) {
        printf("golden %s: FAIL: missing diagnostic %s (got %s)\n",
               row->name, needle == NULL ? "<none>" : needle, run_error);
        free(state);
        return -1;
    }
    if (state_size != 0) {
        printf("golden %s: FAIL: rejected case wrote %zu state bytes\n",
               row->name, state_size);
        free(state);
        return -1;
    }
    free(state);
    counts->reject++;
    return 0;
}

static const ClassDesc class_descs[] = {
    {"stub-state", run_state},
    {"stub-trace", run_trace},
    {"recording-state", run_state},
    {"recording-reject", run_reject},
};

static const ClassDesc *find_class(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(class_descs) / sizeof(class_descs[0]); i++) {
        if (strcmp(class_descs[i].name, name) == 0) {
            return &class_descs[i];
        }
    }
    return NULL;
}

static void print_counts(const SuiteDesc *suite, const Counts *counts,
                         int failed)
{
    printf("%s: %s (%zu cases", suite->label,
           failed ? "FAIL" : "PASS",
           counts->state + counts->trace + counts->reject);
    if (counts->state != 0) {
        printf("; %zu state", counts->state);
        if (counts->conversion != 0 || counts->dsply != 0) {
            printf(" [conversion-helper %zu, dsply %zu]", counts->conversion,
                   counts->dsply);
        }
        if (counts->recording_call != 0 || counts->recording_scv != 0) {
            printf(" [recording-call %zu, recording-scv %zu]",
                   counts->recording_call, counts->recording_scv);
        }
        if (counts->cleanup != 0) {
            printf(" [DSPLY cleanup %zu]", counts->cleanup);
        }
    }
    if (counts->trace != 0) {
        printf("; %zu trace checks", counts->trace);
    }
    if (counts->reject != 0) {
        printf("; %zu C-only rejects", counts->reject);
    }
    printf(")\n");
}

static int run_suite(const Options *options, const SuiteDesc *suite,
                     const SelectDesc *select)
{
    char path[PATH_MAX];
    char *packed = NULL;
    char *raw = NULL;
    size_t packed_size = 0;
    size_t raw_size = 0;
    SuiteCounts expected;
    FileInfo file;
    Counts counts;
    size_t offset = 0;
    size_t index = 0;
    size_t failures = 0;
    char error[512] = "";
    char hash[65];
    char trace_hex[65];
    uint8_t trace_digest[32];
    Sha256 trace_hash;
    Counts total;

    memset(&counts, 0, sizeof(counts));
    memset(&total, 0, sizeof(total));
    sha256_init(&trace_hash);
    if (parse_manifest(options->golden, suite, &expected, &file, error,
                       sizeof(error)) != 0) {
        printf("%s-diff: FAIL: %s\n", suite->name, error);
        return -1;
    }
    snprintf(path, sizeof(path), "%s/%s", options->golden, file.name);
    if (read_file(path, COMPRESSED_LIMIT, &packed, &packed_size, error,
                  sizeof(error)) != 0) {
        printf("%s-diff: FAIL: %s\n", suite->name, error);
        return -1;
    }
    if (packed_size != file.size) {
        printf("%s-diff: FAIL: %s is %zu bytes, MANIFEST says %lu; run "
               "tools/regen_stub_goldens.py\n", suite->name, file.name,
               packed_size, file.size);
        free(packed);
        return -1;
    }
    sha256_hex(packed, packed_size, hash);
    if (strcmp(hash, file.sha) != 0) {
        printf("%s-diff: FAIL: %s sha256 changed; run "
               "tools/regen_stub_goldens.py\n", suite->name, file.name);
        free(packed);
        return -1;
    }
    free(packed);
    if (decompress_gzip(path, &raw, &raw_size, error, sizeof(error)) != 0) {
        printf("%s-diff: FAIL: %s\n", suite->name, error);
        return -1;
    }
    if (raw_size != file.raw_size) {
        printf("%s-diff: FAIL: %s raw size %zu, MANIFEST says %lu\n",
               suite->name, file.name, raw_size, file.raw_size);
        free(raw);
        return -1;
    }
    sha256_hex(raw, raw_size, hash);
    if (strcmp(hash, file.raw_sha) != 0) {
        printf("%s-diff: FAIL: %s raw sha256 changed\n", suite->name,
               file.name);
        free(raw);
        return -1;
    }

    while (offset < raw_size) {
        const char *line = raw + offset;
        const char *newline = memchr(line, '\n', raw_size - offset);
        size_t length;
        char json_error[256];
        Json *doc;
        Row row;
        const ClassDesc *desc;

        if (newline == NULL) {
            printf("golden %s: FAIL: row %zu is not newline-terminated\n",
                   suite->name, index);
            failures++;
            break;
        }
        length = (size_t)(newline - line);
        offset += length + 1;
        if (length == 0) {
            printf("golden %s: FAIL: empty row %zu\n", suite->name, index);
            failures++;
            break;
        }
        doc = json_parse(line, length, json_error, sizeof(json_error));
        if (doc == NULL) {
            printf("golden %s: FAIL: row %zu JSON: %s\n", suite->name,
                   index, json_error);
            failures++;
            break;
        }
        memset(&row, 0, sizeof(row));
        row.doc = doc;
        row.input = json_object_get(doc, "input");
        row.class_name = json_object_string(doc, "class", "");
        row.name = json_object_string(doc, "name", "");
        if (json_object_number(doc, "index", -1) != (int64_t)index) {
            printf("golden %s: FAIL: row %zu has index %lld\n", suite->name,
                   index, (long long)json_object_number(doc, "index", -1));
            failures++;
            json_free(doc);
            break;
        }
        desc = find_class(row.class_name);
        if (desc == NULL) {
            printf("golden %s: FAIL: row %zu has unknown class %s\n",
                   suite->name, index, row.class_name);
            failures++;
            json_free(doc);
            break;
        }
        if (row.input == NULL || row.name == NULL || row.name[0] == '\0') {
            printf("golden %s: FAIL: row %zu lacks input/name\n",
                   suite->name, index);
            failures++;
            json_free(doc);
            break;
        }
        if (strcmp(row.class_name, "stub-state") == 0
                || strcmp(row.class_name, "recording-state") == 0) {
            total.state++;
        } else if (strcmp(row.class_name, "stub-trace") == 0) {
            const char *trace_text = json_object_string(doc, "expected_trace",
                                                        NULL);
            total.trace++;
            if (trace_text != NULL) {
                sha256_update(&trace_hash, trace_text, strlen(trace_text));
            }
        } else if (strcmp(row.class_name, "recording-reject") == 0) {
            total.reject++;
        }
        if (select->match(row.class_name, row.name)) {
            if (desc->run(options, &row, index, &counts, error,
                          sizeof(error)) != 0) {
                failures++;
                if (failures >= MAX_REPORTED) {
                    printf("golden %s: stopping after %zu failures\n",
                           suite->name, failures);
                    json_free(doc);
                    break;
                }
            }
        }
        json_free(doc);
        index++;
    }
    if (index != file.cases || index != expected.total_count) {
        printf("golden %s: FAIL: %zu rows, MANIFEST says %lu/%lu\n",
               suite->name, index, file.cases, expected.total_count);
        failures++;
    }
    if (total.state != expected.python_count
            || total.reject != expected.c_only_count
            || total.trace != expected.trace_count) {
        printf("golden %s: FAIL: class counts %zu/%zu/%zu, MANIFEST says "
               "%lu/%lu/%lu\n", suite->name, total.state, total.reject,
               total.trace, expected.python_count, expected.c_only_count,
               expected.trace_count);
        failures++;
    }
    if (expected.trace_count > 0) {
        sha256_final(&trace_hash, trace_digest);
        digest_hex(trace_digest, trace_hex);
        if (strcmp(trace_hex, expected.trace_sha) != 0) {
            printf("golden %s: FAIL: trace baseline sha256 %s, MANIFEST "
                   "says %s\n", suite->name, trace_hex, expected.trace_sha);
            failures++;
        }
    }
    if (strcmp(select->name, "cleanup") == 0 && counts.cleanup != 3) {
        printf("golden %s: FAIL: cleanup selection ran %zu cases, expected "
               "3\n", suite->name, counts.cleanup);
        failures++;
    }
    if (counts.state + counts.trace + counts.reject == 0) {
        printf("golden %s: FAIL: selection %s matched no cases\n",
               suite->name, select->name);
        failures++;
    }
    free(raw);
    print_counts(suite, &counts, failures != 0);
    return failures == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
    Options options;
    const SuiteDesc *suite;
    const SelectDesc *select;
    char error[512] = "";
    int arg;
    int failed = 0;
    bool ran = false;
    size_t i;

    memset(&options, 0, sizeof(options));
    options.golden = "tests/golden/stub";
    options.suite = "all";
    options.select = "all";
    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--golden") == 0 && arg + 1 < argc) {
            options.golden = argv[++arg];
        } else if (strcmp(argv[arg], "--work") == 0 && arg + 1 < argc) {
            options.work = argv[++arg];
        } else if (strcmp(argv[arg], "--suite") == 0 && arg + 1 < argc) {
            options.suite = argv[++arg];
        } else if (strcmp(argv[arg], "--select") == 0 && arg + 1 < argc) {
            options.select = argv[++arg];
        } else {
            return usage(argv[0]);
        }
    }
    if (options.work == NULL) {
        return usage(argv[0]);
    }
    select = find_select(options.select);
    if (select == NULL) {
        fprintf(stderr, "stub_golden: unknown selection %s\n",
                options.select);
        return 2;
    }
    if (strcmp(options.suite, "all") != 0 && find_suite(options.suite) == NULL) {
        fprintf(stderr, "stub_golden: unknown suite %s\n", options.suite);
        return 2;
    }
    if (mkdir_p(options.work, error, sizeof(error)) != 0) {
        fprintf(stderr, "stub_golden: %s\n", error);
        return 1;
    }
    for (i = 0; i < sizeof(suite_descs) / sizeof(suite_descs[0]); i++) {
        suite = &suite_descs[i];
        if (strcmp(options.suite, "all") != 0
                && strcmp(options.suite, suite->name) != 0) {
            continue;
        }
        ran = true;
        if (run_suite(&options, suite, select) != 0) {
            failed = 1;
        }
    }
    if (!ran) {
        return usage(argv[0]);
    }
    return failed ? 1 : 0;
}
