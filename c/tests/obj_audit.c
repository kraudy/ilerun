/* Object-mode external open audit (task 95).
 *
 * Replaces tests/audit_opens.py without Python.  Builds the LD_PRELOAD
 * logger from tests/openlog.c, runs ppcrun --obj under it, and proves the
 * exact five-input allow-list for both entries.  A fixture-mode control
 * run shows the same logger sees image/state opens, a 5000-byte fixture
 * path shows the logger does not truncate, and logger open/write failures
 * must surface as LOG_FAIL_STATUS.
 *
 * Every child is fork+exec'd in its own process group with a deadline; a
 * timeout kills the whole group with SIGKILL, so a descendant that keeps
 * stdout/stderr open cannot outlive the deadline.  Captured output is
 * capped at CAPTURE_LIMIT bytes per stream and a pipe-read error fails the
 * run.  Every observed status is exact: a timeout, a signal, a launch
 * error, an output overflow or a sanitizer diagnostic is a failure even on
 * paths that expect a nonzero exit.
 *
 * When the traced program links libasan, LD_PRELOAD puts the ASan runtime
 * first (the c-perf preload_value ordering), so ASan remains usable with
 * the logger shim and verify_asan_link_order stays at its default.
 *
 * `--self-test` plants the defects this driver must catch (forbidden
 * image-*, state-* and trace-* reads, an extra input, a missing input, a
 * silent logger on open and write failures, a hung child, a missing
 * executable, a chdir failure, a pipe-holding descendant and an output
 * flood) and requires each to be reported with its expected message.
 * Test/support code only.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "run_child.h"

/* Keep in sync with LOG_FAIL_STATUS in tests/openlog.c. */
#define LOG_FAIL_STATUS 86
#define DEFAULT_TIMEOUT_MS 120000
#define SELF_HANG_TIMEOUT_MS 300
#define MESSAGE_SIZE 4096
#define LONG_PATH_BYTES 5000
/* Fixed cap per captured stream; an audit run that exceeds it fails. */
#define CAPTURE_LIMIT RUN_CHILD_DEFAULT_CAP

#define LAUNCH_CHDIR RUN_CHILD_LAUNCH_CHDIR
#define LAUNCH_EXEC RUN_CHILD_LAUNCH_EXEC
#define LAUNCH_PGID RUN_CHILD_LAUNCH_PGID

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buffer;

typedef struct {
    char **items;
    size_t n;
    size_t cap;
} StringList;

typedef RunChildResult RunResult;

typedef struct {
    const char *const *argv;
    const char *cwd;
    const char *preload;
    const char *openlog;
    int timeout_ms;
} RunSpec;

typedef struct {
    char *program;
    char *obj;
    char *setup;
    char *recording;
    const char *cc;
    const char *openlog_source;
    char *work;
    char *shim;
    char *shim_preload;
    char *asan_runtime;
    int timeout_ms;
} Audit;

typedef struct {
    StringList reads;
    StringList errors;
} OpenLog;

static void out_of_memory(void)
{
    fprintf(stderr, "obj_audit: out of memory\n");
    exit(2);
}

static void *xmalloc(size_t size)
{
    void *pointer = malloc(size == 0 ? 1 : size);
    if (pointer == NULL) {
        out_of_memory();
    }
    return pointer;
}

static void *xrealloc(void *pointer, size_t size)
{
    void *grown = realloc(pointer, size == 0 ? 1 : size);
    if (grown == NULL) {
        out_of_memory();
    }
    return grown;
}

static char *xstrdup(const char *text)
{
    size_t length = strlen(text);
    char *copy = xmalloc(length + 1);
    memcpy(copy, text, length + 1);
    return copy;
}

static char *xstrndup(const char *text, size_t length)
{
    char *copy = xmalloc(length + 1);
    memcpy(copy, text, length);
    copy[length] = '\0';
    return copy;
}

static char *xasprintf(const char *format, ...)
{
    va_list args;
    int length;
    char *text;
    va_start(args, format);
    length = vsnprintf(NULL, 0, format, args);
    va_end(args);
    if (length < 0) {
        out_of_memory();
    }
    text = xmalloc((size_t)length + 1);
    va_start(args, format);
    (void)vsnprintf(text, (size_t)length + 1, format, args);
    va_end(args);
    return text;
}

static int buffer_append(Buffer *buffer, const char *data, size_t length)
{
    size_t needed;
    if (length > (size_t)-1 - buffer->len - 1) {
        return -1;
    }
    needed = buffer->len + length + 1;
    if (needed > buffer->cap) {
        size_t grown = buffer->cap == 0 ? 256 : buffer->cap;
        while (grown < needed) {
            if (grown > ((size_t)-1) / 2) {
                return -1;
            }
            grown *= 2;
        }
        buffer->data = xrealloc(buffer->data, grown);
        buffer->cap = grown;
    }
    memcpy(buffer->data + buffer->len, data, length);
    buffer->len += length;
    buffer->data[buffer->len] = '\0';
    return 0;
}

static void strlist_push(StringList *list, char *owned)
{
    if (list->n == list->cap) {
        size_t grown = list->cap == 0 ? 8 : list->cap * 2;
        list->items = xrealloc(list->items, grown * sizeof(list->items[0]));
        list->cap = grown;
    }
    list->items[list->n++] = owned;
}

static void strlist_free(StringList *list)
{
    size_t i;
    for (i = 0; i < list->n; i++) {
        free(list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->n = 0;
    list->cap = 0;
}

static int compare_strings(const void *left, const void *right)
{
    const char *const *a = left;
    const char *const *b = right;
    return strcmp(*a, *b);
}

static void strlist_sort_unique(StringList *list)
{
    size_t i;
    size_t write = 0;
    if (list->n == 0) {
        return;
    }
    qsort(list->items, list->n, sizeof(list->items[0]), compare_strings);
    for (i = 0; i < list->n; i++) {
        if (write > 0
                && strcmp(list->items[i], list->items[write - 1]) == 0) {
            free(list->items[i]);
            continue;
        }
        list->items[write++] = list->items[i];
    }
    list->n = write;
}

static int strlist_contains(const StringList *list, const char *text)
{
    size_t i;
    for (i = 0; i < list->n; i++) {
        if (strcmp(list->items[i], text) == 0) {
            return 1;
        }
    }
    return 0;
}

static char *format_joined(const StringList *list)
{
    Buffer buffer = {0};
    size_t i;
    for (i = 0; i < list->n; i++) {
        if (i > 0 && buffer_append(&buffer, ", ", 2) != 0) {
            out_of_memory();
        }
        if (buffer_append(&buffer, list->items[i],
                          strlen(list->items[i])) != 0) {
            out_of_memory();
        }
    }
    if (buffer.data == NULL) {
        return xstrdup("");
    }
    return buffer.data;
}

static char *format_list(const StringList *list)
{
    Buffer buffer = {0};
    size_t i;
    if (buffer_append(&buffer, "[", 1) != 0) {
        out_of_memory();
    }
    for (i = 0; i < list->n; i++) {
        if (i > 0 && buffer_append(&buffer, ", ", 2) != 0) {
            out_of_memory();
        }
        if (buffer_append(&buffer, list->items[i],
                          strlen(list->items[i])) != 0) {
            out_of_memory();
        }
    }
    if (buffer_append(&buffer, "]", 1) != 0) {
        out_of_memory();
    }
    return buffer.data;
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash == NULL ? path : slash + 1;
}

static int has_prefix(const char *text, const char *prefix)
{
    return strncmp(text, prefix, strlen(prefix)) == 0;
}

static char *path_join(const char *left, const char *right)
{
    size_t left_length = strlen(left);
    size_t right_length = strlen(right);
    int slash = left_length > 0 && left[left_length - 1] != '/';
    char *joined = xmalloc(left_length + (size_t)slash + right_length + 1);
    memcpy(joined, left, left_length);
    if (slash) {
        joined[left_length++] = '/';
    }
    memcpy(joined + left_length, right, right_length + 1);
    return joined;
}

static char *resolve_path(const char *path)
{
    return realpath(path, NULL);
}

static int make_directories(const char *path)
{
    char *copy = xstrdup(path);
    size_t length = strlen(copy);
    size_t i;
    int result = 0;
    if (length == 0) {
        free(copy);
        return -1;
    }
    for (i = 1; i < length; i++) {
        if (copy[i] != '/') {
            continue;
        }
        copy[i] = '\0';
        if (mkdir(copy, 0777) != 0 && errno != EEXIST) {
            result = -1;
            break;
        }
        copy[i] = '/';
    }
    if (result == 0 && mkdir(copy, 0777) != 0 && errno != EEXIST) {
        result = -1;
    }
    free(copy);
    return result;
}

static int copy_file(const char *source, const char *target)
{
    FILE *input = NULL;
    FILE *output = NULL;
    char chunk[65536];
    size_t got;
    int result = 0;
    input = fopen(source, "rb");
    if (input == NULL) {
        return -1;
    }
    output = fopen(target, "wb");
    if (output == NULL) {
        fclose(input);
        return -1;
    }
    while ((got = fread(chunk, 1, sizeof(chunk), input)) > 0) {
        if (fwrite(chunk, 1, got, output) != got) {
            result = -1;
            break;
        }
    }
    if (ferror(input)) {
        result = -1;
    }
    if (fclose(output) != 0) {
        result = -1;
    }
    if (fclose(input) != 0) {
        result = -1;
    }
    return result;
}

static void sleep_milliseconds(long milliseconds)
{
    struct timespec delay;
    delay.tv_sec = milliseconds / 1000;
    delay.tv_nsec = (milliseconds % 1000) * 1000000L;
    nanosleep(&delay, NULL);
}

/* Adapt this driver's RunSpec (preload/openlog paths) to the shared runner's
 * environment table, then run the child through tests/run_child.c. */
static int run_command(const RunSpec *spec, RunResult *result)
{
    RunChildOptions options;
    const char *env[3];
    char *preload = NULL;
    char *openlog = NULL;
    size_t count = 0;
    char error[256];
    int status;

    memset(&options, 0, sizeof(options));
    memset(env, 0, sizeof(env));
    options.argv = spec->argv;
    options.cwd = spec->cwd;
    options.timeout_ms = spec->timeout_ms;
    options.output_cap = CAPTURE_LIMIT;
    if (spec->preload != NULL) {
        preload = xasprintf("LD_PRELOAD=%s", spec->preload);
        env[count++] = preload;
    }
    if (spec->openlog != NULL) {
        openlog = xasprintf("PPC_OPENLOG=%s", spec->openlog);
        env[count++] = openlog;
    }
    env[count] = NULL;
    options.env = count == 0 ? NULL : env;
    status = run_child(&options, result, error, sizeof(error));
    if (status != 0) {
        fprintf(stderr, "obj_audit: %s\n", error);
    }
    free(preload);
    free(openlog);
    return status;
}

static void run_result_free(RunResult *result)
{
    run_child_result_free(result);
}

static void describe_status(const RunResult *result, char *text, size_t size)
{
    run_child_describe(result, text, size);
}

static char *trim_copy(const char *text);

/* Run a helper program and return its captured stdout, or NULL when it
 * cannot run cleanly.  Used only to resolve the ASan runtime, never for a
 * traced audit child. */
static char *capture_stdout(const Audit *audit, const char *const *argv)
{
    RunSpec spec;
    RunResult run;
    char *text;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        return NULL;
    }
    if (!run.exited || run.exit_code != 0 || run.timed_out || run.signaled
            || run.launch_stage != 0 || run.output_overflow
            || run.read_error) {
        run_result_free(&run);
        return NULL;
    }
    text = xstrdup(run.out);
    run_result_free(&run);
    return text;
}

/* Resolve the ASan runtime only when the traced program links libasan.
 * c-perf's preload_value does the same with ldd + cc -print-file-name;
 * keeping ASan first lets verify_asan_link_order stay at its default. */
static int configure_asan_preload(Audit *audit)
{
    const char *ldd_argv[] = {"ldd", audit->program, NULL};
    const char *cc_argv[3];
    char *linked;
    char *runtime;
    char *trimmed;

    linked = capture_stdout(audit, ldd_argv);
    if (linked == NULL || strstr(linked, "libasan") == NULL) {
        free(linked);
        return 0;
    }
    free(linked);
    cc_argv[0] = audit->cc;
    cc_argv[1] = "-print-file-name=libasan.so";
    cc_argv[2] = NULL;
    runtime = capture_stdout(audit, cc_argv);
    if (runtime == NULL) {
        fprintf(stderr, "obj_audit: %s links libasan but %s could not "
                "resolve it\n", audit->program, audit->cc);
        return -1;
    }
    trimmed = trim_copy(runtime);
    free(runtime);
    if (trimmed[0] == '\0' || access(trimmed, R_OK) != 0) {
        fprintf(stderr, "obj_audit: %s links libasan but libasan.so was not "
                "found\n", audit->program);
        free(trimmed);
        return -1;
    }
    audit->asan_runtime = trimmed;
    return 0;
}

static char *preload_for(const Audit *audit, const char *shim)
{
    if (audit->asan_runtime == NULL) {
        return xstrdup(shim);
    }
    return xasprintf("%s:%s", audit->asan_runtime, shim);
}

static void one_line(const char *text, char *output, size_t size)
{
    size_t index;
    if (size == 0) {
        return;
    }
    for (index = 0; text[index] != '\0' && index + 1 < size; index++) {
        char value = text[index];
        output[index] = value == '\n' || value == '\r' ? ' ' : value;
    }
    output[index] = '\0';
}

static const char *sanitizer_marker(const char *text)
{
    static const char *const markers[] = {
        "AddressSanitizer",
        "LeakSanitizer",
        "UndefinedBehaviorSanitizer",
        "runtime error:",
    };
    size_t i;
    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (strstr(text, markers[i]) != NULL) {
            return markers[i];
        }
    }
    return NULL;
}

static char *trim_copy(const char *text)
{
    const char *start = text;
    const char *end;
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    end = start + strlen(start);
    while (end > start
            && (end[-1] == ' ' || end[-1] == '\t'
                || end[-1] == '\r' || end[-1] == '\n')) {
        end--;
    }
    return xstrndup(start, (size_t)(end - start));
}

static int collect_log(const char *path, OpenLog *log)
{
    FILE *file;
    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    memset(log, 0, sizeof(*log));
    file = fopen(path, "r");
    if (file == NULL) {
        if (errno == ENOENT) {
            return 0;
        }
        {
            char message[512];
            snprintf(message, sizeof(message), "cannot read log %s: %s",
                     path, strerror(errno));
            strlist_push(&log->errors, xstrdup(message));
        }
        return 0;
    }
    while ((length = getline(&line, &capacity, file)) >= 0) {
        if (length > 0 && line[length - 1] == '\n') {
            line[--length] = '\0';
        }
        if (length > 0 && line[length - 1] == '\r') {
            line[--length] = '\0';
        }
        if (length == 0) {
            continue;
        }
        if (line[0] == 'R' && line[1] == ' ') {
            strlist_push(&log->reads, trim_copy(line + 2));
        } else if (line[0] == 'E' && line[1] == ' ') {
            strlist_push(&log->errors, trim_copy(line + 2));
        } else {
            char message[160];
            snprintf(message, sizeof(message), "malformed log line: %.80s",
                     line);
            strlist_push(&log->errors, xstrdup(message));
        }
    }
    free(line);
    if (ferror(file)) {
        char message[512];
        snprintf(message, sizeof(message), "cannot read log %s: %s",
                 path, strerror(errno));
        strlist_push(&log->errors, xstrdup(message));
    }
    (void)fclose(file);
    return 0;
}

static void open_log_free(OpenLog *log)
{
    strlist_free(&log->reads);
    strlist_free(&log->errors);
}

static int path_is_forbidden(const char *path)
{
    static const char *const prefixes[] = {"image-", "state-", "trace-"};
    const char *name = base_name(path);
    size_t i;
    for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (has_prefix(name, prefixes[i])) {
            return 1;
        }
    }
    return 0;
}

static char *entry_file_name(const char *entry)
{
    size_t length = strlen(entry) + strlen("entry-.json") + 1;
    char *name = xmalloc(length);
    snprintf(name, length, "entry-%s.json", entry);
    return name;
}

/* Check one object-mode run against the exact allow-list.  Returns 0 when
 * the run passed and -1 with a diagnostic in `message` otherwise. */
static int check_obj_result(const Audit *audit, const char *entry,
                            const RunResult *run, const OpenLog *log,
                            char *message, size_t message_size)
{
    StringList names = {0};
    StringList expected = {0};
    StringList forbidden = {0};
    char *entry_name = entry_file_name(entry);
    const char *expected_raw[] = {
        entry_name, "ADDART.obj", "manifest.json", "recording.json",
        "setup.json",
    };
    char status[160];
    char detail[400];
    const char *sanitizer;
    size_t i;
    int missing = 0;
    int extra = 0;
    int result = 0;

    describe_status(run, status, sizeof(status));
    sanitizer = sanitizer_marker(run->err);
    if (run->timed_out) {
        snprintf(message, message_size,
                 "run timed out after %d ms (child killed with SIGKILL)",
                 audit->timeout_ms);
        free(entry_name);
        return -1;
    }
    if (run->launch_stage != 0) {
        snprintf(message, message_size, "%s", status);
        free(entry_name);
        return -1;
    }
    if (run->output_overflow) {
        snprintf(message, message_size, "captured output exceeded %u bytes",
                 CAPTURE_LIMIT);
        free(entry_name);
        return -1;
    }
    if (run->read_error) {
        snprintf(message, message_size, "cannot read captured output: %s",
                 strerror(run->read_errno));
        free(entry_name);
        return -1;
    }
    if (run->signaled) {
        snprintf(message, message_size, "terminated by signal %d",
                 run->term_signal);
        free(entry_name);
        return -1;
    }
    if (!run->exited || run->exit_code != 0) {
        one_line(run->err, detail, sizeof(detail));
        snprintf(message, message_size, "run failed: %s: %s", status,
                 detail);
        free(entry_name);
        return -1;
    }
    if (sanitizer != NULL) {
        snprintf(message, message_size, "sanitizer diagnostic (%s)",
                 sanitizer);
        free(entry_name);
        return -1;
    }
    if (log->errors.n > 0) {
        char *errors = format_list(&log->errors);
        snprintf(message, message_size, "logging errors: %s", errors);
        free(errors);
        free(entry_name);
        return -1;
    }
    for (i = 0; i < log->reads.n; i++) {
        if (path_is_forbidden(log->reads.items[i])) {
            strlist_push(&forbidden, xstrdup(log->reads.items[i]));
        }
        strlist_push(&names, xstrdup(base_name(log->reads.items[i])));
    }
    strlist_sort_unique(&names);
    if (forbidden.n > 0) {
        char *paths = format_list(&forbidden);
        snprintf(message, message_size, "forbidden read(s): %s", paths);
        free(paths);
        result = -1;
        goto done;
    }
    for (i = 0; i < sizeof(expected_raw) / sizeof(expected_raw[0]); i++) {
        strlist_push(&expected, xstrdup(expected_raw[i]));
    }
    for (i = 0; i < expected.n; i++) {
        if (!strlist_contains(&names, expected.items[i])) {
            missing = 1;
        }
    }
    for (i = 0; i < names.n; i++) {
        if (!strlist_contains(&expected, names.items[i])) {
            extra = 1;
        }
    }
    if (names.n != expected.n || missing || extra) {
        char *actual = format_list(&names);
        char *wanted = format_list(&expected);
        snprintf(message, message_size,
                 "unexpected reads: got %s, expected %s", actual, wanted);
        free(actual);
        free(wanted);
        result = -1;
    }
done:
    strlist_free(&forbidden);
    strlist_free(&expected);
    strlist_free(&names);
    free(entry_name);
    return result;
}

static int check_log_failure(const RunResult *run, char *message,
                             size_t message_size)
{
    char status[160];
    const char *sanitizer = sanitizer_marker(run->err);
    describe_status(run, status, sizeof(status));
    if (run->timed_out) {
        snprintf(message, message_size,
                 "run timed out instead of reporting the logging failure");
        return -1;
    }
    if (run->launch_stage != 0) {
        snprintf(message, message_size, "%s", status);
        return -1;
    }
    if (run->output_overflow) {
        snprintf(message, message_size, "captured output exceeded %u bytes",
                 CAPTURE_LIMIT);
        return -1;
    }
    if (run->read_error) {
        snprintf(message, message_size, "cannot read captured output: %s",
                 strerror(run->read_errno));
        return -1;
    }
    if (run->signaled) {
        snprintf(message, message_size, "terminated by signal %d",
                 run->term_signal);
        return -1;
    }
    if (sanitizer != NULL) {
        snprintf(message, message_size, "sanitizer diagnostic (%s)",
                 sanitizer);
        return -1;
    }
    if (!run->exited || run->exit_code != LOG_FAIL_STATUS) {
        snprintf(message, message_size,
                 "logging failure not reported: %s, expected %d", status,
                 LOG_FAIL_STATUS);
        return -1;
    }
    return 0;
}

static int build_shim(const Audit *audit, const char *output,
                      const char *extra_flag)
{
    const char *argv[10];
    int count = 0;
    RunSpec spec;
    RunResult run;
    char status[160];
    int result = 0;

    argv[count++] = audit->cc;
    argv[count++] = "-shared";
    argv[count++] = "-fPIC";
    argv[count++] = "-O2";
    if (extra_flag != NULL) {
        argv[count++] = extra_flag;
    }
    argv[count++] = "-o";
    argv[count++] = output;
    argv[count++] = audit->openlog_source;
    argv[count++] = "-ldl";
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        fprintf(stdout, "obj-audit: FAIL: cannot run the logger compiler\n");
        return -1;
    }
    describe_status(&run, status, sizeof(status));
    if (!run.exited || run.exit_code != 0 || run.timed_out
            || run.signaled || run.launch_stage != 0
            || run.output_overflow || run.read_error) {
        char detail[400];
        one_line(run.err, detail, sizeof(detail));
        fprintf(stdout, "obj-audit: FAIL: cannot build the logger: %s: %s\n",
                status, detail);
        result = -1;
    }
    run_result_free(&run);
    return result;
}

static int audit_obj_entry(const Audit *audit, const char *entry)
{
    char *log_name = xmalloc(strlen(entry) + 32);
    char *log_path;
    const char *argv[12];
    RunSpec spec;
    RunResult run;
    OpenLog log;
    char message[MESSAGE_SIZE];
    int count = 0;
    int result = -1;

    snprintf(log_name, strlen(entry) + 32, "opens-obj-%s.txt", entry);
    log_path = path_join(audit->work, log_name);
    free(log_name);
    (void)unlink(log_path);
    argv[count++] = audit->program;
    argv[count++] = "--obj";
    argv[count++] = audit->obj;
    argv[count++] = "--setup";
    argv[count++] = audit->setup;
    argv[count++] = "--recording";
    argv[count++] = audit->recording;
    argv[count++] = "--entry";
    argv[count++] = entry;
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.preload = audit->shim_preload;
    spec.openlog = log_path;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        printf("audit-opens %s: FAIL: cannot run the child\n", entry);
        goto done;
    }
    memset(&log, 0, sizeof(log));
    (void)collect_log(log_path, &log);
    if (check_obj_result(audit, entry, &run, &log, message,
                         sizeof(message)) == 0) {
        printf("audit-opens %s: PASS: 5 distinct reads, only the .obj, "
               "setup, plan and manifest\n", entry);
        result = 0;
    } else {
        printf("audit-opens %s: FAIL: %s\n", entry, message);
    }
    open_log_free(&log);
    run_result_free(&run);
done:
    free(log_path);
    return result;
}

static int audit_control(const Audit *audit)
{
    char *log_path = path_join(audit->work, "opens-fixture-PEP.txt");
    const char *argv[8];
    RunSpec spec;
    RunResult run;
    OpenLog log;
    size_t i;
    size_t fixture_opens = 0;
    const char *sanitizer;
    int count = 0;
    int result = -1;

    (void)unlink(log_path);
    argv[count++] = audit->program;
    argv[count++] = "--fixture";
    argv[count++] = audit->recording;
    argv[count++] = "--entry";
    argv[count++] = "PEP";
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.preload = audit->shim_preload;
    spec.openlog = log_path;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        printf("audit-opens control: FAIL: cannot run the child\n");
        goto done;
    }
    memset(&log, 0, sizeof(log));
    (void)collect_log(log_path, &log);
    for (i = 0; i < log.reads.n; i++) {
        const char *name = base_name(log.reads.items[i]);
        if (has_prefix(name, "image-") || has_prefix(name, "state-")) {
            fixture_opens++;
        }
    }
    sanitizer = sanitizer_marker(run.err);
    if (run.exited && run.exit_code == 0 && !run.timed_out
            && !run.signaled && run.launch_stage == 0 && sanitizer == NULL
            && !run.output_overflow && !run.read_error
            && log.errors.n == 0 && fixture_opens > 0) {
        printf("audit-opens control: PASS: the logger sees %zu fixture "
               "image/state opens\n", fixture_opens);
        result = 0;
    } else {
        char status[160];
        char detail[400];
        describe_status(&run, status, sizeof(status));
        one_line(run.err, detail, sizeof(detail));
        printf("audit-opens control: FAIL: the logger did not see fixture "
               "image/state opens (rc=%s, log_errors=%zu, stderr=%s)\n",
               status, log.errors.n, detail);
    }
    open_log_free(&log);
    run_result_free(&run);
done:
    free(log_path);
    return result;
}

static int audit_long_path(const Audit *audit)
{
    char *log_path = path_join(audit->work, "opens-long.txt");
    char *long_name = xmalloc(LONG_PATH_BYTES + 1);
    char *long_dir;
    char *expected;
    const char *argv[8];
    RunSpec spec;
    RunResult run;
    OpenLog log;
    int count = 0;
    int result = -1;

    memset(long_name, 'x', LONG_PATH_BYTES);
    long_name[LONG_PATH_BYTES] = '\0';
    long_dir = path_join(audit->work, long_name);
    expected = path_join(long_dir, "manifest.json");
    free(long_name);
    (void)unlink(log_path);
    argv[count++] = audit->program;
    argv[count++] = "--fixture";
    argv[count++] = long_dir;
    argv[count++] = "--entry";
    argv[count++] = "PEP";
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.preload = audit->shim_preload;
    spec.openlog = log_path;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        printf("audit-opens long-path: FAIL: cannot run the child\n");
        goto done;
    }
    memset(&log, 0, sizeof(log));
    (void)collect_log(log_path, &log);
    if (run.exited && run.exit_code == 1 && !run.timed_out
            && !run.signaled && run.launch_stage == 0
            && !run.output_overflow && !run.read_error
            && sanitizer_marker(run.err) == NULL && log.errors.n == 0
            && log.reads.n == 1
            && strcmp(log.reads.items[0], expected) == 0) {
        printf("audit-opens long-path: PASS: %zu-byte path logged intact\n",
               strlen(expected));
        result = 0;
    } else {
        char status[160];
        char detail[400];
        describe_status(&run, status, sizeof(status));
        one_line(run.err, detail, sizeof(detail));
        printf("audit-opens long-path: FAIL: rc=%s reads=%zu "
               "log_errors=%zu stderr=%s\n", status, log.reads.n,
               log.errors.n, detail);
    }
    open_log_free(&log);
    run_result_free(&run);
done:
    free(expected);
    free(long_dir);
    free(log_path);
    return result;
}

static int audit_log_failures(const Audit *audit)
{
    char *blocked = path_join(audit->work, "log-parent-is-a-file");
    char *open_log = NULL;
    const char *labels[] = {"log-open", "log-write"};
    const char *paths[2];
    FILE *file;
    int failures = 0;
    size_t i;

    file = fopen(blocked, "w");
    if (file == NULL) {
        printf("audit-opens: FAIL: cannot create %s\n", blocked);
        free(blocked);
        return 2;
    }
    fputs("not a directory\n", file);
    fclose(file);
    open_log = path_join(blocked, "opens.txt");
    paths[0] = open_log;
    paths[1] = "/dev/full";
    for (i = 0; i < 2; i++) {
        const char *argv[8];
        RunSpec spec;
        RunResult run;
        char message[MESSAGE_SIZE];
        int count = 0;
        argv[count++] = audit->program;
        argv[count++] = "--fixture";
        argv[count++] = audit->recording;
        argv[count++] = "--entry";
        argv[count++] = "PEP";
        argv[count] = NULL;
        memset(&spec, 0, sizeof(spec));
        spec.argv = argv;
        spec.cwd = audit->work;
        spec.preload = audit->shim_preload;
        spec.openlog = paths[i];
        spec.timeout_ms = audit->timeout_ms;
        if (run_command(&spec, &run) != 0) {
            printf("audit-opens %s: FAIL: cannot run the child\n", labels[i]);
            failures++;
            continue;
        }
        if (check_log_failure(&run, message, sizeof(message)) == 0) {
            printf("audit-opens %s: PASS: logging failure exits %d\n",
                   labels[i], LOG_FAIL_STATUS);
        } else {
            printf("audit-opens %s: FAIL: %s\n", labels[i], message);
            failures++;
        }
        run_result_free(&run);
    }
    free(open_log);
    free(blocked);
    return failures;
}

static int directory_names(const char *path, StringList *names)
{
    DIR *directory = opendir(path);
    struct dirent *entry;
    if (directory == NULL) {
        return -1;
    }
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0
                || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        strlist_push(names, xstrdup(entry->d_name));
    }
    closedir(directory);
    strlist_sort_unique(names);
    return 0;
}

static int audit_minimal(const Audit *audit)
{
    char *minimal = path_join(audit->work, "minimal");
    char *cwd = path_join(audit->work, "unrelated-cwd");
    char *setup_path = path_join(minimal, "setup.json");
    const char *files[] = {
        "manifest.json", "recording.json", "entry-PEP.json",
        "entry-ADDART.json", "setup.json",
    };
    const char *entries[] = {"PEP", "ADDART"};
    StringList names = {0};
    int result = 0;
    size_t i;

    if (make_directories(minimal) != 0 || make_directories(cwd) != 0) {
        printf("audit-opens: FAIL: cannot create the minimal-input tree\n");
        result = -1;
        goto done;
    }
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        char *source = path_join(audit->recording, files[i]);
        char *target = path_join(minimal, files[i]);
        if (copy_file(source, target) != 0) {
            printf("audit-opens: FAIL: cannot copy %s\n", source);
            free(source);
            free(target);
            result = -1;
            goto done;
        }
        free(source);
        free(target);
    }
    if (directory_names(minimal, &names) != 0) {
        printf("audit-opens: FAIL: cannot list %s\n", minimal);
        result = -1;
        goto done;
    }
    for (i = 0; i < names.n; i++) {
        if (path_is_forbidden(names.items[i])) {
            printf("minimal-inputs: FAIL: unexpected files [%s]\n",
                   names.items[i]);
            result = -1;
        }
    }
    {
        char *only = format_joined(&names);
        for (i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
            const char *argv[12];
            RunSpec spec;
            RunResult run;
            char status[160];
            char detail[400];
            int count = 0;
            argv[count++] = audit->program;
            argv[count++] = "--obj";
            argv[count++] = audit->obj;
            argv[count++] = "--setup";
            argv[count++] = setup_path;
            argv[count++] = "--recording";
            argv[count++] = minimal;
            argv[count++] = "--entry";
            argv[count++] = entries[i];
            argv[count] = NULL;
            memset(&spec, 0, sizeof(spec));
            spec.argv = argv;
            spec.cwd = cwd;
            spec.timeout_ms = audit->timeout_ms;
            if (run_command(&spec, &run) != 0) {
                printf("minimal-inputs %s: FAIL: cannot run the child\n",
                       entries[i]);
                result = -1;
                continue;
            }
            describe_status(&run, status, sizeof(status));
            one_line(run.err, detail, sizeof(detail));
            if (run.exited && run.exit_code == 0 && !run.timed_out
                    && !run.signaled && run.launch_stage == 0
                    && !run.output_overflow && !run.read_error
                    && sanitizer_marker(run.err) == NULL
                    && strstr(run.out, "return sentinel") != NULL) {
                printf("minimal-inputs %s: PASS: only %s present\n",
                       entries[i], only);
            } else {
                printf("minimal-inputs %s: FAIL: rc=%s stderr=%s\n",
                       entries[i], status, detail);
                result = -1;
            }
            run_result_free(&run);
        }
        free(only);
    }
done:
    strlist_free(&names);
    free(setup_path);
    free(cwd);
    free(minimal);
    return result;
}

static int run_positive(const Audit *audit)
{
    struct rusage usage = {0};
    int failures = 0;
    int checks = 0;

    if (build_shim(audit, audit->shim, NULL) != 0) {
        return 1;
    }
    if (audit_obj_entry(audit, "PEP") != 0) {
        failures++;
    }
    checks++;
    if (audit_obj_entry(audit, "ADDART") != 0) {
        failures++;
    }
    checks++;
    if (audit_control(audit) != 0) {
        failures++;
    }
    checks++;
    if (audit_long_path(audit) != 0) {
        failures++;
    }
    checks++;
    failures += audit_log_failures(audit);
    checks += 2;
    if (audit_minimal(audit) != 0) {
        failures++;
    }
    checks += 2;
    (void)getrusage(RUSAGE_SELF, &usage);
    if (failures == 0) {
        printf("audit-opens: PASS\n");
        printf("obj-audit: PASS (%d checks, peak RSS %ld KiB)\n", checks,
               usage.ru_maxrss);
        return 0;
    }
    printf("audit-opens: FAIL\n");
    return 1;
}

/* ------------------------------------------------------------------ */
/* Planted-defect self-test                                            */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *name;
    const char *marker;
    int (*run_case)(const Audit *audit, char *message, size_t message_size);
} SelfCase;

static int fixture_case(const Audit *audit, const char *log_path,
                        const char *preload, RunResult *run)
{
    const char *argv[8];
    RunSpec spec;
    int count = 0;
    (void)unlink(log_path);
    argv[count++] = audit->program;
    argv[count++] = "--fixture";
    argv[count++] = audit->recording;
    argv[count++] = "--entry";
    argv[count++] = "PEP";
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.preload = preload;
    spec.openlog = log_path;
    spec.timeout_ms = audit->timeout_ms;
    return run_command(&spec, run);
}

static int self_forbidden_kind(const Audit *audit, const char *prefix,
                               char *message, size_t message_size)
{
    char *name = xmalloc(strlen(prefix) + strlen("planted.json") + 1);
    char *planted;
    sprintf(name, "%splanted.json", prefix);
    planted = path_join(audit->work, name);
    free(name);
    char *log_path = path_join(audit->work, "opens-defect-forbidden.txt");
    const char *argv[12];
    RunSpec spec;
    RunResult run;
    OpenLog log;
    int count = 0;
    int detected = 0;

    if (copy_file(audit->setup, planted) != 0) {
        snprintf(message, message_size, "cannot create %s", planted);
        goto done;
    }
    (void)unlink(log_path);
    argv[count++] = audit->program;
    argv[count++] = "--obj";
    argv[count++] = audit->obj;
    argv[count++] = "--setup";
    argv[count++] = planted;
    argv[count++] = "--recording";
    argv[count++] = audit->recording;
    argv[count++] = "--entry";
    argv[count++] = "PEP";
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.preload = audit->shim_preload;
    spec.openlog = log_path;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size, "cannot run the planted child");
        goto done;
    }
    if (!run.exited || run.exit_code != 0) {
        snprintf(message, message_size,
                 "case setup error: the readable image-* setup run failed");
    } else {
        memset(&log, 0, sizeof(log));
        (void)collect_log(log_path, &log);
        if (check_obj_result(audit, "PEP", &run, &log, message,
                             message_size) != 0
                && strstr(message, "forbidden read") != NULL) {
            detected = 1;
        } else {
            snprintf(message, message_size,
                     "the driver accepted a run that opened %s", planted);
        }
        open_log_free(&log);
    }
    run_result_free(&run);
done:
    free(log_path);
    free(planted);
    return detected;
}

static int self_forbidden_image(const Audit *audit, char *message,
                                size_t message_size)
{
    return self_forbidden_kind(audit, "image-", message, message_size);
}

static int self_forbidden_state(const Audit *audit, char *message,
                                size_t message_size)
{
    return self_forbidden_kind(audit, "state-", message, message_size);
}

static int self_forbidden_trace(const Audit *audit, char *message,
                                size_t message_size)
{
    return self_forbidden_kind(audit, "trace-", message, message_size);
}

static int self_extra(const Audit *audit, char *message, size_t message_size)
{
    char *extra = path_join(audit->work, "setup-extra.json");
    char *log_path = path_join(audit->work, "opens-defect-extra.txt");
    const char *argv[12];
    RunSpec spec;
    RunResult run;
    OpenLog log;
    int count = 0;
    int detected = 0;

    if (copy_file(audit->setup, extra) != 0) {
        snprintf(message, message_size, "cannot create %s", extra);
        goto done;
    }
    (void)unlink(log_path);
    argv[count++] = audit->program;
    argv[count++] = "--obj";
    argv[count++] = audit->obj;
    argv[count++] = "--setup";
    argv[count++] = extra;
    argv[count++] = "--recording";
    argv[count++] = audit->recording;
    argv[count++] = "--entry";
    argv[count++] = "PEP";
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.preload = audit->shim_preload;
    spec.openlog = log_path;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size, "cannot run the planted child");
        goto done;
    }
    if (!run.exited || run.exit_code != 0) {
        snprintf(message, message_size,
                 "case setup error: the extra-input run failed");
    } else {
        memset(&log, 0, sizeof(log));
        (void)collect_log(log_path, &log);
        if (check_obj_result(audit, "PEP", &run, &log, message,
                             message_size) != 0
                && strstr(message, "unexpected reads") != NULL) {
            detected = 1;
        } else {
            snprintf(message, message_size,
                     "the driver accepted an extra input");
        }
        open_log_free(&log);
    }
    run_result_free(&run);
done:
    free(log_path);
    free(extra);
    return detected;
}

static int self_missing(const Audit *audit, char *message,
                        size_t message_size)
{
    char *missing = path_join(audit->work, "missing-recording");
    char *log_path = path_join(audit->work, "opens-defect-missing.txt");
    const char *files[] = {
        "manifest.json", "recording.json", "entry-ADDART.json",
        "setup.json",
    };
    const char *argv[12];
    RunSpec spec;
    RunResult run;
    OpenLog log;
    size_t i;
    int count = 0;
    int detected = 0;

    if (make_directories(missing) != 0) {
        snprintf(message, message_size, "cannot create %s", missing);
        goto done;
    }
    {
        char *stale = path_join(missing, "entry-PEP.json");
        (void)unlink(stale);
        free(stale);
    }
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        char *source = path_join(audit->recording, files[i]);
        char *target = path_join(missing, files[i]);
        if (copy_file(source, target) != 0) {
            snprintf(message, message_size, "cannot copy %s", source);
            free(source);
            free(target);
            goto done;
        }
        free(source);
        free(target);
    }
    (void)unlink(log_path);
    argv[count++] = audit->program;
    argv[count++] = "--obj";
    argv[count++] = audit->obj;
    argv[count++] = "--setup";
    argv[count++] = audit->setup;
    argv[count++] = "--recording";
    argv[count++] = missing;
    argv[count++] = "--entry";
    argv[count++] = "PEP";
    argv[count] = NULL;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.preload = audit->shim_preload;
    spec.openlog = log_path;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size, "cannot run the planted child");
        goto done;
    }
    if (!run.exited || run.exit_code == 0) {
        snprintf(message, message_size,
                 "case setup error: the missing-input run did not fail");
    } else {
        memset(&log, 0, sizeof(log));
        (void)collect_log(log_path, &log);
        if (check_obj_result(audit, "PEP", &run, &log, message,
                             message_size) != 0
                && strstr(message, "run failed") != NULL) {
            detected = 1;
        } else {
            snprintf(message, message_size,
                     "the driver accepted a missing input");
        }
        open_log_free(&log);
    }
    run_result_free(&run);
done:
    free(log_path);
    free(missing);
    return detected;
}

static int self_log_failure(const Audit *audit, const char *label,
                            const char *log_path, const char *shim,
                            char *message, size_t message_size)
{
    char *preload = preload_for(audit, shim);
    RunResult run;
    char status[160];
    int detected = 0;

    if (fixture_case(audit, log_path, preload, &run) != 0) {
        snprintf(message, message_size, "cannot run the planted child");
        free(preload);
        return 0;
    }
    free(preload);
    describe_status(&run, status, sizeof(status));
    if (run.timed_out || run.signaled || run.launch_stage != 0
            || run.output_overflow || run.read_error) {
        snprintf(message, message_size, "case setup error: %s", status);
    } else if (check_log_failure(&run, message, message_size) != 0
               && strstr(message, "expected 86") != NULL) {
        detected = 1;
    } else {
        snprintf(message, message_size,
                 "the silent logger was accepted (%s)", label);
    }
    run_result_free(&run);
    return detected;
}

static int self_log_open(const Audit *audit, char *message,
                         size_t message_size)
{
    char *blocked = path_join(audit->work, "log-parent-is-a-file");
    char *log_path = path_join(blocked, "opens.txt");
    char *silent = path_join(audit->work, "openlog-silent.so");
    FILE *file;
    int detected;

    file = fopen(blocked, "w");
    if (file != NULL) {
        fputs("not a directory\n", file);
        fclose(file);
    }
    if (build_shim(audit, silent, "-DLOG_FAIL_STATUS=0") != 0) {
        snprintf(message, message_size, "cannot build the silent logger");
        free(log_path);
        free(blocked);
        free(silent);
        return 0;
    }
    detected = self_log_failure(audit, "log-open", log_path, silent, message,
                                message_size);
    free(log_path);
    free(blocked);
    free(silent);
    return detected;
}

static int self_log_write(const Audit *audit, char *message,
                          size_t message_size)
{
    char *silent = path_join(audit->work, "openlog-silent.so");
    int detected;
    if (access(silent, R_OK) != 0) {
        snprintf(message, message_size,
                 "case setup error: the silent logger is missing");
        free(silent);
        return 0;
    }
    detected = self_log_failure(audit, "log-write", "/dev/full", silent,
                                message, message_size);
    free(silent);
    return detected;
}

static int self_hang(const Audit *audit, char *message, size_t message_size)
{
    const char *argv[] = {"/bin/sh", "-c", "while :; do :; done", NULL};
    RunSpec spec;
    RunResult run;
    int detected = 0;

    (void)audit;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = NULL;
    spec.timeout_ms = SELF_HANG_TIMEOUT_MS;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size, "cannot run the hang child");
        return 0;
    }
    if (run.launch_stage != 0) {
        snprintf(message, message_size, "case setup error: cannot execute "
                 "/bin/sh: %s", strerror(run.launch_error));
    } else if (run.timed_out && run.signaled
               && run.term_signal == SIGKILL) {
        snprintf(message, message_size,
                 "timed out after %d ms; child killed with SIGKILL",
                 SELF_HANG_TIMEOUT_MS);
        detected = 1;
    } else if (!run.timed_out) {
        snprintf(message, message_size,
                 "the runner did not time out the hung child");
    } else {
        snprintf(message, message_size,
                 "the hung child ended without SIGKILL (signal %d)",
                 run.signaled ? run.term_signal : 0);
    }
    run_result_free(&run);
    return detected;
}

/* A child closes both captured pipes and then hangs.  The deadline must
 * keep being enforced while the runner waits for the child to exit, so the
 * process group is still killed with SIGKILL at the deadline. */
static int self_closed_pipes_hang(const Audit *audit, char *message,
                                  size_t message_size)
{
    const char *argv[] = {
        "/bin/sh", "-c", "exec >/dev/null 2>&1; sleep 30", NULL,
    };
    RunSpec spec;
    RunResult run;
    int detected = 0;

    (void)audit;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.timeout_ms = SELF_HANG_TIMEOUT_MS;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size,
                 "cannot run the closed-pipes hang child");
        return 0;
    }
    if (run.launch_stage != 0) {
        snprintf(message, message_size, "case setup error: cannot execute "
                 "/bin/sh: %s", strerror(run.launch_error));
    } else if (run.timed_out && run.signaled
               && run.term_signal == SIGKILL) {
        snprintf(message, message_size,
                 "closed pipes then hung; timed out after %d ms and killed "
                 "with SIGKILL", SELF_HANG_TIMEOUT_MS);
        detected = 1;
    } else if (!run.timed_out) {
        snprintf(message, message_size,
                 "the runner did not time out the closed-pipes child");
    } else {
        snprintf(message, message_size,
                 "the closed-pipes child ended without SIGKILL (signal %d)",
                 run.signaled ? run.term_signal : 0);
    }
    run_result_free(&run);
    return detected;
}

static int self_launch_missing(const Audit *audit, char *message,
                               size_t message_size)
{
    char *missing = path_join(audit->work, "no-such-program");
    const char *argv[] = {missing, NULL};
    RunSpec spec;
    RunResult run;
    int detected = 0;

    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size,
                 "cannot run the missing-program child");
        goto done;
    }
    if (run.launch_stage == LAUNCH_EXEC && run.launch_error == ENOENT
            && run.exited && run.exit_code == 127 && !run.timed_out
            && !run.signaled) {
        snprintf(message, message_size,
                 "launch error detected: cannot execute %s: %s", missing,
                 strerror(run.launch_error));
        detected = 1;
    } else if (run.launch_stage == 0) {
        snprintf(message, message_size,
                 "the runner missed the missing executable");
    } else {
        snprintf(message, message_size,
                 "wrong launch diagnostic: stage %d error %d",
                 run.launch_stage, run.launch_error);
    }
    run_result_free(&run);
done:
    free(missing);
    return detected;
}

static int self_launch_chdir(const Audit *audit, char *message,
                             size_t message_size)
{
    char *missing = path_join(audit->work, "no-such-directory");
    const char *argv[] = {"/bin/sh", "-c", "exit 0", NULL};
    RunSpec spec;
    RunResult run;
    int detected = 0;

    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = missing;
    spec.timeout_ms = audit->timeout_ms;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size, "cannot run the chdir child");
        goto done;
    }
    if (run.launch_stage == LAUNCH_CHDIR && run.launch_error == ENOENT
            && run.exited && run.exit_code == 127 && !run.timed_out
            && !run.signaled) {
        snprintf(message, message_size,
                 "launch error detected: cannot change directory %s: %s",
                 missing, strerror(run.launch_error));
        detected = 1;
    } else if (run.launch_stage == 0) {
        snprintf(message, message_size,
                 "the runner missed the chdir failure");
    } else {
        snprintf(message, message_size,
                 "wrong launch diagnostic: stage %d error %d",
                 run.launch_stage, run.launch_error);
    }
    run_result_free(&run);
done:
    free(missing);
    return detected;
}

/* A descendant keeps stdout/stderr open after the traced shell exits.
 * Only a process-group kill at the deadline keeps it from outliving the
 * run and from writing its survivor marker. */
static int self_descendant(const Audit *audit, char *message,
                           size_t message_size)
{
    char *marker = path_join(audit->work, "descendant-survived");
    const char *argv[] = {
        "/bin/sh", "-c",
        "(sleep 1; echo survivor > \"$1\") & echo started; exit 0",
        "obj-audit-descendant", marker, NULL,
    };
    RunSpec spec;
    RunResult run;
    int detected = 0;

    (void)unlink(marker);
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.cwd = audit->work;
    spec.timeout_ms = SELF_HANG_TIMEOUT_MS;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size, "cannot run the descendant child");
        goto done;
    }
    if (run.launch_stage != 0) {
        char status[160];
        describe_status(&run, status, sizeof(status));
        snprintf(message, message_size, "case setup error: %s", status);
    } else if (!run.timed_out) {
        snprintf(message, message_size,
                 "the runner did not time out the pipe-holding descendant");
    } else {
        /* If the process group survived, the descendant writes the marker
         * about one second after the shell's exit. */
        sleep_milliseconds(1300);
        if (access(marker, F_OK) == 0) {
            snprintf(message, message_size,
                     "descendant survived the deadline; the process group "
                     "was not killed");
        } else {
            snprintf(message, message_size,
                     "timed out after %d ms and killed the process group; "
                     "no descendant survived", SELF_HANG_TIMEOUT_MS);
            detected = 1;
        }
    }
    run_result_free(&run);
done:
    free(marker);
    return detected;
}

static int self_output_cap(const Audit *audit, char *message,
                           size_t message_size)
{
    const char *argv[] = {
        "/bin/sh", "-c", "while :; do printf '%01000d' 0; done", NULL,
    };
    RunSpec spec;
    RunResult run;
    int detected = 0;

    (void)audit;
    memset(&spec, 0, sizeof(spec));
    spec.argv = argv;
    spec.timeout_ms = 5000;
    if (run_command(&spec, &run) != 0) {
        snprintf(message, message_size, "cannot run the output-flood child");
        return 0;
    }
    if (run.output_overflow && !run.timed_out) {
        snprintf(message, message_size,
                 "captured output exceeded %u bytes; the run failed",
                 CAPTURE_LIMIT);
        detected = 1;
    } else if (run.timed_out) {
        snprintf(message, message_size,
                 "the runner timed out instead of capping captured output");
    } else {
        snprintf(message, message_size,
                 "the runner accepted unbounded captured output");
    }
    run_result_free(&run);
    return detected;
}

static int run_self_test(const Audit *audit)
{
    static const SelfCase cases[] = {
        {"forbidden-image-read", "forbidden read", self_forbidden_image},
        {"forbidden-state-read", "forbidden read", self_forbidden_state},
        {"forbidden-trace-read", "forbidden read", self_forbidden_trace},
        {"extra-input", "unexpected reads", self_extra},
        {"missing-input", "run failed", self_missing},
        {"silent-logger-open", "expected 86", self_log_open},
        {"silent-logger-write", "expected 86", self_log_write},
        {"hung-child", "SIGKILL", self_hang},
        {"closed-pipes-hang", "SIGKILL", self_closed_pipes_hang},
        {"missing-executable", "cannot execute", self_launch_missing},
        {"chdir-failure", "cannot change directory", self_launch_chdir},
        {"descendant-holds-pipes", "no descendant survived", self_descendant},
        {"output-cap", "captured output exceeded", self_output_cap},
    };
    size_t i;
    int failures = 0;

    if (build_shim(audit, audit->shim, NULL) != 0) {
        return 1;
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char message[MESSAGE_SIZE] = "";
        int detected = cases[i].run_case(audit, message, sizeof(message));
        if (detected && strstr(message, cases[i].marker) != NULL) {
            printf("obj-audit/defect-%s: PASS (detected: %s)\n",
                   cases[i].name, message);
        } else {
            printf("obj-audit/defect-%s: FAIL (%s)\n", cases[i].name,
                   message);
            failures++;
        }
    }
    if (failures != 0) {
        printf("obj-audit self-test: FAIL (%d case(s))\n", failures);
        return 1;
    }
    printf("obj-audit self-test: PASS (%zu planted defects detected)\n",
           sizeof(cases) / sizeof(cases[0]));
    return 0;
}

/* ------------------------------------------------------------------ */
/* Options                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *program;
    const char *obj;
    const char *setup;
    const char *recording;
    const char *cc;
    const char *openlog;
    const char *work;
    int timeout_ms;
    int self_test;
    int help;
} Options;

typedef struct {
    const char *name;
    const char **value;
    int *number;
    int *flag;
    int help;
} OptionDef;

static void usage(const char *program)
{
    fprintf(stderr,
            "usage: %s --ppcrun FILE --obj FILE --setup FILE "
            "--recording DIR --work DIR\n"
            "          [--cc CC] [--openlog FILE] [--timeout-ms N] "
            "[--self-test]\n",
            program);
}

static int parse_options(int argc, char **argv, Options *options)
{
    const OptionDef defs[] = {
        {"--ppcrun", &options->program, NULL, NULL, 0},
        {"--obj", &options->obj, NULL, NULL, 0},
        {"--setup", &options->setup, NULL, NULL, 0},
        {"--recording", &options->recording, NULL, NULL, 0},
        {"--cc", &options->cc, NULL, NULL, 0},
        {"--openlog", &options->openlog, NULL, NULL, 0},
        {"--work", &options->work, NULL, NULL, 0},
        {"--timeout-ms", NULL, &options->timeout_ms, NULL, 0},
        {"--self-test", NULL, NULL, &options->self_test, 0},
        {"--help", NULL, NULL, NULL, 1},
    };
    int i;
    for (i = 1; i < argc; i++) {
        const OptionDef *match = NULL;
        size_t k;
        for (k = 0; k < sizeof(defs) / sizeof(defs[0]); k++) {
            if (strcmp(argv[i], defs[k].name) == 0) {
                match = &defs[k];
                break;
            }
        }
        if (match == NULL) {
            return -1;
        }
        if (match->help) {
            options->help = 1;
            return 1;
        }
        if (match->value != NULL) {
            if (i + 1 >= argc) {
                return -1;
            }
            *match->value = argv[++i];
        } else if (match->number != NULL) {
            char *end = NULL;
            long value;
            if (i + 1 >= argc) {
                return -1;
            }
            errno = 0;
            value = strtol(argv[++i], &end, 10);
            if (errno != 0 || end == argv[i] || *end != '\0'
                    || value <= 0 || value > 3600000) {
                return -1;
            }
            *match->number = (int)value;
        } else if (match->flag != NULL) {
            *match->flag = 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    Options options;
    Audit audit;
    char *resolved;
    int parsed;
    int result;

    memset(&options, 0, sizeof(options));
    options.cc = "cc";
    options.openlog = "tests/openlog.c";
    options.timeout_ms = DEFAULT_TIMEOUT_MS;
    parsed = parse_options(argc, argv, &options);
    if (parsed == 1) {
        usage(argv[0]);
        return 0;
    }
    if (parsed != 0) {
        usage(argv[0]);
        return 2;
    }
    if (options.program == NULL || options.obj == NULL
            || options.setup == NULL || options.recording == NULL
            || options.work == NULL) {
        usage(argv[0]);
        return 2;
    }
    memset(&audit, 0, sizeof(audit));
    audit.cc = options.cc;
    audit.openlog_source = options.openlog;
    audit.timeout_ms = options.timeout_ms;

    if (make_directories(options.work) != 0) {
        fprintf(stderr, "obj_audit: cannot create %s: %s\n", options.work,
                strerror(errno));
        return 1;
    }
    resolved = resolve_path(options.work);
    if (resolved == NULL) {
        fprintf(stderr, "obj_audit: cannot resolve %s: %s\n", options.work,
                strerror(errno));
        return 1;
    }
    {
        struct stat status;
        if (stat(resolved, &status) != 0 || !S_ISDIR(status.st_mode)) {
            fprintf(stderr, "obj_audit: %s is not a directory\n",
                    options.work);
            free(resolved);
            return 1;
        }
    }
    audit.work = resolved;
    audit.shim = path_join(audit.work, "openlog.so");
    audit.program = resolve_path(options.program);
    audit.obj = resolve_path(options.obj);
    audit.setup = resolve_path(options.setup);
    audit.recording = resolve_path(options.recording);
    if (audit.program == NULL || audit.obj == NULL || audit.setup == NULL
            || audit.recording == NULL) {
        fprintf(stderr, "obj_audit: cannot resolve an input path\n");
        free(audit.program);
        free(audit.obj);
        free(audit.setup);
        free(audit.recording);
        free(audit.shim);
        free(audit.work);
        return 1;
    }
    if (strcmp(base_name(audit.obj), "ADDART.obj") != 0) {
        fprintf(stderr, "obj_audit: the audit fixture is ADDART.obj, not %s\n",
                base_name(audit.obj));
        free(audit.program);
        free(audit.obj);
        free(audit.setup);
        free(audit.recording);
        free(audit.shim);
        free(audit.work);
        return 2;
    }
    if (configure_asan_preload(&audit) != 0) {
        free(audit.program);
        free(audit.obj);
        free(audit.setup);
        free(audit.recording);
        free(audit.shim);
        free(audit.work);
        return 1;
    }
    audit.shim_preload = preload_for(&audit, audit.shim);
    if (options.self_test) {
        result = run_self_test(&audit);
    } else {
        result = run_positive(&audit);
    }
    free(audit.program);
    free(audit.obj);
    free(audit.setup);
    free(audit.recording);
    free(audit.shim_preload);
    free(audit.shim);
    free(audit.asan_runtime);
    free(audit.work);
    return result;
}
