/* Beyond-EOF entry-descriptor case, checked against a frozen golden.
 *
 * C replacement for tests/beyond_eof.py (task 96).  The golden records the
 * source-object hash, the exact mutation offsets/widths/values, the
 * mutated-input hash, the expected exit/stderr and the complete canonical
 * JSON produced by the Python reference at oracle commit
 * 761d344a84098cb097310728bcb9e495d305dbf3.
 *
 * Normal runs never import Python.  A missing golden, a hash mismatch, a
 * timeout, a signal, a wrong status or any stdout byte difference is a
 * failure.
 *
 * Usage: beyond_eof --objdump build/objdump-json [--golden DIR/meta.json]
 *                   [--obj OBJECT.obj] [--timeout SECONDS]
 */
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ppc_json.h"
#include "ppc_sha256.h"
#include "run_child.h"

#define ORACLE_COMMIT "761d344a84098cb097310728bcb9e495d305dbf3"
#define DEFAULT_GOLDEN "tests/golden/beyond_eof-761d344a8409/meta.json"
#define DEFAULT_OBJECT "../objects/mcontobi/ADDART.obj"
#define MAX_CAPTURE (4u << 20)

static struct {
    Json *golden;
    char *golden_text;
    char *source;
    char *mutated;
    char *expected;
    RunChildResult run;
    char tmp_path[4096];
    int have_tmp;
} cleanup;

static void cleanup_all(void)
{
    if (cleanup.have_tmp) {
        unlink(cleanup.tmp_path);
        cleanup.have_tmp = 0;
    }
    run_child_result_free(&cleanup.run);
    free(cleanup.expected);
    free(cleanup.mutated);
    free(cleanup.source);
    free(cleanup.golden_text);
    json_free(cleanup.golden);
    memset(&cleanup, 0, sizeof(cleanup));
}

static void __attribute__((noreturn, format(printf, 1, 2)))
fail(const char *fmt, ...)
{
    va_list args;

    fprintf(stderr, "beyond_eof: ");
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
    cleanup_all();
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

static char *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    char *data;

    if (file == NULL) {
        fail("cannot read %s: %s", path, strerror(errno));
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        fail("cannot size %s", path);
    }
    if ((unsigned long)length > MAX_CAPTURE) {
        fclose(file);
        fail("%s is too large", path);
    }
    data = xmalloc((size_t)length + 1);
    if ((size_t)length != 0
            && fread(data, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        free(data);
        fail("cannot read %s", path);
    }
    fclose(file);
    data[length] = '\0';
    *size = (size_t)length;
    return data;
}

static Json *require(Json *value, const char *where)
{
    if (value == NULL) {
        fail("golden: missing %s", where);
    }
    return value;
}

static const char *golden_text(Json *parent, const char *key,
                               const char *where)
{
    Json *value = require(json_object_get(parent, key), where);
    const char *text = json_string(value);

    if (text == NULL) {
        fail("golden: %s is not a string", where);
    }
    return text;
}

static uint64_t golden_number(Json *parent, const char *key,
                              const char *where)
{
    Json *value = require(json_object_get(parent, key), where);

    if (json_type(value) != JSON_NUMBER || json_number(value) < 0) {
        fail("golden: %s is not a non-negative number", where);
    }
    return (uint64_t)json_number(value);
}

static uint64_t parse_hex(const char *value, const char *where)
{
    char *end;
    unsigned long long result;

    if (value == NULL) {
        fail("%s is not hexadecimal", where);
    }
    if (value[0] == '0' && (value[1] == 'x' || value[1] == 'X')) {
        value += 2;
    }
    if (*value == '\0') {
        fail("%s is not hexadecimal", where);
    }
    result = strtoull(value, &end, 16);
    if (*end != '\0') {
        fail("%s is not hexadecimal", where);
    }
    return (uint64_t)result;
}

static int has_empty_descriptors(const char *text, size_t size)
{
    static const char needle[] = "\"entry_descriptors\":[]";
    size_t needle_size = sizeof(needle) - 1;
    size_t i;

    if (size < needle_size) {
        return 0;
    }
    for (i = 0; i + needle_size <= size; i++) {
        if (memcmp(text + i, needle, needle_size) == 0) {
            return 1;
        }
    }
    return 0;
}

static void show_byte_diff(const RunChildResult *got, const char *want,
                           size_t want_size)
{
    size_t i;
    size_t limit = got->out_size < want_size ? got->out_size : want_size;

    for (i = 0; i < limit; i++) {
        if (got->out[i] != want[i]) {
            break;
        }
    }
    if (i == limit && got->out_size == want_size) {
        return;
    }
    fprintf(stderr, "beyond_eof:   first difference at byte %zu "
            "(got %zu bytes, want %zu)\n", i, got->out_size, want_size);
    if (i < got->out_size && i < want_size) {
        fprintf(stderr, "beyond_eof:   got 0x%02x want 0x%02x\n",
                (unsigned char)got->out[i], (unsigned char)want[i]);
    }
}

int main(int argc, char **argv)
{
    const char *objdump = NULL;
    const char *golden_path = DEFAULT_GOLDEN;
    const char *obj_path = DEFAULT_OBJECT;
    int timeout_seconds = 30;
    size_t golden_size;
    Json *golden;
    Json *mutations;
    const char *source_sha;
    const char *mutated_sha;
    const char *expected_file;
    const char *expected_sha;
    const char *expected_stderr;
    const char *tmpdir;
    char source_sha_actual[65];
    char mutated_sha_actual[65];
    char expected_sha_actual[65];
    char *source;
    size_t source_size;
    char *mutated;
    char golden_dir[4096];
    char expected_path[4096];
    char *expected;
    size_t expected_size;
    const char *slash;
    size_t i;
    int arg;
    int tmp_fd;
    RunChildResult *run = &cleanup.run;
    RunChildOptions options;
    char child_error[256];
    char *child_argv[3];

    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--objdump") == 0 && arg + 1 < argc) {
            objdump = argv[++arg];
        } else if (strcmp(argv[arg], "--golden") == 0 && arg + 1 < argc) {
            golden_path = argv[++arg];
        } else if (strcmp(argv[arg], "--obj") == 0 && arg + 1 < argc) {
            obj_path = argv[++arg];
        } else if (strcmp(argv[arg], "--timeout") == 0 && arg + 1 < argc) {
            timeout_seconds = atoi(argv[++arg]);
            if (timeout_seconds < 1 || timeout_seconds > 3600) {
                fail("bad --timeout");
            }
        } else {
            fail("usage: %s --objdump PATH [--golden PATH] [--obj PATH] "
                 "[--timeout SECONDS]", argv[0]);
        }
    }
    if (objdump == NULL) {
        fail("usage: %s --objdump PATH [--golden PATH] [--obj PATH] "
             "[--timeout SECONDS]", argv[0]);
    }

    cleanup.golden_text = read_file(golden_path, &golden_size);
    {
        char error[256];
        golden = json_parse(cleanup.golden_text, golden_size, error,
                            sizeof(error));
        if (golden == NULL) {
            fail("golden %s: invalid JSON: %s", golden_path, error);
        }
    }
    cleanup.golden = golden;
    if (json_object_number(golden, "schema_version", -1) != 1) {
        fail("golden: unsupported schema_version");
    }
    if (strcmp(golden_text(golden, "oracle_commit", "oracle_commit"),
               ORACLE_COMMIT) != 0) {
        fail("golden: oracle commit does not match %s", ORACLE_COMMIT);
    }
    source_sha = golden_text(golden, "source_sha256", "source_sha256");
    mutated_sha = golden_text(golden, "mutated_sha256", "mutated_sha256");
    expected_sha = golden_text(golden, "expected_stdout_sha256",
                               "expected_stdout_sha256");
    expected_stderr = golden_text(golden, "expected_stderr",
                                  "expected_stderr");
    if (golden_number(golden, "expected_exit", "expected_exit") != 0) {
        fail("golden: expected_exit is not 0");
    }
    if (golden_number(golden, "python_descriptors",
                      "python_descriptors") != 0) {
        fail("golden: python_descriptors is not 0");
    }

    slash = strrchr(golden_path, '/');
    if (slash == NULL) {
        snprintf(golden_dir, sizeof(golden_dir), ".");
    } else {
        size_t length = (size_t)(slash - golden_path);
        if (length >= sizeof(golden_dir)) {
            fail("golden path is too long");
        }
        memcpy(golden_dir, golden_path, length);
        golden_dir[length] = '\0';
    }
    expected_file = golden_text(golden, "expected_stdout_file",
                                "expected_stdout_file");
    if (strchr(expected_file, '/') != NULL) {
        fail("golden: expected_stdout_file must be a plain file name");
    }
    {
        size_t dir_length = strlen(golden_dir);
        size_t file_length = strlen(expected_file);
        if (dir_length + 1 + file_length >= sizeof(expected_path)) {
            fail("golden expected path is too long");
        }
        memcpy(expected_path, golden_dir, dir_length);
        expected_path[dir_length] = '/';
        memcpy(expected_path + dir_length + 1, expected_file, file_length);
        expected_path[dir_length + 1 + file_length] = '\0';
    }
    expected = read_file(expected_path, &expected_size);
    cleanup.expected = expected;
    sha256_hex(expected, expected_size, expected_sha_actual);
    if (strcmp(expected_sha_actual, expected_sha) != 0) {
        fail("golden: expected_stdout_sha256 mismatch");
    }
    if (!has_empty_descriptors(expected, expected_size)) {
        fail("golden: expected JSON does not have an empty "
             "entry_descriptors list");
    }

    source = read_file(obj_path, &source_size);
    cleanup.source = source;
    sha256_hex(source, source_size, source_sha_actual);
    if (strcmp(source_sha_actual, source_sha) != 0) {
        fail("source sha256 mismatch for %s: got %s, want %s", obj_path,
             source_sha_actual, source_sha);
    }
    mutated = xmalloc(source_size);
    cleanup.mutated = mutated;
    memcpy(mutated, source, source_size);
    mutations = require(json_object_get(golden, "mutations"), "mutations");
    if (json_type(mutations) != JSON_ARRAY) {
        fail("golden: mutations is not an array");
    }
    if (json_array_size(mutations) != 2) {
        fail("golden: expected exactly two mutations");
    }
    for (i = 0; i < json_array_size(mutations); i++) {
        Json *mutation = json_array_get(mutations, i);
        uint64_t offset = golden_number(mutation, "offset",
                                        "mutations[].offset");
        uint64_t width = golden_number(mutation, "width",
                                       "mutations[].width");
        uint64_t value = parse_hex(golden_text(mutation, "value",
                                               "mutations[].value"),
                                   "mutations[].value");
        uint64_t j;
        if (width == 0 || width > 8 || offset > source_size
                || width > source_size - offset) {
            fail("golden: mutation is outside the object");
        }
        if (width < 8 && value >= (1ULL << (width * 8))) {
            fail("golden: mutation value does not fit its width");
        }
        for (j = 0; j < width; j++) {
            mutated[offset + j] =
                (char)((value >> (8 * (width - 1 - j))) & 0xFF);
        }
    }
    sha256_hex(mutated, source_size, mutated_sha_actual);
    if (strcmp(mutated_sha_actual, mutated_sha) != 0) {
        fail("mutated-input sha256 mismatch: got %s, want %s",
             mutated_sha_actual, mutated_sha);
    }
    tmpdir = getenv("TMPDIR");
    if (tmpdir == NULL || tmpdir[0] == '\0') {
        tmpdir = "/tmp";
    }
    if (snprintf(cleanup.tmp_path, sizeof(cleanup.tmp_path),
                 "%s/beyond_eof-XXXXXX", tmpdir)
            >= (int)sizeof(cleanup.tmp_path)) {
        fail("TMPDIR path is too long");
    }
    tmp_fd = mkstemp(cleanup.tmp_path);
    cleanup.have_tmp = 1;
    if (tmp_fd < 0) {
        fail("cannot create temporary file: %s", strerror(errno));
    }
    if (write(tmp_fd, mutated, source_size) != (ssize_t)source_size) {
        close(tmp_fd);
        fail("cannot write temporary object");
    }
    if (close(tmp_fd) != 0) {
        fail("cannot close temporary object");
    }

    child_argv[0] = (char *)objdump;
    child_argv[1] = cleanup.tmp_path;
    child_argv[2] = NULL;
    memset(&options, 0, sizeof(options));
    options.argv = (const char *const *)child_argv;
    options.timeout_ms = timeout_seconds * 1000;
    if (run_child(&options, run, child_error, sizeof(child_error)) != 0) {
        fail("cannot run objdump: %s", child_error);
    }
    unlink(cleanup.tmp_path);
    cleanup.have_tmp = 0;

    if (run->timed_out) {
        fail("objdump timed out after %d s", timeout_seconds);
    }
    if (run->launch_stage != RUN_CHILD_LAUNCH_NONE) {
        char status[160];
        run_child_describe(run, status, sizeof(status));
        fail("cannot start objdump: %s", status);
    }
    if (run->output_overflow) {
        fail("objdump output exceeded the %zu-byte capture cap",
             run->output_cap);
    }
    if (run->read_error) {
        fail("cannot read objdump output: %s", strerror(run->read_errno));
    }
    if (run->signaled) {
        fail("objdump died by signal %d", run->term_signal);
    }
    if (!run->exited || run->exit_code != 0) {
        fprintf(stderr, "beyond_eof: objdump stderr: %s\n", run->err);
        fail("objdump exit %d, wanted 0",
             run->exited ? run->exit_code : -1);
    }
    if (run->err_size != strlen(expected_stderr)
            || memcmp(run->err, expected_stderr, run->err_size) != 0) {
        fprintf(stderr, "beyond_eof: objdump stderr: %s\n", run->err);
        fail("objdump stderr differs (got %zu bytes, want %zu)",
             run->err_size, strlen(expected_stderr));
    }
    if (run->out_size != expected_size
            || memcmp(run->out, expected, run->out_size) != 0) {
        show_byte_diff(run, expected, expected_size);
        fail("objdump stdout differs from the frozen golden");
    }
    if (!has_empty_descriptors(run->out, run->out_size)) {
        fail("objdump output does not have an empty entry_descriptors list");
    }

    printf("beyond_eof: PASS source_sha256=%s mutated_sha256=%s "
           "stdout_sha256=%s exit=%d descriptors=0\n", source_sha_actual,
           mutated_sha_actual, expected_sha_actual, run->exit_code);
    cleanup_all();
    return 0;
}
