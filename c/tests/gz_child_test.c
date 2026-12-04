/* Launch-protocol regressions for src/gz_child.c (task 111 fix 2).
 *
 * Compiled with -DPPC_GZ_TESTING so gz_child.c exposes test-only injected
 * failures; the production helper and its public interface are unchanged.
 * Every case runs through ppc_gz_decode_file() so the whole launch path,
 * not just a parser, is exercised:
 *  - a normal gzip file still decodes;
 *  - the child's process-group setup failure is reported, not ignored;
 *  - the parent's process-group setup failure kills and reaps the child and
 *    reports the error instead of continuing without a deadline-able group;
 *  - a nonblocking-setup failure is reported and the child reaped;
 *  - a full exec failure keeps the established "gzip exec failed" text;
 *  - a partial exec report is rejected, never accepted as success;
 *  - a child that never writes or execs is killed at the deadline instead
 *    of blocking the parent in the launch read.
 *
 * Test/support code only.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ppc_gz_child.h"

#ifdef PPC_GZ_TESTING
extern int ppc_gz_test_child_setpgid_error;
extern int ppc_gz_test_parent_setpgid_error;
extern int ppc_gz_test_nonblock_error;
extern int ppc_gz_test_exec_error;
extern int ppc_gz_test_report_partial;
extern int ppc_gz_test_child_stall_ms;
#else
#error "gz_child_test must be built with -DPPC_GZ_TESTING"
#endif

/* `printf 'hello\n' | gzip -n -c` */
static const unsigned char hello_gzip[] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xe7,
    0x02, 0x00, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00,
    0x00, 0x00
};

typedef struct {
    unsigned char data[64];
    size_t size;
} Capture;

static int checks;
static int failures;

static double now_seconds(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        fprintf(stderr, "gz_child_test: FAIL: %s\n", label);
        failures++;
    }
}

static void alarm_handler(int signal_number)
{
    static const char message[] =
        "gz_child_test: FAIL: launch read blocked past the alarm\n";

    (void)signal_number;
    (void)!write(STDERR_FILENO, message, sizeof(message) - 1);
    _exit(1);
}

static int capture_sink(void *context, const unsigned char *data, size_t size,
                        char *error, size_t error_size)
{
    Capture *capture = context;

    if (size > sizeof(capture->data) - capture->size) {
        snprintf(error, error_size, "capture overflow");
        return -1;
    }
    memcpy(capture->data + capture->size, data, size);
    capture->size += size;
    return 0;
}

static void reset_hooks(void)
{
    ppc_gz_test_child_setpgid_error = 0;
    ppc_gz_test_parent_setpgid_error = 0;
    ppc_gz_test_nonblock_error = 0;
    ppc_gz_test_exec_error = 0;
    ppc_gz_test_report_partial = 0;
    ppc_gz_test_child_stall_ms = 0;
}

static int decode(const char *path, double timeout, Capture *capture,
                  PpcGzChildStats *stats, char *error, size_t error_size)
{
    PpcGzChildOptions options;

    memset(&options, 0, sizeof(options));
    options.timeout_seconds = timeout;
    options.reject_sanitizer = 1;
    memset(capture, 0, sizeof(*capture));
    memset(stats, 0, sizeof(*stats));
    error[0] = '\0';
    return ppc_gz_decode_file(path, &options, capture_sink, capture, stats,
                              error, error_size);
}

static int make_fixture(char *directory, size_t directory_size, char *path,
                        size_t path_size)
{
    const char *tmpdir = getenv("TMPDIR");
    char pattern[4096];
    int pattern_size;
    int fd;
    size_t written = 0;

    if (tmpdir == NULL || tmpdir[0] == '\0') {
        tmpdir = "/tmp";
    }
    pattern_size = snprintf(pattern, sizeof(pattern),
                            "%s/gz_child_test.XXXXXX", tmpdir);
    if (pattern_size < 0 || (size_t)pattern_size >= sizeof(pattern)
            || directory_size <= (size_t)pattern_size) {
        return -1;
    }
    memcpy(directory, pattern, (size_t)pattern_size + 1);
    if (mkdtemp(directory) == NULL) {
        return -1;
    }
    if ((size_t)snprintf(path, path_size, "%s/hello.gz", directory)
            >= path_size) {
        rmdir(directory);
        return -1;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        rmdir(directory);
        return -1;
    }
    while (written < sizeof(hello_gzip)) {
        ssize_t count = write(fd, hello_gzip + written,
                              sizeof(hello_gzip) - written);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(path);
            rmdir(directory);
            return -1;
        }
        written += (size_t)count;
    }
    if (close(fd) != 0) {
        unlink(path);
        rmdir(directory);
        return -1;
    }
    return 0;
}

int main(void)
{
    char directory[4096];
    char path[4160];
    char error[512];
    Capture capture;
    PpcGzChildStats stats;
    double started;

    signal(SIGALRM, alarm_handler);
    alarm(30);
    reset_hooks();
    if (make_fixture(directory, sizeof(directory), path, sizeof(path)) != 0) {
        perror("gz_child_test: fixture");
        return 2;
    }

    {
        int decoded = decode(path, 5.0, &capture, &stats, error,
                             sizeof(error));
        checks++;
        if (decoded != 0) {
            fprintf(stderr, "gz_child_test: success case failed: %s\n",
                    error);
            failures++;
        }
    }
    check(capture.size == 6 && memcmp(capture.data, "hello\n", 6) == 0,
          "success output");
    check(stats.children == 1, "success child count");
    check(stats.bytes_out == 6, "success byte count");
    check(stats.wait_seconds > 0.0, "success decode elapsed");
    check(stats.child_maxrss_kb > 0, "success child rss");

    ppc_gz_test_child_setpgid_error = EPERM;
    check(decode(path, 5.0, &capture, &stats, error, sizeof(error)) == -1,
          "child pgid failure is reported");
    check(strstr(error, "gzip process-group setup failed: "
                        "Operation not permitted") != NULL,
          "child pgid diagnostic");
    reset_hooks();

    ppc_gz_test_parent_setpgid_error = EPERM;
    check(decode(path, 5.0, &capture, &stats, error, sizeof(error)) == -1,
          "parent pgid failure is reported");
    check(strstr(error, "cannot set gzip process group: "
                        "Operation not permitted") != NULL,
          "parent pgid diagnostic");
    reset_hooks();

    ppc_gz_test_nonblock_error = EMFILE;
    check(decode(path, 5.0, &capture, &stats, error, sizeof(error)) == -1,
          "nonblocking failure is reported");
    check(strstr(error, "cannot set pipe nonblocking: "
                        "Too many open files") != NULL,
          "nonblocking diagnostic");
    reset_hooks();

    ppc_gz_test_exec_error = ENOENT;
    check(decode(path, 5.0, &capture, &stats, error, sizeof(error)) == -1,
          "exec failure is reported");
    check(strstr(error, "gzip exec failed: No such file or directory") != NULL,
          "exec failure diagnostic");

    ppc_gz_test_report_partial = 1;
    check(decode(path, 5.0, &capture, &stats, error, sizeof(error)) == -1,
          "partial report is rejected");
    check(strstr(error, "gzip exec report was truncated") != NULL,
          "partial report diagnostic");
    reset_hooks();

    ppc_gz_test_child_stall_ms = 5000;
    started = now_seconds();
    check(decode(path, 0.2, &capture, &stats, error, sizeof(error)) == -1,
          "stalled report is rejected");
    check(strstr(error, "gzip launch timed out") != NULL,
          "stalled report diagnostic");
    check(now_seconds() - started < 3.0, "stalled report is bounded");
    reset_hooks();

    {
        int status;
        errno = 0;
        check(waitpid(-1, &status, WNOHANG) < 0 && errno == ECHILD,
              "all gzip children reaped");
    }

    alarm(0);
    unlink(path);
    rmdir(directory);
    if (failures != 0) {
        fprintf(stderr, "gz_child_test: FAIL (%d/%d checks)\n", failures,
                checks);
        return 1;
    }
    printf("gz_child_test: PASS (%d checks)\n", checks);
    return 0;
}
