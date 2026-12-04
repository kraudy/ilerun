/* Tests for the shared child runner's launch-report path (task 96 fix 2).
 *
 * Built with -DRUN_CHILD_TESTING so run_child.c exposes the report parser
 * and a test-only way to plant a partial, invalid or unreadable report:
 *  - full, valid report            -> 1 with stage/error
 *  - no report (clean exec)        -> 0
 *  - partial report                -> -2
 *  - unknown stage / negative error-> -2
 *  - extra bytes after the report  -> -2
 *  - read error (a directory fd)   -> -1
 *  - an open writer with no/partial data at the deadline -> -2, never 0
 *  - run_child() propagates each bad report as a runner failure, while a
 *    normal exec and a normal missing-executable launch still work.
 *
 * Test/support code only.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "run_child.h"

static int checks;
static int failures;

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        fprintf(stderr, "run_child_test: FAIL: %s\n", label);
        failures++;
    }
}

static void write_bytes(int fd, const void *data, size_t size)
{
    const char *bytes = data;

    while (size != 0) {
        ssize_t wrote = write(fd, bytes, size);
        if (wrote <= 0) {
            perror("run_child_test: write");
            exit(2);
        }
        bytes += wrote;
        size -= (size_t)wrote;
    }
}

static int64_t now_ms(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Run the parser on a pipe carrying exactly `size` bytes from `data`; the
 * write end is closed first, so EOF is the expected terminator. */
static void parse_case(const char *label, const void *data, size_t size,
                       int want_status, int want_stage, int want_error)
{
    int fds[2];
    int stage = -1;
    int error = -1;
    int status;

    if (pipe(fds) != 0) {
        perror("run_child_test: pipe");
        exit(2);
    }
    if (size != 0) {
        write_bytes(fds[1], data, size);
    }
    close(fds[1]);
    status = run_child_test_read_launch_report(fds[0], &stage, &error,
                                               now_ms() + 1000);
    close(fds[0]);
    check(status == want_status, label);
    if (status == 1) {
        check(stage == want_stage, label);
        check(error == want_error, label);
    }
}

/* Same, but the write end stays open.  A complete report is still valid
 * (extra-byte probe gets EAGAIN); anything shorter must not be accepted as
 * "no report", even after the deadline expires. */
static void parse_open_case(const char *label, const void *data, size_t size,
                            int wait_ms, int want_status)
{
    int fds[2];
    int stage = -1;
    int error = -1;
    int status;
    int64_t started;

    if (pipe(fds) != 0) {
        perror("run_child_test: pipe");
        exit(2);
    }
    if (size != 0) {
        write_bytes(fds[1], data, size);
    }
    started = now_ms();
    status = run_child_test_read_launch_report(fds[0], &stage, &error,
                                               started + wait_ms);
    if (want_status == -2 && size == 0) {
        check(now_ms() - started >= wait_ms / 2,
              "open no-report case waited for the deadline");
    }
    close(fds[0]);
    close(fds[1]);
    check(status == want_status, label);
    if (status == 1) {
        check(stage == RUN_CHILD_LAUNCH_EXEC, label);
        check(error == ENOENT, label);
    }
}

static int run_program(const char *program, int mode, RunChildResult *result,
                       char *error, size_t error_size)
{
    const char *argv[2];
    RunChildOptions options;

    argv[0] = program;
    argv[1] = NULL;
    memset(&options, 0, sizeof(options));
    options.argv = argv;
    options.timeout_ms = 5000;
    run_child_test_report_mode = mode;
    return run_child(&options, result, error, error_size);
}

int main(void)
{
    int report[2] = {RUN_CHILD_LAUNCH_EXEC, ENOENT};
    int bad_stage[2] = {99, 0};
    int bad_error[2] = {RUN_CHILD_LAUNCH_EXEC, -1};
    unsigned char extra[sizeof(report) + 1];
    RunChildResult result;
    char error[256];
    int dirfd;
    int status;

    parse_case("full report", report, sizeof(report), 1,
               RUN_CHILD_LAUNCH_EXEC, ENOENT);
    parse_case("no report", NULL, 0, 0, 0, 0);
    parse_case("partial report", report, 3, -2, 0, 0);
    parse_case("unknown stage", bad_stage, sizeof(bad_stage), -2, 0, 0);
    parse_case("negative error", bad_error, sizeof(bad_error), -2, 0, 0);
    memcpy(extra, report, sizeof(report));
    extra[sizeof(report)] = 'x';
    parse_case("extra bytes", extra, sizeof(extra), -2, 0, 0);

    parse_open_case("full report with open writer", report, sizeof(report),
                    200, 1);
    parse_open_case("no report with open writer", NULL, 0, 100, -2);
    parse_open_case("partial report with open writer", report, 3, 100, -2);

    dirfd = open(".", O_RDONLY);
    if (dirfd < 0) {
        perror("run_child_test: open");
        return 2;
    }
    check(run_child_test_read_launch_report(dirfd, &status, &status,
                                            now_ms() + 100) == -1,
          "read error");
    close(dirfd);

    memset(&result, 0, sizeof(result));
    error[0] = '\0';
    status = run_program("/bin/true", RUN_CHILD_TEST_REPORT_NORMAL, &result,
                         error, sizeof(error));
    check(status == 0, "clean child status");
    check(status == 0 && result.exited && result.exit_code == 0,
          "clean child exit");
    check(status == 0 && result.launch_stage == RUN_CHILD_LAUNCH_NONE,
          "clean child launch stage");
    run_child_result_free(&result);

    memset(&result, 0, sizeof(result));
    error[0] = '\0';
    status = run_program("/no/such/run-child-test-program",
                         RUN_CHILD_TEST_REPORT_NORMAL, &result, error,
                         sizeof(error));
    check(status == 0, "missing program status");
    check(status == 0 && result.exited && result.exit_code == 127,
          "missing program exit");
    check(status == 0
              && result.launch_stage == RUN_CHILD_LAUNCH_EXEC,
          "missing program launch stage");
    run_child_result_free(&result);

    memset(&result, 0, sizeof(result));
    error[0] = '\0';
    status = run_program("/no/such/run-child-test-program",
                         RUN_CHILD_TEST_REPORT_PARTIAL, &result, error,
                         sizeof(error));
    check(status == -1, "partial report is a runner failure");
    check(strstr(error, "malformed launch report") != NULL,
          "partial report diagnostic");
    run_child_result_free(&result);

    memset(&result, 0, sizeof(result));
    error[0] = '\0';
    status = run_program("/no/such/run-child-test-program",
                         RUN_CHILD_TEST_REPORT_BAD_STAGE, &result, error,
                         sizeof(error));
    check(status == -1, "bad stage is a runner failure");
    check(strstr(error, "malformed launch report") != NULL,
          "bad stage diagnostic");
    run_child_result_free(&result);

    memset(&result, 0, sizeof(result));
    error[0] = '\0';
    status = run_program("/no/such/run-child-test-program",
                         RUN_CHILD_TEST_REPORT_READ_ERROR, &result, error,
                         sizeof(error));
    check(status == -1, "report read error is a runner failure");
    check(strstr(error, "cannot read launch report") != NULL,
          "report read error diagnostic");
    run_child_result_free(&result);

    /* The parent's process-group setup failure must kill and reap the child
     * through the bounded post-SIGKILL path, then report the setup error. */
    memset(&result, 0, sizeof(result));
    error[0] = '\0';
    run_child_test_pgid_fail = EPERM;
    status = run_program("/bin/true", RUN_CHILD_TEST_REPORT_NORMAL, &result,
                         error, sizeof(error));
    run_child_test_pgid_fail = 0;
    check(status == -1, "pgid failure is a runner failure");
    check(strstr(error,
                 "cannot set child process group: Operation not permitted")
              != NULL,
          "pgid failure diagnostic");
    run_child_result_free(&result);

    if (failures != 0) {
        fprintf(stderr, "run_child_test: FAIL (%d/%d checks)\n", failures,
                checks);
        return 1;
    }
    printf("run_child_test: PASS (%d checks)\n", checks);
    return 0;
}
