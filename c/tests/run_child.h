/* Shared bounded child runner for the C test drivers (task 96 fix).
 *
 * Every driver that starts a helper program uses this one fork+exec path:
 *
 *  - the child runs in its own process group, so a deadline (or a capture
 *    overflow or pipe-read error) reaches every descendant with SIGKILL;
 *  - stdout/stderr are captured with a per-stream byte cap; exceeding it
 *    fails the run instead of truncating silently;
 *  - a pipe-read error fails the run explicitly and is never treated as
 *    EOF;
 *  - the deadline is enforced until the child is reaped, so a child that
 *    closes stdout/stderr and then hangs is still killed at the deadline;
 *  - a missing executable, a failed chdir or a failed process-group setup
 *    is reported through a CLOEXEC exec-error pipe, distinct from a normal
 *    exit; the report is polled under the same deadline, and a partial or
 *    still-open report is a runner failure, never a success;
 *  - cleanup after a kill is bounded: the child is reaped with WNOHANG for
 *    at most RUN_CHILD_POST_KILL_MS, then the runner fails instead of
 *    blocking forever.
 *
 * RunChildOptions is deliberately small: the argv to exec, an optional cwd,
 * an optional NULL-terminated table of "KEY=VALUE" environment entries
 * applied on top of the inherited environment, a timeout in milliseconds
 * and a per-stream output cap (0 selects RUN_CHILD_DEFAULT_CAP).  RunChild
 * is table/struct-driven so a driver only fills the fields it needs.
 *
 * run_child() returns 0 when the child was launched and reaped; the caller
 * inspects exited/exit_code/signaled/term_signal/timed_out/launch_stage/
 * launch_error/output_overflow/read_error.  It returns -1 only when the
 * runner itself failed (pipe, fork, waitpid, allocation, a child that does
 * not die after SIGKILL); error then holds a diagnostic.
 *
 * Test/support code only.
 */
#ifndef RUN_CHILD_H
#define RUN_CHILD_H

#include <stddef.h>
#include <stdint.h>

#define RUN_CHILD_DEFAULT_CAP (1024u * 1024u)
#define RUN_CHILD_MAX_CAP (64u * 1024u * 1024u)
#define RUN_CHILD_POST_KILL_MS 2000

enum {
    RUN_CHILD_LAUNCH_NONE = 0,
    RUN_CHILD_LAUNCH_PGID,
    RUN_CHILD_LAUNCH_REDIRECT,
    RUN_CHILD_LAUNCH_CHDIR,
    RUN_CHILD_LAUNCH_ENV,
    RUN_CHILD_LAUNCH_EXEC
};

typedef struct {
    const char *const *argv;   /* argv[0] is resolved with execvp */
    const char *cwd;           /* NULL keeps the parent's directory */
    const char *const *env;    /* NULL-terminated "KEY=VALUE", or NULL */
    int timeout_ms;            /* > 0; kills the process group at the deadline */
    size_t output_cap;         /* per stream; 0 means RUN_CHILD_DEFAULT_CAP */
} RunChildOptions;

typedef struct {
    int exited;
    int exit_code;
    int signaled;
    int term_signal;
    int timed_out;
    int launch_stage;          /* RUN_CHILD_LAUNCH_* */
    int launch_error;          /* errno for the failing stage */
    int output_overflow;
    int read_error;
    int read_errno;
    char *out;                 /* captured stdout, always NUL-terminated */
    char *err;                 /* captured stderr, always NUL-terminated */
    size_t out_size;
    size_t err_size;
    size_t output_cap;
} RunChildResult;

int run_child(const RunChildOptions *options, RunChildResult *result,
              char *error, size_t error_size);
void run_child_result_free(RunChildResult *result);
void run_child_describe(const RunChildResult *result, char *text,
                        size_t size);

#ifdef RUN_CHILD_TESTING
/* Test-only hooks, compiled only into tests/run_child_test.c.  They are
 * not part of the normal driver API. */
enum {
    RUN_CHILD_TEST_REPORT_NORMAL = 0,
    RUN_CHILD_TEST_REPORT_PARTIAL,
    RUN_CHILD_TEST_REPORT_BAD_STAGE,
    RUN_CHILD_TEST_REPORT_READ_ERROR
};
extern int run_child_test_report_mode;
/* Nonzero errno: the parent's setpgid call fails with that error, so the
 * bounded launch-failure cleanup path is exercised. */
extern int run_child_test_pgid_fail;

/* Parse one launch report from fd under an absolute CLOCK_MONOTONIC
 * deadline (milliseconds): 1 = full valid report, 0 = clean EOF/no report,
 * -1 = read/poll error (errno set), -2 = malformed, partial, invalid, extra
 * data or a writer still open at the deadline (errno set). */
int run_child_test_read_launch_report(int fd, int *stage, int *error,
                                      int64_t deadline_ms);
#endif

#endif /* RUN_CHILD_H */
