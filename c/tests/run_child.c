/* Shared bounded child runner for the C test drivers (task 96 fix). */
#include "run_child.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define POLL_SLICE_MS 50
#define REAP_SLEEP_MS 2

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buffer;

typedef struct {
    int stage;
    int error;
} LaunchReport;

#define LAUNCH_REPORT_NONE 0
#define LAUNCH_REPORT_OK 1
#define LAUNCH_REPORT_READ_ERROR (-1)
#define LAUNCH_REPORT_MALFORMED (-2)

#ifdef RUN_CHILD_TESTING
int run_child_test_report_mode = RUN_CHILD_TEST_REPORT_NORMAL;
int run_child_test_pgid_fail;
#endif

static void set_error(char *error, size_t error_size, const char *format, ...)
{
    va_list args;

    if (error_size == 0) {
        return;
    }
    va_start(args, format);
    vsnprintf(error, error_size, format, args);
    va_end(args);
}

static int64_t now_ms(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void sleep_ms(long milliseconds)
{
    struct timespec delay;

    delay.tv_sec = milliseconds / 1000;
    delay.tv_nsec = (milliseconds % 1000) * 1000000L;
    nanosleep(&delay, NULL);
}

static void close_fd(int *fd)
{
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

/* 0 when the bytes fit and are stored, 1 when the cap would be exceeded,
 * -1 when the allocation failed. */
static int buffer_append(Buffer *buffer, const char *data, size_t length,
                         size_t cap)
{
    char *grown;
    size_t next;

    if (length > cap - buffer->len) {
        return 1;
    }
    if (buffer->len + length + 1 > buffer->cap) {
        next = buffer->cap ? buffer->cap : 8192;
        while (next < buffer->len + length + 1) {
            next *= 2;
        }
        grown = realloc(buffer->data, next);
        if (grown == NULL) {
            return -1;
        }
        buffer->data = grown;
        buffer->cap = next;
    }
    memcpy(buffer->data + buffer->len, data, length);
    buffer->len += length;
    buffer->data[buffer->len] = '\0';
    return 0;
}

static char *buffer_take(Buffer *buffer)
{
    char *text = buffer->data;

    if (text == NULL) {
        text = malloc(1);
        if (text == NULL) {
            return NULL;
        }
        text[0] = '\0';
    } else {
        buffer->data = NULL;
        buffer->len = 0;
        buffer->cap = 0;
    }
    return text;
}

static void buffer_free(Buffer *buffer)
{
    free(buffer->data);
    memset(buffer, 0, sizeof(*buffer));
}

/* Returns 0 for data or EOF, 1 when the cap would be exceeded, 2 on a read
 * error (errno stored in read_errno), -1 on allocation failure. */
static int append_pipe(int *fd, Buffer *buffer, size_t cap, int *read_errno)
{
    char chunk[8192];
    ssize_t got = read(*fd, chunk, sizeof(chunk));
    int appended;

    if (got > 0) {
        appended = buffer_append(buffer, chunk, (size_t)got, cap);
        return appended;
    }
    if (got == 0) {
        close_fd(fd);
        return 0;
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        return 0;
    }
    *read_errno = errno;
    return 2;
}

static void terminate_process_group(pid_t child)
{
    if (kill(-child, SIGKILL) != 0) {
        (void)kill(child, SIGKILL);
    }
}

/* Bounded reaping for launch-failure paths that have already sent SIGKILL:
 * 0 when reaped, -1 on a wait error, 1 when the child did not exit within
 * RUN_CHILD_POST_KILL_MS.  Never blocks indefinitely. */
static int reap_after_kill(pid_t child, int *status)
{
    int64_t kill_deadline = now_ms() + RUN_CHILD_POST_KILL_MS;

    for (;;) {
        pid_t waited = waitpid(child, status, WNOHANG);
        if (waited == child) {
            return 0;
        }
        if (waited < 0 && errno != EINTR) {
            return -1;
        }
        if (now_ms() >= kill_deadline) {
            return 1;
        }
        sleep_ms(1);
    }
}

/* 1 when every entry was applied, 0 on a bad entry or setenv failure with
 * errno set (EINVAL for a missing '='). */
static int apply_environment(const char *const *env)
{
    size_t i;

    for (i = 0; env != NULL && env[i] != NULL; i++) {
        const char *entry = env[i];
        const char *equals = strchr(entry, '=');
        char *key;
        int status;

        if (equals == NULL || equals == entry) {
            errno = EINVAL;
            return 0;
        }
        key = strndup(entry, (size_t)(equals - entry));
        if (key == NULL) {
            errno = ENOMEM;
            return 0;
        }
        status = setenv(key, equals + 1, 1);
        free(key);
        if (status != 0) {
            return 0;
        }
    }
    return 1;
}

static void child_report(int fd, int stage, int error)
{
    LaunchReport report;

    report.stage = stage;
    report.error = error;
#ifdef RUN_CHILD_TESTING
    if (run_child_test_report_mode == RUN_CHILD_TEST_REPORT_PARTIAL) {
        (void)!write(fd, &report, 2);
        return;
    }
    if (run_child_test_report_mode == RUN_CHILD_TEST_REPORT_BAD_STAGE) {
        report.stage = 99;
    }
#endif
    (void)!write(fd, &report, sizeof(report));
}

/* The child writes the report in one pipe-atomic call and sets CLOEXEC on
 * the write end before exec.  The read end is nonblocking, so a descendant
 * that somehow inherited the write end cannot block the parent.  The report
 * is polled under the runner's original deadline: a writer that stays open
 * past it is a malformed/incomplete report, never a success.  A read/poll
 * error is distinct from a clean "no report"; a report that is partial, has
 * an unknown stage/error or is followed by extra bytes is malformed. */
static int read_launch_report(int fd, int *stage, int *error,
                              int64_t deadline)
{
    LaunchReport report;
    unsigned char extra;
    ssize_t got;
    int status;
    int flags;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return LAUNCH_REPORT_READ_ERROR;
    }

    for (;;) {
        struct pollfd ready;
        int64_t current = now_ms();
        int remaining = (int)(deadline - current);

        if (remaining < 0) {
            remaining = 0;
        }
        ready.fd = fd;
        ready.events = POLLIN;
        ready.revents = 0;
        status = poll(&ready, 1, remaining);
        if (status < 0) {
            if (errno == EINTR) {
                continue;
            }
            return LAUNCH_REPORT_READ_ERROR;
        }
        if (status == 0) {
            /* The write end is still open and no report arrived: a clean
             * exec or a partial report cannot be confirmed. */
            errno = ETIMEDOUT;
            return LAUNCH_REPORT_MALFORMED;
        }
        if ((ready.revents & POLLNVAL) != 0) {
            errno = EBADF;
            return LAUNCH_REPORT_READ_ERROR;
        }
        do {
            got = read(fd, &report, sizeof(report));
        } while (got < 0 && errno == EINTR);
        if (got < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return LAUNCH_REPORT_READ_ERROR;
        }
        if (got == 0) {
            return LAUNCH_REPORT_NONE;
        }
        if (got != (ssize_t)sizeof(report)) {
            errno = EPROTO;
            return LAUNCH_REPORT_MALFORMED;
        }
        break;
    }
    if (report.stage <= RUN_CHILD_LAUNCH_NONE
            || report.stage > RUN_CHILD_LAUNCH_EXEC
            || report.error < 0) {
        errno = EPROTO;
        return LAUNCH_REPORT_MALFORMED;
    }
    /* A valid report is exactly one struct; anything after it is garbage.
     * EAGAIN means the writer (a descendant) is still open but silent. */
    do {
        got = read(fd, &extra, 1);
    } while (got < 0 && errno == EINTR);
    if (got > 0) {
        errno = EPROTO;
        return LAUNCH_REPORT_MALFORMED;
    }
    if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        return LAUNCH_REPORT_READ_ERROR;
    }
    *stage = report.stage;
    *error = report.error;
    return LAUNCH_REPORT_OK;
}

#ifdef RUN_CHILD_TESTING
int run_child_test_read_launch_report(int fd, int *stage, int *error,
                                      int64_t deadline_ms)
{
    return read_launch_report(fd, stage, error, deadline_ms);
}
#endif

int run_child(const RunChildOptions *options, RunChildResult *result,
              char *error, size_t error_size)
{
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int exec_pipe[2] = {-1, -1};
    Buffer out = {0};
    Buffer err = {0};
    size_t cap;
    pid_t child;
    int64_t deadline;
    int64_t kill_deadline = 0;
    int status = 0;
    int reaped = 0;
    int killed = 0;
    int timed_out = 0;
    int output_overflow = 0;
    int read_error = 0;
    int read_errno = 0;
    int internal_error = 0;
    int launch_stage = 0;
    int launch_error = 0;
    int out_fd;
    int err_fd;
    int exec_fd;
    int flags;

    if (error_size != 0) {
        error[0] = '\0';
    }
    if (result == NULL) {
        set_error(error, error_size, "missing result");
        return -1;
    }
    memset(result, 0, sizeof(*result));
    if (options == NULL || options->argv == NULL || options->argv[0] == NULL) {
        set_error(error, error_size, "missing argv");
        return -1;
    }
    if (options->timeout_ms <= 0) {
        set_error(error, error_size, "timeout must be positive");
        return -1;
    }
    cap = options->output_cap == 0 ? RUN_CHILD_DEFAULT_CAP
                                   : options->output_cap;
    if (cap > RUN_CHILD_MAX_CAP) {
        set_error(error, error_size, "output cap exceeds %u bytes",
                  RUN_CHILD_MAX_CAP);
        return -1;
    }
    result->output_cap = cap;

    if (pipe(out_pipe) != 0) {
        set_error(error, error_size, "cannot create stdout pipe: %s",
                  strerror(errno));
        return -1;
    }
    if (pipe(err_pipe) != 0) {
        set_error(error, error_size, "cannot create stderr pipe: %s",
                  strerror(errno));
        close_fd(&out_pipe[0]);
        close_fd(&out_pipe[1]);
        return -1;
    }
    if (pipe(exec_pipe) != 0) {
        set_error(error, error_size, "cannot create exec pipe: %s",
                  strerror(errno));
        close_fd(&out_pipe[0]);
        close_fd(&out_pipe[1]);
        close_fd(&err_pipe[0]);
        close_fd(&err_pipe[1]);
        return -1;
    }
    flags = fcntl(exec_pipe[1], F_GETFD, 0);
    if (flags < 0 || fcntl(exec_pipe[1], F_SETFD, flags | FD_CLOEXEC) < 0) {
        set_error(error, error_size, "cannot set exec pipe close-on-exec: %s",
                  strerror(errno));
        close_fd(&out_pipe[0]);
        close_fd(&out_pipe[1]);
        close_fd(&err_pipe[0]);
        close_fd(&err_pipe[1]);
        close_fd(&exec_pipe[0]);
        close_fd(&exec_pipe[1]);
        return -1;
    }
    flags = fcntl(exec_pipe[0], F_GETFL, 0);
    if (flags < 0
            || fcntl(exec_pipe[0], F_SETFL, flags | O_NONBLOCK) < 0) {
        set_error(error, error_size,
                  "cannot set exec pipe nonblocking: %s", strerror(errno));
        close_fd(&out_pipe[0]);
        close_fd(&out_pipe[1]);
        close_fd(&err_pipe[0]);
        close_fd(&err_pipe[1]);
        close_fd(&exec_pipe[0]);
        close_fd(&exec_pipe[1]);
        return -1;
    }
    child = fork();
    if (child < 0) {
        set_error(error, error_size, "cannot fork: %s", strerror(errno));
        close_fd(&out_pipe[0]);
        close_fd(&out_pipe[1]);
        close_fd(&err_pipe[0]);
        close_fd(&err_pipe[1]);
        close_fd(&exec_pipe[0]);
        close_fd(&exec_pipe[1]);
        return -1;
    }
    if (child == 0) {
        close_fd(&out_pipe[0]);
        close_fd(&err_pipe[0]);
        close_fd(&exec_pipe[0]);
        if (setpgid(0, 0) != 0) {
            child_report(exec_pipe[1], RUN_CHILD_LAUNCH_PGID, errno);
            _exit(127);
        }
        if (dup2(out_pipe[1], STDOUT_FILENO) < 0
                || dup2(err_pipe[1], STDERR_FILENO) < 0) {
            child_report(exec_pipe[1], RUN_CHILD_LAUNCH_REDIRECT, errno);
            _exit(127);
        }
        close_fd(&out_pipe[1]);
        close_fd(&err_pipe[1]);
        if (!apply_environment(options->env)) {
            child_report(exec_pipe[1], RUN_CHILD_LAUNCH_ENV, errno);
            _exit(127);
        }
        if (options->cwd != NULL && chdir(options->cwd) != 0) {
            child_report(exec_pipe[1], RUN_CHILD_LAUNCH_CHDIR, errno);
            _exit(127);
        }
        execvp(options->argv[0], (char *const *)options->argv);
        child_report(exec_pipe[1], RUN_CHILD_LAUNCH_EXEC, errno);
        _exit(127);
    }

    /* The child does the same before exec, so either side closes the race.
     * EACCES means the child already exec'd; ESRCH means it is already
     * gone.  Any other failure leaves the deadline unable to reach the
     * child's descendants, so it is a runner failure. */
    {
        int pgid_status;
#ifdef RUN_CHILD_TESTING
        if (run_child_test_pgid_fail != 0) {
            errno = run_child_test_pgid_fail;
            pgid_status = -1;
        } else {
            pgid_status = setpgid(child, child);
        }
#else
        pgid_status = setpgid(child, child);
#endif
        if (pgid_status != 0 && errno != EACCES && errno != ESRCH) {
            int saved = errno;
            int waited_status = 0;
            int wait_error = 0;
            int reap_status;
            terminate_process_group(child);
            reap_status = reap_after_kill(child, &waited_status);
            if (reap_status < 0) {
                wait_error = errno;
            }
            close_fd(&out_pipe[0]);
            close_fd(&out_pipe[1]);
            close_fd(&err_pipe[0]);
            close_fd(&err_pipe[1]);
            close_fd(&exec_pipe[0]);
            close_fd(&exec_pipe[1]);
            if (reap_status > 0) {
                set_error(error, error_size,
                          "child did not exit after SIGKILL");
                return -1;
            }
            if (reap_status < 0) {
                set_error(error, error_size, "waitpid failed: %s",
                          strerror(wait_error));
                return -1;
            }
            set_error(error, error_size, "cannot set child process group: %s",
                      strerror(saved));
            return -1;
        }
    }
    close_fd(&out_pipe[1]);
    close_fd(&err_pipe[1]);
    close_fd(&exec_pipe[1]);
    out_fd = out_pipe[0];
    err_fd = err_pipe[0];
    exec_fd = exec_pipe[0];
    deadline = now_ms() + options->timeout_ms;

    while (!reaped || out_fd >= 0 || err_fd >= 0) {
        int64_t current = now_ms();
        int remaining;
        int ready;

        if (!killed && current >= deadline) {
            timed_out = 1;
            terminate_process_group(child);
            killed = 1;
            kill_deadline = current + RUN_CHILD_POST_KILL_MS;
            close_fd(&out_fd);
            close_fd(&err_fd);
        }
        if (killed && !reaped && current >= kill_deadline) {
            set_error(error, error_size,
                      "child did not exit after SIGKILL");
            internal_error = 1;
            break;
        }
        if (out_fd >= 0 || err_fd >= 0) {
            struct pollfd fds[2];
            int out_index = -1;
            int err_index = -1;
            int count = 0;

            if (out_fd >= 0) {
                fds[count].fd = out_fd;
                fds[count].events = POLLIN;
                fds[count].revents = 0;
                out_index = count++;
            }
            if (err_fd >= 0) {
                fds[count].fd = err_fd;
                fds[count].events = POLLIN;
                fds[count].revents = 0;
                err_index = count++;
            }
            remaining = (int)((killed ? kill_deadline : deadline) - current);
            if (remaining > POLL_SLICE_MS) {
                remaining = POLL_SLICE_MS;
            }
            if (remaining < 0) {
                remaining = 0;
            }
            ready = poll(fds, (nfds_t)count, remaining);
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                set_error(error, error_size, "poll failed: %s",
                          strerror(errno));
                internal_error = 1;
                break;
            }
            if (ready > 0) {
                if (out_index >= 0
                        && (fds[out_index].revents
                            & (POLLIN | POLLHUP | POLLERR))) {
                    int appended = append_pipe(&out_fd, &out, cap,
                                               &read_errno);
                    if (appended == 1) {
                        output_overflow = 1;
                    } else if (appended == 2) {
                        read_error = 1;
                    } else if (appended < 0) {
                        set_error(error, error_size,
                                  "cannot allocate captured stdout");
                        internal_error = 1;
                    }
                }
                if (!internal_error && !output_overflow && !read_error
                        && err_index >= 0
                        && (fds[err_index].revents
                            & (POLLIN | POLLHUP | POLLERR))) {
                    int appended = append_pipe(&err_fd, &err, cap,
                                               &read_errno);
                    if (appended == 1) {
                        output_overflow = 1;
                    } else if (appended == 2) {
                        read_error = 1;
                    } else if (appended < 0) {
                        set_error(error, error_size,
                                  "cannot allocate captured stderr");
                        internal_error = 1;
                    }
                }
                if (output_overflow || read_error || internal_error) {
                    if (!internal_error) {
                        terminate_process_group(child);
                        killed = 1;
                        kill_deadline = now_ms() + RUN_CHILD_POST_KILL_MS;
                    }
                    close_fd(&out_fd);
                    close_fd(&err_fd);
                    if (internal_error) {
                        break;
                    }
                }
            }
        }
        if (!reaped) {
            pid_t waited = waitpid(child, &status, WNOHANG);
            if (waited == child) {
                reaped = 1;
            } else if (waited < 0) {
                if (errno == EINTR) {
                    continue;
                }
                set_error(error, error_size, "waitpid failed: %s",
                          strerror(errno));
                internal_error = 1;
                break;
            }
        }
        if (!reaped || out_fd >= 0 || err_fd >= 0) {
            if (out_fd < 0 && err_fd < 0) {
                sleep_ms(REAP_SLEEP_MS);
            }
        }
    }

    if (internal_error) {
        if (!reaped) {
            int64_t grace;
            terminate_process_group(child);
            grace = now_ms() + RUN_CHILD_POST_KILL_MS;
            while (!reaped && now_ms() < grace) {
                pid_t waited = waitpid(child, &status, WNOHANG);
                if (waited == child) {
                    reaped = 1;
                } else if (waited < 0 && errno != EINTR) {
                    break;
                }
                if (!reaped) {
                    sleep_ms(REAP_SLEEP_MS);
                }
            }
        }
        close_fd(&out_fd);
        close_fd(&err_fd);
        close_fd(&exec_fd);
        buffer_free(&out);
        buffer_free(&err);
        return -1;
    }

#ifdef RUN_CHILD_TESTING
    if (run_child_test_report_mode == RUN_CHILD_TEST_REPORT_READ_ERROR) {
        close_fd(&exec_fd);
        exec_fd = open(".", O_RDONLY);
    }
#endif
    if (exec_fd >= 0) {
        int report_status = read_launch_report(exec_fd, &launch_stage,
                                               &launch_error, deadline);

        if (report_status < 0) {
            int saved_errno = errno;

            close_fd(&exec_fd);
            buffer_free(&out);
            buffer_free(&err);
            if (report_status == LAUNCH_REPORT_MALFORMED) {
                /* A descendant may still hold the report pipe; do not leave
                 * it behind after the launch protocol failed. */
                terminate_process_group(child);
                set_error(error, error_size, "malformed launch report");
            } else {
                set_error(error, error_size, "cannot read launch report: %s",
                          strerror(saved_errno));
            }
            return -1;
        }
        close_fd(&exec_fd);
    }
    close_fd(&out_fd);
    close_fd(&err_fd);

    if (WIFEXITED(status)) {
        result->exited = 1;
        result->exit_code = WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        result->signaled = 1;
        result->term_signal = WTERMSIG(status);
    }
    result->timed_out = timed_out;
    result->launch_stage = launch_stage;
    result->launch_error = launch_error;
    result->output_overflow = output_overflow;
    result->read_error = read_error;
    result->read_errno = read_errno;
    result->out_size = out.len;
    result->err_size = err.len;
    result->out = buffer_take(&out);
    result->err = buffer_take(&err);
    if (result->out == NULL || result->err == NULL) {
        buffer_free(&out);
        buffer_free(&err);
        run_child_result_free(result);
        set_error(error, error_size, "cannot allocate captured output");
        return -1;
    }
    return 0;
}

void run_child_result_free(RunChildResult *result)
{
    if (result == NULL) {
        return;
    }
    free(result->out);
    free(result->err);
    memset(result, 0, sizeof(*result));
}

void run_child_describe(const RunChildResult *result, char *text, size_t size)
{
    if (result->timed_out) {
        snprintf(text, size, "timed out");
    } else if (result->launch_stage == RUN_CHILD_LAUNCH_CHDIR) {
        snprintf(text, size, "cannot change directory: %s",
                 strerror(result->launch_error));
    } else if (result->launch_stage == RUN_CHILD_LAUNCH_ENV) {
        snprintf(text, size, "cannot set the environment: %s",
                 strerror(result->launch_error));
    } else if (result->launch_stage == RUN_CHILD_LAUNCH_EXEC) {
        snprintf(text, size, "cannot execute: %s",
                 strerror(result->launch_error));
    } else if (result->launch_stage == RUN_CHILD_LAUNCH_PGID) {
        snprintf(text, size, "cannot start process group: %s",
                 strerror(result->launch_error));
    } else if (result->launch_stage == RUN_CHILD_LAUNCH_REDIRECT) {
        snprintf(text, size, "cannot redirect output: %s",
                 strerror(result->launch_error));
    } else if (result->output_overflow) {
        snprintf(text, size, "captured output exceeded %zu bytes",
                 result->output_cap);
    } else if (result->read_error) {
        snprintf(text, size, "cannot read captured output: %s",
                 strerror(result->read_errno));
    } else if (result->signaled) {
        snprintf(text, size, "terminated by signal %d", result->term_signal);
    } else if (result->exited) {
        snprintf(text, size, "exit %d", result->exit_code);
    } else {
        snprintf(text, size, "unknown status");
    }
}
