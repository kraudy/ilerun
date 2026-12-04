/* Bounded streaming gzip child; see include/ppc_gz_child.h.
 *
 * Test/runtime support code only.  No zlib: the decoded stream comes from a
 * `gzip -dc` child through a pipe, and the child is always reaped.
 */
#define _GNU_SOURCE
#include "ppc_gz_child.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char carry[64];
    size_t carry_length;
    int sanitizer;
} StderrScan;

/* The child's launch report: written once on a setup/exec failure, never on
 * a successful exec (the write end is close-on-exec, so EOF is success). */
enum {
    GZ_LAUNCH_PGID = 1,
    GZ_LAUNCH_REDIRECT,
    GZ_LAUNCH_EXEC
};

typedef struct {
    int stage;
    int error;
} GzLaunchReport;

#ifdef PPC_GZ_TESTING
/* Test-only launch fault injection, compiled only into
 * tests/gz_child_test.c (-DPPC_GZ_TESTING).  The production helper has no
 * hooks and this block is not part of the public interface. */
int ppc_gz_test_child_setpgid_error;
int ppc_gz_test_parent_setpgid_error;
int ppc_gz_test_nonblock_error;
int ppc_gz_test_exec_error;
int ppc_gz_test_report_partial;
int ppc_gz_test_child_stall_ms;
#endif

static int fail(char *err, size_t err_size, const char *fmt, ...)
{
    va_list args;
    if (err != NULL && err_size != 0) {
        va_start(args, fmt);
        vsnprintf(err, err_size, fmt, args);
        va_end(args);
    }
    return -1;
}

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static double rusage_seconds(const struct rusage *usage)
{
    return (double)usage->ru_utime.tv_sec
         + (double)usage->ru_utime.tv_usec / 1e6
         + (double)usage->ru_stime.tv_sec
         + (double)usage->ru_stime.tv_usec / 1e6;
}

static void scan_reset(StderrScan *scan)
{
    scan->carry_length = 0;
    scan->sanitizer = 0;
}

/* Scan a stderr chunk with a small carry so a marker split across two reads
 * is still detected.  Every byte is scanned, in bounded slices, so a marker
 * that starts late in a 64 KiB read is not lost.  Only sanitizer markers are
 * retained; the text itself is not echoed (gzip's wording is
 * version-specific). */
static void scan_chunk(StderrScan *scan, const unsigned char *data,
                       size_t size)
{
    static const char *const markers[] = {
        "LeakSanitizer",
        "AddressSanitizer",
        "UndefinedBehaviorSanitizer",
        "runtime error",
        NULL
    };
    char window[64 + 4096 + 64];
    while (size != 0 && !scan->sanitizer) {
        size_t copy = size > 4096 ? 4096 : size;
        size_t used = scan->carry_length;
        if (used != 0) {
            memcpy(window, scan->carry, used);
        }
        memcpy(window + used, data, copy);
        used += copy;
        window[used] = '\0';
        for (size_t index = 0; markers[index] != NULL; index++) {
            if (strstr(window, markers[index]) != NULL) {
                scan->sanitizer = 1;
                return;
            }
        }
        if (used > 63) {
            memcpy(scan->carry, window + used - 63, 63);
            scan->carry_length = 63;
        } else {
            memcpy(scan->carry, window, used);
            scan->carry_length = used;
        }
        data += copy;
        size -= copy;
    }
}

static int set_nonblocking(int fd)
{
    int flags;
#ifdef PPC_GZ_TESTING
    if (ppc_gz_test_nonblock_error != 0) {
        errno = ppc_gz_test_nonblock_error;
        return -1;
    }
#endif
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    return 0;
}

/* The child writes the report with one small pipe-atomic write; EINTR is
 * retried so a delivered signal cannot turn a setup failure into a silent
 * exit.  The test hook shortens the report to exercise the parent's
 * truncated-report path. */
static void report_launch_error(int fd, int stage, int error)
{
    GzLaunchReport report;
    const char *bytes = (const char *)&report;
    size_t left = sizeof(report);

    report.stage = stage;
    report.error = error;
#ifdef PPC_GZ_TESTING
    if (ppc_gz_test_report_partial && left > 1) {
        left = 1;
    }
#endif
    while (left != 0) {
        ssize_t wrote = write(fd, bytes, left);
        if (wrote < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        bytes += wrote;
        left -= (size_t)wrote;
    }
}

static void sleep_milliseconds(long milliseconds)
{
    struct timespec delay;
    delay.tv_sec = milliseconds / 1000;
    delay.tv_nsec = (milliseconds % 1000) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
    }
}

static int kill_and_reap(pid_t child, int *status, struct rusage *usage)
{
    struct rusage local;
    long waited = 0;
    if (usage == NULL) {
        usage = &local;
    }
    if (kill(-child, SIGKILL) != 0) {
        (void)kill(child, SIGKILL);
    }
    while (waited < 2000) {
        pid_t reaped = wait4(child, status, WNOHANG, usage);
        if (reaped == child) {
            return 0;
        }
        if (reaped < 0 && errno != EINTR) {
            return -1;
        }
        sleep_milliseconds(1);
        waited++;
    }
    return -1;
}

/* Read the launch report under the decode deadline.  Returns 0 for a clean
 * exec (EOF before any report), 1 for a complete valid report and -1 on a
 * timeout, read error, truncated/partial report or malformed report.  The
 * caller closes the descriptor and reaps the child on every failure. */
static int read_exec_report(int fd, double deadline, const char *display,
                            int *stage, int *error,
                            char *err, size_t err_size)
{
    unsigned char bytes[sizeof(GzLaunchReport)];
    size_t have = 0;

    for (;;) {
        struct pollfd ready;
        double remaining;
        int slice;
        int status;
        ssize_t got;

        if (have < sizeof(bytes)) {
            remaining = deadline - now_seconds();
            if (remaining <= 0.0) {
                return fail(err, err_size, "%s: gzip launch timed out",
                            display);
            }
            slice = remaining > 0.25 ? 250
                : (int)(remaining * 1000.0) + 1;
            ready.fd = fd;
            ready.events = POLLIN;
            ready.revents = 0;
            status = poll(&ready, 1, slice);
            if (status < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return fail(err, err_size,
                            "gz-child: %s: gzip exec check failed: %s",
                            display, strerror(errno));
            }
            if (status == 0) {
                continue;
            }
            if ((ready.revents & POLLNVAL) != 0) {
                errno = EBADF;
                return fail(err, err_size,
                            "gz-child: %s: gzip exec check failed: %s",
                            display, strerror(errno));
            }
        }
        do {
            got = read(fd, bytes + have, sizeof(bytes) - have);
        } while (got < 0 && errno == EINTR);
        if (got < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return fail(err, err_size,
                        "gz-child: %s: gzip exec check failed: %s",
                        display, strerror(errno));
        }
        if (got == 0) {
            if (have == 0) {
                return 0;
            }
            return fail(err, err_size,
                        "%s: gzip exec report was truncated", display);
        }
        have += (size_t)got;
        if (have == sizeof(bytes)) {
            GzLaunchReport report;
            int extra = 0;

            do {
                got = read(fd, &extra, 1);
            } while (got < 0 && errno == EINTR);
            if (got > 0) {
                return fail(err, err_size,
                            "%s: gzip exec report was malformed", display);
            }
            if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                return fail(err, err_size,
                            "gz-child: %s: gzip exec check failed: %s",
                            display, strerror(errno));
            }
            memcpy(&report, bytes, sizeof(report));
            if (report.stage < GZ_LAUNCH_PGID
                    || report.stage > GZ_LAUNCH_EXEC
                    || report.error < 0) {
                return fail(err, err_size,
                            "%s: gzip exec report was malformed", display);
            }
            *stage = report.stage;
            *error = report.error;
            return 1;
        }
    }
}

static int run_gzip(int input, const char *display,
                    PpcGzChildSink sink, void *sink_context,
                    double timeout, int reject_sanitizer,
                    PpcGzChildStats *stats, char *err, size_t err_size)
{
    int out_pipe[2];
    int err_pipe[2];
    int exec_pipe[2];
    pid_t child;
    int status = 0;
    int out_fd;
    int err_fd;
    int exec_fd;
    int reaped = 0;
    int timed_out = 0;
    int read_failed = 0;
    int saved_error = 0;
    double deadline;
    double started;
    struct rusage child_usage;
    StderrScan scan;
    unsigned char buffer[65536];

    if (pipe2(out_pipe, O_CLOEXEC) != 0) {
        int saved = errno;
        close(input);
        return fail(err, err_size, "gz-child: pipe failed: %s",
                    strerror(saved));
    }
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        int saved = errno;
        close(input);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return fail(err, err_size, "gz-child: pipe failed: %s",
                    strerror(saved));
    }
    if (pipe2(exec_pipe, O_CLOEXEC) != 0) {
        int saved = errno;
        close(input);
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        return fail(err, err_size, "gz-child: pipe failed: %s",
                    strerror(saved));
    }
    memset(&child_usage, 0, sizeof(child_usage));
    started = now_seconds();
    child = fork();
    if (child < 0) {
        int saved = errno;
        close(input);
        close(out_pipe[0]);
        close(out_pipe[1]);
        close(err_pipe[0]);
        close(err_pipe[1]);
        close(exec_pipe[0]);
        close(exec_pipe[1]);
        return fail(err, err_size, "gz-child: fork failed: %s",
                    strerror(saved));
    }
    if (child == 0) {
        int child_error = 0;
#ifdef PPC_GZ_TESTING
        if (ppc_gz_test_child_stall_ms > 0) {
            sleep_milliseconds(ppc_gz_test_child_stall_ms);
        }
        child_error = ppc_gz_test_child_setpgid_error;
#endif
        if (child_error != 0 || setpgid(0, 0) != 0) {
            if (child_error == 0) {
                child_error = errno;
            }
            report_launch_error(exec_pipe[1], GZ_LAUNCH_PGID, child_error);
            _exit(127);
        }
        if (dup2(input, STDIN_FILENO) < 0
                || dup2(out_pipe[1], STDOUT_FILENO) < 0
                || dup2(err_pipe[1], STDERR_FILENO) < 0) {
            child_error = errno;
            report_launch_error(exec_pipe[1], GZ_LAUNCH_REDIRECT,
                                child_error);
            _exit(127);
        }
        close(out_pipe[0]);
        close(err_pipe[0]);
        close(exec_pipe[0]);
#ifdef PPC_GZ_TESTING
        if (ppc_gz_test_exec_error != 0) {
            report_launch_error(exec_pipe[1], GZ_LAUNCH_EXEC,
                                ppc_gz_test_exec_error);
            _exit(127);
        }
#endif
        execlp("gzip", "gzip", "-dc", (char *)NULL);
        child_error = errno;
        report_launch_error(exec_pipe[1], GZ_LAUNCH_EXEC, child_error);
        _exit(127);
    }
    close(input);
    close(out_pipe[1]);
    close(err_pipe[1]);
    close(exec_pipe[1]);
    out_fd = out_pipe[0];
    err_fd = err_pipe[0];
    exec_fd = exec_pipe[0];
    deadline = started + timeout;
    {
        int pgid_error = 0;
#ifdef PPC_GZ_TESTING
        pgid_error = ppc_gz_test_parent_setpgid_error;
#endif
        if (pgid_error == 0 && setpgid(child, child) != 0) {
            pgid_error = errno;
            /* The child does the same before exec: EACCES means it already
             * exec'd, ESRCH that it is already gone.  Any other failure
             * leaves the deadline unable to reach the child's descendants. */
            if (pgid_error == EACCES || pgid_error == ESRCH) {
                pgid_error = 0;
            }
        }
        if (pgid_error != 0) {
            close(out_fd);
            close(err_fd);
            close(exec_fd);
            if (kill_and_reap(child, &status, &child_usage) != 0) {
                return fail(err, err_size,
                            "%s: gzip child did not exit after SIGKILL",
                            display);
            }
            return fail(err, err_size,
                        "gz-child: %s: cannot set gzip process group: %s",
                        display, strerror(pgid_error));
        }
    }
    if (set_nonblocking(out_fd) != 0 || set_nonblocking(err_fd) != 0
            || set_nonblocking(exec_fd) != 0) {
        int saved = errno;
        close(out_fd);
        close(err_fd);
        close(exec_fd);
        if (kill_and_reap(child, &status, &child_usage) != 0) {
            return fail(err, err_size,
                        "%s: gzip child did not exit after SIGKILL", display);
        }
        return fail(err, err_size,
                    "gz-child: %s: cannot set pipe nonblocking: %s",
                    display, strerror(saved));
    }
    {
        int launch_stage = 0;
        int launch_error = 0;
        int report = read_exec_report(exec_fd, deadline, display,
                                      &launch_stage, &launch_error,
                                      err, err_size);
        close(exec_fd);
        if (report < 0) {
            close(out_fd);
            close(err_fd);
            if (kill_and_reap(child, &status, &child_usage) != 0) {
                return fail(err, err_size,
                            "%s: gzip child did not exit after SIGKILL",
                            display);
            }
            return -1;
        }
        if (report > 0) {
            close(out_fd);
            close(err_fd);
            if (kill_and_reap(child, &status, &child_usage) != 0) {
                return fail(err, err_size,
                            "%s: gzip child did not exit after SIGKILL",
                            display);
            }
            if (launch_stage == GZ_LAUNCH_PGID) {
                return fail(err, err_size,
                            "%s: gzip process-group setup failed: %s",
                            display, strerror(launch_error));
            }
            if (launch_stage == GZ_LAUNCH_REDIRECT) {
                return fail(err, err_size,
                            "%s: gzip output setup failed: %s",
                            display, strerror(launch_error));
            }
            return fail(err, err_size, "%s: gzip exec failed: %s", display,
                        strerror(launch_error));
        }
    }
    scan_reset(&scan);
    while (out_fd >= 0 || err_fd >= 0) {
        struct pollfd fds[2];
        int count = 0;
        int index_out = -1;
        int index_err = -1;
        double remaining = deadline - now_seconds();
        int slice;
        int ready;
        if (remaining <= 0.0) {
            timed_out = 1;
            break;
        }
        slice = remaining > 0.25 ? 250 : (int)(remaining * 1000.0) + 1;
        if (out_fd >= 0) {
            fds[count].fd = out_fd;
            fds[count].events = POLLIN;
            fds[count].revents = 0;
            index_out = count++;
        }
        if (err_fd >= 0) {
            fds[count].fd = err_fd;
            fds[count].events = POLLIN;
            fds[count].revents = 0;
            index_err = count++;
        }
        ready = poll(fds, (nfds_t)count, slice);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            read_failed = 1;
            saved_error = errno;
            break;
        }
        if (ready == 0) {
            continue;
        }
        for (int which = 0; which < count; which++) {
            int fd = fds[which].fd;
            ssize_t got;
            if (fds[which].revents == 0) {
                continue;
            }
            got = read(fd, buffer, sizeof(buffer));
            if (got < 0) {
                if (errno == EINTR || errno == EAGAIN
                        || errno == EWOULDBLOCK) {
                    continue;
                }
                read_failed = 1;
                saved_error = errno;
                break;
            }
            if (got == 0) {
                close(fd);
                if (which == index_out) {
                    out_fd = -1;
                } else if (which == index_err) {
                    err_fd = -1;
                }
                continue;
            }
            if (which == index_out) {
                if (sink(sink_context, buffer, (size_t)got, err,
                         err_size) != 0) {
                    read_failed = 1;
                    saved_error = EIO;
                    break;
                }
                stats->bytes_out += (unsigned long long)got;
            } else if (which == index_err) {
                scan_chunk(&scan, buffer, (size_t)got);
            }
        }
        if (read_failed) {
            break;
        }
    }
    if (out_fd >= 0) {
        close(out_fd);
    }
    if (err_fd >= 0) {
        close(err_fd);
    }
    if (!read_failed && !timed_out) {
        for (;;) {
            pid_t result = wait4(child, &status, WNOHANG, &child_usage);
            if (result == child) {
                reaped = 1;
                break;
            }
            if (result < 0 && errno != EINTR) {
                read_failed = 1;
                saved_error = errno;
                break;
            }
            if (now_seconds() >= deadline) {
                timed_out = 1;
                break;
            }
            sleep_milliseconds(1);
        }
    }
    if (!reaped) {
        if (kill_and_reap(child, &status, &child_usage) != 0) {
            return fail(err, err_size,
                        "gz-child: %s: gzip child did not exit after SIGKILL",
                        display);
        }
        reaped = 1;
    }
    stats->children++;
    /* Wall time of the whole decode call: draining, sink writes, hashing and
     * reaping.  This is decode elapsed, not just gzip's own runtime. */
    stats->wait_seconds += now_seconds() - started;
    /* Per-child wait4 rusage, never the parent's cumulative
     * RUSAGE_CHILDREN maxima. */
    stats->child_cpu_seconds += rusage_seconds(&child_usage);
    if (child_usage.ru_maxrss > stats->child_maxrss_kb) {
        stats->child_maxrss_kb = child_usage.ru_maxrss;
    }
    if (timed_out) {
        return fail(err, err_size, "%s: gzip timed out", display);
    }
    if (read_failed) {
        if (err != NULL && err_size != 0 && err[0] != '\0') {
            return -1;
        }
        return fail(err, err_size, "gz-child: %s: gzip read failed: %s",
                    display, strerror(saved_error));
    }
    if (reject_sanitizer && scan.sanitizer) {
        return fail(err, err_size,
                    "%s: gzip stderr reports a sanitizer failure", display);
    }
    if (WIFSIGNALED(status)) {
        return fail(err, err_size, "%s: gzip killed by signal %d", display,
                    WTERMSIG(status));
    }
    if (!WIFEXITED(status)) {
        return fail(err, err_size, "%s: gzip did not exit normally", display);
    }
    if (WEXITSTATUS(status) != 0) {
        return fail(err, err_size, "%s: gzip failed: exit status %d", display,
                    WEXITSTATUS(status));
    }
    return 0;
}

int ppc_gz_decode_file(const char *path, const PpcGzChildOptions *options,
                       PpcGzChildSink sink, void *sink_context,
                       PpcGzChildStats *stats, char *error,
                       size_t error_size)
{
    struct stat status;
    const char *display = path;
    double timeout = PPC_GZ_CHILD_DEFAULT_TIMEOUT;
    int reject_sanitizer = 1;
    int input;
    if (path == NULL || sink == NULL) {
        return fail(error, error_size,
                    "gz-child: missing path or sink");
    }
    if (options != NULL) {
        if (options->display != NULL) {
            display = options->display;
        }
        if (options->timeout_seconds > 0.0) {
            timeout = options->timeout_seconds;
        }
        reject_sanitizer = options->reject_sanitizer;
    }
    for (;;) {
        input = open(path, O_RDONLY | O_CLOEXEC);
        if (input >= 0) {
            break;
        }
        if (errno != EINTR) {
            return fail(error, error_size, "gz-child: %s: cannot open: %s",
                        path, strerror(errno));
        }
    }
    if (fstat(input, &status) != 0) {
        int saved = errno;
        close(input);
        return fail(error, error_size, "gz-child: %s: cannot stat: %s",
                    path, strerror(saved));
    }
    if (!S_ISREG(status.st_mode)) {
        close(input);
        return fail(error, error_size,
                    "gz-child: %s: not a regular file", path);
    }
    if (status.st_size == 0) {
        /* gzip.decompress(b"") is b""; gzip -dc rejects empty input. */
        close(input);
        return 0;
    }
    return run_gzip(input, display, sink, sink_context, timeout,
                    reject_sanitizer, stats, error, error_size);
}

int ppc_gz_fd_sink(void *context, const unsigned char *data, size_t size,
                   char *error, size_t error_size)
{
    PpcGzFdSink *sink = context;
    size_t used = 0;
    while (used < size) {
        ssize_t count = write(sink->fd, data + used, size - used);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(error, error_size, "gz-child: write failed: %s",
                        strerror(errno));
        }
        used += (size_t)count;
    }
    return 0;
}

int ppc_gz_decode_to_fd(const char *path, const PpcGzChildOptions *options,
                        int fd, PpcGzChildStats *stats, char *error,
                        size_t error_size)
{
    PpcGzFdSink sink;
    sink.fd = fd;
    return ppc_gz_decode_file(path, options, ppc_gz_fd_sink, &sink, stats,
                              error, error_size);
}
