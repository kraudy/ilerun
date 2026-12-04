/* LD_PRELOAD read-open logger for the task-89 audit proof.
 *
 * Test/support code only.  It interposes fopen()/fopen64() and appends
 * every read-mode path to PPC_OPENLOG.  The audit test runs ppcrun --obj
 * under this shim and fails if an image-*, state-* or trace-* file is
 * opened; a fixture-mode control proves the shim sees those files.
 *
 * A logging failure (cannot open the log, allocation failure, short or
 * failed write, close failure) must never lose a record silently: the
 * shim terminates the traced process with LOG_FAIL_STATUS.  The audit
 * requires that exact status for its log-open and log-write failure cases
 * and treats it as a failure anywhere else.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Distinct from ppcrun's 0/1/2 so a lost log can never look like a normal
 * rejection or a successful run.  Keep in sync with tests/obj_audit.c.
 * The self-test rebuilds this shim with -DLOG_FAIL_STATUS=0 to prove the
 * audit rejects a logger that loses a record but still exits normally. */
#ifndef LOG_FAIL_STATUS
#define LOG_FAIL_STATUS 86
#endif

static int logging;

static int write_all(int fd, const char *data, size_t length)
{
    size_t done = 0;
    while (done < length) {
        ssize_t written = write(fd, data + done, length - done);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (written == 0) {
            return -1;
        }
        done += (size_t)written;
    }
    return 0;
}

/* Attempt an error record, then terminate with the audit-visible status.
 * A failed error write is itself fatal; there is no channel left, so only
 * the exit status remains. */
static void log_error(int fd, const char *reason)
{
    char line[128];
    int length = snprintf(line, sizeof(line), "E %s\n", reason);
    if (fd >= 0 && length > 0 && (size_t)length < sizeof(line)) {
        (void)write_all(fd, line, (size_t)length);
    }
    _exit(LOG_FAIL_STATUS);
}

static void log_read(const char *path)
{
    const char *out;
    char *line;
    int length;
    int filled;
    int fd;
    if (logging || path == NULL) {
        return;
    }
    out = getenv("PPC_OPENLOG");
    if (out == NULL || out[0] == '\0') {
        return;
    }
    logging = 1;
    fd = (int)syscall(SYS_openat, AT_FDCWD, out,
                      O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        log_error(-1, "open-failed");
    }
    length = snprintf(NULL, 0, "R %s\n", path);
    if (length < 0) {
        log_error(fd, "format-error");
    }
    line = malloc((size_t)length + 1);
    if (line == NULL) {
        log_error(fd, "out-of-memory");
    }
    filled = snprintf(line, (size_t)length + 1, "R %s\n", path);
    if (filled != length) {
        free(line);
        log_error(fd, "format-error");
    }
    if (write_all(fd, line, (size_t)length) != 0) {
        free(line);
        log_error(fd, "write-failed");
    }
    free(line);
    if (close(fd) != 0) {
        log_error(-1, "close-failed");
    }
    logging = 0;
}

FILE *fopen(const char *path, const char *mode)
{
    static FILE *(*real)(const char *, const char *);
    if (real == NULL) {
        real = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT,
                                                           "fopen");
    }
    if (mode != NULL && mode[0] == 'r') {
        log_read(path);
    }
    return real(path, mode);
}

FILE *fopen64(const char *path, const char *mode)
{
    static FILE *(*real)(const char *, const char *);
    if (real == NULL) {
        real = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT,
                                                           "fopen64");
    }
    if (mode != NULL && mode[0] == 'r') {
        log_read(path);
    }
    return real(path, mode);
}
