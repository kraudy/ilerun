/* Bounded streaming gzip child (task 111).
 *
 * Runs `gzip -dc` as a child with no shell, feeds it the packed file on
 * stdin, drains stdout and stderr concurrently, and delivers decoded bytes
 * to a sink callback in order.  The deadline is enforced until the child is
 * reaped; on expiry or a sink failure the whole process group is killed with
 * SIGKILL and waited for.  A missing gzip, a launch/read/write error, a
 * signal, a nonzero status or sanitizer text on child stderr is a failure.
 *
 * This module is deliberately independent of the JSON/SHA/image code so any
 * C driver can decode gzip goldens with the same bounded behavior.
 */
#ifndef PPC_GZ_CHILD_H
#define PPC_GZ_CHILD_H

#include <stddef.h>
#include <stdint.h>

#define PPC_GZ_CHILD_DEFAULT_TIMEOUT 120.0

typedef struct {
    unsigned long long children;   /* gzip children started */
    unsigned long long bytes_out;  /* decoded bytes delivered to the sink */
    double wait_seconds;           /* decode elapsed: drain, sink and reap */
    double child_cpu_seconds;      /* sum of per-child wait4 user+system */
    long child_maxrss_kb;          /* largest per-child wait4 ru_maxrss */
} PpcGzChildStats;

/* Consume one decoded chunk.  Return 0 to continue; nonzero aborts the
 * decode.  On failure fill error/error_size; the helper returns that text. */
typedef int (*PpcGzChildSink)(void *context, const unsigned char *data,
                              size_t size, char *error, size_t error_size);

typedef struct {
    const char *display;      /* path used in diagnostics; NULL uses path */
    double timeout_seconds;   /* <= 0 selects PPC_GZ_CHILD_DEFAULT_TIMEOUT */
    int reject_sanitizer;     /* nonzero rejects sanitizer stderr text */
} PpcGzChildOptions;

/* Decode one packed gzip file into sink.
 *
 * *stats accumulates across calls (zero it once before the first call).
 * An empty file decodes to empty output without starting the child, which
 * matches gzip.decompress(b""); gzip -dc itself rejects empty input.
 * Returns 0 on success; -1 on any failure with one diagnostic in error.
 */
int ppc_gz_decode_file(const char *path, const PpcGzChildOptions *options,
                       PpcGzChildSink sink, void *sink_context,
                       PpcGzChildStats *stats, char *error,
                       size_t error_size);

/* Convenience sink: write decoded bytes to fd. */
typedef struct {
    int fd;
} PpcGzFdSink;

int ppc_gz_fd_sink(void *context, const unsigned char *data, size_t size,
                   char *error, size_t error_size);

/* Decode one packed gzip file directly to an already-open fd. */
int ppc_gz_decode_to_fd(const char *path, const PpcGzChildOptions *options,
                        int fd, PpcGzChildStats *stats, char *error,
                        size_t error_size);

#endif /* PPC_GZ_CHILD_H */
