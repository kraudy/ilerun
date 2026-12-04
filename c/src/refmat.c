/* refmat: materialize the committed gzip reference fixtures into a raw tree.
 *
 * C replacement for tools/materialize_reference.py.  It reads INDEX.json,
 * then for every object reads manifest.json and for every manifest file uses
 * the raw file when one is present, otherwise the packed gzip file (the
 * manifest "packed" name or "<name>.gz").  Packed size/sha256 metadata is
 * checked when present, the gzip stream is decoded through a `gzip -dc`
 * child, and the decoded size/sha256 are checked while streaming into a
 * temporary file; the temporary is renamed only after every check passes.
 *
 * Parity with the Python materializer:
 *   - identical successful trees, raw-file precedence and optional loader
 *     copies (LOADER_FILES below);
 *   - the same summary line on stdout;
 *   - the same diagnostics for missing packed files, packed metadata,
 *     decoded size/hash mismatches (line text without a prefix);
 *   - an empty packed file decodes to empty output without starting gzip,
 *     matching gzip.decompress(b"") (gzip -dc itself rejects empty input;
 *     the Python and C results still agree).
 *
 * Defined C equivalents for Python traceback-only failures: every other
 * failure prints one line `refmat: ...` to stderr and exits 1.  JSON parse
 * errors are `refmat: PATH: invalid JSON: ...`; gzip failures are
 * `DISPLAY: gzip failed: exit status N`, `DISPLAY: gzip killed by signal N`,
 * `DISPLAY: gzip timed out`, `DISPLAY: gzip exec failed: ...`,
 * `DISPLAY: gzip launch timed out`, `DISPLAY: gzip exec report was
 * truncated/malformed`, `DISPLAY: gzip process-group setup failed: ...`,
 * `DISPLAY: gzip output setup failed: ...`, `gz-child: DISPLAY: cannot set
 * gzip process group: ...` or `gz-child: DISPLAY: cannot set pipe
 * nonblocking: ...`; a child
 * stderr containing sanitizer text is rejected even when the child exits 0
 * (`DISPLAY: gzip stderr reports a sanitizer failure`).
 *
 * Competing materializers are serialized with flock() on the output
 * directory.  The make stamp is published by the Makefile only after this
 * program exits 0.  REFMAT_STATS=1 prints parent/child cost counters on
 * stderr; REFMAT_TIMEOUT overrides the 120 s gzip deadline.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "ppc_gz_child.h"
#include "ppc_json.h"
#include "ppc_sha256.h"

/* Non-manifest per-object loader inputs (tools/reference_common.py). */
static const char *const LOADER_FILES[] = {
    "setup.json",
    "setup.sha256",
    "init-object.json",
    NULL
};

typedef struct {
    unsigned long long files;
    unsigned long long bytes;
    PpcGzChildStats gzip;
} RefmatStats;

static RefmatStats stats;
static unsigned long long temp_serial;
static double parent_started;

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

static void *xmalloc(size_t size)
{
    void *ptr = malloc(size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "refmat: out of memory\n");
        exit(1);
    }
    return ptr;
}

static char *xstrdup(const char *text)
{
    size_t length = strlen(text) + 1;
    char *copy = xmalloc(length);
    memcpy(copy, text, length);
    return copy;
}

static char *path_join(const char *left, const char *right)
{
    size_t length = strlen(left) + strlen(right) + 2;
    char *path = xmalloc(length);
    snprintf(path, length, "%s/%s", left, right);
    return path;
}

static int read_all(int fd, void *buffer, size_t size, size_t *got,
                    char *err, size_t err_size)
{
    unsigned char *cursor = buffer;
    size_t used = 0;
    while (used < size) {
        ssize_t count = read(fd, cursor + used, size - used);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(err, err_size, "read failed: %s", strerror(errno));
        }
        if (count == 0) {
            break;
        }
        used += (size_t)count;
    }
    *got = used;
    return 0;
}

static int write_all(int fd, const unsigned char *data, size_t size,
                     char *err, size_t err_size)
{
    size_t used = 0;
    while (used < size) {
        ssize_t count = write(fd, data + used, size - used);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(err, err_size, "write failed: %s", strerror(errno));
        }
        used += (size_t)count;
    }
    return 0;
}

/* JSON documents (INDEX.json and the manifests) are the only whole-file
 * reads; every decoded file is streamed. */
static int read_json_file(const char *path, Json **out, char *err,
                          size_t err_size)
{
    struct stat status;
    char *text;
    size_t got;
    Json *value;
    char json_error[256];
    int input;
    for (;;) {
        input = open(path, O_RDONLY | O_CLOEXEC);
        if (input >= 0) {
            break;
        }
        if (errno != EINTR) {
            return fail(err, err_size, "refmat: %s: cannot open: %s", path,
                        strerror(errno));
        }
    }
    if (fstat(input, &status) != 0) {
        int saved = errno;
        close(input);
        return fail(err, err_size, "refmat: %s: cannot size: %s", path,
                    strerror(saved));
    }
    if (status.st_size < 0 || (uintmax_t)status.st_size > SIZE_MAX - 1) {
        close(input);
        return fail(err, err_size, "refmat: %s: file is too large", path);
    }
    text = xmalloc((size_t)status.st_size + 1);
    if (read_all(input, text, (size_t)status.st_size, &got, err, err_size)
            != 0) {
        free(text);
        close(input);
        return -1;
    }
    close(input);
    if (got != (size_t)status.st_size) {
        free(text);
        return fail(err, err_size, "refmat: %s: short read", path);
    }
    text[status.st_size] = '\0';
    json_error[0] = '\0';
    value = json_parse(text, (size_t)status.st_size, json_error,
                       sizeof(json_error));
    free(text);
    if (value == NULL) {
        return fail(err, err_size, "refmat: %s: invalid JSON: %s", path,
                    json_error);
    }
    *out = value;
    return 0;
}

static int is_regular_file(const char *path)
{
    struct stat status;
    return stat(path, &status) == 0 && S_ISREG(status.st_mode);
}

static int is_directory(const char *path)
{
    struct stat status;
    return stat(path, &status) == 0 && S_ISDIR(status.st_mode);
}

static int make_directory(const char *path, char *err, size_t err_size)
{
    if (mkdir(path, 0777) == 0 || errno == EEXIST) {
        if (is_directory(path)) {
            return 0;
        }
        return fail(err, err_size, "refmat: %s: not a directory", path);
    }
    return fail(err, err_size, "refmat: %s: cannot create directory: %s",
                path, strerror(errno));
}

static int mkdir_p(const char *path, char *err, size_t err_size)
{
    char *copy = xstrdup(path);
    size_t length = strlen(copy);
    char *cursor;
    int result = 0;
    while (length > 1 && copy[length - 1] == '/') {
        copy[--length] = '\0';
    }
    for (cursor = copy + 1; *cursor != '\0'; cursor++) {
        if (*cursor != '/') {
            continue;
        }
        *cursor = '\0';
        if (copy[0] != '\0' && make_directory(copy, err, err_size) != 0) {
            result = -1;
            goto done;
        }
        *cursor = '/';
    }
    if (copy[0] != '\0' && make_directory(copy, err, err_size) != 0) {
        result = -1;
    }
done:
    free(copy);
    return result;
}

typedef struct {
    char *temp_path;
    int fd;
    Sha256 sha;
    uint64_t written;
} AtomicFile;

static void atomic_init(AtomicFile *file)
{
    memset(file, 0, sizeof(*file));
    file->fd = -1;
}

static int atomic_open(AtomicFile *file, const char *directory,
                       char *err, size_t err_size)
{
    size_t length = strlen(directory) + 64;
    file->temp_path = xmalloc(length);
    snprintf(file->temp_path, length, "%s/.refmat-tmp-%ld-%llu", directory,
             (long)getpid(), temp_serial++);
    file->fd = open(file->temp_path,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
    if (file->fd < 0) {
        int saved = errno;
        free(file->temp_path);
        file->temp_path = NULL;
        return fail(err, err_size,
                    "refmat: %s: cannot create temporary file: %s",
                    directory, strerror(saved));
    }
    sha256_init(&file->sha);
    file->written = 0;
    return 0;
}

static int atomic_write(AtomicFile *file, const unsigned char *data,
                        size_t size, char *err, size_t err_size)
{
    if (write_all(file->fd, data, size, err, err_size) != 0) {
        return -1;
    }
    sha256_update(&file->sha, data, size);
    file->written += size;
    return 0;
}

static void atomic_abort(AtomicFile *file)
{
    if (file->fd >= 0) {
        close(file->fd);
        file->fd = -1;
    }
    if (file->temp_path != NULL) {
        unlink(file->temp_path);
        free(file->temp_path);
        file->temp_path = NULL;
    }
}

/* Validate the decoded size/hash and only then publish the file. */
static int atomic_commit(AtomicFile *file, int64_t expected_size,
                         const char *expected_sha, const char *display,
                         const char *target, char *err, size_t err_size)
{
    unsigned char digest[32];
    char hex[65];
    int saved;
    sha256_final(&file->sha, digest);
    for (size_t index = 0; index < 32; index++) {
        snprintf(hex + index * 2, 3, "%02x", digest[index]);
    }
    if (close(file->fd) != 0) {
        saved = errno;
        file->fd = -1;
        atomic_abort(file);
        return fail(err, err_size, "refmat: %s: close failed: %s", target,
                    strerror(saved));
    }
    file->fd = -1;
    if (expected_size >= 0 && file->written != (uint64_t)expected_size) {
        atomic_abort(file);
        return fail(err, err_size, "%s: decoded size mismatch", display);
    }
    if (expected_sha != NULL && strcmp(hex, expected_sha) != 0) {
        atomic_abort(file);
        return fail(err, err_size, "%s: decoded sha256 mismatch", display);
    }
    if (rename(file->temp_path, target) != 0) {
        saved = errno;
        atomic_abort(file);
        return fail(err, err_size,
                    "refmat: %s: cannot rename temporary file: %s", target,
                    strerror(saved));
    }
    free(file->temp_path);
    file->temp_path = NULL;
    return 0;
}

/* Copy a regular file through the same temporary/rename path. */
static int copy_file(const char *source, const char *target_directory,
                     const char *target, char *err, size_t err_size)
{
    unsigned char buffer[65536];
    AtomicFile file;
    int input;
    for (;;) {
        input = open(source, O_RDONLY | O_CLOEXEC);
        if (input >= 0) {
            break;
        }
        if (errno != EINTR) {
            return fail(err, err_size, "refmat: %s: cannot open: %s",
                        source, strerror(errno));
        }
    }
    atomic_init(&file);
    if (atomic_open(&file, target_directory, err, err_size) != 0) {
        close(input);
        return -1;
    }
    for (;;) {
        ssize_t count = read(input, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            fail(err, err_size, "refmat: %s: read failed: %s", source,
                 strerror(errno));
            close(input);
            atomic_abort(&file);
            return -1;
        }
        if (count == 0) {
            break;
        }
        if (atomic_write(&file, buffer, (size_t)count, err, err_size) != 0) {
            close(input);
            atomic_abort(&file);
            return -1;
        }
    }
    close(input);
    return atomic_commit(&file, -1, NULL, source, target, err, err_size);
}

static int hash_file(const char *path, char hex[65], char *err,
                     size_t err_size)
{
    unsigned char buffer[65536];
    unsigned char digest[32];
    Sha256 sha;
    int input;
    for (;;) {
        input = open(path, O_RDONLY | O_CLOEXEC);
        if (input >= 0) {
            break;
        }
        if (errno != EINTR) {
            return fail(err, err_size, "refmat: %s: cannot open: %s", path,
                        strerror(errno));
        }
    }
    sha256_init(&sha);
    for (;;) {
        ssize_t count = read(input, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            fail(err, err_size, "refmat: %s: read failed: %s", path,
                 strerror(errno));
            close(input);
            return -1;
        }
        if (count == 0) {
            break;
        }
        sha256_update(&sha, buffer, (size_t)count);
    }
    close(input);
    sha256_final(&sha, digest);
    for (size_t index = 0; index < 32; index++) {
        snprintf(hex + index * 2, 3, "%02x", digest[index]);
    }
    return 0;
}

/* ---- gzip child -------------------------------------------------------- */

static double timeout_seconds(void)
{
    const char *text = getenv("REFMAT_TIMEOUT");
    char *end = NULL;
    double value;
    if (text == NULL || text[0] == '\0') {
        return 120.0;
    }
    errno = 0;
    value = strtod(text, &end);
    if (errno != 0 || end == text || *end != '\0' || !(value > 0.0)
            || value > 86400.0) {
        return 120.0;
    }
    return value;
}

static int atomic_sink(void *context, const unsigned char *data, size_t size,
                       char *err, size_t err_size)
{
    return atomic_write((AtomicFile *)context, data, size, err, err_size);
}

/* ---- materializer ------------------------------------------------------ */

static int decode_packed(const char *packed, const char *name,
                         int64_t expected_size, const char *expected_sha,
                         const char *target_directory, const char *target,
                         char *err, size_t err_size)
{
    struct stat status;
    AtomicFile file;
    PpcGzChildOptions options;
    int result;
    if (stat(packed, &status) != 0 || !S_ISREG(status.st_mode)) {
        return fail(err, err_size, "missing %s", packed);
    }
    atomic_init(&file);
    if (atomic_open(&file, target_directory, err, err_size) != 0) {
        return -1;
    }
    options.display = packed;
    options.timeout_seconds = timeout_seconds();
    options.reject_sanitizer = 1;
    result = ppc_gz_decode_file(packed, &options, atomic_sink, &file,
                                &stats.gzip, err, err_size);
    if (result != 0) {
        atomic_abort(&file);
        return -1;
    }
    return atomic_commit(&file, expected_size, expected_sha, name, target, err,
                         err_size);
}

static int decode_raw(const char *raw, const char *name,
                      int64_t expected_size, const char *expected_sha,
                      const char *target_directory, const char *target,
                      char *err, size_t err_size)
{
    unsigned char buffer[65536];
    AtomicFile file;
    int input = -1;
    for (;;) {
        input = open(raw, O_RDONLY | O_CLOEXEC);
        if (input >= 0) {
            break;
        }
        if (errno != EINTR) {
            return fail(err, err_size, "refmat: %s: cannot open: %s", raw,
                        strerror(errno));
        }
    }
    atomic_init(&file);
    if (atomic_open(&file, target_directory, err, err_size) != 0) {
        close(input);
        return -1;
    }
    for (;;) {
        ssize_t count = read(input, buffer, sizeof(buffer));
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            fail(err, err_size, "refmat: %s: read failed: %s", raw,
                 strerror(errno));
            close(input);
            atomic_abort(&file);
            return -1;
        }
        if (count == 0) {
            break;
        }
        if (atomic_write(&file, buffer, (size_t)count, err, err_size) != 0) {
            close(input);
            atomic_abort(&file);
            return -1;
        }
    }
    close(input);
    return atomic_commit(&file, expected_size, expected_sha, name, target, err,
                         err_size);
}

static int materialize_object(const char *source, const char *target,
                              char *err, size_t err_size)
{
    char *manifest_path = path_join(source, "manifest.json");
    Json *manifest = NULL;
    Json *files;
    int result = -1;
    if (read_json_file(manifest_path, &manifest, err, err_size) != 0) {
        free(manifest_path);
        return -1;
    }
    files = json_object_get(manifest, "files");
    if (json_type(files) != JSON_ARRAY) {
        fail(err, err_size, "refmat: %s: bad manifest: missing files array",
             manifest_path);
        goto done;
    }
    if (mkdir_p(target, err, err_size) != 0) {
        goto done;
    }
    for (size_t index = 0; index < json_array_size(files); index++) {
        Json *item = json_array_get(files, index);
        const char *name = json_object_string(item, "name", NULL);
        const char *sha = json_object_string(item, "sha256", NULL);
        int64_t size = json_object_number(item, "size", -1);
        const char *packed_name;
        char *raw_path;
        char *packed_path = NULL;
        char *target_path;
        Json *packed_size_value;
        Json *packed_sha_value;
        if (name == NULL || sha == NULL || size < 0) {
            fail(err, err_size,
                 "refmat: %s: bad file entry %llu (name/size/sha256)",
                 manifest_path, (unsigned long long)index);
            goto done;
        }
        raw_path = path_join(source, name);
        target_path = path_join(target, name);
        packed_name = json_object_string(item, "packed", NULL);
        if (packed_name == NULL || packed_name[0] == '\0') {
            size_t length = strlen(name) + 4;
            char *default_name = xmalloc(length);
            snprintf(default_name, length, "%s.gz", name);
            packed_path = path_join(source, default_name);
            free(default_name);
        } else {
            packed_path = path_join(source, packed_name);
        }
        if (is_regular_file(raw_path)) {
            result = decode_raw(raw_path, name, size, sha, target,
                                target_path, err, err_size);
        } else {
            struct stat packed_status;
            if (!is_regular_file(packed_path)) {
                result = fail(err, err_size, "missing %s", packed_path);
            } else if (stat(packed_path, &packed_status) != 0) {
                result = fail(err, err_size, "missing %s", packed_path);
            } else {
                result = 0;
                packed_size_value = json_object_get(item, "packed_size");
                if (packed_size_value != NULL) {
                    if (json_type(packed_size_value) != JSON_NUMBER
                            || json_number(packed_size_value)
                               != (int64_t)packed_status.st_size) {
                        result = fail(err, err_size,
                                      "%s: packed size mismatch", packed_path);
                    }
                }
                if (result == 0) {
                    packed_sha_value = json_object_get(item,
                                                       "packed_sha256");
                    if (packed_sha_value != NULL) {
                        const char *packed_sha =
                            json_type(packed_sha_value) == JSON_STRING
                                ? json_string(packed_sha_value) : NULL;
                        char digest[65];
                        if (packed_sha == NULL
                                || hash_file(packed_path, digest, err,
                                             err_size) != 0) {
                            result = fail(err, err_size,
                                          "%s: packed sha256 mismatch",
                                          packed_path);
                        } else if (strcmp(digest, packed_sha) != 0) {
                            result = fail(err, err_size,
                                          "%s: packed sha256 mismatch",
                                          packed_path);
                        }
                    }
                }
                if (result == 0) {
                    result = decode_packed(packed_path, name, size, sha,
                                           target, target_path, err,
                                           err_size);
                }
            }
        }
        free(raw_path);
        free(packed_path);
        free(target_path);
        if (result != 0) {
            goto done;
        }
        stats.files++;
        stats.bytes += (unsigned long long)size;
    }
    {
        char *manifest_target = path_join(target, "manifest.json");
        result = copy_file(manifest_path, target, manifest_target, err,
                           err_size);
        free(manifest_target);
        if (result != 0) {
            goto done;
        }
    }
    for (size_t index = 0; LOADER_FILES[index] != NULL; index++) {
        char *loader_path = path_join(source, LOADER_FILES[index]);
        if (is_regular_file(loader_path)) {
            char *loader_target = path_join(target, LOADER_FILES[index]);
            result = copy_file(loader_path, target, loader_target, err,
                               err_size);
            free(loader_target);
            free(loader_path);
            if (result != 0) {
                goto done;
            }
        } else {
            free(loader_path);
        }
    }
    result = 0;
done:
    json_free(manifest);
    free(manifest_path);
    return result;
}

static int materialize(const char *reference, const char *out, char *err,
                       size_t err_size)
{
    char *index_path = path_join(reference, "INDEX.json");
    char *index_target = path_join(out, "INDEX.json");
    Json *index = NULL;
    Json *objects;
    int result = -1;
    int lock_fd = -1;
    if (mkdir_p(out, err, err_size) != 0) {
        goto done;
    }
    lock_fd = open(out, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (lock_fd < 0) {
        fail(err, err_size, "refmat: %s: cannot lock output directory: %s",
             out, strerror(errno));
        goto done;
    }
    if (flock(lock_fd, LOCK_EX) != 0) {
        fail(err, err_size, "refmat: %s: cannot lock output directory: %s",
             out, strerror(errno));
        goto done;
    }
    if (read_json_file(index_path, &index, err, err_size) != 0) {
        goto done;
    }
    objects = json_object_get(index, "objects");
    if (json_type(objects) != JSON_ARRAY) {
        fail(err, err_size, "refmat: %s: missing objects array", index_path);
        goto done;
    }
    if (copy_file(index_path, out, index_target, err, err_size) != 0) {
        goto done;
    }
    for (size_t index_at = 0; index_at < json_array_size(objects);
         index_at++) {
        Json *object = json_array_get(objects, index_at);
        const char *directory = json_object_string(object, "directory", NULL);
        char *source;
        char *target;
        if (directory == NULL || directory[0] == '\0') {
            fail(err, err_size, "refmat: %s: object without directory",
                 index_path);
            goto done;
        }
        source = path_join(reference, directory);
        target = path_join(out, directory);
        result = materialize_object(source, target, err, err_size);
        free(source);
        free(target);
        if (result != 0) {
            goto done;
        }
    }
    result = 0;
done:
    if (index != NULL) {
        json_free(index);
    }
    if (lock_fd >= 0) {
        close(lock_fd);
    }
    free(index_path);
    free(index_target);
    return result;
}

static void usage(void)
{
    fprintf(stderr, "usage: refmat [--reference DIR] [--out DIR]\n");
}

static void print_stats(void)
{
    struct rusage self;
    if (getenv("REFMAT_STATS") == NULL) {
        return;
    }
    getrusage(RUSAGE_SELF, &self);
    fprintf(stderr,
            "refmat: stats files=%llu bytes=%llu gzip_children=%llu "
            "decode_seconds=%.6f gzip_cpu_seconds=%.6f "
            "gzip_maxrss_kb=%ld parent_seconds=%.6f "
            "parent_cpu_seconds=%.6f\n",
            stats.files, stats.bytes, stats.gzip.children,
            stats.gzip.wait_seconds, stats.gzip.child_cpu_seconds,
            stats.gzip.child_maxrss_kb, now_seconds() - parent_started,
            rusage_seconds(&self));
}

int main(int argc, char **argv)
{
    const char *reference = "../reference";
    const char *out = "../reference-raw";
    char error[1024];
    int result;
    parent_started = now_seconds();
    for (int index = 1; index < argc; index++) {
        if (strcmp(argv[index], "--reference") == 0 && index + 1 < argc) {
            reference = argv[++index];
        } else if (strcmp(argv[index], "--out") == 0 && index + 1 < argc) {
            out = argv[++index];
        } else if (strcmp(argv[index], "--help") == 0
                   || strcmp(argv[index], "-h") == 0) {
            usage();
            return 0;
        } else {
            usage();
            return 2;
        }
    }
    error[0] = '\0';
    result = materialize(reference, out, error, sizeof(error));
    if (result != 0) {
        if (error[0] != '\0') {
            fprintf(stderr, "%s\n", error);
        } else {
            fprintf(stderr, "refmat: materialization failed\n");
        }
        print_stats();
        return 1;
    }
    printf("materialized %llu files, %llu decoded bytes into %s\n",
           stats.files, stats.bytes, out);
    print_stats();
    return 0;
}
