/* Shared helpers for the C negative harnesses (task 104).
 *
 * File/tree copying, SHA-256, the existing ppc_json reader, JSON equality,
 * bounded child startup through tests/run_child.c, and textual mutations of
 * the known compact fixture fields.  The mutations are deliberately text
 * edits of pinned fields, not a second JSON parser or serializer.
 *
 * Test/support code only.
 */
#ifndef NEG_UTIL_H
#define NEG_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ppc_json.h"
#include "run_child.h"

typedef struct {
    char *data;
    size_t size;
} NegBuffer;

void neg_buffer_free(NegBuffer *buffer);

int neg_read_file(const char *path, NegBuffer *buffer, char *error,
                  size_t error_size);
int neg_write_file_atomic(const char *path, const void *data, size_t size,
                          char *error, size_t error_size);
int neg_mkdir_p(const char *path, char *error, size_t error_size);
int neg_remove_tree(const char *path, char *error, size_t error_size);
int neg_copy_tree(const char *source, const char *target, char *error,
                  size_t error_size);
int neg_copy_file(const char *source, const char *target, char *error,
                  size_t error_size);

void neg_sha256_hex(const void *data, size_t size, char hex[65]);

Json *neg_json_parse(const NegBuffer *buffer, char *error, size_t error_size);
Json *neg_json_load(const char *path, NegBuffer *raw, char *error,
                    size_t error_size);
bool neg_json_equal(const Json *left, const Json *right);

const char *neg_json_string(const Json *object, const char *key);
int64_t neg_json_number(const Json *object, const char *key, int64_t fallback);

long neg_find(const char *text, size_t size, const char *needle);
char *neg_replace_first(const char *text, size_t size, const char *needle,
                        const char *replacement, size_t *out_size);

/* Replace the value of a flat manifest file entry (name, size, sha256). */
int neg_manifest_update(const char *manifest, size_t manifest_size,
                        const char *name, const void *data, size_t data_size,
                        char **out, size_t *out_size, char *error,
                        size_t error_size);

/* Replace setup.object_sha256 with a new object digest. */
int neg_setup_object_sha(const char *setup, size_t setup_size,
                         const char *object_sha, char **out,
                         size_t *out_size, char *error, size_t error_size);

char *neg_join(const char *left, const char *right);
const char *neg_basename(const char *path);

/* Run one child through the shared runner with exact status, signal,
 * timeout, capture-error and sanitizer checks.  Returns 0 when the child
 * matched, -1 with a diagnostic otherwise.  The caller frees result. */
int neg_run(const char *label, char *const argv[], int timeout_ms,
            int expected_status, const char *const *needles,
            size_t needle_count, RunChildResult *result, char *error,
            size_t error_size);

#endif /* NEG_UTIL_H */
