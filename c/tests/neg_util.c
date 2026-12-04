#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
/* Shared helpers for the C negative harnesses (task 104). */
#include "neg_util.h"

#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "ppc_sha256.h"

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

static void *xmalloc(size_t size)
{
    void *pointer = malloc(size == 0 ? 1 : size);

    return pointer;
}

static char *duplicate_bytes(const char *data, size_t size)
{
    char *copy = xmalloc(size + 1);

    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, data, size);
    copy[size] = '\0';
    return copy;
}

void neg_buffer_free(NegBuffer *buffer)
{
    if (buffer == NULL) {
        return;
    }
    free(buffer->data);
    buffer->data = NULL;
    buffer->size = 0;
}

int neg_read_file(const char *path, NegBuffer *buffer, char *error,
                  size_t error_size)
{
    FILE *file;
    long length;
    char *data;

    memset(buffer, 0, sizeof(*buffer));
    file = fopen(path, "rb");
    if (file == NULL) {
        set_error(error, error_size, "cannot open %s: %s", path,
                  strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        set_error(error, error_size, "cannot size %s", path);
        fclose(file);
        return -1;
    }
    data = xmalloc((size_t)length + 1);
    if (data == NULL) {
        set_error(error, error_size, "out of memory");
        fclose(file);
        return -1;
    }
    if ((size_t)length != 0
            && fread(data, 1, (size_t)length, file) != (size_t)length) {
        set_error(error, error_size, "cannot read %s", path);
        free(data);
        fclose(file);
        return -1;
    }
    fclose(file);
    data[length] = '\0';
    buffer->data = data;
    buffer->size = (size_t)length;
    return 0;
}

int neg_write_file_atomic(const char *path, const void *data, size_t size,
                          char *error, size_t error_size)
{
    char *temporary = xmalloc(strlen(path) + 5);
    FILE *file;
    int result = -1;

    if (temporary == NULL) {
        set_error(error, error_size, "out of memory");
        return -1;
    }
    snprintf(temporary, strlen(path) + 5, "%s.tmp", path);
    file = fopen(temporary, "wb");
    if (file == NULL) {
        set_error(error, error_size, "cannot create %s: %s", temporary,
                  strerror(errno));
        goto done;
    }
    if (size != 0 && fwrite(data, 1, size, file) != size) {
        set_error(error, error_size, "cannot write %s", temporary);
        fclose(file);
        (void)unlink(temporary);
        goto done;
    }
    if (fclose(file) != 0) {
        set_error(error, error_size, "cannot close %s", temporary);
        (void)unlink(temporary);
        goto done;
    }
    if (rename(temporary, path) != 0) {
        set_error(error, error_size, "cannot rename %s: %s", temporary,
                  strerror(errno));
        (void)unlink(temporary);
        goto done;
    }
    result = 0;
done:
    free(temporary);
    return result;
}

int neg_mkdir_p(const char *path, char *error, size_t error_size)
{
    char *copy = xmalloc(strlen(path) + 1);
    char *cursor;
    int result = 0;

    if (copy == NULL) {
        set_error(error, error_size, "out of memory");
        return -1;
    }
    snprintf(copy, strlen(path) + 1, "%s", path);
    for (cursor = copy + 1; *cursor != '\0'; cursor++) {
        if (*cursor == '/') {
            *cursor = '\0';
            if (mkdir(copy, 0777) != 0 && errno != EEXIST) {
                set_error(error, error_size, "cannot create %s: %s", copy,
                          strerror(errno));
                result = -1;
                goto done;
            }
            *cursor = '/';
        }
    }
    if (mkdir(copy, 0777) != 0 && errno != EEXIST) {
        set_error(error, error_size, "cannot create %s: %s", copy,
                  strerror(errno));
        result = -1;
    }
done:
    free(copy);
    return result;
}

static int remove_entry(const char *path, const struct stat *status,
                        int flag, struct FTW *info)
{
    (void)status;
    (void)flag;
    (void)info;
    if (remove(path) != 0) {
        return -1;
    }
    return 0;
}

int neg_remove_tree(const char *path, char *error, size_t error_size)
{
    if (access(path, F_OK) != 0) {
        return 0;
    }
    if (nftw(path, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) {
        set_error(error, error_size, "cannot remove %s: %s", path,
                  strerror(errno));
        return -1;
    }
    return 0;
}

int neg_copy_file(const char *source, const char *target, char *error,
                  size_t error_size)
{
    NegBuffer buffer;
    int result;

    if (neg_read_file(source, &buffer, error, error_size) != 0) {
        return -1;
    }
    result = neg_write_file_atomic(target, buffer.data, buffer.size, error,
                                   error_size);
    neg_buffer_free(&buffer);
    return result;
}

static int copy_tree_entry(const char *source, const char *target,
                           char *error, size_t error_size)
{
    struct stat status;

    if (lstat(source, &status) != 0) {
        set_error(error, error_size, "cannot stat %s: %s", source,
                  strerror(errno));
        return -1;
    }
    if (S_ISDIR(status.st_mode)) {
        DIR *dir;
        struct dirent *entry;
        int result = 0;

        if (mkdir(target, 0777) != 0 && errno != EEXIST) {
            set_error(error, error_size, "cannot create %s: %s", target,
                      strerror(errno));
            return -1;
        }
        dir = opendir(source);
        if (dir == NULL) {
            set_error(error, error_size, "cannot open %s: %s", source,
                      strerror(errno));
            return -1;
        }
        while ((entry = readdir(dir)) != NULL) {
            char *child_source;
            char *child_target;
            if (strcmp(entry->d_name, ".") == 0
                    || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            child_source = neg_join(source, entry->d_name);
            child_target = neg_join(target, entry->d_name);
            if (child_source == NULL || child_target == NULL) {
                set_error(error, error_size, "out of memory");
                free(child_source);
                free(child_target);
                result = -1;
                break;
            }
            if (copy_tree_entry(child_source, child_target, error,
                                error_size) != 0) {
                result = -1;
            }
            free(child_source);
            free(child_target);
            if (result != 0) {
                break;
            }
        }
        closedir(dir);
        return result;
    }
    if (S_ISREG(status.st_mode)) {
        /* A hard link keeps the fresh case cheap; mutations replace the
         * file atomically instead of writing through the link. */
        if (link(source, target) == 0) {
            return 0;
        }
        return neg_copy_file(source, target, error, error_size);
    }
    set_error(error, error_size, "unsupported file type: %s", source);
    return -1;
}

int neg_copy_tree(const char *source, const char *target, char *error,
                  size_t error_size)
{
    if (neg_remove_tree(target, error, error_size) != 0) {
        return -1;
    }
    return copy_tree_entry(source, target, error, error_size);
}

void neg_sha256_hex(const void *data, size_t size, char hex[65])
{
    sha256_hex(data, size, hex);
}

Json *neg_json_parse(const NegBuffer *buffer, char *error, size_t error_size)
{
    char parse_error[256];
    Json *value = json_parse(buffer->data, buffer->size, parse_error,
                             sizeof(parse_error));

    if (value == NULL) {
        set_error(error, error_size, "invalid JSON: %s", parse_error);
    }
    return value;
}

Json *neg_json_load(const char *path, NegBuffer *raw, char *error,
                    size_t error_size)
{
    Json *value;

    if (neg_read_file(path, raw, error, error_size) != 0) {
        return NULL;
    }
    value = neg_json_parse(raw, error, error_size);
    return value;
}

bool neg_json_equal(const Json *left, const Json *right)
{
    JsonType type = json_type(left);
    size_t i;

    if (type != json_type(right)) {
        return false;
    }
    switch (type) {
    case JSON_NULL:
        return true;
    case JSON_BOOL:
        return json_bool(left) == json_bool(right);
    case JSON_NUMBER:
        return json_number(left) == json_number(right);
    case JSON_STRING:
        return strcmp(json_string(left), json_string(right)) == 0;
    case JSON_ARRAY:
        if (json_array_size(left) != json_array_size(right)) {
            return false;
        }
        for (i = 0; i < json_array_size(left); i++) {
            if (!neg_json_equal(json_array_get(left, i),
                                json_array_get(right, i))) {
                return false;
            }
        }
        return true;
    case JSON_OBJECT:
        if (json_object_size(left) != json_object_size(right)) {
            return false;
        }
        for (i = 0; i < json_object_size(left); i++) {
            const char *key = json_object_key(left, i);
            Json *other = json_object_get(right, key);
            if (other == NULL
                    || !neg_json_equal(json_object_value(left, i), other)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

const char *neg_json_string(const Json *object, const char *key)
{
    Json *value = json_object_get(object, key);

    return value == NULL ? NULL : json_string(value);
}

int64_t neg_json_number(const Json *object, const char *key,
                        int64_t fallback)
{
    Json *value = json_object_get(object, key);

    if (value == NULL || json_type(value) != JSON_NUMBER) {
        return fallback;
    }
    return json_number(value);
}

long neg_find(const char *text, size_t size, const char *needle)
{
    size_t needle_size = strlen(needle);
    size_t i;

    if (needle_size == 0) {
        return 0;
    }
    if (needle_size > size) {
        return -1;
    }
    for (i = 0; i + needle_size <= size; i++) {
        if (memcmp(text + i, needle, needle_size) == 0) {
            return (long)i;
        }
    }
    return -1;
}

static char *replace_span(const char *text, size_t size, size_t start,
                          size_t end, const char *replacement,
                          size_t *out_size)
{
    size_t replacement_size = strlen(replacement);
    size_t new_size = size - (end - start) + replacement_size;
    char *out = xmalloc(new_size + 1);

    if (out == NULL) {
        return NULL;
    }
    memcpy(out, text, start);
    memcpy(out + start, replacement, replacement_size);
    memcpy(out + start + replacement_size, text + end, size - end);
    out[new_size] = '\0';
    *out_size = new_size;
    return out;
}

char *neg_replace_first(const char *text, size_t size, const char *needle,
                        const char *replacement, size_t *out_size)
{
    long position = neg_find(text, size, needle);

    if (position < 0) {
        return NULL;
    }
    return replace_span(text, size, (size_t)position,
                        (size_t)position + strlen(needle), replacement,
                        out_size);
}

/* Locate the flat manifest object whose "name" is `name`; returns 0 and
 * sets [start,end) to the object's braces. */
static int manifest_object(const char *text, size_t size, const char *name,
                           size_t *start, size_t *end, char *error,
                           size_t error_size)
{
    char needle[512];
    long position;
    size_t cursor;

    if (strlen(name) + 16 >= sizeof(needle)) {
        set_error(error, error_size, "manifest name is too long");
        return -1;
    }
    snprintf(needle, sizeof(needle), "\"name\":\"%s\"", name);
    position = neg_find(text, size, needle);
    if (position < 0) {
        set_error(error, error_size, "manifest does not list %s", name);
        return -1;
    }
    cursor = (size_t)position;
    while (cursor > 0 && text[cursor] != '{') {
        cursor--;
    }
    if (text[cursor] != '{') {
        set_error(error, error_size, "cannot find manifest object for %s",
                  name);
        return -1;
    }
    *start = cursor;
    while (cursor < size && text[cursor] != '}') {
        cursor++;
    }
    if (cursor == size) {
        set_error(error, error_size, "unterminated manifest object for %s",
                  name);
        return -1;
    }
    *end = cursor;
    return 0;
}

static int replace_manifest_field(char **text, size_t *size, const char *name,
                                  const char *field, const char *value,
                                  char *error, size_t error_size)
{
    size_t start;
    size_t end;
    char needle[64];
    long position;
    size_t value_start;
    size_t value_end;
    char *replaced;

    if (manifest_object(*text, *size, name, &start, &end, error,
                        error_size) != 0) {
        return -1;
    }
    snprintf(needle, sizeof(needle), "\"%s\":", field);
    position = neg_find(*text + start, end - start, needle);
    if (position < 0) {
        set_error(error, error_size, "manifest %s has no %s", name, field);
        return -1;
    }
    value_start = start + (size_t)position + strlen(needle);
    value_end = value_start;
    if (strcmp(field, "sha256") == 0) {
        if (value_start >= *size || (*text)[value_start] != '"') {
            set_error(error, error_size, "manifest %s sha256 is malformed",
                      name);
            return -1;
        }
        value_start++;
        value_end = value_start;
        while (value_end < *size && (*text)[value_end] != '"') {
            value_end++;
        }
    } else {
        while (value_end < *size && (*text)[value_end] >= '0'
                && (*text)[value_end] <= '9') {
            value_end++;
        }
    }
    replaced = replace_span(*text, *size, value_start, value_end, value,
                            size);
    if (replaced == NULL) {
        set_error(error, error_size, "out of memory");
        return -1;
    }
    free(*text);
    *text = replaced;
    return 0;
}

int neg_manifest_update(const char *manifest, size_t manifest_size,
                        const char *name, const void *data, size_t data_size,
                        char **out, size_t *out_size, char *error,
                        size_t error_size)
{
    char digest[65];
    char number[64];
    char *text = duplicate_bytes(manifest, manifest_size);
    size_t size = manifest_size;

    if (text == NULL) {
        set_error(error, error_size, "out of memory");
        return -1;
    }
    neg_sha256_hex(data, data_size, digest);
    snprintf(number, sizeof(number), "%zu", data_size);
    if (replace_manifest_field(&text, &size, name, "size", number, error,
                               error_size) != 0
            || replace_manifest_field(&text, &size, name, "sha256", digest,
                                      error, error_size) != 0) {
        free(text);
        return -1;
    }
    *out = text;
    *out_size = size;
    return 0;
}

int neg_setup_object_sha(const char *setup, size_t setup_size,
                         const char *object_sha, char **out,
                         size_t *out_size, char *error, size_t error_size)
{
    static const char needle[] = "\"object_sha256\":\"";
    long position = neg_find(setup, setup_size, needle);
    size_t start;
    size_t end;

    if (position < 0) {
        set_error(error, error_size, "setup has no object_sha256");
        return -1;
    }
    start = (size_t)position + strlen(needle);
    end = start;
    while (end < setup_size && setup[end] != '"') {
        end++;
    }
    if (end == setup_size) {
        set_error(error, error_size, "setup object_sha256 is malformed");
        return -1;
    }
    *out = replace_span(setup, setup_size, start, end, object_sha, out_size);
    if (*out == NULL) {
        set_error(error, error_size, "out of memory");
        return -1;
    }
    return 0;
}

char *neg_join(const char *left, const char *right)
{
    size_t left_size = strlen(left);
    size_t right_size = strlen(right);
    char *path = xmalloc(left_size + right_size + 2);

    if (path == NULL) {
        return NULL;
    }
    memcpy(path, left, left_size);
    path[left_size] = '/';
    memcpy(path + left_size + 1, right, right_size + 1);
    return path;
}

const char *neg_basename(const char *path)
{
    const char *slash = strrchr(path, '/');

    return slash == NULL ? path : slash + 1;
}

static const char *sanitizer_marker(const char *text)
{
    static const char *const markers[] = {
        "AddressSanitizer",
        "LeakSanitizer",
        "UndefinedBehaviorSanitizer",
        "runtime error:",
        "SUMMARY: ",
    };
    size_t i;

    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (strstr(text, markers[i]) != NULL) {
            return markers[i];
        }
    }
    return NULL;
}

static int contains(const char *text, const char *needle)
{
    return text != NULL && strstr(text, needle) != NULL;
}

int neg_run(const char *label, char *const argv[], int timeout_ms,
            int expected_status, const char *const *needles,
            size_t needle_count, RunChildResult *result, char *error,
            size_t error_size)
{
    RunChildOptions options;
    char run_error[256];
    const char *marker;
    size_t i;

    memset(result, 0, sizeof(*result));
    memset(&options, 0, sizeof(options));
    options.argv = (const char *const *)argv;
    options.timeout_ms = timeout_ms;
    if (run_child(&options, result, run_error, sizeof(run_error)) != 0) {
        set_error(error, error_size, "%s: runner: %s", label, run_error);
        return -1;
    }
    if (result->timed_out) {
        set_error(error, error_size, "%s: timed out after %d ms", label,
                  timeout_ms);
        goto fail;
    }
    if (result->launch_stage != RUN_CHILD_LAUNCH_NONE) {
        char status[160];
        run_child_describe(result, status, sizeof(status));
        set_error(error, error_size, "%s: %s", label, status);
        goto fail;
    }
    if (result->output_overflow || result->read_error) {
        set_error(error, error_size, "%s: capture failure%s%s", label,
                  result->output_overflow ? " (overflow)" : "",
                  result->read_error ? " (read error)" : "");
        goto fail;
    }
    marker = sanitizer_marker(result->out);
    if (marker == NULL) {
        marker = sanitizer_marker(result->err);
    }
    if (marker != NULL) {
        set_error(error, error_size, "%s: sanitizer diagnostic (%s)", label,
                  marker);
        goto fail;
    }
    if (result->signaled) {
        set_error(error, error_size, "%s: terminated by signal %d", label,
                  result->term_signal);
        goto fail;
    }
    if (!result->exited) {
        set_error(error, error_size, "%s: child did not exit", label);
        goto fail;
    }
    if (result->exit_code != expected_status) {
        set_error(error, error_size,
                  "%s: exit %d, expected %d: %.160s", label,
                  result->exit_code, expected_status,
                  result->err == NULL ? "" : result->err);
        goto fail;
    }
    for (i = 0; i < needle_count; i++) {
        if (!contains(result->out, needles[i])
                && !contains(result->err, needles[i])) {
            set_error(error, error_size, "%s: missing \"%s\"", label,
                      needles[i]);
            goto fail;
        }
    }
    return 0;
fail:
    return -1;
}
