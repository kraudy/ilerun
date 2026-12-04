/* Manifest editor for tests/refmat_negative.sh (task 111).
 *
 * Test/support code only.  It mutates one reference manifest in place using
 * the same json.c/json_edit.c libraries as the C drivers, so the negative
 * gate needs no jq or Python.
 *
 * Usage:
 *   refmat_case set-number FILE ENTRY FIELD VALUE
 *   refmat_case set-string FILE ENTRY FIELD VALUE
 *   refmat_case repin FILE ENTRY PACKED
 *       (recompute the packed_size/packed_sha256 metadata after mutating a
 *        gzip file, so the test reaches the intended gzip failure layer)
 *   refmat_case append-empty FILE
 *       (append the zero-length packed entry used by the empty-gzip case)
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "json_edit.h"
#include "ppc_sha256.h"

static void usage(void)
{
    fprintf(stderr,
            "usage: refmat_case set-number|set-string FILE ENTRY FIELD VALUE\n"
            "       refmat_case repin FILE ENTRY PACKED\n"
            "       refmat_case append-empty FILE\n");
    exit(2);
}

static JsonEdit *entry_by_name(JsonEdit *root, const char *name)
{
    JsonEdit *files = json_edit_object_get(root, "files");
    if (files == NULL || files->type != JSON_EDIT_ARRAY) {
        return NULL;
    }
    for (size_t index = 0; index < files->item_count; index++) {
        JsonEdit *entry = files->items[index];
        JsonEdit *value = json_edit_object_get(entry, "name");
        if (value != NULL && value->type == JSON_EDIT_STRING
                && strcmp(value->string, name) == 0) {
            return entry;
        }
    }
    return NULL;
}

static int save(JsonEdit *root, const char *path)
{
    if (!json_edit_write(path, root)) {
        fprintf(stderr, "refmat_case: cannot write %s\n", path);
        return 1;
    }
    return 0;
}

static int set_value(const char *path, const char *entry, const char *field,
                     const char *text)
{
    char error[512];
    JsonEdit *root = json_edit_load(path, error, sizeof(error));
    JsonEdit *item;
    if (root == NULL) {
        fprintf(stderr, "refmat_case: %s\n", error);
        return 1;
    }
    item = entry_by_name(root, entry);
    if (item == NULL) {
        fprintf(stderr, "refmat_case: %s: no entry %s\n", path, entry);
        json_edit_free(root);
        return 1;
    }
    if (strcmp(field, "packed_size") == 0 || strcmp(field, "size") == 0) {
        char *end = NULL;
        long long value;
        errno = 0;
        value = strtoll(text, &end, 10);
        if (errno != 0 || end == text || *end != '\0') {
            fprintf(stderr, "refmat_case: bad number %s\n", text);
            json_edit_free(root);
            return 1;
        }
        json_edit_object_set(item, field, json_edit_number((int64_t)value));
    } else {
        json_edit_object_set(item, field, json_edit_string(text));
    }
    {
        int result = save(root, path);
        json_edit_free(root);
        return result;
    }
}

static int repin(const char *path, const char *entry, const char *packed)
{
    char error[512];
    JsonEdit *root;
    JsonEdit *item;
    struct stat status;
    FILE *file;
    unsigned char *data;
    char hex[65];
    size_t got;
    if (stat(packed, &status) != 0 || status.st_size < 0) {
        fprintf(stderr, "refmat_case: cannot stat %s: %s\n", packed,
                strerror(errno));
        return 1;
    }
    file = fopen(packed, "rb");
    if (file == NULL) {
        fprintf(stderr, "refmat_case: cannot open %s: %s\n", packed,
                strerror(errno));
        return 1;
    }
    data = malloc((size_t)status.st_size + 1);
    if (data == NULL) {
        fclose(file);
        fprintf(stderr, "refmat_case: out of memory\n");
        return 1;
    }
    got = fread(data, 1, (size_t)status.st_size, file);
    fclose(file);
    if (got != (size_t)status.st_size) {
        free(data);
        fprintf(stderr, "refmat_case: short read on %s\n", packed);
        return 1;
    }
    sha256_hex(data, got, hex);
    free(data);
    root = json_edit_load(path, error, sizeof(error));
    if (root == NULL) {
        fprintf(stderr, "refmat_case: %s\n", error);
        return 1;
    }
    item = entry_by_name(root, entry);
    if (item == NULL) {
        fprintf(stderr, "refmat_case: %s: no entry %s\n", path, entry);
        json_edit_free(root);
        return 1;
    }
    json_edit_object_set(item, "packed_size",
                         json_edit_number((int64_t)status.st_size));
    json_edit_object_set(item, "packed_sha256", json_edit_string(hex));
    {
        int result = save(root, path);
        json_edit_free(root);
        return result;
    }
}

static int append_empty(const char *path)
{
    char error[512];
    JsonEdit *root = json_edit_load(path, error, sizeof(error));
    JsonEdit *files;
    JsonEdit *item;
    char hex[65];
    if (root == NULL) {
        fprintf(stderr, "refmat_case: %s\n", error);
        return 1;
    }
    files = json_edit_object_get(root, "files");
    if (files == NULL || files->type != JSON_EDIT_ARRAY) {
        fprintf(stderr, "refmat_case: %s: missing files array\n", path);
        json_edit_free(root);
        return 1;
    }
    sha256_hex("", 0, hex);
    item = json_edit_object();
    json_edit_object_set(item, "encoding", json_edit_string("gzip"));
    json_edit_object_set(item, "name", json_edit_string("empty.bin"));
    json_edit_object_set(item, "packed", json_edit_string("empty.bin.gz"));
    json_edit_object_set(item, "packed_sha256", json_edit_string(hex));
    json_edit_object_set(item, "packed_size", json_edit_number(0));
    json_edit_object_set(item, "sha256", json_edit_string(hex));
    json_edit_object_set(item, "size", json_edit_number(0));
    json_edit_array_push(files, item);
    {
        int result = save(root, path);
        json_edit_free(root);
        return result;
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage();
    }
    if (strcmp(argv[1], "set-number") == 0 && argc == 6) {
        return set_value(argv[2], argv[3], argv[4], argv[5]);
    }
    if (strcmp(argv[1], "set-string") == 0 && argc == 6) {
        return set_value(argv[2], argv[3], argv[4], argv[5]);
    }
    if (strcmp(argv[1], "repin") == 0 && argc == 5) {
        return repin(argv[2], argv[3], argv[4]);
    }
    if (strcmp(argv[1], "append-empty") == 0 && argc == 3) {
        return append_empty(argv[2]);
    }
    usage();
    return 2;
}
