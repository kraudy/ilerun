#include "ppc_fixture.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ppc_json.h"
#include "ppc_sha256.h"
#include "ppc_audit.h"

static void set_err(char *err, size_t err_size, const char *fmt, ...)
{
    va_list args;
    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(args, fmt);
    vsnprintf(err, err_size, fmt, args);
    va_end(args);
}

static void *xcalloc(size_t count, size_t size)
{
    void *ptr = calloc(count == 0 ? 1 : count, size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    return ptr;
}

#ifdef PPC_FIXTURE_TEST_ALLOC
static size_t fixture_test_alloc_calls;
static size_t fixture_test_alloc_fail_index = SIZE_MAX;

void ppc_fixture_test_alloc_reset(void)
{
    fixture_test_alloc_calls = 0;
    fixture_test_alloc_fail_index = SIZE_MAX;
}

void ppc_fixture_test_alloc_fail_at(size_t index)
{
    fixture_test_alloc_fail_index = index;
}

size_t ppc_fixture_test_alloc_count(void)
{
    return fixture_test_alloc_calls;
}
#endif

/* Record-buffer descriptors are owned by the rule, so a failed allocation
 * must return to the parser and let its destructor release the partial
 * arrays.  Every other fixture allocation keeps xcalloc's fatal policy. */
static void *record_calloc(size_t count, size_t size)
{
#ifdef PPC_FIXTURE_TEST_ALLOC
    if (fixture_test_alloc_calls == fixture_test_alloc_fail_index) {
        fixture_test_alloc_calls++;
        return NULL;
    }
    fixture_test_alloc_calls++;
#endif
    return calloc(count == 0 ? 1 : count, size == 0 ? 1 : size);
}

static char *path_join(const char *dir, const char *name)
{
    size_t length = strlen(dir) + strlen(name) + 2;
    char *path = xcalloc(length, 1);
    snprintf(path, length, "%s/%s", dir, name);
    return path;
}

static int read_file(const char *dir, const char *name, uint8_t **data,
                     size_t *size, char *err, size_t err_size)
{
    char *path = path_join(dir, name);
    FILE *file;
    long length;
    uint8_t *buffer;
    if (ppc_audit_check(path, err, err_size) != 0) {
        free(path);
        return -1;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        set_err(err, err_size, "%s: cannot open: %s", path, strerror(errno));
        free(path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        set_err(err, err_size, "%s: seek failed", path);
        fclose(file);
        free(path);
        return -1;
    }
    length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) {
        set_err(err, err_size, "%s: size failed", path);
        fclose(file);
        free(path);
        return -1;
    }
    buffer = xcalloc((size_t)length + 1, 1);
    if ((size_t)length != 0
            && fread(buffer, 1, (size_t)length, file) != (size_t)length) {
        set_err(err, err_size, "%s: short read", path);
        free(buffer);
        fclose(file);
        free(path);
        return -1;
    }
    fclose(file);
    free(path);
    *data = buffer;
    *size = (size_t)length;
    return 0;
}

static Json *load_json(const char *dir, const char *name, char *err,
                       size_t err_size)
{
    uint8_t *data;
    size_t size;
    Json *doc;
    char parse_error[256];
    if (read_file(dir, name, &data, &size, err, err_size) != 0) {
        return NULL;
    }
    doc = json_parse((const char *)data, size, parse_error,
                     sizeof(parse_error));
    free(data);
    if (doc == NULL) {
        set_err(err, err_size, "%s: JSON error: %s", name, parse_error);
    }
    return doc;
}

static int parse_hex_u64(const char *text, uint64_t *out)
{
    char *end;
    unsigned long long value;
    if (text == NULL) {
        return -1;
    }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text += 2;
    }
    if (*text == '\0') {
        return -1;
    }
    errno = 0;
    value = strtoull(text, &end, 16);
    if (errno != 0 || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

static int parse_address_value(const Json *value, const char *field,
                               int allow_sentinel, const char *allowed_space,
                               uint64_t *out, int *is_sentinel, char *err,
                               size_t err_size)
{
    const char *type;
    const char *space;
    const char *text;
    if (value == NULL || json_type(value) != JSON_OBJECT) {
        set_err(err, err_size, "%s: expected a typed value", field);
        return -1;
    }
    type = json_object_string(value, "type", NULL);
    if (type != NULL && strcmp(type, "sentinel") == 0) {
        if (!allow_sentinel) {
            set_err(err, err_size, "%s: sentinel is not allowed", field);
            return -1;
        }
        text = json_object_string(value, "value", NULL);
        if (parse_hex_u64(text, out) != 0) {
            set_err(err, err_size, "%s: bad sentinel value", field);
            return -1;
        }
        if (is_sentinel != NULL) {
            *is_sentinel = 1;
        }
        return 0;
    }
    if (type == NULL || strcmp(type, "address") != 0) {
        set_err(err, err_size, "%s: expected an address", field);
        return -1;
    }
    space = json_object_string(value, "space", NULL);
    if (space == NULL || strcmp(space, allowed_space) != 0) {
        set_err(err, err_size, "%s: address space is not %s", field,
                allowed_space);
        return -1;
    }
    text = json_object_string(value, "value", NULL);
    if (parse_hex_u64(text, out) != 0) {
        set_err(err, err_size, "%s: bad address value", field);
        return -1;
    }
    if (is_sentinel != NULL) {
        *is_sentinel = 0;
    }
    return 0;
}

static int parse_emulator_address(const Json *value, const char *field,
                                  int allow_sentinel, uint64_t *out,
                                  int *is_sentinel, char *err,
                                  size_t err_size)
{
    return parse_address_value(value, field, allow_sentinel, "emulator",
                               out, is_sentinel, err, err_size);
}

static int parse_bits_value(const Json *value, const char *field,
                            uint64_t *out_value, uint64_t *out_mask,
                            char *err, size_t err_size)
{
    const char *type;
    const char *text;
    if (value == NULL || json_type(value) != JSON_OBJECT) {
        set_err(err, err_size, "%s: expected bits", field);
        return -1;
    }
    type = json_object_string(value, "type", NULL);
    if (type == NULL || strcmp(type, "bits") != 0) {
        set_err(err, err_size, "%s: expected bits", field);
        return -1;
    }
    if (json_object_number(value, "width", -1) != 64) {
        set_err(err, err_size, "%s: bits width is not 64", field);
        return -1;
    }
    text = json_object_string(value, "value", NULL);
    if (parse_hex_u64(text, out_value) != 0) {
        set_err(err, err_size, "%s: bad bits value", field);
        return -1;
    }
    text = json_object_string(value, "unknown_mask", NULL);
    if (parse_hex_u64(text, out_mask) != 0) {
        set_err(err, err_size, "%s: bad unknown mask", field);
        return -1;
    }
    return 0;
}

static int parse_static_offset(const Json *value, const char *field,
                               uint64_t *out, char *err, size_t err_size)
{
    const char *type;
    const char *space;
    const char *text;
    Json *reference_only;
    if (value == NULL || json_type(value) != JSON_OBJECT) {
        set_err(err, err_size, "%s: expected a static offset", field);
        return -1;
    }
    type = json_object_string(value, "type", NULL);
    space = json_object_string(value, "space", NULL);
    reference_only = json_object_get(value, "reference_only");
    if (type == NULL || strcmp(type, "static-offset") != 0
            || space == NULL || strcmp(space, "native-reference") != 0
            || reference_only == NULL || !json_bool(reference_only)) {
        set_err(err, err_size, "%s: bad static offset", field);
        return -1;
    }
    text = json_object_string(value, "value", NULL);
    if (parse_hex_u64(text, out) != 0) {
        set_err(err, err_size, "%s: bad static offset value", field);
        return -1;
    }
    return 0;
}

static int compare_field_size(const void *left, const void *right)
{
    const PpcFieldSize *a = left;
    const PpcFieldSize *b = right;
    if (a->offset < b->offset) {
        return -1;
    }
    if (a->offset > b->offset) {
        return 1;
    }
    return 0;
}

int ppc_field_sizes_parse(PpcMachine *machine, Json *recording,
                          char *err, size_t err_size)
{
    Json *items = json_object_get(recording, "program_field_sizes");
    PpcFieldSize *table = machine->field_sizes;
    size_t count;
    size_t n = 0;
    size_t i;

    machine->n_field_sizes = 0;
    if (items == NULL) {
        return 0;
    }
    if (json_type(items) != JSON_ARRAY) {
        set_err(err, err_size,
                "recording: program_field_sizes must be an array");
        return -1;
    }
    count = json_array_size(items);
    if (count > PPC_MAX_FIELD_SIZES) {
        set_err(err, err_size,
                "recording: too many program field sizes");
        return -1;
    }
    for (i = 0; i < count; i++) {
        Json *item = json_array_get(items, i);
        uint64_t offset;
        int64_t size;
        size_t j;
        if (parse_static_offset(json_object_get(item, "static_offset"),
                                "program field", &offset,
                                err, err_size) != 0) {
            return -1;
        }
        size = json_object_number(item, "size", -1);
        if (size < 0) {
            set_err(err, err_size,
                    "recording: program field size is negative");
            return -1;
        }
        for (j = 0; j < n; j++) {
            if (table[j].offset == offset) {
                /* Python builds a dict in JSON order: the last entry wins. */
                table[j].size = (uint64_t)size;
                break;
            }
        }
        if (j == n) {
            table[n].offset = offset;
            table[n].size = (uint64_t)size;
            n++;
        }
    }
    qsort(table, n, sizeof(*table), compare_field_size);
    machine->n_field_sizes = n;
    return 0;
}

static int hex_bytes(const char *text, uint8_t *out, size_t out_size,
                     size_t *out_length, char *err, size_t err_size)
{
    size_t length;
    size_t i;
    if (text == NULL) {
        set_err(err, err_size, "missing byte string");
        return -1;
    }
    length = strlen(text);
    if ((length & 1) != 0 || length / 2 > out_size) {
        set_err(err, err_size, "bad byte string length");
        return -1;
    }
    for (i = 0; i < length; i += 2) {
        int hi;
        int lo;
        char a = text[i];
        char b = text[i + 1];
        hi = a >= '0' && a <= '9' ? a - '0'
           : a >= 'a' && a <= 'f' ? a - 'a' + 10
           : a >= 'A' && a <= 'F' ? a - 'A' + 10 : -1;
        lo = b >= '0' && b <= '9' ? b - '0'
           : b >= 'a' && b <= 'f' ? b - 'a' + 10
           : b >= 'A' && b <= 'F' ? b - 'A' + 10 : -1;
        if (hi < 0 || lo < 0) {
            set_err(err, err_size, "bad hex byte");
            return -1;
        }
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    *out_length = length / 2;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Manifest                                                           */
/* ------------------------------------------------------------------ */

static int manifest_lists(const Json *manifest, const char *name)
{
    Json *files = json_object_get(manifest, "files");
    size_t i;
    for (i = 0; i < json_array_size(files); i++) {
        const char *listed = json_object_string(
            json_array_get(files, i), "name", NULL);
        if (listed != NULL && strcmp(listed, name) == 0) {
            return 1;
        }
    }
    return 0;
}

static int schema_minor_of(const char *version)
{
    if (version == NULL) {
        return -1;
    }
    if (strcmp(version, "1.0") == 0) {
        return 0;
    }
    if (strcmp(version, "1.1") == 0) {
        return 1;
    }
    return -1;
}

static int verify_manifest_header(Json *manifest, const char *entry,
                                  int *schema_minor, char *err,
                                  size_t err_size)
{
    Json *entries;
    size_t i;
    int found_entry = 0;
    int minor;
    {
        const char *version = json_object_string(manifest, "schema_version",
                                                 NULL);
        const char *kind = json_object_string(manifest, "kind", NULL);
        minor = schema_minor_of(version);
        if (minor < 0) {
            set_err(err, err_size, "manifest.json: wrong schema_version");
            return -1;
        }
        if (kind == NULL || strcmp(kind, "reference-manifest") != 0) {
            set_err(err, err_size, "manifest.json: wrong kind");
            return -1;
        }
    }
    entries = json_object_get(manifest, "entries");
    for (i = 0; i < json_array_size(entries); i++) {
        const char *name = json_string(json_array_get(entries, i));
        if (name != NULL && strcmp(name, entry) == 0) {
            found_entry = 1;
        }
    }
    if (!found_entry) {
        set_err(err, err_size, "manifest.json: entry %s is not listed", entry);
        return -1;
    }
    if (schema_minor != NULL) {
        *schema_minor = minor;
    }
    return 0;
}

static int verify_manifest_file(const char *dir, Json *manifest,
                                const char *name, char *err,
                                size_t err_size)
{
    Json *files = json_object_get(manifest, "files");
    size_t i;
    if (!manifest_lists(manifest, name)) {
        set_err(err, err_size, "manifest.json: %s is not listed", name);
        return -1;
    }
    for (i = 0; i < json_array_size(files); i++) {
        Json *item = json_array_get(files, i);
        const char *listed = json_object_string(item, "name", NULL);
        int64_t size;
        const char *sha;
        uint8_t *data;
        size_t length;
        char digest[65];
        if (listed == NULL || strcmp(listed, name) != 0) {
            continue;
        }
        size = json_object_number(item, "size", -1);
        sha = json_object_string(item, "sha256", NULL);
        if (sha == NULL || size < 0) {
            set_err(err, err_size, "manifest.json: malformed %s entry", name);
            return -1;
        }
        if (read_file(dir, name, &data, &length, err, err_size) != 0) {
            return -1;
        }
        if ((int64_t)length != size) {
            set_err(err, err_size, "%s: size %zu != manifest %lld", name,
                    length, (long long)size);
            free(data);
            return -1;
        }
        sha256_hex(data, length, digest);
        if (strcmp(digest, sha) != 0) {
            set_err(err, err_size, "%s: sha256 %s != manifest %s", name,
                    digest, sha);
            free(data);
            return -1;
        }
        free(data);
        return 0;
    }
    set_err(err, err_size, "manifest.json: %s is not listed", name);
    return -1;
}

static int verify_manifest_named(const char *dir, Json *manifest,
                                 const char *const *names, size_t count,
                                 char *err, size_t err_size)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (verify_manifest_file(dir, manifest, names[i], err,
                                 err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static int verify_manifest(const char *dir, Json *manifest,
                           const char *entry, int *schema_minor,
                           char *err, size_t err_size)
{
    Json *files;
    size_t i;
    if (verify_manifest_header(manifest, entry, schema_minor, err,
                               err_size) != 0) {
        return -1;
    }
    files = json_object_get(manifest, "files");
    for (i = 0; i < json_array_size(files); i++) {
        Json *item = json_array_get(files, i);
        const char *name = json_object_string(item, "name", NULL);
        int64_t size = json_object_number(item, "size", -1);
        const char *sha = json_object_string(item, "sha256", NULL);
        uint8_t *data;
        size_t length;
        char digest[65];
        if (name == NULL || sha == NULL || size < 0) {
            set_err(err, err_size, "manifest.json: malformed file entry");
            return -1;
        }
        /* The runtime must not open an expected trace: tracecmp verifies
         * trace-*.json against the same manifest before comparing. */
        if (strncmp(name, "trace-", 6) == 0) {
            continue;
        }
        if (read_file(dir, name, &data, &length, err, err_size) != 0) {
            return -1;
        }
        if ((int64_t)length != size) {
            set_err(err, err_size, "%s: size %zu != manifest %lld", name,
                    length, (long long)size);
            free(data);
            return -1;
        }
        sha256_hex(data, length, digest);
        if (strcmp(digest, sha) != 0) {
            set_err(err, err_size, "%s: sha256 %s != manifest %s", name,
                    digest, sha);
            free(data);
            return -1;
        }
        free(data);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Initial state                                                      */
/* ------------------------------------------------------------------ */

static int restore_state(PpcMachine *machine, Json *state, uint64_t memory_size,
                         const char *memory_sha, char *err, size_t err_size)
{
    Json *registers;
    Json *gpr;
    Json *cr;
    Json *xer;
    Json *memory;
    size_t i;
    uint64_t value;
    uint64_t mask;
    int sentinel;
    const char *text;

    if (json_object_number(state, "memory_size", -1)
            != (int64_t)memory_size) {
        set_err(err, err_size, "state: memory_size does not match the image");
        return -1;
    }
    text = json_object_string(state, "memory_sha256", NULL);
    if (text == NULL || strcmp(text, memory_sha) != 0) {
        set_err(err, err_size, "state: memory_sha256 does not match the "
                "image");
        return -1;
    }
    if (parse_emulator_address(json_object_get(state, "pc"), "state.pc", 0,
                               &machine->pc, NULL, err, err_size) != 0) {
        return -1;
    }
    registers = json_object_get(state, "registers");
    gpr = json_object_get(registers, "gpr");
    if (json_array_size(gpr) != 32) {
        set_err(err, err_size, "state: gpr array is not 32 entries");
        return -1;
    }
    memset(machine->gpr, 0, sizeof(machine->gpr));
    memset(machine->partial, 0, sizeof(machine->partial));
    for (i = 0; i < 32; i++) {
        Json *item = json_array_get(gpr, i);
        int reg = (int)json_object_number(item, "reg", -1);
        if (reg < 0 || reg > 31) {
            set_err(err, err_size, "state: bad gpr index");
            return -1;
        }
        if (parse_bits_value(json_object_get(item, "value"), "state.gpr",
                             &value, &mask, err, err_size) != 0) {
            return -1;
        }
        machine->gpr[reg] = value;
        machine->partial[reg] = mask;
        machine->sysconst_src[reg] = 0;
    }
    if (parse_emulator_address(json_object_get(registers, "lr"),
                               "state.lr", 1, &machine->lr, &sentinel,
                               err, err_size) != 0) {
        return -1;
    }
    if (parse_bits_value(json_object_get(registers, "ctr"), "state.ctr",
                         &value, &mask, err, err_size) != 0) {
        return -1;
    }
    machine->ctr = value;

    cr = json_object_get(state, "cr");
    memset(machine->cr, 0, sizeof(machine->cr));
    machine->cr_unknown = 0;
    machine->cr_so_unknown = 0;
    for (i = 0; i < json_array_size(json_object_get(cr, "fields")); i++) {
        Json *item = json_array_get(json_object_get(cr, "fields"), i);
        int field = (int)json_object_number(item, "field", -1);
        int64_t field_value = json_object_number(item, "value", -1);
        if (field < 0 || field > 7 || field_value < 0 || field_value > 15) {
            set_err(err, err_size, "state: bad CR field");
            return -1;
        }
        machine->cr[field] = (uint8_t)field_value;
    }
    for (i = 0; i < json_array_size(json_object_get(cr, "unknown")); i++) {
        int field = (int)json_number(json_array_get(
            json_object_get(cr, "unknown"), i));
        machine->cr_unknown |= (uint16_t)(1u << field);
    }
    for (i = 0; i < json_array_size(json_object_get(cr, "so_unknown")); i++) {
        int field = (int)json_number(json_array_get(
            json_object_get(cr, "so_unknown"), i));
        machine->cr_so_unknown |= (uint16_t)(1u << field);
    }

    xer = json_object_get(state, "xer");
    machine->xer_so = (uint8_t)json_object_number(
        json_object_get(xer, "bit32_so"), "value", 0);
    machine->xer_ov = (uint8_t)json_object_number(
        json_object_get(xer, "bit33_ov"), "value", 0);
    machine->ca = json_bool(json_object_get(json_object_get(xer, "bit34_ca"),
                                            "known"))
        ? (int8_t)json_object_number(json_object_get(xer, "bit34_ca"),
                                     "value", 0) : -1;
    machine->oc = json_bool(json_object_get(json_object_get(xer, "bit35_oc"),
                                            "known"))
        ? (int8_t)json_object_number(json_object_get(xer, "bit35_oc"),
                                     "value", 0) : -1;
    machine->ds = json_bool(json_object_get(json_object_get(xer, "bit40_ds"),
                                            "known"))
        ? (int8_t)json_object_number(json_object_get(xer, "bit40_ds"),
                                     "value", 0) : -1;
    machine->fxcc = (uint8_t)json_object_number(
        json_object_get(xer, "fxcc_bits36_39"), "value", 0);
    machine->xer_41 = (uint8_t)json_object_number(
        json_object_get(xer, "bit41"), "value", 0);
    machine->xer_type = (uint8_t)json_object_number(
        json_object_get(xer, "bit42"), "value", 0);
    machine->xer_tag = (uint8_t)json_object_number(
        json_object_get(xer, "bit43"), "value", 0);
    machine->xer_unknown = 0;
    for (i = 0; i < json_array_size(json_object_get(xer, "unknown_bits"));
         i++) {
        int bit = (int)json_number(json_array_get(
            json_object_get(xer, "unknown_bits"), i));
        machine->xer_unknown |= (uint16_t)(1u << (bit - 32));
    }

    memory = json_object_get(state, "memory");
    for (i = 0; i < json_array_size(json_object_get(memory,
                                                    "unknown_ranges")); i++) {
        Json *item = json_array_get(json_object_get(memory,
                                                    "unknown_ranges"), i);
        uint64_t start;
        uint64_t end;
        if (parse_emulator_address(json_object_get(item, "start"),
                                   "unknown start", 0, &start, NULL,
                                   err, err_size) != 0
                || parse_emulator_address(json_object_get(item, "end"),
                                          "unknown end", 0, &end, NULL,
                                          err, err_size) != 0) {
            return -1;
        }
        if (start >= end || end > memory_size) {
            set_err(err, err_size, "state: invalid unknown range");
            return -1;
        }
        ppc_mem_unknown_add_range(machine, start,
                                  (size_t)(end - start));
    }
    for (i = 0; i < json_array_size(json_object_get(memory, "tags")); i++) {
        Json *item = json_array_get(json_object_get(memory, "tags"), i);
        uint64_t block;
        uint64_t tag;
        if (parse_emulator_address(json_object_get(item, "block"),
                                   "tag block", 0, &block, NULL,
                                   err, err_size) != 0) {
            return -1;
        }
        if (parse_hex_u64(json_object_string(item, "tag", NULL), &tag) != 0) {
            set_err(err, err_size, "state: bad tag");
            return -1;
        }
        if ((block >> 4) >= machine->n_blocks) {
            set_err(err, err_size, "state: tag block is outside the image");
            return -1;
        }
        machine->tag_known[block >> 4] = 1;
        machine->mem_tags[block >> 4] = tag;
    }
    for (i = 0; i < json_array_size(json_object_get(memory, "unknown_tags"));
         i++) {
        uint64_t block;
        if (parse_emulator_address(
                json_array_get(json_object_get(memory, "unknown_tags"), i),
                "unknown tag", 0, &block, NULL, err, err_size) != 0) {
            return -1;
        }
        if ((block >> 4) >= machine->n_blocks) {
            set_err(err, err_size, "state: unknown tag block is outside "
                    "the image");
            return -1;
        }
        if (!machine->unknown_tags[block >> 4]) {
            machine->unknown_tags[block >> 4] = 1;
            machine->unknown_tags_count++;
        }
    }
    for (i = 0; i < json_array_size(json_object_get(memory,
                                                    "pointer_protected"));
         i++) {
        Json *item = json_array_get(json_object_get(memory,
                                                    "pointer_protected"), i);
        uint64_t start;
        uint64_t end;
        if (parse_emulator_address(json_object_get(item, "start"),
                                   "protected start", 0, &start, NULL,
                                   err, err_size) != 0
                || parse_emulator_address(json_object_get(item, "end"),
                                          "protected end", 0, &end, NULL,
                                          err, err_size) != 0) {
            return -1;
        }
        if (start >= end || end > memory_size) {
            set_err(err, err_size, "state: invalid protected range");
            return -1;
        }
        ppc_mem_protect_add_range(machine, start,
                                  (size_t)(end - start));
    }
    for (i = 0; i < json_array_size(json_object_get(memory,
                                "opaque_pointer_results")); i++) {
        uint64_t block;
        if (parse_emulator_address(
                json_array_get(json_object_get(memory,
                                    "opaque_pointer_results"), i),
                "opaque block", 0, &block, NULL, err, err_size) != 0) {
            return -1;
        }
        if ((block >> 4) >= machine->n_blocks) {
            set_err(err, err_size, "state: opaque block is outside the "
                    "image");
            return -1;
        }
        if (!machine->opaque[block >> 4]) {
            machine->opaque[block >> 4] = 1;
            machine->opaque_count++;
        }
    }
    {
        Json *constants = json_object_get(state, "system_constants");
        machine->n_sysconst = json_array_size(constants);
        machine->sysconst = xcalloc(machine->n_sysconst,
                                    sizeof(PpcSystemConstant));
        for (i = 0; i < machine->n_sysconst; i++) {
            Json *item = json_array_get(constants, i);
            if (parse_address_value(json_object_get(item, "address"),
                                    "system constant", 0, "fixed-address",
                                    &machine->sysconst[i].address, NULL,
                                    err, err_size) != 0
                    || parse_hex_u64(json_object_string(item, "value", NULL),
                                     &machine->sysconst[i].value) != 0
                    || parse_hex_u64(json_object_string(
                                         item, "unknown_mask", NULL),
                                     &machine->sysconst[i].mask) != 0) {
                return -1;
            }
        }
        ppc_sysconst_apply_bounds_all(machine->sysconst, machine->n_sysconst);
    }
    {
        Json *tag_reg = json_object_get(memory, "tag_reg");
        if (tag_reg != NULL && !json_is_null(tag_reg)) {
            uint64_t tag_value;
            uint64_t tag_mask;
            if (parse_bits_value(tag_reg, "memory.tag_reg", &tag_value,
                                 &tag_mask, err, err_size) != 0) {
                return -1;
            }
            machine->tag_reg = tag_value;
            machine->tag_reg_known = 1;
        }
    }
    machine->steps = 0;
    machine->halted = 0;
    machine->halt_reason[0] = '\0';
    return 0;
}

/* ------------------------------------------------------------------ */
/* Recording rules                                                    */
/* ------------------------------------------------------------------ */

static int parse_input_object(const Json *inputs, PpcInputs *out, char *err,
                              size_t err_size)
{
    Json *registers;
    Json *windows;
    size_t i;
    memset(out, 0, sizeof(*out));
    if (inputs == NULL || json_type(inputs) != JSON_OBJECT) {
        set_err(err, err_size, "rule input: expected an object");
        return -1;
    }
    if (parse_emulator_address(json_object_get(inputs, "site"),
                               "rule input site", 0, &out->site, NULL,
                               err, err_size) != 0) {
        return -1;
    }
    if (parse_emulator_address(json_object_get(inputs, "lr"),
                               "rule input lr", 1, &out->lr,
                               &out->lr_sentinel, err, err_size) != 0) {
        return -1;
    }
    registers = json_object_get(inputs, "registers");
    if (registers != NULL && json_type(registers) != JSON_ARRAY) {
        set_err(err, err_size, "rule input: registers must be an array");
        return -1;
    }
    if (json_array_size(registers) > 4) {
        set_err(err, err_size, "rule input: too many registers");
        return -1;
    }
    out->n_regs = json_array_size(registers);
    for (i = 0; i < out->n_regs; i++) {
        Json *item = json_array_get(registers, i);
        out->regs[i].reg = (int)json_object_number(item, "reg", -1);
        if (out->regs[i].reg < 0 || out->regs[i].reg > 31) {
            set_err(err, err_size, "rule input: bad register");
            return -1;
        }
        if (parse_bits_value(json_object_get(item, "value"),
                             "rule input register", &out->regs[i].value.value,
                             &out->regs[i].value.mask, err, err_size) != 0) {
            return -1;
        }
    }
    windows = json_object_get(inputs, "windows");
    if (windows != NULL && json_type(windows) != JSON_ARRAY) {
        set_err(err, err_size, "rule input: windows must be an array");
        return -1;
    }
    if (json_array_size(windows) > 3) {
        set_err(err, err_size, "rule input: too many windows");
        return -1;
    }
    out->n_windows = json_array_size(windows);
    for (i = 0; i < out->n_windows; i++) {
        Json *item = json_array_get(windows, i);
        PpcInputWindow *window = &out->windows[i];
        uint8_t bytes[32];
        size_t length;
        size_t j;
        int64_t size;
        window->reg = (int)json_object_number(item, "register", -1);
        size = json_object_number(item, "size", -1);
        if (window->reg < 0 || window->reg > 31 || size < 0 || size > 32) {
            set_err(err, err_size, "rule input: bad window");
            return -1;
        }
        window->size = (uint32_t)size;
        if (parse_emulator_address(json_object_get(item, "base"),
                                   "window base", 0, &window->base, NULL,
                                   err, err_size) != 0) {
            return -1;
        }
        if (hex_bytes(json_object_string(item, "bytes", NULL), bytes,
                      sizeof(bytes), &length, err, err_size) != 0) {
            return -1;
        }
        if (length != window->size) {
            set_err(err, err_size, "rule input: window byte length");
            return -1;
        }
        memcpy(window->bytes, bytes, length);
        window->n_unknown = 0;
        {
            Json *offsets = json_object_get(item, "unknown_offsets");
            if (offsets != NULL && json_type(offsets) != JSON_ARRAY) {
                set_err(err, err_size,
                        "rule input: unknown_offsets must be an array");
                return -1;
            }
            for (j = 0; j < json_array_size(offsets); j++) {
                int64_t offset = json_number(json_array_get(offsets, j));
                if (offset < 0 || offset >= (int64_t)window->size
                        || window->n_unknown >= 32) {
                    set_err(err, err_size, "rule input: bad unknown offset");
                    return -1;
                }
                window->unknown_offsets[window->n_unknown++] =
                    (uint8_t)offset;
            }
        }
    }
    return 0;
}

static int parse_inputs(const Json *value, const char *config,
                        PpcInputs *out, int *has_inputs, char *err,
                        size_t err_size)
{
    Json *inputs = json_object_get(value, config);
    *has_inputs = 0;
    memset(out, 0, sizeof(*out));
    if (inputs == NULL || json_type(inputs) != JSON_OBJECT) {
        return 0;
    }
    *has_inputs = 1;
    return parse_input_object(inputs, out, err, err_size);
}

/* One rule-level array of static offsets, converted to emulator addresses. */
static int parse_offset_array(const Json *array, const char *rule_id,
                              const char *field, uint64_t static_base,
                              uint64_t **items_out, size_t *count_out,
                              char *err, size_t err_size)
{
    size_t count;
    uint64_t *items;
    size_t i;
    if (array != NULL && json_type(array) != JSON_ARRAY) {
        set_err(err, err_size, "recording: rule %s: %s must be an array",
                rule_id, field);
        return -1;
    }
    count = json_array_size(array);
    items = xcalloc(count, sizeof(uint64_t));
    for (i = 0; i < count; i++) {
        uint64_t offset;
        if (parse_static_offset(json_array_get(array, i), field, &offset,
                                err, err_size) != 0) {
            free(items);
            return -1;
        }
        if (offset > PPC_MASK64 - static_base) {
            set_err(err, err_size, "recording: %s offset overflows", field);
            free(items);
            return -1;
        }
        items[i] = static_base + offset;
    }
    *items_out = items;
    *count_out = count;
    return 0;
}

static void free_offset_lists(PpcOffsetList *lists, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        free(lists[i].items);
    }
    free(lists);
}

/* {configuration_id: [static-offset, ...]} */
static int parse_offset_lists(const Json *object, const char *rule_id,
                              const char *field, uint64_t static_base,
                              PpcOffsetList **lists_out, size_t *count_out,
                              char *err, size_t err_size)
{
    size_t count;
    PpcOffsetList *lists;
    size_t i;
    if (object != NULL && json_type(object) != JSON_OBJECT) {
        set_err(err, err_size, "recording: rule %s: %s must be an object",
                rule_id, field);
        return -1;
    }
    count = json_object_size(object);
    lists = xcalloc(count, sizeof(PpcOffsetList));
    for (i = 0; i < count; i++) {
        PpcOffsetList *list = &lists[i];
        const char *config = json_object_key(object, i);
        char item_field[160];
        if (config == NULL || strlen(config) >= sizeof(list->config)) {
            set_err(err, err_size, "recording: rule %s: %s configuration is "
                    "too long", rule_id, field);
            free_offset_lists(lists, count);
            return -1;
        }
        snprintf(list->config, sizeof(list->config), "%s", config);
        snprintf(item_field, sizeof(item_field), "%s[%s]", field, config);
        if (parse_offset_array(json_object_value(object, i), rule_id,
                               item_field, static_base, &list->items,
                               &list->count, err, err_size) != 0) {
            free_offset_lists(lists, count);
            return -1;
        }
    }
    *lists_out = lists;
    *count_out = count;
    return 0;
}

/* {configuration_id: [inputs, ...]} with one exact call per occurrence. */
static int parse_occurrences(const Json *object, const char *rule_id,
                             PpcOccurrenceList **out, size_t *count_out,
                             char *err, size_t err_size)
{
    size_t count;
    PpcOccurrenceList *lists;
    size_t i;
    if (object != NULL && json_type(object) != JSON_OBJECT) {
        set_err(err, err_size, "recording: rule %s: occurrences must be an "
                "object", rule_id);
        return -1;
    }
    count = json_object_size(object);
    lists = xcalloc(count, sizeof(PpcOccurrenceList));
    for (i = 0; i < count; i++) {
        PpcOccurrenceList *list = &lists[i];
        const char *config = json_object_key(object, i);
        Json *items = json_object_value(object, i);
        size_t j;
        if (config == NULL || strlen(config) >= sizeof(list->config)) {
            set_err(err, err_size, "recording: rule %s: occurrence "
                    "configuration is too long", rule_id);
            goto fail;
        }
        if (items != NULL && json_type(items) != JSON_ARRAY) {
            set_err(err, err_size, "recording: rule %s: occurrences[%s] must "
                    "be an array", rule_id, config);
            goto fail;
        }
        snprintf(list->config, sizeof(list->config), "%s", config);
        list->count = json_array_size(items);
        list->items = xcalloc(list->count, sizeof(PpcInputs));
        for (j = 0; j < list->count; j++) {
            if (parse_input_object(json_array_get(items, j), &list->items[j],
                                   err, err_size) != 0) {
                goto fail;
            }
        }
    }
    *out = lists;
    *count_out = count;
    return 0;
fail:
    for (i = 0; i < count; i++) {
        free(lists[i].items);
    }
    free(lists);
    return -1;
}

static int parse_rule_response(PpcMachine *machine, const Json *item,
                               PpcRule *rule, char *err, size_t err_size)
{
    Json *response = json_object_get(item, "response");
    size_t j;
    if (response != NULL && json_type(response) != JSON_ARRAY) {
        set_err(err, err_size, "recording: rule %s: response must be an "
                "array", rule->id);
        return -1;
    }
    rule->n_response = json_array_size(response);
    rule->response = xcalloc(rule->n_response, sizeof(PpcRuleResponse));
    for (j = 0; j < rule->n_response; j++) {
        Json *entry = json_array_get(response, j);
        uint64_t offset;
        uint64_t value;
        Json *value_obj = json_object_get(entry, "value");
        const char *value_text;
        if (parse_static_offset(json_object_get(entry, "static_offset"),
                                "response offset", &offset,
                                err, err_size) != 0) {
            return -1;
        }
        value_text = json_object_string(value_obj, "value", NULL);
        if (parse_hex_u64(value_text, &value) != 0 || value > 0xFF) {
            set_err(err, err_size, "recording: bad response byte");
            return -1;
        }
        if (offset > PPC_MASK64 - machine->static_base) {
            set_err(err, err_size, "recording: response offset overflows");
            return -1;
        }
        rule->response[j].addr = machine->static_base + offset;
        rule->response[j].value = (uint8_t)value;
    }
    return 0;
}

/* Parse one rule's structured return once.  This is the only reader of the
 * ``returns`` object: the runner uses the parsed kind/reg/size/payload and
 * never re-reads JSON or allocates.  Buffer sizes are bounded by the fixture
 * schema (64 KiB); a register return is at most one 64-bit value. */
int ppc_rule_returns_parse(PpcRule *rule, const Json *item,
                           char *err, size_t err_size)
{
    Json *returns = json_object_get(item, "returns");
    PpcRuleReturn parsed;
    const char *kind;
    Json *value;
    Json *bytes;
    int64_t size;
    size_t i;

    memset(&parsed, 0, sizeof(parsed));
    parsed.reg = -1;
    if (returns == NULL || json_is_null(returns)) {
        free(rule->returns.payload);
        free(rule->returns.missing);
        memset(&rule->returns, 0, sizeof(rule->returns));
        rule->returns.reg = -1;
        return 0;
    }
    if (json_type(returns) != JSON_OBJECT) {
        set_err(err, err_size, "recording: rule %s: returns must be an "
                "object", rule->id);
        return -1;
    }
    kind = json_object_string(returns, "kind", NULL);
    if (kind == NULL) {
        set_err(err, err_size, "recording: rule %s: returns.kind is missing "
                "or not a string", rule->id);
        return -1;
    }
    if (strcmp(kind, "buffer") == 0) {
        parsed.kind = PPC_RETURN_KIND_BUFFER;
    } else if (strcmp(kind, "register") == 0) {
        parsed.kind = PPC_RETURN_KIND_REGISTER;
    } else {
        set_err(err, err_size, "recording: rule %s: returns.kind %s is not "
                "buffer or register", rule->id, kind);
        return -1;
    }
    value = json_object_get(returns, "size");
    if (value == NULL || json_type(value) != JSON_NUMBER) {
        set_err(err, err_size, "recording: rule %s: returns.size is missing "
                "or not a number", rule->id);
        return -1;
    }
    size = json_number(value);
    if (size < 0) {
        set_err(err, err_size, "recording: rule %s: returns.size %lld is "
                "negative", rule->id, (long long)size);
        return -1;
    }
    if (parsed.kind == PPC_RETURN_KIND_BUFFER) {
        if ((uint64_t)size > PPC_MAX_RETURN_BYTES) {
            set_err(err, err_size, "recording: rule %s: returns.size %lld "
                    "exceeds %u", rule->id, (long long)size,
                    PPC_MAX_RETURN_BYTES);
            return -1;
        }
        value = json_object_get(returns, "reg");
        if (value != NULL && !json_is_null(value)) {
            set_err(err, err_size, "recording: rule %s: returns.reg must be "
                    "null for a buffer return", rule->id);
            return -1;
        }
    } else {
        if ((uint64_t)size > PPC_MAX_RETURN_REG_SIZE) {
            set_err(err, err_size, "recording: rule %s: returns.size %lld "
                    "exceeds %u for a register return", rule->id,
                    (long long)size, PPC_MAX_RETURN_REG_SIZE);
            return -1;
        }
        value = json_object_get(returns, "reg");
        if (value == NULL || json_type(value) != JSON_NUMBER) {
            set_err(err, err_size, "recording: rule %s: returns.reg is "
                    "missing or not a number", rule->id);
            return -1;
        }
        if (json_number(value) < 0 || json_number(value) > 31) {
            set_err(err, err_size, "recording: rule %s: returns.reg %lld is "
                    "not 0..31", rule->id, (long long)json_number(value));
            return -1;
        }
    }
    bytes = json_object_get(returns, "bytes");
    if (bytes == NULL || json_type(bytes) != JSON_ARRAY
            || json_array_size(bytes) != (size_t)size) {
        set_err(err, err_size, "recording: rule %s: returns.bytes must be an "
                "array of %lld byte(s)", rule->id, (long long)size);
        return -1;
    }
    if (size != 0) {
        parsed.payload = xcalloc((size_t)size, 1);
        parsed.missing = xcalloc((size_t)size, 1);
    }
    parsed.size = (uint32_t)size;
    if (parsed.kind == PPC_RETURN_KIND_REGISTER) {
        parsed.reg = (int)json_number(json_object_get(returns, "reg"));
    }
    for (i = 0; i < (size_t)size; i++) {
        Json *entry = json_array_get(bytes, i);
        int64_t byte;
        if (entry == NULL || json_is_null(entry)) {
            parsed.missing[i] = 1;
            continue;
        }
        if (json_type(entry) != JSON_NUMBER) {
            free(parsed.payload);
            free(parsed.missing);
            set_err(err, err_size, "recording: rule %s: returns.bytes[%zu] "
                    "is not a byte or null", rule->id, i);
            return -1;
        }
        byte = json_number(entry);
        if (byte < 0 || byte > 0xFF) {
            free(parsed.payload);
            free(parsed.missing);
            set_err(err, err_size, "recording: rule %s: returns.bytes[%zu] "
                    "is not a byte or null", rule->id, i);
            return -1;
        }
        parsed.payload[i] = (uint8_t)byte;
    }
    /* Commit: the old buffers go even when the replacement is a valid
     * zero-length return (both new pointers are NULL then). */
    free(rule->returns.payload);
    free(rule->returns.missing);
    rule->returns = parsed;
    return 0;
}

static int hex_digit_value(char digit)
{
    if (digit >= '0' && digit <= '9') {
        return digit - '0';
    }
    if (digit >= 'a' && digit <= 'f') {
        return digit - 'a' + 10;
    }
    if (digit >= 'A' && digit <= 'F') {
        return digit - 'A' + 10;
    }
    return -1;
}

/* Decode a hex string into a bounded, allocated byte array.  Used by the
 * record_buffers descriptors, whose payloads are contiguous blobs. */
static int parse_hex_data(const Json *value, const char *field, size_t max,
                          uint8_t **out, size_t *size_out,
                          char *err, size_t err_size)
{
    const char *text = json_string(value);
    size_t length;
    size_t i;
    uint8_t *data;

    if (text == NULL) {
        set_err(err, err_size, "%s: expected a hex string", field);
        return -1;
    }
    length = strlen(text);
    if ((length & 1u) != 0) {
        set_err(err, err_size, "%s: hex string has an odd length", field);
        return -1;
    }
    if (length / 2 > max) {
        set_err(err, err_size, "%s: %zu bytes exceed %zu", field,
                length / 2, max);
        return -1;
    }
    data = record_calloc(length / 2, 1);
    if (data == NULL) {
        set_err(err, err_size, "%s: out of memory", field);
        return -1;
    }
    for (i = 0; i < length / 2; i++) {
        int high = hex_digit_value(text[2 * i]);
        int low = hex_digit_value(text[2 * i + 1]);
        if (high < 0 || low < 0) {
            free(data);
            set_err(err, err_size, "%s: bad hex digit at byte %zu", field, i);
            return -1;
        }
        data[i] = (uint8_t)((high << 4) | low);
    }
    *out = data;
    *size_out = length / 2;
    return 0;
}

static int parse_record_number(const Json *value, const char *field,
                               uint64_t *out, char *err, size_t err_size)
{
    int64_t number;
    if (value == NULL || json_type(value) != JSON_NUMBER) {
        set_err(err, err_size, "%s: expected a non-negative number", field);
        return -1;
    }
    number = json_number(value);
    if (number < 0) {
        set_err(err, err_size, "%s: %lld is negative", field,
                (long long)number);
        return -1;
    }
    *out = (uint64_t)number;
    return 0;
}

/* A target is either absent (no name) or {name, site:null|address}; a null
 * site matches every call of the rule's key name. */
static int parse_record_target(const Json *value, const char *field,
                               PpcRecordTarget *out, char *err,
                               size_t err_size)
{
    const char *name;
    Json *site;

    memset(out, 0, sizeof(*out));
    if (value == NULL || json_is_null(value)) {
        return 0;
    }
    if (json_type(value) != JSON_OBJECT) {
        set_err(err, err_size, "%s: expected a target object", field);
        return -1;
    }
    name = json_object_string(value, "name", NULL);
    if (name == NULL || name[0] == '\0'
            || strlen(name) >= sizeof(out->name)) {
        set_err(err, err_size, "%s.name is missing or too long", field);
        return -1;
    }
    snprintf(out->name, sizeof(out->name), "%s", name);
    out->has_name = 1;
    site = json_object_get(value, "site");
    if (site != NULL && !json_is_null(site)) {
        if (parse_emulator_address(site, field, 0, &out->site, NULL,
                                   err, err_size) != 0) {
            return -1;
        }
        out->has_site = 1;
    }
    return 0;
}

/* Parse one record_buffers entry.  Fields the Python replay reads are
 * explicit data here; array order is preserved and every allocation is
 * bounded. */
static int parse_record_buffer(const Json *item, PpcRecordBuffer *rb,
                               const char *rule_id, size_t index,
                               char *err, size_t err_size)
{
    char label[160];
    char field[200];
    const Json *value;
    Json *parts;
    size_t i;

    memset(rb, 0, sizeof(*rb));
    snprintf(label, sizeof(label), "recording: rule %s: record_buffers[%zu]",
             rule_id, index);

    snprintf(field, sizeof(field), "%s.pointer", label);
    if (parse_static_offset(json_object_get(item, "pointer"), field,
                            &rb->pointer, err, err_size) != 0) {
        return -1;
    }

    snprintf(field, sizeof(field), "%s.descriptor_prefix", label);
    {
        uint8_t *prefix = NULL;
        size_t prefix_size = 0;
        if (parse_hex_data(json_object_get(item, "descriptor_prefix"), field,
                           8, &prefix, &prefix_size, err, err_size) != 0) {
            return -1;
        }
        if (prefix_size != 8) {
            free(prefix);
            set_err(err, err_size, "%s must be 8 bytes", field);
            return -1;
        }
        memcpy(rb->prefix, prefix, 8);
        free(prefix);
    }

    snprintf(field, sizeof(field), "%s.b0", label);
    if (parse_emulator_address(json_object_get(item, "b0"), field, 0,
                               &rb->b0, NULL, err, err_size) != 0) {
        return -1;
    }
    snprintf(field, sizeof(field), "%s.b1", label);
    if (parse_emulator_address(json_object_get(item, "b1"), field, 0,
                               &rb->b1, NULL, err, err_size) != 0) {
        return -1;
    }

    snprintf(field, sizeof(field), "%s.open_target", label);
    if (parse_record_target(json_object_get(item, "open_target"), field,
                            &rb->open_target, err, err_size) != 0) {
        return -1;
    }
    snprintf(field, sizeof(field), "%s.fill_target", label);
    if (parse_record_target(json_object_get(item, "fill_target"), field,
                            &rb->fill_target, err, err_size) != 0) {
        return -1;
    }

    value = json_object_get(item, "fill_call_display");
    if (value == NULL || json_type(value) != JSON_STRING
            || strlen(json_string(value))
               >= sizeof(rb->fill_call_display)) {
        set_err(err, err_size, "%s.fill_call_display is missing or too long",
                label);
        return -1;
    }
    snprintf(rb->fill_call_display, sizeof(rb->fill_call_display), "%s",
             json_string(value));

    value = json_object_get(item, "payload_key");
    if (value != NULL && !json_is_null(value)) {
        if (json_type(value) != JSON_OBJECT) {
            set_err(err, err_size, "%s.payload_key: expected an object",
                    label);
            return -1;
        }
        snprintf(field, sizeof(field), "%s.payload_key.descriptor_offset",
                 label);
        if (parse_record_number(json_object_get(value, "descriptor_offset"),
                                field, &rb->payload_descriptor_offset,
                                err, err_size) != 0) {
            return -1;
        }
        snprintf(field, sizeof(field), "%s.payload_key.length_offset", label);
        if (parse_record_number(json_object_get(value, "length_offset"),
                                field, &rb->payload_length_offset,
                                err, err_size) != 0) {
            return -1;
        }
        snprintf(field, sizeof(field), "%s.payload_key.key", label);
        if (parse_hex_data(json_object_get(value, "key"), field,
                           PPC_MAX_RECORD_KEY, &rb->payload_key,
                           &rb->payload_key_size, err, err_size) != 0) {
            return -1;
        }
        rb->has_payload_key = 1;
    }

    value = json_object_get(item, "payload");
    if (value != NULL && !json_is_null(value)) {
        snprintf(field, sizeof(field), "%s.payload", label);
        if (parse_hex_data(value, field, PPC_MAX_RECORD_PAYLOAD,
                           &rb->payload, &rb->payload_size,
                           err, err_size) != 0) {
            return -1;
        }
        rb->has_payload = 1;
    }

    parts = json_object_get(item, "parts");
    if (parts != NULL) {
        if (json_type(parts) != JSON_ARRAY) {
            set_err(err, err_size, "%s.parts must be an array", label);
            return -1;
        }
        if (json_array_size(parts) > PPC_MAX_RECORD_PARTS) {
            set_err(err, err_size, "%s.parts has %zu entries, at most %u",
                    label, json_array_size(parts), PPC_MAX_RECORD_PARTS);
            return -1;
        }
        rb->parts = record_calloc(json_array_size(parts),
                                  sizeof(PpcRecordPart));
        if (rb->parts == NULL) {
            set_err(err, err_size, "%s.parts: out of memory", label);
            return -1;
        }
        rb->n_parts = json_array_size(parts);
        for (i = 0; i < rb->n_parts; i++) {
            Json *part = json_array_get(parts, i);
            Json *bytes;
            PpcRecordPart *out = &rb->parts[i];
            uint64_t offset;
            size_t k;
            if (part == NULL || json_type(part) != JSON_OBJECT) {
                set_err(err, err_size, "%s.parts[%zu] must be an object",
                        label, i);
                return -1;
            }
            snprintf(field, sizeof(field), "%s.parts[%zu].b1_offset",
                     label, i);
            if (parse_record_number(json_object_get(part, "b1_offset"),
                                    field, &offset, err, err_size) != 0) {
                return -1;
            }
            if (offset > 0xFFFFFFFFu) {
                set_err(err, err_size, "%s: %llu is too large", field,
                        (unsigned long long)offset);
                return -1;
            }
            out->b1_offset = (uint32_t)offset;
            bytes = json_object_get(part, "bytes");
            if (bytes == NULL || json_type(bytes) != JSON_ARRAY) {
                set_err(err, err_size, "%s.parts[%zu].bytes must be an array",
                        label, i);
                return -1;
            }
            if (json_array_size(bytes) > PPC_MAX_RECORD_PAYLOAD) {
                set_err(err, err_size, "%s.parts[%zu].bytes has %zu entries, "
                        "at most %u", label, i, json_array_size(bytes),
                        PPC_MAX_RECORD_PAYLOAD);
                return -1;
            }
            out->width = (uint32_t)json_array_size(bytes);
            out->bytes = record_calloc(out->width, 1);
            if (out->bytes == NULL) {
                set_err(err, err_size, "%s.parts[%zu].bytes: out of memory",
                        label, i);
                return -1;
            }
            out->missing = record_calloc(out->width, 1);
            if (out->missing == NULL) {
                set_err(err, err_size, "%s.parts[%zu].missing: out of memory",
                        label, i);
                return -1;
            }
            for (k = 0; k < out->width; k++) {
                Json *entry = json_array_get(bytes, k);
                int64_t byte;
                if (json_is_null(entry)) {
                    out->missing[k] = 1;
                    continue;
                }
                if (json_type(entry) != JSON_NUMBER) {
                    set_err(err, err_size, "%s.parts[%zu].bytes[%zu] is not "
                            "a byte or null", label, i, k);
                    return -1;
                }
                byte = json_number(entry);
                if (byte < 0 || byte > 0xFF) {
                    set_err(err, err_size, "%s.parts[%zu].bytes[%zu] is not "
                            "a byte or null", label, i, k);
                    return -1;
                }
                out->bytes[k] = (uint8_t)byte;
            }
        }
    }
    return 0;
}

int ppc_rule_record_buffers_parse(PpcRule *rule, const Json *item,
                                  char *err, size_t err_size)
{
    Json *buffers = json_object_get(item, "record_buffers");
    Json *key;
    const char *name;
    size_t count;
    size_t i;

    ppc_rule_record_buffers_free(rule);
    if (buffers == NULL) {
        return 0;
    }
    if (json_type(buffers) != JSON_ARRAY) {
        set_err(err, err_size, "recording: rule %s: record_buffers must be "
                "an array", rule->id);
        return -1;
    }
    count = json_array_size(buffers);
    if (count > PPC_MAX_RECORD_BUFFERS) {
        set_err(err, err_size, "recording: rule %s: record_buffers has %zu "
                "entries, at most %u", rule->id, count,
                PPC_MAX_RECORD_BUFFERS);
        return -1;
    }
    if (count == 0) {
        return 0;
    }
    rule->record_buffers = record_calloc(count, sizeof(PpcRecordBuffer));
    if (rule->record_buffers == NULL) {
        set_err(err, err_size, "recording: rule %s: record_buffers: out of "
                "memory", rule->id);
        return -1;
    }
    rule->n_record_buffers = count;
    for (i = 0; i < count; i++) {
        if (parse_record_buffer(json_array_get(buffers, i),
                                &rule->record_buffers[i], rule->id, i,
                                err, err_size) != 0) {
            ppc_rule_record_buffers_free(rule);
            return -1;
        }
    }
    key = json_object_get(item, "key");
    if (key == NULL || json_type(key) != JSON_OBJECT) {
        set_err(err, err_size, "recording: rule %s: record_buffers needs "
                "key.name", rule->id);
        ppc_rule_record_buffers_free(rule);
        return -1;
    }
    name = json_object_string(key, "name", NULL);
    if (name == NULL || name[0] == '\0'
            || strlen(name) >= sizeof(rule->key_name)) {
        set_err(err, err_size, "recording: rule %s: record_buffers key.name "
                "is missing or too long", rule->id);
        ppc_rule_record_buffers_free(rule);
        return -1;
    }
    snprintf(rule->key_name, sizeof(rule->key_name), "%s", name);
    return 0;
}

static int parse_rule_v11(PpcMachine *machine, const Json *item,
                          PpcRule *rule, char *err, size_t err_size)
{
    const char *id = json_object_string(item, "id", NULL);
    const char *kind = json_object_string(item, "kind", NULL);
    Json *site;
    if (id == NULL) {
        set_err(err, err_size, "recording: rule without id");
        return -1;
    }
    snprintf(rule->id, sizeof(rule->id), "%s", id);
    /* An absent kind keeps the historical 1.0-style untyped rule; a
     * present kind must be import or scv-site (ppc_rules_prepare()). */
    if (kind != NULL) {
        snprintf(rule->mode, sizeof(rule->mode), "%s", kind);
    }
    site = json_object_get(item, "site");
    if (site != NULL && !json_is_null(site)) {
        if (parse_emulator_address(site, "rule site", 0, &rule->site, NULL,
                                   err, err_size) != 0) {
            return -1;
        }
        rule->has_site = 1;
    }
    if (parse_rule_response(machine, item, rule, err, err_size) != 0) {
        return -1;
    }
    if (parse_offset_lists(json_object_get(item, "skip_by_configuration"),
                           rule->id, "skip_by_configuration",
                           machine->static_base,
                           &rule->skip_by_config, &rule->n_skip_by_config,
                           err, err_size) != 0) {
        return -1;
    }
    if (parse_offset_lists(json_object_get(item,
                                           "unknown_by_configuration"),
                           rule->id, "unknown_by_configuration",
                           machine->static_base,
                           &rule->unknown_by_config,
                           &rule->n_unknown_by_config,
                           err, err_size) != 0) {
        return -1;
    }
    if (parse_offset_array(json_object_get(item, "payload_skip"), rule->id,
                           "payload_skip", machine->static_base,
                           &rule->payload_skip.items,
                           &rule->payload_skip.count,
                           err, err_size) != 0) {
        return -1;
    }
    if (parse_occurrences(json_object_get(item, "occurrences"), rule->id,
                          &rule->occurrences, &rule->n_occurrences,
                          err, err_size) != 0) {
        return -1;
    }
    if (ppc_rule_returns_parse(rule, item, err, err_size) != 0) {
        return -1;
    }
    if (ppc_rule_record_buffers_parse(rule, item, err, err_size) != 0) {
        return -1;
    }
    return 0;
}

static int parse_rules_v11(PpcMachine *machine, Json *recording, char *err,
                           size_t err_size)
{
    Json *rules = json_object_get(recording, "rules");
    size_t i;
    if (rules == NULL || json_type(rules) != JSON_ARRAY) {
        set_err(err, err_size, "recording: 1.1 rules must be an array");
        return -1;
    }
    machine->n_rules = json_array_size(rules);
    machine->rules = xcalloc(machine->n_rules, sizeof(PpcRule));
    for (i = 0; i < machine->n_rules; i++) {
        if (parse_rule_v11(machine, json_array_get(rules, i),
                           &machine->rules[i], err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static int parse_rules(PpcMachine *machine, Json *recording, char *err,
                       size_t err_size)
{
    Json *rules = json_object_get(recording, "rules");
    size_t i;
    machine->n_rules = json_array_size(rules);
    machine->rules = xcalloc(machine->n_rules, sizeof(PpcRule));
    for (i = 0; i < machine->n_rules; i++) {
        Json *item = json_array_get(rules, i);
        PpcRule *rule = &machine->rules[i];
        const char *id = json_object_string(item, "id", NULL);
        Json *response;
        Json *skip;
        Json *unknown;
        Json *site;
        size_t j;
        if (id == NULL) {
            set_err(err, err_size, "recording: rule without id");
            return -1;
        }
        snprintf(rule->id, sizeof(rule->id), "%s", id);
        site = json_object_get(item, "site");
        if (site != NULL && !json_is_null(site)) {
            if (parse_emulator_address(site, "rule site", 0, &rule->site,
                                       NULL, err, err_size) != 0) {
                return -1;
            }
            rule->has_site = 1;
        }
        response = json_object_get(item, "response");
        rule->n_response = json_array_size(response);
        rule->response = xcalloc(rule->n_response, sizeof(PpcRuleResponse));
        for (j = 0; j < rule->n_response; j++) {
            Json *entry = json_array_get(response, j);
            uint64_t offset;
            uint64_t value;
            Json *value_obj = json_object_get(entry, "value");
            const char *value_text;
            if (parse_static_offset(json_object_get(entry, "static_offset"),
                                    "response offset", &offset,
                                    err, err_size) != 0) {
                return -1;
            }
            value_text = json_object_string(value_obj, "value", NULL);
            if (parse_hex_u64(value_text, &value) != 0 || value > 0xFF) {
                set_err(err, err_size, "recording: bad response byte");
                return -1;
            }
            if (offset > PPC_MASK64 - machine->static_base) {
                set_err(err, err_size, "recording: response offset "
                        "overflows");
                return -1;
            }
            rule->response[j].addr = machine->static_base + offset;
            rule->response[j].value = (uint8_t)value;
        }
        skip = json_object_get(item, "skip");
        rule->n_skip = json_array_size(skip);
        rule->skip = xcalloc(rule->n_skip, sizeof(uint64_t));
        for (j = 0; j < rule->n_skip; j++) {
            uint64_t offset;
            if (parse_static_offset(json_array_get(skip, j), "skip offset",
                                    &offset, err, err_size) != 0) {
                return -1;
            }
            if (offset > PPC_MASK64 - machine->static_base) {
                set_err(err, err_size, "recording: skip offset overflows");
                return -1;
            }
            rule->skip[j] = machine->static_base + offset;
        }
        unknown = json_object_get(item, "unknown");
        rule->n_unknown = json_array_size(unknown);
        rule->unknown = xcalloc(rule->n_unknown, sizeof(uint64_t));
        for (j = 0; j < rule->n_unknown; j++) {
            uint64_t offset;
            if (parse_static_offset(json_array_get(unknown, j),
                                    "unknown offset", &offset,
                                    err, err_size) != 0) {
                return -1;
            }
            if (offset > PPC_MASK64 - machine->static_base) {
                set_err(err, err_size, "recording: unknown offset "
                        "overflows");
                return -1;
            }
            rule->unknown[j] = machine->static_base + offset;
        }
        if (parse_inputs(json_object_get(item, "inputs"), machine->config,
                         &rule->inputs, &rule->has_inputs,
                         err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Stub plan                                                          */
/* ------------------------------------------------------------------ */

static int find_rule(const PpcMachine *machine, const char *id)
{
    size_t i;
    for (i = 0; i < machine->n_rules; i++) {
        if (strcmp(machine->rules[i].id, id) == 0) {
            return (int)i;
        }
    }
    return -1;
}

/* Every descriptor kind may carry word.value (the instruction word that
 * selected the stub).  Parse it once here, generically, so the runtime can
 * quote the captured descriptor word instead of re-reading mutable image
 * bytes and so new word-carrying kinds share this path. */
static int parse_stub_word(PpcStub *stub, const Json *item, char *err,
                           size_t err_size)
{
    Json *word = json_object_get(item, "word");
    uint64_t value;
    if (word == NULL) {
        return 0;
    }
    if (parse_hex_u64(json_object_string(word, "value", NULL), &value) != 0
            || value > UINT32_MAX) {
        set_err(err, err_size, "plan: bad word at 0x%llx",
                (unsigned long long)stub->site);
        return -1;
    }
    stub->word = (uint32_t)value;
    return 0;
}

static int parse_opaque_init_item(Json *item, PpcStub *stub,
                                  char *err, size_t err_size)
{
    Json *written = json_object_get(item, "written");
    Json *resolved = json_object_get(item, "resolved");
    Json *pointers = json_object_get(item, "space_pointers");
    size_t j;

    stub->argument_size = (uint32_t)json_object_number(
        item, "argument_size", 0);
    stub->n_written = json_array_size(written);
    stub->written = xcalloc(stub->n_written, sizeof(uint64_t));
    for (j = 0; j < stub->n_written; j++) {
        if (parse_emulator_address(json_array_get(written, j),
                                   "written address", 0,
                                   &stub->written[j], NULL,
                                   err, err_size) != 0) {
            return -1;
        }
    }
    stub->n_resolved = json_array_size(resolved);
    stub->resolved = xcalloc(stub->n_resolved, sizeof(PpcResolvedByte));
    for (j = 0; j < stub->n_resolved; j++) {
        Json *entry = json_array_get(resolved, j);
        uint64_t value;
        if (parse_emulator_address(json_object_get(entry, "address"),
                                   "resolved address", 0,
                                   &stub->resolved[j].address, NULL,
                                   err, err_size) != 0
                || parse_hex_u64(json_object_string(entry, "value", NULL),
                                 &value) != 0
                || value > 0xFF) {
            set_err(err, err_size, "plan: bad resolved byte");
            return -1;
        }
        stub->resolved[j].value = (uint8_t)value;
    }
    stub->n_space_pointers = json_array_size(pointers);
    if (stub->n_space_pointers > 8) {
        set_err(err, err_size, "plan: too many space pointers");
        return -1;
    }
    for (j = 0; j < stub->n_space_pointers; j++) {
        Json *entry = json_array_get(pointers, j);
        if (parse_emulator_address(json_object_get(entry, "slot"),
                                   "space pointer slot", 0,
                                   &stub->space_pointers[j].slot,
                                   NULL, err, err_size) != 0
                || parse_hex_u64(json_object_string(entry, "offset", NULL),
                                 &stub->space_pointers[j].offset) != 0) {
            return -1;
        }
    }
    if (parse_emulator_address(json_object_get(item, "init_space"),
                               "init space", 0, &stub->init_space,
                               NULL, err, err_size) != 0) {
        return -1;
    }
    stub->init_size = (uint32_t)json_object_number(item, "init_size", 0);
    return 0;
}

static int parse_stubs(PpcMachine *machine, Json *plan, char *err,
                       size_t err_size)
{
    Json *stubs = json_object_get(plan, "stubs");
    size_t i;
    machine->n_stubs = json_array_size(stubs);
    machine->stubs = xcalloc(machine->n_stubs, sizeof(PpcStub));
    for (i = 0; i < machine->n_stubs; i++) {
        Json *item = json_array_get(stubs, i);
        PpcStub *stub = &machine->stubs[i];
        const PpcStubKindDesc *desc;
        const char *kind = json_object_string(item, "kind", NULL);
        const char *name = json_object_string(item, "name", NULL);
        if (kind == NULL || name == NULL) {
            set_err(err, err_size, "plan: stub without kind/name");
            return -1;
        }
        stub->service_rule = -1;
        desc = ppc_stub_kind_by_name(kind);
        if (desc == NULL) {
            set_err(err, err_size, "plan: unknown stub kind %s", kind);
            return -1;
        }
        stub->kind = (int)desc->kind;
        snprintf(stub->name, sizeof(stub->name), "%s", name);
        stub->rule = -1;
        if (parse_emulator_address(json_object_get(item, "site"),
                                   "stub site", 0, &stub->site, NULL,
                                   err, err_size) != 0) {
            return -1;
        }
        if (parse_stub_word(stub, item, err, err_size) != 0) {
            return -1;
        }
        if (desc->needs_word && json_object_get(item, "word") == NULL) {
            set_err(err, err_size, "plan: %s at 0x%llx has no word", kind,
                    (unsigned long long)stub->site);
            return -1;
        }
        if (desc->parse != NULL
                && desc->parse(stub, item, err, err_size) != 0) {
            return -1;
        }
        if (stub->kind == PPC_STUB_RECORDING_SCV
                || stub->kind == PPC_STUB_RECORDING_CALL) {
            const char *rule_id = json_object_string(item, "rule", NULL);
            int index = rule_id ? find_rule(machine, rule_id) : -1;
            if (stub->kind == PPC_STUB_RECORDING_CALL) {
                const char *mode = json_object_string(item, "mode", NULL);
                if (mode == NULL
                        || (strcmp(mode, "import") != 0
                            && strcmp(mode, "site") != 0)) {
                    set_err(err, err_size, "plan: stub %s mode %s is not "
                            "supported", name,
                            mode != NULL ? mode : "(missing)");
                    return -1;
                }
                stub->mode = ppc_stub_mode_by_name(mode);
            } else {
                stub->mode = ppc_stub_mode_by_name("scv-site");
            }
            if (stub->mode == NULL) {
                set_err(err, err_size, "plan: stub %s has no mode", name);
                return -1;
            }
            if (index < 0) {
                set_err(err, err_size, "plan: recording rule %s not found",
                        rule_id ? rule_id : "(null)");
                return -1;
            }
            stub->rule = index;
        } else if (stub->kind == PPC_STUB_UNKNOWN_RESULT_SCV) {
            Json *sizes = json_object_get(item, "sizes");
            Json *opaque = json_object_get(item, "opaque");
            size_t j;
            stub->n_sizes = json_array_size(sizes);
            if (stub->n_sizes > 8 || json_array_size(opaque) > 16) {
                set_err(err, err_size, "plan: scv table too large");
                return -1;
            }
            for (j = 0; j < stub->n_sizes; j++) {
                Json *entry = json_array_get(sizes, j);
                stub->sizes[j].number = (uint32_t)json_object_number(
                    entry, "number", 0);
                stub->sizes[j].size = (uint32_t)json_object_number(
                    entry, "size", 0);
            }
            stub->n_opaque = json_array_size(opaque);
            for (j = 0; j < stub->n_opaque; j++) {
                stub->opaque[j] = (uint32_t)json_number(
                    json_array_get(opaque, j));
            }
        } else if (stub->kind == PPC_STUB_COMPILER_HELPER) {
            const char *helper = json_object_string(item, "helper", NULL);
            if (helper == NULL
                    || (strcmp(helper, "copy") != 0
                        && strcmp(helper, "fill") != 0)) {
                set_err(err, err_size, "plan: bad compiler helper");
                return -1;
            }
            stub->helper_copy = strcmp(helper, "copy") == 0;
            stub->max_len = (uint32_t)json_object_number(item, "max_len", 0);
        } else if (stub->kind == PPC_STUB_OPAQUE_INIT) {
            if (parse_opaque_init_item(item, stub, err, err_size) != 0) {
                return -1;
            }
        } else if (stub->kind == PPC_STUB_BOUNDARY) {
            const char *import = json_object_string(item, "import", NULL);
            snprintf(stub->label, sizeof(stub->label), "%s",
                     import != NULL ? import : name);
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Image                                                              */
/* ------------------------------------------------------------------ */

static int build_image(PpcMachine *machine, Json *image, const uint8_t *bin,
                       size_t bin_size, const char *bin_name, char *err,
                       size_t err_size)
{
    Json *memory = json_object_get(image, "memory");
    Json *segments = json_object_get(memory, "segments");
    const char *expected_bin_sha = json_object_string(memory, "bin_sha256",
                                                      NULL);
    const char *expected_sha = json_object_string(memory, "sha256", NULL);
    char digest[65];
    int64_t size;
    size_t i;

    size = json_object_number(memory, "size", -1);
    if (size < 0) {
        set_err(err, err_size, "image: bad memory size");
        return -1;
    }
    if (size <= 0) {
        set_err(err, err_size, "image: empty memory");
        return -1;
    }
    if (expected_bin_sha == NULL) {
        set_err(err, err_size, "image: missing bin sha256");
        return -1;
    }
    sha256_hex(bin, bin_size, digest);
    if (strcmp(digest, expected_bin_sha) != 0) {
        set_err(err, err_size, "%s: sha256 %s != %s", bin_name, digest,
                expected_bin_sha);
        return -1;
    }
    ppc_machine_init(machine, (size_t)size);
    for (i = 0; i < json_array_size(segments); i++) {
        Json *segment = json_array_get(segments, i);
        uint64_t start;
        int64_t length = json_object_number(segment, "length", -1);
        int64_t offset = json_object_number(segment, "bin_offset", -1);
        const char *want = json_object_string(segment, "sha256", NULL);
        if (parse_emulator_address(json_object_get(segment, "start"),
                                   "segment start", 0, &start, NULL,
                                   err, err_size) != 0) {
            return -1;
        }
        if (length < 0 || offset < 0
                || (uint64_t)offset + (uint64_t)length > bin_size
                || start > (uint64_t)size
                || (uint64_t)length > (uint64_t)size - start
                || want == NULL) {
            set_err(err, err_size, "image: invalid segment");
            return -1;
        }
        sha256_hex(bin + offset, (size_t)length, digest);
        if (strcmp(digest, want) != 0) {
            set_err(err, err_size, "%s: segment at 0x%llx sha256 %s != %s",
                    bin_name, (unsigned long long)start, digest, want);
            return -1;
        }
        memcpy(machine->mem + start, bin + offset, (size_t)length);
        if (ppc_machine_add_owned_span(machine, start, (uint64_t)length)
                != 0) {
            set_err(err, err_size, "image: too many ownership spans");
            return -1;
        }
    }
    if (expected_sha == NULL) {
        set_err(err, err_size, "image: missing memory sha256");
        return -1;
    }
    sha256_hex(machine->mem, machine->mem_size, digest);
    if (strcmp(digest, expected_sha) != 0) {
        set_err(err, err_size, "%s: image sha256 %s != %s", bin_name,
                digest, expected_sha);
        return -1;
    }
    {
        Json *program = json_object_get(image, "program");
        const char *name = json_object_string(program, "name", NULL);
        const char *kind = json_object_string(program, "kind", NULL);
        if (name == NULL || kind == NULL) {
            set_err(err, err_size, "image: missing program name/kind");
            return -1;
        }
        snprintf(machine->program_name, sizeof(machine->program_name), "%s",
                 name);
        snprintf(machine->program_kind, sizeof(machine->program_kind), "%s",
                 kind);
    }
    if (parse_emulator_address(json_object_get(
                                   json_object_get(image, "program"),
                                   "code_base"),
                               "program.code_base", 0,
                               &machine->code_base, NULL,
                               err, err_size) != 0) {
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                        */
/* ------------------------------------------------------------------ */

static int check_plan_phases(Json *plan, uint64_t plan_pc, char *err,
                             size_t err_size)
{
    Json *phases = json_object_get(plan, "phases");
    Json *activation = json_object_get(plan, "activation_return");
    Json *initial = json_object_get(plan, "initial_pc");
    Json *phase;
    const char *name;
    uint64_t phase_pc;
    uint64_t initial_pc;

    if (json_array_size(phases) != 1) {
        set_err(err, err_size, "plan: activation phases are not supported");
        return -1;
    }
    phase = json_array_get(phases, 0);
    name = json_object_string(phase, "name", NULL);
    if (name == NULL || strcmp(name, "main") != 0) {
        set_err(err, err_size, "plan: phase %s is not supported (only main)",
                name != NULL ? name : "(unnamed)");
        return -1;
    }
    if (parse_emulator_address(json_object_get(phase, "pc"), "phase.pc", 0,
                               &phase_pc, NULL, err, err_size) != 0) {
        return -1;
    }
    if (phase_pc != plan_pc) {
        set_err(err, err_size, "plan: main phase pc 0x%llx does not match "
                "plan.pc 0x%llx", (unsigned long long)phase_pc,
                (unsigned long long)plan_pc);
        return -1;
    }
    if (activation != NULL && !json_is_null(activation)) {
        set_err(err, err_size, "plan: activation phases are not supported");
        return -1;
    }
    if (initial != NULL && !json_is_null(initial)) {
        if (parse_emulator_address(initial, "plan.initial_pc", 0,
                                   &initial_pc, NULL, err, err_size) != 0) {
            return -1;
        }
        if (initial_pc != plan_pc) {
            set_err(err, err_size, "plan: initial_pc 0x%llx does not match "
                    "plan.pc 0x%llx", (unsigned long long)initial_pc,
                    (unsigned long long)plan_pc);
            return -1;
        }
    }
    return 0;
}

static int apply_plan_files(PpcMachine *machine, const char *dir,
                            const char *entry, int schema_minor,
                            PpcPlanInfo *info,
                            char *err, size_t err_size)
{
    Json *plan = NULL;
    Json *recording = NULL;
    Json *configurations;
    const char *config;
    const char *plan_entry;
    const char *program;
    uint64_t plan_pc = 0;
    uint64_t config_pc = 0;
    uint64_t static_base = 0;
    char name[128];
    int config_seen = 0;
    size_t i;
    int result = -1;

    snprintf(name, sizeof(name), "entry-%s.json", entry);
    plan = load_json(dir, name, err, err_size);
    if (plan == NULL) {
        goto done;
    }
    {
        const char *version = json_object_string(plan, "schema_version", NULL);
        const char *kind = json_object_string(plan, "kind", NULL);
        if (schema_minor_of(version) != schema_minor
                || kind == NULL || strcmp(kind, "entry-stub-plan") != 0) {
            set_err(err, err_size, "plan: wrong schema/kind");
            goto done;
        }
    }
    config = json_object_string(plan, "config", NULL);
    plan_entry = json_object_string(plan, "entry", NULL);
    if (config == NULL || plan_entry == NULL) {
        set_err(err, err_size, "plan: missing config/entry");
        goto done;
    }
    if (strcmp(plan_entry, entry) != 0) {
        set_err(err, err_size, "plan: entry %s != %s", plan_entry, entry);
        goto done;
    }
    if (parse_emulator_address(json_object_get(plan, "pc"), "plan.pc", 0,
                               &plan_pc, NULL, err, err_size) != 0) {
        goto done;
    }
    if (schema_minor >= 1
            && check_plan_phases(plan, plan_pc, err, err_size) != 0) {
        goto done;
    }
    recording = load_json(dir, "recording.json", err, err_size);
    if (recording == NULL) {
        goto done;
    }
    {
        const char *version = json_object_string(recording,
                                                 "schema_version", NULL);
        const char *kind = json_object_string(recording, "kind", NULL);
        if (schema_minor_of(version) != schema_minor
                || kind == NULL
                || strcmp(kind, "executable-recording") != 0) {
            set_err(err, err_size, "recording.json: wrong schema/kind");
            goto done;
        }
    }
    program = json_object_string(recording, "program", NULL);
    if (program == NULL) {
        set_err(err, err_size, "recording.json: missing program");
        goto done;
    }
    if (parse_emulator_address(json_object_get(recording, "static_base"),
                               "recording.static_base", 0,
                               &static_base, NULL,
                               err, err_size) != 0) {
        goto done;
    }
    configurations = json_object_get(recording, "configurations");
    for (i = 0; i < json_array_size(configurations); i++) {
        Json *item = json_array_get(configurations, i);
        const char *item_entry = json_object_string(item, "entry", NULL);
        const char *item_id;
        if (item_entry == NULL || strcmp(item_entry, entry) != 0) {
            continue;
        }
        if (config_seen) {
            set_err(err, err_size, "recording: duplicate configuration for "
                    "entry %s", entry);
            goto done;
        }
        item_id = json_object_string(item, "id", NULL);
        if (item_id == NULL || strcmp(item_id, config) != 0) {
            set_err(err, err_size, "recording: configuration %s does not "
                    "match plan config %s", item_id ? item_id : "(null)",
                    config);
            goto done;
        }
        if (schema_minor >= 1) {
            Json *phases = json_object_get(item, "phases");
            Json *phase = json_array_get(phases, 0);
            if (json_array_size(phases) != 1
                    || phase == NULL || json_string(phase) == NULL
                    || strcmp(json_string(phase), "main") != 0) {
                set_err(err, err_size, "recording: activation phases are "
                        "not supported");
                goto done;
            }
        }
        if (parse_emulator_address(json_object_get(item, "pc"),
                                   "configuration.pc", 0, &config_pc, NULL,
                                   err, err_size) != 0) {
            goto done;
        }
        config_seen = 1;
    }
    if (!config_seen) {
        set_err(err, err_size, "recording: no configuration for entry %s",
                entry);
        goto done;
    }
    if (config_pc != plan_pc) {
        set_err(err, err_size, "plan.pc 0x%llx does not match recording pc "
                "0x%llx", (unsigned long long)plan_pc,
                (unsigned long long)config_pc);
        goto done;
    }
    machine->static_base = static_base;
    snprintf(machine->config, sizeof(machine->config), "%s", config);
    snprintf(machine->entry, sizeof(machine->entry), "%s", entry);
    if (schema_minor >= 1) {
        if (parse_rules_v11(machine, recording, err, err_size) != 0) {
            goto done;
        }
    } else if (parse_rules(machine, recording, err, err_size) != 0) {
        goto done;
    }
    if (parse_stubs(machine, plan, err, err_size) != 0) {
        goto done;
    }
    if (ppc_field_sizes_parse(machine, recording, err, err_size) != 0) {
        goto done;
    }
    /* Validate the whole rule plan before execution starts: unsupported
     * features, stub/rule kind mismatches and malformed tables fail the
     * load with the prepare diagnostic. */
    if (ppc_rules_prepare(machine, err, err_size) != 0) {
        goto done;
    }
    if (info != NULL) {
        memset(info, 0, sizeof(*info));
        info->plan_pc = plan_pc;
        info->config_pc = config_pc;
        info->static_base = static_base;
        info->schema_minor = schema_minor;
        snprintf(info->config, sizeof(info->config), "%s", config);
        snprintf(info->program, sizeof(info->program), "%s", program);
        snprintf(info->entry, sizeof(info->entry), "%s", entry);
    }
    result = 0;
done:
    json_free(plan);
    json_free(recording);
    return result;
}

int ppc_plan_load_merge(const char *dir, const char *entry,
                        uint64_t preserve_after_site, PpcMachine *machine,
                        PpcPlanInfo *info, char *err, size_t err_size)
{
    Json *manifest = NULL;
    const char *names[2];
    char plan_name[128];
    int schema_minor = 0;
    PpcStub *extra = NULL;
    size_t n_extra = 0;
    size_t i;
    int result = -1;

    if (preserve_after_site != 0 && machine != NULL && machine->stubs != NULL) {
        for (i = 0; i < machine->n_stubs; i++) {
            if (machine->stubs[i].site >= preserve_after_site) {
                n_extra++;
            }
        }
        if (n_extra > 0) {
            size_t out = 0;
            extra = xcalloc(n_extra, sizeof(*extra));
            for (i = 0; i < machine->n_stubs; i++) {
                if (machine->stubs[i].site >= preserve_after_site) {
                    extra[out++] = machine->stubs[i];
                } else {
                    free(machine->stubs[i].written);
                    free(machine->stubs[i].resolved);
                }
            }
        } else {
            for (i = 0; i < machine->n_stubs; i++) {
                free(machine->stubs[i].written);
                free(machine->stubs[i].resolved);
            }
        }
        free(machine->stubs);
        machine->stubs = NULL;
        machine->n_stubs = 0;
        machine->stub_hash_ready = 0;
    }

    manifest = load_json(dir, "manifest.json", err, err_size);
    if (manifest == NULL) {
        goto done;
    }
    if (verify_manifest_header(manifest, entry, &schema_minor, err,
                               err_size) != 0) {
        goto done;
    }
    snprintf(plan_name, sizeof(plan_name), "entry-%s.json", entry);
    names[0] = plan_name;
    names[1] = "recording.json";
    if (verify_manifest_named(dir, manifest, names, 2, err, err_size) != 0) {
        goto done;
    }
    result = apply_plan_files(machine, dir, entry, schema_minor, info, err,
                              err_size);
    if (result == 0 && n_extra > 0) {
        PpcStub *merged = realloc(machine->stubs,
                                  (machine->n_stubs + n_extra) * sizeof(*merged));
        if (merged == NULL) {
            set_err(err, err_size, "out of memory merging member stubs");
            result = -1;
            goto done;
        }
        memcpy(merged + machine->n_stubs, extra, n_extra * sizeof(*extra));
        machine->stubs = merged;
        machine->n_stubs += n_extra;
        machine->stub_hash_ready = 0;
        free(extra);
        extra = NULL;
        n_extra = 0;
    }
done:
    if (extra != NULL) {
        for (i = 0; i < n_extra; i++) {
            free(extra[i].written);
            free(extra[i].resolved);
        }
        free(extra);
    }
    json_free(manifest);
    return result;
}

int ppc_plan_load(const char *dir, const char *entry, PpcMachine *machine,
                  PpcPlanInfo *info, char *err, size_t err_size)
{
    return ppc_plan_load_merge(dir, entry, 0u, machine, info, err, err_size);
}

int ppc_plan_apply_srvpgm_opaque_init(const char *srv_fixture_dir,
                                      uint64_t object_base,
                                      uint64_t img_static_base,
                                      uint64_t rt_static_base,
                                      PpcMachine *machine,
                                      char *err, size_t err_size)
{
    char manifest_path[1024], entry_name[128], plan_file[160], plan_path[1200];
    Json *manifest = NULL, *plan = NULL, *entries, *stubs;
    const char *first_entry;
    size_t i, count;
    int rc = -1;

    if (srv_fixture_dir == NULL || machine == NULL) {
        return 0;
    }
    if (snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
                 srv_fixture_dir) >= (int)sizeof(manifest_path)) {
        set_err(err, err_size, "service fixture path is too long");
        return -1;
    }
    if (access(manifest_path, F_OK) != 0) {
        return 0;
    }
    if (ppc_audit_allow(manifest_path, err, err_size) != 0) {
        return -1;
    }
    manifest = load_json(srv_fixture_dir, "manifest.json", err, err_size);
    if (manifest == NULL) {
        goto done;
    }
    entries = json_object_get(manifest, "entries");
    first_entry = json_array_size(entries) > 0
        ? json_string(json_array_get(entries, 0)) : NULL;
    if (first_entry == NULL || first_entry[0] == '\0'
            || strlen(first_entry) >= sizeof(entry_name)) {
        set_err(err, err_size, "service manifest has no entry");
        goto done;
    }
    snprintf(entry_name, sizeof(entry_name), "%s", first_entry);
    snprintf(plan_file, sizeof(plan_file), "entry-%s.json", entry_name);
    if (snprintf(plan_path, sizeof(plan_path), "%s/%s", srv_fixture_dir,
                 plan_file) >= (int)sizeof(plan_path)) {
        set_err(err, err_size, "service plan path is too long");
        goto done;
    }
    if (ppc_audit_allow(plan_path, err, err_size) != 0) {
        goto done;
    }
    plan = load_json(srv_fixture_dir, plan_file, err, err_size);
    if (plan == NULL) {
        goto done;
    }
    stubs = json_object_get(plan, "stubs");
    count = json_array_size(stubs);
    for (i = 0; i < count; i++) {
        Json *item = json_array_get(stubs, i);
        const char *kind = json_object_string(item, "kind", NULL);
        const char *name = json_object_string(item, "name", NULL);
        uint64_t orig_site = 0, init_static = 0, target_site;
        uint64_t written_bias;
        PpcStub parsed;
        size_t s, j;
        if (kind == NULL || strcmp(kind, "opaque-init") != 0) {
            continue;
        }
        if (parse_emulator_address(json_object_get(item, "site"), "stub site",
                                   0, &orig_site, NULL, err, err_size) != 0
                || parse_emulator_address(
                       json_object_get(item, "init_static_base"),
                       "init static base", 0, &init_static, NULL,
                       err, err_size) != 0) {
            goto done;
        }
        memset(&parsed, 0, sizeof(parsed));
        parsed.kind = PPC_STUB_OPAQUE_INIT;
        parsed.service_rule = -1;
        parsed.rule = -1;
        if (name != NULL) {
            snprintf(parsed.name, sizeof(parsed.name), "%s", name);
            snprintf(parsed.label, sizeof(parsed.label), "%s", name);
        }
        if (parse_opaque_init_item(item, &parsed, err, err_size) != 0) {
            free(parsed.written);
            free(parsed.resolved);
            goto done;
        }
        target_site = object_base + orig_site;
        written_bias = init_static == 0 ? rt_static_base : object_base;
        for (j = 0; j < parsed.n_written; j++) {
            parsed.written[j] += written_bias;
        }
        for (j = 0; j < parsed.n_resolved; j++) {
            parsed.resolved[j].address += written_bias;
        }
        for (j = 0; j < parsed.n_space_pointers; j++) {
            parsed.space_pointers[j].slot += object_base
                + (rt_static_base - img_static_base);
        }
        parsed.init_space += object_base;
        parsed.site = target_site;
        for (s = 0; s < machine->n_stubs; s++) {
            if (machine->stubs[s].site == target_site) {
                free(machine->stubs[s].written);
                free(machine->stubs[s].resolved);
                machine->stubs[s] = parsed;
                machine->stub_hash_ready = 0;
                break;
            }
        }
        if (s == machine->n_stubs) {
            free(parsed.written);
            free(parsed.resolved);
        }
    }
    rc = 0;
done:
    json_free(plan);
    json_free(manifest);
    return rc;
}

int ppc_fixture_load(const char *dir, const char *entry, PpcMachine *machine,
                     int *schema_minor, char *err, size_t err_size)
{
    Json *manifest = NULL;
    Json *image = NULL;
    Json *state = NULL;
    uint8_t *bin = NULL;
    size_t bin_size = 0;
    char name[128];
    int minor = 0;
    int result = -1;

    memset(machine, 0, sizeof(*machine));
    manifest = load_json(dir, "manifest.json", err, err_size);
    if (manifest == NULL) {
        goto done;
    }
    if (verify_manifest(dir, manifest, entry, &minor, err, err_size) != 0) {
        goto done;
    }
    snprintf(name, sizeof(name), "entry-%s.json", entry);
    if (!manifest_lists(manifest, name)) {
        set_err(err, err_size, "manifest.json: %s is not listed", name);
        goto done;
    }
    if (!manifest_lists(manifest, "recording.json")) {
        set_err(err, err_size, "manifest.json: recording.json is not listed");
        goto done;
    }
    snprintf(name, sizeof(name), "image-%s.json", entry);
    if (!manifest_lists(manifest, name)) {
        set_err(err, err_size, "manifest.json: %s is not listed", name);
        goto done;
    }
    image = load_json(dir, name, err, err_size);
    if (image == NULL) {
        goto done;
    }
    {
        const char *version = json_object_string(image, "schema_version",
                                                 NULL);
        const char *kind = json_object_string(image, "kind", NULL);
        const char *bin_name = json_object_string(
            json_object_get(image, "memory"), "bin", NULL);
        if (schema_minor_of(version) != minor
                || kind == NULL || strcmp(kind, "loaded-image") != 0
                || bin_name == NULL) {
            set_err(err, err_size, "image: wrong schema/kind/bin");
            goto done;
        }
        if (!manifest_lists(manifest, bin_name)) {
            set_err(err, err_size, "manifest.json: %s is not listed",
                    bin_name);
            goto done;
        }
        if (read_file(dir, bin_name, &bin, &bin_size, err, err_size) != 0) {
            goto done;
        }
        if (build_image(machine, image, bin, bin_size, bin_name,
                        err, err_size) != 0) {
            goto done;
        }
    }
    if (apply_plan_files(machine, dir, entry, minor, NULL,
                         err, err_size) != 0) {
        goto done;
    }
    snprintf(name, sizeof(name), "state-%s.json", entry);
    if (!manifest_lists(manifest, name)) {
        set_err(err, err_size, "manifest.json: %s is not listed", name);
        goto done;
    }
    state = load_json(dir, name, err, err_size);
    if (state == NULL) {
        goto done;
    }
    {
        const char *version = json_object_string(state, "schema_version",
                                                 NULL);
        const char *kind = json_object_string(state, "kind", NULL);
        const char *sha = json_object_string(
            json_object_get(image, "memory"), "sha256", NULL);
        if (schema_minor_of(version) != minor
                || kind == NULL || strcmp(kind, "machine-state") != 0
                || sha == NULL) {
            set_err(err, err_size, "state: wrong schema/kind");
            goto done;
        }
        if (restore_state(machine, state,
                          (uint64_t)json_object_number(
                              json_object_get(image, "memory"), "size", 0),
                          sha, err, err_size) != 0) {
            goto done;
        }
    }
    result = 0;
done:
    if (result == 0 && schema_minor != NULL) {
        *schema_minor = minor;
    }
    json_free(manifest);
    json_free(image);
    json_free(state);
    free(bin);
    return result;
}
