#define _XOPEN_SOURCE 700
#include "ibmi_store.h"
#include "ebcdic_tables.h"
#include "ppc_json.h"
#include "ppc_sha256.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define STORE_VERSION 3
#define STORE_PROVENANCE "dds-derived-provisional"
#define STORE_PROVENANCE_FIELDS "native-verified-fields"
#define STORE_PROVENANCE_LAYOUT "native-verified-layout"

#define MANIFEST_LIMIT (4u * 1024u * 1024u)
#define INDEX_HEADER_SIZE 28u
#define INDEX_MAGIC "IBMSIDX1"

typedef struct {
    uint8_t *keys;
    uint64_t *order;
    uint8_t *serialized;
    size_t serialized_size;
    uint32_t key_size;
    uint64_t count;
    uint64_t slots;
} StoreIndex;

typedef struct {
    char name[IBMI_STORE_MAX_NAME];
    char path[NAME_MAX + 4];
} StoreDependent;

typedef struct {
    StoreDependent *dependents;
    size_t dependent_count;
    char physical_path[NAME_MAX + 4];
    char physical_name[IBMI_STORE_MAX_NAME];
    char physical_format[IBMI_STORE_MAX_NAME];
    char physical_dds_sha256[65];
} StoreManifestInfo;

struct IbmiStore {
    IbmiStoreLayout layout;
    IbmiStoreMode mode;
    char logical_path[PATH_MAX];
    char physical_path[PATH_MAX];
    IbmiStoreLayout physical_layout;
    StoreManifestInfo manifest_info;
    StoreManifestInfo physical_info;
    int physical_lock_fd;
    char active_path[PATH_MAX];
    char index_name[256];
    int lock_fd;
    int lock_conflict;
    uint8_t *records;
    uint8_t *deleted;
    uint64_t record_count;
    StoreIndex index;
    uint64_t cursor;
    uint64_t current_ordinal;
    int current_valid;
    int update_eligible;
    int indeterminate;
    int group_direction;
    uint8_t *group_key;
    int in_memory;
    int buffered;
    int dirty;
    int lf_projected;
    uint16_t lf_to_pf[IBMI_STORE_MAX_FIELDS];
    IbmiStoreLayout *mem_dependents;
    size_t mem_dependent_count;
};

typedef struct { char *data; size_t length, capacity; } TextBuffer;
static _Atomic uint64_t allocation_count;
#ifdef IBMI_STORE_TESTING
static uint64_t fail_allocation = UINT64_MAX;
static int kill_before_publish;
static int kill_after_rename;
static int fail_parent_sync;
static int fail_dependent_publication_sync;
static int fail_dependent_manifest;
static int fail_unlink;
#endif

static int read_file(const char *path, uint8_t **out, size_t *size,
                     size_t limit, char *err, size_t cap);
static int make_index_name(const IbmiStoreLayout *layout, char *out, size_t cap);
static int unique_violation(const IbmiStoreLayout *layout,
                            const StoreIndex *index, uint64_t count);
static void manifest_info_free(StoreManifestInfo *info);
static void cleanup_orphan_generations(const char *logical_path,
                                       const char *active_path);
static void remove_generation(const char *path);
static void remove_created_store(const char *path);
static int split_store_path(const char *path, char *parent, size_t parent_cap,
                            char *base, size_t base_cap, char *err, size_t cap);
static int split_store_path_plain(const char *path, char *parent,
                                  size_t parent_cap, char *base,
                                  size_t base_cap, char *err, size_t cap);
static int publish_snapshot(const char *path, const IbmiStoreLayout *layout,
                            const StoreManifestInfo *manifest_info,
                            const uint8_t *records, const uint8_t *deleted,
                            uint64_t count, uint32_t records_row_len,
                            const StoreIndex *index, int require_new,
                            const char *shared_records_path,
                            char *err, size_t cap);
static int sync_directory(const char *path);
static int split_store_path(const char *path, char *parent, size_t parent_cap,
                            char *base, size_t base_cap, char *err, size_t cap);
static void errorf(char *err, size_t cap, const char *format, ...);
static int join_path(char *out, size_t cap, const char *parent, const char *base)
{
    size_t a = strlen(parent), b = strlen(base);
    if (a + b + 2 > cap) return -1;
    memcpy(out, parent, a);
    out[a] = '/';
    memcpy(out + a + 1, base, b + 1);
    return 0;
}

static int sibling_path(const char *path, const char *sibling,
                        char *out, size_t cap, char *err, size_t err_cap)
{
    char parent[PATH_MAX], base[NAME_MAX + 1];
    if (split_store_path(path, parent, sizeof(parent), base, sizeof(base),
                         err, err_cap) != 0
            || !sibling[0] || strchr(sibling, '/')
            || strcmp(sibling, ".") == 0 || strcmp(sibling, "..") == 0
            || join_path(out, cap, parent, sibling) != 0) {
        errorf(err, err_cap, "cannot resolve sibling store path");
        return -1;
    }
    return 0;
}

static int allocation_fails(void)
{
    uint64_t n = atomic_fetch_add_explicit(&allocation_count, 1u,
                                           memory_order_relaxed) + 1u;
#ifdef IBMI_STORE_TESTING
    if (n == fail_allocation) {
        fail_allocation = UINT64_MAX;
        return 1;
    }
#else
    (void)n;
#endif
    return 0;
}
static void *smalloc(size_t n)
{
    return allocation_fails() ? NULL : malloc(n == 0 ? 1 : n);
}
static void *scalloc(size_t n, size_t s)
{
    if (s != 0 && n > SIZE_MAX / s) return NULL;
    return allocation_fails() ? NULL : calloc(n == 0 ? 1 : n, s == 0 ? 1 : s);
}
static void *srealloc(void *p, size_t n)
{
    return allocation_fails() ? NULL : realloc(p, n == 0 ? 1 : n);
}
uint64_t ibmi_store_allocation_count(void)
{
    return atomic_load_explicit(&allocation_count, memory_order_relaxed);
}
void ibmi_store_allocation_reset(void)
{
    atomic_store_explicit(&allocation_count, 0u, memory_order_relaxed);
}
#ifdef IBMI_STORE_TESTING
void ibmi_store_test_fail_allocation(uint64_t n)
{
    atomic_store_explicit(&allocation_count, 0u, memory_order_relaxed);
    fail_allocation = n == 0 ? UINT64_MAX : n;
}
void ibmi_store_test_clear_failure(void) { fail_allocation = UINT64_MAX; }
void ibmi_store_test_kill_before_publish(int on) { kill_before_publish = on != 0; }
void ibmi_store_test_kill_after_rename(int on) { kill_after_rename = on != 0; }
void ibmi_store_test_fail_parent_sync(int on) { fail_parent_sync = on; }
void ibmi_store_test_fail_dependent_publication_sync(int on)
{ fail_dependent_publication_sync = on; }
void ibmi_store_test_fail_dependent_manifest(int on) { fail_dependent_manifest = on != 0; }
void ibmi_store_test_fail_unlink(int on) { fail_unlink = on != 0; }
#endif

static int store_unlink(const char *path)
{
#ifdef IBMI_STORE_TESTING
    if (fail_unlink) {
        fail_unlink = 0;
        errno = EIO;
        return -1;
    }
#endif
    return unlink(path);
}

static void errorf(char *err, size_t cap, const char *format, ...)
{
    va_list ap;
    if (cap == 0) return;
    va_start(ap, format);
    (void)vsnprintf(err, cap, format, ap);
    va_end(ap);
}
static int reserve_text(TextBuffer *b, size_t extra)
{
    size_t need, cap;
    char *p;
    if (extra > SIZE_MAX - b->length - 1) return -1;
    need = b->length + extra + 1;
    if (need <= b->capacity) return 0;
    cap = b->capacity ? b->capacity : 1024;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) { cap = need; break; }
        cap *= 2;
    }
    p = srealloc(b->data, cap);
    if (!p) return -1;
    b->data = p;
    b->capacity = cap;
    return 0;
}
static int append_n(TextBuffer *b, const char *s, size_t n)
{
    if (reserve_text(b, n) != 0) return -1;
    memcpy(b->data + b->length, s, n);
    b->length += n;
    b->data[b->length] = '\0';
    return 0;
}
static int append(TextBuffer *b, const char *s) { return append_n(b, s, strlen(s)); }
static int appendf(TextBuffer *b, const char *fmt, ...)
{
    va_list ap, cp;
    int n;
    va_start(ap, fmt);
    va_copy(cp, ap);
    n = vsnprintf(NULL, 0, fmt, cp);
    va_end(cp);
    if (n < 0 || reserve_text(b, (size_t)n) != 0) {
        va_end(ap);
        return -1;
    }
    (void)vsnprintf(b->data + b->length, b->capacity - b->length, fmt, ap);
    va_end(ap);
    b->length += (size_t)n;
    return 0;
}
static int append_json_string(TextBuffer *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    if (append(b, "\"") != 0) return -1;
    while (*p) {
        char e[7];
        if (*p == '"' || *p == '\\') {
            e[0] = '\\';
            e[1] = (char)*p;
            if (append_n(b, e, 2) != 0) return -1;
        } else if (*p < 0x20) {
            (void)snprintf(e, sizeof(e), "\\u%04x", *p);
            if (append_n(b, e, 6) != 0) return -1;
        } else if (append_n(b, (const char *)p, 1) != 0) return -1;
        p++;
    }
    return append(b, "\"");
}

static int field_type_valid(IbmiFieldType t)
{
    switch (t) {
    case IBMI_FIELD_CHAR:
    case IBMI_FIELD_BIN:
    case IBMI_FIELD_PACKED:
    case IBMI_FIELD_ZONED:
    case IBMI_FIELD_VARCHAR:
    case IBMI_FIELD_DATE:
    case IBMI_FIELD_TIME:
    case IBMI_FIELD_TIMESTAMP:
        return 1;
    default:
        return 0;
    }
}

static int disk_length(const IbmiStoreField *f, uint32_t *out)
{
    uint64_t n;
    switch (f->type) {
    case IBMI_FIELD_CHAR:
    case IBMI_FIELD_ZONED:
    case IBMI_FIELD_DATE:
    case IBMI_FIELD_TIME:
    case IBMI_FIELD_TIMESTAMP: n = f->length; break;
    case IBMI_FIELD_BIN:
        if (f->length != 2u && f->length != 4u && f->length != 8u) return -1;
        n = f->length;
        break;
    case IBMI_FIELD_VARCHAR:
        if (f->length < 2u) return -1;
        n = f->length;
        break;
    case IBMI_FIELD_PACKED: n = ((uint64_t)f->digits + 2) / 2; break;
    default: return -1;
    }
    if (!n || n > UINT32_MAX) return -1;
    *out = (uint32_t)n;
    return 0;
}
static int layout_validate(IbmiStoreLayout *l, char *err, size_t cap)
{
    uint64_t offset = 0, key_size = 0;
    size_t i, j;
    if (!l->name[0] || !l->format[0] || !l->field_count
            || l->field_count > IBMI_STORE_MAX_FIELDS
            || l->key_count > IBMI_STORE_MAX_KEYS) {
        errorf(err, cap, "invalid or empty DDS layout");
        return -1;
    }
    for (i = 0; i < l->field_count; i++) {
        IbmiStoreField *f = &l->fields[i];
        uint32_t n;
        if (!f->name[0] || disk_length(f, &n) != 0
                || ((f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED)
                    && (!f->digits || f->decimals > f->digits))
                || (f->type == IBMI_FIELD_PACKED && f->length != n)
                || (f->type == IBMI_FIELD_ZONED && f->digits > f->length)) {
            errorf(err, cap, "invalid storage shape for field %s", f->name);
            return -1;
        }
        for (j = 0; j < i; j++) {
            if (!strcmp(f->name, l->fields[j].name)) {
                errorf(err, cap, "duplicate field %s", f->name);
                return -1;
            }
        }
        if (offset + n > IBMI_STORE_MAX_RECORD_LENGTH) {
            errorf(err, cap, "provisional record length exceeds limit");
            return -1;
        }
        f->length = n;
        f->offset = (uint32_t)offset;
        offset += n;
    }
    if (l->record_length && l->record_length != offset) {
        errorf(err, cap, "record length does not match field widths");
        return -1;
    }
    l->record_length = (uint32_t)offset;
    for (i = 0; i < l->key_count; i++) {
        if (l->keys[i].field_index >= l->field_count) {
            errorf(err, cap, "key field index is out of range");
            return -1;
        }
        key_size += l->fields[l->keys[i].field_index].length;
    }
    if ((l->key_count != 0 && !key_size)
            || key_size > offset || key_size > UINT32_MAX) {
        errorf(err, cap, "invalid key width");
        return -1;
    }
    if (l->so_count > IBMI_STORE_MAX_SO_RULES) {
        errorf(err, cap, "select_omit rule count exceeds limit");
        return -1;
    }
    for (i = 0; i < l->so_count; i++) {
        if (l->so_rules[i].op != IBMI_SO_OP_ALL
                && l->so_rules[i].field_index >= l->field_count) {
            errorf(err, cap, "select_omit field index is out of range");
            return -1;
        }
        if (l->so_rules[i].val_count > IBMI_STORE_MAX_SO_VALS) {
            errorf(err, cap, "select_omit value count exceeds limit");
            return -1;
        }
    }
    return 0;
}

static uint8_t nibble(const uint8_t *p, size_t i)
{
    return (i & 1u) ? (uint8_t)(p[i / 2] & 15u) : (uint8_t)(p[i / 2] >> 4);
}
static int decimal_sign(const IbmiStoreField *f, const uint8_t *p, int *s)
{
    size_t i;
    if (f->type == IBMI_FIELD_PACKED) {
        size_t n = (size_t)f->length * 2, start;
        uint8_t sign;
        if (n < (size_t)f->digits + 1) return -1;
        start = n - f->digits - 1;
        if (start && nibble(p, start - 1) != 0) return -1;
        for (i = 0; i < f->digits; i++)
            if (nibble(p, start + i) > 9) return -1;
        sign = nibble(p, n - 1);
        if (sign == 0xb || sign == 0xd) *s = -1;
        else if (sign == 0xa || sign == 0xc || sign == 0xe || sign == 0xf) *s = 1;
        else return -1;
    } else if (f->type == IBMI_FIELD_ZONED) {
        for (i = 0; i < f->digits; i++) {
            uint8_t hi = (uint8_t)(p[i] >> 4);
            if ((p[i] & 15u) > 9 || (i + 1 < f->digits && hi != 0xf)) return -1;
            if (i + 1 == f->digits) {
                if (hi == 0xd) *s = -1;
                else if (hi == 0xc || hi == 0xf) *s = 1;
                else return -1;
            }
        }
    } else *s = 1;
    return 0;
}
static uint8_t decimal_digit(const IbmiStoreField *f, const uint8_t *p, size_t i)
{
    if (f->type == IBMI_FIELD_PACKED)
        return nibble(p, (size_t)f->length * 2 - f->digits - 1 + i);
    return (uint8_t)(p[i] & 15u);
}
static int64_t decode_be_signed(const uint8_t *p, uint32_t len)
{
    if (len == 2u) {
        return (int16_t)(((uint16_t)p[0] << 8) | p[1]);
    }
    if (len == 4u) {
        return (int32_t)(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
                         | ((uint32_t)p[2] << 8) | p[3]);
    }
    return (int64_t)(((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
                     | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
                     | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
                     | ((uint64_t)p[6] << 8) | p[7]);
}

static int cmp_field(const IbmiStoreField *f, const uint8_t *a,
                     const uint8_t *b, int *valid)
{
    size_t i;
    int sa = 1, sb = 1, mag = 0;
    if (f->type == IBMI_FIELD_BIN) {
        int64_t va = decode_be_signed(a, f->length);
        int64_t vb = decode_be_signed(b, f->length);
        return va < vb ? -1 : va > vb ? 1 : 0;
    }
    if (f->type == IBMI_FIELD_VARCHAR) {
        uint16_t la = (uint16_t)(((uint16_t)a[0] << 8) | a[1]);
        uint16_t lb = (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
        uint32_t max_len = f->length >= 2u ? f->length - 2u : 0u;
        uint32_t n;
        if (la > max_len || lb > max_len) { *valid = 0; return 0; }
        n = la > lb ? la : lb;
        for (i = 0; i < n; i++) {
            uint8_t ca = i < la ? a[2u + i] : 0x40u;
            uint8_t cb = i < lb ? b[2u + i] : 0x40u;
            if (ca != cb) return ca < cb ? -1 : 1;
        }
        return 0;
    }
    if (f->type != IBMI_FIELD_PACKED && f->type != IBMI_FIELD_ZONED) {
        int c = memcmp(a, b, f->length);
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    if (decimal_sign(f, a, &sa) || decimal_sign(f, b, &sb)) {
        *valid = 0;
        return 0;
    }
    if (sa != sb) {
        int za = 1, zb = 1;
        for (i = 0; i < f->digits; i++) {
            za &= decimal_digit(f, a, i) == 0;
            zb &= decimal_digit(f, b, i) == 0;
        }
        return za && zb ? 0 : sa < sb ? -1 : 1;
    }
    for (i = 0; i < f->digits; i++) {
        uint8_t da = decimal_digit(f, a, i), db = decimal_digit(f, b, i);
        if (da != db) { mag = da < db ? -1 : 1; break; }
    }
    return sa < 0 ? -mag : mag;
}
static int cmp_key_fields(const IbmiStoreLayout *l, const uint8_t *a,
                          const uint8_t *b, size_t n_fields, int *valid)
{
    size_t off = 0, i;
    for (i = 0; i < n_fields; i++) {
        const IbmiStoreKeyField *k = &l->keys[i];
        const IbmiStoreField *f = &l->fields[k->field_index];
        int c = cmp_field(f, a + off, b + off, valid);
        if (!*valid || c) return k->descending ? -c : c;
        off += f->length;
    }
    return 0;
}
static int cmp_key(const IbmiStoreLayout *l, const uint8_t *a,
                   const uint8_t *b, int *valid)
{
    return cmp_key_fields(l, a, b, l->key_count, valid);
}
static int key_valid_fields(const IbmiStoreLayout *l, const uint8_t *key,
                            size_t n_fields)
{
    size_t off = 0, i;
    for (i = 0; i < n_fields; i++) {
        const IbmiStoreField *f = &l->fields[l->keys[i].field_index];
        int s;
        if ((f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED)
                && decimal_sign(f, key + off, &s)) return 0;
        off += f->length;
    }
    return 1;
}
static int key_valid(const IbmiStoreLayout *l, const uint8_t *key)
{
    return key_valid_fields(l, key, l->key_count);
}
static int resolve_key_prefix(const IbmiStoreLayout *l, size_t size,
                              size_t *out_fields)
{
    size_t off = 0, i;
    if (size == 0) return -1;
    for (i = 0; i < l->key_count; i++) {
        off += l->fields[l->keys[i].field_index].length;
        if (off == size) {
            *out_fields = i + 1;
            return 0;
        }
        if (off > size) break;
    }
    return -1;
}
static int record_keys_valid(const IbmiStoreLayout *l, const uint8_t *records,
                             size_t count)
{
    size_t row, i;
    for (row = 0; row < count; row++) {
        const uint8_t *record = records + row * l->record_length;
        for (i = 0; i < l->key_count; i++) {
            const IbmiStoreField *f = &l->fields[l->keys[i].field_index];
            int sign;
            if ((f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED)
                    && decimal_sign(f, record + f->offset, &sign)) return 0;
        }
    }
    return 1;
}
static uint32_t key_width(const IbmiStoreLayout *l)
{
    uint64_t n = 0;
    size_t i;
    for (i = 0; i < l->key_count; i++) n += l->fields[l->keys[i].field_index].length;
    return n > UINT32_MAX ? 0 : (uint32_t)n;
}
static void row_key(const IbmiStoreLayout *l, const uint8_t *row, uint8_t *key)
{
    size_t off = 0, i;
    for (i = 0; i < l->key_count; i++) {
        const IbmiStoreField *f = &l->fields[l->keys[i].field_index];
        memcpy(key + off, row + f->offset, f->length);
        off += f->length;
    }
}
static int cmp_ord(const IbmiStoreLayout *l, const uint8_t *keys, uint32_t w,
                   uint64_t a, uint64_t b, int *ok)
{
    int c = cmp_key(l, keys + (size_t)a * w, keys + (size_t)b * w, ok);
    return c || !*ok ? c : a < b ? -1 : a > b ? 1 : 0;
}
static void sort_ord(const IbmiStoreLayout *l, const uint8_t *keys, uint32_t w,
                     uint64_t *v, uint64_t *tmp, uint64_t n, int *ok)
{
    uint64_t run;
    for (run = 1; run < n && *ok; run *= 2) {
        uint64_t start;
        for (start = 0; start < n && *ok; start += run * 2) {
            uint64_t mid = start + run < n ? start + run : n;
            uint64_t end = mid + run < n ? mid + run : n;
            uint64_t a = start, b = mid, o = start;
            while (a < mid && b < end)
                tmp[o++] = cmp_ord(l, keys, w, v[a], v[b], ok) <= 0 ? v[a++] : v[b++];
            while (a < mid) tmp[o++] = v[a++];
            while (b < end) tmp[o++] = v[b++];
        }
        if (*ok) memcpy(v, tmp, (size_t)n * sizeof(*v));
        if (run > UINT64_MAX / 2) break;
    }
}
static void put16(uint8_t *p, uint16_t n) { p[0]=(uint8_t)(n>>8); p[1]=(uint8_t)n; }
static void put32(uint8_t *p, uint32_t n)
{
    p[0]=(uint8_t)(n>>24); p[1]=(uint8_t)(n>>16);
    p[2]=(uint8_t)(n>>8); p[3]=(uint8_t)n;
}
static void put64(uint8_t *p, uint64_t n)
{
    size_t i;
    for (i=0;i<8;i++) p[i]=(uint8_t)(n>>(56u-(unsigned)i*8u));
}
static int so_parse_dec_lit(const char *lit, int *sign_out,
                            uint8_t *int_dig, size_t *int_len_out,
                            uint8_t *frac_dig, size_t *frac_len_out)
{
    const char *p = lit ? lit : "";
    size_t il = 0u, fl = 0u;
    int neg = 0, seen_dot = 0;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '-') { neg = 1; p++; }
    else if (*p == '+') { p++; }
    while (*p != '\0') {
        if (*p >= '0' && *p <= '9') {
            uint8_t d = (uint8_t)(*p - '0');
            if (!seen_dot) {
                if (il > 0u || d != 0u) {
                    if (il >= 64u) return -1;
                    int_dig[il++] = d;
                }
            } else {
                if (fl >= 64u) return -1;
                frac_dig[fl++] = d;
            }
        } else if (*p == '.' && !seen_dot) {
            seen_dot = 1;
        } else if (*p == ' ' || *p == '\t') {
            break;
        } else {
            return -1;
        }
        p++;
    }
    while (fl > 0u && frac_dig[fl - 1u] == 0u) fl--;
    *sign_out = (il == 0u && fl == 0u) ? 1 : (neg ? -1 : 1);
    *int_len_out = il;
    *frac_len_out = fl;
    return 0;
}

static uint8_t so_next_cp037_byte(const unsigned char *s, size_t len, size_t *pos)
{
    unsigned char b0 = s[*pos];
    if ((b0 == 0xC2u || b0 == 0xC3u) && *pos + 1u < len) {
        unsigned char b1 = s[*pos + 1u];
        if ((b1 & 0xC0u) == 0x80u) {
            unsigned cp = ((unsigned)(b0 & 0x1Fu) << 6) | (unsigned)(b1 & 0x3Fu);
            *pos += 2u;
            return ibmi_latin1_to_cp037[cp & 0xFFu];
        }
    }
    (*pos)++;
    return ibmi_latin1_to_cp037[b0];
}

static int so_cmp_field_literal(const IbmiStoreField *f, const uint8_t *rec_field,
                                const char *lit)
{
    if (f->type == IBMI_FIELD_BIN) {
        int64_t rv = decode_be_signed(rec_field, f->length);
        int64_t lv = (lit != NULL) ? strtoll(lit, NULL, 10) : 0;
        return rv < lv ? -1 : (rv > lv ? 1 : 0);
    }
    if (f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED) {
        int rs = 1, ls = 1;
        uint8_t ri[64], rf[64], li[64], lf[64];
        size_t ril = 0u, rfl = 0u, lil = 0u, lfl = 0u;
        size_t idigs = f->digits - f->decimals;
        size_t i;
        int mag = 0;
        if (decimal_sign(f, rec_field, &rs) != 0) return -1;
        if (so_parse_dec_lit(lit, &ls, li, &lil, lf, &lfl) != 0) return -1;
        for (i = 0u; i < idigs && ril < 64u; i++) {
            uint8_t d = decimal_digit(f, rec_field, i);
            if (ril > 0u || d != 0u) ri[ril++] = d;
        }
        for (i = 0u; i < f->decimals && rfl < 64u; i++) {
            rf[rfl++] = decimal_digit(f, rec_field, idigs + i);
        }
        while (rfl > 0u && rf[rfl - 1u] == 0u) rfl--;
        if (ril == 0u && rfl == 0u) rs = 1;
        if (rs != ls) return rs < ls ? -1 : 1;
        if (ril != lil) {
            mag = ril < lil ? -1 : 1;
        } else {
            for (i = 0u; i < ril; i++) {
                if (ri[i] != li[i]) { mag = ri[i] < li[i] ? -1 : 1; break; }
            }
            if (mag == 0) {
                size_t mf = rfl > lfl ? rfl : lfl;
                for (i = 0u; i < mf; i++) {
                    uint8_t a = i < rfl ? rf[i] : 0u;
                    uint8_t b = i < lfl ? lf[i] : 0u;
                    if (a != b) { mag = a < b ? -1 : 1; break; }
                }
            }
        }
        return rs < 0 ? -mag : mag;
    }
    /* CHAR, VARCHAR, DATE, TIME, TIMESTAMP: CP037 byte order, trailing-space trimmed. */
    {
        const uint8_t *rp = rec_field;
        size_t rlen = f->length;
        const unsigned char *lp = (const unsigned char *)(lit ? lit : "");
        size_t llen = strlen((const char *)lp);
        size_t ri = 0u, li = 0u;
        if (f->type == IBMI_FIELD_VARCHAR) {
            uint32_t max_len = f->length >= 2u ? f->length - 2u : 0u;
            uint16_t vl = f->length >= 2u
                ? (uint16_t)(((uint16_t)rec_field[0] << 8) | rec_field[1]) : 0u;
            if (vl > max_len) vl = (uint16_t)max_len;
            rp = f->length >= 2u ? (rec_field + 2u) : rec_field;
            rlen = vl;
        }
        while (rlen > 0u && rp[rlen - 1u] == 0x40u) rlen--;
        while (llen > 0u && lp[llen - 1u] == ' ') llen--;
        while (ri < rlen && li < llen) {
            uint8_t rb = rp[ri++];
            uint8_t lb = so_next_cp037_byte(lp, llen, &li);
            if (rb != lb) return rb < lb ? -1 : 1;
        }
        if (ri < rlen) return 1;
        if (li < llen) return -1;
        return 0;
    }
}

static int so_rule_matches(const IbmiStoreLayout *l, const uint8_t *rec,
                           const IbmiStoreSelectOmit *r)
{
    const IbmiStoreField *f;
    const uint8_t *rf;
    int c;
    size_t v;
    if (r->op == IBMI_SO_OP_ALL) return 1;
    if (r->field_index >= l->field_count) return 0;
    f = &l->fields[r->field_index];
    if ((uint64_t)f->offset + f->length > l->record_length) return 0;
    rf = rec + f->offset;
    switch (r->op) {
    case IBMI_SO_OP_EQ:
        return r->val_count >= 1u && so_cmp_field_literal(f, rf, r->values[0]) == 0;
    case IBMI_SO_OP_NE:
        return r->val_count >= 1u && so_cmp_field_literal(f, rf, r->values[0]) != 0;
    case IBMI_SO_OP_GT:
        return r->val_count >= 1u && so_cmp_field_literal(f, rf, r->values[0]) > 0;
    case IBMI_SO_OP_GE:
        return r->val_count >= 1u && so_cmp_field_literal(f, rf, r->values[0]) >= 0;
    case IBMI_SO_OP_LT:
        return r->val_count >= 1u && so_cmp_field_literal(f, rf, r->values[0]) < 0;
    case IBMI_SO_OP_LE:
        return r->val_count >= 1u && so_cmp_field_literal(f, rf, r->values[0]) <= 0;
    case IBMI_SO_OP_VALUES:
        for (v = 0u; v < r->val_count; v++) {
            if (so_cmp_field_literal(f, rf, r->values[v]) == 0) return 1;
        }
        return 0;
    case IBMI_SO_OP_RANGE:
        if (r->val_count < 2u) return 0;
        c = so_cmp_field_literal(f, rf, r->values[0]);
        if (c < 0) return 0;
        return so_cmp_field_literal(f, rf, r->values[1]) <= 0;
    case IBMI_SO_OP_ALL:
        return 1;
    }
    return 0;
}

static int store_record_matches_so(const IbmiStoreLayout *l, const uint8_t *rec)
{
    size_t i = 0u;
    int last_is_omit = 0;
    if (l == NULL || l->so_count == 0u) return 1;
    while (i < l->so_count) {
        int group_omit = l->so_rules[i].is_omit ? 1 : 0;
        int group_match = so_rule_matches(l, rec, &l->so_rules[i]);
        i++;
        while (i < l->so_count && l->so_rules[i].and_with_prev) {
            if (group_match) {
                group_match = so_rule_matches(l, rec, &l->so_rules[i]);
            }
            i++;
        }
        last_is_omit = group_omit;
        if (group_match) {
            return group_omit ? 0 : 1;
        }
    }
    /* No rule matched: IBM i default is opposite of the last S/O group. */
    return last_is_omit ? 1 : 0;
}

static void store_init_field_default(const IbmiStoreField *f, uint8_t *dst)
{
    if (f == NULL || dst == NULL || f->length == 0u) return;
    switch (f->type) {
    case IBMI_FIELD_PACKED:
        memset(dst, 0x00, f->length);
        dst[f->length - 1u] = 0x0Fu;
        break;
    case IBMI_FIELD_ZONED:
        memset(dst, 0xF0, f->length);
        break;
    case IBMI_FIELD_BIN:
        memset(dst, 0x00, f->length);
        break;
    case IBMI_FIELD_VARCHAR:
        memset(dst, 0x40, f->length);
        if (f->length >= 2u) { dst[0] = 0x00u; dst[1] = 0x00u; }
        break;
    default:
        memset(dst, 0x40, f->length);
        break;
    }
}

static int logical_fields_compatible(const IbmiStoreLayout *pf,
                                     const IbmiStoreLayout *lf,
                                     uint16_t *map_out)
{
    size_t i, j;
    if (pf == NULL || lf == NULL || lf->field_count == 0u) return 0;
    for (i = 0u; i < lf->field_count; i++) {
        const IbmiStoreField *lf_f = &lf->fields[i];
        const char *target = lf_f->source_name[0] != '\0' ? lf_f->source_name : lf_f->name;
        int found = 0;
        for (j = 0u; j < pf->field_count; j++) {
            const IbmiStoreField *pf_f = &pf->fields[j];
            if (strcmp(pf_f->name, target) == 0) {
                if (pf_f->type != lf_f->type || pf_f->length != lf_f->length
                        || pf_f->digits != lf_f->digits || pf_f->decimals != lf_f->decimals) {
                    return 0;
                }
                if (map_out != NULL) map_out[i] = (uint16_t)j;
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
    return 1;
}

static void lf_project_pf_record(const IbmiStoreLayout *pf,
                                 const IbmiStoreLayout *lf,
                                 const uint16_t *lf_to_pf,
                                 const uint8_t *pf_rec,
                                 uint8_t *lf_rec)
{
    size_t i;
    for (i = 0u; i < lf->field_count; i++) {
        const IbmiStoreField *lf_f = &lf->fields[i];
        const IbmiStoreField *pf_f = &pf->fields[lf_to_pf[i]];
        memcpy(lf_rec + lf_f->offset, pf_rec + pf_f->offset, lf_f->length);
    }
}

static void lf_scatter_to_pf_record(const IbmiStoreLayout *pf,
                                    const IbmiStoreLayout *lf,
                                    const uint16_t *lf_to_pf,
                                    const uint8_t *lf_rec,
                                    uint8_t *pf_rec,
                                    int init_defaults)
{
    size_t i;
    if (init_defaults) {
        for (i = 0u; i < pf->field_count; i++) {
            store_init_field_default(&pf->fields[i], pf_rec + pf->fields[i].offset);
        }
    }
    for (i = 0u; i < lf->field_count; i++) {
        const IbmiStoreField *lf_f = &lf->fields[i];
        const IbmiStoreField *pf_f = &pf->fields[lf_to_pf[i]];
        memcpy(pf_rec + pf_f->offset, lf_rec + lf_f->offset, lf_f->length);
    }
}

static uint32_t store_pf_rec_len(const IbmiStore *s)
{
    return (s->layout.logical && !s->layout.is_join)
         ? s->physical_layout.record_length
         : s->layout.record_length;
}

static int build_index_from_pf(const IbmiStoreLayout *lf,
                               const IbmiStoreLayout *pf,
                               const uint8_t *pf_records,
                               const uint8_t *deleted, uint64_t count,
                               StoreIndex *out, char *err, size_t cap);

static int build_index(const IbmiStoreLayout *l, const uint8_t *records,
                       const uint8_t *deleted, uint64_t count,
                       StoreIndex *out, char *err, size_t cap)
{
    uint32_t w=key_width(l);
    uint64_t i, active=0, *tmp=NULL;
    size_t kb, ob, sig=0, total;
    uint8_t *p;
    int ok=1;
    memset(out,0,sizeof(*out));
    out->slots=count;
    for (i=0;i<count;i++) {
        if (deleted && deleted[i]) continue;
        if (l->so_count > 0u && !store_record_matches_so(l, records + (size_t)i * l->record_length)) continue;
        active++;
    }
    out->count=active;
    if (count>SIZE_MAX/sizeof(uint64_t)) {
        errorf(err,cap,"index data is too large"); return -1;
    }
    if (l->key_count == 0) {
        out->order=smalloc((size_t)active*sizeof(uint64_t));
        if(active&&!out->order) { errorf(err,cap,"out of memory building physical order"); return -1; }
        for(i=0,active=0;i<count;i++) {
            if (deleted && deleted[i]) continue;
            if (l->so_count > 0u && !store_record_matches_so(l, records + (size_t)i * l->record_length)) continue;
            out->order[active++]=i;
        }
        return 0;
    }
    if (!w || (count && count>SIZE_MAX/w)) {
        errorf(err,cap,"index key data is too large"); return -1;
    }
    kb=(size_t)count*w; ob=(size_t)active*sizeof(uint64_t);
    out->keys=smalloc(kb); out->order=smalloc(ob); tmp=smalloc(ob);
    if ((kb&&!out->keys)||(ob&&(!out->order||!tmp))) {
        errorf(err,cap,"out of memory building keyed index");
        free(tmp); free(out->keys); free(out->order); memset(out,0,sizeof(*out)); return -1;
    }
    out->key_size=w;
    for(i=0,active=0;i<count;i++) {
        uint8_t *key=out->keys+(size_t)i*w;
        if (deleted && deleted[i]) continue;
        if (l->so_count > 0u && !store_record_matches_so(l, records + (size_t)i * l->record_length)) continue;
        row_key(l,records+(size_t)i*l->record_length,key);
        if(!key_valid(l,key)) {
            errorf(err,cap,"record %" PRIu64 " has an invalid numeric key",i);
            free(tmp); free(out->keys); free(out->order); memset(out,0,sizeof(*out)); return -1;
        }
        out->order[active++]=i;
    }
    sort_ord(l,out->keys,w,out->order,tmp,out->count,&ok);
    free(tmp);
    if(!ok) { errorf(err,cap,"invalid key while sorting index"); free(out->keys); free(out->order); memset(out,0,sizeof(*out)); return -1; }
    for(i=0;i<l->key_count;i++) {
        size_t n=strlen(l->fields[l->keys[i].field_index].name);
        if(n>UINT16_MAX||sig>SIZE_MAX-n-18) { errorf(err,cap,"key signature too large"); free(out->keys); free(out->order); memset(out,0,sizeof(*out)); return -1; }
        sig+=18+n;
    }
    if(out->count>(SIZE_MAX-INDEX_HEADER_SIZE-sig)/((size_t)w+8)) {
        errorf(err,cap,"serialized index too large"); free(out->keys); free(out->order); memset(out,0,sizeof(*out)); return -1;
    }
    total=INDEX_HEADER_SIZE+sig+(size_t)out->count*(w+8);
    out->serialized=smalloc(total);
    if(!out->serialized) { errorf(err,cap,"out of memory serializing index"); free(out->keys); free(out->order); memset(out,0,sizeof(*out)); return -1; }
    memcpy(out->serialized,INDEX_MAGIC,8);
    put32(out->serialized+8,STORE_VERSION);
    put32(out->serialized+12,w);
    put64(out->serialized+16,out->count);
    put32(out->serialized+24,(uint32_t)l->key_count);
    p=out->serialized+INDEX_HEADER_SIZE;
    for(i=0;i<l->key_count;i++) {
        const IbmiStoreKeyField *k=&l->keys[i];
        const IbmiStoreField *f=&l->fields[k->field_index];
        size_t n=strlen(f->name);
        put16(p,k->field_index); p[2]=(uint8_t)f->type;
        p[3]=k->descending?1:0; put32(p+4,f->length);
        put32(p+8,f->digits); put32(p+12,f->decimals);
        put16(p+16,(uint16_t)n); memcpy(p+18,f->name,n); p+=18+n;
    }
    for(i=0;i<out->count;i++) {
        uint64_t row=out->order[i];
        memcpy(p,out->keys+(size_t)row*w,w); p+=w;
        put64(p,row); p+=8;
    }
    out->serialized_size=total;
    return 0;
}
static void index_free(StoreIndex *i)
{
    free(i->keys); free(i->order); free(i->serialized);
    memset(i,0,sizeof(*i));
}

static int json_text(Json *object, const char *key, const char **out)
{
    Json *value = json_object_get(object, key);
    if (value == NULL || json_type(value) != JSON_STRING) return -1;
    *out = json_string(value);
    return *out == NULL ? -1 : 0;
}
static int json_u32(Json *object, const char *key, uint32_t *out)
{
    Json *value = json_object_get(object, key);
    int64_t n;
    if (value == NULL || json_type(value) != JSON_NUMBER) return -1;
    n = json_number(value);
    if (n < 0 || (uint64_t)n > UINT32_MAX) return -1;
    *out = (uint32_t)n; return 0;
}
static int copy_text(char *dst, size_t cap, const char *value)
{
    size_t n = strlen(value);
    if (n >= cap) return -1;
    memcpy(dst, value, n + 1);
    return 0;
}
static int safe_basename(const char *s)
{
    return s[0] != '\0' && strchr(s, '/') == NULL
        && strcmp(s, ".") != 0 && strcmp(s, "..") != 0;
}
static void manifest_info_free(StoreManifestInfo *info)
{
    if (!info) return;
    free(info->dependents);
    memset(info, 0, sizeof(*info));
}
static int safe_sibling_relative(const char *path)
{
    return path && !strncmp(path, "../", 3) && safe_basename(path + 3)
        && strlen(path + 3) <= NAME_MAX;
}
static int sibling_relative_path(const char *from, const char *to,
                                 char *out, size_t cap, char *err, size_t err_cap)
{
    char from_parent[PATH_MAX], from_base[NAME_MAX + 1];
    char to_parent[PATH_MAX], to_base[NAME_MAX + 1];
    if (split_store_path_plain(from, from_parent, sizeof(from_parent), from_base,
                               sizeof(from_base), err, err_cap)
            || split_store_path_plain(to, to_parent, sizeof(to_parent), to_base,
                                      sizeof(to_base), err, err_cap)
            || strcmp(from_parent, to_parent)
            || snprintf(out, cap, "../%s", to_base) >= (int)cap) {
        errorf(err, err_cap, "stores must be siblings");
        return -1;
    }
    return 0;
}
static int resolve_sibling_path(const char *from, const char *relative,
                                char *out, size_t cap, char *err, size_t err_cap)
{
    char parent[PATH_MAX], base[NAME_MAX + 1];
    if (!safe_sibling_relative(relative)
            || split_store_path_plain(from, parent, sizeof(parent), base,
                                      sizeof(base), err, err_cap)
            || join_path(out, cap, parent, relative + 3) != 0) {
        errorf(err, err_cap, "invalid relative store path");
        return -1;
    }
    return 0;
}
static int manifest_add_dependent(StoreManifestInfo *info, const char *name,
                                  const char *path)
{
    StoreDependent *next;
    size_t at = 0;
    if (!info || !name || !name[0] || strlen(name) >= IBMI_STORE_MAX_NAME
            || !safe_sibling_relative(path)) return -1;
    while (at < info->dependent_count
            && strcmp(info->dependents[at].name, name) < 0) at++;
    {
        size_t i;
        for (i = 0; i < info->dependent_count; i++)
            if (!strcmp(info->dependents[i].name, name)
                    || !strcmp(info->dependents[i].path, path)) return -1;
    }
    next = srealloc(info->dependents,
                    (info->dependent_count + 1) * sizeof(*next));
    if (!next) return -1;
    info->dependents = next;
    memmove(&next[at + 1], &next[at],
            (info->dependent_count - at) * sizeof(*next));
    memset(&next[at], 0, sizeof(next[at]));
    strcpy(next[at].name, name);
    strcpy(next[at].path, path);
    info->dependent_count++;
    return 0;
}
static int manifest_digest_verify(uint8_t *data, size_t size,
                                  char *err, size_t cap)
{
    static const char marker[] = "\n  \"manifest_sha256\":\"";
    size_t i, marker_size = sizeof(marker) - 1, found = SIZE_MAX;
    char saved[65], actual[65];
    for (i = 0; i + marker_size + 65 <= size; i++) {
        if (memcmp(data + i, marker, marker_size) == 0) {
            if (found != SIZE_MAX) {
                errorf(err, cap, "manifest has duplicate digest fields");
                return -1;
            }
            found = i + marker_size;
        }
    }
    if (found == SIZE_MAX || data[found + 64] != '"') {
        errorf(err, cap, "manifest is missing its digest");
        return -1;
    }
    memcpy(saved, data + found, 64); saved[64] = '\0';
    memset(data + found, '0', 64);
    sha256_hex(data, size, actual);
    memcpy(data + found, saved, 64);
    if (strcmp(saved, actual)) {
        errorf(err, cap, "manifest digest mismatch");
        return -1;
    }
    return 0;
}
static int manifest_parse(const char *path, IbmiStoreLayout *l,
                          uint64_t *count, char *records_sha,
                          char *index_name, char *index_sha, char *deleted_sha,
                          StoreManifestInfo *manifest_info,
                          char *err, size_t cap)
{
    uint8_t *data = NULL;
    size_t size = 0, i;
    Json *root = NULL, *file, *fields, *keys, *key, *key_fields, *index_member;
    const char *text, *provenance;
    char parse_error[256];
    uint32_t version;
    int64_t num;
    memset(l, 0, sizeof(*l));
    memset(manifest_info, 0, sizeof(*manifest_info));
    if (read_file(path, &data, &size, MANIFEST_LIMIT, err, cap)) return -1;
    if (manifest_digest_verify(data, size, err, cap)) {
        free(data);
        return -1;
    }
    root = json_parse((const char *)data, size, parse_error, sizeof(parse_error));
    free(data);
    if (!root || json_type(root) != JSON_OBJECT) {
        errorf(err, cap, "%s: invalid manifest JSON: %s", path,
               root ? "top level is not an object" : parse_error);
        json_free(root); return -1;
    }
    if (json_u32(root, "schema_version", &version) || version != STORE_VERSION
            || json_text(root, "layout_provenance", &text)
            || (strcmp(text, STORE_PROVENANCE) != 0
                && strcmp(text, STORE_PROVENANCE_FIELDS) != 0
                && strcmp(text, STORE_PROVENANCE_LAYOUT) != 0)) {
        errorf(err, cap, "%s: unsupported manifest schema or provenance", path);
        json_free(root); return -1;
    }
    provenance = text;
    if (copy_text(l->provenance, sizeof(l->provenance), provenance)) {
        errorf(err, cap, "%s: invalid layout provenance", path);
        json_free(root); return -1;
    }
    file = json_object_get(root, "file");
    if (!file || json_text(file, "name", &text)
            || copy_text(l->name, sizeof(l->name), text)
            || json_text(file, "record_format", &text)
            || copy_text(l->format, sizeof(l->format), text)) {
        errorf(err, cap, "%s: malformed file identity", path);
        json_free(root); return -1;
    }
    text = json_object_string(file, "kind", "");
    if (!strcmp(text, "logical")) l->logical = 1;
    else if (strcmp(text, "physical") != 0) {
        errorf(err, cap, "%s: unknown file kind", path); json_free(root); return -1;
    }
    {
        Json *pfile = json_object_get(file, "pfile");
        Json *jflag = json_object_get(file, "is_join");
        if (jflag != NULL && json_type(jflag) == JSON_BOOL && json_bool(jflag)) {
            l->is_join = 1;
        }
        if (l->logical && !l->is_join) {
            Json *identity;
            if (!pfile || json_type(pfile) != JSON_OBJECT
                    || json_text(pfile, "path", &text)
                    || !safe_sibling_relative(text)
                    || copy_text(manifest_info->physical_path,
                                 sizeof(manifest_info->physical_path), text)
                    || !(identity = json_object_get(pfile, "identity"))
                    || json_text(identity, "name", &text)
                    || !text[0]
                    || copy_text(manifest_info->physical_name,
                                 sizeof(manifest_info->physical_name), text)
                    || json_text(identity, "record_format", &text)
                    || !text[0]
                    || copy_text(manifest_info->physical_format,
                                 sizeof(manifest_info->physical_format), text)
                    || json_text(identity, "dds_sha256", &text)
                    || strlen(text) != 64
                    || copy_text(manifest_info->physical_dds_sha256,
                                 sizeof(manifest_info->physical_dds_sha256), text)
                    || copy_text(l->physical_file,
                                 sizeof(l->physical_file),
                                 manifest_info->physical_name)) {
                errorf(err, cap, "%s: malformed PFILE identity", path);
                json_free(root); return -1;
            }
        } else if (l->logical && l->is_join) {
            Json *jdft = json_object_get(file, "jdftval");
            Json *jfiles = json_object_get(file, "join_files");
            Json *joins_arr = json_object_get(file, "joins");
            size_t ji, jk;
            if (jdft != NULL && json_type(jdft) == JSON_BOOL && json_bool(jdft)) {
                l->jdftval = 1;
            }
            if (!jfiles || json_type(jfiles) != JSON_ARRAY
                    || json_array_size(jfiles) < 2u
                    || json_array_size(jfiles) > IBMI_STORE_MAX_JFILES) {
                errorf(err, cap, "%s: invalid join_files metadata", path);
                json_free(root); return -1;
            }
            l->join_file_count = json_array_size(jfiles);
            for (ji = 0u; ji < l->join_file_count; ji++) {
                Json *jf = json_array_get(jfiles, ji);
                if (!jf || json_type(jf) != JSON_STRING
                        || copy_text(l->join_files[ji], sizeof(l->join_files[0]),
                                     json_string(jf))) {
                    errorf(err, cap, "%s: invalid join_files entry", path);
                    json_free(root); return -1;
                }
            }
            strcpy(l->physical_file, l->join_files[0]);
            if (!joins_arr || json_type(joins_arr) != JSON_ARRAY
                    || json_array_size(joins_arr) == 0u
                    || json_array_size(joins_arr) > IBMI_STORE_MAX_JOINS) {
                errorf(err, cap, "%s: invalid joins metadata", path);
                json_free(root); return -1;
            }
            l->join_count = json_array_size(joins_arr);
            for (ji = 0u; ji < l->join_count; ji++) {
                Json *je = json_array_get(joins_arr, ji);
                Json *jflds;
                int64_t ff, tf;
                if (!je || json_type(je) != JSON_OBJECT) {
                    errorf(err, cap, "%s: invalid join entry", path);
                    json_free(root); return -1;
                }
                ff = json_object_number(je, "from", -1);
                tf = json_object_number(je, "to", -1);
                jflds = json_object_get(je, "jflds");
                if (ff < 0 || tf < 0
                        || (size_t)ff >= l->join_file_count
                        || (size_t)tf >= l->join_file_count
                        || !jflds || json_type(jflds) != JSON_ARRAY
                        || json_array_size(jflds) == 0u
                        || json_array_size(jflds) > IBMI_STORE_MAX_JFLDS) {
                    errorf(err, cap, "%s: invalid join spec fields", path);
                    json_free(root); return -1;
                }
                l->joins[ji].from_file = (uint8_t)ff;
                l->joins[ji].to_file = (uint8_t)tf;
                l->joins[ji].jfld_count = json_array_size(jflds);
                for (jk = 0u; jk < l->joins[ji].jfld_count; jk++) {
                    Json *pair = json_array_get(jflds, jk);
                    Json *p0, *p1;
                    if (!pair || json_type(pair) != JSON_ARRAY || json_array_size(pair) != 2u
                            || !(p0 = json_array_get(pair, 0)) || json_type(p0) != JSON_STRING
                            || !(p1 = json_array_get(pair, 1)) || json_type(p1) != JSON_STRING
                            || copy_text(l->joins[ji].jfld_from[jk],
                                         sizeof(l->joins[ji].jfld_from[0]), json_string(p0))
                            || copy_text(l->joins[ji].jfld_to[jk],
                                         sizeof(l->joins[ji].jfld_to[0]), json_string(p1))) {
                        errorf(err, cap, "%s: invalid jfld pair", path);
                        json_free(root); return -1;
                    }
                }
            }
        } else if (!pfile || json_type(pfile) != JSON_NULL) {
            errorf(err, cap, "%s: physical file has a PFILE identity", path);
            json_free(root); return -1;
        }
    }
    if (json_text(root, "dds_sha256", &text)
            || strlen(text) != 64 || copy_text(l->dds_sha256,
                                               sizeof(l->dds_sha256), text)
            || json_u32(root, "record_length", &l->record_length)) {
        errorf(err, cap, "%s: malformed layout metadata", path);
        json_free(root); return -1;
    }
    {
        Json *n = json_object_get(root, "record_count");
        if (!n || json_type(n) != JSON_NUMBER || (num = json_number(n)) < 0) {
            errorf(err, cap, "%s: invalid record count", path);
            json_free(root); return -1;
        }
        *count = (uint64_t)num;
    }
    if (json_text(root, "records_sha256", &text) || strlen(text) != 64
            || copy_text(records_sha, 65, text)
            || json_text(root, "index_sha256", &text) || strlen(text) != 64
            || copy_text(index_sha, 65, text)
            || json_text(root, "deleted_sha256", &text) || strlen(text) != 64
            || copy_text(deleted_sha, 65, text)) {
        errorf(err, cap, "%s: malformed digest or index metadata", path);
        json_free(root); return -1;
    }
    index_member = json_object_get(root, "index_file");
    if (!index_member) {
        errorf(err, cap, "%s: missing index_file member", path);
        json_free(root); return -1;
    }
    if (json_type(index_member) == JSON_NULL) index_name[0] = '\0';
    else if (json_type(index_member) != JSON_STRING
            || !safe_basename(json_string(index_member))
            || copy_text(index_name, 256, json_string(index_member))) {
        errorf(err, cap, "%s: malformed index filename", path);
        json_free(root); return -1;
    }
    fields = json_object_get(root, "fields");
    if (!fields || json_type(fields) != JSON_ARRAY
            || json_array_size(fields) == 0
            || json_array_size(fields) > IBMI_STORE_MAX_FIELDS) {
        errorf(err, cap, "%s: invalid fields array", path);
        json_free(root); return -1;
    }
    l->field_count = json_array_size(fields);
    for (i = 0; i < l->field_count; i++) {
        Json *item = json_array_get(fields, i);
        IbmiStoreField *f = &l->fields[i];
        uint32_t saved_offset;
        Json *reference;
        if (!item || json_type(item) != JSON_OBJECT
                || json_text(item, "name", &text)
                || copy_text(f->name, sizeof(f->name), text)
                || json_text(item, "dds_type", &text) || strlen(text) != 1
                || json_u32(item, "length", &f->length)
                || json_u32(item, "digits", &f->digits)
                || json_u32(item, "decimals", &f->decimals)
                || json_u32(item, "offset", &saved_offset)) {
            errorf(err, cap, "%s: malformed field %zu", path, i);
            json_free(root); return -1;
        }
        f->type = (IbmiFieldType)text[0];
        if (!field_type_valid(f->type)) {
            errorf(err, cap, "%s: unsupported field type", path);
            json_free(root); return -1;
        }
        if ((f->type == IBMI_FIELD_PACKED
                    && f->length != ((uint64_t)f->digits + 2) / 2)
                || (f->type == IBMI_FIELD_ZONED && f->digits > f->length)) {
            errorf(err, cap, "%s: field %s has inconsistent digit storage", path,
                   f->name);
            json_free(root); return -1;
        }
        f->offset = saved_offset;
        reference = json_object_get(item, "reference");
        if (!reference || json_type(reference) == JSON_NULL) f->reference[0] = '\0';
        else if (json_type(reference) != JSON_STRING
                || copy_text(f->reference, sizeof(f->reference),
                             json_string(reference))) {
            errorf(err, cap, "%s: malformed field reference", path);
            json_free(root); return -1;
        }
        {
            Json *sn = json_object_get(item, "source_name");
            if (sn != NULL && json_type(sn) == JSON_STRING) {
                (void)copy_text(f->source_name, sizeof(f->source_name), json_string(sn));
            }
            {
                Json *df = json_object_get(item, "default");
                if (df != NULL && json_type(df) == JSON_STRING) {
                    f->has_dft = 1u;
                    (void)copy_text(f->dft_value, sizeof(f->dft_value), json_string(df));
                }
            }
            {
                int64_t jrv = json_object_number(item, "jref_index", 0);
                if (jrv >= 0 && jrv < IBMI_STORE_MAX_JFILES) f->jref_index = (uint8_t)jrv;
            }
        }
    }
    {
        Json *so_arr = json_object_get(root, "select_omit");
        if (so_arr != NULL) {
            size_t nso;
            if (json_type(so_arr) != JSON_ARRAY
                    || (nso = json_array_size(so_arr)) > IBMI_STORE_MAX_SO_RULES) {
                errorf(err, cap, "%s: invalid select_omit array", path);
                json_free(root); return -1;
            }
            l->so_count = nso;
            for (i = 0; i < nso; i++) {
                Json *jr = json_array_get(so_arr, i);
                Json *jvals;
                int64_t omit_v, and_v, fi, op_v, q_v;
                size_t nv, v;
                if (!jr || json_type(jr) != JSON_OBJECT) {
                    errorf(err, cap, "%s: invalid select_omit rule %zu", path, i);
                    json_free(root); return -1;
                }
                omit_v = json_object_number(jr, "omit", 0);
                and_v = json_object_number(jr, "and", 0);
                fi = json_object_number(jr, "field_index", 0);
                op_v = json_object_number(jr, "op", -1);
                q_v = json_object_number(jr, "quoted", 0);
                if (op_v < (int64_t)IBMI_SO_OP_EQ || op_v > (int64_t)IBMI_SO_OP_ALL
                        || (op_v != (int64_t)IBMI_SO_OP_ALL
                            && (fi < 0 || (size_t)fi >= l->field_count))) {
                    errorf(err, cap, "%s: invalid select_omit op/field %zu", path, i);
                    json_free(root); return -1;
                }
                l->so_rules[i].is_omit = omit_v != 0 ? 1 : 0;
                l->so_rules[i].and_with_prev = and_v != 0 ? 1 : 0;
                l->so_rules[i].field_index = (uint16_t)fi;
                l->so_rules[i].op = (IbmiStoreSoOp)op_v;
                l->so_rules[i].is_quoted = q_v != 0 ? 1 : 0;
                jvals = json_object_get(jr, "values");
                if (jvals && json_type(jvals) == JSON_ARRAY) {
                    nv = json_array_size(jvals);
                    if (nv > IBMI_STORE_MAX_SO_VALS) {
                        errorf(err, cap, "%s: select_omit values overflow", path);
                        json_free(root); return -1;
                    }
                    l->so_rules[i].val_count = nv;
                    for (v = 0; v < nv; v++) {
                        Json *jv = json_array_get(jvals, v);
                        const char *sv = (jv && json_type(jv) == JSON_STRING)
                                       ? json_string(jv) : NULL;
                        if (!sv || copy_text(l->so_rules[i].values[v],
                                             sizeof(l->so_rules[i].values[v]), sv)) {
                            errorf(err, cap, "%s: invalid select_omit value", path);
                            json_free(root); return -1;
                        }
                    }
                }
            }
        }
    }
    keys = json_object_get(root, "keys");
    if (!keys || json_type(keys) != JSON_ARRAY || json_array_size(keys) > 1) {
        errorf(err, cap, "%s: invalid access path list", path);
        json_free(root); return -1;
    }
    if (json_array_size(keys) == 0) {
        if ((l->logical && l->so_count == 0u && !l->is_join && l->field_count == 0u)
                || index_name[0]) {
            errorf(err, cap, "%s: keyed file is missing its access path", path);
            json_free(root); return -1;
        }
        l->key_count = 0;
        l->unique = 0;
        goto parsed_keys;
    }
    key = json_array_get(keys, 0);
    key_fields = json_object_get(key, "fields");
    if (!key_fields || json_type(key_fields) != JSON_ARRAY
            || json_array_size(key_fields) == 0
            || json_array_size(key_fields) > IBMI_STORE_MAX_KEYS) {
        errorf(err, cap, "%s: invalid key fields", path);
        json_free(root); return -1;
    }
    l->key_count = json_array_size(key_fields);
    for (i = 0; i < l->key_count; i++) {
        Json *item = json_array_get(key_fields, i);
        const char *name, *order;
        size_t j;
        if (!item || json_text(item, "name", &name)
                || json_text(item, "order", &order)) {
            errorf(err, cap, "%s: malformed key component", path);
            json_free(root); return -1;
        }
        for (j = 0; j < l->field_count; j++)
            if (!strcmp(l->fields[j].name, name)) break;
        if (j == l->field_count) {
            errorf(err, cap, "%s: key field %s is absent", path, name);
            json_free(root); return -1;
        }
        l->keys[i].field_index = (uint16_t)j;
        if (!strcmp(order, "descending")) l->keys[i].descending = 1;
        else if (strcmp(order, "ascending") != 0) {
            errorf(err, cap, "%s: unknown key direction", path);
            json_free(root); return -1;
        }
    }
    {
        Json *unique = json_object_get(key, "unique");
        if (!unique || json_type(unique) != JSON_BOOL) {
            errorf(err, cap, "%s: invalid UNIQUE flag", path);
            json_free(root); return -1;
        }
        l->unique = json_bool(unique) ? 1 : 0;
    }
    {
        const char *inside;
        if (json_text(key, "index_file", &inside) || strcmp(inside, index_name)) {
            errorf(err, cap, "%s: index filename disagrees with key metadata", path);
            json_free(root); return -1;
        }
    }
parsed_keys:
    {
        uint32_t offsets[IBMI_STORE_MAX_FIELDS];
        for (i = 0; i < l->field_count; i++) offsets[i] = l->fields[i].offset;
        if (layout_validate(l, err, cap)) { json_free(root); return -1; }
        for (i = 0; i < l->field_count; i++) {
            if (offsets[i] != l->fields[i].offset) {
                errorf(err, cap, "%s: field offsets are inconsistent", path);
                json_free(root); return -1;
            }
        }
    }
    {
        Json *dependents = json_object_get(root, "dependents");
        size_t n;
        if (!dependents || json_type(dependents) != JSON_ARRAY
                || (n = json_array_size(dependents)) > SIZE_MAX / sizeof(StoreDependent)
                || (l->logical && n != 0)) {
            errorf(err, cap, "%s: invalid dependent list", path);
            json_free(root); return -1;
        }
        if (n) {
            manifest_info->dependents = smalloc(n * sizeof(StoreDependent));
            if (!manifest_info->dependents) {
                errorf(err, cap, "%s: out of memory reading dependents", path);
                json_free(root); return -1;
            }
            memset(manifest_info->dependents, 0, n * sizeof(StoreDependent));
        }
        manifest_info->dependent_count = n;
        for (i = 0; i < n; i++) {
            Json *item = json_array_get(dependents, i);
            StoreDependent *dependent = &manifest_info->dependents[i];
            if (!item || json_type(item) != JSON_OBJECT
                    || json_text(item, "name", &text)
                    || !text[0]
                    || copy_text(dependent->name, sizeof(dependent->name), text)
                    || json_text(item, "path", &text)
                    || !safe_sibling_relative(text)
                    || copy_text(dependent->path, sizeof(dependent->path), text)) {
                errorf(err, cap, "%s: malformed or unsorted dependent entry %zu",
                       path, i);
                manifest_info_free(manifest_info);
                json_free(root); return -1;
            }
            if (i && strcmp(manifest_info->dependents[i - 1].name,
                            dependent->name) >= 0) {
                errorf(err, cap, "%s: malformed or unsorted dependent entry %zu",
                       path, i);
                manifest_info_free(manifest_info);
                json_free(root); return -1;
            }
            {
                size_t j;
                for (j = 0; j < i; j++)
                    if (!strcmp(manifest_info->dependents[j].path,
                                dependent->path)) break;
                if (j != i) {
                    errorf(err, cap, "%s: duplicate dependent path", path);
                    manifest_info_free(manifest_info);
                    json_free(root); return -1;
                }
            }
        }
    }
    json_free(root);
    return 0;
}
static int same_record_shape(const IbmiStoreLayout *a,
                             const IbmiStoreLayout *b)
{
    size_t i;
    if (a->record_length != b->record_length
            || a->field_count != b->field_count) return 0;
    for (i = 0; i < a->field_count; i++) {
        const IbmiStoreField *x = &a->fields[i], *y = &b->fields[i];
        if (x->type != y->type || x->length != y->length
                || x->digits != y->digits || x->decimals != y->decimals
                || x->offset != y->offset || strcmp(x->name, y->name)) return 0;
    }
    return 1;
}
static int build_index_from_pf(const IbmiStoreLayout *lf,
                               const IbmiStoreLayout *pf,
                               const uint8_t *pf_records,
                               const uint8_t *deleted, uint64_t count,
                               StoreIndex *out, char *err, size_t cap)
{
    uint16_t lf_to_pf[IBMI_STORE_MAX_FIELDS];
    uint8_t *proj;
    uint64_t i;
    int rc;
    if (pf == NULL || same_record_shape(pf, lf)) {
        return build_index(lf, pf_records, deleted, count, out, err, cap);
    }
    if (!logical_fields_compatible(pf, lf, lf_to_pf)) {
        errorf(err, cap, "logical layout fields are incompatible with physical file");
        return -1;
    }
    if (count > SIZE_MAX / lf->record_length) {
        errorf(err, cap, "projected logical record set is too large");
        return -1;
    }
    proj = smalloc((size_t)count * lf->record_length);
    if (count && !proj) {
        errorf(err, cap, "out of memory projecting logical index");
        return -1;
    }
    for (i = 0u; i < count; i++) {
        if (deleted && deleted[i]) continue;
        lf_project_pf_record(pf, lf, lf_to_pf,
                             pf_records + (size_t)i * pf->record_length,
                             proj + (size_t)i * lf->record_length);
    }
    rc = build_index(lf, proj, deleted, count, out, err, cap);
    free(proj);
    return rc;
}

static const IbmiStoreField *find_layout_field(const IbmiStoreLayout *l, const char *name)
{
    size_t i;
    for (i = 0u; i < l->field_count; i++) {
        if (strcmp(l->fields[i].name, name) == 0) return &l->fields[i];
    }
    return NULL;
}

static int join_decode_num128(const IbmiStoreField *f, const uint8_t *p,
                              int *neg_out, unsigned __int128 *mag_out)
{
    if (f->type == IBMI_FIELD_BIN) {
        int64_t v = decode_be_signed(p, f->length);
        if (v < 0) {
            *neg_out = 1;
            *mag_out = (unsigned __int128)(-(uint64_t)v);
        } else {
            *neg_out = 0;
            *mag_out = (unsigned __int128)(uint64_t)v;
        }
        return 0;
    }
    if (f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED) {
        int s = 1;
        unsigned __int128 m = 0u;
        size_t i;
        if (decimal_sign(f, p, &s) != 0) return -1;
        for (i = 0u; i < f->digits; i++) {
            uint8_t d = decimal_digit(f, p, i);
            if (d > 9u) return -1;
            m = m * 10u + d;
        }
        *neg_out = (s < 0 && m != 0u) ? 1 : 0;
        *mag_out = m;
        return 0;
    }
    return -1;
}

static int join_field_equal(const IbmiStoreField *fa, const uint8_t *ra,
                            const IbmiStoreField *fb, const uint8_t *rb)
{
    const uint8_t *pa = ra + fa->offset;
    const uint8_t *pb = rb + fb->offset;
    if (fa->type == fb->type && fa->length == fb->length
            && fa->digits == fb->digits && fa->decimals == fb->decimals) {
        return memcmp(pa, pb, fa->length) == 0;
    }
    if ((fa->type == IBMI_FIELD_CHAR || fa->type == IBMI_FIELD_VARCHAR)
            && (fb->type == IBMI_FIELD_CHAR || fb->type == IBMI_FIELD_VARCHAR)) {
        size_t la = fa->length, lb = fb->length;
        if (fa->type == IBMI_FIELD_VARCHAR && la >= 2u) {
            uint16_t v = (uint16_t)(((uint16_t)pa[0] << 8) | pa[1]);
            pa += 2u; la = v < la - 2u ? v : la - 2u;
        }
        if (fb->type == IBMI_FIELD_VARCHAR && lb >= 2u) {
            uint16_t v = (uint16_t)(((uint16_t)pb[0] << 8) | pb[1]);
            pb += 2u; lb = v < lb - 2u ? v : lb - 2u;
        }
        while (la > 0u && pa[la - 1u] == 0x40u) la--;
        while (lb > 0u && pb[lb - 1u] == 0x40u) lb--;
        return la == lb && (la == 0u || memcmp(pa, pb, la) == 0);
    }
    if ((fa->type == IBMI_FIELD_PACKED || fa->type == IBMI_FIELD_ZONED || fa->type == IBMI_FIELD_BIN)
            && (fb->type == IBMI_FIELD_PACKED || fb->type == IBMI_FIELD_ZONED || fb->type == IBMI_FIELD_BIN)) {
        int na = 0, nb = 0;
        unsigned __int128 ma = 0u, mb = 0u;
        if (join_decode_num128(fa, pa, &na, &ma) != 0
                || join_decode_num128(fb, pb, &nb, &mb) != 0) return 0;
        if (fa->decimals < fb->decimals) {
            uint32_t d; for (d = fa->decimals; d < fb->decimals; d++) ma *= 10u;
        } else if (fb->decimals < fa->decimals) {
            uint32_t d; for (d = fb->decimals; d < fa->decimals; d++) mb *= 10u;
        }
        return na == nb && ma == mb;
    }
    return 0;
}

typedef struct {
    const IbmiStoreLayout *jlf;
    IbmiStore *pfs[IBMI_STORE_MAX_JFILES];
    const IbmiStoreField *out_pf_fields[IBMI_STORE_MAX_FIELDS];
    const uint8_t *cur_rows[IBMI_STORE_MAX_JFILES];
    uint8_t *out_recs;
    uint64_t out_count;
    uint64_t out_cap;
    int oom;
} JoinEvalCtx;

static int join_append_row(JoinEvalCtx *jc)
{
    size_t i;
    uint8_t *dst;
    if (jc->out_count >= jc->out_cap) {
        uint64_t ncap = jc->out_cap == 0u ? 16u : jc->out_cap * 2u;
        uint8_t *nb;
        if (ncap > SIZE_MAX / jc->jlf->record_length) { jc->oom = 1; return -1; }
        nb = srealloc(jc->out_recs, (size_t)ncap * jc->jlf->record_length);
        if (!nb) { jc->oom = 1; return -1; }
        jc->out_recs = nb;
        jc->out_cap = ncap;
    }
    dst = jc->out_recs + (size_t)jc->out_count * jc->jlf->record_length;
    for (i = 0u; i < jc->jlf->field_count; i++) {
        const IbmiStoreField *lf_f = &jc->jlf->fields[i];
        const uint8_t *src_row = jc->cur_rows[lf_f->jref_index];
        const IbmiStoreField *pf_f = jc->out_pf_fields[i];
        if (src_row != NULL && pf_f != NULL) {
            memcpy(dst + lf_f->offset, src_row + pf_f->offset, lf_f->length);
        } else {
            store_init_field_default(lf_f, dst + lf_f->offset);
        }
    }
    jc->out_count++;
    return 0;
}

static int join_eval_step(JoinEvalCtx *jc, size_t step)
{
    const IbmiStoreJoinSpec *js;
    IbmiStore *to_pf;
    const IbmiStoreLayout *from_lay;
    const IbmiStoreLayout *to_lay;
    const uint8_t *from_row;
    uint64_t r;
    int matched = 0;

    if (step >= jc->jlf->join_count) {
        return join_append_row(jc);
    }
    js = &jc->jlf->joins[step];
    from_lay = &jc->pfs[js->from_file]->layout;
    to_pf = jc->pfs[js->to_file];
    to_lay = &to_pf->layout;
    from_row = jc->cur_rows[js->from_file];

    if (from_row != NULL) {
        for (r = 0u; r < to_pf->record_count; r++) {
            const uint8_t *cand;
            size_t k;
            int all_ok = 1;
            if (to_pf->deleted[r]) continue;
            cand = to_pf->records + (size_t)r * to_lay->record_length;
            for (k = 0u; k < js->jfld_count; k++) {
                const IbmiStoreField *fa = find_layout_field(from_lay, js->jfld_from[k]);
                const IbmiStoreField *fb = find_layout_field(to_lay, js->jfld_to[k]);
                if (!fa || !fb || !join_field_equal(fa, from_row, fb, cand)) {
                    all_ok = 0;
                    break;
                }
            }
            if (!all_ok) continue;
            matched = 1;
            jc->cur_rows[js->to_file] = cand;
            if (join_eval_step(jc, step + 1u) != 0) return -1;
        }
    }
    if (!matched && jc->jlf->jdftval) {
        jc->cur_rows[js->to_file] = NULL;
        if (join_eval_step(jc, step + 1u) != 0) return -1;
    }
    return 0;
}

static int materialize_join_records(const IbmiStoreLayout *jlf,
                                    const char *store_path,
                                    uint8_t **records_out,
                                    uint8_t **deleted_out,
                                    uint64_t *count_out,
                                    char *err, size_t cap)
{
    JoinEvalCtx jc;
    size_t jf, i;
    uint64_t r;
    int rc = -1;

    memset(&jc, 0, sizeof(jc));
    jc.jlf = jlf;
    *records_out = NULL;
    *deleted_out = NULL;
    *count_out = 0u;

    if (!jlf->is_join || jlf->join_file_count < 2u || jlf->join_count == 0u) {
        errorf(err, cap, "invalid join logical file specification");
        return -1;
    }
    for (jf = 0u; jf < jlf->join_file_count; jf++) {
        char pf_path[PATH_MAX];
        IbmiStoreStatus st;
        if (sibling_path(store_path, jlf->join_files[jf], pf_path, sizeof(pf_path), err, cap) != 0) {
            goto cleanup;
        }
        st = ibmi_store_open(pf_path, IBMI_STORE_INPUT, &jc.pfs[jf], err, cap);
        if (st != IBMI_STORE_OK || jc.pfs[jf]->layout.logical) {
            errorf(err, cap, "join logical file backing PF %s is missing or invalid",
                   jlf->join_files[jf]);
            goto cleanup;
        }
    }
    for (i = 0u; i < jlf->field_count; i++) {
        const IbmiStoreField *lf_f = &jlf->fields[i];
        const char *lookup = lf_f->source_name[0] != '\0' ? lf_f->source_name : lf_f->name;
        const IbmiStoreField *pf_f;
        if (lf_f->jref_index >= jlf->join_file_count) {
            errorf(err, cap, "join logical file field %s has invalid jref", lf_f->name);
            goto cleanup;
        }
        pf_f = find_layout_field(&jc.pfs[lf_f->jref_index]->layout, lookup);
        if (!pf_f || pf_f->type != lf_f->type || pf_f->length != lf_f->length) {
            errorf(err, cap, "join logical file field %s incompatible with backing PF", lf_f->name);
            goto cleanup;
        }
        jc.out_pf_fields[i] = pf_f;
    }
    for (r = 0u; r < jc.pfs[0]->record_count; r++) {
        if (jc.pfs[0]->deleted[r]) continue;
        memset(jc.cur_rows, 0, sizeof(jc.cur_rows));
        jc.cur_rows[0] = jc.pfs[0]->records + (size_t)r * jc.pfs[0]->layout.record_length;
        if (join_eval_step(&jc, 0u) != 0) {
            errorf(err, cap, "out of memory materializing join logical file");
            goto cleanup;
        }
    }
    *deleted_out = scalloc(jc.out_count, 1u);
    if (jc.out_count && !*deleted_out) {
        errorf(err, cap, "out of memory allocating join deletion map");
        goto cleanup;
    }
    *records_out = jc.out_recs;
    *count_out = jc.out_count;
    jc.out_recs = NULL;
    rc = 0;

cleanup:
    free(jc.out_recs);
    for (jf = 0u; jf < jlf->join_file_count; jf++) {
        if (jc.pfs[jf]) ibmi_store_close(jc.pfs[jf]);
    }
    return rc;
}

static int same_layout(const IbmiStoreLayout *a, const IbmiStoreLayout *b)
{
    size_t i;
    if (a->logical != b->logical || a->unique != b->unique
            || strcmp(a->name, b->name) || strcmp(a->format, b->format)
            || strcmp(a->dds_sha256, b->dds_sha256)
            || strcmp(a->physical_file, b->physical_file)
            || a->key_count != b->key_count || !same_record_shape(a, b))
        return 0;
    for (i = 0; i < a->key_count; i++)
        if (a->keys[i].field_index != b->keys[i].field_index
                || a->keys[i].descending != b->keys[i].descending) return 0;
    return 1;
}
static int manifest_has_dependent(const StoreManifestInfo *info,
                                  const char *name, const char *path)
{
    size_t i;
    for (i = 0; i < info->dependent_count; i++)
        if (!strcmp(info->dependents[i].name, name)
                && !strcmp(info->dependents[i].path, path)) return 1;
    return 0;
}

const char *ibmi_store_field_type_name(IbmiFieldType type)
{
    switch (type) {
    case IBMI_FIELD_CHAR: return "character";
    case IBMI_FIELD_BIN: return "binary";
    case IBMI_FIELD_PACKED: return "packed-decimal";
    case IBMI_FIELD_ZONED: return "zoned-decimal";
    case IBMI_FIELD_VARCHAR: return "varchar";
    case IBMI_FIELD_DATE: return "date";
    case IBMI_FIELD_TIME: return "time";
    case IBMI_FIELD_TIMESTAMP: return "timestamp";
    default: return "unknown";
    }
}
const char *ibmi_store_status_name(IbmiStoreStatus status)
{
    switch (status) {
    case IBMI_STORE_OK: return "ok";
    case IBMI_STORE_NOT_FOUND: return "not_found";
    case IBMI_STORE_EOF: return "eof";
    case IBMI_STORE_BOF: return "bof";
    case IBMI_STORE_DUPLICATE_KEY: return "duplicate_key";
    case IBMI_STORE_NOT_OPEN: return "not_open";
    case IBMI_STORE_BAD_KEY: return "bad_key";
    case IBMI_STORE_LOCKED: return "locked";
    case IBMI_STORE_IO_ERROR: return "io_error";
    default: return "io_error";
    }
}

static int create_unlocked_buf(const IbmiStoreLayout *input,
                               IbmiStoreLayout *layout_p,
                               IbmiStoreLayout *old_layout_p,
                               const char *directory,
                               const char *provenance, char *err, size_t err_size)
{
    StoreIndex index;
    StoreManifestInfo manifest_info = {0};
    char path[PATH_MAX];
    IbmiStore *physical = NULL;
    int status;
    if (!input || !directory || strlen(directory) >= sizeof(path)) {
        errorf(err, err_size, "invalid create arguments"); return -1;
    }
    *layout_p = *input;
    if (!provenance) provenance = STORE_PROVENANCE;
    if (strcmp(provenance, STORE_PROVENANCE)
            && strcmp(provenance, STORE_PROVENANCE_FIELDS)
            && strcmp(provenance, STORE_PROVENANCE_LAYOUT)) {
        errorf(err, err_size, "unsupported layout provenance"); return -1;
    }
    if (copy_text(layout_p->provenance, sizeof(layout_p->provenance), provenance)) {
        errorf(err, err_size, "layout provenance is too long"); return -1;
    }
    if (layout_validate(layout_p, err, err_size)) return -1;
    {
        char parent[PATH_MAX], base[NAME_MAX + 1];
        if (split_store_path(directory, parent, sizeof(parent), base,
                             sizeof(base), err, err_size)) return -1;
        if (join_path(path, sizeof(path), parent, base) != 0) {
            errorf(err, err_size, "store path too long"); return -1;
        }
    }
    if (layout_p->logical && layout_p->is_join) {
        uint8_t *jrecs = NULL, *jdel = NULL;
        uint64_t jcnt = 0u;
        if (materialize_join_records(layout_p, path, &jrecs, &jdel, &jcnt,
                                     err, err_size) != 0) {
            return -1;
        }
        if (build_index(layout_p, jrecs, jdel, jcnt, &index, err, err_size)
                || unique_violation(layout_p, &index, index.count)) {
            free(jrecs); free(jdel); index_free(&index);
            errorf(err, err_size, "join logical file records violate its access path");
            return -1;
        }
        if (publish_snapshot(path, layout_p, &manifest_info,
                             jrecs, jdel, jcnt, 0u, &index, 1, NULL,
                             err, err_size)) {
            free(jrecs); free(jdel); index_free(&index);
            return -1;
        }
        free(jrecs); free(jdel); index_free(&index);
        return 0;
    }
    if (layout_p->logical) {
        char physical_path[PATH_MAX], dependent_path[PATH_MAX];
        int pending = 0;
        struct stat existing;
        if (sibling_path(path, layout_p->physical_file, physical_path,
                         sizeof(physical_path), err, err_size) != 0) return -1;
        status = ibmi_store_open(physical_path, IBMI_STORE_UPDATE, &physical,
                                 err, err_size);
        if (status != IBMI_STORE_OK || physical->layout.logical
                || !logical_fields_compatible(&physical->layout, layout_p, NULL)) {
            if (physical) ibmi_store_close(physical);
            errorf(err, err_size,
                   "logical file physical store is missing or incompatible (%s, status=%s)",
                   layout_p->physical_file, ibmi_store_status_name(status));
            return -1;
        }
        if (build_index_from_pf(layout_p, &physical->layout, physical->records,
                                physical->deleted, physical->record_count,
                                &index, err, err_size)
                || unique_violation(layout_p, &index, index.count)) {
            if (physical) ibmi_store_close(physical);
            index_free(&index);
            errorf(err, err_size, "logical file records violate its access path");
            return -1;
        }
        if (sibling_relative_path(path, physical_path,
                                  manifest_info.physical_path,
                                  sizeof(manifest_info.physical_path),
                                  err, err_size)
                || copy_text(manifest_info.physical_name,
                             sizeof(manifest_info.physical_name), physical->layout.name)
                || copy_text(manifest_info.physical_format,
                             sizeof(manifest_info.physical_format), physical->layout.format)
                || copy_text(manifest_info.physical_dds_sha256,
                             sizeof(manifest_info.physical_dds_sha256),
                             physical->layout.dds_sha256)) {
            index_free(&index);
            ibmi_store_close(physical);
            errorf(err, err_size, "cannot record physical file identity");
            return -1;
        }
        /* The keys descriptor was matched against the based-on name the DDS
           requested. Native APBOF names the file that was actually opened, so
           a store reached under that name but carrying a different manifest
           name can keep the fields claim but not the access-path claim. */
        if (strcmp(layout_p->physical_file, physical->layout.name)
                && !strcmp(layout_p->provenance, STORE_PROVENANCE_LAYOUT)) {
            if (copy_text(layout_p->provenance, sizeof(layout_p->provenance),
                          STORE_PROVENANCE_FIELDS)) {
                index_free(&index);
                ibmi_store_close(physical);
                errorf(err, err_size, "layout provenance is too long");
                return -1;
            }
        }
        strcpy(layout_p->physical_file, physical->layout.name);
        if (lstat(path, &existing) == 0) {
            StoreManifestInfo old_info = {0};
            uint64_t old_count;
            char records_sha[65], index_name[256], index_sha[65], deleted_sha[65];
            char old_physical_path[PATH_MAX], old_manifest[PATH_MAX];
            memset(old_layout_p, 0, sizeof(*old_layout_p));
            if (!S_ISLNK(existing.st_mode)
                    || snprintf(old_manifest, sizeof(old_manifest), "%s/manifest.json",
                                 path) >= (int)sizeof(old_manifest)
                    || manifest_parse(old_manifest, old_layout_p, &old_count,
                          records_sha, index_name, index_sha, deleted_sha,
                          &old_info, err, err_size)
                    || !same_layout(old_layout_p, layout_p)
                    || sibling_relative_path(path, physical_path,
                          old_physical_path, sizeof(old_physical_path),
                          err, err_size)
                    || strcmp(old_info.physical_path, old_physical_path)
                    || strcmp(old_info.physical_name, physical->layout.name)
                    || strcmp(old_info.physical_format, physical->layout.format)
                    || strcmp(old_info.physical_dds_sha256,
                              physical->layout.dds_sha256)) {
                manifest_info_free(&old_info);
                index_free(&index);
                ibmi_store_close(physical);
                errorf(err, err_size, "store already exists or differs from request");
                return -1;
            }
            manifest_info_free(&old_info);
            if (sibling_relative_path(physical_path, path, dependent_path,
                                      sizeof(dependent_path), err, err_size)) {
                index_free(&index); ibmi_store_close(physical); return -1;
            }
            if (manifest_has_dependent(&physical->manifest_info, layout_p->name,
                                       dependent_path)) {
                index_free(&index); ibmi_store_close(physical);
                errorf(err, err_size, "store already exists: %s", path);
                return -1;
            }
            pending = 1;
        } else if (errno != ENOENT) {
            index_free(&index); ibmi_store_close(physical);
            errorf(err, err_size, "cannot inspect existing logical store");
            return -1;
        }
        if (publish_snapshot(path, layout_p, &manifest_info,
                             physical->records, physical->deleted,
                             physical->record_count, physical->layout.record_length,
                             &index, !pending, physical_path,
                             err, err_size)) {
            index_free(&index);
            manifest_info_free(&manifest_info);
            ibmi_store_close(physical);
            return -1;
        }
        index_free(&index);
        if (sibling_relative_path(physical_path, path, dependent_path,
                                  sizeof(dependent_path), err, err_size)
                || manifest_add_dependent(&physical->manifest_info, layout_p->name,
                                          dependent_path)) {
            remove_created_store(path);
            manifest_info_free(&manifest_info);
            ibmi_store_close(physical);
            errorf(err, err_size, "cannot register logical file dependency");
            return -1;
        }
        status = publish_snapshot(physical_path, &physical->layout,
                                  &physical->manifest_info, physical->records,
                                  physical->deleted, physical->record_count, 0u,
                                  &physical->index, 0, NULL, err, err_size);
        if (status != 0) {
            if ((int)status != -2) remove_created_store(path);
            manifest_info_free(&manifest_info);
            ibmi_store_close(physical);
            return -1;
        }
        manifest_info_free(&manifest_info);
        ibmi_store_close(physical);
        return 0;
    }
    if (build_index(layout_p, NULL, NULL, 0, &index, err, err_size)) return -1;
    if (publish_snapshot(path, layout_p, &manifest_info, NULL, NULL, 0, 0u, &index, 1, NULL,
                         err, err_size)) {
        index_free(&index); return -1;
    }
    index_free(&index);
    return 0;
}

static int create_unlocked(const IbmiStoreLayout *input, const char *directory,
                           const char *provenance, char *err, size_t err_size)
{
    IbmiStoreLayout *layout_p = (IbmiStoreLayout *)calloc(1u, sizeof(*layout_p));
    IbmiStoreLayout *old_layout_p = (IbmiStoreLayout *)calloc(1u, sizeof(*old_layout_p));
    int rc;
    if (layout_p == NULL || old_layout_p == NULL) {
        free(layout_p);
        free(old_layout_p);
        errorf(err, err_size, "out of memory");
        return -1;
    }
    rc = create_unlocked_buf(input, layout_p, old_layout_p, directory, provenance, err, err_size);
    free(layout_p);
    free(old_layout_p);
    return rc;
}

int ibmi_store_create_with_provenance(const IbmiStoreLayout *layout,
                      const char *directory, const char *provenance,
                      char *err, size_t err_size)
{
    char lock_path[PATH_MAX], path[PATH_MAX], parent[PATH_MAX], base[NAME_MAX + 1];
    int fd, rc;
    if (!directory || split_store_path(directory, parent, sizeof(parent), base,
                                       sizeof(base), err, err_size)
            || join_path(path, sizeof(path), parent, base)
            || snprintf(lock_path, sizeof(lock_path), "%s.lock", path)
                 >= (int)sizeof(lock_path)) {
        errorf(err, err_size, "invalid create path");
        return -1;
    }
    fd = open(lock_path, O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        errorf(err, err_size, "cannot open create lock: %s", strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;
        close(fd);
        if (saved == EACCES || saved == EAGAIN) {
            errorf(err, err_size, "store is locked");
            return IBMI_STORE_LOCKED;
        }
        errorf(err, err_size, "cannot acquire create lock: %s", strerror(saved));
        return -1;
    }
    rc = create_unlocked(layout, directory, provenance, err, err_size);
    (void)flock(fd, LOCK_UN);
    close(fd);
    return rc;
}

int ibmi_store_create(const IbmiStoreLayout *layout, const char *directory,
                      char *err, size_t err_size)
{
    return ibmi_store_create_with_provenance(layout, directory,
              STORE_PROVENANCE, err, err_size);
}

static int lock_store(IbmiStore *store, char *err, size_t cap)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s.lock", store->logical_path)
            >= (int)sizeof(path)) {
        errorf(err, cap, "lock path too long"); return -1;
    }
    store->lock_fd = open(path, O_RDWR | O_CREAT, 0600);
    if (store->lock_fd < 0) {
        errorf(err, cap, "cannot open update lock: %s", strerror(errno)); return -1;
    }
    if (flock(store->lock_fd, store->mode == IBMI_STORE_INPUT ? LOCK_SH | LOCK_NB
                                                              : LOCK_EX | LOCK_NB) != 0) {
        int saved = errno; close(store->lock_fd); store->lock_fd = -1;
        if (saved == EACCES || saved == EAGAIN) return 1;
        errorf(err, cap, "cannot acquire update lock: %s", strerror(saved));
        return -1;
    }
    return 0;
}

static int load_store_files(IbmiStore *s, char *err, size_t cap)
{
    char manifest[PATH_MAX], records_path[PATH_MAX], index_path[PATH_MAX], deleted_path[PATH_MAX];
    char records_sha[65], index_sha[65], deleted_sha[65], index_name[256], actual_sha[65];
    char physical_manifest[PATH_MAX], physical_index_name[256];
    char physical_records_sha[65], physical_index_sha[65], physical_deleted_sha[65];
    uint64_t count, physical_count = 0;
    uint8_t *saved_index = NULL;
    size_t saved_index_size = 0, expected_bytes;
    if (snprintf(manifest,sizeof(manifest),"%s/manifest.json",s->active_path)>=(int)sizeof(manifest)
            || snprintf(records_path,sizeof(records_path),"%s/records.bin",s->active_path)>=(int)sizeof(records_path)) {
        errorf(err,cap,"store path too long"); return -1;
    }
    if (manifest_parse(manifest,&s->layout,&count,records_sha,index_name,index_sha,
                       deleted_sha,&s->manifest_info,err,cap)) return -1;
    if (s->layout.logical && s->layout.is_join) {
        if (s->mode != IBMI_STORE_INPUT) {
            errorf(err, cap, "join logical file is read-only");
            return -1;
        }
        if (materialize_join_records(&s->layout, s->logical_path,
                                     &s->records, &s->deleted, &count,
                                     err, cap) != 0) {
            return -1;
        }
        s->record_count = count;
        if (make_index_name(&s->layout, s->index_name, sizeof(s->index_name))) {
            errorf(err, cap, "cannot name join index"); return -1;
        }
        if (build_index(&s->layout, s->records, s->deleted, count, &s->index, err, cap)) {
            return -1;
        }
        if (unique_violation(&s->layout, &s->index, s->index.count)) {
            errorf(err, cap, "join logical records violate UNIQUE access path");
            return -1;
        }
        s->group_key = smalloc(s->index.key_size);
        if (!s->group_key) { errorf(err, cap, "out of memory creating cursor state"); return -1; }
        return 0;
    }
    if (s->layout.logical) {
        char lock_path[PATH_MAX];
        char expected_path[PATH_MAX], dependent_path[PATH_MAX];
        if (resolve_sibling_path(s->logical_path,
                                 s->manifest_info.physical_path,
                                 s->physical_path, sizeof(s->physical_path),
                                 err, cap)
                || snprintf(lock_path, sizeof(lock_path), "%s.lock", s->physical_path)
                     >= (int)sizeof(lock_path)) return -1;
        s->physical_lock_fd = open(lock_path, O_RDWR | O_CREAT, 0600);
        if (s->physical_lock_fd < 0) {
            errorf(err, cap, "cannot open physical store lock: %s", strerror(errno));
            return -1;
        }
        if (flock(s->physical_lock_fd,
                  s->mode == IBMI_STORE_INPUT ? LOCK_SH | LOCK_NB
                                              : LOCK_EX | LOCK_NB) != 0) {
            if (errno == EACCES || errno == EAGAIN) s->lock_conflict = 1;
            errorf(err, cap, "physical store is locked");
            return -1;
        }
        if (snprintf(physical_manifest, sizeof(physical_manifest),
                            "%s/manifest.json", s->physical_path)
                     >= (int)sizeof(physical_manifest)
                || manifest_parse(physical_manifest, &s->physical_layout,
                                  &physical_count, physical_records_sha,
                                  physical_index_name, physical_index_sha,
                                  physical_deleted_sha, &s->physical_info,
                                  err, cap)
                || s->physical_layout.logical
                || strcmp(s->physical_layout.name,
                          s->manifest_info.physical_name)
                || strcmp(s->physical_layout.format,
                          s->manifest_info.physical_format)
                || strcmp(s->physical_layout.dds_sha256,
                          s->manifest_info.physical_dds_sha256)
                || sibling_relative_path(s->logical_path, s->physical_path,
                                         expected_path, sizeof(expected_path),
                                         err, cap)
                || strcmp(expected_path, s->manifest_info.physical_path)
                || sibling_relative_path(s->physical_path, s->logical_path,
                                         dependent_path, sizeof(dependent_path),
                                         err, cap)
                || !manifest_has_dependent(&s->physical_info,
                                           s->layout.name, dependent_path)
                || !logical_fields_compatible(&s->physical_layout, &s->layout, s->lf_to_pf)) {
            errorf(err, cap, "logical store physical file is missing or incompatible");
            return -1;
        }
        s->lf_projected = !same_record_shape(&s->physical_layout, &s->layout);
        count = physical_count;
        memcpy(records_sha, physical_records_sha, sizeof(records_sha));
        memcpy(deleted_sha, physical_deleted_sha, sizeof(deleted_sha));
    }
    if (count > SIZE_MAX / store_pf_rec_len(s)) {
        errorf(err,cap,"record file is too large"); return -1;
    }
    if (read_file(records_path,&s->records,&expected_bytes,SIZE_MAX,err,cap)) return -1;
    if (expected_bytes != (size_t)count * store_pf_rec_len(s)) {
        errorf(err,cap,"records.bin length does not match manifest"); return -1;
    }
    sha256_hex(s->records,expected_bytes,actual_sha);
    if (strcmp(actual_sha,records_sha)) {
        errorf(err,cap,"records.bin digest mismatch"); return -1;
    }
    if (snprintf(deleted_path, sizeof(deleted_path), "%s/deleted.bin",
                 s->active_path)
            >= (int)sizeof(deleted_path)
            || read_file(deleted_path, &s->deleted, &saved_index_size, SIZE_MAX,
                         err, cap)) return -1;
    if (saved_index_size != count) {
        errorf(err, cap, "deleted.bin length does not match manifest"); return -1;
    }
    sha256_hex(s->deleted, saved_index_size, actual_sha);
    if (strcmp(actual_sha, deleted_sha)) {
        errorf(err, cap, "deleted.bin digest mismatch"); return -1;
    }
    s->record_count = count;
    if (make_index_name(&s->layout,s->index_name,sizeof(s->index_name))
            || strcmp(index_name,s->index_name)) {
        errorf(err,cap,"manifest index name does not match layout"); return -1;
    }
    if (build_index_from_pf(&s->layout,
                            s->layout.logical ? &s->physical_layout : NULL,
                            s->records,s->deleted,count,&s->index,err,cap)) return -1;
    if (unique_violation(&s->layout, &s->index, s->index.count)) {
        errorf(err, cap, "%s: records violate UNIQUE access path", records_path);
        return -1;
    }
    sha256_hex(s->index.serialized,s->index.serialized_size,actual_sha);
    if (!s->layout.logical && strcmp(actual_sha,index_sha)) {
        errorf(err,cap,"index digest does not match records"); return -1;
    }
    if (s->layout.key_count == 0) {
        if (index_name[0] != '\0' || s->index.serialized_size != 0) {
            errorf(err,cap,"unkeyed file unexpectedly has an access path"); return -1;
        }
        s->group_key = smalloc(0);
        if (!s->group_key) { errorf(err,cap,"out of memory creating cursor state"); return -1; }
        return 0;
    }
    if (snprintf(index_path,sizeof(index_path),"%s/%s",s->active_path,index_name)>=(int)sizeof(index_path)
            || read_file(index_path,&saved_index,&saved_index_size,SIZE_MAX,err,cap)) return -1;
    sha256_hex(saved_index, saved_index_size, actual_sha);
    if (strcmp(actual_sha,index_sha)
            || (!s->layout.logical && (saved_index_size != s->index.serialized_size
                || memcmp(saved_index,s->index.serialized,saved_index_size)))) {
        free(saved_index); errorf(err,cap,"index is out of sync with records"); return -1;
    }
    free(saved_index);
    s->group_key = smalloc(s->index.key_size);
    if (!s->group_key) { errorf(err,cap,"out of memory creating cursor state"); return -1; }
    return 0;
}

IbmiStoreStatus ibmi_store_open(const char *directory, IbmiStoreMode mode,
                                IbmiStore **out, char *err, size_t err_size)
{
    IbmiStore *s;
    char parent[PATH_MAX], base[NAME_MAX + 1];
    int lock_rc;
    if (out) *out = NULL;
    if (!directory || !out || (mode != IBMI_STORE_INPUT
            && mode != IBMI_STORE_UPDATE && mode != IBMI_STORE_OUTPUT)) {
        errorf(err,err_size,"invalid open arguments"); return IBMI_STORE_IO_ERROR;
    }
    s = scalloc(1, sizeof(*s));
    if (!s) { errorf(err,err_size,"out of memory opening store"); return IBMI_STORE_IO_ERROR; }
    s->lock_fd=-1; s->physical_lock_fd=-1; s->mode=mode;
    if (split_store_path(directory,parent,sizeof(parent),base,sizeof(base),err,err_size)
            || snprintf(s->logical_path,sizeof(s->logical_path),"%s/%s",parent,base)>=(int)sizeof(s->logical_path)) {
        free(s); return IBMI_STORE_IO_ERROR;
    }
    lock_rc=lock_store(s,err,err_size);
    if (lock_rc != 0) {
        if (lock_rc > 0) {
            errorf(err, err_size, "store is locked");
        }
        free(s);
        return lock_rc > 0 ? IBMI_STORE_LOCKED : IBMI_STORE_IO_ERROR;
    }
    if (!realpath(s->logical_path,s->active_path)) {
        int saved = errno;
        errorf(err,err_size,"store does not exist: %s",s->logical_path);
        ibmi_store_close(s);
        return saved == ENOENT ? IBMI_STORE_NOT_FOUND : IBMI_STORE_IO_ERROR;
    }
    if (load_store_files(s,err,err_size)) {
        int conflict = s->lock_conflict;
        ibmi_store_close(s);
        return conflict ? IBMI_STORE_LOCKED : IBMI_STORE_IO_ERROR;
    }
    if (mode != IBMI_STORE_INPUT)
        cleanup_orphan_generations(s->logical_path, s->active_path);
    *out=s;
    return IBMI_STORE_OK;
}

static int validate_memory_layout(const IbmiStoreLayout *l, char *err, size_t cap)
{
    size_t i;
    if (!l || !l->name[0] || !l->format[0] || l->record_length == 0
            || l->record_length > IBMI_STORE_MAX_RECORD_LENGTH
            || l->field_count == 0 || l->field_count > IBMI_STORE_MAX_FIELDS
            || l->key_count > IBMI_STORE_MAX_KEYS) {
        errorf(err, cap, "invalid in-memory store layout");
        return -1;
    }
    for (i = 0; i < l->field_count; i++) {
        const IbmiStoreField *f = &l->fields[i];
        if (!f->name[0] || f->length == 0
                || f->offset > l->record_length
                || f->length > l->record_length - f->offset) {
            errorf(err, cap, "in-memory layout field %zu out of range", i);
            return -1;
        }
        if (!field_type_valid(f->type)) {
            errorf(err, cap, "in-memory layout field %s has unsupported type", f->name);
            return -1;
        }
    }
    for (i = 0; i < l->key_count; i++) {
        if (l->keys[i].field_index >= l->field_count) {
            errorf(err, cap, "in-memory layout key %zu out of range", i);
            return -1;
        }
    }
    return 0;
}

IbmiStoreStatus ibmi_store_open_memory(const IbmiStoreLayout *layout,
                                       const uint8_t *records,
                                       const uint8_t *deleted,
                                       size_t record_count,
                                       IbmiStoreMode mode,
                                       IbmiStore **out,
                                       char *err, size_t err_size)
{
    IbmiStore *s;
    size_t bytes;
    if (out) *out = NULL;
    if (!out || (mode != IBMI_STORE_INPUT && mode != IBMI_STORE_UPDATE
                 && mode != IBMI_STORE_OUTPUT)) {
        errorf(err, err_size, "invalid in-memory open arguments");
        return IBMI_STORE_IO_ERROR;
    }
    if (validate_memory_layout(layout, err, err_size) != 0) {
        return IBMI_STORE_IO_ERROR;
    }
    if (record_count > 0 && (!records || record_count > SIZE_MAX / layout->record_length)) {
        errorf(err, err_size, "invalid in-memory record buffer");
        return IBMI_STORE_IO_ERROR;
    }
    s = scalloc(1, sizeof(*s));
    if (!s) {
        errorf(err, err_size, "out of memory opening in-memory store");
        return IBMI_STORE_IO_ERROR;
    }
    s->lock_fd = -1;
    s->physical_lock_fd = -1;
    s->in_memory = 1;
    s->mode = mode;
    s->layout = *layout;
    bytes = record_count * layout->record_length;
    s->records = smalloc(bytes);
    s->deleted = scalloc(record_count, 1);
    if (!s->records || !s->deleted) {
        errorf(err, err_size, "out of memory copying in-memory records");
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    if (bytes > 0) memcpy(s->records, records, bytes);
    if (record_count > 0 && deleted != NULL) {
        size_t i;
        for (i = 0; i < record_count; i++) s->deleted[i] = deleted[i] ? 1 : 0;
    }
    s->record_count = (uint64_t)record_count;
    if (build_index(&s->layout, s->records, s->deleted, s->record_count,
                    &s->index, err, err_size) != 0) {
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    if (unique_violation(&s->layout, &s->index, s->index.count)) {
        errorf(err, err_size, "%s: records violate UNIQUE access path", layout->name);
        ibmi_store_close(s);
        return IBMI_STORE_DUPLICATE_KEY;
    }
    s->group_key = smalloc(s->index.key_size);
    if (!s->group_key) {
        errorf(err, err_size, "out of memory creating cursor state");
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    *out = s;
    return IBMI_STORE_OK;
}

int ibmi_store_add_memory_dependent(IbmiStore *s,
                                    const IbmiStoreLayout *dep_layout,
                                    char *err, size_t err_size)
{
    IbmiStoreLayout *grown;
    size_t i;
    if (!s || !s->in_memory || !dep_layout) {
        errorf(err, err_size, "dependent attachment requires an in-memory store");
        return -1;
    }
    if (validate_memory_layout(dep_layout, err, err_size) != 0) return -1;
    if (dep_layout->record_length != s->layout.record_length) {
        errorf(err, err_size, "dependent %s record length %u != %u",
               dep_layout->name, dep_layout->record_length, s->layout.record_length);
        return -1;
    }
    for (i = 0; i < s->mem_dependent_count; i++) {
        if (strcmp(s->mem_dependents[i].name, dep_layout->name) == 0) return 0;
    }
    grown = srealloc(s->mem_dependents,
                     (s->mem_dependent_count + 1u) * sizeof(*grown));
    if (!grown) {
        errorf(err, err_size, "out of memory attaching dependent layout");
        return -1;
    }
    s->mem_dependents = grown;
    s->mem_dependents[s->mem_dependent_count++] = *dep_layout;
    return 0;
}

IbmiStoreStatus ibmi_store_flush(IbmiStore *s, char *err, size_t err_size)
{
    char local_err[256];
    char *ebuf = (err != NULL && err_size > 0u) ? err : local_err;
    size_t ecap = (err != NULL && err_size > 0u) ? err_size : sizeof(local_err);
    int pub_rc;

    if (ebuf != NULL && ecap > 0u) {
        ebuf[0] = '\0';
    }
    if (!s || s->indeterminate) {
        return IBMI_STORE_NOT_OPEN;
    }
    if (s->in_memory || !s->dirty) {
        return IBMI_STORE_OK;
    }
    if (s->layout.logical) {
        StoreIndex physical_index;
        if (build_index(&s->physical_layout, s->records, s->deleted,
                        s->record_count, &physical_index, ebuf, ecap)) {
            return IBMI_STORE_IO_ERROR;
        }
        pub_rc = publish_snapshot(s->physical_path, &s->physical_layout,
                                  &s->physical_info,
                                  s->records, s->deleted, s->record_count, 0u,
                                  &physical_index, 0, NULL, ebuf, ecap);
        index_free(&physical_index);
        if (pub_rc) {
            if (pub_rc == -2) s->indeterminate = 1;
            return IBMI_STORE_IO_ERROR;
        }
    } else {
        pub_rc = publish_snapshot(s->logical_path, &s->layout,
                                  &s->manifest_info,
                                  s->records, s->deleted, s->record_count, 0u,
                                  &s->index, 0, NULL, ebuf, ecap);
        if (pub_rc) {
            if (pub_rc == -2) s->indeterminate = 1;
            return IBMI_STORE_IO_ERROR;
        }
        if (realpath(s->logical_path, s->active_path) == NULL) {
            /* keep prior active_path if resolution fails */
        }
    }
    s->dirty = 0;
    return IBMI_STORE_OK;
}

IbmiStoreStatus ibmi_store_set_buffered(IbmiStore *s, int enabled)
{
    if (!s || s->indeterminate) {
        return IBMI_STORE_NOT_OPEN;
    }
    if (!enabled && s->dirty && !s->in_memory) {
        IbmiStoreStatus frc = ibmi_store_flush(s, NULL, 0u);
        if (frc != IBMI_STORE_OK) {
            return frc;
        }
    }
    s->buffered = enabled ? 1 : 0;
    return IBMI_STORE_OK;
}

void ibmi_store_discard_dirty(IbmiStore *s)
{
    if (s != NULL) {
        s->dirty = 0;
    }
}

IbmiStoreStatus ibmi_store_suspend(IbmiStore *s)
{
    if (!s || s->indeterminate) return IBMI_STORE_NOT_OPEN;
    if (s->in_memory) return IBMI_STORE_OK;
    if (s->dirty) {
        IbmiStoreStatus frc = ibmi_store_flush(s, NULL, 0u);
        if (frc != IBMI_STORE_OK) {
            /* Fail closed: keep locks held so no child sees stale pre-mutation state. */
            return frc;
        }
    }
    if (s->lock_fd >= 0) {
        close(s->lock_fd);
        s->lock_fd = -1;
    }
    if (s->physical_lock_fd >= 0) {
        close(s->physical_lock_fd);
        s->physical_lock_fd = -1;
    }
    return IBMI_STORE_OK;
}

IbmiStoreStatus ibmi_store_resume(IbmiStore *s, char *err, size_t err_size)
{
    char new_active[PATH_MAX];
    int lock_rc;
    if (!s || s->indeterminate) return IBMI_STORE_NOT_OPEN;
    if (s->in_memory || s->lock_fd >= 0) return IBMI_STORE_OK;
    lock_rc = lock_store(s, err, err_size);
    if (lock_rc != 0) {
        if (lock_rc > 0) errorf(err, err_size, "store is locked");
        return lock_rc > 0 ? IBMI_STORE_LOCKED : IBMI_STORE_IO_ERROR;
    }
    if (!realpath(s->logical_path, new_active)) {
        int saved = errno;
        errorf(err, err_size, "store disappeared during child call: %s",
               s->logical_path);
        return saved == ENOENT ? IBMI_STORE_NOT_FOUND : IBMI_STORE_IO_ERROR;
    }
    if (strcmp(new_active, s->active_path) == 0 && !s->layout.is_join) {
        if (s->layout.logical) {
            char lock_path[PATH_MAX];
            if (snprintf(lock_path, sizeof(lock_path), "%s.lock",
                         s->physical_path) >= (int)sizeof(lock_path)) {
                errorf(err, err_size, "physical lock path too long");
                return IBMI_STORE_IO_ERROR;
            }
            s->physical_lock_fd = open(lock_path, O_RDWR | O_CREAT, 0600);
            if (s->physical_lock_fd < 0) {
                errorf(err, err_size, "cannot open physical store lock: %s",
                       strerror(errno));
                return IBMI_STORE_IO_ERROR;
            }
            if (flock(s->physical_lock_fd,
                      s->mode == IBMI_STORE_INPUT ? LOCK_SH | LOCK_NB
                                                  : LOCK_EX | LOCK_NB) != 0) {
                int conflict = (errno == EACCES || errno == EAGAIN);
                close(s->physical_lock_fd);
                s->physical_lock_fd = -1;
                errorf(err, err_size, "physical store is locked");
                return conflict ? IBMI_STORE_LOCKED : IBMI_STORE_IO_ERROR;
            }
        }
        return IBMI_STORE_OK;
    }
    /* Child published a new generation: reload cleanly so parent sees writes. */
    free(s->records); s->records = NULL;
    free(s->deleted); s->deleted = NULL;
    index_free(&s->index);
    free(s->group_key); s->group_key = NULL;
    manifest_info_free(&s->manifest_info);
    manifest_info_free(&s->physical_info);
    snprintf(s->active_path, sizeof(s->active_path), "%s", new_active);
    s->cursor = 0;
    s->current_valid = 0;
    s->update_eligible = 0;
    s->dirty = 0;
    s->group_direction = 0;
    s->lock_conflict = 0;
    if (load_store_files(s, err, err_size)) {
        int conflict = s->lock_conflict;
        return conflict ? IBMI_STORE_LOCKED : IBMI_STORE_IO_ERROR;
    }
    return IBMI_STORE_OK;
}

IbmiStoreStatus ibmi_store_close(IbmiStore *s)
{
    IbmiStoreStatus rc = IBMI_STORE_OK;
    if (!s) return IBMI_STORE_NOT_OPEN;
    if (s->dirty && !s->in_memory && !s->indeterminate) {
        rc = ibmi_store_flush(s, NULL, 0u);
    }
    if (s->lock_fd >= 0) close(s->lock_fd);
    if (s->physical_lock_fd >= 0) close(s->physical_lock_fd);
    free(s->records); free(s->deleted); index_free(&s->index);
    free(s->group_key);
    free(s->mem_dependents);
    manifest_info_free(&s->manifest_info);
    manifest_info_free(&s->physical_info);
    free(s);
    return rc;
}

IbmiStoreStatus ibmi_store_verify(const char *directory, char *err, size_t cap)
{
    IbmiStore *s=NULL;
    IbmiStoreStatus status=ibmi_store_open(directory,IBMI_STORE_INPUT,&s,err,cap);
    if(status!=IBMI_STORE_OK) return status;
    return ibmi_store_close(s);
}

int ibmi_store_duplicate(const char *source, const char *target,
                         char *err, size_t err_size)
{
    IbmiStore *src = NULL;
    IbmiStoreStatus open_status;
    char parent[PATH_MAX], base[NAME_MAX + 1], path[PATH_MAX];
    char lock_path[PATH_MAX];
    int lock_fd = -1;
    struct stat st;
    int rc = -1;
    if (source == NULL || target == NULL) {
        errorf(err, err_size, "duplicate needs a source and a target");
        return -1;
    }
    open_status = ibmi_store_open(source, IBMI_STORE_INPUT, &src, err, err_size);
    if (open_status != IBMI_STORE_OK) {
        if (open_status == IBMI_STORE_NOT_FOUND) {
            errorf(err, err_size, "source store does not exist");
        }
        return -1;
    }
    if (src->layout.logical) {
        errorf(err, err_size, "logical store duplication is not modelled");
        ibmi_store_close(src);
        return -1;
    }
    /* The target's parent must already exist: the store never creates
     * library directories. */
    if (split_store_path(target, parent, sizeof(parent), base, sizeof(base),
                         err, err_size) != 0
            || join_path(path, sizeof(path), parent, base) != 0
            || snprintf(lock_path, sizeof(lock_path), "%s.lock", path)
                 >= (int)sizeof(lock_path)) {
        errorf(err, err_size, "invalid duplicate target");
        ibmi_store_close(src);
        return -1;
    }
    lock_fd = open(lock_path, O_RDWR | O_CREAT, 0600);
    if (lock_fd < 0) {
        errorf(err, err_size, "cannot open target create lock: %s",
               strerror(errno));
        ibmi_store_close(src);
        return -1;
    }
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;
        close(lock_fd);
        ibmi_store_close(src);
        if (saved == EACCES || saved == EAGAIN) {
            errorf(err, err_size, "target store is locked");
        } else {
            errorf(err, err_size, "cannot acquire target create lock: %s",
                   strerror(saved));
        }
        return -1;
    }
    if (lstat(path, &st) == 0) {
        errorf(err, err_size, "store already exists: %s", path);
        goto out;
    }
    if (errno != ENOENT) {
        errorf(err, err_size, "cannot inspect duplicate target: %s",
               strerror(errno));
        goto out;
    }
    if (publish_snapshot(path, &src->layout, NULL, src->records, src->deleted,
                         src->record_count, 0u, &src->index, 1, NULL,
                         err, err_size) != 0) {
        goto out;
    }
    rc = 0;
out:
    (void)flock(lock_fd, LOCK_UN);
    close(lock_fd);
    ibmi_store_close(src);
    return rc;
}

IbmiStoreStatus ibmi_store_delete_bundle(const char *directory,
                                         char *err, size_t err_size)
{
    IbmiStore *s = NULL;
    IbmiStoreStatus status;
    char parent[PATH_MAX], base[NAME_MAX + 1];
    char tombstone[PATH_MAX];
    DIR *d = NULL;
    struct dirent *entry;
    int failed = 0;
    int sync_rc;
    status = ibmi_store_open(directory, IBMI_STORE_UPDATE, &s, err, err_size);
    if (status != IBMI_STORE_OK) {
        return status;
    }
    if (s->layout.logical) {
        errorf(err, err_size, "logical store deletion is not modelled");
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    if (s->manifest_info.dependent_count != 0) {
        errorf(err, err_size,
               "physical file has dependent logical files; deletion is "
               "not modelled");
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    if (split_store_path_plain(s->logical_path, parent, sizeof(parent), base,
                               sizeof(base), err, err_size) != 0
            || snprintf(tombstone, sizeof(tombstone), "%s/.%s.del-%ld",
                        parent, base, (long)getpid()) >= (int)sizeof(tombstone)) {
        errorf(err, err_size, "store path too long");
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    /* Commit the deletion: rename the published name to a tombstone and
     * sync the parent.  After this point the logical name is gone; a
     * reclaim failure must not restore it (that would publish a damaged
     * store).  The lock inode is kept so a concurrent creator reuses it. */
    (void)unlink(tombstone);
    if (rename(s->logical_path, tombstone) != 0) {
        errorf(err, err_size, "cannot stage store deletion: %s",
               strerror(errno));
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
#ifdef IBMI_STORE_TESTING
    if (fail_parent_sync > 0) { fail_parent_sync--; errno = EIO; sync_rc = -1; }
    else
#endif
        sync_rc = sync_directory(parent);
    if (sync_rc != 0) {
        errorf(err, err_size, "cannot sync parent after deletion: %s",
               strerror(errno));
        if (rename(tombstone, s->logical_path) != 0) {
            errorf(err, err_size, "%s (restore failed: %s)", err,
                   strerror(errno));
        }
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    d = opendir(s->active_path);
    if (d == NULL) {
        errorf(err, err_size, "cannot open store generation: %s",
               strerror(errno));
        failed = 1;
    } else {
        while ((entry = readdir(d)) != NULL) {
            char child[PATH_MAX];
            if (strcmp(entry->d_name, ".") == 0
                    || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            if (snprintf(child, sizeof(child), "%s/%s", s->active_path,
                         entry->d_name) >= (int)sizeof(child)
                    || store_unlink(child) != 0) {
                errorf(err, err_size, "cannot remove %s: %s",
                       entry->d_name, strerror(errno));
                failed = 1;
                break;
            }
        }
        closedir(d);
    }
    if (!failed && rmdir(s->active_path) != 0) {
        errorf(err, err_size, "cannot remove store generation: %s",
               strerror(errno));
        failed = 1;
    }
    if (failed) {
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    if (unlink(tombstone) != 0) {
        errorf(err, err_size, "cannot remove store link: %s",
               strerror(errno));
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    if (sync_directory(parent) != 0) {
        errorf(err, err_size, "cannot sync parent after deletion: %s",
               strerror(errno));
        ibmi_store_close(s);
        return IBMI_STORE_IO_ERROR;
    }
    ibmi_store_close(s);
    return IBMI_STORE_OK;
}

static uint64_t lower_bound_fields(const IbmiStore *s, const uint8_t *key,
                                   size_t n_fields, int upper)
{
    uint64_t lo=0, hi=s->index.count;
    int valid=1;
    while(lo<hi) {
        uint64_t mid=lo+(hi-lo)/2, ordinal=s->index.order[mid];
        const uint8_t *found=s->index.keys+(size_t)ordinal*s->index.key_size;
        int c=cmp_key_fields(&s->layout,found,key,n_fields,&valid);
        if(c<0 || (upper && c==0)) lo=mid+1; else hi=mid;
    }
    return lo;
}
static int unique_violation(const IbmiStoreLayout *l, const StoreIndex *idx,
                            uint64_t n)
{
    uint64_t i; int valid=1;
    if(!l->unique || l->key_count==0) return 0;
    for(i=1;i<n;i++) {
        const uint8_t *a=idx->keys+(size_t)idx->order[i-1]*idx->key_size;
        const uint8_t *b=idx->keys+(size_t)idx->order[i]*idx->key_size;
        if(cmp_key(l,a,b,&valid)==0 && valid) return 1;
    }
    return 0;
}
/* The PF writer lock protects its manifest's explicit dependent list and the
 * shared records links while each LF's metadata and checksums are verified. */
static int dependent_unique_violation(const char *physical_path,
                                     const IbmiStoreLayout *physical_layout,
                                     const StoreManifestInfo *physical_info,
                                     const uint8_t *current_records,
                                     const uint8_t *current_deleted,
                                     uint64_t current_count,
                                     const uint8_t *records,
                                     const uint8_t *deleted, uint64_t count)
{
    char current_records_sha[65], current_deleted_sha[65];
    size_t i;
    int duplicate = 0;
    sha256_hex(current_records, (size_t)current_count * physical_layout->record_length,
               current_records_sha);
    sha256_hex(current_deleted, (size_t)current_count, current_deleted_sha);
    for (i = 0; i < physical_info->dependent_count; i++) {
        const StoreDependent *dependent = &physical_info->dependents[i];
        char logical_path[PATH_MAX], manifest[PATH_MAX], expected_path[PATH_MAX];
        char records_path[PATH_MAX], deleted_path[PATH_MAX], index_path[PATH_MAX];
        char rsha[65], iname[256], isha[65], dsha[65], actual[65], expected_index[256];
        char err[256];
        IbmiStoreLayout *logical = (IbmiStoreLayout *)calloc(1u, sizeof(*logical));
        StoreManifestInfo logical_info;
        uint8_t *bytes = NULL;
        size_t bytes_size = 0;
        uint64_t logical_count;
        StoreIndex current_index, candidate_index;
        int result = -1;

        memset(&logical_info, 0, sizeof(logical_info));
        memset(&current_index, 0, sizeof(current_index));
        memset(&candidate_index, 0, sizeof(candidate_index));
        if (logical == NULL) goto dependent_done;
        if (resolve_sibling_path(physical_path, dependent->path, logical_path,
                                 sizeof(logical_path), err, sizeof(err))) goto dependent_done;
        if (snprintf(manifest, sizeof(manifest), "%s/manifest.json", logical_path)
                >= (int)sizeof(manifest)) {
            errorf(err, sizeof(err), "dependent manifest path is too long");
            goto dependent_done;
        }
        if (manifest_parse(manifest, logical, &logical_count, rsha, iname,
                           isha, dsha, &logical_info, err, sizeof(err)))
            goto dependent_done;
        if (!logical->logical || strcmp(logical->name, dependent->name)
                || strcmp(logical->physical_file, physical_layout->name)
                || strcmp(logical_info.physical_name, physical_layout->name)
                || strcmp(logical_info.physical_format, physical_layout->format)
                || strcmp(logical_info.physical_dds_sha256,
                          physical_layout->dds_sha256)
                || sibling_relative_path(logical_path, physical_path,
                                         expected_path, sizeof(expected_path),
                                         err, sizeof(err))
                || strcmp(expected_path, logical_info.physical_path)
                || !logical_fields_compatible(physical_layout, logical, NULL)) {
            errorf(err, sizeof(err), "dependent logical file names a different PF");
            goto dependent_done;
        }
        if (snprintf(records_path, sizeof(records_path), "%s/records.bin",
                     logical_path) >= (int)sizeof(records_path)
                || snprintf(deleted_path, sizeof(deleted_path), "%s/deleted.bin",
                            logical_path) >= (int)sizeof(deleted_path)) {
            errorf(err, sizeof(err), "dependent data path is too long");
            goto dependent_done;
        }
        if (read_file(records_path, &bytes, &bytes_size, SIZE_MAX,
                      err, sizeof(err))) goto dependent_done;
        if (bytes_size != (size_t)current_count * physical_layout->record_length) {
            errorf(err, sizeof(err), "dependent records length mismatch for %s",
                   dependent->name);
            goto dependent_done;
        }
        sha256_hex(bytes, bytes_size, actual);
        if (strcmp(actual, current_records_sha)
                || (bytes_size && memcmp(bytes, current_records, bytes_size))) {
            errorf(err, sizeof(err), "dependent records do not match the physical file");
            goto dependent_done;
        }
        free(bytes); bytes = NULL;
        if (read_file(deleted_path, &bytes, &bytes_size, SIZE_MAX,
                      err, sizeof(err)) || bytes_size != (size_t)current_count) {
            errorf(err, sizeof(err), "cannot load dependent deletion map");
            goto dependent_done;
        }
        sha256_hex(bytes, bytes_size, actual);
        if (strcmp(actual, current_deleted_sha)
                || (bytes_size && memcmp(bytes, current_deleted, bytes_size))) {
            errorf(err, sizeof(err), "dependent deletion map does not match the physical file");
            goto dependent_done;
        }
        free(bytes); bytes = NULL;
        if (make_index_name(logical, expected_index, sizeof(expected_index))
                || strcmp(expected_index, iname)) {
            errorf(err, sizeof(err), "dependent access path name mismatch");
            goto dependent_done;
        }
        if (iname[0] != '\0') {
            if (snprintf(index_path, sizeof(index_path), "%s/%s", logical_path,
                         iname) >= (int)sizeof(index_path)
                    || read_file(index_path, &bytes, &bytes_size, SIZE_MAX,
                                 err, sizeof(err))) {
                errorf(err, sizeof(err), "cannot load dependent access path");
                goto dependent_done;
            }
            sha256_hex(bytes, bytes_size, actual);
            if (strcmp(actual, isha)) {
                errorf(err, sizeof(err), "dependent access path digest mismatch");
                goto dependent_done;
            }
            free(bytes); bytes = NULL;
        }
        if (build_index_from_pf(logical, physical_layout, current_records, current_deleted, current_count,
                                &current_index, err, sizeof(err))
                || (logical->unique
                    && unique_violation(logical, &current_index,
                                        current_index.count))) {
            errorf(err, sizeof(err), "dependent access path is invalid");
            goto dependent_done;
        }
        if (build_index_from_pf(logical, physical_layout, records, deleted, count,
                                &candidate_index, err, sizeof(err))) {
            errorf(err, sizeof(err), "cannot build dependent access path");
            goto dependent_done;
        }
        if (logical->unique && unique_violation(logical, &candidate_index,
                                              candidate_index.count)) duplicate = 1;
        result = 0;
dependent_done:
        free(logical);
        free(bytes);
        index_free(&current_index);
        index_free(&candidate_index);
        manifest_info_free(&logical_info);
        if (result) return result;
    }
    return duplicate ? 1 : 0;
}
static int mutable_store(const IbmiStore *s)
{
    return s && !s->indeterminate && !s->layout.is_join
        && (s->mode==IBMI_STORE_UPDATE || s->mode==IBMI_STORE_OUTPUT);
}
static int copy_result(IbmiStore *s,uint64_t ordinal,uint8_t *record,
                       size_t cap,uint64_t *out_ordinal)
{
    uint32_t pf_len;
    if(!s||!record||cap<s->layout.record_length||ordinal>=s->record_count
            ||s->deleted[ordinal]) return -1;
    pf_len = store_pf_rec_len(s);
    if (s->lf_projected) {
        lf_project_pf_record(&s->physical_layout, &s->layout, s->lf_to_pf,
                             s->records + (size_t)ordinal * pf_len, record);
    } else {
        memcpy(record, s->records + (size_t)ordinal * pf_len, s->layout.record_length);
    }
    if(out_ordinal) *out_ordinal=ordinal;
    s->current_ordinal=ordinal; s->current_valid=1;
    s->update_eligible=(s->mode==IBMI_STORE_UPDATE && !s->layout.is_join);
    return 0;
}
static void reset_group(IbmiStore *s) { if(s) s->group_direction=0; }
static void place_after_current(IbmiStore *s)
{
    uint64_t i;
    if(!s->current_valid) return;
    for(i=0;i<s->index.count;i++) if(s->index.order[i]==s->current_ordinal) {
        s->cursor=i+1; return;
    }
    s->cursor=0;
}
static void restore_cursor(IbmiStore *s, uint64_t next_ordinal, uint64_t gap)
{
    uint64_t i;
    if (next_ordinal == UINT64_MAX) { s->cursor = s->index.count; return; }
    for (i = 0; i < s->index.count; i++)
        if (s->index.order[i] == next_ordinal) break;
    s->cursor = i == s->index.count ? (gap < i ? gap : i) : i;
}
static int persist_candidate(IbmiStore *s,uint8_t *candidate,uint8_t *candidate_deleted,
                             uint64_t count,StoreIndex *idx)
{
    char err[256];
    int violation, view_violation;
    if(build_index_from_pf(&s->layout,
                           s->layout.logical ? &s->physical_layout : NULL,
                           candidate,candidate_deleted,count,idx,err,sizeof(err))) return -1;
    view_violation = unique_violation(&s->layout,idx,idx->count);
    if (s->in_memory) {
        size_t di;
        if (view_violation) { index_free(idx); return 1; }
        for (di = 0; di < s->mem_dependent_count; di++) {
            const IbmiStoreLayout *dep = &s->mem_dependents[di];
            StoreIndex dep_idx;
            if (!dep->unique || dep->key_count == 0) continue;
            if (build_index(dep, candidate, candidate_deleted, count,
                            &dep_idx, err, sizeof(err))) {
                index_free(idx);
                return -1;
            }
            if (unique_violation(dep, &dep_idx, dep_idx.count)) {
                index_free(&dep_idx);
                index_free(idx);
                return 1;
            }
            index_free(&dep_idx);
        }
        free(s->records); index_free(&s->index);
        s->records = candidate; s->record_count = count; s->index = *idx;
        free(s->deleted); s->deleted = candidate_deleted;
        memset(idx, 0, sizeof(*idx));
        return 0;
    }
    if (s->layout.logical) {
        StoreIndex physical_index;
        if (build_index(&s->physical_layout, candidate, candidate_deleted, count, &physical_index,
                        err, sizeof(err))) { index_free(idx); return -1; }
        violation = dependent_unique_violation(s->physical_path,
                    &s->physical_layout, &s->physical_info,
                    s->records, s->deleted, s->record_count,
                    candidate, candidate_deleted, count);
        if (violation < 0) {
            index_free(&physical_index); index_free(idx);
            return -1;
        }
        if (view_violation || unique_violation(&s->physical_layout,
                                               &physical_index,
                                               physical_index.count)
                || violation > 0) {
            index_free(&physical_index); index_free(idx);
            return 1;
        }
        violation = publish_snapshot(s->physical_path, &s->physical_layout,
                                    &s->physical_info,
                                    candidate, candidate_deleted, count, 0u,
                                    &physical_index, 0, NULL,
                                    err, sizeof(err));
        if (violation) {
            if (violation == -2) s->indeterminate = 1;
            index_free(&physical_index); index_free(idx); return -1;
        }
        index_free(&physical_index);
    } else {
        int defer_publish = (s->buffered && s->manifest_info.dependent_count == 0u);
        violation = dependent_unique_violation(s->logical_path, &s->layout,
                                                &s->manifest_info, s->records,
                                                s->deleted, s->record_count, candidate,
                                                candidate_deleted, count);
        if (violation < 0) { index_free(idx); return -1; }
        if (view_violation || violation > 0) { index_free(idx); return 1; }
        if (!defer_publish) {
            violation = publish_snapshot(s->logical_path,&s->layout,
                                         &s->manifest_info,candidate,
                                         candidate_deleted,count,0u,idx,0,
                                         NULL,err,sizeof(err));
            if (violation) {
                if (violation == -2) s->indeterminate = 1;
                index_free(idx); return -1;
            }
        }
    }
    free(s->records); index_free(&s->index);
    s->records=candidate; s->record_count=count; s->index=*idx;
    free(s->deleted); s->deleted=candidate_deleted;
    memset(idx,0,sizeof(*idx));
    if (s->buffered && !s->layout.logical && s->manifest_info.dependent_count == 0u) {
        s->dirty = 1;
    } else if (!s->layout.logical) {
        if (realpath(s->logical_path, s->active_path) == NULL) {
            /* keep prior active_path if resolution fails */
        }
    }
    return 0;
}
IbmiStoreStatus ibmi_store_setll(IbmiStore *s,const uint8_t *key,size_t size)
{
    size_t n_fields = 0;
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!s->index.key_size||!key||resolve_key_prefix(&s->layout,size,&n_fields)!=0||!key_valid_fields(&s->layout,key,n_fields)) return IBMI_STORE_BAD_KEY;
    s->cursor=lower_bound_fields(s,key,n_fields,0); s->current_valid=0; s->update_eligible=0; reset_group(s);
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_setll_probe(IbmiStore *s,const uint8_t *key,size_t size,
                                       int *found_out,int *equal_out)
{
    size_t n_fields = 0;
    int valid = 1;
    if(found_out) *found_out = 0;
    if(equal_out) *equal_out = 0;
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!s->index.key_size||!key||resolve_key_prefix(&s->layout,size,&n_fields)!=0||!key_valid_fields(&s->layout,key,n_fields)) return IBMI_STORE_BAD_KEY;
    s->cursor=lower_bound_fields(s,key,n_fields,0); s->current_valid=0; s->update_eligible=0; reset_group(s);
    if(s->cursor < s->index.count) {
        if(found_out) *found_out = 1;
        if(equal_out) {
            const uint8_t *at_key = s->index.keys + (size_t)s->index.order[s->cursor] * s->index.key_size;
            *equal_out = (cmp_key_fields(&s->layout, key, at_key, n_fields, &valid) == 0 && valid) ? 1 : 0;
        }
    }
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_setgt(IbmiStore *s,const uint8_t *key,size_t size)
{
    size_t n_fields = 0;
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!s->index.key_size||!key||resolve_key_prefix(&s->layout,size,&n_fields)!=0||!key_valid_fields(&s->layout,key,n_fields)) return IBMI_STORE_BAD_KEY;
    s->cursor=lower_bound_fields(s,key,n_fields,1); s->current_valid=0; s->update_eligible=0; reset_group(s);
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_setgt_probe(IbmiStore *s,const uint8_t *key,size_t size,
                                       int *found_out)
{
    size_t n_fields = 0;
    if(found_out) *found_out = 0;
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!s->index.key_size||!key||resolve_key_prefix(&s->layout,size,&n_fields)!=0||!key_valid_fields(&s->layout,key,n_fields)) return IBMI_STORE_BAD_KEY;
    s->cursor=lower_bound_fields(s,key,n_fields,1); s->current_valid=0; s->update_eligible=0; reset_group(s);
    if(found_out && s->cursor < s->index.count) *found_out = 1;
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_setgt_high(IbmiStore *s)
{
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!s->index.key_size) return IBMI_STORE_BAD_KEY;
    s->cursor=s->index.count; s->current_valid=0; s->update_eligible=0; reset_group(s);
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_seek_end(IbmiStore *s)
{
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->cursor=s->index.count; s->current_valid=0; s->update_eligible=0; reset_group(s);
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_rewind(IbmiStore *s)
{
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->cursor=0; s->current_valid=0; s->update_eligible=0; reset_group(s);
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_read(IbmiStore *s,uint8_t *record,size_t cap,uint64_t *ordinal)
{
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!record||cap<s->layout.record_length) return IBMI_STORE_BAD_KEY;
    if(s->cursor>=s->index.count) { s->update_eligible=0; return IBMI_STORE_EOF; }
    if(copy_result(s,s->index.order[s->cursor],record,cap,ordinal)) return IBMI_STORE_IO_ERROR;
    s->cursor++; reset_group(s); return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_readp(IbmiStore *s,uint8_t *record,size_t cap,uint64_t *ordinal)
{
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!record||cap<s->layout.record_length) return IBMI_STORE_BAD_KEY;
    if(!s->cursor) { s->update_eligible=0; return IBMI_STORE_BOF; }
    if(copy_result(s,s->index.order[s->cursor-1],record,cap,ordinal)) return IBMI_STORE_IO_ERROR;
    s->cursor--; reset_group(s); return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_chain(IbmiStore *s,const uint8_t *key,size_t size,
                                 uint8_t *record,size_t cap,uint64_t *ordinal)
{
    uint64_t at; int valid=1; size_t n_fields = 0;
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!record||cap<s->layout.record_length) return IBMI_STORE_BAD_KEY;
    if(!s->index.key_size||!key||resolve_key_prefix(&s->layout,size,&n_fields)!=0||!key_valid_fields(&s->layout,key,n_fields)) return IBMI_STORE_BAD_KEY;
    at=lower_bound_fields(s,key,n_fields,0);
    if(at==s->index.count||cmp_key_fields(&s->layout,key,
          s->index.keys+(size_t)s->index.order[at]*s->index.key_size,n_fields,&valid)!=0||!valid) {
        s->current_valid=0; s->update_eligible=0; reset_group(s); return IBMI_STORE_NOT_FOUND;
    }
    if(copy_result(s,s->index.order[at],record,cap,ordinal)) return IBMI_STORE_IO_ERROR;
    s->cursor=at+1;
    s->group_direction=1;
    memcpy(s->group_key,key,size);
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_chain_rrn(IbmiStore *s,uint64_t rrn,
                                     uint8_t *record,size_t cap,uint64_t *ordinal)
{
    uint64_t ord;
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!record||cap<s->layout.record_length) return IBMI_STORE_BAD_KEY;
    if(rrn==0u || rrn-1u>=s->record_count || s->deleted[rrn-1u]) {
        s->current_valid=0; s->update_eligible=0; reset_group(s);
        return IBMI_STORE_NOT_FOUND;
    }
    if (s->layout.so_count > 0u) {
        const uint8_t *so_rec;
        uint8_t lf_buf[IBMI_STORE_MAX_RECORD_LENGTH];
        if (s->lf_projected) {
            lf_project_pf_record(&s->physical_layout, &s->layout, s->lf_to_pf,
                                 s->records + (size_t)(rrn - 1u) * store_pf_rec_len(s),
                                 lf_buf);
            so_rec = lf_buf;
        } else {
            so_rec = s->records + (size_t)(rrn - 1u) * s->layout.record_length;
        }
        if (!store_record_matches_so(&s->layout, so_rec)) {
            s->current_valid=0; s->update_eligible=0; reset_group(s);
            return IBMI_STORE_NOT_FOUND;
        }
    }
    ord = rrn - 1u;
    if(copy_result(s,ord,record,cap,ordinal)) return IBMI_STORE_IO_ERROR;
    place_after_current(s);
    reset_group(s);
    return IBMI_STORE_OK;
}
static IbmiStoreStatus group_read(IbmiStore *s,const uint8_t *key,size_t size,
                                  uint8_t *record,size_t cap,uint64_t *ordinal,int reverse)
{
    int dir=reverse?-1:1,valid=1; uint64_t at; size_t n_fields = 0;
    if(!s||s->indeterminate||s->mode==IBMI_STORE_OUTPUT) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(!record||cap<s->layout.record_length) return IBMI_STORE_BAD_KEY;
    if(!s->index.key_size||!key||resolve_key_prefix(&s->layout,size,&n_fields)!=0||!key_valid_fields(&s->layout,key,n_fields)) return IBMI_STORE_BAD_KEY;
    s->group_direction=dir;
    memcpy(s->group_key,key,size);
    if(reverse) {
        if(!s->cursor) { s->update_eligible=0; return IBMI_STORE_BOF; }
        at=s->index.order[s->cursor-1];
        if(cmp_key_fields(&s->layout,s->index.keys+(size_t)at*s->index.key_size,key,n_fields,&valid)!=0||!valid)
            { s->update_eligible=0; return IBMI_STORE_EOF; }
        if(copy_result(s,at,record,cap,ordinal)) return IBMI_STORE_IO_ERROR;
        s->cursor--;
    } else {
        if(s->cursor>=s->index.count) { s->update_eligible=0; return IBMI_STORE_EOF; }
        at=s->index.order[s->cursor];
        if(cmp_key_fields(&s->layout,s->index.keys+(size_t)at*s->index.key_size,key,n_fields,&valid)!=0||!valid)
            { s->update_eligible=0; return IBMI_STORE_EOF; }
        if(copy_result(s,at,record,cap,ordinal)) return IBMI_STORE_IO_ERROR;
        s->cursor++;
    }
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_reade(IbmiStore *s,const uint8_t *key,size_t size,
                                 uint8_t *r,size_t cap,uint64_t *ord)
{ return group_read(s,key,size,r,cap,ord,0); }
IbmiStoreStatus ibmi_store_readpe(IbmiStore *s,const uint8_t *key,size_t size,
                                  uint8_t *r,size_t cap,uint64_t *ord)
{ return group_read(s,key,size,r,cap,ord,1); }

IbmiStoreStatus ibmi_store_import_records(IbmiStore *s,const uint8_t *records,size_t count)
{
    uint8_t *copy, *deleted; StoreIndex idx; size_t bytes, pf_len; int rc;
    if(!mutable_store(s)) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    if(count&&!records) return IBMI_STORE_BAD_KEY;
    pf_len = store_pf_rec_len(s);
    if(count>SIZE_MAX/pf_len) return IBMI_STORE_BAD_KEY;
    if(count&&!record_keys_valid(&s->layout,records,count)) return IBMI_STORE_BAD_KEY;
    bytes=count*pf_len; copy=smalloc(bytes);
    if(!copy) return IBMI_STORE_IO_ERROR;
    if(bytes) {
        if (s->lf_projected) {
            size_t i;
            for (i = 0u; i < count; i++) {
                lf_scatter_to_pf_record(&s->physical_layout, &s->layout, s->lf_to_pf,
                                        records + i * s->layout.record_length,
                                        copy + i * pf_len, 1);
            }
        } else {
            memcpy(copy,records,bytes);
        }
    }
    deleted=scalloc(count,1);
    if(!deleted) { free(copy); return IBMI_STORE_IO_ERROR; }
    rc=persist_candidate(s,copy,deleted,count,&idx);
    if(rc) { free(copy); free(deleted); return rc>0?IBMI_STORE_DUPLICATE_KEY:IBMI_STORE_IO_ERROR; }
    s->cursor=0; s->current_valid=0; reset_group(s); return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_write(IbmiStore *s,const uint8_t *record,size_t size,uint64_t *ordinal)
{
    uint8_t *candidate, *candidate_deleted; StoreIndex idx; size_t bytes, pf_len; int rc; uint64_t old, next_ordinal;
    if(!mutable_store(s)) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    pf_len = store_pf_rec_len(s);
    if(!record||size!=s->layout.record_length||s->record_count==UINT64_MAX
            ||s->record_count+1>SIZE_MAX/pf_len) return IBMI_STORE_BAD_KEY;
    if(!record_keys_valid(&s->layout,record,1)) return IBMI_STORE_BAD_KEY;
    old=s->record_count;
    next_ordinal = s->cursor < s->index.count ? s->index.order[s->cursor] : UINT64_MAX;
    bytes=(size_t)(old+1)*pf_len;
    candidate=smalloc(bytes); if(!candidate) return IBMI_STORE_IO_ERROR;
    candidate_deleted=smalloc((size_t)(old+1));
    if(!candidate_deleted) { free(candidate); return IBMI_STORE_IO_ERROR; }
    if(old) memcpy(candidate,s->records,(size_t)old*pf_len);
    if(old) memcpy(candidate_deleted,s->deleted,(size_t)old);
    if (s->lf_projected) {
        lf_scatter_to_pf_record(&s->physical_layout, &s->layout, s->lf_to_pf,
                                record, candidate + (size_t)old * pf_len, 1);
    } else {
        memcpy(candidate+(size_t)old*pf_len,record,size);
    }
    candidate_deleted[old]=0;
    rc=persist_candidate(s,candidate,candidate_deleted,old+1,&idx);
    if(rc) { free(candidate); free(candidate_deleted); return rc>0?IBMI_STORE_DUPLICATE_KEY:IBMI_STORE_IO_ERROR; }
    s->current_ordinal=old; s->current_valid=1; s->update_eligible=0;
    if(ordinal) *ordinal=old;
    restore_cursor(s, next_ordinal, s->cursor);
    reset_group(s); return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_update(IbmiStore *s,const uint8_t *record,size_t size)
{
    uint8_t *candidate, *candidate_deleted; StoreIndex idx; size_t bytes, pf_len; int rc;
    if(!mutable_store(s)) return IBMI_STORE_NOT_OPEN;
    if(!s->current_valid || !s->update_eligible) return IBMI_STORE_NOT_FOUND;
    s->update_eligible=0;
    if(!record||size!=s->layout.record_length) return IBMI_STORE_BAD_KEY;
    if(!record_keys_valid(&s->layout,record,1)) return IBMI_STORE_BAD_KEY;
    pf_len = store_pf_rec_len(s);
    /* O(1) zero-alloc in-place UPDATE fast path for buffered/in-memory PFs
     * without dependents or select/omit rules when key bytes are unchanged. */
    if ((s->buffered || s->in_memory) && !s->layout.logical
            && s->manifest_info.dependent_count == 0u
            && s->mem_dependent_count == 0u
            && s->layout.so_count == 0u
            && s->current_ordinal < s->record_count
            && s->index.key_size <= 4096u) {
        int key_same = 1;
        if (s->index.key_size > 0u) {
            uint8_t new_key[4096];
            row_key(&s->layout, record, new_key);
            key_same = (memcmp(new_key,
                               s->index.keys + (size_t)s->current_ordinal * s->index.key_size,
                               s->index.key_size) == 0);
        }
        if (key_same) {
            memcpy(s->records + (size_t)s->current_ordinal * pf_len, record, size);
            if (!s->in_memory) {
                s->dirty = 1;
            }
            place_after_current(s);
            reset_group(s);
            return IBMI_STORE_OK;
        }
    }
    bytes=(size_t)s->record_count*pf_len; candidate=smalloc(bytes);
    if(!candidate) return IBMI_STORE_IO_ERROR;
    candidate_deleted=smalloc((size_t)s->record_count);
    if(!candidate_deleted) { free(candidate); return IBMI_STORE_IO_ERROR; }
    if(bytes) memcpy(candidate,s->records,bytes);
    if(s->record_count) memcpy(candidate_deleted,s->deleted,(size_t)s->record_count);
    if (s->lf_projected) {
        lf_scatter_to_pf_record(&s->physical_layout, &s->layout, s->lf_to_pf,
                                record, candidate + (size_t)s->current_ordinal * pf_len, 0);
    } else {
        memcpy(candidate+(size_t)s->current_ordinal*pf_len,record,size);
    }
    rc=persist_candidate(s,candidate,candidate_deleted,s->record_count,&idx);
    if(rc) { free(candidate); free(candidate_deleted); return rc>0?IBMI_STORE_DUPLICATE_KEY:IBMI_STORE_IO_ERROR; }
    place_after_current(s); reset_group(s); return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_delete(IbmiStore *s)
{
    uint8_t *candidate, *candidate_deleted; StoreIndex idx; size_t row_size,new_size;
    uint64_t ordinal, next_ordinal; int rc;
    if(!mutable_store(s)) return IBMI_STORE_NOT_OPEN;
    if(!s->current_valid||!s->update_eligible
            ||s->current_ordinal>=s->record_count) return IBMI_STORE_NOT_FOUND;
    s->update_eligible=0;
    ordinal=s->current_ordinal; row_size=store_pf_rec_len(s);
    next_ordinal = s->cursor < s->index.count ? s->index.order[s->cursor] : UINT64_MAX;
    if (s->lf_projected) {
        uint8_t lf_buf[IBMI_STORE_MAX_RECORD_LENGTH];
        lf_project_pf_record(&s->physical_layout, &s->layout, s->lf_to_pf,
                             s->records + (size_t)ordinal * row_size, lf_buf);
        row_key(&s->layout, lf_buf, s->group_key);
    } else {
        row_key(&s->layout,s->records+(size_t)ordinal*row_size,s->group_key);
    }
    new_size=(size_t)s->record_count*row_size; candidate=smalloc(new_size);
    if(!candidate) return IBMI_STORE_IO_ERROR;
    candidate_deleted=smalloc((size_t)s->record_count);
    if(!candidate_deleted) { free(candidate); return IBMI_STORE_IO_ERROR; }
    if(new_size) memcpy(candidate,s->records,new_size);
    memcpy(candidate_deleted,s->deleted,(size_t)s->record_count);
    candidate_deleted[ordinal]=1;
    rc=persist_candidate(s,candidate,candidate_deleted,s->record_count,&idx);
    if(rc) { free(candidate); free(candidate_deleted); return IBMI_STORE_IO_ERROR; }
    restore_cursor(s, next_ordinal, s->cursor);
    s->current_valid=0;
    s->update_eligible=0; reset_group(s);
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_unlock(IbmiStore *s)
{
    if(!s||s->indeterminate) return IBMI_STORE_NOT_OPEN;
    s->update_eligible=0;
    return IBMI_STORE_OK;
}
IbmiStoreStatus ibmi_store_dump(IbmiStore *s,int fd)
{
    static const char hex[]="0123456789abcdef";
    char *line = NULL;
    uint8_t *lf_buf = NULL;
    uint64_t i;
    if(!s||s->indeterminate) return IBMI_STORE_NOT_OPEN;
    line = (char *)malloc(IBMI_STORE_MAX_RECORD_LENGTH * 2u + 1u);
    lf_buf = (uint8_t *)malloc(IBMI_STORE_MAX_RECORD_LENGTH);
    if (!line || !lf_buf) {
        free(line);
        free(lf_buf);
        return IBMI_STORE_IO_ERROR;
    }
    for(i=0;i<s->record_count;i++) {
        const uint8_t *r;
        size_t j,n=s->layout.record_length; ssize_t wrote;
        if (s->deleted[i]) continue;
        if (s->lf_projected) {
            lf_project_pf_record(&s->physical_layout, &s->layout, s->lf_to_pf,
                                 s->records + (size_t)i * store_pf_rec_len(s), lf_buf);
            r = lf_buf;
        } else {
            r = s->records + (size_t)i * s->layout.record_length;
        }
        for(j=0;j<n;j++) { line[j*2]=hex[r[j]>>4]; line[j*2+1]=hex[r[j]&15]; }
        line[n*2]='\n'; wrote=write(fd,line,n*2+1);
        if(wrote!=(ssize_t)(n*2+1)) {
            free(line);
            free(lf_buf);
            return IBMI_STORE_IO_ERROR;
        }
    }
    free(line);
    free(lf_buf);
    return IBMI_STORE_OK;
}
const IbmiStoreLayout *ibmi_store_layout(const IbmiStore *s) { return s&&!s->indeterminate?&s->layout:NULL; }
uint64_t ibmi_store_record_count(const IbmiStore *s) { return s&&!s->indeterminate?s->index.count:0; }
uint64_t ibmi_store_index_size(const IbmiStore *s) { return s&&!s->indeterminate?s->index.serialized_size:0; }
uint64_t ibmi_store_resident_index_size(const IbmiStore *s)
{
    if (!s||s->indeterminate) return 0;
    return s->index.count * sizeof(uint64_t)
         + s->record_count * (uint64_t)s->index.key_size
         + s->index.serialized_size;
}

static int read_file(const char *path, uint8_t **out, size_t *size,
                     size_t limit, char *err, size_t cap)
{
    FILE *f = fopen(path, "rb");
    long end;
    uint8_t *data;
    if (!f) { errorf(err, cap, "%s: %s", path, strerror(errno)); return -1; }
    if (fseek(f, 0, SEEK_END) || (end = ftell(f)) < 0
            || (uint64_t)end > limit || fseek(f, 0, SEEK_SET)) {
        fclose(f); errorf(err, cap, "%s: invalid or oversized file", path); return -1;
    }
    data = smalloc((size_t)end);
    if (!data || ((size_t)end && fread(data, 1, (size_t)end, f) != (size_t)end)) {
        free(data); fclose(f); errorf(err, cap, "%s: read failed", path); return -1;
    }
    if (fclose(f)) { free(data); errorf(err, cap, "%s: close failed", path); return -1; }
    *out = data; *size = (size_t)end; return 0;
}
static int write_file_sync(const char *path, const void *data, size_t size,
                           char *err, size_t cap)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    const uint8_t *p = data;
    size_t done = 0;
    if (fd < 0) { errorf(err, cap, "%s: %s", path, strerror(errno)); return -1; }
    while (done < size) {
        ssize_t n = write(fd, p + done, size - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { errorf(err, cap, "%s: write failed", path); close(fd); return -1; }
        done += (size_t)n;
    }
    {
        int sync_rc = fsync(fd);
        int close_rc = close(fd);
        if (sync_rc || close_rc) {
        errorf(err, cap, "%s: fsync or close failed", path); return -1;
        }
    }
    return 0;
}
static int sync_directory(const char *path)
{
    int fd = open(path, O_RDONLY), rc, saved;
    if (fd < 0) return -1;
    rc = fsync(fd);
    saved = errno;
    if (close(fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    errno = saved;
    return rc;
}
static int make_index_name(const IbmiStoreLayout *l, char *out, size_t cap)
{
    size_t used = 6, i;
    if (l->key_count == 0) { if (cap) out[0]='\0'; return 0; }
    memcpy(out, "index-", 6);
    for (i = 0; i < l->key_count; i++) {
        const IbmiStoreField *f = &l->fields[l->keys[i].field_index];
        size_t n = strlen(f->name);
        if (used + n + (i != 0) + 5 >= cap) {
            char hex[65];
            sha256_hex(l->name, strlen(l->name), hex);
            (void)snprintf(out, cap, "index-%.16s.bin", hex);
            return 0;
        }
        if (i) out[used++] = '-';
        memcpy(out + used, f->name, n);
        used += n;
    }
    memcpy(out + used, ".bin", 5);
    return 0;
}
static int manifest_build(const IbmiStoreLayout *l,
                          const StoreManifestInfo *manifest_info,
                          uint64_t count,
                          const char *records_sha, const char *index_name,
                          const char *index_sha, const char *deleted_sha,
                          char **out, size_t *out_size)
{
    TextBuffer b = {0};
    size_t i;
    char *digest_value;
    char manifest_sha[65];
    if (appendf(&b, "{\n  \"schema_version\":%u,\n  \"manifest_sha256\":\"%064d\",\n  \"file\":{\"name\":",
                STORE_VERSION, 0) ||
        append_json_string(&b, l->name) ||
        append(&b, ",\"kind\":") ||
        append_json_string(&b, l->logical ? "logical" : "physical") ||
        append(&b, ",\"record_format\":") ||
        append_json_string(&b, l->format) ||
        append(&b, ",\"pfile\":")) goto fail;
    if (l->logical && !l->is_join) {
        if (!manifest_info || !safe_sibling_relative(manifest_info->physical_path)
                || !manifest_info->physical_name[0]
                || !manifest_info->physical_format[0]
                || strlen(manifest_info->physical_dds_sha256) != 64
                || append(&b, "{\"path\":")
                || append_json_string(&b, manifest_info->physical_path)
                || append(&b, ",\"identity\":{\"name\":")
                || append_json_string(&b, manifest_info->physical_name)
                || append(&b, ",\"record_format\":")
                || append_json_string(&b, manifest_info->physical_format)
                || append(&b, ",\"dds_sha256\":")
                || append_json_string(&b, manifest_info->physical_dds_sha256)
                || append(&b, "}}")) goto fail;
    } else if (append(&b, "null")) goto fail;
    if (l->logical && l->is_join) {
        size_t ji, jk;
        if (appendf(&b, ",\"is_join\":true,\"jdftval\":%s,\"join_files\":[",
                    l->jdftval ? "true" : "false")) goto fail;
        for (ji = 0u; ji < l->join_file_count; ji++) {
            if ((ji && append(&b, ",")) || append_json_string(&b, l->join_files[ji])) goto fail;
        }
        if (append(&b, "],\"joins\":[")) goto fail;
        for (ji = 0u; ji < l->join_count; ji++) {
            const IbmiStoreJoinSpec *js = &l->joins[ji];
            if ((ji && append(&b, ","))
                    || appendf(&b, "{\"from\":%u,\"to\":%u,\"jflds\":[",
                               (unsigned)js->from_file, (unsigned)js->to_file)) goto fail;
            for (jk = 0u; jk < js->jfld_count; jk++) {
                if ((jk && append(&b, ","))
                        || append(&b, "[")
                        || append_json_string(&b, js->jfld_from[jk])
                        || append(&b, ",")
                        || append_json_string(&b, js->jfld_to[jk])
                        || append(&b, "]")) goto fail;
            }
            if (append(&b, "]}")) goto fail;
        }
        if (append(&b, "]")) goto fail;
    }
    if (append(&b, "},\n  \"layout_provenance\":") ||
        append_json_string(&b, l->provenance[0] ? l->provenance : STORE_PROVENANCE) ||
        append(&b, ",\n  \"layout_provenance_note\":") ||
        append_json_string(&b, strcmp(l->provenance, STORE_PROVENANCE_LAYOUT) == 0
          ? "fields, record length and access path native-verified; temporal widths and offsets DDS-derived and consistent with the record length; record bytes unconfirmed"
          : strcmp(l->provenance, STORE_PROVENANCE_FIELDS) == 0
          ? "fields and record length native-verified; temporal widths and offsets DDS-derived and consistent with the record length; keys, uniqueness and record bytes unconfirmed"
          : "fields, temporal widths and offsets DDS-derived; keys, uniqueness and record bytes unconfirmed") ||
        append(&b, ",\n  \"ccsid\":null,\n  \"dds_sha256\":") ||
        append_json_string(&b, l->dds_sha256) ||
        appendf(&b, ",\n  \"record_length\":%u,\n  \"record_count\":%" PRIu64,
                l->record_length, count) ||
        append(&b, ",\n  \"deleted_record_policy\":\"deleted slots retain their relative record numbers\"") ||
        append(&b, ",\n  \"records_sha256\":") ||
        append_json_string(&b, records_sha) ||
        append(&b, ",\n  \"deleted_sha256\":") ||
        append_json_string(&b, deleted_sha) ||
        append(&b, ",\n  \"index_file\":")) goto fail;
    if (index_name[0]) {
        if (append_json_string(&b, index_name)) goto fail;
    } else if (append(&b, "null")) goto fail;
    if (append(&b, ",\n  \"index_sha256\":")
            || append_json_string(&b, index_sha)) goto fail;
    if (append(&b, ",\n  \"fields\":[")) goto fail;
    for (i = 0; i < l->field_count; i++) {
        const IbmiStoreField *f = &l->fields[i];
        if (i && append(&b, ",")) goto fail;
        if (append(&b, "{\"name\":") || append_json_string(&b, f->name) ||
            appendf(&b, ",\"dds_type\":\"%c\",\"length\":%u,\"digits\":%u,\"decimals\":%u,\"offset\":%u,\"reference\":",
                    (char)f->type, f->length, f->digits, f->decimals, f->offset))
            goto fail;
        if (f->reference[0]) {
            if (append_json_string(&b, f->reference)) goto fail;
        } else if (append(&b, "null")) goto fail;
        if (f->source_name[0]) {
            if (append(&b, ",\"source_name\":") || append_json_string(&b, f->source_name)) goto fail;
        }
        if (f->has_dft) {
            if (append(&b, ",\"default\":") || append_json_string(&b, f->dft_value)) goto fail;
        }
        if (l->is_join) {
            if (appendf(&b, ",\"jref_index\":%u", (unsigned)f->jref_index)) goto fail;
        }
        if (append(&b, "}")) goto fail;
    }
    if (append(&b, "],\n  \"keys\":[")) goto fail;
    if (l->key_count && append(&b, "{\"fields\":[")) goto fail;
    for (i = 0; i < l->key_count; i++) {
        const IbmiStoreKeyField *k = &l->keys[i];
        const IbmiStoreField *f = &l->fields[k->field_index];
        if (i && append(&b, ",")) goto fail;
        if (append(&b, "{\"name\":") || append_json_string(&b, f->name) ||
            append(&b, ",\"order\":") ||
            append_json_string(&b, k->descending ? "descending" : "ascending") ||
            append(&b, "}")) goto fail;
    }
    if (l->key_count) {
        if (appendf(&b, "],\"unique\":%s,\"index_file\":",
                    l->unique ? "true" : "false")) goto fail;
        if (index_name[0]) {
            if (append_json_string(&b, index_name)) goto fail;
        } else if (append(&b, "null")) goto fail;
        if (append(&b, "}")) goto fail;
    }
    if (l->so_count > 0u) {
        size_t v;
        if (append(&b, "],\n  \"select_omit\":[")) goto fail;
        for (i = 0; i < l->so_count; i++) {
            const IbmiStoreSelectOmit *r = &l->so_rules[i];
            if ((i && append(&b, ","))
                    || appendf(&b, "{\"omit\":%d,\"and\":%d,\"field_index\":%u,"
                               "\"op\":%d,\"quoted\":%d,\"values\":[",
                               r->is_omit ? 1 : 0, r->and_with_prev ? 1 : 0,
                               (unsigned)r->field_index, (int)r->op,
                               r->is_quoted ? 1 : 0)) goto fail;
            for (v = 0; v < r->val_count; v++) {
                if ((v && append(&b, ","))
                        || append_json_string(&b, r->values[v])) goto fail;
            }
            if (append(&b, "]}")) goto fail;
        }
    }
    if (append(&b, "],\n  \"dependents\":[")) goto fail;
    if (manifest_info) {
        for (i = 0; i < manifest_info->dependent_count; i++) {
            const StoreDependent *dependent = &manifest_info->dependents[i];
            if (!safe_sibling_relative(dependent->path)
                    || (i && strcmp(manifest_info->dependents[i - 1].name,
                                    dependent->name) >= 0)
                    || (i && append(&b, ","))
                    || append(&b, "{\"name\":")
                    || append_json_string(&b, dependent->name)
                    || append(&b, ",\"path\":")
                    || append_json_string(&b, dependent->path)
                    || append(&b, "}")) goto fail;
        }
    }
    if (append(&b, "]\n}\n")) goto fail;
    digest_value = strstr(b.data, "\"manifest_sha256\":\"");
    if (!digest_value) goto fail;
    digest_value += sizeof("\"manifest_sha256\":\"") - 1;
    sha256_hex(b.data, b.length, manifest_sha);
    memcpy(digest_value, manifest_sha, 64);
    *out = b.data; *out_size = b.length; return 0;
fail:
    free(b.data); return -1;
}
static int split_store_path(const char *path, char *parent, size_t parent_cap,
                            char *base, size_t base_cap, char *err, size_t cap)
{
    char raw_parent[PATH_MAX];
    if (split_store_path_plain(path, raw_parent, sizeof(raw_parent), base,
                               base_cap, err, cap)) return -1;
    if (!realpath(raw_parent, parent)) {
        errorf(err, cap, "store parent %s: %s", raw_parent, strerror(errno));
        return -1;
    }
    if (strlen(parent) + strlen(base) + 2 > parent_cap) {
        errorf(err, cap, "store path too long"); return -1;
    }
    return 0;
}
static int split_store_path_plain(const char *path, char *parent,
                                  size_t parent_cap, char *base,
                                  size_t base_cap, char *err, size_t cap)
{
    char copy[PATH_MAX], *slash;
    size_t n;
    if (!path || !(n = strlen(path)) || n >= sizeof(copy)) {
        errorf(err, cap, "store path is empty or too long"); return -1;
    }
    strcpy(copy, path);
    slash = strrchr(copy, '/');
    if (slash) {
        const char *name = slash + 1;
        if (!*name || !strcmp(name, ".") || !strcmp(name, "..")
                || strlen(name) >= base_cap) {
            errorf(err, cap, "store path needs a valid final name"); return -1;
        }
        strcpy(base, name);
        if (slash == copy) strcpy(copy, "/");
        else *slash = '\0';
    } else {
        if (strlen(copy) >= base_cap) { errorf(err, cap, "store name too long"); return -1; }
        strcpy(base, copy); strcpy(copy, ".");
    }
    if (strlen(copy) >= parent_cap) {
        errorf(err, cap, "store path too long"); return -1;
    }
    strcpy(parent, copy);
    return 0;
}
static void remove_generation(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char child[PATH_MAX];
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (snprintf(child, sizeof(child), "%s/%s", path, e->d_name)
                < (int)sizeof(child)) (void)unlink(child);
    }
    closedir(d); (void)rmdir(path);
}
static void remove_created_store(const char *path)
{
    char active[PATH_MAX];
    if (realpath(path, active)) remove_generation(active);
    (void)unlink(path);
}
static void cleanup_orphan_generations(const char *logical_path,
                                       const char *active_path)
{
    char parent[PATH_MAX], base[NAME_MAX + 1], prefix[NAME_MAX + 16];
    DIR *d;
    struct dirent *e;
    if (split_store_path_plain(logical_path, parent, sizeof(parent), base,
                                sizeof(base), NULL, 0) != 0
            || snprintf(prefix, sizeof(prefix), ".%s.gen-", base)
                 >= (int)sizeof(prefix)) return;
    d = opendir(parent);
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char candidate[PATH_MAX];
        char link_prefix[NAME_MAX + 16];
        if (snprintf(link_prefix, sizeof(link_prefix), ".%s.link-", base)
                < (int)sizeof(link_prefix)
                && strncmp(e->d_name, link_prefix, strlen(link_prefix)) == 0) {
            if (snprintf(candidate, sizeof(candidate), "%s/%s", parent,
                         e->d_name) < (int)sizeof(candidate))
                (void)unlink(candidate);
            continue;
        }
        if (strncmp(e->d_name, prefix, strlen(prefix)) != 0) continue;
        if (snprintf(candidate, sizeof(candidate), "%s/%s", parent, e->d_name)
                >= (int)sizeof(candidate)) continue;
        if (strcmp(candidate, active_path) != 0) remove_generation(candidate);
    }
    (void)closedir(d);
}
static int publish_snapshot(const char *path, const IbmiStoreLayout *l,
                            const StoreManifestInfo *manifest_info,
                            const uint8_t *records, const uint8_t *deleted,
                            uint64_t count, uint32_t records_row_len,
                            const StoreIndex *index, int require_new,
                            const char *shared_records_path,
                            char *err, size_t cap)
{
    char parent[PATH_MAX], base[NAME_MAX + 1], logical[PATH_MAX];
    char pattern[PATH_MAX], gen[PATH_MAX], temp_link[PATH_MAX] = "";
    char old[PATH_MAX] = "", index_name[256], rsha[65], isha[65], dsha[65];
    char *manifest = NULL;
    size_t manifest_size = 0;
    uint32_t row_len = records_row_len ? records_row_len : l->record_length;
    struct stat st;
    int exists, rc = -1, published = 0;
    if (split_store_path_plain(path, parent, sizeof(parent), base, sizeof(base),
                               err, cap)) return -1;
    if (join_path(logical, sizeof(logical), parent, base) != 0) {
        errorf(err, cap, "store path too long"); return -1;
    }
    exists = lstat(logical, &st) == 0;
    if (require_new && exists) { errorf(err,cap,"store already exists: %s",logical); return -1; }
    if (!require_new) {
        char target[NAME_MAX + 1];
        ssize_t n;
        if (!exists || (n = readlink(logical, target, sizeof(target) - 1)) < 0
                || n >= (ssize_t)sizeof(target)) {
            errorf(err, cap, "existing store is unavailable: %s", logical);
            return -1;
        }
        target[n] = '\0';
        if (target[0] == '/') {
            if (copy_text(old, sizeof(old), target)) {
                errorf(err, cap, "active store path is too long"); return -1;
            }
        } else if (join_path(old, sizeof(old), parent, target) != 0) {
            errorf(err, cap, "active store path is too long"); return -1;
        }
    }
    if (make_index_name(l,index_name,sizeof(index_name))) {
        errorf(err,cap,"cannot name index"); return -1;
    }
    sha256_hex(records,(size_t)count*row_len,rsha);
    sha256_hex(index->serialized,index->serialized_size,isha);
    sha256_hex(deleted,(size_t)count,dsha);
#ifdef IBMI_STORE_TESTING
    if (!l->logical && manifest_info && manifest_info->dependent_count
            && fail_dependent_manifest) {
        fail_dependent_manifest = 0;
        errorf(err, cap, "injected PF dependent manifest update failure");
        return -1;
    }
#endif
    if (manifest_build(l,manifest_info,count,rsha,index_name,isha,dsha,
                       &manifest,&manifest_size)) {
        errorf(err,cap,"out of memory writing manifest"); return -1;
    }
    if (snprintf(pattern,sizeof(pattern),"%s/.%s.gen-XXXXXX",parent,base)
            >= (int)sizeof(pattern) || !mkdtemp(pattern)) {
        errorf(err,cap,"cannot create generation directory: %s",strerror(errno));
        free(manifest); return -1;
    }
    strcpy(gen,pattern);
    {
        char file[PATH_MAX];
        if (snprintf(file,sizeof(file),"%s/records.bin",gen)>=(int)sizeof(file)) goto done;
        if (shared_records_path) {
            char shared_parent[PATH_MAX], shared_base[NAME_MAX + 1], target[PATH_MAX];
            if (split_store_path_plain(shared_records_path, shared_parent,
                                       sizeof(shared_parent), shared_base,
                                       sizeof(shared_base), err, cap)
                    || snprintf(target, sizeof(target), "../%s/records.bin", shared_base)
                         >= (int)sizeof(target)
                    || symlink(target, file)) {
                errorf(err, cap, "cannot link shared physical records: %s", strerror(errno));
                goto done;
            }
            if (snprintf(file,sizeof(file),"%s/deleted.bin",gen)>=(int)sizeof(file)
                    || snprintf(target, sizeof(target), "../%s/deleted.bin", shared_base)
                         >= (int)sizeof(target)
                    || symlink(target, file)) {
                errorf(err, cap, "cannot link shared deletion map: %s", strerror(errno));
                goto done;
            }
        } else if (write_file_sync(file,records,(size_t)count*l->record_length,err,cap)) {
            goto done;
        }
        if (!shared_records_path) {
            if (snprintf(file,sizeof(file),"%s/deleted.bin",gen)>=(int)sizeof(file)
                    || write_file_sync(file,deleted,(size_t)count,err,cap)) goto done;
        }
        if (index_name[0]
                && (snprintf(file,sizeof(file),"%s/%s",gen,index_name)>=(int)sizeof(file)
                    || write_file_sync(file,index->serialized,index->serialized_size,err,cap))) goto done;
        if (snprintf(file,sizeof(file),"%s/manifest.json",gen)>=(int)sizeof(file)
                || write_file_sync(file,manifest,manifest_size,err,cap)) goto done;
    }
    if (sync_directory(gen)) { errorf(err,cap,"cannot sync generation directory"); goto done; }
    if (snprintf(temp_link,sizeof(temp_link),"%s/.%s.link-%ld",parent,base,(long)getpid())
            >= (int)sizeof(temp_link)) { errorf(err,cap,"temporary link path too long"); goto done; }
    (void)unlink(temp_link);
    {
        const char *target = strrchr(gen,'/');
        if (symlink(target ? target+1 : gen,temp_link)) {
            errorf(err,cap,"cannot stage store link: %s",strerror(errno)); goto done;
        }
    }
#ifdef IBMI_STORE_TESTING
    if (kill_before_publish) { (void)kill(getpid(),SIGKILL); _exit(137); }
#endif
    if (rename(temp_link,logical)) {
        errorf(err,cap,"cannot publish store: %s",strerror(errno)); goto done;
    }
    published = 1;
 #ifdef IBMI_STORE_TESTING
    if (kill_after_rename) { (void)kill(getpid(), SIGKILL); _exit(137); }
 #endif
    {
        int sync_rc;
#ifdef IBMI_STORE_TESTING
        if (fail_parent_sync > 0) { fail_parent_sync--; errno = EIO; sync_rc = -1; }
        else if (fail_dependent_publication_sync
                && !l->logical && manifest_info && manifest_info->dependent_count) {
            fail_dependent_publication_sync--;
            errno = EIO; sync_rc = -1;
        }
        else
#endif
            sync_rc = sync_directory(parent);
        if (sync_rc) {
        char rollback[PATH_MAX];
        int restored = 0;
        errorf(err, cap, "cannot sync parent directory after publish: %s",
               strerror(errno));
        if (old[0] && snprintf(rollback, sizeof(rollback), "%s/.%s.rollback-%ld",
                               parent, base, (long)getpid()) < (int)sizeof(rollback)) {
            const char *old_target = strrchr(old, '/');
            (void)unlink(rollback);
            if (symlink(old_target ? old_target + 1 : old, rollback) == 0
                    && rename(rollback, logical) == 0) {
#ifdef IBMI_STORE_TESTING
                if (fail_parent_sync > 0) { fail_parent_sync--; errno = EIO; }
                else if (fail_dependent_publication_sync
                        && !l->logical && manifest_info
                        && manifest_info->dependent_count) {
                    fail_dependent_publication_sync--; errno = EIO;
                }
                else
#endif
                if (sync_directory(parent) == 0) restored = 1;
            }
            if (!restored) (void)unlink(rollback);
        } else if (!old[0] && unlink(logical) == 0
                   && sync_directory(parent) == 0) {
            restored = 1;
        }
        if (restored) {
            remove_generation(gen);
            published = 0;
        }
        goto done;
        }
    }
    if (old[0]) remove_generation(old);
    rc = 0;
done:
    if (!published) {
        if (temp_link[0]) (void)unlink(temp_link);
        remove_generation(gen);
    }
    free(manifest);
    if (rc != 0 && published) rc = -2;
    return rc;
}
