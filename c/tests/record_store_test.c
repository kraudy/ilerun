#define _XOPEN_SOURCE 700
#define _POSIX_C_SOURCE 200809L
#ifndef IBMI_STORE_TESTING
#define IBMI_STORE_TESTING
#endif
#include "ibmi_store.h"
#include "ppc_sha256.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
void ibmi_store_test_fail_dependent_manifest(int enabled);
void ibmi_store_test_kill_after_rename(int enabled);
void ibmi_store_test_fail_parent_sync(int enabled);
void ibmi_store_test_fail_dependent_publication_sync(int enabled);
#define CHECK(test) do { \
    if (!(test)) { \
        fprintf(stderr, "record-store test failed at %s:%d: %s\n", \
                __FILE__, __LINE__, #test); \
        return -1; \
    } \
} while (0)
#define MODEL_LIMIT 2048
#define MODEL_OPS 2500
#define MODEL_ROW_SIZE 5
static char active_test_root[256];
/* IBM RPG equal-key reads consume the next/previous access-path record. */
typedef struct { const char *operation; int step; } CursorTransition;
static const CursorTransition cursor_transitions[] = {
    {"reade", 1}, {"readpe", -1}
};
typedef struct { uint8_t row[MODEL_ROW_SIZE]; } ModelRow;
typedef struct {
    IbmiStoreLayout layout;
    ModelRow rows[MODEL_LIMIT];
    size_t count;
    size_t order[MODEL_LIMIT];
    size_t cursor;
} SortedArrayModel;
static uint32_t rng_state = UINT32_C(0x129134aa);
static uint32_t random_u32(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}
static void fill_digest(char digest[65])
{
    memset(digest, '0', 64);
    digest[64] = '\0';
}
static void make_char_layout(IbmiStoreLayout *layout, int unique,
                             int descending)
{
    memset(layout, 0, sizeof(*layout));
    strcpy(layout->name, "MODEL"); strcpy(layout->format, "FMODEL"); fill_digest(layout->dds_sha256);
    layout->field_count=2; strcpy(layout->fields[0].name,"KEY"); layout->fields[0].type=IBMI_FIELD_CHAR;
    layout->fields[0].length=1; strcpy(layout->fields[1].name,"VALUE");
    layout->fields[1].type=IBMI_FIELD_CHAR; layout->fields[1].length=4;
    layout->key_count=1; layout->keys[0].field_index=0;
    layout->keys[0].descending = descending;
    layout->unique = unique;
}
static int make_temp_root(char *path, size_t cap)
{
    const char pattern[] = "/tmp/ibmi-record-store-XXXXXX";
    if (sizeof(pattern) > cap) { return -1; } memcpy(path, pattern, sizeof(pattern));
    return mkdtemp(path) ? 0 : -1;
}
static int join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    return n < 0 || (size_t)n >= cap ? -1 : 0;
}
static int rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) return unlink(path);
    DIR *dir = opendir(path);
    struct dirent *entry;
    if (!dir) return -1;
    while ((entry = readdir(dir)) != NULL) {
        char child[4096];
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (join(child, sizeof(child), path, entry->d_name) != 0 || rm_tree(child) != 0) {
            closedir(dir);
            return -1;
        }
    }
    if (closedir(dir) != 0) return -1;
    return rmdir(path);
}
static void cleanup_test_root(void)
{
    if (active_test_root[0]) (void)rm_tree(active_test_root);
}
static int create_store(const char *root, const char *name,
                        const IbmiStoreLayout *layout, char *path, size_t cap)
{
    char err[512];
    if (join(path, cap, root, name) != 0) return -1;
    if (ibmi_store_create(layout, path, err, sizeof(err)) != 0) {
        fprintf(stderr, "create %s: %s\n", name, err);
        return -1;
    }
    return 0;
}
static int compare_model_rows(const SortedArrayModel *m, size_t a, size_t b)
{
    int cmp = memcmp(m->rows[a].row, m->rows[b].row, 1);
    if (m->layout.keys[0].descending) { cmp = -cmp; } return cmp ? cmp : (a < b ? -1 : a > b ? 1 : 0);
}
static void model_sort(SortedArrayModel *m)
{
    size_t i;
    for (i = 0; i < m->count; i++) m->order[i] = i;
    for (i = 1; i < m->count; i++) {
        size_t value = m->order[i], j = i;
        while (j && compare_model_rows(m, value, m->order[j - 1]) < 0) {
            m->order[j] = m->order[j - 1];
            j--;
        }
        m->order[j] = value;
    }
}
static int model_key_cmp(const SortedArrayModel *m, const uint8_t *a,
                         const uint8_t *b)
{
    int c = memcmp(a, b, 1);
    return m->layout.keys[0].descending ? -c : c;
}
static size_t model_bound(SortedArrayModel *m, const uint8_t *key, int upper)
{
    size_t lo = 0, hi;
    model_sort(m);
    hi = m->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = model_key_cmp(m, m->rows[m->order[mid]].row, key);
        if (c < 0 || (upper && c == 0)) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
static IbmiStoreStatus model_operation(SortedArrayModel *m, const char *op,
                                       const uint8_t *key, uint8_t *result,
                                       uint64_t *ordinal)
{
    size_t at, physical;
    if (!strcmp(op, "setll")) {
        m->cursor = model_bound(m, key, 0); return IBMI_STORE_OK;
    }
    if (!strcmp(op, "setgt")) { m->cursor = model_bound(m, key, 1); return IBMI_STORE_OK; }
    if (!strcmp(op, "high")) {
        model_sort(m); m->cursor = m->count; return IBMI_STORE_OK;
    }
    if (!strcmp(op, "read")) {
        model_sort(m);
        if (m->cursor >= m->count) return IBMI_STORE_EOF;
        physical = m->order[m->cursor++];
        memcpy(result, m->rows[physical].row, MODEL_ROW_SIZE);
        *ordinal = physical;
        return IBMI_STORE_OK;
    }
    if (!strcmp(op, "readp")) {
        model_sort(m);
        if (!m->cursor) return IBMI_STORE_BOF;
        physical = m->order[--m->cursor];
        memcpy(result, m->rows[physical].row, MODEL_ROW_SIZE);
        *ordinal = physical;
        return IBMI_STORE_OK;
    }
    if (!strcmp(op, "chain")) {
        at = model_bound(m, key, 0);
        if (at == m->count || model_key_cmp(m, m->rows[m->order[at]].row, key)) {
            return IBMI_STORE_NOT_FOUND;
        }
        physical = m->order[at];
        memcpy(result, m->rows[physical].row, MODEL_ROW_SIZE);
        m->cursor = at + 1;
        *ordinal = physical;
        return IBMI_STORE_OK;
    }
    if (!strcmp(op, "reade") || !strcmp(op, "readpe")) {
        int step = 0; size_t i;
        for (i = 0; i < sizeof(cursor_transitions)/sizeof(cursor_transitions[0]); i++)
            if (!strcmp(op, cursor_transitions[i].operation)) step = cursor_transitions[i].step;
        model_sort(m);
        if (step < 0) {
            if (!m->cursor) return IBMI_STORE_BOF;
            physical = m->order[m->cursor - 1];
            if (model_key_cmp(m, m->rows[physical].row, key)) return IBMI_STORE_EOF;
            m->cursor--;
        } else {
            if (m->cursor >= m->count) return IBMI_STORE_EOF;
            physical = m->order[m->cursor];
            if (model_key_cmp(m, m->rows[physical].row, key)) return IBMI_STORE_EOF;
            m->cursor++;
        }
        memcpy(result, m->rows[physical].row, MODEL_ROW_SIZE);
        *ordinal = physical;
        return IBMI_STORE_OK;
    }
    return IBMI_STORE_BAD_KEY;
}
static IbmiStoreStatus actual_operation(IbmiStore *store, const char *op,
                                        const uint8_t *key,
                                        const uint8_t *row, uint8_t *result,
                                        uint64_t *ordinal)
{
    if (!strcmp(op, "setll")) return ibmi_store_setll(store, key, 1);
    if (!strcmp(op, "setgt")) return ibmi_store_setgt(store, key, 1);
    if (!strcmp(op, "high")) return ibmi_store_setgt_high(store);
    if (!strcmp(op, "read")) return ibmi_store_read(store, result, MODEL_ROW_SIZE, ordinal);
    if (!strcmp(op, "readp")) return ibmi_store_readp(store, result, MODEL_ROW_SIZE, ordinal);
    if (!strcmp(op, "chain")) return ibmi_store_chain(store, key, 1, result, MODEL_ROW_SIZE, ordinal);
    if (!strcmp(op, "reade")) return ibmi_store_reade(store, key, 1, result, MODEL_ROW_SIZE, ordinal);
    if (!strcmp(op, "readpe")) return ibmi_store_readpe(store, key, 1, result, MODEL_ROW_SIZE, ordinal);
    if (!strcmp(op, "write")) return ibmi_store_write(store, row, MODEL_ROW_SIZE, ordinal);
    if (!strcmp(op, "update")) return ibmi_store_update(store, row, MODEL_ROW_SIZE);
    if (!strcmp(op, "delete")) return ibmi_store_delete(store);
    return IBMI_STORE_BAD_KEY;
}
static int compare_final_dump(IbmiStore *store, const SortedArrayModel *model,
                              const char *root)
{
    char path[4096];
    int fd;
    FILE *file;
    size_t i;
    char line[32];
    CHECK(join(path, sizeof(path), root, "dump.hex") == 0);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    CHECK(ibmi_store_dump(store, fd) == IBMI_STORE_OK);
    CHECK(close(fd) == 0);
    file = fopen(path, "r");
    CHECK(file != NULL);
    for (i = 0; i < model->count; i++) {
        size_t j;
        CHECK(fgets(line, sizeof(line), file) != NULL);
        for (j = 0; j < MODEL_ROW_SIZE; j++) {
            unsigned byte;
            CHECK(sscanf(line + j * 2, "%2x", &byte) == 1);
            CHECK((uint8_t)byte == model->rows[i].row[j]);
        }
    }
    CHECK(fgets(line, sizeof(line), file) == NULL);
    CHECK(fclose(file) == 0);
    return 0;
}
static int run_model_scenario(const char *root, int unique, int descending,
                              unsigned seed)
{
    char path[4096], err[512];
    IbmiStoreLayout layout;
    IbmiStore *store = NULL;
    SortedArrayModel model;
    uint8_t initial[6 * MODEL_ROW_SIZE];
    static const char *const ops[] = {
        "setll", "setgt", "high", "read", "readp", "chain", "reade", "readpe"
    };
    size_t i;
    make_char_layout(&layout, unique, descending);
    rng_state = seed;
    memset(&model, 0, sizeof(model)); model.layout = layout;
    for (i = 0; i < 6; i++) {
        uint8_t key = (uint8_t)(0x40 + i);
        if (!unique && i == 5) key = 0x41;
        initial[i * MODEL_ROW_SIZE] = key;
        initial[i * MODEL_ROW_SIZE + 1] = (uint8_t)i;
        initial[i * MODEL_ROW_SIZE + 2] = (uint8_t)(i + 1);
        initial[i * MODEL_ROW_SIZE + 3] = (uint8_t)(i + 2);
        initial[i * MODEL_ROW_SIZE + 4] = (uint8_t)(i + 3);
        memcpy(model.rows[model.count++].row, &initial[i * MODEL_ROW_SIZE], MODEL_ROW_SIZE);
    }
    CHECK(create_store(root, unique ? (descending ? "unique-desc" : "unique-asc")
                                    : (descending ? "multi-desc" : "multi-asc"),
                       &layout, path, sizeof(path)) == 0);
    CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_import_records(store, initial, 6) == IBMI_STORE_OK);
    for (i = 0; i < MODEL_OPS; i++) {
        size_t op_index = random_u32() % (sizeof(ops) / sizeof(ops[0]));
        const char *op = ops[op_index];
        uint8_t key = (uint8_t)(0x40 + random_u32() % 10);
        uint8_t row[MODEL_ROW_SIZE] = {0};
        uint8_t expected[MODEL_ROW_SIZE] = {0}, actual[MODEL_ROW_SIZE] = {0};
        uint64_t expected_ordinal = UINT64_MAX, actual_ordinal = UINT64_MAX;
        IbmiStoreStatus want, got;
        row[0] = key;
        row[1] = (uint8_t)random_u32();
        row[2] = (uint8_t)random_u32();
        row[3] = (uint8_t)random_u32();
        row[4] = (uint8_t)random_u32();
        want = model_operation(&model, op, &key, expected, &expected_ordinal);
        got = actual_operation(store, op, &key, row, actual, &actual_ordinal);
        if (got != want) {
            fprintf(stderr, "%s scenario %s unique=%d desc=%d op=%zu: got %s expected %s\n",
                    "random model", op, unique, descending, i,
                    ibmi_store_status_name(got), ibmi_store_status_name(want));
            return -1;
        }
        if (got == IBMI_STORE_OK && (!strcmp(op, "read") || !strcmp(op, "readp")
                || !strcmp(op, "chain") || !strcmp(op, "reade")
                || !strcmp(op, "readpe"))) {
            CHECK(!memcmp(actual, expected, MODEL_ROW_SIZE));
            CHECK(actual_ordinal == expected_ordinal);
        }
        if (got == IBMI_STORE_OK && !strcmp(op, "write"))
            CHECK(actual_ordinal == expected_ordinal);
    }
    CHECK(ibmi_store_record_count(store) == model.count);
    CHECK(compare_final_dump(store, &model, root) == 0);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    return 0;
}
static void packed(int value, unsigned digits, uint8_t *out)
{
    unsigned nibbles[8] = {0}, count = ((digits + 2) / 2) * 2, i;
    unsigned magnitude = (unsigned)(value < 0 ? -value : value);
    for (i = 0; i < digits; i++) { nibbles[count - i - 2] = magnitude % 10; magnitude /= 10; }
    nibbles[count - 1] = value < 0 ? 0x0d : 0x0c;
    for (i = 0; i < count / 2; i++) out[i] = (uint8_t)(nibbles[i * 2] << 4 | nibbles[i * 2 + 1]);
}
static int numeric_key_tests(const char *root)
{
    static const struct { IbmiFieldType type; const char *name; size_t key_size; } cases[] = {
        {IBMI_FIELD_PACKED,"packed",2}, {IBMI_FIELD_ZONED,"zoned",3}
    };
    const int values[] = {12, -2, 0, -10};
    size_t profile;
    for (profile = 0; profile < sizeof(cases)/sizeof(cases[0]); profile++) {
        IbmiFieldType type = cases[profile].type;
        size_t row_size = type == IBMI_FIELD_PACKED ? 3 : 4, i;
        char path[4096], err[512];
        IbmiStoreLayout layout;
        IbmiStore *store = NULL;
        uint8_t rows[16], key[4], out[5];
        memset(&layout, 0, sizeof(layout));
        strcpy(layout.name, type == IBMI_FIELD_PACKED ? "PACKED" : "ZONED");
        strcpy(layout.format, "FNUM"); fill_digest(layout.dds_sha256); layout.field_count = 2;
        strcpy(layout.fields[0].name,"KEY"); layout.fields[0].type = type;
        layout.fields[0].digits = 3; layout.fields[0].length = (uint32_t)cases[profile].key_size;
        strcpy(layout.fields[1].name,"TAG"); layout.fields[1].type = IBMI_FIELD_CHAR; layout.fields[1].length = 1;
        layout.key_count = 1; layout.keys[0].field_index = 0; layout.unique = 1;
        for (i = 0; i < 4; i++) {
            uint8_t *p = rows + i * row_size;
            if (type == IBMI_FIELD_PACKED) packed(values[i], 3, p);
            else {
                int n = values[i] < 0 ? -values[i] : values[i];
                p[0] = (uint8_t)(0xf0 | n / 100); p[1] = (uint8_t)(0xf0 | n / 10 % 10);
                p[2] = (uint8_t)((values[i] < 0 ? 0xd0 : 0xf0) | n % 10);
            }
            p[row_size - 1] = (uint8_t)('A' + i);
        }
        CHECK(create_store(root,cases[profile].name,&layout,path,sizeof(path)) == 0);
        CHECK(ibmi_store_open(path,IBMI_STORE_UPDATE,&store,err,sizeof(err)) == IBMI_STORE_OK);
        CHECK(ibmi_store_import_records(store,rows,4) == IBMI_STORE_OK);
        if (type == IBMI_FIELD_PACKED) packed(-10,3,key);
        else { key[0]=0xf0; key[1]=0xf1; key[2]=0xd0; }
        CHECK(ibmi_store_setll(store,key,cases[profile].key_size) == IBMI_STORE_OK);
        CHECK(ibmi_store_read(store,out,sizeof(out),NULL) == IBMI_STORE_OK && out[row_size-1] == 'D');
        CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    }
    return 0;
}
static int test_ord900(const char *root)
{
    struct OrdCase { const uint8_t *rows; size_t count; int expected; };
    uint8_t empty[8] = {0}, one[8], many[24], result[8];
    struct OrdCase cases[3];
    IbmiStoreLayout layout;
    char path[4096], err[512], name[32];
    size_t c;
    const int values[] = {31, 7, 14};
    packed(31415, 6, one);
    memset(one + 4, 'x', 4);
    for (c = 0; c < 3; c++) { packed(values[c], 6, many + c * 8); memset(many + c * 8 + 4, '1' + c, 4); }
    cases[0] = (struct OrdCase){empty,0,0};
    cases[1] = (struct OrdCase){one,1,31415};
    cases[2] = (struct OrdCase){many,3,31};
    memset(&layout,0,sizeof(layout)); strcpy(layout.name,"ORDER"); strcpy(layout.format,"FORDE");
    fill_digest(layout.dds_sha256); layout.field_count=2; strcpy(layout.fields[0].name,"ORID");
    layout.fields[0].type=IBMI_FIELD_PACKED; layout.fields[0].digits=6; layout.fields[0].length=4;
    strcpy(layout.fields[1].name,"PAYLOAD"); layout.fields[1].type=IBMI_FIELD_CHAR; layout.fields[1].length=4;
    layout.key_count=1; layout.keys[0].field_index=0; layout.unique=1;
    for (c = 0; c < 3; c++) {
        IbmiStore *store = NULL; uint64_t ordinal; int key = 0; size_t i;
        CHECK(snprintf(name,sizeof(name),"ord-%zu",c) < (int)sizeof(name));
        CHECK(create_store(root,name,&layout,path,sizeof(path)) == 0);
        CHECK(ibmi_store_open(path,IBMI_STORE_UPDATE,&store,err,sizeof(err)) == IBMI_STORE_OK);
        CHECK(ibmi_store_import_records(store,cases[c].rows,cases[c].count) == IBMI_STORE_OK);
        CHECK(ibmi_store_setgt_high(store) == IBMI_STORE_OK);
        if (!cases[c].count) CHECK(ibmi_store_readp(store,result,sizeof(result),&ordinal) == IBMI_STORE_BOF);
        else {
            CHECK(ibmi_store_readp(store,result,sizeof(result),&ordinal) == IBMI_STORE_OK);
            for (i=0;i<6;i++) { size_t n=i+1; key=key*10+((n&1)?result[n/2]&15:result[n/2]>>4); }
            CHECK(key == cases[c].expected);
        }
        CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    }
    return 0;
}
typedef struct {
    const char *op;
    const uint8_t *key, *row, *record;
    IbmiStoreStatus status;
    int check_ordinal;
    uint64_t ordinal;
} OperationCase;
static int run_operation_cases(IbmiStore *store, const OperationCase *cases, size_t count)
{
    uint8_t actual[MODEL_ROW_SIZE];
    size_t i;
    for (i = 0; i < count; i++) {
        uint64_t ordinal = UINT64_MAX;
        IbmiStoreStatus got = actual_operation(store, cases[i].op, cases[i].key,
                                                cases[i].row, actual, &ordinal);
        if (got != cases[i].status) {
            fprintf(stderr, "operation %s: got %s expected %s\n", cases[i].op,
                    ibmi_store_status_name(got), ibmi_store_status_name(cases[i].status));
            return -1;
        }
        if (cases[i].record) CHECK(!memcmp(actual, cases[i].record, sizeof(actual)));
        if (cases[i].check_ordinal) CHECK(ordinal == cases[i].ordinal);
    }
    return 0;
}
static int run_operation_table(const char *root, const char *name,
                               const IbmiStoreLayout *layout, const uint8_t *rows,
                               size_t row_count, const OperationCase *cases, size_t count)
{
    IbmiStore *store = NULL;
    char path[4096], err[512];
    CHECK(create_store(root, name, layout, path, sizeof(path)) == 0);
    CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err)) == IBMI_STORE_OK);
    if (row_count) CHECK(ibmi_store_import_records(store, rows, row_count) == IBMI_STORE_OK);
    CHECK(run_operation_cases(store, cases, count) == 0);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    return 0;
}
static int run_operation_tests(const char *root)
{
    static const uint8_t duplicates[15] = {0x40,1,1,1,1, 0x40,2,2,2,2, 0x40,3,3,3,3};
    static const uint8_t first[5] = {0x40,1,2,3,4}, changed[5] = {0x40,5,6,7,8};
    static const uint8_t inserted[5] = {0x3f,7,7,7,7};
    static const uint8_t miss = 0x41;
    static const OperationCase cursor[] = {
        {"chain",first,NULL,duplicates,IBMI_STORE_OK,1,0},
        {"reade",first,NULL,duplicates + 5,IBMI_STORE_OK,1,1},
        {"setll",first,NULL,NULL,IBMI_STORE_OK,0,0},
        {"reade",first,NULL,duplicates,IBMI_STORE_OK,1,0}
    };
    static const OperationCase write_cursor[] = {
        {"chain",first,NULL,duplicates,IBMI_STORE_OK,1,0},
        {"write",NULL,inserted,NULL,IBMI_STORE_OK,1,3},
        {"read",NULL,NULL,duplicates + 5,IBMI_STORE_OK,1,1}
    };
    static const OperationCase delete_cursor[] = {
        {"chain",first,NULL,duplicates,IBMI_STORE_OK,1,0},
        {"reade",first,NULL,duplicates + 5,IBMI_STORE_OK,1,1},
        {"delete",NULL,NULL,NULL,IBMI_STORE_OK,0,0},
        {"read",NULL,NULL,duplicates + 10,IBMI_STORE_OK,1,2}
    };
    static const OperationCase reverse_delete_cursor[] = {
        {"high",NULL,NULL,NULL,IBMI_STORE_OK,0,0},
        {"readp",NULL,NULL,duplicates + 10,IBMI_STORE_OK,1,2},
        {"readp",NULL,NULL,duplicates + 5,IBMI_STORE_OK,1,1},
        {"delete",NULL,NULL,NULL,IBMI_STORE_OK,0,0},
        {"readp",NULL,NULL,duplicates,IBMI_STORE_OK,1,0}
    };
    static const OperationCase mutation[] = {
        {"write",first,first,NULL,IBMI_STORE_OK,1,0},
        {"update",NULL,changed,NULL,IBMI_STORE_NOT_FOUND,0,0},
        {"delete",NULL,NULL,NULL,IBMI_STORE_NOT_FOUND,0,0},
        {"chain",first,NULL,first,IBMI_STORE_OK,1,0},
        {"update",NULL,changed,NULL,IBMI_STORE_OK,0,0},
        {"update",NULL,first,NULL,IBMI_STORE_NOT_FOUND,0,0},
        {"chain",changed,NULL,changed,IBMI_STORE_OK,1,0},
        {"chain",&miss,NULL,NULL,IBMI_STORE_NOT_FOUND,0,0},
        {"update",NULL,first,NULL,IBMI_STORE_NOT_FOUND,0,0},
        {"chain",changed,NULL,changed,IBMI_STORE_OK,1,0},
        {"high",NULL,NULL,NULL,IBMI_STORE_OK,0,0},
        {"read",NULL,NULL,NULL,IBMI_STORE_EOF,0,0},
        {"update",NULL,first,NULL,IBMI_STORE_NOT_FOUND,0,0}
    };
    IbmiStoreLayout layout;
    make_char_layout(&layout, 0, 0);
    CHECK(run_operation_table(root, "cursor-transitions", &layout, duplicates, 3, cursor, sizeof(cursor)/sizeof(cursor[0])) == 0);
    CHECK(run_operation_table(root, "write-cursor-position", &layout, duplicates, 3, write_cursor, sizeof(write_cursor)/sizeof(write_cursor[0])) == 0);
    CHECK(run_operation_table(root, "delete-cursor-position", &layout, duplicates, 3, delete_cursor, sizeof(delete_cursor)/sizeof(delete_cursor[0])) == 0);
    CHECK(run_operation_table(root, "reverse-delete-cursor", &layout, duplicates, 3, reverse_delete_cursor, sizeof(reverse_delete_cursor)/sizeof(reverse_delete_cursor[0])) == 0);
    make_char_layout(&layout, 1, 0);
    CHECK(run_operation_table(root, "mutation-eligibility", &layout, NULL, 0, mutation, sizeof(mutation)/sizeof(mutation[0])) == 0);
    return 0;
}
static int duplicate_write_rejected(const char *path, const uint8_t *row)
{
    IbmiStore *store = NULL;
    char err[512];
    CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_write(store, row, MODEL_ROW_SIZE, NULL) == IBMI_STORE_DUPLICATE_KEY);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    return 0;
}
static int logical_shares_physical_test(const char *root)
{
    const char *refs[] = {"tests/record_store_cli.pf.dds"};
    IbmiStoreLayout physical_layout, logical_layout, value_layout;
    IbmiStore *store = NULL;
    char share_root[4096], physical_path[4096], logical_path[4096], value_path[4096];
    char before[4096], after[4096], lf_before[4096], lf_after[4096];
    char records_path[4096], err[512];
    uint8_t first[5] = {0x40,1,2,3,4}, changed[5] = {0x40,5,6,7,8};
    uint8_t second[5] = {0x41,9,10,11,12}, duplicate_value[5] = {0x42,9,10,11,12}, actual[5];
    CHECK(ibmi_dds_parse("tests/record_store_cli.pf.dds", NULL, 0,
                         &physical_layout, err, sizeof(err)) == 0);
    CHECK(ibmi_dds_parse("tests/record_store_cli_lf.lf.dds", refs, 1,
                         &logical_layout, err, sizeof(err)) == 0);
    strcpy(logical_layout.physical_file, "physical-dir");
    CHECK(join(share_root, sizeof(share_root), root, "logical-share") == 0);
    CHECK(mkdir(share_root, 0700) == 0);
    CHECK(join(physical_path, sizeof(physical_path), share_root, "physical-dir") == 0);
    CHECK(join(logical_path, sizeof(logical_path), share_root, "RECORD_STORE_CLI_LF") == 0);
    CHECK(join(value_path, sizeof(value_path), share_root, "RECORD_STORE_VALUE_LF") == 0);
    CHECK(ibmi_store_create(&physical_layout, physical_path, err, sizeof(err)) == 0);
    CHECK(ibmi_store_open(physical_path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    CHECK(ibmi_store_write(store, first, sizeof(first), NULL) == IBMI_STORE_OK);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    CHECK(ibmi_store_create(&logical_layout, logical_path, err, sizeof(err)) == 0);
    value_layout = logical_layout;
    strcpy(value_layout.name, "RECORD_STORE_VALUE_LF"); strcpy(value_layout.format, "RECORD_STORE_VALUE_LF");
    value_layout.unique = 1;
    value_layout.keys[0].field_index = 1;
    CHECK(ibmi_store_create(&value_layout, value_path, err, sizeof(err)) == 0);
    CHECK(ibmi_store_open(logical_path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    CHECK(ibmi_store_chain(store, first, 1, actual, sizeof(actual), NULL) == IBMI_STORE_OK);
    CHECK(ibmi_store_update(store, changed, sizeof(changed)) == IBMI_STORE_OK);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    CHECK(ibmi_store_open(physical_path, IBMI_STORE_INPUT, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    CHECK(ibmi_store_chain(store, changed, 1, actual, sizeof(actual), NULL) == IBMI_STORE_OK);
    CHECK(!memcmp(actual, changed, sizeof(changed)));
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    CHECK(ibmi_store_open(physical_path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    CHECK(ibmi_store_write(store, second, sizeof(second), NULL) == IBMI_STORE_OK);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    CHECK(ibmi_store_open(logical_path, IBMI_STORE_INPUT, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    CHECK(ibmi_store_chain(store, second, 1, actual, sizeof(actual), NULL) == IBMI_STORE_OK);
    CHECK(!memcmp(actual, second, sizeof(second)));
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    CHECK(realpath(physical_path, before) != NULL);
    {
        const char *views[] = {physical_path, logical_path, value_path};
        size_t i;
        for (i = 0; i < sizeof(views)/sizeof(views[0]); i++)
            CHECK(duplicate_write_rejected(views[i], duplicate_value) == 0);
    }
    CHECK(realpath(physical_path, after) != NULL && !strcmp(before, after));
    CHECK(ibmi_store_open(logical_path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    CHECK(ibmi_store_chain(store, changed, 1, actual, sizeof(actual), NULL) == IBMI_STORE_OK);
    CHECK(ibmi_store_delete(store) == IBMI_STORE_OK);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    CHECK(ibmi_store_open(physical_path, IBMI_STORE_INPUT, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    CHECK(ibmi_store_record_count(store) == 1);
    {
        uint64_t ordinal = UINT64_MAX;
        CHECK(ibmi_store_chain(store, second, 1, actual, sizeof(actual), &ordinal)
              == IBMI_STORE_OK);
        CHECK(ordinal == 1 && !memcmp(actual, second, sizeof(second)));
    }
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    {
        uint8_t third[5] = {0x43,13,14,15,16}; struct stat st;
        CHECK(realpath(physical_path, before) && realpath(value_path, lf_before));
        CHECK(join(records_path, sizeof(records_path), lf_before, "records.bin") == 0
              && unlink(records_path) == 0);
        CHECK(ibmi_store_open(physical_path, IBMI_STORE_UPDATE, &store, err,
                              sizeof(err)) == IBMI_STORE_OK);
        CHECK(ibmi_store_write(store, third, sizeof(third), NULL) == IBMI_STORE_IO_ERROR);
        CHECK(ibmi_store_close(store) == IBMI_STORE_OK
              && realpath(physical_path, after) && !strcmp(before, after)
              && realpath(value_path, lf_after) && !strcmp(lf_before, lf_after));
        CHECK(lstat(records_path, &st) != 0 && errno == ENOENT);
    }
    return 0;
}
static int mode_and_lock_test(const char *root)
{
    IbmiStoreLayout layout;
    IbmiStore *store = NULL, *second = NULL;
    char path[4096], err[512];
    int result_pipe[2];
    pid_t child;
    int status;
    make_char_layout(&layout, 1, 0);
    CHECK(create_store(root, "mode-lock", &layout, path, sizeof(path)) == 0);
    CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_create(&layout, path, err, sizeof(err)) == IBMI_STORE_LOCKED);
    CHECK(ibmi_store_open(path, IBMI_STORE_OUTPUT, &second, err, sizeof(err)) == IBMI_STORE_LOCKED);
    CHECK(pipe(result_pipe) == 0);
    child = fork(); CHECK(child >= 0);
    if (child == 0) {
        IbmiStore *other = NULL;
        IbmiStoreStatus child_status = ibmi_store_open(path, IBMI_STORE_UPDATE, &other, err, sizeof(err));
        if (write(result_pipe[1], &child_status, sizeof(child_status)) != (ssize_t)sizeof(child_status)) {
            _exit(1);
        }
        _exit(0);
    }
    close(result_pipe[1]);
    CHECK(read(result_pipe[0], &status, sizeof(status)) == sizeof(status));
    CHECK(status == IBMI_STORE_LOCKED && waitpid(child, &status, 0) == child && WIFEXITED(status));
    close(result_pipe[0]);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    CHECK(ibmi_store_open(path, IBMI_STORE_INPUT, &store, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &second, err, sizeof(err)) == IBMI_STORE_LOCKED);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    return 0;
}
static int parser_table_all_sources(const char *root)
{
    const char *dirs[] = {"../.work/McOnTobi/common", "../.work/McOnTobi/QDDSSRC", "tests"};
    char paths[IBMI_STORE_MAX_REFS][4096];
    const char *refs[IBMI_STORE_MAX_REFS];
    size_t ref_count = 0, d, parsed = 0, i;
    (void)root;
    for (d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {
        DIR *dir = opendir(dirs[d]);
        struct dirent *entry;
        CHECK(dir != NULL);
        while ((entry = readdir(dir)) != NULL) {
            size_t n = strlen(entry->d_name);
            if (n < 4 || strcasecmp(entry->d_name + n - 4, ".dds")) continue;
            CHECK(ref_count < IBMI_STORE_MAX_REFS);
            CHECK(join(paths[ref_count], sizeof(paths[ref_count]), dirs[d], entry->d_name) == 0);
            refs[ref_count] = paths[ref_count];
            ref_count++;
        }
        CHECK(closedir(dir) == 0);
    }
    for (i = 0; i < ref_count; i++) {
        const char *name = strrchr(refs[i], '/') + 1;
        size_t n = strlen(name);
        char err[512];
        IbmiStoreLayout layout;
        if (n < 7 || (strcasecmp(name + n - 7, ".pf.dds")
                      && strcasecmp(name + n - 7, ".lf.dds"))) continue;
        if (ibmi_dds_parse(refs[i], refs, ref_count, &layout, err, sizeof(err)) != 0) {
            fprintf(stderr, "DDS parse rejected %s: %s\n", refs[i], err);
            return -1;
        }
        parsed++;
    }
    printf("optional DDS parse: %zu physical/logical sources OK\n", parsed);
    return 0;
}
static int expected_verify_error(const char *path)
{
    char err[512];
    return ibmi_store_verify(path, err, sizeof(err)) == IBMI_STORE_IO_ERROR ? 0 : -1;
}
static int replace_manifest_text(const char *store_path, const char *before,
                                 const char *after)
{
    char generation[4096], manifest[4096], data[8192], digest[65], *at;
    FILE *f; size_t n, width = strlen(before);
    CHECK(realpath(store_path, generation) != NULL);
    CHECK(join(manifest, sizeof(manifest), generation, "manifest.json") == 0);
    f = fopen(manifest,"rb"); CHECK(f != NULL);
    n = fread(data,1,sizeof(data)-1,f); CHECK(!ferror(f) && feof(f));
    CHECK(fclose(f) == 0); data[n] = '\0';
    at = strstr(data, before); CHECK(at != NULL);
    CHECK(strlen(after) == width && strstr(at + width, before) == NULL);
    memcpy(at, after, width);
    at = strstr(data, "\"manifest_sha256\":\""); CHECK(at != NULL);
    at += sizeof("\"manifest_sha256\":\"") - 1;
    memset(at, '0', 64); sha256_hex(data, n, digest); memcpy(at, digest, 64);
    f = fopen(manifest,"wb"); CHECK(f != NULL);
    CHECK(fwrite(data,1,n,f) == n);
    CHECK(fclose(f) == 0);
    return 0;
}
static int manifest_validation_test(const char *root)
{
    static const struct {
        const char *name;
        IbmiFieldType type;
        uint32_t length, digits;
        const char *before, *after;
    } malformed[] = {
        {"bad-packed-width", IBMI_FIELD_PACKED, 2, 3,
         "\"length\":2,\"digits\":3", "\"length\":1,\"digits\":3"},
        {"bad-zoned-width", IBMI_FIELD_ZONED, 2, 2,
         "\"length\":2,\"digits\":2", "\"length\":1,\"digits\":2"}
    };
    IbmiStoreLayout layout;
    char path[4096], err[512];
    size_t i;
    for (i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        memset(&layout, 0, sizeof(layout));
        strcpy(layout.name, malformed[i].name); strcpy(layout.format, "FNUM");
        fill_digest(layout.dds_sha256); layout.field_count = 1;
        strcpy(layout.fields[0].name, "KEY");
        layout.fields[0].type = malformed[i].type;
        layout.fields[0].length = malformed[i].length;
        layout.fields[0].digits = malformed[i].digits;
        layout.key_count = 1; layout.keys[0].field_index = 0;
        layout.unique = 1;
        CHECK(create_store(root, malformed[i].name, &layout, path, sizeof(path)) == 0);
        CHECK(replace_manifest_text(path, malformed[i].before,
                                    malformed[i].after) == 0);
        CHECK(expected_verify_error(path) == 0);
    }
    make_char_layout(&layout, 0, 0);
    strcpy(layout.name, "UNIQUELOAD");
    CHECK(create_store(root, "unique-load", &layout, path, sizeof(path)) == 0);
    {
        uint8_t duplicate_rows[10] = {0x40,1,2,3,4,0x40,5,6,7,8};
        IbmiStore *store = NULL;
        CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
              == IBMI_STORE_OK);
        CHECK(ibmi_store_import_records(store, duplicate_rows, 2) == IBMI_STORE_OK);
        CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    }
    CHECK(replace_manifest_text(path, "\"unique\":false", "\"unique\":true ") == 0);
    CHECK(expected_verify_error(path) == 0);
    return 0;
}
static int crash_atomicity(const char *root)
{
    IbmiStoreLayout layout;
    uint8_t first[5] = {0x40, 1, 2, 3, 4};
    uint8_t next[5] = {0x41, 5, 6, 7, 8};
    char path[4096], err[512];
    IbmiStore *store = NULL;
    pid_t child;
    int status;
    size_t phase;
    make_char_layout(&layout, 1, 0);
    CHECK(create_store(root, "crash-atomic", &layout, path, sizeof(path)) == 0);
    CHECK(ibmi_store_open(path,IBMI_STORE_UPDATE,&store,err,sizeof(err))==IBMI_STORE_OK);
    CHECK(ibmi_store_write(store,first,sizeof(first),NULL)==IBMI_STORE_OK);
    ibmi_store_test_fail_parent_sync(1);
    CHECK(ibmi_store_write(store,next,sizeof(next),NULL)==IBMI_STORE_IO_ERROR);
    CHECK(ibmi_store_record_count(store)==1);
    ibmi_store_test_fail_parent_sync(2);
    CHECK(ibmi_store_write(store,next,sizeof(next),NULL)==IBMI_STORE_IO_ERROR);
    CHECK(ibmi_store_layout(store)==NULL && ibmi_store_record_count(store)==0);
    CHECK(ibmi_store_read(store,next,sizeof(next),NULL)==IBMI_STORE_NOT_OPEN);
    CHECK(ibmi_store_delete(store)==IBMI_STORE_NOT_OPEN && ibmi_store_close(store)==IBMI_STORE_OK);
    CHECK(ibmi_store_verify(path,err,sizeof(err))==IBMI_STORE_OK);
    CHECK(ibmi_store_open(path, IBMI_STORE_INPUT, &store, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_record_count(store) == 1);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    for (phase = 0; phase < 2; phase++) {
        child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            IbmiStore *worker = NULL;
            if (ibmi_store_open(path, IBMI_STORE_UPDATE, &worker, err, sizeof(err)) != IBMI_STORE_OK)
                _exit(21);
            if (phase == 0) ibmi_store_test_kill_before_publish(1);
            else ibmi_store_test_kill_after_rename(1);
            (void)ibmi_store_write(worker, next, sizeof(next), NULL);
            _exit(22);
        }
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        CHECK(ibmi_store_verify(path,err,sizeof(err))==IBMI_STORE_OK);
        CHECK(ibmi_store_open(path, IBMI_STORE_INPUT, &store, err, sizeof(err)) == IBMI_STORE_OK);
        CHECK(ibmi_store_record_count(store) == phase + 1);
        {
            uint8_t actual[5];
            CHECK(ibmi_store_chain(store, first, 1, actual, sizeof(actual), NULL)
                  == IBMI_STORE_OK);
            CHECK(!memcmp(actual, first, sizeof(first)));
            if (phase == 1) {
                CHECK(ibmi_store_chain(store, next, 1, actual, sizeof(actual), NULL)
                      == IBMI_STORE_OK);
                CHECK(!memcmp(actual, next, sizeof(next)));
            }
        }
        CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    }
    return 0;
}
static int allocation_failure_cases(const char *root)
{
    static const struct { const char *name; uint64_t allocation; int logical; } cases[] = {
        {"index", 3, 0}, {"manifest", 7, 0}, {"lf-publication", 12, 1},
        {"lf-create-update", 0, 2}
    };
    uint8_t first[5] = {0x40,1,2,3,4}, next[5] = {0x41,5,6,7,8};
    size_t i;
    for (i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        IbmiStoreLayout pf, lf;
        IbmiStore *store = NULL;
        char dir[4096], pf_path[4096], path[4096], before[4096], after[4096], err[512];
        CHECK(join(dir, sizeof(dir), root, cases[i].name) == 0 && mkdir(dir, 0700) == 0);
        make_char_layout(&pf, 1, 0);
        snprintf(pf.name, sizeof(pf.name), "ALLOC_PF_%s", cases[i].name);
        if (cases[i].logical) {
            strcpy(pf.name, "ALLOC_LF_PF");
            lf = pf; lf.logical = 1; lf.unique = 0;
            strcpy(lf.name, "ALLOC_LF"); strcpy(lf.physical_file, pf.name);
            CHECK(join(pf_path, sizeof(pf_path), dir, pf.name) == 0);
            CHECK(join(path, sizeof(path), dir, lf.name) == 0);
            CHECK(ibmi_store_create(&pf, pf_path, err, sizeof(err)) == 0);
            CHECK(ibmi_store_open(pf_path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
                  == IBMI_STORE_OK);
            CHECK(ibmi_store_import_records(store, first, 1) == IBMI_STORE_OK);
            CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
            if (cases[i].logical == 1)
                CHECK(ibmi_store_create(&lf, path, err, sizeof(err)) == 0);
        } else {
            CHECK(join(path, sizeof(path), dir, cases[i].name) == 0);
            CHECK(ibmi_store_create(&pf, path, err, sizeof(err)) == 0);
            strcpy(pf_path, path);
            CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
                  == IBMI_STORE_OK);
            CHECK(ibmi_store_import_records(store, first, 1) == IBMI_STORE_OK);
            CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
        }
        CHECK(realpath(pf_path, before) != NULL);
        if (cases[i].logical == 2) {
            struct stat st;
            ibmi_store_test_fail_dependent_manifest(1);
            CHECK(ibmi_store_create(&lf, path, err, sizeof(err)) != 0);
            ibmi_store_test_fail_dependent_manifest(0);
            CHECK(lstat(path, &st) != 0 && errno == ENOENT);
            CHECK(realpath(pf_path, after) != NULL && !strcmp(before, after));
            continue;
        }
        CHECK(ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err))
              == IBMI_STORE_OK);
        ibmi_store_test_fail_allocation(cases[i].allocation);
        CHECK(ibmi_store_write(store, next, sizeof(next), NULL) == IBMI_STORE_IO_ERROR);
        ibmi_store_test_clear_failure();
        CHECK(ibmi_store_record_count(store) == 1);
        CHECK(realpath(pf_path, after) != NULL && !strcmp(before, after));
        CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    }
    return 0;
}
static int pending_logical_recovery_test(const char *root)
{
    IbmiStoreLayout pf, lf; IbmiStore *s = NULL; char d[4096], p[4096], l[4096], e[512];
    uint8_t a[5]={0x40,1,2,3,4}, b[5]={0x41,5,6,7,8};
    pid_t child; int status;
    CHECK(join(d,sizeof(d),root,"pending-lfs")==0 && mkdir(d,0700)==0);
    make_char_layout(&pf,1,0); strcpy(pf.name,"PENDING_PF"); lf=pf; lf.logical=1; lf.unique=1; strcpy(lf.name,"PENDING_LF"); strcpy(lf.physical_file,"physical-dir");
    CHECK(join(p,sizeof(p),d,"physical-dir")==0 && join(l,sizeof(l),d,lf.name)==0);
    CHECK(ibmi_store_create(&pf,p,e,sizeof(e))==0); CHECK(ibmi_store_open(p,IBMI_STORE_UPDATE,&s,e,sizeof(e))==IBMI_STORE_OK);
    CHECK(ibmi_store_write(s,a,sizeof(a),NULL)==IBMI_STORE_OK && ibmi_store_close(s)==IBMI_STORE_OK);
    child=fork(); CHECK(child>=0);
    if (!child) { ibmi_store_test_kill_after_rename(1); (void)ibmi_store_create(&lf,l,e,sizeof(e)); _exit(22); }
    CHECK(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL); CHECK(ibmi_store_open(p,IBMI_STORE_UPDATE,&s,e,sizeof(e))==IBMI_STORE_OK);
    CHECK(ibmi_store_write(s,b,sizeof(b),NULL)==IBMI_STORE_OK && ibmi_store_close(s)==IBMI_STORE_OK); CHECK(ibmi_store_create(&lf,l,e,sizeof(e))==0); CHECK(ibmi_store_open(p,IBMI_STORE_UPDATE,&s,e,sizeof(e))==IBMI_STORE_OK);
    CHECK(ibmi_store_close(s)==IBMI_STORE_OK && ibmi_store_open(l,IBMI_STORE_INPUT,&s,e,sizeof(e))==IBMI_STORE_OK);
    CHECK(ibmi_store_chain(s,a,1,b,sizeof(b),NULL)==IBMI_STORE_OK && ibmi_store_close(s)==IBMI_STORE_OK); CHECK(ibmi_store_open(p,IBMI_STORE_UPDATE,&s,e,sizeof(e))==IBMI_STORE_OK);
    CHECK(ibmi_store_write(s,a,sizeof(a),NULL)==IBMI_STORE_DUPLICATE_KEY && ibmi_store_close(s)==IBMI_STORE_OK);
    return 0;
}
static int indeterminate_logical_registration_test(const char *root)
{
    IbmiStoreLayout pf, lf; IbmiStore *s = NULL; char d[4096], p[4096], l[4096], e[512]; struct stat st; uint8_t dup[5]={0x40,1,2,3,4};
    CHECK(join(d,sizeof(d),root,"indeterminate-lfs")==0 && mkdir(d,0700)==0);
    make_char_layout(&pf,1,0); strcpy(pf.name,"UNCERTAIN_PF"); lf=pf; lf.logical=1; lf.unique=1; strcpy(lf.name,"UNCERTAIN_LF"); strcpy(lf.physical_file,pf.name);
    CHECK(join(p,sizeof(p),d,pf.name)==0 && join(l,sizeof(l),d,lf.name)==0);
    CHECK(ibmi_store_create(&pf,p,e,sizeof(e))==0); ibmi_store_test_fail_dependent_publication_sync(2);
    CHECK(ibmi_store_create(&lf,l,e,sizeof(e))!=0 && lstat(l,&st)==0); CHECK(ibmi_store_open(p,IBMI_STORE_UPDATE,&s,e,sizeof(e))==IBMI_STORE_OK && ibmi_store_close(s)==IBMI_STORE_OK);
    {
        IbmiStoreStatus lf_status=ibmi_store_open(l,IBMI_STORE_INPUT,&s,e,sizeof(e));
        CHECK(lf_status == IBMI_STORE_OK || lf_status == IBMI_STORE_IO_ERROR);
        if (lf_status == IBMI_STORE_OK) CHECK(ibmi_store_close(s)==IBMI_STORE_OK);
    }
    CHECK(ibmi_store_open(p,IBMI_STORE_UPDATE,&s,e,sizeof(e))==IBMI_STORE_OK); CHECK(ibmi_store_write(s,dup,sizeof(dup),NULL)==IBMI_STORE_OK);
    { IbmiStoreStatus second=ibmi_store_write(s,dup,sizeof(dup),NULL); CHECK(second==IBMI_STORE_OK || second==IBMI_STORE_DUPLICATE_KEY); } CHECK(ibmi_store_close(s)==IBMI_STORE_OK);
    return 0;
}
static int delete_rejects_dependents(const char *root)
{
    IbmiStoreLayout pf, lf;
    char dir[4096], pf_path[4096], lf_path[4096], err[512];
    make_char_layout(&pf, 1, 0);
    strcpy(pf.name, "DELDEP_PF");
    lf = pf;
    lf.logical = 1;
    lf.unique = 0;
    strcpy(lf.name, "DELDEP_LF");
    strcpy(lf.physical_file, pf.name);
    CHECK(join(dir, sizeof(dir), root, "delete-dependents") == 0
          && mkdir(dir, 0700) == 0);
    CHECK(join(pf_path, sizeof(pf_path), dir, pf.name) == 0);
    CHECK(join(lf_path, sizeof(lf_path), dir, lf.name) == 0);
    CHECK(ibmi_store_create(&pf, pf_path, err, sizeof(err)) == 0);
    CHECK(ibmi_store_create(&lf, lf_path, err, sizeof(err)) == 0);
    CHECK(ibmi_store_delete_bundle(pf_path, err, sizeof(err))
          == IBMI_STORE_IO_ERROR);
    CHECK(strstr(err, "dependent logical files") != NULL);
    CHECK(ibmi_store_verify(pf_path, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_verify(lf_path, err, sizeof(err)) == IBMI_STORE_OK);
    return 0;
}
static int delete_unlink_interrupt(const char *root)
{
    IbmiStoreLayout layout;
    char path[4096], lock_path[4096], err[512];
    struct stat st;
    make_char_layout(&layout, 0, 0);
    strcpy(layout.name, "DELINT");
    CHECK(create_store(root, "del-interrupt", &layout, path, sizeof(path)) == 0);
    CHECK(ibmi_store_verify(path, err, sizeof(err)) == IBMI_STORE_OK);
    ibmi_store_test_fail_unlink(1);
    CHECK(ibmi_store_delete_bundle(path, err, sizeof(err))
          == IBMI_STORE_IO_ERROR);
    ibmi_store_test_fail_unlink(0);
    CHECK(ibmi_store_verify(path, err, sizeof(err)) == IBMI_STORE_NOT_FOUND);
    CHECK(lstat(path, &st) != 0 && errno == ENOENT);
    CHECK(snprintf(lock_path, sizeof(lock_path), "%s.lock", path)
          < (int)sizeof(lock_path));
    CHECK(lstat(lock_path, &st) == 0);
    CHECK(ibmi_store_create(&layout, path, err, sizeof(err)) == 0);
    CHECK(ibmi_store_verify(path, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_delete_bundle(path, err, sizeof(err)) == IBMI_STORE_OK);
    CHECK(ibmi_store_verify(path, err, sizeof(err)) == IBMI_STORE_NOT_FOUND);
    CHECK(lstat(lock_path, &st) == 0);
    return 0;
}
static int partial_key_tests(const char *root)
{
    IbmiStoreLayout layout;
    char path[4096], err[512];
    IbmiStore *store = NULL;
    uint8_t rec[10], out[10];
    uint64_t ord = 0;
    const uint8_t r1[10] = {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x1F, 0xC1, 0xF0, 0xF1};
    const uint8_t r2[10] = {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x2F, 0xC1, 0xF0, 0xF2};
    const uint8_t r3[10] = {0x00, 0x00, 0x00, 0x2F, 0x00, 0x00, 0x1F, 0xC2, 0xF0, 0xF1};
    const uint8_t k_orid1[4] = {0x00, 0x00, 0x00, 0x1F};
    const uint8_t k_orid2[4] = {0x00, 0x00, 0x00, 0x2F};
    const uint8_t k_orid9[4] = {0x00, 0x00, 0x00, 0x9F};
    const uint8_t k_bad3[3] = {0x00, 0x00, 0x00};
    const uint8_t k_bad5[5] = {0x00, 0x00, 0x00, 0x1F, 0x00};

    memset(&layout, 0, sizeof(layout));
    strcpy(layout.name, "PARTKEY");
    strcpy(layout.format, "FPART");
    fill_digest(layout.dds_sha256);
    layout.logical = 0;
    layout.unique = 1;
    layout.field_count = 3;
    strcpy(layout.fields[0].name, "ORID");
    layout.fields[0].type = IBMI_FIELD_PACKED;
    layout.fields[0].digits = 6;
    layout.fields[0].length = 4;
    strcpy(layout.fields[1].name, "LINE");
    layout.fields[1].type = IBMI_FIELD_PACKED;
    layout.fields[1].digits = 5;
    layout.fields[1].length = 3;
    strcpy(layout.fields[2].name, "DATA");
    layout.fields[2].type = IBMI_FIELD_CHAR;
    layout.fields[2].length = 3;
    layout.key_count = 2;
    layout.keys[0].field_index = 0;
    layout.keys[1].field_index = 1;

    CHECK(create_store(root, "partial-key", &layout, path, sizeof(path)) == 0);
    CHECK(ibmi_store_open(path, IBMI_STORE_OUTPUT, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    memcpy(rec, r1, sizeof(rec));
    CHECK(ibmi_store_write(store, rec, sizeof(rec), NULL) == IBMI_STORE_OK);
    memcpy(rec, r3, sizeof(rec));
    CHECK(ibmi_store_write(store, rec, sizeof(rec), NULL) == IBMI_STORE_OK);
    memcpy(rec, r2, sizeof(rec));
    CHECK(ibmi_store_write(store, rec, sizeof(rec), NULL) == IBMI_STORE_OK);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);

    CHECK(ibmi_store_open(path, IBMI_STORE_INPUT, &store, err, sizeof(err))
          == IBMI_STORE_OK);
    /* Leading whole-field 4-byte SETLL + READE reads r1 then r2 then EOF. */
    CHECK(ibmi_store_setll(store, k_orid1, 4) == IBMI_STORE_OK);
    CHECK(ibmi_store_reade(store, k_orid1, 4, out, sizeof(out), &ord)
          == IBMI_STORE_OK);
    CHECK(memcmp(out, r1, sizeof(out)) == 0);
    CHECK(ibmi_store_reade(store, k_orid1, 4, out, sizeof(out), &ord)
          == IBMI_STORE_OK);
    CHECK(memcmp(out, r2, sizeof(out)) == 0);
    CHECK(ibmi_store_reade(store, k_orid1, 4, out, sizeof(out), &ord)
          == IBMI_STORE_EOF);

    /* Partial CHAIN finds the first row of group 1, NOT_FOUND on group 9. */
    CHECK(ibmi_store_chain(store, k_orid1, 4, out, sizeof(out), &ord)
          == IBMI_STORE_OK);
    CHECK(memcmp(out, r1, sizeof(out)) == 0);
    CHECK(ibmi_store_chain(store, k_orid9, 4, out, sizeof(out), &ord)
          == IBMI_STORE_NOT_FOUND);

    /* Partial SETGT positions after group 1 (next read sees group 2). */
    CHECK(ibmi_store_setgt(store, k_orid1, 4) == IBMI_STORE_OK);
    CHECK(ibmi_store_reade(store, k_orid2, 4, out, sizeof(out), &ord)
          == IBMI_STORE_OK);
    CHECK(memcmp(out, r3, sizeof(out)) == 0);

    /* Partial READPE walks backward through group 1 from SETGT position. */
    CHECK(ibmi_store_setgt(store, k_orid1, 4) == IBMI_STORE_OK);
    CHECK(ibmi_store_readpe(store, k_orid1, 4, out, sizeof(out), &ord)
          == IBMI_STORE_OK);
    CHECK(memcmp(out, r2, sizeof(out)) == 0);
    CHECK(ibmi_store_readpe(store, k_orid1, 4, out, sizeof(out), &ord)
          == IBMI_STORE_OK);
    CHECK(memcmp(out, r1, sizeof(out)) == 0);
    CHECK(ibmi_store_readpe(store, k_orid1, 4, out, sizeof(out), &ord)
          == IBMI_STORE_BOF);

    /* Mid-field truncated keys MUST be rejected with IBMI_STORE_BAD_KEY. */
    CHECK(ibmi_store_setll(store, k_bad3, 3) == IBMI_STORE_BAD_KEY);
    CHECK(ibmi_store_setgt(store, k_bad5, 5) == IBMI_STORE_BAD_KEY);
    CHECK(ibmi_store_chain(store, k_bad3, 3, out, sizeof(out), &ord)
          == IBMI_STORE_BAD_KEY);
    CHECK(ibmi_store_reade(store, k_bad5, 5, out, sizeof(out), &ord)
          == IBMI_STORE_BAD_KEY);
    CHECK(ibmi_store_readpe(store, k_bad3, 3, out, sizeof(out), &ord)
          == IBMI_STORE_BAD_KEY);
    CHECK(ibmi_store_close(store) == IBMI_STORE_OK);
    return 0;
}

int main(int argc, char **argv)
{
    char root[256];
    int parse_all = argc == 2 && !strcmp(argv[1], "--parse-all");
    if (argc > 2 || (argc == 2 && !parse_all)) {
        fprintf(stderr, "usage: record_store_test [--parse-all]\n");
        return 2;
    }
    if (make_temp_root(root, sizeof(root)) != 0) {
        fputs("cannot create record-store test root\n", stderr);
        return 2;
    }
    memcpy(active_test_root, root, strlen(root) + 1);
    if (atexit(cleanup_test_root) != 0) {
        (void)rm_tree(root);
        fputs("cannot register record-store test cleanup\n", stderr);
        return 2;
    }
    if (parse_all) {
        CHECK(parser_table_all_sources(root) == 0);
        puts("optional all-source DDS parse: OK"); CHECK(rm_tree(root) == 0);
        return 0;
    }
    CHECK(manifest_validation_test(root)==0); CHECK(run_operation_tests(root)==0); CHECK(test_ord900(root)==0);
    CHECK(run_model_scenario(root,1,0,UINT32_C(0x12913401))==0); CHECK(run_model_scenario(root,1,1,UINT32_C(0x12913402))==0); CHECK(run_model_scenario(root,0,0,UINT32_C(0x12913403))==0); CHECK(run_model_scenario(root,0,1,UINT32_C(0x12913404))==0);
    CHECK(logical_shares_physical_test(root)==0); CHECK(numeric_key_tests(root)==0); CHECK(crash_atomicity(root)==0);
    CHECK(allocation_failure_cases(root)==0); CHECK(pending_logical_recovery_test(root)==0);
    CHECK(indeterminate_logical_registration_test(root)==0); CHECK(mode_and_lock_test(root)==0);
    CHECK(delete_rejects_dependents(root)==0); CHECK(delete_unlink_interrupt(root)==0);
    CHECK(partial_key_tests(root)==0);
    puts("record-store focused tests: OK"); CHECK(rm_tree(root) == 0);
    return 0;
}
