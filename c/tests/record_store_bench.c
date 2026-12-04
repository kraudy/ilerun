#define _POSIX_C_SOURCE 200809L
#include "ibmi_store.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static void digest(char out[65])
{
    memset(out, '0', 64);
    out[64] = '\0';
}

static void layout_for_bench(IbmiStoreLayout *layout)
{
    memset(layout, 0, sizeof(*layout));
    strcpy(layout->name, "BENCH");
    strcpy(layout->format, "FBENCH");
    digest(layout->dds_sha256);
    layout->field_count = 2;
    strcpy(layout->fields[0].name, "KEY");
    layout->fields[0].type = IBMI_FIELD_CHAR;
    layout->fields[0].length = 4;
    strcpy(layout->fields[1].name, "VALUE");
    layout->fields[1].type = IBMI_FIELD_CHAR;
    layout->fields[1].length = 12;
    layout->key_count = 1;
    layout->keys[0].field_index = 0;
    layout->unique = 1;
}

static uint64_t now_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static void encode_u32(uint32_t value, uint8_t bytes[4])
{
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static int prepare(const char *path, uint64_t count)
{
    IbmiStoreLayout layout;
    IbmiStore *store = NULL;
    uint8_t *rows;
    size_t bytes, i;
    char err[512];
    if (count > SIZE_MAX / 16) return 2;
    bytes = (size_t)count * 16;
    rows = malloc(bytes ? bytes : 1);
    if (!rows) return 1;
    for (i = 0; i < count; i++) {
        uint8_t *row = rows + i * 16;
        encode_u32((uint32_t)i, row);
        encode_u32((uint32_t)i ^ UINT32_C(0xa51c09e3), row + 4);
        encode_u32((uint32_t)(i * 17u), row + 8);
        encode_u32((uint32_t)(i + 31u), row + 12);
    }
    layout_for_bench(&layout);
    if (ibmi_store_create(&layout, path, err, sizeof(err)) != 0) {
        fprintf(stderr, "benchmark create: %s\n", err);
        free(rows); return 1;
    }
    if (ibmi_store_open(path, IBMI_STORE_UPDATE, &store, err, sizeof(err)) != IBMI_STORE_OK) {
        fprintf(stderr, "benchmark open for import: %s\n", err);
        free(rows); return 1;
    }
    if (ibmi_store_import_records(store, rows, (size_t)count) != IBMI_STORE_OK) {
        fprintf(stderr, "benchmark import failed\n");
        free(rows); ibmi_store_close(store); return 1;
    }
    free(rows);
    if (ibmi_store_close(store) != IBMI_STORE_OK) return 1;
    return 0;
}

static int run_once(const char *path, uint64_t expected_count)
{
    IbmiStore *store = NULL;
    IbmiStoreStatus status;
    const IbmiStoreLayout *layout;
    uint8_t key[4], record[16];
    uint64_t begin, chain_end, scan_begin, scan_end, scanned = 0;
    uint64_t index_bytes, resident_index_bytes, allocations;
    struct rusage usage;
    char err[512];
    size_t i;

    begin = now_ns();
    status = ibmi_store_open(path, IBMI_STORE_INPUT, &store, err, sizeof(err));
    if (status != IBMI_STORE_OK) {
        fprintf(stderr, "benchmark input open: %s (%s)\n", err,
                ibmi_store_status_name(status));
        return 1;
    }
    layout = ibmi_store_layout(store);
    if (!layout || ibmi_store_record_count(store) != expected_count) {
        fprintf(stderr, "benchmark row count changed\n");
        ibmi_store_close(store); return 1;
    }
    index_bytes = ibmi_store_index_size(store);
    resident_index_bytes = ibmi_store_resident_index_size(store);
    ibmi_store_allocation_reset();
    for (i = 0; i < 1000; i++) {
        uint32_t wanted = expected_count ? (uint32_t)(i % expected_count) : 0;
        encode_u32(wanted, key);
        status = ibmi_store_chain(store, key, sizeof(key), record,
                                  sizeof(record), NULL);
        if (expected_count == 0) {
            if (status != IBMI_STORE_NOT_FOUND) {
                fprintf(stderr, "empty chain returned %s\n", ibmi_store_status_name(status));
                ibmi_store_close(store); return 1;
            }
        } else if (status != IBMI_STORE_OK
                   || memcmp(record, key, sizeof(key)) != 0) {
            fprintf(stderr, "chain mismatch at %" PRIu32 ": %s\n", wanted,
                    ibmi_store_status_name(status));
            ibmi_store_close(store); return 1;
        }
    }
    chain_end = now_ns();
    memset(key, 0, sizeof(key));
    scan_begin = now_ns();
    status = ibmi_store_setll(store, key, sizeof(key));
    if (status != IBMI_STORE_OK) {
        fprintf(stderr, "scan positioning returned %s\n", ibmi_store_status_name(status));
        ibmi_store_close(store); return 1;
    }
    while ((status = ibmi_store_read(store, record, sizeof(record), NULL))
            == IBMI_STORE_OK) {
        scanned++;
    }
    scan_end = now_ns();
    if (status != IBMI_STORE_EOF || scanned != expected_count) {
        fprintf(stderr, "scan ended with %s after %" PRIu64 " rows\n",
                ibmi_store_status_name(status), scanned);
        ibmi_store_close(store); return 1;
    }
    allocations = ibmi_store_allocation_count();
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        fprintf(stderr, "getrusage failed\n"); ibmi_store_close(store); return 1;
    }
    printf("%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%ld\t%" PRIu64
           "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\n",
           expected_count, chain_end - begin, scan_end - scan_begin,
           usage.ru_maxrss, allocations, index_bytes,
           expected_count ? index_bytes / expected_count : 0,
           resident_index_bytes);
    if (ibmi_store_close(store) != IBMI_STORE_OK) return 1;
    return 0;
}

static int parse_u64(const char *text, uint64_t *out)
{
    char *end;
    unsigned long long value;
    if (!text || !*text) return -1;
    value = strtoull(text, &end, 10);
    if (*end) return -1;
    *out = (uint64_t)value;
    return 0;
}

int main(int argc, char **argv)
{
    uint64_t count;
    if (argc != 4 || parse_u64(argv[3], &count) != 0) {
        fprintf(stderr, "usage: record_store_bench --prepare|--run STORE COUNT\n");
        return 2;
    }
    if (!strcmp(argv[1], "--prepare")) return prepare(argv[2], count);
    if (!strcmp(argv[1], "--run")) return run_once(argv[2], count);
    fprintf(stderr, "unknown mode %s\n", argv[1]);
    return 2;
}
