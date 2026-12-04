/* Read the task-135 binary transports (runtime_dumps/2026-11-16/
 * ord900-cases/) and print the values the acceptance compares.  The order
 * image is one hex line per raw record in its stored access-path order; the
 * data-area image is HEX<TAB>DECIMAL for the packed LASTORDNO value. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RECORD 65535

static int read_exact(FILE *file, void *buffer, size_t size)
{
    return fread(buffer, 1, size, file) == size;
}

static uint32_t be32(const unsigned char *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16)
         | ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

static void print_hex(const unsigned char *bytes, size_t size)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < size; i++) {
        putchar(hex[bytes[i] >> 4]);
        putchar(hex[bytes[i] & 15]);
    }
}

static int order_records(const char *path)
{
    static const unsigned char magic[8] = {'T','1','3','5','O','R','D','1'};
    static const unsigned char end_magic[4] = {'E','N','D','1'};
    unsigned char header[8];
    unsigned char length_bytes[2];
    unsigned char trailer[8];
    unsigned char record[MAX_RECORD];
    uint32_t count;
    uint32_t i;
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "ord900_case: cannot open %s\n", path);
        return 1;
    }
    if (!read_exact(file, header, sizeof(header))
            || memcmp(header, magic, sizeof(magic)) != 0
            || !read_exact(file, header, 4)) {
        fprintf(stderr, "ord900_case: %s is not an order transport\n", path);
        fclose(file);
        return 1;
    }
    count = be32(header);
    for (i = 0; i < count; i++) {
        uint32_t length;
        if (!read_exact(file, length_bytes, 2)) {
            fprintf(stderr, "ord900_case: %s has a short record header\n",
                    path);
            fclose(file);
            return 1;
        }
        length = ((uint32_t)length_bytes[0] << 8) | length_bytes[1];
        if (length == 0 || length > MAX_RECORD
                || !read_exact(file, record, length)) {
            fprintf(stderr, "ord900_case: %s has a bad record length\n",
                    path);
            fclose(file);
            return 1;
        }
        print_hex(record, length);
        putchar('\n');
    }
    if (!read_exact(file, trailer, sizeof(trailer))
            || memcmp(trailer, end_magic, 4) != 0
            || be32(trailer + 4) != count) {
        fprintf(stderr, "ord900_case: %s has a bad trailer\n", path);
        fclose(file);
        return 1;
    }
    if (fgetc(file) != EOF) {
        fprintf(stderr, "ord900_case: %s has trailing bytes\n", path);
        fclose(file);
        return 1;
    }
    fclose(file);
    return 0;
}

static int packed_decimal(const unsigned char *bytes, size_t size,
                          long long *value)
{
    unsigned long long magnitude = 0;
    unsigned sign;
    size_t i;
    if (size == 0) {
        return -1;
    }
    sign = bytes[size - 1] & 0xFu;
    if (sign < 0xAu) {
        return -1;
    }
    for (i = 0; i < size; i++) {
        unsigned high = bytes[i] >> 4;
        if (high > 9) {
            return -1;
        }
        magnitude = magnitude * 10 + high;
        if (i + 1 < size) {
            unsigned low = bytes[i] & 0xFu;
            if (low > 9) {
                return -1;
            }
            magnitude = magnitude * 10 + low;
        }
    }
    *value = (sign == 0xBu || sign == 0xDu)
           ? -(long long)magnitude : (long long)magnitude;
    return 0;
}

static int data_area(const char *path)
{
    static const unsigned char magic[8] = {'T','1','3','5','D','T','A','1'};
    static const unsigned char end_magic[4] = {'E','N','D','1'};
    unsigned char header[12];
    unsigned char trailer[4];
    unsigned char value[256];
    uint32_t length;
    long long decimal;
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "ord900_case: cannot open %s\n", path);
        return 1;
    }
    if (!read_exact(file, header, sizeof(header))
            || memcmp(header, magic, sizeof(magic)) != 0) {
        fprintf(stderr, "ord900_case: %s is not a data-area transport\n",
                path);
        fclose(file);
        return 1;
    }
    length = be32(header + 8);
    if (length == 0 || length > sizeof(value)
            || !read_exact(file, value, length)
            || !read_exact(file, trailer, sizeof(trailer))
            || memcmp(trailer, end_magic, sizeof(end_magic)) != 0
            || fgetc(file) != EOF) {
        fprintf(stderr, "ord900_case: %s has a bad data-area body\n", path);
        fclose(file);
        return 1;
    }
    if (packed_decimal(value, length, &decimal) != 0) {
        fprintf(stderr, "ord900_case: %s is not valid packed decimal\n",
                path);
        fclose(file);
        return 1;
    }
    print_hex(value, length);
    printf("\t%lld\n", decimal);
    fclose(file);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 3
            || (strcmp(argv[1], "records") != 0
                && strcmp(argv[1], "dataarea") != 0)) {
        fprintf(stderr, "usage: %s records|dataarea FILE\n", argv[0]);
        return 2;
    }
    return strcmp(argv[1], "records") == 0 ? order_records(argv[2])
                                           : data_area(argv[2]);
}
