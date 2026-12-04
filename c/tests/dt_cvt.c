/* Task 168: _QRNX_DT_CVT unit rows.
 *
 * Each row is one date format pair read from native evidence: the source
 * format descriptor, the source field bytes, the destination format
 * descriptor, the options word and the expected destination bytes.  The
 * test builds the caller's argument block exactly as the compiled RPG code
 * does (destination descriptor at +0x20, source at +0x30, options at +0x40,
 * each descriptor being 16 format bytes followed by a tagged data pointer
 * at +0x10) and invokes the service through the normal stub dispatch.
 *
 * Rows live in rows.tsv; dt_cvt_evidence.sh checks them against the
 * committed recording and object bytes.
 *
 * POSIX C only.
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_machine.h"

#define MACHINE_SIZE 0x10000u
#define STUB_SITE 0x500u
#define RETURN_PC 0x700u
#define BLOCK 0x1000u
#define DEST_DESC 0x1100u
#define SRC_DESC 0x1200u
#define OPTIONS 0x1300u
#define DEST_DATA 0x1400u
#define SRC_DATA 0x1500u

static size_t allocation_calls;
static size_t hot_path_allocations;
static size_t hot_path_calls;

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
    allocation_calls++;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    allocation_calls++;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
    allocation_calls++;
    return __real_realloc(ptr, size);
}

typedef struct {
    char name[64];
    uint8_t in_format[16];
    uint8_t in_data[32];
    size_t in_length;
    uint8_t out_format[16];
    uint8_t options[16];
    size_t options_length;
    uint8_t expected[32];
    size_t expected_length;
} DtRow;

static int hex_value(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *text, uint8_t *out, size_t capacity,
                      size_t *length)
{
    size_t n = strlen(text);
    size_t i;
    if (n % 2 != 0 || n / 2 > capacity) {
        return -1;
    }
    for (i = 0; i < n / 2; i++) {
        int hi = hex_value((unsigned char)text[i * 2]);
        int lo = hex_value((unsigned char)text[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *length = n / 2;
    return 0;
}

static int split_row(char *line, char **fields, size_t count)
{
    size_t n = 0;
    char *p = line;
    while (n < count) {
        char *tab = strchr(p, '\t');
        if (tab == NULL && n + 1 < count) {
            return -1;
        }
        fields[n++] = p;
        if (tab == NULL) {
            break;
        }
        *tab = '\0';
        p = tab + 1;
    }
    if (n != count) {
        return -1;
    }
    if (fields[count - 1][strlen(fields[count - 1]) - 1] == '\n') {
        fields[count - 1][strlen(fields[count - 1]) - 1] = '\0';
    }
    return 0;
}

static int load_row(char *line, DtRow *row)
{
    char *fields[7];
    size_t length;
    memset(row, 0, sizeof(*row));
    if (split_row(line, fields, 7) != 0) {
        return -1;
    }
    if (hex_decode(fields[1], row->in_format, 16, &length) != 0
            || length != 16
            || hex_decode(fields[2], row->in_data, sizeof(row->in_data),
                          &row->in_length) != 0
            || hex_decode(fields[3], row->out_format, 16, &length) != 0
            || length != 16
            || hex_decode(fields[4], row->options, 16, &length) != 0
            || (length != 8 && length != 16)
            || hex_decode(fields[5], row->expected, sizeof(row->expected),
                          &row->expected_length) != 0
            || row->expected_length != 10) {
        return -1;
    }
    row->options_length = length;
    snprintf(row->name, sizeof(row->name), "%s", fields[0]);
    return 0;
}

static void put_be64(uint8_t *out, uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t)(value >> (56 - i * 8));
    }
}

static void write_tagged(PpcMachine *machine, uint64_t slot, uint64_t target)
{
    uint8_t data[16];
    memset(data, 0, sizeof(data));
    data[0] = 0x80;
    put_be64(data + 8, target);
    ppc_write_bytes(machine, slot, data, sizeof(data));
    ppc_set_tag(machine, slot, 0x8000000000000000ull);
}

static int service_log(void *context, const PpcServiceDesc *service,
                       const PpcStub *stub, const char *program,
                       const char *superseded_rule)
{
    (void)context;
    (void)service;
    (void)stub;
    (void)program;
    (void)superseded_rule;
    return 0;
}

static int build_machine(PpcMachine *machine, PpcStub **stub_out)
{
    char err[256];
    ppc_machine_init(machine, MACHINE_SIZE);
    if (machine->mem == NULL) {
        return -1;
    }
    machine->stubs = calloc(1, sizeof(*machine->stubs));
    if (machine->stubs == NULL) {
        ppc_machine_free(machine);
        return -1;
    }
    *stub_out = &machine->stubs[0];
    PpcStub *stub = *stub_out;
    stub->site = STUB_SITE;
    stub->kind = PPC_STUB_BOUNDARY;
    stub->rule = -1;
    stub->service_rule = -1;
    snprintf(stub->name, sizeof(stub->name), "_QRNX_DT_CVT");
    snprintf(stub->label, sizeof(stub->label), "_QRNX_DT_CVT");
    machine->n_stubs = 1;
    machine->service_log = service_log;
    if (ppc_service_enable(machine, "dt-cvt", NULL, 1, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "dt-cvt-test: cannot enable service: %s\n", err);
        ppc_machine_free(machine);
        return -1;
    }
    return 0;
}

static int run_row(const DtRow *row)
{
    PpcMachine machine;
    PpcStub *stub;
    uint8_t bytes[80];
    size_t start;
    int jumped;

    if (build_machine(&machine, &stub) != 0) {
        return -1;
    }
    memset(bytes, 0, sizeof(bytes));
    ppc_write_bytes(&machine, BLOCK, bytes, 80);
    write_tagged(&machine, BLOCK + 32, DEST_DESC);
    write_tagged(&machine, BLOCK + 48, SRC_DESC);
    write_tagged(&machine, BLOCK + 64, OPTIONS);
    ppc_write_bytes(&machine, SRC_DESC, row->in_format, 16);
    write_tagged(&machine, SRC_DESC + 16, SRC_DATA);
    ppc_write_bytes(&machine, DEST_DESC, row->out_format, 16);
    write_tagged(&machine, DEST_DESC + 16, DEST_DATA);
    memset(bytes, 0, sizeof(bytes));
    ppc_write_bytes(&machine, OPTIONS, bytes, 16);
    ppc_write_bytes(&machine, OPTIONS, row->options,
                    row->options_length);
    /* The last eight option bytes are unknown in the native recording and
     * must not be read by the handler. */
    ppc_mark_unknown(&machine, OPTIONS + 8, 8);
    ppc_write_bytes(&machine, SRC_DATA, row->in_data, row->in_length);
    memset(bytes, 0xAA, sizeof(bytes));
    ppc_write_bytes(&machine, DEST_DATA, bytes, 32);
    machine.gpr[3] = BLOCK;
    machine.partial[3] = 0;
    machine.lr = RETURN_PC;
    allocation_calls = 0;
    start = allocation_calls;
    jumped = setjmp(machine.jump);
    if (jumped == 0) {
        ppc_run_stub(&machine, stub);
    }
    hot_path_allocations += allocation_calls - start;
    hot_path_calls++;
    if (jumped != 0) {
        if (row->expected_length != 0) {
            fprintf(stderr, "dt-cvt-test: %s unexpectedly stopped: %s\n",
                    row->name, machine.stop_msg);
            ppc_machine_free(&machine);
            return -1;
        }
        ppc_machine_free(&machine);
        return 0;
    }
    if (row->expected_length == 0) {
        fprintf(stderr, "dt-cvt-test: %s unexpectedly succeeded\n", row->name);
        ppc_machine_free(&machine);
        return -1;
    }
    if (machine.pc != RETURN_PC) {
        fprintf(stderr, "dt-cvt-test: %s returned to 0x%llx\n", row->name,
                (unsigned long long)machine.pc);
        ppc_machine_free(&machine);
        return -1;
    }
    if (memcmp(&machine.mem[DEST_DATA], row->expected,
               row->expected_length) != 0) {
        size_t i;
        fprintf(stderr, "dt-cvt-test: %s destination mismatch:", row->name);
        for (i = 0; i < row->expected_length; i++) {
            fprintf(stderr, " %02x", machine.mem[DEST_DATA + i]);
        }
        fprintf(stderr, "\n");
        ppc_machine_free(&machine);
        return -1;
    }
    if (machine.service_calls != 1 || allocation_calls != start) {
        fprintf(stderr, "dt-cvt-test: %s service/allocation count %llu/%zu\n",
                row->name, (unsigned long long)machine.service_calls,
                allocation_calls - start);
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

/* Each negative mutates one evidenced row and asserts a stop before the
 * destination bytes change. */
static int run_negative(const char *name, const DtRow *base, int variant)
{
    DtRow row = *base;
    PpcMachine machine;
    PpcStub *stub;
    uint8_t before[32];
    uint8_t bytes[80];
    int jumped;

    if (strcmp(name, "invalid-date") == 0) {
        static const uint8_t bad[8] = {0xF2, 0xF0, 0xF2, 0xF6,
                                       0xF0, 0xF2, 0xF3, 0xF1};
        memcpy(row.in_data, bad, sizeof(bad));
        row.in_length = 8;
    } else if (strcmp(name, "unsupported-pair") == 0) {
        static const uint8_t jul[16] = {0x00, 0x01, 0x00, 0x1A,
                                        0x00, 0x00, 0x00, 0x06,
                                        0x61, 0, 0, 0, 0, 0, 0, 0};
        memcpy(row.out_format, jul, sizeof(jul));
    } else if (strcmp(name, "dmy-out-of-window") == 0) {
        static const uint8_t dmy[16] = {0x00, 0x01, 0x00, 0x18,
                                        0x00, 0x00, 0x00, 0x08,
                                        0x61, 0, 0, 0, 0, 0, 0, 0};
        static const uint8_t iso_1939[10] = {0xF1, 0xF9, 0xF3, 0xF9, 0x60,
                                             0xF1, 0xF2, 0x60, 0xF3, 0xF1};
        memcpy(row.out_format, dmy, sizeof(dmy));
        memcpy(row.in_data, iso_1939, sizeof(iso_1939));
        row.in_length = 10;
    } else if (strcmp(name, "bad-options") == 0) {
        row.options[0] = 0x02;
    } else if (strcmp(name, "unknown-source") == 0) {
        row.in_data[0] = 0xF2;
    } else if (strcmp(name, "unknown-r3") == 0) {
        /* Keep inputs valid so the stop proves partial[3] was checked. */
    } else if (strcmp(name, "nonzero-in-desc-tail") == 0) {
        row.in_format[9] = 0x01;
    } else if (strcmp(name, "nonzero-out-desc-tail") == 0) {
        row.out_format[15] = 0x01;
    } else if (strcmp(name, "invalid-ymd8") == 0) {
        /* Caller already mutated separator in base row. */
    } else {
        return -1;
    }
    if (build_machine(&machine, &stub) != 0) {
        return -1;
    }
    memset(bytes, 0, sizeof(bytes));
    ppc_write_bytes(&machine, BLOCK, bytes, 80);
    write_tagged(&machine, BLOCK + 32, DEST_DESC);
    write_tagged(&machine, BLOCK + 48, SRC_DESC);
    write_tagged(&machine, BLOCK + 64, OPTIONS);
    ppc_write_bytes(&machine, SRC_DESC, row.in_format, 16);
    write_tagged(&machine, SRC_DESC + 16, SRC_DATA);
    ppc_write_bytes(&machine, DEST_DESC, row.out_format, 16);
    write_tagged(&machine, DEST_DESC + 16, DEST_DATA);
    memset(bytes, 0, sizeof(bytes));
    ppc_write_bytes(&machine, OPTIONS, bytes, 16);
    ppc_write_bytes(&machine, OPTIONS, row.options,
                    row.options[8] == 0 ? 8 : 16);
    ppc_mark_unknown(&machine, OPTIONS + 8, 8);
    ppc_write_bytes(&machine, SRC_DATA, row.in_data, row.in_length);
    if (strcmp(name, "unknown-source") == 0) {
        ppc_mark_unknown(&machine, SRC_DATA, 1);
    }
    memset(before, 0xAA, sizeof(before));
    ppc_write_bytes(&machine, DEST_DATA, before, 32);
    machine.gpr[3] = BLOCK;
    machine.partial[3] = strcmp(name, "unknown-r3") == 0 ? 0x1ull : 0;
    machine.lr = RETURN_PC;
    jumped = setjmp(machine.jump);
    if (jumped == 0) {
        ppc_run_stub(&machine, stub);
    }
    if (jumped == 0) {
        fprintf(stderr, "dt-cvt-test: %s unexpectedly did not stop\n", name);
        ppc_machine_free(&machine);
        return -1;
    }
    if (memcmp(&machine.mem[DEST_DATA], before, 32) != 0) {
        fprintf(stderr, "dt-cvt-test: %s wrote before the stop\n", name);
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    (void)variant;
    return 0;
}

int main(int argc, char **argv)
{
    FILE *file;
    char line[1024];
    DtRow positive[16];
    size_t n_positive = 0;
    size_t i;
    if (argc != 2) {
        fprintf(stderr, "usage: %s ROWS.tsv\n", argv[0]);
        return 2;
    }
    file = fopen(argv[1], "r");
    if (file == NULL) {
        fprintf(stderr, "dt-cvt-test: cannot open %s\n", argv[1]);
        return 1;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        if (line[0] == '#' || line[0] == '\n') {
            continue;
        }
        if (n_positive >= sizeof(positive) / sizeof(positive[0])
                || load_row(line, &positive[n_positive]) != 0) {
            fprintf(stderr, "dt-cvt-test: bad row: %s", line);
            fclose(file);
            return 1;
        }
        n_positive++;
    }
    fclose(file);
    if (n_positive < 2) {
        fprintf(stderr, "dt-cvt-test: too few rows\n");
        return 1;
    }
    for (i = 0; i < n_positive; i++) {
        if (run_row(&positive[i]) != 0) {
            return 1;
        }
        printf("dt-cvt-test: %s\n", positive[i].name);
    }
    {
        /* ORD202 *ISO -> *DMY/ (0x18) 8-byte output check (2026-11-08 -> 08/11/26). */
        DtRow dmy_row = positive[0];
        static const uint8_t dmy[16] = {0x00, 0x01, 0x00, 0x18,
                                        0x00, 0x00, 0x00, 0x08,
                                        0x61, 0, 0, 0, 0, 0, 0, 0};
        static const uint8_t iso_in[10] = {0xF2, 0xF0, 0xF2, 0xF6, 0x60,
                                           0xF1, 0xF1, 0x60, 0xF0, 0xF8};
        static const uint8_t dmy_out[8] = {0xF0, 0xF8, 0x61, 0xF1,
                                           0xF1, 0x61, 0xF2, 0xF6};
        snprintf(dmy_row.name, sizeof(dmy_row.name), "iso10-to-dmy8");
        memcpy(dmy_row.out_format, dmy, sizeof(dmy));
        memcpy(dmy_row.in_data, iso_in, sizeof(iso_in));
        dmy_row.in_length = 10;
        memcpy(dmy_row.expected, dmy_out, sizeof(dmy_out));
        dmy_row.expected_length = 8;
        if (run_row(&dmy_row) != 0) {
            return 1;
        }
        printf("dt-cvt-test: %s\n", dmy_row.name);
    }
    {
        /* ORD201 *YMD- (0x19) 8-byte -> *ISO 10-byte checks (1940..2039 window). */
        static const uint8_t ymd19[16] = {0x00, 0x01, 0x00, 0x19,
                                          0x00, 0x00, 0x00, 0x08,
                                          0x60, 0, 0, 0, 0, 0, 0, 0};
        static const uint8_t ymd_2026[8] = {0xF2, 0xF6, 0x60, 0xF1,
                                            0xF1, 0x60, 0xF0, 0xF8};
        static const uint8_t iso_2026[10] = {0xF2, 0xF0, 0xF2, 0xF6, 0x60,
                                             0xF1, 0xF1, 0x60, 0xF0, 0xF8};
        static const uint8_t ymd_1999[8] = {0xF9, 0xF9, 0x60, 0xF1,
                                            0xF2, 0x60, 0xF3, 0xF1};
        static const uint8_t iso_1999[10] = {0xF1, 0xF9, 0xF9, 0xF9, 0x60,
                                             0xF1, 0xF2, 0x60, 0xF3, 0xF1};
        DtRow ymd_row = positive[0];
        snprintf(ymd_row.name, sizeof(ymd_row.name), "date19-to-iso10-2026");
        memcpy(ymd_row.in_format, ymd19, sizeof(ymd19));
        memcpy(ymd_row.in_data, ymd_2026, sizeof(ymd_2026));
        ymd_row.in_length = 8;
        memcpy(ymd_row.expected, iso_2026, sizeof(iso_2026));
        ymd_row.expected_length = 10;
        if (run_row(&ymd_row) != 0) {
            return 1;
        }
        printf("dt-cvt-test: %s\n", ymd_row.name);
        snprintf(ymd_row.name, sizeof(ymd_row.name), "date19-to-iso10-1999");
        memcpy(ymd_row.in_data, ymd_1999, sizeof(ymd_1999));
        memcpy(ymd_row.expected, iso_1999, sizeof(iso_1999));
        if (run_row(&ymd_row) != 0) {
            return 1;
        }
        printf("dt-cvt-test: %s\n", ymd_row.name);
        ymd_row.in_data[2] = 0x61; /* wrong separator for *YMD- */
        if (run_negative("invalid-ymd8", &ymd_row, 1) != 0) {
            return 1;
        }
    }
    if (run_negative("invalid-date", &positive[1], 1) != 0
            || run_negative("unsupported-pair", &positive[1], 2) != 0
            || run_negative("unsupported-pair", &positive[2], 2) != 0
            || run_negative("dmy-out-of-window", &positive[0], 2) != 0
            || run_negative("bad-options", &positive[1], 3) != 0
            || run_negative("unknown-source", &positive[1], 4) != 0
            || run_negative("unknown-r3", &positive[1], 5) != 0
            || run_negative("nonzero-in-desc-tail", &positive[1], 6) != 0
            || run_negative("nonzero-out-desc-tail", &positive[1], 7) != 0) {
        return 1;
    }
    printf("dt-cvt-test: PASS (%zu recorded rows, 1 *DMY row, 2 *YMD rows, "
           "10 rejection rows, %zu allocations over %zu calls)\n", n_positive,
           hot_path_allocations, hot_path_calls);
    return hot_path_allocations == 0 ? 0 : 1;
}
