/* Single-instruction differential harness for the C executor.
 *
 * Input: one JSON case object, or a JSON array of case objects (batch).
 * Each case builds a fresh PpcMachine, executes at most max_steps steps and
 * prints a canonical text block.  c/tests/diff_cases.py builds the same
 * state in ppc_as.Interpreter and compares the blocks.
 *
 * This is test/support code, not part of the ppcrun runtime.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "diff_input.h"
#include "exec_state.h"
#include "ppc_json.h"
#include "ppc_machine.h"

static void die(const char *message)
{
    fprintf(stderr, "exec_case: %s\n", message);
    exit(2);
}

static uint64_t parse_hex(const Json *value, const char *field)
{
    const char *text = json_string(value);
    char *end;
    unsigned long long result;
    if (text == NULL) {
        die(field);
    }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text += 2;
    }
    if (*text == '\0') {
        die(field);
    }
    result = strtoull(text, &end, 16);
    if (*end != '\0') {
        die(field);
    }
    return (uint64_t)result;
}

static uint64_t object_hex(const Json *object, const char *key,
                           uint64_t fallback)
{
    Json *value = json_object_get(object, key);
    if (value == NULL) {
        return fallback;
    }
    return parse_hex(value, key);
}

static int64_t object_int(const Json *object, const char *key,
                          int64_t fallback)
{
    Json *value = json_object_get(object, key);
    return value == NULL ? fallback : json_number(value);
}

static void set_unknown_range(PpcMachine *machine, uint64_t start,
                              uint64_t end)
{
    ppc_mem_unknown_add_range(machine, start, (size_t)(end - start));
}

static void run_case(const Json *doc, size_t index, const char *name,
                     int batch)
{
    PpcMachine machine;
    uint64_t mem_size;
    uint64_t pc;
    uint64_t word;
    uint64_t max_steps;
    Json *items;
    size_t i;
    int stop;

    mem_size = (uint64_t)object_int(doc, "mem_size", 256);
    if (mem_size == 0 || mem_size > (1u << 20)) {
        die("bad mem_size");
    }
    pc = object_hex(doc, "pc", 0x40);
    word = object_hex(doc, "word", 0);
    max_steps = (uint64_t)object_int(doc, "max_steps", 1);
    if (pc > mem_size || 4 > mem_size - pc) {
        die("pc outside memory");
    }
    ppc_machine_init(&machine, (size_t)mem_size);
    machine.pc = pc;

    items = json_object_get(doc, "gpr");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        int reg = (int)object_int(item, "reg", -1);
        if (reg < 0 || reg > 31) {
            die("bad gpr index");
        }
        machine.gpr[reg] = object_hex(item, "value", 0);
        machine.partial[reg] = object_hex(item, "mask", 0);
    }
    machine.lr = object_hex(doc, "lr", PPC_SENTINEL);
    machine.ctr = object_hex(doc, "ctr", 0);
    items = json_object_get(doc, "cr");
    for (i = 0; i < json_array_size(items) && i < 8; i++) {
        machine.cr[i] = (uint8_t)json_number(json_array_get(items, i));
    }
    items = json_object_get(doc, "cr_unknown");
    for (i = 0; i < json_array_size(items); i++) {
        int field = (int)json_number(json_array_get(items, i));
        if (field < 0 || field > 7) {
            die("bad cr_unknown");
        }
        machine.cr_unknown |= (uint16_t)(1u << field);
    }
    items = json_object_get(doc, "cr_so_unknown");
    for (i = 0; i < json_array_size(items); i++) {
        int field = (int)json_number(json_array_get(items, i));
        if (field < 0 || field > 7) {
            die("bad cr_so_unknown");
        }
        machine.cr_so_unknown |= (uint16_t)(1u << field);
    }
    {
        Json *xer = json_object_get(doc, "xer");
        if (xer != NULL) {
            machine.xer_so = (uint8_t)object_int(xer, "so", 0);
            machine.xer_ov = (uint8_t)object_int(xer, "ov", 0);
            machine.ca = (int8_t)object_int(xer, "ca", 0);
            machine.oc = (int8_t)object_int(xer, "oc", 0);
            machine.ds = (int8_t)object_int(xer, "ds", 0);
            machine.fxcc = (uint8_t)object_int(xer, "fxcc", 0);
            machine.xer_41 = (uint8_t)object_int(xer, "b41", 0);
            machine.xer_type = (uint8_t)object_int(xer, "b42", 0);
            machine.xer_tag = (uint8_t)object_int(xer, "b43", 0);
            items = json_object_get(xer, "unknown");
            for (i = 0; i < json_array_size(items); i++) {
                int bit = (int)json_number(json_array_get(items, i));
                if (bit < 32 || bit > 47) {
                    die("bad xer unknown bit");
                }
                machine.xer_unknown |= (uint16_t)(1u << (bit - 32));
            }
        }
    }
    items = json_object_get(doc, "memory");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t addr = object_hex(item, "addr", 0);
        const char *hex = json_object_string(item, "hex", "");
        size_t length = strlen(hex) / 2;
        size_t k;
        if ((strlen(hex) & 1) != 0 || addr > mem_size
                || length > mem_size - addr) {
            die("bad memory block");
        }
        for (k = 0; k < length; k++) {
            unsigned value;
            if (sscanf(hex + 2 * k, "%2x", &value) != 1) {
                die("bad memory hex");
            }
            machine.mem[addr + k] = (uint8_t)value;
        }
    }
    machine.mem[pc] = (uint8_t)(word >> 24);
    machine.mem[pc + 1] = (uint8_t)(word >> 16);
    machine.mem[pc + 2] = (uint8_t)(word >> 8);
    machine.mem[pc + 3] = (uint8_t)word;

    items = json_object_get(doc, "unknown");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t start = object_hex(item, "start", 0);
        uint64_t end = object_hex(item, "end", 0);
        if (start >= end || end > mem_size) {
            die("bad unknown range");
        }
        set_unknown_range(&machine, start, end);
    }
    items = json_object_get(doc, "unknown_tags");
    for (i = 0; i < json_array_size(items); i++) {
        uint64_t block = parse_hex(json_array_get(items, i), "unknown_tag");
        size_t index16 = (size_t)(block >> 4);
        if ((block & 15) != 0 || index16 >= machine.n_blocks) {
            die("bad unknown tag");
        }
        if (!machine.unknown_tags[index16]) {
            machine.unknown_tags[index16] = 1;
            machine.unknown_tags_count++;
        }
    }
    items = json_object_get(doc, "tags");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t block = object_hex(item, "block", 0);
        uint64_t tag = object_hex(item, "tag", 0);
        size_t index16 = (size_t)(block >> 4);
        if ((block & 15) != 0 || index16 >= machine.n_blocks) {
            die("bad tag");
        }
        machine.tag_known[index16] = 1;
        machine.mem_tags[index16] = tag;
    }
    items = json_object_get(doc, "prot");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t start = object_hex(item, "start", 0);
        uint64_t end = object_hex(item, "end", 0);
        if (start >= end || end > mem_size) {
            die("bad prot range");
        }
        ppc_mem_protect_add_range(&machine, start,
                                  (size_t)(end - start));
    }
    items = json_object_get(doc, "opaque");
    for (i = 0; i < json_array_size(items); i++) {
        uint64_t block = parse_hex(json_array_get(items, i), "opaque");
        size_t index16 = (size_t)(block >> 4);
        if ((block & 15) != 0 || index16 >= machine.n_blocks) {
            die("bad opaque block");
        }
        if (!machine.opaque[index16]) {
            machine.opaque[index16] = 1;
            machine.opaque_count++;
        }
    }
    items = json_object_get(doc, "sysconst");
    machine.n_sysconst = json_array_size(items);
    if (machine.n_sysconst != 0) {
        machine.sysconst = calloc(machine.n_sysconst,
                                  sizeof(PpcSystemConstant));
        if (machine.sysconst == NULL) {
            die("out of memory");
        }
        for (i = 0; i < machine.n_sysconst; i++) {
            Json *item = json_array_get(items, i);
            machine.sysconst[i].address = object_hex(item, "address", 0);
            machine.sysconst[i].value = object_hex(item, "value", 0);
            machine.sysconst[i].mask = object_hex(item, "mask", 0);
        }
        ppc_sysconst_apply_bounds_all(machine.sysconst, machine.n_sysconst);
    }

    stop = ppc_run(&machine, max_steps);
    if (batch) {
        printf("== case %llu %s\n", (unsigned long long)index, name);
    }
    exec_write_state(stdout, &machine, name, stop);
    ppc_machine_free(&machine);
}


static unsigned char *read_packed(const char *path, size_t *length,
                                  char *error, size_t error_size)
{
    FILE *file = fopen(path, "rb");
    long size;
    unsigned char *data;

    if (file == NULL) {
        snprintf(error, error_size, "cannot open %s", path);
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        snprintf(error, error_size, "cannot size %s", path);
        fclose(file);
        return NULL;
    }
    data = malloc((size_t)size + 1);
    if (data == NULL) {
        snprintf(error, error_size, "out of memory");
        fclose(file);
        return NULL;
    }
    if ((size_t)size != 0
            && fread(data, 1, (size_t)size, file) != (size_t)size) {
        snprintf(error, error_size, "cannot read %s", path);
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    data[size] = '\0';
    *length = (size_t)size;
    return data;
}

static int run_packed(const char *path)
{
    char error[256];
    size_t length = 0;
    unsigned char *data = read_packed(path, &length, error, sizeof(error));
    uint32_t count;
    uint16_t fixed;
    uint16_t random;
    uint32_t seed;
    size_t pos;
    uint32_t index;

    if (data == NULL) {
        fprintf(stderr, "exec_case: %s\n", error);
        return 2;
    }
    if (diff_header(data, length, &count, &fixed, &random, &seed) != 0) {
        fprintf(stderr, "exec_case: bad packed header\n");
        free(data);
        return 2;
    }
    (void)fixed;
    (void)random;
    (void)seed;
    pos = DIFF_HEADER_SIZE;
    for (index = 0; index < count; index++) {
        DiffMeta meta;
        PpcMachine machine;
        const char *name = NULL;
        size_t name_len = 0;
        char label[256];
        int stop;
        if (diff_scan_record(data, length, pos, &meta) != 0
                || diff_build_machine(data, length, pos, &name,
                                      &name_len, &machine) != 0) {
            fprintf(stderr, "exec_case: bad packed record %u\n", index);
            free(data);
            return 2;
        }
        if (name_len >= sizeof(label)) {
            fprintf(stderr, "exec_case: packed name too long\n");
            ppc_machine_free(&machine);
            free(data);
            return 2;
        }
        memcpy(label, name, name_len);
        label[name_len] = '\0';
        stop = ppc_run(&machine, meta.max_steps);
        printf("== case %u %s\n", index, label);
        exec_write_state(stdout, &machine, label, stop);
        ppc_machine_free(&machine);
        pos = meta.record_end;
    }
    free(data);
    return 0;
}

int main(int argc, char **argv)
{
    FILE *file;
    long length;
    char *text;
    char error[256];
    Json *doc;
    size_t count;
    size_t i;
    int batch;

    if (argc == 3 && strcmp(argv[1], "--packed") == 0) {
        return run_packed(argv[2]);
    }
    if (argc != 2) {
        fprintf(stderr, "usage: %s CASES.json\n"
                        "       %s --packed CASES.bin\n", argv[0], argv[0]);
        return 2;
    }
    file = fopen(argv[1], "rb");
    if (file == NULL) {
        fprintf(stderr, "exec_case: cannot open %s\n", argv[1]);
        return 2;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "exec_case: cannot size %s\n", argv[1]);
        fclose(file);
        return 2;
    }
    text = calloc((size_t)length + 1, 1);
    if (text == NULL
            || ((size_t)length != 0
                && fread(text, 1, (size_t)length, file) != (size_t)length)) {
        fprintf(stderr, "exec_case: cannot read %s\n", argv[1]);
        free(text);
        fclose(file);
        return 2;
    }
    fclose(file);
    doc = json_parse(text, (size_t)length, error, sizeof(error));
    free(text);
    if (doc == NULL) {
        fprintf(stderr, "exec_case: JSON error: %s\n", error);
        return 2;
    }
    batch = json_type(doc) == JSON_ARRAY;
    count = batch ? json_array_size(doc) : 1;
    for (i = 0; i < count; i++) {
        const Json *item = batch ? json_array_get(doc, i) : doc;
        const char *name = json_object_string(item, "name", "case");
        run_case(item, i, name, batch);
    }
    json_free(doc);
    return 0;
}
