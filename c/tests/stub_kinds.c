/* Frozen units for task 110 (P1/P2/P3).
 *
 * Each case builds one small machine and one stub, runs one step with the
 * trace hooks enabled, finalizes a possible fault (T109) and writes the
 * trace.  The C output is compared byte-for-byte with the frozen JSON under
 * tests/golden/stub-kinds/ that tests/stub_kinds_units.py generated.
 *
 * Usage: stub_kinds CASE OUT
 *        stub_kinds --list
 *
 * The table below is the single case inventory: it drives the dispatch, the
 * expected stop and call count, and the make and negative loops (through
 * --list).  A missing golden is a failure, not a skip.  A case that stops
 * with a check failure must also leave memory untouched: the failed handler
 * is not allowed to append a call or invalidate anything first.
 *
 * `field-table*` cases parse recording.program_field_sizes and print the
 * sorted table instead of writing a trace; the generator freezes that text
 * too.  This is test/support code, not part of the ppcrun runtime.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_json.h"
#include "ppc_machine.h"
#include "ppc_trace.h"

#define MEM_SIZE 0x1000u
#define SITE 0x100u

typedef const char *(*CaseSetup)(PpcMachine *machine);

typedef struct {
    const char *name;
    CaseSetup setup;
    int expected_stop;
} StubCase;

static void die(const char *message)
{
    fprintf(stderr, "stub_kinds: %s\n", message);
    exit(2);
}

static void put_u64(PpcMachine *machine, uint64_t addr, uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        machine->mem[addr + (uint64_t)i] =
            (uint8_t)(value >> (56 - 8 * i));
    }
}

static PpcStub *add_stub(PpcMachine *machine, int kind, const char *name)
{
    PpcStub *stub;
    machine->n_stubs = 1;
    machine->stubs = calloc(1, sizeof(PpcStub));
    if (machine->stubs == NULL) {
        die("out of memory");
    }
    stub = &machine->stubs[0];
    stub->site = SITE;
    stub->kind = kind;
    stub->rule = -1;
    snprintf(stub->name, sizeof(stub->name), "%s", name);
    return stub;
}

static void base_machine(PpcMachine *machine, uint64_t lr, uint64_t gpr3)
{
    ppc_machine_init(machine, MEM_SIZE);
    snprintf(machine->config, sizeof(machine->config), "stub-kinds");
    snprintf(machine->entry, sizeof(machine->entry), "TEST");
    snprintf(machine->program_name, sizeof(machine->program_name), "TEST");
    snprintf(machine->program_kind, sizeof(machine->program_kind), "program");
    machine->static_base = 0x800;
    machine->pc = SITE;
    machine->lr = lr;
    machine->gpr[3] = gpr3;
}

static void trace_begin_cb(void *context)
{
    ppc_trace_step_begin((PpcTrace *)context);
}

static void trace_end_cb(void *context)
{
    ppc_trace_step_end((PpcTrace *)context);
}

static int write_trace(PpcTrace *trace, const char *path)
{
    char error[256];
    if (ppc_trace_write(trace, path, "state-TEST.json",
                        error, sizeof(error)) != 0) {
        fprintf(stderr, "stub_kinds: %s\n", error);
        return 1;
    }
    return 0;
}

static int field_table_case(const char *name, const char *text)
{
    PpcMachine machine;
    Json *recording;
    char error[256];
    size_t i;
    int result = 0;

    ppc_machine_init(&machine, MEM_SIZE);
    recording = json_parse(text, strlen(text), error, sizeof(error));
    if (recording == NULL) {
        fprintf(stderr, "stub_kinds: %s\n", error);
        ppc_machine_free(&machine);
        return 1;
    }
    if (ppc_field_sizes_parse(&machine, recording, error,
                              sizeof(error)) != 0) {
        fprintf(stderr, "stub_kinds: %s\n", error);
        result = 1;
    } else if (strcmp(name, "field-table-bad") != 0) {
        for (i = 0; i < machine.n_field_sizes; i++) {
            printf("field 0x%llx %llu\n",
                   (unsigned long long)machine.field_sizes[i].offset,
                   (unsigned long long)machine.field_sizes[i].size);
        }
    }
    json_free(recording);
    ppc_machine_free(&machine);
    return result;
}

static const char *setup_boundary_helper(PpcMachine *machine)
{
    PpcStub *stub;
    base_machine(machine, 0x400, 0);
    stub = add_stub(machine, PPC_STUB_BOUNDARY_HELPER, "helper");
    stub->word = 0x4B800833;
    return NULL;
}

static const char *setup_boundary_text(PpcMachine *machine)
{
    PpcStub *stub;
    base_machine(machine, 0x400, 0);
    stub = add_stub(machine, PPC_STUB_BOUNDARY, "boundary");
    snprintf(stub->label, sizeof(stub->label), "%s", "TESTLABEL");
    return NULL;
}

static const char *setup_boundary_text_underflow(PpcMachine *machine)
{
    PpcStub *stub;
    base_machine(machine, 2, 0);
    stub = add_stub(machine, PPC_STUB_BOUNDARY, "boundary");
    snprintf(stub->label, sizeof(stub->label), "%s", "TESTLABEL");
    return NULL;
}

static const char *setup_opaque_null(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    /* block+32 = 0x220, prefix 0: an absent target. */
    return NULL;
}

static const char *setup_opaque_known_field(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x900);
    return "{\"program_field_sizes\":[{\"static_offset\":"
           "{\"type\":\"static-offset\",\"space\":"
           "\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x100\"},\"size\":8}]}";
}

static const char *setup_opaque_zero_size(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x900);
    return "{\"program_field_sizes\":[{\"static_offset\":"
           "{\"type\":\"static-offset\",\"space\":"
           "\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x100\"},\"size\":0}]}";
}

static const char *setup_opaque_zero_target(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0);
    return NULL;
}

static const char *setup_opaque_unknown_tag(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x900);
    machine->unknown_tags[0x220 >> 4] = 1;
    machine->unknown_tags_count = 1;
    return NULL;
}

static const char *setup_opaque_unknown_byte(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x900);
    ppc_mem_unknown_add(machine, 0x224);
    return NULL;
}

static const char *setup_opaque_partial_r3(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->partial[3] = 0xFF;
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x900);
    return "{\"program_field_sizes\":[{\"static_offset\":"
           "{\"type\":\"static-offset\",\"space\":"
           "\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x100\"},\"size\":4}]}";
}

static const char *setup_opaque_short_slice(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0xFDC);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0xFFC] = 0x80;
    /* block+32 = 0xFFC; the address bytes at +8 are past the image. */
    return NULL;
}

static const char *setup_opaque_field_trap(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x900);
    return "{\"program_field_sizes\":[{\"static_offset\":"
           "{\"type\":\"static-offset\",\"space\":"
           "\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x100\"},\"size\":2048}]}";
}

static const char *setup_opaque_block_trap(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0xFDA);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    /* block+32 = 0xFFA, prefix 0: null; block+64 is past the image. */
    return NULL;
}

static const char *setup_opaque_overlap(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    machine->static_base = 0x200;
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x220);
    return "{\"program_field_sizes\":[{\"static_offset\":"
           "{\"type\":\"static-offset\",\"space\":"
           "\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x20\"},\"size\":8}]}";
}

static const char *setup_opaque_out_of_image(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0xFF0);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    /* block+32 = 0x1010, past the image.  Python raises IndexError before
     * appending the call; the C port reports a check failure here. */
    return NULL;
}

static const char *setup_opaque_overflow(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, PPC_MASK64);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    /* block+32 wraps the 64-bit address space; no access may be attempted. */
    return NULL;
}

static const char *setup_field_duplicates(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x810);
    return "{\"program_field_sizes\":["
           "{\"static_offset\":{\"type\":\"static-offset\","
           "\"space\":\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x10\"},\"size\":4},"
           "{\"static_offset\":{\"type\":\"static-offset\","
           "\"space\":\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x20\"},\"size\":1},"
           "{\"static_offset\":{\"type\":\"static-offset\","
           "\"space\":\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x10\"},\"size\":8}]}";
}

static const char *setup_field_out_of_order(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x810);
    return "{\"program_field_sizes\":["
           "{\"static_offset\":{\"type\":\"static-offset\","
           "\"space\":\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x30\"},\"size\":1},"
           "{\"static_offset\":{\"type\":\"static-offset\","
           "\"space\":\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x10\"},\"size\":2},"
           "{\"static_offset\":{\"type\":\"static-offset\","
           "\"space\":\"native-reference\",\"reference_only\":true,"
           "\"value\":\"0x20\"},\"size\":4}]}";
}

static const char *setup_field_missing(PpcMachine *machine)
{
    base_machine(machine, PPC_SENTINEL, 0x200);
    add_stub(machine, PPC_STUB_OPAQUE_FILE_CALL, "_QRNX_CLOSE");
    machine->mem[0x220] = 0x80;
    put_u64(machine, 0x228, 0x810);
    return NULL;
}

static const StubCase stub_cases[] = {
    {"boundary-helper", setup_boundary_helper, 2},
    {"boundary-text", setup_boundary_text, 2},
    {"boundary-text-underflow", setup_boundary_text_underflow, 2},
    {"opaque-null", setup_opaque_null, 0},
    {"opaque-known-field", setup_opaque_known_field, 0},
    {"opaque-zero-size", setup_opaque_zero_size, 0},
    {"opaque-zero-target", setup_opaque_zero_target, 0},
    {"opaque-unknown-tag", setup_opaque_unknown_tag, 0},
    {"opaque-unknown-byte", setup_opaque_unknown_byte, 0},
    {"opaque-partial-r3", setup_opaque_partial_r3, 0},
    {"opaque-short-slice", setup_opaque_short_slice, 1},
    {"opaque-field-trap", setup_opaque_field_trap, 1},
    {"opaque-block-trap", setup_opaque_block_trap, 1},
    {"opaque-overlap", setup_opaque_overlap, 0},
    {"opaque-out-of-image", setup_opaque_out_of_image, 3},
    {"opaque-overflow", setup_opaque_overflow, 3},
    {"field-duplicates", setup_field_duplicates, 0},
    {"field-out-of-order", setup_field_out_of_order, 0},
    {"field-missing", setup_field_missing, 0}
};

_Static_assert(sizeof(stub_cases) / sizeof(stub_cases[0]) == 19,
               "stub-kind inventory must stay at the nineteen frozen cases");

static const StubCase *find_case(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(stub_cases) / sizeof(stub_cases[0]); i++) {
        if (strcmp(stub_cases[i].name, name) == 0) {
            return &stub_cases[i];
        }
    }
    return NULL;
}

static int run_stub_case(const StubCase *item, const char *out)
{
    PpcMachine machine;
    PpcTrace trace;
    const char *recording;
    uint8_t mem_before[MEM_SIZE];
    int stop;

    recording = item->setup(&machine);
    if (recording != NULL) {
        Json *doc = json_parse(recording, strlen(recording), NULL, 0);
        char error[256];
        if (doc == NULL
                || ppc_field_sizes_parse(&machine, doc, error,
                                         sizeof(error)) != 0) {
            fprintf(stderr, "stub_kinds: %s\n",
                    doc == NULL ? "bad case recording" : error);
            json_free(doc);
            ppc_machine_free(&machine);
            return 2;
        }
        json_free(doc);
    }
    memcpy(mem_before, machine.mem, MEM_SIZE);

    ppc_trace_init(&trace, &machine);
    if (ppc_trace_set_schema(&trace, 1) != 0) {
        die("bad trace schema");
    }
    machine.trace_begin = trace_begin_cb;
    machine.trace_end = trace_end_cb;
    machine.trace_context = &trace;

    stop = ppc_run(&machine, 10);
    ppc_trace_fault(&trace, stop);
    if (stop != item->expected_stop) {
        fprintf(stderr, "stub_kinds: %s stop %d, expected %d\n",
                item->name, stop, item->expected_stop);
        ppc_trace_free(&trace);
        ppc_machine_free(&machine);
        return 2;
    }
    if (stop == 3 && machine.n_calls != 0) {
        fprintf(stderr, "stub_kinds: %s appended a call before the check "
                "failure\n", item->name);
        ppc_trace_free(&trace);
        ppc_machine_free(&machine);
        return 2;
    }
    if (stop == 3 && memcmp(mem_before, machine.mem, MEM_SIZE) != 0) {
        fprintf(stderr, "stub_kinds: %s changed memory before the check "
                "failure\n", item->name);
        ppc_trace_free(&trace);
        ppc_machine_free(&machine);
        return 2;
    }

    printf("case %s stop %d steps %llu trace_steps %llu\n", item->name, stop,
           (unsigned long long)machine.steps,
           (unsigned long long)trace.step_count);
    {
        int result = write_trace(&trace, out);
        ppc_trace_free(&trace);
        ppc_machine_free(&machine);
        return result;
    }
}

int main(int argc, char **argv)
{
    const StubCase *item;
    const char *name;
    const char *out;

    if (argc == 2 && strcmp(argv[1], "--list") == 0) {
        size_t i;
        for (i = 0; i < sizeof(stub_cases) / sizeof(stub_cases[0]); i++) {
            printf("%s\n", stub_cases[i].name);
        }
        return 0;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: %s CASE OUT\n", argv[0]);
        return 2;
    }
    name = argv[1];
    out = argv[2];
    if (strcmp(name, "field-table") == 0) {
        return field_table_case(name,
            "{\"program_field_sizes\":["
            "{\"static_offset\":{\"type\":\"static-offset\",\"space\":"
            "\"native-reference\",\"reference_only\":true,"
            "\"value\":\"0x30\"},\"size\":1},"
            "{\"static_offset\":{\"type\":\"static-offset\",\"space\":"
            "\"native-reference\",\"reference_only\":true,"
            "\"value\":\"0x10\"},\"size\":4},"
            "{\"static_offset\":{\"type\":\"static-offset\",\"space\":"
            "\"native-reference\",\"reference_only\":true,"
            "\"value\":\"0x10\"},\"size\":8},"
            "{\"static_offset\":{\"type\":\"static-offset\",\"space\":"
            "\"native-reference\",\"reference_only\":true,"
            "\"value\":\"0x20\"},\"size\":2}]}");
    }
    if (strcmp(name, "field-table-bad") == 0) {
        return field_table_case(name, "{\"program_field_sizes\":{}}");
    }
    item = find_case(name);
    if (item == NULL) {
        fprintf(stderr, "stub_kinds: unknown case %s\n", name);
        return 2;
    }
    return run_stub_case(item, out);
}
