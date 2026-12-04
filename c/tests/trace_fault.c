/* Frozen trace-finalization units for task 109 (P0).
 *
 * Each case builds one small machine, runs it with the trace hooks enabled,
 * finalizes a pending fault with ppc_trace_fault(), and writes the trace.
 * The C output is compared byte-for-byte with the frozen JSON under
 * tests/golden/fault-trace/ that tests/trace_fault_units.py generated.
 *
 * Usage: trace_fault CASE OUT
 *        trace_fault --list
 *
 * The table below is the single case inventory: it drives the dispatch, the
 * expected stop/fault kind checked after every run, and the make and negative
 * loops (through --list).  A missing golden is a failure, not a skip.
 *
 * The cases cover:
 *   instruction-trap  an executed word traps;
 *   boundary-fault    a boundary stub stops with no effects;
 *   stub-effects      an opaque-init stub appends a call, writes memory,
 *                     marks unknown bytes/tags and then traps out of range;
 *   pointer-effects   a fault after a tagged pointer, protection, opaque
 *                     result, partial register and unknown byte change;
 *   success           blr to the return sentinel, one completed step;
 *   sentinel          entry at the sentinel, no step at all;
 *   step-limit        one nop, then the step limit;
 *   check-failure     ppc_trace_fault() must not emit a row for stop kind 3.
 *
 * This is test/support code, not part of the ppcrun runtime.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_machine.h"
#include "ppc_trace.h"

#define MEM_SIZE 0x1000u
#define SITE 0x100u
#define STUB_LR 0x40u

typedef enum {
    CASE_RUN = 0,
    CASE_MANUAL_POINTER,
    CASE_MANUAL_CHECK
} CaseMode;

typedef struct {
    const char *name;
    int stop_kind;
    const char *fault_type; /* NULL when the trace must not have a fault row */
    CaseMode mode;
    uint64_t max_steps;
    void (*setup)(PpcMachine *machine);
} FaultCase;

static void die(const char *message)
{
    fprintf(stderr, "trace_fault: %s\n", message);
    exit(2);
}

static void put_word(PpcMachine *machine, uint64_t addr, uint32_t word)
{
    machine->mem[addr] = (uint8_t)(word >> 24);
    machine->mem[addr + 1] = (uint8_t)(word >> 16);
    machine->mem[addr + 2] = (uint8_t)(word >> 8);
    machine->mem[addr + 3] = (uint8_t)word;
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

static void base_machine(PpcMachine *machine)
{
    ppc_machine_init(machine, MEM_SIZE);
    snprintf(machine->config, sizeof(machine->config), "fault-test");
    snprintf(machine->entry, sizeof(machine->entry), "TEST");
    snprintf(machine->program_name, sizeof(machine->program_name), "TEST");
    snprintf(machine->program_kind, sizeof(machine->program_kind), "program");
    machine->pc = SITE;
    machine->lr = STUB_LR;
    machine->ctr = 0;
    machine->xer_so = 0;
    machine->xer_ov = 0;
    machine->ca = 0;
    machine->oc = 0;
    machine->ds = 0;
    machine->fxcc = 0;
    machine->xer_41 = 0;
    machine->xer_type = 0;
    machine->xer_tag = 0;
}

static void setup_instruction_trap(PpcMachine *machine)
{
    put_word(machine, SITE, 0x00000000u);
}

static void setup_boundary_fault(PpcMachine *machine)
{
    PpcStub *stub = add_stub(machine, PPC_STUB_BOUNDARY, "boundary");
    machine->gpr[3] = 0x200;
    snprintf(stub->label, sizeof(stub->label), "%s", "test boundary");
}

static void setup_stub_effects(PpcMachine *machine)
{
    PpcStub *stub = add_stub(machine, PPC_STUB_OPAQUE_INIT, "_QRNX_INIT");
    machine->gpr[3] = 0x200;
    stub->argument_size = 8;
    stub->n_written = 2;
    stub->written = calloc(2, sizeof(uint64_t));
    if (stub->written == NULL) {
        die("out of memory");
    }
    stub->written[0] = 0x300;
    stub->written[1] = 0x1000;
    stub->init_size = 0;
    /* A nonzero byte makes the partial zero write visible in mem_writes. */
    machine->mem[0x300] = 0xFF;
}

static void setup_pointer_effects(PpcMachine *machine)
{
    put_word(machine, SITE, 0x60000000u); /* nop */
}

static void setup_success(PpcMachine *machine)
{
    /* blr to the return sentinel: one completed step, no fault. */
    machine->lr = PPC_SENTINEL;
    put_word(machine, SITE, 0x4e800020u);
}

static void setup_sentinel(PpcMachine *machine)
{
    machine->pc = PPC_SENTINEL;
}

static void setup_step_limit(PpcMachine *machine)
{
    put_word(machine, SITE, 0x60000000u); /* nop */
}

static void setup_check_failure(PpcMachine *machine)
{
    /* No ppc_run: the writer must refuse stop kind 3. */
    machine->stop_kind = 3;
    machine->halted = 0;
    machine->steps = 0;
    snprintf(machine->halt_reason, sizeof(machine->halt_reason), "%s",
             "test check failure");
    put_word(machine, SITE, 0x60000000u); /* nop */
}

static const FaultCase fault_cases[] = {
    {"instruction-trap", 1, "trap", CASE_RUN, 10, setup_instruction_trap},
    {"boundary-fault", 2, "boundary", CASE_RUN, 10, setup_boundary_fault},
    {"stub-effects", 1, "trap", CASE_RUN, 10, setup_stub_effects},
    {"pointer-effects", 1, "trap", CASE_MANUAL_POINTER, 10,
     setup_pointer_effects},
    {"success", 0, NULL, CASE_RUN, 10, setup_success},
    {"sentinel", 0, NULL, CASE_RUN, 10, setup_sentinel},
    {"step-limit", 0, NULL, CASE_RUN, 1, setup_step_limit},
    {"check-failure", 3, NULL, CASE_MANUAL_CHECK, 10, setup_check_failure}
};

_Static_assert(sizeof(fault_cases) / sizeof(fault_cases[0]) == 8,
               "fault-trace inventory must stay at the eight frozen cases");

static const FaultCase *find_case(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(fault_cases) / sizeof(fault_cases[0]); i++) {
        if (strcmp(fault_cases[i].name, name) == 0) {
            return &fault_cases[i];
        }
    }
    return NULL;
}

static void check_case(const FaultCase *fault_case, int stop,
                       int fault_written)
{
    const char *actual = stop == 1 ? "trap"
                       : stop == 2 ? "boundary" : "none";
    if (stop != fault_case->stop_kind) {
        fprintf(stderr, "trace_fault: %s stop %d, expected %d\n",
                fault_case->name, stop, fault_case->stop_kind);
        exit(2);
    }
    if (fault_case->fault_type == NULL) {
        if (fault_written) {
            fprintf(stderr, "trace_fault: %s wrote an unexpected fault row\n",
                    fault_case->name);
            exit(2);
        }
        return;
    }
    if (!fault_written) {
        fprintf(stderr, "trace_fault: %s wrote no fault row\n",
                fault_case->name);
        exit(2);
    }
    if (strcmp(actual, fault_case->fault_type) != 0) {
        fprintf(stderr, "trace_fault: %s fault %s, expected %s\n",
                fault_case->name, actual, fault_case->fault_type);
        exit(2);
    }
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
        fprintf(stderr, "trace_fault: %s\n", error);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    PpcMachine machine;
    PpcTrace trace;
    const FaultCase *fault_case;
    const char *name;
    const char *out;
    int stop;
    int fault_written = 0;

    if (argc == 2 && strcmp(argv[1], "--list") == 0) {
        size_t i;
        for (i = 0; i < sizeof(fault_cases) / sizeof(fault_cases[0]); i++) {
            printf("%s\t%d\t%s\n", fault_cases[i].name,
                   fault_cases[i].stop_kind,
                   fault_cases[i].fault_type != NULL
                   ? fault_cases[i].fault_type : "none");
        }
        return 0;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: %s CASE OUT\n", argv[0]);
        return 2;
    }
    name = argv[1];
    out = argv[2];
    fault_case = find_case(name);
    if (fault_case == NULL) {
        fprintf(stderr, "trace_fault: unknown case %s\n", name);
        return 2;
    }
    base_machine(&machine);
    fault_case->setup(&machine);

    ppc_trace_init(&trace, &machine);
    if (ppc_trace_set_schema(&trace, 1) != 0) {
        die("bad trace schema");
    }
    machine.trace_begin = trace_begin_cb;
    machine.trace_end = trace_end_cb;
    machine.trace_context = &trace;

    if (fault_case->mode == CASE_MANUAL_POINTER) {
        /* Simulate a handler that changes live state and then traps: the
         * finalizer must keep every set-based and per-value delta. */
        ppc_trace_step_begin(&trace);
        machine.gpr[3] = 0x1234;
        machine.partial[4] = 0xFF;
        {
            static const uint8_t pointer_bytes[8] = {0, 0, 0, 0, 0, 0, 0x05, 0};
            ppc_write_bytes(&machine, 0x408, pointer_bytes,
                            sizeof(pointer_bytes));
        }
        machine.guest_store = 1;
        ppc_set_tag(&machine, 0x400, 0x8000000000000000ull);
        machine.opaque[0x600 >> 4] = 1;
        machine.opaque_count++;
        ppc_mem_unknown_add(&machine, 0x700);
        snprintf(machine.halt_reason, sizeof(machine.halt_reason), "%s",
                 "trap: pointer fault");
        fault_written = ppc_trace_fault(&trace, 1);
        stop = 1;
    } else if (fault_case->mode == CASE_MANUAL_CHECK) {
        ppc_trace_step_begin(&trace);
        fault_written = ppc_trace_fault(&trace, 3);
        stop = 3;
    } else {
        stop = ppc_run(&machine, fault_case->max_steps);
        fault_written = ppc_trace_fault(&trace, stop);
    }
    check_case(fault_case, stop, fault_written);

    printf("case %s stop %d steps %llu trace_steps %llu\n", name, stop,
           (unsigned long long)machine.steps,
           (unsigned long long)trace.step_count);
    {
        int result = write_trace(&trace, out);
        ppc_trace_free(&trace);
        ppc_machine_free(&machine);
        return result;
    }
}
