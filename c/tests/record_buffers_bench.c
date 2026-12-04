/* Repeated-call benchmark for the task-124 record-buffer rule path.
 *
 * One C process builds a machine with one rule and one stub, prepares the
 * rule once, then calls the handler directly in a loop with tracing off.
 * Linker --wrap counters prove the hot path allocates nothing; setup
 * allocations are reported separately.  The three scenarios cover the
 * open pointer, the payload fill (with a payload-key guard) and the parts
 * fill with a null byte; each iteration verifies the exact effects.
 *
 * Usage: record_buffers_bench open|fill-payload|fill-parts
 */
#include <errno.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "ppc_machine.h"

#define MEM_SIZE (4u << 20)
#define STATIC_BASE 0x208000u
#define GLUE_SITE 0x1500u
#define CALLER_PC 0x100u
#define RB_POINTER 0x1820u
#define B0 0x300000u
#define B1 0x300010u
#define ARG_BLOCK 0x200000u
#define KEY_DESC (ARG_BLOCK + 64u)
#define KEY_ADDR (ARG_BLOCK + 128u)
#define ITERATIONS 20000u
#define PAYLOAD_SIZE 48u
#define TAG 0x8000000000000000ULL

static size_t alloc_count;

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
    alloc_count++;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    alloc_count++;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
    alloc_count++;
    return __real_realloc(ptr, size);
}

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static long vm_hwm_kb(void)
{
    FILE *file = fopen("/proc/self/status", "r");
    char line[256];
    long value = -1;
    if (file == NULL) {
        return -1;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        if (sscanf(line, "VmHWM: %ld kB", &value) == 1) {
            break;
        }
    }
    fclose(file);
    return value;
}

static void put_be64(uint8_t *out, uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

static void reset_common(PpcMachine *machine, uint64_t pc, uint64_t lr)
{
    static const int regs[] = {0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    size_t i;
    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        machine->gpr[regs[i]] = 0;
        machine->partial[regs[i]] = 0;
    }
    machine->gpr[3] = ARG_BLOCK;
    machine->gpr[4] = 4;
    machine->gpr[5] = 0;
    machine->gpr[10] = 0;
    machine->lr = lr;
    machine->pc = pc;
    machine->cr_unknown = 0;
    machine->cr_so_unknown = 0;
    machine->xer_unknown = 0;
    machine->xer_so = 0;
    machine->xer_ov = 0;
    machine->ca = 0;
    machine->oc = 0;
    machine->ds = 0;
    machine->n_calls = 0;
    if (machine->rule_counts != NULL) {
        machine->rule_counts[0] = 0;
    }
}

static int setup_machine(PpcMachine *machine, const char *scenario)
{
    int open_only = strcmp(scenario, "open") == 0;
    int payload = strcmp(scenario, "fill-payload") == 0;
    int parts = strcmp(scenario, "fill-parts") == 0;
    PpcRule *rule;
    PpcOccurrenceList *occurrences;
    PpcStub *stub;
    PpcRecordBuffer *rb;
    size_t i;

    if (!open_only && !payload && !parts) {
        fprintf(stderr, "record_buffers_bench: unknown scenario %s\n",
                scenario);
        return -1;
    }
    memset(machine, 0, sizeof(*machine));
    ppc_machine_init(machine, MEM_SIZE);
    snprintf(machine->config, sizeof(machine->config), "bench");
    snprintf(machine->entry, sizeof(machine->entry), "TEST");
    snprintf(machine->program_name, sizeof(machine->program_name), "BENCH");
    snprintf(machine->program_kind, sizeof(machine->program_kind), "program");
    machine->static_base = STATIC_BASE;

    machine->n_rules = 1;
    machine->rules = calloc(1, sizeof(PpcRule));
    machine->n_stubs = 1;
    machine->stubs = calloc(1, sizeof(PpcStub));
    if (machine->rules == NULL || machine->stubs == NULL) {
        fprintf(stderr, "record_buffers_bench: out of memory\n");
        return -1;
    }
    rule = &machine->rules[0];
    snprintf(rule->id, sizeof(rule->id), "%s",
             open_only ? "_QRNX_OPEN" : "R1");
    snprintf(rule->key_name, sizeof(rule->key_name), "%s", rule->id);
    snprintf(rule->mode, sizeof(rule->mode), "%s",
             open_only ? "import" : "call-site");
    rule->occurrences = calloc(1, sizeof(PpcOccurrenceList));
    if (rule->occurrences == NULL) {
        fprintf(stderr, "record_buffers_bench: out of memory\n");
        return -1;
    }
    rule->n_occurrences = 1;
    occurrences = &rule->occurrences[0];
    snprintf(occurrences->config, sizeof(occurrences->config), "%s",
             machine->config);
    occurrences->count = 1;
    occurrences->items = calloc(1, sizeof(PpcInputs));
    if (occurrences->items == NULL) {
        fprintf(stderr, "record_buffers_bench: out of memory\n");
        return -1;
    }

    rule->n_record_buffers = 1;
    rule->record_buffers = calloc(1, sizeof(PpcRecordBuffer));
    if (rule->record_buffers == NULL) {
        fprintf(stderr, "record_buffers_bench: out of memory\n");
        return -1;
    }
    rb = &rule->record_buffers[0];
    rb->pointer = RB_POINTER;
    rb->prefix[0] = 0x80;
    rb->b0 = B0;
    rb->b1 = B1;
    rb->open_target.has_name = 1;
    snprintf(rb->open_target.name, sizeof(rb->open_target.name), "%s",
             rule->key_name);
    rb->open_target.has_site = 1;
    rb->open_target.site = CALLER_PC;
    rb->fill_target.has_name = 1;
    snprintf(rb->fill_target.name, sizeof(rb->fill_target.name), "%s",
             rule->key_name);
    rb->fill_target.has_site = 1;
    rb->fill_target.site = GLUE_SITE;
    snprintf(rb->fill_call_display, sizeof(rb->fill_call_display),
             "('R1', 5376)");
    if (payload) {
        rb->has_payload = 1;
        rb->payload_size = PAYLOAD_SIZE;
        rb->payload = calloc(PAYLOAD_SIZE, 1);
        if (rb->payload == NULL) {
            fprintf(stderr, "record_buffers_bench: out of memory\n");
            return -1;
        }
        for (i = 0; i < PAYLOAD_SIZE; i++) {
            rb->payload[i] = (uint8_t)(0x40 + i);
        }
        rb->has_payload_key = 1;
        rb->payload_descriptor_offset = 64;
        rb->payload_length_offset = 8;
        rb->payload_key_size = 4;
        rb->payload_key = calloc(4, 1);
        if (rb->payload_key == NULL) {
            fprintf(stderr, "record_buffers_bench: out of memory\n");
            return -1;
        }
        rb->payload_key[3] = 0x1F;
        put_be64(machine->mem + KEY_DESC, TAG);
        put_be64(machine->mem + KEY_DESC + 8, KEY_ADDR);
        put_be64(machine->mem + KEY_ADDR, 0x0000001f00000000ULL);
        put_be64(machine->mem + KEY_ADDR + 8, 0x0000000400000000ULL);
        ppc_set_tag(machine, KEY_DESC, TAG);
    } else if (parts) {
        PpcRecordPart *part;
        rb->n_parts = 2;
        rb->parts = calloc(2, sizeof(PpcRecordPart));
        if (rb->parts == NULL) {
            fprintf(stderr, "record_buffers_bench: out of memory\n");
            return -1;
        }
        part = &rb->parts[0];
        part->b1_offset = 0;
        part->width = 3;
        part->bytes = calloc(3, 1);
        part->missing = calloc(3, 1);
        if (part->bytes == NULL || part->missing == NULL) {
            fprintf(stderr, "record_buffers_bench: out of memory\n");
            return -1;
        }
        part->bytes[0] = 0x11;
        part->bytes[1] = 0x22;
        part->missing[1] = 1; /* leaves the existing byte untouched */
        part->bytes[2] = 0x33;
        part = &rb->parts[1];
        part->b1_offset = 8;
        part->width = 1;
        part->bytes = calloc(1, 1);
        part->missing = calloc(1, 1);
        if (part->bytes == NULL || part->missing == NULL) {
            fprintf(stderr, "record_buffers_bench: out of memory\n");
            return -1;
        }
        part->bytes[0] = 0x44;
        memset(machine->mem + B1, 0xAA, 16);
    }

    reset_common(machine, open_only ? CALLER_PC : GLUE_SITE,
                 CALLER_PC + 4);
    ppc_capture_inputs(machine, GLUE_SITE, &occurrences->items[0]);
    stub = &machine->stubs[0];
    stub->kind = PPC_STUB_RECORDING_CALL;
    stub->mode = ppc_stub_mode_by_name(open_only ? "import" : "site");
    stub->rule = 0;
    stub->site = GLUE_SITE;
    snprintf(stub->name, sizeof(stub->name), "%s", rule->id);
    return 0;
}

static int verify(PpcMachine *machine, const char *scenario)
{
    uint8_t expect[16];
    const PpcRecordBuffer *rb = &machine->rules[0].record_buffers[0];
    if (strcmp(scenario, "open") == 0) {
        memcpy(expect, rb->prefix, 8);
        put_be64(expect + 8, rb->b0);
        if (memcmp(machine->mem + STATIC_BASE + RB_POINTER, expect, 16) != 0
                || machine->mem_tags[(STATIC_BASE + RB_POINTER) >> 4]
                   != TAG) {
            fprintf(stderr, "record_buffers_bench: open pointer differs\n");
            return -1;
        }
        return 0;
    }
    memcpy(expect, rb->prefix, 8);
    put_be64(expect + 8, rb->b1);
    if (memcmp(machine->mem + B0, expect, 16) != 0
            || machine->mem_tags[B0 >> 4] != TAG) {
        fprintf(stderr, "record_buffers_bench: B0 descriptor differs\n");
        return -1;
    }
    if (strcmp(scenario, "fill-payload") == 0) {
        if (memcmp(machine->mem + B1, rb->payload, PAYLOAD_SIZE) != 0) {
            fprintf(stderr, "record_buffers_bench: payload differs\n");
            return -1;
        }
    } else {
        if (machine->mem[B1] != 0x11 || machine->mem[B1 + 1] != 0xAA
                || machine->mem[B1 + 2] != 0x33
                || machine->mem[B1 + 8] != 0x44) {
            fprintf(stderr, "record_buffers_bench: parts differ\n");
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    PpcMachine machine;
    char error[256];
    const char *scenario;
    size_t i;
    size_t before;
    size_t setup_allocations;
    double started;
    double elapsed;
    struct rusage usage;

    if (argc != 2) {
        fprintf(stderr, "usage: %s scenario\n", argv[0]);
        return 2;
    }
    scenario = argv[1];
    if (setup_machine(&machine, scenario) != 0) {
        return 2;
    }
    if (ppc_rules_prepare(&machine, error, sizeof(error)) != 0) {
        fprintf(stderr, "record_buffers_bench: prepare: %s\n", error);
        return 1;
    }
    setup_allocations = alloc_count;
    if (setjmp(machine.jump) != 0) {
        fprintf(stderr, "record_buffers_bench: stop %d: %s\n",
                machine.stop_kind, machine.stop_msg);
        return 1;
    }
    before = alloc_count;
    started = now_seconds();
    for (i = 0; i < ITERATIONS; i++) {
        reset_common(&machine,
                     strcmp(scenario, "open") == 0 ? CALLER_PC : GLUE_SITE,
                     CALLER_PC + 4);
        ppc_run_stub(&machine, &machine.stubs[0]);
        if (machine.n_calls != 1
                || machine.calls[0].args[0].kind != PPC_ARG_NUMBER) {
            fprintf(stderr, "record_buffers_bench: call event missing\n");
            return 1;
        }
        if (verify(&machine, scenario) != 0) {
            return 1;
        }
    }
    elapsed = now_seconds() - started;
    if (alloc_count != before) {
        fprintf(stderr, "record_buffers_bench: %zu allocations in the hot "
                "loop\n", alloc_count - before);
        return 1;
    }
    memset(&usage, 0, sizeof(usage));
    while (getrusage(RUSAGE_SELF, &usage) != 0) {
        if (errno != EINTR) {
            usage.ru_maxrss = -1;
            break;
        }
    }
    printf("scenario=%s iterations=%u seconds=%.6f ns_per_call=%.1f "
           "setup_allocations=%zu hot_allocations=%zu peak_rss_kb=%ld "
           "ru_maxrss_kb=%ld\n", scenario, ITERATIONS, elapsed,
           elapsed * 1e9 / (double)ITERATIONS, setup_allocations,
           alloc_count - before, vm_hwm_kb(), usage.ru_maxrss);
    ppc_machine_free(&machine);
    return 0;
}
