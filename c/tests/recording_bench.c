/* Repeated-call benchmark for the precomputed recording-rule path.
 *
 * One C process builds a machine with a single rule whose response matches
 * LOG100's exported sizes, prepares it once, then calls the stub handler in
 * a loop.  Allocations inside the loop are counted with linker --wrap, so
 * the report separates setup from the hot path; the Python differential
 * harness is not part of this measurement.
 *
 * Usage: recording_bench import-open|import-close|scv-431c|scv-445c
 *        recording_bench opaque-mi
 *
 * ``opaque-mi`` is the ORD900 handler's repeated-call check: it restores
 * only the bytes/unknown bits the handler touches and requires zero
 * allocations in the loop (tracing is off here; the trace overhead is
 * measured separately by tests/ord900_bench.sh).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>

#include "ppc_machine.h"

#define MEM_SIZE (4u << 20)
#define STATIC_BASE 0x208000u
#define GLUE_SITE 0x150080u
#define SCV_SITE 0x431cu
#define CALLER_PC 0x100u
#define ITERATIONS 20000u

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

/* getrusage(RUSAGE_SELF).ru_maxrss is not reliable under this container
 * (it can be lower than the current RSS and showed a one-off 1 GB value),
 * so the report reads the kernel's per-process high-water mark. */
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

static void make_window(PpcInputWindow *window, int reg, uint64_t base)
{
    memset(window, 0, sizeof(*window));
    window->reg = reg;
    window->base = base;
    window->size = 32;
}

static void make_input(PpcInputs *out, uint64_t site)
{
    static const int regs[] = {3, 4, 5, 10};
    static const uint64_t values[] = {0x1000, 0x2000, 0x3000, 0};
    size_t i;
    memset(out, 0, sizeof(*out));
    out->site = site;
    out->lr = CALLER_PC + 4;
    out->n_regs = 4;
    for (i = 0; i < 4; i++) {
        out->regs[i].reg = regs[i];
        out->regs[i].value.value = values[i];
        out->regs[i].value.mask = 0;
    }
    out->n_windows = 3;
    for (i = 0; i < 3; i++) {
        make_window(&out->windows[i], (int)(3 + i), values[i]);
    }
}

static int setup(PpcMachine *machine, size_t response,
                 size_t skip, size_t unknown, int scv)
{
    PpcRule *rule;
    PpcOccurrenceList *occurrences;
    PpcStub *stub;
    PpcOffsetList *skip_list;
    PpcOffsetList *unknown_list;
    size_t i;

    memset(machine, 0, sizeof(*machine));
    ppc_machine_init(machine, MEM_SIZE);
    snprintf(machine->config, sizeof(machine->config), "log100-PEP");
    machine->static_base = STATIC_BASE;
    machine->n_rules = 1;
    machine->rules = calloc(1, sizeof(PpcRule));
    machine->n_stubs = 1;
    machine->stubs = calloc(1, sizeof(PpcStub));
    if (machine->rules == NULL || machine->stubs == NULL) {
        fprintf(stderr, "recording_bench: out of memory\n");
        return -1;
    }
    rule = &machine->rules[0];
    snprintf(rule->id, sizeof(rule->id), "%s",
             scv ? "scv@0x431c" : "_QRNX_OPEN");
    snprintf(rule->mode, sizeof(rule->mode), "%s",
             scv ? "scv-site" : "import");
    rule->response = calloc(response, sizeof(PpcRuleResponse));
    if (rule->response == NULL) {
        fprintf(stderr, "recording_bench: out of memory\n");
        return -1;
    }
    rule->n_response = response;
    for (i = 0; i < response; i++) {
        rule->response[i].addr = STATIC_BASE + i;
        rule->response[i].value = (uint8_t)(i * 7u + 3u);
    }
    rule->skip_by_config = calloc(1, sizeof(PpcOffsetList));
    rule->unknown_by_config = calloc(1, sizeof(PpcOffsetList));
    if (rule->skip_by_config == NULL || rule->unknown_by_config == NULL) {
        fprintf(stderr, "recording_bench: out of memory\n");
        return -1;
    }
    rule->n_skip_by_config = 1;
    rule->n_unknown_by_config = 1;
    skip_list = &rule->skip_by_config[0];
    unknown_list = &rule->unknown_by_config[0];
    snprintf(skip_list->config, sizeof(skip_list->config), "%s",
             machine->config);
    snprintf(unknown_list->config, sizeof(unknown_list->config), "%s",
             machine->config);
    skip_list->count = skip;
    skip_list->items = calloc(skip ? skip : 1, sizeof(uint64_t));
    unknown_list->count = unknown;
    unknown_list->items = calloc(unknown ? unknown : 1, sizeof(uint64_t));
    if (skip_list->items == NULL || unknown_list->items == NULL) {
        fprintf(stderr, "recording_bench: out of memory\n");
        return -1;
    }
    for (i = 0; i < skip; i++) {
        skip_list->items[i] = STATIC_BASE + (i * 37u) % response;
    }
    for (i = 0; i < unknown; i++) {
        unknown_list->items[i] = STATIC_BASE + response + i;
    }
    rule->occurrences = calloc(1, sizeof(PpcOccurrenceList));
    if (rule->occurrences == NULL) {
        fprintf(stderr, "recording_bench: out of memory\n");
        return -1;
    }
    rule->n_occurrences = 1;
    occurrences = &rule->occurrences[0];
    snprintf(occurrences->config, sizeof(occurrences->config), "%s",
             machine->config);
    occurrences->count = 1;
    occurrences->items = calloc(1, sizeof(PpcInputs));
    if (occurrences->items == NULL) {
        fprintf(stderr, "recording_bench: out of memory\n");
        return -1;
    }
    make_input(&occurrences->items[0], scv ? SCV_SITE : GLUE_SITE);

    stub = &machine->stubs[0];
    stub->kind = scv ? PPC_STUB_RECORDING_SCV : PPC_STUB_RECORDING_CALL;
    stub->mode = ppc_stub_mode_by_name(scv ? "scv-site" : "import");
    stub->rule = 0;
    stub->site = scv ? SCV_SITE : GLUE_SITE;
    snprintf(stub->name, sizeof(stub->name), "%s",
             scv ? "scv@0x431c" : "_QRNX_OPEN");
    return 0;
}

/* opaque-mi-scv has no response plan: the block at r3 holds two stack-quad
 * addresses and each mark is 32 bytes.  The loop reuses one machine and
 * restores only the bytes and unknown/tag bits that the handler touches. */
#define OPAQUE_BLOCK 0x200u
#define OPAQUE_QUAD1 0x240u
#define OPAQUE_QUAD2 0x260u
#define OPAQUE_TARGET1 0x280u
#define OPAQUE_TARGET2 0x2c0u
#define OPAQUE_SITE 0x464cu
#define OPAQUE_LR 0x43fcu

static void put_be64(uint8_t *out, uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

static void reset_range(PpcMachine *machine, uint64_t start, size_t size)
{
    size_t i;
    for (i = 0; i < size; i++) {
        ppc_mem_unknown_clear(machine, start + i);
    }
}

static void reset_unknown_tags(PpcMachine *machine, uint64_t start,
                               size_t size)
{
    uint64_t block;
    for (block = start & ~0xfull; block < start + size; block += 16) {
        size_t index = (size_t)(block >> 4);
        if (index < machine->n_blocks && machine->unknown_tags[index]) {
            machine->unknown_tags[index] = 0;
            machine->unknown_tags_count--;
        }
    }
}

static void reset_opaque_mi(PpcMachine *machine)
{
    static const int regs[] = {0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    size_t i;
    memset(machine->mem + OPAQUE_BLOCK, 0, 32);
    memset(machine->mem + OPAQUE_TARGET1, 0, 32);
    memset(machine->mem + OPAQUE_TARGET2, 0, 32);
    put_be64(machine->mem + OPAQUE_BLOCK + 8, OPAQUE_QUAD1);
    put_be64(machine->mem + OPAQUE_BLOCK + 16, OPAQUE_QUAD2);
    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        machine->gpr[regs[i]] = 0;
        machine->partial[regs[i]] = 0;
    }
    machine->gpr[3] = OPAQUE_BLOCK;
    machine->lr = OPAQUE_LR;
    machine->pc = OPAQUE_SITE;
    machine->n_calls = 0;
    reset_range(machine, OPAQUE_BLOCK, 24);
    reset_range(machine, OPAQUE_TARGET1, 32);
    reset_range(machine, OPAQUE_TARGET2, 32);
    reset_unknown_tags(machine, OPAQUE_BLOCK, 24);
    reset_unknown_tags(machine, OPAQUE_TARGET1, 32);
    reset_unknown_tags(machine, OPAQUE_TARGET2, 32);
}

static int bench_opaque_mi(void)
{
    PpcMachine machine;
    PpcStub *stub;
    size_t i;
    size_t before;
    double started;
    double elapsed;

    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, MEM_SIZE);
    machine.mem[OPAQUE_QUAD1] = 0x80;
    put_be64(machine.mem + OPAQUE_QUAD1 + 8, OPAQUE_TARGET1);
    machine.mem[OPAQUE_QUAD2] = 0x80;
    put_be64(machine.mem + OPAQUE_QUAD2 + 8, OPAQUE_TARGET2);
    machine.n_stubs = 1;
    machine.stubs = calloc(1, sizeof(PpcStub));
    if (machine.stubs == NULL) {
        fprintf(stderr, "recording_bench: out of memory\n");
        return 1;
    }
    stub = &machine.stubs[0];
    stub->kind = PPC_STUB_OPAQUE_MI;
    stub->rule = -1;
    stub->site = OPAQUE_SITE;
    snprintf(stub->name, sizeof(stub->name), "%s", "scv_mi");
    reset_opaque_mi(&machine);
    before = alloc_count;
    started = now_seconds();
    for (i = 0; i < ITERATIONS; i++) {
        reset_opaque_mi(&machine);
        ppc_run_stub(&machine, stub);
        if (machine.n_calls != 1
                || strcmp(machine.calls[0].name, "scv_mi") != 0
                || machine.calls[0].n_args != 1
                || machine.calls[0].args[0].kind != PPC_ARG_NUMBER
                || machine.calls[0].args[0].value.number != OPAQUE_BLOCK) {
            fprintf(stderr, "recording_bench: opaque call event differs\n");
            return 1;
        }
        if (machine.pc != OPAQUE_SITE + 4 || machine.lr != OPAQUE_LR) {
            fprintf(stderr, "recording_bench: opaque pc/lr differ\n");
            return 1;
        }
    }
    elapsed = now_seconds() - started;
    if (alloc_count != before) {
        fprintf(stderr, "recording_bench: %zu allocations in the "
                "opaque-mi loop\n", alloc_count - before);
        return 1;
    }
    printf("scenario=opaque-mi block=0x%x iterations=%zu seconds=%.6f "
           "ns_per_call=%.1f hot_allocations=%zu peak_rss_kb=%ld "
           "lr=0x%llx pc=0x%llx\n", OPAQUE_BLOCK, (size_t)ITERATIONS,
           elapsed, elapsed * 1e9 / (double)ITERATIONS, alloc_count - before,
           vm_hwm_kb(), (unsigned long long)OPAQUE_LR,
           (unsigned long long)machine.pc);
    ppc_machine_free(&machine);
    return 0;
}

static int reset(PpcMachine *machine)
{
    static const int regs[] = {0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    size_t i;
    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        machine->gpr[regs[i]] = 0;
        machine->partial[regs[i]] = 0;
    }
    machine->gpr[3] = 0x1000;
    machine->gpr[4] = 0x2000;
    machine->gpr[5] = 0x3000;
    machine->gpr[10] = 0;
    machine->lr = CALLER_PC + 4;
    machine->pc = 0;
    machine->cr_unknown = 0;
    machine->cr_so_unknown = 0;
    machine->xer_unknown = 0;
    machine->xer_so = 0;
    machine->xer_ov = 0;
    machine->ca = 0;
    machine->oc = 0;
    machine->ds = 0;
    machine->n_calls = 0;
    machine->rule_counts[0] = 0;
    return 0;
}

int main(int argc, char **argv)
{
    PpcMachine machine;
    char error[256];
    const char *name;
    size_t response;
    size_t skip;
    size_t unknown;
    int scv;
    size_t i;
    size_t before;
    size_t setup_allocations;
    size_t applied = 0;
    uint64_t expected_applied;
    double started;
    double elapsed;
    struct rusage usage;

    if (argc != 2) {
        fprintf(stderr, "usage: %s scenario\n", argv[0]);
        return 2;
    }
    name = argv[1];
    if (strcmp(name, "opaque-mi") == 0) {
        return bench_opaque_mi();
    }
    if (strcmp(name, "import-open") == 0) {
        response = 3963;
        skip = 89;
        unknown = 0;
        scv = 0;
    } else if (strcmp(name, "import-close") == 0) {
        response = 1054;
        skip = 12;
        unknown = 12;
        scv = 0;
    } else if (strcmp(name, "scv-431c") == 0) {
        response = 164;
        skip = 0;
        unknown = 0;
        scv = 1;
    } else if (strcmp(name, "scv-445c") == 0) {
        response = 144;
        skip = 0;
        unknown = 0;
        scv = 1;
    } else {
        fprintf(stderr, "recording_bench: unknown scenario %s\n", name);
        return 2;
    }
    if (setup(&machine, response, skip, unknown, scv) != 0) {
        return 1;
    }
    if (ppc_rules_prepare(&machine, error, sizeof(error)) != 0) {
        fprintf(stderr, "recording_bench: prepare: %s\n", error);
        return 1;
    }
    setup_allocations = alloc_count;
    machine.pc = machine.stubs[0].site;
    machine.stop_kind = 0;
    machine.stop_msg[0] = '\0';
    if (setjmp(machine.jump) != 0) {
        fprintf(stderr, "recording_bench: stop %d: %s\n",
                machine.stop_kind, machine.stop_msg);
        return 1;
    }
    expected_applied = response - skip;
    reset(&machine);
    before = alloc_count;
    started = now_seconds();
    for (i = 0; i < ITERATIONS; i++) {
        reset(&machine);
        machine.pc = machine.stubs[0].site;
        ppc_run_stub(&machine, &machine.stubs[0]);
        if (machine.n_calls != 1) {
            fprintf(stderr, "recording_bench: call event missing\n");
            return 1;
        }
        applied = machine.calls[0].args[0].value.number;
        if (machine.calls[0].args[0].kind != PPC_ARG_NUMBER
                || applied != expected_applied) {
            fprintf(stderr, "recording_bench: applied %llu != %llu\n",
                    (unsigned long long)applied,
                    (unsigned long long)expected_applied);
            return 1;
        }
    }
    elapsed = now_seconds() - started;
    if (alloc_count != before) {
        fprintf(stderr, "recording_bench: %zu allocations in the hot loop\n",
                alloc_count - before);
        return 1;
    }
    memset(&usage, 0, sizeof(usage));
    while (getrusage(RUSAGE_SELF, &usage) != 0) {
        if (errno != EINTR) {
            usage.ru_maxrss = -1;
            break;
        }
    }
    printf("scenario=%s response=%zu skip=%zu unknown=%zu "
           "iterations=%zu seconds=%.6f ns_per_call=%.1f "
           "setup_allocations=%zu hot_allocations=%zu "
           "peak_rss_kb=%ld ru_maxrss_kb=%ld applied=%llu\n",
           name, response, skip, unknown, (size_t)ITERATIONS, elapsed,
           elapsed * 1e9 / (double)ITERATIONS, setup_allocations,
           alloc_count - before, vm_hwm_kb(), usage.ru_maxrss,
           (unsigned long long)applied);
    ppc_machine_free(&machine);
    return 0;
}
