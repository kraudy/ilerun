/* Repeated-call benchmark for the task-121 structured-return and call-site
 * recording rules.
 *
 * One C process builds a machine with one rule and one stub, prepares the
 * rule once, then calls the handler directly in a loop with tracing off.
 * Linker --wrap counters prove the hot path allocates nothing; setup
 * allocations are reported separately.  The return representation is built
 * directly (the parser is exercised by the frozen stub-case suite and the
 * negative fixtures), so this file measures only the runner.
 *
 * Usage: structured_rules_bench returns-buffer|returns-register|call-site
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
#define CALLER_PC 0x104u
#define DESC 0x3000u
#define DEST 0x2000u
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
    static const int regs[] = {0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14};
    size_t i;
    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        machine->gpr[regs[i]] = 0;
        machine->partial[regs[i]] = 0;
    }
    machine->gpr[3] = DESC;
    machine->gpr[4] = 0x3100;
    machine->gpr[5] = 0x3200;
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
    PpcRule *rule;
    PpcOccurrenceList *occurrences;
    PpcStub *stub;
    const char *mode = "import";
    int buffer = strcmp(scenario, "returns-buffer") == 0;
    int register_return = strcmp(scenario, "returns-register") == 0;
    int site = strcmp(scenario, "call-site") == 0;
    size_t i;

    if (!buffer && !register_return && !site) {
        fprintf(stderr, "structured_rules_bench: unknown scenario %s\n",
                scenario);
        return -1;
    }
    memset(machine, 0, sizeof(*machine));
    ppc_machine_init(machine, MEM_SIZE);
    snprintf(machine->config, sizeof(machine->config), "bench");
    snprintf(machine->entry, sizeof(machine->entry), "TEST");
    snprintf(machine->program_name, sizeof(machine->program_name), "TEST");
    snprintf(machine->program_kind, sizeof(machine->program_kind), "program");
    machine->static_base = STATIC_BASE;
    if (site) {
        mode = "site";
    }
    machine->n_rules = 1;
    machine->rules = calloc(1, sizeof(PpcRule));
    machine->n_stubs = 1;
    machine->stubs = calloc(1, sizeof(PpcStub));
    if (machine->rules == NULL || machine->stubs == NULL) {
        fprintf(stderr, "structured_rules_bench: out of memory\n");
        return -1;
    }
    rule = &machine->rules[0];
    snprintf(rule->id, sizeof(rule->id), "%s", "R1");
    snprintf(rule->mode, sizeof(rule->mode), "%s",
             site ? "call-site" : "import");
    rule->response = calloc(4, sizeof(PpcRuleResponse));
    if (rule->response == NULL) {
        fprintf(stderr, "structured_rules_bench: out of memory\n");
        return -1;
    }
    rule->n_response = 4;
    for (i = 0; i < rule->n_response; i++) {
        rule->response[i].addr = STATIC_BASE + 0x20 + i;
        rule->response[i].value = (uint8_t)(0x40 + i);
    }
    rule->occurrences = calloc(1, sizeof(PpcOccurrenceList));
    if (rule->occurrences == NULL) {
        fprintf(stderr, "structured_rules_bench: out of memory\n");
        return -1;
    }
    rule->n_occurrences = 1;
    occurrences = &rule->occurrences[0];
    snprintf(occurrences->config, sizeof(occurrences->config), "%s",
             machine->config);
    occurrences->count = 1;
    occurrences->items = calloc(1, sizeof(PpcInputs));
    if (occurrences->items == NULL) {
        fprintf(stderr, "structured_rules_bench: out of memory\n");
        return -1;
    }
    if (buffer) {
        rule->returns.kind = PPC_RETURN_KIND_BUFFER;
        rule->returns.size = 8;
        rule->returns.payload = calloc(8, 1);
        rule->returns.missing = calloc(8, 1);
        if (rule->returns.payload == NULL || rule->returns.missing == NULL) {
            fprintf(stderr, "structured_rules_bench: out of memory\n");
            return -1;
        }
        for (i = 0; i < 8; i++) {
            rule->returns.payload[i] = (uint8_t)(0x11 + i);
        }
    } else if (register_return) {
        rule->returns.kind = PPC_RETURN_KIND_REGISTER;
        rule->returns.reg = 3;
        rule->returns.size = 4;
        rule->returns.payload = calloc(4, 1);
        rule->returns.missing = calloc(4, 1);
        if (rule->returns.payload == NULL || rule->returns.missing == NULL) {
            fprintf(stderr, "structured_rules_bench: out of memory\n");
            return -1;
        }
        for (i = 0; i < 4; i++) {
            rule->returns.payload[i] = (uint8_t)(0x80 + i);
        }
    }
    /* The descriptor block is a valid tagged pointer to DEST. */
    put_be64(machine->mem + DESC + 16, 0x8000000000000000ULL);
    put_be64(machine->mem + DESC + 24, DEST);
    ppc_set_tag(machine, DESC + 16, 0x8000000000000000ULL);
    memset(machine->mem + DEST, 'A', 8);
    reset_common(machine, site ? GLUE_SITE : CALLER_PC, CALLER_PC);
    ppc_capture_inputs(machine, site ? GLUE_SITE : GLUE_SITE,
                       &occurrences->items[0]);
    stub = &machine->stubs[0];
    stub->kind = PPC_STUB_RECORDING_CALL;
    stub->mode = ppc_stub_mode_by_name(mode);
    stub->rule = 0;
    stub->site = GLUE_SITE;
    snprintf(stub->name, sizeof(stub->name), "%s", "R1");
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
    uint64_t expected_applied;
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
        fprintf(stderr, "structured_rules_bench: prepare: %s\n", error);
        return 1;
    }
    setup_allocations = alloc_count;
    if (setjmp(machine.jump) != 0) {
        fprintf(stderr, "structured_rules_bench: stop %d: %s\n",
                machine.stop_kind, machine.stop_msg);
        return 1;
    }
    expected_applied = 4;
    before = alloc_count;
    started = now_seconds();
    for (i = 0; i < ITERATIONS; i++) {
        uint64_t applied;
        reset_common(&machine,
                     strcmp(scenario, "call-site") == 0
                         ? GLUE_SITE : CALLER_PC,
                     CALLER_PC);
        ppc_run_stub(&machine, &machine.stubs[0]);
        if (machine.n_calls != 1
                || machine.calls[0].args[0].kind != PPC_ARG_NUMBER) {
            fprintf(stderr, "structured_rules_bench: call event missing\n");
            return 1;
        }
        applied = machine.calls[0].args[0].value.number;
        if (applied != expected_applied) {
            fprintf(stderr, "structured_rules_bench: applied %llu != %llu\n",
                    (unsigned long long)applied,
                    (unsigned long long)expected_applied);
            return 1;
        }
        if (strcmp(scenario, "call-site") == 0) {
            if (machine.pc != GLUE_SITE + 4
                    || machine.lr != GLUE_SITE + 4) {
                fprintf(stderr, "structured_rules_bench: site pc/lr differ\n");
                return 1;
            }
        } else if (machine.pc != CALLER_PC) {
            fprintf(stderr, "structured_rules_bench: return pc differs\n");
            return 1;
        }
        if (strcmp(scenario, "returns-register") == 0
                && (machine.gpr[3] != 0x80818283ULL
                    || machine.partial[3] != 0)) {
            fprintf(stderr, "structured_rules_bench: register return differs\n");
            return 1;
        }
        if (strcmp(scenario, "returns-buffer") == 0
                && memcmp(machine.mem + DEST, "\x11\x12\x13\x14\x15\x16\x17"
                          "\x18", 8) != 0) {
            fprintf(stderr, "structured_rules_bench: buffer return differs\n");
            return 1;
        }
    }
    elapsed = now_seconds() - started;
    if (alloc_count != before) {
        fprintf(stderr, "structured_rules_bench: %zu allocations in the hot "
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
