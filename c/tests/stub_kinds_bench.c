/* Repeated-call benchmark for the task-110 stub handlers.
 *
 * One process builds a machine and calls a handler directly in a loop with
 * tracing off.  Allocations inside the loop are counted with linker --wrap,
 * so setup is separated from the hot path.  The acceptance fixtures never
 * execute opaque-file-call, so this is its only repeated-call check.
 *
 * Usage: stub_kinds_bench opaque-file-call|boundary-helper|boundary
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ppc_machine.h"

#define MEM_SIZE 0x1000u
#define SITE 0x100u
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

static void put_u64(PpcMachine *machine, uint64_t addr, uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        machine->mem[addr + (uint64_t)i] =
            (uint8_t)(value >> (56 - 8 * i));
    }
}

static void clear_range(PpcMachine *machine, uint64_t start, uint64_t end)
{
    ppc_mem_unknown_clear_range(machine, start, (size_t)(end - start));
}

int main(int argc, char **argv)
{
    const char *name;
    const PpcStubKindDesc *desc;
    PpcStub stub;
    PpcMachine machine;
    uint64_t block = 0x200;
    uint64_t target = 0x900;
    volatile uint64_t boundaries = 0;
    size_t i;
    double started;
    double elapsed;

    if (argc != 2) {
        fprintf(stderr,
                "usage: %s opaque-file-call|boundary-helper|boundary\n",
                argv[0]);
        return 2;
    }
    name = argv[1];
    desc = ppc_stub_kind_by_name(name);
    if (desc == NULL) {
        fprintf(stderr, "stub_kinds_bench: unknown kind %s\n", name);
        return 2;
    }
    ppc_machine_init(&machine, MEM_SIZE);
    machine.static_base = 0x800;
    machine.pc = SITE;
    machine.lr = strcmp(name, "opaque-file-call") == 0
               ? PPC_SENTINEL : 0x400;
    memset(&stub, 0, sizeof(stub));
    stub.site = SITE;
    stub.kind = (int)desc->kind;
    stub.rule = -1;
    snprintf(stub.name, sizeof(stub.name), "%s",
             strcmp(name, "opaque-file-call") == 0 ? "_QRNX_CLOSE"
                                                   : "helper");
    if (strcmp(name, "boundary-helper") == 0) {
        stub.word = 0x4B800833;
    } else {
        snprintf(stub.label, sizeof(stub.label), "%s", "TESTLABEL");
    }
    if (strcmp(name, "opaque-file-call") == 0) {
        machine.field_sizes[0].offset = 0x100;
        machine.field_sizes[0].size = 8;
        machine.n_field_sizes = 1;
        machine.mem[0x220] = 0x80;
        put_u64(&machine, 0x228, target);
    }

    alloc_count = 0;
    started = now_seconds();
    for (i = 0; i < ITERATIONS; i++) {
        if (strcmp(name, "opaque-file-call") == 0) {
            machine.pc = SITE;
            machine.lr = PPC_SENTINEL;
            machine.gpr[3] = block;
            machine.partial[3] = 0;
            clear_range(&machine, block, block + 64);
            clear_range(&machine, target, target + 8);
            machine.unknown_mem_count = 0;
            machine.unknown_tags[block >> 4] = 0;
            machine.unknown_tags[target >> 4] = 0;
            machine.unknown_tags_count = 0;
            machine.n_calls = 0;
            desc->run(&machine, &stub);
            ppc_calls_release(&machine);
        } else {
            machine.pc = SITE;
            machine.lr = 0x400;
            machine.stop_kind = 0;
            if (setjmp(machine.jump) == 0) {
                desc->run(&machine, &stub);
            } else {
                boundaries++;
            }
        }
    }
    elapsed = now_seconds() - started;
    printf("handler %s iterations=%u alloc=%zu boundaries=%llu "
           "seconds=%.9f\n", name, ITERATIONS, alloc_count,
           (unsigned long long)boundaries, elapsed);
    ppc_machine_free(&machine);
    return 0;
}
