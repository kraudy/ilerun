/* Microbenchmark for the conversion and DSPLY stub handlers.
 *
 * Runs ppc_step at a stub site in a preallocated machine and reports wall
 * seconds and peak RSS (getrusage) for each handler.  No JSON, no fixture,
 * no per-iteration process work; this is the runtime path the handlers add
 * to ppcrun.  Test/support code only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <time.h>

#include "ppc_machine.h"

#define SITE 0x40
#define LR 0x50

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static long peak_rss_kb(void)
{
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return -1;
    }
    return usage.ru_maxrss;
}

static void install_stub(PpcMachine *machine, PpcStubKind kind,
                         const char *name, uint32_t word)
{
    machine->n_stubs = 1;
    machine->stubs = calloc(1, sizeof(PpcStub));
    if (machine->stubs == NULL) {
        fprintf(stderr, "stub_bench: out of memory\n");
        exit(2);
    }
    machine->stubs[0].site = SITE;
    snprintf(machine->stubs[0].name, sizeof(machine->stubs[0].name), "%s",
             name);
    machine->stubs[0].kind = (int)kind;
    machine->stubs[0].word = word;
}

static void put_quad(PpcMachine *machine, uint64_t addr, uint64_t target)
{
    size_t i;
    machine->mem[addr] = 0x80;
    for (i = 0; i < 8; i++) {
        machine->mem[addr + 8 + i] =
            (uint8_t)(target >> (56 - 8 * i));
    }
}

static void report(const char *label, uint64_t iterations, double seconds)
{
    printf("stub_bench %s iterations=%llu seconds=%.9f "
           "steps_per_second=%.0f peak_rss_kb=%ld\n", label,
           (unsigned long long)iterations, seconds,
           seconds > 0.0 ? (double)iterations / seconds : 0.0,
           peak_rss_kb());
}

static void bench_conversion(uint64_t iterations)
{
    PpcMachine machine;
    double started;
    uint64_t i;
    ppc_machine_init(&machine, 0x4000);
    install_stub(&machine, PPC_STUB_CONVERSION_HELPER,
                 "helper_0x4B8001C3", 0x4B8001C3u);
    machine.lr = LR;
    started = now_seconds();
    for (i = 0; i < iterations; i++) {
        machine.pc = SITE;
        machine.gpr[3] = i % 1000000;
        ppc_step(&machine);
    }
    report("conversion", iterations, now_seconds() - started);
    ppc_machine_free(&machine);
}

static void bench_dsply(uint64_t iterations)
{
    static const char message[] = "Sum of 5 and 7 is 12";
    PpcMachine machine;
    double started;
    uint64_t i;
    ppc_machine_init(&machine, 0x4000);
    install_stub(&machine, PPC_STUB_DSPLY, "_QRNX_DSPLY", 0);
    machine.lr = LR;
    /* block 0x100 -> message descriptor 0x200 -> text 0x400; the block's
     * +48 quad points at the response descriptor at 0x300. */
    put_quad(&machine, 0x120, 0x200);
    put_quad(&machine, 0x200, 0x400);
    put_quad(&machine, 0x130, 0x300);
    put_quad(&machine, 0x300, 0x600);
    machine.mem[0x220] = 0;
    machine.mem[0x221] = 0;
    machine.mem[0x222] = 0;
    machine.mem[0x223] = (uint8_t)sizeof(message) - 1;
    for (i = 0; i < sizeof(message) - 1; i++) {
        machine.mem[0x400 + i] = (uint8_t)message[i];
    }
    started = now_seconds();
    for (i = 0; i < iterations; i++) {
        machine.gpr[3] = 0x100;
        machine.pc = SITE;
        ppc_step(&machine);
    }
    report("dsply", iterations, now_seconds() - started);
    ppc_machine_free(&machine);
}

int main(int argc, char **argv)
{
    uint64_t iterations = 1000000;
    if (argc > 1) {
        iterations = strtoull(argv[1], NULL, 10);
    }
    printf("stub_bench sizeof(PpcCallArg)=%zu sizeof(PpcCall)=%zu "
           "sizeof(PpcMachine)=%zu\n", sizeof(PpcCallArg),
           sizeof(PpcCall), sizeof(PpcMachine));
    bench_conversion(iterations);
    bench_dsply(iterations);
    return 0;
}
