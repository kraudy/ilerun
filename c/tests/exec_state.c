/* Canonical state text for the differential harness.
 *
 * This is the exact text block exec_case has always printed.  Keeping it in
 * one test module lets the differential runner produce the initial state
 * (and its pinned SHA-256) without starting a child process.
 */
#include "exec_state.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static int compare_counter(const void *left, const void *right)
{
    const PpcCounter *a = left;
    const PpcCounter *b = right;
    return strcmp(a->name, b->name);
}

void exec_write_state(FILE *out, PpcMachine *machine, const char *name,
                      int stop)
{
    size_t i;
    int reg;
    int field;
    size_t start;
    uint64_t *addresses;
    size_t count;
    PpcCounter counters[128];

    fprintf(out, "name %s\n", name);
    fprintf(out, "stop %d\n", stop);
    fprintf(out, "halted %d\n", machine->halted ? 1 : 0);
    fprintf(out, "reason %s\n", machine->halt_reason);
    fprintf(out, "steps %llu\n", (unsigned long long)machine->steps);
    fprintf(out, "pc 0x%016llx\n", (unsigned long long)machine->pc);
    for (reg = 0; reg < 32; reg++) {
        fprintf(out, "gpr %d 0x%016llx 0x%016llx\n", reg,
                (unsigned long long)machine->gpr[reg],
                (unsigned long long)machine->partial[reg]);
    }
    fprintf(out, "lr 0x%016llx\n", (unsigned long long)machine->lr);
    fprintf(out, "ctr 0x%016llx\n", (unsigned long long)machine->ctr);
    for (field = 0; field < 8; field++) {
        fprintf(out, "cr %d %d %d %d\n", field, machine->cr[field],
                (machine->cr_unknown >> field) & 1,
                (machine->cr_so_unknown >> field) & 1);
    }
    fprintf(out, "xer %d %d %d %d %d %d %d %d %d 0x%04x\n",
            machine->xer_so, machine->xer_ov, machine->ca, machine->oc,
            machine->ds, machine->fxcc, machine->xer_41,
            machine->xer_type, machine->xer_tag, machine->xer_unknown);

    fprintf(out, "mem ");
    for (i = 0; i < machine->mem_size; i++) {
        fprintf(out, "%02x", machine->mem[i]);
    }
    fprintf(out, "\n");

    start = 0;
    while (start < machine->mem_size) {
        if (!ppc_bitset_test(&machine->unknown_mem, start)) {
            start++;
            continue;
        }
        i = start;
        while (i < machine->mem_size
                && ppc_bitset_test(&machine->unknown_mem, i)) {
            i++;
        }
        fprintf(out, "unknown %llu %llu\n", (unsigned long long)start,
                (unsigned long long)i);
        start = i;
    }
    for (i = 0; i < machine->n_blocks; i++) {
        if (machine->tag_known[i]) {
            fprintf(out, "tag %llu 0x%016llx\n",
                    (unsigned long long)i * 16,
                    (unsigned long long)machine->mem_tags[i]);
        }
    }
    for (i = 0; i < machine->n_blocks; i++) {
        if (machine->unknown_tags[i]) {
            fprintf(out, "unknown_tag %llu\n", (unsigned long long)i * 16);
        }
    }
    start = 0;
    while (start < machine->mem_size) {
        if (!ppc_bitset_test(&machine->prot, start)) {
            start++;
            continue;
        }
        i = start;
        while (i < machine->mem_size
                && ppc_bitset_test(&machine->prot, i)) {
            i++;
        }
        fprintf(out, "prot %llu %llu\n", (unsigned long long)start,
                (unsigned long long)i);
        start = i;
    }
    for (i = 0; i < machine->n_blocks; i++) {
        if (machine->opaque[i]) {
            fprintf(out, "opaque %llu\n", (unsigned long long)i * 16);
        }
    }
    count = machine->n_sysconst;
    addresses = calloc(count ? count : 1, sizeof(uint64_t));
    if (addresses == NULL) {
        fprintf(stderr, "exec_state: out of memory\n");
        exit(2);
    }
    for (i = 0; i < count; i++) {
        addresses[i] = machine->sysconst[i].address;
    }
    qsort(addresses, count, sizeof(uint64_t), compare_u64);
    for (i = 0; i < count; i++) {
        size_t j;
        for (j = 0; j < machine->n_sysconst; j++) {
            if (machine->sysconst[j].address == addresses[i]) {
                fprintf(out, "sysconst %llu 0x%016llx 0x%016llx\n",
                        (unsigned long long)addresses[i],
                        (unsigned long long)machine->sysconst[j].value,
                        (unsigned long long)machine->sysconst[j].mask);
                break;
            }
        }
    }
    free(addresses);

    fprintf(out, "guest_store %d\n", machine->guest_store ? 1 : 0);
    fprintf(out, "guest_written %llu\n",
            (unsigned long long)machine->gs_written.count);
    fprintf(out, "counters %llu %llu %llu %llu\n",
            (unsigned long long)machine->unknown_count,
            (unsigned long long)machine->load_count,
            (unsigned long long)machine->store_count,
            (unsigned long long)machine->branch_count);
    count = machine->n_opcode_counts;
    memcpy(counters, machine->opcode_counts, count * sizeof(counters[0]));
    qsort(counters, count, sizeof(counters[0]), compare_counter);
    for (i = 0; i < count; i++) {
        fprintf(out, "opcount %s %llu\n", counters[i].name,
                (unsigned long long)counters[i].count);
    }
}
