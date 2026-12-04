/* Same-count / wrong-location proof for the image adapter (task 89).
 *
 * The machine is built from a synthetic view whose unknown-tag, opaque and
 * protected sets are non-trivial.  Each mutation moves one member to a
 * different location while leaving the cached count unchanged, so a
 * count-only verifier would still accept it.  ibmi_machine_matches_image()
 * must reject every such mutation.  Test/support code only.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ibmi_adapter.h"
#include "ppc_sha256.h"

#define MEM_SIZE 256
#define N_BLOCKS (MEM_SIZE / 16)

static uint8_t mem[MEM_SIZE];
static uint8_t unknown[MEM_SIZE];
static uint64_t gpr[32];
static const IbmiImageTag tags[] = {
    {0x10, 0x8000000000000001ull},
    {0x30, 0x8000000000000002ull},
};
static const uint64_t unknown_tag_blocks[] = {0x40, 0x70};
static const IbmiImageRange protected[] = {
    {32, 48},
    {64, 68},
};
static const uint64_t opaque_blocks[] = {0x20, 0x60};
static const IbmiImageConstant constants[] = {
    {0x1234, 0x5678, 0},
};
static const char object_sha256[] =
    "0000000000000000000000000000000000000000000000000000000000000000";

static IbmiImageView view;

static void init_view(void)
{
    size_t i;
    for (i = 0; i < MEM_SIZE; i++) {
        mem[i] = (uint8_t)(i * 7 + 1);
    }
    memset(unknown, 0, sizeof(unknown));
    unknown[7] = 1;
    memset(gpr, 0, sizeof(gpr));
    gpr[5] = 0x1234567890abcdefull;

    memset(&view, 0, sizeof(view));
    view.mem = mem;
    view.mem_size = MEM_SIZE;
    view.unknown = unknown;
    sha256_hex(mem, MEM_SIZE, view.mem_sha256);
    view.tags = tags;
    view.n_tags = sizeof(tags) / sizeof(tags[0]);
    view.unknown_tag_blocks = unknown_tag_blocks;
    view.n_unknown_tags = sizeof(unknown_tag_blocks)
                          / sizeof(unknown_tag_blocks[0]);
    view.protected = protected;
    view.n_protected = sizeof(protected) / sizeof(protected[0]);
    view.opaque_blocks = opaque_blocks;
    view.n_opaque = sizeof(opaque_blocks) / sizeof(opaque_blocks[0]);
    view.static_base = 0x1000;
    view.static_page_end = 0x1100;
    view.entry_pc = 0x1000;
    view.code_base = 0x2000;
    view.pep = 0;
    view.gpr = gpr;
    view.lr = 0;
    view.ctr = 0;
    view.cr_unknown_mask = 0x0f;
    view.cr_so_unknown_mask = 0x10;
    view.xer_unknown_mask = 1u << 0;
    view.xer_unmodelled_mask = (1u << 2) | (1u << 8);
    view.constants = constants;
    view.n_constants = sizeof(constants) / sizeof(constants[0]);
    view.tag_reg_known = 1;
    view.tag_reg = 0x42;
    view.program_name = "prog";
    view.program_kind = "program";
    view.object_sha256 = object_sha256;
}

typedef struct {
    const char *name;
    void (*apply)(PpcMachine *machine);
} SetMutation;

static void move_unknown_tag(PpcMachine *machine)
{
    machine->unknown_tags[0x40 / 16] = 0;
    machine->unknown_tags[0x50 / 16] = 1;
}

static void move_opaque_block(PpcMachine *machine)
{
    machine->opaque[0x20 / 16] = 0;
    machine->opaque[0x30 / 16] = 1;
}

static void move_protected_byte(PpcMachine *machine)
{
    ppc_bitset_clear(&machine->prot, 32);
    ppc_bitset_set(&machine->prot, 48);
}

static void move_unknown_byte(PpcMachine *machine)
{
    ppc_mem_unknown_clear(machine, 7);
    ppc_mem_unknown_add(machine, 8);
}

static const SetMutation mutations[] = {
    {"unknown-tag-set", move_unknown_tag},
    {"opaque-set", move_opaque_block},
    {"protected-set", move_protected_byte},
    {"unknown-memory", move_unknown_byte},
};

static int build_owner(IbmiMachineOwner *owner, char *err, size_t err_len)
{
    memset(owner, 0, sizeof(*owner));
    return ibmi_machine_from_image(owner, &view, err, err_len);
}

int main(void)
{
    IbmiMachineOwner owner;
    char err[512];
    size_t i;
    int ok = 1;

    init_view();
    if (build_owner(&owner, err, sizeof(err)) != 0) {
        printf("adapter-sets baseline: FAIL: %s\n", err);
        return 1;
    }
    if (ibmi_machine_matches_image(&owner, &view, err, sizeof(err)) != 0) {
        printf("adapter-sets baseline: FAIL: %s\n", err);
        ok = 0;
    } else {
        printf("adapter-sets baseline: PASS: exact sets accepted\n");
    }
    ibmi_machine_cleanup(&owner);

    for (i = 0; i < sizeof(mutations) / sizeof(mutations[0]); i++) {
        const SetMutation *mutation = &mutations[i];
        if (build_owner(&owner, err, sizeof(err)) != 0) {
            printf("adapter-sets %s: FAIL: build: %s\n", mutation->name,
                   err);
            ok = 0;
            continue;
        }
        /* Keep the cached count intact: only the location changes. */
        mutation->apply(&owner.machine);
        if (ibmi_machine_matches_image(&owner, &view, err, sizeof(err))
                == 0) {
            printf("adapter-sets %s: FAIL: same-count mutation accepted\n",
                   mutation->name);
            ok = 0;
        } else {
            printf("adapter-sets %s: PASS: rejected %s\n", mutation->name,
                   err);
        }
        ibmi_machine_cleanup(&owner);
    }

    printf("adapter-sets: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
