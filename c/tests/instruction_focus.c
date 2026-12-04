/* Task 155 fix: focused instruction cases for lwax, sradi and divdo.
 *
 * These are the three words the previous CL work executed from raw words
 * in machine.c.  They now decode in decode.c and execute on the normal
 * path; this file pins the decode text, the sradi CA/CR0/taint effects and
 * the divdo overflow result.  The words are the object bytes from
 * objects/mcontobi/ORD100C2.obj (0x2d1c lwax, 0x2d18 sradi, 0x2d24 path
 * divdo), also present in the differential object corpus.
 */
#include "ppc_decode.h"
#include "ppc_machine.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void fail(const char *what)
{
    fprintf(stderr, "instruction-focus: FAIL: %s\n", what);
    failures++;
}

static void expect_decode(uint32_t word, const char *mnemonic,
                          const char *text)
{
    PpcInsn insn;
    memset(&insn, 0, sizeof(insn));
    ppc_decode(0x10, word, &insn);
    if (strcmp(insn.mnemonic, mnemonic) != 0
            || strcmp(insn.text, text) != 0) {
        fprintf(stderr, "  0x%08x: got %s \"%s\"\n", word,
                insn.mnemonic, insn.text);
        fail("decode text differs");
    }
}

static void prepare(PpcMachine *machine, uint32_t word, uint64_t pc)
{
    uint8_t bytes[4];
    bytes[0] = (uint8_t)(word >> 24);
    bytes[1] = (uint8_t)(word >> 16);
    bytes[2] = (uint8_t)(word >> 8);
    bytes[3] = (uint8_t)word;
    ppc_write_bytes(machine, pc, bytes, sizeof(bytes));
    machine->pc = pc;
}

static int step(PpcMachine *machine)
{
    if (setjmp(machine->jump) == 0) {
        ppc_step(machine);
        return 0;
    }
    fprintf(stderr, "  trap: %s\n", machine->stop_msg);
    return -1;
}

static void test_lwax(PpcMachine *machine)
{
    expect_decode(0x7d3f32aa, "lwax", "lwax r9,r31,r6");
    ppc_write(machine, 0x2004, 4, 0xfffffff0u);
    machine->gpr[31] = 0x2000;
    machine->gpr[6] = 4;
    prepare(machine, 0x7d3f32aa, 0x1000);
    if (step(machine) != 0) {
        fail("lwax trapped");
        return;
    }
    if (machine->gpr[9] != 0xfffffffffffffff0ull) {
        fail("lwax did not sign-extend the word");
    }
    if (machine->pc != 0x1004) {
        fail("lwax pc did not advance");
    }
}

static void test_sradi(PpcMachine *machine)
{
    expect_decode(0x7d042674, "sradi", "sradi r4,r8,4");
    expect_decode(0x7d042675, "sradi.", "sradi. r4,r8,4");
    machine->gpr[8] = 0xfffffffffffffff8ull;
    machine->partial[8] = 0;
    prepare(machine, 0x7d042674, 0x1000);
    if (step(machine) != 0) {
        fail("sradi trapped");
        return;
    }
    if (machine->gpr[4] != 0xffffffffffffffffull) {
        fail("sradi result differs");
    }
    if (machine->ca != 1) {
        fail("sradi did not set CA for a negative shifted-out bit");
    }
    /* Record form: CR0 is the signed result compare. */
    machine->gpr[8] = 0xfffffffffffffff8ull;
    machine->partial[8] = 0;
    prepare(machine, 0x7d042675, 0x1000);
    if (step(machine) != 0) {
        fail("sradi. trapped");
        return;
    }
    if ((machine->cr[0] & 0x8u) == 0) {
        fail("sradi. did not record LT");
    }
    /* Taint: the shifted-out unknown bit makes CA unknown and the result
     * carries only the shifted source unknown mask. */
    machine->gpr[8] = 0x100;
    machine->partial[8] = 0x1;
    prepare(machine, 0x7d042674, 0x1000);
    if (step(machine) != 0) {
        fail("sradi taint trapped");
        return;
    }
    if (machine->ca != -1) {
        fail("sradi did not make CA unknown");
    }
    if (machine->gpr[4] != 0x10 || machine->partial[4] != 0) {
        fail("sradi taint result differs");
    }
    /* Unknown sign bit: arithmetic fill copies it into the high bits. */
    machine->gpr[8] = 0x10;
    machine->partial[8] = 1ull << 63;
    machine->ca = 0;
    prepare(machine, 0x7d042674, 0x1000);
    if (step(machine) != 0) {
        fail("sradi sign taint trapped");
        return;
    }
    if (machine->gpr[4] != 0x1
            || machine->partial[4] != 0xf800000000000000ull) {
        fail("sradi did not extend the unknown sign bit into the result");
    }
    if (machine->ca != -1) {
        fail("sradi did not make CA unknown for an unknown sign bit");
    }
}

static void test_divdo(PpcMachine *machine)
{
    expect_decode(0x7c863fd2, "divdo", "divdo r4,r6,r7");
    expect_decode(0x7c863fd3, "divdo.", "divdo. r4,r6,r7");
    machine->gpr[6] = 100;
    machine->gpr[7] = 5;
    machine->partial[6] = 0;
    machine->partial[7] = 0;
    prepare(machine, 0x7c863fd2, 0x1000);
    if (step(machine) != 0) {
        fail("divdo trapped");
        return;
    }
    if (machine->gpr[4] != 20 || machine->xer_ov != 0) {
        fail("divdo result differs");
    }
    /* Division by zero: undefined quotient, OV and SO set, no trap. */
    machine->gpr[6] = 1;
    machine->gpr[7] = 0;
    machine->partial[6] = 0;
    machine->partial[7] = 0;
    machine->xer_ov = 0;
    machine->xer_so = 0;
    prepare(machine, 0x7c863fd2, 0x1000);
    if (step(machine) != 0) {
        fail("divdo overflow trapped");
        return;
    }
    if (machine->xer_ov != 1 || machine->xer_so != 1
            || machine->partial[4] != PPC_MASK64) {
        fail("divdo overflow result differs");
    }
    /* Unknown dividend, known non-zero divisor: quotient unknown, overflow
     * impossible so OV stays known 0 and SO is unchanged. */
    machine->gpr[6] = 1;
    machine->gpr[7] = 1;
    machine->partial[6] = 1;
    machine->partial[7] = 0;
    machine->xer_ov = 0;
    machine->xer_so = 0;
    machine->xer_unknown = 0;
    prepare(machine, 0x7c863fd2, 0x1000);
    if (step(machine) != 0) {
        fail("divdo taint trapped");
        return;
    }
    if (machine->partial[4] != PPC_MASK64
            || machine->xer_ov != 0
            || (machine->xer_unknown & (uint16_t)(1u << (33 - 32))) != 0
            || (machine->xer_unknown & (uint16_t)(1u << (32 - 32))) != 0
            || machine->xer_so != 0) {
        fail("divdo marked OV/SO unknown when overflow was impossible");
    }
    /* Unknown divisor that can be zero: overflow is possible, so OV and
     * sticky SO (which was 0) are unknown. */
    machine->gpr[6] = 1;
    machine->gpr[7] = 0;
    machine->partial[6] = 0;
    machine->partial[7] = 1;
    machine->xer_ov = 0;
    machine->xer_so = 0;
    machine->xer_unknown = 0;
    prepare(machine, 0x7c863fd2, 0x1000);
    if (step(machine) != 0) {
        fail("divdo overflow-possible taint trapped");
        return;
    }
    if (machine->partial[4] != PPC_MASK64
            || (machine->xer_unknown & (uint16_t)(1u << (33 - 32))) == 0
            || (machine->xer_unknown & (uint16_t)(1u << (32 - 32))) == 0) {
        fail("divdo did not propagate sticky-SO uncertainty");
    }
    /* Destination aliases the divisor: divdo r7,r6,r7 with an uncertain
     * dividend and a known-zero divisor overflows for every dividend, so OV
     * and SO stay known 1 (the operands are read before r7 is written). */
    expect_decode(0x7ce63fd2, "divdo", "divdo r7,r6,r7");
    machine->gpr[6] = 1;
    machine->gpr[7] = 0;
    machine->partial[6] = 1;
    machine->partial[7] = 0;
    machine->xer_ov = 0;
    machine->xer_so = 0;
    machine->xer_unknown = 0;
    prepare(machine, 0x7ce63fd2, 0x1000);
    if (step(machine) != 0) {
        fail("divdo alias trapped");
        return;
    }
    if (machine->partial[7] != PPC_MASK64
            || machine->xer_ov != 1 || machine->xer_so != 1
            || (machine->xer_unknown & (uint16_t)(1u << (33 - 32))) != 0
            || (machine->xer_unknown & (uint16_t)(1u << (32 - 32))) != 0) {
        fail("divdo alias lost the known overflow of a zero divisor");
    }
}

int main(void)
{
    PpcMachine machine;
    ppc_machine_init(&machine, 0x10000);
    if (machine.mem == NULL) {
        fprintf(stderr, "instruction-focus: cannot allocate machine\n");
        return 1;
    }
    test_lwax(&machine);
    test_sradi(&machine);
    test_divdo(&machine);
    ppc_machine_free(&machine);
    if (failures != 0) {
        fprintf(stderr, "instruction-focus: %d failure(s)\n", failures);
        return 1;
    }
    printf("instruction-focus: PASS (lwax, sradi CA/CR0/taint/sign, "
           "divdo overflow/taint/SO)\n");
    return 0;
}
