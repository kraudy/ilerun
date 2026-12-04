/* Task 155 fix: the CL command service reads the caller's r4 at each
 * scv 0x440000E1 site and resolves the object identity through
 * ibmi_name.c.  This focused unit drives the real handlers with the
 * object's command blocks, so every input byte is the object's byte (or a
 * clearly marked negative/test input), and checks guest pc/steps plus the
 * store/job effect.  It is the row that proves the handlers, while
 * c/tests/cl_commands_accept.sh proves the three real-program stops.
 */
#include "ibmi_cl.h"
#include "ibmi_name.h"
#include "ibmi_store.h"
#include "../src/ebcdic_tables.h"
#include "ppc_machine.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ARG_BLOCK 0x00100000ull
#define SITE 0x00002000ull
#define STACK 0x00200000ull
/* The object segment loads at its file offset (image-PEP.json records
 * static_address == file_offset), so these are both the object offsets and
 * the addresses the caller's second-quad pointer names.  The lengths end at
 * the block's 0x8b00 terminator (or the *PGM payload). */
#define DLTF_ORD100C2 0x00062c0ull
#define CRTDUPOBJ_ORD100C2 0x0006338ull
#define OVRDBF_ORD100C2 0x0006450ull
#define CALL_ORD100C2 0x00064f0ull
#define CVTSPLPDF_ORD500C 0x00062e8ull
#define CHGVAR_ORD500C 0x001421full
/* The object's complete CHGVAR command text, 61 bytes + NUL, at 0x160ab.
 * The 0x1421f source-line block is split (line 1 ends with the CL
 * continuation marker and a NUL; line 2 is at 0x142b1).  Loading only the
 * 111-byte first line is the unclosed-expression row; loading the listing
 * span through line 2 is the run-path no-join row; ibmi_cl_join_listing
 * on those object bytes is the tooling continuation row; copying 0x160ab
 * into the resolver row is the closed-text success row. */
#define CHGVAR_ORD500C_CLOSED 0x00160abull
#define CHGVAR_ORD500C_LISTING 256

static const char *root = "..";
static const char *object_root = "../objects/mcontobi";
static int failures;

static void fail(const char *what)
{
    fprintf(stderr, "cl-commands-unit: FAIL: %s\n", what);
    failures++;
}

static int load_object_block(const char *program, long offset, size_t length,
                             uint8_t *out)
{
    char path[1024];
    FILE *file;
    if (snprintf(path, sizeof(path), "%s/%s.obj", object_root, program)
            >= (int)sizeof(path)) {
        return -1;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return -1;
    }
    if (fseek(file, offset, SEEK_SET) != 0
            || fread(out, 1, length, file) != length) {
        fclose(file);
        return -1;
    }
    fclose(file);
    return 0;
}

static void init_job(IbmiClJob *job, const char *work)
{
    ibmi_cl_job_init(job);
    snprintf(job->qtemp, sizeof(job->qtemp), "%s/qtemp", work);
    snprintf(job->libraries[0].name,
             sizeof(job->libraries[0].name), "LIB");
    snprintf(job->libraries[0].path,
             sizeof(job->libraries[0].path), "%s/lib", work);
    job->n_libraries = 1;
}

static void add_var(IbmiClJob *job, const char *name, const char *value)
{
    IbmiClVariable *var = &job->variables[job->n_variables++];
    memset(var, 0, sizeof(*var));
    snprintf(var->name, sizeof(var->name), "%s", name);
    snprintf(var->value, sizeof(var->value), "%s", value);
    var->set = 1;
}

static void add_varaddr(IbmiClJob *job, const char *name, int32_t offset,
                        uint32_t length)
{
    IbmiClVariable *var = &job->variables[job->n_variables++];
    memset(var, 0, sizeof(*var));
    snprintf(var->name, sizeof(var->name), "%s", name);
    var->has_address = 1;
    var->address_offset = offset;
    var->length = length;
}

static void write_pointer(PpcMachine *machine, uint64_t address,
                          uint64_t value)
{
    uint8_t bytes[8];
    int i;
    for (i = 0; i < 8; i++) {
        bytes[i] = (uint8_t)(value >> (56 - 8 * i));
    }
    ppc_write_bytes(machine, address, bytes, sizeof(bytes));
}

static int run_command(PpcMachine *machine, IbmiClJob *job, uint64_t site,
                       uint64_t pointer)
{
    PpcStub stub;
    memset(&stub, 0, sizeof(stub));
    stub.site = site;
    stub.word = 0x440000E1u;
    write_pointer(machine, ARG_BLOCK, 0); /* MI system-pointer type byte 0x00 */
    write_pointer(machine, ARG_BLOCK + 8, pointer);
    machine->gpr[4] = ARG_BLOCK;
    machine->gpr[31] = STACK;
    machine->pc = site;
    machine->steps = 0;
    machine->stop_kind = 0;
    machine->stop_msg[0] = '\0';
    if (setjmp(machine->jump) == 0) {
        ibmi_cl_command(machine, &stub, job);
        return -1;
    }
    return 0;
}

static int expect_stop(PpcMachine *machine, IbmiClJob *job, uint64_t site,
                       uint64_t pointer, const char *reason)
{
    if (run_command(machine, job, site, pointer) != 0) {
        fail("command returned instead of stopping");
        return -1;
    }
    if (machine->stop_kind != 2) {
        fail("stop is not a boundary stop");
        return -1;
    }
    if (machine->pc != site) {
        fail("stop changed the caller pc");
        return -1;
    }
    if (strcmp(machine->stop_msg, reason) != 0) {
        fprintf(stderr, "  expected: %s\n  actual:   %s\n", reason,
                machine->stop_msg);
        fail("stop reason differs");
        return -1;
    }
    return 0;
}

static int verify_store(const char *path)
{
    char err[512];
    IbmiStoreStatus status = ibmi_store_verify(path, err, sizeof(err));
    if (status != IBMI_STORE_OK) {
        fprintf(stderr, "  verify %s: %s\n", path, err);
        return -1;
    }
    return 0;
}

static int store_exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static void store_paths(const char *work, char *source, size_t source_cap,
                        char *target, size_t target_cap)
{
    snprintf(source, source_cap, "%s/lib/DETORD", work);
    snprintf(target, target_cap, "%s/qtemp/DETORD", work);
}

static int create_source_store(const char *source)
{
    char dds[1024];
    char ref[1024];
    char err[512];
    IbmiStoreLayout layout;
    const char *refs[1];
    snprintf(dds, sizeof(dds), "%s/dds/DETORD.PF.dds", root);
    snprintf(ref, sizeof(ref), "%s/dds/SAMREF.PF.dds", root);
    refs[0] = ref;
    if (ibmi_dds_parse(dds, refs, 1, &layout, err, sizeof(err)) != 0) {
        fprintf(stderr, "  dds: %s\n", err);
        return -1;
    }
    if (ibmi_store_create(&layout, source, err, sizeof(err)) != 0) {
        fprintf(stderr, "  create: %s\n", err);
        return -1;
    }
    return 0;
}

static int test_unresolved_r4(PpcMachine *machine, IbmiClJob *job)
{
    char reason[] = "cl-command site 0x2000: caller command pointer is not "
                    "supplied";
    /* No pointer installed: the caller block holds zero, exactly the
     * reconstructed Qcl_CHKBI state. */
    memset(machine->mem + ARG_BLOCK, 0, 16);
    return expect_stop(machine, job, SITE, 0, reason);
}

static int test_unknown_pointer(PpcMachine *machine, IbmiClJob *job)
{
    /* In memory, but outside every descriptor row: the resolver must not
     * guess a neighbour or fall back to the site. */
    return expect_stop(machine, job, SITE, 0x7000,
                       "cl-command site 0x2000: caller command pointer "
                       "0x7000 is not a known object");
}

static int test_dltf_missing(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t dltf[65];
    if (load_object_block("ORD100C2", DLTF_ORD100C2, sizeof(dltf), dltf)
            != 0) {
        fail("cannot load the DLTF block");
        return -1;
    }
    ppc_write_bytes(machine, DLTF_ORD100C2, dltf, sizeof(dltf));
    return expect_stop(machine, job, SITE, DLTF_ORD100C2,
                       "cl escape CPF2105: exception transfer not modelled");
}

static void write_word(PpcMachine *machine, uint64_t address, uint32_t word)
{
    uint8_t bytes[4];
    bytes[0] = (uint8_t)(word >> 24);
    bytes[1] = (uint8_t)(word >> 16);
    bytes[2] = (uint8_t)(word >> 8);
    bytes[3] = (uint8_t)word;
    ppc_write_bytes(machine, address, bytes, sizeof(bytes));
}

static int test_install_first_command(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t dltf[65];
    char err[256];
    uint64_t slot = 0x148210ull;
    uint64_t command_at = slot + 16;
    uint64_t table_base = command_at - 0x13b0ull;
    if (load_object_block("ORD100C2", DLTF_ORD100C2, sizeof(dltf), dltf)
            != 0) {
        fail("cannot load the DLTF block");
        return -1;
    }
    ppc_write_bytes(machine, DLTF_ORD100C2, dltf, sizeof(dltf));
    ppc_mem_unknown_add_range(machine, DLTF_ORD100C2, sizeof(dltf));
    machine->gpr[2] = 0x100000;
    machine->partial[2] = 0;
    machine->has_chkbi_import = 1;
    machine->chkbi_toc_offset = 40;
    machine->cl_job = job;
    write_pointer(machine, 0x100000 + 40, slot);
    err[0] = '\0';
    if (ibmi_cl_install_first_command(machine, err, sizeof(err)) != 0) {
        fprintf(stderr, "  install: %s\n", err);
        fail("first-command install failed");
        return -1;
    }
    if (ppc_read_u64(machine, slot) != 0x8000000000000000ull
            || ppc_read_u64(machine, slot + 8) != table_base) {
        fail("origin space pointer was not installed at TOC+40");
        return -1;
    }
    if (!ppc_mem_unknown_any(machine, command_at, 16)) {
        fail("Qcl_CHKBI slot +0x13b0 was left known");
        return -1;
    }
    if (!ppc_mem_unknown_any(machine, DLTF_ORD100C2, sizeof(dltf))) {
        fail("install cleared unknown bits on the object command block");
        return -1;
    }
    if (job->chkbi_origin != table_base) {
        fail("job did not record the emulator-owned origin");
        return -1;
    }
    return 0;
}

static int test_install_requires_chkbi_import(PpcMachine *machine,
                                              IbmiClJob *job)
{
    char err[256];
    uint64_t slot = 0x150000ull;
    uint8_t saved_slot[32];
    uint64_t saved_origin = job->chkbi_origin;

    memset(saved_slot, 0x5au, sizeof(saved_slot));
    ppc_write_bytes(machine, slot, saved_slot, sizeof(saved_slot));
    machine->gpr[2] = 0x100000;
    machine->partial[2] = 0;
    machine->has_chkbi_import = 0;
    machine->chkbi_toc_offset = 0;
    machine->cl_job = job;
    write_pointer(machine, 0x100000 + 40, slot);
    err[0] = '\0';
    if (ibmi_cl_install_first_command(machine, err, sizeof(err)) == 0) {
        fail("install accepted an unverified TOC+40 target");
        return -1;
    }
    if (strstr(err, "not a verified Qcl_CHKBI import") == NULL) {
        fprintf(stderr, "  err: %s\n", err);
        fail("unexpected reason for unverified TOC+40 target");
        return -1;
    }
    if (memcmp(machine->mem + slot, saved_slot, sizeof(saved_slot)) != 0
            || job->chkbi_origin != saved_origin) {
        fail("unverified install mutated slot or job origin");
        return -1;
    }
    return 0;
}

static int test_install_origin_underflow(PpcMachine *machine, IbmiClJob *job)
{
    char err[256];
    uint64_t slot = 0x100ull;
    uint8_t saved_slot[32];
    uint64_t saved_origin = job->chkbi_origin;

    memset(saved_slot, 0x3cu, sizeof(saved_slot));
    ppc_write_bytes(machine, slot, saved_slot, sizeof(saved_slot));
    machine->gpr[2] = 0x100000;
    machine->partial[2] = 0;
    machine->has_chkbi_import = 1;
    machine->chkbi_toc_offset = 40;
    machine->cl_job = job;
    write_pointer(machine, 0x100000 + 40, slot);
    err[0] = '\0';
    if (ibmi_cl_install_first_command(machine, err, sizeof(err)) == 0) {
        fail("install accepted a Qcl_CHKBI slot that underflows origin");
        return -1;
    }
    if (strstr(err, "underflows table origin") == NULL) {
        fprintf(stderr, "  err: %s\n", err);
        fail("unexpected reason for origin underflow");
        return -1;
    }
    if (memcmp(machine->mem + slot, saved_slot, sizeof(saved_slot)) != 0
            || job->chkbi_origin != saved_origin) {
        fail("underflow install mutated slot or job origin");
        return -1;
    }
    return 0;
}

static int test_unmeasured_chkbi_slot(PpcMachine *machine, IbmiClJob *job)
{
    PpcStub stub;
    /* Address quad unknown after the origin is installed: the first
     * command must stop at the unmeasured slot, not guess a block. */
    memset(&stub, 0, sizeof(stub));
    stub.site = SITE;
    stub.word = 0x440000E1u;
    write_pointer(machine, ARG_BLOCK, 0);
    write_pointer(machine, ARG_BLOCK + 8, 0);
    ppc_mem_unknown_add_range(machine, ARG_BLOCK + 8, 8);
    machine->gpr[4] = ARG_BLOCK;
    machine->partial[4] = 0;
    machine->gpr[31] = STACK;
    machine->pc = SITE;
    machine->steps = 0;
    machine->stop_kind = 0;
    machine->stop_msg[0] = '\0';
    if (setjmp(machine->jump) == 0) {
        ibmi_cl_command(machine, &stub, job);
        ppc_mem_unknown_clear_range(machine, ARG_BLOCK + 8, 8);
        fail("unmeasured CHKBI slot returned instead of stopping");
        return -1;
    }
    ppc_mem_unknown_clear_range(machine, ARG_BLOCK + 8, 8);
    if (machine->stop_kind != 2 || machine->pc != SITE
            || strcmp(machine->stop_msg,
                      "cl-command site 0x2000: Qcl_CHKBI slot +0x13b0 "
                      "unmeasured") != 0) {
        fprintf(stderr, "  actual: %s\n", machine->stop_msg);
        fail("unmeasured CHKBI slot stop differs");
        return -1;
    }
    return 0;
}

static int test_dltf_existing_result_lq(PpcMachine *machine, IbmiClJob *job,
                                        const char *target,
                                        const char *source)
{
    uint8_t dltf[65];
    char err[512];
    uint64_t result = (STACK - 704ull) & PPC_MASK64;
    uint8_t zeros[4] = {0, 0, 0, 0};
    if (ibmi_store_duplicate(source, target, err, sizeof(err)) != 0) {
        fprintf(stderr, "  fixture duplicate: %s\n", err);
        return -1;
    }
    if (load_object_block("ORD100C2", DLTF_ORD100C2, sizeof(dltf), dltf)
            != 0) {
        fail("cannot load the DLTF block");
        return -1;
    }
    ppc_write_bytes(machine, DLTF_ORD100C2, dltf, sizeof(dltf));
    /* ORD100C2 0x2d50: lq r6,-704(r31).  Scanning that word is not a
     * call-contract receiver: the command still stops. */
    write_word(machine, SITE + 4 * 11, 0xe0dffd4bu);
    if (expect_stop(machine, job, SITE, DLTF_ORD100C2,
                    "cl-result DLTF site 0x2000: caller feedback block "
                    "not measured") != 0) {
        ppc_write_bytes(machine, SITE + 4 * 11, zeros, sizeof(zeros));
        return -1;
    }
    if (ppc_mem_unknown_any(machine, result, 16)) {
        fail("result-lq scan marked a guessed caller result quad unknown");
        ppc_write_bytes(machine, SITE + 4 * 11, zeros, sizeof(zeros));
        return -1;
    }
    if (store_exists(target)) {
        fail("result-lq DLTF left the deleted store");
        ppc_write_bytes(machine, SITE + 4 * 11, zeros, sizeof(zeros));
        return -1;
    }
    ppc_write_bytes(machine, SITE + 4 * 11, zeros, sizeof(zeros));
    return 0;
}

static int test_dltf_existing(PpcMachine *machine, IbmiClJob *job,
                              const char *target, const char *source)
{
    uint8_t dltf[65];
    char err[512];
    if (ibmi_store_duplicate(source, target, err, sizeof(err)) != 0) {
        fprintf(stderr, "  fixture duplicate: %s\n", err);
        return -1;
    }
    if (load_object_block("ORD100C2", DLTF_ORD100C2, sizeof(dltf), dltf)
            != 0) {
        fail("cannot load the DLTF block");
        return -1;
    }
    ppc_write_bytes(machine, DLTF_ORD100C2, dltf, sizeof(dltf));
    if (expect_stop(machine, job, SITE, DLTF_ORD100C2,
                    "cl-result DLTF site 0x2000: caller feedback block "
                    "not measured") != 0) {
        return -1;
    }
    if (store_exists(target)) {
        fail("DLTF left the deleted store");
        return -1;
    }
    if (verify_store(source) != 0) {
        fail("DLTF damaged the library store");
        return -1;
    }
    return 0;
}

static int test_crtdupobj(PpcMachine *machine, IbmiClJob *job,
                          const char *target, const char *source)
{
    uint8_t block[228];
    char err[512];
    if (store_exists(target)
            && ibmi_store_delete_bundle(target, err, sizeof(err))
                 != IBMI_STORE_OK) {
        fprintf(stderr, "  clean target: %s\n", err);
        return -1;
    }
    if (load_object_block("ORD100C2", CRTDUPOBJ_ORD100C2, sizeof(block),
                          block) != 0) {
        fail("cannot load the CRTDUPOBJ block");
        return -1;
    }
    ppc_write_bytes(machine, CRTDUPOBJ_ORD100C2, block, sizeof(block));
    if (expect_stop(machine, job, SITE, CRTDUPOBJ_ORD100C2,
                    "cl-result CRTDUPOBJ site 0x2000: caller feedback "
                    "block not measured") != 0) {
        return -1;
    }
    if (verify_store(target) != 0) {
        fail("CRTDUPOBJ left an invalid duplicate");
        return -1;
    }
    if (verify_store(source) != 0) {
        fail("CRTDUPOBJ damaged the source store");
        return -1;
    }
    /* Second run: the destination exists.  It must be rejected and both
     * stores must survive. */
    if (expect_stop(machine, job, SITE, CRTDUPOBJ_ORD100C2,
                    "cl escape CPF2130: exception transfer not modelled "
                    "(message id unverified)") != 0) {
        return -1;
    }
    if (verify_store(target) != 0 || verify_store(source) != 0) {
        fail("existing stores did not survive the duplicate rejection");
        return -1;
    }
    return 0;
}

static int test_ovrdbf(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t block[102];
    if (load_object_block("ORD100C2", OVRDBF_ORD100C2, sizeof(block), block)
            != 0) {
        fail("cannot load the OVRDBF block");
        return -1;
    }
    ppc_write_bytes(machine, OVRDBF_ORD100C2, block, sizeof(block));
    if (expect_stop(machine, job, SITE, OVRDBF_ORD100C2,
                    "cl-result OVRDBF site 0x2000: caller feedback block "
                    "not measured") != 0) {
        return -1;
    }
    if (job->n_overrides != 1
            || strcmp(job->overrides[0].file, "TMPDETORD") != 0
            || strcmp(job->overrides[0].to_file, "DETORD") != 0
            || strcmp(job->overrides[0].to_library, "QTEMP") != 0) {
        fail("OVRDBF did not record the override");
        return -1;
    }
    return 0;
}

static int test_call(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t block[25];
    if (load_object_block("ORD100C2", CALL_ORD100C2, sizeof(block), block)
            != 0) {
        fail("cannot load the CALL block");
        return -1;
    }
    ppc_write_bytes(machine, CALL_ORD100C2, block, sizeof(block));
    return expect_stop(machine, job, SITE, CALL_ORD100C2,
                       "call-target ORD100 not runnable: display I/O on "
                       "hold");
}

static int test_cvtspdf(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t block[330];
    if (load_object_block("ORD500C", CVTSPLPDF_ORD500C, sizeof(block), block)
            != 0) {
        fail("cannot load the CVTSPLPDF block");
        return -1;
    }
    ppc_write_bytes(machine, CVTSPLPDF_ORD500C, block, sizeof(block));
    return expect_stop(machine, job, SITE, CVTSPLPDF_ORD500C,
                       "third-party command not modelled: CVTSPLPDF");
}

static int test_uncertain_r4(PpcMachine *machine, IbmiClJob *job)
{
    int rc;
    machine->partial[4] = 1;
    rc = expect_stop(machine, job, SITE, DLTF_ORD100C2,
                     "cl-command site 0x2000: caller r4 holds unknown bits");
    machine->partial[4] = 0;
    return rc;
}

static int test_uncertain_first_quad(PpcMachine *machine, IbmiClJob *job)
{
    PpcStub stub;
    memset(&stub, 0, sizeof(stub));
    stub.site = SITE;
    stub.word = 0x440000E1u;
    write_pointer(machine, ARG_BLOCK, 0);
    write_pointer(machine, ARG_BLOCK + 8, DLTF_ORD100C2);
    ppc_mem_unknown_add_range(machine, ARG_BLOCK, 8);
    machine->gpr[4] = ARG_BLOCK;
    machine->partial[4] = 0;
    machine->gpr[31] = STACK;
    machine->pc = SITE;
    machine->steps = 0;
    machine->stop_kind = 0;
    machine->stop_msg[0] = '\0';
    if (setjmp(machine->jump) == 0) {
        ibmi_cl_command(machine, &stub, job);
        ppc_mem_unknown_clear_range(machine, ARG_BLOCK, 8);
        fail("uncertain first quad returned instead of stopping");
        return -1;
    }
    ppc_mem_unknown_clear_range(machine, ARG_BLOCK, 8);
    if (machine->stop_kind != 2 || machine->pc != SITE
            || strcmp(machine->stop_msg,
                      "cl-command site 0x2000: caller command pointer "
                      "type/tag is unknown") != 0) {
        fprintf(stderr, "  actual: %s\n", machine->stop_msg);
        fail("uncertain first quad stop differs");
        return -1;
    }
    return 0;
}

static int test_wrong_pointer_type(PpcMachine *machine, IbmiClJob *job)
{
    PpcStub stub;
    memset(&stub, 0, sizeof(stub));
    stub.site = SITE;
    stub.word = 0x440000E1u;
    write_pointer(machine, ARG_BLOCK, 0x8000000000000000ull);
    write_pointer(machine, ARG_BLOCK + 8, DLTF_ORD100C2);
    machine->gpr[4] = ARG_BLOCK;
    machine->partial[4] = 0;
    machine->gpr[31] = STACK;
    machine->pc = SITE;
    machine->steps = 0;
    machine->stop_kind = 0;
    machine->stop_msg[0] = '\0';
    if (setjmp(machine->jump) == 0) {
        ibmi_cl_command(machine, &stub, job);
        fail("wrong pointer type returned instead of stopping");
        return -1;
    }
    write_pointer(machine, ARG_BLOCK, 0);
    if (machine->stop_kind != 2 || machine->pc != SITE
            || strcmp(machine->stop_msg,
                      "cl-command site 0x2000: caller command pointer "
                      "has invalid type/tag") != 0) {
        fprintf(stderr, "  actual: %s\n", machine->stop_msg);
        fail("wrong pointer type stop differs");
        return -1;
    }
    return 0;
}

static int test_duplicate_keyword(PpcMachine *machine, IbmiClJob *job,
                                 const char *target)
{
    static const uint8_t block[] = {
        0x00, 0x00, 0x00, 0x42,
        0x82, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc4, 0xd3, 0xe3, 0xc6,
        0x86, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc6, 0xc9, 0xd3, 0xc5,
        0x80, 0x00, 0x00, 0x01, 0x00, 0x09, 0x00, 0x01,
        0x96, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe7,
        0x86, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc6, 0xc9, 0xd3, 0xc5,
        0x80, 0x00, 0x00, 0x01, 0x00, 0x09, 0x00, 0x01,
        0x96, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe8,
        0x8b, 0x00
    };
    ppc_write_bytes(machine, DLTF_ORD100C2, block, sizeof(block));
    if (expect_stop(machine, job, SITE, DLTF_ORD100C2,
                    "cl-command site 0x2000: DLTF: parameter FILE is "
                    "repeated") != 0) {
        return -1;
    }
    if (target != NULL && !store_exists(target)) {
        fail("duplicate keyword deleted the store");
        return -1;
    }
    return 0;
}

static int test_too_many_values(PpcMachine *machine, IbmiClJob *job,
                               const char *target)
{
    static const uint8_t block[] = {
        0x00, 0x00, 0x00, 0x30,
        0x82, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc4, 0xd3, 0xe3, 0xc6,
        0x86, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc6, 0xc9, 0xd3, 0xc5,
        0x80, 0x00, 0x00, 0x01, 0x00, 0x10, 0x00, 0x02,
        0x96, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe7,
        0x96, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe8,
        0x8b, 0x00
    };
    ppc_write_bytes(machine, DLTF_ORD100C2, block, sizeof(block));
    if (expect_stop(machine, job, SITE, DLTF_ORD100C2,
                    "cl-command site 0x2000: DLTF: parameter FILE has 2 "
                    "values (max 1)") != 0) {
        return -1;
    }
    if (target != NULL && !store_exists(target)) {
        fail("too many values deleted the store");
        return -1;
    }
    return 0;
}

static int test_dltf_dependents(PpcMachine *machine, IbmiClJob *job,
                               const char *target)
{
    uint8_t dltf[65];
    char lf_path[IBMI_CL_MAX_PATH];
    char err[512];
    IbmiStore *store = NULL;
    IbmiStoreLayout layout;
    const IbmiStoreLayout *src;
    if (ibmi_store_open(target, IBMI_STORE_INPUT, &store, err, sizeof(err))
            != IBMI_STORE_OK) {
        fprintf(stderr, "  open target for LF: %s\n", err);
        return -1;
    }
    src = ibmi_store_layout(store);
    if (src == NULL) {
        ibmi_store_close(store);
        fail("target has no layout");
        return -1;
    }
    layout = *src;
    ibmi_store_close(store);
    layout.logical = 1;
    snprintf(layout.name, sizeof(layout.name), "DETLF");
    snprintf(layout.physical_file, sizeof(layout.physical_file), "DETORD");
    if (snprintf(lf_path, sizeof(lf_path), "%s/DETLF", job->qtemp)
            >= (int)sizeof(lf_path)) {
        fail("LF path is too long");
        return -1;
    }
    if (ibmi_store_create(&layout, lf_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "  create LF: %s\n", err);
        return -1;
    }
    if (load_object_block("ORD100C2", DLTF_ORD100C2, sizeof(dltf), dltf)
            != 0) {
        fail("cannot load the DLTF block");
        return -1;
    }
    ppc_write_bytes(machine, DLTF_ORD100C2, dltf, sizeof(dltf));
    if (expect_stop(machine, job, SITE, DLTF_ORD100C2,
                    "DLTF DETORD/QTEMP failed: physical file has "
                    "dependent logical files; deletion is not modelled")
            != 0) {
        return -1;
    }
    if (verify_store(target) != 0 || verify_store(lf_path) != 0) {
        fail("DLTF with dependents damaged a store");
        return -1;
    }
    return 0;
}

static int test_unsupported_parameter(PpcMachine *machine, IbmiClJob *job)
{
    /* A negative input, not an object block: DLTF with an extra MBR
     * keyword must fail closed before any store effect. */
    static const uint8_t block[] = {
        0x00, 0x00, 0x00, 0x2a,
        0x82, 0x00, 0x00, 0x00, 0x00, 0x04, 0xc4, 0xd3, 0xe3, 0xc6,
        0x86, 0x00, 0x00, 0x00, 0x00, 0x03, 0xd4, 0xc2, 0xd9,
        0x80, 0x00, 0x00, 0x01, 0x00, 0x09, 0x00, 0x01,
        0x96, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe7,
        0x8b, 0x00
    };
    ppc_write_bytes(machine, DLTF_ORD100C2, block, sizeof(block));
    return expect_stop(machine, job, SITE, DLTF_ORD100C2,
                       "cl-command site 0x2000: DLTF: parameter MBR is not "
                       "supported");
}

static int field_is_zero(PpcMachine *machine)
{
    size_t i;
    for (i = 0; i < 50; i++) {
        if (machine->mem[0x1fff70ull + i] != 0) {
            return 0;
        }
    }
    return 1;
}

static int test_text_name_mismatch(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t block[62];
    if (load_object_block("ORD500C", CHGVAR_ORD500C_CLOSED, sizeof(block),
                          block) != 0) {
        fail("cannot load the complete CHGVAR text");
        return -1;
    }
    /* Negative test input: change the object's first byte from EBCDIC 'C'
     * to 'D'.  The descriptor row says CHGVAR, so the decoder must reject
     * the text before the handler runs. */
    block[0] = 0xc4;
    ppc_write_bytes(machine, CHGVAR_ORD500C, block, sizeof(block));
    return expect_stop(machine, job, SITE, CHGVAR_ORD500C,
                       "cl-command site 0x2000: text block does not "
                       "start with CHGVAR");
}

static int test_token_name_mismatch(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t block[228];
    if (load_object_block("ORD100C2", CRTDUPOBJ_ORD100C2, sizeof(block),
                          block) != 0) {
        fail("cannot load the CRTDUPOBJ block");
        return -1;
    }
    /* Negative test input: CRTDUPOBJ bytes at the DLTF object start.  The
     * descriptor row says DLTF, so the decoder must reject the block
     * before the CRTDUPOBJ handler runs. */
    ppc_write_bytes(machine, DLTF_ORD100C2, block, sizeof(block));
    return expect_stop(machine, job, SITE, DLTF_ORD100C2,
                       "cl-command site 0x2000: block names CRTDUPOBJ but "
                       "the descriptor names DLTF");
}

static int test_chgvar_split(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t block[111];
    /* Line 1 only: the NUL at the end of the 111-byte identity span is
     * followed by zeros in this fixture, so the listing-prefix skip finds
     * no next source line and the expression stays unclosed. */
    if (load_object_block("ORD500C", CHGVAR_ORD500C, sizeof(block), block)
            != 0) {
        fail("cannot load the CHGVAR text block");
        return -1;
    }
    memset(machine->mem + 0x1fff70ull, 0, 50);
    ppc_write_bytes(machine, CHGVAR_ORD500C, block, sizeof(block));
    if (expect_stop(machine, job, SITE, CHGVAR_ORD500C,
                    "CHGVAR: CHGVAR VALUE(...) is not closed") != 0) {
        return -1;
    }
    if (!field_is_zero(machine)) {
        fail("split CHGVAR wrote its output before the expression closed");
        return -1;
    }
    return 0;
}

static int test_chgvar_continued(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t listing[CHGVAR_ORD500C_LISTING];
    char joined[IBMI_CL_MAX_TEXT * 2];
    char err[256];
    const char *expected =
        "CHGVAR     VAR(&FILENAME) VALUE('Custord' *CAT &ORD *TCAT '.pdf')";
    /* Object listing span: line 1 at 0x1421f continues at 0x142b1 after
     * the '600' sequence prefix.  The run path does not join those
     * records; ibmi_cl_join_listing reconstructs the source as tooling. */
    if (load_object_block("ORD500C", CHGVAR_ORD500C, sizeof(listing),
                          listing) != 0) {
        fail("cannot load the CHGVAR listing span");
        return -1;
    }
    memset(machine->mem + 0x1fff70ull, 0, 50);
    ppc_write_bytes(machine, CHGVAR_ORD500C, listing, sizeof(listing));
    if (expect_stop(machine, job, SITE, CHGVAR_ORD500C,
                    "CHGVAR: CHGVAR VALUE(...) is not closed") != 0) {
        return -1;
    }
    if (!field_is_zero(machine)) {
        fail("listing CHGVAR wrote its output without a proven pointer");
        return -1;
    }
    err[0] = '\0';
    joined[0] = '\0';
    if (ibmi_cl_join_listing(listing, sizeof(listing), joined,
                             sizeof(joined), err, sizeof(err)) != 0) {
        fprintf(stderr, "  join: %s\n", err);
        fail("listing join failed on object bytes");
        return -1;
    }
    if (strcmp(joined, expected) != 0) {
        fprintf(stderr, "  joined: %s\n", joined);
        fail("listing join did not reconstruct the continued CHGVAR");
        return -1;
    }
    return 0;
}

static int test_chgvar_closed(PpcMachine *machine, IbmiClJob *job)
{
    uint8_t closed[62];
    uint8_t value[50];
    char text[50];
    size_t i;
    const char *expected = "Custord00001.pdf";
    /* Test input, not the bytes at 0x1421f: the object's complete command
     * text (61 bytes + NUL) is at 0x160ab.  Copy it into the resolver row's
     * span so the closed-expression success path runs on object bytes. */
    if (load_object_block("ORD500C", CHGVAR_ORD500C_CLOSED, sizeof(closed),
                          closed) != 0) {
        fail("cannot load the complete CHGVAR text");
        return -1;
    }
    memset(machine->mem + 0x1fff70ull, 0, 50);
    ppc_write_bytes(machine, CHGVAR_ORD500C, closed, sizeof(closed));
    if (expect_stop(machine, job, SITE, CHGVAR_ORD500C,
                    "cl-result CHGVAR site 0x2000: caller feedback block "
                    "not measured") != 0) {
        return -1;
    }
    for (i = 0; i < sizeof(value); i++) {
        const uint8_t *byte;
        if (0x1fff70ull + i >= machine->mem_size) {
            fail("CHGVAR output is outside memory");
            return -1;
        }
        byte = machine->mem + 0x1fff70ull + i;
        value[i] = *byte;
    }
    for (i = 0; i < sizeof(text) - 1; i++) {
        text[i] = (char)ibmi_cp037[value[i]];
    }
    text[sizeof(text) - 1] = '\0';
    if (strncmp(text, expected, strlen(expected)) != 0) {
        fprintf(stderr, "  value: %s\n", text);
        fail("CHGVAR did not write Custord00001.pdf");
        return -1;
    }
    for (i = strlen(expected); i < sizeof(value); i++) {
        if (value[i] != 0x40) {
            fail("CHGVAR did not pad the variable field with EBCDIC spaces");
            return -1;
        }
    }
    return 0;
}

typedef struct {
    int calls;
    char program[32];
    char library[32];
    uint8_t arg_bytes[16];
    size_t arg_len;
} MockCallCapture;

static int mock_call_cb(void *context, const char *program,
                        const char *library, const uint8_t *arg_bytes,
                        size_t arg_len, char *stop, size_t stop_size)
{
    MockCallCapture *cap = (MockCallCapture *)context;
    (void)stop;
    (void)stop_size;
    cap->calls++;
    snprintf(cap->program, sizeof(cap->program), "%s",
             program != NULL ? program : "");
    snprintf(cap->library, sizeof(cap->library), "%s",
             library != NULL ? library : "");
    cap->arg_len = arg_len <= sizeof(cap->arg_bytes) ? arg_len
                                                     : sizeof(cap->arg_bytes);
    if (arg_bytes != NULL && cap->arg_len > 0) {
        memcpy(cap->arg_bytes, arg_bytes, cap->arg_len);
    }
    return 0;
}

static int run_ok_slot(PpcMachine *machine, IbmiClJob *job, uint64_t site,
                       uint64_t r4_addr)
{
    PpcStub stub;
    memset(&stub, 0, sizeof(stub));
    stub.site = site;
    stub.word = 0x440000E1u;
    machine->gpr[4] = r4_addr;
    machine->partial[3] = 0;
    machine->partial[4] = 0;
    machine->gpr[31] = STACK;
    machine->partial[31] = 0;
    machine->pc = site;
    machine->stop_kind = 0;
    machine->stop_msg[0] = '\0';
    if (setjmp(machine->jump) != 0) {
        fprintf(stderr, "  unexpected stop: %s\n", machine->stop_msg);
        fail("no-recording CL runtime call stopped");
        return -1;
    }
    ibmi_cl_command(machine, &stub, job);
    if (machine->pc != site + 4 || machine->gpr[3] != 0
            || machine->partial[3] != 0) {
        fail("no-recording CL return state mismatch");
        return -1;
    }
    return 0;
}

static void write_arglist1(PpcMachine *machine, uint64_t list_addr,
                           uint64_t ptr_slot, uint64_t target)
{
    write_word(machine, list_addr, 1u);
    write_word(machine, list_addr + 4u, 1u);
    write_pointer(machine, list_addr + 8u, ptr_slot);
    write_pointer(machine, ptr_slot, 0x8000000000000000ull);
    write_pointer(machine, ptr_slot + 8u, target);
}

static int expect_slot_stop(PpcMachine *machine, IbmiClJob *job, uint64_t site,
                            uint64_t r4_addr, const char *substr)
{
    PpcStub stub;
    memset(&stub, 0, sizeof(stub));
    stub.site = site;
    stub.word = 0x440000E1u;
    machine->gpr[4] = r4_addr;
    machine->partial[3] = 0;
    machine->partial[4] = 0;
    machine->gpr[31] = STACK;
    machine->partial[31] = 0;
    machine->pc = site;
    machine->stop_kind = 0;
    machine->stop_msg[0] = '\0';
    if (setjmp(machine->jump) == 0) {
        ibmi_cl_command(machine, &stub, job);
        fail("slot call returned instead of stopping");
        return -1;
    }
    if (machine->stop_kind != 2 || machine->pc != site
            || strstr(machine->stop_msg, substr) == NULL) {
        fprintf(stderr, "  expected substr: %s\n  actual: %s\n",
                substr, machine->stop_msg);
        fail("slot stop message mismatch");
        return -1;
    }
    return 0;
}

static int test_chkbi_no_recording_and_crtord(const char *parent_work)
{
    PpcMachine m;
    IbmiClJob job;
    MockCallCapture cap;
    char work[1024];
    char lib_dir[1050];
    char qtemp_dir[1050];
    char target[1100];
    char err[256];
    char resolved[IBMI_CL_MAX_PATH];
    uint8_t dltf_cmd[69];
    uint8_t call_blk[25];
    uint64_t ctrl = 0x208100ull;
    uint64_t space1;
    uint64_t space2;
    uint64_t arglist = 0x187d00ull;
    uint64_t slot0 = 0x208200ull;
    uint64_t slot1 = 0x208220ull;
    uint64_t out_box = 0x208240ull;
    uint64_t name_buf = 0x208280ull;
    snprintf(work, sizeof(work), "%s/chkbi", parent_work);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib", work);
    snprintf(qtemp_dir, sizeof(qtemp_dir), "%s/qtemp", work);
    snprintf(target, sizeof(target), "%s/DETORD", qtemp_dir);
    if ((mkdir(work, 0700) != 0 && errno != EEXIST)
            || (mkdir(lib_dir, 0700) != 0 && errno != EEXIST)
            || (mkdir(qtemp_dir, 0700) != 0 && errno != EEXIST)) {
        fail("cannot create chkbi test directories");
        return -1;
    }
    if (load_object_block("ORD100C2", DLTF_ORD100C2,
                          sizeof(dltf_cmd), dltf_cmd) != 0
            || load_object_block("ORD100C2", CALL_ORD100C2,
                                 sizeof(call_blk), call_blk) != 0) {
        fail("cannot load ORD100C2 blocks for no-recording CHKBI test");
        return -1;
    }
    if (!store_exists(target) && create_source_store(target) != 0) {
        fail("cannot create QTEMP/DETORD for no-recording CHKBI test");
        return -1;
    }
    ppc_machine_init(&m, 0x400000);
    init_job(&job, work);
    memset(&cap, 0, sizeof(cap));
    job.call_program = mock_call_cb;
    job.call_program_ctx = &cap;
    m.no_recording = 1;
    m.gpr[2] = 0x100000ull;
    m.partial[2] = 0;
    m.has_chkbi_import = 1;
    m.chkbi_toc_offset = 40;
    m.cl_job = &job;
    write_pointer(&m, 0x100000ull + 32u, 0x110000ull);
    write_pointer(&m, 0x100000ull + 40u, 0x148210ull);
    write_pointer(&m, 0x100000ull + 48u, 0x148010ull);
    if (ibmi_cl_install_first_command(&m, err, sizeof(err)) != 0) {
        fprintf(stderr, "  install no-recording: %s\n", err);
        fail("no-recording Qcl_CHKBI install failed");
        ppc_machine_free(&m);
        return -1;
    }
    if (ppc_read_u64(&m, 0x100000ull + 48u) != 0x110000ull) {
        fail("no-recording TOC+48 mirror did not match TOC+32");
        ppc_machine_free(&m);
        return -1;
    }
    /* *QCL_INIT at table_base + 0x13b0 */
    write_arglist1(&m, arglist, slot0, ctrl);
    m.gpr[3] = arglist;
    m.partial[3] = 0;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x13b0ull) != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    space1 = ppc_read_u64(&m, ctrl + 56u);
    space2 = ppc_read_u64(&m, ctrl + 72u);
    if (space1 != job.chkbi_space1 || space2 != job.chkbi_space2
            || ppc_read_u32(&m, ctrl + 117u) != 0x114u
            || ppc_read_u32(&m, ctrl + 121u) != 0xCDu) {
        fail("*QCL_INIT did not populate control block");
        ppc_machine_free(&m);
        return -1;
    }
    /* Negative *QCL_CMD: wrong space1 and invalid cmd_len */
    write_arglist1(&m, arglist, slot0, ctrl);
    m.gpr[3] = arglist;
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1140ull,
                         "unexpected Qcl_CHKBI work space") != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    write_arglist1(&m, arglist, slot0, space1);
    write_word(&m, space1 + 0xCDu, 5u);
    m.gpr[3] = arglist;
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1140ull,
                         "bad command length 5") != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    /* Positive *QCL_CMD executing DLTF QTEMP/DETORD */
    ppc_write_bytes(&m, space2, dltf_cmd, sizeof(dltf_cmd));
    write_word(&m, space1 + 0xCDu, (uint32_t)sizeof(dltf_cmd));
    write_arglist1(&m, arglist, slot0, space1);
    m.gpr[3] = arglist;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1140ull) != 0
            || store_exists(target)) {
        fail("*QCL_CMD DLTF did not delete QTEMP/DETORD");
        ppc_machine_free(&m);
        return -1;
    }
    /* *QCL_RSLVP resolves ORD100 handle at out_box + 32, then calls it */
    ppc_write_bytes(&m, name_buf, call_blk, sizeof(call_blk));
    write_word(&m, arglist, 2u);
    write_word(&m, arglist + 4u, 2u);
    write_pointer(&m, arglist + 8u, slot0);
    write_pointer(&m, arglist + 16u, slot1);
    write_pointer(&m, slot0, 0x8000000000000000ull);
    write_pointer(&m, slot0 + 8u, out_box);
    write_pointer(&m, slot1, 0x8000000000000000ull);
    write_pointer(&m, slot1 + 8u, name_buf);
    m.gpr[3] = arglist;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1370ull) != 0
            || run_ok_slot(&m, &job, SITE, out_box + 32u) != 0
            || cap.calls != 1 || strcmp(cap.program, "ORD100") != 0
            || cap.arg_len != 0) {
        fail("*QCL_RSLVP + CALL handle did not invoke ORD100");
        ppc_machine_free(&m);
        return -1;
    }
    /* *QCL_CLEAN at table_base + 0x1380 */
    write_arglist1(&m, arglist, slot0, ctrl);
    m.gpr[3] = arglist;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1380ull) != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    /* CRTORD with invalid 5-digit decimal vs valid 00042 -> 0x00,0x04,0x2f */
    {
        uint8_t crtord_blk[63];
        if (load_object_block("ORD100C", 0x64e0, sizeof(crtord_blk),
                              crtord_blk) != 0) {
            fail("cannot load ORD100C CRTORD block");
            ppc_machine_free(&m);
            return -1;
        }
        add_var(&job, "CUID", "12ABC");
        ppc_write_bytes(&m, space2, crtord_blk, sizeof(crtord_blk));
        write_word(&m, space1 + 0xCDu, (uint32_t)sizeof(crtord_blk));
        write_arglist1(&m, arglist, slot0, space1);
        m.gpr[3] = arglist;
        if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1140ull,
                             "not 5-digit decimal") != 0) {
            ppc_machine_free(&m);
            return -1;
        }
        snprintf(job.variables[0].value, sizeof(job.variables[0].value),
                 "00042");
        if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1140ull) != 0
                || cap.calls != 2 || strcmp(cap.program, "ORD100") != 0
                || cap.arg_len != 3 || cap.arg_bytes[0] != 0x00u
                || cap.arg_bytes[1] != 0x04u || cap.arg_bytes[2] != 0x2Fu) {
            fail("CRTORD did not pack 00042 into 0x00042F");
            ppc_machine_free(&m);
            return -1;
        }
    }
    /* ibmi_cl_resolve_override hit, miss, and unknown library */
    snprintf(job.overrides[0].file, sizeof(job.overrides[0].file), "TMPDETORD");
    snprintf(job.overrides[0].to_file, sizeof(job.overrides[0].to_file),
             "DETORD");
    snprintf(job.overrides[0].to_library, sizeof(job.overrides[0].to_library),
             "QTEMP");
    job.n_overrides = 1;
    if (ibmi_cl_resolve_override(&job, "TMPDETORD", resolved,
                                 sizeof(resolved)) != 0
            || strcmp(resolved, target) != 0
            || ibmi_cl_resolve_override(&job, "OTHER", resolved,
                                        sizeof(resolved)) != 1) {
        fail("ibmi_cl_resolve_override hit/miss failed");
        ppc_machine_free(&m);
        return -1;
    }
    snprintf(job.overrides[0].to_library, sizeof(job.overrides[0].to_library),
             "NOSUCHLIB");
    if (ibmi_cl_resolve_override(&job, "TMPDETORD", resolved,
                                 sizeof(resolved)) != -1) {
        fail("ibmi_cl_resolve_override accepted unknown library");
        ppc_machine_free(&m);
        return -1;
    }
    ppc_machine_free(&m);
    /* Missing CL arena in a 3 MiB machine with no_recording fails closed */
    ppc_machine_init(&m, 0x300000);
    init_job(&job, work);
    m.no_recording = 1;
    m.gpr[2] = 0x100000ull;
    m.partial[2] = 0;
    m.has_chkbi_import = 1;
    m.chkbi_toc_offset = 40;
    m.cl_job = &job;
    write_pointer(&m, 0x100000ull + 40u, 0x148210ull);
    if (ibmi_cl_install_first_command(&m, err, sizeof(err)) == 0
            || strstr(err, "no CL runtime arena mapped") == NULL) {
        fail("missing CL arena did not fail closed");
        ppc_machine_free(&m);
        return -1;
    }
    ppc_machine_free(&m);
    return 0;
}

static int test_opm_cl_call(const char *parent_work)
{
    PpcMachine m;
    IbmiClJob job;
    MockCallCapture cap;
    char work[1024];
    char lib_dir[1050];
    char qtemp_dir[1050];
    char err[256];
    uint8_t opm_page[0x200];
    uint64_t r12 = 0x210000ull;
    uint64_t ctrl = r12 + 0x3a0u;
    uint64_t arglist = 0x187d00ull;
    uint64_t slot0 = r12 + 0x0d0u;
    uint64_t slot_call = r12 + 0x0f0u;
    uint64_t cuid_addr = 0x300090ull;
    static const uint8_t cuid_val[3] = {0x00, 0x04, 0x2F};

    snprintf(work, sizeof(work), "%s/opm-cl", parent_work);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib", work);
    snprintf(qtemp_dir, sizeof(qtemp_dir), "%s/qtemp", work);
    if ((mkdir(work, 0700) != 0 && errno != EEXIST)
            || (mkdir(lib_dir, 0700) != 0 && errno != EEXIST)
            || (mkdir(qtemp_dir, 0700) != 0 && errno != EEXIST)) {
        fail("cannot create opm-cl test directories");
        return -1;
    }
    if (load_object_block("OPM", 0xa000u, sizeof(opm_page), opm_page) != 0) {
        fail("cannot load OPM.obj associated space");
        return -1;
    }

    ppc_machine_init(&m, 0x400000);
    init_job(&job, work);
    memset(&cap, 0, sizeof(cap));
    job.call_program = mock_call_cb;
    job.call_program_ctx = &cap;
    m.no_recording = 1;
    m.has_chkbi_import = 0;
    m.cl_job = &job;

    /* Negative: without OPM CL command table and without Qcl_CHKBI import,
     * installation must fail closed. */
    if (ibmi_cl_install_first_command(&m, err, sizeof(err)) == 0
            || strstr(err, "TOC+40 is not a verified Qcl_CHKBI import") == NULL) {
        fail("OPM install succeeded without CL associated-space table");
        ppc_machine_free(&m);
        return -1;
    }

    /* Install OPM associated space at 0xa000 and verify arena + PCO cell. */
    ppc_write_bytes(&m, 0xa000u, opm_page, sizeof(opm_page));
    if (ibmi_cl_install_first_command(&m, err, sizeof(err)) != 0) {
        fprintf(stderr, "  opm install: %s\n", err);
        fail("OPM CL arena install failed");
        ppc_machine_free(&m);
        return -1;
    }
    if (job.chkbi_origin == 0 || job.chkbi_pco == 0
            || ppc_read_u64(&m, job.chkbi_pco) != 0x8000000000000000ull
            || ppc_read_u64(&m, job.chkbi_pco + 8u) != job.chkbi_origin) {
        fail("OPM CL arena did not install PCO SEPT pointer");
        ppc_machine_free(&m);
        return -1;
    }

    /* Negative: QCLCLCPR before *QCL_INIT must fail closed. */
    write_arglist1(&m, arglist, slot_call, r12 + 0x120u);
    m.gpr[3] = arglist;
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1370ull,
                         "QCLCLCPR called before QCLRSLV init") != 0) {
        ppc_machine_free(&m);
        return -1;
    }

    /* Negative: calling *QCL_CLNUP (SEPT+0x1390) via scv 0x440000e1 fails closed. */
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1390ull,
                         "object *QCL_CLNUP is a system API") != 0) {
        ppc_machine_free(&m);
        return -1;
    }

    /* Run *QCL_INIT (QCLRSLV, SEPT+0x13b0) on ctrl. */
    write_arglist1(&m, arglist, slot0, ctrl);
    m.gpr[3] = arglist;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x13b0ull) != 0) {
        ppc_machine_free(&m);
        return -1;
    }

    /* Stage OPM frame pointers and &CUID in QCAWAREA (space2). */
    write_pointer(&m, r12 + 0x120u, 0x8000000000000000ull);
    write_pointer(&m, r12 + 0x128u, job.chkbi_space2);
    ppc_set_tag(&m, r12 + 0x120u, 0x8000000000000000ull);
    write_pointer(&m, r12 + 0x130u, 0x8000000000000000ull);
    write_pointer(&m, r12 + 0x138u, ctrl);
    ppc_set_tag(&m, r12 + 0x130u, 0x8000000000000000ull);
    write_pointer(&m, job.chkbi_space2, 0x8000000000000000ull);
    write_pointer(&m, job.chkbi_space2 + 8u, cuid_addr);
    ppc_set_tag(&m, job.chkbi_space2, 0x8000000000000000ull);
    ppc_write_bytes(&m, cuid_addr, cuid_val, sizeof(cuid_val));

    /* Negative: stmt_no != 1 must fail closed. */
    ppc_write(&m, r12 + 0x328u, 2u, 2u);
    ppc_write(&m, r12 + 0x450u, 2u, 1u);
    write_arglist1(&m, arglist, slot_call, r12 + 0x120u);
    m.gpr[3] = arglist;
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1370ull,
                         "stmt 2 not modelled") != 0) {
        ppc_machine_free(&m);
        return -1;
    }

    /* Negative: argc mismatch against descriptor must fail closed. */
    ppc_write(&m, r12 + 0x328u, 2u, 1u);
    ppc_write(&m, r12 + 0x450u, 2u, 0u);
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1370ull,
                         "mismatches descriptor") != 0) {
        ppc_machine_free(&m);
        return -1;
    }

    /* Negative: unknown arg0 value bytes must fail closed. */
    ppc_write(&m, r12 + 0x450u, 2u, 1u);
    ppc_mark_unknown(&m, cuid_addr, sizeof(cuid_val));
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1370ull,
                         "arg[0] value") != 0) {
        ppc_machine_free(&m);
        return -1;
    }

    /* Positive: QCLCLCPR decodes *LIBL/ORD100C, forwards packed 00042f, and
     * mirrors the 0x64-byte call record into r12+0x164. */
    ppc_write_bytes(&m, cuid_addr, cuid_val, sizeof(cuid_val));
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1370ull) != 0
            || cap.calls != 1
            || strcmp(cap.program, "ORD100C") != 0
            || strcmp(cap.library, "*LIBL") != 0
            || cap.arg_len != 3u
            || memcmp(cap.arg_bytes, cuid_val, 3u) != 0
            || ppc_read_u16(&m, r12 + 0x164u + 60u) != 0x3001u) {
        fail("OPM QCLCLCPR did not invoke ORD100C with packed CUID");
        ppc_machine_free(&m);
        return -1;
    }

    /* Positive: *QCL_CLEAN (QCLRTNE, SEPT+0x1380) succeeds. */
    write_arglist1(&m, arglist, slot0, ctrl);
    m.gpr[3] = arglist;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1380ull) != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    ppc_machine_free(&m);
    return 0;
}

static size_t put_tlv_ebcdic(uint8_t *dst, const char *ascii)
{
    size_t i, n = strlen(ascii);
    for (i = 0; i < n; i++) {
        int b;
        uint8_t enc = 0x40u;
        for (b = 0; b < 256; b++) {
            if (ibmi_cp037[b] == (unsigned char)ascii[i]) {
                enc = (uint8_t)b;
                break;
            }
        }
        dst[i] = enc;
    }
    return n;
}

static size_t append_cl_hdr_str(uint8_t *buf, size_t off, uint16_t tag,
                                const char *text)
{
    size_t n = strlen(text);
    buf[off++] = (uint8_t)(tag >> 8);
    buf[off++] = (uint8_t)tag;
    buf[off++] = 0; buf[off++] = 0;
    buf[off++] = (uint8_t)(n >> 8);
    buf[off++] = (uint8_t)n;
    off += put_tlv_ebcdic(buf + off, text);
    return off;
}

static size_t append_cl_var_param(uint8_t *buf, size_t off, const char *kw,
                                  uint32_t var_off, uint8_t var_type,
                                  uint16_t declared, const char *vname)
{
    size_t vn = strlen(vname);
    size_t inner = 2u + 4u + 4u + 2u + 4u + 2u + vn;
    uint32_t ot = (var_off << 8) | var_type;
    off = append_cl_hdr_str(buf, off, 0x8600u, kw);
    /* 0x8000 value list (1 item) */
    buf[off++] = 0x80u; buf[off++] = 0x00u;
    buf[off++] = 0x00u; buf[off++] = 0x01u;
    buf[off++] = (uint8_t)((inner + 2u) >> 8);
    buf[off++] = (uint8_t)(inner + 2u);
    buf[off++] = 0x00u; buf[off++] = 0x01u;
    /* 0x9200 variable ref */
    buf[off++] = 0x92u; buf[off++] = 0x00u;
    buf[off++] = 0; buf[off++] = 0; buf[off++] = 0; buf[off++] = 0;
    buf[off++] = (uint8_t)(ot >> 24); buf[off++] = (uint8_t)(ot >> 16);
    buf[off++] = (uint8_t)(ot >> 8);  buf[off++] = (uint8_t)ot;
    buf[off++] = (uint8_t)(declared >> 8); buf[off++] = (uint8_t)declared;
    buf[off++] = 0; buf[off++] = 0; buf[off++] = 0; buf[off++] = 0;
    buf[off++] = (uint8_t)(vn >> 8); buf[off++] = (uint8_t)vn;
    off += put_tlv_ebcdic(buf + off, vname);
    return off;
}

static size_t append_cl_lit_param(uint8_t *buf, size_t off, const char *kw,
                                  const char *val)
{
    size_t vn = strlen(val);
    size_t inner = 6u + vn;
    off = append_cl_hdr_str(buf, off, 0x8600u, kw);
    buf[off++] = 0x80u; buf[off++] = 0x00u;
    buf[off++] = 0x00u; buf[off++] = 0x01u;
    buf[off++] = (uint8_t)((inner + 2u) >> 8);
    buf[off++] = (uint8_t)(inner + 2u);
    buf[off++] = 0x00u; buf[off++] = 0x01u;
    off = append_cl_hdr_str(buf, off, 0x9600u, val);
    return off;
}

static size_t finish_cl_tlv(uint8_t *buf, size_t off)
{
    buf[off++] = 0x8bu; buf[off++] = 0x00u;
    buf[0] = (uint8_t)(off >> 24);
    buf[1] = (uint8_t)(off >> 16);
    buf[2] = (uint8_t)(off >> 8);
    buf[3] = (uint8_t)off;
    return off;
}

static int test_rtvjoba_and_rtvsysval(const char *work)
{
    PpcMachine m;
    IbmiClJob job;
    char err[256];
    uint8_t blk[256];
    size_t len;
    uint64_t slot = 0x148210ull;
    uint64_t arglist = 0x180000ull;
    uint64_t slot0 = 0x180100ull;
    uint64_t ctrl = 0x181000ull;
    uint64_t var_base = 0x190000ull;
    uint64_t space1, space2;
    static const uint8_t want_ymd_star[4] = {0x5c, 0xe8, 0xd4, 0xc4}; /* *YMD */
    static const uint8_t want_ymd[3] = {0xe8, 0xd4, 0xc4};            /* YMD */
    static const uint8_t want_user[10] = {
        0xd9, 0xd6, 0xc2, 0xd2, 0xd9, 0xc1, 0xe4, 0xc4, 0xe8, 0x40
    }; /* ROBKRAUDY  */
    uint8_t sentinel[4] = {0xAA, 0xAA, 0xAA, 0xAA};

    memset(&m, 0, sizeof(m));
    ppc_machine_init(&m, 0x400000u);
    if (m.mem == NULL) {
        fail("rtvjoba/rtvsysval machine alloc failed");
        return -1;
    }
    init_job(&job, work);
    m.no_recording = 1;
    m.gpr[2] = 0x100000u;
    m.partial[2] = 0;
    m.has_chkbi_import = 1;
    m.chkbi_toc_offset = 40;
    m.cl_job = &job;
    job.machine = &m;
    snprintf(m.job_user, sizeof(m.job_user), "ROBKRAUDY");
    write_pointer(&m, 0x100000u + 40u, slot);
    if (ibmi_cl_install_first_command(&m, err, sizeof(err)) != 0) {
        fprintf(stderr, "  rtvjoba install: %s\n", err);
        fail("rtvjoba install_first_command failed");
        ppc_machine_free(&m);
        return -1;
    }
    write_arglist1(&m, arglist, slot0, ctrl);
    m.gpr[3] = arglist;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x13b0ull) != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    space1 = job.chkbi_space1;
    space2 = job.chkbi_space2;
    /* Install automatic variable frame pointer at space1+0x70. */
    write_pointer(&m, space1 + 0x70u, 0x8000000000000000ull);
    write_pointer(&m, space1 + 0x78u, var_base);
    ppc_set_tag(&m, space1 + 0x70u, 0x8000000000000000ull);

    /* 1. Positive RTVJOBA DATFMT(&JOBFMT) USER(&USR) into unknown buffers */
    ppc_mark_unknown(&m, var_base, 32u);
    len = append_cl_hdr_str(blk, 4u, 0x8200u, "RTVJOBA");
    len = append_cl_var_param(blk, len, "DATFMT", 0u, 0x04u, 4u, "&JOBFMT");
    len = append_cl_var_param(blk, len, "USER", 16u, 0x04u, 10u, "&USR");
    len = finish_cl_tlv(blk, len);
    ppc_write_bytes(&m, space2, blk, len);
    write_word(&m, space1 + 0xCDu, (uint32_t)len);
    write_arglist1(&m, arglist, slot0, space1);
    m.gpr[3] = arglist;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1140ull) != 0
            || ppc_mem_unknown_any(&m, var_base, 4u)
            || memcmp(m.mem + var_base, want_ymd_star, 4u) != 0
            || ppc_mem_unknown_any(&m, var_base + 16u, 10u)
            || memcmp(m.mem + var_base + 16u, want_user, 10u) != 0) {
        fail("RTVJOBA DATFMT/USER output mismatch");
        ppc_machine_free(&m);
        return -1;
    }

    /* 2. Negative RTVJOBA with non-*CHAR (*DEC 0x03) target fails closed */
    ppc_write_bytes(&m, var_base + 32u, sentinel, 4u);
    len = append_cl_hdr_str(blk, 4u, 0x8200u, "RTVJOBA");
    len = append_cl_var_param(blk, len, "DATFMT", 32u, 0x03u, 5u, "&BADDEC");
    len = finish_cl_tlv(blk, len);
    ppc_write_bytes(&m, space2, blk, len);
    write_word(&m, space1 + 0xCDu, (uint32_t)len);
    m.gpr[3] = arglist; m.partial[3] = 0;
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1140ull,
                         "invalid *CHAR output variable") != 0
            || memcmp(m.mem + var_base + 32u, sentinel, 4u) != 0) {
        fail("RTVJOBA bad variable type did not fail closed");
        ppc_machine_free(&m);
        return -1;
    }

    /* 3. Positive RTVSYSVAL SYSVAL(QDATFMT) RTNVAR(&SYSVALFMT) */
    ppc_mark_unknown(&m, var_base + 48u, 3u);
    len = append_cl_hdr_str(blk, 4u, 0x8200u, "RTVSYSVAL");
    len = append_cl_lit_param(blk, len, "SYSVAL", "QDATFMT");
    len = append_cl_var_param(blk, len, "RTNVAR", 48u, 0x04u, 3u, "&SYSVALFMT");
    len = finish_cl_tlv(blk, len);
    ppc_write_bytes(&m, space2, blk, len);
    write_word(&m, space1 + 0xCDu, (uint32_t)len);
    m.gpr[3] = arglist; m.partial[3] = 0;
    if (run_ok_slot(&m, &job, SITE, job.chkbi_origin + 0x1140ull) != 0
            || ppc_mem_unknown_any(&m, var_base + 48u, 3u)
            || memcmp(m.mem + var_base + 48u, want_ymd, 3u) != 0) {
        fail("RTVSYSVAL QDATFMT output mismatch");
        ppc_machine_free(&m);
        return -1;
    }

    /* 4. Negative RTVSYSVAL unmodelled SYSVAL(QTIME) fails closed */
    ppc_write_bytes(&m, var_base + 64u, sentinel, 4u);
    len = append_cl_hdr_str(blk, 4u, 0x8200u, "RTVSYSVAL");
    len = append_cl_lit_param(blk, len, "SYSVAL", "QTIME");
    len = append_cl_var_param(blk, len, "RTNVAR", 64u, 0x04u, 6u, "&TM");
    len = finish_cl_tlv(blk, len);
    ppc_write_bytes(&m, space2, blk, len);
    write_word(&m, space1 + 0xCDu, (uint32_t)len);
    m.gpr[3] = arglist; m.partial[3] = 0;
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1140ull,
                         "system value QTIME not modelled") != 0
            || memcmp(m.mem + var_base + 64u, sentinel, 4u) != 0) {
        fail("RTVSYSVAL QTIME did not fail closed");
        ppc_machine_free(&m);
        return -1;
    }

    /* 5. Negative RTVSYSVAL undersized *CHAR(2) target fails closed */
    ppc_write_bytes(&m, var_base + 80u, sentinel, 4u);
    len = append_cl_hdr_str(blk, 4u, 0x8200u, "RTVSYSVAL");
    len = append_cl_lit_param(blk, len, "SYSVAL", "QDATFMT");
    len = append_cl_var_param(blk, len, "RTNVAR", 80u, 0x04u, 2u, "&SHORT");
    len = finish_cl_tlv(blk, len);
    ppc_write_bytes(&m, space2, blk, len);
    write_word(&m, space1 + 0xCDu, (uint32_t)len);
    m.gpr[3] = arglist; m.partial[3] = 0;
    if (expect_slot_stop(&m, &job, SITE, job.chkbi_origin + 0x1140ull,
                         "invalid *CHAR output variable") != 0
            || memcmp(m.mem + var_base + 80u, sentinel, 4u) != 0) {
        fail("RTVSYSVAL undersized target did not fail closed");
        ppc_machine_free(&m);
        return -1;
    }

    ppc_machine_free(&m);
    return 0;
}

int main(int argc, char **argv)
{
    PpcMachine machine;
    IbmiClJob job;
    char template[] = "/tmp/cl-commands-unit-XXXXXX";
    char *work;
    char source[1024];
    char target[1024];
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strcmp(argv[i], "--object-root") == 0 && i + 1 < argc) {
            object_root = argv[++i];
        } else {
            fprintf(stderr, "usage: %s --root DIR --object-root DIR\n",
                    argv[0]);
            return 2;
        }
    }
    work = mkdtemp(template);
    if (work == NULL) {
        perror("mkdtemp");
        return 2;
    }
    snprintf(source, sizeof(source), "%s/lib", work);
    snprintf(target, sizeof(target), "%s/qtemp", work);
    if (mkdir(source, 0700) != 0 || mkdir(target, 0700) != 0) {
        perror("mkdir");
        return 2;
    }
    store_paths(work, source, sizeof(source), target, sizeof(target));
    if (create_source_store(source) != 0) {
        fail("cannot create the source store");
        return 1;
    }
    ppc_machine_init(&machine, 0x300000);
    if (machine.mem == NULL) {
        fail("cannot allocate the machine");
        return 1;
    }
    init_job(&job, work);
    add_var(&job, "CUID", "00001");
    add_var(&job, "ORD", "00001");
    add_var(&job, "FILENAME", "Custord00001.pdf");
    add_var(&job, "PATH", "/tmp");
    /* The service must not write the caller's feedback block. */
    {
        uint8_t before[16];
        size_t i2;
        for (i2 = 0; i2 < sizeof(before); i2++) {
            before[i2] = machine.mem[ARG_BLOCK + i2];
        }
        test_unresolved_r4(&machine, &job);
        for (i2 = 0; i2 < sizeof(before); i2++) {
            if (before[i2] != machine.mem[ARG_BLOCK + i2]) {
                fail("command wrote the caller argument block");
                break;
            }
        }
    }
    test_install_first_command(&machine, &job);
    test_install_requires_chkbi_import(&machine, &job);
    test_install_origin_underflow(&machine, &job);
    test_unmeasured_chkbi_slot(&machine, &job);
    test_unknown_pointer(&machine, &job);
    test_uncertain_r4(&machine, &job);
    test_uncertain_first_quad(&machine, &job);
    test_wrong_pointer_type(&machine, &job);
    test_dltf_missing(&machine, &job);
    test_dltf_existing(&machine, &job, target, source);
    test_dltf_existing_result_lq(&machine, &job, target, source);
    test_crtdupobj(&machine, &job, target, source);
    test_ovrdbf(&machine, &job);
    test_call(&machine, &job);
    test_cvtspdf(&machine, &job);
    test_unsupported_parameter(&machine, &job);
    test_duplicate_keyword(&machine, &job, target);
    test_too_many_values(&machine, &job, target);
    test_dltf_dependents(&machine, &job, target);
    test_token_name_mismatch(&machine, &job);
    {
        IbmiClJob chgvar;
        init_job(&chgvar, work);
        add_var(&chgvar, "ORD", "00001");
        add_varaddr(&chgvar, "FILENAME", -144, 50);
        test_text_name_mismatch(&machine, &chgvar);
        test_chgvar_split(&machine, &chgvar);
        test_chgvar_continued(&machine, &chgvar);
        test_chgvar_closed(&machine, &chgvar);
    }
    test_chkbi_no_recording_and_crtord(work);
    test_opm_cl_call(work);
    test_rtvjoba_and_rtvsysval(work);
    ppc_machine_free(&machine);
    if (failures != 0) {
        fprintf(stderr, "cl-commands-unit: %d failure(s)\n", failures);
        return 1;
    }
    printf("cl-commands-unit: PASS (r4 validation, origin install, "
           "unmeasured CHKBI slot, unknown pointer, uncertain/invalid "
           "pointer, DLTF CPF2105/delete/dependents/result-lq, CRTDUPOBJ "
           "duplicate/existing, OVRDBF, CALL, CVTSPLPDF, unsupported "
           "parameter, multiplicity, name mismatch, CHGVAR "
           "name/split/listing-join/closed)\n");
    return 0;
}
