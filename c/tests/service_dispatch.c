#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/ebcdic_tables.h"
#include "ibmi_cl.h"
#include "ibmi_name.h"
#include "ppc_machine.h"

static size_t allocation_calls;
static size_t hot_path_allocations;
static size_t hot_path_calls;
static int fail_next_realloc;
void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
    allocation_calls++;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    allocation_calls++;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
    allocation_calls++;
    if (fail_next_realloc) {
        fail_next_realloc = 0;
        return NULL;
    }
    return __real_realloc(ptr, size);
}

typedef struct {
    size_t calls;
    int saw_superseded;
    PpcServiceLog log;
    char buffer[8192];
} LogCapture;

static int capture_init(LogCapture *capture)
{
    FILE *file = tmpfile();
    if (file == NULL) return -1;
    capture->log.file = file;
    capture->log.buffer = capture->buffer;
    capture->log.capacity = sizeof(capture->buffer);
    if (setvbuf(file, capture->buffer, _IOFBF, sizeof(capture->buffer)) != 0) {
        fclose(file);
        return -1;
    }
    return 0;
}

static void capture_close(LogCapture *capture)
{
    if (capture->log.file != NULL) fclose((FILE *)capture->log.file);
    capture->log.file = NULL;
}

static int test_log(void *context, const PpcServiceDesc *service,
                    const PpcStub *stub, const char *program,
                    const char *superseded_rule)
{
    LogCapture *capture = context;
    if (service == NULL || stub == NULL || strcmp(program, "ADDNUM") != 0) {
        return -1;
    }
    capture->calls++;
    capture->saw_superseded = superseded_rule != NULL
                            && strcmp(superseded_rule, "rule-helper-site") == 0;
    return ppc_service_log_write(&capture->log, service, stub, program,
                                 superseded_rule);
}

static int machine_init(PpcMachine *machine, uint32_t word, int with_rule)
{
    ppc_machine_init(machine, 0x1000);
    if (machine->mem == NULL) {
        return -1;
    }
    snprintf(machine->program_name, sizeof(machine->program_name), "ADDNUM");
    machine->stubs = calloc(1, sizeof(PpcStub));
    if (machine->stubs == NULL) {
        ppc_machine_free(machine);
        return -1;
    }
    machine->n_stubs = 1;
    machine->stubs[0].site = 0x100;
    machine->stubs[0].kind = PPC_STUB_CONVERSION_HELPER;
    machine->stubs[0].word = word;
    machine->stubs[0].service_rule = -1;
    if (with_rule) {
        machine->rules = calloc(1, sizeof(PpcRule));
        machine->rule_counts = calloc(1, sizeof(uint64_t));
        if (machine->rules == NULL || machine->rule_counts == NULL) {
            ppc_machine_free(machine);
            return -1;
        }
        machine->n_rules = 1;
        machine->n_rule_counts = 1;
        snprintf(machine->rules[0].id, sizeof(machine->rules[0].id),
                 "rule-helper-site");
        machine->rules[0].has_site = 1;
        machine->rules[0].site = 0x100;
    }
    return 0;
}

static int trapped_call(PpcMachine *machine, PpcStub *stub,
                        const char *expected)
{
    int jumped = setjmp(machine->jump);
    if (jumped == 0) {
        ppc_run_stub(machine, stub);
        return -1;
    }
    return strstr(machine->stop_msg, expected) != NULL ? 0 : -1;
}

static int test_positive_and_superseded_counter(void)
{
    PpcMachine machine = {0};
    LogCapture capture = {0};
    char err[256];
    size_t start;
    if (capture_init(&capture) != 0) return -1;
    if (machine_init(&machine, 0x4B8001C3u, 1) != 0) {
        capture_close(&capture);
        return -1;
    }
    if (ppc_service_enable(&machine, "binary-to-packed-r3",
                           "signed-i64-r3-v1", 0, err, sizeof(err)) == 0
            || strstr(err, "un-superseded recording rule") == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    if (ppc_service_enable(&machine, "binary-to-packed-r3",
                           "signed-i64-r3-v1", 1, err, sizeof(err)) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    machine.gpr[3] = 1;
    machine.partial[3] = 0;
    allocation_calls = 0;
    start = allocation_calls;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls - start;
    hot_path_calls++;
    if (allocation_calls != start || machine.gpr[3] != 0x1Fu
            || machine.partial[3] != 0 || machine.rule_counts[0] != 0
            || machine.service_calls != 1 || capture.calls != 1
            || !capture.saw_superseded) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_duplicate_concrete_key(int fail_growth);
static int test_ambiguous_site_rules(void);

static int test_load_errors(void)
{
    PpcMachine machine = {0};
    char err[256];
    if (machine_init(&machine, 0x4B8001C3u, 0) != 0) {
        return -1;
    }
    if (ppc_service_enable(&machine, "not-a-service", NULL, 0,
                           err, sizeof(err)) == 0
            || strstr(err, "unknown service name") == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    if (ppc_service_enable(&machine, "binary-to-packed-r3",
                           "pointer-in-r3-v1", 0, err, sizeof(err)) == 0
            || strstr(err, "requires argument descriptor") == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    if (ppc_service_enable(&machine, "binary-to-packed-r3", NULL, 0,
                           err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "binary-to-packed-r3", NULL, 0,
                                 err, sizeof(err)) == 0
            || strstr(err, "duplicate key") == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    if (test_duplicate_concrete_key(0) != 0) {
        return -1;
    }
    return test_ambiguous_site_rules();
}

static int test_duplicate_concrete_key(int fail_growth)
{
    PpcMachine machine = {0};
    PpcStub *grown_stubs;
    char err[256];
    if (machine_init(&machine, 0x4B8001C3u, 0) != 0) return -1;
    grown_stubs = realloc(machine.stubs, 2 * sizeof(PpcStub));
    if (fail_growth) {
        if (grown_stubs != NULL) machine.stubs = grown_stubs;
        if (grown_stubs != NULL || fail_next_realloc != 0
                || machine.stubs == NULL || machine.n_stubs != 1) {
            ppc_machine_free(&machine);
            return -1;
        }
        ppc_machine_free(&machine);
        return 0;
    }
    if (grown_stubs == NULL) { ppc_machine_free(&machine); return -1; }
    machine.stubs = grown_stubs;
    machine.stubs[1] = machine.stubs[0];
    machine.n_stubs = 2;
    if (ppc_service_enable(&machine, "binary-to-packed-r3", NULL, 0,
                           err, sizeof(err)) == 0
            || strstr(err, "duplicate key") == NULL
            || machine.stubs[0].service != NULL
            || machine.stubs[1].service != NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

/* Two rules keyed by one call site are ambiguous.  The error must come from
 * the validation pass, so the first stub (whose site has one rule) is still
 * unbound when the second stub is rejected. */
static int test_ambiguous_site_rules(void)
{
    PpcMachine machine = {0};
    PpcStub *grown;
    char err[256];
    if (machine_init(&machine, 0x4B8001C3u, 0) != 0) return -1;
    grown = realloc(machine.stubs, 2 * sizeof(PpcStub));
    if (grown == NULL) { ppc_machine_free(&machine); return -1; }
    machine.stubs = grown;
    machine.stubs[1] = machine.stubs[0];
    machine.stubs[1].site = 0x200;
    machine.n_stubs = 2;
    machine.rules = calloc(3, sizeof(PpcRule));
    machine.rule_counts = calloc(3, sizeof(uint64_t));
    if (machine.rules == NULL || machine.rule_counts == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.n_rules = 3;
    machine.n_rule_counts = 3;
    snprintf(machine.rules[0].id, sizeof(machine.rules[0].id),
             "rule-site-100");
    machine.rules[0].has_site = 1;
    machine.rules[0].site = 0x100;
    snprintf(machine.rules[1].id, sizeof(machine.rules[1].id),
             "rule-site-200-a");
    machine.rules[1].has_site = 1;
    machine.rules[1].site = 0x200;
    snprintf(machine.rules[2].id, sizeof(machine.rules[2].id),
             "rule-site-200-b");
    machine.rules[2].has_site = 1;
    machine.rules[2].site = 0x200;
    if (ppc_service_enable(&machine, "binary-to-packed-r3", NULL, 1,
                           err, sizeof(err)) == 0
            || strstr(err, "ambiguous recording rules") == NULL
            || strstr(err, "rule-site-200-a") == NULL
            || strstr(err, "rule-site-200-b") == NULL
            || strstr(err, "0x200") == NULL
            || machine.stubs[0].service != NULL
            || machine.stubs[1].service != NULL
            || machine.stubs[0].service_rule != -1
            || machine.stubs[1].service_rule != -1) {
        fprintf(stderr, "service-dispatch: ambiguous-rule assertion failed: "
                "%s\n", err);
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

static int test_service_log_io_failures(void)
{
    PpcServiceLog log = {0};
    PpcStub stub = {0};
    const PpcServiceDesc *service = ppc_service_by_name("binary-to-packed-r3");
    char output[256];
    FILE *file;
    if (service == NULL) return -1;
    file = tmpfile();
    if (file == NULL) return -1;
    log.file = file;
    stub.site = 0x100;
    if (ppc_service_log_write(&log, service, &stub, "A\"\nB", "R\\\t") != 0
            || fflush(file) != 0 || fseek(file, 0, SEEK_SET) != 0
            || fgets(output, sizeof(output), file) == NULL
            || strstr(output, "A\\\"\\u000aB") == NULL
            || strstr(output, "R\\\\\\u0009") == NULL) {
        fclose(file);
        return -1;
    }
    fclose(file);
    file = fopen("/dev/full", "wb");
    if (file == NULL) return 0;
    (void)setvbuf(file, NULL, _IONBF, 0);
    log.file = file;
    if (ppc_service_log_write(&log, service, &stub, "ADDNUM", NULL) == 0) {
        fclose(file);
        return -1;
    }
    fclose(file);
    return 0;
}

static int test_unknown_input_stops_without_fallback(void)
{
    PpcMachine machine = {0};
    LogCapture capture = {0};
    char err[256];
    if (capture_init(&capture) != 0) return -1;
    if (machine_init(&machine, 0x4B8001C3u, 1) != 0) {
        capture_close(&capture);
        return -1;
    }
    if (ppc_service_enable(&machine, "binary-to-packed-r3", NULL, 1,
                           err, sizeof(err)) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    machine.gpr[3] = 1;
    machine.partial[3] = 1;
    if (trapped_call(&machine, &machine.stubs[0],
                     "r3 holds unknown bits") != 0
            || machine.rule_counts[0] != 0 || machine.service_calls != 1) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static void put_be64(uint8_t *p, uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        p[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

/* Emulator-owned handles from the object table, not native dump quads. */
#define QUSCRTUS_POINTER (IBMI_HANDLE_BASE + 1ull)
#define QUSPTRUS_POINTER (IBMI_HANDLE_BASE + 2ull)
#define QSQROUTE_POINTER (IBMI_HANDLE_BASE + 3ull)
#define QSYS_POINTER (IBMI_HANDLE_BASE + 4ull)

static void plant_api_pointer(PpcMachine *machine, uint64_t slot,
                              uint64_t identity)
{
    memset(machine->mem + slot, 0, 16);
    machine->mem[slot] = 0x00;
    put_be64(machine->mem + slot + 8, identity);
    ppc_set_tag(machine, slot, 0);
    machine->gpr[4] = slot;
    machine->partial[4] = 0;
}

static int curruser_machine(PpcMachine *machine, PpcStub *stub)
{
    memset(machine, 0, sizeof(*machine));
    ppc_machine_init(machine, 0x1000);
    if (machine->mem == NULL) {
        return -1;
    }
    snprintf(machine->program_name, sizeof(machine->program_name), "ADDNUM");
    machine->stubs = calloc(1, sizeof(*machine->stubs));
    if (machine->stubs == NULL) {
        ppc_machine_free(machine);
        return -1;
    }
    machine->n_stubs = 1;
    stub->site = 0x150100;
    stub->kind = PPC_STUB_BOUNDARY;
    stub->service_rule = -1;
    snprintf(stub->label, sizeof(stub->label), "_QRNX_GET_CURRUSER");
    snprintf(stub->name, sizeof(stub->name), "_QRNX_GET_CURRUSER");
    machine->stubs[0] = *stub;
    machine->lr = 0x4180;
    machine->gpr[3] = 0x200;
    machine->partial[3] = 0;
    /* descriptor +32: known tag 0x80 and the output address. */
    machine->mem[0x220] = 0x80;
    put_be64(machine->mem + 0x228, 0x300);
    machine->job_user_set = 1;
    snprintf(machine->job_user, sizeof(machine->job_user), "ROBKRAUDY");
    return 0;
}

/* 10 CP037 bytes, no caller-visible return register, no allocation. */
static int test_curruser_handler(void)
{
    static const uint8_t result[10] = {0xD9, 0xD6, 0xC2, 0xD2, 0xD9,
                                       0xC1, 0xE4, 0xC4, 0xE8, 0x40};
    static const uint8_t two[10] = {0xC1, 0xC2, 0x40, 0x40, 0x40,
                                    0x40, 0x40, 0x40, 0x40, 0x40};
    PpcMachine machine;
    PpcStub stub = {0};
    LogCapture capture = {0};
    char err[256];
    if (capture_init(&capture) != 0) return -1;
    if (curruser_machine(&machine, &stub) != 0) {
        capture_close(&capture);
        return -1;
    }
    if (ppc_service_enable(&machine, "curruser",
                           "descriptor-plus32-output-10-v1", 0,
                           err, sizeof(err)) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    /* No user is a loud stop, never a default. */
    machine.job_user_set = 0;
    if (trapped_call(&machine, &machine.stubs[0],
                     "no job user configured") != 0) {
        fprintf(stderr, "curruser: missing-user fallback assertion failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.job_user_set = 1;
    snprintf(machine.job_user, sizeof(machine.job_user), "ROBKRAUDY");
    capture.calls = 0;
    machine.service_calls = 0;
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (allocation_calls != 0 || capture.calls != 1
            || machine.pc != 0x4180 || machine.lr != 0x4180
            || machine.service_calls != 1
            || machine.partial[0] != PPC_MASK64
            || machine.partial[3] != PPC_MASK64
            || machine.partial[12] != PPC_MASK64
            || machine.partial[2] != 0
            || memcmp(machine.mem + 0x300, result, sizeof(result)) != 0) {
        fprintf(stderr, "curruser: output/register/allocation assertion "
                "failed alloc=%zu log=%zu pc=%llx lr=%llx svc=%llu p0=%llx "
                "p3=%llx p12=%llx p2=%llx bytes=%02x%02x%02x%02x%02x"
                "%02x%02x%02x%02x%02x\n", allocation_calls, capture.calls,
                (unsigned long long)machine.pc,
                (unsigned long long)machine.lr,
                (unsigned long long)machine.service_calls,
                (unsigned long long)machine.partial[0],
                (unsigned long long)machine.partial[3],
                (unsigned long long)machine.partial[12],
                (unsigned long long)machine.partial[2],
                machine.mem[0x300], machine.mem[0x301], machine.mem[0x302],
                machine.mem[0x303], machine.mem[0x304], machine.mem[0x305],
                machine.mem[0x306], machine.mem[0x307], machine.mem[0x308],
                machine.mem[0x309]);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    /* Two-character user: CP037 letters then blank padding. */
    snprintf(machine.job_user, sizeof(machine.job_user), "AB");
    machine.pc = 0;
    machine.gpr[3] = 0x200;
    machine.partial[3] = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    if (memcmp(machine.mem + 0x300, two, sizeof(two)) != 0) {
        fprintf(stderr, "curruser: blank padding assertion failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.job_user_set = 1;
    snprintf(machine.job_user, sizeof(machine.job_user), "12345678901");
    machine.gpr[3] = 0x200;
    machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[0], "10") != 0) {
        fprintf(stderr, "curruser: >10 character assertion failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static void put_be32(uint8_t *p, uint32_t value)
{
    int i;
    for (i = 0; i < 4; i++) {
        p[i] = (uint8_t)(value >> (24 - 8 * i));
    }
}

static void write_arg_descriptor(PpcMachine *machine, uint64_t desc,
                                 uint64_t target)
{
    memset(machine->mem + desc, 0, 16);
    machine->mem[desc] = 0x80;
    put_be64(machine->mem + desc + 8, target);
    ppc_set_tag(machine, desc, 0x8000000000000000ull);
}

static void write_arg_list(PpcMachine *machine, uint64_t block,
                           const uint64_t *targets, size_t count)
{
    size_t i;
    put_be32(machine->mem + block, (uint32_t)count);
    put_be32(machine->mem + block + 4, (uint32_t)count);
    for (i = 0; i < count; i++) {
        uint64_t desc = block + 0x100 + 0x20 * i;
        write_arg_descriptor(machine, desc, targets[i]);
        put_be64(machine->mem + block + 8 + 8 * i, desc);
    }
}

static int user_space_machine(PpcMachine *machine)
{
    PpcStub crt = {0};
    PpcStub ptr = {0};
    memset(machine, 0, sizeof(*machine));
    ppc_machine_init(machine, 0x400000);
    if (machine->mem == NULL) {
        return -1;
    }
    snprintf(machine->program_name, sizeof(machine->program_name), "ADDNUM");
    machine->stubs = calloc(2, sizeof(*machine->stubs));
    if (machine->stubs == NULL) {
        ppc_machine_free(machine);
        return -1;
    }
    machine->n_stubs = 2;
    crt.site = 0x431c;
    crt.kind = PPC_STUB_RECORDING_SCV;
    crt.word = 0x440000E1u;
    crt.service_rule = -1;
    snprintf(crt.name, sizeof(crt.name), "scv@0x431c");
    ptr.site = 0x445c;
    ptr.kind = PPC_STUB_RECORDING_SCV;
    ptr.word = 0x440000E1u;
    ptr.service_rule = -1;
    snprintf(ptr.name, sizeof(ptr.name), "scv@0x445c");
    machine->stubs[0] = crt;
    machine->stubs[1] = ptr;
    return 0;
}

/* QUSCRTUS fills with the caller's initial byte, *YES replaces in place and
 * QUSPTRUS writes the native 0x80-tagged 16-byte pointer.  The table rows
 * below are the handler contract; allocation is counted around every call. */
static int test_user_space_handler(void)
{
    static const uint8_t name[20] = {0xE3, 0xC2, 0xE3, 0xD7, 0xD7, 0x40,
                                     0x40, 0x40, 0x40, 0x40, 0xD3, 0xC9,
                                     0xC2, 0x40, 0x40, 0x40, 0x40, 0x40,
                                     0x40, 0x40};
    static const uint8_t absent[20] = {0xD5, 0xD6, 0xE2, 0xD7, 0x40, 0x40,
                                       0x40, 0x40, 0x40, 0x40, 0xD3, 0xC9,
                                       0xC2, 0x40, 0x40, 0x40, 0x40, 0x40,
                                       0x40, 0x40};
    static const uint8_t attr[10] = {0xD3, 0xD6, 0xC7, 0x40, 0x40,
                                     0x40, 0x40, 0x40, 0x40, 0x40};
    static const uint8_t auth[10] = {0x5C, 0xC1, 0xD3, 0xD3, 0x40,
                                     0x40, 0x40, 0x40, 0x40, 0x40};
    static const uint8_t yes[10] = {0x5C, 0xE8, 0xC5, 0xE2, 0x40,
                                    0x40, 0x40, 0x40, 0x40, 0x40};
    static const uint8_t no[10] = {0x5C, 0xD5, 0xD6, 0x40, 0x40,
                                   0x40, 0x40, 0x40, 0x40, 0x40};
    PpcMachine machine;
    LogCapture capture = {0};
    uint64_t targets[8];
    uint64_t name_at = 0x101000;
    uint64_t attr_at = 0x101100;
    uint64_t size_at = 0x101110;
    uint64_t initial_at = 0x101120;
    uint64_t auth_at = 0x101130;
    uint64_t text_at = 0x101140;
    uint64_t yes_at = 0x101180;
    uint64_t no_at = 0x101190;
    uint64_t errcod_at = 0x101200;
    uint64_t ptr_at = 0x101300;
    char err[256];
    size_t i;
    if (capture_init(&capture) != 0) return -1;
    if (user_space_machine(&machine) != 0) {
        capture_close(&capture);
        return -1;
    }
    if (ppc_service_enable(&machine, "quscrtus",
                           "scv-arglist-8-quscrtus-v1", 0, err,
                           sizeof(err)) != 0
            || ppc_service_enable(&machine, "qusptrus",
                                  "scv-arglist-2-qusptrus-v1", 0, err,
                                  sizeof(err)) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    memcpy(machine.mem + name_at, name, sizeof(name));
    memcpy(machine.mem + attr_at, attr, sizeof(attr));
    put_be32(machine.mem + size_at, 32);
    machine.mem[initial_at] = 0xAB;
    memcpy(machine.mem + auth_at, auth, sizeof(auth));
    machine.mem[text_at] = 0x40;
    memcpy(machine.mem + yes_at, yes, sizeof(yes));
    memcpy(machine.mem + no_at, no, sizeof(no));
    put_be32(machine.mem + errcod_at, 256);
    targets[0] = name_at; targets[1] = attr_at; targets[2] = size_at;
    targets[3] = initial_at; targets[4] = auth_at; targets[5] = text_at;
    targets[6] = yes_at; targets[7] = errcod_at;
    write_arg_list(&machine, 0x100000, targets, 8);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (allocation_calls != 0 || machine.n_user_spaces != 1
            || machine.pc != 0x4320
            || memcmp(machine.user_spaces[0].name, name, sizeof(name)) != 0
            || machine.user_spaces[0].size != 32
            || machine.user_spaces[0].initial != 0xAB) {
        fprintf(stderr, "qucrtus: create row failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    for (i = 0; i < 32; i++) {
        if (machine.mem[machine.user_spaces[0].address + i] != 0xAB) {
            fprintf(stderr, "qucrtus: initial fill byte %zu is not 0xab\n", i);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    /* QUSPTRUS returns the native form: tag quad then the buffer address. */
    targets[0] = name_at;
    targets[1] = ptr_at;
    write_arg_list(&machine, 0x100800, targets, 2);
    machine.gpr[3] = 0x100800;
    machine.partial[3] = 0;
    plant_api_pointer(&machine, 0x102000, QUSPTRUS_POINTER);
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[1]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    {
        uint64_t address = 0;
        int k;
        for (k = 0; k < 8; k++) {
            address = (address << 8) | machine.mem[ptr_at + 8 + k];
        }
        if (allocation_calls != 0 || machine.pc != 0x4460
                || machine.mem[ptr_at] != 0x80
                || (machine.mem_tags[ptr_at >> 4]
                    != 0x8000000000000000ull)
                || address != machine.user_spaces[0].address) {
            fprintf(stderr, "qusptrus: tagged pointer row failed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        for (k = 1; k < 8; k++) {
            if (machine.mem[ptr_at + k] != 0) {
                fprintf(stderr, "qusptrus: tag byte %d is not zero\n", k);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }
    }
    /* *YES replaces the existing row and refills with the new byte. */
    put_be32(machine.mem + size_at, 16);
    machine.mem[initial_at] = 0xCD;
    targets[0] = name_at; targets[1] = attr_at; targets[2] = size_at;
    targets[3] = initial_at; targets[4] = auth_at; targets[5] = text_at;
    targets[6] = yes_at; targets[7] = errcod_at;
    write_arg_list(&machine, 0x100000, targets, 8);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (allocation_calls != 0 || machine.n_user_spaces != 1
            || machine.user_spaces[0].size != 16
            || machine.user_spaces[0].initial != 0xCD) {
        fprintf(stderr, "qucrtus: replace *YES row failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    for (i = 0; i < 16; i++) {
        if (machine.mem[machine.user_spaces[0].address + i] != 0xCD) {
            fprintf(stderr, "qucrtus: replace fill byte %zu\n", i);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    /* Size 0 and size past the arena reject before *YES replace; the
     * existing row and its contents stay. */
    {
        uint64_t saved_address = machine.user_spaces[0].address;
        uint32_t saved_size = machine.user_spaces[0].size;
        uint8_t saved[16];
        memcpy(saved, machine.mem + saved_address, sizeof(saved));
        put_be32(machine.mem + size_at, 0);
        machine.gpr[3] = 0x100000;
        machine.partial[3] = 0;
        plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
        if (trapped_call(&machine, &machine.stubs[0],
                         "initial size must be positive") != 0
                || machine.n_user_spaces != 1
                || machine.user_spaces[0].size != saved_size
                || machine.user_spaces[0].address != saved_address
                || memcmp(machine.mem + saved_address, saved,
                          sizeof(saved)) != 0) {
            fprintf(stderr, "qucrtus: size-zero *YES left the space changed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_be32(machine.mem + size_at,
                 (uint32_t)machine.user_space_arena_size + 1u);
        machine.gpr[3] = 0x100000;
        machine.partial[3] = 0;
        plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
        if (trapped_call(&machine, &machine.stubs[0], "too large") != 0
                || machine.n_user_spaces != 1
                || machine.user_spaces[0].size != saved_size
                || memcmp(machine.mem + saved_address, saved,
                          sizeof(saved)) != 0) {
            fprintf(stderr, "qucrtus: too-large *YES left the space changed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_be32(machine.mem + size_at, 16);
    }
    /* Unknown r4 identity stops before any further write. */
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    plant_api_pointer(&machine, 0x102000, 0xdeadbeefcafebabeull);
    if (trapped_call(&machine, &machine.stubs[0],
                     "is not a known object") != 0
            || machine.n_user_spaces != 1
            || machine.user_spaces[0].size != 16) {
        fprintf(stderr, "qucrtus: unknown identity row failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    /* A space pointer (0x80) is not a system-pointer identity. */
    plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
    machine.mem[0x102000] = 0x80;
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[0], "invalid type/tag") != 0
            || machine.n_user_spaces != 1
            || machine.user_spaces[0].size != 16) {
        fprintf(stderr, "qucrtus: invalid type/tag row failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
    machine.unknown_tags[0x102000 >> 4] = 1;
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[0],
                     "pointer tag is unknown") != 0
            || machine.n_user_spaces != 1) {
        fprintf(stderr, "qucrtus: unknown tag row failed: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.unknown_tags[0x102000 >> 4] = 0;
    plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
    /* *NO with an existing name is a named stop, never a silent replace. */
    targets[6] = no_at;
    write_arg_list(&machine, 0x100000, targets, 8);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[0], "replace is *NO") != 0) {
        fprintf(stderr, "qucrtus: replace *NO row failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    /* An absent name is a named stop, not a zero pointer. */
    memcpy(machine.mem + name_at, absent, sizeof(absent));
    targets[0] = name_at;
    targets[1] = ptr_at;
    write_arg_list(&machine, 0x100800, targets, 2);
    machine.gpr[3] = 0x100800;
    machine.partial[3] = 0;
    plant_api_pointer(&machine, 0x102000, QUSPTRUS_POINTER);
    if (trapped_call(&machine, &machine.stubs[1],
                     "user-space table has no entry") != 0) {
        fprintf(stderr, "qusptrus: absent entry row failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

/* A machine without a reserved arena (below 4 MiB) has no user-space table
 * at all; QUSPTRUS must stop by name rather than return a zero pointer. */
static int test_user_space_no_arena(void)
{
    PpcMachine machine;
    PpcStub stub = {0};
    LogCapture capture = {0};
    uint64_t targets[2];
    char err[256];
    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x1000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    stub.site = 0x445c;
    stub.kind = PPC_STUB_RECORDING_SCV;
    stub.word = 0x440000E1u;
    stub.service_rule = -1;
    snprintf(stub.name, sizeof(stub.name), "scv@0x445c");
    machine.stubs[0] = stub;
    if (ppc_service_enable(&machine, "qusptrus",
                           "scv-arglist-2-qusptrus-v1", 0, err,
                           sizeof(err)) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    targets[0] = 0x600;
    targets[1] = 0x700;
    write_arg_list(&machine, 0x400, targets, 2);
    machine.gpr[3] = 0x400;
    machine.partial[3] = 0;
    plant_api_pointer(&machine, 0x200, QUSPTRUS_POINTER);
    if (trapped_call(&machine, &machine.stubs[0],
                     "no user-space table arena reserved") != 0) {
        fprintf(stderr, "qusptrus: no-arena row failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static void fill_quscrtus_create(PpcMachine *machine, uint64_t block)
{
    static const uint8_t name[20] = {0xE3, 0xC2, 0xE3, 0xD7, 0xD7, 0x40,
                                     0x40, 0x40, 0x40, 0x40, 0xD3, 0xC9,
                                     0xC2, 0x40, 0x40, 0x40, 0x40, 0x40,
                                     0x40, 0x40};
    static const uint8_t attr[10] = {0xD3, 0xD6, 0xC7, 0x40, 0x40,
                                     0x40, 0x40, 0x40, 0x40, 0x40};
    static const uint8_t auth[10] = {0x5C, 0xC1, 0xD3, 0xD3, 0x40,
                                     0x40, 0x40, 0x40, 0x40, 0x40};
    static const uint8_t yes[10] = {0x5C, 0xE8, 0xC5, 0xE2, 0x40,
                                    0x40, 0x40, 0x40, 0x40, 0x40};
    uint64_t targets[8];
    uint64_t name_at = 0x101000;
    memcpy(machine->mem + name_at, name, sizeof(name));
    memcpy(machine->mem + 0x101100, attr, sizeof(attr));
    put_be32(machine->mem + 0x101110, 32);
    machine->mem[0x101120] = 0xAB;
    memcpy(machine->mem + 0x101130, auth, sizeof(auth));
    machine->mem[0x101140] = 0x40;
    memcpy(machine->mem + 0x101180, yes, sizeof(yes));
    put_be32(machine->mem + 0x101200, 256);
    targets[0] = name_at;
    targets[1] = 0x101100;
    targets[2] = 0x101110;
    targets[3] = 0x101120;
    targets[4] = 0x101130;
    targets[5] = 0x101140;
    targets[6] = 0x101180;
    targets[7] = 0x101200;
    write_arg_list(machine, block, targets, 8);
    machine->gpr[3] = block;
    machine->partial[3] = 0;
}

/* Finding 1: a second caller at a PC other than LOG100's 0x431c reuses the
 * same QUSCRTUS handler through the r4 identity, not the site. */
static int test_user_space_synthetic_pc(void)
{
    PpcMachine machine;
    PpcStub stub = {0};
    LogCapture capture = {0};
    char err[256];
    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    stub.site = 0x5000;
    stub.kind = PPC_STUB_RECORDING_SCV;
    stub.word = 0x440000E1u;
    stub.service_rule = -1;
    snprintf(stub.name, sizeof(stub.name), "scv@0x5000");
    machine.stubs[0] = stub;
    if (ppc_service_enable(&machine, "quscrtus",
                           "scv-arglist-8-quscrtus-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "synthetic-pc: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    fill_quscrtus_create(&machine, 0x100000);
    plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (allocation_calls != 0 || machine.n_user_spaces != 1
            || machine.pc != 0x5004
            || machine.user_spaces[0].size != 32
            || machine.user_spaces[0].initial != 0xAB
            || machine.mem[machine.user_spaces[0].address] != 0xAB) {
        fprintf(stderr, "synthetic-pc: handler did not reuse QUSCRTUS\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

/* Finding 2: an arena that sits on a loaded image span is a named setup
 * error, raised before any service is enabled. */
static int test_user_space_arena_overlap(void)
{
    PpcMachine machine;
    char err[256];
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.n_stubs = 1;
    machine.stubs[0].site = 0x431c;
    machine.stubs[0].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[0].word = 0x440000E1u;
    machine.stubs[0].service_rule = -1;
    if (ppc_machine_add_owned_span(&machine, machine.user_space_base, 16)
            != 0) {
        ppc_machine_free(&machine);
        return -1;
    }
    if (ppc_service_enable(&machine, "quscrtus",
                           "scv-arglist-8-quscrtus-v1", 0, err,
                           sizeof(err)) == 0
            || strstr(err, "overlaps loaded image span") == NULL) {
        fprintf(stderr, "arena-overlap: enable did not name the overlap: %s\n",
                err);
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

/* Finding 1 (round 3): a zero-filled owned span overlapping the arena is a
 * named setup error.  Occupancy inferred from nonzero bytes or tags would
 * miss this span.  The arena bytes stay zero; ownership comes from the
 * loader descriptor, not from a write. */
static int test_user_space_zero_filled_owned_span(void)
{
    PpcMachine machine;
    char err[256];
    size_t i;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.n_stubs = 1;
    machine.stubs[0].site = 0x431c;
    machine.stubs[0].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[0].word = 0x440000E1u;
    machine.stubs[0].service_rule = -1;
    for (i = 0; i < 16; i++) {
        uint64_t addr = machine.user_space_base + i;
        if (machine.mem[addr] != 0
                || ppc_mem_unknown_any(&machine, addr, 1)
                || machine.tag_known[addr >> 4]) {
            fprintf(stderr, "zero-filled: arena was not empty before the "
                    "owned-span registration\n");
            ppc_machine_free(&machine);
            return -1;
        }
    }
    if (ppc_machine_add_owned_span(&machine, machine.user_space_base, 16)
            != 0) {
        ppc_machine_free(&machine);
        return -1;
    }
    for (i = 0; i < 16; i++) {
        if (machine.mem[machine.user_space_base + i] != 0) {
            fprintf(stderr, "zero-filled: add_owned_span wrote guest "
                    "memory\n");
            ppc_machine_free(&machine);
            return -1;
        }
    }
    if (ppc_service_enable(&machine, "quscrtus",
                           "scv-arglist-8-quscrtus-v1", 0, err,
                           sizeof(err)) == 0
            || strstr(err, "overlaps loaded image span") == NULL) {
        fprintf(stderr, "zero-filled: enable did not name the zero-filled "
                "overlap: %s\n", err);
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

/* Finding 4: after setup reserves dirty-tag / unknown-touch capacity, a
 * traced QUSCRTUS call allocates 0. */
static int test_user_space_traced_alloc(void)
{
    PpcMachine machine;
    LogCapture capture = {0};
    char err[256];
    if (capture_init(&capture) != 0) return -1;
    if (user_space_machine(&machine) != 0) {
        capture_close(&capture);
        return -1;
    }
    if (ppc_service_enable(&machine, "quscrtus",
                           "scv-arglist-8-quscrtus-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "traced-alloc: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    machine.prev_mem = calloc(machine.mem_size, 1);
    if (machine.prev_mem == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    memcpy(machine.prev_mem, machine.mem, machine.mem_size);
    ppc_trace_track_init(&machine);
    fill_quscrtus_create(&machine, 0x100000);
    plant_api_pointer(&machine, 0x102000, QUSCRTUS_POINTER);
    ppc_mem_unknown_add_range(&machine, machine.user_space_base, 32);
    ppc_unk_touch_clear_list(&machine);
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (allocation_calls != 0 || machine.n_user_spaces != 1
            || machine.user_spaces[0].size != 32) {
        fprintf(stderr, "traced-alloc: %zu allocations on traced call\n",
                allocation_calls);
        free(machine.prev_mem);
        machine.prev_mem = NULL;
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    free(machine.prev_mem);
    machine.prev_mem = NULL;
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

/* Finding 6: a superseded rule with nonzero exported occurrences is
 * exempt; an unconsumed, unsuperseded rule still fails. */
static int test_rules_complete_exemption(void)
{
    PpcMachine machine = {0};
    char err[256];
    ppc_machine_init(&machine, 0x1000);
    if (machine.mem == NULL) {
        return -1;
    }
    snprintf(machine.entry, sizeof(machine.entry), "PEP");
    snprintf(machine.config, sizeof(machine.config), "default");
    machine.rules = calloc(2, sizeof(PpcRule));
    machine.rule_counts = calloc(2, sizeof(uint64_t));
    if (machine.rules == NULL || machine.rule_counts == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.n_rules = 2;
    machine.n_rule_counts = 2;
    snprintf(machine.rules[0].id, sizeof(machine.rules[0].id),
             "superseded-rule");
    machine.rules[0].superseded = 1;
    machine.rules[0].occurrences = calloc(1, sizeof(PpcOccurrenceList));
    if (machine.rules[0].occurrences == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.rules[0].n_occurrences = 1;
    snprintf(machine.rules[0].occurrences[0].config,
             sizeof(machine.rules[0].occurrences[0].config), "default");
    machine.rules[0].occurrences[0].count = 3;
    machine.rule_counts[0] = 0;
    snprintf(machine.rules[1].id, sizeof(machine.rules[1].id), "live-rule");
    machine.rules[1].occurrences = calloc(1, sizeof(PpcOccurrenceList));
    if (machine.rules[1].occurrences == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.rules[1].n_occurrences = 1;
    snprintf(machine.rules[1].occurrences[0].config,
             sizeof(machine.rules[1].occurrences[0].config), "default");
    machine.rules[1].occurrences[0].count = 2;
    machine.rule_counts[1] = 0;
    if (ppc_rules_complete(&machine, err, sizeof(err)) == 0
            || strstr(err, "live-rule") == NULL
            || strstr(err, "superseded-rule") != NULL) {
        fprintf(stderr, "rules-complete: unsuperseded miss was not named: %s\n",
                err);
        ppc_machine_free(&machine);
        return -1;
    }
    machine.rule_counts[1] = 2;
    if (ppc_rules_complete(&machine, err, sizeof(err)) != 0) {
        fprintf(stderr, "rules-complete: superseded exemption failed: %s\n",
                err);
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

/* Finding 2: selector 242 reads a resolve template at an address other
 * than LOG100 static +0xa30 and writes an emulator-owned handle the later
 * E1 resolves. */
static int test_resolve_pointer_synthetic(void)
{
    static const uint8_t quscrtus_ebcdic[8] = {
        0xD8, 0xE4, 0xE2, 0xC3, 0xD9, 0xE3, 0xE4, 0xE2
    };
    PpcMachine machine;
    PpcStub resolve = {0};
    PpcStub call = {0};
    LogCapture capture = {0};
    uint64_t receiver = 0x23000;
    uint64_t template = 0x22000;
    uint64_t handle = 0;
    char err[256];
    int k;
    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(2, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 2;
    resolve.site = 0x6000;
    resolve.kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    resolve.word = 0x44000141u;
    resolve.service_rule = -1;
    snprintf(resolve.name, sizeof(resolve.name), "scv@0x6000");
    call.site = 0x7000;
    call.kind = PPC_STUB_RECORDING_SCV;
    call.word = 0x440000E1u;
    call.service_rule = -1;
    snprintf(call.name, sizeof(call.name), "scv@0x7000");
    machine.stubs[0] = resolve;
    machine.stubs[1] = call;
    if (ppc_service_enable(&machine, "quscrtus",
                           "scv-arglist-8-quscrtus-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "resolve-pointer: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    memset(machine.mem + template, 0x40, 32);
    machine.mem[template] = 0x02;
    machine.mem[template + 1] = 0x01;
    memcpy(machine.mem + template + 2, quscrtus_ebcdic,
           sizeof(quscrtus_ebcdic));
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[10] = 242;
    machine.partial[10] = 0;
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    for (k = 0; k < 8; k++) {
        handle = (handle << 8) | machine.mem[receiver + 8 + k];
    }
    if (allocation_calls != 0 || machine.mem[receiver] != 0x00
            || handle != QUSCRTUS_POINTER
            || machine.pc != 0x6004
            || (machine.n_blocks > (receiver >> 4)
                && !machine.tag_known[receiver >> 4])) {
        fprintf(stderr, "resolve-pointer: synthetic template did not write "
                "an emulator handle\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    fill_quscrtus_create(&machine, 0x100000);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    machine.gpr[4] = receiver;
    machine.partial[4] = 0;
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[1]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (allocation_calls != 0 || machine.n_user_spaces != 1
            || machine.pc != 0x7004
            || machine.user_spaces[0].size != 32) {
        fprintf(stderr, "resolve-pointer: E1 did not resolve the handle\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    memset(machine.mem + template + 2, 0x40, 30);
    machine.mem[template + 2] = 0xD5;
    machine.mem[template + 3] = 0xD6;
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[10] = 242;
    machine.partial[10] = 0;
    if (trapped_call(&machine, &machine.stubs[0],
                     "object table has no *PGM") != 0) {
        fprintf(stderr, "resolve-pointer: unknown name did not stop: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static void plant_lib_template(PpcMachine *machine, uint64_t template,
                               const uint8_t *name, size_t name_len)
{
    memset(machine->mem + template, 0x40, 32);
    machine->mem[template] = 0x04;
    machine->mem[template + 1] = 0x01;
    memcpy(machine->mem + template + 2, name, name_len);
}

static int test_resolve_pointer_lib_qsys(void)
{
    static const uint8_t qsys_ebcdic[4] = {0xD8, 0xE2, 0xE8, 0xE2};
    PpcMachine machine;
    LogCapture capture = {0};
    uint64_t receiver = 0x23000;
    uint64_t template = 0x22000;
    uint64_t handle = 0;
    char err[256];
    int k;
    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    machine.stubs[0].site = 0x6000;
    machine.stubs[0].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[0].word = 0x44000141u;
    machine.stubs[0].service_rule = -1;
    snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name),
             "scv@0x6000");
    if (ppc_service_enable(&machine, "resolve-pointer",
                           "resolve-template-32-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "resolve-lib: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    plant_lib_template(&machine, template, qsys_ebcdic, sizeof(qsys_ebcdic));
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[10] = 242;
    machine.partial[10] = 0;
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    for (k = 0; k < 8; k++) {
        handle = (handle << 8) | machine.mem[receiver + 8 + k];
    }
    if (allocation_calls != 0 || machine.mem[receiver] != 0x00
            || handle != QSYS_POINTER
            || machine.pc != 0x6004) {
        fprintf(stderr, "resolve-lib: QSYS *LIB did not write handle "
                "pc=%llx handle=%llx\n",
                (unsigned long long)machine.pc,
                (unsigned long long)handle);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    memset(machine.mem + template + 2, 0x40, 30);
    machine.mem[template + 2] = 0xD5;
    machine.mem[template + 3] = 0xD6;
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[10] = 242;
    machine.partial[10] = 0;
    if (trapped_call(&machine, &machine.stubs[0],
                     "object table has no *LIB") != 0) {
        fprintf(stderr, "resolve-lib: unknown *LIB name did not stop: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_resolve_pointer_recording_scv(void)
{
    static const uint8_t qsqroute_ebcdic[8] = {
        0xD8, 0xE2, 0xD8, 0xD9, 0xD6, 0xE4, 0xE3, 0xC5
    };
    PpcMachine machine;
    LogCapture capture = {0};
    uint64_t receiver = 0x23000;
    uint64_t template = 0x22000;
    uint64_t handle = 0;
    char err[256];
    int k;
    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    machine.stubs[0].site = 0x3a54;
    machine.stubs[0].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[0].word = 0x44000141u;
    machine.stubs[0].service_rule = -1;
    snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name),
             "scv@0x3a54");
    if (ppc_service_enable(&machine, "resolve-pointer",
                           "resolve-template-32-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "resolve-recording-scv: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    memset(machine.mem + template, 0x40, 32);
    machine.mem[template] = 0x02;
    machine.mem[template + 1] = 0x01;
    memcpy(machine.mem + template + 2, qsqroute_ebcdic,
           sizeof(qsqroute_ebcdic));
    {
        uint8_t libptr[16];
        memset(libptr, 0, sizeof(libptr));
        put_be64(libptr + 8, QSYS_POINTER);
        ppc_write_bytes(&machine, 0x21000, libptr, sizeof(libptr));
        ppc_set_tag(&machine, 0x21000, 0);
    }
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[5] = 0x21000;
    machine.partial[5] = 0;
    machine.gpr[10] = 242;
    machine.partial[10] = 0;
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    for (k = 0; k < 8; k++) {
        handle = (handle << 8) | machine.mem[receiver + 8 + k];
    }
    if (allocation_calls != 0 || machine.mem[receiver] != 0x00
            || handle != QSQROUTE_POINTER
            || machine.pc != 0x3a58) {
        fprintf(stderr, "resolve-recording-scv: QSQROUTE *PGM did not write "
                "handle pc=%llx handle=%llx\n",
                (unsigned long long)machine.pc,
                (unsigned long long)handle);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

/* QSQROUTE: ADDART passes one SQLCA argument and no statement number,
 * section or package entry.  The handler must stop before any guest byte or
 * store change; it must not take an INSERT text from the object or invent
 * omitted-column defaults. */
static int test_qsqroute_unbound_stop(void)
{
    PpcMachine machine;
    PpcStub call = {0};
    LogCapture capture = {0};
    uint64_t targets[2];
    uint64_t sqlca = 0x101000;
    char err[256];
    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    call.site = 0x3aa8;
    call.kind = PPC_STUB_RECORDING_SCV;
    call.word = 0x440000E1u;
    call.service_rule = -1;
    snprintf(call.name, sizeof(call.name), "scv@0x3aa8");
    machine.stubs[0] = call;
    if (ppc_service_enable(&machine, "qsqroute",
                           "scv-arglist-1-qsqroute-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "qsqroute: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    memset(machine.mem + sqlca, 0xAA, 136);
    targets[0] = sqlca;
    write_arg_list(&machine, 0x100000, targets, 1);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    plant_api_pointer(&machine, 0x102000, QSQROUTE_POINTER);
    allocation_calls = 0;
    if (trapped_call(&machine, &machine.stubs[0], "call is unbound") != 0) {
        fprintf(stderr, "qsqroute: unbound call did not stop: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    if (allocation_calls != 0 || machine.mem[sqlca] != 0xAA
            || machine.mem[sqlca + 135] != 0xAA
            || machine.n_job_files != 0) {
        fprintf(stderr, "qsqroute: unbound call wrote guest state or a "
                "store row\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    plant_api_pointer(&machine, 0x102000, 0xdeadbeefcafebabeull);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[0],
                     "is not a known object") != 0) {
        fprintf(stderr, "qsqroute: unknown handle did not stop: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    plant_api_pointer(&machine, 0x102000, QSQROUTE_POINTER);
    write_arg_list(&machine, 0x100000, (uint64_t[]){sqlca, 0x103000, 0x104000}, 3);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[0],
                     "parameter count") != 0) {
        fprintf(stderr, "qsqroute: wrong count did not stop: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    write_arg_list(&machine, 0x100000, targets, 1);
    machine.gpr[3] = 0x100000;
    machine.partial[3] = 0;
    machine.gpr[4] = 0x102000;
    machine.partial[4] = 0;
    plant_api_pointer(&machine, 0x102000, QSQROUTE_POINTER);
    write_arg_list(&machine, 0x100000, (uint64_t[]){0x3ffff8}, 1);
    if (trapped_call(&machine, &machine.stubs[0],
                     "cannot hold 136 bytes") != 0) {
        fprintf(stderr, "qsqroute: short SQLCA did not stop: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

/* Finding 4: occupied adapter/member storage at the arena is a named
 * setup error, the same as an explicit fixture span. */
static int test_user_space_adapter_occupancy(void)
{
    PpcMachine machine;
    char err[256];
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.n_stubs = 1;
    machine.stubs[0].site = 0x431c;
    machine.stubs[0].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[0].word = 0x440000E1u;
    machine.stubs[0].service_rule = -1;
    machine.mem[machine.user_space_base] = 0x01;
    if (ppc_machine_register_occupied_spans(&machine) != 0) {
        fprintf(stderr, "adapter-occupancy: span registration failed\n");
        ppc_machine_free(&machine);
        return -1;
    }
    if (ppc_service_enable(&machine, "quscrtus",
                           "scv-arglist-8-quscrtus-v1", 0, err,
                           sizeof(err)) == 0
            || strstr(err, "overlaps loaded image span") == NULL) {
        fprintf(stderr, "adapter-occupancy: enable did not name the "
                "occupied arena: %s\n", err);
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

/* Selector 242 stop-before-mutation rows (finding 2, round 3).  The previous
 * handler substituted receiver 0 when r3 was unknown, marked address 0
 * unknown and continued.  An unknown or invalid receiver or template must
 * longjmp with guest memory, tags, PC and volatiles unchanged. */
static const uint8_t resolve_quscrtus_name[8] = {
    0xD8, 0xE4, 0xE2, 0xC3, 0xD9, 0xE3, 0xE4, 0xE2
};

static void plant_resolve_template(PpcMachine *machine, uint64_t template)
{
    memset(machine->mem + template, 0x40, 32);
    machine->mem[template] = 0x02;
    machine->mem[template + 1] = 0x01;
    memcpy(machine->mem + template + 2, resolve_quscrtus_name,
           sizeof(resolve_quscrtus_name));
}

static int resolve_stop_setup(PpcMachine *machine, LogCapture *capture)
{
    PpcStub resolve = {0};
    char err[256];
    if (capture_init(capture) != 0) {
        return -1;
    }
    memset(machine, 0, sizeof(*machine));
    ppc_machine_init(machine, 0x400000);
    if (machine->mem == NULL) {
        capture_close(capture);
        return -1;
    }
    snprintf(machine->program_name, sizeof(machine->program_name), "ADDNUM");
    machine->stubs = calloc(1, sizeof(*machine->stubs));
    if (machine->stubs == NULL) {
        ppc_machine_free(machine);
        capture_close(capture);
        return -1;
    }
    machine->n_stubs = 1;
    resolve.site = 0x6000;
    resolve.kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    resolve.word = 0x44000141u;
    resolve.service_rule = -1;
    snprintf(resolve.name, sizeof(resolve.name), "scv@0x6000");
    machine->stubs[0] = resolve;
    if (ppc_service_enable(machine, "resolve-pointer",
                           "resolve-template-32-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "resolve-stop: enable failed: %s\n", err);
        ppc_machine_free(machine);
        capture_close(capture);
        return -1;
    }
    machine->service_log = test_log;
    machine->service_log_context = capture;
    machine->gpr[10] = 242;
    machine->partial[10] = 0;
    return 0;
}

typedef struct {
    uint8_t mem0[16];
    uint8_t receiver[16];
    uint8_t tag0;
    uint8_t tag_recv;
    uint8_t unknown0;
    uint64_t n_calls;
    uint64_t pc;
    uint64_t gpr0;
    uint64_t gpr3;
    uint64_t gpr4;
    uint64_t partial3;
    uint64_t partial4;
} ResolveSnap;

static void resolve_snap(const PpcMachine *machine, uint64_t receiver,
                         ResolveSnap *snap)
{
    memcpy(snap->mem0, machine->mem, 16);
    memcpy(snap->receiver, machine->mem + receiver, 16);
    snap->tag0 = machine->tag_known[0];
    snap->tag_recv = machine->tag_known[receiver >> 4];
    snap->unknown0 = ppc_mem_unknown_any(machine, 0, 16) ? 1 : 0;
    snap->n_calls = machine->n_calls;
    snap->pc = machine->pc;
    snap->gpr0 = machine->gpr[0];
    snap->gpr3 = machine->gpr[3];
    snap->gpr4 = machine->gpr[4];
    snap->partial3 = machine->partial[3];
    snap->partial4 = machine->partial[4];
}

static int resolve_guest_unchanged(const PpcMachine *machine,
                                   uint64_t receiver,
                                   const ResolveSnap *before,
                                   const char *row)
{
    ResolveSnap after;
    resolve_snap(machine, receiver, &after);
    if (memcmp(after.mem0, before->mem0, 16) != 0
            || memcmp(after.receiver, before->receiver, 16) != 0
            || after.tag0 != before->tag0
            || after.tag_recv != before->tag_recv
            || after.unknown0 != before->unknown0
            || after.n_calls != before->n_calls
            || after.pc != before->pc
            || after.gpr0 != before->gpr0
            || after.gpr3 != before->gpr3
            || after.gpr4 != before->gpr4
            || after.partial3 != before->partial3
            || after.partial4 != before->partial4) {
        fprintf(stderr, "%s: guest state mutated after the stop "
                "(pc %llx->%llx n_calls %llu->%llu unknown0 %u->%u)\n",
                row,
                (unsigned long long)before->pc,
                (unsigned long long)after.pc,
                (unsigned long long)before->n_calls,
                (unsigned long long)after.n_calls,
                before->unknown0, after.unknown0);
        return -1;
    }
    return 0;
}

static int resolve_stop_row(const char *row, const char *expected,
                            uint64_t gpr3, uint64_t partial3,
                            uint64_t gpr4, uint64_t partial4,
                            int unknown_template_mem)
{
    PpcMachine machine;
    LogCapture capture = {0};
    ResolveSnap before;
    const uint64_t receiver = 0x23000;
    const uint64_t template = 0x22000;
    if (resolve_stop_setup(&machine, &capture) != 0) {
        return -1;
    }
    memset(machine.mem, 0x5A, 16);
    memset(machine.mem + receiver, 0xAA, 16);
    plant_resolve_template(&machine, template);
    if (unknown_template_mem) {
        ppc_mem_unknown_add_range(&machine, template, 32);
    }
    machine.gpr[0] = 0x1111111111111111ull;
    machine.partial[0] = 0;
    machine.gpr[3] = gpr3;
    machine.partial[3] = partial3;
    machine.gpr[4] = gpr4;
    machine.partial[4] = partial4;
    machine.pc = 0x6000;
    machine.n_calls = 0;
    resolve_snap(&machine, receiver, &before);
    if (trapped_call(&machine, &machine.stubs[0], expected) != 0) {
        fprintf(stderr, "%s: did not stop with '%s': %s\n",
                row, expected, machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    if (resolve_guest_unchanged(&machine, receiver, &before, row) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_resolve_pointer_unknown_receiver(void)
{
    return resolve_stop_row("resolve-unknown-r3",
                            "receiver r3 holds unknown bits",
                            0x23000, 1, 0x22000, 0, 0);
}

static int test_resolve_pointer_invalid_receiver(void)
{
    return resolve_stop_row("resolve-unaligned-r3",
                            "receiver is not a 16-byte aligned",
                            0x23001, 0, 0x22000, 0, 0);
}

static int test_resolve_pointer_unknown_template_r4(void)
{
    return resolve_stop_row("resolve-unknown-r4",
                            "template r4 holds unknown bits",
                            0x23000, 0, 0x22000, 1, 0);
}

static int test_resolve_pointer_unknown_template_mem(void)
{
    PpcMachine machine;
    LogCapture capture = {0};
    const uint64_t receiver = 0x23000;
    const uint64_t template = 0x22000;
    uint8_t mem0[16];
    if (resolve_stop_setup(&machine, &capture) != 0) {
        return -1;
    }
    memset(machine.mem, 0x5A, 16);
    memcpy(mem0, machine.mem, 16);
    memset(machine.mem + receiver, 0xAA, 16);
    plant_resolve_template(&machine, template);
    ppc_mem_unknown_add_range(&machine, template, 32);
    machine.gpr[0] = 0x1111111111111111ull;
    machine.partial[0] = 0;
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[10] = 242;
    machine.partial[10] = 0;
    machine.pc = 0x6000;
    ppc_run_stub(&machine, &machine.stubs[0]);
    /* LOG100 0x3844 contract: unknown template bytes are the proven
     * unknown-result, not a stop.  The receiver is marked unknown; address
     * 0 is not substituted. */
    if (machine.pc != 0x6004
            || !ppc_mem_unknown_any(&machine, receiver, 16)
            || ppc_mem_unknown_any(&machine, 0, 16)
            || memcmp(machine.mem, mem0, 16) != 0) {
        fprintf(stderr, "resolve-unknown-template: expected unknown-result "
                "at the receiver, pc=%llx unknown=%d unknown0=%d\n",
                (unsigned long long)machine.pc,
                ppc_mem_unknown_any(&machine, receiver, 16),
                ppc_mem_unknown_any(&machine, 0, 16));
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_resolve_pointer_invalid_template(void)
{
    return resolve_stop_row("resolve-unaligned-r4",
                            "template is not a 32-byte aligned",
                            0x23000, 0, 0x22001, 0, 0);
}

static int test_resolve_pointer_unknown_selector(void)
{
    PpcMachine machine;
    LogCapture capture = {0};
    ResolveSnap before;
    const uint64_t receiver = 0x23000;
    const uint64_t template = 0x22000;
    if (resolve_stop_setup(&machine, &capture) != 0) {
        return -1;
    }
    plant_resolve_template(&machine, template);
    memset(machine.mem + receiver, 0xAA, 16);
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[10] = 241;
    machine.partial[10] = 0;
    machine.pc = 0x6000;
    resolve_snap(&machine, receiver, &before);
    if (trapped_call(&machine, &machine.stubs[0], "selector 241") != 0
            || resolve_guest_unchanged(&machine, receiver, &before,
                                       "resolve-selector-241") != 0) {
        fprintf(stderr, "resolve-selector-241: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.partial[10] = 1;
    machine.gpr[10] = 242;
    resolve_snap(&machine, receiver, &before);
    if (trapped_call(&machine, &machine.stubs[0],
                     "selector r10 holds unknown bits") != 0
            || resolve_guest_unchanged(&machine, receiver, &before,
                                       "resolve-unknown-r10") != 0) {
        fprintf(stderr, "resolve-unknown-r10: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_resolve_pointer_selector_300(void)
{
    PpcMachine machine;
    LogCapture capture = {0};
    const uint64_t receiver = 0x23000;
    const uint64_t template = 0x22000;
    uint8_t before[16];
    if (resolve_stop_setup(&machine, &capture) != 0) {
        return -1;
    }
    plant_resolve_template(&machine, template);
    memset(machine.mem + receiver, 0xAA, 16);
    memcpy(before, machine.mem + receiver, 16);
    machine.stubs[0].n_sizes = 1;
    machine.stubs[0].sizes[0].number = 300;
    machine.stubs[0].sizes[0].size = 16;
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[10] = 300;
    machine.partial[10] = 0;
    machine.pc = 0x6000;
    allocation_calls = 0;
    ppc_run_stub(&machine, &machine.stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    (void)before;
    if (allocation_calls != 0 || machine.pc != 0x6004
            || !ppc_mem_unknown_any(&machine, receiver, 16)) {
        fprintf(stderr, "resolve-selector-300: expected unknown-result "
                "pc=%llx unknown=%d\n", (unsigned long long)machine.pc,
                ppc_mem_unknown_any(&machine, receiver, 16));
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_resolve_pointer_qsqroute_needs_lib(void)
{
    static const uint8_t qsqroute_ebcdic[8] = {
        0xD8, 0xE2, 0xD8, 0xD9, 0xD6, 0xE4, 0xE3, 0xC5
    };
    PpcMachine machine;
    LogCapture capture = {0};
    const uint64_t receiver = 0x23000;
    const uint64_t template = 0x22000;
    ResolveSnap before;
    if (resolve_stop_setup(&machine, &capture) != 0) {
        return -1;
    }
    memset(machine.mem + template, 0x40, 32);
    machine.mem[template] = 0x02;
    machine.mem[template + 1] = 0x01;
    memcpy(machine.mem + template + 2, qsqroute_ebcdic,
           sizeof(qsqroute_ebcdic));
    {
        uint8_t libptr[16];
        memset(libptr, 0, sizeof(libptr));
        put_be64(libptr + 8, QUSCRTUS_POINTER);
        ppc_write_bytes(&machine, 0x21000, libptr, sizeof(libptr));
        ppc_set_tag(&machine, 0x21000, 0);
    }
    machine.gpr[3] = receiver;
    machine.partial[3] = 0;
    machine.gpr[4] = template;
    machine.partial[4] = 0;
    machine.gpr[5] = 0x21000;
    machine.partial[5] = 0;
    machine.gpr[10] = 242;
    machine.partial[10] = 0;
    machine.pc = 0x6000;
    resolve_snap(&machine, receiver, &before);
    if (trapped_call(&machine, &machine.stubs[0],
                     "library r5 is not *LIB QSYS") != 0
            || resolve_guest_unchanged(&machine, receiver, &before,
                                       "resolve-qsqroute-r5") != 0) {
        fprintf(stderr, "resolve-qsqroute-r5: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    /* The library receiver must be a known system pointer: the hardware
     * tag is known and zero, and the type byte is 0x00.  Unknown tags and
     * other type bytes are rejected before any effect. */
    {
        uint8_t libptr[16];
        machine.halted = 0;
        machine.stop_msg[0] = '\0';
        machine.pc = 0x6000;
        memset(libptr, 0, sizeof(libptr));
        put_be64(libptr + 8, QUSCRTUS_POINTER);
        ppc_write_bytes(&machine, 0x21000, libptr, sizeof(libptr));
        ppc_set_tag(&machine, 0x21000, 0);
        machine.tag_known[0x21000 >> 4] = 0;
        machine.gpr[3] = receiver;
        machine.partial[3] = 0;
        machine.gpr[4] = template;
        machine.partial[4] = 0;
        machine.gpr[5] = 0x21000;
        machine.partial[5] = 0;
        machine.gpr[10] = 242;
        machine.partial[10] = 0;
        if (trapped_call(&machine, &machine.stubs[0],
                         "hardware tag is not a known system pointer tag")
                != 0) {
            fprintf(stderr, "resolve-qsqroute-tag: %s\n", machine.stop_msg);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    {
        uint8_t libptr[16];
        machine.halted = 0;
        machine.stop_msg[0] = '\0';
        machine.pc = 0x6000;
        memset(libptr, 0, sizeof(libptr));
        libptr[0] = 0xA2;
        put_be64(libptr + 8, QUSCRTUS_POINTER);
        ppc_write_bytes(&machine, 0x21000, libptr, sizeof(libptr));
        ppc_set_tag(&machine, 0x21000, 0);
        machine.gpr[3] = receiver;
        machine.partial[3] = 0;
        machine.gpr[4] = template;
        machine.partial[4] = 0;
        machine.gpr[5] = 0x21000;
        machine.partial[5] = 0;
        machine.gpr[10] = 242;
        machine.partial[10] = 0;
        if (trapped_call(&machine, &machine.stubs[0],
                         "pointer type") != 0) {
            fprintf(stderr, "resolve-qsqroute-type: %s\n", machine.stop_msg);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_resolve_pointer_no_seed_table(void)
{
    PpcMachine machine;
    LogCapture capture = {0};
    char err[256];
    uint64_t dest;
    if (capture_init(&capture) != 0) {
        return -1;
    }
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDART");
    machine.static_base = 0x7200;
    dest = machine.static_base + 0x6C0;
    ppc_mem_unknown_add_range(&machine, dest, 30);
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    machine.stubs[0].site = 0x3a00;
    machine.stubs[0].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[0].word = 0x44000141u;
    machine.stubs[0].service_rule = -1;
    if (ppc_service_enable(&machine, "resolve-pointer",
                           "resolve-template-32-v1", 0, err,
                           sizeof(err)) != 0) {
        fprintf(stderr, "no-seed: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    if (!ppc_mem_unknown_any(&machine, dest, 30)) {
        fprintf(stderr, "no-seed: enabling resolve-pointer planted static "
                "literals\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

/* Finding 3 (round 3): write/flush/close failures propagate.  /dev/full
 * accepts the open and then fails every write. */
static int test_user_space_write_json_io_failures(void)
{
    PpcMachine machine;
    FILE *probe;
    if (user_space_machine(&machine) != 0) {
        return -1;
    }
    if (ppc_user_space_write_json(NULL, "/tmp/user-space-null.json") != -1
            || ppc_user_space_write_json(&machine, NULL) != -1) {
        fprintf(stderr, "write-json: NULL arguments did not return -1\n");
        ppc_machine_free(&machine);
        return -1;
    }
    probe = fopen("/dev/full", "wb");
    if (probe == NULL) {
        ppc_machine_free(&machine);
        return 0;
    }
    fclose(probe);
    if (ppc_user_space_write_json(&machine, "/dev/full") != -1) {
        fprintf(stderr, "write-json: /dev/full did not return -1\n");
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

typedef struct {
    const char *service;
    uint32_t word;
    uint64_t input;
    uint64_t gpr3, gpr4, partial3, partial4;
    unsigned check_gpr3 : 1;
    unsigned check_gpr4 : 1;
    unsigned check_partial3 : 1;
    unsigned check_partial4 : 1;
} HandlerCase;

static int test_conversion_handler_cases(void)
{
    static const HandlerCase cases[] = {
        {"binary-to-packed-r4", 0x4B8001D3u, 1, 0, 0x1Fu, 0, 0,
         1, 1, 1, 1},
        {"packed-to-zoned-r3", 0x4B800183u, 0x123Fu, 0, 0,
         PPC_MASK64 & ~(uint64_t)0xFFFF, 0, 0, 0, 1, 1},
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const HandlerCase *test = &cases[i];
        PpcMachine machine = {0};
        LogCapture capture = {0};
        char err[256];
        if (capture_init(&capture) != 0) return -1;
        if (machine_init(&machine, test->word, 0) != 0) {
            capture_close(&capture);
            return -1;
        }
        if (ppc_service_enable(&machine, test->service, NULL, 0,
                               err, sizeof(err)) != 0) {
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.service_log = test_log;
        machine.service_log_context = &capture;
        machine.gpr[3] = test->input;
        machine.partial[3] = 0;
        allocation_calls = 0;
        ppc_run_stub(&machine, &machine.stubs[0]);
        hot_path_allocations += allocation_calls;
        hot_path_calls++;
        if ((test->check_gpr3 && machine.gpr[3] != test->gpr3)
                || (test->check_gpr4 && machine.gpr[4] != test->gpr4)
                || (test->check_partial3
                    && machine.partial[3] != test->partial3)
                || (test->check_partial4
                    && machine.partial[4] != test->partial4)
                || capture.calls != 1 || allocation_calls != 0) {
            fprintf(stderr, "%s: handler output or allocation assertion failed\n",
                    test->service);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        ppc_machine_free(&machine);
        capture_close(&capture);
    }
    return 0;
}

static void put_be64_test(uint8_t *dst, uint64_t val)
{
    int i;
    for (i = 0; i < 8; i++) {
        dst[i] = (uint8_t)(val >> (56 - 8 * i));
    }
}

static void put_tagged_test(PpcMachine *machine, uint64_t ea, uint64_t target)
{
    uint64_t block = ea >> 4;
    put_be64_test(machine->mem + ea, 0x8000000000000000ull);
    put_be64_test(machine->mem + ea + 8, target);
    machine->mem_tags[block] = 0x8000000000000000ull;
    machine->tag_known[block] = 1;
}

static int test_stub_lookup_cache(void)
{
    PpcMachine machine = {0};
    PpcStub *grown;
    size_t i;

    ppc_machine_init(&machine, 0x4000);
    machine.stubs = calloc(4, sizeof(PpcStub));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.n_stubs = 3;
    machine.stubs[0].site = 0x1000u;
    machine.stubs[1].site = 0x1000u + 128u * 4u; /* hash collision with [0] */
    machine.stubs[2].site = 0x3000u;

    if (ppc_stub_at(&machine, 0x0FFCu) != NULL
            || ppc_stub_at(&machine, 0x2000u) != NULL
            || ppc_stub_at(&machine, 0x3004u) != NULL
            || ppc_stub_at(&machine, 0x1000u) != &machine.stubs[0]
            || ppc_stub_at(&machine, 0x1000u + 128u * 4u) != &machine.stubs[1]
            || ppc_stub_at(&machine, 0x3000u) != &machine.stubs[2]) {
        ppc_machine_free(&machine);
        return -1;
    }

    /* Dynamic growth must invalidate and rebuild the O(1) hash index. */
    machine.stubs[3].site = 0x4200u;
    machine.n_stubs = 4;
    if (ppc_stub_at(&machine, 0x4200u) != &machine.stubs[3]
            || ppc_stub_at(&machine, 0x1000u) != &machine.stubs[0]) {
        ppc_machine_free(&machine);
        return -1;
    }

    /* >= 96 stubs falls back cleanly to linear scan. */
    grown = realloc(machine.stubs, 100 * sizeof(PpcStub));
    if (grown == NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.stubs = grown;
    for (i = 4; i < 100; i++) {
        memset(&machine.stubs[i], 0, sizeof(PpcStub));
        machine.stubs[i].site = 0x5000u + i * 4u;
    }
    machine.n_stubs = 100;
    if (ppc_stub_at(&machine, 0x5000u + 99u * 4u) != &machine.stubs[99]
            || ppc_stub_at(&machine, 0x9998u) != NULL) {
        ppc_machine_free(&machine);
        return -1;
    }
    ppc_machine_free(&machine);
    return 0;
}

static int dspf_test_log(void *context, const PpcServiceDesc *service,
                         const PpcStub *stub, const char *program,
                         const char *superseded_rule)
{
    LogCapture *capture = context;
    if (service == NULL || stub == NULL || program == NULL) {
        return -1;
    }
    capture->calls++;
    return ppc_service_log_write(&capture->log, service, stub, program,
                                 superseded_rule);
}

static void ascii_to_ebcdic10_test(const char *ascii, uint8_t out[10])
{
    size_t i, n = strlen(ascii);
    for (i = 0; i < 10u; i++) {
        uint8_t ch = i < n ? (uint8_t)ascii[i] : ' ';
        uint8_t eb = 0x40u;
        if (ch >= 'A' && ch <= 'I') eb = (uint8_t)(0xC1u + (ch - 'A'));
        else if (ch >= 'J' && ch <= 'R') eb = (uint8_t)(0xD1u + (ch - 'J'));
        else if (ch >= 'S' && ch <= 'Z') eb = (uint8_t)(0xE2u + (ch - 'S'));
        else if (ch >= '0' && ch <= '9') eb = (uint8_t)(0xF0u + (ch - '0'));
        else if (ch == ' ') eb = 0x40u;
        out[i] = eb;
    }
}

/* Populate a real IBM i ILE RPG FCB -> RnfFile_T (f_base) -> INFDS / UFCB /
 * INDDS structure in guest memory so tests exercise dynamic FCB decoding. */
static void init_rpg_file_block(PpcMachine *machine, uint64_t fcb,
                                uint64_t f_base, uint64_t infds,
                                uint16_t infds_len, uint64_t ufcb,
                                uint64_t indds, const char *file_name,
                                int is_dspf, int indara, uint16_t max_key_len,
                                uint32_t buf_cap,
                                const char *const *formats, size_t n_formats)
{
    uint8_t name10[10];
    size_t i;

    put_tagged_test(machine, fcb + 0x90u, f_base);
    if (f_base + 0x260u <= machine->mem_size) {
        if (infds != 0) {
            put_tagged_test(machine, f_base + 0x00u, infds);
        }
        put_tagged_test(machine, f_base + 0x20u, ufcb);
        ascii_to_ebcdic10_test(file_name, name10);
        memcpy(machine->mem + f_base + 0x190u, name10, 10u);
        machine->mem[f_base + 0x1B1u] = is_dspf ? 0x04u : 0x00u;
        machine->mem[f_base + 0x1B4u] = is_dspf ? (indara ? 0x02u : 0x01u) : 0x00u;
        machine->mem[f_base + 0x1B8u] = (uint8_t)(max_key_len >> 8);
        machine->mem[f_base + 0x1B9u] = (uint8_t)(max_key_len & 0xFFu);
        machine->mem[f_base + 0x1BAu] = (uint8_t)(infds_len >> 8);
        machine->mem[f_base + 0x1BBu] = (uint8_t)(infds_len & 0xFFu);
        machine->mem[f_base + 0x1C8u] = (uint8_t)(buf_cap >> 24);
        machine->mem[f_base + 0x1C9u] = (uint8_t)((buf_cap >> 16) & 0xFFu);
        machine->mem[f_base + 0x1CAu] = (uint8_t)((buf_cap >> 8) & 0xFFu);
        machine->mem[f_base + 0x1CBu] = (uint8_t)(buf_cap & 0xFFu);
    }
    if (ufcb != 0 && ufcb + 0xD6u + n_formats * 23u + 2u <= machine->mem_size) {
        uint64_t p = ufcb + 0xD0u;
        if (is_dspf && indara && indds != 0) {
            put_tagged_test(machine, ufcb + 0x60u, indds);
        }
        ascii_to_ebcdic10_test(file_name, name10);
        memcpy(machine->mem + ufcb + 0x80u, name10, 10u);
        machine->mem[p] = 0x00u;
        machine->mem[p + 1u] = 0x07u;
        machine->mem[p + 2u] = (uint8_t)(n_formats >> 8);
        machine->mem[p + 3u] = (uint8_t)(n_formats & 0xFFu);
        machine->mem[p + 4u] = (uint8_t)(n_formats >> 8);
        machine->mem[p + 5u] = (uint8_t)(n_formats & 0xFFu);
        p += 6u;
        for (i = 0; i < n_formats; i++) {
            ascii_to_ebcdic10_test(formats[i], name10);
            memcpy(machine->mem + p, name10, 10u);
            p += 23u;
        }
        machine->mem[p] = 0x7Fu;
        machine->mem[p + 1u] = 0xFFu;
    }
}

static int setup_art201_dspf_machine(PpcMachine *machine, LogCapture *capture,
                                     size_t mem_size, uint64_t site,
                                     const char *service)
{
    static const char *const fmts[4] = {
        "SFL01", "CTL01", "KEY01", "FMT02"
    };
    char err[256];
    PpcJobFile *file;
    unsigned i;

    ppc_machine_init(machine, mem_size);
    snprintf(machine->program_name, sizeof(machine->program_name), "ART201");
    machine->db_buffer_base = 0x0800u;
    machine->db_buffer_arena_size = 0x400u;
    machine->stubs = calloc(1, sizeof(PpcStub));
    machine->rules = calloc(1, sizeof(PpcRule));
    machine->rule_counts = calloc(1, sizeof(uint64_t));
    if (machine->stubs == NULL || machine->rules == NULL
            || machine->rule_counts == NULL) {
        return -1;
    }
    machine->n_stubs = 1;
    machine->n_rules = 1;
    machine->n_rule_counts = 1;
    machine->stubs[0].kind = PPC_STUB_RECORDING_CALL;
    machine->stubs[0].site = site;
    snprintf(machine->stubs[0].name, sizeof(machine->stubs[0].name), "%s",
             strcmp(service, "db-open") == 0 ? "_QRNX_OPEN" : "_QRNX_CLOSE");
    snprintf(machine->rules[0].id, sizeof(machine->rules[0].id), "%s",
             machine->stubs[0].name);
    if (ppc_service_enable(machine, service, NULL, 1, err, sizeof(err)) != 0) {
        return -1;
    }
    machine->service_log = dspf_test_log;
    machine->service_log_context = capture;
    file = &machine->job_files[0];
    file->kind = PPC_FILE_DSPF;
    snprintf(file->name, sizeof(file->name), "ART201D");
    file->store = file;
    file->indara = 1;
    file->dspf_format_count = 4;
    file->dspf_max_format_len = 187u;
    for (i = 0; i < 4; i++) {
        snprintf(file->dspf_formats[i], sizeof(file->dspf_formats[i]), "%s",
                 fmts[i]);
    }
    machine->n_job_files = 1;
    machine->gpr[3] = 0x400;
    machine->lr = site + 4;
    put_tagged_test(machine, 0x400 + 32, 0x1000);
    init_rpg_file_block(machine, 0x1000u, 0x1ee0u, 0x1ad0u, 379u,
                        0x2200u, 0x2600u, "ART201D", 1, 1, 0u, 187u,
                        fmts, 4u);
    return 0;
}

static int run_stub_checked(PpcMachine *machine, PpcStub *stub)
{
    if (setjmp(machine->jump) != 0) {
        fprintf(stderr, "unexpected trap in service_dispatch: %s\n",
                machine->stop_msg);
        return -1;
    }
    ppc_calls_release(machine);
    ppc_run_stub(machine, stub);
    return 0;
}

static int test_dspf_contract_and_outputs(void)
{
    PpcMachine machine = {0};
    LogCapture capture = {0};
    char err[256];
    size_t start;
    static const uint8_t open_str[5] = {0xD6, 0xD7, 0xC5, 0xD5, 0x40};
    static const uint8_t close_str[5] = {0xC3, 0xD3, 0xD6, 0xE2, 0xC5};

    if (capture_init(&capture) != 0) {
        return -1;
    }

    /* Positive OPEN + CLOSE with zero hot-path allocations. */
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    memset(machine.mem + 0x10b4, 0x77, 4);
    allocation_calls = 0;
    start = allocation_calls;
    if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    hot_path_allocations += allocation_calls - start;
    hot_path_calls++;
    if (allocation_calls != start || !machine.job_files[0].open
            || memcmp(machine.mem + 0x10b4, "\0\0\0\0", 4) != 0
            || machine.mem[0x1000 + 0x10bf] != 0xF1
            || machine.mem[0x1000 + 0xad8] != 0xF1
            || machine.mem[0x1000 + 0xad9] != 0xF0
            || memcmp(machine.mem + 0x1000 + 0xadf, open_str, 5) != 0) {
        fprintf(stderr, "dspf-test: positive open mismatch\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    /* Switch stub to ART201D CLOSE 0x9f1c on the same open file. */
    machine.gpr[3] = 0x400;
    machine.partial[3] = 0;
    machine.lr = 0x9f1cu + 4;
    machine.stubs[0].site = 0x9f1cu;
    machine.stubs[0].kind = PPC_STUB_BOUNDARY;
    machine.stubs[0].service = NULL;
    snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name), "_QRNX_CLOSE");
    snprintf(machine.rules[0].id, sizeof(machine.rules[0].id), "_QRNX_CLOSE");
    if (ppc_service_enable(&machine, "db-close", NULL, 1, err, sizeof(err)) != 0) {
        fprintf(stderr, "dspf-test: enable db-close failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    if (machine.job_files[0].open
            || machine.mem[0x1000 + 0x10bf] != 0xF0
            || machine.mem[0x1000 + 0xad8] != 0xF0
            || machine.mem[0x1000 + 0xad9] != 0xF1
            || memcmp(machine.mem + 0x1000 + 0xadf, close_str, 5) != 0) {
        fprintf(stderr, "dspf-test: positive close mismatch\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: file->store == NULL fails cleanly via db_require_file. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.job_files[0].store = NULL;
    if (trapped_call(&machine, &machine.stubs[0], "no file ART201D") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: store-null mismatch: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: PPC_FILE_DISK mismatch. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.job_files[0].kind = PPC_FILE_DISK;
    if (trapped_call(&machine, &machine.stubs[0],
                     "is a disk file, program expects a display file") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: kind mismatch: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: INDARA mismatch. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.job_files[0].indara = 0;
    if (trapped_call(&machine, &machine.stubs[0], "INDARA") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: indara mismatch: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: DSPF format name mismatch. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.job_files[0].dspf_formats[1], 32, "WRONGFMT");
    if (trapped_call(&machine, &machine.stubs[0], "format") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: format name mismatch: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: DSPF format count mismatch. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.job_files[0].dspf_format_count = 3;
    if (trapped_call(&machine, &machine.stubs[0], "formats") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: format count mismatch: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: out-of-bounds f_base rolls back cleanly before any write
     * if f_base (0x1ee0 + 0x260) exceeds mem_size (0x20b0). */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x20b0, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    memset(machine.mem + 0x10b4, 0x5A, 4);
    if (trapped_call(&machine, &machine.stubs[0], "outside the image") != 0
            || memcmp(machine.mem + 0x10b4, "\x5A\x5A\x5A\x5A", 4) != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: rollback mismatch: %s\n", machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: untagged FCB+0x90 fails closed before any write. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.mem[0x1090u] = 0x00u;
    ppc_set_tag(&machine, 0x1090u, 0u);
    if (trapped_call(&machine, &machine.stubs[0], "FCB+0x90") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: untagged FCB+0x90 mismatch: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: unsupported device class byte at f_base+0x1B1 fails closed. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.mem[0x1ee0u + 0x1B1u] = 0x99u;
    if (trapped_call(&machine, &machine.stubs[0], "device class") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: bad device class mismatch: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: INDARA=1 without tagged UFCB+0x60 fails closed. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.mem[0x2260u] = 0x00u;
    ppc_set_tag(&machine, 0x2260u, 0u);
    if (trapped_call(&machine, &machine.stubs[0], "UFCB+0x60") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: missing UFCB+0x60 mismatch: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Negative: invalid UFCB+0xD0 format list tag fails closed. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.mem[0x22D1u] = 0x09u;
    if (trapped_call(&machine, &machine.stubs[0], "UFCB+0xD0") != 0
            || machine.job_files[0].open != 0) {
        fprintf(stderr, "dspf-test: bad UFCB+0xD0 tag mismatch: %s\n",
                machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_machine_free(&machine);

    /* Positive: repeated OPEN/CLOSE cycles reuse guest buffers and binding
     * slots without exhausting the arena or allocating on the host heap. */
    memset(&machine, 0, sizeof(machine));
    if (setup_art201_dspf_machine(&machine, &capture, 0x4000, 0x4248u,
                                  "db-open") != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    {
        uint64_t first_in = 0, first_out = 0;
        int iter;
        for (iter = 0; iter < 4; iter++) {
            machine.gpr[3] = 0x400;
            machine.partial[3] = 0;
            machine.lr = 0x4248u + 4;
            machine.stubs[0].site = 0x4248u;
            machine.stubs[0].kind = PPC_STUB_BOUNDARY;
            machine.stubs[0].service = NULL;
            snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name),
                     "_QRNX_OPEN");
            if (ppc_service_enable(&machine, "db-open", NULL, 1, err,
                                   sizeof(err)) != 0
                    || run_stub_checked(&machine, &machine.stubs[0]) != 0) {
                fprintf(stderr, "dspf-test: reopen iter %d failed\n", iter);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
            if (iter == 0) {
                first_in = machine.job_files[0].guest_in_buf;
                first_out = machine.job_files[0].guest_out_buf;
            } else if (machine.job_files[0].guest_in_buf != first_in
                    || machine.job_files[0].guest_out_buf != first_out
                    || machine.n_rpg_bindings != 1u) {
                fprintf(stderr, "dspf-test: reopen did not reuse buffers\n");
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
            machine.gpr[3] = 0x400;
            machine.partial[3] = 0;
            machine.lr = 0x9f1cu + 4;
            machine.stubs[0].site = 0x9f1cu;
            machine.stubs[0].kind = PPC_STUB_BOUNDARY;
            machine.stubs[0].service = NULL;
            snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name),
                     "_QRNX_CLOSE");
            if (ppc_service_enable(&machine, "db-close", NULL, 1, err,
                                   sizeof(err)) != 0
                    || run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || machine.n_rpg_bindings != 0u) {
                fprintf(stderr, "dspf-test: reclose iter %d failed\n", iter);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

typedef struct {
    int mode; /* 0 = normal, 1 = fail */
    int chain_calls;
    int chain_found;
    int reade_calls;
    int reade_limit;
    int setll_calls;
    int ws_write_calls;
    int ws_exfmt_calls;
    char last_fmt[32];
    uint8_t last_ind31;
} MockOrd202Store;

static int mock_chain(void *store, const uint8_t *key, size_t key_len,
                      uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    MockOrd202Store *m = (MockOrd202Store *)store;
    (void)ordinal;
    m->chain_calls++;
    if (m->mode != 0) {
        return PPC_JOB_STORE_BOF;
    }
    if (key_len >= 4 && key[3] == 0x1Fu && m->chain_found) {
        memset(record, 0xAA, capacity);
        memcpy(record, key, key_len);
        return PPC_JOB_STORE_OK;
    }
    return PPC_JOB_STORE_NOT_FOUND;
}

static int mock_setll(void *store, const uint8_t *key, size_t key_len)
{
    MockOrd202Store *m = (MockOrd202Store *)store;
    (void)key;
    (void)key_len;
    m->setll_calls++;
    return m->mode == 0 ? PPC_JOB_STORE_OK : PPC_JOB_STORE_BOF;
}

static int mock_reade(void *store, const uint8_t *key, size_t key_len,
                      uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    MockOrd202Store *m = (MockOrd202Store *)store;
    (void)ordinal;
    if (m->mode != 0) {
        return PPC_JOB_STORE_BOF;
    }
    if (m->reade_calls < m->reade_limit) {
        m->reade_calls++;
        memset(record, 0x55, capacity);
        memcpy(record, key, key_len);
        return PPC_JOB_STORE_OK;
    }
    m->reade_calls++;
    return PPC_JOB_STORE_EOF;
}

static int mock_dsp_write(void *session, void *script, size_t *cursor,
                          const char *format, const uint8_t *indds,
                          const uint8_t *out_buf, size_t out_len,
                          char *err, size_t err_size)
{
    MockOrd202Store *m = (MockOrd202Store *)session;
    (void)script;
    (void)cursor;
    (void)out_buf;
    (void)out_len;
    if (m->mode != 0) {
        snprintf(err, err_size, "format-mismatch: mock write fail");
        return -1;
    }
    m->ws_write_calls++;
    snprintf(m->last_fmt, sizeof(m->last_fmt), "%s", format);
    m->last_ind31 = indds != NULL ? indds[30] : 0;
    return 0;
}

static int mock_dsp_exfmt(void *session, void *script, size_t *cursor,
                          const char *format, const uint8_t *indds,
                          const uint8_t *out_buf, size_t out_len,
                          uint8_t *out_aid, uint8_t *out_indds,
                          uint8_t *in_buf, size_t in_cap,
                          int *out_ka_ky_idx,
                          char *err, size_t err_size)
{
    MockOrd202Store *m = (MockOrd202Store *)session;
    (void)script;
    (void)cursor;
    (void)indds;
    (void)out_buf;
    (void)out_len;
    if (m->mode != 0) {
        snprintf(err, err_size, "script exhausted: mock exfmt fail");
        return -1;
    }
    m->ws_exfmt_calls++;
    snprintf(m->last_fmt, sizeof(m->last_fmt), "%s", format);
    *out_aid = 0x33u;
    *out_ka_ky_idx = 2; /* *INKC (F3) */
    if (out_indds != NULL) {
        out_indds[2] = 0xF1u;  /* IN03 */
        out_indds[30] = 0xF1u; /* IN31 -> LRRN=1 */
    }
    memset(in_buf, 0x40, in_cap);
    if (in_cap >= 4) {
        memcpy(in_buf, "\xF0\xF0\xF0\xF1", 4); /* RRB01 = 0001 */
    }
    return 0;
}

static int setup_ord202_service_machine(PpcMachine *machine,
                                        LogCapture *capture,
                                        MockOrd202Store *mock,
                                        size_t stub_count)
{
    const char *dspf_fmts[3] = {"SFL01", "CTL01", "KEY01"};
    size_t i;
    ppc_machine_init(machine, 0x400000u);
    snprintf(machine->program_name, sizeof(machine->program_name), "ORD202");
    machine->stubs = calloc(stub_count, sizeof(PpcStub));
    machine->rules = calloc(stub_count, sizeof(PpcRule));
    machine->rule_counts = calloc(stub_count, sizeof(uint64_t));
    if (machine->stubs == NULL || machine->rules == NULL
            || machine->rule_counts == NULL) {
        return -1;
    }
    machine->n_stubs = stub_count;
    machine->n_rules = stub_count;
    machine->n_rule_counts = stub_count;
    machine->service_log = dspf_test_log;
    machine->service_log_context = capture;

    /* job_files[0]: ORDER1, [1]: DETORD1, [2]: ORD202D */
    memset(machine->job_files, 0, sizeof(machine->job_files));
    snprintf(machine->job_files[0].name, 32, "ORDER1");
    snprintf(machine->job_files[0].format, 32, "FORDE");
    machine->job_files[0].record_length = 25u;
    machine->job_files[0].logical = 1;
    machine->job_files[0].unique = 1;
    machine->job_files[0].key_count = 1u;
    snprintf(machine->job_files[0].keys[0].name, 32, "ORID");
    machine->job_files[0].keys[0].length = 4u;
    machine->job_files[0].keys[0].ascending = 1;
    machine->job_files[0].store = mock;
    machine->job_files[0].chain = mock_chain;

    snprintf(machine->job_files[1].name, 32, "DETORD1");
    snprintf(machine->job_files[1].format, 32, "FDETO");
    machine->job_files[1].record_length = 36u;
    machine->job_files[1].logical = 1;
    machine->job_files[1].unique = 1;
    machine->job_files[1].key_count = 2u;
    snprintf(machine->job_files[1].keys[0].name, 32, "ODORID");
    machine->job_files[1].keys[0].length = 4u;
    machine->job_files[1].keys[0].ascending = 1;
    snprintf(machine->job_files[1].keys[1].name, 32, "ODLINE");
    machine->job_files[1].keys[1].length = 3u;
    machine->job_files[1].keys[1].ascending = 1;
    machine->job_files[1].store = mock;
    machine->job_files[1].setll = mock_setll;
    machine->job_files[1].reade = mock_reade;

    snprintf(machine->job_files[2].name, 32, "ORD202D");
    machine->job_files[2].kind = PPC_FILE_DSPF;
    machine->job_files[2].indara = 1;
    machine->job_files[2].dspf_format_count = 3u;
    for (i = 0; i < 3; i++) {
        snprintf(machine->job_files[2].dspf_formats[i], 32, "%s", dspf_fmts[i]);
    }
    machine->job_files[2].store = mock;
    machine->job_files[2].dsp_session = mock;
    machine->job_files[2].dsp_script = mock;
    machine->job_files[2].dsp_write = mock_dsp_write;
    machine->job_files[2].dsp_exfmt = mock_dsp_exfmt;
    machine->n_job_files = 3u;
    return 0;
}

static int test_ord202_db_and_ws_services(int negative_only)
{
    PpcMachine machine = {0};
    LogCapture capture = {0};
    MockOrd202Store mock = {0};
    char err[256];
    uint64_t fcb = 0x10000u;
    uint64_t fcb_ord = 0x10100u;
    uint64_t fcb_det = 0x10200u;
    uint64_t desc = 0x8000u;
    uint64_t key_addr = 0x9000u;
    uint64_t fmt_addr = 0x9100u;
    static const char *const ws_fmts[3] = {"SFL01", "CTL01", "KEY01"};
    static const char *const ord_fmts[1] = {"FORDE"};
    static const char *const det_fmts[1] = {"FDETO"};
    size_t start;
    static const char *const svcs[5] = {
        "db-open", "db-chain", "db-setll", "db-reade", "ws-write"
    };
    size_t i;

    if (capture_init(&capture) != 0) {
        return -1;
    }
    if (setup_ord202_service_machine(&machine, &capture, &mock, 6) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.stubs[0].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[0].site = 0x4210u; /* ORD202D OPEN */
    snprintf(machine.stubs[0].name, 64, "_QRNX_OPEN");
    machine.stubs[1].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[1].site = 0x5e30u; /* ORDER1 CHAIN */
    snprintf(machine.stubs[1].name, 64, "_QRNX_DB_CHAIN");
    machine.stubs[2].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[2].site = 0x6ab4u; /* DETORD1 SETLL */
    snprintf(machine.stubs[2].name, 64, "_QRNX_DB_SETLL");
    machine.stubs[3].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[3].site = 0x6d00u; /* DETORD1 READE */
    snprintf(machine.stubs[3].name, 64, "_QRNX_DB_READE");
    machine.stubs[4].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[4].site = 0x67dcu; /* ORD202D WRITE */
    snprintf(machine.stubs[4].name, 64, "_QRNX_WS_WRITE");
    machine.stubs[5].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[5].site = 0x7c84u; /* ORD202D EXFMT */
    snprintf(machine.stubs[5].name, 64, "_QRNX_WS_EXFMT");
    for (i = 0; i < 6; i++) {
        snprintf(machine.rules[i].id, sizeof(machine.rules[i].id),
                 "%.32s@0x%llx", machine.stubs[i].name,
                 (unsigned long long)machine.stubs[i].site);
    }
    for (i = 0; i < 5; i++) {
        if (ppc_service_enable(&machine, svcs[i], NULL, 1, err, sizeof(err)) != 0) {
            fprintf(stderr, "ord202-test: enable %s failed: %s\n", svcs[i], err);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    if (ppc_service_enable(&machine, "ws-exfmt", NULL, 1, err, sizeof(err)) != 0) {
        fprintf(stderr, "ord202-test: enable ws-exfmt failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.job_files[2].dspf_max_format_len = 187u;
    init_rpg_file_block(&machine, fcb, fcb + 0x1b00u, fcb + 0xf40u, 379u,
                        0x13000u, fcb + 0x460u, "ORD202D", 1, 1, 0u, 187u,
                        ws_fmts, 3u);
    init_rpg_file_block(&machine, fcb_ord, fcb + 0x1870u, 0x13400u, 80u,
                        0x13500u, 0u, "ORDER1", 0, 0, 4u, 25u, ord_fmts, 1u);
    init_rpg_file_block(&machine, fcb_det, fcb + 0x15e0u, 0x13800u, 80u,
                        0x13900u, 0u, "DETORD1", 0, 0, 7u, 36u, det_fmts, 1u);

    if (!negative_only) {
        /* Positive: OPEN ORD202D, ORDER1, DETORD1 with zero hot-path allocations. */
        allocation_calls = 0;
        start = allocation_calls;
        machine.gpr[3] = desc;
        put_tagged_test(&machine, desc + 32, fcb);
        machine.stubs[0].site = 0x4210u;
        machine.lr = 0x4210u + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || !machine.job_files[2].open
                || machine.job_files[2].guest_in_buf < machine.db_buffer_base
                || machine.job_files[2].guest_out_buf < machine.db_buffer_base) {
            fprintf(stderr, "ord202-test: OPEN ORD202D failed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_tagged_test(&machine, desc + 32, fcb_ord);
        machine.stubs[0].site = 0x4314u; /* ORDER1 */
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = 0x4314u + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || !machine.job_files[0].open) {
            fprintf(stderr, "ord202-test: OPEN ORDER1 failed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_tagged_test(&machine, desc + 32, fcb_det);
        machine.stubs[0].site = 0x43ecu; /* DETORD1 */
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = 0x43ecu + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || !machine.job_files[1].open) {
            fprintf(stderr, "ord202-test: OPEN DETORD1 failed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        /* Positive: CHAIN ORDER1 found then not-found. */
        put_tagged_test(&machine, desc + 32, fcb_ord);
        mock.chain_found = 1;
        memcpy(machine.mem + key_addr, "\x00\x00\x00\x1F", 4);
        put_tagged_test(&machine, desc + 64, key_addr);
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = 4;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        machine.lr = 0x5e30u + 4;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || machine.mem[fcb + 0x1870 + 468] != 0xF1u
                || machine.mem[fcb + 0x1870 + 410] != 0xC6u /* 'F' in FORDE */
                || memcmp(machine.mem + machine.job_files[0].guest_in_buf,
                          "\x00\x00\x00\x1F\xAA\xAA", 6) != 0) {
            fprintf(stderr, "ord202-test: CHAIN found mismatch\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        mock.chain_found = 0;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = 4;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || machine.mem[fcb + 0x1870 + 468] != 0xF0u
                || machine.mem[fcb_ord + 0xb4 + 3] != 12u) {
            fprintf(stderr, "ord202-test: CHAIN not-found mismatch\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        /* Positive: SETLL + READE OK + READE EOF on DETORD1 (4B partial key). */
        put_tagged_test(&machine, desc + 32, fcb_det);
        mock.reade_limit = 1;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = 4;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        machine.gpr[6] = 241;
        machine.partial[6] = 0;
        machine.lr = 0x6ab4u + 4;
        if (run_stub_checked(&machine, &machine.stubs[2]) != 0
                || mock.setll_calls != 1) {
            fprintf(stderr, "ord202-test: SETLL failed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = 4;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        machine.gpr[6] = 241;
        machine.partial[6] = 0;
        machine.lr = 0x6d00u + 4;
        if (run_stub_checked(&machine, &machine.stubs[3]) != 0
                || machine.mem[fcb + 0x15e0 + 483] != 0xF0u
                || memcmp(machine.mem + machine.job_files[1].guest_in_buf,
                          "\x00\x00\x00\x1F\x55\x55", 6) != 0) {
            fprintf(stderr, "ord202-test: READE OK mismatch\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = 4;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        machine.gpr[6] = 241;
        machine.partial[6] = 0;
        if (run_stub_checked(&machine, &machine.stubs[3]) != 0
                || machine.mem[fcb + 0x15e0 + 483] != 0xF1u) {
            fprintf(stderr, "ord202-test: READE EOF mismatch\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        /* Positive: WS_WRITE & WS_EXFMT on ORD202D. */
        put_tagged_test(&machine, desc + 32, fcb);
        memset(machine.mem + fcb + 0x460, 0xF0, 99);
        machine.mem[fcb + 0x460 + 30] = 0xF1u;
        memcpy(machine.mem + fmt_addr,
               "\xC3\xE3\xD3\xF0\xF1\x40\x40\x40\x40\x40", 10); /* "CTL01     " */
        put_tagged_test(&machine, desc + 48, fmt_addr);
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = 0x67dcu + 4;
        if (run_stub_checked(&machine, &machine.stubs[4]) != 0
                || mock.ws_write_calls != 1
                || mock.last_ind31 != 0xF1u
                || memcmp(machine.mem + fcb + 0xf40 + 0x0f,
                          "\xE6\xD9\xC9\xE3\xC5", 5) != 0) {
            fprintf(stderr, "ord202-test: WS_WRITE mismatch\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = 0x7c84u + 4;
        if (run_stub_checked(&machine, &machine.stubs[5]) != 0
                || mock.ws_exfmt_calls != 1
                || machine.mem[fcb + 0xf40 + 0x170] != 0x33u
                || machine.mem[fcb + 0xf40 + 0x176] != 0x04u
                || machine.mem[fcb + 0xf40 + 0x17a] != 1u
                || machine.mem[fcb + 0x460 + 2] != 0xF1u
                || machine.mem[fcb + 0x1b00 + 587] != 2u
                || memcmp(machine.mem + machine.job_files[2].guest_in_buf,
                          "\xF0\xF0\xF0\xF1", 4) != 0) {
            fprintf(stderr, "ord202-test: WS_EXFMT mismatch\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        hot_path_allocations += allocation_calls - start;
        hot_path_calls += 9;
    }

    /* Negatives: open files if skipped above, then verify atomic stops. */
    ppc_calls_release(&machine);
    machine.gpr[3] = desc;
    if (!machine.job_files[0].open) {
        put_tagged_test(&machine, desc + 32, fcb);
        machine.stubs[0].site = 0x4210u;
        machine.lr = 0x4210u + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_tagged_test(&machine, desc + 32, fcb_ord);
        machine.stubs[0].site = 0x4314u;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = 0x4314u + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_tagged_test(&machine, desc + 32, fcb_det);
        machine.stubs[0].site = 0x43ecu;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = 0x43ecu + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    put_tagged_test(&machine, desc + 32, fcb_ord);
    memcpy(machine.mem + key_addr, "\x00\x00\x00\x1F", 4);
    put_tagged_test(&machine, desc + 64, key_addr);
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.gpr[4] = 3; /* invalid mid-field / mismatched length */
    machine.partial[4] = 0;
    machine.gpr[5] = 0;
    machine.partial[5] = 0;
    machine.lr = 0x5e30u + 4;
    memset(machine.mem + fcb_ord + 0xb4, 0x5A, 4);
    if (trapped_call(&machine, &machine.stubs[1], "key length 3") != 0
            || memcmp(machine.mem + fcb_ord + 0xb4, "\x5A\x5A\x5A\x5A", 4) != 0) {
        fprintf(stderr, "ord202-test: CHAIN bad key length failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    put_tagged_test(&machine, desc + 32, fcb_det);
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.gpr[4] = 4;
    machine.partial[4] = 0;
    machine.gpr[5] = 0;
    machine.partial[5] = 0;
    ppc_mark_unknown(&machine, key_addr + 2, 1);
    machine.lr = 0x6ab4u + 4;
    machine.gpr[6] = 241;
    machine.partial[6] = 0;
    if (trapped_call(&machine, &machine.stubs[2], "unknown") != 0) {
        fprintf(stderr, "ord202-test: SETLL unknown key failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    ppc_mem_unknown_clear_range(&machine, key_addr, 4);
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.gpr[4] = 4;
    machine.partial[4] = 0;
    machine.gpr[5] = 0;
    machine.partial[5] = 0;
    machine.gpr[6] = 242; /* wrong r6 (only 240=READPE and 241=READE valid) */
    machine.partial[6] = 0;
    machine.lr = 0x6d00u + 4;
    if (trapped_call(&machine, &machine.stubs[3], "unsupported operands") != 0) {
        fprintf(stderr, "ord202-test: READE bad r6 failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    put_tagged_test(&machine, desc + 32, fcb);
    memcpy(machine.mem + fmt_addr,
           "\xC2\xC1\xC4\xC6\x40\x40\x40\x40\x40\x40", 10); /* "BADF      " */
    put_tagged_test(&machine, desc + 48, fmt_addr);
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.lr = 0x67dcu + 4;
    if (trapped_call(&machine, &machine.stubs[4], "BADF not in display file") != 0) {
        /* Note exact text "format BADF not in display file ORD202D" */
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    memcpy(machine.mem + fmt_addr,
           "\xC3\xE3\xD3\xF0\xF1\x40\x40\x40\x40\x40", 10);
    mock.mode = 1;
    memset(machine.mem + fcb + 0xf40 + 0x170, 0x77, 1);
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.lr = 0x7c84u + 4;
    if (trapped_call(&machine, &machine.stubs[5], "script exhausted") != 0
            || machine.mem[fcb + 0xf40 + 0x170] != 0x77u) {
        fprintf(stderr, "ord202-test: EXFMT script exhausted rollback failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

typedef struct {
    const char *program;
    const char *dspf_name;
    uint64_t dspf_open_site;
    uint64_t dspf_ws_write_site;
    uint64_t dspf_ws_exfmt_site;
    uint64_t dspf_close_site;
    uint32_t dspf_f_off;
    uint32_t dspf_ind_off;
    uint32_t dspf_inf_off;
    uint32_t dspf_open_flag_off;
    const char *disk1_name;
    const char *disk1_fmt;
    uint32_t disk1_rec_len;
    int disk1_logical;
    const char *disk1_k0_name;
    uint32_t disk1_k0_len;
    const char *disk1_k1_name;
    uint32_t disk1_k1_len;
    uint64_t disk1_open_site;
    uint64_t disk1_setll_site;
    uint64_t disk1_reade_site;
    uint64_t disk1_close_site;
    uint32_t disk1_f_off;
    uint32_t disk1_open_flag_off;
    const char *disk2_name;
    const char *disk2_fmt;
    uint32_t disk2_rec_len;
    const char *disk2_k0_name;
    uint32_t disk2_k0_len;
    uint64_t disk2_open_site;
    uint64_t disk2_chain_site;
    uint64_t disk2_close_site;
    uint32_t disk2_f_off;
    uint32_t disk2_open_flag_off;
} ArtOrd101Spec;

static void init_mock_disk_file(PpcJobFile *file, const char *name,
                                const char *fmt, uint32_t rec_len,
                                int logical, const char *k0_name,
                                uint32_t k0_len, const char *k1_name,
                                uint32_t k1_len, MockOrd202Store *mock,
                                int with_chain, int with_setll)
{
    snprintf(file->name, sizeof(file->name), "%s", name);
    snprintf(file->format, sizeof(file->format), "%s", fmt);
    file->kind = PPC_FILE_DISK;
    file->record_length = rec_len;
    file->logical = logical;
    file->unique = 1;
    file->key_count = k1_name != NULL ? 2u : 1u;
    snprintf(file->keys[0].name, sizeof(file->keys[0].name), "%s", k0_name);
    file->keys[0].length = k0_len;
    file->keys[0].ascending = 1;
    if (k1_name != NULL) {
        snprintf(file->keys[1].name, sizeof(file->keys[1].name), "%s", k1_name);
        file->keys[1].length = k1_len;
        file->keys[1].ascending = 1;
    }
    file->store = mock;
    if (with_chain) {
        file->chain = mock_chain;
    }
    if (with_setll) {
        file->setll = mock_setll;
        file->reade = mock_reade;
    }
}

static int run_art_ord101_case(const ArtOrd101Spec *spec, int negative_only)
{
    static const char *const fmts[4] = { "SFL01", "CTL01", "KEY01", "FMT02" };
    static const char *const svcs[7] = {
        "db-open", "db-close", "db-setll", "db-reade",
        "db-chain", "ws-write", "ws-exfmt"
    };
    static const char *const stub_names[7] = {
        "_QRNX_OPEN", "_QRNX_CLOSE", "_QRNX_DB_SETLL", "_QRNX_DB_READE",
        "_QRNX_DB_CHAIN", "_QRNX_WS_WRITE", "_QRNX_WS_EXFMT"
    };
    PpcMachine machine = {0};
    LogCapture capture = {0};
    MockOrd202Store mock = {0};
    char err[256];
    uint64_t fcb = 0x10000u;
    uint64_t fcb_d1 = 0x10100u;
    uint64_t fcb_d2 = 0x10200u;
    uint64_t desc = 0x8000u;
    uint64_t key_addr = 0x9000u;
    uint64_t fmt_addr = 0x9100u;
    size_t i;
    size_t start;

    if (capture_init(&capture) != 0) {
        return -1;
    }
    ppc_machine_init(&machine, 0x400000u);
    snprintf(machine.program_name, sizeof(machine.program_name), "%s",
             spec->program);
    machine.stubs = calloc(7, sizeof(PpcStub));
    machine.rules = calloc(7, sizeof(PpcRule));
    machine.rule_counts = calloc(7, sizeof(uint64_t));
    if (machine.stubs == NULL || machine.rules == NULL
            || machine.rule_counts == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 7;
    machine.n_rules = 7;
    machine.n_rule_counts = 7;
    machine.service_log = dspf_test_log;
    machine.service_log_context = &capture;

    for (i = 0; i < 7; i++) {
        machine.stubs[i].kind = PPC_STUB_RECORDING_CALL;
        machine.stubs[i].site = spec->dspf_open_site;
        snprintf(machine.stubs[i].name, sizeof(machine.stubs[i].name), "%s",
                 stub_names[i]);
        snprintf(machine.rules[i].id, sizeof(machine.rules[i].id), "%s#%zu",
                 stub_names[i], i);
        if (ppc_service_enable(&machine, svcs[i], NULL, 1,
                               err, sizeof(err)) != 0) {
            fprintf(stderr, "%s-test: enable %s failed: %s\n",
                    spec->program, svcs[i], err);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }

    snprintf(machine.job_files[0].name, 32, "%s", spec->dspf_name);
    machine.job_files[0].kind = PPC_FILE_DSPF;
    machine.job_files[0].indara = 1;
    machine.job_files[0].dspf_format_count = 4u;
    for (i = 0; i < 4; i++) {
        snprintf(machine.job_files[0].dspf_formats[i], 32, "%s", fmts[i]);
    }
    machine.job_files[0].dspf_max_format_len = 211u;
    machine.job_files[0].store = &mock;
    machine.job_files[0].dsp_session = &mock;
    machine.job_files[0].dsp_script = &mock;
    machine.job_files[0].dsp_write = mock_dsp_write;
    machine.job_files[0].dsp_exfmt = mock_dsp_exfmt;
    init_mock_disk_file(&machine.job_files[1], spec->disk1_name,
                        spec->disk1_fmt, spec->disk1_rec_len,
                        spec->disk1_logical, spec->disk1_k0_name,
                        spec->disk1_k0_len, spec->disk1_k1_name,
                        spec->disk1_k1_len, &mock, 0, 1);
    machine.n_job_files = 2u;
    init_rpg_file_block(&machine, fcb, fcb + spec->dspf_f_off,
                        fcb + spec->dspf_inf_off, 379u, 0x13000u,
                        fcb + spec->dspf_ind_off, spec->dspf_name, 1, 1, 0u,
                        211u, fmts, 4u);
    {
        const char *d1_fmts[1] = {spec->disk1_fmt};
        uint16_t d1_klen = (uint16_t)(spec->disk1_k0_len
            + (spec->disk1_k1_name != NULL ? spec->disk1_k1_len : 0u));
        init_rpg_file_block(&machine, fcb_d1, fcb + spec->disk1_f_off,
                            0x13400u, 80u, 0x13500u, 0u, spec->disk1_name,
                            0, 0, d1_klen, spec->disk1_rec_len, d1_fmts, 1u);
    }
    if (spec->disk2_name != NULL) {
        const char *d2_fmts[1] = {spec->disk2_fmt};
        init_mock_disk_file(&machine.job_files[2], spec->disk2_name,
                            spec->disk2_fmt, spec->disk2_rec_len, 1,
                            spec->disk2_k0_name, spec->disk2_k0_len,
                            NULL, 0u, &mock, 1, 0);
        machine.n_job_files = 3u;
        init_rpg_file_block(&machine, fcb_d2, fcb + spec->disk2_f_off,
                            0x13800u, 80u, 0x13900u, 0u, spec->disk2_name,
                            0, 0, (uint16_t)spec->disk2_k0_len,
                            spec->disk2_rec_len, d2_fmts, 1u);
    }

    if (!negative_only) {
        allocation_calls = 0;
        start = allocation_calls;
        put_tagged_test(&machine, desc + 32, fcb);

        /* OPEN DSPF, disk1, optional disk2 (reverse F-spec RPG order). */
        machine.stubs[0].site = spec->dspf_open_site;
        machine.gpr[3] = desc;
        machine.lr = spec->dspf_open_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || !machine.job_files[0].open
                || machine.mem[fcb + spec->dspf_open_flag_off] != 0xF1u
                || machine.mem[fcb + spec->dspf_inf_off + 0x08] != 0xF1u
                || machine.mem[fcb + spec->dspf_inf_off + 0x09] != 0xF0u) {
            fprintf(stderr, "%s-test: OPEN %s failed\n",
                    spec->program, spec->dspf_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_tagged_test(&machine, desc + 32, fcb_d1);
        machine.stubs[0].site = spec->disk1_open_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = spec->disk1_open_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || !machine.job_files[1].open
                || (spec->disk1_open_flag_off != 0
                    && machine.mem[fcb + spec->disk1_open_flag_off] != 0xF1u)) {
            fprintf(stderr, "%s-test: OPEN %s failed\n",
                    spec->program, spec->disk1_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        if (spec->disk2_name != NULL) {
            put_tagged_test(&machine, desc + 32, fcb_d2);
            machine.stubs[0].site = spec->disk2_open_site;
            machine.gpr[3] = desc;
            machine.partial[3] = 0;
            machine.lr = spec->disk2_open_site + 4;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || !machine.job_files[2].open
                    || machine.mem[fcb + spec->disk2_open_flag_off] != 0xF1u) {
                fprintf(stderr, "%s-test: OPEN %s failed\n",
                        spec->program, spec->disk2_name);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }

        /* SETLL + READE OK + READE EOF on disk1. */
        put_tagged_test(&machine, desc + 32, fcb_d1);
        mock.reade_limit = 1;
        memcpy(machine.mem + key_addr, "\x00\x00\x00\x1F\x00\x00", 6);
        put_tagged_test(&machine, desc + 64, key_addr);
        machine.stubs[2].site = spec->disk1_setll_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = spec->disk1_k0_len;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        machine.gpr[6] = 241;
        machine.partial[6] = 0;
        machine.lr = spec->disk1_setll_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[2]) != 0
                || mock.setll_calls != 1) {
            fprintf(stderr, "%s-test: SETLL %s failed\n",
                    spec->program, spec->disk1_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.stubs[3].site = spec->disk1_reade_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = spec->disk1_k0_len;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        machine.gpr[6] = 241;
        machine.partial[6] = 0;
        machine.lr = spec->disk1_reade_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[3]) != 0
                || machine.mem[fcb + spec->disk1_f_off + 483] != 0xF0u) {
            fprintf(stderr, "%s-test: READE %s OK mismatch\n",
                    spec->program, spec->disk1_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = spec->disk1_k0_len;
        machine.partial[4] = 0;
        machine.gpr[5] = 0;
        machine.partial[5] = 0;
        machine.gpr[6] = 241;
        machine.partial[6] = 0;
        if (run_stub_checked(&machine, &machine.stubs[3]) != 0
                || machine.mem[fcb + spec->disk1_f_off + 483] != 0xF1u) {
            fprintf(stderr, "%s-test: READE %s EOF mismatch\n",
                    spec->program, spec->disk1_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        /* CHAIN found + not-found on disk2 when present (ORD101 ORDER1). */
        if (spec->disk2_name != NULL) {
            put_tagged_test(&machine, desc + 32, fcb_d2);
            mock.chain_found = 1;
            machine.stubs[4].site = spec->disk2_chain_site;
            machine.gpr[3] = desc;
            machine.partial[3] = 0;
            machine.gpr[4] = spec->disk2_k0_len;
            machine.partial[4] = 0;
            machine.gpr[5] = 0;
            machine.partial[5] = 0;
            machine.lr = spec->disk2_chain_site + 4;
            if (run_stub_checked(&machine, &machine.stubs[4]) != 0
                    || machine.mem[fcb + spec->disk2_f_off + 468] != 0xF1u) {
                fprintf(stderr, "%s-test: CHAIN %s found failed\n",
                        spec->program, spec->disk2_name);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
            mock.chain_found = 0;
            machine.gpr[3] = desc;
            machine.partial[3] = 0;
            machine.gpr[4] = spec->disk2_k0_len;
            machine.partial[4] = 0;
            machine.gpr[5] = 0;
            machine.partial[5] = 0;
            if (run_stub_checked(&machine, &machine.stubs[4]) != 0
                    || machine.mem[fcb + spec->disk2_f_off + 468] != 0xF0u) {
                fprintf(stderr, "%s-test: CHAIN %s not-found failed\n",
                        spec->program, spec->disk2_name);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }

        /* WS_WRITE + WS_EXFMT on DSPF. */
        put_tagged_test(&machine, desc + 32, fcb);
        memset(machine.mem + fcb + spec->dspf_ind_off, 0xF0, 99);
        machine.mem[fcb + spec->dspf_ind_off + 30] = 0xF1u;
        memcpy(machine.mem + fmt_addr,
               "\xC3\xE3\xD3\xF0\xF1\x40\x40\x40\x40\x40", 10);
        put_tagged_test(&machine, desc + 48, fmt_addr);
        machine.stubs[5].site = spec->dspf_ws_write_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = spec->dspf_ws_write_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[5]) != 0
                || mock.ws_write_calls != 1
                || mock.last_ind31 != 0xF1u
                || memcmp(machine.mem + fcb + spec->dspf_inf_off + 0x0f,
                          "\xE6\xD9\xC9\xE3\xC5", 5) != 0) {
            fprintf(stderr, "%s-test: WS_WRITE %s failed\n",
                    spec->program, spec->dspf_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.stubs[6].site = spec->dspf_ws_exfmt_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = spec->dspf_ws_exfmt_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[6]) != 0
                || mock.ws_exfmt_calls != 1
                || machine.mem[fcb + spec->dspf_inf_off + 0x170] != 0x33u
                || machine.mem[fcb + spec->dspf_ind_off + 2] != 0xF1u
                || machine.mem[fcb + spec->dspf_f_off + 587] != 2u) {
            fprintf(stderr, "%s-test: WS_EXFMT %s failed\n",
                    spec->program, spec->dspf_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        /* CLOSE all opened files and verify open flags clear cleanly. */
        put_tagged_test(&machine, desc + 32, fcb);
        machine.stubs[1].site = spec->dspf_close_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = spec->dspf_close_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || machine.job_files[0].open
                || machine.mem[fcb + spec->dspf_open_flag_off] != 0xF0u) {
            fprintf(stderr, "%s-test: CLOSE %s failed\n",
                    spec->program, spec->dspf_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        put_tagged_test(&machine, desc + 32, fcb_d1);
        machine.stubs[1].site = spec->disk1_close_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = spec->disk1_close_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || machine.job_files[1].open
                || (spec->disk1_open_flag_off != 0
                    && machine.mem[fcb + spec->disk1_open_flag_off] != 0xF0u)) {
            fprintf(stderr, "%s-test: CLOSE %s failed\n",
                    spec->program, spec->disk1_name);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        if (spec->disk2_name != NULL) {
            put_tagged_test(&machine, desc + 32, fcb_d2);
            machine.stubs[1].site = spec->disk2_close_site;
            machine.gpr[3] = desc;
            machine.partial[3] = 0;
            machine.lr = spec->disk2_close_site + 4;
            if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                    || machine.job_files[2].open
                    || machine.mem[fcb + spec->disk2_open_flag_off] != 0xF0u) {
                fprintf(stderr, "%s-test: CLOSE %s failed\n",
                        spec->program, spec->disk2_name);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }
        hot_path_allocations += allocation_calls - start;
        hot_path_calls += spec->disk2_name != NULL ? 13 : 9;
    }

    /* Negatives: verify FCB->file mapping (anti-swap) and bad SETLL r6 trap. */
    ppc_calls_release(&machine);
    put_tagged_test(&machine, desc + 32, fcb);
    snprintf(machine.job_files[0].name, 32, "WRONG_FILE");
    machine.stubs[0].site = spec->dspf_open_site;
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.lr = spec->dspf_open_site + 4;
    if (trapped_call(&machine, &machine.stubs[0], spec->dspf_name) != 0) {
        fprintf(stderr, "%s-test: DSPF site->file mismatch: %s\n",
                spec->program, machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    put_tagged_test(&machine, desc + 32, fcb_d1);
    if (!machine.job_files[1].open) {
        machine.stubs[0].site = spec->disk1_open_site;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = spec->disk1_open_site + 4;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    memcpy(machine.mem + key_addr, "\x00\x00\x00\x1F\x00\x00", 6);
    put_tagged_test(&machine, desc + 64, key_addr);
    machine.stubs[2].site = spec->disk1_setll_site;
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.gpr[4] = spec->disk1_k0_len;
    machine.partial[4] = 0;
    machine.gpr[5] = 0;
    machine.partial[5] = 0;
    machine.gpr[6] = 0;
    machine.partial[6] = 0;
    machine.lr = spec->disk1_setll_site + 4;
    if (trapped_call(&machine, &machine.stubs[2],
                     "unsupported SETGT/SETLL selector") != 0) {
        fprintf(stderr, "%s-test: bad SETLL r6 mismatch: %s\n",
                spec->program, machine.stop_msg);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_srvpgm_db_chain_and_sites(int negative_only)
{
    PpcMachine machine = {0};
    LogCapture capture = {0};
    MockOrd202Store mock = {0};
    char err[256];
    uint64_t fcb = 0x10000u;
    uint64_t desc = 0x8000u;
    uint64_t key_addr = 0x9000u;
    size_t start;

    if (capture_init(&capture) != 0) {
        return -1;
    }
    ppc_machine_init(&machine, 0x800000u);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ART202");
    machine.no_recording = 1;
    snprintf(machine.members[0].program, sizeof(machine.members[0].program), "ART202");
    machine.members[0].object_base = 0u;
    machine.members[0].object_end = 0x400000u;
    snprintf(machine.members[1].program, sizeof(machine.members[1].program), "FPROVIDER");
    machine.members[1].object_base = 0x400000u;
    machine.members[1].object_end = 0x800000u;
    machine.n_members = 2;

    machine.service_log = dspf_test_log;
    machine.service_log_context = &capture;
    machine.stubs = calloc(3, sizeof(*machine.stubs));
    machine.rules = calloc(3, sizeof(PpcRule));
    machine.rule_counts = calloc(3, sizeof(uint64_t));
    if (machine.stubs == NULL || machine.rules == NULL
            || machine.rule_counts == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 3;
    machine.n_rules = 3;
    machine.n_rule_counts = 3;
    machine.stubs[0].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[0].site = 0x40639cu;
    snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name), "_QRNX_OPEN");
    machine.stubs[1].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[1].site = 0x40683cu;
    snprintf(machine.stubs[1].name, sizeof(machine.stubs[1].name), "_QRNX_DB_CHAIN");
    machine.stubs[2].kind = PPC_STUB_RECORDING_CALL;
    machine.stubs[2].site = 0x406bf4u;
    snprintf(machine.stubs[2].name, sizeof(machine.stubs[2].name), "_QRNX_CLOSE");

    memset(machine.job_files, 0, sizeof(machine.job_files));
    snprintf(machine.job_files[0].name, 32, "PROVIDE1");
    snprintf(machine.job_files[0].format, 32, "FPROV");
    machine.job_files[0].kind = PPC_FILE_DISK;
    machine.job_files[0].record_length = 379u;
    machine.job_files[0].logical = 1;
    machine.job_files[0].unique = 1;
    machine.job_files[0].key_count = 1u;
    snprintf(machine.job_files[0].keys[0].name, 32, "PRID");
    machine.job_files[0].keys[0].length = 3u;
    machine.job_files[0].keys[0].ascending = 1;
    machine.job_files[0].store = &mock;
    machine.job_files[0].chain = mock_chain;
    machine.n_job_files = 1u;

    if (ppc_service_enable(&machine, "db-open", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "db-chain", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "db-close", NULL, 1, err, sizeof(err)) != 0) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }

    {
        const char *prov_fmts[1] = {"FPROV"};
        init_rpg_file_block(&machine, fcb, fcb + 0xaa0u, 0x13000u, 80u,
                            0x13100u, 0u, "PROVIDE1", 0, 0, 3u, 379u,
                            prov_fmts, 1u);
    }
    put_tagged_test(&machine, desc + 32, fcb);
    machine.stubs[0].site = 0x40639cu;
    machine.gpr[3] = desc;
    machine.partial[3] = 0;
    machine.lr = 0x4063a0u;
    if (run_stub_checked(&machine, &machine.stubs[0]) != 0
            || !machine.job_files[0].open
            || machine.mem[fcb + 0xc7fu] != 0xF1u) {
        fprintf(stderr, "srvpgm-db: FPROVIDER OPEN failed\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    if (!negative_only) {
        allocation_calls = 0;
        start = allocation_calls;
        memcpy(machine.mem + key_addr, "\x00\x00\x1f", 3);
        put_tagged_test(&machine, desc + 64, key_addr);
        machine.stubs[1].site = 0x40683cu;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = 3;
        machine.partial[4] = 0;
        machine.gpr[5] = 1; /* KLIST 1-field key */
        machine.partial[5] = 0;
        machine.lr = 0x406840u;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || machine.mem[fcb + 0xaa0u + 468u] != 0xF0u
                || allocation_calls != start) {
            fprintf(stderr, "srvpgm-db: FPROVIDER CHAIN r5=1 failed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.stubs[2].site = 0x406bf4u;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.lr = 0x406bf8u;
        if (run_stub_checked(&machine, &machine.stubs[2]) != 0
                || machine.job_files[0].open
                || machine.mem[fcb + 0xc7fu] != 0xF0u) {
            fprintf(stderr, "srvpgm-db: FPROVIDER CLOSE failed\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    } else {
        memcpy(machine.mem + key_addr, "\x00\x00\x1f\x00", 4);
        put_tagged_test(&machine, desc + 64, key_addr);
        machine.stubs[1].site = 0x40683cu;
        machine.gpr[3] = desc;
        machine.partial[3] = 0;
        machine.gpr[4] = 3;
        machine.partial[4] = 0;
        machine.gpr[5] = 2; /* exceeds r5_max=1 */
        machine.partial[5] = 0;
        machine.lr = 0x406840u;
        if (trapped_call(&machine, &machine.stubs[1], "unsupported operands") != 0) {
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        machine.gpr[4] = 4; /* wrong length for 1 KLIST field */
        machine.partial[4] = 0;
        machine.gpr[5] = 1;
        machine.partial[5] = 0;
        if (trapped_call(&machine, &machine.stubs[1],
                         "does not match 1 PROVIDE1 key fields") != 0) {
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }
    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_art_ord101_tables(int negative_only)
{
    static const ArtOrd101Spec specs[3] = {
        {
            "ART201", "ART201D", 0x4248u, 0x58dcu, 0x6c58u, 0x9f1cu,
            0xee0u, 0x300u, 0xad0u, 0x10bfu,
            "ARTIPRO1", "FARPR", 70u, 1, "APARID", 6u, "APPRID", 3u,
            0x435cu, 0x5d00u, 0x5f3cu, 0x9fe8u, 0xc50u, 0xe2fu,
            NULL, NULL, 0u, NULL, 0u, 0u, 0u, 0u, 0u, 0u
        },
        {
            "ART202", "ART202D", 0x4248u, 0x5898u, 0x6cbcu, 0x9ed8u,
            0xee0u, 0x300u, 0xad0u, 0x10bfu,
            "ARTIPROV", "FARPR", 70u, 0, "APPRID", 3u, "APARID", 6u,
            0x435cu, 0x5d10u, 0x5f70u, 0x9fa4u, 0xc50u, 0xe2fu,
            NULL, NULL, 0u, NULL, 0u, 0u, 0u, 0u, 0u, 0u
        },
        {
            "ORD101", "ORD101D", 0x4680u, 0x6194u, 0x753cu, 0xcea0u,
            0x13e0u, 0x2e0u, 0xd40u, 0x15bfu,
            "DETORD1", "FDETO", 36u, 1, "ODORID", 4u, "ODLINE", 3u,
            0x4784u, 0x648cu, 0x66d0u, 0xcf64u, 0x1150u, 0x132fu,
            "ORDER1", "FORDE", 25u, "ORID", 4u,
            0x4888u, 0xa858u, 0xd028u, 0xec0u, 0x109fu
        }
    };
    size_t i;
    for (i = 0; i < sizeof(specs) / sizeof(specs[0]); i++) {
        if (run_art_ord101_case(&specs[i], negative_only) != 0) {
            return -1;
        }
    }
    return 0;
}

typedef struct {
    size_t pos;
    size_t n_orders;
    const uint8_t (*orders)[25];
    const uint8_t (*custs)[364];
    size_t n_custs;
    const uint8_t (*dets)[36];
    size_t n_dets;
    size_t det_pos;
    uint8_t det_key[4];
} SqlMockStore;

static int sql_mock_setgt_high(void *store)
{
    SqlMockStore *m = (SqlMockStore *)store;
    m->pos = m->n_orders;
    return PPC_JOB_STORE_OK;
}

static int sql_mock_readp(void *store, uint8_t *rec, size_t cap, uint64_t *ord)
{
    SqlMockStore *m = (SqlMockStore *)store;
    if (ord != NULL) *ord = 0;
    if (m->pos == 0 || cap < 25u) return PPC_JOB_STORE_BOF;
    m->pos--;
    memcpy(rec, m->orders[m->pos], 25u);
    return PPC_JOB_STORE_OK;
}

static int sql_mock_chain_cust(void *store, const uint8_t *key, size_t key_len,
                               uint8_t *rec, size_t cap, uint64_t *ord)
{
    SqlMockStore *m = (SqlMockStore *)store;
    size_t i;
    if (ord != NULL) *ord = 0;
    if (key_len != 3u || cap < 364u) return PPC_JOB_STORE_NOT_FOUND;
    for (i = 0; i < m->n_custs; i++) {
        if (memcmp(m->custs[i], key, 3u) == 0) {
            memcpy(rec, m->custs[i], 364u);
            return PPC_JOB_STORE_OK;
        }
    }
    return PPC_JOB_STORE_NOT_FOUND;
}

static int sql_mock_setll_det(void *store, const uint8_t *key, size_t key_len)
{
    SqlMockStore *m = (SqlMockStore *)store;
    size_t i;
    if (key_len != 4u) return PPC_JOB_STORE_NOT_FOUND;
    memcpy(m->det_key, key, 4u);
    for (i = 0; i < m->n_dets; i++) {
        if (memcmp(m->dets[i], key, 4u) == 0) {
            m->det_pos = i;
            return PPC_JOB_STORE_OK;
        }
    }
    m->det_pos = m->n_dets;
    return PPC_JOB_STORE_NOT_FOUND;
}

static int sql_mock_reade_det(void *store, const uint8_t *key, size_t key_len,
                              uint8_t *rec, size_t cap, uint64_t *ord)
{
    SqlMockStore *m = (SqlMockStore *)store;
    if (ord != NULL) *ord = 0;
    if (key_len != 4u || cap < 36u || memcmp(m->det_key, key, 4u) != 0) {
        return PPC_JOB_STORE_EOF;
    }
    while (m->det_pos < m->n_dets) {
        if (memcmp(m->dets[m->det_pos], key, 4u) == 0) {
            memcpy(rec, m->dets[m->det_pos], 36u);
            m->det_pos++;
            return PPC_JOB_STORE_OK;
        }
        m->det_pos++;
    }
    return PPC_JOB_STORE_EOF;
}

static void put_be16_local(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_be32_local(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_be32_local(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
        | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int test_ord201_sql_and_ccsid_services(int negative_only)
{
    static const uint8_t qsqlclse_ebcdic[8] = {
        0xD8, 0xE2, 0xD8, 0xD3, 0xC3, 0xD3, 0xE2, 0xC5
    }; /* QSQLCLSE */
    static const uint8_t orders[2][25] = {
        /* ORID=1, 2026, CUID=1, 20261108, 20261109, 20261110 */
        {0x00, 0x00, 0x00, 0x1F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0x02, 0x02, 0x61, 0x10, 0x8F, 0x02, 0x02, 0x61, 0x10, 0x9F,
         0x02, 0x02, 0x61, 0x11, 0x0F},
        /* ORID=2, 2026, CUID=1, 20261109, 20261110, 20261111 (sorts first!) */
        {0x00, 0x00, 0x00, 0x2F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0x02, 0x02, 0x61, 0x10, 0x9F, 0x02, 0x02, 0x61, 0x11, 0x0F,
         0x02, 0x02, 0x61, 0x11, 0x1F}
    };
    static uint8_t custs[1][364];
    static const uint8_t dets[2][36] = {
        /* ORID=1 line 1: ODTOTVAT=20.00 (2000 cents) */
        {0x00, 0x00, 0x00, 0x1F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0xC1, 0xF0, 0xF0, 0xF1, 0x40, 0x40, 0,0,0x1F, 0,0,0x0F,
         0,0,0x10,0x0F, 0,0,0,0x20,0x0F, 0x00,0x00,0x02,0x00,0x0F},
        /* ORID=2 line 1: ODTOTVAT=55.50 (5550 cents) */
        {0x00, 0x00, 0x00, 0x2F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0xC1, 0xF0, 0xF0, 0xF1, 0x40, 0x40, 0,0,0x1F, 0,0,0x0F,
         0,0,0x10,0x0F, 0,0,0,0x55,0x5F, 0x00,0x00,0x05,0x55,0x0F}
    };
    SqlMockStore mock;
    PpcMachine machine;
    LogCapture capture = {0};
    uint64_t blk = 0x100000;
    uint64_t conv = 0x101000;
    uint64_t dst = 0x102000;
    uint64_t src = 0x102100;
    uint64_t pad = 0x102200;
    uint64_t rc_at = 0x102300;
    uint64_t trunc_at = 0x102310;
    uint64_t opt_at = 0x102320;
    uint64_t proc_ptr = 0x103000;
    uint64_t fc_at = 0x103020;
    uint64_t rcv = 0x103100;
    uint64_t tmpl = 0x103200;
    uint64_t libptr = 0x103300;
    uint64_t sqlca = 0x104000;
    uint64_t sql2 = 0x104200;
    uint64_t sql3 = 0x104400;
    uint64_t sql6 = 0x104600;
    uint64_t arglist = 0x105000;
    uint64_t apiptr = 0x105400;
    uint64_t qclse_ptr = IBMI_HANDLE_BASE + 5ull;
    char err[256];

    memset(custs, 0x40, sizeof(custs));
    custs[0][0] = 0x00; custs[0][1] = 0x00; custs[0][2] = 0x1F;
    custs[0][3] = 0xC1; custs[0][4] = 0xC2; custs[0][5] = 0xC3; /* "ABC" */

    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(8, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 8;
    machine.stubs[0].site = 0x150110u; machine.stubs[0].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[0].label, sizeof(machine.stubs[0].label), "_QRNX_GET_ASSOC_CCSID");
    machine.stubs[1].site = 0x150140u; machine.stubs[1].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[1].label, sizeof(machine.stubs[1].label), "_QRNX_CONV_SETUP");
    machine.stubs[2].site = 0x1500e0u; machine.stubs[2].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[2].label, sizeof(machine.stubs[2].label), "_QRNX_ASSIGN_GEN");
    machine.stubs[3].site = 0x150090u; machine.stubs[3].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[3].label, sizeof(machine.stubs[3].label), "_QRNX_CONV_CLOSE");
    machine.stubs[4].site = 0x1501b0u; machine.stubs[4].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[4].label, sizeof(machine.stubs[4].label), "CEE4RAGE");
    machine.stubs[5].site = 0xe17cu; machine.stubs[5].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[5].word = 0x44000141u;
    machine.stubs[6].site = 0x7398u; machine.stubs[6].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[6].word = 0x440000E1u;
    machine.stubs[7].site = 0xe1f4u; machine.stubs[7].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[7].word = 0x440000E1u;

    memset(&mock, 0, sizeof(mock));
    mock.orders = orders; mock.n_orders = 2;
    mock.custs = (const uint8_t (*)[364])custs; mock.n_custs = 1;
    mock.dets = dets; mock.n_dets = 2;
    snprintf(machine.job_files[0].name, 32, "ORDER1");
    machine.job_files[0].open = 1;
    machine.job_files[0].record_length = 25u;
    machine.job_files[0].store = &mock;
    machine.job_files[0].setgt_high = sql_mock_setgt_high;
    machine.job_files[0].readp = sql_mock_readp;
    snprintf(machine.job_files[1].name, 32, "CUSTOME1");
    machine.job_files[1].open = 1;
    machine.job_files[1].record_length = 364u;
    machine.job_files[1].store = &mock;
    machine.job_files[1].chain = sql_mock_chain_cust;
    snprintf(machine.job_files[2].name, 32, "DETORD1");
    machine.job_files[2].open = 1;
    machine.job_files[2].record_length = 36u;
    machine.job_files[2].store = &mock;
    machine.job_files[2].setll = sql_mock_setll_det;
    machine.job_files[2].reade = sql_mock_reade_det;
    machine.n_job_files = 3u;

    if (ppc_service_enable(&machine, "assoc-ccsid", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "conv-setup", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "assign-gen", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "conv-close", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "cee4rage", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "resolve-pointer", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "qsqroute", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "qsqlclse", NULL, 1, err, sizeof(err)) != 0) {
        fprintf(stderr, "ord201-services: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;

    if (!negative_only) {
        /* 1. _QRNX_GET_ASSOC_CCSID with ccsid=0 */
        machine.gpr[3] = blk; machine.partial[3] = 0;
        machine.gpr[4] = 0;   machine.partial[4] = 0;
        machine.gpr[5] = 0;   machine.partial[5] = 0;
        machine.lr = 0x4838u;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || machine.gpr[3] != 0 || machine.partial[3] != 0) {
            fprintf(stderr, "ord201-services: assoc-ccsid(0) failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* 2. _QRNX_CONV_SETUP -> 52-byte struct */
        put_tagged_test(&machine, blk + 48, conv);
        machine.gpr[3] = blk; machine.partial[3] = 0;
        machine.gpr[4] = 273; machine.partial[4] = 0;
        machine.gpr[5] = 0;   machine.partial[5] = 0;
        machine.gpr[6] = 0;   machine.partial[6] = 0;
        machine.lr = 0x11b58u;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || machine.gpr[3] != 0
                || get_be32_local(machine.mem + conv + 4) != 273u
                || get_be32_local(machine.mem + conv + 8) != 273u
                || get_be32_local(machine.mem + conv + 12) != 57u) {
            fprintf(stderr, "ord201-services: conv-setup failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* 3. _QRNX_ASSIGN_GEN -> copy + pad + rc/trunc=0 */
        machine.mem[src] = 0xF0;
        machine.mem[pad] = 0x40;
        put_be32_local(machine.mem + opt_at, 0u);
        put_tagged_test(&machine, blk + 32, dst);
        put_tagged_test(&machine, blk + 80, src);
        put_tagged_test(&machine, blk + 112, pad);
        put_tagged_test(&machine, blk + 144, conv);
        put_tagged_test(&machine, blk + 160, rc_at);
        put_tagged_test(&machine, blk + 176, trunc_at);
        put_tagged_test(&machine, blk + 192, opt_at);
        machine.gpr[3] = blk; machine.partial[3] = 0;
        machine.gpr[4] = 4;   machine.partial[4] = 0;
        machine.gpr[5] = 1;   machine.partial[5] = 0;
        machine.gpr[6] = 1;   machine.partial[6] = 0;
        machine.lr = 0x4970u;
        if (run_stub_checked(&machine, &machine.stubs[2]) != 0
                || machine.mem[dst] != 0xF0 || machine.mem[dst + 3] != 0x40
                || get_be32_local(machine.mem + rc_at) != 0u
                || get_be32_local(machine.mem + trunc_at) != 0u) {
            fprintf(stderr, "ord201-services: assign-gen failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* 4. _QRNX_CONV_CLOSE clears 52B */
        put_tagged_test(&machine, blk + 32, conv);
        machine.gpr[3] = blk; machine.partial[3] = 0;
        machine.gpr[4] = 1;   machine.partial[4] = 0;
        machine.lr = 0xfa0cu;
        if (run_stub_checked(&machine, &machine.stubs[3]) != 0
                || get_be32_local(machine.mem + conv + 4) != 0u) {
            fprintf(stderr, "ord201-services: conv-close failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* 5. CEE4RAGE with 0xA1 proc ptr and non-null 12B feedback */
        memset(machine.mem + proc_ptr, 0, 16);
        machine.mem[proc_ptr] = 0xA1u;
        ppc_set_tag(&machine, proc_ptr, 0x8000000000000000ull);
        memset(machine.mem + fc_at, 0xAA, 12);
        put_tagged_test(&machine, blk + 32, proc_ptr);
        put_tagged_test(&machine, blk + 48, fc_at);
        machine.gpr[3] = blk; machine.partial[3] = 0;
        machine.lr = 0xfbacu;
        if (run_stub_checked(&machine, &machine.stubs[4]) != 0
                || machine.mem[fc_at] != 0u || machine.mem[fc_at + 11] != 0u) {
            fprintf(stderr, "ord201-services: cee4rage failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* 6. RSLVSP *PGM QSQLCLSE with *LIB QSYS */
        memset(machine.mem + tmpl, 0x40, 32);
        machine.mem[tmpl] = 0x02; machine.mem[tmpl + 1] = 0x01;
        memcpy(machine.mem + tmpl + 2, qsqlclse_ebcdic, sizeof(qsqlclse_ebcdic));
        plant_api_pointer(&machine, libptr, QSYS_POINTER);
        machine.gpr[3] = rcv;  machine.partial[3] = 0;
        machine.gpr[4] = tmpl; machine.partial[4] = 0;
        machine.gpr[5] = libptr; machine.partial[5] = 0;
        machine.gpr[10] = 242; machine.partial[10] = 0;
        if (run_stub_checked(&machine, &machine.stubs[5]) != 0
                || machine.mem[rcv] != 0x00 || machine.mem[rcv + 15] != 5u) {
            fprintf(stderr, "ord201-services: resolve QSQLCLSE failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* 7. QSQROUTE OPEN -> FETCH (sorted ORID=2 then ORID=1) -> EOF -> QSQLCLSE CLOSE */
        put_be32_local(machine.mem + sql2, 0x00800002u);
        put_be32_local(machine.mem + sql3, 0x00800003u);
        put_be32_local(machine.mem + sql6, 0x00800006u);
        plant_api_pointer(&machine, apiptr, QSQROUTE_POINTER);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sql2}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[6]) != 0
                || get_be32_local(machine.mem + sqlca + 12) != 0u
                || get_be32_local(machine.mem + sql2 + 4) != 1u) {
            fprintf(stderr, "ord201-services: QSQROUTE OPEN C1 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sql3}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[6]) != 0
                || machine.mem[sql3 + 8] != 0xF1u
                || machine.mem[sql3 + 128 + 3] != 0x2Fu /* ORID=2 first */
                || machine.mem[sql3 + 128 + 35] != 0x55u /* 55.50 */) {
            fprintf(stderr, "ord201-services: QSQROUTE FETCH row 1 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[6]) != 0 /* row 2 (ORID=1) */
                || machine.mem[sql3 + 8] != 0xF1u
                || machine.mem[sql3 + 128 + 3] != 0x1Fu) {
            fprintf(stderr, "ord201-services: QSQROUTE FETCH row 2 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[6]) != 0 /* EOF (+100 / 02000) */
                || machine.mem[sql3 + 8] != 0xF0u
                || get_be32_local(machine.mem + sqlca + 12) != 100u) {
            fprintf(stderr, "ord201-services: QSQROUTE FETCH EOF failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        plant_api_pointer(&machine, apiptr, qclse_ptr);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sql6}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[7]) != 0
                || get_be32_local(machine.mem + sqlca + 12) != 0u
                || memcmp(machine.mem + sqlca + 88,
                          "\xD8\xE2\xD8\xC3\xD3\xE2\x40\x40", 8) != 0) {
            fprintf(stderr, "ord201-services: QSQLCLSE CLOSE C1 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    } else {
        /* Negative checks: wrong CCSID, non-0xA1 proc ptr, closed cursor CLOSE */
        machine.gpr[3] = blk; machine.partial[3] = 0;
        machine.gpr[4] = 1208; machine.partial[4] = 0;
        machine.gpr[5] = 0; machine.partial[5] = 0;
        if (trapped_call(&machine, &machine.stubs[0], "unsupported CCSID") != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        memset(machine.mem + proc_ptr, 0, 16);
        machine.mem[proc_ptr] = 0x80u;
        ppc_set_tag(&machine, proc_ptr, 0x8000000000000000ull);
        put_tagged_test(&machine, blk + 32, proc_ptr);
        memset(machine.mem + blk + 48, 0, 16);
        machine.gpr[3] = blk; machine.partial[3] = 0;
        if (trapped_call(&machine, &machine.stubs[4], "0xA1 procedure") != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be32_local(machine.mem + sql6, 0x00800006u);
        plant_api_pointer(&machine, apiptr, qclse_ptr);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sql6}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (trapped_call(&machine, &machine.stubs[7], "not open") != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

typedef struct {
    int loval_called;
    size_t tmp_pos;
    uint8_t tmp_rows[1][36];
    uint8_t vat_row[71];
    size_t art_pos;
    uint8_t art_rows[2][128];
} Ord100MockStore;

static int ord100_mock_setll(void *store, const uint8_t *key, size_t key_fields)
{
    Ord100MockStore *m = (Ord100MockStore *)store;
    (void)key; (void)key_fields;
    m->loval_called++;
    m->tmp_pos = 0;
    return PPC_JOB_STORE_OK;
}

static int ord100_mock_read(void *store, uint8_t *out, size_t cap, uint64_t *rrn)
{
    Ord100MockStore *m = (Ord100MockStore *)store;
    if (m->tmp_pos >= 1u || cap < 36u) {
        return PPC_JOB_STORE_EOF;
    }
    memcpy(out, m->tmp_rows[m->tmp_pos++], 36u);
    if (rrn != NULL) *rrn = m->tmp_pos;
    return PPC_JOB_STORE_OK;
}

static uint64_t get_double_ind_buf_local(const PpcMachine *m, uint64_t f_base)
{
    const uint8_t *p1 = m->mem + f_base + 48u + 8u;
    uint64_t ptr = ((uint64_t)get_be32_local(p1) << 32)
                 | (uint64_t)get_be32_local(p1 + 4u);
    const uint8_t *p2 = m->mem + ptr + 8u;
    return ((uint64_t)get_be32_local(p2) << 32)
         | (uint64_t)get_be32_local(p2 + 4u);
}

static int ord100_mock_chain_vat(void *store, const uint8_t *key,
                                 size_t key_fields, uint8_t *out, size_t cap,
                                 uint64_t *rrn)
{
    Ord100MockStore *m = (Ord100MockStore *)store;
    (void)key_fields;
    if (key[0] == m->vat_row[0] && cap >= 71u) {
        memcpy(out, m->vat_row, 71u);
        if (rrn != NULL) *rrn = 1u;
        return PPC_JOB_STORE_OK;
    }
    return PPC_JOB_STORE_NOT_FOUND;
}

static int ord100_mock_rewind_art(void *store)
{
    Ord100MockStore *m = (Ord100MockStore *)store;
    m->art_pos = 0u;
    return PPC_JOB_STORE_OK;
}

static int ord100_mock_read_art(void *store, uint8_t *out, size_t cap,
                                uint64_t *rrn)
{
    Ord100MockStore *m = (Ord100MockStore *)store;
    if (m->art_pos >= 2u || cap < 128u) {
        return PPC_JOB_STORE_EOF;
    }
    memcpy(out, m->art_rows[m->art_pos++], 128u);
    if (rrn != NULL) *rrn = m->art_pos;
    return PPC_JOB_STORE_OK;
}

typedef struct {
    uint8_t type;    /* 0x02=zoned, 0x03=packed, 0x04=char, 0x0a=varchar, 0x0b=date */
    uint32_t length;
    uint32_t digits;
    uint32_t scale;
    const char *name;
} TestSqlHostVar;

typedef struct {
    uint16_t stmt_num;
    const char *sql;
    const TestSqlHostVar *hostvars;
    size_t hostvar_count;
} TestSqlAssocStmt;

static void test_ascii_to_ebcdic(const char *s, size_t n, uint8_t *dst)
{
    size_t i;
    for (i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        size_t j;
        uint8_t eb = 0x40u;
        for (j = 0; j < 256u; j++) {
            if (ibmi_cp037[j] == c) {
                eb = (uint8_t)j;
                break;
            }
        }
        dst[i] = eb;
    }
}

static void plant_sql_assoc_stmts(PpcMachine *machine, uint64_t hdr,
                                  const TestSqlAssocStmt *stmts, size_t count)
{
    static const uint8_t v7r5m0[6] = {0xE5, 0xF7, 0xD9, 0xF5, 0xD4, 0xF0};
    uint64_t dir = hdr + 0x1000u;
    uint64_t sql_base = dir + 0x1550u;
    uint32_t tbl_off = 0x680u;
    uint32_t data_off = tbl_off + (uint32_t)(count * 0x160u) + 0x100u;
    size_t i;

    memset(machine->mem + hdr, 0, 0x9000u);
    put_be32(machine->mem + hdr, 0x00190038u);
    put_be32(machine->mem + hdr + 4u, 0x038000b1u);
    put_be32(machine->mem + dir, 1u);
    put_be32(machine->mem + dir + 12u, 1u);
    put_be32(machine->mem + dir + 16u, 0x00000016u);
    put_be32(machine->mem + dir + 20u, 0x6000u);
    put_be32(machine->mem + dir + 24u, 0xc0000000u);
    put_be32(machine->mem + dir + 28u, 0x1550u);
    put_be32(machine->mem + sql_base + 4u, (uint32_t)count);
    put_be32(machine->mem + sql_base + 12u, tbl_off);
    put_be32(machine->mem + sql_base + 16u, 0x6000u);
    memcpy(machine->mem + sql_base + 20u, v7r5m0, 6u);

    for (i = 0; i < count; i++) {
        uint64_t se = sql_base + tbl_off + (uint64_t)i * 0x160u;
        size_t slen = strlen(stmts[i].sql);
        uint32_t txt_off = data_off;
        test_ascii_to_ebcdic(stmts[i].sql, slen, machine->mem + sql_base + txt_off);
        data_off = (txt_off + (uint32_t)slen + 15u) & ~15u;
        put_be32(machine->mem + se + 0x24u, txt_off);
        machine->mem[se + 0x2cu] = (uint8_t)(stmts[i].stmt_num >> 8);
        machine->mem[se + 0x2du] = (uint8_t)(stmts[i].stmt_num & 0xFFu);
        put_be32(machine->mem + se + 0x43u, (uint32_t)slen);
        if (stmts[i].hostvar_count > 0u) {
            uint32_t hv_start = data_off;
            uint32_t pos = hv_start;
            size_t k;
            for (k = 0; k < stmts[i].hostvar_count; k++) {
                const TestSqlHostVar *hv = &stmts[i].hostvars[k];
                uint8_t *e = machine->mem + sql_base + pos;
                size_t nlen = strlen(hv->name);
                put_be32(e + 0x00u, 1u);
                e[0x06] = 0xC8u; /* 'H' */
                e[0x07] = 0x01u;
                e[0x0b] = hv->type;
                if (hv->type == 0x02u || hv->type == 0x03u) {
                    e[0x08] = hv->type == 0x02u ? 0xE8u : 0xE4u;
                    e[0x09] = (uint8_t)hv->digits;
                    e[0x0a] = (uint8_t)hv->scale;
                    e[0x0c] = (uint8_t)hv->scale;
                    e[0x0d] = (uint8_t)hv->digits;
                } else {
                    e[0x08] = hv->type == 0x0au ? 0xC0u
                        : (hv->type == 0x0bu ? 0x80u : 0xC4u);
                    put_be16_local(e + 0x09u, (uint16_t)hv->length);
                    put_be16_local(e + 0x0cu, (uint16_t)hv->length);
                }
                put_be16_local(e + 0x12u, (uint16_t)nlen);
                test_ascii_to_ebcdic(hv->name, nlen, e + 0x14u);
                e[0x14u + nlen] = 0x00u;
                e[0x15u + nlen] = 0x10u;
                pos += (uint32_t)(0x24u + nlen);
            }
            pos = (pos + 15u) & ~15u;
            put_be32(machine->mem + se + 0x08u, hv_start);
            put_be32(machine->mem + se + 0x0cu, pos - hv_start);
            put_be16_local(machine->mem + se + 0x10u,
                           (uint16_t)stmts[i].hostvar_count);
            data_off = pos;
        }
    }
}

static int test_ord100_db_read_and_sql_services(int negative_only)
{
    static const uint8_t qsys_ebcdic[30] = {
        0xD8,0xE2,0xE8,0xE2, 0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,
        0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,
        0x40,0x40
    };
    static const uint8_t qsqroute_ebcdic[30] = {
        0xD8,0xE2,0xD8,0xD9,0xD6,0xE4,0xE3,0xC5, 0x40,0x40,0x40,0x40,0x40,0x40,
        0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,
        0x40,0x40
    };
    /* "SELECT arid, ardesc, artifa, arsalepr FROM article  ORDER BY arDesc" */
    static const uint8_t art_sql[67] = {
        0xE2,0xC5,0xD3,0xC5,0xC3,0xE3,0x40,0x81,0x99,0x89,0x84,0x6B,0x40,
        0x81,0x99,0x84,0x85,0xA2,0x83,0x6B,0x40,0x81,0x99,0xA3,0x89,0x86,
        0x81,0x6B,0x40,0x81,0x99,0xA2,0x81,0x93,0x85,0x97,0x99,0x40,0xC6,
        0xD9,0xD6,0xD4,0x40,0x81,0x99,0xA3,0x89,0x83,0x93,0x85,0x40,0x40,
        0xD6,0xD9,0xC4,0xC5,0xD9,0x40,0xC2,0xE8,0x40,0x81,0x99,0xC4,0x85,
        0xA2,0x83
    };
    Ord100MockStore mock = {0};
    PpcMachine machine = {0};
    LogCapture capture = {0};
    uint64_t desc = 0x10000u;
    uint64_t fcb_tmp = 0x12000u;
    uint64_t fcb_vat = 0x16000u;
    uint64_t key_addr = 0x18000u;
    uint64_t rcv = 0x19000u;
    uint64_t tmpl = 0x19100u;
    uint64_t sqlca = 0x1a000u;
    uint64_t sqlp = 0x1a200u;
    uint64_t sqlo = 0x1a400u;
    uint64_t sqlf = 0x1a600u;
    uint64_t sqlc = 0x1a800u;
    uint64_t arglist = 0x1b000u;
    uint64_t apiptr = 0x1b400u;
    char err[256];

    memset(mock.tmp_rows, 0, sizeof(mock.tmp_rows));
    mock.tmp_rows[0][0] = 0x00; mock.tmp_rows[0][3] = 0x1Fu;
    memcpy(mock.tmp_rows[0] + 10u, "\xC1\xF0\xF0\xF1\x40\x40", 6); /* "A001  " */
    memset(mock.vat_row, 0x40, sizeof(mock.vat_row));
    mock.vat_row[0] = 0xC1u; /* 'A' */
    mock.vat_row[1] = 0x02u; mock.vat_row[2] = 0x10u; mock.vat_row[3] = 0x0Fu; /* 21.00 */
    memset(mock.art_rows, 0x40, sizeof(mock.art_rows));
    /* Row 0: A002, ARDESC="ZEBRA", ARSALEPR=12.50 (0x0000125f) */
    memcpy(mock.art_rows[0], "\xC1\xF0\xF0\xF2\x40\x40", 6);
    memcpy(mock.art_rows[0] + 6u, "\xE9\xC5\xC2\xD9\xC1", 5);
    memcpy(mock.art_rows[0] + 56u, "\x00\x00\x12\x5F", 4);
    memcpy(mock.art_rows[0] + 64u, "\xC6\xC1\xF1", 3);
    /* Row 1: A001, ARDESC="ALPHA" (sorts first!), ARSALEPR=9.00 (0x0000900f) */
    memcpy(mock.art_rows[1], "\xC1\xF0\xF0\xF1\x40\x40", 6);
    memcpy(mock.art_rows[1] + 6u, "\xC1\xD3\xD7\xC8\xC1", 5);
    memcpy(mock.art_rows[1] + 56u, "\x00\x00\x90\x0F", 4);
    memcpy(mock.art_rows[1] + 64u, "\xC6\xC1\xF2", 3);

    if (capture_init(&capture) != 0) return -1;
    ppc_machine_init(&machine, 0xC00000u);
    if (machine.mem == NULL) { capture_close(&capture); return -1; }
    snprintf(machine.program_name, sizeof(machine.program_name), "ORD100");
    machine.no_recording = 1;
    snprintf(machine.members[0].program, sizeof(machine.members[0].program), "ORD100");
    machine.members[0].object_base = 0u;
    machine.members[0].object_end = 0x400000u;
    snprintf(machine.members[1].program, sizeof(machine.members[1].program), "FVAT");
    machine.members[1].object_base = 0x400000u;
    machine.members[1].object_end = 0x800000u;
    snprintf(machine.members[2].program, sizeof(machine.members[2].program), "FARTICLE");
    machine.members[2].object_base = 0x800000u;
    machine.members[2].object_end = 0xC00000u;
    machine.n_members = 3u;

    machine.service_log = dspf_test_log;
    machine.service_log_context = &capture;
    machine.stubs = calloc(11, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.n_stubs = 11u;
    machine.stubs[0].kind = PPC_STUB_BOUNDARY; machine.stubs[0].site = 0x4b78u;
    snprintf(machine.stubs[0].label, sizeof(machine.stubs[0].label), "_QRNX_OPEN");
    machine.stubs[1].kind = PPC_STUB_BOUNDARY; machine.stubs[1].site = 0x6834u;
    snprintf(machine.stubs[1].label, sizeof(machine.stubs[1].label), "_QRNX_DB_SETLL");
    machine.stubs[2].kind = PPC_STUB_BOUNDARY; machine.stubs[2].site = 0x6a04u;
    snprintf(machine.stubs[2].label, sizeof(machine.stubs[2].label), "_QRNX_DB_READ");
    machine.stubs[3].kind = PPC_STUB_BOUNDARY; machine.stubs[3].site = 0xf7c8u;
    snprintf(machine.stubs[3].label, sizeof(machine.stubs[3].label), "_QRNX_CLOSE");
    machine.stubs[4].kind = PPC_STUB_BOUNDARY; machine.stubs[4].site = 0x4042fcu;
    snprintf(machine.stubs[4].label, sizeof(machine.stubs[4].label), "_QRNX_OPEN");
    machine.stubs[5].kind = PPC_STUB_BOUNDARY; machine.stubs[5].site = 0x4046c0u;
    snprintf(machine.stubs[5].label, sizeof(machine.stubs[5].label), "_QRNX_DB_CHAIN");
    machine.stubs[6].kind = PPC_STUB_BOUNDARY; machine.stubs[6].site = 0x404a74u;
    snprintf(machine.stubs[6].label, sizeof(machine.stubs[6].label), "_QRNX_CLOSE");
    machine.stubs[7].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[7].site = 0x8093e0u; machine.stubs[7].word = 0x44000141u;
    machine.stubs[8].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[8].site = 0x809434u; machine.stubs[8].word = 0x44000141u;
    machine.stubs[9].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[9].site = 0x8094a8u; machine.stubs[9].word = 0x440000E1u;
    machine.stubs[10].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[10].site = 0x8096e8u; machine.stubs[10].word = 0x440000E1u;

    memset(machine.job_files, 0, sizeof(machine.job_files));
    snprintf(machine.job_files[0].name, 32, "TMPDETORD");
    snprintf(machine.job_files[0].format, 32, "FDETO");
    machine.job_files[0].kind = PPC_FILE_DISK;
    machine.job_files[0].record_length = 36u;
    machine.job_files[0].key_count = 3u;
    snprintf(machine.job_files[0].keys[0].name, 32, "ODLINE");
    machine.job_files[0].keys[0].length = 3u;
    machine.job_files[0].keys[0].ascending = 1;
    snprintf(machine.job_files[0].keys[1].name, 32, "ODORID");
    machine.job_files[0].keys[1].length = 4u;
    machine.job_files[0].keys[1].ascending = 1;
    snprintf(machine.job_files[0].keys[2].name, 32, "ODYEAR");
    machine.job_files[0].keys[2].length = 3u;
    machine.job_files[0].keys[2].ascending = 1;
    machine.job_files[0].store = &mock;
    machine.job_files[0].setll = ord100_mock_setll;
    machine.job_files[0].read = ord100_mock_read;

    snprintf(machine.job_files[1].name, 32, "VATDEF");
    snprintf(machine.job_files[1].format, 32, "FVAT");
    machine.job_files[1].kind = PPC_FILE_DISK;
    machine.job_files[1].record_length = 71u;
    machine.job_files[1].logical = 0;
    machine.job_files[1].unique = 1;
    machine.job_files[1].key_count = 1u;
    snprintf(machine.job_files[1].keys[0].name, 32, "VATCODE");
    machine.job_files[1].keys[0].length = 1u;
    machine.job_files[1].keys[0].ascending = 1;
    machine.job_files[1].store = &mock;
    machine.job_files[1].chain = ord100_mock_chain_vat;

    snprintf(machine.job_files[2].name, 32, "ARTICLE");
    machine.job_files[2].kind = PPC_FILE_DISK;
    machine.job_files[2].record_length = 128u;
    machine.job_files[2].store = &mock;
    machine.job_files[2].rewind = ord100_mock_rewind_art;
    machine.job_files[2].read = ord100_mock_read_art;
    machine.job_files[2].field_count = 4u;
    snprintf(machine.job_files[2].fields[0].name, 32, "ARID");
    machine.job_files[2].fields[0].type = 'A';
    machine.job_files[2].fields[0].offset = 0u;
    machine.job_files[2].fields[0].length = 6u;
    snprintf(machine.job_files[2].fields[1].name, 32, "ARDESC");
    machine.job_files[2].fields[1].type = 'A';
    machine.job_files[2].fields[1].offset = 6u;
    machine.job_files[2].fields[1].length = 50u;
    snprintf(machine.job_files[2].fields[2].name, 32, "ARSALEPR");
    machine.job_files[2].fields[2].type = 'P';
    machine.job_files[2].fields[2].offset = 56u;
    machine.job_files[2].fields[2].length = 4u;
    machine.job_files[2].fields[2].digits = 7u;
    machine.job_files[2].fields[2].decimals = 2u;
    snprintf(machine.job_files[2].fields[3].name, 32, "ARTIFA");
    machine.job_files[2].fields[3].type = 'A';
    machine.job_files[2].fields[3].offset = 64u;
    machine.job_files[2].fields[3].length = 3u;
    machine.n_job_files = 3u;

    {
        static const TestSqlHostVar prep_hv[1] = {
            {0x0au, 500u, 0u, 0u, "STM"}
        };
        static const TestSqlHostVar fetch_hv[4] = {
            {0x04u,  6u, 0u, 0u, "ARID"},
            {0x04u, 50u, 0u, 0u, "ARDESC"},
            {0x04u,  3u, 0u, 0u, "ARTIFA"},
            {0x02u,  7u, 7u, 2u, "ARSALEPR"}
        };
        static const TestSqlAssocStmt farticle_stmts[5] = {
            {1u, "DECLARE C1 CURSOR FOR S1", NULL, 0u},
            {3u, "PREPARE S1 FROM : H", prep_hv, 1u},
            {4u, "OPEN C1", NULL, 0u},
            {5u, "FETCH C1 INTO : H , : H , : H , : H", fetch_hv, 4u},
            {7u, "CLOSE C1", NULL, 0u}
        };
        plant_sql_assoc_stmts(&machine, 0x849000u, farticle_stmts, 5u);
    }

    if (ppc_service_enable(&machine, "db-open", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "db-setll", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "db-read", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "db-chain", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "db-close", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "resolve-pointer", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "qsqroute", NULL, 1, err, sizeof(err)) != 0) {
        fprintf(stderr, "ord100-services: enable failed: %s\n", err);
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }

    {
        const char *tmp_fmts[1] = {"FDETO"};
        const char *vat_fmts[1] = {"FVAT"};
        init_rpg_file_block(&machine, fcb_tmp, fcb_tmp + 0x1620u,
                            fcb_tmp + 0x1a00u, 80u, fcb_tmp + 0x1b00u, 0u,
                            "TMPDETORD", 0, 0, 10u, 36u, tmp_fmts, 1u);
        init_rpg_file_block(&machine, fcb_vat, fcb_vat + 0x9b0u,
                            fcb_vat + 0xe00u, 80u, fcb_vat + 0xf00u, 0u,
                            "VATDEF", 0, 0, 1u, 71u, vat_fmts, 1u);
    }

    if (!negative_only) {
        /* 1. TMPDETORD OPEN -> SETLL *LOVAL -> READ row -> READ EOF -> CLOSE */
        put_tagged_test(&machine, desc + 32, fcb_tmp);
        machine.gpr[3] = desc; machine.partial[3] = 0; machine.lr = 0x4b7cu;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || !machine.job_files[0].open) {
            fprintf(stderr, "ord100-services: TMPDETORD OPEN failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_tagged_test(&machine, desc + 64, key_addr);
        memcpy(machine.mem + key_addr, "\x99\x99\x9F\x99\x99\x99\x9F\x99\x99\x9F", 10);
        machine.gpr[3] = desc; machine.partial[3] = 0;
        machine.gpr[4] = 10;   machine.partial[4] = 0;
        machine.gpr[5] = 0;    machine.partial[5] = 0;
        machine.gpr[6] = 241;  machine.partial[6] = 0;
        machine.lr = 0x6838u;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || mock.loval_called != 1) {
            fprintf(stderr, "ord100-services: TMPDETORD SETLL failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = desc; machine.partial[3] = 0; machine.lr = 0x6a08u;
        if (run_stub_checked(&machine, &machine.stubs[2]) != 0
                || machine.mem[fcb_tmp + 0x1620u + 483u] != 0xF0u
                || memcmp(machine.mem
                              + get_double_ind_buf_local(&machine,
                                                         fcb_tmp + 0x1620u)
                              + 10u,
                          "\xC1\xF0\xF0\xF1\x40\x40", 6) != 0) {
            fprintf(stderr, "ord100-services: TMPDETORD READ row failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = desc; machine.partial[3] = 0; machine.lr = 0x6a08u;
        if (run_stub_checked(&machine, &machine.stubs[2]) != 0
                || machine.mem[fcb_tmp + 0x1620u + 483u] != 0xF1u) {
            fprintf(stderr, "ord100-services: TMPDETORD READ EOF failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = desc; machine.partial[3] = 0; machine.lr = 0xf7ccu;
        if (run_stub_checked(&machine, &machine.stubs[3]) != 0
                || machine.job_files[0].open) {
            fprintf(stderr, "ord100-services: TMPDETORD CLOSE failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        /* 2. FVAT VATDEF OPEN -> CHAIN 'A' -> CLOSE */
        put_tagged_test(&machine, desc + 32, fcb_vat);
        machine.gpr[3] = desc; machine.partial[3] = 0; machine.lr = 0x404300u;
        if (run_stub_checked(&machine, &machine.stubs[4]) != 0
                || !machine.job_files[1].open) {
            fprintf(stderr, "ord100-services: FVAT OPEN failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.mem[key_addr] = 0xC1u;
        put_tagged_test(&machine, desc + 48, key_addr);
        machine.gpr[3] = desc; machine.partial[3] = 0;
        machine.gpr[4] = 1;    machine.partial[4] = 0;
        machine.gpr[5] = 1;    machine.partial[5] = 0;
        machine.lr = 0x4046c4u;
        if (run_stub_checked(&machine, &machine.stubs[5]) != 0
                || machine.mem[fcb_vat + 0x9b0u + 468u] != 0xF1u
                || machine.mem[get_double_ind_buf_local(&machine,
                                                        fcb_vat + 0x9b0u) + 1u]
                       != 0x02u) {
            fprintf(stderr, "ord100-services: FVAT CHAIN failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = desc; machine.partial[3] = 0; machine.lr = 0x404a78u;
        if (run_stub_checked(&machine, &machine.stubs[6]) != 0
                || machine.job_files[1].open) {
            fprintf(stderr, "ord100-services: FVAT CLOSE failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        /* 3. FARTICLE QSQROUTE PREPARE -> OPEN -> FETCH (sorted "ALPHA") -> CLOSE */
        machine.mem[tmpl] = 0x04; machine.mem[tmpl + 1] = 0x01;
        memcpy(machine.mem + tmpl + 2, qsys_ebcdic, 30);
        machine.gpr[3] = rcv; machine.partial[3] = 0;
        machine.gpr[4] = tmpl; machine.partial[4] = 0;
        machine.gpr[5] = 0; machine.partial[5] = 0;
        machine.gpr[10] = 242u; machine.partial[10] = 0;
        if (run_stub_checked(&machine, &machine.stubs[7]) != 0) {
            fprintf(stderr, "ord100-services: resolve QSYS failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.mem[tmpl] = 0x02; machine.mem[tmpl + 1] = 0x01;
        memcpy(machine.mem + tmpl + 2, qsqroute_ebcdic, 30);
        machine.gpr[3] = rcv; machine.partial[3] = 0;
        machine.gpr[4] = tmpl; machine.partial[4] = 0;
        machine.gpr[5] = rcv; machine.partial[5] = 0;
        machine.gpr[10] = 242u; machine.partial[10] = 0;
        if (run_stub_checked(&machine, &machine.stubs[8]) != 0) {
            fprintf(stderr, "ord100-services: resolve QSQROUTE failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        plant_api_pointer(&machine, apiptr, QSQROUTE_POINTER);
        put_be32_local(machine.mem + sqlca + 116u, 3u); /* SQLERRD[5] = stmt 3 (PREPARE) */
        put_be16_local(machine.mem + sqlp, 67u);
        memcpy(machine.mem + sqlp + 2u, art_sql, 67u);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlp}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[9]) != 0
                || get_be32_local(machine.mem + sqlca + 12) != 0u) {
            fprintf(stderr, "ord100-services: FARTICLE PREPARE failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be32_local(machine.mem + sqlca + 116u, 0xFFFFFFFCu); /* -4 for SQL_ block */
        machine.stubs[10].site = 0x8094f0u; /* non-PREPARE site */
        put_be32_local(machine.mem + sqlo, 0x00800004u);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlo}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[10]) != 0
                || get_be32_local(machine.mem + sqlca + 12) != 0u) {
            fprintf(stderr, "ord100-services: FARTICLE OPEN failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be32_local(machine.mem + sqlf, 0x00800005u);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlf}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[10]) != 0
                || machine.mem[sqlf + 8u] != 0xF1u
                || memcmp(machine.mem + sqlf + 128u, "\xC1\xF0\xF0\xF1", 4) != 0
                || memcmp(machine.mem + sqlf + 128u + 59u,
                          "\xF0\xF0\xF0\xF0\xF9\xF0\xF0", 7) != 0) {
            fprintf(stderr, "ord100-services: FARTICLE FETCH row 1 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be32_local(machine.mem + sqlc, 0x00800007u);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlc}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[10]) != 0
                || get_be32_local(machine.mem + sqlca + 12) != 0u) {
            fprintf(stderr, "ord100-services: FARTICLE CLOSE failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    } else {
        /* Negative checks: closed TMPDETORD READ, OPEN C1 before PREPARE */
        put_tagged_test(&machine, desc + 32, fcb_tmp);
        machine.gpr[3] = desc; machine.partial[3] = 0; machine.lr = 0x6a08u;
        if (trapped_call(&machine, &machine.stubs[2], "is not open") != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        plant_api_pointer(&machine, apiptr, QSQROUTE_POINTER);
        machine.stubs[10].site = 0x8094f0u;
        put_be32_local(machine.mem + sqlo, 0x00800004u);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlo}, 2);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (trapped_call(&machine, &machine.stubs[10], "not prepared") != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

typedef struct {
    uint8_t rows[4][368];
    size_t count;
    size_t pos;
    size_t rec_len;
} Art801MockTable;

static int art801_mock_rewind(void *store)
{
    Art801MockTable *t = (Art801MockTable *)store;
    t->pos = 0;
    return PPC_JOB_STORE_OK;
}

static int art801_mock_read(void *store, uint8_t *out, size_t cap,
                            uint64_t *rrn)
{
    Art801MockTable *t = (Art801MockTable *)store;
    if (t->pos >= t->count || cap < t->rec_len) {
        return PPC_JOB_STORE_EOF;
    }
    memcpy(out, t->rows[t->pos++], t->rec_len);
    if (rrn != NULL) {
        *rrn = t->pos;
    }
    return PPC_JOB_STORE_OK;
}

static int art801_mock_update(void *store, const uint8_t *record, size_t size)
{
    Art801MockTable *t = (Art801MockTable *)store;
    if (t->pos == 0 || t->pos > t->count || size != t->rec_len) {
        return PPC_JOB_STORE_NOT_FOUND;
    }
    memcpy(t->rows[t->pos - 1u], record, size);
    return PPC_JOB_STORE_OK;
}

static int art801_mock_write(void *store, const uint8_t *record, size_t size)
{
    Art801MockTable *t = (Art801MockTable *)store;
    if (t->count >= 4u || size != t->rec_len) {
        return PPC_JOB_STORE_NOT_FOUND;
    }
    memcpy(t->rows[t->count++], record, size);
    return PPC_JOB_STORE_OK;
}

static void art801_add_field(PpcJobFile *f, const char *name, char type,
                             uint32_t offset, uint32_t length)
{
    PpcJobFileField *fld = &f->fields[f->field_count++];
    snprintf(fld->name, sizeof(fld->name), "%s", name);
    fld->type = type;
    fld->offset = offset;
    fld->length = length;
}

static void art801_init_file(PpcJobFile *f, const char *name,
                             Art801MockTable *tbl, uint32_t rec_len,
                             int writable)
{
    memset(f, 0, sizeof(*f));
    snprintf(f->name, sizeof(f->name), "%s", name);
    f->record_length = rec_len;
    tbl->rec_len = rec_len;
    f->store = tbl;
    f->rewind = art801_mock_rewind;
    f->read = art801_mock_read;
    if (writable) {
        f->update_record = art801_mock_update;
    }
}

static int test_art801_c_and_sql_services(int negative_only)
{
    static const uint8_t qsqnotca_eye[8] = {
        0xD8, 0xE2, 0xD8, 0xD5, 0xD6, 0xE3, 0xC3, 0xC1
    };
    static const uint8_t expected_pgm[12] = {
        0xD8, 0xE2, 0xE8, 0xE2, 0x61, 0xC1, 0xD9, 0xE3,
        0xF8, 0xF0, 0xF1, 0x00
    }; /* "QSYS/ART801\0" in CP037 */
    PpcMachine machine = {0};
    LogCapture capture = {0};
    PpcStub *grown;
    Art801MockTable art_tbl = {0};
    Art801MockTable cust_tbl = {0};
    Art801MockTable ord_tbl = {0};
    Art801MockTable det_tbl = {0};
    uint64_t comm = 0x1A000u;
    uint64_t arglist = 0x1A200u;
    uint64_t apiptr = 0x1A400u;
    uint64_t pgm_blk = 0x1B000u;
    uint64_t main_blk = 0x1B200u;
    uint64_t argc_slot = 0x1B400u;
    uint64_t rc_blk = 0x1B600u;
    uint64_t rc_val = 0x1B700u;
    uint64_t copy_buf = 0x1B800u;
    char err[256];
    int i;

    if (capture_init(&capture) != 0) {
        return -1;
    }
    ppc_machine_init(&machine, 0x400000u);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ART801");
    machine.no_recording = 1;
    snprintf(machine.members[0].program, sizeof(machine.members[0].program),
             "ART801");
    machine.members[0].object_base = 0u;
    machine.members[0].object_end = 0x400000u;
    machine.n_members = 1;
    machine.service_log = dspf_test_log;
    machine.service_log_context = &capture;

    grown = calloc(8, sizeof(*grown));
    if (grown == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.stubs = grown;
    machine.n_stubs = 8;
    for (i = 0; i < 8; i++) {
        machine.stubs[i].service_rule = -1;
    }
    machine.stubs[0].site = 0x2C30u;
    machine.stubs[0].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[0].word = 0x4B800833u;
    snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name), "helper");

    machine.stubs[1].site = 0x2CA0u;
    machine.stubs[1].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[1].word = 0x4B800983u;
    snprintf(machine.stubs[1].name, sizeof(machine.stubs[1].name), "helper");

    machine.stubs[2].site = 0x2D08u;
    machine.stubs[2].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[2].word = 0x4B800E53u;
    snprintf(machine.stubs[2].name, sizeof(machine.stubs[2].name), "helper");

    machine.stubs[3].site = 0x2D80u;
    machine.stubs[3].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[3].word = 0x4B800C03u;
    snprintf(machine.stubs[3].name, sizeof(machine.stubs[3].name), "helper");

    machine.stubs[4].site = 0x150050u;
    machine.stubs[4].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[4].name, sizeof(machine.stubs[4].name),
             "_C_main_420");
    snprintf(machine.stubs[4].label, sizeof(machine.stubs[4].label),
             "_C_main_420");

    machine.stubs[5].site = 0x150010u;
    machine.stubs[5].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[5].name, sizeof(machine.stubs[5].name),
             "Q LE setActGrpUserRC");
    snprintf(machine.stubs[5].label, sizeof(machine.stubs[5].label),
             "Q LE setActGrpUserRC");

    machine.stubs[6].site = 0x150020u;
    machine.stubs[6].kind = PPC_STUB_BOUNDARY;
    snprintf(machine.stubs[6].name, sizeof(machine.stubs[6].name),
             "SQLRetrieveJobCCSIDOpt");
    snprintf(machine.stubs[6].label, sizeof(machine.stubs[6].label),
             "SQLRetrieveJobCCSIDOpt");

    machine.stubs[7].site = 0x3074u;
    machine.stubs[7].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[7].word = 0x440000E1u;
    snprintf(machine.stubs[7].name, sizeof(machine.stubs[7].name), "scv");

    if (ppc_service_enable(&machine, "c-runtime-init", NULL, 0, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "c-alloc", NULL, 0, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "c-pgm-name", NULL, 0, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "c-memcpy", NULL, 0, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "c-main-420", NULL, 0, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "c-actgrp-rc", NULL, 0, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "sql-job-ccsid", NULL, 0, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "qsqroute", NULL, 1, err, sizeof(err)) != 0) {
        fprintf(stderr, "art801-services: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }

    /* Seed 4 job files matching ART801 native field layouts. */
    machine.n_job_files = 4u;
    art801_init_file(&machine.job_files[0], "ARTICLE", &art_tbl, 128u, 1);
    art801_add_field(&machine.job_files[0], "ARID", 'A', 0u, 6u);
    art801_add_field(&machine.job_files[0], "ARCUSQTY", 'P', 73u, 3u);

    art801_init_file(&machine.job_files[1], "CUSTOMER", &cust_tbl, 364u, 1);
    art801_add_field(&machine.job_files[1], "CUID", 'P', 0u, 3u);
    art801_add_field(&machine.job_files[1], "CUCREDIT", 'P', 307u, 5u);
    art801_add_field(&machine.job_files[1], "CULASTORD", 'P', 312u, 5u);

    art801_init_file(&machine.job_files[2], "ORDER", &ord_tbl, 25u, 0);
    art801_add_field(&machine.job_files[2], "ORID", 'P', 0u, 4u);
    art801_add_field(&machine.job_files[2], "ORCUID", 'P', 7u, 3u);
    art801_add_field(&machine.job_files[2], "ORDATE", 'P', 10u, 5u);
    art801_add_field(&machine.job_files[2], "ORDATCLO", 'P', 20u, 5u);

    art801_init_file(&machine.job_files[3], "DETORD", &det_tbl, 36u, 0);
    art801_add_field(&machine.job_files[3], "ODORID", 'P', 0u, 4u);
    art801_add_field(&machine.job_files[3], "ODARID", 'A', 10u, 6u);
    art801_add_field(&machine.job_files[3], "ODQTY", 'P', 16u, 3u);
    art801_add_field(&machine.job_files[3], "ODQTYLIV", 'P', 19u, 3u);
    art801_add_field(&machine.job_files[3], "ODTOTVAT", 'P', 31u, 5u);

    {
        static const TestSqlAssocStmt art801_stmts[3] = {
            {7u,
             "UPDATE ARTICLE A SET ARCUSQTY = ( SELECT SUM ( ODQTY - ODQTYLIV ) "
             "FROM \"ORDER\" , DETORD WHERE ORID = ODORID AND ORDATCLO = 0 "
             "AND A . ARID = ODARID GROUP BY ODARID ) WHERE EXISTS ( SELECT "
             "ODARID FROM \"ORDER\" , DETORD WHERE ORID = ODORID AND ORDATCLO "
             "= 0 AND A . ARID = ODARID )", NULL, 0u},
            {8u,
             "UPDATE CUSTOMER C SET CUCREDIT = ( SELECT SUM ( ODTOTVAT ) "
             "FROM \"ORDER\" , DETORD WHERE ORID = ODORID AND ORDATCLO = 0 "
             "AND C . CUID = ORCUID GROUP BY ORCUID ) WHERE EXISTS ( SELECT "
             "ORCUID FROM \"ORDER\" , DETORD WHERE ORID = ODORID AND ORDATCLO "
             "= 0 AND C . CUID = ORCUID )", NULL, 0u},
            {9u,
             "UPDATE CUSTOMER C SET CULASTORD = ( SELECT MAX ( ORDATE ) "
             "FROM \"ORDER\" WHERE C . CUID = ORCUID ) WHERE EXISTS ( SELECT "
             "ORCUID FROM \"ORDER\" WHERE C . CUID = ORCUID )", NULL, 0u}
        };
        plant_sql_assoc_stmts(&machine, 0x13000u, art801_stmts, 3u);
    }

    if (!negative_only) {
        uint64_t heap0;
        /* c-runtime-init */
        machine.gpr[3] = 0x3A000060u; machine.partial[3] = 0;
        machine.gpr[4] = 1u; machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || machine.gpr[3] != 0u || machine.pc != 0x2C34u) {
            fprintf(stderr, "art801-services: c-runtime-init failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* c-alloc */
        machine.gpr[3] = 96u; machine.partial[3] = 0;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || machine.gpr[3] != machine.c_heap_base
                || (machine.gpr[3] & 15u) != 0u) {
            fprintf(stderr, "art801-services: c-alloc failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        heap0 = machine.gpr[3];
        /* c-pgm-name */
        put_be32_local(machine.mem + pgm_blk, 80u);
        put_be32_local(machine.mem + pgm_blk + 4u, 80u);
        machine.gpr[3] = pgm_blk; machine.partial[3] = 0;
        if (run_stub_checked(&machine, &machine.stubs[2]) != 0
                || machine.gpr[3] != 0u
                || memcmp(machine.mem + pgm_blk + 16u, expected_pgm,
                          sizeof(expected_pgm)) != 0) {
            fprintf(stderr, "art801-services: c-pgm-name failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* c-memcpy (forward and overlap backward) */
        memcpy(machine.mem + copy_buf, "ABCDEF", 6u);
        machine.gpr[3] = copy_buf + 2u; machine.partial[3] = 0;
        machine.gpr[4] = copy_buf;      machine.partial[4] = 0;
        machine.gpr[5] = 4u;            machine.partial[5] = 0;
        if (run_stub_checked(&machine, &machine.stubs[3]) != 0
                || machine.gpr[3] != copy_buf + 2u
                || memcmp(machine.mem + copy_buf, "ABABCD", 6u) != 0) {
            fprintf(stderr, "art801-services: c-memcpy failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* _C_main_420 */
        put_tagged_test(&machine, main_blk + 32u, heap0);
        put_be32_local(machine.mem + main_blk + 48u, 96u);
        put_tagged_test(&machine, main_blk + 64u, argc_slot);
        put_be32_local(machine.mem + argc_slot, 2u);
        machine.gpr[3] = main_blk; machine.partial[3] = 0; machine.lr = 0x2E3Cu;
        if (run_stub_checked(&machine, &machine.stubs[4]) != 0
                || get_be32_local(machine.mem + argc_slot) != 1u
                || machine.mem[heap0] != 0x80u
                || machine.mem[heap0 + 16u] != 0x00u) {
            fprintf(stderr, "art801-services: c-main-420 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* Q LE setActGrpUserRC */
        put_be32_local(machine.mem + rc_val, 0u);
        put_tagged_test(&machine, rc_blk + 48u, rc_val);
        machine.gpr[3] = rc_blk; machine.partial[3] = 0;
        machine.gpr[4] = 0u;     machine.partial[4] = 0;
        machine.lr = 0x2E64u;
        if (run_stub_checked(&machine, &machine.stubs[5]) != 0
                || machine.pc != 0x2E64u) {
            fprintf(stderr, "art801-services: c-actgrp-rc failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* SQLRetrieveJobCCSIDOpt */
        machine.gpr[3] = 0u; machine.partial[3] = 0; machine.lr = 0x2FB8u;
        if (run_stub_checked(&machine, &machine.stubs[6]) != 0
                || machine.gpr[3] != 273u || machine.pc != 0x2FB8u) {
            fprintf(stderr, "art801-services: sql-job-ccsid failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* QSQNOTCA empty stores -> SQLCODE 100 / SQLSTATE 02000 / rows 0 */
        plant_api_pointer(&machine, apiptr, QSQROUTE_POINTER);
        memset(machine.mem + comm, 0, 72u);
        memcpy(machine.mem + comm, qsqnotca_eye, 8u);
        put_be16_local(machine.mem + comm + 8u, 7u);
        write_arg_list(&machine, arglist, (uint64_t[]){comm}, 1u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[7]) != 0
                || get_be32_local(machine.mem + comm + 16u) != 100u
                || get_be32_local(machine.mem + comm + 20u) != 0u
                || memcmp(machine.mem + comm + 10u, "\xF0\xF2\xF0\xF0\xF0", 5u) != 0) {
            fprintf(stderr, "art801-services: QSQNOTCA empty stmt 7 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* QSQNOTCA seeded hit for stmts 7, 8, 9 */
        art_tbl.count = 1;
        memcpy(art_tbl.rows[0], "\xC1\xF0\xF0\xF1\x40\x40", 6u);
        memcpy(art_tbl.rows[0] + 73u, "\x00\x00\x0F", 3u);
        cust_tbl.count = 1;
        memcpy(cust_tbl.rows[0], "\x00\x00\x1F", 3u);
        memcpy(cust_tbl.rows[0] + 307u, "\x00\x00\x00\x00\x0F", 5u);
        memcpy(cust_tbl.rows[0] + 312u, "\x00\x00\x00\x00\x0F", 5u);
        ord_tbl.count = 1;
        memcpy(ord_tbl.rows[0], "\x00\x00\x00\x1F", 4u);
        memcpy(ord_tbl.rows[0] + 7u, "\x00\x00\x1F", 3u);
        memcpy(ord_tbl.rows[0] + 10u, "\x02\x02\x61\x10\x1F", 5u);
        memcpy(ord_tbl.rows[0] + 20u, "\x00\x00\x00\x00\x0F", 5u);
        det_tbl.count = 1;
        memcpy(det_tbl.rows[0], "\x00\x00\x00\x1F", 4u);
        memcpy(det_tbl.rows[0] + 10u, "\xC1\xF0\xF0\xF1\x40\x40", 6u);
        memcpy(det_tbl.rows[0] + 16u, "\x00\x01\x0F", 3u);
        memcpy(det_tbl.rows[0] + 19u, "\x00\x00\x3F", 3u);
        memcpy(det_tbl.rows[0] + 31u, "\x00\x00\x01\x25\x0F", 5u);

        put_be16_local(machine.mem + comm + 8u, 7u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[7]) != 0
                || get_be32_local(machine.mem + comm + 16u) != 0u
                || get_be32_local(machine.mem + comm + 20u) != 1u
                || memcmp(art_tbl.rows[0] + 73u, "\x00\x00\x7F", 3u) != 0) {
            fprintf(stderr, "art801-services: QSQNOTCA stmt 7 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be16_local(machine.mem + comm + 8u, 8u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[7]) != 0
                || get_be32_local(machine.mem + comm + 16u) != 0u
                || get_be32_local(machine.mem + comm + 20u) != 1u
                || memcmp(cust_tbl.rows[0] + 307u, "\x00\x00\x01\x25\x0F", 5u) != 0) {
            fprintf(stderr, "art801-services: QSQNOTCA stmt 8 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be16_local(machine.mem + comm + 8u, 9u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[7]) != 0
                || get_be32_local(machine.mem + comm + 16u) != 0u
                || get_be32_local(machine.mem + comm + 20u) != 1u
                || memcmp(cust_tbl.rows[0] + 312u, "\x02\x02\x61\x10\x1F", 5u) != 0) {
            fprintf(stderr, "art801-services: QSQNOTCA stmt 9 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    }

    /* Negative fail-closed tests. */
    machine.gpr[3] = 0u; machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[1], "invalid allocation size") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.gpr[3] = PPC_C_HEAP_ARENA_BYTES + 16u; machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[1], "invalid allocation size") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    put_be32_local(machine.mem + pgm_blk, 40u);
    put_be32_local(machine.mem + pgm_blk + 4u, 80u);
    machine.gpr[3] = pgm_blk; machine.partial[3] = 0;
    if (trapped_call(&machine, &machine.stubs[2], "header capacities") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    put_tagged_test(&machine, main_blk + 32u, machine.c_heap_base);
    put_be32_local(machine.mem + main_blk + 48u, 96u);
    put_tagged_test(&machine, main_blk + 64u, argc_slot);
    put_be32_local(machine.mem + argc_slot, 1u);
    machine.gpr[3] = main_blk; machine.partial[3] = 0; machine.lr = 0x2E3Cu;
    if (trapped_call(&machine, &machine.stubs[4], "does not fit") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    ppc_write_bytes(&machine, rc_blk + 48u, (const uint8_t[16]){0}, 16u);
    machine.gpr[3] = rc_blk; machine.partial[3] = 0;
    machine.gpr[4] = 0u;     machine.partial[4] = 0;
    machine.lr = 0x2E64u;
    if (trapped_call(&machine, &machine.stubs[5], "not a valid 0x80 pointer") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    plant_api_pointer(&machine, apiptr, QSQROUTE_POINTER);
    memset(machine.mem + comm, 0, 72u);
    memcpy(machine.mem + comm, qsqnotca_eye, 8u);
    put_be16_local(machine.mem + comm + 8u, 99u);
    write_arg_list(&machine, arglist, (uint64_t[]){comm}, 1u);
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = apiptr;  machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[7],
                     "unsupported QSQNOTCA statement") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    put_be16_local(machine.mem + comm + 8u, 7u);
    machine.job_files[0].update_record = NULL;
    if (trapped_call(&machine, &machine.stubs[7], "requires :update") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    snprintf(machine.job_files[0].name, sizeof(machine.job_files[0].name),
             "MISSING");
    if (trapped_call(&machine, &machine.stubs[7], "missing job file") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

typedef struct {
    uint8_t row[41];
    int pos;
    int updated;
    uint8_t updated_row[41];
} Cou200MockStore;

static int cou200_mock_rewind(void *store)
{
    Cou200MockStore *s = (Cou200MockStore *)store;
    s->pos = 0;
    return PPC_JOB_STORE_OK;
}

static int cou200_mock_setll(void *store, const uint8_t *key, size_t key_len)
{
    Cou200MockStore *s = (Cou200MockStore *)store;
    if (key_len == 2u && key[0] == 0xFFu && key[1] == 0xFFu) {
        s->pos = 1;
        return PPC_JOB_STORE_EOF;
    }
    s->pos = 0;
    return PPC_JOB_STORE_OK;
}

static int cou200_mock_read(void *store, uint8_t *record, size_t capacity,
                            uint64_t *ordinal)
{
    Cou200MockStore *s = (Cou200MockStore *)store;
    if (s->pos > 0 || capacity < sizeof(s->row)) {
        return PPC_JOB_STORE_EOF;
    }
    memcpy(record, s->row, sizeof(s->row));
    s->pos = 1;
    if (ordinal != NULL) {
        *ordinal = 1u;
    }
    return PPC_JOB_STORE_OK;
}

static int cou200_mock_chain(void *store, const uint8_t *key, size_t key_len,
                             uint8_t *record, size_t capacity,
                             uint64_t *ordinal)
{
    Cou200MockStore *s = (Cou200MockStore *)store;
    if (key_len != 2u || capacity < sizeof(s->row)
            || memcmp(key, s->row, 2u) != 0) {
        return PPC_JOB_STORE_NOT_FOUND;
    }
    memcpy(record, s->row, sizeof(s->row));
    if (ordinal != NULL) {
        *ordinal = 1u;
    }
    return PPC_JOB_STORE_OK;
}

static int cou200_mock_update(void *store, const uint8_t *record, size_t size)
{
    Cou200MockStore *s = (Cou200MockStore *)store;
    if (size != sizeof(s->row)) {
        return -1;
    }
    memcpy(s->updated_row, record, size);
    memcpy(s->row, record, size);
    s->updated = 1;
    return PPC_JOB_STORE_OK;
}

static int test_cou200_opm_services(int negative_only)
{
    static const uint8_t eb_country[10] = {
        0xC3, 0xD6, 0xE4, 0xD5, 0xE3, 0xD9, 0xE8, 0x40, 0x40, 0x40
    }; /* "COUNTRY   " */
    static const uint8_t eb_fcoun[10] = {
        0xC6, 0xC3, 0xD6, 0xE4, 0xD5, 0x40, 0x40, 0x40, 0x40, 0x40
    }; /* "FCOUN     " */
    PpcMachine machine = {0};
    LogCapture capture = {0};
    Cou200MockStore store = {0};
    PpcStub *grown;
    uint64_t r30 = 0x15200u;
    uint64_t act_buf = 0x18000u;
    uint64_t init_blk = 0x18200u;
    uint64_t fcb = 0x18400u;
    uint64_t arglist = 0x18800u;
    uint64_t apiptr = 0x18A00u;
    uint64_t a1 = 0x18C00u;
    uint64_t a2 = 0x18D00u;
    uint64_t scv108_blk = 0x18E00u;
    uint64_t sept = 0;
    uint64_t in_buf = 0;
    uint64_t io_fb = 0;
    uint64_t qrgx_handle = 0;
    char err[256];
    int i;

    if (capture_init(&capture) != 0) {
        return -1;
    }
    ppc_machine_init(&machine, 0x400000u);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "COU200");
    machine.no_recording = 1;
    snprintf(machine.members[0].program, sizeof(machine.members[0].program),
             "COU200");
    machine.members[0].object_base = 0u;
    machine.members[0].object_end = 0x400000u;
    machine.n_members = 1;
    machine.service_log = dspf_test_log;
    machine.service_log_context = &capture;

    grown = calloc(8, sizeof(*grown));
    if (grown == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.stubs = grown;
    machine.n_stubs = 8;
    for (i = 0; i < 8; i++) {
        machine.stubs[i].service_rule = -1;
    }
    machine.stubs[0].site = 0xC368u;
    machine.stubs[0].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[0].word = 0x4B800B73u;
    snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name), "opm-act");
    machine.stubs[1].site = 0xC3E8u;
    machine.stubs[1].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[1].word = 0x440000E1u;
    snprintf(machine.stubs[1].name, sizeof(machine.stubs[1].name), "qrgxinit");
    machine.stubs[2].site = 0xC418u;
    machine.stubs[2].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[2].word = 0x44000141u;
    snprintf(machine.stubs[2].name, sizeof(machine.stubs[2].name), "resolve");
    machine.stubs[3].site = 0xCB24u;
    machine.stubs[3].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[3].word = 0x440000E1u;
    snprintf(machine.stubs[3].name, sizeof(machine.stubs[3].name), "dm-open");
    machine.stubs[4].site = 0xA158u;
    machine.stubs[4].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[4].word = 0x440000E1u;
    snprintf(machine.stubs[4].name, sizeof(machine.stubs[4].name), "dm-io");
    machine.stubs[5].site = 0xC840u;
    machine.stubs[5].kind = PPC_STUB_RECORDING_SCV;
    machine.stubs[5].word = 0x440000E1u;
    snprintf(machine.stubs[5].name, sizeof(machine.stubs[5].name), "dm-close");
    machine.stubs[6].site = 0x4864u;
    machine.stubs[6].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[6].word = 0x4B8002D3u;
    snprintf(machine.stubs[6].name, sizeof(machine.stubs[6].name), "pshift");
    machine.stubs[7].site = 0x4CECu;
    machine.stubs[7].kind = PPC_STUB_CONVERSION_HELPER;
    machine.stubs[7].word = 0x4B800103u;
    snprintf(machine.stubs[7].name, sizeof(machine.stubs[7].name), "p2b");

    {
        static const char *const svcs[] = {
            "opm-act-attrs", "qrgxinit", "opm-dm-open",
            "opm-dm-io", "opm-dm-close", "packed-shift", "packed-to-binary-r3"
        };
        size_t s;
        for (s = 0; s < sizeof(svcs) / sizeof(svcs[0]); s++) {
            if (ppc_service_enable(&machine, svcs[s], NULL, 0,
                                   err, sizeof(err)) != 0) {
                fprintf(stderr, "cou200-test: enable %s: %s\n", svcs[s], err);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }
    }

    memset(store.row, 0x40, sizeof(store.row));
    store.row[0] = 0xD4u; store.row[1] = 0xE7u; /* "MX" */
    store.row[2] = 0xD4u; store.row[3] = 0xC5u; /* "ME..." */
    snprintf(machine.job_files[0].name, sizeof(machine.job_files[0].name),
             "COUNTRY");
    snprintf(machine.job_files[0].format, sizeof(machine.job_files[0].format),
             "FCOUN");
    machine.job_files[0].record_length = 41u;
    machine.job_files[0].kind = PPC_FILE_DISK;
    machine.job_files[0].store = &store;
    machine.job_files[0].rewind = cou200_mock_rewind;
    machine.job_files[0].setll = cou200_mock_setll;
    machine.job_files[0].read = cou200_mock_read;
    machine.job_files[0].chain = cou200_mock_chain;
    machine.job_files[0].update_record = cou200_mock_update;
    machine.n_job_files = 1;

    qrgx_handle = ibmi_handle_alloc("QRGXINIT", IBMI_NAME_API, "*PGM");
    if (qrgx_handle == 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    plant_api_pointer(&machine, apiptr, qrgx_handle);
    memset(machine.mem + init_blk, 0, 256u);
    write_arg_list(&machine, arglist, (uint64_t[]){init_blk}, 1u);
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = apiptr;  machine.partial[4] = 0;
    machine.gpr[30] = r30;    machine.partial[30] = 0;
    if (setjmp(machine.jump) != 0) {
        fprintf(stderr, "cou200-test: qrgxinit stopped: %s\n", machine.stop_msg);
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    ppc_run_stub(&machine, &machine.stubs[1]);
    ppc_calls_release(&machine);
    sept = ((uint64_t)machine.mem[init_blk + 32u + 8u] << 56)
         | ((uint64_t)machine.mem[init_blk + 32u + 9u] << 48)
         | ((uint64_t)machine.mem[init_blk + 32u + 10u] << 40)
         | ((uint64_t)machine.mem[init_blk + 32u + 11u] << 32)
         | ((uint64_t)machine.mem[init_blk + 32u + 12u] << 24)
         | ((uint64_t)machine.mem[init_blk + 32u + 13u] << 16)
         | ((uint64_t)machine.mem[init_blk + 32u + 14u] << 8)
         | (uint64_t)machine.mem[init_blk + 32u + 15u];
    if (sept == 0 || sept >= machine.mem_size - 128u * 16u) {
        fprintf(stderr, "cou200-test: qrgxinit did not write SEPT pointer\n");
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }

    if (!negative_only) {
        uint64_t code_pc = 0x20000u;
        put_be32_local(machine.mem + code_pc, 0x7C03007Au);      /* mfdc r3 */
        put_be32_local(machine.mem + code_pc + 4u, 0x7D800440u); /* mcrxrt cr3 */
        machine.pc = code_pc;
        machine.nibble_carry = 0x0000000000000003ull;
        machine.nibble_carry_unknown = 0;
        memset(machine.cr, 0, sizeof(machine.cr));
        machine.cr_unknown = 0;
        machine.cr_lt_unknown = 0;
        if (setjmp(machine.jump) != 0) {
            fprintf(stderr, "cou200-test: mfdc/mcrxrt trapped: %s\n",
                    machine.stop_msg);
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        ppc_step(&machine);
        if (machine.gpr[3] != 0x6666666666666600ull || machine.partial[3] != 0) {
            fprintf(stderr, "cou200-test: mfdc bad result 0x%llx\n",
                    (unsigned long long)machine.gpr[3]);
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.ds = 1;
        machine.xer_41 = 1u;
        machine.xer_type = 0u;
        machine.xer_tag = 1u;
        machine.xer_unknown = 0;
        ppc_step(&machine);
        if (machine.cr[3] != 0xDu) {
            fprintf(stderr, "cou200-test: mcrxrt cr3 mismatch 0x%x\n",
                    (unsigned)machine.cr[3]);
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        machine.gpr[3] = 0x00000123Full; machine.partial[3] = 0;
        machine.lr = 0x4CF0u;
        ppc_run_stub(&machine, &machine.stubs[7]);
        ppc_calls_release(&machine);
        if (machine.gpr[3] != 123u || machine.partial[3] != 0) {
            fprintf(stderr, "cou200-test: packed-to-binary +123 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = 0x00000045Dull; machine.partial[3] = 0;
        ppc_run_stub(&machine, &machine.stubs[7]);
        ppc_calls_release(&machine);
        if ((int64_t)machine.gpr[3] != -45 || machine.partial[3] != 0) {
            fprintf(stderr, "cou200-test: packed-to-binary -45 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = 0u; machine.partial[3] = 0;
        machine.gpr[4] = 0x1Full; machine.partial[4] = 0;
        machine.gpr[5] = (uint64_t)(int64_t)-10; machine.partial[5] = 0;
        machine.lr = 0x4868u;
        ppc_run_stub(&machine, &machine.stubs[6]);
        ppc_calls_release(&machine);
        if (machine.gpr[3] != 0u || machine.gpr[4] != 0x10000000000Full
                || machine.ca != 0) {
            fprintf(stderr, "cou200-test: packed-shift -10 failed "
                    "(r3=0x%llx r4=0x%llx ca=%d)\n",
                    (unsigned long long)machine.gpr[3],
                    (unsigned long long)machine.gpr[4], machine.ca);
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        memset(machine.mem + act_buf, 0xFF, 128u);
        machine.gpr[3] = act_buf; machine.partial[3] = 0;
        machine.gpr[4] = 0u; machine.partial[4] = 0;
        machine.lr = 0xC36Cu;
        ppc_run_stub(&machine, &machine.stubs[0]);
        ppc_calls_release(&machine);
        if (get_be32_local(machine.mem + act_buf + 0x0Cu) != 1u
                || machine.mem[act_buf] != 0u) {
            fprintf(stderr, "cou200-test: opm-act-attrs bad fields\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        memset(machine.mem + scv108_blk, 0, 16u);
        machine.gpr[3] = 71u; machine.partial[3] = 0;
        machine.gpr[4] = scv108_blk; machine.partial[4] = 0;
        machine.gpr[5] = 1u; machine.partial[5] = 0;
        machine.gpr[10] = 108u; machine.partial[10] = 0;
        ppc_run_stub(&machine, &machine.stubs[2]);
        ppc_calls_release(&machine);
        if (machine.pc != 0xC41Cu) {
            fprintf(stderr, "cou200-test: scv 108 bad pc\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = 0u; machine.partial[3] = PPC_MASK64;
        machine.gpr[10] = 46u; machine.partial[10] = 0;
        ppc_run_stub(&machine, &machine.stubs[2]);
        ppc_calls_release(&machine);
        if (machine.pc != 0xC41Cu) {
            fprintf(stderr, "cou200-test: scv 46 bad pc\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        if (ppc_opm_exception_add(&machine, "CPF5001", 0x959Cu) != 0
                || ppc_opm_exception_add(&machine, "CPF5006", 0x9E14u) != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        memset(machine.mem + fcb, 0, 256u);
        memcpy(machine.mem + fcb + 0x80u, eb_country, 10u);
        write_arg_list(&machine, arglist, (uint64_t[]){fcb}, 1u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 11u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[3]);
        ppc_calls_release(&machine);
        if (!machine.job_files[0].open) {
            fprintf(stderr, "cou200-test: opm-dm-open did not open COUNTRY\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        in_buf = ((uint64_t)machine.mem[fcb + 0x10u + 8u] << 56)
               | ((uint64_t)machine.mem[fcb + 0x10u + 9u] << 48)
               | ((uint64_t)machine.mem[fcb + 0x10u + 10u] << 40)
               | ((uint64_t)machine.mem[fcb + 0x10u + 11u] << 32)
               | ((uint64_t)machine.mem[fcb + 0x10u + 12u] << 24)
               | ((uint64_t)machine.mem[fcb + 0x10u + 13u] << 16)
               | ((uint64_t)machine.mem[fcb + 0x10u + 14u] << 8)
               | (uint64_t)machine.mem[fcb + 0x10u + 15u];
        io_fb = ((uint64_t)machine.mem[fcb + 0x40u + 8u] << 56)
              | ((uint64_t)machine.mem[fcb + 0x40u + 9u] << 48)
              | ((uint64_t)machine.mem[fcb + 0x40u + 10u] << 40)
              | ((uint64_t)machine.mem[fcb + 0x40u + 11u] << 32)
              | ((uint64_t)machine.mem[fcb + 0x40u + 12u] << 24)
              | ((uint64_t)machine.mem[fcb + 0x40u + 13u] << 16)
              | ((uint64_t)machine.mem[fcb + 0x40u + 14u] << 8)
              | (uint64_t)machine.mem[fcb + 0x40u + 15u];

        memset(machine.mem + a2, 0, 48u);
        machine.mem[a2] = 0x01u;
        put_be16_local(machine.mem + a2 + 1u, 10u);
        memset(machine.mem + a2 + 3u, 0x40, 10u);
        machine.mem[a2 + 13u] = 0x0Fu;
        put_be16_local(machine.mem + a2 + 26u, 2u);
        machine.mem[a2 + 28u] = 0x00u; machine.mem[a2 + 29u] = 0x00u;
        machine.mem[a1] = 0x0Cu; machine.mem[a1 + 1u] = 0x00u;
        machine.mem[a1 + 2u] = 0x11u; machine.mem[a1 + 3u] = 0x00u;
        write_arg_list(&machine, arglist, (uint64_t[]){fcb, a1, a2}, 3u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 14u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[4]);
        ppc_calls_release(&machine);
        if (machine.pc != 0xA15Cu) {
            fprintf(stderr, "cou200-test: SETLL failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 15u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[4]);
        ppc_calls_release(&machine);
        if (machine.pc != 0xA15Cu || machine.mem[in_buf] != 0xD4u
                || memcmp(machine.mem + io_fb + 20u, eb_fcoun, 10u) != 0
                || machine.mem[io_fb + 128u + 11u] != 1u) {
            fprintf(stderr, "cou200-test: READ #1 bad record or feedback\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 15u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[4]);
        ppc_calls_release(&machine);
        if (machine.pc != 0x959Cu) {
            fprintf(stderr, "cou200-test: READ EOF did not jump to EHDT 0x959C\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        machine.mem[a1] = 0x0Bu; machine.mem[a1 + 1u] = 0x03u;
        machine.mem[a1 + 2u] = 0x00u; machine.mem[a1 + 3u] = 0x00u;
        machine.mem[a2 + 28u] = 0xD4u; machine.mem[a2 + 29u] = 0xE7u;
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 14u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[4]);
        ppc_calls_release(&machine);
        if (machine.pc != 0xA15Cu || machine.mem[in_buf + 1u] != 0xE7u) {
            fprintf(stderr, "cou200-test: CHAIN hit failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        machine.mem[a2 + 28u] = 0xE9u; machine.mem[a2 + 29u] = 0xE9u;
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 14u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[4]);
        ppc_calls_release(&machine);
        if (machine.pc != 0x9E14u) {
            fprintf(stderr, "cou200-test: CHAIN miss did not jump to EHDT 0x9E14\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        machine.mem[in_buf + 2u] = 0xE7u;
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 18u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[4]);
        ppc_calls_release(&machine);
        if (machine.pc != 0xA15Cu || !store.updated
                || store.updated_row[2] != 0xE7u) {
            fprintf(stderr, "cou200-test: UPDAT did not mutate backing store\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        write_arg_list(&machine, arglist, (uint64_t[]){fcb}, 1u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = sept + 10u * 16u; machine.partial[4] = 0;
        ppc_run_stub(&machine, &machine.stubs[5]);
        ppc_calls_release(&machine);
        if (machine.job_files[0].open) {
            fprintf(stderr, "cou200-test: opm-dm-close left file open\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    }

    /* Fail-closed negative cases (run in both normal and --negative modes). */
    machine.gpr[3] = 0u; machine.partial[3] = 0;
    machine.gpr[4] = 0x1Full; machine.partial[4] = 0;
    machine.gpr[5] = (uint64_t)(int64_t)-2; machine.partial[5] = 0;
    machine.lr = 0x4868u;
    if (trapped_call(&machine, &machine.stubs[6], "unmeasured shift") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.gpr[4] = 1u; machine.partial[4] = 0;
    machine.gpr[5] = (uint64_t)(int64_t)-10; machine.partial[5] = 0;
    if (trapped_call(&machine, &machine.stubs[6], "invalid packed decimal") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.gpr[4] = 0x1Full; machine.partial[4] = 0;
    machine.gpr[5] = (uint64_t)(int64_t)-10; machine.partial[5] = 1u;
    if (trapped_call(&machine, &machine.stubs[6], "unknown bits") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    memset(machine.mem + fcb, 0, 256u);
    memcpy(machine.mem + fcb + 0x80u, eb_country, 10u);
    machine.job_files[0].open = 0;
    write_arg_list(&machine, arglist, (uint64_t[]){fcb}, 1u);
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = sept + 10u * 16u; machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[5], "not open") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.job_files[0].open = 1;
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = sept + 11u * 16u; machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[3], "already open") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.job_files[0].open = 0;
    write_arg_list(&machine, arglist, (uint64_t[]){fcb, a1, a2}, 3u);
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = sept + 15u * 16u; machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[4], "not open") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.job_files[0].open = 1;
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = sept + 21u * 16u; machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[4], "kind mismatch") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    machine.job_files[0].open = 0;
    write_arg_list(&machine, arglist, (uint64_t[]){fcb}, 1u);
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = sept + 11u * 16u; machine.partial[4] = 0;
    if (setjmp(machine.jump) != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    ppc_run_stub(&machine, &machine.stubs[3]);
    ppc_calls_release(&machine);
    machine.opm_exc_handler_count = 0;
    store.pos = 1;
    write_arg_list(&machine, arglist, (uint64_t[]){fcb, a1, a2}, 3u);
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = sept + 15u * 16u; machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[4], "unhandled OPM exception CPF5001") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }
    memset(machine.mem + a2, 0, 48u);
    put_be16_local(machine.mem + a2 + 26u, 2u);
    machine.mem[a1] = 0x99u; machine.mem[a1 + 1u] = 0u;
    machine.mem[a1 + 2u] = 0u; machine.mem[a1 + 3u] = 0u;
    machine.gpr[3] = arglist; machine.partial[3] = 0;
    machine.gpr[4] = sept + 14u * 16u; machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[4], "unsupported keyed DM mode") != 0) {
        ppc_machine_free(&machine); capture_close(&capture); return -1;
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_opm_cl_helpers(int negative_only)
{
    PpcMachine machine;
    IbmiClJob cl_job;
    LogCapture capture;
    char err[256];
    uint64_t buf = 0x208020u;
    uint64_t len = 0x400u;
    size_t i;

    memset(&capture, 0, sizeof(capture));
    ppc_machine_init(&machine, 0x300000u);
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    ibmi_cl_job_init(&cl_job);
    if (capture_init(&capture) != 0) {
        ppc_machine_free(&machine);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;

    machine.stubs = calloc(2, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 2;
    machine.stubs[0].site = 0x2740u;
    machine.stubs[0].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[0].word = 0x4B800C53u;
    snprintf(machine.stubs[0].name, sizeof(machine.stubs[0].name), "opm-zero-fill");
    machine.stubs[1].site = 0x2A10u;
    machine.stubs[1].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[1].word = 0x4B801633u;
    snprintf(machine.stubs[1].name, sizeof(machine.stubs[1].name), "opm-pco-ptr");
    if (ppc_service_enable(&machine, "opm-zero-fill", NULL, 0,
                           err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "opm-pco-ptr", NULL, 0,
                                  err, sizeof(err)) != 0) {
        fprintf(stderr, "opm-cl-helpers: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }

    if (!negative_only) {
        uint8_t dirty[0x400];
        uint8_t guard_before = 0xA5u;
        uint8_t guard_after = 0x5Au;
        size_t allocs_before;
        memset(dirty, 0xCC, sizeof(dirty));
        ppc_write_bytes(&machine, buf - 1u, &guard_before, 1u);
        ppc_write_bytes(&machine, buf, dirty, sizeof(dirty));
        ppc_write_bytes(&machine, buf + len, &guard_after, 1u);
        ppc_mark_unknown(&machine, buf, (size_t)len);

        machine.gpr[3] = buf;
        machine.partial[3] = 0;
        machine.gpr[4] = len;
        machine.partial[4] = 0;
        if (setjmp(machine.jump) != 0) {
            fprintf(stderr, "opm-cl-helpers: opm-zero-fill trapped: %s\n",
                    machine.stop_msg);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        allocs_before = allocation_calls;
        ppc_run_stub(&machine, &machine.stubs[0]);
        hot_path_allocations += allocation_calls - allocs_before;
        hot_path_calls++;
        ppc_calls_release(&machine);
        if (machine.pc != 0x2744u || machine.gpr[3] != buf
                || machine.partial[3] != 0
                || machine.mem[buf - 1u] != guard_before
                || machine.mem[buf + len] != guard_after
                || ppc_mem_unknown_any(&machine, buf, (size_t)len)) {
            fprintf(stderr, "opm-cl-helpers: opm-zero-fill bad result\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        for (i = 0; i < (size_t)len; i++) {
            if (machine.mem[buf + i] != 0u) {
                fprintf(stderr, "opm-cl-helpers: opm-zero-fill nonzero at %zu\n",
                        i);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }

        cl_job.chkbi_pco = 0x241800u;
        machine.cl_job = &cl_job;
        if (setjmp(machine.jump) != 0) {
            fprintf(stderr, "opm-cl-helpers: opm-pco-ptr trapped: %s\n",
                    machine.stop_msg);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        allocs_before = allocation_calls;
        ppc_run_stub(&machine, &machine.stubs[1]);
        hot_path_allocations += allocation_calls - allocs_before;
        hot_path_calls++;
        ppc_calls_release(&machine);
        if (machine.pc != 0x2A14u || machine.gpr[3] != cl_job.chkbi_pco
                || machine.partial[3] != 0) {
            fprintf(stderr, "opm-cl-helpers: opm-pco-ptr bad result\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }

    /* Fail-closed negative cases: unknown r3/r4, out-of-range span, missing PCO. */
    machine.gpr[3] = buf;
    machine.partial[3] = 1u;
    machine.gpr[4] = len;
    machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[0], "unknown bits") != 0) {
        fprintf(stderr, "opm-cl-helpers: unknown r3 did not trap\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.gpr[3] = machine.mem_size - 8u;
    machine.partial[3] = 0;
    machine.gpr[4] = 32u;
    machine.partial[4] = 0;
    if (trapped_call(&machine, &machine.stubs[0], "out of range") != 0) {
        fprintf(stderr, "opm-cl-helpers: out-of-range zero-fill did not stop\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.cl_job = NULL;
    if (trapped_call(&machine, &machine.stubs[1], "not installed") != 0) {
        fprintf(stderr, "opm-cl-helpers: missing PCO did not stop\n");
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static void plant_sql_assoc_space(PpcMachine *machine, uint16_t stmt_num,
                                  const char *ascii_sql)
{
    /* Plant an IBM i associated-space segment header at 0x13000, directory at
     * 0x14000 (type 0x00000016 at +0x1550 -> 0x15550), and a V7R5M0 SQL
     * statement table entry at 0x15bd0 pointing to the CP037 SQL text. */
    static const uint8_t v7r5m0[6] = {0xE5, 0xF7, 0xD9, 0xF5, 0xD4, 0xF0};
    uint64_t hdr = 0x13000u;
    uint64_t dir = 0x14000u;
    uint64_t sql_base = 0x15550u;
    uint64_t se = sql_base + 0x680u;
    uint64_t txt_off = 0x1ea0u;
    size_t n = strlen(ascii_sql);
    size_t i;
    memset(machine->mem + hdr, 0, 0x5000u);
    put_be32(machine->mem + hdr, 0x00190038u);
    put_be32(machine->mem + hdr + 4u, 0x038000b1u);
    put_be32(machine->mem + dir, 1u);
    put_be32(machine->mem + dir + 12u, 1u);
    put_be32(machine->mem + dir + 16u, 0x00000016u);
    put_be32(machine->mem + dir + 20u, 0x4470u);
    put_be32(machine->mem + dir + 24u, 0xc0000000u);
    put_be32(machine->mem + dir + 28u, 0x1550u);
    put_be32(machine->mem + sql_base + 4u, 1u);
    put_be32(machine->mem + sql_base + 12u, 0x680u);
    put_be32(machine->mem + sql_base + 16u, 0x4470u);
    memcpy(machine->mem + sql_base + 20u, v7r5m0, 6u);
    put_be32(machine->mem + se + 0x24u, (uint32_t)txt_off);
    machine->mem[se + 0x2cu] = (uint8_t)(stmt_num >> 8);
    machine->mem[se + 0x2du] = (uint8_t)(stmt_num & 0xFFu);
    put_be32(machine->mem + se + 0x43u, (uint32_t)n);
    for (i = 0; i < n; i++) {
        uint8_t c = (uint8_t)ascii_sql[i];
        size_t j;
        uint8_t eb = 0x40u;
        for (j = 0; j < 256u; j++) {
            if (ibmi_cp037[j] == c) {
                eb = (uint8_t)j;
                break;
            }
        }
        machine->mem[sql_base + txt_off + i] = eb;
    }
}

static void init_article_insert_file(PpcJobFile *f, Art801MockTable *tbl,
                                     int writable)
{
    static const struct {
        const char *name;
        char type;
        uint32_t offset;
        uint32_t length;
    } cols[14] = {
        {"ARID",     'A',   0u,  6u},
        {"ARDESC",   'A',   6u, 50u},
        {"ARSALEPR", 'P',  56u,  4u},
        {"ARWHSPR",  'P',  60u,  4u},
        {"ARTIFA",   'A',  64u,  3u},
        {"ARSTOCK",  'P',  67u,  3u},
        {"ARMINQTY", 'P',  70u,  3u},
        {"ARCUSQTY", 'P',  73u,  3u},
        {"ARPURQTY", 'P',  76u,  3u},
        {"ARVATCD",  'A',  79u,  1u},
        {"ARCREA",   'L',  80u, 10u},
        {"ARMOD",    'Z',  90u, 26u},
        {"ARMODID",  'A', 116u, 11u},
        {"ARDEL",    'A', 127u,  1u}
    };
    size_t i;
    art801_init_file(f, "ARTICLE", tbl, 128u, writable);
    if (writable) {
        f->write_record = art801_mock_write;
    }
    for (i = 0; i < 14u; i++) {
        art801_add_field(f, cols[i].name, cols[i].type,
                         cols[i].offset, cols[i].length);
    }
    /* Metadata from SAMREF DFT('2') on ARVATCD and ARTICLE1 UNIQUE(ARID). */
    f->fields[9].has_dft = 1u;
    snprintf(f->fields[9].dft_value, sizeof(f->fields[9].dft_value), "2");
    f->unique = 1;
    f->key_count = 1u;
    snprintf(f->keys[0].name, sizeof(f->keys[0].name), "ARID");
    f->keys[0].length = 6u;
    f->keys[0].ascending = 1;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t n)
{
    size_t i;
    if (strlen(hex) != n * 2u) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        unsigned hi = 0, lo = 0;
        char a = hex[i * 2u];
        char b = hex[i * 2u + 1u];
        if (a >= '0' && a <= '9') hi = (unsigned)(a - '0');
        else if (a >= 'a' && a <= 'f') hi = (unsigned)(a - 'a' + 10);
        else if (a >= 'A' && a <= 'F') hi = (unsigned)(a - 'A' + 10);
        else return -1;
        if (b >= '0' && b <= '9') lo = (unsigned)(b - '0');
        else if (b >= 'a' && b <= 'f') lo = (unsigned)(b - 'a' + 10);
        else if (b >= 'A' && b <= 'F') lo = (unsigned)(b - 'A' + 10);
        else return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int test_qsqroute_static_insert(int negative_only)
{
    /* Live PUB400 bytes from runtime_dumps/2026-11-22/addart/addart_probe.txt */
    static const char *pub400_after1_sqlca_hex =
        "E2D8D3C3C14040400000008800000000001C000AC1D9E3C9C3D3C5404040000A"
        "D9D6C2D2D9C1E4C4E8C200000001000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000D8E2D8C9D5E24040"
        "0000000000000000000000010000000000000000F7F9F5F64040404040404040"
        "404040F0F0F0F0F0";
    static const char *pub400_after2_sqlca_hex =
        "E2D8D3C3C140404000000088FFFFFCDD001D00025CD500025CD50007C1D9E3C9"
        "C3D3C5000AD9D6C2D2D9C1E4C4E8C20000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000D8E2D8C9D5E24040"
        "F5F0F3F4F5F0F0F9000000000000000000000000000000004040404040404040"
        "404040F2F3F5F0F5";
    static const char *pub400_art_row_hex =
        "C1F0F0F14040E3C1D3C1C4D9D640C2D6E2C3C840F5F0F0E64040404040404040"
        "4040404040404040404040404040404040404040404040400000000F0000000F"
        "40404000000F00000F00000F00000FF2F2F0F2F660F1F160F2F2F2F0F2F660F1"
        "F160F2F260F1F54BF0F84BF0F84BF8F1F1F3F9F7404040404040404040404040";
    PpcMachine machine;
    PpcStub call = {0};
    LogCapture capture = {0};
    Art801MockTable art_tbl;
    uint64_t sqlca = 0x101000u;
    uint64_t targets[1];
    uint8_t want_sqlca1[136];
    uint8_t want_sqlca2[136];
    uint8_t want_row[128];
    char err[256];

    if (!ppc_job_valid_iso_timestamp("2024-02-29-23.59.59.999999")
            || ppc_job_valid_iso_timestamp("2026-02-29-00.00.00.000000")
            || ppc_job_valid_iso_timestamp("2026-11-22-24.00.00.000000")
            || ppc_job_valid_iso_timestamp("2026/11/22-00.00.00.000000")
            || ppc_job_valid_iso_timestamp("2026-11-22")) {
        fprintf(stderr, "qsqroute-static-insert: timestamp validator failed\n");
        return -1;
    }

    if (parse_hex_bytes(pub400_after1_sqlca_hex, want_sqlca1, 136u) != 0
            || parse_hex_bytes(pub400_after2_sqlca_hex, want_sqlca2, 136u) != 0
            || parse_hex_bytes(pub400_art_row_hex, want_row, 128u) != 0) {
        return -1;
    }
    if (capture_init(&capture) != 0) {
        return -1;
    }
    memset(&machine, 0, sizeof(machine));
    memset(&art_tbl, 0, sizeof(art_tbl));
    ppc_machine_init(&machine, 0x400000u);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDNUM");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    call.site = 0x3aa8u;
    call.kind = PPC_STUB_RECORDING_SCV;
    call.word = 0x440000E1u;
    call.service_rule = -1;
    snprintf(call.name, sizeof(call.name), "scv@0x3aa8");
    machine.stubs[0] = call;
    if (ppc_service_enable(&machine, "qsqroute", "scv-arglist-1-qsqroute-v1",
                           0, err, sizeof(err)) != 0) {
        fprintf(stderr, "qsqroute-static-insert: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = test_log;
    machine.service_log_context = &capture;

    targets[0] = sqlca;
    write_arg_list(&machine, 0x100000u, targets, 1u);
    plant_api_pointer(&machine, 0x102000u, QSQROUTE_POINTER);
    machine.n_job_files = 1u;
    init_article_insert_file(&machine.job_files[0], &art_tbl, 1);

    if (!negative_only) {
        /* 1. Fresh INSERT with deterministic PUB400 timestamp: exact 136B SQLCA + 128B row. */
        plant_sql_assoc_space(&machine, 1u,
            "INSERT INTO ROBKRAUDYB . ARTICLE ( ARID , ARDESC ) "
            "VALUES ( 'A001' , 'TALADRO BOSCH 500W' )");
        memset(machine.mem + sqlca, 0, 136u);
        put_be32(machine.mem + sqlca + 116u, 1u);
        snprintf(machine.job_timestamp, sizeof(machine.job_timestamp),
                 "2026-11-22-15.08.08.811397");
        machine.job_timestamp_set = 1;
        machine.gpr[3] = 0x100000u;
        machine.partial[3] = 0;
        machine.gpr[4] = 0x102000u;
        machine.partial[4] = 0;
        machine.pc = 0x3aa8u;
        if (setjmp(machine.jump) != 0) {
            fprintf(stderr, "qsqroute-static-insert: fresh INSERT trapped: %s\n",
                    machine.stop_msg);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        allocation_calls = 0;
        ppc_run_stub(&machine, &machine.stubs[0]);
        hot_path_calls++;
        hot_path_allocations += allocation_calls;
        ppc_calls_release(&machine);
        if (allocation_calls != 0 || machine.pc != 0x3aacu
                || art_tbl.count != 1u
                || memcmp(machine.mem + sqlca, want_sqlca1, 136u) != 0
                || memcmp(art_tbl.rows[0], want_row, 128u) != 0) {
            fprintf(stderr, "qsqroute-static-insert: fresh INSERT mismatch "
                    "(allocs=%zu count=%zu)\n", allocation_calls, art_tbl.count);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        /* 2. Duplicate-key INSERT: exact 136B -803/23505 SQLCA, no second row. */
        memset(machine.mem + sqlca, 0, 136u);
        put_be32(machine.mem + sqlca + 116u, 1u);
        machine.gpr[3] = 0x100000u;
        machine.partial[3] = 0;
        machine.gpr[4] = 0x102000u;
        machine.partial[4] = 0;
        machine.pc = 0x3aa8u;
        if (setjmp(machine.jump) != 0) {
            fprintf(stderr, "qsqroute-static-insert: dup INSERT trapped: %s\n",
                    machine.stop_msg);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        allocation_calls = 0;
        ppc_run_stub(&machine, &machine.stubs[0]);
        hot_path_calls++;
        hot_path_allocations += allocation_calls;
        ppc_calls_release(&machine);
        if (allocation_calls != 0 || machine.pc != 0x3aacu
                || art_tbl.count != 1u
                || memcmp(machine.mem + sqlca, want_sqlca2, 136u) != 0) {
            fprintf(stderr, "qsqroute-static-insert: duplicate-key -803 mismatch "
                    "(allocs=%zu count=%zu)\n", allocation_calls, art_tbl.count);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        /* 3. Live UTC clock path (job_timestamp_set = 0) inserting 'A002'. */
        plant_sql_assoc_space(&machine, 1u,
            "INSERT INTO ROBKRAUDYB . ARTICLE ( ARID , ARDESC ) "
            "VALUES ( 'A002' , 'LIVE CLOCK ROW' )");
        memset(machine.mem + sqlca, 0, 136u);
        put_be32(machine.mem + sqlca + 116u, 1u);
        machine.job_timestamp_set = 0;
        machine.gpr[3] = 0x100000u;
        machine.partial[3] = 0;
        machine.gpr[4] = 0x102000u;
        machine.partial[4] = 0;
        machine.pc = 0x3aa8u;
        if (setjmp(machine.jump) != 0) {
            fprintf(stderr, "qsqroute-static-insert: live INSERT trapped: %s\n",
                    machine.stop_msg);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        allocation_calls = 0;
        ppc_run_stub(&machine, &machine.stubs[0]);
        hot_path_calls++;
        hot_path_allocations += allocation_calls;
        ppc_calls_release(&machine);
        if (allocation_calls != 0 || machine.pc != 0x3aacu
                || art_tbl.count != 2u || art_tbl.rows[1][79] != 0xF2u
                || memcmp(art_tbl.rows[1] + 80u, art_tbl.rows[1] + 90u, 10u) != 0) {
            fprintf(stderr, "qsqroute-static-insert: live clock INSERT failed "
                    "(allocs=%zu count=%zu)\n", allocation_calls, art_tbl.count);
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        {
            char ts_ascii[27];
            size_t k;
            for (k = 0; k < 26u; k++) {
                ts_ascii[k] = (char)ibmi_cp037[art_tbl.rows[1][90u + k]];
            }
            ts_ascii[26] = '\0';
            if (!ppc_job_valid_iso_timestamp(ts_ascii)) {
                fprintf(stderr, "qsqroute-static-insert: live timestamp '%s' invalid\n",
                        ts_ascii);
                ppc_machine_free(&machine);
                capture_close(&capture);
                return -1;
            }
        }
    }

    /* Fail-closed negatives: unknown SQLER6, missing stmt, bad SQL, unproven
     * table, unknown column, oversized literal, read-only store, missing file. */
    {
        size_t before_rows = art_tbl.count;
        plant_sql_assoc_space(&machine, 1u,
            "INSERT INTO ROBKRAUDYB . ARTICLE ( ARID , ARDESC ) "
            "VALUES ( 'A003' , 'NEG' )");
        memset(machine.mem + sqlca, 0x55, 136u);
        put_be32(machine.mem + sqlca + 116u, 1u);
        ppc_bitset_set(&machine.unknown_mem, sqlca + 116u);
        machine.gpr[3] = 0x100000u;
        machine.partial[3] = 0;
        machine.gpr[4] = 0x102000u;
        machine.partial[4] = 0;
        if (trapped_call(&machine, &machine.stubs[0], "call is unbound") != 0
                || machine.mem[sqlca] != 0x55u || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: unknown SQLER6 did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
        ppc_bitset_clear(&machine.unknown_mem, sqlca + 116u);

        put_be32(machine.mem + sqlca + 116u, 99u);
        if (trapped_call(&machine, &machine.stubs[0], "call is unbound") != 0
                || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: missing stmt 99 did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        put_be32(machine.mem + sqlca + 116u, 1u);
        plant_sql_assoc_space(&machine, 1u, "DROP TABLE ARTICLE");
        if (trapped_call(&machine, &machine.stubs[0], "unsupported static SQL") != 0
                || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: non-INSERT SQL did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        plant_sql_assoc_space(&machine, 1u,
            "INSERT INTO OTHER ( A ) VALUES ( 'X' )");
        if (trapped_call(&machine, &machine.stubs[0], "is required for static INSERT") != 0
                || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: missing table OTHER did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        plant_sql_assoc_space(&machine, 1u,
            "INSERT INTO ARTICLE ( NOPE ) VALUES ( 'X' )");
        if (trapped_call(&machine, &machine.stubs[0], "unsupported INSERT column") != 0
                || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: unknown column did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        plant_sql_assoc_space(&machine, 1u,
            "INSERT INTO ARTICLE ( ARID ) VALUES ( '1234567' )");
        if (trapped_call(&machine, &machine.stubs[0], "oversized string literal") != 0
                || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: oversized literal did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        plant_sql_assoc_space(&machine, 1u,
            "INSERT INTO ARTICLE ( ARID ) VALUES ( 'A009' )");
        machine.job_files[0].write_record = NULL;
        if (trapped_call(&machine, &machine.stubs[0], "opened for update/output") != 0
                || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: read-only file did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }

        machine.n_job_files = 0u;
        if (trapped_call(&machine, &machine.stubs[0], "is required for static INSERT") != 0
                || art_tbl.count != before_rows) {
            fprintf(stderr, "qsqroute-static-insert: missing file did not stop\n");
            ppc_machine_free(&machine);
            capture_close(&capture);
            return -1;
        }
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_sql_schema_driven_unseen(int negative_only)
{
    static const uint8_t qsqnotca_eye[8] = {
        0xD8, 0xE2, 0xD8, 0xD5, 0xD6, 0xE3, 0xC3, 0xC1
    };
    PpcMachine machine;
    LogCapture capture = {0};
    Art801MockTable prod_tbl;
    Art801MockTable stock_tbl;
    Art801MockTable mov_tbl;
    uint64_t arglist = 0x100000u;
    uint64_t apiptr = 0x102000u;
    uint64_t sqlca = 0x103000u;
    uint64_t sqlp = 0x103200u;
    uint64_t sqlo = 0x103600u;
    uint64_t sqlf = 0x103800u;
    uint64_t sqlc = 0x103c00u;
    uint64_t comm = 0x104000u;
    char err[256];

    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    memset(&prod_tbl, 0, sizeof(prod_tbl));
    memset(&stock_tbl, 0, sizeof(stock_tbl));
    memset(&mov_tbl, 0, sizeof(mov_tbl));
    ppc_machine_init(&machine, 0x400000u);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "UNSEENSQL");
    machine.stubs = calloc(1, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 1;
    machine.stubs[0].site = 0x3aa8u;
    machine.stubs[0].kind = PPC_STUB_UNKNOWN_RESULT_SCV;
    machine.stubs[0].word = 0x440000E1u;
    machine.stubs[0].service_rule = -1;
    if (ppc_service_enable(&machine, "qsqroute", NULL, 1, err, sizeof(err)) != 0) {
        fprintf(stderr, "sql-unseen: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = dspf_test_log;
    machine.service_log_context = &capture;

    /* Unseen table 0: PRODUCT (PID 4A unique, PNAME 16A, PCAT 12A,
     * PPRICE 7P 2, PQTY 5S 0, PDATE 10L, PTS 26Z -> total 77B) */
    art801_init_file(&machine.job_files[0], "PRODUCT", &prod_tbl, 77u, 1);
    machine.job_files[0].write_record = art801_mock_write;
    machine.job_files[0].unique = 1;
    machine.job_files[0].key_count = 1u;
    snprintf(machine.job_files[0].keys[0].name, 32, "PID");
    machine.job_files[0].keys[0].length = 4u;
    machine.job_files[0].keys[0].ascending = 1;
    art801_add_field(&machine.job_files[0], "PID", 'A', 0u, 4u);
    art801_add_field(&machine.job_files[0], "PNAME", 'A', 4u, 16u);
    art801_add_field(&machine.job_files[0], "PCAT", 'A', 20u, 12u);
    art801_add_field(&machine.job_files[0], "PPRICE", 'P', 32u, 4u);
    machine.job_files[0].fields[3].digits = 7u;
    machine.job_files[0].fields[3].decimals = 2u;
    art801_add_field(&machine.job_files[0], "PQTY", 'S', 36u, 5u);
    machine.job_files[0].fields[4].digits = 5u;
    machine.job_files[0].fields[4].decimals = 0u;
    art801_add_field(&machine.job_files[0], "PDATE", 'L', 41u, 10u);
    art801_add_field(&machine.job_files[0], "PTS", 'Z', 51u, 26u);

    /* Unseen table 1: STOCK (SID 4A, SQTY 5P 0, SNOTE 8A -> 15B) */
    art801_init_file(&machine.job_files[1], "STOCK", &stock_tbl, 15u, 1);
    art801_add_field(&machine.job_files[1], "SID", 'A', 0u, 4u);
    art801_add_field(&machine.job_files[1], "SQTY", 'P', 4u, 3u);
    machine.job_files[1].fields[1].digits = 5u;
    art801_add_field(&machine.job_files[1], "SNOTE", 'A', 7u, 8u);

    /* Unseen table 2: MOVEMENT (MSID 4A, MQTY 5P 0 -> 7B) */
    art801_init_file(&machine.job_files[2], "MOVEMENT", &mov_tbl, 7u, 0);
    art801_add_field(&machine.job_files[2], "MSID", 'A', 0u, 4u);
    art801_add_field(&machine.job_files[2], "MQTY", 'P', 4u, 3u);
    machine.job_files[2].fields[1].digits = 5u;
    machine.n_job_files = 3u;

    {
        static const TestSqlHostVar prep_hv[1] = {
            {0x0au, 500u, 0u, 0u, "QSTR"}
        };
        static const TestSqlHostVar fetch_hv[4] = {
            {0x04u,  4u, 0u, 0u, "PID"},
            {0x04u, 16u, 0u, 0u, "PNAME"},
            {0x02u,  7u, 7u, 2u, "PPRICE"},
            {0x0bu,  8u, 0u, 0u, "PDATE"}
        };
        static const TestSqlHostVar bad_fetch_hv[2] = {
            {0x04u, 4u, 0u, 0u, "PID"},
            {0x04u, 16u, 0u, 0u, "PNAME"}
        };
        static const TestSqlAssocStmt unseen_stmts[9] = {
            {1u, "INSERT INTO PRODUCT ( PID , PNAME , PCAT , PPRICE , PQTY ) "
                 "VALUES ( 'P001' , 'OSCILLOSCOPE' , 'Electronics' , 249.95 , 12 )",
                 NULL, 0u},
            {2u, "INSERT INTO PRODUCT ( PID , PNAME , PCAT , PPRICE , PQTY ) "
                 "VALUES ( 'P002' , 'WOOD CHAIR' , 'Furniture' , 85.00 , 4 )",
                 NULL, 0u},
            {3u, "INSERT INTO PRODUCT ( PID , PNAME , PCAT , PPRICE , PQTY ) "
                 "VALUES ( 'P003' , 'USB CABLE' , 'Electronics' , 9.50 , 50 )",
                 NULL, 0u},
            {4u, "DECLARE P1 CURSOR FOR Q1", NULL, 0u},
            {5u, "PREPARE Q1 FROM : H", prep_hv, 1u},
            {6u, "OPEN P1", NULL, 0u},
            {7u, "FETCH P1 INTO : H , : H , : H , : H", fetch_hv, 4u},
            {8u, "CLOSE P1", NULL, 0u},
            {9u, "FETCH P1 INTO : H , : H", bad_fetch_hv, 2u}
        };
        plant_sql_assoc_stmts(&machine, 0x13000u, unseen_stmts, 9u);
    }

    plant_api_pointer(&machine, apiptr, QSQROUTE_POINTER);
    snprintf(machine.job_timestamp, sizeof(machine.job_timestamp),
             "2026-11-24-11.15.00.123456");
    machine.job_timestamp_set = 1;

    if (!negative_only) {
        /* 1. Static INSERT of 3 rows into unseen PRODUCT table (0 hot-path allocs) */
        uint32_t snum;
        for (snum = 1u; snum <= 3u; snum++) {
            memset(machine.mem + sqlca, 0, 136u);
            put_be32_local(machine.mem + sqlca + 116u, snum);
            write_arg_list(&machine, arglist, (uint64_t[]){sqlca}, 1u);
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            allocation_calls = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || allocation_calls != 0
                    || get_be32_local(machine.mem + sqlca + 12u) != 0u) {
                fprintf(stderr, "sql-unseen: INSERT stmt %u failed (allocs=%zu)\n",
                        snum, allocation_calls);
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
            hot_path_calls++;
            hot_path_allocations += allocation_calls;
        }
        /* Duplicate key check (-803) on re-insert of P001 */
        memset(machine.mem + sqlca, 0, 136u);
        put_be32_local(machine.mem + sqlca + 116u, 1u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || (int32_t)get_be32_local(machine.mem + sqlca + 12u) != -803
                || prod_tbl.count != 3u) {
            fprintf(stderr, "sql-unseen: duplicate INSERT -803 failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* Verify packed PPRICE=249.95 (0x0024995F) & zoned PQTY=00012 on row 0 */
        if (memcmp(prod_tbl.rows[0] + 32u, "\x00\x24\x99\x5F", 4u) != 0
                || memcmp(prod_tbl.rows[0] + 36u, "\xF0\xF0\xF0\xF1\xF2", 5u) != 0) {
            fprintf(stderr, "sql-unseen: numeric INSERT encoding mismatch\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }

        /* 2. Dynamic PREPARE -> OPEN -> FETCH -> EOF -> CLOSE with WHERE + ORDER BY */
        {
            const char *q = "SELECT PID, PNAME, PPRICE, PDATE FROM PRODUCT "
                            "WHERE UPPER(PCAT) LIKE '%ELEC%' AND PPRICE >= 10.00 "
                            "ORDER BY PPRICE DESC";
            size_t qlen = strlen(q);
            put_be32_local(machine.mem + sqlca + 116u, 5u); /* PREPARE Q1 */
            put_be16_local(machine.mem + sqlp, (uint16_t)qlen);
            test_ascii_to_ebcdic(q, qlen, machine.mem + sqlp + 2u);
            write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlp}, 2u);
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || get_be32_local(machine.mem + sqlca + 12u) != 0u) {
                fprintf(stderr, "sql-unseen: PREPARE Q1 failed\n");
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
            put_be32_local(machine.mem + sqlca + 116u, 0xFFFFFFFCu);
            put_be32_local(machine.mem + sqlo, 0x00800006u); /* OPEN P1 */
            write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlo}, 2u);
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || get_be32_local(machine.mem + sqlca + 12u) != 0u) {
                fprintf(stderr, "sql-unseen: OPEN P1 failed\n");
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
            /* Only P001 matches UPPER(PCAT) LIKE '%ELEC%' AND PPRICE >= 10.00 */
            put_be32_local(machine.mem + sqlf, 0x00800007u); /* FETCH P1 */
            write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlf}, 2u);
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || machine.mem[sqlf + 8u] != 0xF1u
                    || memcmp(machine.mem + sqlf + 128u, "\xD7\xF0\xF0\xF1", 4u) != 0
                    || memcmp(machine.mem + sqlf + 128u + 20u,
                              "\xF0\xF0\xF2\xF4\xF9\xF9\xF5", 7u) != 0 /* 0024995 zoned */
                    || memcmp(machine.mem + sqlf + 128u + 27u,
                              "\xF2\xF6\x60\xF1\xF1\x60\xF2\xF4", 8u) != 0 /* 26-11-24 *YMD */) {
                fprintf(stderr, "sql-unseen: FETCH P1 row 1 mismatch\n");
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
            /* Second FETCH -> EOF (SQLCODE 100) */
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || get_be32_local(machine.mem + sqlca + 12u) != 100u) {
                fprintf(stderr, "sql-unseen: FETCH P1 EOF mismatch\n");
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
            /* CLOSE P1 */
            put_be32_local(machine.mem + sqlc, 0x00800008u);
            write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlc}, 2u);
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || get_be32_local(machine.mem + sqlca + 12u) != 0u) {
                fprintf(stderr, "sql-unseen: CLOSE P1 failed\n");
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
        }

        /* 3. Unseen QSQNOTCA correlated UPDATE + 1-arg static UPDATE (0 allocs) */
        {
            static const TestSqlAssocStmt upd_stmts[2] = {
                {11u,
                 "UPDATE STOCK S SET SQTY = ( SELECT SUM ( MQTY ) FROM MOVEMENT "
                 "WHERE S . SID = MSID ) WHERE EXISTS ( SELECT MSID FROM "
                 "MOVEMENT WHERE S . SID = MSID )", NULL, 0u},
                {12u,
                 "UPDATE STOCK SET SNOTE = 'VERIFIED' WHERE SQTY > 5",
                 NULL, 0u}
            };
            plant_sql_assoc_stmts(&machine, 0x13000u, upd_stmts, 2u);
            stock_tbl.count = 2u;
            memset(stock_tbl.rows[0], 0x40, 15u);
            test_ascii_to_ebcdic("S001", 4u, stock_tbl.rows[0]);
            memcpy(stock_tbl.rows[0] + 4u, "\x00\x00\x0F", 3u);
            memset(stock_tbl.rows[1], 0x40, 15u);
            test_ascii_to_ebcdic("S002", 4u, stock_tbl.rows[1]);
            memcpy(stock_tbl.rows[1] + 4u, "\x00\x00\x0F", 3u);

            mov_tbl.count = 2u;
            test_ascii_to_ebcdic("S001", 4u, mov_tbl.rows[0]);
            memcpy(mov_tbl.rows[0] + 4u, "\x00\x00\x7F", 3u); /* +7 */
            test_ascii_to_ebcdic("S001", 4u, mov_tbl.rows[1]);
            memcpy(mov_tbl.rows[1] + 4u, "\x00\x00\x3F", 3u); /* +3 -> sum 10 */

            memset(machine.mem + comm, 0, 72u);
            memcpy(machine.mem + comm, qsqnotca_eye, 8u);
            put_be16_local(machine.mem + comm + 8u, 11u);
            write_arg_list(&machine, arglist, (uint64_t[]){comm}, 1u);
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || get_be32_local(machine.mem + comm + 16u) != 0u
                    || get_be32_local(machine.mem + comm + 20u) != 1u
                    || memcmp(stock_tbl.rows[0] + 4u, "\x00\x01\x0F", 3u) != 0
                    || memcmp(stock_tbl.rows[1] + 4u, "\x00\x00\x0F", 3u) != 0) {
                fprintf(stderr, "sql-unseen: correlated UPDATE failed\n");
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
            memset(machine.mem + sqlca, 0, 136u);
            put_be32_local(machine.mem + sqlca + 116u, 12u);
            write_arg_list(&machine, arglist, (uint64_t[]){sqlca}, 1u);
            machine.gpr[3] = arglist; machine.partial[3] = 0;
            machine.gpr[4] = apiptr;  machine.partial[4] = 0;
            if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                    || get_be32_local(machine.mem + sqlca + 12u) != 0u
                    || get_be32_local(machine.mem + sqlca + 104u) != 1u) {
                fprintf(stderr, "sql-unseen: simple literal UPDATE failed\n");
                ppc_machine_free(&machine); capture_close(&capture); return -1;
            }
            {
                uint8_t want_note[8];
                test_ascii_to_ebcdic("VERIFIED", 8u, want_note);
                if (memcmp(stock_tbl.rows[0] + 7u, want_note, 8u) != 0
                        || stock_tbl.rows[1][7] != 0x40u) {
                    fprintf(stderr, "sql-unseen: SNOTE update mismatch\n");
                    ppc_machine_free(&machine); capture_close(&capture); return -1;
                }
            }
        }
    } else {
        /* Negative: FETCH with wrong hostvar count traps cleanly */
        const char *q = "SELECT PID, PNAME, PPRICE, PDATE FROM PRODUCT";
        size_t qlen = strlen(q);
        prod_tbl.count = 1u;
        memset(prod_tbl.rows[0], 0x40, 77u);
        memcpy(prod_tbl.rows[0] + 32u, "\x00\x00\x10\x0F", 4u);
        memcpy(prod_tbl.rows[0] + 36u, "\xF0\xF0\xF0\xF0\xF1", 5u);
        test_ascii_to_ebcdic("2026-11-24", 10u, prod_tbl.rows[0] + 41u);
        put_be32_local(machine.mem + sqlca + 116u, 5u);
        put_be16_local(machine.mem + sqlp, (uint16_t)qlen);
        test_ascii_to_ebcdic(q, qlen, machine.mem + sqlp + 2u);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlp}, 2u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be32_local(machine.mem + sqlca + 116u, 0xFFFFFFFCu);
        put_be32_local(machine.mem + sqlo, 0x00800006u);
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlo}, 2u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0) {
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        put_be32_local(machine.mem + sqlf, 0x00800009u); /* 2 hostvars != 4 cols */
        write_arg_list(&machine, arglist, (uint64_t[]){sqlca, sqlf}, 2u);
        machine.gpr[3] = arglist; machine.partial[3] = 0;
        machine.gpr[4] = apiptr;  machine.partial[4] = 0;
        if (trapped_call(&machine, &machine.stubs[0],
                         "host variable count") != 0) {
            fprintf(stderr, "sql-unseen: hostvar count mismatch did not trap\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

static int test_packed128_services(int negative_only)
{
    PpcMachine machine;
    LogCapture capture = {0};
    char err[256];

    if (capture_init(&capture) != 0) return -1;
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x10000u);
    if (machine.mem == NULL) {
        capture_close(&capture);
        return -1;
    }
    snprintf(machine.program_name, sizeof(machine.program_name), "PACKED128");
    machine.stubs = calloc(2, sizeof(*machine.stubs));
    if (machine.stubs == NULL) {
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.n_stubs = 2;
    machine.stubs[0].site = 0x1000u;
    machine.stubs[0].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[0].word = 0x4B800493u;
    machine.stubs[0].service_rule = -1;
    machine.stubs[1].site = 0x1010u;
    machine.stubs[1].kind = PPC_STUB_BOUNDARY_HELPER;
    machine.stubs[1].word = 0x4B800113u;
    machine.stubs[1].service_rule = -1;
    if (ppc_service_enable(&machine, "packed-div-128", NULL, 1, err, sizeof(err)) != 0
            || ppc_service_enable(&machine, "packed-to-binary-128", NULL, 1,
                                  err, sizeof(err)) != 0) {
        fprintf(stderr, "packed128: enable failed: %s\n", err);
        ppc_machine_free(&machine);
        capture_close(&capture);
        return -1;
    }
    machine.service_log = dspf_test_log;
    machine.service_log_context = &capture;

    if (!negative_only) {
        /* 1. (+13) / (+2) -> +6, clearing XER[33] OV, 0 allocations */
        machine.gpr[3] = 0u; machine.partial[3] = 0;
        machine.gpr[4] = 0x13Full; machine.partial[4] = 0;
        machine.gpr[5] = 0u; machine.partial[5] = 0;
        machine.gpr[6] = 0x2Full; machine.partial[6] = 0;
        machine.xer_ov = 1;
        machine.xer_unknown = 0xFFFFu;
        allocation_calls = 0;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || allocation_calls != 0
                || machine.gpr[3] != 0u || machine.gpr[4] != 0x6Full
                || machine.partial[3] != 0 || machine.partial[4] != 0
                || machine.xer_ov != 0
                || (machine.xer_unknown & (1u << (33 - 32))) != 0) {
            fprintf(stderr, "packed128: (+13)/(+2) failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        hot_path_calls++;
        hot_path_allocations += allocation_calls;

        /* 2. (-13) / (+2) -> -6 (0x6D) */
        machine.gpr[3] = 0u; machine.partial[3] = 0;
        machine.gpr[4] = 0x13Dull; machine.partial[4] = 0;
        machine.gpr[5] = 0u; machine.partial[5] = 0;
        machine.gpr[6] = 0x2Full; machine.partial[6] = 0;
        allocation_calls = 0;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || allocation_calls != 0
                || machine.gpr[3] != 0u || machine.gpr[4] != 0x6Dull) {
            fprintf(stderr, "packed128: (-13)/(+2) failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        hot_path_calls++;
        hot_path_allocations += allocation_calls;

        /* 3. High-word packed digits: (10^16 + 20) / 10 -> 10^15 + 2 */
        machine.gpr[3] = 0x10ull; machine.partial[3] = 0;
        machine.gpr[4] = 0x20Full; machine.partial[4] = 0;
        machine.gpr[5] = 0u; machine.partial[5] = 0;
        machine.gpr[6] = 0x10Full; machine.partial[6] = 0;
        allocation_calls = 0;
        if (run_stub_checked(&machine, &machine.stubs[0]) != 0
                || allocation_calls != 0
                || machine.gpr[3] != 0x1ull || machine.gpr[4] != 0x2Full) {
            fprintf(stderr, "packed128: 128-bit high-word division failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        hot_path_calls++;
        hot_path_allocations += allocation_calls;

        /* 4. packed-to-binary-128: -(10^15 + 5) -> signed i64, ca=0 */
        machine.gpr[3] = 0x1ull; machine.partial[3] = 0;
        machine.gpr[4] = 0x5Dull; machine.partial[4] = 0;
        machine.ca = 1;
        allocation_calls = 0;
        if (run_stub_checked(&machine, &machine.stubs[1]) != 0
                || allocation_calls != 0
                || (int64_t)machine.gpr[3] != -1000000000000005LL
                || machine.partial[3] != 0 || machine.ca != 0) {
            fprintf(stderr, "packed128: packed-to-binary-128 negative failed\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        hot_path_calls++;
        hot_path_allocations += allocation_calls;
    } else {
        /* Negative 1: division by zero */
        machine.gpr[3] = 0u; machine.partial[3] = 0;
        machine.gpr[4] = 0x13Full; machine.partial[4] = 0;
        machine.gpr[5] = 0u; machine.partial[5] = 0;
        machine.gpr[6] = 0x0Full; machine.partial[6] = 0;
        if (trapped_call(&machine, &machine.stubs[0], "division by zero") != 0) {
            fprintf(stderr, "packed128: div-by-zero did not trap\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* Negative 2: invalid BCD digit */
        machine.gpr[6] = 0x1AFull;
        if (trapped_call(&machine, &machine.stubs[0], "invalid packed decimal") != 0) {
            fprintf(stderr, "packed128: invalid BCD did not trap\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* Negative 3: unknown register bits */
        machine.gpr[6] = 0x2Full; machine.partial[4] = 1u;
        if (trapped_call(&machine, &machine.stubs[0], "holds unknown bits") != 0) {
            fprintf(stderr, "packed128: unknown bits on div did not trap\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* Negative 4: invalid sign nibble on packed-to-binary-128 */
        machine.gpr[3] = 0u; machine.partial[3] = 0;
        machine.gpr[4] = 0x10ull; machine.partial[4] = 0;
        if (trapped_call(&machine, &machine.stubs[1], "invalid or overflowing") != 0) {
            fprintf(stderr, "packed128: invalid sign on to-binary did not trap\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
        /* Negative 5: unknown bits on packed-to-binary-128 */
        machine.gpr[4] = 0x6Full; machine.partial[3] = 1u;
        if (trapped_call(&machine, &machine.stubs[1], "holds unknown bits") != 0) {
            fprintf(stderr, "packed128: unknown bits on to-binary did not trap\n");
            ppc_machine_free(&machine); capture_close(&capture); return -1;
        }
    }

    ppc_machine_free(&machine);
    capture_close(&capture);
    return 0;
}

int main(int argc, char **argv)
{
    int negative_only = argc == 2 && strcmp(argv[1], "--negative") == 0;
    int realloc_failure_only = argc == 2
                            && strcmp(argv[1], "--realloc-failure") == 0;
    if (argc > 2 || (argc == 2 && !negative_only && !realloc_failure_only)) {
        fprintf(stderr, "usage: %s [--negative|--realloc-failure]\n", argv[0]);
        return 2;
    }
    if (realloc_failure_only) {
        fail_next_realloc = 1;
        if (test_duplicate_concrete_key(1) != 0) {
            fprintf(stderr, "service-dispatch: realloc failure cleanup failed\n");
            return 1;
        }
        puts("service-dispatch-realloc-failure: PASS");
        return 0;
    }
    if (test_positive_and_superseded_counter() != 0) {
        fprintf(stderr, "service-dispatch: superseded rule/counter test failed\n");
        return 1;
    }
    if (test_load_errors() != 0) {
        fprintf(stderr, "service-dispatch: distinct load diagnostics failed\n");
        return 1;
    }
    if (test_service_log_io_failures() != 0) {
        fprintf(stderr, "service-dispatch: JSON escaping/write failure test failed\n");
        return 1;
    }
    if (test_unknown_input_stops_without_fallback() != 0) {
        fprintf(stderr, "service-dispatch: unknown input fallback test failed\n");
        return 1;
    }
    if (!negative_only && test_curruser_handler() != 0) {
        fprintf(stderr, "service-dispatch: curruser handler test failed\n");
        return 1;
    }
    if (!negative_only && test_user_space_handler() != 0) {
        fprintf(stderr, "service-dispatch: user-space handler test failed\n");
        return 1;
    }
    if (!negative_only && test_user_space_no_arena() != 0) {
        fprintf(stderr, "service-dispatch: user-space no-arena test failed\n");
        return 1;
    }
    if (!negative_only && test_user_space_synthetic_pc() != 0) {
        fprintf(stderr, "service-dispatch: user-space synthetic-pc test failed\n");
        return 1;
    }
    if (test_user_space_arena_overlap() != 0) {
        fprintf(stderr, "service-dispatch: user-space arena-overlap test failed\n");
        return 1;
    }
    if (test_user_space_zero_filled_owned_span() != 0) {
        fprintf(stderr, "service-dispatch: user-space zero-filled owned span test failed\n");
        return 1;
    }
    if (test_user_space_adapter_occupancy() != 0) {
        fprintf(stderr, "service-dispatch: user-space adapter-occupancy test failed\n");
        return 1;
    }
    if (test_resolve_pointer_unknown_receiver() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer unknown receiver test failed\n");
        return 1;
    }
    if (test_resolve_pointer_invalid_receiver() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer invalid receiver test failed\n");
        return 1;
    }
    if (test_resolve_pointer_unknown_template_r4() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer unknown template r4 test failed\n");
        return 1;
    }
    if (test_resolve_pointer_unknown_template_mem() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer unknown template mem test failed\n");
        return 1;
    }
    if (test_resolve_pointer_invalid_template() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer invalid template test failed\n");
        return 1;
    }
    if (test_resolve_pointer_unknown_selector() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer unknown selector test failed\n");
        return 1;
    }
    if (!negative_only && test_resolve_pointer_selector_300() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer selector 300 test failed\n");
        return 1;
    }
    if (test_resolve_pointer_qsqroute_needs_lib() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer QSQROUTE r5 test failed\n");
        return 1;
    }
    if (!negative_only && test_resolve_pointer_no_seed_table() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer no-seed test failed\n");
        return 1;
    }
    if (test_user_space_write_json_io_failures() != 0) {
        fprintf(stderr, "service-dispatch: user-space write-json IO test failed\n");
        return 1;
    }
    if (!negative_only && test_resolve_pointer_synthetic() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer synthetic test failed\n");
        return 1;
    }
    if (!negative_only && test_resolve_pointer_lib_qsys() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer *LIB QSYS test failed\n");
        return 1;
    }
    if (!negative_only && test_resolve_pointer_recording_scv() != 0) {
        fprintf(stderr, "service-dispatch: resolve-pointer recording-scv test failed\n");
        return 1;
    }
    if (!negative_only && test_qsqroute_unbound_stop() != 0) {
        fprintf(stderr, "service-dispatch: qsqroute unbound-stop test failed\n");
        return 1;
    }
    if (!negative_only && test_user_space_traced_alloc() != 0) {
        fprintf(stderr, "service-dispatch: user-space traced-alloc test failed\n");
        return 1;
    }
    if (test_rules_complete_exemption() != 0) {
        fprintf(stderr, "service-dispatch: rules-complete exemption test failed\n");
        return 1;
    }
    if (!negative_only && test_conversion_handler_cases() != 0) {
        fprintf(stderr, "service-dispatch: conversion handler cases failed\n");
        return 1;
    }
    if (test_stub_lookup_cache() != 0) {
        fprintf(stderr, "service-dispatch: stub lookup cache test failed\n");
        return 1;
    }
    if (test_dspf_contract_and_outputs() != 0) {
        fprintf(stderr, "service-dispatch: DSPF contract and atomic outputs test failed\n");
        return 1;
    }
    if (test_ord202_db_and_ws_services(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: ORD202 DB/WS service test failed\n");
        return 1;
    }
    if (test_art_ord101_tables(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: ART201/ART202/ORD101 table test failed\n");
        return 1;
    }
    if (test_srvpgm_db_chain_and_sites(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: srvpgm DB chain/site test failed\n");
        return 1;
    }
    if (test_ord201_sql_and_ccsid_services(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: ORD201 SQL/CCSID service test failed\n");
        return 1;
    }
    if (test_ord100_db_read_and_sql_services(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: ORD100 DB-READ/SQL service test failed\n");
        return 1;
    }
    if (test_art801_c_and_sql_services(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: ART801 C/SQL service test failed\n");
        return 1;
    }
    if (test_cou200_opm_services(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: COU200 OPM service test failed\n");
        return 1;
    }
    if (test_opm_cl_helpers(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: OPM CL helper test failed\n");
        return 1;
    }
    if (test_qsqroute_static_insert(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: QSQROUTE static INSERT test failed\n");
        return 1;
    }
    if (test_sql_schema_driven_unseen(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: schema-driven unseen SQL test failed\n");
        return 1;
    }
    if (test_packed128_services(negative_only) != 0) {
        fprintf(stderr, "service-dispatch: packed128 service test failed\n");
        return 1;
    }
    puts(negative_only
        ? "service-dispatch-negative: PASS (five distinct failure classes)"
        : "service-dispatch: PASS (table, counters, failures, provisional 1D3 case)");
    if (!negative_only) {
        printf("service-dispatch hot-path allocations: %zu over %zu calls\n",
               hot_path_allocations, hot_path_calls);
    }
    return 0;
}
