/* Focused unit test for the record-store and data-area services, plus the
 * 0xFFFF...8148 per-nibble bound row (decided DS vs honest stop).
 * The stores open during setup; the wrapped allocator then proves every
 * handler call itself allocates nothing.  The same test checks the consumed
 * caller bytes from .work/task150/report.md, the per-operation output rows,
 * the BOF value preservation, the SETGT variant gate and the case-D stop.
 * Task 164 folds the T159BOUND session-3 single-digit probes into the row;
 * (a) also asserts the two recording-backed stops (ORD101 0x67f4, ORD202
 * 0x61d8) now decide DS=0.  Task 167 pins the next ORD101 stop: r10 at
 * 0x6828 comes from the unmeasured 0xFFFF...8140 sign-helper constant
 * (0x67f8 `ld r10,-32448(r0)`), whose row has no bounds. */
#include <dirent.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ibmi_name.h"
#include "ibmi_store.h"
#include "ppc_machine.h"

static size_t allocation_calls;
static size_t hot_path_allocations;
static size_t hot_path_calls;
static size_t job_close_calls;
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
    return __real_realloc(ptr, size);
}

typedef struct {
    size_t calls;
    PpcServiceLog log;
    char buffer[8192];
} LogCapture;

static int test_log(void *context, const PpcServiceDesc *service,
                    const PpcStub *stub, const char *program,
                    const char *superseded_rule)
{
    LogCapture *capture = context;
    if (program == NULL || strcmp(program, "ORD900") != 0) {
        return -1;
    }
    capture->calls++;
    return ppc_service_log_write(&capture->log, service, stub, program,
                                 superseded_rule);
}

static int capture_init(LogCapture *capture)
{
    FILE *file = tmpfile();
    if (file == NULL) {
        return -1;
    }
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
    if (capture->log.file != NULL) {
        fclose((FILE *)capture->log.file);
    }
    capture->log.file = NULL;
}

static void put_be32(uint8_t *bytes, uint32_t value)
{
    int i;
    for (i = 3; i >= 0; i--) {
        bytes[i] = (uint8_t)value;
        value >>= 8;
    }
}

static void put_be64(uint8_t *bytes, uint64_t value)
{
    int i;
    for (i = 7; i >= 0; i--) {
        bytes[i] = (uint8_t)value;
        value >>= 8;
    }
}

static void put_tagged(uint8_t *bytes, uint64_t target)
{
    put_be64(bytes, 0x8000000000000000ull);
    put_be64(bytes + 8, target);
}

static uint32_t get_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16)
         | ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

/* Isolated addc of the 0xFFFF...8148 constant.  Words:
 *   ld r8,-32440(r0); addc r7,r7,r8; txer 1,0,BIT; blr
 * txer 1,0,34 = 0x7C200148 (CA); txer 1,0,40 = 0x7C200448 (DS). */
static int run_const_addc_from(int load_const, uint64_t operand,
                               uint32_t txer_word, int *stop, int8_t *ca,
                               int8_t *ds, char *reason, size_t reason_size);

static int run_const_addc(uint64_t operand, uint32_t txer_word,
                          int *stop, int8_t *ca, int8_t *ds,
                          char *reason, size_t reason_size)
{
    return run_const_addc_from(1, operand, txer_word, stop, ca, ds,
                               reason, reason_size);
}

/* load_const == 0 replaces the ld with a nop and puts the constant's
 * value/mask in r8 directly: same bits, no load provenance. */
static int run_const_addc_from(int load_const, uint64_t operand,
                               uint32_t txer_word, int *stop, int8_t *ca,
                               int8_t *ds, char *reason, size_t reason_size)
{
    PpcMachine machine;
    uint32_t words[4];
    size_t i;
    int rc;

    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x2000);
    machine.sysconst = calloc(1, sizeof(*machine.sysconst));
    if (machine.sysconst == NULL) {
        fprintf(stderr, "ord900-store-test: const-bounds calloc failed\n");
        ppc_machine_free(&machine);
        return -1;
    }
    machine.n_sysconst = 1;
    machine.sysconst[0].address = 0xFFFFFFFFFFFF8148ull;
    machine.sysconst[0].value = 0x6666Aull;
    machine.sysconst[0].mask = 0xFFFFFFFFFFF00000ull;
    ppc_sysconst_apply_bounds(&machine.sysconst[0]);

    words[0] = load_const ? 0xE9008148u : 0x60000000u;
    words[1] = 0x7CE74014u;
    words[2] = txer_word;
    words[3] = 0x4E800020u;
    for (i = 0; i < 4; i++) {
        put_be32(machine.mem + 0x1000 + 4 * i, words[i]);
    }
    if (!load_const) {
        machine.gpr[8] = machine.sysconst[0].value;
        machine.partial[8] = machine.sysconst[0].mask;
    }
    machine.gpr[7] = operand;
    machine.pc = 0x1000;
    machine.lr = PPC_SENTINEL;
    rc = ppc_run(&machine, 16);
    *stop = rc;
    *ca = machine.ca;
    *ds = machine.ds;
    snprintf(reason, reason_size, "%s", machine.halt_reason);
    ppc_machine_free(&machine);
    return 0;
}

static int test_const_bounds(void)
{
    int stop;
    int8_t ca;
    int8_t ds;
    char reason[4112];
    char reject[160];
    uint8_t lo[16];
    uint8_t hi[16];
    PpcSystemConstant row;
    PpcSysconstEvidence unsound;
    int fails = 0;
    int k;
    static const uint8_t want_lo[16] = {
        0xA, 6, 6, 6, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    /* ORD900 A-C cap k10..k12 and k14; T159BOUND session 3 probes
     * k=15..5 with d=8 then d=9, all no-DS, so every unknown nibble
     * k>=5 caps at 15-9 = 6. */
    static const uint8_t want_hi[16] = {
        0xA, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6
    };

    memset(&row, 0, sizeof(row));
    row.address = 0xFFFFFFFFFFFF8148ull;
    row.value = 0x6666Aull;
    row.mask = 0xFFFFFFFFFFF00000ull;
    ppc_sysconst_apply_bounds(&row);
    if (row.evidence == NULL) {
        fprintf(stderr, "ord900-store-test: 8148 evidence not applied\n");
        fails++;
    }
    for (k = 0; k < 16; k++) {
        if (row.nibble_lo[k] != want_lo[k] || row.nibble_hi[k] != want_hi[k]) {
            fprintf(stderr,
                    "ord900-store-test: nibble %d bounds [%u,%u] want [%u,%u]\n",
                    k, row.nibble_lo[k], row.nibble_hi[k],
                    want_lo[k], want_hi[k]);
            fails++;
        }
    }

    /* (a) A-C operand: every nibble cout is 0, so DS=0 and CA=0.  txer
     * 1,0,40 continues; the isolated snippet returns to the sentinel. */
    if (run_const_addc(0x0607190000000000ull, 0x7C200448u,
                       &stop, &ca, &ds, reason, sizeof(reason)) != 0) {
        return 1;
    }
    if (stop != 0 || ca != 0 || ds != 0
            || strstr(reason, "return sentinel") == NULL
            || strstr(reason, "unknown constant bits") != NULL) {
        fprintf(stderr,
                "ord900-store-test: A-C decided DS=0: stop=%d ca=%d ds=%d "
                "reason=%s\n", stop, ca, ds, reason);
        fails++;
    } else {
        printf("ord900-store-test: A-C operand  DS=0 CA=0  txer 40 continue\n");
    }

    /* T159BOUND caps every unknown nibble at 6, so the two recording-backed
     * stops (ORD101 PEP 0x67f4 and ORD202 PEP 0x61d8) and the T159 P17
     * single-digit row now decide DS=0 CA=0: txer 40 continues. */
    {
        static const struct {
            const char *label;
            uint64_t operand;
        } decided[] = {
            { "ORD101 0x67f4", 0x0000000000200000ull },
            { "ORD202 0x61d8", 0x0000000202611080ull },
            { "T159 P17 k5",   0x0000000000900000ull },
        };
        size_t i;
        for (i = 0; i < sizeof(decided) / sizeof(decided[0]); i++) {
            if (run_const_addc(decided[i].operand, 0x7C200448u,
                               &stop, &ca, &ds, reason,
                               sizeof(reason)) != 0) {
                return 1;
            }
            if (stop != 0 || ca != 0 || ds != 0
                    || strstr(reason, "return sentinel") == NULL
                    || strstr(reason, "unknown constant bits") != NULL) {
                fprintf(stderr,
                        "ord900-store-test: %s decided DS=0: stop=%d ca=%d "
                        "ds=%d reason=%s\n", decided[i].label, stop, ca, ds,
                        reason);
                fails++;
            } else {
                printf("ord900-store-test: %-13s DS=0 CA=0  txer 40 "
                       "continue\n", decided[i].label);
            }
        }
    }

    /* (b) Digit 10 (xori 15 can produce it) at nibble 5: c_5 is now
     * bounded [0,6], so 10+c_5 spans 10..16 and some values carry while
     * others do not; DS stays unknown. */
    if (run_const_addc(0x0000000000A00000ull, 0x7C200448u,
                       &stop, &ca, &ds, reason, sizeof(reason)) != 0) {
        return 1;
    }
    if (stop != 1 || ds != -1
            || strstr(reason, "XER bit 40 depends on unknown constant bits")
               == NULL) {
        fprintf(stderr,
                "ord900-store-test: undecided stop: stop=%d ca=%d ds=%d "
                "reason=%s\n", stop, ca, ds, reason);
        fails++;
    } else {
        printf("ord900-store-test: nibble-5 split   DS=?  txer 40 "
               "unknown bits\n");
    }

    /* (c) Digit 6 at known nibble 0: 0xA+6 overflows for every value in
     * the bounds, so DS=1 and txer 1,0,40 traps. */
    if (run_const_addc(0x0000000000000006ull, 0x7C200448u,
                       &stop, &ca, &ds, reason, sizeof(reason)) != 0) {
        return 1;
    }
    if (stop != 1 || ds != 1
            || strstr(reason, "txer trap") == NULL
            || strstr(reason, "unknown constant bits") != NULL) {
        fprintf(stderr,
                "ord900-store-test: must-carry DS=1: stop=%d ca=%d ds=%d "
                "reason=%s\n", stop, ca, ds, reason);
        fails++;
    } else {
        printf("ord900-store-test: must-carry  DS=1  txer 40 trap\n");
    }

    /* (d) A DS observation cannot name the overflowing nibble; the fold
     * rejects it by site name and leaves the bounds unchanged. */
    ppc_sysconst_nibble_seed(lo, hi, 0x6666Aull, 0xFFFFFFFFFFF00000ull);
    unsound.site = "unsound-ds-multi";
    unsound.address = 0xFFFFFFFFFFFF8148ull;
    unsound.operand = 0x0000000000110000ull;
    unsound.outcome = PPC_SYSCONST_DS;
    reject[0] = '\0';
    if (ppc_sysconst_nibble_fold(lo, hi, &unsound, reject,
                                 sizeof(reject)) == 0
            || strstr(reject, "unsound-ds-multi") == NULL) {
        fprintf(stderr,
                "ord900-store-test: unsound fold accepted reject=%s\n",
                reject);
        fails++;
    } else {
        printf("ord900-store-test: unsound fold rejected by name %s\n",
               reject);
    }

    /* (e) Same value/mask as the constant but not loaded from 8148: no
     * provenance, so the bounds do not apply and DS stays unknown. */
    if (run_const_addc_from(0, 0x0607190000000000ull, 0x7C200448u,
                            &stop, &ca, &ds, reason, sizeof(reason)) != 0) {
        return 1;
    }
    if (stop != 1 || ds != -1
            || strstr(reason, "XER bit 40 depends on unknown constant bits")
               == NULL) {
        fprintf(stderr,
                "ord900-store-test: coincident value got bounds: stop=%d "
                "ca=%d ds=%d reason=%s\n", stop, ca, ds, reason);
        fails++;
    } else {
        printf("ord900-store-test: coincident value  DS=?  no provenance\n");
    }

    /* (f) A no-DS observation that tightens nibble 0 and then contradicts
     * nibble 1 is rejected with the bounds unchanged (transactional). */
    {
        uint8_t lo0[16];
        uint8_t hi0[16];
        PpcSysconstEvidence contra;
        memset(lo, 0, sizeof(lo));
        memset(hi, 15, sizeof(hi));
        lo[1] = 10;
        hi[1] = 10;
        memcpy(lo0, lo, sizeof(lo0));
        memcpy(hi0, hi, sizeof(hi0));
        contra.site = "contradictory-no-ds";
        contra.address = 0xFFFFFFFFFFFF8148ull;
        contra.operand = 0x0000000000000063ull;
        contra.outcome = PPC_SYSCONST_NO_DS;
        reject[0] = '\0';
        if (ppc_sysconst_nibble_fold(lo, hi, &contra, reject,
                                     sizeof(reject)) == 0
                || strstr(reject, "contradictory-no-ds") == NULL
                || memcmp(lo, lo0, sizeof(lo)) != 0
                || memcmp(hi, hi0, sizeof(hi)) != 0) {
            fprintf(stderr,
                    "ord900-store-test: contradictory fold changed bounds "
                    "(hi[0]=%u) reject=%s\n", hi[0], reject);
            fails++;
        } else {
            printf("ord900-store-test: contradictory fold rejected, bounds "
                   "unchanged\n");
        }
    }
    return fails;
}

/* Task 167: ORD101's PEP stops at 0x6828 `add r6,r5,r10` because r10 is
 * the unmeasured system constant at 0xFFFF...8140 (`ld r10,-32448(r0)`
 * at 0x67f8).  The native ORD101Y dumps only expose the helper's 5-byte
 * result (dump306 ODTOT/TOTVAT, dump307 TOT/TOTVAT), never the constant
 * page, so the row must keep no bounds and the first read must stop with
 * the whole mask.  This pins that honest stop until a native probe
 * measures the constant. */
static int test_const_8140_unknown(void)
{
    PpcMachine machine;
    PpcSystemConstant row;
    uint32_t words[3];
    size_t i;
    int rc;
    int fails = 0;

    memset(&row, 0, sizeof(row));
    row.address = 0xFFFFFFFFFFFF8140ull;
    row.value = 0;
    row.mask = 0xFFFFFFFFFFFFFFFFull;
    ppc_sysconst_apply_bounds(&row);
    if (row.evidence != NULL || row.lo != 0
            || row.hi != 0xFFFFFFFFFFFFFFFFull) {
        fprintf(stderr,
                "ord900-store-test: 8140 got bounds evidence=%p lo=0x%llx "
                "hi=0x%llx\n", (const void *)row.evidence,
                (unsigned long long)row.lo,
                (unsigned long long)row.hi);
        fails++;
    } else {
        printf("ord900-store-test: 8140 unmeasured  no bounds\n");
    }

    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x2000);
    machine.sysconst = calloc(1, sizeof(*machine.sysconst));
    if (machine.sysconst == NULL) {
        ppc_machine_free(&machine);
        return 1;
    }
    machine.n_sysconst = 1;
    machine.sysconst[0] = row;
    words[0] = 0xE9408140u; /* ld r10,-32448(r0) */
    words[1] = 0x7CC55214u; /* add r6,r5,r10 */
    words[2] = 0x4E800020u; /* blr */
    for (i = 0; i < 3; i++) {
        put_be32(machine.mem + 0x1000 + 4 * i, words[i]);
    }
    machine.pc = 0x1000;
    machine.lr = PPC_SENTINEL;
    rc = ppc_run(&machine, 8);
    if (rc != 1 || machine.pc != 0x1004
            || strstr(machine.halt_reason,
                      "0x1004: add r6,r5,r10 reads r10, which holds "
                      "unknown constant bits (mask 0xffffffffffffffff)")
               == NULL) {
        fprintf(stderr,
                "ord900-store-test: 8140 stop rc=%d pc=0x%llx reason=%s\n",
                rc, (unsigned long long)machine.pc, machine.halt_reason);
        fails++;
    } else {
        printf("ord900-store-test: ORD101 r10   8140 unknown  add stops\n");
    }
    ppc_machine_free(&machine);
    return fails;
}

static void remove_tree(const char *path)
{
    struct stat info;
    DIR *dir;
    struct dirent *entry;
    if (lstat(path, &info) != 0) {
        return;
    }
    if (!S_ISDIR(info.st_mode)) {
        unlink(path);
        return;
    }
    dir = opendir(path);
    if (dir != NULL) {
        while ((entry = readdir(dir)) != NULL) {
            char child[1024];
            if (strcmp(entry->d_name, ".") == 0
                    || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            if (snprintf(child, sizeof(child), "%s/%s", path,
                         entry->d_name) < (int)sizeof(child)) {
                remove_tree(child);
            }
        }
        closedir(dir);
    }
    rmdir(path);
}

static int test_setgt_high(void *store)
{
    return (int)ibmi_store_setgt_high((IbmiStore *)store);
}

static int test_readp(void *store, uint8_t *record, size_t capacity,
                      uint64_t *ordinal)
{
    return (int)ibmi_store_readp((IbmiStore *)store, record, capacity,
                                 ordinal);
}

/* Job-state teardown calls this; the test owns the store handles. */
static void test_close(void *store)
{
    (void)store;
    job_close_calls++;
}

static int open_store(const char *root, const uint8_t *records, size_t count,
                      IbmiStore **out, char *err, size_t err_size)
{
    IbmiStoreLayout layout;
    IbmiStore *pf = NULL;
    IbmiStoreStatus status;
    const char *pf_dds = "tests/ord900/ORDER.pf.dds";
    const char *lf_dds = "tests/ord900/ORDER1.lf.dds";
    const char *refs[1];
    char order_path[1024];
    char lf_path[1024];
    snprintf(order_path, sizeof(order_path), "%s/ORDER", root);
    snprintf(lf_path, sizeof(lf_path), "%s/ORDER1", root);
    if (ibmi_dds_parse(pf_dds, NULL, 0, &layout, err, err_size) != 0
            || ibmi_store_create(&layout, order_path, err, err_size) != 0) {
        return -1;
    }
    refs[0] = pf_dds;
    if (ibmi_dds_parse(lf_dds, refs, 1, &layout, err, err_size) != 0
            || ibmi_store_create(&layout, lf_path, err, err_size) != 0) {
        return -1;
    }
    status = ibmi_store_open(order_path, IBMI_STORE_UPDATE, &pf, err,
                             err_size);
    if (status != IBMI_STORE_OK) {
        return -1;
    }
    if (count != 0) {
        status = ibmi_store_import_records(pf, records, count);
    }
    ibmi_store_close(pf);
    if (status != IBMI_STORE_OK) {
        snprintf(err, err_size, "import failed: %s",
                 ibmi_store_status_name(status));
        return -1;
    }
    status = ibmi_store_open(lf_path, IBMI_STORE_INPUT, out, err, err_size);
    return status == IBMI_STORE_OK ? 0 : -1;
}

static int bind_service(PpcMachine *machine, int kind, uint64_t stub_site,
                        const char *name, const char *service, char *err,
                        size_t err_size)
{
    PpcStub *stub = &machine->stubs[0];
    memset(stub, 0, sizeof(*stub));
    stub->kind = kind;
    stub->site = stub_site;
    stub->rule = -1;
    stub->service_rule = -1;
    if (kind == PPC_STUB_RECORDING_SCV) {
        stub->word = 0x440000E1u;
        machine->n_identity_services = 0;
    }
    snprintf(stub->name, sizeof(stub->name), "%s", name);
    snprintf(stub->label, sizeof(stub->label), "%s", name);
    machine->n_stubs = 1;
    return ppc_service_enable(machine, service, NULL, 0, err, err_size);
}

static int run_bound(PpcMachine *machine, LogCapture *capture,
                     uint64_t call_site, uint64_t gpr3)
{
    capture->calls = 0;
    machine->gpr[3] = gpr3;
    machine->partial[3] = 0;
    machine->lr = call_site + 4;
    machine->n_calls = 0;
    allocation_calls = 0;
    if (setjmp(machine->jump) != 0) {
        fprintf(stderr, "ord900-store-test: %s stopped: %s\n",
                machine->stubs[0].service != NULL
                    ? machine->stubs[0].service->name : "?",
                machine->stop_msg);
        return -1;
    }
    ppc_run_stub(machine, &machine->stubs[0]);
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (allocation_calls != 0 || capture->calls != 1) {
        fprintf(stderr, "ord900-store-test: %s allocated %zu / logged %zu\n",
                machine->stubs[0].service != NULL
                    ? machine->stubs[0].service->name : "?",
                allocation_calls, capture->calls);
        return -1;
    }
    return 0;
}

/* Run a call that must stop with kind 3 and ``needle`` in the reason. */
static int expect_stop(PpcMachine *machine, LogCapture *capture,
                       uint64_t call_site, uint64_t gpr3, const char *needle)
{
    capture->calls = 0;
    machine->gpr[3] = gpr3;
    machine->partial[3] = 0;
    machine->lr = call_site + 4;
    machine->n_calls = 0;
    allocation_calls = 0;
    if (setjmp(machine->jump) == 0) {
        ppc_run_stub(machine, &machine->stubs[0]);
        fprintf(stderr, "ord900-store-test: expected a stop (%s)\n", needle);
        return -1;
    }
    hot_path_allocations += allocation_calls;
    hot_path_calls++;
    if (machine->stop_kind != 3 || strstr(machine->stop_msg, needle) == NULL) {
        fprintf(stderr, "ord900-store-test: wrong stop: %s (wanted %s)\n",
                machine->stop_msg, needle);
        return -1;
    }
    return 0;
}

static int run_case_d(PpcMachine *machine, LogCapture *capture,
                      PpcJobFile *file, char *err)
{
    file->open = 0;
    snprintf(file->format, sizeof(file->format), "ARTICLE");
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150020,
                     "_QRNX_OPEN", "db-open", err, 256) != 0
            || expect_stop(machine, capture, 0x392C, 0x1000,
                           "record format mismatch") != 0) {
        fprintf(stderr, "ord900-store-test: format stop: %s\n", err);
        return -1;
    }
    if (strstr(machine->stop_msg, "CPF4131") == NULL
            || strstr(machine->stop_msg, "CEE9901") == NULL) {
        fprintf(stderr, "ord900-store-test: format stop chain: %s\n",
                machine->stop_msg);
        return -1;
    }
    snprintf(file->format, sizeof(file->format), "FORDE");
    return 0;
}

static int run_cases(PpcMachine *machine, LogCapture *capture,
                     PpcJobFile *file, PpcJobDataArea *area,
                     IbmiStore *main_store, IbmiStore *empty_store,
                     IbmiStore *three_store)
{
    static const uint8_t record_orid[4] = {0x00, 0x31, 0x41, 0x5F};
    static const uint8_t case_c_orid[4] = {0x00, 0x00, 0x03, 0x1F};
    static const uint8_t internal_31415[8] =
        {0x03, 0x14, 0x15, 0x00, 0x00, 0x00, 0x00, 0x0F};
    static const uint8_t internal_31[8] =
        {0x00, 0x00, 0x31, 0x00, 0x00, 0x00, 0x00, 0x0F};
    static const uint8_t internal_zero[8] =
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0F};
    static const uint8_t packed_31415[4] = {0x00, 0x31, 0x41, 0x5F};
    static const uint8_t packed_31[4] = {0x00, 0x00, 0x03, 0x1F};
    static const uint8_t packed_zero[4] = {0x00, 0x00, 0x00, 0x0F};
    static const uint8_t scaled_60719[8] =
        {0x06, 0x07, 0x19, 0x00, 0x00, 0x00, 0x00, 0x0F};
    static const uint8_t prior_orid[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    static const uint8_t descriptor[10] =
        {0x00, 0x06, 0x00, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00, 0x00};
    static const uint8_t name_bytes[20] =
        {0xD3, 0xC1, 0xE2, 0xE3, 0xD6, 0xD9, 0xC4, 0xD5, 0xD6, 0x40,
         0x5C, 0xD3, 0xC9, 0xC2, 0xD3, 0x40, 0x40, 0x40, 0x40, 0x40};
    static const uint8_t in_prefix[5] = {0, 0, 0, 0, 0};
    uint8_t untouched[24];
    char err[256];

    memset(untouched, 0xAA, sizeof(untouched));

    /* OPEN writes the post-OPEN status (901-A/B/C: zero) and the five-byte
     * open byte.  The descriptor digits/type and name are activation
     * init_entries, not OPEN outputs, so OPEN leaves them untouched. */
    put_be32(machine->mem + 0x95A4, 0xA1A1A1A1u);
    memset(machine->mem + 0x9980, 0xCC, 10);
    memset(machine->mem + 0x99B0, 0xDD, 20);
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150020,
                     "_QRNX_OPEN", "db-open", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0x392C, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: open: %s\n", err);
        return -1;
    }
    if (get_be32(machine->mem + 0x95A4) != 0 || !file->open
            || machine->mem[0xA0BF] != 0xF1) {
        fprintf(stderr, "ord900-store-test: open status/flag\n");
        return -1;
    }
    {
        unsigned i;
        for (i = 0; i < 10; i++) {
            if (machine->mem[0x9980 + i] != 0xCC) {
                fprintf(stderr, "ord900-store-test: OPEN wrote descriptor\n");
                return -1;
            }
        }
        for (i = 0; i < 20; i++) {
            if (machine->mem[0x99B0 + i] != 0xDD) {
                fprintf(stderr, "ord900-store-test: OPEN wrote name\n");
                return -1;
            }
        }
    }
    /* A per-operation row set: each operation writes its measured status
     * and nothing else the caller owns. */
    put_be32(machine->mem + 0x95A4, 0xA1A1A1A1u);
    machine->mem[0xA0C3] = 0x11;
    memset(machine->mem + 0x92D0, 0x22, 4);
    ppc_set_reg(machine, 4, 4);
    ppc_set_reg(machine, 5, 0);
    ppc_set_reg(machine, 6, 240);
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150050,
                     "_QRNX_DB_SETLL", "db-setgt-high", err,
                     sizeof(err)) != 0
            || run_bound(machine, capture, 0x4028, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: setgt: %s\n", err);
        return -1;
    }
    if (get_be32(machine->mem + 0x95A4) != 0
            || machine->mem[0xA0C3] != 0x11
            || machine->mem[0x92D0] != 0x22) {
        fprintf(stderr, "ord900-store-test: setgt status/output rows\n");
        return -1;
    }
    /* An unevidenced SETGT variant must not move the cursor. */
    ppc_set_reg(machine, 4, 5);
    ppc_set_reg(machine, 5, 0);
    ppc_set_reg(machine, 6, 240);
    if (expect_stop(machine, capture, 0x4028, 0x1000,
                    "unsupported SETGT variant") != 0) {
        return -1;
    }
    ppc_set_reg(machine, 4, 4);
    ppc_set_reg(machine, 5, 0);
    ppc_set_reg(machine, 6, 240);
    put_be32(machine->mem + 0x95A4, 0xA1A1A1A1u);
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x1500A0,
                     "_QRNX_DB_READP", "db-readp", err,
                     sizeof(err)) != 0
            || run_bound(machine, capture, 0x41F8, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: readp: %s\n", err);
        return -1;
    }
    if (file->guest_in_buf == 0
            || memcmp(machine->mem + file->guest_in_buf, record_orid, 4) != 0
            || machine->mem[0xA0C2] != 0xF1
            || machine->mem[0xA0C3] != 0xF0
            || get_be32(machine->mem + 0x95A4) != 0) {
        fprintf(stderr, "ord900-store-test: readp found outputs\n");
        return -1;
    }
    put_be32(machine->mem + 0x95A4, 0xA1A1A1A1u);
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150060,
                     "_QRNX_CLOSE", "db-close", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0x4C3C, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: close: %s\n", err);
        return -1;
    }
    if (get_be32(machine->mem + 0x95A4) != 0 || file->open) {
        fprintf(stderr, "ord900-store-test: close status/flag\n");
        return -1;
    }
    /* Initially empty file: beginning-of-file preserves the caller's ORID
     * work field; it does not prove a clear after an earlier success. */
    file->store = empty_store;
    file->open = 0;
    memset(machine->mem + 0x92D0, 0, 4);
    memcpy(machine->mem + 0x92D0, prior_orid, sizeof(prior_orid));
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150020,
                     "_QRNX_OPEN", "db-open", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0x392C, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: empty-file open: %s\n", err);
        return -1;
    }
    ppc_set_reg(machine, 4, 4);
    ppc_set_reg(machine, 5, 0);
    ppc_set_reg(machine, 6, 240);
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150050,
                     "_QRNX_DB_SETLL", "db-setgt-high", err,
                     sizeof(err)) != 0
            || run_bound(machine, capture, 0x4028, 0x1000) != 0
            || bind_service(machine, PPC_STUB_RECORDING_CALL, 0x1500A0,
                            "_QRNX_DB_READP", "db-readp", err,
                            sizeof(err)) != 0
            || run_bound(machine, capture, 0x41F8, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: empty-file BOF: %s\n", err);
        return -1;
    }
    if (memcmp(machine->mem + 0x92D0, prior_orid, sizeof(prior_orid)) != 0
            || machine->mem[0xA0C3] != 0xF1) {
        fprintf(stderr, "ord900-store-test: BOF preserved ORID/outputs\n");
        return -1;
    }
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150060,
                     "_QRNX_CLOSE", "db-close", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0x4C3C, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: empty-file close: %s\n", err);
        return -1;
    }
    /* Native case C: three ORDER rows 7/14/31; READP must return the last
     * access-path record (ORID 31), not the first. */
    file->store = three_store;
    file->open = 0;
    memset(machine->mem + 0x92D0, 0, 4);
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150020,
                     "_QRNX_OPEN", "db-open", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0x392C, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: case-C open: %s\n", err);
        return -1;
    }
    ppc_set_reg(machine, 4, 4);
    ppc_set_reg(machine, 5, 0);
    ppc_set_reg(machine, 6, 240);
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150050,
                     "_QRNX_DB_SETLL", "db-setgt-high", err,
                     sizeof(err)) != 0
            || run_bound(machine, capture, 0x4028, 0x1000) != 0
            || bind_service(machine, PPC_STUB_RECORDING_CALL, 0x1500A0,
                            "_QRNX_DB_READP", "db-readp", err,
                            sizeof(err)) != 0
            || run_bound(machine, capture, 0x41F8, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: case-C read: %s\n", err);
        return -1;
    }
    if (file->guest_in_buf == 0
            || memcmp(machine->mem + file->guest_in_buf, case_c_orid,
                      sizeof(case_c_orid)) != 0
            || machine->mem[0xA0C3] != 0xF0) {
        fprintf(stderr, "ord900-store-test: case C READP is not the last "
                "record\n");
        return -1;
    }
    if (bind_service(machine, PPC_STUB_RECORDING_CALL, 0x150060,
                     "_QRNX_CLOSE", "db-close", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0x4C3C, 0x1000) != 0) {
        fprintf(stderr, "ord900-store-test: case-C close: %s\n", err);
        return -1;
    }
    file->store = main_store;
    file->open = 0;

    /* Native IN fills descriptor A+0x2A..+0x3D with the resolved object
     * name and library (901-903 zeros, 904/905 "LASTORDNO ROBKRAUDYB").
     * The run has no data-area library source, so IN must invalidate that
     * span instead of keeping a zero or writing a constant. */
    memset(machine->mem + 0x998A, 0x5A, 20);
    ppc_mem_unknown_clear_range(machine, 0x998A, 20);
    memcpy(machine->mem + 0x9980, descriptor, sizeof(descriptor));
    memcpy(machine->mem + 0x99B0, name_bytes, sizeof(name_bytes));
    /* IN *LOCK writes the five-byte zero prefix the 904-A/B/C dump shows
     * and then the packed field.  The rest of the 24-byte buffer is the
     * caller's. */
    memset(machine->mem + 0x9210, 0xAA, sizeof(untouched));
    put_be32(machine->mem + 0x9920 + 20, 0u); /* QRNXIOU op 0 = IN */
    ppc_set_reg(machine, 4, 0x9460u);
    if (bind_service(machine, PPC_STUB_RECORDING_SCV, 0x433C,
                     "scv@0x433c", "data-area", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0, 0x10000) != 0) {
        fprintf(stderr, "ord900-store-test: data-area in: %s\n", err);
        return -1;
    }
    if (area->last_read_valid != 1 || area->last_read != 60719) {
        fprintf(stderr, "ord900-store-test: data-area retrieve value\n");
        return -1;
    }
    if (memcmp(machine->mem + 0x9210, in_prefix, sizeof(in_prefix)) != 0
            || memcmp(machine->mem + 0x9215, scaled_60719,
                      sizeof(scaled_60719)) != 0) {
        fprintf(stderr, "ord900-store-test: data-area temp is not the "
                "scaled 15-digit value after the five-byte zero prefix\n");
        return -1;
    }
    if (memcmp(machine->mem + 0x921D, untouched + 13, sizeof(untouched) - 13) != 0) {
        fprintf(stderr, "ord900-store-test: IN wrote beyond the packed "
                "field\n");
        return -1;
    }
    /* IN *LOCK sets descriptor A+0x26 0x44 -> 0x64 (901-903 vs 904). */
    if (machine->mem[0x9986] != 0x64 || ppc_mem_unknown(machine, 0x9986)) {
        fprintf(stderr, "ord900-store-test: IN lock byte is not 0x64\n");
        return -1;
    }
    {
        unsigned b;
        for (b = 0; b < 20; b++) {
            if (!ppc_mem_unknown(machine, 0x998A + b)) {
                fprintf(stderr, "ord900-store-test: IN left descriptor "
                        "resolved name/library byte %u known\n", b);
                return -1;
            }
        }
    }
    /* OUT reads only the packed field: unknown bytes elsewhere in the 24-byte
     * caller buffer are not a reason to stop. */
    memcpy(machine->mem + 0x9215, internal_31415, 8);
    ppc_mark_unknown(machine, 0x9210, 5);
    ppc_mark_unknown(machine, 0x921D, sizeof(untouched) - 13);
    put_be32(machine->mem + 0x9920 + 20, 3u); /* QRNXIOU op 3 = OUT */
    ppc_set_reg(machine, 4, 0x9460u);
    if (bind_service(machine, PPC_STUB_RECORDING_SCV, 0x4548,
                     "scv@0x4548", "data-area", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0, 0x10000) != 0) {
        fprintf(stderr, "ord900-store-test: data-area out: %s\n", err);
        return -1;
    }
    if (memcmp(area->value, packed_31415, 4) != 0) {
        fprintf(stderr, "ord900-store-test: data-area out value\n");
        return -1;
    }
    /* OUT's native post-state is not dumped (905 is after CLOSE), so the
     * lock byte is invalidated rather than claiming a reset value. */
    if (!ppc_mem_unknown(machine, 0x9986)) {
        fprintf(stderr, "ord900-store-test: OUT left the lock byte known\n");
        return -1;
    }
    ppc_mem_unknown_clear_range(machine, 0x9210, 5);
    ppc_mem_unknown_clear_range(machine, 0x921D, sizeof(untouched) - 13);
    /* The packed field itself is required to be known. */
    ppc_mark_unknown(machine, 0x9216, 1);
    ppc_set_reg(machine, 4, 0x9460u);
    if (expect_stop(machine, capture, 0, 0x10000,
                    "caller value field holds unknown bytes") != 0) {
        return -1;
    }
    ppc_mem_unknown_clear_range(machine, 0x9216, 1);
    /* Native case C and case A data-area writes: the caller's Z-ADD temp
     * carries the scaled 15-digit ORID (31) or the initialized zero. */
    {
        static const uint8_t *temps[2] = {internal_31, internal_zero};
        static const uint8_t *wants[2] = {packed_31, packed_zero};
        unsigned i;
        for (i = 0; i < 2; i++) {
            memcpy(machine->mem + 0x9215, temps[i], 8);
            put_be32(machine->mem + 0x9920 + 20, 3u);
            ppc_set_reg(machine, 4, 0x9460u);
            if (bind_service(machine, PPC_STUB_RECORDING_SCV, 0x4548,
                             "scv@0x4548", "data-area", err,
                             sizeof(err)) != 0
                    || run_bound(machine, capture, 0, 0x10000) != 0) {
                fprintf(stderr, "ord900-store-test: native out %u: %s\n", i,
                        err);
                return -1;
            }
            if (memcmp(area->value, wants[i], 4) != 0) {
                fprintf(stderr, "ord900-store-test: native out %u value "
                        "%02x %02x %02x %02x\n", i,
                        area->value[0], area->value[1], area->value[2],
                        area->value[3]);
                return -1;
            }
        }
    }
    /* QRNXIOU op 5 = UNLOCK/TERM (*INLR cleanup) succeeds and marks block unknown;
     * an unknown opcode (99) fails closed. */
    put_be32(machine->mem + 0x9920 + 20, 5u);
    ppc_set_reg(machine, 4, 0x9460u);
    if (bind_service(machine, PPC_STUB_RECORDING_SCV, 0xE938,
                     "scv@0xe938", "data-area", err, sizeof(err)) != 0
            || run_bound(machine, capture, 0, 0x10000) != 0
            || !ppc_mem_unknown(machine, 0x10000)) {
        fprintf(stderr, "ord900-store-test: QRNXIOU op 5 unlock failed\n");
        return -1;
    }
    ppc_mem_unknown_clear_range(machine, 0x10000, 24);
    put_be32(machine->mem + 0x10000, 2);
    put_be32(machine->mem + 0x10004, 2);
    put_be64(machine->mem + 0x10008, 0x11000);
    put_be64(machine->mem + 0x10010, 0x11100);
    put_be32(machine->mem + 0x9920 + 20, 99u);
    ppc_set_reg(machine, 4, 0x9460u);
    if (expect_stop(machine, capture, 0, 0x10000,
                    "unsupported QRNXIOU operation 99") != 0) {
        return -1;
    }
    return run_case_d(machine, capture, file, err);
}

int main(void)
{
    static const uint8_t one_record[1][25] = {
        {0x00, 0x31, 0x41, 0x5F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0x02, 0x02, 0x61, 0x11, 0x4F, 0x00, 0x00, 0x00, 0x00, 0x0F,
         0x00, 0x00, 0x00, 0x00, 0x0F}
    };
    /* Case C's native ORDER image, already in ORDER1 access-path order. */
    static const uint8_t three_records[3][25] = {
        {0x00, 0x00, 0x00, 0x7F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0x02, 0x02, 0x61, 0x11, 0x4F, 0x00, 0x00, 0x00, 0x00, 0x0F,
         0x00, 0x00, 0x00, 0x00, 0x0F},
        {0x00, 0x00, 0x01, 0x4F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0x02, 0x02, 0x61, 0x11, 0x4F, 0x00, 0x00, 0x00, 0x00, 0x0F,
         0x00, 0x00, 0x00, 0x00, 0x0F},
        {0x00, 0x00, 0x03, 0x1F, 0x02, 0x02, 0x6F, 0x00, 0x00, 0x1F,
         0x02, 0x02, 0x61, 0x11, 0x4F, 0x00, 0x00, 0x00, 0x00, 0x0F,
         0x00, 0x00, 0x00, 0x00, 0x0F}
    };
    char root[] = "/tmp/ord900-store-test.XXXXXX";
    char empty_root[1200];
    char three_root[1200];
    char err[512];
    PpcMachine machine;
    LogCapture capture = {0};
    IbmiStore *store = NULL;
    IbmiStore *empty_store = NULL;
    IbmiStore *three_store = NULL;
    PpcJobFile *file;
    PpcJobDataArea *area;
    int result = 1;

    if (test_const_bounds() != 0) {
        return 1;
    }
    if (test_const_8140_unknown() != 0) {
        return 1;
    }

    if (mkdtemp(root) == NULL) {
        fprintf(stderr, "ord900-store-test: mkdtemp failed\n");
        return 1;
    }
    snprintf(empty_root, sizeof(empty_root), "%s/empty", root);
    snprintf(three_root, sizeof(three_root), "%s/three", root);
    if (mkdir(empty_root, 0700) != 0 || mkdir(three_root, 0700) != 0) {
        fprintf(stderr, "ord900-store-test: cannot create case dirs\n");
        remove_tree(root);
        return 1;
    }
    if (open_store(root, &one_record[0][0], 1, &store, err,
                   sizeof(err)) != 0) {
        fprintf(stderr, "ord900-store-test: store setup: %s\n", err);
        goto done;
    }
    if (open_store(empty_root, NULL, 0, &empty_store, err,
                   sizeof(err)) != 0) {
        fprintf(stderr, "ord900-store-test: empty store setup: %s\n", err);
        goto done;
    }
    if (open_store(three_root, &three_records[0][0], 3, &three_store, err,
                   sizeof(err)) != 0) {
        fprintf(stderr, "ord900-store-test: three-row store setup: %s\n",
                err);
        goto done;
    }
    if (capture_init(&capture) != 0) {
        fprintf(stderr, "ord900-store-test: log setup failed\n");
        goto done;
    }
    ppc_machine_init(&machine, 0x400000);
    snprintf(machine.program_name, sizeof(machine.program_name), "ORD900");
    snprintf(machine.program_kind, sizeof(machine.program_kind), "program");
    machine.static_base = 0x9200;
    machine.service_log = test_log;
    machine.service_log_context = &capture;
    machine.stubs = calloc(1, sizeof(PpcStub));
    if (machine.stubs == NULL) {
        fprintf(stderr, "ord900-store-test: stub setup failed\n");
        ppc_machine_free(&machine);
        goto done;
    }
    /* OPEN/SETGT/READP descriptor: +32 FCB, +48 record buffer, +64 key. */
    put_tagged(machine.mem + 0x1020, 0x94F0);
    put_tagged(machine.mem + 0x1030, 0x9290);
    put_tagged(machine.mem + 0x1040, 0x180000);
    /* Real ILE RPG FCB -> RnfFile_T (0x9EE0) -> INFDS (0xA200) / UFCB (0xA300). */
    put_tagged(machine.mem + 0x94F0 + 0x90, 0x9EE0);
    put_tagged(machine.mem + 0x9EE0 + 0x00, 0xA200);
    put_tagged(machine.mem + 0x9EE0 + 0x20, 0xA300);
    {
        static const uint8_t order1_eb[10] = {
            0xD6, 0xD9, 0xC4, 0xC5, 0xD9, 0xF1, 0x40, 0x40, 0x40, 0x40
        };
        static const uint8_t forde_eb[10] = {
            0xC6, 0xD6, 0xD9, 0xC4, 0xC5, 0x40, 0x40, 0x40, 0x40, 0x40
        };
        const IbmiObject *qrnxiou = ibmi_object_by_name("QRNXIOU", "*PGM");
        memcpy(machine.mem + 0x9EE0 + 0x190, order1_eb, 10);
        machine.mem[0x9EE0 + 0x1B1] = 0x00; /* DISK */
        machine.mem[0x9EE0 + 0x1B4] = 0x00;
        machine.mem[0x9EE0 + 0x1B8] = 0x00;
        machine.mem[0x9EE0 + 0x1B9] = 4;    /* max key len */
        machine.mem[0x9EE0 + 0x1BA] = 0x00;
        machine.mem[0x9EE0 + 0x1BB] = 80;   /* INFDS len */
        put_be32(machine.mem + 0x9EE0 + 0x1C8, 25); /* record len */
        memcpy(machine.mem + 0xA300 + 0x80, order1_eb, 10);
        machine.mem[0xA300 + 0xD0] = 0x00;
        machine.mem[0xA300 + 0xD1] = 0x07;
        machine.mem[0xA300 + 0xD2] = 0x00;
        machine.mem[0xA300 + 0xD3] = 0x01;
        machine.mem[0xA300 + 0xD4] = 0x00;
        machine.mem[0xA300 + 0xD5] = 0x01;
        memcpy(machine.mem + 0xA300 + 0xD6, forde_eb, 10);
        machine.mem[0xA300 + 0xD6 + 23] = 0x7F;
        machine.mem[0xA300 + 0xD6 + 24] = 0xFF;
        /* QRNXIOU system pointer at 0x9460 for SCV 0x440000E1 dispatch. */
        memset(machine.mem + 0x9460, 0, 16);
        if (qrnxiou != NULL) {
            put_be64(machine.mem + 0x9468, qrnxiou->handle);
        }
    }
    /* SCV block and its two tagged operand descriptors. */
    put_be32(machine.mem + 0x10000, 2);
    put_be32(machine.mem + 0x10004, 2);
    put_be64(machine.mem + 0x10008, 0x11000);
    put_be64(machine.mem + 0x10010, 0x11100);
    put_tagged(machine.mem + 0x11000, 0x9920);
    put_tagged(machine.mem + 0x11100, 0x9960);
    put_tagged(machine.mem + 0x9960, 0x9210);
    /* Descriptor A fields stay untouched until the IN fixture writes them.
     * OPEN has no evidenced row for the template. */

    file = &machine.job_files[0];
    snprintf(file->name, sizeof(file->name), "ORDER1");
    snprintf(file->format, sizeof(file->format), "FORDE");
    file->record_length = 25;
    file->logical = 1;
    file->unique = 1;
    file->key_count = 1;
    snprintf(file->keys[0].name, sizeof(file->keys[0].name), "ORID");
    file->keys[0].length = 4;
    file->keys[0].ascending = 1;
    file->store = store;
    file->setgt_high = test_setgt_high;
    file->readp = test_readp;
    file->close = test_close;
    machine.n_job_files = 1;

    area = &machine.job_data_areas[0];
    snprintf(area->name, sizeof(area->name), "LASTORDNO");
    area->type = PPC_JOB_DATA_AREA_PACKED;
    area->digits = 6;
    area->decimals = 0;
    area->length = 4;
    area->value[1] = 0x60;
    area->value[2] = 0x71;
    area->value[3] = 0x9F;
    machine.n_job_data_areas = 1;

    result = run_cases(&machine, &capture, file, area, store, empty_store,
                       three_store) == 0 ? 0 : 1;
    {
        size_t calls = hot_path_calls;
        size_t allocs = hot_path_allocations;
        ppc_machine_free(&machine);
        capture_close(&capture);
        if (job_close_calls != 1) {
            fprintf(stderr, "ord900-store-test: job-state close calls %zu\n",
                    job_close_calls);
            result = 1;
        }
        if (store != NULL) {
            ibmi_store_close(store);
            store = NULL;
        }
        if (empty_store != NULL) {
            ibmi_store_close(empty_store);
            empty_store = NULL;
        }
        if (three_store != NULL) {
            ibmi_store_close(three_store);
            three_store = NULL;
        }
        remove_tree(root);
        printf("ord900-store-test: hot-path allocations %zu over %zu calls\n",
               allocs, calls);
        return result;
    }
done:
    if (store != NULL) {
        ibmi_store_close(store);
    }
    if (empty_store != NULL) {
        ibmi_store_close(empty_store);
    }
    if (three_store != NULL) {
        ibmi_store_close(three_store);
    }
    remove_tree(root);
    return result;
}
