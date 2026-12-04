/* Program-agnostic, data-driven ABI runtime & performance/resource test suite.
 *
 * Tests Phase 2 IBM i runtime ABI contracts purely against synthetic in-memory
 * stores, display files, message queues, and guest control blocks (zero ties to
 * any specific program object, zero filesystem I/O):
 *   1. Database FCB/UFCB ABI: OPEN, WRITE (OK + dup 1021), CHAIN (hit/miss),
 *      UPDATE, UNLOCK, SETGT, READPE, READP, keyed/unkeyed DELETE, FEOD, CLOSE.
 *   2. Workstation / Subfile ABI: OPEN, SFLCLR, SFL WRITE, EXFMT (PAGEDOWN /
 *      PAGEUP both program-controlled indicators & load-all LRRN paging),
 *      WS_CHAIN, WS_UPDATE + SFLNXTCHG, WS_READC + F+0x1CC/F+0x24E, CLOSE.
 *   3. Job Message Queue ABI: QMHSNDPM, QMHRCVPM (RCVM0100/RCVM0200, types,
 *      *NEXT|*PRV|*FIRST|*LAST|*ANY, *SAME|*OLD|*REMOVE, empty queue),
 *      QMHRMVPM (*BYKEY|*OLD|*NEW|*ALL).
 *   4. Dynamic *PGM Resolution & Call ABI: RSLVSP (*PGM | *LIB) +
 *      scv 0x440000E1 call dispatch & multi-arg marshaling + bla 0x4B800243.
 *   5. Fail-closed negative contract table across every domain.
 *   6. Hot-path performance & resource benchmark gate (40,000 ABI ops): asserts
 *      0 hot-path heap allocations, reports wall/CPU time, ns/op, ops/sec, and
 *      peak RSS KiB.
 */
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "../src/ebcdic_tables.h"
#include "ibmi_dsp.h"
#include "ibmi_name.h"
#include "ibmi_store.h"
#include "ppc_machine.h"

/* ------------------------------------------------------------------ */
/* Linker-wrapped allocation counter for hot-path zero-alloc proof     */
/* ------------------------------------------------------------------ */

static size_t g_alloc_calls;

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
    g_alloc_calls++;
    return __real_malloc(size);
}

void *__wrap_calloc(size_t count, size_t size)
{
    g_alloc_calls++;
    return __real_calloc(count, size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
    g_alloc_calls++;
    return __real_realloc(ptr, size);
}

/* ------------------------------------------------------------------ */
/* Guest memory layout & binary encoding helpers                      */
/* ------------------------------------------------------------------ */

enum {
    IMG_SIZE        = 0x20000u,
    SITE_BASE       = 0x1000u,
    SITE_STRIDE     = 0x10u,
    LR_RET          = 0x0800u,
    DESC_ADDR       = 0x2000u,
    FCB_ADDR        = 0x2400u,
    FB_ADDR         = 0x2800u,
    INFDS_ADDR      = 0x3000u,
    UFCB_ADDR       = 0x3400u,
    INDDS_ADDR      = 0x3800u,
    KEY_ADDR        = 0x3C00u,
    FMT_ADDR        = 0x3D00u,
    SCV_ARG_BASE    = 0x4000u,
    SCV_SYSPTR_ADDR = 0x4400u,
    SCV_DATA_BASE   = 0x5000u,
    ARENA_BASE      = 0x8000u,
    ARENA_LIMIT     = 0x18000u,

    /* Proven IBM i RPG FCB / File Block / UFCB / INFDS offsets */
    FCB_FB_PTR      = 0x090u,
    FCB_STATUS      = 0x0B4u,
    FB_INFDS_PTR    = 0x000u,
    FB_UFCB_PTR     = 0x020u,
    FB_IN_BUF_PTR   = 0x030u,
    FB_OUT_BUF_PTR  = 0x040u,
    FB_FILE_NAME    = 0x190u,
    FB_DEV_CLASS    = 0x1B1u,
    FB_IND_MODE     = 0x1B4u,
    FB_MAX_KEY_LEN  = 0x1B8u,
    FB_INFDS_LEN    = 0x1BAu,
    FB_BUF_CAP      = 0x1C8u,
    FB_SFL_RRN      = 0x1CCu,
    FB_FOUND        = 0x1D4u,
    FB_OPEN_GATE    = 0x1DFu,
    FB_SFL_ACTIVE   = 0x1E1u,
    FB_EOF_GATE     = 0x1E3u,
    FB_WS_EOF       = 0x24Eu,
    UFCB_INDARA_PTR = 0x060u,
    UFCB_FILE_NAME  = 0x080u,
    UFCB_LIB_SEL    = 0x08Au,
    UFCB_OPEN_OPTS  = 0x0AEu,
    UFCB_PARMS      = 0x0D0u,
    INFDS_AID       = 0x170u,
    INFDS_LRRN      = 0x179u,

    TEST_REC_LEN    = 16u, /* 4B packed key (6P0) + 12B char payload */
    TEST_KEY_LEN    = 4u,
    SFL_REC_LEN     = 10u  /* 1B OPT + 9B TEXT */
};

static int g_failures;

#define CHECK(cond, ...) do {                                   \
    if (!(cond)) {                                              \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__);  \
        fprintf(stderr, __VA_ARGS__);                           \
        fputc('\n', stderr);                                    \
        g_failures++;                                           \
        return -1;                                              \
    }                                                           \
} while (0)

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | p[3];
}

static void wr_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint8_t ascii_to_ebcdic_byte(char c)
{
    unsigned b;
    for (b = 0; b < 256u; b++) {
        if (ibmi_cp037[b] == (uint32_t)(unsigned char)c) {
            return (uint8_t)b;
        }
    }
    return 0x40u;
}

static void write_ebcdic_pad(PpcMachine *m, uint64_t addr, const char *s,
                             size_t len)
{
    size_t i, n = s ? strlen(s) : 0u;
    for (i = 0; i < len; i++) {
        m->mem[addr + i] = (i < n) ? ascii_to_ebcdic_byte(s[i]) : 0x40u;
    }
    ppc_mem_unknown_clear_range(m, addr, len);
}

static void write_tagged_ptr(PpcMachine *m, uint64_t slot, uint64_t target)
{
    memset(m->mem + slot, 0, 16u);
    m->mem[slot + 0] = 0x80u;
    wr_be32(m->mem + slot + 8, (uint32_t)(target >> 32));
    wr_be32(m->mem + slot + 12, (uint32_t)(target & 0xFFFFFFFFu));
    ppc_mem_unknown_clear_range(m, slot, 16u);
    ppc_set_tag(m, slot, 0x8000000000000000ull);
}

static uint64_t read_buf_ptr(const PpcMachine *m, uint64_t fb_ptr_off)
{
    uint64_t ind = ((uint64_t)rd_be32(m->mem + FB_ADDR + fb_ptr_off + 8) << 32)
                 | rd_be32(m->mem + FB_ADDR + fb_ptr_off + 12);
    return ((uint64_t)rd_be32(m->mem + ind + 8) << 32)
         | rd_be32(m->mem + ind + 12);
}

static void encode_packed6(int val, uint8_t out[4])
{
    int neg = val < 0;
    unsigned v = neg ? (unsigned)(-val) : (unsigned)val;
    unsigned d[6];
    int i;
    for (i = 5; i >= 0; i--) {
        d[i] = v % 10u;
        v /= 10u;
    }
    out[0] = (uint8_t)d[0];
    out[1] = (uint8_t)((d[1] << 4) | d[2]);
    out[2] = (uint8_t)((d[3] << 4) | d[4]);
    out[3] = (uint8_t)((d[5] << 4) | (neg ? 0xDu : 0xFu));
}

static void make_record(int key, const char *payload, uint8_t out[TEST_REC_LEN])
{
    size_t i, n = payload ? strlen(payload) : 0u;
    encode_packed6(key, out);
    for (i = 0; i < TEST_REC_LEN - TEST_KEY_LEN; i++) {
        out[TEST_KEY_LEN + i] = (i < n) ? ascii_to_ebcdic_byte(payload[i])
                                        : 0x40u;
    }
}

static int payload_equals_ascii(const uint8_t *ebcdic, size_t len,
                                const char *ascii)
{
    size_t i, n = strlen(ascii);
    for (i = 0; i < len; i++) {
        uint8_t want = (i < n) ? ascii_to_ebcdic_byte(ascii[i]) : 0x40u;
        if (ebcdic[i] != want) return 0;
    }
    return 1;
}

static void build_guest_fcb(PpcMachine *m, const char *file_name,
                            uint8_t dev_class, uint8_t ind_mode,
                            uint16_t max_key_len, uint32_t buf_cap,
                            uint8_t open_mask, const char *const *formats,
                            unsigned n_formats)
{
    unsigned i;
    memset(m->mem + DESC_ADDR, 0, 0x2000u);
    ppc_mem_unknown_clear_range(m, DESC_ADDR, 0x2000u);
    write_tagged_ptr(m, DESC_ADDR + 32u, FCB_ADDR);
    write_tagged_ptr(m, FCB_ADDR + FCB_FB_PTR, FB_ADDR);
    write_tagged_ptr(m, FB_ADDR + FB_INFDS_PTR, INFDS_ADDR);
    write_tagged_ptr(m, FB_ADDR + FB_UFCB_PTR, UFCB_ADDR);
    write_ebcdic_pad(m, FB_ADDR + FB_FILE_NAME, file_name, 10u);
    m->mem[FB_ADDR + FB_DEV_CLASS] = dev_class;
    m->mem[FB_ADDR + FB_IND_MODE] = ind_mode;
    wr_be16(m->mem + FB_ADDR + FB_MAX_KEY_LEN, max_key_len);
    wr_be16(m->mem + FB_ADDR + FB_INFDS_LEN, 0x0200u);
    wr_be32(m->mem + FB_ADDR + FB_BUF_CAP, buf_cap);

    if (dev_class == 0x04u && ind_mode == 0x02u) {
        write_tagged_ptr(m, UFCB_ADDR + UFCB_INDARA_PTR, INDDS_ADDR);
        memset(m->mem + INDDS_ADDR, 0xF0u, 99u);
    }
    write_ebcdic_pad(m, UFCB_ADDR + UFCB_FILE_NAME, file_name, 10u);
    wr_be16(m->mem + UFCB_ADDR + UFCB_LIB_SEL, 0xFFB8u);
    m->mem[UFCB_ADDR + UFCB_OPEN_OPTS] = 0x80u;
    m->mem[UFCB_ADDR + UFCB_OPEN_OPTS + 1u] = open_mask;
    wr_be16(m->mem + UFCB_ADDR + UFCB_PARMS, 0x0007u);
    wr_be16(m->mem + UFCB_ADDR + UFCB_PARMS + 2u, (uint16_t)n_formats);
    wr_be16(m->mem + UFCB_ADDR + UFCB_PARMS + 4u, (uint16_t)n_formats);
    for (i = 0; i < n_formats; i++) {
        write_ebcdic_pad(m, UFCB_ADDR + 0x0D6u + (uint64_t)i * 23u,
                         formats[i], 10u);
    }
}

/* ------------------------------------------------------------------ */
/* Machine & stub registration helper                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *import_name;
    const char *service_name;
    PpcStubKind kind;
    uint32_t insn_word;
} StubEntrySpec;

static int noop_service_log(void *ctx, const PpcServiceDesc *svc,
                            const PpcStub *stub, const char *program,
                            const char *superseded)
{
    (void)ctx; (void)svc; (void)stub; (void)program; (void)superseded;
    return 0;
}

static int init_test_machine(PpcMachine *m, const StubEntrySpec *specs,
                             size_t n_specs, uint64_t *sites_out)
{
    size_t i;
    char err[256];
    ppc_machine_init(m, IMG_SIZE);
    CHECK(m->mem != NULL, "ppc_machine_init OOM");
    memset(m->mem, 0, IMG_SIZE);
    ppc_mem_unknown_clear_range(m, 0, IMG_SIZE);
    snprintf(m->program_name, sizeof(m->program_name), "ABITEST");
    m->no_recording = 1;
    m->service_log = noop_service_log;
    m->db_buffer_base = ARENA_BASE;
    m->db_buffer_arena_size = ARENA_LIMIT - ARENA_BASE;
    m->db_buffer_used = 0;
    m->db_buffer_prepared = 1;
    m->stubs = calloc(n_specs ? n_specs : 1u, sizeof(PpcStub));
    CHECK(m->stubs != NULL, "stubs alloc OOM");
    m->n_stubs = n_specs;
    for (i = 0; i < n_specs; i++) {
        uint64_t site = SITE_BASE + (uint64_t)i * SITE_STRIDE;
        sites_out[i] = site;
        m->stubs[i].site = site;
        m->stubs[i].kind = specs[i].kind;
        if (specs[i].import_name != NULL) {
            snprintf(m->stubs[i].name, sizeof(m->stubs[i].name), "%s",
                     specs[i].import_name);
            snprintf(m->stubs[i].label, sizeof(m->stubs[i].label), "%s",
                     specs[i].import_name);
        }
        wr_be32(m->mem + site, specs[i].insn_word ? specs[i].insn_word
                                                  : 0x4E800020u);
    }
    for (i = 0; i < n_specs; i++) {
        if (specs[i].service_name != NULL) {
            int rc = ppc_service_enable(m, specs[i].service_name, NULL, 0,
                                        err, sizeof(err));
            CHECK(rc == 0, "enable service %s failed: %s",
                  specs[i].service_name, err);
        }
    }
    return 0;
}

static int invoke_site(PpcMachine *m, uint64_t site)
{
    m->pc = site;
    m->lr = LR_RET;
    m->stop_kind = 0;
    m->stop_msg[0] = '\0';
    if (setjmp(m->jump) != 0) {
        return m->stop_kind ? m->stop_kind : 1;
    }
    ppc_step(m);
    return 0;
}

/* ------------------------------------------------------------------ */
/* In-memory IbmiStore job-file callbacks (zero disk I/O)             */
/* ------------------------------------------------------------------ */

static int mem_map_status(IbmiStoreStatus st)
{
    switch (st) {
    case IBMI_STORE_OK:            return PPC_JOB_STORE_OK;
    case IBMI_STORE_EOF:           return PPC_JOB_STORE_EOF;
    case IBMI_STORE_BOF:           return PPC_JOB_STORE_BOF;
    case IBMI_STORE_NOT_FOUND:     return PPC_JOB_STORE_NOT_FOUND;
    case IBMI_STORE_DUPLICATE_KEY: return PPC_JOB_STORE_DUPLICATE_KEY;
    default:                       return -1;
    }
}

static int mem_rewind(void *s) { return mem_map_status(ibmi_store_rewind((IbmiStore *)s)); }
static int mem_setgt_high(void *s) { return mem_map_status(ibmi_store_setgt_high((IbmiStore *)s)); }
static int mem_setll(void *s, const uint8_t *k, size_t n) { return mem_map_status(ibmi_store_setll((IbmiStore *)s, k, n)); }
static int mem_setgt(void *s, const uint8_t *k, size_t n) { return mem_map_status(ibmi_store_setgt((IbmiStore *)s, k, n)); }
static int mem_read(void *s, uint8_t *b, size_t n, uint64_t *ord) { return mem_map_status(ibmi_store_read((IbmiStore *)s, b, n, ord)); }
static int mem_readp(void *s, uint8_t *b, size_t n, uint64_t *ord) { return mem_map_status(ibmi_store_readp((IbmiStore *)s, b, n, ord)); }
static int mem_reade(void *s, const uint8_t *k, size_t kn, uint8_t *b, size_t bn, uint64_t *ord) { return mem_map_status(ibmi_store_reade((IbmiStore *)s, k, kn, b, bn, ord)); }
static int mem_readpe(void *s, const uint8_t *k, size_t kn, uint8_t *b, size_t bn, uint64_t *ord) { return mem_map_status(ibmi_store_readpe((IbmiStore *)s, k, kn, b, bn, ord)); }
static int mem_chain(void *s, const uint8_t *k, size_t kn, uint8_t *b, size_t bn, uint64_t *ord) { return mem_map_status(ibmi_store_chain((IbmiStore *)s, k, kn, b, bn, ord)); }
static int mem_write(void *s, const uint8_t *b, size_t n) { return mem_map_status(ibmi_store_write((IbmiStore *)s, b, n, NULL)); }
static int mem_update(void *s, const uint8_t *b, size_t n) { return mem_map_status(ibmi_store_update((IbmiStore *)s, b, n)); }
static int mem_delete(void *s) { return mem_map_status(ibmi_store_delete((IbmiStore *)s)); }
static int mem_unlock(void *s) { return mem_map_status(ibmi_store_unlock((IbmiStore *)s)); }
static void mem_close(void *s) { (void)ibmi_store_close((IbmiStore *)s); }

static int attach_mem_db_file(PpcMachine *m, const char *name, const char *fmt)
{
    IbmiStoreLayout layout;
    IbmiStore *store = NULL;
    PpcJobFile *jf;
    char err[256];

    memset(&layout, 0, sizeof(layout));
    snprintf(layout.name, sizeof(layout.name), "%s", name);
    snprintf(layout.format, sizeof(layout.format), "%s", fmt);
    layout.record_length = TEST_REC_LEN;
    layout.unique = 1;
    layout.field_count = 2;
    snprintf(layout.fields[0].name, sizeof(layout.fields[0].name), "RECKEY");
    layout.fields[0].type = IBMI_FIELD_PACKED;
    layout.fields[0].offset = 0;
    layout.fields[0].length = TEST_KEY_LEN;
    layout.fields[0].digits = 6;
    snprintf(layout.fields[1].name, sizeof(layout.fields[1].name), "RECPAY");
    layout.fields[1].type = IBMI_FIELD_CHAR;
    layout.fields[1].offset = TEST_KEY_LEN;
    layout.fields[1].length = TEST_REC_LEN - TEST_KEY_LEN;
    layout.key_count = 1;
    layout.keys[0].field_index = 0;

    CHECK(ibmi_store_open_memory(&layout, NULL, NULL, 0, IBMI_STORE_UPDATE,
                                 &store, err, sizeof(err)) == IBMI_STORE_OK,
          "open_memory failed: %s", err);
    jf = &m->job_files[m->n_job_files++];
    memset(jf, 0, sizeof(*jf));
    jf->kind = PPC_FILE_DISK;
    snprintf(jf->name, sizeof(jf->name), "%s", name);
    snprintf(jf->library, sizeof(jf->library), "TESTLIB");
    snprintf(jf->format, sizeof(jf->format), "%s", fmt);
    jf->record_length = TEST_REC_LEN;
    jf->unique = 1;
    jf->key_count = 1;
    snprintf(jf->keys[0].name, sizeof(jf->keys[0].name), "RECKEY");
    jf->keys[0].length = TEST_KEY_LEN;
    jf->keys[0].ascending = 1;
    jf->store = store;
    jf->close = mem_close;
    jf->rewind = mem_rewind;
    jf->setgt_high = mem_setgt_high;
    jf->setll = mem_setll;
    jf->setgt = mem_setgt;
    jf->read = mem_read;
    jf->readp = mem_readp;
    jf->reade = mem_reade;
    jf->readpe = mem_readpe;
    jf->chain = mem_chain;
    jf->write_record = mem_write;
    jf->update_record = mem_update;
    jf->delete_record = mem_delete;
    jf->unlock_record = mem_unlock;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Suite 1: Data-Driven DB ABI Contract Table                         */
/* ------------------------------------------------------------------ */

typedef enum {
    DB_STUB_OPEN = 0,
    DB_STUB_WRITE,
    DB_STUB_CHAIN,
    DB_STUB_UPDATE,
    DB_STUB_UNLOCK,
    DB_STUB_SETLL,
    DB_STUB_READP,
    DB_STUB_READE,
    DB_STUB_DELETE,
    DB_STUB_FEOD,
    DB_STUB_CLOSE,
    DB_STUB_COUNT
} DbStubIdx;

static const StubEntrySpec db_stub_specs[DB_STUB_COUNT] = {
    [DB_STUB_OPEN]   = {"_QRNX_OPEN",      "db-open",       PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_WRITE]  = {"_QRNX_DB_WRITE",  "db-write",      PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_CHAIN]  = {"_QRNX_DB_CHAIN",  "db-chain",      PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_UPDATE] = {"_QRNX_DB_UPDATE", "db-update",     PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_UNLOCK] = {"_QRNX_DB_UNLOCK", "db-unlock",     PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_SETLL]  = {"_QRNX_DB_SETLL",  "db-setgt-high", PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_READP]  = {"_QRNX_DB_READP",  "db-readp",      PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_READE]  = {"_QRNX_DB_READE",  "db-reade",      PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_DELETE] = {"_QRNX_DB_DELETE", "db-delete",     PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_FEOD]   = {"_QRNX_FEOD",      "db-feod",       PPC_STUB_RECORDING_CALL, 0},
    [DB_STUB_CLOSE]  = {"_QRNX_CLOSE",     "db-close",      PPC_STUB_RECORDING_CALL, 0},
};

typedef enum {
    ABI_DB_OPEN,
    ABI_DB_WRITE,
    ABI_DB_CHAIN,
    ABI_DB_UPDATE,
    ABI_DB_UNLOCK,
    ABI_DB_SETGT_KEY,
    ABI_DB_SETGT_HIVAL,
    ABI_DB_READP,
    ABI_DB_READPE,
    ABI_DB_DELETE_KEYED,
    ABI_DB_DELETE_UNKEYED,
    ABI_DB_FEOD,
    ABI_DB_CLOSE
} AbiDbOp;

typedef struct {
    const char *label;
    AbiDbOp op;
    int key;
    const char *payload;      /* write/update input, or expected read output */
    uint32_t want_status;
    int want_flag;            /* -1 = don't check; else expected FOUND/EOF byte */
    int want_trap;            /* 1 = expect fail-closed trap */
} DbTestStep;

static const DbTestStep db_contract_steps[] = {
    {"open",             ABI_DB_OPEN,           0,  NULL,         0u,    0xF1, 0},
    {"write-10",         ABI_DB_WRITE,         10,  "ALPHA",      0u,    -1,   0},
    {"write-20",         ABI_DB_WRITE,         20,  "BRAVO",      0u,    -1,   0},
    {"write-30",         ABI_DB_WRITE,         30,  "CHARLIE",    0u,    -1,   0},
    {"write-dup-20",     ABI_DB_WRITE,         20,  "DUPROW",     1021u, -1,   0},
    {"chain-hit-20",     ABI_DB_CHAIN,         20,  "BRAVO",      0u,    0xF1, 0},
    {"chain-miss-99",    ABI_DB_CHAIN,         99,  NULL,         12u,   0xF0, 0},
    {"chain-for-upd-20", ABI_DB_CHAIN,         20,  "BRAVO",      0u,    0xF1, 0},
    {"update-20",        ABI_DB_UPDATE,        20,  "BRAVO_UPD",  0u,    -1,   0},
    {"verify-upd-20",    ABI_DB_CHAIN,         20,  "BRAVO_UPD",  0u,    0xF1, 0},
    {"unlock-20",        ABI_DB_UNLOCK,         0,  NULL,         0u,    -1,   0},
    {"upd-after-unlock", ABI_DB_UPDATE,        20,  "SHOULDFAIL", 0u,    -1,   1},
    {"setgt-key-25",     ABI_DB_SETGT_KEY,     25,  NULL,         0u,    -1,   0},
    {"readpe-20-hit",    ABI_DB_READPE,        20,  "BRAVO_UPD",  0u,    0xF0, 0},
    {"readpe-20-eof",    ABI_DB_READPE,        20,  NULL,         0u,    0xF1, 0},
    {"setgt-hival",      ABI_DB_SETGT_HIVAL,    0,  NULL,         0u,    -1,   0},
    {"readp-30",         ABI_DB_READP,          0,  "CHARLIE",    0u,    0xF0, 0},
    {"readp-20",         ABI_DB_READP,          0,  "BRAVO_UPD",  0u,    0xF0, 0},
    {"readp-10",         ABI_DB_READP,          0,  "ALPHA",      0u,    0xF0, 0},
    {"readp-bof",        ABI_DB_READP,          0,  NULL,         0u,    0xF1, 0},
    {"del-keyed-10",     ABI_DB_DELETE_KEYED,  10,  NULL,         0u,    -1,   0},
    {"del-keyed-miss",   ABI_DB_DELETE_KEYED,  10,  NULL,         12u,   -1,   0},
    {"chain-for-del-30", ABI_DB_CHAIN,         30,  "CHARLIE",    0u,    0xF1, 0},
    {"del-unkeyed-30",   ABI_DB_DELETE_UNKEYED, 0,  NULL,         0u,    -1,   0},
    {"chain-gone-30",    ABI_DB_CHAIN,         30,  NULL,         12u,   0xF0, 0},
    {"feod",             ABI_DB_FEOD,           0,  NULL,         0u,    -1,   0},
    {"close",            ABI_DB_CLOSE,          0,  NULL,         0u,    0xF0, 0},
};

static int exec_db_step(PpcMachine *m, const uint64_t *sites,
                        const DbTestStep *st)
{
    uint64_t site = 0;
    uint8_t rec[TEST_REC_LEN];
    int rc;

    memset(m->mem + DESC_ADDR + 48u, 0, 48u);
    ppc_mem_unknown_clear_range(m, DESC_ADDR + 48u, 48u);
    m->gpr[3] = DESC_ADDR;
    m->gpr[4] = 0;
    m->gpr[5] = 0;
    m->gpr[6] = 0;
    m->partial[3] = m->partial[4] = m->partial[5] = m->partial[6] = 0;

    switch (st->op) {
    case ABI_DB_OPEN:
        site = sites[DB_STUB_OPEN];
        break;
    case ABI_DB_WRITE: {
        uint64_t out_buf = read_buf_ptr(m, FB_OUT_BUF_PTR);
        make_record(st->key, st->payload, rec);
        memcpy(m->mem + out_buf, rec, TEST_REC_LEN);
        ppc_mem_unknown_clear_range(m, out_buf, TEST_REC_LEN);
        write_ebcdic_pad(m, FMT_ADDR, "TESTFMT", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        site = sites[DB_STUB_WRITE];
        break;
    }
    case ABI_DB_CHAIN:
        encode_packed6(st->key, m->mem + KEY_ADDR);
        ppc_mem_unknown_clear_range(m, KEY_ADDR, TEST_KEY_LEN);
        write_tagged_ptr(m, DESC_ADDR + 64u, KEY_ADDR);
        m->gpr[4] = TEST_KEY_LEN;
        m->gpr[5] = 1;
        m->gpr[6] = 240;
        site = sites[DB_STUB_CHAIN];
        break;
    case ABI_DB_UPDATE: {
        uint64_t in_buf = read_buf_ptr(m, FB_IN_BUF_PTR);
        make_record(st->key, st->payload, rec);
        memcpy(m->mem + in_buf, rec, TEST_REC_LEN);
        ppc_mem_unknown_clear_range(m, in_buf, TEST_REC_LEN);
        write_ebcdic_pad(m, FMT_ADDR, "TESTFMT", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        site = sites[DB_STUB_UPDATE];
        break;
    }
    case ABI_DB_UNLOCK:
        site = sites[DB_STUB_UNLOCK];
        break;
    case ABI_DB_SETGT_KEY:
        encode_packed6(st->key, m->mem + KEY_ADDR);
        ppc_mem_unknown_clear_range(m, KEY_ADDR, TEST_KEY_LEN);
        write_tagged_ptr(m, DESC_ADDR + 64u, KEY_ADDR);
        m->gpr[4] = TEST_KEY_LEN;
        m->gpr[5] = 0; /* 0-based key count (1 key field), matching ILE RPG ABI */
        m->gpr[6] = 240;
        site = sites[DB_STUB_SETLL];
        break;
    case ABI_DB_SETGT_HIVAL:
        memset(m->mem + KEY_ADDR, 0xFFu, TEST_KEY_LEN);
        ppc_mem_unknown_clear_range(m, KEY_ADDR, TEST_KEY_LEN);
        write_tagged_ptr(m, DESC_ADDR + 64u, KEY_ADDR);
        m->gpr[4] = TEST_KEY_LEN;
        m->gpr[5] = 0;
        m->gpr[6] = 240;
        site = sites[DB_STUB_SETLL];
        break;
    case ABI_DB_READP:
        m->gpr[4] = 0;
        m->gpr[5] = 0;
        m->gpr[6] = 240;
        site = sites[DB_STUB_READP];
        break;
    case ABI_DB_READPE:
        encode_packed6(st->key, m->mem + KEY_ADDR);
        ppc_mem_unknown_clear_range(m, KEY_ADDR, TEST_KEY_LEN);
        write_tagged_ptr(m, DESC_ADDR + 64u, KEY_ADDR);
        m->gpr[4] = TEST_KEY_LEN;
        m->gpr[5] = 1;
        m->gpr[6] = 240;
        site = sites[DB_STUB_READE];
        break;
    case ABI_DB_DELETE_KEYED:
        write_ebcdic_pad(m, FMT_ADDR, "TESTFMT", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        encode_packed6(st->key, m->mem + KEY_ADDR);
        ppc_mem_unknown_clear_range(m, KEY_ADDR, TEST_KEY_LEN);
        write_tagged_ptr(m, DESC_ADDR + 64u, KEY_ADDR);
        m->gpr[4] = TEST_KEY_LEN;
        m->gpr[5] = 1;
        site = sites[DB_STUB_DELETE];
        break;
    case ABI_DB_DELETE_UNKEYED:
        write_ebcdic_pad(m, FMT_ADDR, "TESTFMT", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        m->gpr[4] = 0;
        m->gpr[5] = 0;
        site = sites[DB_STUB_DELETE];
        break;
    case ABI_DB_FEOD:
        site = sites[DB_STUB_FEOD];
        break;
    case ABI_DB_CLOSE:
        site = sites[DB_STUB_CLOSE];
        break;
    }

    rc = invoke_site(m, site);
    if (st->want_trap) {
        CHECK(rc != 0, "db[%s]: expected fail-closed trap, got ok", st->label);
        return 0;
    }
    CHECK(rc == 0, "db[%s]: unexpected stop: %s", st->label, m->stop_msg);
    CHECK(rd_be32(m->mem + FCB_ADDR + FCB_STATUS) == st->want_status,
          "db[%s]: status=%u want=%u", st->label,
          rd_be32(m->mem + FCB_ADDR + FCB_STATUS), st->want_status);

    if (st->op == ABI_DB_OPEN) {
        uint64_t in_b = read_buf_ptr(m, FB_IN_BUF_PTR);
        uint64_t out_b = read_buf_ptr(m, FB_OUT_BUF_PTR);
        CHECK(in_b != 0 && out_b != 0 && in_b != out_b,
              "db[open]: in_buf/out_buf must be distinct for writable file");
        CHECK(m->mem[FB_ADDR + FB_OPEN_GATE] == (uint8_t)st->want_flag,
              "db[open]: OPEN gate mismatch");
    } else if (st->op == ABI_DB_CLOSE) {
        CHECK(m->mem[FB_ADDR + FB_OPEN_GATE] == (uint8_t)st->want_flag,
              "db[close]: OPEN gate mismatch");
    } else if (st->op == ABI_DB_CHAIN) {
        CHECK(m->mem[FB_ADDR + FB_FOUND] == (uint8_t)st->want_flag,
              "db[%s]: FOUND=0x%02x want=0x%02x", st->label,
              m->mem[FB_ADDR + FB_FOUND], st->want_flag);
        if (st->payload != NULL) {
            uint64_t in_b = read_buf_ptr(m, FB_IN_BUF_PTR);
            CHECK(payload_equals_ascii(m->mem + in_b + TEST_KEY_LEN,
                                       TEST_REC_LEN - TEST_KEY_LEN, st->payload),
                  "db[%s]: payload mismatch", st->label);
        }
    } else if (st->op == ABI_DB_READP || st->op == ABI_DB_READPE) {
        CHECK(m->mem[FB_ADDR + FB_EOF_GATE] == (uint8_t)st->want_flag,
              "db[%s]: EOF=0x%02x want=0x%02x", st->label,
              m->mem[FB_ADDR + FB_EOF_GATE], st->want_flag);
        if (st->payload != NULL) {
            uint64_t in_b = read_buf_ptr(m, FB_IN_BUF_PTR);
            CHECK(payload_equals_ascii(m->mem + in_b + TEST_KEY_LEN,
                                       TEST_REC_LEN - TEST_KEY_LEN, st->payload),
                  "db[%s]: payload mismatch", st->label);
        }
    }
    return 0;
}

static int run_db_contract_suite(void)
{
    PpcMachine m;
    uint64_t sites[DB_STUB_COUNT];
    const char *fmts[1] = {"TESTFMT"};
    size_t i;

    if (init_test_machine(&m, db_stub_specs, DB_STUB_COUNT, sites) != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    if (attach_mem_db_file(&m, "TESTPF", "TESTFMT") != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    build_guest_fcb(&m, "TESTPF", 0x00u, 0x00u, TEST_KEY_LEN, TEST_REC_LEN,
                    0x3Cu, fmts, 1u);

    for (i = 0; i < sizeof(db_contract_steps) / sizeof(db_contract_steps[0]); i++) {
        if (exec_db_step(&m, sites, &db_contract_steps[i]) != 0) {
            ppc_machine_free(&m);
            return -1;
        }
    }
    ppc_machine_free(&m);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Suite 2: Data-Driven Subfile / Workstation ABI Contract Table      */
/* ------------------------------------------------------------------ */

typedef enum {
    WS_STUB_OPEN = 0,
    WS_STUB_WRITE,
    WS_STUB_EXFMT,
    WS_STUB_CHAIN,
    WS_STUB_UPDATE,
    WS_STUB_READC,
    WS_STUB_CLOSE,
    WS_STUB_COUNT
} WsStubIdx;

static const StubEntrySpec ws_stub_specs[WS_STUB_COUNT] = {
    [WS_STUB_OPEN]   = {"_QRNX_OPEN",      "db-open",   PPC_STUB_RECORDING_CALL, 0},
    [WS_STUB_WRITE]  = {"_QRNX_WS_WRITE",  "ws-write",  PPC_STUB_RECORDING_CALL, 0},
    [WS_STUB_EXFMT]  = {"_QRNX_WS_EXFMT",  "ws-exfmt",  PPC_STUB_RECORDING_CALL, 0},
    [WS_STUB_CHAIN]  = {"_QRNX_WS_CHAIN",  "ws-chain",  PPC_STUB_RECORDING_CALL, 0},
    [WS_STUB_UPDATE] = {"_QRNX_WS_UPDATE", "ws-update", PPC_STUB_RECORDING_CALL, 0},
    [WS_STUB_READC]  = {"_QRNX_WS_READC",  "ws-readc",  PPC_STUB_RECORDING_CALL, 0},
    [WS_STUB_CLOSE]  = {"_QRNX_CLOSE",     "db-close",  PPC_STUB_RECORDING_CALL, 0},
};

typedef struct {
    const char *aids[8];
    size_t count;
} MemAidScript;

static void sync_in_inds(IbmiDspSession *s, const uint8_t *indds)
{
    unsigned n;
    if (indds == NULL) return;
    for (n = 1; n <= 99u; n++) {
        ibmi_dsp_set_indicator(s, n, indds[n - 1u] == 0xF1u ? 1 : 0);
    }
}

static void sync_out_inds(const IbmiDspSession *s, uint8_t *indds)
{
    unsigned n;
    if (indds == NULL) return;
    for (n = 1; n <= 99u; n++) {
        indds[n - 1u] = ibmi_dsp_indicator(s, n) ? 0xF1u : 0xF0u;
    }
}

static int ws_write_cb(void *sess, void *script, size_t *cursor,
                       const char *fmt, const uint8_t *indds,
                       const uint8_t *out_buf, size_t out_len,
                       char *err, size_t err_size)
{
    IbmiDspSession *s = (IbmiDspSession *)sess;
    size_t flen = ibmi_dsp_buffer_length(s, fmt);
    (void)script; (void)cursor;
    sync_in_inds(s, indds);
    if (flen > 0 && out_buf != NULL && out_len >= flen) {
        if (ibmi_dsp_set_buffer(s, fmt, out_buf, flen, err, err_size) != IBMI_DSP_OK) {
            return -1;
        }
    }
    return ibmi_dsp_write(s, fmt, 0u, err, err_size) == IBMI_DSP_OK ? 0 : -1;
}

static int ws_write_rrn_cb(void *sess, void *script, size_t *cursor,
                           const char *fmt, uint16_t rrn,
                           const uint8_t *indds,
                           const uint8_t *out_buf, size_t out_len,
                           char *err, size_t err_size)
{
    IbmiDspSession *s = (IbmiDspSession *)sess;
    size_t flen = ibmi_dsp_buffer_length(s, fmt);
    (void)script; (void)cursor;
    sync_in_inds(s, indds);
    if (flen > 0 && out_buf != NULL && out_len >= flen) {
        if (ibmi_dsp_set_buffer(s, fmt, out_buf, flen, err, err_size) != IBMI_DSP_OK) {
            return -1;
        }
    }
    return ibmi_dsp_write(s, fmt, rrn, err, err_size) == IBMI_DSP_OK ? 0 : -1;
}

static int ws_exfmt_cb(void *sess, void *script_ptr, size_t *cursor,
                       const char *fmt, const uint8_t *indds,
                       const uint8_t *out_buf, size_t out_len,
                       uint8_t *out_aid, uint8_t *out_indds,
                       uint8_t *in_buf, size_t in_cap,
                       int *out_ka_ky_idx,
                       char *err, size_t err_size)
{
    IbmiDspSession *s = (IbmiDspSession *)sess;
    const MemAidScript *sc = (const MemAidScript *)script_ptr;
    const char *aid_name = "Enter";
    size_t flen = ibmi_dsp_buffer_length(s, fmt);
    sync_in_inds(s, indds);
    if (flen > 0 && out_buf != NULL && out_len >= flen) {
        if (ibmi_dsp_set_buffer(s, fmt, out_buf, flen, err, err_size) != IBMI_DSP_OK) {
            return -1;
        }
    }
    if (sc != NULL && *cursor < sc->count) {
        aid_name = sc->aids[(*cursor)++];
    }
    if (ibmi_dsp_exfmt(s, fmt, aid_name, err, err_size) != IBMI_DSP_OK) {
        return -1;
    }
    if (out_aid != NULL) *out_aid = ibmi_dsp_aid(s);
    sync_out_inds(s, out_indds);
    if (in_buf != NULL && in_cap > 0) {
        (void)ibmi_dsp_copy_input_buffer(s, fmt, in_buf, in_cap);
    }
    if (out_ka_ky_idx != NULL) *out_ka_ky_idx = -1;
    return 0;
}

static int ws_readc_cb(void *sess, const char *fmt,
                       uint16_t *out_rrn, uint8_t *out_indds,
                       uint8_t *in_buf, size_t in_cap,
                       char *err, size_t err_size)
{
    IbmiDspSession *s = (IbmiDspSession *)sess;
    int st = ibmi_dsp_readc(s, fmt, out_rrn, err, err_size);
    if (st == IBMI_DSP_EOF) return PPC_JOB_DSP_EOF;
    if (st != IBMI_DSP_OK) return -1;
    sync_out_inds(s, out_indds);
    if (in_buf != NULL && in_cap > 0) {
        (void)ibmi_dsp_copy_input_buffer(s, fmt, in_buf, in_cap);
    }
    return PPC_JOB_DSP_OK;
}

static int ws_update_rrn_cb(void *sess, const char *fmt, uint16_t rrn,
                            const uint8_t *indds,
                            const uint8_t *out_buf, size_t out_len,
                            char *err, size_t err_size)
{
    IbmiDspSession *s = (IbmiDspSession *)sess;
    size_t flen = ibmi_dsp_buffer_length(s, fmt);
    sync_in_inds(s, indds);
    if (flen > 0 && out_buf != NULL && out_len >= flen) {
        if (ibmi_dsp_set_buffer(s, fmt, out_buf, flen, err, err_size) != IBMI_DSP_OK) {
            return -1;
        }
    }
    return ibmi_dsp_update(s, fmt, rrn, err, err_size) == IBMI_DSP_OK ? 0 : -1;
}

static int ws_chain_rrn_cb(void *sess, const char *fmt, uint16_t rrn,
                           uint8_t *out_indds, uint8_t *in_buf, size_t in_cap,
                           char *err, size_t err_size)
{
    IbmiDspSession *s = (IbmiDspSession *)sess;
    int st = ibmi_dsp_chain(s, fmt, rrn, err, err_size);
    if (st == IBMI_DSP_EOF) return PPC_JOB_DSP_EOF;
    if (st != IBMI_DSP_OK) return -1;
    sync_out_inds(s, out_indds);
    if (in_buf != NULL && in_cap > 0) {
        (void)ibmi_dsp_copy_input_buffer(s, fmt, in_buf, in_cap);
    }
    return PPC_JOB_DSP_OK;
}

static uint16_t ws_lrrn_cb(void *sess, const char *fmt)
{
    return ibmi_dsp_lowest_rrn((const IbmiDspSession *)sess, fmt);
}

static void ws_dspf_free_cb(void *p)
{
    IbmiDspFile *df = (IbmiDspFile *)p;
    if (df != NULL) {
        ibmi_dsp_file_clear(df);
        free(df);
    }
}
static void ws_sess_free_cb(void *p) { ibmi_dsp_session_destroy((IbmiDspSession *)p); }
static void ws_script_free_cb(void *p) { free(p); }

static int attach_synthetic_dspf(PpcMachine *m, const char *name,
                                 int with_page_inds,
                                 const char *const *aids, size_t n_aids)
{
    IbmiDspFile *df = calloc(1, sizeof(*df));
    IbmiDspSession *sess = NULL;
    MemAidScript *script = calloc(1, sizeof(*script));
    IbmiDspFormat *sfl, *ctl;
    PpcJobFile *jf;
    char err[256];
    size_t i;

    CHECK(df != NULL && script != NULL, "dspf alloc OOM");
    for (i = 0; i < n_aids && i < 8u; i++) {
        script->aids[script->count++] = aids[i];
    }
    snprintf(df->name, sizeof(df->name), "%s", name);
    df->rows = 24;
    df->cols = 80;
    df->indara = 1;
    df->format_count = 2;

    /* Format 0: SFL01 (1B OPT + 9B TEXT) */
    sfl = &df->formats[0];
    snprintf(sfl->name, sizeof(sfl->name), "SFL01");
    sfl->is_sfl = 1;
    snprintf(sfl->sflctl_name, sizeof(sfl->sflctl_name), "CTL01");
    sfl->buffer_length = SFL_REC_LEN;
    sfl->field_count = 2;
    snprintf(sfl->fields[0].name, sizeof(sfl->fields[0].name), "OPT");
    sfl->fields[0].usage = IBMI_DSP_USAGE_BOTH;
    sfl->fields[0].entry_kind = IBMI_DSP_ENTRY_FIELD;
    sfl->fields[0].row = 5; sfl->fields[0].col = 2;
    sfl->fields[0].length = 1; sfl->fields[0].buffer_length = 1; sfl->fields[0].buffer_offset = 0;
    sfl->fields[0].type = 'A'; sfl->fields[0].buffer_type = 'A';
    snprintf(sfl->fields[1].name, sizeof(sfl->fields[1].name), "TEXT");
    sfl->fields[1].usage = IBMI_DSP_USAGE_OUTPUT;
    sfl->fields[1].entry_kind = IBMI_DSP_ENTRY_FIELD;
    sfl->fields[1].row = 5; sfl->fields[1].col = 5;
    sfl->fields[1].length = 9; sfl->fields[1].buffer_length = 9; sfl->fields[1].buffer_offset = 1;
    sfl->fields[1].type = 'A'; sfl->fields[1].buffer_type = 'A';
    sfl->effect_count = 1;
    sfl->effects[0].kind = IBMI_DSP_EFFECT_SFLNXTCHG;
    sfl->effects[0].field_index = -1;
    sfl->effects[0].condition.count = 1;
    sfl->effects[0].condition.indicators[0].number = 55;

    /* Format 1: CTL01 controlling SFL01, SFLPAG(2) SFLSIZ(10) */
    ctl = &df->formats[1];
    snprintf(ctl->name, sizeof(ctl->name), "CTL01");
    ctl->is_sflctl = 1;
    snprintf(ctl->sfl_name, sizeof(ctl->sfl_name), "SFL01");
    ctl->sflsiz = 10;
    ctl->sflpag = 2;
    ctl->effect_count = 3;
    ctl->effects[0].kind = IBMI_DSP_EFFECT_SFLCLR;
    ctl->effects[0].field_index = -1;
    ctl->effects[0].condition.count = 1;
    ctl->effects[0].condition.indicators[0].number = 50;
    ctl->effects[1].kind = IBMI_DSP_EFFECT_SFLDSP;
    ctl->effects[1].field_index = -1;
    ctl->effects[1].condition.count = 1;
    ctl->effects[1].condition.indicators[0].number = 51;
    ctl->effects[2].kind = IBMI_DSP_EFFECT_SFLDSPCTL;
    ctl->effects[2].field_index = -1;
    ctl->effects[2].condition.count = 1;
    ctl->effects[2].condition.indicators[0].number = 52;
    if (with_page_inds) {
        ctl->effects[ctl->effect_count].kind = IBMI_DSP_EFFECT_PAGEDOWN;
        ctl->effects[ctl->effect_count].field_index = -1;
        ctl->effects[ctl->effect_count].response_indicator = 25;
        ctl->effect_count++;
        ctl->effects[ctl->effect_count].kind = IBMI_DSP_EFFECT_PAGEUP;
        ctl->effects[ctl->effect_count].field_index = -1;
        ctl->effects[ctl->effect_count].response_indicator = 26;
        ctl->effect_count++;
    }

    sess = ibmi_dsp_session_create(df, err, sizeof(err));
    if (sess == NULL) {
        ws_dspf_free_cb(df);
        free(script);
        CHECK(0, "session_create failed: %s", err);
    }

    jf = &m->job_files[m->n_job_files++];
    memset(jf, 0, sizeof(*jf));
    jf->kind = PPC_FILE_DSPF;
    snprintf(jf->name, sizeof(jf->name), "%s", name);
    jf->indara = 1;
    jf->dspf_format_count = 2;
    snprintf(jf->dspf_formats[0], sizeof(jf->dspf_formats[0]), "SFL01");
    snprintf(jf->dspf_formats[1], sizeof(jf->dspf_formats[1]), "CTL01");
    jf->dspf_max_format_len = SFL_REC_LEN;
    jf->store = df;
    jf->close = ws_dspf_free_cb;
    jf->dsp_session = sess;
    jf->dsp_session_close = ws_sess_free_cb;
    jf->dsp_script = script;
    jf->dsp_script_close = ws_script_free_cb;
    jf->dsp_write = ws_write_cb;
    jf->dsp_write_rrn = ws_write_rrn_cb;
    jf->dsp_exfmt = ws_exfmt_cb;
    jf->dsp_readc = ws_readc_cb;
    jf->dsp_update_rrn = ws_update_rrn_cb;
    jf->dsp_chain_rrn = ws_chain_rrn_cb;
    jf->dsp_lowest_rrn = ws_lrrn_cb;
    return 0;
}

typedef enum {
    ABI_WS_OPEN,
    ABI_WS_SFLCLR,
    ABI_WS_WRITE_SFL,
    ABI_WS_EXFMT,
    ABI_WS_CHAIN,
    ABI_WS_UPDATE,
    ABI_WS_READC,
    ABI_WS_CLOSE
} AbiWsOp;

typedef struct {
    const char *label;
    AbiWsOp op;
    uint32_t rrn;
    int ind_set;        /* 0 = none; >0 = set INxx=1 before call */
    const char *text;   /* SFL payload input or expected output */
    uint32_t want_status;
    uint8_t want_aid;   /* EXFMT expected AID */
    uint16_t want_lrrn; /* EXFMT expected LRRN (0 = don't check) */
    int want_ind;       /* EXFMT expected response indicator == 1 (0 = none) */
    int want_flag;      /* CHAIN FOUND or READC WS_EOF (-1 = don't check) */
    int want_trap;
} WsTestStep;

static const WsTestStep ws_prog_page_steps[] = {
    {"open",          ABI_WS_OPEN,      0,  0, NULL,         0u, 0,     0, 0,  -1,   0},
    {"sflclr",        ABI_WS_SFLCLR,    0, 50, NULL,         0u, 0,     0, 0,  -1,   0},
    {"write-r1",      ABI_WS_WRITE_SFL, 1,  0, " ROW_ONE  ", 0u, 0,     0, 0,  -1,   0},
    {"write-r2",      ABI_WS_WRITE_SFL, 2,  0, " ROW_TWO  ", 0u, 0,     0, 0,  -1,   0},
    {"write-r3",      ABI_WS_WRITE_SFL, 3,  0, " ROW_THREE", 0u, 0,     0, 0,  -1,   0},
    {"write-r4",      ABI_WS_WRITE_SFL, 4,  0, " ROW_FOUR ", 0u, 0,     0, 0,  -1,   0},
    {"exfmt-pgdn",    ABI_WS_EXFMT,     0,  0, NULL,         0u, 0xF5u, 1, 25, -1,   0},
    {"exfmt-pgup",    ABI_WS_EXFMT,     0,  0, NULL,         0u, 0xF4u, 1, 26, -1,   0},
    {"chain-r2-hit",  ABI_WS_CHAIN,     2,  0, " ROW_TWO  ", 0u, 0,     0, 0,  0xF1, 0},
    {"chain-r99-ms",  ABI_WS_CHAIN,    99,  0, NULL,        12u, 0,     0, 0,  0xF0, 0},
    {"chain-r0-miss", ABI_WS_CHAIN,     0,  0, NULL,        12u, 0,     0, 0,  0xF0, 0},
    {"chain-hi-miss", ABI_WS_CHAIN, 70000,  0, NULL,        12u, 0,     0, 0,  0xF0, 0},
    {"chain-unk-trp", ABI_WS_CHAIN,     1,  0, NULL,         0u, 0,     0, 0,  -1,   1},
    {"upd-r2-nxtchg", ABI_WS_UPDATE,    2, 55, "5ROW_TWO_E", 0u, 0,     0, 0,  -1,   0},
    {"readc-hit-r2",  ABI_WS_READC,     2,  0, "5ROW_TWO_E", 0u, 0,     0, 0,  0xF0, 0},
    {"readc-eof",     ABI_WS_READC,     0,  0, NULL,         0u, 0,     0, 0,  0xF1, 0},
    {"close",         ABI_WS_CLOSE,     0,  0, NULL,         0u, 0,     0, 0,  -1,   0},
};

static const WsTestStep ws_loadall_page_steps[] = {
    {"open",          ABI_WS_OPEN,      0,  0, NULL,         0u, 0,     0, 0, -1, 0},
    {"sflclr",        ABI_WS_SFLCLR,    0, 50, NULL,         0u, 0,     0, 0, -1, 0},
    {"write-r1",      ABI_WS_WRITE_SFL, 1,  0, " ITEM_1   ", 0u, 0,     0, 0, -1, 0},
    {"write-r2",      ABI_WS_WRITE_SFL, 2,  0, " ITEM_2   ", 0u, 0,     0, 0, -1, 0},
    {"write-r3",      ABI_WS_WRITE_SFL, 3,  0, " ITEM_3   ", 0u, 0,     0, 0, -1, 0},
    {"write-r4",      ABI_WS_WRITE_SFL, 4,  0, " ITEM_4   ", 0u, 0,     0, 0, -1, 0},
    {"exfmt-pgdn",    ABI_WS_EXFMT,     0,  0, NULL,         0u, 0xF5u, 3, 0, -1, 0},
    {"exfmt-pgup",    ABI_WS_EXFMT,     0,  0, NULL,         0u, 0xF4u, 1, 0, -1, 0},
    {"close",         ABI_WS_CLOSE,     0,  0, NULL,         0u, 0,     0, 0, -1, 0},
};

static int exec_ws_step(PpcMachine *m, const uint64_t *sites,
                        const WsTestStep *st)
{
    uint64_t site = 0;
    int rc;

    memset(m->mem + DESC_ADDR + 48u, 0, 48u);
    ppc_mem_unknown_clear_range(m, DESC_ADDR + 48u, 48u);
    m->gpr[3] = DESC_ADDR;
    m->gpr[4] = 0;
    m->gpr[5] = 0;
    m->gpr[6] = 0;
    m->partial[3] = m->partial[4] = m->partial[5] = m->partial[6] = 0;

    memset(m->mem + INDDS_ADDR, 0xF0u, 99u);
    if (st->op == ABI_WS_EXFMT) {
        m->mem[INDDS_ADDR + 50] = 0xF1u; /* IN51 = SFLDSP */
        m->mem[INDDS_ADDR + 51] = 0xF1u; /* IN52 = SFLDSPCTL */
    }
    if (st->ind_set > 0) {
        m->mem[INDDS_ADDR + (unsigned)(st->ind_set - 1)] = 0xF1u;
    }

    switch (st->op) {
    case ABI_WS_OPEN:
        site = sites[WS_STUB_OPEN];
        break;
    case ABI_WS_SFLCLR:
        m->mem[FB_ADDR + FB_SFL_ACTIVE] = 0xF0u;
        write_ebcdic_pad(m, FMT_ADDR, "CTL01", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        site = sites[WS_STUB_WRITE];
        break;
    case ABI_WS_WRITE_SFL: {
        uint64_t out_b = read_buf_ptr(m, FB_OUT_BUF_PTR);
        write_ebcdic_pad(m, out_b, st->text, SFL_REC_LEN);
        m->mem[FB_ADDR + FB_SFL_ACTIVE] = 0xF1u;
        wr_be32(m->mem + FB_ADDR + FB_SFL_RRN, st->rrn);
        write_ebcdic_pad(m, FMT_ADDR, "SFL01", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        site = sites[WS_STUB_WRITE];
        break;
    }
    case ABI_WS_EXFMT:
        write_ebcdic_pad(m, FMT_ADDR, "CTL01", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        site = sites[WS_STUB_EXFMT];
        break;
    case ABI_WS_CHAIN:
        write_ebcdic_pad(m, FMT_ADDR, "SFL01", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        m->gpr[4] = st->rrn;
        if (st->want_trap) m->partial[4] = 1u;
        site = sites[WS_STUB_CHAIN];
        break;
    case ABI_WS_UPDATE: {
        uint64_t out_b = read_buf_ptr(m, FB_OUT_BUF_PTR);
        write_ebcdic_pad(m, out_b, st->text, SFL_REC_LEN);
        wr_be32(m->mem + FB_ADDR + FB_SFL_RRN, st->rrn);
        write_ebcdic_pad(m, FMT_ADDR, "SFL01", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        site = sites[WS_STUB_UPDATE];
        break;
    }
    case ABI_WS_READC:
        write_ebcdic_pad(m, FMT_ADDR, "SFL01", 10u);
        write_tagged_ptr(m, DESC_ADDR + 48u, FMT_ADDR);
        site = sites[WS_STUB_READC];
        break;
    case ABI_WS_CLOSE:
        site = sites[WS_STUB_CLOSE];
        break;
    }

    rc = invoke_site(m, site);
    if (st->want_trap) {
        CHECK(rc != 0, "ws[%s]: expected trap, got ok", st->label);
        return 0;
    }
    CHECK(rc == 0, "ws[%s]: unexpected stop: %s", st->label, m->stop_msg);
    CHECK(rd_be32(m->mem + FCB_ADDR + FCB_STATUS) == st->want_status,
          "ws[%s]: status=%u want=%u", st->label,
          rd_be32(m->mem + FCB_ADDR + FCB_STATUS), st->want_status);

    if (st->op == ABI_WS_EXFMT) {
        CHECK(m->mem[INFDS_ADDR + INFDS_AID] == st->want_aid,
              "ws[%s]: AID=0x%02x want=0x%02x", st->label,
              m->mem[INFDS_ADDR + INFDS_AID], st->want_aid);
        if (st->want_lrrn != 0) {
            CHECK(rd_be16(m->mem + INFDS_ADDR + INFDS_LRRN) == st->want_lrrn,
                  "ws[%s]: LRRN=%u want=%u", st->label,
                  rd_be16(m->mem + INFDS_ADDR + INFDS_LRRN), st->want_lrrn);
        }
        if (st->want_ind > 0) {
            CHECK(m->mem[INDDS_ADDR + (unsigned)(st->want_ind - 1)] == 0xF1u,
                  "ws[%s]: IN%02d expected '1'", st->label, st->want_ind);
        }
    } else if (st->op == ABI_WS_CHAIN) {
        CHECK(m->mem[FB_ADDR + FB_FOUND] == (uint8_t)st->want_flag,
              "ws[%s]: FOUND=0x%02x want=0x%02x", st->label,
              m->mem[FB_ADDR + FB_FOUND], st->want_flag);
        if (st->text != NULL) {
            uint64_t in_b = read_buf_ptr(m, FB_IN_BUF_PTR);
            CHECK(rd_be32(m->mem + FB_ADDR + FB_SFL_RRN) == st->rrn,
                  "ws[%s]: RRN=%u want=%u", st->label,
                  rd_be32(m->mem + FB_ADDR + FB_SFL_RRN), st->rrn);
            CHECK(payload_equals_ascii(m->mem + in_b, SFL_REC_LEN, st->text),
                  "ws[%s]: SFL payload mismatch", st->label);
        }
    } else if (st->op == ABI_WS_READC) {
        CHECK(m->mem[FB_ADDR + FB_WS_EOF] == (uint8_t)st->want_flag,
              "ws[%s]: WS_EOF=0x%02x want=0x%02x", st->label,
              m->mem[FB_ADDR + FB_WS_EOF], st->want_flag);
        if (st->text != NULL) {
            uint64_t in_b = read_buf_ptr(m, FB_IN_BUF_PTR);
            CHECK(rd_be32(m->mem + FB_ADDR + FB_SFL_RRN) == st->rrn,
                  "ws[%s]: READC RRN=%u want=%u", st->label,
                  rd_be32(m->mem + FB_ADDR + FB_SFL_RRN), st->rrn);
            CHECK(payload_equals_ascii(m->mem + in_b, SFL_REC_LEN, st->text),
                  "ws[%s]: READC payload mismatch", st->label);
        }
    }
    return 0;
}

static int run_ws_contract_suite(void)
{
    static const struct {
        const char *name;
        int with_page_inds;
        const WsTestStep *steps;
        size_t n_steps;
    } modes[] = {
        {"program-controlled-paging", 1, ws_prog_page_steps,
         sizeof(ws_prog_page_steps) / sizeof(ws_prog_page_steps[0])},
        {"load-all-paging",           0, ws_loadall_page_steps,
         sizeof(ws_loadall_page_steps) / sizeof(ws_loadall_page_steps[0])},
    };
    static const char *const page_aids[2] = {"PageDown", "PageUp"};
    const char *fmts[2] = {"SFL01", "CTL01"};
    size_t k, i;

    for (k = 0; k < sizeof(modes) / sizeof(modes[0]); k++) {
        PpcMachine m;
        uint64_t sites[WS_STUB_COUNT];
        if (init_test_machine(&m, ws_stub_specs, WS_STUB_COUNT, sites) != 0) {
            ppc_machine_free(&m);
            return -1;
        }
        if (attach_synthetic_dspf(&m, "TESTDSP", modes[k].with_page_inds,
                                  page_aids, 2u) != 0) {
            ppc_machine_free(&m);
            return -1;
        }
        build_guest_fcb(&m, "TESTDSP", 0x04u, 0x02u, 0u, SFL_REC_LEN, 0x30u,
                        fmts, 2u);
        for (i = 0; i < modes[k].n_steps; i++) {
            if (exec_ws_step(&m, sites, &modes[k].steps[i]) != 0) {
                fprintf(stderr, "  in subfile mode: %s\n", modes[k].name);
                ppc_machine_free(&m);
                return -1;
            }
        }
        ppc_machine_free(&m);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Suite 3: Data-Driven Job Message Queue ABI (QMHSNDPM/RCVPM/RMVPM)  */
/* ------------------------------------------------------------------ */

static int bind_api_identity(PpcMachine *m, const char *api_name,
                             uint64_t sysptr_addr, const char *svc_name)
{
    const IbmiObject *obj = ibmi_object_by_name(api_name, "*PGM");
    char err[256];
    CHECK(obj != NULL, "API %s missing from ibmi_name table", api_name);
    memset(m->mem + sysptr_addr, 0, 16u);
    m->mem[sysptr_addr + 0] = 0xA2u;
    wr_be32(m->mem + sysptr_addr + 8, (uint32_t)(obj->handle >> 32));
    wr_be32(m->mem + sysptr_addr + 12, (uint32_t)(obj->handle & 0xFFFFFFFFu));
    ppc_mem_unknown_clear_range(m, sysptr_addr, 16u);
    ppc_set_tag(m, sysptr_addr, 0x8000000000000000ull);
    CHECK(ppc_service_enable(m, svc_name, NULL, 0, err, sizeof(err)) == 0,
          "enable %s failed: %s", svc_name, err);
    return 0;
}

static void setup_scv_call(PpcMachine *m, uint64_t sysptr_addr,
                           const uint64_t *arg_addrs, size_t n_args)
{
    uint64_t block = SCV_ARG_BASE;
    uint64_t slots = SCV_ARG_BASE + 0x100u;
    size_t i;
    memset(m->mem + SCV_ARG_BASE, 0, 0x300u);
    ppc_mem_unknown_clear_range(m, SCV_ARG_BASE, 0x300u);
    wr_be32(m->mem + block + 0u, (uint32_t)n_args);
    wr_be32(m->mem + block + 4u, (uint32_t)n_args);
    for (i = 0; i < n_args; i++) {
        uint64_t slot_addr = slots + (uint64_t)i * 16u;
        wr_be32(m->mem + block + 8u + (uint64_t)i * 8u,
                (uint32_t)(slot_addr >> 32));
        wr_be32(m->mem + block + 12u + (uint64_t)i * 8u,
                (uint32_t)(slot_addr & 0xFFFFFFFFu));
        write_tagged_ptr(m, slot_addr, arg_addrs[i]);
    }
    m->gpr[3] = block;
    m->gpr[4] = sysptr_addr;
    m->partial[3] = m->partial[4] = 0;
}

typedef enum {
    QMH_OP_SEND,
    QMH_OP_RCV,
    QMH_OP_RMV
} AbiQmhOp;

typedef struct {
    const char *label;
    AbiQmhOp op;
    const char *msgid;     /* send: msgid; rcv: expected msgid (NULL=empty) */
    const char *msgtype;   /* *INFO|*DIAG|*EXCP|*FIRST|*LAST|*ANY|*NEXT|*PRV */
    const char *data;      /* send: data; rcv: expected data */
    const char *fmt;       /* rcv: RCVM0100 | RCVM0200 | invalid */
    const char *action;    /* rcv: *SAME|*OLD|*REMOVE; rmv: *BYKEY|*OLD|*NEW|*ALL */
    int key_slot;          /* send: save key[slot]; rcv/rmv: use key[slot] (-1=none) */
    size_t want_qcount;    /* expected active message count after op */
    int want_trap;
} QmhTestStep;

static const QmhTestStep qmh_contract_steps[] = {
    {"snd-info-1",  QMH_OP_SEND, "CPF9898", "*INFO",  "FIRST_MSG",  NULL,       NULL,      0, 1, 0},
    {"snd-diag-2",  QMH_OP_SEND, "MSG0002", "*DIAG",  "SECOND_MSG", NULL,       NULL,      1, 2, 0},
    {"snd-comp-3",  QMH_OP_SEND, "CMP0003", "*COMP",  "THIRD_MSG",  NULL,       NULL,      2, 3, 0},
    {"rcv-first",   QMH_OP_RCV,  "CPF9898", "*FIRST", "FIRST_MSG",  "RCVM0100", "*SAME",  -1, 3, 0},
    {"rcv-last-02", QMH_OP_RCV,  "CMP0003", "*LAST",  "THIRD_MSG",  "RCVM0200", "*SAME",  -1, 3, 0},
    {"rcv-diag-od", QMH_OP_RCV,  "MSG0002", "*DIAG",  "SECOND_MSG", "RCVM0100", "*OLD",   -1, 3, 0},
    {"rcv-next",    QMH_OP_RCV,  "MSG0002", "*NEXT",  "SECOND_MSG", "RCVM0100", "*SAME",   0, 3, 0},
    {"rcv-prv",     QMH_OP_RCV,  "MSG0002", "*PRV",   "SECOND_MSG", "RCVM0100", "*SAME",   2, 3, 0},
    {"rmv-bykey-0", QMH_OP_RMV,  NULL,      NULL,     NULL,         NULL,       "*BYKEY",  0, 2, 0},
    {"rmv-old",     QMH_OP_RMV,  NULL,      NULL,     NULL,         NULL,       "*OLD",   -1, 1, 0},
    {"rcv-any-rmv", QMH_OP_RCV,  "CMP0003", "*ANY",   "THIRD_MSG",  "RCVM0100", "*REMOVE",-1, 0, 0},
    {"rcv-empty",   QMH_OP_RCV,  NULL,      "*ANY",   NULL,         "RCVM0100", "*SAME",  -1, 0, 0},
    {"snd-for-all", QMH_OP_SEND, "CPF0001", "*INFO",  "TEMP",       NULL,       NULL,      0, 1, 0},
    {"rmv-all",     QMH_OP_RMV,  NULL,      NULL,     NULL,         NULL,       "*ALL",   -1, 0, 0},
    {"snd-bad-typ", QMH_OP_SEND, "CPF9898", "*BAD",   "X",          NULL,       NULL,     -1, 0, 1},
    {"rcv-bad-fmt", QMH_OP_RCV,  NULL,      "*ANY",   NULL,         "RCVM0300", "*SAME",  -1, 0, 1},
};

static int run_qmh_contract_suite(void)
{
    static const StubEntrySpec scv_specs[1] = {
        {NULL, NULL, PPC_STUB_UNKNOWN_RESULT_SCV, 0x440000E1u},
    };
    PpcMachine m;
    uint64_t sites[1];
    uint8_t saved_keys[4][4];
    size_t i;

    memset(saved_keys, 0, sizeof(saved_keys));
    if (init_test_machine(&m, scv_specs, 1u, sites) != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    if (bind_api_identity(&m, "QMHSNDPM", SCV_SYSPTR_ADDR + 0x00u, "qmhsndpm") != 0
            || bind_api_identity(&m, "QMHRCVPM", SCV_SYSPTR_ADDR + 0x10u, "qmhrcvpm") != 0
            || bind_api_identity(&m, "QMHRMVPM", SCV_SYSPTR_ADDR + 0x20u, "qmhrmvpm") != 0) {
        ppc_machine_free(&m);
        return -1;
    }

    for (i = 0; i < sizeof(qmh_contract_steps) / sizeof(qmh_contract_steps[0]); i++) {
        const QmhTestStep *st = &qmh_contract_steps[i];
        uint64_t addrs[10];
        uint64_t base = SCV_DATA_BASE;
        int rc;

        memset(m.mem + base, 0, 0x800u);
        ppc_mem_unknown_clear_range(&m, base, 0x800u);

        if (st->op == QMH_OP_SEND) {
            uint32_t dlen = (uint32_t)strlen(st->data);
            addrs[0] = base + 0x000u; write_ebcdic_pad(&m, addrs[0], st->msgid, 7u);
            addrs[1] = base + 0x010u; write_ebcdic_pad(&m, addrs[1], "QCPFMSG   *LIBL     ", 20u);
            addrs[2] = base + 0x030u; write_ebcdic_pad(&m, addrs[2], st->data, dlen);
            addrs[3] = base + 0x080u; wr_be32(m.mem + addrs[3], dlen);
            addrs[4] = base + 0x090u; write_ebcdic_pad(&m, addrs[4], st->msgtype, 10u);
            addrs[5] = base + 0x0A0u; write_ebcdic_pad(&m, addrs[5], "*", 10u);
            addrs[6] = base + 0x0B0u; wr_be32(m.mem + addrs[6], 0u);
            addrs[7] = base + 0x0C0u; /* msg_key out */
            addrs[8] = base + 0x0D0u; wr_be32(m.mem + addrs[8], 16u); /* errcode */
            setup_scv_call(&m, SCV_SYSPTR_ADDR + 0x00u, addrs, 9u);
            rc = invoke_site(&m, sites[0]);
            if (st->want_trap) {
                CHECK(rc != 0, "qmh[%s]: expected trap", st->label);
                continue;
            }
            CHECK(rc == 0, "qmh[%s]: unexpected stop: %s", st->label, m.stop_msg);
            if (st->key_slot >= 0) {
                memcpy(saved_keys[st->key_slot], m.mem + addrs[7], 4u);
            }
        } else if (st->op == QMH_OP_RCV) {
            uint32_t rcv_len = 256u;
            addrs[0] = base + 0x200u; /* rcv_var */
            addrs[1] = base + 0x010u; wr_be32(m.mem + addrs[1], rcv_len);
            addrs[2] = base + 0x020u; write_ebcdic_pad(&m, addrs[2], st->fmt, 8u);
            addrs[3] = base + 0x030u; write_ebcdic_pad(&m, addrs[3], "*", 10u);
            addrs[4] = base + 0x040u; wr_be32(m.mem + addrs[4], 0u);
            addrs[5] = base + 0x050u; write_ebcdic_pad(&m, addrs[5], st->msgtype, 10u);
            addrs[6] = base + 0x060u;
            if (st->key_slot >= 0) {
                memcpy(m.mem + addrs[6], saved_keys[st->key_slot], 4u);
            }
            addrs[7] = base + 0x070u; wr_be32(m.mem + addrs[7], 0u);
            addrs[8] = base + 0x080u; write_ebcdic_pad(&m, addrs[8], st->action, 10u);
            addrs[9] = base + 0x090u; wr_be32(m.mem + addrs[9], 16u);
            setup_scv_call(&m, SCV_SYSPTR_ADDR + 0x10u, addrs, 10u);
            rc = invoke_site(&m, sites[0]);
            if (st->want_trap) {
                CHECK(rc != 0, "qmh[%s]: expected trap", st->label);
                continue;
            }
            CHECK(rc == 0, "qmh[%s]: unexpected stop: %s", st->label, m.stop_msg);
            if (st->msgid == NULL) {
                CHECK(rd_be32(m.mem + addrs[0] + 0) == 8u
                      && rd_be32(m.mem + addrs[0] + 4) == 0u,
                      "qmh[%s]: empty queue must return bytes_ret=8 bytes_avail=0",
                      st->label);
            } else {
                size_t data_off = (strcmp(st->fmt, "RCVM0200") == 0) ? 176u : 48u;
                CHECK(payload_equals_ascii(m.mem + addrs[0] + 12u, 7u, st->msgid),
                      "qmh[%s]: msgid mismatch", st->label);
                CHECK(payload_equals_ascii(m.mem + addrs[0] + data_off,
                                           strlen(st->data), st->data),
                      "qmh[%s]: msg data mismatch", st->label);
            }
        } else {
            addrs[0] = base + 0x000u; write_ebcdic_pad(&m, addrs[0], "*", 10u);
            addrs[1] = base + 0x010u; wr_be32(m.mem + addrs[1], 0u);
            addrs[2] = base + 0x020u;
            if (st->key_slot >= 0) {
                memcpy(m.mem + addrs[2], saved_keys[st->key_slot], 4u);
            }
            addrs[3] = base + 0x030u; write_ebcdic_pad(&m, addrs[3], st->action, 10u);
            addrs[4] = base + 0x040u; wr_be32(m.mem + addrs[4], 16u);
            setup_scv_call(&m, SCV_SYSPTR_ADDR + 0x20u, addrs, 5u);
            rc = invoke_site(&m, sites[0]);
            CHECK(rc == 0, "qmh[%s]: unexpected stop: %s", st->label, m.stop_msg);
        }

        {
            size_t live = 0, j;
            if (m.job_msgs != NULL) {
                for (j = 0; j < m.job_msgs->count; j++) {
                    if (m.job_msgs->entries[j].active) live++;
                }
            }
            CHECK(live == st->want_qcount, "qmh[%s]: live=%zu want=%zu",
                  st->label, live, st->want_qcount);
        }
    }

    ppc_machine_free(&m);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Suite 4: Dynamic *PGM RSLVSP + scv 0x440000E1 + Zoned-to-Packed    */
/* ------------------------------------------------------------------ */

typedef struct {
    size_t call_count;
    char last_pgm[32];
    size_t last_n_args;
    uint64_t last_addrs[4];
} MockPgmEnv;

static int mock_pgm_resolver(void *ctx, const char *name, const char *library,
                             int is_lib, char *err, size_t err_size)
{
    (void)ctx; (void)library; (void)err; (void)err_size;
    if (is_lib) return strcmp(name, "TESTLIB") == 0 ? 0 : 1;
    return strcmp(name, "CHILD1") == 0 ? 0 : 1;
}

static int mock_pgm_caller(void *ctx, PpcMachine *caller, const char *program,
                           const char *library, const uint64_t *arg_addrs,
                           size_t n_args, char *stop_out, size_t stop_size)
{
    MockPgmEnv *env = (MockPgmEnv *)ctx;
    size_t i;
    (void)library; (void)stop_out; (void)stop_size;
    env->call_count++;
    snprintf(env->last_pgm, sizeof(env->last_pgm), "%s", program);
    env->last_n_args = n_args;
    for (i = 0; i < n_args && i < 4u; i++) {
        env->last_addrs[i] = arg_addrs[i];
    }
    if (n_args >= 1u) {
        caller->mem[arg_addrs[0] + 0] = 0xD6u; /* EBCDIC 'O' */
        caller->mem[arg_addrs[0] + 1] = 0xD2u; /* EBCDIC 'K' */
    }
    return 0;
}

static int run_call_and_zoned_suite(void)
{
    static const StubEntrySpec specs[4] = {
        {NULL, "resolve-pointer",    PPC_STUB_UNKNOWN_RESULT_SCV, 0x44000141u},
        {NULL, NULL,                 PPC_STUB_UNKNOWN_RESULT_SCV, 0x440000E1u},
        {NULL, "zoned-to-packed-r3", PPC_STUB_BOUNDARY_HELPER,    0x4B800243u},
        {NULL, "packed-to-zoned-r3", PPC_STUB_CONVERSION_HELPER,  0x4B800183u},
    };
    static const struct {
        const char *label;
        uint64_t hi;
        uint64_t lo;
        uint64_t want_packed;
        int want_trap;
    } zoned_rows[] = {
        {"zero",      0x0000000000000000ull, 0xF0F0F0F0F0F0F0F0ull, 0x000000000000000Full, 0},
        {"pos-11d",   0x0000000000F1F2F3ull, 0xF4F5F6F7F8F9F0F1ull, 0x000012345678901Full, 0},
        {"neg-D",     0x0000000000F0F0F0ull, 0xF0F0F0F0F0F1F2D5ull, 0x000000000000125Dull, 0},
        {"neg-B",     0x0000000000F0F0F0ull, 0xF0F0F0F0F0F0F9B9ull, 0x000000000000099Dull, 0},
        {"max-15d",   0x00F1F2F3F4F5F6F7ull, 0xF8F9F0F1F2F3F4F5ull, 0x123456789012345Full, 0},
        {"bad-digit", 0x0000000000000000ull, 0xF0F0F0F0F0F0F0FAull, 0ull,                  1},
    };
    PpcMachine m;
    uint64_t sites[4];
    MockPgmEnv env;
    size_t i;

    memset(&env, 0, sizeof(env));
    if (init_test_machine(&m, specs, 4u, sites) != 0) {
        ppc_machine_free(&m);
        return -1;
    }
    m.program_resolver = mock_pgm_resolver;
    m.program_resolver_context = &env;
    m.call_program = mock_pgm_caller;
    m.call_program_context = &env;

    /* 1. RSLVSP *LIB (0x0401) TESTLIB -> success */
    memset(m.mem + SCV_DATA_BASE, 0, 64u);
    m.mem[SCV_DATA_BASE + 0] = 0x04u;
    m.mem[SCV_DATA_BASE + 1] = 0x01u;
    write_ebcdic_pad(&m, SCV_DATA_BASE + 2, "TESTLIB", 30u);
    m.gpr[3] = SCV_SYSPTR_ADDR + 0x10u;
    m.gpr[4] = SCV_DATA_BASE;
    m.gpr[5] = 0;
    m.gpr[10] = 242u;
    m.partial[3] = m.partial[4] = m.partial[5] = m.partial[10] = 0;
    CHECK(invoke_site(&m, sites[0]) == 0, "RSLVSP *LIB failed: %s", m.stop_msg);

    /* 2. RSLVSP *PGM (0x0201) CHILD1 -> success */
    memset(m.mem + SCV_DATA_BASE, 0, 64u);
    m.mem[SCV_DATA_BASE + 0] = 0x02u;
    m.mem[SCV_DATA_BASE + 1] = 0x01u;
    write_ebcdic_pad(&m, SCV_DATA_BASE + 2, "CHILD1", 30u);
    m.gpr[3] = SCV_SYSPTR_ADDR;
    m.gpr[4] = SCV_DATA_BASE;
    m.gpr[5] = 0;
    m.gpr[10] = 242u;
    m.partial[3] = m.partial[4] = m.partial[5] = m.partial[10] = 0;
    CHECK(invoke_site(&m, sites[0]) == 0, "RSLVSP *PGM failed: %s", m.stop_msg);

    /* 3. Dynamic CALL CHILD1 with 0, 1, and 3 args */
    {
        static const size_t arg_counts[] = {0u, 1u, 3u};
        uint64_t addrs[3] = {SCV_DATA_BASE + 0x100u, SCV_DATA_BASE + 0x140u,
                             SCV_DATA_BASE + 0x180u};
        for (i = 0; i < 3u; i++) {
            memset(m.mem + addrs[0], 0x40u, 4u);
            setup_scv_call(&m, SCV_SYSPTR_ADDR, addrs, arg_counts[i]);
            CHECK(invoke_site(&m, sites[1]) == 0,
                  "CALL CHILD1 argc=%zu failed: %s", arg_counts[i], m.stop_msg);
            CHECK(env.call_count == i + 1u && strcmp(env.last_pgm, "CHILD1") == 0
                  && env.last_n_args == arg_counts[i],
                  "CALL dispatch mismatch for argc=%zu", arg_counts[i]);
            if (arg_counts[i] >= 1u) {
                CHECK(m.mem[addrs[0] + 0] == 0xD6u && m.mem[addrs[0] + 1] == 0xD2u
                      && m.mem[addrs[0] + 2] == 0x40u,
                      "CALL out-param writeback mismatch");
            }
        }
    }

    /* 4. RSLVSP missing *PGM -> fail closed */
    memset(m.mem + SCV_DATA_BASE, 0, 64u);
    m.mem[SCV_DATA_BASE + 0] = 0x02u;
    m.mem[SCV_DATA_BASE + 1] = 0x01u;
    write_ebcdic_pad(&m, SCV_DATA_BASE + 2, "NO_SUCH", 30u);
    m.gpr[3] = SCV_SYSPTR_ADDR + 0x20u;
    m.gpr[4] = SCV_DATA_BASE;
    m.gpr[5] = 0;
    m.gpr[10] = 242u;
    m.partial[3] = m.partial[4] = m.partial[5] = m.partial[10] = 0;
    CHECK(invoke_site(&m, sites[0]) != 0, "RSLVSP missing *PGM must trap");

    /* 5. Zoned-to-packed (bla 0x4B800243) table */
    for (i = 0; i < sizeof(zoned_rows) / sizeof(zoned_rows[0]); i++) {
        int rc;
        m.gpr[3] = zoned_rows[i].hi;
        m.gpr[4] = zoned_rows[i].lo;
        m.partial[3] = m.partial[4] = 0;
        rc = invoke_site(&m, sites[2]);
        if (zoned_rows[i].want_trap) {
            CHECK(rc != 0, "zoned[%s]: expected trap", zoned_rows[i].label);
            continue;
        }
        CHECK(rc == 0, "zoned[%s]: unexpected stop: %s",
              zoned_rows[i].label, m.stop_msg);
        CHECK(m.gpr[3] == zoned_rows[i].want_packed && m.partial[3] == 0,
              "zoned[%s]: got 0x%016llx want 0x%016llx", zoned_rows[i].label,
              (unsigned long long)m.gpr[3],
              (unsigned long long)zoned_rows[i].want_packed);
    }

    ppc_machine_free(&m);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Suite 6: 128-bit Decimal Helpers, ISA (ldu / Rc=1 FXCC),           */
/*          Runtime Imports (GET_DECIMAL_NUM / TIME_DTZ / SETPOSN),   */
/*          and IbmiStore BIN / VARCHAR Contracts                     */
/* ------------------------------------------------------------------ */

static int run_decimal_isa_and_store_suite(void)
{
    static const StubEntrySpec specs[] = {
        {NULL, "packed-to-unsigned-r3", PPC_STUB_BOUNDARY_HELPER,   0x4B800143u},
        {NULL, "unsigned-to-packed-r3", PPC_STUB_CONVERSION_HELPER, 0x4B800203u},
        {NULL, "packed-to-zoned-128",   PPC_STUB_BOUNDARY_HELPER,   0x4B800193u},
        {NULL, "zoned-to-packed-128",   PPC_STUB_BOUNDARY_HELPER,   0x4B800253u},
        {NULL, "packed-mul-128",        PPC_STUB_BOUNDARY_HELPER,   0x4B800513u},
        {NULL, "packed-shift-128",      PPC_STUB_BOUNDARY_HELPER,   0x4B8004D3u},
        {NULL, "packed-add-128",        PPC_STUB_BOUNDARY_HELPER,   0x4B801183u},
        {"_QRNX_GET_DECIMAL_NUM", "qrnx-get-dec-num", PPC_STUB_BOUNDARY, 0u},
        {"_QRNX_TIME_DTZ",        "qrnx-time-dtz",    PPC_STUB_BOUNDARY, 0u},
        {"_QRNX_OPEN",            "db-open",          PPC_STUB_RECORDING_CALL, 0u},
        {"_QRNX_DB_SETPOSN",      "db-setposn",       PPC_STUB_RECORDING_CALL, 0u},
        {"_QRNX_DB_READ",         "db-read",          PPC_STUB_RECORDING_CALL, 0u},
        {"_QRNX_DB_READP",        "db-readp",         PPC_STUB_RECORDING_CALL, 0u},
        {"_QRNX_CLOSE",           "db-close",         PPC_STUB_RECORDING_CALL, 0u},
    };
    static const struct {
        uint64_t packed;
        uint64_t want_u;
        uint64_t want_p;
    } pu_rows[] = {
        {0x000000000000000Full, 0ull,      0x000000000000000Full},
        {0x000000000012345Full, 12345ull,  0x000000000012345Full},
        {0x000000000999999Cull, 999999ull, 0x000000000999999Full},
    };
    static const struct {
        uint64_t a_hi, a_lo, b_hi, b_lo;
        uint64_t want_hi, want_lo;
    } mul_rows[] = {
        /* 1250 * 40 = 50000 */
        {0ull, 0x000000000001250Full, 0ull, 0x000000000000040Full,
         0ull, 0x000000000050000Full},
        /* -125 * 8 = -1000 */
        {0ull, 0x000000000000125Dull, 0ull, 0x000000000000008Full,
         0ull, 0x000000000001000Dull},
        /* -30 * -40 = +1200 */
        {0ull, 0x000000000000030Dull, 0ull, 0x000000000000040Dull,
         0ull, 0x000000000001200Full},
    };
    static const struct {
        uint64_t hi, lo;
        int64_t shift;
        uint64_t want_hi, want_lo;
    } shift_rows[] = {
        /* 12345 >> 2 = 123 */
        {0ull, 0x000000000012345Full,  2, 0ull, 0x000000000000123Full},
        /* -9876 >> 1 = -987 */
        {0ull, 0x000000000009876Dull,  1, 0ull, 0x000000000000987Dull},
        /* 42 << 3 = 42000 */
        {0ull, 0x000000000000042Full, -3, 0ull, 0x000000000042000Full},
    };
    static const struct {
        uint64_t a_hi, a_lo, b_hi, b_lo;
        uint64_t want_hi, want_lo;
    } add_rows[] = {
        {0ull, 0x000000000000100Full, 0ull, 0x000000000000250Full,
         0ull, 0x000000000000350Full},
        {0ull, 0x000000000000100Full, 0ull, 0x000000000000250Dull,
         0ull, 0x000000000000150Dull},
        {0ull, 0x000000000000100Dull, 0ull, 0x000000000000250Dull,
         0ull, 0x000000000000350Dull},
    };
    static const struct {
        const char *text;
        uint32_t digits;
        uint32_t scale;
        const uint8_t want[16];
    } dec_rows[] = {
        {"95000",   7u, 2u, {0xF9, 0xF5, 0xF0, 0xF0, 0xF0, 0xF0, 0xF0}},
        {"-123.45", 7u, 2u, {0xF0, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xD5}},
        {"  42  ",  4u, 0u, {0xF0, 0xF0, 0xF4, 0xF2}},
    };
    PpcMachine m;
    uint64_t sites[14];
    size_t i;

    CHECK(init_test_machine(&m, specs, 14u, sites) == 0,
          "init decimal/isa/store machine failed");

    /* 1. packed-to-unsigned-r3 & unsigned-to-packed-r3 */
    for (i = 0; i < sizeof(pu_rows) / sizeof(pu_rows[0]); i++) {
        m.gpr[3] = pu_rows[i].packed;
        m.partial[3] = 0;
        CHECK(invoke_site(&m, sites[0]) == 0, "packed-to-unsigned[%zu]: %s", i, m.stop_msg);
        CHECK(m.gpr[3] == pu_rows[i].want_u && m.partial[3] == 0,
              "packed-to-unsigned[%zu]: got %llu want %llu", i,
              (unsigned long long)m.gpr[3], (unsigned long long)pu_rows[i].want_u);
        CHECK(invoke_site(&m, sites[1]) == 0, "unsigned-to-packed[%zu]: %s", i, m.stop_msg);
        CHECK(m.gpr[3] == pu_rows[i].want_p && m.partial[3] == 0,
              "unsigned-to-packed[%zu]: got 0x%llx want 0x%llx", i,
              (unsigned long long)m.gpr[3], (unsigned long long)pu_rows[i].want_p);
    }

    /* 2. packed-to-zoned-128 & zoned-to-packed-128 round-trip */
    {
        static const uint64_t p128_lo[2] = {
            0x000000000123456Full, 0x000000000987654Dull
        };
        for (i = 0; i < 2u; i++) {
            m.gpr[3] = 0ull;
            m.gpr[4] = p128_lo[i];
            m.partial[3] = m.partial[4] = 0;
            CHECK(invoke_site(&m, sites[2]) == 0, "p2z-128[%zu]: %s", i, m.stop_msg);
            CHECK(invoke_site(&m, sites[3]) == 0, "z2p-128[%zu]: %s", i, m.stop_msg);
            CHECK(m.gpr[3] == 0ull && m.gpr[4] == p128_lo[i],
                  "p2z/z2p-128[%zu]: round-trip mismatch got 0x%llx:0x%llx",
                  i, (unsigned long long)m.gpr[3], (unsigned long long)m.gpr[4]);
        }
    }

    /* 3. 128-bit packed mul / shift / add tables */
    for (i = 0; i < sizeof(mul_rows) / sizeof(mul_rows[0]); i++) {
        m.gpr[3] = mul_rows[i].a_hi; m.gpr[4] = mul_rows[i].a_lo;
        m.gpr[5] = mul_rows[i].b_hi; m.gpr[6] = mul_rows[i].b_lo;
        m.partial[3] = m.partial[4] = m.partial[5] = m.partial[6] = 0;
        CHECK(invoke_site(&m, sites[4]) == 0, "packed-mul-128[%zu]: %s", i, m.stop_msg);
        CHECK(m.gpr[3] == mul_rows[i].want_hi && m.gpr[4] == mul_rows[i].want_lo,
              "packed-mul-128[%zu]: got 0x%llx:0x%llx want 0x%llx:0x%llx", i,
              (unsigned long long)m.gpr[3], (unsigned long long)m.gpr[4],
              (unsigned long long)mul_rows[i].want_hi,
              (unsigned long long)mul_rows[i].want_lo);
    }
    for (i = 0; i < sizeof(shift_rows) / sizeof(shift_rows[0]); i++) {
        m.gpr[3] = shift_rows[i].hi; m.gpr[4] = shift_rows[i].lo;
        m.gpr[5] = (uint64_t)shift_rows[i].shift;
        m.partial[3] = m.partial[4] = m.partial[5] = 0;
        CHECK(invoke_site(&m, sites[5]) == 0, "packed-shift-128[%zu]: %s", i, m.stop_msg);
        CHECK(m.gpr[3] == shift_rows[i].want_hi && m.gpr[4] == shift_rows[i].want_lo,
              "packed-shift-128[%zu]: got 0x%llx:0x%llx", i,
              (unsigned long long)m.gpr[3], (unsigned long long)m.gpr[4]);
    }
    for (i = 0; i < sizeof(add_rows) / sizeof(add_rows[0]); i++) {
        m.gpr[3] = add_rows[i].a_hi; m.gpr[4] = add_rows[i].a_lo;
        m.gpr[5] = add_rows[i].b_hi; m.gpr[6] = add_rows[i].b_lo;
        m.partial[3] = m.partial[4] = m.partial[5] = m.partial[6] = 0;
        CHECK(invoke_site(&m, sites[6]) == 0, "packed-add-128[%zu]: %s", i, m.stop_msg);
        CHECK(m.gpr[3] == add_rows[i].want_hi && m.gpr[4] == add_rows[i].want_lo,
              "packed-add-128[%zu]: got 0x%llx:0x%llx", i,
              (unsigned long long)m.gpr[3], (unsigned long long)m.gpr[4]);
    }

    /* 4. _QRNX_GET_DECIMAL_NUM */
    for (i = 0; i < sizeof(dec_rows) / sizeof(dec_rows[0]); i++) {
        uint64_t blk = SCV_ARG_BASE;
        uint64_t src = SCV_DATA_BASE;
        uint64_t dst = SCV_DATA_BASE + 0x100u;
        size_t slen = strlen(dec_rows[i].text);
        write_ebcdic_pad(&m, src, dec_rows[i].text, slen);
        write_tagged_ptr(&m, blk + 32u, src);
        write_tagged_ptr(&m, blk + 64u, dst);
        m.gpr[3] = blk; m.gpr[4] = slen;
        m.gpr[5] = dec_rows[i].digits; m.gpr[6] = dec_rows[i].scale; m.gpr[7] = 0u;
        m.partial[3] = m.partial[4] = m.partial[5] = m.partial[6] = m.partial[7] = 0;
        CHECK(invoke_site(&m, sites[7]) == 0, "get-dec-num[%zu]: %s", i, m.stop_msg);
        CHECK(m.gpr[3] == 0u
              && memcmp(m.mem + dst, dec_rows[i].want, dec_rows[i].digits) == 0,
              "get-dec-num[%zu]: output mismatch (rc=%llu)", i,
              (unsigned long long)m.gpr[3]);
    }

    /* 5. _QRNX_TIME_DTZ (*ISO date, time, timestamp) */
    {
        static const struct {
            uint32_t len;
            uint8_t code;
            const char *want;
        } dtz_rows[] = {
            {10u, 0xD8u, "2026-11-25"},
            {8u,  0xD8u, "10.15.30"},
            {26u, 0x00u, "2026-11-25-10.15.30.123456"},
        };
        snprintf(m.job_timestamp, sizeof(m.job_timestamp),
                 "2026-11-25-10.15.30.123456");
        m.job_timestamp_set = 1;
        for (i = 0; i < sizeof(dtz_rows) / sizeof(dtz_rows[0]); i++) {
            uint64_t blk = SCV_ARG_BASE;
            uint64_t outp = SCV_DATA_BASE + 0x200u;
            uint64_t dscp = SCV_DATA_BASE + 0x240u;
            uint8_t want_eb[32];
            size_t k;
            wr_be32(m.mem + dscp, dtz_rows[i].len);
            m.mem[dscp + 4u] = dtz_rows[i].code;
            ppc_mem_unknown_clear_range(&m, dscp, 8u);
            write_tagged_ptr(&m, blk + 32u, outp);
            write_tagged_ptr(&m, blk + 48u, dscp);
            m.gpr[3] = blk; m.partial[3] = 0;
            CHECK(invoke_site(&m, sites[8]) == 0, "time-dtz[%zu]: %s", i, m.stop_msg);
            for (k = 0; k < dtz_rows[i].len; k++) {
                want_eb[k] = ascii_to_ebcdic_byte(dtz_rows[i].want[k]);
            }
            CHECK(memcmp(m.mem + outp, want_eb, dtz_rows[i].len) == 0,
                  "time-dtz[%zu]: formatted value mismatch", i);
        }
    }

    /* 6. PowerPC ISA: ldu + Rc=1 (or./and./xor./add./mulld.) CR0 + FXCC */
    {
        uint64_t code_pc = 0x1800u;
        uint64_t data_addr = SCV_DATA_BASE + 0x300u;
        /* Store 0x1122334455667788 at data_addr + 8 */
        wr_be32(m.mem + data_addr + 8u, 0x11223344u);
        wr_be32(m.mem + data_addr + 12u, 0x55667788u);
        ppc_mem_unknown_clear_range(&m, data_addr, 16u);
        /* ldu r12, 8(r7) -> opcode 58, RT=12, RA=7, DS=8, XO=1 => 0xE9870009 */
        wr_be32(m.mem + code_pc, 0xE9870009u);
        /* or. r5, r3, r3 (Rc=1) -> 0x7C651B79 */
        wr_be32(m.mem + code_pc + 4u, 0x7C651B79u);
        /* add. r6, r3, r4 (Rc=1) -> 0x7CC32215 */
        wr_be32(m.mem + code_pc + 8u, 0x7CC32215u);
        /* xor. r8, r3, r3 (Rc=1) -> 0x7C681A79 */
        wr_be32(m.mem + code_pc + 12u, 0x7C681A79u);
        ppc_mem_unknown_clear_range(&m, code_pc, 16u);

        m.gpr[7] = data_addr;
        m.gpr[3] = (uint64_t)(int64_t)-5;
        m.gpr[4] = 12ull;
        m.partial[3] = m.partial[4] = m.partial[7] = 0;
        m.xer_unknown = 0x0FFFu;
        m.fxcc = 0u;
        CHECK(invoke_site(&m, code_pc) == 0, "ldu step failed: %s", m.stop_msg);
        CHECK(m.gpr[12] == 0x1122334455667788ull && m.gpr[7] == data_addr + 8u,
              "ldu: r12=0x%llx r7=0x%llx", (unsigned long long)m.gpr[12],
              (unsigned long long)m.gpr[7]);
        /* or. r5, -5, -5 => negative -> FXCC bit 36 (LT = 8), known */
        CHECK(invoke_site(&m, code_pc + 4u) == 0, "or. step failed: %s", m.stop_msg);
        CHECK((m.xer_unknown & 0x00F0u) == 0u && m.fxcc == 8u,
              "or. FXCC: unk=0x%x fxcc=%u", m.xer_unknown, m.fxcc);
        /* add. r6, -5, 12 => +7 -> FXCC bit 37 (GT = 4), known */
        CHECK(invoke_site(&m, code_pc + 8u) == 0, "add. step failed: %s", m.stop_msg);
        CHECK(m.gpr[6] == 7ull && (m.xer_unknown & 0x00F0u) == 0u && m.fxcc == 4u,
              "add. FXCC: r6=%llu fxcc=%u", (unsigned long long)m.gpr[6], m.fxcc);
        /* xor. r8, -5, -5 => 0 -> FXCC bit 38 (EQ = 2), known */
        CHECK(invoke_site(&m, code_pc + 12u) == 0, "xor. step failed: %s", m.stop_msg);
        CHECK(m.gpr[8] == 0ull && (m.xer_unknown & 0x00F0u) == 0u && m.fxcc == 2u,
              "xor. FXCC: r8=%llu fxcc=%u", (unsigned long long)m.gpr[8], m.fxcc);
    }

    /* 7. IbmiStore IBMI_FIELD_BIN ('B') & IBMI_FIELD_VARCHAR ('V') + _QRNX_DB_SETPOSN */
    {
        IbmiStoreLayout lay;
        IbmiStore *st = NULL;
        uint8_t row[22]; /* 4B BIN key + 2B len + 16B VARCHAR */
        uint8_t key[4];
        static const struct {
            int32_t k;
            const char *v;
        } kv[3] = {
            { 100, "ALPHA" },
            { -50, "NEG_KEY" },
            {  25, "MIDDLE" },
        };
        static const int32_t sorted_keys[3] = { -50, 25, 100 };
        char serr[128];

        memset(&lay, 0, sizeof(lay));
        snprintf(lay.name, sizeof(lay.name), "BVFILE");
        snprintf(lay.format, sizeof(lay.format), "BVFMT");
        lay.record_length = 22u;
        lay.field_count = 2u;
        snprintf(lay.fields[0].name, sizeof(lay.fields[0].name), "BKEY");
        lay.fields[0].type = IBMI_FIELD_BIN;
        lay.fields[0].offset = 0u;
        lay.fields[0].length = 4u;
        lay.fields[0].digits = 9u;
        snprintf(lay.fields[1].name, sizeof(lay.fields[1].name), "VTXT");
        lay.fields[1].type = IBMI_FIELD_VARCHAR;
        lay.fields[1].offset = 4u;
        lay.fields[1].length = 18u;
        lay.key_count = 1u;
        lay.keys[0].field_index = 0u;

        CHECK(ibmi_store_open_memory(&lay, NULL, NULL, 0u, IBMI_STORE_UPDATE, &st,
                                     serr, sizeof(serr)) == IBMI_STORE_OK,
              "BIN/VARCHAR store open failed: %s", serr);
        for (i = 0; i < 3u; i++) {
            size_t vlen = strlen(kv[i].v), c;
            memset(row, 0, sizeof(row));
            wr_be32(row, (uint32_t)kv[i].k);
            wr_be16(row + 4u, (uint16_t)vlen);
            for (c = 0; c < vlen; c++) {
                row[6u + c] = ascii_to_ebcdic_byte(kv[i].v[c]);
            }
            CHECK(ibmi_store_write(st, row, sizeof(row), NULL) == IBMI_STORE_OK,
                  "BIN/VARCHAR write[%zu] failed", i);
        }
        /* Keyed CHAIN hit & miss on signed BIN key */
        wr_be32(key, (uint32_t)-50);
        CHECK(ibmi_store_chain(st, key, 4u, row, sizeof(row), NULL) == IBMI_STORE_OK,
              "BIN key CHAIN -50 failed");
        CHECK(rd_be16(row + 4u) == 7u, "VARCHAR length mismatch on CHAIN -50");
        wr_be32(key, 999u);
        CHECK(ibmi_store_chain(st, key, 4u, row, sizeof(row), NULL) == IBMI_STORE_NOT_FOUND,
              "BIN key CHAIN 999 should miss");

        /* Attach store to guest machine and exercise _QRNX_DB_SETPOSN (*START / *END) */
        {
            const char *fmts[1] = {"BVFMT"};
            PpcJobFile *jf;
            m.n_job_files = 1u;
            jf = &m.job_files[0];
            memset(jf, 0, sizeof(*jf));
            snprintf(jf->name, sizeof(jf->name), "BVFILE");
            snprintf(jf->format, sizeof(jf->format), "BVFMT");
            jf->kind = PPC_FILE_DISK;
            jf->record_length = 22u;
            jf->field_count = 2u;
            snprintf(jf->fields[0].name, sizeof(jf->fields[0].name), "BKEY");
            jf->fields[0].type = 'B'; jf->fields[0].offset = 0u; jf->fields[0].length = 4u; jf->fields[0].digits = 9u;
            snprintf(jf->fields[1].name, sizeof(jf->fields[1].name), "VTXT");
            jf->fields[1].type = 'V'; jf->fields[1].offset = 4u; jf->fields[1].length = 18u;
            jf->key_count = 1u;
            snprintf(jf->keys[0].name, sizeof(jf->keys[0].name), "BKEY");
            jf->keys[0].length = 4u;
            jf->keys[0].ascending = 1;
            jf->store = st;
            jf->rewind = mem_rewind;
            jf->setgt_high = mem_setgt_high;
            jf->setll = mem_setll;
            jf->setgt = mem_setgt;
            jf->read = mem_read;
            jf->readp = mem_readp;
            jf->close = mem_close;

            build_guest_fcb(&m, "BVFILE", 0x00u, 0x00u, 4u, 22u, 0x20u, fmts, 1u);
            m.gpr[3] = DESC_ADDR; m.partial[3] = 0;
            CHECK(invoke_site(&m, sites[9]) == 0, "BVFILE open: %s", m.stop_msg);

            /* *START (r4=0xF0) -> READ returns sorted order: -50, 25, 100 */
            m.gpr[3] = DESC_ADDR; m.gpr[4] = 0xF0u; m.partial[3] = m.partial[4] = 0;
            CHECK(invoke_site(&m, sites[10]) == 0, "setposn *START: %s", m.stop_msg);
            for (i = 0; i < 3u; i++) {
                uint64_t in_buf;
                int32_t got_k;
                m.gpr[3] = DESC_ADDR; m.gpr[4] = 0; m.gpr[5] = 0; m.gpr[6] = 240;
                m.partial[3] = m.partial[4] = m.partial[5] = m.partial[6] = 0;
                CHECK(invoke_site(&m, sites[11]) == 0, "read[%zu]: %s", i, m.stop_msg);
                in_buf = read_buf_ptr(&m, FB_IN_BUF_PTR);
                got_k = (int32_t)rd_be32(m.mem + in_buf);
                CHECK(got_k == sorted_keys[i], "BIN sort[%zu]: got %d want %d",
                      i, got_k, sorted_keys[i]);
            }
            /* *END (r4=0xF1) -> READP returns 100 first */
            m.gpr[3] = DESC_ADDR; m.gpr[4] = 0xF1u; m.partial[3] = m.partial[4] = 0;
            CHECK(invoke_site(&m, sites[10]) == 0, "setposn *END: %s", m.stop_msg);
            m.gpr[3] = DESC_ADDR; m.gpr[4] = 0; m.gpr[5] = 0; m.gpr[6] = 240;
            m.partial[3] = m.partial[4] = m.partial[5] = m.partial[6] = 0;
            CHECK(invoke_site(&m, sites[12]) == 0, "readp after *END: %s", m.stop_msg);
            CHECK((int32_t)rd_be32(m.mem + read_buf_ptr(&m, FB_IN_BUF_PTR)) == 100,
                  "READP after *END should return highest BIN key 100");

            m.gpr[3] = DESC_ADDR; m.partial[3] = 0;
            CHECK(invoke_site(&m, sites[13]) == 0, "BVFILE close: %s", m.stop_msg);
        }
    }

    ppc_machine_free(&m);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Suite 7: Program-Agnostic SQL Engine Contracts                     */
/*          (JOIN, CNF OR/AND, BETWEEN :H, FETCH FIRST, Correlated    */
/*           Scalar Subquery, Literal SELECT, RTRIM/||, MAX(INT()))   */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t mi_type;
    uint8_t digits;
    uint8_t scale;
    uint16_t char_len;
} SqlTestHv;

typedef struct {
    uint16_t stmt_num;
    const char *sql;
    size_t n_hv;
    SqlTestHv hv[8];
} SqlTestStmtDef;

/* Build a minimal valid IBM i SQL associated space (page header + directory +
 * "V7R5M0" SQL header + stmt table + EBCDIC SQL text + 'H' hostvar entries)
 * inside guest memory at `page` (must be 4 KiB-aligned with >= 0x4000 bytes). */
static void build_sql_assoc_space(PpcMachine *m, uint64_t page,
                                  const SqlTestStmtDef *defs, size_t n_defs)
{
    uint64_t dir = page + 0x1000u;
    uint32_t sql_off = 0x100u;
    uint64_t base = dir + sql_off;
    uint32_t stmt_tbl_off = 0x40u;
    uint32_t cur_off = stmt_tbl_off + (uint32_t)(n_defs * 0x160u);
    static const uint8_t v7r5m0[6] = {0xE5u, 0xF7u, 0xD9u, 0xF5u, 0xD4u, 0xF0u};
    size_t i, h, k;

    memset(m->mem + page, 0, 0x4000u);
    /* Associated-space page header + directory entry 0x16 */
    wr_be16(m->mem + page, 0x0019u);
    wr_be32(m->mem + page + 4u, 0x038000b1u);
    wr_be32(m->mem + dir, 1u);
    wr_be32(m->mem + dir + 12u, 1u);
    wr_be32(m->mem + dir + 16u, 0x00000016u);
    wr_be32(m->mem + dir + 16u + 12u, sql_off);

    wr_be32(m->mem + base + 4u, (uint32_t)n_defs);
    wr_be32(m->mem + base + 12u, stmt_tbl_off);
    memcpy(m->mem + base + 0x14u, v7r5m0, 6u);

    for (i = 0; i < n_defs; i++) {
        uint64_t se = base + stmt_tbl_off + (uint64_t)i * 0x160u;
        uint32_t text_off = cur_off;
        uint32_t text_len = (uint32_t)strlen(defs[i].sql);
        uint32_t hv_off;
        uint32_t hv_len = 0;

        for (k = 0; k < text_len; k++) {
            m->mem[base + text_off + k] = ascii_to_ebcdic_byte(defs[i].sql[k]);
        }
        cur_off += (text_len + 15u) & ~15u;
        hv_off = cur_off;
        for (h = 0; h < defs[i].n_hv; h++) {
            uint8_t *e = m->mem + base + cur_off;
            e[6] = 0xC8u; /* 'H' scalar host variable */
            e[0x09] = defs[i].hv[h].digits;
            e[0x0a] = defs[i].hv[h].scale;
            e[0x0b] = defs[i].hv[h].mi_type;
            e[0x0c] = (uint8_t)(defs[i].hv[h].char_len >> 8);
            e[0x0d] = (uint8_t)(defs[i].hv[h].char_len & 0xFFu);
            cur_off += 0x24u;
            hv_len += 0x24u;
        }
        wr_be16(m->mem + se + 0x2cu, defs[i].stmt_num);
        wr_be32(m->mem + se + 0x24u, text_off);
        wr_be32(m->mem + se + 0x43u, text_len);
        wr_be32(m->mem + se + 0x08u, hv_off);
        wr_be32(m->mem + se + 0x0cu, hv_len);
        wr_be16(m->mem + se + 0x10u, (uint16_t)defs[i].n_hv);
    }
    wr_be32(m->mem + dir + 16u + 4u, cur_off);
    ppc_mem_unknown_clear_range(m, page, 0x1100u + cur_off);
}

static int run_sql_engine_contract_suite(void)
{
    static const StubEntrySpec specs[1] = {
        {NULL, NULL, PPC_STUB_UNKNOWN_RESULT_SCV, 0x440000E1u},
    };
    static const SqlTestStmtDef stmts[] = {
        /* 1: DECLARE C1 with CNF (OR) AND (OR) AND BETWEEN :H AND :H + ORDER BY */
        {1u,
         "DECLARE C1 CURSOR FOR SELECT ID , INVDT FROM HDR "
         "WHERE ( : H = 'N' OR PAID = 0 ) AND ( : H = 0 OR CUST = : H ) "
         "AND INVDT BETWEEN : H AND : H ORDER BY INVDT DESC , ID",
         0u, {{0}}},
        /* 2: OPEN C1 with 5 input hostvars: CHAR(1), BIN(9), BIN(9), PACKED(8,0), PACKED(8,0) */
        {2u, "OPEN C1", 5u, {
            {0x04u, 0u, 0u, 1u},
            {0x00u, 9u, 0u, 0u},
            {0x00u, 9u, 0u, 0u},
            {0x03u, 8u, 0u, 0u},
            {0x03u, 8u, 0u, 0u},
        }},
        /* 3: FETCH NEXT FROM C1 INTO BIN(9), PACKED(8,0) */
        {3u, "FETCH NEXT FROM C1 INTO : H , : H", 2u, {
            {0x00u, 9u, 0u, 0u},
            {0x03u, 8u, 0u, 0u},
        }},
        /* 4: CLOSE C1 */
        {4u, "CLOSE C1", 0u, {{0}}},
        /* 5: JOIN + literal '' + SELECT INTO DS (1 :H -> 3 outputs) + FETCH FIRST 1 ROWS ONLY */
        {5u,
         "SELECT h.ID , '' , l.LDESC INTO : H FROM HDR h "
         "JOIN LKP l ON h.CODE = l.LCODE "
         "WHERE h.ID = : H AND ( : H = 0 OR h.PAID = : H ) "
         "FETCH FIRST 1 ROWS ONLY",
         6u, {
            {0x00u, 9u, 0u, 0u}, /* in 0: h.ID */
            {0x03u, 8u, 0u, 0u}, /* in 1: :H = 0 */
            {0x03u, 8u, 0u, 0u}, /* in 2: h.PAID */
            {0x00u, 9u, 0u, 0u}, /* out 0: h.ID */
            {0x04u, 0u, 0u, 4u}, /* out 1: '' */
            {0x04u, 0u, 0u, 8u}, /* out 2: l.LDESC */
        }},
        /* 6: DECLARE C2: JOIN + correlated scalar subquery + RTRIM || concat + ORDER BY */
        {6u,
         "DECLARE C2 CURSOR FOR SELECT d.LINE , "
         "( SELECT c.LDESC FROM LKP c WHERE LCODE = d.CODE ) AS UDESC , "
         "RTRIM ( d.CODE ) || '-' || 'OK' AS TAG "
         "FROM DET d JOIN HDR h ON d.ID = h.ID "
         "WHERE d.ID = : H ORDER BY d.LINE",
         0u, {{0}}},
        /* 7: OPEN C2 */
        {7u, "OPEN C2", 1u, {{0x00u, 9u, 0u, 0u}}},
        /* 8: FETCH NEXT FROM C2 */
        {8u, "FETCH NEXT FROM C2 INTO : H , : H , : H", 3u, {
            {0x00u, 9u, 0u, 0u},
            {0x04u, 0u, 0u, 8u},
            {0x0au, 0u, 0u, 16u},
        }},
        /* 9: CLOSE C2 */
        {9u, "CLOSE C2", 0u, {{0}}},
        /* 10: Aggregates MAX(INT(col)), SUM(QTY), COUNT(*) */
        {10u,
         "SELECT MAX ( INT ( TAGNUM ) ) , SUM ( QTY ) , COUNT ( * ) "
         "INTO : H , : H , : H FROM DET",
         3u, {
            {0x00u, 9u, 0u, 0u},
            {0x00u, 9u, 0u, 0u},
            {0x00u, 9u, 0u, 0u},
        }},
    };
    PpcMachine m;
    uint64_t sites[1];
    uint64_t sql_base = 0x10000u; /* 4 KiB-aligned inside guest memory */
    uint64_t sqlca_addr = SCV_DATA_BASE;
    uint64_t sqlblk_addr = SCV_DATA_BASE + 0x200u;
    uint64_t call_args[2];
    char serr[128];

    CHECK(init_test_machine(&m, specs, 1u, sites) == 0, "init sql machine failed");
    CHECK(bind_api_identity(&m, "QSQROUTE", SCV_SYSPTR_ADDR, "qsqroute") == 0,
          "bind QSQROUTE identity failed");
    m.n_members = 1u;
    snprintf(m.members[0].program, sizeof(m.members[0].program), "SQLTEST");
    m.members[0].object_base = 0u;
    m.members[0].object_end = IMG_SIZE;
    build_sql_assoc_space(&m, sql_base, stmts, sizeof(stmts) / sizeof(stmts[0]));

    /* Create 3 synthetic in-memory tables: HDR, DET, LKP */
    {
        /* HDR: ID(4B BIN) + CUST(4B BIN) + INVDT(5B P8,0) + PAID(5B P8,0) + CODE(4B A) = 22B */
        IbmiStoreLayout l_hdr;
        IbmiStore *s_hdr = NULL;
        uint8_t r[22];
        static const struct {
            int32_t id, cust;
            const uint8_t invdt[5], paid[5];
            const char *code;
        } hdr_rows[3] = {
            {101, 500, {0x02,0x02,0x60,0x11,0x0F}, {0x00,0x00,0x00,0x00,0x0F}, "EA  "},
            {102, 500, {0x02,0x02,0x60,0x21,0x5F}, {0x02,0x02,0x60,0x22,0x0F}, "BX  "},
            {103, 600, {0x02,0x02,0x60,0x21,0x5F}, {0x00,0x00,0x00,0x00,0x0F}, "EA  "},
        };
        size_t i, c;
        PpcJobFile *jf;

        memset(&l_hdr, 0, sizeof(l_hdr));
        snprintf(l_hdr.name, sizeof(l_hdr.name), "HDR");
        snprintf(l_hdr.format, sizeof(l_hdr.format), "HDRF");
        l_hdr.record_length = 22u;
        l_hdr.field_count = 5u;
        snprintf(l_hdr.fields[0].name, 16u, "ID");    l_hdr.fields[0].type = IBMI_FIELD_BIN;    l_hdr.fields[0].offset = 0u;  l_hdr.fields[0].length = 4u; l_hdr.fields[0].digits = 9u;
        snprintf(l_hdr.fields[1].name, 16u, "CUST");  l_hdr.fields[1].type = IBMI_FIELD_BIN;    l_hdr.fields[1].offset = 4u;  l_hdr.fields[1].length = 4u; l_hdr.fields[1].digits = 9u;
        snprintf(l_hdr.fields[2].name, 16u, "INVDT"); l_hdr.fields[2].type = IBMI_FIELD_PACKED; l_hdr.fields[2].offset = 8u;  l_hdr.fields[2].length = 5u; l_hdr.fields[2].digits = 8u;
        snprintf(l_hdr.fields[3].name, 16u, "PAID");  l_hdr.fields[3].type = IBMI_FIELD_PACKED; l_hdr.fields[3].offset = 13u; l_hdr.fields[3].length = 5u; l_hdr.fields[3].digits = 8u;
        snprintf(l_hdr.fields[4].name, 16u, "CODE");  l_hdr.fields[4].type = IBMI_FIELD_CHAR;   l_hdr.fields[4].offset = 18u; l_hdr.fields[4].length = 4u;
        CHECK(ibmi_store_open_memory(&l_hdr, NULL, NULL, 0u, IBMI_STORE_UPDATE, &s_hdr, serr, sizeof(serr)) == IBMI_STORE_OK,
              "HDR open failed: %s", serr);
        for (i = 0; i < 3u; i++) {
            wr_be32(r + 0u, (uint32_t)hdr_rows[i].id);
            wr_be32(r + 4u, (uint32_t)hdr_rows[i].cust);
            memcpy(r + 8u, hdr_rows[i].invdt, 5u);
            memcpy(r + 13u, hdr_rows[i].paid, 5u);
            for (c = 0; c < 4u; c++) r[18u + c] = ascii_to_ebcdic_byte(hdr_rows[i].code[c]);
            CHECK(ibmi_store_write(s_hdr, r, sizeof(r), NULL) == IBMI_STORE_OK, "HDR write failed");
        }
        jf = &m.job_files[m.n_job_files++];
        memset(jf, 0, sizeof(*jf));
        snprintf(jf->name, sizeof(jf->name), "HDR");
        snprintf(jf->format, sizeof(jf->format), "HDRF");
        jf->kind = PPC_FILE_DISK; jf->record_length = 22u; jf->field_count = 5u;
        for (i = 0; i < 5u; i++) {
            snprintf(jf->fields[i].name, sizeof(jf->fields[i].name), "%s", l_hdr.fields[i].name);
            jf->fields[i].type = (char)l_hdr.fields[i].type;
            jf->fields[i].offset = l_hdr.fields[i].offset;
            jf->fields[i].length = l_hdr.fields[i].length;
            jf->fields[i].digits = l_hdr.fields[i].digits;
        }
        jf->store = s_hdr; jf->rewind = mem_rewind; jf->read = mem_read; jf->close = mem_close;
    }
    {
        /* DET: ID(4B BIN) + LINE(4B BIN) + QTY(4B BIN) + CODE(4B A) + TAGNUM(4B A) = 20B */
        IbmiStoreLayout l_det;
        IbmiStore *s_det = NULL;
        uint8_t r[20];
        static const struct {
            int32_t id, line, qty;
            const char *code;
            const char *tagnum;
        } det_rows[3] = {
            {101, 2, 5,  "BX  ", "0042"},
            {101, 1, 10, "EA  ", "0015"},
            {102, 1, 3,  "EA  ", "0099"},
        };
        size_t i, c;
        PpcJobFile *jf;

        memset(&l_det, 0, sizeof(l_det));
        snprintf(l_det.name, sizeof(l_det.name), "DET");
        snprintf(l_det.format, sizeof(l_det.format), "DETF");
        l_det.record_length = 20u; l_det.field_count = 5u;
        snprintf(l_det.fields[0].name, 16u, "ID");     l_det.fields[0].type = IBMI_FIELD_BIN;  l_det.fields[0].offset = 0u;  l_det.fields[0].length = 4u; l_det.fields[0].digits = 9u;
        snprintf(l_det.fields[1].name, 16u, "LINE");   l_det.fields[1].type = IBMI_FIELD_BIN;  l_det.fields[1].offset = 4u;  l_det.fields[1].length = 4u; l_det.fields[1].digits = 9u;
        snprintf(l_det.fields[2].name, 16u, "QTY");    l_det.fields[2].type = IBMI_FIELD_BIN;  l_det.fields[2].offset = 8u;  l_det.fields[2].length = 4u; l_det.fields[2].digits = 9u;
        snprintf(l_det.fields[3].name, 16u, "CODE");   l_det.fields[3].type = IBMI_FIELD_CHAR; l_det.fields[3].offset = 12u; l_det.fields[3].length = 4u;
        snprintf(l_det.fields[4].name, 16u, "TAGNUM"); l_det.fields[4].type = IBMI_FIELD_CHAR; l_det.fields[4].offset = 16u; l_det.fields[4].length = 4u;
        CHECK(ibmi_store_open_memory(&l_det, NULL, NULL, 0u, IBMI_STORE_UPDATE, &s_det, serr, sizeof(serr)) == IBMI_STORE_OK,
              "DET open failed: %s", serr);
        for (i = 0; i < 3u; i++) {
            wr_be32(r + 0u, (uint32_t)det_rows[i].id);
            wr_be32(r + 4u, (uint32_t)det_rows[i].line);
            wr_be32(r + 8u, (uint32_t)det_rows[i].qty);
            for (c = 0; c < 4u; c++) r[12u + c] = ascii_to_ebcdic_byte(det_rows[i].code[c]);
            for (c = 0; c < 4u; c++) r[16u + c] = ascii_to_ebcdic_byte(det_rows[i].tagnum[c]);
            CHECK(ibmi_store_write(s_det, r, sizeof(r), NULL) == IBMI_STORE_OK, "DET write failed");
        }
        jf = &m.job_files[m.n_job_files++];
        memset(jf, 0, sizeof(*jf));
        snprintf(jf->name, sizeof(jf->name), "DET");
        snprintf(jf->format, sizeof(jf->format), "DETF");
        jf->kind = PPC_FILE_DISK; jf->record_length = 20u; jf->field_count = 5u;
        for (i = 0; i < 5u; i++) {
            snprintf(jf->fields[i].name, sizeof(jf->fields[i].name), "%s", l_det.fields[i].name);
            jf->fields[i].type = (char)l_det.fields[i].type;
            jf->fields[i].offset = l_det.fields[i].offset;
            jf->fields[i].length = l_det.fields[i].length;
            jf->fields[i].digits = l_det.fields[i].digits;
        }
        jf->store = s_det; jf->rewind = mem_rewind; jf->read = mem_read; jf->close = mem_close;
    }
    {
        /* LKP: LCODE(4B A) + LDESC(8B A) = 12B */
        IbmiStoreLayout l_lkp;
        IbmiStore *s_lkp = NULL;
        uint8_t r[12];
        static const struct { const char *code; const char *desc; } lkp_rows[2] = {
            {"EA  ", "EACH    "},
            {"BX  ", "BOX     "},
        };
        size_t i, c;
        PpcJobFile *jf;

        memset(&l_lkp, 0, sizeof(l_lkp));
        snprintf(l_lkp.name, sizeof(l_lkp.name), "LKP");
        snprintf(l_lkp.format, sizeof(l_lkp.format), "LKPF");
        l_lkp.record_length = 12u; l_lkp.field_count = 2u;
        snprintf(l_lkp.fields[0].name, 16u, "LCODE"); l_lkp.fields[0].type = IBMI_FIELD_CHAR; l_lkp.fields[0].offset = 0u; l_lkp.fields[0].length = 4u;
        snprintf(l_lkp.fields[1].name, 16u, "LDESC"); l_lkp.fields[1].type = IBMI_FIELD_CHAR; l_lkp.fields[1].offset = 4u; l_lkp.fields[1].length = 8u;
        CHECK(ibmi_store_open_memory(&l_lkp, NULL, NULL, 0u, IBMI_STORE_UPDATE, &s_lkp, serr, sizeof(serr)) == IBMI_STORE_OK,
              "LKP open failed: %s", serr);
        for (i = 0; i < 2u; i++) {
            for (c = 0; c < 4u; c++) r[c] = ascii_to_ebcdic_byte(lkp_rows[i].code[c]);
            for (c = 0; c < 8u; c++) r[4u + c] = ascii_to_ebcdic_byte(lkp_rows[i].desc[c]);
            CHECK(ibmi_store_write(s_lkp, r, sizeof(r), NULL) == IBMI_STORE_OK, "LKP write failed");
        }
        jf = &m.job_files[m.n_job_files++];
        memset(jf, 0, sizeof(*jf));
        snprintf(jf->name, sizeof(jf->name), "LKP");
        snprintf(jf->format, sizeof(jf->format), "LKPF");
        jf->kind = PPC_FILE_DISK; jf->record_length = 12u; jf->field_count = 2u;
        for (i = 0; i < 2u; i++) {
            snprintf(jf->fields[i].name, sizeof(jf->fields[i].name), "%s", l_lkp.fields[i].name);
            jf->fields[i].type = (char)l_lkp.fields[i].type;
            jf->fields[i].offset = l_lkp.fields[i].offset;
            jf->fields[i].length = l_lkp.fields[i].length;
        }
        jf->store = s_lkp; jf->rewind = mem_rewind; jf->read = mem_read; jf->close = mem_close;
    }

    call_args[0] = sqlca_addr;
    call_args[1] = sqlblk_addr;

    /* Test 1: CNF (OR) AND (OR) AND BETWEEN :H AND :H + ORDER BY INVDT DESC, ID
     * Filter: CheckPaid='Y' (unpaid only: 101, 103), CheckCust=0 (all custs),
     * INVDT BETWEEN 20260101 AND 20260228 -> expects 103 (20260215) then 101 (20260110) */
    memset(m.mem + sqlblk_addr, 0, 256u);
    wr_be32(m.mem + sqlblk_addr, 0x00800002u); /* OPEN C1 */
    m.mem[sqlblk_addr + 128u] = ascii_to_ebcdic_byte('Y');
    wr_be32(m.mem + sqlblk_addr + 129u, 0u);
    wr_be32(m.mem + sqlblk_addr + 133u, 0u);
    {
        static const uint8_t d_lo[5] = {0x02,0x02,0x60,0x10,0x1F};
        static const uint8_t d_hi[5] = {0x02,0x02,0x60,0x22,0x8F};
        memcpy(m.mem + sqlblk_addr + 137u, d_lo, 5u);
        memcpy(m.mem + sqlblk_addr + 142u, d_hi, 5u);
    }
    ppc_mem_unknown_clear_range(&m, sqlblk_addr, 256u);
    setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
    CHECK(invoke_site(&m, sites[0]) == 0 && rd_be32(m.mem + sqlca_addr + 12u) == 0u,
          "SQL OPEN C1 failed: %s", m.stop_msg);

    {
        static const int32_t want_ids[2] = {103, 101};
        size_t r;
        for (r = 0; r < 2u; r++) {
            wr_be32(m.mem + sqlblk_addr, 0x00800003u); /* FETCH C1 */
            setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
            CHECK(invoke_site(&m, sites[0]) == 0 && rd_be32(m.mem + sqlca_addr + 12u) == 0u,
                  "SQL FETCH C1[%zu] failed: %s", r, m.stop_msg);
            CHECK((int32_t)rd_be32(m.mem + sqlblk_addr + 128u) == want_ids[r],
                  "SQL FETCH C1[%zu]: got id %d want %d", r,
                  (int32_t)rd_be32(m.mem + sqlblk_addr + 128u), want_ids[r]);
        }
        /* Third fetch -> SQLCODE 100 (EOF) */
        wr_be32(m.mem + sqlblk_addr, 0x00800003u);
        setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
        CHECK(invoke_site(&m, sites[0]) == 0 && rd_be32(m.mem + sqlca_addr + 12u) == 100u,
              "SQL FETCH C1 EOF expected SQLCODE 100");
        wr_be32(m.mem + sqlblk_addr, 0x00800004u); /* CLOSE C1 */
        setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
        CHECK(invoke_site(&m, sites[0]) == 0, "SQL CLOSE C1 failed");
    }

    /* Test 2: JOIN + literal '' + SELECT INTO multi-field DS + FETCH FIRST 1 ROWS ONLY */
    {
        uint8_t want_box[8];
        size_t k;
        static const uint8_t z5[5] = {0x00,0x00,0x00,0x00,0x0F};
        memset(m.mem + sqlblk_addr, 0, 256u);
        wr_be32(m.mem + sqlblk_addr, 0x00800005u);
        wr_be32(m.mem + sqlblk_addr + 128u, 102u);       /* in 0: ID = 102 */
        memcpy(m.mem + sqlblk_addr + 132u, z5, 5u);      /* in 1: :H = 0 (true) */
        memcpy(m.mem + sqlblk_addr + 137u, z5, 5u);      /* in 2: PAID */
        ppc_mem_unknown_clear_range(&m, sqlblk_addr, 256u);
        setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
        CHECK(invoke_site(&m, sites[0]) == 0 && rd_be32(m.mem + sqlca_addr + 12u) == 0u,
              "SQL SELECT INTO JOIN failed: %s", m.stop_msg);
        /* Outputs start at 128 + 14 = 142: ID(4B)=102, ''(4B spaces), LDESC(8B)="BOX     " */
        CHECK(rd_be32(m.mem + sqlblk_addr + 142u) == 102u, "JOIN INTO ID mismatch");
        CHECK(m.mem[sqlblk_addr + 146u] == 0x40u && m.mem[sqlblk_addr + 149u] == 0x40u,
              "JOIN INTO literal '' should pad EBCDIC spaces");
        for (k = 0; k < 8u; k++) want_box[k] = ascii_to_ebcdic_byte("BOX     "[k]);
        CHECK(memcmp(m.mem + sqlblk_addr + 150u, want_box, 8u) == 0,
              "JOIN INTO LDESC mismatch");
    }

    /* Test 3: JOIN + correlated scalar subquery + RTRIM || concat + ORDER BY d.LINE */
    {
        uint8_t want_each[8], want_tag[5];
        size_t k;
        memset(m.mem + sqlblk_addr, 0, 256u);
        wr_be32(m.mem + sqlblk_addr, 0x00800007u); /* OPEN C2 */
        wr_be32(m.mem + sqlblk_addr + 128u, 101u); /* ID = 101 */
        ppc_mem_unknown_clear_range(&m, sqlblk_addr, 256u);
        setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
        CHECK(invoke_site(&m, sites[0]) == 0 && rd_be32(m.mem + sqlca_addr + 12u) == 0u,
              "SQL OPEN C2 failed: %s", m.stop_msg);

        wr_be32(m.mem + sqlblk_addr, 0x00800008u); /* FETCH C2 row 1 -> LINE=1, "EACH    ", "EA-OK" */
        setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
        CHECK(invoke_site(&m, sites[0]) == 0 && rd_be32(m.mem + sqlca_addr + 12u) == 0u,
              "SQL FETCH C2[0] failed: %s", m.stop_msg);
        CHECK(rd_be32(m.mem + sqlblk_addr + 128u) == 1u, "C2 ORDER BY LINE mismatch");
        for (k = 0; k < 8u; k++) want_each[k] = ascii_to_ebcdic_byte("EACH    "[k]);
        CHECK(memcmp(m.mem + sqlblk_addr + 132u, want_each, 8u) == 0,
              "C2 correlated scalar subquery LDESC mismatch");
        CHECK(rd_be16(m.mem + sqlblk_addr + 140u) == 5u,
              "C2 RTRIM||concat VARCHAR len=%u want 5",
              (unsigned)rd_be16(m.mem + sqlblk_addr + 140u));
        for (k = 0; k < 5u; k++) want_tag[k] = ascii_to_ebcdic_byte("EA-OK"[k]);
        CHECK(memcmp(m.mem + sqlblk_addr + 142u, want_tag, 5u) == 0,
              "C2 RTRIM||concat payload mismatch");

        wr_be32(m.mem + sqlblk_addr, 0x00800009u); /* CLOSE C2 */
        setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
        CHECK(invoke_site(&m, sites[0]) == 0, "SQL CLOSE C2 failed");
    }

    /* Test 4: Aggregates MAX(INT(TAGNUM))=99, SUM(QTY)=18, COUNT(*)=3 */
    memset(m.mem + sqlblk_addr, 0, 256u);
    wr_be32(m.mem + sqlblk_addr, 0x0080000Au);
    ppc_mem_unknown_clear_range(&m, sqlblk_addr, 256u);
    setup_scv_call(&m, SCV_SYSPTR_ADDR, call_args, 2u);
    CHECK(invoke_site(&m, sites[0]) == 0 && rd_be32(m.mem + sqlca_addr + 12u) == 0u,
          "SQL aggregates failed: %s", m.stop_msg);
    CHECK(rd_be32(m.mem + sqlblk_addr + 128u) == 99u
          && rd_be32(m.mem + sqlblk_addr + 132u) == 18u
          && rd_be32(m.mem + sqlblk_addr + 136u) == 3u,
          "SQL aggregates mismatch: max=%u sum=%u cnt=%u",
          rd_be32(m.mem + sqlblk_addr + 128u),
          rd_be32(m.mem + sqlblk_addr + 132u),
          rd_be32(m.mem + sqlblk_addr + 136u));

    ppc_machine_free(&m);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Suite 5: Hot-Path Performance & Resource Benchmark Gate            */
/* ------------------------------------------------------------------ */

static double monotonic_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static double process_cpu_ms(long *rss_kib_out)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    if (rss_kib_out != NULL) *rss_kib_out = ru.ru_maxrss;
    return (double)ru.ru_utime.tv_sec * 1e3 + (double)ru.ru_utime.tv_usec / 1e3
         + (double)ru.ru_stime.tv_sec * 1e3 + (double)ru.ru_stime.tv_usec / 1e3;
}

static int run_perf_and_resource_gate(void)
{
    enum { ITER_PER_DOMAIN = 10000u };
    PpcMachine m_db, m_ws, m_qmh;
    uint64_t db_sites[DB_STUB_COUNT], ws_sites[WS_STUB_COUNT], qmh_sites[2];
    const char *db_fmts[1] = {"TESTFMT"};
    const char *ws_fmts[2] = {"SFL01", "CTL01"};
    static const char *const enter_aid[1] = {"Enter"};
    static const StubEntrySpec qmh_zoned_specs[2] = {
        {NULL, NULL,                 PPC_STUB_UNKNOWN_RESULT_SCV, 0x440000E1u},
        {NULL, "zoned-to-packed-r3", PPC_STUB_BOUNDARY_HELPER,    0x4B800243u},
    };
    DbTestStep s_open  = {"b-open",  ABI_DB_OPEN,  0,  NULL,     0u, 0xF1, 0};
    DbTestStep s_w1    = {"b-w1",    ABI_DB_WRITE, 1,  "HOTROW", 0u, -1,   0};
    DbTestStep s_chain = {"b-chain", ABI_DB_CHAIN, 1,  NULL,     0u, 0xF1, 0};
    DbTestStep s_unlk  = {"b-unlk",  ABI_DB_UNLOCK,0,  NULL,     0u, -1,   0};
    WsTestStep w_open  = {"w-open",  ABI_WS_OPEN,  0,  0, NULL,         0u, 0,     0, 0, -1,   0};
    WsTestStep w_wr    = {"w-wr",    ABI_WS_WRITE_SFL, 1, 0, " HOT_SFL  ", 0u, 0,  0, 0, -1,   0};
    WsTestStep w_exf   = {"w-exf",   ABI_WS_EXFMT, 0,  0, NULL,         0u, 0xF1u, 1, 0, -1,   0};
    WsTestStep w_chn   = {"w-chn",   ABI_WS_CHAIN, 1,  0, NULL,         0u, 0,     0, 0, 0xF1, 0};
    WsTestStep w_upd   = {"w-upd",   ABI_WS_UPDATE,1, 55, "5HOT_SFL  ", 0u, 0,     0, 0, -1,   0};
    WsTestStep w_rdc   = {"w-rdc",   ABI_WS_READC, 1,  0, NULL,         0u, 0,     0, 0, 0xF0, 0};
    uint64_t snd_addrs[9], rcv_addrs[10];
    size_t alloc_before, hot_allocs;
    double t0, t1, wall_ms, ns_op, ops_sec, cpu0, cpu1;
    long rss_kib = 0;
    unsigned i;

    if (init_test_machine(&m_db, db_stub_specs, DB_STUB_COUNT, db_sites) != 0
            || attach_mem_db_file(&m_db, "TESTPF", "TESTFMT") != 0) {
        ppc_machine_free(&m_db);
        return -1;
    }
    build_guest_fcb(&m_db, "TESTPF", 0x00u, 0x00u, TEST_KEY_LEN, TEST_REC_LEN,
                    0x3Cu, db_fmts, 1u);
    CHECK(exec_db_step(&m_db, db_sites, &s_open) == 0
          && exec_db_step(&m_db, db_sites, &s_w1) == 0, "bench db setup failed");

    if (init_test_machine(&m_ws, ws_stub_specs, WS_STUB_COUNT, ws_sites) != 0
            || attach_synthetic_dspf(&m_ws, "TESTDSP", 1, enter_aid, 1u) != 0) {
        ppc_machine_free(&m_db);
        ppc_machine_free(&m_ws);
        return -1;
    }
    build_guest_fcb(&m_ws, "TESTDSP", 0x04u, 0x02u, 0u, SFL_REC_LEN, 0x30u,
                    ws_fmts, 2u);
    CHECK(exec_ws_step(&m_ws, ws_sites, &w_open) == 0
          && exec_ws_step(&m_ws, ws_sites, &w_wr) == 0, "bench ws setup failed");

    if (init_test_machine(&m_qmh, qmh_zoned_specs, 2u, qmh_sites) != 0
            || bind_api_identity(&m_qmh, "QMHSNDPM", SCV_SYSPTR_ADDR, "qmhsndpm") != 0
            || bind_api_identity(&m_qmh, "QMHRCVPM", SCV_SYSPTR_ADDR + 0x10u, "qmhrcvpm") != 0) {
        ppc_machine_free(&m_db);
        ppc_machine_free(&m_ws);
        ppc_machine_free(&m_qmh);
        return -1;
    }
    snd_addrs[0] = SCV_DATA_BASE + 0x000u; write_ebcdic_pad(&m_qmh, snd_addrs[0], "CPF9898", 7u);
    snd_addrs[1] = SCV_DATA_BASE + 0x010u; write_ebcdic_pad(&m_qmh, snd_addrs[1], "QCPFMSG   *LIBL     ", 20u);
    snd_addrs[2] = SCV_DATA_BASE + 0x030u; write_ebcdic_pad(&m_qmh, snd_addrs[2], "PING", 4u);
    snd_addrs[3] = SCV_DATA_BASE + 0x040u; wr_be32(m_qmh.mem + snd_addrs[3], 4u);
    snd_addrs[4] = SCV_DATA_BASE + 0x050u; write_ebcdic_pad(&m_qmh, snd_addrs[4], "*INFO", 10u);
    snd_addrs[5] = SCV_DATA_BASE + 0x060u; write_ebcdic_pad(&m_qmh, snd_addrs[5], "*", 10u);
    snd_addrs[6] = SCV_DATA_BASE + 0x070u; wr_be32(m_qmh.mem + snd_addrs[6], 0u);
    snd_addrs[7] = SCV_DATA_BASE + 0x080u;
    snd_addrs[8] = SCV_DATA_BASE + 0x090u; wr_be32(m_qmh.mem + snd_addrs[8], 16u);

    rcv_addrs[0] = SCV_DATA_BASE + 0x200u;
    rcv_addrs[1] = SCV_DATA_BASE + 0x100u; wr_be32(m_qmh.mem + rcv_addrs[1], 128u);
    rcv_addrs[2] = SCV_DATA_BASE + 0x110u; write_ebcdic_pad(&m_qmh, rcv_addrs[2], "RCVM0100", 8u);
    rcv_addrs[3] = SCV_DATA_BASE + 0x120u; write_ebcdic_pad(&m_qmh, rcv_addrs[3], "*", 10u);
    rcv_addrs[4] = SCV_DATA_BASE + 0x130u; wr_be32(m_qmh.mem + rcv_addrs[4], 0u);
    rcv_addrs[5] = SCV_DATA_BASE + 0x140u; write_ebcdic_pad(&m_qmh, rcv_addrs[5], "*ANY", 10u);
    rcv_addrs[6] = SCV_DATA_BASE + 0x150u; wr_be32(m_qmh.mem + rcv_addrs[6], 0u);
    rcv_addrs[7] = SCV_DATA_BASE + 0x160u; wr_be32(m_qmh.mem + rcv_addrs[7], 0u);
    rcv_addrs[8] = SCV_DATA_BASE + 0x170u; write_ebcdic_pad(&m_qmh, rcv_addrs[8], "*REMOVE", 10u);
    rcv_addrs[9] = SCV_DATA_BASE + 0x180u; wr_be32(m_qmh.mem + rcv_addrs[9], 16u);
    /* Warm up 1 send+rcv so lazy job_msgs queue is allocated on cold path. */
    setup_scv_call(&m_qmh, SCV_SYSPTR_ADDR, snd_addrs, 9u);
    CHECK(invoke_site(&m_qmh, qmh_sites[0]) == 0, "bench qmh warmup send failed");
    setup_scv_call(&m_qmh, SCV_SYSPTR_ADDR + 0x10u, rcv_addrs, 10u);
    CHECK(invoke_site(&m_qmh, qmh_sites[0]) == 0, "bench qmh warmup rcv failed");

    /* ---------------- HOT PATH: 40,000 ABI OPS ---------------- */
    alloc_before = g_alloc_calls;
    cpu0 = process_cpu_ms(NULL);
    t0 = monotonic_ns();

    for (i = 0; i < ITER_PER_DOMAIN / 2u; i++) {
        CHECK(exec_db_step(&m_db, db_sites, &s_chain) == 0, "bench db chain");
        CHECK(exec_db_step(&m_db, db_sites, &s_unlk) == 0, "bench db unlock");
    }
    for (i = 0; i < ITER_PER_DOMAIN / 4u; i++) {
        CHECK(exec_ws_step(&m_ws, ws_sites, &w_chn) == 0, "bench ws chain");
        CHECK(exec_ws_step(&m_ws, ws_sites, &w_upd) == 0, "bench ws update");
        CHECK(exec_ws_step(&m_ws, ws_sites, &w_exf) == 0, "bench ws exfmt");
        CHECK(exec_ws_step(&m_ws, ws_sites, &w_rdc) == 0, "bench ws readc");
    }
    for (i = 0; i < ITER_PER_DOMAIN / 2u; i++) {
        setup_scv_call(&m_qmh, SCV_SYSPTR_ADDR, snd_addrs, 9u);
        CHECK(invoke_site(&m_qmh, qmh_sites[0]) == 0, "bench qmh send");
        setup_scv_call(&m_qmh, SCV_SYSPTR_ADDR + 0x10u, rcv_addrs, 10u);
        CHECK(invoke_site(&m_qmh, qmh_sites[0]) == 0, "bench qmh rcv");
    }
    for (i = 0; i < ITER_PER_DOMAIN; i++) {
        m_qmh.gpr[3] = 0x0000000000F1F2F3ull;
        m_qmh.gpr[4] = 0xF4F5F6F7F8F9F0F1ull;
        m_qmh.partial[3] = m_qmh.partial[4] = 0;
        CHECK(invoke_site(&m_qmh, qmh_sites[1]) == 0, "bench zoned");
    }

    t1 = monotonic_ns();
    cpu1 = process_cpu_ms(&rss_kib);
    hot_allocs = g_alloc_calls - alloc_before;

    {
        unsigned total_ops = ITER_PER_DOMAIN + (ITER_PER_DOMAIN / 4u) * 4u
                           + ITER_PER_DOMAIN + ITER_PER_DOMAIN;
        wall_ms = (t1 - t0) / 1e6;
        ns_op = (t1 - t0) / (double)total_ops;
        ops_sec = (double)total_ops / ((t1 - t0) / 1e9);
        printf("abi-runtime-bench: ops=%u wall=%.2fms cpu=%.2fms "
               "ns/op=%.1f ops/s=%.0f rss=%ldKiB hot_allocs=%zu\n",
               total_ops, wall_ms, cpu1 - cpu0, ns_op, ops_sec,
               rss_kib, hot_allocs);
        CHECK(hot_allocs == 0u,
              "hot path performed %zu heap allocations (budget: 0)", hot_allocs);
        CHECK(ns_op < 50000.0,
              "hot path too slow: %.1f ns/op (budget: <50000 ns/op)", ns_op);
    }

    ppc_machine_free(&m_db);
    ppc_machine_free(&m_ws);
    ppc_machine_free(&m_qmh);
    return 0;
}

int main(void)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } suites[] = {
        {"db-abi-contracts",          run_db_contract_suite},
        {"subfile-abi-contracts",     run_ws_contract_suite},
        {"qmh-msgq-abi-contracts",    run_qmh_contract_suite},
        {"call-zoned-contracts",      run_call_and_zoned_suite},
        {"decimal-isa-store-contracts", run_decimal_isa_and_store_suite},
        {"sql-engine-contracts",      run_sql_engine_contract_suite},
        {"perf-resource-gate",        run_perf_and_resource_gate},
    };
    size_t i;

    for (i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
        if (suites[i].fn() != 0) {
            fprintf(stderr, "abi-runtime-test: FAILED suite '%s'\n",
                    suites[i].name);
            return 1;
        }
    }
    if (g_failures != 0) {
        return 1;
    }
    printf("abi-runtime-test: PASS (%zu data-driven suites, 0 failures)\n",
           sizeof(suites) / sizeof(suites[0]));
    return 0;
}
