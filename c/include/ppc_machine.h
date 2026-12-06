/* PowerPC-AS execution state and interpreter, a C port of the frozen
 * Python reference ppc_as.Interpreter (main 320edfa).
 *
 * Values are unsigned 64-bit; every wrapping operation masks explicitly.
 * Unknown register bits use a per-register 64-bit mask; unknown memory is
 * byte-granular.  Traps and boundary stops unwind to ppc_run().
 */
#ifndef PPC_MACHINE_H
#define PPC_MACHINE_H

#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ibmi_msgq.h"

#include "ppc_decode.h"

#define PPC_SENTINEL 0xfffffff0ull
#define PPC_MASK64 0xffffffffffffffffull
#define PPC_DIRTY_CHUNK 8192

/* Packed bit map, one bit per guest byte or 16-byte block.  Bit i is bit
 * (i & 63) of words[i >> 6], LSB-first, so an ascending index walk follows
 * ascending addresses.  Bits at or above nbits are never set, including in
 * the partial final word.
 *
 * These are raw storage operations: they never adjust machine counts, trace
 * dirty lists or the original-state history.  The semantic setters below do
 * all of that.  Range operations clamp to [0, nbits), treat an empty or fully
 * out-of-range request as a no-op, and count in bits; start+count never
 * overflows size_t.  The *_visit variants call the visitor once per changed
 * bit in ascending index order (set: newly set bits, clear: newly cleared
 * bits), which is how tracking records every changed address without a
 * per-byte loop in the raw path. */
typedef struct {
    uint64_t *words;
    size_t nbits;
} PpcBitSet;

typedef void (*PpcBitVisitor)(size_t index, void *context);

static inline size_t ppc_bitset_words(size_t nbits)
{
    return nbits / 64 + (nbits % 64 != 0);
}

static inline int ppc_bitset_test(const PpcBitSet *set, size_t index)
{
    return index < set->nbits
        && ((set->words[index >> 6] >> (index & 63)) & 1u) != 0;
}

static inline void ppc_bitset_set(PpcBitSet *set, size_t index)
{
    if (index < set->nbits) {
        set->words[index >> 6] |= 1ull << (index & 63);
    }
}

static inline void ppc_bitset_clear(PpcBitSet *set, size_t index)
{
    if (index < set->nbits) {
        set->words[index >> 6] &= ~(1ull << (index & 63));
    }
}

int ppc_bitset_init(PpcBitSet *set, size_t nbits);
void ppc_bitset_free(PpcBitSet *set);
void ppc_bitset_zero(PpcBitSet *set);
size_t ppc_bitset_set_range(PpcBitSet *set, size_t start, size_t count);
size_t ppc_bitset_clear_range(PpcBitSet *set, size_t start, size_t count);
size_t ppc_bitset_set_range_visit(PpcBitSet *set, size_t start,
                                  size_t count, PpcBitVisitor visit,
                                  void *context);
size_t ppc_bitset_clear_range_visit(PpcBitSet *set, size_t start,
                                    size_t count, PpcBitVisitor visit,
                                    void *context);
int ppc_bitset_any_range(const PpcBitSet *set, size_t start, size_t count);
size_t ppc_bitset_count_range(const PpcBitSet *set, size_t start,
                              size_t count);
size_t ppc_bitset_count(const PpcBitSet *set);
size_t ppc_bitset_next(const PpcBitSet *set, size_t from);
int ppc_bitset_equals(const PpcBitSet *left, const PpcBitSet *right);

/* Original unknown_mem state for the current trace step.  KNOWN means the
 * byte was known before this step and is now unknown; UNKNOWN means it was
 * unknown before and is now known.  NONE means untouched this step. */
typedef enum {
    PPC_TOUCH_NONE = 0,
    PPC_TOUCH_KNOWN = 1,
    PPC_TOUCH_UNKNOWN = 2
} PpcTouchState;

typedef struct {
    uint64_t value;
    uint64_t mask; /* 1 = unknown bit */
} PpcBits;

/* Native packed-conversion observation of addc + txer 1,0,40. */
#define PPC_SYSCONST_NO_DS 0
#define PPC_SYSCONST_DS    1

typedef struct {
    const char *site;   /* name used if the fold is unsound */
    uint64_t address;
    uint64_t operand;   /* a in addc a, c */
    int outcome;        /* PPC_SYSCONST_NO_DS or PPC_SYSCONST_DS */
} PpcSysconstEvidence;

typedef struct {
    uint64_t address;
    uint64_t value;
    uint64_t mask;
    uint64_t lo;            /* word interval from nibble bounds; unused when evidence is NULL */
    uint64_t hi;
    uint8_t nibble_lo[16];  /* k=0 is the least-significant nibble */
    uint8_t nibble_hi[16];
    const char *evidence;   /* NULL: no proven nibble bounds */
} PpcSystemConstant;

/* recording.program_field_sizes: a static offset and the number of bytes the
 * file runtime may have written there.  Built once at load (last duplicate
 * wins) and sorted by offset for the opaque-file-call lookup. */
typedef struct {
    uint64_t offset;
    uint64_t size;
} PpcFieldSize;

/* The corpus' largest recording.program_field_sizes is 222 entries. */
#define PPC_MAX_FIELD_SIZES 512

typedef struct {
    int reg;
    PpcBits value;
} PpcInputReg;

typedef struct {
    int reg;
    uint64_t base;
    uint32_t size;
    uint8_t bytes[32];
    uint8_t unknown_offsets[32];
    size_t n_unknown;
} PpcInputWindow;

typedef struct {
    uint64_t site;
    int lr_sentinel;
    uint64_t lr;
    PpcInputReg regs[4];
    size_t n_regs;
    PpcInputWindow windows[3];
    size_t n_windows;
} PpcInputs;

typedef enum {
    PPC_STUB_TRANSPARENT = 1,
    PPC_STUB_UNKNOWN_RESULT_HELPER,
    PPC_STUB_UNKNOWN_RESULT_SCV,
    PPC_STUB_COMPILER_HELPER,
    PPC_STUB_OPAQUE_INIT,
    PPC_STUB_OPAQUE_EPILOG,
    PPC_STUB_OPAQUE_MI,
    PPC_STUB_BOUNDARY,
    PPC_STUB_RECORDING_SCV,
    PPC_STUB_RECORDING_CALL,
    PPC_STUB_CONVERSION_HELPER,
    PPC_STUB_DSPLY,
    PPC_STUB_BOUNDARY_HELPER,
    PPC_STUB_OPAQUE_FILE_CALL
} PpcStubKind;

/* Where a stub's call event is recorded and where the stub returns. */
typedef enum {
    PPC_EVENT_NONE = 0,
    PPC_EVENT_SITE,
    PPC_EVENT_SITE_PLUS_4,
    PPC_EVENT_LR_MINUS_4
} PpcEventSite;

typedef enum {
    PPC_RETURN_NONE = 0,
    PPC_RETURN_SITE_PLUS_4,
    PPC_RETURN_LR
} PpcReturnPc;

struct Json;

typedef struct {
    uint32_t number;
    uint32_t size;
} PpcScvSize;

struct PpcMachine;
struct PpcStub;
struct PpcServiceDesc;
struct IbmiClJob;

typedef struct {
    void *file;
    char *buffer;
    size_t capacity;
} PpcServiceLog;

typedef int (*PpcServiceLogFn)(void *context,
                               const struct PpcServiceDesc *service,
                               const struct PpcStub *stub,
                               const char *program,
                               const char *superseded_rule);

int ppc_service_log_write(void *context,
                          const struct PpcServiceDesc *service,
                          const struct PpcStub *stub, const char *program,
                          const char *superseded_rule);

typedef struct {
    int reg;
    uint64_t value;
    uint64_t mask;
} PpcServiceRegOut;

typedef int (*PpcServiceCompute)(uint64_t input, PpcServiceRegOut *out,
                                 size_t *n_out, char *err,
                                 size_t err_size);

typedef struct {
    uint64_t address;
    uint8_t value;
} PpcResolvedByte;

typedef struct {
    uint64_t slot;
    uint64_t offset;
} PpcSpacePointer;

/* Selects the import/site behavior of one recording-call stub.  The stub
 * kind stays PPC_STUB_RECORDING_CALL so trace.c keeps writing its rule id;
 * the mode row provides the event/return metadata and the rule kind that
 * must match (plan mode "site" is rule kind "call-site"). */
typedef struct {
    const char *name;
    const char *rule_kind;
    PpcEventSite event_site;
    PpcReturnPc return_pc;
    int writes_lr;
} PpcStubModeDesc;

typedef struct PpcStub {
    uint64_t site;
    char name[80];
    int kind;
    int rule; /* index into PpcMachine.rules, or -1 */
    const PpcStubModeDesc *mode; /* recording stubs only */
    uint32_t word;
    PpcScvSize sizes[8];
    size_t n_sizes;
    uint32_t opaque[16];
    size_t n_opaque;
    int helper_copy;
    uint32_t max_len;
    uint32_t argument_size;
    uint64_t *written;
    size_t n_written;
    PpcResolvedByte *resolved;
    size_t n_resolved;
    PpcSpacePointer space_pointers[8];
    size_t n_space_pointers;
    uint64_t init_space;
    uint32_t init_size;
    uint64_t init_ccsid_addr;
    char label[128];
    const struct PpcServiceDesc *service;
    int service_rule;
    int service_supersedes_recording;
    char service_object[32];
} PpcStub;

/* One row per proven, opt-in guest service.  The key is the concrete object
 * identity plus boundary kind and selector.  Per-run bindings live on the
 * already-loaded stub and resolve before execution; existing stub dispatch
 * remains the fallback when no service is enabled. */
typedef struct PpcServiceDesc {
    const char *name;
    const char *boundary_kind;
    PpcStubKind stub_kind;
    uint32_t selector;
    const char *argument_descriptor;
    const char *result_descriptor;
    uint32_t reads_gpr;
    uint32_t writes_gpr;
    uint32_t clobbers_gpr;
    uint16_t clobbers_cr;
    uint16_t clobbers_xer;
    const char *tag_effects;
    const char *fault_effects;
    PpcServiceCompute compute;
    void (*run)(struct PpcMachine *machine, const struct PpcStub *stub,
                const struct PpcServiceDesc *service);
    /* Non-null for a runtime-import boundary: the service matches the
     * boundary label instead of the (always zero) boundary word. */
    const char *selector_name;
    /* Non-null for an scv 0x440000E1 program-call service: dispatch is by
     * the object identity ibmi_name_resolve() returns for the caller's r4
     * system pointer, never by the caller's program counter. */
    const char *identity_name;
} PpcServiceDesc;

typedef struct {
    uint64_t addr;
    uint8_t value;
} PpcRuleResponse;

/* Prepared response byte: sorted by (address, value), with the active
 * configuration's skip verdict folded in at setup. */
typedef struct {
    uint64_t addr;
    uint8_t value;
    uint8_t skip;
} PpcRuleByte;

/* One 16-byte block of the sorted response. */
typedef struct {
    uint64_t block;
    size_t first;
    size_t count;
    int eligible; /* at least one response byte is not skipped */
} PpcRuleBlock;

typedef struct {
    uint64_t start;
    uint64_t length;
} PpcRange;

typedef struct {
    char config[80]; /* empty for a rule-level list such as payload_skip */
    uint64_t *items;
    size_t count;
} PpcOffsetList;

/* Ordered inputs for one configuration: the n-th call of the rule in that
 * configuration must match items[n]. */
typedef struct {
    char config[80];
    PpcInputs *items;
    size_t count;
} PpcOccurrenceList;

/* A structured return parsed once from a rule's ``returns`` object.
 * ``payload`` is one contiguous size-byte block; ``missing`` is a parallel
 * flag per byte (1 = the exported byte was JSON null, so the whole return
 * region becomes unknown).  Kinds: buffer (write at the r3 descriptor's
 * address) and register (assemble into reg and set its partial mask). */
typedef enum {
    PPC_RETURN_KIND_NONE = 0,
    PPC_RETURN_KIND_BUFFER,
    PPC_RETURN_KIND_REGISTER
} PpcReturnKind;

typedef struct {
    PpcReturnKind kind;
    int reg;
    uint32_t size;
    uint8_t *payload;
    uint8_t *missing;
} PpcRuleReturn;

#define PPC_MAX_RETURN_BYTES 0x10000u
#define PPC_MAX_RETURN_REG_SIZE 8u

/* A record_buffers target: the rule key name, optionally bound to the exact
 * call site.  Matching uses the parsed rule key name and the computed call
 * site, never a stub name or id. */
typedef struct {
    int has_name;
    char name[80];
    int has_site;
    uint64_t site;
} PpcRecordTarget;

/* One dump-derived B1 part.  ``bytes``/``missing`` are parallel width-byte
 * arrays; a missing byte (JSON null) leaves the existing state untouched. */
typedef struct {
    uint32_t b1_offset;
    uint32_t width;
    uint8_t *bytes;
    uint8_t *missing;
} PpcRecordPart;

/* One emulator-owned record buffer pair parsed once from record_buffers.
 * ``pointer`` is a program-static offset; ``b0``/``b1`` are emulator
 * addresses; ``payload`` is one contiguous block and takes precedence over
 * ``parts`` (even when empty). */
typedef struct {
    uint64_t pointer;
    uint8_t prefix[8];
    uint64_t b0;
    uint64_t b1;
    PpcRecordTarget open_target;
    PpcRecordTarget fill_target;
    char fill_call_display[120];
    int has_payload_key;
    uint64_t payload_descriptor_offset;
    uint64_t payload_length_offset;
    uint8_t *payload_key;
    size_t payload_key_size;
    int has_payload;
    uint8_t *payload;
    size_t payload_size;
    PpcRecordPart *parts;
    size_t n_parts;
} PpcRecordBuffer;

#define PPC_MAX_RECORD_BUFFERS 32u
#define PPC_MAX_RECORD_PARTS 32u
#define PPC_MAX_RECORD_KEY 256u
#define PPC_MAX_RECORD_PAYLOAD 0x10000u

typedef struct {
    char id[80];
    char key_name[80]; /* recording.key.name, parsed with record_buffers */
    uint64_t site;
    int has_site;
    /* 1.0 single input, still parsed by fixture.c. */
    PpcRuleResponse *response;
    size_t n_response;
    uint64_t *skip;
    size_t n_skip;
    uint64_t *unknown;
    size_t n_unknown;
    PpcInputs inputs;
    int has_inputs;
    /* 1.1 ordered occurrences and per-configuration sets. */
    char mode[24]; /* "import", "scv-site", "call-site", or empty for 1.0 */
    PpcOccurrenceList *occurrences;
    size_t n_occurrences;
    PpcOffsetList *skip_by_config;
    size_t n_skip_by_config;
    PpcOffsetList *unknown_by_config;
    size_t n_unknown_by_config;
    PpcOffsetList payload_skip;
    PpcRuleReturn returns;
    PpcRecordBuffer *record_buffers;
    size_t n_record_buffers;
    /* Active configuration, prepared once per run by ppc_rules_prepare(). */
    PpcRuleByte *bytes;
    size_t n_bytes;
    PpcRuleBlock *blocks;
    size_t n_blocks;
    PpcRange *unknown_ranges;
    size_t n_unknown_ranges;
    int prepared;
    /* Set when a bound service replaces this rule for the run; its exported
     * inputs are then not required to be consumed. */
    int superseded;
} PpcRule;

typedef enum {
    PPC_ARG_NUMBER = 0,
    PPC_ARG_TEXT,
    PPC_ARG_NULL /* an absent pointer; serialized as JSON null, not 0 */
} PpcCallArgKind;

/* Text is UTF-8 with an explicit byte length; embedded NULs are kept.  The
 * buffer is owned by the PpcCall that holds it and is freed by
 * ppc_machine_free(), ppc_calls_release() or when the slot is reused.
 * Length/capacity are 32-bit because fixture memory is bounded well below
 * 4 GiB; no fixed-size buffer truncates a message. */
typedef struct {
    char *data;
    uint32_t length;   /* bytes, not counting the terminating NUL */
    uint32_t capacity; /* allocated bytes, including the NUL */
} PpcTextArg;

typedef struct {
    PpcCallArgKind kind;
    union {
        uint64_t number;
        PpcTextArg text;
    } value;
} PpcCallArg;

typedef struct {
    char name[80];
    PpcCallArg args[4];
    int n_args;
    uint64_t site;
} PpcCall;

typedef struct {
    uint64_t *items;
    size_t count;
    size_t capacity;
} PpcU64List;

typedef struct {
    uint64_t block;
    uint64_t tag;
} PpcTagEntry;

typedef struct {
    char name[24];
    uint64_t count;
} PpcCounter;

typedef struct {
    PpcTagEntry *items;
    size_t count;
    size_t capacity;
} PpcTagList;

/* Run-supplied job state for the record-store and data-area services.  The
 * store stays opaque here: the run installs the three operations so the
 * executor core does not link the storage library. */
#define PPC_MAX_JOB_FILES 16
#define PPC_MAX_JOB_DATA_AREAS 8
#define PPC_MAX_JOB_FILE_KEYS 8
#define PPC_MAX_JOB_FILE_FIELDS 32
#define PPC_MAX_DSPF_FORMATS 16
#define PPC_JOB_DATA_AREA_PACKED 1
#define PPC_JOB_DATA_AREA_CHAR 2
#define PPC_JOB_DATA_AREA_LGL 3
/* Record-store statuses aligned with IbmiStoreStatus and caller contracts. */
#define PPC_JOB_STORE_OK 0
#define PPC_JOB_STORE_NOT_FOUND 1
#define PPC_JOB_STORE_EOF 2
#define PPC_JOB_STORE_BOF 3
#define PPC_JOB_STORE_DUPLICATE_KEY 4
#define PPC_JOB_DSP_OK 0
#define PPC_JOB_DSP_EOF 1
#define PPC_MAX_OPM_EXC_HANDLERS 64u

typedef struct {
    char msg_id[8];
    uint64_t handler_pc;
    uint64_t range_start; /* 0 = unscoped (OPM); else inclusive code address */
    uint64_t range_end;   /* 0 = unscoped (OPM); else exclusive code address */
} PpcOpmExceptionHandler;

typedef enum {
    PPC_FILE_DISK = 0,
    PPC_FILE_DSPF = 1
} PpcFileKind;

/* One access-path key, in key order.  A file contract lists the caller's
 * expected keys as an array; no single-key shortcut.  ``length`` is the
 * key field's storage bytes, which the SETGT operand r4 carries. */
typedef struct {
    char name[32];
    uint32_t length;
    int ascending;
} PpcJobFileKey;

typedef struct {
    char name[32];
    char type;
    uint32_t offset;
    uint32_t length;
    uint32_t digits;
    uint32_t decimals;
    uint8_t has_dft;
    char dft_value[64];
} PpcJobFileField;

typedef struct {
    char name[32];
    char library[16];
    char format[32];
    char physical_file[32];
    uint32_t record_length;
    int logical;
    int unique;
    unsigned key_count;
    PpcJobFileKey keys[PPC_MAX_JOB_FILE_KEYS];
    unsigned field_count;
    PpcJobFileField fields[PPC_MAX_JOB_FILE_FIELDS];
    uint8_t *default_record; /* optional native record_length default row */
    void *store;
    int is_store_handle;     /* 0 = direct IbmiStore*, 1 = IbmiStoreHandle* */
    int backend_kind;        /* IbmiStoreBackendKind (0 = local, 1 = postgres) */
    int open;
    PpcFileKind kind;
    int indara;
    unsigned dspf_format_count;
    char dspf_formats[PPC_MAX_DSPF_FORMATS][32];
    uint32_t dspf_max_format_len;
    int (*setgt_high)(void *store);
    int (*rewind)(void *store);
    int (*read)(void *store, uint8_t *record, size_t capacity,
                uint64_t *ordinal);
    int (*readp)(void *store, uint8_t *record, size_t capacity,
                 uint64_t *ordinal);
    int (*chain)(void *store, const uint8_t *key, size_t key_len,
                 uint8_t *record, size_t capacity, uint64_t *ordinal);
    int (*setll)(void *store, const uint8_t *key, size_t key_len);
    int (*setgt)(void *store, const uint8_t *key, size_t key_len);
    int (*setll_probe)(void *store, const uint8_t *key, size_t key_len,
                       int *found_out, int *equal_out);
    int (*setgt_probe)(void *store, const uint8_t *key, size_t key_len,
                       int *found_out);
    uint64_t (*record_count)(void *store);
    int (*reade)(void *store, const uint8_t *key, size_t key_len,
                 uint8_t *record, size_t capacity, uint64_t *ordinal);
    int (*readpe)(void *store, const uint8_t *key, size_t key_len,
                  uint8_t *record, size_t capacity, uint64_t *ordinal);
    int (*write_record)(void *store, const uint8_t *record, size_t size);
    int (*update_record)(void *store, const uint8_t *record, size_t size);
    int (*delete_record)(void *store);
    int (*unlock_record)(void *store);
    void (*close)(void *store);
    void *dsp_session;
    void (*dsp_session_close)(void *session);
    void *dsp_script;
    void (*dsp_script_close)(void *script);
    size_t dsp_script_cursor;
    int (*dsp_write)(void *session, void *script, size_t *cursor,
                     const char *format, const uint8_t *indds,
                     const uint8_t *out_buf, size_t out_len,
                     char *err, size_t err_size);
    int (*dsp_write_rrn)(void *session, void *script, size_t *cursor,
                         const char *format, uint16_t rrn,
                         const uint8_t *indds,
                         const uint8_t *out_buf, size_t out_len,
                         char *err, size_t err_size);
    int (*dsp_update_rrn)(void *session, const char *format, uint16_t rrn,
                          const uint8_t *indds,
                          const uint8_t *out_buf, size_t out_len,
                          char *err, size_t err_size);
    int (*dsp_readc)(void *session, const char *format,
                     uint16_t *out_rrn, uint8_t *out_indds,
                     uint8_t *in_buf, size_t in_cap,
                     char *err, size_t err_size);
    int (*dsp_chain_rrn)(void *session, const char *format, uint16_t rrn,
                         uint8_t *out_indds,
                         uint8_t *in_buf, size_t in_cap,
                         char *err, size_t err_size);
    uint16_t (*dsp_lowest_rrn)(void *session, const char *format);
    int (*dsp_exfmt)(void *session, void *script, size_t *cursor,
                     const char *format, const uint8_t *indds,
                     const uint8_t *out_buf, size_t out_len,
                     uint8_t *out_aid, uint8_t *out_indds,
                     uint8_t *in_buf, size_t in_cap,
                     int *out_ka_ky_idx,
                     char *err, size_t err_size);
    uint64_t guest_in_ptr_slot;
    uint64_t guest_out_ptr_slot;
    uint64_t guest_in_buf;
    uint64_t guest_out_buf;
    uint32_t guest_in_cap;
    uint32_t guest_out_cap;
} PpcJobFile;

/* Cached runtime binding for an open ILE RPG file_block (RnfFile_T),
 * decoded once on _QRNX_OPEN from FCB+0x90 / f_base / UFCB so every hot-path
 * I/O call resolves in O(1) with zero parsing and zero allocation. */
typedef struct {
    uint64_t f_base;
    PpcJobFile *file;
    uint64_t infds_addr;
    uint32_t infds_len;
    uint64_t indds_addr;
    uint32_t buf_cap;
    uint8_t rpg_fmt10[10];
    uint8_t file_name10[10];
    uint8_t is_dspf;
} PpcRpgBinding;

typedef struct {
    char name[32];
    int type;
    unsigned digits;
    unsigned decimals;
    unsigned length;
    uint8_t value[16];
    /* Heap buffer used only when length > sizeof(value) (e.g. *CHAR > 16B);
     * freed in ppc_job_state_free().  Small *DEC, *LGL, and *CHAR stay inline. */
    uint8_t *ext_value;
    /* Backing .dtaara file path when resolved from *LIBL; empty for
     * in-memory --data-area or read-only .savf rows. */
    char path[512];
    /* The last value the IN *LOCK service retrieved from this row. */
    int64_t last_read;
    int last_read_valid;
} PpcJobDataArea;

static inline const uint8_t *ppc_job_data_area_bytes(const PpcJobDataArea *a)
{
    return a->ext_value != NULL ? a->ext_value : a->value;
}

/* One row of the job's user-space table.  Names are the caller's 20-byte
 * qualified EBCDIC positions; the contents live in the reserved arena at
 * ``address`` in the emulator's address space. */
#define PPC_USER_SPACE_MAX 8
#define PPC_USER_SPACE_NAME 20
#define PPC_USER_SPACE_ARENA_BYTES (64u * 1024u)
#define PPC_DB_BUFFER_ARENA_BYTES (64u * 1024u)
#define PPC_C_HEAP_ARENA_BYTES (64u * 1024u)
#define PPC_CL_ARENA_BYTES (16u * 1024u)
/* ADDNUM's fixture image has 251 segments; 128 overflowed at load.
 * Occupied-byte scans of a sparse 4 MiB object image need more rows;
 * register_occupied_spans coalesces into the previous span if this
 * cap is reached so image load still succeeds. */
#define PPC_OWNED_SPAN_MAX 2048
#define PPC_MAX_MEMBERS 8

typedef struct {
    char program[32];
    uint64_t object_base;
    uint64_t object_end;
    uint64_t static_base;
} PpcMemberSpan;
#define PPC_IDENTITY_SERVICE_MAX 32
#define PPC_MAX_JOB_MSGS IBMI_MSGQ_MAX_MSGS

typedef IbmiMsg PpcJobMsg;
typedef IbmiMsgQueue PpcJobMsgQueue;

/* Optional on-demand *LIBL resolver for RSLVSP (*PGM / *LIB) dynamic CALLs.
 * Returns 0 if the object exists in *LIBL (or specified library), 1 if not
 * found, -1 on error. */
typedef int (*PpcPgmResolveFn)(void *context, const char *name,
                               const char *library, int is_lib,
                               char *err, size_t err_size);

/* Optional dynamic *PGM invocation callback for scv 0x440000E1 on resolved
 * user *PGM system pointers (IBMI_NAME_PROGRAM).  arg_addrs[0..n_args-1] are
 * guest addresses in caller->mem for in/out parameter marshaling. */
typedef int (*PpcPgmCallFn)(void *context, struct PpcMachine *caller,
                            const char *program, const char *library,
                            const uint64_t *arg_addrs, size_t n_args,
                            char *err, size_t err_size);

/* Optional on-demand *LIBL resolver invoked when a file or DSPF is not yet
 * attached in machine->job_files[].  kind_hint is PPC_FILE_DISK,
 * PPC_FILE_DSPF, or -1 (any).  Returns 0 when resolved and appended to
 * machine->job_files[], 1 when not found, -1 on error (err populated). */
typedef int (*PpcFileResolveFn)(void *context, struct PpcMachine *machine,
                                const char *name, const char *library,
                                int kind_hint, int writable,
                                char *err, size_t err_size);

/* Optional on-demand *LIBL resolver invoked when a *DTAARA is not yet
 * attached in machine->job_data_areas[].  Returns 0 when resolved and
 * appended, 1 when not found, -1 on error (err populated). */
typedef int (*PpcDataAreaResolveFn)(void *context, struct PpcMachine *machine,
                                    const char *name, const char *library,
                                    char *err, size_t err_size);

#define PPC_SQL_MAX_PREPARED 8u
#define PPC_SQL_MAX_CURSORS 8u
#define PPC_SQL_MAX_COLS 64u

typedef struct {
    int in_use;
    uint64_t member_base;
    char name[32];
    char sql[512];
} PpcSqlPrepared;

typedef struct {
    char name[32];
    char type;       /* 'A', 'P', 'S', 'L', 'T', 'Z' */
    uint32_t offset;
    uint32_t length;
    uint32_t digits;
    uint32_t decimals;
} PpcSqlCursorCol;

typedef struct {
    int open;
    uint64_t member_base;
    char name[32];
    uint32_t row_stride;
    size_t col_count;
    PpcSqlCursorCol cols[PPC_SQL_MAX_COLS];
    size_t row_count;
    size_t pos;
    uint8_t *rows;
} PpcSqlCursor;

typedef struct {
    uint8_t name[PPC_USER_SPACE_NAME];
    uint32_t size;
    uint32_t capacity;
    uint8_t initial;
    uint64_t address;
} PpcUserSpace;

typedef struct PpcMachine {
    uint8_t *mem;
    size_t mem_size;
    size_t n_blocks;

    uint64_t gpr[32];
    uint64_t partial[32];
    /* 1 + index of the system-constant row a register was loaded from by
     * ld; 0 = no provenance.  Every register write clears it. */
    uint16_t sysconst_src[32];
    uint64_t lr;
    uint64_t ctr;
    uint64_t pc;

    uint8_t cr[8];
    uint16_t cr_unknown;    /* bit f = whole field unknown */
    uint16_t cr_so_unknown; /* bit f = SO bit alone unknown */
    uint16_t cr_lt_unknown; /* bit f = LT bit alone unknown (mcrxrt XER[40]) */

    uint8_t xer_so;
    uint8_t xer_ov;
    int8_t ca; /* -1 = None (unknown constant bits) */
    int8_t oc;
    int8_t ds;
    uint8_t fxcc;
    uint8_t xer_41;
    uint8_t xer_type;
    uint8_t xer_tag;
    uint16_t xer_unknown; /* bit (n-32) for XER bits 32..43 */
    uint16_t nibble_carry; /* bit k = carry/no-borrow out of nibble k (addc/subfc*) */
    uint16_t nibble_carry_unknown;

    uint64_t *mem_tags;
    uint8_t *tag_known;
    uint8_t *unknown_tags;
    PpcBitSet unknown_mem;
    PpcBitSet prot;
    uint8_t *opaque;
    size_t unknown_tags_count;
    size_t unknown_mem_count;
    size_t prot_count;
    size_t opaque_count;

    PpcSystemConstant *sysconst;
    size_t n_sysconst;

    PpcFieldSize field_sizes[PPC_MAX_FIELD_SIZES];
    size_t n_field_sizes;

    uint64_t steps;
    uint64_t step_limit;
    int halted;
    char halt_reason[4112];
    uint64_t unknown_count;
    uint64_t load_count;
    uint64_t store_count;
    uint64_t branch_count;
    PpcCounter opcode_counts[128];
    size_t n_opcode_counts;
    uint8_t opcode_slot[PPC_OP_COUNT]; /* slot + 1 for O(1) opcode_counts update */
    PpcCounter stub_counts[64];
    size_t n_stub_counts;
    void *decode_cache;         /* lazy 1024-entry (pc, word) decode cache */
    int tag_reg_known;
    uint64_t tag_reg;

    int guest_store;
    PpcBitSet gs_flag;
    PpcU64List gs_written;

    PpcStub *stubs;
    size_t n_stubs;
    uint16_t stub_hash[128]; /* 0 = empty, 1 + index = entry */
    int stub_hash_ready;
    const PpcStub *stub_hash_src;
    size_t stub_hash_n;
    uint64_t stub_min_site;
    uint64_t stub_max_site;
    size_t image_build_allocations;
    size_t image_build_peak_storage_bytes;
    PpcRule *rules;
    size_t n_rules;
    /* Set once ppc_rules_prepare() succeeds; ppc_run() reuses the prepared
     * tables while the active configuration still matches. */
    int rules_prepared;
    char rules_config[80];
    /* Per-run rule state: one counter per (rule, active configuration) and
     * bounded scratch shared by every recording-rule call. */
    uint64_t *rule_counts;
    size_t n_rule_counts;
    uint8_t *rule_flags;
    size_t n_rule_flags;
    uint64_t *rule_history;
    size_t n_rule_history;
    uint64_t *rule_tags;
    size_t n_rule_tags;
    PpcServiceLogFn service_log;
    void *service_log_context;
    uint64_t service_calls;
    uint64_t static_base;
    uint64_t code_base;
    char config[80];
    char entry[32];
    char program_name[32];
    char program_kind[32];
    /* --no-recording: replaying any recorded rule is a named stop.  The
     * progress gate counts only runs that end without one. */
    int no_recording;
    /* Current job user profile, ASCII, supplied by the run.  No default:
     * a service that needs it stops when the run did not supply one. */
    char job_user[64];
    int job_user_set;
    /* Optional deterministic ISO job timestamp ("YYYY-MM-DD-HH.MM.SS.MMMMMM").
     * When unset, SQL CURRENT DATE / CURRENT TIMESTAMP use UTC wall clock. */
    char job_timestamp[32];
    int job_timestamp_set;
    /* Run-supplied CL job state for the scv 0x440000E1 command service and
     * the scv 0x44000061 message stop.  NULL means those services are not
     * enabled. */
    struct IbmiClJob *cl_job;
    /* Verified Qcl_CHKBI data-import binding recorded from the loaded
     * object's binding_imports + pbv_imports during ILE init. */
    int has_chkbi_import;
    uint64_t chkbi_toc_offset;
    /* Static-storage QRNXIOU system-pointer slots discovered during ILE init
     * (size == 19u init entries when the module references QRNXIOU).  Left
     * untouched during pure recorded replays; populated on --no-recording or
     * when the data-area service is enabled. */
    uint64_t qrnxiou_sysptr_addrs[PPC_MAX_JOB_DATA_AREAS];
    size_t n_qrnxiou_sysptr_addrs;
    /* Files and data areas supplied by the run.  A service never invents a
     * missing row: it stops with a named reason instead. */
    PpcJobFile job_files[PPC_MAX_JOB_FILES];
    size_t n_job_files;
    PpcRpgBinding rpg_bindings[PPC_MAX_JOB_FILES];
    size_t n_rpg_bindings;
    PpcJobDataArea job_data_areas[PPC_MAX_JOB_DATA_AREAS];
    size_t n_job_data_areas;

    /* Job user-space table.  The contents arena is reserved once at machine
     * setup so the QUSCRTUS/QUSPTRUS call path performs no allocation. */
    PpcUserSpace user_spaces[PPC_USER_SPACE_MAX];
    size_t n_user_spaces;
    size_t user_space_used;
    uint64_t user_space_base;
    size_t user_space_arena_size;
    /* Loaded image/member spans.  Enabling a user-space service rejects an
     * arena that overlaps any of them. */
    PpcRange owned_spans[PPC_OWNED_SPAN_MAX];
    size_t n_owned_spans;
    PpcMemberSpan members[PPC_MAX_MEMBERS];
    size_t n_members;
    /* Identity-dispatch services share every scv 0x440000E1 recording-scv
     * stub; the caller's r4 pointer selects one row at the call. */
    const PpcServiceDesc *identity_services[PPC_IDENTITY_SERVICE_MAX];
    int identity_service_supersedes[PPC_IDENTITY_SERVICE_MAX];
    size_t n_identity_services;
    int user_space_prepared;
    /* Guest DB/DSPF record-buffer arena carved once at machine setup so
     * db-open allocates no host memory and leaves user_space_base intact. */
    size_t db_buffer_used;
    uint64_t db_buffer_base;
    size_t db_buffer_arena_size;
    int db_buffer_prepared;
    /* Guest C runtime heap arena carved once at machine setup so C startup
     * allocations (0x4B800983) allocate no host memory. */
    size_t c_heap_used;
    uint64_t c_heap_base;
    size_t c_heap_arena_size;
    int c_heap_prepared;
    /* Guest Qcl_CHKBI CL runtime table and work buffers carved once at
     * machine setup when running a 4 MiB image with --cl-job. */
    uint64_t cl_arena_base;
    size_t cl_arena_size;
    /* Job SQL cursor state materialized on QSQROUTE OPEN C1 and released on
     * machine destruction. */
    PpcSqlPrepared sql_prepared[PPC_SQL_MAX_PREPARED];
    PpcSqlCursor sql_cursors[PPC_SQL_MAX_CURSORS];

    /* unknown_mem is the one set whose mutations are net-tracked per step:
     * two bits per byte hold "originally known" and "originally unknown". */
    PpcBitSet unk_touch_known;
    PpcBitSet unk_touch_unknown;
    PpcU64List unk_touch_list;

    jmp_buf jump;
    int stop_kind; /* 0 none, 1 trap, 2 boundary, 3 check failure */
    char stop_msg[4096];

    PpcCall calls[8];
    size_t n_calls;

    PpcOpmExceptionHandler opm_exc_handlers[PPC_MAX_OPM_EXC_HANDLERS];
    size_t opm_exc_handler_count;

    uint8_t *prev_mem; /* allocated by the trace writer */
    /* Trace-only 8 KiB dirty-chunk map: a write marks its chunks and the
     * trace writer rescans only those chunks instead of all of memory. */
    uint8_t *dirty_chunks;
    size_t dirty_chunk_count;
    /* Trace-only set-mutation tracking (allocated by ppc_trace_init): one
     * shared per-block map for tags/unknown tags/opaque results and one
     * per-PPC_DIRTY_CHUNK map for protection changes.  The lists hold the
     * marked indexes so a step never scans the whole set. */
    uint8_t *trace_block_dirty;
    PpcU64List trace_block_dirty_list;
    uint8_t *trace_prot_dirty;
    PpcU64List trace_prot_dirty_list;
    void (*trace_begin)(void *context);
    void (*trace_end)(void *context);
    void *trace_context;
    PpcFileResolveFn file_resolver;
    void *file_resolver_context;
    PpcDataAreaResolveFn data_area_resolver;
    void *data_area_resolver_context;
    PpcPgmResolveFn program_resolver;
    void *program_resolver_context;
    PpcPgmCallFn call_program;
    void *call_program_context;
    /* Borrowed PostgreSQL client (IbmiPgClient *) + default schema when
     * ppcrun is invoked with --pg / IBMI_PG_CONNINFO.  Owned and closed by
     * the caller after ppc_machine_free(). */
    void *pg_client;
    char pg_schema[64];
    /* Lazily allocated job message queue (QMHSNDPM/QMHRMVPM/QMHRCVPM),
     * owned by PpcMachine (or shared pointer from parent when job_msgs_shared=1);
     * freed in ppc_job_state_free() when !job_msgs_shared. */
    PpcJobMsgQueue *job_msgs;
    int job_msgs_shared;
} PpcMachine;

/* One row per stub kind: the single parse/dispatch description.  ``parse``
 * stays NULL until the fixture reader owns the 1.1 keys (T89 merge); the
 * run pointer and the event/return metadata are complete now. */
typedef struct {
    const char *name;
    PpcStubKind kind;
    int needs_word;
    int needs_rule;
    PpcEventSite event_site;
    PpcReturnPc return_pc;
    int writes_lr;
    int (*parse)(PpcStub *stub, const struct Json *item, char *err,
                 size_t err_size);
    void (*run)(PpcMachine *machine, const PpcStub *stub);
} PpcStubKindDesc;

void ppc_machine_init(PpcMachine *machine, size_t mem_size);
void ppc_machine_free(PpcMachine *machine);

/* Seed per-nibble bounds from measured value/mask.  A fully known nibble
 * has lo=hi; a fully unknown nibble is 0..15. */
void ppc_sysconst_nibble_seed(uint8_t lo[16], uint8_t hi[16],
                              uint64_t value, uint64_t mask);
/* Fold one native observation with bottom-up carry reasoning.  Returns 0,
 * or -1 with reject set to the site name (an unsound fold is rejected by
 * name and does not change the bounds). */
int ppc_sysconst_nibble_fold(uint8_t lo[16], uint8_t hi[16],
                             const PpcSysconstEvidence *obs,
                             char *reject, size_t reject_size);
/* Fill nibble bounds, word lo/hi and evidence from the evidence table
 * keyed by address.  Measured value/mask stay as loaded; unlisted
 * addresses keep evidence NULL. */
void ppc_sysconst_apply_bounds(PpcSystemConstant *row);
void ppc_sysconst_apply_bounds_all(PpcSystemConstant *rows, size_t count);

/* Run-supplied job state.  Lookups return NULL instead of a default row.
 * ppc_job_state_free() invokes each file's installed close operation. */
PpcJobFile *ppc_job_file(PpcMachine *machine, const char *name);
/* Look up a job file by name, invoking machine->file_resolver on demand if
 * installed and the file is not yet attached.  kind_hint is PPC_FILE_DISK,
 * PPC_FILE_DSPF, or -1 (any).  On resolver error sets *err_out (if non-NULL)
 * and returns NULL. */
PpcJobFile *ppc_job_file_resolve(PpcMachine *machine, const char *name,
                                 const char *library, int kind_hint,
                                 int writable, char *err_out,
                                 size_t err_size);
PpcJobDataArea *ppc_job_data_area(PpcMachine *machine, const char *name);
PpcJobDataArea *ppc_job_data_area_resolve(PpcMachine *machine,
                                          const char *name,
                                          const char *library,
                                          char *err_out, size_t err_size);
int ppc_opm_exception_add(PpcMachine *machine, const char *msg_id,
                          uint64_t handler_pc);
int ppc_exception_add_range(PpcMachine *machine, const char *msg_id,
                            uint64_t handler_pc, uint64_t range_start,
                            uint64_t range_end);
int ppc_opm_exception_lookup(const PpcMachine *machine, const char *msg_id,
                             uint64_t *handler_pc_out);
int ppc_exception_lookup_at(const PpcMachine *machine, uint64_t site,
                            const char *msg_id, uint64_t *handler_pc_out);
void ppc_job_state_free(PpcMachine *machine);
/* Packed storage used by the caller value buffer (15 digits) and by the
 * data-area table rows.  Length is the storage bytes for the digit count. */
int ppc_job_packed_length(unsigned digits);
int ppc_job_packed_encode(int64_t value, unsigned digits, uint8_t *out,
                          size_t out_size);
int ppc_job_packed_decode(const uint8_t *in, size_t in_size, unsigned digits,
                          int64_t *value);
/* Validate an ISO-26 timestamp "YYYY-MM-DD-HH.MM.SS.MMMMMM" (calendar +
 * clock fields).  Returns 1 if valid, 0 otherwise. */
int ppc_job_valid_iso_timestamp(const char *s);

/* Parse recording.program_field_sizes into machine->field_sizes.  An absent
 * key is an empty table; explicit null or any other non-array is rejected
 * (Python iterates the value and rejects null).  Duplicate offsets keep the
 * last JSON entry, then the table is sorted by offset.  Shared by fixture
 * loading and the frozen stub-kind units. */
int ppc_field_sizes_parse(PpcMachine *machine, struct Json *recording,
                          char *err, size_t err_size);

uint64_t ppc_reg(const PpcMachine *machine, int reg);
uint64_t ppc_reg_or_zero(const PpcMachine *machine, int reg);
void ppc_set_reg(PpcMachine *machine, int reg, uint64_t value);

void ppc_read(PpcMachine *machine, uint64_t addr, size_t size,
              uint64_t *out);
uint64_t ppc_read_u8(PpcMachine *machine, uint64_t addr);
uint64_t ppc_read_u16(PpcMachine *machine, uint64_t addr);
uint64_t ppc_read_u32(PpcMachine *machine, uint64_t addr);
uint64_t ppc_read_u64(PpcMachine *machine, uint64_t addr);
void ppc_check(PpcMachine *machine, uint64_t addr, size_t size);
void ppc_write(PpcMachine *machine, uint64_t addr, size_t size,
               uint64_t value);
void ppc_write_bytes(PpcMachine *machine, uint64_t addr,
                     const uint8_t *data, size_t length);
void ppc_set_tag(PpcMachine *machine, uint64_t addr, uint64_t tag);
void ppc_mark_unknown(PpcMachine *machine, uint64_t start, size_t size);
void ppc_mark_unknown_addrs(PpcMachine *machine, const uint64_t *addrs,
                            size_t count);

/* Net-tracked unknown_mem helpers.  The range forms maintain the count, the
 * per-step original-state history and the trace dirty lists exactly like the
 * single-address forms; the tracing path enumerates changed bits once, in
 * ascending address order. */
int ppc_mem_unknown(const PpcMachine *machine, uint64_t addr);
void ppc_mem_unknown_add(PpcMachine *machine, uint64_t addr);
void ppc_mem_unknown_clear(PpcMachine *machine, uint64_t addr);
void ppc_mem_unknown_add_range(PpcMachine *machine, uint64_t start,
                               size_t size);
void ppc_mem_unknown_clear_range(PpcMachine *machine, uint64_t start,
                                 size_t size);
int ppc_mem_unknown_any(const PpcMachine *machine, uint64_t start,
                        size_t size);

/* Protection and guest-store flag accessors. */
int ppc_mem_protected(const PpcMachine *machine, uint64_t addr);
void ppc_mem_protect_add_range(PpcMachine *machine, uint64_t start,
                               size_t size);
void ppc_mem_protect_clear_range(PpcMachine *machine, uint64_t start,
                                 size_t size);
int ppc_gs_flag(const PpcMachine *machine, uint64_t addr);
void ppc_gs_flag_set(PpcMachine *machine, uint64_t addr);
void ppc_gs_flag_clear(PpcMachine *machine, uint64_t addr);
void ppc_gs_flag_clear_range(PpcMachine *machine, uint64_t start,
                             size_t size);

/* Two-bit original-state history; set clears the previous state.  The list
 * reset is what a completed or skipped trace step calls after it consumed
 * the recorded states. */
PpcTouchState ppc_unk_touch_state(const PpcMachine *machine, uint64_t addr);
void ppc_unk_touch_set(PpcMachine *machine, uint64_t addr,
                       PpcTouchState state);
void ppc_unk_touch_clear_list(PpcMachine *machine);

/* Set snapshots used by the delta writer. */
void ppc_tag_list_add(PpcTagList *list, uint64_t block, uint64_t tag);
void ppc_tag_list_free(PpcTagList *list);
void ppc_u64_list_free(PpcU64List *list);
int ppc_u64_list_reserve(PpcU64List *list, size_t capacity);
/* Record one loaded image/member span.  Overlap with the user-space arena
 * is a named setup error when a user-space service is enabled.  Zero-filled
 * spans are owned: occupancy is the loader's descriptor, not nonzero bytes. */
int ppc_machine_add_owned_span(PpcMachine *machine, uint64_t start,
                               uint64_t length);
/* Register contiguous nonzero or tagged blocks as owned spans.  Arena
 * protection uses the loader's segment/member descriptors; this scan is
 * kept for tests that plant occupancy without a view. */
int ppc_machine_register_occupied_spans(PpcMachine *machine);

/* Trace-only set tracking.  Allocated by ppc_trace_init(), cleared after a
 * processed step or a skipped row, and freed with the trace or machine. */
void ppc_trace_track_init(PpcMachine *machine);
void ppc_trace_track_clear(PpcMachine *machine);
void ppc_trace_track_free(PpcMachine *machine);

const PpcStub *ppc_stub_at(const PpcMachine *machine, uint64_t pc);
const PpcStubKindDesc *ppc_stub_kind_desc(int kind);
const PpcStubKindDesc *ppc_stub_kind_by_name(const char *name);
const PpcStubModeDesc *ppc_stub_mode_by_name(const char *name);
const PpcServiceDesc *ppc_service_by_name(const char *name);
/* Add unplanned fixed-word SCV sites to the stub table: the CL command
 * message service (0x44000061) appears in every CL program but the frozen
 * plans only list the command transport word.  Setup-time only. */
int ppc_stub_add_word_sites(PpcMachine *machine, uint32_t word,
                            const char *name);
/* Scan one procedure's code buffer at code_addr for fixed-word SCV sites and
 * register any unplanned ones.  Setup-time only. */
int ppc_stub_add_code_scvs(PpcMachine *machine, uint64_t code_addr,
                           const uint8_t *code, size_t len, uint32_t word,
                           const char *name);
int ppc_service_enable(PpcMachine *machine, const char *name,
                       const char *argument_descriptor,
                       int supersedes_recording, char *err,
                       size_t err_size);
/* Enable every service in service_descriptors[] whose boundary/import/helper/
 * SCV selector matches the stubs loaded on machine.  Skips cl-command and
 * cl-message (driven by CL job setup); skips non-CL 0x440000E1 identity
 * services when include_identity_scvs is 0.  Returns count enabled or -1. */
int ppc_services_enable_auto(PpcMachine *machine, int include_identity_scvs,
                             int supersedes_recording,
                             char *err, size_t err_size);
/* Populate any static-storage QRNXIOU system-pointer slots recorded during
 * ILE init with the 16-byte *PGM QRNXIOU handle.  Called on --no-recording
 * and when the data-area service is enabled so pure recorded replays keep
 * their initial object bytes untouched. */
int ppc_populate_qrnxiou_sysptrs(PpcMachine *machine, char *err,
                                 size_t err_size);
/* Complete an scv 0x440000E1 CL runtime call cleanly: clobber volatile ABI
 * registers, set r3=0 (known), and advance pc to site+4. */
void ppc_scv_return_ok(PpcMachine *machine, uint64_t site);
/* Transfer control from an scv site to an exception monitor handler (e.g.
 * ILE CL MONMSG), restoring the caller TOC from 32(r1) when readable and
 * clobbering volatile registers. */
void ppc_scv_transfer_exception(PpcMachine *machine, uint64_t handler_pc);
/* Populate a 1-parameter PEP argument block at machine->gpr[3] for --cl-job
 * fixture runs that accept --pep-arg without --srvpgm. */
int ppc_machine_set_pep_arg(PpcMachine *machine, const uint8_t *bytes,
                            size_t len, char *err, size_t err_size);
/* Write the job's user-space table and contents as one JSON object.  Used by
 * the run's acceptance hook; the service call path itself never allocates. */
int ppc_user_space_write_json(const PpcMachine *machine, const char *path);
/* Parse one 1.1 rule's ``returns`` object into rule->returns.  Shared by the
 * fixture reader and the frozen stub-case parser; strict and allocation-safe
 * (a failed parse leaves an empty, destructible return). */
int ppc_rule_returns_parse(PpcRule *rule, const struct Json *item,
                           char *err, size_t err_size);
/* Parse one 1.1 rule's ``record_buffers`` array into rule->record_buffers.
 * Shared by the fixture reader and the frozen stub-case parser; every
 * array/buffer is bounded, the payload is one contiguous block, and a
 * failed parse frees what it built (destructible via the free below). */
int ppc_rule_record_buffers_parse(PpcRule *rule, const struct Json *item,
                                  char *err, size_t err_size);
void ppc_rule_record_buffers_free(PpcRule *rule);
#ifdef PPC_FIXTURE_TEST_ALLOC
/* Test-only allocation injection for the record-buffer parser; the test
 * binary links a fixture.c built with PPC_FIXTURE_TEST_ALLOC. */
void ppc_fixture_test_alloc_reset(void);
void ppc_fixture_test_alloc_fail_at(size_t index);
size_t ppc_fixture_test_alloc_count(void);
#endif
void ppc_calls_release(PpcMachine *machine);
void ppc_run_stub(PpcMachine *machine, const PpcStub *stub);
int ppc_rules_prepare(PpcMachine *machine, char *err, size_t err_size);
void ppc_rules_reset(PpcMachine *machine);
int ppc_rules_complete(const PpcMachine *machine, char *err, size_t err_size);
void ppc_run_recording_rule(PpcMachine *machine, const PpcStub *stub);
void ppc_capture_inputs(const PpcMachine *machine, uint64_t site,
                        PpcInputs *out);
int ppc_compare_inputs(const PpcInputs *expected, const PpcInputs *actual,
                       char *details, size_t details_size);
void ppc_apply_recording(PpcMachine *machine, const PpcRule *rule,
                         uint64_t site);

_Noreturn void ppc_trap(PpcMachine *machine, const char *fmt, ...);
_Noreturn void ppc_boundary_stop(PpcMachine *machine, const char *fmt, ...);
_Noreturn void ppc_check_failure(PpcMachine *machine, const char *fmt, ...);

/* One Interpreter.step(); traps/boundary stops unwind to ppc_run's jmp_buf. */
void ppc_step(PpcMachine *machine);
/* Run until halted; returns machine->stop_kind (0 normal). */
int ppc_run(PpcMachine *machine, uint64_t max_steps);

#endif /* PPC_MACHINE_H */
