/* Display-file (DSPF) layout and scripted workstation.
 *
 * The parser is the DSPF mode of src/ibmi_dds.c: it reuses that file's DDS
 * lexer and PF/LF reference resolver, then publishes the record-format table
 * below.  The workstation in src/ibmi_dsp.c is a small 5250 model with one
 * 24x80 screen buffer and one subfile array per SFL record format.
 *
 * Linking note: libibmi.a is a self-contained superset of libibmidsp.a.
 * Link either libibmi.a alone or libibmidsp.a standalone — do not combine
 * both under -Wl,--whole-archive.
 */
#ifndef IBMI_DSP_H
#define IBMI_DSP_H

#include "ibmi_store.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define IBMI_DSP_MAX_FORMATS 16
#define IBMI_DSP_MAX_FIELDS 256
#define IBMI_DSP_MAX_KEYS 32
#define IBMI_DSP_MAX_EFFECTS 48
#define IBMI_DSP_MAX_IGNORED 32
#define IBMI_DSP_MAX_NAME 32
#define IBMI_DSP_MAX_LITERAL 128
#define IBMI_DSP_MAX_PATH 4096
#define IBMI_DSP_MAX_SCRIPT_STEPS 256
#define IBMI_DSP_MAX_ASSIGNMENTS 32
#define IBMI_DSP_MAX_INDICATORS 99
#define IBMI_DSP_SCREEN_ROWS 24
#define IBMI_DSP_SCREEN_COLS 80
#define IBMI_DSP_MAX_ROWS 27
#define IBMI_DSP_MAX_COLS 132

/* Layout and AID facts that native evidence has not independently mapped
 * are provisional. Code must not treat a provisional fact as a proven
 * guest layout or AID. */
#define IBMI_DSP_PROVEN 0
#define IBMI_DSP_PROVISIONAL 1

typedef enum {
    IBMI_DSP_ENTRY_FIELD,
    IBMI_DSP_ENTRY_LITERAL,
    IBMI_DSP_ENTRY_SYSTEM
} IbmiDspEntryKind;

typedef enum {
    IBMI_DSP_USAGE_BOTH = 'B',
    IBMI_DSP_USAGE_INPUT = 'I',
    IBMI_DSP_USAGE_OUTPUT = 'O',
    IBMI_DSP_USAGE_HIDDEN = 'H'
} IbmiDspUsage;

typedef struct {
    uint8_t number;
    uint8_t negated;
} IbmiDspIndicator;

/* Up to three option indicators ANDed on one DDS line. count==0 is
 * unconditional. Several effects of the same kind OR across lines. */
typedef struct {
    uint8_t count;
    IbmiDspIndicator indicators[3];
} IbmiDspCondition;

typedef enum {
    IBMI_DSP_EFFECT_SFLDSP = 1,
    IBMI_DSP_EFFECT_SFLDSPCTL,
    IBMI_DSP_EFFECT_SFLCLR,
    IBMI_DSP_EFFECT_SFLNXTCHG,
    IBMI_DSP_EFFECT_SFLEND,
    IBMI_DSP_EFFECT_DSPATR_ND,
    IBMI_DSP_EFFECT_CHANGE,
    IBMI_DSP_EFFECT_CHECK,
    IBMI_DSP_EFFECT_MAPVAL,
    IBMI_DSP_EFFECT_PAGEDOWN,
    IBMI_DSP_EFFECT_PAGEUP
} IbmiDspEffectKind;

typedef struct {
    uint8_t kind;
    uint8_t status; /* IBMI_DSP_PROVEN or IBMI_DSP_PROVISIONAL */
    IbmiDspCondition condition;
    uint8_t response_indicator;
    int16_t field_index; /* -1 = format/file level */
    char value[32];
} IbmiDspEffect;

typedef struct {
    char name[IBMI_DSP_MAX_NAME];
    char reference[IBMI_DSP_MAX_NAME];
    char ref_file[IBMI_DSP_MAX_NAME];
    char text[IBMI_DSP_MAX_LITERAL];
    char datfmt[8];
    char edit_code[8];
    unsigned line;
    uint16_t row;
    uint16_t col;
    /* Declared DDS width (character positions) and numeric precision.
     * For numeric fields `length` is the screen width after the edit
     * code's sign, decimal point and comma positions; `digits` is the
     * DDS digit count and `buffer_length` the zoned buffer size. */
    uint16_t length;
    uint16_t digits;
    uint16_t decimals;
    /* Bytes this entry occupies in the RPG record-format buffer. */
    uint16_t buffer_length;
    /* Byte offset from the start of the record-format buffer; -1 for
     * literals and system fields (DATE/TIME), which have no program data.
     * DDS-derived offsets are provisional until a native map confirms them. */
    int32_t buffer_offset;
    char type;        /* declared DDS type: A P S Y L T Z (0 = default) */
    char buffer_type; /* buffer encoding: A S L T Z */
    uint8_t usage;
    uint8_t entry_kind;
    uint8_t is_reference;
    uint8_t has_declared_type;
    uint8_t sflrcdnbr;
    uint8_t layout_status;
    uint8_t indicator_count;
    IbmiDspIndicator indicators[3];
} IbmiDspField;

typedef struct {
    char kind; /* 'A' = CA, 'F' = CF */
    uint8_t key;
    uint8_t aid;
    uint8_t aid_status;
    uint8_t response_indicator;
    IbmiDspCondition condition;
    char text[IBMI_DSP_MAX_NAME];
} IbmiDspCommandKey;

typedef struct {
    char name[IBMI_DSP_MAX_NAME];
    unsigned line;
    uint16_t buffer_length;
    uint16_t field_count;
    uint16_t sflpag;
    uint16_t sflsiz;
    char sfl_name[IBMI_DSP_MAX_NAME];    /* SFLCTL: target SFL format */
    char sflctl_name[IBMI_DSP_MAX_NAME]; /* SFL: controlling format */
    char sflend_kind[16];
    uint8_t is_sfl;
    uint8_t is_sflctl;
    uint8_t overlay;
    uint8_t keep;
    uint8_t assume;
    uint8_t putovr;
    uint8_t print;
    uint8_t errsfl;
    uint8_t layout_status;
    uint16_t key_count;
    uint16_t effect_count;
    uint8_t option_ind_count;
    uint8_t response_ind_count;
    uint8_t option_inds[99];
    uint8_t response_inds[99];
    IbmiDspField fields[IBMI_DSP_MAX_FIELDS];
    IbmiDspCommandKey keys[IBMI_DSP_MAX_KEYS];
    IbmiDspEffect effects[IBMI_DSP_MAX_EFFECTS];
} IbmiDspFormat;

typedef struct {
    char name[IBMI_DSP_MAX_NAME];
    unsigned count;
} IbmiDspIgnored;

typedef struct {
    const char *name;
    uint8_t fn;     /* 0 = not an Fn key, 1-24 = F1-F24 */
    uint8_t aid;    /* 0 if the byte is uncited */
    uint8_t status; /* IBMI_DSP_PROVEN or IBMI_DSP_PROVISIONAL */
} IbmiDspAidDesc;

typedef struct {
    char name[IBMI_DSP_MAX_NAME];
    char ref_file[IBMI_DSP_MAX_NAME];
    char path[IBMI_DSP_MAX_PATH];
    char digest[65];
    uint16_t rows;
    uint16_t cols;
    uint8_t indara;
    uint8_t layout_status;
    uint16_t format_count;
    uint16_t key_count;
    uint16_t effect_count;
    uint16_t ignored_count;
    IbmiDspFormat formats[IBMI_DSP_MAX_FORMATS];
    IbmiDspCommandKey keys[IBMI_DSP_MAX_KEYS];
    IbmiDspEffect effects[IBMI_DSP_MAX_EFFECTS];
    IbmiDspIgnored ignored[IBMI_DSP_MAX_IGNORED];
} IbmiDspFile;

/* Parse one DSPF DDS source.  ref_paths may contain PF/LF DDS sources used
 * by REFFLD and by a file-level REF.  The parser rejects any unknown
 * keyword and records every accepted display-only keyword in `ignored`. */
int ibmi_dsp_parse_file(IbmiDspFile *out, const char *dds_path,
                        const char *const *ref_paths, size_t ref_count,
                        char *err, size_t err_size);
/* Apply a native screen-layout table (TSV, see tests/dspf/native-screens.tsv)
 * to one parsed display file.  Rows with `layout` = match mark the named
 * format field proven; formats and the file become proven only when every
 * visible entry is proven.  Buffer offsets stay provisional. */
int ibmi_dsp_apply_native_layout(IbmiDspFile *file, const char *table_path,
                                 char *err, size_t err_size);
/* First-record-only PF/LF parse used by the display-file reference resolver
 * (some reference files hold more than one record format). */
int ibmi_dds_parse_first(const char *dds_path, const char *const *ref_paths,
                         size_t ref_count, IbmiStoreLayout *out,
                         char *err, size_t err_size);
IbmiDspFile *ibmi_dsp_file_new(void);
void ibmi_dsp_file_free(IbmiDspFile *file);
void ibmi_dsp_file_clear(IbmiDspFile *file);

const IbmiDspFormat *ibmi_dsp_find_format(const IbmiDspFile *file,
                                          const char *name);
const IbmiDspField *ibmi_dsp_find_field(const IbmiDspFormat *format,
                                        const char *name);
unsigned ibmi_dsp_total_keys(const IbmiDspFile *file);

/* Shared AID descriptor table. Cited bytes: Enter 0xF1, F1-F12 0x31-0x3C,
 * F13-F24 0xB1-0xBC, Help 0xF3. Uncited names are provisional (aid=0). */
extern const IbmiDspAidDesc ibmi_dsp_aid_table[];
extern const size_t ibmi_dsp_aid_table_count;
const IbmiDspAidDesc *ibmi_dsp_aid_lookup(const char *name);
int ibmi_dsp_aid_from_fn(unsigned fn, uint8_t *aid, uint8_t *status);
/* 5250 AID byte for a named key. Unknown and provisional names return 0. */
uint8_t ibmi_dsp_aid_value(const char *name);
const char *ibmi_dsp_aid_name(uint8_t aid);
uint8_t ibmi_dsp_aid_status(uint8_t aid);

/* DDS-derived record buffers are provisional. This refuses them as a
 * proven guest layout; the scripted workstation may still use them. */
int ibmi_dsp_require_proven_layout(const IbmiDspFile *file,
                                   char *err, size_t err_size);
const char *ibmi_dsp_layout_status_name(uint8_t status);

typedef struct IbmiDspSession IbmiDspSession;
typedef struct IbmiDspScript IbmiDspScript;

/* Pluggable stateless workstation terminal vtable.  A terminal backend
 * (scripted test runner, local 5250/TUI, TN5250, web UI) implements
 * on_write/on_exfmt/destroy without touching PowerPC-AS or RPG internals. */
typedef struct IbmiTerminalOps {
    int (*on_write)(void *ctx, IbmiDspSession *session, const char *format,
                    char *err, size_t err_size);
    int (*on_exfmt)(void *ctx, IbmiDspSession *session, const char *format,
                    char *err, size_t err_size);
    void (*destroy)(void *ctx);
} IbmiTerminalOps;

typedef enum {
    IBMI_DSP_OK = 0,
    IBMI_DSP_EOF = 1,
    IBMI_DSP_ERROR = -1
} IbmiDspStatus;

IbmiDspSession *ibmi_dsp_session_create(const IbmiDspFile *file,
                                        char *err, size_t err_size);
void ibmi_dsp_session_destroy(IbmiDspSession *session);
/* Attach (or replace/detach) a terminal backend on session.  Any previous
 * terminal is cleaned up via its destroy() callback. */
void ibmi_dsp_session_set_terminal(IbmiDspSession *session,
                                   const IbmiTerminalOps *ops, void *ctx);
/* Attach a caller-owned IbmiDspScript and cursor as the session's terminal
 * backend.  Zero allocations on attach and on hot write/exfmt calls. */
int ibmi_dsp_terminal_attach_script(IbmiDspSession *session,
                                    IbmiDspScript *script, size_t *cursor,
                                    char *err, size_t err_size);

const uint8_t *ibmi_dsp_buffer(const IbmiDspSession *session,
                               const char *format);
size_t ibmi_dsp_buffer_length(const IbmiDspSession *session,
                              const char *format);
/* Copy the IBM i input record buffer for format (I/B/H fields only for
 * non-subfile formats; full subfile record for SFL formats). */
size_t ibmi_dsp_copy_input_buffer(const IbmiDspSession *session,
                                  const char *format, uint8_t *dst,
                                  size_t dst_cap);
size_t ibmi_dsp_option_indicators(const IbmiDspSession *session,
                                  const char *format, const uint8_t **out);
size_t ibmi_dsp_response_indicators(const IbmiDspSession *session,
                                    const char *format, const uint8_t **out);
int ibmi_dsp_indara(const IbmiDspSession *session);
int ibmi_dsp_set_buffer(IbmiDspSession *session, const char *format,
                        const uint8_t *bytes, size_t length,
                        char *err, size_t err_size);
int ibmi_dsp_set_field(IbmiDspSession *session, const char *format,
                       const char *field, const char *text,
                       char *err, size_t err_size);
int ibmi_dsp_get_field(const IbmiDspSession *session, const char *format,
                       const char *field, char *out, size_t out_size);

/* rrn 0 appends the next subfile record; rrn > 0 writes that RRN. */
int ibmi_dsp_write(IbmiDspSession *session, const char *format, uint16_t rrn,
                   char *err, size_t err_size);
/* rrn 0 updates the record left current by READC/WRITE. */
int ibmi_dsp_update(IbmiDspSession *session, const char *format, uint16_t rrn,
                    char *err, size_t err_size);
/* Next changed subfile record in the current input cycle. EXFMT (or
 * READ) of the subfile control format starts a new cycle and resets
 * traversal to the first record. IBM ILE RPG READC; native confirm T158. */
int ibmi_dsp_readc(IbmiDspSession *session, const char *format,
                   uint16_t *rrn, char *err, size_t err_size);
/* Direct RRN lookup in a subfile (ILE RPG CHAIN rrn SFL). Returns
 * IBMI_DSP_OK (copying row into session buffer and setting current_rrn) or
 * IBMI_DSP_EOF when rrn is out of range or unwritten. Zero allocations. */
int ibmi_dsp_chain(IbmiDspSession *session, const char *format, uint16_t rrn,
                   char *err, size_t err_size);
/* Lowest displayed subfile RRN for a SFLCTL (or SFL) format; 0 if inactive. */
uint16_t ibmi_dsp_lowest_rrn(const IbmiDspSession *session,
                             const char *format);
/* Operator input: write fields into a displayed record and mark it
 * changed (MDT). rrn is required for a subfile format. */
int ibmi_dsp_input(IbmiDspSession *session, const char *format, uint16_t rrn,
                   char *err, size_t err_size);
/* Write the format (and its SFL page), then complete the input cycle:
 * AID and response indicators from active keys on this format plus
 * file-level keys. CHANGE fires only from accepted I/B edits applied
 * after the write (the script runner does that; this call has none). */
int ibmi_dsp_exfmt(IbmiDspSession *session, const char *format,
                   const char *aid, char *err, size_t err_size);
int ibmi_dsp_render(const IbmiDspSession *session, FILE *out);
const char *ibmi_dsp_screen(const IbmiDspSession *session);

uint8_t ibmi_dsp_aid(const IbmiDspSession *session);
unsigned ibmi_dsp_response_indicator(const IbmiDspSession *session);
/* True when AID is an active CA key on this format or at file level.
 * Other formats' keys are ignored. Conditioned-off keys are ignored. */
int ibmi_dsp_aid_is_ca(const IbmiDspSession *session, const char *format,
                       uint8_t aid);
int ibmi_dsp_indicator(const IbmiDspSession *session, unsigned number);
void ibmi_dsp_set_indicator(IbmiDspSession *session, unsigned number, int on);

uint64_t ibmi_dsp_allocation_count(void);
void ibmi_dsp_allocation_reset(void);
/* Setup-side allocations made by the DDS parser and reference resolver. */
uint64_t ibmi_dds_allocation_count(void);
void ibmi_dds_allocation_reset(void);

/* CPU-agnostic buffer-level workstation operations shared by PowerPC-AS
 * ppcrun and future Linux-compiled programs.  Handles INDDS (99 EBCDIC
 * '0'/'1' bytes), inline option/response indicators when INDARA is absent,
 * AID->KA/KY mapping, and dispatch through the attached IbmiTerminalOps. */
int ibmi_ws_aid_to_kaky(uint8_t aid);
int ibmi_ws_write_buf(IbmiDspSession *session, const char *format,
                      uint16_t rrn, const uint8_t *indds,
                      const uint8_t *out_buf, size_t out_len,
                      char *err, size_t err_size);
int ibmi_ws_update_buf(IbmiDspSession *session, const char *format,
                       uint16_t rrn, const uint8_t *indds,
                       const uint8_t *out_buf, size_t out_len,
                       char *err, size_t err_size);
int ibmi_ws_readc_buf(IbmiDspSession *session, const char *format,
                      uint16_t *out_rrn, uint8_t *out_indds,
                      uint8_t *in_buf, size_t in_cap,
                      char *err, size_t err_size);
int ibmi_ws_chain_buf(IbmiDspSession *session, const char *format,
                      uint16_t rrn, uint8_t *out_indds,
                      uint8_t *in_buf, size_t in_cap,
                      char *err, size_t err_size);
int ibmi_ws_exfmt_buf(IbmiDspSession *session, const char *format,
                      const uint8_t *indds,
                      const uint8_t *out_buf, size_t out_len,
                      uint8_t *out_aid, uint8_t *out_indds,
                      uint8_t *in_buf, size_t in_cap,
                      int *out_ka_ky_idx,
                      char *err, size_t err_size);

/* Line-oriented script:
 *   expect FORMAT
 *   write FORMAT [RRN=n] [FIELD=value ...]
 *   update FORMAT [RRN=n] [FIELD=value ...]
 *   input FORMAT [RRN=n] [FIELD=value ...]
 *   exfmt FORMAT AID=name [FIELD=value ...]
 *   readc FORMAT
 *   render
 * Field values may be single- or double-quoted.  *INnn=0|1 and INnn=0|1
 * set indicator nn.  `expect` names the record format the next operation
 * must use; a mismatch is a named stop.  `write`/`update` are application
 * output (no MDT).  `input` is scripted operator change (sets MDT).
 * `exfmt` writes first, then accepts field values as operator input
 * (skipped for an active CA on this format or at file level). CHANGE
 * fires only when an I/B field was accepted.
 */
IbmiDspScript *ibmi_dsp_script_load(const char *path,
                                    char *err, size_t err_size);
void ibmi_dsp_script_free(IbmiDspScript *script);
int ibmi_dsp_script_run(IbmiDspScript *script, IbmiDspSession *session,
                        FILE *out, char *err, size_t err_size);
int ibmi_dsp_script_step_write(IbmiDspScript *script, size_t *cursor,
                               const char *format, char *err, size_t err_size);
int ibmi_dsp_script_step_exfmt(IbmiDspScript *script, size_t *cursor,
                               IbmiDspSession *session, const char *format,
                               char *err, size_t err_size);

#endif /* IBMI_DSP_H */
