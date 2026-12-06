/* Protocol-first, stateless 5250 Terminal Engine.
 *
 * Implements IbmiTerminalOps (ibmi_dsp.h) for:
 *   1. Headless NDJSON over fd/pipes (AI agents, CI, external drivers)
 *   2. TCP NDJSON server (modern ACS GUIs, remote web/desktop frontends)
 *   3. Local interactive 24x80 ANSI/POSIX-termios 5250 TUI
 *   4. RFC 1205 Telnet + 5250 WTD / Read-MDT-Fields TCP & fd server
 *
 * Strict invariants:
 *   - ZERO PowerPC-AS headers or symbols.
 *   - ZERO hidden process-global mutable state (all state lives in
 *     caller-owned IbmiTermServer or session-owned IbmiTermCtx).
 *   - Table-driven escape decoding, AID mapping, and protocol framing.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_term.h"

#include "ebcdic_tables.h"
#include "ppc_json.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>

#define IBMI_TERM_MAX_SLOTS      256u
#define IBMI_TERM_MAX_KEYS       48u
#define IBMI_TERM_MAX_EDITS      128u
#define IBMI_TERM_MAX_SFL_ROWS   32u
#define IBMI_TERM_MAX_ROW_EDITS  32u
#define IBMI_TERM_JSON_BUF_CAP   65536u
#define IBMI_TERM_LINE_CAP       16384u
#define IBMI_TERM_WTD_CAP        16384u
#define IBMI_TERM_SFL_SAVE_CAP   4096u

/* RFC 1205 / Telnet command & option constants */
enum {
    TELNET_SE        = 0xF0u,
    TELNET_EOR_CMD   = 0xEFu,
    TELNET_SB        = 0xFAu,
    TELNET_WILL      = 0xFBu,
    TELNET_WONT      = 0xFCu,
    TELNET_DO        = 0xFDu,
    TELNET_DONT      = 0xFEu,
    TELNET_IAC       = 0xFFu,
    TELNET_OPT_BIN   = 0x00u,
    TELNET_OPT_TTYPE = 0x18u,
    TELNET_OPT_EOR   = 0x19u
};

/* 5250 Data Stream command & order constants */
enum {
    DS5250_ESC           = 0x04u,
    DS5250_CMD_WTD       = 0x11u,
    DS5250_CMD_CLEAR     = 0x40u,
    DS5250_CMD_READ_MDT  = 0x52u,
    DS5250_ORD_SBA       = 0x11u,
    DS5250_ORD_IC        = 0x13u,
    DS5250_ORD_SF        = 0x1Du,
    DS5250_ATTR_NORMAL   = 0x20u,
    DS5250_ATTR_UL       = 0x24u,
    DS5250_ATTR_ND       = 0x27u,
    DS5250_GDS_HI        = 0x12u,
    DS5250_GDS_LO        = 0xA0u,
    DS5250_OP_OUTPUT     = 0x03u,
    DS5250_OP_PUT_GET    = 0x04u
};

typedef struct {
    char name[IBMI_DSP_MAX_NAME];
    char fmt_name[IBMI_DSP_MAX_NAME];
    uint16_t row;
    uint16_t col;
    uint16_t len;
    uint16_t sfl_rrn;
    char usage;
    char type;
    uint8_t hidden;
    uint8_t input_capable;
    char value[IBMI_DSP_MAX_LITERAL + 1];
} TermFieldSlot;

typedef struct {
    char name[16];
    char kind[4];
    uint8_t aid;
    uint8_t active;
    char text[IBMI_DSP_MAX_NAME];
} TermKeySlot;

typedef struct {
    char format[IBMI_DSP_MAX_NAME];
    char sfl_format[IBMI_DSP_MAX_NAME];
    TermFieldSlot fields[IBMI_TERM_MAX_SLOTS];
    size_t field_count;
    TermKeySlot keys[IBMI_TERM_MAX_KEYS];
    size_t key_count;
    uint16_t cursor_row;
    uint16_t cursor_col;
    uint8_t ind_on[IBMI_DSP_MAX_INDICATORS];
    size_t ind_on_count;
} TermScreenMeta;

typedef struct {
    char name[IBMI_DSP_MAX_NAME];
    char value[IBMI_DSP_MAX_LITERAL + 1];
} TermFieldEdit;

typedef struct {
    uint16_t rrn;
    char format[IBMI_DSP_MAX_NAME];
    TermFieldEdit edits[IBMI_TERM_MAX_ROW_EDITS];
    size_t edit_count;
} TermSflRowEdit;

typedef struct {
    IbmiTermMode mode;
    IbmiTermConfig cfg;
    char title_buf[64];
    int in_fd;
    int out_fd;
    int is_socket;
    IbmiTermServer *server;     /* non-NULL when using TCP server */
    int owns_server;            /* 1 if allocated/owned by this ctx */
    int negotiated;             /* for direct tn5250_fd mode */
    int termios_active;
    struct termios orig_termios;
} IbmiTermCtx;

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    int overflow;
} JsonBuf;

/* ---- Error & Encoding Helpers ---- */

static int term_error(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err != NULL && err_size != 0) {
        va_start(ap, fmt);
        (void)vsnprintf(err, err_size, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static uint8_t term_ascii_to_cp037(char c)
{
    unsigned v = (unsigned char)c;
    unsigned i;
    if (v < 0x20u || v > 0x7Eu) {
        return 0x40u;
    }
    for (i = 0; i < 256u; i++) {
        if (ibmi_cp037[i] == v) {
            return (uint8_t)i;
        }
    }
    return 0x40u;
}

static char term_cp037_to_ascii(uint8_t b)
{
    uint32_t cp = ibmi_cp037[b];
    if (cp >= 0x20u && cp <= 0x7Eu) {
        return (char)cp;
    }
    return ' ';
}

static int term_write_all(int fd, const void *data, size_t len, int is_socket,
                          char *err, size_t err_size)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t written = 0;
    while (written < len) {
        ssize_t n;
#ifdef MSG_NOSIGNAL
        if (is_socket) {
            n = send(fd, p + written, len - written, MSG_NOSIGNAL);
            if (n < 0 && errno == ENOTSOCK) {
                is_socket = 0;
                n = write(fd, p + written, len - written);
            }
        } else {
            n = write(fd, p + written, len - written);
        }
#else
        (void)is_socket;
        n = write(fd, p + written, len - written);
#endif
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return term_error(err, err_size, "terminal write failed: %s",
                              strerror(errno));
        }
        if (n == 0) {
            return term_error(err, err_size, "terminal write returned 0");
        }
        written += (size_t)n;
    }
    return 0;
}

/* Read one newline-delimited line without over-reading past '\n' so multiple
 * IbmiDspSession instances sharing stdin/pipe/socket never steal bytes.
 * Returns: 0 = line read, 1 = clean EOF (0 bytes), -1 = error/overflow. */
static int term_read_line(int fd, char *out, size_t out_cap, size_t *out_len,
                          char *err, size_t err_size)
{
    size_t len = 0;
    if (out_cap < 2u) {
        return term_error(err, err_size, "terminal: line buffer too small");
    }
    for (;;) {
        char ch = 0;
        ssize_t n = read(fd, &ch, 1u);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return term_error(err, err_size, "terminal read failed: %s",
                              strerror(errno));
        }
        if (n == 0) {
            if (len == 0) {
                out[0] = '\0';
                if (out_len != NULL) {
                    *out_len = 0;
                }
                return 1;
            }
            break;
        }
        if (ch == '\n') {
            break;
        }
        if (ch == '\r') {
            continue;
        }
        if (len + 1u >= out_cap) {
            return term_error(err, err_size,
                              "terminal: NDJSON line exceeds %zu bytes",
                              out_cap);
        }
        out[len++] = ch;
    }
    out[len] = '\0';
    if (out_len != NULL) {
        *out_len = len;
    }
    return 0;
}

/* ---- Zero-Alloc JSON Buffer Builder ---- */

static void jbuf_init(JsonBuf *jb, char *buf, size_t cap)
{
    jb->buf = buf;
    jb->cap = cap;
    jb->len = 0;
    jb->overflow = 0;
    if (cap > 0) {
        buf[0] = '\0';
    }
}

static void jbuf_putc(JsonBuf *jb, char c)
{
    if (jb->overflow || jb->len + 1u >= jb->cap) {
        jb->overflow = 1;
        return;
    }
    jb->buf[jb->len++] = c;
    jb->buf[jb->len] = '\0';
}

static void jbuf_puts(JsonBuf *jb, const char *s)
{
    size_t n;
    if (jb->overflow || s == NULL) {
        return;
    }
    n = strlen(s);
    if (n >= jb->cap - jb->len) {
        jb->overflow = 1;
        return;
    }
    memcpy(jb->buf + jb->len, s, n);
    jb->len += n;
    jb->buf[jb->len] = '\0';
}

static void jbuf_printf(JsonBuf *jb, const char *fmt, ...)
{
    va_list ap;
    int rc;
    size_t avail;
    if (jb->overflow) {
        return;
    }
    avail = jb->cap - jb->len;
    va_start(ap, fmt);
    rc = vsnprintf(jb->buf + jb->len, avail, fmt, ap);
    va_end(ap);
    if (rc < 0 || (size_t)rc >= avail) {
        jb->overflow = 1;
        return;
    }
    jb->len += (size_t)rc;
}

static void jbuf_put_str_n(JsonBuf *jb, const char *s, size_t n)
{
    size_t i;
    jbuf_putc(jb, '"');
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  jbuf_puts(jb, "\\\""); break;
        case '\\': jbuf_puts(jb, "\\\\"); break;
        case '\b': jbuf_puts(jb, "\\b");  break;
        case '\f': jbuf_puts(jb, "\\f");  break;
        case '\n': jbuf_puts(jb, "\\n");  break;
        case '\r': jbuf_puts(jb, "\\r");  break;
        case '\t': jbuf_puts(jb, "\\t");  break;
        default:
            if (c < 0x20u || c == 0x7Fu) {
                jbuf_printf(jb, "\\u%04x", (unsigned)c);
            } else {
                jbuf_putc(jb, (char)c);
            }
            break;
        }
    }
    jbuf_putc(jb, '"');
}

static void jbuf_put_str(JsonBuf *jb, const char *s)
{
    if (s == NULL) {
        s = "";
    }
    jbuf_put_str_n(jb, s, strlen(s));
}

/* ---- Session Metadata Extraction (Shared by All 4 Modes) ---- */

static int term_cond_true(const IbmiDspSession *session,
                          const IbmiDspCondition *cond)
{
    size_t i;
    if (cond == NULL || cond->count == 0) {
        return 1;
    }
    for (i = 0; i < cond->count; i++) {
        int on = ibmi_dsp_indicator(session, cond->indicators[i].number);
        if (cond->indicators[i].negated ? on : !on) {
            return 0;
        }
    }
    return 1;
}

static int term_field_visible(const IbmiDspSession *session,
                              const IbmiDspField *field)
{
    size_t i;
    for (i = 0; i < field->indicator_count; i++) {
        int on = ibmi_dsp_indicator(session, field->indicators[i].number);
        if (field->indicators[i].negated ? on : !on) {
            return 0;
        }
    }
    return 1;
}

static int term_effect_on(const IbmiDspSession *session,
                          const IbmiDspFormat *format, uint8_t kind,
                          int16_t field_index, int absent)
{
    size_t i;
    int seen = 0;
    int on = 0;
    if (format == NULL) {
        return absent;
    }
    for (i = 0; i < format->effect_count; i++) {
        const IbmiDspEffect *eff = &format->effects[i];
        if (eff->kind != kind) {
            continue;
        }
        if (field_index >= 0 && eff->field_index != field_index
                && eff->field_index != -1) {
            continue;
        }
        if (field_index < 0 && eff->field_index >= 0
                && kind != IBMI_DSP_EFFECT_DSPATR_ND) {
            continue;
        }
        seen = 1;
        if (term_cond_true(session, &eff->condition)) {
            on = 1;
        }
    }
    return seen ? on : absent;
}

static void term_add_key_unique(TermScreenMeta *meta, const char *name,
                                const char *kind, uint8_t aid, uint8_t active,
                                const char *text)
{
    size_t i;
    if (aid == 0 || meta->key_count >= IBMI_TERM_MAX_KEYS) {
        return;
    }
    for (i = 0; i < meta->key_count; i++) {
        if (meta->keys[i].aid == aid) {
            if (active && !meta->keys[i].active) {
                meta->keys[i].active = 1;
            }
            return;
        }
    }
    {
        TermKeySlot *ks = &meta->keys[meta->key_count++];
        memset(ks, 0, sizeof(*ks));
        snprintf(ks->name, sizeof(ks->name), "%s", name != NULL ? name : "");
        snprintf(ks->kind, sizeof(ks->kind), "%s", kind != NULL ? kind : "CF");
        ks->aid = aid;
        ks->active = active ? 1u : 0u;
        if (text != NULL && text[0] != '\0') {
            snprintf(ks->text, sizeof(ks->text), "%s", text);
        }
    }
}

static void term_collect_meta(IbmiDspSession *session,
                              const IbmiDspFile *file,
                              const char *format_name,
                              TermScreenMeta *meta)
{
    const IbmiDspFormat *fmt = NULL;
    unsigned ind;
    size_t i;

    memset(meta, 0, sizeof(*meta));
    snprintf(meta->format, sizeof(meta->format), "%s",
             format_name != NULL ? format_name : "");
    meta->cursor_row = 1;
    meta->cursor_col = 1;

    for (ind = 1; ind <= IBMI_DSP_MAX_INDICATORS; ind++) {
        if (ibmi_dsp_indicator(session, ind)) {
            meta->ind_on[meta->ind_on_count++] = (uint8_t)ind;
        }
    }

    if (file == NULL || format_name == NULL) {
        return;
    }
    fmt = ibmi_dsp_find_format(file, format_name);
    if (fmt == NULL) {
        return;
    }

    /* 1. Format fields */
    for (i = 0; i < fmt->field_count && meta->field_count < IBMI_TERM_MAX_SLOTS;
         i++) {
        const IbmiDspField *f = &fmt->fields[i];
        TermFieldSlot *slot;
        int nd;
        if (f->entry_kind != IBMI_DSP_ENTRY_FIELD) {
            continue;
        }
        if (!term_field_visible(session, f)) {
            continue;
        }
        nd = term_effect_on(session, fmt, IBMI_DSP_EFFECT_DSPATR_ND,
                            (int16_t)i, 0);
        slot = &meta->fields[meta->field_count++];
        memset(slot, 0, sizeof(*slot));
        snprintf(slot->name, sizeof(slot->name), "%s", f->name);
        snprintf(slot->fmt_name, sizeof(slot->fmt_name), "%s", fmt->name);
        slot->row = f->row;
        slot->col = f->col;
        slot->len = f->length != 0 ? f->length : f->buffer_length;
        slot->sfl_rrn = 0;
        slot->usage = (char)f->usage;
        slot->type = f->buffer_type != '\0' ? f->buffer_type
                   : (f->type != '\0' ? f->type : 'A');
        slot->hidden = (uint8_t)(nd || f->usage == IBMI_DSP_USAGE_HIDDEN);
        slot->input_capable = (uint8_t)(
            (f->usage == IBMI_DSP_USAGE_INPUT || f->usage == IBMI_DSP_USAGE_BOTH)
            && f->row >= 1 && f->row <= IBMI_DSP_SCREEN_ROWS
            && f->col >= 1 && f->col <= IBMI_DSP_SCREEN_COLS);
        if (!nd) {
            (void)ibmi_dsp_get_field(session, fmt->name, f->name,
                                     slot->value, sizeof(slot->value));
        }
    }

    /* 2. Subfile displayed page rows (when SFLCTL + SFLDSP active) */
    if (fmt->is_sflctl && fmt->sfl_name[0] != '\0') {
        const IbmiDspFormat *sfl = ibmi_dsp_find_format(file, fmt->sfl_name);
        uint16_t first = ibmi_dsp_lowest_rrn(session, fmt->name);
        snprintf(meta->sfl_format, sizeof(meta->sfl_format), "%s",
                 fmt->sfl_name);
        if (sfl != NULL && first > 0) {
            uint16_t page = fmt->sflpag == 0 ? 1u : fmt->sflpag;
            unsigned min_row = 0, max_row = 0, row_span = 1;
            uint8_t saved_buf[IBMI_TERM_SFL_SAVE_CAP];
            size_t sfl_len = ibmi_dsp_buffer_length(session, sfl->name);
            const uint8_t *orig_buf = ibmi_dsp_buffer(session, sfl->name);
            int have_saved = 0;
            uint16_t k;

            if (orig_buf != NULL && sfl_len > 0
                    && sfl_len <= sizeof(saved_buf)) {
                memcpy(saved_buf, orig_buf, sfl_len);
                have_saved = 1;
            }
            for (i = 0; i < sfl->field_count; i++) {
                uint16_t r = sfl->fields[i].row;
                if (r == 0) {
                    continue;
                }
                if (min_row == 0 || r < min_row) {
                    min_row = r;
                }
                if (r > max_row) {
                    max_row = r;
                }
            }
            if (max_row >= min_row && min_row != 0) {
                row_span = max_row - min_row + 1u;
            }

            for (k = 0; k < page; k++) {
                uint16_t rrn = (uint16_t)(first + k);
                char cerr[64];
                int crc = ibmi_dsp_chain(session, sfl->name, rrn,
                                         cerr, sizeof(cerr));
                if (crc != IBMI_DSP_OK) {
                    continue;
                }
                for (i = 0; i < sfl->field_count
                        && meta->field_count < IBMI_TERM_MAX_SLOTS; i++) {
                    const IbmiDspField *f = &sfl->fields[i];
                    TermFieldSlot *slot;
                    int nd;
                    uint16_t placed_row = 0;
                    if (f->entry_kind != IBMI_DSP_ENTRY_FIELD) {
                        continue;
                    }
                    if (!term_field_visible(session, f)) {
                        continue;
                    }
                    if (f->row != 0) {
                        placed_row = (uint16_t)(f->row
                                                + (unsigned)(rrn - first)
                                                * row_span);
                    }
                    nd = term_effect_on(session, sfl, IBMI_DSP_EFFECT_DSPATR_ND,
                                        (int16_t)i, 0);
                    slot = &meta->fields[meta->field_count++];
                    memset(slot, 0, sizeof(*slot));
                    snprintf(slot->name, sizeof(slot->name), "%s", f->name);
                    snprintf(slot->fmt_name, sizeof(slot->fmt_name), "%s",
                             sfl->name);
                    slot->row = placed_row;
                    slot->col = f->col;
                    slot->len = f->length != 0 ? f->length : f->buffer_length;
                    slot->sfl_rrn = rrn;
                    slot->usage = (char)f->usage;
                    slot->type = f->buffer_type != '\0' ? f->buffer_type
                               : (f->type != '\0' ? f->type : 'A');
                    slot->hidden = (uint8_t)(
                        nd || f->usage == IBMI_DSP_USAGE_HIDDEN);
                    slot->input_capable = (uint8_t)(
                        (f->usage == IBMI_DSP_USAGE_INPUT
                         || f->usage == IBMI_DSP_USAGE_BOTH)
                        && placed_row >= 1 && placed_row <= IBMI_DSP_SCREEN_ROWS
                        && f->col >= 1 && f->col <= IBMI_DSP_SCREEN_COLS);
                    if (!nd) {
                        (void)ibmi_dsp_get_field(session, sfl->name, f->name,
                                                 slot->value,
                                                 sizeof(slot->value));
                    }
                }
            }
            if (have_saved) {
                char serr[64];
                (void)ibmi_dsp_set_buffer(session, sfl->name, saved_buf,
                                          sfl_len, serr, sizeof(serr));
            }
        }
    }

    /* 3. Command keys (format-level takes precedence over file-level) */
    for (i = 0; i < fmt->key_count; i++) {
        const IbmiDspCommandKey *ck = &fmt->keys[i];
        term_add_key_unique(meta, ibmi_dsp_aid_name(ck->aid),
                            ck->kind == 'A' ? "CA" : "CF", ck->aid,
                            (uint8_t)term_cond_true(session, &ck->condition),
                            ck->text);
    }
    for (i = 0; i < file->key_count; i++) {
        const IbmiDspCommandKey *ck = &file->keys[i];
        term_add_key_unique(meta, ibmi_dsp_aid_name(ck->aid),
                            ck->kind == 'A' ? "CA" : "CF", ck->aid,
                            (uint8_t)term_cond_true(session, &ck->condition),
                            ck->text);
    }
    if (term_effect_on(session, fmt, IBMI_DSP_EFFECT_PAGEUP, -1, 0)
            || (fmt->is_sflctl
                && term_effect_on(session, fmt, IBMI_DSP_EFFECT_SFLDSP, -1, 0))) {
        term_add_key_unique(meta, "PageUp", "PG", 0xF4u, 1u, "Page Up");
    }
    if (term_effect_on(session, fmt, IBMI_DSP_EFFECT_PAGEDOWN, -1, 0)
            || (fmt->is_sflctl
                && term_effect_on(session, fmt, IBMI_DSP_EFFECT_SFLDSP, -1, 0))) {
        term_add_key_unique(meta, "PageDown", "PG", 0xF5u, 1u, "Page Down");
    }

    /* 4. Default cursor position: first visible input-capable field */
    for (i = 0; i < meta->field_count; i++) {
        if (meta->fields[i].input_capable) {
            meta->cursor_row = meta->fields[i].row;
            meta->cursor_col = meta->fields[i].col;
            break;
        }
    }
}

/* ---- Shared Edit Validation + Application + EXFMT Completion ---- */

static int term_apply_edits_and_exfmt(IbmiDspSession *session,
                                      const IbmiDspFile *file,
                                      const char *format_name,
                                      const char *aid_name,
                                      const TermFieldEdit *fmt_edits,
                                      size_t n_fmt_edits,
                                      const TermSflRowEdit *sfl_edits,
                                      size_t n_sfl_edits,
                                      uint8_t *aid_out,
                                      char *err, size_t err_size)
{
    const IbmiDspAidDesc *desc;
    const IbmiDspFormat *fmt = NULL;
    int is_ca;
    size_t i, j;

    if (aid_name == NULL || aid_name[0] == '\0') {
        aid_name = "Enter";
    }
    desc = ibmi_dsp_aid_lookup(aid_name);
    if (desc == NULL) {
        return term_error(err, err_size, "unknown AID key '%s'", aid_name);
    }
    if (desc->status != IBMI_DSP_PROVEN || desc->aid == 0) {
        return term_error(err, err_size, "unsupported/provisional AID '%s'",
                          desc->name);
    }
    if (file != NULL) {
        fmt = ibmi_dsp_find_format(file, format_name);
    }
    is_ca = ibmi_dsp_aid_is_ca(session, format_name, desc->aid);

    if (!is_ca) {
        /* Validate all format field targets before mutating session buffers. */
        if (fmt != NULL) {
            for (i = 0; i < n_fmt_edits; i++) {
                const IbmiDspField *f = ibmi_dsp_find_field(fmt, fmt_edits[i].name);
                if (f == NULL) {
                    return term_error(err, err_size,
                                      "unknown field '%s' in format %s",
                                      fmt_edits[i].name, format_name);
                }
                if (f->entry_kind != IBMI_DSP_ENTRY_FIELD
                        || (f->usage != IBMI_DSP_USAGE_INPUT
                            && f->usage != IBMI_DSP_USAGE_BOTH)) {
                    return term_error(err, err_size,
                                      "field '%s' in format %s is not input-capable",
                                      fmt_edits[i].name, format_name);
                }
            }
        }
        for (i = 0; i < n_fmt_edits; i++) {
            if (ibmi_dsp_set_field(session, format_name, fmt_edits[i].name,
                                   fmt_edits[i].value, err, err_size) != 0) {
                return -1;
            }
        }
        if (n_fmt_edits > 0) {
            if (ibmi_dsp_input(session, format_name, 0, err, err_size) != 0) {
                return -1;
            }
        }

        /* Apply subfile row edits (chain existing row -> edit -> input/MDT). */
        for (i = 0; i < n_sfl_edits; i++) {
            const TermSflRowEdit *re = &sfl_edits[i];
            const char *sfl_name = re->format[0] != '\0' ? re->format
                                 : (fmt != NULL ? fmt->sfl_name : "");
            int crc;
            if (sfl_name[0] == '\0') {
                return term_error(err, err_size,
                                  "subfile edit on non-SFLCTL format %s",
                                  format_name);
            }
            if (re->rrn == 0) {
                return term_error(err, err_size,
                                  "subfile edit requires rrn >= 1");
            }
            crc = ibmi_dsp_chain(session, sfl_name, re->rrn, err, err_size);
            if (crc != IBMI_DSP_OK) {
                if (crc == IBMI_DSP_EOF) {
                    return term_error(err, err_size,
                                      "subfile %s RRN %u not found",
                                      sfl_name, (unsigned)re->rrn);
                }
                return -1;
            }
            for (j = 0; j < re->edit_count; j++) {
                if (ibmi_dsp_set_field(session, sfl_name, re->edits[j].name,
                                       re->edits[j].value,
                                       err, err_size) != 0) {
                    return -1;
                }
            }
            if (ibmi_dsp_input(session, sfl_name, re->rrn, err, err_size) != 0) {
                return -1;
            }
        }
    }

    if (ibmi_dsp_exfmt(session, format_name, desc->name, err, err_size) != 0) {
        return -1;
    }
    if (aid_out != NULL) {
        *aid_out = desc->aid;
    }
    return 0;
}

/* ---- NDJSON Screen & Event Serialization ---- */

static const char *const ibmi_5250_color_names[] = {
    "green",
    "white",
    "turquoise",
    "blue",
    "yellow",
    "red",
    "pink"
};

const char *ibmi_5250_color_name(uint8_t color)
{
    if (color < sizeof(ibmi_5250_color_names) / sizeof(ibmi_5250_color_names[0])) {
        return ibmi_5250_color_names[color];
    }
    return "green";
}

static void term_resolve_field_vis(const IbmiTermVisualMeta *vis,
                                   const TermFieldSlot *f,
                                   uint8_t *color_out,
                                   int *underline_out,
                                   int *reverse_out)
{
    uint8_t color = IBMI_5250_COLOR_GREEN;
    int underline = f->input_capable ? 1 : 0;
    int reverse = 0;

    if (vis != NULL) {
        if (vis->has_line_colors && f->row >= 1
                && f->row <= IBMI_DSP_SCREEN_ROWS) {
            color = vis->line_colors[f->row - 1u];
        }
        if (vis->spans != NULL && f->row >= 1) {
            size_t k;
            for (k = 0; k < vis->span_count; k++) {
                const Ibmi5250Span *sp = &vis->spans[k];
                if (sp->row == f->row && f->col >= sp->col
                        && (unsigned)f->col < (unsigned)sp->col + sp->len) {
                    color = sp->color;
                    if ((sp->style & IBMI_5250_STYLE_UNDERLINE) != 0) {
                        underline = 1;
                    }
                    if ((sp->style & IBMI_5250_STYLE_REVERSE) != 0) {
                        reverse = 1;
                    }
                }
            }
        }
    }
    *color_out = color;
    *underline_out = underline;
    *reverse_out = reverse;
}

int ibmi_term_format_screen_json_ex(IbmiDspSession *session,
                                    const IbmiDspFile *file,
                                    const char *format, const char *op,
                                    const char *title,
                                    const IbmiTermVisualMeta *vis,
                                    char *out, size_t out_cap, size_t *out_len,
                                    char *err, size_t err_size)
{
    TermScreenMeta meta;
    JsonBuf jb;
    const char *screen;
    const char *sys_name = "LINUXIBMI";
    const char *oia_msg = "";
    unsigned row;
    size_t i;

    if (session == NULL || out == NULL || out_cap == 0) {
        return term_error(err, err_size, "terminal: invalid screen json args");
    }
    screen = ibmi_dsp_screen(session);
    if (screen == NULL) {
        return term_error(err, err_size, "terminal: session has no screen");
    }
    if (vis != NULL) {
        if (vis->system_name != NULL && vis->system_name[0] != '\0') {
            sys_name = vis->system_name;
        }
        if (vis->message != NULL) {
            oia_msg = vis->message;
        }
    }
    term_collect_meta(session, file, format, &meta);
    jbuf_init(&jb, out, out_cap);

    jbuf_puts(&jb, "{\"schema\":");
    jbuf_put_str(&jb, IBMI_TERM_NDJSON_SCHEMA);
    jbuf_puts(&jb, ",\"type\":\"screen\",\"op\":");
    jbuf_put_str(&jb, op != NULL ? op : "exfmt");
    jbuf_puts(&jb, ",\"format\":");
    jbuf_put_str(&jb, meta.format);
    jbuf_printf(&jb, ",\"rows\":%u,\"cols\":%u,\"lines\":[",
                (unsigned)IBMI_DSP_SCREEN_ROWS,
                (unsigned)IBMI_DSP_SCREEN_COLS);
    for (row = 0; row < IBMI_DSP_SCREEN_ROWS; row++) {
        if (row != 0) {
            jbuf_putc(&jb, ',');
        }
        jbuf_put_str_n(&jb, screen + (size_t)row * IBMI_DSP_SCREEN_COLS,
                       IBMI_DSP_SCREEN_COLS);
    }
    jbuf_putc(&jb, ']');
    if (vis != NULL && vis->has_line_colors) {
        jbuf_puts(&jb, ",\"line_attrs\":[");
        for (row = 0; row < IBMI_DSP_SCREEN_ROWS; row++) {
            if (row != 0) {
                jbuf_putc(&jb, ',');
            }
            jbuf_put_str(&jb, ibmi_5250_color_name(vis->line_colors[row]));
        }
        jbuf_putc(&jb, ']');
    }
    if (vis != NULL && vis->spans != NULL && vis->span_count > 0) {
        jbuf_puts(&jb, ",\"spans\":[");
        for (i = 0; i < vis->span_count; i++) {
            const Ibmi5250Span *sp = &vis->spans[i];
            if (i != 0) {
                jbuf_putc(&jb, ',');
            }
            jbuf_printf(&jb, "{\"row\":%u,\"col\":%u,\"len\":%u,\"attr\":",
                        (unsigned)sp->row, (unsigned)sp->col,
                        (unsigned)sp->len);
            jbuf_put_str(&jb, ibmi_5250_color_name(sp->color));
            jbuf_printf(&jb, ",\"underline\":%s,\"reverse\":%s}",
                        (sp->style & IBMI_5250_STYLE_UNDERLINE) ? "true" : "false",
                        (sp->style & IBMI_5250_STYLE_REVERSE) ? "true" : "false");
        }
        jbuf_putc(&jb, ']');
    }
    jbuf_puts(&jb, ",\"fields\":[");
    for (i = 0; i < meta.field_count; i++) {
        const TermFieldSlot *f = &meta.fields[i];
        char usage_s[2] = { f->usage != '\0' ? f->usage : 'O', '\0' };
        char type_s[2] = { f->type != '\0' ? f->type : 'A', '\0' };
        uint8_t fcolor = IBMI_5250_COLOR_GREEN;
        int funderline = 0;
        int freverse = 0;
        term_resolve_field_vis(vis, f, &fcolor, &funderline, &freverse);
        if (i != 0) {
            jbuf_putc(&jb, ',');
        }
        jbuf_puts(&jb, "{\"name\":");
        jbuf_put_str(&jb, f->name);
        jbuf_printf(&jb, ",\"row\":%u,\"col\":%u,\"len\":%u,\"usage\":",
                    (unsigned)f->row, (unsigned)f->col, (unsigned)f->len);
        jbuf_put_str(&jb, usage_s);
        jbuf_puts(&jb, ",\"type\":");
        jbuf_put_str(&jb, type_s);
        jbuf_puts(&jb, ",\"value\":");
        jbuf_put_str(&jb, f->hidden ? "" : f->value);
        jbuf_printf(&jb, ",\"hidden\":%s,\"sfl_rrn\":%u,\"attr\":",
                    f->hidden ? "true" : "false", (unsigned)f->sfl_rrn);
        jbuf_put_str(&jb, ibmi_5250_color_name(fcolor));
        jbuf_printf(&jb, ",\"underline\":%s,\"reverse\":%s}",
                    funderline ? "true" : "false",
                    freverse ? "true" : "false");
    }
    jbuf_puts(&jb, "],\"keys\":[");
    for (i = 0; i < meta.key_count; i++) {
        const TermKeySlot *k = &meta.keys[i];
        if (i != 0) {
            jbuf_putc(&jb, ',');
        }
        jbuf_puts(&jb, "{\"name\":");
        jbuf_put_str(&jb, k->name);
        jbuf_puts(&jb, ",\"kind\":");
        jbuf_put_str(&jb, k->kind);
        jbuf_printf(&jb, ",\"aid\":\"0x%02X\",\"active\":%s",
                    (unsigned)k->aid, k->active ? "true" : "false");
        if (k->text[0] != '\0') {
            jbuf_puts(&jb, ",\"text\":");
            jbuf_put_str(&jb, k->text);
        }
        jbuf_putc(&jb, '}');
    }
    jbuf_puts(&jb, "],\"oia\":{\"system\":");
    jbuf_put_str(&jb, sys_name);
    jbuf_puts(&jb, ",\"format\":");
    jbuf_put_str(&jb, meta.format);
    jbuf_puts(&jb, ",\"status\":");
    jbuf_put_str(&jb, (op != NULL && strcmp(op, "write") == 0)
                      ? "DISPLAY" : "INPUT_READY");
    jbuf_printf(&jb, ",\"cursor_row\":%u,\"cursor_col\":%u",
                (unsigned)meta.cursor_row, (unsigned)meta.cursor_col);
    if (title != NULL && title[0] != '\0') {
        jbuf_puts(&jb, ",\"title\":");
        jbuf_put_str(&jb, title);
    }
    jbuf_puts(&jb, ",\"message\":");
    jbuf_put_str(&jb, oia_msg);
    jbuf_puts(&jb, ",\"ind_on\":[");
    for (i = 0; i < meta.ind_on_count; i++) {
        if (i != 0) {
            jbuf_putc(&jb, ',');
        }
        jbuf_printf(&jb, "%u", (unsigned)meta.ind_on[i]);
    }
    jbuf_puts(&jb, "]}}");

    if (jb.overflow) {
        return term_error(err, err_size,
                          "terminal: screen JSON exceeds %zu-byte buffer",
                          out_cap);
    }
    if (out_len != NULL) {
        *out_len = jb.len;
    }
    return 0;
}

int ibmi_term_format_screen_json(IbmiDspSession *session,
                                 const IbmiDspFile *file,
                                 const char *format, const char *op,
                                 const char *title,
                                 char *out, size_t out_cap, size_t *out_len,
                                 char *err, size_t err_size)
{
    return ibmi_term_format_screen_json_ex(session, file, format, op, title,
                                           NULL, out, out_cap, out_len,
                                           err, err_size);
}

static int term_emit_error_json(int fd, int is_socket, int use_ws,
                                const char *msg)
{
    char buf[1024];
    JsonBuf jb;
    char werr[64];
    jbuf_init(&jb, buf, sizeof(buf) - 1u);
    jbuf_puts(&jb, "{\"schema\":");
    jbuf_put_str(&jb, IBMI_TERM_NDJSON_SCHEMA);
    jbuf_puts(&jb, ",\"type\":\"error\",\"message\":");
    jbuf_put_str(&jb, msg != NULL ? msg : "error");
    jbuf_puts(&jb, use_ws ? "}" : "}\n");
    if (jb.overflow) {
        return -1;
    }
    if (use_ws) {
        return ibmi_term_ws_write_text(fd, jb.buf, jb.len, werr, sizeof(werr));
    }
    return term_write_all(fd, jb.buf, jb.len, is_socket, werr, sizeof(werr));
}

int ibmi_term_emit_exit_json(int out_fd, const char *program, int status,
                             uint64_t steps, const char *reason)
{
    char buf[1024];
    JsonBuf jb;
    char werr[64];
    if (out_fd < 0) {
        return -1;
    }
    jbuf_init(&jb, buf, sizeof(buf) - 1u);
    jbuf_puts(&jb, "{\"schema\":");
    jbuf_put_str(&jb, IBMI_TERM_NDJSON_SCHEMA);
    jbuf_puts(&jb, ",\"type\":\"exit\",\"program\":");
    jbuf_put_str(&jb, program != NULL ? program : "");
    jbuf_printf(&jb, ",\"status\":%d,\"steps\":%" PRIu64 ",\"reason\":",
                status, steps);
    jbuf_put_str(&jb, reason != NULL ? reason : "");
    jbuf_puts(&jb, "}\n");
    if (jb.overflow) {
        return -1;
    }
    return term_write_all(out_fd, jb.buf, jb.len, 0, werr, sizeof(werr));
}

/* ---- RFC 1205 Telnet & 5250 WTD / Read-MDT Codec ---- */

int ibmi_term_telnet_write_record(int fd, const uint8_t *record,
                                  size_t record_len,
                                  char *err, size_t err_size)
{
    uint8_t wire[IBMI_TERM_WTD_CAP * 2u + 4u];
    size_t pos = 0;
    size_t i;
    if (fd < 0 || record == NULL) {
        return term_error(err, err_size, "tn5250: invalid write args");
    }
    if (record_len > IBMI_TERM_WTD_CAP) {
        return term_error(err, err_size, "tn5250: record too large (%zu)",
                          record_len);
    }
    for (i = 0; i < record_len; i++) {
        uint8_t b = record[i];
        wire[pos++] = b;
        if (b == TELNET_IAC) {
            wire[pos++] = TELNET_IAC;
        }
    }
    wire[pos++] = TELNET_IAC;
    wire[pos++] = TELNET_EOR_CMD;
    return term_write_all(fd, wire, pos, 0, err, err_size);
}

static int term_read_byte(int fd, uint8_t *out, char *err, size_t err_size)
{
    for (;;) {
        ssize_t n = read(fd, out, 1u);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return term_error(err, err_size, "tn5250 read failed: %s",
                              strerror(errno));
        }
        if (n == 0) {
            return 1; /* EOF */
        }
        return 0;
    }
}

static void term_telnet_reply_opt(int fd, uint8_t verb, uint8_t opt)
{
    uint8_t reply[3];
    char werr[64];
    reply[0] = TELNET_IAC;
    if (verb == TELNET_DO) {
        reply[1] = (opt == TELNET_OPT_BIN || opt == TELNET_OPT_EOR)
                   ? TELNET_WILL : TELNET_WONT;
    } else if (verb == TELNET_WILL) {
        if (opt == TELNET_OPT_TTYPE) {
            uint8_t sb[6] = {
                TELNET_IAC, TELNET_SB, TELNET_OPT_TTYPE, 0x01u,
                TELNET_IAC, TELNET_SE
            };
            (void)term_write_all(fd, sb, sizeof(sb), 0, werr, sizeof(werr));
            return;
        }
        reply[1] = (opt == TELNET_OPT_BIN || opt == TELNET_OPT_EOR)
                   ? TELNET_DO : TELNET_DONT;
    } else {
        return;
    }
    reply[2] = opt;
    (void)term_write_all(fd, reply, sizeof(reply), 0, werr, sizeof(werr));
}

static int term_telnet_negotiate(int fd, char *err, size_t err_size)
{
    static const uint8_t init_opts[] = {
        TELNET_IAC, TELNET_DO,   TELNET_OPT_TTYPE,
        TELNET_IAC, TELNET_DO,   TELNET_OPT_EOR,
        TELNET_IAC, TELNET_WILL, TELNET_OPT_EOR,
        TELNET_IAC, TELNET_DO,   TELNET_OPT_BIN,
        TELNET_IAC, TELNET_WILL, TELNET_OPT_BIN
    };
    int rounds;

    if (term_write_all(fd, init_opts, sizeof(init_opts), 1,
                       err, err_size) != 0) {
        return -1;
    }
    /* Process incoming Telnet negotiation commands with short poll timeout so
     * both full RFC 1205 clients (tn5250-rs / IBM ACS) and minimal clients
     * proceed cleanly without deadlocking. */
    for (rounds = 0; rounds < 32; rounds++) {
        struct pollfd pfd;
        int prc;
        uint8_t b = 0, cmd = 0, opt = 0;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        prc = poll(&pfd, 1, rounds == 0 ? 150 : 60);
        if (prc <= 0) {
            break;
        }
        /* Peek first byte; stop if non-IAC payload arrived already. */
        if (recv(fd, &b, 1u, MSG_PEEK) != 1 || b != TELNET_IAC) {
            break;
        }
        if (term_read_byte(fd, &b, err, err_size) != 0) {
            break;
        }
        if (term_read_byte(fd, &cmd, err, err_size) != 0) {
            break;
        }
        if (cmd == TELNET_DO || cmd == TELNET_DONT
                || cmd == TELNET_WILL || cmd == TELNET_WONT) {
            if (term_read_byte(fd, &opt, err, err_size) != 0) {
                break;
            }
            term_telnet_reply_opt(fd, cmd, opt);
        } else if (cmd == TELNET_SB) {
            int prev_iac = 0;
            for (;;) {
                uint8_t sb_b = 0;
                if (term_read_byte(fd, &sb_b, err, err_size) != 0) {
                    return 0;
                }
                if (prev_iac && sb_b == TELNET_SE) {
                    break;
                }
                prev_iac = (sb_b == TELNET_IAC);
            }
        }
    }
    return 0;
}

int ibmi_term_telnet_read_record(int fd, uint8_t *out, size_t out_cap,
                                 size_t *out_len,
                                 char *err, size_t err_size)
{
    size_t len = 0;
    if (fd < 0 || out == NULL || out_cap == 0) {
        return term_error(err, err_size, "tn5250: invalid read args");
    }
    for (;;) {
        uint8_t b = 0;
        int rc = term_read_byte(fd, &b, err, err_size);
        if (rc < 0) {
            return -1;
        }
        if (rc == 1) {
            if (len == 0) {
                return term_error(err, err_size, "tn5250: client disconnected");
            }
            break;
        }
        if (b == TELNET_IAC) {
            uint8_t cmd = 0;
            rc = term_read_byte(fd, &cmd, err, err_size);
            if (rc != 0) {
                return term_error(err, err_size,
                                  "tn5250: truncated IAC sequence");
            }
            if (cmd == TELNET_IAC) {
                if (len >= out_cap) {
                    return term_error(err, err_size, "tn5250: record overflow");
                }
                out[len++] = TELNET_IAC;
            } else if (cmd == TELNET_EOR_CMD) {
                break;
            } else if (cmd == TELNET_DO || cmd == TELNET_DONT
                       || cmd == TELNET_WILL || cmd == TELNET_WONT) {
                uint8_t opt = 0;
                if (term_read_byte(fd, &opt, err, err_size) != 0) {
                    return term_error(err, err_size,
                                      "tn5250: truncated IAC option");
                }
                term_telnet_reply_opt(fd, cmd, opt);
            } else if (cmd == TELNET_SB) {
                int prev_iac = 0;
                for (;;) {
                    uint8_t sb_b = 0;
                    if (term_read_byte(fd, &sb_b, err, err_size) != 0) {
                        return term_error(err, err_size,
                                          "tn5250: truncated IAC SB");
                    }
                    if (prev_iac && sb_b == TELNET_SE) {
                        break;
                    }
                    prev_iac = (sb_b == TELNET_IAC);
                }
            }
            continue;
        }
        if (len >= out_cap) {
            return term_error(err, err_size, "tn5250: record overflow");
        }
        out[len++] = b;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return 0;
}

int ibmi_term_tn5250_encode_wtd(IbmiDspSession *session,
                                const IbmiDspFile *file,
                                const char *format,
                                uint8_t *out, size_t out_cap, size_t *out_len,
                                char *err, size_t err_size)
{
    TermScreenMeta meta;
    const char *screen;
    size_t pos = 0;
    unsigned row;
    size_t i;

    if (session == NULL || out == NULL || out_cap < 32u) {
        return term_error(err, err_size, "tn5250: invalid WTD buffer");
    }
    screen = ibmi_dsp_screen(session);
    if (screen == NULL) {
        return term_error(err, err_size, "tn5250: session has no screen");
    }
    term_collect_meta(session, file, format, &meta);

    /* 10-byte RFC 1205 GDS header (length patched at end). */
    out[pos++] = 0x00u;
    out[pos++] = 0x00u;
    out[pos++] = DS5250_GDS_HI;
    out[pos++] = DS5250_GDS_LO;
    out[pos++] = 0x00u;
    out[pos++] = 0x00u;
    out[pos++] = 0x04u;
    out[pos++] = 0x00u;
    out[pos++] = 0x00u;
    out[pos++] = DS5250_OP_PUT_GET;

    /* ESC Clear Unit + ESC Write-to-Display (unlock keyboard). */
    out[pos++] = DS5250_ESC;
    out[pos++] = DS5250_CMD_CLEAR;
    out[pos++] = DS5250_ESC;
    out[pos++] = DS5250_CMD_WTD;
    out[pos++] = 0x00u;
    out[pos++] = 0x08u;

    /* Emit every non-blank screen row via SBA + CP037 text. */
    for (row = 0; row < IBMI_DSP_SCREEN_ROWS; row++) {
        const char *line = screen + (size_t)row * IBMI_DSP_SCREEN_COLS;
        size_t trim = IBMI_DSP_SCREEN_COLS;
        size_t c;
        while (trim > 0 && line[trim - 1u] == ' ') {
            trim--;
        }
        if (trim == 0) {
            continue;
        }
        if (pos + 3u + trim >= out_cap) {
            return term_error(err, err_size, "tn5250: WTD buffer overflow");
        }
        out[pos++] = DS5250_ORD_SBA;
        out[pos++] = (uint8_t)(row + 1u);
        out[pos++] = 1u;
        for (c = 0; c < trim; c++) {
            out[pos++] = term_ascii_to_cp037(line[c]);
        }
    }

    /* Emit visible input-capable fields as SBA + SF + initial CP037 bytes. */
    for (i = 0; i < meta.field_count; i++) {
        const TermFieldSlot *f = &meta.fields[i];
        uint16_t attr_row, attr_col;
        uint8_t ffw0, attr;
        size_t vlen, k;
        if (!f->input_capable || f->len == 0) {
            continue;
        }
        if (f->col > 1u) {
            attr_row = f->row;
            attr_col = (uint16_t)(f->col - 1u);
        } else if (f->row > 1u) {
            attr_row = (uint16_t)(f->row - 1u);
            attr_col = IBMI_DSP_SCREEN_COLS;
        } else {
            continue;
        }
        if (pos + 3u + 6u + f->len + 1u >= out_cap) {
            return term_error(err, err_size, "tn5250: WTD field overflow");
        }
        ffw0 = (f->type == 'S') ? 0x43u : 0x40u;
        attr = f->hidden ? DS5250_ATTR_ND : DS5250_ATTR_UL;

        out[pos++] = DS5250_ORD_SBA;
        out[pos++] = (uint8_t)attr_row;
        out[pos++] = (uint8_t)attr_col;
        out[pos++] = DS5250_ORD_SF;
        out[pos++] = ffw0;
        out[pos++] = 0x00u;
        out[pos++] = attr;
        out[pos++] = (uint8_t)((f->len >> 8) & 0xFFu);
        out[pos++] = (uint8_t)(f->len & 0xFFu);

        vlen = f->hidden ? 0u : strlen(f->value);
        for (k = 0; k < f->len; k++) {
            char ch = k < vlen ? f->value[k] : ' ';
            out[pos++] = term_ascii_to_cp037(ch);
        }
        if ((unsigned)f->col + f->len <= IBMI_DSP_SCREEN_COLS) {
            out[pos++] = DS5250_ATTR_NORMAL;
        }
    }

    /* Insert Cursor + ESC Read-MDT-Fields (0x04 0x52 0x00 0x00). */
    if (pos + 7u > out_cap) {
        return term_error(err, err_size, "tn5250: WTD trailer overflow");
    }
    out[pos++] = DS5250_ORD_IC;
    out[pos++] = (uint8_t)meta.cursor_row;
    out[pos++] = (uint8_t)meta.cursor_col;
    out[pos++] = DS5250_ESC;
    out[pos++] = DS5250_CMD_READ_MDT;
    out[pos++] = 0x00u;
    out[pos++] = 0x00u;

    out[0] = (uint8_t)((pos >> 8) & 0xFFu);
    out[1] = (uint8_t)(pos & 0xFFu);
    if (out_len != NULL) {
        *out_len = pos;
    }
    return 0;
}

static void term_add_sfl_edit(TermSflRowEdit *rows, size_t *n_rows,
                              const char *sfl_fmt, uint16_t rrn,
                              const char *field_name, const char *val)
{
    size_t i;
    TermSflRowEdit *row = NULL;
    for (i = 0; i < *n_rows; i++) {
        if (rows[i].rrn == rrn
                && strcasecmp(rows[i].format, sfl_fmt) == 0) {
            row = &rows[i];
            break;
        }
    }
    if (row == NULL) {
        if (*n_rows >= IBMI_TERM_MAX_SFL_ROWS) {
            return;
        }
        row = &rows[(*n_rows)++];
        memset(row, 0, sizeof(*row));
        row->rrn = rrn;
        snprintf(row->format, sizeof(row->format), "%s", sfl_fmt);
    }
    if (row->edit_count < IBMI_TERM_MAX_ROW_EDITS) {
        TermFieldEdit *e = &row->edits[row->edit_count++];
        snprintf(e->name, sizeof(e->name), "%s", field_name);
        snprintf(e->value, sizeof(e->value), "%s", val);
    }
}

int ibmi_term_tn5250_apply_input(IbmiDspSession *session,
                                 const IbmiDspFile *file,
                                 const char *format,
                                 const uint8_t *record, size_t record_len,
                                 uint8_t *aid_out,
                                 char *err, size_t err_size)
{
    TermScreenMeta meta;
    TermFieldEdit fmt_edits[IBMI_TERM_MAX_EDITS];
    size_t n_fmt_edits = 0;
    TermSflRowEdit sfl_edits[IBMI_TERM_MAX_SFL_ROWS];
    size_t n_sfl_edits = 0;
    const uint8_t *p = record;
    size_t len = record_len;
    uint8_t aid;
    const char *aid_name;
    size_t pos;

    if (session == NULL || record == NULL) {
        return term_error(err, err_size, "tn5250: missing inbound record");
    }
    /* Strip 10-byte RFC 1205 GDS header when present. */
    if (len >= 10u && p[2] == DS5250_GDS_HI && p[3] == DS5250_GDS_LO) {
        p += 10u;
        len -= 10u;
    }
    if (len < 3u) {
        return term_error(err, err_size,
                          "tn5250: inbound record too short (%zu bytes)", len);
    }
    aid = p[2];
    if (ibmi_dsp_aid_status(aid) != IBMI_DSP_PROVEN) {
        return term_error(err, err_size,
                          "tn5250: unknown or provisional AID 0x%02X",
                          (unsigned)aid);
    }
    aid_name = ibmi_dsp_aid_name(aid);
    term_collect_meta(session, file, format, &meta);

    pos = 3u;
    while (pos < len) {
        uint8_t frow, fcol;
        char val[IBMI_DSP_MAX_LITERAL + 1];
        size_t vlen = 0;
        size_t i;
        if (p[pos] != DS5250_ORD_SBA) {
            pos++;
            continue;
        }
        if (pos + 3u > len) {
            break;
        }
        frow = p[pos + 1u];
        fcol = p[pos + 2u];
        pos += 3u;
        while (pos < len && p[pos] != DS5250_ORD_SBA) {
            if (vlen + 1u < sizeof(val)) {
                val[vlen++] = (p[pos] == 0x00u) ? ' '
                                                : term_cp037_to_ascii(p[pos]);
            }
            pos++;
        }
        while (vlen > 0 && val[vlen - 1u] == ' ') {
            vlen--;
        }
        val[vlen] = '\0';

        for (i = 0; i < meta.field_count; i++) {
            const TermFieldSlot *f = &meta.fields[i];
            if (!f->input_capable) {
                continue;
            }
            if (f->row == frow && f->col == fcol) {
                if (f->sfl_rrn != 0) {
                    term_add_sfl_edit(sfl_edits, &n_sfl_edits,
                                      f->fmt_name, f->sfl_rrn, f->name, val);
                } else if (n_fmt_edits < IBMI_TERM_MAX_EDITS) {
                    TermFieldEdit *e = &fmt_edits[n_fmt_edits++];
                    snprintf(e->name, sizeof(e->name), "%s", f->name);
                    snprintf(e->value, sizeof(e->value), "%s", val);
                }
                break;
            }
        }
    }

    return term_apply_edits_and_exfmt(session, file, format, aid_name,
                                      fmt_edits, n_fmt_edits,
                                      sfl_edits, n_sfl_edits,
                                      aid_out, err, err_size);
}

/* ---- TCP Server Helpers (Explicit State, Zero Globals) ---- */

int ibmi_term_server_open(IbmiTermServer *srv, IbmiTermMode mode,
                          const char *bind_host, uint16_t port,
                          char *err, size_t err_size)
{
    int fd;
    int opt = 1;
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);

    if (srv == NULL) {
        return term_error(err, err_size, "terminal server: NULL server");
    }
    memset(srv, 0, sizeof(*srv));
    srv->listen_fd = -1;
    srv->client_fd = -1;
    srv->mode = mode;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return term_error(err, err_size, "terminal server: socket() failed: %s",
                          strerror(errno));
    }
    {
        int fl = fcntl(fd, F_GETFD);
        if (fl >= 0) {
            (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
        }
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (bind_host == NULL || bind_host[0] == '\0'
            || strcmp(bind_host, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_host, &addr.sin_addr) != 1) {
        close(fd);
        return term_error(err, err_size,
                          "terminal server: invalid IPv4 bind host '%s'",
                          bind_host);
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        return term_error(err, err_size,
                          "terminal server: bind(%s:%u) failed: %s",
                          bind_host != NULL ? bind_host : "0.0.0.0",
                          (unsigned)port, strerror(e));
    }
    if (listen(fd, 128) != 0) {
        int e = errno;
        close(fd);
        return term_error(err, err_size, "terminal server: listen() failed: %s",
                          strerror(e));
    }
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0) {
        srv->bound_port = ntohs(addr.sin_port);
    } else {
        srv->bound_port = port;
    }
    srv->listen_fd = fd;
    return 0;
}

int ibmi_term_server_accept_raw(const IbmiTermServer *srv, int *client_fd_out,
                                char *err, size_t err_size)
{
    int cfd;
    if (client_fd_out != NULL) {
        *client_fd_out = -1;
    }
    if (srv == NULL || srv->listen_fd < 0 || client_fd_out == NULL) {
        return term_error(err, err_size, "terminal server: not listening");
    }
    for (;;) {
        cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return term_error(err, err_size,
                              "terminal server: accept() failed: %s",
                              strerror(errno));
        }
        break;
    }
    {
        int fl = fcntl(cfd, F_GETFD);
        if (fl >= 0) {
            (void)fcntl(cfd, F_SETFD, fl | FD_CLOEXEC);
        }
    }
    *client_fd_out = cfd;
    return 0;
}

int ibmi_term_tn5250_negotiate(int fd, char *err, size_t err_size)
{
    if (fd < 0) {
        return term_error(err, err_size, "tn5250 negotiate: invalid fd");
    }
    return term_telnet_negotiate(fd, err, err_size);
}

int ibmi_term_server_accept(IbmiTermServer *srv, char *err, size_t err_size)
{
    int cfd = -1;
    if (srv == NULL || srv->listen_fd < 0) {
        return term_error(err, err_size, "terminal server: not listening");
    }
    if (srv->client_fd >= 0) {
        return 0;
    }
    if (ibmi_term_server_accept_raw(srv, &cfd, err, err_size) != 0) {
        return -1;
    }
    srv->client_fd = cfd;
    srv->negotiated = 0;
    if (srv->mode == IBMI_TERM_TCP_TN5250) {
        if (term_telnet_negotiate(cfd, err, err_size) != 0) {
            close(cfd);
            srv->client_fd = -1;
            return -1;
        }
        srv->negotiated = 1;
    }
    return 0;
}

void ibmi_term_server_close_client(IbmiTermServer *srv)
{
    if (srv != NULL && srv->client_fd >= 0) {
        close(srv->client_fd);
        srv->client_fd = -1;
        srv->negotiated = 0;
    }
}

void ibmi_term_server_close(IbmiTermServer *srv)
{
    if (srv == NULL) {
        return;
    }
    ibmi_term_server_close_client(srv);
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    srv->bound_port = 0;
}

/* ---- Active FD Resolution Helper ---- */

static int term_resolve_fds(IbmiTermCtx *ctx, int *in_fd, int *out_fd,
                            int *is_socket, char *err, size_t err_size)
{
    if (ctx->server != NULL) {
        if (ibmi_term_server_accept(ctx->server, err, err_size) != 0) {
            return -1;
        }
        *in_fd = ctx->server->client_fd;
        *out_fd = ctx->server->client_fd;
        *is_socket = 1;
        return 0;
    }
    *in_fd = ctx->in_fd;
    *out_fd = ctx->out_fd;
    *is_socket = ctx->is_socket;
    return 0;
}

/* ---- NDJSON Backend Callbacks ---- */

static int term_json_val_to_str(const Json *val, char *out, size_t out_cap)
{
    if (val == NULL || out_cap == 0) {
        return -1;
    }
    switch (json_type(val)) {
    case JSON_STRING:
        snprintf(out, out_cap, "%s", json_string(val));
        return 0;
    case JSON_NUMBER:
        snprintf(out, out_cap, "%" PRId64, json_number(val));
        return 0;
    case JSON_BOOL:
        snprintf(out, out_cap, "%s", json_bool(val) ? "1" : "0");
        return 0;
    case JSON_NULL:
        out[0] = '\0';
        return 0;
    default:
        return -1;
    }
}

static int term_ndjson_send_screen(IbmiTermCtx *ctx, IbmiDspSession *session,
                                   const char *format, const char *op,
                                   int out_fd, int is_socket, int use_ws,
                                   char *err, size_t err_size)
{
    char *json_buf = (char *)malloc(IBMI_TERM_JSON_BUF_CAP);
    size_t len = 0;
    int rc;

    if (json_buf == NULL) {
        return term_error(err, err_size, "terminal: out of memory");
    }
    rc = ibmi_term_format_screen_json(session, ctx->cfg.file, format, op,
                                      ctx->title_buf,
                                      json_buf, IBMI_TERM_JSON_BUF_CAP - 1u,
                                      &len, err, err_size);
    if (rc == 0) {
        if (use_ws) {
            rc = ibmi_term_ws_write_text(out_fd, json_buf, len, err, err_size);
        } else {
            json_buf[len++] = '\n';
            rc = term_write_all(out_fd, json_buf, len, is_socket,
                                err, err_size);
        }
    }
    free(json_buf);
    return rc;
}

static int term_ndjson_on_write(void *vctx, IbmiDspSession *session,
                                const char *format,
                                char *err, size_t err_size)
{
    IbmiTermCtx *ctx = (IbmiTermCtx *)vctx;
    int in_fd = -1, out_fd = -1, is_socket = 0;
    int use_ws;
    if (ctx == NULL || !ctx->cfg.emit_on_write) {
        return 0;
    }
    if (ctx->cfg.file != NULL) {
        const IbmiDspFormat *fmt = ibmi_dsp_find_format(ctx->cfg.file, format);
        if (fmt != NULL && fmt->is_sfl) {
            return 0;
        }
    }
    if (term_resolve_fds(ctx, &in_fd, &out_fd, &is_socket,
                         err, err_size) != 0) {
        return -1;
    }
    use_ws = (ctx->mode == IBMI_TERM_WEBSOCKET);
    return term_ndjson_send_screen(ctx, session, format, "write",
                                   out_fd, is_socket, use_ws, err, err_size);
}

static int term_ndjson_on_exfmt(void *vctx, IbmiDspSession *session,
                                const char *format,
                                char *err, size_t err_size)
{
    IbmiTermCtx *ctx = (IbmiTermCtx *)vctx;
    int in_fd = -1, out_fd = -1, is_socket = 0;
    int use_ws;
    char *line = NULL;

    if (ctx == NULL || session == NULL || format == NULL) {
        return term_error(err, err_size, "terminal: invalid NDJSON state");
    }
    use_ws = (ctx->mode == IBMI_TERM_WEBSOCKET);
    if (ibmi_dsp_write(session, format, 0, err, err_size) != 0) {
        return -1;
    }
    if (term_resolve_fds(ctx, &in_fd, &out_fd, &is_socket,
                         err, err_size) != 0) {
        return -1;
    }
    if (term_ndjson_send_screen(ctx, session, format, "exfmt",
                                out_fd, is_socket, use_ws,
                                err, err_size) != 0) {
        return -1;
    }

    line = (char *)malloc(IBMI_TERM_LINE_CAP);
    if (line == NULL) {
        return term_error(err, err_size, "terminal: out of memory");
    }

    for (;;) {
        size_t line_len = 0;
        int rrc = use_ws
            ? ibmi_term_ws_read_text(in_fd, line, IBMI_TERM_LINE_CAP,
                                     &line_len, err, err_size)
            : term_read_line(in_fd, line, IBMI_TERM_LINE_CAP,
                             &line_len, err, err_size);
        Json *doc;
        char jerr[256];
        const char *cmd_type;

        if (rrc < 0) {
            free(line);
            return -1;
        }
        if (rrc == 1) {
            free(line);
            return term_error(err, err_size,
                              "terminal: EOF waiting for %s input on %s",
                              use_ws ? "WebSocket" : "NDJSON", format);
        }
        /* Skip blank lines */
        {
            size_t k = 0;
            while (k < line_len && isspace((unsigned char)line[k])) {
                k++;
            }
            if (k == line_len) {
                continue;
            }
        }
        jerr[0] = '\0';
        doc = json_parse(line, line_len, jerr, sizeof(jerr));
        if (doc == NULL || json_type(doc) != JSON_OBJECT) {
            json_free(doc);
            (void)term_emit_error_json(out_fd, is_socket, use_ws,
                                       jerr[0] ? jerr : "expected JSON object");
            continue;
        }
        cmd_type = json_object_string(doc, "type", "");
        if (strcmp(cmd_type, "snapshot") == 0) {
            json_free(doc);
            if (term_ndjson_send_screen(ctx, session, format, "exfmt",
                                        out_fd, is_socket, use_ws,
                                        err, err_size) != 0) {
                free(line);
                return -1;
            }
            continue;
        }
        if (strcmp(cmd_type, "quit") == 0) {
            json_free(doc);
            free(line);
            return term_error(err, err_size, "terminal: client quit");
        }
        if (strcmp(cmd_type, "input") == 0) {
            const char *aid_name = json_object_string(doc, "aid", "Enter");
            const Json *fields_obj = json_object_get(doc, "fields");
            const Json *sfl_arr = json_object_get(doc, "sfl");
            TermFieldEdit fmt_edits[IBMI_TERM_MAX_EDITS];
            size_t n_fmt_edits = 0;
            TermSflRowEdit sfl_edits[IBMI_TERM_MAX_SFL_ROWS];
            size_t n_sfl_edits = 0;
            char apply_err[256];
            int bad = 0;
            size_t i;

            if (fields_obj != NULL && json_type(fields_obj) == JSON_OBJECT) {
                size_t n = json_object_size(fields_obj);
                for (i = 0; i < n && n_fmt_edits < IBMI_TERM_MAX_EDITS; i++) {
                    const char *k = json_object_key(fields_obj, i);
                    const Json *v = json_object_value(fields_obj, i);
                    TermFieldEdit *e = &fmt_edits[n_fmt_edits];
                    if (term_json_val_to_str(v, e->value, sizeof(e->value)) != 0) {
                        snprintf(apply_err, sizeof(apply_err),
                                 "field '%s' value must be scalar", k);
                        bad = 1;
                        break;
                    }
                    snprintf(e->name, sizeof(e->name), "%s", k);
                    n_fmt_edits++;
                }
            }
            if (!bad && sfl_arr != NULL && json_type(sfl_arr) == JSON_ARRAY) {
                size_t nr = json_array_size(sfl_arr);
                for (i = 0; i < nr && n_sfl_edits < IBMI_TERM_MAX_SFL_ROWS;
                     i++) {
                    const Json *item = json_array_get(sfl_arr, i);
                    int64_t rrn;
                    const char *rfmt;
                    const Json *rfields;
                    size_t nf, j;
                    TermSflRowEdit *re;
                    if (item == NULL || json_type(item) != JSON_OBJECT) {
                        snprintf(apply_err, sizeof(apply_err),
                                 "sfl[%zu] must be an object", i);
                        bad = 1;
                        break;
                    }
                    rrn = json_object_number(item, "rrn", 0);
                    if (rrn <= 0 || rrn > UINT16_MAX) {
                        snprintf(apply_err, sizeof(apply_err),
                                 "sfl[%zu] invalid rrn", i);
                        bad = 1;
                        break;
                    }
                    rfmt = json_object_string(item, "format", "");
                    rfields = json_object_get(item, "fields");
                    re = &sfl_edits[n_sfl_edits++];
                    memset(re, 0, sizeof(*re));
                    re->rrn = (uint16_t)rrn;
                    snprintf(re->format, sizeof(re->format), "%s", rfmt);
                    if (rfields != NULL && json_type(rfields) == JSON_OBJECT) {
                        nf = json_object_size(rfields);
                        for (j = 0; j < nf && re->edit_count < IBMI_TERM_MAX_ROW_EDITS;
                             j++) {
                            const char *fk = json_object_key(rfields, j);
                            const Json *fv = json_object_value(rfields, j);
                            TermFieldEdit *fe = &re->edits[re->edit_count];
                            if (term_json_val_to_str(fv, fe->value,
                                                     sizeof(fe->value)) != 0) {
                                snprintf(apply_err, sizeof(apply_err),
                                         "sfl field '%s' must be scalar", fk);
                                bad = 1;
                                break;
                            }
                            snprintf(fe->name, sizeof(fe->name), "%s", fk);
                            re->edit_count++;
                        }
                    }
                    if (bad) {
                        break;
                    }
                }
            }
            if (bad) {
                json_free(doc);
                (void)term_emit_error_json(out_fd, is_socket, use_ws,
                                           apply_err);
                continue;
            }
            apply_err[0] = '\0';
            if (term_apply_edits_and_exfmt(session, ctx->cfg.file, format,
                                           aid_name,
                                           fmt_edits, n_fmt_edits,
                                           sfl_edits, n_sfl_edits,
                                           NULL, apply_err,
                                           sizeof(apply_err)) != 0) {
                json_free(doc);
                (void)term_emit_error_json(out_fd, is_socket, use_ws,
                                           apply_err[0] ? apply_err
                                                        : "invalid input");
                continue;
            }
            json_free(doc);
            free(line);
            return 0;
        }
        json_free(doc);
        (void)term_emit_error_json(out_fd, is_socket, use_ws,
                                   "unknown command type (expected input|snapshot|quit)");
    }
}

/* ---- Local Interactive ANSI/TTY 5250 Backend ---- */

typedef enum {
    TTY_KEY_NONE = 0,
    TTY_KEY_CHAR,
    TTY_KEY_ENTER,
    TTY_KEY_TAB,
    TTY_KEY_BACKTAB,
    TTY_KEY_BACKSPACE,
    TTY_KEY_DELETE,
    TTY_KEY_LEFT,
    TTY_KEY_RIGHT,
    TTY_KEY_UP,
    TTY_KEY_DOWN,
    TTY_KEY_HOME,
    TTY_KEY_END,
    TTY_KEY_FIELD_EXIT,
    TTY_KEY_AID,
    TTY_KEY_ESC_BARE,
    TTY_KEY_QUIT
} TtyKeyKind;

typedef struct {
    const char *seq;
    TtyKeyKind kind;
    const char *aid;
} TtyEscMapping;

static const TtyEscMapping tty_esc_table[] = {
    { "[Z",     TTY_KEY_BACKTAB, NULL },
    { "[A",     TTY_KEY_UP,      NULL },
    { "[B",     TTY_KEY_DOWN,    NULL },
    { "[C",     TTY_KEY_RIGHT,   NULL },
    { "[D",     TTY_KEY_LEFT,    NULL },
    { "[H",     TTY_KEY_HOME,    NULL },
    { "[F",     TTY_KEY_END,     NULL },
    { "OH",     TTY_KEY_HOME,    NULL },
    { "OF",     TTY_KEY_END,     NULL },
    { "[3~",    TTY_KEY_DELETE,  NULL },
    { "[5~",    TTY_KEY_AID,     "PageUp" },
    { "[6~",    TTY_KEY_AID,     "PageDown" },
    { "OP",     TTY_KEY_AID,     "F1" },
    { "OQ",     TTY_KEY_AID,     "F2" },
    { "OR",     TTY_KEY_AID,     "F3" },
    { "OS",     TTY_KEY_AID,     "F4" },
    { "[11~",   TTY_KEY_AID,     "F1" },
    { "[12~",   TTY_KEY_AID,     "F2" },
    { "[13~",   TTY_KEY_AID,     "F3" },
    { "[14~",   TTY_KEY_AID,     "F4" },
    { "[15~",   TTY_KEY_AID,     "F5" },
    { "[17~",   TTY_KEY_AID,     "F6" },
    { "[18~",   TTY_KEY_AID,     "F7" },
    { "[19~",   TTY_KEY_AID,     "F8" },
    { "[20~",   TTY_KEY_AID,     "F9" },
    { "[21~",   TTY_KEY_AID,     "F10" },
    { "[23~",   TTY_KEY_AID,     "F11" },
    { "[24~",   TTY_KEY_AID,     "F12" },
    { "[1;2P",  TTY_KEY_AID,     "F13" },
    { "[1;2Q",  TTY_KEY_AID,     "F14" },
    { "[1;2R",  TTY_KEY_AID,     "F15" },
    { "[1;2S",  TTY_KEY_AID,     "F16" },
    { "[15;2~", TTY_KEY_AID,     "F17" },
    { "[17;2~", TTY_KEY_AID,     "F18" },
    { "[18;2~", TTY_KEY_AID,     "F19" },
    { "[19;2~", TTY_KEY_AID,     "F20" },
    { "[20;2~", TTY_KEY_AID,     "F21" },
    { "[21;2~", TTY_KEY_AID,     "F22" },
    { "[23;2~", TTY_KEY_AID,     "F23" },
    { "[24;2~", TTY_KEY_AID,     "F24" }
};

static int tty_enter_raw(IbmiTermCtx *ctx, char *err, size_t err_size)
{
    struct termios raw;
    if (ctx->termios_active) {
        return 0;
    }
    if (!isatty(ctx->in_fd)) {
        return term_error(err, err_size,
                          "terminal: stdin is not a TTY (use --dspf-headless)");
    }
    if (tcgetattr(ctx->in_fd, &ctx->orig_termios) != 0) {
        return term_error(err, err_size, "terminal: tcgetattr failed: %s",
                          strerror(errno));
    }
    raw = ctx->orig_termios;
    raw.c_iflag &= (tcflag_t)~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag &= (tcflag_t)~(OPOST);
    raw.c_cflag |= (tcflag_t)(CS8);
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | IEXTEN | ISIG);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(ctx->in_fd, TCSAFLUSH, &raw) != 0) {
        return term_error(err, err_size, "terminal: tcsetattr failed: %s",
                          strerror(errno));
    }
    ctx->termios_active = 1;
    return 0;
}

static void tty_leave_raw(IbmiTermCtx *ctx)
{
    if (ctx != NULL && ctx->termios_active) {
        const char *reset = "\033[0m\033[?25h\r\n";
        char werr[32];
        (void)term_write_all(ctx->out_fd, reset, strlen(reset), 0,
                             werr, sizeof(werr));
        (void)tcsetattr(ctx->in_fd, TCSAFLUSH, &ctx->orig_termios);
        ctx->termios_active = 0;
    }
}

static TtyKeyKind tty_read_key(int fd, char *ch_out, const char **aid_out)
{
    uint8_t b = 0;
    char derr[32];
    if (ch_out != NULL) {
        *ch_out = '\0';
    }
    if (aid_out != NULL) {
        *aid_out = NULL;
    }
    if (term_read_byte(fd, &b, derr, sizeof(derr)) != 0) {
        return TTY_KEY_QUIT;
    }
    if (b == 0x03u) {
        return TTY_KEY_QUIT;
    }
    if (b == '\r' || b == '\n') {
        return TTY_KEY_ENTER;
    }
    if (b == '\t') {
        return TTY_KEY_TAB;
    }
    if (b == 0x7Fu || b == 0x08u) {
        return TTY_KEY_BACKSPACE;
    }
    if (b == 0x15u) {
        return TTY_KEY_FIELD_EXIT;
    }
    if (b == 0x1Bu) {
        char seq[16];
        size_t slen = 0;
        size_t i;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 50) <= 0) {
            return TTY_KEY_ESC_BARE;
        }
        while (slen + 1u < sizeof(seq)) {
            uint8_t sb = 0;
            if (term_read_byte(fd, &sb, derr, sizeof(derr)) != 0) {
                break;
            }
            seq[slen++] = (char)sb;
            seq[slen] = '\0';
            for (i = 0; i < sizeof(tty_esc_table) / sizeof(tty_esc_table[0]);
                 i++) {
                if (strcmp(seq, tty_esc_table[i].seq) == 0) {
                    if (aid_out != NULL) {
                        *aid_out = tty_esc_table[i].aid;
                    }
                    return tty_esc_table[i].kind;
                }
            }
            if ((sb >= 'A' && sb <= 'Z') || (sb >= 'a' && sb <= 'z')
                    || sb == '~') {
                break;
            }
            pfd.revents = 0;
            if (poll(&pfd, 1, 15) <= 0) {
                break;
            }
        }
        return TTY_KEY_NONE;
    }
    if (b >= 0x20u && b <= 0x7Eu) {
        if (ch_out != NULL) {
            *ch_out = (char)b;
        }
        return TTY_KEY_CHAR;
    }
    return TTY_KEY_NONE;
}

static void tty_render_acs_screen(int out_fd, const IbmiDspSession *session,
                                  const TermScreenMeta *meta,
                                  const size_t *input_indices, size_t n_inputs,
                                  char (*edit_vals)[IBMI_DSP_MAX_LITERAL + 1],
                                  size_t active_idx, size_t cursor_off,
                                  const char *title, const char *status_msg)
{
    char *buf = (char *)malloc(32768u);
    JsonBuf jb;
    const char *screen = ibmi_dsp_screen(session);
    unsigned r, c;
    size_t i;
    char werr[32];
    uint16_t cur_row = meta->cursor_row;
    uint16_t cur_col = meta->cursor_col;
    const char *active_name = "";

    if (buf == NULL || screen == NULL) {
        free(buf);
        return;
    }
    jbuf_init(&jb, buf, 32768u);

    /* Hide cursor, home, ACS dark-slate top chrome bar */
    jbuf_puts(&jb, "\033[?25l\033[H\033[48;5;236;38;5;255m");
    jbuf_printf(&jb,
                " IBM i 5250 ACS | %-14.14s | FMT: %-10.10s | 24x80 | Tab/Enter/Fn | Ctrl-C Exit ",
                (title != NULL && title[0] != '\0') ? title : "WORKSTATION",
                meta->format);
    jbuf_puts(&jb, "\033[K\033[0m\r\n");

    /* Top border */
    jbuf_puts(&jb, "\033[48;5;234;38;5;240m+");
    for (c = 0; c < IBMI_DSP_SCREEN_COLS; c++) {
        jbuf_putc(&jb, '-');
    }
    jbuf_puts(&jb, "+\033[0m\r\n");

    /* Build fast cell lookup for input fields on this 24x80 screen */
    {
        int16_t cell_field[IBMI_DSP_SCREEN_ROWS][IBMI_DSP_SCREEN_COLS];
        memset(cell_field, -1, sizeof(cell_field));
        for (i = 0; i < n_inputs; i++) {
            const TermFieldSlot *f = &meta->fields[input_indices[i]];
            unsigned k;
            if (f->row < 1 || f->row > IBMI_DSP_SCREEN_ROWS) {
                continue;
            }
            for (k = 0; k < f->len && f->col + k <= IBMI_DSP_SCREEN_COLS; k++) {
                cell_field[f->row - 1u][f->col - 1u + k] = (int16_t)i;
            }
        }
        for (r = 0; r < IBMI_DSP_SCREEN_ROWS; r++) {
            int cur_style = -1;
            jbuf_puts(&jb, "\033[48;5;234;38;5;240m|\033[48;5;233m");
            for (c = 0; c < IBMI_DSP_SCREEN_COLS; c++) {
                int16_t fi = cell_field[r][c];
                char ch = screen[(size_t)r * IBMI_DSP_SCREEN_COLS + c];
                int style = 0; /* 0 = normal green, 1 = input ul, 2 = active input */
                if (fi >= 0) {
                    const TermFieldSlot *f = &meta->fields[input_indices[fi]];
                    size_t off = (size_t)(c + 1u - f->col);
                    size_t vlen = strlen(edit_vals[fi]);
                    style = ((size_t)fi == active_idx) ? 2 : 1;
                    if (f->hidden) {
                        ch = off < vlen ? '*' : ' ';
                    } else {
                        ch = off < vlen ? edit_vals[fi][off] : ' ';
                    }
                }
                if (style != cur_style) {
                    if (style == 0) {
                        jbuf_puts(&jb, "\033[0;48;5;233;38;5;82m");
                    } else if (style == 1) {
                        jbuf_puts(&jb, "\033[0;4;48;5;235;38;5;114m");
                    } else {
                        jbuf_puts(&jb, "\033[0;4;48;5;238;38;5;159m");
                    }
                    cur_style = style;
                }
                jbuf_putc(&jb, (ch >= 0x20 && ch <= 0x7E) ? ch : ' ');
            }
            jbuf_puts(&jb, "\033[0;48;5;234;38;5;240m|\033[0m\r\n");
        }
    }

    /* Bottom border */
    jbuf_puts(&jb, "\033[48;5;234;38;5;240m+");
    for (c = 0; c < IBMI_DSP_SCREEN_COLS; c++) {
        jbuf_putc(&jb, '-');
    }
    jbuf_puts(&jb, "+\033[0m\r\n");

    /* Active function-key legend bar */
    jbuf_puts(&jb, "\033[48;5;235;38;5;117m Keys: ");
    for (i = 0; i < meta->key_count; i++) {
        if (!meta->keys[i].active) {
            continue;
        }
        jbuf_printf(&jb, "[%s%s%s] ", meta->keys[i].name,
                    meta->keys[i].text[0] ? "=" : "", meta->keys[i].text);
    }
    jbuf_puts(&jb, "\033[K\033[0m\r\n");

    /* OIA bottom status line */
    if (n_inputs > 0 && active_idx < n_inputs) {
        const TermFieldSlot *af = &meta->fields[input_indices[active_idx]];
        cur_row = af->row;
        cur_col = (uint16_t)(af->col + cursor_off);
        active_name = af->name;
    }
    jbuf_puts(&jb, "\033[48;5;236;38;5;82m [INPUT] ");
    jbuf_printf(&jb, "\033[38;5;252mFMT:%-10s FLD:%-10s Row/Col:%02u/%02u ",
                meta->format, active_name,
                (unsigned)cur_row, (unsigned)cur_col);
    if (status_msg != NULL && status_msg[0] != '\0') {
        jbuf_printf(&jb, "\033[38;5;203m %s", status_msg);
    }
    jbuf_puts(&jb, "\033[K\033[0m");

    /* Position visible terminal cursor inside the 24x80 frame (offset +2 rows, +1 col) */
    jbuf_printf(&jb, "\033[%u;%uH\033[?25h",
                (unsigned)cur_row + 2u, (unsigned)cur_col + 1u);

    (void)term_write_all(out_fd, jb.buf, jb.len, 0, werr, sizeof(werr));
    free(buf);
}

static int term_tty_on_exfmt(void *vctx, IbmiDspSession *session,
                             const char *format,
                             char *err, size_t err_size)
{
    IbmiTermCtx *ctx = (IbmiTermCtx *)vctx;
    TermScreenMeta meta;
    size_t input_indices[IBMI_TERM_MAX_SLOTS];
    size_t n_inputs = 0;
    char (*edit_vals)[IBMI_DSP_MAX_LITERAL + 1] = NULL;
    uint8_t dirty[IBMI_TERM_MAX_SLOTS];
    size_t active_idx = 0;
    size_t cursor_off = 0;
    char status_msg[160];
    size_t i;

    if (ctx == NULL || session == NULL || format == NULL) {
        return term_error(err, err_size, "terminal: invalid TTY state");
    }
    if (ibmi_dsp_write(session, format, 0, err, err_size) != 0) {
        return -1;
    }
    if (tty_enter_raw(ctx, err, err_size) != 0) {
        return -1;
    }

    term_collect_meta(session, ctx->cfg.file, format, &meta);
    memset(dirty, 0, sizeof(dirty));
    status_msg[0] = '\0';

    for (i = 0; i < meta.field_count; i++) {
        if (meta.fields[i].input_capable) {
            input_indices[n_inputs++] = i;
        }
    }
    if (n_inputs > 0) {
        edit_vals = calloc(n_inputs, sizeof(*edit_vals));
        if (edit_vals == NULL) {
            tty_leave_raw(ctx);
            return term_error(err, err_size, "terminal: out of memory");
        }
        for (i = 0; i < n_inputs; i++) {
            snprintf(edit_vals[i], sizeof(edit_vals[i]), "%s",
                     meta.fields[input_indices[i]].value);
        }
        cursor_off = strlen(edit_vals[0]);
        if (cursor_off >= meta.fields[input_indices[0]].len
                && meta.fields[input_indices[0]].len > 0) {
            cursor_off = meta.fields[input_indices[0]].len - 1u;
        }
    }

    for (;;) {
        char ch = '\0';
        const char *aid_name = NULL;
        TtyKeyKind kind;

        tty_render_acs_screen(ctx->out_fd, session, &meta,
                              input_indices, n_inputs, edit_vals,
                              active_idx, cursor_off,
                              ctx->title_buf, status_msg);
        status_msg[0] = '\0';

        kind = tty_read_key(ctx->in_fd, &ch, &aid_name);
        if (kind == TTY_KEY_QUIT) {
            free(edit_vals);
            tty_leave_raw(ctx);
            return term_error(err, err_size, "terminal: user cancelled");
        }
        if (kind == TTY_KEY_ESC_BARE) {
            int f3_active = 0;
            for (i = 0; i < meta.key_count; i++) {
                if (meta.keys[i].aid == 0x33u && meta.keys[i].active) {
                    f3_active = 1;
                    break;
                }
            }
            if (f3_active) {
                kind = TTY_KEY_AID;
                aid_name = "F3";
            } else {
                free(edit_vals);
                tty_leave_raw(ctx);
                return term_error(err, err_size, "terminal: user cancelled");
            }
        }
        if (kind == TTY_KEY_TAB || kind == TTY_KEY_DOWN) {
            if (n_inputs > 0) {
                active_idx = (active_idx + 1u) % n_inputs;
                cursor_off = strlen(edit_vals[active_idx]);
                if (cursor_off >= meta.fields[input_indices[active_idx]].len
                        && meta.fields[input_indices[active_idx]].len > 0) {
                    cursor_off = meta.fields[input_indices[active_idx]].len - 1u;
                }
            }
            continue;
        }
        if (kind == TTY_KEY_BACKTAB || kind == TTY_KEY_UP) {
            if (n_inputs > 0) {
                active_idx = (active_idx + n_inputs - 1u) % n_inputs;
                cursor_off = strlen(edit_vals[active_idx]);
                if (cursor_off >= meta.fields[input_indices[active_idx]].len
                        && meta.fields[input_indices[active_idx]].len > 0) {
                    cursor_off = meta.fields[input_indices[active_idx]].len - 1u;
                }
            }
            continue;
        }
        if (kind == TTY_KEY_LEFT && n_inputs > 0) {
            if (cursor_off > 0) {
                cursor_off--;
            }
            continue;
        }
        if (kind == TTY_KEY_RIGHT && n_inputs > 0) {
            size_t max_len = meta.fields[input_indices[active_idx]].len;
            if (cursor_off + 1u < max_len) {
                cursor_off++;
            }
            continue;
        }
        if (kind == TTY_KEY_HOME && n_inputs > 0) {
            cursor_off = 0;
            continue;
        }
        if (kind == TTY_KEY_END && n_inputs > 0) {
            cursor_off = strlen(edit_vals[active_idx]);
            if (cursor_off >= meta.fields[input_indices[active_idx]].len
                    && meta.fields[input_indices[active_idx]].len > 0) {
                cursor_off = meta.fields[input_indices[active_idx]].len - 1u;
            }
            continue;
        }
        if (kind == TTY_KEY_FIELD_EXIT && n_inputs > 0) {
            edit_vals[active_idx][cursor_off] = '\0';
            dirty[active_idx] = 1;
            continue;
        }
        if (kind == TTY_KEY_BACKSPACE && n_inputs > 0) {
            size_t vlen = strlen(edit_vals[active_idx]);
            if (cursor_off > 0 && cursor_off <= vlen) {
                memmove(&edit_vals[active_idx][cursor_off - 1u],
                        &edit_vals[active_idx][cursor_off],
                        vlen - cursor_off + 1u);
                cursor_off--;
                dirty[active_idx] = 1;
            }
            continue;
        }
        if (kind == TTY_KEY_DELETE && n_inputs > 0) {
            size_t vlen = strlen(edit_vals[active_idx]);
            if (cursor_off < vlen) {
                memmove(&edit_vals[active_idx][cursor_off],
                        &edit_vals[active_idx][cursor_off + 1u],
                        vlen - cursor_off);
                dirty[active_idx] = 1;
            }
            continue;
        }
        if (kind == TTY_KEY_CHAR && n_inputs > 0) {
            size_t max_len = meta.fields[input_indices[active_idx]].len;
            size_t vlen = strlen(edit_vals[active_idx]);
            if (max_len > IBMI_DSP_MAX_LITERAL) {
                max_len = IBMI_DSP_MAX_LITERAL;
            }
            if (cursor_off < max_len) {
                while (vlen < cursor_off) {
                    edit_vals[active_idx][vlen++] = ' ';
                }
                edit_vals[active_idx][cursor_off] = ch;
                if (cursor_off >= vlen) {
                    edit_vals[active_idx][cursor_off + 1u] = '\0';
                }
                dirty[active_idx] = 1;
                if (cursor_off + 1u < max_len) {
                    cursor_off++;
                } else if (n_inputs > 1u) {
                    active_idx = (active_idx + 1u) % n_inputs;
                    cursor_off = 0;
                }
            }
            continue;
        }
        if (kind == TTY_KEY_ENTER || kind == TTY_KEY_AID) {
            TermFieldEdit fmt_edits[IBMI_TERM_MAX_EDITS];
            size_t n_fmt_edits = 0;
            TermSflRowEdit sfl_edits[IBMI_TERM_MAX_SFL_ROWS];
            size_t n_sfl_edits = 0;
            char apply_err[160];

            if (kind == TTY_KEY_ENTER) {
                aid_name = "Enter";
            }
            for (i = 0; i < n_inputs; i++) {
                const TermFieldSlot *f;
                if (!dirty[i]) {
                    continue;
                }
                f = &meta.fields[input_indices[i]];
                if (f->sfl_rrn != 0) {
                    term_add_sfl_edit(sfl_edits, &n_sfl_edits,
                                      f->fmt_name, f->sfl_rrn, f->name,
                                      edit_vals[i]);
                } else if (n_fmt_edits < IBMI_TERM_MAX_EDITS) {
                    TermFieldEdit *e = &fmt_edits[n_fmt_edits++];
                    snprintf(e->name, sizeof(e->name), "%s", f->name);
                    snprintf(e->value, sizeof(e->value), "%s", edit_vals[i]);
                }
            }
            apply_err[0] = '\0';
            if (term_apply_edits_and_exfmt(session, ctx->cfg.file, format,
                                           aid_name,
                                           fmt_edits, n_fmt_edits,
                                           sfl_edits, n_sfl_edits,
                                           NULL, apply_err,
                                           sizeof(apply_err)) != 0) {
                snprintf(status_msg, sizeof(status_msg), "%s", apply_err);
                continue;
            }
            free(edit_vals);
            tty_leave_raw(ctx);
            return 0;
        }
    }
}

/* ---- TN5250 Backend Callbacks ---- */

static int term_tn5250_on_exfmt(void *vctx, IbmiDspSession *session,
                                const char *format,
                                char *err, size_t err_size)
{
    IbmiTermCtx *ctx = (IbmiTermCtx *)vctx;
    int in_fd = -1, out_fd = -1, is_socket = 0;
    uint8_t *wtd = NULL;
    size_t wtd_len = 0;
    uint8_t *in_rec = NULL;
    size_t in_len = 0;
    int rc;

    if (ctx == NULL || session == NULL || format == NULL) {
        return term_error(err, err_size, "tn5250: invalid terminal state");
    }
    if (ibmi_dsp_write(session, format, 0, err, err_size) != 0) {
        return -1;
    }
    if (term_resolve_fds(ctx, &in_fd, &out_fd, &is_socket,
                         err, err_size) != 0) {
        return -1;
    }
    if (ctx->server == NULL && !ctx->negotiated
            && !ctx->cfg.skip_telnet_handshake) {
        if (term_telnet_negotiate(out_fd, err, err_size) != 0) {
            return -1;
        }
        ctx->negotiated = 1;
    }

    wtd = (uint8_t *)malloc(IBMI_TERM_WTD_CAP);
    in_rec = (uint8_t *)malloc(IBMI_TERM_WTD_CAP);
    if (wtd == NULL || in_rec == NULL) {
        free(wtd);
        free(in_rec);
        return term_error(err, err_size, "tn5250: out of memory");
    }

    rc = ibmi_term_tn5250_encode_wtd(session, ctx->cfg.file, format,
                                     wtd, IBMI_TERM_WTD_CAP, &wtd_len,
                                     err, err_size);
    if (rc == 0) {
        rc = ibmi_term_telnet_write_record(out_fd, wtd, wtd_len,
                                           err, err_size);
    }
    if (rc == 0) {
        rc = ibmi_term_telnet_read_record(in_fd, in_rec, IBMI_TERM_WTD_CAP,
                                          &in_len, err, err_size);
    }
    if (rc == 0) {
        rc = ibmi_term_tn5250_apply_input(session, ctx->cfg.file, format,
                                          in_rec, in_len, NULL, err, err_size);
    }

    free(wtd);
    free(in_rec);
    return rc;
}

/* ---- Terminal Destruction & Vtables ---- */

static void term_ctx_destroy(void *vctx)
{
    IbmiTermCtx *ctx = (IbmiTermCtx *)vctx;
    if (ctx == NULL) {
        return;
    }
    tty_leave_raw(ctx);
    if (ctx->owns_server && ctx->server != NULL) {
        ibmi_term_server_close(ctx->server);
        free(ctx->server);
        ctx->server = NULL;
    }
    if (ctx->cfg.close_fds_on_destroy) {
        if (ctx->in_fd >= 0) {
            close(ctx->in_fd);
        }
        if (ctx->out_fd >= 0 && ctx->out_fd != ctx->in_fd) {
            close(ctx->out_fd);
        }
    }
    free(ctx);
}

static const IbmiTerminalOps term_ndjson_ops = {
    term_ndjson_on_write,
    term_ndjson_on_exfmt,
    term_ctx_destroy
};

static const IbmiTerminalOps term_tty_ops = {
    NULL,
    term_tty_on_exfmt,
    term_ctx_destroy
};

static const IbmiTerminalOps term_tn5250_ops = {
    NULL,
    term_tn5250_on_exfmt,
    term_ctx_destroy
};

static IbmiTermCtx *term_ctx_alloc(IbmiTermMode mode,
                                   const IbmiTermConfig *cfg,
                                   char *err, size_t err_size)
{
    IbmiTermCtx *ctx = (IbmiTermCtx *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        term_error(err, err_size, "terminal: out of memory");
        return NULL;
    }
    ctx->mode = mode;
    ctx->in_fd = -1;
    ctx->out_fd = -1;
    if (cfg != NULL) {
        ctx->cfg = *cfg;
        if (cfg->session_title != NULL) {
            snprintf(ctx->title_buf, sizeof(ctx->title_buf), "%s",
                     cfg->session_title);
        }
    }
    return ctx;
}

/* ---- Public Attach Entry Points ---- */

int ibmi_term_attach_ndjson_fd(IbmiDspSession *session, int in_fd, int out_fd,
                               const IbmiTermConfig *cfg,
                               char *err, size_t err_size)
{
    IbmiTermCtx *ctx;
    if (session == NULL || in_fd < 0 || out_fd < 0) {
        return term_error(err, err_size, "terminal: invalid session or fd");
    }
    ctx = term_ctx_alloc(IBMI_TERM_HEADLESS_NDJSON, cfg, err, err_size);
    if (ctx == NULL) {
        return -1;
    }
    ctx->in_fd = in_fd;
    ctx->out_fd = out_fd;
    ibmi_dsp_session_set_terminal(session, &term_ndjson_ops, ctx);
    return 0;
}

int ibmi_term_attach_tty(IbmiDspSession *session,
                         const IbmiTermConfig *cfg,
                         char *err, size_t err_size)
{
    IbmiTermCtx *ctx;
    if (session == NULL) {
        return term_error(err, err_size, "terminal: invalid session");
    }
    ctx = term_ctx_alloc(IBMI_TERM_TTY_ANSI, cfg, err, err_size);
    if (ctx == NULL) {
        return -1;
    }
    ctx->in_fd = STDIN_FILENO;
    ctx->out_fd = STDOUT_FILENO;
    ibmi_dsp_session_set_terminal(session, &term_tty_ops, ctx);
    return 0;
}

int ibmi_term_attach_tn5250_fd(IbmiDspSession *session, int in_fd, int out_fd,
                               const IbmiTermConfig *cfg,
                               char *err, size_t err_size)
{
    IbmiTermCtx *ctx;
    if (session == NULL || in_fd < 0 || out_fd < 0) {
        return term_error(err, err_size, "tn5250: invalid session or fd");
    }
    ctx = term_ctx_alloc(IBMI_TERM_TCP_TN5250, cfg, err, err_size);
    if (ctx == NULL) {
        return -1;
    }
    ctx->in_fd = in_fd;
    ctx->out_fd = out_fd;
    ibmi_dsp_session_set_terminal(session, &term_tn5250_ops, ctx);
    return 0;
}

int ibmi_term_attach_server(IbmiDspSession *session, IbmiTermServer *srv,
                            const IbmiTermConfig *cfg,
                            char *err, size_t err_size)
{
    IbmiTermCtx *ctx;
    const IbmiTerminalOps *ops;
    if (session == NULL || srv == NULL) {
        return term_error(err, err_size, "terminal: invalid session or server");
    }
    if (srv->mode != IBMI_TERM_TCP_NDJSON
            && srv->mode != IBMI_TERM_TCP_TN5250) {
        return term_error(err, err_size, "terminal: server mode must be TCP");
    }
    ctx = term_ctx_alloc(srv->mode, cfg, err, err_size);
    if (ctx == NULL) {
        return -1;
    }
    ctx->server = srv;
    ctx->owns_server = 0;
    ctx->is_socket = 1;
    ops = (srv->mode == IBMI_TERM_TCP_TN5250) ? &term_tn5250_ops
                                              : &term_ndjson_ops;
    ibmi_dsp_session_set_terminal(session, ops, ctx);
    return 0;
}

static int term_attach_tcp_owned(IbmiDspSession *session, IbmiTermMode mode,
                                 const char *bind_host, uint16_t port,
                                 const IbmiTermConfig *cfg,
                                 char *err, size_t err_size)
{
    IbmiTermServer *srv;
    IbmiTermCtx *ctx;
    const IbmiTerminalOps *ops;
    if (session == NULL) {
        return term_error(err, err_size, "terminal: invalid session");
    }
    srv = (IbmiTermServer *)calloc(1, sizeof(*srv));
    if (srv == NULL) {
        return term_error(err, err_size, "terminal: out of memory");
    }
    if (ibmi_term_server_open(srv, mode, bind_host, port, err, err_size) != 0) {
        free(srv);
        return -1;
    }
    ctx = term_ctx_alloc(mode, cfg, err, err_size);
    if (ctx == NULL) {
        ibmi_term_server_close(srv);
        free(srv);
        return -1;
    }
    ctx->server = srv;
    ctx->owns_server = 1;
    ctx->is_socket = 1;
    ops = (mode == IBMI_TERM_TCP_TN5250) ? &term_tn5250_ops : &term_ndjson_ops;
    ibmi_dsp_session_set_terminal(session, ops, ctx);
    return 0;
}

int ibmi_term_attach_tcp_ndjson(IbmiDspSession *session,
                                const char *bind_host, uint16_t port,
                                const IbmiTermConfig *cfg,
                                char *err, size_t err_size)
{
    return term_attach_tcp_owned(session, IBMI_TERM_TCP_NDJSON,
                                 bind_host, port, cfg, err, err_size);
}

int ibmi_term_attach_tn5250(IbmiDspSession *session,
                            const char *bind_host, uint16_t port,
                            const IbmiTermConfig *cfg,
                            char *err, size_t err_size)
{
    return term_attach_tcp_owned(session, IBMI_TERM_TCP_TN5250,
                                 bind_host, port, cfg, err, err_size);
}

int ibmi_term_attach_ws_fd(IbmiDspSession *session, int fd,
                           const IbmiTermConfig *cfg,
                           char *err, size_t err_size)
{
    IbmiTermCtx *ctx;
    if (session == NULL || fd < 0) {
        return term_error(err, err_size, "websocket: invalid session or fd");
    }
    ctx = term_ctx_alloc(IBMI_TERM_WEBSOCKET, cfg, err, err_size);
    if (ctx == NULL) {
        return -1;
    }
    ctx->in_fd = fd;
    ctx->out_fd = fd;
    ctx->is_socket = 1;
    ibmi_dsp_session_set_terminal(session, &term_ndjson_ops, ctx);
    return 0;
}

/* ---- Self-Contained SHA-1 + Base64 + RFC 6455 WebSocket Framing ---- */

static uint32_t ws_rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static void ws_sha1_block(uint32_t h[5], const uint8_t block[64])
{
    uint32_t w[80];
    uint32_t a, b, c, d, e;
    unsigned i;

    for (i = 0; i < 16u; i++) {
        w[i] = ((uint32_t)block[i * 4u] << 24)
             | ((uint32_t)block[i * 4u + 1u] << 16)
             | ((uint32_t)block[i * 4u + 2u] << 8)
             | (uint32_t)block[i * 4u + 3u];
    }
    for (i = 16u; i < 80u; i++) {
        w[i] = ws_rotl32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
    }

    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    e = h[4];

    for (i = 0; i < 80u; i++) {
        uint32_t f, k, temp;
        if (i < 20u) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40u) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60u) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        temp = ws_rotl32(a, 5u) + f + e + k + w[i];
        e = d;
        d = c;
        c = ws_rotl32(b, 30u);
        b = a;
        a = temp;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

static void ws_sha1(const uint8_t *data, size_t len, uint8_t digest[20])
{
    uint32_t h[5] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
    };
    uint8_t tail[128];
    size_t full = len & ~(size_t)63u;
    size_t rem = len - full;
    size_t pad_len;
    uint64_t bit_len = (uint64_t)len * 8u;
    size_t off;
    unsigned i;

    for (off = 0; off < full; off += 64u) {
        ws_sha1_block(h, data + off);
    }
    memset(tail, 0, sizeof(tail));
    if (rem > 0) {
        memcpy(tail, data + full, rem);
    }
    tail[rem] = 0x80u;
    pad_len = (rem < 56u) ? 64u : 128u;
    for (i = 0; i < 8u; i++) {
        tail[pad_len - 8u + i] = (uint8_t)((bit_len >> (56u - i * 8u)) & 0xFFu);
    }
    ws_sha1_block(h, tail);
    if (pad_len == 128u) {
        ws_sha1_block(h, tail + 64u);
    }
    for (i = 0; i < 5u; i++) {
        digest[i * 4u]      = (uint8_t)((h[i] >> 24) & 0xFFu);
        digest[i * 4u + 1u] = (uint8_t)((h[i] >> 16) & 0xFFu);
        digest[i * 4u + 2u] = (uint8_t)((h[i] >> 8) & 0xFFu);
        digest[i * 4u + 3u] = (uint8_t)(h[i] & 0xFFu);
    }
}

static void ws_base64_encode(const uint8_t *src, size_t len, char *out)
{
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i < len) {
        uint32_t v0 = src[i++];
        int have1 = (i < len);
        uint32_t v1 = have1 ? src[i++] : 0u;
        int have2 = (i < len);
        uint32_t v2 = have2 ? src[i++] : 0u;
        uint32_t triple = (v0 << 16) | (v1 << 8) | v2;
        out[o++] = b64[(triple >> 18) & 0x3Fu];
        out[o++] = b64[(triple >> 12) & 0x3Fu];
        out[o++] = have1 ? b64[(triple >> 6) & 0x3Fu] : '=';
        out[o++] = have2 ? b64[triple & 0x3Fu] : '=';
    }
    out[o] = '\0';
}

int ibmi_term_ws_accept_key(const char *client_key,
                            char *out, size_t out_cap)
{
    static const char ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    char combined[256];
    uint8_t digest[20];
    size_t klen;

    if (client_key == NULL || out == NULL || out_cap < 29u) {
        return -1;
    }
    while (*client_key == ' ' || *client_key == '\t') {
        client_key++;
    }
    klen = strlen(client_key);
    while (klen > 0 && (client_key[klen - 1u] == ' '
                        || client_key[klen - 1u] == '\t'
                        || client_key[klen - 1u] == '\r'
                        || client_key[klen - 1u] == '\n')) {
        klen--;
    }
    if (klen == 0 || klen + sizeof(ws_guid) >= sizeof(combined)) {
        return -1;
    }
    memcpy(combined, client_key, klen);
    memcpy(combined + klen, ws_guid, sizeof(ws_guid) - 1u);
    ws_sha1((const uint8_t *)combined, klen + (sizeof(ws_guid) - 1u), digest);
    ws_base64_encode(digest, sizeof(digest), out);
    return 0;
}

static int ws_read_exact(int fd, uint8_t *buf, size_t len,
                         char *err, size_t err_size)
{
    size_t got = 0;
    while (got < len) {
        struct pollfd pfd;
        int prc;
        ssize_t n;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        prc = poll(&pfd, 1, 300000);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return term_error(err, err_size, "websocket poll failed: %s",
                              strerror(errno));
        }
        if (prc == 0) {
            return term_error(err, err_size, "websocket read idle timeout");
        }
        n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return term_error(err, err_size, "websocket read failed: %s",
                              strerror(errno));
        }
        if (n == 0) {
            return (got == 0) ? 1
                              : term_error(err, err_size,
                                           "websocket: truncated frame");
        }
        got += (size_t)n;
    }
    return 0;
}

static int ws_write_frame(int fd, uint8_t opcode, const void *payload,
                          size_t len, char *err, size_t err_size)
{
    uint8_t hdr[10];
    size_t hlen = 0;

    if (fd < 0) {
        return term_error(err, err_size, "websocket: invalid fd");
    }
    hdr[hlen++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len < 126u) {
        hdr[hlen++] = (uint8_t)len;
    } else if (len <= 0xFFFFu) {
        hdr[hlen++] = 126u;
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[hlen++] = (uint8_t)(len & 0xFFu);
    } else {
        uint64_t l64 = (uint64_t)len;
        unsigned i;
        hdr[hlen++] = 127u;
        for (i = 0; i < 8u; i++) {
            hdr[hlen++] = (uint8_t)((l64 >> (56u - i * 8u)) & 0xFFu);
        }
    }
    if (term_write_all(fd, hdr, hlen, 1, err, err_size) != 0) {
        return -1;
    }
    if (len > 0 && payload != NULL) {
        if (term_write_all(fd, payload, len, 1, err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

int ibmi_term_ws_write_text(int fd, const char *text, size_t len,
                            char *err, size_t err_size)
{
    return ws_write_frame(fd, 0x01u, text, len, err, err_size);
}

int ibmi_term_ws_read_text(int fd, char *out, size_t out_cap,
                           size_t *out_len, char *err, size_t err_size)
{
    size_t total = 0;
    int in_message = 0;

    if (fd < 0 || out == NULL || out_cap == 0) {
        return term_error(err, err_size, "websocket: invalid read args");
    }
    for (;;) {
        uint8_t hdr[2];
        uint8_t fin, opcode, masked;
        uint64_t plen;
        uint8_t mask_key[4] = {0, 0, 0, 0};
        int rrc;

        rrc = ws_read_exact(fd, hdr, 2u, err, err_size);
        if (rrc != 0) {
            return rrc;
        }
        fin = (uint8_t)((hdr[0] & 0x80u) != 0);
        opcode = (uint8_t)(hdr[0] & 0x0Fu);
        masked = (uint8_t)((hdr[1] & 0x80u) != 0);
        plen = (uint64_t)(hdr[1] & 0x7Fu);

        if (plen == 126u) {
            uint8_t ext[2];
            rrc = ws_read_exact(fd, ext, 2u, err, err_size);
            if (rrc != 0) {
                return rrc < 0 ? -1 : term_error(err, err_size,
                                                 "websocket: truncated len16");
            }
            plen = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
        } else if (plen == 127u) {
            uint8_t ext[8];
            unsigned i;
            rrc = ws_read_exact(fd, ext, 8u, err, err_size);
            if (rrc != 0) {
                return rrc < 0 ? -1 : term_error(err, err_size,
                                                 "websocket: truncated len64");
            }
            if ((ext[0] & 0x80u) != 0) {
                return term_error(err, err_size, "websocket: invalid len64");
            }
            plen = 0;
            for (i = 0; i < 8u; i++) {
                plen = (plen << 8) | (uint64_t)ext[i];
            }
        }
        if (masked) {
            rrc = ws_read_exact(fd, mask_key, 4u, err, err_size);
            if (rrc != 0) {
                return rrc < 0 ? -1 : term_error(err, err_size,
                                                 "websocket: truncated mask");
            }
        }

        /* Control frames (Close=0x8, Ping=0x9, Pong=0xA) */
        if ((opcode & 0x08u) != 0) {
            uint8_t ctrl[125];
            size_t clen = (size_t)plen;
            size_t i;
            if (!fin || plen > sizeof(ctrl)) {
                return term_error(err, err_size,
                                  "websocket: invalid control frame");
            }
            if (clen > 0) {
                rrc = ws_read_exact(fd, ctrl, clen, err, err_size);
                if (rrc != 0) {
                    return rrc < 0 ? -1
                                   : term_error(err, err_size,
                                                "websocket: truncated ctrl");
                }
                if (masked) {
                    for (i = 0; i < clen; i++) {
                        ctrl[i] ^= mask_key[i & 3u];
                    }
                }
            }
            if (opcode == 0x08u) {
                char cerr[32];
                (void)ws_write_frame(fd, 0x08u, NULL, 0, cerr, sizeof(cerr));
                out[0] = '\0';
                if (out_len != NULL) {
                    *out_len = 0;
                }
                return 1;
            }
            if (opcode == 0x09u) {
                if (ws_write_frame(fd, 0x0Au, ctrl, clen, err, err_size) != 0) {
                    return -1;
                }
            }
            continue;
        }

        if (opcode == 0x01u) {
            if (in_message) {
                return term_error(err, err_size,
                                  "websocket: unexpected new text frame");
            }
            in_message = 1;
        } else if (opcode == 0x00u) {
            if (!in_message) {
                return term_error(err, err_size,
                                  "websocket: unexpected continuation frame");
            }
        } else {
            return term_error(err, err_size,
                              "websocket: unsupported opcode 0x%02X",
                              (unsigned)opcode);
        }

        if (plen >= out_cap - total) {
            return term_error(err, err_size,
                              "websocket: message exceeds %zu-byte buffer",
                              out_cap);
        }
        if (plen > 0) {
            size_t chunk = (size_t)plen;
            size_t i;
            rrc = ws_read_exact(fd, (uint8_t *)(out + total), chunk,
                                err, err_size);
            if (rrc != 0) {
                return rrc < 0 ? -1
                               : term_error(err, err_size,
                                            "websocket: truncated payload");
            }
            if (masked) {
                for (i = 0; i < chunk; i++) {
                    out[total + i] = (char)((uint8_t)out[total + i]
                                            ^ mask_key[i & 3u]);
                }
            }
            total += chunk;
        }
        if (fin) {
            out[total] = '\0';
            if (out_len != NULL) {
                *out_len = total;
            }
            return 0;
        }
    }
}
