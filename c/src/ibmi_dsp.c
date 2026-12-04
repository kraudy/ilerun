/* Scripted 5250 workstation for DSPF record formats.
 *
 * One session owns one contiguous record-buffer block (all record formats)
 * and one contiguous subfile array per SFL format.  READC, WRITE, UPDATE,
 * EXFMT and the screen renderer allocate nothing after session creation.
 * EXFMT writes then completes input; EXFMT of a subfile control format
 * starts a new READC cycle.
 */
#include "ibmi_dsp.h"

#include "ebcdic_tables.h"

#include <ctype.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef struct {
    IbmiDspScript *script;
    size_t *cursor;
    size_t local_cursor;
} IbmiScriptTermCtx;

struct IbmiDspSession {
    const IbmiDspFile *file;
    uint8_t *buffers;
    size_t buffers_size;
    int32_t format_offset[IBMI_DSP_MAX_FORMATS];
    uint8_t *subfile[IBMI_DSP_MAX_FORMATS];
    uint8_t *changed[IBMI_DSP_MAX_FORMATS];
    uint8_t *written[IBMI_DSP_MAX_FORMATS];
    uint16_t subfile_size[IBMI_DSP_MAX_FORMATS];
    uint16_t next_rrn[IBMI_DSP_MAX_FORMATS];
    uint16_t readc_pos[IBMI_DSP_MAX_FORMATS];
    uint16_t current_rrn[IBMI_DSP_MAX_FORMATS];
    uint16_t page_top_rrn[IBMI_DSP_MAX_FORMATS];
    uint8_t sflnxtchg_pending[IBMI_DSP_MAX_FORMATS];
    int16_t sfl_index[IBMI_DSP_MAX_FORMATS];
    int16_t sfl_control[IBMI_DSP_MAX_FORMATS];
    uint8_t indicators[IBMI_DSP_MAX_INDICATORS + 1];
    uint8_t aid;
    uint8_t response_indicator;
    char screen[IBMI_DSP_SCREEN_ROWS * IBMI_DSP_SCREEN_COLS];
    const IbmiTerminalOps *term_ops;
    void *term_ctx;
    IbmiScriptTermCtx script_term;
};

static _Atomic uint64_t dsp_allocations;

static int dsp_copy_name(char *dst, size_t cap, const char *src);
static int dsp_parse_uint(const char *text, unsigned *out);
static int dsp_apply_check(const IbmiDspSession *session,
                           const IbmiDspFormat *format, int16_t field_index,
                           char *err, size_t err_size);

static void *dsp_alloc(size_t size)
{
    void *p = malloc(size);
    if (p != NULL) {
        (void)atomic_fetch_add_explicit(&dsp_allocations, 1u,
                                        memory_order_relaxed);
    }
    return p;
}

static void *dsp_calloc(size_t count, size_t size)
{
    void *p = calloc(count, size);
    if (p != NULL) {
        (void)atomic_fetch_add_explicit(&dsp_allocations, 1u,
                                        memory_order_relaxed);
    }
    return p;
}

uint64_t ibmi_dsp_allocation_count(void)
{
    return atomic_load_explicit(&dsp_allocations, memory_order_relaxed);
}

void ibmi_dsp_allocation_reset(void)
{
    atomic_store_explicit(&dsp_allocations, 0u, memory_order_relaxed);
}

static int dsp_find_format_index(const IbmiDspFile *file, const char *name)
{
    size_t i;
    if (file == NULL || name == NULL) {
        return -1;
    }
    for (i = 0; i < file->format_count; i++) {
        if (strcasecmp(file->formats[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int dsp_find_field_index(const IbmiDspFormat *format, const char *name)
{
    size_t i;
    if (format == NULL || name == NULL) {
        return -1;
    }
    for (i = 0; i < format->field_count; i++) {
        if (strcasecmp(format->fields[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int dsp_error(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err_size != 0) {
        va_start(ap, fmt);
        (void)vsnprintf(err, err_size, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static int dsp_condition_true(const IbmiDspSession *session,
                              const IbmiDspCondition *condition)
{
    size_t i;
    if (condition == NULL || condition->count == 0) {
        return 1;
    }
    for (i = 0; i < condition->count; i++) {
        int on = ibmi_dsp_indicator(session, condition->indicators[i].number);
        if (condition->indicators[i].negated ? on : !on) {
            return 0;
        }
    }
    return 1;
}

static int dsp_effect_on(const IbmiDspSession *session,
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
        const IbmiDspEffect *effect = &format->effects[i];
        if (effect->kind != kind) {
            continue;
        }
        if (field_index >= 0 && effect->field_index != field_index
                && effect->field_index != -1) {
            continue;
        }
        if (field_index < 0 && effect->field_index >= 0
                && kind != IBMI_DSP_EFFECT_CHANGE
                && kind != IBMI_DSP_EFFECT_CHECK
                && kind != IBMI_DSP_EFFECT_MAPVAL
                && kind != IBMI_DSP_EFFECT_DSPATR_ND) {
            continue;
        }
        seen = 1;
        if (dsp_condition_true(session, &effect->condition)) {
            on = 1;
        }
    }
    return seen ? on : absent;
}

static int dsp_check_token_supported(const char *token)
{
    return strcasecmp(token, "LC") == 0
        || strcasecmp(token, "ME") == 0;
}

/* Every active CHECK effect on the field is evaluated. LC is implemented;
 * any other active code is a named error. Inactive conditioned CHECKs are
 * ignored. */
static int dsp_apply_check(const IbmiDspSession *session,
                           const IbmiDspFormat *format, int16_t field_index,
                           char *err, size_t err_size)
{
    size_t i;
    if (format == NULL) {
        return 0;
    }
    for (i = 0; i < format->effect_count; i++) {
        const IbmiDspEffect *effect = &format->effects[i];
        const char *p;
        if (effect->kind != IBMI_DSP_EFFECT_CHECK) {
            continue;
        }
        if (effect->field_index != field_index
                && effect->field_index != -1) {
            continue;
        }
        if (!dsp_condition_true(session, &effect->condition)) {
            continue;
        }
        p = effect->value;
        while (*p != '\0') {
            char token[32];
            size_t n = 0;
            while (*p == ' ' || *p == '\t' || *p == ',') {
                p++;
            }
            if (*p == '\0') {
                break;
            }
            while (*p != '\0' && *p != ' ' && *p != '\t' && *p != ',') {
                if (n + 1 < sizeof(token)) {
                    token[n++] = *p;
                }
                p++;
            }
            token[n] = '\0';
            if (n == 0) {
                continue;
            }
            if (!dsp_check_token_supported(token)) {
                return dsp_error(err, err_size,
                                 "unsupported keyword effect CHECK(%s)",
                                 token);
            }
        }
    }
    return 0;
}

static const IbmiDspCommandKey *dsp_active_key(const IbmiDspSession *session,
                                               const IbmiDspCommandKey *keys,
                                               size_t count, uint8_t aid)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (keys[i].aid == aid
                && dsp_condition_true(session, &keys[i].condition)) {
            return &keys[i];
        }
    }
    return NULL;
}

/* Current format keys first, then file-level keys. Other record formats
 * are out of scope. Conditioned-off keys are ignored so a file-level key
 * can apply when the format-level descriptor is inactive. */
static const IbmiDspCommandKey *dsp_find_command_key(
        const IbmiDspSession *session, const IbmiDspFormat *format,
        uint8_t aid)
{
    const IbmiDspCommandKey *key;
    if (format != NULL) {
        key = dsp_active_key(session, format->keys, format->key_count, aid);
        if (key != NULL) {
            return key;
        }
    }
    if (session != NULL && session->file != NULL) {
        return dsp_active_key(session, session->file->keys,
                              session->file->key_count, aid);
    }
    return NULL;
}

static int dsp_ebcdic(char c, uint8_t *out)
{
    unsigned value = (unsigned char)c;
    unsigned i;
    /* C0/DEL are in CP037 but dsp_ascii blanks them; reject on input. */
    if (value < 0x20 || value == 0x7f) {
        return -1;
    }
    for (i = 0; i < 256; i++) {
        if (ibmi_cp037[i] == value) {
            *out = (uint8_t)i;
            return 0;
        }
    }
    return -1;
}

static char dsp_ascii(uint8_t b)
{
    uint32_t cp = ibmi_cp037[b];
    if (cp >= 0x20 && cp <= 0x7e) {
        return (char)cp;
    }
    return ' ';
}

static int dsp_set_bytes(uint8_t *dst, size_t cap, const char *text,
                         int left_justify, char *err, size_t err_size)
{
    size_t len = strlen(text);
    size_t i;
    if (len > cap) {
        return dsp_error(err, err_size,
                         "input longer than field (%zu > %zu)", len, cap);
    }
    memset(dst, 0x40, cap);
    for (i = 0; i < len; i++) {
        uint8_t ebcdic;
        if (dsp_ebcdic(text[i], &ebcdic) != 0) {
            return dsp_error(err, err_size,
                             "unsupported character in field value");
        }
        if (left_justify) {
            dst[i] = ebcdic;
        } else {
            dst[cap - len + i] = ebcdic;
        }
    }
    return 0;
}

static int dsp_set_numeric(uint8_t *dst, size_t cap, const char *text,
                           unsigned decimals, char *err, size_t err_size)
{
    const char *p = text;
    char digits[64];
    size_t used = 0;
    size_t i;
    int negative = 0;
    int seen_point = 0;
    unsigned fraction = 0;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '-' || *p == '+') {
        negative = *p == '-';
        p++;
    }
    while (*p != '\0') {
        if (*p == ',' || *p == ' ') {
            p++;
            continue;
        }
        if (*p == '.') {
            if (seen_point) {
                return dsp_error(err, err_size, "invalid numeric value %s",
                                 text);
            }
            seen_point = 1;
            p++;
            continue;
        }
        if (*p < '0' || *p > '9') {
            return dsp_error(err, err_size, "invalid numeric value %s", text);
        }
        if (seen_point) {
            fraction++;
        }
        if (used + 1 >= sizeof(digits)) {
            return dsp_error(err, err_size, "numeric value is too long");
        }
        digits[used++] = *p++;
    }
    if (used == 0) {
        memset(dst, 0xF0, cap);
        return 0;
    }
    if (fraction > decimals) {
        return dsp_error(err, err_size,
                         "numeric value %s has more than %u decimals",
                         text, decimals);
    }
    while (fraction < decimals) {
        if (used + 1 >= sizeof(digits)) {
            return dsp_error(err, err_size, "numeric value is too long");
        }
        digits[used++] = '0';
        fraction++;
    }
    if (used > cap) {
        return dsp_error(err, err_size,
                         "numeric value %s does not fit %zu digits", text,
                         cap);
    }
    memset(dst, 0xF0, cap);
    for (i = 0; i < used; i++) {
        dst[cap - used + i] = (uint8_t)(0xF0 | (digits[i] - '0'));
    }
    if (negative && cap != 0) {
        dst[cap - 1] = (uint8_t)(0xD0 | (dst[cap - 1] & 0x0F));
    }
    return 0;
}

static void dsp_field_text(const uint8_t *src, const IbmiDspField *field,
                           char *out, size_t out_size)
{
    size_t i, used = 0;
    if (out_size == 0) {
        return;
    }
    if (field->buffer_type == 'S') {
        char digits[64];
        size_t count = field->buffer_length;
        if (count > sizeof(digits)) {
            count = sizeof(digits);
        }
        for (i = 0; i < count; i++) {
            digits[i] = (char)('0' + (src[i] & 0x0F));
        }
        digits[count] = '\0';
        while (count > 1 && digits[0] == '0' && count > (size_t)field->decimals + 1) {
            memmove(digits, digits + 1, count);
            count--;
        }
        if (field->decimals != 0 && count > field->decimals) {
            size_t whole = count - field->decimals;
            for (i = 0; i < whole && used + 1 < out_size; i++) {
                out[used++] = digits[i];
            }
            if (used + 1 < out_size) {
                out[used++] = '.';
            }
            for (i = whole; i < count && used + 1 < out_size; i++) {
                out[used++] = digits[i];
            }
        } else {
            for (i = 0; i < count && used + 1 < out_size; i++) {
                out[used++] = digits[i];
            }
        }
        out[used] = '\0';
        return;
    }
    for (i = 0; i < field->buffer_length && used + 1 < out_size; i++) {
        out[used++] = dsp_ascii(src[i]);
    }
    while (used != 0 && out[used - 1] == ' ') {
        used--;
    }
    out[used] = '\0';
}

static int dsp_numeric_commas(const IbmiDspField *field)
{
    const char *code = field->edit_code;
    if (code[0] == 'Z' || code[0] == 'z') {
        return 0;
    }
    if (code[0] == '2' || code[0] == '4' || code[0] == 'B'
            || code[0] == 'b' || code[0] == 'D' || code[0] == 'd'
            || code[0] == 'K' || code[0] == 'k' || code[0] == 'M'
            || code[0] == 'm') {
        return 1;
    }
    return code[0] == '\0' && field->decimals != 0;
}

/* Display text for a numeric field: leading zeros are blanked, comma
 * grouping follows the edit code, and the sign position is a leading
 * blank.  The caller right-justifies it in field->length positions. */
static void dsp_numeric_display_text(const uint8_t *src,
                                     const IbmiDspField *field,
                                     char *out, size_t out_size)
{
    char digits[64];
    char body[96];
    size_t count = field->buffer_length;
    size_t used = 0, body_used = 0;
    size_t i;
    int zero = 1;
    int commas = dsp_numeric_commas(field);
    if (out_size == 0) {
        return;
    }
    out[0] = '\0';
    if (count >= sizeof(digits)) {
        count = sizeof(digits) - 1;
    }
    for (i = 0; i < count; i++) {
        digits[i] = (char)('0' + (src[i] & 0x0F));
        if (digits[i] != '0') {
            zero = 0;
        }
    }
    digits[count] = '\0';
    if (zero) {
        /* Native screens blank a zero numeric value even in an input
         * field (ORD101 DSQTYLIV) and with EDTCDE(Z) (OPT01). */
        return;
    }
    while (count > 1 && digits[0] == '0'
            && count > (size_t)field->decimals + 1) {
        memmove(digits, digits + 1, count);
        count--;
    }
    for (i = 0; i < count && body_used + 1 < sizeof(body); i++) {
        size_t remaining = count - i;
        if (field->decimals != 0 && remaining == (size_t)field->decimals) {
            body[body_used++] = '.';
        }
        if (commas && field->decimals != 0
                && remaining > (size_t)field->decimals
                && i != 0
                && (remaining - field->decimals) % 3 == 0) {
            body[body_used++] = ',';
        } else if (commas && field->decimals == 0
                   && remaining > 1 && i != 0 && remaining % 3 == 0) {
            body[body_used++] = ',';
        }
        body[body_used++] = digits[i];
    }
    body[body_used] = '\0';
    for (i = 0; body[i] != '\0' && used + 1 < out_size; i++) {
        out[used++] = body[i];
    }
    out[used] = '\0';
}

static int dsp_entry_visible(const IbmiDspSession *session,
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

static void dsp_screen_clear(IbmiDspSession *session)
{
    memset(session->screen, ' ', sizeof(session->screen));
}

static void dsp_screen_fill(IbmiDspSession *session, unsigned row,
                            unsigned col, size_t length, char fill)
{
    size_t i;
    if (row == 0 || col == 0 || row > IBMI_DSP_SCREEN_ROWS
            || col > IBMI_DSP_SCREEN_COLS) {
        return;
    }
    for (i = 0; i < length && col + i <= IBMI_DSP_SCREEN_COLS; i++) {
        session->screen[(row - 1) * IBMI_DSP_SCREEN_COLS + (col - 1) + i] =
                fill;
    }
}

static void dsp_screen_text(IbmiDspSession *session, unsigned row,
                            unsigned col, const char *text)
{
    size_t i;
    if (row == 0 || col == 0 || row > IBMI_DSP_SCREEN_ROWS
            || col > IBMI_DSP_SCREEN_COLS) {
        return;
    }
    for (i = 0; text[i] != '\0' && col + i <= IBMI_DSP_SCREEN_COLS; i++) {
        session->screen[(row - 1) * IBMI_DSP_SCREEN_COLS + (col - 1) + i] =
                text[i];
    }
}

static int dsp_mapval_token(const char **cursor, char *out, size_t out_cap,
                            int *quoted_out)
{
    const char *p = *cursor;
    size_t used = 0;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '\'') {
        p++;
        while (*p != '\0') {
            if (*p == '\'') {
                if (p[1] == '\'') {
                    if (used + 1 < out_cap) {
                        out[used++] = '\'';
                    }
                    p += 2;
                    continue;
                }
                p++;
                out[used] = '\0';
                *cursor = p;
                if (quoted_out != NULL) {
                    *quoted_out = 1;
                }
                return 0;
            }
            if (used + 1 < out_cap) {
                out[used++] = *p;
            }
            p++;
        }
        return -1;
    }
    while (*p != '\0' && !isspace((unsigned char)*p) && *p != ')') {
        if (used + 1 < out_cap) {
            out[used++] = *p;
        }
        p++;
    }
    if (used == 0) {
        return -1;
    }
    out[used] = '\0';
    *cursor = p;
    if (quoted_out != NULL) {
        *quoted_out = 0;
    }
    return 0;
}

static int dsp_mapval_next_pair(const char *arg, const char **cursor,
                                char *from, size_t from_cap,
                                char *to, size_t to_cap, int *to_blank)
{
    const char *p = *cursor;
    int from_q = 0;
    int to_q = 0;
    if (p == NULL) {
        return 0;
    }
    if (p == arg) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '(') {
            const char *q = p + 1;
            while (*q != '\0' && isspace((unsigned char)*q)) {
                q++;
            }
            if (*q == '(') {
                p = q;
            }
        }
    }
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p != '(') {
        *cursor = p;
        return 0;
    }
    p++;
    if (dsp_mapval_token(&p, from, from_cap, &from_q) != 0 || !from_q) {
        return 0;
    }
    if (dsp_mapval_token(&p, to, to_cap, &to_q) != 0) {
        return 0;
    }
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p != ')') {
        return 0;
    }
    p++;
    *to_blank = !to_q && (strcasecmp(to, "*BLANK") == 0
                          || strcasecmp(to, "*BLANKS") == 0);
    if (*to_blank) {
        to[0] = '\0';
    }
    *cursor = p;
    return 1;
}

static int dsp_mapval_text_equal(const IbmiDspField *field,
                                 const char *a, const char *b)
{
    size_t i;
    if (strcmp(a, b) == 0) {
        return 1;
    }
    if (field == NULL || field->buffer_type != 'L') {
        return 0;
    }
    for (i = 0; a[i] != '\0' && b[i] != '\0'; i++) {
        if (a[i] == b[i]) {
            continue;
        }
        if ((a[i] == '/' || a[i] == '-' || a[i] == '.' || a[i] == ',')
                && (b[i] == '/' || b[i] == '-' || b[i] == '.'
                    || b[i] == ',')) {
            continue;
        }
        return 0;
    }
    return a[i] == '\0' && b[i] == '\0';
}

static void dsp_apply_mapval_output(const IbmiDspSession *session,
                                    const IbmiDspFormat *format,
                                    const IbmiDspField *field,
                                    int16_t field_index,
                                    char *text, size_t text_cap)
{
    size_t i;
    for (i = 0; i < format->effect_count; i++) {
        const IbmiDspEffect *effect = &format->effects[i];
        const char *cursor;
        char from[IBMI_DSP_MAX_LITERAL + 1];
        char to[IBMI_DSP_MAX_LITERAL + 1];
        int to_blank = 0;
        if (effect->kind != IBMI_DSP_EFFECT_MAPVAL
                || effect->field_index != field_index
                || !dsp_condition_true(session, &effect->condition)) {
            continue;
        }
        cursor = effect->value;
        while (dsp_mapval_next_pair(effect->value, &cursor, from, sizeof(from),
                                    to, sizeof(to), &to_blank)) {
            if (dsp_mapval_text_equal(field, text, from)) {
                snprintf(text, text_cap, "%s", to);
                return;
            }
        }
    }
}

static const char *dsp_apply_mapval_input(const IbmiDspSession *session,
                                          const IbmiDspFormat *format,
                                          const IbmiDspField *field,
                                          int16_t field_index,
                                          const char *text,
                                          char *scratch, size_t scratch_cap)
{
    size_t i;
    int all_blank = 1;
    for (i = 0; text[i] != '\0'; i++) {
        if (text[i] != ' ') {
            all_blank = 0;
            break;
        }
    }
    for (i = 0; i < format->effect_count; i++) {
        const IbmiDspEffect *effect = &format->effects[i];
        const char *cursor;
        char from[IBMI_DSP_MAX_LITERAL + 1];
        char to[IBMI_DSP_MAX_LITERAL + 1];
        int to_blank = 0;
        if (effect->kind != IBMI_DSP_EFFECT_MAPVAL
                || effect->field_index != field_index
                || !dsp_condition_true(session, &effect->condition)) {
            continue;
        }
        cursor = effect->value;
        while (dsp_mapval_next_pair(effect->value, &cursor, from, sizeof(from),
                                    to, sizeof(to), &to_blank)) {
            if ((to_blank && all_blank)
                    || (!to_blank && dsp_mapval_text_equal(field, text, to))) {
                snprintf(scratch, scratch_cap, "%s", from);
                return scratch;
            }
        }
    }
    return text;
}

static void dsp_draw_entry(IbmiDspSession *session, const IbmiDspFormat *format,
                           const IbmiDspField *field, int16_t field_index,
                           const uint8_t *buffer)
{
    char text[IBMI_DSP_MAX_LITERAL + 1];
    if (field->row == 0 || field->col == 0) {
        return;
    }
    if (dsp_effect_on(session, format, IBMI_DSP_EFFECT_DSPATR_ND,
                      field_index, 0)) {
        return;
    }
    if (field->entry_kind == IBMI_DSP_ENTRY_LITERAL) {
        if (!dsp_entry_visible(session, field)) {
            return;
        }
        dsp_screen_text(session, field->row, field->col, field->text);
        return;
    }
    if (field->entry_kind == IBMI_DSP_ENTRY_SYSTEM) {
        if (!dsp_entry_visible(session, field)) {
            return;
        }
        return;
    }
    if (field->usage == IBMI_DSP_USAGE_HIDDEN) {
        return;
    }
    if (!dsp_entry_visible(session, field)) {
        return;
    }
    dsp_screen_fill(session, field->row, field->col, field->length, ' ');
    if (field->buffer_type == 'S') {
        size_t used;
        dsp_numeric_display_text(buffer + field->buffer_offset, field, text,
                                 sizeof(text));
        dsp_apply_mapval_output(session, format, field, field_index,
                                text, sizeof(text));
        used = strlen(text);
        if (used > field->length) {
            dsp_screen_text(session, field->row, field->col,
                            text + used - field->length);
        } else {
            dsp_screen_text(session, field->row,
                            (unsigned)(field->col + field->length - used),
                            text);
        }
        return;
    }
    dsp_field_text(buffer + field->buffer_offset, field, text, sizeof(text));
    dsp_apply_mapval_output(session, format, field, field_index,
                            text, sizeof(text));
    dsp_screen_text(session, field->row, field->col, text);
}

static void dsp_draw_format(IbmiDspSession *session, int format_index)
{
    const IbmiDspFormat *format = &session->file->formats[format_index];
    const uint8_t *buffer = session->buffers
            + session->format_offset[format_index];
    size_t i;
    for (i = 0; i < format->field_count; i++) {
        dsp_draw_entry(session, format, &format->fields[i], (int16_t)i,
                       buffer);
    }
}

static void dsp_draw_subfile(IbmiDspSession *session, int control_index)
{
    const IbmiDspFormat *control = &session->file->formats[control_index];
    int sfl_index = session->sfl_index[control_index];
    const IbmiDspFormat *sfl;
    uint16_t page;
    uint16_t first;
    uint16_t count;
    unsigned row_span = 1;
    unsigned min_row = 0, max_row = 0;
    size_t i;
    if (sfl_index < 0) {
        return;
    }
    sfl = &session->file->formats[sfl_index];
    if (!dsp_effect_on(session, control, IBMI_DSP_EFFECT_SFLDSP, -1, 0)) {
        return;
    }
    page = control->sflpag == 0 ? 1 : control->sflpag;
    first = session->page_top_rrn[sfl_index] != 0
            ? session->page_top_rrn[sfl_index] : 1;
    for (i = 0; i < control->field_count; i++) {
        const IbmiDspField *field = &control->fields[i];
        if (field->sflrcdnbr && field->buffer_offset >= 0
                && field->buffer_type == 'S') {
            const uint8_t *src = session->buffers
                    + session->format_offset[control_index]
                    + field->buffer_offset;
            unsigned value = 0;
            size_t k;
            for (k = 0; k < field->buffer_length; k++) {
                value = value * 10u + (unsigned)(src[k] & 0x0F);
            }
            if (value != 0) {
                first = (uint16_t)value;
            }
            break;
        }
    }
    session->page_top_rrn[sfl_index] = first;
    for (i = 0; i < sfl->field_count; i++) {
        const IbmiDspField *field = &sfl->fields[i];
        if (field->row == 0) {
            continue;
        }
        if (min_row == 0 || field->row < min_row) {
            min_row = field->row;
        }
        if (field->row > max_row) {
            max_row = field->row;
        }
    }
    if (max_row >= min_row && min_row != 0) {
        row_span = max_row - min_row + 1;
    }
    count = session->subfile_size[sfl_index];
    for (i = 0; i < page && first + i <= count; i++) {
        uint16_t rrn = (uint16_t)(first + i);
        const uint8_t *record = session->subfile[sfl_index]
                + (size_t)(rrn - 1) * sfl->buffer_length;
        size_t j;
        if (!session->written[sfl_index][rrn - 1]) {
            continue;
        }
        for (j = 0; j < sfl->field_count; j++) {
            const IbmiDspField *field = &sfl->fields[j];
            IbmiDspField placed = *field;
            if (field->row != 0) {
                placed.row = (uint16_t)(field->row
                                        + (rrn - first) * row_span);
            }
            dsp_draw_entry(session, sfl, &placed, (int16_t)j, record);
        }
    }
    if (dsp_effect_on(session, control, IBMI_DSP_EFFECT_SFLEND, -1, 0)
            && min_row != 0) {
        uint16_t last = 0;
        unsigned row = min_row + page * row_span;
        const char *text = "Bottom";
        size_t length;
        for (i = 0; i < count; i++) {
            if (session->written[sfl_index][i]) {
                last = (uint16_t)(i + 1);
            }
        }
        if (last > first + page - 1) {
            text = "More...";
        }
        if (row > IBMI_DSP_SCREEN_ROWS) {
            row = IBMI_DSP_SCREEN_ROWS;
        }
        length = strlen(text);
        if (length <= 79) {
            dsp_screen_text(session, row, (unsigned)(80 - length), text);
        }
    }
}

static int dsp_format_index_or_error(const IbmiDspFile *file,
                                     const char *name,
                                     char *err, size_t err_size)
{
    int index = dsp_find_format_index(file, name);
    if (index < 0) {
        dsp_error(err, err_size, "unknown record format %s", name);
    }
    return index;
}

static int dsp_field_index_or_error(const IbmiDspFormat *format,
                                    const char *name,
                                    char *err, size_t err_size)
{
    int index = dsp_find_field_index(format, name);
    if (index < 0) {
        dsp_error(err, err_size, "unknown field %s in format %s", name,
                  format->name);
    }
    return index;
}

IbmiDspSession *ibmi_dsp_session_create(const IbmiDspFile *file,
                                        char *err, size_t err_size)
{
    IbmiDspSession *session;
    size_t total = 0;
    size_t i;
    if (file == NULL) {
        dsp_error(err, err_size, "no display file");
        return NULL;
    }
    session = (IbmiDspSession *)dsp_calloc(1, sizeof(*session));
    if (session == NULL) {
        dsp_error(err, err_size, "out of memory");
        return NULL;
    }
    session->file = file;
    for (i = 0; i < file->format_count; i++) {
        total += file->formats[i].buffer_length;
    }
    if (total != 0) {
        session->buffers = (uint8_t *)dsp_alloc(total);
        if (session->buffers == NULL) {
            ibmi_dsp_session_destroy(session);
            dsp_error(err, err_size, "out of memory");
            return NULL;
        }
        memset(session->buffers, 0x40, total);
        session->buffers_size = total;
    }
    total = 0;
    for (i = 0; i < file->format_count; i++) {
        session->format_offset[i] = (int32_t)total;
        session->sfl_index[i] = -1;
        session->sfl_control[i] = -1;
        total += file->formats[i].buffer_length;
    }
    for (i = 0; i < file->format_count; i++) {
        const IbmiDspFormat *format = &file->formats[i];
        if (format->is_sfl) {
            int control = -1;
            uint16_t size = format->sflsiz;
            size_t j;
            for (j = 0; j < file->format_count; j++) {
                if (file->formats[j].is_sflctl
                        && strcasecmp(file->formats[j].sfl_name,
                                      format->name) == 0) {
                    control = (int)j;
                    size = file->formats[j].sflsiz;
                    break;
                }
            }
            if (control >= 0) {
                session->sfl_control[i] = (int16_t)control;
                session->sfl_index[control] = (int16_t)i;
            }
            if (size == 0) {
                size = 1;
            }
            session->subfile_size[i] = size;
            session->subfile[i] = (uint8_t *)dsp_alloc((size_t)size
                                                        * format->buffer_length);
            session->changed[i] = (uint8_t *)dsp_calloc(size, 1);
            session->written[i] = (uint8_t *)dsp_calloc(size, 1);
            if ((format->buffer_length != 0 && session->subfile[i] == NULL)
                    || session->changed[i] == NULL
                    || session->written[i] == NULL) {
                ibmi_dsp_session_destroy(session);
                dsp_error(err, err_size, "out of memory");
                return NULL;
            }
            if (format->buffer_length != 0) {
                memset(session->subfile[i], 0x40,
                       (size_t)size * format->buffer_length);
            }
            session->next_rrn[i] = 1;
            session->page_top_rrn[i] = 1;
        }
    }
    dsp_screen_clear(session);
    return session;
}

void ibmi_dsp_session_set_terminal(IbmiDspSession *session,
                                   const IbmiTerminalOps *ops, void *ctx)
{
    const IbmiTerminalOps *old_ops;
    void *old_ctx;
    if (session == NULL) {
        return;
    }
    if (session->term_ops == ops && session->term_ctx == ctx) {
        return;
    }
    old_ops = session->term_ops;
    old_ctx = session->term_ctx;
    session->term_ops = ops;
    session->term_ctx = ops != NULL ? ctx : NULL;
    if (old_ops != NULL && old_ops->destroy != NULL) {
        old_ops->destroy(old_ctx);
    }
}

void ibmi_dsp_session_destroy(IbmiDspSession *session)
{
    size_t i;
    if (session == NULL) {
        return;
    }
    ibmi_dsp_session_set_terminal(session, NULL, NULL);
    for (i = 0; i < IBMI_DSP_MAX_FORMATS; i++) {
        free(session->subfile[i]);
        free(session->changed[i]);
        free(session->written[i]);
    }
    free(session->buffers);
    free(session);
}

const uint8_t *ibmi_dsp_buffer(const IbmiDspSession *session,
                               const char *format)
{
    int index;
    if (session == NULL) {
        return NULL;
    }
    index = dsp_find_format_index(session->file, format);
    if (index < 0) {
        return NULL;
    }
    return session->buffers + session->format_offset[index];
}

size_t ibmi_dsp_buffer_length(const IbmiDspSession *session,
                              const char *format)
{
    int index;
    if (session == NULL) {
        return 0;
    }
    index = dsp_find_format_index(session->file, format);
    if (index < 0) {
        return 0;
    }
    return session->file->formats[index].buffer_length;
}

size_t ibmi_dsp_copy_input_buffer(const IbmiDspSession *session,
                                  const char *format, uint8_t *dst,
                                  size_t dst_cap)
{
    int index;
    const IbmiDspFormat *fmt;
    const uint8_t *src;
    size_t pos = 0;
    size_t i;
    if (session == NULL || format == NULL || dst == NULL || dst_cap == 0) {
        return 0;
    }
    index = dsp_find_format_index(session->file, format);
    if (index < 0) {
        return 0;
    }
    fmt = &session->file->formats[index];
    src = session->buffers + session->format_offset[index];
    if (fmt->is_sfl) {
        size_t n = fmt->buffer_length < dst_cap ? fmt->buffer_length : dst_cap;
        memcpy(dst, src, n);
        return n;
    }
    for (i = 0; i < fmt->field_count; i++) {
        const IbmiDspField *f = &fmt->fields[i];
        size_t copy_len;
        if (f->entry_kind != IBMI_DSP_ENTRY_FIELD || f->buffer_offset < 0
                || f->usage == IBMI_DSP_USAGE_OUTPUT) {
            continue;
        }
        if (pos >= dst_cap) {
            break;
        }
        copy_len = f->buffer_length;
        if (copy_len > dst_cap - pos) {
            copy_len = dst_cap - pos;
        }
        memcpy(dst + pos, src + f->buffer_offset, copy_len);
        pos += copy_len;
    }
    return pos;
}

size_t ibmi_dsp_option_indicators(const IbmiDspSession *session,
                                  const char *format, const uint8_t **out)
{
    int index;
    const IbmiDspFormat *fmt;
    if (out != NULL) {
        *out = NULL;
    }
    if (session == NULL || session->file == NULL || format == NULL) {
        return 0;
    }
    index = dsp_find_format_index(session->file, format);
    if (index < 0) {
        return 0;
    }
    fmt = &session->file->formats[index];
    if (out != NULL) {
        *out = fmt->option_inds;
    }
    return fmt->option_ind_count;
}

size_t ibmi_dsp_response_indicators(const IbmiDspSession *session,
                                    const char *format, const uint8_t **out)
{
    int index;
    const IbmiDspFormat *fmt;
    if (out != NULL) {
        *out = NULL;
    }
    if (session == NULL || session->file == NULL || format == NULL) {
        return 0;
    }
    index = dsp_find_format_index(session->file, format);
    if (index < 0) {
        return 0;
    }
    fmt = &session->file->formats[index];
    if (out != NULL) {
        *out = fmt->response_inds;
    }
    return fmt->response_ind_count;
}

int ibmi_dsp_indara(const IbmiDspSession *session)
{
    if (session == NULL || session->file == NULL) {
        return 0;
    }
    return session->file->indara != 0;
}

int ibmi_dsp_set_field(IbmiDspSession *session, const char *format,
                       const char *field_name, const char *text,
                       char *err, size_t err_size)
{
    int format_index, field_index;
    const IbmiDspFormat *fmt;
    const IbmiDspField *field;
    uint8_t *buffer;
    if (session == NULL) {
        return dsp_error(err, err_size, "no session");
    }
    format_index = dsp_format_index_or_error(session->file, format,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    fmt = &session->file->formats[format_index];
    field_index = dsp_field_index_or_error(fmt, field_name, err, err_size);
    if (field_index < 0) {
        return -1;
    }
    field = &fmt->fields[field_index];
    if (field->entry_kind != IBMI_DSP_ENTRY_FIELD) {
        return dsp_error(err, err_size, "%s is not a data field", field_name);
    }
    if (dsp_apply_check(session, fmt, (int16_t)field_index, err,
                        err_size) != 0) {
        return -1;
    }
    {
        char mapped[IBMI_DSP_MAX_LITERAL + 1];
        text = dsp_apply_mapval_input(session, fmt, field,
                                      (int16_t)field_index, text,
                                      mapped, sizeof(mapped));
        buffer = session->buffers + session->format_offset[format_index]
                + field->buffer_offset;
        if (field->buffer_type == 'S') {
            return dsp_set_numeric(buffer, field->buffer_length, text,
                                   field->decimals, err, err_size);
        }
        return dsp_set_bytes(buffer, field->buffer_length, text, 1,
                             err, err_size);
    }
}

int ibmi_dsp_get_field(const IbmiDspSession *session, const char *format,
                       const char *field_name, char *out, size_t out_size)
{
    int format_index, field_index;
    const IbmiDspFormat *fmt;
    const IbmiDspField *field;
    const uint8_t *buffer;
    if (session == NULL || out_size == 0) {
        return -1;
    }
    format_index = dsp_find_format_index(session->file, format);
    if (format_index < 0) {
        return -1;
    }
    fmt = &session->file->formats[format_index];
    field_index = dsp_find_field_index(fmt, field_name);
    if (field_index < 0) {
        return -1;
    }
    field = &fmt->fields[field_index];
    if (field->entry_kind != IBMI_DSP_ENTRY_FIELD) {
        return -1;
    }
    buffer = session->buffers + session->format_offset[format_index]
            + field->buffer_offset;
    dsp_field_text(buffer, field, out, out_size);
    return 0;
}

static void dsp_clear_subfile(IbmiDspSession *session, int sfl_index)
{
    const IbmiDspFormat *sfl = &session->file->formats[sfl_index];
    if (session->subfile[sfl_index] != NULL) {
        memset(session->subfile[sfl_index], 0x40,
               (size_t)session->subfile_size[sfl_index]
               * sfl->buffer_length);
    }
    if (session->changed[sfl_index] != NULL) {
        memset(session->changed[sfl_index], 0,
               session->subfile_size[sfl_index]);
    }
    if (session->written[sfl_index] != NULL) {
        memset(session->written[sfl_index], 0,
               session->subfile_size[sfl_index]);
    }
    session->next_rrn[sfl_index] = 1;
    session->readc_pos[sfl_index] = 0;
    session->current_rrn[sfl_index] = 0;
    session->page_top_rrn[sfl_index] = 1;
    session->sflnxtchg_pending[sfl_index] = 0;
}

static int dsp_output(IbmiDspSession *session, int format_index,
                      char *err, size_t err_size)
{
    const IbmiDspFormat *format = &session->file->formats[format_index];
    (void)err;
    (void)err_size;
    if (format->is_sflctl) {
        if (dsp_effect_on(session, format, IBMI_DSP_EFFECT_SFLCLR, -1, 0)) {
            int sfl_index = session->sfl_index[format_index];
            if (sfl_index >= 0) {
                dsp_clear_subfile(session, sfl_index);
            }
        }
        if (!format->overlay) {
            dsp_screen_clear(session);
        }
        if (dsp_effect_on(session, format, IBMI_DSP_EFFECT_SFLDSPCTL, -1, 1)) {
            dsp_draw_format(session, format_index);
        }
        dsp_draw_subfile(session, format_index);
        return 0;
    }
    if (!format->overlay) {
        dsp_screen_clear(session);
    }
    dsp_draw_format(session, format_index);
    (void)err;
    (void)err_size;
    return 0;
}

static void dsp_mark_sflnxtchg(IbmiDspSession *session, int format_index,
                               uint16_t rrn)
{
    const IbmiDspFormat *format = &session->file->formats[format_index];
    if (dsp_effect_on(session, format, IBMI_DSP_EFFECT_SFLNXTCHG, -1, 0)) {
        session->changed[format_index][rrn - 1] = 1;
        session->sflnxtchg_pending[format_index] = 1;
    }
}

/* CHANGE fires only for accepted operator edits: record-level CHANGE
 * (field_index < 0) if any I/B field was accepted; field-level CHANGE
 * only for that field. No edit → no CHANGE. Whether a field whose
 * value did not change still sets MDT is provisional (T158). */
static void dsp_fire_change_from_edits(IbmiDspSession *session,
                                       const IbmiDspFormat *format,
                                       const int16_t *fields, size_t n)
{
    size_t i, j;
    if (format == NULL || n == 0) {
        return;
    }
    for (i = 0; i < format->effect_count; i++) {
        const IbmiDspEffect *effect = &format->effects[i];
        int match = 0;
        if (effect->kind != IBMI_DSP_EFFECT_CHANGE) {
            continue;
        }
        if (!dsp_condition_true(session, &effect->condition)) {
            continue;
        }
        if (effect->field_index < 0) {
            match = 1;
        } else {
            for (j = 0; j < n; j++) {
                if (fields[j] == effect->field_index) {
                    match = 1;
                    break;
                }
            }
        }
        if (match && effect->response_indicator != 0) {
            session->indicators[effect->response_indicator] = 1;
        }
    }
}

/* IBM ILE RPG Reference, READC (Read Next Changed Record):
 * https://www.ibm.com/docs/en/i/7.5?topic=codes-readc-read-next-changed-record
 * An input operation (EXFMT or READ) to the subfile control-record
 * format starts a new input cycle; the next READC begins at the first
 * subfile record. Native confirmation of that cycle boundary is
 * provisional (T158). */
static void dsp_begin_input_cycle(IbmiDspSession *session, int format_index)
{
    const IbmiDspFormat *format;
    int sfl_index;
    if (session == NULL || format_index < 0) {
        return;
    }
    format = &session->file->formats[format_index];
    if (!format->is_sflctl) {
        return;
    }
    sfl_index = session->sfl_index[format_index];
    if (sfl_index >= 0) {
        session->readc_pos[sfl_index] = 0;
        session->sflnxtchg_pending[sfl_index] = 0;
    }
}

int ibmi_dsp_set_buffer(IbmiDspSession *session, const char *format,
                        const uint8_t *bytes, size_t length,
                        char *err, size_t err_size)
{
    int format_index;
    const IbmiDspFormat *fmt;
    if (session == NULL || format == NULL || bytes == NULL) {
        return dsp_error(err, err_size, "display buffer: missing argument");
    }
    format_index = dsp_format_index_or_error(session->file, format,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    fmt = &session->file->formats[format_index];
    if (length < fmt->buffer_length) {
        return dsp_error(err, err_size,
                         "display buffer for %s is %zu bytes, need %u",
                         format, length, (unsigned)fmt->buffer_length);
    }
    memcpy(session->buffers + session->format_offset[format_index], bytes,
           fmt->buffer_length);
    return 0;
}

int ibmi_dsp_write(IbmiDspSession *session, const char *format_name,
                   uint16_t rrn, char *err, size_t err_size)
{
    int format_index;
    const IbmiDspFormat *format;
    if (session == NULL) {
        return dsp_error(err, err_size, "no session");
    }
    format_index = dsp_format_index_or_error(session->file, format_name,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    format = &session->file->formats[format_index];
    if (format->is_sfl) {
        uint8_t *record;
        if (rrn == 0) {
            rrn = session->next_rrn[format_index];
        }
        if (rrn == 0 || rrn > session->subfile_size[format_index]) {
            return dsp_error(err, err_size,
                             "subfile %s RRN %u is outside 1..%u",
                             format_name, rrn,
                             session->subfile_size[format_index]);
        }
        record = session->subfile[format_index]
                + (size_t)(rrn - 1) * format->buffer_length;
        memcpy(record, session->buffers
               + session->format_offset[format_index],
               format->buffer_length);
        session->written[format_index][rrn - 1] = 1;
        dsp_mark_sflnxtchg(session, format_index, rrn);
        session->current_rrn[format_index] = rrn;
        if (rrn >= session->next_rrn[format_index]) {
            session->next_rrn[format_index] = (uint16_t)(rrn + 1);
        }
        return 0;
    }
    return dsp_output(session, format_index, err, err_size);
}

int ibmi_dsp_update(IbmiDspSession *session, const char *format_name,
                    uint16_t rrn, char *err, size_t err_size)
{
    int format_index;
    const IbmiDspFormat *format;
    uint8_t *record;
    if (session == NULL) {
        return dsp_error(err, err_size, "no session");
    }
    format_index = dsp_format_index_or_error(session->file, format_name,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    format = &session->file->formats[format_index];
    if (!format->is_sfl) {
        return dsp_error(err, err_size, "%s is not a subfile format",
                         format_name);
    }
    if (rrn == 0) {
        rrn = session->current_rrn[format_index];
    }
    if (rrn == 0 || rrn > session->subfile_size[format_index]) {
        return dsp_error(err, err_size, "subfile %s has no current RRN",
                         format_name);
    }
    record = session->subfile[format_index]
            + (size_t)(rrn - 1) * format->buffer_length;
    memcpy(record, session->buffers + session->format_offset[format_index],
           format->buffer_length);
    session->written[format_index][rrn - 1] = 1;
    dsp_mark_sflnxtchg(session, format_index, rrn);
    session->current_rrn[format_index] = rrn;
    return 0;
}

int ibmi_dsp_input(IbmiDspSession *session, const char *format_name,
                   uint16_t rrn, char *err, size_t err_size)
{
    int format_index;
    const IbmiDspFormat *format;
    int16_t edited[IBMI_DSP_MAX_FIELDS];
    size_t edit_count = 0;
    size_t i;
    if (session == NULL) {
        return dsp_error(err, err_size, "no session");
    }
    format_index = dsp_format_index_or_error(session->file, format_name,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    format = &session->file->formats[format_index];
    if (format->is_sfl) {
        uint8_t *record;
        const uint8_t *buffer;
        if (rrn == 0) {
            rrn = session->current_rrn[format_index];
        }
        if (rrn == 0 || rrn > session->subfile_size[format_index]) {
            return dsp_error(err, err_size,
                             "subfile %s RRN %u is outside 1..%u",
                             format_name, rrn,
                             session->subfile_size[format_index]);
        }
        if (!session->written[format_index][rrn - 1]) {
            return dsp_error(err, err_size,
                             "subfile %s RRN %u has not been written",
                             format_name, rrn);
        }
        record = session->subfile[format_index]
                + (size_t)(rrn - 1) * format->buffer_length;
        buffer = session->buffers + session->format_offset[format_index];
        for (i = 0; i < format->field_count; i++) {
            const IbmiDspField *field = &format->fields[i];
            if (field->entry_kind != IBMI_DSP_ENTRY_FIELD
                    || field->buffer_offset < 0) {
                continue;
            }
            if (field->usage != IBMI_DSP_USAGE_INPUT
                    && field->usage != IBMI_DSP_USAGE_BOTH) {
                continue;
            }
            memcpy(record + field->buffer_offset,
                   buffer + field->buffer_offset, field->buffer_length);
            if (edit_count < IBMI_DSP_MAX_FIELDS) {
                edited[edit_count++] = (int16_t)i;
            }
        }
        session->changed[format_index][rrn - 1] = 1;
        session->current_rrn[format_index] = rrn;
        dsp_fire_change_from_edits(session, format, edited, edit_count);
        return 0;
    }
    for (i = 0; i < format->field_count; i++) {
        const IbmiDspField *field = &format->fields[i];
        if (field->entry_kind != IBMI_DSP_ENTRY_FIELD
                || field->buffer_offset < 0) {
            continue;
        }
        if (field->usage != IBMI_DSP_USAGE_INPUT
                && field->usage != IBMI_DSP_USAGE_BOTH) {
            continue;
        }
        if (edit_count < IBMI_DSP_MAX_FIELDS) {
            edited[edit_count++] = (int16_t)i;
        }
    }
    dsp_fire_change_from_edits(session, format, edited, edit_count);
    return 0;
}

int ibmi_dsp_readc(IbmiDspSession *session, const char *format_name,
                   uint16_t *rrn, char *err, size_t err_size)
{
    int format_index;
    const IbmiDspFormat *format;
    uint16_t pos;
    if (session == NULL) {
        return dsp_error(err, err_size, "no session");
    }
    format_index = dsp_format_index_or_error(session->file, format_name,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    format = &session->file->formats[format_index];
    if (!format->is_sfl) {
        return dsp_error(err, err_size, "%s is not a subfile format",
                         format_name);
    }
    for (pos = (uint16_t)(session->readc_pos[format_index] + 1);
         pos <= session->subfile_size[format_index]; pos++) {
        if (session->changed[format_index][pos - 1]) {
            session->readc_pos[format_index] = pos;
            session->current_rrn[format_index] = pos;
            session->changed[format_index][pos - 1] = 0;
            memcpy(session->buffers
                   + session->format_offset[format_index],
                   session->subfile[format_index]
                   + (size_t)(pos - 1) * format->buffer_length,
                   format->buffer_length);
            if (rrn != NULL) {
                *rrn = pos;
            }
            return IBMI_DSP_OK;
        }
    }
    if (session->sflnxtchg_pending[format_index]) {
        session->readc_pos[format_index] = 0;
        session->sflnxtchg_pending[format_index] = 0;
    }
    return IBMI_DSP_EOF;
}

int ibmi_dsp_chain(IbmiDspSession *session, const char *format_name,
                   uint16_t rrn, char *err, size_t err_size)
{
    int format_index;
    const IbmiDspFormat *format;
    if (session == NULL) {
        return dsp_error(err, err_size, "no session");
    }
    format_index = dsp_format_index_or_error(session->file, format_name,
                                             err, err_size);
    if (format_index < 0) {
        return IBMI_DSP_ERROR;
    }
    format = &session->file->formats[format_index];
    if (!format->is_sfl) {
        return dsp_error(err, err_size, "%s is not a subfile format",
                         format_name);
    }
    if (rrn == 0 || rrn > session->subfile_size[format_index]
            || !session->written[format_index][rrn - 1]) {
        return IBMI_DSP_EOF;
    }
    session->current_rrn[format_index] = rrn;
    memcpy(session->buffers + session->format_offset[format_index],
           session->subfile[format_index]
           + (size_t)(rrn - 1) * format->buffer_length,
           format->buffer_length);
    return IBMI_DSP_OK;
}

uint16_t ibmi_dsp_lowest_rrn(const IbmiDspSession *session,
                             const char *format_name)
{
    int format_index;
    const IbmiDspFormat *format;
    int sfl_index;
    uint16_t i;
    if (session == NULL || format_name == NULL) {
        return 0;
    }
    format_index = dsp_find_format_index(session->file, format_name);
    if (format_index < 0) {
        return 0;
    }
    format = &session->file->formats[format_index];
    if (format->is_sflctl) {
        if (!dsp_effect_on(session, format, IBMI_DSP_EFFECT_SFLDSP, -1, 0)) {
            return 0;
        }
        sfl_index = session->sfl_index[format_index];
    } else if (format->is_sfl) {
        sfl_index = format_index;
    } else {
        return 0;
    }
    if (sfl_index < 0 || session->written[sfl_index] == NULL) {
        return 0;
    }
    for (i = 0; i < session->subfile_size[sfl_index]; i++) {
        if (session->written[sfl_index][i]) {
            return session->page_top_rrn[sfl_index] != 0
                   ? session->page_top_rrn[sfl_index] : 1u;
        }
    }
    return 0;
}

static const IbmiDspEffect *dsp_find_active_effect(
        const IbmiDspSession *session, const IbmiDspFormat *format,
        uint8_t kind)
{
    size_t i;
    if (format == NULL) {
        return NULL;
    }
    for (i = 0; i < format->effect_count; i++) {
        const IbmiDspEffect *effect = &format->effects[i];
        if (effect->kind == kind
                && dsp_condition_true(session, &effect->condition)) {
            return effect;
        }
    }
    return NULL;
}

static void dsp_apply_paging(IbmiDspSession *session, int format_index,
                             uint8_t aid)
{
    const IbmiDspFormat *format = &session->file->formats[format_index];
    uint8_t ekind = (aid == 0xF5u) ? IBMI_DSP_EFFECT_PAGEDOWN
                                   : IBMI_DSP_EFFECT_PAGEUP;
    const IbmiDspEffect *effect = dsp_find_active_effect(session, format, ekind);
    if (effect != NULL) {
        if (effect->response_indicator != 0) {
            session->response_indicator = effect->response_indicator;
            session->indicators[effect->response_indicator] = 1;
        }
        return;
    }
    if (format->is_sflctl) {
        int sfl_index = session->sfl_index[format_index];
        uint16_t page = format->sflpag == 0 ? 1u : format->sflpag;
        if (sfl_index >= 0 && session->written[sfl_index] != NULL) {
            uint16_t top = session->page_top_rrn[sfl_index] != 0
                           ? session->page_top_rrn[sfl_index] : 1u;
            uint16_t last = 0;
            uint16_t i;
            for (i = 0; i < session->subfile_size[sfl_index]; i++) {
                if (session->written[sfl_index][i]) {
                    last = (uint16_t)(i + 1u);
                }
            }
            if (aid == 0xF5u) {
                if (last > top && (uint32_t)top + page <= last) {
                    session->page_top_rrn[sfl_index] = (uint16_t)(top + page);
                    dsp_draw_subfile(session, format_index);
                }
            } else {
                uint16_t next_top = (top > page) ? (uint16_t)(top - page) : 1u;
                if (next_top != top) {
                    session->page_top_rrn[sfl_index] = next_top;
                    dsp_draw_subfile(session, format_index);
                }
            }
        }
    }
}

static int dsp_exfmt_lookup_aid(const char *aid_name,
                                const IbmiDspAidDesc **desc,
                                char *err, size_t err_size)
{
    *desc = ibmi_dsp_aid_lookup(aid_name == NULL ? "Enter" : aid_name);
    if (*desc == NULL) {
        return dsp_error(err, err_size, "unknown AID key %s",
                         aid_name == NULL ? "" : aid_name);
    }
    if ((*desc)->status != IBMI_DSP_PROVEN || (*desc)->aid == 0) {
        return dsp_error(err, err_size, "provisional AID %s", (*desc)->name);
    }
    return 0;
}

/* Read phase of EXFMT: start a new READC cycle, then set AID and the
 * active response indicator. CHANGE comes from accepted I/B edits only. */
static int dsp_exfmt_read(IbmiDspSession *session, int format_index,
                          const IbmiDspAidDesc *desc,
                          const int16_t *edited, size_t edit_count)
{
    const IbmiDspFormat *format = &session->file->formats[format_index];
    const IbmiDspCommandKey *key;
    uint8_t aid = desc->aid;
    dsp_begin_input_cycle(session, format_index);
    if (session->response_indicator != 0) {
        session->indicators[session->response_indicator] = 0;
        session->response_indicator = 0;
    }
    if (aid == 0xF5u || aid == 0xF4u) {
        dsp_apply_paging(session, format_index, aid);
        dsp_fire_change_from_edits(session, format, edited, edit_count);
        session->aid = aid;
        return 0;
    }
    key = dsp_find_command_key(session, format, aid);
    if (key != NULL && key->response_indicator != 0) {
        session->response_indicator = key->response_indicator;
        session->indicators[key->response_indicator] = 1;
    }
    if (key == NULL || key->kind != 'A') {
        dsp_fire_change_from_edits(session, format, edited, edit_count);
    }
    session->aid = aid;
    return 0;
}

int ibmi_dsp_exfmt(IbmiDspSession *session, const char *format_name,
                   const char *aid_name, char *err, size_t err_size)
{
    int format_index;
    const IbmiDspAidDesc *desc;
    if (session == NULL) {
        return dsp_error(err, err_size, "no session");
    }
    format_index = dsp_format_index_or_error(session->file, format_name,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    if (dsp_exfmt_lookup_aid(aid_name, &desc, err, err_size) != 0) {
        return -1;
    }
    if (dsp_output(session, format_index, err, err_size) != 0) {
        return -1;
    }
    return dsp_exfmt_read(session, format_index, desc, NULL, 0);
}

int ibmi_dsp_render(const IbmiDspSession *session, FILE *out)
{
    unsigned row;
    if (session == NULL || out == NULL) {
        return -1;
    }
    for (row = 0; row < IBMI_DSP_SCREEN_ROWS; row++) {
        if (fwrite(session->screen + (size_t)row * IBMI_DSP_SCREEN_COLS, 1,
                   IBMI_DSP_SCREEN_COLS, out) != IBMI_DSP_SCREEN_COLS
                || fputc('\n', out) == EOF) {
            return -1;
        }
    }
    return 0;
}

const char *ibmi_dsp_screen(const IbmiDspSession *session)
{
    return session == NULL ? NULL : session->screen;
}

uint8_t ibmi_dsp_aid(const IbmiDspSession *session)
{
    return session == NULL ? 0 : session->aid;
}

unsigned ibmi_dsp_response_indicator(const IbmiDspSession *session)
{
    return session == NULL ? 0 : session->response_indicator;
}

int ibmi_dsp_indicator(const IbmiDspSession *session, unsigned number)
{
    if (session == NULL || number == 0
            || number > IBMI_DSP_MAX_INDICATORS) {
        return 0;
    }
    return session->indicators[number] != 0;
}

void ibmi_dsp_set_indicator(IbmiDspSession *session, unsigned number, int on)
{
    if (session != NULL && number != 0
            && number <= IBMI_DSP_MAX_INDICATORS) {
        session->indicators[number] = (uint8_t)(on != 0);
    }
}

const char *ibmi_dsp_layout_status_name(uint8_t status)
{
    return status == IBMI_DSP_PROVEN ? "proven" : "provisional";
}

int ibmi_dsp_require_proven_layout(const IbmiDspFile *file,
                                   char *err, size_t err_size)
{
    if (file == NULL) {
        return dsp_error(err, err_size, "no display file");
    }
    if (file->layout_status != IBMI_DSP_PROVEN) {
        return dsp_error(err, err_size,
                         "provisional layout cannot be used as proven guest layout");
    }
    return 0;
}

unsigned ibmi_dsp_total_keys(const IbmiDspFile *file)
{
    unsigned total;
    size_t i;
    if (file == NULL) {
        return 0;
    }
    total = file->key_count;
    for (i = 0; i < file->format_count; i++) {
        total += file->formats[i].key_count;
    }
    return total;
}

int ibmi_dsp_aid_is_ca(const IbmiDspSession *session, const char *format,
                       uint8_t aid)
{
    int index;
    const IbmiDspFormat *fmt = NULL;
    const IbmiDspCommandKey *key;
    if (session == NULL || session->file == NULL || aid == 0) {
        return 0;
    }
    if (format != NULL && format[0] != '\0') {
        index = dsp_find_format_index(session->file, format);
        if (index >= 0) {
            fmt = &session->file->formats[index];
        }
    }
    key = dsp_find_command_key(session, fmt, aid);
    return key != NULL && key->kind == 'A';
}

typedef enum {
    DSP_OP_WRITE,
    DSP_OP_UPDATE,
    DSP_OP_INPUT,
    DSP_OP_EXFMT,
    DSP_OP_READC,
    DSP_OP_RENDER,
    DSP_OP_CLOSE
} DspScriptOp;

typedef struct {
    char name[IBMI_DSP_MAX_NAME];
    char value[IBMI_DSP_MAX_LITERAL];
} DspAssignment;

typedef struct {
    DspScriptOp op;
    char format[IBMI_DSP_MAX_NAME];
    char aid[16];
    uint16_t rrn;
    int has_rrn;
    char expect[IBMI_DSP_MAX_NAME];
    int has_expect;
    size_t assignment_count;
    DspAssignment assignments[IBMI_DSP_MAX_ASSIGNMENTS];
    unsigned line;
} DspScriptStep;

struct IbmiDspScript {
    DspScriptStep steps[IBMI_DSP_MAX_SCRIPT_STEPS];
    size_t count;
};

static int dsp_split_tokens(const char *line, char tokens[][IBMI_DSP_MAX_LITERAL],
                            size_t max_tokens, size_t *count)
{
    const char *p = line;
    *count = 0;
    while (*p != '\0') {
        char quote = 0;
        size_t used = 0;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0' || *p == '#') {
            break;
        }
        if (*count >= max_tokens) {
            return -1;
        }
        while (*p != '\0') {
            if (quote == 0 && (*p == ' ' || *p == '\t')) {
                break;
            }
            if (quote == 0 && *p == '#') {
                break;
            }
            if (quote == 0 && (*p == '\'' || *p == '"')) {
                quote = *p++;
                continue;
            }
            if (quote != 0 && *p == quote) {
                quote = 0;
                p++;
                continue;
            }
            if (used + 1 >= IBMI_DSP_MAX_LITERAL) {
                return -1;
            }
            tokens[*count][used++] = *p++;
        }
        tokens[*count][used] = '\0';
        (*count)++;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '#') {
            break;
        }
    }
    return 0;
}

static int dsp_parse_bool(const char *text, int *out)
{
    if (strcasecmp(text, "1") == 0 || strcasecmp(text, "ON") == 0
            || strcasecmp(text, "*ON") == 0) {
        *out = 1;
        return 0;
    }
    if (strcasecmp(text, "0") == 0 || strcasecmp(text, "OFF") == 0
            || strcasecmp(text, "*OFF") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int dsp_indicator_assignment(const char *name, unsigned *number)
{
    const char *p = name;
    if (*p == '*') {
        p++;
    }
    if ((p[0] == 'I' || p[0] == 'i') && (p[1] == 'N' || p[1] == 'n')) {
        p += 2;
    } else {
        return -1;
    }
    if (!isdigit((unsigned char)p[0])) {
        return -1;
    }
    *number = (unsigned)strtoul(p, NULL, 10);
    return *number != 0 && *number <= IBMI_DSP_MAX_INDICATORS ? 0 : -1;
}

static int dsp_apply_assignments(IbmiDspSession *session, const char *format,
                                 const DspScriptStep *step, int skip_fields,
                                 char *err, size_t err_size)
{
    size_t i;
    for (i = 0; i < step->assignment_count; i++) {
        const DspAssignment *assignment = &step->assignments[i];
        unsigned indicator;
        int on;
        if (dsp_indicator_assignment(assignment->name, &indicator) == 0) {
            if (dsp_parse_bool(assignment->value, &on) != 0) {
                return dsp_error(err, err_size,
                                 "indicator %s needs on/off or 1/0",
                                 assignment->name);
            }
            ibmi_dsp_set_indicator(session, indicator, on);
            continue;
        }
        if (skip_fields) {
            continue;
        }
        if (ibmi_dsp_set_field(session, format, assignment->name,
                               assignment->value, err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

IbmiDspScript *ibmi_dsp_script_load(const char *path,
                                    char *err, size_t err_size)
{
    FILE *f;
    IbmiDspScript *script;
    char *line = NULL;
    size_t line_cap = 0;
    ssize_t got;
    unsigned line_number = 0;
    int have_pending = 0;
    char pending[IBMI_DSP_MAX_NAME];
    script = (IbmiDspScript *)dsp_calloc(1, sizeof(*script));
    if (script == NULL) {
        dsp_error(err, err_size, "out of memory");
        return NULL;
    }
    f = fopen(path, "r");
    if (f == NULL) {
        dsp_error(err, err_size, "%s: %s", path, strerror(errno));
        free(script);
        return NULL;
    }
    while ((got = getline(&line, &line_cap, f)) >= 0) {
        char tokens[IBMI_DSP_MAX_ASSIGNMENTS + 4][IBMI_DSP_MAX_LITERAL];
        size_t token_count = 0;
        DspScriptStep *step;
        size_t i;
        line_number++;
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r')) {
            line[--got] = '\0';
        }
        if (dsp_split_tokens(line, tokens, sizeof(tokens) / sizeof(tokens[0]),
                             &token_count) != 0) {
            dsp_error(err, err_size, "%s:%u: script line is too long", path,
                      line_number);
            goto fail;
        }
        if (token_count == 0) {
            continue;
        }
        if (strcasecmp(tokens[0], "expect") == 0) {
            if (token_count != 2) {
                dsp_error(err, err_size, "%s:%u: expect needs one format",
                          path, line_number);
                goto fail;
            }
            if (dsp_copy_name(pending, sizeof(pending), tokens[1]) != 0) {
                dsp_error(err, err_size, "%s:%u: format name is too long",
                          path, line_number);
                goto fail;
            }
            have_pending = 1;
            continue;
        }
        if (script->count >= IBMI_DSP_MAX_SCRIPT_STEPS) {
            dsp_error(err, err_size, "%s:%u: too many script steps", path,
                      line_number);
            goto fail;
        }
        step = &script->steps[script->count];
        memset(step, 0, sizeof(*step));
        step->line = line_number;
        if (strcasecmp(tokens[0], "write") == 0) {
            step->op = DSP_OP_WRITE;
        } else if (strcasecmp(tokens[0], "update") == 0) {
            step->op = DSP_OP_UPDATE;
        } else if (strcasecmp(tokens[0], "input") == 0) {
            step->op = DSP_OP_INPUT;
        } else if (strcasecmp(tokens[0], "exfmt") == 0) {
            step->op = DSP_OP_EXFMT;
        } else if (strcasecmp(tokens[0], "readc") == 0) {
            step->op = DSP_OP_READC;
        } else if (strcasecmp(tokens[0], "render") == 0) {
            step->op = DSP_OP_RENDER;
            step->format[0] = '\0';
        } else if (strcasecmp(tokens[0], "close") == 0) {
            step->op = DSP_OP_CLOSE;
            step->format[0] = '\0';
        } else {
            dsp_error(err, err_size, "%s:%u: unknown script operation %s",
                      path, line_number, tokens[0]);
            goto fail;
        }
        if (step->op != DSP_OP_RENDER && step->op != DSP_OP_CLOSE) {
            if (token_count < 2
                    || dsp_copy_name(step->format, sizeof(step->format),
                                 tokens[1]) != 0) {
                dsp_error(err, err_size, "%s:%u: operation needs a format",
                          path, line_number);
                goto fail;
            }
        }
        if (have_pending) {
            if (dsp_copy_name(step->expect, sizeof(step->expect), pending) != 0) {
                dsp_error(err, err_size, "%s:%u: expected format is too long",
                          path, line_number);
                goto fail;
            }
            step->has_expect = 1;
            have_pending = 0;
        }
        for (i = 2; i < token_count; i++) {
            char *eq = strchr(tokens[i], '=');
            char name[IBMI_DSP_MAX_NAME];
            char value[IBMI_DSP_MAX_LITERAL];
            DspAssignment *assignment;
            if (eq == NULL) {
                dsp_error(err, err_size, "%s:%u: expected NAME=value, got %s",
                          path, line_number, tokens[i]);
                goto fail;
            }
            *eq = '\0';
            if (dsp_copy_name(name, sizeof(name), tokens[i]) != 0) {
                dsp_error(err, err_size, "%s:%u: assignment name is too long",
                          path, line_number);
                goto fail;
            }
            if (strlen(eq + 1) >= sizeof(value)) {
                dsp_error(err, err_size, "%s:%u: assignment value is too long",
                          path, line_number);
                goto fail;
            }
            strcpy(value, eq + 1);
            if (strcmp(name, "AID") == 0) {
                if (strlen(value) >= sizeof(step->aid)) {
                    dsp_error(err, err_size, "%s:%u: AID is too long", path,
                              line_number);
                    goto fail;
                }
                strcpy(step->aid, value);
                continue;
            }
            if (strcmp(name, "RRN") == 0) {
                unsigned rrn;
                if (dsp_parse_uint(value, &rrn) != 0 || rrn == 0
                        || rrn > UINT16_MAX) {
                    dsp_error(err, err_size, "%s:%u: invalid RRN %s", path,
                              line_number, value);
                    goto fail;
                }
                step->rrn = (uint16_t)rrn;
                step->has_rrn = 1;
                continue;
            }
            if (step->assignment_count >= IBMI_DSP_MAX_ASSIGNMENTS) {
                dsp_error(err, err_size, "%s:%u: too many assignments", path,
                          line_number);
                goto fail;
            }
            assignment = &step->assignments[step->assignment_count++];
            strcpy(assignment->name, name);
            strcpy(assignment->value, value);
        }
        script->count++;
    }
    free(line);
    if (ferror(f) || fclose(f) != 0) {
        dsp_error(err, err_size, "%s: read error", path);
        free(script);
        return NULL;
    }
    if (have_pending) {
        dsp_error(err, err_size, "%s: expect at end of script", path);
        free(script);
        return NULL;
    }
    return script;

fail:
    free(line);
    (void)fclose(f);
    free(script);
    return NULL;
}

void ibmi_dsp_script_free(IbmiDspScript *script)
{
    free(script);
}

static void dsp_print_fields(IbmiDspSession *session, const char *format,
                             FILE *out)
{
    const IbmiDspFormat *fmt = ibmi_dsp_find_format(session->file, format);
    size_t i;
    if (fmt == NULL || out == NULL) {
        return;
    }
    for (i = 0; i < fmt->field_count; i++) {
        const IbmiDspField *field = &fmt->fields[i];
        char value[IBMI_DSP_MAX_LITERAL];
        if (field->entry_kind != IBMI_DSP_ENTRY_FIELD
                || field->usage == IBMI_DSP_USAGE_HIDDEN) {
            continue;
        }
        if (ibmi_dsp_get_field(session, format, field->name, value,
                               sizeof(value)) == 0) {
            fprintf(out, " %s=%s", field->name, value);
        }
    }
}

static int dsp_apply_field_edits(IbmiDspSession *session, const char *format,
                                 const DspScriptStep *step,
                                 int16_t *edited, size_t *edit_count,
                                 char *err, size_t err_size)
{
    const IbmiDspFormat *fmt;
    size_t i;
    int format_index;
    *edit_count = 0;
    format_index = dsp_find_format_index(session->file, format);
    if (format_index < 0) {
        return dsp_error(err, err_size, "unknown record format %s", format);
    }
    fmt = &session->file->formats[format_index];
    /* Operator input reaches only input-capable (I/B) fields.  Validate the
     * whole step before writing anything, so a rejected assignment leaves
     * the buffer unchanged. */
    for (i = 0; i < step->assignment_count; i++) {
        const DspAssignment *assignment = &step->assignments[i];
        unsigned indicator;
        int field_index;
        const IbmiDspField *field;
        if (dsp_indicator_assignment(assignment->name, &indicator) == 0) {
            continue;
        }
        field_index = dsp_find_field_index(fmt, assignment->name);
        if (field_index < 0) {
            return dsp_error(err, err_size, "unknown field %s in format %s",
                             assignment->name, format);
        }
        field = &fmt->fields[field_index];
        if (field->entry_kind != IBMI_DSP_ENTRY_FIELD
                || (field->usage != IBMI_DSP_USAGE_INPUT
                    && field->usage != IBMI_DSP_USAGE_BOTH)) {
            return dsp_error(err, err_size,
                             "operator input to non-input field %s in format %s",
                             assignment->name, format);
        }
    }
    for (i = 0; i < step->assignment_count; i++) {
        const DspAssignment *assignment = &step->assignments[i];
        unsigned indicator;
        if (dsp_indicator_assignment(assignment->name, &indicator) == 0) {
            continue;
        }
        if (ibmi_dsp_set_field(session, format, assignment->name,
                               assignment->value, err, err_size) != 0) {
            return -1;
        }
        edited[(*edit_count)++] =
            (int16_t)dsp_find_field_index(fmt, assignment->name);
    }
    return 0;
}

static int dsp_exec_exfmt_step(IbmiDspSession *session,
                               const DspScriptStep *step,
                               int apply_script_indicators,
                               const IbmiDspAidDesc **desc_out,
                               char *err, size_t err_size)
{
    const char *aid_name = step->aid[0] == '\0' ? "Enter" : step->aid;
    const IbmiDspAidDesc *desc;
    int format_index;
    int is_ca;
    int16_t edited[IBMI_DSP_MAX_FIELDS];
    size_t edit_count = 0;
    if (apply_script_indicators
            && dsp_apply_assignments(session, step->format, step, 1,
                                     err, err_size) != 0) {
        return -1;
    }
    format_index = dsp_format_index_or_error(session->file, step->format,
                                             err, err_size);
    if (format_index < 0) {
        return -1;
    }
    if (dsp_exfmt_lookup_aid(aid_name, &desc, err, err_size) != 0) {
        return -1;
    }
    if (dsp_output(session, format_index, err, err_size) != 0) {
        return -1;
    }
    is_ca = ibmi_dsp_aid_is_ca(session, step->format, desc->aid);
    if (!is_ca
            && dsp_apply_field_edits(session, step->format, step, edited,
                                     &edit_count, err, err_size) != 0) {
        return -1;
    }
    if (dsp_exfmt_read(session, format_index, desc, edited, edit_count) != 0) {
        return -1;
    }
    if (desc_out != NULL) {
        *desc_out = desc;
    }
    return 0;
}

int ibmi_dsp_script_step_write(IbmiDspScript *script, size_t *cursor,
                               const char *format, char *err, size_t err_size)
{
    if (script == NULL || cursor == NULL || format == NULL) {
        return 0;
    }
    while (*cursor < script->count
            && script->steps[*cursor].op == DSP_OP_RENDER) {
        (*cursor)++;
    }
    if (*cursor < script->count && script->steps[*cursor].op == DSP_OP_WRITE) {
        const DspScriptStep *step = &script->steps[*cursor];
        if (step->has_expect && strcasecmp(step->expect, format) != 0) {
            return dsp_error(err, err_size,
                             "format-mismatch: script expects %s, program writes %s",
                             step->expect, format);
        }
        if (strcasecmp(step->format, format) != 0) {
            return dsp_error(err, err_size,
                             "format-mismatch: script expects write %s, program writes %s",
                             step->format, format);
        }
        (*cursor)++;
    }
    return 0;
}

int ibmi_dsp_script_step_exfmt(IbmiDspScript *script, size_t *cursor,
                               IbmiDspSession *session, const char *format,
                               char *err, size_t err_size)
{
    if (script == NULL || cursor == NULL || session == NULL || format == NULL) {
        return dsp_error(err, err_size,
                         "ws-exfmt: no display script supplied (pass --dspf-script)");
    }
    while (*cursor < script->count) {
        const DspScriptStep *step = &script->steps[*cursor];
        if (step->op == DSP_OP_RENDER) {
            (*cursor)++;
            continue;
        }
        if (step->op == DSP_OP_INPUT) {
            if (dsp_apply_assignments(session, step->format, step, 0,
                                      err, err_size) != 0
                    || ibmi_dsp_input(session, step->format,
                                      step->has_rrn ? step->rrn : 0,
                                      err, err_size) != 0) {
                return -1;
            }
            (*cursor)++;
            continue;
        }
        break;
    }
    if (*cursor >= script->count) {
        return dsp_error(err, err_size,
                         "ws-exfmt: display script exhausted before EXFMT %s",
                         format);
    }
    {
        const DspScriptStep *step = &script->steps[*cursor];
        if (step->op != DSP_OP_EXFMT) {
            return dsp_error(err, err_size,
                             "ws-exfmt: next script step is not EXFMT %s",
                             format);
        }
        if (step->has_expect && strcasecmp(step->expect, format) != 0) {
            return dsp_error(err, err_size,
                             "format-mismatch: script expects %s, program writes %s",
                             step->expect, format);
        }
        if (strcasecmp(step->format, format) != 0) {
            return dsp_error(err, err_size,
                             "format-mismatch: script expects EXFMT %s, program issues %s",
                             step->format, format);
        }
        if (dsp_exec_exfmt_step(session, step, 0, NULL, err, err_size) != 0) {
            return -1;
        }
        (*cursor)++;
    }
    return 0;
}

int ibmi_dsp_script_run(IbmiDspScript *script, IbmiDspSession *session,
                        FILE *out, char *err, size_t err_size)
{
    size_t i;
    if (script == NULL || session == NULL) {
        return dsp_error(err, err_size, "no script or session");
    }
    for (i = 0; i < script->count; i++) {
        const DspScriptStep *step = &script->steps[i];
        if (step->has_expect
                && strcasecmp(step->expect, step->format) != 0) {
            return dsp_error(err, err_size,
                             "format-mismatch: script expects %s, program writes %s",
                             step->expect, step->format);
        }
        switch (step->op) {
        case DSP_OP_WRITE:
            if (dsp_apply_assignments(session, step->format, step, 0,
                                      err, err_size) != 0) {
                return -1;
            }
            if (ibmi_dsp_write(session, step->format,
                               step->has_rrn ? step->rrn : 0,
                               err, err_size) != 0) {
                return -1;
            }
            if (out != NULL) {
                fprintf(out, "write %s", step->format);
                if (step->has_rrn) {
                    fprintf(out, " rrn=%u", step->rrn);
                }
                fputc('\n', out);
            }
            break;
        case DSP_OP_UPDATE:
            if (dsp_apply_assignments(session, step->format, step, 0,
                                      err, err_size) != 0) {
                return -1;
            }
            if (ibmi_dsp_update(session, step->format,
                                step->has_rrn ? step->rrn : 0,
                                err, err_size) != 0) {
                return -1;
            }
            if (out != NULL) {
                fprintf(out, "update %s", step->format);
                if (step->has_rrn) {
                    fprintf(out, " rrn=%u", step->rrn);
                }
                fputc('\n', out);
            }
            break;
        case DSP_OP_INPUT:
            if (dsp_apply_assignments(session, step->format, step, 0,
                                      err, err_size) != 0) {
                return -1;
            }
            if (ibmi_dsp_input(session, step->format,
                               step->has_rrn ? step->rrn : 0,
                               err, err_size) != 0) {
                return -1;
            }
            if (out != NULL) {
                fprintf(out, "input %s", step->format);
                if (step->has_rrn) {
                    fprintf(out, " rrn=%u", step->rrn);
                }
                fputc('\n', out);
            }
            break;
        case DSP_OP_EXFMT:
            {
                const IbmiDspAidDesc *desc = NULL;
                if (dsp_exec_exfmt_step(session, step, 1, &desc, err,
                                        err_size) != 0) {
                    return -1;
                }
                if (out != NULL) {
                    fprintf(out, "exfmt %s aid=%s ind=%02u\n",
                            step->format, ibmi_dsp_aid_name(desc->aid),
                            ibmi_dsp_response_indicator(session));
                }
            }
            break;
        case DSP_OP_READC:
            {
                uint16_t rrn = 0;
                int rc = ibmi_dsp_readc(session, step->format, &rrn,
                                        err, err_size);
                if (rc < 0) {
                    return -1;
                }
                if (out != NULL) {
                    if (rc == IBMI_DSP_EOF) {
                        fprintf(out, "readc %s eof\n", step->format);
                    } else {
                        fprintf(out, "readc %s rrn=%u", step->format, rrn);
                        dsp_print_fields(session, step->format, out);
                        fputc('\n', out);
                    }
                }
            }
            break;
        case DSP_OP_RENDER:
            if (out != NULL) {
                fputs("=== screen ===\n", out);
                if (ibmi_dsp_render(session, out) != 0) {
                    return dsp_error(err, err_size, "screen write failed");
                }
            }
            break;
        case DSP_OP_CLOSE:
            return 0;
        }
    }
    return 0;
}

static int dsp_script_term_on_write(void *ctx, IbmiDspSession *session,
                                    const char *format,
                                    char *err, size_t err_size)
{
    IbmiScriptTermCtx *st = (IbmiScriptTermCtx *)ctx;
    (void)session;
    if (st == NULL || st->script == NULL || st->cursor == NULL) {
        return 0;
    }
    return ibmi_dsp_script_step_write(st->script, st->cursor, format,
                                      err, err_size);
}

static int dsp_script_term_on_exfmt(void *ctx, IbmiDspSession *session,
                                    const char *format,
                                    char *err, size_t err_size)
{
    IbmiScriptTermCtx *st = (IbmiScriptTermCtx *)ctx;
    if (st == NULL || st->script == NULL || st->cursor == NULL) {
        return dsp_error(err, err_size,
                         "ws-exfmt: no terminal or --dspf-script attached for %s",
                         format != NULL ? format : "");
    }
    return ibmi_dsp_script_step_exfmt(st->script, st->cursor, session, format,
                                      err, err_size);
}

static const IbmiTerminalOps dsp_script_terminal_ops = {
    dsp_script_term_on_write,
    dsp_script_term_on_exfmt,
    NULL
};

int ibmi_dsp_terminal_attach_script(IbmiDspSession *session,
                                    IbmiDspScript *script, size_t *cursor,
                                    char *err, size_t err_size)
{
    if (session == NULL) {
        return dsp_error(err, err_size,
                         "terminal: display session is not initialized");
    }
    if (script == NULL) {
        return dsp_error(err, err_size,
                         "terminal: no display script supplied");
    }
    if (session->term_ops == &dsp_script_terminal_ops
            && session->term_ctx == &session->script_term
            && session->script_term.script == script
            && cursor != NULL
            && session->script_term.cursor == cursor) {
        return 0;
    }
    ibmi_dsp_session_set_terminal(session, NULL, NULL);
    session->script_term.script = script;
    if (cursor != NULL) {
        session->script_term.cursor = cursor;
    } else {
        session->script_term.local_cursor = 0;
        session->script_term.cursor = &session->script_term.local_cursor;
    }
    ibmi_dsp_session_set_terminal(session, &dsp_script_terminal_ops,
                                  &session->script_term);
    return 0;
}

int ibmi_ws_aid_to_kaky(uint8_t aid)
{
    if (aid >= 0x31u && aid <= 0x3Cu) {
        return (int)(aid - 0x31u);
    }
    if (aid >= 0xB1u && aid <= 0xBCu) {
        return (int)(aid - 0xB1u + 12u);
    }
    return -1;
}

static void ws_sync_indds_to_session(IbmiDspSession *session,
                                     const uint8_t *indds)
{
    unsigned n;
    if (indds == NULL) {
        return;
    }
    for (n = 1; n <= IBMI_DSP_MAX_INDICATORS; n++) {
        ibmi_dsp_set_indicator(session, n, indds[n - 1] == 0xF1u);
    }
}

static void ws_sync_session_to_indds(const IbmiDspSession *session,
                                     uint8_t *indds)
{
    unsigned n;
    if (indds == NULL) {
        return;
    }
    for (n = 1; n <= IBMI_DSP_MAX_INDICATORS; n++) {
        indds[n - 1] = ibmi_dsp_indicator(session, n) ? 0xF1u : 0xF0u;
    }
}

static int ws_apply_inline_option_inds(IbmiDspSession *session,
                                       const char *format,
                                       const uint8_t **out_buf,
                                       size_t *out_len,
                                       char *err, size_t err_size)
{
    const uint8_t *inds = NULL;
    size_t count, i;
    if (ibmi_dsp_indara(session) || out_buf == NULL || *out_buf == NULL
            || out_len == NULL) {
        return 0;
    }
    count = ibmi_dsp_option_indicators(session, format, &inds);
    if (count == 0) {
        return 0;
    }
    if (*out_len < count) {
        return dsp_error(err, err_size,
                         "display buffer for %s is %zu bytes, need %zu option indicators",
                         format, *out_len, count);
    }
    for (i = 0; i < count; i++) {
        ibmi_dsp_set_indicator(session, inds[i], (*out_buf)[i] == 0xF1u);
    }
    *out_buf += count;
    *out_len -= count;
    return 0;
}

static void ws_copy_inline_response_inds(const IbmiDspSession *session,
                                         const char *format,
                                         uint8_t **in_buf, size_t *in_cap)
{
    const uint8_t *inds = NULL;
    size_t count, i;
    if (ibmi_dsp_indara(session) || in_buf == NULL || *in_buf == NULL
            || in_cap == NULL) {
        return;
    }
    count = ibmi_dsp_response_indicators(session, format, &inds);
    if (count == 0) {
        return;
    }
    if (count > *in_cap) {
        count = *in_cap;
    }
    for (i = 0; i < count; i++) {
        (*in_buf)[i] = ibmi_dsp_indicator(session, inds[i]) ? 0xF1u : 0xF0u;
    }
    *in_buf += count;
    *in_cap -= count;
}

static int ws_prepare_output(IbmiDspSession *session, const char *format,
                             const uint8_t *indds,
                             const uint8_t *out_buf, size_t out_len,
                             char *err, size_t err_size)
{
    ws_sync_indds_to_session(session, indds);
    if (out_buf != NULL && out_len > 0) {
        if (ws_apply_inline_option_inds(session, format, &out_buf, &out_len,
                                        err, err_size) != 0) {
            return -1;
        }
        if (ibmi_dsp_set_buffer(session, format, out_buf, out_len,
                                err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static void ws_copy_subfile_input(const IbmiDspSession *session,
                                  const char *format,
                                  uint8_t *in_buf, size_t in_cap)
{
    const uint8_t *buf;
    size_t buf_len;
    uint8_t *dst;
    size_t cap;
    if (in_buf == NULL || in_cap == 0) {
        return;
    }
    buf = ibmi_dsp_buffer(session, format);
    buf_len = ibmi_dsp_buffer_length(session, format);
    dst = in_buf;
    cap = in_cap;
    memset(in_buf, 0x40, in_cap);
    ws_copy_inline_response_inds(session, format, &dst, &cap);
    if (buf != NULL && buf_len > 0 && cap > 0) {
        size_t copy_len = buf_len < cap ? buf_len : cap;
        memcpy(dst, buf, copy_len);
    }
}

int ibmi_ws_write_buf(IbmiDspSession *session, const char *format,
                      uint16_t rrn, const uint8_t *indds,
                      const uint8_t *out_buf, size_t out_len,
                      char *err, size_t err_size)
{
    if (session == NULL) {
        return dsp_error(err, err_size,
                         "ws-write: display session is not initialized");
    }
    if (format == NULL) {
        return dsp_error(err, err_size, "ws-write: missing format name");
    }
    if (ws_prepare_output(session, format, indds, out_buf, out_len,
                          err, err_size) != 0) {
        return -1;
    }
    if (ibmi_dsp_write(session, format, rrn, err, err_size) != 0) {
        return -1;
    }
    if (session->term_ops != NULL && session->term_ops->on_write != NULL
            && session->term_ops->on_write(session->term_ctx, session, format,
                                           err, err_size) != 0) {
        return -1;
    }
    return IBMI_DSP_OK;
}

int ibmi_ws_update_buf(IbmiDspSession *session, const char *format,
                       uint16_t rrn, const uint8_t *indds,
                       const uint8_t *out_buf, size_t out_len,
                       char *err, size_t err_size)
{
    if (session == NULL) {
        return dsp_error(err, err_size,
                         "ws-update: display session is not initialized");
    }
    if (format == NULL) {
        return dsp_error(err, err_size, "ws-update: missing format name");
    }
    if (ws_prepare_output(session, format, indds, out_buf, out_len,
                          err, err_size) != 0) {
        return -1;
    }
    return ibmi_dsp_update(session, format, rrn, err, err_size);
}

int ibmi_ws_readc_buf(IbmiDspSession *session, const char *format,
                      uint16_t *out_rrn, uint8_t *out_indds,
                      uint8_t *in_buf, size_t in_cap,
                      char *err, size_t err_size)
{
    uint16_t rrn = 0;
    int rc;
    if (session == NULL) {
        return dsp_error(err, err_size,
                         "ws-readc: display session is not initialized");
    }
    if (format == NULL) {
        return dsp_error(err, err_size, "ws-readc: missing format name");
    }
    ws_sync_indds_to_session(session, out_indds);
    rc = ibmi_dsp_readc(session, format, &rrn, err, err_size);
    if (rc != IBMI_DSP_OK) {
        return rc;
    }
    if (out_rrn != NULL) {
        *out_rrn = rrn;
    }
    ws_sync_session_to_indds(session, out_indds);
    ws_copy_subfile_input(session, format, in_buf, in_cap);
    return IBMI_DSP_OK;
}

int ibmi_ws_chain_buf(IbmiDspSession *session, const char *format,
                      uint16_t rrn, uint8_t *out_indds,
                      uint8_t *in_buf, size_t in_cap,
                      char *err, size_t err_size)
{
    int rc;
    if (session == NULL) {
        return dsp_error(err, err_size,
                         "ws-chain: display session is not initialized");
    }
    if (format == NULL) {
        return dsp_error(err, err_size, "ws-chain: missing format name");
    }
    ws_sync_indds_to_session(session, out_indds);
    rc = ibmi_dsp_chain(session, format, rrn, err, err_size);
    if (rc != IBMI_DSP_OK) {
        return rc;
    }
    ws_sync_session_to_indds(session, out_indds);
    ws_copy_subfile_input(session, format, in_buf, in_cap);
    return IBMI_DSP_OK;
}

int ibmi_ws_exfmt_buf(IbmiDspSession *session, const char *format,
                      const uint8_t *indds,
                      const uint8_t *out_buf, size_t out_len,
                      uint8_t *out_aid, uint8_t *out_indds,
                      uint8_t *in_buf, size_t in_cap,
                      int *out_ka_ky_idx,
                      char *err, size_t err_size)
{
    uint8_t aid;
    if (session == NULL) {
        return dsp_error(err, err_size,
                         "ws-exfmt: display session is not initialized");
    }
    if (format == NULL) {
        return dsp_error(err, err_size, "ws-exfmt: missing format name");
    }
    if (session->term_ops == NULL || session->term_ops->on_exfmt == NULL) {
        return dsp_error(err, err_size,
                         "ws-exfmt: no terminal or --dspf-script attached for %s",
                         format);
    }
    if (ws_prepare_output(session, format, indds, out_buf, out_len,
                          err, err_size) != 0) {
        return -1;
    }
    if (session->term_ops->on_exfmt(session->term_ctx, session, format,
                                    err, err_size) != 0) {
        return -1;
    }
    aid = ibmi_dsp_aid(session);
    if (out_aid != NULL) {
        *out_aid = aid;
    }
    if (out_ka_ky_idx != NULL) {
        *out_ka_ky_idx = ibmi_ws_aid_to_kaky(aid);
    }
    ws_sync_session_to_indds(session, out_indds);
    if (in_buf != NULL && in_cap > 0) {
        uint8_t *dst = in_buf;
        size_t cap = in_cap;
        memset(in_buf, 0x40, in_cap);
        ws_copy_inline_response_inds(session, format, &dst, &cap);
        if (cap > 0) {
            (void)ibmi_dsp_copy_input_buffer(session, format, dst, cap);
        }
    }
    return IBMI_DSP_OK;
}

static int dsp_copy_name(char *dst, size_t cap, const char *src)
{
    size_t i;
    if (cap == 0) {
        return -1;
    }
    for (i = 0; i + 1 < cap && src[i] != '\0'; i++) {
        dst[i] = (char)toupper((unsigned char)src[i]);
    }
    dst[i] = '\0';
    return src[i] == '\0' ? 0 : -1;
}

static int dsp_parse_uint(const char *text, unsigned *out)
{
    const char *p = text;
    unsigned long value = 0;
    int digits = 0;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (unsigned long)(*p - '0');
        if (value > UINT16_MAX) {
            return -1;
        }
        digits++;
        p++;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (digits == 0 || *p != '\0') {
        return -1;
    }
    *out = (unsigned)value;
    return 0;
}
