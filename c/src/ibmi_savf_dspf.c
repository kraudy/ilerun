/* Native IBM i *FILE DSPF (SAVF item_type 0x1901) binary parser.
 *
 * Layout proven across 9 real PUB400 DSPF objects (ROBKRAUDY2_DSPFS.savf:
 * COU200D, ORD100D, ORD201D, ORD202D, ART201D; ROBKRAUDYB_DSPF_PROBES.savf:
 * T_DSPA, T_DSPB, T_DSPC, T_DSPD):
 *
 *   d + 0x1024        10B EBCDIC DSPF object name
 *   d + 0x2000        0x4200 0x4000 workstation device-file header
 *   d + 0x2004        be32 off_ws; ws = d + 0x2000 + off_ws
 *   d + 0x230f        flags byte: bit 0x20 = INDARA
 *   ws + 0x00         be32 fmt_dir_off; entries 16B: [name:10][pad:2][foff:4]
 *   ws + 0x04         be32 fdt_sec_off (FDT + symbol table, exact DDS order)
 *   ws + 0x08         be32 ws_total
 *   ws + 0x0c         be32 flvl_off; nfmt = (flvl_off - fmt_dir_off) / 16
 *   ws + 0x32         be16 screen rows (24)
 *   ws + 0x34..0x36   24-bit CA key mask: bit (fn - 1) == 1 => CA, 0 => CF
 *   fb = ws + foff    per-format block (flags, lengths, coords, TLV sections,
 *                     field descriptor table ENT[], EXT option-ind expressions)
 */
#include "ibmi_savf_dspf.h"
#include "ebcdic_tables.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || errlen == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
           | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int eq_ci(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static void decode_ebcdic_trimmed(const uint8_t *src, size_t len,
                                  char *dst, size_t dst_size)
{
    size_t i, n;
    if (dst_size == 0) {
        return;
    }
    n = len < dst_size - 1 ? len : dst_size - 1;
    for (i = 0; i < n; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        dst[i] = (cp >= 0x20u && cp <= 0x7Eu) ? (char)cp : ' ';
    }
    dst[n] = '\0';
    while (n > 0 && dst[n - 1] == ' ') {
        dst[--n] = '\0';
    }
}

static void decode_ebcdic_raw(const uint8_t *src, size_t len,
                              char *dst, size_t dst_size)
{
    size_t i, n;
    if (dst_size == 0) {
        return;
    }
    n = len < dst_size - 1 ? len : dst_size - 1;
    for (i = 0; i < n; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        dst[i] = (cp >= 0x20u && cp <= 0x7Eu) ? (char)cp : ' ';
    }
    dst[n] = '\0';
}

typedef struct {
    uint8_t raw_type;
    uint8_t usage;
} DspUsageSpec;

static const DspUsageSpec dsp_usage_specs[] = {
    { 0x02u, IBMI_DSP_USAGE_OUTPUT },
    { 0x04u, IBMI_DSP_USAGE_INPUT  },
    { 0x05u, IBMI_DSP_USAGE_BOTH   },
    { 0x06u, IBMI_DSP_USAGE_HIDDEN }
};

static int lookup_usage(uint8_t raw_type, uint8_t *usage_out)
{
    size_t i;
    for (i = 0; i < sizeof(dsp_usage_specs) / sizeof(dsp_usage_specs[0]); i++) {
        if (dsp_usage_specs[i].raw_type == raw_type) {
            *usage_out = dsp_usage_specs[i].usage;
            return 0;
        }
    }
    return -1;
}

typedef struct {
    uint8_t op;
    uint8_t effect_kind; /* 0 = valid non-effect SFL keyword (e.g. SFLDROP) */
} DspSec18SimpleSpec;

static const DspSec18SimpleSpec dsp_sec18_simple[] = {
    { 0x01u, IBMI_DSP_EFFECT_SFLDSP    },
    { 0x02u, IBMI_DSP_EFFECT_SFLDSPCTL },
    { 0x05u, IBMI_DSP_EFFECT_SFLCLR    },
    { 0x07u, IBMI_DSP_EFFECT_SFLNXTCHG },
    { 0x09u, 0                         } /* SFLDROP */
};

static const DspSec18SimpleSpec *find_sec18_simple(uint8_t op)
{
    size_t i;
    for (i = 0; i < sizeof(dsp_sec18_simple) / sizeof(dsp_sec18_simple[0]); i++) {
        if (dsp_sec18_simple[i].op == op) {
            return &dsp_sec18_simple[i];
        }
    }
    return NULL;
}

/* Decode an option-indicator expression referenced by 1-based expr_id:
 *   expr_id == 0 or 1: unconditional (cond->count = 0)
 *   expr_id >= 2:      EXT entry (expr_id - 2) in fb + f_ext_off
 *                      Each entry starts with [len:2][n_ops:2][codes...][0x7f]
 *                      where code bit 7 == 1 => positive, 0 => negated,
 *                      and (code & 0x7f) is the 0-based slot in opt_map[]. */
static int decode_ext_expr(const uint8_t *fb, size_t fb_len,
                           uint32_t f_ext_off, uint16_t expr_id,
                           const uint8_t opt_map[100],
                           IbmiDspCondition *cond,
                           char *err, size_t errlen)
{
    const uint8_t *ex;
    uint32_t ex_total, pos;
    uint16_t n_expr, target, idx;

    memset(cond, 0, sizeof(*cond));
    if (expr_id <= 1u) {
        return 0;
    }
    if (f_ext_off == 0 || (size_t)f_ext_off + 8u > fb_len) {
        seterr(err, errlen, "savf dspf: truncated EXT expression table");
        return -1;
    }
    ex = fb + f_ext_off;
    ex_total = be32(ex + 0);
    n_expr = be16(ex + 4);
    if (ex_total < 8u || (size_t)f_ext_off + ex_total > fb_len) {
        seterr(err, errlen, "savf dspf: EXT table out of bounds");
        return -1;
    }
    target = (uint16_t)(expr_id - 2u);
    if (target >= n_expr) {
        seterr(err, errlen, "savf dspf: EXT expr_id %u >= count %u",
               (unsigned)expr_id, (unsigned)n_expr);
        return -1;
    }
    pos = 8u;
    for (idx = 0; idx < n_expr; idx++) {
        uint16_t elen;
        if (pos + 4u > ex_total) {
            seterr(err, errlen, "savf dspf: truncated EXT entry %u",
                   (unsigned)idx);
            return -1;
        }
        elen = be16(ex + pos);
        if (elen < 5u || pos + elen > ex_total) {
            seterr(err, errlen, "savf dspf: malformed EXT entry %u (len=%u)",
                   (unsigned)idx, (unsigned)elen);
            return -1;
        }
        if (idx == target) {
            uint16_t n_ind = be16(ex + pos + 2u);
            uint16_t k;
            if (n_ind == 0 || n_ind > 3u || 4u + n_ind > elen) {
                seterr(err, errlen,
                       "savf dspf: unsupported EXT indicator count %u",
                       (unsigned)n_ind);
                return -1;
            }
            for (k = 0; k < n_ind; k++) {
                uint8_t code = ex[pos + 4u + k];
                uint8_t slot = (uint8_t)(code & 0x7Fu);
                uint8_t neg = (code & 0x80u) == 0 ? 1u : 0u;
                uint8_t ind;
                if (slot >= 99u || opt_map[slot] == 0) {
                    seterr(err, errlen,
                           "savf dspf: unmapped EXT option indicator slot %u",
                           (unsigned)slot);
                    return -1;
                }
                ind = opt_map[slot];
                cond->indicators[cond->count].number = ind;
                cond->indicators[cond->count].negated = neg;
                cond->count++;
            }
            return 0;
        }
        pos += elen;
    }
    seterr(err, errlen, "savf dspf: EXT expr_id %u not found",
           (unsigned)expr_id);
    return -1;
}

static int add_effect(IbmiDspFormat *fmt, uint8_t kind,
                      const IbmiDspCondition *cond,
                      uint8_t resp_ind, int16_t field_index,
                      const char *value, char *err, size_t errlen)
{
    IbmiDspEffect *ef;
    if (fmt->effect_count >= IBMI_DSP_MAX_EFFECTS) {
        seterr(err, errlen, "savf dspf: format %s exceeds max effects (%u)",
               fmt->name, (unsigned)IBMI_DSP_MAX_EFFECTS);
        return -1;
    }
    ef = &fmt->effects[fmt->effect_count++];
    memset(ef, 0, sizeof(*ef));
    ef->kind = kind;
    ef->status = IBMI_DSP_PROVEN;
    if (cond != NULL) {
        ef->condition = *cond;
    }
    ef->response_indicator = resp_ind;
    ef->field_index = field_index;
    if (value != NULL && value[0] != '\0') {
        snprintf(ef->value, sizeof(ef->value), "%s", value);
    }
    return 0;
}

static int parse_fdt_indicators(const uint8_t *base, size_t avail,
                                uint16_t count,
                                uint8_t opt_map[100], uint8_t rsp_map[100],
                                char *err, size_t errlen)
{
    uint16_t i;
    if ((size_t)count * 5u > avail) {
        seterr(err, errlen, "savf dspf: FDT indicator table truncated");
        return -1;
    }
    for (i = 0; i < count; i++) {
        const uint8_t *ie = base + (size_t)i * 5u;
        uint8_t ind = ie[2];
        uint8_t opt0 = ie[3];
        uint8_t rsp0 = ie[4];
        if (ind < 1u || ind > 99u) {
            seterr(err, errlen, "savf dspf: invalid FDT indicator %u",
                   (unsigned)ind);
            return -1;
        }
        if (opt0 != 0xFFu) {
            if (opt0 >= 99u) {
                seterr(err, errlen, "savf dspf: invalid FDT opt slot %u",
                       (unsigned)opt0);
                return -1;
            }
            opt_map[opt0] = ind;
        }
        if (rsp0 != 0xFFu) {
            if (rsp0 >= 99u) {
                seterr(err, errlen, "savf dspf: invalid FDT rsp slot %u",
                       (unsigned)rsp0);
                return -1;
            }
            rsp_map[rsp0] = ind;
        }
    }
    return 0;
}

static int parse_sec_02(IbmiDspFormat *fmt, const uint8_t *fb, size_t fb_len,
                        uint32_t f_ext_off, uint16_t soff, uint16_t send,
                        uint32_t ca_mask,
                        const uint8_t opt_map[100], const uint8_t rsp_map[100],
                        char *err, size_t errlen)
{
    uint16_t nk, j;
    if ((size_t)soff + 2u > send) {
        seterr(err, errlen, "savf dspf: %s SEC 0x02 truncated", fmt->name);
        return -1;
    }
    nk = be16(fb + soff);
    if ((size_t)soff + 2u + (size_t)nk * 9u > send) {
        seterr(err, errlen, "savf dspf: %s SEC 0x02 entries out of bounds",
               fmt->name);
        return -1;
    }
    for (j = 0; j < nk; j++) {
        const uint8_t *ke = fb + soff + 2u + (size_t)j * 9u;
        uint8_t key_id = ke[0];
        uint16_t expr_id = be16(ke + 1u);
        uint16_t rsp_slot = be16(ke + 3u);
        IbmiDspCondition cond;
        uint8_t resp_ind = 0;

        if (decode_ext_expr(fb, fb_len, f_ext_off, expr_id, opt_map,
                            &cond, err, errlen) != 0) {
            return -1;
        }
        if (rsp_slot != 0xFFFFu) {
            if (rsp_slot >= 99u || rsp_map[rsp_slot] == 0) {
                seterr(err, errlen,
                       "savf dspf: %s SEC 0x02 unmapped resp slot %u",
                       fmt->name, (unsigned)rsp_slot);
                return -1;
            }
            resp_ind = rsp_map[rsp_slot];
        }
        if (key_id >= 1u && key_id <= 24u) {
            IbmiDspCommandKey *ck;
            uint8_t aid = 0, aid_status = IBMI_DSP_PROVISIONAL;
            if (fmt->key_count >= IBMI_DSP_MAX_KEYS) {
                seterr(err, errlen, "savf dspf: %s exceeds max keys", fmt->name);
                return -1;
            }
            if (ibmi_dsp_aid_from_fn(key_id, &aid, &aid_status) != 0) {
                seterr(err, errlen, "savf dspf: %s invalid Fn key %u",
                       fmt->name, (unsigned)key_id);
                return -1;
            }
            ck = &fmt->keys[fmt->key_count++];
            memset(ck, 0, sizeof(*ck));
            ck->kind = ((ca_mask & (1u << (key_id - 1u))) != 0) ? 'A' : 'F';
            ck->key = key_id;
            ck->aid = aid;
            ck->aid_status = aid_status;
            ck->response_indicator = resp_ind;
            ck->condition = cond;
        } else if (key_id == 0x19u || key_id == 0x1Au) {
            uint8_t ekind = (key_id == 0x1Au)
                            ? IBMI_DSP_EFFECT_PAGEUP
                            : IBMI_DSP_EFFECT_PAGEDOWN;
            if (add_effect(fmt, ekind, &cond, resp_ind,
                           -1, NULL, err, errlen) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static int parse_sec_03(IbmiDspFormat *fmt, const uint8_t *fb,
                        uint16_t soff, uint16_t send,
                        char *err, size_t errlen)
{
    uint16_t n, j;
    if ((size_t)soff + 2u > send) {
        seterr(err, errlen, "savf dspf: %s SEC 0x03 truncated", fmt->name);
        return -1;
    }
    n = be16(fb + soff);
    if ((size_t)soff + 2u + (size_t)n * 3u > send) {
        seterr(err, errlen, "savf dspf: %s SEC 0x03 entries out of bounds",
               fmt->name);
        return -1;
    }
    for (j = 0; j < n; j++) {
        uint8_t op = fb[soff + 2u + (size_t)j * 3u];
        if (op == 0x01u) {
            fmt->overlay = 1;
        }
    }
    return 0;
}

static int parse_sec_18(IbmiDspFormat *fmt, const uint8_t *fb, size_t fb_len,
                        uint32_t f_ext_off, uint16_t soff, uint16_t send,
                        const uint8_t opt_map[100],
                        char *err, size_t errlen)
{
    uint16_t cnt, j;
    size_t p;
    if ((size_t)soff + 2u > send) {
        seterr(err, errlen, "savf dspf: %s SEC 0x18 truncated", fmt->name);
        return -1;
    }
    cnt = be16(fb + soff);
    p = (size_t)soff + 2u;
    for (j = 0; j < cnt; j++) {
        uint8_t op;
        const DspSec18SimpleSpec *sp;
        if (p + 3u > send) {
            seterr(err, errlen, "savf dspf: %s SEC 0x18 entry %u truncated",
                   fmt->name, (unsigned)j);
            return -1;
        }
        op = fb[p];
        sp = find_sec18_simple(op);
        if (sp != NULL) {
            uint16_t expr_id = be16(fb + p + 1u);
            if (sp->effect_kind != 0) {
                IbmiDspCondition cond;
                if (decode_ext_expr(fb, fb_len, f_ext_off, expr_id, opt_map,
                                    &cond, err, errlen) != 0) {
                    return -1;
                }
                if (add_effect(fmt, sp->effect_kind, &cond, 0, -1, NULL,
                               err, errlen) != 0) {
                    return -1;
                }
            }
            p += 3u;
        } else if (op == 0x0Du) {
            /* SFLMSG: [0d][expr:2][rsp_slot:2][pad:1][len:2][ebcdic:len] */
            uint16_t mlen;
            if (p + 8u > send) {
                seterr(err, errlen, "savf dspf: %s SEC 0x18 SFLMSG truncated",
                       fmt->name);
                return -1;
            }
            mlen = be16(fb + p + 6u);
            if (p + 8u + mlen > send) {
                seterr(err, errlen,
                       "savf dspf: %s SEC 0x18 SFLMSG text out of bounds",
                       fmt->name);
                return -1;
            }
            p += 8u + (size_t)mlen;
        } else if (op == 0x0Fu) {
            /* SFLEND: [0f][expr:2][more_text:12][bottom_text:12] */
            uint16_t expr_id = be16(fb + p + 1u);
            IbmiDspCondition cond;
            char more_txt[16];
            const char *kind = "";
            if (p + 27u > send) {
                seterr(err, errlen, "savf dspf: %s SEC 0x18 SFLEND truncated",
                       fmt->name);
                return -1;
            }
            if (decode_ext_expr(fb, fb_len, f_ext_off, expr_id, opt_map,
                                &cond, err, errlen) != 0) {
                return -1;
            }
            decode_ebcdic_trimmed(fb + p + 3u, 12u, more_txt, sizeof(more_txt));
            if (strstr(more_txt, "More") != NULL || strstr(more_txt, "MORE") != NULL) {
                kind = "*MORE";
                snprintf(fmt->sflend_kind, sizeof(fmt->sflend_kind), "*MORE");
            }
            if (add_effect(fmt, IBMI_DSP_EFFECT_SFLEND, &cond, 0, -1, kind,
                           err, errlen) != 0) {
                return -1;
            }
            p += 27u;
        } else if (op == 0x10u) {
            /* SFLCSRRRN(&field): [10][expr:2][field_ref:2]
             * Proven by ITMINQD (ITMINQ1C), CUSTINQD (CTL), INVENTD (INVENT1C/4C). */
            if (p + 5u > send) {
                seterr(err, errlen, "savf dspf: %s SEC 0x18 SFLCSRRRN truncated",
                       fmt->name);
                return -1;
            }
            p += 5u;
        } else {
            seterr(err, errlen,
                   "savf dspf: %s unsupported SEC 0x18 opcode 0x%02x",
                   fmt->name, (unsigned)op);
            return -1;
        }
    }
    return 0;
}

/* Scan a field descriptor's attribute TLV table (at fd + be16(fd + 0x16))
 * for DSPATR(ND) (tag 0x20, op 0x09, 5250 attr byte 0x27). */
static int parse_field_dspatr_nd(IbmiDspFormat *fmt, int16_t field_index,
                                 const uint8_t *fb, size_t fb_len,
                                 uint32_t f_ext_off,
                                 const uint8_t *fd, uint16_t fd_len,
                                 const uint8_t opt_map[100],
                                 char *err, size_t errlen)
{
    uint16_t attr_off, ntags, t;
    if (fd_len < 0x18u) {
        return 0;
    }
    attr_off = be16(fd + 0x16u);
    if (attr_off == 0 || (size_t)attr_off + 2u > fd_len) {
        return 0;
    }
    ntags = be16(fd + attr_off);
    if ((size_t)attr_off + 2u + (size_t)ntags * 3u > fd_len) {
        return 0;
    }
    for (t = 0; t < ntags; t++) {
        uint8_t tag = fd[attr_off + 2u + (size_t)t * 3u];
        uint16_t toff = be16(fd + attr_off + 2u + (size_t)t * 3u + 1u);
        uint16_t tend = (t + 1u < ntags)
                        ? be16(fd + attr_off + 2u + (size_t)(t + 1u) * 3u + 1u)
                        : fd_len;
        if (tag != 0x20u || toff + 2u > tend || tend > fd_len) {
            continue;
        }
        {
            uint16_t nops = be16(fd + toff);
            size_t p = (size_t)toff + 2u;
            uint16_t o;
            for (o = 0; o < nops && p < tend; o++) {
                uint8_t op = fd[p];
                if (op == 0x09u && p + 4u <= tend) {
                    /* [09][expr_id:2][5250_attr:1]: 0x27 = ND (non-display) */
                    uint16_t expr_id = be16(fd + p + 1u);
                    uint8_t attr_byte = fd[p + 3u];
                    if (attr_byte == 0x27u) {
                        IbmiDspCondition cond;
                        if (decode_ext_expr(fb, fb_len, f_ext_off, expr_id,
                                            opt_map, &cond, err, errlen) != 0) {
                            return -1;
                        }
                        if (add_effect(fmt, IBMI_DSP_EFFECT_DSPATR_ND, &cond,
                                       0, field_index, NULL, err, errlen) != 0) {
                            return -1;
                        }
                    }
                    p += 4u;
                } else if (op == 0x08u && p + 3u <= tend) {
                    /* [08][expr_id:2]: DSPATR(PC) */
                    p += 3u;
                } else {
                    break;
                }
            }
        }
    }
    return 0;
}

static int parse_one_format(IbmiDspFile *out, const char *fname,
                            const uint8_t *fb, size_t fb_len,
                            const uint8_t *fp, size_t fp_len,
                            const uint8_t *sym_tbl, uint32_t sym_cnt,
                            uint32_t ca_mask,
                            const uint8_t file_opt_map[100],
                            const uint8_t file_rsp_map[100],
                            int *last_sfl_idx,
                            char *err, size_t errlen)
{
    IbmiDspFormat *fmt;
    uint32_t f_tbl_off, f_ext_off;
    uint16_t flags, nfld, in_len, out_len, coord_off, chg_slot, sec_off;
    uint16_t fdt_hdr_len, fdt_n_ind;
    uint8_t opt_map[100], rsp_map[100];
    uint32_t offset = 0, in_cur = 0, out_cur = 0;
    size_t fpos;
    uint16_t slot;

    if (out->format_count >= IBMI_DSP_MAX_FORMATS) {
        seterr(err, errlen, "savf dspf: exceeds max formats (%u)",
               (unsigned)IBMI_DSP_MAX_FORMATS);
        return -1;
    }
    if (fb_len < 0x58u || fp_len < 12u) {
        seterr(err, errlen, "savf dspf: format %s header truncated", fname);
        return -1;
    }

    fmt = &out->formats[out->format_count];
    memset(fmt, 0, sizeof(*fmt));
    snprintf(fmt->name, sizeof(fmt->name), "%s", fname);

    f_tbl_off = be32(fb + 0x04u);
    f_ext_off = be32(fb + 0x08u);
    flags     = be16(fb + 0x0Cu);
    nfld      = be16(fb + 0x10u);
    in_len    = be16(fb + 0x12u);
    out_len   = be16(fb + 0x14u);
    coord_off = be16(fb + 0x20u);
    chg_slot  = be16(fb + 0x36u);
    sec_off   = be16(fb + 0x3Eu);

    if ((size_t)f_tbl_off + (size_t)nfld * 8u > fb_len) {
        seterr(err, errlen, "savf dspf: format %s field table out of bounds",
               fname);
        return -1;
    }
    if ((size_t)coord_off + 6u + (size_t)nfld * 2u > fb_len) {
        seterr(err, errlen, "savf dspf: format %s coord table out of bounds",
               fname);
        return -1;
    }

    fmt->is_sfl    = (flags & 0x4000u) != 0 ? 1u : 0u;
    fmt->is_sflctl = (flags & 0x2000u) != 0 ? 1u : 0u;
    fmt->print     = (be32(fb + 0x2Au) & 0x00000020u) != 0 ? 1u : 0u;

    if (fmt->is_sflctl) {
        IbmiDspFormat *sfl;
        if (fb_len < 0x58u) {
            seterr(err, errlen, "savf dspf: SFLCTL %s header truncated", fname);
            return -1;
        }
        fmt->sflsiz = be16(fb + 0x54u);
        fmt->sflpag = be16(fb + 0x56u);
        if (fmt->sflpag == 0 || fmt->sflsiz == 0 || fmt->sflpag > fmt->sflsiz) {
            seterr(err, errlen,
                   "savf dspf: SFLCTL %s invalid SFLPAG(%u)/SFLSIZ(%u)",
                   fname, (unsigned)fmt->sflpag, (unsigned)fmt->sflsiz);
            return -1;
        }
        if (*last_sfl_idx < 0 || *last_sfl_idx >= (int)out->format_count) {
            seterr(err, errlen,
                   "savf dspf: SFLCTL %s has no preceding SFL format", fname);
            return -1;
        }
        sfl = &out->formats[*last_sfl_idx];
        memcpy(fmt->sfl_name, sfl->name, sizeof(fmt->sfl_name));
        memcpy(sfl->sflctl_name, fmt->name, sizeof(sfl->sflctl_name));
        sfl->sflsiz = fmt->sflsiz;
        sfl->sflpag = fmt->sflpag;
        *last_sfl_idx = -1;
    } else if (fmt->is_sfl) {
        if (*last_sfl_idx >= 0) {
            seterr(err, errlen, "savf dspf: unpaired SFL format before %s",
                   fname);
            return -1;
        }
        *last_sfl_idx = (int)out->format_count;
    }

    /* Combine file-level + format-level FDT indicator mappings. */
    memcpy(opt_map, file_opt_map, sizeof(opt_map));
    memcpy(rsp_map, file_rsp_map, sizeof(rsp_map));
    fdt_hdr_len = be16(fp + 0u);
    fdt_n_ind   = be16(fp + 8u);
    if (fdt_hdr_len < 10u || (size_t)fdt_hdr_len > fp_len) {
        seterr(err, errlen, "savf dspf: format %s FDT header invalid", fname);
        return -1;
    }
    if (parse_fdt_indicators(fp + 10u, (size_t)fdt_hdr_len - 10u, fdt_n_ind,
                             opt_map, rsp_map, err, errlen) != 0) {
        return -1;
    }
    for (slot = 0; slot < 99u; slot++) {
        if (opt_map[slot] != 0) {
            fmt->option_inds[fmt->option_ind_count++] = opt_map[slot];
        }
        if (rsp_map[slot] != 0) {
            fmt->response_inds[fmt->response_ind_count++] = rsp_map[slot];
        }
    }

    /* Format-level CHANGE(ind). */
    if (chg_slot != 0xFFFFu) {
        if (chg_slot >= 99u || rsp_map[chg_slot] == 0) {
            seterr(err, errlen,
                   "savf dspf: format %s unmapped CHANGE indicator slot %u",
                   fname, (unsigned)chg_slot);
            return -1;
        }
        if (add_effect(fmt, IBMI_DSP_EFFECT_CHANGE, NULL, rsp_map[chg_slot],
                       -1, NULL, err, errlen) != 0) {
            return -1;
        }
    }

    /* Parse format TLV sections (SEC 0x02 keys/PAGEDOWN, 0x03 OVERLAY, 0x18 SFL). */
    if (sec_off != 0) {
        uint16_t nsec, s;
        if ((size_t)sec_off + 2u > fb_len) {
            seterr(err, errlen, "savf dspf: format %s section table truncated",
                   fname);
            return -1;
        }
        nsec = be16(fb + sec_off);
        if ((size_t)sec_off + 2u + (size_t)nsec * 3u > fb_len) {
            seterr(err, errlen, "savf dspf: format %s section dir out of bounds",
                   fname);
            return -1;
        }
        for (s = 0; s < nsec; s++) {
            uint8_t tag = fb[sec_off + 2u + (size_t)s * 3u];
            uint16_t soff = be16(fb + sec_off + 2u + (size_t)s * 3u + 1u);
            uint16_t send = (s + 1u < nsec)
                            ? be16(fb + sec_off + 2u + (size_t)(s + 1u) * 3u + 1u)
                            : coord_off;
            if (soff > send || (size_t)send > fb_len) {
                seterr(err, errlen,
                       "savf dspf: format %s section 0x%02x out of bounds",
                       fname, (unsigned)tag);
                return -1;
            }
            if (tag == 0x02u) {
                if (parse_sec_02(fmt, fb, fb_len, f_ext_off, soff, send,
                                 ca_mask, opt_map, rsp_map, err, errlen) != 0) {
                    return -1;
                }
            } else if (tag == 0x03u) {
                if (parse_sec_03(fmt, fb, soff, send, err, errlen) != 0) {
                    return -1;
                }
            } else if (tag == 0x18u) {
                if (parse_sec_18(fmt, fb, fb_len, f_ext_off, soff, send,
                                 opt_map, err, errlen) != 0) {
                    return -1;
                }
            }
        }
    }

    /* Emit all entries (data fields, literals, DATE/TIME) in exact FDT order
     * (exact DDS declaration / RPG buffer order). */
    fpos = fdt_hdr_len;
    while (fpos < fp_len) {
        uint16_t elen, ent_idx, fd_len, scr_w, f_in_off, f_out_off, f_blen;
        uint32_t sym_idx, doff;
        const uint8_t *fd;
        IbmiDspField *fld;
        uint8_t usage, dec, f13;
        uint8_t crow, ccol;
        int16_t fld_idx;

        if (fpos + 12u > fp_len) {
            seterr(err, errlen, "savf dspf: format %s FDT field truncated",
                   fname);
            return -1;
        }
        elen = be16(fp + fpos);
        if (elen < 12u || fpos + elen > fp_len) {
            seterr(err, errlen, "savf dspf: format %s FDT field len invalid",
                   fname);
            return -1;
        }
        ent_idx = be16(fp + fpos + 4u);
        sym_idx = be32(fp + fpos + 6u);
        fpos += elen;

        if (ent_idx == 0 || ent_idx > nfld) {
            seterr(err, errlen,
                   "savf dspf: format %s FDT ent_idx %u out of range (nfld=%u)",
                   fname, (unsigned)ent_idx, (unsigned)nfld);
            return -1;
        }
        if (fmt->field_count >= IBMI_DSP_MAX_FIELDS) {
            seterr(err, errlen, "savf dspf: format %s exceeds max fields (%u)",
                   fname, (unsigned)IBMI_DSP_MAX_FIELDS);
            return -1;
        }

        doff  = be32(fb + f_tbl_off + (size_t)(ent_idx - 1u) * 8u);
        scr_w = be16(fb + f_tbl_off + (size_t)(ent_idx - 1u) * 8u + 6u);
        if ((size_t)doff + 8u > fb_len) {
            seterr(err, errlen, "savf dspf: format %s ENT[%u] out of bounds",
                   fname, (unsigned)(ent_idx - 1u));
            return -1;
        }
        fd = fb + doff;
        fd_len = be16(fd + 0u);
        if (fd_len < 8u || (size_t)doff + fd_len > fb_len) {
            seterr(err, errlen, "savf dspf: format %s ENT[%u] length invalid",
                   fname, (unsigned)(ent_idx - 1u));
            return -1;
        }
        crow = fb[coord_off + 6u + (size_t)(ent_idx - 1u) * 2u];
        ccol = fb[coord_off + 6u + (size_t)(ent_idx - 1u) * 2u + 1u];

        if (fd[2] == 0x01u) {
            fld = &fmt->fields[fmt->field_count++];
            memset(fld, 0, sizeof(*fld));
            fld->buffer_offset = -1;
            fld->layout_status = IBMI_DSP_PROVEN;
            if (crow != 0xFFu || ccol != 0xFFu) {
                fld->row = crow;
                fld->col = (uint16_t)(ccol + 1u);
            }
            if (fd[3] == 0x40u) {
                fld->entry_kind = IBMI_DSP_ENTRY_SYSTEM;
                snprintf(fld->name, sizeof(fld->name), "DATE");
                fld->length = scr_w != 0 ? scr_w : 8u;
            } else if (fd[3] == 0x28u) {
                fld->entry_kind = IBMI_DSP_ENTRY_SYSTEM;
                snprintf(fld->name, sizeof(fld->name), "TIME");
                fld->length = scr_w != 0 ? scr_w : 8u;
            } else {
                const uint8_t *txt = NULL;
                fld->entry_kind = IBMI_DSP_ENTRY_LITERAL;
                fld->length = scr_w;
                if (scr_w > 0) {
                    if ((size_t)fd_len >= (size_t)scr_w + 2u
                            && be16(fd + fd_len - scr_w - 2u) == scr_w) {
                        txt = fd + fd_len - scr_w;
                    } else if ((size_t)fd_len >= (size_t)scr_w + 3u
                               && fd[fd_len - 1u] == 0x00u
                               && be16(fd + fd_len - scr_w - 3u) == scr_w) {
                        txt = fd + fd_len - scr_w - 1u;
                    }
                    if (txt != NULL) {
                        decode_ebcdic_raw(txt, scr_w, fld->text,
                                          sizeof(fld->text));
                    }
                }
            }
            continue;
        }

        if (fd_len < 16u || sym_idx == 0 || sym_idx > sym_cnt) {
            seterr(err, errlen,
                   "savf dspf: format %s FDT sym_idx %u out of range (%u)",
                   fname, (unsigned)sym_idx, (unsigned)sym_cnt);
            return -1;
        }
        if (lookup_usage(fd[2], &usage) != 0) {
            seterr(err, errlen,
                   "savf dspf: format %s ENT[%u] unsupported field type 0x%02x",
                   fname, (unsigned)(ent_idx - 1u), (unsigned)fd[2]);
            return -1;
        }

        f_in_off  = be16(fd + 6u);
        f_out_off = be16(fd + 8u);
        f_blen    = be16(fd + 10u);
        dec       = fd[12];
        f13       = fd[13];

        if (offset > 65535u - f_blen) {
            seterr(err, errlen, "savf dspf: format %s buffer exceeds 65535B",
                   fname);
            return -1;
        }
        if (f_in_off != 0xFFFFu) {
            uint32_t adj_in = out->indara ? f_in_off
                              : (f_in_off >= fmt->response_ind_count
                                 ? (uint32_t)(f_in_off - fmt->response_ind_count)
                                 : UINT32_MAX);
            if (adj_in != in_cur) {
                seterr(err, errlen,
                       "savf dspf: format %s field %u in_off %u != expected %u",
                       fname, (unsigned)fmt->field_count,
                       (unsigned)adj_in, (unsigned)in_cur);
                return -1;
            }
            in_cur += f_blen;
        }
        if (f_out_off != 0xFFFFu) {
            uint32_t adj_out = out->indara ? f_out_off
                               : (f_out_off >= fmt->option_ind_count
                                  ? (uint32_t)(f_out_off - fmt->option_ind_count)
                                  : UINT32_MAX);
            if (adj_out != out_cur) {
                seterr(err, errlen,
                       "savf dspf: format %s field %u out_off %u != expected %u",
                       fname, (unsigned)fmt->field_count,
                       (unsigned)adj_out, (unsigned)out_cur);
                return -1;
            }
            out_cur += f_blen;
        }

        fld_idx = (int16_t)fmt->field_count;
        fld = &fmt->fields[fmt->field_count++];
        memset(fld, 0, sizeof(*fld));
        decode_ebcdic_trimmed(sym_tbl + (size_t)(sym_idx - 1u) * 10u, 10u,
                              fld->name, sizeof(fld->name));
        fld->entry_kind = IBMI_DSP_ENTRY_FIELD;
        fld->usage = usage;
        fld->buffer_length = f_blen;
        fld->buffer_offset = (int32_t)offset;
        fld->layout_status = IBMI_DSP_PROVEN;
        offset += f_blen;

        if (crow != 0xFFu || ccol != 0xFFu) {
            fld->row = crow;
            fld->col = (uint16_t)(ccol + 1u);
        }

        if (dec == 0xFFu) {
            fld->type = (f13 == 0x10u) ? 'L' : 'A';
            fld->buffer_type = fld->type;
            fld->length = (scr_w != 0 && usage != IBMI_DSP_USAGE_HIDDEN)
                          ? scr_w : f_blen;
        } else {
            fld->type = (f13 == 0x03u) ? 'Y' : 'S';
            fld->buffer_type = 'S';
            fld->digits = f_blen;
            fld->decimals = dec;
            fld->length = (scr_w != 0 && usage != IBMI_DSP_USAGE_HIDDEN)
                          ? scr_w : f_blen;
        }
        if (usage == IBMI_DSP_USAGE_HIDDEN && f13 == 0x07u) {
            fld->sflrcdnbr = 1;
        }

        if (parse_field_dspatr_nd(fmt, fld_idx, fb, fb_len, f_ext_off,
                                  fd, fd_len, opt_map, err, errlen) != 0) {
            return -1;
        }
    }

    /* Cross-check decoded buffer sizes against IBM i format header lengths. */
    {
        uint32_t expect_in = in_len;
        uint32_t expect_out = out_len;
        if (!out->indara) {
            if (expect_in < fmt->response_ind_count
                    || expect_out < fmt->option_ind_count) {
                seterr(err, errlen,
                       "savf dspf: format %s header lengths smaller than inline inds",
                       fname);
                return -1;
            }
            expect_in -= fmt->response_ind_count;
            expect_out -= fmt->option_ind_count;
        }
        if (in_cur != expect_in || out_cur != expect_out) {
            seterr(err, errlen,
                   "savf dspf: format %s length mismatch (in %u/%u, out %u/%u)",
                   fname, (unsigned)in_cur, (unsigned)expect_in,
                   (unsigned)out_cur, (unsigned)expect_out);
            return -1;
        }
    }

    fmt->buffer_length = (uint16_t)offset;
    fmt->layout_status = IBMI_DSP_PROVEN;
    out->format_count++;
    return 0;
}

int ibmi_savf_parse_dspf_bytes(const char *dspf_name,
                               const uint8_t *raw, size_t raw_len,
                               IbmiDspFile *out, char *err, size_t errlen)
{
    size_t i;
    const uint8_t *d = raw;
    size_t d_len = raw_len;
    uint32_t off_ws, fmt_dir_off, fdt_sec_off, ws_total, flvl_off, nfmt, k;
    const uint8_t *ws, *fdt, *sym_tbl;
    size_t ws_avail, fdt_avail;
    uint32_t sym_off, sym_cnt, ca_mask, fdt_pos;
    uint16_t n_file_ind;
    uint8_t file_opt_map[100], file_rsp_map[100];
    int has_errsfl = 0;
    int last_sfl_idx = -1;

    if (dspf_name == NULL || dspf_name[0] == '\0' || raw == NULL || out == NULL) {
        seterr(err, errlen, "savf dspf: invalid arguments");
        return -1;
    }
    if (d_len < 0x2400u) {
        seterr(err, errlen, "savf dspf: %s truncated binary object (%zu bytes)",
               dspf_name, d_len);
        return -1;
    }
    if (be16(d + 0x2000u) != 0x4200u || be16(d + 0x2002u) != 0x4000u) {
        seterr(err, errlen,
               "savf dspf: %s missing workstation 0x42004000 header",
               dspf_name);
        return -1;
    }

    off_ws = be32(d + 0x2004u);
    if (off_ws > d_len - 0x2000u || d_len - 0x2000u - off_ws < 0x40u) {
        seterr(err, errlen, "savf dspf: %s workstation header out of bounds",
               dspf_name);
        return -1;
    }
    ws = d + 0x2000u + off_ws;
    ws_avail = d_len - 0x2000u - off_ws;
    fmt_dir_off = be32(ws + 0x00u);
    fdt_sec_off = be32(ws + 0x04u);
    ws_total    = be32(ws + 0x08u);
    flvl_off    = be32(ws + 0x0Cu);

    if (ws_total > ws_avail || fmt_dir_off >= flvl_off || flvl_off > ws_total
            || ((flvl_off - fmt_dir_off) % 16u) != 0
            || fdt_sec_off >= ws_total || ws_total - fdt_sec_off < 0x10u) {
        seterr(err, errlen, "savf dspf: %s corrupted workstation directory",
               dspf_name);
        return -1;
    }
    nfmt = (flvl_off - fmt_dir_off) / 16u;
    if (nfmt == 0) {
        seterr(err, errlen, "savf dspf: %s contains zero formats", dspf_name);
        return -1;
    }

    fdt = ws + fdt_sec_off;
    fdt_avail = ws_total - fdt_sec_off;
    fdt_pos = be16(fdt + 0x00u);
    sym_off = be32(fdt + 0x08u);
    n_file_ind = be16(fdt + 0x0Cu);
    if (fdt_pos < 0x10u || fdt_pos > sym_off || sym_off + 4u > fdt_avail) {
        seterr(err, errlen, "savf dspf: %s corrupted FDT header", dspf_name);
        return -1;
    }
    sym_cnt = be32(fdt + sym_off);
    if ((size_t)sym_cnt > (fdt_avail - sym_off - 4u) / 10u) {
        seterr(err, errlen, "savf dspf: %s symbol table out of bounds",
               dspf_name);
        return -1;
    }
    sym_tbl = fdt + sym_off + 4u;

    memset(file_opt_map, 0, sizeof(file_opt_map));
    memset(file_rsp_map, 0, sizeof(file_rsp_map));
    if (parse_fdt_indicators(fdt + 0x10u, fdt_pos - 0x10u, n_file_ind,
                             file_opt_map, file_rsp_map, err, errlen) != 0) {
        return -1;
    }

    ibmi_dsp_file_clear(out);
    decode_ebcdic_trimmed(d + 0x1024u, 10u, out->name, sizeof(out->name));
    out->rows = be16(ws + 0x32u);
    if (out->rows == 0) {
        out->rows = IBMI_DSP_SCREEN_ROWS;
    }
    out->cols = IBMI_DSP_SCREEN_COLS;
    out->indara = (d[0x230Fu] & 0x20u) != 0 ? 1u : 0u;
    ca_mask = ((uint32_t)ws[0x34u] << 16)
              | ((uint32_t)ws[0x35u] << 8)
              | (uint32_t)ws[0x36u];

    for (k = 0; k < nfmt; k++) {
        const uint8_t *de = ws + fmt_dir_off + (size_t)k * 16u;
        char fname[16];
        uint32_t foff = be32(de + 12u);
        uint32_t flen;
        const uint8_t *fp;

        decode_ebcdic_trimmed(de, 10u, fname, sizeof(fname));
        if (fdt_pos + 8u > sym_off) {
            seterr(err, errlen, "savf dspf: %s FDT format %u truncated",
                   dspf_name, (unsigned)k);
            ibmi_dsp_file_clear(out);
            return -1;
        }
        fp = fdt + fdt_pos;
        flen = be32(fp + 4u);
        if (flen < 12u || fdt_pos + flen > sym_off) {
            seterr(err, errlen, "savf dspf: %s FDT format %s length invalid",
                   dspf_name, fname);
            ibmi_dsp_file_clear(out);
            return -1;
        }
        fdt_pos += flen;

        if (fname[0] == '*') {
            if (eq_ci(fname, "*ERRSFL") || eq_ci(fname, "*ERRCTL")) {
                has_errsfl = 1;
            }
            continue;
        }
        if (foff >= ws_total) {
            seterr(err, errlen, "savf dspf: %s format %s offset out of bounds",
                   dspf_name, fname);
            ibmi_dsp_file_clear(out);
            return -1;
        }
        if (parse_one_format(out, fname, ws + foff, ws_total - foff,
                             fp, flen, sym_tbl, sym_cnt, ca_mask,
                             file_opt_map, file_rsp_map, &last_sfl_idx,
                             err, errlen) != 0) {
            ibmi_dsp_file_clear(out);
            return -1;
        }
    }

    if (last_sfl_idx >= 0) {
        seterr(err, errlen, "savf dspf: %s has unpaired SFL format %s",
               dspf_name, out->formats[last_sfl_idx].name);
        ibmi_dsp_file_clear(out);
        return -1;
    }
    if (out->format_count == 0) {
        seterr(err, errlen, "savf dspf: %s has no user record formats",
               dspf_name);
        ibmi_dsp_file_clear(out);
        return -1;
    }
    if (has_errsfl) {
        for (i = 0; i < out->format_count; i++) {
            out->formats[i].errsfl = 1;
        }
    }
    out->layout_status = IBMI_DSP_PROVEN;
    return 0;
}

int ibmi_savf_parse_dspf(const IbmiSavf *savf, const char *dspf_name,
                         IbmiDspFile *out, char *err, size_t errlen)
{
    size_t i;

    if (savf == NULL || dspf_name == NULL || dspf_name[0] == '\0'
            || out == NULL) {
        seterr(err, errlen, "savf dspf: invalid arguments");
        return -1;
    }

    /* Locate matching standalone 0x1901 DSPF item. */
    for (i = 0; i < savf->nitems; i++) {
        const IbmiSavfItem *it = &savf->items[i];
        const uint8_t *cand;
        char nm[16];
        if (it->item_type != 0x1901u || it->length < 0x2400u) {
            continue;
        }
        if (it->offset > savf->logical_size
                || it->length > savf->logical_size - it->offset) {
            continue;
        }
        cand = savf->logical + it->offset;
        if (be16(cand + 0x2000u) != 0x4200u
                || be16(cand + 0x2002u) != 0x4000u) {
            continue;
        }
        decode_ebcdic_trimmed(cand + 0x1024u, 10u, nm, sizeof(nm));
        if (eq_ci(nm, dspf_name)) {
            return ibmi_savf_parse_dspf_bytes(dspf_name, cand,
                                              (size_t)it->length,
                                              out, err, errlen);
        }
    }
    return 1; /* Not found */
}
