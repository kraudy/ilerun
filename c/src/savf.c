/* Uncompressed IBM i SAVF parsing; Python reference ibmi_savf.py. */
#include "ibmi_savf.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ebcdic_tables.h"

#define SAVF_RECORD 528u
#define SAVF_PAYLOAD 512u
#define SAVF_TRAILER 16u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    if (errlen == 0) return;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t be64(const uint8_t *p)
{
    return ((uint64_t)be32(p) << 32) | be32(p + 4);
}

static int decode_text(const uint8_t *p, size_t n, IbmiText *out,
                       const uint32_t *table, int trim_ws,
                       const uint8_t *ws)
{
    size_t i, start = 0, end = n;
    uint32_t *cp;
    if (n == 0) {
        out->cp = NULL;
        out->len = 0;
        return 0;
    }
    cp = malloc(n * sizeof(*cp));
    if (cp == NULL) return -1;
    for (i = 0; i < n; i++) cp[i] = table[p[i]];
    if (trim_ws) {
        while (end > start && ws[p[end - 1]]) end--;
        while (start < end && ws[p[start]]) start++;
    }
    if (start != 0 || end != n) {
        memmove(cp, cp + start, (end - start) * sizeof(*cp));
    }
    out->cp = cp;
    out->len = end - start;
    return 0;
}

static void free_text(IbmiText *t)
{
    free(t->cp);
    t->cp = NULL;
    t->len = 0;
}

int ibmi_savf_parse(const uint8_t *physical, size_t size, IbmiSavf *savf,
                    char *err, size_t errlen)
{
    size_t i, nlogical, offset, first_item;
    uint32_t length32, total_length32;
    uint64_t length, total_length, packed_length;
    IbmiSavfItem *items = NULL;
    size_t nitems = 0, cap = 0;

    memset(savf, 0, sizeof(*savf));
    if (errlen) err[0] = '\0';
    if (size == 0 || size % SAVF_RECORD != 0) {
        seterr(err, errlen, "SAVF size must be a nonzero multiple of 528");
        return -1;
    }
    savf->physical = malloc(size ? size : 1);
    if (savf->physical == NULL) {
        seterr(err, errlen, "out of memory");
        return -1;
    }
    memcpy(savf->physical, physical, size);
    savf->physical_size = size;

    nlogical = (size / SAVF_RECORD) * SAVF_PAYLOAD;
    savf->logical = malloc(nlogical ? nlogical : 1);
    if (savf->logical == NULL) {
        seterr(err, errlen, "out of memory");
        ibmi_savf_free(savf);
        return -1;
    }
    savf->logical_size = nlogical;
    for (i = 0; i < size / SAVF_RECORD; i++) {
        memcpy(savf->logical + i * SAVF_PAYLOAD,
               savf->physical + i * SAVF_RECORD, SAVF_PAYLOAD);
    }
    if (nlogical < SAVF_PAYLOAD || nlogical % SAVF_PAYLOAD != 0) {
        seterr(err, errlen, "logical SAVF size must be a multiple of 512");
        ibmi_savf_free(savf);
        return -1;
    }
    first_item = be32(savf->logical + 0x34);
    if (first_item == 0) first_item = SAVF_PAYLOAD;
    if (first_item < SAVF_PAYLOAD || first_item % SAVF_PAYLOAD != 0) {
        seterr(err, errlen, "unsupported first-item offset");
        ibmi_savf_free(savf);
        return -1;
    }
    offset = first_item;
    while (offset < nlogical) {
        const uint8_t *p;
        IbmiSavfItem item;
        if (offset + SAVF_PAYLOAD > nlogical) {
            seterr(err, errlen, "truncated SAVF item header");
            goto fail;
        }
        p = savf->logical + offset;
        if (!(p[0] == 0xff && p[1] == 0xff && p[2] == 0xff && p[3] == 0xff)) {
            seterr(err, errlen, "missing item marker at logical 0x%zx",
                   offset);
            goto fail;
        }
        memset(&item, 0, sizeof(item));
        item.offset = offset;
        if (decode_text(p + 4, 10, &item.name, ibmi_cp037,
                        1, ibmi_cp037_ws) != 0) {
            seterr(err, errlen, "out of memory");
            goto fail;
        }
        item.item_type = ((uint32_t)p[0x22] << 8) | p[0x23];
        item.srds_offset = be32(p + 0x24) & 0x00FFFFFFu;
        item.header_occupation = be32(p + 0x44);
        length32 = be32(p + 0x48);
        length = ((uint64_t)length32 + 1) * SAVF_PAYLOAD;
        item.length = length;
        item.end = (uint64_t)offset + length;
        item.metadata_length = be32(p + 0x56);
        total_length32 = be32(p + 0xCC);
        total_length = (uint64_t)total_length32 * SAVF_PAYLOAD;
        item.total_length = total_length;
        packed_length = be64(p + 0x170) + SAVF_PAYLOAD;
        if (packed_length != SAVF_PAYLOAD) {
            seterr(err, errlen,
                   "item is packed/compressed; only uncompressed save "
                   "files are supported");
            free_text(&item.name);
            goto fail;
        }
        if (item.length != item.total_length) {
            seterr(err, errlen, "item length mismatch: stored 0x%llx, "
                   "total 0x%llx", (unsigned long long)item.length,
                   (unsigned long long)item.total_length);
            free_text(&item.name);
            goto fail;
        }
        if (length == 0 || length % SAVF_PAYLOAD != 0
                || length > (uint64_t)nlogical - offset) {
            seterr(err, errlen, "invalid length for item");
            free_text(&item.name);
            goto fail;
        }
        if (nitems == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            IbmiSavfItem *grown = realloc(items, ncap * sizeof(*items));
            if (grown == NULL) {
                seterr(err, errlen, "out of memory");
                free_text(&item.name);
                goto fail;
            }
            items = grown;
            cap = ncap;
        }
        items[nitems++] = item;
        offset += (size_t)length;
    }
    if (offset != nlogical) {
        seterr(err, errlen, "item chain does not cover the logical stream");
        goto fail;
    }
    savf->items = items;
    savf->nitems = nitems;
    return 0;

fail:
    for (i = 0; i < nitems; i++) free_text(&items[i].name);
    free(items);
    ibmi_savf_free(savf);
    return -1;
}

static int text_equal_ci(const IbmiText *a, const char *b)
{
    size_t i, n = strlen(b);
    size_t start = 0, end = a->len;
    while (end > start && (a->cp[end - 1] == ' ' || a->cp[end - 1] == '\t'
                           || a->cp[end - 1] == '\r' || a->cp[end - 1] == '\n'))
        end--;
    while (start < end && (a->cp[start] == ' ' || a->cp[start] == '\t'
                           || a->cp[start] == '\r' || a->cp[start] == '\n'))
        start++;
    if (end - start != n) return 0;
    for (i = 0; i < n; i++) {
        uint32_t c = a->cp[start + i];
        if (c > 0x7f || toupper((int)c) != (unsigned char)b[i]) return 0;
    }
    return 1;
}

int ibmi_savf_find_item(const IbmiSavf *savf, const char *name,
                        const IbmiSavfItem **item_out,
                        const uint8_t **bytes_out, size_t *len_out,
                        char *err, size_t errlen)
{
    static const struct {
        const char *suffix;
        uint32_t item_type;
    } type_table[] = {
        { "PGM",    0x0201u },
        { "SRVPGM", 0x0203u },
        { "MODULE", 0x0301u },
        { "PF",     0x0B90u },
        { "FILE",   0x1901u },
        { "DTAARA", 0x190Au },
    };
    size_t i;
    char upper[64];
    char *colon;
    uint32_t want_type = 0;

    if (savf == NULL || name == NULL || name[0] == '\0') {
        seterr(err, errlen, "invalid save-file lookup arguments");
        return -1;
    }
    if (strlen(name) >= sizeof(upper)) {
        seterr(err, errlen, "object name too long");
        return -1;
    }
    for (i = 0; name[i]; i++) upper[i] = (char)toupper((unsigned char)name[i]);
    upper[i] = '\0';
    colon = strchr(upper, ':');
    if (colon != NULL) {
        size_t t;
        *colon++ = '\0';
        for (t = 0; t < sizeof(type_table) / sizeof(type_table[0]); t++) {
            if (strcmp(colon, type_table[t].suffix) == 0) {
                want_type = type_table[t].item_type;
                break;
            }
        }
        if (want_type == 0) {
            seterr(err, errlen, "unsupported save-file object type %s", colon);
            return -1;
        }
    }
    for (i = 0; i < savf->nitems; i++) {
        if (text_equal_ci(&savf->items[i].name, upper)
                && (want_type == 0 || savf->items[i].item_type == want_type)) {
            if (item_out != NULL) *item_out = &savf->items[i];
            if (bytes_out != NULL) {
                *bytes_out = savf->logical + savf->items[i].offset;
            }
            if (len_out != NULL) *len_out = (size_t)savf->items[i].length;
            return 0;
        }
    }
    seterr(err, errlen, "%s not found in save file", name);
    return -1;
}

int ibmi_savf_extract(IbmiSavf *savf, const char *name,
                      uint8_t **out, size_t *outlen,
                      char *err, size_t errlen)
{
    const IbmiSavfItem *item = NULL;
    const uint8_t *view = NULL;
    size_t n = 0;
    uint8_t *copy;

    if (ibmi_savf_find_item(savf, name, &item, &view, &n, err, errlen) != 0) {
        return -1;
    }
    copy = malloc(n ? n : 1);
    if (copy == NULL) {
        seterr(err, errlen, "out of memory");
        return -1;
    }
    if (n != 0) {
        memcpy(copy, view, n);
    }
    free(savf->extracted);
    savf->extracted = copy;
    savf->extracted_size = n;
    free_text(&savf->selected);
    if (item->name.len != 0) {
        savf->selected.cp = malloc(item->name.len * sizeof(uint32_t));
        if (savf->selected.cp == NULL) {
            seterr(err, errlen, "out of memory");
            return -1;
        }
        memcpy(savf->selected.cp, item->name.cp,
               item->name.len * sizeof(uint32_t));
    }
    savf->selected.len = item->name.len;
    *out = copy;
    *outlen = n;
    return 0;
}

static int validate_packed_bcd(const uint8_t *p, uint8_t digits,
                               uint16_t packed_len)
{
    size_t i;
    uint8_t sign;
    if (packed_len == 0 || (digits % 2u == 0u && (p[0] >> 4) != 0u)) {
        return -1;
    }
    for (i = 0; i + 1u < packed_len; i++) {
        if ((p[i] >> 4) > 9u || (p[i] & 0x0Fu) > 9u) {
            return -1;
        }
    }
    if ((p[packed_len - 1u] >> 4) > 9u) {
        return -1;
    }
    sign = (uint8_t)(p[packed_len - 1u] & 0x0Fu);
    return (sign >= 0xAu) ? 0 : -1;
}

int ibmi_dtaara_parse(const uint8_t *raw, size_t size, IbmiDtaara *out,
                      char *err, size_t errlen)
{
    uint32_t item_type, mi_type, meta_len, space_size;
    size_t payload_off, avail, i, end;
    const uint8_t *p;

    if (errlen) err[0] = '\0';
    if (raw == NULL || out == NULL) {
        seterr(err, errlen, "dtaara: null input");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (size < 0x2004u) {
        seterr(err, errlen, "dtaara: truncated object (%zu bytes)", size);
        return -1;
    }
    if (!(raw[0] == 0xffu && raw[1] == 0xffu
          && raw[2] == 0xffu && raw[3] == 0xffu)) {
        seterr(err, errlen, "dtaara: missing SAVF item marker");
        return -1;
    }
    item_type = ((uint32_t)raw[0x22] << 8) | raw[0x23];
    if (item_type != 0x190Au) {
        seterr(err, errlen, "dtaara: expected item type 0x190a, got 0x%04x",
               item_type);
        return -1;
    }
    meta_len = be32(raw + 0x56);
    if (meta_len < 0x1000u || meta_len > size - 0x1004u) {
        seterr(err, errlen, "dtaara: invalid metadata length 0x%x", meta_len);
        return -1;
    }
    mi_type = ((uint32_t)raw[0x1022] << 8) | raw[0x1023];
    if (mi_type != 0x190Au) {
        seterr(err, errlen, "dtaara: MI header type 0x%04x is not *DTAARA",
               mi_type);
        return -1;
    }
    payload_off = 0x1000u + (size_t)meta_len;
    space_size = be32(raw + 0x1044);
    if (space_size < 4u || (size_t)space_size > size - payload_off) {
        seterr(err, errlen, "dtaara: invalid associated space size 0x%x",
               space_size);
        return -1;
    }
    /* Decode 30-byte EBCDIC object name from MI header (+0x1024). */
    end = 30u;
    while (end > 0 && ibmi_cp037_ws[raw[0x1024u + end - 1u]]) end--;
    for (i = 0; i < end && i + 1u < sizeof(out->name); i++) {
        uint32_t cp = ibmi_cp037[raw[0x1024u + i]];
        out->name[i] = (cp >= 0x20u && cp <= 0x7eu) ? (char)cp : '?';
    }
    out->name[i] = '\0';

    p = raw + payload_off;
    avail = (size_t)space_size;
    switch (p[0]) {
    case IBMI_DTAARA_DEC: {
        uint8_t dec = p[1];
        uint8_t dig = p[2];
        uint16_t plen;
        if (dig == 0u || dig > 24u || dec > 9u || dec > dig) {
            seterr(err, errlen, "dtaara %s: invalid *DEC(%u,%u)",
                   out->name, (unsigned)dig, (unsigned)dec);
            return -1;
        }
        plen = (uint16_t)(dig / 2u + 1u);
        if (3u + (size_t)plen > avail) {
            seterr(err, errlen, "dtaara %s: truncated *DEC payload", out->name);
            return -1;
        }
        if (validate_packed_bcd(p + 3, dig, plen) != 0) {
            seterr(err, errlen, "dtaara %s: invalid packed BCD in *DEC(%u,%u)",
                   out->name, (unsigned)dig, (unsigned)dec);
            return -1;
        }
        out->type = IBMI_DTAARA_DEC;
        out->digits = dig;
        out->decimals = dec;
        out->length = plen;
        memcpy(out->value, p + 3, plen);
        return 0;
    }
    case IBMI_DTAARA_CHAR: {
        uint16_t clen = (uint16_t)(((uint16_t)p[1] << 8) | p[2]);
        if (clen == 0u || clen > IBMI_DTAARA_MAX_BYTES
                || 3u + (size_t)clen > avail) {
            seterr(err, errlen, "dtaara %s: invalid *CHAR length %u",
                   out->name, (unsigned)clen);
            return -1;
        }
        out->type = IBMI_DTAARA_CHAR;
        out->length = clen;
        memcpy(out->value, p + 3, clen);
        return 0;
    }
    case IBMI_DTAARA_LGL: {
        uint16_t llen = (uint16_t)(((uint16_t)p[1] << 8) | p[2]);
        if (llen != 1u || avail < 4u || (p[3] != 0xF0u && p[3] != 0xF1u)) {
            seterr(err, errlen, "dtaara %s: invalid *LGL payload (len=%u val=0x%02x)",
                   out->name, (unsigned)llen, (unsigned)p[3]);
            return -1;
        }
        out->type = IBMI_DTAARA_LGL;
        out->length = 1u;
        out->value[0] = p[3];
        return 0;
    }
    default:
        seterr(err, errlen, "dtaara %s: unsupported type tag 0x%02x",
               out->name, (unsigned)p[0]);
        return -1;
    }
}

typedef struct {
    uint16_t mi_type;
    IbmiFieldType dds_type;
    uint16_t internal_len; /* 0 = same as external byte length */
    uint16_t external_len; /* 0 = variable from FDT */
} MiFieldTypeSpec;

static const MiFieldTypeSpec mi_field_types[] = {
    { 0x0000u, IBMI_FIELD_BIN,       0u,  0u  },
    { 0x0002u, IBMI_FIELD_ZONED,     0u,  0u  },
    { 0x0003u, IBMI_FIELD_PACKED,    0u,  0u  },
    { 0x0004u, IBMI_FIELD_CHAR,      0u,  0u  },
    { 0x8004u, IBMI_FIELD_VARCHAR,   0u,  0u  },
    { 0x000Bu, IBMI_FIELD_DATE,      4u,  10u },
    { 0x000Cu, IBMI_FIELD_TIME,      3u,  8u  },
    { 0x000Du, IBMI_FIELD_TIMESTAMP, 10u, 26u },
};

static const MiFieldTypeSpec *find_mi_field_type(uint16_t mi_type)
{
    size_t i;
    for (i = 0; i < sizeof(mi_field_types) / sizeof(mi_field_types[0]); i++) {
        if (mi_field_types[i].mi_type == mi_type) {
            return &mi_field_types[i];
        }
    }
    return NULL;
}

static const MiFieldTypeSpec *find_dds_field_type(IbmiFieldType dds_type)
{
    size_t i;
    for (i = 0; i < sizeof(mi_field_types) / sizeof(mi_field_types[0]); i++) {
        if (mi_field_types[i].dds_type == dds_type) {
            return &mi_field_types[i];
        }
    }
    return NULL;
}

static int decode_ebcdic_ident(const uint8_t *src, size_t n,
                               char *out, size_t out_cap)
{
    size_t i;
    if (out_cap == 0) return -1;
    while (n > 0 && ibmi_cp037_ws[src[n - 1u]]) n--;
    if (n + 1u > out_cap) return -1;
    for (i = 0; i < n; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        if (cp < 0x20u || cp > 0x7eu) return -1;
        out[i] = (char)cp;
    }
    out[n] = '\0';
    return 0;
}

static void upper_copy(const char *src, char *dst, size_t cap)
{
    size_t i = 0;
    if (cap == 0) return;
    while (src[i] != '\0' && i + 1u < cap) {
        dst[i] = (char)toupper((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

/* Convert IBM i internal 4-byte Scaliger Julian Day Number (1721426..5373484 =
 * 0001-01-01..9999-12-31) to 10-byte EBCDIC ISO date "YYYY-MM-DD". */
static int decode_jdn_to_ebcdic_date(uint32_t jdn, uint8_t out[10])
{
    uint32_t a, b, c, d, e, m, day, month, year;
    if (jdn < 1721426u || jdn > 5373484u) return -1;
    a = jdn + 32044u;
    b = (4u * a + 3u) / 146097u;
    c = a - (146097u * b) / 4u;
    d = (4u * c + 3u) / 1461u;
    e = c - (1461u * d) / 4u;
    m = (5u * e + 2u) / 153u;
    day = e - (153u * m + 2u) / 5u + 1u;
    month = m + 3u - 12u * (m / 10u);
    year = 100u * b + d - 4800u + (m / 10u);
    if (year < 1u || year > 9999u || month < 1u || month > 12u
            || day < 1u || day > 31u) {
        return -1;
    }
    out[0] = (uint8_t)(0xF0u + (year / 1000u) % 10u);
    out[1] = (uint8_t)(0xF0u + (year / 100u) % 10u);
    out[2] = (uint8_t)(0xF0u + (year / 10u) % 10u);
    out[3] = (uint8_t)(0xF0u + year % 10u);
    out[4] = 0x60u; /* EBCDIC '-' */
    out[5] = (uint8_t)(0xF0u + month / 10u);
    out[6] = (uint8_t)(0xF0u + month % 10u);
    out[7] = 0x60u; /* EBCDIC '-' */
    out[8] = (uint8_t)(0xF0u + day / 10u);
    out[9] = (uint8_t)(0xF0u + day % 10u);
    return 0;
}

/* Convert 3-byte packed BCD HH MM SS (IBM i internal TIME / TIMESTAMP time)
 * to 8-byte EBCDIC ISO time "HH.MM.SS". */
static int decode_bcd_time_to_ebcdic(const uint8_t in[3], uint8_t out[8],
                                     int allow_24)
{
    unsigned h1 = (in[0] >> 4) & 0x0Fu, h2 = in[0] & 0x0Fu;
    unsigned m1 = (in[1] >> 4) & 0x0Fu, m2 = in[1] & 0x0Fu;
    unsigned s1 = (in[2] >> 4) & 0x0Fu, s2 = in[2] & 0x0Fu;
    unsigned hh, mm, ss;
    if (h1 > 9u || h2 > 9u || m1 > 9u || m2 > 9u || s1 > 9u || s2 > 9u) {
        return -1;
    }
    hh = h1 * 10u + h2;
    mm = m1 * 10u + m2;
    ss = s1 * 10u + s2;
    if (mm > 59u || ss > 59u) return -1;
    if (hh > 24u || (hh == 24u && (!allow_24 || mm != 0u || ss != 0u))) {
        return -1;
    }
    out[0] = (uint8_t)(0xF0u + h1);
    out[1] = (uint8_t)(0xF0u + h2);
    out[2] = 0x4Bu; /* EBCDIC '.' */
    out[3] = (uint8_t)(0xF0u + m1);
    out[4] = (uint8_t)(0xF0u + m2);
    out[5] = 0x4Bu; /* EBCDIC '.' */
    out[6] = (uint8_t)(0xF0u + s1);
    out[7] = (uint8_t)(0xF0u + s2);
    return 0;
}

/* Convert 10-byte IBM i internal TIMESTAMP (4B JDN + 6B BCD HHMMSSmmmmmm)
 * to 26-byte EBCDIC ISO timestamp "YYYY-MM-DD-HH.MM.SS.MMMMMM". */
static int decode_ts_to_ebcdic(const uint8_t in[10], uint8_t out[26])
{
    size_t i;
    if (decode_jdn_to_ebcdic_date(be32(in), out) != 0) return -1;
    out[10] = 0x60u; /* EBCDIC '-' */
    if (decode_bcd_time_to_ebcdic(in + 4, out + 11, 0) != 0) return -1;
    out[19] = 0x4Bu; /* EBCDIC '.' */
    for (i = 0; i < 3u; i++) {
        unsigned hi = (in[7u + i] >> 4) & 0x0Fu;
        unsigned lo = in[7u + i] & 0x0Fu;
        if (hi > 9u || lo > 9u) return -1;
        out[20u + i * 2u] = (uint8_t)(0xF0u + hi);
        out[21u + i * 2u] = (uint8_t)(0xF0u + lo);
    }
    return 0;
}

static int find_next_qsr_space(const IbmiSavf *savf, size_t *item_idx,
                               const uint8_t **qsr_out,
                               size_t *qsr_len_out, uint32_t *nobj_out)
{
    size_t i;
    if (savf == NULL || savf->logical == NULL || item_idx == NULL) return 1;
    for (i = *item_idx; i < savf->nitems; i++) {
        const IbmiSavfItem *it = &savf->items[i];
        const uint8_t *qsr;
        size_t qlen;
        uint32_t nobj;
        if (it->item_type != 0x19DBu) continue;
        if (it->offset > savf->logical_size
                || it->length > savf->logical_size - it->offset) {
            return -1;
        }
        qsr = savf->logical + it->offset;
        qlen = (size_t)it->length;
        if (qlen < 0x2070u) return -1;
        nobj = be32(qsr + 0x202Au);
        if ((size_t)nobj > (qlen - 0x2070u) / 0x97u) return -1;
        *item_idx = i + 1u;
        *qsr_out = qsr;
        *qsr_len_out = qlen;
        *nobj_out = nobj;
        return 0;
    }
    *item_idx = savf->nitems;
    return 1;
}

static int has_standalone_device_file(const IbmiSavf *savf,
                                      const char *upper_name)
{
    size_t i;
    for (i = 0; i < savf->nitems; i++) {
        if (savf->items[i].item_type == 0x1901u
                && text_equal_ci(&savf->items[i].name, upper_name)) {
            return 1;
        }
    }
    return 0;
}

static int parse_fd_layout(const uint8_t *fd, size_t fd_len,
                           const char *obj_name, IbmiStoreLayout *layout,
                           char *base_lib, size_t base_lib_cap,
                           char *err, size_t errlen)
{
    uint8_t flags, uniq_byte;
    uint32_t fmt_sec;
    uint16_t nkeys, key_off, rlen, nfld, k;
    const uint8_t *fh, *fp, *fend;

    memset(layout, 0, sizeof(*layout));
    if (base_lib != NULL && base_lib_cap > 0) base_lib[0] = '\0';
    if (fd_len < 0x3a0u) {
        seterr(err, errlen, "db file %s: descriptor too small (0x%zx)",
               obj_name, fd_len);
        return -1;
    }
    flags = fd[0x40];
    if ((flags & 0xDDu) != 0xC0u || fd[0x1d] != 0x9Cu
            || (fd[0x1f] != 0x40u && fd[0x1f] != 0x10u)) {
        seterr(err, errlen, "db file %s: unrecognized descriptor header "
               "(flags=0x%02x sig=%02x%02x%02x%02x)",
               obj_name, (unsigned)flags, (unsigned)fd[0x1c], (unsigned)fd[0x1d],
               (unsigned)fd[0x1e], (unsigned)fd[0x1f]);
        return -1;
    }
    if (fd[0x1c] != 0xFFu || fd[0x47] != 1u) {
        seterr(err, errlen, "db file %s: SQL views and multi-format files are "
               "not supported as direct stores (hdr=0x%02x fmts=%u)",
               obj_name, (unsigned)fd[0x1c], (unsigned)fd[0x47]);
        return -1;
    }
    fmt_sec = be32(fd + 0x10u);
    if (fmt_sec < 0x3a0u || fmt_sec > fd_len - 0xB0u) {
        seterr(err, errlen, "db file %s: invalid format section offset 0x%x",
               obj_name, fmt_sec);
        return -1;
    }
    fh = fd + fmt_sec + 0x60u;
    fend = fd + fd_len;
    if ((size_t)(fend - fh) < 0x4Fu) {
        seterr(err, errlen, "db file %s: truncated record format header",
               obj_name);
        return -1;
    }
    snprintf(layout->name, sizeof(layout->name), "%s", obj_name);
    snprintf(layout->provenance, sizeof(layout->provenance), "native-savf-binary");
    layout->logical = (flags & 0x20u) != 0u ? 1 : 0;
    uniq_byte = fd[0x4c];
    layout->unique = (uniq_byte & 0x10u) != 0u ? 1 : 0;

    if (decode_ebcdic_ident(fh + 4u, 10u, layout->format,
                            sizeof(layout->format)) != 0
            || layout->format[0] == '\0') {
        seterr(err, errlen, "db file %s: invalid record format name", obj_name);
        return -1;
    }
    rlen = be16(fh + 2u);
    nfld = be16(fh + 0x4Du);
    if (rlen == 0u || nfld == 0u || nfld > IBMI_STORE_MAX_FIELDS) {
        seterr(err, errlen, "db file %s: invalid record length %u or field count %u",
               obj_name, (unsigned)rlen, (unsigned)nfld);
        return -1;
    }
    layout->record_length = rlen;
    layout->field_count = nfld;

    if (layout->logical) {
        if (fmt_sec < 0x70u) {
            seterr(err, errlen, "db file %s: missing based-on PF descriptor",
                   obj_name);
            return -1;
        }
        if (decode_ebcdic_ident(fd + fmt_sec - 0x70u, 10u,
                                layout->physical_file,
                                sizeof(layout->physical_file)) != 0
                || layout->physical_file[0] == '\0') {
            seterr(err, errlen, "db file %s: invalid based-on PF name", obj_name);
            return -1;
        }
        if (base_lib != NULL && base_lib_cap > 0) {
            if (decode_ebcdic_ident(fd + fmt_sec - 0x66u, 10u,
                                    base_lib, base_lib_cap) != 0) {
                base_lib[0] = '\0';
            }
        }
    }

    fp = fh + 0x4Fu;
    for (k = 0; k < nfld; k++) {
        uint16_t elen, mi_type, ioff, ooff, blen, dig, dec;
        const MiFieldTypeSpec *tspec;
        IbmiStoreField *f = &layout->fields[k];
        if ((size_t)(fend - fp) < 0x24u) {
            seterr(err, errlen, "db file %s: truncated field entry %u",
                   obj_name, (unsigned)k);
            return -1;
        }
        elen = be16(fp);
        if (elen < 0x24u || (size_t)elen > (size_t)(fend - fp)) {
            seterr(err, errlen, "db file %s: field %u has invalid length 0x%x",
                   obj_name, (unsigned)k, (unsigned)elen);
            return -1;
        }
        if (decode_ebcdic_ident(fp + 2u, 10u, f->name, sizeof(f->name)) != 0
                || f->name[0] == '\0') {
            seterr(err, errlen, "db file %s: field %u has invalid name",
                   obj_name, (unsigned)k);
            return -1;
        }
        mi_type = be16(fp + 0x16u);
        ioff = be16(fp + 0x19u);
        ooff = be16(fp + 0x1Bu);
        blen = be16(fp + 0x1Du);
        dig = be16(fp + 0x1Fu);
        dec = be16(fp + 0x21u);
        tspec = find_mi_field_type(mi_type);
        if (tspec == NULL) {
            seterr(err, errlen, "db file %s: field %s has unsupported MI type 0x%04x",
                   obj_name, f->name, (unsigned)mi_type);
            return -1;
        }
        if (ioff != ooff || blen == 0u || (uint32_t)ioff + (uint32_t)blen > rlen) {
            seterr(err, errlen, "db file %s: field %s offset/len out of range "
                   "(io=%u oo=%u len=%u rlen=%u)",
                   obj_name, f->name, (unsigned)ioff, (unsigned)ooff,
                   (unsigned)blen, (unsigned)rlen);
            return -1;
        }
        if (tspec->external_len != 0u && blen != tspec->external_len) {
            seterr(err, errlen, "db file %s: field %s temporal width %u != %u",
                   obj_name, f->name, (unsigned)blen,
                   (unsigned)tspec->external_len);
            return -1;
        }
        if (tspec->dds_type == IBMI_FIELD_BIN
                && blen != 2u && blen != 4u && blen != 8u) {
            seterr(err, errlen, "db file %s: field %s invalid binary width %u",
                   obj_name, f->name, (unsigned)blen);
            return -1;
        }
        if (tspec->dds_type == IBMI_FIELD_VARCHAR && blen < 2u) {
            seterr(err, errlen, "db file %s: field %s invalid varchar width %u",
                   obj_name, f->name, (unsigned)blen);
            return -1;
        }
        if (tspec->dds_type == IBMI_FIELD_PACKED
                && blen != (uint16_t)(((uint32_t)dig + 2u) / 2u)) {
            seterr(err, errlen, "db file %s: field %s packed digits %u mismatch len %u",
                   obj_name, f->name, (unsigned)dig, (unsigned)blen);
            return -1;
        }
        if (tspec->dds_type == IBMI_FIELD_ZONED && dig > blen) {
            seterr(err, errlen, "db file %s: field %s zoned digits %u > len %u",
                   obj_name, f->name, (unsigned)dig, (unsigned)blen);
            return -1;
        }
        f->type = tspec->dds_type;
        f->offset = ioff;
        f->length = blen;
        f->digits = (tspec->dds_type == IBMI_FIELD_PACKED
                     || tspec->dds_type == IBMI_FIELD_ZONED
                     || tspec->dds_type == IBMI_FIELD_BIN) ? dig : 0u;
        f->decimals = (tspec->dds_type == IBMI_FIELD_PACKED
                       || tspec->dds_type == IBMI_FIELD_ZONED) ? dec : 0u;
        fp += elen;
    }

    nkeys = be16(fd + 0x48u);
    key_off = be16(fd + 0x196u);
    if ((flags & 0x02u) != 0u) {
        size_t kt_off;
        if (nkeys == 0u || nkeys > IBMI_STORE_MAX_KEYS || key_off == 0u) {
            seterr(err, errlen, "db file %s: keyed file missing key table "
                   "(nkeys=%u key_off=0x%x)", obj_name, (unsigned)nkeys,
                   (unsigned)key_off);
            return -1;
        }
        kt_off = 0x40u + (size_t)key_off;
        if (kt_off > fmt_sec || (size_t)nkeys * 16u > fmt_sec - kt_off) {
            seterr(err, errlen, "db file %s: key table out of bounds", obj_name);
            return -1;
        }
        layout->key_count = nkeys;
        for (k = 0; k < nkeys; k++) {
            const uint8_t *ke = fd + kt_off + (size_t)k * 16u;
            char knm[IBMI_STORE_MAX_NAME];
            uint8_t fidx1 = ke[12];
            uint8_t kflags = ke[13];
            if (decode_ebcdic_ident(ke, 10u, knm, sizeof(knm)) != 0
                    || fidx1 == 0u || (size_t)(fidx1 - 1u) >= layout->field_count
                    || strcmp(layout->fields[fidx1 - 1u].name, knm) != 0) {
                seterr(err, errlen, "db file %s: key[%u] '%s' idx %u mismatch",
                       obj_name, (unsigned)k, knm, (unsigned)fidx1);
                return -1;
            }
            layout->keys[k].field_index = (uint16_t)(fidx1 - 1u);
            layout->keys[k].descending = (kflags & 0x80u) != 0u ? 1 : 0;
        }
    } else if (nkeys != 0u) {
        seterr(err, errlen, "db file %s: non-keyed file reports %u keys",
               obj_name, (unsigned)nkeys);
        return -1;
    }

    return 0;
}

typedef struct {
    uint32_t ioff;
    uint16_t alloc_inline;
    uint16_t aux_idx;
    uint8_t is_varlen;
    uint8_t nullable;
} DsFieldInfo;

static int decode_varlen_field(const uint8_t *ds, size_t ds_len,
                               const uint8_t *slot, uint32_t slot_stride,
                               const IbmiStoreField *f,
                               const DsFieldInfo *fi,
                               uint16_t aux_col_count,
                               uint8_t *dst,
                               const char *table_name,
                               char *err, size_t errlen)
{
    uint16_t vhdr, max_chars;
    if (f->length < 2u || fi->ioff + 2u > slot_stride) {
        seterr(err, errlen, "dataspace %s: varchar %s header out of range",
               table_name, f->name);
        return -1;
    }
    max_chars = (uint16_t)(f->length - 2u);
    memset(dst + 2u, 0x40, max_chars);
    vhdr = be16(slot + fi->ioff);
    if ((vhdr & 0x8000u) == 0u) {
        /* Inline storage: 2-byte BE length + inline bytes in fixed slot. */
        if (vhdr > fi->alloc_inline || vhdr > max_chars
                || fi->ioff + 2u + vhdr > slot_stride) {
            seterr(err, errlen, "dataspace %s: inline varchar %s length %u out of range",
                   table_name, f->name, (unsigned)vhdr);
            return -1;
        }
        dst[0] = (uint8_t)(vhdr >> 8);
        dst[1] = (uint8_t)(vhdr & 0xFFu);
        if (vhdr > 0u) {
            memcpy(dst + 2u, slot + fi->ioff + 2u, vhdr);
        }
        return 0;
    }
    /* Out-of-line auxiliary varlen segment (0x00130008 page).
     * Slot prefix bytes [1..2]=aux_page, [3..6]=aux_off, [7..8]=aux_len.
     * Aux entry layout (proven on DEPARTMENT N=1 and CUSTMAS N=2):
     *   [0..3]              4B BE RRN
     *   [4 .. 4+2*N-1]      N big-endian uint16 cumulative end offsets
     *   [4+2*N .. end-5]    concatenated field bytes (field k = [cum[k-2]..cum[k-1]))
     *   [end-5 .. end-1]    4B BE RRN + 0x73 trailer. */
    {
        uint16_t aux_page, aux_len, col_idx, ncols, start_off, end_off, vlen;
        uint32_t aux_off;
        size_t page_off, hdr_bytes;
        const uint8_t *p, *end;
        if (slot_stride < 9u) {
            seterr(err, errlen, "dataspace %s: aux varchar %s slot too small",
                   table_name, f->name);
            return -1;
        }
        aux_page = be16(slot + 1u);
        aux_off = be32(slot + 3u);
        aux_len = be16(slot + 7u);
        if (aux_page == 0u || aux_len < 6u) {
            seterr(err, errlen, "dataspace %s: aux varchar %s invalid pointer (pg=%u len=%u)",
                   table_name, f->name, (unsigned)aux_page, (unsigned)aux_len);
            return -1;
        }
        page_off = 0x2000u + (size_t)aux_page * 0x1000u;
        if (page_off > ds_len || ds_len - page_off < 0x1000u
                || be32(ds + page_off) != 0x00130008u
                || aux_off < 0x20u || aux_off > 0x1000u
                || (uint32_t)aux_len > 0x1000u - aux_off) {
            seterr(err, errlen, "dataspace %s: aux varchar %s page/offset out of bounds",
                   table_name, f->name);
            return -1;
        }
        p = ds + page_off + aux_off + 4u; /* skip 4-byte RRN */
        end = ds + page_off + aux_off + aux_len;
        if (aux_len >= 9u && end[-1] == 0x73u) {
            end -= 5u; /* strip 4-byte RRN + 0x73 trailer */
        }
        col_idx = fi->aux_idx >= 1u ? fi->aux_idx : 1u;
        ncols = aux_col_count >= col_idx ? aux_col_count : col_idx;
        hdr_bytes = (size_t)ncols * 2u;
        if ((size_t)(end - p) < hdr_bytes) {
            seterr(err, errlen, "dataspace %s: truncated aux varlen directory for %s",
                   table_name, f->name);
            return -1;
        }
        start_off = col_idx > 1u ? be16(p + (size_t)(col_idx - 2u) * 2u) : 0u;
        end_off = be16(p + (size_t)(col_idx - 1u) * 2u);
        if (end_off < start_off || hdr_bytes + end_off > (size_t)(end - p)) {
            seterr(err, errlen, "dataspace %s: aux varchar %s range [%u..%u) out of bounds",
                   table_name, f->name, (unsigned)start_off, (unsigned)end_off);
            return -1;
        }
        vlen = (uint16_t)(end_off - start_off);
        if (vlen > max_chars) {
            seterr(err, errlen, "dataspace %s: aux varchar %s len %u exceeds max %u",
                   table_name, f->name, (unsigned)vlen, (unsigned)max_chars);
            return -1;
        }
        dst[0] = (uint8_t)(vlen >> 8);
        dst[1] = (uint8_t)(vlen & 0xFFu);
        if (vlen > 0u) {
            memcpy(dst + 2u, p + hdr_bytes + start_off, vlen);
        }
    }
    return 0;
}

static int decode_dataspace_slot(const uint8_t *ds, size_t ds_len,
                                 const uint8_t *slot, uint32_t slot_stride,
                                 const IbmiStoreLayout *layout,
                                 const DsFieldInfo *ds_fields,
                                 uint8_t *ext_out,
                                 char *err, size_t errlen)
{
    size_t k;
    uint16_t aux_col_count = 0;
    for (k = 0; k < layout->field_count; k++) {
        if (ds_fields[k].aux_idx > aux_col_count) {
            aux_col_count = ds_fields[k].aux_idx;
        }
    }
    memset(ext_out, 0, layout->record_length);
    for (k = 0; k < layout->field_count; k++) {
        const IbmiStoreField *f = &layout->fields[k];
        const DsFieldInfo *fi = &ds_fields[k];
        const MiFieldTypeSpec *tspec = find_dds_field_type(f->type);
        uint32_t ioff = fi->ioff;
        uint32_t ilen;
        if (tspec == NULL) {
            seterr(err, errlen, "dataspace %s: unsupported field type '%c'",
                   layout->name, (char)f->type);
            return -1;
        }
        if (f->type == IBMI_FIELD_VARCHAR) {
            if (decode_varlen_field(ds, ds_len, slot, slot_stride, f, fi,
                                    aux_col_count, ext_out + f->offset,
                                    layout->name, err, errlen) != 0) {
                return -1;
            }
            continue;
        }
        ilen = tspec->internal_len != 0u ? tspec->internal_len : f->length;
        if (ioff < 1u || ioff > slot_stride || ilen > slot_stride - ioff) {
            seterr(err, errlen, "dataspace %s: field %s internal offset out of range",
                   layout->name, f->name);
            return -1;
        }
        switch (f->type) {
        case IBMI_FIELD_CHAR:
        case IBMI_FIELD_BIN:
        case IBMI_FIELD_PACKED:
        case IBMI_FIELD_ZONED:
            memcpy(ext_out + f->offset, slot + ioff, f->length);
            break;
        case IBMI_FIELD_DATE:
            if (decode_jdn_to_ebcdic_date(be32(slot + ioff),
                                          ext_out + f->offset) != 0) {
                seterr(err, errlen, "dataspace %s: invalid Julian day in %s (0x%08x)",
                       layout->name, f->name, be32(slot + ioff));
                return -1;
            }
            break;
        case IBMI_FIELD_TIME:
            if (decode_bcd_time_to_ebcdic(slot + ioff, ext_out + f->offset, 1) != 0) {
                seterr(err, errlen, "dataspace %s: invalid BCD time in %s",
                       layout->name, f->name);
                return -1;
            }
            break;
        case IBMI_FIELD_TIMESTAMP:
            if (decode_ts_to_ebcdic(slot + ioff, ext_out + f->offset) != 0) {
                seterr(err, errlen, "dataspace %s: invalid timestamp in %s",
                       layout->name, f->name);
                return -1;
            }
            break;
        default:
            seterr(err, errlen, "dataspace %s: unsupported field type '%c'",
                   layout->name, (char)f->type);
            return -1;
        }
    }
    return 0;
}

void ibmi_savf_db_file_free(IbmiSavfDbFile *db)
{
    if (db == NULL) return;
    free(db->default_row);
    free(db->records);
    free(db->deleted);
    memset(db, 0, sizeof(*db));
}

int ibmi_savf_parse_dataspace_rows(const IbmiSavf *savf, const char *pf_name,
                                   const IbmiStoreLayout *layout,
                                   IbmiSavfDbFile *out,
                                   char *err, size_t errlen)
{
    char upper[32];
    size_t i;
    const uint8_t *ds = NULL;
    size_t ds_len = 0;
    uint32_t alloc_slots, hw_rrn, del_count, slot_stride, int_row_len;
    DsFieldInfo *ds_fields = NULL;
    uint16_t ds_nfld;
    int has_varlen = 0, has_nullable = 0;
    size_t data_end, del_seen = 0;
    uint8_t *default_row = NULL, *records = NULL, *deleted = NULL;

    if (savf == NULL || pf_name == NULL || pf_name[0] == '\0'
            || layout == NULL || out == NULL) {
        seterr(err, errlen, "dataspace: invalid arguments");
        return -1;
    }
    upper_copy(pf_name, upper, sizeof(upper));
    for (i = 0; i < savf->nitems; i++) {
        const IbmiSavfItem *it = &savf->items[i];
        char ds_file[32];
        const uint8_t *p;
        if (it->item_type != 0x0B90u) continue;
        if (it->offset > savf->logical_size
                || it->length > savf->logical_size - it->offset
                || it->length < 0x2020u) {
            continue;
        }
        p = savf->logical + it->offset;
        if (decode_ebcdic_ident(p + 0x1024u, 10u, ds_file, sizeof(ds_file)) != 0) {
            continue;
        }
        if (strcmp(ds_file, upper) == 0) {
            ds = p;
            ds_len = (size_t)it->length;
            break;
        }
    }
    if (ds == NULL) {
        return 1;
    }

    alloc_slots = be32(ds + 0x112Cu);
    hw_rrn = be32(ds + 0x1134u);
    del_count = be32(ds + 0x113Cu);
    slot_stride = be32(ds + 0x117Cu);
    int_row_len = be32(ds + 0x127Cu);
    if (slot_stride < 2u || hw_rrn != alloc_slots || del_count > hw_rrn) {
        seterr(err, errlen, "dataspace %s: inconsistent header "
               "(alloc=%u hw=%u del=%u stride=%u rlen=%u)",
               upper, alloc_slots, hw_rrn, del_count, slot_stride, int_row_len);
        return -1;
    }
    if ((be32(ds + 0x2000u) & 0xFFFF0000u) != 0x00030000u
            || be32(ds + 0x2018u) != slot_stride) {
        seterr(err, errlen, "dataspace %s: unexpected data page header "
               "(sig=0x%08x stride=0x%x)",
               upper, be32(ds + 0x2000u), be32(ds + 0x2018u));
        return -1;
    }
    /* Validate internal field table at +0x1400 against FDT layout. */
    ds_nfld = be16(ds + 0x1400u);
    if (ds_nfld != layout->field_count
            || 0x1420u + (size_t)ds_nfld * 0x20u > 0x2000u) {
        seterr(err, errlen, "dataspace %s: field count %u != FDT %zu",
               upper, (unsigned)ds_nfld, layout->field_count);
        return -1;
    }
    ds_fields = (DsFieldInfo *)calloc(layout->field_count ? layout->field_count : 1u,
                                      sizeof(*ds_fields));
    if (ds_fields == NULL) {
        seterr(err, errlen, "dataspace %s: out of memory", upper);
        return -1;
    }
    for (i = 0; i < layout->field_count; i++) {
        const uint8_t *fe = ds + 0x1420u + i * 0x20u;
        uint16_t mi_type = be16(fe);
        uint32_t ioff = be32(fe + 4u);
        uint8_t is_varlen = (fe[9] & 0x80u) != 0u ? 1u : 0u;
        uint8_t nullable = fe[8] == 0x02u ? 1u : 0u;
        if (is_varlen) has_varlen = 1;
        if (nullable) has_nullable = 1;
        ds_fields[i].ioff = ioff;
        ds_fields[i].is_varlen = is_varlen;
        ds_fields[i].nullable = nullable;
        if (layout->fields[i].type == IBMI_FIELD_VARCHAR) {
            uint16_t aux_idx = be16(fe + 12u);
            uint16_t alloc_inl = be16(fe + 14u);
            if (mi_type != 0x0004u || !is_varlen
                    || ioff < 1u || ioff > slot_stride
                    || 2u + (uint32_t)alloc_inl > slot_stride - ioff) {
                seterr(err, errlen, "dataspace %s: varchar field %zu span out of range",
                       upper, i);
                goto fail;
            }
            ds_fields[i].aux_idx = aux_idx;
            ds_fields[i].alloc_inline = alloc_inl;
        } else {
            const MiFieldTypeSpec *tspec = find_mi_field_type(mi_type);
            uint32_t ilen;
            if (tspec == NULL || tspec->dds_type != layout->fields[i].type) {
                seterr(err, errlen, "dataspace %s: field %zu type 0x%04x != FDT '%c'",
                       upper, i, (unsigned)mi_type, (char)layout->fields[i].type);
                goto fail;
            }
            ilen = tspec->internal_len != 0u ? tspec->internal_len
                                             : layout->fields[i].length;
            if (ioff < 1u || ioff > slot_stride || ilen > slot_stride - ioff) {
                seterr(err, errlen, "dataspace %s: field %zu internal span out of range",
                       upper, i);
                goto fail;
            }
        }
    }
    if (!has_varlen && !has_nullable && slot_stride != int_row_len + 1u) {
        seterr(err, errlen, "dataspace %s: fixed-row stride %u != rlen %u + 1",
               upper, slot_stride, int_row_len);
        goto fail;
    }
    /* Determine contiguous fixed-slot data extent (stop at aux/free pages). */
    data_end = 0x3000u < ds_len ? 0x3000u : ds_len;
    while (data_end + 4u <= ds_len
            && (be32(ds + data_end) & 0xFFFF0000u) == 0x00030000u) {
        data_end = (data_end + 0x1000u <= ds_len) ? data_end + 0x1000u : ds_len;
    }
    if ((uint64_t)(hw_rrn + 1u) > (uint64_t)(data_end - 0x2020u) / slot_stride) {
        seterr(err, errlen, "dataspace %s: %u rows exceed single-extent page "
               "(multi-extent dataspaces not yet measured)", upper, hw_rrn);
        goto fail;
    }

    /* Decode slot[0] pre-built default record template. */
    if (ds[0x2020u] != 0x80u) {
        seterr(err, errlen, "dataspace %s: unexpected template flag 0x%02x",
               upper, (unsigned)ds[0x2020u]);
        goto fail;
    }
    default_row = malloc(layout->record_length);
    if (default_row == NULL) {
        seterr(err, errlen, "dataspace %s: out of memory", upper);
        goto fail;
    }
    if (decode_dataspace_slot(ds, ds_len, ds + 0x2020u, slot_stride, layout,
                              ds_fields, default_row, err, errlen) != 0) {
        goto fail;
    }

    if (hw_rrn > 0u) {
        if ((size_t)hw_rrn > SIZE_MAX / layout->record_length) {
            seterr(err, errlen, "dataspace %s: row buffer overflow", upper);
            goto fail;
        }
        records = malloc((size_t)hw_rrn * layout->record_length);
        deleted = calloc(hw_rrn, 1u);
        if (records == NULL || deleted == NULL) {
            seterr(err, errlen, "dataspace %s: out of memory", upper);
            goto fail;
        }
        for (i = 0; i < hw_rrn; i++) {
            const uint8_t *slot = ds + 0x2020u + (i + 1u) * (size_t)slot_stride;
            uint8_t flag = slot[0];
            uint8_t *dst = records + i * layout->record_length;
            if (flag == 0xC0u) {
                deleted[i] = 1u;
                del_seen++;
                /* Keep deleted slot zeroed (store skips deleted ordinals). */
                memset(dst, 0, layout->record_length);
            } else if (flag == 0x80u) {
                deleted[i] = 0u;
                if (decode_dataspace_slot(ds, ds_len, slot, slot_stride, layout,
                                          ds_fields, dst, err, errlen) != 0) {
                    goto fail;
                }
            } else {
                seterr(err, errlen, "dataspace %s: slot %zu has unexpected flag 0x%02x",
                       upper, i + 1u, (unsigned)flag);
                goto fail;
            }
        }
    }
    if (del_seen != del_count) {
        seterr(err, errlen, "dataspace %s: deleted flag count %zu != header %u",
               upper, del_seen, del_count);
        goto fail;
    }

    free(ds_fields);
    free(out->default_row);
    free(out->records);
    free(out->deleted);
    out->has_dataspace = 1;
    out->has_default_row = 1;
    out->default_row = default_row;
    out->records = records;
    out->deleted = deleted;
    out->record_count = hw_rrn;
    out->active_count = (size_t)(hw_rrn - del_count);
    return 0;

fail:
    free(ds_fields);
    free(default_row);
    free(records);
    free(deleted);
    return -1;
}

int ibmi_savf_parse_db_file(const IbmiSavf *savf, const char *file_name,
                            IbmiSavfDbFile *out, char *err, size_t errlen)
{
    const uint8_t *qsr = NULL;
    size_t qlen = 0;
    uint32_t nobj = 0, i;
    char upper[32];
    int qrc;

    if (out != NULL) memset(out, 0, sizeof(*out));
    if (errlen) err[0] = '\0';
    if (savf == NULL || file_name == NULL || file_name[0] == '\0'
            || out == NULL) {
        seterr(err, errlen, "db file: invalid arguments");
        return -1;
    }
    upper_copy(file_name, upper, sizeof(upper));
    /* Standalone 0x1901 SAVF items are device files (DSPF/PRTF), not DB PF/LF. */
    if (has_standalone_device_file(savf, upper)) {
        return 1;
    }
    {
        size_t qidx = 0;
        while ((qrc = find_next_qsr_space(savf, &qidx, &qsr, &qlen,
                                          &nobj)) == 0) {
            for (i = 0; i < nobj; i++) {
                size_t eoff = 0x2070u + (size_t)i * 0x97u;
                char entry_name[32];
                uint32_t d0, d1;
                if (be16(qsr + eoff + 0x1Eu) != 0x1901u) continue;
                if (decode_ebcdic_ident(qsr + eoff, 30u, entry_name,
                                        sizeof(entry_name)) != 0) {
                    continue;
                }
                if (strcmp(entry_name, upper) != 0) continue;
                d0 = be32(qsr + eoff + 0x47u);
                d1 = be32(qsr + eoff + 0x4Bu);
                if (d0 >= d1 || d1 > qlen - 0x2000u) {
                    seterr(err, errlen, "db file %s: descriptor offsets out of "
                           "range (0x%x..0x%x, space=0x%zx)",
                           upper, d0, d1, qlen - 0x2000u);
                    return -1;
                }
                if (parse_fd_layout(qsr + 0x2000u + d0, (size_t)(d1 - d0),
                                    upper, &out->layout, out->base_lib,
                                    sizeof(out->base_lib), err, errlen) != 0) {
                    return -1;
                }
                if (!out->layout.logical) {
                    int drc = ibmi_savf_parse_dataspace_rows(
                        savf, upper, &out->layout, out, err, errlen);
                    if (drc < 0) {
                        ibmi_savf_db_file_free(out);
                        return -1;
                    }
                }
                return 0;
            }
        }
        if (qrc < 0) {
            seterr(err, errlen, "db file %s: corrupt QSRDSSPC.1", upper);
            return -1;
        }
    }
    return 1;
}

int ibmi_savf_list_dependent_lfs(const IbmiSavf *savf, const char *pf_name,
                                 IbmiStoreLayout *out, size_t max_out,
                                 size_t *count_out,
                                 char *err, size_t errlen)
{
    const uint8_t *qsr = NULL;
    size_t qlen = 0, count = 0;
    uint32_t nobj = 0, i;
    char upper_pf[32];
    int qrc;

    if (count_out) *count_out = 0;
    if (errlen) err[0] = '\0';
    if (savf == NULL || pf_name == NULL || pf_name[0] == '\0'
            || (max_out > 0 && out == NULL) || count_out == NULL) {
        seterr(err, errlen, "db file: invalid dependent-LF arguments");
        return -1;
    }
    upper_copy(pf_name, upper_pf, sizeof(upper_pf));
    {
        size_t qidx = 0;
        IbmiStoreLayout *layout = (IbmiStoreLayout *)calloc(1u, sizeof(*layout));
        if (layout == NULL) {
            seterr(err, errlen, "db file: out of memory");
            return -1;
        }
        while ((qrc = find_next_qsr_space(savf, &qidx, &qsr, &qlen,
                                          &nobj)) == 0) {
            for (i = 0; i < nobj; i++) {
                size_t eoff = 0x2070u + (size_t)i * 0x97u;
                char entry_name[32];
                uint32_t d0, d1;
                char lerr[128];
                if (be16(qsr + eoff + 0x1Eu) != 0x1901u) continue;
                if (decode_ebcdic_ident(qsr + eoff, 30u, entry_name,
                                        sizeof(entry_name)) != 0) {
                    continue;
                }
                if (has_standalone_device_file(savf, entry_name)) continue;
                d0 = be32(qsr + eoff + 0x47u);
                d1 = be32(qsr + eoff + 0x4Bu);
                if (d0 >= d1 || d1 > qlen - 0x2000u) continue;
                /* Quick filter: only single-format DDS/SQL LFs (flags & 0x20). */
                if ((qsr[0x2000u + d0 + 0x40u] & 0x20u) == 0u) continue;
                if (qsr[0x2000u + d0 + 0x1Cu] != 0xFFu
                        || qsr[0x2000u + d0 + 0x47u] != 1u) {
                    continue;
                }
                lerr[0] = '\0';
                if (parse_fd_layout(qsr + 0x2000u + d0, (size_t)(d1 - d0),
                                    entry_name, layout, NULL, 0,
                                    lerr, sizeof(lerr)) != 0) {
                    continue;
                }
                if (layout->logical
                        && strcmp(layout->physical_file, upper_pf) == 0) {
                    if (count < max_out) {
                        out[count] = *layout;
                    }
                    count++;
                }
            }
        }
        free(layout);
        if (qrc < 0) {
            return -1;
        }
    }
    *count_out = count;
    return 0;
}

void ibmi_savf_free(IbmiSavf *savf)
{
    size_t i;
    if (savf == NULL) return;
    for (i = 0; i < savf->nitems; i++) free_text(&savf->items[i].name);
    free(savf->items);
    free_text(&savf->selected);
    free(savf->physical);
    free(savf->logical);
    free(savf->extracted);
    memset(savf, 0, sizeof(*savf));
}
