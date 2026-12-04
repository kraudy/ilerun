/* CPU-agnostic, stateless IBM i date/time/timestamp runtime. */
#include "ibmi_dt.h"
#include "ebcdic_tables.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void dt_seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0u) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static const IbmiDtPair dt_pairs[] = {
    {{1, 3, 10, 0x60}, {1, 3, 10, 0x60}, IBMI_DT_OP_COPY,
     "iso10-to-iso10", NULL},
    {{1, 3, 10, 0x60}, {1, 3, 10, 0x00}, IBMI_DT_OP_COPY,
     "iso10-to-iso10-int", NULL},
    {{1, 3, 10, 0x00}, {1, 3, 10, 0x60}, IBMI_DT_OP_COPY,
     "iso10-int-to-iso10", NULL},
    {{1, 3, 8, 0xff}, {1, 3, 10, 0x00}, IBMI_DT_OP_NUMERIC_TO_ISO,
     "numeric8-to-iso10", NULL},
    {{1, 3, 8, 0xff}, {1, 3, 10, 0x60}, IBMI_DT_OP_NUMERIC_TO_ISO,
     "numeric8-to-iso10-sep", NULL},
    {{1, 3, 10, 0x60}, {1, 3, 8, 0xff}, IBMI_DT_OP_ISO10_TO_NUMERIC8,
     "iso10-to-numeric8", NULL},
    {{1, 3, 10, 0x00}, {1, 3, 8, 0xff}, IBMI_DT_OP_ISO10_TO_NUMERIC8,
     "iso10-int-to-numeric8", NULL},
    {{1, 3, 10, 0x60}, {1, 0x19, 8, 0x60}, IBMI_DT_OP_ISO10_TO_YMD8,
     "iso10-to-ymd8", NULL},
    {{1, 3, 10, 0x60}, {1, 0x19, 6, 0xff}, IBMI_DT_OP_ISO10_TO_YMD6,
     "iso10-to-ymd6", NULL},
    {{1, 3, 10, 0x00}, {1, 0x19, 6, 0xff}, IBMI_DT_OP_ISO10_TO_YMD6,
     "iso10-int-to-ymd6", NULL},
    {{1, 0x19, 6, 0xff}, {1, 3, 10, 0x60}, IBMI_DT_OP_YMD6_TO_ISO10,
     "ymd6-to-iso10", NULL},
    {{1, 0x19, 6, 0xff}, {1, 3, 10, 0x00}, IBMI_DT_OP_YMD6_TO_ISO10,
     "ymd6-to-iso10-int", NULL},
    {{1, 0x19, 8, 0x60}, {1, 3, 10, 0x60}, IBMI_DT_OP_YMD8_TO_ISO10,
     "date19-to-iso10", NULL},
    {{1, 3, 10, 0x60}, {1, 0x18, 8, 0x61}, IBMI_DT_OP_ISO10_TO_DMY8,
     "iso10-to-date18", NULL},
    {{1, 3, 10, 0x60}, {1, 5, 10, 0x4b}, IBMI_DT_OP_ISO10_TO_EUR10,
     "iso10-to-eur10", NULL},
    {{1, 5, 10, 0x4b}, {1, 3, 10, 0x60}, IBMI_DT_OP_EUR10_TO_ISO10,
     "eur10-to-iso10", NULL},
    {{1, 5, 10, 0x4b}, {1, 3, 10, 0x00}, IBMI_DT_OP_EUR10_TO_ISO10,
     "eur10-to-iso10-int", NULL},
    {{1, 3, 10, 0x60}, {1, 1, 10, 0x61}, IBMI_DT_OP_ISO10_TO_USA10,
     "iso10-to-usa10", NULL},
    {{1, 1, 10, 0x61}, {1, 3, 10, 0x60}, IBMI_DT_OP_USA10_TO_ISO10,
     "usa10-to-iso10", NULL},
    {{1, 1, 10, 0x61}, {1, 3, 10, 0x00}, IBMI_DT_OP_USA10_TO_ISO10,
     "usa10-to-iso10-int", NULL},
    {{1, 3, 10, 0x60}, {1, 7, 10, 0x60}, IBMI_DT_OP_COPY,
     "iso10-to-jis10", NULL},
    {{1, 7, 10, 0x60}, {1, 3, 10, 0x60}, IBMI_DT_OP_COPY,
     "jis10-to-iso10", NULL},
    {{3, 9, 26, 0x00}, {3, 9, 26, 0x00}, IBMI_DT_OP_UNSUPPORTED,
     "timestamp-copy",
     "timestamp conversion has no recorded occurrence"}
};

static int dt_digit(uint8_t byte)
{
    return (byte >= 0xF0u && byte <= 0xF9u) ? (int)(byte - 0xF0u) : -1;
}

int ibmi_dt_days_in_month(int year, int month)
{
    static const int days[12] = {31, 28, 31, 30, 31, 30,
                                 31, 31, 30, 31, 30, 31};
    int limit;
    if (month < 1 || month > 12) {
        return 0;
    }
    limit = days[month - 1];
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0)
                       || year % 400 == 0)) {
        limit = 29;
    }
    return limit;
}

int ibmi_dt_valid_date(int year, int month, int day)
{
    if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1) {
        return 0;
    }
    return day <= ibmi_dt_days_in_month(year, month);
}

int ibmi_dt_valid_iso_timestamp(const char *s)
{
    static const char seps[26] = {
        0, 0, 0, 0, '-', 0, 0, '-', 0, 0, '-',
        0, 0, '.', 0, 0, '.', 0, 0, '.', 0, 0, 0, 0, 0, 0
    };
    int year, month, day, hour, minute, second;
    size_t i;
    if (s == NULL || strlen(s) != 26u) {
        return 0;
    }
    for (i = 0; i < 26u; i++) {
        if (seps[i] != 0) {
            if (s[i] != seps[i]) {
                return 0;
            }
        } else if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
    }
    year = (s[0] - '0') * 1000 + (s[1] - '0') * 100
         + (s[2] - '0') * 10 + (s[3] - '0');
    month = (s[5] - '0') * 10 + (s[6] - '0');
    day = (s[8] - '0') * 10 + (s[9] - '0');
    hour = (s[11] - '0') * 10 + (s[12] - '0');
    minute = (s[14] - '0') * 10 + (s[15] - '0');
    second = (s[17] - '0') * 10 + (s[18] - '0');
    if (!ibmi_dt_valid_date(year, month, day)) {
        return 0;
    }
    return hour <= 23 && minute <= 59 && second <= 59;
}

int ibmi_dt_is_iso10(const IbmiDtFormat *fmt)
{
    return fmt != NULL && fmt->type == 1u && fmt->format == 3u
        && fmt->length == 10u
        && (fmt->separator == 0x60u || fmt->separator == 0x00u);
}

int64_t ibmi_dt_days_from_civil(int y, int m, int d)
{
    int64_t yr = (int64_t)y - (m <= 2 ? 1 : 0);
    int64_t era = (yr >= 0 ? yr : yr - 399) / 400;
    int64_t yoe = yr - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

void ibmi_dt_civil_from_days(int64_t z, int *y, int *m, int *d)
{
    int64_t era, doe, yoe, yr, doy, mp;
    z += 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = z - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    yr = yoe + era * 400;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    *d = (int)(doy - (153 * mp + 2) / 5 + 1);
    *m = (int)(mp + (mp < 10 ? 3 : -9));
    *y = (int)(yr + (*m <= 2 ? 1 : 0));
}

const IbmiDtPair *ibmi_dt_pair_lookup(const IbmiDtFormat *in,
                                      const IbmiDtFormat *out)
{
    size_t i;
    if (in == NULL || out == NULL) {
        return NULL;
    }
    for (i = 0; i < sizeof(dt_pairs) / sizeof(dt_pairs[0]); i++) {
        const IbmiDtPair *pair = &dt_pairs[i];
        if (pair->in.type == in->type && pair->in.format == in->format
                && pair->in.length == in->length
                && pair->in.separator == in->separator
                && pair->out.type == out->type
                && pair->out.format == out->format
                && pair->out.length == out->length
                && pair->out.separator == out->separator) {
            return pair;
        }
    }
    return NULL;
}

void ibmi_dt_format_iso10(int year, int month, int day, uint8_t out[10])
{
    out[0] = (uint8_t)(0xF0u | (year / 1000));
    out[1] = (uint8_t)(0xF0u | ((year / 100) % 10));
    out[2] = (uint8_t)(0xF0u | ((year / 10) % 10));
    out[3] = (uint8_t)(0xF0u | (year % 10));
    out[4] = 0x60u;
    out[5] = (uint8_t)(0xF0u | (month / 10));
    out[6] = (uint8_t)(0xF0u | (month % 10));
    out[7] = 0x60u;
    out[8] = (uint8_t)(0xF0u | (day / 10));
    out[9] = (uint8_t)(0xF0u | (day % 10));
}

static void dt_format_ymd8(int year, int month, int day, uint8_t sep,
                           uint8_t out[8])
{
    int yy = year % 100;
    out[0] = (uint8_t)(0xF0u | (yy / 10));
    out[1] = (uint8_t)(0xF0u | (yy % 10));
    out[2] = sep;
    out[3] = (uint8_t)(0xF0u | (month / 10));
    out[4] = (uint8_t)(0xF0u | (month % 10));
    out[5] = sep;
    out[6] = (uint8_t)(0xF0u | (day / 10));
    out[7] = (uint8_t)(0xF0u | (day % 10));
}

static void dt_format_dmy8(int year, int month, int day, uint8_t sep,
                           uint8_t out[8])
{
    int yy = year % 100;
    out[0] = (uint8_t)(0xF0u | (day / 10));
    out[1] = (uint8_t)(0xF0u | (day % 10));
    out[2] = sep;
    out[3] = (uint8_t)(0xF0u | (month / 10));
    out[4] = (uint8_t)(0xF0u | (month % 10));
    out[5] = sep;
    out[6] = (uint8_t)(0xF0u | (yy / 10));
    out[7] = (uint8_t)(0xF0u | (yy % 10));
}

void ibmi_dt_format_eur10(int year, int month, int day, uint8_t sep,
                          uint8_t out[10])
{
    out[0] = (uint8_t)(0xF0u | (day / 10));
    out[1] = (uint8_t)(0xF0u | (day % 10));
    out[2] = sep;
    out[3] = (uint8_t)(0xF0u | (month / 10));
    out[4] = (uint8_t)(0xF0u | (month % 10));
    out[5] = sep;
    out[6] = (uint8_t)(0xF0u | (year / 1000));
    out[7] = (uint8_t)(0xF0u | ((year / 100) % 10));
    out[8] = (uint8_t)(0xF0u | ((year / 10) % 10));
    out[9] = (uint8_t)(0xF0u | (year % 10));
}

void ibmi_dt_format_usa10(int year, int month, int day, uint8_t sep,
                          uint8_t out[10])
{
    out[0] = (uint8_t)(0xF0u | (month / 10));
    out[1] = (uint8_t)(0xF0u | (month % 10));
    out[2] = sep;
    out[3] = (uint8_t)(0xF0u | (day / 10));
    out[4] = (uint8_t)(0xF0u | (day % 10));
    out[5] = sep;
    out[6] = (uint8_t)(0xF0u | (year / 1000));
    out[7] = (uint8_t)(0xF0u | ((year / 100) % 10));
    out[8] = (uint8_t)(0xF0u | ((year / 10) % 10));
    out[9] = (uint8_t)(0xF0u | (year % 10));
}

static int dt_parse_numeric8(const uint8_t *bytes, int *year, int *month,
                             int *day, char *err, size_t err_size)
{
    int digits[8];
    int i;
    for (i = 0; i < 8; i++) {
        digits[i] = dt_digit(bytes[i]);
        if (digits[i] < 0) {
            dt_seterr(err, err_size, "numeric date byte %d is 0x%02x, not an "
                      "EBCDIC digit", i, (unsigned)bytes[i]);
            return -1;
        }
    }
    *year = digits[0] * 1000 + digits[1] * 100 + digits[2] * 10 + digits[3];
    *month = digits[4] * 10 + digits[5];
    *day = digits[6] * 10 + digits[7];
    if (!ibmi_dt_valid_date(*year, *month, *day)) {
        dt_seterr(err, err_size, "%04d-%02d-%02d is not a valid RPG date",
                  *year, *month, *day);
        return -1;
    }
    return 0;
}

static int dt_parse_iso10(const uint8_t *bytes, int *year, int *month,
                          int *day, char *err, size_t err_size)
{
    static const int positions[8] = {0, 1, 2, 3, 5, 6, 8, 9};
    int digits[8];
    int i;
    if (bytes[4] != 0x60u || bytes[7] != 0x60u) {
        dt_seterr(err, err_size, "ISO date separators are 0x%02x and 0x%02x, "
                  "not 0x60", (unsigned)bytes[4], (unsigned)bytes[7]);
        return -1;
    }
    for (i = 0; i < 8; i++) {
        digits[i] = dt_digit(bytes[positions[i]]);
        if (digits[i] < 0) {
            dt_seterr(err, err_size, "ISO date byte %d is 0x%02x, not an "
                      "EBCDIC digit", positions[i],
                      (unsigned)bytes[positions[i]]);
            return -1;
        }
    }
    *year = digits[0] * 1000 + digits[1] * 100 + digits[2] * 10 + digits[3];
    *month = digits[4] * 10 + digits[5];
    *day = digits[6] * 10 + digits[7];
    if (!ibmi_dt_valid_date(*year, *month, *day)) {
        dt_seterr(err, err_size, "%04d-%02d-%02d is not a valid RPG date",
                  *year, *month, *day);
        return -1;
    }
    return 0;
}

static int dt_parse_dmy_or_mdy10(const uint8_t *bytes, uint8_t sep,
                                 int month_first, const char *label,
                                 int *year, int *month, int *day,
                                 char *err, size_t err_size)
{
    static const int positions[8] = {0, 1, 3, 4, 6, 7, 8, 9};
    int digits[8];
    int a, b, i;
    if (bytes[2] != sep || bytes[5] != sep) {
        dt_seterr(err, err_size, "%s date separators are 0x%02x and 0x%02x, "
                  "not 0x%02x", label, (unsigned)bytes[2],
                  (unsigned)bytes[5], (unsigned)sep);
        return -1;
    }
    for (i = 0; i < 8; i++) {
        digits[i] = dt_digit(bytes[positions[i]]);
        if (digits[i] < 0) {
            dt_seterr(err, err_size, "%s date byte %d is 0x%02x, not an "
                      "EBCDIC digit", label, positions[i],
                      (unsigned)bytes[positions[i]]);
            return -1;
        }
    }
    a = digits[0] * 10 + digits[1];
    b = digits[2] * 10 + digits[3];
    *year = digits[4] * 1000 + digits[5] * 100 + digits[6] * 10 + digits[7];
    *month = month_first ? a : b;
    *day = month_first ? b : a;
    if (!ibmi_dt_valid_date(*year, *month, *day)) {
        dt_seterr(err, err_size, "%04d-%02d-%02d is not a valid RPG date",
                  *year, *month, *day);
        return -1;
    }
    return 0;
}

static int dt_parse_ymd8(const uint8_t *bytes, uint8_t sep, int *year,
                         int *month, int *day, char *err, size_t err_size)
{
    static const int positions[6] = {0, 1, 3, 4, 6, 7};
    int digits[6];
    int yy, i;
    if (bytes[2] != sep || bytes[5] != sep) {
        dt_seterr(err, err_size, "*YMD date separators are 0x%02x and 0x%02x, "
                  "not 0x%02x", (unsigned)bytes[2], (unsigned)bytes[5],
                  (unsigned)sep);
        return -1;
    }
    for (i = 0; i < 6; i++) {
        digits[i] = dt_digit(bytes[positions[i]]);
        if (digits[i] < 0) {
            dt_seterr(err, err_size, "*YMD date byte %d is 0x%02x, not an "
                      "EBCDIC digit", positions[i],
                      (unsigned)bytes[positions[i]]);
            return -1;
        }
    }
    yy = digits[0] * 10 + digits[1];
    *year = yy >= 40 ? 1900 + yy : 2000 + yy;
    *month = digits[2] * 10 + digits[3];
    *day = digits[4] * 10 + digits[5];
    if (!ibmi_dt_valid_date(*year, *month, *day)) {
        dt_seterr(err, err_size, "%04d-%02d-%02d is not a valid RPG date",
                  *year, *month, *day);
        return -1;
    }
    return 0;
}

int ibmi_dt_convert(const IbmiDtFormat *in, const uint8_t *src,
                    const IbmiDtFormat *out, uint8_t *dst,
                    char *err, size_t err_size)
{
    const IbmiDtPair *pair;
    int year = 0, month = 0, day = 0;

    if (in == NULL || out == NULL || src == NULL || dst == NULL) {
        dt_seterr(err, err_size, "invalid NULL argument");
        return -1;
    }
    pair = ibmi_dt_pair_lookup(in, out);
    if (pair == NULL) {
        dt_seterr(err, err_size, "date format pair %u/%u/%u/0x%02x -> "
                  "%u/%u/%u/0x%02x has no row in the conversion table",
                  (unsigned)in->type, (unsigned)in->format,
                  (unsigned)in->length, (unsigned)in->separator,
                  (unsigned)out->type, (unsigned)out->format,
                  (unsigned)out->length, (unsigned)out->separator);
        return -1;
    }
    if (pair->op == IBMI_DT_OP_UNSUPPORTED) {
        dt_seterr(err, err_size, "%s: %s", pair->name, pair->reason);
        return -1;
    }

    switch (pair->op) {
    case IBMI_DT_OP_COPY:
        if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        memcpy(dst, src, 10u);
        return 0;
    case IBMI_DT_OP_NUMERIC_TO_ISO:
        if (dt_parse_numeric8(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        ibmi_dt_format_iso10(year, month, day, dst);
        return 0;
    case IBMI_DT_OP_ISO10_TO_NUMERIC8:
        if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        dst[0] = (uint8_t)(0xF0u | (year / 1000));
        dst[1] = (uint8_t)(0xF0u | ((year / 100) % 10));
        dst[2] = (uint8_t)(0xF0u | ((year / 10) % 10));
        dst[3] = (uint8_t)(0xF0u | (year % 10));
        dst[4] = (uint8_t)(0xF0u | (month / 10));
        dst[5] = (uint8_t)(0xF0u | (month % 10));
        dst[6] = (uint8_t)(0xF0u | (day / 10));
        dst[7] = (uint8_t)(0xF0u | (day % 10));
        return 0;
    case IBMI_DT_OP_ISO10_TO_DMY8:
        if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        if (year < 1940 || year > 2039) {
            dt_seterr(err, err_size, "year %04d is outside 2-digit *DMY window "
                      "1940..2039", year);
            return -1;
        }
        dt_format_dmy8(year, month, day, out->separator, dst);
        return 0;
    case IBMI_DT_OP_ISO10_TO_YMD8:
        if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        if (year < 1940 || year > 2039) {
            dt_seterr(err, err_size, "year %04d is outside 2-digit *YMD window "
                      "1940..2039", year);
            return -1;
        }
        dt_format_ymd8(year, month, day, out->separator, dst);
        return 0;
    case IBMI_DT_OP_ISO10_TO_YMD6: {
        int yy;
        if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        if (year < 1940 || year > 2039) {
            dt_seterr(err, err_size, "year %04d is outside 2-digit *YMD0 window "
                      "1940..2039", year);
            return -1;
        }
        yy = year % 100;
        dst[0] = (uint8_t)(0xF0u + (yy / 10));
        dst[1] = (uint8_t)(0xF0u + (yy % 10));
        dst[2] = (uint8_t)(0xF0u + (month / 10));
        dst[3] = (uint8_t)(0xF0u + (month % 10));
        dst[4] = (uint8_t)(0xF0u + (day / 10));
        dst[5] = (uint8_t)(0xF0u + (day % 10));
        return 0;
    }
    case IBMI_DT_OP_YMD6_TO_ISO10: {
        int d0 = dt_digit(src[0]), d1 = dt_digit(src[1]);
        int d2 = dt_digit(src[2]), d3 = dt_digit(src[3]);
        int d4 = dt_digit(src[4]), d5 = dt_digit(src[5]);
        int yy;
        if (d0 < 0 || d1 < 0 || d2 < 0 || d3 < 0 || d4 < 0 || d5 < 0) {
            dt_seterr(err, err_size, "invalid *YMD0 source date");
            return -1;
        }
        yy = d0 * 10 + d1;
        year = yy >= 40 ? 1900 + yy : 2000 + yy;
        month = d2 * 10 + d3;
        day = d4 * 10 + d5;
        if (!ibmi_dt_valid_date(year, month, day)) {
            dt_seterr(err, err_size, "invalid *YMD0 source date");
            return -1;
        }
        ibmi_dt_format_iso10(year, month, day, dst);
        return 0;
    }
    case IBMI_DT_OP_YMD8_TO_ISO10:
        if (dt_parse_ymd8(src, in->separator, &year, &month, &day,
                          err, err_size) != 0) {
            return -1;
        }
        ibmi_dt_format_iso10(year, month, day, dst);
        return 0;
    case IBMI_DT_OP_ISO10_TO_EUR10:
        if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        ibmi_dt_format_eur10(year, month, day, out->separator, dst);
        return 0;
    case IBMI_DT_OP_EUR10_TO_ISO10:
        if (dt_parse_dmy_or_mdy10(src, in->separator, 0, "*EUR",
                                  &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        ibmi_dt_format_iso10(year, month, day, dst);
        return 0;
    case IBMI_DT_OP_ISO10_TO_USA10:
        if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        ibmi_dt_format_usa10(year, month, day, out->separator, dst);
        return 0;
    case IBMI_DT_OP_USA10_TO_ISO10:
        if (dt_parse_dmy_or_mdy10(src, in->separator, 1, "*USA",
                                  &year, &month, &day, err, err_size) != 0) {
            return -1;
        }
        ibmi_dt_format_iso10(year, month, day, dst);
        return 0;
    default:
        dt_seterr(err, err_size, "unknown conversion row %d", (int)pair->op);
        return -1;
    }
}

int ibmi_dt_add_iso10(const uint8_t src[10], IbmiDtUnit unit, int64_t amount,
                      uint8_t dst[10], char *err, size_t err_size)
{
    int year = 0, month = 0, day = 0;

    if (src == NULL || dst == NULL) {
        dt_seterr(err, err_size, "invalid NULL argument");
        return -1;
    }
    if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
        return -1;
    }
    switch (unit) {
    case IBMI_DT_UNIT_DAYS: {
        int64_t z;
        if (amount < -4000000 || amount > 4000000) {
            dt_seterr(err, err_size, "day offset %lld out of RPG date range",
                      (long long)amount);
            return -1;
        }
        z = ibmi_dt_days_from_civil(year, month, day) + amount;
        ibmi_dt_civil_from_days(z, &year, &month, &day);
        break;
    }
    case IBMI_DT_UNIT_MONTHS: {
        int64_t total_months, ny, nm;
        int dim;
        if (amount < -120000 || amount > 120000) {
            dt_seterr(err, err_size, "month offset %lld out of RPG date range",
                      (long long)amount);
            return -1;
        }
        total_months = (int64_t)(year - 1) * 12 + (month - 1) + amount;
        if (total_months < 0) {
            dt_seterr(err, err_size, "resulting date before 0001-01-01");
            return -1;
        }
        ny = total_months / 12 + 1;
        nm = total_months % 12 + 1;
        if (ny < 1 || ny > 9999) {
            dt_seterr(err, err_size, "resulting year %lld out of RPG date range",
                      (long long)ny);
            return -1;
        }
        year = (int)ny;
        month = (int)nm;
        dim = ibmi_dt_days_in_month(year, month);
        if (day > dim) {
            day = dim;
        }
        break;
    }
    case IBMI_DT_UNIT_YEARS: {
        int64_t ny = (int64_t)year + amount;
        int dim;
        if (ny < 1 || ny > 9999) {
            dt_seterr(err, err_size, "resulting year %lld out of RPG date range",
                      (long long)ny);
            return -1;
        }
        year = (int)ny;
        dim = ibmi_dt_days_in_month(year, month);
        if (day > dim) {
            day = dim;
        }
        break;
    }
    default:
        dt_seterr(err, err_size, "unsupported duration unit 0x%x",
                  (unsigned)unit);
        return -1;
    }
    if (!ibmi_dt_valid_date(year, month, day)) {
        dt_seterr(err, err_size, "resulting date %04d-%02d-%02d is out of RPG "
                  "range 0001..9999", year, month, day);
        return -1;
    }
    ibmi_dt_format_iso10(year, month, day, dst);
    return 0;
}

int ibmi_dt_extract_iso10(const uint8_t src[10], IbmiDtUnit unit,
                          int64_t *value_out, char *err, size_t err_size)
{
    int year = 0, month = 0, day = 0;

    if (src == NULL || value_out == NULL) {
        dt_seterr(err, err_size, "invalid NULL argument");
        return -1;
    }
    if (dt_parse_iso10(src, &year, &month, &day, err, err_size) != 0) {
        return -1;
    }
    switch (unit) {
    case IBMI_DT_UNIT_YEARS:
        *value_out = (int64_t)year;
        return 0;
    case IBMI_DT_UNIT_MONTHS:
        *value_out = (int64_t)month;
        return 0;
    case IBMI_DT_UNIT_DAYS:
        *value_out = (int64_t)day;
        return 0;
    default:
        dt_seterr(err, err_size, "unsupported extract unit 0x%x",
                  (unsigned)unit);
        return -1;
    }
}

int ibmi_dt_diff_iso10(const uint8_t a[10], const uint8_t b[10],
                       IbmiDtUnit unit, int64_t *diff_out,
                       char *err, size_t err_size)
{
    int ya = 0, ma = 0, da = 0;
    int yb = 0, mb = 0, db = 0;

    if (a == NULL || b == NULL || diff_out == NULL) {
        dt_seterr(err, err_size, "invalid NULL argument");
        return -1;
    }
    if (dt_parse_iso10(a, &ya, &ma, &da, err, err_size) != 0
            || dt_parse_iso10(b, &yb, &mb, &db, err, err_size) != 0) {
        return -1;
    }
    switch (unit) {
    case IBMI_DT_UNIT_DAYS:
        *diff_out = ibmi_dt_days_from_civil(ya, ma, da)
                  - ibmi_dt_days_from_civil(yb, mb, db);
        return 0;
    case IBMI_DT_UNIT_MONTHS: {
        int64_t m = (int64_t)(ya - yb) * 12 + (int64_t)(ma - mb);
        if (m > 0 && da < db) {
            m--;
        } else if (m < 0 && da > db) {
            m++;
        }
        *diff_out = m;
        return 0;
    }
    case IBMI_DT_UNIT_YEARS: {
        int64_t y = (int64_t)(ya - yb);
        if (y > 0 && (ma < mb || (ma == mb && da < db))) {
            y--;
        } else if (y < 0 && (ma > mb || (ma == mb && da > db))) {
            y++;
        }
        *diff_out = y;
        return 0;
    }
    default:
        dt_seterr(err, err_size, "unsupported duration unit 0x%x",
                  (unsigned)unit);
        return -1;
    }
}

static int encode_ascii_cp037_exact(const char *src, size_t len, uint8_t *dst)
{
    size_t i, j;
    for (i = 0; i < len; i++) {
        uint8_t c = (uint8_t)src[i];
        int found = -1;
        for (j = 0; j < 256u; j++) {
            if (ibmi_cp037[j] == c) {
                found = (int)j;
                break;
            }
        }
        if (found < 0) {
            return -1;
        }
        dst[i] = (uint8_t)found;
    }
    return 0;
}

int ibmi_dt_format_dtz_from_iso_ts(const char iso_ts[27], uint32_t out_len,
                                   uint8_t fmt_code, uint8_t *out_buf,
                                   size_t out_cap, char *err, size_t err_size)
{
    int year, month, day;
    if (iso_ts == NULL || out_buf == NULL || out_len == 0u
            || out_len > out_cap || !ibmi_dt_valid_iso_timestamp(iso_ts)) {
        dt_seterr(err, err_size, "invalid timestamp or output buffer");
        return -1;
    }
    year = (iso_ts[0] - '0') * 1000 + (iso_ts[1] - '0') * 100
           + (iso_ts[2] - '0') * 10 + (iso_ts[3] - '0');
    month = (iso_ts[5] - '0') * 10 + (iso_ts[6] - '0');
    day = (iso_ts[8] - '0') * 10 + (iso_ts[9] - '0');

    if (out_len == 10u && (fmt_code == 0xD8u || fmt_code == 0xDBu)) {
        ibmi_dt_format_iso10(year, month, day, out_buf);
        return 0;
    }
    if (out_len == 10u && fmt_code == 0xD9u) {
        ibmi_dt_format_eur10(year, month, day, 0x4Bu, out_buf);
        return 0;
    }
    if (out_len == 10u && fmt_code == 0xDAu) {
        ibmi_dt_format_usa10(year, month, day, 0x61u, out_buf);
        return 0;
    }
    if (out_len == 26u) {
        if (encode_ascii_cp037_exact(iso_ts, 26u, out_buf) != 0) {
            dt_seterr(err, err_size, "timestamp encode failed");
            return -1;
        }
        return 0;
    }
    if (out_len == 8u && fmt_code == 0xD8u) {
        if (encode_ascii_cp037_exact(iso_ts + 11u, 8u, out_buf) != 0) {
            dt_seterr(err, err_size, "time encode failed");
            return -1;
        }
        return 0;
    }
    dt_seterr(err, err_size, "unsupported format len=%u code=0x%02x",
              out_len, (unsigned)fmt_code);
    return -1;
}
