/* CPU-agnostic, stateless IBM i Spooled Files (*SPLF), DDS PRTF parser,
 * and Pure-C11 PDF-1.4 generator (CVTSPLPDF).
 *
 * Strictly CPU-agnostic (zero PowerPC-AS headers/symbols), stateless (zero
 * hidden process-global mutable state), and zero floating-point arithmetic.
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_splf.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Common Helpers (Zero Mutable Globals, Zero Floats, Zero ppc_ Dependencies)
 * ========================================================================= */

static void seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0u) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static int eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static void upper_copy(const char *src, char *dst, size_t dst_cap)
{
    size_t i = 0u;
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && i + 1u < dst_cap) {
        dst[i] = (char)toupper((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static void str_copy_trunc(const char *src, char *dst, size_t dst_cap)
{
    size_t i = 0u;
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && i + 1u < dst_cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static int splf_norm_pg_ident(const char *src, char *dst, size_t dst_cap)
{
    size_t i;
    if (src == NULL || dst == NULL || dst_cap < 2u || src[0] == '\0') {
        return -1;
    }
    for (i = 0u; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if (i + 1u >= dst_cap || i + 1u >= IBMI_PG_MAX_IDENT) {
            return -1;
        }
        if (i == 0u) {
            if (!isalpha(c) && c != '_') {
                return -1;
            }
        } else {
            if (!isalnum(c) && c != '_') {
                return -1;
            }
        }
        dst[i] = (char)tolower(c);
    }
    dst[i] = '\0';
    return 0;
}

static int splf_valid_id(const char *id)
{
    size_t i;
    if (id == NULL || id[0] == '\0') {
        return 0;
    }
    for (i = 0u; id[i] != '\0'; i++) {
        unsigned char c = (unsigned char)id[i];
        if (i >= IBMI_SPLF_MAX_ID - 1u) {
            return 0;
        }
        if (!isalnum(c) && c != '_' && c != '-') {
            return 0;
        }
    }
    return 1;
}

static int splf_parse_u32(const char *s, uint32_t *out)
{
    uint64_t val = 0u;
    size_t i = 0u;
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return -1;
    }
    while (s[i] != '\0') {
        if (!isdigit((unsigned char)s[i])) {
            return -1;
        }
        val = val * 10u + (uint64_t)(s[i] - '0');
        if (val > UINT32_MAX) {
            return -1;
        }
        i++;
    }
    *out = (uint32_t)val;
    return 0;
}

static int buf_appendf_fixed(char *buf, size_t cap, size_t *pos,
                             const char *fmt, ...)
{
    va_list ap;
    int n;
    if (buf == NULL || pos == NULL || *pos >= cap) {
        return -1;
    }
    va_start(ap, fmt);
    n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *pos) {
        return -1;
    }
    *pos += (size_t)n;
    return 0;
}

/* Dynamic growable byte buffer (caller-owned). */
typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} SplfDynBuf;

static void dyn_free(SplfDynBuf *b)
{
    if (b == NULL) {
        return;
    }
    free(b->data);
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
}

static int dyn_reserve(SplfDynBuf *b, size_t extra)
{
    size_t need;
    size_t new_cap;
    uint8_t *p;
    if (b == NULL) {
        return -1;
    }
    if (extra > SIZE_MAX - b->len - 1u) {
        return -1;
    }
    need = b->len + extra + 1u;
    if (need <= b->cap) {
        return 0;
    }
    new_cap = b->cap > 0u ? b->cap : 512u;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = need;
            break;
        }
        new_cap *= 2u;
    }
    p = realloc(b->data, new_cap);
    if (p == NULL) {
        return -1;
    }
    b->data = p;
    b->cap = new_cap;
    return 0;
}

static int dyn_append(SplfDynBuf *b, const void *src, size_t n)
{
    if (n == 0u) {
        if (b->data == NULL) {
            if (dyn_reserve(b, 0u) != 0) {
                return -1;
            }
            b->data[0] = '\0';
        }
        return 0;
    }
    if (dyn_reserve(b, n) != 0) {
        return -1;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

static int dyn_append_ch(SplfDynBuf *b, char c)
{
    return dyn_append(b, &c, 1u);
}

static int dyn_append_str(SplfDynBuf *b, const char *s)
{
    if (s == NULL) {
        return 0;
    }
    return dyn_append(b, s, strlen(s));
}

static int dyn_appendf(SplfDynBuf *b, const char *fmt, ...)
{
    va_list ap, ap2;
    int n;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0u, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return -1;
    }
    if (dyn_reserve(b, (size_t)n) != 0) {
        va_end(ap2);
        return -1;
    }
    (void)vsnprintf((char *)(b->data + b->len), (size_t)n + 1u, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
    return 0;
}

static int splf_mkdir_p(const char *dir, char *err, size_t err_size)
{
    char tmp[1024];
    size_t len, i;
    struct stat st;

    if (dir == NULL || dir[0] == '\0') {
        seterr(err, err_size, "splf: empty spool directory");
        return -1;
    }
    len = strlen(dir);
    if (len >= sizeof(tmp)) {
        seterr(err, err_size, "splf: spool directory path too long");
        return -1;
    }
    if (stat(dir, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            return 0;
        }
        seterr(err, err_size, "splf: '%s' exists and is not a directory", dir);
        return -1;
    }
    memcpy(tmp, dir, len + 1u);
    while (len > 1u && tmp[len - 1u] == '/') {
        tmp[--len] = '\0';
    }
    for (i = 1u; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                seterr(err, err_size, "splf: mkdir '%s' failed: %s",
                       tmp, strerror(errno));
                return -1;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        seterr(err, err_size, "splf: mkdir '%s' failed: %s",
               tmp, strerror(errno));
        return -1;
    }
    return 0;
}

static int splf_atomic_write_file(const char *path, const void *data,
                                  size_t len, char *err, size_t err_size)
{
    char tmp_path[1200];
    FILE *fp;
    int n;

    if (path == NULL || path[0] == '\0') {
        seterr(err, err_size, "splf: empty output path");
        return -1;
    }
    n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%lx",
                 path, (long)getpid(), (unsigned long)(uintptr_t)&tmp_path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        seterr(err, err_size, "splf: output path too long");
        return -1;
    }
    fp = fopen(tmp_path, "wb");
    if (fp == NULL) {
        seterr(err, err_size, "splf: cannot create '%s': %s",
               tmp_path, strerror(errno));
        return -1;
    }
    if (len > 0u && fwrite(data, 1u, len, fp) != len) {
        int saved = errno;
        (void)fclose(fp);
        (void)unlink(tmp_path);
        seterr(err, err_size, "splf: write failed for '%s': %s",
               tmp_path, strerror(saved));
        return -1;
    }
    if (fflush(fp) != 0 || fclose(fp) != 0) {
        int saved = errno;
        (void)unlink(tmp_path);
        seterr(err, err_size, "splf: close failed for '%s': %s",
               tmp_path, strerror(saved));
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        int saved = errno;
        (void)unlink(tmp_path);
        seterr(err, err_size, "splf: rename '%s' -> '%s' failed: %s",
               tmp_path, path, strerror(saved));
        return -1;
    }
    return 0;
}

static int splf_read_entire_file(const char *path, char **out_buf,
                                 size_t *out_len, char *err, size_t err_size)
{
    FILE *fp;
    SplfDynBuf db = { NULL, 0u, 0u };
    uint8_t chunk[4096];
    size_t got;

    if (out_buf != NULL) {
        *out_buf = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0u;
    }
    fp = fopen(path, "rb");
    if (fp == NULL) {
        seterr(err, err_size, "splf: cannot open '%s': %s",
               path, strerror(errno));
        return -1;
    }
    while ((got = fread(chunk, 1u, sizeof(chunk), fp)) > 0u) {
        if (dyn_append(&db, chunk, got) != 0) {
            (void)fclose(fp);
            dyn_free(&db);
            seterr(err, err_size, "splf: out of memory reading '%s'", path);
            return -1;
        }
    }
    if (ferror(fp)) {
        (void)fclose(fp);
        dyn_free(&db);
        seterr(err, err_size, "splf: read error on '%s'", path);
        return -1;
    }
    (void)fclose(fp);
    if (db.data == NULL) {
        if (dyn_reserve(&db, 0u) != 0) {
            seterr(err, err_size, "splf: out of memory");
            return -1;
        }
        db.data[0] = '\0';
    }
    if (out_len != NULL) {
        *out_len = db.len;
    }
    if (out_buf != NULL) {
        *out_buf = (char *)db.data;
    } else {
        dyn_free(&db);
    }
    return 0;
}

static void splf_utc_now(char *dst, size_t cap)
{
    time_t now = time(NULL);
    struct tm tmv;
    if (dst == NULL || cap == 0u) {
        return;
    }
    memset(&tmv, 0, sizeof(tmv));
    if (gmtime_r(&now, &tmv) != NULL) {
        unsigned yr = (unsigned)((tmv.tm_year + 1900) & 0x3FFF) % 10000u;
        unsigned mo = (unsigned)(tmv.tm_mon + 1) % 100u;
        unsigned dy = (unsigned)(tmv.tm_mday) % 100u;
        unsigned hr = (unsigned)(tmv.tm_hour) % 100u;
        unsigned mi = (unsigned)(tmv.tm_min) % 100u;
        unsigned sc = (unsigned)(tmv.tm_sec) % 100u;
        (void)snprintf(dst, cap, "%04u-%02u-%02uT%02u:%02u:%02uZ",
                       yr, mo, dy, hr, mi, sc);
    } else {
        (void)snprintf(dst, cap, "%s", "1970-01-01T00:00:00Z");
    }
}

/* =========================================================================
 * Self-Contained JSON Serializer & Parser for IbmiSplfMeta
 * ========================================================================= */

static int json_append_escaped(SplfDynBuf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)(s != NULL ? s : "");
    if (dyn_append_ch(b, '"') != 0) {
        return -1;
    }
    while (*p != '\0') {
        unsigned char c = *p++;
        switch (c) {
        case '"':  if (dyn_append_str(b, "\\\"") != 0) return -1; break;
        case '\\': if (dyn_append_str(b, "\\\\") != 0) return -1; break;
        case '\b': if (dyn_append_str(b, "\\b") != 0)  return -1; break;
        case '\f': if (dyn_append_str(b, "\\f") != 0)  return -1; break;
        case '\n': if (dyn_append_str(b, "\\n") != 0)  return -1; break;
        case '\r': if (dyn_append_str(b, "\\r") != 0)  return -1; break;
        case '\t': if (dyn_append_str(b, "\\t") != 0)  return -1; break;
        default:
            if (c < 0x20u) {
                if (dyn_appendf(b, "\\u%04x", (unsigned)c) != 0) {
                    return -1;
                }
            } else {
                if (dyn_append_ch(b, (char)c) != 0) {
                    return -1;
                }
            }
            break;
        }
    }
    return dyn_append_ch(b, '"');
}

static int splf_meta_to_json(const IbmiSplfMeta *m, SplfDynBuf *out)
{
    if (m == NULL || out == NULL) {
        return -1;
    }
    if (dyn_append_str(out, "{\n  \"id\": ") != 0
            || json_append_escaped(out, m->id) != 0
            || dyn_appendf(out, ",\n  \"splnbr\": %" PRIu32 ",\n  \"file_name\": ",
                           m->splnbr) != 0
            || json_append_escaped(out, m->file_name) != 0
            || dyn_append_str(out, ",\n  \"user\": ") != 0
            || json_append_escaped(out, m->user) != 0
            || dyn_append_str(out, ",\n  \"job_name\": ") != 0
            || json_append_escaped(out, m->job_name) != 0
            || dyn_append_str(out, ",\n  \"user_data\": ") != 0
            || json_append_escaped(out, m->user_data) != 0
            || dyn_append_str(out, ",\n  \"status\": ") != 0
            || json_append_escaped(out, m->status) != 0
            || dyn_appendf(out,
                           ",\n  \"pages\": %" PRIu32
                           ",\n  \"lines\": %" PRIu32
                           ",\n  \"page_lines\": %u"
                           ",\n  \"page_cols\": %u"
                           ",\n  \"created_at\": ",
                           m->pages, m->lines,
                           (unsigned)m->page_lines,
                           (unsigned)m->page_cols) != 0
            || json_append_escaped(out, m->created_at) != 0
            || dyn_append_str(out, ",\n  \"text_path\": ") != 0
            || json_append_escaped(out, m->text_path) != 0
            || dyn_append_str(out, "\n}\n") != 0) {
        return -1;
    }
    return 0;
}

static void json_skip_ws(const char **p)
{
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') {
        (*p)++;
    }
}

static int json_hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int json_parse_string(const char **p, char *dst, size_t cap)
{
    size_t pos = 0u;
    if (**p != '"') {
        return -1;
    }
    (*p)++;
    while (**p != '\0' && **p != '"') {
        char c = **p;
        if (c == '\\') {
            (*p)++;
            c = **p;
            if (c == '\0') {
                return -1;
            }
            switch (c) {
            case '"':  c = '"';  (*p)++; break;
            case '\\': c = '\\'; (*p)++; break;
            case '/':  c = '/';  (*p)++; break;
            case 'b':  c = '\b'; (*p)++; break;
            case 'f':  c = '\f'; (*p)++; break;
            case 'n':  c = '\n'; (*p)++; break;
            case 'r':  c = '\r'; (*p)++; break;
            case 't':  c = '\t'; (*p)++; break;
            case 'u': {
                int h0, h1, h2, h3;
                unsigned cp;
                (*p)++;
                if ((*p)[0] == '\0' || (*p)[1] == '\0'
                        || (*p)[2] == '\0' || (*p)[3] == '\0') {
                    return -1;
                }
                h0 = json_hex_val((*p)[0]);
                h1 = json_hex_val((*p)[1]);
                h2 = json_hex_val((*p)[2]);
                h3 = json_hex_val((*p)[3]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
                    return -1;
                }
                cp = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                *p += 4;
                c = (cp < 0x80u) ? (char)cp : '?';
                break;
            }
            default:
                return -1;
            }
        } else {
            if ((unsigned char)c < 0x20u) {
                return -1;
            }
            (*p)++;
        }
        if (dst != NULL && cap > 0u && pos + 1u < cap) {
            dst[pos++] = c;
        }
    }
    if (**p != '"') {
        return -1;
    }
    (*p)++;
    if (dst != NULL && cap > 0u) {
        dst[pos] = '\0';
    }
    return 0;
}

static int json_parse_u32(const char **p, uint32_t *out)
{
    uint64_t val = 0u;
    int digits = 0;
    while (isdigit((unsigned char)**p)) {
        val = val * 10u + (uint64_t)(**p - '0');
        if (val > UINT32_MAX) {
            return -1;
        }
        (*p)++;
        digits = 1;
    }
    if (!digits) {
        return -1;
    }
    if (out != NULL) {
        *out = (uint32_t)val;
    }
    return 0;
}

static int json_skip_value(const char **p)
{
    json_skip_ws(p);
    if (**p == '"') {
        return json_parse_string(p, NULL, 0u);
    }
    if (**p == '-' || isdigit((unsigned char)**p)) {
        if (**p == '-') {
            (*p)++;
        }
        if (!isdigit((unsigned char)**p)) {
            return -1;
        }
        while (isdigit((unsigned char)**p)) {
            (*p)++;
        }
        if (**p == '.') {
            (*p)++;
            while (isdigit((unsigned char)**p)) {
                (*p)++;
            }
        }
        if (**p == 'e' || **p == 'E') {
            (*p)++;
            if (**p == '+' || **p == '-') {
                (*p)++;
            }
            while (isdigit((unsigned char)**p)) {
                (*p)++;
            }
        }
        return 0;
    }
    if (strncmp(*p, "true", 4u) == 0)  { *p += 4; return 0; }
    if (strncmp(*p, "false", 5u) == 0) { *p += 5; return 0; }
    if (strncmp(*p, "null", 4u) == 0)  { *p += 4; return 0; }
    if (**p == '{' || **p == '[') {
        char close = (**p == '{') ? '}' : ']';
        int depth = 1;
        (*p)++;
        while (**p != '\0' && depth > 0) {
            if (**p == '"') {
                if (json_parse_string(p, NULL, 0u) != 0) {
                    return -1;
                }
                continue;
            }
            if (**p == '{' || **p == '[') {
                depth++;
            } else if (**p == '}' || **p == ']') {
                depth--;
                if (depth == 0 && **p != close) {
                    return -1;
                }
            }
            (*p)++;
        }
        return depth == 0 ? 0 : -1;
    }
    return -1;
}

static int splf_meta_from_json(const char *json_text, IbmiSplfMeta *out)
{
    const char *p = json_text;
    int has_id = 0, has_splnbr = 0, has_file = 0;

    if (json_text == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->page_lines = 66u;
    out->page_cols = 132u;
    out->pages = 1u;
    str_copy_trunc("RDY", out->status, sizeof(out->status));

    json_skip_ws(&p);
    if (*p != '{') {
        return -1;
    }
    p++;
    json_skip_ws(&p);
    if (*p == '}') {
        return -1;
    }
    for (;;) {
        char key[64];
        uint32_t uval = 0u;
        json_skip_ws(&p);
        if (json_parse_string(&p, key, sizeof(key)) != 0) {
            return -1;
        }
        json_skip_ws(&p);
        if (*p != ':') {
            return -1;
        }
        p++;
        json_skip_ws(&p);

        if (strcmp(key, "id") == 0) {
            if (json_parse_string(&p, out->id, sizeof(out->id)) != 0) return -1;
            has_id = 1;
        } else if (strcmp(key, "splnbr") == 0) {
            if (json_parse_u32(&p, &out->splnbr) != 0) return -1;
            has_splnbr = 1;
        } else if (strcmp(key, "file_name") == 0) {
            if (json_parse_string(&p, out->file_name, sizeof(out->file_name)) != 0) return -1;
            has_file = 1;
        } else if (strcmp(key, "user") == 0) {
            if (json_parse_string(&p, out->user, sizeof(out->user)) != 0) return -1;
        } else if (strcmp(key, "job_name") == 0) {
            if (json_parse_string(&p, out->job_name, sizeof(out->job_name)) != 0) return -1;
        } else if (strcmp(key, "user_data") == 0) {
            if (json_parse_string(&p, out->user_data, sizeof(out->user_data)) != 0) return -1;
        } else if (strcmp(key, "status") == 0) {
            if (json_parse_string(&p, out->status, sizeof(out->status)) != 0) return -1;
        } else if (strcmp(key, "pages") == 0) {
            if (json_parse_u32(&p, &out->pages) != 0) return -1;
        } else if (strcmp(key, "lines") == 0) {
            if (json_parse_u32(&p, &out->lines) != 0) return -1;
        } else if (strcmp(key, "page_lines") == 0) {
            if (json_parse_u32(&p, &uval) != 0 || uval > UINT16_MAX) return -1;
            out->page_lines = (uint16_t)uval;
        } else if (strcmp(key, "page_cols") == 0) {
            if (json_parse_u32(&p, &uval) != 0 || uval > UINT16_MAX) return -1;
            out->page_cols = (uint16_t)uval;
        } else if (strcmp(key, "created_at") == 0) {
            if (json_parse_string(&p, out->created_at, sizeof(out->created_at)) != 0) return -1;
        } else if (strcmp(key, "text_path") == 0) {
            if (json_parse_string(&p, out->text_path, sizeof(out->text_path)) != 0) return -1;
        } else {
            if (json_skip_value(&p) != 0) {
                return -1;
            }
        }

        json_skip_ws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p++;
            break;
        }
        return -1;
    }
    json_skip_ws(&p);
    if (*p != '\0') {
        return -1;
    }
    if (!has_id || !has_splnbr || !has_file || !splf_valid_id(out->id)) {
        return -1;
    }
    return 0;
}

/* =========================================================================
 * DDS PRTF Parser (ibmi_prtf_parse_dds)
 * ========================================================================= */

typedef enum {
    PRTF_KW_SPACEB = 1,
    PRTF_KW_SPACEA,
    PRTF_KW_SKIPB,
    PRTF_KW_SKIPA,
    PRTF_KW_EDTCDE,
    PRTF_KW_PAGSIZE,
    PRTF_KW_OVRFLW,
    PRTF_KW_TEXT,
    PRTF_KW_EDTWRD,
    PRTF_KW_DFT,
    PRTF_KW_REF,
    PRTF_KW_REFFLD,
    PRTF_KW_IGNORE_ARG,
    PRTF_KW_IGNORE_NOARG,
    PRTF_KW_SYSVAL
} PrtfKwKind;

typedef struct {
    char       name[12];
    PrtfKwKind kind;
} PrtfKwSpec;

static const PrtfKwSpec prtf_kw_table[] = {
    { "SPACEB",    PRTF_KW_SPACEB },
    { "SPACEA",    PRTF_KW_SPACEA },
    { "SKIPB",     PRTF_KW_SKIPB },
    { "SKIPA",     PRTF_KW_SKIPA },
    { "EDTCDE",    PRTF_KW_EDTCDE },
    { "PAGSIZE",   PRTF_KW_PAGSIZE },
    { "PAGESIZE",  PRTF_KW_PAGSIZE },
    { "OVRFLW",    PRTF_KW_OVRFLW },
    { "TEXT",      PRTF_KW_TEXT },
    { "EDTWRD",    PRTF_KW_EDTWRD },
    { "DFT",       PRTF_KW_DFT },
    { "ALIAS",     PRTF_KW_IGNORE_ARG },
    { "REF",       PRTF_KW_REF },
    { "REFFLD",    PRTF_KW_REFFLD },
    { "FONT",      PRTF_KW_IGNORE_ARG },
    { "CPI",       PRTF_KW_IGNORE_ARG },
    { "LPI",       PRTF_KW_IGNORE_ARG },
    { "CHRSIZ",    PRTF_KW_IGNORE_ARG },
    { "POSITION",  PRTF_KW_IGNORE_ARG },
    { "DATFMT",    PRTF_KW_IGNORE_ARG },
    { "DATSEP",    PRTF_KW_IGNORE_ARG },
    { "TIMFMT",    PRTF_KW_IGNORE_ARG },
    { "TIMSEP",    PRTF_KW_IGNORE_ARG },
    { "COLHDG",    PRTF_KW_IGNORE_ARG },
    { "LINE",      PRTF_KW_IGNORE_ARG },
    { "BOX",       PRTF_KW_IGNORE_ARG },
    { "UNDERLINE", PRTF_KW_IGNORE_NOARG },
    { "HIGHLIGHT", PRTF_KW_IGNORE_NOARG },
    { "INDARA",    PRTF_KW_IGNORE_NOARG },
    { "ENDPAGE",   PRTF_KW_IGNORE_NOARG },
    { "CVTDTA",    PRTF_KW_IGNORE_NOARG },
    { "DATE",      PRTF_KW_SYSVAL },
    { "TIME",      PRTF_KW_SYSVAL },
    { "PAGNBR",    PRTF_KW_SYSVAL }
};

static const PrtfKwSpec *prtf_find_kw(const char *word)
{
    size_t i;
    for (i = 0u; i < sizeof(prtf_kw_table) / sizeof(prtf_kw_table[0]); i++) {
        if (eq_ci(word, prtf_kw_table[i].name)) {
            return &prtf_kw_table[i];
        }
    }
    return NULL;
}

static int prtf_is_valid_edtcde(char c)
{
    static const char valid[] = "1234ABCDJKLMNOQPXYZ";
    char u = (char)toupper((unsigned char)c);
    return u != '\0' && strchr(valid, u) != NULL;
}

static int prtf_is_valid_ident(const char *s)
{
    size_t i;
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    for (i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (i == 0u) {
            if (!isalpha(c) && c != '$' && c != '@' && c != '#' && c != '_') {
                return 0;
            }
        } else {
            if (!isalnum(c) && c != '$' && c != '@' && c != '#' && c != '_') {
                return 0;
            }
        }
    }
    return 1;
}

static void prtf_slice_col(const char *line, size_t line_len,
                           size_t col1, size_t col2, int trim,
                           char *out, size_t cap)
{
    size_t start = col1 > 0u ? col1 - 1u : 0u;
    size_t end = col2;
    size_t n = 0u;
    if (out == NULL || cap == 0u) {
        return;
    }
    out[0] = '\0';
    if (start >= line_len) {
        return;
    }
    if (end > line_len) {
        end = line_len;
    }
    if (trim) {
        while (start < end && (line[start] == ' ' || line[start] == '\t')) {
            start++;
        }
        while (end > start && (line[end - 1u] == ' ' || line[end - 1u] == '\t')) {
            end--;
        }
    }
    while (start < end && n + 1u < cap) {
        out[n++] = line[start++];
    }
    out[n] = '\0';
}

static int prtf_parse_quoted(const char **cursor, char *dst, size_t cap)
{
    const char *p = *cursor;
    size_t n = 0u;
    if (*p != '\'') {
        return -1;
    }
    p++;
    while (*p != '\0') {
        if (*p == '\'') {
            if (p[1] == '\'') {
                if (dst != NULL && cap > 0u && n + 1u < cap) {
                    dst[n++] = '\'';
                }
                p += 2;
                continue;
            }
            p++;
            if (dst != NULL && cap > 0u) {
                dst[n] = '\0';
            }
            *cursor = p;
            return 0;
        }
        if (dst != NULL && cap > 0u && n + 1u < cap) {
            dst[n++] = *p;
        }
        p++;
    }
    return -1; /* Unterminated quote */
}

static int prtf_take_paren_arg(const char **cursor, char *arg, size_t cap)
{
    const char *p = *cursor;
    size_t n = 0u;
    int depth = 0;
    int in_quote = 0;

    if (*p != '(') {
        return -1;
    }
    p++;
    depth = 1;
    while (*p != '\0' && depth > 0) {
        char c = *p;
        if (c == '\'') {
            if (in_quote && p[1] == '\'') {
                if (n + 2u < cap) {
                    arg[n++] = '\'';
                    arg[n++] = '\'';
                }
                p += 2;
                continue;
            }
            in_quote = !in_quote;
        } else if (!in_quote) {
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    p++;
                    break;
                }
            }
        }
        if (n + 1u >= cap) {
            return -1;
        }
        arg[n++] = c;
        p++;
    }
    if (depth != 0 || in_quote) {
        return -1;
    }
    arg[n] = '\0';
    *cursor = p;
    return 0;
}

static void prtf_skip_ws(const char **p)
{
    while (**p == ' ' || **p == '\t') {
        (*p)++;
    }
}

static int prtf_parse_pos_col(const char *tok, const IbmiPrtfFormat *fmt,
                              uint16_t cur_row, uint16_t *col_out)
{
    uint32_t v = 0u;
    if (tok == NULL || tok[0] == '\0') {
        *col_out = 0u;
        return 0;
    }
    if (tok[0] == '+') {
        uint16_t base = 1u;
        if (splf_parse_u32(tok + 1, &v) != 0 || v > 255u) {
            return -1;
        }
        if (fmt != NULL && fmt->field_count > 0u) {
            const IbmiPrtfField *prev = &fmt->fields[fmt->field_count - 1u];
            if (cur_row == 0u || prev->row == cur_row) {
                uint16_t pw = prev->width > 0u
                            ? prev->width
                            : (uint16_t)strlen(prev->text);
                uint16_t pc = prev->col > 0u ? prev->col : 1u;
                base = (uint16_t)(pc + pw);
            }
        }
        if ((uint32_t)base + v > IBMI_SPLF_MAX_LINE) {
            return -1;
        }
        *col_out = (uint16_t)(base + v);
        return 0;
    }
    if (splf_parse_u32(tok, &v) != 0 || v == 0u || v > IBMI_SPLF_MAX_LINE) {
        return -1;
    }
    *col_out = (uint16_t)v;
    return 0;
}

static int prtf_apply_keywords(IbmiPrtfDef *def, IbmiPrtfFormat *fmt,
                               IbmiPrtfField *field, int *explicit_ovrflw,
                               const char *kw_area, unsigned line_no,
                               char *err, size_t err_size)
{
    const char *p = kw_area;
    while (p != NULL) {
        char word[64];
        size_t wlen = 0u;
        const PrtfKwSpec *spec;
        char arg[256];
        int has_paren = 0;

        prtf_skip_ws(&p);
        if (*p == '\0') {
            break;
        }
        if (*p == '\'') {
            seterr(err, err_size,
                   "prtf line %u: unexpected string literal in keyword area",
                   line_no);
            return -1;
        }
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '(') {
            if (wlen + 1u >= sizeof(word)) {
                seterr(err, err_size, "prtf line %u: keyword too long",
                       line_no);
                return -1;
            }
            word[wlen++] = *p++;
        }
        word[wlen] = '\0';
        spec = prtf_find_kw(word);
        if (spec == NULL) {
            seterr(err, err_size, "prtf line %u: unknown keyword '%s'",
                   line_no, word);
            return -1;
        }
        arg[0] = '\0';
        if (*p == '(') {
            if (prtf_take_paren_arg(&p, arg, sizeof(arg)) != 0) {
                seterr(err, err_size,
                       "prtf line %u: malformed arguments for %s",
                       line_no, word);
                return -1;
            }
            has_paren = 1;
        }

        switch (spec->kind) {
        case PRTF_KW_SPACEB:
        case PRTF_KW_SPACEA:
        case PRTF_KW_SKIPB:
        case PRTF_KW_SKIPA: {
            uint32_t v = 1u;
            if (has_paren) {
                const char *a = arg;
                char num[32];
                size_t ni = 0u;
                prtf_skip_ws(&a);
                while (*a != '\0' && *a != ' ' && *a != '\t' && ni + 1u < sizeof(num)) {
                    num[ni++] = *a++;
                }
                num[ni] = '\0';
                prtf_skip_ws(&a);
                if (*a != '\0' || splf_parse_u32(num, &v) != 0 || v > 255u) {
                    seterr(err, err_size, "prtf line %u: invalid value '%s' for %s",
                           line_no, arg, word);
                    return -1;
                }
            }
            if ((spec->kind == PRTF_KW_SKIPB || spec->kind == PRTF_KW_SKIPA)
                    && v == 0u) {
                seterr(err, err_size, "prtf line %u: %s requires value >= 1",
                       line_no, word);
                return -1;
            }
            if (field != NULL) {
                if (spec->kind == PRTF_KW_SPACEB) field->spaceb = (uint16_t)v;
                else if (spec->kind == PRTF_KW_SPACEA) field->spacea = (uint16_t)v;
                else if (spec->kind == PRTF_KW_SKIPB) field->skipb = (uint16_t)v;
                else field->skipa = (uint16_t)v;
            } else if (fmt != NULL) {
                if (spec->kind == PRTF_KW_SPACEB) fmt->spaceb = (uint16_t)v;
                else if (spec->kind == PRTF_KW_SPACEA) fmt->spacea = (uint16_t)v;
                else if (spec->kind == PRTF_KW_SKIPB) fmt->skipb = (uint16_t)v;
                else fmt->skipa = (uint16_t)v;
            } else {
                seterr(err, err_size,
                       "prtf line %u: %s not valid at file level",
                       line_no, word);
                return -1;
            }
            break;
        }
        case PRTF_KW_EDTCDE: {
            const char *a = arg;
            char code;
            if (!has_paren || field == NULL) {
                seterr(err, err_size,
                       "prtf line %u: EDTCDE(x) must follow a field", line_no);
                return -1;
            }
            prtf_skip_ws(&a);
            code = *a;
            if (!prtf_is_valid_edtcde(code)) {
                seterr(err, err_size,
                       "prtf line %u: invalid EDTCDE '%s'", line_no, arg);
                return -1;
            }
            a++;
            prtf_skip_ws(&a);
            if (*a != '\0' && *a != '*' && *a != '$') {
                seterr(err, err_size,
                       "prtf line %u: invalid EDTCDE modifier '%s'",
                       line_no, arg);
                return -1;
            }
            field->edtcde = (char)toupper((unsigned char)code);
            break;
        }
        case PRTF_KW_PAGSIZE: {
            const char *a = arg;
            char t1[32], t2[32];
            size_t i1 = 0u, i2 = 0u;
            uint32_t pl = 0u, pc = 0u;
            if (!has_paren) {
                seterr(err, err_size,
                       "prtf line %u: PAGSIZE requires (lines [cols])", line_no);
                return -1;
            }
            prtf_skip_ws(&a);
            while (*a != '\0' && *a != ' ' && *a != '\t' && i1 + 1u < sizeof(t1)) {
                t1[i1++] = *a++;
            }
            t1[i1] = '\0';
            prtf_skip_ws(&a);
            while (*a != '\0' && *a != ' ' && *a != '\t' && i2 + 1u < sizeof(t2)) {
                t2[i2++] = *a++;
            }
            t2[i2] = '\0';
            prtf_skip_ws(&a);
            if (*a != '\0' || splf_parse_u32(t1, &pl) != 0
                    || pl == 0u || pl > 255u) {
                seterr(err, err_size,
                       "prtf line %u: invalid PAGSIZE '%s'", line_no, arg);
                return -1;
            }
            def->page_lines = (uint16_t)pl;
            if (t2[0] != '\0') {
                if (splf_parse_u32(t2, &pc) != 0 || pc == 0u || pc > 378u) {
                    seterr(err, err_size,
                           "prtf line %u: invalid PAGSIZE cols '%s'",
                           line_no, t2);
                    return -1;
                }
                def->page_cols = (uint16_t)pc;
            }
            if (!(*explicit_ovrflw) && def->overflow_line > def->page_lines) {
                def->overflow_line = def->page_lines > 6u
                                   ? (uint16_t)(def->page_lines - 6u)
                                   : def->page_lines;
            }
            break;
        }
        case PRTF_KW_OVRFLW: {
            const char *a = arg;
            char num[32];
            size_t ni = 0u;
            uint32_t ov = 0u;
            if (!has_paren) {
                seterr(err, err_size, "prtf line %u: OVRFLW requires (n)",
                       line_no);
                return -1;
            }
            prtf_skip_ws(&a);
            while (*a != '\0' && *a != ' ' && *a != '\t' && ni + 1u < sizeof(num)) {
                num[ni++] = *a++;
            }
            num[ni] = '\0';
            prtf_skip_ws(&a);
            if (*a != '\0' || splf_parse_u32(num, &ov) != 0
                    || ov == 0u || ov > 255u) {
                seterr(err, err_size, "prtf line %u: invalid OVRFLW '%s'",
                       line_no, arg);
                return -1;
            }
            def->overflow_line = (uint16_t)ov;
            *explicit_ovrflw = 1;
            break;
        }
        case PRTF_KW_TEXT:
        case PRTF_KW_EDTWRD:
        case PRTF_KW_DFT: {
            const char *a = arg;
            char tmp_lit[128];
            if (!has_paren) {
                seterr(err, err_size, "prtf line %u: %s requires ('...')",
                       line_no, word);
                return -1;
            }
            prtf_skip_ws(&a);
            if (prtf_parse_quoted(&a, tmp_lit, sizeof(tmp_lit)) != 0) {
                seterr(err, err_size,
                       "prtf line %u: invalid quoted string in %s",
                       line_no, word);
                return -1;
            }
            break;
        }
        case PRTF_KW_REF: {
            const char *a = arg;
            char t1[64];
            size_t i1 = 0u;
            const char *sl;
            if (!has_paren) {
                seterr(err, err_size, "prtf line %u: REF requires (...)", line_no);
                return -1;
            }
            prtf_skip_ws(&a);
            while (*a != '\0' && *a != ' ' && *a != '\t' && i1 + 1u < sizeof(t1)) {
                t1[i1++] = *a++;
            }
            t1[i1] = '\0';
            sl = strrchr(t1, '/');
            upper_copy(sl != NULL ? sl + 1 : t1, def->ref_file, sizeof(def->ref_file));
            break;
        }
        case PRTF_KW_REFFLD: {
            const char *a = arg;
            char t1[64], t2[64];
            size_t i1 = 0u, i2 = 0u;
            const char *sl;
            if (!has_paren) {
                seterr(err, err_size, "prtf line %u: REFFLD requires (...)", line_no);
                return -1;
            }
            prtf_skip_ws(&a);
            while (*a != '\0' && *a != ' ' && *a != '\t' && i1 + 1u < sizeof(t1)) {
                t1[i1++] = *a++;
            }
            t1[i1] = '\0';
            prtf_skip_ws(&a);
            while (*a != '\0' && *a != ' ' && *a != '\t' && i2 + 1u < sizeof(t2)) {
                t2[i2++] = *a++;
            }
            t2[i2] = '\0';
            if (field != NULL && t1[0] != '\0') {
                sl = strrchr(t1, '/');
                upper_copy(sl != NULL ? sl + 1 : t1, field->ref_field, sizeof(field->ref_field));
                if (t2[0] != '\0') {
                    sl = strrchr(t2, '/');
                    upper_copy(sl != NULL ? sl + 1 : t2, field->ref_file, sizeof(field->ref_file));
                }
            }
            break;
        }
        case PRTF_KW_IGNORE_ARG:
            if (!has_paren) {
                seterr(err, err_size, "prtf line %u: %s requires (...)",
                       line_no, word);
                return -1;
            }
            break;
        case PRTF_KW_IGNORE_NOARG:
            if (has_paren) {
                seterr(err, err_size, "prtf line %u: %s takes no arguments",
                       line_no, word);
                return -1;
            }
            break;
        case PRTF_KW_SYSVAL:
            if (has_paren) {
                seterr(err, err_size, "prtf line %u: %s takes no arguments",
                       line_no, word);
                return -1;
            }
            break;
        }
    }
    return 0;
}

static int prtf_add_format(IbmiPrtfDef *def, const char *name,
                           IbmiPrtfFormat **fmt_out, unsigned line_no,
                           char *err, size_t err_size)
{
    IbmiPrtfFormat *f;
    if (!prtf_is_valid_ident(name) || strlen(name) >= IBMI_SPLF_MAX_NAME) {
        seterr(err, err_size, "prtf line %u: invalid record format name '%s'",
               line_no, name);
        return -1;
    }
    if (def->fmt_count >= IBMI_SPLF_MAX_PRTF_FMTS) {
        seterr(err, err_size, "prtf line %u: too many record formats (max %d)",
               line_no, IBMI_SPLF_MAX_PRTF_FMTS);
        return -1;
    }
    f = &def->fmts[def->fmt_count++];
    memset(f, 0, sizeof(*f));
    upper_copy(name, f->name, sizeof(f->name));
    *fmt_out = f;
    return 0;
}

static IbmiPrtfField *prtf_add_field(IbmiPrtfFormat *fmt, unsigned line_no,
                                     char *err, size_t err_size)
{
    IbmiPrtfField *fld;
    if (fmt == NULL) {
        seterr(err, err_size,
               "prtf line %u: field or constant appears before any R format",
               line_no);
        return NULL;
    }
    if (fmt->field_count >= IBMI_SPLF_MAX_PRTF_FIELDS) {
        seterr(err, err_size,
               "prtf line %u: too many fields in format '%s' (max %d)",
               line_no, fmt->name, IBMI_SPLF_MAX_PRTF_FIELDS);
        return NULL;
    }
    fld = &fmt->fields[fmt->field_count++];
    memset(fld, 0, sizeof(*fld));
    return fld;
}

static int prtf_is_fixed_cond_area(const char *line, size_t line_len)
{
    size_t i;
    size_t lim = line_len < 16u ? line_len : 16u;
    int all_blank = 1;
    for (i = 6u; i < lim; i++) {
        if (line[i] != ' ') {
            all_blank = 0;
            break;
        }
    }
    if (all_blank) {
        return 1;
    }
    /* Col 7: ' ', 'A', 'O'; cols 8-10, 11-13, 14-16: "   " or "[ N][0-9][0-9]" */
    if (line_len > 6u && line[6] != ' ' && line[6] != 'A' && line[6] != 'a'
            && line[6] != 'O' && line[6] != 'o') {
        return 0;
    }
    for (i = 7u; i < 16u && i < line_len; i += 3u) {
        char c0 = line[i];
        char c1 = (i + 1u < line_len) ? line[i + 1u] : ' ';
        char c2 = (i + 2u < line_len) ? line[i + 2u] : ' ';
        if (c0 == ' ' && c1 == ' ' && c2 == ' ') {
            continue;
        }
        if ((c0 == ' ' || c0 == 'N' || c0 == 'n')
                && isdigit((unsigned char)c1)
                && isdigit((unsigned char)c2)) {
            continue;
        }
        return 0;
    }
    return 1;
}

static int prtf_try_parse_fixed(IbmiPrtfDef *def, IbmiPrtfFormat **cur_fmt,
                                IbmiPrtfField **last_fld, int *explicit_ovrflw,
                                const char *line, size_t line_len,
                                unsigned line_no, char *err, size_t err_size)
{
    char rec_flag;
    char name[32];
    char mid[32];
    char len_s[16], dec_s[16], row_s[16], col_s[16], kw[512];
    char dtype;

    if (line_len < 6u || toupper((unsigned char)line[5]) != 'A') {
        return 1; /* Not fixed-col */
    }
    if (!prtf_is_fixed_cond_area(line, line_len)) {
        return 1;
    }
    rec_flag = (line_len > 16u) ? (char)toupper((unsigned char)line[16]) : ' ';
    if (rec_flag != ' ' && rec_flag != 'R') {
        return 1;
    }
    if (line_len > 17u && line[17] != ' ') {
        return 1;
    }

    prtf_slice_col(line, line_len, 19u, 28u, 1, name, sizeof(name));

    /* Record format line: col 17 = 'R', col 19..28 = single ident, col 29..44 blank */
    if (rec_flag == 'R') {
        if (name[0] == '\0' || strchr(name, ' ') != NULL) {
            return 1;
        }
        prtf_slice_col(line, line_len, 29u, 44u, 1, mid, sizeof(mid));
        if (mid[0] != '\0') {
            return 1; /* Compact keywords started before col 45 -> use free-form */
        }
        if (prtf_add_format(def, name, cur_fmt, line_no, err, err_size) != 0) {
            return -1;
        }
        *last_fld = NULL;
        prtf_slice_col(line, line_len, 45u, line_len, 1, kw, sizeof(kw));
        if (kw[0] != '\0') {
            return prtf_apply_keywords(def, *cur_fmt, NULL, explicit_ovrflw,
                                       kw, line_no, err, err_size);
        }
        return 0;
    }

    /* Field line: col 19..28 has single identifier */
    if (name[0] != '\0') {
        uint32_t width = 0u, dec = 0u, row = 0u;
        uint16_t col = 0u;
        IbmiPrtfField *fld;

        if (strchr(name, ' ') != NULL || !prtf_is_valid_ident(name)) {
            return 1;
        }
        if (line_len > 28u && line[28] != ' ' && line[28] != '\t'
                && toupper((unsigned char)line[28]) != 'R') {
            return 1; /* Long field name (>10 chars) -> parse free-form tokens */
        }
        /* Reject if col 29 has non-space (except 'R' ref) */
        if (line_len >= 29u && line[28] != ' ' && line[28] != 'R' && line[28] != 'r') {
            return 1;
        }
        prtf_slice_col(line, line_len, 30u, 34u, 1, len_s, sizeof(len_s));
        dtype = (line_len >= 35u) ? (char)toupper((unsigned char)line[34]) : ' ';
        prtf_slice_col(line, line_len, 36u, 37u, 1, dec_s, sizeof(dec_s));
        prtf_slice_col(line, line_len, 39u, 41u, 1, row_s, sizeof(row_s));
        prtf_slice_col(line, line_len, 42u, 44u, 1, col_s, sizeof(col_s));
        {
            size_t kw_start = 45u;
            if (col_s[0] != '\0' && line_len >= 45u && isdigit((unsigned char)line[44])) {
                size_t cl = strlen(col_s);
                while (kw_start <= line_len && isdigit((unsigned char)line[kw_start - 1u])
                        && cl + 1u < sizeof(col_s)) {
                    col_s[cl++] = line[kw_start - 1u];
                    kw_start++;
                }
                col_s[cl] = '\0';
            }
            prtf_slice_col(line, line_len, kw_start, line_len, 1, kw, sizeof(kw));
        }

        /* Check if fixed-col numeric/type columns look like fixed-col DDS */
        if (len_s[0] != '\0' && splf_parse_u32(len_s, &width) != 0) {
            return 1;
        }
        if (dec_s[0] != '\0' && splf_parse_u32(dec_s, &dec) != 0) {
            return 1;
        }
        if (row_s[0] != '\0' && splf_parse_u32(row_s, &row) != 0) {
            return 1;
        }
        if (col_s[0] != '\0' && col_s[0] != '+' && !isdigit((unsigned char)col_s[0])) {
            return 1;
        }
        /* If col 30..44 are completely empty, might be compact field line on col 19..28? No, name had no space */
        if (dtype == ' ') {
            dtype = (dec_s[0] != '\0') ? 'S' : 'A';
        }
        if (dtype == 'L' && width == 0u) width = 10u;
        else if (dtype == 'T' && width == 0u) width = 8u;
        else if (dtype == 'Z' && width == 0u) width = 26u;
        else if (line_len >= 29u && (line[28] == 'R' || line[28] == 'r') && width == 0u) width = 16u;
        if (dtype != 'A' && dtype != 'S' && dtype != 'P' && dtype != 'B'
                && dtype != 'L' && dtype != 'T' && dtype != 'Z') {
            seterr(err, err_size,
                   "prtf line %u: invalid data type '%c' for field '%s'",
                   line_no, dtype, name);
            return -1;
        }
        if (width == 0u || width > IBMI_SPLF_MAX_LINE) {
            seterr(err, err_size,
                   "prtf line %u: invalid field width %u for field '%s'",
                   line_no, (unsigned)width, name);
            return -1;
        }
        if (dtype == 'A' && dec > 0u) {
            seterr(err, err_size,
                   "prtf line %u: decimal positions not allowed on alpha field '%s'",
                   line_no, name);
            return -1;
        }
        if (dec > width) {
            seterr(err, err_size,
                   "prtf line %u: decimals (%u) exceed width (%u) on '%s'",
                   line_no, (unsigned)dec, (unsigned)width, name);
            return -1;
        }
        if (row > 255u) {
            seterr(err, err_size, "prtf line %u: invalid row %u",
                   line_no, (unsigned)row);
            return -1;
        }
        if (prtf_parse_pos_col(col_s, *cur_fmt, (uint16_t)row, &col) != 0) {
            seterr(err, err_size, "prtf line %u: invalid column '%s'",
                   line_no, col_s);
            return -1;
        }

        fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
        if (fld == NULL) {
            return -1;
        }
        upper_copy(name, fld->name, sizeof(fld->name));
        fld->is_const = 0;
        fld->row = (uint16_t)row;
        fld->col = col;
        fld->width = (uint16_t)width;
        fld->decimals = (uint16_t)dec;
        fld->data_type = dtype;
        *last_fld = fld;

        if (kw[0] != '\0') {
            return prtf_apply_keywords(def, *cur_fmt, fld, explicit_ovrflw,
                                       kw, line_no, err, err_size);
        }
        return 0;
    }

    /* No name in cols 19..28: verify cols 29..38 are blank */
    prtf_slice_col(line, line_len, 29u, 38u, 1, mid, sizeof(mid));
    if (mid[0] != '\0') {
        return 1;
    }
    prtf_slice_col(line, line_len, 39u, 41u, 1, row_s, sizeof(row_s));
    prtf_slice_col(line, line_len, 42u, 44u, 1, col_s, sizeof(col_s));
    prtf_slice_col(line, line_len, 45u, line_len, 1, kw, sizeof(kw));

    if (row_s[0] == '\0' && col_s[0] == '\0' && kw[0] == '\0') {
        return 0; /* Blank A line */
    }

    /* Position-only line (RDi Report Designer puts row/col on line N and literal on line N+1) */
    if ((row_s[0] != '\0' || col_s[0] != '\0') && kw[0] == '\0') {
        uint32_t row = 0u;
        uint16_t col = 0u;
        IbmiPrtfField *fld;
        if (row_s[0] != '\0' && (splf_parse_u32(row_s, &row) != 0 || row > 255u)) {
            seterr(err, err_size, "prtf line %u: invalid row '%s'", line_no, row_s);
            return -1;
        }
        if (prtf_parse_pos_col(col_s, *cur_fmt, (uint16_t)row, &col) != 0) {
            seterr(err, err_size, "prtf line %u: invalid col '%s'", line_no, col_s);
            return -1;
        }
        fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
        if (fld == NULL) return -1;
        fld->is_const = 1;
        fld->row = (uint16_t)row;
        fld->col = col;
        fld->width = 0u;
        fld->data_type = 'A';
        *last_fld = fld;
        return 0;
    }

    /* Literal constant at col 45+ (may attach to preceding position-only placeholder) */
    if (kw[0] == '\'') {
        uint32_t row = 0u;
        uint16_t col = 0u;
        const char *p = kw;
        IbmiPrtfField *fld;

        if (row_s[0] == '\0' && col_s[0] == '\0' && *last_fld != NULL
                && (*last_fld)->is_const && (*last_fld)->width == 0u
                && (*last_fld)->text[0] == '\0') {
            fld = *last_fld;
            if (prtf_parse_quoted(&p, fld->text, sizeof(fld->text)) != 0) {
                seterr(err, err_size, "prtf line %u: unterminated string literal",
                       line_no);
                return -1;
            }
            fld->width = (uint16_t)strlen(fld->text);
            prtf_skip_ws(&p);
            if (*p != '\0') {
                return prtf_apply_keywords(def, *cur_fmt, fld, explicit_ovrflw,
                                           p, line_no, err, err_size);
            }
            return 0;
        }

        if (row_s[0] != '\0' && (splf_parse_u32(row_s, &row) != 0 || row > 255u)) {
            seterr(err, err_size, "prtf line %u: invalid literal row '%s'",
                   line_no, row_s);
            return -1;
        }
        if (prtf_parse_pos_col(col_s, *cur_fmt, (uint16_t)row, &col) != 0) {
            seterr(err, err_size, "prtf line %u: invalid literal col '%s'",
                   line_no, col_s);
            return -1;
        }
        fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
        if (fld == NULL) {
            return -1;
        }
        if (prtf_parse_quoted(&p, fld->text, sizeof(fld->text)) != 0) {
            seterr(err, err_size, "prtf line %u: unterminated string literal",
                   line_no);
            return -1;
        }
        fld->is_const = 1;
        fld->row = (uint16_t)row;
        fld->col = col;
        fld->width = (uint16_t)strlen(fld->text);
        fld->data_type = 'A';
        *last_fld = fld;
        prtf_skip_ws(&p);
        if (*p != '\0') {
            return prtf_apply_keywords(def, *cur_fmt, fld, explicit_ovrflw,
                                       p, line_no, err, err_size);
        }
        return 0;
    }

    /* System value (DATE/TIME/PAGNBR) with position */
    if (row_s[0] != '\0' || col_s[0] != '\0') {
        char word[32];
        size_t wi = 0u;
        const char *p = kw;
        const PrtfKwSpec *spec;
        uint32_t row = 0u;
        uint16_t col = 0u;
        IbmiPrtfField *fld;

        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '('
                && wi + 1u < sizeof(word)) {
            word[wi++] = *p++;
        }
        word[wi] = '\0';
        spec = prtf_find_kw(word);
        if (spec == NULL || spec->kind != PRTF_KW_SYSVAL) {
            seterr(err, err_size,
                   "prtf line %u: unexpected positioned entry '%s'",
                   line_no, kw);
            return -1;
        }
        if (row_s[0] != '\0' && (splf_parse_u32(row_s, &row) != 0 || row > 255u)) {
            seterr(err, err_size, "prtf line %u: invalid row '%s'",
                   line_no, row_s);
            return -1;
        }
        if (prtf_parse_pos_col(col_s, *cur_fmt, (uint16_t)row, &col) != 0) {
            seterr(err, err_size, "prtf line %u: invalid col '%s'",
                   line_no, col_s);
            return -1;
        }
        fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
        if (fld == NULL) {
            return -1;
        }
        upper_copy(word, fld->name, sizeof(fld->name));
        fld->row = (uint16_t)row;
        fld->col = col;
        fld->width = eq_ci(word, "PAGNBR") ? 4u : 8u;
        fld->data_type = eq_ci(word, "PAGNBR") ? 'S' : 'A';
        *last_fld = fld;
        prtf_skip_ws(&p);
        if (*p != '\0') {
            return prtf_apply_keywords(def, *cur_fmt, fld, explicit_ovrflw,
                                       p, line_no, err, err_size);
        }
        return 0;
    }

    /* Continuation keyword line (no name, no row/col) */
    return prtf_apply_keywords(def, *cur_fmt, *last_fld, explicit_ovrflw,
                               kw, line_no, err, err_size);
}

/* Read one token from compact/free-form DDS line.
 * Splits digits immediately preceding '\'' or '(' or keyword name when needed. */
static int prtf_read_num_or_pos(const char **p, char *tok, size_t cap)
{
    const char *s = *p;
    size_t n = 0u;
    prtf_skip_ws(&s);
    if (*s == '\0') {
        return 0;
    }
    if (*s == '+' && isdigit((unsigned char)s[1])) {
        tok[n++] = *s++;
        while (isdigit((unsigned char)*s) && n + 1u < cap) {
            tok[n++] = *s++;
        }
        tok[n] = '\0';
        *p = s;
        return 1;
    }
    if (isdigit((unsigned char)*s)) {
        while (isdigit((unsigned char)*s) && n + 1u < cap) {
            tok[n++] = *s++;
        }
        /* Do not consume if followed by a single data type letter like "10A" */
        if (isalpha((unsigned char)*s) && !isalpha((unsigned char)s[1])
                && s[1] != '(') {
            return 0;
        }
        tok[n] = '\0';
        *p = s;
        return 1;
    }
    return 0;
}

static int prtf_parse_free_line(IbmiPrtfDef *def, IbmiPrtfFormat **cur_fmt,
                                IbmiPrtfField **last_fld, int *explicit_ovrflw,
                                const char *rest, unsigned line_no,
                                char *err, size_t err_size)
{
    const char *p = rest;
    char tok1[64];
    size_t tlen = 0u;

    prtf_skip_ws(&p);
    if (*p == '\0') {
        return 0;
    }

    /* Case 1: Constant literal (optionally preceded by [row] [col]) */
    if (*p == '\'' || *p == '+' || isdigit((unsigned char)*p)) {
        char nums[2][32];
        size_t ncount = 0u;
        uint32_t row = 0u;
        uint16_t col = 0u;
        IbmiPrtfField *fld;

        while (ncount < 2u && prtf_read_num_or_pos(&p, nums[ncount],
                                                   sizeof(nums[0]))) {
            ncount++;
        }
        prtf_skip_ws(&p);
        if (*p == '\'') {
            if (ncount == 1u) {
                if (prtf_parse_pos_col(nums[0], *cur_fmt, 0u, &col) != 0) {
                    seterr(err, err_size, "prtf line %u: invalid col '%s'",
                           line_no, nums[0]);
                    return -1;
                }
            } else if (ncount == 2u) {
                if (splf_parse_u32(nums[0], &row) != 0 || row > 255u) {
                    seterr(err, err_size, "prtf line %u: invalid row '%s'",
                           line_no, nums[0]);
                    return -1;
                }
                if (prtf_parse_pos_col(nums[1], *cur_fmt, (uint16_t)row, &col) != 0) {
                    seterr(err, err_size, "prtf line %u: invalid col '%s'",
                           line_no, nums[1]);
                    return -1;
                }
            }
            fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
            if (fld == NULL) {
                return -1;
            }
            if (prtf_parse_quoted(&p, fld->text, sizeof(fld->text)) != 0) {
                seterr(err, err_size,
                       "prtf line %u: unterminated string literal", line_no);
                return -1;
            }
            fld->is_const = 1;
            fld->row = (uint16_t)row;
            fld->col = col;
            fld->width = (uint16_t)strlen(fld->text);
            fld->data_type = 'A';
            *last_fld = fld;
            prtf_skip_ws(&p);
            if (*p != '\0') {
                return prtf_apply_keywords(def, *cur_fmt, fld, explicit_ovrflw,
                                           p, line_no, err, err_size);
            }
            return 0;
        }

        /* Positioned system value like "1 70 PAGNBR" */
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '('
                && tlen + 1u < sizeof(tok1)) {
            tok1[tlen++] = *p++;
        }
        tok1[tlen] = '\0';
        {
            const PrtfKwSpec *spec = prtf_find_kw(tok1);
            if (spec != NULL && spec->kind == PRTF_KW_SYSVAL) {
                if (ncount == 1u) {
                    if (prtf_parse_pos_col(nums[0], *cur_fmt, 0u, &col) != 0) {
                        seterr(err, err_size, "prtf line %u: invalid col '%s'",
                               line_no, nums[0]);
                        return -1;
                    }
                } else if (ncount == 2u) {
                    if (splf_parse_u32(nums[0], &row) != 0 || row > 255u
                            || prtf_parse_pos_col(nums[1], *cur_fmt,
                                                  (uint16_t)row, &col) != 0) {
                        seterr(err, err_size,
                               "prtf line %u: invalid row/col", line_no);
                        return -1;
                    }
                }
                fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
                if (fld == NULL) {
                    return -1;
                }
                upper_copy(tok1, fld->name, sizeof(fld->name));
                fld->row = (uint16_t)row;
                fld->col = col;
                fld->width = eq_ci(tok1, "PAGNBR") ? 4u : 8u;
                fld->data_type = eq_ci(tok1, "PAGNBR") ? 'S' : 'A';
                *last_fld = fld;
                prtf_skip_ws(&p);
                if (*p != '\0') {
                    return prtf_apply_keywords(def, *cur_fmt, fld,
                                               explicit_ovrflw, p, line_no,
                                               err, err_size);
                }
                return 0;
            }
        }
        seterr(err, err_size, "prtf line %u: unexpected syntax near '%s'",
               line_no, rest);
        return -1;
    }

    /* Read first word */
    {
        const char *save = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '(') {
            if (tlen + 1u >= sizeof(tok1)) {
                seterr(err, err_size, "prtf line %u: token too long", line_no);
                return -1;
            }
            tok1[tlen++] = *p++;
        }
        tok1[tlen] = '\0';

        /* Case 2: Record format "R <fmt> [keywords...]" */
        if ((tok1[0] == 'R' || tok1[0] == 'r') && tok1[1] == '\0'
                && *p != '(') {
            char fname[64];
            size_t flen = 0u;
            prtf_skip_ws(&p);
            while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '('
                    && flen + 1u < sizeof(fname)) {
                fname[flen++] = *p++;
            }
            fname[flen] = '\0';
            if (fname[0] == '\0') {
                seterr(err, err_size,
                       "prtf line %u: missing record format name after R",
                       line_no);
                return -1;
            }
            if (prtf_add_format(def, fname, cur_fmt, line_no, err, err_size) != 0) {
                return -1;
            }
            *last_fld = NULL;
            prtf_skip_ws(&p);
            if (*p != '\0') {
                return prtf_apply_keywords(def, *cur_fmt, NULL, explicit_ovrflw,
                                           p, line_no, err, err_size);
            }
            return 0;
        }

        /* Case 3: Pure keyword continuation line */
        if (*p == '(' || prtf_find_kw(tok1) != NULL) {
            const PrtfKwSpec *spec = prtf_find_kw(tok1);
            if (spec != NULL && spec->kind == PRTF_KW_SYSVAL) {
                IbmiPrtfField *fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
                if (fld == NULL) {
                    return -1;
                }
                upper_copy(tok1, fld->name, sizeof(fld->name));
                fld->width = eq_ci(tok1, "PAGNBR") ? 4u : 8u;
                fld->data_type = eq_ci(tok1, "PAGNBR") ? 'S' : 'A';
                *last_fld = fld;
                prtf_skip_ws(&p);
                if (*p != '\0') {
                    return prtf_apply_keywords(def, *cur_fmt, fld,
                                               explicit_ovrflw, p, line_no,
                                               err, err_size);
                }
                return 0;
            }
            return prtf_apply_keywords(def, *cur_fmt, *last_fld,
                                       explicit_ovrflw, save, line_no,
                                       err, err_size);
        }
    }

    /* Case 4: Field declaration "<name> <len><type> [dec] [row] [col] [kw...]" */
    if (!prtf_is_valid_ident(tok1) || strlen(tok1) >= IBMI_SPLF_MAX_NAME) {
        seterr(err, err_size, "prtf line %u: invalid field name '%s'",
               line_no, tok1);
        return -1;
    }
    {
        char lt[32];
        size_t lti = 0u;
        uint32_t width = 0u, dec = 0u, row = 0u;
        uint16_t col = 0u;
        int has_inline_dec = 0;
        char dtype = 'A';
        char nums[3][32];
        size_t ncount = 0u;
        IbmiPrtfField *fld;

        prtf_skip_ws(&p);
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '('
                && lti + 1u < sizeof(lt)) {
            lt[lti++] = *p++;
        }
        lt[lti] = '\0';
        if (lti == 0u || !isdigit((unsigned char)lt[0])) {
            seterr(err, err_size,
                   "prtf line %u: expected field length/type for '%s', got '%s'",
                   line_no, tok1, lt);
            return -1;
        }
        {
            /* Support "<len><type>", "<len><type><dec>" (e.g. "10S0", "11P2"), or "<len>" */
            size_t ti = 0u;
            while (ti < lti && isdigit((unsigned char)lt[ti])) ti++;
            if (ti < lti && isalpha((unsigned char)lt[ti])) {
                dtype = (char)toupper((unsigned char)lt[ti]);
                lt[ti] = '\0';
                if (ti + 1u < lti) {
                    if (splf_parse_u32(lt + ti + 1u, &dec) != 0) {
                        seterr(err, err_size,
                               "prtf line %u: invalid decimals for '%s'",
                               line_no, tok1);
                        return -1;
                    }
                    has_inline_dec = 1;
                }
            } else if (ti < lti) {
                seterr(err, err_size,
                       "prtf line %u: invalid field length/type for '%s'",
                       line_no, tok1);
                return -1;
            }
        }
        if (dtype != 'A' && dtype != 'S' && dtype != 'P' && dtype != 'B'
                && dtype != 'L' && dtype != 'T' && dtype != 'Z') {
            seterr(err, err_size,
                   "prtf line %u: invalid data type '%c' for field '%s'",
                   line_no, dtype, tok1);
            return -1;
        }
        if (splf_parse_u32(lt, &width) != 0 || width == 0u
                || width > IBMI_SPLF_MAX_LINE) {
            seterr(err, err_size,
                   "prtf line %u: invalid field width for '%s'",
                   line_no, tok1);
            return -1;
        }

        /* Collect up to 3 numeric/position tokens before keywords, skipping
         * an optional PRTF col-38 usage letter ('O') between decimals and row/col. */
        while (ncount < 3u) {
            prtf_skip_ws(&p);
            if ((p[0] == 'O' || p[0] == 'o')
                    && (p[1] == ' ' || p[1] == '\t' || p[1] == '\0')) {
                p++;
                continue;
            }
            if (!prtf_read_num_or_pos(&p, nums[ncount], sizeof(nums[0]))) {
                break;
            }
            ncount++;
        }

        if (dtype == 'A' || has_inline_dec) {
            if (ncount == 1u) {
                if (prtf_parse_pos_col(nums[0], *cur_fmt, 0u, &col) != 0) {
                    seterr(err, err_size, "prtf line %u: invalid col '%s'",
                           line_no, nums[0]);
                    return -1;
                }
            } else if (ncount == 2u) {
                if (splf_parse_u32(nums[0], &row) != 0 || row > 255u
                        || prtf_parse_pos_col(nums[1], *cur_fmt,
                                              (uint16_t)row, &col) != 0) {
                    seterr(err, err_size, "prtf line %u: invalid row/col",
                           line_no);
                    return -1;
                }
            } else if (ncount > 2u) {
                seterr(err, err_size,
                       "prtf line %u: unexpected extra numeric token on alpha field '%s'",
                       line_no, tok1);
                return -1;
            }
        } else {
            /* Numeric: first number is decimals, remaining 0..2 are [row] col */
            if (ncount >= 1u) {
                if (splf_parse_u32(nums[0], &dec) != 0 || dec > width) {
                    seterr(err, err_size,
                           "prtf line %u: invalid decimals '%s' for '%s'",
                           line_no, nums[0], tok1);
                    return -1;
                }
            }
            if (ncount == 2u) {
                if (prtf_parse_pos_col(nums[1], *cur_fmt, 0u, &col) != 0) {
                    seterr(err, err_size, "prtf line %u: invalid col '%s'",
                           line_no, nums[1]);
                    return -1;
                }
            } else if (ncount == 3u) {
                if (splf_parse_u32(nums[1], &row) != 0 || row > 255u
                        || prtf_parse_pos_col(nums[2], *cur_fmt,
                                              (uint16_t)row, &col) != 0) {
                    seterr(err, err_size, "prtf line %u: invalid row/col",
                           line_no);
                    return -1;
                }
            }
        }

        fld = prtf_add_field(*cur_fmt, line_no, err, err_size);
        if (fld == NULL) {
            return -1;
        }
        upper_copy(tok1, fld->name, sizeof(fld->name));
        fld->is_const = 0;
        fld->row = (uint16_t)row;
        fld->col = col;
        fld->width = (uint16_t)width;
        fld->decimals = (uint16_t)dec;
        fld->data_type = dtype;
        *last_fld = fld;

        prtf_skip_ws(&p);
        if (*p != '\0') {
            return prtf_apply_keywords(def, *cur_fmt, fld, explicit_ovrflw,
                                       p, line_no, err, err_size);
        }
        return 0;
    }
}

int ibmi_prtf_parse_dds(const char *dds_text, const char *name,
                        IbmiPrtfDef *out, char *err, size_t err_size)
{
    const char *p;
    unsigned line_no = 0u;
    IbmiPrtfFormat *cur_fmt = NULL;
    IbmiPrtfField *last_fld = NULL;
    int explicit_ovrflw = 0;

    if (dds_text == NULL || out == NULL) {
        seterr(err, err_size, "prtf: NULL input to ibmi_prtf_parse_dds");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    upper_copy((name != NULL && name[0] != '\0') ? name : "QSYSPRT",
               out->name, sizeof(out->name));
    out->page_lines = 66u;
    out->page_cols = 132u;
    out->overflow_line = 60u;

    p = dds_text;
    while (*p != '\0') {
        const char *line_start = p;
        const char *line_end;
        char line_buf[512];
        size_t len;
        size_t i;
        int all_blank = 1;

        line_no++;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        line_end = p;
        if (*p == '\n') {
            p++;
        }
        while (line_end > line_start && line_end[-1] == '\r') {
            line_end--;
        }
        len = (size_t)(line_end - line_start);
        if (len >= sizeof(line_buf)) {
            seterr(err, err_size, "prtf line %u: line exceeds %zu characters",
                   line_no, sizeof(line_buf) - 1u);
            return -1;
        }
        memcpy(line_buf, line_start, len);
        while (len > 0u && (line_buf[len - 1u] == ' ' || line_buf[len - 1u] == '\t')) {
            len--;
        }
        line_buf[len] = '\0';

        if ((line_buf[0] == 'A' || line_buf[0] == 'a')
                && (len == 1u || line_buf[1] == ' ' || line_buf[1] == '*')
                && len + 5u < sizeof(line_buf)) {
            memmove(line_buf + 5u, line_buf, len + 1u);
            memcpy(line_buf, "     ", 5u);
            len += 5u;
        }
        /* Join IBM i DDS trailing '-' / '+' continuation lines (e.g. multi-line
         * TEXT('...') or constant literals) before parsing. */
        while (len > 6u && !(line_buf[5] == 'A' && line_buf[6] == '*')
                && (line_buf[len - 1u] == '-' || line_buf[len - 1u] == '+')
                && *p != '\0') {
            const char *ns = p;
            const char *ne;
            char cont_ch = line_buf[len - 1u];
            const char *nb;
            size_t nlen;
            while (*p != '\0' && *p != '\n') p++;
            ne = p;
            if (*p == '\n') p++;
            line_no++;
            while (ne > ns && (ne[-1] == '\r' || ne[-1] == ' ' || ne[-1] == '\t')) ne--;
            nb = ns;
            /* Skip fixed-col A prefix on continuation line (cols 1..44 or 'A ') */
            if ((size_t)(ne - nb) >= 44u && toupper((unsigned char)nb[5]) == 'A') {
                nb += 44u;
            } else if ((size_t)(ne - nb) >= 6u && toupper((unsigned char)nb[5]) == 'A') {
                nb += 6u;
                while (nb < ne && (*nb == ' ' || *nb == '\t')) nb++;
            } else if ((size_t)(ne - nb) >= 2u && toupper((unsigned char)nb[0]) == 'A'
                    && (nb[1] == ' ' || nb[1] == '\t')) {
                nb += 1u;
                while (nb < ne && (*nb == ' ' || *nb == '\t')) nb++;
            }
            if (cont_ch == '+') {
                while (nb < ne && (*nb == ' ' || *nb == '\t')) nb++;
            }
            len--; /* drop '-' or '+' */
            nlen = (size_t)(ne - nb);
            if (len + nlen < sizeof(line_buf)) {
                memcpy(line_buf + len, nb, nlen);
                len += nlen;
                line_buf[len] = '\0';
            }
        }

        for (i = 0u; i < len; i++) {
            if (line_buf[i] != ' ' && line_buf[i] != '\t') {
                all_blank = 0;
                break;
            }
        }
        if (all_blank) {
            continue;
        }

        /* Leading comment '*' line */
        i = 0u;
        while (i < len && (line_buf[i] == ' ' || line_buf[i] == '\t')) {
            i++;
        }
        if (line_buf[i] == '*') {
            continue;
        }

        /* Standard 80-col DDS with 'A' at col 6 (index 5) */
        if (len >= 6u && toupper((unsigned char)line_buf[5]) == 'A') {
            int seq_ok = 1;
            size_t j;
            for (j = 0u; j < 5u; j++) {
                if (line_buf[j] != ' ' && !isdigit((unsigned char)line_buf[j])) {
                    seq_ok = 0;
                    break;
                }
            }
            if (seq_ok) {
                int rc;
                if (len >= 7u && line_buf[6] == '*') {
                    continue; /* DDS comment */
                }
                rc = prtf_try_parse_fixed(out, &cur_fmt, &last_fld,
                                          &explicit_ovrflw, line_buf, len,
                                          line_no, err, err_size);
                if (rc == 0) {
                    continue;
                }
                if (rc < 0) {
                    return -1;
                }
                /* Fall back to compact free-form after 'A' if separated by ws */
                if (len == 6u) {
                    continue;
                }
                if (line_buf[6] != ' ' && line_buf[6] != '\t') {
                    seterr(err, err_size,
                           "prtf line %u: invalid DDS syntax after 'A'",
                           line_no);
                    return -1;
                }
                if (prtf_parse_free_line(out, &cur_fmt, &last_fld,
                                         &explicit_ovrflw, line_buf + 6,
                                         line_no, err, err_size) != 0) {
                    return -1;
                }
                continue;
            }
        }

        /* Compact / shifted A-spec with 'A' at index 0 */
        if (toupper((unsigned char)line_buf[0]) == 'A') {
            if (len >= 2u && line_buf[1] == '*') {
                continue; /* DDS comment */
            }
            if (len == 1u) {
                continue;
            }
            if (line_buf[1] != ' ' && line_buf[1] != '\t') {
                seterr(err, err_size,
                       "prtf line %u: invalid DDS line (expected space or '*' after 'A')",
                       line_no);
                return -1;
            }
            /* Try virtual +5 fixed-column first */
            if (len + 5u < sizeof(line_buf)) {
                char shifted[520];
                int rc;
                memcpy(shifted, "     ", 5u);
                memcpy(shifted + 5u, line_buf, len + 1u);
                rc = prtf_try_parse_fixed(out, &cur_fmt, &last_fld,
                                          &explicit_ovrflw, shifted, len + 5u,
                                          line_no, err, err_size);
                if (rc == 0) {
                    continue;
                }
                if (rc < 0) {
                    return -1;
                }
            }
            if (prtf_parse_free_line(out, &cur_fmt, &last_fld,
                                     &explicit_ovrflw, line_buf + 1,
                                     line_no, err, err_size) != 0) {
                return -1;
            }
            continue;
        }

        /* Anything else is invalid DDS syntax -> fail closed */
        seterr(err, err_size,
               "prtf line %u: DDS line missing 'A' specification type",
               line_no);
        return -1;
    }

    if (out->fmt_count == 0u) {
        seterr(err, err_size, "prtf: DDS contains no record formats");
        return -1;
    }
    return 0;
}

/* =========================================================================
 * PRTF Record Formatting & IBM i Edit Codes (ibmi_prtf_format_line)
 * ========================================================================= */

typedef struct {
    char code;
    int  commas;
    int  zero_balance;
    int  neg_style; /* 0=none, 1=trailing '-', 2=leading '-', 3=trailing "CR" */
    int  omit_dec;  /* 1 for 'Z' */
} PrtfEdtSpec;

static const PrtfEdtSpec prtf_edt_table[] = {
    { '1', 1, 1, 0, 0 },
    { '2', 1, 0, 0, 0 },
    { '3', 0, 1, 0, 0 },
    { '4', 0, 0, 0, 0 },
    { 'J', 1, 1, 1, 0 },
    { 'K', 1, 0, 1, 0 },
    { 'L', 0, 1, 1, 0 },
    { 'M', 0, 0, 1, 0 },
    { 'N', 1, 1, 2, 0 },
    { 'O', 1, 0, 2, 0 },
    { 'P', 0, 1, 2, 0 },
    { 'Q', 0, 0, 2, 0 },
    { 'A', 1, 1, 3, 0 },
    { 'B', 1, 0, 3, 0 },
    { 'C', 0, 1, 3, 0 },
    { 'D', 0, 0, 3, 0 },
    { 'Z', 0, 0, 0, 1 }
};

static const PrtfEdtSpec *prtf_find_edt(char code)
{
    size_t i;
    char u = (char)toupper((unsigned char)code);
    for (i = 0u; i < sizeof(prtf_edt_table) / sizeof(prtf_edt_table[0]); i++) {
        if (prtf_edt_table[i].code == u) {
            return &prtf_edt_table[i];
        }
    }
    return NULL;
}

static size_t prtf_edited_display_width(const IbmiPrtfField *f,
                                        const PrtfEdtSpec *edt)
{
    size_t digits = f->width;
    size_t dec = f->decimals;
    size_t whole = digits > dec ? digits - dec : 0u;
    size_t extra = 0u;

    if (digits == 0u) {
        return 0u;
    }
    if (edt == NULL) {
        return digits;
    }
    if (edt->omit_dec) {
        return digits;
    }
    if (edt->commas && whole > 3u) {
        extra += (whole - 1u) / 3u;
    }
    if (dec > 0u) {
        extra += 1u; /* decimal point */
    }
    if (edt->neg_style == 1 || edt->neg_style == 2) {
        extra += 1u;
    } else if (edt->neg_style == 3) {
        extra += 2u;
    }
    return digits + extra;
}

static void prtf_format_numeric(const IbmiPrtfField *f, const char *raw,
                                char *out, size_t out_cap)
{
    const PrtfEdtSpec *edt = f->edtcde != '\0' ? prtf_find_edt(f->edtcde) : NULL;
    char int_part[128];
    char frac_part[64];
    size_t ilen = 0u, flen = 0u;
    int is_neg = 0;
    int seen_dot = 0;
    int all_zero = 1;
    const char *p = (raw != NULL) ? raw : "";
    char edited[192];
    size_t epos = 0u;
    size_t disp_w;
    size_t i;

    if (out_cap == 0u) {
        return;
    }
    out[0] = '\0';

    /* Unedited numeric field */
    if (edt == NULL) {
        size_t rlen;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        rlen = strlen(p);
        while (rlen > 0u && (p[rlen - 1u] == ' ' || p[rlen - 1u] == '\t')) {
            rlen--;
        }
        disp_w = f->width > 0u ? (size_t)f->width : rlen;
        if (rlen >= disp_w) {
            size_t take = rlen < out_cap - 1u ? rlen : out_cap - 1u;
            memcpy(out, p, take);
            out[take] = '\0';
        } else {
            size_t pad = disp_w - rlen;
            size_t total = disp_w < out_cap - 1u ? disp_w : out_cap - 1u;
            size_t actual_pad = pad < total ? pad : total;
            size_t copy_n = total - actual_pad;
            if (actual_pad > 0u) {
                memset(out, ' ', actual_pad);
            }
            if (copy_n > 0u) {
                memcpy(out + actual_pad, p, copy_n);
            }
            out[total] = '\0';
        }
        return;
    }

    /* Parse sign, integer digits, fractional digits (pure string, zero float) */
    while (*p != '\0') {
        char c = *p++;
        if (c == '-') {
            is_neg = 1;
        } else if (c == '.') {
            seen_dot = 1;
        } else if (isdigit((unsigned char)c)) {
            if (c != '0') {
                all_zero = 0;
            }
            if (!seen_dot) {
                if (ilen + 1u < sizeof(int_part)) {
                    int_part[ilen++] = c;
                }
            } else {
                if (flen + 1u < sizeof(frac_part)) {
                    frac_part[flen++] = c;
                }
            }
        }
    }
    int_part[ilen] = '\0';
    frac_part[flen] = '\0';

    /* Strip leading zeros from int_part */
    {
        size_t nz = 0u;
        while (nz < ilen && int_part[nz] == '0') {
            nz++;
        }
        if (nz > 0u) {
            memmove(int_part, int_part + nz, ilen - nz + 1u);
            ilen -= nz;
        }
    }

    /* Normalize frac_part to f->decimals when decimals > 0 */
    if (!edt->omit_dec && f->decimals > 0u) {
        size_t target = f->decimals < sizeof(frac_part) - 1u
                      ? f->decimals : sizeof(frac_part) - 1u;
        while (flen < target) {
            frac_part[flen++] = '0';
        }
        flen = target;
        frac_part[flen] = '\0';
        /* Re-check all_zero after truncation */
        all_zero = (ilen == 0u);
        if (all_zero) {
            for (i = 0u; i < flen; i++) {
                if (frac_part[i] != '0') {
                    all_zero = 0;
                    break;
                }
            }
        }
    } else if (edt->omit_dec && f->decimals > 0u && flen > 0u) {
        /* EDTCDE(Z) removes decimal point; append fractional digits if any */
        for (i = 0u; i < flen && ilen + 1u < sizeof(int_part); i++) {
            if (ilen > 0u || frac_part[i] != '0') {
                int_part[ilen++] = frac_part[i];
            }
        }
        int_part[ilen] = '\0';
        flen = 0u;
    }

    disp_w = prtf_edited_display_width(f, edt);

    if (all_zero && !edt->zero_balance) {
        /* Blank out zero value */
        size_t n = disp_w < out_cap - 1u ? disp_w : out_cap - 1u;
        if (n > 0u) {
            memset(out, ' ', n);
        }
        out[n] = '\0';
        return;
    }

    if (all_zero) {
        is_neg = 0;
    }

    /* Leading negative sign */
    if (is_neg && edt->neg_style == 2 && epos + 1u < sizeof(edited)) {
        edited[epos++] = '-';
    }

    /* Integer part with optional thousands commas */
    if (ilen == 0u) {
        if (epos + 1u < sizeof(edited)) {
            edited[epos++] = '0';
        }
    } else {
        for (i = 0u; i < ilen; i++) {
            size_t rem = ilen - i;
            if (edt->commas && i > 0u && (rem % 3u) == 0u
                    && epos + 1u < sizeof(edited)) {
                edited[epos++] = ',';
            }
            if (epos + 1u < sizeof(edited)) {
                edited[epos++] = int_part[i];
            }
        }
    }

    /* Decimal point & fractional digits */
    if (!edt->omit_dec && f->decimals > 0u) {
        if (epos + 1u < sizeof(edited)) {
            edited[epos++] = '.';
        }
        for (i = 0u; i < flen && epos + 1u < sizeof(edited); i++) {
            edited[epos++] = frac_part[i];
        }
    }

    /* Trailing sign (reserve space when positive for vertical alignment) */
    if (edt->neg_style == 1) {
        if (epos + 1u < sizeof(edited)) {
            edited[epos++] = is_neg ? '-' : ' ';
        }
    } else if (edt->neg_style == 3) {
        if (epos + 2u < sizeof(edited)) {
            edited[epos++] = is_neg ? 'C' : ' ';
            edited[epos++] = is_neg ? 'R' : ' ';
        }
    }
    edited[epos] = '\0';

    /* Right-align into disp_w */
    if (disp_w == 0u || epos >= disp_w) {
        size_t take = epos < out_cap - 1u ? epos : out_cap - 1u;
        memcpy(out, edited, take);
        out[take] = '\0';
    } else {
        size_t pad = disp_w - epos;
        size_t total = disp_w < out_cap - 1u ? disp_w : out_cap - 1u;
        size_t actual_pad = pad < total ? pad : total;
        size_t copy_n = total - actual_pad;
        if (actual_pad > 0u) {
            memset(out, ' ', actual_pad);
        }
        if (copy_n > 0u) {
            memcpy(out + actual_pad, edited, copy_n);
        }
        out[total] = '\0';
    }
}

int ibmi_prtf_format_line(const IbmiPrtfFormat *fmt,
                          const char *const *field_names,
                          const char *const *field_vals,
                          size_t n_fields,
                          char *out_buf, size_t out_cap)
{
    uint16_t field_line[IBMI_SPLF_MAX_PRTF_FIELDS];
    uint16_t min_explicit_row = 0u;
    uint16_t max_line_idx = 0u;
    uint16_t cur_line_idx = 0u;
    uint16_t pending_after = 0u;
    size_t i, line_idx;
    size_t out_pos = 0u;

    if (fmt == NULL || out_buf == NULL || out_cap == 0u) {
        return -1;
    }
    if (n_fields > 0u && (field_names == NULL || field_vals == NULL)) {
        return -1;
    }
    if (fmt->field_count > IBMI_SPLF_MAX_PRTF_FIELDS) {
        return -1;
    }
    out_buf[0] = '\0';
    if (fmt->field_count == 0u) {
        return 0;
    }

    /* Find minimum explicit row (> 0) if any */
    for (i = 0u; i < fmt->field_count; i++) {
        uint16_t r = fmt->fields[i].row;
        if (r > 0u && (min_explicit_row == 0u || r < min_explicit_row)) {
            min_explicit_row = r;
        }
    }

    /* Assign each field to a 0-based logical line within this record format */
    for (i = 0u; i < fmt->field_count; i++) {
        const IbmiPrtfField *f = &fmt->fields[i];
        uint16_t target;
        if (f->row > 0u) {
            target = (uint16_t)(f->row - min_explicit_row);
            pending_after = 0u;
        } else {
            target = (uint16_t)(cur_line_idx + pending_after);
            pending_after = 0u;
            if (f->spaceb > 0u) {
                target = (uint16_t)(target + f->spaceb);
            }
        }
        if (target >= 128u) {
            return -1;
        }
        field_line[i] = target;
        cur_line_idx = target;
        if (target > max_line_idx) {
            max_line_idx = target;
        }
        if (f->spacea > 0u) {
            pending_after = f->spacea;
        }
    }

    /* Render each line 0..max_line_idx */
    for (line_idx = 0u; line_idx <= max_line_idx; line_idx++) {
        char canvas[IBMI_SPLF_MAX_LINE + 1];
        size_t canvas_len = 0u;
        size_t cur_col = 0u;

        memset(canvas, ' ', IBMI_SPLF_MAX_LINE);
        canvas[IBMI_SPLF_MAX_LINE] = '\0';

        for (i = 0u; i < fmt->field_count; i++) {
            const IbmiPrtfField *f = &fmt->fields[i];
            char formatted[IBMI_SPLF_MAX_LINE + 1];
            size_t flen;
            size_t col0;

            if (field_line[i] != line_idx) {
                continue;
            }
            if (f->is_const) {
                str_copy_trunc(f->text, formatted, sizeof(formatted));
            } else {
                const char *val = NULL;
                size_t j;
                for (j = 0u; j < n_fields; j++) {
                    if (field_names[j] != NULL && eq_ci(field_names[j], f->name)) {
                        val = field_vals[j];
                        break;
                    }
                }
                if (f->data_type == 'S' || f->data_type == 'P'
                        || f->data_type == 'B') {
                    prtf_format_numeric(f, val != NULL ? val : "0",
                                        formatted, sizeof(formatted));
                } else {
                    const char *s = val != NULL ? val : "";
                    size_t slen = strlen(s);
                    size_t w = f->width > 0u ? (size_t)f->width : slen;
                    if (w > IBMI_SPLF_MAX_LINE) {
                        w = IBMI_SPLF_MAX_LINE;
                    }
                    if (slen > w) {
                        slen = w;
                    }
                    if (slen > 0u) {
                        memcpy(formatted, s, slen);
                    }
                    if (w > slen) {
                        memset(formatted + slen, ' ', w - slen);
                    }
                    formatted[w] = '\0';
                }
            }

            flen = strlen(formatted);
            col0 = (f->col > 0u) ? (size_t)(f->col - 1u) : cur_col;
            if (col0 < IBMI_SPLF_MAX_LINE) {
                size_t avail = IBMI_SPLF_MAX_LINE - col0;
                size_t copy_n = flen < avail ? flen : avail;
                if (copy_n > 0u) {
                    memcpy(canvas + col0, formatted, copy_n);
                }
                cur_col = col0 + copy_n;
                if (cur_col > canvas_len) {
                    canvas_len = cur_col;
                }
            }
        }

        /* Right-trim trailing spaces on this line */
        while (canvas_len > 0u && canvas[canvas_len - 1u] == ' ') {
            canvas_len--;
        }

        /* Append to out_buf */
        if (line_idx > 0u) {
            if (out_pos + 1u >= out_cap) {
                return -1;
            }
            out_buf[out_pos++] = '\n';
        }
        if (out_pos + canvas_len >= out_cap) {
            return -1;
        }
        if (canvas_len > 0u) {
            memcpy(out_buf + out_pos, canvas, canvas_len);
            out_pos += canvas_len;
        }
    }
    out_buf[out_pos] = '\0';
    return 0;
}

/* =========================================================================
 * PostgreSQL DDL & Persistence Helpers
 * ========================================================================= */

int ibmi_splf_build_pg_ddl_sql(const char *schema, char *sql_out,
                               size_t sql_cap)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    size_t pos = 0u;

    if (sql_out == NULL || sql_cap == 0u) {
        return -1;
    }
    sql_out[0] = '\0';
    if (splf_norm_pg_ident(schema, norm_schema, sizeof(norm_schema)) != 0) {
        return -1;
    }
    if (buf_appendf_fixed(
            sql_out, sql_cap, &pos,
            "CREATE SCHEMA IF NOT EXISTS \"%s\";\n"
            "CREATE TABLE IF NOT EXISTS \"%s\".\"_ibmi_splf\" ("
            "id TEXT PRIMARY KEY, "
            "splnbr INTEGER NOT NULL, "
            "file_name TEXT NOT NULL, "
            "user_name TEXT NOT NULL, "
            "job_name TEXT NOT NULL, "
            "user_data TEXT NOT NULL DEFAULT '', "
            "status TEXT NOT NULL DEFAULT 'RDY', "
            "pages INTEGER NOT NULL DEFAULT 1, "
            "lines INTEGER NOT NULL DEFAULT 0, "
            "page_lines INTEGER NOT NULL DEFAULT 66, "
            "page_cols INTEGER NOT NULL DEFAULT 132, "
            "created_at TEXT NOT NULL DEFAULT '', "
            "content TEXT NOT NULL DEFAULT '');\n"
            "CREATE INDEX IF NOT EXISTS \"_ibmi_splf_user_idx\" "
            "ON \"%s\".\"_ibmi_splf\" (user_name, splnbr);\n",
            norm_schema, norm_schema, norm_schema) != 0) {
        return -1;
    }
    return 0;
}

/* Execute each DDL statement individually via ibmi_pg_query (PQexecParams
 * only allows a single SQL command per call). */
static int splf_pg_ensure_table(IbmiPgClient *pg, const char *schema,
                                char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char sql[1024];
    int n;

    if (pg == NULL) {
        seterr(err, err_size, "splf: NULL PostgreSQL client");
        return -1;
    }
    if (splf_norm_pg_ident((schema != NULL && schema[0] != '\0') ? schema : "public",
                           norm_schema, sizeof(norm_schema)) != 0) {
        seterr(err, err_size, "splf: invalid PostgreSQL schema '%s'",
               schema != NULL ? schema : "");
        return -1;
    }

    n = snprintf(sql, sizeof(sql), "CREATE SCHEMA IF NOT EXISTS \"%s\"",
                 norm_schema);
    if (n < 0 || (size_t)n >= sizeof(sql)) {
        seterr(err, err_size, "splf: DDL buffer overflow");
        return -1;
    }
    if (ibmi_pg_query(pg, sql, NULL, 0u, NULL, err, err_size) != 0) {
        return -1;
    }

    n = snprintf(sql, sizeof(sql),
                 "CREATE TABLE IF NOT EXISTS \"%s\".\"_ibmi_splf\" ("
                 "id TEXT PRIMARY KEY, "
                 "splnbr INTEGER NOT NULL, "
                 "file_name TEXT NOT NULL, "
                 "user_name TEXT NOT NULL, "
                 "job_name TEXT NOT NULL, "
                 "user_data TEXT NOT NULL DEFAULT '', "
                 "status TEXT NOT NULL DEFAULT 'RDY', "
                 "pages INTEGER NOT NULL DEFAULT 1, "
                 "lines INTEGER NOT NULL DEFAULT 0, "
                 "page_lines INTEGER NOT NULL DEFAULT 66, "
                 "page_cols INTEGER NOT NULL DEFAULT 132, "
                 "created_at TEXT NOT NULL DEFAULT '', "
                 "content TEXT NOT NULL DEFAULT '')",
                 norm_schema);
    if (n < 0 || (size_t)n >= sizeof(sql)) {
        seterr(err, err_size, "splf: DDL buffer overflow");
        return -1;
    }
    if (ibmi_pg_query(pg, sql, NULL, 0u, NULL, err, err_size) != 0) {
        return -1;
    }

    n = snprintf(sql, sizeof(sql),
                 "CREATE INDEX IF NOT EXISTS \"_ibmi_splf_user_idx\" "
                 "ON \"%s\".\"_ibmi_splf\" (user_name, splnbr)",
                 norm_schema);
    if (n < 0 || (size_t)n >= sizeof(sql)) {
        seterr(err, err_size, "splf: DDL buffer overflow");
        return -1;
    }
    return ibmi_pg_query(pg, sql, NULL, 0u, NULL, err, err_size);
}

static int splf_pg_row_to_meta(char **row, size_t col_count,
                               const char *spool_dir, IbmiSplfMeta *m)
{
    uint32_t u = 0u;
    if (row == NULL || col_count < 12u || m == NULL) {
        return -1;
    }
    memset(m, 0, sizeof(*m));
    str_copy_trunc(row[0] != NULL ? row[0] : "", m->id, sizeof(m->id));
    if (row[1] != NULL && splf_parse_u32(row[1], &u) == 0) {
        m->splnbr = u;
    }
    str_copy_trunc(row[2] != NULL ? row[2] : "", m->file_name, sizeof(m->file_name));
    str_copy_trunc(row[3] != NULL ? row[3] : "", m->user, sizeof(m->user));
    str_copy_trunc(row[4] != NULL ? row[4] : "", m->job_name, sizeof(m->job_name));
    str_copy_trunc(row[5] != NULL ? row[5] : "", m->user_data, sizeof(m->user_data));
    str_copy_trunc(row[6] != NULL ? row[6] : "RDY", m->status, sizeof(m->status));
    if (row[7] != NULL && splf_parse_u32(row[7], &u) == 0) m->pages = u;
    if (row[8] != NULL && splf_parse_u32(row[8], &u) == 0) m->lines = u;
    if (row[9] != NULL && splf_parse_u32(row[9], &u) == 0 && u <= UINT16_MAX) {
        m->page_lines = (uint16_t)u;
    } else {
        m->page_lines = 66u;
    }
    if (row[10] != NULL && splf_parse_u32(row[10], &u) == 0 && u <= UINT16_MAX) {
        m->page_cols = (uint16_t)u;
    } else {
        m->page_cols = 132u;
    }
    str_copy_trunc(row[11] != NULL ? row[11] : "", m->created_at, sizeof(m->created_at));
    if (spool_dir != NULL && spool_dir[0] != '\0' && splf_valid_id(m->id)) {
        (void)snprintf(m->text_path, sizeof(m->text_path), "%s/splf_%s.txt",
                       spool_dir, m->id);
    }
    return 0;
}

/* =========================================================================
 * Spooled File (*SPLF) Streaming Writer
 * ========================================================================= */

static int splf_writer_reserve(IbmiSplfWriter *w, size_t extra)
{
    size_t need;
    size_t new_cap;
    char *p;

    if (w == NULL) {
        return -1;
    }
    if (extra > SIZE_MAX - w->len - 1u) {
        return -1;
    }
    need = w->len + extra + 1u;
    if (need <= w->cap) {
        return 0;
    }
    new_cap = w->cap > 0u ? w->cap : 1024u;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = need;
            break;
        }
        new_cap *= 2u;
    }
    p = realloc(w->buf, new_cap);
    if (p == NULL) {
        return -1;
    }
    w->buf = p;
    w->cap = new_cap;
    return 0;
}

static int splf_writer_append(IbmiSplfWriter *w, const char *s, size_t n)
{
    if (splf_writer_reserve(w, n) != 0) {
        return -1;
    }
    if (n > 0u) {
        memcpy(w->buf + w->len, s, n);
        w->len += n;
    }
    w->buf[w->len] = '\0';
    return 0;
}

static uint32_t splf_scan_max_splnbr_dir(const char *spool_dir)
{
    DIR *dp;
    struct dirent *de;
    uint32_t max_n = 0u;

    if (spool_dir == NULL || spool_dir[0] == '\0') {
        return 0u;
    }
    dp = opendir(spool_dir);
    if (dp == NULL) {
        return 0u;
    }
    while ((de = readdir(dp)) != NULL) {
        const char *name = de->d_name;
        size_t nlen = strlen(name);
        if (nlen > 10u && strncmp(name, "splf_", 5u) == 0
                && strcmp(name + nlen - 5u, ".json") == 0) {
            char path[1024];
            char *jtxt = NULL;
            IbmiSplfMeta m;
            int n = snprintf(path, sizeof(path), "%s/%s", spool_dir, name);
            if (n > 0 && (size_t)n < sizeof(path)
                    && splf_read_entire_file(path, &jtxt, NULL, NULL, 0u) == 0) {
                if (splf_meta_from_json(jtxt, &m) == 0 && m.splnbr > max_n) {
                    max_n = m.splnbr;
                }
                free(jtxt);
            }
        }
    }
    (void)closedir(dp);
    return max_n;
}

static int splf_scan_max_splnbr_pg(IbmiPgClient *pg, const char *schema,
                                   uint32_t *max_out,
                                   char *err, size_t err_size)
{
    char norm_schema[IBMI_PG_MAX_IDENT];
    char sql[256];
    IbmiPgQueryResult res;
    uint32_t v = 0u;

    *max_out = 0u;
    if (splf_pg_ensure_table(pg, schema, err, err_size) != 0) {
        return -1;
    }
    if (splf_norm_pg_ident((schema != NULL && schema[0] != '\0') ? schema : "public",
                           norm_schema, sizeof(norm_schema)) != 0) {
        seterr(err, err_size, "splf: invalid PostgreSQL schema");
        return -1;
    }
    (void)snprintf(sql, sizeof(sql),
                   "SELECT COALESCE(MAX(splnbr), 0) FROM \"%s\".\"_ibmi_splf\"",
                   norm_schema);
    if (ibmi_pg_query(pg, sql, NULL, 0u, &res, err, err_size) != 0) {
        return -1;
    }
    if (res.row_count > 0u && res.col_count > 0u && res.rows[0][0] != NULL) {
        (void)splf_parse_u32(res.rows[0][0], &v);
    }
    ibmi_pg_query_result_free(&res);
    *max_out = v;
    return 0;
}

void ibmi_splf_writer_init(IbmiSplfWriter *w)
{
    if (w == NULL) {
        return;
    }
    memset(w, 0, sizeof(*w));
}

int ibmi_splf_open(IbmiSplfWriter *w, const char *spool_dir,
                   IbmiPgClient *pg, const char *pg_schema,
                   const char *file_name, const char *user,
                   const char *job_name, const IbmiPrtfDef *prtf_opt,
                   char *err, size_t err_size)
{
    uint32_t max_splnbr = 0u;
    uint32_t next_splnbr;
    char norm_schema[IBMI_PG_MAX_IDENT];

    if (w == NULL) {
        seterr(err, err_size, "splf: NULL writer");
        return -1;
    }
    if ((spool_dir == NULL || spool_dir[0] == '\0') && pg == NULL) {
        seterr(err, err_size,
               "splf: open requires either spool_dir or PostgreSQL client");
        return -1;
    }
    if (spool_dir != NULL && strlen(spool_dir) >= sizeof(w->spool_dir)) {
        seterr(err, err_size, "splf: spool_dir path too long");
        return -1;
    }
    norm_schema[0] = '\0';
    if (pg != NULL) {
        const char *sc = (pg_schema != NULL && pg_schema[0] != '\0')
                       ? pg_schema : "public";
        if (splf_norm_pg_ident(sc, norm_schema, sizeof(norm_schema)) != 0) {
            seterr(err, err_size, "splf: invalid PostgreSQL schema '%s'", sc);
            return -1;
        }
    }

    /* Initialize caller-owned writer cleanly (caller must close/free an
     * already-open writer before reusing it). */
    memset(w, 0, sizeof(*w));

    if (spool_dir != NULL && spool_dir[0] != '\0') {
        if (splf_mkdir_p(spool_dir, err, err_size) != 0) {
            return -1;
        }
        str_copy_trunc(spool_dir, w->spool_dir, sizeof(w->spool_dir));
        max_splnbr = splf_scan_max_splnbr_dir(w->spool_dir);
    }

    if (pg != NULL) {
        uint32_t pg_max = 0u;
        if (splf_scan_max_splnbr_pg(pg, norm_schema, &pg_max, err, err_size) != 0) {
            return -1;
        }
        if (pg_max > max_splnbr) {
            max_splnbr = pg_max;
        }
        w->pg = pg;
        str_copy_trunc(norm_schema, w->pg_schema, sizeof(w->pg_schema));
    }

    next_splnbr = max_splnbr + 1u;
    w->meta.splnbr = next_splnbr;
    (void)snprintf(w->meta.id, sizeof(w->meta.id), "%06" PRIu32, next_splnbr);
    upper_copy((file_name != NULL && file_name[0] != '\0') ? file_name : "QSYSPRT",
               w->meta.file_name, sizeof(w->meta.file_name));
    upper_copy((user != NULL && user[0] != '\0') ? user : "QUSER",
               w->meta.user, sizeof(w->meta.user));
    upper_copy((job_name != NULL && job_name[0] != '\0') ? job_name : "QPADEV0001",
               w->meta.job_name, sizeof(w->meta.job_name));
    w->meta.user_data[0] = '\0';
    str_copy_trunc("OPN", w->meta.status, sizeof(w->meta.status));
    splf_utc_now(w->meta.created_at, sizeof(w->meta.created_at));

    if (prtf_opt != NULL) {
        w->prtf = *prtf_opt;
        w->has_prtf = 1;
        if (w->prtf.page_lines == 0u) w->prtf.page_lines = 66u;
        if (w->prtf.page_cols == 0u) w->prtf.page_cols = 132u;
        if (w->prtf.overflow_line == 0u) w->prtf.overflow_line = 60u;
        if (w->prtf.overflow_line > w->prtf.page_lines) {
            w->prtf.overflow_line = w->prtf.page_lines;
        }
        w->meta.page_lines = w->prtf.page_lines;
        w->meta.page_cols = w->prtf.page_cols;
    } else {
        w->has_prtf = 0;
        w->prtf.page_lines = 66u;
        w->prtf.page_cols = 132u;
        w->prtf.overflow_line = 60u;
        w->meta.page_lines = 66u;
        w->meta.page_cols = 132u;
    }

    if (w->spool_dir[0] != '\0') {
        char tp[1024];
        int n = snprintf(tp, sizeof(tp), "%s/splf_%s.txt",
                         w->spool_dir, w->meta.id);
        if (n < 0 || (size_t)n >= sizeof(w->meta.text_path)) {
            seterr(err, err_size, "splf: text_path exceeds buffer size");
            return -1;
        }
        memcpy(w->meta.text_path, tp, (size_t)n + 1u);
    }

    w->meta.pages = 1u;
    w->meta.lines = 0u;
    w->cur_line = 0u;
    w->cur_page = 1u;
    w->overflow = 0;
    w->is_open = 1;
    return 0;
}

static int splf_emit_page_break(IbmiSplfWriter *w)
{
    if (w->len > 0u || w->cur_line > 0u) {
        if (splf_writer_append(w, "\f", 1u) != 0) {
            return -1;
        }
        w->cur_page++;
        w->meta.pages = w->cur_page;
    }
    w->cur_line = 0u;
    w->overflow = 0;
    return 0;
}

static int splf_emit_blank_line(IbmiSplfWriter *w, uint32_t ovrflw)
{
    if (splf_writer_append(w, "\n", 1u) != 0) {
        return -1;
    }
    w->cur_line++;
    w->meta.lines++;
    if (w->cur_line >= ovrflw) {
        w->overflow = 1;
    }
    return 0;
}

int ibmi_splf_write_line(IbmiSplfWriter *w, const char *line,
                         uint16_t spaceb, uint16_t spacea,
                         uint16_t skipb, uint16_t skipa,
                         int *overflow_out)
{
    uint32_t page_lines;
    uint32_t ovrflw;
    size_t llen;

    if (w == NULL || !w->is_open) {
        return -1;
    }
    page_lines = w->meta.page_lines > 0u ? w->meta.page_lines : 66u;
    ovrflw = (w->prtf.overflow_line > 0u) ? w->prtf.overflow_line : 60u;
    if (ovrflw > page_lines) {
        ovrflw = page_lines;
    }

    /* Before-print carriage control */
    if (skipb > 0u) {
        uint32_t target = skipb;
        if (target > page_lines) {
            target = page_lines;
        }
        if (w->cur_line >= target) {
            if (splf_emit_page_break(w) != 0) {
                return -1;
            }
        }
        while (w->cur_line + 1u < target) {
            if (splf_emit_blank_line(w, ovrflw) != 0) {
                return -1;
            }
        }
    } else if (spaceb > 1u) {
        uint32_t blanks = (uint32_t)spaceb - 1u;
        uint32_t i;
        for (i = 0u; i < blanks; i++) {
            if (w->cur_line >= page_lines) {
                if (splf_emit_page_break(w) != 0) {
                    return -1;
                }
            }
            if (splf_emit_blank_line(w, ovrflw) != 0) {
                return -1;
            }
        }
    }

    /* Automatic page wrap if current page is full */
    if (w->cur_line >= page_lines) {
        if (splf_emit_page_break(w) != 0) {
            return -1;
        }
    }

    /* Emit line text + '\n' */
    llen = (line != NULL) ? strlen(line) : 0u;
    if (llen > 0u && splf_writer_append(w, line, llen) != 0) {
        return -1;
    }
    if (splf_writer_append(w, "\n", 1u) != 0) {
        return -1;
    }
    w->cur_line++;
    w->meta.lines++;
    if (w->cur_line >= ovrflw) {
        w->overflow = 1;
    }

    /* After-print carriage control */
    if (skipa > 0u) {
        uint32_t target = skipa;
        if (target > page_lines) {
            target = page_lines;
        }
        if (w->cur_line >= target) {
            if (splf_emit_page_break(w) != 0) {
                return -1;
            }
        }
        while (w->cur_line + 1u < target) {
            if (splf_emit_blank_line(w, ovrflw) != 0) {
                return -1;
            }
        }
    } else if (spacea > 1u) {
        uint32_t blanks = (uint32_t)spacea - 1u;
        uint32_t i;
        for (i = 0u; i < blanks; i++) {
            if (w->cur_line >= page_lines) {
                if (splf_emit_page_break(w) != 0) {
                    return -1;
                }
            }
            if (splf_emit_blank_line(w, ovrflw) != 0) {
                return -1;
            }
        }
    }

    w->meta.pages = w->cur_page;
    if (overflow_out != NULL) {
        *overflow_out = w->overflow;
    }
    return 0;
}

int ibmi_splf_write_prtf(IbmiSplfWriter *w, const char *fmt_name,
                         const char *const *field_names,
                         const char *const *field_vals,
                         size_t n_fields, int *overflow_out,
                         char *err, size_t err_size)
{
    const IbmiPrtfFormat *fmt = NULL;
    size_t i;
    char *formatted;
    size_t fmt_cap = 32768u;
    const char *p;
    size_t total_lines = 1u;
    size_t cur_idx = 0u;
    int any_ov = 0;

    if (w == NULL || !w->is_open) {
        seterr(err, err_size, "splf: writer is not open");
        return -1;
    }
    if (!w->has_prtf) {
        seterr(err, err_size, "splf: writer has no PRTF definition attached");
        return -1;
    }
    if (fmt_name == NULL || fmt_name[0] == '\0') {
        seterr(err, err_size, "splf: empty PRTF record format name");
        return -1;
    }
    for (i = 0u; i < w->prtf.fmt_count; i++) {
        if (eq_ci(w->prtf.fmts[i].name, fmt_name)) {
            fmt = &w->prtf.fmts[i];
            break;
        }
    }
    if (fmt == NULL) {
        seterr(err, err_size, "splf: PRTF record format '%s' not found",
               fmt_name);
        return -1;
    }

    formatted = malloc(fmt_cap);
    if (formatted == NULL) {
        seterr(err, err_size, "splf: out of memory formatting PRTF record");
        return -1;
    }
    if (ibmi_prtf_format_line(fmt, field_names, field_vals, n_fields,
                              formatted, fmt_cap) != 0) {
        free(formatted);
        seterr(err, err_size, "splf: failed to format PRTF record '%s'",
               fmt_name);
        return -1;
    }

    for (p = formatted; *p != '\0'; p++) {
        if (*p == '\n') {
            total_lines++;
        }
    }

    p = formatted;
    for (cur_idx = 0u; cur_idx < total_lines; cur_idx++) {
        const char *nl = strchr(p, '\n');
        char line_buf[IBMI_SPLF_MAX_LINE + 1];
        size_t llen = (nl != NULL) ? (size_t)(nl - p) : strlen(p);
        uint16_t sb = (cur_idx == 0u) ? fmt->spaceb : 0u;
        uint16_t skb = (cur_idx == 0u) ? fmt->skipb : 0u;
        uint16_t sa = (cur_idx + 1u == total_lines) ? fmt->spacea : 0u;
        uint16_t ska = (cur_idx + 1u == total_lines) ? fmt->skipa : 0u;
        int ov = 0;

        if (llen > IBMI_SPLF_MAX_LINE) {
            llen = IBMI_SPLF_MAX_LINE;
        }
        if (llen > 0u) {
            memcpy(line_buf, p, llen);
        }
        line_buf[llen] = '\0';

        if (ibmi_splf_write_line(w, line_buf, sb, sa, skb, ska, &ov) != 0) {
            free(formatted);
            seterr(err, err_size, "splf: write failed for PRTF record '%s'",
                   fmt_name);
            return -1;
        }
        if (ov) {
            any_ov = 1;
        }
        if (nl != NULL) {
            p = nl + 1;
        }
    }

    free(formatted);
    if (overflow_out != NULL) {
        *overflow_out = any_ov || w->overflow;
    }
    return 0;
}

int ibmi_splf_close(IbmiSplfWriter *w, IbmiSplfMeta *meta_out,
                    char *err, size_t err_size)
{
    if (w == NULL || !w->is_open) {
        seterr(err, err_size, "splf: writer is not open");
        return -1;
    }

    str_copy_trunc("RDY", w->meta.status, sizeof(w->meta.status));
    w->meta.pages = (w->cur_page > 0u) ? w->cur_page : 1u;

    /* Persist locally via atomic temp+rename */
    if (w->spool_dir[0] != '\0') {
        char txt_path[1024];
        char json_path[1024];
        SplfDynBuf jbuf = { NULL, 0u, 0u };
        int nt, nj;

        if (splf_mkdir_p(w->spool_dir, err, err_size) != 0) {
            return -1;
        }
        nt = snprintf(txt_path, sizeof(txt_path), "%s/splf_%s.txt",
                      w->spool_dir, w->meta.id);
        nj = snprintf(json_path, sizeof(json_path), "%s/splf_%s.json",
                      w->spool_dir, w->meta.id);
        if (nt < 0 || (size_t)nt >= sizeof(txt_path)
                || (size_t)nt >= sizeof(w->meta.text_path)
                || nj < 0 || (size_t)nj >= sizeof(json_path)) {
            seterr(err, err_size, "splf: spool file path too long");
            return -1;
        }
        memcpy(w->meta.text_path, txt_path, (size_t)nt + 1u);

        if (splf_atomic_write_file(txt_path, w->buf != NULL ? w->buf : "",
                                   w->len, err, err_size) != 0) {
            return -1;
        }
        if (splf_meta_to_json(&w->meta, &jbuf) != 0) {
            dyn_free(&jbuf);
            seterr(err, err_size, "splf: out of memory serializing metadata JSON");
            return -1;
        }
        if (splf_atomic_write_file(json_path, jbuf.data, jbuf.len,
                                   err, err_size) != 0) {
            dyn_free(&jbuf);
            return -1;
        }
        dyn_free(&jbuf);
    }

    /* Persist to PostgreSQL if attached */
    if (w->pg != NULL) {
        char sql[1024];
        char s_splnbr[32], s_pages[32], s_lines[32], s_plines[32], s_pcols[32];
        const char *params[13];
        int n;

        if (splf_pg_ensure_table(w->pg, w->pg_schema, err, err_size) != 0) {
            return -1;
        }
        (void)snprintf(s_splnbr, sizeof(s_splnbr), "%" PRIu32, w->meta.splnbr);
        (void)snprintf(s_pages, sizeof(s_pages), "%" PRIu32, w->meta.pages);
        (void)snprintf(s_lines, sizeof(s_lines), "%" PRIu32, w->meta.lines);
        (void)snprintf(s_plines, sizeof(s_plines), "%u", (unsigned)w->meta.page_lines);
        (void)snprintf(s_pcols, sizeof(s_pcols), "%u", (unsigned)w->meta.page_cols);

        params[0]  = w->meta.id;
        params[1]  = s_splnbr;
        params[2]  = w->meta.file_name;
        params[3]  = w->meta.user;
        params[4]  = w->meta.job_name;
        params[5]  = w->meta.user_data;
        params[6]  = w->meta.status;
        params[7]  = s_pages;
        params[8]  = s_lines;
        params[9]  = s_plines;
        params[10] = s_pcols;
        params[11] = w->meta.created_at;
        params[12] = (w->buf != NULL) ? w->buf : "";

        n = snprintf(sql, sizeof(sql),
                     "INSERT INTO \"%s\".\"_ibmi_splf\" "
                     "(id, splnbr, file_name, user_name, job_name, user_data, "
                     "status, pages, lines, page_lines, page_cols, created_at, content) "
                     "VALUES ($1, $2::integer, $3, $4, $5, $6, $7, $8::integer, "
                     "$9::integer, $10::integer, $11::integer, $12, $13) "
                     "ON CONFLICT (id) DO UPDATE SET "
                     "splnbr = EXCLUDED.splnbr, file_name = EXCLUDED.file_name, "
                     "user_name = EXCLUDED.user_name, job_name = EXCLUDED.job_name, "
                     "user_data = EXCLUDED.user_data, status = EXCLUDED.status, "
                     "pages = EXCLUDED.pages, lines = EXCLUDED.lines, "
                     "page_lines = EXCLUDED.page_lines, page_cols = EXCLUDED.page_cols, "
                     "created_at = EXCLUDED.created_at, content = EXCLUDED.content",
                     w->pg_schema);
        if (n < 0 || (size_t)n >= sizeof(sql)) {
            seterr(err, err_size, "splf: INSERT SQL overflow");
            return -1;
        }
        if (ibmi_pg_query(w->pg, sql, params, 13u, NULL, err, err_size) != 0) {
            return -1;
        }
    }

    if (meta_out != NULL) {
        *meta_out = w->meta;
    }
    free(w->buf);
    w->buf = NULL;
    w->len = 0u;
    w->cap = 0u;
    w->is_open = 0;
    return 0;
}

void ibmi_splf_writer_free(IbmiSplfWriter *w)
{
    if (w == NULL) {
        return;
    }
    free(w->buf);
    memset(w, 0, sizeof(*w));
}

/* =========================================================================
 * Spooled File (*SPLF) Inspection & Management
 * ========================================================================= */

static int cmp_splf_meta_asc(const void *a, const void *b)
{
    const IbmiSplfMeta *ma = (const IbmiSplfMeta *)a;
    const IbmiSplfMeta *mb = (const IbmiSplfMeta *)b;
    if (ma->splnbr < mb->splnbr) return -1;
    if (ma->splnbr > mb->splnbr) return 1;
    return strcmp(ma->id, mb->id);
}

int ibmi_splf_list(const char *spool_dir, IbmiPgClient *pg,
                   const char *pg_schema, const char *user_filter,
                   IbmiSplfMeta **out_items, size_t *out_count,
                   char *err, size_t err_size)
{
    int filter_user = (user_filter != NULL && user_filter[0] != '\0'
                       && !eq_ci(user_filter, "*ALL"));

    if (out_items != NULL) {
        *out_items = NULL;
    }
    if (out_count != NULL) {
        *out_count = 0u;
    }
    if (out_items == NULL || out_count == NULL) {
        seterr(err, err_size, "splf: NULL output pointer in ibmi_splf_list");
        return -1;
    }

    if (pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[512];
        IbmiPgQueryResult res;
        IbmiSplfMeta *items = NULL;
        size_t i;
        const char *sc = (pg_schema != NULL && pg_schema[0] != '\0')
                       ? pg_schema : "public";

        if (splf_pg_ensure_table(pg, sc, err, err_size) != 0) {
            return -1;
        }
        if (splf_norm_pg_ident(sc, norm_schema, sizeof(norm_schema)) != 0) {
            seterr(err, err_size, "splf: invalid PostgreSQL schema");
            return -1;
        }
        if (filter_user) {
            const char *params[1];
            params[0] = user_filter;
            (void)snprintf(
                sql, sizeof(sql),
                "SELECT id, splnbr, file_name, user_name, job_name, user_data, "
                "status, pages, lines, page_lines, page_cols, created_at "
                "FROM \"%s\".\"_ibmi_splf\" "
                "WHERE UPPER(user_name) = UPPER($1) "
                "ORDER BY splnbr ASC, id ASC",
                norm_schema);
            if (ibmi_pg_query(pg, sql, params, 1u, &res, err, err_size) != 0) {
                return -1;
            }
        } else {
            (void)snprintf(
                sql, sizeof(sql),
                "SELECT id, splnbr, file_name, user_name, job_name, user_data, "
                "status, pages, lines, page_lines, page_cols, created_at "
                "FROM \"%s\".\"_ibmi_splf\" "
                "ORDER BY splnbr ASC, id ASC",
                norm_schema);
            if (ibmi_pg_query(pg, sql, NULL, 0u, &res, err, err_size) != 0) {
                return -1;
            }
        }

        if (res.row_count > 0u) {
            items = calloc(res.row_count, sizeof(*items));
            if (items == NULL) {
                ibmi_pg_query_result_free(&res);
                seterr(err, err_size, "splf: out of memory listing spooled files");
                return -1;
            }
            for (i = 0u; i < res.row_count; i++) {
                (void)splf_pg_row_to_meta(res.rows[i], res.col_count,
                                          spool_dir, &items[i]);
            }
        }
        *out_items = items;
        *out_count = res.row_count;
        ibmi_pg_query_result_free(&res);
        return 0;
    }

    if (spool_dir == NULL || spool_dir[0] == '\0') {
        seterr(err, err_size, "splf: list requires spool_dir or pg");
        return -1;
    }

    {
        DIR *dp = opendir(spool_dir);
        struct dirent *de;
        IbmiSplfMeta *items = NULL;
        size_t count = 0u, cap = 0u;

        if (dp == NULL) {
            if (errno == ENOENT) {
                return 0; /* Empty/nonexistent spool directory */
            }
            seterr(err, err_size, "splf: cannot open '%s': %s",
                   spool_dir, strerror(errno));
            return -1;
        }
        while ((de = readdir(dp)) != NULL) {
            const char *name = de->d_name;
            size_t nlen = strlen(name);
            char path[1024];
            char *jtxt = NULL;
            IbmiSplfMeta m;
            int n;

            if (nlen <= 10u || strncmp(name, "splf_", 5u) != 0
                    || strcmp(name + nlen - 5u, ".json") != 0) {
                continue;
            }
            n = snprintf(path, sizeof(path), "%s/%s", spool_dir, name);
            if (n < 0 || (size_t)n >= sizeof(path)) {
                continue;
            }
            if (splf_read_entire_file(path, &jtxt, NULL, NULL, 0u) != 0) {
                continue;
            }
            if (splf_meta_from_json(jtxt, &m) != 0) {
                free(jtxt);
                continue;
            }
            free(jtxt);

            if (filter_user && !eq_ci(m.user, user_filter)) {
                continue;
            }
            if (m.text_path[0] == '\0') {
                char tp[1024];
                int nt = snprintf(tp, sizeof(tp), "%s/splf_%s.txt",
                                  spool_dir, m.id);
                if (nt > 0 && (size_t)nt < sizeof(m.text_path)) {
                    memcpy(m.text_path, tp, (size_t)nt + 1u);
                }
            }
            if (count == cap) {
                size_t new_cap = cap > 0u ? cap * 2u : 16u;
                IbmiSplfMeta *p = realloc(items, new_cap * sizeof(*items));
                if (p == NULL) {
                    free(items);
                    (void)closedir(dp);
                    seterr(err, err_size, "splf: out of memory");
                    return -1;
                }
                items = p;
                cap = new_cap;
            }
            items[count++] = m;
        }
        (void)closedir(dp);

        if (count > 1u) {
            qsort(items, count, sizeof(*items), cmp_splf_meta_asc);
        }
        *out_items = items;
        *out_count = count;
        return 0;
    }
}

static int splf_find_match_in_list(const IbmiSplfMeta *items, size_t count,
                                   const char *id_or_file, int splnbr,
                                   size_t *idx_out)
{
    size_t i;
    int found = 0;
    size_t best = 0u;

    /* 1. Exact ID match has top priority when splnbr <= 0 or matches */
    for (i = 0u; i < count; i++) {
        if (eq_ci(items[i].id, id_or_file)
                && (splnbr <= 0 || items[i].splnbr == (uint32_t)splnbr)) {
            *idx_out = i;
            return 0;
        }
    }

    /* 2. Match by file_name (or "*LAST" wildcard) */
    for (i = 0u; i < count; i++) {
        int name_ok = eq_ci(id_or_file, "*LAST")
                   || eq_ci(items[i].file_name, id_or_file);
        if (!name_ok) {
            continue;
        }
        if (splnbr > 0) {
            if (items[i].splnbr == (uint32_t)splnbr) {
                *idx_out = i;
                return 0;
            }
        } else {
            /* splnbr == 0 or -1 -> *LAST (highest splnbr) */
            if (!found || items[i].splnbr >= items[best].splnbr) {
                best = i;
                found = 1;
            }
        }
    }
    if (found) {
        *idx_out = best;
        return 0;
    }
    return -1;
}

int ibmi_splf_read(const char *spool_dir, IbmiPgClient *pg,
                   const char *pg_schema, const char *id_or_file,
                   int splnbr, IbmiSplfMeta *meta_out,
                   char **content_out, size_t *content_len_out,
                   char *err, size_t err_size)
{
    if (meta_out != NULL) {
        memset(meta_out, 0, sizeof(*meta_out));
    }
    if (content_out != NULL) {
        *content_out = NULL;
    }
    if (content_len_out != NULL) {
        *content_len_out = 0u;
    }
    if (id_or_file == NULL || id_or_file[0] == '\0') {
        seterr(err, err_size, "splf: empty id_or_file in ibmi_splf_read");
        return -1;
    }

    if (pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[768];
        IbmiPgQueryResult res;
        IbmiSplfMeta *items = NULL;
        size_t count = 0u, match_idx = 0u;
        const char *params[1];
        const char *sc = (pg_schema != NULL && pg_schema[0] != '\0')
                       ? pg_schema : "public";

        if (ibmi_splf_list(spool_dir, pg, sc, NULL, &items, &count,
                           err, err_size) != 0) {
            return -1;
        }
        if (splf_find_match_in_list(items, count, id_or_file, splnbr,
                                    &match_idx) != 0) {
            free(items);
            seterr(err, err_size,
                   "splf: spooled file '%s' (splnbr %d) not found",
                   id_or_file, splnbr);
            return -1;
        }
        if (splf_norm_pg_ident(sc, norm_schema, sizeof(norm_schema)) != 0) {
            free(items);
            seterr(err, err_size, "splf: invalid PostgreSQL schema");
            return -1;
        }
        params[0] = items[match_idx].id;
        (void)snprintf(
            sql, sizeof(sql),
            "SELECT content FROM \"%s\".\"_ibmi_splf\" WHERE id = $1",
            norm_schema);
        if (ibmi_pg_query(pg, sql, params, 1u, &res, err, err_size) != 0) {
            free(items);
            return -1;
        }
        if (res.row_count == 0u || res.col_count == 0u) {
            ibmi_pg_query_result_free(&res);
            free(items);
            seterr(err, err_size, "splf: spooled file '%s' disappeared",
                   id_or_file);
            return -1;
        }
        if (meta_out != NULL) {
            *meta_out = items[match_idx];
        }
        {
            const char *txt = res.rows[0][0] != NULL ? res.rows[0][0] : "";
            size_t tlen = strlen(txt);
            if (content_len_out != NULL) {
                *content_len_out = tlen;
            }
            if (content_out != NULL) {
                char *copy = malloc(tlen + 1u);
                if (copy == NULL) {
                    ibmi_pg_query_result_free(&res);
                    free(items);
                    seterr(err, err_size, "splf: out of memory");
                    return -1;
                }
                memcpy(copy, txt, tlen + 1u);
                *content_out = copy;
            }
        }
        ibmi_pg_query_result_free(&res);
        free(items);
        return 0;
    }

    if (spool_dir == NULL || spool_dir[0] == '\0') {
        seterr(err, err_size, "splf: read requires spool_dir or pg");
        return -1;
    }

    {
        IbmiSplfMeta *items = NULL;
        size_t count = 0u, match_idx = 0u;
        char txt_path[1024];
        int n;

        if (ibmi_splf_list(spool_dir, NULL, NULL, NULL, &items, &count,
                           err, err_size) != 0) {
            return -1;
        }
        if (splf_find_match_in_list(items, count, id_or_file, splnbr,
                                    &match_idx) != 0) {
            free(items);
            seterr(err, err_size,
                   "splf: spooled file '%s' (splnbr %d) not found",
                   id_or_file, splnbr);
            return -1;
        }
        if (meta_out != NULL) {
            *meta_out = items[match_idx];
        }
        n = snprintf(txt_path, sizeof(txt_path), "%s/splf_%s.txt",
                     spool_dir, items[match_idx].id);
        free(items);
        if (n < 0 || (size_t)n >= sizeof(txt_path)) {
            seterr(err, err_size, "splf: text file path too long");
            return -1;
        }
        return splf_read_entire_file(txt_path, content_out, content_len_out,
                                     err, err_size);
    }
}

int ibmi_splf_delete(const char *spool_dir, IbmiPgClient *pg,
                     const char *pg_schema, const char *id_or_file,
                     int splnbr, char *err, size_t err_size)
{
    IbmiSplfMeta *items = NULL;
    size_t count = 0u, match_idx = 0u;
    char target_id[IBMI_SPLF_MAX_ID];

    if (id_or_file == NULL || id_or_file[0] == '\0') {
        seterr(err, err_size, "splf: empty id_or_file in ibmi_splf_delete");
        return -1;
    }
    if ((spool_dir == NULL || spool_dir[0] == '\0') && pg == NULL) {
        seterr(err, err_size, "splf: delete requires spool_dir or pg");
        return -1;
    }

    if (ibmi_splf_list(spool_dir, pg, pg_schema, NULL, &items, &count,
                       err, err_size) != 0) {
        return -1;
    }
    if (splf_find_match_in_list(items, count, id_or_file, splnbr,
                                &match_idx) != 0) {
        free(items);
        seterr(err, err_size,
               "splf: spooled file '%s' (splnbr %d) not found",
               id_or_file, splnbr);
        return -1;
    }
    str_copy_trunc(items[match_idx].id, target_id, sizeof(target_id));
    free(items);

    if (!splf_valid_id(target_id)) {
        seterr(err, err_size, "splf: invalid spooled file id");
        return -1;
    }

    if (spool_dir != NULL && spool_dir[0] != '\0') {
        char p_json[1024];
        char p_txt[1024];
        int nj = snprintf(p_json, sizeof(p_json), "%s/splf_%s.json",
                          spool_dir, target_id);
        int nt = snprintf(p_txt, sizeof(p_txt), "%s/splf_%s.txt",
                          spool_dir, target_id);
        if (nj > 0 && (size_t)nj < sizeof(p_json)) {
            if (unlink(p_json) != 0 && errno != ENOENT) {
                seterr(err, err_size, "splf: unlink '%s' failed: %s",
                       p_json, strerror(errno));
                return -1;
            }
        }
        if (nt > 0 && (size_t)nt < sizeof(p_txt)) {
            if (unlink(p_txt) != 0 && errno != ENOENT) {
                seterr(err, err_size, "splf: unlink '%s' failed: %s",
                       p_txt, strerror(errno));
                return -1;
            }
        }
    }

    if (pg != NULL) {
        char norm_schema[IBMI_PG_MAX_IDENT];
        char sql[256];
        const char *params[1];
        const char *sc = (pg_schema != NULL && pg_schema[0] != '\0')
                       ? pg_schema : "public";
        if (splf_norm_pg_ident(sc, norm_schema, sizeof(norm_schema)) != 0) {
            seterr(err, err_size, "splf: invalid PostgreSQL schema");
            return -1;
        }
        params[0] = target_id;
        (void)snprintf(sql, sizeof(sql),
                       "DELETE FROM \"%s\".\"_ibmi_splf\" WHERE id = $1",
                       norm_schema);
        if (ibmi_pg_query(pg, sql, params, 1u, NULL, err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

/* =========================================================================
 * Pure-C11 PDF-1.4 Generator (CVTSPLPDF) — Zero Floating-Point Arithmetic
 * ========================================================================= */

static int pdf_append_escaped_string(SplfDynBuf *b, const char *s, size_t len)
{
    size_t i;
    size_t col = 0u;
    if (dyn_append_ch(b, '(') != 0) {
        return -1;
    }
    for (i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r') {
            continue;
        }
        if (c == '\t') {
            size_t spaces = 8u - (col % 8u);
            size_t k;
            for (k = 0u; k < spaces; k++) {
                if (dyn_append_ch(b, ' ') != 0) return -1;
            }
            col += spaces;
            continue;
        }
        if (c == '\\' || c == '(' || c == ')') {
            if (dyn_append_ch(b, '\\') != 0
                    || dyn_append_ch(b, (char)c) != 0) {
                return -1;
            }
            col++;
        } else if (c >= 0x20u && c <= 0x7Eu) {
            if (dyn_append_ch(b, (char)c) != 0) {
                return -1;
            }
            col++;
        } else if (c < 0x20u) {
            if (dyn_append_ch(b, ' ') != 0) {
                return -1;
            }
            col++;
        } else {
            if (dyn_appendf(b, "\\%03o", (unsigned)c) != 0) {
                return -1;
            }
            col++;
        }
    }
    return dyn_append_ch(b, ')');
}

typedef struct {
    const char *ptr;
    size_t      len;
} PdfLineSlice;

typedef struct {
    PdfLineSlice *lines;
    size_t        count;
    size_t        cap;
} PdfPage;

static void pdf_pages_free(PdfPage *pages, size_t page_count)
{
    size_t i;
    if (pages == NULL) {
        return;
    }
    for (i = 0u; i < page_count; i++) {
        free(pages[i].lines);
    }
    free(pages);
}

static int pdf_pages_push_page(PdfPage **pages, size_t *count, size_t *cap)
{
    if (*count == *cap) {
        size_t new_cap = (*cap > 0u) ? (*cap * 2u) : 8u;
        PdfPage *p = realloc(*pages, new_cap * sizeof(*p));
        if (p == NULL) {
            return -1;
        }
        *pages = p;
        *cap = new_cap;
    }
    memset(&(*pages)[*count], 0, sizeof((*pages)[*count]));
    (*count)++;
    return 0;
}

static int pdf_page_push_line(PdfPage *pg, const char *ptr, size_t len)
{
    if (pg->count == pg->cap) {
        size_t new_cap = (pg->cap > 0u) ? (pg->cap * 2u) : 32u;
        PdfLineSlice *p = realloc(pg->lines, new_cap * sizeof(*p));
        if (p == NULL) {
            return -1;
        }
        pg->lines = p;
        pg->cap = new_cap;
    }
    pg->lines[pg->count].ptr = ptr;
    pg->lines[pg->count].len = len;
    pg->count++;
    return 0;
}

static int pdf_split_pages(const char *text, size_t text_len,
                           uint16_t page_lines,
                           PdfPage **pages_out, size_t *page_count_out)
{
    PdfPage *pages = NULL;
    size_t pcount = 0u, pcap = 0u;
    size_t i = 0u;
    size_t line_start = 0u;
    size_t max_l = page_lines > 0u ? (size_t)page_lines : 66u;

    if (pdf_pages_push_page(&pages, &pcount, &pcap) != 0) {
        return -1;
    }
    if (text == NULL || text_len == 0u) {
        *pages_out = pages;
        *page_count_out = pcount;
        return 0;
    }

    while (i < text_len) {
        if (text[i] == '\f') {
            if (i > line_start) {
                size_t llen = i - line_start;
                if (llen > 0u && text[line_start + llen - 1u] == '\r') {
                    llen--;
                }
                if (pages[pcount - 1u].count >= max_l) {
                    if (pdf_pages_push_page(&pages, &pcount, &pcap) != 0) {
                        pdf_pages_free(pages, pcount);
                        return -1;
                    }
                }
                if (pdf_page_push_line(&pages[pcount - 1u],
                                       text + line_start, llen) != 0) {
                    pdf_pages_free(pages, pcount);
                    return -1;
                }
            }
            /* Only start a new page if there is content remaining after '\f' */
            if (i + 1u < text_len) {
                if (pdf_pages_push_page(&pages, &pcount, &pcap) != 0) {
                    pdf_pages_free(pages, pcount);
                    return -1;
                }
            }
            i++;
            line_start = i;
        } else if (text[i] == '\n') {
            size_t llen = i - line_start;
            if (llen > 0u && text[line_start + llen - 1u] == '\r') {
                llen--;
            }
            if (pages[pcount - 1u].count >= max_l) {
                if (pdf_pages_push_page(&pages, &pcount, &pcap) != 0) {
                    pdf_pages_free(pages, pcount);
                    return -1;
                }
            }
            if (pdf_page_push_line(&pages[pcount - 1u],
                                   text + line_start, llen) != 0) {
                pdf_pages_free(pages, pcount);
                return -1;
            }
            i++;
            line_start = i;
        } else {
            i++;
        }
    }

    if (line_start < text_len) {
        size_t llen = text_len - line_start;
        if (llen > 0u && text[line_start + llen - 1u] == '\r') {
            llen--;
        }
        if (pages[pcount - 1u].count >= max_l) {
            if (pdf_pages_push_page(&pages, &pcount, &pcap) != 0) {
                pdf_pages_free(pages, pcount);
                return -1;
            }
        }
        if (pdf_page_push_line(&pages[pcount - 1u],
                               text + line_start, llen) != 0) {
            pdf_pages_free(pages, pcount);
            return -1;
        }
    }

    *pages_out = pages;
    *page_count_out = pcount;
    return 0;
}

int ibmi_splf_to_pdf_buf(const char *title, const char *text, size_t text_len,
                         uint16_t page_lines, uint16_t page_cols,
                         uint8_t **pdf_out, size_t *pdf_len_out,
                         char *err, size_t err_size)
{
    uint32_t pl = page_lines > 0u ? (uint32_t)page_lines : 66u;
    uint32_t pc = page_cols > 0u ? (uint32_t)page_cols : 132u;
    uint32_t media_w = (pc > 80u) ? 792u : 612u;
    uint32_t media_h = (pc > 80u) ? 612u : 792u;
    uint32_t margin_x = 36u;
    uint32_t margin_y = 36u;
    uint32_t usable_w = media_w - 2u * margin_x;
    uint32_t usable_h = media_h - 2u * margin_y;
    uint32_t font_w = (usable_w * 10u) / (pc * 6u);
    uint32_t leading = usable_h / pl;
    uint32_t font_sz;
    uint32_t start_y;
    PdfPage *pages = NULL;
    size_t page_count = 0u;
    size_t total_objs;
    size_t *offsets = NULL;
    SplfDynBuf pdf = { NULL, 0u, 0u };
    size_t p, xref_offset;
    const char *safe_title = (title != NULL && title[0] != '\0')
                           ? title : "IBM i Spooled File";

    if (pdf_out != NULL) {
        *pdf_out = NULL;
    }
    if (pdf_len_out != NULL) {
        *pdf_len_out = 0u;
    }
    if (pdf_out == NULL || pdf_len_out == NULL) {
        seterr(err, err_size, "splf: NULL output pointer in ibmi_splf_to_pdf_buf");
        return -1;
    }
    if (text == NULL && text_len > 0u) {
        seterr(err, err_size, "splf: NULL text with non-zero length");
        return -1;
    }

    if (leading < 6u) leading = 6u;
    if (leading > 14u) leading = 14u;
    font_sz = font_w < leading ? font_w : leading;
    if (font_sz < 6u) font_sz = 6u;
    if (font_sz > 10u) font_sz = 10u;
    start_y = media_h - margin_y - font_sz;

    if (pdf_split_pages(text, text_len, (uint16_t)pl, &pages, &page_count) != 0) {
        seterr(err, err_size, "splf: out of memory splitting PDF pages");
        return -1;
    }

    /* Objects: 1=Catalog, 2=Pages, 3=Font(/F1), 4=Info, 5..4+2*P = Page+Content */
    total_objs = 4u + 2u * page_count;
    offsets = calloc(total_objs + 1u, sizeof(*offsets));
    if (offsets == NULL) {
        pdf_pages_free(pages, page_count);
        seterr(err, err_size, "splf: out of memory allocating xref table");
        return -1;
    }

    /* PDF-1.4 Header */
    if (dyn_append_str(&pdf, "%PDF-1.4\n") != 0) {
        goto oom;
    }

    /* Object 1: Catalog */
    offsets[1] = pdf.len;
    if (dyn_append_str(&pdf,
                       "1 0 obj\n"
                       "<< /Type /Catalog /Pages 2 0 R >>\n"
                       "endobj\n") != 0) {
        goto oom;
    }

    /* Object 2: Pages */
    offsets[2] = pdf.len;
    if (dyn_append_str(&pdf, "2 0 obj\n<< /Type /Pages /Kids [") != 0) {
        goto oom;
    }
    for (p = 0u; p < page_count; p++) {
        size_t page_obj_id = 5u + 2u * p;
        if (dyn_appendf(&pdf, "%s%zu 0 R", (p > 0u) ? " " : "", page_obj_id) != 0) {
            goto oom;
        }
    }
    if (dyn_appendf(&pdf, "] /Count %zu >>\nendobj\n", page_count) != 0) {
        goto oom;
    }

    /* Object 3: Courier Type1 Font */
    offsets[3] = pdf.len;
    if (dyn_append_str(&pdf,
                       "3 0 obj\n"
                       "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\n"
                       "endobj\n") != 0) {
        goto oom;
    }

    /* Object 4: Info */
    offsets[4] = pdf.len;
    if (dyn_append_str(&pdf, "4 0 obj\n<< /Title ") != 0
            || pdf_append_escaped_string(&pdf, safe_title, strlen(safe_title)) != 0
            || dyn_append_str(&pdf, " /Producer (libibmi CVTSPLPDF) >>\nendobj\n") != 0) {
        goto oom;
    }

    /* Page + Content stream pairs */
    for (p = 0u; p < page_count; p++) {
        size_t page_id = 5u + 2u * p;
        size_t cont_id = page_id + 1u;
        SplfDynBuf stream = { NULL, 0u, 0u };
        size_t li;

        /* Build content stream */
        if (dyn_appendf(&stream,
                        "BT\n/F1 %u Tf\n%u TL\n%u %u Td\n",
                        (unsigned)font_sz, (unsigned)leading,
                        (unsigned)margin_x, (unsigned)start_y) != 0) {
            dyn_free(&stream);
            goto oom;
        }
        for (li = 0u; li < pages[p].count; li++) {
            if (li > 0u && dyn_append_str(&stream, "T*\n") != 0) {
                dyn_free(&stream);
                goto oom;
            }
            if (pdf_append_escaped_string(&stream,
                                          pages[p].lines[li].ptr,
                                          pages[p].lines[li].len) != 0
                    || dyn_append_str(&stream, " Tj\n") != 0) {
                dyn_free(&stream);
                goto oom;
            }
        }
        if (dyn_append_str(&stream, "ET\n") != 0) {
            dyn_free(&stream);
            goto oom;
        }

        /* Emit Page object */
        offsets[page_id] = pdf.len;
        if (dyn_appendf(&pdf,
                        "%zu 0 obj\n"
                        "<< /Type /Page /Parent 2 0 R "
                        "/MediaBox [0 0 %u %u] "
                        "/Resources << /Font << /F1 3 0 R >> >> "
                        "/Contents %zu 0 R >>\n"
                        "endobj\n",
                        page_id, (unsigned)media_w, (unsigned)media_h,
                        cont_id) != 0) {
            dyn_free(&stream);
            goto oom;
        }

        /* Emit Content stream object */
        offsets[cont_id] = pdf.len;
        if (dyn_appendf(&pdf, "%zu 0 obj\n<< /Length %zu >>\nstream\n",
                        cont_id, stream.len) != 0
                || dyn_append(&pdf, stream.data, stream.len) != 0
                || dyn_append_str(&pdf, "endstream\nendobj\n") != 0) {
            dyn_free(&stream);
            goto oom;
        }
        dyn_free(&stream);
    }

    /* Exact byte-accurate xref table (20 bytes per entry) */
    xref_offset = pdf.len;
    if (dyn_appendf(&pdf, "xref\n0 %zu\n0000000000 65535 f \n",
                    total_objs + 1u) != 0) {
        goto oom;
    }
    for (p = 1u; p <= total_objs; p++) {
        if (dyn_appendf(&pdf, "%010zu 00000 n \n", offsets[p]) != 0) {
            goto oom;
        }
    }

    /* Trailer + startxref + %%EOF */
    if (dyn_appendf(&pdf,
                    "trailer\n<< /Size %zu /Root 1 0 R /Info 4 0 R >>\n"
                    "startxref\n%zu\n%%%%EOF\n",
                    total_objs + 1u, xref_offset) != 0) {
        goto oom;
    }

    free(offsets);
    pdf_pages_free(pages, page_count);
    *pdf_out = pdf.data;
    *pdf_len_out = pdf.len;
    return 0;

oom:
    free(offsets);
    pdf_pages_free(pages, page_count);
    dyn_free(&pdf);
    seterr(err, err_size, "splf: out of memory generating PDF-1.4");
    return -1;
}

int ibmi_splf_to_pdf_file(const char *spool_dir, IbmiPgClient *pg,
                          const char *pg_schema, const char *id_or_file,
                          int splnbr, const char *pdf_path,
                          char *err, size_t err_size)
{
    IbmiSplfMeta meta;
    char *content = NULL;
    size_t content_len = 0u;
    uint8_t *pdf_buf = NULL;
    size_t pdf_len = 0u;
    char title[128];
    int rc;

    if (pdf_path == NULL || pdf_path[0] == '\0') {
        seterr(err, err_size, "splf: empty pdf_path in ibmi_splf_to_pdf_file");
        return -1;
    }
    if (ibmi_splf_read(spool_dir, pg, pg_schema, id_or_file, splnbr,
                       &meta, &content, &content_len, err, err_size) != 0) {
        return -1;
    }
    (void)snprintf(title, sizeof(title), "%s #%u",
                   meta.file_name, (unsigned)meta.splnbr);
    rc = ibmi_splf_to_pdf_buf(title, content, content_len,
                              meta.page_lines, meta.page_cols,
                              &pdf_buf, &pdf_len, err, err_size);
    free(content);
    if (rc != 0) {
        return -1;
    }
    rc = splf_atomic_write_file(pdf_path, pdf_buf, pdf_len, err, err_size);
    free(pdf_buf);
    return rc;
}
