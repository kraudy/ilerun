#include "ibmi_store.h"
#include "ibmi_dsp.h"

#include "ppc_sha256.h"

#include <ctype.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define DDS_LINE_MAX 4096
#define DDS_MAX_KEYS IBMI_STORE_MAX_KEYS

static _Atomic uint64_t dds_allocations;

uint64_t ibmi_dds_allocation_count(void)
{
    return atomic_load_explicit(&dds_allocations, memory_order_relaxed);
}

void ibmi_dds_allocation_reset(void)
{
    atomic_store_explicit(&dds_allocations, 0u, memory_order_relaxed);
}

typedef struct {
    char name[IBMI_STORE_MAX_NAME];
    char reference[IBMI_STORE_MAX_NAME];
    char source_name[IBMI_STORE_MAX_NAME];
    char jref_name[IBMI_STORE_MAX_NAME];
    uint8_t jref_index;
    int has_jref;
    uint8_t has_dft;
    char dft_value[64];
    IbmiFieldType type;
    uint32_t length;
    uint32_t decimals;
    unsigned line;
    int has_type;
    int is_reference;
    int descending;
} DdsField;

typedef struct {
    int is_omit;
    int and_with_prev;
    char field_name[IBMI_STORE_MAX_NAME];
    IbmiStoreSoOp op;
    int is_quoted;
    size_t val_count;
    char values[IBMI_STORE_MAX_SO_VALS][IBMI_STORE_MAX_SO_VAL_LEN];
    unsigned line;
} DdsSelectOmit;

typedef struct {
    char name[IBMI_STORE_MAX_NAME];
    char format[IBMI_STORE_MAX_NAME];
    char physical_file[IBMI_STORE_MAX_NAME];
    char ref_file[IBMI_STORE_MAX_NAME];
    char path[4096];
    char digest[65];
    unsigned record_line;
    int logical;
    int unique;
    int is_join;
    int jdftval;
    DdsField *fields;
    size_t field_count;
    size_t field_cap;
    DdsField keys[DDS_MAX_KEYS];
    size_t key_count;
    DdsSelectOmit so_rules[IBMI_STORE_MAX_SO_RULES];
    size_t so_count;
    size_t join_file_count;
    char join_files[IBMI_STORE_MAX_JFILES][IBMI_STORE_MAX_NAME];
    size_t join_count;
    IbmiStoreJoinSpec joins[IBMI_STORE_MAX_JOINS];
} DdsDoc;

typedef enum {
    ATTR_FILE,
    ATTR_RECORD,
    ATTR_FIELD,
    ATTR_KEY,
    ATTR_JOIN
} AttrTarget;

static void set_error(char *err, size_t err_size, const char *path,
                      unsigned line, const char *message)
{
    if (err_size == 0) {
        return;
    }
    if (line != 0) {
        (void)snprintf(err, err_size, "%s:%u: %s", path, line, message);
    } else {
        (void)snprintf(err, err_size, "%s: %s", path, message);
    }
}

static void upper_copy(char *dst, size_t cap, const char *src)
{
    size_t i;
    if (cap == 0) {
        return;
    }
    for (i = 0; i + 1 < cap && src[i] != '\0'; i++) {
        dst[i] = (char)toupper((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

static int copy_name(char *dst, size_t cap, const char *src)
{
    size_t len = strlen(src);
    if (len == 0 || len >= cap) {
        return -1;
    }
    upper_copy(dst, cap, src);
    return 0;
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash == NULL ? path : slash + 1;
}

static void object_name_from_path(const char *path, char *out, size_t cap)
{
    char tmp[256];
    const char *base = base_name(path);
    size_t len = strlen(base);
    const char *dot = strrchr(base, '.');
    if (len >= 9 && strcasecmp(base + len - 9, ".dspf.dds") == 0) {
        len -= 9;
    } else if (len >= 7 && (strcasecmp(base + len - 7, ".pf.dds") == 0
                     || strcasecmp(base + len - 7, ".lf.dds") == 0)) {
        len -= 7;
    } else if (dot != NULL) {
        len = (size_t)(dot - base);
    }
    if (len >= sizeof(tmp)) {
        len = sizeof(tmp) - 1;
    }
    memcpy(tmp, base, len);
    tmp[len] = '\0';
    (void)copy_name(out, cap, tmp);
}

static int read_source(const char *path, char **out, size_t *out_size,
                       char *err, size_t err_size)
{
    FILE *f = fopen(path, "rb");
    char *data = NULL;
    size_t used = 0, cap = 0;
    unsigned char chunk[8192];
    size_t got;
    if (f == NULL) {
        set_error(err, err_size, path, 0, strerror(errno));
        return -1;
    }
    while ((got = fread(chunk, 1, sizeof(chunk), f)) != 0) {
        char *next;
        size_t need;
        if (got > SIZE_MAX - used - 1) {
            free(data);
            fclose(f);
            set_error(err, err_size, path, 0, "source file is too large");
            return -1;
        }
        need = used + got + 1;
        if (need > cap) {
            size_t new_cap = cap == 0 ? 8192 : cap;
            while (new_cap < need) {
                if (new_cap > SIZE_MAX / 2) {
                    new_cap = need;
                    break;
                }
                new_cap *= 2;
            }
            next = realloc(data, new_cap);
            if (next != NULL) {
                (void)atomic_fetch_add_explicit(&dds_allocations, 1u, memory_order_relaxed);
            }
            if (next == NULL) {
                free(data);
                fclose(f);
                set_error(err, err_size, path, 0, "out of memory");
                return -1;
            }
            data = next;
            cap = new_cap;
        }
        memcpy(data + used, chunk, got);
        used += got;
    }
    if (ferror(f) || fclose(f) != 0) {
        free(data);
        set_error(err, err_size, path, 0, "cannot read source file");
        return -1;
    }
    if (data == NULL) {
        data = malloc(1);
        if (data == NULL) {
            set_error(err, err_size, path, 0, "out of memory");
            return -1;
        }
        (void)atomic_fetch_add_explicit(&dds_allocations, 1u, memory_order_relaxed);
    }
    data[used] = '\0';
    *out = data;
    *out_size = used;
    return 0;
}

static void skip_space(const char **cursor)
{
    while (**cursor == ' ' || **cursor == '\t' || **cursor == '\r') {
        (*cursor)++;
    }
}

static int take_word(const char **cursor, char *word, size_t cap)
{
    size_t len = 0;
    skip_space(cursor);
    if (**cursor == '\0') {
        if (cap != 0) {
            word[0] = '\0';
        }
        return 0;
    }
    while (**cursor != '\0' && **cursor != ' ' && **cursor != '\t'
            && **cursor != '\r' && **cursor != '(') {
        if (len + 1 >= cap) {
            return -1;
        }
        word[len++] = **cursor;
        (*cursor)++;
    }
    word[len] = '\0';
    return 1;
}

static int is_known_attr(const char *name)
{
    static const char *const names[] = {
        "REF", "REFFLD", "PFILE", "JFILE", "JOIN", "JFLD", "JREF",
        "JDFTVAL", "JDUPSEQ", "RENAME", "TEXT", "COLHDG", "EDTCDE",
        "EDTWRD", "DFT", "UNIQUE", "DESCEND", "DESCENDING",
        "ALWNULL", "TIMFMT", "DATFMT", "TIMSEP", "DATSEP", "VARLEN",
        "CCSID", "VALUES", "COMP", "RANGE", "CHECK", "ALIAS"
    };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcmp(name, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int take_parenthesized(const char **cursor, char *value,
                              size_t cap)
{
    size_t len = 0;
    int depth = 0;
    int quoted = 0;
    if (**cursor != '(') {
        return -1;
    }
    (*cursor)++;
    while (**cursor != '\0') {
        char c = **cursor;
        if (c == '\'' && !quoted) {
            quoted = 1;
        } else if (c == '\'' && quoted) {
            if ((*cursor)[1] == '\'') {
                if (len + 2 >= cap) {
                    return -1;
                }
                value[len++] = c;
                value[len++] = c;
                (*cursor) += 2;
                continue;
            }
            quoted = 0;
        } else if (!quoted && c == '(') {
            depth++;
        } else if (!quoted && c == ')') {
            if (depth == 0) {
                (*cursor)++;
                value[len] = '\0';
                return 0;
            }
            depth--;
        }
        if (len + 1 >= cap) {
            return -1;
        }
        value[len++] = c;
        (*cursor)++;
    }
    return -1;
}

static int dds_resolve_jfile_tok(const DdsDoc *doc, const char *tok, uint8_t *idx_out)
{
    char up[IBMI_STORE_MAX_NAME];
    size_t i;
    if (tok == NULL || tok[0] == '\0') return -1;
    if (isdigit((unsigned char)tok[0])) {
        char *ep = NULL;
        unsigned long v = strtoul(tok, &ep, 10);
        if (ep != NULL && *ep == '\0' && v >= 1ul && v <= doc->join_file_count) {
            *idx_out = (uint8_t)(v - 1ul);
            return 0;
        }
        return -1;
    }
    upper_copy(up, sizeof(up), tok);
    for (i = 0u; i < doc->join_file_count; i++) {
        if (strcmp(doc->join_files[i], up) == 0) {
            *idx_out = (uint8_t)i;
            return 0;
        }
    }
    return -1;
}

static int parse_attributes(const char *text, DdsDoc *doc,
                            DdsField *field, AttrTarget target,
                            unsigned line, char *err, size_t err_size)
{
    const char *cursor = text;
    char name[64], value[1024];
    while (1) {
        int rc = take_word(&cursor, name, sizeof(name));
        if (rc == 0) {
            return 0;
        }
        if (rc < 0) {
            set_error(err, err_size, doc->path, line,
                      "attribute name is too long");
            return -1;
        }
        upper_copy(name, sizeof(name), name);
        skip_space(&cursor);
        value[0] = '\0';
        if (*cursor == '(') {
            if (take_parenthesized(&cursor, value, sizeof(value)) != 0) {
                set_error(err, err_size, doc->path, line,
                          "malformed or oversized keyword value");
                return -1;
            }
        }
        if (!is_known_attr(name)) {
            char message[192];
            (void)snprintf(message, sizeof(message),
                           "unsupported DDS keyword %s", name);
            set_error(err, err_size, doc->path, line, message);
            return -1;
        }
        if (strcmp(name, "REF") == 0) {
            if (target != ATTR_FILE || value[0] == '\0'
                    || copy_name(doc->ref_file, sizeof(doc->ref_file),
                                 value) != 0) {
                set_error(err, err_size, doc->path, line,
                          "REF is only supported as a file keyword");
                return -1;
            }
        } else if (strcmp(name, "PFILE") == 0) {
            if (target != ATTR_RECORD || value[0] == '\0'
                    || copy_name(doc->physical_file,
                                 sizeof(doc->physical_file), value) != 0) {
                set_error(err, err_size, doc->path, line,
                          "PFILE is only supported on a record format");
                return -1;
            }
            doc->logical = 1;
        } else if (strcmp(name, "JFILE") == 0) {
            const char *vp = value;
            char tok[64];
            if (target != ATTR_RECORD || value[0] == '\0') {
                set_error(err, err_size, doc->path, line,
                          "JFILE is only supported on a record format");
                return -1;
            }
            while (take_word(&vp, tok, sizeof(tok)) == 1) {
                if (doc->join_file_count >= IBMI_STORE_MAX_JFILES
                        || copy_name(doc->join_files[doc->join_file_count],
                                     sizeof(doc->join_files[0]), tok) != 0) {
                    set_error(err, err_size, doc->path, line,
                              "too many or invalid JFILE entries");
                    return -1;
                }
                doc->join_file_count++;
            }
            if (doc->join_file_count < 2u) {
                set_error(err, err_size, doc->path, line,
                          "JFILE requires at least two physical files");
                return -1;
            }
            strcpy(doc->physical_file, doc->join_files[0]);
            doc->logical = 1;
            doc->is_join = 1;
        } else if (strcmp(name, "JDFTVAL") == 0) {
            if (target != ATTR_FILE || value[0] != '\0') {
                set_error(err, err_size, doc->path, line,
                          "JDFTVAL is only supported as a file keyword");
                return -1;
            }
            doc->jdftval = 1;
        } else if (strcmp(name, "JOIN") == 0) {
            const char *vp = value;
            char t1[64], t2[64];
            uint8_t fidx = 0u, tidx = 0u;
            if (target != ATTR_JOIN || doc->join_count == 0u
                    || take_word(&vp, t1, sizeof(t1)) != 1
                    || take_word(&vp, t2, sizeof(t2)) != 1
                    || dds_resolve_jfile_tok(doc, t1, &fidx) != 0
                    || dds_resolve_jfile_tok(doc, t2, &tidx) != 0) {
                set_error(err, err_size, doc->path, line,
                          "invalid JOIN(from to) specification");
                return -1;
            }
            doc->joins[doc->join_count - 1u].from_file = fidx;
            doc->joins[doc->join_count - 1u].to_file = tidx;
        } else if (strcmp(name, "JFLD") == 0) {
            const char *vp = value;
            char f1[64], f2[64];
            IbmiStoreJoinSpec *js;
            if (target != ATTR_JOIN || doc->join_count == 0u
                    || take_word(&vp, f1, sizeof(f1)) != 1
                    || take_word(&vp, f2, sizeof(f2)) != 1) {
                set_error(err, err_size, doc->path, line,
                          "invalid JFLD(from_field to_field) specification");
                return -1;
            }
            js = &doc->joins[doc->join_count - 1u];
            if (js->jfld_count >= IBMI_STORE_MAX_JFLDS
                    || copy_name(js->jfld_from[js->jfld_count],
                                 sizeof(js->jfld_from[0]), f1) != 0
                    || copy_name(js->jfld_to[js->jfld_count],
                                 sizeof(js->jfld_to[0]), f2) != 0) {
                set_error(err, err_size, doc->path, line,
                          "too many or invalid JFLD entries");
                return -1;
            }
            js->jfld_count++;
        } else if (strcmp(name, "JDUPSEQ") == 0) {
            if (target != ATTR_JOIN || value[0] == '\0') {
                set_error(err, err_size, doc->path, line,
                          "JDUPSEQ is only supported on a join specification");
                return -1;
            }
        } else if (strcmp(name, "RENAME") == 0) {
            if (target != ATTR_FIELD || field == NULL || value[0] == '\0'
                    || copy_name(field->source_name,
                                 sizeof(field->source_name), value) != 0) {
                set_error(err, err_size, doc->path, line,
                          "RENAME is only supported on a field");
                return -1;
            }
        } else if (strcmp(name, "JREF") == 0) {
            uint8_t jidx = 0u;
            if (target != ATTR_FIELD || field == NULL || value[0] == '\0'
                    || !doc->is_join
                    || dds_resolve_jfile_tok(doc, value, &jidx) != 0) {
                set_error(err, err_size, doc->path, line,
                          "invalid JREF(...) specification");
                return -1;
            }
            field->jref_index = jidx;
            field->has_jref = 1;
        } else if (strcmp(name, "REFFLD") == 0) {
            if (target != ATTR_FIELD || field == NULL || value[0] == '\0'
                    || copy_name(field->reference,
                                 sizeof(field->reference), value) != 0) {
                set_error(err, err_size, doc->path, line,
                          "REFFLD is only supported on a field");
                return -1;
            }
            field->is_reference = 1;
        } else if (strcmp(name, "UNIQUE") == 0) {
            if (target != ATTR_FILE || value[0] != '\0') {
                set_error(err, err_size, doc->path, line,
                          "unsupported placement for UNIQUE");
                return -1;
            }
            doc->unique = 1;
        } else if (strcmp(name, "DESCEND") == 0
                || strcmp(name, "DESCENDING") == 0) {
            if (target != ATTR_KEY || field == NULL || value[0] != '\0') {
                set_error(err, err_size, doc->path, line,
                          "descending order is only supported on a key");
                return -1;
            }
            field->descending = 1;
        } else if (strcmp(name, "ALWNULL") == 0) {
            /* Nullable field attribute takes no parenthesized value. */
        } else if (strcmp(name, "DFT") == 0) {
            if (value[0] == '\0') {
                set_error(err, err_size, doc->path, line,
                          "formatting keyword needs a value");
                return -1;
            }
            if (target == ATTR_FIELD && field != NULL) {
                const char *vp = value;
                size_t vl = strlen(vp);
                if (vl >= 2u && vp[0] == '\'' && vp[vl - 1u] == '\'') {
                    vp++;
                    vl -= 2u;
                }
                if (vl >= sizeof(field->dft_value)) {
                    vl = sizeof(field->dft_value) - 1u;
                }
                memcpy(field->dft_value, vp, vl);
                field->dft_value[vl] = '\0';
                field->has_dft = 1u;
            }
        } else {
            /* TEXT, COLHDG, EDTCDE, and EDTWRD affect display handling,
             * not the stored record layout in this subset. */
            if (value[0] == '\0') {
                set_error(err, err_size, doc->path, line,
                          "formatting keyword needs a value");
                return -1;
            }
        }
    }
}

static const char *find_attr_start(const char *text)
{
    static const char *const attrs[] = {
        "REFFLD(", "RENAME(", "JREF(", "TEXT(", "COLHDG(", "EDTCDE(", "EDTWRD(", "DFT(",
        "TIMFMT(", "DATFMT(", "TIMSEP(", "DATSEP(", "VARLEN(", "CCSID(", "VALUES(",
        "COMP(", "RANGE(", "CHECK(", "ALIAS(", "ALWNULL"
    };
    const char *best = NULL;
    size_t i;
    for (i = 0; i < sizeof(attrs) / sizeof(attrs[0]); i++) {
        const char *p = text;
        while ((p = strstr(p, attrs[i])) != NULL) {
            if (best == NULL || p < best) {
                best = p;
            }
            break;
        }
    }
    return best;
}

static int parse_type_prefix(const char *prefix, DdsField *field,
                             DdsDoc *doc, unsigned line,
                             char *err, size_t err_size)
{
    char words[4][64];
    const char *cursor = prefix;
    size_t count = 0, i;
    char type = 0;
    uint32_t length = 0, decimals = 0;
    int has_length = 0, has_decimals = 0;
    while (count < 4) {
        int rc = take_word(&cursor, words[count], sizeof(words[count]));
        if (rc == 0) {
            break;
        }
        if (rc < 0) {
            set_error(err, err_size, doc->path, line,
                      "field type token is too long");
            return -1;
        }
        count++;
    }
    skip_space(&cursor);
    if (*cursor != '\0') {
        set_error(err, err_size, doc->path, line,
                  "too many field type tokens");
        return -1;
    }
    i = 0;
    if (count != 0 && strcmp(words[0], "R") == 0) {
        field->is_reference = 1;
        i++;
    }
    if (i < count && strlen(words[i]) == 1
            && strchr("APSLTZ", words[i][0]) != NULL) {
        type = words[i][0];
        i++;
    } else if (i < count) {
        char *end;
        unsigned long parsed = strtoul(words[i], &end, 10);
        if (end == words[i] || parsed == 0 || parsed > UINT32_MAX) {
            set_error(err, err_size, doc->path, line,
                      "unrecognized field length/type declaration");
            return -1;
        }
        length = (uint32_t)parsed;
        has_length = 1;
        if (*end != '\0') {
            if (end[1] != '\0' || strchr("APSLTZ", *end) == NULL) {
                set_error(err, err_size, doc->path, line,
                          "unsupported field type code");
                return -1;
            }
            type = *end;
        }
        i++;
        if (i < count && strlen(words[i]) == 1
                && strchr("APSLTZ", words[i][0]) != NULL && type == 0) {
            type = words[i][0];
            i++;
        }
        if (i < count) {
            char *dec_end;
            unsigned long parsed_dec = strtoul(words[i], &dec_end, 10);
            if (dec_end == words[i] || *dec_end != '\0'
                    || parsed_dec > UINT32_MAX) {
                set_error(err, err_size, doc->path, line,
                          "invalid decimal-position count");
                return -1;
            }
            decimals = (uint32_t)parsed_dec;
            has_decimals = 1;
            i++;
        }
    }
    if (i != count) {
        set_error(err, err_size, doc->path, line,
                  "unsupported field type declaration");
        return -1;
    }
    if (!has_length && type == 0) {
        return 0;
    }
    if (type == 0) {
        /* DDS numeric declarations with decimal positions and no explicit
         * code default to packed decimal; a length-only declaration is
         * character. PUB400 confirms this for ORDER.ORDATE (8,0, 5 bytes). */
        type = has_decimals ? 'P' : 'A';
    }
    if ((type == 'L' || type == 'T' || type == 'Z') && !has_length) {
        /* Derive record-buffer widths: date=10, time=8, timestamp=26.
         * PUB400 exposes temporal internal storage, not each buffer width.
         * For 11 layouts with one date and timestamp, aggregate ROW_LENGTH
         * arithmetic is (10-4)+(26-10)=22; it is not per-field proof. */
        length = type == 'L' ? 10u : type == 'T' ? 8u : 26u;
        has_length = 1;
    }
    if (!has_length || (has_decimals && decimals > length)
            || ((type == 'P' || type == 'S') && decimals > length)) {
        set_error(err, err_size, doc->path, line,
                  "field length or decimals are outside the supported range");
        return -1;
    }
    if (type == 'P' && (length + 2u) / 2u > IBMI_STORE_MAX_RECORD_LENGTH) {
        set_error(err, err_size, doc->path, line,
                  "packed field is too large");
        return -1;
    }
    field->type = (IbmiFieldType)type;
    field->length = length;
    field->decimals = decimals;
    field->has_type = 1;
    return 0;
}

static void dds_doc_free(DdsDoc *doc)
{
    if (doc != NULL) {
        free(doc->fields);
        doc->fields = NULL;
        doc->field_count = 0;
        doc->field_cap = 0;
    }
}

#define DDS_DOC_MAX_FIELDS 4096u

static int add_field(DdsDoc *doc, const char *name, const char *prefix,
                     const char *attrs, unsigned line,
                     char *err, size_t err_size)
{
    DdsField *field;
    size_t i;
    if (doc->field_count >= DDS_DOC_MAX_FIELDS) {
        set_error(err, err_size, doc->path, line,
                  "too many fields in record format");
        return -1;
    }
    if (doc->field_count >= doc->field_cap) {
        size_t new_cap = doc->field_cap == 0u ? 128u : doc->field_cap * 2u;
        DdsField *grown;
        if (new_cap > DDS_DOC_MAX_FIELDS) {
            new_cap = DDS_DOC_MAX_FIELDS;
        }
        grown = (DdsField *)realloc(doc->fields, new_cap * sizeof(DdsField));
        if (grown == NULL) {
            set_error(err, err_size, doc->path, line,
                      "out of memory parsing DDS fields");
            return -1;
        }
        doc->fields = grown;
        doc->field_cap = new_cap;
    }
    for (i = 0; i < doc->field_count; i++) {
        if (strcmp(doc->fields[i].name, name) == 0) {
            set_error(err, err_size, doc->path, line,
                      "duplicate field name in record format");
            return -1;
        }
    }
    field = &doc->fields[doc->field_count];
    memset(field, 0, sizeof(*field));
    if (copy_name(field->name, sizeof(field->name), name) != 0) {
        set_error(err, err_size, doc->path, line,
                  "field name is too long");
        return -1;
    }
    field->line = line;
    if (parse_type_prefix(prefix, field, doc, line, err, err_size) != 0
            || parse_attributes(attrs, doc, field, ATTR_FIELD,
                                line, err, err_size) != 0) {
        return -1;
    }
    doc->field_count++;
    return 0;
}

static int parse_so_literal(const char **cursor, char *val_out, size_t cap,
                            int *is_quoted_out)
{
    const char *p = *cursor;
    size_t len = 0u;
    while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\r') {
        p++;
    }
    if (*p == '\0') {
        *cursor = p;
        return 0;
    }
    if (*p == '\'') {
        p++;
        while (*p != '\0') {
            if (*p == '\'') {
                if (p[1] == '\'') {
                    if (len + 1u >= cap) return -1;
                    val_out[len++] = '\'';
                    p += 2;
                    continue;
                }
                p++;
                val_out[len] = '\0';
                *is_quoted_out = 1;
                *cursor = p;
                return 1;
            }
            if (len + 1u >= cap) return -1;
            val_out[len++] = *p++;
        }
        return -1; /* unterminated string */
    }
    /* Unquoted numeric literal: optional +/- followed by digits and optional .digits */
    {
        int has_digit = 0, has_dot = 0;
        if (*p == '+' || *p == '-') {
            if (len + 1u >= cap) return -1;
            val_out[len++] = *p++;
        }
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != ',' && *p != '\r') {
            if (isdigit((unsigned char)*p)) {
                has_digit = 1;
            } else if (*p == '.' && !has_dot) {
                has_dot = 1;
            } else {
                return -1;
            }
            if (len + 1u >= cap) return -1;
            val_out[len++] = *p++;
        }
        if (!has_digit) return -1;
        val_out[len] = '\0';
        *is_quoted_out = 0;
        *cursor = p;
        return 1;
    }
}

static int add_select_omit(DdsDoc *doc, int is_omit, int and_with_prev,
                           const char *field_name, const char *kw_text,
                           unsigned line, char *err, size_t err_size)
{
    static const struct {
        const char *name;
        IbmiStoreSoOp op;
    } comp_ops[] = {
        { "EQ", IBMI_SO_OP_EQ },
        { "NE", IBMI_SO_OP_NE },
        { "GT", IBMI_SO_OP_GT },
        { "GE", IBMI_SO_OP_GE },
        { "NL", IBMI_SO_OP_GE },
        { "LT", IBMI_SO_OP_LT },
        { "LE", IBMI_SO_OP_LE },
        { "NG", IBMI_SO_OP_LE }
    };
    DdsSelectOmit *rule;
    const char *p = kw_text;
    char kw[64], arg[1024];
    int rc;

    if (!doc->logical) {
        set_error(err, err_size, doc->path, line,
                  "Select/Omit specification is only valid in a logical file");
        return -1;
    }
    if (doc->so_count >= IBMI_STORE_MAX_SO_RULES) {
        set_error(err, err_size, doc->path, line,
                  "logical file exceeds maximum Select/Omit rule count");
        return -1;
    }
    rule = &doc->so_rules[doc->so_count];
    memset(rule, 0, sizeof(*rule));
    rule->is_omit = is_omit ? 1 : 0;
    rule->and_with_prev = and_with_prev ? 1 : 0;
    rule->line = line;

    skip_space(&p);
    rc = take_word(&p, kw, sizeof(kw));
    if (rc != 1) {
        set_error(err, err_size, doc->path, line,
                  "Select/Omit line missing COMP/VALUES/RANGE/ALL keyword");
        return -1;
    }
    upper_copy(kw, sizeof(kw), kw);
    if (strcmp(kw, "ALL") == 0) {
        if (and_with_prev) {
            set_error(err, err_size, doc->path, line,
                      "ALL cannot be used on an AND continuation line");
            return -1;
        }
        rule->op = IBMI_SO_OP_ALL;
        doc->so_count++;
        return 0;
    }
    if (field_name == NULL || field_name[0] == '\0'
            || copy_name(rule->field_name, sizeof(rule->field_name), field_name) != 0) {
        set_error(err, err_size, doc->path, line,
                  "invalid or missing field name in Select/Omit rule");
        return -1;
    }
    skip_space(&p);
    if (*p != '(' || take_parenthesized(&p, arg, sizeof(arg)) != 0) {
        set_error(err, err_size, doc->path, line,
                  "malformed parenthesized Select/Omit argument");
        return -1;
    }
    if (strcmp(kw, "COMP") == 0) {
        const char *ap = arg;
        char op_tok[16];
        size_t i;
        int found = 0, q = 0;
        if (take_word(&ap, op_tok, sizeof(op_tok)) != 1) {
            set_error(err, err_size, doc->path, line, "missing COMP operator");
            return -1;
        }
        upper_copy(op_tok, sizeof(op_tok), op_tok);
        for (i = 0u; i < sizeof(comp_ops) / sizeof(comp_ops[0]); i++) {
            if (strcmp(op_tok, comp_ops[i].name) == 0) {
                rule->op = comp_ops[i].op;
                found = 1;
                break;
            }
        }
        if (!found) {
            set_error(err, err_size, doc->path, line, "unsupported COMP operator");
            return -1;
        }
        if (parse_so_literal(&ap, rule->values[0], sizeof(rule->values[0]), &q) != 1) {
            set_error(err, err_size, doc->path, line, "invalid COMP literal value");
            return -1;
        }
        rule->is_quoted = q;
        rule->val_count = 1u;
    } else if (strcmp(kw, "VALUES") == 0) {
        const char *ap = arg;
        int first_q = -1;
        rule->op = IBMI_SO_OP_VALUES;
        while (1) {
            int q = 0;
            int lrc;
            if (rule->val_count >= IBMI_STORE_MAX_SO_VALS) {
                set_error(err, err_size, doc->path, line,
                          "VALUES exceeds maximum literal count");
                return -1;
            }
            lrc = parse_so_literal(&ap, rule->values[rule->val_count],
                                   sizeof(rule->values[0]), &q);
            if (lrc == 0) break;
            if (lrc < 0) {
                set_error(err, err_size, doc->path, line, "invalid VALUES literal");
                return -1;
            }
            if (first_q < 0) first_q = q;
            else if (first_q != q) {
                set_error(err, err_size, doc->path, line,
                          "mixed quoted/numeric literals in VALUES");
                return -1;
            }
            rule->val_count++;
        }
        if (rule->val_count == 0u) {
            set_error(err, err_size, doc->path, line, "VALUES requires at least one literal");
            return -1;
        }
        rule->is_quoted = first_q;
    } else if (strcmp(kw, "RANGE") == 0) {
        const char *ap = arg;
        int q0 = 0, q1 = 0;
        rule->op = IBMI_SO_OP_RANGE;
        if (parse_so_literal(&ap, rule->values[0], sizeof(rule->values[0]), &q0) != 1
                || parse_so_literal(&ap, rule->values[1], sizeof(rule->values[1]), &q1) != 1
                || q0 != q1) {
            set_error(err, err_size, doc->path, line,
                      "RANGE requires two matching low/high literals");
            return -1;
        }
        rule->is_quoted = q0;
        rule->val_count = 2u;
    } else {
        set_error(err, err_size, doc->path, line,
                  "unsupported Select/Omit keyword");
        return -1;
    }
    doc->so_count++;
    return 0;
}

static int add_key(DdsDoc *doc, const char *name, const char *attrs,
                   unsigned line, char *err, size_t err_size)
{
    DdsField *key;
    if (doc->key_count >= DDS_MAX_KEYS) {
        set_error(err, err_size, doc->path, line,
                  "too many key fields");
        return -1;
    }
    key = &doc->keys[doc->key_count];
    memset(key, 0, sizeof(*key));
    if (copy_name(key->name, sizeof(key->name), name) != 0) {
        set_error(err, err_size, doc->path, line,
                  "key field name is too long");
        return -1;
    }
    key->line = line;
    if (parse_attributes(attrs, doc, key, ATTR_KEY, line,
                         err, err_size) != 0) {
        return -1;
    }
    doc->key_count++;
    return 0;
}

static void strip_optional_indicator(char **line)
{
    char *p = *line;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if ((p[0] == 'A' || p[0] == 'a')
            && (p[1] == ' ' || p[1] == '\t' || p[1] == '*' || p[1] == '\0')) {
        p++;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
    }
    *line = p;
}

static int parse_doc(const char *path, const char *data, size_t data_size,
                     DdsDoc *doc, int first_record_only, char *err,
                     size_t err_size)
{
    char *copy = malloc(data_size + 1);
    char *cursor, *line_text;
    unsigned line_number = 0;
    if (copy != NULL) {
        (void)atomic_fetch_add_explicit(&dds_allocations, 1u, memory_order_relaxed);
    }
    int have_record = 0;
    int last_field = -1;
    if (copy == NULL) {
        set_error(err, err_size, path, 0, "out of memory");
        return -1;
    }
    memcpy(copy, data, data_size);
    copy[data_size] = '\0';
    memset(doc, 0, sizeof(*doc));
    if (strlen(path) >= sizeof(doc->path)) {
        free(copy);
        set_error(err, err_size, path, 0, "DDS path is too long");
        return -1;
    }
    strcpy(doc->path, path);
    object_name_from_path(path, doc->name, sizeof(doc->name));
    sha256_hex(data, data_size, doc->digest);
    cursor = copy;
    while (cursor != NULL) {
        char joined_buf[DDS_LINE_MAX * 4];
        char *trimmed, *p, name[128];
        const char *attrs_at;
        const char *rest;
        char *newline;
        size_t prefix_len;
        int word_rc;
        line_text = cursor;
        newline = strchr(cursor, '\n');
        if (newline == NULL) {
            cursor = NULL;
        } else {
            *newline = '\0';
            cursor = newline + 1;
        }
        line_number++;
        if (strlen(line_text) >= DDS_LINE_MAX) {
            set_error(err, err_size, path, line_number,
                      "DDS source line is too long");
            free(copy);
            return -1;
        }
        /* Strip cols > 80 on fixed-column DDS source lines (change dates / comments) */
        if (strlen(line_text) > 80u
                && (line_text[5] == 'A' || line_text[5] == 'a')
                && line_text[0] != 'A' && line_text[0] != 'a') {
            line_text[80] = '\0';
        }
        trimmed = line_text;
        strip_optional_indicator(&trimmed);
        while (*trimmed == ' ' || *trimmed == '\t' || *trimmed == '\r') {
            trimmed++;
        }
        if (*trimmed == '\0' || *trimmed == '*') {
            continue;
        }
        /* Join IBM i DDS trailing '-' / '+' continuation lines (e.g. multi-line TEXT/COLHDG). */
        {
            size_t jlen = strlen(trimmed);
            while (jlen > 0u && (trimmed[jlen - 1u] == ' ' || trimmed[jlen - 1u] == '\t'
                                 || trimmed[jlen - 1u] == '\r')) {
                jlen--;
            }
            if (jlen > 0u && (trimmed[jlen - 1u] == '-' || trimmed[jlen - 1u] == '+')) {
                if (jlen >= sizeof(joined_buf)) {
                    set_error(err, err_size, path, line_number, "DDS continuation line is too long");
                    free(copy);
                    return -1;
                }
                memcpy(joined_buf, trimmed, jlen);
                joined_buf[jlen] = '\0';
                while (jlen > 0u
                        && (joined_buf[jlen - 1u] == '-' || joined_buf[jlen - 1u] == '+')) {
                    char cont_ch = joined_buf[--jlen];
                    int in_quote = 0;
                    size_t qi;
                    char *nline;
                    char *nnl;
                    char *nt;
                    size_t nlen;
                    int is_col_fmt = 0;

                    for (qi = 0u; qi < jlen; qi++) {
                        if (joined_buf[qi] == '\'') in_quote = !in_quote;
                    }
                    joined_buf[jlen] = '\0';
                    /* Fetch next non-comment DDS line */
                    for (;;) {
                        char *check_p;
                        if (cursor == NULL) {
                            set_error(err, err_size, path, line_number,
                                      "DDS continuation has no next line");
                            free(copy);
                            return -1;
                        }
                        nline = cursor;
                        nnl = strchr(cursor, '\n');
                        if (nnl == NULL) {
                            cursor = NULL;
                        } else {
                            *nnl = '\0';
                            cursor = nnl + 1;
                        }
                        line_number++;
                        nlen = strlen(nline);
                        while (nlen > 0u && nline[nlen - 1u] == '\r') {
                            nline[--nlen] = '\0';
                        }
                        if (nlen > 80u) {
                            nlen = 80u;
                            nline[nlen] = '\0';
                        }
                        /* Skip interleaved A* comment lines */
                        check_p = nline;
                        if (nlen >= 7u && (nline[5] == 'A' || nline[5] == 'a' || nline[5] == ' ')
                                && nline[6] == '*') {
                            continue;
                        }
                        while (*check_p == ' ' || *check_p == '\t') check_p++;
                        if (*check_p == '*'
                                || ((check_p[0] == 'A' || check_p[0] == 'a') && check_p[1] == '*')) {
                            continue;
                        }
                        break;
                    }
                    is_col_fmt = (nlen >= 6u && (nline[5] == 'A' || nline[5] == 'a')
                                  && nline[0] != 'A' && nline[0] != 'a');
                    if (in_quote && cont_ch == '-' && is_col_fmt && nlen > 44u) {
                        /* IBM i DDS '-': inside a quoted literal, continue at col 45 (index 44) */
                        nt = nline + 44u;
                    } else {
                        nt = nline;
                        strip_optional_indicator(&nt);
                        while (*nt == ' ' || *nt == '\t') nt++;
                    }
                    nlen = strlen(nt);
                    while (nlen > 0u && (nt[nlen - 1u] == ' ' || nt[nlen - 1u] == '\t'
                                         || nt[nlen - 1u] == '\r')) {
                        nlen--;
                    }
                    /* Outside a string literal, ensure a separating space between tokens */
                    if (!in_quote && jlen > 0u && joined_buf[jlen - 1u] != ' ' && nlen > 0u) {
                        if (jlen + 1u >= sizeof(joined_buf)) {
                            set_error(err, err_size, path, line_number,
                                      "DDS continuation exceeds maximum line length");
                            free(copy);
                            return -1;
                        }
                        joined_buf[jlen++] = ' ';
                    }
                    if (jlen + nlen + 1u >= sizeof(joined_buf)) {
                        set_error(err, err_size, path, line_number,
                                  "DDS continuation exceeds maximum line length");
                        free(copy);
                        return -1;
                    }
                    memcpy(joined_buf + jlen, nt, nlen);
                    jlen += nlen;
                    joined_buf[jlen] = '\0';
                }
                trimmed = joined_buf;
            }
        }
        p = trimmed;
        word_rc = take_word((const char **)&p, name, sizeof(name));
        if (word_rc <= 0) {
            set_error(err, err_size, path, line_number,
                      "cannot read DDS source token");
            free(copy);
            return -1;
        }
        upper_copy(name, sizeof(name), name);
        rest = p;
        skip_space(&rest);
        if (strcmp(name, "UNIQUE") == 0 || strcmp(name, "REF") == 0
                || strcmp(name, "JDFTVAL") == 0) {
            if (parse_attributes(trimmed, doc, NULL, ATTR_FILE,
                                 line_number, err, err_size) != 0) {
                free(copy);
                return -1;
            }
            continue;
        }
        if (strcmp(name, "R") == 0) {
            char format[128];
            const char *record_rest = rest;
            int rc = take_word(&record_rest, format, sizeof(format));
            if (have_record && first_record_only) {
                /* A reference file may hold more than one record format;
                 * the display parser only needs the first one. */
                break;
            }
            if (rc != 1 || have_record
                    || copy_name(doc->format, sizeof(doc->format), format) != 0) {
                set_error(err, err_size, path, line_number,
                          "invalid or unsupported record format declaration");
                free(copy);
                return -1;
            }
            have_record = 1;
            doc->record_line = line_number;
            last_field = -1;
            if (parse_attributes(record_rest, doc, NULL, ATTR_RECORD,
                                 line_number, err, err_size) != 0) {
                free(copy);
                return -1;
            }
            continue;
        }
        if (have_record && doc->is_join && strcmp(name, "J") == 0) {
            IbmiStoreJoinSpec *js;
            if (doc->join_count >= IBMI_STORE_MAX_JOINS) {
                set_error(err, err_size, path, line_number, "too many J join specifications");
                free(copy);
                return -1;
            }
            js = &doc->joins[doc->join_count];
            memset(js, 0, sizeof(*js));
            js->from_file = 0u;
            js->to_file = (uint8_t)(doc->join_count + 1u < doc->join_file_count
                                    ? doc->join_count + 1u : 1u);
            doc->join_count++;
            if (parse_attributes(rest, doc, NULL, ATTR_JOIN,
                                 line_number, err, err_size) != 0) {
                free(copy);
                return -1;
            }
            last_field = -1;
            continue;
        }
        if (have_record && doc->is_join && doc->join_count > 0u
                && strchr(trimmed, '(') != NULL
                && (strncmp(name, "JOIN", 4) == 0
                    || strncmp(name, "JFLD", 4) == 0
                    || strncmp(name, "JDUPSEQ", 7) == 0)) {
            if (parse_attributes(trimmed, doc, NULL, ATTR_JOIN,
                                 line_number, err, err_size) != 0) {
                free(copy);
                return -1;
            }
            continue;
        }
        if (strcmp(name, "K") == 0) {
            char key_name[128];
            const char *key_rest = rest;
            if (!have_record || take_word(&key_rest, key_name,
                                          sizeof(key_name)) != 1
                    || add_key(doc, key_name, key_rest, line_number,
                               err, err_size) != 0) {
                if (err[0] == '\0') {
                    set_error(err, err_size, path, line_number,
                              "invalid key declaration");
                }
                free(copy);
                return -1;
            }
            last_field = -1;
            continue;
        }
        if (have_record && doc->logical
                && (strcmp(name, "S") == 0 || strcmp(name, "O") == 0)) {
            int is_omit = (name[0] == 'O') ? 1 : 0;
            char tok1[128];
            const char *so_rest = rest;
            char up1[128];
            if (take_word(&so_rest, tok1, sizeof(tok1)) != 1) {
                set_error(err, err_size, path, line_number,
                          "empty Select/Omit specification");
                free(copy);
                return -1;
            }
            upper_copy(up1, sizeof(up1), tok1);
            if (strcmp(up1, "ALL") == 0) {
                if (add_select_omit(doc, is_omit, 0, NULL, rest,
                                    line_number, err, err_size) != 0) {
                    free(copy);
                    return -1;
                }
            } else {
                if (add_select_omit(doc, is_omit, 0, tok1, so_rest,
                                    line_number, err, err_size) != 0) {
                    free(copy);
                    return -1;
                }
            }
            last_field = -1;
            continue;
        }
        if (have_record && doc->logical && doc->so_count > 0u) {
            /* Blank col-17 continuation after S/O is ANDed with previous rule. */
            const char *so_rest = rest;
            char kw_peek[64];
            if (take_word(&so_rest, kw_peek, sizeof(kw_peek)) == 1) {
                upper_copy(kw_peek, sizeof(kw_peek), kw_peek);
                if (strcmp(kw_peek, "COMP") == 0
                        || strcmp(kw_peek, "VALUES") == 0
                        || strcmp(kw_peek, "RANGE") == 0) {
                    int prev_omit = doc->so_rules[doc->so_count - 1u].is_omit;
                    if (add_select_omit(doc, prev_omit, 1, name, rest,
                                        line_number, err, err_size) != 0) {
                        free(copy);
                        return -1;
                    }
                    last_field = -1;
                    continue;
                }
            }
        }
        if ((strchr(trimmed, '(') != NULL
                && (strncmp(name, "TEXT", 4) == 0
                    || strncmp(name, "PFILE", 5) == 0
                    || strncmp(name, "JFILE", 5) == 0
                    || strncmp(name, "FORMAT", 6) == 0
                    || strncmp(name, "COLHDG", 6) == 0
                    || strncmp(name, "EDTCDE", 6) == 0
                    || strncmp(name, "EDTWRD", 6) == 0
                    || strncmp(name, "DFT", 3) == 0
                    || strncmp(name, "REFFLD", 6) == 0
                    || strncmp(name, "RENAME", 6) == 0
                    || strncmp(name, "JREF", 4) == 0
                    || strncmp(name, "TIMFMT", 6) == 0
                    || strncmp(name, "DATFMT", 6) == 0
                    || strncmp(name, "TIMSEP", 6) == 0
                    || strncmp(name, "DATSEP", 6) == 0
                    || strncmp(name, "VARLEN", 6) == 0
                    || strncmp(name, "CCSID", 5) == 0
                    || strncmp(name, "VALUES", 6) == 0
                    || strncmp(name, "COMP", 4) == 0
                    || strncmp(name, "RANGE", 5) == 0
                    || strncmp(name, "CHECK", 5) == 0
                    || strncmp(name, "ALIAS", 5) == 0))
                || strcmp(name, "ALWNULL") == 0) {
            if (last_field < 0) {
                if (have_record
                        && (strncmp(name, "TEXT", 4) == 0
                            || strncmp(name, "PFILE", 5) == 0
                            || strncmp(name, "JFILE", 5) == 0
                            || strncmp(name, "FORMAT", 6) == 0)) {
                    if (parse_attributes(trimmed, doc, NULL, ATTR_RECORD,
                                         line_number, err, err_size) != 0) {
                        free(copy);
                        return -1;
                    }
                    continue;
                }
                set_error(err, err_size, path, line_number,
                          "field keyword continuation has no preceding field");
                free(copy);
                return -1;
            }
            if (parse_attributes(trimmed, doc, &doc->fields[last_field],
                                 ATTR_FIELD, line_number, err,
                                 err_size) != 0) {
                free(copy);
                return -1;
            }
            continue;
        }
        if (!have_record) {
            set_error(err, err_size, path, line_number,
                      "field declaration appears before a record format");
            free(copy);
            return -1;
        }
        attrs_at = find_attr_start(rest);
        prefix_len = attrs_at == NULL ? strlen(rest)
                                      : (size_t)(attrs_at - rest);
        if (attrs_at == NULL) {
            attrs_at = rest + strlen(rest);
        }
        {
            char prefix[256];
            size_t to_copy = prefix_len < sizeof(prefix) - 1
                           ? prefix_len : sizeof(prefix) - 1;
            memcpy(prefix, rest, to_copy);
            prefix[to_copy] = '\0';
            if (to_copy != prefix_len
                    || add_field(doc, name, prefix, attrs_at, line_number,
                                 err, err_size) != 0) {
                if (to_copy != prefix_len) {
                    set_error(err, err_size, path, line_number,
                              "field declaration is too long");
                }
                free(copy);
                return -1;
            }
            last_field = (int)doc->field_count - 1;
        }
    }
    free(copy);
    if (!have_record) {
        set_error(err, err_size, path, 0, "no record format declaration");
        return -1;
    }
    if (doc->logical && doc->key_count == 0 && doc->so_count == 0
            && doc->field_count == 0) {
        set_error(err, err_size, path, doc->record_line,
                  "logical file has no key fields");
        return -1;
    }
    if (doc->is_join && (doc->join_count == 0 || doc->field_count == 0)) {
        set_error(err, err_size, path, doc->record_line,
                  "join logical file requires J join specs and projected fields");
        return -1;
    }
    return 0;
}

static int ref_name_matches(const char *candidate, const char *wanted)
{
    size_t wl;
    if (strcmp(candidate, wanted) == 0) return 1;
    wl = strlen(wanted);
    if (wl > 0u && strncmp(candidate, wanted, wl) == 0 && candidate[wl] == '-') {
        return 1;
    }
    return 0;
}

static int find_reference(const char *wanted, const char *current_path,
                          const char *const *ref_paths, size_t ref_count,
                          char *out, size_t out_size)
{
    size_t i;
    char name[IBMI_STORE_MAX_NAME];
    object_name_from_path(current_path, name, sizeof(name));
    if (ref_name_matches(name, wanted)) {
        if (strlen(current_path) >= out_size) {
            return -1;
        }
        strcpy(out, current_path);
        return 0;
    }
    for (i = 0; i < ref_count; i++) {
        object_name_from_path(ref_paths[i], name, sizeof(name));
        if (ref_name_matches(name, wanted)) {
            if (strlen(ref_paths[i]) >= out_size) {
                return -1;
            }
            strcpy(out, ref_paths[i]);
            return 0;
        }
    }
    return -1;
}

static int dds_parse_ref_fields(const char *path, const char *const *ref_paths,
                                size_t ref_count, unsigned depth,
                                int first_record_only,
                                IbmiStoreField **fields_out,
                                size_t *count_out,
                                char *err, size_t err_size)
{
    char *data = NULL;
    size_t data_size = 0;
    DdsDoc doc;
    IbmiStoreField *parent_fields = NULL;
    size_t parent_count = 0;
    IbmiStoreField *res = NULL;
    const char *const_refs[IBMI_STORE_MAX_REFS];
    size_t nrefs = 0, i, j;
    char parent_path[4096];

    *fields_out = NULL;
    *count_out = 0;
    if (depth > 8) {
        set_error(err, err_size, path, 0, "reference depth exceeds 8 files");
        return -1;
    }
    if (read_source(path, &data, &data_size, err, err_size) != 0) {
        return -1;
    }
    memset(&doc, 0, sizeof(doc));
    if (parse_doc(path, data, data_size, &doc, first_record_only,
                  err, err_size) != 0) {
        free(data);
        dds_doc_free(&doc);
        return -1;
    }
    free(data);
    if (doc.ref_file[0] != '\0') {
        if (find_reference(doc.ref_file, path, ref_paths, ref_count,
                           parent_path, sizeof(parent_path)) != 0) {
            set_error(err, err_size, path, 1,
                      "REF DDS source was not supplied with --ref");
            dds_doc_free(&doc);
            return -1;
        }
        for (i = 0; i < ref_count && nrefs < IBMI_STORE_MAX_REFS; i++) {
            const_refs[nrefs++] = ref_paths[i];
        }
        if (nrefs < IBMI_STORE_MAX_REFS) {
            const_refs[nrefs++] = path;
        }
        if (dds_parse_ref_fields(parent_path, const_refs, nrefs, depth + 1,
                                 first_record_only, &parent_fields,
                                 &parent_count, err, err_size) != 0) {
            dds_doc_free(&doc);
            return -1;
        }
    }
    if (doc.field_count > 0u) {
        res = (IbmiStoreField *)calloc(doc.field_count, sizeof(IbmiStoreField));
        if (res == NULL) {
            free(parent_fields);
            dds_doc_free(&doc);
            set_error(err, err_size, path, 0, "out of memory parsing REF fields");
            return -1;
        }
        for (i = 0; i < doc.field_count; i++) {
            DdsField *src = &doc.fields[i];
            IbmiStoreField *dst = &res[i];
            const char *ref_name = src->reference[0] != '\0'
                                 ? src->reference
                                 : src->is_reference ? src->name : NULL;
            strcpy(dst->name, src->name);
            dst->line = src->line;
            if (ref_name != NULL) {
                const IbmiStoreField *found = NULL;
                for (j = 0; j < parent_count; j++) {
                    if (strcmp(parent_fields[j].name, ref_name) == 0) {
                        found = &parent_fields[j];
                        break;
                    }
                }
                if (found == NULL) {
                    free(res);
                    free(parent_fields);
                    dds_doc_free(&doc);
                    set_error(err, err_size, path, src->line,
                              "REFFLD name is absent from referenced DDS");
                    return -1;
                }
                dst->type = found->type;
                dst->digits = found->digits;
                dst->decimals = found->decimals;
                dst->length = found->length;
                if (found->has_dft) {
                    dst->has_dft = 1u;
                    snprintf(dst->dft_value, sizeof(dst->dft_value), "%s", found->dft_value);
                }
                strcpy(dst->reference, ref_name);
            } else if (src->has_type) {
                dst->type = src->type;
                dst->decimals = src->decimals;
                dst->length = src->length;
                dst->digits = (src->type == IBMI_FIELD_PACKED
                               || src->type == IBMI_FIELD_ZONED)
                            ? src->length : 0;
            } else {
                free(res);
                free(parent_fields);
                dds_doc_free(&doc);
                set_error(err, err_size, path, src->line,
                          "field has no type or resolvable REFFLD");
                return -1;
            }
            if (src->has_dft) {
                dst->has_dft = 1u;
                snprintf(dst->dft_value, sizeof(dst->dft_value), "%s", src->dft_value);
            }
            if (dst->type == IBMI_FIELD_PACKED) {
                dst->length = (dst->digits + 2u) / 2u;
            }
        }
    }
    free(parent_fields);
    *fields_out = res;
    *count_out = doc.field_count;
    dds_doc_free(&doc);
    return 0;
}

static int parse_resolved(const char *path, const char *const *ref_paths,
                          size_t ref_count, unsigned depth,
                          int first_record_only, IbmiStoreLayout *out,
                          char *err, size_t err_size);

static int parse_resolved_inner(const char *path, const char *const *ref_paths,
                                size_t ref_count, unsigned depth,
                                int first_record_only, IbmiStoreLayout *out,
                                DdsField **doc_fields_out,
                                char *err, size_t err_size)
{
    char *data = NULL;
    size_t data_size = 0;
    DdsDoc doc;
    const char *const_refs[IBMI_STORE_MAX_REFS];
    size_t nrefs = 0, i, j;
    char parent_path[4096];
    memset(&doc, 0, sizeof(doc));
    if (depth > 8) {
        set_error(err, err_size, path, 0, "reference depth exceeds 8 files");
        return -1;
    }
    if (read_source(path, &data, &data_size, err, err_size) != 0) {
        return -1;
    }
    if (parse_doc(path, data, data_size, &doc, first_record_only,
                  err, err_size) != 0) {
        free(data);
        *doc_fields_out = doc.fields;
        return -1;
    }
    free(data);
    *doc_fields_out = doc.fields;
    if (doc.field_count > IBMI_STORE_MAX_FIELDS) {
        set_error(err, err_size, path, doc.record_line,
                  "too many fields in record format");
        return -1;
    }
    if (doc.logical && doc.is_join) {
        IbmiStoreLayout *jparents = (IbmiStoreLayout *)calloc(
            doc.join_file_count, sizeof(IbmiStoreLayout));
        size_t jf;
        if (jparents == NULL) {
            set_error(err, err_size, path, doc.record_line, "out of memory parsing JFILE");
            return -1;
        }
        (void)atomic_fetch_add_explicit(&dds_allocations, 1u, memory_order_relaxed);
        for (i = 0; i < ref_count && nrefs < IBMI_STORE_MAX_REFS; i++) {
            const_refs[nrefs++] = ref_paths[i];
        }
        if (nrefs < IBMI_STORE_MAX_REFS) {
            const_refs[nrefs++] = path;
        }
        for (jf = 0u; jf < doc.join_file_count; jf++) {
            if (find_reference(doc.join_files[jf], path, ref_paths, ref_count,
                               parent_path, sizeof(parent_path)) != 0) {
                set_error(err, err_size, path, doc.record_line,
                          "JFILE DDS source was not supplied with --ref");
                free(jparents);
                return -1;
            }
            if (parse_resolved(parent_path, const_refs, nrefs, depth + 1,
                               first_record_only, &jparents[jf], err,
                               err_size) != 0) {
                free(jparents);
                return -1;
            }
        }
        /* Validate every JFLD against its from_file and to_file layouts */
        for (i = 0u; i < doc.join_count; i++) {
            const IbmiStoreJoinSpec *js = &doc.joins[i];
            size_t k;
            if (js->from_file >= doc.join_file_count
                    || js->to_file >= doc.join_file_count
                    || js->jfld_count == 0u) {
                set_error(err, err_size, path, doc.record_line,
                          "join specification is missing valid JFLD/JOIN targets");
                free(jparents);
                return -1;
            }
            for (k = 0u; k < js->jfld_count; k++) {
                int ok_from = 0, ok_to = 0;
                for (j = 0u; j < jparents[js->from_file].field_count; j++) {
                    if (strcmp(jparents[js->from_file].fields[j].name, js->jfld_from[k]) == 0) {
                        ok_from = 1;
                        break;
                    }
                }
                for (j = 0u; j < jparents[js->to_file].field_count; j++) {
                    if (strcmp(jparents[js->to_file].fields[j].name, js->jfld_to[k]) == 0) {
                        ok_to = 1;
                        break;
                    }
                }
                if (!ok_from || !ok_to) {
                    set_error(err, err_size, path, doc.record_line,
                              "JFLD references a field absent from JFILE backing PF");
                    free(jparents);
                    return -1;
                }
            }
        }
        memset(out, 0, sizeof(*out));
        strcpy(out->name, doc.name);
        strcpy(out->format, doc.format);
        strcpy(out->physical_file, doc.physical_file);
        strcpy(out->dds_sha256, doc.digest);
        out->logical = 1;
        out->unique = doc.unique;
        out->is_join = 1;
        out->jdftval = doc.jdftval;
        out->join_file_count = doc.join_file_count;
        memcpy(out->join_files, doc.join_files, sizeof(out->join_files));
        out->join_count = doc.join_count;
        memcpy(out->joins, doc.joins, sizeof(out->joins));
        for (i = 0u; i < doc.field_count; i++) {
            const DdsField *df = &doc.fields[i];
            const char *lookup = df->source_name[0] != '\0' ? df->source_name : df->name;
            const IbmiStoreField *found = NULL;
            uint8_t matched_jref = 0u;
            if (df->has_jref) {
                matched_jref = df->jref_index;
                for (j = 0u; j < jparents[matched_jref].field_count; j++) {
                    if (strcmp(jparents[matched_jref].fields[j].name, lookup) == 0) {
                        found = &jparents[matched_jref].fields[j];
                        break;
                    }
                }
            } else {
                for (jf = 0u; jf < doc.join_file_count && found == NULL; jf++) {
                    for (j = 0u; j < jparents[jf].field_count; j++) {
                        if (strcmp(jparents[jf].fields[j].name, lookup) == 0) {
                            found = &jparents[jf].fields[j];
                            matched_jref = (uint8_t)jf;
                            break;
                        }
                    }
                }
            }
            if (found == NULL) {
                set_error(err, err_size, path, df->line,
                          "join logical file field not found in JFILE backing PFs");
                free(jparents);
                return -1;
            }
            out->fields[i] = *found;
            strcpy(out->fields[i].name, df->name);
            strcpy(out->fields[i].source_name, df->source_name);
            out->fields[i].jref_index = matched_jref;
            out->fields[i].line = df->line;
            out->fields[i].offset = out->record_length;
            out->record_length += out->fields[i].length;
        }
        out->field_count = doc.field_count;
        free(jparents);
    } else if (doc.logical) {
        if (find_reference(doc.physical_file, path, ref_paths, ref_count,
                           parent_path, sizeof(parent_path)) != 0) {
            set_error(err, err_size, path, doc.record_line,
                      "PFILE DDS source was not supplied with --ref");
            return -1;
        }
        for (i = 0; i < ref_count && nrefs < IBMI_STORE_MAX_REFS; i++) {
            const_refs[nrefs++] = ref_paths[i];
        }
        if (nrefs < IBMI_STORE_MAX_REFS) {
            const_refs[nrefs++] = path;
        }
        {
            IbmiStoreLayout *parent = (IbmiStoreLayout *)calloc(1u, sizeof(*parent));
            if (parent == NULL) {
                set_error(err, err_size, path, doc.record_line, "out of memory parsing PFILE");
                return -1;
            }
            if (parse_resolved(parent_path, const_refs, nrefs, depth + 1,
                               first_record_only, parent, err,
                               err_size) != 0) {
                free(parent);
                return -1;
            }
            memset(out, 0, sizeof(*out));
            strcpy(out->name, doc.name);
            strcpy(out->format, doc.format);
            strcpy(out->physical_file, doc.physical_file);
            strcpy(out->dds_sha256, doc.digest);
            out->logical = 1;
            out->unique = doc.unique;
            if (doc.field_count == 0u) {
                out->record_length = parent->record_length;
                out->field_count = parent->field_count;
                memcpy(out->fields, parent->fields,
                       parent->field_count * sizeof(parent->fields[0]));
            } else {
                /* Explicit LF subset field projection and/or RENAME(pf_field) */
                for (i = 0u; i < doc.field_count; i++) {
                    const DdsField *df = &doc.fields[i];
                    const char *lookup = df->source_name[0] != '\0' ? df->source_name : df->name;
                    const IbmiStoreField *found = NULL;
                    for (j = 0u; j < parent->field_count; j++) {
                        if (strcmp(parent->fields[j].name, lookup) == 0) {
                            found = &parent->fields[j];
                            break;
                        }
                    }
                    if (found == NULL) {
                        set_error(err, err_size, path, df->line,
                                  "logical file field not found in PFILE");
                        free(parent);
                        return -1;
                    }
                    out->fields[i] = *found;
                    strcpy(out->fields[i].name, df->name);
                    strcpy(out->fields[i].source_name, df->source_name);
                    out->fields[i].line = df->line;
                    out->fields[i].offset = out->record_length;
                    out->record_length += out->fields[i].length;
                }
                out->field_count = doc.field_count;
            }
            free(parent);
        }
    } else {
        IbmiStoreField *ref_fields = NULL;
        size_t ref_field_count = 0;
        int have_ref = doc.ref_file[0] != '\0';
        if (have_ref) {
            if (find_reference(doc.ref_file, path, ref_paths, ref_count,
                               parent_path, sizeof(parent_path)) != 0) {
                set_error(err, err_size, path, 1,
                          "REF DDS source was not supplied with --ref");
                return -1;
            }
            for (i = 0; i < ref_count && nrefs < IBMI_STORE_MAX_REFS; i++) {
                const_refs[nrefs++] = ref_paths[i];
            }
            if (nrefs < IBMI_STORE_MAX_REFS) {
                const_refs[nrefs++] = path;
            }
            if (dds_parse_ref_fields(parent_path, const_refs, nrefs, depth + 1,
                                     first_record_only, &ref_fields,
                                     &ref_field_count, err, err_size) != 0) {
                return -1;
            }
        }
        memset(out, 0, sizeof(*out));
        strcpy(out->name, doc.name);
        strcpy(out->format, doc.format);
        strcpy(out->dds_sha256, doc.digest);
        out->unique = doc.unique;
        for (i = 0; i < doc.field_count; i++) {
            DdsField *src = &doc.fields[i];
            IbmiStoreField *dst = &out->fields[i];
            const char *ref_name = src->reference[0] != '\0'
                                 ? src->reference
                                 : src->is_reference ? src->name : NULL;
            memset(dst, 0, sizeof(*dst));
            strcpy(dst->name, src->name);
            dst->line = src->line;
            if (ref_name != NULL) {
                const IbmiStoreField *found = NULL;
                if (!have_ref) {
                    set_error(err, err_size, path, src->line,
                              "referenced field has no file REF");
                    free(ref_fields);
                    return -1;
                }
                for (j = 0; j < ref_field_count; j++) {
                    if (strcmp(ref_fields[j].name, ref_name) == 0) {
                        found = &ref_fields[j];
                        break;
                    }
                }
                if (found == NULL) {
                    set_error(err, err_size, path, src->line,
                              "REFFLD name is absent from referenced DDS");
                    free(ref_fields);
                    return -1;
                }
                dst->type = found->type;
                dst->digits = found->digits;
                dst->decimals = found->decimals;
                dst->length = found->length;
                if (found->has_dft) {
                    dst->has_dft = 1u;
                    snprintf(dst->dft_value, sizeof(dst->dft_value), "%s", found->dft_value);
                }
                strcpy(dst->reference, ref_name);
                if (src->has_type
                        && (src->type != found->type
                            || src->length != found->length
                            || src->decimals != found->decimals)) {
                    set_error(err, err_size, path, src->line,
                              "referenced field override is unsupported");
                    free(ref_fields);
                    return -1;
                }
            } else if (src->has_type) {
                dst->type = src->type;
                dst->decimals = src->decimals;
                dst->length = src->length;
                dst->digits = (src->type == IBMI_FIELD_PACKED
                               || src->type == IBMI_FIELD_ZONED)
                            ? src->length : 0;
            } else {
                set_error(err, err_size, path, src->line,
                          "field has no type or resolvable REFFLD");
                free(ref_fields);
                return -1;
            }
            if (src->has_dft) {
                dst->has_dft = 1u;
                snprintf(dst->dft_value, sizeof(dst->dft_value), "%s", src->dft_value);
            }
            if (dst->type == IBMI_FIELD_PACKED) {
                dst->length = (dst->digits + 2u) / 2u;
            }
            if (dst->length == 0
                    || out->record_length > IBMI_STORE_MAX_RECORD_LENGTH
                    - dst->length) {
                set_error(err, err_size, path, src->line,
                          "record length exceeds supported limit");
                free(ref_fields);
                return -1;
            }
            dst->offset = out->record_length;
            out->record_length += dst->length;
        }
        free(ref_fields);
        out->field_count = doc.field_count;
    }
    if (doc.logical) {
        /* A logical file inherits the physical field layout but names its
         * access path and key list. */
        out->key_count = doc.key_count;
        for (i = 0; i < doc.key_count; i++) {
            size_t field_index;
            for (field_index = 0; field_index < out->field_count;
                 field_index++) {
                if (strcmp(out->fields[field_index].name,
                           doc.keys[i].name) == 0) {
                    break;
                }
            }
            if (field_index == out->field_count) {
                set_error(err, err_size, path, doc.keys[i].line,
                          "key field is absent from PFILE layout");
                return -1;
            }
            out->keys[i].field_index = (uint16_t)field_index;
            out->keys[i].descending = doc.keys[i].descending;
        }
        out->so_count = doc.so_count;
        for (i = 0; i < doc.so_count; i++) {
            IbmiStoreSelectOmit *dst = &out->so_rules[i];
            const DdsSelectOmit *src = &doc.so_rules[i];
            memset(dst, 0, sizeof(*dst));
            dst->is_omit = src->is_omit;
            dst->and_with_prev = src->and_with_prev;
            dst->op = src->op;
            dst->is_quoted = src->is_quoted;
            dst->val_count = src->val_count;
            memcpy(dst->values, src->values, sizeof(dst->values));
            if (src->op != IBMI_SO_OP_ALL) {
                size_t field_index;
                for (field_index = 0; field_index < out->field_count;
                     field_index++) {
                    if (strcmp(out->fields[field_index].name,
                               src->field_name) == 0) {
                        break;
                    }
                }
                if (field_index == out->field_count) {
                    set_error(err, err_size, path, src->line,
                              "Select/Omit field is absent from PFILE layout");
                    return -1;
                }
                dst->field_index = (uint16_t)field_index;
            }
        }
    } else {
        out->key_count = doc.key_count;
        for (i = 0; i < doc.key_count; i++) {
            size_t field_index;
            for (field_index = 0; field_index < out->field_count;
                 field_index++) {
                if (strcmp(out->fields[field_index].name,
                           doc.keys[i].name) == 0) {
                    break;
                }
            }
            if (field_index == out->field_count) {
                set_error(err, err_size, path, doc.keys[i].line,
                          "key field is absent from record format");
                return -1;
            }
            out->keys[i].field_index = (uint16_t)field_index;
            out->keys[i].descending = doc.keys[i].descending;
        }
    }
    return 0;
}

static int parse_resolved(const char *path, const char *const *ref_paths,
                          size_t ref_count, unsigned depth,
                          int first_record_only, IbmiStoreLayout *out,
                          char *err, size_t err_size)
{
    DdsField *doc_fields = NULL;
    int rc = parse_resolved_inner(path, ref_paths, ref_count, depth,
                                  first_record_only, out, &doc_fields,
                                  err, err_size);
    free(doc_fields);
    return rc;
}

int ibmi_dds_parse(const char *dds_path, const char *const *ref_paths,
                   size_t ref_count, IbmiStoreLayout *out,
                   char *err, size_t err_size)
{
    if (dds_path == NULL || out == NULL || ref_count > IBMI_STORE_MAX_REFS
            || (ref_count != 0 && ref_paths == NULL)) {
        if (err_size != 0) {
            (void)snprintf(err, err_size, "invalid DDS parser arguments");
        }
        return -1;
    }
    if (err_size != 0) {
        err[0] = '\0';
    }
    return parse_resolved(dds_path, ref_paths, ref_count, 0, 0,
                          out, err, err_size);
}

/* Parse only the first record format of a PF/LF source.  Reference files
 * such as functionsVAT/vatdef.pf.dds hold more than one format; the DSPF
 * resolver only needs the first. */
int ibmi_dds_parse_first(const char *dds_path, const char *const *ref_paths,
                         size_t ref_count, IbmiStoreLayout *out,
                         char *err, size_t err_size)
{
    if (dds_path == NULL || out == NULL || ref_count > IBMI_STORE_MAX_REFS
            || (ref_count != 0 && ref_paths == NULL)) {
        if (err_size != 0) {
            (void)snprintf(err, err_size, "invalid DDS parser arguments");
        }
        return -1;
    }
    if (err_size != 0) {
        err[0] = '\0';
    }
    return parse_resolved(dds_path, ref_paths, ref_count, 0, 1,
                          out, err, err_size);
}

/* --------------------------------------------------------------------- */
/* DSPF DDS                                                              */
/*                                                                       */
/* A display file is data: every record format publishes its fields in    */
/* DDS declaration order with the byte offset each field has in the RPG   */
/* record-format buffer.  The parser shares this file's lexer, source     */
/* reader, name handling and PF/LF reference resolver.                    */

typedef enum {
    IBMI_DSP_SCOPE_FILE = 1u,
    IBMI_DSP_SCOPE_RECORD = 2u,
    IBMI_DSP_SCOPE_ENTRY = 4u
} DspScope;

typedef enum {
    DSP_KW_DSPSIZ,
    DSP_KW_INDARA,
    DSP_KW_REF,
    DSP_KW_CA,
    DSP_KW_CF,
    DSP_KW_SFL,
    DSP_KW_SFLCTL,
    DSP_KW_SFLSIZ,
    DSP_KW_SFLPAG,
    DSP_KW_SFLDSP,
    DSP_KW_SFLDSPCTL,
    DSP_KW_SFLCLR,
    DSP_KW_SFLEND,
    DSP_KW_SFLNXTCHG,
    DSP_KW_SFLRCDNBR,
    DSP_KW_OVERLAY,
    DSP_KW_DSPATR,
    DSP_KW_REFFLD,
    DSP_KW_DATFMT,
    DSP_KW_SFLMSG,
    DSP_KW_SFLDROP,
    DSP_KW_PAGEDOWN,
    DSP_KW_PAGEUP,
    DSP_KW_CHANGE,
    DSP_KW_CHECK,
    DSP_KW_ERRMSG,
    DSP_KW_ERRMSGID,
    DSP_KW_EDTCDE,
    DSP_KW_EDTWRD,
    DSP_KW_COLOR,
    DSP_KW_TEXT,
    DSP_KW_MAPVAL,
    DSP_KW_WINDOW,
    DSP_KW_WDWBORDER,
    DSP_KW_KEEP,
    DSP_KW_ASSUME,
    DSP_KW_PUTOVR,
    DSP_KW_PRINT,
    DSP_KW_ERRSFL,
    DSP_KW_MSGLOC,
    DSP_KW_SNGCHCFLD,
    DSP_KW_CHOICE,
    DSP_KW_CHCCTL,
    DSP_KW_CHCUNAVAIL,
    DSP_KW_IGNORED
} DspKeywordKind;

typedef struct {
    const char *name;
    DspKeywordKind kind;
    unsigned scope;
} DspKeywordSpec;

/* One data table decides which keywords change the buffer or the I/O and
 * which are recorded as display-only.  A keyword absent from this table is
 * a named parse error. */
static const DspKeywordSpec dsp_keyword_specs[] = {
    { "DSPSIZ", DSP_KW_DSPSIZ, IBMI_DSP_SCOPE_FILE },
    { "INDARA", DSP_KW_INDARA, IBMI_DSP_SCOPE_FILE },
    { "REF", DSP_KW_REF, IBMI_DSP_SCOPE_FILE },
    { "CA", DSP_KW_CA, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "CF", DSP_KW_CF, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "SFL", DSP_KW_SFL, IBMI_DSP_SCOPE_RECORD },
    { "SFLCTL", DSP_KW_SFLCTL, IBMI_DSP_SCOPE_RECORD },
    { "SFLSIZ", DSP_KW_SFLSIZ, IBMI_DSP_SCOPE_RECORD },
    { "SFLPAG", DSP_KW_SFLPAG, IBMI_DSP_SCOPE_RECORD },
    { "SFLDSP", DSP_KW_SFLDSP, IBMI_DSP_SCOPE_RECORD },
    { "SFLDSPCTL", DSP_KW_SFLDSPCTL, IBMI_DSP_SCOPE_RECORD },
    { "SFLCLR", DSP_KW_SFLCLR, IBMI_DSP_SCOPE_RECORD },
    { "SFLEND", DSP_KW_SFLEND, IBMI_DSP_SCOPE_RECORD },
    { "SFLNXTCHG", DSP_KW_SFLNXTCHG, IBMI_DSP_SCOPE_RECORD },
    { "SFLRCDNBR", DSP_KW_SFLRCDNBR, IBMI_DSP_SCOPE_ENTRY },
    { "OVERLAY", DSP_KW_OVERLAY, IBMI_DSP_SCOPE_RECORD },
    { "DSPATR", DSP_KW_DSPATR, IBMI_DSP_SCOPE_ENTRY },
    { "REFFLD", DSP_KW_REFFLD, IBMI_DSP_SCOPE_ENTRY },
    { "DATFMT", DSP_KW_DATFMT, IBMI_DSP_SCOPE_ENTRY },
    { "SFLMSG", DSP_KW_SFLMSG, IBMI_DSP_SCOPE_RECORD },
    { "SFLDROP", DSP_KW_SFLDROP, IBMI_DSP_SCOPE_RECORD },
    { "PAGEDOWN", DSP_KW_PAGEDOWN, IBMI_DSP_SCOPE_RECORD },
    { "ROLLUP", DSP_KW_PAGEDOWN, IBMI_DSP_SCOPE_RECORD },
    { "PAGEUP", DSP_KW_PAGEUP, IBMI_DSP_SCOPE_RECORD },
    { "ROLLDOWN", DSP_KW_PAGEUP, IBMI_DSP_SCOPE_RECORD },
    { "CHANGE", DSP_KW_CHANGE, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "CHECK", DSP_KW_CHECK, IBMI_DSP_SCOPE_ENTRY },
    { "ERRMSG", DSP_KW_ERRMSG, IBMI_DSP_SCOPE_ENTRY },
    { "ERRMSGID", DSP_KW_ERRMSGID, IBMI_DSP_SCOPE_ENTRY },
    { "EDTCDE", DSP_KW_EDTCDE, IBMI_DSP_SCOPE_ENTRY },
    { "EDTWRD", DSP_KW_EDTWRD, IBMI_DSP_SCOPE_ENTRY },
    { "COLOR", DSP_KW_COLOR, IBMI_DSP_SCOPE_ENTRY },
    { "TEXT", DSP_KW_TEXT, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "MAPVAL", DSP_KW_MAPVAL, IBMI_DSP_SCOPE_ENTRY },
    { "WINDOW", DSP_KW_WINDOW, IBMI_DSP_SCOPE_RECORD },
    { "WDWBORDER", DSP_KW_WDWBORDER, IBMI_DSP_SCOPE_RECORD },
    { "KEEP", DSP_KW_KEEP, IBMI_DSP_SCOPE_RECORD },
    { "ASSUME", DSP_KW_ASSUME, IBMI_DSP_SCOPE_RECORD },
    { "PUTOVR", DSP_KW_PUTOVR, IBMI_DSP_SCOPE_RECORD },
    { "PRINT", DSP_KW_PRINT, IBMI_DSP_SCOPE_FILE },
    { "ERRSFL", DSP_KW_ERRSFL, IBMI_DSP_SCOPE_FILE },
    { "MSGLOC", DSP_KW_MSGLOC, IBMI_DSP_SCOPE_FILE },
    { "SNGCHCFLD", DSP_KW_SNGCHCFLD, IBMI_DSP_SCOPE_ENTRY },
    { "CHOICE", DSP_KW_CHOICE, IBMI_DSP_SCOPE_ENTRY },
    { "CHCCTL", DSP_KW_CHCCTL, IBMI_DSP_SCOPE_ENTRY },
    { "CHCUNAVAIL", DSP_KW_CHCUNAVAIL, IBMI_DSP_SCOPE_ENTRY },
    /* Display/validation keywords that do not alter buffer layout */
    { "VALUES", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "COMP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "RANGE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "RTNCSRLOC", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_FILE },
    { "CSRLOC", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLCSRRRN", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLFOLD", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLMODE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLROLVAL", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "SFLENTER", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLRNA", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLINZ", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLMSGID", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLMLTCHC", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLSNGCHC", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLMSGRCD", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLMSGKEY", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "SFLPGMQ", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "WDWBORDER", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "PAGEDOWN", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "PAGEUP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "KEEP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "ERRMSG", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "ERRMSGID", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "MSGID", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "CHECK", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "VALUE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "CHANGE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "SFLRCDNBR", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "SFLDROP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SFLPAG", DSP_KW_SFLPAG, IBMI_DSP_SCOPE_RECORD },
    { "DFT", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "DFTVAL", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "ALIAS", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "INDTXT", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "USRDSPMGT", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE },
    { "USRRSTDSP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "RMVWDW", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "WDWTITLE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "SLNO", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "CLRL", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "ERASE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "PUTRETAIN", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "PROTECT", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "UNLOCK", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "FRCDTA", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "LOCK", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "PROTECT", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "BLINK", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "ALARM", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "RTNDTA", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "PUTRETAIN", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "FRCDTA", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "OVRDTA", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "OVRATR", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "CHGINPDFT", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "ENTFLDATR", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "HLPTITLE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "HLPPNLGRP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "HLPSCHIDX", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "HLPARA", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "HLPAREA", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "HLPCLR", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "HLPRTN", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "HLPALR", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "HLPBDY", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "HLPCMDKEY", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "HLPEXCLD", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "HLPFULL", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "HLPID", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "HLPRCD", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY },
    { "HLPSEQ", DSP_KW_IGNORED, IBMI_DSP_SCOPE_RECORD },
    { "HELP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "ALTHELP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE },
    { "VLDCMDKEY", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "HOME", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "CLEAR", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "DUP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "MOUBTN", DSP_KW_IGNORED, IBMI_DSP_SCOPE_FILE | IBMI_DSP_SCOPE_RECORD },
    { "SYSNAME", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "USER", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "DATE", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "TIME", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "PAGNBR", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "TIMFMT", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "DATSEP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "TIMSEP", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "MSGCON", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY },
    { "MSGID", DSP_KW_IGNORED, IBMI_DSP_SCOPE_ENTRY }
};

static const DspKeywordSpec *dsp_find_keyword(const char *name,
                                             size_t *spec_index)
{
    size_t i;
    for (i = 0; i < sizeof(dsp_keyword_specs) / sizeof(dsp_keyword_specs[0]);
         i++) {
        if (strcmp(dsp_keyword_specs[i].name, name) == 0) {
            if (spec_index != NULL) {
                *spec_index = i;
            }
            return &dsp_keyword_specs[i];
        }
    }
    return NULL;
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
        if (value > (UINT32_MAX - 9) / 10) {
            return -1;
        }
        value = value * 10 + (unsigned long)(*p - '0');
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

static void dsp_columns(const char *line, size_t line_len, unsigned start,
                        unsigned end, int trim, char *out, size_t cap)
{
    unsigned i;
    size_t used = 0;
    if (cap == 0) {
        return;
    }
    for (i = start; i <= end && used + 1 < cap; i++) {
        char c = i <= line_len ? line[i - 1] : ' ';
        if (trim && (c == ' ' || c == '\t') && used == 0) {
            continue;
        }
        out[used++] = c;
    }
    if (trim) {
        while (used != 0 && (out[used - 1] == ' ' || out[used - 1] == '\t')) {
            used--;
        }
    }
    out[used] = '\0';
}

static int dsp_parse_indicator(const char *text, IbmiDspIndicator *out)
{
    const char *p = text;
    unsigned value = 0;
    int digits = 0;
    int negated = 0;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == 'N' || *p == 'n') {
        negated = 1;
        p++;
    }
    while (*p >= '0' && *p <= '9') {
        value = value * 10 + (unsigned)(*p - '0');
        digits++;
        p++;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (digits == 0 || *p != '\0' || value > IBMI_DSP_MAX_INDICATORS
            || value == 0) {
        return -1;
    }
    out->number = (uint8_t)value;
    out->negated = (uint8_t)negated;
    return 0;
}

static int dsp_parse_indicators(const char *line, size_t line_len,
                                unsigned groups, IbmiDspIndicator *out,
                                uint8_t *count, char *err, size_t err_size,
                                const char *path, unsigned line_number)
{
    static const unsigned starts[3] = { 8, 11, 14 };
    char ds_cond[16];
    size_t i;
    *count = 0;
    /* DDS display-size conditioning name (e.g. *DS3, *DS4) in cols 8..16 */
    dsp_columns(line, line_len, 8, 16, 1, ds_cond, sizeof(ds_cond));
    if (ds_cond[0] == '*') {
        return 0;
    }
    for (i = 0; i < groups; i++) {
        char text[8];
        dsp_columns(line, line_len, starts[i], starts[i] + 2, 1,
                    text, sizeof(text));
        if (text[0] == '\0') {
            continue;
        }
        if (dsp_parse_indicator(text, &out[*count]) != 0) {
            char message[96];
            (void)snprintf(message, sizeof(message),
                           "invalid conditioning indicator %s", text);
            set_error(err, err_size, path, line_number, message);
            return -1;
        }
        (*count)++;
    }
    return 0;
}

static IbmiDspFile *dsp_alloc_file(void)
{
    return (IbmiDspFile *)calloc(1, sizeof(IbmiDspFile));
}

IbmiDspFile *ibmi_dsp_file_new(void)
{
    IbmiDspFile *file = dsp_alloc_file();
    if (file != NULL) {
        (void)atomic_fetch_add_explicit(&dds_allocations, 1u, memory_order_relaxed);
    }
    return file;
}

void ibmi_dsp_file_clear(IbmiDspFile *file)
{
    if (file != NULL) {
        memset(file, 0, sizeof(*file));
    }
}

void ibmi_dsp_file_free(IbmiDspFile *file)
{
    free(file);
}

static IbmiDspField *dsp_add_entry(IbmiDspFormat *format,
                                   IbmiDspEntryKind kind, const char *name,
                                   unsigned line, char *err, size_t err_size,
                                   const char *path)
{
    IbmiDspField *field;
    if (format->field_count >= IBMI_DSP_MAX_FIELDS) {
        set_error(err, err_size, path, line,
                  "too many entries in a record format");
        return NULL;
    }
    field = &format->fields[format->field_count++];
    memset(field, 0, sizeof(*field));
    field->entry_kind = (uint8_t)kind;
    field->line = line;
    field->buffer_offset = -1;
    if (name != NULL && name[0] != '\0'
            && copy_name(field->name, sizeof(field->name), name) != 0) {
        set_error(err, err_size, path, line, "DDS name is too long");
        return NULL;
    }
    field->usage = IBMI_DSP_USAGE_OUTPUT;
    return field;
}

static const char *dsp_kind_name(DspKeywordKind kind)
{
    size_t i;
    for (i = 0; i < sizeof(dsp_keyword_specs) / sizeof(dsp_keyword_specs[0]);
         i++) {
        if (dsp_keyword_specs[i].kind == kind) {
            return dsp_keyword_specs[i].name;
        }
    }
    return "?";
}

static void dsp_record_ignored(IbmiDspFile *file, const char *name)
{
    size_t i;
    for (i = 0; i < file->ignored_count; i++) {
        if (strcmp(file->ignored[i].name, name) == 0) {
            file->ignored[i].count++;
            return;
        }
    }
    if (file->ignored_count >= IBMI_DSP_MAX_IGNORED) {
        return;
    }
    (void)copy_name(file->ignored[file->ignored_count].name,
                    sizeof(file->ignored[file->ignored_count].name), name);
    file->ignored[file->ignored_count].count = 1;
    file->ignored_count++;
}

static void dsp_fill_condition(IbmiDspCondition *condition,
                               const IbmiDspIndicator *inds, uint8_t count)
{
    memset(condition, 0, sizeof(*condition));
    if (count > 3) {
        count = 3;
    }
    condition->count = count;
    if (count != 0) {
        memcpy(condition->indicators, inds, count * sizeof(inds[0]));
    }
}

static int dsp_add_effect(IbmiDspFile *file, IbmiDspFormat *format,
                          uint8_t kind, const IbmiDspIndicator *inds,
                          uint8_t ind_count, uint8_t response,
                          int16_t field_index, const char *value,
                          char *err, size_t err_size, const char *path,
                          unsigned line_number)
{
    IbmiDspEffect *effect;
    if (format != NULL) {
        if (format->effect_count >= IBMI_DSP_MAX_EFFECTS) {
            set_error(err, err_size, path, line_number,
                      "too many keyword effects on a record format");
            return -1;
        }
        effect = &format->effects[format->effect_count++];
    } else {
        if (file->effect_count >= IBMI_DSP_MAX_EFFECTS) {
            set_error(err, err_size, path, line_number,
                      "too many file-level keyword effects");
            return -1;
        }
        effect = &file->effects[file->effect_count++];
    }
    memset(effect, 0, sizeof(*effect));
    effect->kind = kind;
    effect->status = IBMI_DSP_PROVISIONAL;
    dsp_fill_condition(&effect->condition, inds, ind_count);
    effect->response_indicator = response;
    effect->field_index = field_index;
    if (value != NULL && value[0] != '\0') {
        (void)copy_name(effect->value, sizeof(effect->value), value);
    }
    return 0;
}

const IbmiDspAidDesc ibmi_dsp_aid_table[] = {
    { "Enter", 0, 0xF1, IBMI_DSP_PROVEN },
    { "F1", 1, 0x31, IBMI_DSP_PROVEN },
    { "F2", 2, 0x32, IBMI_DSP_PROVEN },
    { "F3", 3, 0x33, IBMI_DSP_PROVEN },
    { "F4", 4, 0x34, IBMI_DSP_PROVEN },
    { "F5", 5, 0x35, IBMI_DSP_PROVEN },
    { "F6", 6, 0x36, IBMI_DSP_PROVEN },
    { "F7", 7, 0x37, IBMI_DSP_PROVEN },
    { "F8", 8, 0x38, IBMI_DSP_PROVEN },
    { "F9", 9, 0x39, IBMI_DSP_PROVEN },
    { "F10", 10, 0x3A, IBMI_DSP_PROVEN },
    { "F11", 11, 0x3B, IBMI_DSP_PROVEN },
    { "F12", 12, 0x3C, IBMI_DSP_PROVEN },
    { "F13", 13, 0xB1, IBMI_DSP_PROVEN },
    { "F14", 14, 0xB2, IBMI_DSP_PROVEN },
    { "F15", 15, 0xB3, IBMI_DSP_PROVEN },
    { "F16", 16, 0xB4, IBMI_DSP_PROVEN },
    { "F17", 17, 0xB5, IBMI_DSP_PROVEN },
    { "F18", 18, 0xB6, IBMI_DSP_PROVEN },
    { "F19", 19, 0xB7, IBMI_DSP_PROVEN },
    { "F20", 20, 0xB8, IBMI_DSP_PROVEN },
    { "F21", 21, 0xB9, IBMI_DSP_PROVEN },
    { "F22", 22, 0xBA, IBMI_DSP_PROVEN },
    { "F23", 23, 0xBB, IBMI_DSP_PROVEN },
    { "F24", 24, 0xBC, IBMI_DSP_PROVEN },
    { "Help", 0, 0xF3, IBMI_DSP_PROVEN },
    { "PageDown", 0, 0xF5, IBMI_DSP_PROVEN },
    { "PageUp", 0, 0xF4, IBMI_DSP_PROVEN },
    { "Rollup", 0, 0xF5, IBMI_DSP_PROVEN },
    { "Rolldown", 0, 0xF4, IBMI_DSP_PROVEN },
    { "Print", 0, 0, IBMI_DSP_PROVISIONAL },
    { "Clear", 0, 0, IBMI_DSP_PROVISIONAL },
    { "Home", 0, 0, IBMI_DSP_PROVISIONAL }
};
const size_t ibmi_dsp_aid_table_count =
        sizeof(ibmi_dsp_aid_table) / sizeof(ibmi_dsp_aid_table[0]);

const IbmiDspAidDesc *ibmi_dsp_aid_lookup(const char *name)
{
    size_t i;
    const char *p = name;
    unsigned fn;
    if (name == NULL || name[0] == '\0') {
        return &ibmi_dsp_aid_table[0];
    }
    for (i = 0; i < ibmi_dsp_aid_table_count; i++) {
        if (strcasecmp(ibmi_dsp_aid_table[i].name, name) == 0) {
            return &ibmi_dsp_aid_table[i];
        }
    }
    if ((p[0] == 'C' || p[0] == 'c')
            && (p[1] == 'A' || p[1] == 'a'
                || p[1] == 'F' || p[1] == 'f')) {
        p += 2;
    } else if (p[0] == 'F' || p[0] == 'f') {
        p++;
    }
    if (sscanf(p, "%u", &fn) == 1 && fn >= 1 && fn <= 24) {
        for (i = 0; i < ibmi_dsp_aid_table_count; i++) {
            if (ibmi_dsp_aid_table[i].fn == (uint8_t)fn) {
                return &ibmi_dsp_aid_table[i];
            }
        }
    }
    return NULL;
}

int ibmi_dsp_aid_from_fn(unsigned fn, uint8_t *aid, uint8_t *status)
{
    size_t i;
    if (fn < 1 || fn > 24) {
        return -1;
    }
    for (i = 0; i < ibmi_dsp_aid_table_count; i++) {
        if (ibmi_dsp_aid_table[i].fn == (uint8_t)fn) {
            if (aid != NULL) {
                *aid = ibmi_dsp_aid_table[i].aid;
            }
            if (status != NULL) {
                *status = ibmi_dsp_aid_table[i].status;
            }
            return ibmi_dsp_aid_table[i].aid == 0 ? -1 : 0;
        }
    }
    return -1;
}

uint8_t ibmi_dsp_aid_value(const char *name)
{
    const IbmiDspAidDesc *desc = ibmi_dsp_aid_lookup(name);
    if (desc == NULL || desc->status != IBMI_DSP_PROVEN || desc->aid == 0) {
        return 0;
    }
    return desc->aid;
}

const char *ibmi_dsp_aid_name(uint8_t aid)
{
    size_t i;
    if (aid == 0) {
        return "AID";
    }
    for (i = 0; i < ibmi_dsp_aid_table_count; i++) {
        if (ibmi_dsp_aid_table[i].aid == aid
                && ibmi_dsp_aid_table[i].status == IBMI_DSP_PROVEN) {
            return ibmi_dsp_aid_table[i].name;
        }
    }
    return "AID";
}

uint8_t ibmi_dsp_aid_status(uint8_t aid)
{
    size_t i;
    for (i = 0; i < ibmi_dsp_aid_table_count; i++) {
        if (ibmi_dsp_aid_table[i].aid == aid) {
            return ibmi_dsp_aid_table[i].status;
        }
    }
    return IBMI_DSP_PROVISIONAL;
}

static int dsp_add_command_key(IbmiDspFile *file, IbmiDspFormat *format,
                               char kind, unsigned key, unsigned response,
                               const IbmiDspIndicator *inds, uint8_t ind_count,
                               const char *text, char *err, size_t err_size,
                               const char *path, unsigned line_number)
{
    IbmiDspCommandKey *ck;
    uint8_t aid = 0;
    uint8_t aid_status = IBMI_DSP_PROVISIONAL;
    if (ibmi_dsp_aid_from_fn(key, &aid, &aid_status) != 0) {
        set_error(err, err_size, path, line_number,
                  "no AID mapping for command key");
        return -1;
    }
    if (format != NULL) {
        if (format->key_count >= IBMI_DSP_MAX_KEYS) {
            set_error(err, err_size, path, line_number,
                      "too many command keys");
            return -1;
        }
        ck = &format->keys[format->key_count++];
    } else {
        if (file->key_count >= IBMI_DSP_MAX_KEYS) {
            set_error(err, err_size, path, line_number,
                      "too many command keys");
            return -1;
        }
        ck = &file->keys[file->key_count++];
    }
    memset(ck, 0, sizeof(*ck));
    ck->kind = kind;
    ck->key = (uint8_t)key;
    ck->aid = aid;
    ck->aid_status = aid_status;
    ck->response_indicator = (uint8_t)response;
    dsp_fill_condition(&ck->condition, inds, ind_count);
    if (text != NULL && text[0] != '\0') {
        (void)copy_name(ck->text, sizeof(ck->text), text);
    }
    return 0;
}

static int dsp_split_reference(const char *value, IbmiDspField *field,
                               const char *default_file)
{
    char word1[128], word2[128];
    const char *cursor = value;
    char *slash;
    (void)take_word(&cursor, word1, sizeof(word1));
    (void)take_word(&cursor, word2, sizeof(word2));
    if (word1[0] == '\0') {
        return -1;
    }
    slash = strchr(word1, '/');
    if (slash != NULL) {
        *slash = '\0';
        if (copy_name(field->reference, sizeof(field->reference),
                      slash + 1) != 0) {
            return -1;
        }
        if (word2[0] != '\0') {
            char *second_slash = strchr(word2, '/');
            if (second_slash != NULL) {
                if (copy_name(field->ref_file, sizeof(field->ref_file),
                              second_slash + 1) != 0) {
                    return -1;
                }
            } else if (copy_name(field->ref_file,
                                 sizeof(field->ref_file), word2) != 0) {
                return -1;
            }
        } else if (copy_name(field->ref_file,
                             sizeof(field->ref_file), word1) != 0) {
            return -1;
        }
    } else {
        if (copy_name(field->reference, sizeof(field->reference),
                      word1) != 0) {
            return -1;
        }
        if (word2[0] != '\0') {
            char *second_slash = strchr(word2, '/');
            if (second_slash != NULL) {
                if (copy_name(field->ref_file, sizeof(field->ref_file),
                              second_slash + 1) != 0) {
                    return -1;
                }
            } else if (copy_name(field->ref_file,
                                 sizeof(field->ref_file), word2) != 0) {
                return -1;
            }
        } else if (default_file != NULL && default_file[0] != '\0') {
            if (copy_name(field->ref_file, sizeof(field->ref_file),
                          default_file) != 0) {
                return -1;
            }
        }
    }
    return field->ref_file[0] != '\0' ? 0 : -1;
}

static int dsp_apply_keyword(IbmiDspFile *file, IbmiDspFormat *format,
                             IbmiDspField *current, IbmiDspField *last,
                             const IbmiDspIndicator *line_inds,
                             uint8_t line_ind_count,
                             const char *name, const char *value,
                             const DspKeywordSpec *spec,
                             unsigned line_number,
                             char *err, size_t err_size, const char *path)
{
    IbmiDspField *entry = current != NULL ? current : last;
    unsigned number = 0;
    (void)name;
    switch (spec->kind) {
    case DSP_KW_DSPSIZ:
        if (format != NULL || value[0] == '\0') {
            set_error(err, err_size, path, line_number,
                      "DSPSIZ is only valid as a file keyword with a value");
            return -1;
        }
        {
            const char *cursor = value;
            char rows[16], cols[16];
            if (take_word(&cursor, rows, sizeof(rows)) != 1
                    || take_word(&cursor, cols, sizeof(cols)) != 1
                    || dsp_parse_uint(rows, &number) != 0
                    || number == 0 || number > IBMI_DSP_MAX_ROWS) {
                set_error(err, err_size, path, line_number,
                          "invalid DSPSIZ");
                return -1;
            }
            file->rows = (uint16_t)number;
            if (dsp_parse_uint(cols, &number) != 0 || number == 0
                    || number > IBMI_DSP_MAX_COLS) {
                set_error(err, err_size, path, line_number,
                          "invalid DSPSIZ");
                return -1;
            }
            file->cols = (uint16_t)number;
        }
        break;
    case DSP_KW_INDARA:
        if (format != NULL) {
            set_error(err, err_size, path, line_number,
                      "INDARA must precede the first record format");
            return -1;
        }
        file->indara = 1;
        break;
    case DSP_KW_REF:
        if (format != NULL || value[0] == '\0') {
            set_error(err, err_size, path, line_number,
                      "REF is only a file keyword");
            return -1;
        }
        {
            char ref[IBMI_DSP_MAX_NAME];
            const char *slash = strrchr(value, '/');
            const char *src = slash == NULL ? value : slash + 1;
            if (copy_name(ref, sizeof(ref), src) != 0) {
                set_error(err, err_size, path, line_number,
                          "REF file name is too long");
                return -1;
            }
            (void)copy_name(file->ref_file, sizeof(file->ref_file), ref);
        }
        break;
    case DSP_KW_CA:
    case DSP_KW_CF:
        {
            const char *cursor = value;
            char key_text[16];
            char response_text[16];
            char text[IBMI_DSP_MAX_NAME];
            unsigned key = 0;
            unsigned response = 0;
            key_text[0] = '\0';
            response_text[0] = '\0';
            text[0] = '\0';
            if (strlen(name) == 4 && isdigit((unsigned char)name[2])
                    && isdigit((unsigned char)name[3])) {
                key_text[0] = name[2];
                key_text[1] = name[3];
                key_text[2] = '\0';
            }
            if (key_text[0] == '\0') {
                if (take_word(&cursor, key_text, sizeof(key_text)) != 1) {
                    key_text[0] = '\0';
                }
            } else if (value[0] != '\0') {
                if (take_word(&cursor, response_text,
                              sizeof(response_text)) == 1) {
                    if (dsp_parse_uint(response_text, &response) != 0
                            || response > IBMI_DSP_MAX_INDICATORS) {
                        set_error(err, err_size, path, line_number,
                                  "invalid CA/CF response indicator");
                        return -1;
                    }
                }
            }
            if (key_text[0] == '\0'
                    || dsp_parse_uint(key_text, &key) != 0
                    || key == 0 || key > 24) {
                set_error(err, err_size, path, line_number,
                          "invalid CA/CF key number");
                return -1;
            }
            skip_space(&cursor);
            if (*cursor == '\'') {
                size_t used = 0;
                cursor++;
                while (*cursor != '\0' && *cursor != '\''
                        && used + 1 < sizeof(text)) {
                    text[used++] = *cursor++;
                }
                text[used] = '\0';
            }
            if (dsp_add_command_key(file, format,
                                    spec->kind == DSP_KW_CA ? 'A' : 'F',
                                    key, response, line_inds, line_ind_count,
                                    text, err, err_size, path,
                                    line_number) != 0) {
                return -1;
            }
        }
        break;
    case DSP_KW_SFL:
        if (format == NULL || value[0] != '\0') {
            set_error(err, err_size, path, line_number,
                      "SFL is a record keyword without a value");
            return -1;
        }
        if (format->is_sflctl) {
            set_error(err, err_size, path, line_number,
                      "a record format cannot be both SFL and SFLCTL");
            return -1;
        }
        format->is_sfl = 1;
        break;
    case DSP_KW_SFLCTL:
        if (format == NULL || value[0] == '\0') {
            set_error(err, err_size, path, line_number,
                      "SFLCTL needs a subfile record format name");
            return -1;
        }
        if (copy_name(format->sfl_name, sizeof(format->sfl_name),
                      value) != 0) {
            set_error(err, err_size, path, line_number,
                      "SFLCTL target name is too long");
            return -1;
        }
        format->is_sflctl = 1;
        break;
    case DSP_KW_SFLSIZ:
        if (format == NULL || dsp_parse_uint(value, &number) != 0
                || number == 0 || number > 9999) {
            set_error(err, err_size, path, line_number,
                      "invalid SFLSIZ");
            return -1;
        }
        format->sflsiz = (uint16_t)number;
        break;
    case DSP_KW_SFLPAG:
        if (format == NULL || dsp_parse_uint(value, &number) != 0
                || number == 0 || number > 9999) {
            set_error(err, err_size, path, line_number,
                      "invalid SFLPAG");
            return -1;
        }
        format->sflpag = (uint16_t)number;
        break;
    case DSP_KW_SFLDSP:
    case DSP_KW_SFLDSPCTL:
    case DSP_KW_SFLCLR:
    case DSP_KW_SFLNXTCHG:
        if (format == NULL) {
            set_error(err, err_size, path, line_number,
                      "subfile keyword outside a record format");
            return -1;
        }
        {
            uint8_t kind = IBMI_DSP_EFFECT_SFLDSP;
            if (spec->kind == DSP_KW_SFLDSPCTL) {
                kind = IBMI_DSP_EFFECT_SFLDSPCTL;
            } else if (spec->kind == DSP_KW_SFLCLR) {
                kind = IBMI_DSP_EFFECT_SFLCLR;
            } else if (spec->kind == DSP_KW_SFLNXTCHG) {
                kind = IBMI_DSP_EFFECT_SFLNXTCHG;
            }
            if (dsp_add_effect(file, format, kind, line_inds, line_ind_count,
                               0, -1, NULL, err, err_size, path,
                               line_number) != 0) {
                return -1;
            }
        }
        break;
    case DSP_KW_SFLEND:
        if (format == NULL) {
            set_error(err, err_size, path, line_number,
                      "SFLEND outside a record format");
            return -1;
        }
        if (value[0] != '\0') {
            (void)copy_name(format->sflend_kind,
                            sizeof(format->sflend_kind), value);
        }
        if (dsp_add_effect(file, format, IBMI_DSP_EFFECT_SFLEND, line_inds,
                           line_ind_count, 0, -1, value, err, err_size,
                           path, line_number) != 0) {
            return -1;
        }
        break;
    case DSP_KW_SFLRCDNBR:
        if (entry == NULL || entry->entry_kind != IBMI_DSP_ENTRY_FIELD) {
            set_error(err, err_size, path, line_number,
                      "SFLRCDNBR must follow a field");
            return -1;
        }
        entry->sflrcdnbr = 1;
        break;
    case DSP_KW_OVERLAY:
        if (format == NULL) {
            set_error(err, err_size, path, line_number,
                      "OVERLAY outside a record format");
            return -1;
        }
        format->overlay = 1;
        break;
    case DSP_KW_DSPATR:
        if (entry == NULL) {
            set_error(err, err_size, path, line_number,
                      "DSPATR has no preceding field or literal");
            return -1;
        }
        if (strstr(value, "ND") != NULL) {
            int16_t field_index = -1;
            if (format != NULL) {
                field_index = (int16_t)(entry - format->fields);
            }
            if (dsp_add_effect(file, format, IBMI_DSP_EFFECT_DSPATR_ND,
                               line_inds, line_ind_count, 0, field_index,
                               "ND", err, err_size, path,
                               line_number) != 0) {
                return -1;
            }
        } else {
            dsp_record_ignored(file, "DSPATR");
        }
        break;
    case DSP_KW_REFFLD:
        if (entry == NULL || entry->entry_kind != IBMI_DSP_ENTRY_FIELD
                || dsp_split_reference(value, entry, file->ref_file) != 0) {
            set_error(err, err_size, path, line_number,
                      "REFFLD needs a field and a file name");
            return -1;
        }
        entry->is_reference = 1;
        break;
    case DSP_KW_DATFMT:
        if (entry == NULL || value[0] == '\0') {
            set_error(err, err_size, path, line_number,
                      "DATFMT must follow a field and have a value");
            return -1;
        }
        (void)copy_name(entry->datfmt, sizeof(entry->datfmt), value);
        break;
    case DSP_KW_EDTCDE:
        if (entry == NULL || value[0] == '\0') {
            set_error(err, err_size, path, line_number,
                      "EDTCDE must follow a field and have a value");
            return -1;
        }
        (void)copy_name(entry->edit_code, sizeof(entry->edit_code), value);
        dsp_record_ignored(file, dsp_kind_name(spec->kind));
        break;
    case DSP_KW_PRINT:
    case DSP_KW_ERRSFL:
    case DSP_KW_MSGLOC:
    case DSP_KW_SNGCHCFLD:
    case DSP_KW_CHOICE:
    case DSP_KW_CHCCTL:
    case DSP_KW_CHCUNAVAIL:
    case DSP_KW_IGNORED:
        dsp_record_ignored(file, spec->name);
        break;
    case DSP_KW_PAGEDOWN:
    case DSP_KW_PAGEUP:
        {
            const char *cursor = value;
            char response_text[16];
            unsigned response = 0;
            uint8_t ekind = (spec->kind == DSP_KW_PAGEUP)
                            ? IBMI_DSP_EFFECT_PAGEUP
                            : IBMI_DSP_EFFECT_PAGEDOWN;
            if (value[0] != '\0'
                    && take_word(&cursor, response_text,
                                 sizeof(response_text)) == 1
                    && dsp_parse_uint(response_text, &response) == 0
                    && response <= IBMI_DSP_MAX_INDICATORS) {
                /* response indicator captured */
            } else {
                response = 0;
            }
            if (dsp_add_effect(file, format, ekind,
                               line_inds, line_ind_count, (uint8_t)response,
                               -1, value, err, err_size, path,
                               line_number) != 0) {
                return -1;
            }
        }
        break;
    case DSP_KW_CHANGE:
        {
            unsigned response = 0;
            int16_t field_index = -1;
            if (value[0] != '\0' && dsp_parse_uint(value, &response) != 0) {
                set_error(err, err_size, path, line_number,
                          "invalid CHANGE indicator");
                return -1;
            }
            if (entry != NULL && format != NULL) {
                field_index = (int16_t)(entry - format->fields);
            }
            if (dsp_add_effect(file, format, IBMI_DSP_EFFECT_CHANGE,
                               line_inds, line_ind_count, (uint8_t)response,
                               field_index, value, err, err_size, path,
                               line_number) != 0) {
                return -1;
            }
        }
        break;
    case DSP_KW_CHECK:
        {
            int16_t field_index = -1;
            if (entry == NULL || format == NULL) {
                set_error(err, err_size, path, line_number,
                          "CHECK must follow a field");
                return -1;
            }
            field_index = (int16_t)(entry - format->fields);
            if (dsp_add_effect(file, format, IBMI_DSP_EFFECT_CHECK,
                               line_inds, line_ind_count, 0, field_index,
                               value, err, err_size, path,
                               line_number) != 0) {
                return -1;
            }
        }
        break;
    case DSP_KW_MAPVAL:
        {
            int16_t field_index = -1;
            if (entry == NULL || format == NULL) {
                set_error(err, err_size, path, line_number,
                          "MAPVAL must follow a field");
                return -1;
            }
            field_index = (int16_t)(entry - format->fields);
            if (dsp_add_effect(file, format, IBMI_DSP_EFFECT_MAPVAL,
                               line_inds, line_ind_count, 0, field_index,
                               value, err, err_size, path,
                               line_number) != 0) {
                return -1;
            }
        }
        break;
    case DSP_KW_KEEP:
    case DSP_KW_ASSUME:
    case DSP_KW_PUTOVR:
    case DSP_KW_SFLDROP:
    case DSP_KW_ERRMSG:
    case DSP_KW_ERRMSGID:
    case DSP_KW_EDTWRD:
    case DSP_KW_COLOR:
    case DSP_KW_TEXT:
    case DSP_KW_WINDOW:
    case DSP_KW_WDWBORDER:
    case DSP_KW_SFLMSG:
        dsp_record_ignored(file, dsp_kind_name(spec->kind));
        break;
    default:
        set_error(err, err_size, path, line_number,
                  "internal DDS keyword dispatch error");
        return -1;
    }
    return 0;
}

static int dsp_parse_keyword_area(IbmiDspFile *file, IbmiDspFormat *format,
                                  IbmiDspField *current, IbmiDspField *last,
                                  const IbmiDspIndicator *line_inds,
                                  uint8_t line_ind_count, const char *area,
                                  unsigned line_number,
                                  char *err, size_t err_size, const char *path)
{
    const char *cursor = area;
    unsigned available = 0;
    if (format == NULL) {
        available |= IBMI_DSP_SCOPE_FILE;
    } else {
        available |= IBMI_DSP_SCOPE_RECORD;
    }
    if (current != NULL || last != NULL) {
        available |= IBMI_DSP_SCOPE_ENTRY;
    }
    while (1) {
        char name[64], value[1024];
        int rc;
        const DspKeywordSpec *spec;
        DspKeywordSpec dynamic_spec;
        skip_space(&cursor);
        if (*cursor == '\0') {
            break;
        }
        rc = take_word(&cursor, name, sizeof(name));
        if (rc <= 0) {
            set_error(err, err_size, path, line_number,
                      "cannot read DDS keyword");
            return -1;
        }
        upper_copy(name, sizeof(name), name);
        skip_space(&cursor);
        value[0] = '\0';
        if (*cursor == '(') {
            if (take_parenthesized(&cursor, value, sizeof(value)) != 0) {
                set_error(err, err_size, path, line_number,
                          "malformed or oversized DDS keyword value");
                return -1;
            }
        }
        spec = dsp_find_keyword(name, NULL);
        if (spec == NULL) {
            size_t len = strlen(name);
            if (len == 4 && name[0] == 'C' && name[1] == 'A'
                    && isdigit((unsigned char)name[2])
                    && isdigit((unsigned char)name[3])) {
                dynamic_spec.name = "CA";
                dynamic_spec.kind = DSP_KW_CA;
                dynamic_spec.scope = IBMI_DSP_SCOPE_FILE
                        | IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY;
                spec = &dynamic_spec;
            } else if (len == 4 && name[0] == 'C' && name[1] == 'F'
                    && isdigit((unsigned char)name[2])
                    && isdigit((unsigned char)name[3])) {
                dynamic_spec.name = "CF";
                dynamic_spec.kind = DSP_KW_CF;
                dynamic_spec.scope = IBMI_DSP_SCOPE_FILE
                        | IBMI_DSP_SCOPE_RECORD | IBMI_DSP_SCOPE_ENTRY;
                spec = &dynamic_spec;
            }
        }
        if (spec == NULL) {
            char message[128];
            (void)snprintf(message, sizeof(message),
                           "unsupported DDS keyword %s", name);
            set_error(err, err_size, path, line_number, message);
            return -1;
        }
        if ((spec->scope & available) == 0) {
            char message[128];
            (void)snprintf(message, sizeof(message),
                           "DDS keyword %s is not valid here", name);
            set_error(err, err_size, path, line_number, message);
            return -1;
        }
        if (dsp_apply_keyword(file, format, current, last, line_inds,
                              line_ind_count, name, value, spec,
                              line_number, err, err_size, path) != 0) {
            return -1;
        }
    }
    return 0;
}

static int dsp_parse_literal(const char *text, char *out, size_t out_size,
                             const char **after)
{
    size_t used = 0;
    const char *p = text;
    if (*p != '\'') {
        return -1;
    }
    p++;
    while (*p != '\0') {
        if (*p == '\'') {
            if (p[1] == '\'') {
                if (used + 1 >= out_size) {
                    return -1;
                }
                out[used++] = '\'';
                p += 2;
                continue;
            }
            p++;
            if (after != NULL) {
                *after = p;
            }
            out[used] = '\0';
            return 0;
        }
        if (used + 1 >= out_size) {
            return -1;
        }
        out[used++] = *p++;
    }
    return -1;
}

static void dsp_record_ind_sorted(uint8_t *list, uint8_t *count, uint8_t ind)
{
    uint8_t i;
    if (ind < 1 || ind > 99 || *count >= 99) {
        return;
    }
    for (i = 0; i < *count; i++) {
        if (list[i] == ind) {
            return;
        }
        if (list[i] > ind) {
            memmove(list + i + 1, list + i, (size_t)(*count - i));
            list[i] = ind;
            (*count)++;
            return;
        }
    }
    list[(*count)++] = ind;
}

static void dsp_record_line_inds(IbmiDspFormat *format,
                                 const IbmiDspIndicator *inds,
                                 uint8_t ind_count)
{
    uint8_t i;
    if (format == NULL) {
        return;
    }
    for (i = 0; i < ind_count; i++) {
        dsp_record_ind_sorted(format->option_inds, &format->option_ind_count,
                              inds[i].number);
    }
}

static void dsp_record_condition_inds(IbmiDspFormat *format,
                                      const IbmiDspCondition *cond)
{
    uint8_t i;
    if (format == NULL || cond == NULL) {
        return;
    }
    for (i = 0; i < cond->count; i++) {
        dsp_record_ind_sorted(format->option_inds, &format->option_ind_count,
                              cond->indicators[i].number);
    }
}

static int dsp_parse_line(IbmiDspFile *file, IbmiDspFormat **format_out,
                          int *have_format, int *last_entry,
                          const char *line, size_t line_len,
                          unsigned line_number, char *err, size_t err_size,
                          const char *path)
{
    IbmiDspFormat *format = *format_out;
    IbmiDspField *last = NULL;
    IbmiDspIndicator line_inds[3];
    uint8_t line_ind_count = 0;
    char name[IBMI_DSP_MAX_NAME];
    char length_text[8], dec_text[8];
    char type_char, usage_char;
    char area[DDS_LINE_MAX];
    unsigned row = 0, col = 0, declared_length = 0, decimals = 0;
    int type_of_name;

    char padded[DDS_LINE_MAX + 8];

    while (line_len > 0 && (line[line_len - 1] == '\r' || line[line_len - 1] == ' '
            || line[line_len - 1] == '\t')) {
        line_len--;
    }
    if (line_len == 0) {
        return 0;
    }
    if ((line[0] == 'A' || line[0] == 'a')
            && (line_len == 1 || line[1] == ' ' || line[1] == '*')
            && line_len + 5 < sizeof(padded)) {
        memcpy(padded, "     ", 5);
        memcpy(padded + 5, line, line_len);
        padded[line_len + 5] = '\0';
        line = padded;
        line_len += 5;
    }
    if (line_len < 6 || (line[5] != 'A' && line[5] != 'a' && line[5] != ' ')) {
        set_error(err, err_size, path, line_number,
                  "DDS line does not have the A form type in column 6");
        return -1;
    }
    if (line_len > 6 && line[6] == '*') {
        return 0;
    }
    {
        unsigned groups = (line_len > 16 && line[16] == 'R') ? 2u : 3u;
        if (dsp_parse_indicators(line, line_len, groups, line_inds,
                                 &line_ind_count, err, err_size, path,
                                 line_number) != 0) {
            return -1;
        }
    }
    if (last_entry != NULL && *last_entry >= 0 && format != NULL
            && (size_t)*last_entry < format->field_count) {
        last = &format->fields[*last_entry];
    }

    dsp_columns(line, line_len, 19, 28, 1, name, sizeof(name));
    type_of_name = line_len >= 29 ? line[28] : ' ';
    if (line_len > 16 && line[16] == 'R' && name[0] != '\0') {
        if (file->format_count >= IBMI_DSP_MAX_FORMATS) {
            set_error(err, err_size, path, line_number,
                      "too many record formats");
            return -1;
        }
        format = &file->formats[file->format_count++];
        memset(format, 0, sizeof(*format));
        format->line = line_number;
        format->sflpag = 1;
        format->sflsiz = 1;
        if (copy_name(format->name, sizeof(format->name), name) != 0) {
            set_error(err, err_size, path, line_number,
                      "record format name is too long");
            return -1;
        }
        *format_out = format;
        *have_format = 1;
        *last_entry = -1;
        last = NULL;
        dsp_record_line_inds(format, line_inds, line_ind_count);
        {
            unsigned kw_start = 45;
            while (kw_start > 29 && kw_start - 1 <= line_len
                    && line[kw_start - 2] != ' ' && line[kw_start - 2] != '\t') {
                kw_start--;
            }
            dsp_columns(line, line_len, kw_start,
                        line_len > 80 ? (unsigned)line_len : 80u, 1,
                        area, sizeof(area));
        }
        if (dsp_parse_keyword_area(file, format, NULL, NULL, line_inds,
                                   line_ind_count, area, line_number,
                                   err, err_size, path) != 0) {
            return -1;
        }
        return 0;
    }
    if (*have_format && format != NULL && line_ind_count > 0) {
        dsp_record_line_inds(format, line_inds, line_ind_count);
    }

    if (name[0] != '\0') {
        IbmiDspField *field;
        int is_reference;
        if (!*have_format) {
            /* Stream-file DDS sometimes places file-level keywords (DSPSIZ,
             * PRINT, INDARA, REF, CAxx/CFxx, HELP) starting near col 17. */
            if (line_len > 16) {
                char kw_line[DDS_LINE_MAX];
                dsp_columns(line, line_len, 17, (unsigned)line_len, 1,
                            kw_line, sizeof(kw_line));
                if (strncmp(kw_line, "DSPSIZ", 6) == 0
                        || strncmp(kw_line, "PRINT", 5) == 0
                        || strncmp(kw_line, "INDARA", 6) == 0
                        || strncmp(kw_line, "REF(", 4) == 0
                        || strncmp(kw_line, "HELP", 4) == 0
                        || strncmp(kw_line, "ALTHELP", 7) == 0
                        || ((kw_line[0] == 'C')
                            && (kw_line[1] == 'A' || kw_line[1] == 'F')
                            && isdigit((unsigned char)kw_line[2]))) {
                    return dsp_parse_keyword_area(file, NULL, NULL, NULL,
                                                  line_inds, line_ind_count,
                                                  kw_line, line_number,
                                                  err, err_size, path);
                }
            }
            set_error(err, err_size, path, line_number,
                      "field declaration appears before a record format");
            return -1;
        }
        int parsed_shifted = 0;
        const char *shifted_kw = NULL;
        dsp_columns(line, line_len, 31, 34, 1, length_text,
                    sizeof(length_text));
        type_char = line_len >= 35 ? line[34] : ' ';
        if (type_char == ' ') {
            type_char = 0;
        }
        dsp_columns(line, line_len, 36, 37, 1, dec_text, sizeof(dec_text));
        usage_char = line_len >= 38 ? line[37] : ' ';
        dsp_columns(line, line_len, 39, 41, 1, area, sizeof(area));
        if ((length_text[0] != '\0' && dsp_parse_uint(length_text, &declared_length) != 0)
                || (dec_text[0] != '\0' && dsp_parse_uint(dec_text, &decimals) != 0)
                || (area[0] != '\0' && dsp_parse_uint(area, &row) != 0)) {
            /* Stream-file DDS sometimes shifts length/type/usage right by 1-4
             * columns (e.g. "HDR01          50A  O  2 15"): parse tokens after name. */
            const char *tp = (line_len > 28) ? (line + 28) : "";
            char tok[32];
            declared_length = 0;
            decimals = 0;
            row = 0;
            col = 0;
            type_char = 0;
            usage_char = ' ';
            dec_text[0] = '\0';
            while (*tp == ' ' || *tp == '\t') tp++;
            if (isdigit((unsigned char)*tp)) {
                size_t tl = 0u;
                while (isdigit((unsigned char)*tp) && tl + 1u < sizeof(tok)) tok[tl++] = *tp++;
                tok[tl] = '\0';
                if (dsp_parse_uint(tok, &declared_length) == 0) {
                    if (isalpha((unsigned char)*tp)) {
                        type_char = (char)toupper((unsigned char)*tp++);
                    }
                    while (*tp == ' ' || *tp == '\t') tp++;
                    if (isdigit((unsigned char)*tp)
                            && (tp[1] == ' ' || tp[1] == '\t' || isalpha((unsigned char)tp[1]))) {
                        size_t dl = 0u;
                        while (isdigit((unsigned char)*tp) && dl + 1u < sizeof(dec_text)) dec_text[dl++] = *tp++;
                        dec_text[dl] = '\0';
                        (void)dsp_parse_uint(dec_text, &decimals);
                        while (*tp == ' ' || *tp == '\t') tp++;
                    }
                    if (*tp != '\0' && strchr("IOBHPMinobhpm", *tp) != NULL
                            && (tp[1] == ' ' || tp[1] == '\t' || tp[1] == '\0')) {
                        usage_char = (char)toupper((unsigned char)*tp++);
                        while (*tp == ' ' || *tp == '\t') tp++;
                    }
                    if (isdigit((unsigned char)*tp)) {
                        size_t rl = 0u;
                        while (isdigit((unsigned char)*tp) && rl + 1u < sizeof(tok)) tok[rl++] = *tp++;
                        tok[rl] = '\0';
                        (void)dsp_parse_uint(tok, &row);
                        while (*tp == ' ' || *tp == '\t') tp++;
                        if (isdigit((unsigned char)*tp)) {
                            size_t cl = 0u;
                            while (isdigit((unsigned char)*tp) && cl + 1u < sizeof(tok)) tok[cl++] = *tp++;
                            tok[cl] = '\0';
                            (void)dsp_parse_uint(tok, &col);
                        }
                        while (*tp == ' ' || *tp == '\t') tp++;
                        shifted_kw = tp;
                        parsed_shifted = 1;
                    }
                }
            }
            if (!parsed_shifted) {
                if (length_text[0] != '\0' && dsp_parse_uint(length_text, &declared_length) != 0) {
                    set_error(err, err_size, path, line_number, "invalid field length");
                } else if (dec_text[0] != '\0' && dsp_parse_uint(dec_text, &decimals) != 0) {
                    set_error(err, err_size, path, line_number, "invalid decimal positions");
                } else {
                    set_error(err, err_size, path, line_number, "invalid display row");
                }
                return -1;
            }
        } else {
            unsigned col_end = 44;
            if (line_len >= 45 && isdigit((unsigned char)line[44])
                    && line_len >= 44 && isdigit((unsigned char)line[43])) {
                col_end = 45;
            }
            dsp_columns(line, line_len, 42, col_end, 1, area, sizeof(area));
            if (area[0] != '\0' && dsp_parse_uint(area, &col) != 0) {
                set_error(err, err_size, path, line_number,
                          "invalid display column");
                return -1;
            }
        }
        if (type_char == 'D') {
            /* IBM i DDS type D (Digits only): character ('A') unless decimals specified */
            type_char = (dec_text[0] != '\0') ? 'Y' : 'A';
        }
        if (type_char != 0 && strchr("APSYLTZ", type_char) == NULL) {
            set_error(err, err_size, path, line_number,
                      "unsupported display-field type code");
            return -1;
        }
        if (usage_char == ' ') {
            /* IBM i DDS Display File Reference: blank col 38 defaults to O (Output-only). */
            usage_char = IBMI_DSP_USAGE_OUTPUT;
        } else if (usage_char == 'P' || usage_char == 'M') {
            /* IBM i DDS 'P' (Program-to-system) and 'M' (Message) fields are non-displayed */
            usage_char = IBMI_DSP_USAGE_HIDDEN;
        }
        if (strchr("IOBH", usage_char) == NULL) {
            set_error(err, err_size, path, line_number,
                      "unsupported display-field usage code");
            return -1;
        }
        is_reference = type_of_name == 'R';
        if (!is_reference && type_char == 0 && declared_length > 0u) {
            /* IBM i DDS default: blank data type with length -> 'S' if decimals given, else 'A' */
            type_char = (dec_text[0] != '\0') ? 'S' : 'A';
        }
        if (!is_reference && type_char == 0 && declared_length == 0) {
            dsp_columns(line, line_len, 45, (unsigned)line_len, 0, area, sizeof(area));
            if (strstr(area, "SFLMSGKEY") != NULL || strstr(area, "sflmsgkey") != NULL) {
                type_char = 'A';
                declared_length = 4u;
                usage_char = 'H';
            } else if (strstr(area, "SFLPGMQ") != NULL || strstr(area, "sflpgmq") != NULL) {
                type_char = 'A';
                declared_length = 10u;
                usage_char = 'H';
            } else {
                set_error(err, err_size, path, line_number,
                          "field has no type or length");
                return -1;
            }
        }
        field = dsp_add_entry(format, IBMI_DSP_ENTRY_FIELD, name,
                              line_number, err, err_size, path);
        if (field == NULL) {
            return -1;
        }
        field->is_reference = (uint8_t)is_reference;
        field->has_declared_type = (uint8_t)(type_char != 0
                                             || declared_length != 0);
        field->length = (uint16_t)declared_length;
        field->digits = (uint16_t)declared_length;
        field->decimals = (uint16_t)decimals;
        field->type = type_char;
        field->usage = (uint8_t)usage_char;
        field->row = (uint16_t)row;
        field->col = (uint16_t)col;
        field->indicator_count = line_ind_count;
        memcpy(field->indicators, line_inds,
               line_ind_count * sizeof(line_inds[0]));
        *last_entry = (int)format->field_count - 1;
        if (parsed_shifted && shifted_kw != NULL) {
            snprintf(area, sizeof(area), "%s", shifted_kw);
        } else {
            dsp_columns(line, line_len, 45, (unsigned)line_len, 0, area,
                        sizeof(area));
        }
        /* The keyword area is fixed width; recompute it without the rest of
         * the physical line so trailing spaces do not hide keywords. */
        if (dsp_parse_keyword_area(file, format, field, last, line_inds,
                                   line_ind_count, area, line_number,
                                   err, err_size, path) != 0) {
            return -1;
        }
        return 0;
    }

    if (!*have_format && line_len >= 45) {
        /* File-level keyword line before the first record format. */
        dsp_columns(line, line_len, 45, (unsigned)line_len, 1, area,
                    sizeof(area));
        if (area[0] == '\0') {
            return 0;
        }
        return dsp_parse_keyword_area(file, NULL, NULL, NULL, line_inds,
                                      line_ind_count, area, line_number,
                                      err, err_size, path);
    }

    if (line_len < 45) {
        return 0;
    }
    dsp_columns(line, line_len, 45, (unsigned)line_len, 1, area,
                sizeof(area));
    if (area[0] == '\0') {
        return 0;
    }
    if (isdigit((unsigned char)area[0])) {
        /* Stream-file DDS sometimes shifts "<row> <col>'literal'" right into col 45+. */
        const char *q = area;
        char n1[16], n2[16];
        size_t l1 = 0u, l2 = 0u;
        unsigned v1 = 0u, v2 = 0u;
        while (isdigit((unsigned char)*q) && l1 + 1u < sizeof(n1)) n1[l1++] = *q++;
        n1[l1] = '\0';
        while (*q == ' ' || *q == '\t') q++;
        if (isdigit((unsigned char)*q)) {
            while (isdigit((unsigned char)*q) && l2 + 1u < sizeof(n2)) n2[l2++] = *q++;
            n2[l2] = '\0';
            while (*q == ' ' || *q == '\t') q++;
        }
        if (*q == '\'' && l1 > 0u && dsp_parse_uint(n1, &v1) == 0) {
            if (l2 > 0u && dsp_parse_uint(n2, &v2) == 0) {
                row = v1;
                col = v2;
            } else {
                col = v1;
            }
            memmove(area, q, strlen(q) + 1u);
        }
    }
    if (area[0] == '\'') {
        const char *after = NULL;
        IbmiDspField *literal;
        if (row == 0u) {
            dsp_columns(line, line_len, 39, 41, 1, length_text,
                        sizeof(length_text));
            if (length_text[0] != '\0' && dsp_parse_uint(length_text, &row) != 0) {
                set_error(err, err_size, path, line_number,
                          "invalid literal row");
                return -1;
            }
        }
        if (col == 0u) {
            dsp_columns(line, line_len, 42, 44, 1, dec_text, sizeof(dec_text));
            if (dec_text[0] != '\0' && dsp_parse_uint(dec_text, &col) != 0) {
                set_error(err, err_size, path, line_number,
                          "invalid literal column");
                return -1;
            }
        }
        literal = dsp_add_entry(format, IBMI_DSP_ENTRY_LITERAL, NULL,
                                line_number, err, err_size, path);
        if (literal == NULL) {
            return -1;
        }
        if (dsp_parse_literal(area, literal->text,
                              sizeof(literal->text), &after) != 0) {
            set_error(err, err_size, path, line_number,
                      "malformed DDS literal");
            return -1;
        }
        literal->row = (uint16_t)row;
        literal->col = (uint16_t)col;
        literal->length = (uint16_t)strlen(literal->text);
        literal->buffer_length = 0;
        literal->indicator_count = line_ind_count;
        memcpy(literal->indicators, line_inds,
               line_ind_count * sizeof(line_inds[0]));
        *last_entry = (int)format->field_count - 1;
        while (after != NULL && (*after == ' ' || *after == '\t')) {
            after++;
        }
        if (after != NULL && *after != '\0') {
            if (dsp_parse_keyword_area(file, format, NULL, literal,
                                       line_inds, line_ind_count, after,
                                       line_number, err, err_size,
                                       path) != 0) {
                return -1;
            }
        }
        return 0;
    }
    {
        char word[32];
        const char *cursor = area;
        int rc = take_word(&cursor, word, sizeof(word));
        if (rc == 1) {
            upper_copy(word, sizeof(word), word);
            if (strcmp(word, "DATE") == 0 || strcmp(word, "TIME") == 0
                    || strcmp(word, "USER") == 0) {
                IbmiDspField *system;
                dsp_columns(line, line_len, 39, 41, 1, length_text,
                            sizeof(length_text));
                if (length_text[0] != '\0'
                        && dsp_parse_uint(length_text, &row) != 0) {
                    set_error(err, err_size, path, line_number,
                              "invalid system-field row");
                    return -1;
                }
                dsp_columns(line, line_len, 42, 44, 1, dec_text,
                            sizeof(dec_text));
                if (dec_text[0] != '\0'
                        && dsp_parse_uint(dec_text, &col) != 0) {
                    set_error(err, err_size, path, line_number,
                              "invalid system-field column");
                    return -1;
                }
                system = dsp_add_entry(format, IBMI_DSP_ENTRY_SYSTEM, word,
                                       line_number, err, err_size, path);
                if (system == NULL) {
                    return -1;
                }
                system->row = (uint16_t)row;
                system->col = (uint16_t)col;
                system->type = word[0] == 'D' ? 'L' : (word[0] == 'T' ? 'T' : 'A');
                system->buffer_type = system->type;
                system->length = (uint16_t)(word[0] == 'T' ? 8 : 10);
                system->buffer_length = system->length;
                system->indicator_count = line_ind_count;
                memcpy(system->indicators, line_inds,
                       line_ind_count * sizeof(line_inds[0]));
                *last_entry = (int)format->field_count - 1;
                dsp_columns(line, line_len, 45, (unsigned)line_len, 1,
                            area, sizeof(area));
                cursor = area;
                (void)take_word(&cursor, word, sizeof(word));
                skip_space(&cursor);
                if (dsp_parse_keyword_area(file, format, NULL, system,
                                           line_inds, line_ind_count,
                                           cursor, line_number, err,
                                           err_size, path) != 0) {
                    return -1;
                }
                return 0;
            }
        }
    }
    return dsp_parse_keyword_area(file, format, NULL, last, line_inds,
                                  line_ind_count, area, line_number,
                                  err, err_size, path);
}

static unsigned dsp_date_length(const char *datfmt)
{
    if (strcmp(datfmt, "*USA") == 0 || strcmp(datfmt, "*EUR") == 0
            || strcmp(datfmt, "*MDY") == 0 || strcmp(datfmt, "*DMY") == 0
            || strcmp(datfmt, "*YMD") == 0) {
        return 8;
    }
    return 10;
}

typedef struct {
    const char *path;
    IbmiStoreField *fields;
    size_t field_count;
    int state; /* 0 = unparsed, 1 = parsed, -1 = failed */
} DspRefCache;

static const IbmiStoreField *dsp_lookup_ref_field(const char *ref_file,
                                                  const char *field_name,
                                                  const char *const *ref_paths,
                                                  size_t ref_count,
                                                  DspRefCache *cache,
                                                  size_t cache_count,
                                                  char *err, size_t err_size,
                                                  const char *path,
                                                  unsigned line_number)
{
    size_t i, j;
    char name[IBMI_STORE_MAX_NAME];
    int found_path = 0;
    for (i = 0; i < cache_count; i++) {
        object_name_from_path(cache[i].path, name, sizeof(name));
        if (ref_name_matches(name, ref_file)) {
            found_path = 1;
            if (cache[i].state == 0) {
                char ref_err[512];
                (void)atomic_fetch_add_explicit(&dds_allocations, 1u, memory_order_relaxed);
                if (dds_parse_ref_fields(cache[i].path, ref_paths,
                                         ref_count, 0u, 1,
                                         &cache[i].fields,
                                         &cache[i].field_count,
                                         ref_err, sizeof(ref_err)) != 0) {
                    cache[i].state = -1;
                    {
                        char message[640];
                        (void)snprintf(message, sizeof(message),
                                       "cannot parse REFFLD file %s: %s",
                                       ref_file, ref_err);
                        set_error(err, err_size, path, line_number, message);
                    }
                    return NULL;
                }
                cache[i].state = 1;
            }
            if (cache[i].state < 0) {
                char message[128];
                (void)snprintf(message, sizeof(message),
                               "REFFLD file %s is unusable", ref_file);
                set_error(err, err_size, path, line_number, message);
                return NULL;
            }
            for (j = 0; j < cache[i].field_count; j++) {
                if (strcmp(cache[i].fields[j].name, field_name) == 0) {
                    return &cache[i].fields[j];
                }
            }
            {
                char message[192];
                (void)snprintf(message, sizeof(message),
                               "referenced field %s is absent from %s",
                               field_name, ref_file);
                set_error(err, err_size, path, line_number, message);
            }
            return NULL;
        }
    }
    if (!found_path) {
        char message[192];
        (void)snprintf(message, sizeof(message),
                       "REFFLD file %s was not supplied with --ref",
                       ref_file);
        set_error(err, err_size, path, line_number, message);
    }
    return NULL;
}

/* DDS numeric fields occupy more screen positions than their digit count
 * when the edit code adds a decimal point or comma positions.  Native
 * captures (task 166) show 7P 2 as 9 positions and 9P 2 as 12; 5P 0
 * with EDTCDE(2) is 6 and with EDTCDE(Z) is 5. */
static uint16_t dsp_numeric_display_length(const IbmiDspField *field)
{
    uint32_t digits = field->digits != 0 ? field->digits : field->length;
    uint32_t decimals = field->decimals;
    uint32_t whole = digits > decimals ? digits - decimals : 0;
    int commas = 0;
    const char *code = field->edit_code;
    if (code[0] == 'Z' || code[0] == 'z') {
        return (uint16_t)(digits + (decimals != 0 ? 1u : 0u));
    }
    if (decimals != 0) {
        /* Native widths: 4P 2 is 6, 7P 2 is 9, 9P 2 is 12.  The field
         * reserves the decimal point, the decimal digits and one comma
         * position beyond six whole digits. */
        uint16_t width = (uint16_t)(digits + 2);
        if (whole > 6) {
            width++;
        }
        return width;
    }
    if (code[0] == '2' || code[0] == '4' || code[0] == 'B'
            || code[0] == 'b' || code[0] == 'D' || code[0] == 'd'
            || code[0] == 'K' || code[0] == 'k' || code[0] == 'M'
            || code[0] == 'm') {
        commas = 1;
    }
    if (commas && whole > 3) {
        whole += (whole - 1) / 3;
    }
    return (uint16_t)(whole + decimals + (decimals != 0 ? 1u : 0u));
}

static int dsp_finalize_field(IbmiDspFile *file, IbmiDspField *field,
                              const char *const *ref_paths, size_t ref_count,
                              DspRefCache *cache, size_t cache_count,
                              char *err, size_t err_size)
{
    if (field->is_reference) {
        const IbmiStoreField *src;
        const char *ref_name = field->reference[0] != '\0'
                             ? field->reference : field->name;
        const char *ref_file = field->ref_file[0] != '\0'
                             ? field->ref_file : file->ref_file;
        if (ref_name[0] == '\0' || ref_file[0] == '\0') {
            set_error(err, err_size, file->path, field->line,
                      "reference field has no REFFLD file");
            return -1;
        }
        src = dsp_lookup_ref_field(ref_file, ref_name, ref_paths, ref_count,
                                   cache, cache_count, err, err_size,
                                   file->path, field->line);
        if (src == NULL) {
            return -1;
        }
        if (!(field->reference[0] != '\0')) {
            (void)copy_name(field->reference, sizeof(field->reference),
                            ref_name);
        }
        if (!(field->ref_file[0] != '\0')) {
            (void)copy_name(field->ref_file, sizeof(field->ref_file),
                            ref_file);
        }
        if (src->type == IBMI_FIELD_CHAR) {
            if (field->has_declared_type
                    && (field->type != 0 && field->type != 'A')) {
                set_error(err, err_size, file->path, field->line,
                          "REFFLD type override is unsupported");
                return -1;
            }
            if (field->has_declared_type && field->length != 0
                    && field->length != src->length) {
                set_error(err, err_size, file->path, field->line,
                          "REFFLD length override is unsupported");
                return -1;
            }
            field->type = 'A';
            field->buffer_type = 'A';
            field->length = (uint16_t)src->length;
            field->digits = 0;
            field->decimals = 0;
            field->buffer_length = (uint16_t)src->length;
        } else if (src->type == IBMI_FIELD_PACKED
                   || src->type == IBMI_FIELD_ZONED) {
            uint32_t digits = src->digits != 0 ? src->digits : src->length;
            if (field->has_declared_type
                    && (field->type == 'A' || field->type == 'L'
                        || field->type == 'T' || field->type == 'Z')) {
                set_error(err, err_size, file->path, field->line,
                          "REFFLD type override is unsupported");
                return -1;
            }
            if (field->has_declared_type && field->length != 0
                    && field->length != digits) {
                set_error(err, err_size, file->path, field->line,
                          "REFFLD digit-count override is unsupported");
                return -1;
            }
            if (field->has_declared_type && field->decimals != 0
                    && field->decimals != src->decimals) {
                set_error(err, err_size, file->path, field->line,
                          "REFFLD decimal override is unsupported");
                return -1;
            }
            field->type = (char)src->type;
            field->buffer_type = 'S';
            field->digits = (uint16_t)digits;
            field->decimals = (uint16_t)src->decimals;
            field->length = dsp_numeric_display_length(field);
            field->buffer_length = (uint16_t)digits;
        } else if (src->type == IBMI_FIELD_DATE
                   || src->type == IBMI_FIELD_TIME
                   || src->type == IBMI_FIELD_TIMESTAMP) {
            unsigned length = src->type == IBMI_FIELD_DATE
                    ? dsp_date_length(field->datfmt)
                    : src->type == IBMI_FIELD_TIME ? 8u : 26u;
            field->type = (char)src->type;
            field->buffer_type = (char)src->type;
            field->digits = 0;
            field->decimals = 0;
            field->length = (uint16_t)length;
            field->buffer_length = (uint16_t)length;
        } else {
            set_error(err, err_size, file->path, field->line,
                      "unsupported REFFLD base type");
            return -1;
        }
        return 0;
    }

    if (field->type == 0) {
        if (field->length == 0) {
            set_error(err, err_size, file->path, field->line,
                      "field has no type or length");
            return -1;
        }
        field->type = 'A';
    }
    if (field->type == 'A') {
        field->buffer_type = 'A';
        field->digits = 0;
        field->decimals = 0;
        field->buffer_length = field->length;
    } else if (field->type == 'Y' || field->type == 'S'
               || field->type == 'P') {
        uint16_t digits = field->length;
        field->buffer_type = 'S';
        field->digits = digits;
        field->buffer_length = digits;
        field->length = dsp_numeric_display_length(field);
    } else if (field->type == 'L' || field->type == 'T'
               || field->type == 'Z') {
        unsigned length = field->type == 'L'
                ? dsp_date_length(field->datfmt)
                : field->type == 'T' ? 8u : 26u;
        field->buffer_type = field->type;
        field->digits = 0;
        field->decimals = 0;
        field->length = (uint16_t)length;
        field->buffer_length = (uint16_t)length;
    } else {
        set_error(err, err_size, file->path, field->line,
                  "unsupported display-field type");
        return -1;
    }
    return 0;
}

static int dsp_finalize(IbmiDspFile *file, const char *const *ref_paths,
                        size_t ref_count, char *err, size_t err_size)
{
    DspRefCache *cache = NULL;
    size_t i, j;
    int rc = 0;
    if (ref_count != 0) {
        cache = (DspRefCache *)calloc(ref_count, sizeof(DspRefCache));
        if (cache == NULL) {
            set_error(err, err_size, file->path, 0, "out of memory");
            return -1;
        }
        (void)atomic_fetch_add_explicit(&dds_allocations, 1u, memory_order_relaxed);
        for (i = 0; i < ref_count; i++) {
            cache[i].path = ref_paths[i];
        }
    }
    for (i = 0; i < file->format_count && rc == 0; i++) {
        IbmiDspFormat *format = &file->formats[i];
        uint32_t offset = 0;
        for (j = 0; j < format->field_count; j++) {
            IbmiDspField *field = &format->fields[j];
            if (field->entry_kind != IBMI_DSP_ENTRY_FIELD) {
                field->buffer_offset = -1;
                continue;
            }
            if (dsp_finalize_field(file, field, ref_paths, ref_count,
                                   cache, ref_count, err, err_size) != 0) {
                rc = -1;
                break;
            }
            if (offset > 65535u - field->buffer_length) {
                set_error(err, err_size, file->path, field->line,
                          "record-format buffer exceeds 65535 bytes");
                rc = -1;
                break;
            }
            field->buffer_offset = (int32_t)offset;
            field->layout_status = IBMI_DSP_PROVISIONAL;
            offset += field->buffer_length;
        }
        if (rc == 0) {
            size_t k;
            format->buffer_length = (uint16_t)offset;
            format->layout_status = IBMI_DSP_PROVISIONAL;
            for (k = 0; k < file->key_count; k++) {
                dsp_record_condition_inds(format, &file->keys[k].condition);
                dsp_record_ind_sorted(format->response_inds,
                                      &format->response_ind_count,
                                      file->keys[k].response_indicator);
            }
            for (k = 0; k < format->key_count; k++) {
                dsp_record_condition_inds(format, &format->keys[k].condition);
                dsp_record_ind_sorted(format->response_inds,
                                      &format->response_ind_count,
                                      format->keys[k].response_indicator);
            }
            for (k = 0; k < file->effect_count; k++) {
                dsp_record_condition_inds(format, &file->effects[k].condition);
                dsp_record_ind_sorted(format->response_inds,
                                      &format->response_ind_count,
                                      file->effects[k].response_indicator);
            }
            for (k = 0; k < format->effect_count; k++) {
                dsp_record_condition_inds(format,
                                          &format->effects[k].condition);
                dsp_record_ind_sorted(format->response_inds,
                                      &format->response_ind_count,
                                      format->effects[k].response_indicator);
            }
        }
    }
    if (cache != NULL) {
        for (i = 0; i < ref_count; i++) {
            free(cache[i].fields);
        }
        free(cache);
    }
    if (rc != 0) {
        return -1;
    }

    /* Pair each subfile record format with its SFLCTL control format. */
    for (i = 0; i < file->format_count; i++) {
        IbmiDspFormat *format = &file->formats[i];
        if (format->is_sflctl) {
            uint16_t sfl_index = UINT16_MAX;
            if (format->sfl_name[0] == '\0') {
                set_error(err, err_size, file->path, format->line,
                          "SFLCTL has no subfile record format");
                return -1;
            }
            for (j = 0; j < file->format_count; j++) {
                if (strcmp(file->formats[j].name, format->sfl_name) == 0) {
                    sfl_index = (uint16_t)j;
                    break;
                }
            }
            if (sfl_index == UINT16_MAX
                    || !file->formats[sfl_index].is_sfl) {
                char message[128];
                (void)snprintf(message, sizeof(message),
                               "SFLCTL target %s is not an SFL format",
                               format->sfl_name);
                set_error(err, err_size, file->path, format->line, message);
                return -1;
            }
            if (strcmp(file->formats[sfl_index].sflctl_name,
                       format->name) != 0
                    && file->formats[sfl_index].sflctl_name[0] != '\0') {
                set_error(err, err_size, file->path, format->line,
                          "an SFL format has two SFLCTL records");
                return -1;
            }
            (void)copy_name(file->formats[sfl_index].sflctl_name,
                            sizeof(file->formats[sfl_index].sflctl_name),
                            format->name);
            file->formats[sfl_index].sflpag = format->sflpag;
            file->formats[sfl_index].sflsiz = format->sflsiz;
            if (format->sflpag == 0 || format->sflsiz == 0
                    || format->sflpag > format->sflsiz) {
                set_error(err, err_size, file->path, format->line,
                          "SFLPAG/SFLSIZ are inconsistent");
                return -1;
            }
        }
    }
    for (i = 0; i < file->format_count; i++) {
        IbmiDspFormat *format = &file->formats[i];
        if (format->is_sfl && format->sflctl_name[0] == '\0') {
            char message[128];
            (void)snprintf(message, sizeof(message),
                           "subfile format %s has no SFLCTL record",
                           format->name);
            set_error(err, err_size, file->path, format->line, message);
            return -1;
        }
    }
    return 0;
}

static int dsp_has_unclosed_quote(const char *line, size_t len)
{
    size_t i;
    int in_q = 0;
    if (len <= 44u) {
        return 0;
    }
    for (i = 44u; i < len; i++) {
        if (line[i] == '\'') {
            if (in_q && i + 1u < len && line[i + 1u] == '\'') {
                i++;
                continue;
            }
            in_q = !in_q;
        }
    }
    return in_q;
}

static int dsp_line_continues(const char *line, size_t len)
{
    size_t i = len;
    while (i > 0 && (line[i - 1] == ' ' || line[i - 1] == '\t'
                     || line[i - 1] == '\r')) {
        i--;
    }
    return (i > 0 && (line[i - 1] == '-' || line[i - 1] == '+'))
        || dsp_has_unclosed_quote(line, len);
}

static int dsp_append_continuation(char *logical, size_t *used,
                                   size_t cap, const char *physical,
                                   size_t physical_len,
                                   int in_quote, char cont_ch)
{
    const char *p = physical;
    size_t eff_len = physical_len;
    size_t i;
    int is_col6_fmt = 0;

    while (eff_len > 0 && (physical[eff_len - 1] == '\r')) {
        eff_len--;
    }
    if (eff_len >= 6 && (physical[5] == 'A' || physical[5] == 'a')
            && physical[0] != 'A' && physical[0] != 'a') {
        is_col6_fmt = 1;
        if (eff_len > 80) eff_len = 80;
    } else if (eff_len >= 1 && (physical[0] == 'A' || physical[0] == 'a')
               && (eff_len == 1 || physical[1] == ' ' || physical[1] == '\t')) {
        if (eff_len > 75) eff_len = 75;
    }

    if (in_quote && cont_ch == '-' && is_col6_fmt && eff_len > 44) {
        /* IBM i DDS '-': inside a quoted literal, continue at col 45 (index 44) */
        p = physical + 44;
        i = eff_len - 44;
    } else {
        if (is_col6_fmt) {
            p = physical + 6;
            i = eff_len - 6;
        } else if (eff_len >= 1 && (physical[0] == 'A' || physical[0] == 'a')
                   && (eff_len == 1 || physical[1] == ' ' || physical[1] == '\t')) {
            p = physical + 1;
            i = eff_len - 1;
        } else {
            p = physical;
            i = eff_len;
        }
        while (i > 0 && (*p == ' ' || *p == '\t')) {
            p++;
            i--;
        }
    }
    if (!in_quote && *used > 0 && logical[*used - 1] != ' ' && i > 0) {
        if (*used + 1 >= cap) {
            return -1;
        }
        logical[(*used)++] = ' ';
    }
    if (*used + i + 1 >= cap) {
        return -1;
    }
    memcpy(logical + *used, p, i);
    *used += i;
    logical[*used] = '\0';
    return 0;
}

int ibmi_dsp_parse_file(IbmiDspFile *out, const char *dds_path,
                        const char *const *ref_paths, size_t ref_count,
                        char *err, size_t err_size)
{
    char *data = NULL;
    char *copy = NULL;
    char *cursor;
    size_t data_size = 0;
    char logical[DDS_LINE_MAX];
    unsigned line_number = 0;
    unsigned logical_line = 0;
    IbmiDspFormat *format = NULL;
    int have_format = 0;
    int last_entry = -1;
    if (out == NULL || dds_path == NULL
            || (ref_count != 0 && ref_paths == NULL)) {
        if (err_size != 0) {
            (void)snprintf(err, err_size, "invalid DSPF parser arguments");
        }
        return -1;
    }
    if (err_size != 0) {
        err[0] = '\0';
    }
    memset(out, 0, sizeof(*out));
    out->rows = IBMI_DSP_SCREEN_ROWS;
    out->cols = IBMI_DSP_SCREEN_COLS;
    out->layout_status = IBMI_DSP_PROVISIONAL;
    if (strlen(dds_path) >= sizeof(out->path)) {
        set_error(err, err_size, dds_path, 0, "DDS path is too long");
        return -1;
    }
    strcpy(out->path, dds_path);
    object_name_from_path(dds_path, out->name, sizeof(out->name));
    if (read_source(dds_path, &data, &data_size, err, err_size) != 0) {
        return -1;
    }
    sha256_hex((const unsigned char *)data, data_size, out->digest);
    copy = malloc(data_size + 1);
    if (copy == NULL) {
        free(data);
        set_error(err, err_size, dds_path, 0, "out of memory");
        return -1;
    }
    dds_allocations++;
    memcpy(copy, data, data_size);
    copy[data_size] = '\0';
    free(data);

    cursor = copy;
    while (cursor != NULL) {
        char *physical = cursor;
        char *newline = strchr(cursor, '\n');
        size_t physical_len;
        size_t used = 0;
        if (newline == NULL) {
            cursor = NULL;
        } else {
            *newline = '\0';
            cursor = newline + 1;
        }
        line_number++;
        physical_len = strlen(physical);
        while (physical_len > 0 && physical[physical_len - 1] == '\r') {
            physical[--physical_len] = '\0';
        }
        if (physical_len >= DDS_LINE_MAX) {
            set_error(err, err_size, dds_path, line_number,
                      "DDS source line is too long");
            free(copy);
            return -1;
        }
        logical_line = line_number;
        if ((physical[0] == 'A' || physical[0] == 'a')
                && (physical_len == 1 || physical[1] == ' ' || physical[1] == '*')
                && physical_len + 5 < sizeof(logical)) {
            if (physical_len > 75) physical_len = 75;
            memcpy(logical, "     ", 5);
            memcpy(logical + 5, physical, physical_len);
            logical[5 + physical_len] = '\0';
            used = physical_len + 5;
        } else {
            if (physical_len > 80) physical_len = 80;
            memcpy(logical, physical, physical_len);
            logical[physical_len] = '\0';
            used = physical_len;
        }
        if (used < 6
                || (logical[5] != 'A' && logical[5] != 'a' && logical[5] != ' ')
                || (used > 6 && logical[6] == '*')) {
            continue;
        }
        while (dsp_line_continues(logical, used)) {
            char *next;
            size_t next_len;
            size_t i = used;
            char cont_ch = 0;
            int in_quote = 0;
            while (i > 0 && (logical[i - 1] == ' ' || logical[i - 1] == '\t'
                             || logical[i - 1] == '\r')) {
                i--;
            }
            if (i > 0 && (logical[i - 1] == '-' || logical[i - 1] == '+')) {
                cont_ch = logical[i - 1];
                i--;
                in_quote = dsp_has_unclosed_quote(logical, i);
                if (!in_quote) {
                    while (i > 0 && (logical[i - 1] == ' ' || logical[i - 1] == '\t')) {
                        i--;
                    }
                }
                logical[i] = '\0';
                used = i;
            } else if (dsp_has_unclosed_quote(logical, used)) {
                in_quote = 1;
                logical[i] = '\0';
                used = i;
            } else {
                break;
            }
            for (;;) {
                const char *cp;
                if (cursor == NULL) {
                    set_error(err, err_size, dds_path, logical_line,
                              "DDS continuation has no next line");
                    free(copy);
                    return -1;
                }
                next = cursor;
                newline = strchr(cursor, '\n');
                if (newline == NULL) {
                    cursor = NULL;
                } else {
                    *newline = '\0';
                    cursor = newline + 1;
                }
                line_number++;
                next_len = strlen(next);
                while (next_len > 0 && next[next_len - 1] == '\r') {
                    next[--next_len] = '\0';
                }
                /* Skip interleaved A* comment lines during continuation */
                if (next_len >= 7
                        && (next[5] == 'A' || next[5] == 'a' || next[5] == ' ')
                        && next[6] == '*') {
                    continue;
                }
                cp = next;
                while (*cp == ' ' || *cp == '\t') cp++;
                if (*cp == '*' || ((cp[0] == 'A' || cp[0] == 'a') && cp[1] == '*')) {
                    continue;
                }
                break;
            }
            if (next_len >= DDS_LINE_MAX
                    || dsp_append_continuation(logical, &used,
                                               sizeof(logical), next,
                                               next_len, in_quote, cont_ch) != 0) {
                set_error(err, err_size, dds_path, line_number,
                          "DDS continuation line is too long");
                free(copy);
                return -1;
            }
        }
        if (dsp_parse_line(out, &format, &have_format, &last_entry,
                           logical, used, logical_line, err, err_size,
                           dds_path) != 0) {
            free(copy);
            return -1;
        }
    }
    free(copy);
    if (!have_format || out->format_count == 0) {
        set_error(err, err_size, dds_path, 0,
                  "no display record format declaration");
        return -1;
    }
    if (out->rows == 0) {
        out->rows = IBMI_DSP_SCREEN_ROWS;
    }
    if (out->cols == 0) {
        out->cols = IBMI_DSP_SCREEN_COLS;
    }
    return dsp_finalize(out, ref_paths, ref_count, err, err_size);
}

const IbmiDspFormat *ibmi_dsp_find_format(const IbmiDspFile *file,
                                          const char *name)
{
    size_t i;
    if (file == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < file->format_count; i++) {
        if (strcasecmp(file->formats[i].name, name) == 0) {
            return &file->formats[i];
        }
    }
    return NULL;
}

const IbmiDspField *ibmi_dsp_find_field(const IbmiDspFormat *format,
                                        const char *name)
{
    size_t i;
    if (format == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < format->field_count; i++) {
        if (strcasecmp(format->fields[i].name, name) == 0) {
            return &format->fields[i];
        }
    }
    return NULL;
}

static void dsp_refresh_layout_status(IbmiDspFile *file)
{
    size_t i, j;
    int file_proven = 1;
    for (i = 0; i < file->format_count; i++) {
        IbmiDspFormat *format = &file->formats[i];
        int visible = 0;
        int proven = 1;
        for (j = 0; j < format->field_count; j++) {
            IbmiDspField *field = &format->fields[j];
            if (field->entry_kind != IBMI_DSP_ENTRY_FIELD) {
                continue;
            }
            if (field->row == 0 || field->usage == IBMI_DSP_USAGE_HIDDEN) {
                continue;
            }
            visible++;
            if (field->layout_status != IBMI_DSP_PROVEN) {
                proven = 0;
            }
        }
        if (visible == 0) {
            /* No visible data fields (a key/literal format): nothing
             * beyond the already-proven literals to establish. */
            format->layout_status = IBMI_DSP_PROVEN;
        } else if (!proven) {
            format->layout_status = IBMI_DSP_PROVISIONAL;
            file_proven = 0;
        } else {
            format->layout_status = IBMI_DSP_PROVEN;
        }
    }
    file->layout_status = file_proven ? IBMI_DSP_PROVEN
                                      : IBMI_DSP_PROVISIONAL;
}

int ibmi_dsp_apply_native_layout(IbmiDspFile *file, const char *table_path,
                                 char *err, size_t err_size)
{
    FILE *table;
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    int have_header = 0;
    if (file == NULL || table_path == NULL) {
        if (err_size != 0) {
            (void)snprintf(err, err_size, "invalid native layout arguments");
        }
        return -1;
    }
    table = fopen(table_path, "r");
    if (table == NULL) {
        if (err_size != 0) {
            (void)snprintf(err, err_size, "%s: %s", table_path,
                           strerror(errno));
        }
        return -1;
    }
    while ((got = getline(&line, &cap, table)) >= 0) {
        char *v[12];
        size_t n = 0;
        char *p = line;
        if (got == 0 || line[0] == '#') {
            continue;
        }
        while (n < 12) {
            char *tab;
            size_t len;
            v[n++] = p;
            tab = strchr(p, '\t');
            if (tab == NULL) {
                break;
            }
            *tab = '\0';
            p = tab + 1;
            len = strlen(v[n - 1]);
            while (len != 0
                    && (v[n - 1][len - 1] == '\n'
                        || v[n - 1][len - 1] == '\r')) {
                v[n - 1][--len] = '\0';
            }
        }
        {
            size_t last = strlen(v[n - 1]);
            while (last != 0 && (v[n - 1][last - 1] == '\n'
                                 || v[n - 1][last - 1] == '\r')) {
                v[n - 1][--last] = '\0';
            }
        }
        if (!have_header) {
            have_header = 1;
            continue;
        }
        if (n < 11 || strcmp(v[0], "screen") == 0) {
            continue;
        }
        if (strcasecmp(v[1], file->name) != 0
                || strcmp(v[10], "match") != 0
                || v[3][0] == '\0') {
            continue;
        }
        {
            size_t i, j;
            for (i = 0; i < file->format_count; i++) {
                IbmiDspFormat *format = &file->formats[i];
                if (strcasecmp(format->name, v[2]) != 0) {
                    continue;
                }
                for (j = 0; j < format->field_count; j++) {
                    IbmiDspField *field = &format->fields[j];
                    if (field->entry_kind == IBMI_DSP_ENTRY_FIELD
                            && strcasecmp(field->name, v[3]) == 0) {
                        field->layout_status = IBMI_DSP_PROVEN;
                    }
                }
            }
        }
    }
    free(line);
    (void)fclose(table);
    dsp_refresh_layout_status(file);
    return 0;
}
