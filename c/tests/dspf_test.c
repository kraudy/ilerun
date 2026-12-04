#define _POSIX_C_SOURCE 200809L
#include "ibmi_dsp.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CHECK(test) do { \
    if (!(test)) { \
        fprintf(stderr, "dspf test failed at %s:%d: %s\n", \
                __FILE__, __LINE__, #test); \
        return -1; \
    } \
} while (0)

typedef struct {
    char **items;
    size_t count;
    size_t capacity;
} Paths;

static int paths_add(Paths *paths, const char *path)
{
    char *copy;
    if (paths->count == paths->capacity) {
        size_t capacity = paths->capacity == 0 ? 32 : paths->capacity * 2;
        char **items = (char **)realloc(paths->items,
                                        capacity * sizeof(char *));
        if (items == NULL) {
            return -1;
        }
        paths->items = items;
        paths->capacity = capacity;
    }
    copy = strdup(path);
    if (copy == NULL) {
        return -1;
    }
    paths->items[paths->count++] = copy;
    return 0;
}

static void paths_free(Paths *paths)
{
    size_t i;
    for (i = 0; i < paths->count; i++) {
        free(paths->items[i]);
    }
    free(paths->items);
    memset(paths, 0, sizeof(*paths));
}

static int suffix(const char *name, const char *tail)
{
    size_t n = strlen(name);
    size_t t = strlen(tail);
    return n >= t && strcasecmp(name + n - t, tail) == 0;
}

static void collect(const char *dir, Paths *pf, Paths *dspf, unsigned depth)
{
    DIR *d;
    struct dirent *entry;
    if (depth > 8) {
        return;
    }
    d = opendir(dir);
    if (d == NULL) {
        return;
    }
    while ((entry = readdir(d)) != NULL) {
        char path[IBMI_DSP_MAX_PATH];
        struct stat st;
        if (strcmp(entry->d_name, ".") == 0
                || strcmp(entry->d_name, "..") == 0
                || entry->d_name[0] == '.') {
            continue;
        }
        if (snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name)
                >= (int)sizeof(path) || lstat(path, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            collect(path, pf, dspf, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            if (suffix(entry->d_name, ".pf.dds")
                    || suffix(entry->d_name, ".lf.dds")) {
                (void)paths_add(pf, path);
            } else if (suffix(entry->d_name, ".dspf.dds")) {
                (void)paths_add(dspf, path);
            }
        }
    }
    closedir(d);
}

static int fixture_exists(const char *dir, const char *name)
{
    char path[IBMI_DSP_MAX_PATH];
    struct stat st;
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path)) {
        return 0;
    }
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static const char *find_fixture_dir(void)
{
    static const char *const candidates[] = {
        "tests/dspf",
        "c/tests/dspf"
    };
    const char *env = getenv("DSPF_FIXTURE_DIR");
    size_t i;
    if (env != NULL && env[0] != '\0') {
        return env;
    }
    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (fixture_exists(candidates[i], "ORD100D.DSPF.dds")
                && fixture_exists(candidates[i], "ORD101D.DSPF.dds")) {
            return candidates[i];
        }
    }
    return NULL;
}

static int compare_strings(const void *a, const void *b)
{
    const char *const *pa = (const char *const *)a;
    const char *const *pb = (const char *const *)b;
    return strcmp(*pa, *pb);
}

static IbmiDspFile *parse_file(const char *path, const Paths *pf,
                               char *err, size_t err_size)
{
    IbmiDspFile *file = ibmi_dsp_file_new();
    if (file == NULL) {
        return NULL;
    }
    if (ibmi_dsp_parse_file(file, path, (const char *const *)pf->items,
                            pf->count, err, err_size) != 0) {
        ibmi_dsp_file_free(file);
        return NULL;
    }
    return file;
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash == NULL ? path : slash + 1;
}

static int test_all(const char *root, const Paths *pf, const Paths *dspf)
{
    static const struct {
        const char *name;
        unsigned formats;
        unsigned fields;
    } expected[] = {
        { "ART200D", 5, 22 }, { "ART201D", 4, 14 }, { "ART202D", 4, 14 },
        { "ART301D", 3, 9 }, { "COU200D", 4, 8 }, { "CUS301D", 3, 8 },
        { "FAM301D", 4, 8 }, { "ORD100D", 5, 27 }, { "ORD101D", 4, 30 },
        { "ORD201D", 3, 10 }, { "ORD202D", 3, 18 }
    };
    size_t i, j;
    unsigned total_formats = 0, total_fields = 0;
    CHECK(dspf->count == 11);
    for (i = 0; i < dspf->count; i++) {
        char err[1024];
        IbmiDspFile *file = parse_file(dspf->items[i], pf, err, sizeof(err));
        unsigned fields = 0;
        CHECK(file != NULL);
        for (j = 0; j < file->format_count; j++) {
            size_t k;
            for (k = 0; k < file->formats[j].field_count; k++) {
                if (file->formats[j].fields[k].entry_kind
                        == IBMI_DSP_ENTRY_FIELD) {
                    fields++;
                }
            }
        }
        total_formats += file->format_count;
        total_fields += fields;
        for (j = 0; j < sizeof(expected) / sizeof(expected[0]); j++) {
            if (strcmp(base_name(dspf->items[i]), expected[j].name) == 0
                    || strncmp(base_name(dspf->items[i]), expected[j].name,
                               strlen(expected[j].name)) == 0) {
                CHECK(file->format_count == expected[j].formats);
                CHECK(fields == expected[j].fields);
                break;
            }
        }
        ibmi_dsp_file_free(file);
    }
    CHECK(total_formats == 42);
    CHECK(total_fields == 168);
    (void)root;
    return 0;
}

static int check_object_tsv(const IbmiDspFile *file)
{
    const char *dir = find_fixture_dir();
    char path[IBMI_DSP_MAX_PATH];
    FILE *f = NULL;
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    if (dir != NULL && snprintf(path, sizeof(path), "%s/ord100d-object.tsv", dir) < (int)sizeof(path)) {
        f = fopen(path, "r");
    }
    if (f == NULL) {
        f = fopen("tests/dspf/ord100d-object.tsv", "r");
    }
    if (f == NULL) {
        /* The test may be started from the repository root. */
        f = fopen("c/tests/dspf/ord100d-object.tsv", "r");
    }
    CHECK(f != NULL);
    while ((got = getline(&line, &cap, f)) >= 0) {
        char *save = NULL, *v[8];
        size_t n = 0;
        char *p = line;
        if (got == 0 || line[0] == '#') {
            continue;
        }
        while (n < 8) {
            v[n] = strtok_r(n == 0 ? p : NULL, "\t\r\n", &save);
            if (v[n] == NULL) {
                break;
            }
            n++;
        }
        if (n < 4) {
            continue;
        }
        if (strcmp(v[0], "buffer") == 0 && n >= 5) {
            const IbmiDspFormat *fmt;
            if (strcmp(v[1], file->name) != 0) {
                continue;
            }
            fmt = ibmi_dsp_find_format(file, v[2]);
            CHECK(fmt != NULL);
            CHECK(fmt->buffer_length == (unsigned)strtoul(v[3], NULL, 10));
            CHECK(strcmp(v[4], "provisional") == 0);
            CHECK(fmt->layout_status == IBMI_DSP_PROVISIONAL);
        } else if (strcmp(v[0], "field") == 0 && n >= 7) {
            const IbmiDspFormat *fmt;
            const IbmiDspField *x;
            if (strcmp(v[1], file->name) != 0) {
                continue;
            }
            fmt = ibmi_dsp_find_format(file, v[2]);
            CHECK(fmt != NULL);
            x = ibmi_dsp_find_field(fmt, v[3]);
            CHECK(x != NULL);
            CHECK(x->buffer_offset == (int)strtol(v[4], NULL, 10));
            CHECK(x->buffer_length == (unsigned)strtoul(v[5], NULL, 10));
            CHECK(strcmp(v[6], "provisional") == 0);
            CHECK(x->layout_status == IBMI_DSP_PROVISIONAL);
        }
    }
    free(line);
    CHECK(fclose(f) == 0);
    return 0;
}

static int test_ord100d(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    const IbmiDspFormat *ctl, *sfl;
    const IbmiDspField *f;
    CHECK(file != NULL);
    CHECK(file->format_count == 5);
    CHECK(file->layout_status == IBMI_DSP_PROVISIONAL);
    CHECK(ibmi_dsp_total_keys(file) == 4);
    CHECK(file->key_count == 2);
    ctl = ibmi_dsp_find_format(file, "CTL01");
    sfl = ibmi_dsp_find_format(file, "SFL01");
    CHECK(ctl != NULL && sfl != NULL);
    CHECK(check_object_tsv(file) == 0);
    CHECK(ctl->sflpag == 14 && ctl->sflsiz == 15);
    CHECK(strcmp(ctl->sfl_name, "SFL01") == 0);
    CHECK(strcmp(sfl->sflctl_name, "CTL01") == 0);
    CHECK(sfl->sflpag == 14 && sfl->sflsiz == 15);
    f = ibmi_dsp_find_field(ctl, "RRB01");
    CHECK(f != NULL && f->usage == IBMI_DSP_USAGE_HIDDEN);
    CHECK(f->sflrcdnbr == 1);
    {
        char err[256];
        CHECK(ibmi_dsp_require_proven_layout(file, err, sizeof(err)) != 0);
        CHECK(strstr(err, "provisional layout cannot be used as proven guest layout")
              != NULL);
    }
    /* F3 -> 0x33 is the planted-defect row against eb14125 (0xF1+key = 0xF4). */
    CHECK(ibmi_dsp_aid_value("F3") == 0x33);
    CHECK(ibmi_dsp_aid_value("F8") == 0x38);
    CHECK(ibmi_dsp_aid_value("Enter") == 0xF1);
    CHECK(ibmi_dsp_aid_value("Help") == 0xF3);
    CHECK(file->keys[0].kind == 'A' && file->keys[0].key == 3
          && file->keys[0].aid == 0x33
          && file->keys[0].response_indicator == 3);
    CHECK(file->keys[1].kind == 'A' && file->keys[1].key == 12
          && file->keys[1].aid == 0x3C
          && file->keys[1].response_indicator == 12);
    CHECK(ctl->key_count == 2);
    CHECK(ctl->keys[0].kind == 'F' && ctl->keys[0].key == 6
          && ctl->keys[0].aid == 0x36
          && ctl->keys[0].response_indicator == 6);
    CHECK(ctl->keys[1].kind == 'F' && ctl->keys[1].key == 8
          && ctl->keys[1].aid == 0x38
          && ctl->keys[1].response_indicator == 8);
    {
        size_t i;
        int saw_pagedown = 0, saw_sflnxtchg = 0, saw_change = 0;
        for (i = 0; i < sfl->effect_count; i++) {
            if (sfl->effects[i].kind == IBMI_DSP_EFFECT_SFLNXTCHG) {
                saw_sflnxtchg = 1;
                CHECK(sfl->effects[i].condition.count == 1);
                CHECK(sfl->effects[i].condition.indicators[0].number == 33);
                CHECK(sfl->effects[i].condition.indicators[0].negated == 0);
            }
        }
        for (i = 0; i < ctl->effect_count; i++) {
            if (ctl->effects[i].kind == IBMI_DSP_EFFECT_PAGEDOWN) {
                saw_pagedown = 1;
                CHECK(ctl->effects[i].condition.count == 1);
                CHECK(ctl->effects[i].condition.indicators[0].number == 80);
                CHECK(ctl->effects[i].condition.indicators[0].negated == 1);
                CHECK(ctl->effects[i].response_indicator == 25);
            }
        }
        {
            const IbmiDspFormat *fmt02 = ibmi_dsp_find_format(file, "FMT02");
            CHECK(fmt02 != NULL);
            for (i = 0; i < fmt02->effect_count; i++) {
                if (fmt02->effects[i].kind == IBMI_DSP_EFFECT_CHANGE) {
                    saw_change = 1;
                    CHECK(fmt02->effects[i].response_indicator == 27);
                }
            }
        }
        CHECK(saw_pagedown && saw_sflnxtchg && saw_change);
    }
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_native_layout(const Paths *pf, const char *root)
{
    char path[IBMI_DSP_MAX_PATH];
    char table[IBMI_DSP_MAX_PATH];
    char err[1024];
    IbmiDspFile *file;
    const IbmiDspFormat *format;
    const IbmiDspField *field;
    if (snprintf(table, sizeof(table), "%s/native-screens.tsv", root)
            >= (int)sizeof(table)) {
        return -1;
    }
    if (snprintf(path, sizeof(path), "%s/ART201D.dspf.dds", root)
            >= (int)sizeof(path)) {
        return -1;
    }
    file = parse_file(path, pf, err, sizeof(err));
    CHECK(file != NULL);
    CHECK(file->layout_status == IBMI_DSP_PROVISIONAL);
    CHECK(ibmi_dsp_apply_native_layout(file, table, err, sizeof(err)) == 0);
    CHECK(file->layout_status == IBMI_DSP_PROVEN);
    format = ibmi_dsp_find_format(file, "SFL01");
    CHECK(format != NULL && format->layout_status == IBMI_DSP_PROVEN);
    field = ibmi_dsp_find_field(format, "APPRICE");
    CHECK(field != NULL && field->layout_status == IBMI_DSP_PROVEN);
    CHECK(field->length == 9);
    field = ibmi_dsp_find_field(format, "OPT01");
    CHECK(field != NULL && field->edit_code[0] == 'Z');
    field = ibmi_dsp_find_field(format, "APPRICE");
    CHECK(field != NULL && field->edit_code[0] == '2');
    field = ibmi_dsp_find_field(ibmi_dsp_find_format(file, "CTL01"), "RRB01");
    CHECK(field != NULL && field->layout_status == IBMI_DSP_PROVISIONAL);
    ibmi_dsp_file_free(file);

    if (snprintf(path, sizeof(path), "%s/ORD100D.DSPF.dds", root)
            >= (int)sizeof(path)) {
        return -1;
    }
    file = parse_file(path, pf, err, sizeof(err));
    CHECK(file != NULL);
    CHECK(ibmi_dsp_apply_native_layout(file, table, err, sizeof(err)) == 0);
    CHECK(file->layout_status == IBMI_DSP_PROVISIONAL);
    CHECK(ibmi_dsp_find_format(file, "CTL01")->layout_status
          == IBMI_DSP_PROVEN);
    CHECK(ibmi_dsp_find_format(file, "SFL01")->layout_status
          == IBMI_DSP_PROVEN);
    CHECK(ibmi_dsp_find_format(file, "FMT02")->layout_status
          == IBMI_DSP_PROVEN);
    CHECK(ibmi_dsp_find_format(file, "FMT03")->layout_status
          == IBMI_DSP_PROVISIONAL);
    field = ibmi_dsp_find_field(ibmi_dsp_find_format(file, "SFL01"),
                                "ODTOT");
    CHECK(field != NULL && field->length == 12);
    field = ibmi_dsp_find_field(ibmi_dsp_find_format(file, "SFL01"),
                                "ODPRICE");
    CHECK(field != NULL && field->length == 9);
    field = ibmi_dsp_find_field(ibmi_dsp_find_format(file, "FMT02"),
                                "VATRATE");
    CHECK(field != NULL && field->length == 6);
    ibmi_dsp_file_free(file);

    if (snprintf(path, sizeof(path), "%s/ORD202D.DSPF.dds", root)
            >= (int)sizeof(path)) {
        return -1;
    }
    file = parse_file(path, pf, err, sizeof(err));
    CHECK(file != NULL);
    CHECK(ibmi_dsp_apply_native_layout(file, table, err, sizeof(err)) == 0);
    CHECK(file->layout_status == IBMI_DSP_PROVISIONAL);
    CHECK(ibmi_dsp_find_format(file, "CTL01")->layout_status
          == IBMI_DSP_PROVEN);
    CHECK(ibmi_dsp_find_format(file, "SFL01")->layout_status
          == IBMI_DSP_PROVISIONAL);
    field = ibmi_dsp_find_field(ibmi_dsp_find_format(file, "SFL01"),
                                "ODQTY");
    CHECK(field != NULL && field->length == 6);
    field = ibmi_dsp_find_field(ibmi_dsp_find_format(file, "SFL01"),
                                "ODTOT");
    CHECK(field != NULL && field->length == 12);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_ord101d_offsets(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    const IbmiDspFormat *ctl;
    const IbmiDspField *f;
    CHECK(file != NULL);
    CHECK(file->layout_status == IBMI_DSP_PROVISIONAL);
    ctl = ibmi_dsp_find_format(file, "CTL01");
    CHECK(ctl != NULL);
    CHECK(check_object_tsv(file) == 0);
    f = ibmi_dsp_find_field(ctl, "RRB01");
    CHECK(f != NULL && f->usage == IBMI_DSP_USAGE_HIDDEN);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_exfmt(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    char value[64];
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    ibmi_dsp_allocation_reset();
    ibmi_dsp_set_indicator(session, 32, 1);
    CHECK(ibmi_dsp_set_field(session, "CTL01", "ORCUID", "1",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "CTL01", "CUSTNAME",
                             "PROBE CUSTOMER", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "F8", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_aid(session) == 0x38);
    CHECK(ibmi_dsp_response_indicator(session) == 8);
    CHECK(ibmi_dsp_indicator(session, 8) == 1);
    CHECK(ibmi_dsp_get_field(session, "CTL01", "ORCUID", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "1") == 0);
    /* ORCUID is 5P 0, right-justified in five positions (col 22..26). */
    CHECK(memcmp(ibmi_dsp_screen(session) + 1 * 80 + 25, "1", 1) == 0);
    CHECK(memcmp(ibmi_dsp_screen(session) + 1 * 80 + 28,
                 "PROBE CUSTOMER", 14) == 0);
    CHECK(ibmi_dsp_get_field(session, "CTL01", "RRB01", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "0") == 0);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "PageDown", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_aid(session) == 0xF5);
    CHECK(ibmi_dsp_response_indicator(session) == 25);
    CHECK(ibmi_dsp_indicator(session, 25) == 1);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "F3", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_aid(session) == 0x33);
    CHECK(ibmi_dsp_response_indicator(session) == 3);
    CHECK(ibmi_dsp_allocation_count() == 0);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_subfile(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    uint16_t rrn;
    char value[64];
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    ibmi_dsp_allocation_reset();
    CHECK(ibmi_dsp_set_field(session, "SFL01", "OPT01", "0",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "LINE", "1",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODARID", "A001",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ARTDESC",
                             "TALADRO BOSCH 500W", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODQTY", "2",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODTOT", "200.00",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODPRICE", "100.00",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "SFL01", 0, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "OPT01", "4",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "LINE", "2",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODARID", "A002",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ARTDESC", "MARTILLO 500G",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODTOT", "50.00",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODPRICE", "50.00",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "SFL01", 0, err, sizeof(err)) == 0);
    ibmi_dsp_set_indicator(session, 31, 1);
    ibmi_dsp_set_indicator(session, 32, 1);
    ibmi_dsp_set_indicator(session, 80, 1);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "Enter", err, sizeof(err)) == 0);
    /* Native widths: ODTOT 9P 2 is 12 positions, ODPRICE 7P 2 is 9,
     * and numeric output is right-justified. */
    CHECK(memcmp(ibmi_dsp_screen(session) + 6 * 80 + 71, "200.00", 6) == 0);
    CHECK(memcmp(ibmi_dsp_screen(session) + 6 * 80 + 58, "100.00", 6) == 0);
    CHECK(memcmp(ibmi_dsp_screen(session) + 6 * 80 + 9, "1", 1) == 0);
    /* EDTCDE(Z) blanks a zero option. */
    CHECK(ibmi_dsp_screen(session)[6 * 80 + 2] == ' ');
    CHECK(ibmi_dsp_screen(session)[6 * 80 + 3] == ' ');
    /* SFLEND(*MORE) at the end of the page says Bottom at col 74. */
    CHECK(memcmp(ibmi_dsp_screen(session) + 20 * 80 + 73, "Bottom", 6) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_EOF);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "OPT01", "2",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_input(session, "SFL01", 1, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "OPT01", "4",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_input(session, "SFL01", 2, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_OK);
    CHECK(rrn == 1);
    CHECK(ibmi_dsp_get_field(session, "SFL01", "OPT01", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "2") == 0);
    CHECK(ibmi_dsp_get_field(session, "SFL01", "LINE", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "1") == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_OK);
    CHECK(rrn == 2);
    CHECK(ibmi_dsp_get_field(session, "SFL01", "ODARID", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "A002") == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_EOF);
    ibmi_dsp_set_indicator(session, 33, 1);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "LINE", "3",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODARID", "A003",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "SFL01", 0, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_OK);
    CHECK(rrn == 3);
    CHECK(ibmi_dsp_allocation_count() == 0);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int write_temp(const char *directory, const char *name,
                      const char *text)
{
    char path[IBMI_DSP_MAX_PATH];
    FILE *f;
    if (snprintf(path, sizeof(path), "%s/%s", directory, name)
            >= (int)sizeof(path)) {
        return -1;
    }
    f = fopen(path, "w");
    if (f == NULL) {
        return -1;
    }
    if (fputs(text, f) == EOF || fclose(f) != 0) {
        return -1;
    }
    return 0;
}

static int test_negative_script(const Paths *pf, const char *dspf_path,
                                const char *temp_dir)
{
    char err[1024];
    char script_path[IBMI_DSP_MAX_PATH];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    IbmiDspScript *script;
    CHECK(file != NULL);
    CHECK(write_temp(temp_dir, "negative.script",
                     "expect FMT02\nwrite CTL01\n") == 0);
    snprintf(script_path, sizeof(script_path), "%s/negative.script",
             temp_dir);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    script = ibmi_dsp_script_load(script_path, err, sizeof(err));
    CHECK(script != NULL);
    CHECK(ibmi_dsp_script_run(script, session, NULL, err, sizeof(err)) != 0);
    CHECK(strstr(err, "format-mismatch: script expects FMT02") != NULL);
    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_unknown_keyword(const Paths *pf, const char *temp_dir)
{
    char err[1024];
    char path[IBMI_DSP_MAX_PATH];
    const char text[] =
        "     A                                      DSPSIZ(24 80 *DS3)\n"
        "     A          R FMT01\n"
        "     A            FLD1          10A  O  1  1\n"
        "     A                                      ZZZZ\n";
    IbmiDspFile *file;
    CHECK(write_temp(temp_dir, "unknown.dspf.dds", text) == 0);
    snprintf(path, sizeof(path), "%s/unknown.dspf.dds", temp_dir);
    file = ibmi_dsp_file_new();
    CHECK(file != NULL);
    CHECK(ibmi_dsp_parse_file(file, path, (const char *const *)pf->items,
                              pf->count, err, sizeof(err)) != 0);
    CHECK(strstr(err, "unsupported DDS keyword ZZZZ") != NULL);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_input_errors(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    CHECK(ibmi_dsp_set_field(session, "CTL01", "CUSTNAME",
                             "this value is far too long for the field",
                             err, sizeof(err)) != 0);
    CHECK(strstr(err, "input longer than field") != NULL);
    CHECK(ibmi_dsp_set_field(session, "CTL01", "CUSTNAME", "caf\x01",
                             err, sizeof(err)) != 0);
    CHECK(strstr(err, "unsupported character") != NULL);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_conditioned_nd(const Paths *pf, const char *temp_dir)
{
    char err[1024];
    char path[IBMI_DSP_MAX_PATH];
    const char text[] =
        "     A                                      DSPSIZ(24 80 *DS3)\n"
        "     A          R FMT01\n"
        "     A            FLD1          10A  O  1  1\n"
        "     A  50                                  DSPATR(ND)\n";
    IbmiDspFile *file;
    IbmiDspSession *session;
    CHECK(write_temp(temp_dir, "nd.dspf.dds", text) == 0);
    snprintf(path, sizeof(path), "%s/nd.dspf.dds", temp_dir);
    file = parse_file(path, pf, err, sizeof(err));
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    CHECK(ibmi_dsp_set_field(session, "FMT01", "FLD1", "VISIBLE",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "FMT01", 0, err, sizeof(err)) == 0);
    CHECK(memcmp(ibmi_dsp_screen(session), "VISIBLE", 7) == 0);
    ibmi_dsp_set_indicator(session, 50, 1);
    CHECK(ibmi_dsp_write(session, "FMT01", 0, err, sizeof(err)) == 0);
    CHECK(memcmp(ibmi_dsp_screen(session), "VISIBLE", 7) != 0);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_mapval(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    char value[64];
    const char *screen;
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    /* ORD201D SFL01 DATCLO has MAPVAL(('1940-01-01' *BLANK)) at row 7 col 57. */
    CHECK(ibmi_dsp_set_field(session, "SFL01", "DATCLO", "1940-01-01",
                             err, sizeof(err)) == 0);
    ibmi_dsp_set_indicator(session, 31, 1);
    CHECK(ibmi_dsp_write(session, "SFL01", 1, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "CTL01", 0, err, sizeof(err)) == 0);
    screen = ibmi_dsp_screen(session);
    CHECK(memcmp(screen + 6 * IBMI_DSP_SCREEN_COLS + 56, "          ", 10) == 0);
    /* Blank input maps back to the MAPVAL sentinel in the buffer. */
    CHECK(ibmi_dsp_set_field(session, "SFL01", "DATCLO", "",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_get_field(session, "SFL01", "DATCLO",
                             value, sizeof(value)) == 0);
    CHECK(strcmp(value, "1940-01-01") == 0);
    /* Non-matching value passes through unchanged on output. */
    CHECK(ibmi_dsp_set_field(session, "SFL01", "DATCLO", "2020-01-01",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "SFL01", 2, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "CTL01", 0, err, sizeof(err)) == 0);
    screen = ibmi_dsp_screen(session);
    CHECK(memcmp(screen + 8 * IBMI_DSP_SCREEN_COLS + 56, "2020-01-01", 10) == 0);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

/* Two READC input cycles: after EXFMT of the control format, a new
 * change to an already-read RRN is visible. Without the cycle reset
 * this returns EOF on 213e80e. */
static int test_readc_cycle(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    uint16_t rrn;
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    ibmi_dsp_allocation_reset();
    CHECK(ibmi_dsp_set_field(session, "SFL01", "LINE", "1",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "ODARID", "A001",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "SFL01", 0, err, sizeof(err)) == 0);
    ibmi_dsp_set_indicator(session, 31, 1);
    ibmi_dsp_set_indicator(session, 32, 1);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "OPT01", "2",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_input(session, "SFL01", 1, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "Enter", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_OK);
    CHECK(rrn == 1);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_EOF);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "OPT01", "4",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_input(session, "SFL01", 1, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_EOF);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "Enter", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_OK);
    CHECK(rrn == 1);
    CHECK(ibmi_dsp_allocation_count() == 0);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_aid_scope(const Paths *pf, const char *temp_dir)
{
    char err[1024];
    char path[IBMI_DSP_MAX_PATH];
    char script_path[IBMI_DSP_MAX_PATH];
    const char text[] =
        "     A                                      DSPSIZ(24 80 *DS3)\n"
        "     A                                      CA03(03)\n"
        "     A          R KEY01\n"
        "     A                                      CA08(99)\n"
        "     A          R FMT01\n"
        "     A                                      CF08(08)\n"
        "     A  50                                  CA04(04)\n"
        "     A            FLD1          10A  B  1  1\n";
    IbmiDspFile *file;
    IbmiDspSession *session;
    IbmiDspScript *script;
    char value[64];
    CHECK(write_temp(temp_dir, "aid-scope.dspf.dds", text) == 0);
    CHECK(write_temp(temp_dir, "aid-scope.script",
                     "write FMT01 FLD1=BEFORE\n"
                     "exfmt FMT01 AID=F8 FLD1=AFTER\n") == 0);
    snprintf(path, sizeof(path), "%s/aid-scope.dspf.dds", temp_dir);
    snprintf(script_path, sizeof(script_path), "%s/aid-scope.script",
             temp_dir);
    file = parse_file(path, pf, err, sizeof(err));
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    CHECK(ibmi_dsp_aid_is_ca(session, "FMT01", 0x38) == 0);
    CHECK(ibmi_dsp_aid_is_ca(session, "KEY01", 0x38) == 1);
    CHECK(ibmi_dsp_aid_is_ca(session, "FMT01", 0x33) == 1);
    CHECK(ibmi_dsp_aid_is_ca(session, "FMT01", 0x34) == 0);
    ibmi_dsp_set_indicator(session, 50, 1);
    CHECK(ibmi_dsp_aid_is_ca(session, "FMT01", 0x34) == 1);
    ibmi_dsp_set_indicator(session, 50, 0);
    script = ibmi_dsp_script_load(script_path, err, sizeof(err));
    CHECK(script != NULL);
    CHECK(ibmi_dsp_script_run(script, session, NULL, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_get_field(session, "FMT01", "FLD1", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "AFTER") == 0);
    CHECK(ibmi_dsp_response_indicator(session) == 8);
    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_exfmt_change(const Paths *pf, const char *dspf_path,
                             const char *temp_dir)
{
    char err[1024];
    char script_path[IBMI_DSP_MAX_PATH];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    IbmiDspScript *script;
    char value[64];
    const char *screen;
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    CHECK(ibmi_dsp_set_field(session, "FMT02", "ODQTY", "1",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "FMT02", 0, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_exfmt(session, "FMT02", "Enter", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_indicator(session, 27) == 0);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    CHECK(write_temp(temp_dir, "exfmt-change.script",
                     "write FMT02 ODQTY=1\n"
                     "exfmt FMT02 AID=Enter ODQTY=9\n") == 0);
    snprintf(script_path, sizeof(script_path), "%s/exfmt-change.script",
             temp_dir);
    file = parse_file(dspf_path, pf, err, sizeof(err));
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    script = ibmi_dsp_script_load(script_path, err, sizeof(err));
    CHECK(script != NULL);
    CHECK(ibmi_dsp_script_run(script, session, NULL, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_indicator(session, 27) == 1);
    CHECK(ibmi_dsp_get_field(session, "FMT02", "ODQTY", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "9") == 0);
    screen = ibmi_dsp_screen(session);
    CHECK(screen != NULL);
    /* ODQTY is 5P 0, right-justified: the digit lands in column 27. */
    CHECK(memcmp(screen + 8 * 80 + 26, "1", 1) == 0);
    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    /* Operator input to an output-only field (ODARID, usage O) is rejected
     * before any write: the I/B field in the same step stays unchanged. */
    CHECK(write_temp(temp_dir, "exfmt-output-only.script",
                     "write FMT02 ODQTY=1\n"
                     "exfmt FMT02 AID=Enter ODQTY=9 ODARID=5\n") == 0);
    snprintf(script_path, sizeof(script_path), "%s/exfmt-output-only.script",
             temp_dir);
    file = parse_file(dspf_path, pf, err, sizeof(err));
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    script = ibmi_dsp_script_load(script_path, err, sizeof(err));
    CHECK(script != NULL);
    CHECK(ibmi_dsp_script_run(script, session, NULL, err, sizeof(err)) != 0);
    CHECK(strstr(err, "non-input field ODARID") != NULL);
    CHECK(ibmi_dsp_get_field(session, "FMT02", "ODQTY", value,
                             sizeof(value)) == 0);
    CHECK(strcmp(value, "1") == 0);
    CHECK(ibmi_dsp_indicator(session, 27) == 0);
    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_check_effects(const Paths *pf, const char *temp_dir)
{
    char err[1024];
    char path[IBMI_DSP_MAX_PATH];
    const char text[] =
        "     A                                      DSPSIZ(24 80 *DS3)\n"
        "     A          R FMT01\n"
        "     A            FLD1          10A  B  1  1\n"
        "     A                                      CHECK(LC)\n"
        "     A                                      CHECK(M10)\n"
        "     A            FLD2          10A  B  2  1\n"
        "     A  50                                  CHECK(M10)\n"
        "     A                                      CHECK(LC)\n"
        "     A            FLD3           1A  B  3  1CHECK(ME)\n";
    IbmiDspFile *file;
    IbmiDspSession *session;
    CHECK(write_temp(temp_dir, "check.dspf.dds", text) == 0);
    snprintf(path, sizeof(path), "%s/check.dspf.dds", temp_dir);
    file = parse_file(path, pf, err, sizeof(err));
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    CHECK(ibmi_dsp_set_field(session, "FMT01", "FLD1", "abc",
                             err, sizeof(err)) != 0);
    CHECK(strstr(err, "unsupported keyword effect CHECK(M10)") != NULL);
    CHECK(ibmi_dsp_set_field(session, "FMT01", "FLD2", "abc",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "FMT01", "FLD3", "Y",
                             err, sizeof(err)) == 0);
    ibmi_dsp_set_indicator(session, 50, 1);
    CHECK(ibmi_dsp_set_field(session, "FMT01", "FLD2", "xyz",
                             err, sizeof(err)) != 0);
    CHECK(strstr(err, "unsupported keyword effect CHECK(M10)") != NULL);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_sflclr_on_exfmt(const Paths *pf, const char *dspf_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    uint16_t rrn;
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "LINE", "1",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "SFL01", 0, err, sizeof(err)) == 0);
    ibmi_dsp_set_indicator(session, 33, 1);
    CHECK(ibmi_dsp_write(session, "SFL01", 1, err, sizeof(err)) == 0);
    ibmi_dsp_set_indicator(session, 30, 1);
    ibmi_dsp_set_indicator(session, 31, 0);
    ibmi_dsp_set_indicator(session, 32, 1);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "Enter", err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_EOF);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static int test_session_buffer_and_script_step(const Paths *pf,
                                               const char *dspf_path,
                                               const char *temp_dir)
{
    char err[1024];
    char script_path[IBMI_DSP_MAX_PATH];
    uint8_t buf[256];
    size_t len;
    size_t cursor = 0;
    uint64_t before_alloc;
    IbmiDspFile *file = parse_file(dspf_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    IbmiDspScript *script;
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    len = ibmi_dsp_buffer_length(session, "CTL01");
    CHECK(len > 1 && len <= sizeof(buf));
    memset(buf, 0x40, sizeof(buf));

    /* Negative: buffer too short stops cleanly. */
    CHECK(ibmi_dsp_set_buffer(session, "CTL01", buf, len - 1,
                              err, sizeof(err)) != 0);
    CHECK(ibmi_dsp_set_buffer(session, "NOFMT", buf, sizeof(buf),
                              err, sizeof(err)) != 0);

    CHECK(write_temp(temp_dir, "step.script",
                     "expect CTL01\nwrite CTL01\nexpect CTL01\nexfmt CTL01 AID=F3\n")
          == 0);
    snprintf(script_path, sizeof(script_path), "%s/step.script", temp_dir);
    script = ibmi_dsp_script_load(script_path, err, sizeof(err));
    CHECK(script != NULL);

    /* Negative: format mismatch on write and missing script on exfmt. */
    CHECK(ibmi_dsp_script_step_write(script, &cursor, "KEY01",
                                     err, sizeof(err)) != 0);
    CHECK(strstr(err, "format-mismatch") != NULL);
    CHECK(cursor == 0);
    CHECK(ibmi_dsp_script_step_exfmt(NULL, &cursor, session, "CTL01",
                                     err, sizeof(err)) != 0);

    /* Positive hot path: zero allocations. */
    ibmi_dsp_allocation_reset();
    before_alloc = ibmi_dsp_allocation_count();
    CHECK(ibmi_dsp_set_buffer(session, "CTL01", buf, len, err, sizeof(err))
          == 0);
    CHECK(ibmi_dsp_script_step_write(script, &cursor, "CTL01",
                                     err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "CTL01", 0, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_script_step_exfmt(script, &cursor, session, "CTL01",
                                     err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_aid(session) == 0x33u);
    CHECK(ibmi_dsp_indicator(session, 3) == 1);
    CHECK(ibmi_dsp_allocation_count() == before_alloc);

    /* Negative: exhausted script stops on next step_exfmt. */
    CHECK(ibmi_dsp_script_step_exfmt(script, &cursor, session, "CTL01",
                                     err, sizeof(err)) != 0);
    CHECK(strstr(err, "exhausted") != NULL);

    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

static double now_seconds(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static long peak_rss_kib(void)
{
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return -1;
    }
    return usage.ru_maxrss;
}

static int test_sflnxtchg_and_input_buffer(const Paths *pf,
                                           const char *cou200d_path)
{
    char err[1024];
    IbmiDspFile *file = parse_file(cou200d_path, pf, err, sizeof(err));
    IbmiDspSession *session;
    uint16_t rrn = 0;
    uint8_t in_buf[64];
    size_t in_len;
    CHECK(file != NULL);
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    CHECK(session != NULL);
    ibmi_dsp_allocation_reset();

    /* Two-pass SFLNXTCHG READC pattern (S01CHK -> S01ACT). */
    CHECK(ibmi_dsp_set_field(session, "SFL01", "COID", "MX",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "COUNTR", "MEXICO",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "COISO", "MEX",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_write(session, "SFL01", 1, err, sizeof(err)) == 0);
    ibmi_dsp_set_indicator(session, 31, 1);
    ibmi_dsp_set_indicator(session, 32, 1);
    CHECK(ibmi_dsp_set_field(session, "SFL01", "OPT01", "2",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_input(session, "SFL01", 1, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_exfmt(session, "CTL01", "Enter", err, sizeof(err)) == 0);
    /* Pass 1: read row 1, mark SFLNXTCHG (*IN33=1), update, hit EOF. */
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_OK);
    CHECK(rrn == 1);
    ibmi_dsp_set_indicator(session, 33, 1);
    CHECK(ibmi_dsp_update(session, "SFL01", 0, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_EOF);
    /* Pass 2: SFLNXTCHG pending caused EOF to reset cursor to RRN 0. */
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_OK);
    CHECK(rrn == 1);
    ibmi_dsp_set_indicator(session, 33, 0);
    CHECK(ibmi_dsp_update(session, "SFL01", 0, err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err))
          == IBMI_DSP_EOF);

    /* Non-SFL input buffer skips Output-only COID (2B), keeping COUNTR(30)+COISO(3)=33B. */
    CHECK(ibmi_dsp_set_field(session, "FMT02", "COID", "MX",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "FMT02", "COUNTR", "MEXICO",
                             err, sizeof(err)) == 0);
    CHECK(ibmi_dsp_set_field(session, "FMT02", "COISO", "MXN",
                             err, sizeof(err)) == 0);
    memset(in_buf, 0, sizeof(in_buf));
    in_len = ibmi_dsp_copy_input_buffer(session, "FMT02", in_buf, sizeof(in_buf));
    CHECK(in_len == 33);
    CHECK(in_buf[0] == 0xD4 && in_buf[1] == 0xC5 && in_buf[2] == 0xE7);
    CHECK(in_buf[30] == 0xD4 && in_buf[31] == 0xE7 && in_buf[32] == 0xD5);
    in_len = ibmi_dsp_copy_input_buffer(session, "SFL01", in_buf, sizeof(in_buf));
    CHECK(in_len == 37);

    CHECK(ibmi_dsp_allocation_count() == 0);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

int main(void)
{
    const char *root = find_fixture_dir();
    Paths pf = { 0 }, dspf = { 0 };
    char ord100d[IBMI_DSP_MAX_PATH];
    char ord101d[IBMI_DSP_MAX_PATH];
    char ord201d[IBMI_DSP_MAX_PATH];
    char cou200d[IBMI_DSP_MAX_PATH];
    char temp_dir[] = "/tmp/ibmi-dspf-XXXXXX";
    double start, elapsed;
    unsigned i;
    if (root == NULL) {
        printf("SKIP: dspf_test (DSPF fixtures missing under tests/dspf)\n");
        return 0;
    }
    collect(root, &pf, &dspf, 0);
    qsort(pf.items, pf.count, sizeof(char *), compare_strings);
    qsort(dspf.items, dspf.count, sizeof(char *), compare_strings);
    if (dspf.count == 0) {
        printf("SKIP: dspf_test (no DSPF fixtures under %s)\n", root);
        paths_free(&pf);
        paths_free(&dspf);
        return 0;
    }
    if (dspf.count != 11) {
        fprintf(stderr, "expected 11 DSPF files under %s, found %zu\n",
                root, dspf.count);
        return 1;
    }
    ord100d[0] = '\0';
    ord101d[0] = '\0';
    ord201d[0] = '\0';
    cou200d[0] = '\0';
    for (i = 0; i < dspf.count; i++) {
        if (strstr(dspf.items[i], "ORD100D") != NULL) {
            snprintf(ord100d, sizeof(ord100d), "%s", dspf.items[i]);
        }
        if (strstr(dspf.items[i], "ORD101D") != NULL) {
            snprintf(ord101d, sizeof(ord101d), "%s", dspf.items[i]);
        }
        if (strstr(dspf.items[i], "ORD201D") != NULL) {
            snprintf(ord201d, sizeof(ord201d), "%s", dspf.items[i]);
        }
        if (strstr(dspf.items[i], "COU200D") != NULL) {
            snprintf(cou200d, sizeof(cou200d), "%s", dspf.items[i]);
        }
    }
    if (ord100d[0] == '\0' || ord101d[0] == '\0' || ord201d[0] == '\0'
            || cou200d[0] == '\0') {
        fprintf(stderr, "ORD100D/ORD101D/ORD201D/COU200D DSPF not found\n");
        return 1;
    }
    start = now_seconds();
    if (test_all(root, &pf, &dspf) != 0
            || test_native_layout(&pf, root) != 0
            || test_ord100d(&pf, ord100d) != 0
            || test_ord101d_offsets(&pf, ord101d) != 0
            || test_exfmt(&pf, ord100d) != 0
            || test_subfile(&pf, ord100d) != 0
            || test_readc_cycle(&pf, ord100d) != 0
            || test_sflnxtchg_and_input_buffer(&pf, cou200d) != 0
            || test_input_errors(&pf, ord100d) != 0
            || test_mapval(&pf, ord201d) != 0
            || test_sflclr_on_exfmt(&pf, ord100d) != 0) {
        return 1;
    }
    if (mkdtemp(temp_dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    if (test_negative_script(&pf, ord100d, temp_dir) != 0
            || test_unknown_keyword(&pf, temp_dir) != 0
            || test_conditioned_nd(&pf, temp_dir) != 0
            || test_aid_scope(&pf, temp_dir) != 0
            || test_exfmt_change(&pf, ord100d, temp_dir) != 0
            || test_check_effects(&pf, temp_dir) != 0
            || test_session_buffer_and_script_step(&pf, ord100d, temp_dir) != 0) {
        return 1;
    }
    elapsed = now_seconds() - start;
    printf("dspf: 11 files, 42 formats, 168 data fields, 256 literals, 26 system fields\n");
    printf("dspf: raw layouts provisional; native-screens.tsv proves visible fields\n");
    printf("dspf: F3 aid=0x33; WRITE does not set MDT\n");
    printf("dspf: elapsed_us=%.1f peak_rss_kib=%ld setup_allocations_dds=%llu\n",
           elapsed * 1000000.0, peak_rss_kib(),
           (unsigned long long)ibmi_dds_allocation_count());
    paths_free(&pf);
    paths_free(&dspf);
    return 0;
}
