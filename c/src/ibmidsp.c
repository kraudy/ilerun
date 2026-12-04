#define _POSIX_C_SOURCE 200809L
#include "ibmi_dsp.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char **items;
    size_t count;
    size_t capacity;
} PathList;

static int path_list_add(PathList *list, const char *path)
{
    char *copy;
    if (list->count == list->capacity) {
        size_t capacity = list->capacity == 0 ? 32 : list->capacity * 2;
        char **items = (char **)realloc(list->items,
                                        capacity * sizeof(char *));
        if (items == NULL) {
            return -1;
        }
        list->items = items;
        list->capacity = capacity;
    }
    copy = strdup(path);
    if (copy == NULL) {
        return -1;
    }
    list->items[list->count++] = copy;
    return 0;
}

static void path_list_free(PathList *list)
{
    size_t i;
    for (i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static int has_suffix(const char *name, const char *suffix)
{
    size_t n = strlen(name);
    size_t s = strlen(suffix);
    return n >= s && strcasecmp(name + n - s, suffix) == 0;
}

static void collect_files(const char *dir, PathList *pf, PathList *dspf,
                          unsigned depth)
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
                >= (int)sizeof(path)) {
            continue;
        }
        if (lstat(path, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            collect_files(path, pf, dspf, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            if (has_suffix(entry->d_name, ".pf.dds")
                    || has_suffix(entry->d_name, ".lf.dds")) {
                (void)path_list_add(pf, path);
            } else if (has_suffix(entry->d_name, ".dspf.dds")) {
                (void)path_list_add(dspf, path);
            }
        }
    }
    closedir(d);
}

static int compare_paths(const void *a, const void *b)
{
    const char *const *pa = (const char *const *)a;
    const char *const *pb = (const char *const *)b;
    return strcmp(*pa, *pb);
}

static int compare_doubles(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return da < db ? -1 : da > db ? 1 : 0;
}

static double now_seconds(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0.0;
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

static const char *entry_kind_name(uint8_t kind)
{
    switch (kind) {
    case IBMI_DSP_ENTRY_FIELD: return "field";
    case IBMI_DSP_ENTRY_LITERAL: return "literal";
    case IBMI_DSP_ENTRY_SYSTEM: return "system";
    default: return "?";
    }
}

static void print_indicators(const IbmiDspField *field)
{
    uint8_t i;
    for (i = 0; i < field->indicator_count; i++) {
        printf("%s%u%s", i == 0 ? "" : ",",
               field->indicators[i].number,
               field->indicators[i].negated ? "N" : "");
    }
}

static void print_usage_table(const IbmiDspFile *file)
{
    size_t i, j;
    printf("file\tformat\tkind\tname\trow\tcol\tlength\ttype\tbuffer_type\tusage\tbuffer_offset\tbuffer_length\treference\tindicators\ttext\tline\tlayout\n");
    for (i = 0; i < file->format_count; i++) {
        const IbmiDspFormat *format = &file->formats[i];
        for (j = 0; j < format->field_count; j++) {
            const IbmiDspField *field = &format->fields[j];
            printf("%s\t%s\t%s\t%s\t%u\t%u\t%u\t%c\t%c\t%c\t%d\t%u\t%s/%s\t",
                   file->name, format->name,
                   entry_kind_name(field->entry_kind), field->name,
                   field->row, field->col, field->length,
                   field->type ? field->type : '-',
                   field->buffer_type ? field->buffer_type : '-',
                   field->usage, field->buffer_offset,
                   field->buffer_length, field->ref_file, field->reference);
            print_indicators(field);
            printf("\t%s\t%u\t%s\n", field->text, field->line,
                   ibmi_dsp_layout_status_name(field->layout_status));
        }
    }
}

static void print_summary(const IbmiDspFile *file)
{
    size_t i, j;
    unsigned file_fields = 0, file_literals = 0, file_system = 0;
    uint32_t file_bytes = 0;
    for (i = 0; i < file->format_count; i++) {
        const IbmiDspFormat *format = &file->formats[i];
        unsigned data_fields = 0, literals = 0, system = 0;
        for (j = 0; j < format->field_count; j++) {
            if (format->fields[j].entry_kind == IBMI_DSP_ENTRY_FIELD) {
                data_fields++;
            } else if (format->fields[j].entry_kind
                       == IBMI_DSP_ENTRY_LITERAL) {
                literals++;
            } else {
                system++;
            }
        }
        file_fields += data_fields;
        file_literals += literals;
        file_system += system;
        file_bytes += format->buffer_length;
        printf("format\t%s\t%u\t%u\t%u\t%u\t%u\t%d\t%d\t%u\t%u\t%s\t%s\n",
               format->name, data_fields, literals, system,
               format->buffer_length, format->field_count,
               format->is_sfl, format->is_sflctl,
               format->sflpag, format->sflsiz,
               format->sfl_name, format->sflctl_name);
    }
    printf("file\t%s\tformats=%u\tdata_fields=%u\tliterals=%u\tsystem=%u\tbuffer_bytes=%u\tkeys=%u\tignored=%u\tlayout=%s\n",
           file->name, file->format_count, file_fields, file_literals,
           file_system, file_bytes, ibmi_dsp_total_keys(file),
           file->ignored_count,
           ibmi_dsp_layout_status_name(file->layout_status));
    for (i = 0; i < file->ignored_count; i++) {
        printf("ignored\t%s\t%u\n", file->ignored[i].name,
               file->ignored[i].count);
    }
}

static void print_file_counts(const IbmiDspFile *file)
{
    size_t i, j;
    unsigned data_fields = 0, literals = 0, system = 0;
    uint32_t buffer_bytes = 0;
    for (i = 0; i < file->format_count; i++) {
        const IbmiDspFormat *format = &file->formats[i];
        buffer_bytes += format->buffer_length;
        for (j = 0; j < format->field_count; j++) {
            if (format->fields[j].entry_kind == IBMI_DSP_ENTRY_FIELD) {
                data_fields++;
            } else if (format->fields[j].entry_kind
                       == IBMI_DSP_ENTRY_LITERAL) {
                literals++;
            } else {
                system++;
            }
        }
    }
    printf("%s\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%s\t%s\n",
           file->name, file->format_count, data_fields, literals, system,
           buffer_bytes, ibmi_dsp_total_keys(file), file->ignored_count,
           file->digest, ibmi_dsp_layout_status_name(file->layout_status));
}

static IbmiDspFile *parse_one(const char *path, const char *const *refs,
                              size_t ref_count, char *err, size_t err_size)
{
    IbmiDspFile *file = ibmi_dsp_file_new();
    if (file == NULL) {
        snprintf(err, err_size, "out of memory");
        return NULL;
    }
    if (ibmi_dsp_parse_file(file, path, refs, ref_count, err, err_size) != 0) {
        ibmi_dsp_file_free(file);
        return NULL;
    }
    return file;
}

static void usage(FILE *out)
{
    fputs("usage:\n"
          "  ibmidsp table --dds FILE [--ref FILE ...] [--native TSV]\n"
          "  ibmidsp summary --dds FILE [--ref FILE ...] [--native TSV]\n"
          "  ibmidsp offsets --dds FILE [--ref FILE ...] --format FORMAT\n"
          "  ibmidsp all --dir DIR\n"
          "  ibmidsp run --dds FILE [--ref FILE ...] --script FILE [--render FILE]\n"
          "  ibmidsp bench --dds FILE [--ref FILE ...] [--repeat N]\n",
          out);
}

static int command_all(const char *dir)
{
    PathList pf = { 0 }, dspf = { 0 };
    size_t i;
    int rc = 0;
    collect_files(dir, &pf, &dspf, 0);
    qsort(pf.items, pf.count, sizeof(char *), compare_paths);
    qsort(dspf.items, dspf.count, sizeof(char *), compare_paths);
    printf("file\tformats\tdata_fields\tliterals\tsystem\tbuffer_bytes\tkeys\tignored\tdigest\tlayout\n");
    for (i = 0; i < dspf.count; i++) {
        char err[1024];
        IbmiDspFile *file = parse_one(dspf.items[i], (const char *const *)pf.items,
                                      pf.count, err, sizeof(err));
        if (file == NULL) {
            fprintf(stderr, "%s: %s\n", dspf.items[i], err);
            rc = 1;
            continue;
        }
        print_file_counts(file);
        ibmi_dsp_file_free(file);
    }
    fprintf(stderr, "parsed %zu DSPF files with %zu PF/LF references\n",
            dspf.count, pf.count);
    path_list_free(&pf);
    path_list_free(&dspf);
    return rc;
}

static int command_run(const char *dds, PathList *refs, const char *script_path,
                       const char *render_path)
{
    IbmiDspFile *file;
    IbmiDspSession *session;
    IbmiDspScript *script;
    char err[1024];
    FILE *render = NULL;
    double start, elapsed;
    uint64_t setup_allocations;
    file = parse_one(dds, (const char *const *)refs->items, refs->count,
                     err, sizeof(err));
    if (file == NULL) {
        fprintf(stderr, "parse: %s\n", err);
        return 1;
    }
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    if (session == NULL) {
        fprintf(stderr, "session: %s\n", err);
        ibmi_dsp_file_free(file);
        return 1;
    }
    script = ibmi_dsp_script_load(script_path, err, sizeof(err));
    if (script == NULL) {
        fprintf(stderr, "script: %s\n", err);
        ibmi_dsp_session_destroy(session);
        ibmi_dsp_file_free(file);
        return 1;
    }
    setup_allocations = ibmi_dsp_allocation_count();
    ibmi_dsp_allocation_reset();
    start = now_seconds();
    if (ibmi_dsp_script_run(script, session, stdout, err, sizeof(err)) != 0) {
        fprintf(stderr, "stop: %s\n", err);
        ibmi_dsp_script_free(script);
        ibmi_dsp_session_destroy(session);
        ibmi_dsp_file_free(file);
        return 1;
    }
    elapsed = now_seconds() - start;
    if (render_path != NULL) {
        render = fopen(render_path, "w");
        if (render == NULL) {
            fprintf(stderr, "%s: %s\n", render_path, strerror(errno));
            ibmi_dsp_script_free(script);
            ibmi_dsp_session_destroy(session);
            ibmi_dsp_file_free(file);
            return 1;
        }
        if (ibmi_dsp_render(session, render) != 0) {
            fprintf(stderr, "render failed\n");
            fclose(render);
            ibmi_dsp_script_free(script);
            ibmi_dsp_session_destroy(session);
            ibmi_dsp_file_free(file);
            return 1;
        }
        fclose(render);
    }
    fprintf(stderr,
            "run: format=%s step_us=%.1f peak_rss_kib=%ld setup_allocations=%" PRIu64 " run_allocations=%" PRIu64 "\n",
            file->name, elapsed * 1000000.0, peak_rss_kib(),
            setup_allocations, ibmi_dsp_allocation_count());
    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}
static int command_bench(const char *dds, PathList *refs, unsigned repeat)
{
    unsigned i;
    double *times;
    char err[1024];
    double start, total, minimum, maximum, median;
    uint64_t parse_allocations;
    IbmiDspFile *file;
    IbmiDspSession *session;
    times = (double *)calloc(repeat, sizeof(double));
    if (times == NULL) {
        return 1;
    }
    ibmi_dds_allocation_reset();
    for (i = 0; i < repeat; i++) {
        start = now_seconds();
        file = parse_one(dds, (const char *const *)refs->items, refs->count,
                         err, sizeof(err));
        if (file == NULL) {
            fprintf(stderr, "parse: %s\n", err);
            free(times);
            return 1;
        }
        times[i] = now_seconds() - start;
        ibmi_dsp_file_free(file);
    }
    parse_allocations = ibmi_dds_allocation_count();
    total = 0.0;
    minimum = times[0];
    maximum = times[0];
    for (i = 0; i < repeat; i++) {
        total += times[i];
        if (times[i] < minimum) {
            minimum = times[i];
        }
        if (times[i] > maximum) {
            maximum = times[i];
        }
    }
    qsort(times, repeat, sizeof(double), compare_doubles);
    median = times[repeat / 2];
    printf("parse\tfile=%s\trepeat=%u\tmean_us=%.1f\tmedian_us=%.1f\tmin_us=%.1f\tmax_us=%.1f\tpeak_rss_kib=%ld\tallocations=%" PRIu64 "\n",
           dds, repeat, total * 1000000.0 / repeat,
           median * 1000000.0, minimum * 1000000.0,
           maximum * 1000000.0, peak_rss_kib(), parse_allocations);
    free(times);
    file = parse_one(dds, (const char *const *)refs->items, refs->count,
                     err, sizeof(err));
    if (file == NULL) {
        return 1;
    }
    ibmi_dsp_allocation_reset();
    session = ibmi_dsp_session_create(file, err, sizeof(err));
    if (session == NULL) {
        fprintf(stderr, "session: %s\n", err);
        ibmi_dsp_file_free(file);
        return 1;
    }
    printf("session\tfile=%s\tcreate_allocations=%" PRIu64 "\n",
           dds, ibmi_dsp_allocation_count());
    ibmi_dsp_allocation_reset();
    start = now_seconds();
    for (i = 0; i < repeat; i++) {
        uint16_t rrn;
        int rc;
        ibmi_dsp_set_indicator(session, 31, 1);
        ibmi_dsp_set_indicator(session, 32, 1);
        if (ibmi_dsp_set_field(session, "SFL01", "LINE", "1", err,
                               sizeof(err)) != 0
                || ibmi_dsp_set_field(session, "SFL01", "ODARID", "A001",
                                      err, sizeof(err)) != 0
                || ibmi_dsp_set_field(session, "SFL01", "ODQTY", "2", err,
                                      sizeof(err)) != 0
                || ibmi_dsp_set_field(session, "SFL01", "ODTOT", "200.00",
                                      err, sizeof(err)) != 0
                || ibmi_dsp_set_field(session, "SFL01", "ODPRICE", "100.00",
                                      err, sizeof(err)) != 0
                || ibmi_dsp_write(session, "SFL01", 1, err, sizeof(err)) != 0
                || ibmi_dsp_set_field(session, "SFL01", "OPT01", "2", err,
                                      sizeof(err)) != 0
                || ibmi_dsp_input(session, "SFL01", 1, err, sizeof(err)) != 0
                || ibmi_dsp_set_field(session, "CTL01", "ORCUID", "1", err,
                                      sizeof(err)) != 0
                || ibmi_dsp_set_field(session, "CTL01", "CUSTNAME",
                                      "PROBE CUSTOMER", err, sizeof(err)) != 0
                || ibmi_dsp_write(session, "KEY01", 0, err, sizeof(err)) != 0
                || ibmi_dsp_exfmt(session, "CTL01", "F8", err,
                                  sizeof(err)) != 0) {
            fprintf(stderr, "bench op: %s\n", err);
            ibmi_dsp_session_destroy(session);
            ibmi_dsp_file_free(file);
            return 1;
        }
        rc = ibmi_dsp_readc(session, "SFL01", &rrn, err, sizeof(err));
        if (rc != IBMI_DSP_OK) {
            fprintf(stderr, "bench readc: expected a changed record%s%s\n",
                    rc < 0 ? ": " : "", rc < 0 ? err : "");
            ibmi_dsp_session_destroy(session);
            ibmi_dsp_file_free(file);
            return 1;
        }
    }
    total = now_seconds() - start;
    printf("io\tfile=%s\trepeat=%u\tmean_us=%.2f\top_allocations=%" PRIu64 "\n",
           dds, repeat, total * 1000000.0 / repeat,
           ibmi_dsp_allocation_count());
    ibmi_dsp_session_destroy(session);
    ibmi_dsp_file_free(file);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "table") == 0 || strcmp(argv[1], "summary") == 0
            || strcmp(argv[1], "offsets") == 0) {
        const char *dds = NULL;
        const char *format_name = NULL;
        const char *native = NULL;
        PathList refs = { 0 };
        char err[1024];
        IbmiDspFile *file;
        int i = 2;
        while (i < argc) {
            if (strcmp(argv[i], "--dds") == 0 && i + 1 < argc) {
                dds = argv[++i];
            } else if (strcmp(argv[i], "--ref") == 0 && i + 1 < argc) {
                (void)path_list_add(&refs, argv[++i]);
            } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
                format_name = argv[++i];
            } else if (strcmp(argv[i], "--native") == 0 && i + 1 < argc) {
                native = argv[++i];
            } else {
                fprintf(stderr, "unknown option %s\n", argv[i]);
                path_list_free(&refs);
                return 2;
            }
            i++;
        }
        if (dds == NULL) {
            usage(stderr);
            path_list_free(&refs);
            return 2;
        }
        file = parse_one(dds, (const char *const *)refs.items, refs.count,
                         err, sizeof(err));
        if (file == NULL) {
            fprintf(stderr, "parse: %s\n", err);
            path_list_free(&refs);
            return 1;
        }
        if (native != NULL
                && ibmi_dsp_apply_native_layout(file, native, err,
                                                sizeof(err)) != 0) {
            fprintf(stderr, "native: %s\n", err);
            ibmi_dsp_file_free(file);
            path_list_free(&refs);
            return 1;
        }
        if (strcmp(argv[1], "table") == 0) {
            print_usage_table(file);
        } else if (strcmp(argv[1], "summary") == 0) {
            print_summary(file);
        } else {
            const IbmiDspFormat *format = ibmi_dsp_find_format(file,
                                                               format_name);
            size_t j;
            if (format == NULL) {
                fprintf(stderr, "unknown format %s\n",
                        format_name == NULL ? "" : format_name);
                ibmi_dsp_file_free(file);
                path_list_free(&refs);
                return 1;
            }
            printf("format\t%s\tlength=%u\tlayout=%s\n", format->name,
                   format->buffer_length,
                   ibmi_dsp_layout_status_name(format->layout_status));
            for (j = 0; j < format->field_count; j++) {
                const IbmiDspField *field = &format->fields[j];
                if (field->entry_kind != IBMI_DSP_ENTRY_FIELD) {
                    continue;
                }
                printf("%s\t%d\t%u\t%c/%c\t%c\n", field->name,
                       field->buffer_offset, field->buffer_length,
                       field->type ? field->type : '-',
                       field->buffer_type ? field->buffer_type : '-',
                       field->usage);
            }
        }
        ibmi_dsp_file_free(file);
        path_list_free(&refs);
        return 0;
    }
    if (strcmp(argv[1], "all") == 0) {
        if (argc != 4 || strcmp(argv[2], "--dir") != 0) {
            usage(stderr);
            return 2;
        }
        return command_all(argv[3]);
    }
    if (strcmp(argv[1], "run") == 0) {
        PathList refs = { 0 };
        const char *dds = NULL;
        const char *script = NULL;
        const char *render = NULL;
        int i = 2;
        while (i < argc) {
            if (strcmp(argv[i], "--dds") == 0 && i + 1 < argc) {
                dds = argv[++i];
            } else if (strcmp(argv[i], "--ref") == 0 && i + 1 < argc) {
                (void)path_list_add(&refs, argv[++i]);
            } else if (strcmp(argv[i], "--script") == 0 && i + 1 < argc) {
                script = argv[++i];
            } else if (strcmp(argv[i], "--render") == 0 && i + 1 < argc) {
                render = argv[++i];
            } else {
                fprintf(stderr, "unknown option %s\n", argv[i]);
                path_list_free(&refs);
                return 2;
            }
            i++;
        }
        if (dds == NULL || script == NULL) {
            usage(stderr);
            path_list_free(&refs);
            return 2;
        }
        i = command_run(dds, &refs, script, render);
        path_list_free(&refs);
        return i;
    }
    if (strcmp(argv[1], "bench") == 0) {
        PathList refs = { 0 };
        const char *dds = NULL;
        unsigned repeat = 12;
        int i = 2;
        while (i < argc) {
            if (strcmp(argv[i], "--dds") == 0 && i + 1 < argc) {
                dds = argv[++i];
            } else if (strcmp(argv[i], "--ref") == 0 && i + 1 < argc) {
                (void)path_list_add(&refs, argv[++i]);
            } else if (strcmp(argv[i], "--repeat") == 0 && i + 1 < argc) {
                repeat = (unsigned)strtoul(argv[++i], NULL, 10);
            } else {
                fprintf(stderr, "unknown option %s\n", argv[i]);
                path_list_free(&refs);
                return 2;
            }
            i++;
        }
        if (dds == NULL || repeat == 0) {
            usage(stderr);
            path_list_free(&refs);
            return 2;
        }
        i = command_bench(dds, &refs, repeat);
        path_list_free(&refs);
        return i;
    }
    usage(stderr);
    return 2;
}
