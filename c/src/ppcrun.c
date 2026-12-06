#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ebcdic_tables.h"
#include "ibmi_cl.h"
#include "ibmi_dsp.h"
#include "ibmi_lib.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"
#include "ibmi_term.h"
#include "ppc_audit.h"
#include "ppc_fixture.h"
#include "ppc_ile_init.h"
#include "ppc_machine.h"
#include "ppc_run_obj.h"
#include "ppc_sha256.h"
#include "ppc_trace.h"

#ifdef PPC_TRACE_PROFILE_ALLOC
void prof_aux_dump(void);
#endif

#define PPC_MAX_CHILD_PGMS 8

typedef struct {
    const char *fixture;
    const char *obj;
    const char *pgm;
    const char *pgm_lib;
    const char *libs[IBMI_MAX_LIBS];
    size_t n_libs;
    const char *services_mode;
    const char *qtemp;
    const char *setup;
    const char *setup_sha256;
    const char *recording;
    const char *entry;
    const char *trace;
    const char *service_log_path;
    const char *user_space_out;
    const char *image_out;
    const char *job_user;
    const char *job_timestamp;
    const char *cl_job_path;
    const char *child_pgms[PPC_MAX_CHILD_PGMS];
    size_t n_child_pgms;
    const char *files[PPC_MAX_JOB_FILES];
    size_t n_files;
    const char *dspfs[PPC_MAX_JOB_FILES];
    size_t n_dspfs;
    const char *dspf_scripts[PPC_MAX_JOB_FILES];
    size_t n_dspf_scripts;
    const char *dspf_refs[32];
    size_t n_dspf_refs;
    const char *data_areas[PPC_MAX_JOB_DATA_AREAS];
    size_t n_data_areas;
    const char *data_area_out;
    const char *static_start;
    const char *srvpgms[PPC_MAX_MEMBERS];
    size_t n_srvpgms;
    const char *pep_args_hex[16];
    size_t n_pep_args;
    const char *services[32];
    size_t n_services;
    int print_opens;
    int print_pep_args;
    int bench;
    int no_recording;
    int auto_services;
    int dspf_headless;
    int dspf_tty;
    const char *dspf_tcp;
    const char *dspf_tn5250;
    const char *pg_conninfo;
    const char *pg_fd;
    const char *pg_schema;
    const char *curlib;
    const char *qtemp_pg_schema;
    const char *max_steps;
} Options;

/* One descriptor per command-line option.  Value options store into
 * `value`; flags set `flag`; `help` is the only terminating option. */
typedef struct {
    const char *name;
    const char **value;
    int *flag;
    int help;
} OptionDef;

static void trace_begin_cb(void *context){
    ppc_trace_step_begin((PpcTrace *)context);
}

static void trace_end_cb(void *context)
{
    ppc_trace_step_end((PpcTrace *)context);
}

/* The CL job already writes its own command report; a service log is not
 * part of that contract.  The existing dispatch requires some log sink when
 * a handler is bound, so --cl-job installs a discard sink unless the run
 * also asked for --service-log. */
static int discard_service_log(void *context,
                               const PpcServiceDesc *service,
                               const PpcStub *stub, const char *program,
                               const char *superseded_rule)
{
    (void)context;
    (void)service;
    (void)stub;
    (void)program;
    (void)superseded_rule;
    return 0;
}

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static long peak_rss_kb(void)
{
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return -1;
    }
    return usage.ru_maxrss;
}

static double cpu_seconds(void)
{
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return -1.0;
    }
    return (double)usage.ru_utime.tv_sec
         + (double)usage.ru_utime.tv_usec / 1e6
         + (double)usage.ru_stime.tv_sec
         + (double)usage.ru_stime.tv_usec / 1e6;
}

static void usage(const char *program)
{
    fprintf(stderr,
            "usage: %s --fixture DIR --entry NAME [--trace FILE] "
            "[--bench] [--no-recording] [--job-user NAME] "
            "[--job-timestamp ISO26] "
            "[--file NAME=STORE]... [--dspf NAME=DDS]... "
            "[--dspf-script [NAME=]FILE]... [--dspf-ref PATH]... "
            "[--data-area NAME=PACKED:DIGITS:DECIMALS:VALUE]... "
            "[--data-area-out FILE] [--static-start FILE] "
            "[--srvpgm FILE]... [--pep-arg HEX] "
            "[--service NAME[@ARG-DESC][+supersedes]]... "
            "[--user-space-out FILE] [--image-out FILE] [--cl-job FILE] "
            "[--child-pgm NAME=FILE]... --service-log FILE\n"
            "       %s --obj FILE --setup FILE --recording DIR "
            "--entry NAME\n"
            "          [--setup-sha256 HEX] [--trace FILE] [--bench] "
            "[--print-opens] [--job-user NAME] [--job-timestamp ISO26] "
            "[--file NAME=STORE]... [--dspf NAME=DDS]... "
            "[--dspf-script [NAME=]FILE]... [--dspf-ref PATH]... "
            "[--data-area NAME=PACKED:DIGITS:DECIMALS:VALUE]... "
            "[--data-area-out FILE] [--static-start FILE] "
            "[--srvpgm FILE]... [--pep-arg HEX] "
            "[--service NAME[@ARG-DESC][+supersedes]]... "
            "[--user-space-out FILE] [--image-out FILE] [--cl-job FILE] "
            "       %s --lib [LIB=]DIR|SAVF [--lib ...] --pgm [LIB/]NAME\n"
            "          [--entry NAME] [--pep-arg HEX]... [--job-user NAME] "
            "[--job-timestamp ISO26] [--qtemp DIR]\n"
            "          [--file NAME=STORE]... [--dspf NAME=DDS]... "
            "[--dspf-script [NAME=]FILE]... [--dspf-ref PATH]...\n"
            "          [--dspf-headless | --dspf-tty | --dspf-tcp PORT | "
            "--dspf-tn5250 PORT]\n"
            "          [--pg CONNINFO|env] [--pg-schema SCHEMA]\n"
            "          [--data-area NAME=PACKED:DIGITS:DECIMALS:VALUE]... "
            "[--cl-job FILE] [--service-log FILE]\n",
            program, program, program);
}

static int parse_options(int argc, char **argv,
                         const OptionDef *defs, size_t n_defs,
                         Options *options)
{
    int i;
    for (i = 1; i < argc; i++) {
        const OptionDef *def = NULL;
        size_t k;
        if (strcmp(argv[i], "--lib") == 0) {
            if (i + 1 >= argc || options->n_libs >= IBMI_MAX_LIBS) {
                return -1;
            }
            options->libs[options->n_libs++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--child-pgm") == 0) {
            if (i + 1 >= argc || options->n_child_pgms >= PPC_MAX_CHILD_PGMS) {
                return -1;
            }
            options->child_pgms[options->n_child_pgms++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--srvpgm") == 0) {
            if (i + 1 >= argc || options->n_srvpgms >= PPC_MAX_MEMBERS - 1) {
                return -1;
            }
            options->srvpgms[options->n_srvpgms++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--pep-arg") == 0) {
            if (i + 1 >= argc || options->n_pep_args >=
                    sizeof(options->pep_args_hex)
                    / sizeof(options->pep_args_hex[0])) {
                return -1;
            }
            options->pep_args_hex[options->n_pep_args++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--service") == 0) {
            if (i + 1 >= argc || options->n_services >=
                    sizeof(options->services) / sizeof(options->services[0])) {
                return -1;
            }
            options->services[options->n_services++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--file") == 0) {
            if (i + 1 >= argc || options->n_files >=
                    sizeof(options->files) / sizeof(options->files[0])) {
                return -1;
            }
            options->files[options->n_files++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--dspf") == 0) {
            if (i + 1 >= argc || options->n_dspfs >=
                    sizeof(options->dspfs) / sizeof(options->dspfs[0])) {
                return -1;
            }
            options->dspfs[options->n_dspfs++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--dspf-script") == 0) {
            if (i + 1 >= argc || options->n_dspf_scripts >=
                    sizeof(options->dspf_scripts)
                    / sizeof(options->dspf_scripts[0])) {
                return -1;
            }
            options->dspf_scripts[options->n_dspf_scripts++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--dspf-ref") == 0) {
            if (i + 1 >= argc || options->n_dspf_refs >=
                    sizeof(options->dspf_refs) / sizeof(options->dspf_refs[0])) {
                return -1;
            }
            options->dspf_refs[options->n_dspf_refs++] = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--data-area") == 0) {
            if (i + 1 >= argc || options->n_data_areas >=
                    sizeof(options->data_areas)
                    / sizeof(options->data_areas[0])) {
                return -1;
            }
            options->data_areas[options->n_data_areas++] = argv[++i];
            continue;
        }
        for (k = 0; k < n_defs; k++) {
            if (strcmp(argv[i], defs[k].name) == 0) {
                def = &defs[k];
                break;
            }
        }
        if (def == NULL) {
            return -1;
        }
        if (def->help) {
            return 1;
        }
        if (def->value != NULL) {
            if (i + 1 >= argc) {
                return -1;
            }
            *def->value = argv[++i];
        } else if (def->flag != NULL) {
            *def->flag = 1;
        }
    }
    return 0;
}

static int enable_service_spec(PpcMachine *machine, const char *spec,
                               char *err, size_t err_size)
{
    char copy[256];
    char *at;
    char *plus;
    const char *argument_descriptor = NULL;
    int supersedes_recording = 0;
    size_t length = strlen(spec);
    if (length == 0 || length >= sizeof(copy)) {
        snprintf(err, err_size, "service-dispatch: malformed service option");
        return -1;
    }
    memcpy(copy, spec, length + 1);
    plus = strrchr(copy, '+');
    if (plus != NULL) {
        if (strcmp(plus + 1, "supersedes") != 0) {
            snprintf(err, err_size, "service-dispatch: unknown service "
                     "option suffix '%s'", plus + 1);
            return -1;
        }
        *plus = '\0';
        supersedes_recording = 1;
    }
    at = strchr(copy, '@');
    if (at != NULL) {
        *at++ = '\0';
        if (*at == '\0') {
            snprintf(err, err_size, "service-dispatch: empty argument "
                     "descriptor for %s", copy);
            return -1;
        }
        argument_descriptor = at;
    }
    if (*copy == '\0') {
        snprintf(err, err_size, "service-dispatch: empty service name");
        return -1;
    }
    return ppc_service_enable(machine, copy, argument_descriptor,
                              supersedes_recording, err, err_size);
}

static int map_store_status(IbmiStoreStatus status)
{
    switch (status) {
    case IBMI_STORE_OK:
        return PPC_JOB_STORE_OK;
    case IBMI_STORE_NOT_FOUND:
        return PPC_JOB_STORE_NOT_FOUND;
    case IBMI_STORE_EOF:
        return PPC_JOB_STORE_EOF;
    case IBMI_STORE_BOF:
        return PPC_JOB_STORE_BOF;
    case IBMI_STORE_DUPLICATE_KEY:
        return PPC_JOB_STORE_DUPLICATE_KEY;
    default:
        return (int)status;
    }
}

static int job_setgt_high(void *store)
{
    return map_store_status(ibmi_store_setgt_high((IbmiStore *)store));
}

static int job_rewind(void *store)
{
    return map_store_status(ibmi_store_rewind((IbmiStore *)store));
}

static int job_read(void *store, uint8_t *record, size_t capacity,
                    uint64_t *ordinal)
{
    return map_store_status(ibmi_store_read((IbmiStore *)store, record,
                                            capacity, ordinal));
}

static int job_readp(void *store, uint8_t *record, size_t capacity,
                     uint64_t *ordinal)
{
    return map_store_status(ibmi_store_readp((IbmiStore *)store, record,
                                             capacity, ordinal));
}

static int job_chain(void *store, const uint8_t *key, size_t key_len,
                     uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    return map_store_status(ibmi_store_chain((IbmiStore *)store, key, key_len,
                                             record, capacity, ordinal));
}

static int job_setll(void *store, const uint8_t *key, size_t key_len)
{
    return map_store_status(ibmi_store_setll((IbmiStore *)store, key,
                                             key_len));
}

static int job_setgt(void *store, const uint8_t *key, size_t key_len)
{
    return map_store_status(ibmi_store_setgt((IbmiStore *)store, key,
                                             key_len));
}

static int job_reade(void *store, const uint8_t *key, size_t key_len,
                     uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    return map_store_status(ibmi_store_reade((IbmiStore *)store, key, key_len,
                                             record, capacity, ordinal));
}

static int job_readpe(void *store, const uint8_t *key, size_t key_len,
                      uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    return map_store_status(ibmi_store_readpe((IbmiStore *)store, key, key_len,
                                              record, capacity, ordinal));
}

static int job_write(void *store, const uint8_t *record, size_t size)
{
    return map_store_status(ibmi_store_write((IbmiStore *)store, record, size,
                                             NULL));
}

static int job_update(void *store, const uint8_t *record, size_t size)
{
    return map_store_status(ibmi_store_update((IbmiStore *)store, record, size));
}

static int job_delete(void *store)
{
    return map_store_status(ibmi_store_delete((IbmiStore *)store));
}

static int job_unlock(void *store)
{
    return map_store_status(ibmi_store_unlock((IbmiStore *)store));
}

static int job_setll_probe(void *store, const uint8_t *key, size_t key_len,
                           int *found_out, int *equal_out)
{
    return map_store_status(ibmi_store_setll_probe((IbmiStore *)store, key,
                                                   key_len, found_out, equal_out));
}

static int job_setgt_probe(void *store, const uint8_t *key, size_t key_len,
                           int *found_out)
{
    return map_store_status(ibmi_store_setgt_probe((IbmiStore *)store, key,
                                                   key_len, found_out));
}

static uint64_t job_record_count(void *store)
{
    return ibmi_store_record_count((const IbmiStore *)store);
}

static void job_close(void *store)
{
    (void)ibmi_store_close((IbmiStore *)store);
}

static void job_close_shared(void *store)
{
    (void)store;
}

static void sanitize_single_line(char *s)
{
    size_t i;
    size_t len;
    if (s == NULL) {
        return;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\t') {
            s[i] = ' ';
        }
    }
    len = i;
    while (len > 0 && s[len - 1u] == ' ') {
        s[--len] = '\0';
    }
}

static int eq_ascii_ci(const char *a, const char *b)
{
    size_t i = 0;
    if (a == NULL || b == NULL) {
        return a == b;
    }
    while (a[i] != '\0' && b[i] != '\0') {
        if (toupper((unsigned char)a[i]) != toupper((unsigned char)b[i])) {
            return 0;
        }
        i++;
    }
    return a[i] == '\0' && b[i] == '\0';
}

static int map_handle_status(const char *op, const IbmiStoreHandle *h,
                             IbmiStoreStatus status)
{
    int mapped = map_store_status(status);
    if (status != IBMI_STORE_OK
            && status != IBMI_STORE_NOT_FOUND
            && status != IBMI_STORE_EOF
            && status != IBMI_STORE_BOF
            && status != IBMI_STORE_DUPLICATE_KEY) {
        const IbmiStoreLayout *layout = ibmi_store_h_layout(h);
        const char *tbl = (layout != NULL && layout->name[0] != '\0')
                          ? layout->name : "?";
        fprintf(stderr, "ppcrun: %s %s(%s) failed: %s\n",
                h != NULL ? ibmi_store_backend_name(h->kind) : "store",
                op, tbl, ibmi_store_status_name(status));
    }
    return mapped;
}

static int job_h_setgt_high(void *store)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("setgt_high", h, ibmi_store_h_setgt_high(h));
}

static int job_h_rewind(void *store)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("rewind", h, ibmi_store_h_rewind(h));
}

static int job_h_read(void *store, uint8_t *record, size_t capacity,
                      uint64_t *ordinal)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("read", h,
                             ibmi_store_h_read(h, record, capacity, ordinal));
}

static int job_h_readp(void *store, uint8_t *record, size_t capacity,
                       uint64_t *ordinal)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("readp", h,
                             ibmi_store_h_readp(h, record, capacity, ordinal));
}

static int job_h_chain(void *store, const uint8_t *key, size_t key_len,
                       uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("chain", h,
                             ibmi_store_h_chain(h, key, key_len, record,
                                                capacity, ordinal));
}

static int job_h_setll(void *store, const uint8_t *key, size_t key_len)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("setll", h, ibmi_store_h_setll(h, key, key_len));
}

static int job_h_setgt(void *store, const uint8_t *key, size_t key_len)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("setgt", h, ibmi_store_h_setgt(h, key, key_len));
}

static int job_h_setll_probe(void *store, const uint8_t *key, size_t key_len,
                             int *found_out, int *equal_out)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("setll_probe", h,
                             ibmi_store_h_setll_probe(h, key, key_len,
                                                      found_out, equal_out));
}

static int job_h_setgt_probe(void *store, const uint8_t *key, size_t key_len,
                             int *found_out)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("setgt_probe", h,
                             ibmi_store_h_setgt_probe(h, key, key_len, found_out));
}

static uint64_t job_h_record_count(void *store)
{
    return ibmi_store_h_record_count((IbmiStoreHandle *)store);
}

static int job_h_reade(void *store, const uint8_t *key, size_t key_len,
                       uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("reade", h,
                             ibmi_store_h_reade(h, key, key_len, record,
                                                capacity, ordinal));
}

static int job_h_readpe(void *store, const uint8_t *key, size_t key_len,
                        uint8_t *record, size_t capacity, uint64_t *ordinal)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("readpe", h,
                             ibmi_store_h_readpe(h, key, key_len, record,
                                                 capacity, ordinal));
}

static int job_h_write(void *store, const uint8_t *record, size_t size)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("write", h,
                             ibmi_store_h_write(h, record, size, NULL));
}

static int job_h_update(void *store, const uint8_t *record, size_t size)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("update", h,
                             ibmi_store_h_update(h, record, size));
}

static int job_h_delete(void *store)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("delete", h, ibmi_store_h_delete_rec(h));
}

static int job_h_unlock(void *store)
{
    IbmiStoreHandle *h = (IbmiStoreHandle *)store;
    return map_handle_status("unlock", h, ibmi_store_h_unlock(h));
}

static void job_h_close(void *store)
{
    (void)ibmi_store_h_close((IbmiStoreHandle *)store);
}

static int populate_job_file_layout(PpcMachine *machine, const char *name,
                                    const IbmiStoreLayout *layout,
                                    uint8_t *default_row,
                                    const char *source_label,
                                    PpcJobFile **slot_out,
                                    char *err, size_t err_size)
{
    PpcJobFile *file = NULL;
    size_t i;
    size_t empty_slot = PPC_MAX_JOB_FILES;
    const char *file_name = name;
    char lib_name[16];
    const char *slash;

    *slot_out = NULL;
    lib_name[0] = '\0';
    if (name == NULL || name[0] == '\0') {
        snprintf(err, err_size, "job file: empty file name or store");
        return -1;
    }
    slash = strchr(name, '/');
    if (slash != NULL) {
        size_t lib_len = (size_t)(slash - name);
        if (lib_len == 0 || lib_len >= sizeof(lib_name)
                || slash[1] == '\0' || strchr(slash + 1, '/') != NULL) {
            snprintf(err, err_size, "job file: malformed qualified name '%s'",
                     name);
            return -1;
        }
        memcpy(lib_name, name, lib_len);
        lib_name[lib_len] = '\0';
        file_name = slash + 1;
    }
    if (strlen(file_name) >= sizeof(machine->job_files[0].name)) {
        snprintf(err, err_size, "job file: name '%s' is too long", file_name);
        return -1;
    }
    for (i = 0; i < machine->n_job_files; i++) {
        if (machine->job_files[i].name[0] == '\0') {
            if (empty_slot == PPC_MAX_JOB_FILES) {
                empty_slot = i;
            }
            continue;
        }
        if (strcmp(machine->job_files[i].name, file_name) == 0) {
            snprintf(err, err_size, "job file: duplicate file %s", file_name);
            return -1;
        }
    }
    if (empty_slot == PPC_MAX_JOB_FILES
            && machine->n_job_files >= PPC_MAX_JOB_FILES) {
        snprintf(err, err_size, "job file: too many --file rows");
        return -1;
    }
    if (layout == NULL || layout->format[0] == '\0') {
        snprintf(err, err_size, "job file: store %s has no record format",
                 source_label);
        return -1;
    }
    if (strlen(layout->format) >= sizeof(machine->job_files[0].format)) {
        snprintf(err, err_size, "job file: store %s format is too long",
                 source_label);
        return -1;
    }
    if (layout->key_count > PPC_MAX_JOB_FILE_KEYS) {
        snprintf(err, err_size, "job file: store %s has %zu keys, at most "
                 "%d are modelable", source_label, layout->key_count,
                 PPC_MAX_JOB_FILE_KEYS);
        return -1;
    }
    if (layout->field_count > PPC_MAX_JOB_FILE_FIELDS) {
        snprintf(err, err_size, "job file: store %s has %zu fields, at most "
                 "%d are modelable", source_label, layout->field_count,
                 PPC_MAX_JOB_FILE_FIELDS);
        return -1;
    }
    if (empty_slot < machine->n_job_files) {
        file = &machine->job_files[empty_slot];
    } else {
        file = &machine->job_files[machine->n_job_files++];
    }
    memset(file, 0, sizeof(*file));
    snprintf(file->name, sizeof(file->name), "%s", file_name);
    snprintf(file->library, sizeof(file->library), "%s", lib_name);
    snprintf(file->format, sizeof(file->format), "%s", layout->format);
    snprintf(file->physical_file, sizeof(file->physical_file), "%s", layout->physical_file);
    file->record_length = layout->record_length;
    file->logical = layout->logical;
    file->unique = layout->unique;
    file->key_count = (unsigned)layout->key_count;
    for (i = 0; i < layout->key_count; i++) {
        const IbmiStoreKeyField *key = &layout->keys[i];
        const IbmiStoreField *field = &layout->fields[key->field_index];
        snprintf(file->keys[i].name, sizeof(file->keys[i].name), "%s",
                 field->name);
        file->keys[i].length = field->length;
        file->keys[i].ascending = !key->descending;
    }
    file->field_count = (unsigned)layout->field_count;
    for (i = 0; i < layout->field_count; i++) {
        const IbmiStoreField *field = &layout->fields[i];
        snprintf(file->fields[i].name, sizeof(file->fields[i].name), "%s",
                 field->name);
        file->fields[i].type = (char)field->type;
        file->fields[i].offset = field->offset;
        file->fields[i].length = field->length;
        file->fields[i].digits = field->digits;
        file->fields[i].decimals = field->decimals;
        file->fields[i].has_dft = field->has_dft;
        if (field->has_dft) {
            snprintf(file->fields[i].dft_value, sizeof(file->fields[i].dft_value),
                     "%s", field->dft_value);
        }
    }
    file->default_record = default_row;
    file->kind = PPC_FILE_DISK;
    file->open = 0;
    *slot_out = file;
    return 0;
}

/* Attach an already-opened IbmiStore (disk-backed or native SAVF in-memory)
 * to machine->job_files.  When `shared` is 0, takes ownership of `store`;
 * always takes ownership of optional `default_row`. */
static int add_job_file_store(PpcMachine *machine, const char *name,
                              IbmiStore *store, uint8_t *default_row,
                              IbmiStoreMode mode, int shared,
                              const char *source_label,
                              char *err, size_t err_size)
{
    PpcJobFile *file = NULL;
    if (store == NULL) {
        snprintf(err, err_size, "job file: empty file name or store");
        free(default_row);
        return -1;
    }
    if (populate_job_file_layout(machine, name, ibmi_store_layout(store),
                                 default_row, source_label, &file,
                                 err, err_size) != 0) {
        if (!shared) ibmi_store_close(store);
        free(default_row);
        return -1;
    }
    file->store = store;
    file->is_store_handle = 0;
    file->backend_kind = (int)IBMI_BACKEND_LOCAL;
    file->setgt_high = job_setgt_high;
    file->rewind = job_rewind;
    file->read = job_read;
    file->readp = job_readp;
    file->chain = job_chain;
    file->setll = job_setll;
    file->setgt = job_setgt;
    file->setll_probe = job_setll_probe;
    file->setgt_probe = job_setgt_probe;
    file->record_count = job_record_count;
    file->reade = job_reade;
    file->readpe = job_readpe;
    file->close = shared ? job_close_shared : job_close;
    if (mode == IBMI_STORE_UPDATE || mode == IBMI_STORE_OUTPUT) {
        file->write_record = job_write;
    }
    if (mode == IBMI_STORE_UPDATE) {
        file->update_record = job_update;
        file->delete_record = job_delete;
    }
    file->unlock_record = job_unlock;
    return 0;
}

/* Attach a pluggable IbmiStoreHandle (e.g. IBMI_BACKEND_POSTGRES) to
 * machine->job_files.  Takes ownership of `handle` and optional `default_row`. */
static int add_job_file_handle(PpcMachine *machine, const char *name,
                               IbmiStoreHandle *handle, uint8_t *default_row,
                               IbmiStoreMode mode, const char *source_label,
                               char *err, size_t err_size)
{
    PpcJobFile *file = NULL;
    if (handle == NULL) {
        snprintf(err, err_size, "job file: empty file name or store handle");
        free(default_row);
        return -1;
    }
    if (populate_job_file_layout(machine, name, ibmi_store_h_layout(handle),
                                 default_row, source_label, &file,
                                 err, err_size) != 0) {
        (void)ibmi_store_h_close(handle);
        free(default_row);
        return -1;
    }
    file->store = handle;
    file->is_store_handle = 1;
    file->backend_kind = (int)handle->kind;
    file->setgt_high = job_h_setgt_high;
    file->rewind = job_h_rewind;
    file->read = job_h_read;
    file->readp = job_h_readp;
    file->chain = job_h_chain;
    file->setll = job_h_setll;
    file->setgt = job_h_setgt;
    file->setll_probe = job_h_setll_probe;
    file->setgt_probe = job_h_setgt_probe;
    file->record_count = job_h_record_count;
    file->reade = job_h_reade;
    file->readpe = job_h_readpe;
    file->close = job_h_close;
    if (mode == IBMI_STORE_UPDATE || mode == IBMI_STORE_OUTPUT) {
        file->write_record = job_h_write;
    }
    if (mode == IBMI_STORE_UPDATE) {
        file->update_record = job_h_update;
        file->delete_record = job_h_delete;
    }
    file->unlock_record = job_h_unlock;
    return 0;
}

static int add_job_file_path(PpcMachine *machine, const char *name,
                             const char *store_path, IbmiStoreMode mode,
                             char *err, size_t err_size)
{
    IbmiStore *store = NULL;
    IbmiStoreStatus status;
    if (name == NULL || name[0] == '\0' || store_path == NULL
            || store_path[0] == '\0') {
        snprintf(err, err_size, "job file: empty file or store path");
        return -1;
    }
    status = ibmi_store_open(store_path, mode, &store, err, err_size);
    if (status != IBMI_STORE_OK) {
        return -1;
    }
    return add_job_file_store(machine, name, store, NULL, mode, 0, store_path,
                              err, err_size);
}

static int add_job_file(PpcMachine *machine, const char *spec,
                        const IbmiClJob *parent_cl_job, char *err,
                        size_t err_size)
{
    char copy[512];
    char override_path[IBMI_CL_MAX_PATH];
    char *equals;
    const char *open_path;
    IbmiStoreMode mode = IBMI_STORE_INPUT;
    int explicit_mode = 0;
    size_t length = strlen(spec);
    if (length == 0 || length >= sizeof(copy)) {
        snprintf(err, err_size, "job file: malformed --file option");
        return -1;
    }
    memcpy(copy, spec, length + 1);
    equals = strchr(copy, '=');
    if (equals == NULL || equals == copy || equals[1] == '\0') {
        snprintf(err, err_size, "job file: expected NAME=STORE, got '%s'",
                 spec);
        return -1;
    }
    *equals++ = '\0';
    {
        char *colon = strrchr(equals, ':');
        if (colon != NULL && colon[1] != '\0') {
            if (strcmp(colon + 1, "update") == 0) {
                mode = IBMI_STORE_UPDATE;
                explicit_mode = 1;
                *colon = '\0';
            } else if (strcmp(colon + 1, "output") == 0) {
                mode = IBMI_STORE_OUTPUT;
                explicit_mode = 1;
                *colon = '\0';
            } else if (strcmp(colon + 1, "input") == 0) {
                mode = IBMI_STORE_INPUT;
                explicit_mode = 1;
                *colon = '\0';
            }
        }
    }
    if (equals[0] == '\0') {
        snprintf(err, err_size, "job file: empty store path");
        return -1;
    }
    open_path = equals;
    if (parent_cl_job != NULL) {
        const char *slash = strchr(copy, '/');
        const char *ovr_name = slash != NULL ? slash + 1 : copy;
        int orc = ibmi_cl_resolve_override(parent_cl_job, ovr_name,
                                           override_path,
                                           sizeof(override_path));
        if (orc < 0) {
            snprintf(err, err_size, "job file: cannot resolve OVRDBF for %s",
                     ovr_name);
            return -1;
        }
        if (orc == 0) {
            open_path = override_path;
            if (!explicit_mode) {
                mode = IBMI_STORE_UPDATE;
            }
        }
    }
    return add_job_file_path(machine, copy, open_path, mode, err, err_size);
}

static int apply_parent_overrides(PpcMachine *machine,
                                  const IbmiClJob *parent_cl_job,
                                  char *err, size_t err_size)
{
    int i;
    if (parent_cl_job == NULL) {
        return 0;
    }
    for (i = 0; i < parent_cl_job->n_overrides; i++) {
        const char *name = parent_cl_job->overrides[i].file;
        char path[IBMI_CL_MAX_PATH];
        size_t j;
        int present = 0;
        int orc;
        for (j = 0; j < machine->n_job_files; j++) {
            if (strcmp(machine->job_files[j].name, name) == 0) {
                present = 1;
                break;
            }
        }
        if (present) {
            continue;
        }
        orc = ibmi_cl_resolve_override(parent_cl_job, name,
                                       path, sizeof(path));
        if (orc < 0) {
            snprintf(err, err_size, "job file: cannot resolve OVRDBF for %s",
                     name);
            return -1;
        }
        if (orc == 0 && add_job_file_path(machine, name, path,
                                           IBMI_STORE_UPDATE,
                                           err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

typedef struct {
    char paths[64][512];
    const char *ptrs[64];
    size_t count;
} DspfRefs;

static void job_dspf_close(void *dspf)
{
    ibmi_dsp_file_free((IbmiDspFile *)dspf);
}

static void job_dspf_session_close(void *session)
{
    ibmi_dsp_session_destroy((IbmiDspSession *)session);
}

static void job_dspf_script_close(void *script)
{
    ibmi_dsp_script_free((IbmiDspScript *)script);
}

static int job_dspf_write_rrn(void *session, void *script, size_t *cursor,
                              const char *format, uint16_t rrn,
                              const uint8_t *indds,
                              const uint8_t *out_buf, size_t out_len,
                              char *err, size_t err_size)
{
    IbmiDspSession *sess = (IbmiDspSession *)session;
    if (sess != NULL && script != NULL
            && ibmi_dsp_terminal_attach_script(sess, (IbmiDspScript *)script,
                                               cursor, err, err_size) != 0) {
        return -1;
    }
    return ibmi_ws_write_buf(sess, format, rrn, indds, out_buf, out_len,
                             err, err_size);
}

static int job_dspf_write(void *session, void *script, size_t *cursor,
                          const char *format, const uint8_t *indds,
                          const uint8_t *out_buf, size_t out_len,
                          char *err, size_t err_size)
{
    return job_dspf_write_rrn(session, script, cursor, format, 0, indds,
                              out_buf, out_len, err, err_size);
}

static int job_dspf_update_rrn(void *session, const char *format, uint16_t rrn,
                               const uint8_t *indds,
                               const uint8_t *out_buf, size_t out_len,
                               char *err, size_t err_size)
{
    return ibmi_ws_update_buf((IbmiDspSession *)session, format, rrn,
                              indds, out_buf, out_len, err, err_size);
}

static int job_dspf_readc(void *session, const char *format,
                          uint16_t *out_rrn, uint8_t *out_indds,
                          uint8_t *in_buf, size_t in_cap,
                          char *err, size_t err_size)
{
    return ibmi_ws_readc_buf((IbmiDspSession *)session, format, out_rrn,
                             out_indds, in_buf, in_cap, err, err_size);
}

static int job_dspf_chain_rrn(void *session, const char *format, uint16_t rrn,
                              uint8_t *out_indds,
                              uint8_t *in_buf, size_t in_cap,
                              char *err, size_t err_size)
{
    return ibmi_ws_chain_buf((IbmiDspSession *)session, format, rrn,
                             out_indds, in_buf, in_cap, err, err_size);
}

static uint16_t job_dspf_lowest_rrn(void *session, const char *format)
{
    return ibmi_dsp_lowest_rrn((const IbmiDspSession *)session, format);
}

static int job_dspf_exfmt(void *session, void *script, size_t *cursor,
                          const char *format, const uint8_t *indds,
                          const uint8_t *out_buf, size_t out_len,
                          uint8_t *out_aid, uint8_t *out_indds,
                          uint8_t *in_buf, size_t in_cap,
                          int *out_ka_ky_idx,
                          char *err, size_t err_size)
{
    IbmiDspSession *sess = (IbmiDspSession *)session;
    if (sess != NULL && script != NULL
            && ibmi_dsp_terminal_attach_script(sess, (IbmiDspScript *)script,
                                               cursor, err, err_size) != 0) {
        return -1;
    }
    return ibmi_ws_exfmt_buf(sess, format, indds, out_buf, out_len,
                             out_aid, out_indds, in_buf, in_cap,
                             out_ka_ky_idx, err, err_size);
}

static int ends_with_ci(const char *s, const char *suffix)
{
    size_t slen = strlen(s);
    size_t tlen = strlen(suffix);
    size_t i;
    if (slen < tlen) {
        return 0;
    }
    for (i = 0; i < tlen; i++) {
        char a = s[slen - tlen + i];
        char b = suffix[i];
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

static int dspf_ref_push(DspfRefs *refs, const char *path, char *err,
                         size_t err_size)
{
    size_t i;
    for (i = 0; i < refs->count; i++) {
        if (strcmp(refs->paths[i], path) == 0) {
            return 0;
        }
    }
    if (refs->count >= sizeof(refs->ptrs) / sizeof(refs->ptrs[0])) {
        snprintf(err, err_size, "job dspf: too many --dspf-ref files");
        return -1;
    }
    if (strlen(path) >= sizeof(refs->paths[0])) {
        snprintf(err, err_size, "job dspf: --dspf-ref path is too long");
        return -1;
    }
    snprintf(refs->paths[refs->count], sizeof(refs->paths[0]), "%s", path);
    refs->ptrs[refs->count] = refs->paths[refs->count];
    refs->count++;
    return 0;
}

static int collect_dspf_refs(const char *const *inputs, size_t n_inputs,
                             DspfRefs *refs, char *err, size_t err_size)
{
    size_t i;
    refs->count = 0;
    for (i = 0; i < n_inputs; i++) {
        struct stat st;
        if (stat(inputs[i], &st) != 0) {
            snprintf(err, err_size, "job dspf: cannot stat --dspf-ref %s: %s",
                     inputs[i], strerror(errno));
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            DIR *dir = opendir(inputs[i]);
            struct dirent *ent;
            if (dir == NULL) {
                snprintf(err, err_size,
                         "job dspf: cannot open --dspf-ref directory %s: %s",
                         inputs[i], strerror(errno));
                return -1;
            }
            while ((ent = readdir(dir)) != NULL) {
                char joined[512];
                if (!ends_with_ci(ent->d_name, ".pf.dds")
                        && !ends_with_ci(ent->d_name, ".lf.dds")) {
                    continue;
                }
                if (snprintf(joined, sizeof(joined), "%s/%s", inputs[i],
                             ent->d_name) >= (int)sizeof(joined)) {
                    closedir(dir);
                    snprintf(err, err_size,
                             "job dspf: --dspf-ref path is too long");
                    return -1;
                }
                if (dspf_ref_push(refs, joined, err, err_size) != 0) {
                    closedir(dir);
                    return -1;
                }
            }
            closedir(dir);
        } else if (dspf_ref_push(refs, inputs[i], err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

/* Attach an already-parsed IbmiDspFile (from DDS or native binary SAVF)
 * to machine->job_files.  Takes ownership of `dspf` (frees it on error). */
static int add_job_dspf_file(PpcMachine *machine, const char *name,
                             IbmiDspFile *dspf, const char *source_label,
                             char *err, size_t err_size)
{
    IbmiDspSession *session;
    PpcJobFile *file;
    size_t i;

    if (name == NULL || name[0] == '\0' || dspf == NULL) {
        snprintf(err, err_size, "job dspf: empty name or display file");
        ibmi_dsp_file_free(dspf);
        return -1;
    }
    if (strlen(name) >= sizeof(machine->job_files[0].name)) {
        snprintf(err, err_size, "job dspf: name '%s' is too long", name);
        ibmi_dsp_file_free(dspf);
        return -1;
    }
    if (machine->n_job_files >= PPC_MAX_JOB_FILES) {
        snprintf(err, err_size, "job dspf: too many --file/--dspf rows");
        ibmi_dsp_file_free(dspf);
        return -1;
    }
    for (i = 0; i < machine->n_job_files; i++) {
        if (strcmp(machine->job_files[i].name, name) == 0) {
            snprintf(err, err_size, "job dspf: duplicate file %s", name);
            ibmi_dsp_file_free(dspf);
            return -1;
        }
    }
    if (dspf->format_count > PPC_MAX_DSPF_FORMATS) {
        snprintf(err, err_size, "job dspf: %s has %u formats, max %d",
                 source_label != NULL ? source_label : name,
                 (unsigned)dspf->format_count, PPC_MAX_DSPF_FORMATS);
        ibmi_dsp_file_free(dspf);
        return -1;
    }
    session = ibmi_dsp_session_create(dspf, err, err_size);
    if (session == NULL) {
        ibmi_dsp_file_free(dspf);
        return -1;
    }
    file = &machine->job_files[machine->n_job_files];
    memset(file, 0, sizeof(*file));
    snprintf(file->name, sizeof(file->name), "%s", name);
    file->kind = PPC_FILE_DSPF;
    file->indara = dspf->indara != 0;
    file->dspf_format_count = dspf->format_count;
    file->dspf_max_format_len = 0;
    for (i = 0; i < dspf->format_count; i++) {
        const IbmiDspFormat *fmt = &dspf->formats[i];
        uint32_t flen = fmt->buffer_length;
        if (!file->indara) {
            uint32_t out_b = 0;
            uint32_t in_b = 0;
            size_t j;
            for (j = 0; j < fmt->field_count; j++) {
                const IbmiDspField *fld = &fmt->fields[j];
                if (fld->buffer_offset < 0 || fld->buffer_length == 0u) {
                    continue;
                }
                if (fld->usage == IBMI_DSP_USAGE_OUTPUT
                        || fld->usage == IBMI_DSP_USAGE_BOTH
                        || fld->usage == IBMI_DSP_USAGE_HIDDEN) {
                    out_b += fld->buffer_length;
                }
                if (fld->usage == IBMI_DSP_USAGE_INPUT
                        || fld->usage == IBMI_DSP_USAGE_BOTH
                        || fld->usage == IBMI_DSP_USAGE_HIDDEN) {
                    in_b += fld->buffer_length;
                }
            }
            out_b += fmt->option_ind_count;
            in_b += fmt->response_ind_count;
            flen = out_b > in_b ? out_b : in_b;
        }
        if (flen > file->dspf_max_format_len) {
            file->dspf_max_format_len = flen;
        }
        snprintf(file->dspf_formats[i], sizeof(file->dspf_formats[i]), "%s",
                 fmt->name);
    }
    file->store = dspf;
    file->open = 0;
    file->close = job_dspf_close;
    file->dsp_session = session;
    file->dsp_session_close = job_dspf_session_close;
    file->dsp_write = job_dspf_write;
    file->dsp_write_rrn = job_dspf_write_rrn;
    file->dsp_update_rrn = job_dspf_update_rrn;
    file->dsp_readc = job_dspf_readc;
    file->dsp_chain_rrn = job_dspf_chain_rrn;
    file->dsp_lowest_rrn = job_dspf_lowest_rrn;
    file->dsp_exfmt = job_dspf_exfmt;
    machine->n_job_files++;
    return 0;
}

static int add_job_dspf(PpcMachine *machine, const char *spec,
                        const DspfRefs *refs, char *err, size_t err_size)
{
    char copy[512];
    char *equals;
    IbmiDspFile *dspf;
    size_t length = strlen(spec);

    if (length == 0 || length >= sizeof(copy)) {
        snprintf(err, err_size, "job dspf: malformed --dspf option");
        return -1;
    }
    memcpy(copy, spec, length + 1);
    equals = strchr(copy, '=');
    if (equals == NULL || equals == copy || equals[1] == '\0') {
        snprintf(err, err_size, "job dspf: expected NAME=DDS, got '%s'", spec);
        return -1;
    }
    *equals++ = '\0';
    dspf = ibmi_dsp_file_new();
    if (dspf == NULL) {
        snprintf(err, err_size, "job dspf: out of memory");
        return -1;
    }
    if (ibmi_dsp_parse_file(dspf, equals, refs->ptrs, refs->count,
                            err, err_size) != 0) {
        ibmi_dsp_file_free(dspf);
        return -1;
    }
    return add_job_dspf_file(machine, copy, dspf, equals, err, err_size);
}

static int add_job_dspf_script(PpcMachine *machine, const char *spec,
                               char *err, size_t err_size)
{
    char copy[512];
    const char *equals = strchr(spec, '=');
    const char *script_path = spec;
    PpcJobFile *target = NULL;
    IbmiDspScript *script = NULL;
    size_t i;

    if (spec[0] == '\0') {
        snprintf(err, err_size, "job dspf-script: empty --dspf-script option");
        return -1;
    }
    if (equals != NULL) {
        size_t name_len = (size_t)(equals - spec);
        if (name_len == 0 || name_len >= sizeof(copy) || equals[1] == '\0') {
            snprintf(err, err_size,
                     "job dspf-script: expected [NAME=]FILE, got '%s'", spec);
            return -1;
        }
        memcpy(copy, spec, name_len);
        copy[name_len] = '\0';
        script_path = equals + 1;
        for (i = 0; i < machine->n_job_files; i++) {
            if (machine->job_files[i].kind == PPC_FILE_DSPF
                    && strcmp(machine->job_files[i].name, copy) == 0) {
                target = &machine->job_files[i];
                break;
            }
        }
        if (target == NULL) {
            snprintf(err, err_size,
                     "job dspf-script: no display file %s", copy);
            return -1;
        }
    } else {
        size_t dspf_count = 0;
        for (i = 0; i < machine->n_job_files; i++) {
            if (machine->job_files[i].kind == PPC_FILE_DSPF) {
                target = &machine->job_files[i];
                dspf_count++;
            }
        }
        if (dspf_count != 1) {
            snprintf(err, err_size,
                     "job dspf-script: %zu display files loaded; specify NAME=FILE",
                     dspf_count);
            return -1;
        }
    }
    if (target->dsp_script != NULL) {
        snprintf(err, err_size,
                 "job dspf-script: duplicate script for display file %s",
                 target->name);
        return -1;
    }
    script = ibmi_dsp_script_load(script_path, err, err_size);
    if (script == NULL) {
        return -1;
    }
    target->dsp_script = script;
    target->dsp_script_close = job_dspf_script_close;
    target->dsp_script_cursor = 0;
    if (target->dsp_session != NULL
            && ibmi_dsp_terminal_attach_script(
                (IbmiDspSession *)target->dsp_session, script,
                &target->dsp_script_cursor, err, err_size) != 0) {
        ibmi_dsp_script_free(script);
        target->dsp_script = NULL;
        target->dsp_script_close = NULL;
        return -1;
    }
    return 0;
}

static int parse_tcp_port(const char *text, uint16_t *port_out)
{
    const char *p = text;
    unsigned long val = 0;
    if (text == NULL || *text == '\0') {
        return -1;
    }
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        val = val * 10u + (unsigned long)(*p - '0');
        if (val > 65535u) {
            return -1;
        }
    }
    if (val == 0) {
        return -1;
    }
    *port_out = (uint16_t)val;
    return 0;
}

static int options_terminal_mode(const Options *options,
                                 IbmiTermMode *mode_out, uint16_t *port_out,
                                 char *err, size_t err_size)
{
    int count = 0;
    if (options->dspf_headless) {
        count++;
        *mode_out = IBMI_TERM_HEADLESS_NDJSON;
    }
    if (options->dspf_tty) {
        count++;
        *mode_out = IBMI_TERM_TTY_ANSI;
    }
    if (options->dspf_tcp != NULL) {
        count++;
        *mode_out = IBMI_TERM_TCP_NDJSON;
    }
    if (options->dspf_tn5250 != NULL) {
        count++;
        *mode_out = IBMI_TERM_TCP_TN5250;
    }
    if (count == 0) {
        return 0;
    }
    if (count > 1) {
        snprintf(err, err_size,
                 "ppcrun: --dspf-headless, --dspf-tty, --dspf-tcp, and "
                 "--dspf-tn5250 are mutually exclusive");
        return -1;
    }
    if (options->n_dspf_scripts > 0) {
        snprintf(err, err_size,
                 "ppcrun: --dspf-script cannot be combined with interactive "
                 "or headless terminal options");
        return -1;
    }
    *port_out = 0;
    if (options->dspf_tcp != NULL
            && parse_tcp_port(options->dspf_tcp, port_out) != 0) {
        snprintf(err, err_size, "ppcrun: invalid --dspf-tcp port '%s'",
                 options->dspf_tcp);
        return -1;
    }
    if (options->dspf_tn5250 != NULL
            && parse_tcp_port(options->dspf_tn5250, port_out) != 0) {
        snprintf(err, err_size, "ppcrun: invalid --dspf-tn5250 port '%s'",
                 options->dspf_tn5250);
        return -1;
    }
    return 1;
}

static int attach_job_dspf_terminal(PpcJobFile *file, const Options *options,
                                    IbmiTermServer *term_srv,
                                    char *err, size_t err_size)
{
    IbmiTermConfig cfg;
    if (file == NULL || options == NULL || file->kind != PPC_FILE_DSPF
            || file->dsp_session == NULL || file->dsp_script != NULL) {
        return 0;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.file = (const IbmiDspFile *)file->store;
    cfg.session_title = file->name;
    if (options->dspf_headless) {
        return ibmi_term_attach_ndjson_fd((IbmiDspSession *)file->dsp_session,
                                          STDIN_FILENO, STDOUT_FILENO, &cfg,
                                          err, err_size);
    }
    if (options->dspf_tty) {
        return ibmi_term_attach_tty((IbmiDspSession *)file->dsp_session,
                                    &cfg, err, err_size);
    }
    if (term_srv != NULL) {
        return ibmi_term_attach_server((IbmiDspSession *)file->dsp_session,
                                       term_srv, &cfg, err, err_size);
    }
    return 0;
}

static int parse_unsigned_field(const char *text, unsigned *out)
{
    const char *p = text;
    unsigned long value = 0;
    if (text == NULL || *text == '\0') {
        return -1;
    }
    /* Metadata is a decimal count: digits only, no sign, space or suffix. */
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        value = value * 10 + (unsigned long)(*p - '0');
        if (value > 1000) {
            return -1;
        }
    }
    *out = (unsigned)value;
    return 0;
}

static int add_job_data_area_with_path(PpcMachine *machine, const char *name,
                                       const char *type_spec,
                                       const char *backing_path,
                                       char *err, size_t err_size)
{
    char copy[2200];
    char *type;
    char *digits_text;
    char *decimals_text;
    char *value_text;
    char *colon;
    char *end = NULL;
    unsigned digits;
    unsigned decimals;
    int64_t value;
    int length;
    PpcJobDataArea *area;
    size_t i;
    size_t spec_length;
    if (name == NULL || name[0] == '\0' || type_spec == NULL
            || type_spec[0] == '\0') {
        snprintf(err, err_size, "data area: empty name or specification");
        return -1;
    }
    spec_length = strlen(type_spec);
    if (spec_length >= sizeof(copy)) {
        snprintf(err, err_size, "data area %s: specification is too long",
                 name);
        return -1;
    }
    memcpy(copy, type_spec, spec_length + 1);
    type = copy;
    colon = strchr(type, ':');
    if (colon == NULL) {
        goto shape;
    }
    *colon++ = '\0';
    if (strcmp(type, "CHAR") == 0 || strcmp(type, "LGL") == 0) {
        unsigned clen = 0u;
        char *val_p;
        size_t vlen, k;
        uint8_t *dst;
        int is_lgl = (strcmp(type, "LGL") == 0);
        char *len_text = colon;
        colon = strchr(len_text, ':');
        if (colon == NULL) goto shape;
        *colon++ = '\0';
        val_p = colon;
        if (parse_unsigned_field(len_text, &clen) != 0 || clen == 0u
                || clen > IBMI_DTAARA_MAX_BYTES) {
            snprintf(err, err_size, "data area %s: bad %s length '%s'",
                     name, type, len_text);
            return -1;
        }
        if (is_lgl) clen = 1u;
        if (strlen(name) >= sizeof(machine->job_data_areas[0].name)) {
            snprintf(err, err_size, "data area: name '%s' is too long", name);
            return -1;
        }
        if (machine->n_job_data_areas >= PPC_MAX_JOB_DATA_AREAS) {
            snprintf(err, err_size, "data area: too many --data-area rows");
            return -1;
        }
        for (i = 0; i < machine->n_job_data_areas; i++) {
            if (strcmp(machine->job_data_areas[i].name, name) == 0) {
                snprintf(err, err_size, "data area: duplicate area %s", name);
                return -1;
            }
        }
        if (backing_path != NULL
                && strlen(backing_path) >= sizeof(machine->job_data_areas[0].path)) {
            snprintf(err, err_size, "data area %s: backing path is too long", name);
            return -1;
        }
        area = &machine->job_data_areas[machine->n_job_data_areas];
        memset(area, 0, sizeof(*area));
        snprintf(area->name, sizeof(area->name), "%s", name);
        area->type = is_lgl ? PPC_JOB_DATA_AREA_LGL : PPC_JOB_DATA_AREA_CHAR;
        area->length = clen;
        if (backing_path != NULL && backing_path[0] != '\0') {
            snprintf(area->path, sizeof(area->path), "%s", backing_path);
        }
        if (clen <= sizeof(area->value)) {
            dst = area->value;
        } else {
            area->ext_value = (uint8_t *)malloc(clen);
            if (area->ext_value == NULL) {
                snprintf(err, err_size, "data area %s: out of memory (%u bytes)", name, clen);
                return -1;
            }
            dst = area->ext_value;
        }
        vlen = strlen(val_p);
        while (vlen > 0u && (val_p[vlen - 1u] == '\n' || val_p[vlen - 1u] == '\r')) {
            vlen--;
        }
        if (is_lgl) {
            dst[0] = (vlen > 0u && val_p[0] == '1') ? 0xF1u : 0xF0u;
        } else {
            memset(dst, 0x40, clen);
            if (vlen > clen) vlen = clen;
            for (k = 0u; k < vlen; k++) {
                uint8_t eb = ibmi_latin1_to_cp037[(unsigned char)val_p[k]];
                dst[k] = eb ? eb : 0x40u;
            }
        }
        machine->n_job_data_areas++;
        return 0;
    }
    digits_text = colon;
    colon = strchr(digits_text, ':');
    if (colon == NULL) {
        goto shape;
    }
    *colon++ = '\0';
    decimals_text = colon;
    colon = strchr(decimals_text, ':');
    if (colon == NULL) {
        goto shape;
    }
    *colon++ = '\0';
    value_text = colon;
    if (strcmp(type, "PACKED") != 0) {
        snprintf(err, err_size, "data area %s: type %s is not evidenced; "
                 "only PACKED is supported", name, type);
        return -1;
    }
    if (parse_unsigned_field(digits_text, &digits) != 0
            || parse_unsigned_field(decimals_text, &decimals) != 0
            || digits == 0 || digits > 15 || decimals > digits) {
        snprintf(err, err_size, "data area %s: bad DIGITS:DECIMALS", name);
        return -1;
    }
    errno = 0;
    value = strtoll(value_text, &end, 10);
    if (end == NULL || end == value_text || *end != '\0' || errno != 0) {
        snprintf(err, err_size, "data area %s: bad VALUE '%s' (a decimal "
                 "number is required)", name, value_text);
        return -1;
    }
    length = ppc_job_packed_length(digits);
    if (length <= 0 || (size_t)length
            > sizeof(machine->job_data_areas[0].value)) {
        snprintf(err, err_size, "data area %s: storage length is too large",
                 name);
        return -1;
    }
    if (strlen(name) >= sizeof(machine->job_data_areas[0].name)) {
        snprintf(err, err_size, "data area: name '%s' is too long", name);
        return -1;
    }
    if (machine->n_job_data_areas >= PPC_MAX_JOB_DATA_AREAS) {
        snprintf(err, err_size, "data area: too many --data-area rows");
        return -1;
    }
    for (i = 0; i < machine->n_job_data_areas; i++) {
        if (strcmp(machine->job_data_areas[i].name, name) == 0) {
            snprintf(err, err_size, "data area: duplicate area %s", name);
            return -1;
        }
    }
    if (backing_path != NULL
            && strlen(backing_path) >= sizeof(machine->job_data_areas[0].path)) {
        snprintf(err, err_size, "data area %s: backing path is too long", name);
        return -1;
    }
    area = &machine->job_data_areas[machine->n_job_data_areas];
    memset(area, 0, sizeof(*area));
    snprintf(area->name, sizeof(area->name), "%s", name);
    area->type = PPC_JOB_DATA_AREA_PACKED;
    area->digits = digits;
    area->decimals = decimals;
    area->length = (unsigned)length;
    if (backing_path != NULL && backing_path[0] != '\0') {
        snprintf(area->path, sizeof(area->path), "%s", backing_path);
    }
    if (ppc_job_packed_encode(value, digits, area->value, (size_t)length)
            != 0) {
        snprintf(err, err_size, "data area %s: value %lld does not fit "
                 "%u digits", name, (long long)value, digits);
        return -1;
    }
    machine->n_job_data_areas++;
    return 0;
shape:
    snprintf(err, err_size, "data area: expected "
             "TYPE:DIGITS:DECIMALS:VALUE, got '%s'", type_spec);
    return -1;
}

static int add_job_data_area_from_ibmi(PpcMachine *machine, const char *name,
                                       const IbmiDtaara *da,
                                       char *err, size_t err_size)
{
    PpcJobDataArea *area;
    size_t i;

    if (name == NULL || name[0] == '\0' || da == NULL || da->length == 0u
            || da->length > IBMI_DTAARA_MAX_BYTES) {
        snprintf(err, err_size, "data area: invalid native *DTAARA");
        return -1;
    }
    if (strlen(name) >= sizeof(machine->job_data_areas[0].name)) {
        snprintf(err, err_size, "data area: name '%s' is too long", name);
        return -1;
    }
    if (machine->n_job_data_areas >= PPC_MAX_JOB_DATA_AREAS) {
        snprintf(err, err_size, "data area: too many job data areas");
        return -1;
    }
    for (i = 0; i < machine->n_job_data_areas; i++) {
        if (strcmp(machine->job_data_areas[i].name, name) == 0) {
            snprintf(err, err_size, "data area: duplicate area %s", name);
            return -1;
        }
    }
    area = &machine->job_data_areas[machine->n_job_data_areas];
    memset(area, 0, sizeof(*area));
    snprintf(area->name, sizeof(area->name), "%s", name);
    if (da->type == IBMI_DTAARA_DEC) {
        area->type = PPC_JOB_DATA_AREA_PACKED;
        area->digits = da->digits;
        area->decimals = da->decimals;
    } else if (da->type == IBMI_DTAARA_CHAR) {
        area->type = PPC_JOB_DATA_AREA_CHAR;
    } else if (da->type == IBMI_DTAARA_LGL) {
        area->type = PPC_JOB_DATA_AREA_LGL;
    } else {
        snprintf(err, err_size, "data area %s: unsupported native type 0x%02x",
                 name, (unsigned)da->type);
        return -1;
    }
    area->length = da->length;
    if (da->length <= sizeof(area->value)) {
        memcpy(area->value, da->value, da->length);
    } else {
        area->ext_value = malloc(da->length);
        if (area->ext_value == NULL) {
            snprintf(err, err_size, "data area %s: out of memory (%u bytes)",
                     name, (unsigned)da->length);
            return -1;
        }
        memcpy(area->ext_value, da->value, da->length);
    }
    machine->n_job_data_areas++;
    return 0;
}

static int add_job_data_area(PpcMachine *machine, const char *spec,
                             char *err, size_t err_size)
{
    char copy[256];
    char *equals;
    size_t spec_length = strlen(spec);
    if (spec_length == 0 || spec_length >= sizeof(copy)) {
        snprintf(err, err_size, "data area: malformed --data-area option");
        return -1;
    }
    memcpy(copy, spec, spec_length + 1);
    equals = strchr(copy, '=');
    if (equals == NULL || equals == copy || equals[1] == '\0') {
        snprintf(err, err_size, "data area: expected "
                 "NAME=TYPE:DIGITS:DECIMALS:VALUE, got '%s'", spec);
        return -1;
    }
    *equals++ = '\0';
    return add_job_data_area_with_path(machine, copy, equals, NULL,
                                       err, err_size);
}

static int write_data_area_out(const char *path, const PpcMachine *machine,
                               char *err, size_t err_size)
{
    static const char hex[] = "0123456789abcdef";
    FILE *file = fopen(path, "wb");
    size_t i;
    if (file == NULL) {
        snprintf(err, err_size, "data-area-out: cannot open %s", path);
        return -1;
    }
    for (i = 0; i < machine->n_job_data_areas; i++) {
        const PpcJobDataArea *area = &machine->job_data_areas[i];
        const uint8_t *bytes = ppc_job_data_area_bytes(area);
        unsigned j;
        if (fprintf(file, "%s\t", area->name) < 0) {
            goto write_error;
        }
        for (j = 0; j < area->length; j++) {
            if (fputc(hex[bytes[j] >> 4], file) == EOF
                    || fputc(hex[bytes[j] & 15], file) == EOF) {
                goto write_error;
            }
        }
        if (fputc('\n', file) == EOF) {
            goto write_error;
        }
    }
    if (fclose(file) != 0) {
        snprintf(err, err_size, "data-area-out: cannot close %s", path);
        return -1;
    }
    return 0;
write_error:
    snprintf(err, err_size, "data-area-out: cannot write %s", path);
    fclose(file);
    return -1;
}

static void write_image_address(FILE *file, uint64_t address)
{
    fprintf(file, "{\"space\":\"emulator\",\"type\":\"address\","
            "\"value\":\"0x%016llx\"}", (unsigned long long)address);
}

/* The machine state at step 0, in the fixture image format: every byte plus
 * the unknown mask the machine actually holds after activation init and the
 * job setup inputs, before any instruction executes.  The known-in-both
 * folder folds the all-C trace from this image instead of from the loader
 * image, so activation invalidations and literal copies are represented
 * without hand-listed addresses.  The bytes live in FILE.bin. */
static int write_initial_image(const char *path, const PpcMachine *machine,
                               char *err, size_t err_size)
{
    size_t path_length = strlen(path);
    char *bin_path = malloc(path_length + 5);
    const char *bin_name;
    FILE *file;
    char digest[65];
    size_t i;
    int rc = 0;

    if (bin_path == NULL) {
        snprintf(err, err_size, "image-out: out of memory");
        return -1;
    }
    snprintf(bin_path, path_length + 5, "%s.bin", path);
    file = fopen(bin_path, "wb");
    if (file == NULL) {
        snprintf(err, err_size, "image-out: cannot create %s", bin_path);
        free(bin_path);
        return -1;
    }
    if (fwrite(machine->mem, 1, machine->mem_size, file) != machine->mem_size
            || fclose(file) != 0) {
        snprintf(err, err_size, "image-out: cannot write %s", bin_path);
        free(bin_path);
        return -1;
    }
    bin_name = strrchr(bin_path, '/');
    bin_name = bin_name != NULL ? bin_name + 1 : bin_path;
    sha256_hex(machine->mem, machine->mem_size, digest);
    file = fopen(path, "wb");
    if (file == NULL) {
        snprintf(err, err_size, "image-out: cannot create %s", path);
        free(bin_path);
        return -1;
    }
    if (fprintf(file, "{\"kind\":\"machine-image\",\"memory\":{\"bin\":"
                "\"%s\",\"bin_sha256\":\"%s\",\"segments\":[{\"bin_offset\":0,"
                "\"length\":%zu,\"sha256\":\"%s\",\"start\":",
                bin_name, digest, machine->mem_size, digest) < 0) {
        rc = -1;
    }
    write_image_address(file, 0);
    if (rc == 0 && fprintf(file, "}],\"sha256\":\"%s\",\"size\":%zu,"
                           "\"unknown_ranges\":[", digest,
                           machine->mem_size) < 0) {
        rc = -1;
    }
    {
        int first = 1;
        for (i = 0; rc == 0 && i < machine->mem_size; i++) {
            size_t start;
            size_t end;
            if (!ppc_mem_unknown(machine, (uint64_t)i)) {
                continue;
            }
            start = i;
            while (i < machine->mem_size
                    && ppc_mem_unknown(machine, (uint64_t)i)) {
                i++;
            }
            end = i;
            i--;
            if (!first && fputc(',', file) == EOF) {
                rc = -1;
                break;
            }
            first = 0;
            if (fputs("{\"end\":", file) == EOF) {
                rc = -1;
                break;
            }
            write_image_address(file, (uint64_t)end);
            if (fputs(",\"start\":", file) == EOF) {
                rc = -1;
                break;
            }
            write_image_address(file, (uint64_t)start);
            if (fputc('}', file) == EOF) {
                rc = -1;
            }
        }
    }
    if (rc == 0 && fputs("]}}\n", file) == EOF) {
        rc = -1;
    }
    if (fflush(file) != 0 || ferror(file) || fclose(file) != 0) {
        rc = -1;
    }
    if (rc != 0) {
        snprintf(err, err_size, "image-out: cannot write %s", path);
    }
    free(bin_path);
    return rc;
}

static int write_static_start(const char *path, const PpcMachine *machine,
                              char *err, size_t err_size)
{
    FILE *file;
    size_t i;
    if (machine->static_base + 16384u > machine->mem_size) {
        snprintf(err, err_size, "static-start: static base 0x%llx is "
                 "outside the image", (unsigned long long)machine->static_base);
        return -1;
    }
    file = fopen(path, "wb");
    if (file == NULL) {
        snprintf(err, err_size, "static-start: cannot open %s", path);
        return -1;
    }
    if (fwrite(machine->mem + machine->static_base, 1, 16384u, file)
            != 16384u) {
        snprintf(err, err_size, "static-start: cannot write %s", path);
        fclose(file);
        return -1;
    }
    for (i = 0; i < 16384u; i++) {
        int unknown = ppc_mem_unknown(machine, machine->static_base + i);
        if (fputc(unknown ? 1 : 0, file) == EOF) {
            snprintf(err, err_size, "static-start: cannot write %s", path);
            fclose(file);
            return -1;
        }
    }
    if (fclose(file) != 0) {
        snprintf(err, err_size, "static-start: cannot close %s", path);
        return -1;
    }
    return 0;
}

static int parse_cli_options(int argc, char **argv, Options *options)
{
    const OptionDef defs[] = {
        {"--fixture", &options->fixture, NULL, 0},
        {"--obj", &options->obj, NULL, 0},
        {"--pgm", &options->pgm, NULL, 0},
        {"--services", &options->services_mode, NULL, 0},
        {"--qtemp", &options->qtemp, NULL, 0},
        {"--setup", &options->setup, NULL, 0},
        {"--setup-sha256", &options->setup_sha256, NULL, 0},
        {"--recording", &options->recording, NULL, 0},
        {"--entry", &options->entry, NULL, 0},
        {"--trace", &options->trace, NULL, 0},
        {"--service-log", &options->service_log_path, NULL, 0},
        {"--user-space-out", &options->user_space_out, NULL, 0},
        {"--image-out", &options->image_out, NULL, 0},
        {"--job-user", &options->job_user, NULL, 0},
        {"--job-timestamp", &options->job_timestamp, NULL, 0},
        {"--cl-job", &options->cl_job_path, NULL, 0},
        {"--data-area-out", &options->data_area_out, NULL, 0},
        {"--static-start", &options->static_start, NULL, 0},
        {"--srvpgm", NULL, NULL, 0},
        {"--pep-arg", NULL, NULL, 0},
        {"--audit-opens", NULL, &options->print_opens, 0},
        {"--print-opens", NULL, &options->print_opens, 0},
        {"--print-pep-args", NULL, &options->print_pep_args, 0},
        {"--bench", NULL, &options->bench, 0},
        {"--no-recording", NULL, &options->no_recording, 0},
        {"--dspf-headless", NULL, &options->dspf_headless, 0},
        {"--dspf-tty", NULL, &options->dspf_tty, 0},
        {"--dspf-tcp", &options->dspf_tcp, NULL, 0},
        {"--dspf-tn5250", &options->dspf_tn5250, NULL, 0},
        {"--pg", &options->pg_conninfo, NULL, 0},
        {"--pg-fd", &options->pg_fd, NULL, 0},
        {"--pg-schema", &options->pg_schema, NULL, 0},
        {"--curlib", &options->curlib, NULL, 0},
        {"--qtemp-pg-schema", &options->qtemp_pg_schema, NULL, 0},
        {"--max-steps", &options->max_steps, NULL, 0},
        {"--help", NULL, NULL, 1},
    };
    return parse_options(argc, argv, defs, sizeof(defs) / sizeof(defs[0]),
                         options);
}

static int has_service_name(const Options *options, const char *name)
{
    size_t name_len = strlen(name);
    size_t i;
    for (i = 0; i < options->n_services; i++) {
        const char *spec = options->services[i];
        if (strncmp(spec, name, name_len) == 0
                && (spec[name_len] == '\0' || spec[name_len] == '@'
                    || spec[name_len] == '+')) {
            return 1;
        }
    }
    return 0;
}

#define PPC_PEP_ARG_MAX_BYTES 65536u

static int parse_pep_arg_spec(const char *spec, uint8_t **out_buf, size_t *out_len)
{
    size_t slen, i;
    uint8_t *buf = NULL;

    *out_buf = NULL;
    *out_len = 0;
    if (spec == NULL) {
        return 0;
    }
    if (spec[0] == '@' && spec[1] != '\0') {
        FILE *f = fopen(spec + 1, "rb");
        long end;
        size_t flen;
        if (f == NULL) {
            fprintf(stderr, "ppcrun: --pep-arg cannot open file '%s'\n", spec + 1);
            return -1;
        }
        if (fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) <= 0
                || fseek(f, 0, SEEK_SET) != 0) {
            fclose(f);
            fprintf(stderr, "ppcrun: --pep-arg file '%s' is empty or unreadable\n", spec + 1);
            return -1;
        }
        flen = (size_t)end;
        if (flen > PPC_PEP_ARG_MAX_BYTES) {
            fclose(f);
            fprintf(stderr, "ppcrun: --pep-arg file '%s' exceeds %u bytes\n",
                    spec + 1, PPC_PEP_ARG_MAX_BYTES);
            return -1;
        }
        buf = malloc(flen);
        if (buf == NULL || fread(buf, 1, flen, f) != flen) {
            free(buf);
            fclose(f);
            fprintf(stderr, "ppcrun: --pep-arg failed reading '%s'\n", spec + 1);
            return -1;
        }
        fclose(f);
        *out_buf = buf;
        *out_len = flen;
        return 0;
    }
    if (toupper((unsigned char)spec[0]) == 'S'
            && toupper((unsigned char)spec[1]) == 'T'
            && toupper((unsigned char)spec[2]) == 'R'
            && spec[3] == ':') {
        const char *txt = spec + 4;
        slen = strlen(txt);
        if (slen == 0 || slen > PPC_PEP_ARG_MAX_BYTES) {
            fprintf(stderr, "ppcrun: --pep-arg str: must be 1..%u bytes\n",
                    PPC_PEP_ARG_MAX_BYTES);
            return -1;
        }
        buf = malloc(slen);
        if (buf == NULL) {
            fprintf(stderr, "ppcrun: out of memory for --pep-arg\n");
            return -1;
        }
        memcpy(buf, txt, slen);
        *out_buf = buf;
        *out_len = slen;
        return 0;
    }
    slen = strlen(spec);
    if (slen == 0 || (slen & 1u) != 0 || slen > PPC_PEP_ARG_MAX_BYTES * 2u) {
        fprintf(stderr, "ppcrun: --pep-arg must be 2..%u hex digits, str:TEXT, or @FILE\n",
                PPC_PEP_ARG_MAX_BYTES * 2u);
        return -1;
    }
    buf = malloc(slen / 2u);
    if (buf == NULL) {
        fprintf(stderr, "ppcrun: out of memory for --pep-arg\n");
        return -1;
    }
    for (i = 0; i < slen; i += 2) {
        unsigned int byte_val = 0;
        char hi = spec[i];
        char lo = spec[i + 1];
        int ok_hi = (hi >= '0' && hi <= '9') || (hi >= 'a' && hi <= 'f')
                 || (hi >= 'A' && hi <= 'F');
        int ok_lo = (lo >= '0' && lo <= '9') || (lo >= 'a' && lo <= 'f')
                 || (lo >= 'A' && lo <= 'F');
        if (!ok_hi || !ok_lo || sscanf(spec + i, "%2x", &byte_val) != 1) {
            free(buf);
            fprintf(stderr, "ppcrun: invalid --pep-arg hex\n");
            return -1;
        }
        buf[(*out_len)++] = (uint8_t)byte_val;
    }
    *out_buf = buf;
    return 0;
}

static void free_pep_arg_bufs(uint8_t **bufs, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        free(bufs[i]);
        bufs[i] = NULL;
    }
}

static int read_child_args_file(const char *path, const char *argv0,
                                char *buf, size_t buf_cap,
                                char **argv_out, int argv_cap, int *argc_out,
                                char *err, size_t err_size)
{
    FILE *file = fopen(path, "rb");
    size_t n_read;
    size_t pos = 0;
    int argc = 1;
    if (file == NULL) {
        snprintf(err, err_size, "child-pgm: cannot open args file %s", path);
        return -1;
    }
    n_read = fread(buf, 1, buf_cap - 1, file);
    if (ferror(file) || !feof(file)) {
        fclose(file);
        snprintf(err, err_size, "child-pgm: args file %s is too large", path);
        return -1;
    }
    fclose(file);
    buf[n_read] = '\0';
    argv_out[0] = (char *)argv0;
    while (pos < n_read) {
        while (pos < n_read && (buf[pos] == ' ' || buf[pos] == '\t'
                                || buf[pos] == '\r' || buf[pos] == '\n')) {
            pos++;
        }
        if (pos >= n_read) {
            break;
        }
        if (buf[pos] == '#') {
            while (pos < n_read && buf[pos] != '\n') {
                pos++;
            }
            continue;
        }
        if (argc >= argv_cap) {
            snprintf(err, err_size, "child-pgm: too many args in %s", path);
            return -1;
        }
        argv_out[argc++] = buf + pos;
        while (pos < n_read && buf[pos] != ' ' && buf[pos] != '\t'
               && buf[pos] != '\r' && buf[pos] != '\n') {
            pos++;
        }
        if (pos < n_read) {
            buf[pos++] = '\0';
        }
    }
    *argc_out = argc;
    return 0;
}

typedef struct {
    IbmiLibList *libl;
    const IbmiClJob *parent_cl_job;
    DspfRefs dspf_refs;
    int dspf_refs_loaded;
    const char *const *explicit_dspf_refs;
    size_t n_explicit_dspf_refs;
    const char *const *dspf_scripts;
    size_t n_dspf_scripts;
    const Options *options;
    IbmiTermServer *term_srv;
} LiblFileResolverCtx;

static int collect_libl_dspf_refs(LiblFileResolverCtx *ctx,
                                  char *err, size_t err_size)
{
    const char *inputs[64];
    size_t n_inputs = 0;
    size_t i;
    if (ctx->dspf_refs_loaded) {
        return 0;
    }
    for (i = 0; i < ctx->n_explicit_dspf_refs && n_inputs < 64u; i++) {
        inputs[n_inputs++] = ctx->explicit_dspf_refs[i];
    }
    if (ctx->libl != NULL) {
        for (i = 0; i < ctx->libl->count && n_inputs < 64u; i++) {
            if (ctx->libl->entries[i].kind == IBMI_LIB_DIR) {
                inputs[n_inputs++] = ctx->libl->entries[i].path;
            }
        }
    }
    if (collect_dspf_refs(inputs, n_inputs, &ctx->dspf_refs,
                          err, err_size) != 0) {
        return -1;
    }
    ctx->dspf_refs_loaded = 1;
    return 0;
}

static int attach_deferred_dspf_script(PpcMachine *machine,
                                       const LiblFileResolverCtx *ctx,
                                       const char *dspf_name,
                                       char *err, size_t err_size)
{
    size_t name_len = strlen(dspf_name);
    size_t i;
    for (i = 0; i < ctx->n_dspf_scripts; i++) {
        const char *spec = ctx->dspf_scripts[i];
        const char *eq = strchr(spec, '=');
        if (eq != NULL) {
            if ((size_t)(eq - spec) == name_len
                    && strncmp(spec, dspf_name, name_len) == 0) {
                return add_job_dspf_script(machine, spec, err, err_size);
            }
        } else if (ctx->n_dspf_scripts == 1u) {
            char named[640];
            if (snprintf(named, sizeof(named), "%s=%s", dspf_name, spec)
                    >= (int)sizeof(named)) {
                snprintf(err, err_size, "job dspf-script: path too long");
                return -1;
            }
            return add_job_dspf_script(machine, named, err, err_size);
        }
    }
    return 0;
}

static int ppc_pg_is_forbidden_ident(const char *s)
{
    if (s == NULL || s[0] == '\0') return 0;
    if (tolower((unsigned char)s[0]) == 'p' && tolower((unsigned char)s[1]) == 'g'
            && s[2] == '_') {
        return 1;
    }
    if (s[0] == '_' && tolower((unsigned char)s[1]) == 'i'
            && tolower((unsigned char)s[2]) == 'b'
            && tolower((unsigned char)s[3]) == 'm'
            && tolower((unsigned char)s[4]) == 'i'
            && s[5] == '_') {
        return 1;
    }
    if (eq_ascii_ci(s, "information_schema")) return 1;
    return 0;
}

static int try_open_pg_job_file(PpcMachine *machine, const char *name,
                                const char *reg_name,
                                const char *library, const char *qtemp_pg_schema,
                                IbmiStoreMode mode,
                                char *fallback_err, size_t fallback_err_size,
                                char *err, size_t err_size)
{
    const char *cands[2];
    size_t n_cands = 0;
    size_t ci;
    const char *def_schema;

    if (fallback_err != NULL && fallback_err_size > 0) {
        fallback_err[0] = '\0';
    }
    if (machine == NULL || machine->pg_client == NULL) {
        return 1;
    }
    if (ppc_pg_is_forbidden_ident(name)
            || (library != NULL && library[0] != '\0' && ppc_pg_is_forbidden_ident(library))) {
        snprintf(err, err_size, "pg: forbidden system schema/table '%s/%s'",
                 library != NULL ? library : "", name != NULL ? name : "");
        return -1;
    }
    if (library != NULL && eq_ascii_ci(library, "QTEMP")) {
        /* Never fall through from QTEMP to shared def_schema! */
        if (qtemp_pg_schema != NULL && qtemp_pg_schema[0] != '\0') {
            cands[n_cands++] = qtemp_pg_schema;
        } else {
            return 1;
        }
    } else {
        if (library != NULL && library[0] != '\0'
                && !eq_ascii_ci(library, "*LIBL")
                && !eq_ascii_ci(library, "*CURLIB")) {
            cands[n_cands++] = library;
        }
        def_schema = machine->pg_schema[0] != '\0' ? machine->pg_schema : "public";
        if (n_cands == 0 || !eq_ascii_ci(cands[0], def_schema)) {
            cands[n_cands++] = def_schema;
        }
    }

    for (ci = 0; ci < n_cands; ci++) {
        IbmiStoreHandle *pg_handle = NULL;
        char pg_err[512];
        IbmiStoreStatus st;
        pg_err[0] = '\0';
        st = ibmi_store_open_pg_handle((IbmiPgClient *)machine->pg_client,
                                       cands[ci], name, mode, &pg_handle,
                                       pg_err, sizeof(pg_err));
        if (st == IBMI_STORE_OK) {
            char lib_up[11];
            char qual[64];
            char label[128];
            size_t k = 0;
            for (; cands[ci][k] != '\0' && k < 10u; k++) {
                lib_up[k] = (char)toupper((unsigned char)cands[ci][k]);
            }
            lib_up[k] = '\0';
            const char *eff_reg = (reg_name != NULL && reg_name[0] != '\0') ? reg_name : name;
            if (lib_up[0] != '\0') {
                snprintf(qual, sizeof(qual), "%s/%s", lib_up, eff_reg);
            } else {
                snprintf(qual, sizeof(qual), "%s", eff_reg);
            }
            snprintf(label, sizeof(label), "pg:%s.%s", cands[ci], name);
            return add_job_file_handle(machine, qual, pg_handle, NULL, mode,
                                       label, err, err_size);
        }
        if (st == IBMI_STORE_NOT_FOUND) {
            continue;
        }
        sanitize_single_line(pg_err);
        if (strstr(pg_err, "does not exist") != NULL) {
            if (ci + 1u < n_cands) {
                continue;
            }
            if (fallback_err != NULL && fallback_err_size > 0) {
                snprintf(fallback_err, fallback_err_size, "%s", pg_err);
            }
            return 1;
        }
        snprintf(err, err_size, "%s",
                 pg_err[0] != '\0' ? pg_err : ibmi_store_status_name(st));
        return -1;
    }
    return 1;
}

static int libl_file_resolver_cb(void *context, PpcMachine *machine,
                                 const char *name, const char *library,
                                 int kind_hint, int writable,
                                 char *err, size_t err_size)
{
    LiblFileResolverCtx *ctx = (LiblFileResolverCtx *)context;
    char path[1024];
    char lib_found[32];
    int rc;

    if (ctx == NULL || (ctx->libl == NULL && machine->pg_client == NULL)
            || name == NULL || name[0] == '\0') {
        return 1;
    }
    if (kind_hint != PPC_FILE_DSPF && ctx->parent_cl_job != NULL) {
        int oi;
        const IbmiClOverride *ov = NULL;
        for (oi = ctx->parent_cl_job->n_overrides - 1; oi >= 0; oi--) {
            if (eq_ascii_ci(ctx->parent_cl_job->overrides[oi].file, name)) {
                ov = &ctx->parent_cl_job->overrides[oi];
                break;
            }
        }
        if (ov != NULL) {
            if (machine->pg_client != NULL) {
                char pg_fb[256];
                int prc = try_open_pg_job_file(
                    machine, ov->to_file, name,
                    ov->to_library[0] ? ov->to_library : library,
                    ctx->options ? ctx->options->qtemp_pg_schema : NULL,
                    writable ? IBMI_STORE_UPDATE : IBMI_STORE_INPUT,
                    pg_fb, sizeof(pg_fb), err, err_size);
                if (prc <= 0) {
                    return prc;
                }
            }
            {
                char ovr_path[IBMI_CL_MAX_PATH];
                int orc = ibmi_cl_resolve_override(ctx->parent_cl_job, name,
                                                   ovr_path, sizeof(ovr_path));
                if (orc < 0) {
                    snprintf(err, err_size, "job file: cannot resolve OVRDBF for %s",
                             name);
                    return -1;
                }
                if (orc == 0) {
                    return add_job_file_path(machine, name, ovr_path,
                                             writable ? IBMI_STORE_UPDATE
                                                      : IBMI_STORE_INPUT,
                                             err, err_size);
                }
            }
        }
    }
    if (ctx->libl != NULL && (kind_hint == PPC_FILE_DSPF || kind_hint < 0)) {
        IbmiDspFile *native_dspf = NULL;
        int is_native = 0;
        rc = ibmi_libl_load_dspf(ctx->libl, library, name,
                                 &native_dspf, &is_native,
                                 lib_found, sizeof(lib_found),
                                 path, sizeof(path), err, err_size);
        if (rc == 0) {
            if (is_native) {
                if (add_job_dspf_file(machine, name, native_dspf, path,
                                      err, err_size) != 0) {
                    return -1;
                }
            } else {
                char spec[1100];
                if (collect_libl_dspf_refs(ctx, err, err_size) != 0) {
                    return -1;
                }
                if (snprintf(spec, sizeof(spec), "%s=%s", name, path)
                        >= (int)sizeof(spec)) {
                    snprintf(err, err_size, "job dspf: resolved path too long");
                    return -1;
                }
                if (add_job_dspf(machine, spec, &ctx->dspf_refs,
                                 err, err_size) != 0) {
                    return -1;
                }
            }
            if (attach_deferred_dspf_script(machine, ctx, name,
                                            err, err_size) != 0) {
                return -1;
            }
            if (machine->n_job_files > 0
                    && attach_job_dspf_terminal(
                           &machine->job_files[machine->n_job_files - 1u],
                           ctx->options, ctx->term_srv,
                           err, err_size) != 0) {
                return -1;
            }
            return 0;
        }
        if (rc < 0) {
            return -1;
        }
    }
    if (kind_hint == PPC_FILE_DISK || kind_hint < 0) {
        IbmiStoreMode path_mode = writable ? IBMI_STORE_UPDATE : IBMI_STORE_INPUT;
        char pg_fallback_err[512];
        pg_fallback_err[0] = '\0';
        if (machine->pg_client != NULL) {
            const char *eff_lib = library;
            if (eff_lib != NULL && eq_ascii_ci(eff_lib, "*CURLIB")
                    && ctx->options != NULL && ctx->options->curlib != NULL
                    && ctx->options->curlib[0] != '\0') {
                eff_lib = ctx->options->curlib;
            }
            rc = try_open_pg_job_file(machine, name, NULL, eff_lib,
                                      ctx->options ? ctx->options->qtemp_pg_schema : NULL,
                                      path_mode,
                                      pg_fallback_err, sizeof(pg_fallback_err),
                                      err, err_size);
            if (rc <= 0) {
                return rc;
            }
        }
        if (ctx->libl != NULL) {
            IbmiStore *native_store = NULL;
            uint8_t *default_row = NULL;
            int is_native = 0;
            rc = ibmi_libl_acquire_db_file(ctx->libl, library, name,
                                           IBMI_STORE_UPDATE,
                                           &native_store, &default_row,
                                           &is_native,
                                           lib_found, sizeof(lib_found),
                                           path, sizeof(path), err, err_size);
            if (rc == 0) {
                char qual[64];
                if (lib_found[0] != '\0') {
                    snprintf(qual, sizeof(qual), "%s/%s", lib_found, name);
                } else {
                    snprintf(qual, sizeof(qual), "%s", name);
                }
                if (is_native) {
                    return add_job_file_store(machine, qual, native_store,
                                              default_row, IBMI_STORE_UPDATE, 1,
                                              path, err, err_size);
                }
                return add_job_file_path(machine, qual, path, path_mode,
                                         err, err_size);
            }
            if (rc < 0) {
                return -1;
            }
        }
        if (pg_fallback_err[0] != '\0') {
            snprintf(err, err_size, "%s", pg_fallback_err);
            return -1;
        }
    }
    return 1;
}

static int libl_data_area_resolver_cb(void *context, PpcMachine *machine,
                                      const char *name, const char *library,
                                      char *err, size_t err_size)
{
    LiblFileResolverCtx *ctx = (LiblFileResolverCtx *)context;
    IbmiDtaara native_da;
    int is_native = 0;
    char path[512];
    char lib_found[32];
    char spec[2200];
    FILE *f;
    size_t n;
    int rc;
    if (ctx == NULL || ctx->libl == NULL || name == NULL || name[0] == '\0') {
        return 1;
    }
    rc = ibmi_libl_load_dtaara(ctx->libl, library, name,
                               &native_da, &is_native,
                               lib_found, sizeof(lib_found),
                               path, sizeof(path), err, err_size);
    if (rc != 0) {
        return rc;
    }
    if (is_native) {
        return add_job_data_area_from_ibmi(machine, name, &native_da,
                                           err, err_size);
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        snprintf(err, err_size, "data area %s: cannot open %s: %s",
                 name, path, strerror(errno));
        return -1;
    }
    n = fread(spec, 1, sizeof(spec) - 1, f);
    if (ferror(f) || !feof(f)) {
        fclose(f);
        snprintf(err, err_size, "data area %s: %s is unreadable or too large",
                 name, path);
        return -1;
    }
    fclose(f);
    spec[n] = '\0';
    while (n > 0 && (spec[n - 1] == '\n' || spec[n - 1] == '\r'
                     || spec[n - 1] == ' ' || spec[n - 1] == '\t')) {
        spec[--n] = '\0';
    }
    return add_job_data_area_with_path(machine, name, spec, path,
                                       err, err_size);
}

static int resolve_default_job_user(char *out, size_t out_size,
                                    char *err, size_t err_size)
{
    const char *env_ibmi = getenv("IBMI_USER");
    const char *env_user;
    size_t i, j;
    if (env_ibmi != NULL && env_ibmi[0] != '\0') {
        size_t len = strlen(env_ibmi);
        if (len > 10u || len >= out_size) {
            snprintf(err, err_size,
                     "ppcrun: IBMI_USER '%s' exceeds 10 characters", env_ibmi);
            return -1;
        }
        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)env_ibmi[i];
            if (c < 0x20u || c > 0x7eu) {
                snprintf(err, err_size,
                         "ppcrun: IBMI_USER contains non-ASCII byte 0x%02x",
                         (unsigned)c);
                return -1;
            }
            out[i] = (char)toupper(c);
        }
        out[len] = '\0';
        return 0;
    }
    env_user = getenv("USER");
    j = 0;
    if (env_user != NULL) {
        for (i = 0; env_user[i] != '\0' && j < 10u && j + 1 < out_size; i++) {
            unsigned char c = (unsigned char)env_user[i];
            if (isalnum(c) || c == '_' || c == '#' || c == '$' || c == '@') {
                out[j++] = (char)toupper(c);
            }
        }
    }
    if (j == 0) {
        snprintf(out, out_size, "QUSER");
    } else {
        out[j] = '\0';
    }
    return 0;
}

static void populate_cl_job_from_libl(IbmiClJob *job, const IbmiLibList *libl,
                                      const char *qtemp)
{
    size_t i;
    ibmi_cl_job_init(job);
    if (qtemp != NULL && qtemp[0] != '\0') {
        snprintf(job->qtemp, sizeof(job->qtemp), "%s", qtemp);
    }
    if (libl == NULL) {
        return;
    }
    for (i = 0; i < libl->count && job->n_libraries < IBMI_CL_MAX_LIBS; i++) {
        const IbmiLibEntry *entry = &libl->entries[i];
        IbmiClLibrary *dst;
        if (entry->kind != IBMI_LIB_DIR) {
            continue;
        }
        dst = &job->libraries[job->n_libraries++];
        memset(dst, 0, sizeof(*dst));
        if (entry->name[0] != '\0') {
            snprintf(dst->name, sizeof(dst->name), "%s", entry->name);
        } else {
            snprintf(dst->name, sizeof(dst->name), "*LIBL");
        }
        snprintf(dst->path, sizeof(dst->path), "%s", entry->path);
    }
}

#define PPC_CHILD_MAX_PARMS 16u
#define PPC_CHILD_PARM_SLICE 2048u
#define PPC_CHILD_MAX_DEPTH 8u

typedef struct {
    PpcMachine *caller;
    const uint64_t *arg_addrs;
    size_t n_args;
    uint64_t child_val_addrs[PPC_CHILD_MAX_PARMS];
    uint8_t snap_bytes[PPC_CHILD_MAX_PARMS][PPC_CHILD_PARM_SLICE];
    uint8_t snap_unk[PPC_CHILD_MAX_PARMS][PPC_CHILD_PARM_SLICE];
    size_t snap_len[PPC_CHILD_MAX_PARMS];
} ChildCallBridge;

typedef struct {
    const Options *parent_options;
    IbmiLibList *libl;
    const IbmiClJob *parent_cl_job;
    PpcServiceLog *shared_log;
    IbmiTermServer *term_srv;
    IbmiPgClient *pg_client;
    const char *pg_schema;
    const char *parent_job_user;
    unsigned depth;
} ChildExecContext;

static int run_options_exec_bridge(const Options *options,
                                   IbmiLibList *parent_libl,
                                   const IbmiClJob *parent_cl_job,
                                   PpcServiceLog *shared_log,
                                   IbmiTermServer *shared_term_srv,
                                   IbmiPgClient *shared_pg_client,
                                   const char *shared_pg_schema,
                                   int is_child,
                                   ChildCallBridge *bridge, unsigned depth,
                                   char *stop_out, size_t stop_size);

static int run_options_exec(const Options *options,
                            IbmiLibList *parent_libl,
                            const IbmiClJob *parent_cl_job,
                            PpcServiceLog *shared_log, int is_child,
                            char *stop_out, size_t stop_size)
{
    return run_options_exec_bridge(options, parent_libl, parent_cl_job,
                                   shared_log, NULL, NULL, NULL,
                                   is_child, NULL, 0u,
                                   stop_out, stop_size);
}

static int build_child_options(const ChildExecContext *ctx, const char *program,
                               const char *library, char *arg_buf,
                               size_t arg_buf_size, char **child_argv,
                               int max_argv, Options *child_options,
                               char *stop_out, size_t stop_size)
{
    const Options *parent = ctx->parent_options;
    const char *args_path = NULL;
    size_t prog_len = strlen(program);
    size_t i;
    int child_argc = 0;
    char err[1024];

    memset(child_options, 0, sizeof(*child_options));
    for (i = 0; i < parent->n_child_pgms; i++) {
        const char *spec = parent->child_pgms[i];
        if (strncmp(spec, program, prog_len) == 0 && spec[prog_len] == '=') {
            args_path = spec + prog_len + 1;
            break;
        }
    }
    if (args_path != NULL && args_path[0] != '\0') {
        if (read_child_args_file(args_path, program, arg_buf, arg_buf_size,
                                 child_argv, max_argv, &child_argc,
                                 err, sizeof(err)) != 0) {
            snprintf(stop_out, stop_size, "%s", err);
            return -1;
        }
        if (parse_cli_options(child_argc, child_argv, child_options) != 0) {
            snprintf(stop_out, stop_size,
                     "child-pgm %s: invalid option in %s", program, args_path);
            return -1;
        }
        if (parent->no_recording) {
            child_options->no_recording = 1;
        }
        return 0;
    }
    if (ctx->libl != NULL && ctx->libl->count > 0) {
        child_options->pgm = program;
        child_options->pgm_lib = (library != NULL && library[0] != '\0')
                                 ? library : NULL;
        child_options->entry = "PEP";
        child_options->no_recording = 1;
        child_options->auto_services = 1;
        child_options->job_user = (ctx->parent_job_user != NULL
                                   && ctx->parent_job_user[0] != '\0')
                                  ? ctx->parent_job_user : parent->job_user;
        child_options->job_timestamp = parent->job_timestamp;
        child_options->qtemp = (ctx->parent_cl_job != NULL
                                && ctx->parent_cl_job->qtemp[0] != '\0')
                               ? ctx->parent_cl_job->qtemp : parent->qtemp;
        for (i = 0; i < parent->n_dspf_refs; i++) {
            child_options->dspf_refs[child_options->n_dspf_refs++] =
                parent->dspf_refs[i];
        }
        for (i = 0; i < parent->n_dspf_scripts; i++) {
            child_options->dspf_scripts[child_options->n_dspf_scripts++] =
                parent->dspf_scripts[i];
        }
        for (i = 0; i < parent->n_data_areas; i++) {
            child_options->data_areas[child_options->n_data_areas++] =
                parent->data_areas[i];
        }
        for (i = 0; i < parent->n_child_pgms; i++) {
            child_options->child_pgms[child_options->n_child_pgms++] =
                parent->child_pgms[i];
        }
        child_options->dspf_headless = parent->dspf_headless;
        child_options->dspf_tty = parent->dspf_tty;
        child_options->dspf_tcp = parent->dspf_tcp;
        child_options->dspf_tn5250 = parent->dspf_tn5250;
        child_options->pg_conninfo = parent->pg_conninfo;
        child_options->pg_fd = NULL;
        child_options->pg_schema = parent->pg_schema;
        child_options->curlib = parent->curlib;
        child_options->qtemp_pg_schema = parent->qtemp_pg_schema;
        return 0;
    }
    snprintf(stop_out, stop_size,
             "call-target %s not runnable: no C entry service", program);
    return -1;
}

static int cl_child_call_cb(void *ctx_ptr, const char *program,
                            const char *library, const uint8_t *arg_bytes,
                            size_t arg_len, char *stop_out, size_t stop_size)
{
    ChildExecContext *ctx = (ChildExecContext *)ctx_ptr;
    char arg_buf[8192];
    char *child_argv[128];
    Options child_options;
    char pep_hex[32];
    size_t i;

    if (ctx->depth >= PPC_CHILD_MAX_DEPTH) {
        snprintf(stop_out, stop_size, "child-pgm %s: max call depth %u exceeded",
                 program, PPC_CHILD_MAX_DEPTH);
        return 1;
    }
    if (build_child_options(ctx, program, library, arg_buf, sizeof(arg_buf),
                            child_argv, 128, &child_options,
                            stop_out, stop_size) != 0) {
        return 1;
    }
    if (arg_bytes != NULL && arg_len > 0) {
        if (arg_len > 8) {
            snprintf(stop_out, stop_size,
                     "child-pgm %s: PEP arg length %zu > 8", program, arg_len);
            return 1;
        }
        for (i = 0; i < arg_len; i++) {
            snprintf(pep_hex + i * 2, 3, "%02x", arg_bytes[i]);
        }
        child_options.pep_args_hex[0] = pep_hex;
        child_options.n_pep_args = 1;
    } else {
        child_options.n_pep_args = 0;
    }
    return run_options_exec_bridge(&child_options, ctx->libl,
                                   ctx->parent_cl_job, ctx->shared_log,
                                   ctx->term_srv, ctx->pg_client,
                                   ctx->pg_schema, 1,
                                   NULL, ctx->depth + 1u, stop_out, stop_size);
}

static int libl_pgm_resolver_cb(void *ctx_ptr, const char *name,
                                const char *library, int is_lib,
                                char *err, size_t err_size)
{
    ChildExecContext *ctx = (ChildExecContext *)ctx_ptr;
    size_t i;
    if (ctx == NULL || name == NULL || name[0] == '\0') {
        return 1;
    }
    if (is_lib) {
        if (strcmp(name, "QTEMP") == 0 || strcmp(name, "QSYS") == 0) {
            return 0;
        }
        if (ctx->libl != NULL) {
            for (i = 0; i < ctx->libl->count; i++) {
                if (ctx->libl->entries[i].name[0] != '\0'
                        && strcmp(ctx->libl->entries[i].name, name) == 0) {
                    return 0;
                }
            }
        }
        return 1;
    }
    if (ctx->parent_options != NULL) {
        size_t nlen = strlen(name);
        for (i = 0; i < ctx->parent_options->n_child_pgms; i++) {
            const char *spec = ctx->parent_options->child_pgms[i];
            if (strncmp(spec, name, nlen) == 0 && spec[nlen] == '=') {
                return 0;
            }
        }
    }
    if (ctx->libl != NULL && ctx->libl->count > 0) {
        uint8_t *tmp = NULL;
        size_t tmp_len = 0;
        int rc = ibmi_libl_load_object(ctx->libl, library, name,
                                       IBMI_RESOLVE_PGM, &tmp, &tmp_len,
                                       NULL, 0, NULL, 0, err, err_size);
        free(tmp);
        return rc;
    }
    return 1;
}

static int rpg_child_call_cb(void *ctx_ptr, PpcMachine *caller,
                             const char *program, const char *library,
                             const uint64_t *arg_addrs, size_t n_args,
                             char *stop_out, size_t stop_size)
{
    ChildExecContext *ctx = (ChildExecContext *)ctx_ptr;
    char arg_buf[8192];
    char *child_argv[128];
    Options child_options;
    ChildCallBridge *bridge;
    size_t i;
    int rc;

    if (ctx->depth >= PPC_CHILD_MAX_DEPTH) {
        snprintf(stop_out, stop_size, "child-pgm %s: max call depth %u exceeded",
                 program, PPC_CHILD_MAX_DEPTH);
        return -1;
    }
    if (n_args > PPC_CHILD_MAX_PARMS) {
        snprintf(stop_out, stop_size, "child-pgm %s: %zu args exceeds %u",
                 program, n_args, PPC_CHILD_MAX_PARMS);
        return -1;
    }
    if (build_child_options(ctx, program, library, arg_buf, sizeof(arg_buf),
                            child_argv, 128, &child_options,
                            stop_out, stop_size) != 0) {
        return -1;
    }
    /* Release caller's on-disk store locks while the synchronous child runs so
     * same-job ODPs (e.g. ORD201 -> ORD202 on ORDER1) succeed without conflict;
     * resume re-acquires locks and reloads any generation mutated by child.
     * Skip IbmiStoreHandle entries (e.g. PostgreSQL): never cast them to
     * IbmiStore*. */
    for (i = 0; i < caller->n_job_files; i++) {
        PpcJobFile *jf = &caller->job_files[i];
        if (jf->kind == PPC_FILE_DISK && jf->store != NULL
                && !jf->is_store_handle) {
            if (ibmi_store_suspend((IbmiStore *)jf->store) != IBMI_STORE_OK) {
                size_t k;
                for (k = 0; k < i; k++) {
                    PpcJobFile *prev = &caller->job_files[k];
                    if (prev->kind == PPC_FILE_DISK && prev->store != NULL
                            && !prev->is_store_handle) {
                        (void)ibmi_store_resume((IbmiStore *)prev->store, NULL, 0u);
                    }
                }
                if (stop_out != NULL && stop_size > 0u) {
                    snprintf(stop_out, stop_size,
                             "child call: failed to flush/suspend open store '%s'",
                             jf->name);
                }
                return -1;
            }
        }
    }
    bridge = (ChildCallBridge *)calloc(1u, sizeof(*bridge));
    if (bridge == NULL) {
        for (i = 0; i < caller->n_job_files; i++) {
            PpcJobFile *jf = &caller->job_files[i];
            if (jf->kind == PPC_FILE_DISK && jf->store != NULL && !jf->is_store_handle) {
                (void)ibmi_store_resume((IbmiStore *)jf->store, NULL, 0u);
            }
        }
        snprintf(stop_out, stop_size, "child-pgm %s: out of memory", program);
        return -1;
    }
    bridge->caller = caller;
    bridge->arg_addrs = arg_addrs;
    bridge->n_args = n_args;
    rc = run_options_exec_bridge(&child_options, ctx->libl,
                                 ctx->parent_cl_job, ctx->shared_log,
                                 ctx->term_srv, ctx->pg_client,
                                 ctx->pg_schema, 1,
                                 bridge, ctx->depth + 1u,
                                 stop_out, stop_size);
    free(bridge);
    for (i = 0; i < caller->n_job_files; i++) {
        PpcJobFile *jf = &caller->job_files[i];
        if (jf->kind == PPC_FILE_DISK && jf->store != NULL
                && !jf->is_store_handle) {
            char rerr[256];
            if (ibmi_store_resume((IbmiStore *)jf->store,
                                  rerr, sizeof(rerr)) != IBMI_STORE_OK
                    && rc == 0) {
                snprintf(stop_out, stop_size,
                         "child-pgm %s: cannot resume %s: %s",
                         program, jf->name, rerr);
                rc = 1;
            }
        }
    }
    return rc == 0 ? 0 : -1;
}

static int child_bridge_copy_in(PpcMachine *child, ChildCallBridge *bridge,
                                char *err, size_t err_size)
{
    PpcMachine *caller = bridge->caller;
    uint64_t pep_addr = child->gpr[3];
    size_t i, k;
    int use_arena = 0;

    if (caller->job_msgs != NULL && child->job_msgs == NULL) {
        child->job_msgs = caller->job_msgs;
        child->job_msgs_shared = 1;
    }
    /* Sync in-memory job data areas from caller to child so IN/OUT share state. */
    for (i = 0; i < caller->n_job_data_areas; i++) {
        const PpcJobDataArea *src = &caller->job_data_areas[i];
        int exists = 0;
        size_t j;
        for (j = 0; j < child->n_job_data_areas; j++) {
            if (strcmp(child->job_data_areas[j].name, src->name) == 0) {
                exists = 1;
                break;
            }
        }
        if (!exists && child->n_job_data_areas < PPC_MAX_JOB_DATA_AREAS) {
            PpcJobDataArea *dst = &child->job_data_areas[child->n_job_data_areas];
            *dst = *src;
            dst->ext_value = NULL;
            if (src->ext_value != NULL && src->length > 0) {
                dst->ext_value = (uint8_t *)malloc(src->length);
                if (dst->ext_value == NULL) {
                    snprintf(err, err_size, "child call: out of memory for *DTAARA");
                    return -1;
                }
                memcpy(dst->ext_value, src->ext_value, src->length);
            }
            child->n_job_data_areas++;
        }
    }
    if (bridge->n_args == 0) {
        return 0;
    }
    if (pep_addr == 0 || pep_addr >= child->mem_size
            || child->mem_size - (size_t)pep_addr < 0x400u) {
        snprintf(err, err_size, "child call: PEP block 0x%llx out of range",
                 (unsigned long long)pep_addr);
        return -1;
    }
    ppc_mem_unknown_clear_range(child, pep_addr, 0x190u);
    ppc_write(child, pep_addr + 0u, 4u, (uint64_t)bridge->n_args);
    ppc_write(child, pep_addr + 4u, 4u, (uint64_t)bridge->n_args);
    use_arena = (child->db_buffer_arena_size != 0
                 && child->db_buffer_arena_size - child->db_buffer_used
                    >= bridge->n_args * PPC_CHILD_PARM_SLICE);
    for (i = 0; i < bridge->n_args; i++) {
        uint64_t caddr = bridge->arg_addrs[i];
        uint64_t desc = pep_addr + 0x90u + (uint64_t)i * 16u;
        uint64_t val_addr;
        size_t max_slice = use_arena
                           ? PPC_CHILD_PARM_SLICE
                           : ((0x400u - 0x190u) / bridge->n_args) & ~(size_t)0xFu;
        size_t len;
        if (max_slice == 0 || caddr >= caller->mem_size) {
            snprintf(err, err_size, "child call: arg %zu address 0x%llx invalid",
                     i + 1u, (unsigned long long)caddr);
            return -1;
        }
        len = caller->mem_size - (size_t)caddr;
        if (len > max_slice) {
            len = max_slice;
        }
        if (use_arena) {
            val_addr = child->db_buffer_base + (uint64_t)child->db_buffer_used;
            child->db_buffer_used += PPC_CHILD_PARM_SLICE;
        } else {
            val_addr = pep_addr + 0x190u + (uint64_t)i * max_slice;
        }
        bridge->child_val_addrs[i] = val_addr;
        bridge->snap_len[i] = len;
        ppc_write(child, pep_addr + 8u + (uint64_t)i * 8u, 8u, desc);
        ppc_write(child, desc, 8u, 0x8000000000000000ULL);
        ppc_write(child, desc + 8u, 8u, val_addr);
        ppc_set_tag(child, desc, 0x8000000000000000ULL);
        ppc_mem_unknown_clear_range(child, val_addr, len);
        for (k = 0; k < len; k++) {
            uint8_t b = caller->mem[caddr + k];
            int unk = ppc_mem_unknown(caller, caddr + k);
            bridge->snap_bytes[i][k] = b;
            bridge->snap_unk[i][k] = (uint8_t)unk;
            if (unk) {
                ppc_mark_unknown(child, val_addr + k, 1u);
            } else {
                ppc_write_bytes(child, val_addr + k, &b, 1u);
            }
        }
    }
    return 0;
}

static void child_bridge_copy_out(PpcMachine *child, ChildCallBridge *bridge)
{
    PpcMachine *caller = bridge->caller;
    size_t i, k;
    for (i = 0; i < bridge->n_args; i++) {
        uint64_t caddr = bridge->arg_addrs[i];
        uint64_t val_addr = bridge->child_val_addrs[i];
        for (k = 0; k < bridge->snap_len[i]; k++) {
            int now_unk = ppc_mem_unknown(child, val_addr + k);
            uint8_t now_b = child->mem[val_addr + k];
            if (!now_unk && (bridge->snap_unk[i][k]
                             || now_b != bridge->snap_bytes[i][k])) {
                ppc_write_bytes(caller, caddr + k, &now_b, 1u);
            }
        }
    }
    if (caller->job_msgs == NULL && child->job_msgs != NULL) {
        caller->job_msgs = child->job_msgs;
        caller->job_msgs_shared = 0;
        child->job_msgs_shared = 1;
    }
    /* Sync mutated/new data areas back to caller. */
    for (i = 0; i < child->n_job_data_areas; i++) {
        const PpcJobDataArea *src = &child->job_data_areas[i];
        PpcJobDataArea *dst = NULL;
        size_t j;
        for (j = 0; j < caller->n_job_data_areas; j++) {
            if (strcmp(caller->job_data_areas[j].name, src->name) == 0) {
                dst = &caller->job_data_areas[j];
                break;
            }
        }
        if (dst != NULL) {
            if (dst->ext_value != NULL && src->ext_value != NULL
                    && dst->length == src->length) {
                memcpy(dst->ext_value, src->ext_value, dst->length);
            } else if (src->length <= sizeof(dst->value)) {
                memcpy(dst->value, src->value, src->length);
            }
        } else if (caller->n_job_data_areas < PPC_MAX_JOB_DATA_AREAS) {
            dst = &caller->job_data_areas[caller->n_job_data_areas];
            *dst = *src;
            dst->ext_value = NULL;
            if (src->ext_value != NULL && src->length > 0) {
                dst->ext_value = (uint8_t *)malloc(src->length);
                if (dst->ext_value != NULL) {
                    memcpy(dst->ext_value, src->ext_value, src->length);
                }
            }
            caller->n_job_data_areas++;
        }
    }
}

static int run_options_exec_inner(const Options *options,
                                  IbmiLibList *active_libl,
                                  const IbmiClJob *parent_cl_job,
                                  PpcServiceLog *shared_log,
                                  IbmiTermServer *shared_term_srv,
                                  IbmiPgClient *active_pg_client,
                                  const char *active_pg_schema,
                                  int is_child,
                                  ChildCallBridge *bridge, unsigned depth,
                                  char *stop_out, size_t stop_size)
{
    const char *fixture;
    const char *entry = options->entry;
    char pgm_lib_buf[32] = {0};
    char pgm_name_buf[32] = {0};
    const char *pgm_lib = options->pgm_lib;
    const char *pgm_name = options->pgm;
    int pgm_mode = (options->pgm != NULL && options->pgm[0] != '\0');
    int obj_mode;
    int eff_no_recording = options->no_recording || pgm_mode;
    int eff_auto_services = options->auto_services || pgm_mode
            || (options->services_mode != NULL
                && strcmp(options->services_mode, "auto") == 0);
    int schema_minor = 0;
    PpcMachine machine;
    PpcTrace trace;
    PpcObjStats stats;
    PpcServiceLog local_log = {0};
    IbmiClJob cl_job;
    ChildExecContext child_ctx;
    LiblFileResolverCtx resolver_ctx;
    int cl_job_loaded = 0;
    int use_cl_job = 0;
    char error[1024];
    uint8_t *pep_arg_bufs[16];
    const uint8_t *pep_arg_ptrs[16];
    size_t pep_arg_lens[16];
    size_t n_pep_args = 0;
    memset(pep_arg_bufs, 0, sizeof(pep_arg_bufs));
    int stop;
    double load_started;
    double load_elapsed;
    double started;
    double elapsed;
    int result = 0;
    size_t service_index;
#ifdef PPC_TRACE_PROFILE
    double profile_start = now_seconds();
    double profile_init = 0.0;
    double profile_write = 0.0;
    double profile_free = 0.0;
#endif
    memset(&resolver_ctx, 0, sizeof(resolver_ctx));
    if (pgm_mode) {
        const char *slash = strchr(options->pgm, '/');
        if (entry == NULL || entry[0] == '\0') {
            entry = "PEP";
        }
        if (slash != NULL) {
            size_t llen = (size_t)(slash - options->pgm);
            if (llen == 0 || llen >= sizeof(pgm_lib_buf)
                    || slash[1] == '\0' || strchr(slash + 1, '/') != NULL
                    || strlen(slash + 1) >= sizeof(pgm_name_buf)) {
                fprintf(stderr, "ppcrun: malformed --pgm '%s'\n", options->pgm);
                return 2;
            }
            memcpy(pgm_lib_buf, options->pgm, llen);
            pgm_lib_buf[llen] = '\0';
            snprintf(pgm_name_buf, sizeof(pgm_name_buf), "%s", slash + 1);
            pgm_lib = pgm_lib_buf;
            pgm_name = pgm_name_buf;
        }
        if (active_libl == NULL || active_libl->count == 0) {
            fprintf(stderr,
                    "ppcrun: --pgm requires at least one --lib (or IBMI_LIBL)\n");
            return 2;
        }
        if (options->fixture != NULL || options->obj != NULL
                || options->setup != NULL || options->recording != NULL) {
            fprintf(stderr, "ppcrun: --pgm conflicts with --fixture/--obj\n");
            return 2;
        }
    }
    if (entry == NULL || entry[0] == '\0') {
        if (stop_out != NULL) {
            snprintf(stop_out, stop_size, "child: --entry is required");
        }
        return 2;
    }
    if (!is_child && options->n_services != 0
            && options->service_log_path == NULL) {
        fprintf(stderr, "ppcrun: --service-log is required with --service\n");
        return 2;
    }
    obj_mode = options->obj != NULL || options->setup != NULL
            || options->setup_sha256 != NULL || options->recording != NULL;
    if (obj_mode && options->fixture != NULL) {
        fprintf(stderr, "ppcrun: --fixture and --obj are conflicting modes\n");
        return 2;
    }
    if (pgm_mode) {
        fixture = NULL;
    } else if (obj_mode) {
        if (options->obj != NULL && options->setup == NULL
                && options->setup_sha256 == NULL && options->recording == NULL
                && active_libl != NULL && active_libl->count > 0) {
            eff_no_recording = 1;
            eff_auto_services = 1;
        }
        int direct_obj = options->obj != NULL && options->setup == NULL
                && options->setup_sha256 == NULL && options->recording == NULL
                && eff_no_recording;
        if (!direct_obj && (options->obj == NULL || options->setup == NULL
                || options->recording == NULL)) {
            fprintf(stderr, "ppcrun: --obj requires --setup and "
                    "--recording\n");
            return 2;
        }
        fixture = NULL;
    } else {
        if (options->print_opens || options->setup_sha256 != NULL) {
            fprintf(stderr, "ppcrun: --print-opens/--setup-sha256 are only "
                    "valid with --obj\n");
            return 2;
        }
        fixture = options->fixture != NULL ? options->fixture
                                           : "../reference/ADDART";
    }
    for (n_pep_args = 0; n_pep_args < options->n_pep_args; n_pep_args++) {
        if (parse_pep_arg_spec(options->pep_args_hex[n_pep_args],
                               &pep_arg_bufs[n_pep_args],
                               &pep_arg_lens[n_pep_args]) != 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            return 2;
        }
        pep_arg_ptrs[n_pep_args] = pep_arg_bufs[n_pep_args];
    }

    memset(&machine, 0, sizeof(machine));
    memset(&stats, 0, sizeof(stats));
    load_started = now_seconds();
    if (pgm_mode || (obj_mode && (options->n_srvpgms != 0
                                  || options->recording == NULL
                                  || n_pep_args != 0
                                  || (active_libl != NULL
                                      && active_libl->count > 0)))) {
        PpcObjPrepareSpec spec;
        memset(&spec, 0, sizeof(spec));
        spec.obj_path = pgm_mode ? NULL : options->obj;
        spec.setup_path = options->setup;
        spec.setup_sha256 = options->setup_sha256;
        spec.recording_dir = options->recording;
        spec.entry = entry;
        spec.srvpgm_paths = options->srvpgms;
        spec.n_srvpgms = options->n_srvpgms;
        spec.pep_args = n_pep_args ? pep_arg_ptrs : NULL;
        spec.pep_arg_lens = n_pep_args ? pep_arg_lens : NULL;
        spec.n_pep_args = n_pep_args;
        spec.no_recording = eff_no_recording;
        spec.libl = (active_libl != NULL && active_libl->count > 0)
                    ? active_libl : NULL;
        spec.pgm_name = pgm_mode ? pgm_name : NULL;
        spec.pgm_lib = pgm_mode ? pgm_lib : NULL;
        if (ppc_obj_prepare_spec(&spec, &machine, &stats,
                                 error, sizeof(error)) != 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_audit_end();
            return 1;
        }
        schema_minor = stats.schema_minor;
    } else if (options->n_srvpgms != 0
               || (n_pep_args != 0 && options->cl_job_path == NULL)) {
        if (options->n_srvpgms == 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            fprintf(stderr, "ppcrun: --pep-arg requires --srvpgm or "
                    "multi-image mode\n");
            return 2;
        }
        if (ppc_obj_prepare_multi_args(fixture, NULL, NULL, NULL, NULL,
                                       entry, options->srvpgms,
                                       options->n_srvpgms,
                                       n_pep_args ? pep_arg_ptrs : NULL,
                                       n_pep_args ? pep_arg_lens : NULL,
                                       n_pep_args, eff_no_recording,
                                       &machine, &stats,
                                       error, sizeof(error)) != 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_audit_end();
            return 1;
        }
        schema_minor = stats.schema_minor;
    } else if (obj_mode) {
        if (ppc_obj_prepare(options->obj, options->setup,
                            options->setup_sha256, options->recording, entry,
                            &machine, &stats, error, sizeof(error)) != 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_audit_end();
            return 1;
        }
        schema_minor = stats.schema_minor;
    } else {
        if (ppc_fixture_load(fixture, entry, &machine, &schema_minor, error,
                             sizeof(error)) != 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            return 1;
        }
        machine.no_recording = eff_no_recording;
        if (ppc_ile_init_apply_fixture(&machine, fixture, error,
                                       sizeof(error)) != 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            return 1;
        }
    }
    machine.no_recording = eff_no_recording;
    machine.pg_client = active_pg_client;
    if (active_pg_schema != NULL && active_pg_schema[0] != '\0') {
        snprintf(machine.pg_schema, sizeof(machine.pg_schema), "%s",
                 active_pg_schema);
    }
    if ((active_libl != NULL && active_libl->count > 0)
            || active_pg_client != NULL) {
        resolver_ctx.libl = (active_libl != NULL && active_libl->count > 0)
                            ? active_libl : NULL;
        resolver_ctx.parent_cl_job = parent_cl_job;
        resolver_ctx.explicit_dspf_refs = options->dspf_refs;
        resolver_ctx.n_explicit_dspf_refs = options->n_dspf_refs;
        resolver_ctx.dspf_scripts = options->dspf_scripts;
        resolver_ctx.n_dspf_scripts = options->n_dspf_scripts;
        resolver_ctx.options = options;
        resolver_ctx.term_srv = shared_term_srv;
        machine.file_resolver = libl_file_resolver_cb;
        machine.file_resolver_context = &resolver_ctx;
        if (resolver_ctx.libl != NULL) {
            machine.data_area_resolver = libl_data_area_resolver_cb;
            machine.data_area_resolver_context = &resolver_ctx;
        }
    }
    if (n_pep_args != 0 && options->cl_job_path != NULL && !obj_mode
            && options->n_srvpgms == 0) {
        if (n_pep_args != 1 || pep_arg_lens[0] > 8
                || ppc_machine_set_pep_arg(&machine, pep_arg_ptrs[0],
                                           pep_arg_lens[0], error,
                                           sizeof(error)) != 0) {
            free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
            fprintf(stderr, "FAIL: %s\n",
                    error[0] ? error : "cl-job accepts one 1..8-byte --pep-arg");
            ppc_machine_free(&machine);
            return 1;
        }
    }
    free_pep_arg_bufs(pep_arg_bufs, n_pep_args);
    if (options->job_user != NULL) {
        if (strlen(options->job_user) >= sizeof(machine.job_user)) {
            fprintf(stderr, "ppcrun: --job-user is too long\n");
            ppc_machine_free(&machine);
            return 2;
        }
        snprintf(machine.job_user, sizeof(machine.job_user), "%s",
                 options->job_user);
        machine.job_user_set = 1;
    } else if (pgm_mode) {
        if (resolve_default_job_user(machine.job_user, sizeof(machine.job_user),
                                     error, sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "%s\n", error);
            }
            ppc_machine_free(&machine);
            return 2;
        }
        machine.job_user_set = 1;
    }
    if (options->job_timestamp != NULL) {
        if (!ppc_job_valid_iso_timestamp(options->job_timestamp)) {
            fprintf(stderr,
                    "ppcrun: --job-timestamp must be YYYY-MM-DD-HH.MM.SS.MMMMMM\n");
            ppc_machine_free(&machine);
            return 2;
        }
        snprintf(machine.job_timestamp, sizeof(machine.job_timestamp), "%s",
                 options->job_timestamp);
        machine.job_timestamp_set = 1;
    }
    for (service_index = 0; service_index < options->n_files;
         service_index++) {
        if (add_job_file(&machine, options->files[service_index], parent_cl_job,
                         error, sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            ppc_audit_end();
            return 1;
        }
    }
    if (apply_parent_overrides(&machine, parent_cl_job, error,
                               sizeof(error)) != 0) {
        if (stop_out != NULL) {
            snprintf(stop_out, stop_size, "%s", error);
        } else {
            fprintf(stderr, "FAIL: %s\n", error);
        }
        ppc_machine_free(&machine);
        ppc_audit_end();
        return 1;
    }
    if (options->n_dspfs != 0) {
        DspfRefs refs;
        if (collect_dspf_refs(options->dspf_refs, options->n_dspf_refs,
                              &refs, error, sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            ppc_audit_end();
            return 1;
        }
        for (service_index = 0; service_index < options->n_dspfs;
             service_index++) {
            if (add_job_dspf(&machine, options->dspfs[service_index], &refs,
                             error, sizeof(error)) != 0) {
                if (stop_out != NULL) {
                    snprintf(stop_out, stop_size, "%s", error);
                } else {
                    fprintf(stderr, "FAIL: %s\n", error);
                }
                ppc_machine_free(&machine);
                ppc_audit_end();
                return 1;
            }
        }
    }
    for (service_index = 0; service_index < options->n_dspf_scripts;
         service_index++) {
        if (add_job_dspf_script(&machine,
                                options->dspf_scripts[service_index],
                                error, sizeof(error)) != 0) {
            if (active_libl != NULL && active_libl->count > 0
                    && (strstr(error, "no display file") != NULL
                        || strstr(error, "0 display files loaded") != NULL)) {
                /* Defer script attachment until on-demand *LIBL DSPF open. */
                continue;
            }
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            ppc_audit_end();
            return 1;
        }
    }
    for (service_index = 0; service_index < machine.n_job_files;
         service_index++) {
        if (attach_job_dspf_terminal(&machine.job_files[service_index],
                                     options, shared_term_srv,
                                     error, sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            ppc_audit_end();
            return 1;
        }
    }
    for (service_index = 0; service_index < options->n_data_areas;
         service_index++) {
        if (add_job_data_area(&machine, options->data_areas[service_index],
                              error, sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            ppc_audit_end();
            return 1;
        }
    }
    use_cl_job = (options->cl_job_path != NULL)
        || (is_child && parent_cl_job != NULL
            && ibmi_cl_is_cl_program(&machine))
        || (!is_child && active_libl != NULL && active_libl->count > 0
            && ibmi_cl_is_cl_program(&machine));
    for (service_index = 0; service_index < options->n_services;
         service_index++) {
        if (enable_service_spec(&machine, options->services[service_index],
                                error, sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            return 1;
        }
    }
    if (eff_auto_services) {
        if (ppc_services_enable_auto(&machine, !use_cl_job, eff_no_recording,
                                     error, sizeof(error)) < 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ppc_machine_free(&machine);
            return 1;
        }
    }
    if (options->static_start != NULL
            && write_static_start(options->static_start, &machine, error,
                                  sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: %s\n", error);
        ppc_machine_free(&machine);
        return 1;
    }
    load_elapsed = now_seconds() - load_started;
    if (!is_child && options->print_opens) {
        ppc_audit_report(stdout);
        printf("initial-state: memory=%zu unknown_bytes=%zu tags=%zu "
               "constants=%zu (verified against the image)\n",
               stats.mem_size, stats.unknown_bytes, stats.n_tags,
               stats.n_constants);
    }
    if (!is_child && options->service_log_path != NULL) {
        local_log.file = fopen(options->service_log_path, "wb");
        local_log.capacity = 64 * 1024;
        local_log.buffer = malloc(local_log.capacity);
        if (local_log.file == NULL || local_log.buffer == NULL
                || setvbuf(local_log.file, local_log.buffer, _IOFBF,
                           local_log.capacity) != 0) {
            fprintf(stderr, "FAIL: service-dispatch: cannot prepare log %s\n",
                    options->service_log_path);
            if (local_log.file != NULL) {
                fclose(local_log.file);
            }
            free(local_log.buffer);
            ppc_machine_free(&machine);
            return 1;
        }
        shared_log = &local_log;
    }
    if (shared_log != NULL && shared_log->file != NULL) {
        machine.service_log = ppc_service_log_write;
        machine.service_log_context = shared_log;
    } else if (eff_auto_services) {
        machine.service_log = discard_service_log;
        machine.service_log_context = NULL;
    }
    /* Qcl_CHKBI is guest memory.  Install it before the trace snapshot so
     * the first recorded step is still the PEP std, not the slot write. */
    if (use_cl_job) {
        if (options->cl_job_path != NULL) {
            ibmi_cl_job_init(&cl_job);
            if (ibmi_cl_job_load(&cl_job, options->cl_job_path,
                                 error, sizeof(error)) != 0) {
                if (stop_out != NULL) {
                    snprintf(stop_out, stop_size, "%s", error);
                } else {
                    fprintf(stderr, "FAIL: %s\n", error);
                }
                ibmi_cl_job_close(&cl_job);
                if (local_log.file != NULL) {
                    fclose(local_log.file);
                    free(local_log.buffer);
                }
                ppc_machine_free(&machine);
                return 1;
            }
        } else if (is_child && parent_cl_job != NULL) {
            ibmi_cl_job_inherit(&cl_job, parent_cl_job);
        } else {
            populate_cl_job_from_libl(&cl_job, active_libl, options->qtemp);
            if (cl_job.qtemp[0] == '\0'
                    && ibmi_cl_job_create_qtemp(&cl_job, error,
                                                sizeof(error)) != 0) {
                if (stop_out != NULL) {
                    snprintf(stop_out, stop_size, "%s", error);
                } else {
                    fprintf(stderr, "FAIL: %s\n", error);
                }
                ibmi_cl_job_close(&cl_job);
                if (local_log.file != NULL) {
                    fclose(local_log.file);
                    free(local_log.buffer);
                }
                ppc_machine_free(&machine);
                return 1;
            }
        }
        cl_job_loaded = 1;
        machine.cl_job = &cl_job;
        if (machine.service_log == NULL) {
            machine.service_log = discard_service_log;
            machine.service_log_context = NULL;
        }
        child_ctx.parent_options = options;
        child_ctx.libl = active_libl;
        child_ctx.parent_cl_job = &cl_job;
        child_ctx.shared_log = shared_log;
        child_ctx.term_srv = shared_term_srv;
        child_ctx.pg_client = active_pg_client;
        child_ctx.pg_schema = machine.pg_schema[0] ? machine.pg_schema
                                                   : active_pg_schema;
        child_ctx.parent_job_user = machine.job_user_set ? machine.job_user
                                                         : NULL;
        child_ctx.depth = depth;
        cl_job.call_program = cl_child_call_cb;
        cl_job.call_program_ctx = &child_ctx;
        if (ibmi_cl_install_first_command(&machine, error,
                                          sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ibmi_cl_job_close(&cl_job);
            if (local_log.file != NULL) {
                fclose(local_log.file);
                free(local_log.buffer);
            }
            ppc_machine_free(&machine);
            return 1;
        }
        if (ppc_stub_add_word_sites(&machine, 0x44000061u, "cl-message") != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size,
                         "cl-message: cannot add message sites");
            } else {
                fprintf(stderr, "FAIL: cl-message: cannot add message sites\n");
            }
            ibmi_cl_job_close(&cl_job);
            if (local_log.file != NULL) {
                fclose(local_log.file);
                free(local_log.buffer);
            }
            ppc_machine_free(&machine);
            return 1;
        }
        if (!has_service_name(options, "cl-command")
                && ppc_service_enable(&machine, "cl-command", NULL, 0,
                                      error, sizeof(error)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", error);
            } else {
                fprintf(stderr, "FAIL: %s\n", error);
            }
            ibmi_cl_job_close(&cl_job);
            if (local_log.file != NULL) {
                fclose(local_log.file);
                free(local_log.buffer);
            }
            ppc_machine_free(&machine);
            return 1;
        }
        if (!has_service_name(options, "cl-message")) {
            char msg_err[256];
            if (ppc_service_enable(&machine, "cl-message", NULL, 0,
                                   msg_err, sizeof(msg_err)) != 0
                    && (options->cl_job_path != NULL
                        || strstr(msg_err, "has no") == NULL)) {
                if (stop_out != NULL) {
                    snprintf(stop_out, stop_size, "%s", msg_err);
                } else {
                    fprintf(stderr, "FAIL: %s\n", msg_err);
                }
                ibmi_cl_job_close(&cl_job);
                if (local_log.file != NULL) {
                    fclose(local_log.file);
                    free(local_log.buffer);
                }
                ppc_machine_free(&machine);
                return 1;
            }
        }
    }
    if (!use_cl_job
            && ((active_libl != NULL && active_libl->count > 0)
                || options->n_child_pgms > 0)) {
        child_ctx.parent_options = options;
        child_ctx.libl = active_libl;
        child_ctx.parent_cl_job = parent_cl_job;
        child_ctx.shared_log = shared_log;
        child_ctx.term_srv = shared_term_srv;
        child_ctx.pg_client = active_pg_client;
        child_ctx.pg_schema = machine.pg_schema[0] ? machine.pg_schema
                                                   : active_pg_schema;
        child_ctx.parent_job_user = machine.job_user_set ? machine.job_user
                                                         : NULL;
        child_ctx.depth = depth;
        machine.program_resolver = libl_pgm_resolver_cb;
        machine.program_resolver_context = &child_ctx;
        machine.call_program = rpg_child_call_cb;
        machine.call_program_context = &child_ctx;
    }
    if (bridge != NULL
            && child_bridge_copy_in(&machine, bridge, error,
                                    sizeof(error)) != 0) {
        if (stop_out != NULL) {
            snprintf(stop_out, stop_size, "%s", error);
        } else {
            fprintf(stderr, "FAIL: %s\n", error);
        }
        if (local_log.file != NULL) {
            fclose(local_log.file);
            free(local_log.buffer);
        }
        if (cl_job_loaded) {
            ibmi_cl_job_close(&cl_job);
        }
        ppc_machine_free(&machine);
        return 1;
    }
    if (!is_child && options->trace != NULL) {
#ifdef PPC_TRACE_PROFILE
        double stage_start = now_seconds();
#endif
        ppc_trace_init(&trace, &machine);
#ifdef PPC_TRACE_PROFILE
        profile_init = now_seconds() - stage_start;
#endif
        if (ppc_trace_set_schema(&trace, schema_minor) != 0) {
            fprintf(stderr, "FAIL: unsupported trace schema 1.%d\n",
                    schema_minor);
            ppc_trace_free(&trace);
            if (local_log.file != NULL) {
                fclose(local_log.file);
                free(local_log.buffer);
            }
            if (cl_job_loaded) {
                ibmi_cl_job_close(&cl_job);
            }
            ppc_machine_free(&machine);
            return 1;
        }
        machine.trace_begin = trace_begin_cb;
        machine.trace_end = trace_end_cb;
        machine.trace_context = &trace;
    }
    if (!is_child && options->image_out != NULL
            && write_initial_image(options->image_out, &machine, error,
                                   sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: %s\n", error);
        if (local_log.file != NULL) {
            fclose(local_log.file);
            free(local_log.buffer);
        }
        if (options->trace != NULL) {
            ppc_trace_free(&trace);
        }
        if (cl_job_loaded) {
            ibmi_cl_job_close(&cl_job);
        }
        ppc_machine_free(&machine);
        return 1;
    }
    started = now_seconds();
    {
        uint64_t step_cap = 10000000ULL;
        if (options->max_steps != NULL && options->max_steps[0] != '\0') {
            unsigned long long parsed = strtoull(options->max_steps, NULL, 10);
            if (parsed > 0ULL) step_cap = (uint64_t)parsed;
        }
        stop = ppc_run(&machine, step_cap);
    }
    elapsed = now_seconds() - started;
    if (!is_child && local_log.file != NULL) {
        int log_failed = fflush(local_log.file) != 0;
        log_failed |= fclose(local_log.file) != 0;
        free(local_log.buffer);
        local_log.file = NULL;
        local_log.buffer = NULL;
        if (log_failed) {
            fprintf(stderr, "FAIL: service-dispatch: cannot flush service log\n");
            if (options->trace != NULL) {
                ppc_trace_free(&trace);
            }
            if (cl_job_loaded) {
                ibmi_cl_job_close(&cl_job);
            }
            ppc_machine_free(&machine);
            return 1;
        }
    }
    if (!is_child && options->data_area_out != NULL
            && write_data_area_out(options->data_area_out, &machine, error,
                                   sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: %s\n", error);
        if (options->trace != NULL) {
            ppc_trace_free(&trace);
        }
        if (cl_job_loaded) {
            ibmi_cl_job_close(&cl_job);
        }
        ppc_machine_free(&machine);
        ppc_audit_end();
        return 1;
    }

    if (is_child) {
        if (stop != 0) {
            if (stop_out != NULL) {
                if (stop == 3 && machine.stop_msg[0] != '\0') {
                    snprintf(stop_out, stop_size, "%s", machine.stop_msg);
                } else {
                    snprintf(stop_out, stop_size,
                             "child %s stopped at 0x%llx: %s",
                             machine.program_name,
                             (unsigned long long)machine.pc,
                             machine.halt_reason);
                }
            }
            result = 1;
        } else if (bridge != NULL) {
            child_bridge_copy_out(&machine, bridge);
        }
        if (cl_job_loaded) {
            ibmi_cl_job_close(&cl_job);
        }
        ppc_machine_free(&machine);
        ppc_audit_end();
        return result;
    }

    if (stop == 3) {
        /* Same address/reason/step line as a trap so an honest service
         * stop can be asserted by those three fields. */
        FILE *sum_out = options->dspf_headless ? stderr : stdout;
        fprintf(sum_out, "%-10s %-16s %-18.18s %6llu  0x%llx: %.110s\n",
                machine.program_name, machine.program_kind, entry,
                (unsigned long long)machine.steps,
                (unsigned long long)machine.pc, machine.halt_reason);
        fprintf(stderr, "FAIL: %s\n", machine.stop_msg);
        if (options->dspf_headless) {
            (void)ibmi_term_emit_exit_json(STDOUT_FILENO, machine.program_name,
                                           1, (uint64_t)machine.steps,
                                           machine.stop_msg);
        } else if (shared_term_srv != NULL
                && shared_term_srv->mode == IBMI_TERM_TCP_NDJSON
                && shared_term_srv->client_fd >= 0) {
            (void)ibmi_term_emit_exit_json(shared_term_srv->client_fd,
                                           machine.program_name, 1,
                                           (uint64_t)machine.steps,
                                           machine.stop_msg);
        }
        if (options->trace != NULL) {
            ppc_trace_free(&trace);
        }
        if (cl_job_loaded) {
            ibmi_cl_job_close(&cl_job);
        }
        ppc_machine_free(&machine);
        ppc_audit_end();
        return 1;
    }
    /* T86 checks consumed occurrences at completion for 1.1 entries. */
    if (stop == 0 && schema_minor >= 1
            && ppc_rules_complete(&machine, error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: %s\n", error);
        if (options->trace != NULL) {
            ppc_trace_free(&trace);
        }
        if (cl_job_loaded) {
            ibmi_cl_job_close(&cl_job);
        }
        ppc_machine_free(&machine);
        ppc_audit_end();
        return 1;
    }
    if (options->trace != NULL) {
        /* A trap or boundary unwinds past trace_end; emit the attempted step
         * once from the live post-failure state (P0). */
        ppc_trace_fault(&trace, stop);
    }
    if (options->user_space_out != NULL
            && ppc_user_space_write_json(&machine,
                                         options->user_space_out) != 0) {
        fprintf(stderr, "FAIL: user-space: cannot write %s\n",
                options->user_space_out);
        result = 1;
    }
    {
        FILE *sum_out = options->dspf_headless ? stderr : stdout;
        fprintf(sum_out, "%-10s %-16s %-18.18s %6llu  0x%llx: %.110s\n",
                machine.program_name, machine.program_kind, entry,
                (unsigned long long)machine.steps,
                (unsigned long long)machine.pc, machine.halt_reason);
        if (options->print_pep_args && stats.n_pep_args > 0u) {
            size_t pi;
            for (pi = 0; pi < stats.n_pep_args; pi++) {
                uint64_t pa = stats.pep_arg_addrs[pi];
                size_t pl = stats.pep_arg_lens[pi];
                size_t bi;
                fprintf(sum_out, "pep_arg[%zu]=", pi);
                if (pa <= machine.mem_size && pl <= machine.mem_size - pa) {
                    for (bi = 0; bi < pl; bi++) {
                        fprintf(sum_out, "%02x", (unsigned)machine.mem[pa + bi]);
                    }
                }
                fputc('\n', sum_out);
            }
        }
    }
    if (options->dspf_headless) {
        (void)ibmi_term_emit_exit_json(STDOUT_FILENO, machine.program_name,
                                       stop == 0 ? 0 : 1,
                                       (uint64_t)machine.steps,
                                       machine.halt_reason);
    } else if (shared_term_srv != NULL
            && shared_term_srv->mode == IBMI_TERM_TCP_NDJSON
            && shared_term_srv->client_fd >= 0) {
        (void)ibmi_term_emit_exit_json(shared_term_srv->client_fd,
                                       machine.program_name,
                                       stop == 0 ? 0 : 1,
                                       (uint64_t)machine.steps,
                                       machine.halt_reason);
    }
    if (options->bench) {
        printf("bench mode=%s entry=%s steps=%llu load_seconds=%.9f "
               "run_seconds=%.9f total_seconds=%.9f "
               "cpu_seconds=%.6f "
               "steps_per_second=%.0f peak_rss_kb=%ld "
               "support=ADDART-%s trace=off comparison=off\n",
               obj_mode ? "obj" : "fixture", entry,
               (unsigned long long)machine.steps, load_elapsed, elapsed,
               load_elapsed + elapsed, cpu_seconds(),
               elapsed > 0.0 ? (double)machine.steps / elapsed : 0.0,
               peak_rss_kb(), obj_mode ? "obj-execution" : "fixture-execution");
    }
    if (options->trace != NULL) {
        char initial[64];
        snprintf(initial, sizeof(initial), "state-%s.json", entry);
#ifdef PPC_TRACE_PROFILE
        double stage_start = now_seconds();
#endif
        if (ppc_trace_write(&trace, options->trace, initial, error,
                            sizeof(error)) != 0) {
            fprintf(stderr, "FAIL: %s\n", error);
            result = 1;
        }
#ifdef PPC_TRACE_PROFILE
        profile_write = now_seconds() - stage_start;
        stage_start = now_seconds();
#endif
        ppc_trace_free(&trace);
#ifdef PPC_TRACE_PROFILE
        profile_free = now_seconds() - stage_start;
#endif
    }
    if (stop != 0) {
        result = 1;
    }
    if (cl_job_loaded) {
        ibmi_cl_job_close(&cl_job);
    }
    ppc_machine_free(&machine);
    ppc_audit_end();
#ifdef PPC_TRACE_PROFILE
    if (options->trace != NULL) {
        ppc_trace_profile_report();
        fprintf(stderr, "trace-prof-driver load_seconds=%.9f "
                "trace_init_seconds=%.9f run_seconds=%.9f "
                "trace_write_seconds=%.9f trace_free_seconds=%.9f "
                "process_seconds=%.9f\n",
                load_elapsed, profile_init, elapsed, profile_write,
                profile_free, now_seconds() - profile_start);
    }
#endif
#ifdef PPC_TRACE_PROFILE_ALLOC
    prof_aux_dump();
#endif
    return result;
}

static void ppc_secure_zero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

static int resolve_pg_config(const Options *options,
                             char *fd_buf, size_t fd_buf_cap,
                             const char **conninfo_out,
                             const char **schema_out,
                             char *err, size_t err_size)
{
    const char *conninfo = NULL;
    const char *schema = NULL;

    *conninfo_out = NULL;
    *schema_out = NULL;
    if (fd_buf != NULL && fd_buf_cap > 0u) {
        fd_buf[0] = '\0';
    }

    if (options->pg_fd != NULL) {
        char *ep = NULL;
        long fd_num = strtol(options->pg_fd, &ep, 10);
        size_t total = 0u;
        if (options->pg_fd[0] == '\0' || ep == NULL || *ep != '\0'
                || fd_num < 3 || fd_num > 1024
                || fd_buf == NULL || fd_buf_cap < 2u) {
            snprintf(err, err_size, "ppcrun: --pg-fd must be a valid fd >= 3");
            return -1;
        }
        for (;;) {
            ssize_t r = read((int)fd_num, fd_buf + total, fd_buf_cap - 1u - total);
            if (r < 0) {
                if (errno == EINTR) continue;
                close((int)fd_num);
                snprintf(err, err_size, "ppcrun: --pg-fd read failed: %s", strerror(errno));
                return -1;
            }
            if (r == 0) break;
            total += (size_t)r;
            if (total + 1u >= fd_buf_cap) {
                close((int)fd_num);
                snprintf(err, err_size, "ppcrun: --pg-fd conninfo exceeds buffer");
                return -1;
            }
        }
        close((int)fd_num);
        while (total > 0u && (fd_buf[total - 1u] == '\n' || fd_buf[total - 1u] == '\r')) {
            total--;
        }
        fd_buf[total] = '\0';
        if (total == 0u) {
            snprintf(err, err_size, "ppcrun: --pg-fd conninfo must not be empty");
            return -1;
        }
        conninfo = fd_buf;
    } else if (options->pg_conninfo != NULL) {
        if (options->pg_conninfo[0] == '\0') {
            snprintf(err, err_size, "ppcrun: --pg conninfo must not be empty");
            return -1;
        }
        if (strcmp(options->pg_conninfo, "env") == 0) {
            const char *env_pg = getenv("IBMI_PG_CONNINFO");
            if (env_pg == NULL || env_pg[0] == '\0') {
                snprintf(err, err_size,
                         "ppcrun: --pg env requires IBMI_PG_CONNINFO to be set");
                return -1;
            }
            conninfo = env_pg;
        } else {
            conninfo = options->pg_conninfo;
        }
    } else {
        const char *env_pg = getenv("IBMI_PG_CONNINFO");
        if (env_pg != NULL && env_pg[0] != '\0') {
            conninfo = env_pg;
        }
    }

    if (options->pg_schema != NULL) {
        if (options->pg_schema[0] == '\0'
                || strlen(options->pg_schema) >= IBMI_PG_MAX_IDENT) {
            snprintf(err, err_size,
                     "ppcrun: --pg-schema must be 1..%d characters",
                     IBMI_PG_MAX_IDENT - 1);
            return -1;
        }
        schema = options->pg_schema;
    } else {
        const char *env_schema = getenv("IBMI_PG_SCHEMA");
        if (env_schema != NULL && env_schema[0] != '\0') {
            if (strlen(env_schema) >= IBMI_PG_MAX_IDENT) {
                snprintf(err, err_size,
                         "ppcrun: IBMI_PG_SCHEMA must be 1..%d characters",
                         IBMI_PG_MAX_IDENT - 1);
                return -1;
            }
            schema = env_schema;
        } else {
            schema = "public";
        }
    }

    *conninfo_out = conninfo;
    *schema_out = schema;
    return 0;
}

static int run_options_exec_bridge(const Options *options,
                                   IbmiLibList *parent_libl,
                                   const IbmiClJob *parent_cl_job,
                                   PpcServiceLog *shared_log,
                                   IbmiTermServer *shared_term_srv,
                                   IbmiPgClient *shared_pg_client,
                                   const char *shared_pg_schema,
                                   int is_child,
                                   ChildCallBridge *bridge, unsigned depth,
                                   char *stop_out, size_t stop_size)
{
    IbmiLibList local_libl;
    IbmiLibList *active_libl = parent_libl;
    IbmiTermServer local_term_srv;
    IbmiTermServer *active_term_srv = shared_term_srv;
    IbmiPgClient *local_pg_client = NULL;
    IbmiPgClient *active_pg_client = shared_pg_client;
    const char *active_pg_schema = shared_pg_schema;
    const char *pg_conninfo = NULL;
    char pg_fd_buf[2048];
    int owns_libl = 0;
    int owns_term_srv = 0;
    int owns_pg_client = 0;
    size_t i;
    char err[512];
    int rc;

    IbmiTermMode term_mode = IBMI_TERM_HEADLESS_NDJSON;
    uint16_t term_port = 0;
    int has_term_mode = 0;

    pg_fd_buf[0] = '\0';
    if (!is_child && active_pg_client == NULL) {
        if (resolve_pg_config(options, pg_fd_buf, sizeof(pg_fd_buf),
                              &pg_conninfo, &active_pg_schema,
                              err, sizeof(err)) != 0) {
            ppc_secure_zero(pg_fd_buf, sizeof(pg_fd_buf));
            sanitize_single_line(err);
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", err);
            } else {
                fprintf(stderr, "%s\n", err);
            }
            return 2;
        }
    }

    if (!is_child && active_term_srv == NULL) {
        has_term_mode = options_terminal_mode(options, &term_mode, &term_port,
                                              err, sizeof(err));
        if (has_term_mode < 0) {
            ppc_secure_zero(pg_fd_buf, sizeof(pg_fd_buf));
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", err);
            } else {
                fprintf(stderr, "%s\n", err);
            }
            return 2;
        }
    }

    ibmi_libl_init(&local_libl);
    if (options->n_libs > 0) {
        if (parent_libl != NULL) {
            for (i = 0; i < parent_libl->count && local_libl.count < IBMI_MAX_LIBS;
                 i++) {
                local_libl.entries[local_libl.count] = parent_libl->entries[i];
                local_libl.entries[local_libl.count].savf = NULL;
                local_libl.count++;
            }
        }
        for (i = 0; i < options->n_libs; i++) {
            if (ibmi_libl_add(&local_libl, options->libs[i],
                              err, sizeof(err)) != 0) {
                ppc_secure_zero(pg_fd_buf, sizeof(pg_fd_buf));
                if (stop_out != NULL) {
                    snprintf(stop_out, stop_size, "%s", err);
                } else {
                    fprintf(stderr, "FAIL: %s\n", err);
                }
                ibmi_libl_free(&local_libl);
                return 1;
            }
        }
        active_libl = &local_libl;
        owns_libl = 1;
    } else if (!is_child && parent_libl == NULL) {
        const char *env_libl = getenv("IBMI_LIBL");
        if (env_libl != NULL && env_libl[0] != '\0') {
            const char *p = env_libl;
            while (*p != '\0') {
                const char *colon = strchr(p, ':');
                size_t len = colon != NULL ? (size_t)(colon - p) : strlen(p);
                if (len > 0) {
                    char item[600];
                    if (len >= sizeof(item)) {
                        ppc_secure_zero(pg_fd_buf, sizeof(pg_fd_buf));
                        fprintf(stderr, "FAIL: IBMI_LIBL entry is too long\n");
                        ibmi_libl_free(&local_libl);
                        return 1;
                    }
                    memcpy(item, p, len);
                    item[len] = '\0';
                    if (ibmi_libl_add(&local_libl, item,
                                      err, sizeof(err)) != 0) {
                        ppc_secure_zero(pg_fd_buf, sizeof(pg_fd_buf));
                        fprintf(stderr, "FAIL: %s\n", err);
                        ibmi_libl_free(&local_libl);
                        return 1;
                    }
                }
                if (colon == NULL) {
                    break;
                }
                p = colon + 1;
            }
            if (local_libl.count > 0) {
                active_libl = &local_libl;
                owns_libl = 1;
            }
        }
    }
    if (!is_child && active_pg_client == NULL && pg_conninfo != NULL) {
        err[0] = '\0';
        if (ibmi_pg_connect(pg_conninfo, &local_pg_client,
                            err, sizeof(err)) != 0) {
            ppc_secure_zero(pg_fd_buf, sizeof(pg_fd_buf));
            sanitize_single_line(err);
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "pg: %s",
                         err[0] ? err : "connect failed");
            } else {
                fprintf(stderr, "FAIL: %s\n",
                        err[0] ? err : "pg: connect failed");
            }
            if (owns_libl) {
                ibmi_libl_free(&local_libl);
            }
            return 1;
        }
        ppc_secure_zero(pg_fd_buf, sizeof(pg_fd_buf));
        active_pg_client = local_pg_client;
        owns_pg_client = 1;
    }
    if (has_term_mode > 0 && active_term_srv == NULL
            && (term_mode == IBMI_TERM_TCP_NDJSON
                || term_mode == IBMI_TERM_TCP_TN5250)) {
        if (ibmi_term_server_open(&local_term_srv, term_mode,
                                  "0.0.0.0", term_port,
                                  err, sizeof(err)) != 0) {
            if (stop_out != NULL) {
                snprintf(stop_out, stop_size, "%s", err);
            } else {
                fprintf(stderr, "FAIL: %s\n", err);
            }
            if (owns_pg_client) {
                ibmi_pg_disconnect(local_pg_client);
            }
            if (owns_libl) {
                ibmi_libl_free(&local_libl);
            }
            return 1;
        }
        active_term_srv = &local_term_srv;
        owns_term_srv = 1;
    }
    rc = run_options_exec_inner(options, active_libl, parent_cl_job,
                                shared_log, active_term_srv,
                                active_pg_client, active_pg_schema,
                                is_child, bridge, depth, stop_out, stop_size);
    if (owns_term_srv) {
        ibmi_term_server_close(&local_term_srv);
    }
    if (owns_pg_client) {
        ibmi_pg_disconnect(local_pg_client);
    }
    if (owns_libl) {
        ibmi_libl_free(&local_libl);
    }
    return rc;
}

int main(int argc, char **argv)
{
    Options options = {0};
    int parsed = parse_cli_options(argc, argv, &options);
    if (parsed == 1) {
        usage(argv[0]);
        return 0;
    }
    if (parsed != 0) {
        usage(argv[0]);
        return 2;
    }
    if (options.services_mode != NULL
            && strcmp(options.services_mode, "auto") != 0) {
        fprintf(stderr, "ppcrun: --services only accepts 'auto'\n");
        return 2;
    }
    if (options.pgm != NULL && options.pgm[0] != '\0') {
        if (options.entry == NULL || options.entry[0] == '\0') {
            options.entry = "PEP";
        }
    } else if (options.entry == NULL || options.entry[0] == '\0') {
        usage(argv[0]);
        return 2;
    }
    return run_options_exec(&options, NULL, NULL, NULL, 0, NULL, 0);
}
