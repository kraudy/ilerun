/* mkimage: build one program entry's loaded image and initial state.
 *
 *   mkimage --obj objects/mcontobi/ADDNUM.obj \
 *           --setup reference/ADDNUM/setup.json \
 *           --setup-sha256 <trusted digest> --entry PEP --out DIR
 *
 * Writes image-<entry>.json, image-<entry>.bin and state-<entry>.json.
 * It never reads the reference image/state files or a trace.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>

#include "ibmi_image.h"
#include "ibmi_obj.h"

typedef struct {
    const char *obj_path;
    const char *setup_path;
    const char *setup_sha256;
    const char *entry;
    const char *outdir;
    int usage_report;
    int help;
} Options;

/* One descriptor per accepted option; the parser has no per-option code. */
typedef struct {
    const char *name;
    size_t offset;
    int takes_value;
} OptionSpec;

#define OPTION_VALUE(name, field) {name, offsetof(Options, field), 1}
#define OPTION_FLAG(name, field) {name, offsetof(Options, field), 0}

static const OptionSpec OPTIONS[] = {
    OPTION_VALUE("--obj", obj_path),
    OPTION_VALUE("--setup", setup_path),
    OPTION_VALUE("--setup-sha256", setup_sha256),
    OPTION_VALUE("--entry", entry),
    OPTION_VALUE("--out", outdir),
    OPTION_FLAG("--usage", usage_report),
    OPTION_FLAG("-h", help),
    OPTION_FLAG("--help", help),
};

static int parse_options(int argc, char **argv, Options *opt)
{
    size_t i, k;
    for (i = 1; i < (size_t)argc; i++) {
        const OptionSpec *found = NULL;
        for (k = 0; k < sizeof(OPTIONS) / sizeof(OPTIONS[0]); k++) {
            if (strcmp(argv[i], OPTIONS[k].name) == 0) {
                found = &OPTIONS[k];
                break;
            }
        }
        if (found == NULL) {
            return -1;
        }
        if (found->takes_value) {
            if (i + 1 >= (size_t)argc) {
                return -1;
            }
            *(const char **)((char *)opt + found->offset) = argv[++i];
        } else {
            *(int *)((char *)opt + found->offset) = 1;
        }
    }
    return 0;
}

static int usage_report;
static struct timespec usage_start;

static void report_usage(void)
{
    struct rusage usage;
    struct timespec end;
    double wall;
    if (!usage_report) {
        return;
    }
    clock_gettime(CLOCK_MONOTONIC, &end);
    getrusage(RUSAGE_SELF, &usage);
    wall = (double)(end.tv_sec - usage_start.tv_sec)
         + (double)(end.tv_nsec - usage_start.tv_nsec) / 1e9;
    fprintf(stderr, "mkimage: usage wall %.6fs maxrss %ld KiB "
            "user %.6fs sys %.6fs\n", wall, usage.ru_maxrss,
            (double)usage.ru_utime.tv_sec
                + (double)usage.ru_utime.tv_usec / 1e6,
            (double)usage.ru_stime.tv_sec
                + (double)usage.ru_stime.tv_usec / 1e6);
}

static void usage(void)
{
    fprintf(stderr,
            "usage: mkimage --obj FILE --setup FILE [--setup-sha256 HEX] "
            "--entry PEP|NAME --out DIR [--usage]\n");
}

int main(int argc, char **argv)
{
    Options opt;
    const char *obj_path;
    const char *setup_path;
    const char *setup_sha256;
    const char *entry;
    const char *outdir;
    uint8_t *data = NULL;
    size_t size = 0;
    FILE *f;
    long end;
    IbmiObj obj;
    IbmiSetup *setup = NULL;
    IbmiEntry entries[2];
    size_t nentries, i;
    int pep_entry = -1;
    uint64_t entry_pc = 0;
    void *image = NULL;
    char err[512];
    const char *label;
    int rc = 1;

    memset(&opt, 0, sizeof(opt));
    if (parse_options(argc, argv, &opt) != 0) {
        usage();
        return 2;
    }
    if (opt.help) {
        usage();
        return 0;
    }
    obj_path = opt.obj_path;
    setup_path = opt.setup_path;
    setup_sha256 = opt.setup_sha256;
    entry = opt.entry;
    outdir = opt.outdir;
    usage_report = opt.usage_report;
    if (obj_path == NULL || setup_path == NULL || entry == NULL
            || outdir == NULL) {
        usage();
        return 2;
    }
    if (usage_report) {
        clock_gettime(CLOCK_MONOTONIC, &usage_start);
        atexit(report_usage);
    }
    err[0] = '\0';
    f = fopen(obj_path, "rb");
    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "mkimage: cannot read %s: %s\n", obj_path,
                strerror(errno));
        if (f != NULL) {
            fclose(f);
        }
        return 1;
    }
    size = (size_t)end;
    data = malloc(size == 0 ? 1 : size);
    if (data == NULL || (size != 0 && fread(data, 1, size, f) != size)) {
        fprintf(stderr, "mkimage: cannot read %s\n", obj_path);
        free(data);
        fclose(f);
        return 1;
    }
    fclose(f);
    memset(&obj, 0, sizeof(obj));
    if (ibmi_obj_parse(data, size, &obj, err, sizeof(err)) != 0) {
        fprintf(stderr, "mkimage: %s: %s\n", obj_path, err);
        free(data);
        return 1;
    }
    nentries = ibmi_image_entries(&obj, entries);
    for (i = 0; i < nentries; i++) {
        if (strcmp(entries[i].name, entry) == 0
                || (entries[i].is_pep && strcmp(entry, "PEP") == 0)) {
            pep_entry = entries[i].is_pep;
            entry_pc = entries[i].pc;
            break;
        }
    }
    if (pep_entry < 0) {
        fprintf(stderr, "mkimage: entry '%s' is not one of", entry);
        for (i = 0; i < nentries; i++) {
            fprintf(stderr, " %s%s", entries[i].is_pep ? "PEP" : "",
                    entries[i].is_pep ? "" : entries[i].name);
        }
        fprintf(stderr, "\n");
        ibmi_obj_free(&obj);
        free(data);
        return 1;
    }
    if (ibmi_setup_load_verified(setup_path, setup_sha256, &setup,
                                 err, sizeof(err)) != 0) {
        fprintf(stderr, "mkimage: %s: %s\n", setup_path, err);
        ibmi_obj_free(&obj);
        free(data);
        return 1;
    }
    if (mkdir(outdir, 0777) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkimage: cannot create %s: %s\n", outdir,
                strerror(errno));
        goto done;
    }
    if (ibmi_image_build(&obj, setup, pep_entry, &image,
                         err, sizeof(err)) != 0) {
        fprintf(stderr, "mkimage: %s\n", err);
        goto done;
    }
    label = strrchr(obj_path, '/');
    label = label == NULL ? obj_path : label + 1;
    if (ibmi_image_write(&obj, setup, image, entry, label, outdir,
                         err, sizeof(err)) != 0) {
        fprintf(stderr, "mkimage: %s\n", err);
        goto done;
    }
    printf("mkimage: %s entry %s pc 0x%llx -> %s/image-%s.json\n",
           obj_path, entry, (unsigned long long)entry_pc, outdir, entry);
    rc = 0;
done:
    ibmi_image_free(image);
    ibmi_setup_free(setup);
    ibmi_obj_free(&obj);
    free(data);
    return rc;
}
