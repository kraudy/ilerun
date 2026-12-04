/* Allocation-failure coverage for image.c's private JSON arena and setup
 * parser.
 *
 * Built with -DIBMI_IMAGE_ALLOC_INJECT.  A dry run records the three output
 * hashes and counts every allocation attempted by one parse/build/write
 * sequence; then each allocation index is made to fail exactly once.  Each
 * attempt has its own output directory and must either:
 *
 *   - fail with no output file left behind and no leak, or
 *   - succeed with byte-identical image/state/bin output.
 *
 * ASan/LSan check the cleanup path.  The sweep count is derived from the
 * dry run, never hard-coded.  A final over-long-output-path case exercises
 * the writer's common cleanup before path construction.
 *
 * Usage: image_alloc_fail --obj FILE.obj --setup FILE.json --out DIR
 */
#include "ibmi_image.h"
#include "ibmi_obj.h"
#include "ppc_sha256.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern long ibmi_image_alloc_calls;
extern int ibmi_image_alloc_fail_after;

#define OUTPUT_COUNT 3
static const char *const output_names[OUTPUT_COUNT] = {
    "image-PEP.json", "image-PEP.bin", "state-PEP.json"
};

static int read_whole(const char *path, uint8_t **data, size_t *size)
{
    FILE *f = fopen(path, "rb");
    long end;
    if (f == NULL) {
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
    *size = (size_t)end;
    *data = malloc(*size == 0 ? 1 : *size);
    if (*data == NULL
            || (*size != 0 && fread(*data, 1, *size, f) != *size)) {
        free(*data);
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

static int output_path(char *dst, size_t cap, const char *dir,
                       const char *name)
{
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n < 0 || (size_t)n >= cap ? -1 : 0;
}

static int file_sha256(const char *dir, const char *name, char hex[65])
{
    char path[4096];
    uint8_t *data = NULL;
    size_t size = 0;
    if (output_path(path, sizeof(path), dir, name) != 0
            || read_whole(path, &data, &size) != 0) {
        return -1;
    }
    sha256_hex(data, size, hex);
    free(data);
    return 0;
}

static void remove_outputs(const char *dir)
{
    char path[4096];
    size_t i;
    for (i = 0; i < OUTPUT_COUNT; i++) {
        if (output_path(path, sizeof(path), dir, output_names[i]) == 0) {
            (void)unlink(path);
        }
    }
}

static int dir_entries(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *entry;
    int count = 0;
    if (d == NULL) {
        return -1;
    }
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") != 0
                && strcmp(entry->d_name, "..") != 0) {
            count++;
        }
    }
    closedir(d);
    return count;
}

static int copy_file(const char *src, const char *dst)
{
    uint8_t *data = NULL;
    size_t size = 0;
    FILE *f;
    int ok = 0;
    if (read_whole(src, &data, &size) != 0) {
        return -1;
    }
    f = fopen(dst, "wb");
    if (f != NULL) {
        ok = size == 0 || fwrite(data, 1, size, f) == size;
        if (fclose(f) != 0) {
            ok = 0;
        }
    }
    free(data);
    return ok ? 0 : -1;
}

static int seed_outputs(const char *dir, const char *source_dir)
{
    char src[4096], dst[4096];
    size_t i;
    for (i = 0; i < OUTPUT_COUNT; i++) {
        if (output_path(src, sizeof(src), source_dir, output_names[i]) != 0
                || output_path(dst, sizeof(dst), dir, output_names[i]) != 0
                || copy_file(src, dst) != 0) {
            return -1;
        }
    }
    return 0;
}

static int match_baseline(const char *dir, const char baseline[][65])
{
    char got[65];
    size_t i;
    for (i = 0; i < OUTPUT_COUNT; i++) {
        if (file_sha256(dir, output_names[i], got) != 0
                || strcmp(got, baseline[i]) != 0) {
            return -1;
        }
    }
    return 0;
}

/* One complete sequence.  Returns 0 on success.  Every stage is undone in
 * reverse order; a failed stage leaves its output pointer NULL. */
static int one_pass(const IbmiObj *obj, int pep_entry, const char *text,
                    size_t length, const char *label, const char *outdir)
{
    IbmiSetup *setup = NULL;
    void *image = NULL;
    char err[512];
    int rc = -1;
    if (ibmi_setup_parse(text, length, &setup, err, sizeof(err)) != 0) {
        goto done;
    }
    if (ibmi_image_build(obj, setup, pep_entry, &image, err,
                         sizeof(err)) != 0) {
        goto done;
    }
    if (ibmi_image_write(obj, setup, image, "PEP", label, outdir, err,
                         sizeof(err)) != 0) {
        goto done;
    }
    rc = 0;
done:
    ibmi_image_free(image);
    ibmi_setup_free(setup);
    return rc;
}

/* The output path is too long for the writer's 1200-byte path buffer.  The
 * builder has already produced segments/blob when path construction fails;
 * the common cleanup must release them (LSan checks this process). */
static int long_path_case(const IbmiObj *obj, int pep_entry, const char *text,
                          size_t length, const char *label)
{
    IbmiSetup *setup = NULL;
    void *image = NULL;
    char err[512];
    char longdir[4096];
    int rc;
    memset(longdir, 'x', sizeof(longdir) - 1);
    longdir[sizeof(longdir) - 1] = '\0';
    if (ibmi_setup_parse(text, length, &setup, err, sizeof(err)) != 0
            || ibmi_image_build(obj, setup, pep_entry, &image, err,
                                sizeof(err)) != 0) {
        ibmi_image_free(image);
        ibmi_setup_free(setup);
        return -1;
    }
    rc = ibmi_image_write(obj, setup, image, "PEP", label, longdir, err,
                          sizeof(err));
    ibmi_image_free(image);
    ibmi_setup_free(setup);
    if (rc == 0) {
        fprintf(stderr, "image_alloc_fail: long output path was accepted\n");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *obj_path = NULL, *setup_path = NULL, *outdir = NULL;
    uint8_t *obj_data = NULL, *setup_data = NULL;
    size_t obj_size = 0, setup_size = 0;
    IbmiObj obj;
    IbmiEntry entries[2];
    size_t nentries, i;
    int pep_entry = -1;
    long total, n;
    int rejected = 0, identical = 0, failures = 0;
    char baseline[OUTPUT_COUNT][65];
    char attempt[4096];
    char baseline_dir[4096];
    char preserve_dir[4096];
    long late = 0;
    const char *label;

    for (i = 1; i < (size_t)argc; i++) {
        if (strcmp(argv[i], "--obj") == 0 && i + 1 < (size_t)argc) {
            obj_path = argv[++i];
        } else if (strcmp(argv[i], "--setup") == 0 && i + 1 < (size_t)argc) {
            setup_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < (size_t)argc) {
            outdir = argv[++i];
        } else {
            fprintf(stderr, "image_alloc_fail: bad argument %s\n", argv[i]);
            return 2;
        }
    }
    if (obj_path == NULL || setup_path == NULL || outdir == NULL) {
        fprintf(stderr, "usage: %s --obj FILE --setup FILE --out DIR\n",
                argv[0]);
        return 2;
    }
    if (read_whole(obj_path, &obj_data, &obj_size) != 0) {
        fprintf(stderr, "image_alloc_fail: cannot read %s\n", obj_path);
        return 1;
    }
    if (read_whole(setup_path, &setup_data, &setup_size) != 0) {
        fprintf(stderr, "image_alloc_fail: cannot read %s\n", setup_path);
        free(obj_data);
        return 1;
    }
    memset(&obj, 0, sizeof(obj));
    {
        char err[IBMI_ERR_MAX];
        if (ibmi_obj_parse(obj_data, obj_size, &obj, err, sizeof(err)) != 0) {
            fprintf(stderr, "image_alloc_fail: %s\n", err);
            free(obj_data);
            free(setup_data);
            return 1;
        }
    }
    nentries = ibmi_image_entries(&obj, entries);
    for (i = 0; i < nentries; i++) {
        if (entries[i].is_pep) {
            pep_entry = 1;
            break;
        }
    }
    if (pep_entry < 0) {
        fprintf(stderr, "image_alloc_fail: object has no PEP entry\n");
        ibmi_obj_free(&obj);
        free(obj_data);
        free(setup_data);
        return 1;
    }
    if (mkdir(outdir, 0777) != 0 && errno != EEXIST) {
        fprintf(stderr, "image_alloc_fail: cannot create %s\n", outdir);
        ibmi_obj_free(&obj);
        free(obj_data);
        free(setup_data);
        return 1;
    }
    if (snprintf(baseline_dir, sizeof(baseline_dir), "%s/baseline", outdir)
            >= (int)sizeof(baseline_dir)) {
        return 1;
    }
    if (mkdir(baseline_dir, 0777) != 0 && errno != EEXIST) {
        fprintf(stderr, "image_alloc_fail: cannot create %s\n", baseline_dir);
        return 1;
    }
    label = strrchr(obj_path, '/');
    label = label == NULL ? obj_path : label + 1;
    remove_outputs(baseline_dir);

    ibmi_image_alloc_fail_after = -1;
    ibmi_image_alloc_calls = 0;
    if (one_pass(&obj, pep_entry, (const char *)setup_data, setup_size,
                 label, baseline_dir) != 0) {
        fprintf(stderr, "image_alloc_fail: baseline sequence failed\n");
        ibmi_obj_free(&obj);
        free(obj_data);
        free(setup_data);
        return 1;
    }
    total = ibmi_image_alloc_calls;
    if (total < 1) {
        fprintf(stderr, "image_alloc_fail: no allocations observed\n");
        ibmi_obj_free(&obj);
        free(obj_data);
        free(setup_data);
        return 1;
    }
    for (i = 0; i < OUTPUT_COUNT; i++) {
        if (file_sha256(baseline_dir, output_names[i], baseline[i]) != 0) {
            fprintf(stderr, "image_alloc_fail: baseline output %s missing\n",
                    output_names[i]);
            ibmi_obj_free(&obj);
            free(obj_data);
            free(setup_data);
            return 1;
        }
    }

    for (n = 1; n <= total; n++) {
        int rc;
        if (snprintf(attempt, sizeof(attempt), "%s/attempt-%ld", outdir, n)
                >= (int)sizeof(attempt)) {
            failures++;
            continue;
        }
        if (mkdir(attempt, 0777) != 0 && errno != EEXIST) {
            fprintf(stderr, "image_alloc_fail: cannot create %s\n", attempt);
            failures++;
            continue;
        }
        remove_outputs(attempt);
        ibmi_image_alloc_fail_after = (int)n;
        ibmi_image_alloc_calls = 0;
        rc = one_pass(&obj, pep_entry, (const char *)setup_data, setup_size,
                      label, attempt);
        ibmi_image_alloc_fail_after = -1;
        if (rc == 0) {
            if (match_baseline(attempt, (const char (*)[65])baseline) != 0
                    || dir_entries(attempt) != OUTPUT_COUNT) {
                fprintf(stderr, "image_alloc_fail: index %ld output set "
                        "differs or has stray files\n", n);
                failures++;
            } else {
                identical++;
            }
        } else if (dir_entries(attempt) != 0) {
            fprintf(stderr, "image_alloc_fail: index %ld failed but left "
                    "files behind\n", n);
            failures++;
        } else {
            rejected++;
        }
    }

    /* Pre-existing outputs: an OOM before the first write and a late
     * failure (after image/bin temporaries were written) must leave the
     * destination bytes untouched. */
    if (snprintf(preserve_dir, sizeof(preserve_dir), "%s/preserve", outdir)
            >= (int)sizeof(preserve_dir)
            || (mkdir(preserve_dir, 0777) != 0 && errno != EEXIST)) {
        fprintf(stderr, "image_alloc_fail: cannot create preserve directory\n");
        failures++;
    } else {
        remove_outputs(preserve_dir);
        if (seed_outputs(preserve_dir, baseline_dir) != 0) {
            fprintf(stderr, "image_alloc_fail: cannot seed outputs\n");
            failures++;
        } else {
            ibmi_image_alloc_fail_after = 1;
            ibmi_image_alloc_calls = 0;
            if (one_pass(&obj, pep_entry, (const char *)setup_data,
                         setup_size, label, preserve_dir) == 0) {
                fprintf(stderr, "image_alloc_fail: first-allocation failure "
                        "was tolerated\n");
                failures++;
            } else if (dir_entries(preserve_dir) != OUTPUT_COUNT
                    || match_baseline(
                           preserve_dir, (const char (*)[65])baseline) != 0) {
                fprintf(stderr, "image_alloc_fail: pre-existing outputs "
                        "changed before first write\n");
                failures++;
            }
            ibmi_image_alloc_fail_after = -1;

            for (n = total; n >= 1 && late == 0; n--) {
                ibmi_image_alloc_fail_after = (int)n;
                ibmi_image_alloc_calls = 0;
                if (one_pass(&obj, pep_entry, (const char *)setup_data,
                             setup_size, label, preserve_dir) != 0) {
                    late = n;
                }
                ibmi_image_alloc_fail_after = -1;
                if (dir_entries(preserve_dir) != OUTPUT_COUNT
                        || match_baseline(
                               preserve_dir,
                               (const char (*)[65])baseline) != 0) {
                    fprintf(stderr, "image_alloc_fail: pre-existing outputs "
                            "changed by index %ld\n", n);
                    failures++;
                    break;
                }
            }
            if (late == 0) {
                fprintf(stderr, "image_alloc_fail: no late failure found\n");
                failures++;
            }
        }
    }

    if (long_path_case(&obj, pep_entry, (const char *)setup_data, setup_size,
                       label) != 0) {
        failures++;
    }

    ibmi_obj_free(&obj);
    free(obj_data);
    free(setup_data);
    printf("image allocations=%ld attempts=%ld rejected=%d identical=%d "
           "failures=%d late=%ld long_path=%s\n", total, total, rejected,
           identical, failures, late, failures == 0 ? "PASS" : "FAIL");
    if (failures != 0 || rejected + identical != total) {
        fprintf(stderr, "image_alloc_fail: %ld attempts, %d rejected, "
                "%d identical, %d failures\n", total, rejected, identical,
                failures);
        return 1;
    }
    if (rejected == 0) {
        fprintf(stderr, "image_alloc_fail: no failure path was exercised\n");
        return 1;
    }
    return 0;
}
