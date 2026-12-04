/* Allocation-failure coverage for the object parser.
 *
 * Built with -DIBMI_ALLOC_INJECT.  A dry run counts the allocations of a
 * successful parse; then every allocation index is made to fail once and
 * the parser must either succeed (the allocation was optional) or reject
 * and clean up.  Any leak or double free is caught by ASan.
 *
 * Usage: obj_alloc_fail FILE.obj
 */
#include "ibmi_obj.h"

#include <stdio.h>
#include <stdlib.h>

extern long ibmi_alloc_calls;
extern int ibmi_alloc_fail_after;

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *f = fopen(path, "rb");
    long end;

    if (f == NULL) {
        fprintf(stderr, "obj_alloc_fail: cannot open %s\n", path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "obj_alloc_fail: cannot size %s\n", path);
        fclose(f);
        return -1;
    }
    if ((unsigned long)end > IBMI_MAX_FILE) {
        fprintf(stderr, "obj_alloc_fail: %s is too large\n", path);
        fclose(f);
        return -1;
    }
    *data = malloc((size_t)end ? (size_t)end : 1);
    if (*data == NULL) {
        fprintf(stderr, "obj_alloc_fail: out of memory\n");
        fclose(f);
        return -1;
    }
    if ((size_t)end != 0 && fread(*data, 1, (size_t)end, f) != (size_t)end) {
        fprintf(stderr, "obj_alloc_fail: short read on %s\n", path);
        free(*data);
        fclose(f);
        return -1;
    }
    fclose(f);
    *size = (size_t)end;
    return 0;
}

int main(int argc, char **argv)
{
    uint8_t *data = NULL;
    size_t size = 0;
    IbmiObj obj;
    char err[IBMI_ERR_MAX];
    long total, n;
    int rejected = 0, tolerated = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: %s FILE.obj\n", argv[0]);
        return 2;
    }
    if (read_file(argv[1], &data, &size) != 0) return 1;

    ibmi_alloc_fail_after = -1;
    ibmi_alloc_calls = 0;
    if (ibmi_obj_parse(data, size, &obj, err, sizeof(err)) != 0) {
        fprintf(stderr, "obj_alloc_fail: baseline parse failed: %s\n", err);
        free(data);
        return 1;
    }
    total = ibmi_alloc_calls;
    ibmi_obj_free(&obj);
    if (total < 1) {
        fprintf(stderr, "obj_alloc_fail: no allocations observed\n");
        free(data);
        return 1;
    }

    for (n = 1; n <= total; n++) {
        ibmi_alloc_fail_after = (int)n;
        ibmi_alloc_calls = 0;
        err[0] = '\0';
        if (ibmi_obj_parse(data, size, &obj, err, sizeof(err)) == 0) {
            tolerated++;
            ibmi_obj_free(&obj);
        } else {
            rejected++;
        }
        ibmi_alloc_fail_after = -1;
    }
    free(data);
    printf("allocations=%ld failed_once=%d rejected=%d tolerated=%d\n",
           total, (int)total, rejected, tolerated);
    if (rejected + tolerated != total) {
        fprintf(stderr, "obj_alloc_fail: %ld attempts, %d outcomes\n",
                total, rejected + tolerated);
        return 1;
    }
    if (rejected == 0) {
        fprintf(stderr, "obj_alloc_fail: no failure path was exercised\n");
        return 1;
    }
    return 0;
}
