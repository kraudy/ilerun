/* objdump-json: canonical JSON for one .obj or a named object in a .savf.
 *
 * Usage:
 *   objdump-json FILE
 *   objdump-json --savf NAME FILE
 *   objdump-json --extract NAME OUTPUT FILE
 */
#include "ibmi_obj.h"
#include "ibmi_savf.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s FILE\n"
            "       %s --savf NAME FILE\n"
            "       %s --extract NAME OUTPUT FILE\n",
            argv0, argv0, argv0);
}

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *f = fopen(path, "rb");
    long end;
    uint8_t *buf;

    if (f == NULL) {
        fprintf(stderr, "objdump-json: %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "objdump-json: %s: seek failed\n", path);
        fclose(f);
        return -1;
    }
    end = ftell(f);
    if (end < 0) {
        fprintf(stderr, "objdump-json: %s: tell failed\n", path);
        fclose(f);
        return -1;
    }
    if ((unsigned long)end > IBMI_MAX_FILE) {
        fprintf(stderr, "objdump-json: %s: file too large\n", path);
        fclose(f);
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "objdump-json: %s: rewind failed\n", path);
        fclose(f);
        return -1;
    }
    buf = malloc((size_t)end ? (size_t)end : 1);
    if (buf == NULL) {
        fprintf(stderr, "objdump-json: out of memory\n");
        fclose(f);
        return -1;
    }
    if ((size_t)end != 0 && fread(buf, 1, (size_t)end, f) != (size_t)end) {
        fprintf(stderr, "objdump-json: %s: short read\n", path);
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    *data = buf;
    *size = (size_t)end;
    return 0;
}

static int write_file(const char *path, const uint8_t *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        fprintf(stderr, "objdump-json: %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (size && fwrite(data, 1, size, f) != size) {
        fprintf(stderr, "objdump-json: %s: short write\n", path);
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) {
        fprintf(stderr, "objdump-json: %s: close failed\n", path);
        return -1;
    }
    return 0;
}

static int write_object_json(FILE *out, const IbmiObj *obj,
                             const IbmiSavf *container,
                             char *err, size_t errlen)
{
#ifdef IBMI_LEGACY_JSON
    return ibmi_obj_write_json(out, obj, container, err, errlen);
#else
    FILE *tmp = tmpfile();
    uint8_t buffer[4096];
    size_t n;
    int rc = -1;
    if (!tmp) {
        snprintf(err, errlen, "could not create temporary JSON stream");
        return -1;
    }
    if (ibmi_obj_write_json(tmp, obj, container, err, errlen) != 0
            || fflush(tmp) != 0 || fseek(tmp, 0, SEEK_SET) != 0) {
        fclose(tmp);
        return -1;
    }
    if (fputs("{\"schema_version\":1,\"not_covered\":[\"runtime reachability\",\"runtime effects of imports and data\"],\"object\":", out) == EOF) {
        fclose(tmp);
        return -1;
    }
    while ((n = fread(buffer, 1, sizeof(buffer), tmp)) != 0) {
        if (fwrite(buffer, 1, n, out) != n) goto done;
    }
    if (ferror(tmp) || fputs("}\n", out) == EOF) goto done;
    rc = 0;
done:
    fclose(tmp);
    return rc;
#endif
}

static int finish_output(int status)
{
    if (status == 0 && fflush(stdout) != 0) {
        fprintf(stderr, "objdump-json: stdout write failed\n");
        return 1;
    }
    return status;
}

int main(int argc, char **argv)
{
    const char *path = NULL;
    const char *savf_name = NULL;
    const char *extract_name = NULL;
    const char *extract_out = NULL;
    uint8_t *data = NULL;
    size_t size = 0;
    int i, rc = 1;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--savf") == 0) {
            if (++i >= argc) { usage(argv[0]); return 2; }
            savf_name = argv[i];
        } else if (strcmp(argv[i], "--extract") == 0) {
            if (i + 2 >= argc) { usage(argv[0]); return 2; }
            extract_name = argv[++i];
            extract_out = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0
                   || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return finish_output(0);
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "objdump-json: unknown option %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        } else if (path == NULL) {
            path = argv[i];
        } else {
            fprintf(stderr, "objdump-json: more than one input file\n");
            return 2;
        }
    }
    if (path == NULL) {
        usage(argv[0]);
        return 2;
    }
    if (read_file(path, &data, &size) != 0) return 1;

    if (strstr(path, ".savf") != NULL || strstr(path, ".SAVF") != NULL
            || savf_name != NULL || extract_name != NULL) {
        IbmiSavf savf;
        char err[IBMI_ERR_MAX];
        if (ibmi_savf_parse(data, size, &savf, err, sizeof(err)) != 0) {
            fprintf(stderr, "objdump-json: %s\n", err);
            free(data);
            return 1;
        }
        if (extract_name != NULL) {
            uint8_t *out = NULL;
            size_t outlen = 0;
            if (ibmi_savf_extract(&savf, extract_name, &out, &outlen,
                                  err, sizeof(err)) != 0) {
                fprintf(stderr, "objdump-json: %s\n", err);
                ibmi_savf_free(&savf);
                free(data);
                return 1;
            }
            rc = write_file(extract_out, out, outlen);
            ibmi_savf_free(&savf);
            free(data);
            return finish_output(rc == 0 ? 0 : 1);
        }
        if (savf_name == NULL) {
            fprintf(stderr, "objdump-json: a SAVF needs --savf NAME\n");
            ibmi_savf_free(&savf);
            free(data);
            return 2;
        }
        {
            uint8_t *out = NULL;
            size_t outlen = 0;
            IbmiObj obj;
            if (ibmi_savf_extract(&savf, savf_name, &out, &outlen,
                                  err, sizeof(err)) != 0) {
                fprintf(stderr, "objdump-json: %s\n", err);
                ibmi_savf_free(&savf);
                free(data);
                return 1;
            }
            if (ibmi_obj_parse(out, outlen, &obj, err, sizeof(err)) != 0) {
                fprintf(stderr, "objdump-json: %s\n", err);
                ibmi_savf_free(&savf);
                free(data);
                return 1;
            }
            if (write_object_json(stdout, &obj, &savf, err,
                                  sizeof(err)) != 0) {
                fprintf(stderr, "objdump-json: write failed\n");
                rc = 1;
            } else {
                rc = 0;
            }
            ibmi_obj_free(&obj);
        }
        ibmi_savf_free(&savf);
        free(data);
        return finish_output(rc);
    }

    {
        IbmiObj obj;
        char err[IBMI_ERR_MAX];
        if (ibmi_obj_parse(data, size, &obj, err, sizeof(err)) != 0) {
            fprintf(stderr, "objdump-json: %s\n", err);
            free(data);
            return 1;
        }
        if (write_object_json(stdout, &obj, NULL, err,
                              sizeof(err)) != 0) {
            fprintf(stderr, "objdump-json: write failed\n");
            rc = 1;
        } else {
            rc = 0;
        }
        ibmi_obj_free(&obj);
    }
    free(data);
    return finish_output(rc);
}
