/* Extract one named, uncompressed save-file item as a deterministic JSON hex string. */
#include "ibmi_savf.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static void json_string(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    putchar('"');
    while (*p) {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') { putchar('\\'); putchar(c); }
        else if (c < 0x20) printf("\\u%04x", (unsigned)c);
        else putchar(c);
    }
    putchar('"');
}

static void usage(const char *name)
{
    fprintf(stderr, "usage: %s NAME FILE.savf\n", name);
}

int main(int argc, char **argv)
{
    FILE *f;
    long end;
    uint8_t *data = NULL, *out = NULL;
    size_t size, outlen = 0, i;
    char normalized[64];
    IbmiSavf savf;
    char err[IBMI_ERR_MAX];
    if (argc != 3) { usage(argv[0]); return 2; }
    f = fopen(argv[2], "rb");
    if (!f) { fprintf(stderr, "savf-extract: %s: %s\n", argv[2], strerror(errno)); return 1; }
    if (fseek(f, 0, SEEK_END) || (end = ftell(f)) < 0 || fseek(f, 0, SEEK_SET)
            || (unsigned long)end > IBMI_MAX_FILE) {
        fprintf(stderr, "savf-extract: input seek/size failed\n"); fclose(f); return 1;
    }
    size = (size_t)end;
    data = malloc(size ? size : 1);
    if (!data) { fprintf(stderr, "savf-extract: out of memory\n"); fclose(f); return 1; }
    if (size && fread(data, 1, size, f) != size) {
        fprintf(stderr, "savf-extract: short read\n"); free(data); fclose(f); return 1;
    }
    fclose(f);
    if (ibmi_savf_parse(data, size, &savf, err, sizeof(err)) != 0) {
        fprintf(stderr, "savf-extract: %s\n", err); free(data); return 1;
    }
    if (ibmi_savf_extract(&savf, argv[1], &out, &outlen, err, sizeof(err)) != 0) {
        fprintf(stderr, "savf-extract: %s\n", err); ibmi_savf_free(&savf); free(data); return 1;
    }
    if (strlen(argv[1]) >= sizeof(normalized)) {
        fprintf(stderr, "savf-extract: object name too long\n"); ibmi_savf_free(&savf); free(data); return 1;
    }
    for (i = 0; argv[1][i]; i++) normalized[i] = (char)toupper((unsigned char)argv[1][i]);
    normalized[i] = '\0';
    printf("{\"schema_version\":1,\"not_covered\":[\"compressed save-file items\",\"extracted object interpretation\"],\"name\":"); json_string(normalized);
    printf(",\"byte_length\":%zu,\"contents_hex\":\"", outlen);
    for (i = 0; i < outlen; i++) printf("%02x", out[i]);
    printf("\"}\n");
    if (fflush(stdout) != 0 || ferror(stdout)) { fprintf(stderr, "savf-extract: write failed\n"); ibmi_savf_free(&savf); free(data); return 1; }
    ibmi_savf_free(&savf); free(data); return 0;
}
