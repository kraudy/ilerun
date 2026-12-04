/* ppcdis: disassemble a raw big-endian PowerPC code region.
 *
 * Usage:
 *   ppcdis [-b BASE] [-o OFFSET] [-n LENGTH] FILE
 *   ppcdis --bench FILE
 *
 * The output is one line per word, byte-identical to
 *   f"{addr:08x}: {word:08x}  {text}"
 * from ppc_as.Insn.__str__.
 */
#include "ppc_decode.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s [--json] [-b BASE] [-o OFFSET] [-n LENGTH] FILE\n"
            "       %s --bench FILE\n", argv0, argv0);
}

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *f = fopen(path, "rb");
    long end;
    uint8_t *buf;

    if (f == NULL) {
        fprintf(stderr, "ppcdis: %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "ppcdis: %s: seek failed\n", path);
        fclose(f);
        return -1;
    }
    end = ftell(f);
    if (end < 0) {
        fprintf(stderr, "ppcdis: %s: tell failed\n", path);
        fclose(f);
        return -1;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "ppcdis: %s: rewind failed\n", path);
        fclose(f);
        return -1;
    }
    buf = malloc((size_t)end ? (size_t)end : 1);
    if (buf == NULL) {
        fprintf(stderr, "ppcdis: out of memory\n");
        fclose(f);
        return -1;
    }
    if ((size_t)end != 0 && fread(buf, 1, (size_t)end, f) != (size_t)end) {
        fprintf(stderr, "ppcdis: %s: short read\n", path);
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    *data = buf;
    *size = (size_t)end;
    return 0;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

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

static const char *basename_of(const char *path)
{
    const char *p = strrchr(path, '/');
    return p ? p + 1 : path;
}

static int finish_output(int status)
{
    if (status == 0 && fflush(stdout) != 0) {
        fprintf(stderr, "ppcdis: stdout write failed\n");
        return 1;
    }
    return status;
}

int main(int argc, char **argv)
{
    uint64_t base = 0;
    size_t offset = 0;
    size_t length = 0;
    bool have_length = false;
    bool bench = false;
    bool json_mode = false;
    const char *path = NULL;
    uint8_t *data = NULL;
    size_t size = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-b") == 0 || strcmp(argv[i], "--base") == 0) {
            char *endp;
            unsigned long long v;
            if (++i >= argc) {
                usage(argv[0]);
                return 2;
            }
            errno = 0;
            v = strtoull(argv[i], &endp, 0);
            if (errno != 0 || *endp != '\0') {
                fprintf(stderr, "ppcdis: bad base %s\n", argv[i]);
                return 2;
            }
            base = (uint64_t)v;
        } else if (strcmp(argv[i], "-o") == 0
                   || strcmp(argv[i], "--offset") == 0) {
            char *endp;
            unsigned long long v;
            if (++i >= argc) {
                usage(argv[0]);
                return 2;
            }
            errno = 0;
            v = strtoull(argv[i], &endp, 0);
            if (errno != 0 || *endp != '\0') {
                fprintf(stderr, "ppcdis: bad offset %s\n", argv[i]);
                return 2;
            }
            offset = (size_t)v;
        } else if (strcmp(argv[i], "-n") == 0
                   || strcmp(argv[i], "--length") == 0) {
            char *endp;
            unsigned long long v;
            if (++i >= argc) {
                usage(argv[0]);
                return 2;
            }
            errno = 0;
            v = strtoull(argv[i], &endp, 0);
            if (errno != 0 || *endp != '\0') {
                fprintf(stderr, "ppcdis: bad length %s\n", argv[i]);
                return 2;
            }
            length = (size_t)v;
            have_length = true;
        } else if (strcmp(argv[i], "--bench") == 0) {
            bench = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_mode = true;
        } else if (strcmp(argv[i], "-h") == 0
                   || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return finish_output(0);
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "ppcdis: unknown option %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        } else if (path == NULL) {
            path = argv[i];
        } else {
            fprintf(stderr, "ppcdis: more than one input file\n");
            return 2;
        }
    }
    if (path == NULL) {
        usage(argv[0]);
        return 2;
    }
    if (json_mode && bench) {
        fprintf(stderr, "ppcdis: --json cannot be combined with --bench\n");
        return 2;
    }
    if (read_file(path, &data, &size) != 0) {
        return 1;
    }
    if (offset > size) {
        fprintf(stderr, "ppcdis: offset 0x%zx is past the %zu-byte file\n",
                offset, size);
        free(data);
        return 1;
    }
    if (have_length && length > size - offset) {
        fprintf(stderr, "ppcdis: length 0x%zx is past the file\n", length);
        free(data);
        return 1;
    }
    if (!have_length) {
        length = size - offset;
    }
    {
        const size_t words = length / 4;
        if (words > 1) {
            const size_t span = words - 1;
            if (span > UINT64_MAX / 4u
                    || base > UINT64_MAX - (uint64_t)span * 4u) {
                fprintf(stderr, "ppcdis: address range from 0x%llx with "
                        "%zu words passes UINT64_MAX\n",
                        (unsigned long long)base, words);
                free(data);
                return 1;
            }
        }
    }

    if (bench) {
        const size_t words = length / 4;
        struct timespec t0;
        struct timespec t1;
        double seconds;
        PpcInsn insn;
        size_t k;
        uint64_t sink = 0;

        if (words == 0) {
            fprintf(stderr, "ppcdis: no words to benchmark\n");
            free(data);
            return 1;
        }
        if (timespec_get(&t0, TIME_UTC) != TIME_UTC) {
            fprintf(stderr, "ppcdis: clock_gettime failed\n");
            free(data);
            return 1;
        }
        for (k = 0; k < words; k++) {
            ppc_decode(base + (uint64_t)k * 4u,
                       be32(data + offset + k * 4), &insn);
            sink += (uint64_t)insn.word ^ (unsigned char)insn.text[0];
        }
        if (timespec_get(&t1, TIME_UTC) != TIME_UTC) {
            fprintf(stderr, "ppcdis: clock_gettime failed\n");
            free(data);
            return 1;
        }
        seconds = (double)(t1.tv_sec - t0.tv_sec)
                + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
        if (seconds <= 0.0) {
            seconds = 1e-9;
        }
        printf("words=%zu seconds=%.6f words_per_second=%.0f sink=%" PRIu64
               "\n", words, seconds, (double)words / seconds, sink);
    } else {
        const size_t words = length / 4;
        size_t k;
        PpcInsn insn;
        if (json_mode) {
            printf("{\"schema_version\":1,\"not_covered\":[\"object metadata and runtime behavior\"],\"object\":");
            json_string(basename_of(path));
            printf(",\"base\":\"0x%016" PRIX64 "\",\"offset\":%zu,\"instructions\":[", base, offset);
        }
        for (k = 0; k < words; k++) {
            ppc_decode(base + (uint64_t)k * 4u,
                       be32(data + offset + k * 4), &insn);
            if (json_mode) {
                if (k) putchar(',');
                printf("{\"address\":\"0x%016" PRIX64 "\",\"word\":\"0x%08" PRIX32 "\",\"mnemonic\":", insn.addr, insn.word);
                json_string(insn.mnemonic);
                printf(",\"text\":"); json_string(insn.text); putchar('}');
            } else {
                printf("%08" PRIx64 ": %08" PRIx32 "  %s\n",
                       insn.addr, insn.word, insn.text);
            }
        }
        if (json_mode) printf("]}\n");
    }
    free(data);
    return finish_output(0);
}
