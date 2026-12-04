/* Focused activation-init check: load a reference fixture exactly as ppcrun
 * does, apply the fixture's pinned init object, and compare static bytes
 * before the PEP's first instruction.
 *
 * Usage:
 *   ile_init_test --fixture DIR --entry PEP --anchor OFFSET=HEX [...]
 *
 * The expected hex strings are supplied by the shell test from the object
 * literal pool and from native dumps; this program only loads and compares,
 * so the expected bytes are not produced by ile_init.c.  Every anchor byte
 * must also be known: an unknown byte that happens to equal the expected
 * value is not evidence.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_fixture.h"
#include "ppc_ile_init.h"
#include "ppc_machine.h"

typedef struct {
    uint64_t offset;
    uint8_t bytes[256];
    size_t length;
} Anchor;

typedef struct {
    uint64_t offset;
    size_t length;
    int want_known;
} Range;

static int hex_nibble(char c, int *out)
{
    if (c >= '0' && c <= '9') {
        *out = c - '0';
        return 0;
    }
    if (c >= 'a' && c <= 'f') {
        *out = c - 'a' + 10;
        return 0;
    }
    if (c >= 'A' && c <= 'F') {
        *out = c - 'A' + 10;
        return 0;
    }
    return -1;
}

static int parse_anchor(const char *text, Anchor *anchor)
{
    const char *eq = strchr(text, '=');
    const char *hex;
    size_t i;
    char *end = NULL;
    if (eq == NULL || eq == text) {
        return -1;
    }
    errno = 0;
    anchor->offset = (uint64_t)strtoull(text, &end, 0);
    if (errno != 0 || end != eq) {
        return -1;
    }
    hex = eq + 1;
    anchor->length = strlen(hex) / 2;
    if ((strlen(hex) % 2) != 0 || anchor->length > sizeof(anchor->bytes)) {
        return -1;
    }
    for (i = 0; i < anchor->length; i++) {
        int hi, lo;
        if (hex_nibble(hex[i * 2], &hi) != 0
                || hex_nibble(hex[i * 2 + 1], &lo) != 0) {
            return -1;
        }
        anchor->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int parse_range(const char *text, Range *range)
{
    const char *colon = strchr(text, ':');
    char *end = NULL;
    if (colon == NULL || colon == text) {
        return -1;
    }
    errno = 0;
    range->offset = (uint64_t)strtoull(text, &end, 0);
    if (errno != 0 || end != colon) {
        return -1;
    }
    errno = 0;
    range->length = (size_t)strtoull(colon + 1, &end, 0);
    if (errno != 0 || end == colon + 1 || *end != '\0' || range->length == 0) {
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *fixture = NULL;
    const char *entry = "PEP";
    Anchor anchors[32];
    Range ranges[32];
    size_t n_anchors = 0;
    size_t n_ranges = 0;
    PpcMachine machine;
    char err[512];
    int schema_minor = 0;
    size_t i;

    for (i = 1; i < (size_t)argc; i++) {
        if (strcmp(argv[i], "--fixture") == 0 && i + 1 < (size_t)argc) {
            fixture = argv[++i];
        } else if (strcmp(argv[i], "--entry") == 0 && i + 1 < (size_t)argc) {
            entry = argv[++i];
        } else if (strcmp(argv[i], "--anchor") == 0
                   && i + 1 < (size_t)argc) {
            if (n_anchors >= sizeof(anchors) / sizeof(anchors[0])
                    || parse_anchor(argv[++i], &anchors[n_anchors]) != 0) {
                fprintf(stderr, "ile-init-test: bad anchor %s\n", argv[i]);
                return 2;
            }
            n_anchors++;
        } else if ((strcmp(argv[i], "--known") == 0
                    || strcmp(argv[i], "--unknown") == 0)
                   && i + 1 < (size_t)argc) {
            int want_known = strcmp(argv[i], "--known") == 0;
            if (n_ranges >= sizeof(ranges) / sizeof(ranges[0])
                    || parse_range(argv[++i], &ranges[n_ranges]) != 0) {
                fprintf(stderr, "ile-init-test: bad range %s\n", argv[i]);
                return 2;
            }
            ranges[n_ranges].want_known = want_known;
            n_ranges++;
        } else {
            fprintf(stderr, "ile-init-test: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (fixture == NULL || (n_anchors == 0 && n_ranges == 0)) {
        fprintf(stderr, "ile-init-test: --fixture and an anchor/range are "
                "required\n");
        return 2;
    }
    memset(&machine, 0, sizeof(machine));
    if (ppc_fixture_load(fixture, entry, &machine, &schema_minor, err,
                         sizeof(err)) != 0) {
        fprintf(stderr, "ile-init-test: load: %s\n", err);
        return 1;
    }
    if (ppc_ile_init_apply_fixture(&machine, fixture, err,
                                   sizeof(err)) != 0) {
        fprintf(stderr, "ile-init-test: init: %s\n", err);
        ppc_machine_free(&machine);
        return 1;
    }
    if (machine.steps != 0) {
        fprintf(stderr, "ile-init-test: %llu instructions ran before the "
                "anchor check\n", (unsigned long long)machine.steps);
        ppc_machine_free(&machine);
        return 1;
    }
    for (i = 0; i < n_anchors; i++) {
        uint64_t at = machine.static_base + anchors[i].offset;
        size_t j;
        if (at < machine.static_base
                || at >= machine.mem_size
                || anchors[i].length > machine.mem_size - at) {
            fprintf(stderr, "ile-init-test: anchor 0x%llx is outside memory\n",
                    (unsigned long long)at);
            ppc_machine_free(&machine);
            return 1;
        }
        for (j = 0; j < anchors[i].length; j++) {
            if (ppc_mem_unknown(&machine, at + j)) {
                fprintf(stderr, "ile-init-test: anchor 0x%llx has an unknown "
                        "byte at static+0x%llx\n",
                        (unsigned long long)anchors[i].offset,
                        (unsigned long long)(anchors[i].offset + j));
                ppc_machine_free(&machine);
                return 1;
            }
        }
        if (memcmp(machine.mem + at, anchors[i].bytes,
                   anchors[i].length) != 0) {
            fprintf(stderr, "ile-init-test: static+0x%llx differs at",
                    (unsigned long long)anchors[i].offset);
            for (j = 0; j < anchors[i].length; j++) {
                if (machine.mem[at + j] != anchors[i].bytes[j]) {
                    fprintf(stderr, " +0x%zx got %02x want %02x", j,
                            machine.mem[at + j], anchors[i].bytes[j]);
                    break;
                }
            }
            fputc('\n', stderr);
            ppc_machine_free(&machine);
            return 1;
        }
        printf("ile-init: static+0x%llx %zu bytes known and match\n",
               (unsigned long long)anchors[i].offset, anchors[i].length);
    }
    for (i = 0; i < n_ranges; i++) {
        uint64_t at = machine.static_base + ranges[i].offset;
        size_t j;
        int bad = 0;
        if (at < machine.static_base
                || at >= machine.mem_size
                || ranges[i].length > machine.mem_size - at) {
            fprintf(stderr, "ile-init-test: range 0x%llx is outside memory\n",
                    (unsigned long long)at);
            ppc_machine_free(&machine);
            return 1;
        }
        for (j = 0; j < ranges[i].length; j++) {
            int unknown = ppc_mem_unknown(&machine, at + j);
            if (unknown == ranges[i].want_known) {
                bad = 1;
                break;
            }
        }
        if (bad) {
            fprintf(stderr, "ile-init-test: static+0x%llx..0x%llx is not %s\n",
                    (unsigned long long)ranges[i].offset,
                    (unsigned long long)(ranges[i].offset + ranges[i].length),
                    ranges[i].want_known ? "known" : "unknown");
            ppc_machine_free(&machine);
            return 1;
        }
        printf("ile-init: static+0x%llx..0x%llx %s\n",
               (unsigned long long)ranges[i].offset,
               (unsigned long long)(ranges[i].offset + ranges[i].length),
               ranges[i].want_known ? "known" : "unknown");
    }
    ppc_machine_free(&machine);
    return 0;
}
