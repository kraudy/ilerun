/* Fixture-driven conformance test for the C decoder.
 *
 * Each fixture entry stores the reference word, its ppc_as mnemonic/text,
 * register masks, branch target/flags and primary opcode.  The test also
 * feeds the same words through ppc_disassemble() to verify the multi-word
 * path.  Every differing field counts as a mismatch and makes the process
 * exit 1.
 *
 * `--expect-reject` is used for malformed fixtures: it returns 0 only when
 * the parser rejects every file (with a diagnostic) without crashing.
 */
#include "ppc_decode.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PPC_MNEMONIC_MAX 32
#define MAX_SECTIONS 100000u
#define MAX_WORDS_PER_SECTION 100000000u

typedef struct {
    char *name;
    uint64_t base;
    uint32_t count;
    uint32_t *words;
    uint32_t *reads;
    uint32_t *writes;
    uint64_t *targets;
    uint8_t *flags;
    uint8_t *ops;
    char **texts;
    char **mnemonics;
} Section;

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t be64(const uint8_t *p)
{
    return ((uint64_t)be32(p) << 32) | be32(p + 4);
}

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *f = fopen(path, "rb");
    long end;

    if (f == NULL) {
        perror(path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "%s: cannot size file\n", path);
        fclose(f);
        return -1;
    }
    *data = malloc((size_t)end ? (size_t)end : 1);
    if (*data == NULL) {
        fprintf(stderr, "out of memory\n");
        fclose(f);
        return -1;
    }
    if ((size_t)end != 0 && fread(*data, 1, (size_t)end, f) != (size_t)end) {
        fprintf(stderr, "%s: short read\n", path);
        free(*data);
        fclose(f);
        return -1;
    }
    fclose(f);
    *size = (size_t)end;
    return 0;
}

/* Free every pointer independently: a malformed fixture can stop after
 * only some arrays/entries were allocated, and an oversized section count
 * must not make this function walk past its allocation. */
static void free_sections(Section *sections, uint32_t count)
{
    uint32_t i;

    if (sections == NULL) {
        return;
    }
    for (i = 0; i < count; i++) {
        uint32_t k;
        Section *sec = &sections[i];

        free(sec->name);
        free(sec->words);
        free(sec->reads);
        free(sec->writes);
        free(sec->targets);
        free(sec->flags);
        free(sec->ops);
        if (sec->texts != NULL) {
            for (k = 0; k < sec->count; k++) {
                free(sec->texts[k]);
            }
        }
        if (sec->mnemonics != NULL) {
            for (k = 0; k < sec->count; k++) {
                free(sec->mnemonics[k]);
            }
        }
        free(sec->texts);
        free(sec->mnemonics);
    }
    free(sections);
}

static int parse_fixture(const char *path, Section **out_sections,
                         uint32_t *out_count, uint64_t *out_words)
{
    uint8_t *data = NULL;
    size_t size = 0;
    size_t p = 0;
    uint32_t version;
    uint32_t nsec;
    uint64_t nwords;
    Section *sections;
    uint32_t s;

    if (read_file(path, &data, &size) != 0) {
        return -1;
    }
    if (size < 24 || memcmp(data, "PPCD", 4) != 0) {
        fprintf(stderr, "%s: not a PPCD fixture\n", path);
        free(data);
        return -1;
    }
    version = be32(data + 4);
    nsec = be32(data + 12);
    nwords = be64(data + 16);
    if (version != 3) {
        fprintf(stderr, "%s: unsupported fixture version %u\n", path,
                version);
        free(data);
        return -1;
    }
    if (nsec > MAX_SECTIONS) {
        fprintf(stderr, "%s: oversized section count %u\n", path, nsec);
        free(data);
        return -1;
    }
    sections = calloc(nsec ? nsec : 1, sizeof *sections);
    if (sections == NULL) {
        fprintf(stderr, "out of memory\n");
        free(data);
        return -1;
    }
    p = 24;
    for (s = 0; s < nsec; s++) {
        uint16_t name_len;
        uint32_t k;
        Section *sec = &sections[s];

        if (p + 2 > size) {
            goto malformed;
        }
        name_len = be16(data + p);
        p += 2;
        if (name_len > size - p || size - p - name_len < 12) {
            goto malformed;
        }
        sec->name = malloc((size_t)name_len + 1);
        if (sec->name == NULL) {
            goto malformed;
        }
        memcpy(sec->name, data + p, name_len);
        sec->name[name_len] = '\0';
        p += name_len;
        sec->base = be64(data + p);
        sec->count = be32(data + p + 8);
        p += 12;
        if (sec->count > MAX_WORDS_PER_SECTION) {
            goto malformed;
        }
        if (sec->count > 1) {
            uint64_t span = (uint64_t)(sec->count - 1);
            if (span > UINT64_MAX / 4u
                    || sec->base > UINT64_MAX - span * 4u) {
                goto malformed;
            }
        }
        sec->words = calloc(sec->count ? sec->count : 1, sizeof(uint32_t));
        sec->reads = calloc(sec->count ? sec->count : 1, sizeof(uint32_t));
        sec->writes = calloc(sec->count ? sec->count : 1, sizeof(uint32_t));
        sec->targets = calloc(sec->count ? sec->count : 1, sizeof(uint64_t));
        sec->flags = calloc(sec->count ? sec->count : 1, sizeof(uint8_t));
        sec->ops = calloc(sec->count ? sec->count : 1, sizeof(uint8_t));
        sec->texts = calloc(sec->count ? sec->count : 1, sizeof(char *));
        sec->mnemonics = calloc(sec->count ? sec->count : 1,
                                sizeof(char *));
        if (sec->words == NULL || sec->reads == NULL
                || sec->writes == NULL || sec->targets == NULL
                || sec->flags == NULL || sec->ops == NULL
                || sec->texts == NULL || sec->mnemonics == NULL) {
            goto malformed;
        }
        for (k = 0; k < sec->count; k++) {
            uint8_t mnemonic_len;
            uint16_t text_len;

            if (p + 28 > size) {
                goto malformed;
            }
            sec->words[k] = be32(data + p);
            sec->reads[k] = be32(data + p + 4);
            sec->writes[k] = be32(data + p + 8);
            sec->targets[k] = be64(data + p + 12);
            sec->flags[k] = (uint8_t)be32(data + p + 20);
            sec->ops[k] = data[p + 24];
            mnemonic_len = data[p + 25];
            text_len = be16(data + p + 26);
            p += 28;
            if (mnemonic_len >= PPC_MNEMONIC_MAX
                    || text_len >= PPC_TEXT_MAX) {
                goto malformed;
            }
            if (mnemonic_len > size - p
                    || text_len > size - p - mnemonic_len) {
                goto malformed;
            }
            sec->mnemonics[k] = malloc((size_t)mnemonic_len + 1);
            sec->texts[k] = malloc((size_t)text_len + 1);
            if (sec->mnemonics[k] == NULL || sec->texts[k] == NULL) {
                goto malformed;
            }
            memcpy(sec->mnemonics[k], data + p, mnemonic_len);
            sec->mnemonics[k][mnemonic_len] = '\0';
            p += mnemonic_len;
            memcpy(sec->texts[k], data + p, text_len);
            sec->texts[k][text_len] = '\0';
            p += text_len;
        }
    }
    {
        uint64_t total = 0;
        for (s = 0; s < nsec; s++) {
            total += sections[s].count;
        }
        if (p != size || nwords != total) {
            goto malformed;
        }
    }
    free(data);
    *out_sections = sections;
    *out_count = nsec;
    *out_words = nwords;
    return 0;

malformed:
    fprintf(stderr, "%s: malformed fixture at byte %zu\n", path, p);
    free_sections(sections, nsec);
    free(data);
    return -1;
}

/* Object names are the text before the first '/'. */
static const char *object_name(const Section *sec, char *buf, size_t size)
{
    const char *slash = strchr(sec->name, '/');
    size_t n = slash ? (size_t)(slash - sec->name) : strlen(sec->name);
    if (n >= size) {
        n = size - 1;
    }
    memcpy(buf, sec->name, n);
    buf[n] = '\0';
    return buf;
}

static unsigned insn_flags(const PpcInsn *insn)
{
    return (insn->has_target ? 1u : 0u)
         | (insn->is_branch ? 2u : 0u)
         | (insn->is_cond ? 4u : 0u)
         | (insn->is_call ? 8u : 0u)
         | (insn->is_return ? 16u : 0u)
         | (insn->target_negative ? 32u : 0u)
         | (insn->target_high ? 64u : 0u);
}

static void flag_text(unsigned flags, char *buf, size_t size)
{
    size_t n = 0;
    if ((flags & 1) && n + 1 < size) buf[n++] = 'T';
    if ((flags & 2) && n + 1 < size) buf[n++] = 'B';
    if ((flags & 4) && n + 1 < size) buf[n++] = 'C';
    if ((flags & 8) && n + 1 < size) buf[n++] = 'L';
    if ((flags & 16) && n + 1 < size) buf[n++] = 'R';
    if ((flags & 32) && n + 1 < size) buf[n++] = 'N';
    if ((flags & 64) && n + 1 < size) buf[n++] = 'H';
    if (n == 0 && n + 1 < size) buf[n++] = '-';
    buf[n] = '\0';
}

/* Compare every field the executor will consume.  Return the number of
 * differing fields; each one is a mismatch and makes the run fail. */
static unsigned compare_word(const char *file, const Section *sec,
                             uint32_t k, uint64_t printed_budget,
                             uint64_t *printed)
{
    PpcInsn insn;
    uint64_t addr = sec->base + (uint64_t)k * 4u;
    unsigned expected_flags = sec->flags[k] & 127u;
    unsigned got_flags;
    unsigned errors = 0;
    char before[32];
    char after[32];

    ppc_decode(addr, sec->words[k], &insn);
    got_flags = insn_flags(&insn);

    if (insn.addr != addr) errors++;
    if (strcmp(insn.mnemonic, sec->mnemonics[k]) != 0) errors++;
    if (strcmp(insn.text, sec->texts[k]) != 0) errors++;
    if (insn.op != sec->ops[k]) errors++;
    if (insn.reads != sec->reads[k]) errors++;
    if (insn.writes != sec->writes[k]) errors++;
    if (insn.has_target != ((expected_flags & 1) != 0)) errors++;
    if (insn.target != sec->targets[k]) errors++;
    if (got_flags != expected_flags) errors++;

    if (errors != 0 && *printed < printed_budget) {
        (*printed)++;
        flag_text(expected_flags, before, sizeof before);
        flag_text(got_flags, after, sizeof after);
        printf("MISMATCH %s %s[%u] addr=0x%08" PRIx64
               " word=0x%08" PRIx32 "\n"
               "  expected: mnemonic=%s text=%s reads=0x%08" PRIx32
               " writes=0x%08" PRIx32 " op=%u target=0x%llx flags=%s\n"
               "  actual:   mnemonic=%s text=%s reads=0x%08" PRIx32
               " writes=0x%08" PRIx32 " op=%u target=0x%llx flags=%s\n",
               file, sec->name, k, addr, sec->words[k],
               sec->mnemonics[k], sec->texts[k], sec->reads[k],
               sec->writes[k], sec->ops[k],
               (unsigned long long)sec->targets[k], before,
               insn.mnemonic, insn.text, insn.reads, insn.writes,
               insn.op, (unsigned long long)insn.target, after);
    }
    return errors;
}

int main(int argc, char **argv)
{
    int arg;
    uint64_t grand_words = 0;
    uint64_t grand_mismatches = 0;

    if (argc >= 2 && strcmp(argv[1], "--expect-reject") == 0) {
        int rejected = 0;
        if (argc < 3) {
            fprintf(stderr, "usage: %s --expect-reject FIXTURE...\n",
                    argv[0]);
            return 2;
        }
        for (arg = 2; arg < argc; arg++) {
            Section *sections = NULL;
            uint32_t nsec = 0;
            uint64_t nwords = 0;
            if (parse_fixture(argv[arg], &sections, &nsec, &nwords) == 0) {
                printf("ACCEPTED %s (expected rejection)\n", argv[arg]);
                free_sections(sections, nsec);
                return 1;
            }
            rejected++;
        }
        printf("REJECTED %d malformed fixture(s)\n", rejected);
        return 0;
    }

    if (argc < 2) {
        fprintf(stderr, "usage: %s FIXTURE... | --expect-reject FIXTURE...\n",
                argv[0]);
        return 2;
    }
    for (arg = 1; arg < argc; arg++) {
        Section *sections = NULL;
        uint32_t nsec = 0;
        uint64_t nwords = 0;
        uint64_t mismatches = 0;
        uint64_t printed = 0;
        uint32_t s;
        char current_object[128] = "";
        uint64_t object_words = 0;
        uint64_t object_mismatches = 0;

        if (parse_fixture(argv[arg], &sections, &nsec, &nwords) != 0) {
            return 1;
        }
        for (s = 0; s < nsec; s++) {
            Section *sec = &sections[s];
            char namebuf[128];
            const char *obj = object_name(sec, namebuf, sizeof namebuf);
            uint8_t *raw = malloc((size_t)sec->count * 4 + 4);
            uint32_t k;
            size_t decoded;

            if (raw == NULL) {
                fprintf(stderr, "out of memory\n");
                free_sections(sections, nsec);
                return 1;
            }
            if (strcmp(obj, current_object) != 0) {
                if (current_object[0] != '\0') {
                    printf("  %-20s words=%-9" PRIu64 " mismatches=%" PRIu64
                           "\n", current_object, object_words,
                           object_mismatches);
                }
                snprintf(current_object, sizeof current_object, "%s", obj);
                object_words = 0;
                object_mismatches = 0;
            }
            for (k = 0; k < sec->count; k++) {
                unsigned errors;
                raw[k * 4 + 0] = (uint8_t)(sec->words[k] >> 24);
                raw[k * 4 + 1] = (uint8_t)(sec->words[k] >> 16);
                raw[k * 4 + 2] = (uint8_t)(sec->words[k] >> 8);
                raw[k * 4 + 3] = (uint8_t)sec->words[k];
                object_words++;
                errors = compare_word(argv[arg], sec, k, 10, &printed);
                if (errors != 0) {
                    object_mismatches += errors;
                    mismatches += errors;
                }
            }
            /* Exercise ppc_disassemble on the same region, including all
             * fields the executor will consume. */
            {
                PpcInsn *insns = calloc(sec->count ? sec->count : 1,
                                        sizeof *insns);
                if (insns == NULL) {
                    fprintf(stderr, "out of memory\n");
                    free(raw);
                    free_sections(sections, nsec);
                    return 1;
                }
                decoded = ppc_disassemble(raw, (size_t)sec->count * 4,
                                          sec->base, insns, sec->count);
                if (decoded != sec->count) {
                    printf("MISMATCH %s %s: ppc_disassemble returned %zu "
                           "of %u\n", argv[arg], sec->name, decoded,
                           sec->count);
                    mismatches++;
                } else {
                    for (k = 0; k < sec->count; k++) {
                        unsigned expected_flags = sec->flags[k] & 127u;
                        unsigned got_flags = insn_flags(&insns[k]);
                        unsigned errors = 0;
                        if (insns[k].addr
                                != sec->base + (uint64_t)k * 4u) errors++;
                        if (strcmp(insns[k].mnemonic,
                                   sec->mnemonics[k]) != 0) errors++;
                        if (strcmp(insns[k].text, sec->texts[k]) != 0)
                            errors++;
                        if (insns[k].op != sec->ops[k]) errors++;
                        if (insns[k].reads != sec->reads[k]) errors++;
                        if (insns[k].writes != sec->writes[k]) errors++;
                        if (insns[k].has_target
                                != ((expected_flags & 1) != 0)) errors++;
                        if (insns[k].target != sec->targets[k]) errors++;
                        if (got_flags != expected_flags) errors++;
                        if (errors != 0) {
                            object_mismatches += errors;
                            mismatches += errors;
                        }
                    }
                }
                free(insns);
            }
            free(raw);
        }
        if (current_object[0] != '\0') {
            printf("  %-20s words=%-9" PRIu64 " mismatches=%" PRIu64 "\n",
                   current_object, object_words, object_mismatches);
        }
        printf("%-24s regions=%-4u words=%-9" PRIu64 " mismatches=%" PRIu64
               "\n", argv[arg], nsec, nwords, mismatches);
        grand_words += nwords;
        grand_mismatches += mismatches;
        free_sections(sections, nsec);
    }
    printf("TOTAL words=%" PRIu64 " mismatches=%" PRIu64 "\n",
           grand_words, grand_mismatches);
    return grand_mismatches == 0 ? 0 : 1;
}
