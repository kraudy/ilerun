/* Streaming decoder-golden runner (task 113).
 *
 * The committed PPCG streams are the compact, lossless encoding of the
 * PPCD-v3 fixtures produced by tools/export_disasm.py at the frozen oracle
 * commit.  Each stream is decoded by a bounded `gzip -dc` child
 * (ppc_gz_child) and parsed incrementally: every expected field is compared
 * with ppc_decode() and, in batches, ppc_disassemble().  The parser also
 * reconstructs the canonical PPCD-v3 bytes and checks the manifest's raw
 * size and sha256, so a faulty text-template expansion cannot pass.
 *
 * `--materialize DIR` publishes objects.bin/vectors.bin/random.bin only
 * after the whole stream and its raw hash have been verified; the temporary
 * file is atomically renamed into place.
 *
 * Exit status: 0 only when every selected suite matches its manifest and
 * every expected word; integrity failures and MISMATCH lines exit 1.
 */
#include "ppc_decode.h"
#include "ppc_gz_child.h"
#include "ppc_sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define DIS_MAGIC "PPCG"
#define DIS_VERSION 1u
#define DIS_MNEMONIC_MAX 32u
#define DIS_TEXT_MAX 64u
#define DIS_MAX_SECTIONS 100000u
#define DIS_MAX_WORDS 100000000u
#define DIS_BATCH 256u
#define DIS_PRINT_LIMIT 10u
#define DIS_OBJECT_COUNT 54u
#define DIS_OBJECT_PATH_MAX 128u
#define DIS_ORACLE_COMMIT "320edfa85703b9a0934de590cd974e945c7ed8bc"

/* Fixed metadata records: each appears exactly once with a known name. */
typedef enum {
    META_SCHEMA = 0,
    META_ENCODING,
    META_COMMIT,
    META_SCRIPT,
    META_MODULE_PPC_AS,
    META_MODULE_IBMI_OBJ,
    META_GENERATOR,
    META_INVENTORY,
    META_COUNT
} MetaKind;

typedef struct {
    char name[16];
    uint32_t kind;
    uint64_t sections;
    uint64_t words;
    uint64_t raw_size;
    char raw_sha[65];
    char packed[128];
    uint64_t packed_size;
    char packed_sha[65];
} Suite;

typedef struct {
    const char *name;
    uint32_t kind;
    uint64_t sections;
    uint64_t words;
    uint64_t raw_size;
} ExpectedSuite;

/* The source-level pins.  A MANIFEST with different totals is rejected even
 * if its own hashes are internally consistent. */
static const ExpectedSuite EXPECTED[] = {
    {"objects", 0u, 530u, 835584u, 40714490u},
    {"vectors", 2u, 52u, 83792u, 3991226u},
    {"random", 1u, 1u, 1000000u, 50169714u}
};
#define EXPECTED_COUNT (sizeof EXPECTED / sizeof EXPECTED[0])

typedef struct {
    uint32_t word;
    uint32_t decoded_word;
    uint32_t reads;
    uint32_t writes;
    uint64_t target;
    uint8_t flags;
    uint8_t op;
    char mnemonic[DIS_MNEMONIC_MAX];
    char text[DIS_TEXT_MAX];
} ExpectedEntry;

typedef enum {
    PH_HEADER = 0,
    PH_MNEMONIC_COUNT,
    PH_MNEMONIC,
    PH_SECTION_HEADER,
    PH_SECTION_COUNT,
    PH_ENTRIES,
    PH_DONE
} Phase;

typedef struct {
    const char *suite_name;
    const Suite *suite;
    int out_fd;
    FILE *out;
    char *out_temp;
    const char *out_target;

    unsigned char *buffer;
    size_t buffer_len;
    size_t buffer_pos;
    size_t buffer_cap;

    Phase phase;
    uint32_t version;
    uint32_t kind;
    uint32_t sections;
    uint64_t words;
    uint32_t section_index;
    uint64_t section_base;
    uint32_t section_count;
    uint32_t entry_index;
    char *section_name;

    char **mnemonics;
    size_t mnemonic_count;
    size_t mnemonic_index;

    ExpectedEntry batch[DIS_BATCH];
    uint32_t batch_count;
    uint32_t batch_start;

    Sha256 raw;
    uint64_t raw_size;
    uint64_t words_seen;
    uint64_t mismatches;
    unsigned printed;
    int failed;
    char error[1024];
} Parser;

static int fail(char *error, size_t error_size, const char *fmt, ...)
{
    va_list args;

    if (error != NULL && error_size != 0) {
        va_start(args, fmt);
        vsnprintf(error, error_size, fmt, args);
        va_end(args);
    }
    return -1;
}

static uint32_t be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t be64(const unsigned char *p)
{
    return ((uint64_t)be32(p) << 32) | be32(p + 4);
}

static void put16(unsigned char *p, uint32_t value)
{
    p[0] = (unsigned char)(value >> 8);
    p[1] = (unsigned char)value;
}

static void put32(unsigned char *p, uint32_t value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}

static void put64(unsigned char *p, uint64_t value)
{
    put32(p, (uint32_t)(value >> 32));
    put32(p + 4, (uint32_t)value);
}

static int is_hex64(const char *text)
{
    size_t i;

    if (text == NULL || strlen(text) != 64) {
        return 0;
    }
    for (i = 0; i < 64; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

static int read_file(const char *path, char **out, size_t *out_size,
                     char *error, size_t error_size)
{
    FILE *file = fopen(path, "rb");
    long end;

    if (file == NULL) {
        return fail(error, error_size, "%s: %s", path, strerror(errno));
    }
    if (fseek(file, 0, SEEK_END) != 0 || (end = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return fail(error, error_size, "%s: cannot size file", path);
    }
    *out = malloc((size_t)end + 1);
    if (*out == NULL) {
        fclose(file);
        return fail(error, error_size, "out of memory");
    }
    if ((size_t)end != 0 && fread(*out, 1, (size_t)end, file) != (size_t)end) {
        fclose(file);
        free(*out);
        *out = NULL;
        return fail(error, error_size, "%s: short read", path);
    }
    fclose(file);
    (*out)[end] = '\0';
    *out_size = (size_t)end;
    return 0;
}

static int hash_file(const char *path, char hex[65], char *error,
                     size_t error_size)
{
    unsigned char buffer[65536];
    Sha256 context;
    FILE *file = fopen(path, "rb");

    if (file == NULL) {
        return fail(error, error_size, "%s: %s", path, strerror(errno));
    }
    sha256_init(&context);
    for (;;) {
        size_t got = fread(buffer, 1, sizeof buffer, file);
        if (got != 0) {
            sha256_update(&context, buffer, got);
        }
        if (got != sizeof buffer) {
            if (ferror(file)) {
                fclose(file);
                return fail(error, error_size, "%s: read failed", path);
            }
            break;
        }
    }
    if (fclose(file) != 0) {
        return fail(error, error_size, "%s: close failed", path);
    }
    {
        uint8_t digest[32];
        size_t i;
        sha256_final(&context, digest);
        for (i = 0; i < sizeof digest; i++) {
            snprintf(hex + i * 2, 3, "%02x", digest[i]);
        }
        hex[64] = '\0';
    }
    return 0;
}

static char *join_path(const char *left, const char *right)
{
    size_t length = strlen(left) + strlen(right) + 2;
    char *path = malloc(length);

    if (path != NULL) {
        snprintf(path, length, "%s/%s", left, right);
    }
    return path;
}

static int parse_inventory(const char *path, const Suite *objects,
                           const char *expected_sha, char *error,
                           size_t error_size)
{
    char *text = NULL;
    size_t size = 0;
    char sha[65];
    char name[4096];
    unsigned long long regions;
    unsigned long long words;
    unsigned long long total_regions = 0;
    unsigned long long total_words = 0;
    char object_names[DIS_OBJECT_COUNT][DIS_OBJECT_PATH_MAX];
    size_t object_count = 0;
    char *line;
    char *save = NULL;
    int result = -1;

    if (hash_file(path, sha, error, error_size) != 0) {
        return -1;
    }
    if (strcmp(sha, expected_sha) != 0) {
        return fail(error, error_size, "%s: sha256 mismatch", path);
    }
    if (read_file(path, &text, &size, error, error_size) != 0) {
        return -1;
    }
    (void)size;
    for (line = strtok_r(text, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        int used = 0;
        size_t index;
        if (sscanf(line, "%64s %4095s regions=%llu words=%llu%n",
                   sha, name, &regions, &words, &used) != 4
                || line[used] != '\0' || !is_hex64(sha)) {
            fail(error, error_size, "%s: bad inventory line: %s", path,
                 line);
            goto done;
        }
        if (strlen(name) >= DIS_OBJECT_PATH_MAX) {
            fail(error, error_size, "%s: object path too long: %s", path,
                 name);
            goto done;
        }
        if (object_count >= DIS_OBJECT_COUNT) {
            fail(error, error_size,
                 "%s: inventory has more than %u object entries", path,
                 DIS_OBJECT_COUNT);
            goto done;
        }
        for (index = 0; index < object_count; index++) {
            if (strcmp(object_names[index], name) == 0) {
                fail(error, error_size, "%s: duplicate object path: %s",
                     path, name);
                goto done;
            }
        }
        snprintf(object_names[object_count], DIS_OBJECT_PATH_MAX, "%s",
                 name);
        object_count++;
        total_regions += regions;
        total_words += words;
    }
    if (object_count != DIS_OBJECT_COUNT) {
        fail(error, error_size,
             "%s: inventory has %zu object entries, expected %u", path,
             object_count, DIS_OBJECT_COUNT);
        goto done;
    }
    if (total_regions != objects->sections || total_words != objects->words) {
        fail(error, error_size,
             "%s: inventory totals regions=%llu words=%llu do not match "
             "objects sections=%" PRIu64 " words=%" PRIu64, path,
             total_regions, total_words, objects->sections,
             objects->words);
        goto done;
    }
    result = 0;
done:
    free(text);
    return result;
}

static int parse_manifest(const char *directory, Suite suites[3],
                          int *suite_count, char *error, size_t error_size)
{
    char *manifest_path = join_path(directory, "MANIFEST");
    char *text = NULL;
    size_t size = 0;
    char *line;
    char *save = NULL;
    int result = -1;
    int seen[EXPECTED_COUNT] = {0};
    int meta[META_COUNT] = {0};
    char inventory_name[128] = "";
    char inventory_sha[65] = "";

    if (manifest_path == NULL) {
        return fail(error, error_size, "out of memory");
    }
    if (read_file(manifest_path, &text, &size, error, error_size) != 0) {
        free(manifest_path);
        return -1;
    }
    (void)size;
    *suite_count = 0;
    for (line = strtok_r(text, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        if (strcmp(line, "schema dis-goldens-v1") == 0) {
            if (meta[META_SCHEMA]++) {
                fail(error, error_size, "%s: duplicate schema line",
                     manifest_path);
                goto done;
            }
            continue;
        }
        if (strcmp(line, "encoding ppcg-1") == 0) {
            if (meta[META_ENCODING]++) {
                fail(error, error_size, "%s: duplicate encoding line",
                     manifest_path);
                goto done;
            }
            continue;
        }
        if (strncmp(line, "oracle-commit ", 14) == 0) {
            const char *value = line + 14;
            if (strcmp(value, DIS_ORACLE_COMMIT) != 0) {
                fail(error, error_size, "%s: unexpected oracle commit",
                     manifest_path);
                goto done;
            }
            if (meta[META_COMMIT]++) {
                fail(error, error_size, "%s: duplicate oracle commit",
                     manifest_path);
                goto done;
            }
            continue;
        }
        if (strncmp(line, "oracle-script ", 14) == 0) {
            char token[128];
            char digest[65];
            int used = 0;
            if (sscanf(line + 14, "%127s %64s%n", token, digest, &used) != 2
                    || line[14 + used] != '\0' || !is_hex64(digest)) {
                fail(error, error_size, "%s: bad oracle hash line: %s",
                     manifest_path, line);
                goto done;
            }
            if (strcmp(token, "tools/export_disasm.py") != 0) {
                fail(error, error_size, "%s: unknown oracle script %s",
                     manifest_path, token);
                goto done;
            }
            if (meta[META_SCRIPT]++) {
                fail(error, error_size, "%s: duplicate oracle script",
                     manifest_path);
                goto done;
            }
            continue;
        }
        if (strncmp(line, "oracle-module ", 14) == 0) {
            char token[128];
            char digest[65];
            int used = 0;
            int which;
            if (sscanf(line + 14, "%127s %64s%n", token, digest, &used) != 2
                    || line[14 + used] != '\0' || !is_hex64(digest)) {
                fail(error, error_size, "%s: bad oracle hash line: %s",
                     manifest_path, line);
                goto done;
            }
            if (strcmp(token, "ppc_as.py") == 0) {
                which = META_MODULE_PPC_AS;
            } else if (strcmp(token, "ibmi_obj.py") == 0) {
                which = META_MODULE_IBMI_OBJ;
            } else {
                fail(error, error_size, "%s: unknown oracle module %s",
                     manifest_path, token);
                goto done;
            }
            if (meta[which]++) {
                fail(error, error_size, "%s: duplicate oracle module %s",
                     manifest_path, token);
                goto done;
            }
            continue;
        }
        if (strncmp(line, "generator-args ", 15) == 0) {
            unsigned seed = 0;
            unsigned long long count = 0;
            int used = 0;
            if (sscanf(line + 15, "seed=%u random-count=%llu%n", &seed,
                       &count, &used) != 2
                    || line[15 + used] != '\0' || seed != 81
                    || count != 1000000ull) {
                fail(error, error_size, "%s: bad generator arguments: %s",
                     manifest_path, line);
                goto done;
            }
            if (meta[META_GENERATOR]++) {
                fail(error, error_size,
                     "%s: duplicate generator arguments", manifest_path);
                goto done;
            }
            continue;
        }
        if (strncmp(line, "objects-inventory ", 18) == 0) {
            char digest[65];
            int used = 0;
            if (sscanf(line + 18, "%127s %64s%n", inventory_name, digest,
                       &used) != 2
                    || line[18 + used] != '\0' || !is_hex64(digest)) {
                fail(error, error_size, "%s: bad inventory line", manifest_path);
                goto done;
            }
            if (strcmp(inventory_name, "objects.sha256") != 0) {
                fail(error, error_size,
                     "%s: unexpected objects inventory %s", manifest_path,
                     inventory_name);
                goto done;
            }
            if (meta[META_INVENTORY]++) {
                fail(error, error_size,
                     "%s: duplicate objects inventory", manifest_path);
                goto done;
            }
            snprintf(inventory_sha, sizeof inventory_sha, "%s", digest);
            continue;
        }
        if (strncmp(line, "suite ", 6) == 0) {
            Suite suite;
            char name[16];
            unsigned kind = 0;
            unsigned long long sections = 0;
            unsigned long long words = 0;
            unsigned long long raw_size = 0;
            unsigned long long packed_size = 0;
            int used = 0;
            int index;
            int matched = -1;
            memset(&suite, 0, sizeof suite);
            if (sscanf(line + 6,
                       "%15s kind=%u sections=%llu words=%llu "
                       "raw-size=%llu raw-sha256=%64s packed=%127s "
                       "packed-size=%llu packed-sha256=%64s%n",
                       name, &kind, &sections, &words, &raw_size,
                       suite.raw_sha, suite.packed, &packed_size,
                       suite.packed_sha, &used) != 9
                    || line[6 + used] != '\0'
                    || !is_hex64(suite.raw_sha)
                    || !is_hex64(suite.packed_sha)
                    || strchr(suite.packed, '/') != NULL
                    || *suite_count >= 3) {
                fail(error, error_size, "%s: bad suite line: %s",
                     manifest_path, line);
                goto done;
            }
            for (index = 0; index < (int)EXPECTED_COUNT; index++) {
                if (strcmp(name, EXPECTED[index].name) == 0) {
                    matched = index;
                    break;
                }
            }
            if (matched < 0 || seen[matched]) {
                fail(error, error_size, "%s: unexpected or duplicate suite %s",
                     manifest_path, name);
                goto done;
            }
            if (kind != EXPECTED[matched].kind
                    || sections != EXPECTED[matched].sections
                    || words != EXPECTED[matched].words
                    || raw_size != EXPECTED[matched].raw_size) {
                fail(error, error_size,
                     "%s: suite %s counts kind=%u sections=%llu words=%llu "
                     "raw-size=%llu do not match the pinned inventory",
                     manifest_path, name, kind, sections, words, raw_size);
                goto done;
            }
            snprintf(suite.name, sizeof suite.name, "%s", name);
            suite.kind = kind;
            suite.sections = sections;
            suite.words = words;
            suite.raw_size = raw_size;
            suite.packed_size = packed_size;
            suites[*suite_count] = suite;
            seen[matched] = 1;
            (*suite_count)++;
            continue;
        }
        fail(error, error_size, "%s: unexpected line: %s", manifest_path,
             line);
        goto done;
    }
    if (*suite_count != 3 || !meta[META_INVENTORY] || !meta[META_SCHEMA]
            || !meta[META_ENCODING] || !meta[META_COMMIT]
            || !meta[META_SCRIPT] || !meta[META_MODULE_PPC_AS]
            || !meta[META_MODULE_IBMI_OBJ] || !meta[META_GENERATOR]) {
        fail(error, error_size, "%s: incomplete manifest (%d suites, "
             "inventory=%d, schema=%d, encoding=%d, commit=%d, script=%d, "
             "modules=%d/%d, generator=%d)", manifest_path, *suite_count,
             meta[META_INVENTORY], meta[META_SCHEMA], meta[META_ENCODING],
             meta[META_COMMIT], meta[META_SCRIPT], meta[META_MODULE_PPC_AS],
             meta[META_MODULE_IBMI_OBJ], meta[META_GENERATOR]);
        goto done;
    }
    {
        char *inventory_path = join_path(directory, inventory_name);
        int index;
        int objects_index = -1;
        if (inventory_path == NULL) {
            fail(error, error_size, "out of memory");
            goto done;
        }
        for (index = 0; index < 3; index++) {
            if (strcmp(suites[index].name, "objects") == 0) {
                objects_index = index;
            }
        }
        if (objects_index < 0
                || parse_inventory(inventory_path, &suites[objects_index],
                                   inventory_sha, error, error_size) != 0) {
            free(inventory_path);
            goto done;
        }
        free(inventory_path);
    }
    result = 0;
done:
    free(text);
    free(manifest_path);
    return result;
}

static int take_varint(const unsigned char *data, size_t available,
                       uint64_t *value, size_t *used)
{
    uint64_t result = 0;
    unsigned shift = 0;
    size_t index;

    for (index = 0; index < available && index < 10; index++) {
        unsigned char byte = data[index];
        if (index == 9 && (byte & 0xFEu) != 0) {
            return -1;
        }
        result |= (uint64_t)(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) {
            *value = result;
            *used = index + 1;
            return 1;
        }
        shift += 7;
    }
    return available >= 10 ? -1 : 0;
}

static int parser_error(Parser *parser, const char *fmt, ...)
{
    va_list args;

    parser->failed = 1;
    va_start(args, fmt);
    vsnprintf(parser->error, sizeof parser->error, fmt, args);
    va_end(args);
    return -1;
}

static int buffer_reserve(Parser *parser, size_t extra, char *error,
                          size_t error_size)
{
    size_t need;
    size_t cap;
    unsigned char *grown;

    if (extra > SIZE_MAX - parser->buffer_len) {
        return fail(error, error_size, "input buffer overflow");
    }
    need = parser->buffer_len + extra;
    if (need <= parser->buffer_cap) {
        return 0;
    }
    cap = parser->buffer_cap ? parser->buffer_cap : 65536;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    grown = realloc(parser->buffer, cap);
    if (grown == NULL) {
        return fail(error, error_size, "out of memory");
    }
    parser->buffer = grown;
    parser->buffer_cap = cap;
    return 0;
}

static int raw_write(Parser *parser, const void *data, size_t size,
                     char *error, size_t error_size)
{
    sha256_update(&parser->raw, data, size);
    parser->raw_size += size;
    if (parser->out != NULL && size != 0
            && fwrite(data, 1, size, parser->out) != size) {
        return fail(error, error_size, "cannot write %s: %s",
                    parser->out_temp ? parser->out_temp : "temporary file",
                    strerror(errno));
    }
    return 0;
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

static void flag_text(unsigned flags, char *buffer, size_t size)
{
    size_t used = 0;

    if ((flags & 1u) && used + 1 < size) buffer[used++] = 'T';
    if ((flags & 2u) && used + 1 < size) buffer[used++] = 'B';
    if ((flags & 4u) && used + 1 < size) buffer[used++] = 'C';
    if ((flags & 8u) && used + 1 < size) buffer[used++] = 'L';
    if ((flags & 16u) && used + 1 < size) buffer[used++] = 'R';
    if ((flags & 32u) && used + 1 < size) buffer[used++] = 'N';
    if ((flags & 64u) && used + 1 < size) buffer[used++] = 'H';
    if (used == 0 && used + 1 < size) buffer[used++] = '-';
    buffer[used] = '\0';
}

static void print_mismatch(Parser *parser, uint32_t index, uint64_t addr,
                           uint32_t word, const char *field,
                           const char *expected, const char *actual)
{
    if (parser->printed >= DIS_PRINT_LIMIT) {
        return;
    }
    parser->printed++;
    printf("MISMATCH %s %s[%u] addr=0x%08" PRIx64 " word=0x%08" PRIx32
           " field=%s\n  expected: %s\n  actual:   %s\n",
           parser->suite_name, parser->section_name, index, addr, word,
           field, expected, actual);
}

static unsigned compare_expected(Parser *parser, const ExpectedEntry *entry,
                                 uint32_t index, uint64_t addr,
                                 const PpcInsn *insn)
{
    unsigned got_flags = insn_flags(insn);
    unsigned expected_flags = entry->flags & 127u;
    char before[24];
    char after[24];
    char text[64];
    unsigned errors = 0;

    if (insn->addr != addr) {
        snprintf(text, sizeof text, "0x%08" PRIx64, insn->addr);
        print_mismatch(parser, index, addr, entry->word, "addr",
                       "the section address", text);
        errors++;
    }
    if (insn->word != entry->decoded_word) {
        snprintf(before, sizeof before, "0x%08" PRIx32, entry->decoded_word);
        snprintf(after, sizeof after, "0x%08" PRIx32, insn->word);
        print_mismatch(parser, index, addr, entry->word, "word", before,
                       after);
        errors++;
    }
    if (strcmp(insn->mnemonic, entry->mnemonic) != 0) {
        print_mismatch(parser, index, addr, entry->word, "mnemonic",
                       entry->mnemonic, insn->mnemonic);
        errors++;
    }
    if (strcmp(insn->text, entry->text) != 0) {
        print_mismatch(parser, index, addr, entry->word, "text",
                       entry->text, insn->text);
        errors++;
    }
    if (insn->op != entry->op) {
        snprintf(before, sizeof before, "%u", entry->op);
        snprintf(after, sizeof after, "%u", insn->op);
        print_mismatch(parser, index, addr, entry->word, "op", before,
                       after);
        errors++;
    }
    if (insn->reads != entry->reads) {
        snprintf(before, sizeof before, "0x%08" PRIx32, entry->reads);
        snprintf(after, sizeof after, "0x%08" PRIx32, insn->reads);
        print_mismatch(parser, index, addr, entry->word, "reads", before,
                       after);
        errors++;
    }
    if (insn->writes != entry->writes) {
        snprintf(before, sizeof before, "0x%08" PRIx32, entry->writes);
        snprintf(after, sizeof after, "0x%08" PRIx32, insn->writes);
        print_mismatch(parser, index, addr, entry->word, "writes", before,
                       after);
        errors++;
    }
    if (insn->has_target != ((expected_flags & 1u) != 0)) {
        print_mismatch(parser, index, addr, entry->word, "has_target",
                       (expected_flags & 1u) ? "true" : "false",
                       insn->has_target ? "true" : "false");
        errors++;
    }
    if (insn->target != entry->target) {
        snprintf(before, sizeof before, "0x%016" PRIx64, entry->target);
        snprintf(after, sizeof after, "0x%016" PRIx64, insn->target);
        print_mismatch(parser, index, addr, entry->word, "target", before,
                       after);
        errors++;
    }
    if (insn->target_negative != ((expected_flags & 32u) != 0)) {
        print_mismatch(parser, index, addr, entry->word, "target_sign",
                       (expected_flags & 32u) ? "negative" : "positive",
                       insn->target_negative ? "negative" : "positive");
        errors++;
    }
    if (insn->target_high != ((expected_flags & 64u) != 0)) {
        print_mismatch(parser, index, addr, entry->word, "target_high",
                       (expected_flags & 64u) ? "high" : "low",
                       insn->target_high ? "high" : "low");
        errors++;
    }
    if (got_flags != expected_flags) {
        flag_text(expected_flags, before, sizeof before);
        flag_text(got_flags, after, sizeof after);
        print_mismatch(parser, index, addr, entry->word, "flags", before,
                       after);
        errors++;
    }
    return errors;
}

static int flush_batch(Parser *parser, char *error, size_t error_size)
{
    unsigned char raw[DIS_BATCH * 4];
    PpcInsn insns[DIS_BATCH];
    uint32_t index;
    size_t decoded;

    if (parser->batch_count == 0) {
        return 0;
    }
    for (index = 0; index < parser->batch_count; index++) {
        put32(raw + index * 4, parser->batch[index].word);
    }
    decoded = ppc_disassemble(raw, (size_t)parser->batch_count * 4,
                              parser->section_base
                                  + (uint64_t)parser->batch_start * 4,
                              insns, parser->batch_count);
    if (decoded != parser->batch_count) {
        parser->mismatches++;
        if (parser->printed < DIS_PRINT_LIMIT) {
            parser->printed++;
            printf("MISMATCH %s %s[%" PRIu64 "]: ppc_disassemble returned "
                   "%zu of %u\n", parser->suite_name,
                   parser->section_name,
                   (uint64_t)parser->batch_start, decoded,
                   parser->batch_count);
        }
        return fail(error, error_size,
                    "%s: ppc_disassemble returned %zu of %u words",
                    parser->suite_name, decoded, parser->batch_count);
    }
    for (index = 0; index < parser->batch_count; index++) {
        ExpectedEntry *entry = &parser->batch[index];
        uint32_t at = parser->batch_start + index;
        uint64_t addr = parser->section_base + (uint64_t)at * 4u;
        parser->mismatches += compare_expected(parser, entry, at, addr,
                                               &insns[index]);
    }
    parser->batch_count = 0;
    return 0;
}

static int append_batch(Parser *parser, const ExpectedEntry *entry,
                        char *error, size_t error_size)
{
    if (parser->batch_count == DIS_BATCH
            && flush_batch(parser, error, error_size) != 0) {
        return -1;
    }
    if (parser->batch_count == 0) {
        parser->batch_start = parser->entry_index;
    }
    parser->batch[parser->batch_count++] = *entry;
    return 0;
}

static int feed(Parser *parser, const unsigned char *data, size_t size,
                int eof, char *error, size_t error_size)
{
    size_t available;
    const unsigned char *bytes;

    if (size != 0) {
        if (buffer_reserve(parser, size, error, error_size) != 0) {
            return -1;
        }
        memcpy(parser->buffer + parser->buffer_len, data, size);
        parser->buffer_len += size;
    }
    for (;;) {
        available = parser->buffer_len - parser->buffer_pos;
        bytes = parser->buffer + parser->buffer_pos;
        switch (parser->phase) {
        case PH_HEADER: {
            unsigned char raw[20];
            if (available < 24) {
                goto incomplete;
            }
            if (memcmp(bytes, DIS_MAGIC, 4) != 0) {
                return parser_error(parser, "bad golden magic");
            }
            parser->version = be32(bytes + 4);
            parser->kind = be32(bytes + 8);
            parser->sections = be32(bytes + 12);
            parser->words = be64(bytes + 16);
            if (parser->version != DIS_VERSION) {
                return parser_error(parser, "unsupported golden version %u",
                                    parser->version);
            }
            if (parser->kind != parser->suite->kind) {
                return parser_error(parser, "golden kind %u does not match "
                                    "manifest kind %u", parser->kind,
                                    parser->suite->kind);
            }
            if (parser->sections != parser->suite->sections
                    || parser->words != parser->suite->words) {
                return parser_error(parser, "golden counts sections=%u "
                                    "words=%" PRIu64 " do not match "
                                    "manifest", parser->sections,
                                    parser->words);
            }
            put32(raw, 3);
            put32(raw + 4, parser->kind);
            put32(raw + 8, parser->sections);
            put64(raw + 12, parser->words);
            if (raw_write(parser, "PPCD", 4, error, error_size) != 0
                    || raw_write(parser, raw, sizeof raw, error,
                                 error_size) != 0) {
                return -1;
            }
            parser->buffer_pos += 24;
            parser->phase = PH_MNEMONIC_COUNT;
            break;
        }
        case PH_MNEMONIC_COUNT: {
            uint64_t count;
            size_t used;
            int status = take_varint(bytes, available, &count, &used);
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0 || count > 100000) {
                return parser_error(parser, "bad mnemonic count");
            }
            parser->mnemonics = calloc((size_t)count, sizeof(char *));
            if (parser->mnemonics == NULL && count != 0) {
                return parser_error(parser, "out of memory");
            }
            parser->mnemonic_count = (size_t)count;
            parser->mnemonic_index = 0;
            parser->buffer_pos += used;
            parser->phase = PH_MNEMONIC;
            break;
        }
        case PH_MNEMONIC: {
            uint64_t length;
            size_t used;
            int status;
            if (parser->mnemonic_index == parser->mnemonic_count) {
                parser->phase = PH_SECTION_HEADER;
                break;
            }
            status = take_varint(bytes, available, &length, &used);
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0 || length >= DIS_MNEMONIC_MAX) {
                return parser_error(parser, "bad mnemonic length");
            }
            if (available - used < length) {
                goto incomplete;
            }
            parser->mnemonics[parser->mnemonic_index] =
                malloc((size_t)length + 1);
            if (parser->mnemonics[parser->mnemonic_index] == NULL) {
                return parser_error(parser, "out of memory");
            }
            memcpy(parser->mnemonics[parser->mnemonic_index], bytes + used,
                   (size_t)length);
            parser->mnemonics[parser->mnemonic_index][length] = '\0';
            parser->mnemonic_index++;
            parser->buffer_pos += used + (size_t)length;
            break;
        }
        case PH_SECTION_HEADER: {
            uint64_t length;
            size_t used;
            int status;
            if (parser->section_index == parser->sections) {
                parser->phase = PH_DONE;
                break;
            }
            status = take_varint(bytes, available, &length, &used);
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0 || length > 0xFFFFu
                    || available - used < length + 8u) {
                if (status < 0 || length > 0xFFFFu) {
                    return parser_error(parser, "bad section name length");
                }
                goto incomplete;
            }
            free(parser->section_name);
            parser->section_name = malloc((size_t)length + 1);
            if (parser->section_name == NULL) {
                return parser_error(parser, "out of memory");
            }
            memcpy(parser->section_name, bytes + used, (size_t)length);
            parser->section_name[length] = '\0';
            parser->section_base = be64(bytes + used + (size_t)length);
            parser->buffer_pos += used + (size_t)length + 8u;
            parser->phase = PH_SECTION_COUNT;
            break;
        }
        case PH_SECTION_COUNT: {
            uint64_t count;
            size_t used;
            int status = take_varint(bytes, available, &count, &used);
            unsigned char name_length_bytes[2];
            unsigned char meta[12];
            size_t name_length;
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0 || count > DIS_MAX_WORDS
                    || count > 0xFFFFFFFFu
                    || parser->section_index >= DIS_MAX_SECTIONS) {
                return parser_error(parser, "bad section word count");
            }
            if (count > 1
                    && parser->section_base
                       > UINT64_MAX - (count - 1) * 4u) {
                return parser_error(parser, "section address range wraps");
            }
            name_length = strlen(parser->section_name);
            if (name_length > 0xFFFFu) {
                return parser_error(parser, "bad section name length");
            }
            put16(name_length_bytes, (uint32_t)name_length);
            put64(meta, parser->section_base);
            put32(meta + 8, (uint32_t)count);
            if (raw_write(parser, name_length_bytes,
                          sizeof name_length_bytes, error, error_size) != 0
                    || raw_write(parser, parser->section_name, name_length,
                                 error, error_size) != 0
                    || raw_write(parser, meta, sizeof meta, error,
                                 error_size) != 0) {
                return -1;
            }
            parser->section_count = (uint32_t)count;
            parser->entry_index = 0;
            parser->batch_count = 0;
            parser->buffer_pos += used;
            parser->phase = PH_ENTRIES;
            break;
        }
        case PH_ENTRIES: {
            ExpectedEntry entry;
            uint64_t value;
            size_t used;
            size_t cursor = 0;
            uint64_t mnemonic_value;
            uint64_t target;
            size_t mnemonic_length;
            size_t text_length;
            size_t suffix_length = 0;
            const unsigned char *suffix = NULL;
            unsigned char tag;
            unsigned char raw[28];
            uint64_t addr;
            PpcInsn insn;
            int status;
            if (parser->entry_index == parser->section_count) {
                if (flush_batch(parser, error, error_size) != 0) {
                    return -1;
                }
                free(parser->section_name);
                parser->section_name = NULL;
                parser->section_index++;
                parser->phase = PH_SECTION_HEADER;
                break;
            }
            if (available < 4) {
                goto incomplete;
            }
            entry.word = be32(bytes);
            entry.decoded_word = entry.word;
            cursor = 4;
            status = take_varint(bytes + cursor, available - cursor, &value,
                                 &used);
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0 || value > UINT32_MAX) {
                return parser_error(parser, "bad reads mask");
            }
            entry.reads = (uint32_t)value;
            cursor += used;
            status = take_varint(bytes + cursor, available - cursor, &value,
                                 &used);
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0 || value > UINT32_MAX) {
                return parser_error(parser, "bad writes mask");
            }
            entry.writes = (uint32_t)value;
            cursor += used;
            status = take_varint(bytes + cursor, available - cursor, &target,
                                 &used);
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0) {
                return parser_error(parser, "bad target");
            }
            entry.target = target;
            cursor += used;
            if (available - cursor < 2) {
                goto incomplete;
            }
            entry.flags = bytes[cursor];
            entry.op = bytes[cursor + 1];
            cursor += 2;
            if ((entry.flags & 0x80u) != 0 || entry.op > 63u) {
                return parser_error(parser, "bad flags/opcode");
            }
            status = take_varint(bytes + cursor, available - cursor,
                                 &mnemonic_value, &used);
            if (status == 0) {
                goto incomplete;
            }
            if (status < 0 || mnemonic_value >= parser->mnemonic_count) {
                return parser_error(parser, "bad mnemonic index");
            }
            cursor += used;
            if (available - cursor < 1) {
                goto incomplete;
            }
            tag = bytes[cursor++];
            if (tag != 0 && tag != 1 && tag != 2) {
                return parser_error(parser, "bad text tag %u", tag);
            }
            if (tag != 1) {
                status = take_varint(bytes + cursor, available - cursor,
                                     &value, &used);
                if (status == 0) {
                    goto incomplete;
                }
                if (status < 0 || value >= DIS_TEXT_MAX) {
                    return parser_error(parser, "bad text length");
                }
                suffix_length = (size_t)value;
                cursor += used;
                if (available - cursor < suffix_length) {
                    goto incomplete;
                }
                suffix = bytes + cursor;
                cursor += suffix_length;
            }
            mnemonic_length = strlen(
                parser->mnemonics[(size_t)mnemonic_value]);
            if (mnemonic_length >= DIS_MNEMONIC_MAX) {
                return parser_error(parser, "mnemonic too long");
            }
            if (tag == 1) {
                int written = snprintf(entry.text, sizeof entry.text,
                                       ".long 0x%08" PRIx32, entry.word);
                if (written < 0 || (size_t)written >= sizeof entry.text) {
                    return parser_error(parser, "unknown text overflow");
                }
                text_length = (size_t)written;
            } else if (tag == 2) {
                if (mnemonic_length + suffix_length >= DIS_TEXT_MAX) {
                    return parser_error(parser, "text too long");
                }
                memcpy(entry.text, parser->mnemonics[(size_t)mnemonic_value],
                       mnemonic_length);
                memcpy(entry.text + mnemonic_length, suffix, suffix_length);
                text_length = mnemonic_length + suffix_length;
                entry.text[text_length] = '\0';
            } else {
                text_length = suffix_length;
                memcpy(entry.text, suffix, text_length);
                entry.text[text_length] = '\0';
            }
            if (mnemonic_length >= DIS_MNEMONIC_MAX
                    || text_length >= DIS_TEXT_MAX) {
                return parser_error(parser, "entry text too long");
            }
            snprintf(entry.mnemonic, sizeof entry.mnemonic, "%s",
                     parser->mnemonics[(size_t)mnemonic_value]);
            put32(raw, entry.word);
            put32(raw + 4, entry.reads);
            put32(raw + 8, entry.writes);
            put64(raw + 12, entry.target);
            put32(raw + 20, entry.flags);
            raw[24] = entry.op;
            raw[25] = (unsigned char)mnemonic_length;
            put16(raw + 26, (uint32_t)text_length);
            if (raw_write(parser, raw, sizeof raw, error, error_size) != 0
                    || raw_write(parser, entry.mnemonic, mnemonic_length,
                                 error, error_size) != 0
                    || raw_write(parser, entry.text, text_length, error,
                                 error_size) != 0) {
                return -1;
            }
            addr = parser->section_base
                 + (uint64_t)parser->entry_index * 4u;
            ppc_decode(addr, entry.word, &insn);
            parser->mismatches += compare_expected(
                parser, &entry, parser->entry_index, addr, &insn);
            if (append_batch(parser, &entry, error, error_size) != 0) {
                return -1;
            }
            parser->entry_index++;
            parser->words_seen++;
            parser->buffer_pos += cursor;
            break;
        }
        case PH_DONE:
            if (available != 0) {
                return parser_error(parser, "trailing bytes after the last "
                                    "section (%zu)", available);
            }
            return 0;
        }
        continue;
incomplete:
        if (eof) {
            return parser_error(parser, "truncated %s stream at byte %zu",
                                parser->suite_name, parser->raw_size);
        }
        return 1;
    }
}

static int finish_suite(Parser *parser, char *error, size_t error_size)
{
    if (parser->failed) {
        return -1;
    }
    if (parser->phase != PH_DONE) {
        return fail(error, error_size, "%s: stream ended before all sections",
                    parser->suite_name);
    }
    if (parser->mismatches != 0) {
        return fail(error, error_size, "%s: %" PRIu64 " mismatch(es)",
                    parser->suite_name, parser->mismatches);
    }
    {
        uint8_t digest[32];
        char hex[65];
        size_t index;
        sha256_final(&parser->raw, digest);
        for (index = 0; index < sizeof digest; index++) {
            snprintf(hex + index * 2, 3, "%02x", digest[index]);
        }
        hex[64] = '\0';
        if (parser->raw_size != parser->suite->raw_size) {
            return fail(error, error_size,
                        "%s: raw size mismatch: got %" PRIu64
                        " expected %" PRIu64, parser->suite_name,
                        parser->raw_size, parser->suite->raw_size);
        }
        if (strcmp(hex, parser->suite->raw_sha) != 0) {
            return fail(error, error_size,
                        "%s: raw sha256 mismatch: got %s expected %s",
                        parser->suite_name, hex, parser->suite->raw_sha);
        }
        if (parser->words_seen != parser->suite->words) {
            return fail(error, error_size,
                        "%s: word count mismatch: got %" PRIu64
                        " expected %" PRIu64, parser->suite_name,
                        parser->words_seen, parser->suite->words);
        }
    }
    return 0;
}

static void parser_free(Parser *parser)
{
    size_t index;

    if (parser->out != NULL) {
        fclose(parser->out);
        parser->out = NULL;
    }
    if (parser->out_temp != NULL) {
        (void)unlink(parser->out_temp);
    }
    free(parser->out_temp);
    free(parser->section_name);
    for (index = 0; index < parser->mnemonic_count; index++) {
        free(parser->mnemonics[index]);
    }
    free(parser->mnemonics);
    free(parser->buffer);
    memset(parser, 0, sizeof *parser);
}

static int begin_materialize(Parser *parser, const char *directory,
                             char *error, size_t error_size)
{
    char template[4096];
    int fd;
    struct stat status;

    if (stat(directory, &status) != 0 || !S_ISDIR(status.st_mode)) {
        return fail(error, error_size, "%s: not a directory", directory);
    }
    if (snprintf(template, sizeof template, "%s/.dis-golden-XXXXXX",
                 directory) >= (int)sizeof template) {
        return fail(error, error_size, "%s: path too long", directory);
    }
    fd = mkstemp(template);
    if (fd < 0) {
        return fail(error, error_size, "%s: cannot create temporary file: %s",
                    directory, strerror(errno));
    }
    parser->out_fd = fd;
    parser->out_temp = strdup(template);
    if (parser->out_temp == NULL) {
        close(fd);
        (void)unlink(template);
        return fail(error, error_size, "out of memory");
    }
    if (fchmod(fd, 0644) != 0) {
        close(fd);
        (void)unlink(template);
        return fail(error, error_size, "%s: cannot set mode: %s", template,
                    strerror(errno));
    }
    parser->out = fdopen(fd, "wb");
    if (parser->out == NULL) {
        close(fd);
        (void)unlink(template);
        return fail(error, error_size, "%s: cannot open stream: %s", template,
                    strerror(errno));
    }
    parser->out_target = NULL;
    return 0;
}

static int commit_materialize(Parser *parser, const char *target,
                              char *error, size_t error_size)
{
    int fd;

    if (parser->out == NULL || parser->out_temp == NULL) {
        return fail(error, error_size, "materialize was not initialized");
    }
    if (fflush(parser->out) != 0 || ferror(parser->out)) {
        return fail(error, error_size, "%s: write failed: %s",
                    parser->out_temp, strerror(errno));
    }
    fd = fileno(parser->out);
    if (fsync(fd) != 0) {
        return fail(error, error_size, "%s: fsync failed: %s",
                    parser->out_temp, strerror(errno));
    }
    if (fclose(parser->out) != 0) {
        parser->out = NULL;
        return fail(error, error_size, "%s: close failed: %s",
                    parser->out_temp, strerror(errno));
    }
    parser->out = NULL;
    if (rename(parser->out_temp, target) != 0) {
        return fail(error, error_size, "%s: rename to %s failed: %s",
                    parser->out_temp, target, strerror(errno));
    }
    free(parser->out_temp);
    parser->out_temp = NULL;
    parser->out_target = target;
    return 0;
}

static int sink(void *context, const unsigned char *data, size_t size,
                char *error, size_t error_size);

static int run_suite_real(const char *directory, const Suite *suite,
                          const char *materialize_dir, double timeout,
                          char *error, size_t error_size)
{
    Parser parser;
    PpcGzChildOptions options;
    PpcGzChildStats stats;
    char *packed_path = join_path(directory, suite->packed);
    char hex[65];
    struct stat status;
    char *target_path = NULL;
    int result = -1;

    memset(&parser, 0, sizeof parser);
    parser.suite = suite;
    parser.suite_name = suite->name;
    sha256_init(&parser.raw);
    if (packed_path == NULL) {
        return fail(error, error_size, "out of memory");
    }
    if (stat(packed_path, &status) != 0 || !S_ISREG(status.st_mode)) {
        fail(error, error_size, "%s: missing packed golden", packed_path);
        goto done;
    }
    if ((uint64_t)status.st_size != suite->packed_size) {
        fail(error, error_size,
             "%s: packed size mismatch: got %lld expected %" PRIu64,
             packed_path, (long long)status.st_size, suite->packed_size);
        goto done;
    }
    if (hash_file(packed_path, hex, error, error_size) != 0) {
        goto done;
    }
    if (strcmp(hex, suite->packed_sha) != 0) {
        fail(error, error_size, "%s: packed sha256 mismatch", packed_path);
        goto done;
    }
    if (materialize_dir != NULL) {
        char target[4096];
        if (snprintf(target, sizeof target, "%s/%s.bin", materialize_dir,
                     suite->name) >= (int)sizeof target) {
            fail(error, error_size, "%s: path too long", materialize_dir);
            goto done;
        }
        if (begin_materialize(&parser, materialize_dir, error,
                               error_size) != 0) {
            goto done;
        }
        target_path = strdup(target);
        if (target_path == NULL) {
            fail(error, error_size, "out of memory");
            goto done;
        }
    }
    options.display = packed_path;
    options.timeout_seconds = timeout;
    options.reject_sanitizer = 1;
    memset(&stats, 0, sizeof stats);
    if (ppc_gz_decode_file(packed_path, &options, sink, &parser, &stats,
                           error, error_size) != 0) {
        goto done;
    }
    if (feed(&parser, NULL, 0, 1, error, error_size) != 0) {
        if (parser.error[0] != '\0') {
            snprintf(error, error_size, "%s", parser.error);
        }
        goto done;
    }
    if (finish_suite(&parser, error, error_size) != 0) {
        goto done;
    }
    if (target_path != NULL) {
        if (commit_materialize(&parser, target_path, error,
                               error_size) != 0) {
            goto done;
        }
        printf("dis-golden: %s: published %s\n", suite->name, target_path);
    }
    printf("dis-golden: %s: PASS (%" PRIu64 " sections, %" PRIu64
           " words, %" PRIu64 " mismatches, raw %" PRIu64
           " bytes, packed %" PRIu64 " bytes)\n",
           suite->name, suite->sections, suite->words, parser.mismatches,
           parser.raw_size, suite->packed_size);
    result = 0;
done:
    if (result != 0 && parser.out != NULL) {
        fclose(parser.out);
        parser.out = NULL;
    }
    free(target_path);
    free(packed_path);
    parser_free(&parser);
    if (result != 0 && error[0] == '\0') {
        snprintf(error, error_size, "%s: golden check failed", suite->name);
    }
    return result;
}

static int sink(void *context, const unsigned char *data, size_t size,
                char *error, size_t error_size)
{
    Parser *parser = context;
    if (feed(parser, data, size, 0, error, error_size) < 0) {
        snprintf(error, error_size, "%s", parser->error);
        return -1;
    }
    if (parser->buffer_pos != 0) {
        memmove(parser->buffer, parser->buffer + parser->buffer_pos,
                parser->buffer_len - parser->buffer_pos);
        parser->buffer_len -= parser->buffer_pos;
        parser->buffer_pos = 0;
    }
    return 0;
}

static void usage(void)
{
    fprintf(stderr, "usage: dis_golden [--golden DIR] [--suite all|objects|"
            "vectors|random] [--materialize DIR] [--manifest-only] "
            "[--timeout SECONDS]\n");
}

int main(int argc, char **argv)
{
    const char *directory = "tests/golden/dis";
    const char *selection = "all";
    const char *materialize = NULL;
    double timeout = 0.0;
    int manifest_only = 0;
    Suite suites[3];
    int suite_count = 0;
    int selected = 0;
    int index;
    char error[1024] = "";
    int arg;

    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--golden") == 0 && arg + 1 < argc) {
            directory = argv[++arg];
        } else if (strcmp(argv[arg], "--suite") == 0 && arg + 1 < argc) {
            selection = argv[++arg];
        } else if (strcmp(argv[arg], "--materialize") == 0 && arg + 1 < argc) {
            materialize = argv[++arg];
        } else if (strcmp(argv[arg], "--manifest-only") == 0) {
            manifest_only = 1;
        } else if (strcmp(argv[arg], "--timeout") == 0 && arg + 1 < argc) {
            char *end = NULL;
            timeout = strtod(argv[++arg], &end);
            if (end == argv[arg] || *end != '\0' || timeout <= 0.0) {
                usage();
                return 2;
            }
        } else if (strcmp(argv[arg], "--help") == 0
                || strcmp(argv[arg], "-h") == 0) {
            usage();
            return 0;
        } else {
            usage();
            return 2;
        }
    }
    if (parse_manifest(directory, suites, &suite_count, error,
                       sizeof error) != 0) {
        fprintf(stderr, "dis-golden: %s\n", error);
        return 1;
    }
    if (manifest_only) {
        printf("dis-golden: manifest PASS (%d suites)\n", suite_count);
        return 0;
    }
    for (index = 0; index < suite_count; index++) {
        if (strcmp(selection, "all") != 0
                && strcmp(selection, suites[index].name) != 0) {
            continue;
        }
        selected++;
        if (run_suite_real(directory, &suites[index], materialize, timeout,
                           error, sizeof error) != 0) {
            fprintf(stderr, "dis-golden: %s\n", error);
            return 1;
        }
    }
    if (selected == 0) {
        fprintf(stderr, "dis-golden: no suite named %s\n", selection);
        return 1;
    }
    printf("dis-golden: PASS (%d suite%s)\n", selected,
           selected == 1 ? "" : "s");
    return 0;
}
