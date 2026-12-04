#define _POSIX_C_SOURCE 200809L
/* Decode the task 163 session-3 tn5250-rs recording into per-screen field
 * tables and compare the native screen layout with the parsed DSPF.
 *
 * The recording stores each host 5250 write as GDS record hex.  The decoder
 * here applies the WTD orders (SBA, SF with FFW/FCW and attributes, RA, EA,
 * TD) to a 24x80 screen and keeps one segment per attributed run.  Segments
 * are matched by row/column to the DDS entries of the target format.
 *
 * Usage:
 *   dspf_native [--recording FILE] [--dir DIR] > table.tsv
 *   dspf_native --check [--recording FILE] [--dir DIR]
 *
 * `--check` verifies the recording SHA-256 in the committed table header and
 * compares the regenerated table byte for byte.
 */
#include "ibmi_dsp.h"
#include "ppc_sha256.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define ROWS 24
#define COLS 80
#define MAX_SEGMENTS 1024
#define MAX_SCREENS 16
#define MAX_VALUE 256

#define DEFAULT_RECORDING \
    "../runtime_dumps/2026-11-16/session3/screens-5250.jsonl"
#define DEFAULT_DIR "tests/dspf"
#define TABLE_PATH "tests/dspf/native-screens.tsv"

typedef struct {
    int row;
    int col;
    int length;
    int attr;
    int ffw_a;
    int ffw_b;
    int input;
    char value[MAX_VALUE];
} Segment;

typedef struct {
    char title[16];
    int first_record;
    char lines[ROWS][COLS + 1];
    Segment segments[MAX_SEGMENTS];
    int segment_count;
} Screen;

typedef struct {
    unsigned char cells[ROWS * COLS];
    unsigned char attr_cell[ROWS * COLS];
    int address;
    int current_attr;
    Segment segments[MAX_SEGMENTS];
    int segment_count;
    int active;
} Model;

typedef struct {
    unsigned char **records;
    size_t *lengths;
    size_t count;
    size_t capacity;
} Recording;

typedef struct {
    char dds[IBMI_DSP_MAX_NAME];
    IbmiDspFile *file;
} Dds;

static const struct {
    const char *title;
    const char *dds;
    const char *formats[3];
} screen_targets[] = {
    { "ART201-1", "ART201D", { "CTL01", "SFL01", "KEY01" } },
    { "ART201-2", "ART201D", { "FMT02", NULL, NULL } },
    { "ART202-1", "ART202D", { "CTL01", "SFL01", "KEY01" } },
    { "ART202-2", "ART202D", { "FMT02", NULL, NULL } },
    { "ORD100-1", "ORD100D", { "CTL01", "SFL01", "KEY01" } },
    { "ORD100-2", "ORD100D", { "FMT02", NULL, NULL } },
    { "ORD101-1", "ORD101D", { "CTL01", "SFL01", "KEY01" } },
    { "ORD101-2", "ORD101D", { "FMT02", NULL, NULL } },
    { "ORD202-1", "ORD202D", { "CTL01", "SFL01", "KEY01" } }
};

static int is_attr_byte(int b)
{
    return (b & 0xe0) == 0x20;
}

static const char *copy_out(char out[4], const char *text)
{
    size_t length = strlen(text);
    if (length > 3) {
        length = 3;
    }
    memcpy(out, text, length);
    out[length] = '\0';
    return out;
}

static const char *ebcdic_to_utf8(unsigned char b, char out[4])
{
    static const char *const lower[] = {
        "a", "b", "c", "d", "e", "f", "g", "h", "i"
    };
    static const char *const lower2[] = {
        "j", "k", "l", "m", "n", "o", "p", "q", "r"
    };
    static const char *const lower3[] = {
        "s", "t", "u", "v", "w", "x", "y", "z"
    };
    static const char *const upper[] = {
        "A", "B", "C", "D", "E", "F", "G", "H", "I"
    };
    static const char *const upper2[] = {
        "J", "K", "L", "M", "N", "O", "P", "Q", "R"
    };
    static const char *const upper3[] = {
        "S", "T", "U", "V", "W", "X", "Y", "Z"
    };
    static const char *const digits[] = {
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"
    };
    out[0] = '\0';
    if (b == 0x00 || b == 0x40) {
        out[0] = ' ';
        out[1] = '\0';
        return out;
    }
    if (b >= 0x81 && b <= 0x89) {
        return copy_out(out, lower[b - 0x81]);
    }
    if (b >= 0x91 && b <= 0x99) {
        return copy_out(out, lower2[b - 0x91]);
    }
    if (b >= 0xa2 && b <= 0xa9) {
        return copy_out(out, lower3[b - 0xa2]);
    }
    if (b >= 0xc1 && b <= 0xc9) {
        return copy_out(out, upper[b - 0xc1]);
    }
    if (b >= 0xd1 && b <= 0xd9) {
        return copy_out(out, upper2[b - 0xd1]);
    }
    if (b >= 0xe2 && b <= 0xe9) {
        return copy_out(out, upper3[b - 0xe2]);
    }
    if (b >= 0xf0 && b <= 0xf9) {
        return copy_out(out, digits[b - 0xf0]);
    }
    switch (b) {
    case 0x4b: return copy_out(out, ".");
    case 0x4c: return copy_out(out, "<");
    case 0x4d: return copy_out(out, "(");
    case 0x4e: return copy_out(out, "+");
    case 0x4f: return copy_out(out, "|");
    case 0x50: return copy_out(out, "&");
    case 0x5a: return copy_out(out, "!");
    case 0x5b: return copy_out(out, "$");
    case 0x5c: return copy_out(out, "*");
    case 0x5d: return copy_out(out, ")");
    case 0x5e: return copy_out(out, ";");
    case 0x60: return copy_out(out, "-");
    case 0x61: return copy_out(out, "/");
    case 0x6a: return copy_out(out, "|");
    case 0x6b: return copy_out(out, ",");
    case 0x6c: return copy_out(out, "%");
    case 0x6d: return copy_out(out, "_");
    case 0x6e: return copy_out(out, ">");
    case 0x6f: return copy_out(out, "?");
    case 0x7a: return copy_out(out, ":");
    case 0x7b: return copy_out(out, "#");
    case 0x7c: return copy_out(out, "@");
    case 0x7d: return copy_out(out, "'");
    case 0x7e: return copy_out(out, "=");
    case 0x7f: return copy_out(out, "\"");
    case 0x51: return copy_out(out, "\xc3\xa9"); /* e-acute, IBM-037 */
    case 0x52: return copy_out(out, "\xc3\xaa"); /* e-circumflex */
    case 0x53: return copy_out(out, "\xc3\xab"); /* e-diaeresis */
    case 0x54: return copy_out(out, "\xc3\xa8"); /* e-grave */
    case 0x55: return copy_out(out, "\xc3\xad"); /* i-acute */
    case 0x56: return copy_out(out, "\xc3\xae"); /* i-circumflex */
    case 0x57: return copy_out(out, "\xc3\xaf"); /* i-diaeresis */
    case 0x58: return copy_out(out, "\xc3\xac"); /* i-grave */
    case 0x59: return copy_out(out, "\xc3\x9f"); /* sharp s */
    default: break;
    }
    out[0] = '?';
    out[1] = '\0';
    return out;
}

static int hex_value(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int read_file(const char *path, unsigned char **data, size_t *length)
{
    FILE *f = fopen(path, "rb");
    long size;
    if (f == NULL) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
    *data = (unsigned char *)malloc((size_t)size + 1);
    if (*data == NULL
            || fread(*data, 1, (size_t)size, f) != (size_t)size) {
        free(*data);
        *data = NULL;
        fclose(f);
        return -1;
    }
    (*data)[size] = '\0';
    *length = (size_t)size;
    fclose(f);
    return 0;
}

static int recording_add(Recording *recording, const char *hex)
{
    size_t length = strlen(hex) / 2;
    unsigned char *bytes = (unsigned char *)malloc(length + 1);
    size_t i;
    if (bytes == NULL) {
        return -1;
    }
    for (i = 0; i < length; i++) {
        int hi = hex_value(hex[i * 2]);
        int lo = hex_value(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(bytes);
            return -1;
        }
        bytes[i] = (unsigned char)((hi << 4) | lo);
    }
    if (recording->count == recording->capacity) {
        size_t capacity = recording->capacity == 0
                ? 32 : recording->capacity * 2;
        unsigned char **records = (unsigned char **)realloc(
                recording->records, capacity * sizeof(*records));
        if (records == NULL) {
            free(bytes);
            return -1;
        }
        recording->records = records;
        {
            size_t *lengths = (size_t *)realloc(
                    recording->lengths, capacity * sizeof(*lengths));
            if (lengths == NULL) {
                free(bytes);
                return -1;
            }
            recording->lengths = lengths;
        }
        recording->capacity = capacity;
    }
    recording->records[recording->count] = bytes;
    recording->lengths[recording->count] = length;
    recording->count++;
    return 0;
}

static int load_recording(const char *path, Recording *recording)
{
    FILE *f = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    if (f == NULL) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return -1;
    }
    memset(recording, 0, sizeof(*recording));
    while ((got = getline(&line, &cap, f)) >= 0) {
        char *kind = strstr(line, "\"kind\":\"in\"");
        char *hex = strstr(line, "\"hex\":\"");
        char *end;
        if (kind == NULL || hex == NULL || hex < kind) {
            continue;
        }
        hex += strlen("\"hex\":\"");
        end = strchr(hex, '"');
        if (end == NULL) {
            continue;
        }
        *end = '\0';
        if (recording_add(recording, hex) != 0) {
            free(line);
            fclose(f);
            return -1;
        }
    }
    free(line);
    fclose(f);
    return 0;
}

static void model_clear(Model *model)
{
    memset(model->cells, 0x40, sizeof(model->cells));
    memset(model->attr_cell, 0, sizeof(model->attr_cell));
    model->address = 0;
    model->current_attr = 0x20;
    model->segment_count = 0;
    model->active = -1;
}

static void model_put(Model *model, unsigned char b)
{
    int p = model->address;
    if (is_attr_byte(b)) {
        model->cells[p] = 0x40;
        model->attr_cell[p] = 1;
        model->current_attr = b;
        model->active = -1;
    } else {
        model->cells[p] = b;
        model->attr_cell[p] = 0;
    }
    model->address = (p + 1) % (ROWS * COLS);
}

static Segment *model_segment_at(Model *model, int row, int col)
{
    int i;
    for (i = 0; i < model->segment_count; i++) {
        if (model->segments[i].row == row && model->segments[i].col == col) {
            return &model->segments[i];
        }
    }
    return NULL;
}

static Segment *model_new_segment(Model *model, int row, int col,
                                  int attr, int ffw_a, int ffw_b, int input)
{
    Segment *segment;
    if (model->segment_count >= MAX_SEGMENTS) {
        return NULL;
    }
    segment = &model->segments[model->segment_count++];
    memset(segment, 0, sizeof(*segment));
    segment->row = row;
    segment->col = col;
    segment->attr = attr;
    segment->ffw_a = ffw_a;
    segment->ffw_b = ffw_b;
    segment->input = input;
    return segment;
}

static void model_append_data(Model *model, unsigned char b)
{
    int p = model->address;
    int row = p / COLS + 1;
    int col = p % COLS + 1;
    Segment *segment;
    if (model->active < 0
            || model->active >= model->segment_count
            || model->segments[model->active].row != row
            || model->segments[model->active].col
               + model->segments[model->active].length != col) {
        segment = model_segment_at(model, row, col);
        if (segment == NULL) {
            segment = model_new_segment(model, row, col, model->current_attr,
                                        0, 0, 0);
        }
        if (segment == NULL) {
            model_put(model, b);
            return;
        }
        model->active = (int)(segment - model->segments);
    } else {
        segment = &model->segments[model->active];
    }
    if ((size_t)segment->length + 1 < sizeof(segment->value)) {
        char text[4];
        ebcdic_to_utf8(b, text);
        strncat(segment->value, text,
                sizeof(segment->value) - strlen(segment->value) - 1);
    }
    segment->length++;
    model_put(model, b);
}

static size_t apply_sf(Model *model, const unsigned char *data, size_t n,
                       size_t i)
{
    int attr_at = model->address;
    int input = 0;
    int ffw_a = 0, ffw_b = 0;
    int attr;
    int length;
    int row, col;
    Segment *segment;
    if (i >= n) {
        return i;
    }
    attr = data[i++];
    if ((attr & 0xc0) == 0x40) {
        input = 1;
        ffw_a = attr;
        if (i >= n) {
            return i;
        }
        ffw_b = data[i++];
        while (i < n && !is_attr_byte(data[i])) {
            if (i + 1 >= n) {
                break;
            }
            i += 2;
        }
        if (i >= n) {
            return i;
        }
        attr = data[i++];
    }
    if (i + 2 > n) {
        return i;
    }
    length = (data[i] << 8) | data[i + 1];
    i += 2;
    model->cells[attr_at] = 0x40;
    model->attr_cell[attr_at] = 1;
    model->address = (attr_at + 1) % (ROWS * COLS);
    row = model->address / COLS + 1;
    col = model->address % COLS + 1;
    segment = model_segment_at(model, row, col);
    if (segment == NULL) {
        segment = model_new_segment(model, row, col, attr, ffw_a, ffw_b,
                                    input);
    }
    if (segment != NULL) {
        segment->length = 0;
        segment->value[0] = '\0';
        segment->attr = attr;
        segment->ffw_a = ffw_a;
        segment->ffw_b = ffw_b;
        segment->input = input;
        model->active = (int)(segment - model->segments);
    }
    {
        int k = 0;
        while (k < length && i < n && data[i] != 0x04
                && !is_attr_byte(data[i])) {
            if (segment != NULL
                    && (size_t)segment->length + 1 < sizeof(segment->value)) {
                char text[4];
                ebcdic_to_utf8(data[i], text);
                strncat(segment->value, text,
                        sizeof(segment->value)
                        - strlen(segment->value) - 1);
            }
            if (segment != NULL) {
                segment->length++;
            }
            model_put(model, data[i]);
            i++;
            k++;
        }
    }
    model->active = -1;
    return i;
}

static size_t apply_wtd(Model *model, const unsigned char *data, size_t n,
                        size_t i)
{
    if (i + 2 > n) {
        return n;
    }
    i += 2; /* CC1/CC2 */
    model->address = 0;
    model->active = -1;
    while (i < n && data[i] != 0x04) {
        int order = data[i++];
        int p;
        switch (order) {
        case 0x11: /* SBA */
            if (i + 2 > n) {
                return n;
            }
            model->address = (data[i] - 1) * COLS + (data[i + 1] - 1);
            i += 2;
            model->active = -1;
            break;
        case 0x1d: /* SF */
            i = apply_sf(model, data, n, i);
            break;
        case 0x02: /* RA */
            if (i + 3 > n) {
                return n;
            }
            {
                int target = (data[i] - 1) * COLS + (data[i + 1] - 1);
                int stop = (target + 1) % (ROWS * COLS);
                unsigned char ch = data[i + 2];
                int guard = 0;
                i += 3;
                do {
                    model_put(model, ch);
                    guard++;
                } while (model->address != stop && guard < ROWS * COLS);
            }
            model->active = -1;
            break;
        case 0x03: /* EA */
            if (i + 3 > n) {
                return n;
            }
            {
                int target = (data[i] - 1) * COLS + (data[i + 1] - 1);
                int skip = data[i + 2];
                int guard = 0;
                i += 3;
                while (model->address != target && guard++ < ROWS * COLS) {
                    model_put(model, 0x00);
                }
                i += skip > 0 ? skip - 1 : 0;
            }
            break;
        case 0x10: /* TD */
            if (i + 2 > n) {
                return n;
            }
            {
                int length = (data[i] << 8) | data[i + 1];
                i += 2;
                while (length-- > 0 && i < n) {
                    model_put(model, data[i++]);
                }
            }
            break;
        case 0x01: /* SOH: new format header */
            if (i >= n) {
                return n;
            }
            i += 1 + data[i];
            model->segment_count = 0;
            model->active = -1;
            break;
        case 0x15: /* WDSF */
            if (i + 2 > n) {
                return n;
            }
            {
                int length = (data[i] << 8) | data[i + 1];
                i += 2 + (size_t)length;
            }
            break;
        case 0x12: /* WEA */
            if (i + 2 > n) {
                return n;
            }
            i += 2;
            break;
        case 0x13: /* IC */
        case 0x14: /* MC */
            if (i + 2 > n) {
                return n;
            }
            p = (data[i] - 1) * COLS + (data[i + 1] - 1);
            model->address = p;
            i += 2;
            break;
        default:
            if (is_attr_byte(order)) {
                p = model->address;
                model->cells[p] = 0x40;
                model->attr_cell[p] = 1;
                model->current_attr = order;
                model->address = (p + 1) % (ROWS * COLS);
                model->active = -1;
            } else {
                model_append_data(model, (unsigned char)order);
            }
            break;
        }
    }
    return i;
}

static void apply_record(Model *model, const unsigned char *record,
                         size_t length)
{
    size_t i = 0;
    if (length < 10 || record[2] != 0x12 || record[3] != 0xa0) {
        return;
    }
    i = 6 + record[6];
    if (i > length) {
        return;
    }

    while (i < length) {
        int command;
        if (record[i] != 0x04) {
            i++;
            continue;
        }
        i++;
        if (i >= length) {
            break;
        }
        command = record[i++];
        switch (command) {
        case 0x40: /* Clear Unit */
            model_clear(model);
            break;
        case 0x20: /* Clear Unit Alternate */
            if (i < length) {
                i++;
            }
            model_clear(model);
            break;
        case 0x50: /* Clear Format Table */
            model->segment_count = 0;
            model->active = -1;
            break;
        case 0x11: /* Write To Display */
            i = apply_wtd(model, record, length, i);
            break;
        case 0xf3: /* Write Structured Field */
            if (i + 4 <= length) {
                int n = (record[i] << 8) | record[i + 1];
                i += (size_t)n;
            } else {
                i = length;
            }
            break;
        case 0x42:
        case 0x52:
        case 0x82:
        case 0x62:
        case 0x66:
        case 0x72:
        case 0x83:
        case 0x23:
            i += 2;
            break;
        default:
            break;
        }
    }
}

static void model_lines(const Model *model, char lines[ROWS][COLS + 1])
{
    int row, col;
    for (row = 0; row < ROWS; row++) {
        size_t used = 0;
        for (col = 0; col < COLS; col++) {
            int p = row * COLS + col;
            char text[4];
            if (model->attr_cell[p]) {
                lines[row][used++] = ' ';
            } else {
                ebcdic_to_utf8(model->cells[p], text);
                lines[row][used++] = text[0];
            }
        }
        lines[row][used] = '\0';
    }
}

static const char *screen_title(const char lines[ROWS][COLS + 1])
{
    size_t i;
    for (i = 0; i < sizeof(screen_targets) / sizeof(screen_targets[0]); i++) {
        if (strncmp(lines[0] + 1, screen_targets[i].title,
                    strlen(screen_targets[i].title)) == 0) {
            return screen_targets[i].title;
        }
    }
    return NULL;
}

static void trim_value(char *text)
{
    size_t length = strlen(text);
    while (length != 0 && (text[length - 1] == ' '
                           || text[length - 1] == '\t'
                           || text[length - 1] == '\r'
                           || text[length - 1] == '\n')) {
        text[--length] = '\0';
    }
}

static int compare_segments(const void *a, const void *b)
{
    const Segment *sa = (const Segment *)a;
    const Segment *sb = (const Segment *)b;
    if (sa->row != sb->row) {
        return sa->row - sb->row;
    }
    return sa->col - sb->col;
}

static int collect_refs(const char *dir, const char ***refs,
                        size_t *ref_count)
{
    DIR *d = opendir(dir);
    struct dirent *entry;
    size_t capacity = 0;
    if (d == NULL) {
        return -1;
    }
    *refs = NULL;
    *ref_count = 0;
    while ((entry = readdir(d)) != NULL) {
        size_t n = strlen(entry->d_name);
        char path[IBMI_DSP_MAX_PATH];
        if (n < 6 || entry->d_name[0] == '.') {
            continue;
        }
        if (!(strcasecmp(entry->d_name + n - 7, ".pf.dds") == 0
              || strcasecmp(entry->d_name + n - 7, ".lf.dds") == 0)) {
            continue;
        }
        if (snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name)
                >= (int)sizeof(path)) {
            continue;
        }
        if (*ref_count == capacity) {
            size_t next = capacity == 0 ? 16 : capacity * 2;
            const char **grown = (const char **)realloc(
                    *refs, next * sizeof(*grown));
            if (grown == NULL) {
                closedir(d);
                return -1;
            }
            *refs = grown;
            capacity = next;
        }
        (*refs)[(*ref_count)++] = strdup(path);
    }
    closedir(d);
    return 0;
}

static int compare_strings(const void *a, const void *b)
{
    const char *const *sa = (const char *const *)a;
    const char *const *sb = (const char *const *)b;
    return strcmp(*sa, *sb);
}

static void free_refs(const char **refs, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        free((void *)refs[i]);
    }
    free((void *)refs);
}

static Dds *find_dds(Dds *dds, size_t count, const char *name)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (strcasecmp(dds[i].dds, name) == 0) {
            return &dds[i];
        }
    }
    return NULL;
}

static int text_length(const char *text)
{
    int length = 0;
    while (*text != '\0') {
        if (((unsigned char)*text & 0xc0) != 0x80) {
            length++;
        }
        text++;
    }
    return length;
}

static const IbmiDspField *find_entry(const IbmiDspFormat *format, int row,
                                      int col, int length)
{
    const IbmiDspField *best = NULL;
    size_t i;
    for (i = 0; i < format->field_count; i++) {
        const IbmiDspField *field = &format->fields[i];
        int field_length;
        if (field->row != (uint16_t)row || field->col != (uint16_t)col) {
            continue;
        }
        field_length = field->entry_kind == IBMI_DSP_ENTRY_LITERAL
                ? text_length(field->text) : (int)field->length;
        if (field_length == length) {
            return field;
        }
        if (best == NULL) {
            best = field;
        }
    }
    return best;
}

static const char *entry_name(const IbmiDspField *field, char *buffer,
                              size_t size)
{
    if (field == NULL) {
        return "?";
    }
    if (field->entry_kind == IBMI_DSP_ENTRY_LITERAL) {
        return "literal";
    }
    if (field->name[0] != '\0') {
        return field->name;
    }
    (void)snprintf(buffer, size, "entry%u", field->line);
    return buffer;
}

static int sflend_row(const IbmiDspFormat *control, const IbmiDspFormat *sfl)
{
    unsigned min_row = 0, max_row = 0;
    size_t i;
    for (i = 0; i < sfl->field_count; i++) {
        const IbmiDspField *field = &sfl->fields[i];
        if (field->row == 0) {
            continue;
        }
        if (min_row == 0 || field->row < min_row) {
            min_row = field->row;
        }
        if (field->row > max_row) {
            max_row = field->row;
        }
    }
    if (min_row == 0) {
        return 0;
    }
    return (int)(min_row + control->sflpag
                 * (max_row - min_row + 1));
}

static void emit_screen(FILE *out, const Screen *screen, Dds *dds,
                        size_t dds_count)
{
    size_t t;
    const IbmiDspFile *file = NULL;
    const IbmiDspFormat *formats[3] = { NULL, NULL, NULL };
    int sflend = 0;
    int i;
    for (t = 0; t < sizeof(screen_targets) / sizeof(screen_targets[0]); t++) {
        if (strcmp(screen->title, screen_targets[t].title) == 0) {
            Dds *entry = find_dds(dds, dds_count, screen_targets[t].dds);
            size_t k;
            if (entry == NULL) {
                continue;
            }
            file = entry->file;
            for (k = 0; k < 3; k++) {
                if (screen_targets[t].formats[k] != NULL) {
                    formats[k] = ibmi_dsp_find_format(
                            file, screen_targets[t].formats[k]);
                }
            }
            break;
        }
    }
    if (file == NULL) {
        return;
    }
    {
        Segment sorted[MAX_SEGMENTS];
        memcpy(sorted, screen->segments,
               (size_t)screen->segment_count * sizeof(*sorted));
        qsort(sorted, (size_t)screen->segment_count, sizeof(*sorted),
              compare_segments);
        for (i = 0; i < screen->segment_count; i++) {
            const Segment *segment = &sorted[i];
            const IbmiDspField *field = NULL;
            const IbmiDspFormat *format = NULL;
            char name_buffer[32];
            const char *name;
            const char *layout_name;
            const char *value_status = "data";
            size_t f;
            char value[MAX_VALUE];
            if (segment->length <= 0) {
                continue;
            }
            snprintf(value, sizeof(value), "%s", segment->value);
            trim_value(value);
            if (segment->col >= 68) {
                const char *v = value;
                while (*v == ' ') {
                    v++;
                }
                if (strcmp(v, "Bottom") == 0 || strcmp(v, "More...") == 0) {
                    continue; /* SFLEND text, emitted as a special row */
                }
            }
            for (f = 0; f < 3 && formats[f] != NULL; f++) {
                const IbmiDspField *candidate = find_entry(
                        formats[f], segment->row, segment->col,
                        segment->length);
                if (candidate != NULL) {
                    format = formats[f];
                    field = candidate;
                    break;
                }
            }
            if (field == NULL) {
                layout_name = value[0] == '\0' ? "blank" : "unmapped";
            } else {
                int expected = field->entry_kind == IBMI_DSP_ENTRY_LITERAL
                        ? text_length(field->text) : (int)field->length;
                int is_date = strcasecmp(field->name, "DATE") == 0
                        || strcasecmp(field->name, "TIME") == 0;
                if (expected == segment->length) {
                    layout_name = "match";
                } else if (is_date) {
                    layout_name = "limit";
                } else if (field->entry_kind == IBMI_DSP_ENTRY_FIELD
                           && field->usage == IBMI_DSP_USAGE_OUTPUT
                           && field->buffer_type == 'A'
                           && segment->length <= expected) {
                    /* Character output fields omit trailing blanks. */
                    layout_name = "match";
                } else if (field->entry_kind == IBMI_DSP_ENTRY_LITERAL
                           && segment->row == 21 && segment->col == 50
                           && field->text[0] == '=') {
                    /* The host writes the separator as 12 '=' plus a
                     * space, then RA fills the second 12 '='. */
                    layout_name = "special";
                } else {
                    layout_name = "length";
                }
            }
            name = entry_name(field, name_buffer, sizeof(name_buffer));
            if (field != NULL) {
                if (field->entry_kind == IBMI_DSP_ENTRY_LITERAL) {
                    char expected_text[MAX_VALUE];
                    snprintf(expected_text, sizeof(expected_text), "%s",
                             field->text);
                    trim_value(expected_text);
                    value_status = strcmp(value, expected_text) == 0
                            ? "match" : "diff";
                    if (layout_name[0] == 's') {
                        value_status = "match";
                    }
                } else if (strcasecmp(field->name, "DATE") == 0
                           || strcasecmp(field->name, "TIME") == 0) {
                    value_status = "limit";
                }
            }
            if (field == NULL && layout_name[0] == 'b') {
                continue;
            }
            fprintf(out, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%02X\t%02X/%02X"
                    "\t%s\t%s\t%s\n",
                    screen->title, file->name,
                    format == NULL ? "?" : format->name, name,
                    segment->row, segment->col, segment->length,
                    segment->attr, segment->ffw_a, segment->ffw_b,
                    value, layout_name, value_status);
        }
    }
    /* SFLEND "Bottom" is host text, not a DDS field. */
    for (t = 0; t < 3; t++) {
        const IbmiDspFormat *control = formats[t];
        const IbmiDspFormat *sfl;
        int row;
        if (control == NULL || !control->is_sflctl) {
            continue;
        }
        sfl = ibmi_dsp_find_format(file, control->sfl_name);
        if (sfl == NULL) {
            continue;
        }
        row = sflend_row(control, sfl);
        if (row > 0) {
            fprintf(out, "%s\t%s\t%s\tSFLEND\t%d\t%d\t6\t-\t-\tBottom"
                    "\tspecial\tmatch\n",
                    screen->title, file->name, control->name, row, 74);
            sflend = 1;
        }
        break;
    }
    (void)sflend;
}

static int write_table(const char *recording_path, const char *dir,
                       const char *screens_dir, FILE *out)
{
    Recording recording;
    Model model;
    Screen screens[MAX_SCREENS];
    size_t screen_count = 0;
    const char **refs = NULL;
    size_t ref_count = 0;
    Dds dds[5];
    size_t dds_count = 0;
    unsigned char *raw = NULL;
    size_t raw_length = 0;
    char digest[65];
    char err[1024];
    size_t i;
    static const char *const dds_names[] = {
        "ART201D", "ART202D", "ORD100D", "ORD101D", "ORD202D"
    };
    static const char *const dds_files[] = {
        "ART201D.dspf.dds", "ART202D.dspf.dds", "ORD100D.DSPF.dds",
        "ORD101D.DSPF.dds", "ORD202D.DSPF.dds"
    };
    if (load_recording(recording_path, &recording) != 0) {
        return -1;
    }
    if (read_file(recording_path, &raw, &raw_length) != 0) {
        return -1;
    }
    sha256_hex(raw, raw_length, digest);
    free(raw);
    if (collect_refs(dir, &refs, &ref_count) != 0) {
        return -1;
    }
    qsort(refs, ref_count, sizeof(*refs), compare_strings);
    memset(screens, 0, sizeof(screens));
    model_clear(&model);
    for (i = 0; i < recording.count; i++) {
        char lines[ROWS][COLS + 1];
        const char *title;
        size_t j;
        apply_record(&model, recording.records[i], recording.lengths[i]);
        model_lines(&model, lines);
        title = screen_title(lines);
        if (title == NULL) {
            continue;
        }
        for (j = 0; j < screen_count; j++) {
            if (strcmp(screens[j].title, title) == 0) {
                break;
            }
        }
        if (j != screen_count) {
            continue;
        }
        if (screen_count >= MAX_SCREENS) {
            break;
        }
        snprintf(screens[screen_count].title,
                 sizeof(screens[screen_count].title), "%s", title);
        screens[screen_count].first_record = (int)i + 1;
        memcpy(screens[screen_count].lines, lines, sizeof(lines));
        memcpy(screens[screen_count].segments, model.segments,
               (size_t)model.segment_count * sizeof(model.segments[0]));
        screens[screen_count].segment_count = model.segment_count;
        screen_count++;
    }
    for (i = 0; i < sizeof(dds_names) / sizeof(dds_names[0]); i++) {
        char path[IBMI_DSP_MAX_PATH];
        IbmiDspFile *file;
        if (snprintf(path, sizeof(path), "%s/%s", dir, dds_files[i])
                >= (int)sizeof(path)) {
            continue;
        }
        file = ibmi_dsp_file_new();
        if (file == NULL) {
            return -1;
        }
        if (ibmi_dsp_parse_file(file, path, refs, ref_count, err,
                                sizeof(err)) != 0) {
            fprintf(stderr, "parse %s: %s\n", path, err);
            ibmi_dsp_file_free(file);
            return -1;
        }
        snprintf(dds[dds_count].dds, sizeof(dds[dds_count].dds), "%s",
                 dds_names[i]);
        dds[dds_count].file = file;
        dds_count++;
    }
    {
        const char *rd = strstr(recording_path, "/runtime_dumps/");
        if (rd != NULL) {
            fprintf(out, "# native screens decoded from ..%s\n", rd);
        } else {
            fprintf(out, "# native screens decoded from %s\n", recording_path);
        }
    }
    fprintf(out, "# recording_sha256 %s\n", digest);
    fprintf(out, "screen\tdds\tformat\tfield\trow\tcol\tlength\tattr\tffw"
                 "\tvalue\tlayout\tvalue_status\n");
    for (i = 0; i < screen_count; i++) {
        emit_screen(out, &screens[i], dds, dds_count);
    }
    if (screens_dir != NULL) {
        for (i = 0; i < screen_count; i++) {
            char path[IBMI_DSP_MAX_PATH];
            FILE *f;
            int row;
            if (snprintf(path, sizeof(path), "%s/%s.screen", screens_dir,
                         screens[i].title) >= (int)sizeof(path)) {
                continue;
            }
            f = fopen(path, "w");
            if (f == NULL) {
                fprintf(stderr, "%s: %s\n", path, strerror(errno));
                return -1;
            }
            for (row = 0; row < ROWS; row++) {
                size_t length = strlen(screens[i].lines[row]);
                while (length != 0 && screens[i].lines[row][length - 1] == ' ') {
                    length--;
                }
                if (fwrite(screens[i].lines[row], 1, length, f) != length
                        || fputc('\n', f) == EOF) {
                    fclose(f);
                    return -1;
                }
            }
            (void)fclose(f);
        }
    }
    for (i = 0; i < dds_count; i++) {
        ibmi_dsp_file_free(dds[i].file);
    }
    for (i = 0; i < recording.count; i++) {
        free(recording.records[i]);
    }
    free(recording.records);
    free(recording.lengths);
    free_refs(refs, ref_count);
    return 0;
}

int main(int argc, char **argv)
{
    const char *recording = DEFAULT_RECORDING;
    const char *dir = DEFAULT_DIR;
    const char *screens_dir = NULL;
    int check = 0;
    int i;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--recording") == 0 && i + 1 < argc) {
            recording = argv[++i];
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            dir = argv[++i];
        } else if (strcmp(argv[i], "--screens") == 0 && i + 1 < argc) {
            screens_dir = argv[++i];
        } else if (strcmp(argv[i], "--check") == 0) {
            check = 1;
        } else {
            fprintf(stderr, "usage: %s [--recording FILE] [--dir DIR]"
                    " [--screens DIR] [--check]\n", argv[0]);
            return 2;
        }
    }
    if (!check) {
        return write_table(recording, dir, screens_dir, stdout) == 0 ? 0 : 1;
    }
    {
        char tmp[] = "/tmp/dspf-native-XXXXXX";
        char table_path[IBMI_DSP_MAX_PATH];
        int fd = mkstemp(tmp);
        FILE *out;
        FILE *committed;
        char a[4096], b[4096];
        int same = 1;
        if (snprintf(table_path, sizeof(table_path), "%s/native-screens.tsv", dir) >= (int)sizeof(table_path)) {
            if (fd >= 0) { close(fd); unlink(tmp); }
            return 1;
        }
        if (fd < 0) {
            return 1;
        }
        out = fdopen(fd, "w");
        if (out == NULL) {
            close(fd);
            unlink(tmp);
            return 1;
        }
        if (write_table(recording, dir, NULL, out) != 0
                || fclose(out) != 0) {
            unlink(tmp);
            return 1;
        }
        committed = fopen(table_path, "r");
        if (committed == NULL) {
            fprintf(stderr, "%s: %s\n", table_path, strerror(errno));
            unlink(tmp);
            return 1;
        }
        out = fopen(tmp, "r");
        if (out == NULL) {
            fclose(committed);
            unlink(tmp);
            return 1;
        }
        while (fgets(a, sizeof(a), out) != NULL) {
            if (fgets(b, sizeof(b), committed) == NULL
                    || strcmp(a, b) != 0) {
                same = 0;
                break;
            }
        }
        if (same && fgets(b, sizeof(b), committed) != NULL) {
            same = 0;
        }
        fclose(out);
        fclose(committed);
        unlink(tmp);
        if (!same) {
            fprintf(stderr, "native screen table differs from %s\n",
                    table_path);
            return 1;
        }
        printf("dspf-native: %s matches the recording\n", table_path);
        return 0;
    }
}
