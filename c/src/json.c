#include "ppc_json.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One parsed document owns every node, string and child array it contains.
 *
 * The document is a JsonDoc: an arena header plus the root node.  The root
 * node is inline so json_free(root) can recover the document without a
 * per-node back pointer; accessor results are borrowed pointers into that
 * document and must not be freed or used after json_free(root).  All arena
 * blocks are separate allocations and never move, so node/string pointers
 * stay stable as the document grows.
 */
struct Json {
    JsonType type;
    union {
        bool boolean;
        int64_t number;
        char *string;
        struct {
            Json **items;
            size_t count;
        } array;
        struct {
            char **keys;
            Json **values;
            size_t count;
        } object;
    } u;
};

typedef struct JsonArenaBlock {
    struct JsonArenaBlock *next;
    size_t used;
    size_t capacity;
    unsigned char *base;
} JsonArenaBlock;

typedef struct {
    JsonArenaBlock *head;
    size_t next_capacity;
    size_t reserved;
    size_t used;
    size_t requested;
    size_t blocks;
} JsonArena;

typedef struct {
    JsonArena arena;
    Json root;
} JsonDoc;

_Static_assert(offsetof(JsonDoc, root) % _Alignof(max_align_t) == 0,
               "document root must be maximally aligned");

typedef struct {
    const char *text;
    const char *p;
    const char *end;
    char *err;
    size_t err_size;
    int depth;
    JsonDoc *doc;
    Json *root_slot;
} Parser;

/* A document's decoded DOM is usually several times its JSON text, so the
 * first block is picked from the input length (rounded up to a power of
 * two) instead of a fixed 16 KiB.  That keeps small manifests from wasting
 * a whole block while still letting large documents grow geometrically. */
#define ARENA_MIN_BLOCK ((size_t)4 * 1024)
#define ARENA_FIRST_MAX ((size_t)64 * 1024)
#define ARENA_MAX_BLOCK ((size_t)1024 * 1024)

#ifdef PPC_JSON_TEST_ALLOC
static size_t test_alloc_calls;
static size_t test_alloc_bytes;
static size_t test_alloc_fail_index = SIZE_MAX;

static void *json_alloc(size_t size)
{
    if (test_alloc_calls == test_alloc_fail_index) {
        return NULL;
    }
    test_alloc_calls++;
    test_alloc_bytes += size;
    return malloc(size);
}

void json_test_alloc_reset(void)
{
    test_alloc_calls = 0;
    test_alloc_bytes = 0;
    test_alloc_fail_index = SIZE_MAX;
}

void json_test_fail_at(size_t index)
{
    test_alloc_fail_index = index;
}

size_t json_test_alloc_count(void)
{
    return test_alloc_calls;
}

size_t json_test_alloc_bytes(void)
{
    return test_alloc_bytes;
}

int json_test_doc_stats(const Json *root, JsonTestStats *out)
{
    const JsonDoc *doc;
    if (root == NULL || out == NULL) {
        return -1;
    }
    doc = (const JsonDoc *)((const char *)root - offsetof(JsonDoc, root));
    out->blocks = doc->arena.blocks;
    out->reserved = doc->arena.reserved;
    out->used = doc->arena.used;
    out->requested = doc->arena.requested;
    return 0;
}
#else
#define json_alloc malloc
#endif

static void arena_init(JsonArena *arena, size_t input_length)
{
    size_t next = ARENA_MIN_BLOCK;
    memset(arena, 0, sizeof(*arena));
    while (next < input_length && next < ARENA_FIRST_MAX) {
        next *= 2;
    }
    arena->next_capacity = next;
}

static void doc_free(JsonDoc *doc)
{
    JsonArenaBlock *block;
    if (doc == NULL) {
        return;
    }
    block = doc->arena.head;
    while (block != NULL) {
        JsonArenaBlock *next = block->next;
        free(block);
        block = next;
    }
    free(doc);
}

static void *arena_new_block(JsonArena *arena, size_t aligned, size_t size,
                             size_t alignment)
{
    size_t payload = arena->next_capacity;
    size_t header = sizeof(JsonArenaBlock);
    size_t pad = alignment - 1;
    size_t total;
    unsigned char *raw;
    unsigned char *base;
    JsonArenaBlock *block;

    if (payload < aligned) {
        payload = aligned;
    } else if (payload > ARENA_MAX_BLOCK) {
        payload = ARENA_MAX_BLOCK;
        if (payload < aligned) {
            payload = aligned;
        }
    }
    /* header + pad + payload, with overflow checks. */
    if (header > SIZE_MAX - pad) {
        return NULL;
    }
    if (payload > SIZE_MAX - header - pad) {
        return NULL;
    }
    total = header + pad + payload;
    raw = json_alloc(total);
    if (raw == NULL) {
        return NULL;
    }
    block = (JsonArenaBlock *)raw;
    base = raw + header;
    base = (unsigned char *)(((uintptr_t)base + pad) & ~(uintptr_t)pad);
    block->next = arena->head;
    block->used = 0;
    block->capacity = payload;
    block->base = base;
    arena->head = block;
    arena->reserved += payload;
    arena->blocks++;
    if (payload == arena->next_capacity) {
        if (arena->next_capacity <= ARENA_MAX_BLOCK / 2) {
            arena->next_capacity *= 2;
        } else {
            arena->next_capacity = ARENA_MAX_BLOCK;
        }
    }
    block->used = aligned;
    arena->used += aligned;
    arena->requested += size;
    return base;
}

static void *arena_alloc(JsonArena *arena, size_t size, size_t alignment)
{
    JsonArenaBlock *block;
    size_t aligned;
    size_t mask;

    if (alignment == 0 || (alignment & (alignment - 1)) != 0) {
        return NULL;
    }
    if (size > SIZE_MAX - (alignment - 1)) {
        return NULL;
    }
    aligned = (size + alignment - 1) & ~(size_t)(alignment - 1);
    if (aligned == 0) {
        aligned = alignment;
    }
    mask = alignment - 1;
    block = arena->head;
    if (block != NULL && block->used <= block->capacity) {
        size_t start = block->used;
        if (start <= SIZE_MAX - mask) {
            start = (start + mask) & ~mask;
        }
        if (start <= block->capacity
                && aligned <= block->capacity - start) {
            void *result = block->base + start;
            arena->used += (start - block->used) + aligned;
            block->used = start + aligned;
            arena->requested += size;
            return result;
        }
    }
    return arena_new_block(arena, aligned, size, alignment);
}

static Json *new_value(Parser *parser, JsonType type);
static Json *parse_value(Parser *parser);

static void set_error(Parser *parser, const char *fmt, ...)
{
    va_list args;
    if (parser->err == NULL || parser->err_size == 0 || parser->err[0]) {
        return;
    }
    va_start(args, fmt);
    vsnprintf(parser->err, parser->err_size, fmt, args);
    va_end(args);
}

static void skip_ws(Parser *parser)
{
    while (parser->p < parser->end) {
        char c = *parser->p;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            parser->p++;
        } else {
            break;
        }
    }
}

void json_free(Json *value)
{
    JsonDoc *doc;
    if (value == NULL) {
        return;
    }
    doc = (JsonDoc *)((char *)value - offsetof(JsonDoc, root));
    doc_free(doc);
}

static Json *new_value(Parser *parser, JsonType type)
{
    Json *value;
    if (parser->root_slot != NULL) {
        value = parser->root_slot;
        parser->root_slot = NULL;
    } else {
        value = arena_alloc(&parser->doc->arena, sizeof(*value),
                            _Alignof(max_align_t));
        if (value == NULL) {
            return NULL;
        }
    }
    memset(value, 0, sizeof(*value));
    value->type = type;
    return value;
}

static int hex_digit(char c)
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

static int parse_hex4(Parser *parser, unsigned *out)
{
    unsigned value = 0;
    int i;
    for (i = 0; i < 4; i++) {
        int digit;
        if (parser->p >= parser->end) {
            set_error(parser, "truncated \\u escape");
            return -1;
        }
        digit = hex_digit(*parser->p++);
        if (digit < 0) {
            set_error(parser, "bad \\u escape");
            return -1;
        }
        value = (value << 4) | (unsigned)digit;
    }
    *out = value;
    return 0;
}

/* Scan one string body.  With out == NULL only the decoded length and the
 * validity are computed; otherwise the caller guarantees out has at least
 * length + 1 bytes and the decoded bytes are written.  Both passes take the
 * same path so their errors and end positions cannot diverge. */
static int parse_string_data(Parser *parser, char *out, size_t *out_length)
{
    size_t length = 0;

    if (parser->p >= parser->end || *parser->p != '"') {
        set_error(parser, "expected string");
        return -1;
    }
    parser->p++;
    while (parser->p < parser->end) {
        unsigned char c = (unsigned char)*parser->p++;
        if (c == '"') {
            if (out != NULL) {
                out[length] = '\0';
            }
            *out_length = length;
            return 0;
        }
        if (c < 0x20) {
            set_error(parser, "control byte in string");
            return -1;
        }
        if (c == '\\') {
            if (parser->p >= parser->end) {
                set_error(parser, "truncated escape");
                return -1;
            }
            c = (unsigned char)*parser->p++;
            switch (c) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                unsigned code;
                unsigned char utf[4];
                size_t n;
                if (parse_hex4(parser, &code) != 0) {
                    return -1;
                }
                if (code >= 0xD800 && code <= 0xDBFF
                        && parser->end - parser->p >= 6
                        && parser->p[0] == '\\' && parser->p[1] == 'u') {
                    unsigned low;
                    parser->p += 2;
                    if (parse_hex4(parser, &low) != 0) {
                        return -1;
                    }
                    if (low >= 0xDC00 && low <= 0xDFFF) {
                        code = 0x10000 + ((code - 0xD800) << 10)
                             + (low - 0xDC00);
                    } else {
                        set_error(parser, "bad surrogate pair");
                        return -1;
                    }
                }
                if (code < 0x80) {
                    utf[0] = (unsigned char)code;
                    n = 1;
                } else if (code < 0x800) {
                    utf[0] = (unsigned char)(0xC0 | (code >> 6));
                    utf[1] = (unsigned char)(0x80 | (code & 0x3F));
                    n = 2;
                } else if (code < 0x10000) {
                    utf[0] = (unsigned char)(0xE0 | (code >> 12));
                    utf[1] = (unsigned char)(0x80 | ((code >> 6) & 0x3F));
                    utf[2] = (unsigned char)(0x80 | (code & 0x3F));
                    n = 3;
                } else {
                    utf[0] = (unsigned char)(0xF0 | (code >> 18));
                    utf[1] = (unsigned char)(0x80 | ((code >> 12) & 0x3F));
                    utf[2] = (unsigned char)(0x80 | ((code >> 6) & 0x3F));
                    utf[3] = (unsigned char)(0x80 | (code & 0x3F));
                    n = 4;
                }
                if (out != NULL) {
                    memcpy(out + length, utf, n);
                }
                length += n;
                continue;
            }
            default:
                set_error(parser, "bad escape");
                return -1;
            }
        }
        if (out != NULL) {
            out[length] = (char)c;
        }
        length++;
    }
    set_error(parser, "unterminated string");
    return -1;
}

static char *parse_string_raw(Parser *parser)
{
    const char *start = parser->p;
    size_t length = 0;
    char *out;

    if (parse_string_data(parser, NULL, &length) != 0) {
        return NULL;
    }
    if (length == SIZE_MAX) {
        set_error(parser, "out of memory");
        return NULL;
    }
    out = arena_alloc(&parser->doc->arena, length + 1, 1);
    if (out == NULL) {
        set_error(parser, "out of memory");
        return NULL;
    }
    parser->p = start;
    if (parse_string_data(parser, out, &length) != 0) {
        return NULL;
    }
    return out;
}

static Json *parse_number(Parser *parser)
{
    uint64_t magnitude = 0;
    int negative = 0;
    int digits = 0;
    Json *value;

    if (parser->p < parser->end && *parser->p == '-') {
        negative = 1;
        parser->p++;
    }
    while (parser->p < parser->end && *parser->p >= '0'
            && *parser->p <= '9') {
        unsigned digit = (unsigned)(*parser->p - '0');
        if (magnitude > (UINT64_MAX - digit) / 10) {
            set_error(parser, "number is too large");
            return NULL;
        }
        magnitude = magnitude * 10 + digit;
        parser->p++;
        digits++;
    }
    if (digits == 0) {
        set_error(parser, "expected number");
        return NULL;
    }
    if (parser->p < parser->end && (*parser->p == '.' || *parser->p == 'e'
                                    || *parser->p == 'E')) {
        set_error(parser, "non-integer number");
        return NULL;
    }
    if (negative) {
        if (magnitude > (uint64_t)INT64_MAX + 1) {
            set_error(parser, "number out of range");
            return NULL;
        }
        value = new_value(parser, JSON_NUMBER);
        if (value != NULL) {
            value->u.number = (magnitude == (uint64_t)INT64_MAX + 1)
                ? INT64_MIN : -(int64_t)magnitude;
        }
    } else {
        if (magnitude > (uint64_t)INT64_MAX) {
            set_error(parser, "number out of range");
            return NULL;
        }
        value = new_value(parser, JSON_NUMBER);
        if (value != NULL) {
            value->u.number = (int64_t)magnitude;
        }
    }
    if (value == NULL) {
        set_error(parser, "out of memory");
    }
    return value;
}

static int match_literal(Parser *parser, const char *literal)
{
    size_t length = strlen(literal);
    if ((size_t)(parser->end - parser->p) < length
            || memcmp(parser->p, literal, length) != 0) {
        return 0;
    }
    parser->p += length;
    return 1;
}

/* Child arrays grow geometrically in the arena.  Old arrays stay allocated
 * (the bump allocator cannot reclaim them), so the bound is one final
 * capacity of waste per array/object; the caller reports reserved/used. */
static Json *parse_array(Parser *parser)
{
    Json *array = new_value(parser, JSON_ARRAY);
    size_t capacity = 0;
    if (array == NULL) {
        set_error(parser, "out of memory");
        return NULL;
    }
    parser->p++; /* '[' */
    skip_ws(parser);
    if (parser->p < parser->end && *parser->p == ']') {
        parser->p++;
        return array;
    }
    for (;;) {
        Json *item = parse_value(parser);
        if (item == NULL) {
            return NULL;
        }
        if (array->u.array.count == capacity) {
            size_t next;
            Json **grown;
            if (capacity > SIZE_MAX / 2) {
                set_error(parser, "out of memory");
                return NULL;
            }
            next = capacity ? capacity * 2 : 8;
            if (next > SIZE_MAX / sizeof(*grown)) {
                set_error(parser, "out of memory");
                return NULL;
            }
            grown = arena_alloc(&parser->doc->arena,
                                next * sizeof(*grown),
                                _Alignof(max_align_t));
            if (grown == NULL) {
                set_error(parser, "out of memory");
                return NULL;
            }
            if (array->u.array.count != 0) {
                memcpy(grown, array->u.array.items,
                       array->u.array.count * sizeof(*grown));
            }
            array->u.array.items = grown;
            capacity = next;
        }
        array->u.array.items[array->u.array.count++] = item;
        skip_ws(parser);
        if (parser->p >= parser->end) {
            set_error(parser, "unterminated array");
            return NULL;
        }
        if (*parser->p == ',') {
            parser->p++;
            skip_ws(parser);
            continue;
        }
        if (*parser->p == ']') {
            parser->p++;
            return array;
        }
        set_error(parser, "expected ',' or ']'");
        return NULL;
    }
}

static Json *parse_object(Parser *parser)
{
    Json *object = new_value(parser, JSON_OBJECT);
    size_t capacity = 0;
    if (object == NULL) {
        set_error(parser, "out of memory");
        return NULL;
    }
    parser->p++; /* '{' */
    skip_ws(parser);
    if (parser->p < parser->end && *parser->p == '}') {
        parser->p++;
        return object;
    }
    for (;;) {
        char *key;
        Json *item;
        skip_ws(parser);
        key = parse_string_raw(parser);
        if (key == NULL) {
            return NULL;
        }
        skip_ws(parser);
        if (parser->p >= parser->end || *parser->p != ':') {
            set_error(parser, "expected ':'");
            return NULL;
        }
        parser->p++;
        item = parse_value(parser);
        if (item == NULL) {
            return NULL;
        }
        if (object->u.object.count == capacity) {
            size_t next;
            size_t keys_bytes;
            size_t values_bytes;
            char *block;
            char **keys;
            Json **values;
            if (capacity > SIZE_MAX / 2) {
                set_error(parser, "out of memory");
                return NULL;
            }
            next = capacity ? capacity * 2 : 8;
            if (next > SIZE_MAX / sizeof(char *)) {
                set_error(parser, "out of memory");
                return NULL;
            }
            keys_bytes = next * sizeof(char *);
            if (next > SIZE_MAX / sizeof(Json *)) {
                set_error(parser, "out of memory");
                return NULL;
            }
            values_bytes = next * sizeof(Json *);
            if (values_bytes > SIZE_MAX - keys_bytes) {
                set_error(parser, "out of memory");
                return NULL;
            }
            block = arena_alloc(&parser->doc->arena,
                                keys_bytes + values_bytes,
                                _Alignof(max_align_t));
            if (block == NULL) {
                set_error(parser, "out of memory");
                return NULL;
            }
            keys = (char **)block;
            values = (Json **)(block + keys_bytes);
            if (object->u.object.count != 0) {
                memcpy(keys, object->u.object.keys,
                       object->u.object.count * sizeof(char *));
                memcpy(values, object->u.object.values,
                       object->u.object.count * sizeof(Json *));
            }
            object->u.object.keys = keys;
            object->u.object.values = values;
            capacity = next;
        }
        object->u.object.keys[object->u.object.count] = key;
        object->u.object.values[object->u.object.count] = item;
        object->u.object.count++;
        skip_ws(parser);
        if (parser->p >= parser->end) {
            set_error(parser, "unterminated object");
            return NULL;
        }
        if (*parser->p == ',') {
            parser->p++;
            continue;
        }
        if (*parser->p == '}') {
            parser->p++;
            return object;
        }
        set_error(parser, "expected ',' or '}'");
        return NULL;
    }
}

static Json *parse_value(Parser *parser)
{
    Json *value;
    skip_ws(parser);
    if (parser->p >= parser->end) {
        set_error(parser, "unexpected end of input");
        return NULL;
    }
    if (++parser->depth > 256) {
        set_error(parser, "JSON nesting too deep");
        parser->depth--;
        return NULL;
    }
    switch (*parser->p) {
    case 'n':
        if (!match_literal(parser, "null")) {
            set_error(parser, "bad literal");
            value = NULL;
        } else {
            value = new_value(parser, JSON_NULL);
        }
        break;
    case 't':
        if (!match_literal(parser, "true")) {
            set_error(parser, "bad literal");
            value = NULL;
        } else {
            value = new_value(parser, JSON_BOOL);
            if (value != NULL) {
                value->u.boolean = true;
            }
        }
        break;
    case 'f':
        if (!match_literal(parser, "false")) {
            set_error(parser, "bad literal");
            value = NULL;
        } else {
            value = new_value(parser, JSON_BOOL);
            if (value != NULL) {
                value->u.boolean = false;
            }
        }
        break;
    case '"':
        value = new_value(parser, JSON_STRING);
        if (value == NULL) {
            set_error(parser, "out of memory");
            break;
        }
        value->u.string = parse_string_raw(parser);
        if (value->u.string == NULL) {
            value = NULL;
        }
        break;
    case '[':
        value = parse_array(parser);
        break;
    case '{':
        value = parse_object(parser);
        break;
    default:
        if (*parser->p == '-' || (*parser->p >= '0' && *parser->p <= '9')) {
            value = parse_number(parser);
        } else {
            set_error(parser, "unexpected byte '%c'", *parser->p);
            value = NULL;
        }
        break;
    }
    parser->depth--;
    if (value == NULL && parser->err != NULL && parser->err[0] == '\0') {
        set_error(parser, "out of memory");
    }
    return value;
}

Json *json_parse(const char *text, size_t len, char *err, size_t err_size)
{
    Parser parser;
    JsonDoc *doc;
    Json *value;
    if (err != NULL && err_size != 0) {
        err[0] = '\0';
    }
    parser.text = text;
    parser.p = text;
    parser.end = text + len;
    parser.err = err;
    parser.err_size = err_size;
    parser.depth = 0;
    parser.doc = NULL;
    parser.root_slot = NULL;
    doc = json_alloc(sizeof(*doc));
    if (doc == NULL) {
        set_error(&parser, "out of memory");
        return NULL;
    }
    memset(doc, 0, sizeof(*doc));
    arena_init(&doc->arena, len);
    parser.doc = doc;
    parser.root_slot = &doc->root;
    value = parse_value(&parser);
    if (value == NULL) {
        doc_free(doc);
        return NULL;
    }
    skip_ws(&parser);
    if (parser.p != parser.end) {
        set_error(&parser, "trailing data at byte %zu",
                  (size_t)(parser.p - parser.text));
        doc_free(doc);
        return NULL;
    }
    return value;
}

JsonType json_type(const Json *value)
{
    return value == NULL ? JSON_NULL : value->type;
}

bool json_is_null(const Json *value)
{
    return value == NULL || value->type == JSON_NULL;
}

bool json_bool(const Json *value)
{
    return value != NULL && value->type == JSON_BOOL && value->u.boolean;
}

int64_t json_number(const Json *value)
{
    if (value == NULL || value->type != JSON_NUMBER) {
        return 0;
    }
    return value->u.number;
}

const char *json_string(const Json *value)
{
    if (value == NULL || value->type != JSON_STRING) {
        return NULL;
    }
    return value->u.string;
}

size_t json_array_size(const Json *value)
{
    if (value == NULL || value->type != JSON_ARRAY) {
        return 0;
    }
    return value->u.array.count;
}

Json *json_array_get(const Json *value, size_t index)
{
    if (value == NULL || value->type != JSON_ARRAY
            || index >= value->u.array.count) {
        return NULL;
    }
    return value->u.array.items[index];
}

Json *json_object_get(const Json *value, const char *key)
{
    size_t i;
    if (value == NULL || value->type != JSON_OBJECT || key == NULL) {
        return NULL;
    }
    for (i = 0; i < value->u.object.count; i++) {
        if (strcmp(value->u.object.keys[i], key) == 0) {
            return value->u.object.values[i];
        }
    }
    return NULL;
}

size_t json_object_size(const Json *value)
{
    if (value == NULL || value->type != JSON_OBJECT) {
        return 0;
    }
    return value->u.object.count;
}

const char *json_object_key(const Json *value, size_t index)
{
    if (value == NULL || value->type != JSON_OBJECT
            || index >= value->u.object.count) {
        return NULL;
    }
    return value->u.object.keys[index];
}

Json *json_object_value(const Json *value, size_t index)
{
    if (value == NULL || value->type != JSON_OBJECT
            || index >= value->u.object.count) {
        return NULL;
    }
    return value->u.object.values[index];
}

const char *json_object_string(const Json *value, const char *key,
                               const char *fallback)
{
    const char *text = json_string(json_object_get(value, key));
    return text == NULL ? fallback : text;
}

int64_t json_object_number(const Json *value, const char *key,
                           int64_t fallback)
{
    Json *item = json_object_get(value, key);
    return (item != NULL && item->type == JSON_NUMBER)
        ? item->u.number : fallback;
}
