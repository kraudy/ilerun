/* ADDART loaded image and initial state (task 87).
 *
 * Build order (reference/CONTRACT.md and the task-87 review amendments):
 *   1. object bytes retained; header bytes no page maps stay unknown;
 *   2. loader static-pointer relocations and their tags;
 *   3. synthetic runtime structures (TOC slots, activation descriptor,
 *      init-helper descriptors, import descriptors/pools, stubs);
 *   4. the object's module constants copied over the descriptor block;
 *   5. measured activation writes (setup fixture), then the stacks, the
 *      TOC save slot and the PEP argument block.
 * Python citations:
 *   object bytes/unmapped marks   ibmi_obj.py:1661-1731 (load_image)
 *   static-pointer relocations    ibmi_obj.py:1733-1792
 *   unknown seed / write / tag    ppc_as.py:692, 744-792, 940-1005
 *   TOC, descriptor, init table   ibmi_runtime.py:158-202, 204-256, 258-284
 *   module constants              art200_runner.py:1123-1139
 *   entry setup, stacks, PEP      tools/smoke_run.py:1597-1725
 *   record buffers (not ADDART)   tools/smoke_run.py:561-610, 1626-1630
 *   activation bytes              ibmi_activation.py:162-203
 *   image/state document order    tools/export_reference.py:152-222, 383-460
 *
 * The loader reads one .obj and one setup fixture.  It never reads the
 * reference image/state files or a trace.
 */
#define _POSIX_C_SOURCE 200809L
#include "ibmi_image.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ppc_audit.h"
#include "ppc_decode.h"
#include "ppc_machine.h"
#include "ppc_sha256.h"

/* ------------------------------------------------------------------ */
/* small helpers                                                       */

static int fail(char *err, size_t errlen, const char *fmt, ...)
{
    if (err != NULL && errlen > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, errlen, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static size_t image_alloc_requests;

#ifdef IBMI_IMAGE_ALLOC_INJECT
/* Test-only allocation fault injection; see c/tests/image_alloc_fail.c.
 * ibmi_image_alloc_fail_after = N makes the Nth allocation from now fail;
 * -1 disables injection.  ibmi_image_alloc_calls counts attempts. */
long ibmi_image_alloc_calls;
int ibmi_image_alloc_fail_after = -1;

static int image_alloc_should_fail(void)
{
    ibmi_image_alloc_calls++;
    if (ibmi_image_alloc_fail_after < 0) {
        return 0;
    }
    if (ibmi_image_alloc_fail_after == 0) {
        ibmi_image_alloc_fail_after = -1;
        return 1;
    }
    if (ibmi_image_alloc_fail_after == 1) {
        ibmi_image_alloc_fail_after = -1;
        return 1;
    }
    ibmi_image_alloc_fail_after--;
    return 0;
}

static void *image_inject_malloc(size_t n)
{
    if (image_alloc_should_fail()) {
        return NULL;
    }
    return malloc(n);
}

static void *image_inject_realloc(void *p, size_t n)
{
    if (image_alloc_should_fail()) {
        return NULL;
    }
    return realloc(p, n);
}

#define malloc(n) image_inject_malloc(n)
#define realloc(p, n) image_inject_realloc((p), (n))
#endif

static void *xmalloc(size_t n)
{
    image_alloc_requests++;
    void *p = malloc(n == 0 ? 1 : n);
    if (p != NULL) {
        memset(p, 0, n == 0 ? 1 : n);
    }
    return p;
}

static void *xrealloc(void *p, size_t n)
{
    image_alloc_requests++;
    return realloc(p, n == 0 ? 1 : n);
}

static char *xstrdup(const char *s)
{
    size_t n = strlen(s);
    char *p = xmalloc(n + 1);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

static int read_file(const char *path, uint8_t **out, size_t *outlen,
                     char *err, size_t errlen)
{
    FILE *f;
    long end;
    uint8_t *buf;
    size_t n;
    if (ppc_audit_check(path, err, errlen) != 0) {
        return -1;
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        return fail(err, errlen, "cannot open %s: %s", path, strerror(errno));
    }
    if (fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return fail(err, errlen, "cannot size %s", path);
    }
    n = (size_t)end;
    buf = xmalloc(n == 0 ? 1 : n);
    if (buf == NULL) {
        fclose(f);
        return fail(err, errlen, "out of memory reading %s", path);
    }
    if (n != 0 && fread(buf, 1, n, f) != n) {
        free(buf);
        fclose(f);
        return fail(err, errlen, "short read on %s", path);
    }
    if (fclose(f) != 0) {
        free(buf);
        return fail(err, errlen, "cannot close %s", path);
    }
    *out = buf;
    *outlen = n;
    return 0;
}

/* ------------------------------------------------------------------ */
/* fixed-width hex                                                     */

static void hex_fmt(char *out, uint64_t value, unsigned digits)
{
    uint64_t mask = (digits >= 16) ? ~(uint64_t)0
                                   : ((uint64_t)1 << (4 * digits)) - 1;
    snprintf(out, (size_t)digits + 3, "0x%0*llx", (int)digits,
             (unsigned long long)(value & mask));
}

static int parse_u64_hex(const char *s, uint64_t *out)
{
    uint64_t v = 0;
    unsigned digits = 0;
    if (s == NULL || s[0] != '0' || (s[1] != 'x' && s[1] != 'X')) {
        return -1;
    }
    s += 2;
    while (*s != '\0') {
        unsigned d;
        if (*s >= '0' && *s <= '9') {
            d = (unsigned)(*s - '0');
        } else if (*s >= 'a' && *s <= 'f') {
            d = (unsigned)(*s - 'a') + 10;
        } else if (*s >= 'A' && *s <= 'F') {
            d = (unsigned)(*s - 'A') + 10;
        } else {
            return -1;
        }
        if (digits >= 16) {
            return -1;
        }
        v = (v << 4) | d;
        digits++;
        s++;
    }
    if (digits == 0) {
        return -1;
    }
    *out = v;
    return 0;
}

/* ------------------------------------------------------------------ */
/* minimal JSON tree (parser and canonical writer)                     */

typedef enum { JV_NULL, JV_BOOL, JV_INT, JV_STR, JV_ARR, JV_OBJ } JvType;

typedef struct Jv Jv;
struct Jv {
    JvType type;
    int boolean;
    union {
        int64_t integer;
        char *str;
        struct {
            Jv **items;
            char **keys;
            size_t n;
            size_t cap;
        };
    };
};

/* One private JSON document owns every node, string, key and child array
 * it contains.  A document is an arena of separate, never-moving blocks;
 * the parser and the image writer each enter one document for the whole
 * duration of a parse or an image write (begin/end, LIFO).  Nodes borrow
 * from that document and must not be used after jv_doc_end().
 *
 * The arena exists because the previous tree made one malloc per node and
 * per string, two reallocs plus a strdup per object member and one realloc
 * per array element (see .work/task126/profile.md).  Bump allocation and
 * geometric array growth keep the same tree, key order and output bytes
 * with a handful of block allocations instead. */
typedef struct JvArenaBlock {
    struct JvArenaBlock *next;
    size_t used;
    size_t size;
    max_align_t data[];
} JvArenaBlock;

typedef struct JvDoc {
    JvArenaBlock *head;
    struct JvDoc *previous;
    size_t next_size;
    size_t blocks;
    size_t reserved;
    size_t used;
    size_t requested;
    int failed;
} JvDoc;

static JvDoc *jv_current;

/* One sticky per-document flag: any failed node/string/array allocation or
 * ignored put/push marks the whole document, and serialization refuses to
 * write it.  This keeps nested builders from silently dropping fields when
 * one allocation fails. */
static void jv_mark_failed(void)
{
    if (jv_current != NULL) {
        jv_current->failed = 1;
    }
}

#define JV_ARENA_MIN_BLOCK ((size_t)4 * 1024)
#define JV_ARENA_FIRST_MAX ((size_t)64 * 1024)
#define JV_ARENA_MAX_BLOCK ((size_t)256 * 1024)

static void jv_doc_end(JvDoc *doc)
{
    JvArenaBlock *block;
    if (doc == NULL) {
        return;
    }
    if (jv_current == doc) {
        jv_current = doc->previous;
    }
    block = doc->head;
    while (block != NULL) {
        JvArenaBlock *next = block->next;
        free(block);
        block = next;
    }
    free(doc);
}

static JvDoc *jv_doc_begin(size_t hint)
{
    JvDoc *doc = xmalloc(sizeof(*doc));
    if (doc == NULL) {
        return NULL;
    }
    doc->next_size = JV_ARENA_MIN_BLOCK;
    while (doc->next_size < hint && doc->next_size < JV_ARENA_FIRST_MAX) {
        doc->next_size *= 2;
    }
    doc->previous = jv_current;
    jv_current = doc;
    return doc;
}

static void *jv_new_block(JvDoc *doc, size_t need, size_t requested)
{
    size_t cap = doc->next_size;
    JvArenaBlock *block;
    if (cap < need) {
        cap = need;
    } else if (cap > JV_ARENA_MAX_BLOCK) {
        cap = JV_ARENA_MAX_BLOCK;
        if (cap < need) {
            cap = need;
        }
    }
    if (cap > SIZE_MAX - sizeof(*block)) {
        doc->failed = 1;
        return NULL;
    }
    block = malloc(sizeof(*block) + cap);
    if (block == NULL) {
        doc->failed = 1;
        return NULL;
    }
    block->next = doc->head;
    block->used = need;
    block->size = cap;
    doc->head = block;
    doc->blocks++;
    doc->reserved += cap;
    doc->used += need;
    doc->requested += requested;
    if (doc->next_size < JV_ARENA_MAX_BLOCK) {
        doc->next_size *= 2;
    }
    return block->data;
}

static void *jv_alloc_aligned(size_t size, size_t align)
{
    JvDoc *doc = jv_current;
    JvArenaBlock *block;
    size_t need;
    size_t start;
    if (doc == NULL) {
        return NULL;
    }
    if (align == 0 || (align & (align - 1)) != 0) {
        doc->failed = 1;
        return NULL;
    }
    if (size == 0) {
        size = 1;
    }
    if (size > SIZE_MAX - (align - 1)) {
        doc->failed = 1;
        return NULL;
    }
    need = (size + align - 1) & ~(align - 1);
    if (need == 0) {
        need = align;
    }
    block = doc->head;
    if (block != NULL && block->used <= block->size) {
        start = (block->used + align - 1) & ~(align - 1);
        if (start <= block->size && need <= block->size - start) {
            void *p = (unsigned char *)block->data + start;
            doc->used += (start - block->used) + need;
            block->used = start + need;
            doc->requested += size;
            return p;
        }
    }
    return jv_new_block(doc, need, size);
}

static char *jv_dup(const char *s)
{
    size_t n = strlen(s);
    char *p = jv_alloc_aligned(n + 1, 1);
    if (p != NULL) {
        memcpy(p, s, n + 1);
    }
    return p;
}

static Jv *jv_new(JvType type)
{
    Jv *v = jv_alloc_aligned(sizeof(*v), _Alignof(Jv));
    if (v != NULL) {
        memset(v, 0, sizeof(*v));
        v->type = type;
    }
    return v;
}

/* Grow an array/object capacity geometrically in the document arena.  The
 * old block stays allocated (a bump arena cannot reclaim it), so the bound
 * is one final capacity of waste per container. */
static int jv_grow(Jv *v, size_t elem)
{
    size_t ncap = v->cap == 0 ? 8 : v->cap * 2;
    size_t bytes;
    void *grown;
    if (ncap < v->cap) {
        jv_mark_failed();
        return -1;
    }
    if (ncap > SIZE_MAX / elem) {
        jv_mark_failed();
        return -1;
    }
    bytes = ncap * elem;
    grown = jv_alloc_aligned(bytes, _Alignof(Jv *));
    if (grown == NULL) {
        return -1;
    }
    if (v->n != 0) {
        memcpy(grown, v->items, v->n * elem);
    }
    v->items = grown;
    v->cap = ncap;
    return 0;
}

/* Objects need a keys array and an items array.  Allocate both in one
 * arena block so growth remains one bump allocation. */
static int jv_grow_object(Jv *v)
{
    size_t ncap = v->cap == 0 ? 8 : v->cap * 2;
    size_t keys_bytes, items_bytes;
    unsigned char *block;
    if (ncap < v->cap || ncap > SIZE_MAX / sizeof(char *)
            || ncap > SIZE_MAX / sizeof(Jv *)) {
        jv_mark_failed();
        return -1;
    }
    keys_bytes = ncap * sizeof(char *);
    items_bytes = ncap * sizeof(Jv *);
    if (items_bytes > SIZE_MAX - keys_bytes) {
        jv_mark_failed();
        return -1;
    }
    block = jv_alloc_aligned(keys_bytes + items_bytes, _Alignof(Jv *));
    if (block == NULL) {
        return -1;
    }
    if (v->n != 0) {
        memcpy(block, v->keys, v->n * sizeof(char *));
        memcpy(block + keys_bytes, v->items, v->n * sizeof(Jv *));
    }
    v->keys = (char **)block;
    v->items = (Jv **)(block + keys_bytes);
    v->cap = ncap;
    return 0;
}

typedef struct {
    const char *start;
    const char *p;
    const char *end;
    int depth;
    char *err;
    size_t errlen;
    char *scratch;
    size_t scratch_len;
    size_t scratch_cap;
} Jp;

static int jp_error(Jp *p, const char *msg)
{
    return fail(p->err, p->errlen, "setup JSON: %s at offset %ld", msg,
                (long)(p->p - p->start));
}

static void jp_ws(Jp *p)
{
    while (p->p < p->end && (*p->p == ' ' || *p->p == '\t'
                             || *p->p == '\n' || *p->p == '\r')) {
        p->p++;
    }
}

static int jp_hex4(Jp *p, uint32_t *out)
{
    uint32_t v = 0;
    int i;
    if (p->end - p->p < 4) {
        return jp_error(p, "short \\u escape");
    }
    for (i = 0; i < 4; i++) {
        char c = p->p[i];
        unsigned d;
        if (c >= '0' && c <= '9') {
            d = (unsigned)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = (unsigned)(c - 'a') + 10;
        } else if (c >= 'A' && c <= 'F') {
            d = (unsigned)(c - 'A') + 10;
        } else {
            return jp_error(p, "bad \\u escape");
        }
        v = (v << 4) | d;
    }
    p->p += 4;
    *out = v;
    return 0;
}

/* Decoded strings are built in one reusable parser scratch buffer and then
 * copied once into the document arena.  This replaces a fresh heap buffer
 * (and its reallocs) for every key and string token. */
static int jp_scratch_reserve(Jp *p, size_t extra)
{
    size_t need;
    size_t ncap;
    char *grown;
    if (extra > SIZE_MAX - p->scratch_len - 1) {
        return -1;
    }
    need = p->scratch_len + extra + 1;
    if (need <= p->scratch_cap) {
        return 0;
    }
    ncap = p->scratch_cap == 0 ? 32 : p->scratch_cap;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            return -1;
        }
        ncap *= 2;
    }
    grown = xrealloc(p->scratch, ncap);
    if (grown == NULL) {
        return -1;
    }
    p->scratch = grown;
    p->scratch_cap = ncap;
    return 0;
}

static int jp_scratch_put_cp(Jp *p, uint32_t cp)
{
    uint8_t tmp[4];
    size_t n;
    if (cp <= 0x7F) {
        tmp[0] = (uint8_t)cp;
        n = 1;
    } else if (cp <= 0x7FF) {
        tmp[0] = (uint8_t)(0xC0 | (cp >> 6));
        tmp[1] = (uint8_t)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp <= 0xFFFF) {
        tmp[0] = (uint8_t)(0xE0 | (cp >> 12));
        tmp[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        tmp[2] = (uint8_t)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        tmp[0] = (uint8_t)(0xF0 | (cp >> 18));
        tmp[1] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
        tmp[2] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        tmp[3] = (uint8_t)(0x80 | (cp & 0x3F));
        n = 4;
    }
    if (jp_scratch_reserve(p, n) != 0) {
        return -1;
    }
    memcpy(p->scratch + p->scratch_len, tmp, n);
    p->scratch_len += n;
    p->scratch[p->scratch_len] = '\0';
    return 0;
}

static int jp_scratch_put_byte(Jp *p, unsigned char c)
{
    if (jp_scratch_reserve(p, 1) != 0) {
        return -1;
    }
    p->scratch[p->scratch_len++] = (char)c;
    p->scratch[p->scratch_len] = '\0';
    return 0;
}

static int jp_string(Jp *p, char **out)
{
    if (p->p >= p->end || *p->p != '"') {
        return jp_error(p, "expected string");
    }
    p->scratch_len = 0;
    if (p->scratch != NULL) {
        p->scratch[0] = '\0';
    }
    p->p++;
    for (;;) {
        unsigned char c;
        if (p->p >= p->end) {
            return jp_error(p, "unterminated string");
        }
        c = (unsigned char)*p->p++;
        if (c == '"') {
            break;
        }
        if (c < 0x20) {
            return jp_error(p, "control byte in string");
        }
        if (c == '\\') {
            uint32_t cp;
            if (p->p >= p->end) {
                return jp_error(p, "unterminated escape");
            }
            c = (unsigned char)*p->p++;
            switch (c) {
            case '"': cp = '"'; break;
            case '\\': cp = '\\'; break;
            case '/': cp = '/'; break;
            case 'b': cp = '\b'; break;
            case 'f': cp = '\f'; break;
            case 'n': cp = '\n'; break;
            case 'r': cp = '\r'; break;
            case 't': cp = '\t'; break;
            case 'u':
                if (jp_hex4(p, &cp) != 0) {
                    return -1;
                }
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    uint32_t lo;
                    if (p->end - p->p < 2 || p->p[0] != '\\'
                            || p->p[1] != 'u') {
                        return jp_error(p, "missing low surrogate");
                    }
                    p->p += 2;
                    if (jp_hex4(p, &lo) != 0
                            || lo < 0xDC00 || lo > 0xDFFF) {
                        return jp_error(p, "bad low surrogate");
                    }
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
                break;
            default:
                return jp_error(p, "bad escape");
            }
            if (jp_scratch_put_cp(p, cp) != 0) {
                return jp_error(p, "out of memory");
            }
        } else if (jp_scratch_put_byte(p, c) != 0) {
            return jp_error(p, "out of memory");
        }
    }
    *out = jv_dup(p->scratch == NULL ? "" : p->scratch);
    if (*out == NULL) {
        return jp_error(p, "out of memory");
    }
    return 0;
}

static Jv *jp_value(Jp *p);

static Jv *jp_array(Jp *p)
{
    Jv *v = jv_new(JV_ARR);
    if (v == NULL) {
        jp_error(p, "out of memory");
        return NULL;
    }
    p->p++;                                  /* '[' */
    jp_ws(p);
    if (p->p < p->end && *p->p == ']') {
        p->p++;
        return v;
    }
    for (;;) {
        Jv *item;
        jp_ws(p);
        item = jp_value(p);
        if (item == NULL) {
            return NULL;
        }
        if (v->n == v->cap && jv_grow(v, sizeof(Jv *)) != 0) {
            jp_error(p, "out of memory");
            return NULL;
        }
        v->items[v->n++] = item;
        jp_ws(p);
        if (p->p < p->end && *p->p == ',') {
            p->p++;
            continue;
        }
        if (p->p < p->end && *p->p == ']') {
            p->p++;
            break;
        }
        jp_error(p, "expected ',' or ']'");
        return NULL;
    }
    return v;
}

static Jv *jp_object(Jp *p)
{
    Jv *v = jv_new(JV_OBJ);
    if (v == NULL) {
        jp_error(p, "out of memory");
        return NULL;
    }
    p->p++;                                  /* '{' */
    jp_ws(p);
    if (p->p < p->end && *p->p == '}') {
        p->p++;
        return v;
    }
    for (;;) {
        char *key = NULL;
        Jv *item;
        size_t i;
        jp_ws(p);
        if (jp_string(p, &key) != 0) {
            return NULL;
        }
        for (i = 0; i < v->n; i++) {
            if (strcmp(v->keys[i], key) == 0) {
                jp_error(p, "duplicate key");
                return NULL;
            }
        }
        jp_ws(p);
        if (p->p >= p->end || *p->p != ':') {
            jp_error(p, "expected ':'");
            return NULL;
        }
        p->p++;
        jp_ws(p);
        item = jp_value(p);
        if (item == NULL) {
            return NULL;
        }
        if (v->n == v->cap && jv_grow_object(v) != 0) {
            jp_error(p, "out of memory");
            return NULL;
        }
        v->keys[v->n] = key;
        v->items[v->n] = item;
        v->n++;
        jp_ws(p);
        if (p->p < p->end && *p->p == ',') {
            p->p++;
            continue;
        }
        if (p->p < p->end && *p->p == '}') {
            p->p++;
            break;
        }
        jp_error(p, "expected ',' or '}'");
        return NULL;
    }
    return v;
}

static Jv *jp_value(Jp *p)
{
    Jv *v;
    if (p->depth >= 32) {
        jp_error(p, "nesting too deep");
        return NULL;
    }
    jp_ws(p);
    if (p->p >= p->end) {
        jp_error(p, "unexpected end");
        return NULL;
    }
    if (*p->p == '{' || *p->p == '[') {
        p->depth++;
        v = (*p->p == '{') ? jp_object(p) : jp_array(p);
        p->depth--;
        return v;
    }
    if (*p->p == '"') {
        char *s = NULL;
        if (jp_string(p, &s) != 0) {
            return NULL;
        }
        v = jv_new(JV_STR);
        if (v == NULL) {
            jp_error(p, "out of memory");
            return NULL;
        }
        v->str = s;
        return v;
    }
    if (*p->p == 't' || *p->p == 'f' || *p->p == 'n') {
        const char *word = (*p->p == 't' ? "true"
                          : (*p->p == 'f' ? "false" : "null"));
        size_t n = strlen(word);
        if ((size_t)(p->end - p->p) < n
                || memcmp(p->p, word, n) != 0) {
            jp_error(p, "bad literal");
            return NULL;
        }
        p->p += n;
        if (word[0] == 'n') {
            return jv_new(JV_NULL);
        }
        v = jv_new(JV_BOOL);
        if (v != NULL) {
            v->boolean = (word[0] == 't');
        }
        return v;
    }
    {
        int neg = 0;
        int64_t value = 0;
        int digits = 0;
        if (*p->p == '-') {
            neg = 1;
            p->p++;
        }
        while (p->p < p->end && *p->p >= '0' && *p->p <= '9') {
            int d = *p->p - '0';
            if (value > (INT64_MAX - d) / 10) {
                jp_error(p, "integer overflow");
                return NULL;
            }
            value = value * 10 + d;
            digits++;
            p->p++;
        }
        if (digits == 0) {
            jp_error(p, "expected value");
            return NULL;
        }
        if (p->p < p->end && (*p->p == '.' || *p->p == 'e'
                              || *p->p == 'E')) {
            jp_error(p, "non-integer number");
            return NULL;
        }
        v = jv_new(JV_INT);
        if (v != NULL) {
            v->integer = neg ? -value : value;
        }
        return v;
    }
}

static int jp_parse(const char *text, size_t len, Jv **out,
                    char *err, size_t errlen)
{
    Jp p;
    Jv *v;
    memset(&p, 0, sizeof(p));
    p.start = text;
    p.p = text;
    p.end = text + len;
    p.depth = 0;
    p.err = err;
    p.errlen = errlen;
    v = jp_value(&p);
    free(p.scratch);
    if (v == NULL) {
        return -1;
    }
    jp_ws(&p);
    if (p.p != p.end) {
        return fail(err, errlen, "setup JSON: trailing data at offset %ld",
                    (long)(p.p - text));
    }
    *out = v;
    return 0;
}

/* JSON writer ------------------------------------------------------- */

typedef struct {
    char *p;
    size_t n, cap;
} Buf;

static int buf_put(Buf *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t ncap = (b->cap == 0 ? 256 : b->cap);
        char *g;
        while (ncap < b->n + n + 1) {
            ncap *= 2;
        }
        g = xrealloc(b->p, ncap);
        if (g == NULL) {
            return -1;
        }
        b->p = g;
        b->cap = ncap;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = '\0';
    return 0;
}

static int buf_puts(Buf *b, const char *s)
{
    return buf_put(b, s, strlen(s));
}

static int buf_printf(Buf *b, const char *fmt, ...)
{
    char tmp[256];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }
    return buf_put(b, tmp, (size_t)n);
}

static Jv *jv_str(const char *s)
{
    Jv *v = jv_new(JV_STR);
    if (v == NULL) {
        return NULL;
    }
    v->str = jv_dup(s);
    return v->str == NULL ? NULL : v;
}

static Jv *jv_hex(uint64_t value, unsigned digits)
{
    char tmp[32];
    hex_fmt(tmp, value, digits);
    return jv_str(tmp);
}

static Jv *jv_int(int64_t value)
{
    Jv *v = jv_new(JV_INT);
    if (v != NULL) {
        v->integer = value;
    }
    return v;
}

static Jv *jv_bool(int value)
{
    Jv *v = jv_new(JV_BOOL);
    if (v != NULL) {
        v->boolean = value != 0;
    }
    return v;
}

static Jv *jv_null(void)
{
    return jv_new(JV_NULL);
}

static Jv *jv_arr(void)
{
    return jv_new(JV_ARR);
}

static Jv *jv_obj(void)
{
    return jv_new(JV_OBJ);
}

static int jv_push(Jv *arr, Jv *item)
{
    if (arr == NULL || item == NULL) {
        jv_mark_failed();
        return -1;
    }
    if (arr->n == arr->cap && jv_grow(arr, sizeof(Jv *)) != 0) {
        jv_mark_failed();
        return -1;
    }
    arr->items[arr->n++] = item;
    return 0;
}

static int jv_put(Jv *obj, const char *key, Jv *item)
{
    char *copy;
    if (obj == NULL || item == NULL) {
        jv_mark_failed();
        return -1;
    }
    if (obj->n == obj->cap && jv_grow_object(obj) != 0) {
        jv_mark_failed();
        return -1;
    }
    copy = jv_dup(key);
    if (copy == NULL) {
        jv_mark_failed();
        return -1;
    }
    obj->keys[obj->n] = copy;
    obj->items[obj->n] = item;
    obj->n++;
    return 0;
}

static int buf_quote(Buf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    if (buf_put(b, "\"", 1) != 0) {
        return -1;
    }
    while (*p != '\0') {
        unsigned char c = *p++;
        switch (c) {
        case '"': if (buf_put(b, "\\\"", 2) != 0) return -1; break;
        case '\\': if (buf_put(b, "\\\\", 2) != 0) return -1; break;
        case '\b': if (buf_put(b, "\\b", 2) != 0) return -1; break;
        case '\f': if (buf_put(b, "\\f", 2) != 0) return -1; break;
        case '\n': if (buf_put(b, "\\n", 2) != 0) return -1; break;
        case '\r': if (buf_put(b, "\\r", 2) != 0) return -1; break;
        case '\t': if (buf_put(b, "\\t", 2) != 0) return -1; break;
        default:
            if (c < 0x20 || c >= 0x7F) {
                if (buf_printf(b, "\\u%04x", c) != 0) {
                    return -1;
                }
            } else if (buf_put(b, (const char *)&c, 1) != 0) {
                return -1;
            }
            break;
        }
    }
    return buf_put(b, "\"", 1);
}

typedef struct {
    const char *key;
    Jv *value;
} Kv;

static int kv_cmp(const void *a, const void *b)
{
    const Kv *x = a;
    const Kv *y = b;
    return strcmp(x->key, y->key);
}

static int jv_write(Buf *b, const Jv *v)
{
    size_t i;
    switch (v->type) {
    case JV_NULL:
        return buf_puts(b, "null");
    case JV_BOOL:
        return buf_puts(b, v->boolean ? "true" : "false");
    case JV_INT:
        return buf_printf(b, "%lld", (long long)v->integer);
    case JV_STR:
        return buf_quote(b, v->str);
    case JV_ARR:
        if (buf_put(b, "[", 1) != 0) {
            return -1;
        }
        for (i = 0; i < v->n; i++) {
            if (i != 0 && buf_put(b, ",", 1) != 0) {
                return -1;
            }
            if (jv_write(b, v->items[i]) != 0) {
                return -1;
            }
        }
        return buf_put(b, "]", 1);
    case JV_OBJ: {
        Kv *kv;
        if (v->n > SIZE_MAX / sizeof(*kv)) {
            return -1;
        }
        kv = jv_alloc_aligned(v->n * sizeof(*kv), _Alignof(Kv));
        if (kv == NULL && v->n != 0) {
            return -1;
        }
        for (i = 0; i < v->n; i++) {
            kv[i].key = v->keys[i];
            kv[i].value = v->items[i];
        }
        qsort(kv, v->n, sizeof(*kv), kv_cmp);
        if (buf_put(b, "{", 1) != 0) {
            return -1;
        }
        for (i = 0; i < v->n; i++) {
            if (i != 0 && buf_put(b, ",", 1) != 0) {
                return -1;
            }
            if (buf_quote(b, kv[i].key) != 0
                    || buf_put(b, ":", 1) != 0
                    || jv_write(b, kv[i].value) != 0) {
                return -1;
            }
        }
        return buf_put(b, "}", 1);
    }
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* setup fixture                                                       */

typedef struct {
    char *label;
    uint64_t address;
    uint32_t length;
} SetupRegion;

/* Optional memory.record_buffers entry: an emulator-owned region that
 * starts unknown (tools/smoke_run.py:1626-1631).  Only the unknown mark is
 * carried; the setup never writes its bytes, tags or B0/B1 contents. */
typedef struct {
    uint64_t address;
    uint64_t length;
} SetupBuffer;

typedef struct {
    uint8_t *bytes;
    size_t len;
} SetupParam;

typedef struct {
    uint32_t offset;
    uint8_t *bytes;
    size_t len;
    char *source;
} SetupWrite;

typedef struct {
    uint32_t offset;
    uint8_t value;
} SetupResolved;

typedef struct {
    uint32_t offset;
    uint32_t space_offset;
} SetupSpace;

typedef struct {
    uint64_t address;
    uint64_t value;
    uint64_t mask;
    char *source;
} SetupConstant;

typedef struct {
    uint32_t offset;
    uint8_t value;
} SetupFlag;

struct IbmiSetup {
    char program[64];
    char object_sha256[65];
    uint64_t memory_size;
    SetupRegion *regions;
    size_t nregions;
    SetupBuffer *record_buffers;
    size_t nrecord_buffers;
    uint64_t pep_address;
    uint32_t pep_length;
    uint32_t pep_register;
    uint64_t pep_count;
    SetupParam *params;
    size_t nparams;
    uint64_t init_space;
    uint64_t init_space_length;
    uint64_t layout_mem_size, toc_base, descriptor_base, fd_table_base,
             descriptor_pool_base, data_pool_base, stub_base, stack_base,
             local_base;
    uint64_t local_stack_size;
    uint64_t gpr[32];
    uint8_t gpr_set[32];
    uint64_t lr, ctr;
    uint32_t cr_unknown_mask;
    uint32_t cr_so_unknown_mask;
    uint64_t xer_unknown_mask;
    uint64_t xer_unmodelled_mask;
    uint32_t save_register;
    uint32_t save_offset;
    uint64_t save_value;
    int pol_unmapped, pol_static, pol_stacks, pol_pep;
    uint64_t act_static;
    uint64_t act_static_size;
    int act_static_initialized;
    SetupWrite *writes;
    size_t nwrites;
    uint32_t *init_unknown;
    size_t ninit_unknown;
    SetupResolved *resolved;
    size_t nresolved;
    SetupSpace *space;
    size_t nspace;
    char *flags_source;
    SetupFlag *flags;
    size_t nflags;
    char *constants_source;
    SetupConstant *constants;
    size_t nconstants;
};

static Jv *jget(const Jv *obj, const char *key)
{
    size_t i;
    if (obj == NULL || obj->type != JV_OBJ) {
        return NULL;
    }
    for (i = 0; i < obj->n; i++) {
        if (strcmp(obj->keys[i], key) == 0) {
            return obj->items[i];
        }
    }
    return NULL;
}

static int jrequire_type(const Jv *v, JvType type, const char *where,
                         char *err, size_t errlen)
{
    if (v == NULL) {
        return fail(err, errlen, "setup is missing %s", where);
    }
    if (v->type != type) {
        return fail(err, errlen, "setup %s has the wrong type", where);
    }
    return 0;
}

static int jcheck_keys(const Jv *obj, const char *const *allowed, size_t n,
                       const char *where, char *err, size_t errlen)
{
    size_t i, j;
    if (obj->type != JV_OBJ) {
        return fail(err, errlen, "setup %s is not an object", where);
    }
    for (i = 0; i < obj->n; i++) {
        for (j = 0; j < n; j++) {
            if (strcmp(obj->keys[i], allowed[j]) == 0) {
                break;
            }
        }
        if (j == n) {
            return fail(err, errlen,
                        "setup %s: field '%s' is not whitelisted",
                        where, obj->keys[i]);
        }
    }
    return 0;
}

static int jget_u64(const Jv *obj, const char *key, uint64_t *out,
                    char *err, size_t errlen)
{
    Jv *v = jget(obj, key);
    if (v == NULL || v->type != JV_STR) {
        return fail(err, errlen, "setup %s is missing or not a hex string",
                    key);
    }
    if (parse_u64_hex(v->str, out) != 0) {
        return fail(err, errlen, "setup %s is not a hex value: %s",
                    key, v->str);
    }
    return 0;
}

static int jget_int(const Jv *obj, const char *key, int64_t *out,
                    char *err, size_t errlen)
{
    Jv *v = jget(obj, key);
    if (v == NULL || v->type != JV_INT) {
        return fail(err, errlen, "setup %s is missing or not an integer", key);
    }
    *out = v->integer;
    return 0;
}

static int jget_str(const Jv *obj, const char *key, const char **out,
                    char *err, size_t errlen)
{
    Jv *v = jget(obj, key);
    if (v == NULL || v->type != JV_STR) {
        return fail(err, errlen, "setup %s is missing or not a string", key);
    }
    *out = v->str;
    return 0;
}

static int jget_bool(const Jv *obj, const char *key, int *out,
                     char *err, size_t errlen)
{
    Jv *v = jget(obj, key);
    if (v == NULL || v->type != JV_BOOL) {
        return fail(err, errlen, "setup %s is missing or not a boolean", key);
    }
    *out = v->boolean;
    return 0;
}

static int int_range(int64_t v, int64_t lo, int64_t hi, const char *where,
                     char *err, size_t errlen)
{
    if (v < lo || v > hi) {
        return fail(err, errlen, "setup %s is out of range: %lld", where,
                    (long long)v);
    }
    return 0;
}

static int jget_range(const Jv *obj, const char *key, int64_t lo, int64_t hi,
                      int64_t *out, char *err, size_t errlen)
{
    if (jget_int(obj, key, out, err, errlen) != 0) {
        return -1;
    }
    return int_range(*out, lo, hi, key, err, errlen);
}

static int decode_hex_bytes(const char *s, uint8_t **out, size_t *outlen,
                            char *err, size_t errlen)
{
    size_t n = strlen(s), i;
    uint8_t *p;
    if (n % 2 != 0) {
        return fail(err, errlen, "setup hex byte string has odd length");
    }
    p = xmalloc(n / 2 == 0 ? 1 : n / 2);
    if (p == NULL) {
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < n / 2; i++) {
        unsigned hi, lo;
        char a = s[2 * i], b = s[2 * i + 1];
        if (a >= '0' && a <= '9') hi = (unsigned)(a - '0');
        else if (a >= 'a' && a <= 'f') hi = (unsigned)(a - 'a') + 10;
        else { free(p); return fail(err, errlen, "bad hex byte"); }
        if (b >= '0' && b <= '9') lo = (unsigned)(b - '0');
        else if (b >= 'a' && b <= 'f') lo = (unsigned)(b - 'a') + 10;
        else { free(p); return fail(err, errlen, "bad hex byte"); }
        p[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = p;
    *outlen = n / 2;
    return 0;
}

static void setup_free(IbmiSetup *s)
{
    size_t i;
    if (s == NULL) {
        return;
    }
    for (i = 0; i < s->nregions; i++) {
        free(s->regions[i].label);
    }
    free(s->regions);
    if (s->record_buffers != NULL) {
        free(s->record_buffers);
    }
    for (i = 0; i < s->nparams; i++) {
        free(s->params[i].bytes);
    }
    free(s->params);
    for (i = 0; i < s->nwrites; i++) {
        free(s->writes[i].bytes);
        free(s->writes[i].source);
    }
    free(s->writes);
    free(s->init_unknown);
    free(s->resolved);
    free(s->space);
    free(s->flags);
    free(s->flags_source);
    for (i = 0; i < s->nconstants; i++) {
        free(s->constants[i].source);
    }
    free(s->constants);
    free(s->constants_source);
    free(s);
}

static const char *const ROOT_KEYS[] = {
    "schema_version", "kind", "program", "object_sha256", "engine",
    "memory", "runtime_layout", "initial_state", "unknown_policy",
    "activation", "startup_flags", "system_constants"};
static const char *const ENGINE_KEYS[] = {
    "commit", "exporter", "exporter_sha256"};
static const char *const MEMORY_KEYS[] = {
    "size", "runtime_regions", "pep_argument", "init_space",
    "record_buffers"};
static const char *const REGION_KEYS[] = {"label", "address", "length"};
static const char *const RECORD_BUFFER_KEYS[] = {"address", "length"};
static const char *const PEP_KEYS[] = {
    "address", "length", "register", "parameter_count", "parameters"};
static const char *const INITSPACE_KEYS[] = {"address", "length"};
static const char *const LAYOUT_KEYS[] = {
    "mem_size", "toc_base", "descriptor_base", "fd_table_base",
    "descriptor_pool_base", "data_pool_base", "stub_base", "stack_base",
    "local_base", "local_stack_size"};
static const char *const INITIAL_KEYS[] = {
    "gpr", "lr", "ctr", "cr_unknown", "cr_so_unknown", "xer_unknown",
    "xer_unmodelled_bits", "stack_save"};
static const char *const GPR_KEYS[] = {"reg", "value"};
static const char *const SAVE_KEYS[] = {"register", "offset", "value"};
static const char *const POLICY_KEYS[] = {
    "object_unmapped_header", "static_page", "stacks", "pep_argument"};
static const char *const ACTIVATION_KEYS[] = {
    "static_address", "static_size", "known_static_writes", "init_unknown",
    "init_resolved", "init_space_pointers", "static_initialized"};
static const char *const WRITE_KEYS[] = {"offset", "bytes", "source"};
static const char *const RESOLVED_KEYS[] = {"offset", "value"};
static const char *const SPACE_KEYS[] = {"offset", "space_offset"};
static const char *const FLAGS_KEYS[] = {"source", "flags"};
static const char *const FLAG_KEYS[] = {"offset", "value"};
static const char *const CONSTANTS_KEYS[] = {"source", "constants"};
static const char *const CONSTANT_KEYS[] = {
    "address", "value", "unknown_mask", "source"};

#define NKEYS(a) (sizeof(a) / sizeof((a)[0]))

/* Accepted setup documents.  Table-driven so a new version is data, not a
 * new branch; the whitelist is shared by both versions. */
typedef struct {
    const char *schema_version;
    const char *kind;
} SetupFormat;

static const SetupFormat SETUP_FORMATS[] = {
    {IBMI_SETUP_SCHEMA_LEGACY, IBMI_SETUP_KIND_LEGACY},
    {IBMI_SETUP_SCHEMA_NEUTRAL, IBMI_SETUP_KIND_NEUTRAL},
    {IBMI_SETUP_SCHEMA_RECORD_BUFFERS, IBMI_SETUP_KIND_NEUTRAL},
};

static int setup_format_supported(const char *schema_version,
                                  const char *kind)
{
    size_t i;
    for (i = 0; i < NKEYS(SETUP_FORMATS); i++) {
        if (strcmp(schema_version, SETUP_FORMATS[i].schema_version) == 0
                && strcmp(kind, SETUP_FORMATS[i].kind) == 0) {
            return 1;
        }
    }
    return 0;
}

static int load_int_array(const Jv *obj, const char *key, uint32_t **out,
                          size_t *outlen, int64_t lo, int64_t hi,
                          char *err, size_t errlen)
{
    Jv *arr = jget(obj, key);
    uint32_t *v;
    size_t i;
    if (arr == NULL || arr->type != JV_ARR) {
        return fail(err, errlen, "setup %s is missing or not an array", key);
    }
    v = xmalloc(arr->n * sizeof(*v));
    if (v == NULL && arr->n != 0) {
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        if (arr->items[i]->type != JV_INT) {
            free(v);
            return fail(err, errlen, "setup %s[%zu] is not an integer",
                        key, i);
        }
        if (arr->items[i]->integer < lo || arr->items[i]->integer > hi) {
            free(v);
            return fail(err, errlen, "setup %s[%zu] is out of range",
                        key, i);
        }
        v[i] = (uint32_t)arr->items[i]->integer;
    }
    *out = v;
    *outlen = arr->n;
    return 0;
}

/* Optional memory.record_buffers: absent means no region (every setup
 * without emulator-owned record buffers).  A present field must be a
 * non-empty array of {address, length} objects, each inside the image and
 * disjoint from the others; malformed or null fields are hard errors. */
static int load_record_buffers(IbmiSetup *s, const Jv *memory,
                               char *err, size_t errlen)
{
    Jv *arr = jget(memory, "record_buffers");
    size_t i, j;
    if (arr == NULL) {
        return 0;
    }
    if (arr->type != JV_ARR) {
        return fail(err, errlen,
                    "setup memory.record_buffers is not an array");
    }
    if (arr->n == 0) {
        return fail(err, errlen, "setup memory.record_buffers is empty");
    }
    s->record_buffers = xmalloc(arr->n * sizeof(*s->record_buffers));
    if (s->record_buffers == NULL) {
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        Jv *item = arr->items[i];
        Jv *address = NULL;
        Jv *length = NULL;
        SetupBuffer *b = &s->record_buffers[i];
        if (jcheck_keys(item, RECORD_BUFFER_KEYS, NKEYS(RECORD_BUFFER_KEYS),
                        "record_buffer", err, errlen) != 0) {
            return -1;
        }
        address = jget(item, "address");
        if (address == NULL || address->type != JV_STR
                || parse_u64_hex(address->str, &b->address) != 0) {
            return fail(err, errlen, "setup record-buffer region %zu "
                        "address is missing or not a hex value", i);
        }
        length = jget(item, "length");
        if (length == NULL || length->type != JV_INT) {
            return fail(err, errlen, "setup record-buffer region %zu "
                        "length is missing or not an integer", i);
        }
        if (length->integer < 1 || length->integer > ((int64_t)1 << 31)) {
            return fail(err, errlen, "setup record-buffer region %zu "
                        "length is out of range", i);
        }
        b->length = (uint64_t)length->integer;
        if (b->address > s->memory_size
                || b->length > s->memory_size - b->address) {
            return fail(err, errlen, "setup record-buffer region %zu is "
                        "outside the image", i);
        }
        for (j = 0; j < i; j++) {
            const SetupBuffer *other = &s->record_buffers[j];
            if (b->address < other->address + other->length
                    && other->address < b->address + b->length) {
                return fail(err, errlen, "setup record-buffer region %zu "
                            "overlaps region %zu", i, j);
            }
        }
        s->nrecord_buffers = i + 1;
    }
    return 0;
}

static int load_setup(Jv *root, IbmiSetup **out, char *err, size_t errlen)
{
    IbmiSetup *s = xmalloc(sizeof(*s));
    Jv *v, *arr, *o;
    const char *str = NULL;
    const char *schema_version = NULL, *kind = NULL;
    int64_t i64 = 0;
    size_t i;

    if (s == NULL) {
        return fail(err, errlen, "out of memory");
    }
    if (root->type != JV_OBJ
            || jcheck_keys(root, ROOT_KEYS, NKEYS(ROOT_KEYS),
                           "root", err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    if (jget_str(root, "schema_version", &schema_version,
                 err, errlen) != 0
            || jget_str(root, "kind", &kind, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    if (!setup_format_supported(schema_version, kind)) {
        setup_free(s);
        return fail(err, errlen,
                    "setup schema_version %s with kind %s is not supported",
                    schema_version, kind);
    }
    if (jget_str(root, "program", &str, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    if (strlen(str) >= sizeof(s->program)) {
        setup_free(s);
        return fail(err, errlen, "setup program name is too long");
    }
    strcpy(s->program, str);
    if (jget_str(root, "object_sha256", &str, err, errlen) != 0
            || strlen(str) != 64) {
        setup_free(s);
        return fail(err, errlen, "setup object_sha256 is not 64 hex digits");
    }
    strcpy(s->object_sha256, str);
    v = jget(root, "engine");
    if (jrequire_type(v, JV_OBJ, "engine", err, errlen) != 0
            || jcheck_keys(v, ENGINE_KEYS, NKEYS(ENGINE_KEYS),
                           "engine", err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    for (i = 0; i < NKEYS(ENGINE_KEYS); i++) {
        if (jget(v, ENGINE_KEYS[i]) == NULL
                || jget(v, ENGINE_KEYS[i])->type != JV_STR) {
            setup_free(s);
            return fail(err, errlen, "setup engine.%s is missing",
                        ENGINE_KEYS[i]);
        }
    }

    v = jget(root, "memory");
    if (v == NULL || jcheck_keys(v, MEMORY_KEYS, NKEYS(MEMORY_KEYS),
                                 "memory", err, errlen) != 0
            || jget_range(v, "size", 1, (int64_t)1 << 31, &i64,
                          err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->memory_size = (uint64_t)i64;
    arr = jget(v, "runtime_regions");
    if (arr == NULL || arr->type != JV_ARR) {
        setup_free(s);
        return fail(err, errlen, "setup memory.runtime_regions missing");
    }
    s->regions = xmalloc(arr->n * sizeof(*s->regions));
    if (s->regions == NULL && arr->n != 0) {
        setup_free(s);
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        SetupRegion *r = &s->regions[i];
        s->nregions = i + 1;
        if (jcheck_keys(arr->items[i], REGION_KEYS, NKEYS(REGION_KEYS),
                        "runtime_region", err, errlen) != 0
                || jget_str(arr->items[i], "label", &str,
                            err, errlen) != 0
                || jget_u64(arr->items[i], "address", &r->address,
                            err, errlen) != 0
                || jget_range(arr->items[i], "length", 1, (int64_t)1 << 31,
                              &i64, err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        r->label = xstrdup(str);
        r->length = (uint32_t)i64;
        if (r->label == NULL) {
            setup_free(s);
            return fail(err, errlen, "out of memory");
        }
    }
    s->nregions = arr->n;
    if (load_record_buffers(s, v, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    o = jget(v, "pep_argument");
    if (o == NULL || jcheck_keys(o, PEP_KEYS, NKEYS(PEP_KEYS),
                                 "pep_argument", err, errlen) != 0
            || jget_u64(o, "address", &s->pep_address, err, errlen) != 0
            || jget_range(o, "length", 1, (int64_t)1 << 31, &i64,
                          err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->pep_length = (uint32_t)i64;
    if (jget_range(o, "register", 0, 31, &i64, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->pep_register = (uint32_t)i64;
    if (jget_range(o, "parameter_count", 0, 3, &i64, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->pep_count = (uint64_t)i64;
    arr = jget(o, "parameters");
    if (arr == NULL || arr->type != JV_ARR || arr->n != s->pep_count) {
        setup_free(s);
        return fail(err, errlen,
                    "setup pep_argument.parameters does not match count");
    }
    s->params = xmalloc(arr->n * sizeof(*s->params));
    if (s->params == NULL && arr->n != 0) {
        setup_free(s);
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        s->nparams = i + 1;
        if (arr->items[i]->type != JV_STR
                || decode_hex_bytes(arr->items[i]->str,
                                    &s->params[i].bytes,
                                    &s->params[i].len,
                                    err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        if (s->params[i].len == 0 || s->params[i].len > 8) {
            setup_free(s);
            return fail(err, errlen, "setup parameter %zu is not 1..8 bytes",
                        i);
        }
    }
    s->nparams = arr->n;
    o = jget(v, "init_space");
    if (o == NULL || jcheck_keys(o, INITSPACE_KEYS, NKEYS(INITSPACE_KEYS),
                                 "init_space", err, errlen) != 0
            || jget_u64(o, "address", &s->init_space, err, errlen) != 0
            || jget_range(o, "length", 1, (int64_t)1 << 31, &i64,
                          err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->init_space_length = (uint64_t)i64;

    v = jget(root, "runtime_layout");
    if (v == NULL || jcheck_keys(v, LAYOUT_KEYS, NKEYS(LAYOUT_KEYS),
                                 "runtime_layout", err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    {
        struct { const char *key; uint64_t *dst; } fields[] = {
            {"mem_size", &s->layout_mem_size},
            {"toc_base", &s->toc_base},
            {"descriptor_base", &s->descriptor_base},
            {"fd_table_base", &s->fd_table_base},
            {"descriptor_pool_base", &s->descriptor_pool_base},
            {"data_pool_base", &s->data_pool_base},
            {"stub_base", &s->stub_base},
            {"stack_base", &s->stack_base},
            {"local_base", &s->local_base},
        };
        for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            if (jget_u64(v, fields[i].key, fields[i].dst,
                         err, errlen) != 0) {
                setup_free(s);
                return -1;
            }
        }
    }
    if (jget_range(v, "local_stack_size", 0, (int64_t)1 << 31, &i64,
                   err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->local_stack_size = (uint64_t)i64;

    v = jget(root, "initial_state");
    if (v == NULL || jcheck_keys(v, INITIAL_KEYS, NKEYS(INITIAL_KEYS),
                                 "initial_state", err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    arr = jget(v, "gpr");
    if (arr == NULL || arr->type != JV_ARR) {
        setup_free(s);
        return fail(err, errlen, "setup initial_state.gpr missing");
    }
    for (i = 0; i < arr->n; i++) {
        uint64_t value = 0;
        if (jcheck_keys(arr->items[i], GPR_KEYS, NKEYS(GPR_KEYS),
                        "initial_state.gpr", err, errlen) != 0
                || jget_range(arr->items[i], "reg", 0, 31, &i64,
                              err, errlen) != 0
                || jget_u64(arr->items[i], "value", &value,
                            err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        if (s->gpr_set[i64]) {
            setup_free(s);
            return fail(err, errlen, "setup gpr r%lld listed twice",
                        (long long)i64);
        }
        if ((uint32_t)i64 == s->pep_register) {
            setup_free(s);
            return fail(err, errlen,
                        "setup lists the PEP argument register r%u",
                        s->pep_register);
        }
        s->gpr[i64] = value;
        s->gpr_set[i64] = 1;
    }
    if (jget_u64(v, "lr", &s->lr, err, errlen) != 0
            || jget_u64(v, "ctr", &s->ctr, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    {
        uint32_t *list = NULL;
        size_t n = 0, j;
        if (load_int_array(v, "cr_unknown", &list, &n, 0, 7,
                           err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        for (j = 0; j < n; j++) {
            s->cr_unknown_mask |= (uint32_t)1 << list[j];
        }
        free(list);
        if (load_int_array(v, "cr_so_unknown", &list, &n, 0, 7,
                           err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        for (j = 0; j < n; j++) {
            s->cr_so_unknown_mask |= (uint32_t)1 << list[j];
        }
        free(list);
        if (load_int_array(v, "xer_unknown", &list, &n, 32, 63,
                           err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        for (j = 0; j < n; j++) {
            s->xer_unknown_mask |= (uint64_t)1 << (list[j] - 32);
        }
        free(list);
        if (load_int_array(v, "xer_unmodelled_bits", &list, &n, 32, 63,
                           err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        for (j = 0; j < n; j++) {
            s->xer_unmodelled_mask |= (uint64_t)1 << (list[j] - 32);
        }
        free(list);
    }
    o = jget(v, "stack_save");
    if (o == NULL || jcheck_keys(o, SAVE_KEYS, NKEYS(SAVE_KEYS),
                                 "stack_save", err, errlen) != 0
            || jget_range(o, "register", 0, 31, &i64, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->save_register = (uint32_t)i64;
    if (jget_range(o, "offset", 0, (int64_t)1 << 30, &i64,
                   err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->save_offset = (uint32_t)i64;
    if (jget_u64(o, "value", &s->save_value, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }

    v = jget(root, "unknown_policy");
    if (v == NULL || jcheck_keys(v, POLICY_KEYS, NKEYS(POLICY_KEYS),
                                 "unknown_policy", err, errlen) != 0
            || jget_bool(v, "object_unmapped_header", &s->pol_unmapped,
                         err, errlen) != 0
            || jget_bool(v, "static_page", &s->pol_static,
                         err, errlen) != 0
            || jget_bool(v, "stacks", &s->pol_stacks,
                         err, errlen) != 0
            || jget_bool(v, "pep_argument", &s->pol_pep,
                         err, errlen) != 0) {
        setup_free(s);
        return -1;
    }

    v = jget(root, "activation");
    if (v == NULL || jcheck_keys(v, ACTIVATION_KEYS, NKEYS(ACTIVATION_KEYS),
                                 "activation", err, errlen) != 0
            || jget_u64(v, "static_address", &s->act_static,
                        err, errlen) != 0
            || jget_range(v, "static_size", 0, (int64_t)1 << 31, &i64,
                          err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->act_static_size = (uint64_t)i64;
    s->act_static_initialized = 1;
    {
        Jv *initialized = jget(v, "static_initialized");
        if (initialized != NULL) {
            if (initialized->type != JV_BOOL) {
                setup_free(s);
                return fail(err, errlen, "setup activation."
                            "static_initialized is not a boolean");
            }
            s->act_static_initialized = initialized->boolean;
        }
    }
    arr = jget(v, "known_static_writes");
    if (arr == NULL || arr->type != JV_ARR) {
        setup_free(s);
        return fail(err, errlen, "setup known_static_writes missing");
    }
    s->writes = xmalloc(arr->n * sizeof(*s->writes));
    if (s->writes == NULL && arr->n != 0) {
        setup_free(s);
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        SetupWrite *w = &s->writes[i];
        s->nwrites = i + 1;
        if (jcheck_keys(arr->items[i], WRITE_KEYS, NKEYS(WRITE_KEYS),
                        "known_static_write", err, errlen) != 0
                || jget_range(arr->items[i], "offset", 0,
                              (int64_t)1 << 31, &i64, err, errlen) != 0
                || jget_str(arr->items[i], "bytes", &str,
                            err, errlen) != 0
                || jget_str(arr->items[i], "source", &str,
                            err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        w->offset = (uint32_t)i64;
        {
            const char *bytes = NULL, *source = NULL;
            if (jget_str(arr->items[i], "bytes", &bytes,
                         err, errlen) != 0
                    || jget_str(arr->items[i], "source", &source,
                                err, errlen) != 0
                    || decode_hex_bytes(bytes, &w->bytes, &w->len,
                                        err, errlen) != 0) {
                setup_free(s);
                return -1;
            }
            w->source = xstrdup(source);
            if (w->source == NULL) {
                setup_free(s);
                return fail(err, errlen, "out of memory");
            }
        }
    }
    s->nwrites = arr->n;
    if (load_int_array(v, "init_unknown", &s->init_unknown,
                       &s->ninit_unknown, 0, (int64_t)1 << 31,
                       err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    arr = jget(v, "init_resolved");
    if (arr == NULL || arr->type != JV_ARR) {
        setup_free(s);
        return fail(err, errlen, "setup init_resolved missing");
    }
    s->resolved = xmalloc(arr->n * sizeof(*s->resolved));
    if (s->resolved == NULL && arr->n != 0) {
        setup_free(s);
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        uint64_t value = 0;
        s->nresolved = i + 1;
        if (jcheck_keys(arr->items[i], RESOLVED_KEYS, NKEYS(RESOLVED_KEYS),
                        "init_resolved", err, errlen) != 0
                || jget_range(arr->items[i], "offset", 0,
                              (int64_t)1 << 31, &i64, err, errlen) != 0
                || jget_u64(arr->items[i], "value", &value,
                            err, errlen) != 0
                || value > 0xFF) {
            setup_free(s);
            return fail(err, errlen, "setup init_resolved entry is invalid");
        }
        s->resolved[i].offset = (uint32_t)i64;
        s->resolved[i].value = (uint8_t)value;
    }
    s->nresolved = arr->n;
    arr = jget(v, "init_space_pointers");
    if (arr == NULL || arr->type != JV_ARR) {
        setup_free(s);
        return fail(err, errlen, "setup init_space_pointers missing");
    }
    s->space = xmalloc(arr->n * sizeof(*s->space));
    if (s->space == NULL && arr->n != 0) {
        setup_free(s);
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        s->nspace = i + 1;
        if (jcheck_keys(arr->items[i], SPACE_KEYS, NKEYS(SPACE_KEYS),
                        "init_space_pointer", err, errlen) != 0
                || jget_range(arr->items[i], "offset", 0,
                              (int64_t)1 << 31, &i64, err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        s->space[i].offset = (uint32_t)i64;
        if (jget_range(arr->items[i], "space_offset", 0,
                       (int64_t)1 << 31, &i64, err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        s->space[i].space_offset = (uint32_t)i64;
    }
    s->nspace = arr->n;

    v = jget(root, "startup_flags");
    if (v == NULL || jcheck_keys(v, FLAGS_KEYS, NKEYS(FLAGS_KEYS),
                                 "startup_flags", err, errlen) != 0
            || jget_str(v, "source", &str, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->flags_source = xstrdup(str);
    arr = jget(v, "flags");
    if (s->flags_source == NULL || arr == NULL || arr->type != JV_ARR) {
        setup_free(s);
        return fail(err, errlen, "setup startup_flags.flags missing");
    }
    s->flags = xmalloc(arr->n * sizeof(*s->flags));
    if (s->flags == NULL && arr->n != 0) {
        setup_free(s);
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        s->nflags = i + 1;
        if (jcheck_keys(arr->items[i], FLAG_KEYS, NKEYS(FLAG_KEYS),
                        "startup_flag", err, errlen) != 0
                || jget_range(arr->items[i], "offset", 0,
                              (int64_t)1 << 31, &i64, err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        s->flags[i].offset = (uint32_t)i64;
        if (jget_range(arr->items[i], "value", 0, 255, &i64,
                       err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        s->flags[i].value = (uint8_t)i64;
    }
    s->nflags = arr->n;

    v = jget(root, "system_constants");
    if (v == NULL || jcheck_keys(v, CONSTANTS_KEYS, NKEYS(CONSTANTS_KEYS),
                                 "system_constants", err, errlen) != 0
            || jget_str(v, "source", &str, err, errlen) != 0) {
        setup_free(s);
        return -1;
    }
    s->constants_source = xstrdup(str);
    arr = jget(v, "constants");
    if (s->constants_source == NULL || arr == NULL || arr->type != JV_ARR) {
        setup_free(s);
        return fail(err, errlen, "setup system_constants.constants missing");
    }
    s->constants = xmalloc(arr->n * sizeof(*s->constants));
    if (s->constants == NULL && arr->n != 0) {
        setup_free(s);
        return fail(err, errlen, "out of memory");
    }
    for (i = 0; i < arr->n; i++) {
        SetupConstant *c = &s->constants[i];
        const char *source = NULL;
        s->nconstants = i + 1;
        if (jcheck_keys(arr->items[i], CONSTANT_KEYS,
                        NKEYS(CONSTANT_KEYS), "system_constant",
                        err, errlen) != 0
                || jget_u64(arr->items[i], "address", &c->address,
                            err, errlen) != 0
                || jget_u64(arr->items[i], "value", &c->value,
                            err, errlen) != 0
                || jget_u64(arr->items[i], "unknown_mask", &c->mask,
                            err, errlen) != 0
                || jget_str(arr->items[i], "source", &source,
                            err, errlen) != 0) {
            setup_free(s);
            return -1;
        }
        c->source = xstrdup(source);
        if (c->source == NULL) {
            setup_free(s);
            return fail(err, errlen, "out of memory");
        }
    }
    s->nconstants = arr->n;
    *out = s;
    return 0;
}

int ibmi_setup_parse(const char *text, size_t length, IbmiSetup **out,
                     char *err, size_t errlen)
{
    Jv *root = NULL;
    IbmiSetup *setup = NULL;
    JvDoc *doc = jv_doc_begin(length);
    if (doc == NULL) {
        return fail(err, errlen, "setup JSON: out of memory");
    }
    if (jp_parse(text, length, &root, err, errlen) != 0
            || doc->failed) {
        jv_doc_end(doc);
        if (err == NULL || errlen == 0 || err[0] == '\0') {
            return fail(err, errlen, "setup JSON: out of memory");
        }
        return -1;
    }
    if (load_setup(root, &setup, err, errlen) != 0) {
        jv_doc_end(doc);
        return -1;
    }
    jv_doc_end(doc);
    *out = setup;
    return 0;
}

int ibmi_setup_load_verified(const char *path, const char *trusted_sha256,
                             IbmiSetup **out, char *err, size_t errlen)
{
    uint8_t *text = NULL;
    size_t len = 0;
    char digest[65];
    int rc;
    if (read_file(path, &text, &len, err, errlen) != 0) {
        return -1;
    }
    if (trusted_sha256 != NULL) {
        if (strlen(trusted_sha256) != 64) {
            free(text);
            return fail(err, errlen,
                        "trusted setup sha256 is not 64 hex digits");
        }
        sha256_hex(text, len, digest);
        if (strcmp(digest, trusted_sha256) != 0) {
            free(text);
            return fail(err, errlen,
                        "setup sha256 does not match the trusted digest "
                        "(trusted %s, file %s)", trusted_sha256, digest);
        }
    }
    rc = ibmi_setup_parse((const char *)text, len, out, err, errlen);
    free(text);
    return rc;
}

int ibmi_setup_load(const char *path, IbmiSetup **out,
                    char *err, size_t errlen)
{
    return ibmi_setup_load_verified(path, NULL, out, err, errlen);
}

void ibmi_setup_free(IbmiSetup *setup)
{
    setup_free(setup);
}

uint64_t ibmi_setup_memory_size(const IbmiSetup *setup)
{
    return setup != NULL ? setup->memory_size : 0u;
}

int ibmi_setup_set_memory_size(IbmiSetup *setup, uint64_t memory_size,
                               char *err, size_t errlen)
{
    if (setup == NULL || memory_size < setup->memory_size) {
        return fail(err, errlen, "setup memory size cannot shrink below %llu",
                    setup != NULL ? (unsigned long long)setup->memory_size
                                  : 0ull);
    }
    setup->memory_size = memory_size;
    return 0;
}

int ibmi_setup_set_pep_args(IbmiSetup *setup, const uint8_t *const *args,
                            const size_t *lens, size_t count,
                            char *err, size_t errlen)
{
    SetupParam *params;
    size_t i;
    if (setup == NULL || args == NULL || lens == NULL || count == 0
            || count > 16) {
        return fail(err, errlen, "PEP argument count must be 1..16");
    }
    params = calloc(count, sizeof(*params));
    if (params == NULL) {
        return fail(err, errlen, "out of memory for PEP arguments");
    }
    for (i = 0; i < count; i++) {
        if (args[i] == NULL || lens[i] == 0 || lens[i] > 65536u) {
            size_t j;
            for (j = 0; j < i; j++) {
                free(params[j].bytes);
            }
            free(params);
            return fail(err, errlen, "PEP argument %zu must be 1..65536 bytes", i);
        }
        params[i].bytes = xmalloc(lens[i]);
        if (params[i].bytes == NULL) {
            size_t j;
            for (j = 0; j < i; j++) {
                free(params[j].bytes);
            }
            free(params);
            return fail(err, errlen, "out of memory for PEP argument");
        }
        memcpy(params[i].bytes, args[i], lens[i]);
        params[i].len = lens[i];
    }
    for (i = 0; i < setup->nparams; i++) {
        free(setup->params[i].bytes);
    }
    free(setup->params);
    setup->params = params;
    setup->nparams = count;
    setup->pep_count = count;
    {
        uint64_t needed = 0x280u;
        for (i = 0; i < count; i++) {
            if (lens[i] > 16u) {
                needed += ((uint64_t)lens[i] + 15u) & ~(uint64_t)15u;
            }
        }
        if (needed > setup->pep_length) {
            uint64_t aligned = (needed + 4095u) & ~(uint64_t)4095u;
            if (aligned <= UINT32_MAX && setup->pep_address <= setup->memory_size
                    && aligned <= setup->memory_size - setup->pep_address) {
                setup->pep_length = (uint32_t)aligned;
            }
        }
    }
    return 0;
}

int ibmi_setup_pep_arg_layout(const IbmiSetup *setup, size_t index,
                              uint64_t *addr_out, size_t *len_out)
{
    uint64_t extra_val;
    size_t i;
    if (setup == NULL || index >= setup->nparams) return -1;
    extra_val = setup->pep_address + 0x280u;
    for (i = 0; i <= index; i++) {
        uint64_t desc = setup->pep_address + 0x80u + 0x20u * i;
        uint64_t val = (setup->params[i].len <= 16u) ? (desc + 0x10u) : extra_val;
        if (setup->params[i].len > 16u) {
            extra_val += (setup->params[i].len + 15u) & ~(uint64_t)15u;
        }
        if (i == index) {
            if (addr_out != NULL) *addr_out = val;
            if (len_out != NULL) *len_out = setup->params[i].len;
            return 0;
        }
    }
    return -1;
}

int ibmi_setup_set_pep_arg(IbmiSetup *setup, const uint8_t *bytes, size_t len,
                           char *err, size_t errlen)
{
    if (setup == NULL || bytes == NULL || len == 0 || len > 8) {
        return fail(err, errlen, "PEP argument must be 1..8 bytes");
    }
    return ibmi_setup_set_pep_args(setup, &bytes, &len, 1, err, errlen);
}

/* ------------------------------------------------------------------ */
/* loaded image                                                        */

typedef IbmiImageTag ImageTag;

typedef struct {
    size_t member;
    uint64_t start;
    uint64_t end;
    char label[128];
} ImageSpan;

static int image_constant_cmp(const void *a, const void *b)
{
    const IbmiImageConstant *x = a;
    const IbmiImageConstant *y = b;
    if (x->address < y->address) return -1;
    if (x->address > y->address) return 1;
    return 0;
}

typedef struct {
    uint8_t *mem;
    size_t size;
    uint8_t *unknown;
    IbmiImageTag *tags;
    size_t ntags;
    size_t captags;
    uint64_t *unknown_tag_blocks;
    size_t n_unknown_tags;
    IbmiImageRange *protected_ranges;
    size_t n_protected;
    uint64_t *opaque_blocks;
    size_t n_opaque;
    IbmiImageConstant *constants;
    size_t nconstants;
    IbmiImageBoundary *boundaries;
    size_t nboundaries;
    int owns_memory;
    const ImageSpan *write_spans;
    size_t n_write_spans;
    size_t write_member;
    IbmiImageRange *load_spans;
    size_t n_load_spans;
    size_t cap_load_spans;
    uint64_t static_data;
    uint64_t object_base;
    int static_initialized;
    uint64_t static_page_end;
    uint64_t entry_pc;
    uint64_t code_base;
    int pep;
    uint64_t gpr[32];
    uint64_t lr;
    uint64_t ctr;
    uint32_t cr_unknown_mask;
    uint32_t cr_so_unknown_mask;
    uint64_t xer_unknown_mask;
    uint64_t xer_unmodelled_mask;
    int tag_reg_known;
    uint64_t tag_reg;
    char object_sha256[65];
    char program_name[128];
    char program_kind[32];
    char object_label[256];
    IbmiImageView view;
} IbmiLoaded;

static int text_to_ascii(const IbmiText *text, char *buf, size_t len,
                         const char *what, char *err, size_t errlen)
{
    size_t i;
    if (text == NULL || text->len == 0) {
        return fail(err, errlen, "%s has no text", what);
    }
    if (text->len >= len) {
        return fail(err, errlen, "%s is too long", what);
    }
    for (i = 0; i < text->len; i++) {
        uint32_t cp = text->cp[i];
        if (cp < 0x20 || cp > 0x7E) {
            return fail(err, errlen, "%s is not printable ASCII", what);
        }
        buf[i] = (char)cp;
    }
    buf[text->len] = '\0';
    return 0;
}

size_t ibmi_image_entries(const IbmiObj *obj, IbmiEntry out[2])
{
    size_t n = 0, i;
    if (obj == NULL) {
        return 0;
    }
    for (i = 0; i < obj->nprocedures; i++) {
        const IbmiProcedure *p = &obj->procedures[i];
        if (p->proc_type == 3 && p->code_file_offset >= 0) {
            snprintf(out[n].name, sizeof(out[n].name), "PEP");
            out[n].pc = (uint64_t)p->code_file_offset;
            out[n].is_pep = 1;
            n++;
            break;
        }
    }
    for (i = 0; i < obj->nprocedures; i++) {
        const IbmiProcedure *p = &obj->procedures[i];
        if (p->proc_type != 3 && p->code_file_offset >= 0) {
            char name[64];
            if (p->name != NULL) {
                size_t k;
                for (k = 0; k < p->name->len && k + 1 < sizeof(name); k++) {
                    uint32_t cp = p->name->cp[k];
                    name[k] = (cp >= 0x20 && cp <= 0x7E)
                                  ? (char)cp : '_';
                }
                name[k] = '\0';
            } else {
                snprintf(name, sizeof(name), "proc0");
            }
            snprintf(out[n].name, sizeof(out[n].name), "%s", name);
            out[n].pc = (uint64_t)p->code_file_offset;
            out[n].is_pep = 0;
            n++;
            break;
        }
    }
    return n;
}

static uint64_t rd_be(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < n; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static uint64_t mem_u64(const IbmiLoaded *im, uint64_t addr)
{
    return rd_be(im->mem + addr, 8);
}

static int map_lookup(const IbmiMap *map, uint64_t key, uint64_t *out)
{
    size_t i;
    for (i = 0; i < map->n; i++) {
        if ((uint64_t)map->v[i].key == key) {
            *out = map->v[i].value;
            return 1;
        }
    }
    return 0;
}

static int resolve_addr(const IbmiObj *obj, IbmiAddr a, uint64_t *out)
{
    uint64_t page, off;
    if (a.raw == 0) {
        return 0;
    }
    page = (a.raw >> 24) & 0xFFFFFFFFFFULL;
    off = a.raw & 0xFFFFFFULL;
    if (!map_lookup(&obj->bases, page, out)) {
        return 0;
    }
    *out += off;
    return 1;
}

static int write_span_check(const ImageSpan *spans, size_t n_spans,
                            size_t member, uint64_t addr, size_t len,
                            const char *what, char *err, size_t errlen)
{
    size_t i;
    if (len == 0) return 0;
    if (addr > UINT64_MAX - len) return fail(err, errlen,
                                             "%s address overflows", what);
    for (i = 0; i < n_spans; i++) {
        if (spans[i].member == member && addr >= spans[i].start
                && addr + len <= spans[i].end) return 0;
    }
    return fail(err, errlen, "%s at 0x%llx+%zu is outside activation %zu spans",
                what, (unsigned long long)addr, len, member);
}

static int image_write_span_check(const IbmiLoaded *im, uint64_t addr,
                                  size_t len, const char *what,
                                  char *err, size_t errlen)
{
    if (im->n_write_spans == 0) return 0;
    return write_span_check(im->write_spans, im->n_write_spans,
                            im->write_member, addr, len, what, err, errlen);
}

static int image_load_span_add(IbmiLoaded *im, uint64_t start, uint64_t length,
                               uint64_t mem_size, char *err, size_t errlen)
{
    IbmiImageRange *grown;
    size_t next;
    if (length == 0) {
        return 0;
    }
    if (start > mem_size || length > mem_size - start) {
        return fail(err, errlen, "load span is outside the image");
    }
    if (im->n_load_spans == im->cap_load_spans) {
        next = im->cap_load_spans == 0 ? 16 : im->cap_load_spans * 2;
        if (next < im->cap_load_spans
                || next > SIZE_MAX / sizeof(*grown)) {
            return fail(err, errlen, "too many load spans");
        }
        grown = xrealloc(im->load_spans, next * sizeof(*grown));
        if (grown == NULL) {
            return fail(err, errlen, "out of memory for load spans");
        }
        im->load_spans = grown;
        im->cap_load_spans = next;
    }
    im->load_spans[im->n_load_spans].start = start;
    im->load_spans[im->n_load_spans].end = start + length;
    im->n_load_spans++;
    return 0;
}

static int image_collect_load_spans(IbmiLoaded *im, const IbmiObj *obj,
                                    const IbmiSetup *s, uint64_t object_base,
                                    char *err, size_t errlen)
{
    size_t i;
    uint64_t desc_len;
    uint64_t mem_size = (uint64_t)im->size;
    if (im->n_write_spans != 0) {
        for (i = 0; i < im->n_write_spans; i++) {
            const ImageSpan *span = &im->write_spans[i];
            if (span->end <= span->start) {
                continue;
            }
            if (image_load_span_add(im, span->start, span->end - span->start,
                                    mem_size, err, errlen) != 0) {
                return -1;
            }
        }
        return 0;
    }
    if (image_load_span_add(im, object_base, (uint64_t)obj->size, mem_size,
                            err, errlen) != 0) {
        return -1;
    }
    if (im->static_page_end > im->static_data
            && image_load_span_add(im, im->static_data,
                                   im->static_page_end - im->static_data,
                                   mem_size, err, errlen) != 0) {
        return -1;
    }
    for (i = 0; i < s->nregions; i++) {
        const SetupRegion *r = &s->regions[i];
        uint64_t len = r->length;
        if (r->address == s->descriptor_base
                && obj->module_constants_size > len) {
            len = obj->module_constants_size;
        }
        if (image_load_span_add(im, r->address, len, mem_size, err,
                                errlen) != 0) {
            return -1;
        }
    }
    for (i = 0; i < s->nrecord_buffers; i++) {
        if (image_load_span_add(im, s->record_buffers[i].address,
                                s->record_buffers[i].length, mem_size, err,
                                errlen) != 0) {
            return -1;
        }
    }
    if (image_load_span_add(im, s->pep_address, s->pep_length, mem_size,
                            err, errlen) != 0
            || image_load_span_add(im, s->init_space, s->init_space_length,
                                   mem_size, err, errlen) != 0) {
        return -1;
    }
    if (s->local_base < s->stack_base || s->local_base > mem_size
            || s->local_stack_size > mem_size - s->local_base) {
        return fail(err, errlen, "stack-pools range is invalid");
    }
    desc_len = s->local_base + s->local_stack_size - s->stack_base;
    return image_load_span_add(im, s->stack_base, desc_len, mem_size, err,
                               errlen);
}

static int pool_address(uint64_t base, uint64_t ordinal, uint32_t addend,
                        uint64_t *out, const char *what,
                        char *err, size_t errlen)
{
    if (base > UINT64_MAX - addend
            || ordinal > (UINT64_MAX - base - addend) / 16) {
        return fail(err, errlen, "%s address overflows", what);
    }
    *out = base + ordinal * 16 + addend;
    return 0;
}

static int raw_write(IbmiLoaded *im, uint64_t addr,
                     uint64_t value, unsigned n, const char *what,
                     char *err, size_t errlen)
{
    unsigned i;
    if (addr > im->size || n > im->size - addr) {
        return fail(err, errlen, "%s at 0x%llx+%u is outside the image",
                    what, (unsigned long long)addr, n);
    }
    if (image_write_span_check(im, addr, n, what, err, errlen) != 0) return -1;
    for (i = 0; i < n; i++) {
        im->mem[addr + i] = (uint8_t)(value >> (8 * (n - 1 - i)));
    }
    return 0;
}

static int tag_find(const IbmiLoaded *im, uint64_t block)
{
    size_t i;
    for (i = 0; i < im->ntags; i++) {
        if (im->tags[i].block == block) {
            return (int)i;
        }
    }
    return -1;
}

static int tag_set(IbmiLoaded *im, uint64_t addr, uint64_t tag,
                   char *err, size_t errlen)
{
    uint64_t block = addr & ~(uint64_t)0xF;
    int at = tag_find(im, block);
    if (at >= 0) {
        im->tags[at].tag = tag;
        return 0;
    }
    if (im->ntags == im->captags) {
        size_t next = im->captags == 0 ? 16 : im->captags * 2;
        ImageTag *g;
        if (next < im->captags || next > SIZE_MAX / sizeof(*g)) {
            return fail(err, errlen, "too many tags");
        }
        g = xrealloc(im->tags, next * sizeof(*g));
        if (g == NULL) {
            return fail(err, errlen, "out of memory for tags");
        }
        im->tags = g;
        im->captags = next;
    }
    {
        im->tags[im->ntags].block = block;
        im->tags[im->ntags].tag = tag;
        im->ntags++;
    }
    return 0;
}

static void tag_clear(IbmiLoaded *im, uint64_t block)
{
    int at = tag_find(im, block);
    if (at >= 0) {
        memmove(&im->tags[at], &im->tags[at + 1],
                (im->ntags - (size_t)at - 1) * sizeof(*im->tags));
        im->ntags--;
    }
}

/* Interpreter.write_bytes: write, clear unknown bits, drop every touched
 * tag (ppc_as.py:776-792). */
static int image_store(IbmiLoaded *im, uint64_t addr, uint64_t value,
                       unsigned n, const char *what, char *err, size_t errlen)
{
    uint64_t first, last, block;
    unsigned i;
    if (addr > im->size || n > im->size - addr) {
        return fail(err, errlen, "%s at 0x%llx+%u is outside the image",
                    what, (unsigned long long)addr, n);
    }
    if (image_write_span_check(im, addr, n, what, err, errlen) != 0) return -1;
    for (i = 0; i < n; i++) {
        im->mem[addr + i] = (uint8_t)(value >> (8 * (n - 1 - i)));
        im->unknown[addr + i] = 0;
    }
    if (n == 0) {
        return 0;
    }
    first = addr & ~(uint64_t)0xF;
    last = (addr + n - 1) & ~(uint64_t)0xF;
    for (block = first; block <= last; block += 16) {
        tag_clear(im, block);
    }
    return 0;
}

/* Interpreter.write_bytes for any length (a 128-byte activation write does
 * not fit a uint64_t). */
static int image_store_bytes(IbmiLoaded *im, uint64_t addr,
                             const uint8_t *data, size_t n,
                             const char *what, char *err, size_t errlen)
{
    uint64_t first, last, block;
    if (addr > im->size || n > im->size - addr) {
        return fail(err, errlen, "%s at 0x%llx+%zu is outside the image",
                    what, (unsigned long long)addr, n);
    }
    if (image_write_span_check(im, addr, n, what, err, errlen) != 0) return -1;
    if (n == 0) {
        return 0;
    }
    memcpy(im->mem + addr, data, n);
    memset(im->unknown + addr, 0, n);
    first = addr & ~(uint64_t)0xF;
    last = (addr + n - 1) & ~(uint64_t)0xF;
    for (block = first; block <= last; block += 16) {
        tag_clear(im, block);
    }
    return 0;
}

static void mark_unknown(IbmiLoaded *im, uint64_t start, uint64_t end)
{
    uint64_t a;
    if (start > im->size) {
        start = im->size;
    }
    if (end > im->size) {
        end = im->size;
    }
    for (a = start; a < end; a++) {
        im->unknown[a] = 1;
    }
}

/* The page directory must account for the file exactly: 0x1000 plus the
 * sum of the page lengths equals the object size (ibmi_obj.py:290-336).
 * ibmi_obj_parse silently ends the directory at the first page that runs
 * past the file, so the loader re-checks the raw directory before using the
 * parsed pages; a truncated object is a clean error, never a short image. */
static int validate_page_directory(const IbmiObj *obj, char *err,
                                   size_t errlen)
{
    static const size_t candidates[] = {0x280, 0x290, 0x2a0, 0x2b0};
    size_t c;
    for (c = 0; c < sizeof(candidates) / sizeof(candidates[0]); c++) {
        size_t off = candidates[c];
        uint64_t total = 0x1000;
        unsigned count = 0;
        while (count < 256 && off + 16 <= obj->size) {
            uint64_t len1 = rd_be(obj->data + off, 4);
            uint64_t len2 = rd_be(obj->data + off + 4, 4);
            uint64_t page_raw = rd_be(obj->data + off + 8, 8);
            if (len1 == 0 || (page_raw >> 24) == 0 || len1 != len2) {
                break;
            }
            total += len1;
            off += 16;
            count++;
        }
        if (count == 0) {
            continue;
        }
        if (total != obj->size) {
            return fail(err, errlen, "page directory declares 0x%llx bytes "
                        "but the object file has 0x%llx (truncated or "
                        "overlong object)", (unsigned long long)total,
                        (unsigned long long)obj->size);
        }
        return 0;
    }
    return fail(err, errlen, "the object has no page directory");
}

static int find_static_base(const IbmiObj *obj, uint64_t *out,
                            int *initialized)
{
    size_t i;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (strcmp(imp->kind, "static") == 0 && imp->target_file >= 0) {
            *out = (uint64_t)imp->target_file;
            *initialized = 1;
            return 1;
        }
    }
    /* No PBV relocation initializes the runtime static pointer.  The
     * object's static base still names the static page and is the address
     * the setup must carry, but the pointer itself starts uninitialized
     * (ART801). */
    *out = (uint64_t)obj->static_base;
    *initialized = 0;
    return obj->static_base != 0;
}

static uint64_t pbv_data_stub_ordinal(const IbmiObj *obj, uint64_t ordinal)
{
    int collides = 0;
    uint64_t max_proc = 0u;
    size_t pk;
    for (pk = 0u; pk < obj->npbv_imports; pk++) {
        if (strcmp(obj->pbv_imports[pk].kind, "procedure") == 0
                && obj->pbv_imports[pk].ordinal > 0) {
            uint64_t po = (uint64_t)obj->pbv_imports[pk].ordinal;
            if (po > max_proc) max_proc = po;
            if (po == ordinal) collides = 1;
        }
    }
    return collides ? (max_proc + ordinal) : ordinal;
}

static int build_toc(IbmiLoaded *im, const IbmiObj *obj,
                     const IbmiSetup *s, int skip_obj_desc_toc,
                     char *err, size_t errlen)
{
    size_t i;
    uint64_t fd_count = 0;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        uint64_t ordinal = imp->ordinal > 0 ? (uint64_t)imp->ordinal : 0;
        uint64_t value = 0;
        if (imp->toc_offset < 0) {
            continue;
        }
        if (strcmp(imp->kind, "static") == 0) {
            value = imp->target_file >= 0 ? (uint64_t)imp->target_file
                                          : im->static_data;
            if (imp->target_file >= 0) {
                value += im->object_base;
            }
        } else if (strcmp(imp->kind, "procedure") == 0) {
            uint64_t code = 0;
            if (pool_address(s->stub_base, ordinal, 0, &code,
                             "import stub", err, errlen) != 0
                    || pool_address(s->descriptor_pool_base, fd_count, 0,
                                    &value, "import descriptor",
                                    err, errlen) != 0) return -1;
            if (raw_write(im, value, s->toc_base, 8,
                          "import descriptor", err, errlen) != 0
                    || raw_write(im, value + 8, code, 8,
                                 "import descriptor code", err, errlen) != 0) {
                return -1;
            }
            fd_count++;
        } else {
            if (pool_address(s->data_pool_base, ordinal, imp->addend,
                             &value, "import data-pool", err, errlen) != 0)
                return -1;
            if (imp->reloc_type == 0x0100) {
                uint64_t code = 0;
                uint64_t stub_ord = pbv_data_stub_ordinal(obj, (uint64_t)ordinal);
                if (pool_address(s->stub_base, stub_ord, 0, &code,
                                 "data import stub", err, errlen) != 0)
                    return -1;
                if (raw_write(im, value, s->toc_base, 8,
                              "data descriptor", err, errlen) != 0
                        || raw_write(im, value + 8, code, 8,
                                     "data descriptor code",
                                     err, errlen) != 0) {
                    return -1;
                }
            }
        }
        if (raw_write(im,
                      s->toc_base + (uint64_t)imp->toc_offset, value, 8,
                      "TOC slot", err, errlen) != 0) {
            return -1;
        }
    }
    if (!skip_obj_desc_toc && obj->descriptor_toc_offset >= 0) {
        if (raw_write(im,
                      s->toc_base + (uint64_t)obj->descriptor_toc_offset,
                      s->descriptor_base, 8,
                      "activation descriptor slot", err, errlen) != 0) {
            return -1;
        }
    }
    return 0;
}

static int build_descriptor(IbmiLoaded *im, const IbmiObj *obj,
                            const IbmiSetup *s, uint64_t *code_out,
                            char *err, size_t errlen)
{
    uint64_t static_base = 0, code = 0;
    uint32_t static_size = 0, pep_type = 0, pep_count = 0;
    uint64_t pep_tag = 0;
    int have_static = 0;
    if (obj->proc_import_code >= 0) {
        code = im->object_base + (uint64_t)obj->proc_import_code;
    }
    if (obj->has_activation && obj->activation.has_pep) {
        const IbmiPepDescriptor *pep = &obj->activation.pep_desc;
        uint64_t v;
        if (resolve_addr(obj, pep->static_ptr, &v)) {
            static_base = im->object_base + v;
            have_static = 1;
        }
        static_size = pep->static_size;
        if (resolve_addr(obj, pep->code_ptr, &v)) {
            code = im->object_base + v;
        }
        pep_type = pep->pep_type;
        pep_count = pep->pep_count;
        pep_tag = pep->pep_tag;
    }
    if (!have_static) {
        static_base = im->static_data;
    }
    if (raw_write(im, s->descriptor_base, static_base, 8,
                  "descriptor static base", err, errlen) != 0
            || raw_write(im, s->descriptor_base + 8,
                         static_size, 4, "descriptor static size",
                         err, errlen) != 0
            || raw_write(im, s->descriptor_base + 12, 0, 4,
                         "descriptor reserved", err, errlen) != 0
            || raw_write(im, s->descriptor_base + 16, code, 8,
                         "descriptor code", err, errlen) != 0
            || raw_write(im, s->descriptor_base + 24, 0, 8,
                         "descriptor reserved", err, errlen) != 0) {
        return -1;
    }
    if (obj->has_message) {
        if (raw_write(im, s->descriptor_base + 32,
                      im->object_base + obj->message.file_offset, 8,
                      "descriptor message",
                      err, errlen) != 0
                || raw_write(im, s->descriptor_base + 40,
                             obj->message.length, 2,
                             "descriptor message length",
                             err, errlen) != 0) {
            return -1;
        }
    }
    if (raw_write(im, s->descriptor_base + 48, pep_type, 4,
                  "descriptor PEP type", err, errlen) != 0
            || raw_write(im, s->descriptor_base + 52,
                         pep_count, 4, "descriptor PEP count",
                         err, errlen) != 0
            || raw_write(im, s->descriptor_base + 56, pep_tag,
                         8, "descriptor PEP tag", err, errlen) != 0
            || raw_write(im, s->descriptor_base + 120,
                         s->toc_base, 8, "descriptor TOC",
                         err, errlen) != 0) {
        return -1;
    }
    {
        static const uint32_t offsets[3] = {48, 72, 96};
        unsigned i;
        for (i = 0; i < 3; i++) {
            uint64_t at = s->fd_table_base + offsets[i];
            if (raw_write(im, at, code, 8,
                          "init helper descriptor", err, errlen) != 0
                    || raw_write(im, at + 8, s->toc_base, 8,
                                 "init helper descriptor TOC",
                                 err, errlen) != 0) {
                return -1;
            }
        }
    }
    *code_out = code;
    return 0;
}

static int write_module_constants(IbmiLoaded *im, const IbmiObj *obj,
                                  uint64_t object_base, int64_t mc_off,
                                  uint32_t mc_size, const IbmiAddrPtr *ptrs,
                                  size_t nptrs, uint64_t dest_base,
                                  const ImageSpan *spans, size_t n_spans,
                                  size_t member_index,
                                  char *err, size_t errlen)
{
    size_t i;
    if (mc_off < 0 || nptrs == 0) {
        return 0;
    }
    if ((uint64_t)mc_off + mc_size > obj->size) {
        return fail(err, errlen, "module constants run past the object");
    }
    if (dest_base > im->size || mc_size > im->size - dest_base) {
        return fail(err, errlen, "module constants run past the image");
    }
    if (spans != NULL) {
        if (write_span_check(spans, n_spans, member_index, dest_base,
                             mc_size, "module constants", err, errlen) != 0) {
            return -1;
        }
    } else if (image_write_span_check(im, dest_base, mc_size,
                                      "module constants", err, errlen) != 0) {
        return -1;
    }
    memcpy(im->mem + dest_base, obj->data + mc_off, mc_size);
    for (i = 0; i < nptrs; i++) {
        const char *what = "module constant pointer";
        if (ptrs[i].file < 0) {
            return fail(err, errlen, "module constant pointer +0x%x is "
                        "unresolved", ptrs[i].offset);
        }
        if (raw_write(im, dest_base + ptrs[i].offset,
                      object_base + (uint64_t)ptrs[i].file,
                      8, what, err, errlen) != 0) {
            return -1;
        }
    }
    return 0;
}

static int build_module_constants(IbmiLoaded *im, const IbmiObj *obj,
                                  const IbmiSetup *s, char *err, size_t errlen)
{
    return write_module_constants(im, obj, im->object_base,
                                  obj->module_constants_offset,
                                  obj->module_constants_size,
                                  obj->module_constant_pointers,
                                  obj->n_module_constant_pointers,
                                  s->descriptor_base, NULL, 0, 0,
                                  err, errlen);
}

static int check_bounds(const IbmiSetup *s, uint64_t size, char *err,
                        size_t errlen)
{
    size_t i;
    for (i = 0; i < s->nregions; i++) {
        const SetupRegion *r = &s->regions[i];
        if (r->address > size || r->length > size - r->address) {
            return fail(err, errlen, "setup runtime region '%s' is outside "
                        "the image", r->label);
        }
    }
    for (i = 0; i < s->nrecord_buffers; i++) {
        const SetupBuffer *b = &s->record_buffers[i];
        if (b->address > size || b->length > size - b->address) {
            return fail(err, errlen, "setup record-buffer region %zu is "
                        "outside the image", i);
        }
    }
    if (s->pep_address > size || s->pep_length > size - s->pep_address) {
        return fail(err, errlen, "setup PEP argument block is outside the "
                    "image");
    }
    if (s->init_space > size || s->init_space_length > size - s->init_space) {
        return fail(err, errlen, "setup init space is outside the image");
    }
    if (s->stack_base > s->local_base
            || s->local_base + s->local_stack_size > size) {
        return fail(err, errlen, "setup stack ranges are invalid");
    }
    return 0;
}

static int image_build_at(const IbmiObj *obj, const IbmiSetup *s,
                          int pep_entry, uint64_t object_base,
                          IbmiLoaded *shared_memory,
                          const ImageSpan *write_spans, size_t n_write_spans,
                          size_t write_member, void **out,
                          char *err, size_t errlen)
{
    IbmiLoaded *im = xmalloc(sizeof(*im));
    char digest[65];
    uint64_t code = 0;
    size_t i;

    if (im == NULL) {
        return fail(err, errlen, "out of memory");
    }
    if (text_to_ascii(&obj->name, im->program_name,
                      sizeof(im->program_name), "object name",
                      err, errlen) != 0) {
        free(im);
        return -1;
    }
    if (obj->kind == NULL || strlen(obj->kind) >= sizeof(im->program_kind)) {
        free(im);
        return fail(err, errlen, "object kind is missing or too long");
    }
    strcpy(im->program_kind, obj->kind);
    if (object_base > UINT64_MAX - obj->code_base
            || object_base > UINT64_MAX - obj->size) {
        free(im);
        return fail(err, errlen, "object base overflows guest address space");
    }
    im->object_base = object_base;
    im->write_spans = write_spans;
    im->n_write_spans = n_write_spans;
    im->write_member = write_member;
    im->code_base = object_base + obj->code_base;
    if (validate_page_directory(obj, err, errlen) != 0) {
        free(im);
        return -1;
    }
    sha256_hex(obj->data, obj->size, digest);
    if (strcmp(digest, s->object_sha256) != 0) {
        free(im);
        return fail(err, errlen,
                    "setup object_sha256 does not match the .obj "
                    "(setup %s, object %s)", s->object_sha256, digest);
    }
    strcpy(im->object_sha256, digest);
    if (strcmp(s->program, im->program_name) != 0) {
        int rc = fail(err, errlen, "setup program '%s' does not match the "
                      "object '%s'", s->program, im->program_name);
        free(im);
        return rc;
    }
    im->size = (size_t)s->memory_size;
    if (shared_memory != NULL && shared_memory->size != im->size) {
        free(im);
        return fail(err, errlen, "member and shared image sizes differ");
    }
    if (object_base > im->size || obj->size > im->size - object_base) {
        free(im);
        return fail(err, errlen, "object at 0x%llx does not fit the image",
                    (unsigned long long)object_base);
    }
    if (image_write_span_check(im, object_base, obj->size, "object image",
                               err, errlen) != 0) {
        free(im);
        return -1;
    }
    if (!find_static_base(obj, &im->static_data,
                          &im->static_initialized)) {
        free(im);
        return fail(err, errlen, "the object has no static-data PBV "
                    "target or object static base");
    }
    im->static_data += object_base;
    if (im->static_initialized != s->act_static_initialized) {
        int rc = fail(err, errlen, "setup activation.static_initialized %s "
                      "does not match the object (%s)",
                      s->act_static_initialized ? "true" : "false",
                      im->static_initialized ? "PBV-initialized"
                                             : "no static-data PBV target");
        free(im);
        return rc;
    }
    if (im->static_data != s->act_static) {
        int rc = fail(err, errlen, "setup activation.static_address 0x%llx "
                      "does not match the object's 0x%llx",
                      (unsigned long long)s->act_static,
                      (unsigned long long)im->static_data);
        free(im);
        return rc;
    }
    if (((uint64_t)obj->activation.pep_static_size) != s->act_static_size) {
        free(im);
        return fail(err, errlen, "setup activation.static_size does not "
                    "match the object's PEP descriptor");
    }
    if (check_bounds(s, im->size, err, errlen) != 0) {
        free(im);
        return -1;
    }
    if (shared_memory != NULL) {
        im->mem = shared_memory->mem;
        im->unknown = shared_memory->unknown;
    } else {
        im->mem = xmalloc(im->size);
        im->unknown = xmalloc(im->size);
        im->owns_memory = 1;
        if (im->mem == NULL || im->unknown == NULL) {
            ibmi_image_free(im);
            return fail(err, errlen, "out of memory");
        }
    }
    memcpy(im->mem + object_base, obj->data, obj->size);
    if (s->pol_unmapped) {
        for (i = 0; i < obj->nunmapped_ranges; i++) {
            mark_unknown(im, object_base + obj->unmapped_ranges[i].start,
                         object_base + obj->unmapped_ranges[i].end);
        }
    }
    /* relocate_static_pointers (ibmi_obj.py:1733-1792): raw writes before
     * the interpreter exists, so no tag/unknown bookkeeping yet. */
    for (i = 0; i < obj->npointer_relocs; i++) {
        if (raw_write(im,
                      object_base + obj->pointer_relocs[i].file_offset,
                      object_base + obj->pointer_relocs[i].new, 8,
                      "static relocation", err, errlen) != 0) {
            ibmi_image_free(im);
            return -1;
        }
    }
    if (build_toc(im, obj, s,
                  write_spans != NULL && obj->kind != NULL
                      && strcmp(obj->kind, "service program") == 0,
                  err, errlen) != 0
            || build_descriptor(im, obj, s, &code, err, errlen) != 0
            || build_module_constants(im, obj, s, err, errlen) != 0) {
        ibmi_image_free(im);
        return -1;
    }
    /* Tags first, then the activation writes remove the tags of the blocks
     * they touch (tools/smoke_run.py:1631-1668).  The interpreter installs
     * them only when a PBV relocation initialized the static pointer; an
     * object with no PBV target (ART801) has raw relocations but no tags. */
    if (im->static_initialized) {
        for (i = 0; i < obj->npointer_relocs; i++) {
            if (tag_set(im, im->static_data
                            + obj->pointer_relocs[i].static_offset,
                        0x8000000000000000ULL, err, errlen) != 0) {
                ibmi_image_free(im);
                return -1;
            }
        }
    }
    /* Static page end: the page directory entry holding the static base
     * (tools/smoke_run.py:1651-1660). */
    im->static_page_end = im->static_data + s->act_static_size;
    for (i = 0; i < obj->npages; i++) {
        if (object_base + (uint64_t)obj->pages[i].file_base
                        <= im->static_data
                && im->static_data < object_base
                                      + (uint64_t)obj->pages[i].file_base
                                        + obj->pages[i].length) {
            im->static_page_end = object_base
                                + (uint64_t)obj->pages[i].file_base
                                + obj->pages[i].length;
            break;
        }
    }
    if (s->pol_static) {
        mark_unknown(im, im->static_data, im->static_page_end);
    }
    /* The emulator-owned record buffers start unknown; Python marks the
     * whole 0x1000 region when the recording has any buffer, before any
     * B0/B1 bytes are written (tools/smoke_run.py:1626-1631).  The image
     * builder writes no bytes, installs no tags/pointers and does not
     * initialize B0/B1. */
    for (i = 0; i < s->nrecord_buffers; i++) {
        mark_unknown(im, s->record_buffers[i].address,
                     s->record_buffers[i].address
                         + s->record_buffers[i].length);
    }
    for (i = 0; i < s->nwrites; i++) {
        const SetupWrite *w = &s->writes[i];
        uint64_t at = im->static_data + w->offset;
        if (w->len == 0 || at + w->len > im->static_page_end) {
            ibmi_image_free(im);
            return fail(err, errlen, "setup activation write %zu is outside "
                        "the static page", i);
        }
        if (image_store_bytes(im, at, w->bytes, w->len,
                              "activation write", err, errlen) != 0) {
            ibmi_image_free(im);
            return -1;
        }
    }
    /* The measured startup flags are external provenance input to the
     * activation write list (tools/export_setup.py); every one must name a
     * byte inside the static page, and the loader applies the resulting
     * write list.  The engine can leave a flag byte covered by a transferred
     * field (ADDART's +0xD8 is written 0), so the write list is authoritative. */
    for (i = 0; i < s->nflags; i++) {
        if ((uint64_t)s->flags[i].offset >= s->act_static_size) {
            ibmi_image_free(im);
            return fail(err, errlen, "setup startup flag %zu is outside "
                        "the static page", i);
        }
    }
    if (s->pol_stacks) {
        mark_unknown(im, s->stack_base, s->local_base);
        mark_unknown(im, s->local_base,
                     s->local_base + s->local_stack_size);
    }
    memcpy(im->gpr, s->gpr, sizeof(im->gpr));
    im->lr = s->lr;
    im->ctr = s->ctr;
    im->cr_unknown_mask = s->cr_unknown_mask;
    im->cr_so_unknown_mask = s->cr_so_unknown_mask;
    im->xer_unknown_mask = s->xer_unknown_mask;
    im->xer_unmodelled_mask = s->xer_unmodelled_mask;
    if (!s->gpr_set[s->save_register]) {
        ibmi_image_free(im);
        return fail(err, errlen, "setup stack_save register r%u is not "
                    "initialized", s->save_register);
    }
    if (im->gpr[s->save_register] > UINT64_MAX - s->save_offset) {
        ibmi_image_free(im);
        return fail(err, errlen, "stack TOC save address overflows");
    }
    if (image_store(im, im->gpr[s->save_register] + s->save_offset,
                    s->save_value, 8, "stack TOC save",
                    err, errlen) != 0) {
        ibmi_image_free(im);
        return -1;
    }
    im->pep = pep_entry;
    {
        IbmiEntry entries[2];
        size_t n = ibmi_image_entries(obj, entries);
        im->entry_pc = 0;
        for (i = 0; i < n; i++) {
            if (entries[i].is_pep == pep_entry) {
                im->entry_pc = object_base + entries[i].pc;
                break;
            }
        }
        if (im->entry_pc == 0) {
            ibmi_image_free(im);
            return fail(err, errlen, "the object has no %s entry",
                        pep_entry ? "PEP" : "user");
        }
    }
    if (pep_entry) {
        im->gpr[s->pep_register] = s->pep_address;
        if (s->pol_pep) {
            mark_unknown(im, s->pep_address,
                         s->pep_address + s->pep_length);
        }
        if (image_store(im, s->pep_address + 4, s->pep_count, 4,
                        "PEP argument count", err, errlen) != 0) {
            ibmi_image_free(im);
            return -1;
        }
        uint64_t extra_val = s->pep_address + 0x280u;
        for (i = 0; i < s->nparams; i++) {
            uint64_t desc = s->pep_address + 0x80 + 0x20 * i;
            uint64_t val = (s->params[i].len <= 16u) ? (desc + 0x10) : extra_val;
            if (s->params[i].len > 16u) {
                extra_val += (s->params[i].len + 15u) & ~(uint64_t)15u;
            }
            if (desc + 0x20 > s->pep_address + s->pep_length
                    || val + s->params[i].len
                           > s->pep_address + s->pep_length) {
                ibmi_image_free(im);
                return fail(err, errlen, "PEP parameter %zu does not fit",
                            i);
            }
            if (image_store(im, s->pep_address + 8 * (i + 1), desc, 8,
                            "PEP parameter pointer", err, errlen) != 0
                    || image_store(im, desc, 0x8000000000000000ULL, 8,
                                   "PEP parameter tag", err, errlen) != 0
                    || image_store(im, desc + 8, val, 8,
                                   "PEP parameter address",
                                   err, errlen) != 0
                    || tag_set(im, desc, 0x8000000000000000ULL,
                               err, errlen) != 0
                    || image_store_bytes(im, val, s->params[i].bytes,
                                         s->params[i].len,
                                         "PEP parameter value",
                                         err, errlen) != 0) {
                ibmi_image_free(im);
                return -1;
            }
        }
    }
    im->nconstants = s->nconstants;
    if (s->nconstants != 0) {
        im->constants = xmalloc(s->nconstants * sizeof(*im->constants));
        if (im->constants == NULL) {
            ibmi_image_free(im);
            return fail(err, errlen, "out of memory for system constants");
        }
        for (i = 0; i < s->nconstants; i++) {
            im->constants[i].address = s->constants[i].address;
            im->constants[i].value = s->constants[i].value;
            im->constants[i].mask = s->constants[i].mask;
        }
        qsort(im->constants, im->nconstants, sizeof(*im->constants),
              image_constant_cmp);
    }
    if (image_collect_load_spans(im, obj, s, object_base, err, errlen) != 0) {
        ibmi_image_free(im);
        return -1;
    }
    memset(&im->view, 0, sizeof(im->view));
    im->view.mem = im->mem;
    im->view.mem_size = im->size;
    im->view.unknown = im->unknown;
    sha256_hex(im->mem, im->size, im->view.mem_sha256);
    im->view.tags = im->tags;
    im->view.n_tags = im->ntags;
    im->view.unknown_tag_blocks = im->unknown_tag_blocks;
    im->view.n_unknown_tags = im->n_unknown_tags;
    im->view.protected = im->protected_ranges;
    im->view.n_protected = im->n_protected;
    im->view.opaque_blocks = im->opaque_blocks;
    im->view.n_opaque = im->n_opaque;
    im->view.static_base = im->static_data;
    im->view.static_page_end = im->static_page_end;
    im->view.entry_pc = im->entry_pc;
    im->view.code_base = im->code_base;
    im->view.pep = im->pep;
    im->view.load_spans = im->load_spans;
    im->view.n_load_spans = im->n_load_spans;
    im->view.gpr = im->gpr;
    im->view.lr = im->lr;
    im->view.ctr = im->ctr;
    im->view.cr_unknown_mask = im->cr_unknown_mask;
    im->view.cr_so_unknown_mask = im->cr_so_unknown_mask;
    im->view.xer_unknown_mask = im->xer_unknown_mask;
    im->view.xer_unmodelled_mask = im->xer_unmodelled_mask;
    im->view.constants = im->constants;
    im->view.n_constants = im->nconstants;
    im->view.tag_reg_known = im->tag_reg_known;
    im->view.tag_reg = im->tag_reg;
    im->view.program_name = im->program_name;
    im->view.program_kind = im->program_kind;
    im->view.object_sha256 = im->object_sha256;
    *out = im;
    return 0;
}

int ibmi_image_build(const IbmiObj *obj, const IbmiSetup *s, int pep_entry,
                     void **out, char *err, size_t errlen)
{
    return image_build_at(obj, s, pep_entry, 0, NULL, NULL, 0, 0,
                          out, err, errlen);
}

int ibmi_image_build_at(const IbmiObj *obj, const IbmiSetup *s,
                        int pep_entry, uint64_t object_base, void **out,
                        char *err, size_t errlen)
{
    return image_build_at(obj, s, pep_entry, object_base, NULL,
                          NULL, 0, 0, out,
                          err, errlen);
}

static int span_add(ImageSpan **spans, size_t *count, size_t *capacity,
                    size_t member,
                    uint64_t start, uint64_t length, const char *label,
                    uint64_t mem_size, char *err, size_t errlen)
{
    ImageSpan *grown;
    if (length == 0 || start > mem_size || length > mem_size - start) {
        return fail(err, errlen, "activation %zu %s range is outside the "
                    "shared image", member, label);
    }
    if (*count == *capacity) {
        size_t next = *capacity == 0 ? 16 : *capacity * 2;
        if (next < *capacity || next > SIZE_MAX / sizeof(**spans)) {
            return fail(err, errlen, "too many activation ranges");
        }
        grown = xrealloc(*spans, next * sizeof(**spans));
        if (grown == NULL) {
            return fail(err, errlen, "out of memory for activation ranges");
        }
        *spans = grown;
        *capacity = next;
    }
    (*spans)[*count].member = member;
    (*spans)[*count].start = start;
    (*spans)[*count].end = start + length;
    snprintf((*spans)[*count].label, sizeof((*spans)[*count].label),
             "%s", label);
    (*count)++;
    return 0;
}

static int multi_check_spans(const IbmiImageMember *members,
                             size_t n_members, ImageSpan **out_spans,
                             size_t *out_count, uint64_t *mem_size_out,
                             char *err, size_t errlen)
{
    ImageSpan *spans = NULL;
    size_t count = 0, capacity = 0, i, j, k;
    uint64_t mem_size;

    if (members == NULL || n_members < 1) {
        return fail(err, errlen, "multi-image load needs at least one "
                    "activation");
    }
    if (members[0].setup == NULL) {
        return fail(err, errlen, "activation 0 has no setup");
    }
    mem_size = members[0].setup->memory_size;
    for (i = 0; i < n_members; i++) {
        const IbmiImageMember *m = &members[i];
        const IbmiSetup *s = m->setup;
        char object_name[128];
        uint64_t desc_len;


        if (m->obj == NULL || s == NULL || m->role == NULL
                || m->role[0] == '\0') {
            free(spans);
            return fail(err, errlen, "activation %zu needs object, role "
                        "and setup", i);
        }
        if (s->memory_size != mem_size) {
            free(spans);
            return fail(err, errlen, "activation %zu memory size differs "
                        "from the shared image", i);
        }
        if ((m->object_base & 0xFu) != 0) {
            free(spans);
            return fail(err, errlen, "activation %zu object base is not "
                        "16-byte aligned", i);
        }
        if (text_to_ascii(&m->obj->name, object_name,
                          sizeof(object_name), "activation object name",
                          err, errlen) != 0) {
            free(spans);
            return -1;
        }
        if (span_add(&spans, &count, &capacity, i, m->object_base, m->obj->size,
                     object_name, mem_size, err, errlen) != 0) {
            free(spans);
            return -1;
        }
        {
            int has_data_pool_region = 0;
            for (j = 0; j < s->nregions; j++) {
                const SetupRegion *r = &s->regions[j];
                uint64_t len = r->length;
                if (r->address == s->descriptor_base
                        && m->obj->module_constants_size > len) {
                    len = m->obj->module_constants_size;
                }
                if (s->data_pool_base != 0u && strcmp(r->label, "data-pool") == 0
                        && r->address == s->data_pool_base) {
                    has_data_pool_region = 1;
                }
                if (span_add(&spans, &count, &capacity, i, r->address, len,
                             r->label, mem_size, err, errlen) != 0) {
                    free(spans);
                    return -1;
                }
            }
            if (s->data_pool_base != 0u && !has_data_pool_region
                    && s->data_pool_base < mem_size) {
                uint64_t dplen = 16384u;
                if (dplen > mem_size - s->data_pool_base) {
                    dplen = mem_size - s->data_pool_base;
                }
                if (span_add(&spans, &count, &capacity, i, s->data_pool_base,
                             dplen, "data-pool", mem_size, err, errlen) != 0) {
                    free(spans);
                    return -1;
                }
            }
        }
        for (j = 0; j < s->nrecord_buffers; j++) {
            if (span_add(&spans, &count, &capacity, i,
                         s->record_buffers[j].address,
                         s->record_buffers[j].length, "record-buffer",
                         mem_size, err, errlen) != 0) {
                free(spans);
                return -1;
            }
        }
        if (span_add(&spans, &count, &capacity, i, s->pep_address, s->pep_length,
                     "PEP-arguments", mem_size, err, errlen) != 0
                || span_add(&spans, &count, &capacity, i, s->init_space,
                            s->init_space_length, "INIT-space", mem_size,
                            err, errlen) != 0) {
            free(spans);
            return -1;
        }
        if (s->local_base < s->stack_base || s->local_base > mem_size
                || s->local_stack_size > mem_size - s->local_base) {
            free(spans);
            return fail(err, errlen, "activation %zu stack-pools range is "
                        "invalid", i);
        }
        desc_len = s->local_base + s->local_stack_size - s->stack_base;
        if (span_add(&spans, &count, &capacity, i, s->stack_base, desc_len,
                     "stack-pools", mem_size, err, errlen) != 0) {
            free(spans);
            return -1;
        }
    }
    for (i = 0; i < count; i++) {
        for (k = i + 1; k < count; k++) {
            if (spans[i].start < spans[k].end
                    && spans[k].start < spans[i].end) {
                int rc = fail(err, errlen, "overlapping load addresses: "
                              "activation %zu %s [0x%llx,0x%llx) overlaps "
                              "activation %zu %s [0x%llx,0x%llx)",
                            spans[i].member, spans[i].label,
                              (unsigned long long)spans[i].start,
                              (unsigned long long)spans[i].end,
                              spans[k].member, spans[k].label,
                              (unsigned long long)spans[k].start,
                              (unsigned long long)spans[k].end);
                free(spans);
                return rc;
            }
        }
    }
    *out_spans = spans;
    *out_count = count;
    *mem_size_out = mem_size;
    return 0;
}

static int append_array(void **dst, size_t *count, const void *src,
                        size_t n, size_t item_size, const char *what,
                        char *err, size_t errlen)
{
    void *grown;
    if (n == 0) {
        return 0;
    }
    if (n > (SIZE_MAX / item_size) - *count) {
        return fail(err, errlen, "too many %s", what);
    }
    grown = xrealloc(*dst, (*count + n) * item_size);
    if (grown == NULL) {
        return fail(err, errlen, "out of memory for %s", what);
    }
    *dst = grown;
    memcpy((uint8_t *)grown + *count * item_size, src, n * item_size);
    *count += n;
    return 0;
}

static int name_equals_ascii(const IbmiText *text, const char *name)
{
    size_t i, n = strlen(name);
    if (text == NULL || text->len != n) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (text->cp[i] != (unsigned char)name[i]) {
            return 0;
        }
    }
    return 1;
}

static int obj_has_binding_import(const IbmiObj *obj, const char *name)
{
    size_t i, s;
    for (i = 0; i < obj->nbinding_imports; i++) {
        if (name_equals_ascii(obj->binding_imports[i].name, name)) {
            return 1;
        }
    }
    for (s = 0; s < obj->n_submodules; s++) {
        const IbmiSubModule *sub = &obj->submodules[s];
        for (i = 0; i < sub->nbinding_imports; i++) {
            if (name_equals_ascii(sub->binding_imports[i].name, name)) {
                return 1;
            }
        }
    }
    return 0;
}

static const IbmiBindingTable *find_exports_table(const IbmiBindingTable *t,
                                                  size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (strcmp(t[i].label, "exports") == 0) {
            return &t[i];
        }
    }
    return NULL;
}

static int bind_member_import(IbmiLoaded *image,
                              const IbmiImageMember *members,
                              const IbmiImageBinding *binding,
                              const ImageSpan *spans, size_t n_spans,
                              char *err, size_t errlen)
{
    const IbmiImageMember *caller, *callee;
    const IbmiBindingTable *exports = NULL;
    const IbmiProcedure *procedure = NULL;
    size_t import_count = 0;
    uint32_t export_ordinal = 0;
    uint64_t descriptor = 0, toc_slot = 0, target_entry = 0;
    char caller_name[128], callee_name[128];
    size_t i, s, row, descriptor_index = 0;
    size_t procedure_matches = 0, export_matches = 0;

    caller = &members[binding->caller_member];
    callee = &members[binding->callee_member];
    if (text_to_ascii(&caller->obj->name, caller_name,
                      sizeof(caller_name), "binding caller name",
                      err, errlen) != 0
            || text_to_ascii(&callee->obj->name, callee_name,
                             sizeof(callee_name), "binding callee name",
                             err, errlen) != 0) {
        return -1;
    }
    if (binding->import_name == NULL || binding->export_name == NULL) {
        return fail(err, errlen, "binding requires import and export names");
    }
    image->write_member = binding->caller_member;
    if (!obj_has_binding_import(caller->obj, binding->import_name)) {
        return fail(err, errlen, "%s imports no procedure named %s",
                    caller_name, binding->import_name);
    }
    for (i = 0; i < caller->obj->npbv_imports; i++) {
        const IbmiPbvImport *candidate = &caller->obj->pbv_imports[i];
        const IbmiText *cname = ibmi_obj_pbv_import_name(caller->obj, i);
        if (candidate->toc_offset >= 0
                && strcmp(candidate->kind, "procedure") == 0
                && name_equals_ascii(cname, binding->import_name)) {
            size_t prior;
            for (prior = 0; prior < i; prior++) {
                const IbmiPbvImport *other = &caller->obj->pbv_imports[prior];
                const IbmiText *oname =
                    ibmi_obj_pbv_import_name(caller->obj, prior);
                if (other->toc_offset == candidate->toc_offset
                        && strcmp(other->kind, "procedure") == 0
                        && name_equals_ascii(oname, binding->import_name)) {
                    return fail(err, errlen, "%s import %s has an ambiguous "
                                "procedure TOC slot", caller_name,
                                binding->import_name);
                }
            }
            import_count++;
        }
    }
    if (import_count == 0) {
        return fail(err, errlen, "%s import %s has no procedure TOC slot",
                    caller_name, binding->import_name);
    }
    exports = find_exports_table(callee->obj->binding_tables,
                                 callee->obj->nbinding_tables);
    for (i = 0; i < callee->obj->nprocedures; i++) {
        const IbmiProcedure *candidate = &callee->obj->procedures[i];
        if (candidate->code_file_offset >= 0
                && name_equals_ascii(candidate->name,
                                     binding->export_name)) {
            procedure = candidate;
            procedure_matches++;
        }
    }
    for (s = 0; s < callee->obj->n_submodules; s++) {
        const IbmiSubModule *sub = &callee->obj->submodules[s];
        const IbmiBindingTable *sub_exports = find_exports_table(
            sub->binding_tables, sub->nbinding_tables);
        for (i = 0; i < sub->nprocedures; i++) {
            const IbmiProcedure *candidate = &sub->procedures[i];
            if (candidate->code_file_offset >= 0
                    && name_equals_ascii(candidate->name,
                                         binding->export_name)) {
                procedure = candidate;
                exports = sub_exports;
                procedure_matches++;
            }
        }
    }
    if (exports == NULL || exports->entry_words < 3) {
        return fail(err, errlen, "%s has no export table", callee_name);
    }
    if (procedure == NULL) {
        return fail(err, errlen, "%s has no export named %s",
                    callee_name, binding->export_name);
    }
    if (procedure_matches != 1) {
        return fail(err, errlen, "%s export name %s is ambiguous",
                    callee_name, binding->export_name);
    }
    for (row = 0; row < exports->count; row++) {
        uint32_t ordinal = exports->entries[row * exports->entry_words + 2];
        if (ordinal == procedure->index + 1) {
            export_ordinal = ordinal;
            export_matches++;
        }
    }
    if (export_ordinal == 0) {
        return fail(err, errlen, "%s procedure %s is not listed in its "
                    "export table", callee_name,
                    binding->export_name);
    }
    if (export_matches != 1) {
        return fail(err, errlen, "%s export table has ambiguous ordinal for "
                    "%s", callee_name, binding->export_name);
    }
    if (export_ordinal != binding->export_ordinal) {
        return fail(err, errlen, "export ordinal mismatch for %s.%s: "
                    "activation table says %u, object exports %u",
                    callee_name, binding->export_name,
                    binding->export_ordinal, export_ordinal);
    }
    target_entry = callee->object_base
                 + (uint64_t)procedure->code_file_offset;
    import_count = 0;
    for (i = 0; i < caller->obj->npbv_imports; i++) {
        const IbmiPbvImport *candidate = &caller->obj->pbv_imports[i];
        const IbmiText *cname = ibmi_obj_pbv_import_name(caller->obj, i);
        if (candidate->toc_offset < 0
                || strcmp(candidate->kind, "procedure") != 0) {
            continue;
        }
        if (name_equals_ascii(cname, binding->import_name)) {
            if (pool_address(caller->setup->descriptor_pool_base,
                             descriptor_index, 0, &descriptor,
                             "bound descriptor", err, errlen) != 0
                    || caller->setup->toc_base > UINT64_MAX
                       - (uint64_t)candidate->toc_offset) {
                return fail(err, errlen, "bound import address overflows");
            }
            toc_slot = caller->setup->toc_base
                     + (uint64_t)candidate->toc_offset;
            if (descriptor > image->size || 16 > image->size - descriptor
                    || toc_slot > image->size || 8 > image->size - toc_slot) {
                return fail(err, errlen, "binding descriptor for %s is "
                            "outside the shared image", binding->import_name);
            }
            if (write_span_check(spans, n_spans, binding->caller_member,
                                 descriptor, 16, "bound descriptor",
                                 err, errlen) != 0
                    || write_span_check(spans, n_spans,
                                        binding->caller_member, toc_slot, 8,
                                        "bound import TOC slot",
                                        err, errlen) != 0) return -1;
            if (raw_write(image, descriptor,
                          callee->setup->toc_base, 8,
                          "bound descriptor TOC", err, errlen) != 0
                    || raw_write(image, descriptor + 8,
                                 target_entry, 8, "bound descriptor entry",
                                 err, errlen) != 0
                    || raw_write(image, toc_slot,
                                 descriptor, 8, "bound import TOC slot",
                                 err, errlen) != 0
                    || tag_set(image, descriptor,
                               0x8000000000000000ULL, err, errlen) != 0) {
                return -1;
            }
        }
        descriptor_index++;
    }
    return 0;
}

static int validate_bindings(size_t n_members,
                             const IbmiImageBinding *bindings,
                             size_t n_bindings, char *err, size_t errlen)
{
    size_t i, j;
    for (i = 0; i < n_bindings; i++) {
        const IbmiImageBinding *b = &bindings[i];
        if (b->caller_member >= n_members || b->callee_member >= n_members) {
            return fail(err, errlen, "binding activation is outside the table");
        }
        if (b->caller_member == b->callee_member || b->import_name == NULL
                || b->export_name == NULL) {
            return fail(err, errlen, "binding requires distinct activations "
                        "and import/export names");
        }
        for (j = 0; j < i; j++) {
            if (bindings[j].caller_member == b->caller_member
                    && bindings[j].import_name != NULL
                    && strcmp(bindings[j].import_name, b->import_name) == 0) {
                return fail(err, errlen, "duplicate binding for activation "
                            "%zu import %s", b->caller_member,
                            b->import_name);
            }
        }
    }
    return 0;
}

static int binding_covers_import(const IbmiImageBinding *bindings,
                                 size_t n_bindings, size_t member,
                                 const IbmiText *name)
{
    size_t i;
    for (i = 0; i < n_bindings; i++) {
        if (bindings[i].caller_member == member
                && name_equals_ascii(name, bindings[i].import_name)) {
            return 1;
        }
    }
    return 0;
}

static int boundary_add(IbmiLoaded *image, size_t *capacity,
                        uint64_t address, uint32_t word, int kind,
                        const char *name, char *err, size_t errlen)
{
    size_t i;
    IbmiImageBoundary *grown;
    for (i = 0; i < image->nboundaries; i++) {
        if (image->boundaries[i].address == address) {
            return 0;
        }
    }
    if (address > image->size || 4 > image->size - address) {
        return fail(err, errlen, "runtime boundary is outside shared image");
    }
    if (image->nboundaries == *capacity) {
        size_t next = *capacity == 0 ? 16 : *capacity * 2;
        if (next < *capacity || next > SIZE_MAX / sizeof(*grown)) {
            return fail(err, errlen, "too many runtime boundaries");
        }
        grown = xrealloc(image->boundaries, next * sizeof(*grown));
        if (grown == NULL) {
            return fail(err, errlen, "out of memory for runtime boundaries");
        }
        image->boundaries = grown;
        *capacity = next;
    }
    image->boundaries[image->nboundaries].address = address;
    image->boundaries[image->nboundaries].word = word;
    image->boundaries[image->nboundaries].kind = kind;
    snprintf(image->boundaries[image->nboundaries].name,
             sizeof(image->boundaries[image->nboundaries].name), "%s", name);
    image->nboundaries++;
    return 0;
}

static int scan_proc_boundaries(IbmiLoaded *image, size_t *capacity,
                                uint64_t object_base,
                                const IbmiProcedure *procedures,
                                size_t nprocedures,
                                char *err, size_t errlen)
{
    size_t j;
    for (j = 0; j < nprocedures; j++) {
        const IbmiProcedure *proc = &procedures[j];
        size_t off;
        if (proc->code_file_offset < 0) {
            continue;
        }
        for (off = 0; off + 4 <= proc->code.len; off += 4) {
            uint32_t word = ((uint32_t)proc->code.p[off] << 24)
                          | ((uint32_t)proc->code.p[off + 1] << 16)
                          | ((uint32_t)proc->code.p[off + 2] << 8)
                          | (uint32_t)proc->code.p[off + 3];
            uint32_t opcode = word >> 26;
            int absolute_call = (opcode == 16 || opcode == 18)
                              && (word & 3u) == 3u;
            int kind;
            uint64_t site;
            if (!absolute_call) {
                continue;
            }
            kind = opcode == 16 ? PPC_STUB_TRANSPARENT
                  : word == 0x4b800803u ? PPC_STUB_UNKNOWN_RESULT_HELPER
                  : (word == 0x4b800c43u || word == 0x4b800c33u
                     || word == 0x4b800c23u)
                    ? PPC_STUB_COMPILER_HELPER
                  : PPC_STUB_BOUNDARY_HELPER;
            site = object_base + (uint64_t)proc->code_file_offset + off;
            if (boundary_add(image, capacity, site, word, kind,
                             kind == PPC_STUB_TRANSPARENT ? "system_hook"
                             : kind == PPC_STUB_COMPILER_HELPER
                               ? ((word == 0x4b800c43u || word == 0x4b800c33u)
                                  ? "helper_copy" : "helper_fill")
                             : "absolute-system-helper",
                             err, errlen) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static int build_runtime_boundaries(IbmiLoaded *image,
                                    const IbmiImageMember *members,
                                    size_t n_members,
                                    const IbmiImageBinding *bindings,
                                    size_t n_bindings,
                                    char *err, size_t errlen)
{
    size_t capacity = 0, i, j, s;
    for (i = 0; i < n_members; i++) {
        const IbmiObj *obj = members[i].obj;
        const IbmiSetup *setup = members[i].setup;
        for (j = 0; j < obj->npbv_imports; j++) {
            const IbmiPbvImport *imp = &obj->pbv_imports[j];
            const IbmiText *imp_name = ibmi_obj_pbv_import_name(obj, j);
            int callable = strcmp(imp->kind, "procedure") == 0
                        || imp->reloc_type == 0x0100;
            char name[80];
            uint64_t address = 0;
            if (imp_name == NULL && imp->ordinal > 0) {
                size_t k;
                for (k = 0; k < obj->n_import_call_sites; k++) {
                    if (obj->import_call_sites[k].ordinal == imp->ordinal
                            && obj->import_call_sites[k].name != NULL) {
                        imp_name = obj->import_call_sites[k].name;
                        break;
                    }
                }
            }
            if (!callable || imp->ordinal <= 0 || imp->toc_offset < 0
                    || binding_covers_import(bindings, n_bindings, i,
                                             imp_name)) {
                continue;
            }
            if (text_to_ascii(imp_name, name, sizeof(name),
                              "runtime import name", err, errlen) != 0) {
                snprintf(name, sizeof(name), "import-%lld",
                         (long long)imp->ordinal);
            }
            {
                uint64_t stub_ord = (uint64_t)imp->ordinal;
                if (strcmp(imp->kind, "procedure") != 0 && imp->reloc_type == 0x0100) {
                    stub_ord = pbv_data_stub_ordinal(obj, (uint64_t)imp->ordinal);
                }
                if (pool_address(setup->stub_base, stub_ord, 0, &address,
                                 "runtime boundary stub", err, errlen) != 0) {
                    return -1;
                }
            }
            if (boundary_add(image, &capacity, address, 0,
                             PPC_STUB_BOUNDARY, name, err, errlen) != 0) {
                return -1;
            }
        }
        if (scan_proc_boundaries(image, &capacity, members[i].object_base,
                                 obj->procedures, obj->nprocedures,
                                 err, errlen) != 0) {
            return -1;
        }
        for (s = 0; s < obj->n_submodules; s++) {
            const IbmiSubModule *sub = &obj->submodules[s];
            if (scan_proc_boundaries(image, &capacity, members[i].object_base,
                                     sub->procedures, sub->nprocedures,
                                     err, errlen) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

static int find_static_pbv_for_slot(const IbmiObj *obj, int slot,
                                    uint64_t *target_out)
{
    size_t i;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (strcmp(imp->kind, "static") == 0 && imp->target_file >= 0
                && imp->toc_offset == slot) {
            *target_out = (uint64_t)imp->target_file;
            return 1;
        }
    }
    return 0;
}

static int find_data_pool_pbv_for_slot(const IbmiObj *obj, int slot)
{
    size_t i;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (strcmp(imp->kind, "data") == 0 && imp->reloc_type == 0x0100u
                && imp->toc_offset == slot
                && ibmi_obj_pbv_import_name(obj, i) == NULL) {
            return 1;
        }
    }
    return 0;
}

static size_t count_static_pbv_relocs(const IbmiObj *obj)
{
    size_t i, count = 0;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (strcmp(imp->kind, "static") == 0 && imp->target_file >= 0) {
            count++;
        }
    }
    return count;
}

static int slot_conflicts_named_proc_import(const IbmiObj *obj, int slot)
{
    size_t i;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        const IbmiText *imp_name = ibmi_obj_pbv_import_name(obj, i);
        if (imp->toc_offset == slot && strcmp(imp->kind, "procedure") == 0
                && imp_name != NULL && imp_name->len > 0) {
            return 1;
        }
    }
    return 0;
}

static int parse_toc_load(const PpcInsn *ins, int *reg, int *offset)
{
    return strcmp(ins->mnemonic, "ld") == 0
        && sscanf(ins->text, "ld r%d,%d(r2)", reg, offset) == 2;
}

/* Derive the three activation slots from the exported procedure and its
 * local _QRNI_NOMAIN implementation.  This makes the first-call sequence an
 * object-code fact; the loader leaves its static gate bytes unknown. */
static int derive_service_slots(const IbmiObj *obj,
                                const IbmiProcedure *procedures,
                                size_t nprocedures,
                                uint32_t mod_constants_size,
                                const IbmiProcedure *procedure,
                                int *desc_slot, int *static_slot,
                                int *mc_slot, char *err, size_t errlen)
{
    const IbmiProcedure *nomain = NULL;
    PpcInsn *ins = NULL, *nins = NULL;
    size_t cap, n, n_nomain, i, k, call = SIZE_MAX;
    int src = 0, off = 0, found_desc = 0, found_static = 0, found_mc = 0;
    int result = -1;

    for (i = 0; i < nprocedures; i++) {
        if (name_equals_ascii(procedures[i].name, "_QRNI_NOMAIN")
                && procedures[i].code_file_offset >= 0) {
            nomain = &procedures[i];
            break;
        }
    }
    if (nomain == NULL || procedure->code_file_offset < 0
            || procedure->code.len < 4 || nomain->code.len < 4) {
        return fail(err, errlen, "service export has no code-backed "
                    "_QRNI_NOMAIN activation sequence");
    }
    *desc_slot = 0;
    *static_slot = 0;
    *mc_slot = 0;
    cap = procedure->code.len / 4;
    ins = xmalloc(cap * sizeof(*ins));
    if (ins == NULL) {
        return fail(err, errlen, "out of memory disassembling service "
                    "prologue");
    }
    n = ppc_disassemble(procedure->code.p, procedure->code.len,
                        (uint64_t)procedure->code_file_offset, ins, cap);
    for (k = 0; k < n; k++) {
        if (ins[k].is_call && ins[k].has_target
                && ins[k].target == (uint64_t)nomain->code_file_offset) {
            call = k;
            break;
        }
    }
    if (call == SIZE_MAX) {
        char pname[64] = "?";
        text_to_ascii(procedure->name, pname, sizeof(pname),
                      "procedure name", NULL, 0);
        fail(err, errlen, "service export prologue '%s' has no call to its local "
             "_QRNI_NOMAIN (code_off=0x%llx, nomain_off=0x%llx)",
             pname, (unsigned long long)procedure->code_file_offset,
             (unsigned long long)nomain->code_file_offset);
        goto done;
    }
    for (i = 0; i < call && i < 64; i++) {
        if (strcmp(ins[i].mnemonic, "ori") == 0
                && sscanf(ins[i].text, "ori r30,r%d,0", &src) == 1) {
            for (k = i; k > 0; k--) {
                int reg;
                if (parse_toc_load(&ins[k - 1], &reg, &off) && reg == src) {
                    *static_slot = off;
                    found_static = 1;
                    break;
                }
            }
            break;
        }
    }
    for (i = 0; i < call && i < 48; i++) {
        int reg;
        if (parse_toc_load(&ins[i], &reg, &off) && reg == 28
                && (!found_static || off != *static_slot)) {
            *desc_slot = off;
            found_desc = 1;
            break;
        }
    }
    if (!found_desc) {
        for (i = 0; i < call && i < 48; i++) {
            int reg;
            if (parse_toc_load(&ins[i], &reg, &off)
                    && reg >= 25 && reg <= 29
                    && (!found_static || off != *static_slot)) {
                *desc_slot = off;
                found_desc = 1;
                break;
            }
        }
    }
    cap = nomain->code.len / 4;
    nins = xmalloc(cap * sizeof(*nins));
    if (nins == NULL) {
        fail(err, errlen, "out of memory disassembling _QRNI_NOMAIN");
        goto done;
    }
    n_nomain = ppc_disassemble(nomain->code.p, nomain->code.len,
                               (uint64_t)nomain->code_file_offset,
                               nins, cap);
    for (i = 0; i < n_nomain && i < 48; i++) {
        int reg;
        if (!parse_toc_load(&nins[i], &reg, &off)
                || (found_desc && off == *desc_slot)
                || (found_static && off == *static_slot)) {
            continue;
        }
        if (i + 1 < n_nomain) {
            int out_reg, in_reg, immediate;
            int tmp_reg, hi_imm, lo_imm, a_reg, b_reg;
            if (strcmp(nins[i + 1].mnemonic, "addi") == 0
                    && sscanf(nins[i + 1].text, "addi r%d,r%d,%d", &out_reg,
                              &in_reg, &immediate) == 3
                    && in_reg == reg && out_reg != reg && immediate > 0
                    && (uint32_t)immediate < mod_constants_size) {
                *mc_slot = off;
                found_mc = 1;
            } else if (i + 3 < n_nomain
                    && strcmp(nins[i + 1].mnemonic, "lis") == 0
                    && sscanf(nins[i + 1].text, "lis r%d,%d", &tmp_reg, &hi_imm) == 2
                    && strcmp(nins[i + 2].mnemonic, "ori") == 0
                    && sscanf(nins[i + 2].text, "ori r%d,r%d,%d", &out_reg,
                              &in_reg, &lo_imm) == 3
                    && out_reg == tmp_reg && in_reg == tmp_reg
                    && strcmp(nins[i + 3].mnemonic, "add") == 0
                    && sscanf(nins[i + 3].text, "add r%d,r%d,r%d", &out_reg,
                              &a_reg, &b_reg) == 3
                    && ((a_reg == reg && b_reg == tmp_reg)
                        || (a_reg == tmp_reg && b_reg == reg))) {
                uint32_t big_off = ((uint32_t)hi_imm << 16)
                                 | ((uint32_t)lo_imm & 0xFFFFu);
                if (big_off > 0u && big_off < mod_constants_size) {
                    *mc_slot = off;
                    found_mc = 1;
                }
            }
        }
        if (found_mc) {
            break;
        }
    }
    if (!found_desc || !found_static || !found_mc
            || *desc_slot == *static_slot || *desc_slot == *mc_slot
            || *static_slot == *mc_slot) {
        fail(err, errlen, "service activation TOC slots are incomplete or "
             "overlap");
        goto done;
    }
    if (slot_conflicts_named_proc_import(obj, *desc_slot)
            || slot_conflicts_named_proc_import(obj, *static_slot)
            || slot_conflicts_named_proc_import(obj, *mc_slot)) {
        fail(err, errlen, "service activation TOC slots collide with "
             "named procedure imports");
        goto done;
    }
    {
        uint64_t static_target = 0;
        if (!find_static_pbv_for_slot(obj, *static_slot, &static_target)
                && !find_data_pool_pbv_for_slot(obj, *static_slot)
                && count_static_pbv_relocs(obj) != 1) {
            fail(err, errlen, "service activation TOC slots disagree with "
                 "object metadata");
            goto done;
        }
    }
    result = 0;

done:
    free(nins);
    free(ins);
    return result;
}

typedef struct {
    int desc_slot;
    int static_slot;
    int mc_slot;
    int sub_idx;
} ServiceSlotTriple;

static int find_setup_region(const IbmiSetup *setup, const char *label,
                             uint64_t *addr_out, uint64_t *len_out)
{
    size_t i;
    for (i = 0; i < setup->nregions; i++) {
        const SetupRegion *r = &setup->regions[i];
        if (strcmp(r->label, label) == 0) {
            *addr_out = r->address;
            if (len_out != NULL) *len_out = r->length;
            return 1;
        }
    }
    return 0;
}

static int proc_is_exported(const IbmiBindingTable *exports, uint32_t proc_ord)
{
    size_t row;
    if (exports == NULL || exports->entry_words < 3) {
        return 1;
    }
    for (row = 0; row < exports->count; row++) {
        if (exports->entries[row * exports->entry_words + 2] == proc_ord) {
            return 1;
        }
    }
    return 0;
}

static int collect_module_slot_triples(const IbmiObj *obj,
                                       const IbmiProcedure *procedures,
                                       size_t nprocedures,
                                       const IbmiBindingTable *exports,
                                       uint32_t mod_constants_size,
                                       int sub_idx,
                                       ServiceSlotTriple *triples,
                                       size_t *n_triples, size_t max_triples,
                                       char *err, size_t errlen)
{
    size_t i, k;
    for (i = 0; i < nprocedures; i++) {
        const IbmiProcedure *proc = &procedures[i];
        int proc_desc = 0, proc_static = 0, proc_mc = 0;
        int seen = 0;
        if (proc->code_file_offset < 0
                || !proc_is_exported(exports, proc->index + 1)
                || (proc->name != NULL && proc->name->len > 0
                    && proc->name->cp[0] == '*')
                || (proc->name != NULL && proc->name->len >= 5
                    && proc->name->cp[0] == '_'
                    && proc->name->cp[1] == 'Q'
                    && proc->name->cp[2] == 'R'
                    && proc->name->cp[3] == 'N'
                    && proc->name->cp[4] == 'I')) {
            continue;
        }
        if (derive_service_slots(obj, procedures, nprocedures,
                                 mod_constants_size, proc, &proc_desc,
                                 &proc_static, &proc_mc, err, errlen) != 0) {
            return -1;
        }
        for (k = 0; k < *n_triples; k++) {
            if (triples[k].sub_idx == sub_idx
                    && triples[k].desc_slot == proc_desc
                    && triples[k].static_slot == proc_static
                    && triples[k].mc_slot == proc_mc) {
                seen = 1;
                break;
            }
            if (triples[k].desc_slot == proc_desc
                    || triples[k].static_slot == proc_static
                    || triples[k].mc_slot == proc_mc) {
                return fail(err, errlen, "service procedures disagree on "
                            "activation TOC slots");
            }
        }
        if (!seen) {
            if (*n_triples >= max_triples) {
                return fail(err, errlen, "too many service activation slot "
                            "sets");
            }
            triples[*n_triples].desc_slot = proc_desc;
            triples[*n_triples].static_slot = proc_static;
            triples[*n_triples].mc_slot = proc_mc;
            triples[*n_triples].sub_idx = sub_idx;
            (*n_triples)++;
        }
    }
    return 0;
}

static int install_service_activation_slots(IbmiLoaded *image,
                                           const IbmiImageMember *member,
                                            size_t member_index,
                                            const ImageSpan *spans,
                                            size_t n_spans,
                                           char *err, size_t errlen)
{
    ServiceSlotTriple triples[65];
    size_t n_triples = 0, i, s, t;
    uint64_t fallback_static_base = 0;
    int static_initialized = 0;
    uint64_t toc_start = 0, toc_length = 0;

    image->write_member = member_index;
    if (member->obj->kind == NULL
            || strcmp(member->obj->kind, "service program") != 0) {
        return 0;
    }
    if (collect_module_slot_triples(
            member->obj, member->obj->procedures, member->obj->nprocedures,
            find_exports_table(member->obj->binding_tables,
                               member->obj->nbinding_tables),
            member->obj->module_constants_size, -1,
            triples, &n_triples, sizeof(triples) / sizeof(triples[0]),
            err, errlen) != 0) {
        return -1;
    }
    for (s = 0; s < member->obj->n_submodules; s++) {
        const IbmiSubModule *sub = &member->obj->submodules[s];
        if (collect_module_slot_triples(
                member->obj, sub->procedures, sub->nprocedures,
                find_exports_table(sub->binding_tables, sub->nbinding_tables),
                sub->module_constants_size, (int)s,
                triples, &n_triples, sizeof(triples) / sizeof(triples[0]),
                err, errlen) != 0) {
            return -1;
        }
    }
    if (n_triples == 0) {
        return fail(err, errlen, "service program has no callable "
                    "procedure activation sequence");
    }
    if (!find_static_base(member->obj, &fallback_static_base,
                          &static_initialized)) {
        return fail(err, errlen, "service program has no static page");
    }
    fallback_static_base += member->object_base;
    for (i = 0; i < member->setup->nregions; i++) {
        const SetupRegion *region = &member->setup->regions[i];
        if (strcmp(region->label, "toc") == 0
                && region->address == member->setup->toc_base) {
            toc_start = region->address;
            toc_length = region->length;
            break;
        }
    }
    for (t = 0; t < n_triples; t++) {
        int desc_slot = triples[t].desc_slot;
        int static_slot = triples[t].static_slot;
        int mc_slot = triples[t].mc_slot;
        int sub_idx = triples[t].sub_idx;

        if (toc_length < 8 || desc_slot < 0 || static_slot < 0 || mc_slot < 0
                || (uint64_t)desc_slot > toc_length - 8
                || (uint64_t)static_slot > toc_length - 8
                || (uint64_t)mc_slot > toc_length - 8
                || toc_start > image->size
                || toc_length > image->size - toc_start) {
            return fail(err, errlen, "service activation TOC slot is outside "
                        "the member TOC span");
        }
        if (sub_idx >= 0) {
            const IbmiSubModule *sub = &member->obj->submodules[sub_idx];
            char clabel[64], slabel[64];
            uint64_t sub_const = 0, sub_const_len = 0, sub_static = 0;
            snprintf(clabel, sizeof(clabel), "submodule-const-%d", sub_idx);
            snprintf(slabel, sizeof(slabel), "submodule-static-%d", sub_idx);
            if (!find_setup_region(member->setup, clabel,
                                   &sub_const, &sub_const_len)
                    || !find_setup_region(member->setup, slabel,
                                          &sub_static, NULL)) {
                return fail(err, errlen, "service submodule %d setup regions "
                            "missing", sub_idx);
            }
            if (sub->module_constants_size > sub_const_len) {
                return fail(err, errlen, "service submodule %d constants "
                            "exceed region", sub_idx);
            }
            if (write_module_constants(image, member->obj, member->object_base,
                                       sub->module_constants_offset,
                                       sub->module_constants_size,
                                       sub->module_constant_pointers,
                                       sub->n_module_constant_pointers,
                                       sub_const, spans, n_spans,
                                       member_index, err, errlen) != 0) {
                return -1;
            }
            if (write_span_check(spans, n_spans, member_index,
                                 toc_start + (uint64_t)static_slot, 8,
                                 "service submodule static TOC slot",
                                 err, errlen) != 0
                    || write_span_check(spans, n_spans, member_index,
                                        toc_start + (uint64_t)desc_slot, 8,
                                        "service submodule descriptor TOC "
                                        "slot", err, errlen) != 0
                    || write_span_check(spans, n_spans, member_index,
                                        toc_start + (uint64_t)mc_slot, 8,
                                        "service submodule module-constants "
                                        "TOC slot", err, errlen) != 0) {
                return -1;
            }
            if (raw_write(image, toc_start + (uint64_t)static_slot,
                          sub_static, 8, "service submodule static TOC slot",
                          err, errlen) != 0
                    || raw_write(image, toc_start + (uint64_t)desc_slot,
                                 sub_const, 8, "service submodule descriptor "
                                 "TOC slot", err, errlen) != 0
                    || raw_write(image, toc_start + (uint64_t)mc_slot,
                                 sub_const, 8, "service submodule "
                                 "module-constants TOC slot",
                                 err, errlen) != 0) {
                return -1;
            }
            continue;
        }
        {
            uint64_t pbv_target = 0;
            uint64_t frame_base = 0, frame_len = 0;
            int has_static_frame = find_setup_region(member->setup,
                                                     "static-frame",
                                                     &frame_base, &frame_len);
            int have_static_pbv = find_static_pbv_for_slot(member->obj,
                                                           static_slot,
                                                           &pbv_target);
            uint64_t static_base = have_static_pbv
                ? member->object_base + pbv_target
                : fallback_static_base;
            if (has_static_frame && !have_static_pbv) {
                size_t j;
                int64_t slot_delta = 0;
                for (j = 0; j < member->obj->npbv_imports; j++) {
                    const IbmiPbvImport *imp = &member->obj->pbv_imports[j];
                    if (imp->toc_offset >= 0
                            && strcmp(imp->kind, "data") == 0
                            && imp->reloc_type == 0 && imp->ordinal == 1
                            && imp->addend == 0) {
                        slot_delta = static_slot - imp->toc_offset;
                        break;
                    }
                }
                static_base = frame_base;
                for (j = 0; j < member->obj->npbv_imports; j++) {
                    const IbmiPbvImport *imp = &member->obj->pbv_imports[j];
                    if (imp->toc_offset >= 0
                            && strcmp(imp->kind, "data") == 0
                            && imp->reloc_type == 0 && imp->ordinal == 1) {
                        int64_t eff_toc = imp->toc_offset + slot_delta;
                        uint64_t chunk_addr;
                        if ((uint64_t)imp->addend >= frame_len
                                || eff_toc < 0
                                || (uint64_t)eff_toc > toc_length - 8) {
                            return fail(err, errlen, "service static-frame "
                                        "chunk addend 0x%x exceeds frame",
                                        imp->addend);
                        }
                        chunk_addr = frame_base + (uint64_t)imp->addend;
                        if (write_span_check(spans, n_spans, member_index,
                                             toc_start + (uint64_t)eff_toc,
                                             8, "service static-frame TOC slot",
                                             err, errlen) != 0
                                || raw_write(image,
                                             toc_start + (uint64_t)eff_toc,
                                             chunk_addr, 8,
                                             "service static-frame TOC slot",
                                             err, errlen) != 0) {
                            return -1;
                        }
                        if (eff_toc == static_slot) {
                            static_base = chunk_addr;
                        }
                    }
                }
            }
            if (have_static_pbv) {
                if (rd_be(image->mem + toc_start + (uint64_t)static_slot, 8)
                        != static_base) {
                    return fail(err, errlen, "service static TOC slot does not "
                                "point at its relocated static page");
                }
            } else {
                if (rd_be(image->mem + toc_start + (uint64_t)static_slot, 8)
                        != 0) {
                    /* Allow overwriting an unnamed internal PBV placeholder
                     * (e.g. NOMAIN *SRVPGM whose 0x0100 data-pool slot sits
                     * at the prologue-discovered static TOC offset), while
                     * still rejecting collisions with named imports. */
                    size_t j;
                    int named_collision = 0;
                    for (j = 0; j < member->obj->npbv_imports; j++) {
                        if (member->obj->pbv_imports[j].toc_offset
                                    == static_slot
                                && ibmi_obj_pbv_import_name(member->obj, j)
                                       != NULL) {
                            named_collision = 1;
                            break;
                        }
                    }
                    if (named_collision) {
                        return fail(err, errlen, "service static TOC slot "
                                    "collides with an existing TOC entry");
                    }
                }
                if (write_span_check(spans, n_spans, member_index,
                                     toc_start + (uint64_t)static_slot, 8,
                                     "service static TOC slot",
                                     err, errlen) != 0
                        || raw_write(image, toc_start + (uint64_t)static_slot,
                                     static_base, 8,
                                     "service static TOC slot",
                                     err, errlen) != 0) {
                    return -1;
                }
            }
            if (write_span_check(spans, n_spans, member_index,
                                 toc_start + (uint64_t)desc_slot, 8,
                                 "service descriptor TOC slot",
                                 err, errlen) != 0
                    || write_span_check(spans, n_spans, member_index,
                                        toc_start + (uint64_t)mc_slot, 8,
                                        "service module-constants TOC slot",
                                        err, errlen) != 0) {
                return -1;
            }
            if (raw_write(image,
                          toc_start + (uint64_t)desc_slot,
                          member->setup->descriptor_base, 8,
                          "service descriptor TOC slot", err, errlen) != 0
                    || raw_write(image,
                                 toc_start + (uint64_t)mc_slot,
                                 member->setup->descriptor_base, 8,
                                 "service module-constants TOC slot",
                                 err, errlen) != 0) {
                return -1;
            }
        }
    }
    (void)static_initialized;
    return 0;
}

int ibmi_image_build_multi(const IbmiImageMember *members, size_t n_members,
                           size_t entry_member, int pep_entry,
                           const IbmiImageBinding *bindings,
                           size_t n_bindings, void **out,
                           char *err, size_t errlen)
{
    IbmiLoaded *combined = NULL;
    ImageSpan *spans = NULL;
    size_t n_spans = 0, i, j;
    size_t allocations_start = image_alloc_requests;
    uint64_t mem_size = 0;
    int result = -1;

    if (out == NULL) {
        return fail(err, errlen, "multi-image output is null");
    }
    *out = NULL;
    if (entry_member >= n_members) {
        return fail(err, errlen, "entry activation is outside the table");
    }
    if (n_bindings != 0 && bindings == NULL) {
        return fail(err, errlen, "binding table is null");
    }
    if (multi_check_spans(members, n_members, &spans, &n_spans,
                          &mem_size, err, errlen) != 0) {
        goto done;
    }
    if (validate_bindings(n_members, bindings, n_bindings,
                          err, errlen) != 0) {
        goto done;
    }
    if (image_build_at(members[entry_member].obj,
                       members[entry_member].setup, pep_entry,
                       members[entry_member].object_base,
                       NULL, spans, n_spans, entry_member,
                       (void **)&combined, err, errlen) != 0) {
        goto done;
    }
    if (combined->size != mem_size) {
        fail(err, errlen, "entry image size differs from the shared image");
        goto done;
    }
    for (i = 0; i < n_members; i++) {
        void *member_image = NULL;
        IbmiLoaded *source;
        if (i == entry_member) {
            continue;
        }
        for (j = 0; j < n_spans; j++) {
            if (spans[j].member == i) {
                size_t start = (size_t)spans[j].start;
                size_t length = (size_t)(spans[j].end - spans[j].start);
                memset(combined->mem + start, 0, length);
                memset(combined->unknown + start, 0, length);
            }
        }
        if (image_build_at(members[i].obj, members[i].setup, 0,
                           members[i].object_base, combined,
                           spans, n_spans, i, &member_image,
                           err, errlen) != 0) {
            goto done;
        }
        source = member_image;
        if (source->size != mem_size) {
            ibmi_image_free(member_image);
            fail(err, errlen, "activation image size differs from the "
                 "shared image");
            goto done;
        }
        for (j = 0; j < source->ntags; j++) {
            if (tag_find(combined, source->tags[j].block) >= 0) {
                fail(err, errlen, "overlapping tag blocks at 0x%llx",
                     (unsigned long long)source->tags[j].block);
                ibmi_image_free(member_image);
                goto done;
            }
        }
        if (append_array((void **)&combined->tags, &combined->ntags,
                         source->tags, source->ntags,
                         sizeof(*combined->tags), "tag state", err,
                         errlen) != 0
                || append_array((void **)&combined->unknown_tag_blocks,
                         &combined->n_unknown_tags,
                         source->unknown_tag_blocks,
                         source->n_unknown_tags, sizeof(uint64_t),
                         "unknown tag state", err, errlen) != 0
                || append_array((void **)&combined->protected_ranges,
                                &combined->n_protected,
                                source->protected_ranges,
                                source->n_protected,
                                sizeof(*combined->protected_ranges),
                                "protected ranges", err, errlen) != 0
                || append_array((void **)&combined->opaque_blocks,
                                &combined->n_opaque,
                                source->opaque_blocks, source->n_opaque,
                                sizeof(uint64_t), "opaque blocks",
                                err, errlen) != 0) {
            ibmi_image_free(member_image);
            goto done;
        }
        combined->captags = combined->ntags;
        for (j = 0; j < source->nconstants; j++) {
            size_t k;
            for (k = 0; k < combined->nconstants; k++) {
                const IbmiImageConstant *a = &combined->constants[k];
                const IbmiImageConstant *b = &source->constants[j];
                if (a->address == b->address
                        && (a->value != b->value || a->mask != b->mask)) {
                    fail(err, errlen, "conflicting system constants at "
                         "0x%llx", (unsigned long long)b->address);
                    ibmi_image_free(member_image);
                    goto done;
                }
            }
        }
        if (append_array((void **)&combined->constants,
                         &combined->nconstants, source->constants,
                         source->nconstants, sizeof(*combined->constants),
                         "system constants", err, errlen) != 0) {
            ibmi_image_free(member_image);
            goto done;
        }
        ibmi_image_free(member_image);
    }
    for (i = 0; i < n_members; i++) {
        if (install_service_activation_slots(combined, &members[i], i,
                                             spans, n_spans,
                                             err, errlen) != 0) {
            goto done;
        }
    }
    for (i = 0; i < n_bindings; i++) {
        if (bind_member_import(combined, members, &bindings[i],
                               spans, n_spans,
                               err, errlen) != 0) {
            goto done;
        }
    }
    for (i = 0; i < n_members; i++) {
        uint64_t frame_base = 0, frame_len = 0;
        int has_static_frame = find_setup_region(members[i].setup,
                                                 "static-frame",
                                                 &frame_base, &frame_len);
        for (j = 0; j < members[i].obj->npbv_imports; j++) {
            const IbmiPbvImport *imp = &members[i].obj->pbv_imports[j];
            if (has_static_frame && imp->toc_offset >= 0
                    && strcmp(imp->kind, "data") == 0
                    && imp->reloc_type == 0 && imp->ordinal == 1
                    && imp->addend > 0) {
                continue;
            }
            if (imp->toc_offset >= 0 && strcmp(imp->kind, "procedure") != 0
                    && imp->reloc_type != 0x0100 && imp->ordinal > 0) {
                uint64_t data = 0;
                uint64_t pool_start = members[i].setup->data_pool_base;
                uint32_t pool_length = 0;
                size_t r;
                if (pool_address(pool_start, (uint64_t)imp->ordinal,
                                 imp->addend, &data,
                                 "unresolved data-pool", err, errlen) != 0)
                    goto done;
                if (data > combined->size || 16 > combined->size - data) {
                    fail(err, errlen, "unresolved imported data is outside "
                         "the member data pool");
                    goto done;
                }
                if (write_span_check(spans, n_spans, i, data, 16,
                                     "unresolved data pool slot",
                                     err, errlen) != 0) {
                    goto done;
                }
                for (r = 0; r < members[i].setup->nregions; r++) {
                    const SetupRegion *region = &members[i].setup->regions[r];
                    if (strcmp(region->label, "data-pool") == 0
                            && region->address == pool_start) {
                        pool_length = region->length;
                        break;
                    }
                }
                if (pool_length == 0 || data < pool_start
                        || data + 16 > pool_start + pool_length
                        || write_span_check(spans, n_spans, i, pool_start,
                                            pool_length, "unknown data pool",
                                            err, errlen) != 0) {
                    char sym_name[96];
                    char srv_name[64];
                    size_t sk = 0u, dn;
                    sym_name[0] = '\0';
                    srv_name[0] = '\0';
                    if (imp->name != NULL) {
                        for (sk = 0u; sk < imp->name->len && sk + 1u < sizeof(sym_name); sk++) {
                            uint32_t cp = imp->name->cp[sk];
                            sym_name[sk] = (cp >= 0x20u && cp < 0x7Fu) ? (char)cp : '?';
                        }
                        sym_name[sk] = '\0';
                    }
                    if (members[i].obj->has_activation) {
                        for (dn = 0u; dn < members[i].obj->activation.ndeps; dn++) {
                            IbmiDepTarget dep;
                            if (ibmi_obj_dep_target(members[i].obj, dn, &dep) == 0
                                    && dep.obj_type == 0x0203u) {
                                if (srv_name[0] == '\0') {
                                    snprintf(srv_name, sizeof(srv_name), "%s/%s",
                                             dep.library[0] ? dep.library : "*LIBL", dep.name);
                                }
                                if (strcmp(dep.library, "QSYS") != 0) {
                                    snprintf(srv_name, sizeof(srv_name), "%s/%s",
                                             dep.library[0] ? dep.library : "*LIBL", dep.name);
                                    break;
                                }
                            }
                        }
                    }
                    fail(err, errlen, "unresolved imported data extent cannot "
                         "be established for PBV ordinal %lld (srvpgm=%s symbol=%s)",
                         (long long)imp->ordinal,
                         srv_name[0] ? srv_name : "<unknown>",
                         sym_name[0] ? sym_name : "<unnamed>");
                    goto done;
                }
                mark_unknown(combined, pool_start, pool_start + pool_length);
            }
        }
    }
    if (build_runtime_boundaries(combined, members, n_members,
                                 bindings, n_bindings, err, errlen) != 0) {
        goto done;
    }
    if (combined->nconstants > 1) {
        qsort(combined->constants, combined->nconstants,
              sizeof(*combined->constants), image_constant_cmp);
    }
    sha256_hex(combined->mem, combined->size,
               combined->view.mem_sha256);
    combined->view.mem = combined->mem;
    combined->view.mem_size = combined->size;
    combined->view.unknown = combined->unknown;
    combined->view.tags = combined->tags;
    combined->view.n_tags = combined->ntags;
    combined->view.unknown_tag_blocks = combined->unknown_tag_blocks;
    combined->view.n_unknown_tags = combined->n_unknown_tags;
    combined->view.protected = combined->protected_ranges;
    combined->view.n_protected = combined->n_protected;
    combined->view.opaque_blocks = combined->opaque_blocks;
    combined->view.n_opaque = combined->n_opaque;
    combined->view.load_spans = combined->load_spans;
    combined->view.n_load_spans = combined->n_load_spans;
    combined->view.constants = combined->constants;
    combined->view.n_constants = combined->nconstants;
    combined->view.boundaries = combined->boundaries;
    combined->view.n_boundaries = combined->nboundaries;
    combined->view.build_allocations = image_alloc_requests - allocations_start;
    combined->view.build_peak_storage_bytes = mem_size > SIZE_MAX / 2
        ? SIZE_MAX : (size_t)(2 * mem_size);
    *out = combined;
    combined = NULL;
    result = 0;

done:
    ibmi_image_free(combined);
    free(spans);
    (void)n_spans;
    return result;
}

const IbmiImageView *ibmi_image_view(const void *image)
{
    const IbmiLoaded *im = image;
    return im == NULL ? NULL : &im->view;
}

void ibmi_image_free(void *image)
{
    IbmiLoaded *im = image;
    if (im == NULL) {
        return;
    }
    if (im->owns_memory) {
        free(im->mem);
        free(im->unknown);
    }
    free(im->tags);
    free(im->unknown_tag_blocks);
    free(im->protected_ranges);
    free(im->opaque_blocks);
    free(im->constants);
    free(im->boundaries);
    free(im->load_spans);
    free(im);
}

/* ------------------------------------------------------------------ */
/* JSON documents                                                      */

static Jv *addr_json(uint64_t value)
{
    Jv *o = jv_obj();
    jv_put(o, "type", jv_str("address"));
    jv_put(o, "space", jv_str("emulator"));
    jv_put(o, "value", jv_hex(value, 16));
    return o;
}

static Jv *fixed_addr_json(uint64_t value)
{
    Jv *o = jv_obj();
    jv_put(o, "type", jv_str("address"));
    jv_put(o, "space", jv_str("fixed-address"));
    jv_put(o, "value", jv_hex(value, 16));
    return o;
}

static Jv *sentinel_json(void)
{
    Jv *o = jv_obj();
    jv_put(o, "type", jv_str("sentinel"));
    jv_put(o, "name", jv_str("return"));
    jv_put(o, "value", jv_hex(0xFFFFFFF0ULL, 16));
    return o;
}

static Jv *address_or_sentinel_json(uint64_t value)
{
    return value == 0xFFFFFFF0ULL ? sentinel_json() : addr_json(value);
}

static Jv *bits_json(uint64_t value, uint64_t mask)
{
    Jv *o = jv_obj();
    jv_put(o, "type", jv_str("bits"));
    jv_put(o, "width", jv_int(64));
    jv_put(o, "value", jv_hex(value, 16));
    jv_put(o, "unknown_mask", jv_hex(mask, 16));
    return o;
}

static Jv *page_offset_json(uint64_t value)
{
    Jv *o = jv_obj();
    jv_put(o, "type", jv_str("address"));
    jv_put(o, "space", jv_str("object-page-offset"));
    jv_put(o, "value", jv_hex(value, 16));
    jv_put(o, "page", jv_hex((value >> 24) & 0xFFFFFFFFFFULL, 10));
    jv_put(o, "offset", jv_hex(value & 0xFFFFFFULL, 6));
    return o;
}

static uint64_t unknown_mask(const IbmiLoaded *im, uint64_t addr, unsigned n)
{
    uint64_t mask = 0;
    unsigned k;
    for (k = 0; k < n; k++) {
        if (addr + k < im->size && im->unknown[addr + k]) {
            mask |= (uint64_t)0xFF << (8 * (n - 1 - k));
        }
    }
    return mask;
}

static Jv *unknown_ranges_json(const IbmiLoaded *im)
{
    Jv *arr = jv_arr();
    uint64_t pos = 0;
    while (pos < im->size) {
        uint64_t start;
        while (pos < im->size && !im->unknown[pos]) {
            pos++;
        }
        if (pos == im->size) {
            break;
        }
        start = pos;
        while (pos < im->size && im->unknown[pos]) {
            pos++;
        }
        {
            Jv *r = jv_obj();
            jv_put(r, "start", addr_json(start));
            jv_put(r, "end", addr_json(pos));
            jv_push(arr, r);
        }
    }
    return arr;
}

static int block_is_relocation(const IbmiObj *obj, const IbmiLoaded *im,
                               uint64_t block)
{
    size_t i;
    for (i = 0; i < obj->npointer_relocs; i++) {
        if (((im->static_data + obj->pointer_relocs[i].static_offset)
                 & ~(uint64_t)0xF) == block) {
            return 1;
        }
    }
    return 0;
}

static int tag_cmp(const void *a, const void *b)
{
    const ImageTag *x = a;
    const ImageTag *y = b;
    if (x->block < y->block) return -1;
    if (x->block > y->block) return 1;
    return 0;
}

static Jv *tags_json(const IbmiObj *obj, const IbmiLoaded *im)
{
    Jv *arr = jv_arr();
    ImageTag *sorted;
    size_t i;
    if (im->ntags == 0) {
        return arr;
    }
    sorted = xmalloc(im->ntags * sizeof(*sorted));
    if (sorted == NULL) {
        jv_mark_failed();
        return arr;
    }
    memcpy(sorted, im->tags, im->ntags * sizeof(*sorted));
    qsort(sorted, im->ntags, sizeof(*sorted), tag_cmp);
    for (i = 0; i < im->ntags; i++) {
        uint64_t block = sorted[i].block;
        uint64_t mask = unknown_mask(im, block + 8, 8);
        Jv *t = jv_obj();
        jv_put(t, "block", addr_json(block));
        jv_put(t, "tag", jv_hex(sorted[i].tag, 16));
        if (mask == 0 && block + 16 <= im->size) {
            jv_put(t, "pointer", addr_json(mem_u64(im, block + 8)));
        } else {
            jv_put(t, "pointer", jv_null());
        }
        jv_put(t, "pointer_unknown_mask", jv_hex(mask, 16));
        jv_put(t, "provenance",
               jv_str(block_is_relocation(obj, im, block)
                          ? "loader-relocation" : "runtime-set-tag"));
        jv_push(arr, t);
    }
    free(sorted);
    return arr;
}

static Jv *program_json(const IbmiObj *obj, const IbmiSetup *s,
                        const IbmiLoaded *im)
{
    Jv *p = jv_obj();
    Jv *entries = jv_arr();
    Jv *procs = jv_arr();
    Jv *imports = jv_arr();
    Jv *exports = jv_arr();
    Jv *aux = jv_arr();
    IbmiEntry entry_points[2];
    size_t nentries = ibmi_image_entries(obj, entry_points);
    size_t i;

    jv_put(p, "name", jv_str(im->program_name));
    jv_put(p, "kind", jv_str(obj->kind));
    jv_put(p, "file_size", jv_int((int64_t)obj->size));
    jv_put(p, "sha256", jv_str(im->object_sha256));
    jv_put(p, "code_base", addr_json(obj->code_base));
    jv_put(p, "static_base", addr_json(obj->static_base));
    for (i = 0; i < nentries; i++) {
        Jv *e = jv_obj();
        jv_put(e, "entry", jv_str(entry_points[i].name));
        jv_put(e, "pc", addr_json(entry_points[i].pc));
        jv_push(entries, e);
    }
    jv_put(p, "entry_points", entries);
    for (i = 0; i < obj->nprocedures; i++) {
        const IbmiProcedure *proc = &obj->procedures[i];
        Jv *e = jv_obj();
        jv_put(e, "index", jv_int((int64_t)proc->index));
        if (proc->name != NULL) {
            char name[128];
            size_t k;
            for (k = 0; k < proc->name->len && k + 1 < sizeof(name); k++) {
                uint32_t cp = proc->name->cp[k];
                name[k] = (cp >= 0x20 && cp <= 0x7E) ? (char)cp : '_';
            }
            name[k] = '\0';
            jv_put(e, "name", jv_str(name));
        } else {
            jv_put(e, "name", jv_null());
        }
        jv_put(e, "proc_type", jv_int(proc->proc_type));
        if (proc->code_file_offset >= 0) {
            jv_put(e, "code_file_offset",
                   addr_json((uint64_t)proc->code_file_offset));
        } else {
            jv_put(e, "code_file_offset", jv_null());
        }
        jv_put(e, "size", jv_int((int64_t)proc->code.len));
        jv_push(procs, e);
    }
    jv_put(p, "procedures", procs);
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        Jv *e = jv_obj();
        jv_put(e, "index", jv_int((int64_t)imp->index));
        jv_put(e, "kind", jv_str(imp->kind));
        if (imp->ordinal >= 0) {
            jv_put(e, "ordinal", jv_int(imp->ordinal));
        } else {
            jv_put(e, "ordinal", jv_null());
        }
        jv_put(e, "addend", jv_int((int64_t)imp->addend));
        jv_put(e, "toc_offset", jv_hex((uint64_t)imp->toc_offset, 8));
        jv_put(e, "reloc_type", jv_hex(imp->reloc_type, 8));
        if (imp->name != NULL) {
            char name[128];
            size_t k;
            for (k = 0; k < imp->name->len && k + 1 < sizeof(name); k++) {
                uint32_t cp = imp->name->cp[k];
                name[k] = (cp >= 0x20 && cp <= 0x7E) ? (char)cp : '_';
            }
            name[k] = '\0';
            jv_put(e, "name", jv_str(name));
        } else {
            jv_put(e, "name", jv_null());
        }
        if (strcmp(imp->kind, "procedure") == 0 && imp->ordinal > 0) {
            jv_put(e, "stub", addr_json((uint64_t)imp->ordinal * 16
                                        + s->stub_base));
        } else {
            jv_put(e, "stub", jv_null());
        }
        jv_push(imports, e);
    }
    jv_put(p, "imports", imports);
    for (i = 0; i < obj->nexport_records; i++) {
        const IbmiExportRecord *rec = &obj->export_records[i];
        uint64_t resolved;
        Jv *e = jv_obj();
        jv_put(e, "index", jv_int((int64_t)rec->index));
        jv_put(e, "code", page_offset_json(rec->code.raw));
        if (resolve_addr(obj, rec->code, &resolved)) {
            jv_put(e, "resolved", addr_json(resolved));
        } else {
            jv_put(e, "resolved", jv_null());
        }
        jv_put(e, "size", jv_int((int64_t)rec->size));
        jv_put(e, "aux_offset", jv_int((int64_t)rec->aux_offset));
        jv_push(exports, e);
    }
    jv_put(p, "exports", exports);
    for (i = 0; i < obj->nexport_aux_records; i++) {
        const IbmiExportAuxRecord *rec = &obj->export_aux_records[i];
        Jv *e = jv_obj();
        jv_put(e, "index", jv_int((int64_t)rec->index));
        jv_put(e, "flags", jv_hex(rec->flags, 8));
        jv_put(e, "code_offset", jv_hex(rec->code_offset, 8));
        jv_put(e, "name_offset", jv_hex(rec->name_offset, 8));
        jv_push(aux, e);
    }
    jv_put(p, "export_aux", aux);
    jv_put(p, "bindings", jv_arr());
    return p;
}

static Jv *layout_json(const IbmiSetup *s)
{
    Jv *o = jv_obj();
    jv_put(o, "mem_size", addr_json(s->layout_mem_size));
    jv_put(o, "toc_base", addr_json(s->toc_base));
    jv_put(o, "descriptor_base", addr_json(s->descriptor_base));
    jv_put(o, "fd_table_base", addr_json(s->fd_table_base));
    jv_put(o, "descriptor_pool_base", addr_json(s->descriptor_pool_base));
    jv_put(o, "data_pool_base", addr_json(s->data_pool_base));
    jv_put(o, "stub_base", addr_json(s->stub_base));
    jv_put(o, "stack_base", addr_json(s->stack_base));
    jv_put(o, "local_base", addr_json(s->local_base));
    return o;
}

typedef struct {
    uint64_t start;
    uint64_t length;
    char *provenance;
    char *source;
} Segment;

typedef struct {
    Segment *v;
    size_t n, cap;
} SegList;

/* Segment coverage marks which image bytes already belong to a segment.
 * The default is one bit per image byte, not a byte per byte: a 4 MiB
 * image needs 512 KiB here instead of another full image copy.  The
 * IBMI_COVERAGE_BYTE_ARRAY build keeps the historical one-byte-per-byte
 * baseline for tests/bench_coverage.sh only; normal builds never define
 * it. */
#ifdef IBMI_COVERAGE_BYTE_ARRAY
typedef struct {
    uint8_t *bytes;
} Coverage;

static int coverage_init(Coverage *c, uint64_t size)
{
    c->bytes = xmalloc((size_t)(size == 0 ? 1 : size));
    return c->bytes == NULL ? -1 : 0;
}

static void coverage_set(Coverage *c, uint64_t start, uint64_t length)
{
    memset(c->bytes + start, 1, (size_t)length);
}

static int coverage_test(const Coverage *c, uint64_t index)
{
    return c->bytes[index] != 0;
}

static void coverage_free(Coverage *c)
{
    free(c->bytes);
    c->bytes = NULL;
}
#else
typedef struct {
    uint8_t *bits;
} Coverage;

static int coverage_init(Coverage *c, uint64_t size)
{
    c->bits = xmalloc((size_t)((size + 7) / 8));
    return c->bits == NULL ? -1 : 0;
}

static void coverage_set(Coverage *c, uint64_t start, uint64_t length)
{
    uint64_t end = start + length;
    while (start < end) {
        uint64_t byte = start >> 3;
        unsigned bit = (unsigned)(start & 7);
        unsigned take = 8 - bit;
        uint8_t mask;
        if (take > end - start) {
            take = (unsigned)(end - start);
        }
        mask = (uint8_t)(((1u << take) - 1u) << bit);
        c->bits[byte] |= mask;
        start += take;
    }
}

static int coverage_test(const Coverage *c, uint64_t index)
{
    return (c->bits[index >> 3] >> (index & 7)) & 1;
}

static void coverage_free(Coverage *c)
{
    free(c->bits);
    c->bits = NULL;
}
#endif

static void seg_list_free(SegList *list)
{
    size_t i;
    for (i = 0; i < list->n; i++) {
        free(list->v[i].provenance);
        free(list->v[i].source);
    }
    free(list->v);
    list->v = NULL;
    list->n = list->cap = 0;
}

static int seg_add(SegList *list, Buf *blob, const IbmiLoaded *im,
                   uint64_t start, uint64_t length,
                   const char *provenance, const char *source,
                   char *err, size_t errlen)
{
    Segment *g;
    if (start > im->size || length > im->size - start) {
        return fail(err, errlen, "segment %s at 0x%llx+0x%llx is outside "
                    "the image", provenance, (unsigned long long)start,
                    (unsigned long long)length);
    }
    if (list->n == list->cap) {
        size_t ncap = list->cap == 0 ? 16 : list->cap * 2;
        g = xrealloc(list->v, ncap * sizeof(*g));
        if (g == NULL) {
            return fail(err, errlen, "out of memory for segments");
        }
        list->v = g;
        list->cap = ncap;
    }
    list->v[list->n].start = start;
    list->v[list->n].length = length;
    {
        char *prov = xstrdup(provenance);
        char *source_copy = xstrdup(source);
        if (prov == NULL || source_copy == NULL) {
            free(prov);
            free(source_copy);
            return fail(err, errlen, "out of memory for segments");
        }
        list->v[list->n].provenance = prov;
        list->v[list->n].source = source_copy;
    }
    /* Publish the entry before appending to the blob: if the append fails,
     * seg_list_free() must still release the two strings. */
    list->n++;
    return buf_put(blob, (const char *)im->mem + start, (size_t)length);
}

static int build_segments(const IbmiObj *obj, const IbmiSetup *s,
                          const IbmiLoaded *im, SegList *list, Buf *blob,
                          char *err, size_t errlen)
{
    Coverage covered;
    size_t i;
    uint64_t pos;
    char mcsrc[512];
    if (coverage_init(&covered, im->size) != 0) {
        return fail(err, errlen, "out of memory");
    }
    if (seg_add(list, blob, im, 0, obj->size, "object-file",
                im->object_label, err, errlen) != 0) {
        coverage_free(&covered);
        return -1;
    }
    coverage_set(&covered, 0, obj->size);
    for (i = 0; i < s->nregions; i++) {
        const SetupRegion *r = &s->regions[i];
        if (seg_add(list, blob, im, r->address, r->length,
                    "runtime-synthetic", r->label, err, errlen) != 0) {
            coverage_free(&covered);
            return -1;
        }
        coverage_set(&covered, r->address, r->length);
    }
    /* The reference writer lists the descriptor-base module-constants
     * block whenever the object has one, even when no pointer record is
     * copied into it (ART801/OPM).  Copying the object block into memory
     * stays pointer-guarded in build_module_constants; this segment only
     * serializes the current descriptor-memory bytes. */
    if (obj->module_constants_offset >= 0
            && obj->module_constants_size != 0) {
        if ((uint64_t)obj->module_constants_offset
                + obj->module_constants_size > obj->size) {
            coverage_free(&covered);
            return fail(err, errlen, "module constants run past the object");
        }
        if (s->descriptor_base + obj->module_constants_size > im->size) {
            coverage_free(&covered);
            return fail(err, errlen, "module constants run past the image");
        }
        snprintf(mcsrc, sizeof(mcsrc), "%s module constants",
                 im->object_label);
        if (seg_add(list, blob, im, s->descriptor_base,
                    obj->module_constants_size, "object-module-constants",
                    mcsrc, err, errlen) != 0) {
            coverage_free(&covered);
            return -1;
        }
        coverage_set(&covered, s->descriptor_base,
                   obj->module_constants_size);
    }
    for (i = 0; i < s->nwrites; i++) {
        const SetupWrite *w = &s->writes[i];
        if (w->len == 0) {
            continue;
        }
        if (seg_add(list, blob, im, im->static_data + w->offset, w->len,
                    "activation-reference", w->source,
                    err, errlen) != 0) {
            coverage_free(&covered);
            return -1;
        }
        coverage_set(&covered, im->static_data + w->offset, w->len);
    }
    if (seg_add(list, blob, im, s->pep_address, s->pep_length,
                "runtime-synthetic", "pep-argument", err, errlen) != 0
            || seg_add(list, blob, im, s->init_space, s->init_space_length,
                       "runtime-synthetic", "init-space",
                       err, errlen) != 0) {
        coverage_free(&covered);
        return -1;
    }
    coverage_set(&covered, s->pep_address, s->pep_length);
    coverage_set(&covered, s->init_space, s->init_space_length);
    pos = 0;
    while (pos < im->size) {
        uint64_t start, last;
        if (coverage_test(&covered, pos) || im->mem[pos] == 0) {
            pos++;
            continue;
        }
        start = pos;
        last = pos;
        while (pos < im->size && !coverage_test(&covered, pos)) {
            if (im->mem[pos] != 0) {
                last = pos;
            }
            pos++;
        }
        if (seg_add(list, blob, im, start, last - start + 1,
                    "runtime-synthetic", "other non-zero image bytes",
                    err, errlen) != 0) {
            coverage_free(&covered);
            return -1;
        }
    }
    coverage_free(&covered);
    return 0;
}

static Jv *memory_json(const IbmiObj *obj, const IbmiLoaded *im,
                       const SegList *list, const Buf *blob,
                       const char *bin_name)
{
    Jv *m = jv_obj();
    Jv *segments = jv_arr();
    char digest[65];
    size_t i;
    for (i = 0; i < list->n; i++) {
        const Segment *seg = &list->v[i];
        Jv *e = jv_obj();
        uint64_t offset = 0;
        size_t k;
        for (k = 0; k < i; k++) {
            offset += list->v[k].length;
        }
        sha256_hex(im->mem + seg->start, (size_t)seg->length, digest);
        jv_put(e, "start", addr_json(seg->start));
        jv_put(e, "length", jv_int((int64_t)seg->length));
        jv_put(e, "bin_offset", jv_int((int64_t)offset));
        jv_put(e, "sha256", jv_str(digest));
        jv_put(e, "provenance", jv_str(seg->provenance));
        jv_put(e, "source", jv_str(seg->source));
        jv_push(segments, e);
    }
    sha256_hex(im->mem, im->size, digest);
    jv_put(m, "size", jv_int((int64_t)im->size));
    jv_put(m, "sha256", jv_str(digest));
    jv_put(m, "bin", jv_str(bin_name));
    sha256_hex(blob->p == NULL ? (const void *)"" : blob->p, blob->n, digest);
    jv_put(m, "bin_sha256", jv_str(digest));
    jv_put(m, "segments", segments);
    jv_put(m, "unknown_ranges", unknown_ranges_json(im));
    jv_put(m, "tags", tags_json(obj, im));
    jv_put(m, "unknown_tags", jv_arr());
    return m;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    if (x < y) return -1;
    if (x > y) return 1;
    return 0;
}

static const IbmiPbvImport *import_for_offset(const IbmiObj *obj,
                                              uint64_t offset)
{
    const IbmiPbvImport *found = NULL;
    size_t i;
    for (i = 0; i < obj->npbv_imports; i++) {
        if (obj->pbv_imports[i].toc_offset >= 0
                && (uint64_t)obj->pbv_imports[i].toc_offset == offset) {
            found = &obj->pbv_imports[i];
        }
    }
    return found;
}

static Jv *import_meta_json(const IbmiPbvImport *imp)
{
    Jv *o = jv_obj();
    size_t k;
    char name[128];
    jv_put(o, "kind", jv_str(imp->kind));
    if (imp->ordinal >= 0) {
        jv_put(o, "ordinal", jv_int(imp->ordinal));
    } else {
        jv_put(o, "ordinal", jv_null());
    }
    if (imp->name != NULL) {
        for (k = 0; k < imp->name->len && k + 1 < sizeof(name); k++) {
            uint32_t cp = imp->name->cp[k];
            name[k] = (cp >= 0x20 && cp <= 0x7E) ? (char)cp : '_';
        }
        name[k] = '\0';
        jv_put(o, "name", jv_str(name));
    } else {
        jv_put(o, "name", jv_null());
    }
    jv_put(o, "reloc_type", jv_hex(imp->reloc_type, 8));
    return o;
}

static Jv *toc_json(const IbmiObj *obj, const IbmiSetup *s,
                    const IbmiLoaded *im)
{
    Jv *toc = jv_obj();
    Jv *slots = jv_arr();
    Jv *fds = jv_arr();
    uint64_t *offsets = xmalloc((obj->npbv_imports + 1) * sizeof(*offsets));
    size_t n = 0, i;
    if (offsets == NULL) {
        jv_mark_failed();
        return NULL;
    }
    for (i = 0; i < obj->npbv_imports; i++) {
        if (obj->pbv_imports[i].toc_offset >= 0) {
            offsets[n++] = (uint64_t)obj->pbv_imports[i].toc_offset;
        }
    }
    if (obj->descriptor_toc_offset >= 0) {
        offsets[n++] = (uint64_t)obj->descriptor_toc_offset;
    }
    qsort(offsets, n, sizeof(*offsets), cmp_u64);
    for (i = 0; i < n; i++) {
        Jv *slot;
        const IbmiPbvImport *imp;
        if (i != 0 && offsets[i] == offsets[i - 1]) {
            continue;
        }
        slot = jv_obj();
        imp = import_for_offset(obj, offsets[i]);
        jv_put(slot, "offset", jv_hex(offsets[i], 8));
        jv_put(slot, "value",
               addr_json(mem_u64(im, s->toc_base + offsets[i])));
        jv_put(slot, "import",
               imp == NULL ? jv_null() : import_meta_json(imp));
        jv_push(slots, slot);
    }
    free(offsets);
    jv_put(toc, "base", addr_json(s->toc_base));
    jv_put(toc, "slots", slots);
    {
        Jv *descriptor = jv_obj();
        jv_put(descriptor, "address", addr_json(im->gpr[28]));
        jv_put(descriptor, "materialized", jv_bool(0));
        jv_put(descriptor, "note",
               jv_str("the descriptor block holds the native module "
                      "constants in this loaded image"));
        jv_put(toc, "descriptor", descriptor);
    }
    if (obj->descriptor_toc_offset >= 0) {
        Jv *slot = jv_obj();
        jv_put(slot, "offset",
               jv_hex((uint64_t)obj->descriptor_toc_offset, 8));
        jv_put(slot, "value",
               addr_json(mem_u64(im, s->toc_base
                                    + (uint64_t)obj->descriptor_toc_offset)));
        jv_put(slot, "note", jv_str("module constants occupy this address"));
        jv_put(toc, "descriptor_slot", slot);
    } else {
        jv_put(toc, "descriptor_slot", jv_null());
    }
    {
        static const uint32_t fd_offsets[3] = {48, 72, 96};
        unsigned k;
        for (k = 0; k < 3; k++) {
            uint64_t at = s->fd_table_base + fd_offsets[k];
            Jv *fd = jv_obj();
            jv_put(fd, "offset", jv_hex(fd_offsets[k], 8));
            jv_put(fd, "address", addr_json(at));
            jv_put(fd, "code", addr_json(mem_u64(im, at)));
            jv_put(fd, "toc", addr_json(mem_u64(im, at + 8)));
            jv_put(fd, "layout", jv_str("init"));
            jv_push(fds, fd);
        }
    }
    jv_put(toc, "function_descriptors", fds);
    return toc;
}

static Jv *activation_json(const IbmiObj *obj, const IbmiSetup *s,
                           const IbmiLoaded *im)
{
    Jv *a = jv_obj();
    Jv *writes = jv_arr();
    Jv *unknown = jv_arr();
    Jv *resolved = jv_arr();
    Jv *space = jv_arr();
    size_t i;
    (void)obj;
    jv_put(a, "descriptor", addr_json(im->gpr[28]));
    /* The loader static address (PBV target or object-base fallback), not
     * the runtime r30 value: ART801 has static_address 0x5000 with r30=0. */
    jv_put(a, "static_base", addr_json(im->static_data));
    jv_put(a, "static_size", jv_int((int64_t)s->act_static_size));
    jv_put(a, "page_end", addr_json(im->static_page_end));
    for (i = 0; i < s->nwrites; i++) {
        const SetupWrite *w = &s->writes[i];
        char *hex = xmalloc(w->len * 2 + 1);
        size_t k;
        Jv *e = jv_obj();
        if (hex == NULL) {
            jv_mark_failed();
            continue;
        }
        for (k = 0; k < w->len; k++) {
            snprintf(hex + 2 * k, 3, "%02x", w->bytes[k]);
        }
        hex[w->len * 2] = '\0';
        jv_put(e, "offset", jv_hex(w->offset, 8));
        jv_put(e, "base", addr_json(im->static_data + w->offset));
        jv_put(e, "bytes", jv_str(hex));
        free(hex);
        jv_push(writes, e);
    }
    jv_put(a, "known_static_writes", writes);
    for (i = 0; i < s->ninit_unknown; i++) {
        jv_push(unknown, addr_json(im->static_data
                                   + s->init_unknown[i]));
    }
    jv_put(a, "init_unknown", unknown);
    for (i = 0; i < s->nresolved; i++) {
        Jv *e = jv_obj();
        jv_put(e, "address", addr_json(im->static_data
                                       + s->resolved[i].offset));
        jv_put(e, "value", jv_hex(s->resolved[i].value, 2));
        jv_push(resolved, e);
    }
    jv_put(a, "init_resolved", resolved);
    for (i = 0; i < s->nspace; i++) {
        Jv *e = jv_obj();
        jv_put(e, "slot", addr_json(im->static_data + s->space[i].offset));
        jv_put(e, "offset", jv_hex(s->space[i].space_offset, 8));
        jv_push(space, e);
    }
    jv_put(a, "init_space_pointers", space);
    return a;
}

static int write_covers(const IbmiSetup *s, uint64_t at)
{
    size_t i;
    uint64_t off = at - s->act_static;
    for (i = 0; i < s->nwrites; i++) {
        if (off < s->writes[i].offset + s->writes[i].len
                && s->writes[i].offset < off + 8) {
            return 1;
        }
    }
    return 0;
}

static Jv *relocations_json(const IbmiObj *obj, const IbmiSetup *s,
                            const IbmiLoaded *im)
{
    Jv *arr = jv_arr();
    size_t i;
    for (i = 0; i < obj->npointer_relocs; i++) {
        const IbmiPointerRelocation *rel = &obj->pointer_relocs[i];
        uint64_t at = im->static_data + rel->static_offset;
        uint64_t loaded = mem_u64(im, at);
        uint64_t mask = unknown_mask(im, at, 8);
        Jv *e = jv_obj();
        jv_put(e, "file_offset", jv_hex(rel->file_offset, 8));
        jv_put(e, "static_offset", jv_hex(rel->static_offset, 8));
        jv_put(e, "static_address", addr_json(at));
        jv_put(e, "old", page_offset_json(rel->old));
        jv_put(e, "new", addr_json(rel->new));
        jv_put(e, "loaded", bits_json(loaded, mask));
        jv_put(e, "overwritten", jv_bool(loaded != rel->new));
        jv_put(e, "activation_write_covers",
               jv_bool(write_covers(s, at)));
        jv_put(e, "provenance", jv_str("loader-relocation"));
        jv_push(arr, e);
    }
    return arr;
}

static Jv *registers_json(const IbmiLoaded *im)
{
    Jv *r = jv_obj();
    Jv *gpr = jv_arr();
    size_t i;
    for (i = 0; i < 32; i++) {
        Jv *e = jv_obj();
        jv_put(e, "reg", jv_int((int64_t)i));
        jv_put(e, "value", bits_json(im->gpr[i], 0));
        jv_push(gpr, e);
    }
    jv_put(r, "gpr", gpr);
    jv_put(r, "lr", address_or_sentinel_json(im->lr));
    jv_put(r, "ctr", bits_json(im->ctr, 0));
    return r;
}

static Jv *cr_json(const IbmiLoaded *im)
{
    Jv *cr = jv_obj();
    Jv *fields = jv_arr();
    Jv *unknown = jv_arr();
    Jv *so_unknown = jv_arr();
    unsigned i;
    for (i = 0; i < 8; i++) {
        Jv *e = jv_obj();
        jv_put(e, "field", jv_int(i));
        jv_put(e, "value", jv_int(0));
        jv_put(e, "unknown", jv_bool((im->cr_unknown_mask >> i) & 1u));
        jv_put(e, "so_unknown",
               jv_bool((im->cr_so_unknown_mask >> i) & 1u));
        jv_push(fields, e);
        if ((im->cr_unknown_mask >> i) & 1u) {
            jv_push(unknown, jv_int(i));
        }
        if ((im->cr_so_unknown_mask >> i) & 1u) {
            jv_push(so_unknown, jv_int(i));
        }
    }
    jv_put(cr, "fields", fields);
    jv_put(cr, "unknown", unknown);
    jv_put(cr, "so_unknown", so_unknown);
    return cr;
}

static Jv *known_value(int known, int value)
{
    Jv *o = jv_obj();
    jv_put(o, "known", jv_bool(known));
    if (known) {
        jv_put(o, "value", jv_int(value));
    }
    return o;
}

static Jv *xer_json(const IbmiLoaded *im)
{
    Jv *x = jv_obj();
    Jv *unknown = jv_arr();
    unsigned bit;
    jv_put(x, "bit32_so", known_value(1, 0));
    jv_put(x, "bit33_ov", known_value(1, 0));
    jv_put(x, "bit34_ca",
           known_value(!((im->xer_unmodelled_mask >> (34 - 32)) & 1u), 0));
    jv_put(x, "bit35_oc",
           known_value(!((im->xer_unmodelled_mask >> (35 - 32)) & 1u), 0));
    jv_put(x, "bit40_ds",
           known_value(!((im->xer_unmodelled_mask >> (40 - 32)) & 1u), 0));
    jv_put(x, "fxcc_bits36_39", known_value(1, 0));
    jv_put(x, "bit41", known_value(1, 0));
    jv_put(x, "bit42", known_value(1, 0));
    jv_put(x, "bit43", known_value(1, 0));
    for (bit = 32; bit <= 63; bit++) {
        if ((im->xer_unknown_mask >> (bit - 32)) & 1u) {
            jv_push(unknown, jv_int(bit));
        }
    }
    jv_put(x, "unknown_bits", unknown);
    return x;
}

static int constant_cmp(const void *a, const void *b)
{
    const SetupConstant *x = a;
    const SetupConstant *y = b;
    if (x->address < y->address) return -1;
    if (x->address > y->address) return 1;
    return 0;
}

static Jv *system_constants_json(const IbmiSetup *s)
{
    Jv *arr = jv_arr();
    SetupConstant *sorted;
    size_t i;
    if (s->nconstants == 0) {
        return arr;
    }
    sorted = xmalloc(s->nconstants * sizeof(*sorted));
    if (sorted == NULL) {
        jv_mark_failed();
        return arr;
    }
    memcpy(sorted, s->constants, s->nconstants * sizeof(*sorted));
    qsort(sorted, s->nconstants, sizeof(*sorted), constant_cmp);
    for (i = 0; i < s->nconstants; i++) {
        Jv *e = jv_obj();
        jv_put(e, "address", fixed_addr_json(sorted[i].address));
        jv_put(e, "value", jv_hex(sorted[i].value, 16));
        jv_put(e, "unknown_mask", jv_hex(sorted[i].mask, 16));
        jv_push(arr, e);
    }
    free(sorted);
    return arr;
}

static Jv *state_json(const IbmiObj *obj, const IbmiSetup *s,
                      const IbmiLoaded *im, const char *image_name)
{
    Jv *doc = jv_obj();
    Jv *memory = jv_obj();
    Jv *pointer_protected = jv_arr();
    Jv *opaque = jv_arr();
    char digest[65];
    (void)obj;
    sha256_hex(im->mem, im->size, digest);
    jv_put(doc, "schema_version", jv_str(IBMI_IMAGE_SCHEMA));
    jv_put(doc, "kind", jv_str("machine-state"));
    jv_put(doc, "image", jv_str(image_name));
    jv_put(doc, "pc", addr_json(im->entry_pc));
    jv_put(doc, "memory_size", jv_int((int64_t)im->size));
    jv_put(doc, "memory_sha256", jv_str(digest));
    jv_put(doc, "registers", registers_json(im));
    jv_put(doc, "cr", cr_json(im));
    jv_put(doc, "xer", xer_json(im));
    jv_put(memory, "unknown_ranges", unknown_ranges_json(im));
    jv_put(memory, "tags", tags_json(obj, im));
    jv_put(memory, "unknown_tags", jv_arr());
    jv_put(memory, "pointer_protected", pointer_protected);
    jv_put(memory, "opaque_pointer_results", opaque);
    jv_put(memory, "tag_reg", jv_null());
    jv_put(doc, "memory", memory);
    jv_put(doc, "system_constants", system_constants_json(s));
    jv_put(doc, "steps", jv_int(0));
    return doc;
}

static int write_bytes_to(const char *path, const void *data, size_t len,
                          char *err, size_t errlen)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return fail(err, errlen, "cannot create %s: %s", path,
                    strerror(errno));
    }
    if (len != 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return fail(err, errlen, "short write on %s", path);
    }
    if (fclose(f) != 0) {
        return fail(err, errlen, "cannot close %s", path);
    }
    return 0;
}

static int write_json_file(const char *path, Jv *doc,
                           char *err, size_t errlen)
{
    Buf buf = {NULL, 0, 0};
    int rc;
    if (jv_write(&buf, doc) != 0 || buf_put(&buf, "\n", 1) != 0) {
        free(buf.p);
        return fail(err, errlen, "cannot serialise %s", path);
    }
    rc = write_bytes_to(path, buf.p, buf.n, err, errlen);
    free(buf.p);
    return rc;
}

static int join_parts(char *dst, size_t cap, const char *a, const char *b,
                      const char *c)
{
    size_t la = strlen(a), lb = strlen(b), lc = strlen(c);
    if (la + lb + lc + 1 > cap) {
        return -1;
    }
    memcpy(dst, a, la);
    memcpy(dst + la, b, lb);
    memcpy(dst + la + lb, c, lc);
    dst[la + lb + lc] = '\0';
    return 0;
}

static int temp_name(char *dst, size_t cap, const char *final_path)
{
    int n = snprintf(dst, cap, "%s.tmp.%ld", final_path, (long)getpid());
    return n < 0 || (size_t)n >= cap ? -1 : 0;
}

int ibmi_image_write(const IbmiObj *obj, const IbmiSetup *s, void *image,
                     const char *entry_name, const char *obj_label,
                     const char *outdir, char *err, size_t errlen)
{
    IbmiLoaded *im = image;
    SegList segments = {NULL, 0, 0};
    Buf blob = {NULL, 0, 0};
    JvDoc *jv = NULL;
    Jv *doc = NULL;
    Jv *state = NULL;
    char image_json[1200] = "";
    char image_bin[1200] = "";
    char state_path[1200] = "";
    char image_json_tmp[1320] = "";
    char image_bin_tmp[1320] = "";
    char state_path_tmp[1320] = "";
    char image_name[128], bin_name[128], state_name[128];
    int rc = -1;
    if (strlen(obj_label) >= sizeof(im->object_label)) {
        fail(err, errlen, "object label is too long");
        goto done;
    }
    strcpy(im->object_label, obj_label);
    if (build_segments(obj, s, im, &segments, &blob, err, errlen) != 0) {
        goto done;
    }
    if (join_parts(image_name, sizeof(image_name), "image-", entry_name,
                   ".json") != 0
            || join_parts(bin_name, sizeof(bin_name), "image-", entry_name,
                          ".bin") != 0
            || join_parts(state_name, sizeof(state_name), "state-", entry_name,
                          ".json") != 0
            || join_parts(image_json, sizeof(image_json), outdir, "/",
                          image_name) != 0
            || join_parts(image_bin, sizeof(image_bin), outdir, "/",
                          bin_name) != 0
            || join_parts(state_path, sizeof(state_path), outdir, "/",
                          state_name) != 0) {
        fail(err, errlen, "output path is too long");
        goto done;
    }
    if (temp_name(image_json_tmp, sizeof(image_json_tmp), image_json) != 0
            || temp_name(image_bin_tmp, sizeof(image_bin_tmp), image_bin) != 0
            || temp_name(state_path_tmp, sizeof(state_path_tmp),
                         state_path) != 0) {
        fail(err, errlen, "output temporary path is too long");
        goto done;
    }
    jv = jv_doc_begin(64 * 1024);
    if (jv == NULL) {
        fail(err, errlen, "out of memory for the image document");
        goto done;
    }
    doc = jv_obj();
    if (doc == NULL
            || jv_put(doc, "schema_version",
                      jv_str(IBMI_IMAGE_SCHEMA)) != 0
            || jv_put(doc, "kind", jv_str("loaded-image")) != 0
            || jv_put(doc, "program", program_json(obj, s, im)) != 0
            || jv_put(doc, "runtime_layout", layout_json(s)) != 0
            || jv_put(doc, "memory", memory_json(obj, im, &segments, &blob,
                                                bin_name)) != 0
            || jv_put(doc, "toc", toc_json(obj, s, im)) != 0
            || jv_put(doc, "activation", activation_json(obj, s, im)) != 0
            || jv_put(doc, "relocations",
                      relocations_json(obj, s, im)) != 0
            || jv_put(doc, "initial_state", jv_str(state_name)) != 0) {
        fail(err, errlen, "out of memory for the image document");
        goto done;
    }
    state = state_json(obj, s, im, image_name);
    /* One document-owned check covers every nested image/state builder:
     * a partial tree is never serialized. */
    if (jv->failed || state == NULL) {
        fail(err, errlen, "out of memory while building the image/state "
             "documents");
        goto done;
    }
    /* Write a complete temporary set first; a destination is touched only
     * by the final rename, so a failure before publishing leaves any
     * pre-existing output untouched. */
    if (write_json_file(image_json_tmp, doc, err, errlen) != 0) {
        goto done;
    }
    if (write_bytes_to(image_bin_tmp, blob.p == NULL ? "" : blob.p, blob.n,
                       err, errlen) != 0) {
        goto done;
    }
    if (write_json_file(state_path_tmp, state, err, errlen) != 0) {
        goto done;
    }
    if (rename(image_json_tmp, image_json) != 0
            || rename(image_bin_tmp, image_bin) != 0
            || rename(state_path_tmp, state_path) != 0) {
        fail(err, errlen, "cannot publish the output set: %s",
             strerror(errno));
        goto done;
    }
    image_json_tmp[0] = '\0';
    image_bin_tmp[0] = '\0';
    state_path_tmp[0] = '\0';
    rc = 0;
done:
    if (rc != 0) {
        /* Only this attempt's temporary files are removed; destinations are
         * never unlinked here. */
        if (image_json_tmp[0] != '\0') {
            (void)unlink(image_json_tmp);
        }
        if (image_bin_tmp[0] != '\0') {
            (void)unlink(image_bin_tmp);
        }
        if (state_path_tmp[0] != '\0') {
            (void)unlink(state_path_tmp);
        }
    }
    jv_doc_end(jv);
    seg_list_free(&segments);
    free(blob.p);
    return rc;
}
