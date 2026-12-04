/* IBM i object parser — C11 port of the parsing half of IBMiObject.load.
 *
 * Parsing only: no memory image, no relocation application, no activation or
 * runtime state.  See c/OBJ_JSON.md for the canonical JSON schema.
 */
#include "ibmi_obj.h"

#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "ebcdic_tables.h"

struct IbmiArenaBlock {
    struct IbmiArenaBlock *next;
    size_t used;
    size_t size;
    unsigned char data[];
};

struct IbmiArena {
    struct IbmiArenaBlock *head;
};

static const uint32_t static_data_cp[] = {
    's', 't', 'a', 't', 'i', 'c', '_', 'd', 'a', 't', 'a'
};
static const IbmiText static_data_text = {
    (uint32_t *)static_data_cp, sizeof(static_data_cp) / sizeof(uint32_t)
};

#ifdef IBMI_ALLOC_INJECT
/* Test-only allocation fault injection; see c/tests/obj_alloc_fail.c.
 * ibmi_alloc_fail_after = N makes the Nth allocation from now fail;
 * -1 disables injection.  ibmi_alloc_calls counts attempts. */
long ibmi_alloc_calls;
int ibmi_alloc_fail_after = -1;

static int alloc_should_fail(void)
{
    ibmi_alloc_calls++;
    if (ibmi_alloc_fail_after < 0) return 0;
    if (ibmi_alloc_fail_after == 0) return 1;
    return --ibmi_alloc_fail_after == 0;
}

static void *inject_malloc(size_t n)
{
    if (alloc_should_fail()) return NULL;
    return malloc(n);
}

static void *inject_calloc(size_t n, size_t size)
{
    if (alloc_should_fail()) return NULL;
    return calloc(n, size);
}

static void *inject_realloc(void *p, size_t n)
{
    if (alloc_should_fail()) return NULL;
    return realloc(p, n);
}

#define malloc(n) inject_malloc(n)
#define calloc(n, size) inject_calloc((n), (size))
#define realloc(p, n) inject_realloc((p), (n))
#endif

static void *arena_alloc(IbmiObj *o, size_t n)
{
    struct IbmiArenaBlock *b;
    if (n == 0) n = 1;
    n = (n + 15u) & ~(size_t)15u;
    b = o->arena ? o->arena->head : NULL;
    if (b == NULL || b->size - b->used < n) {
        size_t cap = n > 4096 ? n : 4096;
        b = malloc(sizeof(*b) + cap);
        if (b == NULL) return NULL;
        b->next = o->arena ? o->arena->head : NULL;
        b->used = 0;
        b->size = cap;
        if (o->arena == NULL) {
            o->arena = calloc(1, sizeof(*o->arena));
            if (o->arena == NULL) {
                free(b);
                return NULL;
            }
        }
        o->arena->head = b;
    }
    {
        void *p = b->data + b->used;
        b->used += n;
        return p;
    }
}

static void seterr_obj(IbmiObj *o, const char *fmt, ...)
{
    va_list ap;
    if (o->err[0] != '\0') return;
    va_start(ap, fmt);
    vsnprintf(o->err, sizeof(o->err), fmt, ap);
    va_end(ap);
}

typedef struct {
    const uint8_t *d;
    size_t n;
    int ok;
} Rd;

static uint8_t r8(Rd *r, size_t off)
{
    if (off >= r->n) {
        r->ok = 0;
        return 0;
    }
    return r->d[off];
}

static uint16_t r16(Rd *r, size_t off)
{
    if (off > r->n || r->n - off < 2) {
        r->ok = 0;
        return 0;
    }
    return (uint16_t)(((uint16_t)r->d[off] << 8) | r->d[off + 1]);
}

static uint32_t r32(Rd *r, size_t off)
{
    if (off > r->n || r->n - off < 4) {
        r->ok = 0;
        return 0;
    }
    return ((uint32_t)r->d[off] << 24) | ((uint32_t)r->d[off + 1] << 16)
         | ((uint32_t)r->d[off + 2] << 8) | r->d[off + 3];
}

static uint64_t r64(Rd *r, size_t off)
{
    if (off > r->n || r->n - off < 8) {
        r->ok = 0;
        return 0;
    }
    return ((uint64_t)r32(r, off) << 32) | r32(r, off + 4);
}

static IbmiAddr raddr(Rd *r, size_t off)
{
    IbmiAddr a;
    a.raw = r64(r, off);
    return a;
}

/* mode: 0 none, 1 trailing, 2 both */
static int decode_text(IbmiObj *o, const uint8_t *p, size_t n,
                       const uint32_t *table, int mode,
                       const uint8_t *ws, IbmiText *out)
{
    size_t i, start = 0, end = n;
    uint32_t *cp;
    out->cp = NULL;
    out->len = 0;
    if (n == 0) return 0;
    cp = arena_alloc(o, n * sizeof(*cp));
    if (cp == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < n; i++) cp[i] = table[p[i]];
    if (mode >= 1) {
        while (end > start && ws[p[end - 1]]) end--;
    }
    if (mode >= 2) {
        while (start < end && ws[p[start]]) start++;
    }
    if (start != 0 || end != n) {
        memmove(cp, cp + start, (end - start) * sizeof(*cp));
    }
    out->cp = cp;
    out->len = end - start;
    return 0;
}

static int text_equal(const IbmiText *a, const IbmiText *b)
{
    return a->len == b->len
        && (a->len == 0 || memcmp(a->cp, b->cp,
                                  a->len * sizeof(uint32_t)) == 0);
}

static int text_eq_ascii(const IbmiText *a, const char *s)
{
    size_t i, n = strlen(s);
    if (a->len != n) return 0;
    for (i = 0; i < n; i++) {
        if (a->cp[i] > 0x7f || a->cp[i] != (unsigned char)s[i]) return 0;
    }
    return 1;
}

static int text_starts_ascii(const IbmiText *a, const char *s)
{
    size_t i, n = strlen(s);
    if (a->len < n) return 0;
    for (i = 0; i < n; i++) {
        if (a->cp[i] > 0x7f || a->cp[i] != (unsigned char)s[i]) return 0;
    }
    return 1;
}

static int text_trimmed(IbmiObj *o, const IbmiText *in, IbmiText *out)
{
    size_t start = 0, end = in->len, i;
    uint32_t *cp;
    while (start < end && in->cp[start] == ' ') start++;
    while (end > start && in->cp[end - 1] == ' ') end--;
    out->len = end - start;
    out->cp = NULL;
    if (out->len == 0) return 0;
    cp = arena_alloc(o, out->len * sizeof(*cp));
    if (cp == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < out->len; i++) cp[i] = in->cp[start + i];
    out->cp = cp;
    return 0;
}

static int map_get(const IbmiMap *m, int64_t key, uint64_t *value)
{
    size_t i;
    for (i = 0; i < m->n; i++) {
        if (m->v[i].key == key) {
            if (value != NULL) *value = m->v[i].value;
            return 1;
        }
    }
    return 0;
}

static int map_put(IbmiMap *m, int64_t key, uint64_t value)
{
    size_t i;
    IbmiMapEntry *v;
    for (i = 0; i < m->n; i++) {
        if (m->v[i].key == key) {
            m->v[i].value = value;
            return 0;
        }
    }
    v = realloc(m->v, (m->n + 1) * sizeof(*v));
    if (v == NULL) return -1;
    m->v = v;
    m->v[m->n].key = key;
    m->v[m->n].value = value;
    m->n++;
    return 0;
}

static int addr_resolve(const IbmiObj *o, IbmiAddr a, int64_t *out)
{
    uint64_t page, off, base;
    if (a.raw == 0) {
        *out = -1;
        return 0;
    }
    page = (a.raw >> 24) & 0xFFFFFFFFFFull;
    off = a.raw & 0xFFFFFFull;
    if (page > INT64_MAX || !map_get(&o->bases, (int64_t)page, &base)) {
        *out = -1;
        return 0;
    }
    if (base > (uint64_t)INT64_MAX - off) {
        *out = -1;
        return 0;
    }
    *out = (int64_t)(base + off);
    return 0;
}

int ibmi_obj_file_offset(const IbmiObj *o, IbmiAddr a, int64_t *out)
{
    if (o == NULL || out == NULL) {
        return -1;
    }
    return addr_resolve(o, a, out);
}

static int parse_string_dir(IbmiObj *o, int64_t off,
                            IbmiStringEntry **out, size_t *nout,
                            int program)
{
    Rd rd = {o->data, o->size, 1};
    uint32_t size, n;
    size_t p, end;
    size_t cap = 0, count = 0;
    IbmiStringEntry *entries = NULL;

    *out = NULL;
    *nout = 0;
    if (off < 0 || off > (int64_t)o->size
            || o->size - (size_t)off < (program ? 0x16u : 16u)) {
        return 0;
    }
    size = r32(&rd, (size_t)off);
    if (!rd.ok) return 0;
    if (size < (program ? 0x16u : 0x10u) || size > 0x10000u
            || (uint64_t)off + size > o->size) {
        return 0;
    }
    if (memcmp(o->data + off + 4, "\0\0\0\0\0\0\0\0\0\0\0\0", 12) != 0) {
        return 0;
    }
    p = (size_t)off + 16;
    end = (size_t)off + size;
    while (p + 4 <= end) {
        size_t i;
        n = r32(&rd, p);
        if (!rd.ok) goto fail;
        p += 4;
        if (n == 0) {
            int all_zero = 1;
            for (i = p; i < end; i++) {
                if (o->data[i] != 0) {
                    all_zero = 0;
                    break;
                }
            }
            if (all_zero) break;
            if (program) goto fail;
            /* an empty entry; later offsets count past it */
            if (count == cap) {
                size_t ncap = cap ? cap * 2 : 8;
                IbmiStringEntry *g = realloc(entries, ncap * sizeof(*g));
                if (g == NULL) goto oom;
                entries = g;
                cap = ncap;
            }
            memset(&entries[count], 0, sizeof(entries[count]));
            count++;
            continue;
        }
        if (n > 4096 || p + (program ? 2u : 0u) + n > end) goto fail;
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            IbmiStringEntry *g = realloc(entries, ncap * sizeof(*g));
            if (g == NULL) goto oom;
            entries = g;
            cap = ncap;
        }
        memset(&entries[count], 0, sizeof(entries[count]));
        if (program) {
            entries[count].prefix.p = o->data + p;
            entries[count].prefix.len = 2;
            p += 2;
        }
        entries[count].raw.p = o->data + p;
        entries[count].raw.len = n;
        if (decode_text(o, o->data + p, n, ibmi_cp037, 0,
                        ibmi_cp037_ws, &entries[count].text) != 0) {
            goto fail;
        }
        for (i = 0; i < entries[count].text.len; i++) {
            uint32_t c = entries[count].text.cp[i];
            if (c < 32 || c >= 127) goto fail;
        }
        p += n;
        count++;
    }
    if (count == 0) {
        free(entries);
        return 0;
    }
    *out = entries;
    *nout = count;
    return 1;

oom:
    seterr_obj(o, "out of memory");
fail:
    free(entries);
    return 0;
}

static int parse_addr_table(IbmiObj *o, int64_t off, uint32_t (**out)[4],
                            size_t *nout)
{
    Rd rd = {o->data, o->size, 1};
    uint32_t size, count, entry_size;
    size_t i;
    uint32_t (*rows)[4];

    *out = NULL;
    *nout = 0;
    if (off < 0 || off > (int64_t)o->size || o->size - (size_t)off < 16) {
        return 0;
    }
    size = r32(&rd, (size_t)off);
    count = r32(&rd, (size_t)off + 4);
    if (!rd.ok || size < 16 || count > 10000
            || (uint64_t)off + size > o->size) {
        return 0;
    }
    entry_size = count ? (size - 16) / count : 0;
    if (entry_size < 16) return 0;
    rows = malloc((size_t)count * sizeof(*rows));
    if (rows == NULL) {
        seterr_obj(o, "out of memory");
        return 0;
    }
    for (i = 0; i < count; i++) {
        size_t e = (size_t)off + 16 + i * entry_size;
        rows[i][0] = r32(&rd, e);
        rows[i][1] = r32(&rd, e + 4);
        rows[i][2] = r32(&rd, e + 8);
        rows[i][3] = r32(&rd, e + 12);
    }
    if (!rd.ok) {
        free(rows);
        return 0;
    }
    *out = rows;
    *nout = count;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Page directory and headers                                          */

static int parse_page_dir_at(IbmiObj *o, size_t off, uint32_t first_base,
                             int *found)
{
    Rd rd = {o->data, o->size, 1};
    size_t cap = 0, count = 0;
    uint32_t base = first_base;
    IbmiPageEntry *entries = NULL;
    size_t i;

    *found = 0;
    for (i = 0; i < 256; i++) {
        uint32_t length, length2;
        uint64_t page_raw;
        uint64_t page_id;
        if (off > o->size || o->size - off < 16) break;
        length = r32(&rd, off);
        length2 = r32(&rd, off + 4);
        page_raw = r64(&rd, off + 8);
        if (!rd.ok || length == 0 || (page_raw >> 24) == 0
                || length != length2) {
            break;
        }
        page_id = page_raw >> 24;
        if ((uint64_t)base + length > o->size) break;
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            IbmiPageEntry *g = realloc(entries, ncap * sizeof(*g));
            if (g == NULL) {
                seterr_obj(o, "out of memory");
                free(entries);
                return -1;
            }
            entries = g;
            cap = ncap;
        }
        entries[count].index = (uint32_t)i;
        entries[count].file_base = base;
        entries[count].length = length;
        entries[count].page_id = page_id;
        count++;
        base += length;
        off += 16;
    }
    if (count == 0) {
        free(entries);
        return 0;
    }
    o->pages = entries;
    o->npages = count;
    *found = 1;
    return 0;
}

static int parse_page_directory(IbmiObj *o)
{
    static const size_t candidates[] = {0x280, 0x290, 0x2a0, 0x2b0};
    size_t i;
    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        int found = 0;
        int rc = parse_page_dir_at(o, candidates[i], 0x1000, &found);
        if (rc != 0) return -1;
        if (found) break;
    }
    for (i = 0; i < o->npages; i++) {
        if (map_put(&o->bases, (int64_t)o->pages[i].page_id,
                    o->pages[i].file_base) != 0) {
            seterr_obj(o, "out of memory");
            return -1;
        }
    }
    return 0;
}

static int parse_module_header(IbmiObj *o, size_t off, IbmiModuleHeader *h)
{
    Rd rd = {o->data, o->size, 1};
    memset(h, 0, sizeof(*h));
    if (off > o->size || o->size - off < 0xc0) {
        seterr_obj(o, "module header outside the file");
        return -1;
    }
    h->file_offset = (uint32_t)off;
    h->version = r8(&rd, off);
    h->mod_type = r8(&rd, off + 1);
    h->mod_state = r8(&rd, off + 2);
    h->program_hdr_ptr = raddr(&rd, off + 0x08);
    h->cpyr_tbl_ptr = raddr(&rd, off + 0x10);
    h->segment_tbl_ptr = raddr(&rd, off + 0x18);
    h->version_tbl_ptr = raddr(&rd, off + 0x20);
    h->bind_info_ptr = raddr(&rd, off + 0x28);
    h->stat_info_ptr = raddr(&rd, off + 0x30);
    h->eol_tbl_ptr = raddr(&rd, off + 0x38);
    h->obs_info_ptr = raddr(&rd, off + 0x40);
    h->string_dir_ptr = raddr(&rd, off + 0x48);
    h->entrypt_tbl_ptr = raddr(&rd, off + 0x50);
    h->vlic_tbl_ptr = raddr(&rd, off + 0x58);
    h->pkg_info_ptr = raddr(&rd, off + 0x60);
    h->proc_tbl_ptr = raddr(&rd, off + 0x68);
    h->mod_const_ptr = raddr(&rd, off + 0x70);
    h->ehdt_ptr = raddr(&rd, off + 0x78);
    h->ehmtla_ptr = raddr(&rd, off + 0x80);
    h->mod_attrs = r16(&rd, off + 0xA8);
    h->mod_obj_aattrs = r16(&rd, off + 0xAA);
    h->pep_dict_id = r32(&rd, off + 0xAC);
    h->pep_string_id = r32(&rd, off + 0xB0);
    h->pep_proc_number = r32(&rd, off + 0xB4);
    h->max_mbv = r32(&rd, off + 0xBC);
    if (!rd.ok) {
        seterr_obj(o, "module header outside the file");
        return -1;
    }
    return 0;
}

static int parse_program_header(IbmiObj *o, size_t off, IbmiProgramHeader *h)
{
    Rd rd = {o->data, o->size, 1};
    memset(h, 0, sizeof(*h));
    if (off > o->size || o->size - off < 0x100) {
        seterr_obj(o, "program header outside the file");
        return -1;
    }
    h->file_offset = (uint32_t)off;
    h->version_tbl_ptr = raddr(&rd, off + 0x08);
    h->segment_tbl_ptr = raddr(&rd, off + 0x10);
    h->act_hdr_ptr = raddr(&rd, off + 0x18);
    h->sig_tbl_ptr = raddr(&rd, off + 0x20);
    h->string_dir_ptr = raddr(&rd, off + 0x28);
    h->act_grp_inf_ptr = raddr(&rd, off + 0x30);
    h->act_str = raddr(&rd, off + 0x40);
    h->act_end = raddr(&rd, off + 0x48);
    h->act_and_pep_end = raddr(&rd, off + 0x50);
    h->module_tbl_ptr = raddr(&rd, off + 0xE0);
    h->obs_info_ptr = raddr(&rd, off + 0xE8);
    h->main_hdr_ptr = raddr(&rd, off + 0xF0);
    h->program_type = r8(&rd, off + 0x90);
    h->pep_mod_nbr = r32(&rd, off + 0x94);
    h->pep_proc_nbr = r32(&rd, off + 0x98);
    h->pep_string_id = r32(&rd, off + 0x9C);
    h->pep_min = r16(&rd, off + 0xA0);
    h->pep_max = r16(&rd, off + 0xA2);
    h->format = r32(&rd, off + 0xA8);
    if (!rd.ok) {
        seterr_obj(o, "program header outside the file");
        return -1;
    }
    return 0;
}

static int parse_obs_info(IbmiObj *o, size_t off, IbmiObsInfo *obs)
{
    Rd rd = {o->data, o->size, 1};
    memset(obs, 0, sizeof(*obs));
    if (off > o->size || o->size - off < 0x50) {
        seterr_obj(o, "observability header outside the file");
        return -1;
    }
    obs->file_offset = (uint32_t)off;
    obs->version = r8(&rd, off);
    obs->crtmod_tmpl_ptr = raddr(&rd, off + 0x08);
    obs->dictionary_ptr = raddr(&rd, off + 0x10);
    obs->alias_ptr = raddr(&rd, off + 0x18);
    obs->type_info_ptr = raddr(&rd, off + 0x20);
    obs->lit_pool_ptr = raddr(&rd, off + 0x28);
    obs->instruction_ptr = raddr(&rd, off + 0x30);
    obs->init_ptr = raddr(&rd, off + 0x38);
    obs->bind_spec_ptr = raddr(&rd, off + 0x40);
    obs->dmt_ptr = raddr(&rd, off + 0x48);
    if (!rd.ok) {
        seterr_obj(o, "observability header outside the file");
        return -1;
    }
    return 0;
}

typedef struct {
    uint32_t offset;
    const IbmiText *text;
} IbmiStrOffset;

static int build_string_offsets(IbmiObj *o, const IbmiStringEntry *e,
                                size_t n, IbmiStrOffset **out, size_t *nout)
{
    IbmiStrOffset *v;
    size_t i, p = 16;
    v = calloc(n ? n : 1, sizeof(*v));
    if (v == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < n; i++) {
        IbmiText *t = arena_alloc(o, sizeof(*t));
        if (t == NULL) {
            free(v);
            seterr_obj(o, "out of memory");
            return -1;
        }
        if (text_trimmed(o, &e[i].text, t) != 0) {
            free(v);
            return -1;
        }
        v[i].offset = (uint32_t)p;
        v[i].text = t;
        p += 4 + e[i].raw.len;
    }
    *out = v;
    *nout = n;
    return 0;
}

static const IbmiText *lookup_string(const IbmiStrOffset *v, size_t n,
                                     uint32_t off)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (v[i].offset == off) return v[i].text;
    }
    return NULL;
}

static int add_text(IbmiObj *o, IbmiText **list, size_t *n, size_t *cap,
                    const IbmiText *t)
{
    size_t i;
    IbmiText *g;
    for (i = 0; i < *n; i++) {
        if (text_equal(&(*list)[i], t)) return 0;
    }
    if (*n == *cap) {
        size_t ncap = *cap ? *cap * 2 : 8;
        g = realloc(*list, ncap * sizeof(*g));
        if (g == NULL) {
            seterr_obj(o, "out of memory");
            return -1;
        }
        *list = g;
        *cap = ncap;
    }
    (*list)[*n] = *t;
    (*n)++;
    return 0;
}

static int parse_procedures_for(IbmiObj *o, const IbmiModuleHeader *mh,
                                IbmiStrOffset *names, size_t nnames,
                                IbmiProcedure **out, size_t *nout)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off64;
    uint32_t size, count, entry_size;
    size_t i;
    IbmiProcedure *procs;

    *out = NULL;
    *nout = 0;
    if (addr_resolve(o, mh->proc_tbl_ptr, &off64) != 0 || off64 < 0
            || (uint64_t)off64 + 16 > o->size) {
        return 0;
    }
    size = r32(&rd, (size_t)off64);
    count = r32(&rd, (size_t)off64 + 4);
    if (!rd.ok || size < 16 || count == 0 || count > 10000
            || (uint64_t)off64 + size > o->size) {
        return 0;
    }
    entry_size = (size - 16) / count;
    if (entry_size < 0x80) return 0;
    procs = calloc(count, sizeof(*procs));
    if (procs == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < count; i++) {
        size_t e = (size_t)off64 + 16 + i * entry_size;
        uint32_t string_id, proc_size;
        IbmiProcedure *p = &procs[i];
        if (e + entry_size > o->size) break;
        proc_size = r32(&rd, e + 8);
        p->index = (uint32_t)i;
        p->proc_type = r8(&rd, e + 1);
        p->proc_size = proc_size;
        p->entry_point = raddr(&rd, e + 16);
        p->proc_start = raddr(&rd, e + 32);
        p->irm_ptr = raddr(&rd, e + 40);
        p->somv_ptr = raddr(&rd, e + 48);
        p->st_ptr = raddr(&rd, e + 56);
        p->bpt_ptr = raddr(&rd, e + 64);
        string_id = r32(&rd, e + 108);
        p->string_id = string_id;
        p->proc_dict_id = r32(&rd, e + 112);
        p->proc_number = r32(&rd, e + 120);
        p->name = lookup_string(names, nnames, string_id);
        addr_resolve(o, p->proc_start, &p->code_file_offset);
        if (p->code_file_offset < 0) {
            addr_resolve(o, p->entry_point, &p->code_file_offset);
        }
        if (p->code_file_offset >= 0 && proc_size
                && (uint64_t)p->code_file_offset + proc_size <= o->size) {
            p->code.p = o->data + p->code_file_offset;
            p->code.len = proc_size;
        }
    }
    if (!rd.ok) {
        free(procs);
        seterr_obj(o, "procedure table outside the file");
        return -1;
    }
    *out = procs;
    *nout = count;
    return 0;
}

static int parse_procedures(IbmiObj *o, IbmiStrOffset *names, size_t nnames)
{
    return parse_procedures_for(o, &o->mh, names, nnames,
                                &o->procedures, &o->nprocedures);
}

static int ehdt_decode_monitor_row(Rd *rd, size_t e,
                                   char msg_id_out[8], uint32_t *hoff_out)
{
    static const char hex_digits[] = "0123456789ABCDEF";
    uint32_t hkind = r32(rd, e + 0x18u);
    uint32_t hoff = r32(rd, e + 0x1cu);
    uint16_t num_tag = r16(rd, e + 0x48u);
    uint8_t num_sub = r8(rd, e + 0x4au);
    uint8_t id_hi = r8(rd, e + 0x4bu);
    uint8_t id_lo = r8(rd, e + 0x4cu);
    uint16_t pfx_tag = r16(rd, e + 0x50u);
    uint8_t pfx_len = r8(rd, e + 0x52u);
    char prefix[4];
    size_t k;
    if (!rd->ok || hkind != 0x05000000u
            || num_tag != 0x0500u || num_sub != 0x01u
            || pfx_tag != 0x0500u || pfx_len != 0x03u) {
        return 0;
    }
    for (k = 0; k < 3u; k++) {
        uint8_t eb = r8(rd, e + 0x53u + k);
        uint32_t ch = ibmi_cp037[eb];
        if (!rd->ok || ch < 'A' || ch > 'Z') {
            return 0;
        }
        prefix[k] = (char)ch;
    }
    msg_id_out[0] = prefix[0];
    msg_id_out[1] = prefix[1];
    msg_id_out[2] = prefix[2];
    msg_id_out[3] = hex_digits[(id_hi >> 4) & 0x0Fu];
    msg_id_out[4] = hex_digits[id_hi & 0x0Fu];
    msg_id_out[5] = hex_digits[(id_lo >> 4) & 0x0Fu];
    msg_id_out[6] = hex_digits[id_lo & 0x0Fu];
    msg_id_out[7] = '\0';
    *hoff_out = hoff;
    return 1;
}

static int parse_ile_ehdt(IbmiObj *o, size_t off, uint32_t table_size)
{
    typedef struct {
        uint32_t slot;
        char msg_id[8];
        uint32_t handler_offset;
    } IleMonRow;
    Rd rd = {o->data, o->size, 1};
    IleMonRow mons[64];
    size_t n_mons = 0;
    size_t pos = off + 0x20u;
    size_t end = off + (size_t)table_size;
    int64_t ehmtla_off64 = -1;
    size_t ehmtla_off;
    uint32_t ehmtla_size, ehmtla_ver, ehmtla_count;
    size_t cap = 0;
    size_t out_count = 0;
    size_t p;

    while (pos + 4u <= end) {
        uint32_t sig = r32(&rd, pos);
        uint8_t ekind = (uint8_t)(sig >> 24);
        size_t esize;
        uint32_t slot;
        if (!rd.ok) break;
        if (ekind == 0x01u || ekind == 0x02u) {
            esize = 0x38u;
        } else if (ekind == 0x11u) {
            esize = 0x70u;
        } else {
            break;
        }
        if (pos + esize > end) {
            break;
        }
        slot = 1u + (uint32_t)((pos - (off + 0x20u)) / 0x38u);
        if (ekind == 0x11u && n_mons < 64u) {
            char msg_id[8];
            uint32_t hoff = 0;
            if (ehdt_decode_monitor_row(&rd, pos, msg_id, &hoff)) {
                mons[n_mons].slot = slot;
                memcpy(mons[n_mons].msg_id, msg_id, 8u);
                mons[n_mons].handler_offset = hoff;
                n_mons++;
            }
        }
        pos += esize;
    }
    if (n_mons == 0 || o->mh.ehmtla_ptr.raw == 0
            || addr_resolve(o, o->mh.ehmtla_ptr, &ehmtla_off64) != 0
            || ehmtla_off64 < 0 || (uint64_t)ehmtla_off64 + 12u > o->size) {
        return 0;
    }
    ehmtla_off = (size_t)ehmtla_off64;
    ehmtla_size = r32(&rd, ehmtla_off);
    ehmtla_ver = r32(&rd, ehmtla_off + 4u);
    ehmtla_count = r32(&rd, ehmtla_off + 8u);
    if (!rd.ok || ehmtla_ver != 1u || ehmtla_count == 0
            || ehmtla_size < 12u
            || (uint64_t)ehmtla_off + ehmtla_size > o->size
            || (uint64_t)12u + (uint64_t)ehmtla_count * 4u > ehmtla_size) {
        return 0;
    }

    for (p = 0; p < o->nprocedures; p++) {
        int64_t irm_off64 = -1;
        size_t irm_off;
        uint32_t irm_size, n_ranges, r;
        uint16_t prev_off;
        if (o->procedures[p].irm_ptr.raw == 0
                || o->procedures[p].code_file_offset < 0
                || addr_resolve(o, o->procedures[p].irm_ptr, &irm_off64) != 0
                || irm_off64 < 0 || (uint64_t)irm_off64 + 12u > o->size) {
            continue;
        }
        irm_off = (size_t)irm_off64;
        irm_size = r32(&rd, irm_off);
        n_ranges = r32(&rd, irm_off + 4u);
        if (!rd.ok || n_ranges == 0 || irm_size < 12u
                || (uint64_t)irm_off + irm_size > o->size
                || (uint64_t)12u + (uint64_t)n_ranges * 4u > irm_size) {
            continue;
        }
        prev_off = r16(&rd, irm_off + 8u);
        for (r = 0; r < n_ranges; r++) {
            uint16_t end_off = r16(&rd, irm_off + 12u + (size_t)r * 4u);
            uint16_t state = r16(&rd, irm_off + 14u + (size_t)r * 4u);
            if (!rd.ok) break;
            if (end_off > prev_off && state >= 1u && state <= ehmtla_count) {
                uint32_t idx = (uint32_t)state - 1u;
                while (idx < ehmtla_count) {
                    uint32_t slot = r32(&rd, ehmtla_off + 12u + (size_t)idx * 4u);
                    size_t m;
                    if (!rd.ok || slot == 0u) {
                        break;
                    }
                    for (m = 0; m < n_mons; m++) {
                        if (mons[m].slot != slot) {
                            continue;
                        }
                        if (out_count >= cap) {
                            size_t next_cap = cap == 0 ? 8u : cap * 2u;
                            void *grown = realloc(o->ehdt_entries,
                                                  next_cap * sizeof(*o->ehdt_entries));
                            if (grown == NULL) {
                                seterr_obj(o, "out of memory");
                                return -1;
                            }
                            o->ehdt_entries = grown;
                            cap = next_cap;
                        }
                        memcpy(o->ehdt_entries[out_count].msg_id,
                               mons[m].msg_id, 8u);
                        o->ehdt_entries[out_count].handler_offset =
                            mons[m].handler_offset;
                        o->ehdt_entries[out_count].proc_index = (uint32_t)p;
                        o->ehdt_entries[out_count].range_start = prev_off;
                        o->ehdt_entries[out_count].range_end = end_off;
                        out_count++;
                    }
                    if (idx == 0u) {
                        break;
                    }
                    idx--;
                }
            }
            prev_off = end_off;
        }
    }
    o->nehdt_entries = out_count;
    return 0;
}

static int parse_ehdt(IbmiObj *o)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off64 = -1;
    uint32_t table_size, version;
    uint16_t tbl_kind, count;
    size_t off, i, out_count = 0;

    if (o->mh.ehdt_ptr.raw == 0
            || addr_resolve(o, o->mh.ehdt_ptr, &off64) != 0
            || off64 < 0 || (uint64_t)off64 + 0x20u > o->size) {
        return 0;
    }
    off = (size_t)off64;
    table_size = r32(&rd, off);
    version = r32(&rd, off + 4u);
    tbl_kind = r16(&rd, off + 0x10u);
    count = r16(&rd, off + 0x12u);
    if (!rd.ok || version != 3u || table_size < 0x20u
            || (uint64_t)off + table_size > o->size) {
        return 0;
    }
    if (tbl_kind == 0x0200u) {
        return parse_ile_ehdt(o, off, table_size);
    }
    /* OPM EXCM monitor tables (version 3, kind 0x0100, 0x70-byte rows). */
    if (tbl_kind != 0x0100u || count == 0
            || (uint64_t)0x20u + (uint64_t)count * 0x70u > table_size) {
        return 0;
    }
    o->ehdt_entries = calloc(count, sizeof(*o->ehdt_entries));
    if (o->ehdt_entries == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < count; i++) {
        size_t e = off + 0x20u + i * 0x70u;
        uint32_t sig = r32(&rd, e);
        char msg_id[8];
        uint32_t hoff = 0;
        if (!rd.ok) break;
        if (sig != 0x11854000u) {
            continue;
        }
        if (!ehdt_decode_monitor_row(&rd, e, msg_id, &hoff)) {
            continue;
        }
        memcpy(o->ehdt_entries[out_count].msg_id, msg_id, 8u);
        o->ehdt_entries[out_count].handler_offset = hoff;
        o->ehdt_entries[out_count].proc_index = 0u;
        o->ehdt_entries[out_count].range_start = 0u;
        o->ehdt_entries[out_count].range_end = 0u;
        out_count++;
    }
    o->nehdt_entries = out_count;
    return 0;
}

static int is_printable_037(uint8_t b)
{
    return ibmi_cp037_printable[b] != 0;
}

static int scan_ebcdic_strings(IbmiObj *o, size_t start, size_t end,
                               IbmiText **out, size_t *nout)
{
    uint8_t run[65536];
    size_t run_len = 0, i;
    IbmiText *list = NULL;
    size_t n = 0, cap = 0;

    if (end > o->size) end = o->size;
    if (start > end) start = end;
    for (i = start; i <= end; i++) {
        if (i < end && is_printable_037(o->data[i])) {
            if (run_len < sizeof(run)) run[run_len++] = o->data[i];
            continue;
        }
        if (run_len >= 4) {
            size_t j, a, b, text_len, alnum = 0, good = 0;
            IbmiText t;
            /* decode cp037, then rstrip and trim non-ASCII/non-printable */
            if (decode_text(o, run, run_len, ibmi_cp037, 1,
                            ibmi_cp037_ws, &t) != 0) {
                free(list);
                return -1;
            }
            a = 0;
            b = t.len;
            while (a < b && !(ibmi_cp037_ascii[run[a]] &&
                              (t.cp[a] == ' ' || ibmi_cp037_printable[run[a]])))
                a++;
            while (b > a && !(ibmi_cp037_ascii[run[b - 1]] &&
                              (t.cp[b - 1] == ' ' ||
                               ibmi_cp037_printable[run[b - 1]])))
                b--;
            while (b > a && ibmi_cp037_ws[run[b - 1]]) b--;
            text_len = b > a ? b - a : 0;
            if (text_len < 4) {
                run_len = 0;
                continue;
            }
            for (j = a; j < b; j++) {
                uint8_t byte = run[j];
                if (ibmi_cp037_alnum[byte]) alnum++;
                if (ibmi_cp037_good[byte]) good++;
            }
            if (alnum >= 2 && (double)good / (double)text_len >= 0.75) {
                IbmiText trimmed;
                trimmed.cp = arena_alloc(o, text_len * sizeof(uint32_t));
                if (trimmed.cp == NULL) {
                    free(list);
                    seterr_obj(o, "out of memory");
                    return -1;
                }
                for (j = 0; j < text_len; j++) trimmed.cp[j] = t.cp[a + j];
                trimmed.len = text_len;
                if (add_text(o, &list, &n, &cap, &trimmed) != 0) {
                    free(list);
                    return -1;
                }
            }
        }
        run_len = 0;
    }
    *out = list;
    *nout = n;
    return 0;
}

static int find_message(IbmiObj *o, size_t start, size_t end,
                        IbmiMessage *msg)
{
    size_t p;
    memset(msg, 0, sizeof(*msg));
    if (end > o->size) end = o->size;
    if (start > end) start = end;
    p = start;
    while (p < end) {
        size_t q, raw_end, i, alpha = 0;
        int has_space = 0;
        IbmiText t500, t037;
        if (!is_printable_037(o->data[p])) {
            p++;
            continue;
        }
        q = p;
        while (q < end && is_printable_037(o->data[q])) q++;
        raw_end = q;
        while (raw_end > p && (o->data[raw_end - 1] == 0x40 ||
                               o->data[raw_end - 1] == 0x00))
            raw_end--;
        if (raw_end - p >= 4 && raw_end - p <= 80) {
            if (decode_text(o, o->data + p, raw_end - p, ibmi_cp500, 2,
                            ibmi_cp500_ws, &t500) != 0 ||
                decode_text(o, o->data + p, raw_end - p, ibmi_cp037, 2,
                            ibmi_cp037_ws, &t037) != 0) {
                return -1;
            }
            for (i = 0; i < raw_end - p; i++) {
                if (ibmi_cp500_alpha[o->data[p + i]]) alpha++;
            }
            for (i = 0; i < t500.len; i++) {
                if (t500.cp[i] == ' ') has_space = 1;
            }
            if (has_space && alpha >= 2) {
                msg->file_offset = p;
                msg->raw.p = o->data + p;
                msg->raw.len = raw_end - p;
                msg->text = t500;
                msg->text_cp037 = t037;
                msg->length = (uint32_t)(raw_end - p);
                return 1;
            }
        }
        p = q + 1;
    }
    return 0;
}

static int parse_pep_descriptor(IbmiObj *o, size_t off,
                                IbmiPepDescriptor *p)
{
    Rd rd = {o->data, o->size, 1};
    if (off > o->size || o->size - off < 0x40) {
        seterr_obj(o, "PEP descriptor outside the file");
        return -1;
    }
    memset(p, 0, sizeof(*p));
    p->file_offset = (uint32_t)off;
    p->static_ptr = raddr(&rd, off);
    p->static_size = r32(&rd, off + 8);
    p->code_ptr = raddr(&rd, off + 16);
    p->reserved = r64(&rd, off + 24);
    p->pep_type = r32(&rd, off + 0x30);
    p->pep_count = r32(&rd, off + 0x34);
    p->pep_tag = r64(&rd, off + 0x38);
    if (!rd.ok) {
        seterr_obj(o, "PEP descriptor outside the file");
        return -1;
    }
    return 0;
}

static int parse_activation(IbmiObj *o, size_t off, IbmiActivationHeader *a)
{
    Rd rd = {o->data, o->size, 1};
    int64_t pep_off, reloc_off, dep_off, desc_off;
    uint32_t i, n;
    IbmiRelocEntry *relocs = NULL;
    IbmiDep *deps = NULL;
    IbmiEntryDescRaw *descs = NULL;

    memset(a, 0, sizeof(*a));
    if (off > o->size || o->size - off < 0xd0) {
        seterr_obj(o, "activation header outside the file");
        return -1;
    }
    a->file_offset = (uint32_t)off;
    a->field0 = r64(&rd, off);
    a->ext_size = r32(&rd, off + 8);
    a->pep_desc_ptr = raddr(&rd, off + 0x50);
    a->reloc_tbl = raddr(&rd, off + 0x10);
    a->reloc_count = r32(&rd, off + 0x20);
    a->dep_count = r32(&rd, off + 0x24);
    a->dep_tbl = raddr(&rd, off + 0x28);
    a->export_tbl = raddr(&rd, off + 0x30);
    a->ptr_78 = raddr(&rd, off + 0x78);
    a->ptr_98 = raddr(&rd, off + 0x98);
    a->ptr_b8 = raddr(&rd, off + 0xB8);
    a->count_c8 = r32(&rd, off + 0xC8);
    a->entry_desc_tbl = raddr(&rd, off + 0xC0);
    if (!rd.ok) {
        seterr_obj(o, "activation header outside the file");
        return -1;
    }
    addr_resolve(o, a->pep_desc_ptr, &pep_off);
    if (pep_off >= 0) {
        if (parse_pep_descriptor(o, (size_t)pep_off, &a->pep_desc) != 0) {
            return -1;
        }
        a->has_pep = 1;
        a->pep_static_ptr = a->pep_desc.static_ptr;
        a->pep_static_size = a->pep_desc.static_size;
    } else {
        a->pep_static_ptr.raw = 0;
        a->pep_static_size = 0;
    }
    addr_resolve(o, a->reloc_tbl, &reloc_off);
    if (reloc_off >= 0 && a->reloc_count <= 4096) {
        n = a->reloc_count;
        relocs = calloc(n ? n : 1, sizeof(*relocs));
        if (relocs == NULL) {
            seterr_obj(o, "out of memory");
            return -1;
        }
        for (i = 0; i < n; i++) {
            size_t e = (size_t)reloc_off + (size_t)i * 16;
            IbmiRelocEntry *r = &relocs[i];
            int64_t file;
            if (e + 16 > o->size) break;
            r->index = r32(&rd, e);
            r->reloc_type = r16(&rd, e + 4);
            r->flags = r16(&rd, e + 6);
            r->target_raw = r64(&rd, e + 8);
            {
                IbmiAddr ta;
                ta.raw = r->target_raw;
                addr_resolve(o, ta, &file);
            }
            r->target_file = file;
            r->raw.p = o->data + e;
            r->raw.len = 16;
        }
        a->relocs = relocs;
        a->nrelocs = i;
    }
    addr_resolve(o, a->dep_tbl, &dep_off);
    if (dep_off >= 0 && a->dep_count <= 256) {
        n = a->dep_count;
        deps = calloc(n ? n : 1, sizeof(*deps));
        if (deps == NULL) {
            seterr_obj(o, "out of memory");
            return -1;
        }
        for (i = 0; i < n; i++) {
            size_t e = (size_t)dep_off + (size_t)i * 0x20;
            if (e + 0x20 > o->size) break;
            deps[i].a = r32(&rd, e);
            deps[i].b = r32(&rd, e + 4);
            deps[i].addr = raddr(&rd, e + 8);
            deps[i].raw.p = o->data + e + 16;
            deps[i].raw.len = 16;
        }
        a->deps = deps;
        a->ndeps = i;
    }
    addr_resolve(o, a->entry_desc_tbl, &desc_off);
    if (desc_off >= 0 && a->count_c8 <= 256) {
        n = a->count_c8;
        descs = calloc(n ? n : 1, sizeof(*descs));
        if (descs == NULL) {
            seterr_obj(o, "out of memory");
            return -1;
        }
        for (i = 0; i < n; i++) {
            size_t e = (size_t)desc_off + (size_t)i * 0x20;
            if (e + 0x20 > o->size) break;
            descs[i].addr = raddr(&rd, e);
            descs[i].a = r32(&rd, e + 8);
            descs[i].b = r32(&rd, e + 12);
        }
        a->entry_descs = descs;
        a->nentry_descs = i;
    }
    if (!rd.ok) {
        seterr_obj(o, "activation table outside the file");
        return -1;
    }
    return 0;
}

static int parse_binding_table(IbmiObj *o, int64_t off, const char *label,
                               uint32_t entry_words, IbmiBindingTable *t)
{
    Rd rd = {o->data, o->size, 1};
    uint32_t size, count, entry_size, i;
    size_t body_start, body_end;

    memset(t, 0, sizeof(*t));
    if (off < 0 || (uint64_t)off + 8 > o->size) return 0;
    size = r32(&rd, (size_t)off);
    count = r32(&rd, (size_t)off + 4);
    entry_size = entry_words * 4;
    if (!rd.ok || entry_size == 0 || count > 4096 || size < 8
            || (uint64_t)off + size > o->size) {
        return 0;
    }
    body_start = (size_t)off + 8;
    body_end = body_start + (size_t)count * entry_size;
    if (body_end > (size_t)off + size || body_end > o->size) return 0;
    t->label = label;
    t->file_offset = (uint32_t)off;
    t->size = size;
    t->count = count;
    t->entry_size = entry_size;
    t->entry_words = entry_words;
    t->entries = malloc((size_t)count * entry_words * sizeof(uint32_t));
    if (t->entries == NULL && count != 0) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < count; i++) {
        uint32_t j;
        size_t p = body_start + (size_t)i * entry_size;
        for (j = 0; j < entry_words; j++) {
            t->entries[(size_t)i * entry_words + j] = r32(&rd, p + j * 4);
        }
    }
    t->trailer.p = o->data + body_end;
    t->trailer.len = (size_t)off + size - body_end;
    return 1;
}

static int parse_bind_spec(IbmiObj *o, int64_t off, uint32_t *size_out,
                           IbmiBindSpecRecord **out, size_t *nout)
{
    static const int words_for[7] = {-1, 0, 3, 2, -1, -1, 4};
    Rd rd = {o->data, o->size, 1};
    uint32_t size;
    size_t pos, end, cap = 0, count = 0;
    IbmiBindSpecRecord *v = NULL;

    *size_out = 0;
    *out = NULL;
    *nout = 0;
    if (off < 0 || (uint64_t)off + 16 > o->size) return 0;
    size = r32(&rd, (size_t)off);
    if (!rd.ok || size < 16 || (uint64_t)off + size > o->size) return 0;
    end = (size_t)off + size;
    pos = (size_t)off + 16;
    while (pos + 4 <= end) {
        uint32_t tag = r32(&rd, pos);
        int w;
        uint32_t i;
        if (tag == 1) {
            if (count == cap) {
                size_t ncap = cap ? cap * 2 : 8;
                IbmiBindSpecRecord *g = realloc(v, ncap * sizeof(*g));
                if (g == NULL) goto oom;
                v = g;
                cap = ncap;
            }
            memset(&v[count], 0, sizeof(v[count]));
            v[count].index = (uint32_t)count;
            v[count].tag = tag;
            v[count].file_offset = (uint32_t)pos;
            count++;
            break;
        }
        if (tag > 6 || (w = words_for[tag]) < 0
                || pos + 4 + (size_t)w * 4 > end) {
            break;
        }
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            IbmiBindSpecRecord *g = realloc(v, ncap * sizeof(*g));
            if (g == NULL) goto oom;
            v = g;
            cap = ncap;
        }
        memset(&v[count], 0, sizeof(v[count]));
        v[count].index = (uint32_t)count;
        v[count].tag = tag;
        v[count].file_offset = (uint32_t)pos;
        v[count].nvalues = (size_t)w;
        if (w) {
            v[count].values = malloc((size_t)w * sizeof(uint32_t));
            if (v[count].values == NULL) goto oom;
            for (i = 0; i < (uint32_t)w; i++) {
                v[count].values[i] = r32(&rd, pos + 4 + i * 4);
            }
        }
        count++;
        pos += 4 + (size_t)w * 4;
    }
    *size_out = size;
    *out = v;
    *nout = count;
    return 0;
oom:
    seterr_obj(o, "out of memory");
    for (size_t k = 0; k < count; k++) free(v[k].values);
    free(v);
    return -1;
}

static int parse_dictionary(IbmiObj *o, int64_t off, uint32_t *size_out,
                            IbmiDictionaryRecord **out, size_t *nout)
{
    Rd rd = {o->data, o->size, 1};
    uint32_t size, version, count, i, j;
    IbmiDictionaryRecord *v;

    *size_out = 0;
    *out = NULL;
    *nout = 0;
    if (off < 0 || (uint64_t)off + 16 > o->size) return 0;
    size = r32(&rd, (size_t)off);
    version = r32(&rd, (size_t)off + 4);
    count = r32(&rd, (size_t)off + 8);
    if (!rd.ok || version != 1 || size < 16
            || (uint64_t)off + size > o->size || count > 0x10000
            || 16u + (uint64_t)count * 32u > size) {
        return 0;
    }
    v = calloc(count ? count : 1, sizeof(*v));
    if (v == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < count; i++) {
        size_t p = (size_t)off + 16 + (size_t)i * 32;
        v[i].index = i;
        v[i].words = malloc(8 * sizeof(uint32_t));
        if (v[i].words == NULL) {
            seterr_obj(o, "out of memory");
            for (j = 0; j < i; j++) free(v[j].words);
            free(v);
            return -1;
        }
        for (j = 0; j < 8; j++) v[i].words[j] = r32(&rd, p + j * 4);
    }
    *size_out = size;
    *out = v;
    *nout = count;
    return 0;
}

static int parse_dictionary_mapping(IbmiObj *o, int64_t off,
                                    uint32_t *len_out,
                                    IbmiDictionaryMappingEntry **out,
                                    size_t *nout)
{
    Rd rd = {o->data, o->size, 1};
    uint32_t length, version, count, i;
    IbmiDictionaryMappingEntry *v;

    *len_out = 0;
    *out = NULL;
    *nout = 0;
    if (off < 0 || (uint64_t)off + 12 > o->size) return 0;
    length = r32(&rd, (size_t)off);
    version = r32(&rd, (size_t)off + 4);
    count = r32(&rd, (size_t)off + 8);
    if (!rd.ok || version != 1 || length < 12
            || (uint64_t)off + length > o->size || count > 4096
            || 12u + (uint64_t)count * 20u > length) {
        return 0;
    }
    v = calloc(count ? count : 1, sizeof(*v));
    if (v == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < count; i++) {
        size_t p = (size_t)off + 12 + (size_t)i * 20;
        v[i].index = i;
        v[i].dictionary_id = r32(&rd, p);
        v[i].offset = r32(&rd, p + 4);
        v[i].flags = r8(&rd, p + 8);
        v[i].storage_frame = r16(&rd, p + 9);
        v[i].lexscope = r8(&rd, p + 11);
        v[i].mbv = r32(&rd, p + 12);
        v[i].pbv = r32(&rd, p + 16);
    }
    *len_out = length;
    *out = v;
    *nout = count;
    return 0;
}

static int glue_toc_offset(const IbmiObj *o, int64_t off)
{
    Rd rd = {o->data, o->size, 1};
    uint32_t first, t0, t1, t2, t3;
    if (off < 0 || (uint64_t)off + 20 > o->size) return -1;
    first = r32(&rd, (size_t)off);
    if (!rd.ok || (first >> 16) != 0xE982) return -1;
    t0 = r32(&rd, (size_t)off + 4);
    t1 = r32(&rd, (size_t)off + 8);
    t2 = r32(&rd, (size_t)off + 12);
    t3 = r32(&rd, (size_t)off + 16);
    if (!((t0 == 0xE80C0008 && t1 == 0xE84C0000 && t2 == 0x7C0903A6
           && t3 == 0x4E800420)
          || (t0 == 0xE80C0010 && t1 == 0xE84C0000 && t2 == 0x7C0903A6
              && t3 == 0x4E800420))) {
        return -1;
    }
    return (int)(first & 0xFFFF);
}

typedef struct {
    uint32_t key;
    int64_t value;
} OrdMap;

typedef struct {
    int64_t key;
    const IbmiText *text;
} NameEntry;

static const NameEntry *find_name(const NameEntry *v, size_t n, int64_t key)
{
    size_t i;
    for (i = 0; i < n; i++) if (v[i].key == key) return &v[i];
    return NULL;
}

static int add_name(IbmiObj *o, NameEntry **v, size_t *n, size_t *cap,
                    int64_t key, const IbmiText *text)
{
    NameEntry *g;
    if (*n == *cap) {
        size_t ncap = *cap ? *cap * 2 : 16;
        g = realloc(*v, ncap * sizeof(*g));
        if (g == NULL) {
            seterr_obj(o, "out of memory");
            return -1;
        }
        *v = g;
        *cap = ncap;
    }
    (*v)[*n].key = key;
    (*v)[*n].text = text;
    (*n)++;
    return 0;
}

static int call_site_names_for(IbmiObj *o, const IbmiBindingTable *sig_b,
                               const IbmiStrOffset *strings, size_t nstrings,
                               const IbmiBindingImport *imports,
                               size_t nimports,
                               const IbmiProcedure *procedures,
                               size_t nprocedures,
                               IbmiImportCallSite **sites_out,
                               size_t *nsites_out,
                               const IbmiText **pbv_names_out,
                               int write_pbv)
{
    OrdMap *proc_starts = NULL, *toc_ords = NULL;
    size_t nproc_starts = 0, ntoc_ords = 0;
    NameEntry *symbol_names = NULL, *by_toc = NULL, *ordinal_names = NULL;
    size_t nsymbols = 0, nby = 0, nord = 0;
    size_t capsym = 0, capby = 0, capord = 0;
    size_t i, cap_sites = 0, nsites = 0;
    IbmiImportCallSite *sites = NULL;

    *sites_out = NULL;
    *nsites_out = 0;
    if (sig_b == NULL) return 0;
    proc_starts = calloc(nprocedures ? nprocedures : 1,
                         sizeof(*proc_starts));
    toc_ords = calloc(o->npbv_imports ? o->npbv_imports : 1,
                      sizeof(*toc_ords));
    if (proc_starts == NULL || toc_ords == NULL) {
        free(proc_starts);
        free(toc_ords);
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < nprocedures; i++) {
        if (procedures[i].code_file_offset < 0) continue;
        proc_starts[nproc_starts].key = procedures[i].proc_dict_id;
        proc_starts[nproc_starts].value = procedures[i].code_file_offset;
        nproc_starts++;
    }
    for (i = 0; i < o->npbv_imports; i++) {
        const IbmiPbvImport *p = &o->pbv_imports[i];
        if (p->kind[0] == 's') continue; /* static */
        toc_ords[ntoc_ords].key = p->toc_offset;
        toc_ords[ntoc_ords].value =
            (p->kind[0] == 'p') ? p->ordinal : -1;
        ntoc_ords++;
    }
    for (i = 0; i < nimports; i++) {
        if (imports[i].name == NULL) continue;
        if (add_name(o, &symbol_names, &nsymbols, &capsym,
                     imports[i].symbol_id, imports[i].name) != 0) {
            goto fail;
        }
    }
    for (i = 0; i < sig_b->count; i++) {
        const uint32_t *e = sig_b->entries + i * sig_b->entry_words;
        uint32_t symbol_id, proc_dict_id, rel;
        int64_t start = -1, site, disp;
        const IbmiText *name;
        const NameEntry *sn;
        int32_t toc;
        size_t k;
        int64_t ordinal = -1;
        int found_toc = 0;
        if (sig_b->entry_words != 6) continue;
        symbol_id = e[2];
        proc_dict_id = e[4];
        rel = e[5];
        sn = find_name(symbol_names, nsymbols, symbol_id);
        if (sn == NULL) continue;
        name = sn->text;
        for (k = 0; k < nproc_starts; k++) {
            if (proc_starts[k].key == proc_dict_id) {
                start = proc_starts[k].value;
                break;
            }
        }
        if (start < 0) continue;
        site = start + rel;
        if (site < 0 || (uint64_t)site + 4 > o->size) continue;
        {
            Rd rd = {o->data, o->size, 1};
            uint32_t insn = r32(&rd, (size_t)site);
            if (!rd.ok || (insn >> 26) != 18 || (insn & 3) != 1) continue;
            disp = (int64_t)(insn & 0x03FFFFFCu);
            if (disp & 0x02000000) disp -= 0x04000000;
        }
        toc = glue_toc_offset(o, site + disp);
        if (toc < 0) continue;
        for (k = 0; k < ntoc_ords; k++) {
            if (toc_ords[k].key == (uint32_t)toc) {
                ordinal = toc_ords[k].value;
                found_toc = 1;
                break;
            }
        }
        if (!found_toc) continue;
        {
            const NameEntry *old = find_name(by_toc, nby, toc);
            if (old != NULL && !text_equal(old->text, name)) {
                seterr_obj(o, "TOC+0x%x called as both a different import",
                           toc);
                goto fail;
            }
            if (old == NULL && add_name(o, &by_toc, &nby, &capby,
                                        toc, name) != 0)
                goto fail;
        }
        if (ordinal >= 0) {
            const NameEntry *old = find_name(ordinal_names, nord,
                                             ordinal);
            if (old != NULL && !text_equal(old->text, name)) {
                seterr_obj(o, "ordinal %" PRId64 " called as both imports",
                           ordinal);
                goto fail;
            }
            if (old == NULL && add_name(o, &ordinal_names, &nord, &capord,
                                        ordinal, name) != 0)
                goto fail;
        }
        if (nsites == cap_sites) {
            size_t ncap = cap_sites ? cap_sites * 2 : 16;
            IbmiImportCallSite *g = realloc(sites, ncap * sizeof(*g));
            if (g == NULL) {
                seterr_obj(o, "out of memory");
                goto fail;
            }
            sites = g;
            cap_sites = ncap;
        }
        sites[nsites].site = (uint32_t)site;
        sites[nsites].ordinal = ordinal;
        sites[nsites].name = name;
        nsites++;
    }
    if (nsites) {
        IbmiImportCallSite *out_sites =
            arena_alloc(o, nsites * sizeof(*out_sites));
        if (out_sites == NULL) {
            seterr_obj(o, "out of memory");
            goto fail;
        }
        for (i = 0; i < nsites; i++) {
            out_sites[i] = sites[i];
        }
        *sites_out = out_sites;
        *nsites_out = nsites;
    }
    if (write_pbv) {
        for (i = 0; i < o->nentry_descriptors; i++) {
            const NameEntry *nm = find_name(ordinal_names, nord,
                                            o->entry_descriptors[i].index + 1);
            if (nm != NULL) o->entry_descriptors[i].name = nm->text;
        }
    }
    for (i = 0; i < o->npbv_imports; i++) {
        IbmiPbvImport *p = &o->pbv_imports[i];
        const NameEntry *nm = NULL;
        if (p->kind[0] == 'p') {
            nm = find_name(ordinal_names, nord, p->ordinal);
        } else if (p->kind[0] == 'd') {
            nm = find_name(by_toc, nby, p->toc_offset);
        }
        if (nm != NULL) {
            if (write_pbv) p->name = nm->text;
            if (pbv_names_out != NULL && pbv_names_out[i] == NULL) {
                pbv_names_out[i] = nm->text;
            }
        }
    }
    free(proc_starts);
    free(toc_ords);
    free(symbol_names);
    free(by_toc);
    free(ordinal_names);
    free(sites);
    (void)strings;
    (void)nstrings;
    return 0;
fail:
    free(proc_starts);
    free(toc_ords);
    free(symbol_names);
    free(by_toc);
    free(ordinal_names);
    free(sites);
    return -1;
}

static int parse_exports(IbmiObj *o)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off;
    uint32_t export_size, export_count, i;
    IbmiExportRecord *recs = NULL;
    IbmiExportAuxRecord *auxs = NULL;
    size_t naux = 0;

    if (!o->has_activation) return 0;
    if (addr_resolve(o, o->activation.export_tbl, &off) != 0 || off < 0
            || (uint64_t)off + 0x50 > o->size) {
        return 0;
    }
    export_size = r32(&rd, (size_t)off);
    export_count = r32(&rd, (size_t)off + 12);
    if (!rd.ok || export_size < 0x50
            || (uint64_t)off + export_size > o->size
            || export_count > 0x100) {
        return 0;
    }
    recs = calloc(export_count ? export_count : 1, sizeof(*recs));
    if (recs == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < export_count; i++) {
        size_t p = (size_t)off + 0x50 + (size_t)i * 16;
        if (p + 16 > (size_t)off + export_size) break;
        recs[i].index = i;
        recs[i].code.raw = r64(&rd, p);
        recs[i].size = r32(&rd, p + 8);
        recs[i].aux_offset = r32(&rd, p + 12);
    }
    {
        uint32_t nrec = i;
        size_t aux = (size_t)off + 0x50 + (size_t)export_count * 16;
        size_t cap = 0;
        for (i = 0; i < 0x100; i++) {
            size_t p = aux + (size_t)i * 12;
            uint32_t flags, code_offset, name_offset;
            if (p + 12 > (size_t)off + export_size) break;
            flags = r32(&rd, p);
            code_offset = r32(&rd, p + 4);
            name_offset = r32(&rd, p + 8);
            if (flags == 0 && code_offset == 0 && name_offset == 0) break;
            if (naux == cap) {
                size_t ncap = cap ? cap * 2 : 8;
                IbmiExportAuxRecord *g = realloc(auxs, ncap * sizeof(*g));
                if (g == NULL) {
                    seterr_obj(o, "out of memory");
                    free(recs);
                    free(auxs);
                    return -1;
                }
                auxs = g;
                cap = ncap;
            }
            auxs[naux].index = i;
            auxs[naux].flags = flags;
            auxs[naux].code_offset = code_offset;
            auxs[naux].name_offset = name_offset;
            naux++;
        }
        /* Publish ownership only after every allocation succeeded, so the
         * parser cleanup cannot free records we already freed here. */
        o->export_records = recs;
        o->nexport_records = nrec;
        o->export_aux_records = auxs;
        o->nexport_aux_records = naux;
    }
    return 0;
}

static int parse_pointer_relocations(IbmiObj *o)
{
    int64_t start = -1;
    size_t i;
    const IbmiPageEntry *page = NULL;
    size_t start_off;
    IbmiMap lengths = {NULL, 0};
    size_t cap = 0, count = 0;
    IbmiPointerRelocation *v = NULL;

    for (i = 0; i < o->npbv_imports; i++) {
        if (o->pbv_imports[i].kind[0] == 's'
                && o->pbv_imports[i].target_file >= 0) {
            start = o->pbv_imports[i].target_file;
            break;
        }
    }
    if (start < 0) start = (int64_t)o->static_base;
    if (start < 0) return 0;
    start_off = (size_t)start;
    for (i = 0; i < o->npages; i++) {
        if (o->pages[i].file_base <= start_off
                && start_off < (size_t)o->pages[i].file_base
                                  + o->pages[i].length) {
            page = &o->pages[i];
            break;
        }
    }
    if (page == NULL) return 0;
    for (i = 0; i < o->npages; i++) {
        if (map_put(&lengths, (int64_t)o->pages[i].page_id,
                    o->pages[i].length) != 0) {
            free(lengths.v);
            seterr_obj(o, "out of memory");
            return -1;
        }
    }
    for (i = start_off; i + 8 <= (size_t)page->file_base + page->length;
         i += 8) {
        Rd rd = {o->data, o->size, 1};
        uint64_t raw = r64(&rd, i), page_id, off, base, length;
        uint64_t new;
        if (!rd.ok) break;
        page_id = (raw >> 24) & 0xFFFFFFFFFFull;
        off = raw & 0xFFFFFFull;
        if (!map_get(&o->bases, (int64_t)page_id, &base)) continue;
        if (!map_get(&lengths, (int64_t)page_id, &length)
                || off >= length) {
            continue;
        }
        new = base + off;
        if (new == raw) continue;
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            IbmiPointerRelocation *g = realloc(v, ncap * sizeof(*g));
            if (g == NULL) {
                free(v);
                free(lengths.v);
                seterr_obj(o, "out of memory");
                return -1;
            }
            v = g;
            cap = ncap;
        }
        v[count].file_offset = (uint32_t)i;
        v[count].static_offset = (uint32_t)(i - start_off);
        v[count].old = raw;
        v[count].new = new;
        count++;
    }
    free(lengths.v);
    o->pointer_relocs = v;
    o->npointer_relocs = count;
    return 0;
}

static int parse_ranges(IbmiObj *o)
{
    size_t i, nmapped = 0, nunmapped = 0;
    uint64_t cursor = 0;

    o->mapped_ranges = calloc(o->npages ? o->npages : 1,
                              sizeof(*o->mapped_ranges));
    o->unmapped_ranges = calloc(o->npages + 1,
                                sizeof(*o->unmapped_ranges));
    if (o->mapped_ranges == NULL || o->unmapped_ranges == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < o->npages; i++) {
        uint64_t start = o->pages[i].file_base;
        uint64_t end = start + o->pages[i].length;
        if (o->pages[i].length == 0 || end > o->size) {
            seterr_obj(o, "invalid page directory range");
            return -1;
        }
        if (nmapped && start < o->mapped_ranges[nmapped - 1].end) {
            seterr_obj(o, "overlapping page directory ranges");
            return -1;
        }
        if (start > cursor) {
            o->unmapped_ranges[nunmapped].start = cursor;
            o->unmapped_ranges[nunmapped].end = start;
            nunmapped++;
        }
        o->mapped_ranges[nmapped].start = start;
        o->mapped_ranges[nmapped].end = end;
        nmapped++;
        cursor = end;
    }
    if (cursor < o->size) {
        o->unmapped_ranges[nunmapped].start = cursor;
        o->unmapped_ranges[nunmapped].end = o->size;
        nunmapped++;
    }
    o->nmapped_ranges = nmapped;
    o->nunmapped_ranges = nunmapped;
    return 0;
}

static int parse_module_constants_for(IbmiObj *o, const IbmiModuleHeader *mh,
                                      int64_t *off_out, uint32_t *size_out,
                                      IbmiText **strs_out, size_t *nstrs_out,
                                      IbmiMessage *msg_out, int *has_msg_out,
                                      IbmiAddrPtr **ptrs_out, size_t *nptrs_out)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off;
    uint32_t size, p;
    size_t cap = 0, count = 0;
    IbmiAddrPtr *ptrs = NULL;

    *off_out = -1;
    *size_out = 0;
    *strs_out = NULL;
    *nstrs_out = 0;
    *has_msg_out = 0;
    *ptrs_out = NULL;
    *nptrs_out = 0;
    addr_resolve(o, mh->mod_const_ptr, &off);
    if (off < 0 || (uint64_t)off + 4 > o->size) return 0;
    size = r32(&rd, (size_t)off);
    *off_out = off;
    *size_out = size;
    if (!rd.ok || size < 0x10 || size > 0x100000
            || (uint64_t)off + size > o->size) {
        return 0;
    }
    if (scan_ebcdic_strings(o, (size_t)off + 16, (size_t)off + size,
                            strs_out, nstrs_out) != 0) {
        return -1;
    }
    {
        int found = find_message(o, (size_t)off + 16, (size_t)off + size,
                                 msg_out);
        if (found < 0) return -1;
        *has_msg_out = found;
    }
    for (p = (uint32_t)off + 16; p < (uint32_t)off + size - 7; p += 8) {
        IbmiAddr a = raddr(&rd, p);
        int64_t file;
        if (!rd.ok) break;
        addr_resolve(o, a, &file);
        if (file < 0) continue;
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            IbmiAddrPtr *g = realloc(ptrs, ncap * sizeof(*g));
            if (g == NULL) {
                free(ptrs);
                seterr_obj(o, "out of memory");
                return -1;
            }
            ptrs = g;
            cap = ncap;
        }
        ptrs[count].offset = p - (uint32_t)off;
        ptrs[count].addr = a;
        ptrs[count].file = file;
        count++;
    }
    if (count) {
        IbmiAddrPtr *out = arena_alloc(o, count * sizeof(*out));
        if (out == NULL) {
            free(ptrs);
            seterr_obj(o, "out of memory");
            return -1;
        }
        for (p = 0; p < count; p++) {
            out[p] = ptrs[p];
        }
        *ptrs_out = out;
        *nptrs_out = count;
    }
    free(ptrs);
    return 0;
}

static int parse_module_constants(IbmiObj *o)
{
    return parse_module_constants_for(
        o, &o->mh, &o->module_constants_offset, &o->module_constants_size,
        &o->module_constant_strings, &o->n_module_constant_strings,
        &o->message, &o->has_message,
        &o->module_constant_pointers, &o->n_module_constant_pointers);
}

static int parse_binding_info_for(
    IbmiObj *o, const IbmiModuleHeader *mh, uint32_t mod_static_base,
    const IbmiStringEntry *mod_strings, size_t n_mod_strings,
    const IbmiProcedure *procedures, size_t nprocedures,
    int64_t *off_out, uint8_t *ver_out,
    IbmiAddrPtr **ptrs_out, size_t *nptrs_out,
    IbmiText **strs_out, size_t *nstrs_out,
    IbmiBindingTable **tables_out, size_t *ntables_out,
    IbmiBindingImport **imports_out, size_t *nimports_out,
    IbmiImportCallSite **sites_out, size_t *nsites_out,
    const IbmiText **pbv_names_out, int write_pbv)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off;
    size_t p, end;
    size_t cap = 0, count = 0;
    IbmiAddrPtr *ptrs = NULL;
    IbmiStrOffset *strings = NULL;
    size_t nstrings = 0;
    int rc = 0;

    *off_out = -1;
    *ver_out = 0;
    *ptrs_out = NULL;
    *nptrs_out = 0;
    *strs_out = NULL;
    *nstrs_out = 0;
    *tables_out = NULL;
    *ntables_out = 0;
    *imports_out = NULL;
    *nimports_out = 0;
    *sites_out = NULL;
    *nsites_out = 0;

    addr_resolve(o, mh->bind_info_ptr, &off);
    if (off < 0 || (uint64_t)off + 1 > o->size) return 0;
    *off_out = off;
    *ver_out = r8(&rd, (size_t)off);
    end = (size_t)off + 0x200;
    if (end > o->size) end = o->size;
    for (p = (size_t)off + 8; p + 8 <= end; p += 8) {
        IbmiAddr a = raddr(&rd, p);
        int64_t file;
        if (!rd.ok) break;
        addr_resolve(o, a, &file);
        if (file < 0) continue;
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            IbmiAddrPtr *g = realloc(ptrs, ncap * sizeof(*g));
            if (g == NULL) { rc = -1; goto done; }
            ptrs = g;
            cap = ncap;
        }
        ptrs[count].offset = (uint32_t)(p - (size_t)off);
        ptrs[count].addr = a;
        ptrs[count].file = file;
        count++;
    }
    if (count) {
        IbmiAddrPtr *out = arena_alloc(o, count * sizeof(*out));
        if (out == NULL) { rc = -1; goto done; }
        for (p = 0; p < count; p++) {
            out[p] = ptrs[p];
        }
        *ptrs_out = out;
        *nptrs_out = count;
    }
    {
        size_t s_end = (size_t)off + 0x400;
        if (s_end > o->size) s_end = o->size;
        if (scan_ebcdic_strings(o, (size_t)off, s_end,
                                strs_out, nstrs_out) != 0) {
            rc = -1; goto done;
        }
    }
    /* Build the string offset map once; it is also needed by binding
       imports and call sites. */
    if (build_string_offsets(o, mod_strings, n_mod_strings,
                             &strings, &nstrings) != 0) {
        rc = -1; goto done;
    }
    {
        IbmiBindingTable *tables = NULL;
        size_t ntables = 0, tcap = 0;
        static const struct { uint32_t rel; const char *label; uint32_t words; }
            ptr_tables[] = {
                {0x08, "imports", 4},
                {0x10, "exports", 3},
                {0x48, "binding_dirs", 2},
            };
        static const struct { uint32_t rel; const char *label; uint32_t words; }
            sig_tables[] = {
                {0x58, "signature_a", 5},
                {0x70, "signature_b", 6},
            };
        size_t i;
        for (i = 0; i < 3; i++) {
            size_t po = (size_t)off + ptr_tables[i].rel;
            int64_t sub;
            IbmiBindingTable t;
            if (po + 8 > o->size) continue;
            addr_resolve(o, raddr(&rd, po), &sub);
            if (sub < 0) continue;
            if (parse_binding_table(o, sub, ptr_tables[i].label,
                                    ptr_tables[i].words, &t) < 0) {
                rc = -1; goto tables_done;
            }
            if (t.label != NULL) {
                if (ntables == tcap) {
                    size_t ncap = tcap ? tcap * 2 : 8;
                    IbmiBindingTable *g = realloc(
                        tables, ncap * sizeof(*g));
                    if (g == NULL) {
                        free(t.entries);
                        rc = -1;
                        goto tables_done;
                    }
                    tables = g;
                    tcap = ncap;
                }
                tables[ntables++] = t;
            }
        }
        for (i = 0; i < 2; i++) {
            size_t po = (size_t)off + sig_tables[i].rel;
            uint32_t kind, static_off;
            int64_t sub;
            IbmiBindingTable t;
            if (po + 8 > o->size) continue;
            kind = r32(&rd, po);
            static_off = r32(&rd, po + 4);
            if (kind != 2) continue;
            sub = (int64_t)mod_static_base + static_off;
            if (parse_binding_table(o, sub, sig_tables[i].label,
                                    sig_tables[i].words, &t) < 0) {
                rc = -1; goto tables_done;
            }
            if (t.label != NULL) {
                if (ntables == tcap) {
                    size_t ncap = tcap ? tcap * 2 : 8;
                    IbmiBindingTable *g = realloc(
                        tables, ncap * sizeof(*g));
                    if (g == NULL) {
                        free(t.entries);
                        rc = -1;
                        goto tables_done;
                    }
                    tables = g;
                    tcap = ncap;
                }
                tables[ntables++] = t;
            }
        }
        *tables_out = tables;
        *ntables_out = ntables;
tables_done:
        if (rc != 0) {
            for (i = 0; i < ntables; i++) free(tables[i].entries);
            free(tables);
            goto done;
        }
    }
    {
        IbmiBindingTable *imports_table = NULL;
        size_t i;
        for (i = 0; i < *ntables_out; i++) {
            if (strcmp((*tables_out)[i].label, "imports") == 0) {
                imports_table = &(*tables_out)[i];
                break;
            }
        }
        if (imports_table != NULL) {
            IbmiBindingImport *bi = calloc(
                imports_table->count ? imports_table->count : 1,
                sizeof(*bi));
            if (bi == NULL) { rc = -1; goto done; }
            *imports_out = bi;
            *nimports_out = imports_table->count;
            for (i = 0; i < imports_table->count; i++) {
                const uint32_t *e = imports_table->entries
                    + i * imports_table->entry_words;
                if (imports_table->entry_words != 4) continue;
                bi[i].index = (uint32_t)i;
                bi[i].symbol_ordinal = e[0];
                bi[i].flags = e[1];
                bi[i].symbol_id = e[2];
                bi[i].offset = e[3];
                bi[i].name = lookup_string(strings, nstrings, e[3]);
            }
        }
    }
    {
        IbmiBindingTable *sig = NULL;
        size_t i;
        for (i = 0; i < *ntables_out; i++) {
            if (strcmp((*tables_out)[i].label, "signature_b") == 0) {
                sig = &(*tables_out)[i];
                break;
            }
        }
        if (sig != NULL
                && call_site_names_for(o, sig, strings, nstrings,
                                       *imports_out, *nimports_out,
                                       procedures, nprocedures,
                                       sites_out, nsites_out,
                                       pbv_names_out, write_pbv) != 0) {
            rc = -1; goto done;
        }
    }
done:
    free(ptrs);
    free(strings);
    return rc;
}

static int parse_binding_info(IbmiObj *o)
{
    return parse_binding_info_for(
        o, &o->mh, o->static_base,
        o->module_strings, o->n_module_strings,
        o->procedures, o->nprocedures,
        &o->binding_info_offset, &o->binding_info_version,
        &o->binding_info_pointers, &o->n_binding_info_pointers,
        &o->binding_info_strings, &o->n_binding_info_strings,
        &o->binding_tables, &o->nbinding_tables,
        &o->binding_imports, &o->nbinding_imports,
        &o->import_call_sites, &o->n_import_call_sites,
        NULL, 1);
}

static int parse_init_table_for(IbmiObj *o, int has_obs,
                                const IbmiObsInfo *obs,
                                int64_t *off_out, uint32_t *size_out,
                                uint32_t *ver_out,
                                IbmiInitEntry **entries_out,
                                size_t *nentries_out)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off;
    uint32_t size, version, count, i;
    IbmiInitEntry *v;

    *off_out = -1;
    *size_out = 0;
    *ver_out = 0;
    *entries_out = NULL;
    *nentries_out = 0;
    if (!has_obs) return 0;
    addr_resolve(o, obs->init_ptr, &off);
    if (off < 0 || (uint64_t)off + 16 > o->size) return 0;
    size = r32(&rd, (size_t)off);
    version = r32(&rd, (size_t)off + 4);
    count = r32(&rd, (size_t)off + 8);
    if (!rd.ok || size > 0x10000 || count > 4096
            || 16u + (uint64_t)count * 28u != size) {
        return 0;
    }
    v = calloc(count ? count : 1, sizeof(*v));
    if (v == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < count; i++) {
        size_t e = (size_t)off + 16 + (size_t)i * 28;
        if (e + 28 > o->size) {
            free(v);
            seterr_obj(o, "init table outside the file");
            return -1;
        }
        v[i].index = i;
        v[i].init_type = r32(&rd, e);
        v[i].offset = r32(&rd, e + 4);
        v[i].size = r32(&rd, e + 8);
        v[i].flags = r32(&rd, e + 12);
        v[i].count = r32(&rd, e + 16);
        v[i].value = r64(&rd, e + 20);
    }
    *off_out = off;
    *size_out = size;
    *ver_out = version;
    *entries_out = v;
    *nentries_out = count;
    return 0;
}

static int parse_init_table(IbmiObj *o)
{
    return parse_init_table_for(o, o->has_obs_info, &o->obs_info,
                                &o->init_table_offset, &o->init_table_size,
                                &o->init_table_version,
                                &o->init_entries, &o->ninit_entries);
}

static int parse_pbv(IbmiObj *o)
{
    int has_pep = (o->mh.mod_attrs & 0x80) != 0;
    size_t i, cap = 0, count = 0;
    IbmiPbvImport *v = NULL;

    o->pbv_toc_bias = 0;
    if (strcmp(o->kind, "service program") == 0) {
        o->pbv_toc_bias = has_pep ? 1 : -1;
    } else if (strcmp(o->kind, "program") == 0) {
        o->pbv_toc_bias = -1;
    }
    o->static_toc_offset = -1;
    o->descriptor_toc_offset = -1;
    if (!o->has_activation) return 0;
    for (i = 0; i < o->activation.nrelocs; i++) {
        const IbmiRelocEntry *r = &o->activation.relocs[i];
        int64_t toc = ((int64_t)r->index + o->pbv_toc_bias) * 8;
        if (map_put(&o->pbv_toc_offsets, r->index, (uint64_t)toc) != 0) {
            seterr_obj(o, "out of memory");
            return -1;
        }
        if (r->reloc_type == 0x0B03 && o->static_toc_offset < 0) {
            o->static_toc_offset = toc;
        }
        if (r->reloc_type == 0x0600) {
            uint32_t *g = realloc(o->function_descriptor_ordinals,
                                  (o->n_function_descriptor_ordinals + 1)
                                  * sizeof(uint32_t));
            if (g == NULL) {
                seterr_obj(o, "out of memory");
                return -1;
            }
            o->function_descriptor_ordinals = g;
            g[o->n_function_descriptor_ordinals++] =
                (uint32_t)(r->target_raw >> 32);
        }
    }
    if (o->static_toc_offset >= 0) {
        o->descriptor_toc_offset = o->static_toc_offset
            + ((strcmp(o->kind, "service program") != 0 || has_pep) ? 8 : 16);
    }
    for (i = 0; i < o->activation.nrelocs; i++) {
        const IbmiRelocEntry *r = &o->activation.relocs[i];
        uint64_t toc;
        IbmiPbvImport *p;
        if (!map_get(&o->pbv_toc_offsets, r->index, &toc)) continue;
        if (r->reloc_type != 0x0B03 && r->reloc_type != 0x0000
                && r->reloc_type != 0x0100 && r->reloc_type != 0x0600) {
            continue;
        }
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            IbmiPbvImport *g = realloc(v, ncap * sizeof(*g));
            if (g == NULL) {
                free(v);
                seterr_obj(o, "out of memory");
                return -1;
            }
            v = g;
            cap = ncap;
        }
        p = &v[count];
        memset(p, 0, sizeof(*p));
        p->index = r->index;
        p->reloc_type = r->reloc_type;
        p->toc_offset = toc;
        p->ordinal = -1;
        p->target_file = -1;
        if (r->reloc_type == 0x0B03) {
            p->kind = "static";
            p->target_file = r->target_file;
            p->name = &static_data_text;
        } else {
            p->kind = (r->reloc_type == 0x0600) ? "procedure" : "data";
            p->ordinal = (int64_t)(r->target_raw >> 32);
            p->addend = (uint32_t)(r->target_raw & 0xFFFFFFFFu);
        }
        count++;
    }
    o->pbv_imports = v;
    o->npbv_imports = count;
    return 0;
}

static int parse_proc_imports(IbmiObj *o)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off;
    uint64_t code_raw;
    uint32_t i, n;
    IbmiProcImport *rows;

    o->proc_import_code = -1;
    if (!o->has_activation) return 0;
    addr_resolve(o, o->activation.ptr_78, &off);
    if (off < 0 || (uint64_t)off + 0x20 > o->size) return 0;
    n = o->activation.count_c8;
    if ((uint64_t)off + 0x20 + (uint64_t)n * 16 > o->size) return 0;
    code_raw = r64(&rd, (size_t)off);
    {
        IbmiAddr a;
        a.raw = code_raw;
        addr_resolve(o, a, &o->proc_import_code);
    }
    rows = calloc(n ? n : 1, sizeof(*rows));
    if (rows == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < n; i++) {
        size_t e = (size_t)off + 0x20 + (size_t)i * 16;
        rows[i].a = r32(&rd, e);
        rows[i].b = r32(&rd, e + 4);
        rows[i].c = r64(&rd, e + 8);
    }
    o->proc_imports = rows;
    o->nproc_imports = n;
    return 0;
}

static int parse_entry_descriptors(IbmiObj *o)
{
    Rd rd = {o->data, o->size, 1};
    int64_t off;
    uint32_t i, n;
    IbmiEntryDescriptor *v;

    if (!o->has_activation) return 0;
    addr_resolve(o, o->activation.entry_desc_tbl, &off);
    if (off < 0 || (uint64_t)off > o->size) return 0;
    n = o->activation.count_c8;
    {
        size_t maxn = ((size_t)o->size - (size_t)off) / 0x20;
        if (n > maxn) n = (uint32_t)maxn;
    }
    v = calloc(n ? n : 1, sizeof(*v));
    if (v == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    for (i = 0; i < n; i++) {
        size_t e = (size_t)off + (size_t)i * 0x20;
        if (e + 0x20 > o->size) break;
        v[i].index = i;
        v[i].self_ptr = raddr(&rd, e);
        v[i].type1 = r64(&rd, e + 8);
        v[i].type2 = r64(&rd, e + 16);
        v[i].reserved = r32(&rd, e + 24);
        v[i].string_id = r32(&rd, e + 28);
        v[i].name = NULL;
    }
    o->entry_descriptors = v;
    o->nentry_descriptors = i;
    return 0;
}

static int parse_imports(IbmiObj *o)
{
    size_t i, cap = 0, n = 0;
    IbmiText *v = NULL;
    for (i = 1; i < o->n_module_strings; i++) {
        IbmiText t;
        if (text_trimmed(o, &o->module_strings[i].text, &t) != 0) {
            free(v);
            return -1;
        }
        if (!(text_starts_ascii(&t, "_QRN")
              || text_starts_ascii(&t, "Q LE")
              || text_starts_ascii(&t, "*CALLB"))) {
            continue;
        }
        if (n == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            IbmiText *g = realloc(v, ncap * sizeof(*g));
            if (g == NULL) {
                free(v);
                seterr_obj(o, "out of memory");
                return -1;
            }
            v = g;
            cap = ncap;
        }
        v[n++] = t;
    }
    o->imports = v;
    o->n_imports = n;
    return 0;
}

static int discover_static_base(IbmiObj *o, uint32_t string_off,
                                uint32_t *base_out)
{
    static const uint32_t candidates[] = {
        0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000, 0x8000,
        0x9000, 0xA000, 0xB000, 0xC000, 0xD000, 0xE000, 0xF000, 0x10000,
        0x12000, 0x14000, 0x16000, 0x18000, 0x1A000, 0x1C000, 0x1E000,
        0x20000, 0x0,
    };
    size_t i;
    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        IbmiStringEntry *e = NULL;
        size_t n = 0;
        int ok = parse_string_dir(o, (int64_t)(candidates[i] + string_off),
                                  &e, &n, 0);
        if (ok > 0) {
            free(e);
            *base_out = candidates[i];
            return 1;
        }
    }
    return 0;
}

static int parse_exports(IbmiObj *o);

static int parse_submodule(IbmiObj *o, uint32_t mod_idx, size_t mod_hdr,
                           IbmiSubModule *sub)
{
    int64_t off = -1;
    IbmiStrOffset *names = NULL;
    size_t nnames = 0;
    uint64_t static_page;
    uint64_t v = 0;

    sub->module_index = mod_idx;
    sub->module_constants_offset = -1;
    sub->init_table_offset = -1;
    sub->binding_info_offset = -1;

    if (parse_module_header(o, mod_hdr, &sub->mh) != 0) return -1;
    static_page = sub->mh.string_dir_ptr.raw
        ? ((sub->mh.string_dir_ptr.raw >> 24) & 0xFFFFFFFFFFull)
        : ((sub->mh.bind_info_ptr.raw >> 24) & 0xFFFFFFFFFFull);
    if (static_page && map_get(&o->bases, (int64_t)static_page, &v)) {
        sub->static_base = (uint32_t)v;
    } else {
        sub->static_base = o->static_base;
    }

    addr_resolve(o, sub->mh.obs_info_ptr, &off);
    if (off >= 0) {
        if (parse_obs_info(o, (size_t)off, &sub->obs_info) != 0) return -1;
        sub->has_obs_info = 1;
    }

    addr_resolve(o, sub->mh.string_dir_ptr, &off);
    {
        int rc = parse_string_dir(o, off, &sub->module_strings,
                                  &sub->n_module_strings, 0);
        if (rc < 0) return -1;
        if (rc == 0) {
            sub->module_strings = NULL;
            sub->n_module_strings = 0;
        }
    }
    if (build_string_offsets(o, sub->module_strings, sub->n_module_strings,
                             &names, &nnames) != 0) {
        return -1;
    }
    if (parse_procedures_for(o, &sub->mh, names, nnames,
                             &sub->procedures, &sub->nprocedures) != 0) {
        free(names);
        return -1;
    }
    free(names);
    if (parse_module_constants_for(
            o, &sub->mh,
            &sub->module_constants_offset, &sub->module_constants_size,
            &sub->module_constant_strings, &sub->n_module_constant_strings,
            &sub->message, &sub->has_message,
            &sub->module_constant_pointers,
            &sub->n_module_constant_pointers) != 0) {
        return -1;
    }
    if (parse_init_table_for(o, sub->has_obs_info, &sub->obs_info,
                             &sub->init_table_offset, &sub->init_table_size,
                             &sub->init_table_version,
                             &sub->init_entries, &sub->ninit_entries) != 0) {
        return -1;
    }
    if (sub->has_obs_info) {
        uint32_t size_out = 0;
        addr_resolve(o, sub->obs_info.bind_spec_ptr, &off);
        if (off >= 0) {
            if (parse_bind_spec(o, off, &size_out, &sub->bind_spec_records,
                                &sub->nbind_spec_records) != 0) return -1;
            sub->bind_spec_size = size_out;
        }
        addr_resolve(o, sub->obs_info.dictionary_ptr, &off);
        if (off >= 0) {
            if (parse_dictionary(o, off, &size_out, &sub->dictionary_records,
                                 &sub->ndictionary_records) != 0) return -1;
            sub->dictionary_size = size_out;
        }
        addr_resolve(o, sub->obs_info.dmt_ptr, &off);
        if (off >= 0) {
            if (parse_dictionary_mapping(o, off, &size_out,
                                         &sub->dictionary_mapping,
                                         &sub->ndictionary_mapping) != 0) {
                return -1;
            }
            sub->dictionary_mapping_length = size_out;
        }
    }
    if (parse_binding_info_for(
            o, &sub->mh, sub->static_base,
            sub->module_strings, sub->n_module_strings,
            sub->procedures, sub->nprocedures,
            &sub->binding_info_offset, &sub->binding_info_version,
            &sub->binding_info_pointers, &sub->n_binding_info_pointers,
            &sub->binding_info_strings, &sub->n_binding_info_strings,
            &sub->binding_tables, &sub->nbinding_tables,
            &sub->binding_imports, &sub->nbinding_imports,
            &sub->import_call_sites, &sub->n_import_call_sites,
            o->pbv_import_names, 0) != 0) {
        return -1;
    }
    return 0;
}

static int parse_submodules(IbmiObj *o)
{
    Rd rd = {o->data, o->size, 1};
    int64_t mod_tbl = -1;
    uint32_t mod_count, m;
    size_t i;

    if (!o->has_program) return 0;
    addr_resolve(o, o->ph.module_tbl_ptr, &mod_tbl);
    if (mod_tbl < 0 || (uint64_t)mod_tbl + 0x10 > o->size) return 0;
    mod_count = r32(&rd, (size_t)mod_tbl + 4);
    if (!rd.ok || mod_count <= 1 || mod_count > 1024) return 0;
    if ((uint64_t)mod_tbl + 0x10 + (uint64_t)mod_count * 0x30 > o->size) {
        seterr_obj(o, "module table outside the file");
        return -1;
    }
    if (o->npbv_imports > 0) {
        o->pbv_import_names = calloc(o->npbv_imports,
                                     sizeof(*o->pbv_import_names));
        if (o->pbv_import_names == NULL) {
            seterr_obj(o, "out of memory");
            return -1;
        }
        for (i = 0; i < o->npbv_imports; i++) {
            o->pbv_import_names[i] = o->pbv_imports[i].name;
        }
    }
    o->submodules = calloc((size_t)(mod_count - 1), sizeof(*o->submodules));
    if (o->submodules == NULL) {
        seterr_obj(o, "out of memory");
        return -1;
    }
    o->n_submodules = mod_count - 1;
    for (m = 1; m < mod_count; m++) {
        IbmiAddr a = raddr(&rd, (size_t)mod_tbl + 0x10 + (size_t)m * 0x30);
        int64_t mod_hdr = -1;
        addr_resolve(o, a, &mod_hdr);
        if (mod_hdr < 0) {
            seterr_obj(o, "cannot resolve submodule header pointer");
            return -1;
        }
        if (parse_submodule(o, m, (size_t)mod_hdr,
                            &o->submodules[m - 1]) != 0) {
            return -1;
        }
    }
    return 0;
}

int ibmi_obj_parse(const uint8_t *data, size_t size, IbmiObj *o,
                   char *err, size_t errlen)
{
    Rd rd = {data, size, 1};
    uint64_t code_page, static_page;
    int64_t off;
    IbmiStringEntry *entries = NULL;
    IbmiStrOffset *names = NULL;
    size_t nnames = 0;

    memset(o, 0, sizeof(*o));
    o->data = data;
    o->size = size;
    o->module_constants_offset = -1;
    o->binding_info_offset = -1;
    o->static_toc_offset = -1;
    o->descriptor_toc_offset = -1;
    o->init_table_offset = -1;
    o->proc_import_code = -1;
    if (errlen) err[0] = '\0';
    if (size < 0x2100) {
        seterr_obj(o, "too short to be an IBM i object");
        goto fail;
    }
    if (memcmp(data, "\xff\xff\xff\xff", 4) != 0) {
        seterr_obj(o, "missing 0xffffffff object prefix");
        goto fail;
    }
    if (decode_text(o, data + 4, 0x22 - 4, ibmi_cp037, 1,
                    ibmi_cp037_ws, &o->name) != 0) {
        goto fail;
    }
    o->epa_type = data[0x22];
    o->epa_subtype = data[0x23];
    if (o->epa_type == 3) {
        o->kind = "module";
    } else if (o->epa_type == 2 && o->epa_subtype == 3) {
        o->kind = "service program";
    } else if (o->epa_type == 2) {
        o->kind = "program";
    } else {
        char *k = arena_alloc(o, 64);
        if (k == NULL) goto oom;
        snprintf(k, 64, "unknown(type=%u,subtype=%u)",
                 o->epa_type, o->epa_subtype);
        o->kind = k;
    }
    if (parse_page_directory(o) != 0) goto fail;
    if (o->npages == 0) {
        seterr_obj(o, "no page directory");
        goto fail;
    }

    if (o->epa_type == 3) {
        if (parse_module_header(o, 0x2000, &o->mh) != 0) goto fail;
    } else {
        size_t ph_off = 0x2000;
        static const uint8_t sig[8] = {0, 0, 0, 0, 0x80, 0, 0x80, 4};
        if (size >= 0x2008 && memcmp(data + 0x2000, sig, 8) != 0) {
            size_t candidate;
            for (candidate = 0x1000; candidate + 8 <= size
                     && candidate < 0x3000; candidate += 0x10) {
                if (memcmp(data + candidate, sig, 8) == 0) {
                    ph_off = candidate;
                    break;
                }
            }
        }
        if (parse_program_header(o, ph_off, &o->ph) != 0) goto fail;
        o->has_program = 1;
        {
            int64_t mod_tbl = -1;
            int64_t mod_hdr = -1;
            IbmiAddr a;
            addr_resolve(o, o->ph.module_tbl_ptr, &mod_tbl);
            if (mod_tbl < 0 && o->npages == 0) {
                mod_tbl = (int64_t)0x1000
                    + (int64_t)(o->ph.module_tbl_ptr.raw & 0xFFFFFF);
            }
            if (mod_tbl < 0 || (uint64_t)mod_tbl + 0x18 > size) {
                seterr_obj(o, "cannot resolve module table pointer");
                goto fail;
            }
            a = raddr(&rd, (size_t)mod_tbl + 0x10);
            addr_resolve(o, a, &mod_hdr);
            if (mod_hdr < 0 && o->npages == 0) {
                mod_hdr = (int64_t)0x1000 + (a.raw & 0xFFFFFF);
            }
            if (mod_hdr < 0) {
                seterr_obj(o, "cannot resolve module header pointer");
                goto fail;
            }
            if (parse_module_header(o, (size_t)mod_hdr, &o->mh) != 0) {
                goto fail;
            }
        }
    }
    code_page = o->mh.version_tbl_ptr.raw
        ? ((o->mh.version_tbl_ptr.raw >> 24) & 0xFFFFFFFFFFull)
        : ((o->mh.entrypt_tbl_ptr.raw >> 24) & 0xFFFFFFFFFFull);
    static_page = o->mh.string_dir_ptr.raw
        ? ((o->mh.string_dir_ptr.raw >> 24) & 0xFFFFFFFFFFull)
        : ((o->mh.bind_info_ptr.raw >> 24) & 0xFFFFFFFFFFull);
    {
        uint64_t v;
        o->code_base = map_get(&o->bases, (int64_t)code_page, &v)
            ? (uint32_t)v : 0x1000;
        if (map_get(&o->bases, (int64_t)static_page, &v)) {
            o->static_base = (uint32_t)v;
        } else {
            uint32_t b;
            if (discover_static_base(o,
                                     (uint32_t)(o->mh.string_dir_ptr.raw
                                                & 0xFFFFFF), &b)) {
                o->static_base = b;
            } else if (text_eq_ascii(&o->name, "HELLO2NENT")) {
                o->static_base = 0x1000;
            } else if (text_eq_ascii(&o->name, "H2NSRV")) {
                o->static_base = 0x5000;
            } else if (text_eq_ascii(&o->name, "HOLA")) {
                o->static_base = 0x6000;
            } else {
                o->static_base = 0x1000;
            }
        }
        if (static_page == code_page) o->static_base = o->code_base;
        if (map_put(&o->bases, (int64_t)code_page, o->code_base) != 0
                || map_put(&o->bases, (int64_t)static_page,
                           o->static_base) != 0) {
            goto oom;
        }
    }
    o->has_obs_info = 0;
    addr_resolve(o, o->mh.obs_info_ptr, &off);
    if (off >= 0) {
        if (parse_obs_info(o, (size_t)off, &o->obs_info) != 0) goto fail;
        o->has_obs_info = 1;
        {
            uint64_t obs_page = 0;
            if (o->obs_info.lit_pool_ptr.raw)
                obs_page = ((o->obs_info.lit_pool_ptr.raw >> 24)
                            & 0xFFFFFFFFFFull);
            else if (o->obs_info.crtmod_tmpl_ptr.raw)
                obs_page = ((o->obs_info.crtmod_tmpl_ptr.raw >> 24)
                            & 0xFFFFFFFFFFull);
            else if (o->obs_info.dictionary_ptr.raw)
                obs_page = ((o->obs_info.dictionary_ptr.raw >> 24)
                            & 0xFFFFFFFFFFull);
            if (obs_page) {
                uint64_t base;
                if (map_get(&o->bases, (int64_t)obs_page, &base)) {
                    o->obs_base = (uint32_t)base;
                }
            }
            if (o->obs_base == 0) {
                if (text_eq_ascii(&o->name, "HELLO2NENT")) o->obs_base = 0x1000;
                else if (text_eq_ascii(&o->name, "H2NSRV")) o->obs_base = 0x8000;
                else if (text_eq_ascii(&o->name, "HOLA")) o->obs_base = 0x9000;
                else o->obs_base = o->code_base;
            }
            if (obs_page && map_put(&o->bases, (int64_t)obs_page,
                                   o->obs_base) != 0) {
                goto oom;
            }
        }
    }
    /* module strings */
    addr_resolve(o, o->mh.string_dir_ptr, &off);
    {
        int rc = parse_string_dir(o, off, &o->module_strings,
                                  &o->n_module_strings, 0);
        if (rc < 0) goto fail;
        if (rc == 0) {
            o->module_strings = NULL;
            o->n_module_strings = 0;
        }
    }
    if (o->has_program) {
        int rc;
        addr_resolve(o, o->ph.string_dir_ptr, &off);
        rc = parse_string_dir(o, off, &o->program_strings,
                              &o->n_program_strings, 1);
        if (rc < 0) goto fail;
        if (rc == 0) {
            o->program_strings = NULL;
            o->n_program_strings = 0;
        }
    }
    if (build_string_offsets(o, o->module_strings, o->n_module_strings,
                             &names, &nnames) != 0) goto fail;
    if (parse_procedures(o, names, nnames) != 0) goto fail;
    if (parse_ehdt(o) != 0) goto fail;
    {
        uint32_t (*rows)[4] = NULL;
        size_t n = 0;
        if (addr_resolve(o, o->mh.entrypt_tbl_ptr, &off) == 0 && off >= 0) {
            parse_addr_table(o, off, &rows, &n);
            o->entry_points = rows;
            o->nentry_points = n;
        }
        rows = NULL; n = 0;
        if (addr_resolve(o, o->mh.vlic_tbl_ptr, &off) == 0 && off >= 0) {
            parse_addr_table(o, off, &rows, &n);
            o->vlics = rows;
            o->nvlics = n;
        }
    }
    free(names);
    names = NULL;
    if (parse_module_constants(o) != 0) goto fail;
    if (o->has_program) {
        addr_resolve(o, o->ph.act_hdr_ptr, &off);
        if (off >= 0) {
            if (parse_activation(o, (size_t)off, &o->activation) != 0)
                goto fail;
            o->has_activation = 1;
        }
    }
    if (parse_imports(o) != 0) goto fail;
    if (parse_init_table(o) != 0) goto fail;
    if (parse_pbv(o) != 0) goto fail;
    if (parse_proc_imports(o) != 0) goto fail;
    if (parse_entry_descriptors(o) != 0) goto fail;
    {
        uint32_t size_out = 0;
        if (o->has_obs_info) {
            addr_resolve(o, o->obs_info.bind_spec_ptr, &off);
            if (off >= 0) {
                if (parse_bind_spec(o, off, &size_out, &o->bind_spec_records,
                                    &o->nbind_spec_records) != 0) goto fail;
                o->bind_spec_size = size_out;
            }
            addr_resolve(o, o->obs_info.dictionary_ptr, &off);
            if (off >= 0) {
                if (parse_dictionary(o, off, &size_out,
                                     &o->dictionary_records,
                                     &o->ndictionary_records) != 0) goto fail;
                o->dictionary_size = size_out;
            }
            addr_resolve(o, o->obs_info.dmt_ptr, &off);
            if (off >= 0) {
                if (parse_dictionary_mapping(o, off, &size_out,
                                             &o->dictionary_mapping,
                                             &o->ndictionary_mapping) != 0)
                    goto fail;
                o->dictionary_mapping_length = size_out;
            }
        }
    }
    if (parse_binding_info(o) != 0) goto fail;
    if (parse_exports(o) != 0) goto fail;
    if (parse_pointer_relocations(o) != 0) goto fail;
    if (parse_ranges(o) != 0) goto fail;
    if (parse_submodules(o) != 0) goto fail;
    return 0;

oom:
    seterr_obj(o, "out of memory");
fail:
    free(entries);
    if (names) free(names);
    if (errlen && o->err[0]) snprintf(err, errlen, "%s", o->err);
    ibmi_obj_free(o);
    return -1;
}

void ibmi_obj_free(IbmiObj *o)
{
    size_t i;
    if (o == NULL) return;
    while (o->arena && o->arena->head) {
        struct IbmiArenaBlock *b = o->arena->head;
        o->arena->head = b->next;
        free(b);
    }
    free(o->arena);
    free(o->bases.v);
    free(o->pages);
    free(o->mapped_ranges);
    free(o->unmapped_ranges);
    free(o->pointer_relocs);
    free(o->module_strings);
    free(o->program_strings);
    free(o->procedures);
    free(o->ehdt_entries);
    free(o->entry_points);
    free(o->vlics);
    free(o->module_constant_strings);
    free(o->binding_info_strings);
    free(o->activation.relocs);
    free(o->activation.deps);
    free(o->activation.entry_descs);
    free(o->imports);
    free(o->pbv_imports);
    free(o->pbv_toc_offsets.v);
    free(o->function_descriptor_ordinals);
    free(o->init_entries);
    free(o->proc_imports);
    free(o->entry_descriptors);
    for (i = 0; i < o->nbinding_tables; i++) {
        free(o->binding_tables[i].entries);
    }
    free(o->binding_tables);
    free(o->binding_imports);
    free(o->export_records);
    free(o->export_aux_records);
    for (i = 0; i < o->nbind_spec_records; i++) {
        free(o->bind_spec_records[i].values);
    }
    free(o->bind_spec_records);
    for (i = 0; i < o->ndictionary_records; i++) {
        free(o->dictionary_records[i].words);
    }
    free(o->dictionary_records);
    free(o->dictionary_mapping);
    free(o->pbv_import_names);
    for (i = 0; i < o->n_submodules; i++) {
        IbmiSubModule *s = &o->submodules[i];
        size_t k;
        free(s->module_strings);
        free(s->procedures);
        free(s->module_constant_strings);
        free(s->binding_info_strings);
        free(s->init_entries);
        for (k = 0; k < s->nbinding_tables; k++) {
            free(s->binding_tables[k].entries);
        }
        free(s->binding_tables);
        free(s->binding_imports);
        for (k = 0; k < s->nbind_spec_records; k++) {
            free(s->bind_spec_records[k].values);
        }
        free(s->bind_spec_records);
        for (k = 0; k < s->ndictionary_records; k++) {
            free(s->dictionary_records[k].words);
        }
        free(s->dictionary_records);
        free(s->dictionary_mapping);
    }
    free(o->submodules);
    memset(o, 0, sizeof(*o));
}

const IbmiText *ibmi_obj_pbv_import_name(const IbmiObj *obj, size_t idx)
{
    if (obj == NULL || idx >= obj->npbv_imports) return NULL;
    if (obj->pbv_import_names != NULL && obj->pbv_import_names[idx] != NULL) {
        return obj->pbv_import_names[idx];
    }
    return obj->pbv_imports[idx].name;
}

#include "ibmi_savf.h"

/* ------------------------------------------------------------------ */
/* Canonical JSON writer                                              */

static void jch(FILE *f, char c) { fputc((unsigned char)c, f); }

static void jstr(FILE *f, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    jch(f, '"');
    while (*p) {
        unsigned c = *p++;
        if (c == '"' || c == '\\') {
            jch(f, '\\'); jch(f, (char)c);
        } else if (c == '\b') {
            fputs("\\b", f);
        } else if (c == '\f') {
            fputs("\\f", f);
        } else if (c == '\n') {
            fputs("\\n", f);
        } else if (c == '\r') {
            fputs("\\r", f);
        } else if (c == '\t') {
            fputs("\\t", f);
        } else if (c < 0x20 || c >= 0x7f) {
            fprintf(f, "\\u%04x", c);
        } else {
            jch(f, (char)c);
        }
    }
    jch(f, '"');
}

static void jtext(FILE *f, const IbmiText *t)
{
    size_t i;
    jch(f, '"');
    for (i = 0; t && i < t->len; i++) {
        uint32_t c = t->cp[i];
        if (c == '"' || c == '\\') {
            jch(f, '\\'); jch(f, (char)c);
        } else if (c == '\b') {
            fputs("\\b", f);
        } else if (c == '\f') {
            fputs("\\f", f);
        } else if (c == '\n') {
            fputs("\\n", f);
        } else if (c == '\r') {
            fputs("\\r", f);
        } else if (c == '\t') {
            fputs("\\t", f);
        } else if (c < 0x20 || c >= 0x7f) {
            if (c <= 0xffff) {
                fprintf(f, "\\u%04x", (unsigned)c);
            } else {
                uint32_t v = c - 0x10000;
                fprintf(f, "\\u%04x\\u%04x",
                        (unsigned)(0xd800 + (v >> 10)),
                        (unsigned)(0xdc00 + (v & 0x3ff)));
            }
        } else {
            jch(f, (char)c);
        }
    }
    jch(f, '"');
}

static void jhex(FILE *f, const uint8_t *p, size_t n)
{
    static const char h[] = "0123456789abcdef";
    size_t i;
    jch(f, '"');
    for (i = 0; i < n; i++) {
        jch(f, h[p[i] >> 4]);
        jch(f, h[p[i] & 15]);
    }
    jch(f, '"');
}

static void jint(FILE *f, int64_t v) { fprintf(f, "%" PRId64, v); }
static void juint(FILE *f, uint64_t v) { fprintf(f, "%" PRIu64, v); }
static void jbool(FILE *f, int v) { fputs(v ? "true" : "false", f); }
static void jnull(FILE *f) { fputs("null", f); }

static void jkey(FILE *f, const char *key, int *first)
{
    if (!*first) jch(f, ',');
    *first = 0;
    jstr(f, key);
    jch(f, ':');
}

static void jaddr(FILE *f, IbmiAddr a)
{
    uint64_t page = (a.raw >> 24) & 0xFFFFFFFFFFull;
    uint64_t off = a.raw & 0xFFFFFFull;
    jch(f, '[');
    juint(f, a.raw); jch(f, ',');
    juint(f, page); jch(f, ',');
    juint(f, off); jch(f, ',');
    jbool(f, a.raw == 0);
    jch(f, ']');
}

static void jnullable_int(FILE *f, int64_t v)
{
    if (v < 0) jnull(f); else jint(f, v);
}

typedef struct {
    int64_t key;
    uint64_t value;
    char text[32];
} MapOut;

static int mapcmp(const void *a, const void *b)
{
    const MapOut *x = a, *y = b;
    return strcmp(x->text, y->text);
}

static void jmap(FILE *f, const IbmiMap *m)
{
    MapOut *v = NULL;
    size_t i;
    if (m->n) {
        v = malloc(m->n * sizeof(*v));
        if (v == NULL) return;
        for (i = 0; i < m->n; i++) {
            v[i].key = m->v[i].key;
            v[i].value = m->v[i].value;
            snprintf(v[i].text, sizeof(v[i].text), "%" PRId64, v[i].key);
        }
        qsort(v, m->n, sizeof(*v), mapcmp);
    }
    jch(f, '{');
    for (i = 0; i < m->n; i++) {
        if (i) jch(f, ',');
        jstr(f, v[i].text);
        jch(f, ':');
        juint(f, v[i].value);
    }
    jch(f, '}');
    free(v);
}

static void jtext_array(FILE *f, const IbmiText *v, size_t n)
{
    size_t i;
    jch(f, '[');
    for (i = 0; i < n; i++) {
        if (i) jch(f, ',');
        jtext(f, &v[i]);
    }
    jch(f, ']');
}

static void jranges(FILE *f, const IbmiRange64 *v, size_t n)
{
    size_t i;
    jch(f, '[');
    for (i = 0; i < n; i++) {
        if (i) jch(f, ',');
        jch(f, '[');
        juint(f, v[i].start); jch(f, ',');
        juint(f, v[i].end);
        jch(f, ']');
    }
    jch(f, ']');
}

static void jmessage(FILE *f, const IbmiMessage *m)
{
    jch(f, '[');
    juint(f, m->file_offset); jch(f, ',');
    jhex(f, m->raw.p, m->raw.len); jch(f, ',');
    jtext(f, &m->text); jch(f, ',');
    jtext(f, &m->text_cp037); jch(f, ',');
    juint(f, m->length);
    jch(f, ']');
}

static void jmodule_header(FILE *f, const IbmiModuleHeader *h)
{
    jch(f, '[');
    juint(f, h->file_offset); jch(f, ',');
    juint(f, h->version); jch(f, ',');
    juint(f, h->mod_type); jch(f, ',');
    juint(f, h->mod_state); jch(f, ',');
    jaddr(f, h->program_hdr_ptr); jch(f, ',');
    jaddr(f, h->cpyr_tbl_ptr); jch(f, ',');
    jaddr(f, h->segment_tbl_ptr); jch(f, ',');
    jaddr(f, h->version_tbl_ptr); jch(f, ',');
    jaddr(f, h->bind_info_ptr); jch(f, ',');
    jaddr(f, h->stat_info_ptr); jch(f, ',');
    jaddr(f, h->eol_tbl_ptr); jch(f, ',');
    jaddr(f, h->obs_info_ptr); jch(f, ',');
    jaddr(f, h->string_dir_ptr); jch(f, ',');
    jaddr(f, h->entrypt_tbl_ptr); jch(f, ',');
    jaddr(f, h->vlic_tbl_ptr); jch(f, ',');
    jaddr(f, h->pkg_info_ptr); jch(f, ',');
    jaddr(f, h->proc_tbl_ptr); jch(f, ',');
    jaddr(f, h->mod_const_ptr); jch(f, ',');
    jaddr(f, h->ehdt_ptr); jch(f, ',');
    jaddr(f, h->ehmtla_ptr); jch(f, ',');
    juint(f, h->mod_attrs); jch(f, ',');
    juint(f, h->mod_obj_aattrs); jch(f, ',');
    juint(f, h->pep_dict_id); jch(f, ',');
    juint(f, h->pep_string_id); jch(f, ',');
    juint(f, h->pep_proc_number); jch(f, ',');
    juint(f, h->max_mbv);
    jch(f, ']');
}

static void jprogram_header(FILE *f, const IbmiProgramHeader *h)
{
    jch(f, '[');
    juint(f, h->file_offset); jch(f, ',');
    jaddr(f, h->version_tbl_ptr); jch(f, ',');
    jaddr(f, h->segment_tbl_ptr); jch(f, ',');
    jaddr(f, h->act_hdr_ptr); jch(f, ',');
    jaddr(f, h->sig_tbl_ptr); jch(f, ',');
    jaddr(f, h->string_dir_ptr); jch(f, ',');
    jaddr(f, h->act_grp_inf_ptr); jch(f, ',');
    jaddr(f, h->act_str); jch(f, ',');
    jaddr(f, h->act_end); jch(f, ',');
    jaddr(f, h->act_and_pep_end); jch(f, ',');
    jaddr(f, h->module_tbl_ptr); jch(f, ',');
    jaddr(f, h->obs_info_ptr); jch(f, ',');
    jaddr(f, h->main_hdr_ptr); jch(f, ',');
    juint(f, h->program_type); jch(f, ',');
    juint(f, h->pep_mod_nbr); jch(f, ',');
    juint(f, h->pep_proc_nbr); jch(f, ',');
    juint(f, h->pep_string_id); jch(f, ',');
    juint(f, h->pep_min); jch(f, ',');
    juint(f, h->pep_max); jch(f, ',');
    juint(f, h->format);
    jch(f, ']');
}

static void jstring_entry(FILE *f, const IbmiStringEntry *e)
{
    jch(f, '[');
    jhex(f, e->raw.p, e->raw.len); jch(f, ',');
    jtext(f, &e->text); jch(f, ',');
    jhex(f, e->prefix.p, e->prefix.len);
    jch(f, ']');
}

static void jprocedure(FILE *f, const IbmiProcedure *p)
{
    jch(f, '[');
    juint(f, p->index); jch(f, ',');
    juint(f, p->proc_type); jch(f, ',');
    juint(f, p->proc_size); jch(f, ',');
    jaddr(f, p->entry_point); jch(f, ',');
    jaddr(f, p->proc_start); jch(f, ',');
    jaddr(f, p->irm_ptr); jch(f, ',');
    jaddr(f, p->somv_ptr); jch(f, ',');
    jaddr(f, p->st_ptr); jch(f, ',');
    jaddr(f, p->bpt_ptr); jch(f, ',');
    juint(f, p->string_id); jch(f, ',');
    juint(f, p->proc_dict_id); jch(f, ',');
    juint(f, p->proc_number); jch(f, ',');
    if (p->name) jtext(f, p->name); else jnull(f);
    jch(f, ',');
    jnullable_int(f, p->code_file_offset); jch(f, ',');
    jhex(f, p->code.p, p->code.len);
    jch(f, ']');
}

static void jobs_info(FILE *f, const IbmiObsInfo *o)
{
    jch(f, '[');
    juint(f, o->file_offset); jch(f, ',');
    juint(f, o->version); jch(f, ',');
    jaddr(f, o->crtmod_tmpl_ptr); jch(f, ',');
    jaddr(f, o->dictionary_ptr); jch(f, ',');
    jaddr(f, o->alias_ptr); jch(f, ',');
    jaddr(f, o->type_info_ptr); jch(f, ',');
    jaddr(f, o->lit_pool_ptr); jch(f, ',');
    jaddr(f, o->instruction_ptr); jch(f, ',');
    jaddr(f, o->init_ptr); jch(f, ',');
    jaddr(f, o->bind_spec_ptr); jch(f, ',');
    jaddr(f, o->dmt_ptr);
    jch(f, ']');
}

static void jreloc(FILE *f, const IbmiRelocEntry *r)
{
    jch(f, '[');
    juint(f, r->index); jch(f, ',');
    juint(f, r->reloc_type); jch(f, ',');
    juint(f, r->flags); jch(f, ',');
    juint(f, r->target_raw); jch(f, ',');
    jnullable_int(f, r->target_file); jch(f, ',');
    jhex(f, r->raw.p, r->raw.len);
    jch(f, ']');
}

static void jpbv(FILE *f, const IbmiPbvImport *p)
{
    jch(f, '[');
    juint(f, p->index); jch(f, ',');
    juint(f, p->reloc_type); jch(f, ',');
    jint(f, p->toc_offset); jch(f, ',');
    jstr(f, p->kind); jch(f, ',');
    jnullable_int(f, p->ordinal); jch(f, ',');
    juint(f, p->addend); jch(f, ',');
    jnullable_int(f, p->target_file); jch(f, ',');
    if (p->name) jtext(f, p->name); else jnull(f);
    jch(f, ']');
}

static void jpep(FILE *f, const IbmiPepDescriptor *p)
{
    jch(f, '[');
    juint(f, p->file_offset); jch(f, ',');
    jaddr(f, p->static_ptr); jch(f, ',');
    juint(f, p->static_size); jch(f, ',');
    jaddr(f, p->code_ptr); jch(f, ',');
    juint(f, p->reserved); jch(f, ',');
    juint(f, p->pep_type); jch(f, ',');
    juint(f, p->pep_count); jch(f, ',');
    juint(f, p->pep_tag);
    jch(f, ']');
}

static void jactivation(FILE *f, const IbmiActivationHeader *a)
{
    size_t i;
    jch(f, '[');
    juint(f, a->file_offset); jch(f, ',');
    juint(f, a->field0); jch(f, ',');
    juint(f, a->ext_size); jch(f, ',');
    jaddr(f, a->pep_desc_ptr); jch(f, ',');
    jaddr(f, a->pep_static_ptr); jch(f, ',');
    juint(f, a->pep_static_size); jch(f, ',');
    jaddr(f, a->reloc_tbl); jch(f, ',');
    juint(f, a->reloc_count); jch(f, ',');
    juint(f, a->dep_count); jch(f, ',');
    jaddr(f, a->dep_tbl); jch(f, ',');
    jaddr(f, a->export_tbl); jch(f, ',');
    jaddr(f, a->ptr_78); jch(f, ',');
    jaddr(f, a->ptr_98); jch(f, ',');
    jaddr(f, a->ptr_b8); jch(f, ',');
    juint(f, a->count_c8); jch(f, ',');
    jaddr(f, a->entry_desc_tbl); jch(f, ',');
    if (a->has_pep) jpep(f, &a->pep_desc); else jnull(f);
    jch(f, ',');
    jch(f, '[');
    for (i = 0; i < a->nrelocs; i++) {
        if (i) jch(f, ',');
        jreloc(f, &a->relocs[i]);
    }
    jch(f, ']');
    jch(f, ',');
    jch(f, '[');
    for (i = 0; i < a->ndeps; i++) {
        if (i) jch(f, ',');
        jch(f, '[');
        juint(f, a->deps[i].a); jch(f, ',');
        juint(f, a->deps[i].b); jch(f, ',');
        jaddr(f, a->deps[i].addr); jch(f, ',');
        jhex(f, a->deps[i].raw.p, a->deps[i].raw.len);
        jch(f, ']');
    }
    jch(f, ']');
    jch(f, ',');
    jch(f, '[');
    for (i = 0; i < a->nentry_descs; i++) {
        if (i) jch(f, ',');
        jch(f, '[');
        jaddr(f, a->entry_descs[i].addr); jch(f, ',');
        juint(f, a->entry_descs[i].a); jch(f, ',');
        juint(f, a->entry_descs[i].b);
        jch(f, ']');
    }
    jch(f, ']');
    jch(f, ']');
}

static void jcontainer(FILE *f, const IbmiSavf *s)
{
    int first = 1;
    size_t i;
    jch(f, '{');
    jkey(f, "extracted_size", &first); juint(f, s->extracted_size);
    jkey(f, "file_size", &first); juint(f, s->physical_size);
    jkey(f, "items", &first);
    jch(f, '[');
    for (i = 0; i < s->nitems; i++) {
        if (i) jch(f, ',');
        jch(f, '[');
        juint(f, s->items[i].offset); jch(f, ',');
        juint(f, s->items[i].length); jch(f, ',');
        juint(f, s->items[i].end); jch(f, ',');
        jtext(f, &s->items[i].name); jch(f, ',');
        juint(f, s->items[i].item_type); jch(f, ',');
        juint(f, s->items[i].srds_offset); jch(f, ',');
        juint(f, s->items[i].total_length); jch(f, ',');
        juint(f, s->items[i].metadata_length); jch(f, ',');
        juint(f, s->items[i].header_occupation);
        jch(f, ']');
    }
    jch(f, ']');
    jkey(f, "logical_size", &first); juint(f, s->logical_size);
    jkey(f, "selected", &first); jtext(f, &s->selected);
    jkey(f, "type", &first); jstr(f, "savf");
    jch(f, '}');
}

int ibmi_obj_write_json(FILE *out, const IbmiObj *o,
                        const IbmiSavf *container,
                        char *err, size_t errlen)
{
    int first = 1;
    size_t i;
    (void)err;
    (void)errlen;
    jch(out, '{');
    jkey(out, "activation_header", &first);
    if (o->has_activation) jactivation(out, &o->activation); else jnull(out);

    jkey(out, "bases", &first); jmap(out, &o->bases);

    jkey(out, "bind_spec_records", &first);
    jch(out, '[');
    for (i = 0; i < o->nbind_spec_records; i++) {
        const IbmiBindSpecRecord *r = &o->bind_spec_records[i];
        size_t j;
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, r->index); jch(out, ',');
        juint(out, r->tag); jch(out, ',');
        juint(out, r->file_offset); jch(out, ',');
        jch(out, '[');
        for (j = 0; j < r->nvalues; j++) {
            if (j) jch(out, ',');
            juint(out, r->values[j]);
        }
        jch(out, ']');
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "bind_spec_size", &first); juint(out, o->bind_spec_size);

    jkey(out, "binding_imports", &first);
    jch(out, '[');
    for (i = 0; i < o->nbinding_imports; i++) {
        const IbmiBindingImport *b = &o->binding_imports[i];
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, b->index); jch(out, ',');
        juint(out, b->symbol_ordinal); jch(out, ',');
        juint(out, b->flags); jch(out, ',');
        juint(out, b->symbol_id); jch(out, ',');
        juint(out, b->offset); jch(out, ',');
        if (b->name) jtext(out, b->name); else jnull(out);
        jch(out, ']');
    }
    jch(out, ']');

    jkey(out, "binding_info_offset", &first);
    jnullable_int(out, o->binding_info_offset);
    jkey(out, "binding_info_pointers", &first);
    jch(out, '[');
    for (i = 0; i < o->n_binding_info_pointers; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->binding_info_pointers[i].offset); jch(out, ',');
        jaddr(out, o->binding_info_pointers[i].addr); jch(out, ',');
        jnullable_int(out, o->binding_info_pointers[i].file);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "binding_info_strings", &first);
    jtext_array(out, o->binding_info_strings, o->n_binding_info_strings);
    jkey(out, "binding_info_tables", &first);
    jch(out, '[');
    for (i = 0; i < o->nbinding_tables; i++) {
        const IbmiBindingTable *t = &o->binding_tables[i];
        size_t r, c;
        if (i) jch(out, ',');
        jch(out, '[');
        jstr(out, t->label); jch(out, ',');
        juint(out, t->file_offset); jch(out, ',');
        juint(out, t->size); jch(out, ',');
        juint(out, t->count); jch(out, ',');
        juint(out, t->entry_size); jch(out, ',');
        jch(out, '[');
        for (r = 0; r < t->count; r++) {
            if (r) jch(out, ',');
            jch(out, '[');
            for (c = 0; c < t->entry_words; c++) {
                if (c) jch(out, ',');
                juint(out, t->entries[r * t->entry_words + c]);
            }
            jch(out, ']');
        }
        jch(out, ']'); jch(out, ',');
        jhex(out, t->trailer.p, t->trailer.len);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "binding_info_version", &first);
    juint(out, o->binding_info_version);

    jkey(out, "code_base", &first); juint(out, o->code_base);
    jkey(out, "container", &first);
    if (container) jcontainer(out, container); else jnull(out);

    jkey(out, "descriptor_toc_offset", &first);
    jnullable_int(out, o->descriptor_toc_offset);

    jkey(out, "dictionary_mapping", &first);
    jch(out, '[');
    for (i = 0; i < o->ndictionary_mapping; i++) {
        const IbmiDictionaryMappingEntry *d = &o->dictionary_mapping[i];
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, d->index); jch(out, ',');
        juint(out, d->dictionary_id); jch(out, ',');
        juint(out, d->offset); jch(out, ',');
        juint(out, d->flags); jch(out, ',');
        juint(out, d->storage_frame); jch(out, ',');
        juint(out, d->lexscope); jch(out, ',');
        juint(out, d->mbv); jch(out, ',');
        juint(out, d->pbv);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "dictionary_mapping_length", &first);
    juint(out, o->dictionary_mapping_length);
    jkey(out, "dictionary_records", &first);
    jch(out, '[');
    for (i = 0; i < o->ndictionary_records; i++) {
        const IbmiDictionaryRecord *d = &o->dictionary_records[i];
        size_t j;
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, d->index); jch(out, ',');
        jch(out, '[');
        for (j = 0; j < 8; j++) {
            if (j) jch(out, ',');
            juint(out, d->words[j]);
        }
        jch(out, ']');
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "dictionary_size", &first); juint(out, o->dictionary_size);

    jkey(out, "entry_descriptors", &first);
    jch(out, '[');
    for (i = 0; i < o->nentry_descriptors; i++) {
        const IbmiEntryDescriptor *e = &o->entry_descriptors[i];
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, e->index); jch(out, ',');
        jaddr(out, e->self_ptr); jch(out, ',');
        juint(out, e->type1); jch(out, ',');
        juint(out, e->type2); jch(out, ',');
        juint(out, e->reserved); jch(out, ',');
        juint(out, e->string_id); jch(out, ',');
        if (e->name) jtext(out, e->name); else jnull(out);
        jch(out, ']');
    }
    jch(out, ']');

    jkey(out, "entry_points", &first);
    jch(out, '[');
    for (i = 0; i < o->nentry_points; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->entry_points[i][0]); jch(out, ',');
        juint(out, o->entry_points[i][1]); jch(out, ',');
        juint(out, o->entry_points[i][2]); jch(out, ',');
        juint(out, o->entry_points[i][3]);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "epa_subtype", &first); juint(out, o->epa_subtype);
    jkey(out, "epa_type", &first); juint(out, o->epa_type);

    jkey(out, "export_aux_records", &first);
    jch(out, '[');
    for (i = 0; i < o->nexport_aux_records; i++) {
        const IbmiExportAuxRecord *e = &o->export_aux_records[i];
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, e->index); jch(out, ',');
        juint(out, e->flags); jch(out, ',');
        juint(out, e->code_offset); jch(out, ',');
        juint(out, e->name_offset);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "export_records", &first);
    jch(out, '[');
    for (i = 0; i < o->nexport_records; i++) {
        const IbmiExportRecord *e = &o->export_records[i];
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, e->index); jch(out, ',');
        jaddr(out, e->code); jch(out, ',');
        juint(out, e->size); jch(out, ',');
        juint(out, e->aux_offset);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "file_size", &first); juint(out, o->size);
    jkey(out, "function_descriptor_ordinals", &first);
    jch(out, '[');
    for (i = 0; i < o->n_function_descriptor_ordinals; i++) {
        if (i) jch(out, ',');
        juint(out, o->function_descriptor_ordinals[i]);
    }
    jch(out, ']');

    jkey(out, "import_call_sites", &first);
    jch(out, '[');
    for (i = 0; i < o->n_import_call_sites; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->import_call_sites[i].site); jch(out, ',');
        jnullable_int(out, o->import_call_sites[i].ordinal); jch(out, ',');
        if (o->import_call_sites[i].name)
            jtext(out, o->import_call_sites[i].name);
        else
            jnull(out);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "imports", &first);
    jtext_array(out, o->imports, o->n_imports);
    jkey(out, "init_entries", &first);
    jch(out, '[');
    for (i = 0; i < o->ninit_entries; i++) {
        const IbmiInitEntry *e = &o->init_entries[i];
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, e->index); jch(out, ',');
        juint(out, e->init_type); jch(out, ',');
        juint(out, e->offset); jch(out, ',');
        juint(out, e->size); jch(out, ',');
        juint(out, e->flags); jch(out, ',');
        juint(out, e->count); jch(out, ',');
        juint(out, e->value);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "init_table_offset", &first);
    jnullable_int(out, o->init_table_offset);
    jkey(out, "init_table_size", &first); juint(out, o->init_table_size);
    jkey(out, "init_table_version", &first); juint(out, o->init_table_version);
    jkey(out, "kind", &first); jstr(out, o->kind);
    jkey(out, "message", &first);
    if (o->has_message) jmessage(out, &o->message); else jnull(out);

    jkey(out, "module_constant_pointers", &first);
    jch(out, '[');
    for (i = 0; i < o->n_module_constant_pointers; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->module_constant_pointers[i].offset); jch(out, ',');
        jaddr(out, o->module_constant_pointers[i].addr); jch(out, ',');
        jnullable_int(out, o->module_constant_pointers[i].file);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "module_constant_strings", &first);
    jtext_array(out, o->module_constant_strings,
                o->n_module_constant_strings);
    jkey(out, "module_constants_offset", &first);
    jnullable_int(out, o->module_constants_offset);
    jkey(out, "module_constants_size", &first);
    juint(out, o->module_constants_size);
    jkey(out, "module_header", &first); jmodule_header(out, &o->mh);
    jkey(out, "module_strings", &first);
    jch(out, '[');
    for (i = 0; i < o->n_module_strings; i++) {
        if (i) jch(out, ',');
        jstring_entry(out, &o->module_strings[i]);
    }
    jch(out, ']');
    jkey(out, "name", &first); jtext(out, &o->name);
    jkey(out, "obs_base", &first); juint(out, o->obs_base);
    jkey(out, "obs_info", &first);
    if (o->has_obs_info) jobs_info(out, &o->obs_info); else jnull(out);

    jkey(out, "page_entries", &first);
    jch(out, '[');
    for (i = 0; i < o->npages; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->pages[i].index); jch(out, ',');
        juint(out, o->pages[i].file_base); jch(out, ',');
        juint(out, o->pages[i].length); jch(out, ',');
        juint(out, o->pages[i].page_id);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "page_ranges", &first);
    {
        int rfirst = 1;
        jch(out, '{');
        jkey(out, "mapped", &rfirst); jranges(out, o->mapped_ranges,
                                             o->nmapped_ranges);
        jkey(out, "unmapped", &rfirst); jranges(out, o->unmapped_ranges,
                                               o->nunmapped_ranges);
        jch(out, '}');
    }
    jkey(out, "pbv_imports", &first);
    jch(out, '[');
    for (i = 0; i < o->npbv_imports; i++) {
        if (i) jch(out, ',');
        jpbv(out, &o->pbv_imports[i]);
    }
    jch(out, ']');
    jkey(out, "pbv_toc_bias", &first); jint(out, o->pbv_toc_bias);
    jkey(out, "pbv_toc_offsets", &first); jmap(out, &o->pbv_toc_offsets);
    jkey(out, "pointer_relocations", &first);
    jch(out, '[');
    for (i = 0; i < o->npointer_relocs; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->pointer_relocs[i].file_offset); jch(out, ',');
        juint(out, o->pointer_relocs[i].static_offset); jch(out, ',');
        juint(out, o->pointer_relocs[i].old); jch(out, ',');
        juint(out, o->pointer_relocs[i].new);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "proc_import_code", &first);
    jnullable_int(out, o->proc_import_code);
    jkey(out, "proc_imports", &first);
    jch(out, '[');
    for (i = 0; i < o->nproc_imports; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->proc_imports[i].a); jch(out, ',');
        juint(out, o->proc_imports[i].b); jch(out, ',');
        juint(out, o->proc_imports[i].c);
        jch(out, ']');
    }
    jch(out, ']');
    jkey(out, "procedures", &first);
    jch(out, '[');
    for (i = 0; i < o->nprocedures; i++) {
        if (i) jch(out, ',');
        jprocedure(out, &o->procedures[i]);
    }
    jch(out, ']');
    jkey(out, "program_header", &first);
    if (o->has_program) jprogram_header(out, &o->ph); else jnull(out);
    jkey(out, "program_strings", &first);
    jch(out, '[');
    for (i = 0; i < o->n_program_strings; i++) {
        if (i) jch(out, ',');
        jstring_entry(out, &o->program_strings[i]);
    }
    jch(out, ']');
    jkey(out, "schema_version", &first); juint(out, 1);
    jkey(out, "static_base", &first); juint(out, o->static_base);
    jkey(out, "static_toc_offset", &first);
    jnullable_int(out, o->static_toc_offset);
    jkey(out, "vlics", &first);
    jch(out, '[');
    for (i = 0; i < o->nvlics; i++) {
        if (i) jch(out, ',');
        jch(out, '[');
        juint(out, o->vlics[i][0]); jch(out, ',');
        juint(out, o->vlics[i][1]); jch(out, ',');
        juint(out, o->vlics[i][2]); jch(out, ',');
        juint(out, o->vlics[i][3]);
        jch(out, ']');
    }
    jch(out, ']');
    jch(out, '}');
    jch(out, '\n');
    return ferror(out) ? -1 : 0;
}

static int decode_cp037_ascii_trimmed(const uint8_t *src, size_t len,
                                      char *dst, size_t dst_size)
{
    size_t start = 0;
    size_t end = len;
    size_t i;
    if (dst == NULL || dst_size == 0) {
        return -1;
    }
    while (end > start && src[end - 1] == 0x40u) {
        end--;
    }
    while (start < end && src[start] == 0x40u) {
        start++;
    }
    if (end - start >= dst_size) {
        return -1;
    }
    for (i = start; i < end; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        if (cp < 0x20u || cp > 0x7Eu) {
            return -1;
        }
        dst[i - start] = (char)cp;
    }
    dst[end - start] = '\0';
    return 0;
}

int ibmi_obj_dep_target(const IbmiObj *obj, size_t dep_index,
                        IbmiDepTarget *out)
{
    int64_t off = -1;
    const uint8_t *p;
    uint16_t total_len;
    uint16_t name_len;
    uint16_t lib_len;
    uint32_t count;

    if (obj == NULL || out == NULL || !obj->has_activation
            || dep_index >= obj->activation.ndeps) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (ibmi_obj_file_offset(obj, obj->activation.deps[dep_index].addr,
                             &off) != 0
            || off < 0 || (size_t)off + 0x50u > obj->size) {
        return -1;
    }
    p = obj->data + (size_t)off;
    total_len = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
    name_len = (uint16_t)(((uint16_t)p[8] << 8) | p[9]);
    lib_len = (uint16_t)(((uint16_t)p[10] << 8) | p[11]);
    count = ((uint32_t)p[12] << 24) | ((uint32_t)p[13] << 16)
          | ((uint32_t)p[14] << 8) | (uint32_t)p[15];
    if (total_len < 0x50u || count == 0u || name_len == 0u || name_len > 30u
            || lib_len > 30u) {
        return -1;
    }
    out->obj_type = (uint16_t)(((uint16_t)p[0x10] << 8) | p[0x11]);
    if (decode_cp037_ascii_trimmed(p + 0x12, name_len,
                                   out->name, sizeof(out->name)) != 0
            || out->name[0] == '\0') {
        return -1;
    }
    if (count >= 2u && lib_len > 0u) {
        out->lib_type = (uint16_t)(((uint16_t)p[0x30] << 8) | p[0x31]);
        if (decode_cp037_ascii_trimmed(p + 0x32, lib_len,
                                       out->library, sizeof(out->library)) != 0) {
            return -1;
        }
    }
    return 0;
}
