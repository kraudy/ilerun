/* One-object import and machine-boundary call-site inventory. */
#include "ibmi_obj.h"
#include "ibmi_savf.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *kind;
    uint32_t mask;
    uint32_t value;
    int needs_high_target;
} Pattern;

/* Specific conditional hooks precede the general absolute-helper pattern. */
static const Pattern patterns[] = {
    {"scv-selector", 0xfc000000u, 0x44000000u, 0},
    {"conditional-system-hook", 0xfc000003u, 0x40000003u, 1},
    {"fixed-address-helper", 0xfc000003u, 0x48000003u, 1}
};

typedef struct {
    const IbmiPbvImport *pbv;
    const IbmiText *name;
    const char *kind;
    int64_t binding_index;
    int64_t binding_ordinal;
} ImportGroup;

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | p[3];
}

static int text_equal(const IbmiText *a, const IbmiText *b)
{
    return a && b && a->len == b->len
        && memcmp(a->cp, b->cp, a->len * sizeof(uint32_t)) == 0;
}

static int optional_text_equal(const IbmiText *a, const IbmiText *b)
{
    if (!a || !b) return a == b;
    return text_equal(a, b);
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

static void json_text(const IbmiText *t)
{
    size_t i;
    putchar('"');
    if (t) for (i = 0; i < t->len; i++) {
        uint32_t c = t->cp[i];
        if (c == '"' || c == '\\') { putchar('\\'); putchar((int)c); }
        else if (c < 0x20) printf("\\u%04" PRIx32, c);
        else if (c < 0x80) putchar((int)c);
        else if (c < 0x800) {
            putchar((int)(0xc0 | (c >> 6)));
            putchar((int)(0x80 | (c & 0x3f)));
        } else if (c < 0x10000) {
            putchar((int)(0xe0 | (c >> 12)));
            putchar((int)(0x80 | ((c >> 6) & 0x3f)));
            putchar((int)(0x80 | (c & 0x3f)));
        } else {
            putchar((int)(0xf0 | (c >> 18)));
            putchar((int)(0x80 | ((c >> 12) & 0x3f)));
            putchar((int)(0x80 | ((c >> 6) & 0x3f)));
            putchar((int)(0x80 | (c & 0x3f)));
        }
    }
    putchar('"');
}

static const IbmiProcedure *procedure_at(const IbmiObj *obj, uint32_t site)
{
    size_t i;
    for (i = 0; i < obj->nprocedures; i++) {
        const IbmiProcedure *p = &obj->procedures[i];
        if (p->code_file_offset >= 0 && site >= (uint32_t)p->code_file_offset
                && (uint64_t)site + 4 <= (uint64_t)p->code_file_offset + p->code.len)
            return p;
    }
    return NULL;
}

static const char *boundary_kind(uint32_t word, uint64_t *target)
{
    unsigned i;
    uint32_t op = word >> 26;
    int64_t disp;
    *target = 0;
    if (op == 18 && (word & 2u)) {
        disp = (int32_t)(word & 0x03fffffcu);
        if (disp & 0x02000000) disp -= 0x04000000;
        *target = (uint64_t)disp;
    } else if (op == 16 && (word & 2u)) {
        disp = (int32_t)(word & 0x0000fffcu);
        if (disp & 0x00008000) disp -= 0x00010000;
        *target = (uint64_t)disp;
    }
    for (i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
        const Pattern *p = &patterns[i];
        if ((word & p->mask) != p->value) continue;
        if (p->needs_high_target && (int64_t)*target >= 0) continue;
        return p->kind;
    }
    return NULL;
}

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *f = fopen(path, "rb");
    long n;
    if (!f) { fprintf(stderr, "ibmi-callsites: %s: %s\n", path, strerror(errno)); return -1; }
    if (fseek(f, 0, SEEK_END) || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET)) {
        fprintf(stderr, "ibmi-callsites: %s: read/seek failed\n", path); fclose(f); return -1;
    }
    if ((unsigned long)n > IBMI_MAX_FILE) {
        fprintf(stderr, "ibmi-callsites: object is too large\n"); fclose(f); return -1;
    }
    *data = malloc(n ? (size_t)n : 1);
    if (!*data) { fprintf(stderr, "ibmi-callsites: out of memory\n"); fclose(f); return -1; }
    if (n && fread(*data, 1, (size_t)n, f) != (size_t)n) {
        fprintf(stderr, "ibmi-callsites: %s: short read\n", path); free(*data); fclose(f); return -1;
    }
    fclose(f); *size = (size_t)n; return 0;
}

static const char *basename_of(const char *path)
{
    const char *p = strrchr(path, '/');
    return p ? p + 1 : path;
}

static size_t choose_group(const ImportGroup *groups, size_t ngroups,
                           const IbmiText *name, int64_t ordinal)
{
    size_t i, found = SIZE_MAX, matches = 0;
    if (ordinal >= 0) {
        for (i = 0; i < ngroups; i++) {
            if (strcmp(groups[i].kind, "procedure") != 0 || !groups[i].pbv
                    || groups[i].pbv->ordinal != ordinal) continue;
            if (name && groups[i].name && !text_equal(name, groups[i].name)) continue;
            found = i; matches++;
        }
    } else if (name) {
        for (i = 0; i < ngroups; i++) {
            if (strcmp(groups[i].kind, "data") != 0 || !groups[i].name
                    || !text_equal(name, groups[i].name)) continue;
            found = i; matches++;
        }
    }
    return matches == 1 ? found : SIZE_MAX;
}

static size_t add_unknown_group(ImportGroup *groups, size_t *ngroups,
                                const IbmiText *name)
{
    size_t i;
    for (i = 0; i < *ngroups; i++)
        if (strcmp(groups[i].kind, "unknown") == 0
                && optional_text_equal(groups[i].name, name))
            return i;
    i = (*ngroups)++;
    groups[i].kind = "unknown";
    groups[i].name = name;
    groups[i].binding_index = -1;
    groups[i].binding_ordinal = -1;
    return i;
}

static void resolve_binding_metadata(const IbmiObj *obj, ImportGroup *g)
{
    size_t i, matches = 0;
    if (!g->name) return;
    for (i = 0; i < obj->nbinding_imports; i++) {
        const IbmiBindingImport *b = &obj->binding_imports[i];
        if (!text_equal(g->name, b->name)) continue;
        g->binding_index = b->index;
        g->binding_ordinal = b->symbol_ordinal;
        matches++;
    }
    if (matches != 1) {
        g->binding_index = -1;
        g->binding_ordinal = -1;
    }
}

static void emit_callsite(const IbmiObj *obj, size_t i)
{
    uint32_t site = obj->import_call_sites[i].site;
    const IbmiProcedure *proc = procedure_at(obj, site);
    printf("{\"object_offset\":%u,\"procedure\":", site);
    if (proc && proc->name) json_text(proc->name); else printf("null");
    printf(",\"instruction_word\":\"0x%08" PRIX32 "\",\"boundary_kind\":\"import\",\"pbv_ordinal\":",
           site + 4 <= obj->size ? be32(obj->data + site) : 0);
    if (obj->import_call_sites[i].ordinal >= 0)
        printf("%" PRId64, obj->import_call_sites[i].ordinal);
    else printf("null");
    putchar('}');
}

static void emit_group(const IbmiObj *obj, const ImportGroup *group,
                       size_t group_index, const size_t *site_groups)
{
    size_t i;
    printf("{\"pbv_import_index\":");
    if (group->pbv) printf("%u", group->pbv->index); else printf("null");
    printf(",\"kind\":"); json_string(group->kind);
    printf(",\"pbv_ordinal\":");
    if (group->pbv && strcmp(group->kind, "procedure") == 0
            && group->pbv->ordinal >= 0) printf("%" PRId64, group->pbv->ordinal);
    else printf("null");
    printf(",\"data_import_ordinal\":");
    if (group->pbv && strcmp(group->kind, "data") == 0
            && group->pbv->ordinal >= 0) printf("%" PRId64, group->pbv->ordinal);
    else printf("null");
    printf(",\"toc_offset\":");
    if (group->pbv) printf("%" PRId64, group->pbv->toc_offset); else printf("null");
    printf(",\"binding_import_index\":");
    if (group->binding_index >= 0) printf("%" PRId64, group->binding_index); else printf("null");
    printf(",\"binding_symbol_ordinal\":");
    if (group->binding_ordinal >= 0) printf("%" PRId64, group->binding_ordinal); else printf("null");
    printf(",\"name\":");
    if (group->name) json_text(group->name); else printf("null");
    printf(",\"call_sites\":[");
    {
        int first = 1;
        for (i = 0; i < obj->n_import_call_sites; i++) {
            if (site_groups[i] != group_index) continue;
            if (!first) putchar(',');
            first = 0;
            emit_callsite(obj, i);
        }
    }
    printf("]}");
}

int main(int argc, char **argv)
{
    uint8_t *data = NULL;
    size_t size = 0, i, j, ngroups = 0, nboundary = 0, unresolved = 0;
    IbmiObj obj;
    ImportGroup *groups = NULL;
    size_t *site_groups = NULL;
    char err[IBMI_ERR_MAX];
    int first;

    if (argc != 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        fprintf(argc == 2 ? stdout : stderr, "usage: %s OBJECT.obj\n", argv[0]);
        if (argc == 2 && fflush(stdout) != 0) {
            fprintf(stderr, "ibmi-callsites: stdout write failed\n"); return 1;
        }
        return argc == 2 ? 0 : 2;
    }
    if (read_file(argv[1], &data, &size) != 0) return 1;
    if (ibmi_obj_parse(data, size, &obj, err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmi-callsites: %s\n", err); free(data); return 1;
    }
    groups = calloc(obj.npbv_imports + obj.n_import_call_sites + 1, sizeof(*groups));
    site_groups = malloc((obj.n_import_call_sites ? obj.n_import_call_sites : 1) * sizeof(*site_groups));
    if (!groups || !site_groups) {
        fprintf(stderr, "ibmi-callsites: out of memory\n");
        free(groups); free(site_groups); ibmi_obj_free(&obj); free(data); return 1;
    }
    for (i = 0; i < obj.npbv_imports; i++) {
        const IbmiPbvImport *p = &obj.pbv_imports[i];
        ImportGroup *g;
        if (strcmp(p->kind, "procedure") != 0 && strcmp(p->kind, "data") != 0) continue;
        g = &groups[ngroups++];
        g->pbv = p; g->name = p->name; g->kind = p->kind;
        g->binding_index = -1; g->binding_ordinal = -1;
        resolve_binding_metadata(&obj, g);
    }
    for (i = 0; i < obj.n_import_call_sites; i++) {
        size_t group = choose_group(groups, ngroups,
                                    obj.import_call_sites[i].name,
                                    obj.import_call_sites[i].ordinal);
        if (group == SIZE_MAX) {
            group = add_unknown_group(groups, &ngroups, obj.import_call_sites[i].name);
            unresolved++;
        } else if (!groups[group].name) {
            groups[group].name = obj.import_call_sites[i].name;
            resolve_binding_metadata(&obj, &groups[group]);
        }
        site_groups[i] = group;
    }
    for (i = 0; i < obj.nprocedures; i++) {
        const IbmiProcedure *p = &obj.procedures[i];
        for (j = 0; j + 4 <= p->code.len; j += 4) {
            uint64_t target;
            if (boundary_kind(be32(p->code.p + j), &target)) nboundary++;
        }
    }

    printf("{\"schema_version\":1,\"not_covered\":[\"runtime reachability\",\"import implementations and argument/result effects\"],\"object\":");
    json_string(basename_of(argv[1]));
    printf(",\"procedure_imports\":["); first = 1;
    for (i = 0; i < ngroups; i++) if (strcmp(groups[i].kind, "procedure") == 0) {
        if (!first) putchar(',');
        first = 0;
        emit_group(&obj, &groups[i], i, site_groups);
    }
    printf("],\"data_imports\":["); first = 1;
    for (i = 0; i < ngroups; i++) if (strcmp(groups[i].kind, "data") == 0) {
        if (!first) putchar(',');
        first = 0;
        emit_group(&obj, &groups[i], i, site_groups);
    }
    printf("],\"unresolved_imports\":["); first = 1;
    for (i = 0; i < ngroups; i++) if (strcmp(groups[i].kind, "unknown") == 0) {
        if (!first) putchar(',');
        first = 0;
        emit_group(&obj, &groups[i], i, site_groups);
    }
    printf("],\"other_boundaries\":["); first = 1;
    for (i = 0; i < obj.nprocedures; i++) {
        const IbmiProcedure *proc = &obj.procedures[i];
        for (j = 0; j + 4 <= proc->code.len; j += 4) {
            uint32_t word = be32(proc->code.p + j);
            uint64_t target;
            const char *kind = boundary_kind(word, &target);
            if (!kind) continue;
            if (!first) putchar(',');
            first = 0;
            printf("{\"object_offset\":%" PRId64 ",\"procedure\":", proc->code_file_offset + (int64_t)j);
            if (proc->name) json_text(proc->name); else printf("null");
            printf(",\"instruction_word\":\"0x%08" PRIX32 "\",\"boundary_kind\":", word);
            json_string(kind);
            if (strcmp(kind, "scv-selector") == 0) printf(",\"selector_word\":\"0x%08" PRIX32 "\"", word);
            else printf(",\"target\":\"0x%016" PRIX64 "\"", target);
            putchar('}');
        }
    }
    printf("],\"summary\":{\"import_call_sites\":%zu,\"unresolved_import_call_sites\":%zu,\"other_boundaries\":%zu}}\n",
           obj.n_import_call_sites, unresolved, nboundary);
    free(groups); free(site_groups); ibmi_obj_free(&obj); free(data);
    if (fflush(stdout) != 0) { fprintf(stderr, "ibmi-callsites: stdout write failed\n"); return 1; }
    return 0;
}
