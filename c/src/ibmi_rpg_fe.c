/* RPGLE + SQLRPGLE Frontend (Free-format & Fixed-format -> Typed IBM i Mid-IR).
 *
 * Pure C11, stateless, zero PowerPC-AS dependencies, fail-closed diagnostics.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_ir.h"

#include "ibmi_dsp.h"
#include "ibmi_lib.h"
#include "ibmi_savf_dspf.h"
#include "ibmi_splf.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* =========================================================================
 * Section 1: Local Utilities & Growable String Buffer
 * ========================================================================= */

static int fe_eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return 0;
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int fe_starts_ci(const char *s, const char *prefix)
{
    while (*prefix != '\0') {
        if (*s == '\0' || toupper((unsigned char)*s) != toupper((unsigned char)*prefix)) {
            return 0;
        }
        s++;
        prefix++;
    }
    return 1;
}

static int fe_is_id_start(char c)
{
    unsigned char uc = (unsigned char)c;
    return isalpha(uc) || uc == '_' || uc == '@' || uc == '#' || uc == '$' || uc >= 0x80u;
}

static int fe_is_id_char(char c)
{
    unsigned char uc = (unsigned char)c;
    return isalnum(uc) || uc == '_' || uc == '@' || uc == '#' || uc == '$' || uc >= 0x80u;
}

static void fe_copy_str(char *dst, size_t cap, const char *src)
{
    size_t len;
    if (dst == NULL || cap == 0u) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= cap) len = cap - 1u;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void fe_copy_upper(char *dst, size_t cap, const char *src)
{
    size_t i = 0u;
    if (dst == NULL || cap == 0u) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && i + 1u < cap) {
        dst[i] = (char)toupper((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static void fe_trim_inplace(char *s)
{
    size_t len, start = 0u;
    if (s == NULL) return;
    len = strlen(s);
    while (start < len && (isspace((unsigned char)s[start]) || (unsigned char)s[start] == 0x1Au)) start++;
    while (len > start && (isspace((unsigned char)s[len - 1u]) || (unsigned char)s[len - 1u] == 0x1Au)) len--;
    if (start > 0u && len > start) {
        memmove(s, s + start, len - start);
    }
    s[len - start] = '\0';
}

static void fe_skip_ws(const char **p)
{
    while (**p != '\0' && isspace((unsigned char)**p)) (*p)++;
}

static int fe_read_word(const char **p, char *out, size_t cap)
{
    size_t l = 0u;
    fe_skip_ws(p);
    while (**p != '\0' && (fe_is_id_char(**p) || **p == '-' || **p == '*')) {
        if (l + 1u < cap) {
            out[l++] = (char)toupper((unsigned char)**p);
        }
        (*p)++;
    }
    out[l] = '\0';
    return l > 0u ? 0 : -1;
}

static int fe_read_ident(const char **p, char *out, size_t cap)
{
    size_t l = 0u;
    fe_skip_ws(p);
    if (!fe_is_id_start(**p)) {
        if (cap > 0u) out[0] = '\0';
        return -1;
    }
    while (**p != '\0' && fe_is_id_char(**p)) {
        if (l + 1u < cap) {
            out[l++] = (char)toupper((unsigned char)**p);
        }
        (*p)++;
    }
    out[l] = '\0';
    return 0;
}

static int fe_read_quoted(const char **p, char *out, size_t cap)
{
    size_t l = 0u;
    fe_skip_ws(p);
    if (**p != '\'') return -1;
    (*p)++;
    while (**p != '\0') {
        if (**p == '\'') {
            if ((*p)[1] == '\'') {
                if (l + 1u < cap) out[l++] = '\'';
                (*p) += 2;
                continue;
            }
            (*p)++;
            out[l] = '\0';
            return 0;
        }
        if (l + 1u < cap) out[l++] = **p;
        (*p)++;
    }
    return -1;
}

/* Extract balanced (...) text starting at '(' into out (without outer parens). */
static int fe_read_paren(const char **p, char *out, size_t cap)
{
    int depth = 0;
    int in_q = 0;
    size_t l = 0u;
    fe_skip_ws(p);
    if (**p != '(') return -1;
    (*p)++;
    depth = 1;
    while (**p != '\0' && depth > 0) {
        char c = **p;
        if (c == '\'') {
            if (in_q && (*p)[1] == '\'') {
                if (l + 2u < cap) {
                    out[l++] = '\'';
                    out[l++] = '\'';
                }
                (*p) += 2;
                continue;
            }
            in_q = !in_q;
        } else if (!in_q) {
            if (c == '(') depth++;
            else if (c == ')') {
                depth--;
                if (depth == 0) {
                    (*p)++;
                    out[l] = '\0';
                    fe_trim_inplace(out);
                    return 0;
                }
            }
        }
        if (l + 1u < cap) out[l++] = c;
        (*p)++;
    }
    return -1;
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} FeBuf;

static void fb_init(FeBuf *b)
{
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static void fb_free(FeBuf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static void fb_clear(FeBuf *b)
{
    b->len = 0u;
    if (b->data != NULL) b->data[0] = '\0';
}

static void fb_append_n(FeBuf *b, const char *s, size_t n)
{
    if (b->oom || n == 0u) return;
    if (b->len + n + 1u > b->cap) {
        size_t ncap = b->cap == 0u ? 128u : b->cap * 2u;
        char *nd;
        while (ncap < b->len + n + 1u) ncap *= 2u;
        nd = (char *)realloc(b->data, ncap);
        if (nd == NULL) {
            b->oom = 1;
            return;
        }
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void fb_append_c(FeBuf *b, char c)
{
    fb_append_n(b, &c, 1u);
}

static void fb_append(FeBuf *b, const char *s)
{
    if (s != NULL) fb_append_n(b, s, strlen(s));
}

/* =========================================================================
 * Section 2: Preprocessor (/copy, /include, Free + Fixed Format Splitter)
 * ========================================================================= */

typedef struct {
    const char *file;
    unsigned line;
    char *text;
    int is_fixed;
} FeRawStmt;

typedef struct {
    FeRawStmt *items;
    size_t count;
    size_t cap;
} FeStmtVec;

static int fe_vec_push(FeStmtVec *v, const char *file, unsigned line,
                       const char *text, int is_fixed)
{
    char *dup;
    if (v->count >= v->cap) {
        size_t ncap = v->cap == 0u ? 64u : v->cap * 2u;
        FeRawStmt *ni = (FeRawStmt *)realloc(v->items, ncap * sizeof(*ni));
        if (ni == NULL) return -1;
        v->items = ni;
        v->cap = ncap;
    }
    dup = strdup(text);
    if (dup == NULL) return -1;
    v->items[v->count].file = file;
    v->items[v->count].line = line;
    v->items[v->count].text = dup;
    v->items[v->count].is_fixed = is_fixed;
    v->count++;
    return 0;
}

static void fe_vec_free(FeStmtVec *v)
{
    size_t i;
    for (i = 0u; i < v->count; i++) {
        free(v->items[i].text);
    }
    free(v->items);
    v->items = NULL;
    v->count = 0u;
    v->cap = 0u;
}

static int fe_read_file_text(const char *path, char **out_text)
{
    FILE *fp = fopen(path, "rb");
    long sz;
    char *buf;
    size_t n;
    if (fp == NULL) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    sz = ftell(fp);
    if (sz < 0 || sz > 16 * 1024 * 1024) { fclose(fp); return -1; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    buf = (char *)malloc((size_t)sz + 1u);
    if (buf == NULL) { fclose(fp); return -1; }
    n = fread(buf, 1u, (size_t)sz, fp);
    fclose(fp);
    buf[n] = '\0';
    *out_text = buf;
    return 0;
}

static int fe_file_readable(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) return 0;
    fclose(fp);
    return 1;
}

static void fe_dirname(const char *path, char *out, size_t cap)
{
    const char *sl;
    size_t len;
    if (path == NULL) {
        fe_copy_str(out, cap, ".");
        return;
    }
    sl = strrchr(path, '/');
    if (sl == NULL) {
        fe_copy_str(out, cap, ".");
        return;
    }
    len = (size_t)(sl - path);
    if (len == 0u) {
        fe_copy_str(out, cap, "/");
        return;
    }
    if (len >= cap) len = cap - 1u;
    memcpy(out, path, len);
    out[len] = '\0';
}

static int fe_find_entry_ci(const char *dir_path, const char *target,
                            char *out_name, size_t cap)
{
    DIR *d;
    struct dirent *ent;
    if (dir_path == NULL || dir_path[0] == '\0' || target == NULL || target[0] == '\0') {
        return -1;
    }
    d = opendir(dir_path);
    if (d == NULL) return -1;
    while ((ent = readdir(d)) != NULL) {
        if (fe_eq_ci(ent->d_name, target)) {
            fe_copy_str(out_name, cap, ent->d_name);
            closedir(d);
            return 0;
        }
    }
    closedir(d);
    return -1;
}

static int fe_resolve_rel_ci(const char *base_dir, const char *rel_path,
                             char *out_path, size_t cap)
{
    char cur[PATH_MAX];
    const char *p = rel_path;
    if (base_dir == NULL || base_dir[0] == '\0' || rel_path == NULL || rel_path[0] == '\0') {
        return -1;
    }
    fe_copy_str(cur, sizeof(cur), base_dir);
    while (*p != '\0') {
        char seg[256], matched[256], next[PATH_MAX];
        size_t sl = 0u;
        while (*p == '/') p++;
        if (*p == '\0') break;
        while (*p != '\0' && *p != '/' && sl + 1u < sizeof(seg)) {
            seg[sl++] = *p++;
        }
        seg[sl] = '\0';
        if (strcmp(seg, ".") == 0) continue;
        if (strcmp(seg, "..") == 0) {
            if (snprintf(next, sizeof(next), "%s/..", cur) >= (int)sizeof(next)) return -1;
            fe_copy_str(cur, sizeof(cur), next);
            continue;
        }
        if (fe_find_entry_ci(cur, seg, matched, sizeof(matched)) != 0) {
            return -1;
        }
        if (snprintf(next, sizeof(next), "%s/%s", cur, matched) >= (int)sizeof(next)) return -1;
        fe_copy_str(cur, sizeof(cur), next);
    }
    if (!fe_file_readable(cur)) return -1;
    fe_copy_str(out_path, cap, cur);
    return 0;
}

static int fe_find_file_ci(const char *dir_path, const char *stem,
                           const char *const *exts, size_t n_exts,
                           char *out_path, size_t cap)
{
    DIR *d;
    struct dirent *ent;
    size_t ei;
    char want[320];
    if (dir_path == NULL || dir_path[0] == '\0' || stem == NULL || stem[0] == '\0') {
        return -1;
    }
    /* Fast exact check first */
    for (ei = 0u; ei < n_exts; ei++) {
        if (snprintf(want, sizeof(want), "%s%s", stem, exts[ei]) < (int)sizeof(want)) {
            char cand[PATH_MAX];
            if (snprintf(cand, sizeof(cand), "%s/%s", dir_path, want) < (int)sizeof(cand)
                    && fe_file_readable(cand)) {
                fe_copy_str(out_path, cap, cand);
                return 0;
            }
        }
    }
    /* Case-insensitive directory scan (exact first, then Bob/TOBI '<stem>-<desc><ext>') */
    d = opendir(dir_path);
    if (d == NULL) return -1;
    for (ei = 0u; ei < n_exts; ei++) {
        if (snprintf(want, sizeof(want), "%s%s", stem, exts[ei]) >= (int)sizeof(want)) continue;
        rewinddir(d);
        while ((ent = readdir(d)) != NULL) {
            if (fe_eq_ci(ent->d_name, want)) {
                char cand[PATH_MAX];
                if (snprintf(cand, sizeof(cand), "%s/%s", dir_path, ent->d_name) < (int)sizeof(cand)
                        && fe_file_readable(cand)) {
                    fe_copy_str(out_path, cap, cand);
                    closedir(d);
                    return 0;
                }
            }
        }
    }
    {
        size_t slen = strlen(stem);
        for (ei = 0u; ei < n_exts; ei++) {
            size_t elen = strlen(exts[ei]);
            if (elen == 0u) continue;
            rewinddir(d);
            while ((ent = readdir(d)) != NULL) {
                size_t nl = strlen(ent->d_name);
                if (nl > slen + 1u + elen
                        && fe_starts_ci(ent->d_name, stem)
                        && ent->d_name[slen] == '-'
                        && fe_eq_ci(ent->d_name + nl - elen, exts[ei])) {
                    char cand[PATH_MAX];
                    if (snprintf(cand, sizeof(cand), "%s/%s", dir_path, ent->d_name) < (int)sizeof(cand)
                            && fe_file_readable(cand)) {
                        fe_copy_str(out_path, cap, cand);
                        closedir(d);
                        return 0;
                    }
                }
            }
        }
    }
    closedir(d);
    return -1;
}

static int fe_path_within_root(const char *root, const char *cand)
{
    char real_root[PATH_MAX];
    char real_cand[PATH_MAX];
    size_t rlen;
    if (root == NULL || root[0] == '\0' || cand == NULL || cand[0] == '\0') {
        return 0;
    }
    if (realpath(root, real_root) == NULL || realpath(cand, real_cand) == NULL) {
        return 0;
    }
    rlen = strlen(real_root);
    if (strcmp(real_cand, real_root) == 0) return 1;
    if (rlen == 1u && real_root[0] == '/') return real_cand[0] == '/';
    return strncmp(real_cand, real_root, rlen) == 0 && real_cand[rlen] == '/';
}

static int fe_resolve_copybook(const char *cur_file, const char *src_root,
                               const char *spec, int confine_paths,
                               char *out_path, size_t cap)
{
    char clean[512];
    char dir[PATH_MAX];
    char parent_dir[PATH_MAX];
    const char *bases[4];
    size_t nb = 0u, bi, si;
    static const char *const exts[] = {
        "", ".rpgleinc", ".rpgle", ".sqlrpgle", ".txt", ".include.rpgle", ".inc", ".cpy"
    };
    static const char *const std_dirs[] = {
        "qprotosrc", "qcpysrc", "qrpgleref", "qinclude", "qrpglesrc", "include", "copy"
    };
    char *comma;

    fe_copy_str(clean, sizeof(clean), spec);
    fe_trim_inplace(clean);
    if ((clean[0] == '\'' || clean[0] == '"') && strlen(clean) >= 2u) {
        size_t l = strlen(clean);
        if (clean[l - 1u] == clean[0]) {
            memmove(clean, clean + 1, l - 2u);
            clean[l - 2u] = '\0';
        }
    }
    if (clean[0] == '\0') return -1;

    if (confine_paths && (src_root == NULL || src_root[0] == '\0')) {
        return -1;
    }
    /* Absolute path */
    if (clean[0] == '/' && fe_file_readable(clean)) {
        if (confine_paths && !fe_path_within_root(src_root, clean)) {
            return -1;
        }
        fe_copy_str(out_path, cap, clean);
        return 0;
    }

    fe_dirname(cur_file, dir, sizeof(dir));
    fe_dirname(dir, parent_dir, sizeof(parent_dir));
    if (confine_paths) {
        if (fe_path_within_root(src_root, dir)) bases[nb++] = dir;
        bases[nb++] = src_root;
        if (parent_dir[0] != '\0' && strcmp(parent_dir, dir) != 0
                && fe_path_within_root(src_root, parent_dir)) {
            bases[nb++] = parent_dir;
        }
    } else {
        bases[nb++] = dir;
        if (src_root != NULL && src_root[0] != '\0') bases[nb++] = src_root;
        if (parent_dir[0] != '\0' && strcmp(parent_dir, dir) != 0) bases[nb++] = parent_dir;
        bases[nb++] = ".";
    }

    /* Handle IBM i FILE,MEMBER or LIB/FILE,MEMBER syntax (case-insensitive on Linux) */
    comma = strchr(clean, ',');
    if (comma != NULL) {
        char mbr[128], pf[256];
        char *slash;
        size_t plen = (size_t)(comma - clean);
        if (plen >= sizeof(pf)) plen = sizeof(pf) - 1u;
        memcpy(pf, clean, plen);
        pf[plen] = '\0';
        fe_trim_inplace(pf);
        fe_copy_str(mbr, sizeof(mbr), comma + 1);
        fe_trim_inplace(mbr);
        slash = strchr(pf, '/');
        for (bi = 0u; bi < nb; bi++) {
            char matched_dir[256], matched_sub[256], sub[PATH_MAX];
            const char *pf_try = pf;
            if (slash != NULL && slash != pf && slash[1] != '\0') {
                char lib_part[128];
                size_t ll = (size_t)(slash - pf);
                if (ll >= sizeof(lib_part)) ll = sizeof(lib_part) - 1u;
                memcpy(lib_part, pf, ll);
                lib_part[ll] = '\0';
                fe_trim_inplace(lib_part);
                /* 1. Try <base>/<LIB>/<FILE>/<MBR>.* */
                if (fe_find_entry_ci(bases[bi], lib_part, matched_dir, sizeof(matched_dir)) == 0
                        && snprintf(sub, sizeof(sub), "%s/%s", bases[bi], matched_dir) < (int)sizeof(sub)
                        && fe_find_entry_ci(sub, slash + 1, matched_sub, sizeof(matched_sub)) == 0) {
                    char sub2[PATH_MAX];
                    if (snprintf(sub2, sizeof(sub2), "%s/%s", sub, matched_sub) < (int)sizeof(sub2)
                            && fe_find_file_ci(sub2, mbr, exts, sizeof(exts) / sizeof(exts[0]),
                                               out_path, cap) == 0
                            && (!confine_paths || fe_path_within_root(src_root, out_path))) {
                        return 0;
                    }
                }
                /* 2. Strip LIB/ prefix: try <base>/<FILE>/<MBR>.* */
                if (fe_find_entry_ci(bases[bi], slash + 1, matched_dir, sizeof(matched_dir)) == 0
                        && snprintf(sub, sizeof(sub), "%s/%s", bases[bi], matched_dir) < (int)sizeof(sub)
                        && fe_find_file_ci(sub, mbr, exts, sizeof(exts) / sizeof(exts[0]),
                                           out_path, cap) == 0
                        && (!confine_paths || fe_path_within_root(src_root, out_path))) {
                    return 0;
                }
            } else {
                if (fe_find_entry_ci(bases[bi], pf_try, matched_dir, sizeof(matched_dir)) == 0
                        && snprintf(sub, sizeof(sub), "%s/%s", bases[bi], matched_dir) < (int)sizeof(sub)
                        && fe_find_file_ci(sub, mbr, exts, sizeof(exts) / sizeof(exts[0]),
                                           out_path, cap) == 0
                        && (!confine_paths || fe_path_within_root(src_root, out_path))) {
                    return 0;
                }
            }
            if (fe_find_file_ci(bases[bi], mbr, exts, sizeof(exts) / sizeof(exts[0]),
                                out_path, cap) == 0
                    && (!confine_paths || fe_path_within_root(src_root, out_path))) {
                return 0;
            }
        }
        return -1;
    }

    /* Relative path containing '/' (e.g. 'qrpgleref/empdet.rpgleinc' or 'qprotosrc/country') */
    if (strchr(clean, '/') != NULL) {
        size_t ei;
        for (bi = 0u; bi < nb; bi++) {
            for (ei = 0u; ei < sizeof(exts) / sizeof(exts[0]); ei++) {
                char rel_try[600];
                if (snprintf(rel_try, sizeof(rel_try), "%s%s", clean, exts[ei]) >= (int)sizeof(rel_try)) {
                    continue;
                }
                if (fe_resolve_rel_ci(bases[bi], rel_try, out_path, cap) == 0) {
                    if (confine_paths && !fe_path_within_root(src_root, out_path)) {
                        continue;
                    }
                    return 0;
                }
            }
        }
        return -1;
    }

    /* Bare member name (e.g. /copy article): check bases[] then standard IBM i copy subdirs */
    for (bi = 0u; bi < nb; bi++) {
        if (fe_find_file_ci(bases[bi], clean, exts, sizeof(exts) / sizeof(exts[0]),
                            out_path, cap) == 0
                && (!confine_paths || fe_path_within_root(src_root, out_path))) {
            return 0;
        }
    }
    for (bi = 0u; bi < nb; bi++) {
        for (si = 0u; si < sizeof(std_dirs) / sizeof(std_dirs[0]); si++) {
            char matched_dir[256], sub[PATH_MAX];
            if (fe_find_entry_ci(bases[bi], std_dirs[si], matched_dir, sizeof(matched_dir)) == 0
                    && snprintf(sub, sizeof(sub), "%s/%s", bases[bi], matched_dir) < (int)sizeof(sub)
                    && fe_find_file_ci(sub, clean, exts, sizeof(exts) / sizeof(exts[0]),
                                       out_path, cap) == 0
                    && (!confine_paths || fe_path_within_root(src_root, out_path))) {
                return 0;
            }
        }
    }
    return -1;
}

static int fe_is_fixed_spec_line(const char *line, size_t len)
{
    size_t i;
    char spec;
    if (len < 7u) return 0;
    /* Allow spaces/digits in cols 1-5, plus SEU block tags like B001 / E001 (letter + digits) */
    if (line[0] != ' ' && !isdigit((unsigned char)line[0])) {
        if (!isalpha((unsigned char)line[0]) || !isdigit((unsigned char)line[1])) {
            return 0;
        }
    }
    for (i = 1u; i < 5u; i++) {
        if (line[i] != ' ' && !isdigit((unsigned char)line[i])) return 0;
    }
    spec = (char)toupper((unsigned char)line[5]);
    if (spec != 'H' && spec != 'F' && spec != 'D' && spec != 'I'
            && spec != 'C' && spec != 'O' && spec != 'P') {
        return 0;
    }
    /* Col 7 is '*', '/', '+', space, or C-spec control-level/AN/OR/SR in cols 7-8 */
    if (spec == 'C' && (line[6] == '/' || line[6] == '+' || line[6] == '*' || line[6] == ' ')) {
        return 1;
    }
    if (spec == 'C' && len >= 8u
            && (fe_starts_ci(line + 6, "AN") || fe_starts_ci(line + 6, "OR")
                || fe_starts_ci(line + 6, "SR") || fe_starts_ci(line + 6, "LR")
                || ((line[6] == 'L' || line[6] == 'l') && isdigit((unsigned char)line[7])))) {
        return 1;
    }
    if (line[6] == '*') return 1;
    /* Disambiguate free-format keywords like "dcl-s", "for ", "if ", "dow ", "ctl-opt"
     * which start at col 6 if someone indents 5 spaces: */
    if (fe_starts_ci(line + 5, "DCL-") || fe_starts_ci(line + 5, "FOR ")
            || fe_starts_ci(line + 5, "IF ") || fe_starts_ci(line + 5, "IF(")
            || fe_starts_ci(line + 5, "DOW ") || fe_starts_ci(line + 5, "DOU ")
            || fe_starts_ci(line + 5, "DSPLY ") || fe_starts_ci(line + 5, "DELETE ")
            || fe_starts_ci(line + 5, "CHAIN ") || fe_starts_ci(line + 5, "CLOSE ")
            || fe_starts_ci(line + 5, "CLEAR ") || fe_starts_ci(line + 5, "CALLP")
            || fe_starts_ci(line + 5, "CTL-OPT") || fe_starts_ci(line + 5, "OPEN ")
            || fe_starts_ci(line + 5, "OTHER") || fe_starts_ci(line + 5, "OUT ")
            || fe_starts_ci(line + 5, "IN ") || fe_starts_ci(line + 5, "ITER")
            || fe_starts_ci(line + 5, "ON-ERROR")) {
        return 0;
    }
    if (line[6] == ' ') return 1;
    /* Fixed H-specs allow keywords directly in col 7 (e.g. HNOMAIN, HDFTACTGRP(*NO), H/COPY) */
    if (spec == 'H' && len >= 7u && (isalpha((unsigned char)line[6]) || line[6] == '/')) {
        return 1;
    }
    /* Fixed O-specs / I-specs (program-described output/input) */
    if ((spec == 'O' || spec == 'I') && len >= 7u && isalpha((unsigned char)line[6])) {
        return 1;
    }
    /* Fixed F/D/P specs have object names right at col 7 (index 6) and
     * fixed column layout (e.g. D-spec has S/C/DS/PR/PI at cols 24-25 or F-spec has DISK/WORKSTN) */
    if (spec == 'F' && len >= 36u && (fe_starts_ci(line + 35, "DISK") || fe_starts_ci(line + 35, "WORKSTN") || fe_starts_ci(line + 35, "PRINTER"))) {
        return 1;
    }
    if (spec == 'D' && len >= 25u && (line[23] == 'S' || line[23] == 's'
            || line[23] == 'C' || line[23] == 'c'
            || (toupper((unsigned char)line[23]) == 'D' && toupper((unsigned char)line[24]) == 'S')
            || (toupper((unsigned char)line[23]) == 'P' && (toupper((unsigned char)line[24]) == 'R' || toupper((unsigned char)line[24]) == 'I')))) {
        return 1;
    }
    /* Fixed D-spec subfield / PR / PI parameter with name starting right at col 7 (cols 7-21)
     * and blank declaration type in cols 24-25 (e.g. "     DFIELD1          10A"). */
    if (spec == 'D' && (fe_is_id_start(line[6]) || line[6] == '*')) {
        size_t j, end_name = len < 21u ? len : 21u;
        int in_q = 0, has_semi = 0, ok_name = 1, seen_sp = 0;
        for (j = 6u; j < len; j++) {
            if (line[j] == '\'') in_q = !in_q;
            else if (!in_q && line[j] == ';') { has_semi = 1; break; }
        }
        if (!has_semi && (len <= 23u || (line[23] == ' ' && (len <= 24u || line[24] == ' ')))) {
            for (j = 6u; j < end_name; j++) {
                if (line[j] == ' ') {
                    seen_sp = 1;
                } else if (seen_sp) {
                    /* Second token inside cols 7-21 (e.g. "dcl x") is not a single D-spec name */
                    ok_name = 0;
                    break;
                } else if (!fe_is_id_char(line[j]) && !(j == 6u && line[j] == '*')) {
                    ok_name = 0;
                    break;
                }
            }
            if (ok_name) return 1;
        }
    }
    /* Fixed D-spec long-name continuation ending with "..." (e.g. DGetArtRefSalPrice...) */
    if (spec == 'D') {
        size_t tr = len;
        while (tr > 6u && isspace((unsigned char)line[tr - 1u])) tr--;
        if (tr >= 10u && line[tr - 1u] == '.' && line[tr - 2u] == '.' && line[tr - 3u] == '.') {
            return 1;
        }
    }
    if (spec == 'P' && len >= 24u && (toupper((unsigned char)line[23]) == 'B' || toupper((unsigned char)line[23]) == 'E')) {
        return 1;
    }
    return 0;
}

typedef struct {
    char defines[64][64];
    size_t n_defines;
    uint8_t cond_active[32];    /* 1 if current branch is emitting */
    uint8_t cond_parent[32];    /* 1 if enclosing scope was active */
    uint8_t cond_seen_true[32]; /* 1 if any branch at this level matched */
    size_t cond_depth;
    int confine_paths;
} FePreprocCtx;

static int fe_pp_is_active(const FePreprocCtx *pp)
{
    if (pp == NULL || pp->cond_depth == 0u) return 1;
    return pp->cond_active[pp->cond_depth - 1u] != 0u;
}

static int fe_pp_is_defined(const FePreprocCtx *pp, const char *sym)
{
    size_t i;
    if (pp == NULL || sym == NULL || sym[0] == '\0') return 0;
    for (i = 0u; i < pp->n_defines; i++) {
        if (fe_eq_ci(pp->defines[i], sym)) return 1;
    }
    return 0;
}

static void fe_pp_define(FePreprocCtx *pp, const char *sym)
{
    if (pp == NULL || sym == NULL || sym[0] == '\0') return;
    if (fe_pp_is_defined(pp, sym)) return;
    if (pp->n_defines < 64u) {
        fe_copy_upper(pp->defines[pp->n_defines++], sizeof(pp->defines[0]), sym);
    }
}

static void fe_pp_undefine(FePreprocCtx *pp, const char *sym)
{
    size_t i;
    if (pp == NULL || sym == NULL || sym[0] == '\0') return;
    for (i = 0u; i < pp->n_defines; i++) {
        if (fe_eq_ci(pp->defines[i], sym)) {
            if (i + 1u < pp->n_defines) {
                memmove(&pp->defines[i], &pp->defines[i + 1u],
                        (pp->n_defines - i - 1u) * sizeof(pp->defines[0]));
            }
            pp->n_defines--;
            return;
        }
    }
}

static int fe_pp_eval_cond(const FePreprocCtx *pp, const char *expr)
{
    const char *p = expr;
    int negate = 0;
    char kw[32], sym[64];
    fe_skip_ws(&p);
    if (fe_starts_ci(p, "NOT") && (p[3] == '\0' || isspace((unsigned char)p[3]) || p[3] == '(')) {
        negate = 1;
        p += 3;
        fe_skip_ws(&p);
    }
    if (fe_read_word(&p, kw, sizeof(kw)) == 0 && fe_eq_ci(kw, "DEFINED")) {
        fe_skip_ws(&p);
        sym[0] = '\0';
        if (*p == '(') {
            (void)fe_read_paren(&p, sym, sizeof(sym));
            fe_trim_inplace(sym);
        }
        {
            int val = fe_pp_is_defined(pp, sym);
            return negate ? !val : val;
        }
    }
    return negate ? 1 : 0;
}

static int fe_unsupported(IbmiIrModule *m, unsigned line, const char *file,
                          const char *msg)
{
    if (!m->allow_unsupported) {
        return ibmi_ir_add_diag(m, "RNF7499", 30, line, file, "%s", msg);
    }
    (void)ibmi_ir_add_diag(m, "RNF7499", 10, line, file,
                           "%s (allowed via --allow-unsupported)", msg);
    return 0;
}

static int fe_preprocess_source(IbmiIrModule *m, const char *file_path,
                                const char *src_root, const char *src_text,
                                unsigned depth, FePreprocCtx *pp, FeStmtVec *out)
{
    const char *intern_file = ibmi_ir_strdup(m, file_path != NULL ? file_path : "<input>");
    const char *p = src_text;
    unsigned cur_line = 1u;
    int fully_free = 0;
    int in_free = 0;
    int saw_code = 0;
    int in_fixed_sql = 0;
    int str_cont = 0;
    char str_cont_ch = 0;
    int in_block_comment = 0;
    unsigned stmt_line = 0u;
    FeBuf cur;
    FeBuf fixed_sql;

    if (intern_file == NULL) {
        return ibmi_ir_add_diag(m, "RNF0099", 40, 0, file_path, "out of memory");
    }
    if (depth > IBMI_IR_MAX_COPY_DEPTH) {
        return ibmi_ir_add_diag(m, "RNF0273", 30, 1u, intern_file,
                                "/COPY nesting depth exceeded");
    }

    /* Strip UTF-8 BOM if present */
    if ((unsigned char)p[0] == 0xEFu && (unsigned char)p[1] == 0xBBu && (unsigned char)p[2] == 0xBFu) {
        p += 3;
    }

    fb_init(&cur);
    fb_init(&fixed_sql);

    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t raw_len = (nl != NULL) ? (size_t)(nl - p) : strlen(p);
        char bidi_line[2048];
        char norm_line[2048];
        const char *line_p = p;
        char line_trim[2048];
        size_t cp_len;

        if (raw_len > 0u && line_p[raw_len - 1u] == '\r') raw_len--;
        /* Strip UTF-8 directional marks (U+200E LRM / U+200F RLM) outside string literals */
        if (raw_len >= 3u && raw_len < sizeof(bidi_line)) {
            size_t bi = 0u, bo = 0u;
            int in_q = 0, stripped = 0;
            while (bi < raw_len) {
                if (line_p[bi] == '\'') {
                    in_q = !in_q;
                    bidi_line[bo++] = line_p[bi++];
                } else if (!in_q && bi + 2u < raw_len
                           && (unsigned char)line_p[bi] == 0xE2u
                           && (unsigned char)line_p[bi + 1u] == 0x80u
                           && ((unsigned char)line_p[bi + 2u] == 0x8Eu
                               || (unsigned char)line_p[bi + 2u] == 0x8Fu)) {
                    bi += 3u;
                    stripped = 1;
                } else {
                    bidi_line[bo++] = line_p[bi++];
                }
            }
            if (stripped) {
                bidi_line[bo] = '\0';
                line_p = bidi_line;
                raw_len = bo;
            }
        }
        /* Non-**FREE mixed source: normalize columns 1..5 SEU tags / C1 bytes (U+0080..U+009F)
         * and strip columns > 80 on fixed-format lines. */
        if (!fully_free && raw_len >= 6u && line_p[0] != '/' && line_p[0] != '*') {
            size_t bi = 0u, cols = 0u;
            int has_nonspace_1_5 = 0, has_high_1_5 = 0, all_digits_1_5 = 1, bad_tag_ch = 0;
            int col5_space = 0;
            while (bi < raw_len && cols < 5u) {
                unsigned char c0 = (unsigned char)line_p[bi];
                if (c0 != ' ') has_nonspace_1_5 = 1;
                if (c0 >= 0x80u) has_high_1_5 = 1;
                if (!isdigit(c0)) all_digits_1_5 = 0;
                if (c0 == ';' || c0 == '=' || c0 == '(' || c0 == '\'' || c0 == '/') bad_tag_ch = 1;
                col5_space = (c0 == ' ');
                if ((c0 & 0xE0u) == 0xC0u && bi + 1u < raw_len) bi += 2u;
                else if ((c0 & 0xF0u) == 0xE0u && bi + 2u < raw_len) bi += 3u;
                else if ((c0 & 0xF8u) == 0xF0u && bi + 3u < raw_len) bi += 4u;
                else bi += 1u;
                cols++;
            }
            if (cols == 5u && bi < raw_len && !bad_tag_ch) {
                char col6 = line_p[bi];
                char col7 = (bi + 1u < raw_len) ? line_p[bi + 1u] : '\0';
                int is_comment7 = (col7 == '*' && (col6 == ' ' || strchr("HFDICOPhfdicop", col6) != NULL));
                int is_dir7 = (col7 == '/' && (col6 == ' ' || col6 == 'C' || col6 == 'c' || col6 == 'H' || col6 == 'h'));
                int is_spec6 = (strchr("HFDICOPhfdicop", col6) != NULL);
                int tag_ok = !has_nonspace_1_5 || has_high_1_5 || all_digits_1_5
                          || (col5_space && (isupper((unsigned char)col6) || is_comment7 || is_dir7));
                if (tag_ok && (is_comment7 || is_dir7 || is_spec6)) {
                    size_t rem = raw_len - bi;
                    if (5u + rem < sizeof(norm_line)) {
                        memset(norm_line, ' ', 5u);
                        memcpy(norm_line + 5u, line_p + bi, rem);
                        norm_line[5u + rem] = '\0';
                        if (is_comment7 || is_dir7
                                || (!in_free && fe_is_fixed_spec_line(norm_line, 5u + rem))
                                || (in_free && toupper((unsigned char)col6) == 'C'
                                    && fe_is_fixed_spec_line(norm_line, 5u + rem))) {
                            size_t nlen = 5u + rem;
                            /* Strip UTF-8 C1 bytes (U+0080..U+009F) or raw 0x80..0x9F on comments */
                            if (is_comment7) {
                                size_t si = 5u, so = 5u;
                                while (si < nlen) {
                                    unsigned char uc = (unsigned char)norm_line[si];
                                    if (uc == 0xC2u && si + 1u < nlen
                                            && (unsigned char)norm_line[si + 1u] >= 0x80u
                                            && (unsigned char)norm_line[si + 1u] <= 0x9Fu) {
                                        norm_line[so++] = ' ';
                                        si += 2u;
                                    } else if (uc >= 0x80u && uc <= 0x9Fu) {
                                        norm_line[so++] = ' ';
                                        si += 1u;
                                    } else {
                                        norm_line[so++] = norm_line[si++];
                                    }
                                }
                                nlen = so;
                                norm_line[nlen] = '\0';
                            } else if (!in_free && is_spec6 && !is_dir7 && nlen > 80u) {
                                /* Fixed-format RPG IV ignores columns > 80 (change dates / comments) */
                                nlen = 80u;
                                norm_line[nlen] = '\0';
                            }
                            if (has_nonspace_1_5 || nlen != raw_len || line_p != norm_line) {
                                line_p = norm_line;
                                raw_len = nlen;
                            }
                        }
                    }
                }
            }
        }
        cp_len = raw_len < sizeof(line_trim) - 1u ? raw_len : sizeof(line_trim) - 1u;
        memcpy(line_trim, line_p, cp_len);
        line_trim[cp_len] = '\0';
        fe_trim_inplace(line_trim);

        /* **FREE directive on first non-empty line */
        if (!saw_code && fe_eq_ci(line_trim, "**FREE")) {
            fully_free = 1;
            in_free = 1;
            saw_code = 1;
            if (nl == NULL) break;
            p = nl + 1;
            cur_line++;
            continue;
        }

        /* Compile-time data tables (** or ** CTDATA(arr)) at end of source */
        if (cur.len == 0u && raw_len >= 2u && line_p[0] == '*' && line_p[1] == '*'
                && !fe_starts_ci(line_trim, "**FREE")) {
            IbmiIrCtData blocks[16];
            size_t nb = 0u;
            const char *cp = p;
            const char *row_buf[512];
            size_t cur_rows = 0u;
            memset(blocks, 0, sizeof(blocks));
            while (*cp != '\0') {
                const char *cnl = strchr(cp, '\n');
                size_t clen = (cnl != NULL) ? (size_t)(cnl - cp) : strlen(cp);
                if (clen > 0u && cp[clen - 1u] == '\r') clen--;
                if (clen >= 2u && cp[0] == '*' && cp[1] == '*') {
                    if (nb > 0u && cur_rows > 0u) {
                        const char **ls = (const char **)ibmi_ir_alloc(m, cur_rows * sizeof(const char *));
                        if (ls != NULL) {
                            memcpy(ls, row_buf, cur_rows * sizeof(const char *));
                            blocks[nb - 1u].lines = ls;
                            blocks[nb - 1u].n_lines = cur_rows;
                        }
                    }
                    cur_rows = 0u;
                    if (nb < 16u) {
                        char hdr[128];
                        size_t hl = clen < sizeof(hdr) - 1u ? clen : sizeof(hdr) - 1u;
                        const char *hp;
                        memcpy(hdr, cp, hl); hdr[hl] = '\0';
                        memset(&blocks[nb], 0, sizeof(blocks[nb]));
                        hp = hdr + 2;
                        fe_skip_ws(&hp);
                        if (fe_starts_ci(hp, "CTDATA")) {
                            hp += 6;
                            fe_skip_ws(&hp);
                            if (*hp == '(') {
                                char an[IBMI_IR_MAX_NAME];
                                if (fe_read_paren(&hp, an, sizeof(an)) == 0) {
                                    fe_trim_inplace(an);
                                    fe_copy_upper(blocks[nb].arr_name, sizeof(blocks[nb].arr_name), an);
                                }
                            } else if (fe_is_id_start(*hp)) {
                                char an[IBMI_IR_MAX_NAME];
                                if (fe_read_ident(&hp, an, sizeof(an)) == 0) {
                                    fe_copy_upper(blocks[nb].arr_name, sizeof(blocks[nb].arr_name), an);
                                }
                            }
                        }
                        nb++;
                    }
                } else if (nb > 0u && cur_rows < 512u) {
                    row_buf[cur_rows++] = ibmi_ir_strndup(m, cp, clen);
                }
                if (cnl == NULL) break;
                cp = cnl + 1;
            }
            if (nb > 0u && cur_rows > 0u) {
                const char **ls = (const char **)ibmi_ir_alloc(m, cur_rows * sizeof(const char *));
                if (ls != NULL) {
                    memcpy(ls, row_buf, cur_rows * sizeof(const char *));
                    blocks[nb - 1u].lines = ls;
                    blocks[nb - 1u].n_lines = cur_rows;
                }
            }
            if (nb > 0u) {
                IbmiIrCtData *all = (IbmiIrCtData *)ibmi_ir_alloc(
                    m, (m->n_ctdata + nb) * sizeof(IbmiIrCtData));
                if (all != NULL) {
                    if (m->n_ctdata > 0u) {
                        memcpy(all, m->ctdata, m->n_ctdata * sizeof(IbmiIrCtData));
                    }
                    memcpy(all + m->n_ctdata, blocks, nb * sizeof(IbmiIrCtData));
                    m->ctdata = all;
                    m->n_ctdata += nb;
                }
            }
            break;
        }

        /* Conditional compilation directives (/IF, /ELSEIF, /ELSE, /ENDIF, /DEFINE, /UNDEFINE) */
        {
            const char *dir_p = line_trim;
            if (!fully_free && raw_len >= 7u && line_p[6] == '/') {
                dir_p = line_p + 6;
            }
            if (fe_starts_ci(dir_p, "/IF") && (dir_p[3] == '\0' || isspace((unsigned char)dir_p[3]))) {
                int parent_act = fe_pp_is_active(pp);
                int cond = parent_act ? fe_pp_eval_cond(pp, dir_p + 3) : 0;
                if (pp != NULL && pp->cond_depth < 32u) {
                    pp->cond_parent[pp->cond_depth] = (uint8_t)parent_act;
                    pp->cond_active[pp->cond_depth] = (uint8_t)(parent_act && cond);
                    pp->cond_seen_true[pp->cond_depth] = (uint8_t)(parent_act && cond);
                    pp->cond_depth++;
                }
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (fe_starts_ci(dir_p, "/ELSEIF") && (dir_p[7] == '\0' || isspace((unsigned char)dir_p[7]))) {
                if (pp != NULL && pp->cond_depth > 0u) {
                    size_t top = pp->cond_depth - 1u;
                    int can = pp->cond_parent[top] && !pp->cond_seen_true[top];
                    int cond = can ? fe_pp_eval_cond(pp, dir_p + 7) : 0;
                    pp->cond_active[top] = (uint8_t)(can && cond);
                    if (can && cond) pp->cond_seen_true[top] = 1u;
                }
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (fe_starts_ci(dir_p, "/ELSE") && (dir_p[5] == '\0' || isspace((unsigned char)dir_p[5]))) {
                if (pp != NULL && pp->cond_depth > 0u) {
                    size_t top = pp->cond_depth - 1u;
                    int act = pp->cond_parent[top] && !pp->cond_seen_true[top];
                    pp->cond_active[top] = (uint8_t)act;
                    pp->cond_seen_true[top] = 1u;
                }
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (fe_starts_ci(dir_p, "/ENDIF") && (dir_p[6] == '\0' || isspace((unsigned char)dir_p[6]))) {
                if (pp != NULL && pp->cond_depth > 0u) {
                    pp->cond_depth--;
                }
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (!fe_pp_is_active(pp)) {
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (fe_starts_ci(dir_p, "/DEFINE") && isspace((unsigned char)dir_p[7])) {
                char sym[64];
                const char *sp = dir_p + 7;
                if (fe_read_word(&sp, sym, sizeof(sym)) == 0) {
                    fe_pp_define(pp, sym);
                }
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (fe_starts_ci(dir_p, "/UNDEFINE") && isspace((unsigned char)dir_p[9])) {
                char sym[64];
                const char *sp = dir_p + 9;
                if (fe_read_word(&sp, sym, sizeof(sym)) == 0) {
                    fe_pp_undefine(pp, sym);
                }
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
        }

        /* Compiler directives: /free, /end-free, /copy, /include, /title, /eject, /space */
        {
            const char *dir_p = line_trim;
            if (!fully_free && raw_len >= 7u && line_p[6] == '/') {
                dir_p = line_p + 6;
            }
            if (fe_starts_ci(dir_p, "/FREE") && (dir_p[5] == '\0' || isspace((unsigned char)dir_p[5]))) {
                in_free = 1;
                saw_code = 1;
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (fe_starts_ci(dir_p, "/END-FREE") && (dir_p[9] == '\0' || isspace((unsigned char)dir_p[9]))) {
                if (cur.len > 0u) {
                    fe_trim_inplace(cur.data);
                    if (cur.data[0] != '\0') {
                        fb_free(&cur);
                        fb_free(&fixed_sql);
                        return ibmi_ir_add_diag(m, "RNF0312", 30, stmt_line, intern_file,
                                                "Missing ';' before /END-FREE");
                    }
                    fb_clear(&cur);
                }
                in_free = 0;
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if ((fe_starts_ci(dir_p, "/COPY ") || fe_starts_ci(dir_p, "/INCLUDE "))
                    && cur.len == 0u) {
                const char *arg = dir_p + (fe_starts_ci(dir_p, "/COPY ") ? 6 : 9);
                char arg_buf[512], inc_path[PATH_MAX];
                char *inc_text = NULL;
                size_t al = 0u;
                while (arg[al] != '\0' && arg[al] != '\r' && arg[al] != '\n'
                        && al + 1u < sizeof(arg_buf)) {
                    arg_buf[al] = arg[al];
                    al++;
                }
                arg_buf[al] = '\0';
                fe_trim_inplace(arg_buf);
                if (fe_resolve_copybook(intern_file, src_root, arg_buf,
                                        pp != NULL ? pp->confine_paths : 0,
                                        inc_path, sizeof(inc_path)) != 0
                        || strcmp(inc_path, intern_file) == 0
                        || fe_read_file_text(inc_path, &inc_text) != 0) {
                    fb_free(&cur);
                    fb_free(&fixed_sql);
                    return ibmi_ir_add_diag(m, "RNF0273", 30, cur_line, intern_file,
                                            "Copybook '%s' not found", arg_buf);
                }
                if (fe_preprocess_source(m, inc_path, src_root, inc_text,
                                         depth + 1u, pp, out) != 0) {
                    free(inc_text);
                    fb_free(&cur);
                    fb_free(&fixed_sql);
                    return -1;
                }
                free(inc_text);
                saw_code = 1;
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
            if (fe_starts_ci(dir_p, "/TITLE") || fe_starts_ci(dir_p, "/EJECT")
                    || fe_starts_ci(dir_p, "/SPACE") || fe_starts_ci(dir_p, "/EOF")) {
                if (fe_starts_ci(dir_p, "/EOF")) break;
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
        }

        /* Empty or comment-only line (// comment, or fixed-format col-7 '*' comment) */
        if (line_trim[0] == '\0' || (line_trim[0] == '/' && line_trim[1] == '/')
                || (!fully_free && !in_free && raw_len >= 7u && line_p[6] == '*')) {
            if (nl == NULL) break;
            p = nl + 1;
            cur_line++;
            continue;
        }

        /* Fixed-format P-spec (Procedure Begin / End, including PName... long-name continuation) */
        if (!fully_free && !in_free && cur.len == 0u && raw_len >= 10u
                && toupper((unsigned char)line_p[5]) == 'P') {
            int is_p_cont = 0;
            size_t tr = raw_len;
            while (tr > 6u && (isspace((unsigned char)line_p[tr - 1u]) || (unsigned char)line_p[tr - 1u] == 0x1Au)) tr--;
            if (tr >= 10u && line_p[tr - 1u] == '.' && line_p[tr - 2u] == '.' && line_p[tr - 3u] == '.') {
                is_p_cont = 1;
            }
            if (is_p_cont || (raw_len >= 24u && (toupper((unsigned char)line_p[23]) == 'B' || toupper((unsigned char)line_p[23]) == 'E'))) {
                char fixed_line[1024];
                char pname[64], pkws[128], synth[256];
                char b_or_e = '\0';
                pname[0] = '\0';
                pkws[0] = '\0';
                if (is_p_cont) {
                    size_t pn = tr - 3u > 6u ? tr - 3u - 6u : 0u;
                    if (pn >= sizeof(pname)) pn = sizeof(pname) - 1u;
                    memcpy(pname, line_p + 6, pn);
                    pname[pn] = '\0';
                    fe_trim_inplace(pname);
                    if (nl != NULL) {
                        const char *np = nl + 1;
                        const char *nnl = strchr(np, '\n');
                        size_t nlen = (nnl != NULL) ? (size_t)(nnl - np) : strlen(np);
                        if (nlen > 0u && np[nlen - 1u] == '\r') nlen--;
                        if (nlen >= 24u && toupper((unsigned char)np[5]) == 'P'
                                && (toupper((unsigned char)np[23]) == 'B' || toupper((unsigned char)np[23]) == 'E')) {
                            size_t fl = nlen < sizeof(fixed_line) - 1u ? nlen : sizeof(fixed_line) - 1u;
                            memcpy(fixed_line, np, fl);
                            fixed_line[fl] = '\0';
                            b_or_e = (char)toupper((unsigned char)np[23]);
                            if (fl > 43u) {
                                size_t kn = fl - 43u;
                                if (kn >= sizeof(pkws)) kn = sizeof(pkws) - 1u;
                                memcpy(pkws, fixed_line + 43u, kn);
                                pkws[kn] = '\0';
                                fe_trim_inplace(pkws);
                            }
                            nl = nnl;
                            cur_line++;
                        }
                    }
                } else {
                    size_t fl = raw_len < sizeof(fixed_line) - 1u ? raw_len : sizeof(fixed_line) - 1u;
                    size_t s = 6u, e = fl < 21u ? fl : 21u, n = e > s ? e - s : 0u;
                    memcpy(fixed_line, line_p, fl);
                    fixed_line[fl] = '\0';
                    b_or_e = (char)toupper((unsigned char)line_p[23]);
                    if (n >= sizeof(pname)) n = sizeof(pname) - 1u;
                    memcpy(pname, fixed_line + s, n);
                    pname[n] = '\0';
                    fe_trim_inplace(pname);
                    if (fl > 43u) {
                        size_t kn = fl - 43u;
                        if (kn >= sizeof(pkws)) kn = sizeof(pkws) - 1u;
                        memcpy(pkws, fixed_line + 43u, kn);
                        pkws[kn] = '\0';
                        fe_trim_inplace(pkws);
                    }
                }
                if (b_or_e == 'B') {
                    snprintf(synth, sizeof(synth), "DCL-PROC %s %s", pname, pkws);
                } else if (b_or_e == 'E') {
                    fe_copy_str(synth, sizeof(synth), "END-PROC");
                } else {
                    synth[0] = '\0';
                }
                if (synth[0] != '\0') {
                    if (fe_vec_push(out, intern_file, cur_line, synth, 0) != 0) {
                        fb_free(&cur);
                        fb_free(&fixed_sql);
                        return ibmi_ir_add_diag(m, "RNF0099", 40, cur_line, intern_file, "out of memory");
                    }
                    saw_code = 1;
                    if (nl == NULL) break;
                    p = nl + 1;
                    cur_line++;
                    continue;
                }
            }
        }

        /* Fixed-format SQL blocks (C/EXEC SQL ... C+ ... C/END-EXEC) */
        if (!fully_free && !in_free && raw_len >= 7u
                && toupper((unsigned char)line_p[5]) == 'C'
                && (line_p[6] == '/' || line_p[6] == '+')) {
            char body[1024];
            size_t bl = raw_len > 7u ? raw_len - 7u : 0u;
            if (bl >= sizeof(body)) bl = sizeof(body) - 1u;
            memcpy(body, line_p + 7, bl);
            body[bl] = '\0';
            fe_trim_inplace(body);
            if (line_p[6] == '/' && fe_starts_ci(body, "EXEC SQL")) {
                in_fixed_sql = 1;
                stmt_line = cur_line;
                fb_clear(&fixed_sql);
                fb_append(&fixed_sql, body);
            } else if (line_p[6] == '/' && fe_starts_ci(body, "END-EXEC")) {
                if (in_fixed_sql && fixed_sql.data != NULL) {
                    if (fe_vec_push(out, intern_file, stmt_line, fixed_sql.data, 0) != 0) {
                        fb_free(&cur);
                        fb_free(&fixed_sql);
                        return ibmi_ir_add_diag(m, "RNF0099", 40, cur_line, intern_file, "out of memory");
                    }
                }
                in_fixed_sql = 0;
                fb_clear(&fixed_sql);
            } else if (in_fixed_sql && line_p[6] == '+') {
                fb_append_c(&fixed_sql, ' ');
                fb_append(&fixed_sql, body);
            }
            saw_code = 1;
            if (nl == NULL) break;
            p = nl + 1;
            cur_line++;
            continue;
        }

        /* Fixed-format H/F/D/C/P line when not in free mode,
         * OR fixed-format C-spec line mixed inside /free ... /end-free in non-**FREE source. */
        if (!fully_free && cur.len == 0u && !str_cont && !in_block_comment
                && ((!in_free && fe_is_fixed_spec_line(line_p, raw_len))
                    || (in_free && raw_len >= 7u && toupper((unsigned char)line_p[5]) == 'C'
                        && fe_is_fixed_spec_line(line_p, raw_len)
                        && (line_p[6] == '*' || line_p[6] == '/' || line_p[6] == '+'
                            || (raw_len >= 26u && line_p[6] == ' '))))) {
            int accept_fixed = 1;
            if (in_free && line_p[6] != '*' && line_p[6] != '/' && line_p[6] != '+') {
                size_t ci;
                int in_q = 0, has_semi = 0;
                char chk_op[32];
                for (ci = 6u; ci < raw_len; ci++) {
                    if (line_p[ci] == '\'') in_q = !in_q;
                    else if (!in_q && line_p[ci] == ';') { has_semi = 1; break; }
                }
                chk_op[0] = '\0';
                if (!has_semi && raw_len >= 26u) {
                    size_t cs = 25u, ce = raw_len < 35u ? raw_len : 35u, cl = 0u;
                    while (cs < ce && line_p[cs] == ' ') cs++;
                    while (cs < ce && cl + 1u < sizeof(chk_op) && line_p[cs] != ' ') {
                        chk_op[cl++] = line_p[cs++];
                    }
                    chk_op[cl] = '\0';
                }
                if (has_semi || chk_op[0] == '\0') accept_fixed = 0;
            }
            if (accept_fixed) {
                if (line_p[6] != '*') {
                    char fixed_line[1024];
                    size_t fl = raw_len;
                    if (fl > 80u) fl = 80u;
                    if (fl >= sizeof(fixed_line)) fl = sizeof(fixed_line) - 1u;
                    memcpy(fixed_line, line_p, fl);
                    fixed_line[fl] = '\0';
                    if (fe_vec_push(out, intern_file, cur_line, fixed_line, 1) != 0) {
                        fb_free(&cur);
                        fb_free(&fixed_sql);
                        return ibmi_ir_add_diag(m, "RNF0099", 40, cur_line, intern_file, "out of memory");
                    }
                }
                saw_code = 1;
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
        }

        /* Fixed-format O-spec lines (program-described printer/file output) at col 6,
         * including legacy O-specs placed at the bottom of a **free source member. */
        if (cur.len == 0u && !str_cont && raw_len >= 7u
                && line_p[0] == ' ' && line_p[1] == ' ' && line_p[2] == ' '
                && line_p[3] == ' ' && line_p[4] == ' '
                && toupper((unsigned char)line_p[5]) == 'O'
                && (line_p[6] == ' ' || isalpha((unsigned char)line_p[6]))
                && !fe_starts_ci(line_p + 5, "ON-ERROR")
                && !fe_starts_ci(line_p + 5, "OTHER")
                && !fe_starts_ci(line_p + 5, "OPEN ")
                && !fe_starts_ci(line_p + 5, "OUT ")) {
            int has_semi = 0, oq = 0;
            size_t oi;
            for (oi = 6u; oi < raw_len; oi++) {
                if (line_p[oi] == '\'') oq = !oq;
                else if (!oq && line_p[oi] == ';') { has_semi = 1; break; }
            }
            if (!has_semi) {
                if (!m->allow_unsupported) {
                    fb_free(&cur);
                    fb_free(&fixed_sql);
                    return ibmi_ir_add_diag(m, "RNF7499", 30, cur_line, intern_file,
                                            "O-spec program-described output is not implemented "
                                            "(use --allow-unsupported for legacy skip)");
                }
                (void)ibmi_ir_add_diag(m, "RNF7499", 10, cur_line, intern_file,
                                       "O-spec line skipped under --allow-unsupported");
                saw_code = 1;
                if (nl == NULL) break;
                p = nl + 1;
                cur_line++;
                continue;
            }
        }

        saw_code = 1;

        /* Free-format line: strip // comments outside quotes, support '+'/'-' string continuation, and split on ';' */
        {
            size_t i = 0u;
            int in_q = str_cont;
            int next_str_cont = 0;
            char next_str_cont_ch = 0;
            char clean_line[2048];
            size_t clen = 0u;
            if (str_cont && str_cont_ch == '+') {
                while (i < raw_len && (line_p[i] == ' ' || line_p[i] == '\t')) i++;
            }
            for (; i < raw_len; i++) {
                if (in_block_comment) {
                    if (i + 1u < raw_len && line_p[i] == '*' && line_p[i + 1u] == '/') {
                        in_block_comment = 0;
                        i++;
                    }
                    continue;
                }
                if (!in_q && i + 1u < raw_len && line_p[i] == '/' && line_p[i + 1u] == '/') {
                    break;
                }
                if (!in_q && i + 1u < raw_len && line_p[i] == '/' && line_p[i + 1u] == '*') {
                    in_block_comment = 1;
                    i++;
                    continue;
                }
                if (line_p[i] == '\'') {
                    if (in_q && i + 1u < raw_len && line_p[i + 1u] == '\'') {
                        if (clen + 2u < sizeof(clean_line)) {
                            clean_line[clen++] = '\'';
                            clean_line[clen++] = '\'';
                        }
                        i++;
                        continue;
                    }
                    in_q = !in_q;
                }
                if (clen + 1u < sizeof(clean_line)) {
                    clean_line[clen++] = line_p[i];
                }
            }
            clean_line[clen] = '\0';
            if (in_q) {
                size_t tr = clen;
                while (tr > 0u && (clean_line[tr - 1u] == ' ' || clean_line[tr - 1u] == '\t')) tr--;
                if (tr > 0u && (clean_line[tr - 1u] == '+' || clean_line[tr - 1u] == '-')) {
                    next_str_cont = 1;
                    next_str_cont_ch = clean_line[tr - 1u];
                    clen = tr - 1u;
                    clean_line[clen] = '\0';
                } else {
                    fb_free(&cur);
                    fb_free(&fixed_sql);
                    return ibmi_ir_add_diag(m, "RNF0312", 30, cur_line, intern_file,
                                            "Unterminated string literal");
                }
            }
            in_q = str_cont;
            for (i = 0u; i < clen; i++) {
                char c = clean_line[i];
                if (c == '\'') {
                    if (in_q && i + 1u < clen && clean_line[i + 1u] == '\'') {
                        if (cur.len == 0u) stmt_line = cur_line;
                        fb_append_n(&cur, "''", 2u);
                        i++;
                        continue;
                    }
                    in_q = !in_q;
                }
                if (!in_q && c == ';') {
                    if (cur.len > 0u) {
                        fe_trim_inplace(cur.data);
                        if (cur.data[0] != '\0') {
                            if (fe_vec_push(out, intern_file, stmt_line, cur.data, 0) != 0) {
                                fb_free(&cur);
                                fb_free(&fixed_sql);
                                return ibmi_ir_add_diag(m, "RNF0099", 40, stmt_line, intern_file, "out of memory");
                            }
                        }
                        fb_clear(&cur);
                    }
                    continue;
                }
                if (cur.len == 0u && isspace((unsigned char)c)) continue;
                if (cur.len == 0u) stmt_line = cur_line;
                fb_append_c(&cur, c);
            }
            str_cont = next_str_cont;
            str_cont_ch = next_str_cont_ch;
            if (cur.len > 0u && !str_cont) {
                fb_append_c(&cur, ' ');
            }
        }

        if (nl == NULL) break;
        p = nl + 1;
        cur_line++;
    }

    if (in_fixed_sql) {
        fb_free(&cur);
        fb_free(&fixed_sql);
        if (!m->allow_sql) {
            return ibmi_ir_add_diag(m, "RNF5001", 30, stmt_line, intern_file,
                                    "Embedded SQL (EXEC SQL) is not allowed in RPGLE; use CRTSQLRPGI");
        }
        return ibmi_ir_add_diag(m, "SQL0104", 30, stmt_line, intern_file,
                                "Unterminated fixed-format C/EXEC SQL (missing C/END-EXEC)");
    }
    if (cur.len > 0u) {
        fe_trim_inplace(cur.data);
        if (cur.data[0] != '\0') {
            fb_free(&cur);
            fb_free(&fixed_sql);
            return ibmi_ir_add_diag(m, "RNF0312", 30, stmt_line, intern_file,
                                    "Missing semicolon ';' terminating RPGLE statement");
        }
    }
    fb_free(&cur);
    fb_free(&fixed_sql);
    return 0;
}

/* =========================================================================
 * Section 3: Frontend State & *LIBL Schema Introspection
 * ========================================================================= */

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    char fields[16][IBMI_IR_MAX_NAME];
    size_t n_fields;
} FeKlist;

typedef struct {
    char name[IBMI_IR_MAX_NAME];
    char params[16][IBMI_IR_MAX_NAME];
    size_t n_params;
} FePlist;

typedef struct {
    IbmiIrModule *m;
    const IbmiRpgCompileOpts *opts;
    IbmiIrProc *cur_proc; /* NULL -> main procedure */
    FeKlist klists[32];
    size_t n_klists;
    FePlist plists[32];
    size_t n_plists;
} FeParser;

static IbmiIrVar *fe_add_var(FeParser *fp, IbmiIrProc *proc, const IbmiIrVar *tpl)
{
    IbmiIrVar **arr;
    size_t *cnt, *cap;
    if (proc != NULL) {
        arr = &proc->vars;
        cnt = &proc->n_vars;
        cap = &proc->cap_vars;
    } else {
        arr = &fp->m->globals;
        cnt = &fp->m->n_globals;
        cap = &fp->m->cap_globals;
    }
    if (*cnt >= *cap) {
        size_t ncap = (*cap == 0u) ? 32u : (*cap * 2u);
        IbmiIrVar *na = (IbmiIrVar *)realloc(*arr, ncap * sizeof(*na));
        if (na == NULL) return NULL;
        *arr = na;
        *cap = ncap;
    }
    (*arr)[*cnt] = *tpl;
    return &(*arr)[(*cnt)++];
}

static IbmiIrDs *fe_add_ds(FeParser *fp, IbmiIrProc *proc, const IbmiIrDs *tpl)
{
    if (proc != NULL) {
        if (proc->n_structs >= proc->cap_structs) {
            size_t ncap = proc->cap_structs == 0u ? 8u : proc->cap_structs * 2u;
            IbmiIrDs *na = (IbmiIrDs *)realloc(proc->structs, ncap * sizeof(*na));
            if (na == NULL) return NULL;
            proc->structs = na;
            proc->cap_structs = ncap;
        }
        proc->structs[proc->n_structs] = *tpl;
        return &proc->structs[proc->n_structs++];
    }
    if (fp->m->n_structs >= IBMI_IR_MAX_STRUCTS) return NULL;
    fp->m->structs[fp->m->n_structs] = *tpl;
    return &fp->m->structs[fp->m->n_structs++];
}

static IbmiIrSubr *fe_add_subr(FeParser *fp, IbmiIrProc *proc, const char *name, unsigned line)
{
    IbmiIrSubr **arr;
    size_t *cnt, *cap;
    IbmiIrSubr *sr;
    if (proc != NULL && !proc->is_main) {
        arr = &proc->subrs;
        cnt = &proc->n_subrs;
        cap = &proc->cap_subrs;
    } else {
        arr = &fp->m->main_subrs;
        cnt = &fp->m->n_main_subrs;
        cap = &fp->m->cap_main_subrs;
    }
    if (*cnt >= *cap) {
        size_t ncap = (*cap == 0u) ? 8u : (*cap * 2u);
        IbmiIrSubr *na = (IbmiIrSubr *)realloc(*arr, ncap * sizeof(*na));
        if (na == NULL) return NULL;
        *arr = na;
        *cap = ncap;
    }
    sr = &(*arr)[(*cnt)++];
    memset(sr, 0, sizeof(*sr));
    fe_copy_upper(sr->name, sizeof(sr->name), name);
    sr->line = line;
    return sr;
}

static IbmiIrType fe_type_from_store_field(const IbmiStoreField *sf)
{
    IbmiIrType t;
    memset(&t, 0, sizeof(t));
    switch (sf->type) {
    case IBMI_FIELD_BIN:
        t.kind = IBMI_IR_TY_INT;
        if (sf->length <= 2u) t.digits = 5u;
        else if (sf->length <= 4u) t.digits = 10u;
        else t.digits = 20u;
        t.length = t.digits;
        break;
    case IBMI_FIELD_PACKED:
        t.kind = IBMI_IR_TY_PACKED;
        t.digits = sf->digits > 0u ? sf->digits : 9u;
        t.scale = sf->decimals;
        break;
    case IBMI_FIELD_ZONED:
        t.kind = IBMI_IR_TY_ZONED;
        t.digits = sf->digits > 0u ? sf->digits : sf->length;
        t.scale = sf->decimals;
        break;
    case IBMI_FIELD_VARCHAR:
        t.kind = IBMI_IR_TY_VARCHAR;
        t.length = sf->length > 2u ? sf->length - 2u : 1u;
        break;
    case IBMI_FIELD_DATE:
        t.kind = IBMI_IR_TY_DATE;
        t.length = 10u;
        fe_copy_str(t.fmt, sizeof(t.fmt), "*ISO");
        break;
    case IBMI_FIELD_TIME:
        t.kind = IBMI_IR_TY_TIME;
        t.length = 8u;
        fe_copy_str(t.fmt, sizeof(t.fmt), "*ISO");
        break;
    case IBMI_FIELD_TIMESTAMP:
        t.kind = IBMI_IR_TY_TIMESTAMP;
        t.length = 26u;
        break;
    case IBMI_FIELD_CHAR:
    default:
        t.kind = IBMI_IR_TY_CHAR;
        t.length = sf->length > 0u ? sf->length : 1u;
        break;
    }
    return t;
}

static IbmiIrType fe_type_from_dsp_field(const IbmiDspField *df)
{
    IbmiIrType t;
    memset(&t, 0, sizeof(t));
    if (df->buffer_type == 'S' || df->type == 'S' || df->type == 'Y' || df->type == 'P') {
        t.kind = (df->type == 'P') ? IBMI_IR_TY_PACKED : IBMI_IR_TY_ZONED;
        t.digits = df->digits > 0u ? df->digits : (df->buffer_length > 0u ? df->buffer_length : df->length);
        t.scale = df->decimals;
        if (t.digits == 0u) t.digits = 5u;
    } else if (df->type == 'L' || df->buffer_type == 'L') {
        t.kind = IBMI_IR_TY_DATE;
        t.length = 10u;
        fe_copy_str(t.fmt, sizeof(t.fmt), "*ISO");
    } else if (df->type == 'T' || df->buffer_type == 'T') {
        t.kind = IBMI_IR_TY_TIME;
        t.length = 8u;
        fe_copy_str(t.fmt, sizeof(t.fmt), "*ISO");
    } else if (df->type == 'Z' || df->buffer_type == 'Z') {
        t.kind = IBMI_IR_TY_TIMESTAMP;
        t.length = 26u;
    } else {
        t.kind = IBMI_IR_TY_CHAR;
        t.length = df->buffer_length > 0u ? df->buffer_length : (df->length > 0u ? df->length : 1u);
    }
    return t;
}

static IbmiIrType fe_type_from_prtf_field(const IbmiPrtfField *pf)
{
    IbmiIrType t;
    memset(&t, 0, sizeof(t));
    if (pf->data_type == 'P') {
        t.kind = IBMI_IR_TY_PACKED;
        t.digits = pf->width > 0u ? (uint32_t)pf->width : 9u;
        t.scale = pf->decimals;
    } else if (pf->data_type == 'S') {
        t.kind = IBMI_IR_TY_ZONED;
        t.digits = pf->width > 0u ? (uint32_t)pf->width : 9u;
        t.scale = pf->decimals;
    } else if (pf->data_type == 'B') {
        t.kind = IBMI_IR_TY_INT;
        t.digits = pf->width > 0u ? (uint32_t)pf->width : 10u;
        t.length = t.digits;
    } else if (pf->data_type == 'L') {
        t.kind = IBMI_IR_TY_DATE;
        t.length = 10u;
        fe_copy_str(t.fmt, sizeof(t.fmt), "*ISO");
    } else if (pf->data_type == 'T') {
        t.kind = IBMI_IR_TY_TIME;
        t.length = 8u;
        fe_copy_str(t.fmt, sizeof(t.fmt), "*ISO");
    } else if (pf->data_type == 'Z') {
        t.kind = IBMI_IR_TY_TIMESTAMP;
        t.length = 26u;
    } else {
        t.kind = IBMI_IR_TY_CHAR;
        t.length = pf->width > 0u ? (uint32_t)pf->width : 1u;
    }
    return t;
}

static int fe_find_prtf_dds(const IbmiLibList *libl, const char *lib_hint,
                            const char *name, char *path_out, size_t path_cap)
{
    char target[64];
    int explicit_lib;
    size_t i;

    if (libl == NULL || name == NULL || name[0] == '\0') return -1;
    if (snprintf(target, sizeof(target), "%s.prtf.dds", name) >= (int)sizeof(target)) {
        return -1;
    }
    explicit_lib = (lib_hint != NULL && lib_hint[0] != '\0'
                    && !fe_eq_ci(lib_hint, "*LIBL")
                    && !fe_eq_ci(lib_hint, "*CURLIB"));

    for (i = 0u; i < libl->count; i++) {
        const IbmiLibEntry *e = &libl->entries[i];
        DIR *dir;
        struct dirent *ent;
        if (e->kind != IBMI_LIB_DIR) continue;
        if (explicit_lib && !fe_eq_ci(e->name, lib_hint)) continue;
        dir = opendir(e->path);
        if (dir == NULL) continue;
        while ((ent = readdir(dir)) != NULL) {
            if (fe_eq_ci(ent->d_name, target)) {
                int n = snprintf(path_out, path_cap, "%s/%s", e->path, ent->d_name);
                if (n > 0 && (size_t)n < path_cap && fe_file_readable(path_out)) {
                    closedir(dir);
                    return 0;
                }
            }
        }
        closedir(dir);
    }
    return -1;
}

static void fe_register_implicit_file_var(FeParser *fp, const char *name,
                                          const IbmiIrType *t, unsigned line)
{
    IbmiIrVar v;
    IbmiIrVar *ex = NULL;
    size_t gi;
    if (name == NULL || name[0] == '\0') return;
    for (gi = 0u; gi < fp->m->n_globals; gi++) {
        if (fe_eq_ci(fp->m->globals[gi].name, name)) {
            ex = &fp->m->globals[gi];
            break;
        }
    }
    if (ex != NULL) {
        if (ex->is_ds_alias && ex->parent_ds[0] != '\0') {
            size_t di, fi;
            for (di = 0u; di < fp->m->n_structs; di++) {
                IbmiIrDs *ds = &fp->m->structs[di];
                if (!fe_eq_ci(ds->name, ex->parent_ds)) continue;
                for (fi = 0u; fi < ds->n_fields; fi++) {
                    if (fe_eq_ci(ds->fields[fi].name, name) && ds->fields[fi].is_untyped_default) {
                        ds->fields[fi].type = *t;
                        ds->fields[fi].is_untyped_default = 0u;
                        (void)ibmi_ir_compute_ds_layout(fp->m, ds, fp->m->source_file, line);
                        ex->type = *t;
                        ex->is_file_field = 1u;
                        /* Refresh parent DS var length too */
                        for (gi = 0u; gi < fp->m->n_globals; gi++) {
                            if (fe_eq_ci(fp->m->globals[gi].name, ds->name)
                                    && fp->m->globals[gi].type.kind == IBMI_IR_TY_DS) {
                                fp->m->globals[gi].type.length = ds->byte_size;
                            }
                        }
                        break;
                    }
                }
                break;
            }
        }
        return;
    }
    memset(&v, 0, sizeof(v));
    fe_copy_upper(v.name, sizeof(v.name), name);
    v.type = *t;
    v.param_idx = -1;
    v.is_file_field = 1u;
    v.line = line;
    (void)fe_add_var(fp, NULL, &v);
}

static int fe_find_src_dds(FeParser *fp, const char *obj_name,
                           const char *const *exts, size_t n_exts,
                           char *out_path, size_t cap)
{
    char dir[PATH_MAX], parent_dir[PATH_MAX];
    const char *bases[4];
    size_t nb = 0u, bi, si;
    static const char *const dds_dirs[] = { "qddssrc", "dds", "src", "qsqlsrc" };
    if (fp == NULL || obj_name == NULL || obj_name[0] == '\0') return -1;
    if (fp->opts != NULL && fp->opts->src_root != NULL && fp->opts->src_root[0] != '\0') {
        bases[nb++] = fp->opts->src_root;
    }
    fe_dirname(fp->m->source_file, dir, sizeof(dir));
    fe_dirname(dir, parent_dir, sizeof(parent_dir));
    if (parent_dir[0] != '\0' && strcmp(parent_dir, dir) != 0) bases[nb++] = parent_dir;
    bases[nb++] = dir;
    bases[nb++] = ".";
    for (bi = 0u; bi < nb; bi++) {
        for (si = 0u; si < sizeof(dds_dirs) / sizeof(dds_dirs[0]); si++) {
            char matched[256], sub[PATH_MAX];
            if (fe_find_entry_ci(bases[bi], dds_dirs[si], matched, sizeof(matched)) == 0
                    && snprintf(sub, sizeof(sub), "%s/%s", bases[bi], matched) < (int)sizeof(sub)
                    && fe_find_file_ci(sub, obj_name, exts, n_exts, out_path, cap) == 0) {
                return 0;
            }
        }
        if (fe_find_file_ci(bases[bi], obj_name, exts, n_exts, out_path, cap) == 0) {
            return 0;
        }
    }
    /* One-level subdirectory scan under bases[] for sibling folders (e.g. 5250_Subfile/Custmast.table.sql) */
    for (bi = 0u; bi < nb; bi++) {
        DIR *dp = opendir(bases[bi]);
        struct dirent *de;
        if (dp == NULL) continue;
        while ((de = readdir(dp)) != NULL) {
            char sub[PATH_MAX];
            struct stat st;
            if (de->d_name[0] == '.') continue;
            if (snprintf(sub, sizeof(sub), "%s/%s", bases[bi], de->d_name) >= (int)sizeof(sub)) continue;
            if (stat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
                if (fe_find_file_ci(sub, obj_name, exts, n_exts, out_path, cap) == 0) {
                    closedir(dp);
                    return 0;
                }
            }
        }
        closedir(dp);
    }
    return -1;
}

static void fe_introspect_sql_ddl_ds(FeParser *fp, IbmiIrDs *ds, const char *sql_path,
                                     char *rcdfmt_out, size_t rcdfmt_cap);
static void fe_introspect_sql_ddl_in_libl(FeParser *fp, IbmiIrDs *ds,
                                          const char *lookup_name,
                                          char *rcdfmt_out, size_t rcdfmt_cap);

static void fe_apply_file_prefix(const IbmiIrFile *f, const char *orig,
                                 char *out_name, size_t out_cap,
                                 char *out_ext, size_t ext_cap)
{
    char upper[IBMI_IR_MAX_NAME];
    const char *tail;
    fe_copy_upper(upper, sizeof(upper), orig);
    if (out_ext != NULL && ext_cap > 0u) {
        fe_copy_str(out_ext, ext_cap, upper);
    }
    if (f != NULL && f->prefix[0] != '\0') {
        size_t ulen = strlen(upper);
        size_t skip = (size_t)f->prefix_strip;
        tail = (skip < ulen) ? (upper + skip) : "";
        snprintf(out_name, out_cap, "%s%s", f->prefix, tail);
    } else {
        fe_copy_str(out_name, out_cap, upper);
    }
}

static void fe_load_disk_layout_into_file(FeParser *fp, IbmiIrFile *f,
                                          const IbmiStoreLayout *lay)
{
    size_t i, k;
    if (lay == NULL) return;
    f->schema_loaded = 1u;
    f->is_logical = lay->logical ? 1u : 0u;
    f->rec_len = lay->record_length;
    if (lay->physical_file[0] != '\0') {
        fe_copy_upper(f->physical_file, sizeof(f->physical_file), lay->physical_file);
    }
    if (lay->format[0] != '\0') {
        fe_copy_upper(f->record_fmt, sizeof(f->record_fmt), lay->format);
    } else {
        fe_copy_upper(f->record_fmt, sizeof(f->record_fmt), lay->name);
    }
    if (lay->field_count > 0u) {
        f->fields = (IbmiIrFileField *)ibmi_ir_alloc(
            fp->m, lay->field_count * sizeof(IbmiIrFileField));
        if (f->fields != NULL) {
            f->n_fields = lay->field_count;
            for (i = 0u; i < lay->field_count; i++) {
                IbmiIrFileField *ff = &f->fields[i];
                fe_apply_file_prefix(f, lay->fields[i].name,
                                     ff->name, sizeof(ff->name),
                                     ff->ext_name, sizeof(ff->ext_name));
                fe_copy_upper(ff->fmt_name, sizeof(ff->fmt_name), f->record_fmt);
                ff->type = fe_type_from_store_field(&lay->fields[i]);
                ff->byte_offset = lay->fields[i].offset;
                ff->byte_len = lay->fields[i].length;
                for (k = 0u; k < lay->key_count; k++) {
                    if (lay->keys[k].field_index == (uint16_t)i) {
                        ff->is_key = 1u;
                        ff->key_pos = (uint16_t)(k + 1u);
                        break;
                    }
                }
                fe_register_implicit_file_var(fp, ff->name, &ff->type, f->line);
            }
        }
    }
}

static void fe_load_dspf_into_file(FeParser *fp, IbmiIrFile *f, const IbmiDspFile *dspf)
{
    size_t fi, j, total_fields = 0u, idx = 0u;
    if (dspf == NULL) return;
    f->schema_loaded = 1u;
    if (dspf->format_count > 0u) {
        f->formats = (IbmiIrFileFormat *)ibmi_ir_alloc(
            fp->m, dspf->format_count * sizeof(IbmiIrFileFormat));
        if (f->formats != NULL) {
            f->n_formats = dspf->format_count;
            for (fi = 0u; fi < dspf->format_count; fi++) {
                const IbmiDspFormat *dfmt = &dspf->formats[fi];
                fe_copy_upper(f->formats[fi].name, sizeof(f->formats[fi].name), dfmt->name);
                f->formats[fi].is_sfl = dfmt->is_sfl;
                f->formats[fi].is_sflctl = dfmt->is_sflctl;
                fe_copy_upper(f->formats[fi].sfl_name, sizeof(f->formats[fi].sfl_name), dfmt->sfl_name);
                for (j = 0u; j < dfmt->field_count; j++) {
                    if (dfmt->fields[j].entry_kind == IBMI_DSP_ENTRY_FIELD
                            && dfmt->fields[j].name[0] != '\0') {
                        total_fields++;
                    }
                }
            }
        }
    }
    if (total_fields > 0u) {
        f->fields = (IbmiIrFileField *)ibmi_ir_alloc(
            fp->m, total_fields * sizeof(IbmiIrFileField));
        if (f->fields != NULL) {
            f->n_fields = total_fields;
            for (fi = 0u; fi < dspf->format_count; fi++) {
                const IbmiDspFormat *dfmt = &dspf->formats[fi];
                for (j = 0u; j < dfmt->field_count; j++) {
                    const IbmiDspField *df = &dfmt->fields[j];
                    if (df->entry_kind == IBMI_DSP_ENTRY_FIELD && df->name[0] != '\0') {
                        IbmiIrFileField *ff = &f->fields[idx++];
                        fe_copy_upper(ff->name, sizeof(ff->name), df->name);
                        fe_copy_upper(ff->fmt_name, sizeof(ff->fmt_name), dfmt->name);
                        ff->type = fe_type_from_dsp_field(df);
                        ff->dsp_usage = df->usage;
                        fe_register_implicit_file_var(fp, ff->name, &ff->type, f->line);
                    }
                }
            }
        }
    }
}

static void fe_add_ref_unique(const char **refs, char ref_bufs[][PATH_MAX],
                              size_t *n_refs, size_t max_refs, const char *path)
{
    size_t k;
    if (*n_refs >= max_refs || path == NULL || path[0] == '\0') return;
    for (k = 0u; k < *n_refs; k++) {
        if (strcmp(ref_bufs[k], path) == 0) return;
    }
    if (snprintf(ref_bufs[*n_refs], PATH_MAX, "%s", path) < PATH_MAX) {
        refs[*n_refs] = ref_bufs[*n_refs];
        (*n_refs)++;
    }
}

static size_t fe_collect_pf_refs(FeParser *fp, const char *dpath,
                                 const char **refs, char ref_bufs[][PATH_MAX],
                                 size_t max_refs)
{
    size_t n_refs = 0u, bi, si;
    char ddir[PATH_MAX], sdir[PATH_MAX], pdir[PATH_MAX];
    const char *scan_dirs[48];
    size_t n_scan = 0u;
    char matched_bufs[28][PATH_MAX];
    size_t n_mb = 0u;

    if (dpath != NULL && dpath[0] != '\0') {
        fe_dirname(dpath, ddir, sizeof(ddir));
        scan_dirs[n_scan++] = ddir;
    }
    if (fp != NULL && fp->opts != NULL && fp->opts->job != NULL) {
        for (bi = 0u; bi < fp->opts->job->libl.count && n_scan < 48u; bi++) {
            const IbmiLibEntry *e = &fp->opts->job->libl.entries[bi];
            if (e->kind == IBMI_LIB_DIR && e->path[0] != '\0') {
                scan_dirs[n_scan++] = e->path;
            }
        }
    }
    if (fp != NULL) {
        const char *bases[3];
        size_t nb = 0u;
        if (fp->opts != NULL && fp->opts->src_root != NULL && fp->opts->src_root[0] != '\0') {
            bases[nb++] = fp->opts->src_root;
        }
        fe_dirname(fp->m->source_file, sdir, sizeof(sdir));
        fe_dirname(sdir, pdir, sizeof(pdir));
        if (pdir[0] != '\0' && strcmp(pdir, sdir) != 0) bases[nb++] = pdir;
        for (bi = 0u; bi < nb; bi++) {
            DIR *bd = opendir(bases[bi]);
            struct dirent *bent;
            if (bd == NULL) continue;
            while ((bent = readdir(bd)) != NULL && n_mb < 28u && n_scan < 48u) {
                if (bent->d_name[0] == '.') continue;
                if (snprintf(matched_bufs[n_mb], sizeof(matched_bufs[0]), "%s/%s",
                             bases[bi], bent->d_name) < (int)sizeof(matched_bufs[0])) {
                    scan_dirs[n_scan++] = matched_bufs[n_mb++];
                }
            }
            closedir(bd);
        }
    }
    /* Pass 1: priority-resolve explicit REF(...), PFILE(...), JFILE(...), REFFLD(...)
     * names referenced in dpath (and recursively in their PFILEs) so large directories
     * with >64 .pf files never evict a Field Reference File like INSREFP.pf. */
    if (dpath != NULL && dpath[0] != '\0') {
        char *src = NULL;
        if (fe_read_file_text(dpath, &src) == 0 && src != NULL) {
            const char *q = src;
            static const char *const pf_exts[] = { ".pf", ".PF", ".pf.dds", ".PF.dds", ".dds" };
            while (*q != '\0' && n_refs < max_refs) {
                if ((fe_starts_ci(q, "REF(") || fe_starts_ci(q, "PFILE(")
                        || fe_starts_ci(q, "JFILE(") || fe_starts_ci(q, "REFFLD("))
                        && (q == src || !fe_is_id_char(q[-1]))) {
                    const char *lp = strchr(q, '(');
                    char inner[256];
                    if (lp != NULL && fe_read_paren(&lp, inner, sizeof(inner)) == 0) {
                        const char *tp = inner;
                        char tok[64];
                        while (fe_read_word(&tp, tok, sizeof(tok)) == 0 && n_refs < max_refs) {
                            char *sl = strchr(tok, '/');
                            const char *obj = sl ? sl + 1 : tok;
                            size_t ei;
                            for (si = 0u; si < n_scan && n_refs < max_refs; si++) {
                                for (ei = 0u; ei < 5u; ei++) {
                                    char cand[PATH_MAX];
                                    if (snprintf(cand, sizeof(cand), "%s/%s%s",
                                                 scan_dirs[si], obj, pf_exts[ei]) < (int)sizeof(cand)
                                            && fe_file_readable(cand)) {
                                        fe_add_ref_unique(refs, ref_bufs, &n_refs, max_refs, cand);
                                        /* Also check if that PFILE itself has REF(...) */
                                        {
                                            char *psrc = NULL;
                                            if (fe_read_file_text(cand, &psrc) == 0 && psrc != NULL) {
                                                const char *pq = psrc;
                                                while (*pq != '\0' && n_refs < max_refs) {
                                                    if (fe_starts_ci(pq, "REF(") && (pq == psrc || !fe_is_id_char(pq[-1]))) {
                                                        const char *plp = strchr(pq, '(');
                                                        char pinner[128];
                                                        if (plp != NULL && fe_read_paren(&plp, pinner, sizeof(pinner)) == 0) {
                                                            const char *ptp = pinner;
                                                            char ptok[64];
                                                            if (fe_read_word(&ptp, ptok, sizeof(ptok)) == 0) {
                                                                size_t pei;
                                                                for (pei = 0u; pei < 5u; pei++) {
                                                                    char pcand[PATH_MAX];
                                                                    if (snprintf(pcand, sizeof(pcand), "%s/%s%s",
                                                                                 scan_dirs[si], ptok, pf_exts[pei]) < (int)sizeof(pcand)
                                                                            && fe_file_readable(pcand)) {
                                                                        fe_add_ref_unique(refs, ref_bufs, &n_refs, max_refs, pcand);
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        pq = plp ? plp : pq + 4;
                                                        continue;
                                                    }
                                                    pq++;
                                                }
                                                free(psrc);
                                            }
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        q = lp;
                        continue;
                    }
                }
                q++;
            }
            free(src);
        }
    }
    for (si = 0u; si < n_scan && n_refs < max_refs; si++) {
        DIR *d = opendir(scan_dirs[si]);
        struct dirent *ent;
        if (d == NULL) continue;
        while ((ent = readdir(d)) != NULL && n_refs < max_refs) {
            size_t el = strlen(ent->d_name);
            if ((el > 3u && fe_eq_ci(ent->d_name + el - 3u, ".pf"))
                    || (el > 7u && fe_eq_ci(ent->d_name + el - 7u, ".pf.dds"))) {
                char cand[PATH_MAX];
                if (snprintf(cand, sizeof(cand), "%s/%s",
                             scan_dirs[si], ent->d_name) < (int)sizeof(cand)) {
                    fe_add_ref_unique(refs, ref_bufs, &n_refs, max_refs, cand);
                }
            }
        }
        closedir(d);
    }
    return n_refs;
}

static void fe_introspect_file(FeParser *fp, IbmiIrFile *f)
{
    char lookup_name[64];
    const char *lib_hint = f->lib_hint[0] != '\0' ? f->lib_hint : NULL;
    char err[256];

    fe_copy_str(lookup_name, sizeof(lookup_name),
                f->extfile[0] != '\0' ? f->extfile : f->name);
    {
        char *sl = strchr(lookup_name, '/');
        if (sl != NULL) {
            *sl = '\0';
            if (!fe_eq_ci(lookup_name, "*LIBL")) {
                fe_copy_upper(f->lib_hint, sizeof(f->lib_hint), lookup_name);
                lib_hint = f->lib_hint;
            }
            memmove(lookup_name, sl + 1, strlen(sl + 1) + 1u);
        }
    }

    if (f->kind == IBMI_IR_FILE_DISK) {
        if (fp->opts != NULL && fp->opts->job != NULL) {
            IbmiStoreHandle *h = NULL;
            if (ibmi_job_open_file(fp->opts->job, lib_hint, lookup_name,
                                   IBMI_STORE_INPUT, &h, err, sizeof(err)) == 0 && h != NULL) {
                fe_load_disk_layout_into_file(fp, f, ibmi_store_h_layout(h));
                (void)ibmi_job_close_file(fp->opts->job, h);
                return;
            }
        }
        /* Source-tree DDS fallback (.pf / .lf / .pf.dds / .lf.dds in qddssrc / common) */
        {
            static const char *const disk_exts[] = { ".pf", ".lf", ".pf.dds", ".lf.dds", ".dds" };
            static const char *const sql_exts[] = { ".table", ".table.sql", ".sql" };
            char dpath[PATH_MAX];
            if (fe_find_src_dds(fp, lookup_name, disk_exts, 5u, dpath, sizeof(dpath)) == 0) {
                IbmiStoreLayout *lay = (IbmiStoreLayout *)calloc(1u, sizeof(*lay));
                const char *refs[64];
                char (*ref_bufs)[PATH_MAX] = (char (*)[PATH_MAX])calloc(64u, sizeof(*ref_bufs));
                if (lay != NULL && ref_bufs != NULL) {
                    size_t n_refs = fe_collect_pf_refs(fp, dpath, refs, ref_bufs, 64u);
                    if (ibmi_dds_parse(dpath, refs, n_refs, lay, err, sizeof(err)) == 0) {
                        fe_load_disk_layout_into_file(fp, f, lay);
                        free(ref_bufs);
                        free(lay);
                        return;
                    }
                }
                free(ref_bufs);
                free(lay);
            }
            if (fe_find_src_dds(fp, lookup_name, sql_exts, 3u, dpath, sizeof(dpath)) == 0) {
                IbmiIrDs tmp_ds;
                char sql_rfmt[IBMI_IR_MAX_NAME];
                memset(&tmp_ds, 0, sizeof(tmp_ds));
                sql_rfmt[0] = '\0';
                tmp_ds.line = f->line;
                fe_introspect_sql_ddl_ds(fp, &tmp_ds, dpath, sql_rfmt, sizeof(sql_rfmt));
                if (tmp_ds.n_fields > 0u) {
                    size_t fi;
                    f->schema_loaded = 1u;
                    if (sql_rfmt[0] != '\0') {
                        fe_copy_upper(f->record_fmt, sizeof(f->record_fmt), sql_rfmt);
                    } else if (f->record_fmt[0] == '\0') {
                        fe_copy_upper(f->record_fmt, sizeof(f->record_fmt), lookup_name);
                    }
                    f->fields = (IbmiIrFileField *)ibmi_ir_alloc(
                        fp->m, tmp_ds.n_fields * sizeof(IbmiIrFileField));
                    if (f->fields != NULL) {
                        f->n_fields = tmp_ds.n_fields;
                        for (fi = 0u; fi < tmp_ds.n_fields; fi++) {
                            memset(&f->fields[fi], 0, sizeof(f->fields[fi]));
                            fe_apply_file_prefix(f, tmp_ds.fields[fi].name,
                                                 f->fields[fi].name, sizeof(f->fields[fi].name),
                                                 f->fields[fi].ext_name, sizeof(f->fields[fi].ext_name));
                            fe_copy_upper(f->fields[fi].fmt_name, sizeof(f->fields[fi].fmt_name),
                                          f->record_fmt);
                            f->fields[fi].type = tmp_ds.fields[fi].type;
                            fe_register_implicit_file_var(fp, f->fields[fi].name,
                                                          &f->fields[fi].type, f->line);
                        }
                    }
                    return;
                }
            }
            /* Multi-table/index SQL DDL script scan (*.sql in *LIBL, e.g. sql/01_tables.sql) */
            {
                IbmiIrDs tmp_ds;
                char sql_rfmt[IBMI_IR_MAX_NAME];
                memset(&tmp_ds, 0, sizeof(tmp_ds));
                sql_rfmt[0] = '\0';
                tmp_ds.line = f->line;
                fe_introspect_sql_ddl_in_libl(fp, &tmp_ds, lookup_name, sql_rfmt, sizeof(sql_rfmt));
                if (tmp_ds.n_fields > 0u) {
                    size_t fi;
                    f->schema_loaded = 1u;
                    if (sql_rfmt[0] != '\0') {
                        fe_copy_upper(f->record_fmt, sizeof(f->record_fmt), sql_rfmt);
                    } else if (f->record_fmt[0] == '\0') {
                        fe_copy_upper(f->record_fmt, sizeof(f->record_fmt), lookup_name);
                    }
                    f->fields = (IbmiIrFileField *)ibmi_ir_alloc(
                        fp->m, tmp_ds.n_fields * sizeof(IbmiIrFileField));
                    if (f->fields != NULL) {
                        f->n_fields = tmp_ds.n_fields;
                        for (fi = 0u; fi < tmp_ds.n_fields; fi++) {
                            memset(&f->fields[fi], 0, sizeof(f->fields[fi]));
                            fe_apply_file_prefix(f, tmp_ds.fields[fi].name,
                                                 f->fields[fi].name, sizeof(f->fields[fi].name),
                                                 f->fields[fi].ext_name, sizeof(f->fields[fi].ext_name));
                            fe_copy_upper(f->fields[fi].fmt_name, sizeof(f->fields[fi].fmt_name),
                                          f->record_fmt);
                            f->fields[fi].type = tmp_ds.fields[fi].type;
                            fe_register_implicit_file_var(fp, f->fields[fi].name,
                                                          &f->fields[fi].type, f->line);
                        }
                    }
                }
            }
        }
    } else if (f->kind == IBMI_IR_FILE_WORKSTN) {
        IbmiDspFile *dspf = NULL;
        int is_native = 0;
        char dpath[PATH_MAX];
        dpath[0] = '\0';
        if (fp->opts != NULL && fp->opts->job != NULL
                && ibmi_libl_load_dspf(&fp->opts->job->libl, lib_hint, lookup_name,
                                       &dspf, &is_native, NULL, 0u,
                                       dpath, sizeof(dpath), err, sizeof(err)) == 0) {
            if (!is_native && dpath[0] != '\0') {
                dspf = ibmi_dsp_file_new();
                if (dspf != NULL && ibmi_dsp_parse_file(dspf, dpath, NULL, 0u,
                                                        err, sizeof(err)) != 0) {
                    ibmi_dsp_file_free(dspf);
                    dspf = NULL;
                }
            }
            if (dspf != NULL) {
                fe_load_dspf_into_file(fp, f, dspf);
                ibmi_dsp_file_free(dspf);
                return;
            }
        }
        /* Source-tree DDS fallback (.dspf / .dspf.dds in qddssrc) */
        {
            static const char *const dspf_exts[] = { ".dspf", ".dspf.dds", ".dds" };
            if (fe_find_src_dds(fp, lookup_name, dspf_exts, 3u, dpath, sizeof(dpath)) == 0) {
                const char *refs[64];
                char ref_bufs[64][PATH_MAX];
                size_t n_refs = fe_collect_pf_refs(fp, dpath, refs, ref_bufs, 64u);
                dspf = ibmi_dsp_file_new();
                if (dspf != NULL) {
                    if (ibmi_dsp_parse_file(dspf, dpath, refs, n_refs, err, sizeof(err)) == 0) {
                        fe_load_dspf_into_file(fp, f, dspf);
                    }
                    ibmi_dsp_file_free(dspf);
                }
            }
        }
    } else if (f->kind == IBMI_IR_FILE_PRINTER) {
        char ppath[PATH_MAX];
        int found_prtf = 0;
        ppath[0] = '\0';
        if (fp->opts != NULL && fp->opts->job != NULL
                && fe_find_prtf_dds(&fp->opts->job->libl, lib_hint, lookup_name,
                                    ppath, sizeof(ppath)) == 0) {
            found_prtf = 1;
        } else {
            static const char *const prtf_exts[] = { ".prtf", ".prtf.dds", ".dds" };
            if (fe_find_src_dds(fp, lookup_name, prtf_exts, 3u, ppath, sizeof(ppath)) == 0) {
                found_prtf = 1;
            }
        }
        if (found_prtf) {
            char *dds_text = NULL;
            if (fe_read_file_text(ppath, &dds_text) == 0 && dds_text != NULL) {
                IbmiPrtfDef pdef;
                if (ibmi_prtf_parse_dds(dds_text, lookup_name, &pdef,
                                        err, sizeof(err)) == 0) {
                    size_t fi, j, total_fields = 0u, idx = 0u;
                    f->schema_loaded = 1u;
                    if (f->page_cols == 0u && pdef.page_cols > 0u) {
                        f->page_cols = pdef.page_cols;
                    }
                    if (pdef.fmt_count > 0u) {
                        f->formats = (IbmiIrFileFormat *)ibmi_ir_alloc(
                            fp->m, pdef.fmt_count * sizeof(IbmiIrFileFormat));
                        if (f->formats != NULL) {
                            f->n_formats = pdef.fmt_count;
                            for (fi = 0u; fi < pdef.fmt_count; fi++) {
                                const IbmiPrtfFormat *pfmt = &pdef.fmts[fi];
                                fe_copy_upper(f->formats[fi].name,
                                              sizeof(f->formats[fi].name), pfmt->name);
                                for (j = 0u; j < pfmt->field_count; j++) {
                                    if (!pfmt->fields[j].is_const
                                            && pfmt->fields[j].name[0] != '\0') {
                                        total_fields++;
                                    }
                                }
                            }
                        }
                    }
                    if (total_fields > 0u) {
                        f->fields = (IbmiIrFileField *)ibmi_ir_alloc(
                            fp->m, total_fields * sizeof(IbmiIrFileField));
                        if (f->fields != NULL) {
                            static const char *const ref_exts[] = { ".pf", ".lf", ".pf.dds", ".lf.dds", ".dds" };
                            char cached_names[16][32];
                            IbmiStoreLayout *cached_lays[16];
                            size_t n_cached = 0u, ci;
                            memset(cached_lays, 0, sizeof(cached_lays));
                            f->n_fields = total_fields;
                            for (fi = 0u; fi < pdef.fmt_count; fi++) {
                                const IbmiPrtfFormat *pfmt = &pdef.fmts[fi];
                                for (j = 0u; j < pfmt->field_count; j++) {
                                    const IbmiPrtfField *pf = &pfmt->fields[j];
                                    if (!pf->is_const && pf->name[0] != '\0') {
                                        IbmiIrFileField *ff = &f->fields[idx++];
                                        const char *rfile = pf->ref_file[0] != '\0' ? pf->ref_file : pdef.ref_file;
                                        const char *rfld = pf->ref_field[0] != '\0' ? pf->ref_field : pf->name;
                                        int resolved_ref = 0;
                                        fe_copy_upper(ff->name, sizeof(ff->name), pf->name);
                                        fe_copy_upper(ff->fmt_name, sizeof(ff->fmt_name), pfmt->name);
                                        if (rfile[0] != '\0' && pf->ref_field[0] != '\0') {
                                            IbmiStoreLayout *rlay = NULL;
                                            for (ci = 0u; ci < n_cached; ci++) {
                                                if (fe_eq_ci(cached_names[ci], rfile)) {
                                                    rlay = cached_lays[ci];
                                                    break;
                                                }
                                            }
                                            if (rlay == NULL && n_cached < 16u) {
                                                char rpath[PATH_MAX];
                                                fe_copy_upper(cached_names[n_cached],
                                                              sizeof(cached_names[n_cached]), rfile);
                                                if (fe_find_src_dds(fp, rfile, ref_exts, 5u,
                                                                    rpath, sizeof(rpath)) == 0) {
                                                    const char *refs[64];
                                                    char ref_bufs[64][PATH_MAX];
                                                    size_t n_refs = fe_collect_pf_refs(fp, rpath, refs, ref_bufs, 64u);
                                                    rlay = (IbmiStoreLayout *)calloc(1u, sizeof(*rlay));
                                                    if (rlay != NULL
                                                            && ibmi_dds_parse(rpath, refs, n_refs,
                                                                              rlay, err, sizeof(err)) != 0) {
                                                        free(rlay);
                                                        rlay = NULL;
                                                    }
                                                }
                                                cached_lays[n_cached++] = rlay;
                                            }
                                            if (rlay != NULL) {
                                                size_t rf_i;
                                                for (rf_i = 0u; rf_i < rlay->field_count; rf_i++) {
                                                    if (fe_eq_ci(rlay->fields[rf_i].name, rfld)) {
                                                        ff->type = fe_type_from_store_field(&rlay->fields[rf_i]);
                                                        resolved_ref = 1;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        if (!resolved_ref) {
                                            ff->type = fe_type_from_prtf_field(pf);
                                        }
                                        ff->dsp_usage = 'O';
                                        fe_register_implicit_file_var(fp, ff->name, &ff->type, f->line);
                                    }
                                }
                            }
                            for (ci = 0u; ci < n_cached; ci++) free(cached_lays[ci]);
                        }
                    }
                }
                free(dds_text);
            }
        }
    }
}

static void fe_strip_quotes(char *s)
{
    size_t l = strlen(s);
    if (l >= 2u && s[0] == '\'' && s[l - 1u] == '\'') {
        memmove(s, s + 1, l - 2u);
        s[l - 2u] = '\0';
    }
}

static void fe_load_layout_into_extname_ds(FeParser *fp, IbmiIrDs *ds,
                                           const IbmiStoreLayout *lay)
{
    size_t i;
    if (lay == NULL || lay->field_count == 0u) return;
    ds->fields = (IbmiIrDsField *)ibmi_ir_alloc(
        fp->m, lay->field_count * sizeof(IbmiIrDsField));
    if (ds->fields != NULL) {
        ds->n_fields = lay->field_count;
        for (i = 0u; i < lay->field_count; i++) {
            fe_copy_upper(ds->fields[i].name, sizeof(ds->fields[i].name),
                          lay->fields[i].name);
            ds->fields[i].type = fe_type_from_store_field(&lay->fields[i]);
            ds->fields[i].byte_offset = lay->fields[i].offset;
            ds->fields[i].byte_len = lay->fields[i].length;
            ds->fields[i].has_byte_offset = 1u;
            ds->fields[i].line = ds->line;
        }
    }
    ds->byte_size = lay->record_length;
}

static void fe_fill_sql_ddl_field(IbmiIrDsField *fld, const char *col,
                                  const char *typ, const char *targs,
                                  unsigned line)
{
    char tbuf[64];
    memset(fld, 0, sizeof(*fld));
    fe_copy_upper(fld->name, sizeof(fld->name), col);
    fld->line = line;
    fe_copy_str(tbuf, sizeof(tbuf), targs != NULL ? targs : "");
    if (fe_eq_ci(typ, "CHAR") || fe_eq_ci(typ, "CHARACTER")) {
        unsigned n = (unsigned)strtoul(tbuf, NULL, 10);
        fld->type.kind = IBMI_IR_TY_CHAR;
        fld->type.length = n ? n : 1u;
    } else if (fe_eq_ci(typ, "VARCHAR") || fe_eq_ci(typ, "CLOB")) {
        unsigned n = (unsigned)strtoul(tbuf, NULL, 10);
        fld->type.kind = IBMI_IR_TY_VARCHAR;
        fld->type.length = n ? n : 64u;
    } else if (fe_eq_ci(typ, "DECIMAL") || fe_eq_ci(typ, "DEC") || fe_eq_ci(typ, "NUMERIC")) {
        unsigned d = 9u, sc = 0u;
        char *cm = strchr(tbuf, ',');
        if (cm != NULL) {
            *cm = '\0';
            d = (unsigned)strtoul(tbuf, NULL, 10);
            sc = (unsigned)strtoul(cm + 1, NULL, 10);
        } else if (tbuf[0] != '\0') {
            d = (unsigned)strtoul(tbuf, NULL, 10);
        }
        fld->type.kind = fe_eq_ci(typ, "NUMERIC") ? IBMI_IR_TY_ZONED : IBMI_IR_TY_PACKED;
        fld->type.digits = d ? d : 9u;
        fld->type.scale = sc;
    } else if (fe_eq_ci(typ, "SMALLINT")) {
        fld->type.kind = IBMI_IR_TY_INT;
        fld->type.digits = 5u;
        fld->type.length = 5u;
    } else if (fe_eq_ci(typ, "INT") || fe_eq_ci(typ, "INTEGER")) {
        fld->type.kind = IBMI_IR_TY_INT;
        fld->type.digits = 10u;
        fld->type.length = 10u;
    } else if (fe_eq_ci(typ, "BIGINT")) {
        fld->type.kind = IBMI_IR_TY_INT;
        fld->type.digits = 20u;
        fld->type.length = 20u;
    } else if (fe_eq_ci(typ, "REAL") || fe_eq_ci(typ, "FLOAT") || fe_eq_ci(typ, "DOUBLE")) {
        fld->type.kind = IBMI_IR_TY_PACKED;
        fld->type.digits = 15u;
        fld->type.scale = 4u;
    } else if (fe_eq_ci(typ, "DATE")) {
        fld->type.kind = IBMI_IR_TY_DATE;
        fld->type.length = 10u;
        fe_copy_str(fld->type.fmt, sizeof(fld->type.fmt), "*ISO");
    } else if (fe_eq_ci(typ, "TIME")) {
        fld->type.kind = IBMI_IR_TY_TIME;
        fld->type.length = 8u;
        fe_copy_str(fld->type.fmt, sizeof(fld->type.fmt), "*ISO");
    } else if (fe_eq_ci(typ, "TIMESTAMP")) {
        fld->type.kind = IBMI_IR_TY_TIMESTAMP;
        fld->type.length = 26u;
    } else {
        fld->type.kind = IBMI_IR_TY_CHAR;
        fld->type.length = 32u;
    }
}

static void fe_introspect_sql_ddl_ds_match(FeParser *fp, IbmiIrDs *ds, const char *sql_path,
                                           const char *match_name,
                                           char *rcdfmt_out, size_t rcdfmt_cap)
{
    char *text = NULL;
    const char *p;
    IbmiIrDsField *flds = NULL;
    size_t nf = 0u;
    int depth = 0;
    char target_tbl[128];
    if (fe_read_file_text(sql_path, &text) != 0 || text == NULL) return;
    flds = (IbmiIrDsField *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*flds));
    if (flds == NULL) { free(text); return; }
    target_tbl[0] = '\0';
    if (match_name != NULL && match_name[0] != '\0') {
        fe_copy_upper(target_tbl, sizeof(target_tbl), match_name);
        /* First resolve CREATE [UNIQUE] INDEX <idx> [FOR SYSTEM NAME <sys>] ON <tbl> */
        p = text;
        while (*p != '\0') {
            if (p[0] == '-' && p[1] == '-') {
                while (*p != '\0' && *p != '\n') p++;
                continue;
            }
            if (fe_starts_ci(p, "CREATE") && isspace((unsigned char)p[6])) {
                const char *q = p + 6;
                char w[64], idx_name[64], sys_name[64], on_tbl[64];
                idx_name[0] = '\0'; sys_name[0] = '\0'; on_tbl[0] = '\0';
                fe_skip_ws(&q);
                if (fe_read_word(&q, w, sizeof(w)) == 0 && fe_eq_ci(w, "UNIQUE")) {
                    fe_skip_ws(&q);
                    (void)fe_read_word(&q, w, sizeof(w));
                }
                if (fe_eq_ci(w, "INDEX")) {
                    fe_skip_ws(&q);
                    if (fe_read_word(&q, idx_name, sizeof(idx_name)) == 0) {
                        while (*q != '\0' && *q != '(' && *q != ';') {
                            fe_skip_ws(&q);
                            if (fe_read_word(&q, w, sizeof(w)) != 0) break;
                            if (fe_eq_ci(w, "FOR")) {
                                char w2[32], w3[32];
                                fe_skip_ws(&q);
                                if (fe_read_word(&q, w2, sizeof(w2)) == 0 && fe_eq_ci(w2, "SYSTEM")) {
                                    fe_skip_ws(&q);
                                    if (fe_read_word(&q, w3, sizeof(w3)) == 0 && fe_eq_ci(w3, "NAME")) {
                                        fe_skip_ws(&q);
                                        (void)fe_read_word(&q, sys_name, sizeof(sys_name));
                                    }
                                }
                            } else if (fe_eq_ci(w, "ON")) {
                                fe_skip_ws(&q);
                                (void)fe_read_word(&q, on_tbl, sizeof(on_tbl));
                                break;
                            }
                        }
                        if (on_tbl[0] != '\0'
                                && (fe_eq_ci(idx_name, match_name)
                                    || (sys_name[0] != '\0' && fe_eq_ci(sys_name, match_name)))) {
                            fe_copy_upper(target_tbl, sizeof(target_tbl), on_tbl);
                            break;
                        }
                    }
                }
            }
            p++;
        }
    }
    /* Find CREATE [OR REPLACE] TABLE <name> [FOR SYSTEM NAME <sys>] ( ... ) */
    p = text;
    while (*p != '\0') {
        if (p[0] == '-' && p[1] == '-') {
            while (*p != '\0' && *p != '\n') p++;
            continue;
        }
        if (fe_starts_ci(p, "CREATE") && isspace((unsigned char)p[6])) {
            const char *q = p + 6;
            char w[64], tname[64], sys_name[64];
            tname[0] = '\0'; sys_name[0] = '\0';
            fe_skip_ws(&q);
            if (fe_read_word(&q, w, sizeof(w)) == 0 && fe_eq_ci(w, "OR")) {
                fe_skip_ws(&q);
                if (fe_read_word(&q, w, sizeof(w)) == 0 && fe_eq_ci(w, "REPLACE")) {
                    fe_skip_ws(&q);
                    (void)fe_read_word(&q, w, sizeof(w));
                }
            }
            if (fe_eq_ci(w, "TABLE")) {
                fe_skip_ws(&q);
                if (fe_read_word(&q, tname, sizeof(tname)) == 0) {
                    const char *tp = q;
                    while (*tp != '\0' && *tp != '(' && *tp != ';') {
                        fe_skip_ws(&tp);
                        if (*tp == '\0' || *tp == '(' || *tp == ';') break;
                        if (fe_starts_ci(tp, "FOR") && isspace((unsigned char)tp[3])) {
                            char w2[32], w3[32];
                            tp += 3;
                            fe_skip_ws(&tp);
                            if (fe_read_word(&tp, w2, sizeof(w2)) == 0 && fe_eq_ci(w2, "SYSTEM")) {
                                fe_skip_ws(&tp);
                                if (fe_read_word(&tp, w3, sizeof(w3)) == 0 && fe_eq_ci(w3, "NAME")) {
                                    fe_skip_ws(&tp);
                                    (void)fe_read_word(&tp, sys_name, sizeof(sys_name));
                                }
                            }
                            continue;
                        }
                        tp++;
                    }
                    if (*tp == '(' && (target_tbl[0] == '\0'
                            || fe_eq_ci(tname, target_tbl)
                            || (sys_name[0] != '\0' && fe_eq_ci(sys_name, target_tbl)))) {
                        p = tp + 1;
                        depth = 1;
                        break;
                    }
                }
            }
        }
        p++;
    }
    if (depth == 0) {
        free(flds);
        free(text);
        return;
    }
    while (*p != '\0' && depth > 0 && nf < IBMI_STORE_MAX_FIELDS) {
        char col[64], typ[32], targs[64];
        /* Skip whitespace, commas, and -- comments */
        while (*p != '\0') {
            if (isspace((unsigned char)*p) || *p == ',') { p++; continue; }
            if (p[0] == '-' && p[1] == '-') {
                while (*p != '\0' && *p != '\n') p++;
                continue;
            }
            break;
        }
        if (*p == '\0' || *p == ')') break;
        if (fe_read_word(&p, col, sizeof(col)) != 0) break;
        if (fe_eq_ci(col, "PRIMARY") || fe_eq_ci(col, "FOREIGN")
                || fe_eq_ci(col, "CONSTRAINT") || fe_eq_ci(col, "UNIQUE")
                || fe_eq_ci(col, "CHECK")) {
            /* Skip constraint entry until top-level ',' or ')' */
            while (*p != '\0' && depth > 0) {
                if (*p == '(') depth++;
                else if (*p == ')') { depth--; if (depth == 0) break; }
                else if (*p == ',' && depth == 1) { p++; break; }
                p++;
            }
            continue;
        }
        fe_skip_ws(&p);
        if (fe_read_word(&p, typ, sizeof(typ)) != 0) break;
        /* Handle FOR [COLUMN] <short_name> before SQL type */
        if (fe_eq_ci(typ, "FOR")) {
            char nextw[64];
            fe_skip_ws(&p);
            if (fe_read_word(&p, nextw, sizeof(nextw)) == 0) {
                if (fe_eq_ci(nextw, "COLUMN")) {
                    fe_skip_ws(&p);
                    (void)fe_read_word(&p, col, sizeof(col));
                } else {
                    fe_copy_str(col, sizeof(col), nextw);
                }
            }
            fe_skip_ws(&p);
            if (fe_read_word(&p, typ, sizeof(typ)) != 0) break;
        }
        targs[0] = '\0';
        fe_skip_ws(&p);
        if (*p == '(') {
            (void)fe_read_paren(&p, targs, sizeof(targs));
        }
        fe_fill_sql_ddl_field(&flds[nf], col, typ, targs, ds->line);
        nf++;
        /* Skip rest of column definition until top-level ',' or ')' */
        while (*p != '\0' && depth > 0) {
            if (*p == '\'') {
                p++;
                while (*p != '\0' && *p != '\'') p++;
                if (*p == '\'') p++;
                continue;
            }
            if (*p == '(') depth++;
            else if (*p == ')') { depth--; if (depth == 0) break; }
            else if (*p == ',' && depth == 1) { p++; break; }
            p++;
        }
    }
    /* Parse trailing RCDFMT <fmt> (up to ';') and ALTER TABLE <tbl> ADD [COLUMN] <col> <type>... */
    while (*p != '\0' && *p != ';') {
        if (p[0] == '-' && p[1] == '-') {
            while (*p != '\0' && *p != '\n') p++;
            continue;
        }
        if (fe_starts_ci(p, "RCDFMT") && !fe_is_id_char(p[6])) {
            char rfmt[IBMI_IR_MAX_NAME];
            p += 6;
            fe_skip_ws(&p);
            if (fe_read_word(&p, rfmt, sizeof(rfmt)) == 0
                    && rcdfmt_out != NULL && rcdfmt_cap > 0u && rcdfmt_out[0] == '\0') {
                fe_copy_upper(rcdfmt_out, rcdfmt_cap, rfmt);
            }
            continue;
        }
        p++;
    }
    while (*p != '\0' && nf < IBMI_STORE_MAX_FIELDS && match_name == NULL) {
        if (p[0] == '-' && p[1] == '-') {
            while (*p != '\0' && *p != '\n') p++;
            continue;
        }
        if (fe_starts_ci(p, "ALTER") && !fe_is_id_char(p[5])) {
            const char *q = p + 5;
            char kw[32], tname[64];
            fe_skip_ws(&q);
            if (fe_read_word(&q, kw, sizeof(kw)) == 0 && fe_eq_ci(kw, "TABLE")
                    && fe_read_word(&q, tname, sizeof(tname)) == 0) {
                p = q;
                while (*p != '\0' && *p != ';' && nf < IBMI_STORE_MAX_FIELDS) {
                    if (p[0] == '-' && p[1] == '-') {
                        while (*p != '\0' && *p != '\n') p++;
                        continue;
                    }
                    if (fe_starts_ci(p, "ADD") && !fe_is_id_char(p[3])) {
                        char w1[64], col[64], typ[32], targs[64];
                        p += 3;
                        fe_skip_ws(&p);
                        if (fe_read_word(&p, w1, sizeof(w1)) != 0) break;
                        if (fe_eq_ci(w1, "COLUMN")) {
                            fe_skip_ws(&p);
                            if (fe_read_word(&p, col, sizeof(col)) != 0) break;
                        } else if (fe_eq_ci(w1, "PRIMARY") || fe_eq_ci(w1, "FOREIGN")
                                || fe_eq_ci(w1, "CONSTRAINT") || fe_eq_ci(w1, "UNIQUE")) {
                            continue;
                        } else {
                            fe_copy_str(col, sizeof(col), w1);
                        }
                        fe_skip_ws(&p);
                        if (fe_read_word(&p, typ, sizeof(typ)) != 0) break;
                        targs[0] = '\0';
                        fe_skip_ws(&p);
                        if (*p == '(') {
                            (void)fe_read_paren(&p, targs, sizeof(targs));
                        }
                        fe_fill_sql_ddl_field(&flds[nf], col, typ, targs, ds->line);
                        nf++;
                        continue;
                    }
                    p++;
                }
                continue;
            }
        }
        p++;
    }
    free(text);
    if (nf > 0u) {
        ds->fields = (IbmiIrDsField *)ibmi_ir_alloc(fp->m, nf * sizeof(IbmiIrDsField));
        if (ds->fields != NULL) {
            memcpy(ds->fields, flds, nf * sizeof(IbmiIrDsField));
            ds->n_fields = nf;
        }
    }
    free(flds);
}

static void fe_introspect_sql_ddl_ds(FeParser *fp, IbmiIrDs *ds, const char *sql_path,
                                     char *rcdfmt_out, size_t rcdfmt_cap)
{
    fe_introspect_sql_ddl_ds_match(fp, ds, sql_path, NULL, rcdfmt_out, rcdfmt_cap);
}

static void fe_introspect_sql_ddl_scan_dir(FeParser *fp, IbmiIrDs *ds,
                                           const char *dir_path, const char *lookup_name,
                                           char *rcdfmt_out, size_t rcdfmt_cap)
{
    DIR *d;
    struct dirent *ent;
    if (dir_path == NULL || dir_path[0] == '\0' || ds->n_fields > 0u) return;
    d = opendir(dir_path);
    if (d == NULL) return;
    while ((ent = readdir(d)) != NULL && ds->n_fields == 0u) {
        size_t nlen = strlen(ent->d_name);
        if (nlen > 4u && fe_eq_ci(ent->d_name + nlen - 4u, ".sql")) {
            char spath[PATH_MAX];
            if (snprintf(spath, sizeof(spath), "%s/%s", dir_path, ent->d_name) < (int)sizeof(spath)) {
                fe_introspect_sql_ddl_ds_match(fp, ds, spath, lookup_name, rcdfmt_out, rcdfmt_cap);
            }
        }
    }
    closedir(d);
}

static void fe_introspect_sql_ddl_in_libl(FeParser *fp, IbmiIrDs *ds,
                                          const char *lookup_name,
                                          char *rcdfmt_out, size_t rcdfmt_cap)
{
    size_t i;
    if (fp == NULL || ds == NULL || lookup_name == NULL || lookup_name[0] == '\0') return;
    if (fp->opts != NULL && fp->opts->job != NULL) {
        for (i = 0u; i < fp->opts->job->libl.count && ds->n_fields == 0u; i++) {
            const IbmiLibEntry *e = &fp->opts->job->libl.entries[i];
            if (e->kind == IBMI_LIB_DIR) {
                fe_introspect_sql_ddl_scan_dir(fp, ds, e->path, lookup_name, rcdfmt_out, rcdfmt_cap);
            }
        }
    }
    if (ds->n_fields == 0u && fp->opts != NULL && fp->opts->src_root != NULL) {
        char sub[PATH_MAX];
        fe_introspect_sql_ddl_scan_dir(fp, ds, fp->opts->src_root, lookup_name, rcdfmt_out, rcdfmt_cap);
        if (ds->n_fields == 0u
                && snprintf(sub, sizeof(sub), "%s/sql", fp->opts->src_root) < (int)sizeof(sub)) {
            fe_introspect_sql_ddl_scan_dir(fp, ds, sub, lookup_name, rcdfmt_out, rcdfmt_cap);
        }
    }
}

static void fe_introspect_extname_ds(FeParser *fp, IbmiIrDs *ds)
{
    IbmiStoreHandle *h = NULL;
    char lookup_name[64];
    char lib_buf[32];
    const char *lib_hint = NULL;
    char *sl;
    char err[256];
    if (ds->extname[0] == '\0') return;
    fe_copy_str(lookup_name, sizeof(lookup_name), ds->extname);
    sl = strchr(lookup_name, '/');
    if (sl != NULL) {
        *sl = '\0';
        if (!fe_eq_ci(lookup_name, "*LIBL")) {
            fe_copy_upper(lib_buf, sizeof(lib_buf), lookup_name);
            lib_hint = lib_buf;
        }
        memmove(lookup_name, sl + 1, strlen(sl + 1) + 1u);
    }
    if (fp->opts != NULL && fp->opts->job != NULL
            && ibmi_job_open_file(fp->opts->job, lib_hint, lookup_name,
                                  IBMI_STORE_INPUT, &h, err, sizeof(err)) == 0 && h != NULL) {
        fe_load_layout_into_extname_ds(fp, ds, ibmi_store_h_layout(h));
        (void)ibmi_job_close_file(fp->opts->job, h);
        return;
    }
    /* Source-tree DDS (.pf/.lf/.pf.dds/.lf.dds) fallback */
    {
        static const char *const disk_exts[] = { ".pf", ".lf", ".pf.dds", ".lf.dds", ".dds" };
        char dpath[PATH_MAX];
        if (fe_find_src_dds(fp, lookup_name, disk_exts, 5u, dpath, sizeof(dpath)) == 0) {
            IbmiStoreLayout *lay = (IbmiStoreLayout *)calloc(1u, sizeof(*lay));
            const char *refs[64];
            char (*ref_bufs)[PATH_MAX] = (char (*)[PATH_MAX])calloc(64u, sizeof(*ref_bufs));
            if (lay != NULL && ref_bufs != NULL) {
                size_t n_refs = fe_collect_pf_refs(fp, dpath, refs, ref_bufs, 64u);
                if (ibmi_dds_parse(dpath, refs, n_refs, lay, err, sizeof(err)) == 0) {
                    fe_load_layout_into_extname_ds(fp, ds, lay);
                    free(ref_bufs);
                    free(lay);
                    return;
                }
            }
            free(ref_bufs);
            free(lay);
        }
    }
    /* Source-tree SQL DDL (.table/.table.sql/.sql) fallback */
    {
        static const char *const sql_exts[] = { ".table", ".table.sql", ".sql" };
        char spath[PATH_MAX];
        if (fe_find_src_dds(fp, lookup_name, sql_exts, 3u, spath, sizeof(spath)) == 0) {
            fe_introspect_sql_ddl_ds(fp, ds, spath, NULL, 0u);
        }
    }
}

static int fe_introspect_likerec_ds(FeParser *fp, IbmiIrDs *ds, const char *spec,
                                    const char *file, unsigned line)
{
    char fmt_name[IBMI_IR_MAX_NAME];
    char usage_opt[32];
    const char *colon;
    int is_fmt = 0;
    const IbmiIrFile *f;

    usage_opt[0] = '\0';
    colon = strchr(spec, ':');
    if (colon != NULL) {
        size_t flen = (size_t)(colon - spec);
        if (flen >= sizeof(fmt_name)) flen = sizeof(fmt_name) - 1u;
        memcpy(fmt_name, spec, flen);
        fmt_name[flen] = '\0';
        fe_copy_str(usage_opt, sizeof(usage_opt), colon + 1);
        fe_trim_inplace(usage_opt);
        fe_copy_upper(usage_opt, sizeof(usage_opt), usage_opt);
    } else {
        fe_copy_str(fmt_name, sizeof(fmt_name), spec);
    }
    fe_trim_inplace(fmt_name);
    fe_strip_quotes(fmt_name);
    fe_copy_upper(fmt_name, sizeof(fmt_name), fmt_name);

    if (fmt_name[0] == '\0') {
        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                "LIKEREC requires a record format name");
    }

    fe_copy_upper(ds->likerec_fmt, sizeof(ds->likerec_fmt), fmt_name);
    ds->is_qualified = 1u;

    /* 1. Search declared DCL-F files owning record format `fmt_name`. */
    f = ibmi_ir_find_file_by_target(fp->m, fmt_name, &is_fmt);
    if (f != NULL && f->kind == IBMI_IR_FILE_DISK && f->schema_loaded && f->n_fields > 0u) {
        fe_copy_upper(ds->likerec_file, sizeof(ds->likerec_file), f->name);
        if (fe_eq_ci(usage_opt, "*KEY")) {
            size_t nkeys = 0u, i, k;
            for (i = 0u; i < f->n_fields; i++) {
                if (f->fields[i].is_key) nkeys++;
            }
            if (nkeys > 0u) {
                ds->fields = (IbmiIrDsField *)ibmi_ir_alloc(
                    fp->m, nkeys * sizeof(IbmiIrDsField));
                if (ds->fields == NULL) {
                    return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
                }
                for (k = 1u; k <= nkeys; k++) {
                    for (i = 0u; i < f->n_fields; i++) {
                        if (f->fields[i].is_key && f->fields[i].key_pos == (uint16_t)k) {
                            IbmiIrDsField *df = &ds->fields[ds->n_fields++];
                            fe_copy_upper(df->name, sizeof(df->name), f->fields[i].name);
                            df->type = f->fields[i].type;
                            df->byte_len = f->fields[i].byte_len;
                            df->has_byte_offset = 0u;
                            df->line = ds->line;
                            break;
                        }
                    }
                }
            }
            return 0;
        }
        ds->fields = (IbmiIrDsField *)ibmi_ir_alloc(
            fp->m, f->n_fields * sizeof(IbmiIrDsField));
        if (ds->fields == NULL) {
            return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
        }
        ds->n_fields = f->n_fields;
        for (size_t i = 0u; i < f->n_fields; i++) {
            fe_copy_upper(ds->fields[i].name, sizeof(ds->fields[i].name), f->fields[i].name);
            ds->fields[i].type = f->fields[i].type;
            ds->fields[i].byte_offset = f->fields[i].byte_offset;
            ds->fields[i].byte_len = f->fields[i].byte_len;
            ds->fields[i].has_byte_offset = 1u;
            ds->fields[i].line = ds->line;
        }
        ds->byte_size = f->rec_len;
        return 0;
    }

    /* 2. Fallback: look up file/format directly in *LIBL via IbmiJob. */
    if (fp->opts != NULL && fp->opts->job != NULL) {
        IbmiStoreHandle *h = NULL;
        const char *lookup = (f != NULL) ? (f->extfile[0] ? f->extfile : f->name) : fmt_name;
        const char *lib_hint = (f != NULL && f->lib_hint[0] != '\0') ? f->lib_hint : NULL;
        char err[256];
        if (ibmi_job_open_file(fp->opts->job, lib_hint, lookup,
                               IBMI_STORE_INPUT, &h, err, sizeof(err)) == 0 && h != NULL) {
            const IbmiStoreLayout *lay = ibmi_store_h_layout(h);
            if (lay != NULL && lay->field_count > 0u) {
                size_t i;
                fe_copy_upper(ds->likerec_file, sizeof(ds->likerec_file), lay->name);
                if (fe_eq_ci(usage_opt, "*KEY") && lay->key_count > 0u) {
                    ds->fields = (IbmiIrDsField *)ibmi_ir_alloc(
                        fp->m, lay->key_count * sizeof(IbmiIrDsField));
                    if (ds->fields != NULL) {
                        for (i = 0u; i < lay->key_count; i++) {
                            uint16_t fi = lay->keys[i].field_index;
                            if (fi < lay->field_count) {
                                IbmiIrDsField *df = &ds->fields[ds->n_fields++];
                                fe_copy_upper(df->name, sizeof(df->name), lay->fields[fi].name);
                                df->type = fe_type_from_store_field(&lay->fields[fi]);
                                df->byte_len = lay->fields[fi].length;
                                df->has_byte_offset = 0u;
                                df->line = ds->line;
                            }
                        }
                    }
                } else {
                    ds->fields = (IbmiIrDsField *)ibmi_ir_alloc(
                        fp->m, lay->field_count * sizeof(IbmiIrDsField));
                    if (ds->fields != NULL) {
                        ds->n_fields = lay->field_count;
                        for (i = 0u; i < lay->field_count; i++) {
                            fe_copy_upper(ds->fields[i].name, sizeof(ds->fields[i].name),
                                          lay->fields[i].name);
                            ds->fields[i].type = fe_type_from_store_field(&lay->fields[i]);
                            ds->fields[i].byte_offset = lay->fields[i].offset;
                            ds->fields[i].byte_len = lay->fields[i].length;
                            ds->fields[i].has_byte_offset = 1u;
                            ds->fields[i].line = ds->line;
                        }
                    }
                    ds->byte_size = lay->record_length;
                }
                (void)ibmi_job_close_file(fp->opts->job, h);
                return 0;
            }
            (void)ibmi_job_close_file(fp->opts->job, h);
        }
    }

    return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                            "LIKEREC(%s): record format not found", fmt_name);
}

static void fe_parse_overlay_arg(const char *inner, IbmiIrDsField *f)
{
    char buf[128];
    char *colon;
    if (inner == NULL || inner[0] == '\0' || f == NULL) return;
    fe_copy_str(buf, sizeof(buf), inner);
    colon = strchr(buf, ':');
    if (colon != NULL) {
        char pos_s[64];
        *colon = '\0';
        fe_trim_inplace(buf);
        fe_copy_str(pos_s, sizeof(pos_s), colon + 1);
        fe_trim_inplace(pos_s);
        fe_copy_upper(f->overlay_target, sizeof(f->overlay_target), buf);
        if (fe_eq_ci(pos_s, "*NEXT")) {
            f->overlay_pos = IBMI_IR_OVERLAY_NEXT;
        } else {
            f->overlay_pos = (uint32_t)strtoul(pos_s, NULL, 10);
        }
    } else {
        fe_trim_inplace(buf);
        fe_copy_upper(f->overlay_target, sizeof(f->overlay_target), buf);
        f->overlay_pos = 0u;
    }
}

static void fe_ensure_sql_vars(FeParser *fp, unsigned line)
{
    static const struct { const char *name; IbmiIrTypeKind kind; uint32_t len; } sql_builtins[] = {
        { "SQLCODE",  IBMI_IR_TY_INT,  10u },
        { "SQLCOD",   IBMI_IR_TY_INT,  10u },
        { "SQLSTATE", IBMI_IR_TY_CHAR,  5u },
        { "SQLSTT",   IBMI_IR_TY_CHAR,  5u },
        { "SQLERRML", IBMI_IR_TY_INT,   5u },
        { "SQLERRMC", IBMI_IR_TY_CHAR, 70u },
        { "SQLERRP",  IBMI_IR_TY_CHAR,  8u },
        { "SQLER1",   IBMI_IR_TY_INT,  10u },
        { "SQLER2",   IBMI_IR_TY_INT,  10u },
        { "SQLER3",   IBMI_IR_TY_INT,  10u },
        { "SQLER4",   IBMI_IR_TY_INT,  10u },
        { "SQLER5",   IBMI_IR_TY_INT,  10u },
        { "SQLER6",   IBMI_IR_TY_INT,  10u },
        { "SQLWRN",   IBMI_IR_TY_CHAR, 11u },
        { "SQLWN0",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN1",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN2",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN3",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN4",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN5",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN6",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN7",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN8",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWN9",   IBMI_IR_TY_CHAR,  1u },
        { "SQLWNA",   IBMI_IR_TY_CHAR,  1u }
    };
    size_t i;
    for (i = 0u; i < sizeof(sql_builtins) / sizeof(sql_builtins[0]); i++) {
        if (ibmi_ir_find_var(fp->m, NULL, sql_builtins[i].name) == NULL) {
            IbmiIrVar v;
            memset(&v, 0, sizeof(v));
            fe_copy_str(v.name, sizeof(v.name), sql_builtins[i].name);
            v.type.kind = sql_builtins[i].kind;
            v.type.length = sql_builtins[i].len;
            v.type.digits = sql_builtins[i].kind == IBMI_IR_TY_INT ? sql_builtins[i].len : 0u;
            v.param_idx = -1;
            v.line = line;
            (void)fe_add_var(fp, NULL, &v);
        }
    }
    if (ibmi_ir_find_var(fp->m, NULL, "SQLERRD") == NULL) {
        IbmiIrVar v;
        memset(&v, 0, sizeof(v));
        fe_copy_str(v.name, sizeof(v.name), "SQLERRD");
        v.type.kind = IBMI_IR_TY_INT;
        v.type.length = 10u;
        v.type.digits = 10u;
        v.dim = 6u;
        v.param_idx = -1;
        v.line = line;
        (void)fe_add_var(fp, NULL, &v);
    }
}

/* =========================================================================
 * Section 4: Expression Parser (Recursive Descent + Type Inference)
 * ========================================================================= */

typedef struct {
    FeParser *fp;
    const char *p;
    const char *file;
    unsigned line;
} FeExprCtx;

static IbmiIrExpr *fe_new_expr(FeExprCtx *ec, IbmiIrExprKind kind)
{
    IbmiIrExpr *e = (IbmiIrExpr *)ibmi_ir_alloc(ec->fp->m, sizeof(*e));
    if (e != NULL) {
        e->kind = kind;
        e->line = ec->line;
        e->file = ec->file;
    }
    return e;
}

typedef struct {
    const char *name;
    IbmiIrBifKind kind;
} FeBifEntry;

static const FeBifEntry fe_bif_table[] = {
    { "FOUND",     IBMI_IR_BIF_FOUND     },
    { "EOF",       IBMI_IR_BIF_EOF       },
    { "EQUAL",     IBMI_IR_BIF_EQUAL     },
    { "ERROR",     IBMI_IR_BIF_ERROR     },
    { "STATUS",    IBMI_IR_BIF_STATUS    },
    { "OPEN",      IBMI_IR_BIF_OPEN      },
    { "CHAR",      IBMI_IR_BIF_CHAR      },
    { "INT",       IBMI_IR_BIF_INT       },
    { "INTH",      IBMI_IR_BIF_INTH      },
    { "DEC",       IBMI_IR_BIF_DEC       },
    { "DECH",      IBMI_IR_BIF_DECH      },
    { "UNS",       IBMI_IR_BIF_UNS       },
    { "ABS",       IBMI_IR_BIF_ABS       },
    { "REM",       IBMI_IR_BIF_REM       },
    { "DIV",       IBMI_IR_BIF_DIV       },
    { "EDITC",     IBMI_IR_BIF_EDITC     },
    { "TRIM",      IBMI_IR_BIF_TRIM      },
    { "TRIMR",     IBMI_IR_BIF_TRIMR     },
    { "TRIML",     IBMI_IR_BIF_TRIML     },
    { "LEN",       IBMI_IR_BIF_LEN       },
    { "SIZE",      IBMI_IR_BIF_SIZE      },
    { "SUBST",     IBMI_IR_BIF_SUBST     },
    { "SCAN",      IBMI_IR_BIF_SCAN      },
    { "SCANR",     IBMI_IR_BIF_SCANR     },
    { "XLATE",     IBMI_IR_BIF_XLATE     },
    { "CHECK",     IBMI_IR_BIF_CHECK     },
    { "CHECKR",    IBMI_IR_BIF_CHECKR    },
    { "REPLACE",   IBMI_IR_BIF_REPLACE   },
    { "LOWER",     IBMI_IR_BIF_LOWER     },
    { "UPPER",     IBMI_IR_BIF_UPPER     },
    { "ELEM",      IBMI_IR_BIF_ELEM      },
    { "PARMS",     IBMI_IR_BIF_PARMS     },
    { "DATE",      IBMI_IR_BIF_DATE      },
    { "TIME",      IBMI_IR_BIF_TIME      },
    { "TIMESTAMP", IBMI_IR_BIF_TIMESTAMP },
    { "DAYS",      IBMI_IR_BIF_DAYS      },
    { "MONTHS",    IBMI_IR_BIF_MONTHS    },
    { "YEARS",     IBMI_IR_BIF_YEARS     },
    { "DIFF",      IBMI_IR_BIF_DIFF      },
    { "SUBDT",     IBMI_IR_BIF_SUBDT     },
    { "ADDR",      IBMI_IR_BIF_ADDR      },
    { "SPLIT",     IBMI_IR_BIF_SPLIT     },
    { "LOOKUP",    IBMI_IR_BIF_LOOKUP    },
    { "LOOKUPLT",  IBMI_IR_BIF_LOOKUP    },
    { "LOOKUPLE",  IBMI_IR_BIF_LOOKUP    },
    { "LOOKUPGT",  IBMI_IR_BIF_LOOKUP    },
    { "LOOKUPGE",  IBMI_IR_BIF_LOOKUP    },
    { "SCANRPL",   IBMI_IR_BIF_SCANRPL   },
    { "BITAND",    IBMI_IR_BIF_BITAND    },
    { "BITOR",     IBMI_IR_BIF_BITOR     },
    { "BITXOR",    IBMI_IR_BIF_BITXOR    },
    { "BITNOT",    IBMI_IR_BIF_BITNOT    },
    { "LEFT",      IBMI_IR_BIF_LEFT      },
    { "RIGHT",     IBMI_IR_BIF_RIGHT     },
    { "EDITW",     IBMI_IR_BIF_EDITW     },
    { "MIN",       IBMI_IR_BIF_MIN       },
    { "MAX",       IBMI_IR_BIF_MAX       },
    { "SQRT",      IBMI_IR_BIF_SQRT      }
};

static IbmiIrBifKind fe_lookup_bif(const char *name)
{
    size_t i;
    for (i = 0u; i < sizeof(fe_bif_table) / sizeof(fe_bif_table[0]); i++) {
        if (fe_eq_ci(fe_bif_table[i].name, name)) {
            return fe_bif_table[i].kind;
        }
    }
    return IBMI_IR_BIF_UNKNOWN;
}

static IbmiIrExpr *fe_parse_expr_or(FeExprCtx *ec);

static void fe_apply_like_delta(IbmiIrType *t, int32_t delta)
{
    if (t == NULL || delta == 0) return;
    if (t->kind == IBMI_IR_TY_CHAR || t->kind == IBMI_IR_TY_VARCHAR) {
        int64_t nl = (int64_t)t->length + (int64_t)delta;
        if (nl < 1) nl = 1;
        t->length = (uint32_t)nl;
    } else if (t->kind == IBMI_IR_TY_PACKED || t->kind == IBMI_IR_TY_ZONED) {
        int64_t nd = (int64_t)t->digits + (int64_t)delta;
        if (nd < 1) nd = 1;
        if (nd > 63) nd = 63;
        t->digits = (uint32_t)nd;
    }
}

static int fe_resolve_one_like(FeParser *fp, const IbmiIrProc *proc, IbmiIrType *t)
{
    char ref[IBMI_IR_MAX_NAME];
    int32_t saved_delta;
    char *dot;
    const IbmiIrVar *refv;
    const IbmiIrDs *refds;
    if (fp == NULL || t == NULL || t->like_ref[0] == '\0') return 0;
    fe_copy_str(ref, sizeof(ref), t->like_ref);
    saved_delta = t->like_delta;
    dot = strchr(ref, '.');
    if (dot != NULL) {
        char dsn[64], fldn[64];
        size_t dl = (size_t)(dot - ref);
        size_t fi;
        if (dl >= sizeof(dsn)) dl = sizeof(dsn) - 1u;
        memcpy(dsn, ref, dl);
        dsn[dl] = '\0';
        fe_trim_inplace(dsn);
        fe_copy_str(fldn, sizeof(fldn), dot + 1);
        fe_trim_inplace(fldn);
        refds = ibmi_ir_find_ds(fp->m, proc, dsn);
        if (refds == NULL && proc != NULL) refds = ibmi_ir_find_ds(fp->m, NULL, dsn);
        if (refds != NULL) {
            for (fi = 0u; fi < refds->n_fields; fi++) {
                if (fe_eq_ci(refds->fields[fi].name, fldn)) {
                    if (refds->fields[fi].type.like_ref[0] != '\0') return 0;
                    *t = refds->fields[fi].type;
                    t->like_ref[0] = '\0';
                    t->like_delta = 0;
                    fe_apply_like_delta(t, saved_delta);
                    return 1;
                }
            }
        }
        return 0;
    }
    refv = ibmi_ir_find_var(fp->m, proc, ref);
    if (refv == NULL && proc != NULL) refv = ibmi_ir_find_var(fp->m, NULL, ref);
    if (refv != NULL) {
        if (refv->type.like_ref[0] != '\0') return 0;
        *t = refv->type;
        t->like_ref[0] = '\0';
        t->like_delta = 0;
        fe_apply_like_delta(t, saved_delta);
        return 1;
    }
    refds = ibmi_ir_find_ds(fp->m, proc, ref);
    if (refds == NULL && proc != NULL) refds = ibmi_ir_find_ds(fp->m, NULL, ref);
    if (refds != NULL) {
        memset(t, 0, sizeof(*t));
        t->kind = IBMI_IR_TY_DS;
        t->length = refds->byte_size;
        fe_copy_upper(t->ds_name, sizeof(t->ds_name), refds->name);
        return 1;
    }
    /* Also scan procedure parameters if proc == NULL and ref matches a file field */
    {
        size_t fi, j;
        for (fi = 0u; fi < fp->m->n_files; fi++) {
            const IbmiIrFile *f = &fp->m->files[fi];
            for (j = 0u; j < f->n_fields; j++) {
                if (fe_eq_ci(f->fields[j].name, ref)) {
                    *t = f->fields[j].type;
                    t->like_ref[0] = '\0';
                    t->like_delta = 0;
                    fe_apply_like_delta(t, saved_delta);
                    return 1;
                }
            }
        }
        /* Scan DS subfields (e.g. EXTNAME/TEMPLATE DS declared later in source) */
        if (proc != NULL) {
            for (fi = 0u; fi < proc->n_structs; fi++) {
                const IbmiIrDs *ds = &proc->structs[fi];
                for (j = 0u; j < ds->n_fields; j++) {
                    if (fe_eq_ci(ds->fields[j].name, ref)
                            && ds->fields[j].type.like_ref[0] == '\0') {
                        *t = ds->fields[j].type;
                        t->like_ref[0] = '\0';
                        t->like_delta = 0;
                        fe_apply_like_delta(t, saved_delta);
                        return 1;
                    }
                }
            }
        }
        for (fi = 0u; fi < fp->m->n_structs; fi++) {
            const IbmiIrDs *ds = &fp->m->structs[fi];
            for (j = 0u; j < ds->n_fields; j++) {
                if (fe_eq_ci(ds->fields[j].name, ref)
                        && ds->fields[j].type.like_ref[0] == '\0') {
                    *t = ds->fields[j].type;
                    t->like_ref[0] = '\0';
                    t->like_delta = 0;
                    fe_apply_like_delta(t, saved_delta);
                    return 1;
                }
            }
        }
    }
    return 0;
}

static const IbmiIrDsField *fe_find_ds_field(const IbmiIrDs *ds, const char *fname)
{
    size_t i;
    if (ds == NULL || fname == NULL) return NULL;
    for (i = 0u; i < ds->n_fields; i++) {
        if (fe_eq_ci(ds->fields[i].name, fname)) return &ds->fields[i];
    }
    return NULL;
}

static IbmiIrExpr *fe_parse_bif(FeExprCtx *ec)
{
    char bname[32];
    size_t bl = 0u;
    IbmiIrBifKind bk;
    IbmiIrExpr *e;
    IbmiIrExpr *args[8];
    size_t n_args = 0u;

    ec->p++; /* skip '%' */
    while (fe_is_id_char(*ec->p) && bl + 1u < sizeof(bname)) {
        bname[bl++] = (char)toupper((unsigned char)*ec->p++);
    }
    bname[bl] = '\0';
    /* %PROC() -> compile-time name of current procedure (or module/program name in main) */
    if (fe_eq_ci(bname, "PROC")) {
        char pbuf[IBMI_IR_MAX_NAME];
        if (ec->fp->cur_proc != NULL && !ec->fp->cur_proc->is_main
                && ec->fp->cur_proc->name[0] != '\0') {
            fe_copy_str(pbuf, sizeof(pbuf), ec->fp->cur_proc->name);
        } else {
            const char *sf = ec->fp->m->source_file;
            const char *sl = strrchr(sf, '/');
            const char *base = sl != NULL ? sl + 1 : sf;
            size_t i = 0u;
            while (base[i] != '\0' && base[i] != '.' && i + 1u < sizeof(pbuf)) {
                pbuf[i] = (char)toupper((unsigned char)base[i]);
                i++;
            }
            pbuf[i] = '\0';
            if (pbuf[0] == '\0') fe_copy_str(pbuf, sizeof(pbuf), "MAIN");
        }
        fe_skip_ws(&ec->p);
        if (*ec->p == '(') {
            ec->p++;
            fe_skip_ws(&ec->p);
            if (*ec->p == ')') ec->p++;
        }
        e = fe_new_expr(ec, IBMI_IR_EXPR_STR_LIT);
        if (e == NULL) return NULL;
        e->u.str_lit.len = strlen(pbuf);
        e->u.str_lit.data = ibmi_ir_strndup(ec->fp->m, pbuf, e->u.str_lit.len);
        e->type.kind = IBMI_IR_TY_VARCHAR;
        e->type.length = (uint32_t)e->u.str_lit.len;
        return e;
    }
    /* %PARMNUM(param) -> 1-based compile-time parameter ordinal in current PI */
    if (fe_eq_ci(bname, "PARMNUM")) {
        char pname[IBMI_IR_MAX_NAME];
        int64_t ord = 0;
        fe_skip_ws(&ec->p);
        pname[0] = '\0';
        if (*ec->p == '(') {
            ec->p++;
            fe_skip_ws(&ec->p);
            (void)fe_read_ident(&ec->p, pname, sizeof(pname));
            fe_skip_ws(&ec->p);
            if (*ec->p == ')') ec->p++;
        }
        if (pname[0] != '\0') {
            const IbmiIrProc *pr = ec->fp->cur_proc;
            if (pr != NULL) {
                size_t pi, pord = 0u;
                for (pi = 0u; pi < pr->n_vars; pi++) {
                    if (pr->vars[pi].is_param) {
                        pord++;
                        if (fe_eq_ci(pr->vars[pi].name, pname)) {
                            ord = (int64_t)pord;
                            break;
                        }
                    }
                }
            } else {
                size_t pi, pord = 0u;
                for (pi = 0u; pi < ec->fp->m->n_globals; pi++) {
                    if (ec->fp->m->globals[pi].is_param) {
                        pord++;
                        if (fe_eq_ci(ec->fp->m->globals[pi].name, pname)) {
                            ord = (int64_t)pord;
                            break;
                        }
                    }
                }
            }
        }
        e = fe_new_expr(ec, IBMI_IR_EXPR_INT_LIT);
        if (e == NULL) return NULL;
        e->u.int_lit.val = ord > 0 ? ord : 1;
        e->type.kind = IBMI_IR_TY_INT;
        e->type.digits = 5u;
        return e;
    }
    /* %NULLIND(fld) -> fail closed unless --allow-unsupported */
    if (fe_eq_ci(bname, "NULLIND")) {
        fe_skip_ws(&ec->p);
        if (*ec->p == '(') {
            ec->p++;
            fe_skip_ws(&ec->p);
            if (*ec->p != ')') {
                (void)fe_parse_expr_or(ec);
                fe_skip_ws(&ec->p);
            }
            if (*ec->p == ')') ec->p++;
        }
        if (!ec->fp->m->allow_unsupported) {
            (void)ibmi_ir_add_diag(ec->fp->m, "RNF7499", 30, ec->line, ec->file,
                                   "%%NULLIND is not implemented "
                                   "(use --allow-unsupported for legacy constant-*OFF stub)");
            return NULL;
        }
        (void)ibmi_ir_add_diag(ec->fp->m, "RNF7499", 10, ec->line, ec->file,
                               "%%NULLIND approximated as *OFF under --allow-unsupported");
        e = fe_new_expr(ec, IBMI_IR_EXPR_BOOL_LIT);
        if (e == NULL) return NULL;
        e->u.bool_lit.val = 0;
        e->type.kind = IBMI_IR_TY_IND;
        e->type.length = 1u;
        return e;
    }
    bk = fe_lookup_bif(bname);
    if (bk == IBMI_IR_BIF_UNKNOWN) {
        ibmi_ir_add_diag(ec->fp->m, "RNF0604", 30, ec->line, ec->file,
                         "Unsupported RPGLE built-in function %%%s", bname);
        return NULL;
    }

    e = fe_new_expr(ec, IBMI_IR_EXPR_BIF);
    if (e == NULL) return NULL;
    e->u.bif.kind = bk;
    fe_copy_str(e->u.bif.name, sizeof(e->u.bif.name), bname);

    fe_skip_ws(&ec->p);
    if (*ec->p == '(') {
        ec->p++;
        fe_skip_ws(&ec->p);
        if (*ec->p != ')') {
            for (;;) {
                fe_skip_ws(&ec->p);
                /* File-name argument for %FOUND(file), %EOF(file), %EQUAL(file), %OPEN(file), %STATUS(file) */
                if ((bk == IBMI_IR_BIF_FOUND || bk == IBMI_IR_BIF_EOF
                        || bk == IBMI_IR_BIF_EQUAL || bk == IBMI_IR_BIF_OPEN
                        || bk == IBMI_IR_BIF_STATUS) && n_args == 0u) {
                    char fn[64];
                    const char *save = ec->p;
                    if (fe_read_ident(&ec->p, fn, sizeof(fn)) == 0) {
                        fe_skip_ws(&ec->p);
                        if (*ec->p == ')') {
                            fe_copy_str(e->u.bif.special_arg, sizeof(e->u.bif.special_arg), fn);
                            break;
                        }
                    }
                    ec->p = save;
                }
                /* Special *FORMAT / *UNIT argument (e.g. *DAYS, *MONTHS, *YEARS, *ISO, *USA, *EUR) */
                if (*ec->p == '*') {
                    char sp[32];
                    size_t sl = 0u;
                    const char *save = ec->p;
                    sp[sl++] = *ec->p++;
                    while (fe_is_id_char(*ec->p) && sl + 1u < sizeof(sp)) {
                        sp[sl++] = (char)toupper((unsigned char)*ec->p++);
                    }
                    sp[sl] = '\0';
                    fe_skip_ws(&ec->p);
                    if (*ec->p == ')' || *ec->p == ':') {
                        fe_copy_str(e->u.bif.special_arg, sizeof(e->u.bif.special_arg), sp);
                        if (*ec->p == ':') { ec->p++; continue; }
                        break;
                    }
                    ec->p = save;
                }
                if (n_args >= 8u) {
                    ibmi_ir_add_diag(ec->fp->m, "RNF0604", 30, ec->line, ec->file,
                                     "Too many arguments to %%%s", bname);
                    return NULL;
                }
                /* %ELEM(arr) / %SIZE(ds) / %ADDR(ds) can take a DS name directly */
                if ((bk == IBMI_IR_BIF_ELEM || bk == IBMI_IR_BIF_SIZE
                        || bk == IBMI_IR_BIF_ADDR) && n_args == 0u) {
                    const char *save = ec->p;
                    char id[IBMI_IR_MAX_NAME];
                    if (fe_read_ident(&ec->p, id, sizeof(id)) == 0) {
                        fe_skip_ws(&ec->p);
                        if ((*ec->p == ')' || *ec->p == ':')
                                && ibmi_ir_find_ds(ec->fp->m, ec->fp->cur_proc, id) != NULL) {
                            IbmiIrExpr *ve = fe_new_expr(ec, IBMI_IR_EXPR_VAR);
                            if (ve == NULL) return NULL;
                            fe_copy_str(ve->u.var.name, sizeof(ve->u.var.name), id);
                            ve->type.kind = IBMI_IR_TY_DS;
                            fe_copy_str(ve->type.ds_name, sizeof(ve->type.ds_name), id);
                            args[n_args++] = ve;
                            if (*ec->p == ':') {
                                ec->p++;
                                continue;
                            }
                            break;
                        }
                    }
                    ec->p = save;
                }
                args[n_args] = fe_parse_expr_or(ec);
                if (args[n_args] == NULL) return NULL;
                n_args++;
                fe_skip_ws(&ec->p);
                if (*ec->p == ':') {
                    ec->p++;
                    continue;
                }
                break;
            }
        }
        fe_skip_ws(&ec->p);
        if (*ec->p != ')') {
            ibmi_ir_add_diag(ec->fp->m, "RNF0604", 30, ec->line, ec->file,
                             "Expected ')' closing %%%s", bname);
            return NULL;
        }
        ec->p++;
    } else {
        /* Only parameterless BIFs may omit () */
        if (bk != IBMI_IR_BIF_FOUND && bk != IBMI_IR_BIF_EOF
                && bk != IBMI_IR_BIF_EQUAL && bk != IBMI_IR_BIF_ERROR
                && bk != IBMI_IR_BIF_STATUS && bk != IBMI_IR_BIF_PARMS
                && bk != IBMI_IR_BIF_DATE && bk != IBMI_IR_BIF_TIME
                && bk != IBMI_IR_BIF_TIMESTAMP) {
            ibmi_ir_add_diag(ec->fp->m, "RNF0604", 30, ec->line, ec->file,
                             "Expected '(' after %%%s", bname);
            return NULL;
        }
    }

    if (n_args > 0u) {
        e->u.bif.args = (IbmiIrExpr **)ibmi_ir_alloc(ec->fp->m, n_args * sizeof(IbmiIrExpr *));
        if (e->u.bif.args == NULL) return NULL;
        memcpy(e->u.bif.args, args, n_args * sizeof(IbmiIrExpr *));
        e->u.bif.n_args = n_args;
    }

    /* Infer return type */
    switch (bk) {
    case IBMI_IR_BIF_FOUND:
    case IBMI_IR_BIF_EOF:
    case IBMI_IR_BIF_EQUAL:
    case IBMI_IR_BIF_ERROR:
    case IBMI_IR_BIF_OPEN:
        e->type.kind = IBMI_IR_TY_IND;
        break;
    case IBMI_IR_BIF_CHAR:
    case IBMI_IR_BIF_TRIM:
    case IBMI_IR_BIF_TRIMR:
    case IBMI_IR_BIF_TRIML:
    case IBMI_IR_BIF_SUBST:
    case IBMI_IR_BIF_LEFT:
    case IBMI_IR_BIF_RIGHT:
    case IBMI_IR_BIF_XLATE:
    case IBMI_IR_BIF_EDITC:
    case IBMI_IR_BIF_EDITW:
    case IBMI_IR_BIF_REPLACE:
    case IBMI_IR_BIF_SCANRPL:
    case IBMI_IR_BIF_SPLIT:
    case IBMI_IR_BIF_LOWER:
    case IBMI_IR_BIF_UPPER:
        e->type.kind = IBMI_IR_TY_VARCHAR;
        e->type.length = 256u;
        break;
    case IBMI_IR_BIF_ADDR:
        e->type.kind = IBMI_IR_TY_INT;
        e->type.digits = 20u;
        e->type.length = 20u;
        break;
    case IBMI_IR_BIF_DATE:
        e->type.kind = IBMI_IR_TY_DATE;
        e->type.length = 10u;
        fe_copy_str(e->type.fmt, sizeof(e->type.fmt),
                    e->u.bif.special_arg[0] ? e->u.bif.special_arg : "*ISO");
        break;
    case IBMI_IR_BIF_TIME:
        e->type.kind = IBMI_IR_TY_TIME;
        e->type.length = 8u;
        break;
    case IBMI_IR_BIF_TIMESTAMP:
        e->type.kind = IBMI_IR_TY_TIMESTAMP;
        e->type.length = 26u;
        break;
    case IBMI_IR_BIF_DEC:
    case IBMI_IR_BIF_DECH:
        e->type.kind = IBMI_IR_TY_PACKED;
        e->type.digits = (n_args >= 2u && args[1]->kind == IBMI_IR_EXPR_INT_LIT)
                         ? (uint32_t)args[1]->u.int_lit.val : 15u;
        e->type.scale = (n_args >= 3u && args[2]->kind == IBMI_IR_EXPR_INT_LIT)
                        ? (uint32_t)args[2]->u.int_lit.val : 0u;
        break;
    case IBMI_IR_BIF_ABS:
    case IBMI_IR_BIF_SQRT:
        if (n_args >= 1u) e->type = args[0]->type;
        else { e->type.kind = IBMI_IR_TY_INT; e->type.digits = 20u; }
        break;
    case IBMI_IR_BIF_MIN:
    case IBMI_IR_BIF_MAX:
        if (n_args >= 1u) {
            size_t ai;
            e->type = args[0]->type;
            for (ai = 1u; ai < n_args; ai++) {
                if (args[ai]->type.scale > e->type.scale) {
                    e->type.scale = args[ai]->type.scale;
                }
                if (args[ai]->type.digits > e->type.digits) {
                    e->type.digits = args[ai]->type.digits;
                }
            }
        } else {
            e->type.kind = IBMI_IR_TY_INT;
            e->type.digits = 20u;
        }
        break;
    default:
        e->type.kind = IBMI_IR_TY_INT;
        e->type.digits = 10u;
        e->type.scale = 0u;
        break;
    }
    return e;
}

static int fe_ink_letter_to_num(char c)
{
    static const char map[] = "ABCDEFGHIJKLMNPQRSTUVWXY";
    const char *hit = strchr(map, toupper((unsigned char)c));
    return hit != NULL ? (int)(hit - map) + 1 : -1; /* 1..24 -> F1..F24 */
}

static IbmiIrExpr *fe_parse_primary(FeExprCtx *ec)
{
    fe_skip_ws(&ec->p);
    if (*ec->p == '\0') {
        ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                         "Unexpected end of RPGLE expression");
        return NULL;
    }

    /* Parenthesized expression OR composite key list (e1 : e2 : ...) */
    if (*ec->p == '(') {
        IbmiIrExpr *first;
        ec->p++;
        first = fe_parse_expr_or(ec);
        if (first == NULL) return NULL;
        fe_skip_ws(&ec->p);
        if (*ec->p == ':') {
            IbmiIrExpr *items[16];
            size_t n = 0u;
            IbmiIrExpr *kl;
            items[n++] = first;
            while (*ec->p == ':') {
                ec->p++;
                if (n >= 16u) {
                    ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                     "Too many items in key list");
                    return NULL;
                }
                items[n] = fe_parse_expr_or(ec);
                if (items[n] == NULL) return NULL;
                n++;
                fe_skip_ws(&ec->p);
            }
            if (*ec->p != ')') {
                ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                 "Expected ')' closing key list");
                return NULL;
            }
            ec->p++;
            kl = fe_new_expr(ec, IBMI_IR_EXPR_KEYLIST);
            if (kl == NULL) return NULL;
            kl->u.keylist.items = (IbmiIrExpr **)ibmi_ir_alloc(ec->fp->m, n * sizeof(IbmiIrExpr *));
            if (kl->u.keylist.items == NULL) return NULL;
            memcpy(kl->u.keylist.items, items, n * sizeof(IbmiIrExpr *));
            kl->u.keylist.n_items = n;
            return kl;
        }
        if (*ec->p != ')') {
            ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                             "Missing closing ')' in expression");
            return NULL;
        }
        ec->p++;
        return first;
    }

    /* Date/time literals d'YYYY-MM-DD', t'HH.MM.SS', z'...' */
    if ((ec->p[0] == 'd' || ec->p[0] == 'D' || ec->p[0] == 't' || ec->p[0] == 'T'
            || ec->p[0] == 'z' || ec->p[0] == 'Z') && ec->p[1] == '\'') {
        char kind_ch = (char)toupper((unsigned char)ec->p[0]);
        char lit[128];
        IbmiIrExpr *e;
        ec->p++;
        if (fe_read_quoted(&ec->p, lit, sizeof(lit)) != 0) {
            ibmi_ir_add_diag(ec->fp->m, "RNF0312", 30, ec->line, ec->file,
                             "Unterminated date/time literal");
            return NULL;
        }
        e = fe_new_expr(ec, IBMI_IR_EXPR_STR_LIT);
        if (e == NULL) return NULL;
        e->u.str_lit.data = ibmi_ir_strdup(ec->fp->m, lit);
        e->u.str_lit.len = strlen(lit);
        if (kind_ch == 'D') {
            e->type.kind = IBMI_IR_TY_DATE;
            e->type.length = 10u;
            fe_copy_str(e->type.fmt, sizeof(e->type.fmt), "*ISO");
        } else if (kind_ch == 'T') {
            e->type.kind = IBMI_IR_TY_TIME;
            e->type.length = 8u;
        } else {
            e->type.kind = IBMI_IR_TY_TIMESTAMP;
            e->type.length = 26u;
        }
        return e;
    }

    /* String literal */
    if (*ec->p == '\'') {
        char lit[1024];
        IbmiIrExpr *e;
        if (fe_read_quoted(&ec->p, lit, sizeof(lit)) != 0) {
            ibmi_ir_add_diag(ec->fp->m, "RNF0312", 30, ec->line, ec->file,
                             "Unterminated string literal");
            return NULL;
        }
        e = fe_new_expr(ec, IBMI_IR_EXPR_STR_LIT);
        if (e == NULL) return NULL;
        e->u.str_lit.data = ibmi_ir_strdup(ec->fp->m, lit);
        e->u.str_lit.len = strlen(lit);
        e->type.kind = IBMI_IR_TY_CHAR;
        e->type.length = (uint32_t)(e->u.str_lit.len > 0u ? e->u.str_lit.len : 1u);
        return e;
    }

    /* Numeric literal (up to 38 exact digits via 128-bit runtime decimals) */
    if (isdigit((unsigned char)*ec->p)
            || (*ec->p == '.' && isdigit((unsigned char)ec->p[1]))) {
        const char *lit_start = ec->p;
        int64_t val = 0;
        int overflow_i64 = 0;
        uint32_t scale = 0u, digs = 0u;
        IbmiIrExpr *e;
        while (isdigit((unsigned char)*ec->p)) {
            if (digs >= 38u) {
                ibmi_ir_add_diag(ec->fp->m, "RNF0524", 30, ec->line, ec->file,
                                 "Numeric literal overflow (>38 digits)");
                return NULL;
            }
            if (!overflow_i64) {
                if (val > (INT64_MAX - 9) / 10) {
                    overflow_i64 = 1;
                } else {
                    val = val * 10 + (*ec->p - '0');
                }
            }
            digs++;
            ec->p++;
        }
        if (*ec->p == '.') {
            ec->p++;
            while (isdigit((unsigned char)*ec->p)) {
                if (digs >= 38u) {
                    ibmi_ir_add_diag(ec->fp->m, "RNF0524", 30, ec->line, ec->file,
                                     "Numeric literal overflow (>38 digits)");
                    return NULL;
                }
                if (!overflow_i64) {
                    if (val > (INT64_MAX - 9) / 10) {
                        overflow_i64 = 1;
                    } else {
                        val = val * 10 + (*ec->p - '0');
                    }
                }
                scale++;
                digs++;
                ec->p++;
            }
        }
        e = fe_new_expr(ec, IBMI_IR_EXPR_INT_LIT);
        if (e == NULL) return NULL;
        e->u.int_lit.val = overflow_i64 ? 0 : val;
        e->u.int_lit.scale = scale;
        e->u.int_lit.raw_text = (overflow_i64 || digs > 18u)
                                ? ibmi_ir_strndup(ec->fp->m, lit_start,
                                                  (size_t)(ec->p - lit_start))
                                : NULL;
        e->type.kind = (scale > 0u || overflow_i64 || digs > 18u)
                       ? IBMI_IR_TY_PACKED : IBMI_IR_TY_INT;
        e->type.digits = digs > 0u ? digs : 1u;
        e->type.scale = scale;
        return e;
    }

    /* Special values & indicators: *ON, *OFF, *BLANKS, *ZEROS, *LOVAL, *HIVAL,
     * *START, *END, *INLR, *IN01..*IN99, *IN(idx), *INKA..*INKY */
    if (*ec->p == '*') {
        char sp[32];
        size_t sl = 0u;
        IbmiIrExpr *e;
        ec->p++;
        while (fe_is_id_char(*ec->p) && sl + 1u < sizeof(sp)) {
            sp[sl++] = (char)toupper((unsigned char)*ec->p++);
        }
        sp[sl] = '\0';

        if (fe_eq_ci(sp, "ON") || fe_eq_ci(sp, "OFF")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_BOOL_LIT);
            if (e == NULL) return NULL;
            e->u.bool_lit.val = fe_eq_ci(sp, "ON") ? 1 : 0;
            e->type.kind = IBMI_IR_TY_IND;
            return e;
        }
        if (fe_eq_ci(sp, "BLANK") || fe_eq_ci(sp, "BLANKS")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = IBMI_IR_FIG_BLANK;
            e->type.kind = IBMI_IR_TY_CHAR;
            e->type.length = 1u;
            return e;
        }
        if (fe_eq_ci(sp, "ZERO") || fe_eq_ci(sp, "ZEROS")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = IBMI_IR_FIG_ZERO;
            e->type.kind = IBMI_IR_TY_INT;
            e->type.digits = 10u;
            return e;
        }
        if (fe_eq_ci(sp, "LOVAL") || fe_eq_ci(sp, "HIVAL")
                || fe_eq_ci(sp, "START") || fe_eq_ci(sp, "END")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            if (fe_eq_ci(sp, "LOVAL")) e->u.fig.kind = IBMI_IR_FIG_LOVAL;
            else if (fe_eq_ci(sp, "HIVAL")) e->u.fig.kind = IBMI_IR_FIG_HIVAL;
            else if (fe_eq_ci(sp, "START")) e->u.fig.kind = IBMI_IR_FIG_START;
            else e->u.fig.kind = IBMI_IR_FIG_END;
            e->type.kind = IBMI_IR_TY_INT;
            return e;
        }
        if (fe_eq_ci(sp, "ALL") && *ec->p == '\'') {
            char lit[128];
            if (fe_read_quoted(&ec->p, lit, sizeof(lit)) != 0) {
                ibmi_ir_add_diag(ec->fp->m, "RNF0312", 30, ec->line, ec->file,
                                 "Unterminated *ALL literal");
                return NULL;
            }
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = IBMI_IR_FIG_ALL;
            e->u.fig.all_str = ibmi_ir_strdup(ec->fp->m, lit);
            e->type.kind = IBMI_IR_TY_CHAR;
            e->type.length = (uint32_t)strlen(lit);
            return e;
        }
        if (fe_eq_ci(sp, "USER")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = IBMI_IR_FIG_USER;
            e->type.kind = IBMI_IR_TY_CHAR;
            e->type.length = 10u;
            return e;
        }
        if (fe_eq_ci(sp, "YEAR") || fe_eq_ci(sp, "MONTH") || fe_eq_ci(sp, "DAY")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = fe_eq_ci(sp, "YEAR") ? IBMI_IR_FIG_YEAR
                          : (fe_eq_ci(sp, "MONTH") ? IBMI_IR_FIG_MONTH : IBMI_IR_FIG_DAY);
            e->type.kind = IBMI_IR_TY_INT;
            e->type.digits = fe_eq_ci(sp, "YEAR") ? 4u : 2u;
            return e;
        }
        if (fe_eq_ci(sp, "NULL")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = IBMI_IR_FIG_NULL;
            e->type.kind = IBMI_IR_TY_INT;
            e->type.digits = 20u;
            return e;
        }
        if (fe_eq_ci(sp, "NEXT")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = IBMI_IR_FIG_NEXT;
            e->type.kind = IBMI_IR_TY_INT;
            e->type.digits = 10u;
            return e;
        }
        if (fe_eq_ci(sp, "DATE")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
            if (e == NULL) return NULL;
            e->u.fig.kind = IBMI_IR_FIG_DATE8;
            e->type.kind = IBMI_IR_TY_INT;
            e->type.digits = 8u;
            return e;
        }
        if (fe_eq_ci(sp, "INLR")) {
            e = fe_new_expr(ec, IBMI_IR_EXPR_IND);
            if (e == NULL) return NULL;
            e->u.ind.ind_num = 0;
            e->type.kind = IBMI_IR_TY_IND;
            return e;
        }
        if (fe_eq_ci(sp, "IN") && *ec->p == '(') {
            IbmiIrExpr *idx;
            ec->p++;
            idx = fe_parse_expr_or(ec);
            if (idx == NULL) return NULL;
            fe_skip_ws(&ec->p);
            if (*ec->p != ')') {
                ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                 "Expected ')' after *IN(index)");
                return NULL;
            }
            ec->p++;
            e = fe_new_expr(ec, IBMI_IR_EXPR_IND);
            if (e == NULL) return NULL;
            e->u.ind.ind_num = -1;
            e->u.ind.index = idx;
            e->type.kind = IBMI_IR_TY_IND;
            return e;
        }
        if (strlen(sp) == 4u && sp[0] == 'I' && sp[1] == 'N'
                && isdigit((unsigned char)sp[2]) && isdigit((unsigned char)sp[3])) {
            int num = (sp[2] - '0') * 10 + (sp[3] - '0');
            if (num >= 1 && num <= 99) {
                e = fe_new_expr(ec, IBMI_IR_EXPR_IND);
                if (e == NULL) return NULL;
                e->u.ind.ind_num = num;
                e->type.kind = IBMI_IR_TY_IND;
                return e;
            }
        }
        if (strlen(sp) == 4u && sp[0] == 'I' && sp[1] == 'N' && sp[2] == 'K') {
            int fnum = fe_ink_letter_to_num(sp[3]);
            if (fnum >= 1 && fnum <= 24) {
                e = fe_new_expr(ec, IBMI_IR_EXPR_IND);
                if (e == NULL) return NULL;
                e->u.ind.ind_num = 100 + fnum; /* 101..124 = *INKA..*INKY */
                e->type.kind = IBMI_IR_TY_IND;
                return e;
            }
        }
        if (strlen(sp) == 4u && sp[0] == 'I' && sp[1] == 'N' && sp[2] == 'O') {
            int oidx = -1;
            if (sp[3] >= 'A' && sp[3] <= 'G') oidx = sp[3] - 'A';
            else if (sp[3] == 'V') oidx = 7;
            if (oidx >= 0) {
                e = fe_new_expr(ec, IBMI_IR_EXPR_IND);
                if (e == NULL) return NULL;
                e->u.ind.ind_num = 130 + oidx; /* 130..137 = *INOA..*INOG, *INOV */
                e->type.kind = IBMI_IR_TY_IND;
                return e;
            }
        }
        ibmi_ir_add_diag(ec->fp->m, "RNF7030", 30, ec->line, ec->file,
                         "Unsupported special value '*%s'", sp);
        return NULL;
    }

    /* Built-in function %BIF(...) */
    if (*ec->p == '%') {
        return fe_parse_bif(ec);
    }

    /* Hex literal: x'31' / X'F1' */
    if ((*ec->p == 'x' || *ec->p == 'X') && ec->p[1] == '\'') {
        char hex_s[512];
        char bytes[256];
        size_t hlen, bi = 0u, hi;
        IbmiIrExpr *e;
        ec->p++; /* skip x/X */
        if (fe_read_quoted(&ec->p, hex_s, sizeof(hex_s)) != 0) {
            ibmi_ir_add_diag(ec->fp->m, "RNF0312", 30, ec->line, ec->file,
                             "Unterminated hex literal");
            return NULL;
        }
        hlen = strlen(hex_s);
        if (hlen == 0u || (hlen % 2u) != 0u || hlen / 2u >= sizeof(bytes)) {
            ibmi_ir_add_diag(ec->fp->m, "RNF0312", 30, ec->line, ec->file,
                             "Invalid hex literal X'%s'", hex_s);
            return NULL;
        }
        for (hi = 0u; hi < hlen; hi += 2u) {
            int d1 = -1, d2 = -1;
            char c1 = hex_s[hi], c2 = hex_s[hi + 1u];
            if (c1 >= '0' && c1 <= '9') d1 = c1 - '0';
            else if (c1 >= 'a' && c1 <= 'f') d1 = c1 - 'a' + 10;
            else if (c1 >= 'A' && c1 <= 'F') d1 = c1 - 'A' + 10;
            if (c2 >= '0' && c2 <= '9') d2 = c2 - '0';
            else if (c2 >= 'a' && c2 <= 'f') d2 = c2 - 'a' + 10;
            else if (c2 >= 'A' && c2 <= 'F') d2 = c2 - 'A' + 10;
            if (d1 < 0 || d2 < 0) {
                ibmi_ir_add_diag(ec->fp->m, "RNF0312", 30, ec->line, ec->file,
                                 "Invalid hex digit in X'%s'", hex_s);
                return NULL;
            }
            bytes[bi++] = (char)((d1 << 4) | d2);
        }
        bytes[bi] = '\0';
        e = fe_new_expr(ec, IBMI_IR_EXPR_STR_LIT);
        if (e == NULL) return NULL;
        e->u.str_lit.data = ibmi_ir_strndup(ec->fp->m, bytes, bi);
        e->u.str_lit.len = bi;
        e->type.kind = IBMI_IR_TY_CHAR;
        e->type.length = (uint32_t)bi;
        return e;
    }

    /* Identifier: variable, qualified DS.field, array(i), or function call proc(args) */
    if (fe_is_id_start(*ec->p)) {
        char id[IBMI_IR_MAX_NAME];
        const IbmiIrVar *v;
        const IbmiIrDs *ds;
        const IbmiIrProto *pr;
        const IbmiIrProc *proc;

        (void)fe_read_ident(&ec->p, id, sizeof(id));
        fe_skip_ws(&ec->p);

        v = ibmi_ir_find_var(ec->fp->m, ec->fp->cur_proc, id);
        ds = ibmi_ir_find_ds(ec->fp->m, ec->fp->cur_proc, id);
        pr = ibmi_ir_find_proto(ec->fp->m, id);
        proc = ibmi_ir_find_proc(ec->fp->m, id);

        /* Function call: known proto or proc followed by '(' (and not an array var) */
        if (*ec->p == '(' && (pr != NULL || proc != NULL)
                && (v == NULL || v->dim == 0u) && (ds == NULL || ds->dim == 0u)) {
            IbmiIrExpr *args[16];
            size_t n_args = 0u;
            IbmiIrExpr *ce;
            ec->p++;
            fe_skip_ws(&ec->p);
            if (*ec->p != ')') {
                for (;;) {
                    if (n_args >= 16u) {
                        ibmi_ir_add_diag(ec->fp->m, "RNF7535", 30, ec->line, ec->file,
                                         "Too many arguments in call to %s", id);
                        return NULL;
                    }
                    args[n_args] = fe_parse_expr_or(ec);
                    if (args[n_args] == NULL) return NULL;
                    n_args++;
                    fe_skip_ws(&ec->p);
                    if (*ec->p == ':') { ec->p++; continue; }
                    break;
                }
            }
            if (*ec->p != ')') {
                ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                 "Expected ')' in call to %s", id);
                return NULL;
            }
            ec->p++;
            ce = fe_new_expr(ec, IBMI_IR_EXPR_CALL);
            if (ce == NULL) return NULL;
            fe_copy_str(ce->u.call.callee, sizeof(ce->u.call.callee), id);
            if (n_args > 0u) {
                ce->u.call.args = (IbmiIrExpr **)ibmi_ir_alloc(ec->fp->m, n_args * sizeof(IbmiIrExpr *));
                if (ce->u.call.args == NULL) return NULL;
                memcpy(ce->u.call.args, args, n_args * sizeof(IbmiIrExpr *));
                ce->u.call.n_args = n_args;
            }
            if (pr != NULL) ce->type = pr->ret_type;
            else if (proc != NULL) ce->type = proc->ret_type;
            return ce;
        }

        /* Variable or Data Structure reference */
        if (v == NULL && ds == NULL) {
            /* Built-in RPG job-date reserved words: UDATE, UMONTH, UDAY, UYEAR */
            if (fe_eq_ci(id, "UDATE") || fe_eq_ci(id, "UMONTH")
                    || fe_eq_ci(id, "UDAY") || fe_eq_ci(id, "UYEAR")) {
                IbmiIrExpr *fe = fe_new_expr(ec, IBMI_IR_EXPR_FIG_CONST);
                if (fe == NULL) return NULL;
                if (fe_eq_ci(id, "UDATE")) {
                    fe->u.fig.kind = IBMI_IR_FIG_UDATE;
                    fe->type.digits = 6u;
                } else if (fe_eq_ci(id, "UMONTH")) {
                    fe->u.fig.kind = IBMI_IR_FIG_MONTH;
                    fe->type.digits = 2u;
                } else if (fe_eq_ci(id, "UDAY")) {
                    fe->u.fig.kind = IBMI_IR_FIG_DAY;
                    fe->type.digits = 2u;
                } else {
                    fe->u.fig.kind = IBMI_IR_FIG_YEAR;
                    fe->type.digits = 2u;
                }
                fe->type.kind = IBMI_IR_TY_INT;
                return fe;
            }
            ibmi_ir_add_diag(ec->fp->m, "RNF7030", 30, ec->line, ec->file,
                             "The name or indicator %s is not defined", id);
            return NULL;
        }
        {
            IbmiIrExpr *ve = fe_new_expr(ec, IBMI_IR_EXPR_VAR);
            if (ve == NULL) return NULL;
            fe_copy_str(ve->u.var.name, sizeof(ve->u.var.name), id);
            if (v != NULL) {
                ve->type = v->type;
                if (ve->type.like_ref[0] != '\0') {
                    (void)fe_resolve_one_like(ec->fp, ec->fp->cur_proc, &ve->type);
                }
            } else {
                ve->type.kind = IBMI_IR_TY_DS;
                ve->type.length = ds->byte_size;
                fe_copy_str(ve->type.ds_name, sizeof(ve->type.ds_name), ds->name);
            }

            /* Optional subscript (i) or substring shorthand str(pos:len) */
            if (*ec->p == '(') {
                IbmiIrExpr *sub1;
                ec->p++;
                sub1 = fe_parse_expr_or(ec);
                if (sub1 == NULL) return NULL;
                fe_skip_ws(&ec->p);
                if (*ec->p == ':' && ibmi_ir_type_is_string(&ve->type)) {
                    IbmiIrExpr *sub2;
                    IbmiIrExpr *se;
                    ec->p++;
                    sub2 = fe_parse_expr_or(ec);
                    if (sub2 == NULL) return NULL;
                    fe_skip_ws(&ec->p);
                    if (*ec->p != ')') {
                        ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                         "Expected ')' after substring on %s", id);
                        return NULL;
                    }
                    ec->p++;
                    fe_skip_ws(&ec->p);
                    se = fe_new_expr(ec, IBMI_IR_EXPR_BIF);
                    if (se == NULL) return NULL;
                    se->u.bif.kind = IBMI_IR_BIF_SUBST;
                    se->u.bif.args = (IbmiIrExpr **)ibmi_ir_alloc(ec->fp->m, 3u * sizeof(IbmiIrExpr *));
                    if (se->u.bif.args == NULL) return NULL;
                    se->u.bif.args[0] = ve;
                    se->u.bif.args[1] = sub1;
                    se->u.bif.args[2] = sub2;
                    se->u.bif.n_args = 3u;
                    se->type.kind = IBMI_IR_TY_CHAR;
                    se->type.length = ve->type.length;
                    return se;
                }
                ve->u.var.index = sub1;
                if (*ec->p != ')') {
                    ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                     "Expected ')' after array subscript on %s", id);
                    return NULL;
                }
                ec->p++;
                fe_skip_ws(&ec->p);
            }

            /* Optional qualified subfield .FIELD[(j)] */
            if (*ec->p == '.') {
                char fld[IBMI_IR_MAX_NAME];
                const IbmiIrDs *target_ds = ds;
                const IbmiIrDsField *dsf;
                ec->p++;
                if (fe_read_ident(&ec->p, fld, sizeof(fld)) != 0) {
                    ibmi_ir_add_diag(ec->fp->m, "RNF7503", 30, ec->line, ec->file,
                                     "Expected subfield name after '%s.'", id);
                    return NULL;
                }
                if (target_ds == NULL && v != NULL && v->type.kind == IBMI_IR_TY_DS) {
                    target_ds = ibmi_ir_find_ds(ec->fp->m, ec->fp->cur_proc, v->type.ds_name);
                }
                dsf = fe_find_ds_field(target_ds, fld);
                if (dsf == NULL) {
                    ibmi_ir_add_diag(ec->fp->m, "RNF7030", 30, ec->line, ec->file,
                                     "Subfield %s is not defined in %s", fld, id);
                    return NULL;
                }
                fe_copy_str(ve->u.var.field, sizeof(ve->u.var.field), dsf->name);
                ve->type = dsf->type;
                fe_skip_ws(&ec->p);
                if (*ec->p == '(') {
                    ec->p++;
                    ve->u.var.field_index = fe_parse_expr_or(ec);
                    if (ve->u.var.field_index == NULL) return NULL;
                    fe_skip_ws(&ec->p);
                    if (*ec->p != ')') {
                        ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                         "Expected ')' after subfield subscript");
                        return NULL;
                    }
                    ec->p++;
                }
                fe_skip_ws(&ec->p);
                /* Multi-level nested qualified subfields: ds.subds[(j)].leaf[(k)]... */
                while (*ec->p == '.' && ve->u.var.n_sub_fields < 4u) {
                    char sfld[IBMI_IR_MAX_NAME];
                    const IbmiIrDs *sub_ds = NULL;
                    const IbmiIrDsField *sfs;
                    size_t si_idx = ve->u.var.n_sub_fields;
                    ec->p++;
                    if (fe_read_ident(&ec->p, sfld, sizeof(sfld)) != 0) {
                        ibmi_ir_add_diag(ec->fp->m, "RNF7503", 30, ec->line, ec->file,
                                         "Expected subfield name after '.' in %s", id);
                        return NULL;
                    }
                    if (ve->type.kind == IBMI_IR_TY_DS && ve->type.ds_name[0] != '\0') {
                        sub_ds = ibmi_ir_find_ds(ec->fp->m, ec->fp->cur_proc, ve->type.ds_name);
                    }
                    sfs = fe_find_ds_field(sub_ds, sfld);
                    if (sfs == NULL) {
                        ibmi_ir_add_diag(ec->fp->m, "RNF7030", 30, ec->line, ec->file,
                                         "Subfield %s is not defined in %s", sfld,
                                         ve->type.ds_name[0] ? ve->type.ds_name : id);
                        return NULL;
                    }
                    fe_copy_str(ve->u.var.sub_fields[si_idx],
                                sizeof(ve->u.var.sub_fields[si_idx]), sfs->name);
                    ve->u.var.sub_indices[si_idx] = NULL;
                    ve->u.var.n_sub_fields++;
                    ve->type = sfs->type;
                    fe_skip_ws(&ec->p);
                    if (*ec->p == '(') {
                        ec->p++;
                        ve->u.var.sub_indices[si_idx] = fe_parse_expr_or(ec);
                        if (ve->u.var.sub_indices[si_idx] == NULL) return NULL;
                        fe_skip_ws(&ec->p);
                        if (*ec->p != ')') {
                            ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                                             "Expected ')' after subscript on %s", sfld);
                            return NULL;
                        }
                        ec->p++;
                        fe_skip_ws(&ec->p);
                    }
                }
            }
            return ve;
        }
    }

    ibmi_ir_add_diag(ec->fp->m, "RNF7421", 30, ec->line, ec->file,
                     "Unexpected token '%c' in expression", *ec->p);
    return NULL;
}

static IbmiIrExpr *fe_parse_unary(FeExprCtx *ec)
{
    fe_skip_ws(&ec->p);
    if (*ec->p == '-' || *ec->p == '+') {
        IbmiIrUnaryOp op = (*ec->p == '-') ? IBMI_IR_UOP_NEG : IBMI_IR_UOP_POS;
        IbmiIrExpr *sub, *e;
        ec->p++;
        sub = fe_parse_unary(ec);
        if (sub == NULL) return NULL;
        e = fe_new_expr(ec, IBMI_IR_EXPR_UNARY);
        if (e == NULL) return NULL;
        e->u.unary.op = op;
        e->u.unary.operand = sub;
        e->type = sub->type;
        return e;
    }
    if (fe_starts_ci(ec->p, "NOT") && !fe_is_id_char(ec->p[3])) {
        IbmiIrExpr *sub, *e;
        ec->p += 3;
        sub = fe_parse_unary(ec);
        if (sub == NULL) return NULL;
        e = fe_new_expr(ec, IBMI_IR_EXPR_UNARY);
        if (e == NULL) return NULL;
        e->u.unary.op = IBMI_IR_UOP_NOT;
        e->u.unary.operand = sub;
        e->type.kind = IBMI_IR_TY_IND;
        return e;
    }
    return fe_parse_primary(ec);
}

static IbmiIrExpr *fe_parse_mul(FeExprCtx *ec)
{
    IbmiIrExpr *lhs = fe_parse_unary(ec);
    if (lhs == NULL) return NULL;
    for (;;) {
        IbmiIrBinaryOp op;
        IbmiIrExpr *rhs, *b;
        fe_skip_ws(&ec->p);
        if (*ec->p == '*') op = IBMI_IR_BOP_MUL;
        else if (*ec->p == '/') op = IBMI_IR_BOP_DIV;
        else break;
        ec->p++;
        rhs = fe_parse_unary(ec);
        if (rhs == NULL) return NULL;
        b = fe_new_expr(ec, IBMI_IR_EXPR_BINARY);
        if (b == NULL) return NULL;
        b->u.binary.op = op;
        b->u.binary.lhs = lhs;
        b->u.binary.rhs = rhs;
        b->type.kind = IBMI_IR_TY_PACKED;
        {
            uint32_t l_s = lhs->type.scale;
            uint32_t r_s = rhs->type.scale;
            uint32_t l_d = (lhs->type.digits > 0u && lhs->type.digits >= l_s) ? lhs->type.digits : (l_s + 15u);
            uint32_t r_d = (rhs->type.digits > 0u && rhs->type.digits >= r_s) ? rhs->type.digits : (r_s + 15u);
            uint32_t l_int = l_d - l_s;
            uint32_t r_int = r_d - r_s;
            if (op == IBMI_IR_BOP_MUL) {
                uint32_t int_p = l_int + r_int;
                uint32_t raw_s = l_s + r_s;
                if (int_p + raw_s <= 34u) {
                    b->type.digits = int_p + raw_s;
                    b->type.scale = raw_s;
                } else {
                    uint32_t floor_s = l_s > r_s ? l_s : r_s;
                    uint32_t min_s = raw_s < 6u ? raw_s : 6u;
                    uint32_t max_s = (int_p < 34u) ? (34u - int_p) : 0u;
                    if (floor_s > 12u) floor_s = 12u;
                    if (min_s < floor_s) min_s = floor_s;
                    if (min_s > raw_s) min_s = raw_s;
                    b->type.scale = raw_s < max_s ? raw_s : max_s;
                    if (b->type.scale < min_s) b->type.scale = min_s;
                    b->type.digits = 34u;
                }
            } else {
                /* IBM i RPG natural intermediate division precision:
                 * integer digits of quotient <= (L1 - D1) + D2; remaining digits
                 * out of 31 (capped at 30 fractional digits for 128-bit headroom,
                 * with a fractional floor so wide operands never collapse to scale 0). */
                uint32_t int_q = l_int + r_s;
                uint32_t target_digs = 31u;
                uint32_t dr = (int_q < target_digs) ? (target_digs - int_q) : 0u;
                uint32_t min_dr = l_s > 6u ? (l_s < 12u ? l_s : 12u) : 6u;
                if (dr < min_dr) dr = min_dr;
                if (dr > 30u) dr = 30u;
                b->type.scale = dr;
                b->type.digits = int_q + dr;
                if (b->type.digits > 34u) b->type.digits = 34u;
            }
        }
        lhs = b;
    }
    return lhs;
}

static IbmiIrExpr *fe_parse_add(FeExprCtx *ec)
{
    IbmiIrExpr *lhs = fe_parse_mul(ec);
    if (lhs == NULL) return NULL;
    for (;;) {
        IbmiIrBinaryOp op;
        IbmiIrExpr *rhs, *b;
        fe_skip_ws(&ec->p);
        if (*ec->p == '+') op = IBMI_IR_BOP_ADD;
        else if (*ec->p == '-') op = IBMI_IR_BOP_SUB;
        else break;
        ec->p++;
        rhs = fe_parse_mul(ec);
        if (rhs == NULL) return NULL;
        b = fe_new_expr(ec, IBMI_IR_EXPR_BINARY);
        if (b == NULL) return NULL;
        b->u.binary.op = op;
        b->u.binary.lhs = lhs;
        b->u.binary.rhs = rhs;
        if (lhs->type.kind == IBMI_IR_TY_DATE
                && rhs->kind == IBMI_IR_EXPR_BIF
                && (rhs->u.bif.kind == IBMI_IR_BIF_DAYS
                    || rhs->u.bif.kind == IBMI_IR_BIF_MONTHS
                    || rhs->u.bif.kind == IBMI_IR_BIF_YEARS)) {
            b->type = lhs->type;
        } else if (ibmi_ir_type_is_string(&lhs->type) || ibmi_ir_type_is_string(&rhs->type)
                || lhs->type.kind == IBMI_IR_TY_DS || rhs->type.kind == IBMI_IR_TY_DS) {
            b->type.kind = IBMI_IR_TY_VARCHAR;
            b->type.length = 512u;
        } else {
            uint32_t l_s = lhs->type.scale;
            uint32_t r_s = rhs->type.scale;
            uint32_t l_d = (lhs->type.digits > 0u && lhs->type.digits >= l_s) ? lhs->type.digits : (l_s + 15u);
            uint32_t r_d = (rhs->type.digits > 0u && rhs->type.digits >= r_s) ? rhs->type.digits : (r_s + 15u);
            uint32_t l_int = l_d - l_s;
            uint32_t r_int = r_d - r_s;
            uint32_t int_r = (l_int > r_int ? l_int : r_int) + 1u;
            uint32_t ms = l_s > r_s ? l_s : r_s;
            if (int_r + ms > 34u) {
                uint32_t max_s = (int_r < 34u) ? (34u - int_r) : 0u;
                uint32_t min_s = ms < 6u ? ms : 6u;
                if (max_s < min_s) max_s = min_s;
                ms = max_s;
            }
            b->type.kind = (ms > 0u) ? IBMI_IR_TY_PACKED : IBMI_IR_TY_INT;
            b->type.scale = ms;
            b->type.digits = int_r + ms;
            if (b->type.digits > 34u) b->type.digits = 34u;
        }
        lhs = b;
    }
    return lhs;
}

static IbmiIrExpr *fe_parse_cmp(FeExprCtx *ec)
{
    IbmiIrExpr *lhs = fe_parse_add(ec);
    IbmiIrBinaryOp op;
    int has_op = 0;
    if (lhs == NULL) return NULL;
    fe_skip_ws(&ec->p);
    if (ec->p[0] == '<' && ec->p[1] == '>') { op = IBMI_IR_BOP_NE; ec->p += 2; has_op = 1; }
    else if (ec->p[0] == '!' && ec->p[1] == '=') { op = IBMI_IR_BOP_NE; ec->p += 2; has_op = 1; }
    else if (ec->p[0] == '<' && ec->p[1] == '=') { op = IBMI_IR_BOP_LE; ec->p += 2; has_op = 1; }
    else if (ec->p[0] == '>' && ec->p[1] == '=') { op = IBMI_IR_BOP_GE; ec->p += 2; has_op = 1; }
    else if (ec->p[0] == '=') { op = IBMI_IR_BOP_EQ; ec->p += 1; has_op = 1; }
    else if (ec->p[0] == '<') { op = IBMI_IR_BOP_LT; ec->p += 1; has_op = 1; }
    else if (ec->p[0] == '>') { op = IBMI_IR_BOP_GT; ec->p += 1; has_op = 1; }
    /* RPG 7.4 membership operator: expr IN array -> %LOOKUP(expr : array) > 0 */
    if (!has_op && fe_starts_ci(ec->p, "IN") && !fe_is_id_char(ec->p[2])) {
        IbmiIrExpr *rhs, *lk, *z, *cmp;
        ec->p += 2;
        rhs = fe_parse_add(ec);
        if (rhs == NULL) return NULL;
        lk = fe_new_expr(ec, IBMI_IR_EXPR_BIF);
        z = fe_new_expr(ec, IBMI_IR_EXPR_INT_LIT);
        cmp = fe_new_expr(ec, IBMI_IR_EXPR_BINARY);
        if (lk == NULL || z == NULL || cmp == NULL) return NULL;
        lk->u.bif.kind = IBMI_IR_BIF_LOOKUP;
        fe_copy_str(lk->u.bif.name, sizeof(lk->u.bif.name), "LOOKUP");
        lk->u.bif.args = (IbmiIrExpr **)ibmi_ir_alloc(ec->fp->m, 2u * sizeof(IbmiIrExpr *));
        if (lk->u.bif.args == NULL) return NULL;
        lk->u.bif.args[0] = lhs;
        lk->u.bif.args[1] = rhs;
        lk->u.bif.n_args = 2u;
        lk->type.kind = IBMI_IR_TY_INT;
        lk->type.digits = 10u;
        z->u.int_lit.val = 0;
        z->type.kind = IBMI_IR_TY_INT;
        z->type.digits = 10u;
        cmp->u.binary.op = IBMI_IR_BOP_GT;
        cmp->u.binary.lhs = lk;
        cmp->u.binary.rhs = z;
        cmp->type.kind = IBMI_IR_TY_IND;
        return cmp;
    }
    if (has_op) {
        IbmiIrExpr *rhs = fe_parse_add(ec);
        IbmiIrExpr *b;
        if (rhs == NULL) return NULL;
        b = fe_new_expr(ec, IBMI_IR_EXPR_BINARY);
        if (b == NULL) return NULL;
        b->u.binary.op = op;
        b->u.binary.lhs = lhs;
        b->u.binary.rhs = rhs;
        b->type.kind = IBMI_IR_TY_IND;
        return b;
    }
    return lhs;
}

static IbmiIrExpr *fe_parse_and(FeExprCtx *ec)
{
    IbmiIrExpr *lhs = fe_parse_cmp(ec);
    if (lhs == NULL) return NULL;
    for (;;) {
        IbmiIrExpr *rhs, *b;
        fe_skip_ws(&ec->p);
        if (!(fe_starts_ci(ec->p, "AND") && !fe_is_id_char(ec->p[3]))) break;
        ec->p += 3;
        rhs = fe_parse_cmp(ec);
        if (rhs == NULL) return NULL;
        b = fe_new_expr(ec, IBMI_IR_EXPR_BINARY);
        if (b == NULL) return NULL;
        b->u.binary.op = IBMI_IR_BOP_AND;
        b->u.binary.lhs = lhs;
        b->u.binary.rhs = rhs;
        b->type.kind = IBMI_IR_TY_IND;
        lhs = b;
    }
    return lhs;
}

static IbmiIrExpr *fe_parse_expr_or(FeExprCtx *ec)
{
    IbmiIrExpr *lhs = fe_parse_and(ec);
    if (lhs == NULL) return NULL;
    for (;;) {
        IbmiIrExpr *rhs, *b;
        fe_skip_ws(&ec->p);
        if (!(fe_starts_ci(ec->p, "OR") && !fe_is_id_char(ec->p[2]))) break;
        ec->p += 2;
        rhs = fe_parse_and(ec);
        if (rhs == NULL) return NULL;
        b = fe_new_expr(ec, IBMI_IR_EXPR_BINARY);
        if (b == NULL) return NULL;
        b->u.binary.op = IBMI_IR_BOP_OR;
        b->u.binary.lhs = lhs;
        b->u.binary.rhs = rhs;
        b->type.kind = IBMI_IR_TY_IND;
        lhs = b;
    }
    return lhs;
}

static IbmiIrExpr *fe_parse_full_expr(FeParser *fp, const char *text,
                                      const char *file, unsigned line)
{
    FeExprCtx ec;
    IbmiIrExpr *e;
    ec.fp = fp;
    ec.p = text;
    ec.file = file;
    ec.line = line;
    e = fe_parse_expr_or(&ec);
    if (e == NULL) return NULL;
    fe_skip_ws(&ec.p);
    if (*ec.p != '\0') {
        ibmi_ir_add_diag(fp->m, "RNF7421", 30, line, file,
                         "Unexpected trailing tokens '%s' in expression", ec.p);
        return NULL;
    }
    return e;
}

/* =========================================================================
 * Section 5: Type & Declaration Parsers (Free & Fixed)
 * ========================================================================= */

static int fe_finalize_ds(FeParser *fp, IbmiIrDs *ds,
                          const char *file, unsigned line);

static int fe_parse_type(FeParser *fp, const char **p, const char *file,
                         unsigned line, IbmiIrType *out)
{
    char tname[32];
    const char *save;
    memset(out, 0, sizeof(*out));
    fe_skip_ws(p);
    save = *p;
    if (fe_read_word(p, tname, sizeof(tname)) != 0) {
        *p = save;
        return -1;
    }
    fe_skip_ws(p);

    if (fe_eq_ci(tname, "IND")) {
        out->kind = IBMI_IR_TY_IND;
        out->length = 1u;
        return 0;
    }
    if (fe_eq_ci(tname, "DATE")) {
        out->kind = IBMI_IR_TY_DATE;
        out->length = 10u;
        fe_copy_str(out->fmt, sizeof(out->fmt), "*ISO");
        if (**p == '(') {
            char inner[32];
            if (fe_read_paren(p, inner, sizeof(inner)) == 0 && inner[0] != '\0') {
                fe_copy_upper(out->fmt, sizeof(out->fmt), inner);
            }
        }
        return 0;
    }
    if (fe_eq_ci(tname, "TIME")) {
        out->kind = IBMI_IR_TY_TIME;
        out->length = 8u;
        fe_copy_str(out->fmt, sizeof(out->fmt), "*ISO");
        if (**p == '(') {
            char inner[32];
            if (fe_read_paren(p, inner, sizeof(inner)) == 0 && inner[0] != '\0') {
                fe_copy_upper(out->fmt, sizeof(out->fmt), inner);
            }
        }
        return 0;
    }
    if (fe_eq_ci(tname, "TIMESTAMP")) {
        out->kind = IBMI_IR_TY_TIMESTAMP;
        out->length = 26u;
        if (**p == '(') {
            char inner[32];
            (void)fe_read_paren(p, inner, sizeof(inner));
        }
        return 0;
    }
    if (fe_eq_ci(tname, "INT") || fe_eq_ci(tname, "UNS")) {
        char inner[64];
        unsigned d;
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                    "Expected '(width)' after %s", tname);
        }
        d = (unsigned)strtoul(inner, NULL, 10);
        if (d != 3u && d != 5u && d != 10u && d != 20u) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                    "Invalid %s(%u) width (expected 3/5/10/20)", tname, d);
        }
        out->kind = IBMI_IR_TY_INT;
        out->digits = d;
        out->length = d;
        out->is_unsigned = fe_eq_ci(tname, "UNS") ? 1u : 0u;
        return 0;
    }
    if (fe_eq_ci(tname, "PACKED") || fe_eq_ci(tname, "ZONED")) {
        char inner[64];
        char *colon;
        unsigned d, s = 0u;
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                    "Expected '(digits[:scale])' after %s", tname);
        }
        colon = strchr(inner, ':');
        d = (unsigned)strtoul(inner, NULL, 10);
        if (colon != NULL) s = (unsigned)strtoul(colon + 1, NULL, 10);
        if (d < 1u || d > 31u || s > d) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                    "Invalid %s(%u:%u)", tname, d, s);
        }
        out->kind = fe_eq_ci(tname, "PACKED") ? IBMI_IR_TY_PACKED : IBMI_IR_TY_ZONED;
        out->digits = d;
        out->scale = s;
        return 0;
    }
    if (fe_eq_ci(tname, "CHAR") || fe_eq_ci(tname, "VARCHAR")) {
        char inner[64];
        unsigned n;
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                    "Expected '(len)' after %s", tname);
        }
        n = (unsigned)strtoul(inner, NULL, 10);
        if (n < 1u || n > 65535u) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                    "Invalid %s(%u) length", tname, n);
        }
        out->kind = fe_eq_ci(tname, "CHAR") ? IBMI_IR_TY_CHAR : IBMI_IR_TY_VARCHAR;
        out->length = n;
        return 0;
    }
    if (fe_eq_ci(tname, "LIKEREC")) {
        char inner[128], rfmt[IBMI_IR_MAX_NAME];
        char *colon;
        const IbmiIrDs *syn;
        char syn_name[IBMI_IR_MAX_NAME];
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Malformed LIKEREC(...)");
        }
        fe_copy_str(rfmt, sizeof(rfmt), inner);
        colon = strchr(rfmt, ':');
        if (colon != NULL) *colon = '\0';
        fe_trim_inplace(rfmt);
        fe_copy_upper(rfmt, sizeof(rfmt), rfmt);
        snprintf(syn_name, sizeof(syn_name), "LR_%.60s", rfmt);
        syn = ibmi_ir_find_ds(fp->m, NULL, syn_name);
        if (syn == NULL) {
            IbmiIrDs ds_tmp;
            memset(&ds_tmp, 0, sizeof(ds_tmp));
            fe_copy_str(ds_tmp.name, sizeof(ds_tmp.name), syn_name);
            ds_tmp.is_qualified = 1u;
            ds_tmp.is_template = 1u;
            ds_tmp.line = line;
            if (fe_introspect_likerec_ds(fp, &ds_tmp, inner, file, line) == 0) {
                IbmiIrDs *added = fe_add_ds(fp, NULL, &ds_tmp);
                if (added != NULL) {
                    (void)fe_finalize_ds(fp, added, file, line);
                    syn = added;
                }
            }
        }
        out->kind = IBMI_IR_TY_DS;
        fe_copy_str(out->ds_name, sizeof(out->ds_name), syn_name);
        out->length = (syn != NULL && syn->byte_size > 0u) ? syn->byte_size : 64u;
        return 0;
    }
    if (fe_eq_ci(tname, "LIKE")) {
        char inner[128];
        const IbmiIrVar *refv;
        const IbmiIrDs *refds;
        char *dot;
        int32_t like_delta = 0;
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Malformed LIKE(...)");
        }
        fe_trim_inplace(inner);
        /* Optional second argument LIKE(base : +delta | -delta) */
        {
            char *colon = strchr(inner, ':');
            if (colon != NULL) {
                char dstr[64];
                char *endp = NULL;
                long dv;
                *colon = '\0';
                fe_trim_inplace(inner);
                fe_copy_str(dstr, sizeof(dstr), colon + 1);
                fe_trim_inplace(dstr);
                dv = strtol(dstr, &endp, 10);
                if (dstr[0] == '\0' || endp == NULL || *endp != '\0') {
                    return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                            "Malformed LIKE length adjustment '%s'", dstr);
                }
                like_delta = (int32_t)dv;
            }
        }
        dot = strchr(inner, '.');
        if (dot != NULL) {
            char dsn[64], fldn[64];
            size_t dl = (size_t)(dot - inner);
            size_t fi;
            if (dl >= sizeof(dsn)) dl = sizeof(dsn) - 1u;
            memcpy(dsn, inner, dl);
            dsn[dl] = '\0';
            fe_trim_inplace(dsn);
            fe_copy_str(fldn, sizeof(fldn), dot + 1);
            fe_trim_inplace(fldn);
            refds = ibmi_ir_find_ds(fp->m, fp->cur_proc, dsn);
            if (refds != NULL) {
                for (fi = 0u; fi < refds->n_fields; fi++) {
                    if (fe_eq_ci(refds->fields[fi].name, fldn)) {
                        *out = refds->fields[fi].type;
                        fe_apply_like_delta(out, like_delta);
                        return 0;
                    }
                }
            }
        }
        refv = ibmi_ir_find_var(fp->m, fp->cur_proc, inner);
        if (refv != NULL) {
            *out = refv->type;
            fe_apply_like_delta(out, like_delta);
            return 0;
        }
        refds = ibmi_ir_find_ds(fp->m, fp->cur_proc, inner);
        if (refds != NULL) {
            out->kind = IBMI_IR_TY_DS;
            out->length = refds->byte_size;
            fe_copy_upper(out->ds_name, sizeof(out->ds_name), refds->name);
            return 0;
        }
        /* Defer forward LIKE(...) resolution until all module/procedure declarations are parsed */
        out->kind = IBMI_IR_TY_CHAR;
        out->length = 64u;
        out->like_delta = like_delta;
        fe_copy_upper(out->like_ref, sizeof(out->like_ref), inner);
        return 0;
    }
    if (fe_eq_ci(tname, "LIKEDS")) {
        char inner[64];
        const IbmiIrDs *ref;
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Malformed LIKEDS(...)");
        }
        out->kind = IBMI_IR_TY_DS;
        fe_copy_upper(out->ds_name, sizeof(out->ds_name), inner);
        ref = ibmi_ir_find_ds(fp->m, fp->cur_proc, out->ds_name);
        if (ref == NULL) ref = ibmi_ir_find_ds(fp->m, NULL, out->ds_name);
        if (ref != NULL) out->length = ref->byte_size;
        return 0;
    }
    if (fe_eq_ci(tname, "FLOAT")) {
        char inner[32];
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Malformed FLOAT(...)");
        }
        if (!fp->m->allow_unsupported) {
            return ibmi_ir_add_diag(fp->m, "RNF7499", 30, line, file,
                                    "FLOAT(%s) IEEE binary float is not implemented "
                                    "(use --allow-unsupported to approximate as PACKED(15:4))",
                                    inner);
        }
        (void)ibmi_ir_add_diag(fp->m, "RNF7499", 10, line, file,
                               "FLOAT(%s) approximated as PACKED(15:4) under --allow-unsupported",
                               inner);
        out->kind = IBMI_IR_TY_PACKED;
        out->digits = 15u;
        out->scale = 4u;
        return 0;
    }
    if (fe_eq_ci(tname, "POINTER")) {
        if (**p == '(') {
            char inner[64];
            (void)fe_read_paren(p, inner, sizeof(inner));
        }
        out->kind = IBMI_IR_TY_INT;
        out->digits = 20u;
        out->length = 20u;
        return 0;
    }
    if (fe_eq_ci(tname, "BINDEC")) {
        char inner[32];
        unsigned d = 9u, sc = 0u;
        if (fe_read_paren(p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Malformed BINDEC(...)");
        }
        {
            char *colon = strchr(inner, ':');
            if (colon != NULL) {
                *colon = '\0';
                sc = (unsigned)strtoul(colon + 1, NULL, 10);
            }
            d = (unsigned)strtoul(inner, NULL, 10);
        }
        out->kind = (sc > 0u) ? IBMI_IR_TY_PACKED : IBMI_IR_TY_INT;
        out->digits = d ? d : 9u;
        out->scale = sc;
        out->length = out->digits;
        return 0;
    }
    if (fe_eq_ci(tname, "*PROC")) {
        out->kind = IBMI_IR_TY_CHAR;
        out->length = 10u;
        return 0;
    }
    if (fe_eq_ci(tname, "*STATUS")) {
        out->kind = IBMI_IR_TY_ZONED;
        out->digits = 5u;
        out->scale = 0u;
        return 0;
    }
    if (fe_eq_ci(tname, "*PARMS")) {
        out->kind = IBMI_IR_TY_ZONED;
        out->digits = 3u;
        out->scale = 0u;
        return 0;
    }
    if (fe_eq_ci(tname, "*ROUTINE")) {
        out->kind = IBMI_IR_TY_CHAR;
        out->length = 8u;
        return 0;
    }
    *p = save;
    return -1;
}

static void fe_parse_ctl_opt(FeParser *fp, const char *p)
{
    char kw[32], inner[128];
    while (*p != '\0') {
        fe_skip_ws(&p);
        if (*p == '\0') break;
        if (fe_read_word(&p, kw, sizeof(kw)) != 0) { p++; continue; }
        inner[0] = '\0';
        fe_skip_ws(&p);
        if (*p == '(') (void)fe_read_paren(&p, inner, sizeof(inner));
        if (fe_eq_ci(kw, "DFTACTGRP") && fe_eq_ci(inner, "*NO")) {
            fp->m->ctl_opt.dftactgrp_no = 1u;
        } else if (fe_eq_ci(kw, "NOMAIN")) {
            fp->m->ctl_opt.nomain = 1u;
        } else if (fe_eq_ci(kw, "ACTGRP")) {
            fe_strip_quotes(inner);
            fe_trim_inplace(inner);
            fe_copy_upper(fp->m->ctl_opt.actgrp, sizeof(fp->m->ctl_opt.actgrp), inner);
        } else if (fe_eq_ci(kw, "BNDDIR")) {
            fe_copy_str(fp->m->ctl_opt.bnddir, sizeof(fp->m->ctl_opt.bnddir), inner);
        } else if (fe_eq_ci(kw, "MAIN")) {
            fe_copy_upper(fp->m->ctl_opt.main_proc, sizeof(fp->m->ctl_opt.main_proc), inner);
        } else if (fe_eq_ci(kw, "DATEDIT")) {
            fe_copy_str(fp->m->ctl_opt.datedit, sizeof(fp->m->ctl_opt.datedit), inner);
        } else if (fe_eq_ci(kw, "DATFMT")) {
            fe_copy_str(fp->m->ctl_opt.datfmt, sizeof(fp->m->ctl_opt.datfmt), inner);
        } else if (fe_eq_ci(kw, "OPTION")) {
            fe_copy_str(fp->m->ctl_opt.option_text, sizeof(fp->m->ctl_opt.option_text), inner);
        }
    }
}

static int fe_parse_dcl_f(FeParser *fp, const char *p, const char *file, unsigned line)
{
    char fname[IBMI_IR_MAX_NAME];
    IbmiIrFile *f;
    if (fe_read_ident(&p, fname, sizeof(fname)) != 0) {
        return ibmi_ir_add_diag(fp->m, "RNF2001", 30, line, file, "Expected file name after DCL-F");
    }
    if (fp->m->n_files >= IBMI_IR_MAX_FILES) {
        return ibmi_ir_add_diag(fp->m, "RNF0099", 30, line, file, "Too many DCL-F file declarations");
    }
    f = &fp->m->files[fp->m->n_files++];
    memset(f, 0, sizeof(*f));
    fe_copy_upper(f->name, sizeof(f->name), fname);
    f->kind = IBMI_IR_FILE_DISK;
    f->line = line;

    while (*p != '\0') {
        char kw[32], inner[256];
        fe_skip_ws(&p);
        if (*p == '\0') break;
        if (fe_read_word(&p, kw, sizeof(kw)) != 0) { p++; continue; }
        inner[0] = '\0';
        fe_skip_ws(&p);
        if (*p == '(') (void)fe_read_paren(&p, inner, sizeof(inner));

        if (fe_eq_ci(kw, "DISK")) {
            f->kind = IBMI_IR_FILE_DISK;
        } else if (fe_eq_ci(kw, "WORKSTN")) {
            f->kind = IBMI_IR_FILE_WORKSTN;
            f->usage |= IBMI_IR_USAGE_INPUT | IBMI_IR_USAGE_OUTPUT;
        } else if (fe_eq_ci(kw, "PRINTER")) {
            f->kind = IBMI_IR_FILE_PRINTER;
            f->usage |= IBMI_IR_USAGE_OUTPUT;
            if (inner[0] != '\0') {
                unsigned long cols = strtoul(inner, NULL, 10);
                if (cols > 0u && cols <= 65535u) {
                    f->page_cols = (uint16_t)cols;
                }
            }
        } else if (fe_eq_ci(kw, "OFLIND")) {
            fe_strip_quotes(inner);
            fe_trim_inplace(inner);
            fe_copy_upper(f->oflind, sizeof(f->oflind), inner);
        } else if (fe_eq_ci(kw, "COMMIT")) {
            f->commit_ctl = 1u;
        } else if (fe_eq_ci(kw, "KEYED")) {
            f->keyed = 1u;
        } else if (fe_eq_ci(kw, "USROPN")) {
            f->usropn = 1u;
        } else if (fe_eq_ci(kw, "USAGE")) {
            if (strstr(inner, "INPUT") || strstr(inner, "input")) f->usage |= IBMI_IR_USAGE_INPUT;
            if (strstr(inner, "OUTPUT") || strstr(inner, "output")) f->usage |= IBMI_IR_USAGE_OUTPUT;
            if (strstr(inner, "UPDATE") || strstr(inner, "update")) f->usage |= IBMI_IR_USAGE_UPDATE | IBMI_IR_USAGE_INPUT;
            if (strstr(inner, "DELETE") || strstr(inner, "delete")) f->usage |= IBMI_IR_USAGE_DELETE | IBMI_IR_USAGE_UPDATE;
        } else if (fe_eq_ci(kw, "EXTFILE")) {
            fe_strip_quotes(inner);
            fe_copy_upper(f->extfile, sizeof(f->extfile), inner);
        } else if (fe_eq_ci(kw, "RENAME")) {
            char *colon = strchr(inner, ':');
            if (colon != NULL) {
                *colon = '\0';
                fe_trim_inplace(inner);
                fe_trim_inplace(colon + 1);
                fe_copy_upper(f->record_fmt, sizeof(f->record_fmt), inner);
                fe_copy_upper(f->renamed_fmt, sizeof(f->renamed_fmt), colon + 1);
            }
        } else if (fe_eq_ci(kw, "SFILE")) {
            char *colon = strchr(inner, ':');
            if (colon != NULL && f->n_sfiles < IBMI_IR_MAX_SFILES) {
                *colon = '\0';
                fe_trim_inplace(inner);
                fe_trim_inplace(colon + 1);
                fe_copy_upper(f->sfiles[f->n_sfiles].sfl_fmt,
                              sizeof(f->sfiles[f->n_sfiles].sfl_fmt), inner);
                fe_copy_upper(f->sfiles[f->n_sfiles].rrn_var,
                              sizeof(f->sfiles[f->n_sfiles].rrn_var), colon + 1);
                f->n_sfiles++;
            }
        } else if (fe_eq_ci(kw, "INDDS")) {
            fe_copy_upper(f->indds_name, sizeof(f->indds_name), inner);
        } else if (fe_eq_ci(kw, "PREFIX")) {
            char *colon = strchr(inner, ':');
            if (colon != NULL) {
                *colon = '\0';
                fe_trim_inplace(colon + 1);
                f->prefix_strip = (uint8_t)strtoul(colon + 1, NULL, 10);
            }
            fe_trim_inplace(inner);
            fe_strip_quotes(inner);
            fe_copy_upper(f->prefix, sizeof(f->prefix), inner);
        }
    }
    if (f->usage == 0u) {
        if (f->kind == IBMI_IR_FILE_WORKSTN) {
            f->usage = IBMI_IR_USAGE_INPUT | IBMI_IR_USAGE_OUTPUT;
        } else if (f->kind == IBMI_IR_FILE_PRINTER) {
            f->usage = IBMI_IR_USAGE_OUTPUT;
        } else {
            f->usage = IBMI_IR_USAGE_INPUT;
        }
    }
    fe_introspect_file(fp, f);
    return 0;
}

static uint32_t fe_eval_dim_arg_ex(FeParser *fp, const char *inner, uint8_t *is_auto_out)
{
    char buf[128];
    char *endp = NULL;
    unsigned long n;
    const IbmiIrVar *cv;
    if (is_auto_out != NULL) *is_auto_out = 0u;
    if (inner == NULL || inner[0] == '\0') return 0u;
    fe_copy_str(buf, sizeof(buf), inner);
    fe_trim_inplace(buf);
    /* Support DIM(*AUTO:N) or DIM(*VAR:N) by taking max after ':' */
    if (buf[0] == '*') {
        if (fe_starts_ci(buf, "*AUTO") && is_auto_out != NULL) {
            *is_auto_out = 1u;
        }
        {
            char *colon = strchr(buf, ':');
            if (colon != NULL) {
                memmove(buf, colon + 1, strlen(colon + 1) + 1u);
                fe_trim_inplace(buf);
            }
        }
    }
    n = strtoul(buf, &endp, 10);
    if (endp != NULL && endp != buf && *endp == '\0') {
        return (uint32_t)n;
    }
    cv = ibmi_ir_find_var(fp->m, fp->cur_proc, buf);
    if (cv != NULL && cv->is_const && cv->init_expr != NULL
            && cv->init_expr->kind == IBMI_IR_EXPR_INT_LIT
            && cv->init_expr->u.int_lit.val > 0) {
        return (uint32_t)cv->init_expr->u.int_lit.val;
    }
    return 0u;
}

static uint32_t fe_eval_dim_arg(FeParser *fp, const char *inner)
{
    return fe_eval_dim_arg_ex(fp, inner, NULL);
}

/* Implicitly declare a basing pointer referenced by BASED(ptr) when not already defined. */
static void fe_ensure_based_ptr(FeParser *fp, const char *inner, unsigned line)
{
    char pname[IBMI_IR_MAX_NAME];
    IbmiIrVar pv;
    if (fp == NULL || inner == NULL || inner[0] == '\0') return;
    fe_copy_str(pname, sizeof(pname), inner);
    fe_trim_inplace(pname);
    if (pname[0] == '\0' || pname[0] == '*') return;
    if (ibmi_ir_find_var(fp->m, fp->cur_proc, pname) != NULL) return;
    if (ibmi_ir_find_ds(fp->m, fp->cur_proc, pname) != NULL) return;
    memset(&pv, 0, sizeof(pv));
    fe_copy_upper(pv.name, sizeof(pv.name), pname);
    pv.type.kind = IBMI_IR_TY_INT;
    pv.type.digits = 20u;
    pv.type.length = 20u;
    pv.param_idx = -1;
    pv.is_file_field = 1u; /* allow explicit subsequent dcl-s ptr pointer to upgrade in place */
    pv.line = line;
    (void)fe_add_var(fp, fp->cur_proc, &pv);
}

static int fe_parse_var_keywords(FeParser *fp, const char *p, IbmiIrVar *v,
                                 const char *file, unsigned line)
{
    while (*p != '\0') {
        char kw[32], inner[256];
        int has_paren = 0;
        fe_skip_ws(&p);
        if (*p == '\0') break;
        if (fe_read_word(&p, kw, sizeof(kw)) != 0) { p++; continue; }
        inner[0] = '\0';
        fe_skip_ws(&p);
        if (*p == '(') {
            if (fe_read_paren(&p, inner, sizeof(inner)) != 0) {
                return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                        "Malformed keyword %s(...)", kw);
            }
            has_paren = 1;
        }
        if (fe_eq_ci(kw, "INZ")) {
            if (has_paren && inner[0] != '\0') {
                v->init_expr = fe_parse_full_expr(fp, inner, file, line);
                if (v->init_expr == NULL) return -1;
            }
        } else if (fe_eq_ci(kw, "DIM")) {
            v->dim = fe_eval_dim_arg_ex(fp, inner, &v->is_auto_dim);
        } else if (fe_eq_ci(kw, "CTDATA")) {
            v->is_ctdata = 1u;
        } else if (fe_eq_ci(kw, "PERRCD") && has_paren) {
            unsigned pr = (unsigned)strtoul(inner, NULL, 10);
            if (pr > 0u) v->perrcd = (uint16_t)pr;
        } else if (fe_eq_ci(kw, "BASED")) {
            v->is_based = 1u;
            if (has_paren && inner[0] != '\0') {
                fe_ensure_based_ptr(fp, inner, line);
            }
        } else if (fe_eq_ci(kw, "DTAARA")) {
            v->is_dtaara = 1u;
            if (has_paren && inner[0] != '\0') {
                fe_strip_quotes(inner);
                fe_copy_upper(v->dtaara_name, sizeof(v->dtaara_name), inner);
            } else {
                fe_copy_upper(v->dtaara_name, sizeof(v->dtaara_name), v->name);
            }
        } else if (fe_eq_ci(kw, "CONST")) {
            v->is_const = 1u;
        } else if (fe_eq_ci(kw, "VALUE")) {
            v->is_value = 1u;
            v->is_const = 1u;
        } else if (fe_eq_ci(kw, "OPTIONS")) {
            if (strstr(inner, "NOPASS") || strstr(inner, "nopass")) v->is_nopass = 1u;
            if ((strstr(inner, "STRING") || strstr(inner, "string"))
                    && v->type.kind == IBMI_IR_TY_INT && v->type.digits == 20u) {
                /* POINTER VALUE OPTIONS(*STRING) -> C const char * parameter */
                v->type.kind = IBMI_IR_TY_VARCHAR;
                v->type.length = 512u;
                v->type.digits = 0u;
                v->type.scale = 0u;
            }
        } else if (fe_eq_ci(kw, "STATIC")) {
            if (fp->cur_proc != NULL) {
                if (fe_unsupported(fp->m, line, file,
                                   "Local STATIC storage in subprocedures is not implemented "
                                   "(use --allow-unsupported for automatic storage)") != 0) {
                    return -1;
                }
            }
        }
    }
    return 0;
}

static int fe_parse_dcl_s(FeParser *fp, const char *p, const char *file, unsigned line)
{
    char vname[IBMI_IR_MAX_NAME];
    IbmiIrVar v;
    const IbmiIrVar *existing;
    if (fe_read_ident(&p, vname, sizeof(vname)) != 0) {
        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Expected variable name after DCL-S");
    }
    /* Allow redeclaring an implicit file field with explicit attributes, fail on true duplicate in same scope */
    existing = NULL;
    if (fp->cur_proc != NULL) {
        size_t vi;
        for (vi = 0u; vi < fp->cur_proc->n_vars; vi++) {
            if (fe_eq_ci(fp->cur_proc->vars[vi].name, vname)) {
                existing = &fp->cur_proc->vars[vi];
                break;
            }
        }
    } else {
        existing = ibmi_ir_find_var(fp->m, NULL, vname);
    }
    if (existing != NULL && !existing->is_file_field) {
        return ibmi_ir_add_diag(fp->m, "RNF3315", 30, line, file,
                                "Duplicate variable declaration '%s'", vname);
    }
    memset(&v, 0, sizeof(v));
    fe_copy_upper(v.name, sizeof(v.name), vname);
    v.param_idx = -1;
    v.line = line;
    if (fe_parse_type(fp, &p, file, line, &v.type) != 0) {
        if (fp->m->error_count == 0u) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                    "Unsupported or missing data type for '%s'", vname);
        }
        return -1;
    }
    if (fe_parse_var_keywords(fp, p, &v, file, line) != 0) return -1;
    if (existing != NULL && existing->is_file_field && fp->cur_proc == NULL) {
        /* Update existing implicit file var in place */
        size_t i;
        for (i = 0u; i < fp->m->n_globals; i++) {
            if (fe_eq_ci(fp->m->globals[i].name, vname)) {
                v.is_file_field = 1u;
                fp->m->globals[i] = v;
                return 0;
            }
        }
    }
    if (fe_add_var(fp, fp->cur_proc, &v) == NULL) {
        return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
    }
    return 0;
}

static int fe_parse_dcl_c(FeParser *fp, const char *p, const char *file, unsigned line)
{
    char vname[IBMI_IR_MAX_NAME];
    char inner[512];
    IbmiIrVar v;
    IbmiIrExpr *ie;

    if (fe_read_ident(&p, vname, sizeof(vname)) != 0) {
        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Malformed DCL-C declaration");
    }
    fe_skip_ws(&p);
    if (fe_starts_ci(p, "CONST(")) {
        p += 5;
        if (fe_read_paren(&p, inner, sizeof(inner)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Malformed CONST(...) in DCL-C");
        }
        ie = fe_parse_full_expr(fp, inner, file, line);
    } else {
        ie = fe_parse_full_expr(fp, p, file, line);
    }
    if (ie == NULL) return -1;
    memset(&v, 0, sizeof(v));
    fe_copy_upper(v.name, sizeof(v.name), vname);
    if (fp->cur_proc == NULL && ibmi_ir_find_var(fp->m, NULL, v.name) != NULL) {
        /* Already pre-registered by fe_prescan_consts() */
        return 0;
    }
    v.param_idx = -1;
    v.is_const = 1u;
    v.line = line;
    v.init_expr = ie;
    v.type = ie->type;
    if (v.type.kind == IBMI_IR_TY_CHAR && v.type.length < 256u) {
        v.type.length = (uint32_t)(ie->kind == IBMI_IR_EXPR_STR_LIT && ie->u.str_lit.len > 0u
                                   ? ie->u.str_lit.len : 256u);
    }
    if (fe_add_var(fp, fp->cur_proc, &v) == NULL) {
        return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
    }
    return 0;
}

static int fe_finalize_ds(FeParser *fp, IbmiIrDs *ds,
                          const char *file, unsigned line)
{
    size_t i;
    /* Check if any file references this DS as INDDS */
    for (i = 0u; i < fp->m->n_files; i++) {
        if (fp->m->files[i].indds_name[0] != '\0'
                && fe_eq_ci(fp->m->files[i].indds_name, ds->name)) {
            ds->is_indds = 1u;
        }
    }
    if (ds->is_indds) {
        uint8_t next_ind = 1u;
        ds->is_byte_backed = 0u;
        for (i = 0u; i < ds->n_fields; i++) {
            if (ds->fields[i].pos_start >= 1u && ds->fields[i].pos_start <= 99u) {
                ds->fields[i].ind_num = (uint8_t)ds->fields[i].pos_start;
                next_ind = (uint8_t)(ds->fields[i].ind_num + 1u);
            } else if (next_ind <= 99u) {
                ds->fields[i].ind_num = next_ind++;
            }
        }
    } else {
        if (ibmi_ir_compute_ds_layout(fp->m, ds, file, line) != 0) {
            return -1;
        }
    }
    /* Register unqualified DS subfields as directly visible variables (when not template/qualified/dim).
     * If a module-level variable with the same name already exists (e.g. from an externally-described
     * F-spec file), bind it to this DS subfield as canonical shared storage (RPG IV shared storage). */
    if (!ds->is_qualified && !ds->is_template && ds->dim == 0u) {
        for (i = 0u; i < ds->n_fields; i++) {
            IbmiIrVar *existing = NULL;
            if (fp->cur_proc != NULL) {
                size_t vi;
                for (vi = 0u; vi < fp->cur_proc->n_vars; vi++) {
                    if (fe_eq_ci(fp->cur_proc->vars[vi].name, ds->fields[i].name)) {
                        existing = &fp->cur_proc->vars[vi];
                        break;
                    }
                }
            } else {
                size_t gi;
                for (gi = 0u; gi < fp->m->n_globals; gi++) {
                    if (fe_eq_ci(fp->m->globals[gi].name, ds->fields[i].name)) {
                        existing = &fp->m->globals[gi];
                        break;
                    }
                }
            }
            if (existing == NULL) {
                IbmiIrVar v;
                memset(&v, 0, sizeof(v));
                fe_copy_upper(v.name, sizeof(v.name), ds->fields[i].name);
                v.type = ds->fields[i].type;
                v.dim = ds->fields[i].dim;
                v.param_idx = -1;
                v.is_based = ds->is_based;
                v.is_ds_alias = 1u;
                v.indds_pos = ds->fields[i].ind_num;
                fe_copy_upper(v.parent_ds, sizeof(v.parent_ds), ds->name);
                v.init_expr = ds->fields[i].init_expr;
                v.line = ds->fields[i].line;
                (void)fe_add_var(fp, fp->cur_proc, &v);
            } else if (fp->cur_proc == NULL && !existing->is_ds_alias
                       && !existing->is_param && existing->type.kind != IBMI_IR_TY_DS) {
                existing->is_ds_alias = 1u;
                if (ds->is_based) existing->is_based = 1u;
                existing->indds_pos = ds->fields[i].ind_num;
                fe_copy_upper(existing->parent_ds, sizeof(existing->parent_ds), ds->name);
                if (ds->fields[i].dim > 0u && existing->dim == 0u) {
                    existing->dim = ds->fields[i].dim;
                }
            }
        }
    }
    /* Also register the DS itself as a variable if not template (so it can be passed/used as arg or cleared) */
    if (!ds->is_template && ds->name[0] != '\0'
            && ibmi_ir_find_var(fp->m, fp->cur_proc, ds->name) == NULL) {
        IbmiIrVar v;
        memset(&v, 0, sizeof(v));
        fe_copy_upper(v.name, sizeof(v.name), ds->name);
        v.type.kind = IBMI_IR_TY_DS;
        v.type.length = ds->byte_size;
        fe_copy_upper(v.type.ds_name, sizeof(v.type.ds_name), ds->name);
        v.dim = ds->dim;
        v.param_idx = -1;
        v.is_based = ds->is_based;
        v.is_dtaara = ds->is_dtaara;
        fe_copy_upper(v.dtaara_name, sizeof(v.dtaara_name), ds->dtaara);
        v.line = ds->line;
        (void)fe_add_var(fp, fp->cur_proc, &v);
    }
    return 0;
}

static int fe_has_matching_end_ds(const FeStmtVec *vec, size_t start_idx)
{
    size_t i;
    for (i = start_idx; i < vec->count; i++) {
        char kw[32];
        const char *p = vec->items[i].text;
        if (vec->items[i].is_fixed) return 0;
        if (fe_read_word(&p, kw, sizeof(kw)) != 0) return 0;
        if (fe_eq_ci(kw, "END-DS")) return 1;
        if (fe_eq_ci(kw, "DCL-S") || fe_eq_ci(kw, "DCL-C") || fe_eq_ci(kw, "DCL-F")
                || fe_eq_ci(kw, "DCL-DS") || fe_eq_ci(kw, "DCL-PR") || fe_eq_ci(kw, "DCL-PI")
                || fe_eq_ci(kw, "DCL-PROC") || fe_eq_ci(kw, "IF") || fe_eq_ci(kw, "DOW")
                || fe_eq_ci(kw, "DOU") || fe_eq_ci(kw, "FOR") || fe_eq_ci(kw, "RETURN")
                || fe_eq_ci(kw, "EXEC") || fe_eq_ci(kw, "BEGSR") || fe_eq_ci(kw, "EXFMT")
                || fe_eq_ci(kw, "DSPLY") || fe_eq_ci(kw, "SND-MSG")
                || fe_eq_ci(kw, "SELECT") || fe_eq_ci(kw, "MONITOR")) {
            return 0;
        }
    }
    return 0;
}

static int fe_parse_dcl_ds(FeParser *fp, const FeStmtVec *vec, size_t *idx,
                           const char *p, const char *file, unsigned line)
{
    char dname[IBMI_IR_MAX_NAME];
    IbmiIrDs ds_tmp;
    IbmiIrDs *ds;
    IbmiIrDsField *flds = NULL;
    size_t nf = 0u;
    int needs_end = 1;

    memset(&ds_tmp, 0, sizeof(ds_tmp));
    ds_tmp.line = line;
    if (fe_read_word(&p, dname, sizeof(dname)) != 0) {
        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Expected DS name after DCL-DS");
    }
    if (!fe_eq_ci(dname, "*N")) {
        fe_copy_upper(ds_tmp.name, sizeof(ds_tmp.name), dname);
    } else {
        size_t anon_id = fp->m->n_structs + (fp->cur_proc != NULL ? fp->cur_proc->n_structs : 0u);
        snprintf(ds_tmp.name, sizeof(ds_tmp.name), "__ANON_DS_%zu", anon_id);
    }

    while (*p != '\0') {
        char kw[32], inner[128];
        int has_paren = 0;
        fe_skip_ws(&p);
        if (*p == '\0') break;
        if (fe_read_word(&p, kw, sizeof(kw)) != 0) { p++; continue; }
        inner[0] = '\0';
        fe_skip_ws(&p);
        if (*p == '(') {
            (void)fe_read_paren(&p, inner, sizeof(inner));
            has_paren = 1;
        }
        if (fe_eq_ci(kw, "QUALIFIED")) {
            ds_tmp.is_qualified = 1u;
        } else if (fe_eq_ci(kw, "TEMPLATE")) {
            ds_tmp.is_template = 1u;
            ds_tmp.is_qualified = 1u;
        } else if (fe_eq_ci(kw, "DIM")) {
            ds_tmp.dim = fe_eval_dim_arg_ex(fp, inner, &ds_tmp.is_auto_dim);
        } else if (fe_eq_ci(kw, "BASED")) {
            ds_tmp.is_based = 1u;
            if (has_paren && inner[0] != '\0') {
                fe_ensure_based_ptr(fp, inner, line);
            }
        } else if (fe_eq_ci(kw, "LEN")) {
            uint32_t dlen = fe_eval_dim_arg(fp, inner);
            if (dlen > ds_tmp.byte_size) {
                ds_tmp.byte_size = dlen;
            }
        } else if (fe_eq_ci(kw, "LIKEDS")) {
            const IbmiIrDs *base;
            size_t bi;
            fe_copy_upper(ds_tmp.likeds, sizeof(ds_tmp.likeds), inner);
            ds_tmp.is_qualified = 1u;
            needs_end = 0;
            base = ibmi_ir_find_ds(fp->m, fp->cur_proc, ds_tmp.likeds);
            if (base == NULL) {
                return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                        "LIKEDS(%s): template DS not found", ds_tmp.likeds);
            }
            ds_tmp.byte_size = base->byte_size;
            ds_tmp.is_byte_backed = base->is_byte_backed;
            if (base->n_fields > 0u) {
                ds_tmp.fields = (IbmiIrDsField *)ibmi_ir_alloc(
                    fp->m, base->n_fields * sizeof(IbmiIrDsField));
                if (ds_tmp.fields != NULL) {
                    memcpy(ds_tmp.fields, base->fields, base->n_fields * sizeof(IbmiIrDsField));
                    ds_tmp.n_fields = base->n_fields;
                    for (bi = 0u; bi < ds_tmp.n_fields; bi++) {
                        ds_tmp.fields[bi].has_byte_offset = 1u;
                        ds_tmp.fields[bi].overlay_target[0] = '\0';
                        ds_tmp.fields[bi].overlay_pos = 0u;
                    }
                }
            }
        } else if (fe_eq_ci(kw, "LIKEREC")) {
            if (fe_introspect_likerec_ds(fp, &ds_tmp, inner, file, line) != 0) {
                return -1;
            }
            needs_end = 0;
        } else if (fe_eq_ci(kw, "EXTNAME")) {
            char *colon = strchr(inner, ':');
            if (colon != NULL) *colon = '\0';
            fe_trim_inplace(inner);
            fe_strip_quotes(inner);
            fe_copy_upper(ds_tmp.extname, sizeof(ds_tmp.extname), inner);
            fe_introspect_extname_ds(fp, &ds_tmp);
            needs_end = fe_has_matching_end_ds(vec, *idx + 1u);
        } else if (fe_eq_ci(kw, "DTAARA")) {
            ds_tmp.is_dtaara = 1u;
            if (has_paren && inner[0] != '\0') {
                fe_strip_quotes(inner);
                fe_copy_upper(ds_tmp.dtaara, sizeof(ds_tmp.dtaara), inner);
            } else {
                fe_copy_upper(ds_tmp.dtaara, sizeof(ds_tmp.dtaara), ds_tmp.name);
            }
        } else if (fe_eq_ci(kw, "STATIC")) {
            if (fp->cur_proc != NULL) {
                if (fe_unsupported(fp->m, line, file,
                                   "Local STATIC data structure in subprocedures is not implemented "
                                   "(use --allow-unsupported for automatic storage)") != 0) {
                    return -1;
                }
            }
        }
    }

    if (needs_end) {
        int found_end = 0;
        flds = (IbmiIrDsField *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*flds));
        if (flds == NULL) {
            return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
        }
        while (*idx + 1u < vec->count) {
            const FeRawStmt *st;
            const char *sp;
            char sname[IBMI_IR_MAX_NAME];
            (*idx)++;
            st = &vec->items[*idx];
            sp = st->text;
            if (fe_read_word(&sp, sname, sizeof(sname)) != 0) continue;
            if (fe_eq_ci(sname, "END-DS")) {
                found_end = 1;
                break;
            }
            if (fe_eq_ci(sname, "DCL-SUBF")) {
                if (fe_read_ident(&sp, sname, sizeof(sname)) != 0) continue;
            }
            if (nf >= IBMI_STORE_MAX_FIELDS) {
                free(flds);
                return ibmi_ir_add_diag(fp->m, "RNF0099", 30, st->line, st->file,
                                        "Too many DS subfields (max %u)", (unsigned)IBMI_STORE_MAX_FIELDS);
            }
            memset(&flds[nf], 0, sizeof(flds[nf]));
            fe_copy_upper(flds[nf].name, sizeof(flds[nf].name), sname);
            flds[nf].line = st->line;
            fe_skip_ws(&sp);
            if (*sp == '\0') {
                /* Untyped DS subfield (e.g. DCL-DS *N; Val1; Val2;): inherit from existing field or CHAR(1) */
                const IbmiIrVar *exv = ibmi_ir_find_var(fp->m, fp->cur_proc, sname);
                if (exv != NULL) {
                    flds[nf].type = exv->type;
                } else {
                    flds[nf].type.kind = IBMI_IR_TY_CHAR;
                    flds[nf].type.length = 1u;
                    flds[nf].is_untyped_default = 1u;
                }
            } else if (fe_parse_type(fp, &sp, st->file, st->line, &flds[nf].type) != 0) {
                /* Subfield may have keywords without explicit type (e.g. Val1 POS(1) or OVERLAY(...)) */
                const IbmiIrVar *exv = ibmi_ir_find_var(fp->m, fp->cur_proc, sname);
                if (exv != NULL) {
                    flds[nf].type = exv->type;
                } else if (fe_starts_ci(sp, "POS") || fe_starts_ci(sp, "OVERLAY")
                        || fe_starts_ci(sp, "DIM") || fe_starts_ci(sp, "INZ")) {
                    flds[nf].type.kind = IBMI_IR_TY_CHAR;
                    flds[nf].type.length = 1u;
                    flds[nf].is_untyped_default = 1u;
                } else {
                    free(flds);
                    return ibmi_ir_add_diag(fp->m, "RNF3308", 30, st->line, st->file,
                                            "Invalid subfield type for '%s'", sname);
                }
            }
            while (*sp != '\0') {
                char kw[32], inner[128];
                int has_p = 0;
                fe_skip_ws(&sp);
                if (*sp == '\0') break;
                if (fe_read_word(&sp, kw, sizeof(kw)) != 0) { sp++; continue; }
                inner[0] = '\0';
                fe_skip_ws(&sp);
                if (*sp == '(') { (void)fe_read_paren(&sp, inner, sizeof(inner)); has_p = 1; }
                if (fe_eq_ci(kw, "POS")) {
                    flds[nf].pos_start = (uint32_t)strtoul(inner, NULL, 10);
                } else if (fe_eq_ci(kw, "OVERLAY") && has_p && inner[0] != '\0') {
                    fe_parse_overlay_arg(inner, &flds[nf]);
                } else if (fe_eq_ci(kw, "DIM")) {
                    flds[nf].dim = fe_eval_dim_arg(fp, inner);
                } else if (fe_eq_ci(kw, "INZ") && has_p && inner[0] != '\0') {
                    flds[nf].init_expr = fe_parse_full_expr(fp, inner, st->file, st->line);
                    if (flds[nf].init_expr == NULL) { free(flds); return -1; }
                }
            }
            nf++;
        }
        if (!found_end) {
            free(flds);
            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, line, file,
                                    "DCL-DS missing matching END-DS");
        }
        if (nf > 0u) {
            size_t total = ds_tmp.n_fields + nf;
            IbmiIrDsField *all = (IbmiIrDsField *)ibmi_ir_alloc(fp->m, total * sizeof(*all));
            if (all == NULL) {
                free(flds);
                return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
            }
            if (ds_tmp.n_fields > 0u) {
                memcpy(all, ds_tmp.fields, ds_tmp.n_fields * sizeof(*all));
            }
            memcpy(all + ds_tmp.n_fields, flds, nf * sizeof(*all));
            ds_tmp.fields = all;
            ds_tmp.n_fields = total;
        }
        free(flds);
    }

    ds = fe_add_ds(fp, fp->cur_proc, &ds_tmp);
    if (ds == NULL) {
        return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "Too many data structures");
    }
    if (fe_finalize_ds(fp, ds, file, line) != 0) {
        return -1;
    }
    return 0;
}

static int fe_parse_dcl_pr(FeParser *fp, const FeStmtVec *vec, size_t *idx,
                           const char *p, const char *file, unsigned line)
{
    char pname[IBMI_IR_MAX_NAME];
    IbmiIrProto *pr;
    IbmiIrParam params[32];
    size_t np = 0u;
    int found_end = 0;

    if (fe_read_ident(&p, pname, sizeof(pname)) != 0) {
        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file, "Expected prototype name after DCL-PR");
    }
    if (fp->m->n_protos >= IBMI_IR_MAX_PROTOS) {
        return ibmi_ir_add_diag(fp->m, "RNF0099", 30, line, file, "Too many prototypes");
    }
    pr = &fp->m->protos[fp->m->n_protos++];
    memset(pr, 0, sizeof(*pr));
    fe_copy_upper(pr->name, sizeof(pr->name), pname);
    fe_copy_upper(pr->ext_name, sizeof(pr->ext_name), pname);
    pr->ext_kind = IBMI_IR_EXT_BOUND;
    pr->line = line;

    /* Optional return type */
    (void)fe_parse_type(fp, &p, file, line, &pr->ret_type);

    /* Optional EXTPGM / EXTPROC / inline END-PR keywords */
    while (*p != '\0') {
        char kw[32], inner[128];
        fe_skip_ws(&p);
        if (*p == '\0') break;
        if (fe_read_word(&p, kw, sizeof(kw)) != 0) { p++; continue; }
        if (fe_eq_ci(kw, "END-PR")) {
            return 0;
        }
        inner[0] = '\0';
        fe_skip_ws(&p);
        if (*p == '(') (void)fe_read_paren(&p, inner, sizeof(inner));
        if (fe_eq_ci(kw, "EXTPGM")) {
            pr->ext_kind = IBMI_IR_EXT_PGM;
            if (inner[0] != '\0') {
                char *sl;
                fe_strip_quotes(inner);
                sl = strchr(inner, '/');
                if (sl != NULL) {
                    *sl = '\0';
                    fe_copy_upper(pr->ext_lib, sizeof(pr->ext_lib), inner);
                    fe_copy_upper(pr->ext_name, sizeof(pr->ext_name), sl + 1);
                } else {
                    fe_copy_upper(pr->ext_name, sizeof(pr->ext_name), inner);
                }
            }
        } else if (fe_eq_ci(kw, "EXTPROC")) {
            pr->ext_kind = IBMI_IR_EXT_BOUND;
            if (inner[0] != '\0') {
                fe_strip_quotes(inner);
                fe_copy_upper(pr->ext_name, sizeof(pr->ext_name), inner);
            }
        }
    }

    /* Check if END-PR follows (some zero-arg DCL-PRs omit END-PR if immediately followed by another DCL-*) */
    {
        size_t scan;
        int expect_end = 0;
        for (scan = *idx + 1u; scan < vec->count; scan++) {
            char kw[32];
            const char *sp = vec->items[scan].text;
            if (vec->items[scan].is_fixed) break;
            if (fe_read_word(&sp, kw, sizeof(kw)) != 0) break;
            if (fe_eq_ci(kw, "END-PR")) { expect_end = 1; break; }
            if (fe_eq_ci(kw, "DCL-S") || fe_eq_ci(kw, "DCL-C") || fe_eq_ci(kw, "DCL-F")
                    || fe_eq_ci(kw, "DCL-DS") || fe_eq_ci(kw, "DCL-PR") || fe_eq_ci(kw, "DCL-PI")
                    || fe_eq_ci(kw, "DCL-PROC") || fe_eq_ci(kw, "RETURN") || fe_eq_ci(kw, "EXEC")) {
                break;
            }
        }
        if (expect_end) {
            while (*idx + 1u < vec->count) {
                const FeRawStmt *st;
                const char *sp;
                char aname[IBMI_IR_MAX_NAME];
                IbmiIrVar tmpv;
                (*idx)++;
                st = &vec->items[*idx];
                sp = st->text;
                if (fe_read_word(&sp, aname, sizeof(aname)) != 0) continue;
                if (fe_eq_ci(aname, "END-PR")) { found_end = 1; break; }
                if (np >= 32u) {
                    return ibmi_ir_add_diag(fp->m, "RNF0099", 30, st->line, st->file, "Too many DCL-PR params");
                }
                memset(&params[np], 0, sizeof(params[np]));
                memset(&tmpv, 0, sizeof(tmpv));
                if (!fe_eq_ci(aname, "*N")) {
                    fe_copy_upper(params[np].name, sizeof(params[np].name), aname);
                }
                if (fe_parse_type(fp, &sp, st->file, st->line, &params[np].type) != 0) {
                    /* Support keywords appearing before LIKE(...) e.g. *n options(*nopass) like(x) */
                    const char *kp = sp;
                    int found_like = 0;
                    while (*kp != '\0') {
                        char lkw[32];
                        const char *lsave;
                        fe_skip_ws(&kp);
                        if (*kp == '\0') break;
                        lsave = kp;
                        if (fe_read_word(&kp, lkw, sizeof(lkw)) == 0
                                && (fe_eq_ci(lkw, "LIKE") || fe_eq_ci(lkw, "LIKEDS"))) {
                            kp = lsave;
                            if (fe_parse_type(fp, &kp, st->file, st->line, &params[np].type) == 0) {
                                found_like = 1;
                            }
                            break;
                        }
                        fe_skip_ws(&kp);
                        if (*kp == '(') {
                            char sbuf[256];
                            (void)fe_read_paren(&kp, sbuf, sizeof(sbuf));
                        }
                    }
                    if (!found_like) {
                        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, st->line, st->file,
                                                "Invalid parameter type in DCL-PR %s", pr->name);
                    }
                }
                tmpv.type = params[np].type;
                if (fe_parse_var_keywords(fp, sp, &tmpv, st->file, st->line) != 0) return -1;
                params[np].type = tmpv.type;
                params[np].dim = tmpv.dim;
                params[np].is_auto_dim = tmpv.is_auto_dim;
                params[np].is_const = tmpv.is_const;
                params[np].is_value = tmpv.is_value;
                params[np].is_nopass = tmpv.is_nopass;
                np++;
            }
            if (!found_end) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, line, file, "DCL-PR missing matching END-PR");
            }
        }
    }

    if (np > 0u) {
        pr->params = (IbmiIrParam *)ibmi_ir_alloc(fp->m, np * sizeof(*pr->params));
        if (pr->params == NULL) return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
        memcpy(pr->params, params, np * sizeof(*pr->params));
        pr->n_params = np;
    }
    return 0;
}

static int fe_instantiate_main_likeds_param(FeParser *fp, IbmiIrVar *v,
                                            const char *file, unsigned line)
{
    const IbmiIrDs *tmpl;
    IbmiIrDs *existing;
    IbmiIrDs ds_tmp;
    IbmiIrDs *ds;
    if (fp == NULL || fp->cur_proc != NULL || v == NULL) return 0;
    if (v->type.kind != IBMI_IR_TY_DS || v->type.ds_name[0] == '\0') return 0;
    /* If a concrete DS already exists with the parameter's exact name, reuse it. */
    existing = (IbmiIrDs *)ibmi_ir_find_ds(fp->m, NULL, v->name);
    if (existing != NULL && !existing->is_template) {
        if (existing->byte_size > 0u) v->type.length = existing->byte_size;
        fe_copy_upper(v->type.ds_name, sizeof(v->type.ds_name), existing->name);
        return 0;
    }
    tmpl = ibmi_ir_find_ds(fp->m, NULL, v->type.ds_name);
    if (tmpl == NULL) {
        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, line, file,
                                "LIKEDS references undefined DS '%s'", v->type.ds_name);
    }
    memset(&ds_tmp, 0, sizeof(ds_tmp));
    fe_copy_upper(ds_tmp.name, sizeof(ds_tmp.name), v->name);
    fe_copy_upper(ds_tmp.likeds, sizeof(ds_tmp.likeds), tmpl->name);
    ds_tmp.is_qualified = 1u;
    ds_tmp.is_template = 0u;
    ds_tmp.dim = v->dim;
    ds_tmp.byte_size = tmpl->byte_size;
    ds_tmp.line = line;
    if (tmpl->n_fields > 0u) {
        size_t bi;
        ds_tmp.fields = (IbmiIrDsField *)ibmi_ir_alloc(fp->m, tmpl->n_fields * sizeof(IbmiIrDsField));
        if (ds_tmp.fields == NULL) {
            return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
        }
        memcpy(ds_tmp.fields, tmpl->fields, tmpl->n_fields * sizeof(IbmiIrDsField));
        ds_tmp.n_fields = tmpl->n_fields;
        for (bi = 0u; bi < ds_tmp.n_fields; bi++) {
            ds_tmp.fields[bi].has_byte_offset = 1u;
            ds_tmp.fields[bi].overlay_target[0] = '\0';
            ds_tmp.fields[bi].overlay_pos = 0u;
        }
    }
    ds = fe_add_ds(fp, NULL, &ds_tmp);
    if (ds == NULL) {
        return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "Too many data structures");
    }
    if (ibmi_ir_compute_ds_layout(fp->m, ds, file, line) != 0) return -1;
    v->type.length = ds->byte_size;
    fe_copy_upper(v->type.ds_name, sizeof(v->type.ds_name), ds->name);
    return 0;
}

static int fe_parse_dcl_pi(FeParser *fp, const FeStmtVec *vec, size_t *idx,
                           const char *p, const char *file, unsigned line)
{
    char pname[IBMI_IR_MAX_NAME];
    int next_pidx = 0;
    int found_end = 0;

    if (fe_read_word(&p, pname, sizeof(pname)) == 0) {
        IbmiIrType rt;
        if (fe_eq_ci(pname, "END-PI")) return 0;
        if (fe_parse_type(fp, &p, file, line, &rt) == 0 && fp->cur_proc != NULL) {
            fp->cur_proc->ret_type = rt;
        }
        /* Check for inline END-PI on same statement (e.g. DCL-PI *N IND END-PI;) */
        {
            const char *tp = p;
            char kw[32];
            while (*tp != '\0') {
                fe_skip_ws(&tp);
                if (*tp == '\0') break;
                if (fe_read_word(&tp, kw, sizeof(kw)) == 0) {
                    if (fe_eq_ci(kw, "END-PI")) return 0;
                    fe_skip_ws(&tp);
                    if (*tp == '(') {
                        char skip_b[128];
                        (void)fe_read_paren(&tp, skip_b, sizeof(skip_b));
                    }
                } else {
                    tp++;
                }
            }
        }
    }

    while (*idx + 1u < vec->count) {
        const FeRawStmt *st;
        const char *sp;
        char aname[IBMI_IR_MAX_NAME];
        IbmiIrVar v;
        (*idx)++;
        st = &vec->items[*idx];
        sp = st->text;
        if (fe_read_word(&sp, aname, sizeof(aname)) != 0) continue;
        if (fe_eq_ci(aname, "END-PI")) { found_end = 1; break; }
        memset(&v, 0, sizeof(v));
        fe_copy_upper(v.name, sizeof(v.name), aname);
        v.is_param = 1u;
        v.param_idx = next_pidx++;
        v.line = st->line;
        if (fe_parse_type(fp, &sp, st->file, st->line, &v.type) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF3308", 30, st->line, st->file,
                                    "Invalid parameter type for '%s' in DCL-PI", aname);
        }
        if (fe_parse_var_keywords(fp, sp, &v, st->file, st->line) != 0) return -1;
        if (fp->cur_proc == NULL && fe_instantiate_main_likeds_param(fp, &v, st->file, st->line) != 0) {
            return -1;
        }
        if (fe_add_var(fp, fp->cur_proc, &v) == NULL) {
            return ibmi_ir_add_diag(fp->m, "RNF0099", 40, st->line, st->file, "out of memory");
        }
    }
    if (!found_end) {
        return ibmi_ir_add_diag(fp->m, "RNF5177", 30, line, file, "DCL-PI missing matching END-PI");
    }
    return 0;
}

/* =========================================================================
 * Section 6: Embedded SQL Parser (`EXEC SQL ... ;`)
 * ========================================================================= */

static int fe_extract_sql_host_vars(FeParser *fp, const char *sql_in,
                                    const char *file, unsigned line,
                                    const char **sql_out,
                                    IbmiIrExpr ***params_out,
                                    IbmiIrExpr ***inds_out,
                                    size_t *n_params_out)
{
    FeBuf sb;
    IbmiIrExpr *params[64];
    IbmiIrExpr *inds[64];
    size_t np = 0u;
    int any_ind = 0;
    const char *p = sql_in;
    int in_q = 0;

    fb_init(&sb);
    while (*p != '\0') {
        if (*p == '\'') {
            fb_append_c(&sb, *p++);
            if (in_q && *p == '\'') {
                fb_append_c(&sb, *p++);
                continue;
            }
            in_q = !in_q;
            continue;
        }
        if (!in_q && *p == ':' && fe_is_id_start(p[1])) {
            char vexpr[128];
            size_t vl = 0u;
            IbmiIrExpr *ve;
            p++; /* skip ':' */
            while (fe_is_id_char(*p) || *p == '.' || *p == '(') {
                if (*p == '(') {
                    int pd = 0;
                    do {
                        if (*p == '(') pd++;
                        else if (*p == ')') pd--;
                        if (vl + 1u < sizeof(vexpr)) vexpr[vl++] = *p;
                        p++;
                    } while (*p != '\0' && pd > 0);
                } else {
                    if (vl + 1u < sizeof(vexpr)) vexpr[vl++] = *p;
                    p++;
                }
            }
            vexpr[vl] = '\0';
            /* Expand whole Data Structure host variable (:newEmp -> ?, ?, ...) */
            if (strchr(vexpr, '.') == NULL) {
                const IbmiIrDs *hds = ibmi_ir_find_ds(fp->m, fp->cur_proc, vexpr);
                if (hds != NULL && hds->n_fields > 0u) {
                    size_t fi, start_np = np;
                    for (fi = 0u; fi < hds->n_fields; fi++) {
                        char fq[192];
                        if (np >= 64u) {
                            fb_free(&sb);
                            return ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file,
                                                    "Too many host variables in EXEC SQL");
                        }
                        snprintf(fq, sizeof(fq), "%s.%s", vexpr, hds->fields[fi].name);
                        ve = fe_parse_full_expr(fp, fq, file, line);
                        if (ve == NULL) {
                            fb_free(&sb);
                            return -1;
                        }
                        if (fi > 0u) fb_append(&sb, ", ");
                        fb_append_c(&sb, '?');
                        params[np] = ve;
                        inds[np] = NULL;
                        np++;
                    }
                    /* Optional DS-level indicator array (:myDs :nullArr) */
                    {
                        const char *ind_p = p;
                        while (*ind_p == ' ' || *ind_p == '\t') ind_p++;
                        if (*ind_p == ':' && ind_p[1] != ':' && fe_is_id_start(ind_p[1])) {
                            char iexpr[128];
                            size_t il = 0u;
                            ind_p++;
                            while (fe_is_id_char(*ind_p) || *ind_p == '.') {
                                if (il + 1u < sizeof(iexpr)) iexpr[il++] = *ind_p;
                                ind_p++;
                            }
                            iexpr[il] = '\0';
                            p = ind_p;
                            for (fi = 0u; fi < hds->n_fields && start_np + fi < np; fi++) {
                                char iq[192];
                                IbmiIrExpr *ie;
                                snprintf(iq, sizeof(iq), "%s(%zu)", iexpr, fi + 1u);
                                ie = fe_parse_full_expr(fp, iq, file, line);
                                if (ie == NULL) { fb_free(&sb); return -1; }
                                inds[start_np + fi] = ie;
                                any_ind = 1;
                            }
                        }
                    }
                    continue;
                }
            }
            if (np >= 64u) {
                fb_free(&sb);
                return ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file,
                                        "Too many host variables in EXEC SQL");
            }
            ve = fe_parse_full_expr(fp, vexpr, file, line);
            if (ve == NULL) {
                fb_free(&sb);
                return -1;
            }
            params[np] = ve;
            inds[np] = NULL;
            np++;
            fb_append_c(&sb, '?');
            /* Parse optional SQL null indicator variable (:var :ind or :var:ind), not ::cast */
            {
                const char *ind_p = p;
                while (*ind_p == ' ' || *ind_p == '\t') ind_p++;
                if (*ind_p == ':' && ind_p[1] != ':' && fe_is_id_start(ind_p[1])) {
                    char iexpr[128];
                    size_t il = 0u;
                    IbmiIrExpr *ie;
                    ind_p++;
                    while (fe_is_id_char(*ind_p) || *ind_p == '.') {
                        if (il + 1u < sizeof(iexpr)) iexpr[il++] = *ind_p;
                        ind_p++;
                    }
                    if (*ind_p == '(') {
                        int d = 0;
                        do {
                            if (*ind_p == '(') d++;
                            else if (*ind_p == ')') d--;
                            if (il + 1u < sizeof(iexpr)) iexpr[il++] = *ind_p;
                            ind_p++;
                        } while (*ind_p != '\0' && d > 0);
                    }
                    iexpr[il] = '\0';
                    ie = fe_parse_full_expr(fp, iexpr, file, line);
                    if (ie == NULL) {
                        fb_free(&sb);
                        return -1;
                    }
                    inds[np - 1u] = ie;
                    any_ind = 1;
                    p = ind_p;
                }
            }
            continue;
        }
        fb_append_c(&sb, *p++);
    }
    if (sb.oom) {
        fb_free(&sb);
        return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
    }
    *sql_out = ibmi_ir_strdup(fp->m, sb.data != NULL ? sb.data : "");
    fb_free(&sb);
    if (np > 0u) {
        *params_out = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, np * sizeof(IbmiIrExpr *));
        if (*params_out == NULL) return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
        memcpy(*params_out, params, np * sizeof(IbmiIrExpr *));
        if (inds_out != NULL) {
            if (any_ind) {
                *inds_out = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, np * sizeof(IbmiIrExpr *));
                if (*inds_out == NULL) return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
                memcpy(*inds_out, inds, np * sizeof(IbmiIrExpr *));
            } else {
                *inds_out = NULL;
            }
        }
    } else {
        *params_out = NULL;
        if (inds_out != NULL) *inds_out = NULL;
    }
    *n_params_out = np;
    return 0;
}

static int fe_parse_into_list(FeParser *fp, const char *into_text,
                              const char *file, unsigned line,
                              IbmiIrExpr ***into_out,
                              IbmiIrExpr ***inds_out,
                              size_t *n_into_out)
{
    IbmiIrExpr *vars[32];
    IbmiIrExpr *inds[32];
    size_t nv = 0u;
    int any_ind = 0;
    const char *p = into_text;

    while (*p != '\0') {
        char vexpr[128];
        size_t vl = 0u;
        IbmiIrExpr *ve;
        fe_skip_ws(&p);
        if (*p == '\0') break;
        if (*p == ':') p++;
        {
            int pd = 0;
            while (*p != '\0' && (pd > 0 || (*p != ',' && *p != ':' && !isspace((unsigned char)*p)))) {
                if (*p == '(') pd++;
                else if (*p == ')' && pd > 0) pd--;
                if (vl + 1u < sizeof(vexpr)) vexpr[vl++] = *p;
                p++;
            }
        }
        vexpr[vl] = '\0';
        if (vexpr[0] == '\0') {
            return ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file,
                                    "Expected host variable in INTO clause");
        }
        if (nv >= 32u) {
            return ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file,
                                    "Too many INTO host variables");
        }
        ve = fe_parse_full_expr(fp, vexpr, file, line);
        if (ve == NULL) return -1;
        vars[nv] = ve;
        inds[nv] = NULL;
        nv++;
        fe_skip_ws(&p);
        /* Parse optional SQL null indicator variable (:v :ind or :v:ind) */
        if (*p == ':' && fe_is_id_start(p[1])) {
            char iexpr[128];
            size_t il = 0u;
            IbmiIrExpr *ie;
            p++;
            while (*p != '\0' && *p != ',' && !isspace((unsigned char)*p)) {
                if (il + 1u < sizeof(iexpr)) iexpr[il++] = *p;
                p++;
            }
            iexpr[il] = '\0';
            ie = fe_parse_full_expr(fp, iexpr, file, line);
            if (ie == NULL) return -1;
            inds[nv - 1u] = ie;
            any_ind = 1;
            fe_skip_ws(&p);
        }
        if (*p == ',') p++;
    }
    if (nv == 0u) {
        return ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file,
                                "Empty INTO host variable list");
    }
    *into_out = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, nv * sizeof(IbmiIrExpr *));
    if (*into_out == NULL) return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
    memcpy(*into_out, vars, nv * sizeof(IbmiIrExpr *));
    if (inds_out != NULL) {
        if (any_ind) {
            *inds_out = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, nv * sizeof(IbmiIrExpr *));
            if (*inds_out == NULL) return ibmi_ir_add_diag(fp->m, "RNF0099", 40, line, file, "out of memory");
            memcpy(*inds_out, inds, nv * sizeof(IbmiIrExpr *));
        } else {
            *inds_out = NULL;
        }
    }
    *n_into_out = nv;
    return 0;
}

/* Find top-level SQL keyword (outside quotes and parens). */
static const char *fe_find_sql_kw(const char *sql, const char *kw)
{
    size_t klen = strlen(kw);
    const char *p = sql;
    int in_q = 0, depth = 0;
    while (*p != '\0') {
        if (*p == '\'') {
            if (in_q && p[1] == '\'') { p += 2; continue; }
            in_q = !in_q;
            p++;
            continue;
        }
        if (!in_q) {
            if (*p == '(') depth++;
            else if (*p == ')' && depth > 0) depth--;
            else if (depth == 0
                    && (p == sql || !fe_is_id_char(p[-1]))
                    && fe_starts_ci(p, kw)
                    && !fe_is_id_char(p[klen])) {
                return p;
            }
        }
        p++;
    }
    return NULL;
}

static IbmiIrStmt *fe_parse_exec_sql(FeParser *fp, const char *p,
                                     const char *file, unsigned line)
{
    char w1[32], w2[32];
    const char *sql_body;
    IbmiIrStmt *st;

    /* CRITICAL FAIL-CLOSED CHECK: EXEC SQL rejected unless allow_sql != 0! */
    if (fp->opts == NULL || !fp->opts->allow_sql) {
        ibmi_ir_add_diag(fp->m, "RNF5001", 30, line, file,
                         "Embedded SQL (EXEC SQL) is not allowed in RPGLE; use CRTSQLRPGI");
        return NULL;
    }

    fe_skip_ws(&p);
    if (fe_read_word(&p, w1, sizeof(w1)) != 0 || !fe_eq_ci(w1, "SQL")) {
        ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Expected 'EXEC SQL'");
        return NULL;
    }
    fe_skip_ws(&p);
    if (*p == '\0') {
        ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Empty EXEC SQL statement");
        return NULL;
    }

    fp->m->uses_sql = 1;
    fe_ensure_sql_vars(fp, line);

    sql_body = p;
    st = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*st));
    if (st == NULL) return NULL;
    st->kind = IBMI_IR_STMT_SQL;
    st->line = line;
    st->file = file;

    if (fe_read_word(&p, w1, sizeof(w1)) != 0) {
        ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Malformed EXEC SQL statement");
        return NULL;
    }

    /* EXEC SQL SET OPTION ... / SET SCHEMA|PATH|CURRENT|TRANSACTION ... / SET :var = expr */
    if (fe_eq_ci(w1, "SET")) {
        const char *save = p;
        fe_skip_ws(&p);
        if (*p == ':' || *p == '(') {
            /* EXEC SQL SET :var = expr -> SELECT expr INTO :var */
            const char *eq = strchr(p, '=');
            if (eq != NULL) {
                char lhs_buf[512];
                size_t ll = (size_t)(eq - p);
                FeBuf sel_sql;
                if (ll >= sizeof(lhs_buf)) ll = sizeof(lhs_buf) - 1u;
                memcpy(lhs_buf, p, ll);
                lhs_buf[ll] = '\0';
                fe_trim_inplace(lhs_buf);
                if (lhs_buf[0] == '(' && ll > 1u && lhs_buf[strlen(lhs_buf) - 1u] == ')') {
                    lhs_buf[strlen(lhs_buf) - 1u] = '\0';
                    memmove(lhs_buf, lhs_buf + 1, strlen(lhs_buf + 1) + 1u);
                    fe_trim_inplace(lhs_buf);
                }
                st->u.sql.kind = IBMI_IR_SQL_SELECT_INTO;
                if (fe_parse_into_list(fp, lhs_buf, file, line,
                                       &st->u.sql.into_vars,
                                       &st->u.sql.into_inds,
                                       &st->u.sql.n_into_vars) != 0) {
                    return NULL;
                }
                fb_init(&sel_sql);
                fb_append(&sel_sql, "SELECT ");
                {
                    const char *rp = eq + 1;
                    fe_skip_ws(&rp);
                    fb_append(&sel_sql, rp);
                }
                if (fe_extract_sql_host_vars(fp, sel_sql.data != NULL ? sel_sql.data : "",
                                             file, line,
                                             &st->u.sql.sql_text,
                                             &st->u.sql.in_params,
                                             &st->u.sql.in_inds,
                                             &st->u.sql.n_in_params) != 0) {
                    fb_free(&sel_sql);
                    return NULL;
                }
                fb_free(&sel_sql);
                return st;
            }
        }
        p = save;
        if (fe_read_word(&p, w2, sizeof(w2)) == 0) {
            if (fe_eq_ci(w2, "OPTION")) {
                st->u.sql.kind = IBMI_IR_SQL_SET_OPTION;
                st->u.sql.sql_text = ibmi_ir_strdup(fp->m, sql_body);
                return st;
            }
            if (fe_eq_ci(w2, "SCHEMA") || fe_eq_ci(w2, "PATH")
                    || fe_eq_ci(w2, "CURRENT") || fe_eq_ci(w2, "TRANSACTION")
                    || fe_eq_ci(w2, "RESULT")) {
                st->u.sql.kind = IBMI_IR_SQL_EXEC_DML;
                if (fe_extract_sql_host_vars(fp, sql_body, file, line,
                                             &st->u.sql.sql_text,
                                             &st->u.sql.in_params,
                                             &st->u.sql.in_inds,
                                             &st->u.sql.n_in_params) != 0) {
                    return NULL;
                }
                return st;
            }
        }
        p = save;
    }

    /* EXEC SQL VALUES (exprs) INTO :v1, :v2, ... -> SELECT exprs INTO :v1, :v2, ... */
    if (fe_eq_ci(w1, "VALUES")) {
        const char *into_kw = fe_find_sql_kw(p, "INTO");
        if (into_kw != NULL) {
            char val_buf[2048];
            size_t vl = (size_t)(into_kw - p);
            FeBuf sel_sql;
            if (vl >= sizeof(val_buf)) vl = sizeof(val_buf) - 1u;
            memcpy(val_buf, p, vl);
            val_buf[vl] = '\0';
            fe_trim_inplace(val_buf);
            /* Strip single outer matching (...) around VALUES (...) */
            if (val_buf[0] == '(' && val_buf[strlen(val_buf) - 1u] == ')') {
                size_t k, len_v = strlen(val_buf);
                int depth = 0, outer_ok = 1;
                for (k = 0u; k + 1u < len_v; k++) {
                    if (val_buf[k] == '(') depth++;
                    else if (val_buf[k] == ')') {
                        depth--;
                        if (depth == 0) { outer_ok = 0; break; }
                    }
                }
                if (outer_ok) {
                    val_buf[len_v - 1u] = '\0';
                    memmove(val_buf, val_buf + 1, len_v - 1u);
                    fe_trim_inplace(val_buf);
                }
            }
            st->u.sql.kind = IBMI_IR_SQL_SELECT_INTO;
            if (fe_parse_into_list(fp, into_kw + 4, file, line,
                                   &st->u.sql.into_vars,
                                   &st->u.sql.into_inds,
                                   &st->u.sql.n_into_vars) != 0) {
                return NULL;
            }
            fb_init(&sel_sql);
            fb_append(&sel_sql, "SELECT ");
            fb_append(&sel_sql, val_buf);
            if (fe_extract_sql_host_vars(fp, sel_sql.data != NULL ? sel_sql.data : "",
                                         file, line,
                                         &st->u.sql.sql_text,
                                         &st->u.sql.in_params,
                                         &st->u.sql.in_inds,
                                         &st->u.sql.n_in_params) != 0) {
                fb_free(&sel_sql);
                return NULL;
            }
            fb_free(&sel_sql);
            return st;
        }
    }

    /* EXEC SQL DECLARE GLOBAL TEMPORARY TABLE ... OR DECLARE <cur> CURSOR FOR <select> */
    if (fe_eq_ci(w1, "DECLARE")) {
        char cname[IBMI_IR_MAX_NAME];
        const char *for_kw;
        if (fe_read_ident(&p, cname, sizeof(cname)) != 0) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Expected cursor name in DECLARE");
            return NULL;
        }
        if (fe_eq_ci(cname, "GLOBAL")) {
            st->u.sql.kind = IBMI_IR_SQL_EXEC_DML;
            if (fe_extract_sql_host_vars(fp, sql_body, file, line,
                                         &st->u.sql.sql_text,
                                         &st->u.sql.in_params,
                                         &st->u.sql.in_inds,
                                         &st->u.sql.n_in_params) != 0) {
                return NULL;
            }
            return st;
        }
        for_kw = fe_find_sql_kw(p, "FOR");
        if (for_kw == NULL) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Expected CURSOR FOR in DECLARE");
            return NULL;
        }
        {
            const char *hold_kw = fe_find_sql_kw(p, "HOLD");
            const char *with_kw = fe_find_sql_kw(p, "WITH");
            if (with_kw != NULL && hold_kw != NULL
                    && with_kw < hold_kw && hold_kw < for_kw) {
                st->u.sql.with_hold = 1u;
            }
        }
        for_kw += 3;
        fe_skip_ws(&for_kw);
        st->u.sql.kind = IBMI_IR_SQL_DECLARE_CURSOR;
        fe_copy_upper(st->u.sql.cursor_name, sizeof(st->u.sql.cursor_name), cname);
        if (fe_extract_sql_host_vars(fp, for_kw, file, line,
                                     &st->u.sql.sql_text,
                                     &st->u.sql.in_params,
                                     &st->u.sql.in_inds,
                                     &st->u.sql.n_in_params) != 0) {
            return NULL;
        }
        if (fp->m->n_cursors < IBMI_IR_MAX_CURSORS) {
            IbmiIrSqlCursor *c = &fp->m->cursors[fp->m->n_cursors++];
            memset(c, 0, sizeof(*c));
            fe_copy_upper(c->name, sizeof(c->name), cname);
            c->sql_text = st->u.sql.sql_text;
            c->params = st->u.sql.in_params;
            c->param_inds = st->u.sql.in_inds;
            c->n_params = st->u.sql.n_in_params;
            c->with_hold = st->u.sql.with_hold;
            c->line = line;
        }
        return st;
    }

    /* EXEC SQL OPEN <cur> */
    if (fe_eq_ci(w1, "OPEN")) {
        char cname[IBMI_IR_MAX_NAME];
        const IbmiIrSqlCursor *cur;
        if (fe_read_ident(&p, cname, sizeof(cname)) != 0) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Expected cursor name in OPEN");
            return NULL;
        }
        st->u.sql.kind = IBMI_IR_SQL_OPEN_CURSOR;
        fe_copy_upper(st->u.sql.cursor_name, sizeof(st->u.sql.cursor_name), cname);
        cur = ibmi_ir_find_cursor(fp->m, cname);
        if (cur != NULL) {
            st->u.sql.in_params = cur->params;
            st->u.sql.in_inds = cur->param_inds;
            st->u.sql.n_in_params = cur->n_params;
        }
        return st;
    }

    /* EXEC SQL CLOSE <cur> */
    if (fe_eq_ci(w1, "CLOSE")) {
        char cname[IBMI_IR_MAX_NAME];
        if (fe_read_ident(&p, cname, sizeof(cname)) != 0) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Expected cursor name in CLOSE");
            return NULL;
        }
        st->u.sql.kind = IBMI_IR_SQL_CLOSE_CURSOR;
        fe_copy_upper(st->u.sql.cursor_name, sizeof(st->u.sql.cursor_name), cname);
        return st;
    }

    /* EXEC SQL FETCH [NEXT] [FROM] <cur> INTO :v1, :v2, ... */
    if (fe_eq_ci(w1, "FETCH")) {
        char tok[IBMI_IR_MAX_NAME];
        const char *into_kw;
        if (fe_read_ident(&p, tok, sizeof(tok)) != 0) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Malformed FETCH statement");
            return NULL;
        }
        if (fe_eq_ci(tok, "NEXT")) {
            if (fe_read_ident(&p, tok, sizeof(tok)) != 0) {
                ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Malformed FETCH NEXT");
                return NULL;
            }
        }
        if (fe_eq_ci(tok, "FROM")) {
            if (fe_read_ident(&p, tok, sizeof(tok)) != 0) {
                ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Malformed FETCH FROM");
                return NULL;
            }
        }
        into_kw = fe_find_sql_kw(p, "INTO");
        if (into_kw == NULL) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "FETCH missing INTO clause");
            return NULL;
        }
        st->u.sql.kind = IBMI_IR_SQL_FETCH_CURSOR;
        fe_copy_upper(st->u.sql.cursor_name, sizeof(st->u.sql.cursor_name), tok);
        if (fe_parse_into_list(fp, into_kw + 4, file, line,
                               &st->u.sql.into_vars,
                               &st->u.sql.into_inds,
                               &st->u.sql.n_into_vars) != 0) {
            return NULL;
        }
        return st;
    }

    /* EXEC SQL [WITH ...] SELECT ... INTO :v1, :v2 ... [FROM ...] */
    if (fe_eq_ci(w1, "SELECT") || fe_eq_ci(w1, "WITH")) {
        const char *into_kw = fe_find_sql_kw(sql_body, "INTO");
        if (into_kw == NULL) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file,
                             "EXEC SQL SELECT requires INTO clause (or DECLARE CURSOR)");
            return NULL;
        }
        {
            const char *from_kw = fe_find_sql_kw(into_kw + 4, "FROM");
            char into_buf[512];
            size_t ilen;
            FeBuf clean_sql;
            fb_init(&clean_sql);
            fb_append_n(&clean_sql, sql_body, (size_t)(into_kw - sql_body));
            if (from_kw != NULL) {
                ilen = (size_t)(from_kw - (into_kw + 4));
                fb_append_c(&clean_sql, ' ');
                fb_append(&clean_sql, from_kw);
            } else {
                ilen = strlen(into_kw + 4);
            }
            if (ilen >= sizeof(into_buf)) ilen = sizeof(into_buf) - 1u;
            memcpy(into_buf, into_kw + 4, ilen);
            into_buf[ilen] = '\0';
            fe_trim_inplace(into_buf);

            st->u.sql.kind = IBMI_IR_SQL_SELECT_INTO;
            if (fe_parse_into_list(fp, into_buf, file, line,
                                   &st->u.sql.into_vars,
                                   &st->u.sql.into_inds,
                                   &st->u.sql.n_into_vars) != 0) {
                fb_free(&clean_sql);
                return NULL;
            }
            if (fe_extract_sql_host_vars(fp, clean_sql.data != NULL ? clean_sql.data : "",
                                         file, line,
                                         &st->u.sql.sql_text,
                                         &st->u.sql.in_params,
                                         &st->u.sql.in_inds,
                                         &st->u.sql.n_in_params) != 0) {
                fb_free(&clean_sql);
                return NULL;
            }
            fb_free(&clean_sql);
            return st;
        }
    }

    /* EXEC SQL COMMIT / ROLLBACK */
    if (fe_eq_ci(w1, "COMMIT") || fe_eq_ci(w1, "ROLLBACK")) {
        st->u.sql.kind = IBMI_IR_SQL_EXEC_DML;
        st->u.sql.sql_text = ibmi_ir_strdup(fp->m, sql_body);
        return st;
    }

    /* EXEC SQL GET DIAGNOSTICS [CONDITION 1] :var = ITEM_NAME */
    if (fe_eq_ci(w1, "GET")) {
        const char *colon = strchr(p, ':');
        const char *eq = (colon != NULL) ? strchr(colon + 1, '=') : NULL;
        if (colon != NULL && eq != NULL) {
            char vbuf[128], item[64];
            size_t vl = (size_t)(eq - (colon + 1));
            const char *ip = eq + 1;
            IbmiIrExpr *lhs;
            if (vl >= sizeof(vbuf)) vl = sizeof(vbuf) - 1u;
            memcpy(vbuf, colon + 1, vl);
            vbuf[vl] = '\0';
            fe_trim_inplace(vbuf);
            fe_skip_ws(&ip);
            item[0] = '\0';
            (void)fe_read_word(&ip, item, sizeof(item));
            lhs = fe_parse_full_expr(fp, vbuf, file, line);
            if (lhs == NULL) return NULL;
            st->u.sql.kind = IBMI_IR_SQL_GET_DIAG;
            fe_copy_upper(st->u.sql.cursor_name, sizeof(st->u.sql.cursor_name),
                          item[0] != '\0' ? item : "MESSAGE_TEXT");
            st->u.sql.into_vars = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, sizeof(IbmiIrExpr *));
            if (st->u.sql.into_vars == NULL) return NULL;
            st->u.sql.into_vars[0] = lhs;
            st->u.sql.n_into_vars = 1u;
            return st;
        }
        st->u.sql.kind = IBMI_IR_SQL_SET_OPTION;
        st->u.sql.sql_text = ibmi_ir_strdup(fp->m, sql_body);
        return st;
    }

    /* EXEC SQL EXECUTE IMMEDIATE :stmtVar */
    if (fe_eq_ci(w1, "EXECUTE")) {
        char w_imm[32];
        const char *sp = p;
        fe_skip_ws(&sp);
        if (fe_read_word(&sp, w_imm, sizeof(w_imm)) == 0 && fe_eq_ci(w_imm, "IMMEDIATE")) {
            const char *colon;
            fe_skip_ws(&sp);
            colon = (*sp == ':') ? sp + 1 : sp;
            {
                IbmiIrExpr *expr = fe_parse_full_expr(fp, colon, file, line);
                if (expr == NULL) return NULL;
                st->u.sql.kind = IBMI_IR_SQL_EXEC_IMMEDIATE;
                st->u.sql.in_params = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, sizeof(IbmiIrExpr *));
                if (st->u.sql.in_params == NULL) return NULL;
                st->u.sql.in_params[0] = expr;
                st->u.sql.n_in_params = 1u;
                return st;
            }
        }
    }

    /* EXEC SQL PREPARE <stmt_name> FROM :stmtVar */
    if (fe_eq_ci(w1, "PREPARE")) {
        char sname[IBMI_IR_MAX_NAME];
        const char *from_kw;
        if (fe_read_ident(&p, sname, sizeof(sname)) != 0) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "Expected statement name in PREPARE");
            return NULL;
        }
        from_kw = fe_find_sql_kw(p, "FROM");
        if (from_kw == NULL) {
            ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file, "PREPARE missing FROM clause");
            return NULL;
        }
        from_kw += 4;
        fe_skip_ws(&from_kw);
        if (*from_kw == ':') from_kw++;
        {
            IbmiIrExpr *expr = fe_parse_full_expr(fp, from_kw, file, line);
            if (expr == NULL) return NULL;
            st->u.sql.kind = IBMI_IR_SQL_PREPARE;
            fe_copy_upper(st->u.sql.cursor_name, sizeof(st->u.sql.cursor_name), sname);
            st->u.sql.in_params = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, sizeof(IbmiIrExpr *));
            if (st->u.sql.in_params == NULL) return NULL;
            st->u.sql.in_params[0] = expr;
            st->u.sql.n_in_params = 1u;
            return st;
        }
    }

    /* EXEC SQL INSERT / UPDATE / DELETE / MERGE / CALL / CREATE / DROP / ALTER / TRUNCATE */
    if (fe_eq_ci(w1, "INSERT") || fe_eq_ci(w1, "UPDATE") || fe_eq_ci(w1, "DELETE")
            || fe_eq_ci(w1, "MERGE") || fe_eq_ci(w1, "CALL")
            || fe_eq_ci(w1, "CREATE") || fe_eq_ci(w1, "DROP")
            || fe_eq_ci(w1, "ALTER") || fe_eq_ci(w1, "TRUNCATE")) {
        st->u.sql.kind = IBMI_IR_SQL_EXEC_DML;
        if (fe_extract_sql_host_vars(fp, sql_body, file, line,
                                     &st->u.sql.sql_text,
                                     &st->u.sql.in_params,
                                     &st->u.sql.in_inds,
                                     &st->u.sql.n_in_params) != 0) {
            return NULL;
        }
        return st;
    }

    ibmi_ir_add_diag(fp->m, "SQL0104", 30, line, file,
                     "Unsupported EXEC SQL statement '%s'", w1);
    return NULL;
}

/* =========================================================================
 * Section 7: Statement Parser (Free-Format & Fixed-Format Lowering)
 * ========================================================================= */

typedef struct {
    const char *name;
    IbmiIrFileIoOp op;
    int takes_key;     /* 0=never, 1=required, 2=optional */
} FeFileIoDesc;

static const FeFileIoDesc fe_io_table[] = {
    { "OPEN",   IBMI_IR_IO_OPEN,   0 },
    { "CLOSE",  IBMI_IR_IO_CLOSE,  0 },
    { "SETLL",  IBMI_IR_IO_SETLL,  1 },
    { "SETGT",  IBMI_IR_IO_SETGT,  1 },
    { "CHAIN",  IBMI_IR_IO_CHAIN,  1 },
    { "READ",   IBMI_IR_IO_READ,   0 },
    { "READE",  IBMI_IR_IO_READE,  1 },
    { "READP",  IBMI_IR_IO_READP,  0 },
    { "READPE", IBMI_IR_IO_READPE, 1 },
    { "WRITE",  IBMI_IR_IO_WRITE,  0 },
    { "UPDATE", IBMI_IR_IO_UPDATE, 0 },
    { "DELETE", IBMI_IR_IO_DELETE, 2 },
    { "UNLOCK", IBMI_IR_IO_UNLOCK, 0 },
    { "EXFMT",  IBMI_IR_IO_EXFMT,  0 },
    { "READC",  IBMI_IR_IO_READC,  0 }
};

static const FeFileIoDesc *fe_lookup_io_op(const char *kw)
{
    size_t i;
    for (i = 0u; i < sizeof(fe_io_table) / sizeof(fe_io_table[0]); i++) {
        if (fe_eq_ci(fe_io_table[i].name, kw)) return &fe_io_table[i];
    }
    return NULL;
}

/* Strip optional opcode extenders like (E), (H), (N), (EN) immediately after kw. */
static void fe_read_extenders(const char **p, uint8_t *err_e, uint8_t *half_h, uint8_t *nolock_n)
{
    *err_e = 0u;
    *half_h = 0u;
    *nolock_n = 0u;
    if (**p == '(') {
        const char *q = *p + 1;
        while (*q != '\0' && *q != ')') {
            char c = (char)toupper((unsigned char)*q);
            if (c == 'E') *err_e = 1u;
            else if (c == 'H') *half_h = 1u;
            else if (c == 'N') *nolock_n = 1u;
            else if (c == 'D' || c == 'T' || c == 'Z' || c == 'M' || c == 'R' || c == 'P') { /* valid opcode extenders */ }
            else if (!isspace((unsigned char)c)) return; /* not an extender */
            q++;
        }
        if (*q == ')') {
            *p = q + 1;
        }
    }
}

static IbmiIrExpr *fe_resolve_klist(FeParser *fp, const char *name,
                                    const char *file, unsigned line)
{
    size_t i, j;
    for (i = 0u; i < fp->n_klists; i++) {
        if (fe_eq_ci(fp->klists[i].name, name)) {
            IbmiIrExpr *kl = (IbmiIrExpr *)ibmi_ir_alloc(fp->m, sizeof(*kl));
            if (kl == NULL) return NULL;
            kl->kind = IBMI_IR_EXPR_KEYLIST;
            kl->line = line;
            kl->file = file;
            kl->u.keylist.items = (IbmiIrExpr **)ibmi_ir_alloc(
                fp->m, fp->klists[i].n_fields * sizeof(IbmiIrExpr *));
            if (kl->u.keylist.items == NULL) return NULL;
            for (j = 0u; j < fp->klists[i].n_fields; j++) {
                kl->u.keylist.items[j] = fe_parse_full_expr(fp, fp->klists[i].fields[j], file, line);
                if (kl->u.keylist.items[j] == NULL) return NULL;
            }
            kl->u.keylist.n_items = fp->klists[i].n_fields;
            return kl;
        }
    }
    return NULL;
}

static IbmiIrStmt *fe_parse_file_io_stmt(FeParser *fp, const FeFileIoDesc *desc,
                                         const char *p, uint8_t err_e, uint8_t nolock_n,
                                         const char *file, unsigned line)
{
    IbmiIrStmt *st = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*st));
    char target[IBMI_IR_MAX_NAME];
    char ds_name[IBMI_IR_MAX_NAME];
    if (st == NULL) return NULL;
    st->kind = IBMI_IR_STMT_FILE_IO;
    st->line = line;
    st->file = file;
    st->u.file_io.op = desc->op;
    st->u.file_io.err_ext = err_e;
    st->u.file_io.no_lock = nolock_n;

    fe_skip_ws(&p);
    if (desc->takes_key == 1) {
        /* Parse key expression: (k1:k2), *start, *end, *loval, *hival, klist, or expr */
        FeExprCtx ec;
        ec.fp = fp;
        ec.p = p;
        ec.file = file;
        ec.line = line;
        /* Check KLIST name first */
        {
            const char *save = p;
            char kword[IBMI_IR_MAX_NAME];
            if (fe_read_ident(&p, kword, sizeof(kword)) == 0) {
                IbmiIrExpr *kl = fe_resolve_klist(fp, kword, file, line);
                if (kl != NULL) {
                    st->u.file_io.key = kl;
                    ec.p = p;
                } else {
                    p = save;
                    st->u.file_io.key = fe_parse_primary(&ec);
                }
            } else {
                p = save;
                st->u.file_io.key = fe_parse_primary(&ec);
            }
        }
        if (st->u.file_io.key == NULL) return NULL;
        p = ec.p;
    } else if (desc->takes_key == 2) {
        /* DELETE [key] target: if there are 2 tokens, first is key, second is target */
        const char *save = p;
        char tok1[IBMI_IR_MAX_NAME];
        if (fe_read_ident(&p, tok1, sizeof(tok1)) == 0) {
            fe_skip_ws(&p);
            if (*p == '\0') {
                /* Single token -> just target (delete current record) */
                p = save;
            } else {
                FeExprCtx ec;
                ec.fp = fp; ec.p = save; ec.file = file; ec.line = line;
                st->u.file_io.key = fe_parse_primary(&ec);
                if (st->u.file_io.key == NULL) return NULL;
                p = ec.p;
            }
        } else {
            FeExprCtx ec;
            ec.fp = fp; ec.p = save; ec.file = file; ec.line = line;
            st->u.file_io.key = fe_parse_primary(&ec);
            if (st->u.file_io.key == NULL) return NULL;
            p = ec.p;
        }
    }

    if (desc->op == IBMI_IR_IO_CLOSE && fe_starts_ci(p, "*ALL")
            && !fe_is_id_char(p[4])) {
        fe_copy_str(target, sizeof(target), "*ALL");
        p += 4;
    } else if (fe_read_ident(&p, target, sizeof(target)) != 0) {
        ibmi_ir_add_diag(fp->m, "RNF5001", 30, line, file,
                         "Expected file or record format name for %s", desc->name);
        return NULL;
    }
    fe_copy_upper(st->u.file_io.target, sizeof(st->u.file_io.target), target);

    /* Optional result DS (supports scalar DS name, indexed DS array elem, FROM expr, or PRTF line expr) */
    fe_skip_ws(&p);
    if (*p != '\0' && !(desc->op == IBMI_IR_IO_UPDATE && fe_starts_ci(p, "%FIELDS"))) {
        if ((desc->op == IBMI_IR_IO_WRITE || desc->op == IBMI_IR_IO_UPDATE)
                && fe_starts_ci(p, "FROM") && (p[4] == ' ' || p[4] == '\t')) {
            p += 4;
            fe_skip_ws(&p);
        }
        st->u.file_io.ds_target = fe_parse_full_expr(fp, p, file, line);
        if (st->u.file_io.ds_target == NULL) return NULL;
    }
    (void)ds_name;
    return st;
}

typedef enum {
    FE_BLK_IF = 1,
    FE_BLK_SELECT,
    FE_BLK_DOW,
    FE_BLK_DOU,
    FE_BLK_FOR,
    FE_BLK_MONITOR
} FeBlkKind;

typedef struct {
    FeBlkKind kind;
    IbmiIrStmt *stmt;
    IbmiIrStmtList *cur_list;
    unsigned line;
} FeBlockFrame;

static int fe_parse_fixed_slice(const char *line, size_t col_start_1, size_t col_end_1,
                                char *out, size_t cap)
{
    size_t len = strlen(line);
    size_t i = 0u, col = 1u, out_n = 0u;
    int has_utf8 = 0;

    for (i = 0u; i < len; i++) {
        if ((unsigned char)line[i] >= 0x80u) { has_utf8 = 1; break; }
    }
    if (!has_utf8) {
        size_t s = col_start_1 - 1u;
        size_t e = col_end_1;
        size_t n;
        if (s >= len) {
            out[0] = '\0';
            return 0;
        }
        if (e > len) e = len;
        n = e - s;
        if (n >= cap) n = cap - 1u;
        memcpy(out, line + s, n);
        out[n] = '\0';
        fe_trim_inplace(out);
        return out[0] != '\0';
    }
    /* UTF-8 display-column slicing with IBM i DBCS Shift-Out/Shift-In (+1 col each) */
    {
        int in_dbcs = 0;
        i = 0u;
        while (i < len && col <= col_end_1) {
            unsigned char c = (unsigned char)line[i];
            size_t seq_len = 1u;
            size_t disp_w = 1u;
            if ((c & 0xE0u) == 0xC0u && i + 1u < len) {
                seq_len = 2u;
                disp_w = 1u;
            } else if ((c & 0xF0u) == 0xE0u && i + 2u < len) {
                seq_len = 3u;
                disp_w = (c >= 0xE3u) ? 2u : 1u;
            } else if ((c & 0xF8u) == 0xF0u && i + 3u < len) {
                seq_len = 4u;
                disp_w = 2u;
            }
            if (disp_w == 2u && !in_dbcs) {
                col += 1u; /* DBCS Shift-Out (0x0E) */
                in_dbcs = 1;
            } else if (disp_w == 1u && in_dbcs) {
                col += 1u; /* DBCS Shift-In (0x0F) */
                in_dbcs = 0;
            }
            if (col >= col_start_1 && col <= col_end_1 && out_n + seq_len < cap) {
                memcpy(out + out_n, line + i, seq_len);
                out_n += seq_len;
            }
            i += seq_len;
            col += disp_w;
        }
    }
    out[out_n] = '\0';
    fe_trim_inplace(out);
    return out[0] != '\0';
}

/* Forward declaration for recursive procedure body parsing */
static int fe_parse_body(FeParser *fp, const FeStmtVec *vec, size_t *idx,
                         IbmiIrStmtList *root_list, int in_proc);

static int fe_kws_has_like(const char *kws)
{
    const char *p = kws;
    while (*p != '\0') {
        char w[32];
        fe_skip_ws(&p);
        if (*p == '\0') break;
        if (fe_read_word(&p, w, sizeof(w)) == 0) {
            if (fe_eq_ci(w, "LIKE") || fe_eq_ci(w, "LIKEDS") || fe_eq_ci(w, "LIKEREC")) {
                return 1;
            }
            fe_skip_ws(&p);
            if (*p == '(') {
                char skip_buf[256];
                (void)fe_read_paren(&p, skip_buf, sizeof(skip_buf));
            }
        } else {
            p++;
        }
    }
    return 0;
}

static int fe_d_kws_unclosed_quote(const char *s, size_t *last_ns_out)
{
    int in_q = 0;
    size_t i = 0u, last_ns = 0u;
    while (s[i] != '\0') {
        if (s[i] == '\'') {
            if (in_q && s[i + 1u] == '\'') {
                last_ns = i + 2u;
                i += 2u;
                continue;
            }
            in_q = !in_q;
        }
        if (!isspace((unsigned char)s[i])) {
            last_ns = i + 1u;
        }
        i++;
    }
    if (last_ns_out != NULL) *last_ns_out = last_ns;
    return in_q;
}

static void fe_collect_fixed_d_cont(const FeStmtVec *vec, size_t *idx,
                                    char *kws, size_t kws_cap)
{
    while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
            && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'D') {
        char cn[32], cdt[4], clen[16], cit[4], cdec[8], ckws[256];
        const char *nl = vec->items[*idx + 1u].text;
        size_t last_ns = 0u;
        int in_q;
        fe_parse_fixed_slice(nl, 7u, 21u, cn, sizeof(cn));
        fe_parse_fixed_slice(nl, 24u, 25u, cdt, sizeof(cdt));
        fe_parse_fixed_slice(nl, 33u, 39u, clen, sizeof(clen));
        fe_parse_fixed_slice(nl, 40u, 40u, cit, sizeof(cit));
        fe_parse_fixed_slice(nl, 41u, 42u, cdec, sizeof(cdec));
        fe_parse_fixed_slice(nl, 44u, 80u, ckws, sizeof(ckws));
        if (cn[0] != '\0' || cdt[0] != '\0' || clen[0] != '\0' || cit[0] != '\0' || cdec[0] != '\0') {
            break;
        }
        (*idx)++;
        in_q = fe_d_kws_unclosed_quote(kws, &last_ns);
        if (in_q && last_ns > 0u && (kws[last_ns - 1u] == '+' || kws[last_ns - 1u] == '-')) {
            char cont_ch = kws[last_ns - 1u];
            char raw_cont[128];
            size_t nl_len = strlen(nl);
            size_t start_col = 43u; /* col 44 (0-based) */
            size_t end_col = nl_len < 80u ? nl_len : 80u;
            size_t rlen = 0u, cur_l;
            kws[last_ns - 1u] = '\0';
            if (cont_ch == '+') {
                /* '+' continues at the first non-blank character in cols 7-80 */
                start_col = 6u;
                while (start_col < end_col && (nl[start_col] == ' ' || nl[start_col] == '\t')) {
                    start_col++;
                }
            }
            if (start_col < end_col) {
                rlen = end_col - start_col;
                if (rlen >= sizeof(raw_cont)) rlen = sizeof(raw_cont) - 1u;
                memcpy(raw_cont, nl + start_col, rlen);
            }
            raw_cont[rlen] = '\0';
            /* Trim only trailing CR/spaces after the last non-space char (which is '-'/'+' if
             * continuing, preserving any literal spaces before the continuation marker, or the
             * closing quote/paren on the final chunk). */
            while (rlen > 0u && raw_cont[rlen - 1u] == '\r') {
                raw_cont[--rlen] = '\0';
            }
            if (cont_ch == '-' && rlen > 0u) {
                size_t r_end = rlen;
                while (r_end > 0u && (raw_cont[r_end - 1u] == ' ' || raw_cont[r_end - 1u] == '\t')) {
                    r_end--;
                }
                if (r_end > 0u && (raw_cont[r_end - 1u] == '-' || raw_cont[r_end - 1u] == '+')) {
                    raw_cont[r_end] = '\0';
                    rlen = r_end;
                } else {
                    /* Check if quote closed on this chunk: only trim outside the closing quote */
                    int q_in = 1;
                    size_t qi;
                    for (qi = 0u; qi < rlen; qi++) {
                        if (raw_cont[qi] == '\'') {
                            if (q_in && qi + 1u < rlen && raw_cont[qi + 1u] == '\'') qi++;
                            else q_in = !q_in;
                        }
                    }
                    if (!q_in) {
                        raw_cont[r_end] = '\0';
                        rlen = r_end;
                    }
                }
            } else {
                while (rlen > 0u && (raw_cont[rlen - 1u] == ' ' || raw_cont[rlen - 1u] == '\t')) {
                    raw_cont[--rlen] = '\0';
                }
            }
            cur_l = strlen(kws);
            if (cur_l < kws_cap - 1u && rlen > 0u) {
                fe_copy_str(kws + cur_l, kws_cap - cur_l, raw_cont);
            }
        } else if (ckws[0] != '\0') {
            size_t cur_l = strlen(kws);
            if (cur_l > 0u && cur_l + 1u < kws_cap) {
                kws[cur_l++] = ' ';
                kws[cur_l] = '\0';
            }
            if (cur_l < kws_cap - 1u) {
                fe_copy_str(kws + cur_l, kws_cap - cur_l, ckws);
            }
        }
    }
}

static void fe_define_inline_c_field(FeParser *fp, const char *line, const char *res,
                                     unsigned line_no)
{
    char rlen_s[16], rdec_s[8];
    unsigned len_v, dec_v;
    IbmiIrVar v;
    if (res == NULL || res[0] == '\0' || !fe_is_id_start(res[0])) return;
    if (strchr(res, '(') != NULL || strchr(res, '.') != NULL || strchr(res, ':') != NULL) return;
    fe_parse_fixed_slice(line, 64u, 68u, rlen_s, sizeof(rlen_s));
    fe_parse_fixed_slice(line, 69u, 70u, rdec_s, sizeof(rdec_s));
    if (rlen_s[0] == '\0') return;
    if (ibmi_ir_find_var(fp->m, fp->cur_proc, res) != NULL) return;
    if (ibmi_ir_find_ds(fp->m, fp->cur_proc, res) != NULL) return;
    len_v = (unsigned)strtoul(rlen_s, NULL, 10);
    dec_v = (unsigned)strtoul(rdec_s, NULL, 10);
    if (len_v == 0u) return;
    memset(&v, 0, sizeof(v));
    fe_copy_upper(v.name, sizeof(v.name), res);
    v.param_idx = -1;
    v.line = line_no;
    if (rdec_s[0] != '\0') {
        v.type.kind = IBMI_IR_TY_PACKED;
        v.type.digits = len_v;
        v.type.scale = dec_v;
    } else {
        v.type.kind = IBMI_IR_TY_CHAR;
        v.type.length = len_v;
    }
    (void)fe_add_var(fp, fp->cur_proc, &v);
}

static int fe_emit_ind_assign_expr(FeParser *fp, IbmiIrStmtList *list,
                                   const char *ind2, const char *rhs_text,
                                   const char *file, unsigned line_no)
{
    char lhs_s[16];
    IbmiIrStmt *as;
    if (ind2 == NULL || !(isdigit((unsigned char)ind2[0]) && isdigit((unsigned char)ind2[1]))) {
        return 0;
    }
    as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
    if (as == NULL) return -1;
    snprintf(lhs_s, sizeof(lhs_s), "*IN%.2s", ind2);
    as->kind = IBMI_IR_STMT_ASSIGN;
    as->line = line_no;
    as->file = file;
    as->u.assign.op = IBMI_IR_ASSIGN_EQ;
    as->u.assign.lhs = fe_parse_full_expr(fp, lhs_s, file, line_no);
    as->u.assign.rhs = fe_parse_full_expr(fp, rhs_text, file, line_no);
    if (as->u.assign.lhs == NULL || as->u.assign.rhs == NULL) return -1;
    (void)ibmi_ir_stmt_list_push(fp->m, list, as);
    return 0;
}

static int fe_fixed_d_make_type(FeParser *fp, const char *flen, const char *itype,
                                const char *dec, const char *kws,
                                const char *file, unsigned line, IbmiIrType *out)
{
    unsigned len_v = (unsigned)strtoul(flen, NULL, 10);
    unsigned dec_v = (unsigned)strtoul(dec, NULL, 10);
    memset(out, 0, sizeof(*out));
    if (len_v == 0u && itype[0] == '\0' && dec[0] == '\0' && fe_kws_has_like(kws)) {
        const char *kp = kws;
        while (*kp != '\0') {
            char kw[32];
            const char *save;
            fe_skip_ws(&kp);
            if (*kp == '\0') break;
            save = kp;
            if (fe_read_word(&kp, kw, sizeof(kw)) == 0
                    && (fe_eq_ci(kw, "LIKE") || fe_eq_ci(kw, "LIKEDS"))) {
                kp = save;
                return fe_parse_type(fp, &kp, file, line, out);
            }
            fe_skip_ws(&kp);
            if (*kp == '(') {
                char skip_buf[256];
                (void)fe_read_paren(&kp, skip_buf, sizeof(skip_buf));
            }
        }
    }
    if (fe_eq_ci(itype, "I") || fe_eq_ci(itype, "B")) {
        out->kind = IBMI_IR_TY_INT;
        out->digits = len_v ? len_v : 10u;
        out->length = out->digits;
    } else if (fe_eq_ci(itype, "U")) {
        out->kind = IBMI_IR_TY_INT;
        out->digits = len_v ? len_v : 10u;
        out->length = out->digits;
        out->is_unsigned = 1u;
    } else if (fe_eq_ci(itype, "P") || (itype[0] == '\0' && dec[0] != '\0')) {
        out->kind = IBMI_IR_TY_PACKED;
        out->digits = len_v ? len_v : 9u;
        out->scale = dec_v;
    } else if (fe_eq_ci(itype, "S")) {
        out->kind = IBMI_IR_TY_ZONED;
        out->digits = len_v ? len_v : 9u;
        out->scale = dec_v;
    } else if (fe_eq_ci(itype, "F")) {
        if (fe_unsupported(fp->m, line, file,
                           "Fixed-format FLOAT (type F) is not implemented "
                           "(use --allow-unsupported to approximate as PACKED(15:4))") != 0) {
            return -1;
        }
        out->kind = IBMI_IR_TY_PACKED;
        out->digits = 15u;
        out->scale = 4u;
    } else if (fe_eq_ci(itype, "G") || fe_eq_ci(itype, "C") || fe_eq_ci(itype, "O")) {
        if (fe_unsupported(fp->m, line, file,
                           "Fixed-format Graphic/UCS-2/Object type (G/C/O) is not implemented "
                           "(use --allow-unsupported to approximate as CHAR)") != 0) {
            return -1;
        }
        out->kind = IBMI_IR_TY_CHAR;
        out->length = len_v ? len_v : 1u;
    } else if (fe_eq_ci(itype, "N")) {
        out->kind = IBMI_IR_TY_IND;
        out->length = 1u;
    } else if (fe_eq_ci(itype, "D")) {
        out->kind = IBMI_IR_TY_DATE;
        out->length = 10u;
        fe_copy_str(out->fmt, sizeof(out->fmt), "*ISO");
    } else if (fe_eq_ci(itype, "T")) {
        out->kind = IBMI_IR_TY_TIME;
        out->length = 8u;
        fe_copy_str(out->fmt, sizeof(out->fmt), "*ISO");
    } else if (fe_eq_ci(itype, "Z")) {
        out->kind = IBMI_IR_TY_TIMESTAMP;
        out->length = 26u;
    } else if (fe_eq_ci(itype, "*")) {
        out->kind = IBMI_IR_TY_INT;
        out->digits = 20u;
        out->length = 20u;
    } else if (strstr(kws, "VARYING") || strstr(kws, "varying")) {
        out->kind = IBMI_IR_TY_VARCHAR;
        out->length = len_v ? len_v : 1u;
    } else if (len_v > 0u || fe_eq_ci(itype, "A")) {
        out->kind = IBMI_IR_TY_CHAR;
        out->length = len_v ? len_v : 1u;
    } else {
        out->kind = IBMI_IR_TY_VOID;
    }
    return 0;
}

static int fe_handle_fixed_spec(FeParser *fp, const FeStmtVec *vec, size_t *idx,
                                FeBlockFrame *bstack, size_t *bdepth,
                                IbmiIrStmtList **cur_list, int *in_subr)
{
    const FeRawStmt *st = &vec->items[*idx];
    const char *line = st->text;
    char spec = (char)toupper((unsigned char)line[5]);

    /* H-spec -> CTL-OPT */
    if (spec == 'H') {
        char kws[256];
        fe_parse_fixed_slice(line, 7u, 80u, kws, sizeof(kws));
        fe_parse_ctl_opt(fp, kws);
        return 0;
    }

    /* F-spec -> DCL-F (with continuation keyword lines) */
    if (spec == 'F') {
        char fname[32], ftype[4], fdesig[4], fadd[4], rat[4], dev[16], kws[256];
        char synth[1024];
        FeBuf sb;
        fe_parse_fixed_slice(line, 7u, 16u, fname, sizeof(fname));
        if (fname[0] == '\0') return 0; /* stray continuation */
        fe_parse_fixed_slice(line, 17u, 17u, ftype, sizeof(ftype));
        fe_parse_fixed_slice(line, 18u, 18u, fdesig, sizeof(fdesig));
        if (fdesig[0] != '\0' && !fe_eq_ci(fdesig, "F")) {
            if (fe_unsupported(fp->m, st->line, st->file,
                               "Fixed-format RPG cycle/table file designation (F-spec col 18) is not implemented "
                               "(use --allow-unsupported to treat as full procedural)") != 0) {
                return -1;
            }
        }
        fe_parse_fixed_slice(line, 20u, 20u, fadd, sizeof(fadd));
        fe_parse_fixed_slice(line, 34u, 34u, rat, sizeof(rat));
        fe_parse_fixed_slice(line, 36u, 42u, dev, sizeof(dev));
        fe_parse_fixed_slice(line, 44u, 80u, kws, sizeof(kws));
        fb_init(&sb);
        fb_append(&sb, fname);
        fb_append_c(&sb, ' ');
        fb_append(&sb, fe_eq_ci(dev, "WORKSTN") ? "WORKSTN "
                     : fe_eq_ci(dev, "PRINTER") ? "PRINTER "
                     : "DISK ");
        if (fe_eq_ci(rat, "K")) fb_append(&sb, "KEYED ");
        if (!fe_eq_ci(dev, "WORKSTN") && !fe_eq_ci(dev, "PRINTER")) {
            fb_append(&sb, "USAGE(");
            if (fe_eq_ci(ftype, "U")) fb_append(&sb, "*UPDATE:*DELETE");
            else if (fe_eq_ci(ftype, "O")) fb_append(&sb, "*OUTPUT");
            else fb_append(&sb, "*INPUT");
            if (fe_eq_ci(fadd, "A")) fb_append(&sb, ":*OUTPUT");
            fb_append(&sb, ") ");
        }
        fb_append(&sb, kws);
        while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'F') {
            char cfn[32], ckws[256];
            fe_parse_fixed_slice(vec->items[*idx + 1u].text, 7u, 16u, cfn, sizeof(cfn));
            if (cfn[0] != '\0') break;
            (*idx)++;
            fe_parse_fixed_slice(vec->items[*idx].text, 44u, 80u, ckws, sizeof(ckws));
            if (ckws[0] != '\0') {
                fb_append_c(&sb, ' ');
                fb_append(&sb, ckws);
            }
        }
        fe_copy_str(synth, sizeof(synth), sb.data != NULL ? sb.data : "");
        fb_free(&sb);
        return fe_parse_dcl_f(fp, synth, st->file, st->line);
    }

    /* D-spec -> DCL-S / DCL-C / DCL-DS / DCL-PR / DCL-PI */
    if (spec == 'D') {
        char dname[64], dtype[4], flen[16], itype[4], dec[8], kws[1024];
        unsigned len_v, dec_v;
        /* Check for long-name continuation ending with "..." (e.g. DGetArtRefSalPrice...) */
        {
            char raw_after[128];
            size_t rl;
            fe_parse_fixed_slice(line, 7u, 80u, raw_after, sizeof(raw_after));
            rl = strlen(raw_after);
            if (rl >= 4u && strcmp(raw_after + rl - 3u, "...") == 0
                    && *idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                    && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'D') {
                raw_after[rl - 3u] = '\0';
                fe_trim_inplace(raw_after);
                fe_copy_str(dname, sizeof(dname), raw_after);
                (*idx)++;
                st = &vec->items[*idx];
                line = st->text;
            } else {
                fe_parse_fixed_slice(line, 7u, 21u, dname, sizeof(dname));
            }
        }
        fe_parse_fixed_slice(line, 24u, 25u, dtype, sizeof(dtype));
        fe_parse_fixed_slice(line, 33u, 39u, flen, sizeof(flen));
        fe_parse_fixed_slice(line, 40u, 40u, itype, sizeof(itype));
        fe_parse_fixed_slice(line, 41u, 42u, dec, sizeof(dec));
        fe_parse_fixed_slice(line, 44u, 80u, kws, sizeof(kws));
        fe_collect_fixed_d_cont(vec, idx, kws, sizeof(kws));
        len_v = (unsigned)strtoul(flen, NULL, 10);
        dec_v = (unsigned)strtoul(dec, NULL, 10);

        if (fe_eq_ci(dtype, "C")) {
            char synth[1536];
            snprintf(synth, sizeof(synth), "%s %s", dname, kws);
            return fe_parse_dcl_c(fp, synth, st->file, st->line);
        }
        if (fe_eq_ci(dtype, "PR")) {
            IbmiIrProto *pr;
            IbmiIrParam params[32];
            size_t np = 0u;
            const char *kp = kws;
            if (fp->m->n_protos >= IBMI_IR_MAX_PROTOS) {
                return ibmi_ir_add_diag(fp->m, "RNF0099", 30, st->line, st->file, "Too many prototypes");
            }
            pr = &fp->m->protos[fp->m->n_protos++];
            memset(pr, 0, sizeof(*pr));
            fe_copy_upper(pr->name, sizeof(pr->name), dname);
            fe_copy_upper(pr->ext_name, sizeof(pr->ext_name), dname);
            pr->ext_kind = IBMI_IR_EXT_BOUND;
            pr->line = st->line;
            if (fe_fixed_d_make_type(fp, flen, itype, dec, kws, st->file, st->line, &pr->ret_type) != 0) {
                return -1;
            }
            while (*kp != '\0') {
                char pkw[32], pinner[128];
                fe_skip_ws(&kp);
                if (*kp == '\0') break;
                if (fe_read_word(&kp, pkw, sizeof(pkw)) != 0) { kp++; continue; }
                pinner[0] = '\0';
                fe_skip_ws(&kp);
                if (*kp == '(') (void)fe_read_paren(&kp, pinner, sizeof(pinner));
                if (fe_eq_ci(pkw, "EXTPGM")) {
                    pr->ext_kind = IBMI_IR_EXT_PGM;
                    if (pinner[0] != '\0') {
                        fe_strip_quotes(pinner);
                        fe_copy_upper(pr->ext_name, sizeof(pr->ext_name), pinner);
                    }
                } else if (fe_eq_ci(pkw, "EXTPROC")) {
                    pr->ext_kind = IBMI_IR_EXT_BOUND;
                    if (pinner[0] != '\0') {
                        fe_strip_quotes(pinner);
                        fe_copy_upper(pr->ext_name, sizeof(pr->ext_name), pinner);
                    }
                }
            }
            while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                    && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'D') {
                char pn[32], pdt[4], pflen[16], pit[4], pdec[8], pkws[512];
                const char *nl = vec->items[*idx + 1u].text;
                fe_parse_fixed_slice(nl, 24u, 25u, pdt, sizeof(pdt));
                if (pdt[0] != '\0') break;
                (*idx)++;
                fe_parse_fixed_slice(nl, 7u, 21u, pn, sizeof(pn));
                fe_parse_fixed_slice(nl, 33u, 39u, pflen, sizeof(pflen));
                fe_parse_fixed_slice(nl, 40u, 40u, pit, sizeof(pit));
                fe_parse_fixed_slice(nl, 41u, 42u, pdec, sizeof(pdec));
                fe_parse_fixed_slice(nl, 44u, 80u, pkws, sizeof(pkws));
                fe_collect_fixed_d_cont(vec, idx, pkws, sizeof(pkws));
                if (pn[0] == '\0' && pflen[0] == '\0' && pit[0] == '\0' && pkws[0] == '\0') continue;
                if (np < 32u) {
                    IbmiIrVar tmpv;
                    memset(&params[np], 0, sizeof(params[np]));
                    memset(&tmpv, 0, sizeof(tmpv));
                    if (pn[0] != '\0' && !fe_eq_ci(pn, "*N")) {
                        fe_copy_upper(params[np].name, sizeof(params[np].name), pn);
                    }
                    if (fe_fixed_d_make_type(fp, pflen, pit, pdec, pkws,
                                             vec->items[*idx].file, vec->items[*idx].line,
                                             &params[np].type) != 0) {
                        return -1;
                    }
                    if (params[np].type.kind == IBMI_IR_TY_VOID) {
                        params[np].type.kind = IBMI_IR_TY_CHAR;
                        params[np].type.length = 1u;
                    }
                    if (fe_parse_var_keywords(fp, pkws, &tmpv,
                                              vec->items[*idx].file, vec->items[*idx].line) != 0) {
                        return -1;
                    }
                    params[np].is_const = tmpv.is_const;
                    params[np].is_value = tmpv.is_value;
                    params[np].is_nopass = tmpv.is_nopass;
                    np++;
                }
            }
            if (np > 0u) {
                pr->params = (IbmiIrParam *)ibmi_ir_alloc(fp->m, np * sizeof(*pr->params));
                if (pr->params == NULL) {
                    return ibmi_ir_add_diag(fp->m, "RNF0099", 40, st->line, st->file, "out of memory");
                }
                memcpy(pr->params, params, np * sizeof(*pr->params));
                pr->n_params = np;
            }
            return 0;
        }
        if (fe_eq_ci(dtype, "PI")) {
            int next_pidx = 0;
            if (fp->cur_proc != NULL) {
                IbmiIrType rt;
                if (fe_fixed_d_make_type(fp, flen, itype, dec, kws, st->file, st->line, &rt) != 0) {
                    return -1;
                }
                if (rt.kind != IBMI_IR_TY_VOID) {
                    fp->cur_proc->ret_type = rt;
                }
            }
            while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                    && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'D') {
                char pn[32], pdt[4], pflen[16], pit[4], pdec[8], pkws[512];
                const char *nl = vec->items[*idx + 1u].text;
                fe_parse_fixed_slice(nl, 24u, 25u, pdt, sizeof(pdt));
                if (pdt[0] != '\0') break;
                (*idx)++;
                fe_parse_fixed_slice(nl, 7u, 21u, pn, sizeof(pn));
                fe_parse_fixed_slice(nl, 33u, 39u, pflen, sizeof(pflen));
                fe_parse_fixed_slice(nl, 40u, 40u, pit, sizeof(pit));
                fe_parse_fixed_slice(nl, 41u, 42u, pdec, sizeof(pdec));
                fe_parse_fixed_slice(nl, 44u, 80u, pkws, sizeof(pkws));
                fe_collect_fixed_d_cont(vec, idx, pkws, sizeof(pkws));
                if (pn[0] == '\0') continue;
                {
                    IbmiIrVar v;
                    memset(&v, 0, sizeof(v));
                    fe_copy_upper(v.name, sizeof(v.name), pn);
                    v.is_param = 1u;
                    v.param_idx = next_pidx++;
                    v.line = vec->items[*idx].line;
                    if (fe_fixed_d_make_type(fp, pflen, pit, pdec, pkws,
                                             vec->items[*idx].file, vec->items[*idx].line,
                                             &v.type) != 0) {
                        return -1;
                    }
                    if (v.type.kind == IBMI_IR_TY_VOID) {
                        v.type.kind = IBMI_IR_TY_CHAR;
                        v.type.length = 1u;
                    }
                    if (fe_parse_var_keywords(fp, pkws, &v,
                                              vec->items[*idx].file, vec->items[*idx].line) != 0) {
                        return -1;
                    }
                    if (fp->cur_proc == NULL
                            && fe_instantiate_main_likeds_param(fp, &v, vec->items[*idx].file,
                                                                vec->items[*idx].line) != 0) {
                        return -1;
                    }
                    if (fp->cur_proc == NULL) {
                        size_t gi;
                        int updated = 0;
                        for (gi = 0u; gi < fp->m->n_globals; gi++) {
                            if (fe_eq_ci(fp->m->globals[gi].name, v.name)) {
                                v.is_file_field = fp->m->globals[gi].is_file_field;
                                fp->m->globals[gi] = v;
                                updated = 1;
                                break;
                            }
                        }
                        if (updated) continue;
                    }
                    if (fe_add_var(fp, fp->cur_proc, &v) == NULL) {
                        return ibmi_ir_add_diag(fp->m, "RNF0099", 40, v.line,
                                                vec->items[*idx].file, "out of memory");
                    }
                }
            }
            return 0;
        }
        if (fe_eq_ci(dtype, "S") || dtype[0] == '\0') {
            char synth[1536];
            char tstr[64];
            if (dname[0] == '\0') return 0; /* continuation/blank */
            if (len_v == 0u && itype[0] == '\0' && dec[0] == '\0' && fe_kws_has_like(kws)) {
                snprintf(synth, sizeof(synth), "%s %s", dname, kws);
            } else {
                if (fe_eq_ci(itype, "I") || fe_eq_ci(itype, "B")) snprintf(tstr, sizeof(tstr), "INT(%u)", len_v ? len_v : 10u);
                else if (fe_eq_ci(itype, "U")) snprintf(tstr, sizeof(tstr), "UNS(%u)", len_v ? len_v : 10u);
                else if (fe_eq_ci(itype, "P") || (itype[0] == '\0' && dec[0] != '\0'))
                    snprintf(tstr, sizeof(tstr), "PACKED(%u:%u)", len_v ? len_v : 9u, dec_v);
                else if (fe_eq_ci(itype, "S"))
                    snprintf(tstr, sizeof(tstr), "ZONED(%u:%u)", len_v ? len_v : 9u, dec_v);
                else if (fe_eq_ci(itype, "F")) {
                    if (fe_unsupported(fp->m, st->line, st->file,
                                       "Fixed-format FLOAT (type F) is not implemented "
                                       "(use --allow-unsupported to approximate as PACKED(15:4))") != 0) {
                        return -1;
                    }
                    snprintf(tstr, sizeof(tstr), "PACKED(15:4)");
                }
                else if (fe_eq_ci(itype, "G") || fe_eq_ci(itype, "C") || fe_eq_ci(itype, "O")) {
                    if (fe_unsupported(fp->m, st->line, st->file,
                                       "Fixed-format Graphic/UCS-2/Object type (G/C/O) is not implemented "
                                       "(use --allow-unsupported to approximate as CHAR)") != 0) {
                        return -1;
                    }
                    snprintf(tstr, sizeof(tstr), "CHAR(%u)", len_v ? len_v : 1u);
                }
                else if (fe_eq_ci(itype, "N")) snprintf(tstr, sizeof(tstr), "IND");
                else if (fe_eq_ci(itype, "D")) snprintf(tstr, sizeof(tstr), "DATE");
                else if (fe_eq_ci(itype, "T")) snprintf(tstr, sizeof(tstr), "TIME");
                else if (fe_eq_ci(itype, "Z")) snprintf(tstr, sizeof(tstr), "TIMESTAMP");
                else if (fe_eq_ci(itype, "*")) snprintf(tstr, sizeof(tstr), "POINTER");
                else if (strstr(kws, "VARYING") || strstr(kws, "varying"))
                    snprintf(tstr, sizeof(tstr), "VARCHAR(%u)", len_v ? len_v : 1u);
                else snprintf(tstr, sizeof(tstr), "CHAR(%u)", len_v ? len_v : 1u);
                snprintf(synth, sizeof(synth), "%s %s %s", dname, tstr, kws);
            }
            return fe_parse_dcl_s(fp, synth, st->file, st->line);
        }
        if (fe_eq_ci(dtype, "DS")) {
            IbmiIrDs ds_tmp;
            IbmiIrDs *ds;
            IbmiIrDsField *flds = NULL;
            size_t nf = 0u;
            const char *kp = kws;
            char ds_kind[4];
            fe_parse_fixed_slice(line, 23u, 23u, ds_kind, sizeof(ds_kind));
            if (fe_eq_ci(ds_kind, "U")) {
                if (fe_unsupported(fp->m, st->line, st->file,
                                   "Fixed-format UDS (auto-locked data area DS) is not implemented "
                                   "(use --allow-unsupported for legacy skip)") != 0) {
                    return -1;
                }
            }
            memset(&ds_tmp, 0, sizeof(ds_tmp));
            if (dname[0] != '\0') {
                fe_copy_upper(ds_tmp.name, sizeof(ds_tmp.name), dname);
            } else {
                size_t anon_id = fp->m->n_structs + (fp->cur_proc != NULL ? fp->cur_proc->n_structs : 0u);
                snprintf(ds_tmp.name, sizeof(ds_tmp.name), "__ANON_DS_%zu", anon_id);
            }
            ds_tmp.line = st->line;
            while (*kp != '\0') {
                char dkw[32], dinner[128];
                int has_p = 0;
                fe_skip_ws(&kp);
                if (*kp == '\0') break;
                if (fe_read_word(&kp, dkw, sizeof(dkw)) != 0) { kp++; continue; }
                dinner[0] = '\0';
                fe_skip_ws(&kp);
                if (*kp == '(') { (void)fe_read_paren(&kp, dinner, sizeof(dinner)); has_p = 1; }
                if (fe_eq_ci(dkw, "QUALIFIED")) {
                    ds_tmp.is_qualified = 1u;
                } else if (fe_eq_ci(dkw, "TEMPLATE")) {
                    ds_tmp.is_template = 1u;
                    ds_tmp.is_qualified = 1u;
                } else if (fe_eq_ci(dkw, "DIM")) {
                    ds_tmp.dim = fe_eval_dim_arg_ex(fp, dinner, &ds_tmp.is_auto_dim);
                } else if (fe_eq_ci(dkw, "BASED")) {
                    ds_tmp.is_based = 1u;
                    if (has_p && dinner[0] != '\0') {
                        fe_ensure_based_ptr(fp, dinner, st->line);
                    }
                } else if (fe_eq_ci(dkw, "LEN")) {
                    uint32_t dlen = fe_eval_dim_arg(fp, dinner);
                    if (dlen > ds_tmp.byte_size) {
                        ds_tmp.byte_size = dlen;
                    }
                } else if (fe_eq_ci(dkw, "LIKEDS")) {
                    const IbmiIrDs *base;
                    size_t bi;
                    fe_copy_upper(ds_tmp.likeds, sizeof(ds_tmp.likeds), dinner);
                    ds_tmp.is_qualified = 1u;
                    base = ibmi_ir_find_ds(fp->m, fp->cur_proc, ds_tmp.likeds);
                    if (base == NULL) {
                        return ibmi_ir_add_diag(fp->m, "RNF3308", 30, st->line, st->file,
                                                "LIKEDS(%s): template DS not found", ds_tmp.likeds);
                    }
                    ds_tmp.byte_size = base->byte_size;
                    ds_tmp.is_byte_backed = base->is_byte_backed;
                    if (base->n_fields > 0u) {
                        ds_tmp.fields = (IbmiIrDsField *)ibmi_ir_alloc(
                            fp->m, base->n_fields * sizeof(IbmiIrDsField));
                        if (ds_tmp.fields != NULL) {
                            memcpy(ds_tmp.fields, base->fields, base->n_fields * sizeof(IbmiIrDsField));
                            ds_tmp.n_fields = base->n_fields;
                            for (bi = 0u; bi < ds_tmp.n_fields; bi++) {
                                ds_tmp.fields[bi].has_byte_offset = 1u;
                                ds_tmp.fields[bi].overlay_target[0] = '\0';
                                ds_tmp.fields[bi].overlay_pos = 0u;
                            }
                        }
                    }
                } else if (fe_eq_ci(dkw, "LIKEREC")) {
                    if (fe_introspect_likerec_ds(fp, &ds_tmp, dinner, st->file, st->line) != 0) {
                        return -1;
                    }
                } else if (fe_eq_ci(dkw, "EXTNAME")) {
                    char *colon = strchr(dinner, ':');
                    if (colon != NULL) *colon = '\0';
                    fe_trim_inplace(dinner);
                    fe_strip_quotes(dinner);
                    fe_copy_upper(ds_tmp.extname, sizeof(ds_tmp.extname), dinner);
                    fe_introspect_extname_ds(fp, &ds_tmp);
                } else if (fe_eq_ci(dkw, "DTAARA")) {
                    ds_tmp.is_dtaara = 1u;
                    if (has_p && dinner[0] != '\0') {
                        fe_strip_quotes(dinner);
                        fe_copy_upper(ds_tmp.dtaara, sizeof(ds_tmp.dtaara), dinner);
                    } else {
                        fe_copy_upper(ds_tmp.dtaara, sizeof(ds_tmp.dtaara), ds_tmp.name);
                    }
                } else if (fe_eq_ci(dkw, "STATIC")) {
                    if (fp->cur_proc != NULL) {
                        if (fe_unsupported(fp->m, st->line, st->file,
                                           "Local STATIC data structure in subprocedures is not implemented "
                                           "(use --allow-unsupported for automatic storage)") != 0) {
                            return -1;
                        }
                    }
                }
            }
            /* Collect subsequent fixed D-spec subfields (dtype == "") */
            flds = (IbmiIrDsField *)calloc(IBMI_STORE_MAX_FIELDS, sizeof(*flds));
            if (flds == NULL) {
                return ibmi_ir_add_diag(fp->m, "RNF0099", 40, st->line, st->file, "out of memory");
            }
            while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                    && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'D') {
                char sname[32], sdtype[4], sflen[16], sitype[4], sdec[8], skws[512], sfpos[16];
                const char *nl = vec->items[*idx + 1u].text;
                fe_parse_fixed_slice(nl, 7u, 21u, sname, sizeof(sname));
                fe_parse_fixed_slice(nl, 24u, 25u, sdtype, sizeof(sdtype));
                if (sdtype[0] != '\0') break;
                (*idx)++;
                fe_parse_fixed_slice(nl, 26u, 32u, sfpos, sizeof(sfpos));
                fe_parse_fixed_slice(nl, 33u, 39u, sflen, sizeof(sflen));
                fe_parse_fixed_slice(nl, 40u, 40u, sitype, sizeof(sitype));
                fe_parse_fixed_slice(nl, 41u, 42u, sdec, sizeof(sdec));
                fe_parse_fixed_slice(nl, 44u, 80u, skws, sizeof(skws));
                fe_collect_fixed_d_cont(vec, idx, skws, sizeof(skws));
                if (sname[0] != '\0') {
                    if (nf >= IBMI_STORE_MAX_FIELDS) {
                        free(flds);
                        return ibmi_ir_add_diag(fp->m, "RNF0099", 30, vec->items[*idx].line,
                                                vec->items[*idx].file,
                                                "Too many DS subfields (max %u)",
                                                (unsigned)IBMI_STORE_MAX_FIELDS);
                    }
                    unsigned to_pos = (unsigned)strtoul(sflen, NULL, 10);
                    unsigned slen = to_pos;
                    unsigned sdecv = (unsigned)strtoul(sdec, NULL, 10);
                    unsigned sfposv = (unsigned)strtoul(sfpos, NULL, 10);
                    int has_from_to = (sfposv > 0u && to_pos >= sfposv);
                    const char *skp = skws;
                    if (has_from_to) {
                        slen = to_pos - sfposv + 1u;
                    }
                    memset(&flds[nf], 0, sizeof(flds[nf]));
                    fe_copy_upper(flds[nf].name, sizeof(flds[nf].name), sname);
                    flds[nf].line = vec->items[*idx].line;
                    flds[nf].pos_start = sfposv;
                    if (sfpos[0] == '\0' && sflen[0] == '\0' && sitype[0] == '\0'
                            && sdec[0] == '\0' && !fe_kws_has_like(skws)) {
                        const IbmiIrVar *exv = ibmi_ir_find_var(fp->m, fp->cur_proc, sname);
                        if (exv != NULL && exv->type.kind != IBMI_IR_TY_VOID
                                && exv->type.kind != IBMI_IR_TY_DS) {
                            flds[nf].type = exv->type;
                        } else {
                            flds[nf].type.kind = IBMI_IR_TY_CHAR;
                            flds[nf].type.length = 1u;
                            flds[nf].is_untyped_default = 1u;
                        }
                    } else if (fe_eq_ci(sitype, "I") || fe_eq_ci(sitype, "B")) {
                        flds[nf].type.kind = IBMI_IR_TY_INT;
                        if (fe_eq_ci(sitype, "B")) {
                            flds[nf].type.digits = (slen <= 2u) ? 4u : 9u;
                        } else {
                            flds[nf].type.digits = slen ? slen : 10u;
                        }
                        flds[nf].type.length = flds[nf].type.digits;
                    } else if (fe_eq_ci(sitype, "U")) {
                        flds[nf].type.kind = IBMI_IR_TY_INT;
                        flds[nf].type.digits = slen ? slen : 10u;
                        flds[nf].type.length = flds[nf].type.digits;
                        flds[nf].type.is_unsigned = 1u;
                    } else if (fe_eq_ci(sitype, "P") || (sitype[0] == '\0' && sdec[0] != '\0')) {
                        flds[nf].type.kind = IBMI_IR_TY_PACKED;
                        flds[nf].type.digits = slen ? slen : 9u;
                        flds[nf].type.scale = sdecv;
                    } else if (fe_eq_ci(sitype, "S")) {
                        flds[nf].type.kind = IBMI_IR_TY_ZONED;
                        flds[nf].type.digits = slen ? slen : 9u;
                        flds[nf].type.scale = sdecv;
                    } else if (fe_eq_ci(sitype, "F")) {
                        if (fe_unsupported(fp->m, vec->items[*idx].line, vec->items[*idx].file,
                                           "Fixed-format DS subfield FLOAT (type F) is not implemented "
                                           "(use --allow-unsupported to approximate as PACKED(15:4))") != 0) {
                            free(flds);
                            return -1;
                        }
                        flds[nf].type.kind = IBMI_IR_TY_PACKED;
                        flds[nf].type.digits = 15u;
                        flds[nf].type.scale = 4u;
                    } else if (fe_eq_ci(sitype, "G") || fe_eq_ci(sitype, "C") || fe_eq_ci(sitype, "O")) {
                        if (fe_unsupported(fp->m, vec->items[*idx].line, vec->items[*idx].file,
                                           "Fixed-format DS subfield Graphic/UCS-2/Object type (G/C/O) is not implemented "
                                           "(use --allow-unsupported to approximate as CHAR)") != 0) {
                            free(flds);
                            return -1;
                        }
                        flds[nf].type.kind = IBMI_IR_TY_CHAR;
                        flds[nf].type.length = slen ? slen : 1u;
                    } else if (fe_eq_ci(sitype, "N")) {
                        flds[nf].type.kind = IBMI_IR_TY_IND;
                        flds[nf].type.length = 1u;
                    } else if (fe_eq_ci(sitype, "D")) {
                        flds[nf].type.kind = IBMI_IR_TY_DATE;
                        flds[nf].type.length = 10u;
                        fe_copy_str(flds[nf].type.fmt, sizeof(flds[nf].type.fmt), "*ISO");
                    } else if (fe_eq_ci(sitype, "T")) {
                        flds[nf].type.kind = IBMI_IR_TY_TIME;
                        flds[nf].type.length = 8u;
                        fe_copy_str(flds[nf].type.fmt, sizeof(flds[nf].type.fmt), "*ISO");
                    } else if (fe_eq_ci(sitype, "Z")) {
                        flds[nf].type.kind = IBMI_IR_TY_TIMESTAMP;
                        flds[nf].type.length = 26u;
                    } else if (fe_eq_ci(sitype, "*")) {
                        flds[nf].type.kind = IBMI_IR_TY_INT;
                        flds[nf].type.digits = 20u;
                        flds[nf].type.length = 20u;
                    } else {
                        flds[nf].type.kind = IBMI_IR_TY_CHAR;
                        flds[nf].type.length = slen ? slen : 1u;
                    }
                    while (*skp != '\0') {
                        char skw[32], sinner[256];
                        int has_sp = 0;
                        fe_skip_ws(&skp);
                        if (*skp == '\0') break;
                        if (fe_read_word(&skp, skw, sizeof(skw)) != 0) { skp++; continue; }
                        sinner[0] = '\0';
                        fe_skip_ws(&skp);
                        if (*skp == '(') { (void)fe_read_paren(&skp, sinner, sizeof(sinner)); has_sp = 1; }
                        if (fe_eq_ci(skw, "OVERLAY") && has_sp && sinner[0] != '\0') {
                            fe_parse_overlay_arg(sinner, &flds[nf]);
                        } else if (fe_eq_ci(skw, "POS") && has_sp) {
                            flds[nf].pos_start = (uint32_t)strtoul(sinner, NULL, 10);
                        } else if (fe_eq_ci(skw, "DIM") && has_sp) {
                            flds[nf].dim = fe_eval_dim_arg(fp, sinner);
                        } else if (fe_eq_ci(skw, "LIKEDS") && has_sp && sinner[0] != '\0') {
                            char uref[IBMI_IR_MAX_NAME];
                            const IbmiIrDs *sub_base;
                            fe_copy_upper(uref, sizeof(uref), sinner);
                            sub_base = ibmi_ir_find_ds(fp->m, fp->cur_proc, uref);
                            flds[nf].type.kind = IBMI_IR_TY_DS;
                            fe_copy_upper(flds[nf].type.ds_name, sizeof(flds[nf].type.ds_name), sinner);
                            flds[nf].type.length = (sub_base != NULL && sub_base->byte_size > 0u)
                                                 ? sub_base->byte_size : 1u;
                        } else if (fe_eq_ci(skw, "CTDATA")) {
                            flds[nf].is_ctdata = 1u;
                        } else if (fe_eq_ci(skw, "PERRCD") && has_sp) {
                            unsigned pr = (unsigned)strtoul(sinner, NULL, 10);
                            if (pr > 0u) flds[nf].perrcd = (uint16_t)pr;
                        } else if (fe_eq_ci(skw, "VARYING")) {
                            flds[nf].type.kind = IBMI_IR_TY_VARCHAR;
                        } else if (fe_eq_ci(skw, "INZ") && has_sp && sinner[0] != '\0') {
                            size_t saved_dc = fp->m->diag_count;
                            size_t saved_ec = fp->m->error_count;
                            flds[nf].init_expr = fe_parse_full_expr(fp, sinner,
                                                                    vec->items[*idx].file,
                                                                    vec->items[*idx].line);
                            if (flds[nf].init_expr == NULL) {
                                /* Defer self-referential INZ(%len(ds)) until DS layout is computed */
                                fp->m->diag_count = saved_dc;
                                fp->m->error_count = saved_ec;
                            }
                        }
                    }
                    /* Fixed-form From..To with DIM(N): From..To is the ENTIRE array byte span,
                     * so each element has byte size span / N (RPG IV RNF3320 if not divisible). */
                    if (has_from_to && flds[nf].dim > 1u) {
                        unsigned span = to_pos - sfposv + 1u;
                        unsigned elem_bytes;
                        if (span % flds[nf].dim != 0u) {
                            int drc = ibmi_ir_add_diag(
                                fp->m, "RNF3320", 30, vec->items[*idx].line, vec->items[*idx].file,
                                "Subfield '%s' From..To span (%u) is not evenly divisible by DIM(%u)",
                                flds[nf].name, span, flds[nf].dim);
                            free(flds);
                            return drc;
                        }
                        elem_bytes = span / flds[nf].dim;
                        if (flds[nf].type.kind == IBMI_IR_TY_CHAR) {
                            flds[nf].type.length = elem_bytes;
                        } else if (flds[nf].type.kind == IBMI_IR_TY_VARCHAR) {
                            flds[nf].type.length = elem_bytes > 2u ? elem_bytes - 2u : 1u;
                        } else if (flds[nf].type.kind == IBMI_IR_TY_ZONED) {
                            flds[nf].type.digits = elem_bytes;
                        } else if (flds[nf].type.kind == IBMI_IR_TY_PACKED) {
                            flds[nf].type.digits = elem_bytes * 2u - 1u;
                        } else if (flds[nf].type.kind == IBMI_IR_TY_INT) {
                            if (fe_eq_ci(sitype, "B")) {
                                if (elem_bytes != 2u && elem_bytes != 4u) {
                                    int drc = ibmi_ir_add_diag(
                                        fp->m, "RNF3320", 30, vec->items[*idx].line, vec->items[*idx].file,
                                        "Binary subfield '%s' element size %u must be 2 or 4 bytes",
                                        flds[nf].name, elem_bytes);
                                    free(flds);
                                    return drc;
                                }
                                flds[nf].type.digits = (elem_bytes == 2u) ? 4u : 9u;
                            } else {
                                if (elem_bytes != 1u && elem_bytes != 2u && elem_bytes != 4u && elem_bytes != 8u) {
                                    int drc = ibmi_ir_add_diag(
                                        fp->m, "RNF3320", 30, vec->items[*idx].line, vec->items[*idx].file,
                                        "Integer subfield '%s' element size %u must be 1, 2, 4, or 8 bytes",
                                        flds[nf].name, elem_bytes);
                                    free(flds);
                                    return drc;
                                }
                                flds[nf].type.digits = (elem_bytes == 1u) ? 3u
                                                     : (elem_bytes == 2u) ? 5u
                                                     : (elem_bytes == 4u) ? 10u : 20u;
                            }
                            flds[nf].type.length = flds[nf].type.digits;
                        } else if (flds[nf].type.kind == IBMI_IR_TY_IND) {
                            flds[nf].type.length = 1u;
                        }
                    }
                    nf++;
                }
            }
            if (nf > 0u) {
                size_t total = ds_tmp.n_fields + nf;
                IbmiIrDsField *all = (IbmiIrDsField *)ibmi_ir_alloc(fp->m, total * sizeof(*all));
                if (all != NULL) {
                    if (ds_tmp.n_fields > 0u) {
                        memcpy(all, ds_tmp.fields, ds_tmp.n_fields * sizeof(*all));
                    }
                    memcpy(all + ds_tmp.n_fields, flds, nf * sizeof(*all));
                    ds_tmp.fields = all;
                    ds_tmp.n_fields = total;
                }
            }
            free(flds);
            ds = fe_add_ds(fp, fp->cur_proc, &ds_tmp);
            if (ds == NULL) {
                return ibmi_ir_add_diag(fp->m, "RNF0099", 40, st->line, st->file, "Too many data structures");
            }
            if (fe_finalize_ds(fp, ds, st->file, st->line) != 0) return -1;
            return 0;
        }
        return 0;
    }

    /* C-spec -> lower to structured Mid-IR statements */
    if (spec == 'C') {
        char f1[32], op_raw[32], op[32], f2[64], res[32], extf2[1024];
        char hi[4], lo[4], eq[4], cond_ind[8], ctl_lvl[4];
        const char *op_p;
        uint8_t err_e = 0u, half_h = 0u, nolock_n = 0u;
        int is_extf2_op = 0;
        IbmiIrStmtList *emit_list = *cur_list;

        fe_parse_fixed_slice(line, 7u, 8u, ctl_lvl, sizeof(ctl_lvl));
        fe_parse_fixed_slice(line, 9u, 11u, cond_ind, sizeof(cond_ind));
        fe_parse_fixed_slice(line, 12u, 25u, f1, sizeof(f1));
        fe_parse_fixed_slice(line, 26u, 35u, op_raw, sizeof(op_raw));
        fe_parse_fixed_slice(line, 36u, 49u, f2, sizeof(f2));
        fe_parse_fixed_slice(line, 50u, 63u, res, sizeof(res));
        fe_parse_fixed_slice(line, 36u, 80u, extf2, sizeof(extf2));
        fe_parse_fixed_slice(line, 71u, 72u, hi, sizeof(hi));
        fe_parse_fixed_slice(line, 73u, 74u, lo, sizeof(lo));
        fe_parse_fixed_slice(line, 75u, 76u, eq, sizeof(eq));

        op_p = op_raw;
        (void)fe_read_word(&op_p, op, sizeof(op));
        fe_read_extenders(&op_p, &err_e, &half_h, &nolock_n);

        /* Inline result field definition (cols 64-68 len, 69-70 dec) for non-extf2 opcodes */
        if (op[0] != '\0' && res[0] != '\0'
                && !fe_eq_ci(op, "EVAL") && !fe_eq_ci(op, "EVALR") && !fe_eq_ci(op, "CALLP")
                && !fe_eq_ci(op, "IF") && !fe_eq_ci(op, "ELSEIF") && !fe_eq_ci(op, "WHEN")
                && !fe_eq_ci(op, "DOW") && !fe_eq_ci(op, "DOU") && !fe_eq_ci(op, "FOR")
                && !fe_eq_ci(op, "RETURN") && !fe_eq_ci(op, "CALL")) {
            fe_define_inline_c_field(fp, line, res, st->line);
        }

        /* Control-level / AN / OR conditioning in cols 7-8 (only SR doc tag is a safe no-op) */
        if (ctl_lvl[0] != '\0' && !fe_eq_ci(ctl_lvl, "SR")) {
            if (fe_unsupported(fp->m, st->line, st->file,
                               "Fixed-format C-spec control-level / AN / OR conditioning (cols 7-8) is not implemented "
                               "(use --allow-unsupported to ignore)") != 0) {
                return -1;
            }
        }

        if (op[0] == '\0') {
            if (cond_ind[0] != '\0') {
                if (fe_unsupported(fp->m, st->line, st->file,
                                   "Standalone fixed-format conditioning indicator line is not implemented "
                                   "(use --allow-unsupported to ignore)") != 0) {
                    return -1;
                }
            }
            return 0;
        }

        /* Fixed-format C-spec conditioning indicator (cols 9-11: '01'..'99', 'N01'..'N99', 'LR', 'NLR') */
        if (cond_ind[0] != '\0') {
            int can_cond = !fe_eq_ci(op, "TAG") && !fe_eq_ci(op, "KLIST") && !fe_eq_ci(op, "KFLD")
                        && !fe_eq_ci(op, "PLIST") && !fe_eq_ci(op, "PARM")
                        && !fe_eq_ci(op, "BEGSR") && !fe_eq_ci(op, "ENDSR")
                        && !fe_starts_ci(op, "END") && !fe_starts_ci(op, "IF")
                        && !fe_starts_ci(op, "ELSE") && !fe_starts_ci(op, "DOW")
                        && !fe_starts_ci(op, "DOU") && !fe_eq_ci(op, "DO")
                        && !fe_eq_ci(op, "SELECT") && !fe_starts_ci(op, "WHEN")
                        && !fe_eq_ci(op, "OTHER") && !fe_starts_ci(op, "AND")
                        && !fe_starts_ci(op, "OR");
            int neg = (toupper((unsigned char)cond_ind[0]) == 'N');
            const char *iname = neg ? (cond_ind + 1) : cond_ind;
            int ind_ok = (isdigit((unsigned char)iname[0]) && isdigit((unsigned char)iname[1]) && iname[2] == '\0')
                      || fe_eq_ci(iname, "LR");
            if (can_cond && ind_ok) {
                char cexpr[32];
                IbmiIrStmt *cif = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*cif));
                if (cif == NULL) return -1;
                snprintf(cexpr, sizeof(cexpr), "*IN%s = %s", iname, neg ? "*OFF" : "*ON");
                cif->kind = IBMI_IR_STMT_IF;
                cif->line = st->line;
                cif->file = st->file;
                cif->u.if_s.cond = fe_parse_full_expr(fp, cexpr, st->file, st->line);
                if (cif->u.if_s.cond == NULL) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, *cur_list, cif);
                emit_list = &cif->u.if_s.then_body;
            } else {
                if (fe_unsupported(fp->m, st->line, st->file,
                                   "Fixed-format C-spec conditioning indicator is not implemented for this indicator/opcode "
                                   "(use --allow-unsupported to execute unconditionally)") != 0) {
                    return -1;
                }
            }
        }

        is_extf2_op = fe_eq_ci(op, "EVAL") || fe_eq_ci(op, "EVALR") || fe_eq_ci(op, "CALLP")
                   || fe_eq_ci(op, "IF") || fe_eq_ci(op, "ELSEIF") || fe_eq_ci(op, "WHEN")
                   || fe_eq_ci(op, "DOW") || fe_eq_ci(op, "DOU") || fe_eq_ci(op, "FOR")
                   || fe_eq_ci(op, "RETURN") || fe_eq_ci(op, "EVAL-CORR") || fe_eq_ci(op, "SORTA")
                   || fe_eq_ci(op, "XML-INTO") || fe_eq_ci(op, "MONITOR") || fe_eq_ci(op, "ON-ERROR")
                   || fe_eq_ci(op, "ENDMON") || fe_eq_ci(op, "DUMP")
                   || (fe_eq_ci(op, "DSPLY") && f1[0] == '\0');

        /* Fail closed on unsupported resulting indicators (cols 71-76) for fixed Factor1/Factor2/Result opcodes */
        if (!is_extf2_op && (hi[0] != '\0' || lo[0] != '\0' || eq[0] != '\0')) {
            int allow_hi = 0, allow_lo = 0, allow_eq = 0;
            int need_2dig = 1;
            if (fe_eq_ci(op, "SETON") || fe_eq_ci(op, "SETOFF")) {
                allow_hi = 1; allow_lo = 1; allow_eq = 1; need_2dig = 0;
            } else if (fe_eq_ci(op, "TEST") || fe_eq_ci(op, "CALL")) {
                allow_lo = 1;
            } else if (fe_eq_ci(op, "READ") || fe_eq_ci(op, "READE") || fe_eq_ci(op, "READP")
                    || fe_eq_ci(op, "READPE") || fe_eq_ci(op, "READC")) {
                allow_lo = 1; allow_eq = 1;
            } else if (fe_eq_ci(op, "CHAIN") || fe_eq_ci(op, "DELETE") || fe_eq_ci(op, "SETGT")) {
                allow_hi = 1; allow_lo = 1;
            } else if (fe_eq_ci(op, "SETLL") || fe_eq_ci(op, "LOOKUP") || fe_eq_ci(op, "COMP")
                    || fe_eq_ci(op, "Z-ADD") || fe_eq_ci(op, "Z-SUB") || fe_eq_ci(op, "ADD")
                    || fe_eq_ci(op, "SUB") || fe_eq_ci(op, "MULT") || fe_eq_ci(op, "DIV")
                    || fe_eq_ci(op, "MOVE") || fe_eq_ci(op, "MOVEL")) {
                allow_hi = 1; allow_lo = 1; allow_eq = 1;
            } else if (fe_eq_ci(op, "SCAN")) {
                allow_eq = 1;
            }
            if ((hi[0] != '\0' && (!allow_hi || (need_2dig && !(isdigit((unsigned char)hi[0]) && isdigit((unsigned char)hi[1])))))
                    || (lo[0] != '\0' && (!allow_lo || (need_2dig && !(isdigit((unsigned char)lo[0]) && isdigit((unsigned char)lo[1])))))
                    || (eq[0] != '\0' && (!allow_eq || (need_2dig && !(isdigit((unsigned char)eq[0]) && isdigit((unsigned char)eq[1])))))) {
                if (fe_unsupported(fp->m, st->line, st->file,
                                   "Fixed-format C-spec resulting indicators (cols 71-76) are not implemented for this opcode "
                                   "(use --allow-unsupported to ignore)") != 0) {
                    return -1;
                }
            }
        }

        /* Collect extended-factor-2 continuation C-specs (cols 7-35 blank, or AND/OR in cols 26-35 with blank f1) */
        if (fe_eq_ci(op, "EVAL") || fe_eq_ci(op, "EVALR") || fe_eq_ci(op, "CALLP")
                || fe_eq_ci(op, "IF") || fe_eq_ci(op, "ELSEIF") || fe_eq_ci(op, "WHEN")
                || fe_eq_ci(op, "DOW") || fe_eq_ci(op, "DOU") || fe_eq_ci(op, "FOR")
                || fe_eq_ci(op, "RETURN")) {
            int is_cond_op = fe_eq_ci(op, "IF") || fe_eq_ci(op, "ELSEIF") || fe_eq_ci(op, "WHEN")
                          || fe_eq_ci(op, "DOW") || fe_eq_ci(op, "DOU");
            while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                    && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'C') {
                char ccond[8], cf1[32], cop[32], cext[256];
                const char *nl = vec->items[*idx + 1u].text;
                int is_logic_cont;
                fe_parse_fixed_slice(nl, 7u, 11u, ccond, sizeof(ccond));
                fe_parse_fixed_slice(nl, 12u, 25u, cf1, sizeof(cf1));
                fe_parse_fixed_slice(nl, 26u, 35u, cop, sizeof(cop));
                is_logic_cont = is_cond_op && (fe_eq_ci(cop, "AND") || fe_eq_ci(cop, "OR"));
                if (ccond[0] != '\0' || cf1[0] != '\0' || (cop[0] != '\0' && !is_logic_cont)) break;
                (*idx)++;
                fe_parse_fixed_slice(nl, 36u, 80u, cext, sizeof(cext));
                if (is_logic_cont) {
                    size_t cl = strlen(extf2);
                    if (cl + strlen(cop) + 2u < sizeof(extf2)) {
                        snprintf(extf2 + cl, sizeof(extf2) - cl, " %s", cop);
                    }
                }
                if (cext[0] != '\0') {
                    size_t cl = strlen(extf2);
                    if (cl > 0u && cl + 1u < sizeof(extf2)) {
                        extf2[cl++] = ' ';
                        extf2[cl] = '\0';
                    }
                    if (cl < sizeof(extf2) - 1u) {
                        fe_copy_str(extf2 + cl, sizeof(extf2) - cl, cext);
                    }
                }
            }
        }

        /* KLIST / KFLD (pre-scanned by fe_prescan_fixed_lists so forward refs in *INZSR work) */
        if (fe_eq_ci(op, "KLIST") || fe_eq_ci(op, "KFLD")) {
            return 0;
        }

        /* *ENTRY PLIST or named PLIST + following PARM declarations */
        if (fe_eq_ci(op, "PLIST")) {
            int is_entry = fe_eq_ci(f1, "*ENTRY");
            int next_pidx = 0;
            while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                    && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'C') {
                char ncond[8], nop[32], nf1[32], nf2[32], nres[32];
                fe_parse_fixed_slice(vec->items[*idx + 1u].text, 7u, 11u, ncond, sizeof(ncond));
                fe_parse_fixed_slice(vec->items[*idx + 1u].text, 26u, 35u, nop, sizeof(nop));
                if (ncond[0] != '\0' || !fe_eq_ci(nop, "PARM")) break;
                (*idx)++;
                fe_parse_fixed_slice(vec->items[*idx].text, 12u, 25u, nf1, sizeof(nf1));
                fe_parse_fixed_slice(vec->items[*idx].text, 36u, 49u, nf2, sizeof(nf2));
                fe_parse_fixed_slice(vec->items[*idx].text, 50u, 63u, nres, sizeof(nres));
                if (nf1[0] != '\0' || nf2[0] != '\0') {
                    if (fe_unsupported(fp->m, vec->items[*idx].line, vec->items[*idx].file,
                                       "Fixed-format PARM with Factor 1/Factor 2 copy-in/out is not implemented "
                                       "(use --allow-unsupported to pass Result directly)") != 0) {
                        return -1;
                    }
                }
                if (!is_entry) {
                    /* Named PLIST params already collected by fe_prescan_fixed_lists */
                    continue;
                }
                if (nres[0] != '\0') {
                    size_t gi;
                    int found_v = 0;
                    for (gi = 0u; gi < fp->m->n_globals; gi++) {
                        if (fe_eq_ci(fp->m->globals[gi].name, nres)) {
                            fp->m->globals[gi].is_param = 1u;
                            fp->m->globals[gi].param_idx = next_pidx++;
                            found_v = 1;
                            break;
                        }
                    }
                    if (!found_v && ibmi_ir_find_ds(fp->m, NULL, nres) == NULL) {
                        IbmiIrVar pv;
                        memset(&pv, 0, sizeof(pv));
                        fe_copy_upper(pv.name, sizeof(pv.name), nres);
                        pv.type.kind = IBMI_IR_TY_CHAR;
                        pv.type.length = 256u;
                        pv.is_param = 1u;
                        pv.param_idx = next_pidx++;
                        pv.line = vec->items[*idx].line;
                        (void)fe_add_var(fp, NULL, &pv);
                    }
                }
            }
            return 0;
        }
        if (fe_eq_ci(op, "PARM")) {
            return 0;
        }

        /* SETON / SETOFF */
        if (fe_eq_ci(op, "SETON") || fe_eq_ci(op, "SETOFF")) {
            const char *inds[3] = { hi, lo, eq };
            int val = fe_eq_ci(op, "SETON") ? 1 : 0;
            size_t k;
            for (k = 0u; k < 3u; k++) {
                if (inds[k][0] != '\0') {
                    char expr_s[32];
                    IbmiIrStmt *as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
                    if (as == NULL) return -1;
                    snprintf(expr_s, sizeof(expr_s), "*IN%s", inds[k]);
                    as->kind = IBMI_IR_STMT_ASSIGN;
                    as->line = st->line;
                    as->file = st->file;
                    as->u.assign.lhs = fe_parse_full_expr(fp, expr_s, st->file, st->line);
                    as->u.assign.op = IBMI_IR_ASSIGN_EQ;
                    as->u.assign.rhs = fe_parse_full_expr(fp, val ? "*ON" : "*OFF", st->file, st->line);
                    if (as->u.assign.lhs == NULL || as->u.assign.rhs == NULL) return -1;
                    (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
                }
            }
            return 0;
        }

        /* Fixed-format TEST[(D|T|Z|E)] (Factor 1 = optional *fmt, Result = variable, Lo = error ind) */
        if (fe_eq_ci(op, "TEST")) {
            char tkind = 'D';
            const char *ep = strchr(op_raw, '(');
            IbmiIrStmt *ts;
            IbmiIrExpr *texpr;
            const char *def_fmt;
            if (ep != NULL) {
                ep++;
                while (*ep != '\0' && *ep != ')') {
                    char uc = (char)toupper((unsigned char)*ep);
                    if (uc == 'D' || uc == 'T' || uc == 'Z') tkind = uc;
                    ep++;
                }
            }
            if (res[0] == '\0') {
                (void)ibmi_ir_add_diag(fp->m, "RNF7030", 30, st->line, st->file,
                                       "TEST missing result field");
                return -1;
            }
            texpr = fe_parse_full_expr(fp, res, st->file, st->line);
            if (texpr == NULL) return -1;
            ts = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*ts));
            if (ts == NULL) return -1;
            ts->kind = IBMI_IR_STMT_TEST;
            ts->line = st->line;
            ts->file = st->file;
            ts->u.test_op.test_kind = tkind;
            def_fmt = (tkind == 'T') ? "*HMS"
                    : (tkind == 'D' && fp->m->ctl_opt.datfmt[0] != '\0'
                       ? fp->m->ctl_opt.datfmt : "*ISO");
            fe_copy_upper(ts->u.test_op.fmt, sizeof(ts->u.test_op.fmt),
                          f1[0] == '*' ? f1 : def_fmt);
            ts->u.test_op.expr = texpr;
            ts->u.test_op.err_ext = (err_e || lo[0] != '\0') ? 1u : 0u;
            (void)ibmi_ir_stmt_list_push(fp->m, emit_list, ts);
            if (lo[0] != '\0' && isdigit((unsigned char)lo[0]) && isdigit((unsigned char)lo[1])) {
                char iname[16];
                IbmiIrStmt *as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
                if (as == NULL) return -1;
                snprintf(iname, sizeof(iname), "*IN%.2s", lo);
                as->kind = IBMI_IR_STMT_ASSIGN;
                as->line = st->line;
                as->file = st->file;
                as->u.assign.op = IBMI_IR_ASSIGN_EQ;
                as->u.assign.lhs = fe_parse_full_expr(fp, iname, st->file, st->line);
                as->u.assign.rhs = fe_parse_full_expr(fp, "%ERROR()", st->file, st->line);
                if (as->u.assign.lhs == NULL || as->u.assign.rhs == NULL) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
            }
            return 0;
        }

        /* Z-ADD / Z-SUB / ADD / SUB / MULT / DIV / MOVE / MOVEL */
        if (fe_eq_ci(op, "Z-ADD") || fe_eq_ci(op, "Z-SUB") || fe_eq_ci(op, "ADD")
                || fe_eq_ci(op, "SUB") || fe_eq_ci(op, "MULT") || fe_eq_ci(op, "DIV")
                || fe_eq_ci(op, "MOVE") || fe_eq_ci(op, "MOVEL")) {
            char rhs_s[256];
            int has_pad = 0;
            const char *ep = strchr(op_raw, '(');
            IbmiIrStmt *as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
            if (as == NULL) return -1;
            if (ep != NULL) {
                ep++;
                while (*ep != '\0' && *ep != ')') {
                    if (toupper((unsigned char)*ep) == 'P') has_pad = 1;
                    ep++;
                }
            }
            as->kind = IBMI_IR_STMT_ASSIGN;
            as->line = st->line;
            as->file = st->file;
            as->u.assign.half_adjust = half_h;
            as->u.assign.right_adjust = fe_eq_ci(op, "MOVE") ? 1u : 0u;
            as->u.assign.move_no_pad = ((fe_eq_ci(op, "MOVE") || fe_eq_ci(op, "MOVEL"))
                                        && f1[0] != '*' && !has_pad) ? 1u : 0u;
            as->u.assign.err_ext = err_e ? 1u : 0u;
            as->u.assign.op = IBMI_IR_ASSIGN_EQ;
            if (fe_eq_ci(op, "Z-ADD") || fe_eq_ci(op, "MOVE") || fe_eq_ci(op, "MOVEL")) {
                if ((fe_eq_ci(op, "MOVE") || fe_eq_ci(op, "MOVEL")) && f1[0] == '*') {
                    if (fe_eq_ci(f1, "*HMS") || fe_eq_ci(f1, "*HMS0")) {
                        snprintf(rhs_s, sizeof(rhs_s), "%%TIME(%s:%s)", f2, f1);
                    } else {
                        snprintf(rhs_s, sizeof(rhs_s), "%%DATE(%s:%s)", f2, f1);
                    }
                } else {
                    fe_copy_str(rhs_s, sizeof(rhs_s), f2);
                }
            } else if (fe_eq_ci(op, "Z-SUB")) {
                snprintf(rhs_s, sizeof(rhs_s), "-(%s)", f2);
            } else {
                const char *bop = fe_eq_ci(op, "ADD") ? "+" :
                                  (fe_eq_ci(op, "SUB") ? "-" :
                                   (fe_eq_ci(op, "MULT") ? "*" : "/"));
                snprintf(rhs_s, sizeof(rhs_s), "(%s) %s (%s)",
                         f1[0] != '\0' ? f1 : res, bop, f2);
            }
            as->u.assign.lhs = fe_parse_full_expr(fp, res, st->file, st->line);
            as->u.assign.rhs = fe_parse_full_expr(fp, rhs_s, st->file, st->line);
            if (as->u.assign.lhs == NULL || as->u.assign.rhs == NULL) return -1;
            (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
            if (hi[0] != '\0' || lo[0] != '\0' || eq[0] != '\0') {
                int is_s = ibmi_ir_type_is_string(&as->u.assign.lhs->type);
                char cond_s[96];
                if (!is_s) {
                    if (hi[0] != '\0') {
                        snprintf(cond_s, sizeof(cond_s), "(%s) > 0", res);
                        if (fe_emit_ind_assign_expr(fp, emit_list, hi, cond_s, st->file, st->line) != 0) return -1;
                    }
                    if (lo[0] != '\0') {
                        snprintf(cond_s, sizeof(cond_s), "(%s) < 0", res);
                        if (fe_emit_ind_assign_expr(fp, emit_list, lo, cond_s, st->file, st->line) != 0) return -1;
                    }
                    if (eq[0] != '\0') {
                        snprintf(cond_s, sizeof(cond_s), "(%s) = 0", res);
                        if (fe_emit_ind_assign_expr(fp, emit_list, eq, cond_s, st->file, st->line) != 0) return -1;
                    }
                } else if (eq[0] != '\0') {
                    snprintf(cond_s, sizeof(cond_s), "(%s) = *BLANKS", res);
                    if (fe_emit_ind_assign_expr(fp, emit_list, eq, cond_s, st->file, st->line) != 0) return -1;
                }
            }
            return 0;
        }

        /* Fixed-format SCAN: Factor1=pattern, Factor2=source[:start], Result=pos (optional), Eq=found */
        if (fe_eq_ci(op, "SCAN")) {
            char src_part[128], start_part[64], scan_expr[320];
            const char *col2 = NULL, *q = f2;
            int inq = 0;
            const IbmiIrVar *rv = (res[0] != '\0') ? ibmi_ir_find_var(fp->m, fp->cur_proc, res) : NULL;
            while (*q != '\0') {
                if (*q == '\'') inq = !inq;
                else if (!inq && *q == ':') { col2 = q; break; }
                q++;
            }
            if (col2 != NULL) {
                size_t sl = (size_t)(col2 - f2);
                if (sl >= sizeof(src_part)) sl = sizeof(src_part) - 1u;
                memcpy(src_part, f2, sl); src_part[sl] = '\0';
                fe_trim_inplace(src_part);
                fe_copy_str(start_part, sizeof(start_part), col2 + 1);
                fe_trim_inplace(start_part);
                snprintf(scan_expr, sizeof(scan_expr), "%%SCAN(%s:%s:%s)", f1, src_part, start_part);
            } else {
                fe_copy_str(src_part, sizeof(src_part), f2);
                fe_trim_inplace(src_part);
                start_part[0] = '\0';
                snprintf(scan_expr, sizeof(scan_expr), "%%SCAN(%s:%s)", f1, src_part);
            }
            if (res[0] != '\0' && rv != NULL && rv->dim > 0u) {
                /* Array result: store all hit positions into res(1..dim) */
                char tmp_pos[32], tmp_idx[32], step_expr[320], cond_expr[128], rhs_buf[128];
                IbmiIrVar tv;
                IbmiIrStmt *clr, *init_i, *init_p, *wloop, *as_el, *inc_i, *next_p;
                snprintf(tmp_pos, sizeof(tmp_pos), "SCAN_P_%u", st->line);
                snprintf(tmp_idx, sizeof(tmp_idx), "SCAN_I_%u", st->line);
                memset(&tv, 0, sizeof(tv));
                tv.type.kind = IBMI_IR_TY_INT; tv.type.digits = 10u; tv.type.length = 10u;
                tv.param_idx = -1; tv.line = st->line;
                fe_copy_str(tv.name, sizeof(tv.name), tmp_pos);
                if (ibmi_ir_find_var(fp->m, fp->cur_proc, tmp_pos) == NULL) (void)fe_add_var(fp, fp->cur_proc, &tv);
                fe_copy_str(tv.name, sizeof(tv.name), tmp_idx);
                if (ibmi_ir_find_var(fp->m, fp->cur_proc, tmp_idx) == NULL) (void)fe_add_var(fp, fp->cur_proc, &tv);

                clr = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*clr));
                init_i = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*init_i));
                init_p = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*init_p));
                wloop = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*wloop));
                as_el = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as_el));
                inc_i = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*inc_i));
                next_p = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*next_p));
                if (!clr || !init_i || !init_p || !wloop || !as_el || !inc_i || !next_p) return -1;

                clr->kind = IBMI_IR_STMT_ASSIGN; clr->line = st->line; clr->file = st->file;
                clr->u.assign.op = IBMI_IR_ASSIGN_EQ;
                clr->u.assign.lhs = fe_parse_full_expr(fp, res, st->file, st->line);
                clr->u.assign.rhs = fe_parse_full_expr(fp, "0", st->file, st->line);

                init_i->kind = IBMI_IR_STMT_ASSIGN; init_i->line = st->line; init_i->file = st->file;
                init_i->u.assign.op = IBMI_IR_ASSIGN_EQ;
                init_i->u.assign.lhs = fe_parse_full_expr(fp, tmp_idx, st->file, st->line);
                init_i->u.assign.rhs = fe_parse_full_expr(fp, "1", st->file, st->line);

                init_p->kind = IBMI_IR_STMT_ASSIGN; init_p->line = st->line; init_p->file = st->file;
                init_p->u.assign.op = IBMI_IR_ASSIGN_EQ;
                init_p->u.assign.lhs = fe_parse_full_expr(fp, tmp_pos, st->file, st->line);
                init_p->u.assign.rhs = fe_parse_full_expr(fp, scan_expr, st->file, st->line);

                snprintf(cond_expr, sizeof(cond_expr), "%s > 0 AND %s <= %u", tmp_pos, tmp_idx, rv->dim);
                wloop->kind = IBMI_IR_STMT_DOW; wloop->line = st->line; wloop->file = st->file;
                wloop->u.loop_s.cond = fe_parse_full_expr(fp, cond_expr, st->file, st->line);

                snprintf(rhs_buf, sizeof(rhs_buf), "%s(%s)", res, tmp_idx);
                as_el->kind = IBMI_IR_STMT_ASSIGN; as_el->line = st->line; as_el->file = st->file;
                as_el->u.assign.op = IBMI_IR_ASSIGN_EQ;
                as_el->u.assign.lhs = fe_parse_full_expr(fp, rhs_buf, st->file, st->line);
                as_el->u.assign.rhs = fe_parse_full_expr(fp, tmp_pos, st->file, st->line);

                inc_i->kind = IBMI_IR_STMT_ASSIGN; inc_i->line = st->line; inc_i->file = st->file;
                inc_i->u.assign.op = IBMI_IR_ASSIGN_ADD;
                inc_i->u.assign.lhs = fe_parse_full_expr(fp, tmp_idx, st->file, st->line);
                inc_i->u.assign.rhs = fe_parse_full_expr(fp, "1", st->file, st->line);

                snprintf(step_expr, sizeof(step_expr), "%%SCAN(%s:%s:%s + 1)", f1, src_part, tmp_pos);
                next_p->kind = IBMI_IR_STMT_ASSIGN; next_p->line = st->line; next_p->file = st->file;
                next_p->u.assign.op = IBMI_IR_ASSIGN_EQ;
                next_p->u.assign.lhs = fe_parse_full_expr(fp, tmp_pos, st->file, st->line);
                next_p->u.assign.rhs = fe_parse_full_expr(fp, step_expr, st->file, st->line);

                if (!clr->u.assign.lhs || !clr->u.assign.rhs || !init_p->u.assign.rhs
                        || !wloop->u.loop_s.cond || !as_el->u.assign.lhs || !next_p->u.assign.rhs) {
                    return -1;
                }
                (void)ibmi_ir_stmt_list_push(fp->m, &wloop->u.loop_s.body, as_el);
                (void)ibmi_ir_stmt_list_push(fp->m, &wloop->u.loop_s.body, inc_i);
                (void)ibmi_ir_stmt_list_push(fp->m, &wloop->u.loop_s.body, next_p);
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, clr);
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, init_i);
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, init_p);
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, wloop);
                if (eq[0] != '\0') {
                    snprintf(rhs_buf, sizeof(rhs_buf), "%s(1) > 0", res);
                    if (fe_emit_ind_assign_expr(fp, emit_list, eq, rhs_buf, st->file, st->line) != 0) return -1;
                }
            } else if (res[0] != '\0') {
                IbmiIrStmt *as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
                if (as == NULL) return -1;
                as->kind = IBMI_IR_STMT_ASSIGN; as->line = st->line; as->file = st->file;
                as->u.assign.op = IBMI_IR_ASSIGN_EQ;
                as->u.assign.lhs = fe_parse_full_expr(fp, res, st->file, st->line);
                as->u.assign.rhs = fe_parse_full_expr(fp, scan_expr, st->file, st->line);
                if (as->u.assign.lhs == NULL || as->u.assign.rhs == NULL) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
                if (eq[0] != '\0') {
                    char cond_s[96];
                    snprintf(cond_s, sizeof(cond_s), "(%s) > 0", res);
                    if (fe_emit_ind_assign_expr(fp, emit_list, eq, cond_s, st->file, st->line) != 0) return -1;
                }
            } else if (eq[0] != '\0') {
                char cond_s[384];
                snprintf(cond_s, sizeof(cond_s), "(%s) > 0", scan_expr);
                if (fe_emit_ind_assign_expr(fp, emit_list, eq, cond_s, st->file, st->line) != 0) return -1;
            }
            return 0;
        }

        /* Fixed-format MOVEA[(P)]: Factor2 -> Result */
        if (fe_eq_ci(op, "MOVEA")) {
            const char *ep = strchr(op_raw, '(');
            int has_pad = 0;
            IbmiIrStmt *ms = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*ms));
            if (ms == NULL) return -1;
            if (ep != NULL) {
                ep++;
                while (*ep != '\0' && *ep != ')') {
                    if (toupper((unsigned char)*ep) == 'P') has_pad = 1;
                    ep++;
                }
            }
            ms->kind = IBMI_IR_STMT_MOVEA;
            ms->line = st->line;
            ms->file = st->file;
            ms->u.movea.pad_p = has_pad ? 1u : 0u;
            ms->u.movea.src = fe_parse_full_expr(fp, f2, st->file, st->line);
            ms->u.movea.dst = fe_parse_full_expr(fp, res, st->file, st->line);
            if (ms->u.movea.src == NULL || ms->u.movea.dst == NULL) return -1;
            if (!ibmi_ir_type_is_string(&ms->u.movea.dst->type)
                    || (!ibmi_ir_type_is_string(&ms->u.movea.src->type)
                        && ms->u.movea.src->kind != IBMI_IR_EXPR_FIG_CONST)) {
                if (fe_unsupported(fp->m, st->line, st->file,
                                   "MOVEA is only implemented for character arrays/strings "
                                   "(numeric/*IN MOVEA is not supported; use --allow-unsupported to bypass)") != 0) {
                    return -1;
                }
            }
            (void)ibmi_ir_stmt_list_push(fp->m, emit_list, ms);
            return 0;
        }

        /* Fixed-format COMP: Factor1 COMP Factor2 [HI] [LO] [EQ] */
        if (fe_eq_ci(op, "COMP")) {
            char cond_s[192];
            if (hi[0] != '\0') {
                snprintf(cond_s, sizeof(cond_s), "(%s) > (%s)", f1, f2);
                if (fe_emit_ind_assign_expr(fp, emit_list, hi, cond_s, st->file, st->line) != 0) return -1;
            }
            if (lo[0] != '\0') {
                snprintf(cond_s, sizeof(cond_s), "(%s) < (%s)", f1, f2);
                if (fe_emit_ind_assign_expr(fp, emit_list, lo, cond_s, st->file, st->line) != 0) return -1;
            }
            if (eq[0] != '\0') {
                snprintf(cond_s, sizeof(cond_s), "(%s) = (%s)", f1, f2);
                if (fe_emit_ind_assign_expr(fp, emit_list, eq, cond_s, st->file, st->line) != 0) return -1;
            }
            return 0;
        }

        /* Fixed-format LOOKUP: Factor1 LOOKUP Arr[(Idx)] [Result] [HI] [LO] [EQ] */
        if (fe_eq_ci(op, "LOOKUP")) {
            char arr_name[64], idx_name[64], lk_expr[256];
            const char *lp = strchr(f2, '(');
            const char *bif = (hi[0] != '\0' && eq[0] != '\0') ? "%LOOKUPGE"
                            : (lo[0] != '\0' && eq[0] != '\0') ? "%LOOKUPLE"
                            : (hi[0] != '\0') ? "%LOOKUPGT"
                            : (lo[0] != '\0') ? "%LOOKUPLT" : "%LOOKUP";
            const char *hit_ind = eq[0] != '\0' ? eq : (hi[0] != '\0' ? hi : lo);
            if (res[0] != '\0') {
                if (fe_unsupported(fp->m, st->line, st->file,
                                   "Fixed-format two-table LOOKUP (Result field populated) is not implemented "
                                   "(use --allow-unsupported to ignore Result)") != 0) {
                    return -1;
                }
            }
            idx_name[0] = '\0';
            if (lp != NULL) {
                const char *rp = strchr(lp + 1, ')');
                size_t al = (size_t)(lp - f2);
                if (al >= sizeof(arr_name)) al = sizeof(arr_name) - 1u;
                memcpy(arr_name, f2, al); arr_name[al] = '\0'; fe_trim_inplace(arr_name);
                if (rp != NULL && rp > lp + 1) {
                    size_t il = (size_t)(rp - (lp + 1));
                    if (il >= sizeof(idx_name)) il = sizeof(idx_name) - 1u;
                    memcpy(idx_name, lp + 1, il); idx_name[il] = '\0'; fe_trim_inplace(idx_name);
                }
            } else {
                fe_copy_str(arr_name, sizeof(arr_name), f2);
                fe_trim_inplace(arr_name);
            }
            if (idx_name[0] != '\0') {
                IbmiIrExpr *idx_lhs = fe_parse_full_expr(fp, idx_name, st->file, st->line);
                if (idx_lhs == NULL) return -1;
                if (idx_lhs->kind != IBMI_IR_EXPR_VAR) {
                    char umsg[160];
                    snprintf(umsg, sizeof(umsg),
                             "Fixed-format LOOKUP with non-variable start index '%s' is not implemented",
                             idx_name);
                    if (fe_unsupported(fp->m, st->line, st->file, umsg) != 0) {
                        return -1;
                    }
                    if (hit_ind[0] != '\0') {
                        snprintf(lk_expr, sizeof(lk_expr), "%s(%s:%s:%s) > 0", bif, f1, arr_name, idx_name);
                        if (fe_emit_ind_assign_expr(fp, emit_list, hit_ind, lk_expr, st->file, st->line) != 0) return -1;
                    }
                    return 0;
                }
                IbmiIrStmt *as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
                IbmiIrStmt *fix1 = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*fix1));
                IbmiIrStmt *set1 = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*set1));
                char cond_s[256];
                if (!as || !fix1 || !set1) return -1;
                snprintf(lk_expr, sizeof(lk_expr), "%s(%s:%s:%s)", bif, f1, arr_name, idx_name);
                as->kind = IBMI_IR_STMT_ASSIGN; as->line = st->line; as->file = st->file;
                as->u.assign.op = IBMI_IR_ASSIGN_EQ;
                as->u.assign.lhs = idx_lhs;
                as->u.assign.rhs = fe_parse_full_expr(fp, lk_expr, st->file, st->line);
                if (!as->u.assign.rhs) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
                if (eq[0] != '\0' && (hi[0] != '\0' || lo[0] != '\0')) {
                    snprintf(cond_s, sizeof(cond_s), "(%s) > 0 AND %s(%s) = (%s)",
                             idx_name, arr_name, idx_name, f1);
                    if (fe_emit_ind_assign_expr(fp, emit_list, eq, cond_s, st->file, st->line) != 0) return -1;
                    if (hi[0] != '\0') {
                        snprintf(cond_s, sizeof(cond_s), "(%s) > 0 AND %s(%s) > (%s)",
                                 idx_name, arr_name, idx_name, f1);
                        if (fe_emit_ind_assign_expr(fp, emit_list, hi, cond_s, st->file, st->line) != 0) return -1;
                    }
                    if (lo[0] != '\0') {
                        snprintf(cond_s, sizeof(cond_s), "(%s) > 0 AND %s(%s) < (%s)",
                                 idx_name, arr_name, idx_name, f1);
                        if (fe_emit_ind_assign_expr(fp, emit_list, lo, cond_s, st->file, st->line) != 0) return -1;
                    }
                } else if (hit_ind[0] != '\0') {
                    snprintf(cond_s, sizeof(cond_s), "(%s) > 0", idx_name);
                    if (fe_emit_ind_assign_expr(fp, emit_list, hit_ind, cond_s, st->file, st->line) != 0) return -1;
                }
                snprintf(cond_s, sizeof(cond_s), "(%s) = 0", idx_name);
                fix1->kind = IBMI_IR_STMT_IF; fix1->line = st->line; fix1->file = st->file;
                fix1->u.if_s.cond = fe_parse_full_expr(fp, cond_s, st->file, st->line);
                set1->kind = IBMI_IR_STMT_ASSIGN; set1->line = st->line; set1->file = st->file;
                set1->u.assign.op = IBMI_IR_ASSIGN_EQ;
                set1->u.assign.lhs = fe_parse_full_expr(fp, idx_name, st->file, st->line);
                set1->u.assign.rhs = fe_parse_full_expr(fp, "1", st->file, st->line);
                if (!fix1->u.if_s.cond || !set1->u.assign.lhs || !set1->u.assign.rhs) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, &fix1->u.if_s.then_body, set1);
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, fix1);
            } else if (eq[0] != '\0' && (hi[0] != '\0' || lo[0] != '\0')) {
                snprintf(lk_expr, sizeof(lk_expr), "%%LOOKUP(%s:%s) > 0", f1, arr_name);
                if (fe_emit_ind_assign_expr(fp, emit_list, eq, lk_expr, st->file, st->line) != 0) return -1;
                if (hi[0] != '\0') {
                    snprintf(lk_expr, sizeof(lk_expr), "NOT *IN%s AND %%LOOKUPGT(%s:%s) > 0", eq, f1, arr_name);
                    if (fe_emit_ind_assign_expr(fp, emit_list, hi, lk_expr, st->file, st->line) != 0) return -1;
                }
                if (lo[0] != '\0') {
                    snprintf(lk_expr, sizeof(lk_expr), "NOT *IN%s AND %%LOOKUPLT(%s:%s) > 0", eq, f1, arr_name);
                    if (fe_emit_ind_assign_expr(fp, emit_list, lo, lk_expr, st->file, st->line) != 0) return -1;
                }
            } else if (hit_ind[0] != '\0') {
                snprintf(lk_expr, sizeof(lk_expr), "%s(%s:%s) > 0", bif, f1, arr_name);
                if (fe_emit_ind_assign_expr(fp, emit_list, hit_ind, lk_expr, st->file, st->line) != 0) return -1;
            }
            return 0;
        }

        /* CALL 'PGM' / CALL VARPGM [PLIST] + optional following PARM lines */
        if (fe_eq_ci(op, "CALL")) {
            IbmiIrStmt *cs = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*cs));
            IbmiIrExpr *args[16];
            size_t na = 0u;
            if (cs == NULL) return -1;
            cs->kind = IBMI_IR_STMT_CALL;
            cs->line = st->line;
            cs->file = st->file;
            cs->u.call.is_dynamic_pgm = 1u;
            cs->u.call.err_ext = err_e;
            if (f2[0] == '\'') {
                char pgm[64];
                fe_copy_str(pgm, sizeof(pgm), f2);
                fe_strip_quotes(pgm);
                fe_copy_upper(cs->u.call.callee, sizeof(cs->u.call.callee), pgm);
                cs->u.call.pgm_expr = NULL;
            } else if (f2[0] != '\0') {
                cs->u.call.pgm_expr = fe_parse_full_expr(fp, f2, st->file, st->line);
                if (cs->u.call.pgm_expr == NULL) return -1;
                cs->u.call.callee[0] = '\0';
            }
            if (res[0] != '\0') {
                size_t pi, pj;
                int found_pl = 0;
                for (pi = 0u; pi < fp->n_plists; pi++) {
                    if (fe_eq_ci(fp->plists[pi].name, res)) {
                        found_pl = 1;
                        for (pj = 0u; pj < fp->plists[pi].n_params && na < 16u; pj++) {
                            args[na] = fe_parse_full_expr(fp, fp->plists[pi].params[pj],
                                                          st->file, st->line);
                            if (args[na] == NULL) return -1;
                            na++;
                        }
                        break;
                    }
                }
                if (!found_pl) {
                    return ibmi_ir_add_diag(fp->m, "RNF7030", 30, st->line, st->file,
                                            "CALL references undefined PLIST '%s'", res);
                }
            }
            while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                    && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'C') {
                char ncond[8], nop[32], nf1[32], nf2[32], nres[32];
                fe_parse_fixed_slice(vec->items[*idx + 1u].text, 7u, 11u, ncond, sizeof(ncond));
                fe_parse_fixed_slice(vec->items[*idx + 1u].text, 26u, 35u, nop, sizeof(nop));
                if (ncond[0] != '\0' || !fe_eq_ci(nop, "PARM")) break;
                (*idx)++;
                fe_parse_fixed_slice(vec->items[*idx].text, 12u, 25u, nf1, sizeof(nf1));
                fe_parse_fixed_slice(vec->items[*idx].text, 36u, 49u, nf2, sizeof(nf2));
                fe_parse_fixed_slice(vec->items[*idx].text, 50u, 63u, nres, sizeof(nres));
                if (nf1[0] != '\0' || nf2[0] != '\0') {
                    if (fe_unsupported(fp->m, vec->items[*idx].line, vec->items[*idx].file,
                                       "Fixed-format PARM with Factor 1/Factor 2 copy-in/out is not implemented "
                                       "(use --allow-unsupported to pass Result directly)") != 0) {
                        return -1;
                    }
                }
                if (nres[0] != '\0') {
                    if (na >= 16u) {
                        return ibmi_ir_add_diag(fp->m, "RNF7499", 30, vec->items[*idx].line,
                                                vec->items[*idx].file,
                                                "CALL exceeds maximum of 16 PARM arguments");
                    }
                    args[na] = fe_parse_full_expr(fp, nres, vec->items[*idx].file, vec->items[*idx].line);
                    if (args[na] == NULL) return -1;
                    na++;
                }
            }
            if (na > 0u) {
                cs->u.call.args = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, na * sizeof(IbmiIrExpr *));
                if (cs->u.call.args == NULL) return -1;
                memcpy(cs->u.call.args, args, na * sizeof(IbmiIrExpr *));
                cs->u.call.n_args = na;
            }
            (void)ibmi_ir_stmt_list_push(fp->m, emit_list, cs);
            if (lo[0] != '\0') {
                if (fe_emit_ind_assign_expr(fp, emit_list, lo, "%ERROR()", st->file, st->line) != 0) return -1;
            }
            return 0;
        }

        /* GOTO / TAG */
        if (fe_eq_ci(op, "GOTO") || fe_eq_ci(op, "TAG")) {
            IbmiIrStmt *ls = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*ls));
            const char *lname = fe_eq_ci(op, "GOTO") ? f2 : f1;
            if (ls == NULL) return -1;
            ls->kind = fe_eq_ci(op, "GOTO") ? IBMI_IR_STMT_GOTO : IBMI_IR_STMT_LABEL;
            ls->line = st->line;
            ls->file = st->file;
            fe_copy_upper(ls->u.lbl.name, sizeof(ls->u.lbl.name), lname);
            (void)ibmi_ir_stmt_list_push(fp->m, emit_list, ls);
            return 0;
        }

        /* TIME -> Result (TIMESTAMP, DATE, TIME, or 6/12/14-digit numeric) */
        if (fe_eq_ci(op, "TIME")) {
            IbmiIrStmt *as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
            IbmiIrExpr *lhs;
            if (as == NULL) return -1;
            lhs = fe_parse_full_expr(fp, res[0] ? res : f2, st->file, st->line);
            if (lhs == NULL) return -1;
            as->kind = IBMI_IR_STMT_ASSIGN;
            as->line = st->line;
            as->file = st->file;
            as->u.assign.lhs = lhs;
            as->u.assign.op = IBMI_IR_ASSIGN_EQ;
            if (lhs->type.kind == IBMI_IR_TY_TIMESTAMP) {
                as->u.assign.rhs = fe_parse_full_expr(fp, "%TIMESTAMP()", st->file, st->line);
            } else if (lhs->type.kind == IBMI_IR_TY_DATE) {
                as->u.assign.rhs = fe_parse_full_expr(fp, "%DATE()", st->file, st->line);
            } else if (lhs->type.kind == IBMI_IR_TY_TIME) {
                as->u.assign.rhs = fe_parse_full_expr(fp, "%TIME()", st->file, st->line);
            } else {
                IbmiIrExpr *fe = (IbmiIrExpr *)ibmi_ir_alloc(fp->m, sizeof(*fe));
                if (fe == NULL) return -1;
                fe->kind = IBMI_IR_EXPR_FIG_CONST;
                fe->line = st->line;
                fe->type.kind = IBMI_IR_TY_PACKED;
                fe->type.digits = lhs->type.digits >= 14u ? 14u : (lhs->type.digits >= 12u ? 12u : 6u);
                fe->type.scale = 0u;
                fe->u.fig.kind = lhs->type.digits >= 14u ? IBMI_IR_FIG_TIME14
                               : (lhs->type.digits >= 12u ? IBMI_IR_FIG_TIME12 : IBMI_IR_FIG_TIME6);
                as->u.assign.rhs = fe;
            }
            if (as->u.assign.rhs == NULL) return -1;
            (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
            return 0;
        }

        /* COMMIT / ROLBK */
        if (fe_eq_ci(op, "COMMIT") || fe_eq_ci(op, "ROLBK")) {
            IbmiIrStmt *cs = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*cs));
            if (cs == NULL) return -1;
            cs->kind = fe_eq_ci(op, "COMMIT") ? IBMI_IR_STMT_COMMIT : IBMI_IR_STMT_ROLBK;
            cs->line = st->line;
            cs->file = st->file;
            cs->u.cmt.err_ext = err_e;
            (void)ibmi_ir_stmt_list_push(fp->m, emit_list, cs);
            if (lo[0] != '\0') {
                if (fe_emit_ind_assign_expr(fp, emit_list, lo, "%ERROR()", st->file, st->line) != 0) return -1;
            }
            return 0;
        }

        /* Synthesize equivalent free-format statement for EVAL, IF, DOW, DOU, I/O, DSPLY, BEGSR, etc. */
        {
            char free_buf[1280];
            const FeFileIoDesc *iod = fe_lookup_io_op(op);
            if (iod != NULL) {
                if (f1[0] != '\0') {
                    snprintf(free_buf, sizeof(free_buf), "%s %s %s %s", op_raw, f1, f2, res);
                } else {
                    snprintf(free_buf, sizeof(free_buf), "%s %s %s", op_raw, f2, res);
                }
            } else if (fe_eq_ci(op, "IFEQ") || fe_eq_ci(op, "IFNE") || fe_eq_ci(op, "IFLT")
                    || fe_eq_ci(op, "IFLE") || fe_eq_ci(op, "IFGT") || fe_eq_ci(op, "IFGE")
                    || fe_eq_ci(op, "DOWEQ") || fe_eq_ci(op, "DOWNE") || fe_eq_ci(op, "DOWLT")
                    || fe_eq_ci(op, "DOWLE") || fe_eq_ci(op, "DOWGT") || fe_eq_ci(op, "DOWGE")
                    || fe_eq_ci(op, "DOUEQ") || fe_eq_ci(op, "DOUNE") || fe_eq_ci(op, "DOULT")
                    || fe_eq_ci(op, "DOULE") || fe_eq_ci(op, "DOUGT") || fe_eq_ci(op, "DOUGE")
                    || fe_eq_ci(op, "WHENEQ") || fe_eq_ci(op, "WHENNE") || fe_eq_ci(op, "WHENLT")
                    || fe_eq_ci(op, "WHENLE") || fe_eq_ci(op, "WHENGT") || fe_eq_ci(op, "WHENGE")) {
                const char *hdr = fe_starts_ci(op, "IF") ? "IF" :
                                  fe_starts_ci(op, "DOW") ? "DOW" :
                                  fe_starts_ci(op, "DOU") ? "DOU" : "WHEN";
                const char *suf = op + strlen(hdr);
                const char *cmp = fe_eq_ci(suf, "EQ") ? "=" :
                                  fe_eq_ci(suf, "NE") ? "<>" :
                                  fe_eq_ci(suf, "LT") ? "<" :
                                  fe_eq_ci(suf, "LE") ? "<=" :
                                  fe_eq_ci(suf, "GT") ? ">" : ">=";
                snprintf(free_buf, sizeof(free_buf), "%s ((%s) %s (%s))", hdr, f1, cmp, f2);
                /* Consume following fixed ANDxx / ORxx continuation C-specs */
                while (*idx + 1u < vec->count && vec->items[*idx + 1u].is_fixed
                        && toupper((unsigned char)vec->items[*idx + 1u].text[5]) == 'C') {
                    char af1[32], aop[32], af2[32];
                    const char *nl = vec->items[*idx + 1u].text;
                    const char *logic = NULL;
                    const char *asuf = NULL;
                    const char *acmp = NULL;
                    fe_parse_fixed_slice(nl, 26u, 35u, aop, sizeof(aop));
                    if (fe_starts_ci(aop, "AND") && strlen(aop) == 5u) {
                        logic = "AND"; asuf = aop + 3;
                    } else if (fe_starts_ci(aop, "OR") && strlen(aop) == 4u) {
                        logic = "OR"; asuf = aop + 2;
                    } else {
                        break;
                    }
                    if (fe_eq_ci(asuf, "EQ")) acmp = "=";
                    else if (fe_eq_ci(asuf, "NE")) acmp = "<>";
                    else if (fe_eq_ci(asuf, "LT")) acmp = "<";
                    else if (fe_eq_ci(asuf, "LE")) acmp = "<=";
                    else if (fe_eq_ci(asuf, "GT")) acmp = ">";
                    else if (fe_eq_ci(asuf, "GE")) acmp = ">=";
                    else break;
                    (*idx)++;
                    fe_parse_fixed_slice(nl, 12u, 25u, af1, sizeof(af1));
                    fe_parse_fixed_slice(nl, 36u, 49u, af2, sizeof(af2));
                    {
                        size_t fl = strlen(free_buf);
                        if (fl + 32u < sizeof(free_buf)) {
                            snprintf(free_buf + fl, sizeof(free_buf) - fl,
                                     " %s ((%s) %s (%s))", logic, af1, acmp, af2);
                        }
                    }
                }
            } else if (fe_eq_ci(op, "SUBDUR") || fe_eq_ci(op, "ADDDUR")) {
                /* Fixed-format SUBDUR / ADDDUR:
                 * Form 1 (SUBDUR only): f1 SUBDUR f2 target:dur -> EVAL target = %DIFF(f1:f2:dur)
                 * Form 2 (SUBDUR/ADDDUR): [f1] SUBDUR|ADDDUR val:dur res -> EVAL res = (f1|res) -|+ %UNIT(val) */
                const char *col_r = strchr(res, ':');
                const char *col_2 = strchr(f2, ':');
                if (fe_eq_ci(op, "SUBDUR") && col_r != NULL) {
                    char dtgt[64];
                    size_t tl = (size_t)(col_r - res);
                    const char *u = col_r + 1;
                    const char *unit = "*DAYS";
                    if (tl >= sizeof(dtgt)) tl = sizeof(dtgt) - 1u;
                    memcpy(dtgt, res, tl);
                    dtgt[tl] = '\0';
                    if (fe_eq_ci(u, "*Y") || fe_eq_ci(u, "*YEARS")) unit = "*YEARS";
                    else if (fe_eq_ci(u, "*M") || fe_eq_ci(u, "*MONTHS")) unit = "*MONTHS";
                    else if (fe_eq_ci(u, "*D") || fe_eq_ci(u, "*DAYS")) unit = "*DAYS";
                    else if (fe_eq_ci(u, "*H") || fe_eq_ci(u, "*HOURS")) unit = "*HOURS";
                    else if (fe_eq_ci(u, "*MN") || fe_eq_ci(u, "*MINUTES")) unit = "*MINUTES";
                    else if (fe_eq_ci(u, "*S") || fe_eq_ci(u, "*SECONDS")) unit = "*SECONDS";
                    else if (fe_eq_ci(u, "*MS") || fe_eq_ci(u, "*MSECONDS")) unit = "*MSECONDS";
                    snprintf(free_buf, sizeof(free_buf), "EVAL %s = %%DIFF(%s:%s:%s)",
                             dtgt, f1, f2, unit);
                } else if (col_2 != NULL) {
                    char dval[64];
                    size_t vl = (size_t)(col_2 - f2);
                    const char *u = col_2 + 1;
                    const char *bif = "%DAYS";
                    const char *base = f1[0] ? f1 : res;
                    const char *sign = fe_eq_ci(op, "SUBDUR") ? "-" : "+";
                    if (vl >= sizeof(dval)) vl = sizeof(dval) - 1u;
                    memcpy(dval, f2, vl);
                    dval[vl] = '\0';
                    if (fe_eq_ci(u, "*Y") || fe_eq_ci(u, "*YEARS")) bif = "%YEARS";
                    else if (fe_eq_ci(u, "*M") || fe_eq_ci(u, "*MONTHS")) bif = "%MONTHS";
                    else if (fe_eq_ci(u, "*D") || fe_eq_ci(u, "*DAYS")) bif = "%DAYS";
                    else if (fe_eq_ci(u, "*H") || fe_eq_ci(u, "*HOURS")) bif = "%HOURS";
                    else if (fe_eq_ci(u, "*MN") || fe_eq_ci(u, "*MINUTES")) bif = "%MINUTES";
                    else if (fe_eq_ci(u, "*S") || fe_eq_ci(u, "*SECONDS")) bif = "%SECONDS";
                    else if (fe_eq_ci(u, "*MS") || fe_eq_ci(u, "*MSECONDS")) bif = "%MSECONDS";
                    snprintf(free_buf, sizeof(free_buf), "EVAL %s = (%s) %s %s(%s)",
                             res, base, sign, bif, dval);
                }
            } else if (fe_eq_ci(op, "EXTRCT")) {
                /* Fixed-format EXTRCT: Factor2=src:*Y|*M|*D|*H|*MN|*S|*MS, Result=target */
                char esrc[64];
                const char *col2 = strchr(f2, ':');
                const char *unit = "*DAYS";
                if (col2 != NULL) {
                    size_t sl = (size_t)(col2 - f2);
                    const char *u = col2 + 1;
                    if (sl >= sizeof(esrc)) sl = sizeof(esrc) - 1u;
                    memcpy(esrc, f2, sl);
                    esrc[sl] = '\0';
                    if (fe_eq_ci(u, "*Y") || fe_eq_ci(u, "*YEARS")) unit = "*YEARS";
                    else if (fe_eq_ci(u, "*M") || fe_eq_ci(u, "*MONTHS")) unit = "*MONTHS";
                    else if (fe_eq_ci(u, "*D") || fe_eq_ci(u, "*DAYS")) unit = "*DAYS";
                    else if (fe_eq_ci(u, "*H") || fe_eq_ci(u, "*HOURS")) unit = "*HOURS";
                    else if (fe_eq_ci(u, "*MN") || fe_eq_ci(u, "*MINUTES")) unit = "*MINUTES";
                    else if (fe_eq_ci(u, "*S") || fe_eq_ci(u, "*SECONDS")) unit = "*SECONDS";
                    else if (fe_eq_ci(u, "*MS") || fe_eq_ci(u, "*MSECONDS")) unit = "*MSECONDS";
                    snprintf(free_buf, sizeof(free_buf), "EVAL %s = %%SUBDT(%s:%s)",
                             res, esrc, unit);
                } else {
                    snprintf(free_buf, sizeof(free_buf), "EVAL %s = %%SUBDT(%s:*DAYS)",
                             res, f2);
                }
            } else if (fe_eq_ci(op, "XLATE")) {
                /* Fixed-format XLATE[(P)]: Factor1=from:to, Factor2=source[:start], Result=target */
                char f2_src[128], f2_wrapped[192], rhs_s[384];
                const char *col2 = NULL, *q = f2;
                const char *ep = strchr(op_raw, '(');
                int inq = 0, has_pad = 0;
                IbmiIrStmt *as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
                if (as == NULL) return -1;
                if (ep != NULL) {
                    ep++;
                    while (*ep != '\0' && *ep != ')') {
                        if (toupper((unsigned char)*ep) == 'P') has_pad = 1;
                        ep++;
                    }
                }
                while (*q != '\0') {
                    if (*q == '\'') inq = !inq;
                    else if (!inq && *q == ':') { col2 = q; break; }
                    q++;
                }
                if (col2 != NULL) {
                    size_t sl = (size_t)(col2 - f2);
                    if (sl >= sizeof(f2_src)) sl = sizeof(f2_src) - 1u;
                    memcpy(f2_src, f2, sl);
                    f2_src[sl] = '\0';
                    fe_trim_inplace(f2_src);
                } else {
                    fe_copy_str(f2_src, sizeof(f2_src), f2);
                    fe_trim_inplace(f2_src);
                }
                /* Wrap non-literal/non-figurative source in %SUBST(src:1) so fixed-CHAR(N)
                 * preserves declared width (trailing blanks) before translation. */
                if (f2_src[0] != '\0' && f2_src[0] != '\'' && f2_src[0] != '*') {
                    snprintf(f2_wrapped, sizeof(f2_wrapped), "%%SUBST(%s:1)", f2_src);
                } else {
                    fe_copy_str(f2_wrapped, sizeof(f2_wrapped), f2_src);
                }
                if (col2 != NULL) {
                    snprintf(rhs_s, sizeof(rhs_s), "%%XLATE(%s:%s:%s)",
                             f1, f2_wrapped, col2 + 1);
                } else {
                    snprintf(rhs_s, sizeof(rhs_s), "%%XLATE(%s:%s)", f1, f2_wrapped);
                }
                as->kind = IBMI_IR_STMT_ASSIGN;
                as->line = st->line;
                as->file = st->file;
                as->u.assign.op = IBMI_IR_ASSIGN_EQ;
                as->u.assign.move_no_pad = has_pad ? 0u : 1u;
                as->u.assign.lhs = fe_parse_full_expr(fp, res, st->file, st->line);
                as->u.assign.rhs = fe_parse_full_expr(fp, rhs_s, st->file, st->line);
                if (as->u.assign.lhs == NULL || as->u.assign.rhs == NULL) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
                return 0;
            } else if (fe_eq_ci(op, "DO")) {
                /* Fixed-format DO: Factor1=start (default 1), Factor2=limit (default 1), Result=index var */
                IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                char idx_name[IBMI_IR_MAX_NAME];
                if (s == NULL || *bdepth >= 64u) return -1;
                if (res[0] != '\0') {
                    fe_copy_upper(idx_name, sizeof(idx_name), res);
                } else {
                    IbmiIrVar v;
                    snprintf(idx_name, sizeof(idx_name), "DO_IDX_%u", st->line);
                    memset(&v, 0, sizeof(v));
                    fe_copy_str(v.name, sizeof(v.name), idx_name);
                    v.type.kind = IBMI_IR_TY_INT;
                    v.type.digits = 10u;
                    v.type.length = 10u;
                    v.line = st->line;
                    if (ibmi_ir_find_var(fp->m, fp->cur_proc, idx_name) == NULL) {
                        (void)fe_add_var(fp, fp->cur_proc, &v);
                    }
                }
                s->kind = IBMI_IR_STMT_FOR;
                s->line = st->line;
                s->file = st->file;
                s->u.for_s.var = fe_parse_full_expr(fp, idx_name, st->file, st->line);
                s->u.for_s.start = fe_parse_full_expr(fp, f1[0] ? f1 : "1", st->file, st->line);
                s->u.for_s.end = fe_parse_full_expr(fp, f2[0] ? f2 : "1", st->file, st->line);
                s->u.for_s.step = NULL;
                s->u.for_s.is_downto = 0u;
                if (s->u.for_s.var == NULL || s->u.for_s.start == NULL || s->u.for_s.end == NULL) {
                    return -1;
                }
                (void)ibmi_ir_stmt_list_push(fp->m, *cur_list, s);
                bstack[*bdepth].kind = FE_BLK_FOR;
                bstack[*bdepth].stmt = s;
                bstack[*bdepth].cur_list = *cur_list;
                bstack[*bdepth].line = st->line;
                (*bdepth)++;
                *cur_list = &s->u.for_s.body;
                return 0;
            } else if (fe_eq_ci(op, "CAT")) {
                /* Fixed-format CAT[(P)]: Factor1 CAT Factor2[:blanks] Result
                 * Without :blanks, RPG preserves trailing blanks of Factor 1.
                 * With :n (numeric literal 0..20), RPG trims trailing blanks of
                 * Factor 1 and inserts n blanks. Without (P), untouched right-hand
                 * bytes of Result are preserved (move_no_pad). */
                char f2_val[256], blanks[32], rhs_s[768];
                const char *colon = NULL, *q = f2;
                const char *ep = strchr(op_raw, '(');
                int inq = 0, has_pad = 0, has_colon = 0;
                IbmiIrStmt *as;
                blanks[0] = '\0';
                if (ep != NULL) {
                    ep++;
                    while (*ep != '\0' && *ep != ')') {
                        if (toupper((unsigned char)*ep) == 'P') has_pad = 1;
                        ep++;
                    }
                }
                while (*q != '\0') {
                    if (*q == '\'') inq = !inq;
                    else if (!inq && *q == ':') { colon = q; break; }
                    q++;
                }
                if (colon != NULL) {
                    char nb_str[32];
                    size_t fl = (size_t)(colon - f2);
                    size_t k;
                    int all_digs = 1;
                    unsigned long nb = 0ul;
                    has_colon = 1;
                    if (fl >= sizeof(f2_val)) fl = sizeof(f2_val) - 1u;
                    memcpy(f2_val, f2, fl); f2_val[fl] = '\0';
                    fe_trim_inplace(f2_val);
                    fe_copy_str(nb_str, sizeof(nb_str), colon + 1);
                    fe_trim_inplace(nb_str);
                    if (nb_str[0] == '\0') all_digs = 0;
                    for (k = 0u; nb_str[k] != '\0'; k++) {
                        if (!isdigit((unsigned char)nb_str[k])) { all_digs = 0; break; }
                    }
                    if (!all_digs) {
                        if (fe_unsupported(fp->m, st->line, st->file,
                                           "Fixed-format CAT dynamic/non-numeric blank count is not implemented "
                                           "(use --allow-unsupported to treat as 0)") != 0) {
                            return -1;
                        }
                        nb = 0ul;
                    } else {
                        nb = strtoul(nb_str, NULL, 10);
                        if (nb > 20ul) {
                            if (fe_unsupported(fp->m, st->line, st->file,
                                               "Fixed-format CAT blank count > 20 is not implemented "
                                               "(use --allow-unsupported to cap at 20)") != 0) {
                                return -1;
                            }
                            nb = 20ul;
                        }
                    }
                    if (nb > 0ul) {
                        blanks[0] = '\'';
                        memset(blanks + 1, ' ', (size_t)nb);
                        blanks[1u + (size_t)nb] = '\'';
                        blanks[2u + (size_t)nb] = '\0';
                    }
                } else {
                    fe_copy_str(f2_val, sizeof(f2_val), f2);
                    fe_trim_inplace(f2_val);
                }
                /* Wrap non-literal/non-figurative fixed-CHAR operands in %SUBST(op:1) so
                 * declared CHAR(N) trailing blanks are preserved on IBM i CAT semantics. */
                {
                    const char *f1_raw = f1[0] ? f1 : res;
                    char f1_wrapped[256], f2_wrapped[320];
                    if (f1_raw[0] != '\0' && f1_raw[0] != '\'' && f1_raw[0] != '*') {
                        snprintf(f1_wrapped, sizeof(f1_wrapped), "%%SUBST(%s:1)", f1_raw);
                    } else {
                        fe_copy_str(f1_wrapped, sizeof(f1_wrapped), f1_raw);
                    }
                    if (f2_val[0] != '\0' && f2_val[0] != '\'' && f2_val[0] != '*') {
                        snprintf(f2_wrapped, sizeof(f2_wrapped), "%%SUBST(%s:1)", f2_val);
                    } else {
                        fe_copy_str(f2_wrapped, sizeof(f2_wrapped), f2_val);
                    }
                    if (has_colon) {
                        if (blanks[0] != '\0') {
                            snprintf(rhs_s, sizeof(rhs_s), "%%TRIMR(%s) + %s + %s",
                                     f1_raw, blanks, f2_wrapped);
                        } else {
                            snprintf(rhs_s, sizeof(rhs_s), "%%TRIMR(%s) + %s",
                                     f1_raw, f2_wrapped);
                        }
                    } else {
                        snprintf(rhs_s, sizeof(rhs_s), "(%s) + (%s)",
                                 f1_wrapped, f2_wrapped);
                    }
                }
                as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
                if (as == NULL) return -1;
                as->kind = IBMI_IR_STMT_ASSIGN;
                as->line = st->line;
                as->file = st->file;
                as->u.assign.op = IBMI_IR_ASSIGN_EQ;
                as->u.assign.move_no_pad = has_pad ? 0u : 1u;
                as->u.assign.lhs = fe_parse_full_expr(fp, res, st->file, st->line);
                as->u.assign.rhs = fe_parse_full_expr(fp, rhs_s, st->file, st->line);
                if (as->u.assign.lhs == NULL || as->u.assign.rhs == NULL) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, emit_list, as);
                return 0;
            } else if (fe_eq_ci(op, "BEGSR")) {
                snprintf(free_buf, sizeof(free_buf), "BEGSR %s", f1);
            } else if (fe_eq_ci(op, "EXSR")) {
                snprintf(free_buf, sizeof(free_buf), "EXSR %s", f2);
            } else if (fe_eq_ci(op, "DSPLY")) {
                snprintf(free_buf, sizeof(free_buf), "DSPLY %s", f1[0] ? f1 : extf2);
            } else if (fe_eq_ci(op, "CLEAR") || fe_eq_ci(op, "RESET")) {
                snprintf(free_buf, sizeof(free_buf), "%s %s", op, res[0] ? res : f2);
            } else if (fe_eq_ci(op, "IN") || fe_eq_ci(op, "OUT")) {
                snprintf(free_buf, sizeof(free_buf), "%s %s %s", op, f1, f2);
            } else {
                snprintf(free_buf, sizeof(free_buf), "%s %s", op_raw, extf2);
            }

            /* Parse via single-statement temporary vec */
            {
                FeRawStmt tmp_item;
                FeStmtVec tmp_vec;
                size_t tidx = 0u;
                (void)bstack; (void)bdepth; (void)in_subr;
                tmp_item.file = st->file;
                tmp_item.line = st->line;
                tmp_item.text = free_buf;
                tmp_item.is_fixed = 0;
                tmp_vec.items = &tmp_item;
                tmp_vec.count = 1u;
                tmp_vec.cap = 1u;

                /* Handle block open/close directly using shared block stack */
                {
                    const char *fp_p = free_buf;
                    char fkw[32];
                    (void)fe_read_word(&fp_p, fkw, sizeof(fkw));
                    if (fe_eq_ci(fkw, "IF")) {
                        IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                        if (s == NULL) return -1;
                        s->kind = IBMI_IR_STMT_IF; s->line = st->line; s->file = st->file;
                        s->u.if_s.cond = fe_parse_full_expr(fp, fp_p, st->file, st->line);
                        if (s->u.if_s.cond == NULL) return -1;
                        (void)ibmi_ir_stmt_list_push(fp->m, *cur_list, s);
                        bstack[*bdepth].kind = FE_BLK_IF; bstack[*bdepth].stmt = s;
                        bstack[*bdepth].cur_list = *cur_list; bstack[*bdepth].line = st->line;
                        (*bdepth)++;
                        *cur_list = &s->u.if_s.then_body;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "ELSE")) {
                        if (*bdepth == 0u || bstack[*bdepth - 1u].kind != FE_BLK_IF)
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ELSE without IF");
                        *cur_list = &bstack[*bdepth - 1u].stmt->u.if_s.else_body;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "ELSEIF")) {
                        IbmiIrStmt *s;
                        if (*bdepth == 0u || bstack[*bdepth - 1u].kind != FE_BLK_IF)
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ELSEIF without IF");
                        s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                        if (s == NULL) return -1;
                        s->kind = IBMI_IR_STMT_IF; s->line = st->line; s->file = st->file;
                        s->u.if_s.cond = fe_parse_full_expr(fp, fp_p, st->file, st->line);
                        if (s->u.if_s.cond == NULL) return -1;
                        (void)ibmi_ir_stmt_list_push(fp->m, &bstack[*bdepth - 1u].stmt->u.if_s.else_body, s);
                        bstack[*bdepth - 1u].stmt = s;
                        *cur_list = &s->u.if_s.then_body;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "ENDIF")) {
                        if (*bdepth == 0u || bstack[*bdepth - 1u].kind != FE_BLK_IF)
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDIF without IF");
                        (*bdepth)--;
                        *cur_list = bstack[*bdepth].cur_list;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "FOR")) {
                        char vname[IBMI_IR_MAX_NAME];
                        const char *eq_pos, *to_pos = NULL, *by_pos = NULL, *scan;
                        int is_downto = 0, paren = 0;
                        char start_s[256], step_s[256], end_s[256];
                        IbmiIrStmt *s;
                        if (*bdepth >= 64u || fe_read_ident(&fp_p, vname, sizeof(vname)) != 0)
                            return ibmi_ir_add_diag(fp->m, "RNF7030", 30, st->line, st->file, "FOR requires loop variable");
                        fe_skip_ws(&fp_p);
                        if (*fp_p != '=')
                            return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file, "Expected '=' in FOR statement");
                        eq_pos = fp_p + 1;
                        scan = eq_pos;
                        while (*scan != '\0') {
                            if (*scan == '(') paren++;
                            else if (*scan == ')') paren--;
                            else if (paren == 0 && (scan == eq_pos || !fe_is_id_char(scan[-1]))) {
                                if (fe_starts_ci(scan, "DOWNTO") && !fe_is_id_char(scan[6])) {
                                    to_pos = scan; is_downto = 1; break;
                                }
                                if (fe_starts_ci(scan, "TO") && !fe_is_id_char(scan[2])) {
                                    to_pos = scan; is_downto = 0; break;
                                }
                                if (by_pos == NULL && fe_starts_ci(scan, "BY") && !fe_is_id_char(scan[2])) {
                                    by_pos = scan;
                                }
                            }
                            scan++;
                        }
                        if (to_pos == NULL)
                            return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file, "FOR statement requires TO or DOWNTO");
                        {
                            const char *s_end = by_pos != NULL ? by_pos : to_pos;
                            size_t slen = (size_t)(s_end - eq_pos);
                            if (slen >= sizeof(start_s)) slen = sizeof(start_s) - 1u;
                            memcpy(start_s, eq_pos, slen); start_s[slen] = '\0'; fe_trim_inplace(start_s);
                            if (by_pos != NULL) {
                                size_t blen = (size_t)(to_pos - (by_pos + 2));
                                if (blen >= sizeof(step_s)) blen = sizeof(step_s) - 1u;
                                memcpy(step_s, by_pos + 2, blen); step_s[blen] = '\0'; fe_trim_inplace(step_s);
                                fe_copy_str(end_s, sizeof(end_s), to_pos + (is_downto ? 6 : 2));
                                fe_trim_inplace(end_s);
                            } else {
                                const char *after_to = to_pos + (is_downto ? 6 : 2);
                                const char *ascan = after_to, *post_by = NULL;
                                int aparen = 0;
                                while (*ascan != '\0') {
                                    if (*ascan == '(') aparen++;
                                    else if (*ascan == ')') aparen--;
                                    else if (aparen == 0 && (ascan == after_to || !fe_is_id_char(ascan[-1]))
                                            && fe_starts_ci(ascan, "BY") && !fe_is_id_char(ascan[2])) {
                                        post_by = ascan; break;
                                    }
                                    ascan++;
                                }
                                if (post_by != NULL) {
                                    size_t elen = (size_t)(post_by - after_to);
                                    if (elen >= sizeof(end_s)) elen = sizeof(end_s) - 1u;
                                    memcpy(end_s, after_to, elen); end_s[elen] = '\0'; fe_trim_inplace(end_s);
                                    fe_copy_str(step_s, sizeof(step_s), post_by + 2);
                                    fe_trim_inplace(step_s);
                                } else {
                                    step_s[0] = '\0';
                                    fe_copy_str(end_s, sizeof(end_s), after_to);
                                    fe_trim_inplace(end_s);
                                }
                            }
                        }
                        s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                        if (s == NULL) return -1;
                        s->kind = IBMI_IR_STMT_FOR; s->line = st->line; s->file = st->file;
                        s->u.for_s.var = fe_parse_full_expr(fp, vname, st->file, st->line);
                        s->u.for_s.start = fe_parse_full_expr(fp, start_s, st->file, st->line);
                        s->u.for_s.step = step_s[0] ? fe_parse_full_expr(fp, step_s, st->file, st->line) : NULL;
                        s->u.for_s.end = fe_parse_full_expr(fp, end_s, st->file, st->line);
                        s->u.for_s.is_downto = (uint8_t)is_downto;
                        if (s->u.for_s.var == NULL || s->u.for_s.start == NULL || s->u.for_s.end == NULL
                                || (step_s[0] && s->u.for_s.step == NULL)) return -1;
                        (void)ibmi_ir_stmt_list_push(fp->m, *cur_list, s);
                        bstack[*bdepth].kind = FE_BLK_FOR; bstack[*bdepth].stmt = s;
                        bstack[*bdepth].cur_list = *cur_list; bstack[*bdepth].line = st->line;
                        (*bdepth)++;
                        *cur_list = &s->u.for_s.body;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "ENDFOR")) {
                        if (*bdepth == 0u || bstack[*bdepth - 1u].kind != FE_BLK_FOR)
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDFOR without matching FOR");
                        (*bdepth)--;
                        *cur_list = bstack[*bdepth].cur_list;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "DOW") || fe_eq_ci(fkw, "DOU")) {
                        IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                        if (s == NULL) return -1;
                        s->kind = fe_eq_ci(fkw, "DOW") ? IBMI_IR_STMT_DOW : IBMI_IR_STMT_DOU;
                        s->line = st->line; s->file = st->file;
                        s->u.loop_s.cond = fe_parse_full_expr(fp, fp_p, st->file, st->line);
                        if (s->u.loop_s.cond == NULL) return -1;
                        (void)ibmi_ir_stmt_list_push(fp->m, *cur_list, s);
                        bstack[*bdepth].kind = fe_eq_ci(fkw, "DOW") ? FE_BLK_DOW : FE_BLK_DOU;
                        bstack[*bdepth].stmt = s; bstack[*bdepth].cur_list = *cur_list;
                        bstack[*bdepth].line = st->line;
                        (*bdepth)++;
                        *cur_list = &s->u.loop_s.body;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "ENDDO")) {
                        if (*bdepth == 0u || (bstack[*bdepth - 1u].kind != FE_BLK_DOW
                                && bstack[*bdepth - 1u].kind != FE_BLK_DOU
                                && bstack[*bdepth - 1u].kind != FE_BLK_FOR))
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDDO without DO/DOW/DOU");
                        if (bstack[*bdepth - 1u].kind == FE_BLK_FOR && f2[0] != '\0') {
                            bstack[*bdepth - 1u].stmt->u.for_s.step =
                                fe_parse_full_expr(fp, f2, st->file, st->line);
                            if (bstack[*bdepth - 1u].stmt->u.for_s.step == NULL) return -1;
                        }
                        (*bdepth)--;
                        *cur_list = bstack[*bdepth].cur_list;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "SELECT")) {
                        IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                        if (s == NULL || *bdepth >= 64u) return -1;
                        s->kind = IBMI_IR_STMT_SELECT; s->line = st->line; s->file = st->file;
                        (void)ibmi_ir_stmt_list_push(fp->m, *cur_list, s);
                        bstack[*bdepth].kind = FE_BLK_SELECT; bstack[*bdepth].stmt = s;
                        bstack[*bdepth].cur_list = *cur_list; bstack[*bdepth].line = st->line;
                        (*bdepth)++;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "WHEN")) {
                        IbmiIrStmt *ss;
                        IbmiIrBranch *nb;
                        size_t n;
                        if (*bdepth == 0u || bstack[*bdepth - 1u].kind != FE_BLK_SELECT)
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "WHEN without SELECT");
                        ss = bstack[*bdepth - 1u].stmt;
                        n = ss->u.select_s.n_whens;
                        nb = (IbmiIrBranch *)ibmi_ir_alloc(fp->m, (n + 1u) * sizeof(*nb));
                        if (nb == NULL) return -1;
                        if (n > 0u) memcpy(nb, ss->u.select_s.whens, n * sizeof(*nb));
                        nb[n].cond = fe_parse_full_expr(fp, fp_p, st->file, st->line);
                        if (nb[n].cond == NULL) return -1;
                        nb[n].line = st->line;
                        ss->u.select_s.whens = nb;
                        ss->u.select_s.n_whens = n + 1u;
                        *cur_list = &ss->u.select_s.whens[n].body;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "OTHER")) {
                        if (*bdepth == 0u || bstack[*bdepth - 1u].kind != FE_BLK_SELECT)
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "OTHER without SELECT");
                        *cur_list = &bstack[*bdepth - 1u].stmt->u.select_s.other_body;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "ENDSL")) {
                        if (*bdepth == 0u || bstack[*bdepth - 1u].kind != FE_BLK_SELECT)
                            return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDSL without SELECT");
                        (*bdepth)--;
                        *cur_list = bstack[*bdepth].cur_list;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "BEGSR")) {
                        char srname[IBMI_IR_MAX_NAME];
                        IbmiIrSubr *sr;
                        if (fe_read_word(&fp_p, srname, sizeof(srname)) != 0) return -1;
                        sr = fe_add_subr(fp, fp->cur_proc, srname, st->line);
                        if (sr == NULL) return -1;
                        *cur_list = &sr->body;
                        *in_subr = 1;
                        return 0;
                    }
                    if (fe_eq_ci(fkw, "ENDSR")) {
                        *in_subr = 0;
                        return 0;
                    }
                }
                if (fe_parse_body(fp, &tmp_vec, &tidx, emit_list, 0) != 0) {
                    return -1;
                }
                /* Fixed-format file I/O resulting indicators: cols 71-72 (HI), 73-74 (LO), 75-76 (EQ) */
                if (fe_eq_ci(op, "READ") || fe_eq_ci(op, "READE") || fe_eq_ci(op, "READP")
                        || fe_eq_ci(op, "READPE") || fe_eq_ci(op, "READC")
                        || fe_eq_ci(op, "CHAIN") || fe_eq_ci(op, "DELETE")
                        || fe_eq_ci(op, "SETLL") || fe_eq_ci(op, "SETGT")) {
                    char ind_hi[4], ind_lo[4], ind_eq[4];
                    char ind_stmts[3][64];
                    size_t n_is = 0u, ii;
                    fe_parse_fixed_slice(line, 71u, 72u, ind_hi, sizeof(ind_hi));
                    fe_parse_fixed_slice(line, 73u, 74u, ind_lo, sizeof(ind_lo));
                    fe_parse_fixed_slice(line, 75u, 76u, ind_eq, sizeof(ind_eq));
                    if (fe_eq_ci(op, "READ") || fe_eq_ci(op, "READE") || fe_eq_ci(op, "READP")
                            || fe_eq_ci(op, "READPE") || fe_eq_ci(op, "READC")) {
                        if (isdigit((unsigned char)ind_lo[0]) && isdigit((unsigned char)ind_lo[1])) {
                            snprintf(ind_stmts[n_is++], sizeof(ind_stmts[0]), "EVAL *IN%s = %%ERROR()", ind_lo);
                        }
                        if (isdigit((unsigned char)ind_eq[0]) && isdigit((unsigned char)ind_eq[1])) {
                            snprintf(ind_stmts[n_is++], sizeof(ind_stmts[0]), "EVAL *IN%s = %%EOF()", ind_eq);
                        }
                    } else if (fe_eq_ci(op, "CHAIN") || fe_eq_ci(op, "DELETE")) {
                        if (isdigit((unsigned char)ind_hi[0]) && isdigit((unsigned char)ind_hi[1])) {
                            snprintf(ind_stmts[n_is++], sizeof(ind_stmts[0]), "EVAL *IN%s = NOT %%FOUND()", ind_hi);
                        }
                        if (isdigit((unsigned char)ind_lo[0]) && isdigit((unsigned char)ind_lo[1])) {
                            snprintf(ind_stmts[n_is++], sizeof(ind_stmts[0]), "EVAL *IN%s = %%ERROR()", ind_lo);
                        }
                    } else {
                        /* SETLL / SETGT */
                        if (isdigit((unsigned char)ind_hi[0]) && isdigit((unsigned char)ind_hi[1])) {
                            snprintf(ind_stmts[n_is++], sizeof(ind_stmts[0]), "EVAL *IN%s = NOT %%FOUND()", ind_hi);
                        }
                        if (isdigit((unsigned char)ind_lo[0]) && isdigit((unsigned char)ind_lo[1])) {
                            snprintf(ind_stmts[n_is++], sizeof(ind_stmts[0]), "EVAL *IN%s = %%ERROR()", ind_lo);
                        }
                        if (fe_eq_ci(op, "SETLL")
                                && isdigit((unsigned char)ind_eq[0]) && isdigit((unsigned char)ind_eq[1])) {
                            snprintf(ind_stmts[n_is++], sizeof(ind_stmts[0]), "EVAL *IN%s = %%EQUAL()", ind_eq);
                        }
                    }
                    for (ii = 0u; ii < n_is; ii++) {
                        FeRawStmt itm;
                        FeStmtVec iv;
                        size_t iv_idx = 0u;
                        itm.file = st->file;
                        itm.line = st->line;
                        itm.text = ind_stmts[ii];
                        itm.is_fixed = 0;
                        iv.items = &itm;
                        iv.count = 1u;
                        iv.cap = 1u;
                        if (fe_parse_body(fp, &iv, &iv_idx, emit_list, 0) != 0) return -1;
                    }
                }
                return 0;
            }
        }
    }

    if (spec == 'O') {
        return fe_unsupported(fp->m, st->line, st->file,
                              "Fixed-format O-spec program-described output is not implemented "
                              "(use --allow-unsupported for legacy skip)");
    }
    if (spec == 'I') {
        return fe_unsupported(fp->m, st->line, st->file,
                              "Fixed-format I-spec program-described input is not implemented "
                              "(use --allow-unsupported for legacy skip)");
    }

    return 0;
}

static int fe_parse_body(FeParser *fp, const FeStmtVec *vec, size_t *idx,
                         IbmiIrStmtList *root_list, int in_proc)
{
    FeBlockFrame bstack[64];
    size_t bdepth = 0u;
    IbmiIrStmtList *cur_list = root_list;
    int in_subr = 0;
    IbmiIrStmtList *pre_subr_list = root_list;

    while (*idx < vec->count) {
        const FeRawStmt *st = &vec->items[*idx];
        const char *p = st->text;
        const char *save_p = p;
        char kw[64];
        uint8_t err_e = 0u, half_h = 0u, nolock_n = 0u;

        if (st->is_fixed) {
            /* Fixed-format P-spec (Procedure Begin/End: P name B [EXPORT] / P name E) */
            if (toupper((unsigned char)st->text[5]) == 'P') {
                char pname[IBMI_IR_MAX_NAME], b_or_e[4], pkws[128];
                fe_parse_fixed_slice(st->text, 7u, 21u, pname, sizeof(pname));
                fe_parse_fixed_slice(st->text, 24u, 24u, b_or_e, sizeof(b_or_e));
                fe_parse_fixed_slice(st->text, 44u, 80u, pkws, sizeof(pkws));
                if (fe_eq_ci(b_or_e, "B")) {
                    IbmiIrProc *pr = NULL;
                    size_t pi;
                    if (in_proc) {
                        return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file,
                                                "Nested P-spec procedure not allowed");
                    }
                    for (pi = 0u; pi < fp->m->n_procs; pi++) {
                        if (!fp->m->procs[pi].is_main && fe_eq_ci(fp->m->procs[pi].name, pname)) {
                            pr = &fp->m->procs[pi];
                            break;
                        }
                    }
                    if (pr == NULL) {
                        if (fp->m->n_procs >= IBMI_IR_MAX_PROCS) {
                            return ibmi_ir_add_diag(fp->m, "RNF0099", 30, st->line, st->file, "Too many procedures");
                        }
                        pr = &fp->m->procs[fp->m->n_procs++];
                        memset(pr, 0, sizeof(*pr));
                        fe_copy_upper(pr->name, sizeof(pr->name), pname);
                    }
                    pr->line = st->line;
                    if (strstr(pkws, "EXPORT") || strstr(pkws, "export")) pr->is_export = 1u;
                    (*idx)++;
                    {
                        IbmiIrProc *saved = fp->cur_proc;
                        fp->cur_proc = pr;
                        if (fe_parse_body(fp, vec, idx, &pr->body, 1) != 0) {
                            fp->cur_proc = saved;
                            return -1;
                        }
                        fp->cur_proc = saved;
                    }
                    continue;
                }
                if (fe_eq_ci(b_or_e, "E")) {
                    if (!in_proc) {
                        return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file,
                                                "P-spec End without Begin");
                    }
                    if (bdepth > 0u) {
                        return ibmi_ir_add_diag(fp->m, "RNF5177", 30, bstack[bdepth - 1u].line, st->file,
                                                "Unclosed control block inside procedure");
                    }
                    (*idx)++;
                    return 0;
                }
            }
            int was_in_subr = in_subr;
            if (!was_in_subr) pre_subr_list = cur_list;
            if (fe_handle_fixed_spec(fp, vec, idx, bstack, &bdepth, &cur_list, &in_subr) != 0) {
                return -1;
            }
            if (was_in_subr && !in_subr) cur_list = pre_subr_list;
            (*idx)++;
            continue;
        }

        /* Allow %SUBST(...) = rhs on LHS without failing fe_read_word */
        fe_skip_ws(&p);
        if (*p == '%') {
            kw[0] = '\0';
        } else if (fe_read_word(&p, kw, sizeof(kw)) != 0) {
            return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                    "Malformed RPGLE statement '%s'", st->text);
        }
        if (kw[0] != '\0') {
            fe_read_extenders(&p, &err_e, &half_h, &nolock_n);
        }

        /* Free-format label prefix: "label: [optional stmt]" (e.g. "dow_loop: dow = ...;" or "dow_advance:") */
        {
            const char *lp = st->text;
            char lname[IBMI_IR_MAX_NAME];
            fe_skip_ws(&lp);
            if (fe_read_ident(&lp, lname, sizeof(lname)) == 0) {
                fe_skip_ws(&lp);
                if (*lp == ':' && lp[1] != ':') {
                    IbmiIrStmt *ls = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*ls));
                    if (ls == NULL) return -1;
                    ls->kind = IBMI_IR_STMT_LABEL;
                    ls->line = st->line;
                    ls->file = st->file;
                    fe_copy_upper(ls->u.lbl.name, sizeof(ls->u.lbl.name), lname);
                    (void)ibmi_ir_stmt_list_push(fp->m, cur_list, ls);
                    lp++;
                    fe_skip_ws(&lp);
                    if (*lp == '\0') {
                        (*idx)++;
                        continue;
                    }
                    p = lp;
                    save_p = lp;
                    kw[0] = '\0';
                    if (fe_read_word(&p, kw, sizeof(kw)) != 0) {
                        (*idx)++;
                        continue;
                    }
                    fe_read_extenders(&p, &err_e, &half_h, &nolock_n);
                }
            }
        }

        /* Free-format EXCEPT [fmt] (program-described O-spec output) */
        if (fe_eq_ci(kw, "EXCEPT")) {
            if (!fp->m->allow_unsupported) {
                return ibmi_ir_add_diag(fp->m, "RNF7499", 30, st->line, st->file,
                                        "EXCEPT program-described output is not implemented "
                                        "(use --allow-unsupported for legacy skip)");
            }
            (void)ibmi_ir_add_diag(fp->m, "RNF7499", 10, st->line, st->file,
                                   "EXCEPT skipped under --allow-unsupported");
            (*idx)++;
            continue;
        }

        /* Free-format GOTO <label> */
        if (fe_eq_ci(kw, "GOTO")) {
            char lname[IBMI_IR_MAX_NAME];
            IbmiIrStmt *ls = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*ls));
            if (ls == NULL) return -1;
            if (fe_read_ident(&p, lname, sizeof(lname)) != 0) {
                return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                        "Expected label name after GOTO");
            }
            ls->kind = IBMI_IR_STMT_GOTO;
            ls->line = st->line;
            ls->file = st->file;
            fe_copy_upper(ls->u.lbl.name, sizeof(ls->u.lbl.name), lname);
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, ls);
            (*idx)++;
            continue;
        }

        /* Free-format CALL 'PGM'(arg1 : arg2 ...) */
        if (fe_eq_ci(kw, "CALL")) {
            const char *cp = p;
            fe_skip_ws(&cp);
            if (*cp == '\'') {
                char pgm[IBMI_IR_MAX_NAME];
                IbmiIrStmt *cs = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*cs));
                if (cs == NULL) return -1;
                if (fe_read_quoted(&cp, pgm, sizeof(pgm)) != 0) {
                    return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                            "Malformed CALL target");
                }
                cs->kind = IBMI_IR_STMT_CALL;
                cs->line = st->line;
                cs->file = st->file;
                fe_copy_upper(cs->u.call.callee, sizeof(cs->u.call.callee), pgm);
                cs->u.call.is_dynamic_pgm = 1u;
                fe_skip_ws(&cp);
                if (*cp == '(') {
                    char abuf[512];
                    if (fe_read_paren(&cp, abuf, sizeof(abuf)) == 0) {
                        IbmiIrExpr *args[32];
                        size_t na = 0u;
                        const char *ap = abuf;
                        while (*ap != '\0' && na < 32u) {
                            char part[256];
                            size_t pl = 0u;
                            int pdepth = 0, inq = 0;
                            while (*ap != '\0') {
                                if (*ap == '\'') inq = !inq;
                                else if (!inq && *ap == '(') pdepth++;
                                else if (!inq && *ap == ')' && pdepth > 0) pdepth--;
                                else if (!inq && pdepth == 0 && (*ap == ':' || *ap == ',')) {
                                    ap++;
                                    break;
                                }
                                if (pl + 1u < sizeof(part)) part[pl++] = *ap;
                                ap++;
                            }
                            part[pl] = '\0';
                            fe_trim_inplace(part);
                            if (part[0] != '\0') {
                                args[na] = fe_parse_full_expr(fp, part, st->file, st->line);
                                if (args[na] == NULL) return -1;
                                na++;
                            }
                        }
                        if (na > 0u) {
                            cs->u.call.args = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, na * sizeof(IbmiIrExpr *));
                            if (cs->u.call.args == NULL) return -1;
                            memcpy(cs->u.call.args, args, na * sizeof(IbmiIrExpr *));
                            cs->u.call.n_args = na;
                        }
                    }
                }
                (void)ibmi_ir_stmt_list_push(fp->m, cur_list, cs);
                (*idx)++;
                continue;
            }
        }

        /* XML-INTO <target> %xml(src [: opts]) */
        if (fe_eq_ci(kw, "XML-INTO")) {
            char tname[IBMI_IR_MAX_NAME];
            if (!fp->m->allow_unsupported) {
                return ibmi_ir_add_diag(fp->m, "RNF7499", 30, st->line, st->file,
                                        "XML-INTO is not implemented "
                                        "(use --allow-unsupported for legacy CLEAR stub)");
            }
            (void)ibmi_ir_add_diag(fp->m, "RNF7499", 10, st->line, st->file,
                                   "XML-INTO lowered to CLEAR under --allow-unsupported");
            if (fe_read_ident(&p, tname, sizeof(tname)) == 0) {
                IbmiIrStmt *cs = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*cs));
                if (cs != NULL) {
                    cs->kind = IBMI_IR_STMT_CLEAR;
                    cs->line = st->line;
                    cs->file = st->file;
                    fe_copy_upper(cs->u.clear_reset.target, sizeof(cs->u.clear_reset.target), tname);
                    cs->u.clear_reset.target_expr = fe_parse_full_expr(fp, tname, st->file, st->line);
                    if (cs->u.clear_reset.target_expr != NULL) {
                        (void)ibmi_ir_stmt_list_push(fp->m, cur_list, cs);
                    }
                }
            }
            (*idx)++;
            continue;
        }

        /* Declarations */
        if (fe_eq_ci(kw, "CTL-OPT")) {
            fe_parse_ctl_opt(fp, p);
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "DCL-F")) {
            if (fe_parse_dcl_f(fp, p, st->file, st->line) != 0) return -1;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "DCL-S")) {
            if (fe_parse_dcl_s(fp, p, st->file, st->line) != 0) return -1;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "DCL-C")) {
            if (fe_parse_dcl_c(fp, p, st->file, st->line) != 0) return -1;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "DCL-DS")) {
            if (fe_parse_dcl_ds(fp, vec, idx, p, st->file, st->line) != 0) return -1;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "DCL-PR")) {
            if (fe_parse_dcl_pr(fp, vec, idx, p, st->file, st->line) != 0) return -1;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "DCL-PI")) {
            if (fe_parse_dcl_pi(fp, vec, idx, p, st->file, st->line) != 0) return -1;
            (*idx)++;
            continue;
        }

        /* Procedures */
        if (fe_eq_ci(kw, "DCL-PROC")) {
            char pname[IBMI_IR_MAX_NAME];
            char opt[32];
            IbmiIrProc *pr = NULL;
            size_t pi;
            if (in_proc) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file,
                                        "Nested DCL-PROC not allowed");
            }
            if (fe_read_ident(&p, pname, sizeof(pname)) != 0) {
                return ibmi_ir_add_diag(fp->m, "RNF3308", 30, st->line, st->file,
                                        "Expected procedure name after DCL-PROC");
            }
            /* Find pre-registered proc or add new */
            for (pi = 0u; pi < fp->m->n_procs; pi++) {
                if (!fp->m->procs[pi].is_main && fe_eq_ci(fp->m->procs[pi].name, pname)) {
                    pr = &fp->m->procs[pi];
                    break;
                }
            }
            if (pr == NULL) {
                if (fp->m->n_procs >= IBMI_IR_MAX_PROCS) {
                    return ibmi_ir_add_diag(fp->m, "RNF0099", 30, st->line, st->file,
                                            "Too many procedures");
                }
                pr = &fp->m->procs[fp->m->n_procs++];
                memset(pr, 0, sizeof(*pr));
                fe_copy_upper(pr->name, sizeof(pr->name), pname);
            }
            pr->line = st->line;
            while (fe_read_word(&p, opt, sizeof(opt)) == 0) {
                if (fe_eq_ci(opt, "EXPORT")) pr->is_export = 1u;
            }
            (*idx)++;
            {
                IbmiIrProc *saved = fp->cur_proc;
                fp->cur_proc = pr;
                if (fe_parse_body(fp, vec, idx, &pr->body, 1) != 0) {
                    fp->cur_proc = saved;
                    return -1;
                }
                fp->cur_proc = saved;
            }
            continue;
        }
        if (fe_eq_ci(kw, "END-PROC")) {
            if (!in_proc) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file,
                                        "END-PROC without matching DCL-PROC");
            }
            if (bdepth > 0u) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, bstack[bdepth - 1u].line, st->file,
                                        "Unclosed control block inside procedure");
            }
            (*idx)++;
            return 0;
        }

        /* Embedded SQL */
        if (fe_eq_ci(kw, "EXEC")) {
            IbmiIrStmt *sqls = fe_parse_exec_sql(fp, p, st->file, st->line);
            if (sqls == NULL) return -1;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, sqls);
            (*idx)++;
            continue;
        }

        /* Control flow: IF / ELSEIF / ELSE / ENDIF */
        if (fe_eq_ci(kw, "IF")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL || bdepth >= 64u) return -1;
            s->kind = IBMI_IR_STMT_IF; s->line = st->line; s->file = st->file;
            s->u.if_s.cond = fe_parse_full_expr(fp, p, st->file, st->line);
            if (s->u.if_s.cond == NULL) return -1;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            bstack[bdepth].kind = FE_BLK_IF; bstack[bdepth].stmt = s;
            bstack[bdepth].cur_list = cur_list; bstack[bdepth].line = st->line;
            bdepth++;
            cur_list = &s->u.if_s.then_body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ELSEIF")) {
            IbmiIrStmt *ifs;
            IbmiIrBranch *nb;
            size_t n;
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_IF) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ELSEIF without matching IF");
            }
            ifs = bstack[bdepth - 1u].stmt;
            n = ifs->u.if_s.n_elseifs;
            nb = (IbmiIrBranch *)ibmi_ir_alloc(fp->m, (n + 1u) * sizeof(*nb));
            if (nb == NULL) return -1;
            if (n > 0u) memcpy(nb, ifs->u.if_s.elseifs, n * sizeof(*nb));
            nb[n].cond = fe_parse_full_expr(fp, p, st->file, st->line);
            if (nb[n].cond == NULL) return -1;
            nb[n].line = st->line;
            ifs->u.if_s.elseifs = nb;
            ifs->u.if_s.n_elseifs = n + 1u;
            cur_list = &ifs->u.if_s.elseifs[n].body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ELSE")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_IF) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ELSE without matching IF");
            }
            cur_list = &bstack[bdepth - 1u].stmt->u.if_s.else_body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ENDIF")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_IF) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDIF without matching IF");
            }
            bdepth--;
            cur_list = bstack[bdepth].cur_list;
            (*idx)++;
            continue;
        }

        /* SELECT / WHEN / OTHER / ENDSL */
        if (fe_eq_ci(kw, "SELECT")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL || bdepth >= 64u) return -1;
            s->kind = IBMI_IR_STMT_SELECT; s->line = st->line; s->file = st->file;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            bstack[bdepth].kind = FE_BLK_SELECT; bstack[bdepth].stmt = s;
            bstack[bdepth].cur_list = cur_list; bstack[bdepth].line = st->line;
            bdepth++;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "WHEN")) {
            IbmiIrStmt *ss;
            IbmiIrBranch *nb;
            size_t n;
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_SELECT) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "WHEN without matching SELECT");
            }
            ss = bstack[bdepth - 1u].stmt;
            n = ss->u.select_s.n_whens;
            nb = (IbmiIrBranch *)ibmi_ir_alloc(fp->m, (n + 1u) * sizeof(*nb));
            if (nb == NULL) return -1;
            if (n > 0u) memcpy(nb, ss->u.select_s.whens, n * sizeof(*nb));
            nb[n].cond = fe_parse_full_expr(fp, p, st->file, st->line);
            if (nb[n].cond == NULL) return -1;
            nb[n].line = st->line;
            ss->u.select_s.whens = nb;
            ss->u.select_s.n_whens = n + 1u;
            cur_list = &ss->u.select_s.whens[n].body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "OTHER")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_SELECT) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "OTHER without matching SELECT");
            }
            cur_list = &bstack[bdepth - 1u].stmt->u.select_s.other_body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ENDSL")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_SELECT) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDSL without matching SELECT");
            }
            bdepth--;
            cur_list = bstack[bdepth].cur_list;
            (*idx)++;
            continue;
        }

        /* DOW / DOU / ENDDO — ignore when followed by assignment op (variable named 'dow'/'dou') */
        if (fe_eq_ci(kw, "DOW") || fe_eq_ci(kw, "DOU")) {
            const char *dpk = p;
            fe_skip_ws(&dpk);
            if (*dpk != '=' && !(*dpk != '\0' && dpk[1] == '=' && strchr("+-*/", *dpk) != NULL)) {
                IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                if (s == NULL || bdepth >= 64u) return -1;
                s->kind = fe_eq_ci(kw, "DOW") ? IBMI_IR_STMT_DOW : IBMI_IR_STMT_DOU;
                s->line = st->line; s->file = st->file;
                s->u.loop_s.cond = fe_parse_full_expr(fp, p, st->file, st->line);
                if (s->u.loop_s.cond == NULL) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
                bstack[bdepth].kind = fe_eq_ci(kw, "DOW") ? FE_BLK_DOW : FE_BLK_DOU;
                bstack[bdepth].stmt = s; bstack[bdepth].cur_list = cur_list;
                bstack[bdepth].line = st->line;
                bdepth++;
                cur_list = &s->u.loop_s.body;
                (*idx)++;
                continue;
            }
        }
        if (fe_eq_ci(kw, "ENDDO")) {
            if (bdepth == 0u || (bstack[bdepth - 1u].kind != FE_BLK_DOW
                    && bstack[bdepth - 1u].kind != FE_BLK_DOU
                    && bstack[bdepth - 1u].kind != FE_BLK_FOR)) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDDO without matching DO/DOW/DOU");
            }
            bdepth--;
            cur_list = bstack[bdepth].cur_list;
            (*idx)++;
            continue;
        }

        /* FOR var = start [BY step] TO|DOWNTO end ... ENDFOR */
        if (fe_eq_ci(kw, "FOR")) {
            char vname[IBMI_IR_MAX_NAME];
            const char *eq_pos, *to_pos = NULL, *by_pos = NULL, *scan;
            int is_downto = 0, paren = 0;
            char start_s[256], step_s[256], end_s[256];
            IbmiIrStmt *s;
            if (bdepth >= 64u || fe_read_ident(&p, vname, sizeof(vname)) != 0) {
                return ibmi_ir_add_diag(fp->m, "RNF7030", 30, st->line, st->file,
                                        "FOR requires loop variable");
            }
            fe_skip_ws(&p);
            if (*p != '=') {
                return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                        "Expected '=' in FOR statement");
            }
            eq_pos = p + 1;
            scan = eq_pos;
            while (*scan != '\0') {
                if (*scan == '(') paren++;
                else if (*scan == ')') paren--;
                else if (paren == 0 && (scan == eq_pos || !fe_is_id_char(scan[-1]))) {
                    if (fe_starts_ci(scan, "DOWNTO") && !fe_is_id_char(scan[6])) {
                        to_pos = scan; is_downto = 1; break;
                    }
                    if (fe_starts_ci(scan, "TO") && !fe_is_id_char(scan[2])) {
                        to_pos = scan; is_downto = 0; break;
                    }
                    if (by_pos == NULL && fe_starts_ci(scan, "BY") && !fe_is_id_char(scan[2])) {
                        by_pos = scan;
                    }
                }
                scan++;
            }
            if (to_pos == NULL) {
                return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                        "FOR statement requires TO or DOWNTO");
            }
            {
                const char *s_end = by_pos != NULL ? by_pos : to_pos;
                size_t slen = (size_t)(s_end - eq_pos);
                if (slen >= sizeof(start_s)) slen = sizeof(start_s) - 1u;
                memcpy(start_s, eq_pos, slen); start_s[slen] = '\0'; fe_trim_inplace(start_s);
                if (by_pos != NULL) {
                    size_t blen = (size_t)(to_pos - (by_pos + 2));
                    if (blen >= sizeof(step_s)) blen = sizeof(step_s) - 1u;
                    memcpy(step_s, by_pos + 2, blen); step_s[blen] = '\0'; fe_trim_inplace(step_s);
                    fe_copy_str(end_s, sizeof(end_s), to_pos + (is_downto ? 6 : 2));
                    fe_trim_inplace(end_s);
                } else {
                    /* Also support FOR var = start TO/DOWNTO end BY step */
                    const char *after_to = to_pos + (is_downto ? 6 : 2);
                    const char *ascan = after_to;
                    const char *post_by = NULL;
                    int aparen = 0;
                    while (*ascan != '\0') {
                        if (*ascan == '(') aparen++;
                        else if (*ascan == ')') aparen--;
                        else if (aparen == 0 && (ascan == after_to || !fe_is_id_char(ascan[-1]))
                                && fe_starts_ci(ascan, "BY") && !fe_is_id_char(ascan[2])) {
                            post_by = ascan;
                            break;
                        }
                        ascan++;
                    }
                    if (post_by != NULL) {
                        size_t elen = (size_t)(post_by - after_to);
                        if (elen >= sizeof(end_s)) elen = sizeof(end_s) - 1u;
                        memcpy(end_s, after_to, elen); end_s[elen] = '\0'; fe_trim_inplace(end_s);
                        fe_copy_str(step_s, sizeof(step_s), post_by + 2);
                        fe_trim_inplace(step_s);
                    } else {
                        step_s[0] = '\0';
                        fe_copy_str(end_s, sizeof(end_s), after_to);
                        fe_trim_inplace(end_s);
                    }
                }
            }
            s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL) return -1;
            s->kind = IBMI_IR_STMT_FOR; s->line = st->line; s->file = st->file;
            s->u.for_s.var = fe_parse_full_expr(fp, vname, st->file, st->line);
            s->u.for_s.start = fe_parse_full_expr(fp, start_s, st->file, st->line);
            s->u.for_s.step = step_s[0] ? fe_parse_full_expr(fp, step_s, st->file, st->line) : NULL;
            s->u.for_s.end = fe_parse_full_expr(fp, end_s, st->file, st->line);
            s->u.for_s.is_downto = (uint8_t)is_downto;
            if (s->u.for_s.var == NULL || s->u.for_s.start == NULL || s->u.for_s.end == NULL
                    || (step_s[0] && s->u.for_s.step == NULL)) {
                return -1;
            }
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            bstack[bdepth].kind = FE_BLK_FOR; bstack[bdepth].stmt = s;
            bstack[bdepth].cur_list = cur_list; bstack[bdepth].line = st->line;
            bdepth++;
            cur_list = &s->u.for_s.body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ENDFOR")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_FOR) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDFOR without matching FOR");
            }
            bdepth--;
            cur_list = bstack[bdepth].cur_list;
            (*idx)++;
            continue;
        }

        /* MONITOR / ON-ERROR / ENDMON */
        if (fe_eq_ci(kw, "MONITOR")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL || bdepth >= 64u) return -1;
            s->kind = IBMI_IR_STMT_MONITOR; s->line = st->line; s->file = st->file;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            bstack[bdepth].kind = FE_BLK_MONITOR; bstack[bdepth].stmt = s;
            bstack[bdepth].cur_list = cur_list; bstack[bdepth].line = st->line;
            bdepth++;
            cur_list = &s->u.monitor.try_body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ON-ERROR")) {
            IbmiIrStmt *ms;
            IbmiIrOnError *nh;
            size_t n;
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_MONITOR) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ON-ERROR without MONITOR");
            }
            ms = bstack[bdepth - 1u].stmt;
            n = ms->u.monitor.n_handlers;
            nh = (IbmiIrOnError *)ibmi_ir_alloc(fp->m, (n + 1u) * sizeof(*nh));
            if (nh == NULL) return -1;
            if (n > 0u) memcpy(nh, ms->u.monitor.handlers, n * sizeof(*nh));
            nh[n].line = st->line;
            while (*p != '\0') {
                char code[32];
                fe_skip_ws(&p);
                if (*p == ':') { p++; continue; }
                if (fe_read_word(&p, code, sizeof(code)) != 0) break;
                if (fe_eq_ci(code, "*ALL") || fe_eq_ci(code, "*PROGRAM") || fe_eq_ci(code, "*FILE")) {
                    nh[n].n_codes = 0u;
                    break;
                }
                if (isdigit((unsigned char)code[0]) && nh[n].n_codes < 8u) {
                    nh[n].codes[nh[n].n_codes++] = atoi(code);
                }
            }
            ms->u.monitor.handlers = nh;
            ms->u.monitor.n_handlers = n + 1u;
            cur_list = &ms->u.monitor.handlers[n].body;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ENDMON")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind != FE_BLK_MONITOR) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDMON without MONITOR");
            }
            bdepth--;
            cur_list = bstack[bdepth].cur_list;
            (*idx)++;
            continue;
        }

        /* BEGSR / ENDSR / EXSR */
        if (fe_eq_ci(kw, "BEGSR")) {
            char srname[IBMI_IR_MAX_NAME];
            IbmiIrSubr *sr;
            if (in_subr) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "Nested BEGSR not allowed");
            }
            if (fe_read_word(&p, srname, sizeof(srname)) != 0) {
                return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file, "Expected subroutine name after BEGSR");
            }
            sr = fe_add_subr(fp, fp->cur_proc, srname, st->line);
            if (sr == NULL) return -1;
            pre_subr_list = cur_list;
            cur_list = &sr->body;
            in_subr = 1;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "ENDSR")) {
            if (!in_subr) {
                return ibmi_ir_add_diag(fp->m, "RNF5177", 30, st->line, st->file, "ENDSR without BEGSR");
            }
            in_subr = 0;
            cur_list = pre_subr_list;
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "EXSR")) {
            char srname[IBMI_IR_MAX_NAME];
            IbmiIrStmt *s;
            if (fe_read_word(&p, srname, sizeof(srname)) != 0) {
                return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file, "Expected subroutine name after EXSR");
            }
            s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL) return -1;
            s->kind = IBMI_IR_STMT_EXSR; s->line = st->line; s->file = st->file;
            fe_copy_upper(s->u.exsr.subr_name, sizeof(s->u.exsr.subr_name), srname);
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            (*idx)++;
            continue;
        }

        /* LEAVE / ITER / RETURN */
        if (fe_eq_ci(kw, "LEAVE") || fe_eq_ci(kw, "ITER") || fe_eq_ci(kw, "LEAVESR")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL) return -1;
            s->kind = fe_eq_ci(kw, "LEAVE") ? IBMI_IR_STMT_LEAVE
                    : (fe_eq_ci(kw, "ITER") ? IBMI_IR_STMT_ITER : IBMI_IR_STMT_LEAVESR);
            s->line = st->line; s->file = st->file;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            (*idx)++;
            continue;
        }
        if (fe_eq_ci(kw, "RETURN")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL) return -1;
            s->kind = IBMI_IR_STMT_RETURN; s->line = st->line; s->file = st->file;
            fe_skip_ws(&p);
            if (*p != '\0') {
                s->u.ret.expr = fe_parse_full_expr(fp, p, st->file, st->line);
                if (s->u.ret.expr == NULL) return -1;
            }
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            (*idx)++;
            continue;
        }

        /* SND-MSG [*DIAG|*ESCAPE|*INFO|*COMP|*STATUS|*NOTIFY] expr [%TARGET(...)] */
        if (fe_eq_ci(kw, "SND-MSG")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            FeExprCtx ec;
            if (s == NULL) return -1;
            s->kind = IBMI_IR_STMT_SND_MSG; s->line = st->line; s->file = st->file;
            fe_copy_str(s->u.snd_msg.msg_type, sizeof(s->u.snd_msg.msg_type), "*INFO");
            fe_skip_ws(&p);
            if (*p == '*') {
                const char *saved = p;
                char mt[16];
                if (fe_read_word(&p, mt, sizeof(mt)) == 0
                        && (fe_eq_ci(mt, "*INFO") || fe_eq_ci(mt, "*ESCAPE")
                            || fe_eq_ci(mt, "*DIAG") || fe_eq_ci(mt, "*COMP")
                            || fe_eq_ci(mt, "*STATUS") || fe_eq_ci(mt, "*NOTIFY"))) {
                    fe_copy_upper(s->u.snd_msg.msg_type, sizeof(s->u.snd_msg.msg_type), mt);
                } else {
                    p = saved;
                }
            }
            fe_skip_ws(&p);
            ec.fp = fp; ec.p = p; ec.file = st->file; ec.line = st->line;
            s->u.snd_msg.expr = fe_parse_expr_or(&ec);
            if (s->u.snd_msg.expr == NULL) return -1;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            (*idx)++;
            continue;
        }

        /* DSPLY expr [msgq] [reply_var] */
        if (fe_eq_ci(kw, "DSPLY")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            FeExprCtx ec;
            if (s == NULL) return -1;
            s->kind = IBMI_IR_STMT_DSPLY; s->line = st->line; s->file = st->file;
            ec.fp = fp; ec.p = p; ec.file = st->file; ec.line = st->line;
            s->u.dsply.expr = fe_parse_expr_or(&ec);
            if (s->u.dsply.expr == NULL) return -1;
            fe_skip_ws(&ec.p);
            if (*ec.p != '\0') {
                /* Optional 2nd arg: msgq (e.g. ' ' or '*EXT') */
                if (fe_parse_expr_or(&ec) == NULL) return -1;
                fe_skip_ws(&ec.p);
                if (*ec.p != '\0') {
                    /* Optional 3rd arg: reply variable */
                    s->u.dsply.reply_var = fe_parse_expr_or(&ec);
                    if (s->u.dsply.reply_var == NULL) return -1;
                }
            }
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            (*idx)++;
            continue;
        }

        /* DUMP[(A)] -> diagnostic dump no-op */
        if (fe_eq_ci(kw, "DUMP")) {
            (*idx)++;
            continue;
        }

        /* CLEAR / RESET */
        if (fe_eq_ci(kw, "CLEAR") || fe_eq_ci(kw, "RESET")) {
            char tname[IBMI_IR_MAX_NAME];
            const char *expr_start;
            IbmiIrStmt *s;
            fe_skip_ws(&p);
            /* Optional *ALL / *NOKEY modifier: CLEAR *ALL recfmt; */
            if (*p == '*') {
                char mod[32];
                const char *mp = p + 1;
                size_t ml = 0u;
                while (fe_is_id_char(*mp) && ml + 1u < sizeof(mod)) mod[ml++] = *mp++;
                mod[ml] = '\0';
                if (fe_eq_ci(mod, "ALL") || fe_eq_ci(mod, "NOKEY")) {
                    p = mp;
                    fe_skip_ws(&p);
                }
            }
            expr_start = p;
            if (fe_read_ident(&p, tname, sizeof(tname)) != 0) {
                return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                        "Expected target name after %s", kw);
            }
            s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL) return -1;
            s->kind = fe_eq_ci(kw, "CLEAR") ? IBMI_IR_STMT_CLEAR : IBMI_IR_STMT_RESET;
            s->line = st->line; s->file = st->file;
            fe_copy_upper(s->u.clear_reset.target, sizeof(s->u.clear_reset.target), tname);
            fe_skip_ws(&p);
            if (*p == '.' || *p == '(') {
                s->u.clear_reset.target_expr = fe_parse_full_expr(fp, expr_start, st->file, st->line);
                if (s->u.clear_reset.target_expr == NULL) return -1;
            }
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            (*idx)++;
            continue;
        }

        /* TEST[(D|T|Z|E)] [*fmt] var -> evaluate date/time/timestamp validity into %error */
        if (fe_eq_ci(kw, "TEST")) {
            char tok[64];
            char tkind = 'D';
            const char *ep = save_p;
            IbmiIrStmt *ts;
            IbmiIrExpr *texpr;
            fe_skip_ws(&ep);
            while (*ep != '\0' && *ep != '(' && !isspace((unsigned char)*ep)) ep++;
            if (*ep == '(') {
                ep++;
                while (*ep != '\0' && *ep != ')') {
                    char uc = (char)toupper((unsigned char)*ep);
                    if (uc == 'D' || uc == 'T' || uc == 'Z') tkind = uc;
                    ep++;
                }
            }
            tok[0] = '\0';
            fe_skip_ws(&p);
            if (*p == '*') {
                (void)fe_read_word(&p, tok, sizeof(tok));
                fe_skip_ws(&p);
            }
            texpr = fe_parse_full_expr(fp, p, st->file, st->line);
            if (texpr == NULL) return -1;
            ts = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*ts));
            if (ts == NULL) return -1;
            ts->kind = IBMI_IR_STMT_TEST;
            ts->line = st->line;
            ts->file = st->file;
            ts->u.test_op.test_kind = tkind;
            {
                const char *def_fmt = (tkind == 'T') ? "*HMS"
                    : (tkind == 'D' && fp->m->ctl_opt.datfmt[0] != '\0'
                       ? fp->m->ctl_opt.datfmt : "*ISO");
                fe_copy_upper(ts->u.test_op.fmt, sizeof(ts->u.test_op.fmt),
                              tok[0] != '\0' ? tok : def_fmt);
            }
            ts->u.test_op.expr = texpr;
            ts->u.test_op.err_ext = err_e;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, ts);
            (*idx)++;
            continue;
        }

        /* Commitment Control: COMMIT[(E)] / ROLBK[(E)] */
        if (fe_eq_ci(kw, "COMMIT") || fe_eq_ci(kw, "ROLBK")) {
            IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
            if (s == NULL) return -1;
            s->kind = fe_eq_ci(kw, "COMMIT") ? IBMI_IR_STMT_COMMIT : IBMI_IR_STMT_ROLBK;
            s->line = st->line;
            s->file = st->file;
            s->u.cmt.err_ext = err_e;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
            (*idx)++;
            continue;
        }

        /* IN / OUT (*DTAARA) — ignore when followed by '=', '(', or compound op (variable named 'in'/'out') */
        if (fe_eq_ci(kw, "IN") || fe_eq_ci(kw, "OUT")) {
            const char *pk = p;
            fe_skip_ws(&pk);
            if (*pk != '=' && *pk != '(' && !(pk[0] != '\0' && pk[1] == '=' && strchr("+-*/", pk[0]) != NULL)) {
                char tok[IBMI_IR_MAX_NAME];
                IbmiIrStmt *s = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*s));
                if (s == NULL) return -1;
                s->kind = IBMI_IR_STMT_DTAARA; s->line = st->line; s->file = st->file;
                s->u.dtaara.is_out = fe_eq_ci(kw, "OUT") ? 1 : 0;
                if (fe_read_word(&p, tok, sizeof(tok)) != 0) {
                    return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                            "Expected data area variable after %s", kw);
                }
                if (fe_eq_ci(tok, "*LOCK")) {
                    s->u.dtaara.lock_flag = 1;
                    if (fe_read_word(&p, tok, sizeof(tok)) != 0) {
                        return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                                "Expected data area variable after *LOCK");
                    }
                }
                fe_copy_upper(s->u.dtaara.var_name, sizeof(s->u.dtaara.var_name), tok);
                (void)ibmi_ir_stmt_list_push(fp->m, cur_list, s);
                (*idx)++;
                continue;
            }
        }

        /* File & Workstation I/O opcodes */
        {
            const FeFileIoDesc *iod = fe_lookup_io_op(kw);
            if (iod != NULL) {
                IbmiIrStmt *ios = fe_parse_file_io_stmt(fp, iod, p, err_e, nolock_n,
                                                        st->file, st->line);
                if (ios == NULL) return -1;
                (void)ibmi_ir_stmt_list_push(fp->m, cur_list, ios);
                (*idx)++;
                continue;
            }
        }

        /* CALLP or direct procedure call: `callp proc(a: b)` or `proc(a: b)` */
        {
            const char *cp = fe_eq_ci(kw, "CALLP") ? p : save_p;
            char cname[IBMI_IR_MAX_NAME];
            const char *after_name = cp;
            if (fe_read_ident(&after_name, cname, sizeof(cname)) == 0) {
                fe_skip_ws(&after_name);
                if (*after_name == '(' && (fe_eq_ci(kw, "CALLP")
                        || ibmi_ir_find_proto(fp->m, cname) != NULL
                        || ibmi_ir_find_proc(fp->m, cname) != NULL)) {
                    IbmiIrExpr *args[16];
                    size_t na = 0u;
                    IbmiIrStmt *cs;
                    FeExprCtx ec;
                    after_name++; /* skip '(' */
                    ec.fp = fp; ec.p = after_name; ec.file = st->file; ec.line = st->line;
                    fe_skip_ws(&ec.p);
                    if (*ec.p != ')') {
                        for (;;) {
                            if (na >= 16u) {
                                return ibmi_ir_add_diag(fp->m, "RNF7535", 30, st->line, st->file,
                                                        "Too many arguments to %s", cname);
                            }
                            args[na] = fe_parse_expr_or(&ec);
                            if (args[na] == NULL) return -1;
                            na++;
                            fe_skip_ws(&ec.p);
                            if (*ec.p == ':') { ec.p++; continue; }
                            break;
                        }
                    }
                    if (*ec.p != ')') {
                        return ibmi_ir_add_diag(fp->m, "RNF7421", 30, st->line, st->file,
                                                "Expected ')' in call to %s", cname);
                    }
                    cs = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*cs));
                    if (cs == NULL) return -1;
                    cs->kind = IBMI_IR_STMT_CALL; cs->line = st->line; cs->file = st->file;
                    fe_copy_upper(cs->u.call.callee, sizeof(cs->u.call.callee), cname);
                    cs->u.call.err_ext = err_e;
                    if (na > 0u) {
                        cs->u.call.args = (IbmiIrExpr **)ibmi_ir_alloc(fp->m, na * sizeof(IbmiIrExpr *));
                        if (cs->u.call.args == NULL) return -1;
                        memcpy(cs->u.call.args, args, na * sizeof(IbmiIrExpr *));
                        cs->u.call.n_args = na;
                    }
                    (void)ibmi_ir_stmt_list_push(fp->m, cur_list, cs);
                    (*idx)++;
                    continue;
                }
            }
        }

        /* Assignment: [EVAL[(h|e)] | EVALR] lhs (= | += | -= | *= | /=) rhs */
        {
            const char *ap = (fe_eq_ci(kw, "EVAL") || fe_eq_ci(kw, "EVALR")) ? p : save_p;
            uint8_t is_evalr = fe_eq_ci(kw, "EVALR") ? 1u : 0u;
            FeExprCtx ec;
            IbmiIrExpr *lhs, *rhs;
            IbmiIrAssignOp aop = IBMI_IR_ASSIGN_EQ;
            IbmiIrStmt *as;

            ec.fp = fp; ec.p = ap; ec.file = st->file; ec.line = st->line;
            lhs = fe_parse_primary(&ec);
            if (lhs == NULL) return -1;
            fe_skip_ws(&ec.p);
            if (ec.p[0] == '+' && ec.p[1] == '=') { aop = IBMI_IR_ASSIGN_ADD; ec.p += 2; }
            else if (ec.p[0] == '-' && ec.p[1] == '=') { aop = IBMI_IR_ASSIGN_SUB; ec.p += 2; }
            else if (ec.p[0] == '*' && ec.p[1] == '=') { aop = IBMI_IR_ASSIGN_MUL; ec.p += 2; }
            else if (ec.p[0] == '/' && ec.p[1] == '=') { aop = IBMI_IR_ASSIGN_DIV; ec.p += 2; }
            else if (ec.p[0] == '=') { aop = IBMI_IR_ASSIGN_EQ; ec.p += 1; }
            else {
                return ibmi_ir_add_diag(fp->m, "RNF5001", 30, st->line, st->file,
                                        "Unsupported RPGLE statement or syntax '%s'", st->text);
            }

            /* Check CONST violation */
            if (lhs->kind == IBMI_IR_EXPR_VAR && lhs->u.var.field[0] == '\0') {
                const IbmiIrVar *lv = ibmi_ir_find_var(fp->m, fp->cur_proc, lhs->u.var.name);
                if (lv != NULL && lv->is_const) {
                    return ibmi_ir_add_diag(fp->m, "RNF5346", 30, st->line, st->file,
                                            "Cannot modify CONST variable %s", lhs->u.var.name);
                }
            }

            rhs = fe_parse_full_expr(fp, ec.p, st->file, st->line);
            if (rhs == NULL) return -1;

            as = (IbmiIrStmt *)ibmi_ir_alloc(fp->m, sizeof(*as));
            if (as == NULL) return -1;
            as->kind = IBMI_IR_STMT_ASSIGN; as->line = st->line; as->file = st->file;
            as->u.assign.lhs = lhs;
            as->u.assign.op = aop;
            as->u.assign.rhs = rhs;
            as->u.assign.half_adjust = half_h;
            as->u.assign.right_adjust = is_evalr;
            as->u.assign.err_ext = err_e;
            (void)ibmi_ir_stmt_list_push(fp->m, cur_list, as);
            (*idx)++;
            continue;
        }
    }

    if (in_proc) {
        return ibmi_ir_add_diag(fp->m, "RNF5177", 30,
                                fp->cur_proc != NULL ? fp->cur_proc->line : 1u,
                                fp->m->source_file, "DCL-PROC missing matching END-PROC");
    }
    if (in_subr) {
        return ibmi_ir_add_diag(fp->m, "RNF5177", 30, 1u, fp->m->source_file,
                                "BEGSR missing matching ENDSR");
    }
    if (bdepth > 0u) {
        return ibmi_ir_add_diag(fp->m, "RNF5177", 30, bstack[bdepth - 1u].line,
                                fp->m->source_file,
                                "Unclosed RPGLE control block (missing ENDIF/ENDSL/ENDDO/ENDFOR/ENDMON)");
    }
    return 0;
}

/* Pre-scan top-level DCL-C / fixed D...C constants so forward INZ(const) works. */
static void fe_prescan_consts(FeParser *fp, const FeStmtVec *vec)
{
    size_t i;
    int in_proc_scan = 0;
    for (i = 0u; i < vec->count; i++) {
        const FeRawStmt *st = &vec->items[i];
        if (!st->is_fixed) {
            const char *p = st->text;
            char kw[32];
            if (fe_read_word(&p, kw, sizeof(kw)) != 0) continue;
            if (fe_eq_ci(kw, "DCL-PROC")) { in_proc_scan = 1; continue; }
            if (fe_eq_ci(kw, "END-PROC")) { in_proc_scan = 0; continue; }
            if (!in_proc_scan && fe_eq_ci(kw, "DCL-C")) {
                size_t saved_dc = fp->m->diag_count;
                size_t saved_ec = fp->m->error_count;
                if (fe_parse_dcl_c(fp, p, st->file, st->line) != 0) {
                    fp->m->diag_count = saved_dc;
                    fp->m->error_count = saved_ec;
                }
            }
        } else if (!in_proc_scan && toupper((unsigned char)st->text[5]) == 'D') {
            char dname[32], dtype[4], kws[256], synth[320];
            fe_parse_fixed_slice(st->text, 7u, 21u, dname, sizeof(dname));
            fe_parse_fixed_slice(st->text, 24u, 25u, dtype, sizeof(dtype));
            if (fe_eq_ci(dtype, "C") && dname[0] != '\0') {
                size_t saved_dc = fp->m->diag_count;
                size_t saved_ec = fp->m->error_count;
                fe_parse_fixed_slice(st->text, 44u, 80u, kws, sizeof(kws));
                snprintf(synth, sizeof(synth), "%s %s", dname, kws);
                if (fe_parse_dcl_c(fp, synth, st->file, st->line) != 0) {
                    fp->m->diag_count = saved_dc;
                    fp->m->error_count = saved_ec;
                }
            }
        }
    }
}

/* Pre-scan DCL-PROC and fixed P-spec headers so forward calls from main work without DCL-PR. */
static void fe_prescan_procs(FeParser *fp, const FeStmtVec *vec)
{
    size_t i;
    for (i = 0u; i < vec->count; i++) {
        const char *p = vec->items[i].text;
        char kw[32], pname[IBMI_IR_MAX_NAME];
        if (vec->items[i].is_fixed) {
            if (toupper((unsigned char)p[5]) == 'P') {
                char b_or_e[4];
                fe_parse_fixed_slice(p, 7u, 21u, pname, sizeof(pname));
                fe_parse_fixed_slice(p, 24u, 24u, b_or_e, sizeof(b_or_e));
                if (fe_eq_ci(b_or_e, "B") && pname[0] != '\0'
                        && ibmi_ir_find_proc(fp->m, pname) == NULL
                        && fp->m->n_procs < IBMI_IR_MAX_PROCS) {
                    IbmiIrProc *pr = &fp->m->procs[fp->m->n_procs++];
                    size_t j;
                    memset(pr, 0, sizeof(*pr));
                    fe_copy_upper(pr->name, sizeof(pr->name), pname);
                    pr->line = vec->items[i].line;
                    for (j = i + 1u; j < vec->count; j++) {
                        const char *np = vec->items[j].text;
                        if (vec->items[j].is_fixed && toupper((unsigned char)np[5]) == 'P') {
                            char be2[4];
                            fe_parse_fixed_slice(np, 24u, 24u, be2, sizeof(be2));
                            if (fe_eq_ci(be2, "E") || fe_eq_ci(be2, "B")) break;
                        }
                        if (vec->items[j].is_fixed && toupper((unsigned char)np[5]) == 'D') {
                            char dt[4];
                            fe_parse_fixed_slice(np, 24u, 25u, dt, sizeof(dt));
                            if (fe_eq_ci(dt, "PI")) {
                                char flen[16], itype[4], dec[8], kws[256];
                                size_t saved_dc = fp->m->diag_count;
                                size_t saved_ec = fp->m->error_count;
                                fe_parse_fixed_slice(np, 33u, 39u, flen, sizeof(flen));
                                fe_parse_fixed_slice(np, 40u, 40u, itype, sizeof(itype));
                                fe_parse_fixed_slice(np, 41u, 42u, dec, sizeof(dec));
                                fe_parse_fixed_slice(np, 44u, 80u, kws, sizeof(kws));
                                if (fe_fixed_d_make_type(fp, flen, itype, dec, kws,
                                                         vec->items[j].file, vec->items[j].line,
                                                         &pr->ret_type) != 0) {
                                    memset(&pr->ret_type, 0, sizeof(pr->ret_type));
                                }
                                fp->m->diag_count = saved_dc;
                                fp->m->error_count = saved_ec;
                                break;
                            }
                        }
                        if (!vec->items[j].is_fixed) {
                            char nkw[32], piname[IBMI_IR_MAX_NAME];
                            if (fe_read_word(&np, nkw, sizeof(nkw)) == 0) {
                                if (fe_eq_ci(nkw, "END-PROC") || fe_eq_ci(nkw, "DCL-PROC")) break;
                                if (fe_eq_ci(nkw, "DCL-PI") && fe_read_word(&np, piname, sizeof(piname)) == 0) {
                                    size_t saved_dc = fp->m->diag_count;
                                    size_t saved_ec = fp->m->error_count;
                                    if (fe_parse_type(fp, &np, vec->items[j].file,
                                                      vec->items[j].line, &pr->ret_type) != 0) {
                                        memset(&pr->ret_type, 0, sizeof(pr->ret_type));
                                    }
                                    fp->m->diag_count = saved_dc;
                                    fp->m->error_count = saved_ec;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        if (fe_read_word(&p, kw, sizeof(kw)) != 0 || !fe_eq_ci(kw, "DCL-PROC")) continue;
        if (fe_read_ident(&p, pname, sizeof(pname)) != 0) continue;
        if (ibmi_ir_find_proc(fp->m, pname) != NULL) continue;
        if (fp->m->n_procs >= IBMI_IR_MAX_PROCS) break;
        {
            IbmiIrProc *pr = &fp->m->procs[fp->m->n_procs++];
            size_t j;
            memset(pr, 0, sizeof(*pr));
            fe_copy_upper(pr->name, sizeof(pr->name), pname);
            pr->line = vec->items[i].line;
            /* Scan forward inside this DCL-PROC for its DCL-PI return type (speculative) */
            for (j = i + 1u; j < vec->count; j++) {
                const char *np = vec->items[j].text;
                if (vec->items[j].is_fixed) {
                    if (toupper((unsigned char)np[5]) == 'D') {
                        char dt[4];
                        fe_parse_fixed_slice(np, 24u, 25u, dt, sizeof(dt));
                        if (fe_eq_ci(dt, "PI")) {
                            char flen[16], itype[4], dec[8], kws[256];
                            size_t saved_dc = fp->m->diag_count;
                            size_t saved_ec = fp->m->error_count;
                            fe_parse_fixed_slice(np, 33u, 39u, flen, sizeof(flen));
                            fe_parse_fixed_slice(np, 40u, 40u, itype, sizeof(itype));
                            fe_parse_fixed_slice(np, 41u, 42u, dec, sizeof(dec));
                            fe_parse_fixed_slice(np, 44u, 80u, kws, sizeof(kws));
                            if (fe_fixed_d_make_type(fp, flen, itype, dec, kws,
                                                     vec->items[j].file, vec->items[j].line,
                                                     &pr->ret_type) != 0) {
                                memset(&pr->ret_type, 0, sizeof(pr->ret_type));
                            }
                            fp->m->diag_count = saved_dc;
                            fp->m->error_count = saved_ec;
                            break;
                        }
                    }
                    continue;
                }
                {
                    char nkw[32], piname[IBMI_IR_MAX_NAME];
                    if (fe_read_word(&np, nkw, sizeof(nkw)) == 0) {
                        if (fe_eq_ci(nkw, "END-PROC") || fe_eq_ci(nkw, "DCL-PROC")) break;
                        if (fe_eq_ci(nkw, "DCL-PI") && fe_read_word(&np, piname, sizeof(piname)) == 0) {
                            size_t saved_dc = fp->m->diag_count;
                            size_t saved_ec = fp->m->error_count;
                            if (fe_parse_type(fp, &np, vec->items[j].file,
                                              vec->items[j].line, &pr->ret_type) != 0) {
                                memset(&pr->ret_type, 0, sizeof(pr->ret_type));
                            }
                            fp->m->diag_count = saved_dc;
                            fp->m->error_count = saved_ec;
                            break;
                        }
                    }
                }
            }
        }
    }
}

/* Pre-scan fixed-format KLIST/KFLD and named PLIST/PARM so definitions in *INZSR
 * (after the mainline CALL/CHAIN/SETLL sites) resolve cleanly and fail closed on overflow. */
static int fe_prescan_fixed_lists(FeParser *fp, const FeStmtVec *vec)
{
    size_t i;
    for (i = 0u; i < vec->count; i++) {
        const FeRawStmt *st = &vec->items[i];
        char op_raw[32], op[32], f1[32];
        char *lp;
        if (!st->is_fixed || toupper((unsigned char)st->text[5]) != 'C') continue;
        fe_parse_fixed_slice(st->text, 26u, 35u, op_raw, sizeof(op_raw));
        fe_copy_str(op, sizeof(op), op_raw);
        lp = strchr(op, '(');
        if (lp != NULL) *lp = '\0';
        fe_trim_inplace(op);
        fe_parse_fixed_slice(st->text, 12u, 25u, f1, sizeof(f1));
        if (fe_eq_ci(op, "KLIST")) {
            FeKlist *kl;
            if (f1[0] == '\0') continue;
            if (fp->n_klists >= 32u) {
                return ibmi_ir_add_diag(fp->m, "RNF7499", 30, st->line, st->file,
                                        "Program exceeds maximum of 32 fixed-format KLIST definitions");
            }
            kl = &fp->klists[fp->n_klists++];
            memset(kl, 0, sizeof(*kl));
            fe_copy_upper(kl->name, sizeof(kl->name), f1);
            while (i + 1u < vec->count && vec->items[i + 1u].is_fixed
                    && toupper((unsigned char)vec->items[i + 1u].text[5]) == 'C') {
                char ncond[8], nop[32], nres[32];
                fe_parse_fixed_slice(vec->items[i + 1u].text, 7u, 11u, ncond, sizeof(ncond));
                fe_parse_fixed_slice(vec->items[i + 1u].text, 26u, 35u, nop, sizeof(nop));
                if (ncond[0] != '\0' || !fe_eq_ci(nop, "KFLD")) break;
                i++;
                fe_parse_fixed_slice(vec->items[i].text, 50u, 63u, nres, sizeof(nres));
                if (nres[0] != '\0') {
                    fe_define_inline_c_field(fp, vec->items[i].text, nres, vec->items[i].line);
                    if (kl->n_fields >= 16u) {
                        return ibmi_ir_add_diag(fp->m, "RNF7499", 30, vec->items[i].line,
                                                vec->items[i].file,
                                                "KLIST '%s' exceeds maximum of 16 KFLD entries",
                                                kl->name);
                    }
                    fe_copy_upper(kl->fields[kl->n_fields++], sizeof(kl->fields[0]), nres);
                }
            }
        } else if (fe_eq_ci(op, "PLIST")) {
            FePlist *pl;
            if (fe_eq_ci(f1, "*ENTRY") || f1[0] == '\0') continue;
            if (fp->n_plists >= 32u) {
                return ibmi_ir_add_diag(fp->m, "RNF7499", 30, st->line, st->file,
                                        "Program exceeds maximum of 32 fixed-format named PLIST definitions");
            }
            pl = &fp->plists[fp->n_plists++];
            memset(pl, 0, sizeof(*pl));
            fe_copy_upper(pl->name, sizeof(pl->name), f1);
            while (i + 1u < vec->count && vec->items[i + 1u].is_fixed
                    && toupper((unsigned char)vec->items[i + 1u].text[5]) == 'C') {
                char ncond[8], nop[32], nres[32];
                fe_parse_fixed_slice(vec->items[i + 1u].text, 7u, 11u, ncond, sizeof(ncond));
                fe_parse_fixed_slice(vec->items[i + 1u].text, 26u, 35u, nop, sizeof(nop));
                if (ncond[0] != '\0' || !fe_eq_ci(nop, "PARM")) break;
                i++;
                fe_parse_fixed_slice(vec->items[i].text, 50u, 63u, nres, sizeof(nres));
                if (nres[0] != '\0') {
                    fe_define_inline_c_field(fp, vec->items[i].text, nres, vec->items[i].line);
                    if (pl->n_params >= 16u) {
                        return ibmi_ir_add_diag(fp->m, "RNF7499", 30, vec->items[i].line,
                                                vec->items[i].file,
                                                "PLIST '%s' exceeds maximum of 16 PARM entries",
                                                pl->name);
                    }
                    fe_copy_upper(pl->params[pl->n_params++], sizeof(pl->params[0]), nres);
                }
            }
        }
    }
    return 0;
}

static int fe_refresh_expr_call_types(const IbmiIrModule *m, IbmiIrExpr *e)
{
    size_t i;
    int changed = 0;
    if (e == NULL) return 0;
    switch (e->kind) {
    case IBMI_IR_EXPR_CALL: {
        const IbmiIrProc *pr = ibmi_ir_find_proc(m, e->u.call.callee);
        if (pr != NULL && e->type.kind == IBMI_IR_TY_VOID && pr->ret_type.kind != IBMI_IR_TY_VOID) {
            e->type = pr->ret_type;
            changed = 1;
        }
        for (i = 0u; i < e->u.call.n_args; i++) {
            if (fe_refresh_expr_call_types(m, e->u.call.args[i])) changed = 1;
        }
        break;
    }
    case IBMI_IR_EXPR_UNARY:
        if (fe_refresh_expr_call_types(m, e->u.unary.operand)) {
            changed = 1;
            if (e->u.unary.op != IBMI_IR_UOP_NOT && e->u.unary.operand != NULL
                    && e->u.unary.operand->type.kind != IBMI_IR_TY_VOID) {
                e->type = e->u.unary.operand->type;
            }
        }
        break;
    case IBMI_IR_EXPR_BINARY: {
        int lc = fe_refresh_expr_call_types(m, e->u.binary.lhs);
        int rc = fe_refresh_expr_call_types(m, e->u.binary.rhs);
        if (lc || rc) {
            IbmiIrExpr *lhs = e->u.binary.lhs;
            IbmiIrExpr *rhs = e->u.binary.rhs;
            changed = 1;
            if (lhs != NULL && rhs != NULL) {
                if (e->u.binary.op == IBMI_IR_BOP_ADD || e->u.binary.op == IBMI_IR_BOP_SUB) {
                    if (lhs->type.kind == IBMI_IR_TY_DATE
                            && rhs->kind == IBMI_IR_EXPR_BIF
                            && (rhs->u.bif.kind == IBMI_IR_BIF_DAYS
                                || rhs->u.bif.kind == IBMI_IR_BIF_MONTHS
                                || rhs->u.bif.kind == IBMI_IR_BIF_YEARS)) {
                        e->type = lhs->type;
                    } else if (ibmi_ir_type_is_string(&lhs->type) || ibmi_ir_type_is_string(&rhs->type)
                            || lhs->type.kind == IBMI_IR_TY_DS || rhs->type.kind == IBMI_IR_TY_DS) {
                        memset(&e->type, 0, sizeof(e->type));
                        e->type.kind = IBMI_IR_TY_VARCHAR;
                        e->type.length = 512u;
                    } else {
                        uint32_t l_s = lhs->type.scale;
                        uint32_t r_s = rhs->type.scale;
                        uint32_t l_d = (lhs->type.digits > 0u && lhs->type.digits >= l_s) ? lhs->type.digits : (l_s + 15u);
                        uint32_t r_d = (rhs->type.digits > 0u && rhs->type.digits >= r_s) ? rhs->type.digits : (r_s + 15u);
                        uint32_t l_int = l_d - l_s;
                        uint32_t r_int = r_d - r_s;
                        uint32_t int_r = (l_int > r_int ? l_int : r_int) + 1u;
                        uint32_t ms = l_s > r_s ? l_s : r_s;
                        if (int_r + ms > 34u) {
                            uint32_t max_s = (int_r < 34u) ? (34u - int_r) : 0u;
                            uint32_t min_s = ms < 6u ? ms : 6u;
                            if (max_s < min_s) max_s = min_s;
                            ms = max_s;
                        }
                        e->type.kind = IBMI_IR_TY_PACKED;
                        e->type.scale = ms;
                        e->type.digits = (int_r + ms <= 34u) ? (int_r + ms) : 34u;
                    }
                } else if (e->u.binary.op == IBMI_IR_BOP_MUL || e->u.binary.op == IBMI_IR_BOP_DIV) {
                    uint32_t l_s = lhs->type.scale;
                    uint32_t r_s = rhs->type.scale;
                    uint32_t l_d = (lhs->type.digits > 0u && lhs->type.digits >= l_s) ? lhs->type.digits : (l_s + 15u);
                    uint32_t r_d = (rhs->type.digits > 0u && rhs->type.digits >= r_s) ? rhs->type.digits : (r_s + 15u);
                    uint32_t l_int = l_d - l_s;
                    uint32_t r_int = r_d - r_s;
                    e->type.kind = IBMI_IR_TY_PACKED;
                    if (e->u.binary.op == IBMI_IR_BOP_MUL) {
                        uint32_t int_p = l_int + r_int;
                        uint32_t raw_s = l_s + r_s;
                        if (int_p + raw_s <= 34u) {
                            e->type.digits = int_p + raw_s;
                            e->type.scale = raw_s;
                        } else {
                            uint32_t floor_s = l_s > r_s ? l_s : r_s;
                            uint32_t min_s = raw_s < 6u ? raw_s : 6u;
                            uint32_t max_s = (int_p < 34u) ? (34u - int_p) : 0u;
                            if (floor_s > 12u) floor_s = 12u;
                            if (min_s < floor_s) min_s = floor_s;
                            if (min_s > raw_s) min_s = raw_s;
                            e->type.scale = raw_s < max_s ? raw_s : max_s;
                            if (e->type.scale < min_s) e->type.scale = min_s;
                            e->type.digits = 34u;
                        }
                    } else {
                        uint32_t int_q = l_int + r_s;
                        uint32_t target_digs = 31u;
                        uint32_t dr = (int_q < target_digs) ? (target_digs - int_q) : 0u;
                        uint32_t min_dr = l_s > 6u ? (l_s < 12u ? l_s : 12u) : 6u;
                        if (dr < min_dr) dr = min_dr;
                        if (dr > 30u) dr = 30u;
                        e->type.scale = dr;
                        e->type.digits = int_q + dr;
                        if (e->type.digits > 34u) e->type.digits = 34u;
                    }
                }
            }
        }
        break;
    }
    case IBMI_IR_EXPR_BIF: {
        int ac = 0;
        for (i = 0u; i < e->u.bif.n_args; i++) {
            if (fe_refresh_expr_call_types(m, e->u.bif.args[i])) ac = 1;
        }
        if (ac && e->u.bif.n_args > 0u && e->u.bif.args[0] != NULL) {
            changed = 1;
            if (e->u.bif.kind == IBMI_IR_BIF_ABS) {
                e->type = e->u.bif.args[0]->type;
            } else if (e->u.bif.kind == IBMI_IR_BIF_MIN || e->u.bif.kind == IBMI_IR_BIF_MAX) {
                int any_str = 0;
                uint32_t max_s = 0u, max_d = 0u;
                for (i = 0u; i < e->u.bif.n_args; i++) {
                    if (e->u.bif.args[i] == NULL) continue;
                    if (ibmi_ir_type_is_string(&e->u.bif.args[i]->type)) any_str = 1;
                    if (e->u.bif.args[i]->type.scale > max_s) max_s = e->u.bif.args[i]->type.scale;
                    if (e->u.bif.args[i]->type.digits > max_d) max_d = e->u.bif.args[i]->type.digits;
                }
                if (any_str) {
                    e->type.kind = IBMI_IR_TY_VARCHAR;
                    e->type.length = 512u;
                } else {
                    e->type.kind = IBMI_IR_TY_PACKED;
                    e->type.scale = max_s;
                    e->type.digits = max_d > 0u ? max_d : (max_s + 15u);
                }
            }
        }
        break;
    }
    case IBMI_IR_EXPR_VAR:
        if (fe_refresh_expr_call_types(m, e->u.var.index)) changed = 1;
        if (fe_refresh_expr_call_types(m, e->u.var.field_index)) changed = 1;
        for (i = 0u; i < e->u.var.n_sub_fields; i++) {
            if (fe_refresh_expr_call_types(m, e->u.var.sub_indices[i])) changed = 1;
        }
        break;
    default:
        break;
    }
    return changed;
}

static void fe_refresh_stmt_list_call_types(const IbmiIrModule *m, IbmiIrStmtList *list)
{
    size_t i, j;
    if (list == NULL) return;
    for (i = 0u; i < list->count; i++) {
        IbmiIrStmt *s = list->items[i];
        if (s == NULL) continue;
        switch (s->kind) {
        case IBMI_IR_STMT_ASSIGN:
            (void)fe_refresh_expr_call_types(m, s->u.assign.lhs);
            (void)fe_refresh_expr_call_types(m, s->u.assign.rhs);
            break;
        case IBMI_IR_STMT_IF:
            (void)fe_refresh_expr_call_types(m, s->u.if_s.cond);
            fe_refresh_stmt_list_call_types(m, &s->u.if_s.then_body);
            for (j = 0u; j < s->u.if_s.n_elseifs; j++) {
                (void)fe_refresh_expr_call_types(m, s->u.if_s.elseifs[j].cond);
                fe_refresh_stmt_list_call_types(m, &s->u.if_s.elseifs[j].body);
            }
            fe_refresh_stmt_list_call_types(m, &s->u.if_s.else_body);
            break;
        case IBMI_IR_STMT_SELECT:
            for (j = 0u; j < s->u.select_s.n_whens; j++) {
                (void)fe_refresh_expr_call_types(m, s->u.select_s.whens[j].cond);
                fe_refresh_stmt_list_call_types(m, &s->u.select_s.whens[j].body);
            }
            fe_refresh_stmt_list_call_types(m, &s->u.select_s.other_body);
            break;
        case IBMI_IR_STMT_DOW:
        case IBMI_IR_STMT_DOU:
            (void)fe_refresh_expr_call_types(m, s->u.loop_s.cond);
            fe_refresh_stmt_list_call_types(m, &s->u.loop_s.body);
            break;
        case IBMI_IR_STMT_FOR:
            (void)fe_refresh_expr_call_types(m, s->u.for_s.var);
            (void)fe_refresh_expr_call_types(m, s->u.for_s.start);
            (void)fe_refresh_expr_call_types(m, s->u.for_s.end);
            (void)fe_refresh_expr_call_types(m, s->u.for_s.step);
            fe_refresh_stmt_list_call_types(m, &s->u.for_s.body);
            break;
        case IBMI_IR_STMT_MONITOR:
            fe_refresh_stmt_list_call_types(m, &s->u.monitor.try_body);
            for (j = 0u; j < s->u.monitor.n_handlers; j++) {
                fe_refresh_stmt_list_call_types(m, &s->u.monitor.handlers[j].body);
            }
            break;
        case IBMI_IR_STMT_CALL:
            (void)fe_refresh_expr_call_types(m, s->u.call.pgm_expr);
            for (j = 0u; j < s->u.call.n_args; j++) {
                (void)fe_refresh_expr_call_types(m, s->u.call.args[j]);
            }
            break;
        case IBMI_IR_STMT_RETURN:
            (void)fe_refresh_expr_call_types(m, s->u.ret.expr);
            break;
        case IBMI_IR_STMT_DSPLY:
            (void)fe_refresh_expr_call_types(m, s->u.dsply.expr);
            (void)fe_refresh_expr_call_types(m, s->u.dsply.reply_var);
            break;
        case IBMI_IR_STMT_CLEAR:
        case IBMI_IR_STMT_RESET:
            (void)fe_refresh_expr_call_types(m, s->u.clear_reset.target_expr);
            break;
        case IBMI_IR_STMT_FILE_IO:
            (void)fe_refresh_expr_call_types(m, s->u.file_io.key);
            (void)fe_refresh_expr_call_types(m, s->u.file_io.ds_target);
            break;
        case IBMI_IR_STMT_SQL:
            for (j = 0u; j < s->u.sql.n_in_params; j++) {
                (void)fe_refresh_expr_call_types(m, s->u.sql.in_params[j]);
                if (s->u.sql.in_inds) (void)fe_refresh_expr_call_types(m, s->u.sql.in_inds[j]);
            }
            for (j = 0u; j < s->u.sql.n_into_vars; j++) {
                (void)fe_refresh_expr_call_types(m, s->u.sql.into_vars[j]);
                if (s->u.sql.into_inds) (void)fe_refresh_expr_call_types(m, s->u.sql.into_inds[j]);
            }
            break;
        case IBMI_IR_STMT_SND_MSG:
            (void)fe_refresh_expr_call_types(m, s->u.snd_msg.expr);
            break;
        case IBMI_IR_STMT_TEST:
            (void)fe_refresh_expr_call_types(m, s->u.test_op.expr);
            break;
        case IBMI_IR_STMT_MOVEA:
            (void)fe_refresh_expr_call_types(m, s->u.movea.src);
            (void)fe_refresh_expr_call_types(m, s->u.movea.dst);
            break;
        default:
            break;
        }
    }
}

static int fe_check_based_expr(IbmiIrModule *m, const IbmiIrProc *proc, const IbmiIrExpr *e, int meta_only)
{
    size_t i;
    if (e == NULL) return 0;
    switch (e->kind) {
    case IBMI_IR_EXPR_VAR: {
        if (!meta_only) {
            const IbmiIrVar *v = ibmi_ir_find_var(m, proc, e->u.var.name);
            const IbmiIrDs *ds = ibmi_ir_find_ds(m, proc, e->u.var.name);
            if ((v != NULL && v->is_based) || (ds != NULL && ds->is_based)) {
                char umsg[256];
                snprintf(umsg, sizeof(umsg),
                         "Runtime access to BASED variable/DS '%s' is not implemented "
                         "(pointer-based storage aliasing is unsupported; use --allow-unsupported to bypass)",
                         e->u.var.name);
                if (fe_unsupported(m, e->line, e->file, umsg) != 0) {
                    return -1;
                }
            }
        }
        if (fe_check_based_expr(m, proc, e->u.var.index, 0) != 0) return -1;
        if (fe_check_based_expr(m, proc, e->u.var.field_index, 0) != 0) return -1;
        for (i = 0u; i < e->u.var.n_sub_fields; i++) {
            if (fe_check_based_expr(m, proc, e->u.var.sub_indices[i], 0) != 0) return -1;
        }
        return 0;
    }
    case IBMI_IR_EXPR_UNARY:
        return fe_check_based_expr(m, proc, e->u.unary.operand, 0);
    case IBMI_IR_EXPR_BINARY:
        if (fe_check_based_expr(m, proc, e->u.binary.lhs, 0) != 0) return -1;
        return fe_check_based_expr(m, proc, e->u.binary.rhs, 0);
    case IBMI_IR_EXPR_CALL:
        for (i = 0u; i < e->u.call.n_args; i++) {
            if (fe_check_based_expr(m, proc, e->u.call.args[i], 0) != 0) return -1;
        }
        return 0;
    case IBMI_IR_EXPR_BIF: {
        int is_meta_bif = (e->u.bif.kind == IBMI_IR_BIF_SIZE
                        || e->u.bif.kind == IBMI_IR_BIF_LEN
                        || e->u.bif.kind == IBMI_IR_BIF_ELEM
                        || e->u.bif.kind == IBMI_IR_BIF_ADDR);
        for (i = 0u; i < e->u.bif.n_args; i++) {
            if (fe_check_based_expr(m, proc, e->u.bif.args[i], (i == 0u && is_meta_bif) ? 1 : 0) != 0) {
                return -1;
            }
        }
        return 0;
    }
    default:
        return 0;
    }
}

static int fe_check_based_stmt_list(IbmiIrModule *m, const IbmiIrProc *proc, const IbmiIrStmtList *list)
{
    size_t i, j;
    if (list == NULL) return 0;
    for (i = 0u; i < list->count; i++) {
        const IbmiIrStmt *s = list->items[i];
        if (s == NULL) continue;
        switch (s->kind) {
        case IBMI_IR_STMT_ASSIGN:
            if (fe_check_based_expr(m, proc, s->u.assign.lhs, 0) != 0) return -1;
            if (fe_check_based_expr(m, proc, s->u.assign.rhs, 0) != 0) return -1;
            break;
        case IBMI_IR_STMT_IF:
            if (fe_check_based_expr(m, proc, s->u.if_s.cond, 0) != 0) return -1;
            if (fe_check_based_stmt_list(m, proc, &s->u.if_s.then_body) != 0) return -1;
            for (j = 0u; j < s->u.if_s.n_elseifs; j++) {
                if (fe_check_based_expr(m, proc, s->u.if_s.elseifs[j].cond, 0) != 0) return -1;
                if (fe_check_based_stmt_list(m, proc, &s->u.if_s.elseifs[j].body) != 0) return -1;
            }
            if (fe_check_based_stmt_list(m, proc, &s->u.if_s.else_body) != 0) return -1;
            break;
        case IBMI_IR_STMT_SELECT:
            for (j = 0u; j < s->u.select_s.n_whens; j++) {
                if (fe_check_based_expr(m, proc, s->u.select_s.whens[j].cond, 0) != 0) return -1;
                if (fe_check_based_stmt_list(m, proc, &s->u.select_s.whens[j].body) != 0) return -1;
            }
            if (fe_check_based_stmt_list(m, proc, &s->u.select_s.other_body) != 0) return -1;
            break;
        case IBMI_IR_STMT_DOW:
        case IBMI_IR_STMT_DOU:
            if (fe_check_based_expr(m, proc, s->u.loop_s.cond, 0) != 0) return -1;
            if (fe_check_based_stmt_list(m, proc, &s->u.loop_s.body) != 0) return -1;
            break;
        case IBMI_IR_STMT_FOR:
            if (fe_check_based_expr(m, proc, s->u.for_s.var, 0) != 0) return -1;
            if (fe_check_based_expr(m, proc, s->u.for_s.start, 0) != 0) return -1;
            if (fe_check_based_expr(m, proc, s->u.for_s.end, 0) != 0) return -1;
            if (fe_check_based_expr(m, proc, s->u.for_s.step, 0) != 0) return -1;
            if (fe_check_based_stmt_list(m, proc, &s->u.for_s.body) != 0) return -1;
            break;
        case IBMI_IR_STMT_MONITOR:
            if (fe_check_based_stmt_list(m, proc, &s->u.monitor.try_body) != 0) return -1;
            for (j = 0u; j < s->u.monitor.n_handlers; j++) {
                if (fe_check_based_stmt_list(m, proc, &s->u.monitor.handlers[j].body) != 0) return -1;
            }
            break;
        case IBMI_IR_STMT_CALL:
            if (fe_check_based_expr(m, proc, s->u.call.pgm_expr, 0) != 0) return -1;
            for (j = 0u; j < s->u.call.n_args; j++) {
                if (fe_check_based_expr(m, proc, s->u.call.args[j], 0) != 0) return -1;
            }
            break;
        case IBMI_IR_STMT_RETURN:
            if (fe_check_based_expr(m, proc, s->u.ret.expr, 0) != 0) return -1;
            break;
        case IBMI_IR_STMT_DSPLY:
            if (fe_check_based_expr(m, proc, s->u.dsply.expr, 0) != 0) return -1;
            if (fe_check_based_expr(m, proc, s->u.dsply.reply_var, 0) != 0) return -1;
            break;
        case IBMI_IR_STMT_CLEAR:
        case IBMI_IR_STMT_RESET:
            if (s->u.clear_reset.target_expr != NULL) {
                if (fe_check_based_expr(m, proc, s->u.clear_reset.target_expr, 0) != 0) return -1;
            } else if (s->u.clear_reset.target[0] != '\0') {
                const IbmiIrVar *v = ibmi_ir_find_var(m, proc, s->u.clear_reset.target);
                const IbmiIrDs *ds = ibmi_ir_find_ds(m, proc, s->u.clear_reset.target);
                if ((v != NULL && v->is_based) || (ds != NULL && ds->is_based)) {
                    char umsg[160];
                    snprintf(umsg, sizeof(umsg),
                             "Runtime CLEAR/RESET on BASED variable/DS '%s' is not implemented",
                             s->u.clear_reset.target);
                    if (fe_unsupported(m, s->line, s->file, umsg) != 0) {
                        return -1;
                    }
                }
            }
            break;
        case IBMI_IR_STMT_FILE_IO:
            if (fe_check_based_expr(m, proc, s->u.file_io.key, 0) != 0) return -1;
            if (fe_check_based_expr(m, proc, s->u.file_io.ds_target, 0) != 0) return -1;
            break;
        case IBMI_IR_STMT_SQL:
            for (j = 0u; j < s->u.sql.n_in_params; j++) {
                if (fe_check_based_expr(m, proc, s->u.sql.in_params[j], 0) != 0) return -1;
                if (s->u.sql.in_inds && fe_check_based_expr(m, proc, s->u.sql.in_inds[j], 0) != 0) return -1;
            }
            for (j = 0u; j < s->u.sql.n_into_vars; j++) {
                if (fe_check_based_expr(m, proc, s->u.sql.into_vars[j], 0) != 0) return -1;
                if (s->u.sql.into_inds && fe_check_based_expr(m, proc, s->u.sql.into_inds[j], 0) != 0) return -1;
            }
            break;
        case IBMI_IR_STMT_SND_MSG:
            if (fe_check_based_expr(m, proc, s->u.snd_msg.expr, 0) != 0) return -1;
            break;
        case IBMI_IR_STMT_TEST:
            if (fe_check_based_expr(m, proc, s->u.test_op.expr, 0) != 0) return -1;
            break;
        case IBMI_IR_STMT_DTAARA:
            if (s->u.dtaara.var_name[0] != '\0') {
                const IbmiIrVar *v = ibmi_ir_find_var(m, proc, s->u.dtaara.var_name);
                const IbmiIrDs *ds = ibmi_ir_find_ds(m, proc, s->u.dtaara.var_name);
                if ((v != NULL && v->is_based) || (ds != NULL && ds->is_based)) {
                    char umsg[160];
                    snprintf(umsg, sizeof(umsg),
                             "Runtime IN/OUT on BASED variable/DS '%s' is not implemented",
                             s->u.dtaara.var_name);
                    if (fe_unsupported(m, s->line, s->file, umsg) != 0) {
                        return -1;
                    }
                }
            }
            break;
        case IBMI_IR_STMT_MOVEA:
            if (fe_check_based_expr(m, proc, s->u.movea.src, 0) != 0) return -1;
            if (fe_check_based_expr(m, proc, s->u.movea.dst, 0) != 0) return -1;
            break;
        default:
            break;
        }
    }
    return 0;
}

static int fe_check_all_based_usage(IbmiIrModule *m)
{
    size_t i, j;
    for (i = 0u; i < m->n_procs; i++) {
        const IbmiIrProc *pr = m->procs[i].is_main ? NULL : &m->procs[i];
        if (fe_check_based_stmt_list(m, pr, &m->procs[i].body) != 0) return -1;
        for (j = 0u; j < m->procs[i].n_subrs; j++) {
            if (fe_check_based_stmt_list(m, pr, &m->procs[i].subrs[j].body) != 0) return -1;
        }
    }
    for (i = 0u; i < m->n_main_subrs; i++) {
        if (fe_check_based_stmt_list(m, NULL, &m->main_subrs[i].body) != 0) return -1;
    }
    return 0;
}

static void fe_refresh_all_call_types(IbmiIrModule *m)
{
    size_t i, j;
    for (i = 0u; i < m->n_procs; i++) {
        fe_refresh_stmt_list_call_types(m, &m->procs[i].body);
        for (j = 0u; j < m->procs[i].n_subrs; j++) {
            fe_refresh_stmt_list_call_types(m, &m->procs[i].subrs[j].body);
        }
    }
    for (i = 0u; i < m->n_main_subrs; i++) {
        fe_refresh_stmt_list_call_types(m, &m->main_subrs[i].body);
    }
}

/* Resolve deferred forward LIKE(...) declarations across module & procedures. */
static int fe_resolve_all_likes(FeParser *fp)
{
    int pass;
    size_t i, j;
    for (pass = 0; pass < 4; pass++) {
        int changed = 0;
        for (i = 0u; i < fp->m->n_globals; i++) {
            if (fe_resolve_one_like(fp, NULL, &fp->m->globals[i].type)) changed = 1;
        }
        for (i = 0u; i < fp->m->n_structs; i++) {
            IbmiIrDs *ds = &fp->m->structs[i];
            int ds_ch = 0;
            for (j = 0u; j < ds->n_fields; j++) {
                if (fe_resolve_one_like(fp, NULL, &ds->fields[j].type)) { changed = 1; ds_ch = 1; }
            }
            if (ds_ch) {
                (void)ibmi_ir_compute_ds_layout(fp->m, ds, fp->m->source_file, ds->line);
            }
        }
        for (i = 0u; i < fp->m->n_protos; i++) {
            IbmiIrProto *pr = &fp->m->protos[i];
            if (fe_resolve_one_like(fp, NULL, &pr->ret_type)) changed = 1;
            for (j = 0u; j < pr->n_params; j++) {
                if (fe_resolve_one_like(fp, NULL, &pr->params[j].type)) changed = 1;
            }
        }
        for (i = 0u; i < fp->m->n_procs; i++) {
            IbmiIrProc *proc = &fp->m->procs[i];
            if (fe_resolve_one_like(fp, proc, &proc->ret_type)) changed = 1;
            for (j = 0u; j < proc->n_vars; j++) {
                if (fe_resolve_one_like(fp, proc, &proc->vars[j].type)) changed = 1;
            }
            for (j = 0u; j < proc->n_structs; j++) {
                IbmiIrDs *ds = &proc->structs[j];
                size_t k;
                int ds_ch = 0;
                for (k = 0u; k < ds->n_fields; k++) {
                    if (fe_resolve_one_like(fp, proc, &ds->fields[k].type)) { changed = 1; ds_ch = 1; }
                }
                if (ds_ch) {
                    (void)ibmi_ir_compute_ds_layout(fp->m, ds, fp->m->source_file, ds->line);
                }
            }
        }
        if (!changed) break;
    }

    /* Fail closed on any LIKE(...) that still could not be resolved anywhere in the module */
    for (i = 0u; i < fp->m->n_globals; i++) {
        if (fp->m->globals[i].type.like_ref[0] != '\0') {
            ibmi_ir_add_diag(fp->m, "RNF3308", 30, fp->m->globals[i].line, fp->m->source_file,
                             "LIKE(%s): base variable not defined", fp->m->globals[i].type.like_ref);
        }
    }
    for (i = 0u; i < fp->m->n_structs; i++) {
        for (j = 0u; j < fp->m->structs[i].n_fields; j++) {
            if (fp->m->structs[i].fields[j].type.like_ref[0] != '\0') {
                ibmi_ir_add_diag(fp->m, "RNF3308", 30, fp->m->structs[i].fields[j].line,
                                 fp->m->source_file, "LIKE(%s): base variable not defined",
                                 fp->m->structs[i].fields[j].type.like_ref);
            }
        }
    }
    for (i = 0u; i < fp->m->n_procs; i++) {
        IbmiIrProc *proc = &fp->m->procs[i];
        for (j = 0u; j < proc->n_vars; j++) {
            if (proc->vars[j].type.like_ref[0] != '\0') {
                ibmi_ir_add_diag(fp->m, "RNF3308", 30, proc->vars[j].line, fp->m->source_file,
                                 "LIKE(%s): base variable not defined", proc->vars[j].type.like_ref);
            }
        }
    }
    /* Note: DCL-PR prototype parameter LIKE(x) referencing a subprocedure's own DCL-PI param
     * is resolved by checking matching procedure vars as a fallback before failing. */
    for (i = 0u; i < fp->m->n_protos; i++) {
        IbmiIrProto *pr = &fp->m->protos[i];
        const IbmiIrProc *matching_proc = ibmi_ir_find_proc(fp->m, pr->name);
        if (pr->ret_type.like_ref[0] != '\0' && matching_proc != NULL) {
            (void)fe_resolve_one_like(fp, matching_proc, &pr->ret_type);
        }
        for (j = 0u; j < pr->n_params; j++) {
            if (pr->params[j].type.like_ref[0] != '\0' && matching_proc != NULL) {
                (void)fe_resolve_one_like(fp, matching_proc, &pr->params[j].type);
            }
        }
    }
    return fp->m->error_count > 0u ? -1 : 0;
}

/* =========================================================================
 * Section 8: Public Entry Point (`ibmi_rpg_parse`)
 * ========================================================================= */

int ibmi_rpg_parse(const char *src_text, const IbmiRpgCompileOpts *opts,
                   IbmiIrModule *out_mod)
{
    FeStmtVec vec;
    FeParser fp;
    IbmiIrProc *main_proc;
    size_t idx = 0u;
    int rc;

    if (src_text == NULL || out_mod == NULL) {
        return -1;
    }

    ibmi_ir_module_init(out_mod);
    if (opts != NULL && opts->src_path != NULL) {
        fe_copy_str(out_mod->source_file, sizeof(out_mod->source_file), opts->src_path);
    } else {
        fe_copy_str(out_mod->source_file, sizeof(out_mod->source_file), "<input>.rpgle");
    }
    out_mod->allow_sql = (opts != NULL) ? opts->allow_sql : 0;
    out_mod->allow_unsupported = (opts != NULL) ? opts->allow_unsupported : 0;

    memset(&vec, 0, sizeof(vec));
    {
        FePreprocCtx pp;
        memset(&pp, 0, sizeof(pp));
        pp.confine_paths = (opts != NULL) ? opts->confine_paths : 0;
        if (fe_preprocess_source(out_mod, out_mod->source_file,
                                 opts != NULL ? opts->src_root : NULL,
                                 src_text, 0u, &pp, &vec) != 0) {
            fe_vec_free(&vec);
            return -1;
        }
    }

    /* Slot 0 is always the implicit *MAIN procedure */
    main_proc = &out_mod->procs[out_mod->n_procs++];
    memset(main_proc, 0, sizeof(*main_proc));
    fe_copy_str(main_proc->name, sizeof(main_proc->name), "*MAIN");
    main_proc->is_main = 1u;

    memset(&fp, 0, sizeof(fp));
    fp.m = out_mod;
    fp.opts = opts;
    fp.cur_proc = NULL; /* top-level vars go to globals; main body in main_proc->body */

    fe_prescan_consts(&fp, &vec);
    fe_prescan_procs(&fp, &vec);
    if (fe_prescan_fixed_lists(&fp, &vec) != 0) {
        fe_vec_free(&vec);
        return -1;
    }

    rc = fe_parse_body(&fp, &vec, &idx, &main_proc->body, 0);
    fe_vec_free(&vec);
    if (rc == 0) {
        rc = fe_resolve_all_likes(&fp);
    }
    if (rc == 0) {
        fe_refresh_all_call_types(out_mod);
        rc = fe_check_all_based_usage(out_mod);
    }

    if (rc != 0 || out_mod->error_count > 0u) {
        return -1;
    }
    out_mod->has_main = !out_mod->ctl_opt.nomain;
    return 0;
}
