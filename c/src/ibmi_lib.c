/* IBM i library-list (*LIBL) object, file, and display-file resolver. */
#include "ibmi_lib.h"
#include "ibmi_savf_dspf.h"
#include "ppc_sha256.h"
#include "ebcdic_tables.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static int upper_copy(const char *src, char *dst, size_t dst_size)
{
    size_t i = 0;
    if (src == NULL || dst == NULL || dst_size == 0) {
        return -1;
    }
    while (src[i] != '\0') {
        if (i + 1 >= dst_size) {
            return -1;
        }
        dst[i] = (char)toupper((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
    return 0;
}

static int lower_copy(const char *src, char *dst, size_t dst_size)
{
    size_t i = 0;
    if (src == NULL || dst == NULL || dst_size == 0) {
        return -1;
    }
    while (src[i] != '\0') {
        if (i + 1 >= dst_size) {
            return -1;
        }
        dst[i] = (char)tolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
    return 0;
}

static int eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int ends_with_ci(const char *s, const char *suffix)
{
    size_t slen = strlen(s);
    size_t tlen = strlen(suffix);
    if (slen < tlen) {
        return 0;
    }
    return eq_ci(s + slen - tlen, suffix);
}

static int file_is_regular(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int read_whole_file_limit(const char *path, size_t max_bytes,
                                 uint8_t **data_out, size_t *size_out,
                                 char *err, size_t err_size)
{
    FILE *file;
    long end;
    size_t length;
    uint8_t *buf;

    file = fopen(path, "rb");
    if (file == NULL) {
        seterr(err, err_size, "lib: cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (end = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        seterr(err, err_size, "lib: cannot size %s", path);
        return -1;
    }
    length = (size_t)end;
    if (length > max_bytes) {
        fclose(file);
        seterr(err, err_size, "lib: %s exceeds maximum object size", path);
        return -1;
    }
    buf = malloc(length == 0 ? 1 : length);
    if (buf == NULL) {
        fclose(file);
        seterr(err, err_size, "lib: out of memory reading %s", path);
        return -1;
    }
    if (length != 0 && fread(buf, 1, length, file) != length) {
        free(buf);
        fclose(file);
        seterr(err, err_size, "lib: short read on %s", path);
        return -1;
    }
    if (fclose(file) != 0) {
        free(buf);
        seterr(err, err_size, "lib: cannot close %s", path);
        return -1;
    }
    *data_out = buf;
    *size_out = length;
    return 0;
}

static int read_whole_file(const char *path, uint8_t **data_out,
                           size_t *size_out, char *err, size_t err_size)
{
    size_t plen = path != NULL ? strlen(path) : 0u;
    size_t limit = IBMI_MAX_FILE;
    if (plen >= 5u && path[plen - 5u] == '.'
            && tolower((unsigned char)path[plen - 4u]) == 's'
            && tolower((unsigned char)path[plen - 3u]) == 'a'
            && tolower((unsigned char)path[plen - 2u]) == 'v'
            && tolower((unsigned char)path[plen - 1u]) == 'f') {
        limit = (size_t)IBMI_MAX_SAVF_BYTES;
    }
    return read_whole_file_limit(path, limit, data_out, size_out, err, err_size);
}

typedef struct {
    IbmiResolveKind kind;
    const char *savf_suffix;
    const char *typed_obj_suffix; /* e.g. ".pgm.obj", ".srvpgm.obj", or NULL */
    uint8_t mi_type;
    uint8_t mi_subtype; /* 0xFF = any subtype != 0x03 (*PGM) */
} IbmiResolveObjSpec;

static const IbmiResolveObjSpec resolve_obj_specs[] = {
    { IBMI_RESOLVE_PGM,    "PGM",    ".pgm.obj",    0x02u, 0xFFu },
    { IBMI_RESOLVE_SRVPGM, "SRVPGM", ".srvpgm.obj", 0x02u, 0x03u },
    { IBMI_RESOLVE_DTAARA, "DTAARA", NULL,          0x19u, 0x0Au },
};

static const IbmiResolveObjSpec *find_resolve_obj_spec(IbmiResolveKind kind)
{
    size_t i;
    for (i = 0; i < sizeof(resolve_obj_specs) / sizeof(resolve_obj_specs[0]); i++) {
        if (resolve_obj_specs[i].kind == kind) {
            return &resolve_obj_specs[i];
        }
    }
    return NULL;
}

static int obj_bytes_match_kind(const uint8_t *data, size_t size,
                                IbmiResolveKind kind)
{
    const IbmiResolveObjSpec *spec = find_resolve_obj_spec(kind);
    if (spec == NULL || size < 0x24u || data[0x22] != spec->mi_type) {
        return 0;
    }
    if (spec->mi_subtype == 0xFFu) {
        return data[0x23] != 0x03u;
    }
    return data[0x23] == spec->mi_subtype;
}

static const char *savf_type_suffix(IbmiResolveKind kind)
{
    const IbmiResolveObjSpec *spec = find_resolve_obj_spec(kind);
    return spec != NULL ? spec->savf_suffix : "PGM";
}

static int ensure_savf_cached(IbmiLibEntry *entry, char *err, size_t err_size)
{
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    IbmiSavf *savf;
    char savf_err[IBMI_ERR_MAX];

    if (entry->savf != NULL) {
        return 0;
    }
    if (read_whole_file(entry->path, &raw, &raw_size, err, err_size) != 0) {
        return -1;
    }
    savf = calloc(1, sizeof(*savf));
    if (savf == NULL) {
        free(raw);
        seterr(err, err_size, "lib: out of memory for SAVF cache");
        return -1;
    }
    savf_err[0] = '\0';
    if (ibmi_savf_parse(raw, raw_size, savf,
                        savf_err, sizeof(savf_err)) != 0) {
        free(raw);
        free(savf);
        seterr(err, err_size, "lib: %s: %s", entry->path, savf_err);
        return -1;
    }
    free(raw);
    entry->savf = savf;
    return 0;
}

/* Extract an owned copy of OBJ:<TYPE> from an already parsed SAVF.
 * Uses zero-copy ibmi_savf_find_item() and performs a single allocation for
 * the caller-owned copy.  Returns 0 on hit, 1 on not found, -1 on error. */
static int extract_from_parsed_savf(const IbmiSavf *savf, const char *upper_obj,
                                    IbmiResolveKind kind,
                                    uint8_t **data_out, size_t *size_out,
                                    char *err, size_t err_size)
{
    char spec[64];
    const uint8_t *view = NULL;
    size_t view_len = 0;
    uint8_t *copy;
    char savf_err[IBMI_ERR_MAX];

    if (snprintf(spec, sizeof(spec), "%s:%s", upper_obj,
                 savf_type_suffix(kind)) >= (int)sizeof(spec)) {
        seterr(err, err_size, "lib: object name '%s' too long", upper_obj);
        return -1;
    }
    savf_err[0] = '\0';
    if (ibmi_savf_find_item(savf, spec, NULL, &view, &view_len,
                            savf_err, sizeof(savf_err)) != 0) {
        if (strstr(savf_err, "not found") != NULL) {
            return 1;
        }
        seterr(err, err_size, "lib: %s", savf_err);
        return -1;
    }
    copy = malloc(view_len == 0 ? 1 : view_len);
    if (copy == NULL) {
        seterr(err, err_size, "lib: out of memory copying %s", spec);
        return -1;
    }
    if (view_len != 0) {
        memcpy(copy, view, view_len);
    }
    *data_out = copy;
    *size_out = view_len;
    return 0;
}

static int load_from_savf_file(const char *savf_path, const char *upper_obj,
                               IbmiResolveKind kind,
                               uint8_t **data_out, size_t *size_out,
                               char *err, size_t err_size)
{
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    IbmiSavf savf;
    char savf_err[IBMI_ERR_MAX];
    int rc;

    if (read_whole_file(savf_path, &raw, &raw_size, err, err_size) != 0) {
        return -1;
    }
    memset(&savf, 0, sizeof(savf));
    savf_err[0] = '\0';
    if (ibmi_savf_parse(raw, raw_size, &savf, savf_err, sizeof(savf_err)) != 0) {
        free(raw);
        seterr(err, err_size, "lib: %s: %s", savf_path, savf_err);
        return -1;
    }
    free(raw);
    rc = extract_from_parsed_savf(&savf, upper_obj, kind, data_out, size_out,
                                  err, err_size);
    ibmi_savf_free(&savf);
    return rc;
}

static int load_from_savf_entry(IbmiLibEntry *entry, const char *upper_obj,
                                IbmiResolveKind kind,
                                uint8_t **data_out, size_t *size_out,
                                char *err, size_t err_size)
{
    if (ensure_savf_cached(entry, err, err_size) != 0) {
        return -1;
    }
    return extract_from_parsed_savf(entry->savf, upper_obj, kind,
                                    data_out, size_out, err, err_size);
}

static int try_obj_file(const char *path, IbmiResolveKind kind,
                        uint8_t **data_out, size_t *size_out,
                        char *err, size_t err_size)
{
    uint8_t *data = NULL;
    size_t size = 0;
    if (!file_is_regular(path)) {
        return 1;
    }
    if (read_whole_file(path, &data, &size, err, err_size) != 0) {
        return -1;
    }
    if (!obj_bytes_match_kind(data, size, kind)) {
        free(data);
        return 1;
    }
    *data_out = data;
    *size_out = size;
    return 0;
}

static int load_from_dir_entry(const IbmiLibEntry *entry, const char *lib_hint,
                               const char *upper_obj, IbmiResolveKind kind,
                               uint8_t **data_out, size_t *size_out,
                               char *path_out, size_t path_out_size,
                               char *err, size_t err_size)
{
    const IbmiResolveObjSpec *spec = find_resolve_obj_spec(kind);
    char cand[1024];
    char suffix[64];
    DIR *dir;
    struct dirent *ent;
    int rc;

    /* 1a. Direct typed <dir>/<OBJ>.pgm.obj or <dir>/<OBJ>.srvpgm.obj */
    if (spec != NULL && spec->typed_obj_suffix != NULL
            && snprintf(cand, sizeof(cand), "%s/%s%s",
                        entry->path, upper_obj, spec->typed_obj_suffix)
               < (int)sizeof(cand)) {
        rc = try_obj_file(cand, kind, data_out, size_out, err, err_size);
        if (rc <= 0) {
            if (rc == 0 && path_out != NULL && path_out_size > 0) {
                snprintf(path_out, path_out_size, "%s", cand);
            }
            return rc;
        }
    }

    /* 1b. Direct <dir>/<OBJ>.obj */
    if (snprintf(cand, sizeof(cand), "%s/%s.obj", entry->path, upper_obj)
            < (int)sizeof(cand)) {
        rc = try_obj_file(cand, kind, data_out, size_out, err, err_size);
        if (rc <= 0) {
            if (rc == 0 && path_out != NULL && path_out_size > 0) {
                snprintf(path_out, path_out_size, "%s", cand);
            }
            return rc;
        }
    }

    /* 2. Direct <dir>/<OBJ>.savf */
    if (snprintf(cand, sizeof(cand), "%s/%s.savf", entry->path, upper_obj)
            < (int)sizeof(cand) && file_is_regular(cand)) {
        rc = load_from_savf_file(cand, upper_obj, kind, data_out, size_out,
                                 err, err_size);
        if (rc <= 0) {
            if (rc == 0 && path_out != NULL && path_out_size > 0) {
                snprintf(path_out, path_out_size, "%s", cand);
            }
            return rc;
        }
    }

    /* 3. Direct <dir>/<LIB>_<OBJ>.savf using lib_hint or entry->name */
    {
        const char *prefixes[2];
        size_t p;
        prefixes[0] = (lib_hint != NULL && lib_hint[0] != '\0'
                       && !eq_ci(lib_hint, "*LIBL")
                       && !eq_ci(lib_hint, "*CURLIB")) ? lib_hint : NULL;
        prefixes[1] = entry->name[0] != '\0' ? entry->name : NULL;
        for (p = 0; p < 2; p++) {
            char up_lib[32];
            if (prefixes[p] == NULL) {
                continue;
            }
            if (p == 1 && prefixes[0] != NULL && eq_ci(prefixes[0], prefixes[1])) {
                continue;
            }
            if (upper_copy(prefixes[p], up_lib, sizeof(up_lib)) != 0) {
                continue;
            }
            if (snprintf(cand, sizeof(cand), "%s/%s_%s.savf",
                         entry->path, up_lib, upper_obj) < (int)sizeof(cand)
                    && file_is_regular(cand)) {
                rc = load_from_savf_file(cand, upper_obj, kind,
                                         data_out, size_out, err, err_size);
                if (rc <= 0) {
                    if (rc == 0 && path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", cand);
                    }
                    return rc;
                }
            }
        }
    }

    /* 4. Directory scan fallback: case-insensitive <OBJ>.<type>.obj, <OBJ>.obj,
     *    <OBJ>.savf, or *_<OBJ>.savf. */
    dir = opendir(entry->path);
    if (dir == NULL) {
        return 1;
    }
    snprintf(suffix, sizeof(suffix), "_%s.savf", upper_obj);
    {
        char typed_name_ci[64];
        char obj_name_ci[48];
        char savf_name_ci[48];
        typed_name_ci[0] = '\0';
        if (spec != NULL && spec->typed_obj_suffix != NULL) {
            snprintf(typed_name_ci, sizeof(typed_name_ci), "%s%s",
                     upper_obj, spec->typed_obj_suffix);
        }
        snprintf(obj_name_ci, sizeof(obj_name_ci), "%s.obj", upper_obj);
        snprintf(savf_name_ci, sizeof(savf_name_ci), "%s.savf", upper_obj);
        while ((ent = readdir(dir)) != NULL) {
            int is_obj = eq_ci(ent->d_name, obj_name_ci)
                         || (typed_name_ci[0] != '\0'
                             && eq_ci(ent->d_name, typed_name_ci));
            int is_savf = !is_obj && (eq_ci(ent->d_name, savf_name_ci)
                                      || ends_with_ci(ent->d_name, suffix));
            if (!is_obj && !is_savf) {
                continue;
            }
            if (snprintf(cand, sizeof(cand), "%s/%s",
                         entry->path, ent->d_name) >= (int)sizeof(cand)) {
                continue;
            }
            if (is_obj) {
                rc = try_obj_file(cand, kind, data_out, size_out, err, err_size);
            } else {
                rc = load_from_savf_file(cand, upper_obj, kind,
                                         data_out, size_out, err, err_size);
            }
            if (rc <= 0) {
                closedir(dir);
                if (rc == 0 && path_out != NULL && path_out_size > 0) {
                    snprintf(path_out, path_out_size, "%s", cand);
                }
                return rc;
            }
        }
    }
    closedir(dir);
    return 1;
}

static int resolve_file_in_dir(const IbmiLibEntry *entry, const char *upper_obj,
                               char *path_out, size_t path_out_size)
{
    char cand[1024];
    char manifest[1056];
    DIR *dir;
    struct dirent *ent;

    if (snprintf(cand, sizeof(cand), "%s/%s", entry->path, upper_obj)
            < (int)sizeof(cand)
            && snprintf(manifest, sizeof(manifest), "%s/manifest.json", cand)
               < (int)sizeof(manifest)
            && file_is_regular(manifest)) {
        snprintf(path_out, path_out_size, "%s", cand);
        return 0;
    }
    dir = opendir(entry->path);
    if (dir == NULL) {
        return 1;
    }
    while ((ent = readdir(dir)) != NULL) {
        if (!eq_ci(ent->d_name, upper_obj)) {
            continue;
        }
        if (snprintf(cand, sizeof(cand), "%s/%s", entry->path, ent->d_name)
                < (int)sizeof(cand)
                && snprintf(manifest, sizeof(manifest), "%s/manifest.json", cand)
                   < (int)sizeof(manifest)
                && file_is_regular(manifest)) {
            closedir(dir);
            snprintf(path_out, path_out_size, "%s", cand);
            return 0;
        }
    }
    closedir(dir);
    return 1;
}

static int resolve_suffixed_in_dir(const IbmiLibEntry *entry,
                                   const char *upper_obj,
                                   const char *const *suffixes,
                                   size_t nsuffixes,
                                   const char *canonical_suffix,
                                   char *path_out, size_t path_out_size)
{
    char lower_obj[32];
    const char *names[2];
    char cand[1024];
    char target[64];
    DIR *dir;
    struct dirent *ent;
    size_t n, s;

    names[0] = upper_obj;
    names[1] = (lower_copy(upper_obj, lower_obj, sizeof(lower_obj)) == 0
                && strcmp(lower_obj, upper_obj) != 0) ? lower_obj : NULL;
    for (n = 0; n < 2; n++) {
        if (names[n] == NULL) {
            continue;
        }
        for (s = 0; s < nsuffixes; s++) {
            if (snprintf(cand, sizeof(cand), "%s/%s%s",
                         entry->path, names[n], suffixes[s]) < (int)sizeof(cand)
                    && file_is_regular(cand)) {
                snprintf(path_out, path_out_size, "%s", cand);
                return 0;
            }
        }
    }
    if (snprintf(target, sizeof(target), "%s%s", upper_obj, canonical_suffix)
            >= (int)sizeof(target)) {
        return 1;
    }
    dir = opendir(entry->path);
    if (dir == NULL) {
        return 1;
    }
    while ((ent = readdir(dir)) != NULL) {
        if (!eq_ci(ent->d_name, target)) {
            continue;
        }
        if (snprintf(cand, sizeof(cand), "%s/%s", entry->path, ent->d_name)
                < (int)sizeof(cand) && file_is_regular(cand)) {
            closedir(dir);
            snprintf(path_out, path_out_size, "%s", cand);
            return 0;
        }
    }
    closedir(dir);
    return 1;
}

static int resolve_dspf_in_dir(const IbmiLibEntry *entry, const char *upper_obj,
                               char *path_out, size_t path_out_size)
{
    static const char *const suffixes[] = { ".dspf.dds", ".DSPF.dds", ".dspf", ".DSPF" };
    return resolve_suffixed_in_dir(entry, upper_obj, suffixes,
                                   sizeof(suffixes) / sizeof(suffixes[0]),
                                   ".dspf.dds", path_out, path_out_size);
}

static int resolve_dspf_obj_in_dir(const IbmiLibEntry *entry,
                                   const char *upper_obj,
                                   char *path_out, size_t path_out_size)
{
    static const char *const suffixes[] = { ".dspf.obj", ".DSPF.OBJ", ".DSPF.obj" };
    return resolve_suffixed_in_dir(entry, upper_obj, suffixes,
                                   sizeof(suffixes) / sizeof(suffixes[0]),
                                   ".dspf.obj", path_out, path_out_size);
}

static int resolve_dtaara_in_dir(const IbmiLibEntry *entry, const char *upper_obj,
                                 char *path_out, size_t path_out_size)
{
    static const char *const suffixes[] = { ".dtaara", ".DTAARA" };
    return resolve_suffixed_in_dir(entry, upper_obj, suffixes,
                                   sizeof(suffixes) / sizeof(suffixes[0]),
                                   ".dtaara", path_out, path_out_size);
}

static int resolve_pgm_so_in_dir(const IbmiLibEntry *entry, const char *upper_obj,
                                 char *path_out, size_t path_out_size)
{
    static const char *const suffixes[] = { ".pgm.so", ".PGM.so", ".PGM.SO" };
    return resolve_suffixed_in_dir(entry, upper_obj, suffixes,
                                   sizeof(suffixes) / sizeof(suffixes[0]),
                                   ".pgm.so", path_out, path_out_size);
}

static int resolve_srvpgm_so_in_dir(const IbmiLibEntry *entry,
                                    const char *upper_obj,
                                    char *path_out, size_t path_out_size)
{
    static const char *const suffixes[] = { ".srvpgm.so", ".SRVPGM.so", ".SRVPGM.SO" };
    return resolve_suffixed_in_dir(entry, upper_obj, suffixes,
                                   sizeof(suffixes) / sizeof(suffixes[0]),
                                   ".srvpgm.so", path_out, path_out_size);
}

typedef int (*DirResolveFn)(const IbmiLibEntry *entry, const char *upper_obj,
                            char *path_out, size_t path_out_size);

typedef struct {
    IbmiResolveKind kind;
    DirResolveFn fn;
} DirResolveSpec;

static const DirResolveSpec dir_resolve_specs[] = {
    { IBMI_RESOLVE_FILE,      resolve_file_in_dir      },
    { IBMI_RESOLVE_DSPF,      resolve_dspf_in_dir      },
    { IBMI_RESOLVE_DTAARA,    resolve_dtaara_in_dir    },
    { IBMI_RESOLVE_PGM_SO,    resolve_pgm_so_in_dir    },
    { IBMI_RESOLVE_SRVPGM_SO, resolve_srvpgm_so_in_dir },
};

static DirResolveFn find_dir_resolve_fn(IbmiResolveKind kind)
{
    size_t i;
    for (i = 0; i < sizeof(dir_resolve_specs) / sizeof(dir_resolve_specs[0]); i++) {
        if (dir_resolve_specs[i].kind == kind) {
            return dir_resolve_specs[i].fn;
        }
    }
    return NULL;
}

static int is_safe_obj_name(const char *name);

static int entry_matches_pass(const IbmiLibEntry *entry, const char *lib_hint,
                              int pass)
{
    int have_hint = lib_hint != NULL && lib_hint[0] != '\0'
                 && !eq_ci(lib_hint, "*LIBL") && !eq_ci(lib_hint, "*CURLIB");
    if (!have_hint) {
        return pass == 1;
    }
    if (pass == 0) {
        return entry->name[0] != '\0' && eq_ci(entry->name, lib_hint);
    }
    /* Explicit LIB/OBJ must never fall back to a different named library;
     * allow only unnamed directory/SAVF entries for legacy CLI --lib PATH. */
    return entry->name[0] == '\0';
}

void ibmi_libl_init(IbmiLibList *libl)
{
    if (libl != NULL) {
        memset(libl, 0, sizeof(*libl));
    }
}

void ibmi_libl_free(IbmiLibList *libl)
{
    size_t i;
    if (libl == NULL) {
        return;
    }
    for (i = 0; i < libl->shared_store_count; i++) {
        if (libl->shared_stores[i].store != NULL) {
            ibmi_store_close(libl->shared_stores[i].store);
            libl->shared_stores[i].store = NULL;
        }
        free(libl->shared_stores[i].default_row);
        libl->shared_stores[i].default_row = NULL;
    }
    libl->shared_store_count = 0;
    for (i = 0; i < libl->count; i++) {
        if (libl->entries[i].savf != NULL) {
            ibmi_savf_free(libl->entries[i].savf);
            free(libl->entries[i].savf);
            libl->entries[i].savf = NULL;
        }
    }
    libl->count = 0;
}

int ibmi_libl_add(IbmiLibList *libl, const char *spec,
                  char *err, size_t err_size)
{
    const char *eq;
    const char *path;
    char lib_name[16];
    struct stat st;
    IbmiLibEntry *entry;

    if (libl == NULL || spec == NULL || spec[0] == '\0') {
        seterr(err, err_size, "lib: empty --lib option");
        return -1;
    }
    if (libl->count >= IBMI_MAX_LIBS) {
        seterr(err, err_size, "lib: too many --lib entries (max %d)",
               IBMI_MAX_LIBS);
        return -1;
    }
    lib_name[0] = '\0';
    eq = strchr(spec, '=');
    if (eq != NULL) {
        size_t nlen = (size_t)(eq - spec);
        char raw_name[16];
        if (nlen == 0 || nlen >= sizeof(raw_name) || eq[1] == '\0') {
            seterr(err, err_size, "lib: malformed --lib '%s' (expected "
                   "[LIBNAME=]PATH)", spec);
            return -1;
        }
        memcpy(raw_name, spec, nlen);
        raw_name[nlen] = '\0';
        if (upper_copy(raw_name, lib_name, sizeof(lib_name)) != 0) {
            seterr(err, err_size, "lib: library name too long in '%s'", spec);
            return -1;
        }
        path = eq + 1;
    } else {
        path = spec;
    }
    if (strlen(path) >= sizeof(libl->entries[0].path)) {
        seterr(err, err_size, "lib: path '%s' is too long", path);
        return -1;
    }
    if (stat(path, &st) != 0) {
        seterr(err, err_size, "lib: cannot stat %s: %s", path, strerror(errno));
        return -1;
    }
    entry = &libl->entries[libl->count];
    memset(entry, 0, sizeof(*entry));
    snprintf(entry->name, sizeof(entry->name), "%s", lib_name);
    snprintf(entry->path, sizeof(entry->path), "%s", path);
    if (S_ISDIR(st.st_mode)) {
        entry->kind = IBMI_LIB_DIR;
    } else if (S_ISREG(st.st_mode)) {
        entry->kind = IBMI_LIB_SAVF;
    } else {
        seterr(err, err_size, "lib: %s must be a directory or .savf file",
               path);
        return -1;
    }
    libl->count++;
    return 0;
}

int ibmi_libl_load_object(IbmiLibList *libl, const char *lib_hint,
                          const char *obj_name, IbmiResolveKind kind,
                          uint8_t **data_out, size_t *size_out,
                          char *lib_out, size_t lib_out_size,
                          char *path_out, size_t path_out_size,
                          char *err, size_t err_size)
{
    char upper_obj[32];
    int pass;
    size_t i;

    if (libl == NULL || obj_name == NULL || obj_name[0] == '\0'
            || data_out == NULL || size_out == NULL
            || find_resolve_obj_spec(kind) == NULL) {
        seterr(err, err_size, "lib: invalid object resolve arguments");
        return -1;
    }
    *data_out = NULL;
    *size_out = 0;
    if (upper_copy(obj_name, upper_obj, sizeof(upper_obj)) != 0
            || !is_safe_obj_name(upper_obj)) {
        seterr(err, err_size, "lib: invalid object name '%s'", obj_name);
        return -1;
    }
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < libl->count; i++) {
            IbmiLibEntry *entry = &libl->entries[i];
            int rc;
            if (!entry_matches_pass(entry, lib_hint, pass)) {
                continue;
            }
            if (entry->kind == IBMI_LIB_SAVF) {
                rc = load_from_savf_entry(entry, upper_obj, kind,
                                          data_out, size_out, err, err_size);
                if (rc == 0 && path_out != NULL && path_out_size > 0) {
                    snprintf(path_out, path_out_size, "%s", entry->path);
                }
            } else {
                rc = load_from_dir_entry(entry, lib_hint, upper_obj, kind,
                                         data_out, size_out,
                                         path_out, path_out_size,
                                         err, err_size);
            }
            if (rc == 0) {
                if (lib_out != NULL && lib_out_size > 0) {
                    snprintf(lib_out, lib_out_size, "%s", entry->name);
                }
                return 0;
            }
            if (rc < 0) {
                return -1;
            }
        }
    }
    return 1;
}

int ibmi_libl_resolve_path(const IbmiLibList *libl, const char *lib_hint,
                           const char *obj_name, IbmiResolveKind kind,
                           char *lib_out, size_t lib_out_size,
                           char *path_out, size_t path_out_size,
                           char *err, size_t err_size)
{
    char upper_obj[32];
    DirResolveFn resolver = find_dir_resolve_fn(kind);
    int pass;
    size_t i;

    if (libl == NULL || obj_name == NULL || obj_name[0] == '\0'
            || path_out == NULL || path_out_size == 0 || resolver == NULL) {
        seterr(err, err_size, "lib: invalid path resolve arguments");
        return -1;
    }
    path_out[0] = '\0';
    if (lib_out != NULL && lib_out_size > 0) {
        lib_out[0] = '\0';
    }
    if (upper_copy(obj_name, upper_obj, sizeof(upper_obj)) != 0
            || !is_safe_obj_name(upper_obj)) {
        seterr(err, err_size, "lib: invalid file name '%s'", obj_name);
        return -1;
    }
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < libl->count; i++) {
            const IbmiLibEntry *entry = &libl->entries[i];
            if (entry->kind != IBMI_LIB_DIR
                    || !entry_matches_pass(entry, lib_hint, pass)) {
                continue;
            }
            if (resolver(entry, upper_obj, path_out, path_out_size) == 0) {
                if (lib_out != NULL && lib_out_size > 0) {
                    snprintf(lib_out, lib_out_size, "%s", entry->name);
                }
                return 0;
            }
        }
    }
    return 1;
}

static int parse_dtaara_from_savf_entry(IbmiLibEntry *entry,
                                        const char *upper_obj,
                                        IbmiDtaara *out,
                                        char *err, size_t err_size)
{
    char spec[64];
    const uint8_t *view = NULL;
    size_t view_len = 0;
    char savf_err[IBMI_ERR_MAX];

    if (ensure_savf_cached(entry, err, err_size) != 0) {
        return -1;
    }
    if (snprintf(spec, sizeof(spec), "%s:DTAARA", upper_obj)
            >= (int)sizeof(spec)) {
        seterr(err, err_size, "lib: object name '%s' too long", upper_obj);
        return -1;
    }
    savf_err[0] = '\0';
    if (ibmi_savf_find_item(entry->savf, spec, NULL, &view, &view_len,
                            savf_err, sizeof(savf_err)) != 0) {
        if (strstr(savf_err, "not found") != NULL) {
            return 1;
        }
        seterr(err, err_size, "lib: %s", savf_err);
        return -1;
    }
    if (ibmi_dtaara_parse(view, view_len, out, err, err_size) != 0) {
        return -1;
    }
    return 0;
}

int ibmi_libl_load_dtaara(IbmiLibList *libl, const char *lib_hint,
                          const char *obj_name, IbmiDtaara *out,
                          int *is_native_out,
                          char *lib_out, size_t lib_out_size,
                          char *path_out, size_t path_out_size,
                          char *err, size_t err_size)
{
    char upper_obj[32];
    int pass;
    size_t i;

    if (libl == NULL || obj_name == NULL || obj_name[0] == '\0'
            || out == NULL || is_native_out == NULL) {
        seterr(err, err_size, "lib: invalid *DTAARA resolve arguments");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    *is_native_out = 0;
    if (lib_out != NULL && lib_out_size > 0) lib_out[0] = '\0';
    if (path_out != NULL && path_out_size > 0) path_out[0] = '\0';
    if (upper_copy(obj_name, upper_obj, sizeof(upper_obj)) != 0
            || !is_safe_obj_name(upper_obj)) {
        seterr(err, err_size, "lib: invalid data area name '%s'", obj_name);
        return -1;
    }
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < libl->count; i++) {
            IbmiLibEntry *entry = &libl->entries[i];
            int rc;
            if (!entry_matches_pass(entry, lib_hint, pass)) {
                continue;
            }
            if (entry->kind == IBMI_LIB_SAVF) {
                rc = parse_dtaara_from_savf_entry(entry, upper_obj, out,
                                                  err, err_size);
                if (rc == 0) {
                    *is_native_out = 1;
                    if (lib_out != NULL && lib_out_size > 0) {
                        snprintf(lib_out, lib_out_size, "%s", entry->name);
                    }
                    if (path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", entry->path);
                    }
                    return 0;
                }
                if (rc < 0) return -1;
            } else {
                char found_path[512];
                found_path[0] = '\0';
                if (resolve_dtaara_in_dir(entry, upper_obj,
                                          found_path, sizeof(found_path)) == 0) {
                    uint8_t *raw = NULL;
                    size_t raw_len = 0;
                    if (read_whole_file(found_path, &raw, &raw_len,
                                        err, err_size) != 0) {
                        return -1;
                    }
                    if (raw_len >= 4u && raw[0] == 0xFFu && raw[1] == 0xFFu
                            && raw[2] == 0xFFu && raw[3] == 0xFFu) {
                        int prc = ibmi_dtaara_parse(raw, raw_len, out,
                                                    err, err_size);
                        free(raw);
                        if (prc != 0) return -1;
                        *is_native_out = 1;
                    } else {
                        free(raw);
                        *is_native_out = 0;
                    }
                    if (lib_out != NULL && lib_out_size > 0) {
                        snprintf(lib_out, lib_out_size, "%s", entry->name);
                    }
                    if (path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", found_path);
                    }
                    return 0;
                }
                {
                    uint8_t *raw = NULL;
                    size_t raw_len = 0;
                    rc = load_from_dir_entry(entry, lib_hint, upper_obj,
                                             IBMI_RESOLVE_DTAARA,
                                             &raw, &raw_len,
                                             found_path, sizeof(found_path),
                                             err, err_size);
                    if (rc < 0) return -1;
                    if (rc == 0) {
                        int prc = ibmi_dtaara_parse(raw, raw_len, out,
                                                    err, err_size);
                        free(raw);
                        if (prc != 0) return -1;
                        *is_native_out = 1;
                        if (lib_out != NULL && lib_out_size > 0) {
                            snprintf(lib_out, lib_out_size, "%s", entry->name);
                        }
                        if (path_out != NULL && path_out_size > 0) {
                            snprintf(path_out, path_out_size, "%s", found_path);
                        }
                        return 0;
                    }
                }
            }
        }
    }
    return 1;
}

static int resolve_lf_dataspace_from_libl(IbmiLibList *libl,
                                          IbmiSavfDbFile *db,
                                          char *err, size_t err_size)
{
    int pass;
    size_t i;
    if (!db->layout.logical || db->layout.physical_file[0] == '\0') {
        return 0;
    }
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < libl->count; i++) {
            IbmiLibEntry *entry = &libl->entries[i];
            int rc;
            if (entry->kind != IBMI_LIB_SAVF
                    || !entry_matches_pass(entry, db->base_lib, pass)) {
                continue;
            }
            if (ensure_savf_cached(entry, err, err_size) != 0) {
                return -1;
            }
            rc = ibmi_savf_parse_dataspace_rows(entry->savf,
                                                db->layout.physical_file,
                                                &db->layout, db,
                                                err, err_size);
            if (rc == 0) {
                return 0;
            }
            if (rc < 0) {
                return -1;
            }
        }
    }
    return 0;
}

static int attach_savf_dependent_lfs(IbmiLibList *libl, IbmiStore *store,
                                     const char *pf_name,
                                     char *err, size_t err_size)
{
    size_t i;
    IbmiStoreLayout *deps = calloc(16u, sizeof(*deps));
    if (deps == NULL) {
        seterr(err, err_size, "lib: out of memory listing dependent LFs");
        return -1;
    }
    for (i = 0; i < libl->count; i++) {
        IbmiLibEntry *entry = &libl->entries[i];
        size_t dep_count = 0, k;
        if (entry->kind != IBMI_LIB_SAVF) {
            continue;
        }
        if (ensure_savf_cached(entry, err, err_size) != 0) {
            free(deps);
            return -1;
        }
        if (ibmi_savf_list_dependent_lfs(entry->savf, pf_name, deps,
                                         16u, &dep_count, err, err_size) != 0) {
            free(deps);
            return -1;
        }
        for (k = 0; k < dep_count && k < 16u; k++) {
            if (!deps[k].unique || deps[k].key_count == 0) {
                continue;
            }
            if (ibmi_store_add_memory_dependent(store, &deps[k],
                                                err, err_size) != 0) {
                free(deps);
                return -1;
            }
        }
    }
    free(deps);
    return 0;
}

static int open_savf_db_store(IbmiLibList *libl, IbmiSavfDbFile *db,
                              IbmiStoreMode mode,
                              IbmiStore **store_out,
                              uint8_t **default_row_out,
                              char *err, size_t err_size)
{
    IbmiStore *store = NULL;
    IbmiStoreStatus st;
    if (db->layout.logical) {
        if (resolve_lf_dataspace_from_libl(libl, db, err, err_size) != 0) {
            return -1;
        }
    }
    st = ibmi_store_open_memory(&db->layout, db->records, db->deleted,
                                db->record_count, mode, &store,
                                err, err_size);
    if (st != IBMI_STORE_OK) {
        return -1;
    }
    if (!db->layout.logical) {
        if (attach_savf_dependent_lfs(libl, store, db->layout.name,
                                      err, err_size) != 0) {
            ibmi_store_close(store);
            return -1;
        }
    }
    if (default_row_out != NULL) {
        if (db->has_default_row && db->default_row != NULL) {
            *default_row_out = db->default_row;
            db->default_row = NULL;
        } else {
            *default_row_out = NULL;
        }
    }
    *store_out = store;
    return 0;
}

static int load_db_from_savf_file(IbmiLibList *libl, const char *savf_path,
                                  const char *upper_obj, IbmiStoreMode mode,
                                  IbmiStore **store_out,
                                  uint8_t **default_row_out,
                                  char *err, size_t err_size)
{
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    IbmiSavf savf;
    IbmiSavfDbFile *db = NULL;
    char savf_err[IBMI_ERR_MAX];
    int rc;

    if (read_whole_file(savf_path, &raw, &raw_size, err, err_size) != 0) {
        return -1;
    }
    savf_err[0] = '\0';
    if (ibmi_savf_parse(raw, raw_size, &savf,
                        savf_err, sizeof(savf_err)) != 0) {
        free(raw);
        seterr(err, err_size, "lib: %s: %s", savf_path, savf_err);
        return -1;
    }
    free(raw);
    db = (IbmiSavfDbFile *)calloc(1u, sizeof(*db));
    if (db == NULL) {
        ibmi_savf_free(&savf);
        seterr(err, err_size, "lib: out of memory");
        return -1;
    }
    rc = ibmi_savf_parse_db_file(&savf, upper_obj, db, err, err_size);
    ibmi_savf_free(&savf);
    if (rc != 0) {
        free(db);
        return rc;
    }
    rc = open_savf_db_store(libl, db, mode, store_out, default_row_out,
                            err, err_size);
    ibmi_savf_db_file_free(db);
    free(db);
    return rc;
}

int ibmi_libl_load_db_file(IbmiLibList *libl, const char *lib_hint,
                           const char *obj_name, IbmiStoreMode mode,
                           IbmiStore **store_out, uint8_t **default_row_out,
                           int *is_native_out,
                           char *lib_out, size_t lib_out_size,
                           char *path_out, size_t path_out_size,
                           char *err, size_t err_size)
{
    char upper_obj[32];
    int pass;
    size_t i;

    if (libl == NULL || obj_name == NULL || obj_name[0] == '\0'
            || store_out == NULL || is_native_out == NULL) {
        seterr(err, err_size, "lib: invalid *FILE resolve arguments");
        return -1;
    }
    *store_out = NULL;
    if (default_row_out != NULL) *default_row_out = NULL;
    *is_native_out = 0;
    if (lib_out != NULL && lib_out_size > 0) lib_out[0] = '\0';
    if (path_out != NULL && path_out_size > 0) path_out[0] = '\0';
    if (upper_copy(obj_name, upper_obj, sizeof(upper_obj)) != 0
            || !is_safe_obj_name(upper_obj)) {
        seterr(err, err_size, "lib: invalid file name '%s'", obj_name);
        return -1;
    }
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < libl->count; i++) {
            IbmiLibEntry *entry = &libl->entries[i];
            int rc;
            if (!entry_matches_pass(entry, lib_hint, pass)) {
                continue;
            }
            if (entry->kind == IBMI_LIB_SAVF) {
                IbmiSavfDbFile *db;
                if (ensure_savf_cached(entry, err, err_size) != 0) {
                    return -1;
                }
                db = (IbmiSavfDbFile *)calloc(1u, sizeof(*db));
                if (db == NULL) {
                    seterr(err, err_size, "lib: out of memory");
                    return -1;
                }
                rc = ibmi_savf_parse_db_file(entry->savf, upper_obj, db,
                                             err, err_size);
                if (rc == 0) {
                    rc = open_savf_db_store(libl, db, mode, store_out,
                                            default_row_out, err, err_size);
                    ibmi_savf_db_file_free(db);
                    free(db);
                    if (rc != 0) return -1;
                    *is_native_out = 1;
                    if (lib_out != NULL && lib_out_size > 0) {
                        snprintf(lib_out, lib_out_size, "%s", entry->name);
                    }
                    if (path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", entry->path);
                    }
                    return 0;
                }
                free(db);
                if (rc < 0) return -1;
            } else {
                char found_path[512];
                found_path[0] = '\0';
                if (resolve_file_in_dir(entry, upper_obj,
                                        found_path, sizeof(found_path)) == 0) {
                    *is_native_out = 0;
                    if (lib_out != NULL && lib_out_size > 0) {
                        snprintf(lib_out, lib_out_size, "%s", entry->name);
                    }
                    if (path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", found_path);
                    }
                    return 0;
                }
                {
                    char lower_obj[32];
                    char cand[1024];
                    size_t k;
                    for (k = 0; upper_obj[k] != '\0'; k++) {
                        lower_obj[k] = (char)tolower((unsigned char)upper_obj[k]);
                    }
                    lower_obj[k] = '\0';
                    for (k = 0; k < 2u; k++) {
                        const char *nm = k == 0u ? upper_obj : lower_obj;
                        if (k == 1u && strcmp(upper_obj, lower_obj) == 0) break;
                        if (snprintf(cand, sizeof(cand), "%s/%s.savf",
                                     entry->path, nm) >= (int)sizeof(cand)) {
                            continue;
                        }
                        if (!file_is_regular(cand)) continue;
                        rc = load_db_from_savf_file(libl, cand, upper_obj, mode,
                                                    store_out, default_row_out,
                                                    err, err_size);
                        if (rc == 0) {
                            *is_native_out = 1;
                            if (lib_out != NULL && lib_out_size > 0) {
                                snprintf(lib_out, lib_out_size, "%s", entry->name);
                            }
                            if (path_out != NULL && path_out_size > 0) {
                                snprintf(path_out, path_out_size, "%s", cand);
                            }
                            return 0;
                        }
                        if (rc < 0) return -1;
                    }
                }
            }
        }
    }
    return 1;
}

int ibmi_libl_acquire_db_file(IbmiLibList *libl, const char *lib_hint,
                              const char *obj_name, IbmiStoreMode mode,
                              IbmiStore **store_out, uint8_t **default_row_out,
                              int *is_native_out,
                              char *lib_out, size_t lib_out_size,
                              char *path_out, size_t path_out_size,
                              char *err, size_t err_size)
{
    char upper_obj[32];
    char lib_found[32];
    char path_found[512];
    IbmiStore *store = NULL;
    uint8_t *drow = NULL;
    int is_native = 0;
    int rc;
    size_t i;

    if (libl == NULL || obj_name == NULL || obj_name[0] == '\0'
            || store_out == NULL || is_native_out == NULL) {
        seterr(err, err_size, "lib: invalid *FILE acquire arguments");
        return -1;
    }
    if (upper_copy(obj_name, upper_obj, sizeof(upper_obj)) != 0
            || !is_safe_obj_name(upper_obj)) {
        seterr(err, err_size, "lib: invalid file name '%s'", obj_name);
        return -1;
    }
    for (i = 0; i < libl->shared_store_count; i++) {
        IbmiLibSharedStore *s = &libl->shared_stores[i];
        if (strcmp(s->name, upper_obj) != 0) {
            continue;
        }
        if (lib_hint != NULL && lib_hint[0] != '\0'
                && !eq_ci(lib_hint, "*LIBL")
                && s->lib[0] != '\0' && !eq_ci(s->lib, lib_hint)) {
            continue;
        }
        *store_out = s->store;
        *is_native_out = 1;
        if (default_row_out != NULL) {
            if (s->default_row != NULL && s->record_length > 0u) {
                uint8_t *copy = (uint8_t *)malloc(s->record_length);
                if (copy == NULL) {
                    seterr(err, err_size, "lib: out of memory copying default row");
                    return -1;
                }
                memcpy(copy, s->default_row, s->record_length);
                *default_row_out = copy;
            } else {
                *default_row_out = NULL;
            }
        }
        if (lib_out != NULL && lib_out_size > 0) {
            snprintf(lib_out, lib_out_size, "%s", s->lib);
        }
        if (path_out != NULL && path_out_size > 0) {
            snprintf(path_out, path_out_size, "%s", s->path);
        }
        return 0;
    }

    (void)mode;
    lib_found[0] = '\0';
    path_found[0] = '\0';
    rc = ibmi_libl_load_db_file(libl, lib_hint, obj_name, IBMI_STORE_UPDATE,
                                &store, &drow, &is_native,
                                lib_found, sizeof(lib_found),
                                path_found, sizeof(path_found),
                                err, err_size);
    if (rc != 0) {
        return rc;
    }
    if (is_native) {
        IbmiLibSharedStore *slot;
        const IbmiStoreLayout *layout = ibmi_store_layout(store);
        if (libl->shared_store_count >= IBMI_MAX_SHARED_STORES) {
            ibmi_store_close(store);
            free(drow);
            seterr(err, err_size, "lib: shared job store table full (%d)",
                   IBMI_MAX_SHARED_STORES);
            return -1;
        }
        slot = &libl->shared_stores[libl->shared_store_count];
        memset(slot, 0, sizeof(*slot));
        snprintf(slot->lib, sizeof(slot->lib), "%s", lib_found);
        snprintf(slot->name, sizeof(slot->name), "%s", upper_obj);
        snprintf(slot->path, sizeof(slot->path), "%s", path_found);
        slot->store = store;
        slot->record_length = layout != NULL ? layout->record_length : 0u;
        if (drow != NULL && slot->record_length > 0u) {
            slot->default_row = (uint8_t *)malloc(slot->record_length);
            if (slot->default_row == NULL) {
                ibmi_store_close(store);
                free(drow);
                seterr(err, err_size, "lib: out of memory caching default row");
                return -1;
            }
            memcpy(slot->default_row, drow, slot->record_length);
        }
        libl->shared_store_count++;
    }
    *store_out = store;
    *is_native_out = is_native;
    if (default_row_out != NULL) {
        *default_row_out = drow;
    } else {
        free(drow);
    }
    if (lib_out != NULL && lib_out_size > 0) {
        snprintf(lib_out, lib_out_size, "%s", lib_found);
    }
    if (path_out != NULL && path_out_size > 0) {
        snprintf(path_out, path_out_size, "%s", path_found);
    }
    return 0;
}

static int load_dspf_from_savf_file(const char *savf_path,
                                    const char *upper_obj,
                                    IbmiDspFile **dspf_out,
                                    char *err, size_t err_size)
{
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    IbmiSavf savf;
    IbmiDspFile *dspf;
    char savf_err[IBMI_ERR_MAX];
    int rc;

    if (read_whole_file(savf_path, &raw, &raw_size, err, err_size) != 0) {
        return -1;
    }
    savf_err[0] = '\0';
    if (ibmi_savf_parse(raw, raw_size, &savf,
                        savf_err, sizeof(savf_err)) != 0) {
        free(raw);
        seterr(err, err_size, "lib: %s: %s", savf_path, savf_err);
        return -1;
    }
    free(raw);
    dspf = ibmi_dsp_file_new();
    if (dspf == NULL) {
        ibmi_savf_free(&savf);
        seterr(err, err_size, "lib: out of memory allocating IbmiDspFile");
        return -1;
    }
    rc = ibmi_savf_parse_dspf(&savf, upper_obj, dspf, err, err_size);
    ibmi_savf_free(&savf);
    if (rc != 0) {
        ibmi_dsp_file_free(dspf);
        return rc;
    }
    *dspf_out = dspf;
    return 0;
}

int ibmi_libl_load_dspf(IbmiLibList *libl, const char *lib_hint,
                        const char *obj_name, IbmiDspFile **dspf_out,
                        int *is_native_out,
                        char *lib_out, size_t lib_out_size,
                        char *path_out, size_t path_out_size,
                        char *err, size_t err_size)
{
    char upper_obj[32];
    int pass;
    size_t i;

    if (libl == NULL || obj_name == NULL || obj_name[0] == '\0'
            || dspf_out == NULL || is_native_out == NULL) {
        seterr(err, err_size, "lib: invalid *FILE DSPF resolve arguments");
        return -1;
    }
    *dspf_out = NULL;
    *is_native_out = 0;
    if (lib_out != NULL && lib_out_size > 0) lib_out[0] = '\0';
    if (path_out != NULL && path_out_size > 0) path_out[0] = '\0';
    if (upper_copy(obj_name, upper_obj, sizeof(upper_obj)) != 0) {
        seterr(err, err_size, "lib: dspf name '%s' is too long", obj_name);
        return -1;
    }
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < libl->count; i++) {
            IbmiLibEntry *entry = &libl->entries[i];
            int rc;
            if (!entry_matches_pass(entry, lib_hint, pass)) {
                continue;
            }
            if (entry->kind == IBMI_LIB_SAVF) {
                IbmiDspFile *dspf;
                if (ensure_savf_cached(entry, err, err_size) != 0) {
                    return -1;
                }
                dspf = ibmi_dsp_file_new();
                if (dspf == NULL) {
                    seterr(err, err_size,
                           "lib: out of memory allocating IbmiDspFile");
                    return -1;
                }
                rc = ibmi_savf_parse_dspf(entry->savf, upper_obj, dspf,
                                          err, err_size);
                if (rc == 0) {
                    *dspf_out = dspf;
                    *is_native_out = 1;
                    if (lib_out != NULL && lib_out_size > 0) {
                        snprintf(lib_out, lib_out_size, "%s", entry->name);
                    }
                    if (path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", entry->path);
                    }
                    return 0;
                }
                ibmi_dsp_file_free(dspf);
                if (rc < 0) return -1;
            } else {
                char found_path[512];
                found_path[0] = '\0';
                if (resolve_dspf_obj_in_dir(entry, upper_obj,
                                            found_path, sizeof(found_path)) == 0) {
                    uint8_t *raw = NULL;
                    size_t raw_len = 0;
                    IbmiDspFile *dspf;
                    if (read_whole_file(found_path, &raw, &raw_len,
                                        err, err_size) != 0) {
                        return -1;
                    }
                    dspf = ibmi_dsp_file_new();
                    if (dspf == NULL) {
                        free(raw);
                        seterr(err, err_size,
                               "lib: out of memory allocating IbmiDspFile");
                        return -1;
                    }
                    rc = ibmi_savf_parse_dspf_bytes(upper_obj, raw, raw_len,
                                                    dspf, err, err_size);
                    free(raw);
                    if (rc != 0) {
                        ibmi_dsp_file_free(dspf);
                        return -1;
                    }
                    *dspf_out = dspf;
                    *is_native_out = 1;
                    if (lib_out != NULL && lib_out_size > 0) {
                        snprintf(lib_out, lib_out_size, "%s", entry->name);
                    }
                    if (path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", found_path);
                    }
                    return 0;
                }
                if (resolve_dspf_in_dir(entry, upper_obj,
                                        found_path, sizeof(found_path)) == 0) {
                    *is_native_out = 0;
                    if (lib_out != NULL && lib_out_size > 0) {
                        snprintf(lib_out, lib_out_size, "%s", entry->name);
                    }
                    if (path_out != NULL && path_out_size > 0) {
                        snprintf(path_out, path_out_size, "%s", found_path);
                    }
                    return 0;
                }
                {
                    char lower_obj[32];
                    char cand[1024];
                    size_t k;
                    if (lower_copy(upper_obj, lower_obj, sizeof(lower_obj)) != 0) {
                        continue;
                    }
                    for (k = 0; k < 2u; k++) {
                        const char *nm = k == 0u ? upper_obj : lower_obj;
                        if (k == 1u && strcmp(upper_obj, lower_obj) == 0) break;
                        if (snprintf(cand, sizeof(cand), "%s/%s.savf",
                                     entry->path, nm) >= (int)sizeof(cand)) {
                            continue;
                        }
                        if (!file_is_regular(cand)) continue;
                        rc = load_dspf_from_savf_file(cand, upper_obj, dspf_out,
                                                      err, err_size);
                        if (rc == 0) {
                            *is_native_out = 1;
                            if (lib_out != NULL && lib_out_size > 0) {
                                snprintf(lib_out, lib_out_size, "%s", entry->name);
                            }
                            if (path_out != NULL && path_out_size > 0) {
                                snprintf(path_out, path_out_size, "%s", cand);
                            }
                            return 0;
                        }
                        if (rc < 0) return -1;
                    }
                }
            }
        }
    }
    return 1;
}

/* ---- Stateless Local Library Management (RSTLIB / WRKOBJ) ---- */

typedef struct {
    IbmiObjKind kind;
    const char *name;
} IbmiObjKindNameSpec;

static const IbmiObjKindNameSpec obj_kind_names[] = {
    { IBMI_OBJ_PGM,       "*PGM"        },
    { IBMI_OBJ_SRVPGM,    "*SRVPGM"     },
    { IBMI_OBJ_FILE_PF,   "*FILE(PF)"   },
    { IBMI_OBJ_FILE_LF,   "*FILE(LF)"   },
    { IBMI_OBJ_FILE_DSPF, "*FILE(DSPF)" },
    { IBMI_OBJ_DTAARA,    "*DTAARA"     },
    { IBMI_OBJ_PGM_SO,    "*PGM(SO)"    },
    { IBMI_OBJ_SRVPGM_SO, "*SRVPGM(SO)" },
};

const char *ibmi_obj_kind_name(IbmiObjKind kind)
{
    size_t i;
    for (i = 0; i < sizeof(obj_kind_names) / sizeof(obj_kind_names[0]); i++) {
        if (obj_kind_names[i].kind == kind) {
            return obj_kind_names[i].name;
        }
    }
    return "*UNKNOWN";
}

static uint16_t lib_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t lib_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
           | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int is_safe_obj_name(const char *name)
{
    size_t i;
    if (name == NULL || name[0] == '\0') {
        return 0;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return 0;
    }
    for (i = 0; name[i] != '\0'; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x21u || c > 0x7Eu || c == '/' || c == '\\') {
            return 0;
        }
    }
    return 1;
}

static int decode_ebcdic_ident_upper(const uint8_t *src, size_t len,
                                     char *out, size_t out_cap)
{
    size_t i;
    if (out == NULL || out_cap == 0) {
        return -1;
    }
    while (len > 0 && ibmi_cp037_ws[src[len - 1u]]) {
        len--;
    }
    if (len == 0 || len + 1u > out_cap) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        if (cp < 0x20u || cp > 0x7Eu) {
            return -1;
        }
        out[i] = (char)toupper((int)cp);
    }
    out[len] = '\0';
    return is_safe_obj_name(out) ? 0 : -1;
}

static int decode_savf_text_upper(const IbmiText *txt,
                                  char *out, size_t out_cap)
{
    size_t start = 0, end, i, j = 0;
    if (txt == NULL || out == NULL || out_cap == 0) {
        return -1;
    }
    end = txt->len;
    while (end > start && (txt->cp[end - 1u] == ' ' || txt->cp[end - 1u] == '\t'
                           || txt->cp[end - 1u] == '\r' || txt->cp[end - 1u] == '\n')) {
        end--;
    }
    while (start < end && (txt->cp[start] == ' ' || txt->cp[start] == '\t'
                           || txt->cp[start] == '\r' || txt->cp[start] == '\n')) {
        start++;
    }
    if (end <= start || (end - start) + 1u > out_cap) {
        return -1;
    }
    for (i = start; i < end; i++) {
        uint32_t cp = txt->cp[i];
        if (cp < 0x20u || cp > 0x7Eu) {
            return -1;
        }
        out[j++] = (char)toupper((int)cp);
    }
    out[j] = '\0';
    return is_safe_obj_name(out) ? 0 : -1;
}

static int ensure_dir_recursive(const char *path, char *err, size_t err_size)
{
    char buf[1024];
    size_t len, i;
    struct stat st;

    if (path == NULL || path[0] == '\0') {
        seterr(err, err_size, "lib: empty destination directory");
        return -1;
    }
    len = strlen(path);
    if (len >= sizeof(buf)) {
        seterr(err, err_size, "lib: destination directory path too long");
        return -1;
    }
    memcpy(buf, path, len + 1u);
    while (len > 1u && buf[len - 1u] == '/') {
        buf[--len] = '\0';
    }
    for (i = 1u; i < len; i++) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            if (mkdir(buf, 0755) != 0 && errno != EEXIST) {
                seterr(err, err_size, "lib: cannot create directory %s: %s",
                       buf, strerror(errno));
                return -1;
            }
            buf[i] = '/';
        }
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST) {
        seterr(err, err_size, "lib: cannot create directory %s: %s",
               buf, strerror(errno));
        return -1;
    }
    if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode)) {
        seterr(err, err_size, "lib: %s is not a directory", path);
        return -1;
    }
    return 0;
}

static int write_file_atomic(const char *path, const uint8_t *data, size_t size,
                             char *err, size_t err_size)
{
    char tmp_path[1100];
    int fd;
    size_t written = 0;

    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path)
            >= (int)sizeof(tmp_path)) {
        seterr(err, err_size, "lib: output path too long: %s", path);
        return -1;
    }
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        seterr(err, err_size, "lib: cannot create %s: %s",
               tmp_path, strerror(errno));
        return -1;
    }
    while (written < size) {
        ssize_t n = write(fd, data + written, size - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            seterr(err, err_size, "lib: write failed on %s: %s",
                   tmp_path, strerror(errno));
            close(fd);
            (void)unlink(tmp_path);
            return -1;
        }
        written += (size_t)n;
    }
    if (fsync(fd) != 0) {
        seterr(err, err_size, "lib: fsync failed on %s: %s",
               tmp_path, strerror(errno));
        close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    if (close(fd) != 0) {
        seterr(err, err_size, "lib: close failed on %s: %s",
               tmp_path, strerror(errno));
        (void)unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        seterr(err, err_size, "lib: rename %s -> %s failed: %s",
               tmp_path, path, strerror(errno));
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
}

static int savf_is_dspf_item(const IbmiSavf *savf, const IbmiSavfItem *it,
                             char *name_out, size_t name_cap)
{
    const uint8_t *raw;
    if (it->item_type != 0x1901u || it->length < 0x2400u) {
        return 0;
    }
    if (it->offset > savf->logical_size
            || it->length > savf->logical_size - it->offset) {
        return 0;
    }
    raw = savf->logical + it->offset;
    if (lib_be16(raw + 0x2000u) != 0x4200u
            || lib_be16(raw + 0x2002u) != 0x4000u) {
        return 0;
    }
    if (name_out != NULL && name_cap > 0) {
        if (decode_ebcdic_ident_upper(raw + 0x1024u, 10u,
                                      name_out, name_cap) != 0) {
            if (decode_savf_text_upper(&it->name, name_out, name_cap) != 0) {
                return 0;
            }
        }
    }
    return 1;
}

static int savf_has_standalone_1901(const IbmiSavf *savf, const char *upper_name)
{
    size_t i;
    for (i = 0; i < savf->nitems; i++) {
        char nm[32];
        if (savf->items[i].item_type != 0x1901u) {
            continue;
        }
        if (decode_savf_text_upper(&savf->items[i].name, nm, sizeof(nm)) == 0
                && strcmp(nm, upper_name) == 0) {
            return 1;
        }
    }
    return 0;
}

static int write_dtaara_restored(const char *dest_dir, const char *name,
                                 const uint8_t *raw, size_t raw_len,
                                 char *err, size_t err_size)
{
    IbmiDtaara da;
    char out_path[1024];

    if (ibmi_dtaara_parse(raw, raw_len, &da, err, err_size) != 0) {
        return -1;
    }
    if (snprintf(out_path, sizeof(out_path), "%s/%s.dtaara", dest_dir, name)
            >= (int)sizeof(out_path)) {
        seterr(err, err_size, "lib: *DTAARA output path too long for %s", name);
        return -1;
    }
    if (da.type == IBMI_DTAARA_DEC && da.digits <= 15u) {
        int64_t val = 0;
        size_t n_nibbles = (size_t)da.length * 2u;
        size_t start = n_nibbles - (size_t)da.digits - 1u;
        size_t k;
        uint8_t sign;
        char line[96];
        int n;

        for (k = 0; k < da.digits; k++) {
            size_t idx = start + k;
            uint8_t d = (idx & 1u) ? (uint8_t)(da.value[idx / 2u] & 0x0Fu)
                                   : (uint8_t)(da.value[idx / 2u] >> 4);
            val = val * 10 + (int64_t)d;
        }
        sign = (uint8_t)(da.value[da.length - 1u] & 0x0Fu);
        if (sign == 0xBu || sign == 0xDu) {
            val = -val;
        }
        n = snprintf(line, sizeof(line), "PACKED:%u:%u:%" PRId64 "\n",
                     (unsigned)da.digits, (unsigned)da.decimals, val);
        if (n <= 0 || (size_t)n >= sizeof(line)) {
            seterr(err, err_size, "lib: format overflow for *DTAARA %s", name);
            return -1;
        }
        return write_file_atomic(out_path, (const uint8_t *)line, (size_t)n,
                                 err, err_size);
    }
    return write_file_atomic(out_path, raw, raw_len, err, err_size);
}

typedef struct {
    char name[32];
    int logical;
    const uint8_t *fd_bytes;
    size_t fd_len;
} SavfDbEntry;

static int collect_savf_db_entries(const IbmiSavf *savf,
                                   SavfDbEntry **entries_out,
                                   size_t *count_out,
                                   char *err, size_t err_size)
{
    SavfDbEntry *list = NULL;
    size_t count = 0, cap = 0, i;

    *entries_out = NULL;
    *count_out = 0;

    for (i = 0; i < savf->nitems; i++) {
        const IbmiSavfItem *it = &savf->items[i];
        const uint8_t *qsr;
        size_t qlen;
        uint32_t nobj, j;

        if (it->item_type != 0x19DBu) {
            continue;
        }
        if (it->offset > savf->logical_size
                || it->length > savf->logical_size - it->offset
                || it->length < 0x2070u) {
            free(list);
            seterr(err, err_size, "lib: corrupt QSRDSSPC.1 space in SAVF");
            return -1;
        }
        qsr = savf->logical + it->offset;
        qlen = (size_t)it->length;
        nobj = lib_be32(qsr + 0x202Au);
        if ((size_t)nobj > (qlen - 0x2070u) / 0x97u) {
            free(list);
            seterr(err, err_size, "lib: corrupt QSRDSSPC.1 entry count in SAVF");
            return -1;
        }
        for (j = 0; j < nobj; j++) {
            size_t eoff = 0x2070u + (size_t)j * 0x97u;
            char nm[32];
            uint32_t d0, d1;
            const uint8_t *fd;
            size_t k;
            int dup = 0;

            if (lib_be16(qsr + eoff + 0x1Eu) != 0x1901u) {
                continue;
            }
            if (decode_ebcdic_ident_upper(qsr + eoff, 30u, nm, sizeof(nm)) != 0) {
                continue;
            }
            if (savf_has_standalone_1901(savf, nm)) {
                continue;
            }
            d0 = lib_be32(qsr + eoff + 0x47u);
            d1 = lib_be32(qsr + eoff + 0x4Bu);
            if (d0 >= d1 || d1 > qlen - 0x2000u || (size_t)(d1 - d0) < 0x3A0u) {
                continue;
            }
            fd = qsr + 0x2000u + d0;
            /* Filter to single-format PF/LF database descriptors (skip SQL
             * views and multi-format device descriptors). */
            if ((fd[0x40] & 0xDDu) != 0xC0u || fd[0x1D] != 0x9Cu
                    || (fd[0x1F] != 0x40u && fd[0x1F] != 0x10u)
                    || fd[0x1C] != 0xFFu || fd[0x47] != 1u) {
                continue;
            }
            for (k = 0; k < count; k++) {
                if (strcmp(list[k].name, nm) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (dup) {
                continue;
            }
            if (count == cap) {
                size_t ncap = cap == 0 ? 16u : cap * 2u;
                SavfDbEntry *grown = realloc(list, ncap * sizeof(*list));
                if (grown == NULL) {
                    free(list);
                    seterr(err, err_size, "lib: out of memory listing DB files");
                    return -1;
                }
                list = grown;
                cap = ncap;
            }
            memset(&list[count], 0, sizeof(list[count]));
            snprintf(list[count].name, sizeof(list[count].name), "%s", nm);
            list[count].logical = (fd[0x40] & 0x20u) != 0u ? 1 : 0;
            list[count].fd_bytes = fd;
            list[count].fd_len = (size_t)(d1 - d0);
            count++;
        }
    }

    *entries_out = list;
    *count_out = count;
    return 0;
}

static int restore_one_pf(const IbmiSavf *savf, const SavfDbEntry *ent,
                          const char *dest_dir, uint64_t *rows_out,
                          char *err, size_t err_size)
{
    IbmiSavfDbFile *db;
    char store_path[1024];
    int rc;

    *rows_out = 0;
    db = (IbmiSavfDbFile *)calloc(1u, sizeof(*db));
    if (db == NULL) {
        seterr(err, err_size, "lib: out of memory restoring PF %s", ent->name);
        return -1;
    }
    rc = ibmi_savf_parse_db_file(savf, ent->name, db, err, err_size);
    if (rc != 0) {
        free(db);
        return rc > 0 ? 0 : -1;
    }
    sha256_hex(ent->fd_bytes, ent->fd_len, db->layout.dds_sha256);
    if (snprintf(store_path, sizeof(store_path), "%s/%s", dest_dir, ent->name)
            >= (int)sizeof(store_path)) {
        ibmi_savf_db_file_free(db);
        free(db);
        seterr(err, err_size, "lib: PF store path too long for %s", ent->name);
        return -1;
    }
    if (ibmi_store_create_with_provenance(&db->layout, store_path,
                                          "native-verified-layout",
                                          err, err_size) != 0) {
        ibmi_savf_db_file_free(db);
        free(db);
        return -1;
    }
    if (db->active_count > 0u) {
        IbmiStore *store = NULL;
        IbmiStoreStatus st;
        const uint8_t *import_buf = db->records;
        uint8_t *compacted = NULL;

        if (db->active_count < db->record_count) {
            size_t r, dst_idx = 0;
            size_t rlen = db->layout.record_length;
            if (db->active_count > SIZE_MAX / rlen) {
                ibmi_savf_db_file_free(db);
                free(db);
                seterr(err, err_size, "lib: PF %s row buffer overflow",
                       ent->name);
                return -1;
            }
            compacted = malloc(db->active_count * rlen);
            if (compacted == NULL) {
                ibmi_savf_db_file_free(db);
                free(db);
                seterr(err, err_size, "lib: out of memory compacting PF %s",
                       ent->name);
                return -1;
            }
            for (r = 0; r < db->record_count; r++) {
                if (db->deleted != NULL && db->deleted[r]) {
                    continue;
                }
                memcpy(compacted + dst_idx * rlen, db->records + r * rlen, rlen);
                dst_idx++;
            }
            import_buf = compacted;
        }

        st = ibmi_store_open(store_path, IBMI_STORE_OUTPUT, &store,
                             err, err_size);
        if (st != IBMI_STORE_OK) {
            free(compacted);
            ibmi_savf_db_file_free(db);
            free(db);
            return -1;
        }
        st = ibmi_store_import_records(store, import_buf, db->active_count);
        free(compacted);
        if (st != IBMI_STORE_OK) {
            ibmi_store_close(store);
            ibmi_savf_db_file_free(db);
            free(db);
            seterr(err, err_size, "lib: import failed for PF %s (%s)",
                   ent->name, ibmi_store_status_name(st));
            return -1;
        }
        st = ibmi_store_close(store);
        if (st != IBMI_STORE_OK) {
            ibmi_savf_db_file_free(db);
            free(db);
            seterr(err, err_size, "lib: close failed for PF %s (%s)",
                   ent->name, ibmi_store_status_name(st));
            return -1;
        }
    }
    *rows_out = db->active_count;
    ibmi_savf_db_file_free(db);
    free(db);
    return 0;
}

static int restore_one_lf(const IbmiSavf *savf, const SavfDbEntry *ent,
                          const char *dest_dir, int *restored_out,
                          char *err, size_t err_size)
{
    IbmiSavfDbFile *db;
    char pf_manifest[1056];
    char store_path[1024];
    int rc;

    *restored_out = 0;
    db = (IbmiSavfDbFile *)calloc(1u, sizeof(*db));
    if (db == NULL) {
        seterr(err, err_size, "lib: out of memory restoring LF %s", ent->name);
        return -1;
    }
    rc = ibmi_savf_parse_db_file(savf, ent->name, db, err, err_size);
    if (rc != 0) {
        free(db);
        return rc > 0 ? 0 : -1;
    }
    if (db->layout.physical_file[0] == '\0') {
        ibmi_savf_db_file_free(db);
        free(db);
        return 0;
    }
    if (!is_safe_obj_name(db->layout.physical_file)) {
        ibmi_savf_db_file_free(db);
        free(db);
        seterr(err, err_size, "lib: unsafe physical file name in LF %s",
               ent->name);
        return -1;
    }
    if (snprintf(pf_manifest, sizeof(pf_manifest), "%s/%s/manifest.json",
                 dest_dir, db->layout.physical_file) >= (int)sizeof(pf_manifest)) {
        ibmi_savf_db_file_free(db);
        free(db);
        seterr(err, err_size, "lib: PF manifest path too long for LF %s",
               ent->name);
        return -1;
    }
    if (!file_is_regular(pf_manifest)) {
        ibmi_savf_db_file_free(db);
        free(db);
        return 0;
    }
    sha256_hex(ent->fd_bytes, ent->fd_len, db->layout.dds_sha256);
    if (snprintf(store_path, sizeof(store_path), "%s/%s", dest_dir, ent->name)
            >= (int)sizeof(store_path)) {
        ibmi_savf_db_file_free(db);
        free(db);
        seterr(err, err_size, "lib: LF store path too long for %s", ent->name);
        return -1;
    }
    if (ibmi_store_create_with_provenance(&db->layout, store_path,
                                          "native-verified-layout",
                                          err, err_size) != 0) {
        ibmi_savf_db_file_free(db);
        free(db);
        return -1;
    }
    *restored_out = 1;
    ibmi_savf_db_file_free(db);
    free(db);
    return 0;
}

int ibmi_lib_restore_savf(const char *savf_path, const char *dest_dir,
                          IbmiRestoreReport *report,
                          char *err, size_t err_size)
{
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    IbmiSavf savf;
    char savf_err[IBMI_ERR_MAX];
    IbmiRestoreReport rep;
    SavfDbEntry *db_entries = NULL;
    size_t db_count = 0, i;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    memset(&rep, 0, sizeof(rep));
    if (report != NULL) {
        memset(report, 0, sizeof(*report));
    }
    if (savf_path == NULL || savf_path[0] == '\0'
            || dest_dir == NULL || dest_dir[0] == '\0') {
        seterr(err, err_size, "lib: invalid restore arguments");
        return -1;
    }
    if (ensure_dir_recursive(dest_dir, err, err_size) != 0) {
        return -1;
    }
    if (read_whole_file(savf_path, &raw, &raw_size, err, err_size) != 0) {
        return -1;
    }
    memset(&savf, 0, sizeof(savf));
    savf_err[0] = '\0';
    if (ibmi_savf_parse(raw, raw_size, &savf, savf_err, sizeof(savf_err)) != 0) {
        free(raw);
        seterr(err, err_size, "lib: %s: %s", savf_path, savf_err);
        return -1;
    }
    free(raw);

    /* Restore standalone *PGM, *SRVPGM, *FILE(DSPF), and *DTAARA items. */
    for (i = 0; i < savf.nitems; i++) {
        const IbmiSavfItem *it = &savf.items[i];
        const uint8_t *bytes;
        size_t len;
        char name[32];
        char out_path[1024];

        if (it->offset > savf.logical_size
                || it->length > savf.logical_size - it->offset) {
            ibmi_savf_free(&savf);
            seterr(err, err_size, "lib: SAVF item %zu out of bounds", i);
            return -1;
        }
        bytes = savf.logical + it->offset;
        len = (size_t)it->length;

        if ((it->item_type >> 8) == 0x02u && (it->item_type & 0xFFu) != 0x03u) {
            if (decode_savf_text_upper(&it->name, name, sizeof(name)) != 0) {
                continue;
            }
            if (snprintf(out_path, sizeof(out_path), "%s/%s.pgm.obj",
                         dest_dir, name) >= (int)sizeof(out_path)) {
                ibmi_savf_free(&savf);
                seterr(err, err_size, "lib: output path too long for *PGM %s", name);
                return -1;
            }
            if (write_file_atomic(out_path, bytes, len, err, err_size) != 0) {
                ibmi_savf_free(&savf);
                return -1;
            }
            rep.pgms++;
        } else if (it->item_type == 0x0203u) {
            if (decode_savf_text_upper(&it->name, name, sizeof(name)) != 0) {
                continue;
            }
            if (snprintf(out_path, sizeof(out_path), "%s/%s.srvpgm.obj",
                         dest_dir, name) >= (int)sizeof(out_path)) {
                ibmi_savf_free(&savf);
                seterr(err, err_size, "lib: output path too long for *SRVPGM %s", name);
                return -1;
            }
            if (write_file_atomic(out_path, bytes, len, err, err_size) != 0) {
                ibmi_savf_free(&savf);
                return -1;
            }
            rep.srvpgms++;
        } else if (savf_is_dspf_item(&savf, it, name, sizeof(name))) {
            if (snprintf(out_path, sizeof(out_path), "%s/%s.dspf.obj",
                         dest_dir, name) >= (int)sizeof(out_path)) {
                ibmi_savf_free(&savf);
                seterr(err, err_size, "lib: output path too long for DSPF %s", name);
                return -1;
            }
            if (write_file_atomic(out_path, bytes, len, err, err_size) != 0) {
                ibmi_savf_free(&savf);
                return -1;
            }
            rep.dspfs++;
        } else if (it->item_type == 0x190Au) {
            if (decode_savf_text_upper(&it->name, name, sizeof(name)) != 0) {
                continue;
            }
            if (write_dtaara_restored(dest_dir, name, bytes, len,
                                      err, err_size) != 0) {
                ibmi_savf_free(&savf);
                return -1;
            }
            rep.dtaaras++;
        }
    }

    /* Enumerate database *FILE (PF / LF) descriptors from QSRDSSPC.1 spaces. */
    if (collect_savf_db_entries(&savf, &db_entries, &db_count,
                                err, err_size) != 0) {
        ibmi_savf_free(&savf);
        return -1;
    }

    /* Pass 1: Physical Files (PF) with decoded dataspace rows. */
    for (i = 0; i < db_count; i++) {
        uint64_t rows = 0;
        char werr[256];
        if (db_entries[i].logical) {
            continue;
        }
        werr[0] = '\0';
        if (restore_one_pf(&savf, &db_entries[i], dest_dir, &rows,
                           werr, sizeof(werr)) != 0) {
            rep.skipped++;
            if (rep.warning_count < IBMI_RESTORE_MAX_WARNINGS) {
                snprintf(rep.warnings[rep.warning_count++],
                         sizeof(rep.warnings[0]), "skipped PF %.31s: %.200s",
                         db_entries[i].name, werr[0] ? werr : "unsupported format");
            }
            continue;
        }
        rep.pfs++;
        rep.total_rows += rows;
    }

    /* Pass 2: Logical Files (LF) referencing sibling PFs in dest_dir. */
    for (i = 0; i < db_count; i++) {
        int restored = 0;
        char werr[256];
        if (!db_entries[i].logical) {
            continue;
        }
        werr[0] = '\0';
        if (restore_one_lf(&savf, &db_entries[i], dest_dir, &restored,
                           werr, sizeof(werr)) != 0) {
            rep.skipped++;
            if (rep.warning_count < IBMI_RESTORE_MAX_WARNINGS) {
                snprintf(rep.warnings[rep.warning_count++],
                         sizeof(rep.warnings[0]), "skipped LF %.31s: %.200s",
                         db_entries[i].name, werr[0] ? werr : "unsupported format");
            }
            continue;
        }
        if (restored) {
            rep.lfs++;
        }
    }

    free(db_entries);
    ibmi_savf_free(&savf);
    if (report != NULL) {
        *report = rep;
    }
    return 0;
}

typedef struct {
    IbmiObjInfo *items;
    size_t count;
    size_t cap;
} ObjList;

static int obj_list_push(ObjList *list, const char *name, IbmiObjKind kind,
                         uint64_t size_bytes, uint64_t record_count,
                         char *err, size_t err_size)
{
    IbmiObjInfo *dst;
    if (list->count == list->cap) {
        size_t ncap = list->cap == 0 ? 32u : list->cap * 2u;
        IbmiObjInfo *grown = realloc(list->items, ncap * sizeof(*list->items));
        if (grown == NULL) {
            seterr(err, err_size, "lib: out of memory listing objects");
            return -1;
        }
        list->items = grown;
        list->cap = ncap;
    }
    dst = &list->items[list->count++];
    memset(dst, 0, sizeof(*dst));
    if (upper_copy(name, dst->name, sizeof(dst->name)) != 0) {
        snprintf(dst->name, sizeof(dst->name), "%.*s",
                 (int)(sizeof(dst->name) - 1u), name);
    }
    dst->kind = kind;
    dst->size_bytes = size_bytes;
    dst->record_count = record_count;
    return 0;
}

static int cmp_obj_info(const void *a, const void *b)
{
    const IbmiObjInfo *oa = (const IbmiObjInfo *)a;
    const IbmiObjInfo *ob = (const IbmiObjInfo *)b;
    int c = strcmp(oa->name, ob->name);
    if (c != 0) {
        return c;
    }
    return (int)oa->kind - (int)ob->kind;
}

static int list_objects_in_savf(const char *savf_path, ObjList *list,
                                char *err, size_t err_size)
{
    uint8_t *raw = NULL;
    size_t raw_size = 0;
    IbmiSavf savf;
    char savf_err[IBMI_ERR_MAX];
    SavfDbEntry *db_entries = NULL;
    size_t db_count = 0, i;

    if (read_whole_file(savf_path, &raw, &raw_size, err, err_size) != 0) {
        return -1;
    }
    memset(&savf, 0, sizeof(savf));
    savf_err[0] = '\0';
    if (ibmi_savf_parse(raw, raw_size, &savf, savf_err, sizeof(savf_err)) != 0) {
        free(raw);
        seterr(err, err_size, "lib: %s: %s", savf_path, savf_err);
        return -1;
    }
    free(raw);

    for (i = 0; i < savf.nitems; i++) {
        const IbmiSavfItem *it = &savf.items[i];
        char name[32];

        if ((it->item_type >> 8) == 0x02u && (it->item_type & 0xFFu) != 0x03u) {
            if (decode_savf_text_upper(&it->name, name, sizeof(name)) == 0) {
                if (obj_list_push(list, name, IBMI_OBJ_PGM,
                                  it->length, 0, err, err_size) != 0) {
                    ibmi_savf_free(&savf);
                    return -1;
                }
            }
        } else if (it->item_type == 0x0203u) {
            if (decode_savf_text_upper(&it->name, name, sizeof(name)) == 0) {
                if (obj_list_push(list, name, IBMI_OBJ_SRVPGM,
                                  it->length, 0, err, err_size) != 0) {
                    ibmi_savf_free(&savf);
                    return -1;
                }
            }
        } else if (savf_is_dspf_item(&savf, it, name, sizeof(name))) {
            if (obj_list_push(list, name, IBMI_OBJ_FILE_DSPF,
                              it->length, 0, err, err_size) != 0) {
                ibmi_savf_free(&savf);
                return -1;
            }
        } else if (it->item_type == 0x190Au) {
            if (decode_savf_text_upper(&it->name, name, sizeof(name)) == 0) {
                if (obj_list_push(list, name, IBMI_OBJ_DTAARA,
                                  it->length, 0, err, err_size) != 0) {
                    ibmi_savf_free(&savf);
                    return -1;
                }
            }
        }
    }

    if (collect_savf_db_entries(&savf, &db_entries, &db_count,
                                err, err_size) != 0) {
        ibmi_savf_free(&savf);
        return -1;
    }
    {
        IbmiSavfDbFile *db = (IbmiSavfDbFile *)calloc(1u, sizeof(*db));
        if (db == NULL) {
            free(db_entries);
            ibmi_savf_free(&savf);
            seterr(err, err_size, "lib: out of memory");
            return -1;
        }
        for (i = 0; i < db_count; i++) {
            char dberr[256];
            int rc;
            uint64_t sz, rows;

            dberr[0] = '\0';
            rc = ibmi_savf_parse_db_file(&savf, db_entries[i].name, db,
                                         dberr, sizeof(dberr));
            if (rc != 0) {
                continue;
            }
            if (db->layout.logical && db->layout.physical_file[0] != '\0') {
                (void)ibmi_savf_parse_dataspace_rows(&savf, db->layout.physical_file,
                                                     &db->layout, db,
                                                     dberr, sizeof(dberr));
            }
            rows = db->active_count;
            sz = rows * (uint64_t)db->layout.record_length;
            if (sz == 0) {
                sz = (uint64_t)db_entries[i].fd_len;
            }
            rc = obj_list_push(list, db_entries[i].name,
                               db->layout.logical ? IBMI_OBJ_FILE_LF : IBMI_OBJ_FILE_PF,
                               sz, rows, err, err_size);
            ibmi_savf_db_file_free(db);
            if (rc != 0) {
                free(db);
                free(db_entries);
                ibmi_savf_free(&savf);
                return -1;
            }
        }
        free(db);
    }

    free(db_entries);
    ibmi_savf_free(&savf);
    return 0;
}

typedef struct {
    const char *suffix;
    IbmiObjKind kind;
} DirObjSuffixSpec;

static const DirObjSuffixSpec dir_obj_suffixes[] = {
    { ".pgm.obj",    IBMI_OBJ_PGM       },
    { ".srvpgm.obj", IBMI_OBJ_SRVPGM    },
    { ".pgm.so",     IBMI_OBJ_PGM_SO    },
    { ".srvpgm.so",  IBMI_OBJ_SRVPGM_SO },
    { ".dspf.obj",   IBMI_OBJ_FILE_DSPF },
    { ".dspf.dds",   IBMI_OBJ_FILE_DSPF },
    { ".dspf",       IBMI_OBJ_FILE_DSPF },
    { ".dtaara",     IBMI_OBJ_DTAARA    },
};

static int classify_plain_obj_file(const char *path, IbmiObjKind *kind_out)
{
    uint8_t hdr[0x24];
    FILE *f = fopen(path, "rb");
    size_t n;
    if (f == NULL) {
        return -1;
    }
    n = fread(hdr, 1, sizeof(hdr), f);
    fclose(f);
    if (n < sizeof(hdr)) {
        return -1;
    }
    if (hdr[0x22] == 0x02u) {
        *kind_out = (hdr[0x23] == 0x03u) ? IBMI_OBJ_SRVPGM : IBMI_OBJ_PGM;
        return 0;
    }
    if (hdr[0x22] == 0x19u && hdr[0x23] == 0x0Au) {
        *kind_out = IBMI_OBJ_DTAARA;
        return 0;
    }
    return -1;
}

static int list_objects_in_dir(const char *dir_path, ObjList *list,
                               char *err, size_t err_size)
{
    DIR *dir;
    struct dirent *ent;

    dir = opendir(dir_path);
    if (dir == NULL) {
        seterr(err, err_size, "lib: cannot open directory %s: %s",
               dir_path, strerror(errno));
        return -1;
    }
    while ((ent = readdir(dir)) != NULL) {
        const char *dname = ent->d_name;
        char full_path[1024];
        struct stat st;

        if (dname[0] == '.' || ends_with_ci(dname, ".lock")
                || ends_with_ci(dname, ".tmp")) {
            continue;
        }
        if (snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, dname)
                >= (int)sizeof(full_path)) {
            continue;
        }
        if (stat(full_path, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            char manifest[1056];
            IbmiStore *store = NULL;
            IbmiStoreStatus s_rc;
            const IbmiStoreLayout *l;
            uint64_t rows, sz;

            if (snprintf(manifest, sizeof(manifest), "%s/manifest.json",
                         full_path) >= (int)sizeof(manifest)
                    || !file_is_regular(manifest)) {
                continue;
            }
            s_rc = ibmi_store_open(full_path, IBMI_STORE_INPUT, &store,
                                   err, err_size);
            if (s_rc != IBMI_STORE_OK) {
                closedir(dir);
                return -1;
            }
            l = ibmi_store_layout(store);
            rows = ibmi_store_record_count(store);
            sz = rows * (uint64_t)l->record_length + ibmi_store_index_size(store);
            if (obj_list_push(list, l->name,
                              l->logical ? IBMI_OBJ_FILE_LF : IBMI_OBJ_FILE_PF,
                              sz, rows, err, err_size) != 0) {
                ibmi_store_close(store);
                closedir(dir);
                return -1;
            }
            ibmi_store_close(store);
        } else if (S_ISREG(st.st_mode)) {
            size_t s;
            int matched = 0;

            for (s = 0; s < sizeof(dir_obj_suffixes) / sizeof(dir_obj_suffixes[0]); s++) {
                const char *suf = dir_obj_suffixes[s].suffix;
                if (ends_with_ci(dname, suf)) {
                    size_t stem_len = strlen(dname) - strlen(suf);
                    char stem[32];
                    if (stem_len > 0 && stem_len < sizeof(stem)) {
                        memcpy(stem, dname, stem_len);
                        stem[stem_len] = '\0';
                        if (obj_list_push(list, stem, dir_obj_suffixes[s].kind,
                                          (uint64_t)st.st_size, 0,
                                          err, err_size) != 0) {
                            closedir(dir);
                            return -1;
                        }
                    }
                    matched = 1;
                    break;
                }
            }
            if (!matched && ends_with_ci(dname, ".obj")) {
                IbmiObjKind kind = IBMI_OBJ_PGM;
                size_t stem_len = strlen(dname) - 4u;
                char stem[32];
                if (stem_len > 0 && stem_len < sizeof(stem)
                        && classify_plain_obj_file(full_path, &kind) == 0) {
                    memcpy(stem, dname, stem_len);
                    stem[stem_len] = '\0';
                    if (obj_list_push(list, stem, kind,
                                      (uint64_t)st.st_size, 0,
                                      err, err_size) != 0) {
                        closedir(dir);
                        return -1;
                    }
                }
            }
        }
    }
    closedir(dir);
    return 0;
}

int ibmi_lib_list_objects(const char *lib_path, IbmiObjInfo *out,
                          size_t max_out, size_t *count_out,
                          char *err, size_t err_size)
{
    struct stat st;
    ObjList list;
    int rc;
    size_t ncopy;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (count_out != NULL) {
        *count_out = 0;
    }
    if (lib_path == NULL || lib_path[0] == '\0' || count_out == NULL
            || (max_out > 0 && out == NULL)) {
        seterr(err, err_size, "lib: invalid list-objects arguments");
        return -1;
    }
    if (stat(lib_path, &st) != 0) {
        seterr(err, err_size, "lib: cannot stat %s: %s",
               lib_path, strerror(errno));
        return -1;
    }
    memset(&list, 0, sizeof(list));
    if (S_ISDIR(st.st_mode)) {
        rc = list_objects_in_dir(lib_path, &list, err, err_size);
    } else if (S_ISREG(st.st_mode)) {
        rc = list_objects_in_savf(lib_path, &list, err, err_size);
    } else {
        seterr(err, err_size, "lib: %s must be a directory or .savf file",
               lib_path);
        return -1;
    }
    if (rc != 0) {
        free(list.items);
        return -1;
    }
    if (list.count > 1u) {
        qsort(list.items, list.count, sizeof(*list.items), cmp_obj_info);
    }
    ncopy = list.count < max_out ? list.count : max_out;
    if (ncopy > 0) {
        memcpy(out, list.items, ncopy * sizeof(*out));
    }
    *count_out = list.count;
    free(list.items);
    return 0;
}
