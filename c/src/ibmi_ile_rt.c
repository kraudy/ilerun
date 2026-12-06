/* Stateless ILE RPGLE / SQLRPGLE Native Linux Runtime Helpers (`libibmi.a`).
 *
 * Pure C11, ZERO PowerPC-AS headers/symbols, ZERO hidden process-global
 * mutable state. Hot record, key, string, decimal, and date helpers are
 * 100% stack-only (zero heap allocations).
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_ile_rt.h"
#include "ibmi_build.h"
#include "ibmi_savf_dspf.h"
#include "ebcdic_tables.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Shared Internal Utilities (zero global mutable state)
 * ========================================================================= */

static void rt_seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0u) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
}

static int rt_eq_ci(const char *a, const char *b)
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

static void rt_copy_trunc(char *dst, size_t cap, const char *src)
{
    size_t i = 0u;
    if (dst == NULL || cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && i + 1u < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void rt_upper_copy(const char *src, char *dst, size_t cap)
{
    size_t i = 0;
    if (dst == NULL || cap == 0u) {
        return;
    }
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

static int rt_has_explicit_lib(const char *lib_hint)
{
    return lib_hint != NULL && lib_hint[0] != '\0'
        && !rt_eq_ci(lib_hint, "*LIBL")
        && !rt_eq_ci(lib_hint, "*CURLIB");
}

static int rt_file_is_regular(const char *path)
{
    struct stat st;
    return path != NULL && stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int rt_read_whole_file(const char *path, uint8_t **data_out,
                              size_t *len_out, char *err, size_t err_size)
{
    FILE *fp;
    struct stat st;
    uint8_t *buf;
    size_t sz, nread;

    *data_out = NULL;
    *len_out = 0u;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        rt_seterr(err, err_size, "ile_rt: cannot stat '%s': %s",
                  path, strerror(errno));
        return -1;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > 64u * 1024u * 1024u) {
        rt_seterr(err, err_size, "ile_rt: file '%s' too large", path);
        return -1;
    }
    sz = (size_t)st.st_size;
    fp = fopen(path, "rb");
    if (fp == NULL) {
        rt_seterr(err, err_size, "ile_rt: cannot open '%s': %s",
                  path, strerror(errno));
        return -1;
    }
    buf = (uint8_t *)malloc(sz + 1u);
    if (buf == NULL) {
        fclose(fp);
        rt_seterr(err, err_size, "ile_rt: out of memory reading '%s'", path);
        return -1;
    }
    nread = sz > 0u ? fread(buf, 1u, sz, fp) : 0u;
    fclose(fp);
    if (nread != sz) {
        free(buf);
        rt_seterr(err, err_size, "ile_rt: short read on '%s'", path);
        return -1;
    }
    buf[sz] = '\0';
    *data_out = buf;
    *len_out = sz;
    return 0;
}

static int rt_write_file_atomic(const char *path, const void *data, size_t len,
                                char *err, size_t err_size)
{
    char tmp_path[1024];
    int fd;
    const uint8_t *p = (const uint8_t *)data;
    size_t rem = len;

    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%lx",
                 path, (long)getpid(), (unsigned long)(uintptr_t)&tmp_path)
            >= (int)sizeof(tmp_path)) {
        rt_seterr(err, err_size, "ile_rt: temp path too long for '%s'", path);
        return -1;
    }
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        rt_seterr(err, err_size, "ile_rt: cannot create '%s': %s",
                  tmp_path, strerror(errno));
        return -1;
    }
    while (rem > 0u) {
        ssize_t w = write(fd, p, rem);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            (void)unlink(tmp_path);
            rt_seterr(err, err_size, "ile_rt: write failed on '%s': %s",
                      tmp_path, strerror(errno));
            return -1;
        }
        p += (size_t)w;
        rem -= (size_t)w;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        rt_seterr(err, err_size, "ile_rt: close failed on '%s': %s",
                  tmp_path, strerror(errno));
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        rt_seterr(err, err_size, "ile_rt: rename failed for '%s': %s",
                  path, strerror(errno));
        return -1;
    }
    return 0;
}

static const char *rt_find_dir_lib(const IbmiJob *job, const char *lib_hint)
{
    size_t i;
    const char *want = NULL;

    if (job == NULL) {
        return NULL;
    }
    if (rt_has_explicit_lib(lib_hint)) {
        want = lib_hint;
    } else if (job->curlib[0] != '\0') {
        want = job->curlib;
    }
    if (want != NULL && rt_eq_ci(want, "QTEMP") && job->qtemp_dir[0] != '\0') {
        return job->qtemp_dir;
    }
    if (want != NULL) {
        for (i = 0; i < job->libl.count; i++) {
            const IbmiLibEntry *e = &job->libl.entries[i];
            if (e->kind == IBMI_LIB_DIR && e->name[0] != '\0'
                    && rt_eq_ci(e->name, want)) {
                return e->path;
            }
        }
    }
    for (i = 0; i < job->libl.count; i++) {
        const IbmiLibEntry *e = &job->libl.entries[i];
        if (e->kind == IBMI_LIB_DIR) {
            return e->path;
        }
    }
    return NULL;
}

/* =========================================================================
 * 1. Record I/O (`IbmiRpgFile`, `IbmiRpgKeyBuf`)
 * ========================================================================= */

static const IbmiStoreField *rt_find_field(const IbmiStoreLayout *layout,
                                           const char *field_name)
{
    size_t i;
    if (layout == NULL || field_name == NULL || field_name[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < layout->field_count; i++) {
        if (rt_eq_ci(layout->fields[i].name, field_name)) {
            return &layout->fields[i];
        }
    }
    return NULL;
}

static int rt_status_from_store(IbmiStoreStatus st)
{
    switch (st) {
    case IBMI_STORE_OK:            return 0;
    case IBMI_STORE_EOF:           return 11;
    case IBMI_STORE_BOF:           return 11;
    case IBMI_STORE_NOT_FOUND:     return 12;
    case IBMI_STORE_DUPLICATE_KEY: return 1021;
    case IBMI_STORE_LOCKED:        return 1218;
    case IBMI_STORE_NOT_OPEN:      return 1211;
    case IBMI_STORE_BAD_KEY:       return 1299;
    case IBMI_STORE_IO_ERROR:      return 1299;
    }
    return 1299;
}

static int rt_field_is_numeric(IbmiFieldType type)
{
    return type == IBMI_FIELD_PACKED || type == IBMI_FIELD_ZONED
        || type == IBMI_FIELD_BIN;
}

void ibmi_rt_file_init(IbmiRpgFile *f)
{
    if (f == NULL) {
        return;
    }
    memset(f, 0, sizeof(*f));
}

int ibmi_rt_file_open(IbmiJob *job, const char *lib_hint,
                      const char *file_name, IbmiStoreMode mode,
                      IbmiRpgFile *f, char *err, size_t err_size)
{
    IbmiStoreHandle *h = NULL;
    const IbmiStoreLayout *layout;

    if (f == NULL) {
        rt_seterr(err, err_size, "ile_rt: NULL IbmiRpgFile");
        return -1;
    }
    ibmi_rt_file_init(f);
    if (job == NULL || file_name == NULL || file_name[0] == '\0') {
        f->error = 1;
        f->status = 1211;
        rt_seterr(err, err_size, "ile_rt: invalid arguments to file_open");
        return -1;
    }
    if (ibmi_job_open_file(job, lib_hint, file_name, mode, &h,
                           err, err_size) != 0) {
        f->error = 1;
        f->status = 1217;
        return -1;
    }
    layout = ibmi_store_h_layout(h);
    if (layout == NULL || layout->record_length == 0u
            || layout->record_length > IBMI_RT_MAX_REC_LEN) {
        (void)ibmi_job_close_file(job, h);
        f->error = 1;
        f->status = 1217;
        rt_seterr(err, err_size,
                  "ile_rt: file '%s' record length %u exceeds limit %u",
                  file_name, layout != NULL ? layout->record_length : 0u,
                  IBMI_RT_MAX_REC_LEN);
        return -1;
    }
    f->job = job;
    f->handle = h;
    f->layout = layout;
    f->rec_len = layout->record_length;
    f->is_open = 1;
    rt_upper_copy(file_name, f->file_name, sizeof(f->file_name));
    if (lib_hint != NULL && lib_hint[0] != '\0') {
        rt_upper_copy(lib_hint, f->lib_name, sizeof(f->lib_name));
    }
    (void)ibmi_rt_file_clear_rec(f);
    return 0;
}

int ibmi_rt_file_close(IbmiRpgFile *f)
{
    int rc = 0;
    if (f == NULL || !f->is_open) {
        return 0;
    }
    if (f->job != NULL && f->handle != NULL) {
        rc = ibmi_job_close_file(f->job, f->handle);
    }
    f->handle = NULL;
    f->layout = NULL;
    f->is_open = 0;
    f->found = 0;
    f->eof = 0;
    f->equal = 0;
    f->error = (rc != 0);
    f->status = (rc != 0) ? 1216 : 0;
    return rc;
}

int ibmi_rt_file_clear_rec(IbmiRpgFile *f)
{
    size_t i;
    if (f == NULL || !f->is_open || f->layout == NULL) {
        return -1;
    }
    memset(f->rec, 0x40, f->rec_len);
    for (i = 0; i < f->layout->field_count; i++) {
        const IbmiStoreField *fld = &f->layout->fields[i];
        switch (fld->type) {
        case IBMI_FIELD_PACKED:
        case IBMI_FIELD_ZONED:
        case IBMI_FIELD_BIN:
            (void)ibmi_sql_encode_store_field_num(0, f->rec, f->rec_len, fld);
            break;
        case IBMI_FIELD_VARCHAR:
            (void)ibmi_sql_encode_store_field_str("", 0u, f->rec, f->rec_len, fld);
            break;
        case IBMI_FIELD_DATE:
            if (fld->length == 10u) {
                (void)ibmi_sql_ascii_to_cp037("0001-01-01", 10u,
                                              f->rec + fld->offset, 10u);
            }
            break;
        case IBMI_FIELD_TIME:
            if (fld->length == 8u) {
                (void)ibmi_sql_ascii_to_cp037("00.00.00", 8u,
                                              f->rec + fld->offset, 8u);
            }
            break;
        case IBMI_FIELD_TIMESTAMP:
            if (fld->length == 26u) {
                (void)ibmi_sql_ascii_to_cp037("0001-01-01-00.00.00.000000", 26u,
                                              f->rec + fld->offset, 26u);
            }
            break;
        case IBMI_FIELD_CHAR:
        default:
            break;
        }
    }
    return 0;
}

static int rt_key_matches_record(const IbmiStoreLayout *layout,
                                 const uint8_t *rec, uint32_t rec_len,
                                 const IbmiRpgKeyBuf *key)
{
    size_t seg, pos = 0u;
    if (layout == NULL || rec == NULL || key == NULL
            || key->seg_count == 0u || key->seg_count > layout->key_count) {
        return 0;
    }
    for (seg = 0; seg < key->seg_count; seg++) {
        const IbmiStoreField *fld = &layout->fields[layout->keys[seg].field_index];
        if (pos + fld->length > key->len
                || fld->offset + fld->length > rec_len) {
            return 0;
        }
        if (rt_field_is_numeric(fld->type)) {
            int64_t kv = 0, rv = 0;
            IbmiStoreField tmp = *fld;
            tmp.offset = 0u;
            if (ibmi_sql_decode_store_field_num(key->data + pos, fld->length,
                                                &tmp, &kv) != 0
                    || ibmi_sql_decode_store_field_num(rec, rec_len,
                                                       fld, &rv) != 0
                    || kv != rv) {
                return 0;
            }
        } else {
            if (memcmp(key->data + pos, rec + fld->offset, fld->length) != 0) {
                return 0;
            }
        }
        pos += fld->length;
    }
    return 1;
}

int ibmi_rt_file_setll(IbmiRpgFile *f, const IbmiRpgKeyBuf *key)
{
    IbmiStoreStatus st;
    int found = 0, equal = 0;

    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    if (key == NULL || key->error || key->len == 0u) {
        f->found = 0;
        f->equal = 0;
        f->eof = 0;
        f->error = 1;
        f->status = 1299;
        return -1;
    }
    if (f->handle->ops != NULL && f->handle->ops->setll_probe != NULL) {
        st = ibmi_store_h_setll_probe(f->handle, key->data, key->len,
                                      &found, &equal);
        if (st != IBMI_STORE_OK) {
            f->found = 0;
            f->equal = 0;
            f->eof = 0;
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
        f->found = found;
        f->equal = equal;
        f->eof = 0;
        f->error = 0;
        f->status = 0;
        return 0;
    }
    {
        uint8_t peek[IBMI_RT_MAX_REC_LEN];
        st = ibmi_store_h_setll(f->handle, key->data, key->len);
        if (st != IBMI_STORE_OK) {
            f->found = 0;
            f->equal = 0;
            f->eof = 0;
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
        st = ibmi_store_h_read(f->handle, peek, f->rec_len, NULL);
        if (st == IBMI_STORE_OK) {
            f->found = 1;
            f->equal = rt_key_matches_record(f->layout, peek, f->rec_len, key);
        } else {
            f->found = 0;
            f->equal = 0;
        }
        (void)ibmi_store_h_setll(f->handle, key->data, key->len);
    }
    f->eof = 0;
    f->error = 0;
    f->status = 0;
    return 0;
}

int ibmi_rt_file_setgt(IbmiRpgFile *f, const IbmiRpgKeyBuf *key)
{
    IbmiStoreStatus st;
    int found = 0;

    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    if (key == NULL || key->error || key->len == 0u) {
        f->found = 0;
        f->equal = 0;
        f->eof = 0;
        f->error = 1;
        f->status = 1299;
        return -1;
    }
    if (f->handle->ops != NULL && f->handle->ops->setgt_probe != NULL) {
        st = ibmi_store_h_setgt_probe(f->handle, key->data, key->len, &found);
        if (st != IBMI_STORE_OK) {
            f->found = 0;
            f->equal = 0;
            f->eof = 0;
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
        f->found = found;
        f->equal = 0;
        f->eof = 0;
        f->error = 0;
        f->status = 0;
        return 0;
    }
    {
        uint8_t peek[IBMI_RT_MAX_REC_LEN];
        st = ibmi_store_h_setgt(f->handle, key->data, key->len);
        if (st != IBMI_STORE_OK) {
            f->found = 0;
            f->equal = 0;
            f->eof = 0;
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
        st = ibmi_store_h_read(f->handle, peek, f->rec_len, NULL);
        f->found = (st == IBMI_STORE_OK) ? 1 : 0;
        (void)ibmi_store_h_setgt(f->handle, key->data, key->len);
    }
    f->equal = 0;
    f->eof = 0;
    f->error = 0;
    f->status = 0;
    return 0;
}

int ibmi_rt_file_setll_start(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    st = ibmi_store_h_rewind(f->handle);
    if (st != IBMI_STORE_OK) {
        f->found = 0;
        f->equal = 0;
        f->eof = 0;
        f->error = 1;
        f->status = rt_status_from_store(st);
        return -1;
    }
    f->found = (ibmi_store_h_record_count(f->handle) > 0u) ? 1 : 0;
    f->equal = 0;
    f->eof = 0;
    f->error = 0;
    f->status = 0;
    return 0;
}

int ibmi_rt_file_setgt_end(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    if (f == NULL || !f->is_open || f->handle == NULL || f->layout == NULL) {
        return -1;
    }
    if (f->handle->ops != NULL && f->handle->ops->seek_end != NULL) {
        st = ibmi_store_h_seek_end(f->handle);
        if (st != IBMI_STORE_OK) {
            f->found = 0;
            f->equal = 0;
            f->eof = 0;
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
    } else if (f->layout->key_count > 0u) {
        st = ibmi_store_h_setgt_high(f->handle);
        if (st != IBMI_STORE_OK) {
            f->found = 0;
            f->equal = 0;
            f->eof = 0;
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
    } else {
        uint8_t sink[IBMI_RT_MAX_REC_LEN];
        st = ibmi_store_h_rewind(f->handle);
        if (st != IBMI_STORE_OK) {
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
        while ((st = ibmi_store_h_read(f->handle, sink, f->rec_len, NULL))
                == IBMI_STORE_OK) {
        }
        if (st != IBMI_STORE_EOF) {
            f->error = 1;
            f->status = rt_status_from_store(st);
            return -1;
        }
    }
    f->found = 0;
    f->equal = 0;
    f->eof = 0;
    f->error = 0;
    f->status = 0;
    return 0;
}

int ibmi_rt_file_chain(IbmiRpgFile *f, const IbmiRpgKeyBuf *key)
{
    IbmiStoreStatus st;
    uint64_t ord = 0u;

    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    if (key == NULL || key->error || key->len == 0u) {
        f->found = 0;
        f->equal = 0;
        f->error = 1;
        f->status = 1299;
        return -1;
    }
    st = ibmi_store_h_chain(f->handle, key->data, key->len,
                            f->rec, f->rec_len, &ord);
    if (st == IBMI_STORE_OK) {
        f->rrn = ord + 1u;
        f->found = 1;
        f->eof = 0;
        f->error = 0;
        f->status = 0;
        return 0;
    }
    if (st == IBMI_STORE_NOT_FOUND || st == IBMI_STORE_EOF) {
        f->found = 0;
        f->error = 0;
        f->status = 12;
        return 0;
    }
    f->found = 0;
    f->error = 1;
    f->status = rt_status_from_store(st);
    return -1;
}

int ibmi_rt_file_chain_rrn(IbmiRpgFile *f, uint64_t rrn)
{
    IbmiStoreStatus st;
    uint64_t ord = 0u;

    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    if (rrn == 0u) {
        f->found = 0;
        f->equal = 0;
        f->error = 0;
        f->status = 12;
        return 0;
    }
    if (f->handle->ops != NULL && f->handle->ops->chain_rrn != NULL) {
        st = ibmi_store_h_chain_rrn(f->handle, rrn, f->rec, f->rec_len, &ord);
        if (st == IBMI_STORE_OK) {
            f->rrn = ord + 1u;
            f->found = 1;
            f->eof = 0;
            f->equal = 1;
            f->error = 0;
            f->status = 0;
            return 0;
        }
        if (st == IBMI_STORE_EOF || st == IBMI_STORE_NOT_FOUND) {
            f->found = 0;
            f->equal = 0;
            f->error = 0;
            f->status = 12;
            return 0;
        }
        f->found = 0;
        f->equal = 0;
        f->error = 1;
        f->status = rt_status_from_store(st);
        return -1;
    }
    st = ibmi_store_h_rewind(f->handle);
    if (st != IBMI_STORE_OK) {
        f->found = 0;
        f->error = 1;
        f->status = rt_status_from_store(st);
        return -1;
    }
    while ((st = ibmi_store_h_read(f->handle, f->rec, f->rec_len, &ord))
            == IBMI_STORE_OK) {
        if (ord + 1u == rrn) {
            f->rrn = rrn;
            f->found = 1;
            f->eof = 0;
            f->equal = 1;
            f->error = 0;
            f->status = 0;
            return 0;
        }
    }
    if (st == IBMI_STORE_EOF || st == IBMI_STORE_NOT_FOUND) {
        f->found = 0;
        f->equal = 0;
        f->error = 0;
        f->status = 12;
        return 0;
    }
    f->found = 0;
    f->error = 1;
    f->status = rt_status_from_store(st);
    return -1;
}

static int rt_apply_read_status(IbmiRpgFile *f, IbmiStoreStatus st, uint64_t ord)
{
    if (st == IBMI_STORE_OK) {
        f->rrn = ord + 1u;
        f->eof = 0;
        f->found = 1;
        f->error = 0;
        f->status = 0;
        return 0;
    }
    if (st == IBMI_STORE_EOF || st == IBMI_STORE_BOF
            || st == IBMI_STORE_NOT_FOUND) {
        f->eof = 1;
        f->found = 0;
        f->error = 0;
        f->status = 11;
        return 0;
    }
    f->eof = 0;
    f->found = 0;
    f->error = 1;
    f->status = rt_status_from_store(st);
    return -1;
}

int ibmi_rt_file_read(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    uint64_t ord = 0u;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    st = ibmi_store_h_read(f->handle, f->rec, f->rec_len, &ord);
    return rt_apply_read_status(f, st, ord);
}

int ibmi_rt_file_reade(IbmiRpgFile *f, const IbmiRpgKeyBuf *key)
{
    IbmiStoreStatus st;
    uint64_t ord = 0u;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    if (key == NULL || key->len == 0u) {
        return ibmi_rt_file_read(f);
    }
    if (key->error) {
        f->eof = 0;
        f->error = 1;
        f->status = 1299;
        return -1;
    }
    st = ibmi_store_h_reade(f->handle, key->data, key->len,
                            f->rec, f->rec_len, &ord);
    return rt_apply_read_status(f, st, ord);
}

int ibmi_rt_file_readp(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    uint64_t ord = 0u;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    st = ibmi_store_h_readp(f->handle, f->rec, f->rec_len, &ord);
    return rt_apply_read_status(f, st, ord);
}

int ibmi_rt_file_readpe(IbmiRpgFile *f, const IbmiRpgKeyBuf *key)
{
    IbmiStoreStatus st;
    uint64_t ord = 0u;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    if (key == NULL || key->len == 0u) {
        return ibmi_rt_file_readp(f);
    }
    if (key->error) {
        f->eof = 0;
        f->error = 1;
        f->status = 1299;
        return -1;
    }
    st = ibmi_store_h_readpe(f->handle, key->data, key->len,
                             f->rec, f->rec_len, &ord);
    return rt_apply_read_status(f, st, ord);
}

int ibmi_rt_file_write(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    uint64_t ord = 0u;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    st = ibmi_store_h_write(f->handle, f->rec, f->rec_len, &ord);
    if (st == IBMI_STORE_OK) {
        f->rrn = ord + 1u;
        f->error = 0;
        f->status = 0;
        return 0;
    }
    f->error = 1;
    f->status = rt_status_from_store(st);
    return -1;
}

int ibmi_rt_file_update(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    st = ibmi_store_h_update(f->handle, f->rec, f->rec_len);
    if (st == IBMI_STORE_OK) {
        f->error = 0;
        f->status = 0;
        return 0;
    }
    f->error = 1;
    f->status = rt_status_from_store(st);
    return -1;
}

int ibmi_rt_file_delete(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    st = ibmi_store_h_delete_rec(f->handle);
    if (st == IBMI_STORE_OK) {
        f->found = 1;
        f->error = 0;
        f->status = 0;
        return 0;
    }
    if (st == IBMI_STORE_NOT_FOUND) {
        f->found = 0;
        f->error = 1;
        f->status = 1221;
        return -1;
    }
    f->found = 0;
    f->error = 1;
    f->status = rt_status_from_store(st);
    return -1;
}

int ibmi_rt_file_unlock(IbmiRpgFile *f)
{
    IbmiStoreStatus st;
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return -1;
    }
    st = ibmi_store_h_unlock(f->handle);
    if (st == IBMI_STORE_OK) {
        f->error = 0;
        f->status = 0;
        return 0;
    }
    f->error = 1;
    f->status = rt_status_from_store(st);
    return -1;
}

void ibmi_rt_file_set_no_lock(IbmiRpgFile *f, int no_lock)
{
    if (f == NULL || !f->is_open || f->handle == NULL) {
        return;
    }
    (void)ibmi_store_h_set_no_lock(f->handle, no_lock ? 1 : 0);
}

static int rt_decode_field_str_safe(const uint8_t *rec, uint32_t rec_len,
                                    const IbmiStoreField *fld,
                                    char *out, size_t cap)
{
    if (out == NULL || cap == 0u) {
        return -1;
    }
    out[0] = '\0';
    if (rt_field_is_numeric(fld->type)) {
        int64_t v = 0;
        if (ibmi_sql_decode_store_field_num(rec, rec_len, fld, &v) != 0) {
            return -1;
        }
        ibmi_rt_fmt_dec(v, fld->decimals, out, cap);
        return 0;
    }
    if (cap > fld->length) {
        return ibmi_sql_decode_store_field_str(rec, rec_len, fld, out, cap);
    }
    if (fld->length < 4096u) {
        char tmp[4096];
        size_t n;
        if (ibmi_sql_decode_store_field_str(rec, rec_len, fld,
                                            tmp, sizeof(tmp)) != 0) {
            return -1;
        }
        n = strlen(tmp);
        if (n >= cap) {
            n = cap - 1u;
        }
        memcpy(out, tmp, n);
        out[n] = '\0';
        return 0;
    }
    return -1;
}

static int rt_encode_field_str_trunc(const char *src, uint8_t *rec,
                                     uint32_t rec_len,
                                     const IbmiStoreField *fld)
{
    size_t len;
    if (src == NULL) {
        src = "";
    }
    if (rt_field_is_numeric(fld->type)) {
        int64_t v = 0;
        if (ibmi_rt_parse_dec(src, fld->decimals, &v) != 0) {
            return -1;
        }
        return ibmi_sql_encode_store_field_num(v, rec, rec_len, fld);
    }
    len = strlen(src);
    if (fld->type == IBMI_FIELD_VARCHAR) {
        uint32_t max_len = fld->length >= 2u ? fld->length - 2u : 0u;
        if (len > max_len) {
            len = max_len;
        }
    } else if (len > fld->length) {
        len = fld->length;
    }
    return ibmi_sql_encode_store_field_str(src, len, rec, rec_len, fld);
}

static unsigned rt_store_field_digits(const IbmiStoreField *fld)
{
    if (fld->digits > 0u) {
        return fld->digits;
    }
    if (fld->type == IBMI_FIELD_PACKED) {
        return fld->length > 0u ? (fld->length * 2u - 1u) : 0u;
    }
    return fld->length;
}

static int rt_decode_store_field_num128(const uint8_t *rec, uint32_t rec_len,
                                        const IbmiStoreField *fld,
                                        ibmi_i128_t *out)
{
    unsigned digits;
    if (rec == NULL || fld == NULL || out == NULL || fld->offset > rec_len
            || fld->length > rec_len - fld->offset) {
        return -1;
    }
    if (fld->type == IBMI_FIELD_BIN) {
        int64_t v = 0;
        if (ibmi_sql_decode_store_field_num(rec, rec_len, fld, &v) != 0) {
            return -1;
        }
        *out = (ibmi_i128_t)v;
        return 0;
    }
    digits = rt_store_field_digits(fld);
    if (fld->type == IBMI_FIELD_PACKED) {
        return ibmi_rt_packed_decode128(rec + fld->offset, fld->length,
                                        digits, out);
    }
    if (fld->type == IBMI_FIELD_ZONED) {
        if (fld->length != digits) {
            return -1;
        }
        return ibmi_rt_zoned_decode128(rec + fld->offset, digits, out);
    }
    return -1;
}

static int rt_encode_store_field_num128(ibmi_i128_t value, uint8_t *rec,
                                        uint32_t rec_len,
                                        const IbmiStoreField *fld)
{
    unsigned digits;
    if (rec == NULL || fld == NULL || fld->offset > rec_len
            || fld->length > rec_len - fld->offset) {
        return -1;
    }
    if (fld->type == IBMI_FIELD_BIN) {
        if (value < (ibmi_i128_t)INT64_MIN || value > (ibmi_i128_t)INT64_MAX) {
            return -1;
        }
        return ibmi_sql_encode_store_field_num((int64_t)value, rec, rec_len, fld);
    }
    digits = rt_store_field_digits(fld);
    if (fld->type == IBMI_FIELD_PACKED) {
        return ibmi_rt_packed_encode128(value, digits, rec + fld->offset,
                                        fld->length);
    }
    if (fld->type == IBMI_FIELD_ZONED) {
        if (fld->length != digits) {
            return -1;
        }
        return ibmi_rt_zoned_encode128(value, digits, rec + fld->offset);
    }
    return -1;
}

int ibmi_rt_file_get_num128(const IbmiRpgFile *f, const char *field_name,
                            unsigned target_scale, ibmi_i128_t *out_i128)
{
    const IbmiStoreField *fld;
    ibmi_i128_t raw = 0;
    if (out_i128 != NULL) {
        *out_i128 = 0;
    }
    if (f == NULL || !f->is_open || f->layout == NULL || out_i128 == NULL) {
        return -1;
    }
    fld = rt_find_field(f->layout, field_name);
    if (fld == NULL) {
        return -1;
    }
    if (!rt_field_is_numeric(fld->type)) {
        char buf[128];
        if (rt_decode_field_str_safe(f->rec, f->rec_len, fld,
                                     buf, sizeof(buf)) != 0) {
            return -1;
        }
        return ibmi_rt_parse_dec128(buf, target_scale, out_i128);
    }
    if (rt_decode_store_field_num128(f->rec, f->rec_len, fld, &raw) != 0) {
        return -1;
    }
    return ibmi_rt_dec128_rescale(raw, fld->decimals, target_scale, 0,
                                  out_i128) == IBMI_DEC_OK ? 0 : -1;
}

int ibmi_rt_file_set_num128(IbmiRpgFile *f, const char *field_name,
                            ibmi_i128_t val_i128, unsigned src_scale)
{
    const IbmiStoreField *fld;
    ibmi_i128_t scaled = 0;
    if (f == NULL || !f->is_open || f->layout == NULL) {
        return -1;
    }
    fld = rt_find_field(f->layout, field_name);
    if (fld == NULL) {
        return -1;
    }
    if (!rt_field_is_numeric(fld->type)) {
        char buf[64];
        ibmi_rt_fmt_dec128(val_i128, src_scale, buf, sizeof(buf));
        return rt_encode_field_str_trunc(buf, f->rec, f->rec_len, fld);
    }
    if (ibmi_rt_dec128_rescale(val_i128, src_scale, fld->decimals, 0,
                               &scaled) != IBMI_DEC_OK) {
        return -1;
    }
    return rt_encode_store_field_num128(scaled, f->rec, f->rec_len, fld);
}

int ibmi_rt_file_get_num(const IbmiRpgFile *f, const char *field_name,
                         unsigned target_scale, int64_t *out_i64)
{
    const IbmiStoreField *fld;
    int64_t raw = 0;
    if (out_i64 != NULL) {
        *out_i64 = 0;
    }
    if (f == NULL || !f->is_open || f->layout == NULL || out_i64 == NULL) {
        return -1;
    }
    fld = rt_find_field(f->layout, field_name);
    if (fld == NULL) {
        return -1;
    }
    if (!rt_field_is_numeric(fld->type)) {
        char buf[128];
        if (rt_decode_field_str_safe(f->rec, f->rec_len, fld,
                                     buf, sizeof(buf)) != 0) {
            return -1;
        }
        return ibmi_rt_parse_dec(buf, target_scale, out_i64);
    }
    if (ibmi_sql_decode_store_field_num(f->rec, f->rec_len, fld, &raw) != 0) {
        return -1;
    }
    return ibmi_sql_rescale_int64(raw, fld->decimals, target_scale, out_i64);
}

int ibmi_rt_file_set_num(IbmiRpgFile *f, const char *field_name,
                         int64_t val_i64, unsigned src_scale)
{
    const IbmiStoreField *fld;
    int64_t scaled = 0;
    if (f == NULL || !f->is_open || f->layout == NULL) {
        return -1;
    }
    fld = rt_find_field(f->layout, field_name);
    if (fld == NULL) {
        return -1;
    }
    if (!rt_field_is_numeric(fld->type)) {
        char buf[64];
        ibmi_rt_fmt_dec(val_i64, src_scale, buf, sizeof(buf));
        return rt_encode_field_str_trunc(buf, f->rec, f->rec_len, fld);
    }
    if (ibmi_sql_rescale_int64(val_i64, src_scale, fld->decimals, &scaled) != 0) {
        return -1;
    }
    return ibmi_sql_encode_store_field_num(scaled, f->rec, f->rec_len, fld);
}

int ibmi_rt_file_get_str(const IbmiRpgFile *f, const char *field_name,
                         char *out, size_t cap)
{
    const IbmiStoreField *fld;
    if (out != NULL && cap > 0u) {
        out[0] = '\0';
    }
    if (f == NULL || !f->is_open || f->layout == NULL
            || out == NULL || cap == 0u) {
        return -1;
    }
    fld = rt_find_field(f->layout, field_name);
    if (fld == NULL) {
        return -1;
    }
    return rt_decode_field_str_safe(f->rec, f->rec_len, fld, out, cap);
}

int ibmi_rt_file_set_str(IbmiRpgFile *f, const char *field_name,
                         const char *src)
{
    const IbmiStoreField *fld;
    if (f == NULL || !f->is_open || f->layout == NULL) {
        return -1;
    }
    fld = rt_find_field(f->layout, field_name);
    if (fld == NULL) {
        return -1;
    }
    return rt_encode_field_str_trunc(src, f->rec, f->rec_len, fld);
}

void ibmi_rt_key_reset(IbmiRpgKeyBuf *k)
{
    if (k == NULL) {
        return;
    }
    k->len = 0u;
    k->seg_count = 0u;
    k->error = 0;
}

int ibmi_rt_key_add_str(IbmiRpgKeyBuf *k, const IbmiRpgFile *f,
                        const char *src)
{
    const IbmiStoreField *fld;
    IbmiStoreField tmp;
    if (k == NULL || k->error || f == NULL || !f->is_open
            || f->layout == NULL || k->seg_count >= f->layout->key_count) {
        if (k != NULL) {
            k->error = 1;
        }
        return -1;
    }
    fld = &f->layout->fields[f->layout->keys[k->seg_count].field_index];
    if (k->len + fld->length > IBMI_RT_MAX_KEY_LEN) {
        k->error = 1;
        return -1;
    }
    tmp = *fld;
    tmp.offset = 0u;
    if (rt_encode_field_str_trunc(src, k->data + k->len, fld->length,
                                  &tmp) != 0) {
        k->error = 1;
        return -1;
    }
    k->len += fld->length;
    k->seg_count++;
    return 0;
}

int ibmi_rt_key_add_num128(IbmiRpgKeyBuf *k, const IbmiRpgFile *f,
                           ibmi_i128_t val_i128, unsigned src_scale)
{
    const IbmiStoreField *fld;
    IbmiStoreField tmp;
    ibmi_i128_t scaled = 0;

    if (k == NULL || k->error || f == NULL || !f->is_open
            || f->layout == NULL || k->seg_count >= f->layout->key_count) {
        if (k != NULL) {
            k->error = 1;
        }
        return -1;
    }
    fld = &f->layout->fields[f->layout->keys[k->seg_count].field_index];
    if (k->len + fld->length > IBMI_RT_MAX_KEY_LEN) {
        k->error = 1;
        return -1;
    }
    tmp = *fld;
    tmp.offset = 0u;
    if (!rt_field_is_numeric(fld->type)) {
        char buf[64];
        ibmi_rt_fmt_dec128(val_i128, src_scale, buf, sizeof(buf));
        if (rt_encode_field_str_trunc(buf, k->data + k->len, fld->length,
                                      &tmp) != 0) {
            k->error = 1;
            return -1;
        }
    } else {
        if (ibmi_rt_dec128_rescale(val_i128, src_scale, fld->decimals, 0,
                                   &scaled) != IBMI_DEC_OK
                || rt_encode_store_field_num128(scaled, k->data + k->len,
                                                fld->length, &tmp) != 0) {
            k->error = 1;
            return -1;
        }
    }
    k->len += fld->length;
    k->seg_count++;
    return 0;
}

int ibmi_rt_key_add_num(IbmiRpgKeyBuf *k, const IbmiRpgFile *f,
                        int64_t val_i64, unsigned src_scale)
{
    const IbmiStoreField *fld;
    IbmiStoreField tmp;
    int64_t scaled = 0;

    if (k == NULL || k->error || f == NULL || !f->is_open
            || f->layout == NULL || k->seg_count >= f->layout->key_count) {
        if (k != NULL) {
            k->error = 1;
        }
        return -1;
    }
    fld = &f->layout->fields[f->layout->keys[k->seg_count].field_index];
    if (k->len + fld->length > IBMI_RT_MAX_KEY_LEN) {
        k->error = 1;
        return -1;
    }
    tmp = *fld;
    tmp.offset = 0u;
    if (!rt_field_is_numeric(fld->type)) {
        char buf[64];
        ibmi_rt_fmt_dec(val_i64, src_scale, buf, sizeof(buf));
        if (rt_encode_field_str_trunc(buf, k->data + k->len, fld->length,
                                      &tmp) != 0) {
            k->error = 1;
            return -1;
        }
    } else {
        if (ibmi_sql_rescale_int64(val_i64, src_scale, fld->decimals,
                                   &scaled) != 0
                || ibmi_sql_encode_store_field_num(scaled, k->data + k->len,
                                                   fld->length, &tmp) != 0) {
            k->error = 1;
            return -1;
        }
    }
    k->len += fld->length;
    k->seg_count++;
    return 0;
}

/* =========================================================================
 * 2. Display File / Workstation (`IbmiRpgDspf`)
 * ========================================================================= */

static int rt_dspf_proxy_on_write(void *ctx, IbmiDspSession *session,
                                  const char *format,
                                  char *err, size_t err_size)
{
    IbmiRpgDspf *d = (IbmiRpgDspf *)ctx;
    if (d != NULL && d->job != NULL && d->job->term_ops != NULL
            && d->job->term_ops->on_write != NULL) {
        return d->job->term_ops->on_write(d->job->term_ctx, session,
                                          format, err, err_size);
    }
    return 0;
}

static int rt_dspf_proxy_on_exfmt(void *ctx, IbmiDspSession *session,
                                  const char *format,
                                  char *err, size_t err_size)
{
    IbmiRpgDspf *d = (IbmiRpgDspf *)ctx;
    if (d != NULL && d->job != NULL && d->job->term_ops != NULL
            && d->job->term_ops->on_exfmt != NULL) {
        return d->job->term_ops->on_exfmt(d->job->term_ctx, session,
                                          format, err, err_size);
    }
    return ibmi_dsp_exfmt(session, format, "Enter", err, err_size);
}

static const IbmiTerminalOps rt_dspf_proxy_ops = {
    rt_dspf_proxy_on_write,
    rt_dspf_proxy_on_exfmt,
    NULL /* never destroy borrowed job->term_ctx */
};

static int rt_try_load_dspf_bin(const IbmiLibList *libl, const char *lib_hint,
                                const char *dspf_name, IbmiDspFile **dspf_out,
                                char *lib_out, size_t lib_out_cap,
                                char *err, size_t err_size)
{
    char upper[32];
    char cand[1024];
    size_t i;
    int pass;

    rt_upper_copy(dspf_name, upper, sizeof(upper));
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < libl->count; i++) {
            const IbmiLibEntry *e = &libl->entries[i];
            if (e->kind != IBMI_LIB_DIR) {
                continue;
            }
            if (pass == 0) {
                if (!rt_has_explicit_lib(lib_hint) || !rt_eq_ci(e->name, lib_hint)) {
                    continue;
                }
            } else if (rt_has_explicit_lib(lib_hint) && rt_eq_ci(e->name, lib_hint)) {
                continue;
            }
            if (snprintf(cand, sizeof(cand), "%s/%s.dspf.bin",
                         e->path, upper) < (int)sizeof(cand)
                    && rt_file_is_regular(cand)) {
                uint8_t *raw = NULL;
                size_t raw_len = 0u;
                IbmiDspFile *df;
                int prc;
                if (rt_read_whole_file(cand, &raw, &raw_len, err, err_size) != 0) {
                    return -1;
                }
                df = ibmi_dsp_file_new();
                if (df == NULL) {
                    free(raw);
                    rt_seterr(err, err_size, "ile_rt: out of memory");
                    return -1;
                }
                prc = ibmi_savf_parse_dspf_bytes(upper, raw, raw_len,
                                                 df, err, err_size);
                free(raw);
                if (prc != 0) {
                    ibmi_dsp_file_free(df);
                    return -1;
                }
                *dspf_out = df;
                if (lib_out != NULL && lib_out_cap > 0u) {
                    rt_upper_copy(e->name, lib_out, lib_out_cap);
                }
                return 0;
            }
        }
    }
    return 1;
}

static size_t rt_collect_dds_refs(const IbmiLibList *libl,
                                  char paths[IBMI_STORE_MAX_REFS][512],
                                  const char *ptrs[IBMI_STORE_MAX_REFS])
{
    size_t count = 0u, i;
    for (i = 0; i < libl->count && count < IBMI_STORE_MAX_REFS; i++) {
        const IbmiLibEntry *e = &libl->entries[i];
        DIR *dir;
        struct dirent *ent;
        if (e->kind != IBMI_LIB_DIR) {
            continue;
        }
        dir = opendir(e->path);
        if (dir == NULL) {
            continue;
        }
        while ((ent = readdir(dir)) != NULL && count < IBMI_STORE_MAX_REFS) {
            size_t nlen = strlen(ent->d_name);
            int is_pf_dds = (nlen > 7u && rt_eq_ci(ent->d_name + nlen - 7u, ".pf.dds"))
                || (nlen > 4u && rt_eq_ci(ent->d_name + nlen - 4u, ".dds")
                    && !(nlen > 9u && rt_eq_ci(ent->d_name + nlen - 9u, ".dspf.dds")));
            if (!is_pf_dds) {
                continue;
            }
            if (snprintf(paths[count], 512u, "%s/%s", e->path, ent->d_name) < 512) {
                ptrs[count] = paths[count];
                count++;
            }
        }
        closedir(dir);
    }
    return count;
}

void ibmi_rt_dspf_init(IbmiRpgDspf *d)
{
    if (d == NULL) {
        return;
    }
    memset(d, 0, sizeof(*d));
    d->ka_ky_idx = -1;
    memset(d->ka_ky, '0', sizeof(d->ka_ky));
}

int ibmi_rt_dspf_open(IbmiJob *job, const char *lib_hint,
                      const char *dspf_name, IbmiRpgDspf *d,
                      char *err, size_t err_size)
{
    IbmiDspFile *df = NULL;
    IbmiDspSession *sess = NULL;
    int is_native = 0;
    char lib_found[32];
    char path_found[512];
    int rc;

    if (d == NULL) {
        rt_seterr(err, err_size, "ile_rt: NULL IbmiRpgDspf");
        return -1;
    }
    ibmi_rt_dspf_init(d);
    if (job == NULL || dspf_name == NULL || dspf_name[0] == '\0') {
        d->error = 1;
        d->status = 1217;
        rt_seterr(err, err_size, "ile_rt: invalid arguments to dspf_open");
        return -1;
    }
    lib_found[0] = '\0';
    path_found[0] = '\0';
    rc = ibmi_libl_load_dspf(&job->libl, lib_hint, dspf_name, &df, &is_native,
                             lib_found, sizeof(lib_found),
                             path_found, sizeof(path_found),
                             err, err_size);
    if (rc == 1) {
        rc = rt_try_load_dspf_bin(&job->libl, lib_hint, dspf_name, &df,
                                  lib_found, sizeof(lib_found), err, err_size);
        if (rc == 0) {
            is_native = 1;
        }
    }
    if (rc != 0) {
        if (rc == 1) {
            rt_seterr(err, err_size, "ile_rt: display file '%s' not found in *LIBL",
                      dspf_name);
        }
        d->error = 1;
        d->status = 1217;
        return -1;
    }
    if (!is_native) {
        char (*ref_paths)[512] = NULL;
        const char *ref_ptrs[IBMI_STORE_MAX_REFS];
        size_t ref_count = 0u;

        df = ibmi_dsp_file_new();
        if (df == NULL) {
            d->error = 1;
            d->status = 1217;
            rt_seterr(err, err_size, "ile_rt: out of memory for IbmiDspFile");
            return -1;
        }
        ref_paths = (char (*)[512])calloc(IBMI_STORE_MAX_REFS, 512u);
        if (ref_paths != NULL) {
            ref_count = rt_collect_dds_refs(&job->libl, ref_paths, ref_ptrs);
        }
        if (ibmi_dsp_parse_file(df, path_found,
                                ref_count > 0u ? ref_ptrs : NULL, ref_count,
                                err, err_size) != 0) {
            free(ref_paths);
            ibmi_dsp_file_free(df);
            d->error = 1;
            d->status = 1217;
            return -1;
        }
        free(ref_paths);
    }

    sess = ibmi_dsp_session_create(df, err, err_size);
    if (sess == NULL) {
        ibmi_dsp_file_free(df);
        d->error = 1;
        d->status = 1217;
        return -1;
    }
    d->job = job;
    d->file = df;
    d->session = sess;
    rt_upper_copy(dspf_name, d->dspf_name, sizeof(d->dspf_name));
    rt_upper_copy(lib_found, d->lib_name, sizeof(d->lib_name));
    d->is_open = 1;
    ibmi_dsp_session_set_terminal(sess, &rt_dspf_proxy_ops, d);
    return 0;
}

int ibmi_rt_dspf_close(IbmiRpgDspf *d)
{
    if (d == NULL || !d->is_open) {
        return 0;
    }
    if (d->session != NULL) {
        ibmi_dsp_session_destroy(d->session);
        d->session = NULL;
    }
    if (d->file != NULL) {
        ibmi_dsp_file_free(d->file);
        d->file = NULL;
    }
    d->is_open = 0;
    d->found = 0;
    d->eof = 0;
    d->error = 0;
    d->status = 0;
    return 0;
}

int ibmi_rt_dspf_set_str(IbmiRpgDspf *d, const char *fmt,
                         const char *field, const char *val)
{
    char err[128];
    if (d == NULL || !d->is_open || d->session == NULL) {
        return -1;
    }
    return ibmi_dsp_set_field(d->session, fmt, field, val != NULL ? val : "",
                              err, sizeof(err));
}

int ibmi_rt_dspf_get_str(const IbmiRpgDspf *d, const char *fmt,
                         const char *field, char *out, size_t cap)
{
    size_t n;
    if (out != NULL && cap > 0u) {
        out[0] = '\0';
    }
    if (d == NULL || !d->is_open || d->session == NULL
            || out == NULL || cap == 0u) {
        return -1;
    }
    if (ibmi_dsp_get_field(d->session, fmt, field, out, cap) != 0) {
        return -1;
    }
    n = strlen(out);
    while (n > 0u && out[n - 1u] == ' ') {
        n--;
    }
    out[n] = '\0';
    return 0;
}

int ibmi_rt_dspf_set_num(IbmiRpgDspf *d, const char *fmt,
                         const char *field, int64_t val_i64,
                         unsigned src_scale)
{
    const IbmiDspFormat *dfmt;
    const IbmiDspField *dfld;
    char text[64];
    char err[128];

    if (d == NULL || !d->is_open || d->session == NULL || d->file == NULL) {
        return -1;
    }
    dfmt = ibmi_dsp_find_format(d->file, fmt);
    dfld = dfmt != NULL ? ibmi_dsp_find_field(dfmt, field) : NULL;
    if (dfld != NULL && dfld->buffer_type == 'S') {
        int64_t scaled = 0;
        if (ibmi_sql_rescale_int64(val_i64, src_scale, dfld->decimals,
                                   &scaled) != 0) {
            return -1;
        }
        ibmi_rt_fmt_dec(scaled, dfld->decimals, text, sizeof(text));
    } else {
        ibmi_rt_fmt_dec(val_i64, src_scale, text, sizeof(text));
    }
    return ibmi_dsp_set_field(d->session, fmt, field, text, err, sizeof(err));
}

int ibmi_rt_dspf_get_num(const IbmiRpgDspf *d, const char *fmt,
                         const char *field, unsigned target_scale,
                         int64_t *out_i64)
{
    const IbmiDspFormat *dfmt;
    const IbmiDspField *dfld;
    char text[128];

    if (out_i64 != NULL) {
        *out_i64 = 0;
    }
    if (d == NULL || !d->is_open || d->session == NULL || d->file == NULL
            || out_i64 == NULL) {
        return -1;
    }
    dfmt = ibmi_dsp_find_format(d->file, fmt);
    dfld = dfmt != NULL ? ibmi_dsp_find_field(dfmt, field) : NULL;
    if (dfld != NULL && dfld->buffer_type == 'S' && dfld->buffer_offset >= 0) {
        const uint8_t *buf = ibmi_dsp_buffer(d->session, fmt);
        size_t blen = ibmi_dsp_buffer_length(d->session, fmt);
        if (buf != NULL
                && (size_t)dfld->buffer_offset + dfld->buffer_length <= blen) {
            int64_t raw = 0;
            if (ibmi_sql_decode_zoned(buf + dfld->buffer_offset,
                                      dfld->buffer_length, &raw) == 0) {
                return ibmi_sql_rescale_int64(raw, dfld->decimals,
                                              target_scale, out_i64);
            }
        }
    }
    if (ibmi_rt_dspf_get_str(d, fmt, field, text, sizeof(text)) != 0) {
        return -1;
    }
    if (text[0] == '\0') {
        *out_i64 = 0;
        return 0;
    }
    return ibmi_rt_parse_dec(text, target_scale, out_i64);
}

int ibmi_rt_dspf_set_num128(IbmiRpgDspf *d, const char *fmt,
                            const char *field, ibmi_i128_t val_i128,
                            unsigned src_scale)
{
    const IbmiDspFormat *dfmt;
    const IbmiDspField *dfld;
    char text[64];
    char err[128];

    if (d == NULL || !d->is_open || d->session == NULL || d->file == NULL) {
        return -1;
    }
    dfmt = ibmi_dsp_find_format(d->file, fmt);
    dfld = dfmt != NULL ? ibmi_dsp_find_field(dfmt, field) : NULL;
    if (dfld != NULL && dfld->buffer_type == 'S') {
        ibmi_i128_t scaled = 0;
        if (ibmi_rt_dec128_rescale(val_i128, src_scale, dfld->decimals, 0,
                                   &scaled) != IBMI_DEC_OK) {
            return -1;
        }
        ibmi_rt_fmt_dec128(scaled, dfld->decimals, text, sizeof(text));
    } else {
        ibmi_rt_fmt_dec128(val_i128, src_scale, text, sizeof(text));
    }
    return ibmi_dsp_set_field(d->session, fmt, field, text, err, sizeof(err));
}

int ibmi_rt_dspf_get_num128(const IbmiRpgDspf *d, const char *fmt,
                            const char *field, unsigned target_scale,
                            ibmi_i128_t *out_i128)
{
    const IbmiDspFormat *dfmt;
    const IbmiDspField *dfld;
    char text[128];

    if (out_i128 != NULL) {
        *out_i128 = 0;
    }
    if (d == NULL || !d->is_open || d->session == NULL || d->file == NULL
            || out_i128 == NULL) {
        return -1;
    }
    dfmt = ibmi_dsp_find_format(d->file, fmt);
    dfld = dfmt != NULL ? ibmi_dsp_find_field(dfmt, field) : NULL;
    if (dfld != NULL && dfld->buffer_type == 'S' && dfld->buffer_offset >= 0) {
        const uint8_t *buf = ibmi_dsp_buffer(d->session, fmt);
        size_t blen = ibmi_dsp_buffer_length(d->session, fmt);
        if (buf != NULL
                && (size_t)dfld->buffer_offset + dfld->buffer_length <= blen) {
            ibmi_i128_t raw = 0;
            if (ibmi_rt_zoned_decode128(buf + dfld->buffer_offset,
                                        dfld->buffer_length, &raw) == 0) {
                return ibmi_rt_dec128_rescale(raw, dfld->decimals,
                                              target_scale, 0,
                                              out_i128) == IBMI_DEC_OK ? 0 : -1;
            }
        }
    }
    if (ibmi_rt_dspf_get_str(d, fmt, field, text, sizeof(text)) != 0) {
        return -1;
    }
    if (text[0] == '\0') {
        *out_i128 = 0;
        return 0;
    }
    return ibmi_rt_parse_dec128(text, target_scale, out_i128);
}

int ibmi_rt_dspf_set_ind(IbmiRpgDspf *d, unsigned ind_num, int on)
{
    if (d == NULL || !d->is_open || d->session == NULL
            || ind_num < 1u || ind_num > IBMI_RT_IND_COUNT) {
        return -1;
    }
    ibmi_dsp_set_indicator(d->session, ind_num, on ? 1 : 0);
    return 0;
}

int ibmi_rt_dspf_get_ind(const IbmiRpgDspf *d, unsigned ind_num)
{
    if (d == NULL || !d->is_open || d->session == NULL
            || ind_num < 1u || ind_num > IBMI_RT_IND_COUNT) {
        return 0;
    }
    return ibmi_dsp_indicator(d->session, ind_num) ? 1 : 0;
}

static int rt_ind_byte_on(char b)
{
    uint8_t u = (uint8_t)b;
    return u == '1' || u == 1u || u == 0xF1u;
}

void ibmi_rt_dspf_sync_ind_in(IbmiRpgDspf *d, const char *ind99)
{
    unsigned n;
    if (d == NULL || !d->is_open || d->session == NULL || ind99 == NULL) {
        return;
    }
    for (n = 1u; n <= IBMI_RT_IND_COUNT; n++) {
        ibmi_dsp_set_indicator(d->session, n, rt_ind_byte_on(ind99[n - 1u]));
    }
}

void ibmi_rt_dspf_sync_ind_out(const IbmiRpgDspf *d, char *ind99)
{
    unsigned n;
    if (d == NULL || !d->is_open || d->session == NULL || ind99 == NULL) {
        return;
    }
    for (n = 1u; n <= IBMI_RT_IND_COUNT; n++) {
        ind99[n - 1u] = ibmi_dsp_indicator(d->session, n) ? '1' : '0';
    }
}

int ibmi_rt_dspf_write(IbmiRpgDspf *d, const char *fmt, const char *ind99)
{
    char err[256];
    if (d == NULL || !d->is_open || d->session == NULL || fmt == NULL) {
        return -1;
    }
    ibmi_rt_dspf_sync_ind_in(d, ind99);
    if (ibmi_dsp_write(d->session, fmt, 0u, err, sizeof(err)) != 0) {
        d->error = 1;
        d->status = 1255;
        return -1;
    }
    if (d->job != NULL && d->job->term_ops != NULL
            && d->job->term_ops->on_write != NULL) {
        if (d->job->term_ops->on_write(d->job->term_ctx, d->session, fmt,
                                       err, sizeof(err)) != 0) {
            d->error = 1;
            d->status = 1255;
            return -1;
        }
    }
    d->error = 0;
    d->status = 0;
    return 0;
}

int ibmi_rt_dspf_exfmt(IbmiRpgDspf *d, const char *fmt, char *ind99)
{
    char err[256];
    int rc;

    if (d == NULL || !d->is_open || d->session == NULL || fmt == NULL) {
        return -1;
    }
    ibmi_rt_dspf_sync_ind_in(d, ind99);
    if (d->job != NULL && d->job->term_ops != NULL
            && d->job->term_ops->on_exfmt != NULL) {
        rc = d->job->term_ops->on_exfmt(d->job->term_ctx, d->session, fmt,
                                        err, sizeof(err));
    } else {
        rc = ibmi_dsp_exfmt(d->session, fmt, "Enter", err, sizeof(err));
    }
    if (rc != 0) {
        d->error = 1;
        d->status = 1255;
        return -1;
    }
    d->aid = ibmi_dsp_aid(d->session);
    d->ka_ky_idx = ibmi_ws_aid_to_kaky(d->aid);
    memset(d->ka_ky, '0', sizeof(d->ka_ky));
    if (d->ka_ky_idx >= 0 && d->ka_ky_idx < 24) {
        d->ka_ky[d->ka_ky_idx] = '1';
    }
    if (ind99 != NULL) {
        ibmi_rt_dspf_sync_ind_out(d, ind99);
        /* If AID maps to F1..F24 and no explicit DDS response indicator fired,
         * mirror Fnn -> ind99[nn - 1] (e.g., F3 -> 03, F12 -> 12). */
        if (d->ka_ky_idx >= 0 && d->ka_ky_idx < 24
                && ibmi_dsp_response_indicator(d->session) == 0u) {
            ind99[d->ka_ky_idx] = '1';
            ibmi_dsp_set_indicator(d->session, (unsigned)(d->ka_ky_idx + 1), 1);
        }
    }
    d->eof = 0;
    d->error = 0;
    d->status = 0;
    return 0;
}

int ibmi_rt_dspf_write_sfl(IbmiRpgDspf *d, const char *sfl_fmt,
                           uint16_t rrn, const char *ind99)
{
    char err[256];
    if (d == NULL || !d->is_open || d->session == NULL || sfl_fmt == NULL) {
        return -1;
    }
    ibmi_rt_dspf_sync_ind_in(d, ind99);
    if (ibmi_dsp_write(d->session, sfl_fmt, rrn, err, sizeof(err)) != 0) {
        d->error = 1;
        d->status = 1255;
        return -1;
    }
    d->last_rrn = rrn;
    d->error = 0;
    d->status = 0;
    return 0;
}

int ibmi_rt_dspf_update_sfl(IbmiRpgDspf *d, const char *sfl_fmt,
                            uint16_t rrn, const char *ind99)
{
    char err[256];
    if (d == NULL || !d->is_open || d->session == NULL || sfl_fmt == NULL) {
        return -1;
    }
    ibmi_rt_dspf_sync_ind_in(d, ind99);
    if (ibmi_dsp_update(d->session, sfl_fmt, rrn, err, sizeof(err)) != 0) {
        d->error = 1;
        d->status = 1255;
        return -1;
    }
    d->last_rrn = rrn;
    d->error = 0;
    d->status = 0;
    return 0;
}

int ibmi_rt_dspf_readc(IbmiRpgDspf *d, const char *sfl_fmt,
                       uint16_t *rrn_out, int *found_out)
{
    char err[256];
    uint16_t rrn = 0u;
    int rc;

    if (rrn_out != NULL) {
        *rrn_out = 0u;
    }
    if (found_out != NULL) {
        *found_out = 0;
    }
    if (d == NULL || !d->is_open || d->session == NULL || sfl_fmt == NULL) {
        return -1;
    }
    rc = ibmi_dsp_readc(d->session, sfl_fmt, &rrn, err, sizeof(err));
    if (rc == IBMI_DSP_OK) {
        d->last_rrn = rrn;
        d->found = 1;
        d->eof = 0;
        d->error = 0;
        d->status = 0;
        if (rrn_out != NULL) {
            *rrn_out = rrn;
        }
        if (found_out != NULL) {
            *found_out = 1;
        }
        return 0;
    }
    if (rc == IBMI_DSP_EOF) {
        d->found = 0;
        d->eof = 1;
        d->error = 0;
        d->status = 11;
        return 0;
    }
    d->found = 0;
    d->eof = 0;
    d->error = 1;
    d->status = 1255;
    return -1;
}

int ibmi_rt_dspf_chain_sfl(IbmiRpgDspf *d, const char *sfl_fmt,
                           uint16_t rrn, int *found_out)
{
    char err[256];
    int rc;

    if (found_out != NULL) {
        *found_out = 0;
    }
    if (d == NULL || !d->is_open || d->session == NULL || sfl_fmt == NULL) {
        return -1;
    }
    rc = ibmi_dsp_chain(d->session, sfl_fmt, rrn, err, sizeof(err));
    if (rc == IBMI_DSP_OK) {
        d->last_rrn = rrn;
        d->found = 1;
        d->eof = 0;
        d->error = 0;
        d->status = 0;
        if (found_out != NULL) {
            *found_out = 1;
        }
        return 0;
    }
    if (rc == IBMI_DSP_EOF) {
        d->found = 0;
        d->error = 0;
        d->status = 12;
        return 0;
    }
    d->found = 0;
    d->error = 1;
    d->status = 1255;
    return -1;
}

/* =========================================================================
 * 2b. Printer Files / Spooled Output (`IbmiRpgPrtf`)
 * ========================================================================= */

static int rt_find_prtf_dds(const IbmiLibList *libl, const char *lib_hint,
                            const char *prtf_name,
                            char *path_out, size_t path_cap,
                            char *lib_out, size_t lib_cap)
{
    char target_name[64];
    char target_short[64];
    int explicit_lib;
    size_t i;

    if (libl == NULL || prtf_name == NULL || prtf_name[0] == '\0') {
        return 1;
    }
    if (snprintf(target_name, sizeof(target_name), "%s.prtf.dds",
                 prtf_name) >= (int)sizeof(target_name)
            || snprintf(target_short, sizeof(target_short), "%s.prtf",
                        prtf_name) >= (int)sizeof(target_short)) {
        return 1;
    }
    explicit_lib = rt_has_explicit_lib(lib_hint);

    for (i = 0u; i < libl->count; i++) {
        const IbmiLibEntry *e = &libl->entries[i];
        DIR *dir;
        struct dirent *ent;

        if (e->kind != IBMI_LIB_DIR) {
            continue;
        }
        if (explicit_lib && !rt_eq_ci(e->name, lib_hint)) {
            continue;
        }
        dir = opendir(e->path);
        if (dir == NULL) {
            continue;
        }
        while ((ent = readdir(dir)) != NULL) {
            if (rt_eq_ci(ent->d_name, target_name) || rt_eq_ci(ent->d_name, target_short)) {
                char cand[1024];
                int n = snprintf(cand, sizeof(cand), "%s/%s",
                                 e->path, ent->d_name);
                if (n > 0 && (size_t)n < sizeof(cand) && rt_file_is_regular(cand)) {
                    closedir(dir);
                    if (path_out != NULL && path_cap > 0u) {
                        rt_copy_trunc(path_out, path_cap, cand);
                    }
                    if (lib_out != NULL && lib_cap > 0u) {
                        rt_upper_copy(e->name, lib_out, lib_cap);
                    }
                    return 0;
                }
            }
        }
        closedir(dir);
    }
    return 1;
}

void ibmi_rt_prtf_init(IbmiRpgPrtf *p)
{
    if (p == NULL) {
        return;
    }
    memset(p, 0, sizeof(*p));
    ibmi_splf_writer_init(&p->writer);
}

int ibmi_rt_prtf_open(IbmiJob *job, const char *lib_hint,
                      const char *prtf_name, uint16_t page_cols,
                      IbmiRpgPrtf *p, char *err, size_t err_size)
{
    char eff_lib[32];
    char base_name[64];
    char dds_path[1024];
    char lib_found[32];
    const char *spool_dir;
    const char *pg_schema;
    const char *sl;

    if (p == NULL) {
        rt_seterr(err, err_size, "ile_rt: NULL IbmiRpgPrtf");
        return -1;
    }
    ibmi_rt_prtf_init(p);
    if (job == NULL || prtf_name == NULL || prtf_name[0] == '\0') {
        p->error = 1;
        p->status = 1217;
        rt_seterr(err, err_size, "ile_rt: invalid arguments to prtf_open");
        return -1;
    }

    eff_lib[0] = '\0';
    base_name[0] = '\0';
    sl = strchr(prtf_name, '/');
    if (sl != NULL) {
        size_t llen = (size_t)(sl - prtf_name);
        if (llen >= sizeof(eff_lib)) {
            llen = sizeof(eff_lib) - 1u;
        }
        memcpy(eff_lib, prtf_name, llen);
        eff_lib[llen] = '\0';
        rt_copy_trunc(base_name, sizeof(base_name), sl + 1);
    } else {
        if (lib_hint != NULL && lib_hint[0] != '\0') {
            rt_copy_trunc(eff_lib, sizeof(eff_lib), lib_hint);
        }
        rt_copy_trunc(base_name, sizeof(base_name), prtf_name);
    }
    if (base_name[0] == '\0') {
        p->error = 1;
        p->status = 1217;
        rt_seterr(err, err_size, "ile_rt: empty printer file name");
        return -1;
    }

    dds_path[0] = '\0';
    lib_found[0] = '\0';
    if (rt_find_prtf_dds(&job->libl, eff_lib[0] ? eff_lib : NULL, base_name,
                         dds_path, sizeof(dds_path),
                         lib_found, sizeof(lib_found)) == 0) {
        uint8_t *raw = NULL;
        size_t raw_len = 0u;
        int prc;
        if (rt_read_whole_file(dds_path, &raw, &raw_len, err, err_size) != 0) {
            p->error = 1;
            p->status = 1217;
            return -1;
        }
        prc = ibmi_prtf_parse_dds((const char *)raw, base_name, &p->prtf,
                                  err, err_size);
        free(raw);
        if (prc != 0) {
            p->error = 1;
            p->status = 1217;
            return -1;
        }
        p->has_prtf = 1;
    }

    if (job->spool_dir[0] != '\0') {
        spool_dir = job->spool_dir;
    } else {
        spool_dir = rt_find_dir_lib(job, eff_lib[0] ? eff_lib : NULL);
        if (spool_dir == NULL || spool_dir[0] == '\0') {
            spool_dir = "/tmp";
        }
    }
    if (job->pg_schema[0] != '\0') {
        pg_schema = job->pg_schema;
    } else if (job->curlib[0] != '\0') {
        pg_schema = job->curlib;
    } else {
        pg_schema = "public";
    }

    if (ibmi_splf_open(&p->writer, spool_dir, job->pg, pg_schema,
                       base_name, job->user, base_name,
                       p->has_prtf ? &p->prtf : NULL,
                       err, err_size) != 0) {
        p->error = 1;
        p->status = 1217;
        return -1;
    }
    if (!p->has_prtf && page_cols > 0u) {
        p->writer.meta.page_cols = page_cols;
        p->writer.prtf.page_cols = page_cols;
    }

    p->job = job;
    p->is_open = 1;
    p->overflow = 0;
    p->error = 0;
    p->status = 0;
    rt_upper_copy(base_name, p->file_name, sizeof(p->file_name));
    if (lib_found[0] != '\0') {
        rt_upper_copy(lib_found, p->lib_name, sizeof(p->lib_name));
    } else if (eff_lib[0] != '\0') {
        rt_upper_copy(eff_lib, p->lib_name, sizeof(p->lib_name));
    }
    return 0;
}

int ibmi_rt_prtf_close(IbmiRpgPrtf *p)
{
    char err[256];
    int rc = 0;

    if (p == NULL) {
        return 0;
    }
    if (!p->is_open) {
        ibmi_splf_writer_free(&p->writer);
        return 0;
    }
    rc = ibmi_splf_close(&p->writer, NULL, err, sizeof(err));
    ibmi_splf_writer_free(&p->writer);
    p->is_open = 0;
    p->overflow = 0;
    p->field_count = 0u;
    p->error = (rc != 0);
    p->status = (rc != 0) ? 1216 : 0;
    return rc;
}

void ibmi_rt_prtf_clear_fields(IbmiRpgPrtf *p)
{
    if (p == NULL) {
        return;
    }
    p->field_count = 0u;
}

int ibmi_rt_prtf_set_str(IbmiRpgPrtf *p, const char *field_name,
                         const char *val)
{
    size_t i;
    if (p == NULL || field_name == NULL || field_name[0] == '\0') {
        return -1;
    }
    for (i = 0u; i < p->field_count; i++) {
        if (rt_eq_ci(p->field_names[i], field_name)) {
            rt_copy_trunc(p->field_vals[i], sizeof(p->field_vals[i]),
                          val != NULL ? val : "");
            return 0;
        }
    }
    if (p->field_count >= IBMI_SPLF_MAX_PRTF_FIELDS) {
        return -1;
    }
    rt_upper_copy(field_name, p->field_names[p->field_count],
                  sizeof(p->field_names[p->field_count]));
    rt_copy_trunc(p->field_vals[p->field_count],
                  sizeof(p->field_vals[p->field_count]),
                  val != NULL ? val : "");
    p->field_count++;
    return 0;
}

int ibmi_rt_prtf_set_num(IbmiRpgPrtf *p, const char *field_name,
                         int64_t val_i64, unsigned scale)
{
    char buf[64];
    ibmi_rt_fmt_dec(val_i64, scale, buf, sizeof(buf));
    return ibmi_rt_prtf_set_str(p, field_name, buf);
}

int ibmi_rt_prtf_set_num128(IbmiRpgPrtf *p, const char *field_name,
                            ibmi_i128_t val_i128, unsigned scale)
{
    char buf[64];
    ibmi_rt_fmt_dec128(val_i128, scale, buf, sizeof(buf));
    return ibmi_rt_prtf_set_str(p, field_name, buf);
}

int ibmi_rt_prtf_write_fmt(IbmiRpgPrtf *p, const char *fmt_name,
                           char *err, size_t err_size)
{
    const char *fnames[IBMI_SPLF_MAX_PRTF_FIELDS];
    const char *fvals[IBMI_SPLF_MAX_PRTF_FIELDS];
    size_t i;
    int ov = 0;

    if (p == NULL || !p->is_open) {
        if (p != NULL) {
            p->error = 1;
            p->status = 1211;
        }
        rt_seterr(err, err_size, "ile_rt: printer file is not open");
        return -1;
    }
    for (i = 0u; i < p->field_count; i++) {
        fnames[i] = p->field_names[i];
        fvals[i] = p->field_vals[i];
    }
    if (ibmi_splf_write_prtf(&p->writer, fmt_name, fnames, fvals,
                             p->field_count, &ov, err, err_size) != 0) {
        p->error = 1;
        p->status = 1299;
        return -1;
    }
    p->overflow = ov;
    p->error = 0;
    p->status = 0;
    return 0;
}

int ibmi_rt_prtf_write_line(IbmiRpgPrtf *p, const char *line,
                            uint16_t spaceb, uint16_t spacea,
                            char *err, size_t err_size)
{
    int ov = 0;

    if (p == NULL || !p->is_open) {
        if (p != NULL) {
            p->error = 1;
            p->status = 1211;
        }
        rt_seterr(err, err_size, "ile_rt: printer file is not open");
        return -1;
    }
    if (ibmi_splf_write_line(&p->writer, line != NULL ? line : "",
                             spaceb, spacea, 0u, 0u, &ov) != 0) {
        p->error = 1;
        p->status = 1299;
        rt_seterr(err, err_size, "ile_rt: write_line failed on printer file '%s'",
                  p->file_name);
        return -1;
    }
    p->overflow = ov;
    p->error = 0;
    p->status = 0;
    return 0;
}

int ibmi_rt_prtf_overflow(const IbmiRpgPrtf *p)
{
    return (p != NULL && p->is_open && p->overflow != 0) ? 1 : 0;
}

/* =========================================================================
 * 3. Embedded SQL (`IbmiRpgSql`, `IbmiRpgSqlVal`, `IbmiRpgSqlCursor`)
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} RtStrBuf;

static int rt_sb_reserve(RtStrBuf *b, size_t extra)
{
    size_t need, ncap;
    char *grown;
    if (extra > SIZE_MAX - b->len - 1u) {
        return -1;
    }
    need = b->len + extra + 1u;
    if (need <= b->cap) {
        return 0;
    }
    ncap = b->cap == 0u ? 256u : b->cap;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = need;
            break;
        }
        ncap *= 2u;
    }
    grown = (char *)realloc(b->data, ncap);
    if (grown == NULL) {
        return -1;
    }
    b->data = grown;
    b->cap = ncap;
    return 0;
}

static int rt_sb_append_n(RtStrBuf *b, const char *s, size_t n)
{
    if (rt_sb_reserve(b, n) != 0) {
        return -1;
    }
    if (n > 0u) {
        memcpy(b->data + b->len, s, n);
        b->len += n;
    }
    b->data[b->len] = '\0';
    return 0;
}

static int rt_sb_append_c(RtStrBuf *b, char c)
{
    return rt_sb_append_n(b, &c, 1u);
}

static void rt_sql_set_status(IbmiRpgSql *sql, int32_t code,
                              const char *state, int32_t rows,
                              const char *err_msg)
{
    sql->sqlcode = code;
    snprintf(sql->sqlstate, sizeof(sql->sqlstate), "%s",
             state != NULL ? state : "00000");
    sql->sqlerrd[2] = rows;
    if (err_msg != NULL) {
        snprintf(sql->last_err, sizeof(sql->last_err), "%s", err_msg);
    } else {
        sql->last_err[0] = '\0';
    }
}

static void rt_sql_free_rows(IbmiRpgSqlRow *rows, size_t count)
{
    size_t i;
    if (rows == NULL) {
        return;
    }
    for (i = 0; i < count; i++) {
        free(rows[i].cols);
    }
    free(rows);
}

static void rt_sql_cursor_clear_rows(IbmiRpgSqlCursor *c)
{
    if (c == NULL) {
        return;
    }
    if (c->pg_cur != NULL) {
        ibmi_pg_cursor_close(c->pg_cur);
        c->pg_cur = NULL;
    }
    rt_sql_free_rows(c->rows, c->row_count);
    c->rows = NULL;
    c->row_count = 0u;
    c->pos = 0u;
    c->is_open = 0;
}

void ibmi_rt_sql_init(IbmiRpgSql *sql, IbmiJob *job)
{
    if (sql == NULL) {
        return;
    }
    memset(sql, 0, sizeof(*sql));
    sql->job = job;
    snprintf(sql->sqlstate, sizeof(sql->sqlstate), "%s", "00000");
}

void ibmi_rt_sql_free(IbmiRpgSql *sql)
{
    size_t i;
    if (sql == NULL) {
        return;
    }
    for (i = 0; i < IBMI_RT_MAX_SQL_CURSORS; i++) {
        rt_sql_cursor_clear_rows(&sql->cursors[i]);
        free(sql->cursors[i].sql_text);
        sql->cursors[i].sql_text = NULL;
        sql->cursors[i].declared = 0;
        free(sql->prepared[i].sql_text);
        sql->prepared[i].sql_text = NULL;
        sql->prepared[i].prepared = 0;
    }
}

/* Safely substitute `?` placeholders outside quotes/comments with escaped literals. */
static int rt_sql_substitute_params(const char *sql_text,
                                    const IbmiRpgSqlVal *params,
                                    size_t n_params,
                                    char **out_sql,
                                    char *err, size_t err_size)
{
    RtStrBuf sb;
    const char *p = sql_text;
    size_t pidx = 0u;

    *out_sql = NULL;
    memset(&sb, 0, sizeof(sb));
    if (sql_text == NULL) {
        rt_seterr(err, err_size, "SQL text is NULL");
        return -1;
    }
    if (rt_sb_append_n(&sb, "", 0u) != 0) {
        rt_seterr(err, err_size, "out of memory");
        return -1;
    }
    while (*p != '\0') {
        if (*p == '\'') {
            if (rt_sb_append_c(&sb, *p++) != 0) goto oom;
            while (*p != '\0') {
                if (rt_sb_append_c(&sb, *p) != 0) goto oom;
                if (*p == '\'') {
                    p++;
                    if (*p == '\'') {
                        if (rt_sb_append_c(&sb, *p++) != 0) goto oom;
                        continue;
                    }
                    break;
                }
                p++;
            }
            continue;
        }
        if (*p == '"') {
            if (rt_sb_append_c(&sb, *p++) != 0) goto oom;
            while (*p != '\0') {
                char c = *p++;
                if (rt_sb_append_c(&sb, c) != 0) goto oom;
                if (c == '"') {
                    break;
                }
            }
            continue;
        }
        if (p[0] == '-' && p[1] == '-') {
            while (*p != '\0' && *p != '\n') {
                if (rt_sb_append_c(&sb, *p++) != 0) goto oom;
            }
            continue;
        }
        if (p[0] == '/' && p[1] == '*') {
            if (rt_sb_append_n(&sb, p, 2u) != 0) goto oom;
            p += 2;
            while (*p != '\0' && !(p[0] == '*' && p[1] == '/')) {
                if (rt_sb_append_c(&sb, *p++) != 0) goto oom;
            }
            if (p[0] == '*' && p[1] == '/') {
                if (rt_sb_append_n(&sb, p, 2u) != 0) goto oom;
                p += 2;
            }
            continue;
        }
        if (*p == '?') {
            const IbmiRpgSqlVal *v;
            char numbuf[64];
            p++;
            if (params == NULL || pidx >= n_params) {
                free(sb.data);
                rt_seterr(err, err_size, "missing host parameter #%zu",
                          pidx + 1u);
                return -313;
            }
            v = &params[pidx++];
            if (v->is_null) {
                if (rt_sb_append_n(&sb, "NULL", 4u) != 0) goto oom;
            } else if (v->kind == IBMI_SQLVAL_INT) {
                int n = snprintf(numbuf, sizeof(numbuf), "%" PRId64, v->i64_val);
                if (n < 0 || rt_sb_append_n(&sb, numbuf, (size_t)n) != 0) goto oom;
            } else if (v->kind == IBMI_SQLVAL_DEC) {
                ibmi_rt_fmt_dec(v->i64_val, v->scale, numbuf, sizeof(numbuf));
                if (rt_sb_append_n(&sb, numbuf, strlen(numbuf)) != 0) goto oom;
            } else if (v->kind == IBMI_SQLVAL_DEC128) {
                ibmi_rt_fmt_dec128(v->i128_val, v->scale, numbuf, sizeof(numbuf));
                if (rt_sb_append_n(&sb, numbuf, strlen(numbuf)) != 0) goto oom;
            } else {
                const char *s = v->str_val != NULL ? v->str_val : "";
                if (rt_sb_append_c(&sb, '\'') != 0) goto oom;
                while (*s != '\0') {
                    if (*s == '\'') {
                        if (rt_sb_append_n(&sb, "''", 2u) != 0) goto oom;
                    } else {
                        if (rt_sb_append_c(&sb, *s) != 0) goto oom;
                    }
                    s++;
                }
                if (rt_sb_append_c(&sb, '\'') != 0) goto oom;
            }
            continue;
        }
        if (rt_sb_append_c(&sb, *p++) != 0) goto oom;
    }
    *out_sql = sb.data;
    return 0;

oom:
    free(sb.data);
    rt_seterr(err, err_size, "out of memory expanding SQL parameters");
    return -901;
}

static IbmiSqlTokKind rt_sql_peek(const char *p, IbmiSqlTok *out)
{
    const char *save = p;
    return ibmi_sql_lex_next(&save, out);
}

static int rt_sql_parse_qual_table(const char **p, char *lib_out, size_t lib_cap,
                                   char *tbl_out, size_t tbl_cap)
{
    IbmiSqlTok t1, t2;
    lib_out[0] = '\0';
    tbl_out[0] = '\0';
    if (ibmi_sql_lex_next(p, &t1) != IBMI_SQL_TOK_IDENT) {
        return -1;
    }
    if (rt_sql_peek(*p, &t2) == IBMI_SQL_TOK_DOT
            || t2.kind == IBMI_SQL_TOK_SLASH) {
        (void)ibmi_sql_lex_next(p, &t2);
        rt_copy_trunc(lib_out, lib_cap, t1.text);
        if (ibmi_sql_lex_next(p, &t1) != IBMI_SQL_TOK_IDENT) {
            return -1;
        }
    }
    rt_copy_trunc(tbl_out, tbl_cap, t1.text);
    return 0;
}

/* Extract target [lib.]table for DML/DDL to pick the right local library dir. */
static void rt_sql_extract_dml_target(const char *sql_text,
                                      char *lib_out, size_t lib_cap,
                                      char *tbl_out, size_t tbl_cap)
{
    const char *p = sql_text;
    IbmiSqlTok v, next;
    lib_out[0] = '\0';
    tbl_out[0] = '\0';
    if (ibmi_sql_lex_next(&p, &v) != IBMI_SQL_TOK_IDENT) {
        return;
    }
    if (strcmp(v.text, "INSERT") == 0) {
        if (rt_sql_peek(p, &next) == IBMI_SQL_TOK_IDENT
                && strcmp(next.text, "INTO") == 0) {
            (void)ibmi_sql_lex_next(&p, &next);
        }
        (void)rt_sql_parse_qual_table(&p, lib_out, lib_cap, tbl_out, tbl_cap);
    } else if (strcmp(v.text, "UPDATE") == 0) {
        (void)rt_sql_parse_qual_table(&p, lib_out, lib_cap, tbl_out, tbl_cap);
    } else if (strcmp(v.text, "DELETE") == 0) {
        if (rt_sql_peek(p, &next) == IBMI_SQL_TOK_IDENT
                && strcmp(next.text, "FROM") == 0) {
            (void)ibmi_sql_lex_next(&p, &next);
        }
        (void)rt_sql_parse_qual_table(&p, lib_out, lib_cap, tbl_out, tbl_cap);
    } else if (strcmp(v.text, "CREATE") == 0) {
        if (ibmi_sql_lex_next(&p, &next) == IBMI_SQL_TOK_IDENT
                && strcmp(next.text, "TABLE") == 0) {
            if (rt_sql_peek(p, &next) == IBMI_SQL_TOK_IDENT
                    && strcmp(next.text, "IF") == 0) {
                (void)ibmi_sql_lex_next(&p, &next);
                (void)ibmi_sql_lex_next(&p, &next);
                (void)ibmi_sql_lex_next(&p, &next);
            }
            (void)rt_sql_parse_qual_table(&p, lib_out, lib_cap, tbl_out, tbl_cap);
        }
    }
}

static int rt_sql_exec_drop_table(IbmiRpgSql *sql, const char *expanded)
{
    const char *p = expanded;
    IbmiSqlTok tok;
    int if_exists = 0;
    char lib[32], tbl[32];
    char err[256];

    (void)ibmi_sql_lex_next(&p, &tok); /* DROP */
    if (ibmi_sql_lex_next(&p, &tok) != IBMI_SQL_TOK_IDENT
            || strcmp(tok.text, "TABLE") != 0) {
        rt_sql_set_status(sql, -104, "42601", 0, "DROP: expected TABLE");
        return sql->sqlcode;
    }
    if (rt_sql_peek(p, &tok) == IBMI_SQL_TOK_IDENT
            && strcmp(tok.text, "IF") == 0) {
        (void)ibmi_sql_lex_next(&p, &tok);
        if (ibmi_sql_lex_next(&p, &tok) != IBMI_SQL_TOK_IDENT
                || strcmp(tok.text, "EXISTS") != 0) {
            rt_sql_set_status(sql, -104, "42601", 0,
                              "DROP TABLE: expected EXISTS after IF");
            return sql->sqlcode;
        }
        if_exists = 1;
    }
    if (rt_sql_parse_qual_table(&p, lib, sizeof(lib), tbl, sizeof(tbl)) != 0) {
        rt_sql_set_status(sql, -104, "42601", 0,
                          "DROP TABLE: expected table name");
        return sql->sqlcode;
    }

    if (sql->job->storage_backend == IBMI_BACKEND_POSTGRES
            && sql->job->pg != NULL) {
        const char *schema = ibmi_job_resolve_pg_schema(sql->job,
                                                        lib[0] ? lib : NULL,
                                                        0, err, sizeof(err));
        int drc;
        if (schema == NULL) {
            rt_sql_set_status(sql, -901, "58004", 0, err);
            return sql->sqlcode;
        }
        drc = ibmi_pg_drop_table(sql->job->pg, schema, tbl, if_exists,
                                 err, sizeof(err));
        if (drc == 0) {
            rt_sql_set_status(sql, 0, "00000", 0, NULL);
            return 0;
        }
        if (drc == 1) {
            rt_sql_set_status(sql, -204, "42704", 0,
                              err[0] ? err : "DROP TABLE: table not found");
            return sql->sqlcode;
        }
        rt_sql_set_status(sql, -901, "58004", 0, err);
        return sql->sqlcode;
    }

    {
        char path[512];
        int rrc;
        if (lib[0] != '\0' && rt_eq_ci(lib, "QTEMP")
                && sql->job->qtemp_dir[0] == '\0') {
            if (if_exists) {
                rt_sql_set_status(sql, 0, "00000", 0, NULL);
                return 0;
            }
            rt_sql_set_status(sql, -204, "42704", 0, "table not found");
            return sql->sqlcode;
        }
        rrc = ibmi_libl_resolve_path(&sql->job->libl,
                                     lib[0] ? lib : NULL, tbl,
                                     IBMI_RESOLVE_FILE, NULL, 0u,
                                     path, sizeof(path), err, sizeof(err));
        if (rrc == 1) {
            if (if_exists) {
                rt_sql_set_status(sql, 0, "00000", 0, NULL);
                return 0;
            }
            rt_sql_set_status(sql, -204, "42704", 0, "table not found");
            return sql->sqlcode;
        }
        if (rrc < 0) {
            rt_sql_set_status(sql, -901, "58004", 0, err);
            return sql->sqlcode;
        }
        {
            IbmiStoreStatus dst = ibmi_store_delete_bundle(path, err, sizeof(err));
            if (dst == IBMI_STORE_OK) {
                rt_sql_set_status(sql, 0, "00000", 0, NULL);
                return 0;
            }
            if (dst == IBMI_STORE_NOT_FOUND && if_exists) {
                rt_sql_set_status(sql, 0, "00000", 0, NULL);
                return 0;
            }
            rt_sql_set_status(sql, dst == IBMI_STORE_NOT_FOUND ? -204 : -901,
                              dst == IBMI_STORE_NOT_FOUND ? "42704" : "58004",
                              0, err);
            return sql->sqlcode;
        }
    }
}

static int rt_sql_tok_is_cmp(IbmiSqlTokKind k)
{
    return k == IBMI_SQL_TOK_EQ || k == IBMI_SQL_TOK_NE
        || k == IBMI_SQL_TOK_LT || k == IBMI_SQL_TOK_LE
        || k == IBMI_SQL_TOK_GT || k == IBMI_SQL_TOK_GE;
}

/* Return 1 if the target_idx-th `?` placeholder in sql_text sits in a SQL
 * value comparison (=, <>, !=, <, <=, >, >=, BETWEEN, IN (...)) where Db2
 * ignores trailing blanks on CHAR/VARCHAR operands (never LIKE / SELECT expr). */
static int rt_sql_tok_is_expr_op(const IbmiSqlTok *t)
{
    if (t == NULL) {
        return 0;
    }
    if (t->kind == IBMI_SQL_TOK_CONCAT || t->kind == IBMI_SQL_TOK_PLUS
            || t->kind == IBMI_SQL_TOK_MINUS || t->kind == IBMI_SQL_TOK_STAR
            || t->kind == IBMI_SQL_TOK_SLASH) {
        return 1;
    }
    if (t->kind == IBMI_SQL_TOK_IDENT && strcmp(t->text, "CONCAT") == 0) {
        return 1;
    }
    return 0;
}

static int rt_sql_param_is_cmp(const char *sql_text, size_t target_idx)
{
    const char *p = sql_text;
    size_t qidx = 0u;
    IbmiSqlTok prev, prev2, tok;
    int have_prev = 0, have_prev2 = 0;
    int in_depth = 0;
    int paren_depth = 0;

    if (sql_text == NULL) {
        return 0;
    }
    memset(&prev, 0, sizeof(prev));
    memset(&prev2, 0, sizeof(prev2));
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (p[0] == '-' && p[1] == '-') {
            while (*p != '\0' && *p != '\n') p++;
            continue;
        }
        if (p[0] == '/' && p[1] == '*') {
            p += 2;
            while (*p != '\0' && !(p[0] == '*' && p[1] == '/')) p++;
            if (p[0] == '*' && p[1] == '/') p += 2;
            continue;
        }
        if (*p == '?') {
            p++;
            if (qidx == target_idx) {
                IbmiSqlTok next;
                int have_next = (rt_sql_peek(p, &next) != IBMI_SQL_TOK_EOF);
                if (have_prev && prev.kind == IBMI_SQL_TOK_IDENT
                        && (strcmp(prev.text, "LIKE") == 0
                            || strcmp(prev.text, "ILIKE") == 0)) {
                    return 0;
                }
                if ((have_prev && rt_sql_tok_is_expr_op(&prev))
                        || (have_next && rt_sql_tok_is_expr_op(&next))) {
                    return 0;
                }
                if (have_prev && rt_sql_tok_is_cmp(prev.kind)) {
                    return 1;
                }
                if (have_prev && prev.kind == IBMI_SQL_TOK_IDENT
                        && strcmp(prev.text, "BETWEEN") == 0) {
                    return 1;
                }
                if (have_prev && prev.kind == IBMI_SQL_TOK_IDENT
                        && strcmp(prev.text, "AND") == 0
                        && have_prev2 && prev2.kind == IBMI_SQL_TOK_IDENT
                        && strcmp(prev2.text, "BETWEEN") == 0) {
                    return 1;
                }
                if (in_depth > 0 && paren_depth == in_depth) {
                    return 1;
                }
                if (have_next && rt_sql_tok_is_cmp(next.kind)) {
                    return 1;
                }
                return 0;
            }
            qidx++;
            prev2 = prev;
            have_prev2 = have_prev;
            memset(&prev, 0, sizeof(prev));
            prev.kind = IBMI_SQL_TOK_NUMBER;
            have_prev = 1;
            continue;
        }
        if (ibmi_sql_lex_next(&p, &tok) == IBMI_SQL_TOK_EOF) {
            break;
        }
        if (tok.kind == IBMI_SQL_TOK_LPAREN) {
            paren_depth++;
            if (have_prev && prev.kind == IBMI_SQL_TOK_IDENT
                    && strcmp(prev.text, "IN") == 0 && in_depth == 0) {
                in_depth = paren_depth;
            }
        } else if (tok.kind == IBMI_SQL_TOK_RPAREN) {
            if (paren_depth == in_depth) {
                in_depth = 0;
            }
            if (paren_depth > 0) {
                paren_depth--;
            }
        }
        prev2 = prev;
        have_prev2 = have_prev;
        prev = tok;
        have_prev = 1;
    }
    return 0;
}

static char *rt_sql_rtrim_dup(const char *s)
{
    size_t len;
    char *copy;
    if (s == NULL) {
        return NULL;
    }
    len = strlen(s);
    while (len > 0u && s[len - 1u] == ' ') {
        len--;
    }
    copy = (char *)malloc(len + 1u);
    if (copy == NULL) {
        return NULL;
    }
    if (len > 0u) {
        memcpy(copy, s, len);
    }
    copy[len] = '\0';
    return copy;
}

static int rt_sql_try_pg_dml_pushdown(IbmiRpgSql *sql, const char *sql_text,
                                      const IbmiRpgSqlVal *params, size_t n_params)
{
    const char *schema;
    const char *qtemp_schema;
    char *pg_sql = NULL;
    size_t pcount = 0u, i;
    char err[256];
    char sqlstate[8];
    const char **param_ptrs = NULL;
    char (*num_bufs)[64] = NULL;
    char **str_bufs = NULL;
    int64_t rows_aff = 0;
    int trc, drc;
    IbmiStoreLayout *target_layout = NULL;
    int has_layout = 0;
    char dml_lib[32], dml_tbl[32];

    if (sql == NULL || sql->job == NULL
            || sql->job->storage_backend != IBMI_BACKEND_POSTGRES
            || sql->job->pg == NULL) {
        return 1;
    }
    err[0] = '\0';
    schema = ibmi_job_resolve_pg_schema(sql->job, NULL, 0, err, sizeof(err));
    if (schema == NULL) {
        schema = "public";
    }
    qtemp_schema = ibmi_job_qtemp_pg_name(sql->job);

    /* Load target table metadata for INSERT/UPDATE so PACKED/ZONED columns
     * enforce Db2 truncation (TRUNC) and CHAR columns normalize trailing blanks. */
    rt_sql_extract_dml_target(sql_text, dml_lib, sizeof(dml_lib),
                              dml_tbl, sizeof(dml_tbl));
    if (dml_tbl[0] != '\0') {
        const char *vp = sql_text;
        IbmiSqlTok vtok;
        if (ibmi_sql_lex_next(&vp, &vtok) == IBMI_SQL_TOK_IDENT
                && (strcmp(vtok.text, "INSERT") == 0
                    || strcmp(vtok.text, "UPDATE") == 0)) {
            const char *tschema = ibmi_job_resolve_pg_schema(
                sql->job, dml_lib[0] ? dml_lib : NULL, 0, NULL, 0u);
            if (tschema != NULL) {
                target_layout = (IbmiStoreLayout *)calloc(1u, sizeof(*target_layout));
                if (target_layout != NULL
                        && ibmi_pg_load_meta(sql->job->pg, tschema, dml_tbl,
                                             target_layout, NULL, 0u) == 0) {
                    has_layout = 1;
                }
            }
        }
    }

    pg_sql = (char *)malloc(8192u);
    if (pg_sql == NULL) {
        free(target_layout);
        return 1;
    }
    err[0] = '\0';
    trc = ibmi_pg_translate_dml_sql_ex(sql_text, schema, qtemp_schema,
                                       has_layout ? target_layout : NULL,
                                       pg_sql, 8192u,
                                       &pcount, err, sizeof(err));
    free(target_layout);
    if (trc < 0) {
        free(pg_sql);
        rt_sql_set_status(sql, -104, "42601", 0, err);
        return -1;
    }
    if (trc != 0) {
        free(pg_sql);
        return 1; /* Not a pushdown DML statement; use existing path. */
    }
    if (pcount > n_params || (pcount > 0u && params == NULL)) {
        free(pg_sql);
        rt_sql_set_status(sql, -313, "07001", 0, "missing host parameter for DML");
        return -1;
    }
    if (pcount > 0u) {
        param_ptrs = (const char **)calloc(pcount, sizeof(*param_ptrs));
        num_bufs = (char (*)[64])calloc(pcount, sizeof(*num_bufs));
        str_bufs = (char **)calloc(pcount, sizeof(*str_bufs));
        if (param_ptrs == NULL || num_bufs == NULL || str_bufs == NULL) {
            free(param_ptrs);
            free(num_bufs);
            free(str_bufs);
            free(pg_sql);
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            return -1;
        }
        for (i = 0u; i < pcount; i++) {
            const IbmiRpgSqlVal *v = &params[i];
            if (v->is_null) {
                param_ptrs[i] = NULL;
            } else if (v->kind == IBMI_SQLVAL_INT) {
                snprintf(num_bufs[i], sizeof(num_bufs[i]), "%" PRId64, v->i64_val);
                param_ptrs[i] = num_bufs[i];
            } else if (v->kind == IBMI_SQLVAL_DEC) {
                ibmi_rt_fmt_dec(v->i64_val, v->scale, num_bufs[i], sizeof(num_bufs[i]));
                param_ptrs[i] = num_bufs[i];
            } else if (v->kind == IBMI_SQLVAL_DEC128) {
                ibmi_rt_fmt_dec128(v->i128_val, v->scale, num_bufs[i], sizeof(num_bufs[i]));
                param_ptrs[i] = num_bufs[i];
            } else {
                const char *sv = v->str_val != NULL ? v->str_val : "";
                if (rt_sql_param_is_cmp(sql_text, i)) {
                    str_bufs[i] = rt_sql_rtrim_dup(sv);
                    param_ptrs[i] = str_bufs[i] != NULL ? str_bufs[i] : sv;
                } else {
                    param_ptrs[i] = sv;
                }
            }
        }
    }

    sqlstate[0] = '\0';
    drc = ibmi_pg_exec_dml(sql->job->pg, pg_sql, param_ptrs, pcount,
                           &rows_aff, sqlstate, sizeof(sqlstate),
                           err, sizeof(err));
    if (str_bufs != NULL) {
        for (i = 0u; i < pcount; i++) {
            free(str_bufs[i]);
        }
        free(str_bufs);
    }
    free(param_ptrs);
    free(num_bufs);
    free(pg_sql);

    if (drc != 0) {
        if (strcmp(sqlstate, "23505") == 0) {
            rt_sql_set_status(sql, -803, "23505", 0, err);
        } else if (strcmp(sqlstate, "42P01") == 0) {
            rt_sql_set_status(sql, -204, "42704", 0, err);
        } else {
            rt_sql_set_status(sql, -901, sqlstate[0] ? sqlstate : "58004", 0, err);
        }
        return -1;
    }

    /* DB2-for-i: UPDATE or DELETE affecting 0 rows returns SQLCODE +100 (02000). */
    {
        const char *p = sql_text;
        IbmiSqlTok verb;
        int is_ins = (ibmi_sql_lex_next(&p, &verb) == IBMI_SQL_TOK_IDENT
                      && strcmp(verb.text, "INSERT") == 0);
        if (!is_ins && rows_aff == 0) {
            rt_sql_set_status(sql, 100, "02000", 0, NULL);
        } else {
            rt_sql_set_status(sql, 0, "00000", (int32_t)rows_aff, NULL);
        }
    }
    return 0;
}

int ibmi_rt_sql_exec(IbmiRpgSql *sql, const char *sql_text,
                     const IbmiRpgSqlVal *params, size_t n_params)
{
    char *expanded = NULL;
    char err[384];
    const char *p;
    IbmiSqlTok verb;
    int sub_rc;
    size_t stmts_run = 0u;
    int exec_rc;

    if (sql == NULL || sql->job == NULL || sql_text == NULL) {
        if (sql != NULL) {
            rt_sql_set_status(sql, -901, "58004", 0, "NULL sql context or text");
            return sql->sqlcode;
        }
        return -901;
    }
    /* Fast path on PostgreSQL: parameterized $1..$N DML pushdown (zero interpolation). */
    {
        int dml_rc = rt_sql_try_pg_dml_pushdown(sql, sql_text, params, n_params);
        if (dml_rc <= 0) {
            return sql->sqlcode;
        }
    }
    err[0] = '\0';
    sub_rc = rt_sql_substitute_params(sql_text, params, n_params,
                                      &expanded, err, sizeof(err));
    if (sub_rc != 0) {
        rt_sql_set_status(sql, sub_rc == -313 ? -313 : -901,
                          sub_rc == -313 ? "07001" : "58004", 0, err);
        return sql->sqlcode;
    }

    p = expanded;
    if (ibmi_sql_lex_next(&p, &verb) != IBMI_SQL_TOK_IDENT) {
        free(expanded);
        rt_sql_set_status(sql, 0, "00000", 0, NULL);
        return 0;
    }
    if (strcmp(verb.text, "SET") == 0) {
        IbmiSqlTok sub;
        if (ibmi_sql_lex_next(&p, &sub) == IBMI_SQL_TOK_IDENT) {
            if (strcmp(sub.text, "OPTION") == 0) {
                free(expanded);
                rt_sql_set_status(sql, 0, "00000", 0, NULL);
                return 0;
            }
            if (strcmp(sub.text, "CURRENT") == 0) {
                if (ibmi_sql_lex_next(&p, &sub) != IBMI_SQL_TOK_IDENT) {
                    free(expanded);
                    rt_sql_set_status(sql, -104, "42601", 0,
                                      "EXEC SQL SET CURRENT: missing target");
                    return sql->sqlcode;
                }
            }
            if (strcmp(sub.text, "SCHEMA") == 0) {
                IbmiSqlTok sch, trail;
                IbmiSqlTokKind tk = ibmi_sql_lex_next(&p, &sch);
                if (tk == IBMI_SQL_TOK_EQ) {
                    tk = ibmi_sql_lex_next(&p, &sch);
                }
                if ((tk == IBMI_SQL_TOK_IDENT || tk == IBMI_SQL_TOK_STRING)
                        && sch.text[0] != '\0') {
                    IbmiSqlTokKind next_tk = ibmi_sql_lex_next(&p, &trail);
                    if (next_tk == IBMI_SQL_TOK_EOF) {
                        char norm_sch[64];
                        size_t si, sl = strlen(sch.text);
                        int valid_id = (sl > 0u && sl < sizeof(norm_sch));
                        for (si = 0u; si < sl && valid_id; si++) {
                            unsigned char ch = (unsigned char)sch.text[si];
                            if (!(isalnum(ch) || ch == '_' || ch == '$' || ch == '#' || ch == '@')) {
                                valid_id = 0;
                            } else {
                                norm_sch[si] = (char)toupper(ch);
                            }
                        }
                        if (valid_id) {
                            norm_sch[sl] = '\0';
                            snprintf(sql->job->pg_schema, sizeof(sql->job->pg_schema),
                                     "%.63s", norm_sch);
                            snprintf(sql->job->curlib, sizeof(sql->job->curlib),
                                     "%.15s", norm_sch);
                            free(expanded);
                            rt_sql_set_status(sql, 0, "00000", 0, NULL);
                            return 0;
                        }
                    }
                }
            }
        }
        free(expanded);
        rt_sql_set_status(sql, -104, "42601", 0,
                          "EXEC SQL SET statement is not supported (only SET OPTION and SET SCHEMA)");
        return sql->sqlcode;
    }
    if (strcmp(verb.text, "COMMIT") == 0) {
        int crc = ibmi_job_commit(sql->job, err, sizeof(err));
        free(expanded);
        if (crc == 0) {
            rt_sql_set_status(sql, 0, "00000", 0, NULL);
            return 0;
        }
        rt_sql_set_status(sql, -7008, "55019", 0, err);
        return sql->sqlcode;
    }
    if (strcmp(verb.text, "ROLLBACK") == 0) {
        int rrc = ibmi_job_rolbk(sql->job, err, sizeof(err));
        free(expanded);
        if (rrc == 0) {
            rt_sql_set_status(sql, 0, "00000", 0, NULL);
            return 0;
        }
        rt_sql_set_status(sql, -7008, "55019", 0, err);
        return sql->sqlcode;
    }
    if (strcmp(verb.text, "DROP") == 0) {
        int rc = rt_sql_exec_drop_table(sql, expanded);
        free(expanded);
        return rc;
    }

    {
        char lib[32], tbl[32];
        rt_sql_extract_dml_target(expanded, lib, sizeof(lib), tbl, sizeof(tbl));

        if (sql->job->storage_backend == IBMI_BACKEND_POSTGRES
                && sql->job->pg != NULL) {
            const char *schema = ibmi_job_resolve_pg_schema(
                sql->job, rt_has_explicit_lib(lib) ? lib : NULL,
                1, err, sizeof(err));
            if (schema == NULL) {
                free(expanded);
                rt_sql_set_status(sql, -901, "58004", 0, err);
                return sql->sqlcode;
            }
            exec_rc = ibmi_sql_exec_script_pg_ex(sql->job->pg, schema,
                                                 ibmi_job_qtemp_pg_name(sql->job),
                                                 expanded,
                                                 &stmts_run, err, sizeof(err));
        } else {
            char lib_dir_buf[512];
            const char *lib_dir = NULL;

            if (lib[0] != '\0' && rt_eq_ci(lib, "QTEMP")) {
                if (ibmi_job_ensure_qtemp_dir(sql->job, err, sizeof(err)) == NULL) {
                    free(expanded);
                    rt_sql_set_status(sql, -901, "58004", 0, err);
                    return sql->sqlcode;
                }
            } else if (lib[0] == '\0' && sql->job->curlib[0] != '\0'
                    && rt_eq_ci(sql->job->curlib, "QTEMP")) {
                if (ibmi_job_ensure_qtemp_dir(sql->job, err, sizeof(err)) == NULL) {
                    free(expanded);
                    rt_sql_set_status(sql, -901, "58004", 0, err);
                    return sql->sqlcode;
                }
            }

            if (tbl[0] != '\0' && strcmp(verb.text, "CREATE") != 0) {
                char resolved[512];
                char rerr[128];
                if (ibmi_libl_resolve_path(&sql->job->libl,
                                           lib[0] ? lib : NULL, tbl,
                                           IBMI_RESOLVE_FILE, NULL, 0u,
                                           resolved, sizeof(resolved),
                                           rerr, sizeof(rerr)) == 0) {
                    char *slash = strrchr(resolved, '/');
                    if (slash != NULL && slash != resolved) {
                        size_t dlen = (size_t)(slash - resolved);
                        if (dlen < sizeof(lib_dir_buf)) {
                            memcpy(lib_dir_buf, resolved, dlen);
                            lib_dir_buf[dlen] = '\0';
                            lib_dir = lib_dir_buf;
                        }
                    }
                }
            }
            if (lib_dir == NULL) {
                lib_dir = rt_find_dir_lib(sql->job, lib[0] ? lib : NULL);
            }
            if (lib_dir == NULL) {
                free(expanded);
                rt_sql_set_status(sql, -204, "42704", 0,
                                  "no writable directory library in *LIBL");
                return sql->sqlcode;
            }
            ibmi_job_suspend_local_files(sql->job);
            if (ibmi_job_cmtctl_active(sql->job) && tbl[0] != '\0'
                    && strcmp(verb.text, "CREATE") != 0) {
                IbmiStoreHandle *snap_h = NULL;
                char serr[128];
                if (ibmi_job_open_file(sql->job, lib[0] ? lib : NULL, tbl,
                                       IBMI_STORE_INPUT, &snap_h,
                                       serr, sizeof(serr)) == 0 && snap_h != NULL) {
                    (void)ibmi_job_close_file(sql->job, snap_h);
                }
            }
            exec_rc = ibmi_sql_exec_script(lib_dir, expanded, &stmts_run,
                                           err, sizeof(err));
            ibmi_job_resume_local_files(sql->job);
        }
    }

    free(expanded);
    if (exec_rc == 0) {
        rt_sql_set_status(sql, 0, "00000", (int32_t)stmts_run, NULL);
        return 0;
    }
    if (strstr(err, "duplicate") != NULL || strstr(err, "DUPLICATE") != NULL) {
        rt_sql_set_status(sql, -803, "23505", 0, err);
    } else if (strstr(err, "not found") != NULL || strstr(err, "not_found") != NULL) {
        rt_sql_set_status(sql, -204, "42704", 0, err);
    } else {
        rt_sql_set_status(sql, -901, "58004", 0, err);
    }
    return sql->sqlcode;
}

/* ---- SELECT Query Parser & Evaluator (over IbmiStoreHandle: local + PG) ---- */

typedef enum {
    RT_SEL_COL = 0,
    RT_SEL_STAR,
    RT_SEL_COUNT_STAR,
    RT_SEL_COUNT_COL,
    RT_SEL_SUM,
    RT_SEL_MIN,
    RT_SEL_MAX,
    RT_SEL_LIT_NUM,
    RT_SEL_LIT_STR
} RtSelKind;

typedef struct {
    RtSelKind kind;
    char col_name[IBMI_STORE_MAX_NAME];
    int field_idx;
    int has_coalesce;
    int coalesce_is_str;
    int64_t coalesce_num;
    unsigned coalesce_scale;
    char coalesce_str[256];
    int64_t lit_num;
    unsigned lit_scale;
    char lit_str[256];
} RtSelItem;

typedef struct {
    char col_name[IBMI_STORE_MAX_NAME];
    int field_idx; /* >= 0 if resolved to table field; -1 if select ordinal */
    int select_idx;
    int descending;
} RtOrderKey;

typedef struct {
    int distinct;
    int is_aggregate;
    char lib_name[32];
    char table_name[IBMI_STORE_MAX_NAME];
    char table_alias[IBMI_STORE_MAX_NAME];
    size_t sel_count;
    RtSelItem sel[IBMI_RT_MAX_SQL_COLS];
    const char *where_start;
    const char *where_end;
    size_t order_count;
    RtOrderKey order[8];
    int has_limit;
    size_t limit_rows;
} RtSqlQuery;

static int rt_sql_parse_col_ref(const char **p, char *col_out, size_t col_cap)
{
    IbmiSqlTok t1, t2;
    if (ibmi_sql_lex_next(p, &t1) != IBMI_SQL_TOK_IDENT) {
        return -1;
    }
    if (rt_sql_peek(*p, &t2) == IBMI_SQL_TOK_DOT) {
        (void)ibmi_sql_lex_next(p, &t2);
        if (ibmi_sql_lex_next(p, &t1) != IBMI_SQL_TOK_IDENT) {
            return -1;
        }
    }
    rt_copy_trunc(col_out, col_cap, t1.text);
    return 0;
}

static int rt_sql_parse_signed_num(const char **p, int64_t *val_out,
                                   unsigned *scale_out)
{
    IbmiSqlTok t;
    int neg = 0;
    if (rt_sql_peek(*p, &t) == IBMI_SQL_TOK_MINUS) {
        (void)ibmi_sql_lex_next(p, &t);
        neg = 1;
    } else if (t.kind == IBMI_SQL_TOK_PLUS) {
        (void)ibmi_sql_lex_next(p, &t);
    }
    if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_NUMBER) {
        return -1;
    }
    *val_out = neg ? -t.num_val : t.num_val;
    *scale_out = t.num_scale;
    return 0;
}

static int rt_sql_parse_sel_core(const char **p, RtSelItem *it)
{
    IbmiSqlTok t, next;
    if (rt_sql_peek(*p, &t) == IBMI_SQL_TOK_STAR) {
        (void)ibmi_sql_lex_next(p, &t);
        it->kind = RT_SEL_STAR;
        return 0;
    }
    if (t.kind == IBMI_SQL_TOK_STRING) {
        (void)ibmi_sql_lex_next(p, &t);
        it->kind = RT_SEL_LIT_STR;
        snprintf(it->lit_str, sizeof(it->lit_str), "%s", t.text);
        return 0;
    }
    if (t.kind == IBMI_SQL_TOK_NUMBER || t.kind == IBMI_SQL_TOK_MINUS
            || t.kind == IBMI_SQL_TOK_PLUS) {
        it->kind = RT_SEL_LIT_NUM;
        return rt_sql_parse_signed_num(p, &it->lit_num, &it->lit_scale);
    }
    if (t.kind != IBMI_SQL_TOK_IDENT) {
        return -1;
    }
    (void)ibmi_sql_lex_next(p, &t);
    if (rt_sql_peek(*p, &next) == IBMI_SQL_TOK_LPAREN) {
        (void)ibmi_sql_lex_next(p, &next);
        if (strcmp(t.text, "COUNT") == 0) {
            if (rt_sql_peek(*p, &next) == IBMI_SQL_TOK_STAR) {
                (void)ibmi_sql_lex_next(p, &next);
                it->kind = RT_SEL_COUNT_STAR;
            } else {
                if (rt_sql_parse_col_ref(p, it->col_name,
                                         sizeof(it->col_name)) != 0) {
                    return -1;
                }
                it->kind = RT_SEL_COUNT_COL;
            }
            return ibmi_sql_lex_next(p, &next) == IBMI_SQL_TOK_RPAREN ? 0 : -1;
        }
        if (strcmp(t.text, "SUM") == 0 || strcmp(t.text, "MIN") == 0
                || strcmp(t.text, "MAX") == 0) {
            if (rt_sql_parse_col_ref(p, it->col_name, sizeof(it->col_name)) != 0) {
                return -1;
            }
            if (ibmi_sql_lex_next(p, &next) != IBMI_SQL_TOK_RPAREN) {
                return -1;
            }
            if (strcmp(t.text, "SUM") == 0) it->kind = RT_SEL_SUM;
            else if (strcmp(t.text, "MIN") == 0) it->kind = RT_SEL_MIN;
            else it->kind = RT_SEL_MAX;
            return 0;
        }
        if (strcmp(t.text, "COALESCE") == 0 || strcmp(t.text, "IFNULL") == 0) {
            if (rt_sql_parse_sel_core(p, it) != 0) {
                return -1;
            }
            if (ibmi_sql_lex_next(p, &next) != IBMI_SQL_TOK_COMMA) {
                return -1;
            }
            it->has_coalesce = 1;
            if (rt_sql_peek(*p, &next) == IBMI_SQL_TOK_STRING) {
                (void)ibmi_sql_lex_next(p, &next);
                it->coalesce_is_str = 1;
                snprintf(it->coalesce_str, sizeof(it->coalesce_str),
                         "%s", next.text);
            } else if (rt_sql_parse_signed_num(p, &it->coalesce_num,
                                               &it->coalesce_scale) == 0) {
                it->coalesce_is_str = 0;
            } else {
                return -1;
            }
            return ibmi_sql_lex_next(p, &next) == IBMI_SQL_TOK_RPAREN ? 0 : -1;
        }
        return -1;
    }
    if (next.kind == IBMI_SQL_TOK_DOT) {
        (void)ibmi_sql_lex_next(p, &next);
        if (rt_sql_peek(*p, &next) == IBMI_SQL_TOK_STAR) {
            (void)ibmi_sql_lex_next(p, &next);
            it->kind = RT_SEL_STAR;
            return 0;
        }
        if (ibmi_sql_lex_next(p, &t) != IBMI_SQL_TOK_IDENT) {
            return -1;
        }
    }
    it->kind = RT_SEL_COL;
    rt_copy_trunc(it->col_name, sizeof(it->col_name), t.text);
    return 0;
}

static int rt_sql_parse_select(const char *sql_text, RtSqlQuery *q,
                               char *err, size_t err_size)
{
    const char *p = sql_text;
    IbmiSqlTok t;

    memset(q, 0, sizeof(*q));
    if (ibmi_sql_lex_next(&p, &t) != IBMI_SQL_TOK_IDENT
            || strcmp(t.text, "SELECT") != 0) {
        rt_seterr(err, err_size, "expected SELECT");
        return -1;
    }
    if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "DISTINCT") == 0) {
        (void)ibmi_sql_lex_next(&p, &t);
        q->distinct = 1;
    }
    for (;;) {
        RtSelItem *it;
        if (q->sel_count >= IBMI_RT_MAX_SQL_COLS) {
            rt_seterr(err, err_size, "too many SELECT items");
            return -1;
        }
        it = &q->sel[q->sel_count];
        memset(it, 0, sizeof(*it));
        it->field_idx = -1;
        if (rt_sql_parse_sel_core(&p, it) != 0) {
            rt_seterr(err, err_size, "invalid SELECT expression");
            return -1;
        }
        if (it->kind == RT_SEL_COUNT_STAR || it->kind == RT_SEL_COUNT_COL
                || it->kind == RT_SEL_SUM || it->kind == RT_SEL_MIN
                || it->kind == RT_SEL_MAX) {
            q->is_aggregate = 1;
        }
        q->sel_count++;
        /* Optional AS alias or bare alias before comma/FROM/INTO */
        if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT) {
            if (strcmp(t.text, "AS") == 0) {
                (void)ibmi_sql_lex_next(&p, &t);
                (void)ibmi_sql_lex_next(&p, &t);
            } else if (strcmp(t.text, "FROM") != 0 && strcmp(t.text, "INTO") != 0) {
                (void)ibmi_sql_lex_next(&p, &t);
            }
        }
        if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_COMMA) {
            (void)ibmi_sql_lex_next(&p, &t);
            continue;
        }
        break;
    }
    /* Optional INTO clause (skip host targets if caller kept INTO in SQL) */
    if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "INTO") == 0) {
        (void)ibmi_sql_lex_next(&p, &t);
        for (;;) {
            IbmiSqlTok tk;
            if (rt_sql_peek(p, &tk) == IBMI_SQL_TOK_IDENT
                    && strcmp(tk.text, "FROM") == 0) {
                break;
            }
            if (ibmi_sql_lex_next(&p, &tk) == IBMI_SQL_TOK_EOF) {
                rt_seterr(err, err_size, "expected FROM after INTO");
                return -1;
            }
        }
    }
    if (ibmi_sql_lex_next(&p, &t) != IBMI_SQL_TOK_IDENT
            || strcmp(t.text, "FROM") != 0) {
        rt_seterr(err, err_size, "expected FROM");
        return -1;
    }
    if (rt_sql_parse_qual_table(&p, q->lib_name, sizeof(q->lib_name),
                                q->table_name, sizeof(q->table_name)) != 0) {
        rt_seterr(err, err_size, "expected table name after FROM");
        return -1;
    }
    /* Optional table alias */
    if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "WHERE") != 0
            && strcmp(t.text, "ORDER") != 0
            && strcmp(t.text, "FETCH") != 0
            && strcmp(t.text, "LIMIT") != 0
            && strcmp(t.text, "FOR") != 0
            && strcmp(t.text, "WITH") != 0) {
        if (strcmp(t.text, "AS") == 0) {
            (void)ibmi_sql_lex_next(&p, &t);
            if (ibmi_sql_lex_next(&p, &t) == IBMI_SQL_TOK_IDENT) {
                rt_copy_trunc(q->table_alias, sizeof(q->table_alias), t.text);
            }
        } else {
            (void)ibmi_sql_lex_next(&p, &t);
            rt_copy_trunc(q->table_alias, sizeof(q->table_alias), t.text);
        }
    }
    /* Optional WHERE clause: capture token slice up to ORDER/FETCH/LIMIT/FOR/WITH/;/EOF */
    if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "WHERE") == 0) {
        int depth = 0;
        (void)ibmi_sql_lex_next(&p, &t);
        q->where_start = p;
        for (;;) {
            const char *before = p;
            IbmiSqlTok wt;
            if (ibmi_sql_lex_next(&p, &wt) == IBMI_SQL_TOK_EOF) {
                q->where_end = before;
                break;
            }
            if (wt.kind == IBMI_SQL_TOK_LPAREN) {
                depth++;
            } else if (wt.kind == IBMI_SQL_TOK_RPAREN && depth > 0) {
                depth--;
            } else if (depth == 0
                    && (wt.kind == IBMI_SQL_TOK_SEMI
                        || (wt.kind == IBMI_SQL_TOK_IDENT
                            && (strcmp(wt.text, "ORDER") == 0
                                || strcmp(wt.text, "FETCH") == 0
                                || strcmp(wt.text, "LIMIT") == 0
                                || strcmp(wt.text, "FOR") == 0
                                || strcmp(wt.text, "WITH") == 0)))) {
                q->where_end = before;
                p = before;
                break;
            }
        }
    }
    /* Optional ORDER BY */
    if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "ORDER") == 0) {
        (void)ibmi_sql_lex_next(&p, &t);
        if (ibmi_sql_lex_next(&p, &t) != IBMI_SQL_TOK_IDENT
                || strcmp(t.text, "BY") != 0) {
            rt_seterr(err, err_size, "expected BY after ORDER");
            return -1;
        }
        for (;;) {
            RtOrderKey *ok;
            if (q->order_count >= 8u) {
                rt_seterr(err, err_size, "too many ORDER BY columns");
                return -1;
            }
            ok = &q->order[q->order_count];
            memset(ok, 0, sizeof(*ok));
            ok->field_idx = -1;
            ok->select_idx = -1;
            if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_NUMBER) {
                (void)ibmi_sql_lex_next(&p, &t);
                ok->select_idx = (int)(t.num_val - 1);
            } else if (rt_sql_parse_col_ref(&p, ok->col_name,
                                            sizeof(ok->col_name)) != 0) {
                rt_seterr(err, err_size, "expected column name in ORDER BY");
                return -1;
            }
            if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT) {
                if (strcmp(t.text, "DESC") == 0) {
                    (void)ibmi_sql_lex_next(&p, &t);
                    ok->descending = 1;
                } else if (strcmp(t.text, "ASC") == 0) {
                    (void)ibmi_sql_lex_next(&p, &t);
                }
            }
            q->order_count++;
            if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_COMMA) {
                (void)ibmi_sql_lex_next(&p, &t);
                continue;
            }
            break;
        }
    }
    /* Optional FETCH FIRST n ROW[S] ONLY / LIMIT n */
    if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "FETCH") == 0) {
        (void)ibmi_sql_lex_next(&p, &t);
        if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
                && strcmp(t.text, "FIRST") == 0) {
            (void)ibmi_sql_lex_next(&p, &t);
        }
        if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_NUMBER) {
            (void)ibmi_sql_lex_next(&p, &t);
            q->has_limit = 1;
            q->limit_rows = t.num_val > 0 ? (size_t)t.num_val : 0u;
        } else {
            q->has_limit = 1;
            q->limit_rows = 1u;
        }
    } else if (rt_sql_peek(p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "LIMIT") == 0) {
        (void)ibmi_sql_lex_next(&p, &t);
        if (ibmi_sql_lex_next(&p, &t) == IBMI_SQL_TOK_NUMBER) {
            q->has_limit = 1;
            q->limit_rows = t.num_val > 0 ? (size_t)t.num_val : 0u;
        }
    }
    return 0;
}

/* Recursive-descent WHERE evaluator (handles OR, AND, NOT, parens,
 * =, <>, !=, <, <=, >, >=, LIKE, NOT LIKE, IN, BETWEEN, IS [NOT] NULL). */
typedef struct {
    const IbmiStoreLayout *layout;
    const uint8_t *rec;
    const char *p;
    int err;
} RtWhereEval;

typedef struct {
    int is_str;
    int64_t num_val;
    unsigned num_scale;
    char str_val[IBMI_RT_MAX_SQL_VAL];
} RtWhereVal;

static int rt_where_parse_or(RtWhereEval *ev);

static int rt_where_read_val(RtWhereEval *ev, RtWhereVal *out)
{
    IbmiSqlTok t, next;
    memset(out, 0, sizeof(*out));
    if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_STRING) {
        (void)ibmi_sql_lex_next(&ev->p, &t);
        out->is_str = 1;
        snprintf(out->str_val, sizeof(out->str_val), "%s", t.text);
        return 0;
    }
    if (t.kind == IBMI_SQL_TOK_NUMBER || t.kind == IBMI_SQL_TOK_MINUS
            || t.kind == IBMI_SQL_TOK_PLUS) {
        out->is_str = 0;
        return rt_sql_parse_signed_num(&ev->p, &out->num_val, &out->num_scale);
    }
    if (t.kind == IBMI_SQL_TOK_IDENT) {
        char col[IBMI_STORE_MAX_NAME];
        int upper_wrap = 0, trim_wrap = 0;
        const IbmiStoreField *fld;

        (void)ibmi_sql_lex_next(&ev->p, &t);
        if (rt_sql_peek(ev->p, &next) == IBMI_SQL_TOK_LPAREN) {
            if (strcmp(t.text, "UPPER") == 0) upper_wrap = 1;
            else if (strcmp(t.text, "TRIM") == 0 || strcmp(t.text, "RTRIM") == 0) trim_wrap = 1;
            else return -1;
            (void)ibmi_sql_lex_next(&ev->p, &next);
            if (rt_sql_parse_col_ref(&ev->p, col, sizeof(col)) != 0) {
                return -1;
            }
            if (ibmi_sql_lex_next(&ev->p, &next) != IBMI_SQL_TOK_RPAREN) {
                return -1;
            }
        } else if (next.kind == IBMI_SQL_TOK_DOT) {
            (void)ibmi_sql_lex_next(&ev->p, &next);
            if (ibmi_sql_lex_next(&ev->p, &t) != IBMI_SQL_TOK_IDENT) {
                return -1;
            }
            rt_copy_trunc(col, sizeof(col), t.text);
        } else {
            rt_copy_trunc(col, sizeof(col), t.text);
        }
        fld = rt_find_field(ev->layout, col);
        if (fld == NULL) {
            return -1;
        }
        if (rt_field_is_numeric(fld->type) && !upper_wrap && !trim_wrap) {
            out->is_str = 0;
            out->num_scale = fld->decimals;
            return ibmi_sql_decode_store_field_num(ev->rec,
                                                   ev->layout->record_length,
                                                   fld, &out->num_val);
        }
        out->is_str = 1;
        if (rt_decode_field_str_safe(ev->rec, ev->layout->record_length,
                                     fld, out->str_val,
                                     sizeof(out->str_val)) != 0) {
            return -1;
        }
        if (upper_wrap) {
            size_t k;
            for (k = 0; out->str_val[k] != '\0'; k++) {
                out->str_val[k] = (char)toupper((unsigned char)out->str_val[k]);
            }
        }
        if (trim_wrap) {
            ibmi_rt_trim(out->str_val, out->str_val, sizeof(out->str_val));
        }
        return 0;
    }
    return -1;
}

static int rt_where_cmp_vals(const RtWhereVal *a, const RtWhereVal *b)
{
    if (!a->is_str && !b->is_str) {
        unsigned scale = a->num_scale > b->num_scale ? a->num_scale : b->num_scale;
        int64_t av = a->num_val, bv = b->num_val;
        (void)ibmi_sql_rescale_int64(a->num_val, a->num_scale, scale, &av);
        (void)ibmi_sql_rescale_int64(b->num_val, b->num_scale, scale, &bv);
        return (av < bv) ? -1 : (av > bv ? 1 : 0);
    }
    {
        char sa[IBMI_RT_MAX_SQL_VAL], sb[IBMI_RT_MAX_SQL_VAL];
        const char *pa, *pb;
        if (a->is_str) {
            pa = a->str_val;
        } else {
            ibmi_rt_fmt_dec(a->num_val, a->num_scale, sa, sizeof(sa));
            pa = sa;
        }
        if (b->is_str) {
            pb = b->str_val;
        } else {
            ibmi_rt_fmt_dec(b->num_val, b->num_scale, sb, sizeof(sb));
            pb = sb;
        }
        /* SQL CHAR comparison ignores trailing blanks. */
        {
            size_t la = strlen(pa), lb = strlen(pb);
            size_t minl, i;
            while (la > 0u && pa[la - 1u] == ' ') la--;
            while (lb > 0u && pb[lb - 1u] == ' ') lb--;
            minl = la < lb ? la : lb;
            for (i = 0; i < minl; i++) {
                if ((unsigned char)pa[i] != (unsigned char)pb[i]) {
                    return (unsigned char)pa[i] < (unsigned char)pb[i] ? -1 : 1;
                }
            }
            return (la < lb) ? -1 : (la > lb ? 1 : 0);
        }
    }
}

static int rt_where_parse_primary(RtWhereEval *ev)
{
    IbmiSqlTok t;
    RtWhereVal lhs, rhs;

    if (ev->err) {
        return 0;
    }
    if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_LPAREN) {
        int val;
        (void)ibmi_sql_lex_next(&ev->p, &t);
        val = rt_where_parse_or(ev);
        if (ibmi_sql_lex_next(&ev->p, &t) != IBMI_SQL_TOK_RPAREN) {
            ev->err = 1;
            return 0;
        }
        return val;
    }
    if (rt_where_read_val(ev, &lhs) != 0) {
        ev->err = 1;
        return 0;
    }
    if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_IDENT) {
        if (strcmp(t.text, "IS") == 0) {
            int negated = 0;
            (void)ibmi_sql_lex_next(&ev->p, &t);
            if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_IDENT
                    && strcmp(t.text, "NOT") == 0) {
                (void)ibmi_sql_lex_next(&ev->p, &t);
                negated = 1;
            }
            if (ibmi_sql_lex_next(&ev->p, &t) != IBMI_SQL_TOK_IDENT
                    || strcmp(t.text, "NULL") != 0) {
                ev->err = 1;
                return 0;
            }
            return negated ? 1 : 0; /* IbmiStore columns are non-null */
        }
        {
            int negated = 0;
            if (strcmp(t.text, "NOT") == 0) {
                (void)ibmi_sql_lex_next(&ev->p, &t);
                negated = 1;
                (void)rt_sql_peek(ev->p, &t);
            }
            if (t.kind == IBMI_SQL_TOK_IDENT && strcmp(t.text, "LIKE") == 0) {
                int m;
                (void)ibmi_sql_lex_next(&ev->p, &t);
                if (rt_where_read_val(ev, &rhs) != 0) {
                    ev->err = 1;
                    return 0;
                }
                m = ibmi_sql_like_match(lhs.str_val, rhs.str_val, 0);
                return negated ? !m : m;
            }
            if (t.kind == IBMI_SQL_TOK_IDENT && strcmp(t.text, "IN") == 0) {
                int matched = 0;
                (void)ibmi_sql_lex_next(&ev->p, &t);
                if (ibmi_sql_lex_next(&ev->p, &t) != IBMI_SQL_TOK_LPAREN) {
                    ev->err = 1;
                    return 0;
                }
                for (;;) {
                    if (rt_where_read_val(ev, &rhs) != 0) {
                        ev->err = 1;
                        return 0;
                    }
                    if (rt_where_cmp_vals(&lhs, &rhs) == 0) {
                        matched = 1;
                    }
                    if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_COMMA) {
                        (void)ibmi_sql_lex_next(&ev->p, &t);
                        continue;
                    }
                    if (ibmi_sql_lex_next(&ev->p, &t) != IBMI_SQL_TOK_RPAREN) {
                        ev->err = 1;
                        return 0;
                    }
                    break;
                }
                return negated ? !matched : matched;
            }
            if (t.kind == IBMI_SQL_TOK_IDENT && strcmp(t.text, "BETWEEN") == 0) {
                RtWhereVal hi;
                int m;
                (void)ibmi_sql_lex_next(&ev->p, &t);
                if (rt_where_read_val(ev, &rhs) != 0) {
                    ev->err = 1;
                    return 0;
                }
                if (ibmi_sql_lex_next(&ev->p, &t) != IBMI_SQL_TOK_IDENT
                        || strcmp(t.text, "AND") != 0) {
                    ev->err = 1;
                    return 0;
                }
                if (rt_where_read_val(ev, &hi) != 0) {
                    ev->err = 1;
                    return 0;
                }
                m = (rt_where_cmp_vals(&lhs, &rhs) >= 0
                     && rt_where_cmp_vals(&lhs, &hi) <= 0);
                return negated ? !m : m;
            }
            if (negated) {
                ev->err = 1;
                return 0;
            }
        }
    }
    {
        IbmiSqlCmpOp op;
        if (ibmi_sql_read_cmp_op(&ev->p, &op) != 0) {
            ev->err = 1;
            return 0;
        }
        if (rt_where_read_val(ev, &rhs) != 0) {
            ev->err = 1;
            return 0;
        }
        if (op == IBMI_SQL_CMP_LIKE) {
            return ibmi_sql_like_match(lhs.str_val, rhs.str_val, 0);
        }
        return ibmi_sql_eval_cmp_int(rt_where_cmp_vals(&lhs, &rhs), op);
    }
}

static int rt_where_parse_not(RtWhereEval *ev)
{
    IbmiSqlTok t;
    if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_IDENT
            && strcmp(t.text, "NOT") == 0) {
        (void)ibmi_sql_lex_next(&ev->p, &t);
        return !rt_where_parse_not(ev);
    }
    return rt_where_parse_primary(ev);
}

static int rt_where_parse_and(RtWhereEval *ev)
{
    int acc = rt_where_parse_not(ev);
    for (;;) {
        IbmiSqlTok t;
        if (ev->err) {
            return 0;
        }
        if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_IDENT
                && strcmp(t.text, "AND") == 0) {
            int rhs;
            (void)ibmi_sql_lex_next(&ev->p, &t);
            rhs = rt_where_parse_not(ev);
            acc = acc && rhs;
            continue;
        }
        break;
    }
    return acc;
}

static int rt_where_parse_or(RtWhereEval *ev)
{
    int acc = rt_where_parse_and(ev);
    for (;;) {
        IbmiSqlTok t;
        if (ev->err) {
            return 0;
        }
        if (rt_sql_peek(ev->p, &t) == IBMI_SQL_TOK_IDENT
                && strcmp(t.text, "OR") == 0) {
            int rhs;
            (void)ibmi_sql_lex_next(&ev->p, &t);
            rhs = rt_where_parse_and(ev);
            acc = acc || rhs;
            continue;
        }
        break;
    }
    return acc;
}

static int rt_eval_where_slice(const IbmiStoreLayout *layout,
                               const uint8_t *rec,
                               const char *where_buf)
{
    RtWhereEval ev;
    IbmiSqlTok trail;
    int res;
    if (where_buf == NULL || where_buf[0] == '\0') {
        return 1;
    }
    ev.layout = layout;
    ev.rec = rec;
    ev.p = where_buf;
    ev.err = 0;
    res = rt_where_parse_or(&ev);
    if (ev.err || ibmi_sql_lex_next(&ev.p, &trail) != IBMI_SQL_TOK_EOF) {
        return -1;
    }
    return res ? 1 : 0;
}

typedef struct {
    IbmiRpgSqlRow row;
    IbmiRpgSqlCell order_vals[8];
} RtSortRow;

static int rt_cmp_cell(const IbmiRpgSqlCell *a, const IbmiRpgSqlCell *b)
{
    if (a->is_null && b->is_null) return 0;
    if (a->is_null) return 1;
    if (b->is_null) return -1;
    if (a->kind != IBMI_SQLVAL_STR && b->kind != IBMI_SQLVAL_STR) {
        unsigned scale = a->scale > b->scale ? a->scale : b->scale;
        ibmi_i128_t av = (a->kind == IBMI_SQLVAL_DEC128) ? a->i128_val : (ibmi_i128_t)a->i64_val;
        ibmi_i128_t bv = (b->kind == IBMI_SQLVAL_DEC128) ? b->i128_val : (ibmi_i128_t)b->i64_val;
        (void)ibmi_rt_dec128_rescale(av, a->scale, scale, 0, &av);
        (void)ibmi_rt_dec128_rescale(bv, b->scale, scale, 0, &bv);
        return (av < bv) ? -1 : (av > bv ? 1 : 0);
    }
    return strcmp(a->str_val, b->str_val);
}

static int rt_cmp_sort_row(const RtSortRow *a, const RtSortRow *b,
                           const RtSqlQuery *q)
{
    size_t k;
    for (k = 0; k < q->order_count; k++) {
        int c = rt_cmp_cell(&a->order_vals[k], &b->order_vals[k]);
        if (c != 0) {
            return q->order[k].descending ? -c : c;
        }
    }
    return 0;
}

/* Stateless bottom-up merge sort (zero global state, O(N log N), stable). */
static int rt_sort_rows(RtSortRow *rows, size_t n, const RtSqlQuery *q)
{
    RtSortRow *tmp;
    size_t width;
    if (n <= 1u || q->order_count == 0u) {
        return 0;
    }
    tmp = (RtSortRow *)malloc(n * sizeof(*tmp));
    if (tmp == NULL) {
        return -1;
    }
    for (width = 1u; width < n; width *= 2u) {
        size_t i;
        for (i = 0; i < n; i += 2u * width) {
            size_t left = i;
            size_t mid = (i + width < n) ? (i + width) : n;
            size_t right = (i + 2u * width < n) ? (i + 2u * width) : n;
            size_t a = left, b = mid, out = left;
            while (a < mid && b < right) {
                if (rt_cmp_sort_row(&rows[a], &rows[b], q) <= 0) {
                    tmp[out++] = rows[a++];
                } else {
                    tmp[out++] = rows[b++];
                }
            }
            while (a < mid) tmp[out++] = rows[a++];
            while (b < right) tmp[out++] = rows[b++];
        }
        memcpy(rows, tmp, n * sizeof(*rows));
    }
    free(tmp);
    return 0;
}

static int rt_cell_from_field(const IbmiStoreLayout *layout,
                              const uint8_t *rec,
                              const IbmiStoreField *fld,
                              IbmiRpgSqlCell *cell)
{
    memset(cell, 0, sizeof(*cell));
    if (rt_field_is_numeric(fld->type)) {
        ibmi_i128_t v128 = 0;
        cell->scale = fld->decimals;
        if (rt_decode_store_field_num128(rec, layout->record_length,
                                         fld, &v128) != 0) {
            return -1;
        }
        cell->i128_val = v128;
        if (v128 >= (ibmi_i128_t)INT64_MIN && v128 <= (ibmi_i128_t)INT64_MAX) {
            cell->i64_val = (int64_t)v128;
            cell->kind = (fld->decimals > 0u) ? IBMI_SQLVAL_DEC : IBMI_SQLVAL_INT;
        } else {
            cell->i64_val = 0;
            cell->kind = IBMI_SQLVAL_DEC128;
        }
        return 0;
    }
    cell->kind = IBMI_SQLVAL_STR;
    return rt_decode_field_str_safe(rec, layout->record_length, fld,
                                    cell->str_val, sizeof(cell->str_val));
}

static int rt_rows_equal(const IbmiRpgSqlRow *a, const IbmiRpgSqlRow *b)
{
    size_t i;
    if (a->col_count != b->col_count) {
        return 0;
    }
    for (i = 0; i < a->col_count; i++) {
        if (rt_cmp_cell(&a->cols[i], &b->cols[i]) != 0) {
            return 0;
        }
    }
    return 1;
}

static int rt_sql_select_has_bare_star(const char *sql_text)
{
    const char *p = sql_text;
    IbmiSqlTok tok;
    int depth = 0;
    int expect_expr_start = 0;

    if (sql_text == NULL) {
        return 0;
    }
    if (ibmi_sql_lex_next(&p, &tok) != IBMI_SQL_TOK_IDENT
            || strcmp(tok.text, "SELECT") != 0) {
        return 0;
    }
    expect_expr_start = 1;
    for (;;) {
        IbmiSqlTokKind k = ibmi_sql_lex_next(&p, &tok);
        if (k == IBMI_SQL_TOK_EOF || k == IBMI_SQL_TOK_SEMI) {
            break;
        }
        if (k == IBMI_SQL_TOK_LPAREN) {
            depth++;
            expect_expr_start = 0;
            continue;
        }
        if (k == IBMI_SQL_TOK_RPAREN) {
            if (depth > 0) depth--;
            expect_expr_start = 0;
            continue;
        }
        if (depth > 0) {
            continue;
        }
        if (k == IBMI_SQL_TOK_IDENT && strcmp(tok.text, "FROM") == 0) {
            break;
        }
        if (k == IBMI_SQL_TOK_IDENT && expect_expr_start
                && (strcmp(tok.text, "DISTINCT") == 0
                    || strcmp(tok.text, "ALL") == 0)) {
            continue;
        }
        if (k == IBMI_SQL_TOK_STAR && expect_expr_start) {
            return 1;
        }
        expect_expr_start = (k == IBMI_SQL_TOK_COMMA || k == IBMI_SQL_TOK_DOT);
    }
    return 0;
}

static const IbmiStoreLayout *rt_sql_load_final_table_layout(
    IbmiRpgSql *sql, const char *sql_text,
    const char *default_schema, const char *qtemp_schema,
    IbmiStoreLayout *layout_buf)
{
    const char *p = sql_text;
    IbmiSqlTok prev, cur;
    int have_prev = 0;

    if (sql == NULL || sql->job == NULL || sql->job->pg == NULL
            || sql_text == NULL || layout_buf == NULL) {
        return NULL;
    }
    memset(&prev, 0, sizeof(prev));
    while (ibmi_sql_lex_next(&p, &cur) != IBMI_SQL_TOK_EOF) {
        if (have_prev && prev.kind == IBMI_SQL_TOK_IDENT
                && strcmp(prev.text, "FINAL") == 0
                && cur.kind == IBMI_SQL_TOK_IDENT
                && strcmp(cur.text, "TABLE") == 0) {
            IbmiSqlTok lp;
            if (ibmi_sql_lex_next(&p, &lp) == IBMI_SQL_TOK_LPAREN) {
                char dlib[32], dtbl[32];
                const char *target_schema = default_schema;
                rt_sql_extract_dml_target(p, dlib, sizeof(dlib), dtbl, sizeof(dtbl));
                if (dtbl[0] != '\0') {
                    if (rt_has_explicit_lib(dlib)) {
                        if (rt_eq_ci(dlib, "QTEMP") && qtemp_schema != NULL
                                && qtemp_schema[0] != '\0') {
                            target_schema = qtemp_schema;
                        } else {
                            target_schema = dlib;
                        }
                    }
                    if (ibmi_pg_load_meta(sql->job->pg, target_schema, dtbl,
                                          layout_buf, NULL, 0u) == 0) {
                        return layout_buf;
                    }
                }
            }
            break;
        }
        prev = cur;
        have_prev = 1;
    }
    return NULL;
}

/* Try native PostgreSQL SELECT pushdown when running on IBMI_BACKEND_POSTGRES.
 * Returns 0 on success (*rows_out / *row_count_out populated),
 *         1 if caller should fall back to the IbmiStoreHandle scan path,
 *        <0 on fatal/security error (sql->sqlcode already populated). */
static int rt_sql_try_pg_pushdown(IbmiRpgSql *sql, const char *sql_text,
                                  const IbmiRpgSqlVal *params, size_t n_params,
                                  IbmiRpgSqlRow **rows_out,
                                  size_t *row_count_out)
{
    const char *default_schema;
    const char *qtemp_schema;
    size_t sql_len, pg_cap;
    char *pg_sql = NULL;
    char perr[256];
    size_t n_expected = 0u;
    int trc;
    const char **param_ptrs = NULL;
    char (*num_bufs)[64] = NULL;
    char **str_bufs = NULL;
    IbmiPgQueryResult pg_res;
    IbmiRpgSqlRow *rows = NULL;
    size_t i, r, c;

    if (sql == NULL || sql->job == NULL || sql->job->pg == NULL
            || sql_text == NULL) {
        return 1;
    }
    /* SELECT * on projected tables would expose rrn/deleted/key_hex/raw_rec;
     * let the IbmiStoreHandle path expand * strictly to DDS fields. */
    if (rt_sql_select_has_bare_star(sql_text)) {
        return 1;
    }
    default_schema = ibmi_job_resolve_pg_schema(sql->job, NULL, 0, NULL, 0u);
    if (default_schema == NULL) {
        default_schema = "public";
    }
    qtemp_schema = ibmi_job_qtemp_pg_name(sql->job);

    sql_len = strlen(sql_text);
    pg_cap = sql_len * 2u + 1024u;
    if (pg_cap < 4096u) {
        pg_cap = 4096u;
    }
    pg_sql = (char *)malloc(pg_cap);
    if (pg_sql == NULL) {
        return 1;
    }

    perr[0] = '\0';
    {
        IbmiStoreLayout *ft_layout = (IbmiStoreLayout *)calloc(1u, sizeof(*ft_layout));
        const IbmiStoreLayout *dml_layout = ft_layout
            ? rt_sql_load_final_table_layout(sql, sql_text, default_schema, qtemp_schema, ft_layout)
            : NULL;
        trc = ibmi_pg_translate_select_sql_dml(sql_text, default_schema,
                                               qtemp_schema, dml_layout,
                                               pg_sql, pg_cap,
                                               &n_expected, perr, sizeof(perr));
        free(ft_layout);
    }
    if (trc < 0) {
        free(pg_sql);
        if (strstr(perr, "multi-statement") != NULL) {
            rt_sql_set_status(sql, -104, "42601", 0, perr);
            return -104;
        }
        return 1;
    }
    if (trc != 0 || n_expected != n_params
            || (n_params > 0u && params == NULL)) {
        free(pg_sql);
        return 1;
    }

    if (n_params > 0u) {
        param_ptrs = (const char **)calloc(n_params, sizeof(*param_ptrs));
        num_bufs = (char (*)[64])calloc(n_params, sizeof(*num_bufs));
        str_bufs = (char **)calloc(n_params, sizeof(*str_bufs));
        if (param_ptrs == NULL || num_bufs == NULL || str_bufs == NULL) {
            free(param_ptrs);
            free(num_bufs);
            free(str_bufs);
            free(pg_sql);
            return 1;
        }
        for (i = 0; i < n_params; i++) {
            const IbmiRpgSqlVal *v = &params[i];
            if (v->is_null) {
                param_ptrs[i] = NULL;
            } else if (v->kind == IBMI_SQLVAL_INT) {
                snprintf(num_bufs[i], sizeof(num_bufs[i]), "%" PRId64,
                         v->i64_val);
                param_ptrs[i] = num_bufs[i];
            } else if (v->kind == IBMI_SQLVAL_DEC) {
                ibmi_rt_fmt_dec(v->i64_val, v->scale,
                                num_bufs[i], sizeof(num_bufs[i]));
                param_ptrs[i] = num_bufs[i];
            } else if (v->kind == IBMI_SQLVAL_DEC128) {
                ibmi_rt_fmt_dec128(v->i128_val, v->scale,
                                   num_bufs[i], sizeof(num_bufs[i]));
                param_ptrs[i] = num_bufs[i];
            } else {
                const char *sv = v->str_val != NULL ? v->str_val : "";
                if (rt_sql_param_is_cmp(sql_text, i)) {
                    str_bufs[i] = rt_sql_rtrim_dup(sv);
                    param_ptrs[i] = str_bufs[i] != NULL ? str_bufs[i] : sv;
                } else {
                    param_ptrs[i] = sv;
                }
            }
        }
    }

    memset(&pg_res, 0, sizeof(pg_res));
    if (ibmi_pg_query(sql->job->pg, pg_sql, param_ptrs, n_params,
                      &pg_res, perr, sizeof(perr)) != 0) {
        ibmi_pg_query_result_free(&pg_res);
        if (str_bufs != NULL) {
            for (i = 0u; i < n_params; i++) free(str_bufs[i]);
            free(str_bufs);
        }
        free(param_ptrs);
        free(num_bufs);
        free(pg_sql);
        /* Fall back gracefully (e.g., legacy unprojected table). */
        return 1;
    }
    if (str_bufs != NULL) {
        for (i = 0u; i < n_params; i++) free(str_bufs[i]);
        free(str_bufs);
    }
    free(param_ptrs);
    free(num_bufs);
    free(pg_sql);

    if (pg_res.row_count > 0u) {
        rows = (IbmiRpgSqlRow *)calloc(pg_res.row_count, sizeof(*rows));
        if (rows == NULL) {
            ibmi_pg_query_result_free(&pg_res);
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            return -901;
        }
        for (r = 0; r < pg_res.row_count; r++) {
            rows[r].col_count = pg_res.col_count;
            if (pg_res.col_count == 0u) {
                continue;
            }
            rows[r].cols = (IbmiRpgSqlCell *)calloc(pg_res.col_count,
                                                    sizeof(*rows[r].cols));
            if (rows[r].cols == NULL) {
                rt_sql_free_rows(rows, pg_res.row_count);
                ibmi_pg_query_result_free(&pg_res);
                rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
                return -901;
            }
            for (c = 0; c < pg_res.col_count; c++) {
                IbmiRpgSqlCell *cell = &rows[r].cols[c];
                const char *val = pg_res.rows[r][c];
                cell->kind = IBMI_SQLVAL_STR;
                if (val == NULL) {
                    cell->is_null = 1;
                    cell->str_val[0] = '\0';
                } else {
                    cell->is_null = 0;
                    snprintf(cell->str_val, sizeof(cell->str_val), "%s", val);
                }
            }
        }
    }

    *rows_out = rows;
    *row_count_out = pg_res.row_count;
    ibmi_pg_query_result_free(&pg_res);
    return 0;
}

static int rt_sql_exec_query(IbmiRpgSql *sql, const char *sql_text,
                             const IbmiRpgSqlVal *params, size_t n_params,
                             IbmiRpgSqlRow **rows_out, size_t *row_count_out)
{
    char *expanded = NULL;
    char *where_buf = NULL;
    char err[256];
    RtSqlQuery q;
    IbmiStoreHandle *h = NULL;
    const IbmiStoreLayout *layout = NULL;
    uint8_t *rec = NULL;
    RtSortRow *srows = NULL;
    size_t srow_count = 0u, srow_cap = 0u;
    size_t out_cols = 0u;
    int sub_rc;
    size_t i;
    IbmiStoreStatus st;
    int32_t ret_code = 0;

    *rows_out = NULL;
    *row_count_out = 0u;
    err[0] = '\0';

    if (sql != NULL && sql->job != NULL
            && sql->job->storage_backend == IBMI_BACKEND_POSTGRES
            && sql->job->pg != NULL) {
        int pg_rc = rt_sql_try_pg_pushdown(sql, sql_text, params, n_params,
                                           rows_out, row_count_out);
        if (pg_rc == 0) {
            return 0;
        }
        if (pg_rc < 0) {
            return sql->sqlcode;
        }
    }

    sub_rc = rt_sql_substitute_params(sql_text, params, n_params,
                                      &expanded, err, sizeof(err));
    if (sub_rc != 0) {
        rt_sql_set_status(sql, sub_rc == -313 ? -313 : -901,
                          sub_rc == -313 ? "07001" : "58004", 0, err);
        return sql->sqlcode;
    }
    if (rt_sql_parse_select(expanded, &q, err, sizeof(err)) != 0) {
        free(expanded);
        rt_sql_set_status(sql, -104, "42601", 0, err);
        return sql->sqlcode;
    }
    if (q.where_start != NULL && q.where_end != NULL
            && q.where_end > q.where_start) {
        size_t wlen = (size_t)(q.where_end - q.where_start);
        where_buf = (char *)malloc(wlen + 1u);
        if (where_buf == NULL) {
            free(expanded);
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            return sql->sqlcode;
        }
        memcpy(where_buf, q.where_start, wlen);
        where_buf[wlen] = '\0';
    }
    ibmi_job_suspend_local_files(sql->job);
    if (ibmi_job_open_file(sql->job,
                           q.lib_name[0] ? q.lib_name : NULL,
                           q.table_name, IBMI_STORE_INPUT,
                           &h, err, sizeof(err)) != 0) {
        ibmi_job_resume_local_files(sql->job);
        free(where_buf);
        free(expanded);
        rt_sql_set_status(sql, -204, "42704", 0, err);
        return sql->sqlcode;
    }
    layout = ibmi_store_h_layout(h);
    if (layout == NULL || layout->record_length == 0u) {
        ret_code = -901;
        rt_sql_set_status(sql, -901, "58004", 0, "invalid table layout");
        goto cleanup;
    }

    /* Expand SELECT * and resolve column indices. */
    {
        RtSelItem expanded_sel[IBMI_RT_MAX_SQL_COLS];
        size_t ecnt = 0u;
        for (i = 0; i < q.sel_count; i++) {
            if (q.sel[i].kind == RT_SEL_STAR) {
                size_t f;
                for (f = 0; f < layout->field_count; f++) {
                    if (ecnt >= IBMI_RT_MAX_SQL_COLS) {
                        ret_code = -901;
                        rt_sql_set_status(sql, -901, "58004", 0,
                                          "SELECT * exceeds column limit");
                        goto cleanup;
                    }
                    memset(&expanded_sel[ecnt], 0, sizeof(expanded_sel[ecnt]));
                    expanded_sel[ecnt].kind = RT_SEL_COL;
                    snprintf(expanded_sel[ecnt].col_name,
                             sizeof(expanded_sel[ecnt].col_name),
                             "%s", layout->fields[f].name);
                    expanded_sel[ecnt].field_idx = (int)f;
                    ecnt++;
                }
            } else {
                if (ecnt >= IBMI_RT_MAX_SQL_COLS) {
                    ret_code = -901;
                    rt_sql_set_status(sql, -901, "58004", 0,
                                      "too many SELECT columns");
                    goto cleanup;
                }
                expanded_sel[ecnt] = q.sel[i];
                if (expanded_sel[ecnt].kind == RT_SEL_COL
                        || expanded_sel[ecnt].kind == RT_SEL_COUNT_COL
                        || expanded_sel[ecnt].kind == RT_SEL_SUM
                        || expanded_sel[ecnt].kind == RT_SEL_MIN
                        || expanded_sel[ecnt].kind == RT_SEL_MAX) {
                    size_t f;
                    int found = -1;
                    for (f = 0; f < layout->field_count; f++) {
                        if (rt_eq_ci(layout->fields[f].name,
                                     expanded_sel[ecnt].col_name)) {
                            found = (int)f;
                            break;
                        }
                    }
                    if (found < 0) {
                        snprintf(err, sizeof(err), "unknown column '%s'",
                                 expanded_sel[ecnt].col_name);
                        ret_code = -206;
                        rt_sql_set_status(sql, -206, "42703", 0, err);
                        goto cleanup;
                    }
                    expanded_sel[ecnt].field_idx = found;
                }
                ecnt++;
            }
        }
        memcpy(q.sel, expanded_sel, ecnt * sizeof(expanded_sel[0]));
        q.sel_count = ecnt;
        out_cols = ecnt;
    }

    for (i = 0; i < q.order_count; i++) {
        if (q.order[i].select_idx < 0) {
            size_t f;
            int found = -1;
            for (f = 0; f < layout->field_count; f++) {
                if (rt_eq_ci(layout->fields[f].name, q.order[i].col_name)) {
                    found = (int)f;
                    break;
                }
            }
            if (found < 0) {
                snprintf(err, sizeof(err), "ORDER BY unknown column '%s'",
                         q.order[i].col_name);
                ret_code = -206;
                rt_sql_set_status(sql, -206, "42703", 0, err);
                goto cleanup;
            }
            q.order[i].field_idx = found;
        }
    }

    rec = (uint8_t *)malloc(layout->record_length);
    if (rec == NULL) {
        ret_code = -901;
        rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
        goto cleanup;
    }
    if (ibmi_store_h_rewind(h) != IBMI_STORE_OK) {
        ret_code = -901;
        rt_sql_set_status(sql, -901, "58004", 0, "rewind failed");
        goto cleanup;
    }

    if (q.is_aggregate) {
        IbmiRpgSqlCell agg[IBMI_RT_MAX_SQL_COLS];
        int agg_seen[IBMI_RT_MAX_SQL_COLS];
        IbmiRpgSqlRow *one;

        memset(agg, 0, sizeof(agg));
        memset(agg_seen, 0, sizeof(agg_seen));
        for (i = 0; i < out_cols; i++) {
            const RtSelItem *it = &q.sel[i];
            if (it->kind == RT_SEL_COUNT_STAR || it->kind == RT_SEL_COUNT_COL) {
                agg[i].kind = IBMI_SQLVAL_INT;
                agg[i].i64_val = 0;
                agg[i].is_null = 0;
            } else if (it->kind == RT_SEL_LIT_NUM) {
                agg[i].kind = it->lit_scale > 0u ? IBMI_SQLVAL_DEC : IBMI_SQLVAL_INT;
                agg[i].scale = it->lit_scale;
                agg[i].i64_val = it->lit_num;
            } else if (it->kind == RT_SEL_LIT_STR) {
                agg[i].kind = IBMI_SQLVAL_STR;
                snprintf(agg[i].str_val, sizeof(agg[i].str_val), "%s", it->lit_str);
            } else {
                agg[i].is_null = 1;
            }
        }
        while ((st = ibmi_store_h_read(h, rec, layout->record_length, NULL))
                == IBMI_STORE_OK) {
            int match = rt_eval_where_slice(layout, rec, where_buf);
            if (match < 0) {
                ret_code = -104;
                rt_sql_set_status(sql, -104, "42601", 0, "invalid WHERE clause");
                goto cleanup;
            }
            if (!match) {
                continue;
            }
            for (i = 0; i < out_cols; i++) {
                const RtSelItem *it = &q.sel[i];
                if (it->kind == RT_SEL_COUNT_STAR || it->kind == RT_SEL_COUNT_COL) {
                    agg[i].i64_val++;
                } else if (it->kind == RT_SEL_SUM) {
                    const IbmiStoreField *fld = &layout->fields[it->field_idx];
                    int64_t v = 0;
                    if (ibmi_sql_decode_store_field_num(rec, layout->record_length,
                                                        fld, &v) != 0) {
                        ret_code = -901;
                        rt_sql_set_status(sql, -901, "58004", 0,
                                          "SUM on non-numeric field");
                        goto cleanup;
                    }
                    if (!agg_seen[i]) {
                        agg[i].kind = fld->decimals > 0u ? IBMI_SQLVAL_DEC : IBMI_SQLVAL_INT;
                        agg[i].scale = fld->decimals;
                        agg[i].i64_val = v;
                        agg[i].is_null = 0;
                        agg_seen[i] = 1;
                    } else {
                        agg[i].i64_val += v;
                    }
                } else if (it->kind == RT_SEL_MIN || it->kind == RT_SEL_MAX) {
                    IbmiRpgSqlCell cur;
                    if (rt_cell_from_field(layout, rec,
                                           &layout->fields[it->field_idx],
                                           &cur) != 0) {
                        ret_code = -901;
                        rt_sql_set_status(sql, -901, "58004", 0,
                                          "decode failed");
                        goto cleanup;
                    }
                    if (!agg_seen[i]) {
                        agg[i] = cur;
                        agg_seen[i] = 1;
                    } else {
                        int c = rt_cmp_cell(&cur, &agg[i]);
                        if ((it->kind == RT_SEL_MIN && c < 0)
                                || (it->kind == RT_SEL_MAX && c > 0)) {
                            agg[i] = cur;
                        }
                    }
                } else if (it->kind == RT_SEL_COL && !agg_seen[i]) {
                    (void)rt_cell_from_field(layout, rec,
                                             &layout->fields[it->field_idx],
                                             &agg[i]);
                    agg_seen[i] = 1;
                }
            }
        }
        if (st != IBMI_STORE_EOF) {
            ret_code = -901;
            rt_sql_set_status(sql, -901, "58004", 0, "table read failed");
            goto cleanup;
        }
        for (i = 0; i < out_cols; i++) {
            const RtSelItem *it = &q.sel[i];
            if (agg[i].is_null && it->has_coalesce) {
                agg[i].is_null = 0;
                if (it->coalesce_is_str) {
                    agg[i].kind = IBMI_SQLVAL_STR;
                    snprintf(agg[i].str_val, sizeof(agg[i].str_val),
                             "%s", it->coalesce_str);
                } else {
                    agg[i].kind = it->coalesce_scale > 0u
                        ? IBMI_SQLVAL_DEC : IBMI_SQLVAL_INT;
                    agg[i].scale = it->coalesce_scale;
                    agg[i].i64_val = it->coalesce_num;
                }
            }
        }
        one = (IbmiRpgSqlRow *)calloc(1u, sizeof(*one));
        if (one == NULL) {
            ret_code = -901;
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            goto cleanup;
        }
        one->col_count = out_cols;
        one->cols = (IbmiRpgSqlCell *)calloc(out_cols, sizeof(*one->cols));
        if (one->cols == NULL) {
            free(one);
            ret_code = -901;
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            goto cleanup;
        }
        memcpy(one->cols, agg, out_cols * sizeof(*one->cols));
        *rows_out = one;
        *row_count_out = 1u;
        goto cleanup;
    }

    /* Non-aggregate SELECT */
    while ((st = ibmi_store_h_read(h, rec, layout->record_length, NULL))
            == IBMI_STORE_OK) {
        int match = rt_eval_where_slice(layout, rec, where_buf);
        RtSortRow sr;
        if (match < 0) {
            ret_code = -104;
            rt_sql_set_status(sql, -104, "42601", 0, "invalid WHERE clause");
            goto cleanup;
        }
        if (!match) {
            continue;
        }
        memset(&sr, 0, sizeof(sr));
        sr.row.col_count = out_cols;
        sr.row.cols = (IbmiRpgSqlCell *)calloc(out_cols, sizeof(*sr.row.cols));
        if (sr.row.cols == NULL) {
            ret_code = -901;
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            goto cleanup;
        }
        for (i = 0; i < out_cols; i++) {
            const RtSelItem *it = &q.sel[i];
            if (it->kind == RT_SEL_COL) {
                if (rt_cell_from_field(layout, rec,
                                       &layout->fields[it->field_idx],
                                       &sr.row.cols[i]) != 0) {
                    free(sr.row.cols);
                    ret_code = -901;
                    rt_sql_set_status(sql, -901, "58004", 0, "field decode failed");
                    goto cleanup;
                }
            } else if (it->kind == RT_SEL_LIT_NUM) {
                sr.row.cols[i].kind = it->lit_scale > 0u
                    ? IBMI_SQLVAL_DEC : IBMI_SQLVAL_INT;
                sr.row.cols[i].scale = it->lit_scale;
                sr.row.cols[i].i64_val = it->lit_num;
            } else if (it->kind == RT_SEL_LIT_STR) {
                sr.row.cols[i].kind = IBMI_SQLVAL_STR;
                snprintf(sr.row.cols[i].str_val, sizeof(sr.row.cols[i].str_val),
                         "%s", it->lit_str);
            }
        }
        for (i = 0; i < q.order_count; i++) {
            if (q.order[i].field_idx >= 0) {
                (void)rt_cell_from_field(layout, rec,
                                         &layout->fields[q.order[i].field_idx],
                                         &sr.order_vals[i]);
            } else if (q.order[i].select_idx >= 0
                    && (size_t)q.order[i].select_idx < out_cols) {
                sr.order_vals[i] = sr.row.cols[q.order[i].select_idx];
            }
        }
        if (q.distinct) {
            size_t j;
            int dup = 0;
            for (j = 0; j < srow_count; j++) {
                if (rt_rows_equal(&srows[j].row, &sr.row)) {
                    dup = 1;
                    break;
                }
            }
            if (dup) {
                free(sr.row.cols);
                continue;
            }
        }
        if (srow_count == srow_cap) {
            size_t ncap = srow_cap == 0u ? 16u : srow_cap * 2u;
            RtSortRow *grown = (RtSortRow *)realloc(srows, ncap * sizeof(*srows));
            if (grown == NULL) {
                free(sr.row.cols);
                ret_code = -901;
                rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
                goto cleanup;
            }
            srows = grown;
            srow_cap = ncap;
        }
        srows[srow_count++] = sr;
    }
    if (st != IBMI_STORE_EOF) {
        ret_code = -901;
        rt_sql_set_status(sql, -901, "58004", 0, "table read failed");
        goto cleanup;
    }
    if (q.order_count > 0u && rt_sort_rows(srows, srow_count, &q) != 0) {
        ret_code = -901;
        rt_sql_set_status(sql, -901, "58004", 0, "out of memory sorting rows");
        goto cleanup;
    }
    if (q.has_limit && q.limit_rows < srow_count) {
        for (i = q.limit_rows; i < srow_count; i++) {
            free(srows[i].row.cols);
        }
        srow_count = q.limit_rows;
    }
    if (srow_count > 0u) {
        IbmiRpgSqlRow *out = (IbmiRpgSqlRow *)calloc(srow_count, sizeof(*out));
        if (out == NULL) {
            ret_code = -901;
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            goto cleanup;
        }
        for (i = 0; i < srow_count; i++) {
            out[i] = srows[i].row;
            srows[i].row.cols = NULL;
        }
        *rows_out = out;
        *row_count_out = srow_count;
    }

cleanup:
    if (srows != NULL) {
        for (i = 0; i < srow_count; i++) {
            free(srows[i].row.cols);
        }
        free(srows);
    }
    free(rec);
    if (h != NULL) {
        (void)ibmi_job_close_file(sql->job, h);
    }
    ibmi_job_resume_local_files(sql->job);
    free(where_buf);
    free(expanded);
    return ret_code;
}

static int rt_sql_assign_row_to_outs(const IbmiRpgSqlRow *row,
                                     IbmiRpgSqlVal *outs, size_t n_outs)
{
    size_t i;
    size_t count = n_outs < row->col_count ? n_outs : row->col_count;
    for (i = 0; i < count; i++) {
        const IbmiRpgSqlCell *c = &row->cols[i];
        IbmiRpgSqlVal *o = &outs[i];
        if (c->is_null) {
            if (o->ind_out == NULL) {
                return -2;
            }
            *o->ind_out = -1;
            if (o->kind == IBMI_SQLVAL_STR && o->str_out != NULL && o->str_cap > 0u) {
                o->str_out[0] = '\0';
            } else if (o->kind == IBMI_SQLVAL_DEC128 && o->i128_out != NULL) {
                *o->i128_out = 0;
            } else if (o->i64_out != NULL) {
                *o->i64_out = 0;
            }
            continue;
        }
        if (o->ind_out != NULL) {
            *o->ind_out = 0;
        }
        if (o->kind == IBMI_SQLVAL_STR) {
            if (o->str_out == NULL || o->str_cap == 0u) {
                continue;
            }
            if (c->kind == IBMI_SQLVAL_STR) {
                snprintf(o->str_out, o->str_cap, "%s", c->str_val);
            } else if (c->kind == IBMI_SQLVAL_DEC128) {
                ibmi_rt_fmt_dec128(c->i128_val, c->scale, o->str_out, o->str_cap);
            } else {
                ibmi_rt_fmt_dec(c->i64_val, c->scale, o->str_out, o->str_cap);
            }
        } else if (o->kind == IBMI_SQLVAL_DEC128) {
            if (o->i128_out == NULL) {
                continue;
            }
            if (c->kind == IBMI_SQLVAL_STR) {
                if (ibmi_rt_parse_dec128(c->str_val, o->scale, o->i128_out) != 0) {
                    return -1;
                }
            } else {
                ibmi_i128_t src = (c->kind == IBMI_SQLVAL_DEC128)
                                  ? c->i128_val : (ibmi_i128_t)c->i64_val;
                if (ibmi_rt_dec128_rescale(src, c->scale, o->scale, 0,
                                           o->i128_out) != IBMI_DEC_OK) {
                    return -1;
                }
            }
        } else {
            if (o->i64_out == NULL) {
                continue;
            }
            if (c->kind == IBMI_SQLVAL_STR) {
                if (ibmi_rt_parse_dec(c->str_val, o->scale, o->i64_out) != 0) {
                    return -1;
                }
            } else if (c->kind == IBMI_SQLVAL_DEC128) {
                ibmi_i128_t scaled = 0;
                if (ibmi_rt_dec128_rescale(c->i128_val, c->scale, o->scale, 0,
                                           &scaled) != IBMI_DEC_OK
                        || scaled < (ibmi_i128_t)INT64_MIN
                        || scaled > (ibmi_i128_t)INT64_MAX) {
                    return -1;
                }
                *o->i64_out = (int64_t)scaled;
            } else {
                if (ibmi_sql_rescale_int64(c->i64_val, c->scale,
                                           o->scale, o->i64_out) != 0) {
                    return -1;
                }
            }
        }
    }
    return 0;
}

int ibmi_rt_sql_select_into(IbmiRpgSql *sql, const char *sql_text,
                            const IbmiRpgSqlVal *params, size_t n_params,
                            IbmiRpgSqlVal *outs, size_t n_outs)
{
    IbmiRpgSqlRow *rows = NULL;
    size_t row_count = 0u;
    int rc;

    if (sql == NULL || sql->job == NULL || sql_text == NULL) {
        if (sql != NULL) {
            rt_sql_set_status(sql, -901, "58004", 0, "invalid SELECT INTO args");
            return sql->sqlcode;
        }
        return -901;
    }
    rc = rt_sql_exec_query(sql, sql_text, params, n_params, &rows, &row_count);
    if (rc != 0) {
        rt_sql_free_rows(rows, row_count);
        return sql->sqlcode;
    }
    if (row_count == 0u) {
        rt_sql_free_rows(rows, row_count);
        rt_sql_set_status(sql, 100, "02000", 0, NULL);
        return 100;
    }
    if (row_count > 1u) {
        rt_sql_free_rows(rows, row_count);
        rt_sql_set_status(sql, -811, "21000", 0,
                          "SELECT INTO returned more than one row");
        return -811;
    }
    {
        int arc = rt_sql_assign_row_to_outs(&rows[0], outs, n_outs);
        if (arc == -2) {
            rt_sql_free_rows(rows, row_count);
            rt_sql_set_status(sql, -305, "22002", 0,
                              "NULL value received without indicator variable");
            return -305;
        }
        if (arc != 0) {
            rt_sql_free_rows(rows, row_count);
            rt_sql_set_status(sql, -303, "42806", 0,
                              "host variable conversion error");
            return -303;
        }
    }
    rt_sql_free_rows(rows, row_count);
    rt_sql_set_status(sql, 0, "00000", 1, NULL);
    return 0;
}

static IbmiRpgSqlCursor *rt_sql_find_cursor(IbmiRpgSql *sql, const char *name)
{
    size_t i;
    if (sql == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < IBMI_RT_MAX_SQL_CURSORS; i++) {
        if (sql->cursors[i].declared && rt_eq_ci(sql->cursors[i].name, name)) {
            return &sql->cursors[i];
        }
    }
    return NULL;
}

int ibmi_rt_sql_declare_cursor_ex(IbmiRpgSql *sql, const char *cursor_name,
                                  const char *sql_text, int with_hold)
{
    IbmiRpgSqlCursor *c;
    size_t i;
    char *copy;

    if (sql == NULL || cursor_name == NULL || cursor_name[0] == '\0'
            || sql_text == NULL) {
        if (sql != NULL) {
            rt_sql_set_status(sql, -901, "58004", 0, "invalid DECLARE CURSOR");
            return sql->sqlcode;
        }
        return -901;
    }
    c = rt_sql_find_cursor(sql, cursor_name);
    if (c == NULL) {
        for (i = 0; i < IBMI_RT_MAX_SQL_CURSORS; i++) {
            if (!sql->cursors[i].declared) {
                c = &sql->cursors[i];
                break;
            }
        }
    }
    if (c == NULL) {
        rt_sql_set_status(sql, -904, "57011", 0, "cursor table full");
        return sql->sqlcode;
    }
    if (c->is_open) {
        rt_sql_set_status(sql, -502, "24502", 0, "cursor already open");
        return -502;
    }
    copy = (char *)malloc(strlen(sql_text) + 1u);
    if (copy == NULL) {
        rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
        return -901;
    }
    strcpy(copy, sql_text);
    free(c->sql_text);
    rt_sql_cursor_clear_rows(c);
    rt_upper_copy(cursor_name, c->name, sizeof(c->name));
    c->sql_text = copy;
    c->declared = 1;
    c->with_hold = with_hold ? 1 : 0;
    rt_sql_set_status(sql, 0, "00000", 0, NULL);
    return 0;
}

int ibmi_rt_sql_declare_cursor(IbmiRpgSql *sql, const char *cursor_name,
                               const char *sql_text)
{
    return ibmi_rt_sql_declare_cursor_ex(sql, cursor_name, sql_text, 0);
}

static IbmiRpgSqlPrepared *rt_sql_find_prepared(IbmiRpgSql *sql, const char *name)
{
    size_t i;
    if (sql == NULL || name == NULL || name[0] == '\0') return NULL;
    for (i = 0; i < IBMI_RT_MAX_SQL_CURSORS; i++) {
        if (sql->prepared[i].prepared && rt_eq_ci(sql->prepared[i].name, name)) {
            return &sql->prepared[i];
        }
    }
    return NULL;
}

int ibmi_rt_sql_prepare(IbmiRpgSql *sql, const char *stmt_name,
                        const char *sql_text)
{
    IbmiRpgSqlPrepared *ps;
    size_t i;
    char *copy;
    if (sql == NULL || stmt_name == NULL || stmt_name[0] == '\0' || sql_text == NULL) {
        if (sql != NULL) {
            rt_sql_set_status(sql, -901, "58004", 0, "invalid PREPARE");
            return sql->sqlcode;
        }
        return -901;
    }
    ps = rt_sql_find_prepared(sql, stmt_name);
    if (ps == NULL) {
        for (i = 0; i < IBMI_RT_MAX_SQL_CURSORS; i++) {
            if (!sql->prepared[i].prepared) {
                ps = &sql->prepared[i];
                break;
            }
        }
    }
    if (ps == NULL) {
        rt_sql_set_status(sql, -904, "57011", 0, "prepared statement table full");
        return sql->sqlcode;
    }
    copy = (char *)malloc(strlen(sql_text) + 1u);
    if (copy == NULL) {
        rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
        return -901;
    }
    strcpy(copy, sql_text);
    free(ps->sql_text);
    rt_upper_copy(stmt_name, ps->name, sizeof(ps->name));
    ps->sql_text = copy;
    ps->prepared = 1;
    rt_sql_set_status(sql, 0, "00000", 0, NULL);
    return 0;
}

int ibmi_rt_sql_get_diag(const IbmiRpgSql *sql, const char *item_name,
                         IbmiRpgSqlVal *out)
{
    if (sql == NULL || item_name == NULL || out == NULL) return -1;
    if (rt_eq_ci(item_name, "MESSAGE_TEXT")) {
        if (out->str_out != NULL && out->str_cap > 0u) {
            size_t n = strlen(sql->last_err);
            if (n >= out->str_cap) n = out->str_cap - 1u;
            memcpy(out->str_out, sql->last_err, n);
            out->str_out[n] = '\0';
        }
        return 0;
    }
    if (rt_eq_ci(item_name, "RETURNED_SQLSTATE")) {
        if (out->str_out != NULL && out->str_cap > 0u) {
            size_t n = strlen(sql->sqlstate);
            if (n >= out->str_cap) n = out->str_cap - 1u;
            memcpy(out->str_out, sql->sqlstate, n);
            out->str_out[n] = '\0';
        }
        return 0;
    }
    if (rt_eq_ci(item_name, "ROW_COUNT")) {
        if (out->i64_out != NULL) *out->i64_out = (int64_t)sql->sqlerrd[2];
        if (out->i128_out != NULL) *out->i128_out = (ibmi_i128_t)sql->sqlerrd[2];
        return 0;
    }
    if (rt_eq_ci(item_name, "DB2_RETURNED_SQLCODE") || rt_eq_ci(item_name, "SQLCODE")) {
        if (out->i64_out != NULL) *out->i64_out = (int64_t)sql->sqlcode;
        if (out->i128_out != NULL) *out->i128_out = (ibmi_i128_t)sql->sqlcode;
        return 0;
    }
    if (out->str_out != NULL && out->str_cap > 0u) out->str_out[0] = '\0';
    if (out->i64_out != NULL) *out->i64_out = 0;
    if (out->i128_out != NULL) *out->i128_out = 0;
    return 0;
}

static int rt_sql_try_pg_open_cursor(IbmiRpgSql *sql, IbmiRpgSqlCursor *c,
                                     const char *sql_text,
                                     const IbmiRpgSqlVal *params, size_t n_params)
{
    const char *schema;
    const char *qtemp_schema;
    char *pg_sql = NULL;
    size_t pcount = 0u, i;
    char err[256];
    const char **param_ptrs = NULL;
    char (*num_bufs)[64] = NULL;
    char **str_bufs = NULL;
    IbmiPgCursor *pg_cur = NULL;
    int trc, orc;

    if (sql == NULL || sql->job == NULL
            || sql->job->storage_backend != IBMI_BACKEND_POSTGRES
            || sql->job->pg == NULL) {
        return 1;
    }
    schema = ibmi_job_resolve_pg_schema(sql->job, NULL, 0, NULL, 0u);
    if (schema == NULL) {
        schema = "public";
    }
    qtemp_schema = ibmi_job_qtemp_pg_name(sql->job);
    pg_sql = (char *)malloc(8192u);
    if (pg_sql == NULL) {
        return 1;
    }
    err[0] = '\0';
    {
        IbmiStoreLayout *ft_layout = (IbmiStoreLayout *)calloc(1u, sizeof(*ft_layout));
        const IbmiStoreLayout *dml_layout = ft_layout
            ? rt_sql_load_final_table_layout(sql, sql_text, schema, qtemp_schema, ft_layout)
            : NULL;
        trc = ibmi_pg_translate_select_sql_dml(sql_text, schema, qtemp_schema,
                                               dml_layout, pg_sql, 8192u,
                                               &pcount, err, sizeof(err));
        free(ft_layout);
    }
    if (trc != 0) {
        free(pg_sql);
        return 1;
    }
    if (pcount > n_params || (pcount > 0u && params == NULL)) {
        free(pg_sql);
        rt_sql_set_status(sql, -313, "07001", 0, "missing host parameter for cursor");
        return -1;
    }
    if (pcount > 0u) {
        param_ptrs = (const char **)calloc(pcount, sizeof(*param_ptrs));
        num_bufs = (char (*)[64])calloc(pcount, sizeof(*num_bufs));
        str_bufs = (char **)calloc(pcount, sizeof(*str_bufs));
        if (param_ptrs == NULL || num_bufs == NULL || str_bufs == NULL) {
            free(param_ptrs);
            free(num_bufs);
            free(str_bufs);
            free(pg_sql);
            rt_sql_set_status(sql, -901, "58004", 0, "out of memory");
            return -1;
        }
        for (i = 0u; i < pcount; i++) {
            const IbmiRpgSqlVal *v = &params[i];
            if (v->is_null) {
                param_ptrs[i] = NULL;
            } else if (v->kind == IBMI_SQLVAL_INT) {
                snprintf(num_bufs[i], sizeof(num_bufs[i]), "%" PRId64, v->i64_val);
                param_ptrs[i] = num_bufs[i];
            } else if (v->kind == IBMI_SQLVAL_DEC) {
                ibmi_rt_fmt_dec(v->i64_val, v->scale, num_bufs[i], sizeof(num_bufs[i]));
                param_ptrs[i] = num_bufs[i];
            } else if (v->kind == IBMI_SQLVAL_DEC128) {
                ibmi_rt_fmt_dec128(v->i128_val, v->scale, num_bufs[i], sizeof(num_bufs[i]));
                param_ptrs[i] = num_bufs[i];
            } else {
                const char *sv = v->str_val != NULL ? v->str_val : "";
                if (rt_sql_param_is_cmp(sql_text, i)) {
                    str_bufs[i] = rt_sql_rtrim_dup(sv);
                    param_ptrs[i] = str_bufs[i] != NULL ? str_bufs[i] : sv;
                } else {
                    param_ptrs[i] = sv;
                }
            }
        }
    }
    orc = ibmi_pg_cursor_open_ex(sql->job->pg, c->name, pg_sql, param_ptrs, pcount,
                                 256u, c->with_hold, &pg_cur, err, sizeof(err));
    if (str_bufs != NULL) {
        for (i = 0u; i < pcount; i++) free(str_bufs[i]);
        free(str_bufs);
    }
    free(param_ptrs);
    free(num_bufs);
    free(pg_sql);
    if (orc != 0) {
        /* Fall back cleanly if PG cannot declare cursor (e.g. legacy table). */
        return 1;
    }
    c->pg_cur = pg_cur;
    c->rows = NULL;
    c->row_count = 0u;
    c->pos = 0u;
    c->is_open = 1;
    rt_sql_set_status(sql, 0, "00000", 0, NULL);
    return 0;
}

static int rt_sql_assign_pg_vals_to_outs(const char *const *vals, size_t n_cols,
                                         IbmiRpgSqlVal *outs, size_t n_outs)
{
    size_t i;
    size_t count = n_outs < n_cols ? n_outs : n_cols;
    for (i = 0u; i < count; i++) {
        const char *val = vals[i];
        IbmiRpgSqlVal *o = &outs[i];
        if (val == NULL) {
            if (o->ind_out == NULL) {
                return -2;
            }
            *o->ind_out = -1;
            if (o->kind == IBMI_SQLVAL_STR && o->str_out != NULL && o->str_cap > 0u) {
                o->str_out[0] = '\0';
            } else if (o->kind == IBMI_SQLVAL_DEC128 && o->i128_out != NULL) {
                *o->i128_out = 0;
            } else if (o->i64_out != NULL) {
                *o->i64_out = 0;
            }
            continue;
        }
        if (o->ind_out != NULL) {
            *o->ind_out = 0;
        }
        if (o->kind == IBMI_SQLVAL_STR) {
            if (o->str_out == NULL || o->str_cap == 0u) {
                continue;
            }
            snprintf(o->str_out, o->str_cap, "%s", val);
        } else if (o->kind == IBMI_SQLVAL_DEC128) {
            if (o->i128_out == NULL) {
                continue;
            }
            if (ibmi_rt_parse_dec128(val, o->scale, o->i128_out) != 0) {
                return -1;
            }
        } else {
            if (o->i64_out == NULL) {
                continue;
            }
            if (ibmi_rt_parse_dec(val, o->scale, o->i64_out) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

int ibmi_rt_sql_open_cursor(IbmiRpgSql *sql, const char *cursor_name,
                            const IbmiRpgSqlVal *params, size_t n_params)
{
    IbmiRpgSqlCursor *c;
    IbmiRpgSqlPrepared *ps;
    const char *exec_sql;
    IbmiRpgSqlRow *rows = NULL;
    size_t row_count = 0u;
    int rc;

    if (sql == NULL || sql->job == NULL || cursor_name == NULL) {
        if (sql != NULL) {
            rt_sql_set_status(sql, -501, "24501", 0, "invalid OPEN CURSOR");
            return sql->sqlcode;
        }
        return -501;
    }
    c = rt_sql_find_cursor(sql, cursor_name);
    if (c == NULL || c->sql_text == NULL) {
        rt_sql_set_status(sql, -504, "34000", 0, "cursor not declared");
        return -504;
    }
    if (c->is_open) {
        rt_sql_set_status(sql, -502, "24502", 0, "cursor already open");
        return -502;
    }
    exec_sql = c->sql_text;
    ps = rt_sql_find_prepared(sql, c->sql_text);
    if (ps != NULL && ps->sql_text != NULL) {
        exec_sql = ps->sql_text;
    }
    /* Streamed server-side PostgreSQL cursor (bounded 256-row chunks, zero OOM). */
    {
        int pgrc = rt_sql_try_pg_open_cursor(sql, c, exec_sql, params, n_params);
        if (pgrc == 0) {
            return 0;
        }
        if (pgrc < 0) {
            return sql->sqlcode;
        }
    }
    rc = rt_sql_exec_query(sql, exec_sql, params, n_params, &rows, &row_count);
    if (rc != 0) {
        rt_sql_free_rows(rows, row_count);
        return sql->sqlcode;
    }
    c->rows = rows;
    c->row_count = row_count;
    c->pos = 0u;
    c->is_open = 1;
    rt_sql_set_status(sql, 0, "00000", (int32_t)row_count, NULL);
    return 0;
}

int ibmi_rt_sql_fetch_cursor(IbmiRpgSql *sql, const char *cursor_name,
                             IbmiRpgSqlVal *outs, size_t n_outs)
{
    IbmiRpgSqlCursor *c;
    if (sql == NULL || cursor_name == NULL) {
        return -501;
    }
    c = rt_sql_find_cursor(sql, cursor_name);
    if (c == NULL || !c->is_open) {
        rt_sql_set_status(sql, -501, "24501", 0, "cursor not open");
        return -501;
    }
    if (c->pg_cur != NULL) {
        const char *const *vals = NULL;
        size_t ncols = 0u;
        char err[256];
        int frc;
        err[0] = '\0';
        frc = ibmi_pg_cursor_fetch(c->pg_cur, &vals, &ncols, err, sizeof(err));
        if (frc == 1) {
            rt_sql_set_status(sql, 100, "02000", 0, NULL);
            return 100;
        }
        if (frc != 0) {
            rt_sql_set_status(sql, -901, "58004", 0, err);
            return -901;
        }
        {
            int arc = rt_sql_assign_pg_vals_to_outs(vals, ncols, outs, n_outs);
            if (arc == -2) {
                rt_sql_set_status(sql, -305, "22002", 0,
                                  "NULL value received without indicator variable");
                return -305;
            }
            if (arc != 0) {
                rt_sql_set_status(sql, -303, "42806", 0,
                                  "host variable conversion error");
                return -303;
            }
        }
        c->pos++;
        rt_sql_set_status(sql, 0, "00000", 1, NULL);
        return 0;
    }
    if (c->pos >= c->row_count) {
        rt_sql_set_status(sql, 100, "02000", 0, NULL);
        return 100;
    }
    {
        int arc = rt_sql_assign_row_to_outs(&c->rows[c->pos], outs, n_outs);
        if (arc == -2) {
            rt_sql_set_status(sql, -305, "22002", 0,
                              "NULL value received without indicator variable");
            return -305;
        }
        if (arc != 0) {
            rt_sql_set_status(sql, -303, "42806", 0,
                              "host variable conversion error");
            return -303;
        }
    }
    c->pos++;
    rt_sql_set_status(sql, 0, "00000", 1, NULL);
    return 0;
}

int ibmi_rt_sql_close_cursor(IbmiRpgSql *sql, const char *cursor_name)
{
    IbmiRpgSqlCursor *c;
    if (sql == NULL || cursor_name == NULL) {
        return -501;
    }
    c = rt_sql_find_cursor(sql, cursor_name);
    if (c == NULL || !c->is_open) {
        rt_sql_set_status(sql, -501, "24501", 0, "cursor not open");
        return -501;
    }
    rt_sql_cursor_clear_rows(c);
    rt_sql_set_status(sql, 0, "00000", 0, NULL);
    return 0;
}

/* =========================================================================
 * 4. Data Areas, Date/Time, String & Decimal BIFs, DSPLY, Program Calls
 * ========================================================================= */

/* ---- Data Areas (*DTAARA) ---- */

static int rt_parse_dtaara_text_packed(const char *txt, unsigned *digits_out,
                                       unsigned *dec_out, int64_t *val_out)
{
    unsigned long d = 0, s = 0;
    long long v = 0;
    if (sscanf(txt, "PACKED:%lu:%lu:%lld", &d, &s, &v) == 3) {
        if (digits_out != NULL) *digits_out = (unsigned)d;
        if (dec_out != NULL) *dec_out = (unsigned)s;
        if (val_out != NULL) *val_out = (int64_t)v;
        return 0;
    }
    return -1;
}

int ibmi_rt_dtaara_in(IbmiJob *job, const char *lib_hint, const char *name,
                      char *out, size_t cap, char *err, size_t err_size)
{
    IbmiDtaara da;
    int is_native = 0;
    char path[512];
    int rc;

    if (out != NULL && cap > 0u) {
        out[0] = '\0';
    }
    if (job == NULL || name == NULL || name[0] == '\0'
            || out == NULL || cap == 0u) {
        rt_seterr(err, err_size, "ile_rt: invalid arguments to dtaara_in");
        return -1;
    }
    if (rt_eq_ci(name, "*LDA")) {
        char tmp[1025];
        if (ibmi_sql_cp037_to_ascii_trimmed(job->lda, sizeof(job->lda),
                                            tmp, sizeof(tmp)) != 0) {
            size_t k, len = sizeof(job->lda);
            while (len > 0u && job->lda[len - 1u] == 0x40u) len--;
            if (len >= cap) len = cap - 1u;
            for (k = 0u; k < len; k++) {
                uint32_t cp = ibmi_cp037[job->lda[k]];
                out[k] = (cp >= 0x20u && cp <= 0x7Eu) ? (char)cp : ' ';
            }
            out[len] = '\0';
            return 0;
        }
        snprintf(out, cap, "%s", tmp);
        return 0;
    }
    path[0] = '\0';
    rc = ibmi_libl_load_dtaara(&job->libl, lib_hint, name, &da, &is_native,
                               NULL, 0u, path, sizeof(path), err, err_size);
    if (rc == 1) {
        rt_seterr(err, err_size, "ile_rt: *DTAARA '%s' not found in *LIBL", name);
        return -1;
    }
    if (rc < 0) {
        return -1;
    }
    if (is_native) {
        if (da.type == IBMI_DTAARA_DEC) {
            int64_t val = 0;
            if (ibmi_dec_packed_decode_i64(da.value, da.length,
                                           da.digits, &val) != 0) {
                rt_seterr(err, err_size, "ile_rt: invalid packed *DTAARA '%s'", name);
                return -1;
            }
            ibmi_rt_fmt_dec(val, da.decimals, out, cap);
            return 0;
        }
        if (da.type == IBMI_DTAARA_LGL) {
            snprintf(out, cap, "%s",
                     (da.length > 0u && (da.value[0] == 0xF1u || da.value[0] == '1'))
                     ? "1" : "0");
            return 0;
        }
        {
            char tmp[IBMI_DTAARA_MAX_BYTES + 1u];
            if (ibmi_sql_cp037_to_ascii_trimmed(da.value, da.length,
                                                tmp, sizeof(tmp)) != 0) {
                rt_seterr(err, err_size, "ile_rt: invalid CP037 *DTAARA '%s'", name);
                return -1;
            }
            snprintf(out, cap, "%s", tmp);
            return 0;
        }
    }

    {
        uint8_t *raw = NULL;
        size_t raw_len = 0u;
        const char *txt;
        unsigned digits = 0u, dec = 0u;
        int64_t pval = 0;

        if (rt_read_whole_file(path, &raw, &raw_len, err, err_size) != 0) {
            return -1;
        }
        txt = (const char *)raw;
        if (rt_parse_dtaara_text_packed(txt, &digits, &dec, &pval) == 0) {
            ibmi_rt_fmt_dec(pval, dec, out, cap);
        } else if (strncmp(txt, "CHAR:", 5u) == 0) {
            const char *c2 = strchr(txt + 5u, ':');
            if (c2 != NULL) {
                size_t len;
                c2++;
                len = strlen(c2);
                while (len > 0u && (c2[len - 1u] == '\n' || c2[len - 1u] == '\r'
                                    || c2[len - 1u] == ' ')) {
                    len--;
                }
                if (len >= cap) {
                    len = cap - 1u;
                }
                memcpy(out, c2, len);
                out[len] = '\0';
            }
        } else if (strncmp(txt, "LGL:", 4u) == 0) {
            const char *c2 = strchr(txt + 4u, ':');
            if (c2 != NULL && c2[1] == '1') {
                snprintf(out, cap, "%s", "1");
            } else {
                snprintf(out, cap, "%s", "0");
            }
        } else {
            size_t len = raw_len;
            while (len > 0u && (txt[len - 1u] == '\n' || txt[len - 1u] == '\r'
                                || txt[len - 1u] == ' ')) {
                len--;
            }
            if (len >= cap) {
                len = cap - 1u;
            }
            memcpy(out, txt, len);
            out[len] = '\0';
        }
        free(raw);
    }
    return 0;
}

int ibmi_rt_dtaara_in_num(IbmiJob *job, const char *lib_hint, const char *name,
                          unsigned target_scale, int64_t *out_i64,
                          char *err, size_t err_size)
{
    char buf[128];
    if (out_i64 != NULL) {
        *out_i64 = 0;
    }
    if (out_i64 == NULL) {
        rt_seterr(err, err_size, "ile_rt: NULL out_i64");
        return -1;
    }
    if (ibmi_rt_dtaara_in(job, lib_hint, name, buf, sizeof(buf),
                          err, err_size) != 0) {
        return -1;
    }
    if (ibmi_rt_parse_dec(buf, target_scale, out_i64) != 0) {
        rt_seterr(err, err_size, "ile_rt: *DTAARA '%s' value '%s' is not numeric",
                  name, buf);
        return -1;
    }
    return 0;
}

int ibmi_rt_dtaara_in_num128(IbmiJob *job, const char *lib_hint, const char *name,
                             unsigned target_scale, ibmi_i128_t *out_i128,
                             char *err, size_t err_size)
{
    char buf[128];
    if (out_i128 != NULL) {
        *out_i128 = 0;
    }
    if (out_i128 == NULL) {
        rt_seterr(err, err_size, "ile_rt: NULL out_i128");
        return -1;
    }
    if (ibmi_rt_dtaara_in(job, lib_hint, name, buf, sizeof(buf),
                          err, err_size) != 0) {
        return -1;
    }
    if (ibmi_rt_parse_dec128(buf, target_scale, out_i128) != 0) {
        rt_seterr(err, err_size, "ile_rt: *DTAARA '%s' value '%s' is not numeric",
                  name, buf);
        return -1;
    }
    return 0;
}

static int rt_resolve_dtaara_write_path(IbmiJob *job, const char *lib_hint,
                                        const char *name, char *path_out,
                                        size_t path_cap,
                                        char *existing_hdr, size_t hdr_cap,
                                        char *err, size_t err_size)
{
    IbmiDtaara da;
    int is_native = 0;
    int rc;
    char upper[32];
    const char *dir;

    path_out[0] = '\0';
    if (existing_hdr != NULL && hdr_cap > 0u) {
        existing_hdr[0] = '\0';
    }
    rc = ibmi_libl_load_dtaara(&job->libl, lib_hint, name, &da, &is_native,
                               NULL, 0u, path_out, path_cap, err, err_size);
    if (rc == 0 && !is_native && path_out[0] != '\0') {
        uint8_t *raw = NULL;
        size_t raw_len = 0u;
        if (existing_hdr != NULL && hdr_cap > 0u
                && rt_read_whole_file(path_out, &raw, &raw_len, NULL, 0u) == 0) {
            size_t n = raw_len < hdr_cap - 1u ? raw_len : hdr_cap - 1u;
            memcpy(existing_hdr, raw, n);
            existing_hdr[n] = '\0';
            free(raw);
        }
        return 0;
    }
    if (lib_hint != NULL && rt_eq_ci(lib_hint, "QTEMP")) {
        if (ibmi_job_ensure_qtemp_dir(job, err, err_size) == NULL) {
            return -1;
        }
    }
    dir = rt_find_dir_lib(job, lib_hint);
    if (dir == NULL) {
        rt_seterr(err, err_size, "ile_rt: no writable directory library for *DTAARA '%s'",
                  name);
        return -1;
    }
    rt_upper_copy(name, upper, sizeof(upper));
    if (snprintf(path_out, path_cap, "%s/%s.dtaara", dir, upper)
            >= (int)path_cap) {
        rt_seterr(err, err_size, "ile_rt: *DTAARA path too long");
        return -1;
    }
    return 0;
}

int ibmi_rt_dtaara_out(IbmiJob *job, const char *lib_hint, const char *name,
                       const char *value, char *err, size_t err_size)
{
    char path[512];
    char existing[256];
    char content[2200];
    int n;

    if (job == NULL || name == NULL || name[0] == '\0') {
        rt_seterr(err, err_size, "ile_rt: invalid arguments to dtaara_out");
        return -1;
    }
    if (value == NULL) {
        value = "";
    }
    if (rt_eq_ci(name, "*LDA")) {
        size_t k, vlen = strlen(value);
        if (vlen > sizeof(job->lda)) vlen = sizeof(job->lda);
        memset(job->lda, 0x40, sizeof(job->lda));
        for (k = 0u; k < vlen; k++) {
            uint8_t eb = ibmi_latin1_to_cp037[(unsigned char)value[k]];
            job->lda[k] = eb ? eb : 0x40u;
        }
        return 0;
    }
    if (rt_resolve_dtaara_write_path(job, lib_hint, name, path, sizeof(path),
                                     existing, sizeof(existing),
                                     err, err_size) != 0) {
        return -1;
    }
    if (strncmp(existing, "PACKED:", 7u) == 0) {
        unsigned digits = 15u, dec = 0u;
        int64_t val = 0;
        (void)rt_parse_dtaara_text_packed(existing, &digits, &dec, &val);
        if (ibmi_rt_parse_dec(value, dec, &val) != 0) {
            rt_seterr(err, err_size, "ile_rt: non-numeric value '%s' for *DEC *DTAARA",
                      value);
            return -1;
        }
        n = snprintf(content, sizeof(content), "PACKED:%u:%u:%" PRId64 "\n",
                     digits, dec, val);
    } else if (strncmp(existing, "LGL:", 4u) == 0) {
        char bit = (value[0] == '1') ? '1' : '0';
        n = snprintf(content, sizeof(content), "LGL:1:%c\n", bit);
    } else {
        unsigned clen = 0u;
        size_t vlen = strlen(value);
        char padded[2049];
        if (strncmp(existing, "CHAR:", 5u) == 0) {
            clen = (unsigned)strtoul(existing + 5u, NULL, 10);
        }
        if (clen == 0u || clen > 2000u) {
            clen = vlen > 0u && vlen <= 2000u ? (unsigned)vlen : 32u;
        }
        memset(padded, ' ', clen);
        if (vlen > clen) {
            vlen = clen;
        }
        if (vlen > 0u) {
            memcpy(padded, value, vlen);
        }
        padded[clen] = '\0';
        n = snprintf(content, sizeof(content), "CHAR:%u:%s\n", clen, padded);
    }
    if (n <= 0 || (size_t)n >= sizeof(content)) {
        rt_seterr(err, err_size, "ile_rt: *DTAARA content overflow");
        return -1;
    }
    return rt_write_file_atomic(path, content, (size_t)n, err, err_size);
}

int ibmi_rt_dtaara_out_num(IbmiJob *job, const char *lib_hint, const char *name,
                           int64_t val_i64, unsigned src_scale,
                           char *err, size_t err_size)
{
    char path[512];
    char existing[256];
    char content[128];
    unsigned digits = 15u, dec = src_scale;
    int64_t scaled = val_i64;
    int n;

    if (job == NULL || name == NULL || name[0] == '\0') {
        rt_seterr(err, err_size, "ile_rt: invalid arguments to dtaara_out_num");
        return -1;
    }
    if (rt_eq_ci(name, "*LDA")) {
        char buf[64];
        ibmi_rt_fmt_dec(val_i64, src_scale, buf, sizeof(buf));
        return ibmi_rt_dtaara_out(job, lib_hint, name, buf, err, err_size);
    }
    if (rt_resolve_dtaara_write_path(job, lib_hint, name, path, sizeof(path),
                                     existing, sizeof(existing),
                                     err, err_size) != 0) {
        return -1;
    }
    if (strncmp(existing, "PACKED:", 7u) == 0) {
        int64_t dummy = 0;
        if (rt_parse_dtaara_text_packed(existing, &digits, &dec, &dummy) == 0) {
            if (ibmi_sql_rescale_int64(val_i64, src_scale, dec, &scaled) != 0) {
                rt_seterr(err, err_size, "ile_rt: decimal overflow for *DTAARA '%s'",
                          name);
                return -1;
            }
        }
    } else if (strncmp(existing, "CHAR:", 5u) == 0) {
        char buf[64];
        ibmi_rt_fmt_dec(val_i64, src_scale, buf, sizeof(buf));
        return ibmi_rt_dtaara_out(job, lib_hint, name, buf, err, err_size);
    }
    n = snprintf(content, sizeof(content), "PACKED:%u:%u:%" PRId64 "\n",
                 digits, dec, scaled);
    if (n <= 0 || (size_t)n >= sizeof(content)) {
        rt_seterr(err, err_size, "ile_rt: *DTAARA format overflow");
        return -1;
    }
    return rt_write_file_atomic(path, content, (size_t)n, err, err_size);
}

int ibmi_rt_dtaara_out_num128(IbmiJob *job, const char *lib_hint, const char *name,
                              ibmi_i128_t val_i128, unsigned src_scale,
                              char *err, size_t err_size)
{
    char path[512];
    char existing[256];
    char content[128];
    char numbuf[64];
    unsigned digits = 15u, dec = src_scale;
    ibmi_i128_t scaled = val_i128;
    int n;

    if (job == NULL || name == NULL || name[0] == '\0') {
        rt_seterr(err, err_size, "ile_rt: invalid arguments to dtaara_out_num128");
        return -1;
    }
    if (rt_eq_ci(name, "*LDA")) {
        ibmi_rt_fmt_dec128(val_i128, src_scale, numbuf, sizeof(numbuf));
        return ibmi_rt_dtaara_out(job, lib_hint, name, numbuf, err, err_size);
    }
    if (rt_resolve_dtaara_write_path(job, lib_hint, name, path, sizeof(path),
                                     existing, sizeof(existing),
                                     err, err_size) != 0) {
        return -1;
    }
    if (strncmp(existing, "PACKED:", 7u) == 0) {
        int64_t dummy = 0;
        if (rt_parse_dtaara_text_packed(existing, &digits, &dec, &dummy) == 0) {
            if (ibmi_rt_dec128_rescale(val_i128, src_scale, dec, 0,
                                       &scaled) != IBMI_DEC_OK) {
                rt_seterr(err, err_size, "ile_rt: decimal overflow for *DTAARA '%s'",
                          name);
                return -1;
            }
        }
    } else if (strncmp(existing, "CHAR:", 5u) == 0) {
        ibmi_rt_fmt_dec128(val_i128, src_scale, numbuf, sizeof(numbuf));
        return ibmi_rt_dtaara_out(job, lib_hint, name, numbuf, err, err_size);
    }
    ibmi_rt_fmt_dec128(scaled, 0u, numbuf, sizeof(numbuf));
    n = snprintf(content, sizeof(content), "PACKED:%u:%u:%s\n",
                 digits, dec, numbuf);
    if (n <= 0 || (size_t)n >= sizeof(content)) {
        rt_seterr(err, err_size, "ile_rt: *DTAARA format overflow");
        return -1;
    }
    return rt_write_file_atomic(path, content, (size_t)n, err, err_size);
}

/* ---- Date / Time / Timestamp (delegating to ibmi_dt) ---- */

static int rt_parse_ascii_iso(const char *s, int *y, int *m, int *d)
{
    int yr, mo, dy;
    if (s == NULL) {
        return -1;
    }
    while (*s == ' ') s++;
    if (strlen(s) >= 10u && s[4] == '-' && s[7] == '-') {
        if (!isdigit((unsigned char)s[0]) || !isdigit((unsigned char)s[1])
                || !isdigit((unsigned char)s[2]) || !isdigit((unsigned char)s[3])
                || !isdigit((unsigned char)s[5]) || !isdigit((unsigned char)s[6])
                || !isdigit((unsigned char)s[8]) || !isdigit((unsigned char)s[9])) {
            return -1;
        }
        yr = (s[0] - '0') * 1000 + (s[1] - '0') * 100
           + (s[2] - '0') * 10 + (s[3] - '0');
        mo = (s[5] - '0') * 10 + (s[6] - '0');
        dy = (s[8] - '0') * 10 + (s[9] - '0');
    } else if (strlen(s) >= 8u && isdigit((unsigned char)s[0])
            && isdigit((unsigned char)s[1]) && isdigit((unsigned char)s[2])
            && isdigit((unsigned char)s[3]) && isdigit((unsigned char)s[4])
            && isdigit((unsigned char)s[5]) && isdigit((unsigned char)s[6])
            && isdigit((unsigned char)s[7])) {
        yr = (s[0] - '0') * 1000 + (s[1] - '0') * 100
           + (s[2] - '0') * 10 + (s[3] - '0');
        mo = (s[4] - '0') * 10 + (s[5] - '0');
        dy = (s[6] - '0') * 10 + (s[7] - '0');
    } else {
        return -1;
    }
    if (!ibmi_dt_valid_date(yr, mo, dy)) {
        return -1;
    }
    *y = yr;
    *m = mo;
    *d = dy;
    return 0;
}

static int rt_date_add_unit(const char *iso_in, IbmiDtUnit unit,
                            int64_t amount, char out[11])
{
    int y = 0, m = 0, d = 0;
    uint8_t eb_in[10], eb_out[10];
    char err[128];

    if (out == NULL) {
        return -1;
    }
    out[0] = '\0';
    if (rt_parse_ascii_iso(iso_in, &y, &m, &d) != 0) {
        return -1;
    }
    ibmi_dt_format_iso10(y, m, d, eb_in);
    if (ibmi_dt_add_iso10(eb_in, unit, amount, eb_out, err, sizeof(err)) != 0) {
        return -1;
    }
    return ibmi_sql_cp037_to_ascii_trimmed(eb_out, 10u, out, 11u);
}

static void rt_current_iso_timestamp(const IbmiJob *job, char out[27])
{
    if (job != NULL && job->timestamp_explicit
            && ibmi_dt_valid_iso_timestamp(job->iso_timestamp)) {
        memcpy(out, job->iso_timestamp, 26u);
        out[26] = '\0';
        return;
    }
    {
        struct timespec ts;
        struct tm tm_utc;
        if (clock_gettime(CLOCK_REALTIME, &ts) == 0
                && gmtime_r(&ts.tv_sec, &tm_utc) != NULL) {
            char tmp[64];
            long usec = ts.tv_nsec / 1000L;
            if (usec < 0L) usec = 0L;
            if (usec > 999999L) usec = 999999L;
            snprintf(tmp, sizeof(tmp),
                     "%04u-%02u-%02u-%02u.%02u.%02u.%06ld",
                     (unsigned)(tm_utc.tm_year + 1900) % 10000u,
                     (unsigned)(tm_utc.tm_mon + 1) % 100u,
                     (unsigned)tm_utc.tm_mday % 100u,
                     (unsigned)tm_utc.tm_hour % 100u,
                     (unsigned)tm_utc.tm_min % 100u,
                     (unsigned)tm_utc.tm_sec % 100u,
                     usec);
            memcpy(out, tmp, 26u);
            out[26] = '\0';
            return;
        }
    }
    if (job != NULL && ibmi_dt_valid_iso_timestamp(job->iso_timestamp)) {
        memcpy(out, job->iso_timestamp, 26u);
        out[26] = '\0';
        return;
    }
    memcpy(out, "2026-01-01-00.00.00.000000", 27u);
}

int ibmi_rt_date_now(const IbmiJob *job, char out[11])
{
    char ts[27];
    if (out == NULL) {
        return -1;
    }
    rt_current_iso_timestamp(job, ts);
    memcpy(out, ts, 10u);
    out[10] = '\0';
    return 0;
}

int ibmi_rt_job_date(const IbmiJob *job, char out[11])
{
    if (out == NULL) {
        return -1;
    }
    if (job != NULL && ibmi_dt_valid_iso_timestamp(job->iso_timestamp)) {
        memcpy(out, job->iso_timestamp, 10u);
        out[10] = '\0';
        return 0;
    }
    return ibmi_rt_date_now(job, out);
}

int ibmi_rt_time_now(const IbmiJob *job, char out[9])
{
    char ts[27];
    if (out == NULL) {
        return -1;
    }
    rt_current_iso_timestamp(job, ts);
    memcpy(out, ts + 11u, 8u);
    out[8] = '\0';
    return 0;
}

int ibmi_rt_timestamp_now(const IbmiJob *job, char out[27])
{
    if (out == NULL) {
        return -1;
    }
    rt_current_iso_timestamp(job, out);
    return 0;
}

int ibmi_rt_date_add_days(const char *iso_in, int64_t days, char out[11])
{
    return rt_date_add_unit(iso_in, IBMI_DT_UNIT_DAYS, days, out);
}

int ibmi_rt_date_add_months(const char *iso_in, int64_t months, char out[11])
{
    return rt_date_add_unit(iso_in, IBMI_DT_UNIT_MONTHS, months, out);
}

int ibmi_rt_date_add_years(const char *iso_in, int64_t years, char out[11])
{
    return rt_date_add_unit(iso_in, IBMI_DT_UNIT_YEARS, years, out);
}

int ibmi_rt_date_diff_days(const char *iso_a, const char *iso_b,
                           int64_t *days_out)
{
    int ya = 0, ma = 0, da = 0;
    int yb = 0, mb = 0, db = 0;
    if (days_out != NULL) {
        *days_out = 0;
    }
    if (days_out == NULL
            || rt_parse_ascii_iso(iso_a, &ya, &ma, &da) != 0
            || rt_parse_ascii_iso(iso_b, &yb, &mb, &db) != 0) {
        return -1;
    }
    *days_out = ibmi_dt_days_from_civil(ya, ma, da)
              - ibmi_dt_days_from_civil(yb, mb, db);
    return 0;
}

typedef struct {
    const char *name;
    IbmiDtFormat fmt;
    int is_mdy8;
} RtDtFmtSpec;

static const RtDtFmtSpec rt_dt_fmt_table[] = {
    { "ISO",  {1u, 3u,    10u, 0x60u}, 0 },
    { "JIS",  {1u, 7u,    10u, 0x60u}, 0 },
    { "USA",  {1u, 1u,    10u, 0x61u}, 0 },
    { "EUR",  {1u, 5u,    10u, 0x4Bu}, 0 },
    { "YMD",  {1u, 0x19u,  8u, 0x60u}, 0 },
    { "DMY",  {1u, 0x18u,  8u, 0x61u}, 0 },
    { "ISO0", {1u, 3u,     8u, 0xFFu}, 0 },
    { "YMD0", {1u, 0x19u,  6u, 0xFFu}, 0 },
    { "DMY0", {1u, 0x18u,  6u, 0xFFu}, 0 },
    { "MDY0", {1u, 0x17u,  6u, 0xFFu}, 0 },
    { "MDY",  {1u, 0x17u,  8u, 0x61u}, 1 }
};

static const RtDtFmtSpec *rt_lookup_dt_fmt(const char *name)
{
    size_t i;
    if (name == NULL || name[0] == '\0') {
        return &rt_dt_fmt_table[0]; /* default *ISO */
    }
    if (*name == '*') {
        name++;
    }
    for (i = 0; i < sizeof(rt_dt_fmt_table) / sizeof(rt_dt_fmt_table[0]); i++) {
        if (rt_eq_ci(name, rt_dt_fmt_table[i].name)) {
            return &rt_dt_fmt_table[i];
        }
    }
    return NULL;
}

int ibmi_rt_date_convert(const char *src, const char *from_fmt,
                         const char *to_fmt, char *out, size_t cap)
{
    const RtDtFmtSpec *fs = rt_lookup_dt_fmt(from_fmt);
    const RtDtFmtSpec *ts = rt_lookup_dt_fmt(to_fmt);
    const IbmiDtFormat iso_fmt = {1u, 3u, 10u, 0x60u};
    uint8_t eb_src[32], eb_iso[32], eb_dst[32];
    char err[128];
    size_t slen;

    if (out != NULL && cap > 0u) {
        out[0] = '\0';
    }
    if (src == NULL || fs == NULL || ts == NULL || out == NULL || cap == 0u) {
        return -1;
    }
    slen = strlen(src);
    while (slen > 0u && src[slen - 1u] == ' ') {
        slen--;
    }
    if (slen != fs->fmt.length || slen > sizeof(eb_src)) {
        return -1;
    }
    /* Fast direct pair via ibmi_dt_convert */
    if (!fs->is_mdy8 && !ts->is_mdy8
            && ibmi_dt_pair_lookup(&fs->fmt, &ts->fmt) != NULL) {
        if (ibmi_sql_ascii_to_cp037(src, slen, eb_src, slen) != 0
                || ibmi_dt_convert(&fs->fmt, eb_src, &ts->fmt, eb_dst,
                                   err, sizeof(err)) != 0) {
            return -1;
        }
        return ibmi_sql_cp037_to_ascii_trimmed(eb_dst, ts->fmt.length, out, cap);
    }

    /* Two-step conversion through 10-byte EBCDIC *ISO */
    if (fs->is_mdy8) {
        int mo, dy, yy, yr;
        if (!isdigit((unsigned char)src[0]) || !isdigit((unsigned char)src[1])
                || !isdigit((unsigned char)src[3]) || !isdigit((unsigned char)src[4])
                || !isdigit((unsigned char)src[6]) || !isdigit((unsigned char)src[7])) {
            return -1;
        }
        mo = (src[0] - '0') * 10 + (src[1] - '0');
        dy = (src[3] - '0') * 10 + (src[4] - '0');
        yy = (src[6] - '0') * 10 + (src[7] - '0');
        yr = (yy >= 40) ? (1900 + yy) : (2000 + yy);
        if (!ibmi_dt_valid_date(yr, mo, dy)) {
            return -1;
        }
        ibmi_dt_format_iso10(yr, mo, dy, eb_iso);
    } else {
        if (ibmi_sql_ascii_to_cp037(src, slen, eb_src, slen) != 0
                || ibmi_dt_convert(&fs->fmt, eb_src, &iso_fmt, eb_iso,
                                   err, sizeof(err)) != 0) {
            return -1;
        }
    }

    if (ts->is_mdy8) {
        char iso_ascii[16];
        int y = 0, m = 0, d = 0;
        if (ibmi_sql_cp037_to_ascii_trimmed(eb_iso, 10u, iso_ascii,
                                            sizeof(iso_ascii)) != 0
                || rt_parse_ascii_iso(iso_ascii, &y, &m, &d) != 0) {
            return -1;
        }
        if (y < 1940 || y > 2039) {
            return -1;
        }
        snprintf(out, cap, "%02d/%02d/%02d", m, d, y % 100);
        return 0;
    }
    if (ibmi_dt_convert(&iso_fmt, eb_iso, &ts->fmt, eb_dst,
                        err, sizeof(err)) != 0) {
        return -1;
    }
    return ibmi_sql_cp037_to_ascii_trimmed(eb_dst, ts->fmt.length, out, cap);
}

/* ---- String BIFs (stack-only, alias-safe) ---- */

static int rt_char_in_set(char c, const char *chars)
{
    while (*chars != '\0') {
        if (*chars == c) {
            return 1;
        }
        chars++;
    }
    return 0;
}

void ibmi_rt_trim_chars(const char *src, const char *chars,
                        int trim_left, int trim_right,
                        char *out, size_t cap)
{
    size_t start = 0u, end, len;
    if (out == NULL || cap == 0u) {
        return;
    }
    if (src == NULL) {
        out[0] = '\0';
        return;
    }
    if (chars == NULL || chars[0] == '\0') {
        chars = " ";
    }
    end = strlen(src);
    if (trim_left) {
        while (start < end && rt_char_in_set(src[start], chars)) {
            start++;
        }
    }
    if (trim_right) {
        while (end > start && rt_char_in_set(src[end - 1u], chars)) {
            end--;
        }
    }
    len = end - start;
    if (len >= cap) {
        len = cap - 1u;
    }
    if (len > 0u) {
        memmove(out, src + start, len);
    }
    out[len] = '\0';
}

void ibmi_rt_trim(const char *src, char *out, size_t cap)
{
    ibmi_rt_trim_chars(src, " ", 1, 1, out, cap);
}

void ibmi_rt_triml(const char *src, char *out, size_t cap)
{
    ibmi_rt_trim_chars(src, " ", 1, 0, out, cap);
}

void ibmi_rt_trimr(const char *src, char *out, size_t cap)
{
    ibmi_rt_trim_chars(src, " ", 0, 1, out, cap);
}

void ibmi_rt_subst(const char *src, int64_t start_1based, int64_t len,
                   char *out, size_t cap)
{
    size_t slen, off, copy_len;
    if (out == NULL || cap == 0u) {
        return;
    }
    if (src == NULL || start_1based < 1) {
        out[0] = '\0';
        return;
    }
    slen = strlen(src);
    off = (size_t)(start_1based - 1);
    if (off >= slen) {
        out[0] = '\0';
        return;
    }
    if (len < 0) {
        copy_len = slen - off;
    } else {
        copy_len = (size_t)len;
        if (copy_len > slen - off) {
            copy_len = slen - off;
        }
    }
    if (copy_len >= cap) {
        copy_len = cap - 1u;
    }
    if (copy_len > 0u) {
        memmove(out, src + off, copy_len);
    }
    out[copy_len] = '\0';
}

int64_t ibmi_rt_scan(const char *needle, const char *haystack,
                     int64_t start_1based)
{
    size_t nlen, hlen, off;
    const char *hit;
    if (needle == NULL || haystack == NULL || start_1based < 1) {
        return 0;
    }
    nlen = strlen(needle);
    hlen = strlen(haystack);
    off = (size_t)(start_1based - 1);
    if (nlen == 0u || off > hlen) {
        return 0;
    }
    hit = strstr(haystack + off, needle);
    if (hit == NULL) {
        return 0;
    }
    return (int64_t)(hit - haystack) + 1;
}

void ibmi_rt_xlate(const char *from_chars, const char *to_chars,
                   const char *src, int64_t start_1based,
                   char *out, size_t cap)
{
    size_t slen, flen, tlen, i, start_off;
    if (out == NULL || cap == 0u) {
        return;
    }
    if (src == NULL) {
        out[0] = '\0';
        return;
    }
    slen = strlen(src);
    if (slen >= cap) {
        slen = cap - 1u;
    }
    if (out != src && slen > 0u) {
        memmove(out, src, slen);
    }
    out[slen] = '\0';
    if (from_chars == NULL || to_chars == NULL) {
        return;
    }
    flen = strlen(from_chars);
    tlen = strlen(to_chars);
    start_off = (start_1based > 1) ? (size_t)(start_1based - 1) : 0u;
    for (i = start_off; i < slen; i++) {
        size_t j;
        for (j = 0; j < flen; j++) {
            if (out[i] == from_chars[j]) {
                out[i] = (j < tlen) ? to_chars[j] : ' ';
                break;
            }
        }
    }
}

typedef enum {
    RT_EDIT_SIGN_NONE = 0,
    RT_EDIT_SIGN_CR,
    RT_EDIT_SIGN_TRAIL_MINUS,
    RT_EDIT_SIGN_LEAD_MINUS
} RtEditSign;

typedef struct {
    char code;
    int commas;
    int zero_blank;
    int decimal_pt;
    int suppress_zero;
    RtEditSign neg_sign;
} RtEditCodeDesc;

static const RtEditCodeDesc rt_editc_table[] = {
    { '1', 1, 0, 1, 1, RT_EDIT_SIGN_NONE        },
    { '2', 1, 1, 1, 1, RT_EDIT_SIGN_NONE        },
    { '3', 0, 0, 1, 1, RT_EDIT_SIGN_NONE        },
    { '4', 0, 1, 1, 1, RT_EDIT_SIGN_NONE        },
    { 'A', 1, 0, 1, 1, RT_EDIT_SIGN_CR          },
    { 'B', 1, 1, 1, 1, RT_EDIT_SIGN_CR          },
    { 'C', 0, 0, 1, 1, RT_EDIT_SIGN_CR          },
    { 'D', 0, 1, 1, 1, RT_EDIT_SIGN_CR          },
    { 'J', 1, 0, 1, 1, RT_EDIT_SIGN_TRAIL_MINUS },
    { 'K', 1, 1, 1, 1, RT_EDIT_SIGN_TRAIL_MINUS },
    { 'L', 0, 0, 1, 1, RT_EDIT_SIGN_TRAIL_MINUS },
    { 'M', 0, 1, 1, 1, RT_EDIT_SIGN_TRAIL_MINUS },
    { 'N', 1, 0, 1, 1, RT_EDIT_SIGN_LEAD_MINUS  },
    { 'O', 1, 1, 1, 1, RT_EDIT_SIGN_LEAD_MINUS  },
    { 'P', 0, 0, 1, 1, RT_EDIT_SIGN_LEAD_MINUS  },
    { 'Q', 0, 1, 1, 1, RT_EDIT_SIGN_LEAD_MINUS  },
    { 'X', 0, 0, 0, 0, RT_EDIT_SIGN_NONE        },
    { 'Z', 0, 1, 0, 1, RT_EDIT_SIGN_NONE        }
};

void ibmi_rt_editc(int64_t val_i64, unsigned scale, char edit_code,
                   char *out, size_t cap)
{
    const RtEditCodeDesc *desc = NULL;
    char uc = (char)toupper((unsigned char)edit_code);
    int neg = (val_i64 < 0);
    uint64_t mag = neg ? ((uint64_t)(-(val_i64 + 1)) + 1u) : (uint64_t)val_i64;
    char digs[32];
    size_t nd = 0u, i;
    char buf[96];
    size_t pos = 0u;

    if (out == NULL || cap == 0u) {
        return;
    }
    out[0] = '\0';
    for (i = 0; i < sizeof(rt_editc_table) / sizeof(rt_editc_table[0]); i++) {
        if (rt_editc_table[i].code == uc) {
            desc = &rt_editc_table[i];
            break;
        }
    }
    if (desc == NULL) {
        ibmi_rt_fmt_dec(val_i64, scale, out, cap);
        return;
    }
    if (val_i64 == 0 && desc->zero_blank) {
        out[0] = '\0';
        return;
    }
    if (scale > 18u) {
        scale = 18u;
    }
    do {
        digs[nd++] = (char)('0' + (mag % 10u));
        mag /= 10u;
    } while (mag > 0u && nd < sizeof(digs));
    while (nd <= scale && nd < sizeof(digs)) {
        digs[nd++] = '0';
    }
    /* Reverse digs into big-endian order */
    for (i = 0; i < nd / 2u; i++) {
        char t = digs[i];
        digs[i] = digs[nd - 1u - i];
        digs[nd - 1u - i] = t;
    }
    if (neg && desc->neg_sign == RT_EDIT_SIGN_LEAD_MINUS) {
        buf[pos++] = '-';
    }
    if (!desc->decimal_pt) {
        size_t start = 0u;
        if (desc->suppress_zero) {
            while (start + 1u < nd && digs[start] == '0') {
                start++;
            }
        }
        for (i = start; i < nd && pos + 4u < sizeof(buf); i++) {
            buf[pos++] = digs[i];
        }
    } else {
        size_t whole_len = nd - scale;
        size_t wstart = 0u;
        if (desc->suppress_zero) {
            while (wstart + 1u < whole_len && digs[wstart] == '0') {
                wstart++;
            }
        }
        for (i = wstart; i < whole_len && pos + 4u < sizeof(buf); i++) {
            size_t rem = whole_len - i;
            if (desc->commas && i > wstart && (rem % 3u) == 0u) {
                buf[pos++] = ',';
            }
            buf[pos++] = digs[i];
        }
        if (scale > 0u && pos + 4u < sizeof(buf)) {
            buf[pos++] = '.';
            for (i = whole_len; i < nd && pos + 4u < sizeof(buf); i++) {
                buf[pos++] = digs[i];
            }
        }
    }
    if (neg && desc->neg_sign == RT_EDIT_SIGN_TRAIL_MINUS) {
        buf[pos++] = '-';
    } else if (neg && desc->neg_sign == RT_EDIT_SIGN_CR) {
        buf[pos++] = 'C';
        buf[pos++] = 'R';
    }
    buf[pos] = '\0';
    snprintf(out, cap, "%s", buf);
}

/* Decode one character (ASCII, raw Latin-1, or 2-byte UTF-8 U+0080..U+00FF as
 * produced by pg_decode_cp037_utf8) into its exact CP037 EBCDIC code byte. */
static uint8_t rt_next_cp037_byte(const char *s, size_t len, size_t *pos)
{
    unsigned char b0 = (unsigned char)s[*pos];
    if ((b0 == 0xC2u || b0 == 0xC3u) && (*pos + 1u) < len) {
        unsigned char b1 = (unsigned char)s[*pos + 1u];
        if ((b1 & 0xC0u) == 0x80u) {
            uint8_t latin1 = (uint8_t)(((b0 & 0x03u) << 6) | (b1 & 0x3Fu));
            *pos += 2u;
            return ibmi_latin1_to_cp037[latin1];
        }
    }
    *pos += 1u;
    return ibmi_latin1_to_cp037[b0];
}

int ibmi_rt_str_cmp_cp037(const char *a, const char *b)
{
    size_t la, lb, ia = 0u, ib = 0u;
    if (a == NULL) {
        a = "";
    }
    if (b == NULL) {
        b = "";
    }
    la = strlen(a);
    lb = strlen(b);
    while (la > 0u && a[la - 1u] == ' ') {
        la--;
    }
    while (lb > 0u && b[lb - 1u] == ' ') {
        lb--;
    }
    while (ia < la && ib < lb) {
        uint8_t ea = rt_next_cp037_byte(a, la, &ia);
        uint8_t eb = rt_next_cp037_byte(b, lb, &ib);
        if (ea != eb) {
            return (ea < eb) ? -1 : 1;
        }
    }
    if (ia < la) {
        uint8_t ea = rt_next_cp037_byte(a, la, &ia);
        return (ea < 0x40u) ? -1 : (ea > 0x40u ? 1 : 1);
    }
    if (ib < lb) {
        uint8_t eb = rt_next_cp037_byte(b, lb, &ib);
        return (0x40u < eb) ? -1 : (0x40u > eb ? 1 : -1);
    }
    return 0;
}

static ibmi_u128_t rt_i128_abs_u128(ibmi_i128_t v)
{
    if (v < 0) {
        return (ibmi_u128_t)(-(v + (ibmi_i128_t)1)) + (ibmi_u128_t)1;
    }
    return (ibmi_u128_t)v;
}

static int rt_u128_to_i128_checked(ibmi_u128_t mag, int neg, ibmi_i128_t *out)
{
    const ibmi_u128_t i128_max_u = (~(ibmi_u128_t)0) >> 1;
    const ibmi_u128_t i128_min_mag = i128_max_u + (ibmi_u128_t)1;
    if (neg) {
        if (mag > i128_min_mag) {
            return -1;
        }
        if (mag == i128_min_mag) {
            *out = -(ibmi_i128_t)i128_max_u - (ibmi_i128_t)1;
        } else {
            *out = -(ibmi_i128_t)mag;
        }
        return 0;
    }
    if (mag > i128_max_u) {
        return -1;
    }
    *out = (ibmi_i128_t)mag;
    return 0;
}

void ibmi_rt_editc128(ibmi_i128_t val_i128, unsigned scale, char edit_code,
                      char *out, size_t cap)
{
    const RtEditCodeDesc *desc = NULL;
    char uc = (char)toupper((unsigned char)edit_code);
    int neg = (val_i128 < 0);
    ibmi_u128_t mag = rt_i128_abs_u128(val_i128);
    char digs[48];
    size_t nd = 0u, i;
    char buf[128];
    size_t pos = 0u;

    if (out == NULL || cap == 0u) {
        return;
    }
    out[0] = '\0';
    for (i = 0; i < sizeof(rt_editc_table) / sizeof(rt_editc_table[0]); i++) {
        if (rt_editc_table[i].code == uc) {
            desc = &rt_editc_table[i];
            break;
        }
    }
    if (desc == NULL) {
        ibmi_rt_fmt_dec128(val_i128, scale, out, cap);
        return;
    }
    if (val_i128 == 0 && desc->zero_blank) {
        out[0] = '\0';
        return;
    }
    if (scale > 38u) {
        scale = 38u;
    }
    do {
        digs[nd++] = (char)('0' + (unsigned)(mag % (ibmi_u128_t)10u));
        mag /= (ibmi_u128_t)10u;
    } while (mag > 0u && nd < sizeof(digs));
    while (nd <= scale && nd < sizeof(digs)) {
        digs[nd++] = '0';
    }
    for (i = 0; i < nd / 2u; i++) {
        char t = digs[i];
        digs[i] = digs[nd - 1u - i];
        digs[nd - 1u - i] = t;
    }
    if (neg && desc->neg_sign == RT_EDIT_SIGN_LEAD_MINUS) {
        buf[pos++] = '-';
    }
    if (!desc->decimal_pt) {
        size_t start = 0u;
        if (desc->suppress_zero) {
            while (start + 1u < nd && digs[start] == '0') {
                start++;
            }
        }
        for (i = start; i < nd && pos + 4u < sizeof(buf); i++) {
            buf[pos++] = digs[i];
        }
    } else {
        size_t whole_len = nd - scale;
        size_t wstart = 0u;
        if (desc->suppress_zero) {
            while (wstart + 1u < whole_len && digs[wstart] == '0') {
                wstart++;
            }
        }
        for (i = wstart; i < whole_len && pos + 4u < sizeof(buf); i++) {
            size_t rem = whole_len - i;
            if (desc->commas && i > wstart && (rem % 3u) == 0u) {
                buf[pos++] = ',';
            }
            buf[pos++] = digs[i];
        }
        if (scale > 0u && pos + 4u < sizeof(buf)) {
            buf[pos++] = '.';
            for (i = whole_len; i < nd && pos + 4u < sizeof(buf); i++) {
                buf[pos++] = digs[i];
            }
        }
    }
    if (neg && desc->neg_sign == RT_EDIT_SIGN_TRAIL_MINUS) {
        buf[pos++] = '-';
    } else if (neg && desc->neg_sign == RT_EDIT_SIGN_CR) {
        buf[pos++] = 'C';
        buf[pos++] = 'R';
    }
    buf[pos] = '\0';
    snprintf(out, cap, "%s", buf);
}

/* ---- Decimal Formatting, Parsing, and 128-bit Half-Adjust Arithmetic ---- */

void ibmi_rt_fmt_dec(int64_t val_i64, unsigned scale, char *out, size_t cap)
{
    int neg = (val_i64 < 0);
    uint64_t mag = neg ? ((uint64_t)(-(val_i64 + 1)) + 1u) : (uint64_t)val_i64;
    char rev[32];
    size_t nd = 0u;
    char buf[64];
    size_t pos = 0u;
    size_t i;

    if (out == NULL || cap == 0u) {
        return;
    }
    if (scale > 18u) {
        scale = 18u;
    }
    do {
        rev[nd++] = (char)('0' + (mag % 10u));
        mag /= 10u;
    } while (mag > 0u && nd < sizeof(rev));
    while (nd <= scale && nd < sizeof(rev)) {
        rev[nd++] = '0';
    }
    if (neg) {
        buf[pos++] = '-';
    }
    for (i = nd; i > 0u; i--) {
        if (scale > 0u && i == scale) {
            buf[pos++] = '.';
        }
        buf[pos++] = rev[i - 1u];
    }
    buf[pos] = '\0';
    snprintf(out, cap, "%s", buf);
}

int ibmi_rt_parse_dec(const char *src, unsigned target_scale,
                      int64_t *out_i64)
{
    const char *p = src;
    int neg = 0;
    int seen_digit = 0;
    int seen_dot = 0;
    uint64_t mag = 0u;
    unsigned frac_kept = 0u;

    if (out_i64 != NULL) {
        *out_i64 = 0;
    }
    if (src == NULL || out_i64 == NULL || target_scale > 18u) {
        return -1;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '-') {
        neg = 1;
        p++;
    } else if (*p == '+') {
        p++;
    }
    while (*p != '\0') {
        if (*p >= '0' && *p <= '9') {
            uint64_t d = (uint64_t)(*p - '0');
            seen_digit = 1;
            if (!seen_dot) {
                if (mag > (UINT64_MAX - d) / 10u) {
                    return -1;
                }
                mag = mag * 10u + d;
            } else if (frac_kept < target_scale) {
                if (mag > (UINT64_MAX - d) / 10u) {
                    return -1;
                }
                mag = mag * 10u + d;
                frac_kept++;
            }
            p++;
            continue;
        }
        if (*p == '.' && !seen_dot) {
            seen_dot = 1;
            p++;
            continue;
        }
        if (*p == '-' && !neg && seen_digit) {
            neg = 1;
            p++;
            break;
        }
        break;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (!seen_digit || *p != '\0') {
        return -1;
    }
    while (frac_kept < target_scale) {
        if (mag > UINT64_MAX / 10u) {
            return -1;
        }
        mag *= 10u;
        frac_kept++;
    }
    if (neg) {
        if (mag > (uint64_t)INT64_MAX + 1u) {
            return -1;
        }
        *out_i64 = (mag == (uint64_t)INT64_MAX + 1u) ? INT64_MIN : -(int64_t)mag;
    } else {
        if (mag > (uint64_t)INT64_MAX) {
            return -1;
        }
        *out_i64 = (int64_t)mag;
    }
    return 0;
}

static int rt_dec128_is_neg(IbmiDec128 v)
{
    uint8_t s = (uint8_t)(v.lo & 0xFu);
    return s == 0xBu || s == 0xDu;
}

static IbmiDecStatus rt_dec128_half_adjust_1(IbmiDec128 in, IbmiDec128 *out)
{
    IbmiDec128 five, adjusted;
    IbmiDecStatus st;
    ibmi_dec128_from_i64(rt_dec128_is_neg(in) ? -5 : 5, &five);
    st = ibmi_dec128_arith(IBMI_DEC_OP_ADD, in, five, &adjusted);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    return ibmi_dec128_shift_digits(adjusted, 1, out);
}

int ibmi_rt_dec_rescale(int64_t val_i64, unsigned from_scale,
                        unsigned to_scale, int half_adjust, int64_t *out_i64)
{
    IbmiDec128 d, res;
    IbmiDecStatus st;
    if (out_i64 == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    ibmi_dec128_from_i64(val_i64, &d);
    if (from_scale == to_scale) {
        *out_i64 = val_i64;
        return IBMI_DEC_OK;
    }
    if (from_scale < to_scale) {
        st = ibmi_dec128_shift_digits(d, -(int64_t)(to_scale - from_scale), &res);
    } else {
        int64_t drop = (int64_t)(from_scale - to_scale);
        if (half_adjust && drop >= 1) {
            IbmiDec128 pre;
            st = ibmi_dec128_shift_digits(d, drop - 1, &pre);
            if (st == IBMI_DEC_OK) {
                st = rt_dec128_half_adjust_1(pre, &res);
            }
        } else {
            st = ibmi_dec128_shift_digits(d, drop, &res);
        }
    }
    if (st != IBMI_DEC_OK) {
        return st;
    }
    return ibmi_dec128_to_i64(res, out_i64);
}

int ibmi_rt_dec_mul_div_round(int64_t a, unsigned a_scale,
                              int64_t b, unsigned b_scale,
                              int64_t divisor, unsigned div_scale,
                              unsigned out_scale, int half_adjust,
                              int64_t *out_i64)
{
    IbmiDec128 da, db, ddiv, prod, quot, res;
    IbmiDecStatus st;
    int64_t want_left;
    int guard;
    int64_t total_left;

    if (out_i64 == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    if (divisor == 0) {
        return IBMI_DEC_ERR_DIVZERO;
    }
    ibmi_dec128_from_i64(a, &da);
    ibmi_dec128_from_i64(b, &db);
    ibmi_dec128_from_i64(divisor, &ddiv);

    st = ibmi_dec128_arith(IBMI_DEC_OP_MUL, da, db, &prod);
    if (st != IBMI_DEC_OK) {
        return st;
    }
    want_left = (int64_t)out_scale + (int64_t)div_scale
              - (int64_t)a_scale - (int64_t)b_scale;
    guard = half_adjust ? 1 : 0;
    total_left = want_left + guard;

    if (total_left > 0) {
        IbmiDec128 scaled_prod;
        st = ibmi_dec128_shift_digits(prod, -total_left, &scaled_prod);
        if (st != IBMI_DEC_OK) {
            return st;
        }
        st = ibmi_dec128_arith(IBMI_DEC_OP_DIV, scaled_prod, ddiv, &quot);
        if (st != IBMI_DEC_OK) {
            return st;
        }
    } else if (total_left < 0) {
        IbmiDec128 raw_quot;
        st = ibmi_dec128_arith(IBMI_DEC_OP_DIV, prod, ddiv, &raw_quot);
        if (st != IBMI_DEC_OK) {
            return st;
        }
        st = ibmi_dec128_shift_digits(raw_quot, -total_left, &quot);
        if (st != IBMI_DEC_OK) {
            return st;
        }
    } else {
        st = ibmi_dec128_arith(IBMI_DEC_OP_DIV, prod, ddiv, &quot);
        if (st != IBMI_DEC_OK) {
            return st;
        }
    }

    if (guard) {
        st = rt_dec128_half_adjust_1(quot, &res);
        if (st != IBMI_DEC_OK) {
            return st;
        }
    } else {
        res = quot;
    }
    return ibmi_dec128_to_i64(res, out_i64);
}

/* ---- 128-Bit Exact Decimals (up to 38 digits, zero signed-overflow UB) ---- */

void ibmi_rt_fmt_dec128(ibmi_i128_t val, unsigned scale, char *out, size_t cap)
{
    int neg = (val < 0);
    ibmi_u128_t mag = rt_i128_abs_u128(val);
    char rev[48];
    size_t nd = 0u;
    char buf[64];
    size_t pos = 0u;
    size_t i;

    if (out == NULL || cap == 0u) {
        return;
    }
    if (scale > 38u) {
        scale = 38u;
    }
    do {
        rev[nd++] = (char)('0' + (unsigned)(mag % (ibmi_u128_t)10u));
        mag /= (ibmi_u128_t)10u;
    } while (mag > 0u && nd < sizeof(rev));
    while (nd <= scale && nd < sizeof(rev)) {
        rev[nd++] = '0';
    }
    if (neg) {
        buf[pos++] = '-';
    }
    for (i = nd; i > 0u && pos + 1u < sizeof(buf); i--) {
        if (scale > 0u && i == scale && pos + 1u < sizeof(buf)) {
            buf[pos++] = '.';
        }
        buf[pos++] = rev[i - 1u];
    }
    buf[pos] = '\0';
    snprintf(out, cap, "%s", buf);
}

int ibmi_rt_parse_dec128_round(const char *src, unsigned target_scale,
                               int half_adjust, ibmi_i128_t *out)
{
    const ibmi_u128_t u128_max = ~(ibmi_u128_t)0;
    const char *p = src;
    int neg = 0;
    int seen_sign = 0;
    int seen_digit = 0;
    int seen_dot = 0;
    int seen_round_digit = 0;
    int round_up = 0;
    ibmi_u128_t mag = 0u;
    unsigned frac_kept = 0u;

    if (out != NULL) {
        *out = 0;
    }
    if (src == NULL || out == NULL || target_scale > 38u) {
        return -1;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '-') {
        neg = 1;
        seen_sign = 1;
        p++;
    } else if (*p == '+') {
        seen_sign = 1;
        p++;
    }
    while (*p != '\0') {
        if (*p >= '0' && *p <= '9') {
            ibmi_u128_t d = (ibmi_u128_t)(unsigned)(*p - '0');
            seen_digit = 1;
            if (!seen_dot) {
                if (mag > (u128_max - d) / (ibmi_u128_t)10u) {
                    return -1;
                }
                mag = mag * (ibmi_u128_t)10u + d;
            } else if (frac_kept < target_scale) {
                if (mag > (u128_max - d) / (ibmi_u128_t)10u) {
                    return -1;
                }
                mag = mag * (ibmi_u128_t)10u + d;
                frac_kept++;
            } else if (!seen_round_digit) {
                seen_round_digit = 1;
                if (half_adjust && d >= (ibmi_u128_t)5u) {
                    round_up = 1;
                }
            }
            p++;
            continue;
        }
        if (*p == '.' && !seen_dot) {
            seen_dot = 1;
            p++;
            continue;
        }
        if (*p == '-' && !seen_sign && seen_digit) {
            neg = 1;
            seen_sign = 1;
            p++;
            break;
        }
        break;
    }
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (!seen_digit || *p != '\0') {
        return -1;
    }
    while (frac_kept < target_scale) {
        if (mag > u128_max / (ibmi_u128_t)10u) {
            return -1;
        }
        mag *= (ibmi_u128_t)10u;
        frac_kept++;
    }
    if (round_up) {
        if (mag == u128_max) {
            return -1;
        }
        mag += (ibmi_u128_t)1u;
    }
    return rt_u128_to_i128_checked(mag, neg, out);
}

int ibmi_rt_parse_dec128(const char *src, unsigned target_scale,
                         ibmi_i128_t *out)
{
    return ibmi_rt_parse_dec128_round(src, target_scale, 0, out);
}

static void rt_div_pow10_rem(ibmi_u128_t v, unsigned k,
                             ibmi_u128_t *q_out, int *rem_nz_out)
{
    int rem_nz = 0;
    while (k > 0u && v != (ibmi_u128_t)0u) {
        unsigned chunk = (k > 18u) ? 18u : k;
        uint64_t p10 = 1u;
        unsigned i;
        for (i = 0u; i < chunk; i++) {
            p10 *= 10u;
        }
        if ((v % (ibmi_u128_t)p10) != (ibmi_u128_t)0u) {
            rem_nz = 1;
        }
        v /= (ibmi_u128_t)p10;
        k -= chunk;
    }
    *q_out = v;
    *rem_nz_out = rem_nz;
}

int ibmi_rt_dec128_cmp(ibmi_i128_t a, unsigned a_scale,
                       ibmi_i128_t b, unsigned b_scale)
{
    int na, nb, cmp;
    ibmi_u128_t ua, ub;
    if (a == 0 && b == 0) {
        return 0;
    }
    na = (a < 0);
    nb = (b < 0);
    if (na != nb) {
        return na ? -1 : 1;
    }
    ua = rt_i128_abs_u128(a);
    ub = rt_i128_abs_u128(b);
    if (a_scale == b_scale) {
        cmp = (ua < ub) ? -1 : (ua > ub ? 1 : 0);
        return na ? -cmp : cmp;
    }
    if (a_scale < b_scale) {
        ibmi_u128_t bq = 0u;
        int b_rem_nz = 0;
        rt_div_pow10_rem(ub, b_scale - a_scale, &bq, &b_rem_nz);
        if (ua < bq) {
            cmp = -1;
        } else if (ua > bq) {
            cmp = 1;
        } else {
            cmp = b_rem_nz ? -1 : 0;
        }
    } else {
        ibmi_u128_t aq = 0u;
        int a_rem_nz = 0;
        rt_div_pow10_rem(ua, a_scale - b_scale, &aq, &a_rem_nz);
        if (aq < ub) {
            cmp = -1;
        } else if (aq > ub) {
            cmp = 1;
        } else {
            cmp = a_rem_nz ? 1 : 0;
        }
    }
    return na ? -cmp : cmp;
}

int ibmi_rt_dec128_rescale(ibmi_i128_t val, unsigned from_scale,
                           unsigned to_scale, int half_adjust,
                           ibmi_i128_t *out)
{
    const ibmi_u128_t u128_max = ~(ibmi_u128_t)0;
    int neg;
    ibmi_u128_t mag;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    if (from_scale == to_scale) {
        *out = val;
        return IBMI_DEC_OK;
    }
    neg = (val < 0);
    mag = rt_i128_abs_u128(val);
    if (from_scale < to_scale) {
        unsigned diff = to_scale - from_scale;
        while (diff > 0u) {
            if (mag > u128_max / (ibmi_u128_t)10u) {
                return IBMI_DEC_ERR_OVERFLOW;
            }
            mag *= (ibmi_u128_t)10u;
            diff--;
        }
    } else {
        unsigned drop = from_scale - to_scale;
        if (half_adjust && drop >= 1u) {
            unsigned d1 = drop - 1u;
            while (d1 > 0u && mag > 0u) {
                mag /= (ibmi_u128_t)10u;
                d1--;
            }
            if (mag > u128_max - (ibmi_u128_t)5u) {
                return IBMI_DEC_ERR_OVERFLOW;
            }
            mag = (mag + (ibmi_u128_t)5u) / (ibmi_u128_t)10u;
        } else {
            while (drop > 0u && mag > 0u) {
                mag /= (ibmi_u128_t)10u;
                drop--;
            }
        }
    }
    if (rt_u128_to_i128_checked(mag, neg, out) != 0) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

int ibmi_rt_dec128_add(ibmi_i128_t a, ibmi_i128_t b, ibmi_i128_t *out)
{
    const ibmi_u128_t u128_max = ~(ibmi_u128_t)0;
    int na, nb, neg;
    ibmi_u128_t ua, ub, mag;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    na = (a < 0);
    nb = (b < 0);
    ua = rt_i128_abs_u128(a);
    ub = rt_i128_abs_u128(b);
    if (na == nb) {
        if (ua > u128_max - ub) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        mag = ua + ub;
        neg = na;
    } else if (ua >= ub) {
        mag = ua - ub;
        neg = (mag == 0u) ? 0 : na;
    } else {
        mag = ub - ua;
        neg = nb;
    }
    if (rt_u128_to_i128_checked(mag, neg, out) != 0) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

int ibmi_rt_dec128_sub(ibmi_i128_t a, ibmi_i128_t b, ibmi_i128_t *out)
{
    const ibmi_u128_t u128_max = ~(ibmi_u128_t)0;
    int na, nb, neg;
    ibmi_u128_t ua, ub, mag;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    na = (a < 0);
    nb = (b >= 0); /* sign of (-b) when b != 0 */
    ua = rt_i128_abs_u128(a);
    ub = rt_i128_abs_u128(b);
    if (ub == 0u) {
        *out = a;
        return IBMI_DEC_OK;
    }
    if (na == nb) {
        if (ua > u128_max - ub) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        mag = ua + ub;
        neg = na;
    } else if (ua >= ub) {
        mag = ua - ub;
        neg = (mag == 0u) ? 0 : na;
    } else {
        mag = ub - ua;
        neg = nb;
    }
    if (rt_u128_to_i128_checked(mag, neg, out) != 0) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

int ibmi_rt_dec128_neg(ibmi_i128_t a, ibmi_i128_t *out)
{
    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    if (rt_u128_to_i128_checked(rt_i128_abs_u128(a), a > 0, out) != 0) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

int ibmi_rt_dec128_abs(ibmi_i128_t a, ibmi_i128_t *out)
{
    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    if (rt_u128_to_i128_checked(rt_i128_abs_u128(a), 0, out) != 0) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

int ibmi_rt_dec128_mul(ibmi_i128_t a, ibmi_i128_t b, ibmi_i128_t *out)
{
    const ibmi_u128_t u128_max = ~(ibmi_u128_t)0;
    int neg;
    ibmi_u128_t ua, ub, prod;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    if (a == 0 || b == 0) {
        *out = 0;
        return IBMI_DEC_OK;
    }
    neg = (a < 0) ^ (b < 0);
    ua = rt_i128_abs_u128(a);
    ub = rt_i128_abs_u128(b);
    if (ua > u128_max / ub) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    prod = ua * ub;
    if (rt_u128_to_i128_checked(prod, neg, out) != 0) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

typedef struct {
    ibmi_u128_t hi;
    ibmi_u128_t lo;
} RtU256;

static RtU256 rt_u128_mul_u256(ibmi_u128_t a, ibmi_u128_t b)
{
    uint64_t a0 = (uint64_t)a;
    uint64_t a1 = (uint64_t)(a >> 64);
    uint64_t b0 = (uint64_t)b;
    uint64_t b1 = (uint64_t)(b >> 64);
    ibmi_u128_t p00 = (ibmi_u128_t)a0 * (ibmi_u128_t)b0;
    ibmi_u128_t p01 = (ibmi_u128_t)a0 * (ibmi_u128_t)b1;
    ibmi_u128_t p10 = (ibmi_u128_t)a1 * (ibmi_u128_t)b0;
    ibmi_u128_t p11 = (ibmi_u128_t)a1 * (ibmi_u128_t)b1;
    ibmi_u128_t mid = (p00 >> 64) + (ibmi_u128_t)(uint64_t)p01
                    + (ibmi_u128_t)(uint64_t)p10;
    RtU256 res;
    res.lo = (p00 & (ibmi_u128_t)UINT64_MAX) | (mid << 64);
    res.hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    return res;
}

static int rt_u256_mul_u64(RtU256 *v, uint64_t m)
{
    uint64_t l[4];
    ibmi_u128_t c = 0u;
    int i;
    l[0] = (uint64_t)v->lo;
    l[1] = (uint64_t)(v->lo >> 64);
    l[2] = (uint64_t)v->hi;
    l[3] = (uint64_t)(v->hi >> 64);
    for (i = 0; i < 4; i++) {
        ibmi_u128_t prod = (ibmi_u128_t)l[i] * (ibmi_u128_t)m + c;
        l[i] = (uint64_t)prod;
        c = prod >> 64;
    }
    if (c != 0u) {
        return -1;
    }
    v->lo = (ibmi_u128_t)l[0] | ((ibmi_u128_t)l[1] << 64);
    v->hi = (ibmi_u128_t)l[2] | ((ibmi_u128_t)l[3] << 64);
    return 0;
}

static int rt_u256_add_u64(RtU256 *v, uint64_t a)
{
    ibmi_u128_t old_lo = v->lo;
    v->lo += (ibmi_u128_t)a;
    if (v->lo < old_lo) {
        if (v->hi == ~(ibmi_u128_t)0) {
            return -1;
        }
        v->hi += (ibmi_u128_t)1u;
    }
    return 0;
}

static void rt_u256_div_u128(RtU256 num, ibmi_u128_t den,
                             RtU256 *q_out, ibmi_u128_t *r_out)
{
    RtU256 q = { 0u, 0u };
    ibmi_u128_t r = 0u;
    int bit;

    if (num.hi == 0u) {
        q.hi = 0u;
        q.lo = num.lo / den;
        if (q_out != NULL) *q_out = q;
        if (r_out != NULL) *r_out = num.lo % den;
        return;
    }
    for (bit = 255; bit >= 0; bit--) {
        int r_carry = (int)(r >> 127);
        ibmi_u128_t nbit = (bit >= 128)
                           ? ((num.hi >> (bit - 128)) & (ibmi_u128_t)1u)
                           : ((num.lo >> bit) & (ibmi_u128_t)1u);
        r = (r << 1) | nbit;
        if (r_carry || r >= den) {
            r -= den;
            if (bit >= 128) {
                q.hi |= ((ibmi_u128_t)1u << (bit - 128));
            } else {
                q.lo |= ((ibmi_u128_t)1u << bit);
            }
        }
    }
    if (q_out != NULL) *q_out = q;
    if (r_out != NULL) *r_out = r;
}

static void rt_u256_div_u64(RtU256 *v, uint64_t d)
{
    RtU256 q;
    rt_u256_div_u128(*v, (ibmi_u128_t)d, &q, NULL);
    *v = q;
}

int ibmi_rt_dec128_mul_div_round(ibmi_i128_t a, unsigned a_scale,
                                 ibmi_i128_t b, unsigned b_scale,
                                 ibmi_i128_t divisor, unsigned div_scale,
                                 unsigned out_scale, int half_adjust,
                                 ibmi_i128_t *out)
{
    static const uint64_t pow10_u64[19] = {
        1ULL, 10ULL, 100ULL, 1000ULL, 10000ULL, 100000ULL, 1000000ULL,
        10000000ULL, 100000000ULL, 1000000000ULL, 10000000000ULL,
        100000000000ULL, 1000000000000ULL, 10000000000000ULL,
        100000000000000ULL, 1000000000000000ULL, 10000000000000000ULL,
        100000000000000000ULL, 1000000000000000000ULL
    };
    int neg;
    RtU256 prod, quot;
    ibmi_u128_t udiv;
    int64_t want_left;
    int guard;
    int64_t total_left;

    if (out == NULL) {
        return IBMI_DEC_ERR_INVALID;
    }
    if (divisor == 0) {
        return IBMI_DEC_ERR_DIVZERO;
    }
    if (a == 0 || b == 0) {
        *out = 0;
        return IBMI_DEC_OK;
    }
    neg = (a < 0) ^ (b < 0) ^ (divisor < 0);
    prod = rt_u128_mul_u256(rt_i128_abs_u128(a), rt_i128_abs_u128(b));
    udiv = rt_i128_abs_u128(divisor);

    want_left = (int64_t)out_scale + (int64_t)div_scale
              - (int64_t)a_scale - (int64_t)b_scale;
    guard = half_adjust ? 1 : 0;
    total_left = want_left + guard;

    if (total_left > 0) {
        int64_t rem_shift = total_left;
        while (rem_shift > 0) {
            int chunk = rem_shift > 18 ? 18 : (int)rem_shift;
            if (rt_u256_mul_u64(&prod, pow10_u64[chunk]) != 0) {
                return IBMI_DEC_ERR_OVERFLOW;
            }
            rem_shift -= chunk;
        }
        rt_u256_div_u128(prod, udiv, &quot, NULL);
    } else if (total_left < 0) {
        int64_t rem_shift = -total_left;
        rt_u256_div_u128(prod, udiv, &quot, NULL);
        while (rem_shift > 0 && (quot.hi != 0u || quot.lo != 0u)) {
            int chunk = rem_shift > 18 ? 18 : (int)rem_shift;
            rt_u256_div_u64(&quot, pow10_u64[chunk]);
            rem_shift -= chunk;
        }
    } else {
        rt_u256_div_u128(prod, udiv, &quot, NULL);
    }

    if (guard) {
        if (rt_u256_add_u64(&quot, 5ULL) != 0) {
            return IBMI_DEC_ERR_OVERFLOW;
        }
        rt_u256_div_u64(&quot, 10ULL);
    }
    if (quot.hi != 0u) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    if (rt_u128_to_i128_checked(quot.lo, neg, out) != 0) {
        return IBMI_DEC_ERR_OVERFLOW;
    }
    return IBMI_DEC_OK;
}

int ibmi_rt_packed_encode128(ibmi_i128_t val, unsigned digits,
                             uint8_t *out, size_t out_len)
{
    size_t plen;
    int neg;
    ibmi_u128_t mag;
    uint8_t d[40];
    unsigned i;
    size_t total_nibbles, pad;

    if (out == NULL || digits == 0u || digits > 38u) {
        return -1;
    }
    plen = (size_t)(digits / 2u) + 1u;
    if (out_len < plen) {
        return -1;
    }
    neg = (val < 0);
    mag = rt_i128_abs_u128(val);
    memset(d, 0, sizeof(d));
    for (i = 0u; i < digits; i++) {
        d[digits - 1u - i] = (uint8_t)(mag % (ibmi_u128_t)10u);
        mag /= (ibmi_u128_t)10u;
    }
    if (mag != 0u) {
        return -1; /* value exceeds declared digits */
    }
    memset(out, 0, plen);
    total_nibbles = plen * 2u - 1u;
    pad = total_nibbles - (size_t)digits;
    for (i = 0u; i < digits; i++) {
        size_t nib = pad + (size_t)i;
        if ((nib & 1u) == 0u) {
            out[nib >> 1] = (uint8_t)((d[i] & 0x0Fu) << 4);
        } else {
            out[nib >> 1] |= (uint8_t)(d[i] & 0x0Fu);
        }
    }
    out[plen - 1u] = (uint8_t)((out[plen - 1u] & 0xF0u)
                               | ((neg && val != 0) ? 0x0Du : 0x0Fu));
    return 0;
}

int ibmi_rt_packed_decode128(const uint8_t *in, size_t in_len,
                             unsigned digits, ibmi_i128_t *out)
{
    const ibmi_u128_t u128_max = ~(ibmi_u128_t)0;
    size_t plen, total_nibbles, nib;
    uint8_t sign_nib;
    int neg;
    ibmi_u128_t mag = 0u;

    if (out != NULL) {
        *out = 0;
    }
    if (in == NULL || out == NULL || digits == 0u || digits > 38u) {
        return -1;
    }
    plen = (size_t)(digits / 2u) + 1u;
    if (in_len < plen) {
        return -1;
    }
    sign_nib = (uint8_t)(in[plen - 1u] & 0x0Fu);
    if (sign_nib == 0x0Bu || sign_nib == 0x0Du) {
        neg = 1;
    } else if (sign_nib == 0x0Au || sign_nib == 0x0Cu
            || sign_nib == 0x0Eu || sign_nib == 0x0Fu) {
        neg = 0;
    } else {
        return -1;
    }
    total_nibbles = plen * 2u - 1u;
    for (nib = 0u; nib < total_nibbles; nib++) {
        uint8_t d = ((nib & 1u) == 0u)
                    ? (uint8_t)((in[nib >> 1] >> 4) & 0x0Fu)
                    : (uint8_t)(in[nib >> 1] & 0x0Fu);
        if (d > 9u) {
            return -1;
        }
        if (mag > (u128_max - (ibmi_u128_t)d) / (ibmi_u128_t)10u) {
            return -1;
        }
        mag = mag * (ibmi_u128_t)10u + (ibmi_u128_t)d;
    }
    return rt_u128_to_i128_checked(mag, neg, out);
}

int ibmi_rt_zoned_encode128(ibmi_i128_t val, unsigned digits, uint8_t *out)
{
    int neg;
    ibmi_u128_t mag;
    unsigned i;

    if (out == NULL || digits == 0u || digits > 38u) {
        return -1;
    }
    neg = (val < 0);
    mag = rt_i128_abs_u128(val);
    for (i = 0u; i < digits; i++) {
        uint8_t d = (uint8_t)(mag % (ibmi_u128_t)10u);
        mag /= (ibmi_u128_t)10u;
        out[digits - 1u - i] = (uint8_t)(0xF0u | d);
    }
    if (mag != 0u) {
        return -1;
    }
    if (neg && val != 0) {
        out[digits - 1u] = (uint8_t)((out[digits - 1u] & 0x0Fu) | 0xD0u);
    }
    return 0;
}

int ibmi_rt_zoned_decode128(const uint8_t *in, unsigned digits,
                            ibmi_i128_t *out)
{
    const ibmi_u128_t u128_max = ~(ibmi_u128_t)0;
    uint8_t sign_zone;
    int neg;
    ibmi_u128_t mag = 0u;
    unsigned i;

    if (out != NULL) {
        *out = 0;
    }
    if (in == NULL || out == NULL || digits == 0u || digits > 38u) {
        return -1;
    }
    sign_zone = (uint8_t)(in[digits - 1u] & 0xF0u);
    neg = (sign_zone == 0xD0u || sign_zone == 0xB0u);
    for (i = 0u; i < digits; i++) {
        uint8_t d = (uint8_t)(in[i] & 0x0Fu);
        if (d > 9u) {
            return -1;
        }
        if (mag > (u128_max - (ibmi_u128_t)d) / (ibmi_u128_t)10u) {
            return -1;
        }
        mag = mag * (ibmi_u128_t)10u + (ibmi_u128_t)d;
    }
    return rt_u128_to_i128_checked(mag, neg, out);
}

/* ---- DSPLY & Program Calls ---- */

int ibmi_rt_dsply(IbmiJob *job, const char *text)
{
    size_t len;
    if (job == NULL) {
        return -1;
    }
    if (text == NULL) {
        text = "";
    }
    len = strlen(text);
    if (len > 255u) {
        len = 255u;
    }
    return ibmi_msgq_send(&job->msgq, "CPF9898", "QCPFMSG", "QSYS",
                          "*INFO", "*EXT", 0,
                          (const uint8_t *)text, (uint32_t)len, NULL);
}

int ibmi_rt_qcmdexc(IbmiJob *job, const char *cmd, size_t cmd_len,
                    char *err, size_t err_size)
{
    char stack_buf[4096];
    char *buf = stack_buf;
    char *heap_buf = NULL;
    size_t len = 0u;
    size_t start = 0u;
    size_t end;
    const char *trimmed;
    int has_sep = 0;
    size_t i;
    IbmiBuildCtx bctx;
    IbmiBuildResult res;
    IbmiBuildClParsed parsed;
    char perr[256];
    int rc;

    if (err != NULL && err_size > 0u) {
        err[0] = '\0';
    }
    if (job == NULL || cmd == NULL) {
        rt_seterr(err, err_size, "ile_rt: QCMDEXC NULL job or command");
        return -1;
    }

    if (cmd_len == 0u) {
        len = strlen(cmd);
    } else {
        while (len < cmd_len && cmd[len] != '\0') {
            len++;
        }
    }

    if (len >= sizeof(stack_buf)) {
        heap_buf = (char *)malloc(len + 1u);
        if (heap_buf == NULL) {
            rt_seterr(err, err_size, "ile_rt: QCMDEXC out of memory");
            return -1;
        }
        buf = heap_buf;
    }
    if (len > 0u) {
        memcpy(buf, cmd, len);
    }
    buf[len] = '\0';

    while (start < len && isspace((unsigned char)buf[start])) {
        start++;
    }
    end = len;
    while (end > start && isspace((unsigned char)buf[end - 1u])) {
        end--;
    }
    buf[end] = '\0';
    trimmed = buf + start;
    if (trimmed[0] == '\0') {
        free(heap_buf);
        rt_seterr(err, err_size, "ile_rt: QCMDEXC empty command");
        return -1;
    }

    {
        int in_quote = 0;
        for (i = 0u; trimmed[i] != '\0'; i++) {
            if (trimmed[i] == '\'') {
                in_quote = !in_quote;
            } else if (!in_quote && (trimmed[i] == ';' || trimmed[i] == '\n')) {
                has_sep = 1;
                break;
            }
        }
    }

    ibmi_build_ctx_init(&bctx, job);
    memset(&res, 0, sizeof(res));
    memset(&parsed, 0, sizeof(parsed));
    perr[0] = '\0';

    ibmi_job_suspend_local_files(job);
    if (!has_sep && ibmi_build_parse_cl(trimmed, &parsed, perr, sizeof(perr)) == 0
            && ibmi_build_is_command(parsed.command)) {
        rc = ibmi_build_exec_cl(&bctx, trimmed, &res);
    } else {
        rc = ibmi_build_exec_cl_script(&bctx, trimmed, &res, NULL, NULL);
    }
    ibmi_job_resume_local_files(job);

    free(heap_buf);
    if (rc != 0) {
        if (res.summary[0] != '\0') {
            rt_seterr(err, err_size, "%s", res.summary);
        } else if (res.diag_count > 0u && res.diags[0].text[0] != '\0') {
            rt_seterr(err, err_size, "%s", res.diags[0].text);
        } else {
            rt_seterr(err, err_size, "ile_rt: QCMDEXC command failed");
        }
        return -1;
    }
    return 0;
}

int ibmi_rt_commit(IbmiJob *job, char *err, size_t err_size)
{
    return ibmi_job_commit(job, err, err_size);
}

int ibmi_rt_rolbk(IbmiJob *job, char *err, size_t err_size)
{
    return ibmi_job_rolbk(job, err, err_size);
}

int ibmi_rt_call_pgm(IbmiJob *job, const char *lib_hint, const char *pgm_name,
                     IbmiCallArg *args, size_t n_args,
                     char *err, size_t err_size)
{
    if (pgm_name != NULL && rt_eq_ci(pgm_name, "QCMDEXC")
            && (lib_hint == NULL || lib_hint[0] == '\0'
                || rt_eq_ci(lib_hint, "*LIBL") || rt_eq_ci(lib_hint, "QSYS"))) {
        const char *cmd_ptr;
        size_t cmd_len;

        if (n_args < 1u || args == NULL || args[0].ptr == NULL) {
            rt_seterr(err, err_size,
                      "ile_rt: QCMDEXC requires command string argument");
            return -1;
        }
        cmd_ptr = (const char *)args[0].ptr;
        cmd_len = args[0].size;
        if (n_args >= 2u && args[1].ptr != NULL) {
            int64_t parsed_len = -1;
            if (args[1].size == sizeof(int32_t)) {
                int32_t v32 = 0;
                memcpy(&v32, args[1].ptr, sizeof(v32));
                parsed_len = (int64_t)v32;
            } else if (args[1].size == sizeof(int64_t)) {
                const uint8_t *b = (const uint8_t *)args[1].ptr;
                uint8_t sign = (uint8_t)(b[7] & 0x0Fu);
                int64_t pv = 0;
                if ((sign == 0xCu || sign == 0xDu || sign == 0xFu)
                        && ibmi_dec_packed_decode_i64(b, 8u, 15u, &pv) == 0) {
                    parsed_len = pv / 100000;
                } else {
                    int64_t v64 = 0;
                    memcpy(&v64, args[1].ptr, sizeof(v64));
                    parsed_len = v64;
                }
            }
            if (parsed_len < 0) {
                rt_seterr(err, err_size,
                          "ile_rt: QCMDEXC negative command length");
                return -1;
            }
            if (parsed_len > 0) {
                if (args[0].size > 0u && (size_t)parsed_len > args[0].size) {
                    cmd_len = args[0].size;
                } else {
                    cmd_len = (size_t)parsed_len;
                }
            }
        }
        return ibmi_rt_qcmdexc(job, cmd_ptr, cmd_len, err, err_size);
    }
    return ibmi_job_call_native(job, lib_hint, pgm_name, args, n_args,
                                err, err_size);
}

/* =========================================================================
 * 5. Byte-Preserving DCL-DS Buffer Codecs & File-to-DS I/O (zero allocs)
 * ========================================================================= */

static uint8_t rt_ds_ascii_to_cp037(uint8_t c)
{
    if (c >= 0x20u && c <= 0x7Eu) {
        uint8_t eb = ibmi_latin1_to_cp037[c];
        return eb != 0u ? eb : 0x40u;
    }
    return 0x40u;
}

static char rt_ds_cp037_to_ascii(uint8_t b)
{
    uint32_t ch = ibmi_cp037[b];
    if (ch >= 0x20u && ch <= 0x7Eu) {
        return (char)ch;
    }
    return ' ';
}

static int rt_ds_packed_decode_wide(const uint8_t *in, size_t plen,
                                    int64_t *value_out)
{
    uint64_t mag = 0u;
    uint8_t sign;
    int neg;
    size_t i;

    if (in == NULL || plen == 0u || value_out == NULL) {
        return -1;
    }
    sign = (uint8_t)(in[plen - 1u] & 0xFu);
    if (sign < 0xAu) {
        return -1;
    }
    neg = (sign == 0xBu || sign == 0xDu);
    for (i = 0u; i < plen; i++) {
        uint8_t hi = (uint8_t)(in[i] >> 4);
        if (hi > 9u || mag > (UINT64_MAX - hi) / 10u) {
            return -1;
        }
        mag = mag * 10u + hi;
        if (i + 1u < plen) {
            uint8_t lo = (uint8_t)(in[i] & 0xFu);
            if (lo > 9u || mag > (UINT64_MAX - lo) / 10u) {
                return -1;
            }
            mag = mag * 10u + lo;
        }
    }
    if (neg) {
        if (mag > (uint64_t)INT64_MAX + 1u) {
            return -1;
        }
        *value_out = (mag == (uint64_t)INT64_MAX + 1u)
            ? INT64_MIN : -(int64_t)mag;
    } else {
        if (mag > (uint64_t)INT64_MAX) {
            return -1;
        }
        *value_out = (int64_t)mag;
    }
    return 0;
}

static int rt_ds_packed_encode_wide(int64_t value, size_t plen, uint8_t *out)
{
    uint64_t mag = value < 0
        ? (uint64_t)(-(value + 1)) + 1u : (uint64_t)value;
    int pos;

    if (out == NULL || plen == 0u) {
        return -1;
    }
    memset(out, 0, plen);
    pos = (int)plen * 2 - 2;
    while (mag != 0u) {
        uint8_t d = (uint8_t)(mag % 10u);
        if (pos < 0) {
            return -1;
        }
        mag /= 10u;
        if ((pos & 1) == 0) {
            out[pos / 2] |= (uint8_t)(d << 4);
        } else {
            out[pos / 2] |= d;
        }
        pos--;
    }
    out[plen - 1u] |= (value < 0) ? 0xDu : 0xFu;
    return 0;
}

void ibmi_rt_ds_clear(uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0u) {
        return;
    }
    memset(buf, 0x40, len);
}

void ibmi_rt_ds_get_char(const uint8_t *buf, size_t buf_len,
                         size_t off, size_t flen, char *out, size_t cap)
{
    size_t avail, n, i;

    if (out == NULL || cap == 0u) {
        return;
    }
    out[0] = '\0';
    if (buf == NULL || off >= buf_len || flen == 0u) {
        return;
    }
    avail = buf_len - off;
    if (flen > avail) {
        flen = avail;
    }
    n = flen;
    if (n >= cap) {
        n = cap - 1u;
    }
    for (i = 0u; i < n; i++) {
        out[i] = rt_ds_cp037_to_ascii(buf[off + i]);
    }
    while (n > 0u && out[n - 1u] == ' ') {
        n--;
    }
    out[n] = '\0';
}

void ibmi_rt_ds_set_char(uint8_t *buf, size_t buf_len,
                         size_t off, size_t flen, const char *src)
{
    size_t avail, i = 0u;

    if (buf == NULL || off >= buf_len || flen == 0u) {
        return;
    }
    avail = buf_len - off;
    if (flen > avail) {
        flen = avail;
    }
    if (src == NULL) {
        src = "";
    }
    while (i < flen && src[i] != '\0') {
        buf[off + i] = rt_ds_ascii_to_cp037((uint8_t)src[i]);
        i++;
    }
    if (i < flen) {
        memset(buf + off + i, 0x40, flen - i);
    }
}

void ibmi_rt_ds_get_varchar(const uint8_t *buf, size_t buf_len,
                            size_t off, size_t max_len, char *out, size_t cap)
{
    size_t avail, limit, len, i;
    uint16_t vlen;

    if (out == NULL || cap == 0u) {
        return;
    }
    out[0] = '\0';
    if (buf == NULL || off > buf_len || buf_len - off < 2u) {
        return;
    }
    vlen = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1u]);
    avail = buf_len - off - 2u;
    limit = max_len < avail ? max_len : avail;
    len = (size_t)vlen;
    if (len > limit) {
        len = limit;
    }
    if (len >= cap) {
        len = cap - 1u;
    }
    for (i = 0u; i < len; i++) {
        out[i] = rt_ds_cp037_to_ascii(buf[off + 2u + i]);
    }
    out[len] = '\0';
}

void ibmi_rt_ds_set_varchar(uint8_t *buf, size_t buf_len,
                            size_t off, size_t max_len, const char *src)
{
    size_t avail, limit, len, i;

    if (buf == NULL || off > buf_len || buf_len - off < 2u) {
        return;
    }
    avail = buf_len - off - 2u;
    limit = max_len < avail ? max_len : avail;
    if (limit > UINT16_MAX) {
        limit = UINT16_MAX;
    }
    if (src == NULL) {
        src = "";
    }
    len = strlen(src);
    if (len > limit) {
        len = limit;
    }
    buf[off] = (uint8_t)((len >> 8) & 0xFFu);
    buf[off + 1u] = (uint8_t)(len & 0xFFu);
    for (i = 0u; i < len; i++) {
        buf[off + 2u + i] = rt_ds_ascii_to_cp037((uint8_t)src[i]);
    }
    if (len < limit) {
        memset(buf + off + 2u + len, 0x40, limit - len);
    }
}

int64_t ibmi_rt_ds_get_packed(const uint8_t *buf, size_t buf_len,
                              size_t off, unsigned digits, unsigned scale,
                              unsigned target_scale)
{
    int plen;
    int64_t raw = 0;
    int64_t res = 0;
    int rc;

    if (buf == NULL || digits == 0u || digits > 31u) {
        return 0;
    }
    plen = ibmi_dec_packed_length(digits);
    if (plen <= 0 || off > buf_len || (size_t)plen > buf_len - off) {
        return 0;
    }
    if (digits <= 15u) {
        rc = ibmi_dec_packed_decode_i64(buf + off, (size_t)plen, digits, &raw);
    } else {
        rc = rt_ds_packed_decode_wide(buf + off, (size_t)plen, &raw);
    }
    if (rc != 0) {
        return 0;
    }
    if (ibmi_rt_dec_rescale(raw, scale, target_scale, 0, &res) != IBMI_DEC_OK) {
        return 0;
    }
    return res;
}

void ibmi_rt_ds_set_packed(uint8_t *buf, size_t buf_len,
                           size_t off, unsigned digits, unsigned scale,
                           int64_t val, unsigned src_scale)
{
    int plen;
    int64_t scaled = 0;

    if (buf == NULL || digits == 0u || digits > 31u) {
        return;
    }
    plen = ibmi_dec_packed_length(digits);
    if (plen <= 0 || off > buf_len || (size_t)plen > buf_len - off) {
        return;
    }
    if (ibmi_rt_dec_rescale(val, src_scale, scale, 0, &scaled) != IBMI_DEC_OK) {
        return;
    }
    if (digits <= 15u) {
        (void)ibmi_dec_packed_encode_i64(scaled, digits, buf + off, (size_t)plen);
    } else {
        (void)rt_ds_packed_encode_wide(scaled, (size_t)plen, buf + off);
    }
}

int64_t ibmi_rt_ds_get_zoned(const uint8_t *buf, size_t buf_len,
                             size_t off, unsigned digits, unsigned scale,
                             unsigned target_scale)
{
    int64_t raw = 0;
    int64_t res = 0;

    if (buf == NULL || digits == 0u || digits > 18u
            || off > buf_len || (size_t)digits > buf_len - off) {
        return 0;
    }
    if (ibmi_sql_decode_zoned(buf + off, digits, &raw) != 0) {
        return 0;
    }
    if (ibmi_rt_dec_rescale(raw, scale, target_scale, 0, &res) != IBMI_DEC_OK) {
        return 0;
    }
    return res;
}

void ibmi_rt_ds_set_zoned(uint8_t *buf, size_t buf_len,
                          size_t off, unsigned digits, unsigned scale,
                          int64_t val, unsigned src_scale)
{
    int64_t scaled = 0;

    if (buf == NULL || digits == 0u || digits > 31u
            || off > buf_len || (size_t)digits > buf_len - off) {
        return;
    }
    if (ibmi_rt_dec_rescale(val, src_scale, scale, 0, &scaled) != IBMI_DEC_OK) {
        return;
    }
    (void)ibmi_sql_encode_zoned(scaled, digits, buf + off);
}

ibmi_i128_t ibmi_rt_ds_get_packed128(const uint8_t *buf, size_t buf_len,
                                     size_t off, unsigned digits,
                                     unsigned scale, unsigned target_scale)
{
    size_t plen;
    ibmi_i128_t raw = 0, res = 0;

    if (buf == NULL || digits == 0u || digits > 38u) {
        return 0;
    }
    plen = (size_t)(digits / 2u) + 1u;
    if (off > buf_len || plen > buf_len - off) {
        return 0;
    }
    if (ibmi_rt_packed_decode128(buf + off, plen, digits, &raw) != 0) {
        return 0;
    }
    if (ibmi_rt_dec128_rescale(raw, scale, target_scale, 0, &res) != IBMI_DEC_OK) {
        return 0;
    }
    return res;
}

void ibmi_rt_ds_set_packed128(uint8_t *buf, size_t buf_len,
                              size_t off, unsigned digits, unsigned scale,
                              ibmi_i128_t val, unsigned src_scale)
{
    size_t plen;
    ibmi_i128_t scaled = 0;

    if (buf == NULL || digits == 0u || digits > 38u) {
        return;
    }
    plen = (size_t)(digits / 2u) + 1u;
    if (off > buf_len || plen > buf_len - off) {
        return;
    }
    if (ibmi_rt_dec128_rescale(val, src_scale, scale, 0, &scaled) != IBMI_DEC_OK) {
        return;
    }
    (void)ibmi_rt_packed_encode128(scaled, digits, buf + off, plen);
}

ibmi_i128_t ibmi_rt_ds_get_zoned128(const uint8_t *buf, size_t buf_len,
                                    size_t off, unsigned digits,
                                    unsigned scale, unsigned target_scale)
{
    ibmi_i128_t raw = 0, res = 0;

    if (buf == NULL || digits == 0u || digits > 38u
            || off > buf_len || (size_t)digits > buf_len - off) {
        return 0;
    }
    if (ibmi_rt_zoned_decode128(buf + off, digits, &raw) != 0) {
        return 0;
    }
    if (ibmi_rt_dec128_rescale(raw, scale, target_scale, 0, &res) != IBMI_DEC_OK) {
        return 0;
    }
    return res;
}

void ibmi_rt_ds_set_zoned128(uint8_t *buf, size_t buf_len,
                             size_t off, unsigned digits, unsigned scale,
                             ibmi_i128_t val, unsigned src_scale)
{
    ibmi_i128_t scaled = 0;

    if (buf == NULL || digits == 0u || digits > 38u
            || off > buf_len || (size_t)digits > buf_len - off) {
        return;
    }
    if (ibmi_rt_dec128_rescale(val, src_scale, scale, 0, &scaled) != IBMI_DEC_OK) {
        return;
    }
    (void)ibmi_rt_zoned_encode128(scaled, digits, buf + off);
}

int64_t ibmi_rt_ds_get_int(const uint8_t *buf, size_t buf_len,
                           size_t off, size_t byte_len, int is_unsigned)
{
    const uint8_t *p;

    if (buf == NULL || off > buf_len || byte_len > buf_len - off) {
        return 0;
    }
    p = buf + off;
    if (byte_len == 1u) {
        return is_unsigned ? (int64_t)p[0] : (int64_t)(int8_t)p[0];
    }
    if (byte_len == 2u) {
        uint16_t u = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
        return is_unsigned ? (int64_t)u : (int64_t)(int16_t)u;
    }
    if (byte_len == 4u) {
        uint32_t u = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
                   | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
        return is_unsigned ? (int64_t)u : (int64_t)(int32_t)u;
    }
    if (byte_len == 8u) {
        uint64_t u = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
                   | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
                   | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
                   | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
        return (int64_t)u;
    }
    return 0;
}

void ibmi_rt_ds_set_int(uint8_t *buf, size_t buf_len,
                        size_t off, size_t byte_len, int64_t val)
{
    uint8_t *p;
    uint64_t u = (uint64_t)val;

    if (buf == NULL || off > buf_len || byte_len > buf_len - off) {
        return;
    }
    p = buf + off;
    if (byte_len == 1u) {
        p[0] = (uint8_t)(u & 0xFFu);
    } else if (byte_len == 2u) {
        p[0] = (uint8_t)((u >> 8) & 0xFFu);
        p[1] = (uint8_t)(u & 0xFFu);
    } else if (byte_len == 4u) {
        p[0] = (uint8_t)((u >> 24) & 0xFFu);
        p[1] = (uint8_t)((u >> 16) & 0xFFu);
        p[2] = (uint8_t)((u >> 8) & 0xFFu);
        p[3] = (uint8_t)(u & 0xFFu);
    } else if (byte_len == 8u) {
        p[0] = (uint8_t)((u >> 56) & 0xFFu);
        p[1] = (uint8_t)((u >> 48) & 0xFFu);
        p[2] = (uint8_t)((u >> 40) & 0xFFu);
        p[3] = (uint8_t)((u >> 32) & 0xFFu);
        p[4] = (uint8_t)((u >> 24) & 0xFFu);
        p[5] = (uint8_t)((u >> 16) & 0xFFu);
        p[6] = (uint8_t)((u >> 8) & 0xFFu);
        p[7] = (uint8_t)(u & 0xFFu);
    }
}

void ibmi_rt_ds_copy_raw(uint8_t *dst, size_t dst_len,
                         const uint8_t *src, size_t src_len)
{
    size_t n;
    if (dst == NULL || dst_len == 0u) {
        return;
    }
    if (src == NULL || src_len == 0u) {
        memset(dst, 0x40, dst_len);
        return;
    }
    n = dst_len < src_len ? dst_len : src_len;
    memmove(dst, src, n);
    if (dst_len > n) {
        memset(dst + n, 0x40, dst_len - n);
    }
}

void ibmi_rt_ds_from_str(uint8_t *dst, size_t dst_len, const char *src)
{
    ibmi_rt_ds_set_char(dst, dst_len, 0u, dst_len, src);
}

void ibmi_rt_ds_to_str(const uint8_t *src, size_t src_len,
                       char *out, size_t cap)
{
    ibmi_rt_ds_get_char(src, src_len, 0u, src_len, out, cap);
}

void ibmi_rt_file_copy_rec_to_ds(const IbmiRpgFile *f,
                                 uint8_t *ds_raw, size_t ds_len)
{
    size_t n;
    if (ds_raw == NULL || ds_len == 0u) {
        return;
    }
    if (f == NULL || !f->is_open || f->rec_len == 0u) {
        memset(ds_raw, 0x40, ds_len);
        return;
    }
    n = (size_t)f->rec_len < ds_len ? (size_t)f->rec_len : ds_len;
    memcpy(ds_raw, f->rec, n);
    if (ds_len > n) {
        memset(ds_raw + n, 0x40, ds_len - n);
    }
}

void ibmi_rt_file_copy_ds_to_rec(IbmiRpgFile *f,
                                 const uint8_t *ds_raw, size_t ds_len)
{
    size_t rlen, n;
    if (f == NULL || !f->is_open || f->rec_len == 0u) {
        return;
    }
    rlen = (size_t)f->rec_len;
    if (ds_raw == NULL || ds_len == 0u) {
        memset(f->rec, 0x40, rlen);
        return;
    }
    n = ds_len < rlen ? ds_len : rlen;
    memcpy(f->rec, ds_raw, n);
    if (rlen > n) {
        memset(f->rec + n, 0x40, rlen - n);
    }
}

static int rt_lookup_str_cmp(const char *a, const char *b)
{
    size_t la = a ? strlen(a) : 0u;
    size_t lb = b ? strlen(b) : 0u;
    size_t i, m;
    while (la > 0u && a[la - 1u] == ' ') la--;
    while (lb > 0u && b[lb - 1u] == ' ') lb--;
    m = la < lb ? la : lb;
    for (i = 0u; i < m; i++) {
        uint8_t ca = ibmi_latin1_to_cp037[(unsigned char)a[i]];
        uint8_t cb = ibmi_latin1_to_cp037[(unsigned char)b[i]];
        if (ca != cb) return (int)ca - (int)cb;
        if ((unsigned char)a[i] != (unsigned char)b[i]) {
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        }
    }
    if (la != lb) return la < lb ? -1 : 1;
    return 0;
}

ibmi_i128_t ibmi_rt_lookup_str(const char *needle, const char *arr_base,
                               size_t stride, size_t max_elems, int cmp_mode,
                               ibmi_i128_t start_pos, ibmi_i128_t count)
{
    size_t sp = (start_pos > 1) ? (size_t)(start_pos - 1) : 0u;
    size_t lim;
    const char *nd = needle ? needle : "";
    size_t i, best = 0u;
    if (arr_base == NULL || stride == 0u || count <= 0) return 0;
    lim = (count > 0 && sp + (size_t)count < max_elems) ? sp + (size_t)count : max_elems;
    for (i = sp; i < lim; i++) {
        const char *el = arr_base + i * stride;
        int c = rt_lookup_str_cmp(el, nd);
        if (cmp_mode == 0) {
            if (c == 0) return (ibmi_i128_t)(i + 1u);
        } else if (cmp_mode == 1) {
            if (c < 0 && (best == 0u || rt_lookup_str_cmp(el, arr_base + (best - 1u) * stride) > 0)) best = i + 1u;
        } else if (cmp_mode == 2) {
            if (c == 0) return (ibmi_i128_t)(i + 1u);
            if (c < 0 && (best == 0u || rt_lookup_str_cmp(el, arr_base + (best - 1u) * stride) > 0)) best = i + 1u;
        } else if (cmp_mode == 3) {
            if (c > 0 && (best == 0u || rt_lookup_str_cmp(el, arr_base + (best - 1u) * stride) < 0)) best = i + 1u;
        } else if (cmp_mode == 4) {
            if (c == 0) return (ibmi_i128_t)(i + 1u);
            if (c > 0 && (best == 0u || rt_lookup_str_cmp(el, arr_base + (best - 1u) * stride) < 0)) best = i + 1u;
        }
    }
    return (ibmi_i128_t)best;
}

ibmi_i128_t ibmi_rt_lookup_ds_str(const char *needle, const uint8_t *raw,
                                  size_t raw_len, size_t base_off,
                                  size_t elem_len, size_t stride,
                                  size_t max_elems, int is_varchar, int cmp_mode,
                                  ibmi_i128_t start_pos, ibmi_i128_t count)
{
    size_t sp = (start_pos > 1) ? (size_t)(start_pos - 1) : 0u;
    size_t lim;
    const char *nd = needle ? needle : "";
    size_t cap = elem_len + 1u, i, best = 0u;
    char stack_cur[512], stack_best[512];
    char *cur, *bst;
    if (raw == NULL || elem_len == 0u || stride == 0u || count <= 0) return 0;
    lim = (count > 0 && sp + (size_t)count < max_elems) ? sp + (size_t)count : max_elems;
    cur = (cap <= sizeof(stack_cur)) ? stack_cur : (char *)malloc(cap);
    bst = (cap <= sizeof(stack_best)) ? stack_best : (char *)malloc(cap);
    if (cur == NULL || bst == NULL) {
        if (cur != stack_cur) free(cur);
        if (bst != stack_best) free(bst);
        return 0;
    }
    for (i = sp; i < lim; i++) {
        int c;
        if (is_varchar) {
            size_t vcap = elem_len >= 2u ? elem_len - 2u : 0u;
            ibmi_rt_ds_get_varchar(raw, raw_len, base_off + i * stride, vcap, cur, cap);
        } else {
            ibmi_rt_ds_get_char(raw, raw_len, base_off + i * stride, elem_len, cur, cap);
        }
        c = rt_lookup_str_cmp(cur, nd);
        if (cmp_mode == 0) {
            if (c == 0) { best = i + 1u; break; }
        } else if (cmp_mode == 1) {
            if (c < 0 && (best == 0u || rt_lookup_str_cmp(cur, bst) > 0)) { best = i + 1u; memcpy(bst, cur, cap); }
        } else if (cmp_mode == 2) {
            if (c == 0) { best = i + 1u; break; }
            if (c < 0 && (best == 0u || rt_lookup_str_cmp(cur, bst) > 0)) { best = i + 1u; memcpy(bst, cur, cap); }
        } else if (cmp_mode == 3) {
            if (c > 0 && (best == 0u || rt_lookup_str_cmp(cur, bst) < 0)) { best = i + 1u; memcpy(bst, cur, cap); }
        } else if (cmp_mode == 4) {
            if (c == 0) { best = i + 1u; break; }
            if (c > 0 && (best == 0u || rt_lookup_str_cmp(cur, bst) < 0)) { best = i + 1u; memcpy(bst, cur, cap); }
        }
    }
    if (cur != stack_cur) free(cur);
    if (bst != stack_best) free(bst);
    return (ibmi_i128_t)best;
}

ibmi_i128_t ibmi_rt_lookup_ds_num(ibmi_i128_t needle, const uint8_t *raw,
                                  size_t raw_len, size_t base_off,
                                  int nkind, unsigned digits, unsigned scale,
                                  size_t elem_len, size_t stride,
                                  size_t max_elems, int cmp_mode,
                                  ibmi_i128_t start_pos, ibmi_i128_t count)
{
    size_t sp = (start_pos > 1) ? (size_t)(start_pos - 1) : 0u;
    size_t lim;
    size_t i, best = 0u;
    ibmi_i128_t bval = 0;
    if (raw == NULL || stride == 0u || count <= 0) return 0;
    lim = (count > 0 && sp + (size_t)count < max_elems) ? sp + (size_t)count : max_elems;
    for (i = sp; i < lim; i++) {
        size_t off = base_off + i * stride;
        ibmi_i128_t v = (nkind == 1) ? ibmi_rt_ds_get_packed128(raw, raw_len, off, digits, scale, scale)
                      : (nkind == 2) ? ibmi_rt_ds_get_zoned128(raw, raw_len, off, digits, scale, scale)
                      : (ibmi_i128_t)ibmi_rt_ds_get_int(raw, raw_len, off, elem_len, nkind == 4);
        if (cmp_mode == 0) {
            if (v == needle) return (ibmi_i128_t)(i + 1u);
        } else if (cmp_mode == 1) {
            if (v < needle && (best == 0u || v > bval)) { best = i + 1u; bval = v; }
        } else if (cmp_mode == 2) {
            if (v == needle) return (ibmi_i128_t)(i + 1u);
            if (v < needle && (best == 0u || v > bval)) { best = i + 1u; bval = v; }
        } else if (cmp_mode == 3) {
            if (v > needle && (best == 0u || v < bval)) { best = i + 1u; bval = v; }
        } else if (cmp_mode == 4) {
            if (v == needle) return (ibmi_i128_t)(i + 1u);
            if (v > needle && (best == 0u || v < bval)) { best = i + 1u; bval = v; }
        }
    }
    return (ibmi_i128_t)best;
}

ibmi_i128_t ibmi_rt_lookup_num(ibmi_i128_t needle, const ibmi_i128_t *arr,
                               size_t max_elems, int cmp_mode,
                               ibmi_i128_t start_pos, ibmi_i128_t count)
{
    size_t sp = (start_pos > 1) ? (size_t)(start_pos - 1) : 0u;
    size_t lim;
    size_t i, best = 0u;
    if (arr == NULL || count <= 0) return 0;
    lim = (count > 0 && sp + (size_t)count < max_elems) ? sp + (size_t)count : max_elems;
    for (i = sp; i < lim; i++) {
        ibmi_i128_t v = arr[i];
        if (cmp_mode == 0) {
            if (v == needle) return (ibmi_i128_t)(i + 1u);
        } else if (cmp_mode == 1) {
            if (v < needle && (best == 0u || v > arr[best - 1u])) best = i + 1u;
        } else if (cmp_mode == 2) {
            if (v == needle) return (ibmi_i128_t)(i + 1u);
            if (v < needle && (best == 0u || v > arr[best - 1u])) best = i + 1u;
        } else if (cmp_mode == 3) {
            if (v > needle && (best == 0u || v < arr[best - 1u])) best = i + 1u;
        } else if (cmp_mode == 4) {
            if (v == needle) return (ibmi_i128_t)(i + 1u);
            if (v > needle && (best == 0u || v < arr[best - 1u])) best = i + 1u;
        }
    }
    return (ibmi_i128_t)best;
}
