/* Authentic IBM i CL Build / Compile Command Engine (CPU-agnostic, stateless).
 *
 * ZERO PowerPC-AS headers or symbols.
 * ZERO hidden process-global mutable state.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_build.h"
#include "ibmi_batch.h"
#include "ibmi_dec.h"
#include "ibmi_dsp.h"
#include "ibmi_ir.h"
#include "ibmi_lib.h"
#include "ibmi_msgq.h"
#include "ibmi_splf.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"
#include "ibmi_store_ops.h"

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
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define IBMI_BUILD_MAX_SRC_SIZE (4u * 1024u * 1024u)

/* =========================================================================
 * Section 1: String, Path, File, Growable Buffer & Diagnostic Utilities
 * ========================================================================= */

static void seterr(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || err_size == 0) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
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

static int starts_with_ci(const char *s, const char *prefix)
{
    if (s == NULL || prefix == NULL) {
        return 0;
    }
    while (*prefix != '\0') {
        if (*s == '\0'
                || toupper((unsigned char)*s) != toupper((unsigned char)*prefix)) {
            return 0;
        }
        s++;
        prefix++;
    }
    return 1;
}

static int ends_with_ci(const char *s, const char *suffix)
{
    size_t slen, tlen;
    if (s == NULL || suffix == NULL) {
        return 0;
    }
    slen = strlen(s);
    tlen = strlen(suffix);
    if (slen < tlen) {
        return 0;
    }
    return eq_ci(s + slen - tlen, suffix);
}

static int upper_copy(const char *src, char *dst, size_t cap)
{
    size_t i = 0;
    if (src == NULL || dst == NULL || cap == 0) {
        return -1;
    }
    while (src[i] != '\0') {
        if (i + 1u >= cap) {
            return -1;
        }
        dst[i] = (char)toupper((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
    return 0;
}

static void upper_copy_trunc(const char *src, char *dst, size_t cap)
{
    size_t i = 0;
    if (dst == NULL || cap == 0) {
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

static void trim_inplace(char *s)
{
    size_t len, start = 0;
    if (s == NULL) {
        return;
    }
    while (s[start] != '\0' && isspace((unsigned char)s[start])) {
        start++;
    }
    len = strlen(s + start);
    if (start > 0) {
        memmove(s, s + start, len + 1u);
    }
    while (len > 0 && isspace((unsigned char)s[len - 1u])) {
        s[--len] = '\0';
    }
}

static int copy_str(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (dst == NULL || cap == 0 || src == NULL) {
        return -1;
    }
    n = strlen(src);
    if (n + 1u > cap) {
        return -1;
    }
    memcpy(dst, src, n + 1u);
    return 0;
}

static int path_join2(char *dst, size_t cap, const char *a, const char *b)
{
    size_t la, lb;
    int need_slash;
    if (dst == NULL || cap == 0 || a == NULL || b == NULL) {
        return -1;
    }
    la = strlen(a);
    lb = strlen(b);
    need_slash = (la > 0 && a[la - 1u] != '/');
    if (la + (size_t)need_slash + lb + 1u > cap) {
        return -1;
    }
    memcpy(dst, a, la);
    if (need_slash) {
        dst[la++] = '/';
    }
    memcpy(dst + la, b, lb + 1u);
    return 0;
}

static int make_abs_path(const char *path, char *out, size_t cap)
{
    char cwd[PATH_MAX];
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    if (path[0] == '/') {
        return copy_str(out, cap, path);
    }
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        return copy_str(out, cap, path);
    }
    return path_join2(out, cap, cwd, path);
}

static int file_exists(const char *path)
{
    struct stat st;
    return path != NULL && path[0] != '\0' && stat(path, &st) == 0
        && S_ISREG(st.st_mode);
}

static int dir_exists(const char *path)
{
    struct stat st;
    return path != NULL && path[0] != '\0' && stat(path, &st) == 0
        && S_ISDIR(st.st_mode);
}

static int path_exists(const char *path)
{
    struct stat st;
    return path != NULL && path[0] != '\0' && stat(path, &st) == 0;
}

static int mkdir_p(const char *path, char *err, size_t err_size)
{
    char buf[PATH_MAX];
    size_t len, i;

    if (copy_str(buf, sizeof(buf), path) != 0) {
        seterr(err, err_size, "directory path too long");
        return -1;
    }
    len = strlen(buf);
    if (len == 0) {
        seterr(err, err_size, "empty directory path");
        return -1;
    }
    while (len > 1u && buf[len - 1u] == '/') {
        buf[--len] = '\0';
    }
    for (i = 1u; i < len; i++) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            if (mkdir(buf, 0755) != 0 && errno != EEXIST) {
                seterr(err, err_size, "mkdir(%s) failed: %s", buf, strerror(errno));
                return -1;
            }
            buf[i] = '/';
        }
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST) {
        seterr(err, err_size, "mkdir(%s) failed: %s", buf, strerror(errno));
        return -1;
    }
    if (!dir_exists(buf)) {
        seterr(err, err_size, "%s exists and is not a directory", buf);
        return -1;
    }
    return 0;
}

static int read_text_file(const char *path, char **out, size_t *len_out,
                          char *err, size_t err_size)
{
    FILE *f;
    long sz;
    size_t n;
    char *buf;

    *out = NULL;
    if (len_out != NULL) {
        *len_out = 0;
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        seterr(err, err_size, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) < 0
            || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        seterr(err, err_size, "cannot determine size of %s", path);
        return -1;
    }
    if ((size_t)sz > IBMI_BUILD_MAX_SRC_SIZE) {
        fclose(f);
        seterr(err, err_size, "source file %s exceeds 4 MiB limit", path);
        return -1;
    }
    buf = (char *)malloc((size_t)sz + 1u);
    if (buf == NULL) {
        fclose(f);
        seterr(err, err_size, "out of memory reading %s", path);
        return -1;
    }
    n = (sz > 0) ? fread(buf, 1u, (size_t)sz, f) : 0u;
    if (n != (size_t)sz || ferror(f)) {
        free(buf);
        fclose(f);
        seterr(err, err_size, "short read on %s", path);
        return -1;
    }
    if (fclose(f) != 0) {
        free(buf);
        seterr(err, err_size, "close failed on %s", path);
        return -1;
    }
    buf[n] = '\0';
    *out = buf;
    if (len_out != NULL) {
        *len_out = n;
    }
    return 0;
}

static int write_file_atomic(const char *path, const void *data, size_t len,
                             char *err, size_t err_size)
{
    char tmp_path[PATH_MAX];
    int fd;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%lx",
                     path, (long)getpid(), (unsigned long)(uintptr_t)&tmp_path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        seterr(err, err_size, "output path too long");
        return -1;
    }
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        seterr(err, err_size, "cannot create %s: %s", tmp_path, strerror(errno));
        return -1;
    }
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            (void)unlink(tmp_path);
            seterr(err, err_size, "write failed on %s: %s", path, strerror(errno));
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        seterr(err, err_size, "close failed on %s: %s", path, strerror(errno));
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        seterr(err, err_size, "rename to %s failed: %s", path, strerror(errno));
        return -1;
    }
    return 0;
}

static int copy_file_atomic(const char *src_path, const char *dst_path,
                            char *err, size_t err_size)
{
    char *data = NULL;
    size_t len = 0;
    int rc;
    if (read_text_file(src_path, &data, &len, err, err_size) != 0) {
        return -1;
    }
    rc = write_file_atomic(dst_path, data, len, err, err_size);
    free(data);
    return rc;
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} StrBuf;

static void sb_init(StrBuf *sb)
{
    memset(sb, 0, sizeof(*sb));
}

static void sb_free(StrBuf *sb)
{
    free(sb->data);
    memset(sb, 0, sizeof(*sb));
}

static int sb_reserve(StrBuf *sb, size_t extra)
{
    size_t need;
    if (sb->oom) {
        return -1;
    }
    need = sb->len + extra + 1u;
    if (need <= sb->cap) {
        return 0;
    }
    {
        size_t ncap = sb->cap == 0 ? 1024u : sb->cap;
        char *grown;
        while (ncap < need) {
            if (ncap > (SIZE_MAX / 2u)) {
                sb->oom = 1;
                return -1;
            }
            ncap *= 2u;
        }
        grown = (char *)realloc(sb->data, ncap);
        if (grown == NULL) {
            sb->oom = 1;
            return -1;
        }
        sb->data = grown;
        sb->cap = ncap;
    }
    return 0;
}

static void sb_append_n(StrBuf *sb, const char *s, size_t n)
{
    if (sb_reserve(sb, n) != 0) {
        return;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append(StrBuf *sb, const char *s)
{
    if (s != NULL) {
        sb_append_n(sb, s, strlen(s));
    }
}

static void sb_printf(StrBuf *sb, const char *fmt, ...)
{
    va_list ap, ap2;
    int n;
    if (sb->oom) {
        return;
    }
    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        sb->oom = 1;
        return;
    }
    if (sb_reserve(sb, (size_t)n) != 0) {
        va_end(ap2);
        return;
    }
    (void)vsnprintf(sb->data + sb->len, (size_t)n + 1u, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)n;
}

static void sb_append_c_string(StrBuf *sb, const char *s)
{
    sb_append_n(sb, "\"", 1u);
    if (s != NULL) {
        const unsigned char *p = (const unsigned char *)s;
        while (*p != '\0') {
            if (*p == '\\' || *p == '"') {
                char esc[2] = { '\\', (char)*p };
                sb_append_n(sb, esc, 2u);
            } else if (*p == '\n') {
                sb_append_n(sb, "\\n", 2u);
            } else if (*p == '\r') {
                sb_append_n(sb, "\\r", 2u);
            } else if (*p == '\t') {
                sb_append_n(sb, "\\t", 2u);
            } else if (*p < 0x20u || *p >= 0x7Fu) {
                sb_printf(sb, "\\x%02x", (unsigned)*p);
            } else {
                char ch = (char)*p;
                sb_append_n(sb, &ch, 1u);
            }
            p++;
        }
    }
    sb_append_n(sb, "\"", 1u);
}

static void res_add_diag(IbmiBuildResult *res, const char *msgid, int severity,
                         unsigned line, const char *file, const char *fmt, ...)
{
    IbmiBuildDiag *d;
    va_list ap;
    if (res == NULL || res->diag_count >= IBMI_BUILD_MAX_DIAGS) {
        return;
    }
    d = &res->diags[res->diag_count++];
    memset(d, 0, sizeof(*d));
    if (msgid != NULL) {
        snprintf(d->msgid, sizeof(d->msgid), "%s", msgid);
    }
    d->severity = severity;
    d->line = line;
    if (file != NULL) {
        snprintf(d->file, sizeof(d->file), "%s", file);
    }
    va_start(ap, fmt);
    (void)vsnprintf(d->text, sizeof(d->text), fmt, ap);
    va_end(ap);
}

static int res_fail(IbmiBuildResult *res, const char *msgid, int severity,
                    unsigned line, const char *file, const char *fmt, ...)
{
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (res != NULL) {
        res->rc = -1;
        res_add_diag(res, msgid, severity, line, file, "%s", msg);
        if (res->summary[0] == '\0') {
            snprintf(res->summary, sizeof(res->summary), "%s: %s",
                     msgid != NULL ? msgid : "CPF0001", msg);
        }
    }
    return -1;
}

static void log_result_to_msgq(IbmiBuildCtx *ctx, const IbmiBuildResult *res)
{
    size_t i;
    if (ctx == NULL || ctx->job == NULL || res == NULL) {
        return;
    }
    for (i = 0; i < res->diag_count; i++) {
        const IbmiBuildDiag *d = &res->diags[i];
        const char *mtype = (d->severity >= 30) ? "*ESCAPE"
                          : (d->severity >= 20) ? "*DIAG"
                          : "*INFO";
        char buf[256];
        int n;
        if (d->file[0] != '\0' && d->line > 0) {
            n = snprintf(buf, sizeof(buf), "%s:%u: %s",
                         d->file, d->line, d->text);
        } else {
            n = snprintf(buf, sizeof(buf), "%s", d->text);
        }
        if (n < 0) {
            continue;
        }
        if ((size_t)n >= sizeof(buf)) {
            n = (int)(sizeof(buf) - 1u);
        }
        (void)ibmi_msgq_send(&ctx->job->msgq,
                             d->msgid[0] ? d->msgid : "CPF9898",
                             "QCPFMSG", "QSYS", mtype, "*EXT", 0,
                             (const uint8_t *)buf, (uint32_t)n, NULL);
    }
    if (res->rc == 0 && res->summary[0] != '\0') {
        size_t slen = strlen(res->summary);
        if (slen > 255u) {
            slen = 255u;
        }
        (void)ibmi_msgq_send(&ctx->job->msgq, "CPC0001", "QCPFMSG", "QSYS",
                             "*COMP", "*EXT", 0,
                             (const uint8_t *)res->summary, (uint32_t)slen,
                             NULL);
    }
}

/* =========================================================================
 * Section 2: Authentic IBM i CL Command Spec Table (22 Commands)
 * ========================================================================= */

static const IbmiClCmdSpec ibmi_cl_cmd_specs[] = {
    {
        "CRTLIB", "Create Library (CRTLIB)",
        "CRTLIB LIB(name) [TYPE(*PROD|*TEST)] [TEXT('...')]",
        3, {
            { "LIB",  "Library",          "",      1 },
            { "TYPE", "Library type",     "*PROD", 0 },
            { "TEXT", "Text description", "",      0 }
        }
    },
    {
        "CRTSRCPF", "Create Source Physical File (CRTSRCPF)",
        "CRTSRCPF FILE(lib/file) [RCDLEN(112)] [TEXT('...')]",
        3, {
            { "FILE",   "File",             "*CURLIB/QDDSSRC", 1 },
            { "RCDLEN", "Record length",    "112",             0 },
            { "TEXT",   "Text description", "",                0 }
        }
    },
    {
        "ADDPFM", "Add Physical File Member (ADDPFM)",
        "ADDPFM FILE(lib/file) MBR(member) [SRCTYPE(PF)] [TEXT('...')]",
        4, {
            { "FILE",    "File",             "*CURLIB/QDDSSRC", 1 },
            { "MBR",     "Member",           "",                1 },
            { "SRCTYPE", "Source type",      "PF",              0 },
            { "TEXT",    "Text description", "",                0 }
        }
    },
    {
        "CPYFRMSTMF", "Copy From Stream File (CPYFRMSTMF)",
        "CPYFRMSTMF FROMSTMF('path') TOMBR('/QSYS.LIB/...') [MBROPT(*REPLACE)]",
        4, {
            { "FROMSTMF",  "From stream file",   "",         1 },
            { "TOMBR",     "To database member", "",         1 },
            { "MBROPT",    "Member option",      "*REPLACE", 0 },
            { "STMFCCSID", "Stream file CCSID",  "*STMF",    0 }
        }
    },
    {
        "CRTPF", "Create Physical File (CRTPF)",
        "CRTPF FILE(lib/file) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m) | RCDLEN(n)]",
        6, {
            { "FILE",    "File",             "*CURLIB/", 1 },
            { "SRCFILE", "Source file",      "*NONE",    0 },
            { "SRCMBR",  "Source member",    "*FILE",    0 },
            { "SRCSTMF", "Source stream",    "",         0 },
            { "RCDLEN",  "Record length",    "*NONE",    0 },
            { "TEXT",    "Text description", "",         0 }
        }
    },
    {
        "CRTLF", "Create Logical File (CRTLF)",
        "CRTLF FILE(lib/file) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)]",
        5, {
            { "FILE",    "File",             "*CURLIB/", 1 },
            { "SRCFILE", "Source file",      "*NONE",    0 },
            { "SRCMBR",  "Source member",    "*FILE",    0 },
            { "SRCSTMF", "Source stream",    "",         0 },
            { "TEXT",    "Text description", "",         0 }
        }
    },
    {
        "CRTDSPF", "Create Display File (CRTDSPF)",
        "CRTDSPF FILE(lib/file) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)]",
        6, {
            { "FILE",    "File",             "*CURLIB/", 1 },
            { "SRCFILE", "Source file",      "*NONE",    0 },
            { "SRCMBR",  "Source member",    "*FILE",    0 },
            { "SRCSTMF", "Source stream",    "",         0 },
            { "RSTDSP",  "Restore display",  "*YES",     0 },
            { "TEXT",    "Text description", "",         0 }
        }
    },
    {
        "CRTDTAARA", "Create Data Area (CRTDTAARA)",
        "CRTDTAARA DTAARA(lib/name) TYPE(*CHAR|*DEC|*LGL) LEN(n [d]) [VALUE(...)]",
        5, {
            { "DTAARA", "Data area",        "*CURLIB/", 1 },
            { "TYPE",   "Type",             "*CHAR",    1 },
            { "LEN",    "Length",           "32",       0 },
            { "VALUE",  "Initial value",    "",         0 },
            { "TEXT",   "Text description", "",         0 }
        }
    },
    {
        "RUNSQLSTM", "Run SQL Statements (RUNSQLSTM)",
        "RUNSQLSTM [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)] [COMMIT(*NONE)]",
        6, {
            { "SRCFILE",   "Source file",     "*NONE", 0 },
            { "SRCMBR",    "Source member",   "*NONE", 0 },
            { "SRCSTMF",   "Source stream",   "",      0 },
            { "COMMIT",    "Commitment ctl",  "*NONE", 0 },
            { "NAMING",    "Naming",          "*SQL",  0 },
            { "DFTRDBCOL", "Default schema",  "*NONE", 0 }
        }
    },
    {
        "RUNSQL", "Run SQL (RUNSQL)",
        "RUNSQL SQL('statement') [COMMIT(*NONE)] [NAMING(*SQL)]",
        3, {
            { "SQL",    "SQL statement",   "",      1 },
            { "COMMIT", "Commitment ctl",  "*NONE", 0 },
            { "NAMING", "Naming",          "*SQL",  0 }
        }
    },
    {
        "CRTBNDDIR", "Create Binding Directory (CRTBNDDIR)",
        "CRTBNDDIR BNDDIR(lib/name) [TEXT('...')]",
        2, {
            { "BNDDIR", "Binding directory", "*CURLIB/", 1 },
            { "TEXT",   "Text description",  "",         0 }
        }
    },
    {
        "ADDBNDDIRE", "Add Binding Directory Entry (ADDBNDDIRE)",
        "ADDBNDDIRE BNDDIR(lib/name) OBJ((lib/obj *SRVPGM|*MODULE [*IMMED]))",
        3, {
            { "BNDDIR",   "Binding directory", "*CURLIB/", 1 },
            { "OBJ",      "Object entries",    "",         1 },
            { "POSITION", "Position",          "*LAST",    0 }
        }
    },
    {
        "CRTBNDC", "Create Bound C Program (CRTBNDC)",
        "CRTBNDC PGM(lib/name) SRCSTMF('path') [BNDDIR(...)] [REPLACE(*YES)]",
        9, {
            { "PGM",     "Program",           "*CURLIB/", 1 },
            { "SRCSTMF", "Source stream",     "",         0 },
            { "SRCFILE", "Source file",       "*NONE",    0 },
            { "SRCMBR",  "Source member",     "*PGM",     0 },
            { "BNDDIR",  "Binding directory", "*NONE",    0 },
            { "ACTGRP",  "Activation group",  "*NEW",     0 },
            { "DBGVIEW", "Debugging views",   "*SOURCE",  0 },
            { "DEFINE",  "Define macros",     "*NONE",    0 },
            { "REPLACE", "Replace program",   "*YES",     0 }
        }
    },
    {
        "CRTCMOD", "Create C Module (CRTCMOD)",
        "CRTCMOD MODULE(lib/name) SRCSTMF('path') [DBGVIEW(*SOURCE)]",
        7, {
            { "MODULE",  "Module",          "*CURLIB/", 1 },
            { "SRCSTMF", "Source stream",   "",         0 },
            { "SRCFILE", "Source file",     "*NONE",    0 },
            { "SRCMBR",  "Source member",   "*MODULE",  0 },
            { "DBGVIEW", "Debugging views", "*SOURCE",  0 },
            { "DEFINE",  "Define macros",   "*NONE",    0 },
            { "REPLACE", "Replace module",  "*YES",     0 }
        }
    },
    {
        "CRTPGM", "Create Program (CRTPGM)",
        "CRTPGM PGM(lib/name) MODULE(m1 ...) [BNDSRVPGM(...)] [BNDDIR(...)]",
        7, {
            { "PGM",       "Program",           "*CURLIB/", 1 },
            { "MODULE",    "Modules",           "*PGM",     0 },
            { "ENTMOD",    "Program entry mod", "*FIRST",   0 },
            { "BNDSRVPGM", "Bound srvpgms",     "*NONE",    0 },
            { "BNDDIR",    "Binding directory", "*NONE",    0 },
            { "ACTGRP",    "Activation group",  "*NEW",     0 },
            { "REPLACE",   "Replace program",   "*YES",     0 }
        }
    },
    {
        "CRTSRVPGM", "Create Service Program (CRTSRVPGM)",
        "CRTSRVPGM SRVPGM(lib/name) MODULE(m1 ...) [EXPORT(*ALL|*SRCFILE) SRCSTMF('*.bnd')]",
        10, {
            { "SRVPGM",    "Service program",   "*CURLIB/", 1 },
            { "MODULE",    "Modules",           "*SRVPGM",  0 },
            { "EXPORT",    "Export",            "*ALL",     0 },
            { "SRCSTMF",   "Binder source",     "",         0 },
            { "SRCFILE",   "Binder src file",   "*NONE",    0 },
            { "SRCMBR",    "Binder member",     "*SRVPGM",  0 },
            { "BNDSRVPGM", "Bound srvpgms",     "*NONE",    0 },
            { "BNDDIR",    "Binding directory", "*NONE",    0 },
            { "ACTGRP",    "Activation group",  "*CALLER",  0 },
            { "REPLACE",   "Replace srvpgm",    "*YES",     0 }
        }
    },
    {
        "CRTBNDCL", "Create Bound CL Program (CRTBNDCL)",
        "CRTBNDCL PGM(lib/name) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)]",
        8, {
            { "PGM",       "Program",          "*CURLIB/", 1 },
            { "SRCSTMF",   "Source stream",    "",         0 },
            { "SRCFILE",   "Source file",      "*NONE",    0 },
            { "SRCMBR",    "Source member",    "*PGM",     0 },
            { "DFTACTGRP", "Default actgrp",   "*NO",      0 },
            { "ACTGRP",    "Activation group", "*NEW",     0 },
            { "DBGVIEW",   "Debugging views",  "*SOURCE",  0 },
            { "REPLACE",   "Replace program",  "*YES",     0 }
        }
    },
    {
        "CRTCLMOD", "Create CL Module (CRTCLMOD)",
        "CRTCLMOD MODULE(lib/name) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)]",
        6, {
            { "MODULE",  "Module",          "*CURLIB/", 1 },
            { "SRCSTMF", "Source stream",   "",         0 },
            { "SRCFILE", "Source file",     "*NONE",    0 },
            { "SRCMBR",  "Source member",   "*MODULE",  0 },
            { "DBGVIEW", "Debugging views", "*SOURCE",  0 },
            { "REPLACE", "Replace module",  "*YES",     0 }
        }
    },
    {
        "CRTBNDRPG", "Create Bound RPG Program (CRTBNDRPG)",
        "CRTBNDRPG PGM(lib/name) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)]",
        12, {
            { "PGM",       "Program",           "*CURLIB/", 1 },
            { "SRCSTMF",   "Source stream",     "",         0 },
            { "SRCFILE",   "Source file",       "*NONE",    0 },
            { "SRCMBR",    "Source member",     "*PGM",     0 },
            { "DFTACTGRP", "Default actgrp",    "*NO",      0 },
            { "ACTGRP",    "Activation group",  "*NEW",     0 },
            { "BNDDIR",    "Binding directory", "*NONE",    0 },
            { "DBGVIEW",   "Debugging views",   "*SOURCE",  0 },
            { "OPTION",    "Compiler options",  "*NONE",    0 },
            { "TGTRLS",    "Target release",    "*CURRENT", 0 },
            { "TGTCCSID",  "Target CCSID",      "*JOB",     0 },
            { "REPLACE",   "Replace program",   "*YES",     0 }
        }
    },
    {
        "CRTRPGMOD", "Create RPG Module (CRTRPGMOD)",
        "CRTRPGMOD MODULE(lib/name) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)]",
        10, {
            { "MODULE",   "Module",           "*CURLIB/", 1 },
            { "SRCSTMF",  "Source stream",    "",         0 },
            { "SRCFILE",  "Source file",      "*NONE",    0 },
            { "SRCMBR",   "Source member",    "*MODULE",  0 },
            { "DBGVIEW",  "Debugging views",  "*SOURCE",  0 },
            { "OPTION",   "Compiler options", "*NONE",    0 },
            { "TGTRLS",   "Target release",   "*CURRENT", 0 },
            { "TGTCCSID", "Target CCSID",     "*JOB",     0 },
            { "BNDDIR",   "Binding dir",      "*NONE",    0 },
            { "REPLACE",  "Replace module",   "*YES",     0 }
        }
    },
    {
        "CRTSQLRPGI", "Create SQL ILE RPG Object (CRTSQLRPGI)",
        "CRTSQLRPGI OBJ(lib/name) [SRCSTMF('...') | SRCFILE(l/f) SRCMBR(m)] [OBJTYPE(*PGM|*MODULE)]",
        12, {
            { "OBJ",        "Object",            "*CURLIB/", 1 },
            { "SRCSTMF",    "Source stream",     "",         0 },
            { "SRCFILE",    "Source file",       "*NONE",    0 },
            { "SRCMBR",     "Source member",     "*OBJ",     0 },
            { "OBJTYPE",    "Object type",       "*PGM",     0 },
            { "COMMIT",     "Commitment ctl",    "*NONE",    0 },
            { "DBGVIEW",    "Debugging views",   "*SOURCE",  0 },
            { "OPTION",     "Compiler options",  "*NONE",    0 },
            { "TGTRLS",     "Target release",    "*CURRENT", 0 },
            { "TGTCCSID",   "Target CCSID",      "*JOB",     0 },
            { "COMPILEOPT", "Compile options",   "",         0 },
            { "REPLACE",    "Replace object",    "*YES",     0 }
        }
    },
    {
        "RCLACTGRP", "Reclaim Activation Group (RCLACTGRP)",
        "RCLACTGRP [ACTGRP(*ELIGIBLE|name)]",
        1, {
            { "ACTGRP", "Activation group", "*ELIGIBLE", 0 }
        }
    },
    {
        "OVRDBF", "Override with Database File (OVRDBF)",
        "OVRDBF FILE(f) TOFILE(l/t) [MBR(m)] [OVRSCOPE(*ACTGRPDFN|*JOB)]",
        4, {
            { "FILE",     "File being overridden",      "",           1 },
            { "TOFILE",   "Overriding database file",   "*FILE",      0 },
            { "MBR",      "Member",                     "*FIRST",     0 },
            { "OVRSCOPE", "Override scope",             "*ACTGRPDFN", 0 }
        }
    },
    {
        "DLTOVR", "Delete Override (DLTOVR)",
        "DLTOVR FILE(*ALL|f) [LVL(*|*JOB)]",
        2, {
            { "FILE", "Overridden file", "*ALL", 1 },
            { "LVL",  "Call level",      "*",    0 }
        }
    },
    {
        "STRCMTCTL", "Start Commitment Control (STRCMTCTL)",
        "STRCMTCTL LCKLVL(*CHG|*CS|*ALL|*RR) [CMTSCOPE(*ACTGRP|*JOB)]",
        2, {
            { "LCKLVL",   "Lock level",       "*CHG",    1 },
            { "CMTSCOPE", "Commitment scope", "*ACTGRP", 0 }
        }
    },
    {
        "ENDCMTCTL", "End Commitment Control (ENDCMTCTL)",
        "ENDCMTCTL",
        0, {
            { NULL, NULL, NULL, 0 }
        }
    },
    {
        "COMMIT", "Commit (COMMIT)",
        "COMMIT [CMTID('...')]",
        1, {
            { "CMTID", "Commit identification", "*NONE", 0 }
        }
    },
    {
        "ROLBK", "Rollback (ROLBK)",
        "ROLBK",
        0, {
            { NULL, NULL, NULL, 0 }
        }
    },
    {
        "CRTPRTF", "Create Printer File (CRTPRTF)",
        "CRTPRTF FILE(l/f) [SRCFILE(l/s) SRCMBR(m) | SRCSTMF('...')] [PAGESIZE(66 132)]",
        7, {
            { "FILE",     "File",                "*CURLIB/", 1 },
            { "SRCFILE",  "Source file",         "*NONE",    0 },
            { "SRCMBR",   "Source member",       "*FILE",    0 },
            { "SRCSTMF",  "Source stream file",  "",         0 },
            { "PAGESIZE", "Page size",           "66 132",   0 },
            { "OVRFLW",   "Overflow line",       "60",       0 },
            { "TEXT",     "Text description",    "",         0 }
        }
    },
    {
        "WRKSPLF", "Work with Spooled Files (WRKSPLF)",
        "WRKSPLF [SELECT(*CURRENT|*ALL|user)]",
        1, {
            { "SELECT", "Select files for", "*CURRENT", 0 }
        }
    },
    {
        "CPYSPLF", "Copy Spooled File (CPYSPLF)",
        "CPYSPLF FILE(f) [TOSTMF('path') | TOFILE(l/t)] [SPLNBR(*LAST|n)]",
        5, {
            { "FILE",   "Spooled file",        "",         1 },
            { "TOFILE", "To data base file",   "*NONE",    0 },
            { "TOSTMF", "To stream file",      "",         0 },
            { "SPLNBR", "Spooled file number", "*LAST",    0 },
            { "MBROPT", "Replace or add",      "*REPLACE", 0 }
        }
    },
    {
        "DLTSPLF", "Delete Spooled File (DLTSPLF)",
        "DLTSPLF FILE(f) [SPLNBR(*LAST|*ONLY|n)]",
        2, {
            { "FILE",   "Spooled file",        "",      1 },
            { "SPLNBR", "Spooled file number", "*ONLY", 0 }
        }
    },
    {
        "CVTSPLPDF", "Convert Spooled File to PDF (CVTSPLPDF)",
        "CVTSPLPDF FROMFILE(f) TOSTMF('path.pdf') [SPLNBR(*LAST|n)]",
        3, {
            { "FROMFILE", "From spooled file",   "",      1 },
            { "TOSTMF",   "To PDF stream file",  "",      1 },
            { "SPLNBR",   "Spooled file number", "*LAST", 0 }
        }
    },
    {
        "SBMJOB", "Submit Job (SBMJOB)",
        "SBMJOB CMD(...) [JOB(name)] [JOBQ(q)] [CURLIB(l)]",
        5, {
            { "CMD",    "Command to run",  "",         1 },
            { "JOB",    "Job name",        "*JOBD",    0 },
            { "JOBQ",   "Job queue",       "QBATCH",   0 },
            { "CURLIB", "Current library", "*CURRENT", 0 },
            { "USER",   "User",            "*CURRENT", 0 }
        }
    },
    {
        "WRKSBMJOB", "Work with Submitted Jobs (WRKSBMJOB)",
        "WRKSBMJOB [USER(*CURRENT|*ALL|u)]",
        1, {
            { "USER", "User", "*CURRENT", 0 }
        }
    },
    {
        "WRKACTJOB", "Work with Active Jobs (WRKACTJOB)",
        "WRKACTJOB [SBS(*ALL|q)]",
        1, {
            { "SBS", "Subsystem", "*ALL", 0 }
        }
    },
    {
        "ENDJOB", "End Job (ENDJOB)",
        "ENDJOB JOB(id) [OPTION(*CNTRLD|*IMMED)]",
        2, {
            { "JOB",    "Job name",   "",        1 },
            { "OPTION", "How to end", "*CNTRLD", 0 }
        }
    }
};

void ibmi_build_ctx_init(IbmiBuildCtx *ctx, IbmiJob *job)
{
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->job = job;
}

const IbmiClCmdSpec *ibmi_build_all_specs(size_t *out_count)
{
    if (out_count != NULL) {
        *out_count = sizeof(ibmi_cl_cmd_specs) / sizeof(ibmi_cl_cmd_specs[0]);
    }
    return ibmi_cl_cmd_specs;
}

const IbmiClCmdSpec *ibmi_build_find_spec(const char *cmd_name)
{
    const char *slash;
    const char *bare;
    size_t i;

    if (cmd_name == NULL || cmd_name[0] == '\0') {
        return NULL;
    }
    slash = strchr(cmd_name, '/');
    bare = (slash != NULL) ? (slash + 1) : cmd_name;
    for (i = 0; i < sizeof(ibmi_cl_cmd_specs) / sizeof(ibmi_cl_cmd_specs[0]); i++) {
        if (eq_ci(ibmi_cl_cmd_specs[i].name, bare)) {
            return &ibmi_cl_cmd_specs[i];
        }
    }
    return NULL;
}

int ibmi_build_is_command(const char *cmd_name)
{
    return ibmi_build_find_spec(cmd_name) != NULL ? 1 : 0;
}

/* =========================================================================
 * Section 3: Authentic IBM i CL Command Parser
 * ========================================================================= */

static int cl_skip_ws_and_comments(const char **p, char *err, size_t err_size)
{
    const char *s = *p;
    for (;;) {
        while (*s != '\0' && isspace((unsigned char)*s)) {
            s++;
        }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (s[0] != '\0' && !(s[0] == '*' && s[1] == '/')) {
                s++;
            }
            if (s[0] == '\0') {
                seterr(err, err_size, "unterminated /* comment in CL command");
                return -1;
            }
            s += 2;
            continue;
        }
        break;
    }
    *p = s;
    return 0;
}

static int cl_read_quoted(const char **p, char *out, size_t cap,
                          char *err, size_t err_size)
{
    const char *s = *p;
    size_t len = 0;
    if (*s != '\'') {
        seterr(err, err_size, "expected single-quoted string");
        return -1;
    }
    s++;
    while (*s != '\0') {
        if (*s == '\'') {
            if (s[1] == '\'') {
                if (len + 1u >= cap) {
                    seterr(err, err_size, "quoted string too long");
                    return -1;
                }
                out[len++] = '\'';
                s += 2;
                continue;
            }
            s++;
            out[len] = '\0';
            *p = s;
            return 0;
        }
        if (len + 1u >= cap) {
            seterr(err, err_size, "quoted string too long");
            return -1;
        }
        out[len++] = *s++;
    }
    seterr(err, err_size, "unterminated single-quoted string");
    return -1;
}

int ibmi_build_split_qual(const char *spec,
                          char *lib_out, size_t lib_cap,
                          char *obj_out, size_t obj_cap)
{
    char buf[128];
    const char *slash;

    if (lib_out != NULL && lib_cap > 0) {
        lib_out[0] = '\0';
    }
    if (obj_out != NULL && obj_cap > 0) {
        obj_out[0] = '\0';
    }
    if (spec == NULL || spec[0] == '\0') {
        return -1;
    }
    if (copy_str(buf, sizeof(buf), spec) != 0) {
        return -1;
    }
    trim_inplace(buf);
    if (buf[0] == '\0' || strstr(buf, "..") != NULL) {
        return -1;
    }
    slash = strchr(buf, '/');
    if (slash != NULL) {
        size_t lib_len = (size_t)(slash - buf);
        const char *obj = slash + 1;
        char lib_tmp[64];
        if (strchr(obj, '/') != NULL || lib_len == 0 || obj[0] == '\0'
                || lib_len >= sizeof(lib_tmp)) {
            return -1;
        }
        memcpy(lib_tmp, buf, lib_len);
        lib_tmp[lib_len] = '\0';
        if (lib_out != NULL && upper_copy(lib_tmp, lib_out, lib_cap) != 0) {
            return -1;
        }
        if (obj_out != NULL && upper_copy(obj, obj_out, obj_cap) != 0) {
            return -1;
        }
        return 0;
    }
    if (obj_out != NULL && upper_copy(buf, obj_out, obj_cap) != 0) {
        return -1;
    }
    return 0;
}

int ibmi_build_split_list(const char *list_text,
                          char items[][256], size_t max_items,
                          size_t *count_out)
{
    const char *p;
    size_t count = 0;

    if (count_out != NULL) {
        *count_out = 0;
    }
    if (list_text == NULL) {
        return -1;
    }
    p = list_text;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (count >= max_items) {
            return -1;
        }
        if (*p == '\'') {
            char qerr[64];
            if (cl_read_quoted(&p, items[count], 256u, qerr, sizeof(qerr)) != 0) {
                return -1;
            }
            count++;
        } else if (*p == '(') {
            int depth = 0;
            int in_q = 0;
            size_t len = 0;
            while (*p != '\0') {
                char c = *p;
                if (len + 1u >= 256u) {
                    return -1;
                }
                items[count][len++] = c;
                p++;
                if (in_q) {
                    if (c == '\'') {
                        if (*p == '\'') {
                            if (len + 1u >= 256u) {
                                return -1;
                            }
                            items[count][len++] = *p++;
                        } else {
                            in_q = 0;
                        }
                    }
                } else {
                    if (c == '\'') {
                        in_q = 1;
                    } else if (c == '(') {
                        depth++;
                    } else if (c == ')') {
                        depth--;
                        if (depth == 0) {
                            break;
                        }
                    }
                }
            }
            if (depth != 0 || in_q) {
                return -1;
            }
            items[count][len] = '\0';
            count++;
        } else {
            size_t len = 0;
            while (*p != '\0' && !isspace((unsigned char)*p)) {
                if (*p == '(' || *p == ')') {
                    return -1;
                }
                if (len + 1u >= 256u) {
                    return -1;
                }
                items[count][len++] = *p++;
            }
            items[count][len] = '\0';
            count++;
        }
    }
    if (count_out != NULL) {
        *count_out = count;
    }
    return 0;
}

const char *ibmi_build_cl_get(const IbmiBuildClParsed *parsed,
                              const char *keyword)
{
    size_t i;
    if (parsed == NULL || keyword == NULL) {
        return NULL;
    }
    for (i = 0; i < parsed->param_count; i++) {
        if (eq_ci(parsed->params[i].keyword, keyword)) {
            return parsed->params[i].value;
        }
    }
    return NULL;
}

static int cl_is_ident_start(char c)
{
    return isalpha((unsigned char)c) || c == '_' || c == '$' || c == '@' || c == '#';
}

static int cl_is_ident_char(char c)
{
    return isalnum((unsigned char)c) || c == '_' || c == '$' || c == '@' || c == '#';
}

int ibmi_build_parse_cl(const char *cl_cmd, IbmiBuildClParsed *out,
                        char *err, size_t err_size)
{
    const char *p;
    char cmd_tok[96];
    size_t tok_len = 0;
    const IbmiClCmdSpec *spec;
    size_t pos_idx = 0;

    if (err != NULL && err_size > 0) {
        err[0] = '\0';
    }
    if (out == NULL || cl_cmd == NULL) {
        seterr(err, err_size, "invalid NULL CL command argument");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    p = cl_cmd;
    if (cl_skip_ws_and_comments(&p, err, err_size) != 0) {
        return -1;
    }
    if (*p == '\0') {
        seterr(err, err_size, "empty CL command");
        return -1;
    }

    /* Optional leading label "LABEL:" */
    {
        const char *scan = p;
        while (*scan != '\0' && cl_is_ident_char(*scan)) {
            scan++;
        }
        if (scan > p && *scan == ':') {
            p = scan + 1;
            if (cl_skip_ws_and_comments(&p, err, err_size) != 0) {
                return -1;
            }
            if (*p == '\0') {
                seterr(err, err_size, "label with no CL command");
                return -1;
            }
        }
    }

    /* Read command name (optional LIB/CMD) */
    while (*p != '\0' && !isspace((unsigned char)*p)
            && *p != '(' && *p != ')' && *p != ';') {
        if (tok_len + 1u >= sizeof(cmd_tok)) {
            seterr(err, err_size, "CL command name too long");
            return -1;
        }
        cmd_tok[tok_len++] = *p++;
    }
    cmd_tok[tok_len] = '\0';
    if (tok_len == 0) {
        seterr(err, err_size, "expected CL command name");
        return -1;
    }
    if (ibmi_build_split_qual(cmd_tok, out->cmd_lib, sizeof(out->cmd_lib),
                              out->command, sizeof(out->command)) != 0) {
        seterr(err, err_size, "invalid CL command name '%s'", cmd_tok);
        return -1;
    }

    spec = ibmi_build_find_spec(out->command);

    for (;;) {
        IbmiBuildClParam *param;
        const char *kw_start;
        size_t kw_len;

        if (cl_skip_ws_and_comments(&p, err, err_size) != 0) {
            return -1;
        }
        if (*p == '\0') {
            break;
        }
        if (*p == ')') {
            seterr(err, err_size, "unexpected ')' in CL command");
            return -1;
        }
        if (out->param_count >= IBMI_BUILD_MAX_CL_PARAMS) {
            seterr(err, err_size, "too many parameters in CL command (max %u)",
                   (unsigned)IBMI_BUILD_MAX_CL_PARAMS);
            return -1;
        }
        param = &out->params[out->param_count];
        memset(param, 0, sizeof(*param));

        /* Detect KEYWORD(value) form */
        kw_start = p;
        kw_len = 0;
        if (cl_is_ident_start(*p)) {
            const char *q = p;
            while (cl_is_ident_char(*q)) {
                q++;
            }
            if (*q == '(') {
                kw_len = (size_t)(q - kw_start);
                if (kw_len == 0 || kw_len >= sizeof(param->keyword)) {
                    seterr(err, err_size, "CL parameter keyword too long");
                    return -1;
                }
                {
                    char tmp_kw[IBMI_BUILD_MAX_CL_KEY];
                    memcpy(tmp_kw, kw_start, kw_len);
                    tmp_kw[kw_len] = '\0';
                    (void)upper_copy(tmp_kw, param->keyword,
                                     sizeof(param->keyword));
                }
                p = q + 1; /* skip '(' */
                /* Scan balanced parenthesized value */
                {
                    const char *val_start = p;
                    int depth = 1;
                    int in_q = 0;
                    int saw_inner_paren = 0;
                    int saw_space_outside_q = 0;
                    const char *val_end;

                    while (*p != '\0' && depth > 0) {
                        char c = *p;
                        if (in_q) {
                            if (c == '\'') {
                                if (p[1] == '\'') {
                                    p += 2;
                                    continue;
                                }
                                in_q = 0;
                            }
                            p++;
                        } else {
                            if (c == '\'') {
                                in_q = 1;
                                p++;
                            } else if (c == '(') {
                                depth++;
                                saw_inner_paren = 1;
                                p++;
                            } else if (c == ')') {
                                depth--;
                                p++;
                            } else {
                                p++;
                            }
                        }
                    }
                    if (depth != 0 || in_q) {
                        seterr(err, err_size,
                               "unterminated '(' or quote in parameter %s",
                               param->keyword);
                        return -1;
                    }
                    val_end = p - 1; /* points at matching ')' */
                    while (val_start < val_end
                            && isspace((unsigned char)*val_start)) {
                        val_start++;
                    }
                    while (val_end > val_start
                            && isspace((unsigned char)val_end[-1])) {
                        val_end--;
                    }
                    /* Check if the entire trimmed value is a single '...' literal */
                    if (val_start < val_end && *val_start == '\'') {
                        const char *qp = val_start;
                        char qbuf[IBMI_BUILD_MAX_CL_VAL];
                        char qerr[128];
                        if (cl_read_quoted(&qp, qbuf, sizeof(qbuf),
                                           qerr, sizeof(qerr)) == 0
                                && qp == val_end) {
                            (void)copy_str(param->value, sizeof(param->value),
                                           qbuf);
                            param->is_quoted = 1;
                            param->is_list = 0;
                            out->param_count++;
                            continue;
                        }
                    }
                    /* Otherwise copy raw trimmed value */
                    {
                        size_t vlen = (size_t)(val_end - val_start);
                        size_t k;
                        int qflag = 0;
                        if (vlen >= sizeof(param->value)) {
                            seterr(err, err_size,
                                   "parameter %s value exceeds %u bytes",
                                   param->keyword,
                                   (unsigned)IBMI_BUILD_MAX_CL_VAL);
                            return -1;
                        }
                        memcpy(param->value, val_start, vlen);
                        param->value[vlen] = '\0';
                        for (k = 0; k < vlen; k++) {
                            if (param->value[k] == '\'') {
                                if (qflag && k + 1u < vlen
                                        && param->value[k + 1u] == '\'') {
                                    k++;
                                    continue;
                                }
                                qflag = !qflag;
                            } else if (!qflag
                                       && isspace((unsigned char)param->value[k])) {
                                saw_space_outside_q = 1;
                            }
                        }
                        param->is_list = (saw_inner_paren || saw_space_outside_q)
                                         ? 1 : 0;
                    }
                    out->param_count++;
                    continue;
                }
            }
        }

        /* Positional argument */
        if (spec != NULL && pos_idx < spec->n_params) {
            (void)copy_str(param->keyword, sizeof(param->keyword),
                           spec->params[pos_idx].keyword);
        }
        pos_idx++;

        if (*p == '\'') {
            if (cl_read_quoted(&p, param->value, sizeof(param->value),
                               err, err_size) != 0) {
                return -1;
            }
            param->is_quoted = 1;
        } else if (*p == '(') {
            const char *start = p + 1;
            int depth = 1;
            int in_q = 0;
            size_t vlen;
            p++;
            while (*p != '\0' && depth > 0) {
                if (in_q) {
                    if (*p == '\'') {
                        if (p[1] == '\'') {
                            p += 2;
                            continue;
                        }
                        in_q = 0;
                    }
                } else {
                    if (*p == '\'') {
                        in_q = 1;
                    } else if (*p == '(') {
                        depth++;
                    } else if (*p == ')') {
                        depth--;
                    }
                }
                p++;
            }
            if (depth != 0 || in_q) {
                seterr(err, err_size, "unterminated '(' in positional list");
                return -1;
            }
            vlen = (size_t)((p - 1) - start);
            if (vlen >= sizeof(param->value)) {
                seterr(err, err_size, "positional list too long");
                return -1;
            }
            memcpy(param->value, start, vlen);
            param->value[vlen] = '\0';
            trim_inplace(param->value);
            param->is_list = 1;
        } else {
            size_t vlen = 0;
            while (*p != '\0' && !isspace((unsigned char)*p)) {
                if (*p == '(' && vlen > 0u && param->value[0] == '%') {
                    int depth = 1, in_q = 0;
                    if (vlen + 1u >= sizeof(param->value)) {
                        seterr(err, err_size, "positional value too long");
                        return -1;
                    }
                    param->value[vlen++] = *p++;
                    while (*p != '\0' && depth > 0) {
                        if (in_q) {
                            if (*p == '\'') {
                                if (p[1] == '\'') {
                                    if (vlen + 2u >= sizeof(param->value)) {
                                        seterr(err, err_size, "positional value too long");
                                        return -1;
                                    }
                                    param->value[vlen++] = *p++;
                                    param->value[vlen++] = *p++;
                                    continue;
                                }
                                in_q = 0;
                            }
                        } else {
                            if (*p == '\'') in_q = 1;
                            else if (*p == '(') depth++;
                            else if (*p == ')') depth--;
                        }
                        if (vlen + 1u >= sizeof(param->value)) {
                            seterr(err, err_size, "positional value too long");
                            return -1;
                        }
                        param->value[vlen++] = *p++;
                    }
                    if (depth != 0 || in_q) {
                        seterr(err, err_size, "unterminated '(' in positional builtin");
                        return -1;
                    }
                    continue;
                }
                if (*p == '(' || *p == ')') {
                    seterr(err, err_size, "unexpected '%c' in positional token",
                           *p);
                    return -1;
                }
                if (vlen + 1u >= sizeof(param->value)) {
                    seterr(err, err_size, "positional value too long");
                    return -1;
                }
                param->value[vlen++] = *p++;
            }
            param->value[vlen] = '\0';
        }
        out->param_count++;
    }

    return 0;
}

/* =========================================================================
 * Section 4: Library, Source, DDS Ref & Compiler Resolution Helpers
 * ========================================================================= */

static int is_special_lib(const char *lib)
{
    return lib == NULL || lib[0] == '\0'
        || eq_ci(lib, "*CURLIB")
        || eq_ci(lib, "*LIBL")
        || eq_ci(lib, "*NONE");
}

static void resolve_target_lib_name(const IbmiJob *job, const char *lib_hint,
                                    char *out, size_t cap)
{
    if (!is_special_lib(lib_hint)) {
        upper_copy_trunc(lib_hint, out, cap);
        return;
    }
    if (job != NULL && job->curlib[0] != '\0') {
        upper_copy_trunc(job->curlib, out, cap);
        return;
    }
    if (job != NULL) {
        size_t i;
        for (i = 0; i < job->libl.count; i++) {
            if (job->libl.entries[i].kind == IBMI_LIB_DIR
                    && job->libl.entries[i].name[0] != '\0') {
                upper_copy_trunc(job->libl.entries[i].name, out, cap);
                return;
            }
        }
    }
    upper_copy_trunc("QGPL", out, cap);
}

static int find_lib_root(const IbmiBuildCtx *ctx, char *root_out, size_t cap)
{
    const char *env_root = getenv("IBMI_LIB_ROOT");
    size_t i;

    if (env_root != NULL && env_root[0] != '\0' && dir_exists(env_root)) {
        return copy_str(root_out, cap, env_root);
    }
    if (ctx != NULL && ctx->job != NULL) {
        for (i = 0; i < ctx->job->libl.count; i++) {
            const IbmiLibEntry *e = &ctx->job->libl.entries[i];
            if (e->kind != IBMI_LIB_DIR) {
                continue;
            }
            if (e->name[0] == '\0') {
                return copy_str(root_out, cap, e->path);
            }
            /* If basename(e->path) matches e->name, its parent is the lib root */
            {
                const char *slash = strrchr(e->path, '/');
                const char *base = (slash != NULL) ? (slash + 1) : e->path;
                if (eq_ci(base, e->name)) {
                    if (slash == NULL) {
                        return copy_str(root_out, cap, ".");
                    }
                    if (slash == e->path) {
                        return copy_str(root_out, cap, "/");
                    }
                    {
                        size_t plen = (size_t)(slash - e->path);
                        if (plen + 1u > cap) {
                            return -1;
                        }
                        memcpy(root_out, e->path, plen);
                        root_out[plen] = '\0';
                        return 0;
                    }
                }
            }
            return copy_str(root_out, cap, e->path);
        }
    }
    return copy_str(root_out, cap, ".");
}

static int resolve_lib_dir(const IbmiBuildCtx *ctx, const char *lib_hint,
                           char *lib_name_out, size_t lib_name_cap,
                           char *dir_out, size_t dir_cap,
                           char *err, size_t err_size)
{
    char target_lib[32];
    size_t i;

    if (ctx == NULL || ctx->job == NULL) {
        seterr(err, err_size, "NULL build context or job");
        return -1;
    }
    resolve_target_lib_name(ctx->job, lib_hint, target_lib, sizeof(target_lib));
    if (lib_name_out != NULL && lib_name_cap > 0) {
        (void)copy_str(lib_name_out, lib_name_cap, target_lib);
    }

    /* 0. Lazily materialize per-job isolated QTEMP directory on demand. */
    if (eq_ci(target_lib, "QTEMP")) {
        if (ibmi_job_ensure_qtemp_dir(ctx->job, err, err_size) == NULL) {
            return -1;
        }
    }

    /* 1. Exact match by library name in *LIBL */
    for (i = 0; i < ctx->job->libl.count; i++) {
        const IbmiLibEntry *e = &ctx->job->libl.entries[i];
        if (e->kind == IBMI_LIB_DIR && e->name[0] != '\0'
                && eq_ci(e->name, target_lib)) {
            if (copy_str(dir_out, dir_cap, e->path) != 0) {
                seterr(err, err_size, "library path too long");
                return -1;
            }
            return 0;
        }
    }

    /* 2. Check sibling <lib_root>/<TARGET_LIB> if already created on disk */
    {
        char root[PATH_MAX];
        char cand[PATH_MAX];
        if (find_lib_root(ctx, root, sizeof(root)) == 0
                && path_join2(cand, sizeof(cand), root, target_lib) == 0
                && dir_exists(cand)) {
            if (copy_str(dir_out, dir_cap, cand) != 0) {
                seterr(err, err_size, "library path too long");
                return -1;
            }
            return 0;
        }
    }

    /* 3. If caller did not specify an explicit library (or only unnamed dir
     *    exists in *LIBL), fall back to the first directory in *LIBL. */
    if (is_special_lib(lib_hint)) {
        for (i = 0; i < ctx->job->libl.count; i++) {
            const IbmiLibEntry *e = &ctx->job->libl.entries[i];
            if (e->kind == IBMI_LIB_DIR) {
                if (copy_str(dir_out, dir_cap, e->path) != 0) {
                    seterr(err, err_size, "library path too long");
                    return -1;
                }
                return 0;
            }
        }
    }

    seterr(err, err_size, "library %s not found in *LIBL", target_lib);
    return -1;
}

static int is_safe_cl_lib_ident(const char *s)
{
    size_t i;
    if (s == NULL || s[0] == '\0' || strlen(s) > 10u) {
        return 0;
    }
    if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0) {
        return 0;
    }
    for (i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '@' || c == '#' || c == '$')) {
            return 0;
        }
    }
    return 1;
}

static int is_safe_define_item(const char *s)
{
    size_t i = 0u;
    if (s == NULL || s[0] == '\0') return 0;
    if (!(isalpha((unsigned char)s[0]) || s[0] == '_')) return 0;
    while (s[i] != '\0' && s[i] != '=') {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_')) return 0;
        i++;
    }
    if (s[i] == '=') {
        i++;
        for (; s[i] != '\0'; i++) {
            unsigned char c = (unsigned char)s[i];
            if (!(isalnum(c) || c == '_' || c == '.' || c == '-' || c == '+')) {
                return 0;
            }
        }
    }
    return 1;
}

static int path_is_within_root(const char *root, const char *cand,
                               int must_exist)
{
    char real_root[PATH_MAX];
    char real_target[PATH_MAX];
    size_t rlen;

    if (root == NULL || root[0] == '\0' || cand == NULL || cand[0] == '\0') {
        return 0;
    }
    if (realpath(root, real_root) == NULL) {
        return 0;
    }
    rlen = strlen(real_root);
    if (must_exist) {
        if (realpath(cand, real_target) == NULL) {
            return 0;
        }
    } else {
        char parent[PATH_MAX];
        const char *sl = strrchr(cand, '/');
        const char *base;
        if (sl == NULL) {
            snprintf(parent, sizeof(parent), ".");
            base = cand;
        } else if (sl == cand) {
            snprintf(parent, sizeof(parent), "/");
            base = sl + 1;
        } else {
            size_t plen = (size_t)(sl - cand);
            if (plen >= sizeof(parent)) return 0;
            memcpy(parent, cand, plen);
            parent[plen] = '\0';
            base = sl + 1;
        }
        if (base[0] == '\0' || strcmp(base, ".") == 0 || strcmp(base, "..") == 0
                || strchr(base, '/') != NULL) {
            return 0;
        }
        if (realpath(parent, real_target) == NULL) {
            return 0;
        }
    }
    if (strcmp(real_target, real_root) == 0) {
        return 1;
    }
    if (rlen == 1u && real_root[0] == '/') {
        return real_target[0] == '/';
    }
    return strncmp(real_target, real_root, rlen) == 0
        && real_target[rlen] == '/';
}

static int resolve_stmf_path(const IbmiBuildCtx *ctx, const char *stmf,
                             char *path_out, size_t path_cap,
                             char *err, size_t err_size)
{
    char cand[PATH_MAX];
    int confined = (ctx != NULL && ctx->confine_paths);

    if (stmf == NULL || stmf[0] == '\0') {
        seterr(err, err_size, "empty stream file path");
        return -1;
    }
    if (confined) {
        if (ctx->src_root == NULL || ctx->src_root[0] == '\0') {
            seterr(err, err_size, "stream file access denied: no src_root configured");
            return -1;
        }
        if (stmf[0] == '/') {
            if (!path_is_within_root(ctx->src_root, stmf, 1) || !file_exists(stmf)) {
                seterr(err, err_size, "stream file path outside configured src_root: %s", stmf);
                return -1;
            }
            return copy_str(path_out, path_cap, stmf);
        }
        if (path_join2(cand, sizeof(cand), ctx->src_root, stmf) == 0
                && file_exists(cand)
                && path_is_within_root(ctx->src_root, cand, 1)) {
            return copy_str(path_out, path_cap, cand);
        }
        seterr(err, err_size, "source stream file not found within src_root: %s", stmf);
        return -1;
    }
    if (stmf[0] == '/') {
        if (!file_exists(stmf)) {
            seterr(err, err_size, "source stream file not found: %s", stmf);
            return -1;
        }
        return copy_str(path_out, path_cap, stmf);
    }
    if (ctx != NULL && ctx->src_root != NULL && ctx->src_root[0] != '\0') {
        if (path_join2(cand, sizeof(cand), ctx->src_root, stmf) == 0
                && file_exists(cand)) {
            return copy_str(path_out, path_cap, cand);
        }
    }
    if (file_exists(stmf)) {
        return copy_str(path_out, path_cap, stmf);
    }
    seterr(err, err_size, "source stream file not found: %s", stmf);
    return -1;
}

static int resolve_source_path(const IbmiBuildCtx *ctx,
                               const IbmiBuildClParsed *parsed,
                               const char *default_mbr,
                               char *path_out, size_t path_cap,
                               char *err, size_t err_size)
{
    const char *srcstmf = ibmi_build_cl_get(parsed, "SRCSTMF");
    const char *srcfile = ibmi_build_cl_get(parsed, "SRCFILE");
    const char *srcmbr = ibmi_build_cl_get(parsed, "SRCMBR");

    if (srcstmf != NULL && srcstmf[0] != '\0' && !eq_ci(srcstmf, "*NONE")) {
        return resolve_stmf_path(ctx, srcstmf, path_out, path_cap, err, err_size);
    }
    if (srcfile != NULL && srcfile[0] != '\0' && !eq_ci(srcfile, "*NONE")) {
        char slib[32], sfile[32], mbr[32];
        char sdir[PATH_MAX], srcpf_dir[PATH_MAX], cand[PATH_MAX];
        char fname[64];

        if (ibmi_build_split_qual(srcfile, slib, sizeof(slib),
                                  sfile, sizeof(sfile)) != 0) {
            seterr(err, err_size, "invalid SRCFILE '%s'", srcfile);
            return -1;
        }
        if (srcmbr == NULL || srcmbr[0] == '\0'
                || eq_ci(srcmbr, "*FILE") || eq_ci(srcmbr, "*PGM")
                || eq_ci(srcmbr, "*MODULE") || eq_ci(srcmbr, "*SRVPGM")
                || eq_ci(srcmbr, "*OBJ") || eq_ci(srcmbr, "*FIRST")) {
            if (default_mbr == NULL || default_mbr[0] == '\0') {
                seterr(err, err_size, "SRCMBR is required");
                return -1;
            }
            upper_copy_trunc(default_mbr, mbr, sizeof(mbr));
        } else {
            upper_copy_trunc(srcmbr, mbr, sizeof(mbr));
        }

        if (resolve_lib_dir(ctx, slib, NULL, 0, sdir, sizeof(sdir),
                            err, err_size) != 0) {
            return -1;
        }
        /* Primary staged location: <sdir>/<SFILE>.srcpf/<MBR>.mbr */
        if (snprintf(fname, sizeof(fname), "%s.srcpf", sfile) < (int)sizeof(fname)
                && path_join2(srcpf_dir, sizeof(srcpf_dir), sdir, fname) == 0) {
            char mbr_file[64];
            if (snprintf(mbr_file, sizeof(mbr_file), "%s.mbr", mbr)
                    < (int)sizeof(mbr_file)
                    && path_join2(cand, sizeof(cand), srcpf_dir, mbr_file) == 0
                    && file_exists(cand)) {
                return copy_str(path_out, path_cap, cand);
            }
        }
        /* Fallback: scan <sdir>/<SFILE> or <src_root> for <MBR>.* */
        if (path_join2(srcpf_dir, sizeof(srcpf_dir), sdir, sfile) == 0
                && dir_exists(srcpf_dir)) {
            DIR *d = opendir(srcpf_dir);
            if (d != NULL) {
                struct dirent *ent;
                while ((ent = readdir(d)) != NULL) {
                    if (starts_with_ci(ent->d_name, mbr)
                            && (ent->d_name[strlen(mbr)] == '\0'
                                || ent->d_name[strlen(mbr)] == '.')) {
                        if (path_join2(cand, sizeof(cand), srcpf_dir,
                                       ent->d_name) == 0
                                && file_exists(cand)) {
                            closedir(d);
                            return copy_str(path_out, path_cap, cand);
                        }
                    }
                }
                closedir(d);
            }
        }
        seterr(err, err_size, "source member %s/%s(%s) not found",
               slib[0] ? slib : "*LIBL", sfile, mbr);
        return -1;
    }

    seterr(err, err_size, "either SRCSTMF or SRCFILE/SRCMBR must be specified");
    return -1;
}

/* Collect DDS reference files (PF/REF DDS sources) up to IBMI_STORE_MAX_REFS. */
typedef struct {
    char paths[IBMI_STORE_MAX_REFS][PATH_MAX];
    const char *ptrs[IBMI_STORE_MAX_REFS];
    size_t count;
} DdsRefList;

static void dds_refs_add(DdsRefList *refs, const char *path)
{
    size_t i;
    if (refs->count >= IBMI_STORE_MAX_REFS || !file_exists(path)) {
        return;
    }
    for (i = 0; i < refs->count; i++) {
        if (strcmp(refs->paths[i], path) == 0) {
            return;
        }
    }
    if (copy_str(refs->paths[refs->count], PATH_MAX, path) == 0) {
        refs->ptrs[refs->count] = refs->paths[refs->count];
        refs->count++;
    }
}

static void dds_refs_scan_dir(DdsRefList *refs, const char *dir_path,
                              int include_mbrs)
{
    DIR *d;
    struct dirent *ent;

    if (!dir_exists(dir_path)) {
        return;
    }
    d = opendir(dir_path);
    if (d == NULL) {
        return;
    }
    while ((ent = readdir(d)) != NULL && refs->count < IBMI_STORE_MAX_REFS) {
        char full[PATH_MAX];
        if (ent->d_name[0] == '.') {
            continue;
        }
        if (path_join2(full, sizeof(full), dir_path, ent->d_name) != 0) {
            continue;
        }
        if (ends_with_ci(ent->d_name, ".pf.dds")
                || ends_with_ci(ent->d_name, ".dds")
                || (include_mbrs && ends_with_ci(ent->d_name, ".mbr"))) {
            if (!ends_with_ci(ent->d_name, ".dspf.dds")) {
                dds_refs_add(refs, full);
            }
        } else if (include_mbrs && ends_with_ci(ent->d_name, ".srcpf")
                   && dir_exists(full)) {
            dds_refs_scan_dir(refs, full, 1);
        }
    }
    closedir(d);
}

static void collect_dds_refs(const IbmiBuildCtx *ctx, const char *src_path,
                             const char *target_lib_dir, DdsRefList *refs)
{
    size_t i;
    memset(refs, 0, sizeof(*refs));

    /* 1. Target library dir (cached pf.dds and staged srcpf members) */
    if (target_lib_dir != NULL && target_lib_dir[0] != '\0') {
        dds_refs_scan_dir(refs, target_lib_dir, 1);
    }
    /* 2. All *LIBL library directories */
    if (ctx != NULL && ctx->job != NULL) {
        for (i = 0; i < ctx->job->libl.count; i++) {
            if (ctx->job->libl.entries[i].kind == IBMI_LIB_DIR) {
                dds_refs_scan_dir(refs, ctx->job->libl.entries[i].path, 1);
            }
        }
    }
    /* 3. Directory containing src_path */
    if (src_path != NULL) {
        const char *slash = strrchr(src_path, '/');
        if (slash != NULL && slash > src_path) {
            char sdir[PATH_MAX];
            size_t len = (size_t)(slash - src_path);
            if (len < sizeof(sdir)) {
                memcpy(sdir, src_path, len);
                sdir[len] = '\0';
                dds_refs_scan_dir(refs, sdir, 1);
            }
        } else {
            dds_refs_scan_dir(refs, ".", 0);
        }
    }
    /* 4. ctx->src_root and ctx->src_root/dds */
    if (ctx != NULL && ctx->src_root != NULL && ctx->src_root[0] != '\0') {
        char sub[PATH_MAX];
        dds_refs_scan_dir(refs, ctx->src_root, 0);
        if (path_join2(sub, sizeof(sub), ctx->src_root, "dds") == 0) {
            dds_refs_scan_dir(refs, sub, 0);
        }
    }
}

/* ---- Compiler Detection & Safe Subprocess Runner ---- */

static int find_in_path(const char *exe, char *out, size_t cap)
{
    const char *path_env;
    const char *p;

    if (exe == NULL || exe[0] == '\0') {
        return -1;
    }
    if (strchr(exe, '/') != NULL) {
        if (access(exe, X_OK) == 0) {
            return copy_str(out, cap, exe);
        }
        return -1;
    }
    path_env = getenv("PATH");
    if (path_env == NULL || path_env[0] == '\0') {
        path_env = "/usr/local/bin:/usr/bin:/bin";
    }
    p = path_env;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dlen = colon != NULL ? (size_t)(colon - p) : strlen(p);
        char dir[PATH_MAX];
        char cand[PATH_MAX];
        if (dlen > 0 && dlen < sizeof(dir)) {
            memcpy(dir, p, dlen);
            dir[dlen] = '\0';
            if (path_join2(cand, sizeof(cand), dir, exe) == 0
                    && access(cand, X_OK) == 0) {
                return copy_str(out, cap, cand);
            }
        }
        if (colon == NULL) {
            break;
        }
        p = colon + 1;
    }
    return -1;
}

static int detect_cc(const IbmiBuildCtx *ctx, char *out, size_t cap,
                     char *err, size_t err_size)
{
    static const char *const candidates[] = { "cc", "gcc", "clang", "tcc" };
    const char *env_cc = getenv("IBMI_CC");
    size_t i;

    if (ctx != NULL && ctx->cc_path != NULL && ctx->cc_path[0] != '\0') {
        if (find_in_path(ctx->cc_path, out, cap) == 0) {
            return 0;
        }
        seterr(err, err_size, "configured C compiler not executable: %s",
               ctx->cc_path);
        return -1;
    }
    if (env_cc != NULL && env_cc[0] != '\0') {
        if (find_in_path(env_cc, out, cap) == 0) {
            return 0;
        }
    }
    for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (find_in_path(candidates[i], out, cap) == 0) {
            return 0;
        }
    }
    seterr(err, err_size,
           "no C compiler found (tried IBMI_CC, cc, gcc, clang, tcc)");
    return -1;
}

static int detect_include_dir(const IbmiBuildCtx *ctx, char *out, size_t cap)
{
    static const char *const probes[] = {
        "/usr/local/include/ibmi",
        "c/include",
        "include",
        "../include",
        "../c/include"
    };
    const char *env_inc = getenv("IBMI_INCLUDE_DIR");
    size_t i;
    char hdr[PATH_MAX];

    if (ctx != NULL && ctx->include_dir != NULL && ctx->include_dir[0] != '\0') {
        return copy_str(out, cap, ctx->include_dir);
    }
    if (env_inc != NULL && env_inc[0] != '\0' && dir_exists(env_inc)) {
        return copy_str(out, cap, env_inc);
    }
    for (i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        if (path_join2(hdr, sizeof(hdr), probes[i], "ibmi_job.h") == 0
                && file_exists(hdr)) {
            return copy_str(out, cap, probes[i]);
        }
    }
    out[0] = '\0';
    return -1;
}

static void parse_cc_stderr_diags(const char *stderr_buf, const char *default_file,
                                  IbmiBuildResult *res)
{
    const char *p = stderr_buf;
    while (p != NULL && *p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = nl != NULL ? (size_t)(nl - p) : strlen(p);
        char line_buf[512];
        if (len > 0) {
            const char *c1, *c2;
            if (len >= sizeof(line_buf)) {
                len = sizeof(line_buf) - 1u;
            }
            memcpy(line_buf, p, len);
            line_buf[len] = '\0';
            c1 = strchr(line_buf, ':');
            if (c1 != NULL && isdigit((unsigned char)c1[1])) {
                unsigned lno = (unsigned)strtoul(c1 + 1, NULL, 10);
                char fbuf[256];
                size_t flen = (size_t)(c1 - line_buf);
                int sev = (strstr(line_buf, "error:") != NULL) ? 30
                        : (strstr(line_buf, "warning:") != NULL) ? 10 : 20;
                if (flen >= sizeof(fbuf)) {
                    flen = sizeof(fbuf) - 1u;
                }
                memcpy(fbuf, line_buf, flen);
                fbuf[flen] = '\0';
                c2 = strstr(c1 + 1, "error:");
                if (c2 == NULL) {
                    c2 = strstr(c1 + 1, "warning:");
                }
                if (c2 == NULL) {
                    c2 = strchr(c1 + 1, ':');
                    if (c2 != NULL) {
                        c2++;
                    }
                }
                res_add_diag(res, sev >= 30 ? "CZM0001" : "CZM0002", sev, lno,
                             fbuf[0] ? fbuf : default_file, "%s",
                             c2 != NULL ? c2 : line_buf);
            } else if (strstr(line_buf, "error:") != NULL
                       || strstr(line_buf, "undefined reference") != NULL) {
                res_add_diag(res, "CZM0001", 30, 0, default_file, "%s",
                             line_buf);
            }
        }
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
}

static int run_compiler(char *const argv[], const char *src_file,
                        IbmiBuildResult *res)
{
    int pipefd[2];
    pid_t pid;
    char errbuf[16384];
    size_t errlen = 0;
    int status = 0;
    IbmiSafeSpawn sp;

    if (pipe(pipefd) != 0) {
        return res_fail(res, "CZM0099", 40, 0, src_file,
                        "pipe() failed: %s", strerror(errno));
    }
    if (ibmi_safe_spawn_prepare(argv[0], &sp) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return res_fail(res, "CZM0099", 40, 0, src_file,
                        "compiler spawn prepare failed");
    }
    pid = fork();
    if (pid < 0) {
        ibmi_safe_spawn_free(&sp);
        close(pipefd[0]);
        close(pipefd[1]);
        return res_fail(res, "CZM0099", 40, 0, src_file,
                        "fork() failed: %s", strerror(errno));
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDERR_FILENO) < 0
                || dup2(pipefd[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        if (pipefd[1] > STDERR_FILENO) {
            close(pipefd[1]);
        }
        ibmi_safe_spawn_close_fds_from(3, sp.max_fd);
        execve(sp.exe_path, argv, sp.envp);
        _exit(127);
    }
    ibmi_safe_spawn_free(&sp);

    close(pipefd[1]);
    for (;;) {
        ssize_t n;
        if (errlen + 1u >= sizeof(errbuf)) {
            char drain[256];
            n = read(pipefd[0], drain, sizeof(drain));
            if (n <= 0) {
                break;
            }
            continue;
        }
        n = read(pipefd[0], errbuf + errlen, sizeof(errbuf) - 1u - errlen);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        errlen += (size_t)n;
    }
    errbuf[errlen] = '\0';
    close(pipefd[0]);

    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            break;
        }
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }
    parse_cc_stderr_diags(errbuf, src_file, res);
    if (res->diag_count == 0) {
        res_add_diag(res, "CZM0001", 30, 0, src_file,
                     "compiler exited with status %d",
                     WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    res->rc = -1;
    snprintf(res->summary, sizeof(res->summary),
             "Compilation failed for %s (%zu diagnostic(s))",
             res->target_obj[0] ? res->target_obj : src_file, res->diag_count);
    return -1;
}

static int make_temp_dir(char *dir_out, size_t cap, char *err, size_t err_size)
{
    char tmpl[64];
    (void)copy_str(tmpl, sizeof(tmpl), "/tmp/ibmi_build_XXXXXX");
    if (mkdtemp(tmpl) == NULL) {
        seterr(err, err_size, "mkdtemp failed: %s", strerror(errno));
        return -1;
    }
    return copy_str(dir_out, cap, tmpl);
}

static int resolve_bnddir_inputs(const IbmiBuildCtx *ctx,
                                 const char *bnddir_spec,
                                 char extra_paths[][PATH_MAX],
                                 size_t max_extra, size_t *extra_count)
{
    char items[16][256];
    size_t nitems = 0, i;

    if (bnddir_spec == NULL || bnddir_spec[0] == '\0'
            || eq_ci(bnddir_spec, "*NONE")) {
        return 0;
    }
    if (ibmi_build_split_list(bnddir_spec, items, 16u, &nitems) != 0) {
        return -1;
    }
    for (i = 0; i < nitems; i++) {
        char blib[32], bname[32], bdir[PATH_MAX], bfile[PATH_MAX], fn[64];
        char err[128];
        char *text = NULL;
        const char *p;

        if (eq_ci(items[i], "*NONE")) {
            continue;
        }
        if (ibmi_build_split_qual(items[i], blib, sizeof(blib),
                                  bname, sizeof(bname)) != 0) {
            continue;
        }
        if (resolve_lib_dir(ctx, blib, NULL, 0, bdir, sizeof(bdir),
                            err, sizeof(err)) != 0) {
            continue;
        }
        if (snprintf(fn, sizeof(fn), "%s.bnddir", bname) >= (int)sizeof(fn)
                || path_join2(bfile, sizeof(bfile), bdir, fn) != 0
                || !file_exists(bfile)) {
            continue;
        }
        if (read_text_file(bfile, &text, NULL, err, sizeof(err)) != 0) {
            continue;
        }
        p = text;
        while (*p != '\0') {
            const char *nl = strchr(p, '\n');
            size_t len = nl != NULL ? (size_t)(nl - p) : strlen(p);
            char line[256];
            if (len > 0 && len < sizeof(line)) {
                memcpy(line, p, len);
                line[len] = '\0';
                trim_inplace(line);
                if (line[0] != '\0' && line[0] != '#') {
                    char cols[4][256];
                    size_t ncols = 0;
                    if (ibmi_build_split_list(line, cols, 4u, &ncols) == 0
                            && ncols >= 2u && *extra_count < max_extra) {
                        char olib[32], oname[32], odir[PATH_MAX], opath[PATH_MAX];
                        char ofn[64];
                        if (ibmi_build_split_qual(cols[0], olib, sizeof(olib),
                                                  oname, sizeof(oname)) == 0
                                && resolve_lib_dir(ctx, olib, NULL, 0,
                                                   odir, sizeof(odir),
                                                   err, sizeof(err)) == 0) {
                            const char *ext = eq_ci(cols[1], "*MODULE")
                                            ? ".module.o" : ".srvpgm.so";
                            if (snprintf(ofn, sizeof(ofn), "%s%s", oname, ext)
                                    < (int)sizeof(ofn)
                                    && path_join2(opath, sizeof(opath), odir, ofn) == 0
                                    && file_exists(opath)) {
                                (void)copy_str(extra_paths[*extra_count],
                                               PATH_MAX, opath);
                                (*extra_count)++;
                            }
                        }
                    }
                }
            }
            if (nl == NULL) {
                break;
            }
            p = nl + 1;
        }
        free(text);
    }
    return 0;
}

/* =========================================================================
 * Section 5: Library, Staging, DDS, Data Area, SQL & Binding Dir Handlers
 * ========================================================================= */

static int sql_text_mentions_qtemp(const char *sql_text)
{
    const char *p;
    if (sql_text == NULL) {
        return 0;
    }
    for (p = sql_text; *p != '\0'; p++) {
        if ((p[0] == 'Q' || p[0] == 'q')
                && (p[1] == 'T' || p[1] == 't')
                && (p[2] == 'E' || p[2] == 'e')
                && (p[3] == 'M' || p[3] == 'm')
                && (p[4] == 'P' || p[4] == 'p')) {
            int before_ok = (p == sql_text)
                || (!isalnum((unsigned char)p[-1]) && p[-1] != '_');
            int after_ok = (!isalnum((unsigned char)p[5]) && p[5] != '_');
            if (before_ok && after_ok) {
                return 1;
            }
        }
    }
    return 0;
}

static const char *job_pg_schema_for_lib(IbmiJob *job, const char *lib_hint)
{
    const char *s = ibmi_job_resolve_pg_schema(
        job, is_special_lib(lib_hint) ? NULL : lib_hint, 0, NULL, 0u);
    return (s != NULL && s[0] != '\0') ? s : "public";
}

static const char *job_pg_schema_for_lib_create(IbmiJob *job,
                                                const char *lib_hint,
                                                char *err, size_t err_size)
{
    return ibmi_job_resolve_pg_schema(
        job, is_special_lib(lib_hint) ? NULL : lib_hint, 1, err, err_size);
}

static int cmd_crtlib(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    const char *lib_raw = ibmi_build_cl_get(p, "LIB");
    char lib_name[32];
    char root[PATH_MAX], lib_dir[PATH_MAX], spec[PATH_MAX + 40];
    char err[256];
    int already = 0;
    size_t i;

    if (lib_raw == NULL || lib_raw[0] == '\0'
            || ibmi_build_split_qual(lib_raw, NULL, 0, lib_name, sizeof(lib_name)) != 0
            || lib_name[0] == '*') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTLIB requires a valid LIB(name) parameter");
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), lib_name);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), lib_name);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*LIB");

    /* Check if library is already registered in *LIBL */
    for (i = 0; i < ctx->job->libl.count; i++) {
        const IbmiLibEntry *e = &ctx->job->libl.entries[i];
        if (e->kind == IBMI_LIB_DIR && eq_ci(e->name, lib_name)) {
            (void)copy_str(res->output_path, sizeof(res->output_path), e->path);
            res_add_diag(res, "CPF2111", 10, 0, e->path,
                         "Library %s already exists", lib_name);
            snprintf(res->summary, sizeof(res->summary),
                     "Library %s already exists at %s", lib_name, e->path);
            res->rc = 0;
            return 0;
        }
    }

    if (find_lib_root(ctx, root, sizeof(root)) != 0
            || path_join2(lib_dir, sizeof(lib_dir), root, lib_name) != 0) {
        return res_fail(res, "CPF2110", 30, 0, NULL,
                        "CRTLIB path too long for library %s", lib_name);
    }
    already = dir_exists(lib_dir);
    if (!ctx->dry_run) {
        if (!already && mkdir_p(lib_dir, err, sizeof(err)) != 0) {
            return res_fail(res, "CPF2110", 30, 0, lib_dir, "%s", err);
        }
        {
            int n = snprintf(spec, sizeof(spec), "%s=%s", lib_name, lib_dir);
            if (n < 0 || (size_t)n >= sizeof(spec)) {
                return res_fail(res, "CPF2110", 30, 0, lib_dir,
                                "library spec too long");
            }
            if (ibmi_job_add_lib(ctx->job, spec, err, sizeof(err)) != 0) {
                return res_fail(res, "CPF2110", 30, 0, lib_dir, "%s", err);
            }
        }
        if (ctx->job->curlib[0] == '\0') {
            ibmi_job_set_curlib(ctx->job, lib_name);
        }
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), lib_dir);
    if (already) {
        res_add_diag(res, "CPF2111", 10, 0, lib_dir,
                     "Library %s already exists", lib_name);
        snprintf(res->summary, sizeof(res->summary),
                 "Library %s registered at %.440s", lib_name, lib_dir);
    } else {
        snprintf(res->summary, sizeof(res->summary),
                 "Library %s created at %.440s", lib_name, lib_dir);
    }
    res->rc = 0;
    return 0;
}

static int cmd_crtsrcpf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                        IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], srcpf_dir[PATH_MAX], fn[64], err[256];

    if (file_raw == NULL
            || ibmi_build_split_qual(file_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTSRCPF requires FILE(lib/name)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");

    if (snprintf(fn, sizeof(fn), "%s.srcpf", obj) >= (int)sizeof(fn)
            || path_join2(srcpf_dir, sizeof(srcpf_dir), lib_dir, fn) != 0) {
        return res_fail(res, "CPF7302", 30, 0, NULL, "source file path too long");
    }
    if (!ctx->dry_run && mkdir_p(srcpf_dir, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF7302", 30, 0, srcpf_dir, "%s", err);
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), srcpf_dir);
    snprintf(res->summary, sizeof(res->summary),
             "Source file %s/%s created", resolved_lib, obj);
    res->rc = 0;
    return 0;
}

static int cmd_addpfm(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    const char *mbr_raw = ibmi_build_cl_get(p, "MBR");
    char lib[32], obj[32], mbr[32], resolved_lib[32];
    char lib_dir[PATH_MAX], srcpf_dir[PATH_MAX], mbr_path[PATH_MAX];
    char fn1[64], fn2[64], err[256];

    if (file_raw == NULL || mbr_raw == NULL || mbr_raw[0] == '\0'
            || ibmi_build_split_qual(file_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0
            || ibmi_build_split_qual(mbr_raw, NULL, 0, mbr, sizeof(mbr)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "ADDPFM requires FILE(lib/file) and MBR(name)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), mbr);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*MBR");

    if (snprintf(fn1, sizeof(fn1), "%s.srcpf", obj) >= (int)sizeof(fn1)
            || snprintf(fn2, sizeof(fn2), "%s.mbr", mbr) >= (int)sizeof(fn2)
            || path_join2(srcpf_dir, sizeof(srcpf_dir), lib_dir, fn1) != 0
            || path_join2(mbr_path, sizeof(mbr_path), srcpf_dir, fn2) != 0) {
        return res_fail(res, "CPF7306", 30, 0, NULL, "member path too long");
    }
    if (!ctx->dry_run) {
        if (mkdir_p(srcpf_dir, err, sizeof(err)) != 0) {
            return res_fail(res, "CPF7306", 30, 0, srcpf_dir, "%s", err);
        }
        if (!file_exists(mbr_path)
                && write_file_atomic(mbr_path, "", 0, err, sizeof(err)) != 0) {
            return res_fail(res, "CPF7306", 30, 0, mbr_path, "%s", err);
        }
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), mbr_path);
    snprintf(res->summary, sizeof(res->summary),
             "Member %s added to %s/%s", mbr, resolved_lib, obj);
    res->rc = 0;
    return 0;
}

static int parse_qsys_tombr(const char *tombr, char *lib_out, size_t lib_cap,
                            char *file_out, size_t file_cap,
                            char *mbr_out, size_t mbr_cap)
{
    char buf[512];
    char *parts[8];
    size_t nparts = 0, i;
    char *p;

    lib_out[0] = '\0';
    file_out[0] = '\0';
    mbr_out[0] = '\0';
    if (tombr == NULL || copy_str(buf, sizeof(buf), tombr) != 0) {
        return -1;
    }
    p = buf;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (nparts >= 8u) {
            return -1;
        }
        parts[nparts++] = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        if (*p == '/') {
            *p++ = '\0';
        }
    }
    for (i = 0; i < nparts; i++) {
        char *seg = parts[i];
        size_t len = strlen(seg);
        if (eq_ci(seg, "QSYS.LIB")) {
            continue;
        }
        if (ends_with_ci(seg, ".LIB") && len > 4u) {
            seg[len - 4u] = '\0';
            if (upper_copy(seg, lib_out, lib_cap) != 0) {
                return -1;
            }
        } else if (ends_with_ci(seg, ".FILE") && len > 5u) {
            seg[len - 5u] = '\0';
            if (upper_copy(seg, file_out, file_cap) != 0) {
                return -1;
            }
        } else if (ends_with_ci(seg, ".MBR") && len > 4u) {
            seg[len - 4u] = '\0';
            if (upper_copy(seg, mbr_out, mbr_cap) != 0) {
                return -1;
            }
        }
    }
    if (file_out[0] == '\0' || mbr_out[0] == '\0') {
        return -1;
    }
    return 0;
}

static int cmd_cpyfrmstmf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                          IbmiBuildResult *res)
{
    const char *from_raw = ibmi_build_cl_get(p, "FROMSTMF");
    const char *to_raw = ibmi_build_cl_get(p, "TOMBR");
    char src_path[PATH_MAX];
    char lib[32], sfile[32], mbr[32], resolved_lib[32];
    char lib_dir[PATH_MAX], srcpf_dir[PATH_MAX], dst_path[PATH_MAX];
    char fn1[64], fn2[64], err[256];

    if (from_raw == NULL || to_raw == NULL) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CPYFRMSTMF requires FROMSTMF and TOMBR");
    }
    if (resolve_stmf_path(ctx, from_raw, src_path, sizeof(src_path),
                          err, sizeof(err)) != 0) {
        return res_fail(res, "CPFA0A9", 30, 0, from_raw, "%s", err);
    }
    if (parse_qsys_tombr(to_raw, lib, sizeof(lib), sfile, sizeof(sfile),
                         mbr, sizeof(mbr)) != 0) {
        return res_fail(res, "CPFA095", 30, 0, to_raw,
                        "invalid TOMBR path '%s' (expected /QSYS.LIB/LIB.LIB/FILE.FILE/MBR.MBR)",
                        to_raw);
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), mbr);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*MBR");

    if (snprintf(fn1, sizeof(fn1), "%s.srcpf", sfile) >= (int)sizeof(fn1)
            || snprintf(fn2, sizeof(fn2), "%s.mbr", mbr) >= (int)sizeof(fn2)
            || path_join2(srcpf_dir, sizeof(srcpf_dir), lib_dir, fn1) != 0
            || path_join2(dst_path, sizeof(dst_path), srcpf_dir, fn2) != 0) {
        return res_fail(res, "CPFA095", 30, 0, NULL, "destination member path too long");
    }
    if (!ctx->dry_run) {
        if (mkdir_p(srcpf_dir, err, sizeof(err)) != 0) {
            return res_fail(res, "CPFA095", 30, 0, srcpf_dir, "%s", err);
        }
        if (copy_file_atomic(src_path, dst_path, err, sizeof(err)) != 0) {
            return res_fail(res, "CPFA095", 30, 0, dst_path, "%s", err);
        }
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), dst_path);
    snprintf(res->summary, sizeof(res->summary),
             "Stream file copied to %s/%s(%s)", resolved_lib, sfile, mbr);
    res->rc = 0;
    return 0;
}

static int cmd_crtpf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                     IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    const char *rcdlen_raw = ibmi_build_cl_get(p, "RCDLEN");
    const char *srcstmf = ibmi_build_cl_get(p, "SRCSTMF");
    const char *srcfile = ibmi_build_cl_get(p, "SRCFILE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], store_path[PATH_MAX], cache_dds[PATH_MAX];
    char err[512];
    int has_local_dir = 0;
    int has_src = (srcstmf != NULL && srcstmf[0] != '\0' && !eq_ci(srcstmf, "*NONE"))
               || (srcfile != NULL && srcfile[0] != '\0' && !eq_ci(srcfile, "*NONE"));

    if (file_raw == NULL
            || ibmi_build_split_qual(file_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTPF requires FILE(lib/name)");
    }
    resolve_target_lib_name(ctx->job, lib, resolved_lib, sizeof(resolved_lib));
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");

    lib_dir[0] = '\0';
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) == 0) {
        has_local_dir = 1;
        (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    } else if (ctx->job->pg == NULL) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }

    /* Flat fixed-length PF via RCDLEN(n) when no DDS source is given */
    if (!has_src && rcdlen_raw != NULL && rcdlen_raw[0] != '\0'
            && !eq_ci(rcdlen_raw, "*NONE")) {
        char *endp = NULL;
        long rlen = strtol(rcdlen_raw, &endp, 10);
        char sql[256];
        size_t stmts = 0;

        if (endp == rcdlen_raw || *endp != '\0' || rlen < 1 || rlen > 32740) {
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "invalid RCDLEN '%s' (must be 1..32740)", rcdlen_raw);
        }
        snprintf(sql, sizeof(sql), "CREATE TABLE %s (%s CHAR(%ld));",
                 obj, obj, rlen);
        if (has_local_dir) {
            if (path_join2(store_path, sizeof(store_path), lib_dir, obj) != 0) {
                return res_fail(res, "CPF7302", 30, 0, NULL, "PF path too long");
            }
            if (!ctx->dry_run) {
                if (path_exists(store_path)) {
                    (void)ibmi_store_delete_bundle(store_path, err, sizeof(err));
                }
                if (ibmi_sql_exec_script(lib_dir, sql, &stmts,
                                         err, sizeof(err)) != 0) {
                    return res_fail(res, "CPF7302", 30, 0, store_path, "%s", err);
                }
            }
            (void)copy_str(res->output_path, sizeof(res->output_path), store_path);
        }
        if (ctx->job->pg != NULL && !ctx->dry_run) {
            const char *schema = job_pg_schema_for_lib_create(ctx->job, lib,
                                                              err, sizeof(err));
            if (schema == NULL
                    || ibmi_sql_exec_script_pg_ex(ctx->job->pg, schema,
                                                  ibmi_job_qtemp_pg_name(ctx->job),
                                                  sql, &stmts,
                                                  err, sizeof(err)) != 0) {
                return res_fail(res, "CPF7302", 30, 0, NULL,
                                "PostgreSQL CRTPF failed: %s", err);
            }
            if (!has_local_dir) {
                snprintf(res->output_path, sizeof(res->output_path),
                         "pg:%s.%s", schema, obj);
            }
        }
        snprintf(res->summary, sizeof(res->summary),
                 "File %s created in library %s (RCDLEN=%ld)",
                 obj, resolved_lib, rlen);
        res->rc = 0;
        return 0;
    }

    /* DDS-backed PF */
    {
        char src_path[PATH_MAX];
        DdsRefList *refs;
        IbmiStoreLayout *layout;
        int rc_pf = 0;

        if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                                err, sizeof(err)) != 0) {
            return res_fail(res, "CPF7302", 30, 0, NULL, "%s", err);
        }
        refs = (DdsRefList *)calloc(1u, sizeof(*refs));
        layout = (IbmiStoreLayout *)calloc(1u, sizeof(*layout));
        if (refs == NULL || layout == NULL) {
            free(refs);
            free(layout);
            return res_fail(res, "CPF7302", 40, 0, src_path, "out of memory");
        }
        collect_dds_refs(ctx, src_path, has_local_dir ? lib_dir : NULL, refs);
        if (ibmi_dds_parse(src_path, refs->ptrs, refs->count, layout,
                           err, sizeof(err)) != 0) {
            free(refs);
            free(layout);
            return res_fail(res, "CPD7520", 30, 0, src_path, "%s", err);
        }
        free(refs);
        if (layout->logical) {
            free(layout);
            return res_fail(res, "CPD7520", 30, 0, src_path,
                            "source %s defines a logical file (use CRTLF)", src_path);
        }
        (void)copy_str(layout->name, sizeof(layout->name), obj);

        if (has_local_dir) {
            char dds_fn[64];
            if (path_join2(store_path, sizeof(store_path), lib_dir, obj) != 0
                    || snprintf(dds_fn, sizeof(dds_fn), "%s.pf.dds", obj)
                       >= (int)sizeof(dds_fn)
                    || path_join2(cache_dds, sizeof(cache_dds), lib_dir, dds_fn) != 0) {
                free(layout);
                return res_fail(res, "CPF7302", 30, 0, src_path,
                                "PF output path too long");
            }
            if (!ctx->dry_run) {
                if (path_exists(store_path)) {
                    (void)ibmi_store_delete_bundle(store_path, err, sizeof(err));
                }
                if (ibmi_store_create(layout, store_path, err, sizeof(err)) != 0) {
                    free(layout);
                    return res_fail(res, "CPF7302", 30, 0, src_path, "%s", err);
                }
                if (copy_file_atomic(src_path, cache_dds, err, sizeof(err)) != 0) {
                    free(layout);
                    return res_fail(res, "CPF7302", 30, 0, cache_dds, "%s", err);
                }
            }
            (void)copy_str(res->output_path, sizeof(res->output_path), store_path);
        }
        if (ctx->job->pg != NULL && !ctx->dry_run) {
            const char *schema = job_pg_schema_for_lib_create(ctx->job, lib,
                                                              err, sizeof(err));
            if (schema == NULL
                    || ibmi_pg_create_table(ctx->job->pg, schema, obj, layout,
                                            err, sizeof(err)) != 0) {
                free(layout);
                return res_fail(res, "CPF7302", 30, 0, src_path,
                                "PostgreSQL CRTPF failed: %s", err);
            }
            if (!has_local_dir) {
                snprintf(res->output_path, sizeof(res->output_path),
                         "pg:%s.%s", schema, obj);
            }
        }
        snprintf(res->summary, sizeof(res->summary),
                 "File %s created in library %s (%zu field(s), rcdlen=%u, keys=%zu)",
                 obj, resolved_lib, layout->field_count,
                 (unsigned)layout->record_length, layout->key_count);
        free(layout);
        res->rc = rc_pf;
        return rc_pf;
    }
}

static int cmd_crtlf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                     IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], src_path[PATH_MAX], store_path[PATH_MAX];
    char cache_dds[PATH_MAX], dds_fn[64], err[512];
    DdsRefList *refs;
    IbmiStoreLayout *layout;
    int has_local_dir = 0;

    if (file_raw == NULL
            || ibmi_build_split_qual(file_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTLF requires FILE(lib/name)");
    }
    resolve_target_lib_name(ctx->job, lib, resolved_lib, sizeof(resolved_lib));
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");

    lib_dir[0] = '\0';
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) == 0) {
        has_local_dir = 1;
        (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    } else if (ctx->job->pg == NULL) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }

    if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "CPF7302", 30, 0, NULL, "%s", err);
    }
    refs = (DdsRefList *)calloc(1u, sizeof(*refs));
    layout = (IbmiStoreLayout *)calloc(1u, sizeof(*layout));
    if (refs == NULL || layout == NULL) {
        free(refs);
        free(layout);
        return res_fail(res, "CPF7302", 40, 0, src_path, "out of memory");
    }
    collect_dds_refs(ctx, src_path, has_local_dir ? lib_dir : NULL, refs);
    if (ibmi_dds_parse(src_path, refs->ptrs, refs->count, layout,
                       err, sizeof(err)) != 0) {
        free(refs);
        free(layout);
        return res_fail(res, "CPD7520", 30, 0, src_path, "%s", err);
    }
    free(refs);
    if (!layout->logical) {
        free(layout);
        return res_fail(res, "CPD7520", 30, 0, src_path,
                        "source %s defines a physical file (use CRTPF)", src_path);
    }
    (void)copy_str(layout->name, sizeof(layout->name), obj);

    if (has_local_dir) {
        if (path_join2(store_path, sizeof(store_path), lib_dir, obj) != 0
                || snprintf(dds_fn, sizeof(dds_fn), "%s.lf.dds", obj)
                   >= (int)sizeof(dds_fn)
                || path_join2(cache_dds, sizeof(cache_dds), lib_dir, dds_fn) != 0) {
            free(layout);
            return res_fail(res, "CPF7302", 30, 0, src_path, "LF path too long");
        }
        if (!ctx->dry_run) {
            if (path_exists(store_path)) {
                (void)ibmi_store_delete_bundle(store_path, err, sizeof(err));
            }
            if (ibmi_store_create(layout, store_path, err, sizeof(err)) != 0) {
                free(layout);
                return res_fail(res, "CPF7302", 30, 0, src_path, "%s", err);
            }
            if (copy_file_atomic(src_path, cache_dds, err, sizeof(err)) != 0) {
                free(layout);
                return res_fail(res, "CPF7302", 30, 0, cache_dds, "%s", err);
            }
        }
        (void)copy_str(res->output_path, sizeof(res->output_path), store_path);
    }
    if (ctx->job->pg != NULL && !ctx->dry_run) {
        const char *schema = job_pg_schema_for_lib_create(ctx->job, lib,
                                                          err, sizeof(err));
        if (schema == NULL
                || ibmi_pg_create_lf(ctx->job->pg, schema, obj, layout,
                                     err, sizeof(err)) != 0) {
            free(layout);
            return res_fail(res, "CPF7302", 30, 0, src_path,
                            "PostgreSQL CRTLF failed: %s", err);
        }
        if (!has_local_dir) {
            snprintf(res->output_path, sizeof(res->output_path),
                     "pg:%s.%s", schema, obj);
        }
    }
    snprintf(res->summary, sizeof(res->summary),
             "Logical file %s created in library %s (PFILE=%s, keys=%zu)",
             obj, resolved_lib, layout->physical_file, layout->key_count);
    free(layout);
    res->rc = 0;
    return 0;
}

static int cmd_crtdspf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                       IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], src_path[PATH_MAX], dst_path[PATH_MAX];
    char fn[64], err[512];
    DdsRefList *refs;
    IbmiDspFile *df;
    uint16_t nfmt;

    if (file_raw == NULL
            || ibmi_build_split_qual(file_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTDSPF requires FILE(lib/name)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");

    if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "CPF7302", 30, 0, NULL, "%s", err);
    }
    refs = (DdsRefList *)calloc(1u, sizeof(*refs));
    df = ibmi_dsp_file_new();
    if (refs == NULL || df == NULL) {
        free(refs);
        ibmi_dsp_file_free(df);
        return res_fail(res, "CPF7302", 40, 0, src_path, "out of memory");
    }
    collect_dds_refs(ctx, src_path, lib_dir, refs);
    if (ibmi_dsp_parse_file(df, src_path, refs->ptrs, refs->count,
                            err, sizeof(err)) != 0) {
        free(refs);
        ibmi_dsp_file_free(df);
        return res_fail(res, "CPD7812", 30, 0, src_path, "%s", err);
    }
    free(refs);
    nfmt = df->format_count;
    ibmi_dsp_file_free(df);
    if (nfmt == 0) {
        return res_fail(res, "CPD7812", 30, 0, src_path,
                        "display file defines no record formats");
    }

    if (snprintf(fn, sizeof(fn), "%s.dspf.dds", obj) >= (int)sizeof(fn)
            || path_join2(dst_path, sizeof(dst_path), lib_dir, fn) != 0) {
        return res_fail(res, "CPF7302", 30, 0, src_path, "DSPF path too long");
    }
    if (!ctx->dry_run && copy_file_atomic(src_path, dst_path, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF7302", 30, 0, dst_path, "%s", err);
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), dst_path);
    snprintf(res->summary, sizeof(res->summary),
             "Display file %s created in library %s (%u format(s))",
             obj, resolved_lib, (unsigned)nfmt);
    res->rc = 0;
    return 0;
}

static int parse_scaled_decimal(const char *s, unsigned digits, unsigned dec,
                                int64_t *out)
{
    const char *p = s;
    int neg = 0;
    int64_t int_part = 0, frac_part = 0;
    unsigned frac_digits = 0, i;
    int saw_digit = 0;

    if (s == NULL || s[0] == '\0') {
        *out = 0;
        return 0;
    }
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '-') {
        neg = 1;
        p++;
    } else if (*p == '+') {
        p++;
    }
    while (isdigit((unsigned char)*p)) {
        saw_digit = 1;
        if (int_part > (INT64_MAX - 9) / 10) {
            return -1;
        }
        int_part = int_part * 10 + (*p - '0');
        p++;
    }
    if (*p == '.') {
        p++;
        while (isdigit((unsigned char)*p)) {
            saw_digit = 1;
            if (frac_digits < dec) {
                if (frac_part > (INT64_MAX - 9) / 10) {
                    return -1;
                }
                frac_part = frac_part * 10 + (*p - '0');
                frac_digits++;
            }
            p++;
        }
    }
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (!saw_digit || *p != '\0') {
        return -1;
    }
    for (i = frac_digits; i < dec; i++) {
        if (frac_part > INT64_MAX / 10) {
            return -1;
        }
        frac_part *= 10;
    }
    for (i = 0; i < dec; i++) {
        if (int_part > INT64_MAX / 10) {
            return -1;
        }
        int_part *= 10;
    }
    if (int_part > INT64_MAX - frac_part) {
        return -1;
    }
    {
        int64_t v = int_part + frac_part;
        if (neg) {
            v = -v;
        }
        if (ibmi_sql_check_digits_fit(v, digits) != 0) {
            return -1;
        }
        *out = v;
    }
    return 0;
}

static int cmd_crtdtaara(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *da_raw = ibmi_build_cl_get(p, "DTAARA");
    const char *type_raw = ibmi_build_cl_get(p, "TYPE");
    const char *len_raw = ibmi_build_cl_get(p, "LEN");
    const char *val_raw = ibmi_build_cl_get(p, "VALUE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], dst_path[PATH_MAX], fn[64], err[256];
    char content[2200];
    int n = 0;

    if (da_raw == NULL || type_raw == NULL
            || ibmi_build_split_qual(da_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTDTAARA requires DTAARA(lib/name) and TYPE(*CHAR|*DEC|*LGL)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*DTAARA");

    if (eq_ci(type_raw, "*DEC")) {
        unsigned digits = 15u, dec = 5u;
        int64_t val = 0;
        if (len_raw != NULL && len_raw[0] != '\0') {
            char parts[4][256];
            size_t nparts = 0;
            if (ibmi_build_split_list(len_raw, parts, 4u, &nparts) != 0
                    || nparts < 1u || nparts > 2u) {
                return res_fail(res, "CPD0074", 30, 0, NULL,
                                "invalid LEN(%s) for *DEC", len_raw);
            }
            digits = (unsigned)strtoul(parts[0], NULL, 10);
            dec = (nparts == 2u) ? (unsigned)strtoul(parts[1], NULL, 10) : 0u;
        }
        if (digits < 1u || digits > 15u || dec > digits) {
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "invalid *DEC LEN(%u %u)", digits, dec);
        }
        if (val_raw != NULL && val_raw[0] != '\0'
                && parse_scaled_decimal(val_raw, digits, dec, &val) != 0) {
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "invalid *DEC VALUE(%s)", val_raw);
        }
        n = snprintf(content, sizeof(content), "PACKED:%u:%u:%" PRId64 "\n",
                     digits, dec, val);
    } else if (eq_ci(type_raw, "*CHAR")) {
        unsigned clen = 32u;
        size_t vlen = val_raw != NULL ? strlen(val_raw) : 0u;
        char padded[2049];
        if (len_raw != NULL && len_raw[0] != '\0') {
            clen = (unsigned)strtoul(len_raw, NULL, 10);
        }
        if (clen < 1u || clen > 2000u) {
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "invalid *CHAR LEN(%u) (must be 1..2000)", clen);
        }
        if (vlen > clen) {
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "initial VALUE length %zu exceeds *CHAR LEN(%u)",
                            vlen, clen);
        }
        memset(padded, ' ', clen);
        if (vlen > 0) {
            memcpy(padded, val_raw, vlen);
        }
        padded[clen] = '\0';
        n = snprintf(content, sizeof(content), "CHAR:%u:%s\n", clen, padded);
    } else if (eq_ci(type_raw, "*LGL")) {
        char bit = '0';
        if (val_raw != NULL && val_raw[0] != '\0') {
            if (strcmp(val_raw, "0") == 0 || strcmp(val_raw, "1") == 0) {
                bit = val_raw[0];
            } else {
                return res_fail(res, "CPD0074", 30, 0, NULL,
                                "invalid *LGL VALUE(%s) (must be '0' or '1')",
                                val_raw);
            }
        }
        n = snprintf(content, sizeof(content), "LGL:1:%c\n", bit);
    } else {
        return res_fail(res, "CPD0074", 30, 0, NULL,
                        "unsupported CRTDTAARA TYPE(%s)", type_raw);
    }

    if (n <= 0 || (size_t)n >= sizeof(content)
            || snprintf(fn, sizeof(fn), "%s.dtaara", obj) >= (int)sizeof(fn)
            || path_join2(dst_path, sizeof(dst_path), lib_dir, fn) != 0) {
        return res_fail(res, "CPF1023", 30, 0, NULL, "DTAARA path/format error");
    }
    if (!ctx->dry_run
            && write_file_atomic(dst_path, content, (size_t)n, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF1023", 30, 0, dst_path, "%s", err);
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), dst_path);
    snprintf(res->summary, sizeof(res->summary),
             "Data area %s created in library %s (TYPE=%s)",
             obj, resolved_lib, type_raw);
    res->rc = 0;
    return 0;
}

static int exec_sql_text_for_ctx(IbmiBuildCtx *ctx, const char *lib_hint,
                                 const char *sql_text, const char *src_label,
                                 IbmiBuildResult *res)
{
    char resolved_lib[32], lib_dir[PATH_MAX], err[512];
    size_t stmts = 0;

    resolve_target_lib_name(ctx->job, lib_hint, resolved_lib, sizeof(resolved_lib));
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), "SQL");
    (void)copy_str(res->target_type, sizeof(res->target_type), "*SQL");

    if (ctx->job->pg != NULL) {
        const char *schema = ctx->dry_run
            ? job_pg_schema_for_lib(ctx->job, lib_hint)
            : job_pg_schema_for_lib_create(ctx->job, lib_hint, err, sizeof(err));
        const char *qtemp_schema = NULL;
        if (schema == NULL) {
            return res_fail(res, "SQL9010", 30, 0, src_label, "%s", err);
        }
        if (!ctx->dry_run) {
            if (sql_text_mentions_qtemp(sql_text) || eq_ci(resolved_lib, "QTEMP")) {
                qtemp_schema = ibmi_job_ensure_qtemp_pg(ctx->job, err, sizeof(err));
                if (qtemp_schema == NULL) {
                    return res_fail(res, "SQL9010", 30, 0, src_label, "%s", err);
                }
            } else {
                qtemp_schema = ibmi_job_qtemp_pg_name(ctx->job);
            }
            if (ibmi_sql_exec_script_pg_ex(ctx->job->pg, schema, qtemp_schema,
                                           sql_text, &stmts,
                                           err, sizeof(err)) != 0) {
                return res_fail(res, "SQL9010", 30, 0, src_label, "%s", err);
            }
        }
        snprintf(res->output_path, sizeof(res->output_path), "pg:%s", schema);
        snprintf(res->summary, sizeof(res->summary),
                 "SQL completed on PostgreSQL schema %s (%zu statement(s))",
                 schema, stmts);
        res->rc = 0;
        return 0;
    }

    if (resolve_lib_dir(ctx, lib_hint, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, src_label, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    if (!ctx->dry_run) {
        const char *qtemp_dir = NULL;
        if (sql_text_mentions_qtemp(sql_text)) {
            qtemp_dir = ibmi_job_ensure_qtemp_dir(ctx->job, err, sizeof(err));
            if (qtemp_dir == NULL) {
                return res_fail(res, "CPF9810", 30, 0, src_label, "%s", err);
            }
        } else if (ctx->job->qtemp_dir[0] != '\0') {
            qtemp_dir = ctx->job->qtemp_dir;
        }
        if (ibmi_sql_exec_script_ex(lib_dir, qtemp_dir, sql_text, &stmts,
                                    err, sizeof(err)) != 0) {
            return res_fail(res, "SQL9010", 30, 0, src_label, "%s", err);
        }
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), lib_dir);
    snprintf(res->summary, sizeof(res->summary),
             "SQL completed in library %s (%zu statement(s))",
             resolved_lib, stmts);
    res->rc = 0;
    return 0;
}

static int cmd_runsqlstm(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *dftrdbcol = ibmi_build_cl_get(p, "DFTRDBCOL");
    char src_path[PATH_MAX], err[256];
    char *sql_text = NULL;
    int rc;

    if (resolve_source_path(ctx, p, NULL, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "SQL9010", 30, 0, NULL, "%s", err);
    }
    if (read_text_file(src_path, &sql_text, NULL, err, sizeof(err)) != 0) {
        return res_fail(res, "SQL9010", 30, 0, src_path, "%s", err);
    }
    rc = exec_sql_text_for_ctx(ctx, dftrdbcol, sql_text, src_path, res);
    free(sql_text);
    return rc;
}

static int cmd_runsql(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    const char *sql_raw = ibmi_build_cl_get(p, "SQL");
    if (sql_raw == NULL || sql_raw[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "RUNSQL requires SQL('statement')");
    }
    return exec_sql_text_for_ctx(ctx, NULL, sql_raw, NULL, res);
}

static int cmd_crtbnddir(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *bd_raw = ibmi_build_cl_get(p, "BNDDIR");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], dst_path[PATH_MAX], fn[64], err[256];
    char hdr[128];
    int n;

    if (bd_raw == NULL
            || ibmi_build_split_qual(bd_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTBNDDIR requires BNDDIR(lib/name)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*BNDDIR");

    if (snprintf(fn, sizeof(fn), "%s.bnddir", obj) >= (int)sizeof(fn)
            || path_join2(dst_path, sizeof(dst_path), lib_dir, fn) != 0) {
        return res_fail(res, "CPF5D05", 30, 0, NULL, "BNDDIR path too long");
    }
    n = snprintf(hdr, sizeof(hdr), "# IBM i *BNDDIR %s/%s\n", resolved_lib, obj);
    if (!ctx->dry_run
            && write_file_atomic(dst_path, hdr, (size_t)n, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF5D05", 30, 0, dst_path, "%s", err);
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), dst_path);
    snprintf(res->summary, sizeof(res->summary),
             "Binding directory %s created in library %s", obj, resolved_lib);
    res->rc = 0;
    return 0;
}

static int cmd_addbnddire(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                          IbmiBuildResult *res)
{
    const char *bd_raw = ibmi_build_cl_get(p, "BNDDIR");
    const char *obj_raw = ibmi_build_cl_get(p, "OBJ");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], dst_path[PATH_MAX], fn[64], err[256];
    char items[16][256];
    size_t nitems = 0, i, added = 0;
    char *existing = NULL;
    StrBuf sb;

    if (bd_raw == NULL || obj_raw == NULL || obj_raw[0] == '\0'
            || ibmi_build_split_qual(bd_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "ADDBNDDIRE requires BNDDIR(lib/name) and OBJ(...)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*BNDDIR");

    if (snprintf(fn, sizeof(fn), "%s.bnddir", obj) >= (int)sizeof(fn)
            || path_join2(dst_path, sizeof(dst_path), lib_dir, fn) != 0) {
        return res_fail(res, "CPF5D05", 30, 0, NULL, "BNDDIR path too long");
    }
    if (!file_exists(dst_path)) {
        return res_fail(res, "CPF9801", 30, 0, dst_path,
                        "Binding directory %s/%s not found", resolved_lib, obj);
    }
    if (ibmi_build_split_list(obj_raw, items, 16u, &nitems) != 0 || nitems == 0) {
        return res_fail(res, "CPD0074", 30, 0, NULL,
                        "invalid OBJ(%s) in ADDBNDDIRE", obj_raw);
    }
    if (read_text_file(dst_path, &existing, NULL, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF5D05", 30, 0, dst_path, "%s", err);
    }
    sb_init(&sb);
    sb_append(&sb, existing);
    free(existing);

    /* Support either OBJ((LIB/OBJ *SRVPGM *IMMED) ...) or flat OBJ(LIB/OBJ *SRVPGM) */
    if (items[0][0] != '(') {
        char olib[32], oname[32], entry_line[128];
        const char *otype = (nitems >= 2u) ? items[1] : "*SRVPGM";
        const char *oact = (nitems >= 3u) ? items[2] : "*IMMED";
        if (ibmi_build_split_qual(items[0], olib, sizeof(olib),
                                  oname, sizeof(oname)) != 0
                || (!eq_ci(otype, "*SRVPGM") && !eq_ci(otype, "*MODULE"))
                || (!eq_ci(oact, "*IMMED") && !eq_ci(oact, "*DEFER"))) {
            sb_free(&sb);
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "invalid ADDBNDDIRE entry '%s'", obj_raw);
        }
        snprintf(entry_line, sizeof(entry_line), "%s/%s %s %s\n",
                 olib[0] ? olib : "*LIBL", oname,
                 eq_ci(otype, "*MODULE") ? "*MODULE" : "*SRVPGM",
                 eq_ci(oact, "*DEFER") ? "*DEFER" : "*IMMED");
        if (sb.data == NULL || strstr(sb.data, entry_line) == NULL) {
            sb_append(&sb, entry_line);
        }
        added = 1;
    } else {
        for (i = 0; i < nitems; i++) {
            size_t ilen = strlen(items[i]);
            char inner[256];
            char cols[4][256];
            size_t ncols = 0;
            char olib[32], oname[32], entry_line[128];
            const char *otype, *oact;

            if (ilen < 2u || items[i][0] != '(' || items[i][ilen - 1u] != ')') {
                sb_free(&sb);
                return res_fail(res, "CPD0074", 30, 0, NULL,
                                "malformed ADDBNDDIRE tuple '%s'", items[i]);
            }
            memcpy(inner, items[i] + 1, ilen - 2u);
            inner[ilen - 2u] = '\0';
            if (ibmi_build_split_list(inner, cols, 4u, &ncols) != 0
                    || ncols < 2u || ncols > 3u) {
                sb_free(&sb);
                return res_fail(res, "CPD0074", 30, 0, NULL,
                                "malformed ADDBNDDIRE tuple '%s'", items[i]);
            }
            otype = cols[1];
            oact = (ncols == 3u) ? cols[2] : "*IMMED";
            if (ibmi_build_split_qual(cols[0], olib, sizeof(olib),
                                      oname, sizeof(oname)) != 0
                    || (!eq_ci(otype, "*SRVPGM") && !eq_ci(otype, "*MODULE"))
                    || (!eq_ci(oact, "*IMMED") && !eq_ci(oact, "*DEFER"))) {
                sb_free(&sb);
                return res_fail(res, "CPD0074", 30, 0, NULL,
                                "invalid ADDBNDDIRE tuple '%s'", items[i]);
            }
            snprintf(entry_line, sizeof(entry_line), "%s/%s %s %s\n",
                     olib[0] ? olib : "*LIBL", oname,
                     eq_ci(otype, "*MODULE") ? "*MODULE" : "*SRVPGM",
                     eq_ci(oact, "*DEFER") ? "*DEFER" : "*IMMED");
            if (sb.data == NULL || strstr(sb.data, entry_line) == NULL) {
                sb_append(&sb, entry_line);
            }
            added++;
        }
    }

    if (sb.oom) {
        sb_free(&sb);
        return res_fail(res, "CPF5D05", 40, 0, dst_path, "out of memory");
    }
    if (!ctx->dry_run
            && write_file_atomic(dst_path, sb.data, sb.len, err, sizeof(err)) != 0) {
        sb_free(&sb);
        return res_fail(res, "CPF5D05", 30, 0, dst_path, "%s", err);
    }
    sb_free(&sb);
    (void)copy_str(res->output_path, sizeof(res->output_path), dst_path);
    snprintf(res->summary, sizeof(res->summary),
             "%zu entry(ies) added to binding directory %s/%s",
             added, resolved_lib, obj);
    res->rc = 0;
    return 0;
}

/* =========================================================================
 * Section 6: C Compiler & ILE Program / Service Program Linker Handlers
 * ========================================================================= */

static int resolve_bnds_inputs(const IbmiBuildCtx *ctx,
                               const char *bnds_spec,
                               const char *default_lib,
                               char extra_paths[][PATH_MAX],
                               size_t max_extra, size_t *extra_count,
                               IbmiBuildResult *res)
{
    char sitems[16][256];
    size_t nsitems = 0, i;
    char err[256];

    if (bnds_spec == NULL || bnds_spec[0] == '\0'
            || eq_ci(bnds_spec, "*NONE")) {
        return 0;
    }
    if (ibmi_build_split_list(bnds_spec, sitems, 16u, &nsitems) != 0) {
        return res_fail(res, "CPD5D02", 30, 0, NULL,
                        "invalid BNDSRVPGM(%s)", bnds_spec);
    }
    for (i = 0; i < nsitems && *extra_count < max_extra; i++) {
        char slib[32], sname[32], sdir[PATH_MAX], spath[PATH_MAX], sfn[64];
        if (eq_ci(sitems[i], "*NONE")) {
            continue;
        }
        if (ibmi_build_split_qual(sitems[i], slib, sizeof(slib),
                                  sname, sizeof(sname)) != 0
                || resolve_lib_dir(ctx, slib[0] ? slib : default_lib,
                                   NULL, 0, sdir, sizeof(sdir),
                                   err, sizeof(err)) != 0
                || snprintf(sfn, sizeof(sfn), "%s.srvpgm.so", sname)
                   >= (int)sizeof(sfn)
                || path_join2(spath, sizeof(spath), sdir, sfn) != 0
                || !file_exists(spath)) {
            return res_fail(res, "CPD5D02", 30, 0, NULL,
                            "Service program %s not found", sitems[i]);
        }
        (void)copy_str(extra_paths[*extra_count], PATH_MAX, spath);
        (*extra_count)++;
    }
    return 0;
}

static int compile_c_source(const IbmiBuildCtx *ctx, const char *c_path,
                            const char *orig_src, const char *out_path,
                            int is_module, const char *bnddir_spec,
                            const char *bnds_spec, const char *define_spec,
                            const char *default_lib, const char *rpath_dir,
                            IbmiBuildResult *res)
{
    char cc[PATH_MAX], inc_dir[PATH_MAX], inc_flag[PATH_MAX + 4];
    char soname_flag[280];
    char san_flag[128];
    char rpath_flag[PATH_MAX + 16];
    char extra_rpaths[16][PATH_MAX + 16];
    size_t extra_rpath_count = 0;
    char extra_inputs[32][PATH_MAX];
    size_t extra_count = 0, i;
    char define_items[16][256];
    char define_flags[16][264];
    size_t ndefines = 0;
    char *argv[128];
    size_t argc = 0;
    char err[256];

    if (detect_cc(ctx, cc, sizeof(cc), err, sizeof(err)) != 0) {
        return res_fail(res, "CZM0099", 40, 0, orig_src, "%s", err);
    }
    (void)detect_include_dir(ctx, inc_dir, sizeof(inc_dir));

    argv[argc++] = cc;
    if (is_module) {
        argv[argc++] = (char *)"-c";
    } else {
        argv[argc++] = (char *)"-shared";
    }
    argv[argc++] = (char *)"-fPIC";
    argv[argc++] = (char *)"-O2";
    argv[argc++] = (char *)"-g";
    argv[argc++] = (char *)"-std=c11";
    argv[argc++] = (char *)"-D_POSIX_C_SOURCE=200809L";
    if (inc_dir[0] != '\0'
            && snprintf(inc_flag, sizeof(inc_flag), "-I%s", inc_dir)
               < (int)sizeof(inc_flag)) {
        argv[argc++] = inc_flag;
    }
    if (define_spec != NULL && define_spec[0] != '\0'
            && !eq_ci(define_spec, "*NONE")) {
        if (ibmi_build_split_list(define_spec, define_items, 16u, &ndefines) == 0) {
            for (i = 0; i < ndefines && argc + 1u < 90u; i++) {
                if (!is_safe_define_item(define_items[i])) {
                    return res_fail(res, "CPD0074", 30, 0, orig_src,
                                    "invalid DEFINE macro '%s'", define_items[i]);
                }
                if (snprintf(define_flags[i], sizeof(define_flags[i]), "-D%s",
                             define_items[i]) < (int)sizeof(define_flags[i])) {
                    argv[argc++] = define_flags[i];
                }
            }
        }
    }
    if (!is_module && strstr(cc, "tcc") == NULL && out_path != NULL) {
        const char *sl = strrchr(out_path, '/');
        const char *bn = (sl != NULL) ? (sl + 1) : out_path;
        if (strstr(bn, ".srvpgm.so") != NULL
                && snprintf(soname_flag, sizeof(soname_flag), "-Wl,-soname,%s", bn)
                   < (int)sizeof(soname_flag)) {
            argv[argc++] = soname_flag;
        }
    }
    {
        const char *san_env = getenv("IBMI_CC_SANITIZE");
        if (san_env != NULL && san_env[0] != '\0' && strstr(cc, "tcc") == NULL
                && snprintf(san_flag, sizeof(san_flag), "-fsanitize=%s", san_env)
                   < (int)sizeof(san_flag)) {
            argv[argc++] = san_flag;
            argv[argc++] = (char *)"-fno-omit-frame-pointer";
        }
    }
    argv[argc++] = (char *)"-o";
    argv[argc++] = (char *)out_path;
    argv[argc++] = (char *)c_path;

    if (!is_module) {
        if (resolve_bnds_inputs(ctx, bnds_spec, default_lib,
                                extra_inputs, 32u, &extra_count, res) != 0) {
            return -1;
        }
        (void)resolve_bnddir_inputs(ctx, bnddir_spec, extra_inputs, 32u,
                                    &extra_count);
        for (i = 0; i < extra_count && argc + 4u < 120u; i++) {
            argv[argc++] = extra_inputs[i];
        }
        if (extra_count > 0u && strstr(cc, "tcc") == NULL && argc + 2u < 126u) {
            argv[argc++] = (char *)"-Wl,-rpath,$ORIGIN";
        }
        if (rpath_dir != NULL && rpath_dir[0] != '\0'
                && strstr(cc, "tcc") == NULL
                && snprintf(rpath_flag, sizeof(rpath_flag), "-Wl,-rpath,%s",
                            rpath_dir) < (int)sizeof(rpath_flag)) {
            argv[argc++] = rpath_flag;
        }
        if (strstr(cc, "tcc") == NULL) {
            for (i = 0; i < extra_count && extra_rpath_count < 16u
                    && argc + 2u < 126u; i++) {
                const char *sl = strrchr(extra_inputs[i], '/');
                if (sl != NULL && sl > extra_inputs[i]) {
                    char dirbuf[PATH_MAX];
                    size_t dlen = (size_t)(sl - extra_inputs[i]);
                    if (dlen < sizeof(dirbuf)) {
                        memcpy(dirbuf, extra_inputs[i], dlen);
                        dirbuf[dlen] = '\0';
                        if ((rpath_dir == NULL || strcmp(dirbuf, rpath_dir) != 0)
                                && snprintf(extra_rpaths[extra_rpath_count],
                                            sizeof(extra_rpaths[0]),
                                            "-Wl,-rpath,%s", dirbuf)
                                   < (int)sizeof(extra_rpaths[0])) {
                            argv[argc++] = extra_rpaths[extra_rpath_count++];
                        }
                    }
                }
            }
        }
    }
    argv[argc] = NULL;

    if (ctx->dry_run) {
        return 0;
    }
    return run_compiler(argv, orig_src, res);
}

static int c_source_has_main_args(const char *src)
{
    const char *p = src;
    while ((p = strstr(p, "main")) != NULL) {
        if ((p == src || !isalnum((unsigned char)p[-1]))
                && !isalnum((unsigned char)p[4])) {
            const char *q = p + 4;
            while (*q != '\0' && isspace((unsigned char)*q)) {
                q++;
            }
            if (*q == '(') {
                const char *close = strchr(q, ')');
                if (close != NULL) {
                    const char *r = q + 1;
                    while (r < close && isspace((unsigned char)*r)) {
                        r++;
                    }
                    if (r < close && strncmp(r, "void", 4) != 0) {
                        return 1;
                    }
                }
            }
        }
        p += 4;
    }
    return 0;
}

static int cmd_crtbndc(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                       IbmiBuildResult *res)
{
    const char *pgm_raw = ibmi_build_cl_get(p, "PGM");
    const char *bnddir = ibmi_build_cl_get(p, "BNDDIR");
    const char *define = ibmi_build_cl_get(p, "DEFINE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], src_path[PATH_MAX], out_path[PATH_MAX];
    char fn[64], err[256];
    char *src_text = NULL;
    int rc;

    if (pgm_raw == NULL
            || ibmi_build_split_qual(pgm_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTBNDC requires PGM(lib/name)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*PGM");

    if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "CZM0613", 30, 0, NULL, "%s", err);
    }
    if (read_text_file(src_path, &src_text, NULL, err, sizeof(err)) != 0) {
        return res_fail(res, "CZM0613", 30, 0, src_path, "%s", err);
    }
    if (snprintf(fn, sizeof(fn), "%s.pgm.so", obj) >= (int)sizeof(fn)
            || path_join2(out_path, sizeof(out_path), lib_dir, fn) != 0) {
        free(src_text);
        return res_fail(res, "CZM0613", 30, 0, src_path, "output path too long");
    }

    if (strstr(src_text, "ibmi_pgm_main") != NULL) {
        free(src_text);
        rc = compile_c_source(ctx, src_path, src_path, out_path, 0,
                              bnddir, ibmi_build_cl_get(p, "BNDSRVPGM"),
                              define, resolved_lib, lib_dir, res);
    } else {
        /* Wrap standard C main() into ibmi_pgm_main() */
        char tmpdir[PATH_MAX], wrap_path[PATH_MAX], abs_src[PATH_MAX];
        StrBuf sb;
        int has_args = c_source_has_main_args(src_text);
        free(src_text);

        if (make_abs_path(src_path, abs_src, sizeof(abs_src)) != 0) {
            (void)copy_str(abs_src, sizeof(abs_src), src_path);
        }
        if (make_temp_dir(tmpdir, sizeof(tmpdir), err, sizeof(err)) != 0
                || path_join2(wrap_path, sizeof(wrap_path), tmpdir, "wrap.c") != 0) {
            return res_fail(res, "CZM0099", 40, 0, src_path, "%s", err);
        }
        sb_init(&sb);
        sb_append(&sb, "#define _POSIX_C_SOURCE 200809L\n");
        sb_append(&sb, "#include \"ibmi_job.h\"\n");
        sb_append(&sb, "#define main _ibmi_wrapped_user_main\n");
        sb_append(&sb, "#include ");
        sb_append_c_string(&sb, abs_src);
        sb_append(&sb, "\n#undef main\n");
        sb_append(&sb, "int ibmi_pgm_main(IbmiJob *job, IbmiCallArg *args, "
                       "size_t n_args, char *err, size_t err_size) {\n");
        sb_append(&sb, "    (void)job; (void)args; (void)n_args; "
                       "(void)err; (void)err_size;\n");
        if (has_args) {
            sb_append(&sb, "    char *argv_w[2] = { ");
            sb_append_c_string(&sb, obj);
            sb_append(&sb, ", NULL };\n");
            sb_append(&sb, "    return _ibmi_wrapped_user_main(1, argv_w);\n");
        } else {
            sb_append(&sb, "    return _ibmi_wrapped_user_main();\n");
        }
        sb_append(&sb, "}\n");
        if (sb.oom || write_file_atomic(wrap_path, sb.data, sb.len,
                                        err, sizeof(err)) != 0) {
            sb_free(&sb);
            (void)unlink(wrap_path);
            (void)rmdir(tmpdir);
            return res_fail(res, "CZM0099", 40, 0, src_path, "%s",
                            sb.oom ? "out of memory" : err);
        }
        sb_free(&sb);
        rc = compile_c_source(ctx, wrap_path, src_path, out_path, 0,
                              bnddir, ibmi_build_cl_get(p, "BNDSRVPGM"),
                              define, resolved_lib, lib_dir, res);
        (void)unlink(wrap_path);
        (void)rmdir(tmpdir);
    }
    if (rc != 0) {
        return -1;
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), out_path);
    snprintf(res->summary, sizeof(res->summary),
             "Program %s created in library %s", obj, resolved_lib);
    res->rc = 0;
    return 0;
}

static int cmd_crtcmod(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                       IbmiBuildResult *res)
{
    const char *mod_raw = ibmi_build_cl_get(p, "MODULE");
    const char *define = ibmi_build_cl_get(p, "DEFINE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], src_path[PATH_MAX], out_path[PATH_MAX];
    char fn[64], err[256];

    if (mod_raw == NULL
            || ibmi_build_split_qual(mod_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTCMOD requires MODULE(lib/name)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*MODULE");

    if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "CZM0613", 30, 0, NULL, "%s", err);
    }
    if (snprintf(fn, sizeof(fn), "%s.module.o", obj) >= (int)sizeof(fn)
            || path_join2(out_path, sizeof(out_path), lib_dir, fn) != 0) {
        return res_fail(res, "CZM0613", 30, 0, src_path, "output path too long");
    }
    if (compile_c_source(ctx, src_path, src_path, out_path, 1,
                         NULL, NULL, define, resolved_lib, NULL, res) != 0) {
        return -1;
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), out_path);
    snprintf(res->summary, sizeof(res->summary),
             "Module %s created in library %s", obj, resolved_lib);
    res->rc = 0;
    return 0;
}

static int parse_bnd_exports(const char *bnd_path, StrBuf *ver_script,
                             size_t *sym_count_out, char *err, size_t err_size)
{
    char *text = NULL;
    const char *p;
    size_t count = 0;

    if (read_text_file(bnd_path, &text, NULL, err, err_size) != 0) {
        return -1;
    }
    sb_append(ver_script, "{\n  global:\n");
    p = text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = nl != NULL ? (size_t)(nl - p) : strlen(p);
        char line[512];
        if (len > 0 && len < sizeof(line)) {
            const char *sym_kw;
            memcpy(line, p, len);
            line[len] = '\0';
            trim_inplace(line);
            if (starts_with_ci(line, "EXPORT")
                    && (sym_kw = strstr(line, "SYMBOL")) != NULL) {
                const char *lp = strchr(sym_kw, '(');
                const char *rp = lp != NULL ? strchr(lp + 1, ')') : NULL;
                if (lp != NULL && rp != NULL && rp > lp + 1) {
                    char sym[128];
                    size_t slen = (size_t)(rp - (lp + 1));
                    if (slen < sizeof(sym)) {
                        memcpy(sym, lp + 1, slen);
                        sym[slen] = '\0';
                        trim_inplace(sym);
                        slen = strlen(sym);
                        if (slen >= 2u
                                && ((sym[0] == '\'' && sym[slen - 1u] == '\'')
                                    || (sym[0] == '"' && sym[slen - 1u] == '"'))) {
                            memmove(sym, sym + 1, slen - 2u);
                            sym[slen - 2u] = '\0';
                        }
                        if (sym[0] != '\0') {
                            sb_printf(ver_script, "    %s;\n", sym);
                            if (!starts_with_ci(sym, "ibmi_proc_")) {
                                char usym[128];
                                upper_copy_trunc(sym, usym, sizeof(usym));
                                sb_printf(ver_script, "    ibmi_proc_%s;\n", usym);
                            }
                            count++;
                        }
                    }
                }
            }
        }
        if (nl == NULL) {
            break;
        }
        p = nl + 1;
    }
    free(text);
    sb_append(ver_script, "  local:\n    *;\n};\n");
    if (sym_count_out != NULL) {
        *sym_count_out = count;
    }
    return ver_script->oom ? -1 : 0;
}

static int link_ile_object(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                           int is_srvpgm, IbmiBuildResult *res)
{
    const char *target_raw = ibmi_build_cl_get(p, is_srvpgm ? "SRVPGM" : "PGM");
    const char *mod_raw = ibmi_build_cl_get(p, "MODULE");
    const char *bnds_raw = ibmi_build_cl_get(p, "BNDSRVPGM");
    const char *bnddir_raw = ibmi_build_cl_get(p, "BNDDIR");
    const char *export_raw = is_srvpgm ? ibmi_build_cl_get(p, "EXPORT") : NULL;
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], out_path[PATH_MAX], cc[PATH_MAX];
    char rpath_flag[PATH_MAX + 16];
    char inputs[48][PATH_MAX];
    size_t ninputs = 0, i;
    char items[16][256];
    size_t nitems = 0;
    char *argv[80];
    size_t argc = 0;
    char tmpdir[PATH_MAX], ver_path[PATH_MAX], ver_flag[PATH_MAX + 32];
    int has_ver = 0;
    char fn[64], err[256];

    tmpdir[0] = '\0';
    ver_path[0] = '\0';

    if (target_raw == NULL
            || ibmi_build_split_qual(target_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "%s requires %s(lib/name)",
                        is_srvpgm ? "CRTSRVPGM" : "CRTPGM",
                        is_srvpgm ? "SRVPGM" : "PGM");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type),
                   is_srvpgm ? "*SRVPGM" : "*PGM");

    /* Resolve MODULE(...) list */
    if (mod_raw == NULL || mod_raw[0] == '\0'
            || eq_ci(mod_raw, "*PGM") || eq_ci(mod_raw, "*SRVPGM")) {
        (void)copy_str(items[0], sizeof(items[0]), obj);
        nitems = 1;
    } else if (ibmi_build_split_list(mod_raw, items, 16u, &nitems) != 0
               || nitems == 0) {
        return res_fail(res, "CPD5D02", 30, 0, NULL,
                        "invalid MODULE(%s)", mod_raw);
    }
    for (i = 0; i < nitems && ninputs < 48u; i++) {
        char mlib[32], mname[32], mdir[PATH_MAX], mpath[PATH_MAX], mfn[64];
        if (eq_ci(items[i], "*PGM") || eq_ci(items[i], "*SRVPGM")) {
            mlib[0] = '\0';
            (void)copy_str(mname, sizeof(mname), obj);
        } else if (ibmi_build_split_qual(items[i], mlib, sizeof(mlib),
                                         mname, sizeof(mname)) != 0) {
            return res_fail(res, "CPD5D02", 30, 0, NULL,
                            "invalid module name '%s'", items[i]);
        }
        if (resolve_lib_dir(ctx, mlib[0] ? mlib : resolved_lib, NULL, 0,
                            mdir, sizeof(mdir), err, sizeof(err)) != 0) {
            return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
        }
        if (snprintf(mfn, sizeof(mfn), "%s.module.o", mname) >= (int)sizeof(mfn)
                || path_join2(mpath, sizeof(mpath), mdir, mfn) != 0
                || !file_exists(mpath)) {
            return res_fail(res, "CPD5D02", 30, 0, mpath,
                            "Module %s not found (%s)", mname, mpath);
        }
        (void)copy_str(inputs[ninputs++], PATH_MAX, mpath);
    }

    /* Resolve BNDSRVPGM(...) */
    if (resolve_bnds_inputs(ctx, bnds_raw, resolved_lib,
                            inputs, 48u, &ninputs, res) != 0) {
        return -1;
    }

    /* Resolve BNDDIR(...) */
    (void)resolve_bnddir_inputs(ctx, bnddir_raw, inputs, 48u, &ninputs);

    if (detect_cc(ctx, cc, sizeof(cc), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF5D05", 40, 0, NULL, "%s", err);
    }

    /* Handle CRTSRVPGM EXPORT(*SRCFILE) binder language */
    if (is_srvpgm && export_raw != NULL && eq_ci(export_raw, "*SRCFILE")) {
        char bnd_path[PATH_MAX];
        StrBuf vsb;
        size_t nsyms = 0;
        if (resolve_source_path(ctx, p, obj, bnd_path, sizeof(bnd_path),
                                err, sizeof(err)) != 0) {
            return res_fail(res, "CPD5D0B", 30, 0, NULL, "%s", err);
        }
        sb_init(&vsb);
        if (parse_bnd_exports(bnd_path, &vsb, &nsyms, err, sizeof(err)) != 0
                || nsyms == 0) {
            sb_free(&vsb);
            return res_fail(res, "CPD5D0B", 30, 0, bnd_path,
                            nsyms == 0 ? "binder source contains no EXPORT SYMBOL entries"
                                       : err);
        }
        if (strstr(cc, "tcc") == NULL) {
            if (make_temp_dir(tmpdir, sizeof(tmpdir), err, sizeof(err)) != 0
                    || path_join2(ver_path, sizeof(ver_path), tmpdir, "exp.ver") != 0
                    || write_file_atomic(ver_path, vsb.data, vsb.len,
                                         err, sizeof(err)) != 0) {
                sb_free(&vsb);
                if (ver_path[0]) (void)unlink(ver_path);
                if (tmpdir[0]) (void)rmdir(tmpdir);
                return res_fail(res, "CPF5D05", 40, 0, bnd_path, "%s", err);
            }
            has_ver = 1;
        }
        sb_free(&vsb);
    }

    if (snprintf(fn, sizeof(fn), "%s%s", obj,
                 is_srvpgm ? ".srvpgm.so" : ".pgm.so") >= (int)sizeof(fn)
            || path_join2(out_path, sizeof(out_path), lib_dir, fn) != 0) {
        if (has_ver) { (void)unlink(ver_path); (void)rmdir(tmpdir); }
        return res_fail(res, "CPF5D05", 30, 0, NULL, "output path too long");
    }

    argv[argc++] = cc;
    argv[argc++] = (char *)"-shared";
    argv[argc++] = (char *)"-fPIC";
    argv[argc++] = (char *)"-o";
    argv[argc++] = out_path;
    for (i = 0; i < ninputs && argc + 4u < 80u; i++) {
        argv[argc++] = inputs[i];
    }
    if (has_ver && snprintf(ver_flag, sizeof(ver_flag),
                            "-Wl,--version-script=%s", ver_path)
                   < (int)sizeof(ver_flag)) {
        argv[argc++] = ver_flag;
    }
    if (strstr(cc, "tcc") == NULL
            && snprintf(rpath_flag, sizeof(rpath_flag), "-Wl,-rpath,%s",
                        lib_dir) < (int)sizeof(rpath_flag)) {
        argv[argc++] = rpath_flag;
    }
    argv[argc] = NULL;

    if (!ctx->dry_run && run_compiler(argv, obj, res) != 0) {
        if (has_ver) { (void)unlink(ver_path); (void)rmdir(tmpdir); }
        return -1;
    }
    if (has_ver) {
        (void)unlink(ver_path);
        (void)rmdir(tmpdir);
    }
    (void)copy_str(res->output_path, sizeof(res->output_path), out_path);
    snprintf(res->summary, sizeof(res->summary),
             "%s %s created in library %s (%zu input(s))",
             is_srvpgm ? "Service program" : "Program",
             obj, resolved_lib, ninputs);
    res->rc = 0;
    return 0;
}

static int cmd_crtpgm(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    return link_ile_object(ctx, p, 0, res);
}

static int cmd_crtsrvpgm(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    return link_ile_object(ctx, p, 1, res);
}

/* =========================================================================
 * Section 7: Portable CLLE Compiler (CRTBNDCL/CRTCLMOD) & CL Script Runner
 * ========================================================================= */

#define CL_MAX_STMTS 1024u
#define CL_MAX_VARS  128u

typedef struct {
    unsigned line;
    char label[32];
    char text[2048];
} ClStmt;

typedef enum {
    CL_VAR_CHAR = 1,
    CL_VAR_DEC  = 2,
    CL_VAR_LGL  = 3,
    CL_VAR_INT  = 4,
    CL_VAR_UINT = 5
} ClVarKind;

typedef struct {
    char name[32];
    ClVarKind kind;
    unsigned len;
    unsigned dec;
    int param_idx;
    int def_base_idx;
    unsigned def_pos;
    char def_base_name[32];
    char init_val[512];
} ClVarSpec;

static int cl_split_statements(const char *src, ClStmt **out_stmts,
                               size_t *out_count, char *err, size_t err_size)
{
    ClStmt *stmts;
    size_t count = 0;
    const char *p = src;
    unsigned cur_line = 1u;
    int in_comment = 0;
    StrBuf cur;
    unsigned stmt_line = 0;
    int continuing = 0;
    int strip_next_lead = 0;

    *out_stmts = NULL;
    *out_count = 0;
    stmts = (ClStmt *)calloc(CL_MAX_STMTS, sizeof(*stmts));
    if (stmts == NULL) {
        seterr(err, err_size, "out of memory splitting CL source");
        return -1;
    }
    sb_init(&cur);

    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t raw_len = nl != NULL ? (size_t)(nl - p) : strlen(p);
        char line_buf[2048];
        size_t out_len = 0, i = 0;
        int in_q = 0;

        if (raw_len > 0 && p[raw_len - 1u] == '\r') {
            raw_len--;
        }
        /* Strip block comments while tracking string quotes */
        while (i < raw_len) {
            if (in_comment) {
                if (i + 1u < raw_len && p[i] == '*' && p[i + 1u] == '/') {
                    in_comment = 0;
                    i += 2u;
                } else {
                    i++;
                }
                continue;
            }
            if (!in_q && i + 1u < raw_len && p[i] == '/' && p[i + 1u] == '*'
                    && (i == 0u || isspace((unsigned char)p[i - 1u]))) {
                in_comment = 1;
                i += 2u;
                continue;
            }
            if (p[i] == '\'') {
                in_q = !in_q;
            }
            if (out_len + 1u < sizeof(line_buf)) {
                line_buf[out_len++] = p[i];
            }
            i++;
        }
        line_buf[out_len] = '\0';

        /* Trim trailing spaces */
        while (out_len > 0 && isspace((unsigned char)line_buf[out_len - 1u])) {
            line_buf[--out_len] = '\0';
        }
        if (strip_next_lead) {
            size_t s = 0;
            while (s < out_len && isspace((unsigned char)line_buf[s])) {
                s++;
            }
            if (s > 0) {
                memmove(line_buf, line_buf + s, out_len - s + 1u);
                out_len -= s;
            }
        }
        strip_next_lead = 0;

        if (out_len > 0) {
            int cont_plus = 0, cont_minus = 0;
            int depth = 0;
            size_t k;

            if (cur.len == 0) {
                stmt_line = cur_line;
                trim_inplace(line_buf);
                out_len = strlen(line_buf);
            }
            if (out_len > 0 && (line_buf[out_len - 1u] == '+'
                                || line_buf[out_len - 1u] == '-')) {
                /* Verify trailing +/- is outside single quotes */
                int qf = 0;
                for (k = 0; k + 1u < out_len; k++) {
                    if (line_buf[k] == '\'') {
                        qf = !qf;
                    }
                }
                if (!qf) {
                    cont_plus = (line_buf[out_len - 1u] == '+');
                    cont_minus = (line_buf[out_len - 1u] == '-');
                    line_buf[--out_len] = '\0';
                }
            }
            if (cur.len > 0 && !continuing) {
                sb_append_n(&cur, " ", 1u);
            }
            sb_append_n(&cur, line_buf, out_len);

            /* Check balanced parens across accumulated statement */
            in_q = 0;
            for (k = 0; k < cur.len; k++) {
                if (cur.data[k] == '\'') {
                    in_q = !in_q;
                } else if (!in_q) {
                    if (cur.data[k] == '(') {
                        depth++;
                    } else if (cur.data[k] == ')') {
                        depth--;
                    }
                }
            }

            if (cont_plus || cont_minus || depth > 0) {
                continuing = 1;
                strip_next_lead = cont_plus ? 1 : 0;
            } else {
                continuing = 0;
                if (cur.len > 0) {
                    if (count >= CL_MAX_STMTS) {
                        sb_free(&cur);
                        free(stmts);
                        seterr(err, err_size, "CL source exceeds %u statements",
                               (unsigned)CL_MAX_STMTS);
                        return -1;
                    }
                    if (cur.len >= sizeof(stmts[count].text)) {
                        sb_free(&cur);
                        free(stmts);
                        seterr(err, err_size, "line %u: CL statement too long",
                               stmt_line);
                        return -1;
                    }
                    stmts[count].line = stmt_line;
                    memcpy(stmts[count].text, cur.data, cur.len + 1u);
                    trim_inplace(stmts[count].text);
                    if (stmts[count].text[0] != '\0') {
                        count++;
                    }
                    cur.len = 0;
                    cur.data[0] = '\0';
                }
            }
        }

        if (nl == NULL) {
            break;
        }
        p = nl + 1;
        cur_line++;
    }

    if (in_comment) {
        sb_free(&cur);
        free(stmts);
        seterr(err, err_size, "unterminated /* comment in CL source");
        return -1;
    }
    if (cur.len > 0) {
        if (count >= CL_MAX_STMTS || cur.len >= sizeof(stmts[count].text)) {
            sb_free(&cur);
            free(stmts);
            seterr(err, err_size, "CL statement overflow");
            return -1;
        }
        stmts[count].line = stmt_line;
        memcpy(stmts[count].text, cur.data, cur.len + 1u);
        trim_inplace(stmts[count].text);
        if (stmts[count].text[0] != '\0') {
            count++;
        }
    }
    sb_free(&cur);
    *out_stmts = stmts;
    *out_count = count;
    return 0;
}

static int cl_clean_var_name(const char *raw, char *out, size_t cap)
{
    const char *s = raw;
    if (s == NULL || s[0] == '\0') {
        return -1;
    }
    if (*s == '&') {
        s++;
    }
    if (*s == '\0' || !cl_is_ident_start(*s)) {
        return -1;
    }
    {
        const char *q = s;
        while (*q != '\0') {
            if (!cl_is_ident_char(*q)) {
                return -1;
            }
            q++;
        }
    }
    return upper_copy(s, out, cap);
}

static int cl_find_var(const ClVarSpec *vars, size_t nvars, const char *name)
{
    size_t i;
    for (i = 0; i < nvars; i++) {
        if (eq_ci(vars[i].name, name)) {
            return (int)i;
        }
    }
    return -1;
}

static int cl_is_known_stmt(const char *cmd)
{
    const char *p;
    if (cmd == NULL || cmd[0] == '\0') {
        return 0;
    }
    /* Accept all built-in CL build/control commands plus valid IBM i *CMD names
     * (1..10 identifier chars, optional lib/cmd prefix) for QCMDEXC/script routing. */
    if (ibmi_build_is_command(cmd)) {
        return 1;
    }
    p = cmd;
    if (!cl_is_ident_start(*p)) {
        return 0;
    }
    while (*p != '\0') {
        if (!cl_is_ident_char(*p) && *p != '/') {
            return 0;
        }
        p++;
    }
    return 1;
}

/* Evaluate a simple CL expression (literals, &VAR, *CAT, *BCAT, *TCAT, ||)
 * against runtime variable values. */
static int cl_eval_expr_runtime(const char *expr, const ClVarSpec *vars,
                                const char vals[][512], size_t nvars,
                                char *out, size_t out_cap)
{
    const char *p = expr;
    StrBuf acc;
    int pending_op = 0; /* 0=none, 1=*CAT, 2=*TCAT, 3=*BCAT */

    if (out_cap == 0) {
        return -1;
    }
    out[0] = '\0';
    if (expr == NULL) {
        return 0;
    }
    sb_init(&acc);
    while (*p != '\0') {
        char part[512];
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (*p == '(' || *p == ')') {
            p++;
            continue;
        }
        if (starts_with_ci(p, "*TCAT") && !cl_is_ident_char(p[5])) {
            pending_op = 2;
            p += 5;
            continue;
        }
        if (starts_with_ci(p, "*BCAT") && !cl_is_ident_char(p[5])) {
            pending_op = 3;
            p += 5;
            continue;
        }
        if (starts_with_ci(p, "*CAT") && !cl_is_ident_char(p[4])) {
            pending_op = 1;
            p += 4;
            continue;
        }
        if (p[0] == '|' && p[1] == '<') {
            pending_op = 2;
            p += 2;
            continue;
        }
        if (p[0] == '|' && p[1] == '>') {
            pending_op = 3;
            p += 2;
            continue;
        }
        if (p[0] == '|' && p[1] == '|') {
            pending_op = 1;
            p += 2;
            continue;
        }

        part[0] = '\0';
        if (*p == '\'') {
            char qerr[64];
            if (cl_read_quoted(&p, part, sizeof(part), qerr, sizeof(qerr)) != 0) {
                sb_free(&acc);
                return -1;
            }
        } else if (*p == '&') {
            char vn[32];
            size_t vl = 0;
            int idx;
            p++;
            while (cl_is_ident_char(*p) && vl + 1u < sizeof(vn)) {
                vn[vl++] = (char)toupper((unsigned char)*p++);
            }
            vn[vl] = '\0';
            idx = cl_find_var(vars, nvars, vn);
            if (idx >= 0) {
                (void)copy_str(part, sizeof(part), vals[idx]);
            }
        } else {
            size_t vl = 0;
            while (*p != '\0' && !isspace((unsigned char)*p)
                    && *p != '(' && *p != ')') {
                if (vl + 1u < sizeof(part)) {
                    part[vl++] = *p;
                }
                p++;
            }
            part[vl] = '\0';
        }

        if (pending_op == 2 || pending_op == 3) {
            while (acc.len > 0 && acc.data[acc.len - 1u] == ' ') {
                acc.data[--acc.len] = '\0';
            }
            if (pending_op == 3 && acc.len > 0 && part[0] != '\0') {
                sb_append_n(&acc, " ", 1u);
            }
        }
        sb_append(&acc, part);
        pending_op = 0;
    }

    if (acc.oom) {
        sb_free(&acc);
        return -1;
    }
    (void)snprintf(out, out_cap, "%s", acc.data != NULL ? acc.data : "");
    sb_free(&acc);
    return 0;
}

static int cl_subst_command(const char *cmd_tmpl, const ClVarSpec *vars,
                            const char vals[][512], size_t nvars,
                            char *out, size_t out_cap)
{
    StrBuf sb;
    const char *p = cmd_tmpl;
    int in_q = 0;

    sb_init(&sb);
    while (*p != '\0') {
        if (*p == '\'') {
            in_q = !in_q;
            sb_append_n(&sb, p, 1u);
            p++;
            continue;
        }
        if (!in_q && *p == '&' && cl_is_ident_start(p[1])) {
            char vn[32];
            size_t vl = 0;
            int idx;
            const char *q = p + 1;
            while (cl_is_ident_char(*q) && vl + 1u < sizeof(vn)) {
                vn[vl++] = (char)toupper((unsigned char)*q++);
            }
            vn[vl] = '\0';
            idx = cl_find_var(vars, nvars, vn);
            if (idx >= 0) {
                char trimmed[512];
                (void)copy_str(trimmed, sizeof(trimmed), vals[idx]);
                trim_inplace(trimmed);
                sb_append(&sb, trimmed);
                p = q;
                continue;
            }
        }
        sb_append_n(&sb, p, 1u);
        p++;
    }
    if (sb.oom || (sb.data != NULL && sb.len >= out_cap)) {
        sb_free(&sb);
        return -1;
    }
    (void)copy_str(out, out_cap, sb.data != NULL ? sb.data : "");
    sb_free(&sb);
    return 0;
}

static int cl_msgid_matches(const char *pattern_list, const char *actual)
{
    char items[16][256];
    size_t n = 0, i;
    if (pattern_list == NULL || pattern_list[0] == '\0') {
        return 0;
    }
    if (ibmi_build_split_list(pattern_list, items, 16u, &n) != 0) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        const char *pat = items[i];
        size_t plen = strlen(pat);
        if (eq_ci(pat, "CPF0000") || eq_ci(pat, "*ALL")) {
            return 1;
        }
        if (actual != NULL && eq_ci(pat, actual)) {
            return 1;
        }
        /* IBM i generic prefix match: e.g. CPF2100 matches CPF21xx */
        if (actual != NULL && plen == 7u && strlen(actual) == 7u) {
            if (pat[5] == '0' && pat[6] == '0'
                    && strncasecmp(pat, actual, 5u) == 0) {
                return 1;
            }
            if (pat[3] == '0' && pat[4] == '0' && pat[5] == '0' && pat[6] == '0'
                    && strncasecmp(pat, actual, 3u) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int cl_exec_single_runtime(IbmiBuildCtx *ctx, const char *stmt_text,
                                  ClVarSpec *vars, char vals[][512],
                                  size_t *nvars, IbmiBuildResult *step_res)
{
    char expanded[2048];
    IbmiBuildClParsed parsed;
    char err[256];

    memset(step_res, 0, sizeof(*step_res));

    /* Parse raw first to detect DCL/CHGVAR before variable substitution */
    if (ibmi_build_parse_cl(stmt_text, &parsed, err, sizeof(err)) != 0) {
        return res_fail(step_res, "CPD0013", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(step_res->command, sizeof(step_res->command), parsed.command);

    if (eq_ci(parsed.command, "PGM") || eq_ci(parsed.command, "ENDPGM")
            || eq_ci(parsed.command, "RETURN")
            || eq_ci(parsed.command, "MONMSG")) {
        step_res->rc = 0;
        return 0;
    }
    if (eq_ci(parsed.command, "DCL")) {
        const char *vraw = ibmi_build_cl_get(&parsed, "VAR");
        const char *traw = ibmi_build_cl_get(&parsed, "TYPE");
        const char *lraw = ibmi_build_cl_get(&parsed, "LEN");
        const char *valr = ibmi_build_cl_get(&parsed, "VALUE");
        char vname[32];
        int idx;
        if (vraw == NULL || cl_clean_var_name(vraw, vname, sizeof(vname)) != 0) {
            return res_fail(step_res, "CPD0043", 30, 0, NULL,
                            "DCL requires valid VAR(&name)");
        }
        idx = cl_find_var(vars, *nvars, vname);
        if (idx < 0) {
            if (*nvars >= CL_MAX_VARS) {
                return res_fail(step_res, "CPD0099", 30, 0, NULL,
                                "too many CL variables");
            }
            idx = (int)(*nvars)++;
            memset(&vars[idx], 0, sizeof(vars[idx]));
            (void)copy_str(vars[idx].name, sizeof(vars[idx].name), vname);
            vars[idx].param_idx = -1;
        }
        vars[idx].kind = (traw != NULL && eq_ci(traw, "*DEC")) ? CL_VAR_DEC
                       : (traw != NULL && eq_ci(traw, "*LGL")) ? CL_VAR_LGL
                       : CL_VAR_CHAR;
        vars[idx].len = (lraw != NULL && lraw[0])
                      ? (unsigned)strtoul(lraw, NULL, 10) : 32u;
        vals[idx][0] = '\0';
        if (valr != NULL) {
            (void)copy_str(vals[idx], 512u, valr);
        }
        step_res->rc = 0;
        return 0;
    }
    if (eq_ci(parsed.command, "CHGVAR")) {
        const char *vraw = ibmi_build_cl_get(&parsed, "VAR");
        const char *valr = ibmi_build_cl_get(&parsed, "VALUE");
        char vname[32];
        int idx;
        if (vraw == NULL || valr == NULL
                || cl_clean_var_name(vraw, vname, sizeof(vname)) != 0) {
            return res_fail(step_res, "CPD0043", 30, 0, NULL,
                            "CHGVAR requires VAR(&name) and VALUE(...)");
        }
        idx = cl_find_var(vars, *nvars, vname);
        if (idx < 0) {
            return res_fail(step_res, "CPD0712", 30, 0, NULL,
                            "CL variable &%s not declared", vname);
        }
        if (cl_eval_expr_runtime(valr, vars, vals, *nvars,
                                 vals[idx], 512u) != 0) {
            return res_fail(step_res, "CPD0712", 30, 0, NULL,
                            "failed to evaluate CHGVAR VALUE(%s)", valr);
        }
        step_res->rc = 0;
        return 0;
    }

    /* Substitute &VARs for all other commands */
    if (cl_subst_command(stmt_text, vars, vals, *nvars,
                         expanded, sizeof(expanded)) != 0) {
        return res_fail(step_res, "CPD0013", 30, 0, NULL,
                        "CL variable substitution overflow");
    }
    if (ibmi_build_parse_cl(expanded, &parsed, err, sizeof(err)) != 0) {
        return res_fail(step_res, "CPD0013", 30, 0, NULL, "%s", err);
    }

    if (ibmi_build_is_command(parsed.command)) {
        return ibmi_build_exec_cl(ctx, expanded, step_res);
    }

    if (eq_ci(parsed.command, "CHGCURLIB")) {
        const char *cl = ibmi_build_cl_get(&parsed, "CURLIB");
        if (cl == NULL && parsed.param_count > 0) {
            cl = parsed.params[0].value;
        }
        if (cl == NULL || cl[0] == '\0') {
            return res_fail(step_res, "CPD0043", 30, 0, NULL,
                            "CHGCURLIB requires CURLIB(lib)");
        }
        ibmi_job_set_curlib(ctx->job, eq_ci(cl, "*CRTDFT") ? "" : cl);
        snprintf(step_res->summary, sizeof(step_res->summary),
                 "Current library changed to %.32s", cl);
        step_res->rc = 0;
        return 0;
    }
    if (eq_ci(parsed.command, "CHGLIBL") || eq_ci(parsed.command, "ADDLIBLE")) {
        const char *cl = ibmi_build_cl_get(&parsed, "CURLIB");
        const char *lib_raw = ibmi_build_cl_get(&parsed,
                                eq_ci(parsed.command, "ADDLIBLE") ? "LIB" : "LIBL");
        if (cl != NULL && cl[0] != '\0' && !eq_ci(cl, "*SAME")) {
            ibmi_job_set_curlib(ctx->job, eq_ci(cl, "*CRTDFT") ? "" : cl);
        }
        if (lib_raw != NULL && lib_raw[0] != '\0' && !eq_ci(lib_raw, "*SAME")) {
            char libs[16][256];
            size_t nlibs = 0, i;
            char root[PATH_MAX];
            (void)find_lib_root(ctx, root, sizeof(root));
            if (ibmi_build_split_list(lib_raw, libs, 16u, &nlibs) == 0) {
                for (i = 0; i < nlibs; i++) {
                    char ldir[PATH_MAX], spec[PATH_MAX + 40];
                    if (!is_safe_cl_lib_ident(libs[i])) {
                        return res_fail(step_res, "CPD0074", 30, 0, NULL,
                                        "invalid library name '%s'", libs[i]);
                    }
                    if (path_join2(ldir, sizeof(ldir), root, libs[i]) == 0
                            && dir_exists(ldir)
                            && snprintf(spec, sizeof(spec), "%s=%s",
                                        libs[i], ldir) < (int)sizeof(spec)) {
                        (void)ibmi_job_add_lib(ctx->job, spec, err, sizeof(err));
                    }
                }
            }
        }
        snprintf(step_res->summary, sizeof(step_res->summary),
                 "%s completed", parsed.command);
        step_res->rc = 0;
        return 0;
    }
    if (eq_ci(parsed.command, "SNDPGMMSG")) {
        const char *msg = ibmi_build_cl_get(&parsed, "MSG");
        const char *msgid = ibmi_build_cl_get(&parsed, "MSGID");
        const char *msgdta = ibmi_build_cl_get(&parsed, "MSGDTA");
        const char *mtype = ibmi_build_cl_get(&parsed, "MSGTYPE");
        const char *body = (msg != NULL && msg[0]) ? msg
                         : (msgdta != NULL && msgdta[0]) ? msgdta
                         : (parsed.param_count > 0 ? parsed.params[0].value : "");
        size_t blen = strlen(body);
        if (blen > 255u) {
            blen = 255u;
        }
        (void)ibmi_msgq_send(&ctx->job->msgq,
                             (msgid != NULL && msgid[0]) ? msgid : "CPF9898",
                             "QCPFMSG", "QSYS",
                             (mtype != NULL && mtype[0]) ? mtype : "*INFO",
                             "*EXT", 0, (const uint8_t *)body, (uint32_t)blen,
                             NULL);
        snprintf(step_res->summary, sizeof(step_res->summary), "%.511s", body);
        step_res->rc = 0;
        return 0;
    }
    if (eq_ci(parsed.command, "CALL")) {
        const char *pgm_raw = ibmi_build_cl_get(&parsed, "PGM");
        const char *parm_raw = ibmi_build_cl_get(&parsed, "PARM");
        char plib[32], pobj[32];
        char pitems[16][256];
        IbmiCallArg cargs[16];
        size_t np = 0, i;

        if (pgm_raw == NULL && parsed.param_count > 0) {
            pgm_raw = parsed.params[0].value;
        }
        if (pgm_raw == NULL
                || ibmi_build_split_qual(pgm_raw, plib, sizeof(plib),
                                         pobj, sizeof(pobj)) != 0) {
            return res_fail(step_res, "CPD0043", 30, 0, NULL,
                            "CALL requires PGM(lib/name)");
        }
        if (parm_raw != NULL && parm_raw[0] != '\0') {
            if (ibmi_build_split_list(parm_raw, pitems, 16u, &np) != 0) {
                return res_fail(step_res, "CPD0043", 30, 0, NULL,
                                "invalid PARM(%s) in CALL", parm_raw);
            }
            for (i = 0; i < np; i++) {
                cargs[i].ptr = pitems[i];
                cargs[i].size = strlen(pitems[i]);
                cargs[i].flags = IBMI_ARG_INOUT;
            }
        }
        if (ibmi_job_call_native(ctx->job, plib[0] ? plib : NULL, pobj,
                                 np > 0 ? cargs : NULL, np,
                                 err, sizeof(err)) != 0) {
            return res_fail(step_res, "CPF0001", 30, 0, NULL, "%s", err);
        }
        snprintf(step_res->summary, sizeof(step_res->summary),
                 "CALL %s/%s completed", plib[0] ? plib : "*LIBL", pobj);
        step_res->rc = 0;
        return 0;
    }

    return res_fail(step_res, "CPD0030", 30, 0, NULL,
                    "Unsupported CL command '%s'", parsed.command);
}

int ibmi_build_exec_cl_script(IbmiBuildCtx *ctx, const char *script_text,
                              IbmiBuildResult *last_res,
                              void (*on_step)(const IbmiBuildResult *step, void *ud),
                              void *ud)
{
    ClStmt *stmts = NULL;
    size_t nstmts = 0, i;
    ClVarSpec vars[CL_MAX_VARS];
    char vals[CL_MAX_VARS][512];
    size_t nvars = 0;
    char global_monmsg[256];
    char err[256];
    IbmiBuildResult cur_res;

    memset(&cur_res, 0, sizeof(cur_res));
    memset(vars, 0, sizeof(vars));
    memset(vals, 0, sizeof(vals));
    global_monmsg[0] = '\0';

    if (ctx == NULL || ctx->job == NULL || script_text == NULL) {
        (void)res_fail(&cur_res, "CPF0001", 40, 0, NULL,
                       "NULL build context, job, or script text");
        if (last_res != NULL) {
            *last_res = cur_res;
        }
        return -1;
    }
    if (cl_split_statements(script_text, &stmts, &nstmts,
                            err, sizeof(err)) != 0) {
        (void)res_fail(&cur_res, "CPD0013", 30, 0, NULL, "%s", err);
        if (last_res != NULL) {
            *last_res = cur_res;
        }
        return -1;
    }

    for (i = 0; i < nstmts; i++) {
        IbmiBuildClParsed look;
        int rc;

        if (ibmi_build_parse_cl(stmts[i].text, &look, err, sizeof(err)) == 0) {
            if (eq_ci(look.command, "MONMSG")) {
                /* Program-level MONMSG placed right after PGM/DCL */
                const char *mid = ibmi_build_cl_get(&look, "MSGID");
                if (mid != NULL && mid[0] != '\0') {
                    (void)copy_str(global_monmsg, sizeof(global_monmsg), mid);
                }
                continue;
            }
            if (eq_ci(look.command, "RETURN") || eq_ci(look.command, "ENDPGM")) {
                break;
            }
        }

        rc = cl_exec_single_runtime(ctx, stmts[i].text, vars, vals, &nvars,
                                    &cur_res);
        if (rc != 0) {
            const char *actual_id = (cur_res.diag_count > 0)
                                  ? cur_res.diags[0].msgid : "CPF0001";
            int caught = 0;

            /* Check immediately following MONMSG statement(s) */
            while (i + 1u < nstmts) {
                IbmiBuildClParsed m;
                if (ibmi_build_parse_cl(stmts[i + 1u].text, &m,
                                        err, sizeof(err)) != 0
                        || !eq_ci(m.command, "MONMSG")) {
                    break;
                }
                i++;
                if (!caught) {
                    const char *mid = ibmi_build_cl_get(&m, "MSGID");
                    if (cl_msgid_matches(mid, actual_id)) {
                        const char *exec_cmd = ibmi_build_cl_get(&m, "EXEC");
                        caught = 1;
                        cur_res.rc = 0;
                        if (exec_cmd != NULL && exec_cmd[0] != '\0') {
                            IbmiBuildResult eres;
                            (void)cl_exec_single_runtime(ctx, exec_cmd,
                                                         vars, vals, &nvars,
                                                         &eres);
                        }
                    }
                }
            }
            if (!caught && global_monmsg[0] != '\0'
                    && cl_msgid_matches(global_monmsg, actual_id)) {
                caught = 1;
                cur_res.rc = 0;
            }
            if (!caught) {
                if (on_step != NULL) {
                    on_step(&cur_res, ud);
                }
                if (last_res != NULL) {
                    *last_res = cur_res;
                }
                free(stmts);
                return -1;
            }
        } else {
            /* Skip any attached MONMSG statements after a successful command */
            while (i + 1u < nstmts) {
                IbmiBuildClParsed m;
                if (ibmi_build_parse_cl(stmts[i + 1u].text, &m,
                                        err, sizeof(err)) != 0
                        || !eq_ci(m.command, "MONMSG")) {
                    break;
                }
                i++;
            }
        }
        if (on_step != NULL) {
            on_step(&cur_res, ud);
        }
    }

    free(stmts);
    if (last_res != NULL) {
        *last_res = cur_res;
    }
    return 0;
}

/* Strip leading "LABEL:" (outside quotes) from a CL statement into label_out. */
static void cl_strip_label(char *text, char *label_out, size_t label_cap)
{
    const char *p = text;
    char cand[64];
    size_t cl = 0u;
    label_out[0] = '\0';
    while (*p && isspace((unsigned char)*p)) p++;
    if (!cl_is_ident_start(*p)) return;
    while (*p && cl_is_ident_char(*p) && cl + 1u < sizeof(cand)) {
        cand[cl++] = (char)toupper((unsigned char)*p++);
    }
    cand[cl] = '\0';
    if (*p != ':') return;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    (void)copy_str(label_out, label_cap, cand);
    memmove(text, p, strlen(p) + 1u);
}

/* Resolve an INCLUDE SRCSTMF('name') relative to src_path or ctx->src_root. */
static int cl_find_include_file(const IbmiBuildCtx *ctx, const char *cur_path,
                                const char *inc_name, char *out, size_t cap)
{
    char cur_dir[PATH_MAX];
    const char *bases[6];
    size_t nb = 0u, bi, si;
    static const char *const subdirs[] = { "", "includes", "QCLSRC", "qclsrc", "src" };
    struct stat st;
    int confine = (ctx != NULL && ctx->confine_paths);
    const char *root = (ctx != NULL && ctx->src_root != NULL && ctx->src_root[0] != '\0')
                       ? ctx->src_root : NULL;
    if (inc_name == NULL || inc_name[0] == '\0') return -1;
    if (confine && root == NULL) return -1;
    if (inc_name[0] == '/' && stat(inc_name, &st) == 0 && S_ISREG(st.st_mode)) {
        if (confine && !path_is_within_root(root, inc_name, 1)) return -1;
        return copy_str(out, cap, inc_name);
    }
    cur_dir[0] = '\0';
    if (cur_path != NULL) {
        const char *sl = strrchr(cur_path, '/');
        if (sl != NULL && (size_t)(sl - cur_path) < sizeof(cur_dir)) {
            memcpy(cur_dir, cur_path, (size_t)(sl - cur_path));
            cur_dir[sl - cur_path] = '\0';
            if (!confine || path_is_within_root(root, cur_dir, 1)) {
                bases[nb++] = cur_dir;
            }
        }
    }
    if (root != NULL) {
        bases[nb++] = root;
    }
    if (!confine) {
        bases[nb++] = ".";
    }
    for (bi = 0u; bi < nb; bi++) {
        for (si = 0u; si < sizeof(subdirs) / sizeof(subdirs[0]); si++) {
            char cand[PATH_MAX];
            if (subdirs[si][0] == '\0') {
                if (snprintf(cand, sizeof(cand), "%s/%s", bases[bi], inc_name) >= (int)sizeof(cand)) continue;
            } else {
                if (snprintf(cand, sizeof(cand), "%s/%s/%s", bases[bi], subdirs[si], inc_name) >= (int)sizeof(cand)) continue;
            }
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
                if (confine && !path_is_within_root(root, cand, 1)) continue;
                return copy_str(out, cap, cand);
            }
        }
    }
    return -1;
}

static int cl_split_with_includes(const IbmiBuildCtx *ctx, const char *src_path,
                                  const char *src_text, unsigned depth,
                                  ClStmt *out_stmts, size_t *out_count,
                                  char *err, size_t err_size)
{
    ClStmt *raw = NULL;
    size_t nraw = 0u, i;
    if (depth > 8u) {
        seterr(err, err_size, "CL INCLUDE nesting depth exceeds 8");
        return -1;
    }
    if (cl_split_statements(src_text, &raw, &nraw, err, err_size) != 0) {
        return -1;
    }
    for (i = 0u; i < nraw; i++) {
        IbmiBuildClParsed p;
        char perr[128];
        cl_strip_label(raw[i].text, raw[i].label, sizeof(raw[i].label));
        if (raw[i].text[0] != '\0'
                && ibmi_build_parse_cl(raw[i].text, &p, perr, sizeof(perr)) == 0
                && eq_ci(p.command, "INCLUDE")) {
            const char *stmf = ibmi_build_cl_get(&p, "SRCSTMF");
            if (stmf == NULL && p.param_count > 0u) stmf = p.params[0].value;
            if (stmf != NULL && stmf[0] != '\0') {
                char inc_path[PATH_MAX];
                if (cl_find_include_file(ctx, src_path, stmf, inc_path, sizeof(inc_path)) == 0) {
                    char *inc_text = NULL;
                    if (read_text_file(inc_path, &inc_text, NULL, err, err_size) == 0) {
                        int irc = cl_split_with_includes(ctx, inc_path, inc_text, depth + 1u,
                                                         out_stmts, out_count, err, err_size);
                        free(inc_text);
                        if (irc != 0) {
                            free(raw);
                            return -1;
                        }
                        continue;
                    }
                }
            }
            continue;
        }
        if (*out_count >= CL_MAX_STMTS) {
            free(raw);
            seterr(err, err_size, "CL source exceeds %u statements", (unsigned)CL_MAX_STMTS);
            return -1;
        }
        out_stmts[(*out_count)++] = raw[i];
    }
    free(raw);
    return 0;
}

typedef enum {
    CL_BLK_DO = 1,
    CL_BLK_IF = 2,
    CL_BLK_ELSE = 3,
    CL_BLK_WHILE = 4,
    CL_BLK_UNTIL = 5,
    CL_BLK_SELECT = 6,
    CL_BLK_WHEN = 7,
    CL_BLK_OTHERWISE = 8,
    CL_BLK_FOR = 9
} ClBlkKind;

typedef struct {
    ClBlkKind kind;
    int has_when;
    char cond[512];
} ClBlkFrame;

static void cl_emit_indent(StrBuf *o, size_t depth)
{
    size_t k;
    for (k = 0u; k < depth; k++) sb_append(o, "    ");
}

static void cl_sanitize_c_label(const char *raw, char *out, size_t cap)
{
    size_t j = 0u;
    const char *p = raw;
    while (p && *p && j + 1u < cap) {
        if (isalnum((unsigned char)*p) || *p == '_') {
            out[j++] = (char)toupper((unsigned char)*p);
        } else {
            out[j++] = '_';
        }
        p++;
    }
    out[j] = '\0';
}

/* Extract the raw trailing command after IF/WHEN's first arg or after ELSE/OTHERWISE. */
static void cl_extract_tail_cmd(const char *stmt_text, int skip_first_arg,
                                char *out, size_t cap)
{
    const char *p = stmt_text;
    if (out == NULL || cap == 0u) return;
    out[0] = '\0';
    if (p == NULL) return;
    while (*p && isspace((unsigned char)*p)) p++;
    /* Skip command name */
    while (*p && !isspace((unsigned char)*p) && *p != '(') p++;
    while (*p && isspace((unsigned char)*p)) p++;
    if (skip_first_arg) {
        /* Skip either KEYWORD(...), (...), '...', or bare token */
        if (*p == '(') {
            int depth = 1, in_q = 0;
            p++;
            while (*p && depth > 0) {
                if (in_q) {
                    if (*p == '\'') { if (p[1] == '\'') { p += 2; continue; } in_q = 0; }
                } else {
                    if (*p == '\'') in_q = 1;
                    else if (*p == '(') depth++;
                    else if (*p == ')') depth--;
                }
                p++;
            }
        } else {
            while (*p && !isspace((unsigned char)*p)) {
                if (*p == '(') {
                    int depth = 1, in_q = 0;
                    p++;
                    while (*p && depth > 0) {
                        if (in_q) {
                            if (*p == '\'') { if (p[1] == '\'') { p += 2; continue; } in_q = 0; }
                        } else {
                            if (*p == '\'') in_q = 1;
                            else if (*p == '(') depth++;
                            else if (*p == ')') depth--;
                        }
                        p++;
                    }
                    break;
                }
                p++;
            }
        }
        while (*p && isspace((unsigned char)*p)) p++;
    }
    (void)copy_str(out, cap, p);
    trim_inplace(out);
    /* Strip single pair of outer parentheses, e.g. ELSE (DO) -> DO */
    if (out[0] == '(') {
        size_t ol = strlen(out);
        if (ol >= 2u && out[ol - 1u] == ')') {
            int depth = 0, in_q = 0, outer_ok = 1;
            size_t k;
            for (k = 0u; k + 1u < ol; k++) {
                if (out[k] == '\'') in_q = !in_q;
                else if (!in_q && out[k] == '(') depth++;
                else if (!in_q && out[k] == ')') {
                    depth--;
                    if (depth == 0) { outer_ok = 0; break; }
                }
            }
            if (outer_ok) {
                out[ol - 1u] = '\0';
                memmove(out, out + 1, ol - 1u);
                trim_inplace(out);
            }
        }
    }
}

static int cl_is_unquoted_num_lit(const char *s)
{
    const char *p = s;
    int saw_digit = 0, saw_dot = 0;
    if (p == NULL) return 0;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p == '+' || *p == '-') p++;
    if (*p == '\0') return 0;
    while (*p && !isspace((unsigned char)*p)) {
        if (isdigit((unsigned char)*p)) saw_digit = 1;
        else if (*p == '.' && !saw_dot) saw_dot = 1;
        else return 0;
        p++;
    }
    while (*p && isspace((unsigned char)*p)) p++;
    return saw_digit && *p == '\0';
}

/* Emit a single non-block executable CL command (shared by top-level, IF/WHEN/ELSE/OTHERWISE/MONMSG). */
static int cl_emit_action_cmd(const char *cmd_text, const IbmiBuildClParsed *p,
                              const ClVarSpec *vars, size_t nvars,
                              const char *dclf_file,
                              const char mon_ids[][256], size_t nmon,
                              int *need_exit,
                              size_t indent, unsigned line, const char *src_path,
                              StrBuf *c_out, IbmiBuildResult *res)
{
    if (eq_ci(p->command, "ENDPGM") || eq_ci(p->command, "RETURN")) {
        *need_exit = 1;
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "goto cl_exit;\n");
        return 0;
    }
    if (eq_ci(p->command, "LEAVE")) {
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "break;\n");
        return 0;
    }
    if (eq_ci(p->command, "ITERATE")) {
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "continue;\n");
        return 0;
    }
    if (eq_ci(p->command, "GOTO")) {
        const char *lbl = ibmi_build_cl_get(p, "CMDLBL");
        char clbl[64];
        if (lbl == NULL && p->param_count > 0u) lbl = p->params[0].value;
        if (lbl == NULL || lbl[0] == '\0') {
            return res_fail(res, "CPD0043", 30, line, src_path, "GOTO requires CMDLBL(label)");
        }
        cl_sanitize_c_label(lbl, clbl, sizeof(clbl));
        cl_emit_indent(c_out, indent);
        sb_printf(c_out, "goto cl_lbl_%s;\n", clbl);
        return 0;
    }
    if (eq_ci(p->command, "CHGVAR")) {
        const char *vraw = ibmi_build_cl_get(p, "VAR");
        const char *valr = ibmi_build_cl_get(p, "VALUE");
        char vname[32];
        int idx;
        if (vraw == NULL && p->param_count >= 1u) vraw = p->params[0].value;
        if (valr == NULL && p->param_count >= 2u) valr = p->params[1].value;
        /* Handle CHGVAR %SST(&var start len) value gracefully */
        if (vraw != NULL && (strncasecmp(vraw, "%SST", 4) == 0 || strncasecmp(vraw, "%SUBSTRING", 10) == 0)) {
            const char *lp = strchr(vraw, '(');
            if (lp != NULL && valr != NULL) {
                char items[4][256];
                size_t ni = 0u;
                char inner[256];
                const char *rp = strrchr(lp + 1, ')');
                size_t il = rp ? (size_t)(rp - (lp + 1)) : strlen(lp + 1);
                if (il >= sizeof(inner)) il = sizeof(inner) - 1u;
                memcpy(inner, lp + 1, il);
                inner[il] = '\0';
                if (ibmi_build_split_list(inner, items, 4u, &ni) == 0 && ni >= 3u
                        && cl_clean_var_name(items[0], vname, sizeof(vname)) == 0
                        && (idx = cl_find_var(vars, nvars, vname)) >= 0) {
                    cl_emit_indent(c_out, indent);
                    sb_printf(c_out, "cl_rt_sst_assign(vars, nvars, %d, ", idx);
                    sb_append_c_string(c_out, items[1]);
                    sb_append(c_out, ", ");
                    sb_append_c_string(c_out, items[2]);
                    sb_append(c_out, ", ");
                    sb_append_c_string(c_out, valr);
                    sb_append(c_out, ");\n");
                    return 0;
                }
            }
        }
        if (vraw == NULL || valr == NULL
                || cl_clean_var_name(vraw, vname, sizeof(vname)) != 0
                || (idx = cl_find_var(vars, nvars, vname)) < 0) {
            return res_fail(res, "CPD0712", 30, line, src_path,
                            "CHGVAR references undeclared variable '%s'",
                            vraw != NULL ? vraw : "");
        }
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "{ char cv_[512]; cl_rt_eval_chgvar(");
        sb_append_c_string(c_out, valr);
        sb_printf(c_out, ", vars, nvars, cv_, sizeof(cv_)); cl_rt_var_set(vars, nvars, %d, cv_); }\n", idx);
        return 0;
    }
    if (eq_ci(p->command, "SNDPGMMSG") || eq_ci(p->command, "SNDUSRMSG")) {
        const char *msg = ibmi_build_cl_get(p, "MSG");
        const char *mid = ibmi_build_cl_get(p, "MSGID");
        const char *mtype = ibmi_build_cl_get(p, "MSGTYPE");
        if (msg == NULL) msg = ibmi_build_cl_get(p, "MSGDTA");
        if (msg == NULL && p->param_count > 0u) msg = p->params[0].value;
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "{ char msg_[512], mid_[32], mt_[32]; cl_rt_eval_chgvar(");
        sb_append_c_string(c_out, msg != NULL ? msg : "");
        sb_append(c_out, ", vars, nvars, msg_, sizeof(msg_)); cl_rt_eval_chgvar(");
        sb_append_c_string(c_out, mid != NULL ? mid : "CPF9898");
        sb_append(c_out, ", vars, nvars, mid_, sizeof(mid_)); cl_rt_eval_chgvar(");
        sb_append_c_string(c_out, mtype != NULL ? mtype : "*INFO");
        sb_append(c_out, ", vars, nvars, mt_, sizeof(mt_)); "
                  "(void)ibmi_msgq_send(&job->msgq, mid_[0] ? mid_ : \"CPF9898\", \"QCPFMSG\", \"QSYS\", "
                  "mt_[0] ? mt_ : \"*INFO\", \"*EXT\", 0, (const uint8_t *)msg_, (uint32_t)strlen(msg_), NULL); }\n");
        return 0;
    }
    if (eq_ci(p->command, "RCVMSG")) {
        const char *vr_dta = ibmi_build_cl_get(p, "MSGDTA");
        const char *vr_msg = ibmi_build_cl_get(p, "MSG");
        const char *vr_id = ibmi_build_cl_get(p, "MSGID");
        char vn[32];
        int idx_dta = -1, idx_msg = -1, idx_id = -1;
        if (vr_dta != NULL && cl_clean_var_name(vr_dta, vn, sizeof(vn)) == 0) idx_dta = cl_find_var(vars, nvars, vn);
        if (vr_msg != NULL && cl_clean_var_name(vr_msg, vn, sizeof(vn)) == 0) idx_msg = cl_find_var(vars, nvars, vn);
        if (vr_id != NULL && cl_clean_var_name(vr_id, vn, sizeof(vn)) == 0) idx_id = cl_find_var(vars, nvars, vn);
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "{ uint8_t mb_[512]; int mf_ = 0; char mid_[16], md_[464]; "
                  "memset(mb_, 0, sizeof(mb_)); mid_[0] = '\\0'; md_[0] = '\\0'; "
                  "if (ibmi_msgq_receive(&job->msgq, IBMI_MSG_FMT_RCVM0100, IBMI_MSG_TYPE_ANY, 0u, "
                  "IBMI_MSG_ACT_REMOVE, mb_, (uint32_t)sizeof(mb_), &mf_) == 0 && mf_) { "
                  "uint32_t dlen_ = ((uint32_t)mb_[40] << 24) | ((uint32_t)mb_[41] << 16) | "
                  "((uint32_t)mb_[42] << 8) | (uint32_t)mb_[43]; size_t mi_; "
                  "for (mi_ = 0u; mi_ < 7u; mi_++) { uint8_t eb_ = mb_[12u + mi_]; char ch_ = ' '; "
                  "if (eb_ >= 0xC1u && eb_ <= 0xC9u) ch_ = (char)('A' + (eb_ - 0xC1u)); "
                  "else if (eb_ >= 0xD1u && eb_ <= 0xD9u) ch_ = (char)('J' + (eb_ - 0xD1u)); "
                  "else if (eb_ >= 0xE2u && eb_ <= 0xE9u) ch_ = (char)('S' + (eb_ - 0xE2u)); "
                  "else if (eb_ >= 0xF0u && eb_ <= 0xF9u) ch_ = (char)('0' + (eb_ - 0xF0u)); "
                  "mid_[mi_] = ch_; } mid_[7] = '\\0'; "
                  "if (dlen_ >= sizeof(md_)) dlen_ = (uint32_t)(sizeof(md_) - 1u); "
                  "if (dlen_ > 0u) memcpy(md_, mb_ + 48u, dlen_); md_[dlen_] = '\\0'; } ");
        if (idx_id >= 0) sb_printf(c_out, "cl_rt_var_set(vars, nvars, %d, mid_); ", idx_id);
        if (idx_dta >= 0) sb_printf(c_out, "cl_rt_var_set(vars, nvars, %d, md_); ", idx_dta);
        if (idx_msg >= 0) sb_printf(c_out, "cl_rt_var_set(vars, nvars, %d, md_); ", idx_msg);
        sb_append(c_out, "(void)mid_; (void)md_; }\n");
        return 0;
    }
    if (eq_ci(p->command, "RCVF")) {
        if (dclf_file != NULL && dclf_file[0] != '\0') {
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "{\n");
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "last_cmd_rc = 0; memset(&sres, 0, sizeof(sres));\n");
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "if (!dclf_open_) {\n");
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "char flib_[32], fobj_[32], ferr_[256]; flib_[0] = '\\0'; fobj_[0] = '\\0';\n");
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "(void)ibmi_build_split_qual(");
            sb_append_c_string(c_out, dclf_file);
            sb_append(c_out, ", flib_, sizeof(flib_), fobj_, sizeof(fobj_));\n");
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "if (ibmi_rt_file_open(job, flib_[0] && strcmp(flib_, \"*LIBL\") != 0 ? flib_ : NULL, "
                      "fobj_[0] ? fobj_ : ");
            sb_append_c_string(c_out, dclf_file);
            sb_append(c_out, ", IBMI_STORE_INPUT, &dclf_f_, ferr_, sizeof(ferr_)) == 0) dclf_open_ = 1;\n");
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "}\n");
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "if (!dclf_open_ || ibmi_rt_file_read(&dclf_f_) != 0 || dclf_f_.eof) {\n");
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "const char *mid_ = \"CPF0864\"; int caught_ = cl_rt_mon_match(global_mon, mid_);\n");
            sb_append(c_out, "        sres.diag_count = 1u; snprintf(sres.diags[0].msgid, sizeof(sres.diags[0].msgid), \"CPF0864\");\n");
            {
                size_t m;
                for (m = 0u; m < nmon; m++) {
                    cl_emit_indent(c_out, indent + 2u);
                    sb_append(c_out, "if (!caught_ && cl_rt_mon_match(");
                    sb_append_c_string(c_out, mon_ids[m]);
                    sb_append(c_out, ", mid_)) caught_ = 1;\n");
                }
            }
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "if (!caught_) { rc = -1; if (err && err_size) snprintf(err, err_size, \"CPF0864: End of file detected\"); goto cl_exit; }\n");
            *need_exit = 1;
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "last_cmd_rc = -1; rc = 0;\n");
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "} else if (dclf_f_.layout != NULL) {\n");
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "size_t fi_;\n");
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "for (fi_ = 0u; fi_ < dclf_f_.layout->field_count; fi_++) {\n");
            cl_emit_indent(c_out, indent + 3u);
            sb_append(c_out, "const IbmiStoreField *fld_ = &dclf_f_.layout->fields[fi_];\n");
            cl_emit_indent(c_out, indent + 3u);
            sb_append(c_out, "int vi_ = cl_rt_find(vars, nvars, fld_->name);\n");
            cl_emit_indent(c_out, indent + 3u);
            sb_append(c_out, "if (vi_ >= 0) {\n");
            cl_emit_indent(c_out, indent + 4u);
            sb_append(c_out, "char fv_[512]; fv_[0] = '\\0';\n");
            cl_emit_indent(c_out, indent + 4u);
            sb_append(c_out, "if (fld_->type == IBMI_FIELD_PACKED || fld_->type == IBMI_FIELD_ZONED || fld_->type == IBMI_FIELD_BIN) {\n");
            cl_emit_indent(c_out, indent + 5u);
            sb_append(c_out, "ibmi_i128_t nv_ = 0; if (ibmi_rt_file_get_num128(&dclf_f_, fld_->name, fld_->decimals, &nv_) == 0) ibmi_rt_fmt_dec128(nv_, fld_->decimals, fv_, sizeof(fv_));\n");
            cl_emit_indent(c_out, indent + 4u);
            sb_append(c_out, "} else { (void)ibmi_rt_file_get_str(&dclf_f_, fld_->name, fv_, sizeof(fv_)); }\n");
            cl_emit_indent(c_out, indent + 4u);
            sb_append(c_out, "cl_rt_var_set(vars, nvars, vi_, fv_);\n");
            cl_emit_indent(c_out, indent + 3u);
            sb_append(c_out, "}\n");
            cl_emit_indent(c_out, indent + 2u);
            sb_append(c_out, "}\n");
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "}\n");
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "}\n");
        }
        return 0;
    }
    if (eq_ci(p->command, "RTVJOBA")) {
        static const struct { const char *kw; const char *expr; } rtv_map[] = {
            { "USER",    "(job->user[0] ? job->user : \"IBMIUSER\")" },
            { "CURUSER", "(job->user[0] ? job->user : \"IBMIUSER\")" },
            { "JOB",     "\"CLJOB\"" },
            { "NBR",     "\"000001\"" },
            { "DATFMT",  "\"*YMD\"" },
            { "CURLIB",  "(job->curlib[0] ? job->curlib : \"QGPL\")" },
            { "TYPE",    "\"0\"" }
        };
        size_t rk;
        for (rk = 0u; rk < sizeof(rtv_map) / sizeof(rtv_map[0]); rk++) {
            const char *vr = ibmi_build_cl_get(p, rtv_map[rk].kw);
            char vn[32];
            int idx;
            if (vr != NULL && cl_clean_var_name(vr, vn, sizeof(vn)) == 0
                    && (idx = cl_find_var(vars, nvars, vn)) >= 0) {
                cl_emit_indent(c_out, indent);
                sb_printf(c_out, "cl_rt_var_set(vars, nvars, %d, %s);\n", idx, rtv_map[rk].expr);
            }
        }
        return 0;
    }
    if (eq_ci(p->command, "RTVSYSVAL")) {
        const char *sv = ibmi_build_cl_get(p, "SYSVAL");
        const char *vr = ibmi_build_cl_get(p, "RTNVAR");
        char vn[32];
        int idx;
        if (sv == NULL && p->param_count >= 1u) sv = p->params[0].value;
        if (vr == NULL && p->param_count >= 2u) vr = p->params[1].value;
        if (vr != NULL && cl_clean_var_name(vr, vn, sizeof(vn)) == 0
                && (idx = cl_find_var(vars, nvars, vn)) >= 0) {
            cl_emit_indent(c_out, indent);
            if (sv != NULL && eq_ci(sv, "QDATFMT")) {
                sb_printf(c_out, "cl_rt_var_set(vars, nvars, %d, \"YMD\");\n", idx);
            } else if (sv != NULL && eq_ci(sv, "QDATETIME")) {
                sb_printf(c_out, "{ char ts_[32]; ts_[0] = '\\0'; (void)ibmi_rt_timestamp_now(job, ts_); cl_rt_var_set(vars, nvars, %d, ts_); }\n", idx);
            } else if (sv != NULL && eq_ci(sv, "QDATE")) {
                sb_printf(c_out, "{ char dt_[16]; dt_[0] = '\\0'; (void)ibmi_rt_date_now(job, dt_); cl_rt_var_set(vars, nvars, %d, dt_); }\n", idx);
            } else if (sv != NULL && eq_ci(sv, "QTIME")) {
                sb_printf(c_out, "{ char tm_[16]; tm_[0] = '\\0'; (void)ibmi_rt_time_now(job, tm_); cl_rt_var_set(vars, nvars, %d, tm_); }\n", idx);
            } else if (sv != NULL && eq_ci(sv, "QCCSID")) {
                sb_printf(c_out, "cl_rt_var_set(vars, nvars, %d, \"37\");\n", idx);
            } else {
                sb_printf(c_out, "cl_rt_var_set(vars, nvars, %d, \"\");\n", idx);
            }
        }
        return 0;
    }
    if (eq_ci(p->command, "CALL")) {
        const char *pgm_raw = ibmi_build_cl_get(p, "PGM");
        const char *parm_raw = ibmi_build_cl_get(p, "PARM");
        char items[16][256];
        size_t na = 0u, ai;
        if (pgm_raw == NULL && p->param_count >= 1u) pgm_raw = p->params[0].value;
        if (parm_raw == NULL && p->param_count >= 2u) parm_raw = p->params[1].value;
        if (parm_raw != NULL && parm_raw[0] != '\0') {
            (void)ibmi_build_split_list(parm_raw, items, 16u, &na);
        }
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "{\n");
        cl_emit_indent(c_out, indent + 1u);
        sb_append(c_out, "char cpgm_[128], clib_[32], cobj_[32], cerr_[256];\n");
        cl_emit_indent(c_out, indent + 1u);
        sb_append(c_out, "cl_rt_eval_chgvar(");
        sb_append_c_string(c_out, pgm_raw != NULL ? pgm_raw : "");
        sb_append(c_out, ", vars, nvars, cpgm_, sizeof(cpgm_));\n");
        cl_emit_indent(c_out, indent + 1u);
        sb_append(c_out, "clib_[0] = '\\0'; cobj_[0] = '\\0';\n");
        cl_emit_indent(c_out, indent + 1u);
        sb_append(c_out, "(void)ibmi_build_split_qual(cpgm_, clib_, sizeof(clib_), cobj_, sizeof(cobj_));\n");
        if (na > 0u) {
            cl_emit_indent(c_out, indent + 1u);
            sb_printf(c_out, "IbmiCallArg cargs_[%zu]; uint8_t cbufs_[%zu][512];\n", na, na);
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "memset(cargs_, 0, sizeof(cargs_)); memset(cbufs_, 0, sizeof(cbufs_));\n");
            for (ai = 0u; ai < na; ai++) {
                char vn[32];
                int vidx = (items[ai][0] == '&' && cl_clean_var_name(items[ai], vn, sizeof(vn)) == 0)
                         ? cl_find_var(vars, nvars, vn) : -1;
                if (vidx >= 0) {
                    if (vars[vidx].kind == CL_VAR_DEC) {
                        unsigned digits = vars[vidx].len > 0u && vars[vidx].len <= 31u ? vars[vidx].len : 15u;
                        unsigned plen = (digits + 2u) / 2u;
                        cl_emit_indent(c_out, indent + 1u);
                        sb_printf(c_out,
                            "{ char tv_[512]; ibmi_i128_t dv_ = 0; cl_rt_var_get(vars, nvars, %d, tv_, sizeof(tv_)); "
                            "(void)ibmi_rt_parse_dec128(tv_, %uu, &dv_); "
                            "(void)ibmi_rt_packed_encode128(dv_, %uu, cbufs_[%zu], %uu); }\n",
                            vidx, vars[vidx].dec, digits, ai, plen);
                        cl_emit_indent(c_out, indent + 1u);
                        sb_printf(c_out,
                            "cargs_[%zu].ptr = cbufs_[%zu]; cargs_[%zu].size = %uu; cargs_[%zu].flags = IBMI_ARG_INOUT;\n",
                            ai, ai, ai, plen, ai);
                    } else if (vars[vidx].kind == CL_VAR_INT || vars[vidx].kind == CL_VAR_UINT) {
                        unsigned blen = (vars[vidx].len == 2u || vars[vidx].len == 8u) ? vars[vidx].len : 4u;
                        cl_emit_indent(c_out, indent + 1u);
                        if (blen == 2u) {
                            sb_printf(c_out,
                                "{ char tv_[512]; ibmi_i128_t dv_ = 0; int16_t iv_; cl_rt_var_get(vars, nvars, %d, tv_, sizeof(tv_)); "
                                "(void)ibmi_rt_parse_dec128(tv_, 0u, &dv_); iv_ = (int16_t)dv_; memcpy(cbufs_[%zu], &iv_, 2u); }\n",
                                vidx, ai);
                        } else if (blen == 8u) {
                            sb_printf(c_out,
                                "{ char tv_[512]; ibmi_i128_t dv_ = 0; int64_t iv_; cl_rt_var_get(vars, nvars, %d, tv_, sizeof(tv_)); "
                                "(void)ibmi_rt_parse_dec128(tv_, 0u, &dv_); iv_ = (int64_t)dv_; memcpy(cbufs_[%zu], &iv_, 8u); }\n",
                                vidx, ai);
                        } else {
                            sb_printf(c_out,
                                "{ char tv_[512]; ibmi_i128_t dv_ = 0; int32_t iv_; cl_rt_var_get(vars, nvars, %d, tv_, sizeof(tv_)); "
                                "(void)ibmi_rt_parse_dec128(tv_, 0u, &dv_); iv_ = (int32_t)dv_; memcpy(cbufs_[%zu], &iv_, 4u); }\n",
                                vidx, ai);
                        }
                        cl_emit_indent(c_out, indent + 1u);
                        sb_printf(c_out,
                            "cargs_[%zu].ptr = cbufs_[%zu]; cargs_[%zu].size = %uu; cargs_[%zu].flags = IBMI_ARG_INOUT;\n",
                            ai, ai, ai, blen, ai);
                    } else {
                        unsigned alen = vars[vidx].len > 0u && vars[vidx].len < 511u ? vars[vidx].len : 64u;
                        cl_emit_indent(c_out, indent + 1u);
                        sb_printf(c_out,
                            "{ char tv_[512]; size_t vl_; cl_rt_var_get(vars, nvars, %d, tv_, sizeof(tv_)); "
                            "memset(cbufs_[%zu], ' ', %uu); vl_ = strlen(tv_); if (vl_ > %uu) vl_ = %uu; "
                            "if (vl_ > 0u) memcpy(cbufs_[%zu], tv_, vl_); cbufs_[%zu][%uu] = '\\0'; }\n",
                            vidx, ai, alen, alen, alen, ai, ai, alen);
                        cl_emit_indent(c_out, indent + 1u);
                        sb_printf(c_out,
                            "cargs_[%zu].ptr = cbufs_[%zu]; cargs_[%zu].size = %uu; cargs_[%zu].flags = IBMI_ARG_INOUT;\n",
                            ai, ai, ai, alen, ai);
                    }
                } else if (cl_is_unquoted_num_lit(items[ai])) {
                    /* IBM i CL passes unquoted numeric CALL literals as PACKED(15 5) (8 bytes) */
                    cl_emit_indent(c_out, indent + 1u);
                    sb_append(c_out, "{ ibmi_i128_t dv_ = 0; (void)ibmi_rt_parse_dec128(");
                    sb_append_c_string(c_out, items[ai]);
                    sb_printf(c_out, ", 5u, &dv_); (void)ibmi_rt_packed_encode128(dv_, 15u, cbufs_[%zu], 8u); }\n", ai);
                    cl_emit_indent(c_out, indent + 1u);
                    sb_printf(c_out,
                        "cargs_[%zu].ptr = cbufs_[%zu]; cargs_[%zu].size = 8u; cargs_[%zu].flags = IBMI_ARG_IN;\n",
                        ai, ai, ai, ai);
                } else {
                    cl_emit_indent(c_out, indent + 1u);
                    sb_append(c_out, "cl_rt_eval_chgvar(");
                    sb_append_c_string(c_out, items[ai]);
                    sb_printf(c_out,
                        ", vars, nvars, (char *)cbufs_[%zu], sizeof(cbufs_[%zu])); "
                        "cargs_[%zu].ptr = cbufs_[%zu]; cargs_[%zu].size = strlen((const char *)cbufs_[%zu]); "
                        "cargs_[%zu].flags = IBMI_ARG_IN;\n",
                        ai, ai, ai, ai, ai, ai, ai);
                }
            }
        }
        cl_emit_indent(c_out, indent + 1u);
        sb_append(c_out, "last_cmd_rc = 0;\n");
        cl_emit_indent(c_out, indent + 1u);
        sb_printf(c_out,
            "rc = ibmi_rt_call_pgm(job, clib_[0] && strcmp(clib_, \"*LIBL\") != 0 ? clib_ : NULL, "
            "cobj_[0] ? cobj_ : cpgm_, %s, %zuu, cerr_, sizeof(cerr_));\n",
            na > 0u ? "cargs_" : "NULL", na);
        /* Unpack INOUT vars back after call */
        for (ai = 0u; ai < na; ai++) {
            char vn[32];
            int vidx = (items[ai][0] == '&' && cl_clean_var_name(items[ai], vn, sizeof(vn)) == 0)
                     ? cl_find_var(vars, nvars, vn) : -1;
            if (vidx >= 0) {
                cl_emit_indent(c_out, indent + 1u);
                if (vars[vidx].kind == CL_VAR_DEC) {
                    unsigned digits = vars[vidx].len > 0u && vars[vidx].len <= 31u ? vars[vidx].len : 15u;
                    unsigned plen = (digits + 2u) / 2u;
                    sb_printf(c_out,
                        "{ ibmi_i128_t dv_ = 0; char tv_[128]; "
                        "if (ibmi_rt_packed_decode128(cbufs_[%zu], %uu, %uu, &dv_) == 0) { "
                        "ibmi_rt_fmt_dec128(dv_, %uu, tv_, sizeof(tv_)); cl_rt_var_set(vars, nvars, %d, tv_); } }\n",
                        ai, plen, digits, vars[vidx].dec, vidx);
                } else if (vars[vidx].kind == CL_VAR_INT || vars[vidx].kind == CL_VAR_UINT) {
                    unsigned blen = (vars[vidx].len == 2u || vars[vidx].len == 8u) ? vars[vidx].len : 4u;
                    if (blen == 2u) {
                        sb_printf(c_out,
                            "{ int16_t iv_ = 0; char tv_[64]; memcpy(&iv_, cbufs_[%zu], 2u); "
                            "snprintf(tv_, sizeof(tv_), \"%%d\", (int)iv_); cl_rt_var_set(vars, nvars, %d, tv_); }\n",
                            ai, vidx);
                    } else if (blen == 8u) {
                        sb_printf(c_out,
                            "{ int64_t iv_ = 0; char tv_[64]; memcpy(&iv_, cbufs_[%zu], 8u); "
                            "snprintf(tv_, sizeof(tv_), \"%%\" PRId64, iv_); cl_rt_var_set(vars, nvars, %d, tv_); }\n",
                            ai, vidx);
                    } else {
                        sb_printf(c_out,
                            "{ int32_t iv_ = 0; char tv_[64]; memcpy(&iv_, cbufs_[%zu], 4u); "
                            "snprintf(tv_, sizeof(tv_), \"%%\" PRId32, iv_); cl_rt_var_set(vars, nvars, %d, tv_); }\n",
                            ai, vidx);
                    }
                } else {
                    unsigned alen = vars[vidx].len > 0u && vars[vidx].len < 511u ? vars[vidx].len : 64u;
                    sb_printf(c_out,
                        "{ char tv_[512]; memcpy(tv_, cbufs_[%zu], %uu); tv_[%uu] = '\\0'; "
                        "cl_rt_trim(tv_); cl_rt_var_set(vars, nvars, %d, tv_); }\n",
                        ai, alen, alen, vidx);
                }
            }
        }
        cl_emit_indent(c_out, indent + 1u);
        sb_append(c_out, "if (rc != 0) {\n");
        cl_emit_indent(c_out, indent + 2u);
        sb_append(c_out, "int caught_ = cl_rt_mon_match(global_mon, \"CPF0001\");\n");
        {
            size_t m;
            for (m = 0u; m < nmon; m++) {
                cl_emit_indent(c_out, indent + 2u);
                sb_append(c_out, "if (!caught_ && cl_rt_mon_match(");
                sb_append_c_string(c_out, mon_ids[m]);
                sb_append(c_out, ", \"CPF0001\")) caught_ = 1;\n");
            }
        }
        *need_exit = 1;
        cl_emit_indent(c_out, indent + 2u);
        sb_append(c_out,
            "if (!caught_) { if (err && err_size) snprintf(err, err_size, \"%s\", cerr_); goto cl_exit; }\n");
        cl_emit_indent(c_out, indent + 2u);
        sb_append(c_out, "last_cmd_rc = rc; rc = 0;\n");
        cl_emit_indent(c_out, indent + 1u);
        sb_append(c_out, "}\n");
        cl_emit_indent(c_out, indent);
        sb_append(c_out, "}\n");
        return 0;
    }

    /* No-op metadata declarations */
    if (eq_ci(p->command, "DCLF") || eq_ci(p->command, "COPYRIGHT")
            || eq_ci(p->command, "DCLPRCOPT")) {
        return 0;
    }

    /* General IBM i CL command pass-through (OVRDBF, DLTOVR, CRTDUPOBJ, DLTF, CVTSPLPDF, build cmds) */
    *need_exit = 1;
    cl_emit_indent(c_out, indent);
    sb_append(c_out, "if (cl_rt_subst(");
    sb_append_c_string(c_out, cmd_text);
    sb_append(c_out, ", vars, nvars, cmdbuf, sizeof(cmdbuf)) != 0) {\n");
    cl_emit_indent(c_out, indent + 1u);
    sb_append(c_out, "if (err && err_size) snprintf(err, err_size, \"CL command expansion overflow\");\n");
    cl_emit_indent(c_out, indent + 1u);
    sb_append(c_out, "rc = -1; goto cl_exit;\n");
    cl_emit_indent(c_out, indent);
    sb_append(c_out, "}\n");
    cl_emit_indent(c_out, indent);
    sb_append(c_out, "last_cmd_rc = 0;\n");
    cl_emit_indent(c_out, indent);
    if (ibmi_build_is_command(p->command)) {
        sb_append(c_out, "rc = ibmi_build_exec_cl(&bctx, cmdbuf, &sres);\n");
    } else if (eq_ci(p->command, "OVRDBF") || eq_ci(p->command, "DLTOVR")) {
        sb_append(c_out, "rc = ibmi_rt_qcmdexc(job, cmdbuf, strlen(cmdbuf), sres.summary, sizeof(sres.summary));\n");
    } else {
        sb_append(c_out, "rc = ibmi_build_exec_cl_script(&bctx, cmdbuf, &sres, NULL, NULL);\n");
    }
    cl_emit_indent(c_out, indent);
    sb_append(c_out, "if (rc != 0) {\n");
    cl_emit_indent(c_out, indent + 1u);
    sb_append(c_out, "const char *mid_ = (sres.diag_count > 0) ? sres.diags[0].msgid : \"CPF0001\";\n");
    cl_emit_indent(c_out, indent + 1u);
    sb_append(c_out, "int caught_ = cl_rt_mon_match(global_mon, mid_);\n");
    {
        size_t m;
        for (m = 0u; m < nmon; m++) {
            cl_emit_indent(c_out, indent + 1u);
            sb_append(c_out, "if (!caught_ && cl_rt_mon_match(");
            sb_append_c_string(c_out, mon_ids[m]);
            sb_append(c_out, ", mid_)) caught_ = 1;\n");
        }
    }
    cl_emit_indent(c_out, indent + 1u);
    sb_append(c_out,
        "if (!caught_) {\n");
    cl_emit_indent(c_out, indent + 2u);
    sb_append(c_out,
        "if (err && err_size) snprintf(err, err_size, \"%s\", "
        "sres.summary[0] ? sres.summary : \"CL command failed\");\n");
    cl_emit_indent(c_out, indent + 2u);
    sb_append(c_out, "goto cl_exit;\n");
    cl_emit_indent(c_out, indent + 1u);
    sb_append(c_out, "}\n");
    cl_emit_indent(c_out, indent + 1u);
    sb_append(c_out, "last_cmd_rc = rc; rc = 0;\n");
    cl_emit_indent(c_out, indent);
    sb_append(c_out, "}\n");
    return 0;
}

/* Compile portable CLLE source -> structured C11 implementing ibmi_pgm_main() */
static int cl_compile_to_c(const IbmiBuildCtx *ctx, const char *src_path,
                           const char *src_text, StrBuf *c_out,
                           IbmiBuildResult *res)
{
    ClStmt *stmts = NULL;
    size_t nstmts = 0u, i;
    ClVarSpec vars[CL_MAX_VARS];
    size_t nvars = 0u;
    char pgm_parms[16][32];
    size_t npgm_parms = 0u;
    ClBlkFrame bstack[64];
    size_t bdepth = 0u;
    char goto_labels[64][32];
    size_t ngoto_labels = 0u;
    char dclf_file[64];
    char err[256];
    int saw_exec_stmt = 0;
    int need_exit_label = 0;

    memset(vars, 0, sizeof(vars));
    dclf_file[0] = '\0';
    stmts = (ClStmt *)calloc(CL_MAX_STMTS, sizeof(*stmts));
    if (stmts == NULL) {
        return res_fail(res, "CPD0099", 40, 0, src_path, "out of memory allocating CL statements");
    }
    if (cl_split_with_includes(ctx, src_path, src_text, 0u, stmts, &nstmts, err, sizeof(err)) != 0) {
        free(stmts);
        return res_fail(res, "CPD0013", 30, 0, src_path, "%s", err);
    }

    /* Pass 1: validate syntax, collect PGM PARM(...), DCL, DCLF, and GOTO labels */
    for (i = 0u; i < nstmts; i++) {
        IbmiBuildClParsed p;
        if (stmts[i].text[0] == '\0') continue; /* label-only line */
        if (ibmi_build_parse_cl(stmts[i].text, &p, err, sizeof(err)) != 0) {
            unsigned ln = stmts[i].line;
            free(stmts);
            return res_fail(res, "CPD0013", 30, ln, src_path, "%s", err);
        }
        if (!cl_is_known_stmt(p.command)) {
            unsigned ln = stmts[i].line;
            free(stmts);
            return res_fail(res, "CPD0030", 30, ln, src_path,
                            "Unsupported CL command '%s'", p.command);
        }
        /* Record GOTO label targets (including inside IF/WHEN/ELSE/OTHERWISE/MONMSG) */
        {
            char tail_buf[1024];
            const char *sub_cmd = NULL;
            IbmiBuildClParsed gp = p;
            if (eq_ci(p.command, "IF") || eq_ci(p.command, "WHEN")) {
                sub_cmd = ibmi_build_cl_get(&p, "THEN");
                if (sub_cmd == NULL) {
                    cl_extract_tail_cmd(stmts[i].text, 1, tail_buf, sizeof(tail_buf));
                    if (tail_buf[0] != '\0') sub_cmd = tail_buf;
                }
            } else if (eq_ci(p.command, "ELSE") || eq_ci(p.command, "OTHERWISE")) {
                sub_cmd = ibmi_build_cl_get(&p, "CMD");
                if (sub_cmd == NULL) {
                    cl_extract_tail_cmd(stmts[i].text, 0, tail_buf, sizeof(tail_buf));
                    if (tail_buf[0] != '\0') sub_cmd = tail_buf;
                }
            } else if (eq_ci(p.command, "MONMSG")) {
                sub_cmd = ibmi_build_cl_get(&p, "EXEC");
            }
            if (sub_cmd != NULL && sub_cmd[0] != '\0' && !eq_ci(sub_cmd, "DO")) {
                char perr2[128];
                if (ibmi_build_parse_cl(sub_cmd, &gp, perr2, sizeof(perr2)) != 0) {
                    gp.command[0] = '\0';
                }
            }
            if (eq_ci(gp.command, "GOTO")) {
                const char *gl = ibmi_build_cl_get(&gp, "CMDLBL");
                if (gl == NULL && gp.param_count > 0u) gl = gp.params[0].value;
                if (gl != NULL && gl[0] != '\0' && ngoto_labels < 64u) {
                    cl_sanitize_c_label(gl, goto_labels[ngoto_labels], sizeof(goto_labels[0]));
                    ngoto_labels++;
                }
            }
        }
        if (eq_ci(p.command, "PGM")) {
            const char *parm = ibmi_build_cl_get(&p, "PARM");
            if (parm == NULL && p.param_count > 0u) parm = p.params[0].value;
            if (parm != NULL && parm[0] != '\0') {
                char items[16][256];
                size_t ni = 0u, k;
                if (ibmi_build_split_list(parm, items, 16u, &ni) != 0) {
                    unsigned ln = stmts[i].line;
                    free(stmts);
                    return res_fail(res, "CPD0043", 30, ln, src_path,
                                    "Invalid PGM PARM(%s)", parm);
                }
                for (k = 0u; k < ni && npgm_parms < 16u; k++) {
                    if (cl_clean_var_name(items[k], pgm_parms[npgm_parms],
                                          sizeof(pgm_parms[0])) != 0) {
                        unsigned ln = stmts[i].line;
                        free(stmts);
                        return res_fail(res, "CPD0043", 30, ln, src_path,
                                        "Invalid parameter name '%s'", items[k]);
                    }
                    npgm_parms++;
                }
            }
        } else if (eq_ci(p.command, "DCLF")) {
            const char *fn = ibmi_build_cl_get(&p, "FILE");
            if (fn == NULL && p.param_count >= 1u) fn = p.params[0].value;
            if (fn != NULL && fn[0] != '\0' && dclf_file[0] == '\0') {
                (void)copy_str(dclf_file, sizeof(dclf_file), fn);
                trim_inplace(dclf_file);
            }
        } else if (eq_ci(p.command, "DCL")) {
            const char *vraw = ibmi_build_cl_get(&p, "VAR");
            const char *traw = ibmi_build_cl_get(&p, "TYPE");
            const char *lraw = ibmi_build_cl_get(&p, "LEN");
            const char *valr = ibmi_build_cl_get(&p, "VALUE");
            const char *stgr = ibmi_build_cl_get(&p, "STG");
            const char *defr = ibmi_build_cl_get(&p, "DEFVAR");
            char vname[32];
            size_t k;
            if (vraw == NULL && p.param_count >= 1u) vraw = p.params[0].value;
            if (traw == NULL && p.param_count >= 2u) traw = p.params[1].value;
            if (vraw == NULL || cl_clean_var_name(vraw, vname, sizeof(vname)) != 0) {
                unsigned ln = stmts[i].line;
                free(stmts);
                return res_fail(res, "CPD0043", 30, ln, src_path,
                                "DCL requires valid VAR(&name)");
            }
            if (cl_find_var(vars, nvars, vname) >= 0) continue;
            if (nvars >= CL_MAX_VARS) {
                unsigned ln = stmts[i].line;
                free(stmts);
                return res_fail(res, "CPD0099", 30, ln, src_path,
                                "too many DCL variables");
            }
            (void)copy_str(vars[nvars].name, sizeof(vars[nvars].name), vname);
            if (traw != NULL && eq_ci(traw, "*DEC")) vars[nvars].kind = CL_VAR_DEC;
            else if (traw != NULL && eq_ci(traw, "*INT")) vars[nvars].kind = CL_VAR_INT;
            else if (traw != NULL && eq_ci(traw, "*UINT")) vars[nvars].kind = CL_VAR_UINT;
            else if (traw != NULL && eq_ci(traw, "*LGL")) vars[nvars].kind = CL_VAR_LGL;
            else vars[nvars].kind = CL_VAR_CHAR;

            if (lraw != NULL && lraw[0] != '\0') {
                char *ep = NULL;
                vars[nvars].len = (unsigned)strtoul(lraw, &ep, 10);
                if (ep != NULL) {
                    while (*ep && (isspace((unsigned char)*ep) || *ep == ',')) ep++;
                    if (isdigit((unsigned char)*ep)) {
                        vars[nvars].dec = (unsigned)strtoul(ep, NULL, 10);
                    }
                }
            } else {
                if (vars[nvars].kind == CL_VAR_DEC) { vars[nvars].len = 15u; vars[nvars].dec = 5u; }
                else if (vars[nvars].kind == CL_VAR_INT || vars[nvars].kind == CL_VAR_UINT) { vars[nvars].len = 4u; vars[nvars].dec = 0u; }
                else if (vars[nvars].kind == CL_VAR_LGL) { vars[nvars].len = 1u; vars[nvars].dec = 0u; }
                else { vars[nvars].len = 32u; vars[nvars].dec = 0u; }
            }
            vars[nvars].param_idx = -1;
            vars[nvars].def_base_idx = -1;
            vars[nvars].def_pos = 1u;
            if (stgr != NULL && eq_ci(stgr, "*DEFINED") && defr != NULL && defr[0] != '\0') {
                char ditems[4][256];
                size_t ndi = 0u;
                if (ibmi_build_split_list(defr, ditems, 4u, &ndi) == 0 && ndi >= 1u) {
                    (void)cl_clean_var_name(ditems[0], vars[nvars].def_base_name,
                                            sizeof(vars[nvars].def_base_name));
                    if (ndi >= 2u && isdigit((unsigned char)ditems[1][0])) {
                        unsigned dp = (unsigned)strtoul(ditems[1], NULL, 10);
                        if (dp >= 1u) vars[nvars].def_pos = dp;
                    }
                }
            }
            for (k = 0u; k < npgm_parms; k++) {
                if (eq_ci(pgm_parms[k], vname)) {
                    vars[nvars].param_idx = (int)k;
                    break;
                }
            }
            if (valr != NULL) {
                (void)copy_str(vars[nvars].init_val,
                               sizeof(vars[nvars].init_val), valr);
            } else if (vars[nvars].kind == CL_VAR_DEC || vars[nvars].kind == CL_VAR_INT
                       || vars[nvars].kind == CL_VAR_UINT || vars[nvars].kind == CL_VAR_LGL) {
                (void)copy_str(vars[nvars].init_val, sizeof(vars[nvars].init_val), "0");
            }
            nvars++;
        }
    }

    /* Resolve STG(*DEFINED) DEFVAR(&base pos) base indices */
    for (i = 0u; i < nvars; i++) {
        if (vars[i].def_base_name[0] != '\0') {
            vars[i].def_base_idx = cl_find_var(vars, nvars, vars[i].def_base_name);
        }
    }

    /* Auto-register any PGM PARM(&x) that had no explicit DCL */
    for (i = 0u; i < npgm_parms && nvars < CL_MAX_VARS; i++) {
        if (cl_find_var(vars, nvars, pgm_parms[i]) < 0) {
            (void)copy_str(vars[nvars].name, sizeof(vars[nvars].name), pgm_parms[i]);
            vars[nvars].kind = CL_VAR_CHAR;
            vars[nvars].len = 64u;
            vars[nvars].param_idx = (int)i;
            vars[nvars].def_base_idx = -1;
            vars[nvars].def_pos = 1u;
            nvars++;
        }
    }

    /* If DCLF was declared, auto-register any &FIELD referenced in statements */
    if (dclf_file[0] != '\0') {
        for (i = 0u; i < nstmts && nvars < CL_MAX_VARS; i++) {
            const char *q = stmts[i].text;
            int inq = 0;
            while (q && *q && nvars < CL_MAX_VARS) {
                if (*q == '\'') { inq = !inq; q++; continue; }
                if (!inq && *q == '&' && (isalpha((unsigned char)q[1]) || q[1] == '_')) {
                    char vn[32];
                    size_t vl = 0u;
                    q++;
                    while ((isalnum((unsigned char)*q) || *q == '_') && vl + 1u < sizeof(vn)) {
                        vn[vl++] = (char)toupper((unsigned char)*q++);
                    }
                    vn[vl] = '\0';
                    if (vl > 0u && cl_find_var(vars, nvars, vn) < 0) {
                        (void)copy_str(vars[nvars].name, sizeof(vars[nvars].name), vn);
                        vars[nvars].kind = CL_VAR_CHAR;
                        vars[nvars].len = 64u;
                        vars[nvars].param_idx = -1;
                        vars[nvars].def_base_idx = -1;
                        vars[nvars].def_pos = 1u;
                        nvars++;
                    }
                    continue;
                }
                q++;
            }
        }
    }

    /* Emit structured C11 source implementing ibmi_pgm_main() */
    sb_append(c_out,
        "/* Auto-generated by ibmic / ibmi_build CLLE compiler */\n"
        "#define _POSIX_C_SOURCE 200809L\n"
        "#include \"ibmi_build.h\"\n"
        "#include \"ibmi_ile_rt.h\"\n"
        "#include <ctype.h>\n"
        "#include <inttypes.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <strings.h>\n\n"
        "typedef struct {\n"
        "    const char *name;\n"
        "    int kind;\n"
        "    unsigned len;\n"
        "    unsigned dec;\n"
        "    int def_base;\n"
        "    unsigned def_pos;\n"
        "    char val[512];\n"
        "} ClRtVar;\n\n"
        "typedef struct {\n"
        "    int is_num;\n"
        "    ibmi_i128_t num;\n"
        "    unsigned scale;\n"
        "    char str[512];\n"
        "} ClRtVal;\n\n"
        "static int cl_rt_eq_ci(const char *a, const char *b) {\n"
        "    while (*a && *b) {\n"
        "        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) return 0;\n"
        "        a++; b++;\n"
        "    }\n"
        "    return *a == '\\0' && *b == '\\0';\n"
        "}\n"
        "static void cl_rt_trim(char *s) {\n"
        "    size_t n = strlen(s);\n"
        "    while (n > 0 && isspace((unsigned char)s[n - 1u])) s[--n] = '\\0';\n"
        "}\n"
        "static int cl_rt_find(const ClRtVar *vs, size_t nv, const char *name) {\n"
        "    size_t i;\n"
        "    for (i = 0; i < nv; i++) if (cl_rt_eq_ci(vs[i].name, name)) return (int)i;\n"
        "    return -1;\n"
        "}\n"
        "static void cl_rt_var_get(const ClRtVar *vs, size_t nv, int idx, char *out, size_t cap) {\n"
        "    if (out == NULL || cap == 0u) return;\n"
        "    out[0] = '\\0';\n"
        "    if (idx < 0 || (size_t)idx >= nv) return;\n"
        "    if (vs[idx].def_base >= 0 && (size_t)vs[idx].def_base < nv) {\n"
        "        const char *bv = vs[vs[idx].def_base].val;\n"
        "        size_t bl = strlen(bv), off = vs[idx].def_pos > 0u ? (size_t)(vs[idx].def_pos - 1u) : 0u;\n"
        "        size_t ln = vs[idx].len > 0u ? (size_t)vs[idx].len : 32u;\n"
        "        size_t i;\n"
        "        if (ln >= cap) ln = cap - 1u;\n"
        "        for (i = 0u; i < ln; i++) out[i] = (off + i < bl) ? bv[off + i] : ' ';\n"
        "        out[ln] = '\\0';\n"
        "        return;\n"
        "    }\n"
        "    snprintf(out, cap, \"%s\", vs[idx].val);\n"
        "}\n"
        "static void cl_rt_var_set(ClRtVar *vs, size_t nv, int idx, const char *val) {\n"
        "    char fmt[512];\n"
        "    if (idx < 0 || (size_t)idx >= nv) return;\n"
        "    if (val == NULL) val = \"\";\n"
        "    if (vs[idx].kind == 2) {\n"
        "        ibmi_i128_t dv = 0;\n"
        "        (void)ibmi_rt_parse_dec128(val, vs[idx].dec, &dv);\n"
        "        ibmi_rt_fmt_dec128(dv, vs[idx].dec, fmt, sizeof(fmt));\n"
        "        val = fmt;\n"
        "    } else if (vs[idx].kind == 4 || vs[idx].kind == 5) {\n"
        "        ibmi_i128_t dv = 0;\n"
        "        (void)ibmi_rt_parse_dec128(val, 0u, &dv);\n"
        "        ibmi_rt_fmt_dec128(dv, 0u, fmt, sizeof(fmt));\n"
        "        val = fmt;\n"
        "    }\n"
        "    if (vs[idx].def_base >= 0 && (size_t)vs[idx].def_base < nv) {\n"
        "        char *bv = vs[vs[idx].def_base].val;\n"
        "        size_t cap = sizeof(vs[vs[idx].def_base].val);\n"
        "        size_t off = vs[idx].def_pos > 0u ? (size_t)(vs[idx].def_pos - 1u) : 0u;\n"
        "        size_t ln = vs[idx].len > 0u ? (size_t)vs[idx].len : 32u;\n"
        "        size_t bl = strlen(bv), vl = strlen(val), i;\n"
        "        while (bl < off + ln && bl + 1u < cap) bv[bl++] = ' ';\n"
        "        bv[bl] = '\\0';\n"
        "        for (i = 0u; i < ln && off + i + 1u < cap; i++) bv[off + i] = (i < vl) ? val[i] : ' ';\n"
        "        return;\n"
        "    }\n"
        "    snprintf(vs[idx].val, sizeof(vs[idx].val), \"%s\", val);\n"
        "}\n"
        "static int cl_rt_parse_i64(const char *s, int64_t *out) {\n"
        "    ibmi_i128_t dv = 0;\n"
        "    if (s == NULL || *s == '\\0') return 0;\n"
        "    if (ibmi_rt_parse_dec128(s, 0u, &dv) != 0) return 0;\n"
        "    *out = (int64_t)dv;\n"
        "    return 1;\n"
        "}\n"
        "static void cl_rt_val_to_str(const ClRtVal *v, char *out, size_t cap) {\n"
        "    if (v->is_num) ibmi_rt_fmt_dec128(v->num, v->scale, out, cap);\n"
        "    else snprintf(out, cap, \"%s\", v->str);\n"
        "}\n"
        "static int cl_rt_val_to_num(const ClRtVal *v, unsigned sc, ibmi_i128_t *out) {\n"
        "    if (v->is_num) return ibmi_rt_dec128_rescale(v->num, v->scale, sc, 0, out) == IBMI_DEC_OK;\n"
        "    return ibmi_rt_parse_dec128(v->str, sc, out) == 0;\n"
        "}\n"
        "static unsigned cl_rt_str_scale(const char *s) {\n"
        "    const char *dot = strchr(s, '.');\n"
        "    unsigned sc = 0u;\n"
        "    if (!dot) return 0u;\n"
        "    dot++;\n"
        "    while (isdigit((unsigned char)*dot) && sc < 9u) { sc++; dot++; }\n"
        "    return sc;\n"
        "}\n"
        "static int cl_rt_subst(const char *tmpl, const ClRtVar *vs, size_t nv,\n"
        "                       char *out, size_t cap) {\n"
        "    size_t len = 0; int in_q = 0; const char *p = tmpl;\n"
        "    while (*p) {\n"
        "        if (*p == '\\'') { in_q = !in_q; if (len + 1u >= cap) return -1; out[len++] = *p++; continue; }\n"
        "        if (!in_q && *p == '&' && (isalpha((unsigned char)p[1]) || p[1] == '_')) {\n"
        "            char vn[32]; size_t vl = 0; const char *q = p + 1; int idx;\n"
        "            while ((isalnum((unsigned char)*q) || *q == '_') && vl + 1u < sizeof(vn))\n"
        "                vn[vl++] = (char)toupper((unsigned char)*q++);\n"
        "            vn[vl] = '\\0'; idx = cl_rt_find(vs, nv, vn);\n"
        "            if (idx >= 0) {\n"
        "                char tv[512]; size_t tl;\n"
        "                cl_rt_var_get(vs, nv, idx, tv, sizeof(tv)); cl_rt_trim(tv);\n"
        "                tl = strlen(tv); if (len + tl >= cap) return -1;\n"
        "                memcpy(out + len, tv, tl); len += tl; p = q; continue;\n"
        "            }\n"
        "        }\n"
        "        if (len + 1u >= cap) return -1;\n"
        "        out[len++] = *p++;\n"
        "    }\n"
        "    out[len] = '\\0'; return 0;\n"
        "}\n"
        "static void cl_rt_eval_chgvar(const char *expr, const ClRtVar *vs, size_t nv,\n"
        "                              char *dst, size_t cap);\n"
        "static ClRtVal cl_rt_parse_cat(const char **pp, const ClRtVar *vs, size_t nv);\n"
        "static ClRtVal cl_rt_parse_primary(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    const char *p = *pp;\n"
        "    ClRtVal r; memset(&r, 0, sizeof(r));\n"
        "    while (*p && isspace((unsigned char)*p)) p++;\n"
        "    if (*p == '(') {\n"
        "        p++; *pp = p; r = cl_rt_parse_cat(pp, vs, nv); p = *pp;\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if (*p == ')') p++;\n"
        "        *pp = p; return r;\n"
        "    }\n"
        "    if (*p == '\\'') {\n"
        "        size_t k = 0; p++;\n"
        "        while (*p) {\n"
        "            if (*p == '\\'') { if (p[1] == '\\'') { if (k + 1u < sizeof(r.str)) r.str[k++] = '\\''; p += 2; continue; } p++; break; }\n"
        "            if (k + 1u < sizeof(r.str)) r.str[k++] = *p;\n"
        "            p++;\n"
        "        }\n"
        "        r.str[k] = '\\0'; *pp = p; return r;\n"
        "    }\n"
        "    if (*p == '%') {\n"
        "        char bname[32]; size_t bl = 0; char inner[512]; size_t il = 0; int depth = 0, inq = 0;\n"
        "        p++;\n"
        "        while (isalpha((unsigned char)*p) && bl + 1u < sizeof(bname)) bname[bl++] = (char)toupper((unsigned char)*p++);\n"
        "        bname[bl] = '\\0';\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if (*p == '(') {\n"
        "            p++; depth = 1;\n"
        "            while (*p && depth > 0) {\n"
        "                if (*p == '\\'') inq = !inq;\n"
        "                else if (!inq && *p == '(') depth++;\n"
        "                else if (!inq && *p == ')') { depth--; if (depth == 0) { p++; break; } }\n"
        "                if (il + 1u < sizeof(inner)) inner[il++] = *p;\n"
        "                p++;\n"
        "            }\n"
        "        }\n"
        "        inner[il] = '\\0';\n"
        "        if (strcmp(bname, \"SST\") == 0 || strcmp(bname, \"SUBSTRING\") == 0) {\n"
        "            char its[4][256]; size_t ni = 0;\n"
        "            if (ibmi_build_split_list(inner, its, 4u, &ni) == 0 && ni >= 3u) {\n"
        "                char sv[512], s1[64], s2[64]; int64_t pos = 1, ln = 0; size_t sl;\n"
        "                cl_rt_eval_chgvar(its[0], vs, nv, sv, sizeof(sv));\n"
        "                cl_rt_eval_chgvar(its[1], vs, nv, s1, sizeof(s1));\n"
        "                cl_rt_eval_chgvar(its[2], vs, nv, s2, sizeof(s2));\n"
        "                (void)cl_rt_parse_i64(s1, &pos); (void)cl_rt_parse_i64(s2, &ln);\n"
        "                sl = strlen(sv);\n"
        "                if (pos >= 1 && ln > 0 && (size_t)(pos - 1) < sl) {\n"
        "                    size_t avail = sl - (size_t)(pos - 1);\n"
        "                    size_t cp = (size_t)ln < avail ? (size_t)ln : avail;\n"
        "                    if (cp >= sizeof(r.str)) cp = sizeof(r.str) - 1u;\n"
        "                    memcpy(r.str, sv + (pos - 1), cp); r.str[cp] = '\\0';\n"
        "                }\n"
        "            }\n"
        "        } else if (strcmp(bname, \"TRIM\") == 0 || strcmp(bname, \"TRIMR\") == 0 || strcmp(bname, \"TRIML\") == 0) {\n"
        "            char its[4][256]; size_t ni = 0;\n"
        "            char sv[512], chs[64];\n"
        "            if (ibmi_build_split_list(inner, its, 4u, &ni) == 0 && ni >= 2u) {\n"
        "                cl_rt_eval_chgvar(its[0], vs, nv, sv, sizeof(sv));\n"
        "                cl_rt_eval_chgvar(its[1], vs, nv, chs, sizeof(chs));\n"
        "                ibmi_rt_trim_chars(sv, chs, strcmp(bname, \"TRIMR\") != 0, strcmp(bname, \"TRIML\") != 0, r.str, sizeof(r.str));\n"
        "            } else {\n"
        "                char *s = sv;\n"
        "                cl_rt_eval_chgvar(inner, vs, nv, sv, sizeof(sv));\n"
        "                if (strcmp(bname, \"TRIMR\") != 0) while (*s == ' ') s++;\n"
        "                if (strcmp(bname, \"TRIML\") != 0) cl_rt_trim(s);\n"
        "                snprintf(r.str, sizeof(r.str), \"%s\", s);\n"
        "            }\n"
        "        } else if (strcmp(bname, \"LEN\") == 0) {\n"
        "            char sv[512]; cl_rt_eval_chgvar(inner, vs, nv, sv, sizeof(sv));\n"
        "            r.is_num = 1; r.scale = 0u; r.num = (ibmi_i128_t)strlen(sv);\n"
        "            snprintf(r.str, sizeof(r.str), \"%zu\", strlen(sv));\n"
        "        } else if (strcmp(bname, \"CHAR\") == 0) {\n"
        "            char sv[512]; char *s = sv;\n"
        "            cl_rt_eval_chgvar(inner, vs, nv, sv, sizeof(sv));\n"
        "            while (*s == ' ') s++;\n"
        "            cl_rt_trim(s);\n"
        "            snprintf(r.str, sizeof(r.str), \"%s\", s);\n"
        "        } else {\n"
        "            cl_rt_eval_chgvar(inner, vs, nv, r.str, sizeof(r.str));\n"
        "        }\n"
        "        *pp = p; return r;\n"
        "    }\n"
        "    if (*p == '&') {\n"
        "        char vn[32]; size_t vl = 0; int idx; p++;\n"
        "        while ((isalnum((unsigned char)*p) || *p == '_') && vl + 1u < sizeof(vn))\n"
        "            vn[vl++] = (char)toupper((unsigned char)*p++);\n"
        "        vn[vl] = '\\0'; idx = cl_rt_find(vs, nv, vn);\n"
        "        if (idx >= 0) {\n"
        "            cl_rt_var_get(vs, nv, idx, r.str, sizeof(r.str));\n"
        "            if (vs[idx].kind == 2 || vs[idx].kind == 4 || vs[idx].kind == 5) {\n"
        "                r.scale = (vs[idx].kind == 2) ? vs[idx].dec : 0u;\n"
        "                if (ibmi_rt_parse_dec128(r.str, r.scale, &r.num) == 0) r.is_num = 1;\n"
        "            }\n"
        "        }\n"
        "        *pp = p; return r;\n"
        "    }\n"
        "    {\n"
        "        size_t k = 0; int is_num_tok = 1; int saw_dig = 0, saw_dot = 0;\n"
        "        while (*p && !isspace((unsigned char)*p) && *p != '(' && *p != ')') {\n"
        "            if (k > 0 && (*p == '+' || *p == '-' || *p == '*' || *p == '/')) {\n"
        "                if (is_num_tok || p[1] == '\\0' || isspace((unsigned char)p[1])) break;\n"
        "            }\n"
        "            if (isdigit((unsigned char)*p)) saw_dig = 1;\n"
        "            else if (*p == '.' && !saw_dot) saw_dot = 1;\n"
        "            else is_num_tok = 0;\n"
        "            if (k + 1u < sizeof(r.str)) r.str[k++] = *p;\n"
        "            p++;\n"
        "        }\n"
        "        r.str[k] = '\\0';\n"
        "        if (is_num_tok && saw_dig) {\n"
        "            r.scale = cl_rt_str_scale(r.str);\n"
        "            if (ibmi_rt_parse_dec128(r.str, r.scale, &r.num) == 0) r.is_num = 1;\n"
        "        }\n"
        "    }\n"
        "    *pp = p; return r;\n"
        "}\n"
        "static ClRtVal cl_rt_parse_unary(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    const char *p = *pp;\n"
        "    while (*p && isspace((unsigned char)*p)) p++;\n"
        "    if ((*p == '+' || *p == '-') && (isdigit((unsigned char)p[1]) || p[1] == '.' || p[1] == '(' || p[1] == '&' || isspace((unsigned char)p[1]))) {\n"
        "        char op = *p++; ClRtVal v;\n"
        "        *pp = p; v = cl_rt_parse_unary(pp, vs, nv);\n"
        "        if (op == '-') {\n"
        "            ibmi_i128_t n = 0;\n"
        "            if (cl_rt_val_to_num(&v, v.scale, &n)) {\n"
        "                (void)ibmi_rt_dec128_neg(n, &v.num); v.is_num = 1;\n"
        "                ibmi_rt_fmt_dec128(v.num, v.scale, v.str, sizeof(v.str));\n"
        "            }\n"
        "        }\n"
        "        return v;\n"
        "    }\n"
        "    *pp = p;\n"
        "    return cl_rt_parse_primary(pp, vs, nv);\n"
        "}\n"
        "static ClRtVal cl_rt_parse_mul(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    ClRtVal lhs = cl_rt_parse_unary(pp, vs, nv);\n"
        "    for (;;) {\n"
        "        const char *p = *pp; char op;\n"
        "        ClRtVal rhs, out; ibmi_i128_t a = 0, b = 0, rv = 0; unsigned sc;\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if ((*p == '*' && !isalpha((unsigned char)p[1])) || *p == '/') { op = *p++; }\n"
        "        else break;\n"
        "        *pp = p; rhs = cl_rt_parse_unary(pp, vs, nv);\n"
        "        memset(&out, 0, sizeof(out));\n"
        "        if (op == '*') {\n"
        "            unsigned sa = lhs.is_num ? lhs.scale : cl_rt_str_scale(lhs.str);\n"
        "            unsigned sb = rhs.is_num ? rhs.scale : cl_rt_str_scale(rhs.str);\n"
        "            sc = sa + sb; if (sc > 9u) sc = 9u;\n"
        "            (void)cl_rt_val_to_num(&lhs, sa, &a); (void)cl_rt_val_to_num(&rhs, sb, &b);\n"
        "            (void)ibmi_rt_dec128_mul_div_round(a, sa, b, sb, 1, 0u, sc, 0, &rv);\n"
        "        } else {\n"
        "            unsigned sa = lhs.is_num ? lhs.scale : cl_rt_str_scale(lhs.str);\n"
        "            unsigned sb = rhs.is_num ? rhs.scale : cl_rt_str_scale(rhs.str);\n"
        "            sc = sa > sb ? sa : sb; if (sc < 6u) sc = 6u;\n"
        "            (void)cl_rt_val_to_num(&lhs, sa, &a); (void)cl_rt_val_to_num(&rhs, sb, &b);\n"
        "            if (b != 0) (void)ibmi_rt_dec128_mul_div_round(a, sa, 1, 0u, b, sb, sc, 0, &rv);\n"
        "        }\n"
        "        out.is_num = 1; out.num = rv; out.scale = sc;\n"
        "        ibmi_rt_fmt_dec128(rv, sc, out.str, sizeof(out.str));\n"
        "        lhs = out;\n"
        "    }\n"
        "    return lhs;\n"
        "}\n"
        "static ClRtVal cl_rt_parse_add(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    ClRtVal lhs = cl_rt_parse_mul(pp, vs, nv);\n"
        "    for (;;) {\n"
        "        const char *p = *pp; char op;\n"
        "        ClRtVal rhs, out; ibmi_i128_t a = 0, b = 0, rv = 0; unsigned sa, sb, sc;\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if ((*p == '+' || *p == '-') && !isalpha((unsigned char)p[1])) { op = *p++; }\n"
        "        else break;\n"
        "        *pp = p; rhs = cl_rt_parse_mul(pp, vs, nv);\n"
        "        sa = lhs.is_num ? lhs.scale : cl_rt_str_scale(lhs.str);\n"
        "        sb = rhs.is_num ? rhs.scale : cl_rt_str_scale(rhs.str);\n"
        "        sc = sa > sb ? sa : sb;\n"
        "        (void)cl_rt_val_to_num(&lhs, sc, &a); (void)cl_rt_val_to_num(&rhs, sc, &b);\n"
        "        if (op == '+') (void)ibmi_rt_dec128_add(a, b, &rv);\n"
        "        else (void)ibmi_rt_dec128_sub(a, b, &rv);\n"
        "        memset(&out, 0, sizeof(out));\n"
        "        out.is_num = 1; out.num = rv; out.scale = sc;\n"
        "        ibmi_rt_fmt_dec128(rv, sc, out.str, sizeof(out.str));\n"
        "        lhs = out;\n"
        "    }\n"
        "    return lhs;\n"
        "}\n"
        "static ClRtVal cl_rt_parse_cat(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    ClRtVal lhs = cl_rt_parse_add(pp, vs, nv);\n"
        "    for (;;) {\n"
        "        const char *p = *pp; int op = 0;\n"
        "        ClRtVal rhs, out; char ls[512], rs[512]; size_t ll, rl;\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if (strncasecmp(p, \"*TCAT\", 5) == 0 && !isalnum((unsigned char)p[5])) { op = 2; p += 5; }\n"
        "        else if (strncasecmp(p, \"*BCAT\", 5) == 0 && !isalnum((unsigned char)p[5])) { op = 3; p += 5; }\n"
        "        else if (strncasecmp(p, \"*CAT\", 4) == 0 && !isalnum((unsigned char)p[4])) { op = 1; p += 4; }\n"
        "        else if (p[0] == '|' && p[1] == '<') { op = 2; p += 2; }\n"
        "        else if (p[0] == '|' && p[1] == '>') { op = 3; p += 2; }\n"
        "        else if (p[0] == '|' && p[1] == '|') { op = 1; p += 2; }\n"
        "        else break;\n"
        "        *pp = p; rhs = cl_rt_parse_add(pp, vs, nv);\n"
        "        cl_rt_val_to_str(&lhs, ls, sizeof(ls));\n"
        "        cl_rt_val_to_str(&rhs, rs, sizeof(rs));\n"
        "        ll = strlen(ls);\n"
        "        if (op == 2 || op == 3) {\n"
        "            while (ll > 0u && ls[ll - 1u] == ' ') ls[--ll] = '\\0';\n"
        "            if (op == 3 && ll > 0u && rs[0] != '\\0' && ll + 1u < sizeof(ls)) { ls[ll++] = ' '; ls[ll] = '\\0'; }\n"
        "        }\n"
        "        rl = strlen(rs);\n"
        "        if (ll + rl >= sizeof(out.str)) rl = sizeof(out.str) - 1u - ll;\n"
        "        memset(&out, 0, sizeof(out));\n"
        "        memcpy(out.str, ls, ll); memcpy(out.str + ll, rs, rl); out.str[ll + rl] = '\\0';\n"
        "        lhs = out;\n"
        "    }\n"
        "    return lhs;\n"
        "}\n"
        "static void cl_rt_eval_chgvar(const char *expr, const ClRtVar *vs, size_t nv,\n"
        "                              char *dst, size_t cap) {\n"
        "    const char *p = expr; ClRtVal v;\n"
        "    if (dst == NULL || cap == 0u) return;\n"
        "    if (p == NULL) { dst[0] = '\\0'; return; }\n"
        "    v = cl_rt_parse_cat(&p, vs, nv);\n"
        "    cl_rt_val_to_str(&v, dst, cap);\n"
        "}\n"
        "static void cl_rt_sst_assign(ClRtVar *vs, size_t nv, int idx, const char *pos_e,\n"
        "                             const char *len_e, const char *val_e) {\n"
        "    char cur[512], ps[64], ls[64], vs_buf[512]; int64_t pos = 1, ln = 0; size_t cur_l, vlen, i;\n"
        "    cl_rt_var_get(vs, nv, idx, cur, sizeof(cur));\n"
        "    cl_rt_eval_chgvar(pos_e, vs, nv, ps, sizeof(ps));\n"
        "    cl_rt_eval_chgvar(len_e, vs, nv, ls, sizeof(ls));\n"
        "    cl_rt_eval_chgvar(val_e, vs, nv, vs_buf, sizeof(vs_buf));\n"
        "    (void)cl_rt_parse_i64(ps, &pos); (void)cl_rt_parse_i64(ls, &ln);\n"
        "    if (pos < 1 || ln <= 0 || (size_t)(pos - 1) >= sizeof(cur) - 1u) return;\n"
        "    cur_l = strlen(cur);\n"
        "    while (cur_l < (size_t)(pos - 1 + ln) && cur_l + 1u < sizeof(cur)) cur[cur_l++] = ' ';\n"
        "    cur[cur_l] = '\\0';\n"
        "    vlen = strlen(vs_buf);\n"
        "    for (i = 0; i < (size_t)ln && (size_t)(pos - 1) + i + 1u < sizeof(cur); i++) {\n"
        "        cur[(size_t)(pos - 1) + i] = (i < vlen) ? vs_buf[i] : ' ';\n"
        "    }\n"
        "    cl_rt_var_set(vs, nv, idx, cur);\n"
        "}\n"
        "static int cl_rt_cond_or(const char **pp, const ClRtVar *vs, size_t nv);\n"
        "static int cl_rt_cond_atom(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    const char *p = *pp;\n"
        "    ClRtVal lv, rv; char lhs[512], rhs[512]; int op = 0;\n"
        "    while (*p && isspace((unsigned char)*p)) p++;\n"
        "    if (strncasecmp(p, \"*NOT\", 4) == 0 && !isalnum((unsigned char)p[4])) { p += 4; *pp = p; return !cl_rt_cond_atom(pp, vs, nv); }\n"
        "    if (*p == '^' || *p == '!') { p++; *pp = p; return !cl_rt_cond_atom(pp, vs, nv); }\n"
        "    if (*p == '(') {\n"
        "        /* Check if parenthesized sub-condition or arithmetic expression */\n"
        "        const char *save = p; int r;\n"
        "        p++; *pp = p; r = cl_rt_cond_or(pp, vs, nv); p = *pp;\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if (*p == ')') {\n"
        "            const char *after = p + 1;\n"
        "            while (*after && isspace((unsigned char)*after)) after++;\n"
        "            if (*after == '\\0' || *after == ')' || *after == '&' || (*after == '|' && after[1] != '<' && after[1] != '>' && after[1] != '|')\n"
        "                    || (strncasecmp(after, \"*AND\", 4) == 0 && !isalnum((unsigned char)after[4]))\n"
        "                    || (strncasecmp(after, \"*OR\", 3) == 0 && !isalnum((unsigned char)after[3]))) {\n"
        "                *pp = p + 1; return r;\n"
        "            }\n"
        "        }\n"
        "        p = save;\n"
        "    }\n"
        "    lv = cl_rt_parse_cat(&p, vs, nv);\n"
        "    cl_rt_val_to_str(&lv, lhs, sizeof(lhs));\n"
        "    while (*p && isspace((unsigned char)*p)) p++;\n"
        "    if (strncasecmp(p, \"*EQ\", 3) == 0 && !isalnum((unsigned char)p[3])) { op = 1; p += 3; }\n"
        "    else if (strncasecmp(p, \"*NE\", 3) == 0 && !isalnum((unsigned char)p[3])) { op = 2; p += 3; }\n"
        "    else if (strncasecmp(p, \"*LT\", 3) == 0 && !isalnum((unsigned char)p[3])) { op = 3; p += 3; }\n"
        "    else if (strncasecmp(p, \"*LE\", 3) == 0 && !isalnum((unsigned char)p[3])) { op = 4; p += 3; }\n"
        "    else if (strncasecmp(p, \"*GT\", 3) == 0 && !isalnum((unsigned char)p[3])) { op = 5; p += 3; }\n"
        "    else if (strncasecmp(p, \"*GE\", 3) == 0 && !isalnum((unsigned char)p[3])) { op = 6; p += 3; }\n"
        "    else if (p[0] == '<' && p[1] == '=') { op = 4; p += 2; }\n"
        "    else if (p[0] == '>' && p[1] == '=') { op = 6; p += 2; }\n"
        "    else if ((p[0] == '!' || p[0] == '^') && p[1] == '=') { op = 2; p += 2; }\n"
        "    else if (p[0] == '<' && p[1] == '>') { op = 2; p += 2; }\n"
        "    else if (p[0] == '=') { op = 1; p++; }\n"
        "    else if (p[0] == '<') { op = 3; p++; }\n"
        "    else if (p[0] == '>') { op = 5; p++; }\n"
        "    if (op == 0) {\n"
        "        *pp = p;\n"
        "        cl_rt_trim(lhs);\n"
        "        return lhs[0] != '\\0' && strcmp(lhs, \"0\") != 0;\n"
        "    }\n"
        "    rv = cl_rt_parse_cat(&p, vs, nv);\n"
        "    cl_rt_val_to_str(&rv, rhs, sizeof(rhs));\n"
        "    *pp = p;\n"
        "    { ibmi_i128_t a = 0, b = 0; int c;\n"
        "      if (cl_rt_val_to_num(&lv, 9u, &a) && cl_rt_val_to_num(&rv, 9u, &b)) c = (a < b) ? -1 : (a > b ? 1 : 0);\n"
        "      else { cl_rt_trim(lhs); cl_rt_trim(rhs); c = strcmp(lhs, rhs); }\n"
        "      if (op == 1) return c == 0;\n"
        "      if (op == 2) return c != 0;\n"
        "      if (op == 3) return c < 0;\n"
        "      if (op == 4) return c <= 0;\n"
        "      if (op == 5) return c > 0;\n"
        "      return c >= 0;\n"
        "    }\n"
        "}\n"
        "static int cl_rt_cond_and(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    int r = cl_rt_cond_atom(pp, vs, nv);\n"
        "    for (;;) {\n"
        "        const char *p = *pp;\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if (strncasecmp(p, \"*AND\", 4) == 0 && !isalnum((unsigned char)p[4])) { p += 4; }\n"
        "        else if (*p == '&' && !isalpha((unsigned char)p[1])) { p++; }\n"
        "        else break;\n"
        "        *pp = p;\n"
        "        { int rhs = cl_rt_cond_atom(pp, vs, nv); r = (r && rhs); }\n"
        "    }\n"
        "    return r;\n"
        "}\n"
        "static int cl_rt_cond_or(const char **pp, const ClRtVar *vs, size_t nv) {\n"
        "    int r = cl_rt_cond_and(pp, vs, nv);\n"
        "    for (;;) {\n"
        "        const char *p = *pp;\n"
        "        while (*p && isspace((unsigned char)*p)) p++;\n"
        "        if (strncasecmp(p, \"*OR\", 3) == 0 && !isalnum((unsigned char)p[3])) { p += 3; }\n"
        "        else if (*p == '|' && p[1] != '<' && p[1] != '>' && p[1] != '|') { p++; }\n"
        "        else break;\n"
        "        *pp = p;\n"
        "        { int rhs = cl_rt_cond_and(pp, vs, nv); r = (r || rhs); }\n"
        "    }\n"
        "    return r;\n"
        "}\n"
        "static int cl_rt_eval_cond(const char *cond, const ClRtVar *vs, size_t nv) {\n"
        "    const char *p = cond;\n"
        "    if (p == NULL || p[0] == '\\0') return 0;\n"
        "    return cl_rt_cond_or(&p, vs, nv);\n"
        "}\n"
        "static int cl_rt_mon_match(const char *pats, const char *actual) {\n"
        "    char items[16][256]; size_t n = 0, i;\n"
        "    if (!pats || !pats[0]) return 0;\n"
        "    if (ibmi_build_split_list(pats, items, 16u, &n) != 0) return 0;\n"
        "    for (i = 0; i < n; i++) {\n"
        "        const char *pt = items[i];\n"
        "        if (cl_rt_eq_ci(pt, \"CPF0000\") || cl_rt_eq_ci(pt, \"*ALL\")) return 1;\n"
        "        if (actual && cl_rt_eq_ci(pt, actual)) return 1;\n"
        "        if (actual && strlen(pt) == 7u && strlen(actual) == 7u\n"
        "                && pt[5] == '0' && pt[6] == '0' && strncasecmp(pt, actual, 5u) == 0) return 1;\n"
        "    }\n"
        "    return 0;\n"
        "}\n\n"
        "int ibmi_pgm_main(IbmiJob *job, IbmiCallArg *args, size_t n_args,\n"
        "                  char *err, size_t err_size) {\n"
        "    IbmiBuildCtx bctx;\n"
        "    IbmiBuildResult sres;\n"
        "    char cmdbuf[2048];\n"
        "    const char *env_src = getenv(\"IBMI_SRC_DIR\");\n"
        "    const char *env_cc = getenv(\"IBMI_CC\");\n"
        "    const char *env_inc = getenv(\"IBMI_INCLUDE_DIR\");\n"
        "    const char *global_mon = \"\";\n"
        "    int rc = 0, last_cmd_rc = 0;\n");

    if (dclf_file[0] != '\0') {
        sb_append(c_out, "    IbmiRpgFile dclf_f_; int dclf_open_ = 0;\n");
    }
    sb_printf(c_out, "    ClRtVar vars[%zu];\n", nvars > 0 ? nvars : 1u);
    sb_printf(c_out, "    const size_t nvars = %zuu;\n", nvars);
    sb_append(c_out,
        "    (void)args; (void)n_args; (void)sres; (void)cmdbuf;\n"
        "    (void)global_mon; (void)rc; (void)last_cmd_rc; (void)vars; (void)nvars;\n"
        "    (void)cl_rt_subst; (void)cl_rt_eval_chgvar; (void)cl_rt_sst_assign;\n"
        "    (void)cl_rt_eval_cond; (void)cl_rt_mon_match; (void)cl_rt_var_get; (void)cl_rt_var_set;\n"
        "    memset(&sres, 0, sizeof(sres));\n");
    if (dclf_file[0] != '\0') {
        sb_append(c_out, "    memset(&dclf_f_, 0, sizeof(dclf_f_));\n");
    }
    sb_append(c_out,
        "    if (job == NULL) {\n"
        "        if (err && err_size) snprintf(err, err_size, \"NULL job\");\n"
        "        return -1;\n"
        "    }\n"
        "    ibmi_build_ctx_init(&bctx, job);\n"
        "    if (job->disallow_raw_paths) {\n"
        "        bctx.confine_paths = 1;\n"
        "        bctx.disallow_host_build = 1;\n"
        "        if (job->spool_dir[0] != '\\0') bctx.tostmf_root = job->spool_dir;\n"
        "    }\n");

    /* Bake compile-time src_root / cc_path / include_dir as fallbacks */
    sb_append(c_out, "    bctx.src_root = (env_src && env_src[0]) ? env_src : ");
    if (ctx != NULL && ctx->src_root != NULL && ctx->src_root[0] != '\0') {
        char abs_root[PATH_MAX];
        if (make_abs_path(ctx->src_root, abs_root, sizeof(abs_root)) == 0) {
            sb_append_c_string(c_out, abs_root);
        } else {
            sb_append_c_string(c_out, ctx->src_root);
        }
    } else {
        sb_append(c_out, "NULL");
    }
    sb_append(c_out, ";\n");
    sb_append(c_out, "    bctx.cc_path = (env_cc && env_cc[0]) ? env_cc : ");
    if (ctx != NULL && ctx->cc_path != NULL && ctx->cc_path[0] != '\0') {
        sb_append_c_string(c_out, ctx->cc_path);
    } else {
        sb_append(c_out, "NULL");
    }
    sb_append(c_out, ";\n");
    sb_append(c_out, "    bctx.include_dir = (env_inc && env_inc[0]) ? env_inc : ");
    if (ctx != NULL && ctx->include_dir != NULL && ctx->include_dir[0] != '\0') {
        char abs_inc[PATH_MAX];
        if (make_abs_path(ctx->include_dir, abs_inc, sizeof(abs_inc)) == 0) {
            sb_append_c_string(c_out, abs_inc);
        } else {
            sb_append_c_string(c_out, ctx->include_dir);
        }
    } else {
        sb_append(c_out, "NULL");
    }
    sb_append(c_out, ";\n");

    /* Initialize declared CL variables (and decode IN params from args[] using IBM i binary ABI) */
    sb_append(c_out, "    memset(vars, 0, sizeof(vars));\n");
    for (i = 0u; i < nvars; i++) {
        sb_printf(c_out, "    vars[%zu].name = ", i);
        sb_append_c_string(c_out, vars[i].name);
        sb_printf(c_out, "; vars[%zu].kind = %d; vars[%zu].len = %uu; vars[%zu].dec = %uu; "
                  "vars[%zu].def_base = %d; vars[%zu].def_pos = %uu;\n",
                  i, (int)vars[i].kind, i, vars[i].len, i, vars[i].dec,
                  i, vars[i].def_base_idx, i, vars[i].def_pos);
        if (vars[i].def_base_idx < 0 || vars[i].init_val[0] != '\0') {
            sb_printf(c_out, "    cl_rt_var_set(vars, nvars, %zu, ", i);
            sb_append_c_string(c_out, vars[i].init_val);
            sb_append(c_out, ");\n");
        }
        if (vars[i].param_idx >= 0) {
            int pk = vars[i].param_idx;
            if (vars[i].kind == CL_VAR_DEC) {
                unsigned digits = vars[i].len > 0u && vars[i].len <= 31u ? vars[i].len : 15u;
                unsigned plen = (digits + 2u) / 2u;
                sb_printf(c_out,
                    "    if (n_args > %du && args[%d].ptr != NULL "
                    "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_IN))) {\n"
                    "        ibmi_i128_t dv_ = 0; char tv_[128];\n"
                    "        if (args[%d].size == %uu && ibmi_rt_packed_decode128((const uint8_t *)args[%d].ptr, %uu, %uu, &dv_) == 0) {\n"
                    "            ibmi_rt_fmt_dec128(dv_, %uu, tv_, sizeof(tv_)); cl_rt_var_set(vars, nvars, %zu, tv_);\n"
                    "        } else {\n"
                    "            size_t cp = args[%d].size < sizeof(tv_) - 1u ? args[%d].size : sizeof(tv_) - 1u;\n"
                    "            memcpy(tv_, args[%d].ptr, cp); tv_[cp] = '\\0'; cl_rt_trim(tv_); cl_rt_var_set(vars, nvars, %zu, tv_);\n"
                    "        }\n"
                    "    }\n",
                    pk, pk, pk, pk, pk, plen, pk, plen, digits, vars[i].dec, i, pk, pk, pk, i);
            } else if (vars[i].kind == CL_VAR_INT || vars[i].kind == CL_VAR_UINT) {
                sb_printf(c_out,
                    "    if (n_args > %du && args[%d].ptr != NULL "
                    "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_IN))) {\n"
                    "        char tv_[64];\n"
                    "        if (args[%d].size == 2u) { int16_t v_; memcpy(&v_, args[%d].ptr, 2u); snprintf(tv_, sizeof(tv_), \"%%d\", (int)v_); }\n"
                    "        else if (args[%d].size == 4u) { int32_t v_; memcpy(&v_, args[%d].ptr, 4u); snprintf(tv_, sizeof(tv_), \"%%\" PRId32, v_); }\n"
                    "        else if (args[%d].size == 8u) { int64_t v_; memcpy(&v_, args[%d].ptr, 8u); snprintf(tv_, sizeof(tv_), \"%%\" PRId64, v_); }\n"
                    "        else { size_t cp = args[%d].size < sizeof(tv_) - 1u ? args[%d].size : sizeof(tv_) - 1u; memcpy(tv_, args[%d].ptr, cp); tv_[cp] = '\\0'; }\n"
                    "        cl_rt_var_set(vars, nvars, %zu, tv_);\n"
                    "    }\n",
                    pk, pk, pk, pk, pk, pk, pk, pk, pk, pk, pk, pk, pk, i);
            } else {
                sb_printf(c_out,
                    "    if (n_args > %du && args[%d].ptr != NULL "
                    "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_IN))) {\n"
                    "        char tv_[512]; size_t cp = args[%d].size < sizeof(tv_) - 1u ? args[%d].size : sizeof(tv_) - 1u;\n"
                    "        memcpy(tv_, args[%d].ptr, cp); tv_[cp] = '\\0'; cl_rt_trim(tv_); cl_rt_var_set(vars, nvars, %zu, tv_);\n"
                    "    }\n",
                    pk, pk, pk, pk, pk, pk, pk, i);
            }
        }
    }

    /* Pass 2: emit executable statements & structured control flow */
    for (i = 0u; i < nstmts; i++) {
        IbmiBuildClParsed p;
        size_t indent = 1u + bdepth;

        if (stmts[i].label[0] != '\0') {
            char clbl[64];
            size_t gi;
            int is_used = 0;
            cl_sanitize_c_label(stmts[i].label, clbl, sizeof(clbl));
            for (gi = 0u; gi < ngoto_labels; gi++) {
                if (strcmp(goto_labels[gi], clbl) == 0) { is_used = 1; break; }
            }
            if (is_used) {
                sb_printf(c_out, "cl_lbl_%s:;\n", clbl);
            }
        }
        if (stmts[i].text[0] == '\0') continue;

        (void)ibmi_build_parse_cl(stmts[i].text, &p, err, sizeof(err));

        if (eq_ci(p.command, "PGM") || eq_ci(p.command, "DCL") || eq_ci(p.command, "DCLF")) {
            continue;
        }
        if (eq_ci(p.command, "ENDPGM")) {
            need_exit_label = 1;
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "goto cl_exit;\n");
            break;
        }
        if (eq_ci(p.command, "MONMSG")) {
            const char *mid = ibmi_build_cl_get(&p, "MSGID");
            const char *exec_s = ibmi_build_cl_get(&p, "EXEC");
            if (mid == NULL && p.param_count > 0u) mid = p.params[0].value;
            if (!saw_exec_stmt && (exec_s == NULL || exec_s[0] == '\0')) {
                if (mid != NULL && mid[0] != '\0') {
                    cl_emit_indent(c_out, indent);
                    sb_append(c_out, "global_mon = ");
                    sb_append_c_string(c_out, mid);
                    sb_append(c_out, ";\n");
                }
                continue;
            }
            if (exec_s != NULL && eq_ci(exec_s, "DO")) {
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "if (last_cmd_rc != 0 && cl_rt_mon_match(");
                sb_append_c_string(c_out, mid != NULL ? mid : "CPF0000");
                sb_append(c_out, ", (sres.diag_count > 0) ? sres.diags[0].msgid : \"CPF0001\")) {\n");
                cl_emit_indent(c_out, indent + 1u);
                sb_append(c_out, "last_cmd_rc = 0; rc = 0;\n");
                if (bdepth < 64u) { memset(&bstack[bdepth], 0, sizeof(bstack[0])); bstack[bdepth++].kind = CL_BLK_DO; }
                continue;
            }
            if (exec_s != NULL && exec_s[0] != '\0') {
                IbmiBuildClParsed ep;
                if (ibmi_build_parse_cl(exec_s, &ep, err, sizeof(err)) == 0) {
                    cl_emit_indent(c_out, indent);
                    sb_append(c_out, "if (last_cmd_rc != 0 && cl_rt_mon_match(");
                    sb_append_c_string(c_out, mid != NULL ? mid : "CPF0000");
                    sb_append(c_out, ", (sres.diag_count > 0) ? sres.diags[0].msgid : \"CPF0001\")) {\n");
                    cl_emit_indent(c_out, indent + 1u);
                    sb_append(c_out, "last_cmd_rc = 0; rc = 0;\n");
                    if (cl_emit_action_cmd(exec_s, &ep, vars, nvars, dclf_file, NULL, 0u,
                                           &need_exit_label, indent + 1u, stmts[i].line,
                                           src_path, c_out, res) != 0) {
                        free(stmts);
                        return -1;
                    }
                    cl_emit_indent(c_out, indent);
                    sb_append(c_out, "}\n");
                }
            }
            continue;
        }
        saw_exec_stmt = 1;

        /* Structured control-flow blocks: SELECT / WHEN / OTHERWISE / ENDSELECT */
        if (eq_ci(p.command, "SELECT")) {
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "{\n");
            if (bdepth < 64u) {
                memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                bstack[bdepth].kind = CL_BLK_SELECT;
                bstack[bdepth].has_when = 0;
                bdepth++;
            }
            continue;
        }
        if (eq_ci(p.command, "WHEN")) {
            const char *cond = ibmi_build_cl_get(&p, "COND");
            const char *then_s = ibmi_build_cl_get(&p, "THEN");
            char tail_buf[1024];
            int is_first = 1;
            if (cond == NULL && p.param_count >= 1u) cond = p.params[0].value;
            if (then_s == NULL) {
                cl_extract_tail_cmd(stmts[i].text, 1, tail_buf, sizeof(tail_buf));
                if (tail_buf[0] != '\0') then_s = tail_buf;
            }
            if (bdepth > 0u && bstack[bdepth - 1u].kind == CL_BLK_SELECT) {
                is_first = !bstack[bdepth - 1u].has_when;
                bstack[bdepth - 1u].has_when = 1;
            }
            cl_emit_indent(c_out, indent);
            sb_append(c_out, is_first ? "if (cl_rt_eval_cond(" : "else if (cl_rt_eval_cond(");
            sb_append_c_string(c_out, cond != NULL ? cond : "0");
            sb_append(c_out, ", vars, nvars)) {\n");
            if (then_s != NULL && eq_ci(then_s, "DO")) {
                if (bdepth < 64u) {
                    memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                    bstack[bdepth++].kind = CL_BLK_WHEN;
                }
            } else if (then_s != NULL && then_s[0] != '\0') {
                IbmiBuildClParsed tp;
                if (ibmi_build_parse_cl(then_s, &tp, err, sizeof(err)) != 0) {
                    unsigned ln = stmts[i].line;
                    free(stmts);
                    return res_fail(res, "CPD0013", 30, ln, src_path, "%s", err);
                }
                if (cl_emit_action_cmd(then_s, &tp, vars, nvars, dclf_file, NULL, 0u,
                                       &need_exit_label, indent + 1u, stmts[i].line,
                                       src_path, c_out, res) != 0) {
                    free(stmts);
                    return -1;
                }
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "}\n");
            } else {
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "}\n");
            }
            continue;
        }
        if (eq_ci(p.command, "OTHERWISE")) {
            const char *cmd_s = ibmi_build_cl_get(&p, "CMD");
            char tail_buf[1024];
            int had_when = (bdepth > 0u && bstack[bdepth - 1u].kind == CL_BLK_SELECT && bstack[bdepth - 1u].has_when);
            if (cmd_s == NULL) {
                cl_extract_tail_cmd(stmts[i].text, 0, tail_buf, sizeof(tail_buf));
                if (tail_buf[0] != '\0') cmd_s = tail_buf;
            }
            cl_emit_indent(c_out, indent);
            sb_append(c_out, had_when ? "else {\n" : "{\n");
            if (cmd_s != NULL && eq_ci(cmd_s, "DO")) {
                if (bdepth < 64u) {
                    memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                    bstack[bdepth++].kind = CL_BLK_OTHERWISE;
                }
            } else if (cmd_s != NULL && cmd_s[0] != '\0') {
                IbmiBuildClParsed ep;
                if (ibmi_build_parse_cl(cmd_s, &ep, err, sizeof(err)) != 0) {
                    unsigned ln = stmts[i].line;
                    free(stmts);
                    return res_fail(res, "CPD0013", 30, ln, src_path, "%s", err);
                }
                if (cl_emit_action_cmd(cmd_s, &ep, vars, nvars, dclf_file, NULL, 0u,
                                       &need_exit_label, indent + 1u, stmts[i].line,
                                       src_path, c_out, res) != 0) {
                    free(stmts);
                    return -1;
                }
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "}\n");
            } else {
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "}\n");
            }
            continue;
        }
        if (eq_ci(p.command, "ENDSELECT")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind != CL_BLK_SELECT) {
                unsigned ln = stmts[i].line;
                free(stmts);
                return res_fail(res, "CPD0013", 30, ln, src_path, "ENDSELECT without matching SELECT");
            }
            bdepth--;
            cl_emit_indent(c_out, 1u + bdepth);
            sb_append(c_out, "}\n");
            continue;
        }

        /* Structured control-flow blocks: IF / ELSE / DO / DOWHILE / DOUNTIL / ENDDO */
        if (eq_ci(p.command, "IF")) {
            const char *cond = ibmi_build_cl_get(&p, "COND");
            const char *then_s = ibmi_build_cl_get(&p, "THEN");
            char tail_buf[1024];
            if (cond == NULL && p.param_count >= 1u) cond = p.params[0].value;
            if (then_s == NULL) {
                cl_extract_tail_cmd(stmts[i].text, 1, tail_buf, sizeof(tail_buf));
                if (tail_buf[0] != '\0') then_s = tail_buf;
            }
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "if (cl_rt_eval_cond(");
            sb_append_c_string(c_out, cond != NULL ? cond : "0");
            sb_append(c_out, ", vars, nvars)) {\n");
            if (then_s != NULL && eq_ci(then_s, "DO")) {
                if (bdepth < 64u) {
                    memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                    bstack[bdepth++].kind = CL_BLK_IF;
                }
            } else if (then_s != NULL && then_s[0] != '\0') {
                IbmiBuildClParsed tp;
                if (ibmi_build_parse_cl(then_s, &tp, err, sizeof(err)) != 0) {
                    unsigned ln = stmts[i].line;
                    free(stmts);
                    return res_fail(res, "CPD0013", 30, ln, src_path, "%s", err);
                }
                if (cl_emit_action_cmd(then_s, &tp, vars, nvars, dclf_file, NULL, 0u,
                                       &need_exit_label, indent + 1u, stmts[i].line,
                                       src_path, c_out, res) != 0) {
                    free(stmts);
                    return -1;
                }
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "}\n");
            } else {
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "}\n");
            }
            continue;
        }
        if (eq_ci(p.command, "ELSE")) {
            const char *cmd_s = ibmi_build_cl_get(&p, "CMD");
            char tail_buf[1024];
            if (cmd_s == NULL) {
                cl_extract_tail_cmd(stmts[i].text, 0, tail_buf, sizeof(tail_buf));
                if (tail_buf[0] != '\0') cmd_s = tail_buf;
            }
            if (cmd_s != NULL && eq_ci(cmd_s, "DO")) {
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "else {\n");
                if (bdepth < 64u) {
                    memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                    bstack[bdepth++].kind = CL_BLK_ELSE;
                }
            } else if (cmd_s != NULL && cmd_s[0] != '\0') {
                IbmiBuildClParsed ep;
                if (ibmi_build_parse_cl(cmd_s, &ep, err, sizeof(err)) != 0) {
                    unsigned ln = stmts[i].line;
                    free(stmts);
                    return res_fail(res, "CPD0013", 30, ln, src_path, "%s", err);
                }
                if (eq_ci(ep.command, "IF")) {
                    const char *econd = ibmi_build_cl_get(&ep, "COND");
                    const char *ethen = ibmi_build_cl_get(&ep, "THEN");
                    char etail[1024];
                    if (econd == NULL && ep.param_count >= 1u) econd = ep.params[0].value;
                    if (ethen == NULL) {
                        cl_extract_tail_cmd(cmd_s, 1, etail, sizeof(etail));
                        if (etail[0] != '\0') ethen = etail;
                    }
                    cl_emit_indent(c_out, indent);
                    sb_append(c_out, "else if (cl_rt_eval_cond(");
                    sb_append_c_string(c_out, econd != NULL ? econd : "0");
                    sb_append(c_out, ", vars, nvars)) {\n");
                    if (ethen != NULL && eq_ci(ethen, "DO")) {
                        if (bdepth < 64u) {
                            memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                            bstack[bdepth++].kind = CL_BLK_IF;
                        }
                    } else if (ethen != NULL && ethen[0] != '\0') {
                        IbmiBuildClParsed etp;
                        if (ibmi_build_parse_cl(ethen, &etp, err, sizeof(err)) != 0) {
                            unsigned ln = stmts[i].line;
                            free(stmts);
                            return res_fail(res, "CPD0013", 30, ln, src_path, "%s", err);
                        }
                        if (cl_emit_action_cmd(ethen, &etp, vars, nvars, dclf_file, NULL, 0u,
                                               &need_exit_label, indent + 1u, stmts[i].line,
                                               src_path, c_out, res) != 0) {
                            free(stmts);
                            return -1;
                        }
                        cl_emit_indent(c_out, indent);
                        sb_append(c_out, "}\n");
                    } else {
                        cl_emit_indent(c_out, indent);
                        sb_append(c_out, "}\n");
                    }
                } else {
                    cl_emit_indent(c_out, indent);
                    sb_append(c_out, "else {\n");
                    if (cl_emit_action_cmd(cmd_s, &ep, vars, nvars, dclf_file, NULL, 0u,
                                           &need_exit_label, indent + 1u, stmts[i].line,
                                           src_path, c_out, res) != 0) {
                        free(stmts);
                        return -1;
                    }
                    cl_emit_indent(c_out, indent);
                    sb_append(c_out, "}\n");
                }
            } else {
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "else {\n");
                cl_emit_indent(c_out, indent);
                sb_append(c_out, "}\n");
            }
            continue;
        }
        if (eq_ci(p.command, "DO")) {
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "{\n");
            if (bdepth < 64u) { memset(&bstack[bdepth], 0, sizeof(bstack[0])); bstack[bdepth++].kind = CL_BLK_DO; }
            continue;
        }
        if (eq_ci(p.command, "DOWHILE")) {
            const char *cond = ibmi_build_cl_get(&p, "COND");
            if (cond == NULL && p.param_count >= 1u) cond = p.params[0].value;
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "while (cl_rt_eval_cond(");
            sb_append_c_string(c_out, cond != NULL ? cond : "0");
            sb_append(c_out, ", vars, nvars)) {\n");
            if (bdepth < 64u) { memset(&bstack[bdepth], 0, sizeof(bstack[0])); bstack[bdepth++].kind = CL_BLK_WHILE; }
            continue;
        }
        if (eq_ci(p.command, "DOUNTIL")) {
            const char *cond = ibmi_build_cl_get(&p, "COND");
            if (cond == NULL && p.param_count >= 1u) cond = p.params[0].value;
            cl_emit_indent(c_out, indent);
            sb_append(c_out, "do {\n");
            if (bdepth < 64u) {
                memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                bstack[bdepth].kind = CL_BLK_UNTIL;
                (void)copy_str(bstack[bdepth].cond, sizeof(bstack[bdepth].cond),
                               cond != NULL ? cond : "1");
                bdepth++;
            }
            continue;
        }
        if (eq_ci(p.command, "DOFOR")) {
            const char *var_s = ibmi_build_cl_get(&p, "VAR");
            const char *from_s = ibmi_build_cl_get(&p, "FROM");
            const char *to_s = ibmi_build_cl_get(&p, "TO");
            const char *by_s = ibmi_build_cl_get(&p, "BY");
            char vname[64];
            int vi = -1;
            if (var_s == NULL && p.param_count >= 1u) var_s = p.params[0].value;
            if (from_s == NULL && p.param_count >= 2u) from_s = p.params[1].value;
            if (to_s == NULL && p.param_count >= 3u) to_s = p.params[2].value;
            if (by_s == NULL && p.param_count >= 4u) by_s = p.params[3].value;
            if (by_s == NULL || by_s[0] == '\0') by_s = "1";
            if (var_s != NULL && cl_clean_var_name(var_s, vname, sizeof(vname)) == 0) {
                vi = cl_find_var(vars, nvars, vname);
            }
            cl_emit_indent(c_out, indent);
            sb_printf(c_out, "{ int64_t df_from_%zu = 0, df_to_%zu = 0, df_by_%zu = 1, df_i_%zu; "
                      "char df_s_%zu[64]; cl_rt_eval_chgvar(", i, i, i, i, i);
            sb_append_c_string(c_out, from_s != NULL ? from_s : "1");
            sb_printf(c_out, ", vars, nvars, df_s_%zu, sizeof(df_s_%zu)); cl_rt_parse_i64(df_s_%zu, &df_from_%zu); "
                      "cl_rt_eval_chgvar(", i, i, i, i);
            sb_append_c_string(c_out, to_s != NULL ? to_s : "0");
            sb_printf(c_out, ", vars, nvars, df_s_%zu, sizeof(df_s_%zu)); cl_rt_parse_i64(df_s_%zu, &df_to_%zu); "
                      "cl_rt_eval_chgvar(", i, i, i, i);
            sb_append_c_string(c_out, by_s);
            sb_printf(c_out, ", vars, nvars, df_s_%zu, sizeof(df_s_%zu)); cl_rt_parse_i64(df_s_%zu, &df_by_%zu); "
                      "if (df_by_%zu == 0) df_by_%zu = 1; "
                      "for (df_i_%zu = df_from_%zu; (df_by_%zu > 0 ? df_i_%zu <= df_to_%zu : df_i_%zu >= df_to_%zu); df_i_%zu += df_by_%zu) {\n",
                      i, i, i, i, i, i, i, i, i, i, i, i, i, i, i);
            if (vi >= 0) {
                cl_emit_indent(c_out, indent + 1u);
                sb_printf(c_out, "snprintf(df_s_%zu, sizeof(df_s_%zu), \"%%lld\", (long long)df_i_%zu); "
                          "cl_rt_var_set(vars, nvars, %d, df_s_%zu);\n", i, i, i, vi, i);
            }
            if (bdepth < 64u) {
                memset(&bstack[bdepth], 0, sizeof(bstack[0]));
                bstack[bdepth++].kind = CL_BLK_FOR;
            }
            continue;
        }
        if (eq_ci(p.command, "ENDDO")) {
            if (bdepth == 0u || bstack[bdepth - 1u].kind == CL_BLK_SELECT) {
                unsigned ln = stmts[i].line;
                free(stmts);
                return res_fail(res, "CPD0013", 30, ln, src_path, "ENDDO without matching DO/DOWHILE/DOUNTIL");
            }
            bdepth--;
            cl_emit_indent(c_out, 1u + bdepth);
            if (bstack[bdepth].kind == CL_BLK_UNTIL) {
                sb_append(c_out, "} while (!cl_rt_eval_cond(");
                sb_append_c_string(c_out, bstack[bdepth].cond);
                sb_append(c_out, ", vars, nvars));\n");
            } else if (bstack[bdepth].kind == CL_BLK_FOR) {
                sb_append(c_out, "} }\n");
            } else {
                sb_append(c_out, "}\n");
            }
            continue;
        }

        /* Collect any immediately following simple MONMSG statements (stop before MONMSG EXEC(...)) */
        {
            char mon_ids[8][256];
            size_t nmon = 0u;
            size_t look = i;
            int has_exec_mon = 0;
            while (look + 1u < nstmts && stmts[look + 1u].label[0] == '\0'
                    && stmts[look + 1u].text[0] != '\0') {
                IbmiBuildClParsed mp;
                const char *ex_s;
                if (ibmi_build_parse_cl(stmts[look + 1u].text, &mp, err, sizeof(err)) != 0
                        || !eq_ci(mp.command, "MONMSG")) {
                    break;
                }
                ex_s = ibmi_build_cl_get(&mp, "EXEC");
                if (ex_s != NULL && ex_s[0] != '\0') {
                    has_exec_mon = 1;
                    break;
                }
                look++;
                if (nmon < 8u) {
                    const char *mid = ibmi_build_cl_get(&mp, "MSGID");
                    if (mid == NULL && mp.param_count > 0u) mid = mp.params[0].value;
                    if (mid != NULL) {
                        (void)copy_str(mon_ids[nmon++], 256u, mid);
                    }
                }
            }
            if (has_exec_mon && nmon < 8u) {
                (void)copy_str(mon_ids[nmon++], 256u, "*ALL");
            }
            if (cl_emit_action_cmd(stmts[i].text, &p, vars, nvars, dclf_file,
                                   mon_ids, nmon, &need_exit_label, indent,
                                   stmts[i].line, src_path, c_out, res) != 0) {
                free(stmts);
                return -1;
            }
            i = look;
        }
    }

    while (bdepth > 0u) {
        bdepth--;
        cl_emit_indent(c_out, 1u + bdepth);
        sb_append(c_out, "}\n");
    }

    if (need_exit_label) {
        sb_append(c_out, "cl_exit:;\n");
    }
    if (dclf_file[0] != '\0') {
        sb_append(c_out, "    if (dclf_open_) { ibmi_rt_file_close(&dclf_f_); dclf_open_ = 0; }\n");
    }
    /* Copy OUT parameters back into caller IbmiCallArg buffers using IBM i binary ABI */
    for (i = 0u; i < nvars; i++) {
        if (vars[i].param_idx >= 0) {
            int pk = vars[i].param_idx;
            if (vars[i].kind == CL_VAR_DEC) {
                unsigned digits = vars[i].len > 0u && vars[i].len <= 31u ? vars[i].len : 15u;
                unsigned plen = (digits + 2u) / 2u;
                sb_printf(c_out,
                    "    if (rc == 0 && n_args > %du && args[%d].ptr != NULL "
                    "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_OUT))) {\n"
                    "        char tv_[128]; cl_rt_var_get(vars, nvars, %zu, tv_, sizeof(tv_));\n"
                    "        if (args[%d].size == %uu) {\n"
                    "            ibmi_i128_t dv_ = 0; (void)ibmi_rt_parse_dec128(tv_, %uu, &dv_);\n"
                    "            (void)ibmi_rt_packed_encode128(dv_, %uu, (uint8_t *)args[%d].ptr, %uu);\n"
                    "        } else {\n"
                    "            size_t vl = strlen(tv_); memset(args[%d].ptr, ' ', args[%d].size);\n"
                    "            if (vl > args[%d].size) vl = args[%d].size;\n"
                    "            memcpy(args[%d].ptr, tv_, vl);\n"
                    "        }\n"
                    "    }\n",
                    pk, pk, pk, pk, i, pk, plen, vars[i].dec, digits, pk, plen,
                    pk, pk, pk, pk, pk);
            } else if (vars[i].kind == CL_VAR_INT || vars[i].kind == CL_VAR_UINT) {
                sb_printf(c_out,
                    "    if (rc == 0 && n_args > %du && args[%d].ptr != NULL "
                    "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_OUT))) {\n"
                    "        char tv_[64]; ibmi_i128_t dv_ = 0; cl_rt_var_get(vars, nvars, %zu, tv_, sizeof(tv_));\n"
                    "        (void)ibmi_rt_parse_dec128(tv_, 0u, &dv_);\n"
                    "        if (args[%d].size == 2u) { int16_t v_ = (int16_t)dv_; memcpy(args[%d].ptr, &v_, 2u); }\n"
                    "        else if (args[%d].size == 4u) { int32_t v_ = (int32_t)dv_; memcpy(args[%d].ptr, &v_, 4u); }\n"
                    "        else if (args[%d].size == 8u) { int64_t v_ = (int64_t)dv_; memcpy(args[%d].ptr, &v_, 8u); }\n"
                    "        else { size_t vl = strlen(tv_); memset(args[%d].ptr, ' ', args[%d].size); if (vl > args[%d].size) vl = args[%d].size; memcpy(args[%d].ptr, tv_, vl); }\n"
                    "    }\n",
                    pk, pk, pk, pk, i, pk, pk, pk, pk, pk, pk, pk, pk, pk, pk, pk);
            } else {
                sb_printf(c_out,
                    "    if (rc == 0 && n_args > %du && args[%d].ptr != NULL "
                    "&& (args[%d].flags == 0u || (args[%d].flags & IBMI_ARG_OUT))) {\n"
                    "        char tv_[512]; size_t vl; cl_rt_var_get(vars, nvars, %zu, tv_, sizeof(tv_));\n"
                    "        vl = strlen(tv_); memset(args[%d].ptr, ' ', args[%d].size);\n"
                    "        if (vl > args[%d].size) vl = args[%d].size;\n"
                    "        memcpy(args[%d].ptr, tv_, vl);\n"
                    "    }\n",
                    pk, pk, pk, pk, i, pk, pk, pk, pk, pk);
            }
        }
    }
    sb_append(c_out, "    return rc;\n}\n");

    free(stmts);
    if (c_out->oom) {
        return res_fail(res, "CPD0099", 40, 0, src_path, "out of memory generating C");
    }
    return 0;
}

int ibmi_build_compile_cl_to_c(const IbmiBuildCtx *ctx, const char *src_path,
                               const char *src_text,
                               char **c_out, size_t *c_len_out,
                               IbmiBuildResult *res)
{
    StrBuf sb;
    IbmiBuildResult local_res;
    IbmiBuildResult *r = (res != NULL) ? res : &local_res;
    if (src_text == NULL || c_out == NULL) {
        return res_fail(r, "CPD0043", 30, 0, src_path, "invalid arguments to CL compiler");
    }
    *c_out = NULL;
    if (c_len_out != NULL) *c_len_out = 0u;
    memset(r, 0, sizeof(*r));
    sb_init(&sb);
    if (cl_compile_to_c(ctx, src_path != NULL ? src_path : "<input>.clle",
                        src_text, &sb, r) != 0) {
        sb_free(&sb);
        return -1;
    }
    *c_out = sb.data;
    if (c_len_out != NULL) *c_len_out = sb.len;
    return 0;
}

static int compile_cl_object(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                             int is_module, IbmiBuildResult *res)
{
    const char *tgt_raw = ibmi_build_cl_get(p, is_module ? "MODULE" : "PGM");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], src_path[PATH_MAX], out_path[PATH_MAX];
    char tmpdir[PATH_MAX], gen_c[PATH_MAX], fn[64], err[256];
    char *src_text = NULL;
    StrBuf c_out;
    int rc;

    if (tgt_raw == NULL
            || ibmi_build_split_qual(tgt_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "%s requires %s(lib/name)",
                        is_module ? "CRTCLMOD" : "CRTBNDCL",
                        is_module ? "MODULE" : "PGM");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type),
                   is_module ? "*MODULE" : "*PGM");

    if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "CPF0801", 30, 0, NULL, "%s", err);
    }
    if (read_text_file(src_path, &src_text, NULL, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF0801", 30, 0, src_path, "%s", err);
    }
    sb_init(&c_out);
    rc = cl_compile_to_c(ctx, src_path, src_text, &c_out, res);
    free(src_text);
    if (rc != 0) {
        sb_free(&c_out);
        return -1;
    }

    if (snprintf(fn, sizeof(fn), "%s%s", obj,
                 is_module ? ".module.o" : ".pgm.so") >= (int)sizeof(fn)
            || path_join2(out_path, sizeof(out_path), lib_dir, fn) != 0) {
        sb_free(&c_out);
        return res_fail(res, "CPF0801", 30, 0, src_path, "output path too long");
    }
    if (!ctx->dry_run) {
        if (make_temp_dir(tmpdir, sizeof(tmpdir), err, sizeof(err)) != 0
                || path_join2(gen_c, sizeof(gen_c), tmpdir, "cl_gen.c") != 0
                || write_file_atomic(gen_c, c_out.data, c_out.len,
                                     err, sizeof(err)) != 0) {
            sb_free(&c_out);
            return res_fail(res, "CPF0801", 40, 0, src_path, "%s", err);
        }
        sb_free(&c_out);
        rc = compile_c_source(ctx, gen_c, src_path, out_path, is_module,
                              NULL, NULL, NULL, resolved_lib, lib_dir, res);
        (void)unlink(gen_c);
        (void)rmdir(tmpdir);
        if (rc != 0) {
            return -1;
        }
    } else {
        sb_free(&c_out);
    }

    (void)copy_str(res->output_path, sizeof(res->output_path), out_path);
    snprintf(res->summary, sizeof(res->summary),
             "CL %s %s created in library %s",
             is_module ? "module" : "program", obj, resolved_lib);
    res->rc = 0;
    return 0;
}

static int cmd_crtbndcl(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                        IbmiBuildResult *res)
{
    return compile_cl_object(ctx, p, 0, res);
}

static int cmd_crtclmod(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                        IbmiBuildResult *res)
{
    return compile_cl_object(ctx, p, 1, res);
}

/* =========================================================================
 * Section 8: Step 3B Typed Mid-IR RPGLE / SQLRPGLE Compiler
 *            (CRTBNDRPG / CRTRPGMOD / CRTSQLRPGI)
 * ========================================================================= */

static void extract_compileopt_param(const char *compileopt, const char *kw,
                                     char *out, size_t cap)
{
    char synth[IBMI_BUILD_MAX_CL_VAL + 16];
    IbmiBuildClParsed parsed;
    char err[128];
    const char *v;

    if (out != NULL && cap > 0u) {
        out[0] = '\0';
    }
    if (compileopt == NULL || compileopt[0] == '\0'
            || eq_ci(compileopt, "*NONE")) {
        return;
    }
    if (snprintf(synth, sizeof(synth), "CRTBNDRPG %s", compileopt)
            >= (int)sizeof(synth)) {
        return;
    }
    if (ibmi_build_parse_cl(synth, &parsed, err, sizeof(err)) != 0) {
        return;
    }
    v = ibmi_build_cl_get(&parsed, kw);
    if (v != NULL && v[0] != '\0' && !eq_ci(v, "*NONE")) {
        (void)copy_str(out, cap, v);
    }
}

static int compile_rpg_object(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                              const char *obj_kw, int is_module, int is_srvpgm,
                              int allow_sql, IbmiBuildResult *res)
{
    const char *tgt_raw = ibmi_build_cl_get(p, obj_kw);
    const char *bnddir = ibmi_build_cl_get(p, "BNDDIR");
    const char *bnds = ibmi_build_cl_get(p, "BNDSRVPGM");
    const char *compileopt = ibmi_build_cl_get(p, "COMPILEOPT");
    char opt_bnddir[256], opt_bnds[256];
    const char *eff_bnddir = NULL;
    const char *eff_bnds = NULL;
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], src_path[PATH_MAX], out_path[PATH_MAX];
    char tmpdir[PATH_MAX], gen_c[PATH_MAX], fn[64], err[256];
    char *src_text = NULL;
    char *c_src = NULL;
    size_t c_len = 0;
    IbmiRpgCompileOpts opts;
    IbmiIrModule mod;
    size_t i;
    int rc;

    if (tgt_raw == NULL
            || ibmi_build_split_qual(tgt_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "%s requires %s(lib/name)", p->command, obj_kw);
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type),
                   is_module ? "*MODULE" : (is_srvpgm ? "*SRVPGM" : "*PGM"));

    if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "RNF0203", 30, 0, NULL, "%s", err);
    }
    if (read_text_file(src_path, &src_text, NULL, err, sizeof(err)) != 0) {
        return res_fail(res, "RNF0203", 30, 0, src_path, "%s", err);
    }

    memset(&opts, 0, sizeof(opts));
    opts.src_path = src_path;
    opts.src_root = ctx->src_root;
    opts.job = ctx->job;
    opts.allow_sql = allow_sql;
    opts.is_module = is_module;
    opts.is_srvpgm = is_srvpgm;
    opts.confine_paths = ctx->confine_paths;

    ibmi_ir_module_init(&mod);
    rc = ibmi_rpg_parse(src_text, &opts, &mod);
    free(src_text);

    for (i = 0; i < mod.diag_count; i++) {
        const IbmiIrDiag *d = &mod.diags[i];
        res_add_diag(res, d->msgid, d->severity, d->line,
                     d->file[0] ? d->file : src_path, "%s", d->text);
    }
    if (rc != 0 || mod.error_count > 0u) {
        res->rc = -1;
        if (res->diag_count > 0u) {
            snprintf(res->summary, sizeof(res->summary), "%s: %s",
                     res->diags[0].msgid[0] ? res->diags[0].msgid : "RNF0001",
                     res->diags[0].text);
        } else {
            snprintf(res->summary, sizeof(res->summary),
                     "RPGLE compilation failed for %s", obj);
        }
        ibmi_ir_module_free(&mod);
        return -1;
    }

    if (ibmi_c_emit_module(&mod, &c_src, &c_len, err, sizeof(err)) != 0) {
        ibmi_ir_module_free(&mod);
        return res_fail(res, "RNF0099", 40, 0, src_path, "%s",
                        err[0] ? err : "C11 emission failed");
    }

    opt_bnddir[0] = '\0';
    opt_bnds[0] = '\0';
    if (compileopt != NULL && compileopt[0] != '\0') {
        extract_compileopt_param(compileopt, "BNDDIR", opt_bnddir,
                                 sizeof(opt_bnddir));
        extract_compileopt_param(compileopt, "BNDSRVPGM", opt_bnds,
                                 sizeof(opt_bnds));
    }
    if (bnddir != NULL && bnddir[0] != '\0' && !eq_ci(bnddir, "*NONE")) {
        eff_bnddir = bnddir;
    } else if (opt_bnddir[0] != '\0') {
        eff_bnddir = opt_bnddir;
    } else if (mod.ctl_opt.bnddir[0] != '\0') {
        eff_bnddir = mod.ctl_opt.bnddir;
    }
    if (bnds != NULL && bnds[0] != '\0' && !eq_ci(bnds, "*NONE")) {
        eff_bnds = bnds;
    } else if (opt_bnds[0] != '\0') {
        eff_bnds = opt_bnds;
    }

    if (snprintf(fn, sizeof(fn), "%s%s", obj,
                 is_module ? ".module.o"
                           : (is_srvpgm ? ".srvpgm.so" : ".pgm.so"))
            >= (int)sizeof(fn)
            || path_join2(out_path, sizeof(out_path), lib_dir, fn) != 0) {
        free(c_src);
        ibmi_ir_module_free(&mod);
        return res_fail(res, "RNF0099", 30, 0, src_path, "output path too long");
    }
    if (!ctx->dry_run) {
        tmpdir[0] = '\0';
        gen_c[0] = '\0';
        if (make_temp_dir(tmpdir, sizeof(tmpdir), err, sizeof(err)) != 0
                || path_join2(gen_c, sizeof(gen_c), tmpdir, "rpg_gen.c") != 0
                || write_file_atomic(gen_c, c_src, c_len,
                                     err, sizeof(err)) != 0) {
            if (gen_c[0] != '\0') {
                (void)unlink(gen_c);
            }
            if (tmpdir[0] != '\0') {
                (void)rmdir(tmpdir);
            }
            free(c_src);
            ibmi_ir_module_free(&mod);
            return res_fail(res, "RNF0099", 40, 0, src_path, "%s", err);
        }
        free(c_src);
        rc = compile_c_source(ctx, gen_c, src_path, out_path, is_module,
                              eff_bnddir, eff_bnds, NULL, resolved_lib,
                              lib_dir, res);
        (void)unlink(gen_c);
        (void)rmdir(tmpdir);
        ibmi_ir_module_free(&mod);
        if (rc != 0) {
            return -1;
        }
    } else {
        free(c_src);
        ibmi_ir_module_free(&mod);
    }

    (void)copy_str(res->output_path, sizeof(res->output_path), out_path);
    snprintf(res->summary, sizeof(res->summary),
             "%s %s %s created in library %s",
             allow_sql ? "SQLRPGLE" : "RPGLE",
             is_module ? "module" : (is_srvpgm ? "service program" : "program"),
             obj, resolved_lib);
    res->rc = 0;
    return 0;
}

static int cmd_crtbndrpg(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    return compile_rpg_object(ctx, p, "PGM", 0, 0, 0, res);
}

static int cmd_crtrpgmod(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    return compile_rpg_object(ctx, p, "MODULE", 1, 0, 0, res);
}

static int cmd_crtsqlrpgi(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                          IbmiBuildResult *res)
{
    const char *objtype = ibmi_build_cl_get(p, "OBJTYPE");
    int is_mod = 0;
    int is_srv = 0;
    if (objtype != NULL && objtype[0] != '\0') {
        if (eq_ci(objtype, "*MODULE")) {
            is_mod = 1;
        } else if (eq_ci(objtype, "*SRVPGM")) {
            is_srv = 1;
        } else if (!eq_ci(objtype, "*PGM")) {
            return res_fail(res, "CPD0043", 30, 0, NULL,
                            "CRTSQLRPGI invalid OBJTYPE(%s); expected *PGM, *MODULE, or *SRVPGM",
                            objtype);
        }
    }
    return compile_rpg_object(ctx, p, "OBJ", is_mod, is_srv, 1, res);
}

static int cmd_rclactgrp(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *actgrp = ibmi_build_cl_get(p, "ACTGRP");
    char ag_norm[32];
    char err[256];
    int rc;

    if (actgrp == NULL || actgrp[0] == '\0') {
        actgrp = "*ELIGIBLE";
    }
    (void)upper_copy(actgrp, ag_norm, sizeof(ag_norm));
    trim_inplace(ag_norm);
    if (ag_norm[0] == '\0') {
        (void)copy_str(ag_norm, sizeof(ag_norm), "*ELIGIBLE");
    }
    (void)copy_str(res->target_obj, sizeof(res->target_obj), ag_norm);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*ACTGRP");

    if (ctx->dry_run) {
        if (eq_ci(ag_norm, "*DFTACTGRP")) {
            return res_fail(res, "CPD1652", 30, 0, NULL,
                            "Cannot reclaim *DFTACTGRP");
        }
        res_add_diag(res, "CPC1651", 0, 0, NULL,
                     "Activation group %s would be reclaimed.", ag_norm);
        snprintf(res->summary, sizeof(res->summary),
                 "Activation group %s would be reclaimed.", ag_norm);
        res->rc = 0;
        return 0;
    }

    err[0] = '\0';
    rc = ibmi_job_reclaim_actgrp(ctx->job, actgrp, err, sizeof(err));
    if (rc == 0) {
        res_add_diag(res, "CPC1651", 0, 0, NULL,
                     "Activation group %s reclaimed.", ag_norm);
        snprintf(res->summary, sizeof(res->summary),
                 "Activation group %s reclaimed.", ag_norm);
        res->rc = 0;
        return 0;
    }

    {
        const char *msgid = (strncmp(err, "CPD1652", 7u) == 0)
            ? "CPD1652" : "CPF1653";
        const char *detail = err;
        if (strncmp(detail, "CPD1652: ", 9u) == 0
                || strncmp(detail, "CPF1653: ", 9u) == 0) {
            detail += 9u;
        }
        if (detail[0] == '\0') {
            detail = "Activation group reclaim failed";
        }
        return res_fail(res, msgid, 30, 0, NULL, "%s", detail);
    }
}

/* =========================================================================
 * Section 8B: Enterprise CL Commands (Overrides, Commitment Control,
 *             PRTF / Spooled Files, Batch Job Queue)
 * ========================================================================= */

static const char *strip_msgid_prefix(const char *msg, const char *msgid)
{
    size_t mlen;
    if (msg == NULL) {
        return "";
    }
    if (msgid != NULL) {
        mlen = strlen(msgid);
        if (strncmp(msg, msgid, mlen) == 0 && msg[mlen] == ':'
                && msg[mlen + 1u] == ' ') {
            return msg + mlen + 2u;
        }
    }
    return msg;
}

static int resolve_spool_dir(const IbmiBuildCtx *ctx, char *out, size_t cap)
{
    char root[PATH_MAX];
    if (ctx != NULL && ctx->job != NULL && ctx->job->spool_dir[0] != '\0') {
        return copy_str(out, cap, ctx->job->spool_dir);
    }
    if (find_lib_root(ctx, root, sizeof(root)) != 0) {
        return copy_str(out, cap, "./_spool");
    }
    return path_join2(out, cap, root, "_spool");
}

static int resolve_jobq_dir(const IbmiBuildCtx *ctx, char *out, size_t cap)
{
    char root[PATH_MAX];
    if (ctx != NULL && ctx->job != NULL && ctx->job->jobq_dir[0] != '\0') {
        return copy_str(out, cap, ctx->job->jobq_dir);
    }
    if (find_lib_root(ctx, root, sizeof(root)) != 0) {
        return copy_str(out, cap, "./_jobq");
    }
    return path_join2(out, cap, root, "_jobq");
}

static int parse_splnbr_param(const char *raw, int *out)
{
    char *endp = NULL;
    long v;

    if (out == NULL) {
        return -1;
    }
    if (raw == NULL || raw[0] == '\0'
            || eq_ci(raw, "*LAST") || eq_ci(raw, "*ONLY")) {
        *out = -1;
        return 0;
    }
    errno = 0;
    v = strtol(raw, &endp, 10);
    if (errno != 0 || endp == raw || *endp != '\0' || v < 1 || v > INT_MAX) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static int cmd_ovrdbf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    const char *tofile_raw = ibmi_build_cl_get(p, "TOFILE");
    const char *mbr_raw = ibmi_build_cl_get(p, "MBR");
    const char *scope_raw = ibmi_build_cl_get(p, "OVRSCOPE");
    char from_lib[32], from_file[32];
    char to_lib[32], to_file[32];
    char mbr_norm[32];
    IbmiOvrScope scope = IBMI_OVR_SCOPE_ACTGRP;
    const char *scope_name = "*ACTGRPDFN";
    char err[256];

    if (file_raw == NULL || file_raw[0] == '\0'
            || ibmi_build_split_qual(file_raw, from_lib, sizeof(from_lib),
                                     from_file, sizeof(from_file)) != 0) {
        return res_fail(res, "CPF9841", 30, 0, NULL,
                        "OVRDBF requires FILE(name)");
    }

    if (tofile_raw == NULL || tofile_raw[0] == '\0') {
        to_lib[0] = '\0';
        (void)copy_str(to_file, sizeof(to_file), "*FILE");
    } else if (eq_ci(tofile_raw, "*FILE")) {
        to_lib[0] = '\0';
        (void)copy_str(to_file, sizeof(to_file), "*FILE");
    } else if (ibmi_build_split_qual(tofile_raw, to_lib, sizeof(to_lib),
                                     to_file, sizeof(to_file)) != 0) {
        return res_fail(res, "CPF9841", 30, 0, NULL,
                        "invalid TOFILE '%s' in OVRDBF", tofile_raw);
    }
    if (is_special_lib(to_lib)) {
        to_lib[0] = '\0';
    }

    mbr_norm[0] = '\0';
    if (mbr_raw != NULL && mbr_raw[0] != '\0'
            && !eq_ci(mbr_raw, "*FIRST") && !eq_ci(mbr_raw, "*NONE")) {
        upper_copy_trunc(mbr_raw, mbr_norm, sizeof(mbr_norm));
    }

    if (scope_raw != NULL && scope_raw[0] != '\0') {
        if (eq_ci(scope_raw, "*JOB")) {
            scope = IBMI_OVR_SCOPE_JOB;
            scope_name = "*JOB";
        } else if (eq_ci(scope_raw, "*ACTGRPDFN")
                   || eq_ci(scope_raw, "*ACTGRP")
                   || eq_ci(scope_raw, "*CALLLVL")) {
            scope = IBMI_OVR_SCOPE_ACTGRP;
            scope_name = "*ACTGRPDFN";
        } else {
            return res_fail(res, "CPF9841", 30, 0, NULL,
                            "invalid OVRSCOPE '%s' (expected *ACTGRPDFN or *JOB)",
                            scope_raw);
        }
    }

    if (to_lib[0] != '\0') {
        (void)copy_str(res->target_lib, sizeof(res->target_lib), to_lib);
    }
    (void)copy_str(res->target_obj, sizeof(res->target_obj), from_file);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");

    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_job_add_override(ctx->job, from_file, to_lib, to_file,
                                  mbr_norm, scope, err, sizeof(err)) != 0) {
            const char *detail = strip_msgid_prefix(err, "CPF9841");
            return res_fail(res, "CPF9841", 30, 0, NULL, "%s",
                            detail[0] ? detail : "OVRDBF failed");
        }
    }

    {
        const char *eff_to = eq_ci(to_file, "*FILE") ? from_file : to_file;
        res_add_diag(res, "CPC9801", 0, 0, NULL,
                     "File %s overridden to %s%s%s (scope %s).",
                     from_file,
                     to_lib[0] ? to_lib : "",
                     to_lib[0] ? "/" : "",
                     eff_to, scope_name);
        snprintf(res->summary, sizeof(res->summary),
                 "File %s overridden to %s%s%s (scope %s).",
                 from_file,
                 to_lib[0] ? to_lib : "",
                 to_lib[0] ? "/" : "",
                 eff_to, scope_name);
    }
    res->rc = 0;
    return 0;
}

static int cmd_dltovr(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    const char *lvl_raw = ibmi_build_cl_get(p, "LVL");
    char flib[32], norm_file[32];
    IbmiOvrScope scope_filter = IBMI_OVR_SCOPE_ACTGRP;
    int all_scopes = 1;
    char err[256];

    if (file_raw == NULL || file_raw[0] == '\0') {
        return res_fail(res, "CPF9841", 30, 0, NULL,
                        "DLTOVR requires FILE(*ALL|name)");
    }
    if (eq_ci(file_raw, "*ALL")) {
        (void)copy_str(norm_file, sizeof(norm_file), "*ALL");
    } else if (ibmi_build_split_qual(file_raw, flib, sizeof(flib),
                                     norm_file, sizeof(norm_file)) != 0) {
        return res_fail(res, "CPF9841", 30, 0, NULL,
                        "invalid FILE '%s' in DLTOVR", file_raw);
    }

    if (lvl_raw != NULL && lvl_raw[0] != '\0') {
        if (eq_ci(lvl_raw, "*") || eq_ci(lvl_raw, "*ALL")) {
            all_scopes = 1;
            scope_filter = IBMI_OVR_SCOPE_ACTGRP;
        } else if (eq_ci(lvl_raw, "*JOB")) {
            all_scopes = 0;
            scope_filter = IBMI_OVR_SCOPE_JOB;
        } else if (eq_ci(lvl_raw, "*ACTGRP") || eq_ci(lvl_raw, "*ACTGRPDFN")) {
            all_scopes = 0;
            scope_filter = IBMI_OVR_SCOPE_ACTGRP;
        } else {
            return res_fail(res, "CPF9841", 30, 0, NULL,
                            "invalid LVL '%s' in DLTOVR", lvl_raw);
        }
    }

    (void)copy_str(res->target_obj, sizeof(res->target_obj), norm_file);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");

    if (!ctx->dry_run) {
        int rc;
        err[0] = '\0';
        rc = ibmi_job_del_override(ctx->job, norm_file, scope_filter,
                                   all_scopes, err, sizeof(err));
        if (rc != 0) {
            const char *detail = strip_msgid_prefix(err, "CPF9841");
            return res_fail(res, "CPF9841", 30, 0, NULL, "%s",
                            detail[0] ? detail : "Override not found");
        }
    }

    res_add_diag(res, "CPC9802", 0, 0, NULL,
                 "Override(s) for file %s deleted.", norm_file);
    snprintf(res->summary, sizeof(res->summary),
             "Override(s) for file %s deleted.", norm_file);
    res->rc = 0;
    return 0;
}

static int cmd_strcmtctl(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *lck_raw = ibmi_build_cl_get(p, "LCKLVL");
    const char *scope_raw = ibmi_build_cl_get(p, "CMTSCOPE");
    IbmiCmtLckLvl lcklvl = IBMI_CMT_LCKLVL_CHG;
    IbmiCmtScope scope = IBMI_CMT_SCOPE_ACTGRP;
    char err[256];

    if (lck_raw == NULL || lck_raw[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "STRCMTCTL requires LCKLVL(*CHG|*CS|*ALL|*RR)");
    }
    if (ibmi_cmt_lcklvl_parse(lck_raw, &lcklvl) != 0) {
        return res_fail(res, "CPF8351", 30, 0, NULL,
                        "invalid LCKLVL '%s' in STRCMTCTL", lck_raw);
    }
    if (scope_raw != NULL && scope_raw[0] != '\0') {
        if (ibmi_cmt_scope_parse(scope_raw, &scope) != 0) {
            return res_fail(res, "CPF8351", 30, 0, NULL,
                            "invalid CMTSCOPE '%s' in STRCMTCTL", scope_raw);
        }
    }

    (void)copy_str(res->target_obj, sizeof(res->target_obj),
                   ibmi_cmt_lcklvl_name(lcklvl));
    (void)copy_str(res->target_type, sizeof(res->target_type), "*CMTDFN");

    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_job_strcmtctl(ctx->job, lcklvl, scope,
                               err, sizeof(err)) != 0) {
            const char *msgid = (strncmp(err, "CPF8350", 7u) == 0)
                ? "CPF8350" : "CPF8351";
            const char *detail = strip_msgid_prefix(err, msgid);
            return res_fail(res, msgid, 30, 0, NULL, "%s",
                            detail[0] ? detail : "STRCMTCTL failed");
        }
    }

    res_add_diag(res, "CPC8350", 0, 0, NULL,
                 "Commitment control started (LCKLVL=%s, CMTSCOPE=%s).",
                 ibmi_cmt_lcklvl_name(lcklvl),
                 scope == IBMI_CMT_SCOPE_JOB ? "*JOB" : "*ACTGRP");
    snprintf(res->summary, sizeof(res->summary),
             "Commitment control started (LCKLVL=%s, CMTSCOPE=%s).",
             ibmi_cmt_lcklvl_name(lcklvl),
             scope == IBMI_CMT_SCOPE_JOB ? "*JOB" : "*ACTGRP");
    res->rc = 0;
    return 0;
}

static int cmd_endcmtctl(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    char err[256];
    (void)p;
    (void)copy_str(res->target_type, sizeof(res->target_type), "*CMTDFN");

    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_job_endcmtctl(ctx->job, err, sizeof(err)) != 0) {
            const char *detail = strip_msgid_prefix(err, "CPF8350");
            return res_fail(res, "CPF8350", 30, 0, NULL, "%s",
                            detail[0] ? detail : "Commitment definition not found");
        }
    }

    res_add_diag(res, "CPC8351", 0, 0, NULL, "Commitment control ended.");
    snprintf(res->summary, sizeof(res->summary), "Commitment control ended.");
    res->rc = 0;
    return 0;
}

static int cmd_commit(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    char err[256];
    (void)p;
    (void)copy_str(res->target_type, sizeof(res->target_type), "*CMTDFN");

    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_job_commit(ctx->job, err, sizeof(err)) != 0) {
            const char *detail = strip_msgid_prefix(err, "CPF8350");
            return res_fail(res, "CPF8350", 30, 0, NULL, "%s",
                            detail[0] ? detail : "Commitment definition not found");
        }
    }

    res_add_diag(res, "CPC8352", 0, 0, NULL,
                 "Commitment boundary established (COMMIT).");
    snprintf(res->summary, sizeof(res->summary),
             "Commitment boundary established (COMMIT).");
    res->rc = 0;
    return 0;
}

static int cmd_rolbk(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                     IbmiBuildResult *res)
{
    char err[256];
    (void)p;
    (void)copy_str(res->target_type, sizeof(res->target_type), "*CMTDFN");

    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_job_rolbk(ctx->job, err, sizeof(err)) != 0) {
            const char *detail = strip_msgid_prefix(err, "CPF8350");
            return res_fail(res, "CPF8350", 30, 0, NULL, "%s",
                            detail[0] ? detail : "Commitment definition not found");
        }
    }

    res_add_diag(res, "CPC8353", 0, 0, NULL,
                 "Changes rolled back to last commitment boundary (ROLBK).");
    snprintf(res->summary, sizeof(res->summary),
             "Changes rolled back to last commitment boundary (ROLBK).");
    res->rc = 0;
    return 0;
}

static int cmd_crtprtf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                       IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    const char *pagesize_raw = ibmi_build_cl_get(p, "PAGESIZE");
    char lib[32], obj[32], resolved_lib[32];
    char lib_dir[PATH_MAX], src_path[PATH_MAX], dst_path[PATH_MAX];
    char fn[64], err[512];
    char *dds_text = NULL;
    size_t dds_len = 0u;
    IbmiPrtfDef *prtf = NULL;
    uint16_t page_lines = 66u;
    uint16_t page_cols = 132u;
    size_t nfmt = 0u;

    if (file_raw == NULL
            || ibmi_build_split_qual(file_raw, lib, sizeof(lib),
                                     obj, sizeof(obj)) != 0) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CRTPRTF requires FILE(lib/name)");
    }
    if (resolve_lib_dir(ctx, lib, resolved_lib, sizeof(resolved_lib),
                        lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
        return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
    }
    (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
    (void)copy_str(res->target_obj, sizeof(res->target_obj), obj);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");

    if (pagesize_raw != NULL && pagesize_raw[0] != '\0') {
        char items[4][256];
        size_t nitems = 0u;
        char *ep = NULL;
        long v1, v2;
        if (ibmi_build_split_list(pagesize_raw, items, 4u, &nitems) != 0
                || nitems < 1u || nitems > 2u) {
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "invalid PAGESIZE '%s'", pagesize_raw);
        }
        v1 = strtol(items[0], &ep, 10);
        if (ep == items[0] || *ep != '\0' || v1 < 1 || v1 > 255) {
            return res_fail(res, "CPD0074", 30, 0, NULL,
                            "invalid PAGESIZE lines '%s'", items[0]);
        }
        page_lines = (uint16_t)v1;
        if (nitems == 2u) {
            ep = NULL;
            v2 = strtol(items[1], &ep, 10);
            if (ep == items[1] || *ep != '\0' || v2 < 1 || v2 > 378) {
                return res_fail(res, "CPD0074", 30, 0, NULL,
                                "invalid PAGESIZE width '%s'", items[1]);
            }
            page_cols = (uint16_t)v2;
        }
    }

    if (resolve_source_path(ctx, p, obj, src_path, sizeof(src_path),
                            err, sizeof(err)) != 0) {
        return res_fail(res, "CPF7302", 30, 0, NULL, "%s", err);
    }
    if (read_text_file(src_path, &dds_text, &dds_len, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF7302", 30, 0, src_path, "%s", err);
    }
    prtf = (IbmiPrtfDef *)calloc(1u, sizeof(*prtf));
    if (prtf == NULL) {
        free(dds_text);
        return res_fail(res, "CPF7302", 40, 0, src_path, "out of memory");
    }
    if (ibmi_prtf_parse_dds(dds_text, obj, prtf, err, sizeof(err)) != 0) {
        free(prtf);
        free(dds_text);
        return res_fail(res, "CPD7812", 30, 0, src_path, "%s", err);
    }
    if (pagesize_raw == NULL || pagesize_raw[0] == '\0') {
        if (prtf->page_lines > 0u) {
            page_lines = prtf->page_lines;
        }
        if (prtf->page_cols > 0u) {
            page_cols = prtf->page_cols;
        }
    }
    nfmt = prtf->fmt_count;
    free(prtf);

    if (snprintf(fn, sizeof(fn), "%s.prtf.dds", obj) >= (int)sizeof(fn)
            || path_join2(dst_path, sizeof(dst_path), lib_dir, fn) != 0) {
        free(dds_text);
        return res_fail(res, "CPF7302", 30, 0, src_path, "PRTF path too long");
    }
    if (!ctx->dry_run
            && write_file_atomic(dst_path, dds_text, dds_len,
                                 err, sizeof(err)) != 0) {
        free(dds_text);
        return res_fail(res, "CPF7302", 30, 0, dst_path, "%s", err);
    }
    free(dds_text);

    (void)copy_str(res->output_path, sizeof(res->output_path), dst_path);
    res_add_diag(res, "CPC7301", 0, 0, dst_path,
                 "File %s created in library %s (%zu format(s), %ux%u).",
                 obj, resolved_lib, nfmt,
                 (unsigned)page_lines, (unsigned)page_cols);
    snprintf(res->summary, sizeof(res->summary),
             "Printer file %s created in library %s (%zu format(s), %ux%u).",
             obj, resolved_lib, nfmt,
             (unsigned)page_lines, (unsigned)page_cols);
    res->rc = 0;
    return 0;
}

static int cmd_wrksplf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                       IbmiBuildResult *res)
{
    const char *sel_raw = ibmi_build_cl_get(p, "SELECT");
    const char *user_filter = NULL;
    char spool_dir[PATH_MAX];
    char err[256];
    IbmiSplfMeta *items = NULL;
    size_t count = 0u, i;
    StrBuf sb;

    if (sel_raw == NULL || sel_raw[0] == '\0' || eq_ci(sel_raw, "*CURRENT")) {
        user_filter = ctx->job->user[0] != '\0' ? ctx->job->user : NULL;
    } else if (eq_ci(sel_raw, "*ALL")) {
        user_filter = NULL;
    } else {
        user_filter = sel_raw;
    }

    if (resolve_spool_dir(ctx, spool_dir, sizeof(spool_dir)) != 0) {
        return res_fail(res, "CPF3303", 30, 0, NULL, "spool directory path too long");
    }
    (void)copy_str(res->target_type, sizeof(res->target_type), "*SPLF");

    err[0] = '\0';
    if (ibmi_splf_list(spool_dir, ctx->job->pg,
                       job_pg_schema_for_lib(ctx->job, NULL),
                       user_filter, &items, &count, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF3303", 30, 0, NULL, "%s",
                        err[0] ? err : "WRKSPLF failed");
    }

    sb_init(&sb);
    sb_printf(&sb, "WRKSPLF (%zu file(s))", count);
    if (count == 0u) {
        res_add_diag(res, "CPI3301", 0, 0, NULL,
                     "No spooled files found.");
    } else {
        res_add_diag(res, "CPI3301", 0, 0, NULL,
                     "%-8s %-12s %-10s %-5s %5s %6s",
                     "ID", "FILE", "USER", "STS", "PAGES", "LINES");
        for (i = 0u; i < count; i++) {
            const IbmiSplfMeta *m = &items[i];
            res_add_diag(res, "CPI3301", 0, 0, NULL,
                         "%-8s %-12s %-10s %-5s %5u %6u",
                         m->id, m->file_name, m->user, m->status,
                         (unsigned)m->pages, (unsigned)m->lines);
            sb_printf(&sb, "\n%s %s %s %s %up/%ul",
                      m->id, m->file_name, m->user, m->status,
                      (unsigned)m->pages, (unsigned)m->lines);
        }
    }
    snprintf(res->summary, sizeof(res->summary), "%s",
             sb.data != NULL ? sb.data : "WRKSPLF completed");
    sb_free(&sb);
    free(items);
    res->rc = 0;
    return 0;
}

static int cpysplf_write_to_pf(const char *lib_dir, const char *obj,
                               uint16_t page_cols, const char *content,
                               size_t content_len, int is_add,
                               char *store_path_out, size_t store_path_cap,
                               char *err, size_t err_size)
{
    IbmiStore *st = NULL;
    const IbmiStoreLayout *lay;
    uint32_t rec_len;
    size_t line_count = 0u;
    size_t pos = 0u;

    if (path_join2(store_path_out, store_path_cap, lib_dir, obj) != 0) {
        seterr(err, err_size, "TOFILE path too long");
        return -1;
    }
    if (!path_exists(store_path_out)) {
        char sql[256];
        size_t stmts = 0u;
        unsigned width = page_cols >= 132u ? (unsigned)page_cols : 132u;
        if (width > 378u) {
            width = 378u;
        }
        snprintf(sql, sizeof(sql), "CREATE TABLE %s (%s CHAR(%u));",
                 obj, obj, width);
        if (ibmi_sql_exec_script(lib_dir, sql, &stmts, err, err_size) != 0) {
            return -1;
        }
    }
    if (ibmi_store_open(store_path_out, IBMI_STORE_UPDATE, &st,
                        err, err_size) != IBMI_STORE_OK) {
        return -1;
    }
    lay = ibmi_store_layout(st);
    rec_len = (lay != NULL && lay->record_length > 0u) ? lay->record_length : 132u;

    /* Count lines */
    if (content != NULL && content_len > 0u) {
        size_t i;
        line_count = 1u;
        for (i = 0u; i < content_len; i++) {
            if (content[i] == '\n' && i + 1u < content_len) {
                line_count++;
            }
        }
    }

    if (!is_add) {
        uint8_t *buf = NULL;
        size_t row = 0u;
        if (line_count > 0u) {
            if (line_count > SIZE_MAX / (size_t)rec_len) {
                (void)ibmi_store_close(st);
                seterr(err, err_size, "spooled file too large for PF");
                return -1;
            }
            buf = (uint8_t *)malloc(line_count * (size_t)rec_len);
            if (buf == NULL) {
                (void)ibmi_store_close(st);
                seterr(err, err_size, "out of memory");
                return -1;
            }
            memset(buf, ' ', line_count * (size_t)rec_len);
            while (pos < content_len && row < line_count) {
                size_t lstart = pos;
                size_t lend;
                size_t wlen;
                while (pos < content_len && content[pos] != '\n') {
                    pos++;
                }
                lend = pos;
                if (pos < content_len && content[pos] == '\n') {
                    pos++;
                }
                while (lstart < lend && content[lstart] == '\f') {
                    lstart++;
                }
                while (lend > lstart
                        && (content[lend - 1u] == '\r'
                            || content[lend - 1u] == '\f')) {
                    lend--;
                }
                wlen = lend - lstart;
                if (wlen > (size_t)rec_len) {
                    wlen = (size_t)rec_len;
                }
                if (wlen > 0u) {
                    memcpy(buf + row * (size_t)rec_len,
                           content + lstart, wlen);
                }
                row++;
            }
        }
        if (ibmi_store_import_records(st, buf, row) != IBMI_STORE_OK) {
            free(buf);
            (void)ibmi_store_close(st);
            seterr(err, err_size, "failed writing records to %s", obj);
            return -1;
        }
        free(buf);
    } else {
        uint8_t *rec = (uint8_t *)malloc((size_t)rec_len);
        if (rec == NULL) {
            (void)ibmi_store_close(st);
            seterr(err, err_size, "out of memory");
            return -1;
        }
        while (content != NULL && pos < content_len) {
            size_t lstart = pos;
            size_t lend;
            size_t wlen;
            while (pos < content_len && content[pos] != '\n') {
                pos++;
            }
            lend = pos;
            if (pos < content_len && content[pos] == '\n') {
                pos++;
            }
            while (lstart < lend && content[lstart] == '\f') {
                lstart++;
            }
            while (lend > lstart
                    && (content[lend - 1u] == '\r'
                        || content[lend - 1u] == '\f')) {
                lend--;
            }
            memset(rec, ' ', (size_t)rec_len);
            wlen = lend - lstart;
            if (wlen > (size_t)rec_len) {
                wlen = (size_t)rec_len;
            }
            if (wlen > 0u) {
                memcpy(rec, content + lstart, wlen);
            }
            if (ibmi_store_write(st, rec, (size_t)rec_len, NULL)
                    != IBMI_STORE_OK) {
                free(rec);
                (void)ibmi_store_close(st);
                seterr(err, err_size, "failed appending record to %s", obj);
                return -1;
            }
        }
        free(rec);
    }

    if (ibmi_store_close(st) != IBMI_STORE_OK) {
        seterr(err, err_size, "failed closing PF %s", obj);
        return -1;
    }
    return 0;
}

static int cmd_cpysplf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                       IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    const char *tostmf = ibmi_build_cl_get(p, "TOSTMF");
    const char *tofile = ibmi_build_cl_get(p, "TOFILE");
    const char *splnbr_raw = ibmi_build_cl_get(p, "SPLNBR");
    const char *mbropt = ibmi_build_cl_get(p, "MBROPT");
    int has_stmf = (tostmf != NULL && tostmf[0] != '\0' && !eq_ci(tostmf, "*NONE"));
    int has_tofile = (tofile != NULL && tofile[0] != '\0' && !eq_ci(tofile, "*NONE"));
    int splnbr = -1;
    char spool_dir[PATH_MAX];
    char err[512];
    IbmiSplfMeta meta;
    char *content = NULL;
    size_t content_len = 0u;

    if (file_raw == NULL || file_raw[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CPYSPLF requires FILE(name)");
    }
    if (!has_stmf && !has_tofile) {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CPYSPLF requires TOSTMF('path') or TOFILE(lib/file)");
    }
    if (parse_splnbr_param(splnbr_raw, &splnbr) != 0) {
        return res_fail(res, "CPD0074", 30, 0, NULL,
                        "invalid SPLNBR '%s'", splnbr_raw);
    }
    if (resolve_spool_dir(ctx, spool_dir, sizeof(spool_dir)) != 0) {
        return res_fail(res, "CPF3303", 30, 0, NULL, "spool directory path too long");
    }

    err[0] = '\0';
    if (ibmi_splf_read(spool_dir, ctx->job->pg,
                       job_pg_schema_for_lib(ctx->job, NULL),
                       file_raw, splnbr, &meta, &content, &content_len,
                       err, sizeof(err)) != 0) {
        return res_fail(res, "CPF3303", 30, 0, NULL, "%s",
                        err[0] ? err : "Spooled file not found");
    }

    if (has_stmf) {
        char stmf_buf[PATH_MAX];
        const char *eff_tostmf = tostmf;
        if (ctx->confine_paths) {
            const char *out_root = (ctx->tostmf_root != NULL && ctx->tostmf_root[0] != '\0')
                                   ? ctx->tostmf_root : spool_dir;
            struct stat st_root;
            if (stat(out_root, &st_root) != 0) {
                (void)mkdir(out_root, 0755);
            }
            if (tostmf[0] != '/') {
                if (snprintf(stmf_buf, sizeof(stmf_buf), "%s/%s", out_root, tostmf) >= (int)sizeof(stmf_buf)) {
                    free(content);
                    return res_fail(res, "CPF3303", 30, 0, tostmf, "TOSTMF path too long");
                }
                eff_tostmf = stmf_buf;
            }
            if (!path_is_within_root(out_root, eff_tostmf, 0)) {
                free(content);
                return res_fail(res, "CPF3303", 30, 0, tostmf,
                                "TOSTMF path outside permitted output directory");
            }
        }
        (void)copy_str(res->target_obj, sizeof(res->target_obj), meta.file_name);
        (void)copy_str(res->target_type, sizeof(res->target_type), "*SPLF");
        (void)copy_str(res->output_path, sizeof(res->output_path), eff_tostmf);
        if (!ctx->dry_run
                && write_file_atomic(eff_tostmf, content != NULL ? content : "",
                                     content_len, err, sizeof(err)) != 0) {
            free(content);
            return res_fail(res, "CPF3303", 30, 0, eff_tostmf, "%s", err);
        }
    } else {
        char to_lib[32], to_obj[32], resolved_lib[32];
        char lib_dir[PATH_MAX], store_path[PATH_MAX];
        int is_add = (mbropt != NULL && eq_ci(mbropt, "*ADD"));

        if (ibmi_build_split_qual(tofile, to_lib, sizeof(to_lib),
                                  to_obj, sizeof(to_obj)) != 0) {
            free(content);
            return res_fail(res, "CPD0043", 30, 0, NULL,
                            "invalid TOFILE '%s'", tofile);
        }
        if (resolve_lib_dir(ctx, to_lib, resolved_lib, sizeof(resolved_lib),
                            lib_dir, sizeof(lib_dir), err, sizeof(err)) != 0) {
            free(content);
            return res_fail(res, "CPF9810", 30, 0, NULL, "%s", err);
        }
        (void)copy_str(res->target_lib, sizeof(res->target_lib), resolved_lib);
        (void)copy_str(res->target_obj, sizeof(res->target_obj), to_obj);
        (void)copy_str(res->target_type, sizeof(res->target_type), "*FILE");
        if (!ctx->dry_run) {
            if (cpysplf_write_to_pf(lib_dir, to_obj, meta.page_cols,
                                    content, content_len, is_add,
                                    store_path, sizeof(store_path),
                                    err, sizeof(err)) != 0) {
                free(content);
                return res_fail(res, "CPF3303", 30, 0, NULL, "%s", err);
            }
        } else {
            (void)path_join2(store_path, sizeof(store_path), lib_dir, to_obj);
        }
        (void)copy_str(res->output_path, sizeof(res->output_path), store_path);
    }

    free(content);
    res_add_diag(res, "CPC3301", 0, 0, res->output_path,
                 "Spooled file %s (#%u) copied to %s.",
                 meta.file_name, (unsigned)meta.splnbr, res->output_path);
    snprintf(res->summary, sizeof(res->summary),
             "Spooled file %s (#%u) copied to %.380s.",
             meta.file_name, (unsigned)meta.splnbr, res->output_path);
    res->rc = 0;
    return 0;
}

static int cmd_dltsplf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                       IbmiBuildResult *res)
{
    const char *file_raw = ibmi_build_cl_get(p, "FILE");
    const char *splnbr_raw = ibmi_build_cl_get(p, "SPLNBR");
    int splnbr = -1;
    char spool_dir[PATH_MAX];
    char err[256];

    if (file_raw == NULL || file_raw[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "DLTSPLF requires FILE(name)");
    }
    if (parse_splnbr_param(splnbr_raw, &splnbr) != 0) {
        return res_fail(res, "CPD0074", 30, 0, NULL,
                        "invalid SPLNBR '%s'", splnbr_raw);
    }
    if (resolve_spool_dir(ctx, spool_dir, sizeof(spool_dir)) != 0) {
        return res_fail(res, "CPF3303", 30, 0, NULL, "spool directory path too long");
    }

    upper_copy_trunc(file_raw, res->target_obj, sizeof(res->target_obj));
    (void)copy_str(res->target_type, sizeof(res->target_type), "*SPLF");

    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_splf_delete(spool_dir, ctx->job->pg,
                             job_pg_schema_for_lib(ctx->job, NULL),
                             file_raw, splnbr, err, sizeof(err)) != 0) {
            return res_fail(res, "CPF3303", 30, 0, NULL, "%s",
                            err[0] ? err : "Spooled file not found");
        }
    }

    res_add_diag(res, "CPC3302", 0, 0, NULL,
                 "Spooled file %s deleted.", res->target_obj);
    snprintf(res->summary, sizeof(res->summary),
             "Spooled file %s deleted.", res->target_obj);
    res->rc = 0;
    return 0;
}

static int cmd_cvtsplpdf(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *from_raw = ibmi_build_cl_get(p, "FROMFILE");
    const char *tostmf = ibmi_build_cl_get(p, "TOSTMF");
    const char *splnbr_raw = ibmi_build_cl_get(p, "SPLNBR");
    int splnbr = -1;
    char spool_dir[PATH_MAX];
    char err[512];

    if (from_raw == NULL || from_raw[0] == '\0') {
        from_raw = ibmi_build_cl_get(p, "FILE");
    }
    if (tostmf == NULL || tostmf[0] == '\0') {
        tostmf = ibmi_build_cl_get(p, "PDF");
    }
    if (from_raw == NULL || from_raw[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CVTSPLPDF requires FROMFILE(name)");
    }
    if (tostmf == NULL || tostmf[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "CVTSPLPDF requires TOSTMF('path.pdf')");
    }
    if (parse_splnbr_param(splnbr_raw, &splnbr) != 0) {
        return res_fail(res, "CPD0074", 30, 0, NULL,
                        "invalid SPLNBR '%s'", splnbr_raw);
    }
    if (resolve_spool_dir(ctx, spool_dir, sizeof(spool_dir)) != 0) {
        return res_fail(res, "CPF3303", 30, 0, NULL, "spool directory path too long");
    }
    char stmf_buf[PATH_MAX];
    if (ctx->confine_paths) {
        const char *out_root = (ctx->tostmf_root != NULL && ctx->tostmf_root[0] != '\0')
                               ? ctx->tostmf_root : spool_dir;
        struct stat st_root;
        if (stat(out_root, &st_root) != 0) {
            (void)mkdir(out_root, 0755);
        }
        if (tostmf[0] != '/') {
            if (snprintf(stmf_buf, sizeof(stmf_buf), "%s/%s", out_root, tostmf) >= (int)sizeof(stmf_buf)) {
                return res_fail(res, "CPF3303", 30, 0, tostmf, "TOSTMF path too long");
            }
            tostmf = stmf_buf;
        }
        if (!path_is_within_root(out_root, tostmf, 0)) {
            return res_fail(res, "CPF3303", 30, 0, tostmf,
                            "TOSTMF path outside permitted output directory");
        }
    }

    upper_copy_trunc(from_raw, res->target_obj, sizeof(res->target_obj));
    (void)copy_str(res->target_type, sizeof(res->target_type), "*SPLF");
    (void)copy_str(res->output_path, sizeof(res->output_path), tostmf);

    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_splf_to_pdf_file(spool_dir, ctx->job->pg,
                                  job_pg_schema_for_lib(ctx->job, NULL),
                                  from_raw, splnbr, tostmf,
                                  err, sizeof(err)) != 0) {
            return res_fail(res, "CPF3303", 30, 0, tostmf, "%s",
                            err[0] ? err : "CVTSPLPDF failed");
        }
    }

    res_add_diag(res, "CPC3305", 0, 0, tostmf,
                 "Spooled file %s converted to PDF %s.",
                 res->target_obj, tostmf);
    snprintf(res->summary, sizeof(res->summary),
             "Spooled file %s converted to PDF %.380s.",
             res->target_obj, tostmf);
    res->rc = 0;
    return 0;
}

static int cmd_sbmjob(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    const char *cmd_raw = ibmi_build_cl_get(p, "CMD");
    const char *job_raw = ibmi_build_cl_get(p, "JOB");
    const char *jobq_raw = ibmi_build_cl_get(p, "JOBQ");
    const char *curlib_raw = ibmi_build_cl_get(p, "CURLIB");
    const char *user_raw = ibmi_build_cl_get(p, "USER");
    const char *job_name = NULL;
    const char *user_name = NULL;
    const char *curlib_name = NULL;
    char jobq_lib[32], jobq_name[32];
    char jobq_dir[PATH_MAX];
    char err[256];
    IbmiBatchStore st;
    IbmiBatchJob bj;

    if (cmd_raw == NULL || cmd_raw[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "SBMJOB requires CMD(...)");
    }
    if (job_raw != NULL && job_raw[0] != '\0' && !eq_ci(job_raw, "*JOBD")) {
        job_name = job_raw;
    }
    if (jobq_raw == NULL || jobq_raw[0] == '\0' || eq_ci(jobq_raw, "*JOBD")) {
        (void)copy_str(jobq_name, sizeof(jobq_name), "QBATCH");
    } else if (ibmi_build_split_qual(jobq_raw, jobq_lib, sizeof(jobq_lib),
                                     jobq_name, sizeof(jobq_name)) != 0) {
        return res_fail(res, "CPD0074", 30, 0, NULL,
                        "invalid JOBQ '%s'", jobq_raw);
    }
    if (curlib_raw == NULL || curlib_raw[0] == '\0'
            || eq_ci(curlib_raw, "*CURRENT")) {
        curlib_name = ctx->job->curlib;
    } else if (eq_ci(curlib_raw, "*CRTDFT") || eq_ci(curlib_raw, "*NONE")) {
        curlib_name = "";
    } else {
        curlib_name = curlib_raw;
    }
    if (user_raw == NULL || user_raw[0] == '\0'
            || eq_ci(user_raw, "*CURRENT")) {
        user_name = ctx->job->user[0] != '\0' ? ctx->job->user : "QUSER";
    } else {
        user_name = user_raw;
    }

    if (resolve_jobq_dir(ctx, jobq_dir, sizeof(jobq_dir)) != 0) {
        return res_fail(res, "CPF1338", 30, 0, NULL, "jobq directory path too long");
    }
    ibmi_batch_store_init(&st, jobq_dir, ctx->job->pg,
                          job_pg_schema_for_lib(ctx->job, NULL));
    (void)copy_str(res->target_type, sizeof(res->target_type), "*JOB");
    (void)copy_str(res->target_lib, sizeof(res->target_lib), jobq_name);

    memset(&bj, 0, sizeof(bj));
    if (!ctx->dry_run) {
        err[0] = '\0';
        if (ibmi_batch_submit(&st, job_name, user_name, jobq_name,
                              curlib_name, cmd_raw, &bj,
                              err, sizeof(err)) != 0) {
            return res_fail(res, "CPF1338", 30, 0, NULL, "%s",
                            err[0] ? err : "SBMJOB failed");
        }
    } else {
        snprintf(bj.job_id, sizeof(bj.job_id), "000000/%s/%s",
                 user_name, job_name != NULL ? job_name : "QDFTJOBD");
        (void)copy_str(bj.jobq, sizeof(bj.jobq), jobq_name);
    }

    snprintf(res->target_obj, sizeof(res->target_obj), "%.31s", bj.job_id);
    res_add_diag(res, "CPC1221", 0, 0, NULL,
                 "Job %s submitted to job queue %s.", bj.job_id, bj.jobq);
    snprintf(res->summary, sizeof(res->summary),
             "Job %s submitted to job queue %s.", bj.job_id, bj.jobq);
    res->rc = 0;
    return 0;
}

static int cmd_wrksbmjob(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *user_raw = ibmi_build_cl_get(p, "USER");
    const char *user_filter = NULL;
    char jobq_dir[PATH_MAX];
    char err[256];
    IbmiBatchStore st;
    IbmiBatchJob *items = NULL;
    size_t count = 0u, i;
    StrBuf sb;

    if (user_raw == NULL || user_raw[0] == '\0'
            || eq_ci(user_raw, "*CURRENT")) {
        user_filter = ctx->job->user[0] != '\0' ? ctx->job->user : NULL;
    } else if (eq_ci(user_raw, "*ALL")) {
        user_filter = NULL;
    } else {
        user_filter = user_raw;
    }

    if (resolve_jobq_dir(ctx, jobq_dir, sizeof(jobq_dir)) != 0) {
        return res_fail(res, "CPF1361", 30, 0, NULL, "jobq directory path too long");
    }
    ibmi_batch_store_init(&st, jobq_dir, ctx->job->pg,
                          job_pg_schema_for_lib(ctx->job, NULL));
    (void)copy_str(res->target_type, sizeof(res->target_type), "*JOB");

    err[0] = '\0';
    if (ibmi_batch_list(&st, user_filter, 0, &items, &count,
                        err, sizeof(err)) != 0) {
        return res_fail(res, "CPF1361", 30, 0, NULL, "%s",
                        err[0] ? err : "WRKSBMJOB failed");
    }

    sb_init(&sb);
    sb_printf(&sb, "WRKSBMJOB (%zu job(s))", count);
    if (count == 0u) {
        res_add_diag(res, "CPI1201", 0, 0, NULL, "No submitted jobs found.");
    } else {
        res_add_diag(res, "CPI1201", 0, 0, NULL,
                     "%-24s %-10s %-8s %4s",
                     "JOB", "JOBQ", "STATUS", "RC");
        for (i = 0u; i < count; i++) {
            const IbmiBatchJob *bj = &items[i];
            const char *st_name = ibmi_batch_status_name(bj->status);
            res_add_diag(res, "CPI1201", 0, 0, NULL,
                         "%-24s %-10s %-8s %4d",
                         bj->job_id, bj->jobq, st_name, bj->rc);
            sb_printf(&sb, "\n%s %s %s rc=%d",
                      bj->job_id, bj->jobq, st_name, bj->rc);
        }
    }
    snprintf(res->summary, sizeof(res->summary), "%s",
             sb.data != NULL ? sb.data : "WRKSBMJOB completed");
    sb_free(&sb);
    free(items);
    res->rc = 0;
    return 0;
}

static int cmd_wrkactjob(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                         IbmiBuildResult *res)
{
    const char *sbs_raw = ibmi_build_cl_get(p, "SBS");
    int filter_sbs = (sbs_raw != NULL && sbs_raw[0] != '\0'
                      && !eq_ci(sbs_raw, "*ALL"));
    char jobq_dir[PATH_MAX];
    char err[256];
    IbmiBatchStore st;
    IbmiBatchJob *items = NULL;
    size_t count = 0u, matched = 0u, i;
    StrBuf sb;

    if (resolve_jobq_dir(ctx, jobq_dir, sizeof(jobq_dir)) != 0) {
        return res_fail(res, "CPF1361", 30, 0, NULL, "jobq directory path too long");
    }
    ibmi_batch_store_init(&st, jobq_dir, ctx->job->pg,
                          job_pg_schema_for_lib(ctx->job, NULL));
    (void)copy_str(res->target_type, sizeof(res->target_type), "*JOB");

    err[0] = '\0';
    if (ibmi_batch_list(&st, NULL, 1, &items, &count, err, sizeof(err)) != 0) {
        return res_fail(res, "CPF1361", 30, 0, NULL, "%s",
                        err[0] ? err : "WRKACTJOB failed");
    }

    for (i = 0u; i < count; i++) {
        if (!filter_sbs || eq_ci(items[i].jobq, sbs_raw)) {
            matched++;
        }
    }

    sb_init(&sb);
    sb_printf(&sb, "WRKACTJOB (%zu active/queued job(s))", matched);
    if (matched == 0u) {
        res_add_diag(res, "CPI1202", 0, 0, NULL,
                     "No active or queued jobs found.");
    } else {
        res_add_diag(res, "CPI1202", 0, 0, NULL,
                     "%-24s %-10s %-8s", "JOB", "SBS/JOBQ", "STATUS");
        for (i = 0u; i < count; i++) {
            const IbmiBatchJob *bj = &items[i];
            const char *st_name;
            if (filter_sbs && !eq_ci(bj->jobq, sbs_raw)) {
                continue;
            }
            st_name = ibmi_batch_status_name(bj->status);
            res_add_diag(res, "CPI1202", 0, 0, NULL,
                         "%-24s %-10s %-8s",
                         bj->job_id, bj->jobq, st_name);
            sb_printf(&sb, "\n%s %s %s", bj->job_id, bj->jobq, st_name);
        }
    }
    snprintf(res->summary, sizeof(res->summary), "%s",
             sb.data != NULL ? sb.data : "WRKACTJOB completed");
    sb_free(&sb);
    free(items);
    res->rc = 0;
    return 0;
}

static int cmd_endjob(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                      IbmiBuildResult *res)
{
    const char *job_raw = ibmi_build_cl_get(p, "JOB");
    const char *opt_raw = ibmi_build_cl_get(p, "OPTION");
    int immediate = 0;
    char jobq_dir[PATH_MAX];
    char err[256];
    IbmiBatchStore st;

    if (job_raw == NULL || job_raw[0] == '\0') {
        return res_fail(res, "CPD0043", 30, 0, NULL,
                        "ENDJOB requires JOB(id)");
    }
    if (opt_raw != NULL && opt_raw[0] != '\0') {
        if (eq_ci(opt_raw, "*IMMED")) {
            immediate = 1;
        } else if (eq_ci(opt_raw, "*CNTRLD")) {
            immediate = 0;
        } else {
            return res_fail(res, "CPD0078", 30, 0, NULL,
                            "invalid OPTION '%s' (expected *CNTRLD or *IMMED)",
                            opt_raw);
        }
    }
    if (resolve_jobq_dir(ctx, jobq_dir, sizeof(jobq_dir)) != 0) {
        return res_fail(res, "CPF1361", 30, 0, NULL, "jobq directory path too long");
    }

    snprintf(res->target_obj, sizeof(res->target_obj), "%.31s", job_raw);
    (void)copy_str(res->target_type, sizeof(res->target_type), "*JOB");

    if (!ctx->dry_run) {
        int rc;
        ibmi_batch_store_init(&st, jobq_dir, ctx->job->pg,
                              job_pg_schema_for_lib(ctx->job, NULL));
        err[0] = '\0';
        rc = ibmi_batch_end(&st, job_raw, immediate, err, sizeof(err));
        if (rc != 0) {
            return res_fail(res, "CPF1361", 30, 0, NULL, "%s",
                            err[0] ? err : "Job not found or already completed");
        }
    }

    res_add_diag(res, "CPC1166", 0, 0, NULL,
                 "Job %s ended (%s).", job_raw,
                 immediate ? "*IMMED" : "*CNTRLD");
    snprintf(res->summary, sizeof(res->summary),
             "Job %s ended (%s).", job_raw,
             immediate ? "*IMMED" : "*CNTRLD");
    res->rc = 0;
    return 0;
}

/* =========================================================================
 * Section 9: Table-Driven Command Dispatch
 * ========================================================================= */

typedef int (*BuildCmdHandlerFn)(IbmiBuildCtx *ctx, const IbmiBuildClParsed *p,
                                 IbmiBuildResult *res);

typedef struct {
    const char *name;
    BuildCmdHandlerFn fn;
} BuildCmdDispatch;

static const BuildCmdDispatch build_dispatch_table[] = {
    { "CRTLIB",     cmd_crtlib     },
    { "CRTSRCPF",   cmd_crtsrcpf   },
    { "ADDPFM",     cmd_addpfm     },
    { "CPYFRMSTMF", cmd_cpyfrmstmf },
    { "CRTPF",      cmd_crtpf      },
    { "CRTLF",      cmd_crtlf      },
    { "CRTDSPF",    cmd_crtdspf    },
    { "CRTDTAARA",  cmd_crtdtaara  },
    { "RUNSQLSTM",  cmd_runsqlstm  },
    { "RUNSQL",     cmd_runsql     },
    { "CRTBNDDIR",  cmd_crtbnddir  },
    { "ADDBNDDIRE", cmd_addbnddire },
    { "CRTBNDC",    cmd_crtbndc    },
    { "CRTCMOD",    cmd_crtcmod    },
    { "CRTPGM",     cmd_crtpgm     },
    { "CRTSRVPGM",  cmd_crtsrvpgm  },
    { "CRTBNDCL",   cmd_crtbndcl   },
    { "CRTCLMOD",   cmd_crtclmod   },
    { "CRTBNDRPG",  cmd_crtbndrpg  },
    { "CRTRPGMOD",  cmd_crtrpgmod  },
    { "CRTSQLRPGI", cmd_crtsqlrpgi },
    { "RCLACTGRP",  cmd_rclactgrp  },
    { "OVRDBF",     cmd_ovrdbf     },
    { "DLTOVR",     cmd_dltovr     },
    { "STRCMTCTL",  cmd_strcmtctl  },
    { "ENDCMTCTL",  cmd_endcmtctl  },
    { "COMMIT",     cmd_commit     },
    { "ROLBK",      cmd_rolbk      },
    { "CRTPRTF",    cmd_crtprtf    },
    { "WRKSPLF",    cmd_wrksplf    },
    { "CPYSPLF",    cmd_cpysplf    },
    { "DLTSPLF",    cmd_dltsplf    },
    { "CVTSPLPDF",  cmd_cvtsplpdf  },
    { "SBMJOB",     cmd_sbmjob     },
    { "WRKSBMJOB",  cmd_wrksbmjob  },
    { "WRKACTJOB",  cmd_wrkactjob  },
    { "ENDJOB",     cmd_endjob     },
};

int ibmi_build_exec_cl(IbmiBuildCtx *ctx, const char *cl_cmd,
                       IbmiBuildResult *res)
{
    IbmiBuildResult local_res;
    IbmiBuildResult *out = (res != NULL) ? res : &local_res;
    IbmiBuildClParsed parsed;
    char err[256];
    size_t i;
    int rc;

    memset(out, 0, sizeof(*out));
    if (ctx == NULL || ctx->job == NULL || cl_cmd == NULL) {
        return res_fail(out, "CPF0001", 40, 0, NULL,
                        "NULL build context, job, or CL command");
    }
    if (ibmi_build_parse_cl(cl_cmd, &parsed, err, sizeof(err)) != 0) {
        rc = res_fail(out, "CPD0013", 30, 0, NULL, "%s", err);
        log_result_to_msgq(ctx, out);
        return rc;
    }
    (void)copy_str(out->command, sizeof(out->command), parsed.command);

    if (ctx->disallow_host_build
            && (eq_ci(parsed.command, "CRTBNDC")
                || eq_ci(parsed.command, "CRTCMOD")
                || eq_ci(parsed.command, "CRTPGM")
                || eq_ci(parsed.command, "CRTSRVPGM")
                || eq_ci(parsed.command, "CRTBNDCL")
                || eq_ci(parsed.command, "CRTCLMOD")
                || eq_ci(parsed.command, "CRTBNDRPG")
                || eq_ci(parsed.command, "CRTRPGMOD")
                || eq_ci(parsed.command, "CRTSQLRPGI"))) {
        return res_fail(out, "CPF0006", 30, 0, NULL,
                        "compiler command '%s' is disabled in networked runtime mode "
                        "(enable with --enable-cl-build)", parsed.command);
    }
    for (i = 0; i < sizeof(build_dispatch_table) / sizeof(build_dispatch_table[0]); i++) {
        if (eq_ci(build_dispatch_table[i].name, parsed.command)) {
            rc = build_dispatch_table[i].fn(ctx, &parsed, out);
            log_result_to_msgq(ctx, out);
            return rc;
        }
    }

    rc = res_fail(out, "CPD0030", 30, 0, NULL,
                  "Command %s is not a supported build command", parsed.command);
    log_result_to_msgq(ctx, out);
    return rc;
}
