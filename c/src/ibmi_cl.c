#define _POSIX_C_SOURCE 200809L
#include "ibmi_cl.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ebcdic_tables.h"
#include "ibmi_store.h"
#include "ppc_machine.h"

#define CL_REPORT(job, ...) cl_report((job), __VA_ARGS__)

static void cl_report(IbmiClJob *job, const char *fmt, ...)
{
    char line[512];
    int n;
    va_list ap;
    if (job == NULL || job->report_fd < 0) {
        return;
    }
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0) {
        return;
    }
    if ((size_t)n >= sizeof(line)) {
        n = (int)sizeof(line) - 1;
    }
    if (write(job->report_fd, line, (size_t)n) < 0) {
        /* The report is evidence, not control flow. */
    }
    if (write(job->report_fd, "\n", 1) < 0) {
        /* ignored */
    }
}

static int cl_join(char *out, size_t cap, const char *left, const char *right)
{
    size_t l = strlen(left);
    size_t r = strlen(right);
    int slash = (l != 0 && left[l - 1] != '/') ? 1 : 0;
    if (l + (size_t)slash + r + 1 > cap) {
        return -1;
    }
    memcpy(out, left, l);
    if (slash) {
        out[l] = '/';
    }
    memcpy(out + l + (size_t)slash, right, r + 1);
    return 0;
}

static void cl_trim_right(char *text)
{
    size_t n = strlen(text);
    while (n > 0 && (text[n - 1] == ' ' || text[n - 1] == '\t')) {
        text[--n] = '\0';
    }
}

static void cl_trim_left(char *text)
{
    char *p = text;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (p != text) {
        memmove(text, p, strlen(p) + 1);
    }
}

static void cl_ascii_from_ebcdic(const uint8_t *src, size_t n,
                                 char *out, size_t cap)
{
    size_t i;
    size_t j = 0;
    if (cap == 0) {
        return;
    }
    for (i = 0; i < n && j + 1 < cap; i++) {
        uint32_t c = ibmi_cp037[src[i]];
        if (c >= 0x20 && c < 0x7f) {
            out[j++] = (char)c;
        } else if (c == 0xa0) {
            out[j++] = ' ';
        } else {
            out[j++] = '?';
        }
    }
    out[j] = '\0';
    cl_trim_right(out);
}

static void cl_upper(char *text)
{
    char *p;
    for (p = text; *p != '\0'; p++) {
        *p = (char)toupper((unsigned char)*p);
    }
}

static IbmiClVariable *cl_find_variable(IbmiClJob *job, const char *name)
{
    int i;
    for (i = 0; i < job->n_variables; i++) {
        if (strcmp(job->variables[i].name, name) == 0) {
            return &job->variables[i];
        }
    }
    return NULL;
}

/* Write one CL variable into the program field named by the job's explicit
 * varaddr binding.  No other guest address is invented: a variable without
 * a binding is a named stop in the CHGVAR handler. */
static int cl_store_variable(IbmiClJob *job, const char *name,
                             const char *value, char *err, size_t err_size)
{
    IbmiClVariable *var = cl_find_variable(job, name);
    uint8_t buffer[IBMI_CL_MAX_VALUE];
    uint64_t address;
    size_t i;
    if (var == NULL || !var->has_address || job->machine == NULL) {
        snprintf(err, err_size, "variable %s has no explicit storage binding",
                 name);
        return -1;
    }
    memset(buffer, 0x40, sizeof(buffer));
    for (i = 0; value[i] != '\0' && i < var->length; i++) {
        int code;
        uint32_t wanted = (uint32_t)(unsigned char)value[i];
        int found = 0;
        for (code = 0; code < 256; code++) {
            if (ibmi_cp037[code] == wanted) {
                buffer[i] = (uint8_t)code;
                found = 1;
                break;
            }
        }
        if (!found) {
            buffer[i] = 0x6f; /* EBCDIC '?' */
        }
    }
    address = (job->machine->gpr[31]
               + (uint64_t)(int64_t)var->address_offset) & PPC_MASK64;
    if (address >= job->machine->mem_size
            || var->length > job->machine->mem_size - address) {
        snprintf(err, err_size,
                 "variable %s storage 0x%llx is outside memory", name,
                 (unsigned long long)address);
        return -1;
    }
    ppc_write_bytes(job->machine, address, buffer, var->length);
    return 0;
}

static int cl_set_variable(IbmiClJob *job, const char *name,
                           const char *value, char *err, size_t err_size)
{
    IbmiClVariable *var = cl_find_variable(job, name);
    if (var == NULL) {
        if (job->n_variables >= IBMI_CL_MAX_VARS) {
            snprintf(err, err_size, "variable table is full");
            return -1;
        }
        var = &job->variables[job->n_variables++];
        memset(var, 0, sizeof(*var));
        snprintf(var->name, sizeof(var->name), "%s", name);
    }
    if (strlen(value) >= sizeof(var->value)) {
        snprintf(err, err_size, "variable %s value is too long", name);
        return -1;
    }
    snprintf(var->value, sizeof(var->value), "%s", value);
    var->set = 1;
    return 0;
}

static int cl_library_path(const IbmiClJob *job, const char *name,
                           char *out, size_t cap)
{
    int i;
    if (strcmp(name, "QTEMP") == 0) {
        if (job->qtemp[0] == '\0') {
            return -1;
        }
        snprintf(out, cap, "%s", job->qtemp);
        return 0;
    }
    for (i = 0; i < job->n_libraries; i++) {
        if (strcmp(job->libraries[i].name, name) == 0) {
            snprintf(out, cap, "%s", job->libraries[i].path);
            return 0;
        }
    }
    return -1;
}

static int cl_resolve_file(const IbmiClJob *job, const char *file,
                           const char *library, char *out, size_t cap)
{
    int i;
    struct stat st;
    if (library != NULL && library[0] != '\0'
            && strcmp(library, "*LIBL") != 0) {
        if (strcmp(library, "QTEMP") == 0) {
            if (job->qtemp[0] == '\0'
                    || cl_join(out, cap, job->qtemp, file) != 0) {
                return -1;
            }
            return lstat(out, &st) == 0 ? 0 : -1;
        }
        for (i = 0; i < job->n_libraries; i++) {
            if (strcmp(job->libraries[i].name, library) != 0) {
                continue;
            }
            if (cl_join(out, cap, job->libraries[i].path, file) == 0
                    && lstat(out, &st) == 0) {
                return 0;
            }
        }
        return -1;
    }
    if (strcmp(file, "") == 0) {
        return -1;
    }
    for (i = 0; i < job->n_libraries; i++) {
        if (cl_join(out, cap, job->libraries[i].path, file) != 0) {
            continue;
        }
        if (lstat(out, &st) == 0) {
            return 0;
        }
    }
    if (job->qtemp[0] != '\0') {
        if (cl_join(out, cap, job->qtemp, file) == 0
                && lstat(out, &st) == 0) {
            return 0;
        }
    }
    return -1;
}

static int cl_library_path(const IbmiClJob *job, const char *name,
                           char *out, size_t cap);

int ibmi_cl_resolve_override(const IbmiClJob *job, const char *file_name,
                             char *out, size_t out_size)
{
    int i;
    if (job == NULL || file_name == NULL || file_name[0] == '\0'
            || out == NULL || out_size == 0) {
        return -1;
    }
    for (i = job->n_overrides - 1; i >= 0; i--) {
        const IbmiClOverride *ovr = &job->overrides[i];
        if (strcmp(ovr->file, file_name) != 0) {
            continue;
        }
        if (ovr->to_library[0] != '\0'
                && strcmp(ovr->to_library, "*LIBL") != 0) {
            char dir[IBMI_CL_MAX_PATH];
            if (cl_library_path(job, ovr->to_library, dir, sizeof(dir)) != 0
                    || cl_join(out, out_size, dir, ovr->to_file) != 0) {
                return -1;
            }
            return 0;
        }
        return cl_resolve_file(job, ovr->to_file, ovr->to_library,
                               out, out_size);
    }
    return 1;
}

static void cl_remove_tree(const char *path, int depth)
{
    DIR *dir;
    struct dirent *ent;
    if (path == NULL || path[0] == '\0' || depth > 8) {
        return;
    }
    dir = opendir(path);
    if (dir != NULL) {
        while ((ent = readdir(dir)) != NULL) {
            char child[IBMI_CL_MAX_PATH];
            struct stat st;
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            if (cl_join(child, sizeof(child), path, ent->d_name) != 0) {
                continue;
            }
            if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
                cl_remove_tree(child, depth + 1);
            } else {
                (void)unlink(child);
            }
        }
        closedir(dir);
    }
    (void)rmdir(path);
}

int ibmi_cl_job_create_qtemp(IbmiClJob *job, char *err, size_t err_size)
{
    const char *tmp = getenv("TMPDIR");
    char tmpl[IBMI_CL_MAX_PATH];
    if (job == NULL) {
        return -1;
    }
    if (tmp == NULL || tmp[0] == '\0') {
        tmp = "/tmp";
    }
    if (snprintf(tmpl, sizeof(tmpl), "%s/ibmi-qtemp-XXXXXX", tmp)
            >= (int)sizeof(tmpl)) {
        snprintf(err, err_size, "cl-job: auto QTEMP path too long");
        return -1;
    }
    if (mkdtemp(tmpl) == NULL) {
        snprintf(err, err_size, "cl-job: cannot create auto QTEMP: %s",
                 strerror(errno));
        return -1;
    }
    snprintf(job->qtemp, sizeof(job->qtemp), "%s", tmpl);
    job->owns_qtemp = 1;
    return 0;
}

void ibmi_cl_job_init(IbmiClJob *job)
{
    memset(job, 0, sizeof(*job));
    job->report_fd = -1;
    job->owns_report_fd = 0;
    job->owns_qtemp = 0;
}

void ibmi_cl_job_inherit(IbmiClJob *child, const IbmiClJob *parent)
{
    ibmi_cl_job_init(child);
    if (parent == NULL) {
        return;
    }
    memcpy(child->qtemp, parent->qtemp, sizeof(child->qtemp));
    child->owns_qtemp = 0;
    memcpy(child->libraries, parent->libraries, sizeof(child->libraries));
    child->n_libraries = parent->n_libraries;
    memcpy(child->variables, parent->variables, sizeof(child->variables));
    child->n_variables = parent->n_variables;
    memcpy(child->overrides, parent->overrides, sizeof(child->overrides));
    child->n_overrides = parent->n_overrides;
    memcpy(child->report_path, parent->report_path, sizeof(child->report_path));
    child->report_fd = parent->report_fd;
    child->owns_report_fd = 0;
}

void ibmi_cl_job_close(IbmiClJob *job)
{
    if (job == NULL) {
        return;
    }
    if (job->report_fd >= 0) {
        if (job->owns_report_fd) {
            close(job->report_fd);
        }
        job->report_fd = -1;
        job->owns_report_fd = 0;
    }
    if (job->owns_qtemp && job->qtemp[0] != '\0') {
        cl_remove_tree(job->qtemp, 0);
        job->qtemp[0] = '\0';
        job->owns_qtemp = 0;
    }
}

/* First-site addi immediate from ORD100C2 0x2cd4, ORD100C 0x2d10 and
 * ORD500C 0x2d50.  Later sites use other K values and stay unmapped in
 * recording mode; in --no-recording mode the four verified Qcl_CHKBI
 * slots below are installed into the dedicated CL runtime arena. */
#define CL_FIRST_SLOT_K 0x13b0u
#define CL_CHKBI_TABLE_BYTES 0x1800u
#define CL_CHKBI_PCO_OFF 0x1800u
#define CL_CHKBI_PEP_CTL_OFF 0x1900u
#define CL_CHKBI_PEP_CTL_BYTES 0x100u
#define CL_CHKBI_SPACE1_OFF 0x2000u
#define CL_CHKBI_SPACE2_OFF 0x3000u
#define CL_CHKBI_SPACE_BYTES 0x1000u
#define CL_OPM_HDR_SIG 0x30800111u
#define CL_OPM_SCAN_LIMIT 0x100000u

typedef struct {
    uint64_t offset;
    const char *name;
} ClChkbiSlot;

static const ClChkbiSlot cl_chkbi_slots[] = {
    {0x1140u, "*QCL_CMD"},
    {0x1370u, "*QCL_RSLVP"},
    {0x1380u, "*QCL_CLEAN"},
    {0x1390u, "*QCL_CLNUP"},
    {0x13b0u, "*QCL_INIT"}
};

/* Locate the compiled OPM CL associated-space command table (signature
 * 0x30800111 at page+0x40, table offset at page+0x54, length at page+0x58;
 * measured in OPM.obj at 0xa000 and live PUB400 QCLCLCPR dump). */
static int cl_find_opm_cmd_table(PpcMachine *machine,
                                 uint64_t *tbl_addr_out,
                                 uint32_t *tbl_len_out)
{
    uint64_t limit;
    uint64_t base;
    if (machine == NULL || machine->mem_size < 0x2000u) {
        return -1;
    }
    limit = machine->mem_size;
    if (limit > CL_OPM_SCAN_LIMIT) {
        limit = CL_OPM_SCAN_LIMIT;
    }
    for (base = 0x1000u; base + 0x60u <= limit; base += 0x1000u) {
        uint32_t off;
        uint32_t len;
        if (ppc_mem_unknown_any(machine, base + 0x40u, 0x1cu)) {
            continue;
        }
        if (ppc_read_u32(machine, base + 0x40u) != CL_OPM_HDR_SIG) {
            continue;
        }
        off = ppc_read_u32(machine, base + 0x54u);
        len = ppc_read_u32(machine, base + 0x58u);
        if (off < 0x60u || len < 0x64u || len > 0x4000u
                || base + off > machine->mem_size
                || len > machine->mem_size - (base + off)
                || ppc_mem_unknown_any(machine, base + off, len)) {
            continue;
        }
        if (tbl_addr_out != NULL) {
            *tbl_addr_out = base + off;
        }
        if (tbl_len_out != NULL) {
            *tbl_len_out = len;
        }
        return 0;
    }
    return -1;
}

int ibmi_cl_is_cl_program(PpcMachine *machine)
{
    if (machine == NULL) {
        return 0;
    }
    if (machine->has_chkbi_import) {
        return 1;
    }
    return cl_find_opm_cmd_table(machine, NULL, NULL) == 0;
}

static int cl_install_arena(PpcMachine *machine, char *err, size_t err_size)
{
    size_t i;
    uint64_t table_base;
    uint64_t pco;
    uint64_t space1;
    uint64_t space2;
    uint8_t zeros[256];
    if (machine->cl_arena_base == 0
            || machine->cl_arena_size < CL_CHKBI_SPACE2_OFF + CL_CHKBI_SPACE_BYTES) {
        snprintf(err, err_size,
                 "cl first command: no CL runtime arena mapped");
        return -1;
    }
    table_base = machine->cl_arena_base;
    pco = table_base + CL_CHKBI_PCO_OFF;
    space1 = table_base + CL_CHKBI_SPACE1_OFF;
    space2 = table_base + CL_CHKBI_SPACE2_OFF;
    ppc_mark_unknown(machine, table_base, CL_CHKBI_TABLE_BYTES);
    for (i = 0; i < sizeof(cl_chkbi_slots) / sizeof(cl_chkbi_slots[0]); i++) {
        const IbmiObject *obj = ibmi_object_by_name(cl_chkbi_slots[i].name,
                                                    "*API");
        uint64_t ea = table_base + cl_chkbi_slots[i].offset;
        if (obj == NULL) {
            snprintf(err, err_size,
                     "cl first command: missing Qcl_CHKBI object %s",
                     cl_chkbi_slots[i].name);
            return -1;
        }
        ppc_write(machine, ea, 8, 0);
        ppc_write(machine, ea + 8, 8, obj->handle);
        ppc_set_tag(machine, ea, 0);
    }
    ppc_write(machine, pco, 8, 0x8000000000000000ull);
    ppc_write(machine, pco + 8, 8, table_base);
    ppc_set_tag(machine, pco, 0x8000000000000000ull);
    memset(zeros, 0, sizeof(zeros));
    ppc_write_bytes(machine, table_base + CL_CHKBI_PEP_CTL_OFF, zeros,
                    CL_CHKBI_PEP_CTL_BYTES);
    for (i = 0; i < CL_CHKBI_SPACE_BYTES; i += sizeof(zeros)) {
        ppc_write_bytes(machine, space1 + i, zeros, sizeof(zeros));
        ppc_write_bytes(machine, space2 + i, zeros, sizeof(zeros));
    }
    machine->cl_job->chkbi_origin = table_base;
    machine->cl_job->chkbi_pco = pco;
    machine->cl_job->chkbi_space1 = space1;
    machine->cl_job->chkbi_space2 = space2;
    return 0;
}

int ibmi_cl_install_first_command(PpcMachine *machine, char *err,
                                  size_t err_size)
{
    uint64_t toc;
    uint64_t slot;
    uint64_t command_at;
    uint64_t table_base;
    if (machine == NULL) {
        snprintf(err, err_size, "cl first command: no machine");
        return -1;
    }
    if (!machine->has_chkbi_import) {
        uint64_t opm_tbl = 0;
        uint32_t opm_len = 0;
        if (machine->no_recording && machine->cl_job != NULL
                && cl_find_opm_cmd_table(machine, &opm_tbl, &opm_len) == 0) {
            return cl_install_arena(machine, err, err_size);
        }
        snprintf(err, err_size,
                 "cl first command: TOC+40 is not a verified Qcl_CHKBI import");
        return -1;
    }
    if (machine->chkbi_toc_offset != 40) {
        snprintf(err, err_size,
                 "cl first command: TOC+40 is not a verified Qcl_CHKBI import");
        return -1;
    }
    if (machine->partial[2] != 0) {
        snprintf(err, err_size, "cl first command: r2 holds unknown bits");
        return -1;
    }
    toc = machine->gpr[2];
    if (toc == 0 || (toc & 7u) != 0 || toc >= machine->mem_size
            || machine->mem_size - toc < 48
            || ppc_mem_unknown_any(machine, toc + 40, 8)) {
        snprintf(err, err_size,
                 "cl first command: TOC+40 is not a readable data import");
        return -1;
    }
    slot = ppc_read_u64(machine, toc + 40);
    if (slot == 0 || (slot & 0xfu) != 0 || slot >= machine->mem_size
            || machine->mem_size - slot < 32) {
        snprintf(err, err_size,
                 "cl first command: Qcl_CHKBI slot 0x%llx is not a mapped "
                 "16-byte pointer", (unsigned long long)slot);
        return -1;
    }
    if (machine->no_recording && machine->cl_job != NULL) {
        if (cl_install_arena(machine, err, err_size) != 0) {
            return -1;
        }
        table_base = machine->cl_job->chkbi_origin;
        if (toc + 64u <= machine->mem_size
                && !ppc_mem_unknown_any(machine, toc + 32u, 32u)) {
            uint64_t toc32 = ppc_read_u64(machine, toc + 32u);
            uint64_t toc48 = ppc_read_u64(machine, toc + 48u);
            uint64_t toc56 = ppc_read_u64(machine, toc + 56u);
            /* Compiled CL accesses module_constants through TOC+48 (reloc 0)
             * as well as TOC+32 (reloc 0x500); mirror TOC+32 when TOC+48
             * still holds the unresolved ordinal-1 data-pool slot. */
            if (toc32 != 0 && toc32 < slot && toc48 + 0x200u == slot) {
                ppc_write(machine, toc + 48u, 8, toc32);
            }
            /* Compiled ILE CL _CL_PEP loads r30 from TOC+56 and writes a
             * 32-byte control block at 16(r30)/24(r30); give it its own
             * arena slot so it cannot overwrite the adjacent import
             * descriptor (e.g. Q LE leBdyEpilog2 in DATEADJC). */
            if (toc56 != 0 && toc56 > toc32 && toc56 < slot
                    && toc56 + 16u <= machine->mem_size
                    && !ppc_mem_unknown_any(machine, toc56, 8u)
                    && ppc_read_u64(machine, toc56) == toc) {
                ppc_write(machine, toc + 56u, 8,
                          table_base + CL_CHKBI_PEP_CTL_OFF);
            }
        }
        ppc_write(machine, slot, 8, 0x8000000000000000ull);
        ppc_write(machine, slot + 8, 8, table_base);
        ppc_set_tag(machine, slot, 0x8000000000000000ull);
        return 0;
    }
    command_at = slot + 16;
    if (command_at < CL_FIRST_SLOT_K) {
        snprintf(err, err_size,
                 "cl first command: Qcl_CHKBI slot 0x%llx underflows table "
                 "origin", (unsigned long long)slot);
        return -1;
    }
    table_base = command_at - CL_FIRST_SLOT_K;
    ppc_write(machine, slot, 8, 0x8000000000000000ull);
    ppc_write(machine, slot + 8, 8, table_base);
    ppc_set_tag(machine, slot, 0x8000000000000000ull);
    /* Native 16 bytes at origin+0x13b0 are session 3 rows A/B/D. */
    ppc_mark_unknown(machine, command_at, 16);
    if (machine->cl_job != NULL) {
        machine->cl_job->chkbi_origin = table_base;
    }
    return 0;
}

static int cl_split(char *line, char **tokens, int max)
{
    int n = 0;
    char *p = line;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0' || *p == '\n' || *p == '#') {
            break;
        }
        if (n >= max) {
            return -1;
        }
        tokens[n++] = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
    }
    return n;
}

/* One row per job-file line.  Adding a line kind is a data row, not another
 * branch in the loader. */
typedef int (*ClJobLineFn)(IbmiClJob *job, char **tokens, int n,
                           const char *path, unsigned long line,
                           char *err, size_t err_size);

static int cl_job_qtemp(IbmiClJob *job, char **tokens, int n,
                        const char *path, unsigned long line,
                        char *err, size_t err_size)
{
    (void)n; (void)path; (void)line; (void)err; (void)err_size;
    snprintf(job->qtemp, sizeof(job->qtemp), "%s", tokens[1]);
    return 0;
}

static int cl_job_lib(IbmiClJob *job, char **tokens, int n,
                      const char *path, unsigned long line,
                      char *err, size_t err_size)
{
    IbmiClLibrary *lib;
    (void)n;
    if (job->n_libraries >= IBMI_CL_MAX_LIBS) {
        snprintf(err, err_size, "%s:%lu: too many libraries", path, line);
        return -1;
    }
    lib = &job->libraries[job->n_libraries++];
    memset(lib, 0, sizeof(*lib));
    snprintf(lib->name, sizeof(lib->name), "%s", tokens[1]);
    cl_upper(lib->name);
    snprintf(lib->path, sizeof(lib->path), "%s", tokens[2]);
    return 0;
}

static int cl_job_var(IbmiClJob *job, char **tokens, int n,
                      const char *path, unsigned long line,
                      char *err, size_t err_size)
{
    char *value = tokens[2];
    char *rest;
    (void)n;
    rest = value + strlen(value);
    while (*rest == ' ' || *rest == '\t') {
        rest++;
    }
    if (*rest != '\0') {
        value = rest;
    }
    if (cl_set_variable(job, tokens[1], value, err, err_size) != 0) {
        char detail[IBMI_CL_MAX_TEXT];
        snprintf(detail, sizeof(detail), "%s", err);
        snprintf(err, err_size, "%s:%lu: %s", path, line, detail);
        return -1;
    }
    return 0;
}

static int cl_job_varaddr(IbmiClJob *job, char **tokens, int n,
                          const char *path, unsigned long line,
                          char *err, size_t err_size)
{
    IbmiClVariable *var = cl_find_variable(job, tokens[1]);
    char *end = NULL;
    long offset;
    unsigned long length;
    (void)n;
    if (var == NULL) {
        if (job->n_variables >= IBMI_CL_MAX_VARS) {
            snprintf(err, err_size, "%s:%lu: variable table is full",
                     path, line);
            return -1;
        }
        var = &job->variables[job->n_variables++];
        memset(var, 0, sizeof(*var));
        snprintf(var->name, sizeof(var->name), "%s", tokens[1]);
    }
    offset = strtol(tokens[2], &end, 0);
    if (end == tokens[2] || *end != '\0'
            || offset < -1048576 || offset > 1048576) {
        snprintf(err, err_size, "%s:%lu: bad variable offset", path, line);
        return -1;
    }
    end = NULL;
    length = strtoul(tokens[3], &end, 0);
    if (end == tokens[3] || *end != '\0' || length == 0
            || length > IBMI_CL_MAX_VALUE) {
        snprintf(err, err_size, "%s:%lu: bad variable length", path, line);
        return -1;
    }
    var->has_address = 1;
    var->address_offset = (int32_t)offset;
    var->length = (uint32_t)length;
    return 0;
}

static int cl_job_report(IbmiClJob *job, char **tokens, int n,
                         const char *path, unsigned long line,
                         char *err, size_t err_size)
{
    (void)n;
    if (snprintf(job->report_path, sizeof(job->report_path), "%s",
                 tokens[1]) >= (int)sizeof(job->report_path)) {
        snprintf(err, err_size, "%s:%lu: report path is too long", path, line);
        return -1;
    }
    return 0;
}

static const struct {
    const char *key;
    int min_tokens;
    int max_tokens;
    ClJobLineFn parse;
} cl_job_lines[] = {
    {"qtemp", 2, 2, cl_job_qtemp},
    {"lib", 3, 3, cl_job_lib},
    {"var", 3, 8, cl_job_var},
    {"varaddr", 4, 4, cl_job_varaddr},
    {"report", 2, 2, cl_job_report}
};

int ibmi_cl_job_load(IbmiClJob *job, const char *path,
                     char *err, size_t err_size)
{
    FILE *file;
    char line[IBMI_CL_MAX_PATH + 64];
    unsigned long line_number = 0;
    int have_report = 0;
    file = fopen(path, "r");
    if (file == NULL) {
        snprintf(err, err_size, "%s: %s", path, strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        char *tokens[8];
        char *p;
        int n;
        size_t i;
        line_number++;
        p = line + strlen(line);
        while (p > line && (p[-1] == '\n' || p[-1] == '\r')) {
            *--p = '\0';
        }
        n = cl_split(line, tokens, 8);
        if (n <= 0) {
            continue;
        }
        for (i = 0; i < sizeof(cl_job_lines) / sizeof(cl_job_lines[0]); i++) {
            if (strcmp(tokens[0], cl_job_lines[i].key) != 0) {
                continue;
            }
            if (n < cl_job_lines[i].min_tokens
                    || n > cl_job_lines[i].max_tokens) {
                snprintf(err, err_size, "%s:%lu: wrong field count for %s",
                         path, line_number, cl_job_lines[i].key);
                fclose(file);
                return -1;
            }
            if (cl_job_lines[i].parse(job, tokens, n, path, line_number,
                                      err, err_size) != 0) {
                fclose(file);
                return -1;
            }
            if (strcmp(tokens[0], "report") == 0) {
                have_report = 1;
            }
            break;
        }
        if (i == sizeof(cl_job_lines) / sizeof(cl_job_lines[0])) {
            snprintf(err, err_size, "%s:%lu: unrecognised job line %s",
                     path, line_number, tokens[0]);
            fclose(file);
            return -1;
        }
    }
    fclose(file);
    if (have_report) {
        job->report_fd = open(job->report_path,
                              O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (job->report_fd < 0) {
            snprintf(err, err_size, "%s: %s", job->report_path,
                     strerror(errno));
            return -1;
        }
        job->owns_report_fd = 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Caller memory and command-block decoding                            */
/* ------------------------------------------------------------------ */

typedef struct {
    IbmiClJob *job;
    uint64_t address;
    uint64_t limit;
} ClBlock;

static int cl_block_bytes(ClBlock *block, uint64_t pos, size_t size,
                          const uint8_t **out, char *err, size_t err_size)
{
    PpcMachine *machine = block->job->machine;
    if (pos > block->limit || size > block->limit - pos) {
        snprintf(err, err_size,
                 "command block 0x%llx runs past the caller's memory",
                 (unsigned long long)block->address);
        return -1;
    }
    if (ppc_mem_unknown_any(machine, block->address + pos, size)) {
        snprintf(err, err_size,
                 "command block 0x%llx+0x%llx holds unknown bytes",
                 (unsigned long long)block->address,
                 (unsigned long long)pos);
        return -1;
    }
    *out = machine->mem + block->address + pos;
    return 0;
}

static int cl_block_u16(ClBlock *block, uint64_t *pos, uint16_t *out,
                        char *err, size_t err_size)
{
    const uint8_t *bytes;
    if (cl_block_bytes(block, *pos, 2, &bytes, err, err_size) != 0) {
        return -1;
    }
    *out = (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
    *pos += 2;
    return 0;
}

static int cl_block_u32(ClBlock *block, uint64_t *pos, uint32_t *out,
                        char *err, size_t err_size)
{
    const uint8_t *bytes;
    if (cl_block_bytes(block, *pos, 4, &bytes, err, err_size) != 0) {
        return -1;
    }
    *out = ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16)
         | ((uint32_t)bytes[2] << 8) | bytes[3];
    *pos += 4;
    return 0;
}

static int cl_add_component(IbmiClParam *param, int value_index,
                            const char *text, char *err, size_t err_size)
{
    int slot;
    if (value_index >= IBMI_CL_MAX_COMPONENTS) {
        snprintf(err, err_size, "too many values");
        return -1;
    }
    slot = param->n_components[value_index];
    if (slot >= IBMI_CL_MAX_COMPONENTS) {
        snprintf(err, err_size, "too many components");
        return -1;
    }
    if (strlen(text) >= IBMI_CL_MAX_VALUE) {
        snprintf(err, err_size, "value is too long");
        return -1;
    }
    snprintf(param->value[value_index][slot], IBMI_CL_MAX_VALUE, "%s", text);
    param->n_components[value_index] = slot + 1;
    if (value_index + 1 > param->n_values) {
        param->n_values = value_index + 1;
    }
    return 0;
}

static int cl_keyword_is_output_var(const char *cmd, const char *kw);

static int cl_decode_value(IbmiClJob *job, ClBlock *block, uint64_t *pos,
                           uint64_t end, IbmiClParam *param,
                           int value_index, int allow_uninit_var,
                           char *err, size_t err_size)
{
    uint64_t p = *pos;
    uint16_t tag;
    if (cl_block_u16(block, &p, &tag, err, err_size) != 0) {
        return -1;
    }
    if (tag == 0x9600 || tag == 0x8500 || tag == 0xa100) {
        uint32_t length;
        const uint8_t *bytes;
        char text[IBMI_CL_MAX_VALUE];
        if (cl_block_u32(block, &p, &length, err, err_size) != 0
                || p + length > end
                || cl_block_bytes(block, p, length, &bytes,
                                  err, err_size) != 0) {
            if (err[0] == '\0') {
                snprintf(err, err_size, "short character value");
            }
            return -1;
        }
        cl_ascii_from_ebcdic(bytes, length, text, sizeof(text));
        if (cl_add_component(param, value_index, text, err, err_size) != 0) {
            return -1;
        }
        p += length;
        *pos = p;
        return 0;
    }
    if (tag == 0x8300) {
        uint32_t length;
        uint64_t q;
        uint64_t list_end;
        uint16_t count;
        uint16_t i;
        if (cl_block_u32(block, &p, &length, err, err_size) != 0
                || p + length > end) {
            if (err[0] == '\0') {
                snprintf(err, err_size, "short list value");
            }
            return -1;
        }
        list_end = p + length;
        q = p;
        if (cl_block_u16(block, &q, &count, err, err_size) != 0) {
            return -1;
        }
        for (i = 0; i < count; i++) {
            uint16_t inner = 0;
            uint32_t inner_length;
            const uint8_t *bytes;
            char text[IBMI_CL_MAX_VALUE];
            if (cl_block_u16(block, &q, &inner, err, err_size) != 0
                    || inner != 0x9600
                    || cl_block_u32(block, &q, &inner_length,
                                    err, err_size) != 0
                    || q + inner_length > list_end
                    || cl_block_bytes(block, q, inner_length, &bytes,
                                      err, err_size) != 0) {
                if (err[0] == '\0') {
                    snprintf(err, err_size, "unsupported list item 0x%04x",
                             inner);
                }
                return -1;
            }
            cl_ascii_from_ebcdic(bytes, inner_length, text, sizeof(text));
            if (cl_add_component(param, value_index, text,
                                 err, err_size) != 0) {
                return -1;
            }
            q += inner_length;
        }
        *pos = list_end;
        return 0;
    }
    if (tag == 0x9200) {
        uint32_t ignored;
        uint32_t offset_and_type;
        uint16_t declared;
        uint32_t extra;
        uint16_t name_length;
        const uint8_t *bytes;
        char name[IBMI_CL_MAX_NAME];
        char text[IBMI_CL_MAX_VALUE];
        IbmiClVariable *var;
        int resolved_live = 0;
        if (cl_block_u32(block, &p, &ignored, err, err_size) != 0
                || cl_block_u32(block, &p, &offset_and_type, err, err_size) != 0
                || cl_block_u16(block, &p, &declared, err, err_size) != 0
                || cl_block_u32(block, &p, &extra, err, err_size) != 0
                || cl_block_u16(block, &p, &name_length, err, err_size) != 0
                || p + name_length > end
                || cl_block_bytes(block, p, name_length, &bytes,
                                  err, err_size) != 0) {
            if (err[0] == '\0') {
                snprintf(err, err_size, "short variable reference");
            }
            return -1;
        }
        if (name_length >= sizeof(name)) {
            snprintf(err, err_size, "variable name is too long");
            return -1;
        }
        cl_ascii_from_ebcdic(bytes, name_length, name, sizeof(name));
        p += name_length;
        if (name[0] == '&') {
            memmove(name, name + 1, strlen(name));
        }
        /* Compiled ILE CL stores a tagged space pointer to its automatic
         * variable frame at space1+0x70; each 0x9200 TLV encodes
         * (var_offset << 8) | var_type (0x03=*DEC, 0x04=*CHAR) and declared
         * digits/length (verified in ORD100C &ORD100C/CUID and ORD500C). */
        if (job->chkbi_space1 != 0 && job->machine != NULL) {
            PpcMachine *m = job->machine;
            uint64_t ptr_ea = job->chkbi_space1 + 0x70u;
            size_t blk = (size_t)(ptr_ea >> 4);
            if (ptr_ea < m->mem_size && m->mem_size - ptr_ea >= 16u
                    && (ptr_ea & 0xfu) == 0
                    && !ppc_mem_unknown_any(m, ptr_ea, 16u)
                    && blk < m->n_blocks && !m->unknown_tags[blk]
                    && m->tag_known[blk]
                    && m->mem_tags[blk] == 0x8000000000000000ull
                    && ppc_read_u64(m, ptr_ea) == 0x8000000000000000ull) {
                uint64_t var_base = ppc_read_u64(m, ptr_ea + 8u);
                uint32_t var_off = offset_and_type >> 8;
                uint8_t var_type = (uint8_t)(offset_and_type & 0xFFu);
                uint64_t var_addr = var_base + (uint64_t)var_off;
                param->has_live_var = 1;
                param->live_var_addr = var_addr;
                param->live_var_type = var_type;
                param->live_var_declared = declared;
                snprintf(param->live_var_name, sizeof(param->live_var_name),
                         "%s", name);
                if (var_type == 0x03u && declared >= 1u && declared <= 15u
                        && (extra >> 16) == 0u) {
                    size_t plen = (size_t)(declared / 2u) + 1u;
                    int64_t val = 0;
                    if (var_addr < m->mem_size && plen <= m->mem_size - var_addr
                            && !ppc_mem_unknown_any(m, var_addr, plen)
                            && ppc_job_packed_decode(m->mem + var_addr, plen,
                                                     declared, &val) == 0) {
                        int width = (int)(declared & 0x0Fu);
                        if (val < 0) {
                            snprintf(text, sizeof(text), "-%0*lld",
                                     width, (long long)(-val));
                        } else {
                            snprintf(text, sizeof(text), "%0*lld",
                                     width, (long long)val);
                        }
                        resolved_live = 1;
                    }
                } else if (var_type == 0x04u && declared >= 1u
                           && declared < sizeof(text)) {
                    if (var_addr < m->mem_size
                            && (size_t)declared <= m->mem_size - var_addr
                            && !ppc_mem_unknown_any(m, var_addr, declared)) {
                        cl_ascii_from_ebcdic(m->mem + var_addr, declared,
                                             text, sizeof(text));
                        resolved_live = 1;
                    }
                }
            }
        }
        if (!resolved_live) {
            if (allow_uninit_var && param->has_live_var) {
                text[0] = '\0';
            } else {
                var = cl_find_variable(job, name);
                if (var == NULL || !var->set) {
                    if (allow_uninit_var) {
                        snprintf(param->live_var_name,
                                 sizeof(param->live_var_name), "%s", name);
                        text[0] = '\0';
                    } else {
                        snprintf(err, err_size,
                                 "variable &%s has no explicit setup value",
                                 name);
                        return -1;
                    }
                } else {
                    snprintf(text, sizeof(text), "%s", var->value);
                }
            }
        }
        if (cl_add_component(param, value_index, text, err, err_size) != 0) {
            return -1;
        }
        *pos = p;
        return 0;
    }
    snprintf(err, err_size, "unsupported value tag 0x%04x", tag);
    return -1;
}

static int cl_decode_token_at(IbmiClJob *job, ClBlock *block, uint64_t p,
                              const IbmiName *identity, IbmiClRequest *request,
                              char *err, size_t err_size)
{
    uint16_t tag;
    uint32_t length;
    const uint8_t *bytes;
    if (cl_block_u16(block, &p, &tag, err, err_size) != 0 || tag != 0x8200
            || cl_block_u32(block, &p, &length, err, err_size) != 0
            || length >= sizeof(request->name)
            || cl_block_bytes(block, p, length, &bytes, err,
                              err_size) != 0) {
        if (err[0] == '\0') {
            snprintf(err, err_size, "command name is not a 0x8200 token");
        }
        return -1;
    }
    cl_ascii_from_ebcdic(bytes, length, request->name,
                         sizeof(request->name));
    if (strcmp(request->name, identity->name) != 0) {
        snprintf(err, err_size,
                 "block names %s but the descriptor names %s",
                 request->name, identity->name);
        return -1;
    }
    p += length;
    for (;;) {
        uint16_t keyword;
        uint32_t keyword_length;
        uint16_t value_tag;
        uint16_t count;
        uint16_t declared_length;
        uint64_t value_end;
        uint64_t q;
        uint16_t i;
        IbmiClParam *param;
        if (cl_block_u16(block, &p, &keyword, err, err_size) != 0) {
            return -1;
        }
        if (keyword == 0x8b00) {
            return 0;
        }
        if (keyword != 0x8600
                || cl_block_u32(block, &p, &keyword_length,
                                err, err_size) != 0
                || keyword_length >= sizeof(param->keyword)
                || cl_block_bytes(block, p, keyword_length, &bytes,
                                  err, err_size) != 0) {
            if (err[0] == '\0') {
                snprintf(err, err_size, "expected a parameter keyword");
            }
            return -1;
        }
        if (request->n_params >= IBMI_CL_MAX_PARAMS) {
            snprintf(err, err_size, "too many parameters");
            return -1;
        }
        param = &request->params[request->n_params];
        memset(param, 0, sizeof(*param));
        cl_ascii_from_ebcdic(bytes, keyword_length, param->keyword,
                             sizeof(param->keyword));
        p += keyword_length;
        if (cl_block_u16(block, &p, &value_tag, err, err_size) != 0
                || value_tag != 0x8000
                || cl_block_u16(block, &p, &i, err, err_size) != 0
                || cl_block_u16(block, &p, &declared_length,
                                err, err_size) != 0) {
            if (err[0] == '\0') {
                snprintf(err, err_size, "parameter %s has no value block",
                         param->keyword);
            }
            return -1;
        }
        (void)i;
        value_end = p + declared_length;
        if (value_end > block->limit) {
            snprintf(err, err_size, "parameter %s value is truncated",
                     param->keyword);
            return -1;
        }
        q = p;
        if (p + 2 > value_end || cl_block_u16(block, &q, &count,
                                              err, err_size) != 0) {
            if (err[0] == '\0') {
                snprintf(err, err_size, "parameter %s has no count",
                         param->keyword);
            }
            return -1;
        }
        for (i = 0; i < count; i++) {
            int allow_uninit = cl_keyword_is_output_var(request->name,
                                                        param->keyword);
            if (cl_decode_value(job, block, &q, value_end, param, i,
                                allow_uninit, err, err_size) != 0) {
                return -1;
            }
        }
        p = value_end;
        request->n_params++;
    }
}

static int cl_decode_token(IbmiClJob *job, ClBlock *block,
                           const IbmiName *identity, IbmiClRequest *request,
                           char *err, size_t err_size)
{
    uint64_t prefix_pos = 0;
    uint32_t prefix;
    if (block->limit < 6) {
        snprintf(err, err_size, "short command block");
        return -1;
    }
    if (cl_block_u32(block, &prefix_pos, &prefix, err, err_size) != 0) {
        return -1;
    }
    /* The prefix is the block maximum including itself; it must be a real
     * block inside the caller's memory, not a substituted address. */
    if (prefix < 6 || prefix > block->limit) {
        snprintf(err, err_size, "bad command block prefix %u", prefix);
        return -1;
    }
    return cl_decode_token_at(job, block, 4, identity, request, err, err_size);
}

static int cl_decode_name(IbmiClJob *job, ClBlock *block,
                          const IbmiName *identity, IbmiClRequest *request,
                          char *err, size_t err_size)
{
    const uint8_t *bytes;
    char name[IBMI_CL_MAX_NAME];
    char library[IBMI_CL_MAX_NAME];
    IbmiClParam *param;
    uint32_t length;
    if (block->limit < 23) {
        snprintf(err, err_size, "short program-name block");
        return -1;
    }
    if (cl_block_bytes(block, 0, 3, &bytes, err, err_size) != 0) {
        return -1;
    }
    length = ((uint32_t)bytes[0] << 16) | ((uint32_t)bytes[1] << 8) | bytes[2];
    if (length < 3 || length > 256 || (uint64_t)length + 3 > block->limit) {
        snprintf(err, err_size, "bad program-name length %u", length);
        return -1;
    }
    if (cl_block_bytes(block, 3, 10, &bytes, err, err_size) != 0) {
        return -1;
    }
    cl_ascii_from_ebcdic(bytes, 10, name, sizeof(name));
    if (identity != NULL && strcmp(name, identity->name) != 0) {
        snprintf(err, err_size,
                 "name block says %s but the descriptor names %s",
                 name, identity->name);
        return -1;
    }
    if (cl_block_bytes(block, 13, 10, &bytes, err, err_size) != 0) {
        return -1;
    }
    cl_ascii_from_ebcdic(bytes, 10, library, sizeof(library));
    snprintf(request->name, sizeof(request->name), "CALL");
    request->n_params = 1;
    param = &request->params[0];
    memset(param, 0, sizeof(*param));
    snprintf(param->keyword, sizeof(param->keyword), "PGM");
    if (cl_add_component(param, 0, name, err, err_size) != 0
            || cl_add_component(param, 0, library, err, err_size) != 0) {
        return -1;
    }
    (void)job;
    return 0;
}

/* ORD500C listing records (object 0x14100..): spaces, sequence digits,
 * optional '-', spaces, source, spaces, NUL.  Four consecutive records
 * (300-, 400-, 500-, 600) prove the prefix; a CHGVAR line whose last
 * non-space is '+' continues at the next record's source.  Joining is
 * ibmi_cl_join_listing() only; the run path reads one NUL-terminated
 * line at the caller's pointer. */
static int listing_byte(const uint8_t *bytes, size_t n, size_t pos,
                        uint8_t *out)
{
    if (pos >= n) {
        return -1;
    }
    *out = bytes[pos];
    return 0;
}

static int listing_skip_prefix(const uint8_t *bytes, size_t n, size_t *pos)
{
    uint8_t byte;
    if (listing_byte(bytes, n, *pos, &byte) != 0) {
        return -1;
    }
    while (byte == 0x40) {
        (*pos)++;
        if (listing_byte(bytes, n, *pos, &byte) != 0) {
            return -1;
        }
    }
    if (byte == 0x00) {
        return -1;
    }
    if (byte >= 0xF0 && byte <= 0xF9) {
        while (byte >= 0xF0 && byte <= 0xF9) {
            (*pos)++;
            if (listing_byte(bytes, n, *pos, &byte) != 0) {
                return -1;
            }
        }
        if (byte == 0x60 || byte == 0x40) {
            (*pos)++;
            if (listing_byte(bytes, n, *pos, &byte) != 0) {
                return -1;
            }
        }
        while (byte == 0x40) {
            (*pos)++;
            if (listing_byte(bytes, n, *pos, &byte) != 0) {
                return -1;
            }
        }
    }
    if (byte == 0x00) {
        return -1;
    }
    return 0;
}

static int listing_read_line(const uint8_t *bytes, size_t n, size_t *pos,
                             uint8_t *raw, size_t cap, size_t *out_n)
{
    *out_n = 0;
    for (;;) {
        uint8_t byte;
        if (*out_n >= cap) {
            return -1;
        }
        if (listing_byte(bytes, n, *pos, &byte) != 0) {
            return 0;
        }
        (*pos)++;
        if (byte == 0x00) {
            return 0;
        }
        raw[(*out_n)++] = byte;
    }
}

int ibmi_cl_join_listing(const uint8_t *bytes, size_t n,
                         char *out, size_t cap,
                         char *err, size_t err_size)
{
    uint8_t raw[IBMI_CL_MAX_TEXT * 2];
    size_t pos = 0;
    int lines = 0;
    if (bytes == NULL || out == NULL || cap == 0) {
        snprintf(err, err_size, "listing join has no output buffer");
        return -1;
    }
    out[0] = '\0';
    for (;;) {
        size_t raw_n = 0;
        char line[IBMI_CL_MAX_TEXT * 2];
        size_t used;
        size_t line_n;
        if (listing_read_line(bytes, n, &pos, raw, sizeof(raw), &raw_n)
                != 0) {
            snprintf(err, err_size, "CHGVAR source text is too long");
            return -1;
        }
        if (raw_n == 0) {
            if (lines == 0) {
                snprintf(err, err_size, "CHGVAR source text is empty");
                return -1;
            }
            break;
        }
        cl_ascii_from_ebcdic(raw, raw_n, line, sizeof(line));
        if (lines == 0) {
            cl_trim_left(line);
            if (strlen(line) + 1 > cap) {
                snprintf(err, err_size, "CHGVAR source text is too long");
                return -1;
            }
            snprintf(out, cap, "%s", line);
        } else {
            used = strlen(out);
            line_n = strlen(line);
            if (used + 1 + line_n + 1 > cap) {
                snprintf(err, err_size, "CHGVAR source text is too long");
                return -1;
            }
            out[used] = ' ';
            memcpy(out + used + 1, line, line_n + 1);
        }
        lines++;
        used = strlen(out);
        if (used == 0 || out[used - 1] != '+') {
            break;
        }
        out[used - 1] = '\0';
        cl_trim_right(out);
        if (lines >= 8 || listing_skip_prefix(bytes, n, &pos) != 0) {
            break;
        }
    }
    return 0;
}

static int cl_read_source_line(ClBlock *block, uint64_t *pos, uint8_t *raw,
                               size_t cap, size_t *n, char *err,
                               size_t err_size)
{
    *n = 0;
    for (;;) {
        const uint8_t *byte;
        if (*n >= cap) {
            snprintf(err, err_size, "CHGVAR source text is too long");
            return -1;
        }
        if (cl_block_bytes(block, *pos, 1, &byte, err, err_size) != 0) {
            return -1;
        }
        (*pos)++;
        if (byte[0] == 0x00) {
            return 0;
        }
        raw[(*n)++] = byte[0];
    }
}

static int cl_decode_text(IbmiClJob *job, ClBlock *block,
                          const IbmiName *identity, IbmiClRequest *request,
                          char *err, size_t err_size)
{
    uint8_t raw[IBMI_CL_MAX_TEXT * 2];
    uint64_t pos = 0;
    size_t n = 0;
    char line[IBMI_CL_MAX_TEXT * 2];
    size_t name_length;
    request->source[0] = '\0';
    if (cl_read_source_line(block, &pos, raw, sizeof(raw), &n, err,
                            err_size) != 0) {
        return -1;
    }
    if (n == 0) {
        snprintf(err, err_size, "CHGVAR source text is empty");
        return -1;
    }
    cl_ascii_from_ebcdic(raw, n, line, sizeof(line));
    cl_trim_left(line);
    name_length = strlen(identity->name);
    if (strncmp(line, identity->name, name_length) != 0
            || (line[name_length] != '\0' && line[name_length] != ' ')) {
        snprintf(err, err_size, "text block does not start with %s",
                 identity->name);
        return -1;
    }
    snprintf(request->source, sizeof(request->source), "%s", line);
    snprintf(request->name, sizeof(request->name), "%s", identity->name);
    (void)job;
    return 0;
}

static int cl_decode_request(IbmiClJob *job, const IbmiName *identity,
                             uint64_t address, IbmiClRequest *request,
                             char *err, size_t err_size)
{
    ClBlock block;
    memset(request, 0, sizeof(*request));
    if (address >= job->machine->mem_size) {
        snprintf(err, err_size, "command block 0x%llx is outside memory",
                 (unsigned long long)address);
        return -1;
    }
    block.job = job;
    block.address = address;
    block.limit = job->machine->mem_size - address;
    switch (identity->type) {
    case IBMI_NAME_COMMAND:
        return cl_decode_token(job, &block, identity, request,
                               err, err_size);
    case IBMI_NAME_PROGRAM:
        return cl_decode_name(job, &block, identity, request,
                              err, err_size);
    case IBMI_NAME_TEXT:
        return cl_decode_text(job, &block, identity, request,
                              err, err_size);
    case IBMI_NAME_API:
        snprintf(err, err_size,
                 "object %s is a system API, not a CL command",
                 identity->name);
        return -1;
    }
    snprintf(err, err_size, "unknown object type");
    return -1;
}

static const char *cl_param(const IbmiClRequest *request, const char *keyword,
                            int component)
{
    int i;
    for (i = 0; i < request->n_params; i++) {
        const IbmiClParam *param = &request->params[i];
        int v;
        if (strcmp(param->keyword, keyword) != 0) {
            continue;
        }
        for (v = 0; v < param->n_values; v++) {
            if (component < param->n_components[v]) {
                return param->value[v][component];
            }
        }
    }
    return NULL;
}

static int cl_command_stop(char *stop, size_t stop_size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(stop, stop_size, fmt, ap);
    va_end(ap);
    return 1;
}

static int cl_call_target(IbmiClJob *job, const char *target,
                          const char *library, const uint8_t *arg_bytes,
                          size_t arg_len, char *stop, size_t stop_size)
{
    CL_REPORT(job, "command CALL %s/%s", target,
              library != NULL && library[0] != '\0' ? library : "*LIBL");
    if (job->call_program != NULL) {
        return job->call_program(job->call_program_ctx, target, library,
                                 arg_bytes, arg_len, stop, stop_size);
    }
    if (strcmp(target, "ORD100") == 0) {
        return cl_command_stop(stop, stop_size,
                               "call-target ORD100 not runnable: "
                               "display I/O on hold");
    }
    return cl_command_stop(stop, stop_size,
                           "call-target %s not runnable: no C entry service",
                           target);
}

static int cl_run_dltf(IbmiClJob *job, const IbmiClRequest *request,
                       char *stop, size_t stop_size)
{
    const char *file = cl_param(request, "FILE", 0);
    const char *library = cl_param(request, "FILE", 1);
    char path[IBMI_CL_MAX_PATH];
    char detail[IBMI_CL_MAX_PATH + 64];
    IbmiStoreStatus status;
    if (file == NULL || file[0] == '\0') {
        return cl_command_stop(stop, stop_size,
                               "DLTF: FILE parameter is missing");
    }
    if (library == NULL || library[0] == '\0') {
        library = "*LIBL";
    }
    CL_REPORT(job, "command DLTF %s/%s", file, library);
    if (cl_resolve_file(job, file, library, path, sizeof(path)) != 0) {
        snprintf(job->escape_id, sizeof(job->escape_id), "CPF2105");
        return cl_command_stop(stop, stop_size,
                               "cl escape CPF2105: exception transfer "
                               "not modelled");
    }
    status = ibmi_store_delete_bundle(path, detail, sizeof(detail));
    if (status == IBMI_STORE_NOT_FOUND) {
        snprintf(job->escape_id, sizeof(job->escape_id), "CPF2105");
        return cl_command_stop(stop, stop_size,
                               "cl escape CPF2105: exception transfer "
                               "not modelled");
    }
    if (status != IBMI_STORE_OK) {
        return cl_command_stop(stop, stop_size,
                               "DLTF %s/%s failed: %s", file, library,
                               detail);
    }
    CL_REPORT(job, "command DLTF %s/%s deleted", file, library);
    return 0;
}

static int cl_run_crtdupobj(IbmiClJob *job, const IbmiClRequest *request,
                            char *stop, size_t stop_size)
{
    const char *object = cl_param(request, "OBJ", 0);
    const char *from_library = cl_param(request, "FROMLIB", 0);
    const char *object_type = cl_param(request, "OBJTYPE", 0);
    const char *to_library = cl_param(request, "TOLIB", 0);
    const char *new_object = cl_param(request, "NEWOBJ", 0);
    const char *cst = cl_param(request, "CST", 0);
    const char *trg = cl_param(request, "TRG", 0);
    char source[IBMI_CL_MAX_PATH];
    char target[IBMI_CL_MAX_PATH];
    char target_dir[IBMI_CL_MAX_PATH];
    char detail[IBMI_CL_MAX_PATH + 64];
    if (object == NULL || new_object == NULL || to_library == NULL) {
        return cl_command_stop(stop, stop_size,
                               "CRTDUPOBJ: OBJ, NEWOBJ or TOLIB is missing");
    }
    if (object_type == NULL || strcmp(object_type, "*FILE") != 0) {
        return cl_command_stop(stop, stop_size,
                               "CRTDUPOBJ object type %s not modelled "
                               "(*FILE only)",
                               object_type == NULL ? "(missing)"
                                                   : object_type);
    }
    if ((cst != NULL && strcmp(cst, "*NO") != 0)
            || (trg != NULL && strcmp(trg, "*NO") != 0)) {
        return cl_command_stop(stop, stop_size,
                               "CRTDUPOBJ CST/TRG other than *NO is not "
                               "modelled");
    }
    if (from_library == NULL || from_library[0] == '\0') {
        from_library = "*LIBL";
    }
    if (cl_resolve_file(job, object, from_library, source,
                        sizeof(source)) != 0) {
        return cl_command_stop(stop, stop_size,
                               "CRTDUPOBJ source %s/%s is missing; "
                               "exception transfer not modelled",
                               object, from_library);
    }
    if (cl_library_path(job, to_library, target_dir,
                        sizeof(target_dir)) != 0) {
        return cl_command_stop(stop, stop_size,
                               "CRTDUPOBJ target library %s is not supplied",
                               to_library);
    }
    if (cl_join(target, sizeof(target), target_dir, new_object) != 0) {
        return cl_command_stop(stop, stop_size,
                               "CRTDUPOBJ target path is too long");
    }
    if (ibmi_store_duplicate(source, target, detail, sizeof(detail)) != 0) {
        if (strstr(detail, "already exists") != NULL) {
            snprintf(job->escape_id, sizeof(job->escape_id), "CPF2130");
            return cl_command_stop(stop, stop_size,
                                   "cl escape CPF2130: exception transfer "
                                   "not modelled (message id unverified)");
        }
        return cl_command_stop(stop, stop_size,
                               "CRTDUPOBJ copy failed: %s", detail);
    }
    CL_REPORT(job, "command CRTDUPOBJ %s/%s -> %s/%s duplicated",
              object, from_library, to_library, new_object);
    return 0;
}

static int cl_run_ovrdbf(IbmiClJob *job, const IbmiClRequest *request,
                         char *stop, size_t stop_size)
{
    const char *file = cl_param(request, "FILE", 0);
    const char *to_file = cl_param(request, "TOFILE", 0);
    const char *to_library = cl_param(request, "TOFILE", 1);
    IbmiClOverride *override;
    if (file == NULL || to_file == NULL) {
        return cl_command_stop(stop, stop_size,
                               "OVRDBF: FILE or TOFILE is missing");
    }
    if (job->n_overrides >= IBMI_CL_MAX_OVERRIDES) {
        return cl_command_stop(stop, stop_size,
                               "OVRDBF: override table is full");
    }
    override = &job->overrides[job->n_overrides++];
    snprintf(override->file, sizeof(override->file), "%s", file);
    snprintf(override->to_file, sizeof(override->to_file), "%s", to_file);
    snprintf(override->to_library, sizeof(override->to_library), "%s",
             to_library == NULL ? "*LIBL" : to_library);
    CL_REPORT(job, "override %s -> %s/%s", override->file,
              override->to_library, override->to_file);
    return 0;
}

static int cl_run_call(IbmiClJob *job, const IbmiClRequest *request,
                       char *stop, size_t stop_size)
{
    const char *target = cl_param(request, "PGM", 0);
    const char *library = cl_param(request, "PGM", 1);
    if (target == NULL) {
        return cl_command_stop(stop, stop_size,
                               "CALL: program name is missing");
    }
    return cl_call_target(job, target, library, NULL, 0, stop, stop_size);
}

static int cl_pack_decimal_5(const char *digits, uint8_t out[3])
{
    char norm[5] = {'0', '0', '0', '0', '0'};
    size_t len;
    size_t i;
    if (digits == NULL || digits[0] == '\0') {
        return -1;
    }
    len = strlen(digits);
    if (len > 5) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        if (!isdigit((unsigned char)digits[i])) {
            return -1;
        }
        norm[5 - len + i] = digits[i];
    }
    out[0] = (uint8_t)(((norm[0] - '0') << 4) | (norm[1] - '0'));
    out[1] = (uint8_t)(((norm[2] - '0') << 4) | (norm[3] - '0'));
    out[2] = (uint8_t)(((norm[4] - '0') << 4) | 0x0Fu);
    return 0;
}

static int cl_run_crtord(IbmiClJob *job, const IbmiClRequest *request,
                         char *stop, size_t stop_size)
{
    const char *cuid = cl_param(request, "CUID", 0);
    uint8_t packed[3];
    if (cuid == NULL) {
        return cl_command_stop(stop, stop_size,
                               "user command CRTORD: CUID is not supplied");
    }
    if (cl_pack_decimal_5(cuid, packed) != 0) {
        return cl_command_stop(stop, stop_size,
                               "user command CRTORD: CUID '%s' is not 5-digit "
                               "decimal", cuid);
    }
    /* QCMDSRC/CRTORD.CMD.cmd: PARM KWD(CUID) TYPE(*DEC) LEN(5);
     * clsrc.yaml builds it with PGM: ORD100, so the command is a thin
     * wrapper over CALL ORD100 PARM(&CUID). */
    CL_REPORT(job, "user command CRTORD PGM(ORD100) CUID(%s)", cuid);
    return cl_call_target(job, "ORD100", "*LIBL", packed, sizeof(packed),
                          stop, stop_size);
}

static int cl_run_cvtspdf(IbmiClJob *job, const IbmiClRequest *request,
                          char *stop, size_t stop_size)
{
    const char *to_stream = cl_param(request, "TOSTMF", 0);
    const char *from_file = cl_param(request, "FROMFILE", 0);
    CL_REPORT(job, "command CVTSPLPDF FROMFILE(%s) TOSTMF(%s)",
              from_file == NULL ? "?" : from_file,
              to_stream == NULL ? "?" : to_stream);
    return cl_command_stop(stop, stop_size,
                           "third-party command not modelled: CVTSPLPDF");
}

static int cl_append(char *out, size_t cap, size_t *used,
                     const char *text, char *err, size_t err_size)
{
    size_t n = strlen(text);
    if (*used + n + 1 > cap) {
        snprintf(err, err_size, "CHGVAR result is too long");
        return -1;
    }
    memcpy(out + *used, text, n);
    *used += n;
    out[*used] = '\0';
    return 0;
}

static int cl_chgvar_eval(IbmiClJob *job, const char *source,
                          char *out, size_t cap, char *err, size_t err_size)
{
    const char *var_open = strstr(source, "VAR(");
    const char *var_close;
    const char *value_open;
    const char *value_close;
    char var_name[IBMI_CL_MAX_NAME];
    const char *p;
    size_t used = 0;
    int trim_before_next = 0;
    out[0] = '\0';
    if (var_open == NULL) {
        snprintf(err, err_size, "CHGVAR has no VAR(...)");
        return -1;
    }
    var_open += 4;
    var_close = strchr(var_open, ')');
    if (var_close == NULL) {
        snprintf(err, err_size, "CHGVAR VAR(...) is not closed");
        return -1;
    }
    {
        size_t n = (size_t)(var_close - var_open);
        if (n > 0 && var_open[0] == '&') {
            var_open++;
            n--;
        }
        if (n == 0 || n >= sizeof(var_name)) {
            snprintf(err, err_size, "CHGVAR variable name is invalid");
            return -1;
        }
        memcpy(var_name, var_open, n);
        var_name[n] = '\0';
    }
    value_open = strstr(var_close, "VALUE(");
    if (value_open == NULL) {
        snprintf(err, err_size, "CHGVAR has no VALUE(...)");
        return -1;
    }
    value_open += 6;
    value_close = strrchr(value_open, ')');
    if (value_close == NULL || value_close < value_open) {
        snprintf(err, err_size, "CHGVAR VALUE(...) is not closed");
        return -1;
    }
    p = value_open;
    while (p < value_close) {
        while (p < value_close && (*p == ' ' || *p == '\t')) {
            p++;
        }
        if (p >= value_close) {
            break;
        }
        if (*p == '*') {
            if (strncmp(p, "*TCAT", 5) == 0) {
                trim_before_next = 1;
                p += 5;
            } else if (strncmp(p, "*CAT", 4) == 0) {
                trim_before_next = 0;
                p += 4;
            } else {
                snprintf(err, err_size,
                         "CHGVAR operator is not modelled");
                return -1;
            }
            continue;
        }
        if (trim_before_next) {
            while (used > 0 && out[used - 1] == ' ') {
                out[--used] = '\0';
            }
            trim_before_next = 0;
        }
        if (*p == '\'') {
            const char *end = strchr(p + 1, '\'');
            char literal[IBMI_CL_MAX_VALUE];
            size_t n;
            if (end == NULL || end > value_close) {
                snprintf(err, err_size, "CHGVAR literal is not closed");
                return -1;
            }
            n = (size_t)(end - (p + 1));
            if (n >= sizeof(literal)) {
                snprintf(err, err_size, "CHGVAR literal is too long");
                return -1;
            }
            memcpy(literal, p + 1, n);
            literal[n] = '\0';
            if (cl_append(out, cap, &used, literal, err, err_size) != 0) {
                return -1;
            }
            p = end + 1;
            continue;
        }
        if (*p == '&') {
            char name[IBMI_CL_MAX_NAME];
            const char *start = ++p;
            IbmiClVariable *var;
            while (p < value_close && *p != ' ' && *p != '\t'
                    && *p != '*' && *p != ')') {
                p++;
            }
            {
                size_t n = (size_t)(p - start);
                if (n == 0 || n >= sizeof(name)) {
                    snprintf(err, err_size,
                             "CHGVAR variable name is invalid");
                    return -1;
                }
                memcpy(name, start, n);
                name[n] = '\0';
            }
            var = cl_find_variable(job, name);
            if (var == NULL || !var->set) {
                snprintf(err, err_size,
                         "CHGVAR variable &%s has no explicit setup value",
                         name);
                return -1;
            }
            if (cl_append(out, cap, &used, var->value, err, err_size) != 0) {
                return -1;
            }
            continue;
        }
        snprintf(err, err_size, "CHGVAR value expression is not modelled");
        return -1;
    }
    return cl_set_variable(job, var_name, out, err, err_size);
}

static int cl_run_chgvar(IbmiClJob *job, const IbmiClRequest *request,
                         char *stop, size_t stop_size)
{
    char value[IBMI_CL_MAX_VALUE];
    char detail[IBMI_CL_MAX_TEXT];
    const char *var_open;
    const char *var_close;
    char name[IBMI_CL_MAX_NAME];
    if (request->source[0] == '\0') {
        return cl_command_stop(stop, stop_size,
                               "CHGVAR: source text is missing");
    }
    var_open = strstr(request->source, "VAR(");
    if (var_open == NULL) {
        return cl_command_stop(stop, stop_size,
                               "CHGVAR: VAR(...) is missing");
    }
    var_open += 4;
    var_close = strchr(var_open, ')');
    if (var_close == NULL) {
        return cl_command_stop(stop, stop_size,
                               "CHGVAR: VAR(...) is not closed");
    }
    {
        size_t n = (size_t)(var_close - var_open);
        if (n > 0 && var_open[0] == '&') {
            var_open++;
            n--;
        }
        if (n == 0 || n >= sizeof(name)) {
            return cl_command_stop(stop, stop_size,
                                   "CHGVAR: variable name is invalid");
        }
        memcpy(name, var_open, n);
        name[n] = '\0';
    }
    if (cl_chgvar_eval(job, request->source, value, sizeof(value),
                       detail, sizeof(detail)) != 0) {
        return cl_command_stop(stop, stop_size, "CHGVAR: %s", detail);
    }
    if (cl_store_variable(job, name, value, detail, sizeof(detail)) != 0) {
        return cl_command_stop(stop, stop_size, "CHGVAR: %s", detail);
    }
    CL_REPORT(job, "variable %s %s", name, value);
    CL_REPORT(job, "command CHGVAR VAR(%s) VALUE(%s) ok", name, value);
    return 0;
}

static int cl_write_output_char_var(IbmiClJob *job, const IbmiClParam *param,
                                    const char *cmd, const char *ascii,
                                    char *stop, size_t stop_size)
{
    uint8_t buf[IBMI_CL_MAX_VALUE];
    size_t len = strlen(ascii);
    size_t i;
    if (param->has_live_var && job->machine != NULL) {
        PpcMachine *m = job->machine;
        if (param->live_var_type != 0x04u
                || param->live_var_declared == 0u
                || param->live_var_declared > sizeof(buf)
                || len > param->live_var_declared
                || param->live_var_addr >= m->mem_size
                || (size_t)param->live_var_declared
                    > m->mem_size - param->live_var_addr) {
            return cl_command_stop(stop, stop_size,
                                   "%s: invalid *CHAR output variable &%s "
                                   "(type=0x%02x len=%u)",
                                   cmd, param->live_var_name,
                                   param->live_var_type,
                                   param->live_var_declared);
        }
        memset(buf, 0x40, param->live_var_declared);
        for (i = 0; i < len; i++) {
            int code;
            uint32_t wanted = (uint32_t)(unsigned char)ascii[i];
            int found = 0;
            for (code = 0; code < 256; code++) {
                if (ibmi_cp037[code] == wanted) {
                    buf[i] = (uint8_t)code;
                    found = 1;
                    break;
                }
            }
            if (!found) {
                return cl_command_stop(stop, stop_size,
                                       "%s: non-CP037 character in output",
                                       cmd);
            }
        }
        ppc_write_bytes(m, param->live_var_addr, buf, param->live_var_declared);
        return 0;
    }
    if (param->live_var_name[0] != '\0') {
        char detail[IBMI_CL_MAX_TEXT] = "";
        if (cl_store_variable(job, param->live_var_name, ascii,
                              detail, sizeof(detail)) == 0) {
            return 0;
        }
        return cl_command_stop(stop, stop_size, "%s: %s", cmd, detail);
    }
    return cl_command_stop(stop, stop_size,
                           "%s: parameter %s requires a CL variable",
                           cmd, param->keyword);
}

/* RTVJOBA: retrieve job attributes into CL variables.  DATFMT returns "*YMD"
 * (matching PUB400 row 6 DATEADJC oracle); USER / CURUSER return the job user. */
static int cl_run_rtvjoba(IbmiClJob *job, const IbmiClRequest *request,
                          char *stop, size_t stop_size)
{
    int i;
    if (request->n_params == 0) {
        return cl_command_stop(stop, stop_size,
                               "RTVJOBA: at least one attribute is required");
    }
    for (i = 0; i < request->n_params; i++) {
        const IbmiClParam *p = &request->params[i];
        if (strcmp(p->keyword, "DATFMT") == 0) {
            if (cl_write_output_char_var(job, p, "RTVJOBA", "*YMD",
                                         stop, stop_size) != 0) {
                return 1;
            }
        } else if (strcmp(p->keyword, "USER") == 0
                || strcmp(p->keyword, "CURUSER") == 0) {
            if (job->machine == NULL || job->machine->job_user[0] == '\0') {
                return cl_command_stop(stop, stop_size,
                                       "RTVJOBA: job user is not set");
            }
            if (cl_write_output_char_var(job, p, "RTVJOBA",
                                         job->machine->job_user,
                                         stop, stop_size) != 0) {
                return 1;
            }
        } else {
            return cl_command_stop(stop, stop_size,
                                   "RTVJOBA: attribute %s not modelled",
                                   p->keyword);
        }
    }
    CL_REPORT(job, "command RTVJOBA ok");
    return 0;
}

/* RTVSYSVAL: retrieve system value into RTNVAR.  QDATFMT returns "YMD"
 * (matching PUB400 row 6 DATEADJC oracle). */
static int cl_run_rtvsysval(IbmiClJob *job, const IbmiClRequest *request,
                            char *stop, size_t stop_size)
{
    const IbmiClParam *sysval = NULL;
    const IbmiClParam *rtnvar = NULL;
    const char *sv_name;
    const char *sv_value = NULL;
    int i;
    for (i = 0; i < request->n_params; i++) {
        if (strcmp(request->params[i].keyword, "SYSVAL") == 0) {
            sysval = &request->params[i];
        } else if (strcmp(request->params[i].keyword, "RTNVAR") == 0) {
            rtnvar = &request->params[i];
        }
    }
    if (sysval == NULL || rtnvar == NULL || sysval->n_values < 1
            || sysval->n_components[0] < 1) {
        return cl_command_stop(stop, stop_size,
                               "RTVSYSVAL: SYSVAL and RTNVAR are required");
    }
    sv_name = sysval->value[0][0];
    if (strcmp(sv_name, "QDATFMT") == 0) {
        sv_value = "YMD";
    } else {
        return cl_command_stop(stop, stop_size,
                               "RTVSYSVAL: system value %s not modelled",
                               sv_name);
    }
    if (cl_write_output_char_var(job, rtnvar, "RTVSYSVAL", sv_value,
                                 stop, stop_size) != 0) {
        return 1;
    }
    CL_REPORT(job, "command RTVSYSVAL SYSVAL(%s) = %s ok", sv_name, sv_value);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Supported-parameter rows and command table                          */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *keyword;
    int required;
    int components; /* maximum component count for one value */
    int values;     /* maximum number of values; 1 unless a list is supported */
    int output_var; /* 1 when keyword receives output into a 0x9200 variable */
} ClParamSpec;

typedef int (*ClHandler)(IbmiClJob *job, const IbmiClRequest *request,
                         char *stop, size_t stop_size);

typedef struct {
    const char *name;
    IbmiNameType type;
    ClHandler run;
    const char *model;
    const ClParamSpec *params;
    size_t n_params;
} ClCommand;

#define CL_SPECS(a) a, sizeof(a) / sizeof((a)[0])

static const ClParamSpec dltf_params[] = {
    {"FILE", 1, 2, 1, 0}
};
static const ClParamSpec crtdupobj_params[] = {
    {"OBJ", 1, 2, 1, 0}, {"FROMLIB", 0, 1, 1, 0}, {"OBJTYPE", 1, 1, 1, 0},
    {"TOLIB", 1, 1, 1, 0}, {"NEWOBJ", 1, 1, 1, 0}, {"CST", 0, 1, 1, 0},
    {"TRG", 0, 1, 1, 0}
};
static const ClParamSpec ovrdbf_params[] = {
    {"FILE", 1, 2, 1, 0}, {"TOFILE", 1, 2, 1, 0}
};
static const ClParamSpec call_params[] = {
    {"PGM", 1, 2, 1, 0}
};
static const ClParamSpec crtord_params[] = {
    {"CUID", 1, 1, 1, 0}
};
static const ClParamSpec cvtspdf_params[] = {
    {"FROMFILE", 1, 2, 1, 0}, {"SPLNBR", 0, 1, 1, 0}, {"STMFOPT", 0, 1, 1, 0},
    {"PAGESIZE", 0, 4, 2, 0}, {"FONT", 0, 1, 2, 0}, {"BOOKMARK", 0, 1, 1, 0},
    {"TOSTMF", 1, 2, 1, 0}, {"TODIR", 0, 2, 1, 0}
};
static const ClParamSpec rtvjoba_params[] = {
    {"DATFMT", 0, 1, 1, 1}, {"USER", 0, 1, 1, 1}, {"CURUSER", 0, 1, 1, 1}
};
static const ClParamSpec rtvsysval_params[] = {
    {"SYSVAL", 1, 1, 1, 0}, {"RTNVAR", 1, 1, 1, 1}
};

/* One row per command the emulator executes.  The row is data: the
 * dispatch below never grows a command-specific branch.  The type comes
 * from the caller's object descriptor, not from a call-site table. */
static const ClCommand cl_commands[] = {
    {"CHGVAR", IBMI_NAME_TEXT, cl_run_chgvar,
     "built-in: change variable", NULL, 0},
    {"DLTF", IBMI_NAME_COMMAND, cl_run_dltf,
     "store: delete physical file", CL_SPECS(dltf_params)},
    {"CRTDUPOBJ", IBMI_NAME_COMMAND, cl_run_crtdupobj,
     "store: duplicate *FILE", CL_SPECS(crtdupobj_params)},
    {"OVRDBF", IBMI_NAME_COMMAND, cl_run_ovrdbf,
     "job state: record override", CL_SPECS(ovrdbf_params)},
    {"CALL", IBMI_NAME_PROGRAM, cl_run_call,
     "resolve program target", CL_SPECS(call_params)},
    {"CRTORD", IBMI_NAME_COMMAND, cl_run_crtord,
     "user command: PGM ORD100", CL_SPECS(crtord_params)},
    {"CVTSPLPDF", IBMI_NAME_COMMAND, cl_run_cvtspdf,
     "third-party: named stop", CL_SPECS(cvtspdf_params)},
    {"RTVJOBA", IBMI_NAME_COMMAND, cl_run_rtvjoba,
     "job state: retrieve job attributes", CL_SPECS(rtvjoba_params)},
    {"RTVSYSVAL", IBMI_NAME_COMMAND, cl_run_rtvsysval,
     "system: retrieve system value", CL_SPECS(rtvsysval_params)}
};

static const char *cl_type_name(IbmiNameType type)
{
    switch (type) {
    case IBMI_NAME_COMMAND: return "*CMD";
    case IBMI_NAME_PROGRAM: return "*PGM";
    case IBMI_NAME_TEXT: return "*TEXT";
    case IBMI_NAME_API: return "*API";
    }
    return "unknown";
}

static const ClCommand *cl_find_command_by_name(const char *name,
                                                IbmiNameType type)
{
    size_t i;
    for (i = 0; i < sizeof(cl_commands) / sizeof(cl_commands[0]); i++) {
        const ClCommand *row = &cl_commands[i];
        if (row->type == type && strcmp(row->name, name) == 0) {
            return row;
        }
    }
    return NULL;
}

static const ClCommand *cl_find_command(const IbmiName *identity)
{
    if (identity->type == IBMI_NAME_PROGRAM) {
        size_t i;
        for (i = 0; i < sizeof(cl_commands) / sizeof(cl_commands[0]); i++) {
            if (cl_commands[i].type == IBMI_NAME_PROGRAM) {
                return &cl_commands[i];
            }
        }
        return NULL;
    }
    return cl_find_command_by_name(identity->name, identity->type);
}

static const ClParamSpec *cl_find_spec(const ClCommand *command,
                                       const char *keyword)
{
    size_t i;
    for (i = 0; i < command->n_params; i++) {
        if (strcmp(command->params[i].keyword, keyword) == 0) {
            return &command->params[i];
        }
    }
    return NULL;
}

static int cl_keyword_is_output_var(const char *cmd, const char *kw)
{
    const ClCommand *command = cl_find_command_by_name(cmd, IBMI_NAME_COMMAND);
    const ClParamSpec *spec;
    if (command == NULL) {
        return 0;
    }
    spec = cl_find_spec(command, kw);
    return spec != NULL && spec->output_var;
}

/* Unsupported parameters fail closed before the handler runs.  The rows
 * above are the complete supported set; a block that carries anything else
 * (a required parameter it omits, a repeated keyword, or more values than
 * the row allows) is a named stop, not a partial run.  Handlers read the
 * first value of the first matching keyword. */
static int cl_validate_params(const ClCommand *command,
                              const IbmiClRequest *request,
                              char *err, size_t err_size)
{
    int i;
    size_t s;
    for (i = 0; i < request->n_params; i++) {
        const IbmiClParam *param = &request->params[i];
        const ClParamSpec *spec = cl_find_spec(command, param->keyword);
        int v;
        int prev;
        if (spec == NULL) {
            snprintf(err, err_size, "%s: parameter %s is not supported",
                     command->name, param->keyword);
            return -1;
        }
        for (prev = 0; prev < i; prev++) {
            if (strcmp(request->params[prev].keyword, param->keyword) == 0) {
                snprintf(err, err_size, "%s: parameter %s is repeated",
                         command->name, param->keyword);
                return -1;
            }
        }
        if (param->n_values == 0 || param->n_components[0] == 0) {
            snprintf(err, err_size, "%s: parameter %s has no value",
                     command->name, param->keyword);
            return -1;
        }
        if (param->n_values > spec->values) {
            snprintf(err, err_size,
                     "%s: parameter %s has %d values (max %d)",
                     command->name, param->keyword,
                     param->n_values, spec->values);
            return -1;
        }
        for (v = 0; v < param->n_values; v++) {
            if (param->n_components[v] > spec->components) {
                snprintf(err, err_size,
                         "%s: parameter %s has %d components (max %d)",
                         command->name, param->keyword,
                         param->n_components[v], spec->components);
                return -1;
            }
        }
    }
    for (s = 0; s < command->n_params; s++) {
        if (command->params[s].required
                && cl_param(request, command->params[s].keyword, 0) == NULL) {
            snprintf(err, err_size, "%s: parameter %s is missing",
                     command->name, command->params[s].keyword);
            return -1;
        }
    }
    return 0;
}

/* r4 points at the caller's 16-byte system pointer: the first quad is the
 * pointer tag/type, the second is the object address.  The object address
 * is the identity key; every byte read here is checked against memory
 * ownership and the unknown set.  An unresolved transport stops instead of
 * substituting a site address. */
static int cl_system_pointer_type(uint64_t type_word)
{
    uint8_t type_byte = (uint8_t)(type_word >> 56);
    /* 0x00 is the MI system-pointer type byte; 0xA2 is the RPG runtime
     * system-pointer type byte measured in the pointer dumps.  A space
     * pointer (0x80) or any other lq type byte is not a command object. */
    return type_byte == 0x00 || type_byte == 0xA2;
}

static int cl_caller_pointer(IbmiClJob *job, uint64_t site, uint64_t *out,
                             char *err, size_t err_size)
{
    PpcMachine *machine = job->machine;
    uint64_t r4 = machine->gpr[4];
    uint64_t type_word;
    size_t block;
    if (r4 == 0 || (r4 & 7u) != 0 || r4 >= machine->mem_size
            || machine->mem_size - r4 < 16) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller r4 is not a readable "
                 "argument block", (unsigned long long)site);
        return -1;
    }
    if (machine->partial[4] != 0) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller r4 holds unknown bits",
                 (unsigned long long)site);
        return -1;
    }
    block = (size_t)((r4 & ~0xfull) >> 4);
    if (job->chkbi_origin != 0) {
        uint64_t slot_ea = job->chkbi_origin + CL_FIRST_SLOT_K;
        if (slot_ea < machine->mem_size
                && machine->mem_size - slot_ea >= 16
                && ppc_mem_unknown_any(machine, slot_ea, 16)
                && ppc_mem_unknown_any(machine, r4 + 8, 8)) {
            snprintf(err, err_size,
                     "cl-command site 0x%llx: Qcl_CHKBI slot +0x13b0 "
                     "unmeasured", (unsigned long long)site);
            return -1;
        }
    }
    if (block < machine->n_blocks && machine->unknown_tags[block]) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller command pointer tag is "
                 "unknown", (unsigned long long)site);
        return -1;
    }
    if (ppc_mem_unknown_any(machine, r4, 8)) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller command pointer type/tag "
                 "is unknown", (unsigned long long)site);
        return -1;
    }
    if (ppc_mem_unknown_any(machine, r4 + 8, 8)) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller command pointer address "
                 "is unknown", (unsigned long long)site);
        return -1;
    }
    type_word = ppc_read_u64(machine, r4);
    *out = ppc_read_u64(machine, r4 + 8);
    if (*out == 0) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller command pointer is not "
                 "supplied", (unsigned long long)site);
        return -1;
    }
    if (!cl_system_pointer_type(type_word)) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller command pointer has "
                 "invalid type/tag", (unsigned long long)site);
        return -1;
    }
    if (*out >= machine->mem_size && ibmi_object_by_handle(*out) == NULL) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: caller command pointer 0x%llx is "
                 "outside memory", (unsigned long long)site,
                 (unsigned long long)*out);
        return -1;
    }
    return 0;
}

static int cl_read_arglist(PpcMachine *machine, uint64_t site, int expected_argc,
                           uint64_t *ptrs_out, char *err, size_t err_size)
{
    uint64_t r3 = machine->gpr[3];
    uint32_t c0;
    uint32_t c1;
    int k;
    if (machine->partial[3] != 0 || r3 == 0 || (r3 & 7u) != 0
            || r3 >= machine->mem_size
            || machine->mem_size - r3 < 8u + (uint64_t)expected_argc * 8u) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: invalid Qcl_CHKBI r3 arglist",
                 (unsigned long long)site);
        return -1;
    }
    if (ppc_mem_unknown_any(machine, r3, 8u + (size_t)expected_argc * 8u)) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: Qcl_CHKBI r3 arglist has unknown bytes",
                 (unsigned long long)site);
        return -1;
    }
    c0 = ppc_read_u32(machine, r3);
    c1 = ppc_read_u32(machine, r3 + 4);
    if ((int)c0 != expected_argc || (int)c1 != expected_argc) {
        snprintf(err, err_size,
                 "cl-command site 0x%llx: expected argc=%d, got %u/%u",
                 (unsigned long long)site, expected_argc, c0, c1);
        return -1;
    }
    for (k = 0; k < expected_argc; k++) {
        uint64_t slot = ppc_read_u64(machine, r3 + 8u + (uint64_t)k * 8u);
        uint64_t target;
        if (slot == 0 || (slot & 7u) != 0 || slot >= machine->mem_size
                || machine->mem_size - slot < 16u
                || ppc_mem_unknown_any(machine, slot, 16u)) {
            snprintf(err, err_size,
                     "cl-command site 0x%llx: arg[%d] pointer slot is unreadable",
                     (unsigned long long)site, k);
            return -1;
        }
        target = ppc_read_u64(machine, slot + 8u);
        if (target == 0 || target >= machine->mem_size) {
            snprintf(err, err_size,
                     "cl-command site 0x%llx: arg[%d] target 0x%llx invalid",
                     (unsigned long long)site, k, (unsigned long long)target);
            return -1;
        }
        ptrs_out[k] = target;
    }
    return 0;
}

static int cl_api_init(IbmiClJob *job, uint64_t site,
                       char *stop, size_t stop_size)
{
    PpcMachine *machine = job->machine;
    uint64_t ctrl;
    static const uint8_t idx_bytes[4] = {0x00, 0x00, 0x01, 0x14};
    static const uint8_t len_off_bytes[4] = {0x00, 0x00, 0x00, 0xCD};
    if (job->chkbi_space1 == 0 || job->chkbi_space2 == 0) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: Qcl_CHKBI work spaces "
                               "not installed", (unsigned long long)site);
    }
    if (cl_read_arglist(machine, site, 1, &ctrl, stop, stop_size) != 0) {
        return 1;
    }
    if (machine->mem_size - ctrl < 128u) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: control block overflows "
                               "memory", (unsigned long long)site);
    }
    ppc_write(machine, ctrl + 48u, 8, 0x8000000000000000ull);
    ppc_write(machine, ctrl + 56u, 8, job->chkbi_space1);
    ppc_set_tag(machine, ctrl + 48u, 0x8000000000000000ull);
    ppc_write(machine, ctrl + 64u, 8, 0x8000000000000000ull);
    ppc_write(machine, ctrl + 72u, 8, job->chkbi_space2);
    ppc_set_tag(machine, ctrl + 64u, 0x8000000000000000ull);
    ppc_write_bytes(machine, ctrl + 117u, idx_bytes, sizeof(idx_bytes));
    ppc_write_bytes(machine, ctrl + 121u, len_off_bytes, sizeof(len_off_bytes));
    job->chkbi_ctrl = ctrl;
    return 0;
}

static int cl_api_cmd(IbmiClJob *job, uint64_t site,
                      char *stop, size_t stop_size)
{
    PpcMachine *machine = job->machine;
    uint64_t space1;
    uint64_t space2 = job->chkbi_space2;
    uint32_t cmd_len;
    ClBlock block;
    uint64_t pos = 4;
    uint16_t tag;
    uint32_t name_len;
    const uint8_t *bytes;
    char cmd_name[IBMI_CL_MAX_KEYWORD];
    const ClCommand *command;
    IbmiName identity;
    IbmiClRequest request;
    char detail[IBMI_CL_MAX_TEXT] = "";
    if (cl_read_arglist(machine, site, 1, &space1, stop, stop_size) != 0) {
        return 1;
    }
    if (space1 != job->chkbi_space1 || space2 == 0) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: unexpected Qcl_CHKBI "
                               "work space", (unsigned long long)site);
    }
    if (machine->mem_size - space1 < 0xD1u
            || ppc_mem_unknown_any(machine, space1 + 0xCDu, 4u)) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: command length slot is "
                               "unreadable", (unsigned long long)site);
    }
    cmd_len = ppc_read_u32(machine, space1 + 0xCDu);
    if (cmd_len < 10u || cmd_len > CL_CHKBI_SPACE_BYTES
            || machine->mem_size - space2 < cmd_len) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: bad command length %u",
                               (unsigned long long)site, cmd_len);
    }
    if (!ppc_mem_unknown_any(machine, space2, 2u)
            && ppc_read_u16(machine, space2) == 0x8200u) {
        pos = 0;
    }
    block.job = job;
    block.address = space2 + pos;
    block.limit = cmd_len - pos;
    pos = 0;
    if (cl_block_u16(&block, &pos, &tag, detail, sizeof(detail)) != 0
            || tag != 0x8200u
            || cl_block_u32(&block, &pos, &name_len, detail, sizeof(detail)) != 0
            || name_len >= sizeof(cmd_name)
            || cl_block_bytes(&block, pos, name_len, &bytes,
                              detail, sizeof(detail)) != 0) {
        return cl_command_stop(stop, stop_size, "cl-command site 0x%llx: %s",
                               (unsigned long long)site,
                               detail[0] ? detail : "invalid command token");
    }
    cl_ascii_from_ebcdic(bytes, name_len, cmd_name, sizeof(cmd_name));
    command = cl_find_command_by_name(cmd_name, IBMI_NAME_COMMAND);
    if (command == NULL) {
        return cl_command_stop(stop, stop_size,
                               "cl-command %s/*CMD not modelled (site 0x%llx)",
                               cmd_name, (unsigned long long)site);
    }
    identity.name = command->name;
    identity.type = IBMI_NAME_COMMAND;
    memset(&request, 0, sizeof(request));
    if (cl_decode_token_at(job, &block, 0, &identity, &request,
                           detail, sizeof(detail)) != 0
            || cl_validate_params(command, &request,
                                  detail, sizeof(detail)) != 0) {
        return cl_command_stop(stop, stop_size, "cl-command site 0x%llx: %s",
                               (unsigned long long)site, detail);
    }
    job->commands++;
    job->escape_id[0] = '\0';
    {
        int rc = command->run(job, &request, stop, stop_size);
        if (rc != 0 && job->escape_id[0] != '\0' && machine->no_recording) {
            uint64_t handler_pc = 0;
            if (ppc_exception_lookup_at(machine, site, job->escape_id,
                                        &handler_pc) == 0) {
                CL_REPORT(job, "monmsg %s -> 0x%llx", job->escape_id,
                          (unsigned long long)handler_pc);
                job->escape_id[0] = '\0';
                ppc_scv_transfer_exception(machine, handler_pc);
                return 2;
            }
        }
        return rc;
    }
}

static int cl_read_tagged_space_ptr(PpcMachine *machine, uint64_t site,
                                    uint64_t ea, const char *label,
                                    uint64_t *target_out,
                                    char *stop, size_t stop_size)
{
    uint64_t tag_word;
    uint64_t tag;
    uint64_t addr;
    size_t block;
    if (ea > machine->mem_size || machine->mem_size - ea < 16u
            || (ea & 0xfu) != 0
            || ppc_mem_unknown_any(machine, ea, 16u)) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: %s pointer unreadable",
                               (unsigned long long)site, label);
    }
    block = (size_t)(ea >> 4);
    if (block >= machine->n_blocks || machine->unknown_tags[block]) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: %s pointer tag unknown",
                               (unsigned long long)site, label);
    }
    tag_word = ppc_read_u64(machine, ea);
    addr = ppc_read_u64(machine, ea + 8u);
    tag = machine->tag_known[block] ? machine->mem_tags[block] : 0ull;
    if (tag_word != 0x8000000000000000ull || tag != 0x8000000000000000ull
            || addr == 0 || addr >= machine->mem_size) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: %s is not a valid "
                               "tagged space pointer",
                               (unsigned long long)site, label);
    }
    *target_out = addr;
    return 0;
}

/* SEPT[0x137] (+0x1370 = QSYS/QCLCLCPR, argc=1): OPM CL CALL processor.
 * Layout verified against OPM.obj (0x2b84..0x2c94, associated space 0xa000)
 * and live PUB400 capture (runtime_dumps/2026-11-22/opm/opm_probe.txt). */
static int cl_api_opm_call(IbmiClJob *job, uint64_t site,
                           char *stop, size_t stop_size)
{
    static const uint8_t ebcdic_call[10] = {
        0xC3, 0xC1, 0xD3, 0xD3, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40
    };
    PpcMachine *machine = job->machine;
    uint64_t arg0;
    uint64_t r12;
    uint64_t warea;
    uint64_t ctrl;
    uint16_t stmt_no;
    uint16_t call_argc;
    uint64_t tbl_addr = 0;
    uint32_t tbl_len = 0;
    uint16_t rec_len;
    uint64_t rec;
    uint16_t rec_argc;
    char lib[32];
    char pgm[40];
    uint8_t arg_bytes[8];
    size_t arg_len = 0;
    if (job->chkbi_space2 == 0 || job->chkbi_ctrl == 0) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: QCLCLCPR called before "
                               "QCLRSLV init", (unsigned long long)site);
    }
    if (cl_read_arglist(machine, site, 1, &arg0, stop, stop_size) != 0) {
        return 1;
    }
    if (arg0 < 0x120u || arg0 - 0x120u > machine->mem_size
            || machine->mem_size - (arg0 - 0x120u) < 0x460u) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: OPM CL frame out of "
                               "range", (unsigned long long)site);
    }
    r12 = arg0 - 0x120u;
    if (cl_read_tagged_space_ptr(machine, site, r12 + 0x120u, "QCAWAREA",
                                 &warea, stop, stop_size) != 0
            || cl_read_tagged_space_ptr(machine, site, r12 + 0x130u, "ctrl",
                                        &ctrl, stop, stop_size) != 0) {
        return 1;
    }
    if (warea != job->chkbi_space2 || ctrl != job->chkbi_ctrl) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: OPM QCLCLCPR frame "
                               "pointers mismatch", (unsigned long long)site);
    }
    if (ppc_mem_unknown_any(machine, r12 + 0x328u, 2u)
            || ppc_mem_unknown_any(machine, r12 + 0x450u, 2u)) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: OPM stmt/argc slot "
                               "is unknown", (unsigned long long)site);
    }
    stmt_no = ppc_read_u16(machine, r12 + 0x328u);
    call_argc = ppc_read_u16(machine, r12 + 0x450u);
    if (stmt_no != 1u) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: OPM QCLCLCPR stmt %u "
                               "not modelled", (unsigned long long)site,
                               (unsigned)stmt_no);
    }
    if (cl_find_opm_cmd_table(machine, &tbl_addr, &tbl_len) != 0
            || tbl_len < 0x26u + 0x58u) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: missing OPM CL "
                               "command table", (unsigned long long)site);
    }
    rec_len = ppc_read_u16(machine, tbl_addr + 0x24u);
    if (rec_len < 0x58u || rec_len > 0x100u || 0x26u + (uint32_t)rec_len > tbl_len) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: invalid OPM CALL "
                               "record length %u", (unsigned long long)site,
                               (unsigned)rec_len);
    }
    rec = tbl_addr + 0x26u;
    if (ppc_read_u16(machine, rec + 60u) != 0x3001u
            || memcmp(machine->mem + rec + 62u, ebcdic_call,
                      sizeof(ebcdic_call)) != 0) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: OPM CL record is not "
                               "a 3001 CALL descriptor",
                               (unsigned long long)site);
    }
    rec_argc = ppc_read_u16(machine, rec + 86u);
    if (rec_argc != call_argc) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: OPM CALL argc %u "
                               "mismatches descriptor %u",
                               (unsigned long long)site,
                               (unsigned)call_argc, (unsigned)rec_argc);
    }
    if (call_argc > 1u) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: OPM CALL argc %u > 1 "
                               "not modelled", (unsigned long long)site,
                               (unsigned)call_argc);
    }
    /* Mirror the measured QCLCLCPR copy of the call record into r12+0x164. */
    ppc_write_bytes(machine, r12 + 0x164u, machine->mem + rec, rec_len);
    cl_ascii_from_ebcdic(machine->mem + rec, 22u, lib, sizeof(lib));
    cl_ascii_from_ebcdic(machine->mem + rec + 22u, 32u, pgm, sizeof(pgm));
    if (pgm[0] == '\0' || lib[0] == '\0') {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: empty OPM CALL target",
                               (unsigned long long)site);
    }
    if (call_argc == 1u) {
        uint8_t flag;
        uint16_t type_code;
        uint16_t attr_val;
        uint64_t arg_addr = 0;
        if ((uint32_t)rec_len < 88u + 5u) {
            return cl_command_stop(stop, stop_size,
                                   "cl-command site 0x%llx: truncated OPM arg "
                                   "descriptor", (unsigned long long)site);
        }
        flag = machine->mem[rec + 88u];
        type_code = ppc_read_u16(machine, rec + 89u);
        attr_val = ppc_read_u16(machine, rec + 91u);
        if (flag != 0x80u) {
            return cl_command_stop(stop, stop_size,
                                   "cl-command site 0x%llx: unsupported OPM "
                                   "arg flag 0x%02x", (unsigned long long)site,
                                   (unsigned)flag);
        }
        if (type_code == 0x0003u) { /* *DEC */
            if (attr_val == 0 || attr_val > 15u) {
                return cl_command_stop(stop, stop_size,
                                       "cl-command site 0x%llx: invalid OPM "
                                       "*DEC digits %u",
                                       (unsigned long long)site,
                                       (unsigned)attr_val);
            }
            arg_len = (size_t)(attr_val / 2u) + 1u;
        } else if (type_code == 0x0004u) { /* *CHAR */
            if (attr_val == 0 || attr_val > sizeof(arg_bytes)) {
                return cl_command_stop(stop, stop_size,
                                       "cl-command site 0x%llx: unsupported "
                                       "OPM *CHAR length %u",
                                       (unsigned long long)site,
                                       (unsigned)attr_val);
            }
            arg_len = (size_t)attr_val;
        } else {
            return cl_command_stop(stop, stop_size,
                                   "cl-command site 0x%llx: unsupported OPM "
                                   "arg type 0x%04x", (unsigned long long)site,
                                   (unsigned)type_code);
        }
        if (cl_read_tagged_space_ptr(machine, site, warea, "QCAWAREA[0]",
                                     &arg_addr, stop, stop_size) != 0) {
            return 1;
        }
        if (arg_len > machine->mem_size - arg_addr
                || ppc_mem_unknown_any(machine, arg_addr, arg_len)) {
            return cl_command_stop(stop, stop_size,
                                   "cl-command site 0x%llx: OPM arg[0] value "
                                   "at 0x%llx is unreadable",
                                   (unsigned long long)site,
                                   (unsigned long long)arg_addr);
        }
        memcpy(arg_bytes, machine->mem + arg_addr, arg_len);
    }
    job->commands++;
    return cl_call_target(job, pgm, lib,
                          arg_len > 0 ? arg_bytes : NULL, arg_len,
                          stop, stop_size);
}

static int cl_api_rslvp(IbmiClJob *job, uint64_t site,
                        char *stop, size_t stop_size)
{
    PpcMachine *machine = job->machine;
    uint64_t r3 = machine->gpr[3];
    uint64_t args[2];
    ClBlock block;
    IbmiClRequest request;
    char detail[IBMI_CL_MAX_TEXT];
    const char *target;
    uint64_t handle;
    if (machine->partial[3] == 0 && r3 != 0 && (r3 & 7u) == 0
            && r3 < machine->mem_size && machine->mem_size - r3 >= 8u
            && !ppc_mem_unknown_any(machine, r3, 8u)
            && ppc_read_u32(machine, r3) == 1u
            && ppc_read_u32(machine, r3 + 4u) == 1u) {
        return cl_api_opm_call(job, site, stop, stop_size);
    }
    if (cl_read_arglist(machine, site, 2, args, stop, stop_size) != 0) {
        return 1;
    }
    if (machine->mem_size - args[0] < 48u) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: resolve output overflows "
                               "memory", (unsigned long long)site);
    }
    block.job = job;
    block.address = args[1];
    block.limit = machine->mem_size - args[1];
    memset(&request, 0, sizeof(request));
    if (cl_decode_name(job, &block, NULL, &request,
                       detail, sizeof(detail)) != 0) {
        return cl_command_stop(stop, stop_size, "cl-command site 0x%llx: %s",
                               (unsigned long long)site, detail);
    }
    target = cl_param(&request, "PGM", 0);
    handle = ibmi_handle_alloc(target, IBMI_NAME_PROGRAM, "*PGM");
    if (handle == 0) {
        return cl_command_stop(stop, stop_size,
                               "cl-command site 0x%llx: cannot register *PGM %s",
                               (unsigned long long)site,
                               target != NULL ? target : "(null)");
    }
    ppc_write(machine, args[0] + 32u, 8, 0);
    ppc_write(machine, args[0] + 40u, 8, handle);
    ppc_set_tag(machine, args[0] + 32u, 0);
    return 0;
}

static int cl_api_clean(IbmiClJob *job, uint64_t site,
                        char *stop, size_t stop_size)
{
    uint64_t ctrl;
    if (cl_read_arglist(job->machine, site, 1, &ctrl, stop, stop_size) != 0) {
        return 1;
    }
    return 0;
}

typedef int (*ClApiFn)(IbmiClJob *job, uint64_t site,
                       char *stop, size_t stop_size);

typedef struct {
    const char *name;
    ClApiFn run;
} ClApiRow;

static const ClApiRow cl_api_handlers[] = {
    {"*QCL_INIT",  cl_api_init},
    {"*QCL_CMD",   cl_api_cmd},
    {"*QCL_RSLVP", cl_api_rslvp},
    {"*QCL_CLEAN", cl_api_clean}
};

void ibmi_cl_command(struct PpcMachine *machine, const PpcStub *stub,
                     IbmiClJob *job)
{
    IbmiClRequest request;
    char detail[IBMI_CL_MAX_TEXT];
    char stop[IBMI_CL_MAX_TEXT];
    const IbmiName *identity;
    IbmiName decoded_id;
    char decoded_name[32];
    const ClCommand *command;
    uint64_t pointer;
    if (job == NULL) {
        ppc_boundary_stop(machine,
                          "cl-command no job state supplied for site 0x%llx",
                          (unsigned long long)stub->site);
    }
    job->machine = machine;
    job->escape_id[0] = '\0';
    if (cl_caller_pointer(job, stub->site, &pointer,
                          detail, sizeof(detail)) != 0) {
        ppc_boundary_stop(machine, "%s", detail);
    }
    identity = ibmi_name_resolve(pointer);
    if (identity == NULL && pointer < machine->mem_size) {
        size_t hdr_len = machine->mem_size - pointer;
        if (hdr_len > 24u) {
            hdr_len = 24u;
        }
        if (hdr_len >= 10u && !ppc_mem_unknown_any(machine, pointer, hdr_len)
                && ibmi_name_decode_block(machine->mem, machine->mem_size,
                                          pointer, &decoded_id,
                                          decoded_name,
                                          sizeof(decoded_name)) == 0) {
            identity = &decoded_id;
        }
    }
    if (identity == NULL) {
        ppc_boundary_stop(machine,
                          "cl-command site 0x%llx: caller command pointer "
                          "0x%llx is not a known object",
                          (unsigned long long)stub->site,
                          (unsigned long long)pointer);
    }
    if (identity->type == IBMI_NAME_API) {
        size_t i;
        for (i = 0; i < sizeof(cl_api_handlers) / sizeof(cl_api_handlers[0]);
             i++) {
            if (strcmp(cl_api_handlers[i].name, identity->name) == 0) {
                int rc = cl_api_handlers[i].run(job, stub->site,
                                                stop, sizeof(stop));
                if (rc == 2) {
                    return;
                }
                if (rc != 0) {
                    ppc_boundary_stop(machine, "%s", stop);
                }
                ppc_scv_return_ok(machine, stub->site);
                return;
            }
        }
        ppc_boundary_stop(machine,
                          "cl-command site 0x%llx: object %s is a system API, "
                          "not a CL command", (unsigned long long)stub->site,
                          identity->name);
    }
    if (identity->type == IBMI_NAME_PROGRAM
            && ibmi_object_by_handle(pointer) != NULL) {
        job->commands++;
        if (cl_call_target(job, identity->name, "*LIBL", NULL, 0,
                           stop, sizeof(stop)) != 0) {
            ppc_boundary_stop(machine, "%s", stop);
        }
        ppc_scv_return_ok(machine, stub->site);
        return;
    }
    if (cl_decode_request(job, identity, pointer, &request,
                          detail, sizeof(detail)) != 0) {
        ppc_boundary_stop(machine, "cl-command site 0x%llx: %s",
                          (unsigned long long)stub->site, detail);
    }
    command = cl_find_command(identity);
    if (command == NULL) {
        ppc_boundary_stop(machine,
                          "cl-command %s/%s not modelled (site 0x%llx)",
                          identity->name, cl_type_name(identity->type),
                          (unsigned long long)stub->site);
    }
    if (cl_validate_params(command, &request, detail, sizeof(detail)) != 0) {
        ppc_boundary_stop(machine, "cl-command site 0x%llx: %s",
                          (unsigned long long)stub->site, detail);
    }
    job->commands++;
    if (command->run(job, &request, stop, sizeof(stop)) != 0) {
        ppc_boundary_stop(machine, "%s", stop);
    }
    if (job->chkbi_ctrl != 0 && machine->no_recording) {
        ppc_scv_return_ok(machine, stub->site);
        return;
    }
    /* The command's store/job effect is complete.  Native feedback, r3
     * and XER are not measured in direct/recording checks. */
    ppc_boundary_stop(machine,
                      "cl-result %s site 0x%llx: caller feedback block "
                      "not measured",
                      command->name, (unsigned long long)stub->site);
}

void ibmi_cl_message(struct PpcMachine *machine, const PpcStub *stub,
                     IbmiClJob *job)
{
    (void)job;
    ppc_boundary_stop(machine,
                      "cl-message site 0x%llx: exception transfer not "
                      "modelled", (unsigned long long)stub->site);
}
