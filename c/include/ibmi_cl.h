/* CL command execution for scv 0x440000E1.
 *
 * The caller's arguments are read at the scv site: r4 points at the
 * caller's 16-byte system pointer, whose second quad is the address of the
 * called object.  ibmi_name_resolve() maps that pointer to the object
 * identity (name + type) using the program's object descriptors; the
 * identity selects one command-table row.  There is no site-to-command
 * table and no per-site block address.
 *
 * The command block itself is decoded from the caller's memory:
 *   0x8200 name + keyword/value TLVs  (command template)
 *   u24 length + 10-byte name + 10-byte library (program name block)
 *   EBCDIC source text (CHGVAR; one NUL-terminated line at the pointer)
 *
 * Job state (library list, QTEMP, variables, overrides) is run-supplied
 * data.  A command escape stops with
 * "cl escape <id>: exception transfer not modelled" rather than pretending
 * the guest's MONMSG handler ran.  Once the job is loaded no handler
 * allocates.
 *
 * --cl-job installs an emulator-owned Qcl_CHKBI origin from the object-code
 * contract `ld rX,40(r2); lq; selri; addi rY,rZ,0x13b0; lq r4,0(rY)`.
 * TOC+40 names the data import; a tagged 0x80 space pointer there extracts
 * to a virtual origin so the 16-byte load at origin+0x13b0 is mapped.
 * Native bytes at that slot are not in the object (session 3 rows A/B/D),
 * so the slot stays unknown and the first command stops
 * "Qcl_CHKBI slot +0x13b0 unmeasured".  Later K values stay unmapped.
 *
 * A successful command whose feedback bytes, r3 and XER are unmeasured
 * stops before returning to the caller.  The result receiver is not
 * recovered by scanning post-scv object code.
 */
#ifndef IBMI_CL_H
#define IBMI_CL_H

#include <stddef.h>
#include <stdint.h>

#include "ibmi_name.h"

#define IBMI_CL_MAX_LIBS 16
#define IBMI_CL_MAX_VARS 16
#define IBMI_CL_MAX_OVERRIDES 8
#define IBMI_CL_MAX_NAME 11
#define IBMI_CL_MAX_TEXT 192
#define IBMI_CL_MAX_VALUE 256
#define IBMI_CL_MAX_KEYWORD 16
#define IBMI_CL_MAX_PARAMS 16
#define IBMI_CL_MAX_COMPONENTS 4
#define IBMI_CL_MAX_PATH 4096

typedef struct {
    char name[IBMI_CL_MAX_NAME];
    char path[IBMI_CL_MAX_PATH];
} IbmiClLibrary;

typedef struct {
    char name[IBMI_CL_MAX_NAME];
    char value[IBMI_CL_MAX_VALUE];
    int set;
    int has_address;          /* explicit setup binding for CL output */
    int32_t address_offset;   /* r31-relative program field */
    uint32_t length;
} IbmiClVariable;

typedef struct {
    char file[IBMI_CL_MAX_NAME];
    char to_file[IBMI_CL_MAX_NAME];
    char to_library[IBMI_CL_MAX_NAME];
} IbmiClOverride;

/* One decoded parameter value.  A scalar value has one component; a
 * qualified name has up to four (name, library, member, ...).  A list
 * value (e.g. PAGESIZE(*A4 *PORTRAIT)) has one component per element. */
typedef struct {
    char keyword[IBMI_CL_MAX_KEYWORD];
    int n_values;
    int n_components[IBMI_CL_MAX_COMPONENTS];
    char value[IBMI_CL_MAX_COMPONENTS][IBMI_CL_MAX_COMPONENTS]
              [IBMI_CL_MAX_VALUE];
    int has_live_var;
    uint64_t live_var_addr;
    uint8_t live_var_type;
    uint16_t live_var_declared;
    char live_var_name[IBMI_CL_MAX_NAME];
} IbmiClParam;

typedef struct {
    char name[IBMI_CL_MAX_KEYWORD];
    int n_params;
    IbmiClParam params[IBMI_CL_MAX_PARAMS];
    /* CHGVAR text blocks carry the untouched source line. */
    char source[IBMI_CL_MAX_TEXT * 2];
} IbmiClRequest;

struct PpcMachine;
struct PpcStub;

typedef int (*IbmiClCallFn)(void *context, const char *program,
                            const char *library, const uint8_t *arg_bytes,
                            size_t arg_len, char *stop, size_t stop_size);

typedef struct IbmiClJob {
    char qtemp[IBMI_CL_MAX_PATH];
    int owns_qtemp;
    IbmiClLibrary libraries[IBMI_CL_MAX_LIBS];
    int n_libraries;
    IbmiClVariable variables[IBMI_CL_MAX_VARS];
    int n_variables;
    IbmiClOverride overrides[IBMI_CL_MAX_OVERRIDES];
    int n_overrides;
    char report_path[IBMI_CL_MAX_PATH];
    int report_fd;
    int owns_report_fd;
    int commands;
    struct PpcMachine *machine;
    /* Emulator-owned Qcl_CHKBI origin from --cl-job.  0 when not installed.
     * In recording mode origin+0x13b0 stays unknown; in --no-recording mode
     * verified Qcl_CHKBI slots and work spaces live in cl_arena_base. */
    uint64_t chkbi_origin;
    uint64_t chkbi_pco;
    uint64_t chkbi_space1;
    uint64_t chkbi_space2;
    uint64_t chkbi_ctrl;
    char escape_id[8];
    IbmiClCallFn call_program;
    void *call_program_ctx;
} IbmiClJob;

void ibmi_cl_job_init(IbmiClJob *job);
/* Initialize child from parent job state (qtemp, libraries, variables,
 * overrides, borrowed report_fd) for a child CL program invocation. */
void ibmi_cl_job_inherit(IbmiClJob *child, const IbmiClJob *parent);
/* Parse the run-supplied job file and open its report.  No allocation. */
int ibmi_cl_job_load(IbmiClJob *job, const char *path,
                     char *err, size_t err_size);
/* Provision a fresh ephemeral QTEMP directory owned by this job (removed on
 * ibmi_cl_job_close).  Returns 0 on success, -1 on error. */
int ibmi_cl_job_create_qtemp(IbmiClJob *job, char *err, size_t err_size);
void ibmi_cl_job_close(IbmiClJob *job);
/* Return 1 when the loaded program is an ILE CL (Qcl_CHKBI) or OPM CLP
 * (associated-space command table) program, 0 otherwise. */
int ibmi_cl_is_cl_program(struct PpcMachine *machine);

/* After the image is loaded, write the emulator-owned Qcl_CHKBI origin
 * described above.  Returns 0 when the origin is installed; -1 when
 * TOC+40 is not a writable data import.  The 16 bytes at origin+0x13b0
 * stay unknown unless machine->no_recording is set.  No allocation. */
int ibmi_cl_install_first_command(struct PpcMachine *machine,
                                  char *err, size_t err_size);

/* Resolve an active OVRDBF override for logical file_name against job's
 * QTEMP and library list.  Returns 0 with filesystem path written to out
 * when an override matches, 1 when no override is active, -1 on error. */
int ibmi_cl_resolve_override(const IbmiClJob *job, const char *file_name,
                             char *out, size_t out_size);

/* Reconstruct CL source text from listing records in object bytes.
 * A line whose last non-space is '+' continues after the next record's
 * sequence prefix.  Tooling and tests only; the command run path does
 * not join listing records.  No allocation. */
int ibmi_cl_join_listing(const uint8_t *bytes, size_t n,
                         char *out, size_t cap,
                         char *err, size_t err_size);

/* scv 0x440000E1: read r4, resolve the caller's pointer to an object
 * identity, decode the block there and run the matching table row.  A
 * command whose feedback bytes are unmeasured stops before returning to
 * the caller.  A command escape stops before any exception transfer. */
void ibmi_cl_command(struct PpcMachine *machine, const struct PpcStub *stub,
                     IbmiClJob *job);

/* scv 0x44000061: the compiled CL program's message/exception transfer is
 * not modelled.  Reaching it is a named stop, never a report line that
 * pretends MONMSG ran. */
void ibmi_cl_message(struct PpcMachine *machine, const struct PpcStub *stub,
                     IbmiClJob *job);

#endif /* IBMI_CL_H */
