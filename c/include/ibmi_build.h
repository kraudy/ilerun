/* Authentic IBM i CL Build / Compile Command Engine (CPU-agnostic, stateless).
 *
 * Parses and executes standard IBM i / PUB400 / MasterCompiler CL build
 * commands (CRTLIB, CRTSRCPF, ADDPFM, CPYFRMSTMF, CRTPF, CRTLF, CRTDSPF,
 * CRTDTAARA, RUNSQLSTM, RUNSQL, CRTBNDDIR, ADDBNDDIRE, CRTBNDC, CRTCMOD,
 * CRTPGM, CRTSRVPGM, CRTBNDCL, CRTCLMOD, CRTBNDRPG, CRTRPGMOD, CRTSQLRPGI)
 * against local *LIBL directory libraries and optional PostgreSQL storage.
 *
 * ZERO PowerPC-AS headers or symbols.
 * ZERO hidden process-global mutable state.
 */
#ifndef IBMI_BUILD_H
#define IBMI_BUILD_H

#include "ibmi_job.h"

#include <stddef.h>
#include <stdint.h>

#define IBMI_BUILD_MAX_DIAGS       64u
#define IBMI_BUILD_MAX_SPEC_PARAMS 12u
#define IBMI_BUILD_MAX_CL_PARAMS   20u
#define IBMI_BUILD_MAX_CL_KEY      32u
#define IBMI_BUILD_MAX_CL_VAL      2048u

typedef struct {
    IbmiJob *job;              /* required: active job (*LIBL, curlib, msgq, pg) */
    const char *src_root;      /* optional: base directory for relative SRCSTMF / REF lookup */
    const char *cc_path;       /* optional: C compiler path (fallback: IBMI_CC / cc / gcc / clang / tcc) */
    const char *include_dir;   /* optional: directory containing ibmi_*.h headers */
    const char *libibmi_path;  /* optional: path to libibmi.a if linking standalone */
    int dry_run;               /* non-zero: validate/parse only without writing objects */
    int confine_paths;         /* non-zero: confine SRCSTMF/TOSTMF//COPY under root dirs */
    int disallow_host_build;   /* non-zero: reject compiler CL commands (CRTBND*, CRTSQL*, etc.) */
    const char *tostmf_root;   /* optional: allowed root dir for TOSTMF writes when confined */
} IbmiBuildCtx;

typedef struct {
    char msgid[16];            /* e.g. CPF7302, RNF7030, CPD0043, CPC7301 */
    int severity;              /* 0=info/comp, 10=warn, 20=error, 30=severe, 40=fatal */
    unsigned line;             /* 1-based source line (0 if not line-specific) */
    char file[256];            /* source file path ("" if not file-specific) */
    char text[256];            /* human-readable diagnostic message */
} IbmiBuildDiag;

typedef struct {
    int rc;                    /* 0 on success, non-zero on failure */
    char command[32];          /* uppercased CL command name */
    char target_lib[32];       /* resolved target library name */
    char target_obj[32];       /* resolved target object name */
    char target_type[16];      /* e.g. *LIB, *FILE, *DTAARA, *BNDDIR, *MODULE, *PGM, *SRVPGM */
    char output_path[4096];    /* primary created/updated filesystem path (or PG schema.table) */
    char summary[512];         /* concise completion or failure summary */
    size_t diag_count;
    IbmiBuildDiag diags[IBMI_BUILD_MAX_DIAGS];
} IbmiBuildResult;

typedef struct {
    const char *keyword;       /* uppercase CL parameter keyword (e.g. "FILE", "SRCSTMF") */
    const char *label;         /* human-readable F4 prompt description */
    const char *dft;           /* default value shown on F4 prompt (e.g. "*CURLIB/", "*NONE") */
    int required;              /* 1 if required parameter, 0 if optional */
} IbmiClParamSpec;

typedef struct {
    const char *name;          /* uppercase CL command name (e.g. "CRTPF") */
    const char *title;         /* authentic IBM i prompt title (e.g. "Create Physical File (CRTPF)") */
    const char *usage;         /* concise command syntax summary */
    size_t n_params;
    IbmiClParamSpec params[IBMI_BUILD_MAX_SPEC_PARAMS];
} IbmiClCmdSpec;

typedef struct {
    char keyword[IBMI_BUILD_MAX_CL_KEY]; /* uppercased keyword, or "" for positional arg */
    char value[IBMI_BUILD_MAX_CL_VAL];   /* unquoted string or trimmed parameter value */
    int is_quoted;                        /* 1 if value was single-quoted */
    int is_list;                          /* 1 if value contains multiple tokens or nested () */
} IbmiBuildClParam;

typedef struct {
    char command[32];          /* uppercased CL command name */
    char cmd_lib[32];          /* optional library qualifier (e.g. QSYS from QSYS/CRTPF) */
    size_t param_count;
    IbmiBuildClParam params[IBMI_BUILD_MAX_CL_PARAMS];
} IbmiBuildClParsed;

/* Convenience initializer for IbmiBuildCtx. */
void ibmi_build_ctx_init(IbmiBuildCtx *ctx, IbmiJob *job);

/* Returns 1 if cmd_name (case-insensitive, optional LIB/ prefix) is a supported
 * IBM i build/compile command, else 0. */
int ibmi_build_is_command(const char *cmd_name);

/* Look up the static F4/prompt command specification by name (case-insensitive).
 * Returns NULL if unknown. */
const IbmiClCmdSpec *ibmi_build_find_spec(const char *cmd_name);

/* Return the static table of all supported IBM i build/compile command specs. */
const IbmiClCmdSpec *ibmi_build_all_specs(size_t *out_count);

/* Parse a single IBM i CL command string into structured keyword/value pairs.
 * Handles qualified names (LIB/OBJ, *CURLIB/OBJ), parenthesized lists
 * (MODULE(M1 M2)), nested lists (OBJ((LIB/OBJ *SRVPGM *IMMED))), single-quoted
 * strings with '' escapes, and positional shorthand.
 * Returns 0 on success, -1 on syntax error (err populated). */
int ibmi_build_parse_cl(const char *cl_cmd, IbmiBuildClParsed *out,
                        char *err, size_t err_size);

/* Look up a parameter value by keyword (case-insensitive) in a parsed CL
 * command, or NULL if absent. */
const char *ibmi_build_cl_get(const IbmiBuildClParsed *parsed,
                              const char *keyword);

/* Split an IBM i qualified name ("LIB/OBJ", "*CURLIB/OBJ", "*LIBL/OBJ", or
 * bare "OBJ") into uppercase library and object names.
 * Returns 0 on success, -1 on invalid/empty input. */
int ibmi_build_split_qual(const char *spec,
                          char *lib_out, size_t lib_cap,
                          char *obj_out, size_t obj_cap);

/* Split a whitespace-delimited CL list string into top-level elements while
 * respecting nested parentheses (...) and single-quoted strings '...'.
 * Returns 0 on success, -1 on unbalanced parens/quotes or overflow. */
int ibmi_build_split_list(const char *list_text,
                          char items[][256], size_t max_items,
                          size_t *count_out);

/* Execute a single IBM i CL build/compile command.
 * Populates *res (always cleared first) with target metadata, summary, and
 * structured diagnostics, and logs completion/error messages to ctx->job->msgq.
 * Returns 0 on success, -1 on failure (res->rc != 0). */
int ibmi_build_exec_cl(IbmiBuildCtx *ctx, const char *cl_cmd,
                       IbmiBuildResult *res);

/* Execute a multi-command CL script (comments, line continuations +/-, PGM/ENDPGM,
 * DCL/CHGVAR &var substitution, MONMSG, CHGLIBL, SNDPGMMSG, CALL, and all build
 * commands).  Invokes on_step (when non-NULL) after each executed command and
 * copies the final result into *last_res (when non-NULL).
 * Returns 0 if all steps succeed (or are caught by MONMSG), -1 on first fatal error. */
int ibmi_build_exec_cl_script(IbmiBuildCtx *ctx, const char *script_text,
                              IbmiBuildResult *last_res,
                              void (*on_step)(const IbmiBuildResult *step, void *ud),
                              void *ud);

/* Compile IBM i CLLE / CLP source text into standalone, stateless C11 source
 * implementing `ibmi_pgm_main(...)`.  Caller frees *c_out on success.
 * Returns 0 on success, -1 on syntax/semantic error (res populated). */
int ibmi_build_compile_cl_to_c(const IbmiBuildCtx *ctx, const char *src_path,
                               const char *src_text,
                               char **c_out, size_t *c_len_out,
                               IbmiBuildResult *res);

#endif /* IBMI_BUILD_H */
