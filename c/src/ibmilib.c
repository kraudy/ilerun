/* Standalone IBM i local library management CLI (linked only against libibmi.a).
 *
 * Subcommands:
 *   ibmilib rstlib <savf> <dest_dir>
 *   ibmilib wrkobj <lib_dir_or_savf>
 *   ibmilib runsql <lib_dir> <sql_file>
 *   ibmilib pgload <conninfo> <schema> <lib_dir_or_savf>
 *   ibmilib cl [--src-root <dir>] [--pg <conninfo>] [--pg-schema <schema>] <lib_dir> "<CL COMMAND>"
 *   ibmilib call --lib LIB=DIR [--curlib LIB] [LIB/]PGM [--arg HEX|str:TEXT|@FILE]* [--print-args]
 */
#define _POSIX_C_SOURCE 200809L

#include "ebcdic_tables.h"
#include "ibmi_build.h"
#include "ibmi_job.h"
#include "ibmi_lib.h"
#include "ibmi_sql.h"
#include "ibmi_store_ops.h"
#include "ppc_json.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *g_argv0 = NULL;

#define IBMILIB_MAX_SQL_FILE (16u * 1024u * 1024u)

typedef int (*IbmiLibCmdFn)(int argc, char **argv);

typedef struct {
    const char *name;
    const char *usage;
    IbmiLibCmdFn fn;
} IbmiLibCmdSpec;

static void print_usage(FILE *f)
{
    fputs("usage:\n"
          "  ibmilib rstlib <savf> <dest_dir>\n"
          "  ibmilib wrkobj <lib_dir_or_savf>\n"
          "  ibmilib runsql <lib_dir> <sql_file>\n"
          "  ibmilib pgload <conninfo> <schema> <lib_dir_or_savf>\n"
          "  ibmilib cl [--src-root <dir>] [--pg <conninfo>] [--pg-schema <schema>] "
          "<lib_dir> \"<CL COMMAND>\"\n"
          "  ibmilib call --lib LIB=DIR [--curlib LIB] [--ppcrun PATH] [LIB/]PGM "
          "[--arg HEX|str:TEXT|@FILE]* [--print-args]\n"
          "  ibmilib diff --lib LIB=DIR [--curlib LIB] [--ppcrun PATH] [--timestamp ISO26] "
          "[--ref SNAPSHOT.json] [--arg HEX|str:TEXT|@FILE]* [LIB/]PGM\n",
          f);
}

static int list_all_objects(const char *src, IbmiObjInfo **out_objs,
                            size_t *out_count, char *err, size_t err_size)
{
    size_t cap = 256u;
    size_t total = 0;
    IbmiObjInfo *objs = calloc(cap, sizeof(*objs));

    *out_objs = NULL;
    *out_count = 0;
    if (objs == NULL) {
        snprintf(err, err_size, "out of memory");
        return -1;
    }
    if (ibmi_lib_list_objects(src, objs, cap, &total, err, err_size) != 0) {
        free(objs);
        return -1;
    }
    if (total > cap) {
        IbmiObjInfo *grown = calloc(total, sizeof(*grown));
        if (grown == NULL) {
            free(objs);
            snprintf(err, err_size, "out of memory");
            return -1;
        }
        free(objs);
        objs = grown;
        cap = total;
        if (ibmi_lib_list_objects(src, objs, cap, &total, err, err_size) != 0) {
            free(objs);
            return -1;
        }
    }
    *out_objs = objs;
    *out_count = total < cap ? total : cap;
    return 0;
}

static int cmd_rstlib(int argc, char **argv)
{
    IbmiRestoreReport rep;
    char err[512];

    if (argc != 2) {
        fprintf(stderr, "usage: ibmilib rstlib <savf> <dest_dir>\n");
        return 2;
    }
    memset(&rep, 0, sizeof(rep));
    err[0] = '\0';
    if (ibmi_lib_restore_savf(argv[0], argv[1], &rep, err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib rstlib: %s\n", err[0] ? err : "restore failed");
        return 1;
    }
    printf("RSTLIB %s -> %s\n", argv[0], argv[1]);
    printf("  *PGM:        %zu\n", rep.pgms);
    printf("  *SRVPGM:     %zu\n", rep.srvpgms);
    printf("  *FILE(PF):   %zu (rows: %" PRIu64 ")\n", rep.pfs, rep.total_rows);
    printf("  *FILE(LF):   %zu\n", rep.lfs);
    printf("  *FILE(DSPF): %zu\n", rep.dspfs);
    printf("  *DTAARA:     %zu\n", rep.dtaaras);
    if (rep.skipped > 0u) {
        size_t wi;
        printf("  skipped:     %zu\n", rep.skipped);
        for (wi = 0u; wi < rep.warning_count; wi++) {
            fprintf(stderr, "warning: %s\n", rep.warnings[wi]);
        }
    }
    return 0;
}

static int cmd_wrkobj(int argc, char **argv)
{
    IbmiObjInfo *objs = NULL;
    size_t total = 0;
    size_t i;
    char err[512];

    if (argc != 1) {
        fprintf(stderr, "usage: ibmilib wrkobj <lib_dir_or_savf>\n");
        return 2;
    }
    err[0] = '\0';
    if (list_all_objects(argv[0], &objs, &total, err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib wrkobj: %s\n", err[0] ? err : "list failed");
        return 1;
    }

    printf("%-16s  %-11s  %12s  %10s\n", "OBJECT", "TYPE", "SIZE", "ROWS");
    printf("%-16s  %-11s  %12s  %10s\n",
           "----------------", "-----------", "------------", "----------");
    for (i = 0; i < total; i++) {
        const IbmiObjInfo *o = &objs[i];
        int has_rows = (o->kind == IBMI_OBJ_FILE_PF || o->kind == IBMI_OBJ_FILE_LF);
        if (has_rows) {
            printf("%-16s  %-11s  %12" PRIu64 "  %10" PRIu64 "\n",
                   o->name, ibmi_obj_kind_name(o->kind),
                   o->size_bytes, o->record_count);
        } else {
            printf("%-16s  %-11s  %12" PRIu64 "  %10s\n",
                   o->name, ibmi_obj_kind_name(o->kind),
                   o->size_bytes, "-");
        }
    }
    printf("Total: %zu object(s)\n", total);
    free(objs);
    return 0;
}

static int read_sql_text(const char *path, char **out, char *err, size_t err_size)
{
    FILE *f;
    char *buf = NULL;
    size_t len = 0, cap = 4096u;
    int close_file = 0;

    if (strcmp(path, "-") == 0) {
        f = stdin;
    } else {
        f = fopen(path, "rb");
        if (f == NULL) {
            snprintf(err, err_size, "cannot open %s: %s", path, strerror(errno));
            return -1;
        }
        close_file = 1;
    }
    buf = malloc(cap);
    if (buf == NULL) {
        if (close_file) fclose(f);
        snprintf(err, err_size, "out of memory");
        return -1;
    }
    for (;;) {
        size_t avail = cap - len - 1u;
        size_t n;
        if (avail == 0) {
            size_t ncap;
            char *grown;
            if (cap >= IBMILIB_MAX_SQL_FILE) {
                free(buf);
                if (close_file) fclose(f);
                snprintf(err, err_size, "SQL script exceeds 16 MiB limit");
                return -1;
            }
            ncap = cap * 2u;
            if (ncap > IBMILIB_MAX_SQL_FILE + 1u) {
                ncap = IBMILIB_MAX_SQL_FILE + 1u;
            }
            grown = realloc(buf, ncap);
            if (grown == NULL) {
                free(buf);
                if (close_file) fclose(f);
                snprintf(err, err_size, "out of memory");
                return -1;
            }
            buf = grown;
            cap = ncap;
            avail = cap - len - 1u;
        }
        n = fread(buf + len, 1, avail, f);
        len += n;
        if (n < avail) {
            if (ferror(f)) {
                free(buf);
                if (close_file) fclose(f);
                snprintf(err, err_size, "read failed on %s", path);
                return -1;
            }
            break;
        }
    }
    if (close_file && fclose(f) != 0) {
        free(buf);
        snprintf(err, err_size, "close failed on %s", path);
        return -1;
    }
    buf[len] = '\0';
    *out = buf;
    return 0;
}

static int cmd_runsql(int argc, char **argv)
{
    char *sql_text = NULL;
    size_t stmts_run = 0;
    char err[512];

    if (argc != 2) {
        fprintf(stderr, "usage: ibmilib runsql <lib_dir> <sql_file>\n");
        return 2;
    }
    err[0] = '\0';
    if (read_sql_text(argv[1], &sql_text, err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib runsql: %s\n", err);
        return 1;
    }
    if (ibmi_sql_exec_script(argv[0], sql_text, &stmts_run,
                             err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib runsql: %s\n",
                err[0] ? err : "SQL execution failed");
        free(sql_text);
        return 1;
    }
    free(sql_text);
    printf("RUNSQL: %zu statement(s) executed in %s\n", stmts_run, argv[0]);
    return 0;
}

static int cmd_pgload(int argc, char **argv)
{
    const char *conninfo;
    const char *schema;
    const char *src;
    IbmiPgClient *pg = NULL;
    IbmiObjInfo *objs = NULL;
    IbmiLibList libl;
    size_t total = 0, i;
    size_t tables_loaded = 0;
    uint64_t total_rows = 0;
    char err[512];

    if (argc != 3) {
        fprintf(stderr,
                "usage: ibmilib pgload <conninfo> <schema> <lib_dir_or_savf>\n");
        return 2;
    }
    conninfo = argv[0];
    schema = argv[1];
    src = argv[2];
    err[0] = '\0';

    if (list_all_objects(src, &objs, &total, err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib pgload: %s\n", err[0] ? err : "list failed");
        return 1;
    }
    ibmi_libl_init(&libl);
    if (ibmi_libl_add(&libl, src, err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib pgload: %s\n", err[0] ? err : "invalid library");
        free(objs);
        return 1;
    }
    if (ibmi_pg_connect(conninfo, &pg, err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib pgload: %s\n", err[0] ? err : "connect failed");
        ibmi_libl_free(&libl);
        free(objs);
        return 1;
    }

    for (i = 0; i < total; i++) {
        const IbmiObjInfo *o = &objs[i];
        IbmiStore *store = NULL;
        uint8_t *default_row = NULL;
        int is_native = 0;
        char path_out[512];
        uint64_t rows = 0;
        int rc;

        if (o->kind != IBMI_OBJ_FILE_PF) {
            continue;
        }
        path_out[0] = '\0';
        rc = ibmi_libl_load_db_file(&libl, NULL, o->name, IBMI_STORE_INPUT,
                                    &store, &default_row, &is_native,
                                    NULL, 0, path_out, sizeof(path_out),
                                    err, sizeof(err));
        free(default_row);
        if (rc != 0) {
            fprintf(stderr, "ibmilib pgload: failed to load PF %s: %s\n",
                    o->name, err[0] ? err : "not found");
            ibmi_pg_disconnect(pg);
            ibmi_libl_free(&libl);
            free(objs);
            return 1;
        }
        if (!is_native) {
            IbmiStoreStatus s_rc = ibmi_store_open(path_out, IBMI_STORE_INPUT,
                                                   &store, err, sizeof(err));
            if (s_rc != IBMI_STORE_OK) {
                fprintf(stderr, "ibmilib pgload: failed to open %s: %s\n",
                        path_out, err[0] ? err : ibmi_store_status_name(s_rc));
                ibmi_pg_disconnect(pg);
                ibmi_libl_free(&libl);
                free(objs);
                return 1;
            }
        }
        if (ibmi_pg_import_store(pg, schema, o->name, store, &rows,
                                 err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmilib pgload: import %s.%s failed: %s\n",
                    schema, o->name, err[0] ? err : "import error");
            (void)ibmi_store_close(store);
            ibmi_pg_disconnect(pg);
            ibmi_libl_free(&libl);
            free(objs);
            return 1;
        }
        (void)ibmi_store_close(store);
        printf("  %s.%s: %" PRIu64 " row(s)\n", schema, o->name, rows);
        tables_loaded++;
        total_rows += rows;
    }

    ibmi_pg_disconnect(pg);
    ibmi_libl_free(&libl);
    free(objs);
    printf("PGLOAD %s -> %s: %zu table(s), %" PRIu64 " row(s)\n",
           src, schema, tables_loaded, total_rows);
    return 0;
}

static int cmd_cl(int argc, char **argv)
{
    const char *lib_spec = NULL;
    const char *cl_cmd = NULL;
    const char *src_root = NULL;
    const char *pg_conn = NULL;
    const char *pg_schema = NULL;
    const char *cc_path = NULL;
    const char *inc_dir = NULL;
    int dry_run = 0;
    int i;
    IbmiJob job;
    IbmiBuildCtx bctx;
    IbmiBuildResult res;
    IbmiPgClient *pg = NULL;
    char err[512];
    int rc;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--src-root") == 0 && i + 1 < argc) {
            src_root = argv[++i];
        } else if (strcmp(argv[i], "--pg") == 0 && i + 1 < argc) {
            pg_conn = argv[++i];
        } else if (strcmp(argv[i], "--pg-schema") == 0 && i + 1 < argc) {
            pg_schema = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_path = argv[++i];
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            inc_dir = argv[++i];
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ibmilib cl: unknown option '%s'\n", argv[i]);
            return 2;
        } else if (lib_spec == NULL) {
            lib_spec = argv[i];
        } else if (cl_cmd == NULL) {
            cl_cmd = argv[i];
        } else {
            fprintf(stderr, "ibmilib cl: unexpected argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (lib_spec == NULL || cl_cmd == NULL) {
        fprintf(stderr,
                "usage: ibmilib cl [--src-root <dir>] [--pg <conninfo>] "
                "[--pg-schema <schema>] <lib_dir> \"<CL COMMAND>\"\n");
        return 2;
    }

    ibmi_job_init(&job);
    err[0] = '\0';

    /* Register <lib_dir> (creating directory if needed when bare path) */
    if (strchr(lib_spec, '=') != NULL) {
        const char *eq = strchr(lib_spec, '=');
        char lname[32];
        size_t llen = (size_t)(eq - lib_spec);
        if (ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmilib cl: %s\n", err[0] ? err : "invalid library");
            ibmi_job_free(&job);
            return 1;
        }
        if (llen > 0 && llen < sizeof(lname)) {
            memcpy(lname, lib_spec, llen);
            lname[llen] = '\0';
            ibmi_job_set_curlib(&job, lname);
        }
    } else {
        struct stat st;
        const char *slash = strrchr(lib_spec, '/');
        const char *base = (slash != NULL && slash[1] != '\0')
                         ? (slash + 1) : lib_spec;
        char lname[32];
        char full_spec[600];
        size_t k = 0;

        if (stat(lib_spec, &st) != 0) {
            if (mkdir(lib_spec, 0755) != 0 && errno != EEXIST) {
                fprintf(stderr, "ibmilib cl: cannot create %s: %s\n",
                        lib_spec, strerror(errno));
                ibmi_job_free(&job);
                return 1;
            }
        }
        while (base[k] != '\0' && base[k] != '/' && k + 1u < sizeof(lname)) {
            lname[k] = (char)toupper((unsigned char)base[k]);
            k++;
        }
        lname[k] = '\0';
        if (lname[0] != '\0' && strcmp(lname, ".") != 0 && strcmp(lname, "..") != 0
                && snprintf(full_spec, sizeof(full_spec), "%s=%s",
                            lname, lib_spec) < (int)sizeof(full_spec)) {
            if (ibmi_job_add_lib(&job, full_spec, err, sizeof(err)) != 0) {
                fprintf(stderr, "ibmilib cl: %s\n", err);
                ibmi_job_free(&job);
                return 1;
            }
            ibmi_job_set_curlib(&job, lname);
        } else if (ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmilib cl: %s\n", err);
            ibmi_job_free(&job);
            return 1;
        }
    }

    if (pg_conn != NULL && pg_conn[0] != '\0') {
        if (ibmi_pg_connect(pg_conn, &pg, err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmilib cl: PostgreSQL connect failed: %s\n",
                    err[0] ? err : "connect error");
            ibmi_job_free(&job);
            return 1;
        }
        ibmi_job_set_pg(&job, pg, pg_schema);
    }

    ibmi_build_ctx_init(&bctx, &job);
    bctx.src_root = src_root;
    bctx.cc_path = cc_path;
    bctx.include_dir = inc_dir;
    bctx.dry_run = dry_run;

    memset(&res, 0, sizeof(res));
    rc = ibmi_build_exec_cl(&bctx, cl_cmd, &res);

    if (res.summary[0] != '\0') {
        fprintf(rc == 0 ? stdout : stderr, "%s\n", res.summary);
    }
    for (i = 0; (size_t)i < res.diag_count; i++) {
        const IbmiBuildDiag *d = &res.diags[i];
        FILE *outf = (d->severity >= 20) ? stderr : stdout;
        if (d->file[0] != '\0' && d->line > 0) {
            fprintf(outf, "  [%s sev=%d] %s:%u: %s\n",
                    d->msgid, d->severity, d->file, d->line, d->text);
        } else {
            fprintf(outf, "  [%s sev=%d] %s\n",
                    d->msgid, d->severity, d->text);
        }
    }

    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
    return rc == 0 ? 0 : 1;
}

#define IBMILIB_CALL_MAX_ARGS 16u
#define IBMILIB_CALL_MAX_ARG_BYTES 65536u

static int parse_call_arg_spec(const char *spec, uint8_t **buf_out,
                               size_t *len_out, char *err, size_t err_size)
{
    size_t slen, i;
    uint8_t *buf;

    *buf_out = NULL;
    *len_out = 0u;
    if (spec == NULL) {
        snprintf(err, err_size, "NULL --arg value");
        return -1;
    }
    if (spec[0] == '@' && spec[1] != '\0') {
        FILE *f = fopen(spec + 1, "rb");
        long end;
        size_t flen;
        if (f == NULL) {
            snprintf(err, err_size, "cannot open --arg file '%s': %s",
                     spec + 1, strerror(errno));
            return -1;
        }
        if (fseek(f, 0, SEEK_END) != 0 || (end = ftell(f)) <= 0
                || fseek(f, 0, SEEK_SET) != 0) {
            fclose(f);
            snprintf(err, err_size, "--arg file '%s' is empty or unreadable", spec + 1);
            return -1;
        }
        flen = (size_t)end;
        if (flen > IBMILIB_CALL_MAX_ARG_BYTES) {
            fclose(f);
            snprintf(err, err_size, "--arg file '%s' exceeds %u bytes",
                     spec + 1, IBMILIB_CALL_MAX_ARG_BYTES);
            return -1;
        }
        buf = malloc(flen);
        if (buf == NULL || fread(buf, 1, flen, f) != flen) {
            free(buf);
            fclose(f);
            snprintf(err, err_size, "failed reading --arg file '%s'", spec + 1);
            return -1;
        }
        fclose(f);
        *buf_out = buf;
        *len_out = flen;
        return 0;
    }
    if ((spec[0] == 's' || spec[0] == 'S')
            && (spec[1] == 't' || spec[1] == 'T')
            && (spec[2] == 'r' || spec[2] == 'R')
            && spec[3] == ':') {
        const char *txt = spec + 4;
        slen = strlen(txt);
        if (slen == 0u || slen > IBMILIB_CALL_MAX_ARG_BYTES) {
            snprintf(err, err_size, "--arg str: must be 1..%u bytes",
                     IBMILIB_CALL_MAX_ARG_BYTES);
            return -1;
        }
        buf = malloc(slen + 1u);
        if (buf == NULL) {
            snprintf(err, err_size, "out of memory");
            return -1;
        }
        memcpy(buf, txt, slen);
        buf[slen] = '\0';
        *buf_out = buf;
        *len_out = slen;
        return 0;
    }
    slen = strlen(spec);
    if (slen == 0u || (slen & 1u) != 0u || slen > IBMILIB_CALL_MAX_ARG_BYTES * 2u) {
        snprintf(err, err_size, "--arg must be even hex digits (2..%u), str:TEXT, or @FILE",
                 IBMILIB_CALL_MAX_ARG_BYTES * 2u);
        return -1;
    }
    buf = malloc(slen / 2u + 1u);
    if (buf == NULL) {
        snprintf(err, err_size, "out of memory");
        return -1;
    }
    for (i = 0u; i < slen; i += 2u) {
        unsigned int bv = 0u;
        char hi = spec[i], lo = spec[i + 1u];
        int ok_hi = isxdigit((unsigned char)hi);
        int ok_lo = isxdigit((unsigned char)lo);
        if (!ok_hi || !ok_lo || sscanf(spec + i, "%2x", &bv) != 1) {
            free(buf);
            snprintf(err, err_size, "invalid hex in --arg '%s'", spec);
            return -1;
        }
        buf[i / 2u] = (uint8_t)bv;
    }
    buf[slen / 2u] = '\0';
    *buf_out = buf;
    *len_out = slen / 2u;
    return 0;
}

static void resolve_default_ppcrun(const char *explicit_path, char *out, size_t cap)
{
    const char *envp;
    out[0] = '\0';
    if (explicit_path != NULL && explicit_path[0] != '\0') {
        snprintf(out, cap, "%s", explicit_path);
        return;
    }
    envp = getenv("IBMI_PPCRUN");
    if (envp != NULL && envp[0] != '\0' && access(envp, X_OK) == 0) {
        snprintf(out, cap, "%s", envp);
        return;
    }
    if (g_argv0 != NULL) {
        const char *sl = strrchr(g_argv0, '/');
        if (sl != NULL && sl > g_argv0) {
            char cand[512];
            size_t dlen = (size_t)(sl - g_argv0);
            if (dlen + 8u < sizeof(cand)) {
                snprintf(cand, sizeof(cand), "%.*s/ppcrun", (int)dlen, g_argv0);
                if (access(cand, X_OK) == 0 && strlen(cand) < cap) {
                    memcpy(out, cand, strlen(cand) + 1u);
                    return;
                }
            }
        }
    }
    if (access("/usr/local/bin/ppcrun", X_OK) == 0) {
        snprintf(out, cap, "/usr/local/bin/ppcrun");
    }
}

static int cmd_call(int argc, char **argv)
{
    const char *libs[32];
    size_t n_libs = 0u;
    const char *curlib = NULL;
    const char *pg_conninfo = NULL;
    const char *pg_schema = NULL;
    const char *user = NULL;
    const char *ppcrun_opt = NULL;
    const char *timestamp = NULL;
    char ppcrun_buf[512];
    const char *pgm_spec = NULL;
    const char *arg_specs[IBMILIB_CALL_MAX_ARGS];
    size_t n_args = 0u;
    int print_args = 0;
    uint8_t *arg_bufs[IBMILIB_CALL_MAX_ARGS];
    IbmiCallArg call_args[IBMILIB_CALL_MAX_ARGS];
    IbmiJob job;
    IbmiPgClient *pg = NULL;
    char lib_buf[64], pgm_buf[256];
    const char *lib_hint = NULL;
    const char *pgm_name = NULL;
    char err[512];
    int i, rc = 1;
    size_t k;

    memset(arg_bufs, 0, sizeof(arg_bufs));
    memset(call_args, 0, sizeof(call_args));

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            if (n_libs >= sizeof(libs) / sizeof(libs[0])) {
                fprintf(stderr, "ibmilib call: too many --lib entries\n");
                return 2;
            }
            libs[n_libs++] = argv[++i];
        } else if (strcmp(argv[i], "--curlib") == 0 && i + 1 < argc) {
            curlib = argv[++i];
        } else if (strcmp(argv[i], "--pg") == 0 && i + 1 < argc) {
            pg_conninfo = argv[++i];
        } else if (strcmp(argv[i], "--pg-schema") == 0 && i + 1 < argc) {
            pg_schema = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            user = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            ppcrun_opt = argv[++i];
        } else if (strcmp(argv[i], "--timestamp") == 0 && i + 1 < argc) {
            timestamp = argv[++i];
        } else if (strcmp(argv[i], "--arg") == 0 && i + 1 < argc) {
            if (n_args >= IBMILIB_CALL_MAX_ARGS) {
                fprintf(stderr, "ibmilib call: too many --arg entries (max %u)\n",
                        IBMILIB_CALL_MAX_ARGS);
                return 2;
            }
            arg_specs[n_args++] = argv[++i];
        } else if (strcmp(argv[i], "--print-args") == 0) {
            print_args = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ibmilib call: unknown option '%s'\n", argv[i]);
            return 2;
        } else if (pgm_spec == NULL) {
            pgm_spec = argv[i];
        } else {
            fprintf(stderr, "ibmilib call: unexpected argument '%s'\n", argv[i]);
            return 2;
        }
    }

    if (pgm_spec == NULL || pgm_spec[0] == '\0') {
        fprintf(stderr, "usage: ibmilib call --lib LIB=DIR [--curlib LIB] [LIB/]PGM "
                "[--arg HEX|str:TEXT|@FILE]* [--print-args]\n");
        return 2;
    }

    for (k = 0u; k < n_args; k++) {
        size_t alen = 0u;
        err[0] = '\0';
        if (parse_call_arg_spec(arg_specs[k], &arg_bufs[k], &alen,
                                err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmilib call: %s\n", err);
            for (k = 0u; k < IBMILIB_CALL_MAX_ARGS; k++) free(arg_bufs[k]);
            return 2;
        }
        call_args[k].ptr = arg_bufs[k];
        call_args[k].size = alen;
        call_args[k].flags = IBMI_ARG_INOUT;
    }

    ibmi_job_init(&job);
    resolve_default_ppcrun(ppcrun_opt, ppcrun_buf, sizeof(ppcrun_buf));
    if (ppcrun_buf[0] != '\0') {
        ibmi_job_set_ppcrun(&job, ppcrun_buf);
    }
    if (timestamp != NULL && timestamp[0] != '\0') {
        ibmi_job_set_timestamp(&job, timestamp);
    }
    if (user != NULL && user[0] != '\0') {
        snprintf(job.user, sizeof(job.user), "%s", user);
    }

    for (k = 0u; k < n_libs; k++) {
        const char *eq = strchr(libs[k], '=');
        char lname[32];
        size_t ll;
        if (eq == NULL || eq == libs[k] || eq[1] == '\0') {
            fprintf(stderr, "ibmilib call: --lib must be LIB=DIR (got '%s')\n", libs[k]);
            rc = 2;
            goto done;
        }
        ll = (size_t)(eq - libs[k]);
        if (ll >= sizeof(lname)) {
            fprintf(stderr, "ibmilib call: library name too long in '%s'\n", libs[k]);
            rc = 2;
            goto done;
        }
        memcpy(lname, libs[k], ll);
        lname[ll] = '\0';
        err[0] = '\0';
        if (ibmi_job_add_lib(&job, libs[k], err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmilib call: %s\n", err[0] ? err : "failed adding library");
            goto done;
        }
        if (curlib == NULL && k == 0u) {
            ibmi_job_set_curlib(&job, lname);
        }
    }
    if (curlib != NULL && curlib[0] != '\0') {
        ibmi_job_set_curlib(&job, curlib);
    }

    if (pg_conninfo != NULL) {
        err[0] = '\0';
        if (ibmi_pg_connect(pg_conninfo, &pg, err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmilib call: PG connect failed: %s\n", err);
            goto done;
        }
        ibmi_job_set_pg(&job, pg, pg_schema);
    }

    /* Split LIB/PGM unless pgm_spec is a direct .so filesystem path */
    {
        const char *slash = strchr(pgm_spec, '/');
        int is_path = (strstr(pgm_spec, ".so") != NULL || pgm_spec[0] == '/'
                       || pgm_spec[0] == '.');
        if (!is_path && slash != NULL && slash != pgm_spec && slash[1] != '\0') {
            size_t ll = (size_t)(slash - pgm_spec);
            if (ll >= sizeof(lib_buf)) ll = sizeof(lib_buf) - 1u;
            memcpy(lib_buf, pgm_spec, ll);
            lib_buf[ll] = '\0';
            snprintf(pgm_buf, sizeof(pgm_buf), "%s", slash + 1);
            lib_hint = lib_buf;
            pgm_name = pgm_buf;
        } else {
            pgm_name = pgm_spec;
        }
    }

    err[0] = '\0';
    if (ibmi_job_call_native(&job, lib_hint, pgm_name,
                             n_args > 0u ? call_args : NULL, n_args,
                             err, sizeof(err)) != 0) {
        fprintf(stderr, "ibmilib call: %s\n", err[0] ? err : "native call failed");
        goto done;
    }

    if (print_args) {
        for (k = 0u; k < n_args; k++) {
            size_t bi;
            printf("arg[%zu]=", k);
            for (bi = 0u; bi < call_args[k].size; bi++) {
                printf("%02x", (unsigned)arg_bufs[k][bi]);
            }
            putchar('\n');
        }
    }
    rc = 0;

done:
    ibmi_job_free(&job);
    ibmi_pg_disconnect(pg);
    for (k = 0u; k < IBMILIB_CALL_MAX_ARGS; k++) {
        free(arg_bufs[k]);
    }
    return rc;
}

static int diff_copy_file(const char *src, const char *dst)
{
    int in_fd = open(src, O_RDONLY);
    int out_fd;
    char buf[8192];
    ssize_t n;
    struct stat st;
    if (in_fd < 0) return -1;
    if (fstat(in_fd, &st) != 0) { close(in_fd); return -1; }
    out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, st.st_mode & 0777u);
    if (out_fd < 0) { close(in_fd); return -1; }
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out_fd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                close(in_fd); close(out_fd); return -1;
            }
            off += w;
        }
    }
    close(in_fd);
    return close(out_fd) == 0 && n == 0 ? 0 : -1;
}

static int diff_copy_tree(const char *src, const char *dst, int depth)
{
    struct stat lst;
    if (depth > 16) return -1;
    if (lstat(src, &lst) != 0) return -1;
    if (S_ISLNK(lst.st_mode)) {
        char target[1024];
        ssize_t tl = readlink(src, target, sizeof(target) - 1u);
        if (tl < 0) return -1;
        target[tl] = '\0';
        return symlink(target, dst);
    }
    if (S_ISREG(lst.st_mode)) {
        return diff_copy_file(src, dst);
    }
    if (S_ISDIR(lst.st_mode)) {
        DIR *d;
        struct dirent *de;
        if (mkdir(dst, 0755) != 0 && errno != EEXIST) return -1;
        d = opendir(src);
        if (d == NULL) return -1;
        while ((de = readdir(d)) != NULL) {
            char sp[1024], dp[1024];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (snprintf(sp, sizeof(sp), "%s/%s", src, de->d_name) >= (int)sizeof(sp)
                    || snprintf(dp, sizeof(dp), "%s/%s", dst, de->d_name) >= (int)sizeof(dp)) {
                closedir(d);
                return -1;
            }
            if (diff_copy_tree(sp, dp, depth + 1) != 0) {
                closedir(d);
                return -1;
            }
        }
        closedir(d);
        return 0;
    }
    return 0;
}

static void diff_rm_tree(const char *path, int depth)
{
    struct stat lst;
    if (depth > 16 || path == NULL || path[0] == '\0') return;
    if (lstat(path, &lst) != 0) return;
    if (S_ISDIR(lst.st_mode)) {
        DIR *d = opendir(path);
        if (d != NULL) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                char child[1024];
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) < (int)sizeof(child)) {
                    diff_rm_tree(child, depth + 1);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int diff_is_store_dir(const char *path)
{
    char mf[1100];
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    if (snprintf(mf, sizeof(mf), "%s/manifest.json", path) >= (int)sizeof(mf)) return 0;
    return access(mf, R_OK) == 0 ? 1 : 0;
}

static int diff_eq_ci(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static void diff_unlink_pgm_so_ci(const char *lib_dir, const char *pgm_name)
{
    char want[300];
    DIR *d;
    struct dirent *de;
    if (snprintf(want, sizeof(want), "%s.pgm.so", pgm_name) >= (int)sizeof(want)) return;
    d = opendir(lib_dir);
    if (d == NULL) return;
    while ((de = readdir(d)) != NULL) {
        if (diff_eq_ci(de->d_name, want)) {
            char full[1024];
            if (snprintf(full, sizeof(full), "%s/%s", lib_dir, de->d_name) < (int)sizeof(full)) {
                (void)unlink(full);
            }
        }
    }
    closedir(d);
}

static int diff_compare_pf_dirs(const char *lib_name, const char *dir_a, const char *dir_b)
{
    DIR *d = opendir(dir_a);
    struct dirent *de;
    int diffs = 0;
    if (d != NULL) {
        while ((de = readdir(d)) != NULL) {
            size_t nl = strlen(de->d_name);
            char pa[1024], pb[1024], err[256];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (snprintf(pa, sizeof(pa), "%s/%s", dir_a, de->d_name) >= (int)sizeof(pa)
                    || snprintf(pb, sizeof(pb), "%s/%s", dir_b, de->d_name) >= (int)sizeof(pb)) {
                continue;
            }
            if (diff_is_store_dir(pa)) {
                IbmiStore *sa = NULL, *sb = NULL;
                uint64_t ca = 0u, cb = 0u, r;
                if (!diff_is_store_dir(pb)) {
                    printf("DIFF pf %s/%s: present in native_so, missing in ppcrun\n",
                           lib_name, de->d_name);
                    diffs++;
                    continue;
                }
                if (ibmi_store_open(pa, IBMI_STORE_INPUT, &sa, err, sizeof(err)) != IBMI_STORE_OK
                        || ibmi_store_open(pb, IBMI_STORE_INPUT, &sb, err, sizeof(err)) != IBMI_STORE_OK) {
                    printf("DIFF pf %s/%s: store open failed (%s)\n", lib_name, de->d_name, err);
                    diffs++;
                    if (sa) ibmi_store_close(sa);
                    if (sb) ibmi_store_close(sb);
                    continue;
                }
                ca = ibmi_store_record_count(sa);
                cb = ibmi_store_record_count(sb);
                if (ca != cb) {
                    printf("DIFF pf %s/%s: record_count native_so=%" PRIu64 " vs ppcrun=%" PRIu64 "\n",
                           lib_name, de->d_name, ca, cb);
                    diffs++;
                } else {
                    const IbmiStoreLayout *la = ibmi_store_layout(sa);
                    uint32_t rlen = la ? la->record_length : 0u;
                    uint8_t *ra = rlen ? (uint8_t *)malloc(rlen) : NULL;
                    uint8_t *rb = rlen ? (uint8_t *)malloc(rlen) : NULL;
                    for (r = 0u; r < ca && ra && rb; r++) {
                        IbmiStoreStatus sta = ibmi_store_read(sa, ra, rlen, NULL);
                        IbmiStoreStatus stb = ibmi_store_read(sb, rb, rlen, NULL);
                        if (sta != stb || (sta == IBMI_STORE_OK && memcmp(ra, rb, rlen) != 0)) {
                            printf("DIFF pf %s/%s row %" PRIu64 ": record bytes differ (len=%u)\n",
                                   lib_name, de->d_name, r + 1u, rlen);
                            diffs++;
                            break;
                        }
                    }
                    free(ra);
                    free(rb);
                }
                ibmi_store_close(sa);
                ibmi_store_close(sb);
            } else if (nl > 7u && strcmp(de->d_name + nl - 7u, ".dtaara") == 0) {
                FILE *fa = fopen(pa, "rb");
                FILE *fb = fopen(pb, "rb");
                if (fa != NULL && fb == NULL) {
                    printf("DIFF dtaara %s/%s: present in native_so, missing in ppcrun\n",
                           lib_name, de->d_name);
                    diffs++;
                } else if (fa != NULL && fb != NULL) {
                    char ba[4096], bb[4096];
                    size_t na = fread(ba, 1u, sizeof(ba), fa);
                    size_t nb = fread(bb, 1u, sizeof(bb), fb);
                    if (na != nb || memcmp(ba, bb, na) != 0) {
                        printf("DIFF dtaara %s/%s: bytes differ (native_so=%zuB vs ppcrun=%zuB)\n",
                               lib_name, de->d_name, na, nb);
                        diffs++;
                    }
                }
                if (fa) fclose(fa);
                if (fb) fclose(fb);
            }
        }
        closedir(d);
    }
    d = opendir(dir_b);
    if (d != NULL) {
        while ((de = readdir(d)) != NULL) {
            size_t nl = strlen(de->d_name);
            char pa[1024], pb[1024];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (snprintf(pa, sizeof(pa), "%s/%s", dir_a, de->d_name) >= (int)sizeof(pa)
                    || snprintf(pb, sizeof(pb), "%s/%s", dir_b, de->d_name) >= (int)sizeof(pb)) {
                continue;
            }
            if (diff_is_store_dir(pb) && !diff_is_store_dir(pa)) {
                printf("DIFF pf %s/%s: missing in native_so, present in ppcrun\n",
                       lib_name, de->d_name);
                diffs++;
            } else if (nl > 7u && strcmp(de->d_name + nl - 7u, ".dtaara") == 0
                    && access(pa, F_OK) != 0) {
                printf("DIFF dtaara %s/%s: missing in native_so, present in ppcrun\n",
                       lib_name, de->d_name);
                diffs++;
            }
        }
        closedir(d);
    }
    return diffs;
}

static void diff_print_hex(const uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0u; i < len; i++) printf("%02x", (unsigned)buf[i]);
}

static int cmd_diff(int argc, char **argv)
{
    const char *libs[32];
    size_t n_libs = 0u;
    const char *curlib = NULL;
    const char *user = "QUSER";
    const char *timestamp = "2026-01-15-12.00.00.000000";
    const char *ppcrun_opt = NULL;
    const char *ref_json_path = NULL;
    const char *pgm_spec = NULL;
    const char *arg_specs[IBMILIB_CALL_MAX_ARGS];
    size_t n_args = 0u;
    char ppcrun_buf[512];
    char lib_names[32][32];
    char lib_src_paths[32][512];
    int lib_is_dir[32];
    char tmp_so[512], tmp_ppc[512];
    char so_lib_specs[32][600], ppc_lib_specs[32][600];
    uint8_t *args_so_buf[IBMILIB_CALL_MAX_ARGS];
    uint8_t *args_ppc_buf[IBMILIB_CALL_MAX_ARGS];
    int arg_is_str[IBMILIB_CALL_MAX_ARGS];
    IbmiCallArg cargs_so[IBMILIB_CALL_MAX_ARGS];
    IbmiCallArg cargs_ppc[IBMILIB_CALL_MAX_ARGS];
    IbmiJob job_so, job_ppc;
    char lib_buf[64], pgm_buf[256];
    const char *lib_hint = NULL, *pgm_name = NULL;
    char err_so[512], err_ppc[512];
    int rc_so = -1, rc_ppc = -1;
    int diffs = 0, i, exit_rc = 1;
    size_t k;
    const char *tmp_base = getenv("TMPDIR");

    memset(args_so_buf, 0, sizeof(args_so_buf));
    memset(args_ppc_buf, 0, sizeof(args_ppc_buf));
    memset(arg_is_str, 0, sizeof(arg_is_str));
    memset(cargs_so, 0, sizeof(cargs_so));
    memset(cargs_ppc, 0, sizeof(cargs_ppc));
    memset(lib_is_dir, 0, sizeof(lib_is_dir));
    tmp_so[0] = '\0';
    tmp_ppc[0] = '\0';
    if (tmp_base == NULL || tmp_base[0] == '\0') tmp_base = "/tmp";

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            if (n_libs >= 32u) { fprintf(stderr, "ibmilib diff: too many --lib entries\n"); return 2; }
            libs[n_libs++] = argv[++i];
        } else if (strcmp(argv[i], "--curlib") == 0 && i + 1 < argc) {
            curlib = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            user = argv[++i];
        } else if (strcmp(argv[i], "--timestamp") == 0 && i + 1 < argc) {
            timestamp = argv[++i];
        } else if (strcmp(argv[i], "--ppcrun") == 0 && i + 1 < argc) {
            ppcrun_opt = argv[++i];
        } else if (strcmp(argv[i], "--ref") == 0 && i + 1 < argc) {
            ref_json_path = argv[++i];
        } else if (strcmp(argv[i], "--arg") == 0 && i + 1 < argc) {
            if (n_args >= IBMILIB_CALL_MAX_ARGS) { fprintf(stderr, "ibmilib diff: too many --arg entries\n"); return 2; }
            arg_specs[n_args++] = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ibmilib diff: unknown option '%s'\n", argv[i]);
            return 2;
        } else if (pgm_spec == NULL) {
            pgm_spec = argv[i];
        } else {
            fprintf(stderr, "ibmilib diff: unexpected argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (pgm_spec == NULL || n_libs == 0u) {
        fprintf(stderr, "usage: ibmilib diff --lib LIB=DIR [--curlib LIB] [--ppcrun PATH] "
                "[--timestamp ISO26] [--ref SNAPSHOT.json] [--arg HEX|str:TEXT|@FILE]* [LIB/]PGM\n");
        return 2;
    }

    resolve_default_ppcrun(ppcrun_opt, ppcrun_buf, sizeof(ppcrun_buf));
    if (ppcrun_buf[0] == '\0' || access(ppcrun_buf, X_OK) != 0) {
        fprintf(stderr, "ibmilib diff: ppcrun executable not found (pass --ppcrun PATH)\n");
        return 2;
    }

    for (k = 0u; k < n_args; k++) {
        size_t alen = 0u;
        err_so[0] = '\0';
        if (parse_call_arg_spec(arg_specs[k], &args_so_buf[k], &alen, err_so, sizeof(err_so)) != 0) {
            fprintf(stderr, "ibmilib diff: %s\n", err_so);
            goto cleanup;
        }
        args_ppc_buf[k] = (uint8_t *)malloc(alen > 0u ? alen : 1u);
        if (args_ppc_buf[k] == NULL) goto cleanup;
        arg_is_str[k] = (strncmp(arg_specs[k], "str:", 4u) == 0) ? 1 : 0;
        if (alen > 0u) {
            if (arg_is_str[k]) {
                size_t bi;
                for (bi = 0u; bi < alen; bi++) {
                    uint8_t eb = ibmi_latin1_to_cp037[args_so_buf[k][bi]];
                    args_ppc_buf[k][bi] = eb ? eb : 0x40u;
                }
            } else {
                memcpy(args_ppc_buf[k], args_so_buf[k], alen);
            }
        }
        cargs_so[k].ptr = args_so_buf[k];   cargs_so[k].size = alen;  cargs_so[k].flags = IBMI_ARG_INOUT;
        cargs_ppc[k].ptr = args_ppc_buf[k]; cargs_ppc[k].size = alen; cargs_ppc[k].flags = IBMI_ARG_INOUT;
    }

    snprintf(tmp_so, sizeof(tmp_so), "%s/ibmilib_diff_so_XXXXXX", tmp_base);
    snprintf(tmp_ppc, sizeof(tmp_ppc), "%s/ibmilib_diff_ppc_XXXXXX", tmp_base);
    if (mkdtemp(tmp_so) == NULL || mkdtemp(tmp_ppc) == NULL) {
        fprintf(stderr, "ibmilib diff: mkdtemp failed: %s\n", strerror(errno));
        goto cleanup;
    }

    for (k = 0u; k < n_libs; k++) {
        const char *eq = strchr(libs[k], '=');
        struct stat st;
        if (eq == NULL || eq == libs[k] || eq[1] == '\0') {
            fprintf(stderr, "ibmilib diff: --lib must be LIB=DIR|SAVF (got '%s')\n", libs[k]);
            exit_rc = 2;
            goto cleanup;
        }
        snprintf(lib_names[k], sizeof(lib_names[k]), "%.*s", (int)(eq - libs[k]), libs[k]);
        snprintf(lib_src_paths[k], sizeof(lib_src_paths[k]), "%s", eq + 1);
        if (stat(lib_src_paths[k], &st) == 0 && S_ISDIR(st.st_mode)) {
            char dst_a[640], dst_b[640];
            lib_is_dir[k] = 1;
            if (snprintf(dst_a, sizeof(dst_a), "%s/%s", tmp_so, lib_names[k]) >= (int)sizeof(dst_a)
                    || snprintf(dst_b, sizeof(dst_b), "%s/%s", tmp_ppc, lib_names[k]) >= (int)sizeof(dst_b)
                    || diff_copy_tree(lib_src_paths[k], dst_a, 0) != 0
                    || diff_copy_tree(lib_src_paths[k], dst_b, 0) != 0) {
                fprintf(stderr, "ibmilib diff: failed copying library '%s'\n", lib_src_paths[k]);
                goto cleanup;
            }
            if (snprintf(so_lib_specs[k], sizeof(so_lib_specs[k]), "%s=%s", lib_names[k], dst_a) >= (int)sizeof(so_lib_specs[k])
                    || snprintf(ppc_lib_specs[k], sizeof(ppc_lib_specs[k]), "%s=%s", lib_names[k], dst_b) >= (int)sizeof(ppc_lib_specs[k])) {
                fprintf(stderr, "ibmilib diff: library path too long\n");
                goto cleanup;
            }
        } else {
            if (snprintf(so_lib_specs[k], sizeof(so_lib_specs[k]), "%s=%s", lib_names[k], lib_src_paths[k]) >= (int)sizeof(so_lib_specs[k])
                    || snprintf(ppc_lib_specs[k], sizeof(ppc_lib_specs[k]), "%s=%s", lib_names[k], lib_src_paths[k]) >= (int)sizeof(ppc_lib_specs[k])) {
                fprintf(stderr, "ibmilib diff: library path too long\n");
                goto cleanup;
            }
        }
    }

    {
        const char *slash = strchr(pgm_spec, '/');
        if (slash != NULL && slash != pgm_spec && slash[1] != '\0') {
            size_t ll = (size_t)(slash - pgm_spec);
            if (ll >= sizeof(lib_buf)) ll = sizeof(lib_buf) - 1u;
            memcpy(lib_buf, pgm_spec, ll);
            lib_buf[ll] = '\0';
            snprintf(pgm_buf, sizeof(pgm_buf), "%s", slash + 1);
            lib_hint = lib_buf;
            pgm_name = pgm_buf;
        } else {
            pgm_name = pgm_spec;
        }
    }

    ibmi_job_init(&job_so);
    ibmi_job_set_user(&job_so, user);
    ibmi_job_set_timestamp(&job_so, timestamp);
    for (k = 0u; k < n_libs; k++) {
        if (ibmi_job_add_lib(&job_so, so_lib_specs[k], err_so, sizeof(err_so)) != 0) {
            fprintf(stderr, "ibmilib diff (native .so): %s\n", err_so);
            ibmi_job_free(&job_so);
            goto cleanup;
        }
    }
    ibmi_job_set_curlib(&job_so, curlib ? curlib : lib_names[0]);
    err_so[0] = '\0';
    rc_so = ibmi_job_call_native(&job_so, lib_hint, pgm_name,
                                 n_args > 0u ? cargs_so : NULL, n_args,
                                 err_so, sizeof(err_so));
    ibmi_job_free(&job_so);

    ibmi_job_init(&job_ppc);
    ibmi_job_set_user(&job_ppc, user);
    ibmi_job_set_timestamp(&job_ppc, timestamp);
    ibmi_job_set_ppcrun(&job_ppc, ppcrun_buf);
    for (k = 0u; k < n_libs; k++) {
        if (lib_is_dir[k]) {
            char lib_dir[640];
            if (snprintf(lib_dir, sizeof(lib_dir), "%s/%s", tmp_ppc, lib_names[k]) < (int)sizeof(lib_dir)) {
                diff_unlink_pgm_so_ci(lib_dir, pgm_name);
            }
        }
        if (ibmi_job_add_lib(&job_ppc, ppc_lib_specs[k], err_ppc, sizeof(err_ppc)) != 0) {
            fprintf(stderr, "ibmilib diff (ppcrun): %s\n", err_ppc);
            ibmi_job_free(&job_ppc);
            goto cleanup;
        }
    }
    ibmi_job_set_curlib(&job_ppc, curlib ? curlib : lib_names[0]);
    err_ppc[0] = '\0';
    rc_ppc = ibmi_job_call_native(&job_ppc, lib_hint, pgm_name,
                                  n_args > 0u ? cargs_ppc : NULL, n_args,
                                  err_ppc, sizeof(err_ppc));
    ibmi_job_free(&job_ppc);
    if (rc_ppc == 0) {
        for (k = 0u; k < n_args; k++) {
            if (arg_is_str[k] && cargs_ppc[k].size > 0u && args_ppc_buf[k] != NULL) {
                size_t bi;
                for (bi = 0u; bi < cargs_ppc[k].size; bi++) {
                    uint32_t cp = ibmi_cp037[args_ppc_buf[k][bi]];
                    args_ppc_buf[k][bi] = (cp >= 0x20u && cp <= 0x7Eu) ? (uint8_t)cp : (uint8_t)' ';
                }
            }
        }
    }

    if (rc_so != 0 || rc_ppc != 0) {
        if ((rc_so == 0) != (rc_ppc == 0)) {
            printf("DIFF rc: native_so=%d (%s) vs ppcrun=%d (%s)\n",
                   rc_so, err_so, rc_ppc, err_ppc);
        } else {
            printf("DIFF rc: both engines failed (native_so=%d: %s | ppcrun=%d: %s)\n",
                   rc_so, err_so, rc_ppc, err_ppc);
        }
        diffs++;
    }
    for (k = 0u; k < n_args; k++) {
        if (cargs_so[k].size != cargs_ppc[k].size
                || (cargs_so[k].size > 0u
                    && memcmp(args_so_buf[k], args_ppc_buf[k], cargs_so[k].size) != 0)) {
            printf("DIFF arg[%zu]:\n  native_so=", k);
            diff_print_hex(args_so_buf[k], cargs_so[k].size);
            printf("\n  ppcrun   =");
            diff_print_hex(args_ppc_buf[k], cargs_ppc[k].size);
            putchar('\n');
            diffs++;
        }
    }
    for (k = 0u; k < n_libs; k++) {
        if (lib_is_dir[k]) {
            char da[640], db[640];
            if (snprintf(da, sizeof(da), "%s/%s", tmp_so, lib_names[k]) < (int)sizeof(da)
                    && snprintf(db, sizeof(db), "%s/%s", tmp_ppc, lib_names[k]) < (int)sizeof(db)) {
                diffs += diff_compare_pf_dirs(lib_names[k], da, db);
            }
        }
    }

    if (ref_json_path != NULL && ref_json_path[0] != '\0') {
        FILE *rfp = fopen(ref_json_path, "rb");
        if (rfp == NULL) {
            printf("DIFF ref: cannot open %s: %s\n", ref_json_path, strerror(errno));
            diffs++;
        } else {
            char jerr[256];
            char *jbuf = NULL;
            long rsz;
            if (fseek(rfp, 0, SEEK_END) == 0 && (rsz = ftell(rfp)) >= 0 && rsz <= 1024 * 1024) {
                rewind(rfp);
                jbuf = (char *)malloc((size_t)rsz + 1u);
                if (jbuf != NULL) {
                    size_t rn = fread(jbuf, 1u, (size_t)rsz, rfp);
                    jbuf[rn] = '\0';
                    Json *ref = json_parse(jbuf, rn, jerr, sizeof(jerr));
                    if (ref == NULL) {
                        printf("DIFF ref: cannot parse %s: %s\n", ref_json_path, jerr);
                        diffs++;
                    } else {
                        const Json *jrc = json_object_get(ref, "rc");
                        const Json *jargs = json_object_get(ref, "args");
                        if (jrc != NULL && json_type(jrc) == JSON_NUMBER) {
                            int want_ok = (json_number(jrc) == 0);
                            if ((rc_so == 0) != want_ok || (rc_ppc == 0) != want_ok) {
                                printf("DIFF ref rc: expected=%" PRId64 " native_so=%d ppcrun=%d\n",
                                       json_number(jrc), rc_so, rc_ppc);
                                diffs++;
                            }
                        }
                        if (jargs != NULL && json_type(jargs) == JSON_ARRAY) {
                            size_t acnt = json_array_size(jargs);
                            for (k = 0u; k < acnt && k < n_args; k++) {
                                const Json *it = json_array_get(jargs, k);
                                if (it != NULL && json_type(it) == JSON_STRING) {
                                    uint8_t *rb = NULL;
                                    size_t rl = 0u;
                                    if (parse_call_arg_spec(json_string(it), &rb, &rl, jerr, sizeof(jerr)) == 0) {
                                        if (rl != cargs_so[k].size || memcmp(rb, args_so_buf[k], rl) != 0) {
                                            printf("DIFF ref arg[%zu] vs native_so\n", k);
                                            diffs++;
                                        }
                                        if (rl != cargs_ppc[k].size || memcmp(rb, args_ppc_buf[k], rl) != 0) {
                                            printf("DIFF ref arg[%zu] vs ppcrun\n", k);
                                            diffs++;
                                        }
                                        free(rb);
                                    }
                                }
                            }
                        }
                        json_free(ref);
                    }
                    free(jbuf);
                }
            }
            fclose(rfp);
        }
    }

    if (diffs == 0) {
        printf("DIFF PASS: %s (rc_so=%d rc_ppc=%d args=%zu timestamp=%s)\n",
               pgm_spec, rc_so, rc_ppc, n_args, timestamp);
        exit_rc = 0;
    } else {
        printf("DIFF FAIL: %s (%d difference(s))\n", pgm_spec, diffs);
        exit_rc = 1;
    }

cleanup:
    if (tmp_so[0] != '\0') diff_rm_tree(tmp_so, 0);
    if (tmp_ppc[0] != '\0') diff_rm_tree(tmp_ppc, 0);
    for (k = 0u; k < IBMILIB_CALL_MAX_ARGS; k++) {
        free(args_so_buf[k]);
        free(args_ppc_buf[k]);
    }
    return exit_rc;
}

static const IbmiLibCmdSpec ibmilib_commands[] = {
    { "rstlib", "ibmilib rstlib <savf> <dest_dir>",                        cmd_rstlib },
    { "wrkobj", "ibmilib wrkobj <lib_dir_or_savf>",                        cmd_wrkobj },
    { "runsql", "ibmilib runsql <lib_dir> <sql_file>",                     cmd_runsql },
    { "pgload", "ibmilib pgload <conninfo> <schema> <lib_dir_or_savf>",    cmd_pgload },
    { "cl",     "ibmilib cl [--src-root <dir>] [--pg <conninfo>] [--pg-schema <schema>] <lib_dir> \"<CL COMMAND>\"", cmd_cl },
    { "call",   "ibmilib call --lib LIB=DIR [--curlib LIB] [--ppcrun PATH] [LIB/]PGM [--arg HEX|str:TEXT|@FILE]* [--print-args]", cmd_call },
    { "diff",   "ibmilib diff --lib LIB=DIR [--curlib LIB] [--ppcrun PATH] [--timestamp ISO26] [--ref SNAPSHOT.json] [--arg HEX|str:TEXT|@FILE]* [LIB/]PGM", cmd_diff },
};

int main(int argc, char **argv)
{
    size_t i;

    g_argv0 = (argc > 0) ? argv[0] : NULL;

    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage(stdout);
        return 0;
    }
    for (i = 0; i < sizeof(ibmilib_commands) / sizeof(ibmilib_commands[0]); i++) {
        if (strcmp(argv[1], ibmilib_commands[i].name) == 0) {
            return ibmilib_commands[i].fn(argc - 2, argv + 2);
        }
    }
    fprintf(stderr, "ibmilib: unknown subcommand '%s'\n", argv[1]);
    print_usage(stderr);
    return 2;
}
