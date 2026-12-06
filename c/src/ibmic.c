/* Standalone Linux-Native IBM i RPGLE / SQLRPGLE Compiler CLI (`ibmic`).
 *
 * 3-stage pipeline: RPGLE/SQLRPGLE -> Typed IBM i Mid-IR -> C11 (+ #line) -> cc -> .so/.o
 *
 * Pure C11, stateless, ZERO PowerPC-AS symbols, ZERO system()/popen().
 */
#define _POSIX_C_SOURCE 200809L

#include "ibmi_build.h"
#include "ibmi_ir.h"
#include "ibmi_job.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static void print_usage(FILE *out)
{
    fputs(
        "Usage: ibmic [options] <source.rpgle|source.sqlrpgle|source.clle>\n"
        "Options:\n"
        "  --mode rpg|sqlrpg|clle Select language mode (default: auto from extension)\n"
        "  --sql                 Enable embedded EXEC SQL (alias for --mode sqlrpg)\n"
        "  -o, --out <path>      Output path (.pgm.so, .srvpgm.so, .module.o, .c, or .ir)\n"
        "  --emit-ir             Dump Typed IBM i Mid-IR (to stdout or --out)\n"
        "  --emit-c              Emit structured C11 with #line (to stdout or --out)\n"
        "  --module              Compile to relocatable object (.module.o)\n"
        "  --srvpgm              Compile to service program (.srvpgm.so)\n"
        "  --lib-dir <dir>       Add library directory/SAVF to *LIBL (repeatable)\n"
        "  --src-root <dir>      Base directory for /copy and /include lookup\n"
        "  --cc <path>           C compiler binary (default: $IBMI_CC or cc)\n"
        "  --include-dir <dir>   Directory containing ibmi_*.h headers\n"
        "  --bndsrvpgm <path>    Bind service program .so (repeatable)\n"
        "  --allow-unsupported   Warn instead of error on legacy unimplemented RPG stubs\n"
        "  -h, --help            Show this help message\n",
        out);
}

static int eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return 0;
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int ends_with_ci(const char *s, const char *suffix)
{
    size_t sl = strlen(s), sufl = strlen(suffix);
    if (sl < sufl) return 0;
    return eq_ci(s + (sl - sufl), suffix);
}

static int dir_exists(const char *path)
{
    struct stat st;
    return path != NULL && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int read_text_file(const char *path, char **out_buf)
{
    FILE *fp = fopen(path, "rb");
    long sz;
    char *buf;
    size_t n;
    if (fp == NULL) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    sz = ftell(fp);
    if (sz < 0 || sz > 32 * 1024 * 1024) { fclose(fp); return -1; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    buf = (char *)malloc((size_t)sz + 1u);
    if (buf == NULL) { fclose(fp); return -1; }
    n = fread(buf, 1u, (size_t)sz, fp);
    fclose(fp);
    buf[n] = '\0';
    *out_buf = buf;
    return 0;
}

static int write_text_file(const char *path, const char *data, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) return -1;
    if (len > 0u && fwrite(data, 1u, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int run_cc(char *const argv[])
{
    IbmiSafeSpawn sp;
    pid_t pid;
    int status = 0;
    if (ibmi_safe_spawn_prepare(argv[0], &sp) != 0) return -1;
    pid = fork();
    if (pid < 0) {
        ibmi_safe_spawn_free(&sp);
        return -1;
    }
    if (pid == 0) {
        ibmi_safe_spawn_close_fds_from(3, sp.max_fd);
        execve(sp.exe_path, argv, sp.envp);
        _exit(127);
    }
    ibmi_safe_spawn_free(&sp);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static void derive_default_out(const char *src_path, int is_module, int is_srvpgm,
                               char *out, size_t cap)
{
    const char *base = strrchr(src_path, '/');
    const char *dot;
    char stem[256];
    size_t slen;
    base = (base != NULL) ? base + 1 : src_path;
    dot = strchr(base, '.');
    slen = (dot != NULL) ? (size_t)(dot - base) : strlen(base);
    if (slen >= sizeof(stem)) slen = sizeof(stem) - 1u;
    memcpy(stem, base, slen);
    stem[slen] = '\0';
    snprintf(out, cap, "%s%s", stem,
             is_module ? ".module.o" : (is_srvpgm ? ".srvpgm.so" : ".pgm.so"));
}

static const char *resolve_include_dir(const char *explicit_dir)
{
    const char *env_inc;
    if (explicit_dir != NULL && explicit_dir[0] != '\0') return explicit_dir;
    env_inc = getenv("IBMI_INCLUDE_DIR");
    if (env_inc != NULL && dir_exists(env_inc)) return env_inc;
    if (dir_exists("include")) return "include";
    if (dir_exists("c/include")) return "c/include";
    if (dir_exists("/usr/local/include/ibmi")) return "/usr/local/include/ibmi";
    return "c/include";
}

int main(int argc, char **argv)
{
    const char *src_path = NULL;
    const char *out_path = NULL;
    const char *src_root = NULL;
    const char *cc_path = NULL;
    const char *inc_dir = NULL;
    const char *lib_dirs[32];
    size_t n_lib_dirs = 0u;
    const char *bnd_srvpgms[32];
    size_t n_bnd_srvpgms = 0u;
    int emit_ir = 0;
    int emit_c = 0;
    int is_module = 0;
    int is_srvpgm = 0;
    int is_clle = -1;   /* -1 = auto, 1 = CLLE/CLP, 0 = RPGLE/SQLRPGLE */
    int allow_sql = -1; /* -1 = auto */
    int allow_unsupported = 0;
    int i;

    IbmiJob job;
    IbmiRpgCompileOpts opts;
    IbmiIrModule mod;
    char *src_text = NULL;
    char *c_code = NULL;
    size_t c_len = 0u;
    char err[256];

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (eq_ci(m, "sqlrpg") || eq_ci(m, "sqlrpgle")) { allow_sql = 1; is_clle = 0; }
            else if (eq_ci(m, "rpg") || eq_ci(m, "rpgle")) { allow_sql = 0; is_clle = 0; }
            else if (eq_ci(m, "clle") || eq_ci(m, "clp") || eq_ci(m, "cl")) { is_clle = 1; allow_sql = 0; }
            else {
                fprintf(stderr, "ibmic: invalid --mode '%s' (expected rpg, sqlrpg, or clle)\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--sql") == 0) {
            allow_sql = 1;
            is_clle = 0;
        } else if ((strcmp(argv[i], "--out") == 0 || strcmp(argv[i], "-o") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--emit-ir") == 0) {
            emit_ir = 1;
        } else if (strcmp(argv[i], "--emit-c") == 0) {
            emit_c = 1;
        } else if (strcmp(argv[i], "--module") == 0) {
            is_module = 1;
        } else if (strcmp(argv[i], "--srvpgm") == 0) {
            is_srvpgm = 1;
        } else if (strcmp(argv[i], "--lib-dir") == 0 && i + 1 < argc) {
            if (n_lib_dirs >= 32u) {
                fprintf(stderr, "ibmic: too many --lib-dir options (max 32)\n");
                return 2;
            }
            lib_dirs[n_lib_dirs++] = argv[++i];
        } else if (strcmp(argv[i], "--src-root") == 0 && i + 1 < argc) {
            src_root = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_path = argv[++i];
        } else if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            inc_dir = argv[++i];
        } else if (strcmp(argv[i], "--bndsrvpgm") == 0 && i + 1 < argc) {
            if (n_bnd_srvpgms >= 32u) {
                fprintf(stderr, "ibmic: too many --bndsrvpgm options (max 32)\n");
                return 2;
            }
            bnd_srvpgms[n_bnd_srvpgms++] = argv[++i];
        } else if (strcmp(argv[i], "--allow-unsupported") == 0) {
            allow_unsupported = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "ibmic: unknown option '%s'\n", argv[i]);
            print_usage(stderr);
            return 2;
        } else if (src_path == NULL) {
            src_path = argv[i];
        } else {
            fprintf(stderr, "ibmic: unexpected extra argument '%s'\n", argv[i]);
            return 2;
        }
    }

    if (src_path == NULL) {
        print_usage(stderr);
        return 2;
    }
    if (is_clle < 0) {
        is_clle = (ends_with_ci(src_path, ".clle") || ends_with_ci(src_path, ".clp")) ? 1 : 0;
    }
    if (allow_sql < 0) {
        allow_sql = ends_with_ci(src_path, ".sqlrpgle") ? 1 : 0;
    }

    if (read_text_file(src_path, &src_text) != 0) {
        fprintf(stderr, "ibmic: cannot read '%s': %s\n", src_path, strerror(errno));
        return 1;
    }

    ibmi_job_init(&job);
    for (i = 0; (size_t)i < n_lib_dirs; i++) {
        if (ibmi_job_add_lib(&job, lib_dirs[i], err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmic: --lib-dir '%s' failed: %s\n", lib_dirs[i], err);
            free(src_text);
            ibmi_job_free(&job);
            return 1;
        }
    }

    if (is_clle) {
        IbmiBuildCtx bctx;
        IbmiBuildResult bres;
        ibmi_build_ctx_init(&bctx, &job);
        bctx.src_root = src_root;
        bctx.cc_path = cc_path;
        bctx.include_dir = inc_dir;
        memset(&bres, 0, sizeof(bres));
        if (ibmi_build_compile_cl_to_c(&bctx, src_path, src_text,
                                       &c_code, &c_len, &bres) != 0) {
            size_t di;
            for (di = 0u; di < bres.diag_count; di++) {
                const IbmiBuildDiag *d = &bres.diags[di];
                fprintf(stderr, "%s:%u: %s (sev %d): %s\n",
                        d->file[0] ? d->file : src_path,
                        d->line, d->msgid, d->severity, d->text);
            }
            if (bres.diag_count == 0u) {
                fprintf(stderr, "%s: CL compilation failed: %s\n", src_path, bres.summary);
            }
            free(src_text);
            ibmi_job_free(&job);
            return 1;
        }
        free(src_text);
        if (emit_ir) {
            fprintf(stderr, "ibmic: --emit-ir is only supported for RPGLE/SQLRPGLE\n");
            free(c_code);
            ibmi_job_free(&job);
            return 2;
        }
    } else {
        memset(&opts, 0, sizeof(opts));
        opts.src_path = src_path;
        opts.src_root = src_root;
        opts.job = (n_lib_dirs > 0u) ? &job : NULL;
        opts.allow_sql = allow_sql;
        opts.is_module = is_module;
        opts.is_srvpgm = is_srvpgm;
        opts.allow_unsupported = allow_unsupported;

        ibmi_ir_module_init(&mod);
        if (ibmi_rpg_parse(src_text, &opts, &mod) != 0) {
            size_t di;
            for (di = 0u; di < mod.diag_count; di++) {
                const IbmiIrDiag *d = &mod.diags[di];
                fprintf(stderr, "%s:%u: %s (sev %d): %s\n",
                        d->file[0] ? d->file : src_path,
                        d->line, d->msgid, d->severity, d->text);
            }
            ibmi_ir_module_free(&mod);
            free(src_text);
            ibmi_job_free(&job);
            return 1;
        }
        free(src_text);

        if (emit_ir) {
            FILE *fp = stdout;
            if (out_path != NULL) {
                fp = fopen(out_path, "wb");
                if (fp == NULL) {
                    fprintf(stderr, "ibmic: cannot open '%s': %s\n", out_path, strerror(errno));
                    ibmi_ir_module_free(&mod);
                    ibmi_job_free(&job);
                    return 1;
                }
            }
            ibmi_ir_dump(&mod, fp);
            if (out_path != NULL) fclose(fp);
            ibmi_ir_module_free(&mod);
            ibmi_job_free(&job);
            return 0;
        }

        if (ibmi_c_emit_module(&mod, &c_code, &c_len, err, sizeof(err)) != 0) {
            fprintf(stderr, "ibmic: C11 emission failed: %s\n", err);
            ibmi_ir_module_free(&mod);
            ibmi_job_free(&job);
            return 1;
        }
        ibmi_ir_module_free(&mod);
    }

    if (emit_c) {
        if (out_path != NULL) {
            if (write_text_file(out_path, c_code, c_len) != 0) {
                fprintf(stderr, "ibmic: failed writing '%s': %s\n", out_path, strerror(errno));
                free(c_code);
                ibmi_job_free(&job);
                return 1;
            }
        } else {
            fwrite(c_code, 1u, c_len, stdout);
        }
        free(c_code);
        ibmi_job_free(&job);
        return 0;
    }

    /* Compile emitted C11 to native Linux .o or .so via fork()+execvp() */
    {
        char tmpdir[PATH_MAX];
        char gen_c[PATH_MAX + 32];
        char default_out[PATH_MAX];
        char soname_flag[PATH_MAX + 16];
        char san_flag[128];
        const char *tmp_base = getenv("TMPDIR");
        const char *san_env = getenv("IBMI_CC_SANITIZE");
        const char *final_out = out_path;
        const char *cc = cc_path;
        const char *inc = resolve_include_dir(inc_dir);
        char inc_flag[PATH_MAX + 4];
        char *cc_argv[112];
        char rpath_bufs[32][PATH_MAX + 16];
        size_t ac = 0u, bi;
        int rc;

        if (tmp_base == NULL || tmp_base[0] == '\0') tmp_base = "/tmp";
        if (cc == NULL || cc[0] == '\0') {
            cc = getenv("IBMI_CC");
            if (cc == NULL || cc[0] == '\0') cc = "cc";
        }
        if (final_out == NULL || final_out[0] == '\0') {
            derive_default_out(src_path, is_module, is_srvpgm, default_out, sizeof(default_out));
            final_out = default_out;
        }
        snprintf(tmpdir, sizeof(tmpdir), "%s/ibmic_XXXXXX", tmp_base);
        if (mkdtemp(tmpdir) == NULL) {
            fprintf(stderr, "ibmic: mkdtemp failed: %s\n", strerror(errno));
            free(c_code);
            ibmi_job_free(&job);
            return 1;
        }
        snprintf(gen_c, sizeof(gen_c), "%s/rpg_gen.c", tmpdir);
        if (write_text_file(gen_c, c_code, c_len) != 0) {
            fprintf(stderr, "ibmic: failed writing temp C file: %s\n", strerror(errno));
            (void)rmdir(tmpdir);
            free(c_code);
            ibmi_job_free(&job);
            return 1;
        }
        free(c_code);

        snprintf(inc_flag, sizeof(inc_flag), "-I%s", inc);
        cc_argv[ac++] = (char *)cc;
        cc_argv[ac++] = (char *)"-O2";
        cc_argv[ac++] = (char *)"-g";
        cc_argv[ac++] = (char *)"-std=c11";
        cc_argv[ac++] = (char *)"-fPIC";
        cc_argv[ac++] = (char *)"-Wall";
        cc_argv[ac++] = (char *)"-Wextra";
        if (san_env != NULL && san_env[0] != '\0' && strlen(san_env) < 96u) {
            snprintf(san_flag, sizeof(san_flag), "-fsanitize=%s", san_env);
            cc_argv[ac++] = san_flag;
            cc_argv[ac++] = (char *)"-fno-omit-frame-pointer";
        }
        cc_argv[ac++] = inc_flag;
        if (is_module) {
            cc_argv[ac++] = (char *)"-c";
        } else {
            cc_argv[ac++] = (char *)"-shared";
            if (is_srvpgm) {
                const char *bn = strrchr(final_out, '/');
                bn = (bn != NULL) ? bn + 1 : final_out;
                if (bn[0] != '\0') {
                    snprintf(soname_flag, sizeof(soname_flag), "-Wl,-soname,%s", bn);
                    cc_argv[ac++] = soname_flag;
                }
            }
        }
        cc_argv[ac++] = (char *)"-o";
        cc_argv[ac++] = (char *)final_out;
        cc_argv[ac++] = gen_c;
        if (!is_module) {
            if (n_bnd_srvpgms > 0u) {
                cc_argv[ac++] = (char *)"-Wl,-rpath,$ORIGIN";
            }
            for (bi = 0u; bi < n_bnd_srvpgms && ac + 3u < 112u; bi++) {
                const char *sp = bnd_srvpgms[bi];
                const char *sl = strrchr(sp, '/');
                if (sl != NULL && sl > sp) {
                    size_t dlen = (size_t)(sl - sp);
                    if (dlen < PATH_MAX) {
                        snprintf(rpath_bufs[bi], sizeof(rpath_bufs[bi]),
                                 "-Wl,-rpath,%.*s", (int)dlen, sp);
                        cc_argv[ac++] = rpath_bufs[bi];
                    }
                }
                cc_argv[ac++] = (char *)sp;
            }
        }
        cc_argv[ac] = NULL;

        rc = run_cc(cc_argv);
        (void)unlink(gen_c);
        (void)rmdir(tmpdir);
        ibmi_job_free(&job);
        return rc == 0 ? 0 : 1;
    }
}
