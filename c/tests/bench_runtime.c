/* Reproducible Native Linux ILE Runtime Benchmark (`make -C c bench-runtime`).
 *
 * Pure MIT, zero external dependencies, deterministic workloads compiled on the
 * fly with `ibmic` and executed via `libibmi.a`:
 *   1. Packed-decimal financial arithmetic (100k iterations, EVAL(H) + 128-bit BCD)
 *   2. ISO Date/Time arithmetic (100k iterations, %DAYS / %MONTHS / %DIFF)
 *   3. Local IbmiStore keyed RLA CHAIN + UPDATE (10k iterations over 1,000 rows)
 *   4. Native .pgm.so dispatch latency via ibmi_job_call_native() (50k calls, p50/p99)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "ibmi_build.h"
#include "ibmi_job.h"
#include "ibmi_sql.h"
#include "ibmi_store.h"

#include <dirent.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

static int write_text_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) return -1;
    if (fputs(content, fp) == EOF) {
        fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static void rm_rf(const char *path, int depth)
{
    DIR *d;
    struct dirent *ent;
    if (path == NULL || depth > 8) return;
    d = opendir(path);
    if (d == NULL) {
        (void)unlink(path);
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        char child[1024];
        struct stat st;
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (snprintf(child, sizeof(child), "%s/%s", path, ent->d_name) >= (int)sizeof(child)) continue;
        if (lstat(child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) rm_rf(child, depth + 1);
        else (void)unlink(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static void read_cpu_model(char *out, size_t cap)
{
    FILE *fp = fopen("/proc/cpuinfo", "r");
    char line[256];
    snprintf(out, cap, "unknown-cpu");
    if (fp == NULL) return;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "model name", 10u) == 0) {
            const char *colon = strchr(line, ':');
            if (colon != NULL) {
                const char *p = colon + 1;
                size_t len;
                while (*p == ' ' || *p == '\t') p++;
                len = strlen(p);
                while (len > 0u && (p[len - 1u] == '\n' || p[len - 1u] == '\r')) len--;
                if (len >= cap) len = cap - 1u;
                memcpy(out, p, len);
                out[len] = '\0';
                break;
            }
        }
    }
    fclose(fp);
}

int main(int argc, char **argv)
{
    const char *include_dir = "include";
    const char *cc_bin = "cc";
    const char *tmpdir_env;
    int i;
    char tmp_dir[448];
    char src_dir[512], lib_dir[512], lib_spec[544], pbuf[640], err[512];
    char cpu_model[128];
    IbmiJob job;
    IbmiBuildCtx bctx;
    IbmiBuildResult bres;

    (void)setvbuf(stdout, NULL, _IOLBF, 0u);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--include-dir") == 0 && i + 1 < argc) {
            include_dir = argv[++i];
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_bin = argv[++i];
        }
    }

    tmpdir_env = getenv("TMPDIR");
    if (tmpdir_env == NULL || tmpdir_env[0] == '\0') {
        tmpdir_env = "/tmp";
    }
    {
        size_t tlen = strlen(tmpdir_env);
        while (tlen > 1u && tmpdir_env[tlen - 1u] == '/') {
            tlen--;
        }
        if (snprintf(tmp_dir, sizeof(tmp_dir), "%.*s/ilerun_bench_XXXXXX",
                     (int)tlen, tmpdir_env) >= (int)sizeof(tmp_dir)) {
            snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/ilerun_bench_XXXXXX");
        }
    }

    if (mkdtemp(tmp_dir) == NULL) {
        fprintf(stderr, "bench_runtime: mkdtemp failed\n");
        return 1;
    }
    snprintf(src_dir, sizeof(src_dir), "%s/src", tmp_dir);
    snprintf(lib_dir, sizeof(lib_dir), "%s/lib", tmp_dir);
    if (mkdir(src_dir, 0700) != 0 || mkdir(lib_dir, 0700) != 0) {
        fprintf(stderr, "bench_runtime: mkdir failed\n");
        rm_rf(tmp_dir, 0);
        return 1;
    }

    /* 1. Packed-decimal financial benchmark (100,000 iterations inside native .pgm.so) */
    snprintf(pbuf, sizeof(pbuf), "%s/BPACKED.pgm.rpgle", src_dir);
    if (write_text_file(pbuf,
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp('BENCH');\n"
        "dcl-pi *n;\n"
        "  pOut char(32);\n"
        "end-pi;\n"
        "dcl-s i int(10);\n"
        "dcl-s bal packed(15:2) inz(1000.00);\n"
        "dcl-s tax packed(15:2);\n"
        "for i = 1 to 100000;\n"
        "  eval(h) tax = bal * 0.0825;\n"
        "  eval(h) bal = bal + 0.01 - (tax * 0.0001);\n"
        "endfor;\n"
        "pOut = %trim(%char(bal));\n"
        "return;\n") != 0) {
        rm_rf(tmp_dir, 0);
        return 1;
    }

    /* 2. ISO Date/Time benchmark (100,000 iterations) */
    snprintf(pbuf, sizeof(pbuf), "%s/BDATE.pgm.rpgle", src_dir);
    if (write_text_file(pbuf,
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp('BENCH');\n"
        "dcl-pi *n;\n"
        "  pOut char(32);\n"
        "end-pi;\n"
        "dcl-s i int(10);\n"
        "dcl-s d1 date inz(d'2026-01-01');\n"
        "dcl-s d2 date;\n"
        "dcl-s tot int(10) inz(0);\n"
        "for i = 1 to 100000;\n"
        "  d2 = d1 + %days(30) + %months(1);\n"
        "  tot += %diff(d2 : d1 : *days);\n"
        "endfor;\n"
        "pOut = %trim(%char(tot));\n"
        "return;\n") != 0) {
        rm_rf(tmp_dir, 0);
        return 1;
    }

    /* 3. Keyed PF + RLA CHAIN/UPDATE benchmark (10,000 keyed CHAIN+UPDATEs over 1,000 rows) */
    snprintf(pbuf, sizeof(pbuf), "%s/BFILE.pf.dds", src_dir);
    if (write_text_file(pbuf,
        "     A                                      UNIQUE\n"
        "     A          R BREC\n"
        "     A            BID            7P 0\n"
        "     A            BAMT          11P 2\n"
        "     A            BNAME         20A\n"
        "     A          K BID\n") != 0) {
        rm_rf(tmp_dir, 0);
        return 1;
    }
    snprintf(pbuf, sizeof(pbuf), "%s/BRLA.pgm.rpgle", src_dir);
    if (write_text_file(pbuf,
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp('BENCH');\n"
        "dcl-f BFILE usage(*update:*output) keyed;\n"
        "dcl-pi *n;\n"
        "  pMode char(1);\n"
        "  pOut  char(32);\n"
        "end-pi;\n"
        "dcl-s i int(10);\n"
        "dcl-s k packed(7:0);\n"
        "dcl-s hits int(10) inz(0);\n"
        "if pMode = 'L';\n"
        "  for i = 1 to 1000;\n"
        "    BID = i;\n"
        "    BAMT = 100.00;\n"
        "    BNAME = 'ROW-' + %trim(%char(i));\n"
        "    write BREC;\n"
        "  endfor;\n"
        "  pOut = 'LOADED';\n"
        "else;\n"
        "  for i = 1 to 10000;\n"
        "    k = %rem(i : 1000) + 1;\n"
        "    chain k BFILE;\n"
        "    if %found(BFILE);\n"
        "      BAMT += 0.25;\n"
        "      update BREC;\n"
        "      hits += 1;\n"
        "    endif;\n"
        "  endfor;\n"
        "  pOut = %trim(%char(hits));\n"
        "endif;\n"
        "*inlr = *on;\n"
        "return;\n") != 0) {
        rm_rf(tmp_dir, 0);
        return 1;
    }

    /* 4. Dispatch latency microbenchmark (minimal native PEP call) */
    snprintf(pbuf, sizeof(pbuf), "%s/BDISP.pgm.rpgle", src_dir);
    if (write_text_file(pbuf,
        "**free\n"
        "ctl-opt dftactgrp(*no) actgrp('BENCH');\n"
        "dcl-pi *n;\n"
        "  pVal char(16);\n"
        "end-pi;\n"
        "pVal = 'OK';\n"
        "return;\n") != 0) {
        rm_rf(tmp_dir, 0);
        return 1;
    }

    ibmi_job_init(&job);
    ibmi_job_set_curlib(&job, "BENCH");
    snprintf(lib_spec, sizeof(lib_spec), "BENCH=%s", lib_dir);
    if (ibmi_job_add_lib(&job, lib_spec, err, sizeof(err)) != 0) {
        fprintf(stderr, "bench_runtime: add_lib failed: %s\n", err);
        ibmi_job_free(&job);
        rm_rf(tmp_dir, 0);
        return 1;
    }

    ibmi_build_ctx_init(&bctx, &job);
    bctx.src_root = src_dir;
    bctx.include_dir = include_dir;
    bctx.cc_path = cc_bin;

    if (ibmi_build_exec_cl(&bctx, "CRTPF FILE(BENCH/BFILE) SRCSTMF('BFILE.pf.dds')", &bres) != 0 || bres.rc != 0
            || ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(BENCH/BPACKED) SRCSTMF('BPACKED.pgm.rpgle')", &bres) != 0 || bres.rc != 0
            || ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(BENCH/BDATE) SRCSTMF('BDATE.pgm.rpgle')", &bres) != 0 || bres.rc != 0
            || ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(BENCH/BRLA) SRCSTMF('BRLA.pgm.rpgle')", &bres) != 0 || bres.rc != 0
            || ibmi_build_exec_cl(&bctx, "CRTBNDRPG PGM(BENCH/BDISP) SRCSTMF('BDISP.pgm.rpgle')", &bres) != 0 || bres.rc != 0) {
        fprintf(stderr, "bench_runtime: build failed: %s\n", bres.summary);
        ibmi_job_free(&job);
        rm_rf(tmp_dir, 0);
        return 1;
    }

    read_cpu_model(cpu_model, sizeof(cpu_model));
    printf("ilerun Native Linux Runtime Benchmark\n");
    printf("Host CPU : %s\n", cpu_model);
    printf("Compiler : %s (-O2)\n\n", cc_bin);

    int rc = 0;

    /* Benchmark 1: Packed-decimal arithmetic (100k iters, warmup + 5 runs) */
    {
        char out[32];
        IbmiCallArg a = { out, sizeof(out), IBMI_ARG_OUT };
        uint64_t best_ns = UINT64_MAX;
        int r;
        memset(out, ' ', sizeof(out));
        (void)ibmi_job_call_native(&job, "BENCH", "BPACKED", &a, 1u, err, sizeof(err));
        for (r = 0; r < 5; r++) {
            uint64_t t0 = now_ns();
            if (ibmi_job_call_native(&job, "BENCH", "BPACKED", &a, 1u, err, sizeof(err)) != 0) {
                fprintf(stderr, "BPACKED failed: %s\n", err);
                rc = 1;
                goto cleanup;
            }
            uint64_t dt = now_ns() - t0;
            if (dt < best_ns) best_ns = dt;
        }
        double ns_per_op = (double)best_ns / 100000.0;
        double mops = (100000.0 * 1e9) / (double)best_ns / 1e6;
        printf("1. Packed-Decimal EVAL(H) (100k iters): %6.2f ms | %6.1f ns/iter | %6.2f M iters/s (out=%.16s)\n",
               (double)best_ns / 1e6, ns_per_op, mops, out);
    }

    /* Benchmark 2: ISO Date/Time arithmetic (100k iters) */
    {
        char out[32];
        IbmiCallArg a = { out, sizeof(out), IBMI_ARG_OUT };
        uint64_t best_ns = UINT64_MAX;
        int r;
        memset(out, ' ', sizeof(out));
        (void)ibmi_job_call_native(&job, "BENCH", "BDATE", &a, 1u, err, sizeof(err));
        for (r = 0; r < 5; r++) {
            uint64_t t0 = now_ns();
            if (ibmi_job_call_native(&job, "BENCH", "BDATE", &a, 1u, err, sizeof(err)) != 0) {
                fprintf(stderr, "BDATE failed: %s\n", err);
                rc = 1;
                goto cleanup;
            }
            uint64_t dt = now_ns() - t0;
            if (dt < best_ns) best_ns = dt;
        }
        double ns_per_op = (double)best_ns / 100000.0;
        double mops = (100000.0 * 1e9) / (double)best_ns / 1e6;
        printf("2. ISO Date/Time %s%%DAYS+%%MONTHS+%%DIFF (100k): %6.2f ms | %6.1f ns/iter | %6.2f M iters/s (out=%.16s)\n",
               "", (double)best_ns / 1e6, ns_per_op, mops, out);
    }

    /* Benchmark 3: Local IbmiStore Keyed RLA CHAIN + UPDATE (10k ops over 1,000 rows) */
    {
        char mode = 'L';
        char out[32];
        IbmiCallArg args[2] = {
            { &mode, 1u, IBMI_ARG_IN },
            { out, sizeof(out), IBMI_ARG_OUT }
        };
        uint64_t t0, dt;
        memset(out, ' ', sizeof(out));
        if (ibmi_job_call_native(&job, "BENCH", "BRLA", args, 2u, err, sizeof(err)) != 0) {
            fprintf(stderr, "BRLA load failed: %s\n", err);
            rc = 1;
            goto cleanup;
        }
        mode = 'R';
        t0 = now_ns();
        if (ibmi_job_call_native(&job, "BENCH", "BRLA", args, 2u, err, sizeof(err)) != 0) {
            fprintf(stderr, "BRLA run failed: %s\n", err);
            rc = 1;
            goto cleanup;
        }
        dt = now_ns() - t0;
        double us_per_op = (double)dt / 10000.0 / 1000.0;
        double kops = (10000.0 * 1e9) / (double)dt / 1e3;
        printf("3. Local IbmiStore Keyed CHAIN+UPDATE (10k): %6.2f ms | %6.2f us/op   | %6.1f K ops/s   (hits=%.8s)\n",
               (double)dt / 1e6, us_per_op, kops, out);
    }

    /* Benchmark 4: Native .pgm.so Dispatch Latency (50,000 cached calls) */
    {
        const size_t N = 50000u;
        uint64_t *lat = (uint64_t *)malloc(N * sizeof(*lat));
        char val[16];
        IbmiCallArg a = { val, sizeof(val), IBMI_ARG_OUT };
        size_t k;
        uint64_t total_t0, total_dt;
        if (lat == NULL) {
            rc = 1;
            goto cleanup;
        }
        /* Warm dlopen cache */
        memset(val, ' ', sizeof(val));
        (void)ibmi_job_call_native(&job, "BENCH", "BDISP", &a, 1u, err, sizeof(err));
        total_t0 = now_ns();
        for (k = 0u; k < N; k++) {
            uint64_t t0 = now_ns();
            if (ibmi_job_call_native(&job, "BENCH", "BDISP", &a, 1u, err, sizeof(err)) != 0) {
                fprintf(stderr, "BDISP failed: %s\n", err);
                free(lat);
                rc = 1;
                goto cleanup;
            }
            lat[k] = now_ns() - t0;
        }
        total_dt = now_ns() - total_t0;
        qsort(lat, N, sizeof(*lat), cmp_u64);
        double kcalls = ((double)N * 1e9) / (double)total_dt / 1e3;
        printf("4. Native .pgm.so Dispatch (50k calls) : %6.2f ms | p50=%4" PRIu64 " ns p99=%5" PRIu64 " ns | %6.1f K calls/s\n",
               (double)total_dt / 1e6, lat[N / 2u], lat[(N * 99u) / 100u], kcalls);
        free(lat);
    }

cleanup:
    ibmi_job_free(&job);
    rm_rf(tmp_dir, 0);
    return rc;
}
