#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ibmi_adapter.h"
#include "ibmi_cl.h"
#include "ibmi_dsp.h"
#include "ibmi_image.h"
#include "ibmi_obj.h"
#include "ibmi_savf.h"
#include "ppc_ile_init.h"
#include "ppc_machine.h"
#include "ppc_run_obj.h"
#include "ppc_sha256.h"

#include "../src/ebcdic_tables.h"

static int failures = 0;

static int test_service_log(void *context, const PpcServiceDesc *service,
                            const PpcStub *stub, const char *program,
                            const char *superseded_rule)
{
    (void)context;
    (void)service;
    (void)stub;
    (void)program;
    (void)superseded_rule;
    return 0;
}

#define CHECK(cond, ...) do {                                           \
    if (!(cond)) {                                                      \
        fprintf(stderr, "FAIL (%s:%d): ", __FILE__, __LINE__);          \
        fprintf(stderr, __VA_ARGS__);                                   \
        fputc('\n', stderr);                                            \
        failures++;                                                     \
        return -1;                                                      \
    }                                                                   \
} while (0)

static void ascii_to_ebcdic(const char *src, uint8_t *dst, size_t len)
{
    size_t i;
    size_t slen = strlen(src);
    memset(dst, 0x40, len);
    for (i = 0; i < slen && i < len; i++) {
        unsigned c = (unsigned char)src[i];
        unsigned b;
        uint8_t found = 0x40;
        for (b = 0; b < 256; b++) {
            if (ibmi_cp037[b] == c) {
                found = (uint8_t)b;
                break;
            }
        }
        dst[i] = found;
    }
}

static void ebcdic_to_ascii(const uint8_t *src, size_t len, char *dst,
                            size_t cap)
{
    size_t i;
    size_t n = len + 1 < cap ? len : (cap > 0 ? cap - 1 : 0);
    for (i = 0; i < n; i++) {
        uint32_t cp = ibmi_cp037[src[i]];
        dst[i] = (cp >= 0x20 && cp <= 0x7e) ? (char)cp : '?';
    }
    if (cap > 0) {
        dst[n] = '\0';
    }
}

static void ibmi_text_to_ascii(const IbmiText *t, char *dst, size_t cap)
{
    size_t i = 0;
    if (cap == 0) {
        return;
    }
    if (t != NULL) {
        for (; i < t->len && i + 1 < cap; i++) {
            uint32_t cp = t->cp[i];
            dst[i] = (cp >= 0x20 && cp <= 0x7e) ? (char)cp : '_';
        }
    }
    dst[i] = '\0';
    while (i > 0 && dst[i - 1] == ' ') {
        dst[--i] = '\0';
    }
}

static int read_file_bytes(const char *path, uint8_t **out, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    long end;
    uint8_t *buf;
    if (fp == NULL) {
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (end = ftell(fp)) < 0
            || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    buf = malloc(end == 0 ? 1u : (size_t)end);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }
    if (end > 0 && fread(buf, 1, (size_t)end, fp) != (size_t)end) {
        free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    *out = buf;
    *out_len = (size_t)end;
    return 0;
}

static int extract_savf_to_path(const char *savf_path, const char *spec,
                                const char *out_path, uint8_t **bytes_out,
                                size_t *len_out)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    IbmiSavf savf;
    uint8_t *obj = NULL;
    size_t obj_len = 0;
    char err[256];
    memset(&savf, 0, sizeof(savf));
    if (read_file_bytes(savf_path, &raw, &raw_len) != 0) {
        fprintf(stderr, "cannot read %s\n", savf_path);
        return -1;
    }
    if (ibmi_savf_parse(raw, raw_len, &savf, err, sizeof(err)) != 0) {
        fprintf(stderr, "savf parse %s: %s\n", savf_path, err);
        free(raw);
        return -1;
    }
    free(raw);
    if (ibmi_savf_extract(&savf, spec, &obj, &obj_len,
                          err, sizeof(err)) != 0) {
        fprintf(stderr, "savf extract %s (%s): %s\n", savf_path, spec, err);
        ibmi_savf_free(&savf);
        return -1;
    }
    if (out_path != NULL) {
        FILE *fp = fopen(out_path, "wb");
        if (fp == NULL || (obj_len > 0 && fwrite(obj, 1, obj_len, fp) != obj_len)
                || fclose(fp) != 0) {
            if (fp != NULL) {
                fclose(fp);
            }
            ibmi_savf_free(&savf);
            return -1;
        }
    }
    if (bytes_out != NULL) {
        uint8_t *copy = malloc(obj_len ? obj_len : 1u);
        if (copy == NULL) {
            ibmi_savf_free(&savf);
            return -1;
        }
        if (obj_len > 0) {
            memcpy(copy, obj, obj_len);
        }
        *bytes_out = copy;
        *len_out = obj_len;
    }
    ibmi_savf_free(&savf);
    return 0;
}

/* 1. SAVF multi-object type suffix filtering (:SRVPGM / :MODULE / :PGM). */
static int test_savf_type_filter(void)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    IbmiSavf savf;
    uint8_t *out = NULL;
    size_t out_len = 0;
    IbmiObj parsed;
    char err[256];

    memset(&savf, 0, sizeof(savf));
    CHECK(read_file_bytes("../objects/mconsjlennon/ROBKRAUDYB_SRV_BASE36.savf",
                          &raw, &raw_len) == 0,
          "read ROBKRAUDYB_SRV_BASE36.savf");
    CHECK(ibmi_savf_parse(raw, raw_len, &savf, err, sizeof(err)) == 0,
          "parse ROBKRAUDYB_SRV_BASE36.savf: %s", err);
    free(raw);

    CHECK(ibmi_savf_extract(&savf, "SRV_BASE36:SRVPGM",
                            &out, &out_len, err, sizeof(err)) == 0,
          "extract SRV_BASE36:SRVPGM: %s", err);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(ibmi_obj_parse(out, out_len, &parsed, err, sizeof(err)) == 0,
          "parse SRV_BASE36:SRVPGM: %s", err);
    CHECK(parsed.kind != NULL && strcmp(parsed.kind, "service program") == 0,
          "expected service program, got %s",
          parsed.kind ? parsed.kind : "(null)");
    ibmi_obj_free(&parsed);

    CHECK(ibmi_savf_extract(&savf, "SRV_BASE36:MODULE",
                            &out, &out_len, err, sizeof(err)) == 0,
          "extract SRV_BASE36:MODULE: %s", err);
    memset(&parsed, 0, sizeof(parsed));
    CHECK(ibmi_obj_parse(out, out_len, &parsed, err, sizeof(err)) == 0,
          "parse SRV_BASE36:MODULE: %s", err);
    CHECK(parsed.kind != NULL && strcmp(parsed.kind, "module") == 0,
          "expected module, got %s", parsed.kind ? parsed.kind : "(null)");
    ibmi_obj_free(&parsed);

    CHECK(ibmi_savf_extract(&savf, "SRV_BASE36:BOGUS",
                            &out, &out_len, err, sizeof(err)) != 0,
          "invalid :BOGUS suffix must fail");
    CHECK(ibmi_savf_extract(&savf, "SRV_BASE36:PGM",
                            &out, &out_len, err, sizeof(err)) != 0,
          "absent :PGM in SRV_BASE36 savf must fail");

    ibmi_savf_free(&savf);
    printf("PASS test_savf_type_filter\n");
    return 0;
}

/* 2. DDS INDARA=0 option/response indicator extraction for BOOTH.DSPF.dds. */
static int test_dds_indara0(void)
{
    IbmiDspFile *file = calloc(1, sizeof(*file));
    const IbmiDspFormat *fmt;
    char err[256];
    CHECK(file != NULL, "oom");
    if (ibmi_dsp_parse_file(file, "tests/mconsjlennon/BOOTH.DSPF.dds",
                            NULL, 0, err, sizeof(err)) != 0) {
        free(file);
        CHECK(0, "parse BOOTH.DSPF.dds: %s", err);
    }
    fmt = ibmi_dsp_find_format(file, "FMT01");
    CHECK(file->indara == 0, "BOOTH.DSPF must have INDARA=0");
    CHECK(fmt != NULL, "BOOTH.DSPF must contain FMT01");
    CHECK(fmt->buffer_length == 69, "FMT01 data bytes=%u, expected 69",
          (unsigned)fmt->buffer_length);
    CHECK(fmt->option_ind_count == 1 && fmt->option_inds[0] == 1,
          "FMT01 option_inds count=%u first=%u (expected 1, [01])",
          (unsigned)fmt->option_ind_count,
          fmt->option_ind_count ? (unsigned)fmt->option_inds[0] : 0u);
    CHECK(fmt->response_ind_count == 1 && fmt->response_inds[0] == 3,
          "FMT01 response_inds count=%u first=%u (expected 1, [03])",
          (unsigned)fmt->response_ind_count,
          fmt->response_ind_count ? (unsigned)fmt->response_inds[0] : 0u);
    ibmi_dsp_file_clear(file);
    free(file);
    printf("PASS test_dds_indara0\n");
    return 0;
}

/* Shared helper to invoke a *SRVPGM exported procedure taking
 * (out: varchar, in: varchar const) like BASE36ADD or CENTERSTR. */
static int call_srvpgm_varchar(const char *savf_path, const char *extract_spec,
                               const char *export_name,
                               const char *const *services, size_t n_services,
                               const char *in_ascii, size_t in_len,
                               char *out_ascii, size_t out_cap)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    IbmiObj obj;
    uint64_t static_addr = 0x00240000u;
    uint32_t static_size = 0;
    int static_init = 0;
    char obj_name[64] = {0};
    char digest[65];
    char setup_json[4096];
    char err[384];
    PpcMachine machine;
    size_t i;
    uint32_t proc_idx = UINT32_MAX;
    uint64_t entry_pc;
    uint64_t rt_static = 0;
    uint8_t in_buf[514];
    uint16_t out_len;

    memset(&obj, 0, sizeof(obj));
    memset(&machine, 0, sizeof(machine));

    if (extract_savf_to_path(savf_path, extract_spec, NULL,
                             &raw, &raw_len) != 0) {
        return -1;
    }
    if (ibmi_obj_parse(raw, raw_len, &obj, err, sizeof(err)) != 0) {
        fprintf(stderr, "parse %s: %s\n", extract_spec, err);
        free(raw);
        return -1;
    }
    ibmi_text_to_ascii(&obj.name, obj_name, sizeof(obj_name));
    static_size = obj.activation.pep_static_size;
    for (i = 0; i < obj.npbv_imports; i++) {
        if (strcmp(obj.pbv_imports[i].kind, "static") == 0
                && obj.pbv_imports[i].target_file >= 0) {
            static_addr = (uint64_t)obj.pbv_imports[i].target_file;
            static_init = 1;
            break;
        }
    }
    sha256_hex(raw, raw_len, digest);
    snprintf(setup_json, sizeof(setup_json),
        "{\"schema_version\":\"1.1\",\"kind\":\"ibmi-image-setup\","
        "\"program\":\"%s\",\"object_sha256\":\"%s\","
        "\"engine\":{\"commit\":\"mconsjlennon\",\"exporter\":\"mconsjlennon_test\","
        "\"exporter_sha256\":\"%s\"},"
        "\"memory\":{\"size\":4194304,\"runtime_regions\":["
        "{\"address\":\"0x00100000\",\"label\":\"toc\",\"length\":4096},"
        "{\"address\":\"0x00110000\",\"label\":\"activation-descriptor\",\"length\":%" PRIu64 "},"
        "{\"address\":\"0x00120000\",\"label\":\"init-descriptor-table\",\"length\":4096},"
        "{\"address\":\"0x00140000\",\"label\":\"import-descriptors\",\"length\":4096},"
        "{\"address\":\"0x00148000\",\"label\":\"data-pool\",\"length\":4096},"
        "{\"address\":\"0x00150000\",\"label\":\"import-stubs\",\"length\":4096}],"
        "\"pep_argument\":{\"address\":\"0x00300000\",\"length\":256,"
        "\"register\":3,\"parameter_count\":0,\"parameters\":[]},"
        "\"init_space\":{\"address\":\"0x00320000\",\"length\":4096}},"
        "\"runtime_layout\":{\"mem_size\":\"0x00400000\","
        "\"toc_base\":\"0x00100000\",\"descriptor_base\":\"0x00110000\","
        "\"fd_table_base\":\"0x00120000\",\"descriptor_pool_base\":\"0x00140000\","
        "\"data_pool_base\":\"0x00148000\",\"stub_base\":\"0x00150000\","
        "\"stack_base\":\"0x00180000\",\"local_base\":\"0x00200000\","
        "\"local_stack_size\":131072},"
        "\"initial_state\":{\"gpr\":["
        "{\"reg\":1,\"value\":\"0x00188000\"},"
        "{\"reg\":2,\"value\":\"0x00100000\"},"
        "{\"reg\":31,\"value\":\"0x00208000\"}],"
        "\"lr\":\"0xfffffff0\",\"ctr\":\"0x0\","
        "\"cr_unknown\":[0,1,2,3,4,5,6,7],\"cr_so_unknown\":[],"
        "\"xer_unknown\":[32,33,36,37,38,39,41,42,43],"
        "\"xer_unmodelled_bits\":[34,35,40],"
        "\"stack_save\":{\"register\":1,\"offset\":32,\"value\":\"0x00100000\"}},"
        "\"unknown_policy\":{\"object_unmapped_header\":true,\"static_page\":true,"
        "\"stacks\":true,\"pep_argument\":false},"
        "\"activation\":{\"static_address\":\"0x%08" PRIx64 "\","
        "\"static_size\":%u,\"known_static_writes\":[],"
        "\"init_unknown\":[],\"init_resolved\":[],"
        "\"init_space_pointers\":[],\"static_initialized\":%s},"
        "\"startup_flags\":{\"source\":\"object bytes only\",\"flags\":[]},"
        "\"system_constants\":{\"source\":\"ibmi-system-constants\","
        "\"constants\":["
        "{\"address\":\"0xffffffffffff8148\",\"source\":\"measured\","
        "\"unknown_mask\":\"0xfffffffffff00000\",\"value\":\"0x000000000006666a\"},"
        "{\"address\":\"0xffffffffffff8160\",\"source\":\"measured\","
        "\"unknown_mask\":\"0xffffffff00000000\",\"value\":\"0x00000000f0f0f000\"}]}}",
        obj_name, digest, digest,
        obj.module_constants_size < 256 ? 256u : (uint64_t)obj.module_constants_size,
        static_addr, static_size, static_init ? "true" : "false");

    {
        IbmiSetup *setup = NULL;
        IbmiImageMember mem;
        void *image = NULL;
        const IbmiImageView *view;
        IbmiMachineOwner owner;
        memset(&owner, 0, sizeof(owner));
        if (ibmi_setup_parse(setup_json, strlen(setup_json), &setup,
                             err, sizeof(err)) != 0) {
            fprintf(stderr, "setup parse %s: %s\n", extract_spec, err);
            ibmi_obj_free(&obj);
            free(raw);
            return -1;
        }
        mem.obj = &obj;
        mem.setup = setup;
        mem.role = "service-program";
        mem.object_base = 0u;
        if (ibmi_image_build_multi(&mem, 1, 0, 0, NULL, 0, &image,
                                   err, sizeof(err)) != 0) {
            fprintf(stderr, "build_multi %s: %s\n", extract_spec, err);
            ibmi_setup_free(setup);
            ibmi_obj_free(&obj);
            free(raw);
            return -1;
        }
        view = ibmi_image_view(image);
        if (view == NULL
                || ibmi_machine_from_image_deferred(&owner, view,
                                                    err, sizeof(err)) != 0) {
            fprintf(stderr, "from_image %s: %s\n", extract_spec, err);
            ibmi_image_free(image);
            ibmi_setup_free(setup);
            ibmi_obj_free(&obj);
            free(raw);
            return -1;
        }
        machine = owner.machine;
        ibmi_image_free(image);
        ibmi_setup_free(setup);
    }

    rt_static = machine.static_base;
    if (ppc_ile_init_apply_at(&machine, &obj, 0u, rt_static, err, sizeof(err)) != 0) {
        fprintf(stderr, "ile_init %s: %s\n", extract_spec, err);
        ppc_machine_free(&machine);
        ibmi_obj_free(&obj);
        free(raw);
        return -1;
    }
    ppc_obj_configure_opaque_init(&machine, &obj, 0u, rt_static);
    /* Find export entry PC. */
    for (i = 0; i < obj.nprocedures; i++) {
        char pname[80] = {0};
        ibmi_text_to_ascii(obj.procedures[i].name, pname, sizeof(pname));
        if (strcmp(pname, export_name) == 0) {
            proc_idx = (uint32_t)i;
            break;
        }
    }
    if (proc_idx == UINT32_MAX || obj.procedures[proc_idx].code_file_offset < 0) {
        fprintf(stderr, "export %s not found in %s\n", export_name, extract_spec);
        ppc_machine_free(&machine);
        ibmi_obj_free(&obj);
        free(raw);
        return -1;
    }
    entry_pc = (uint64_t)obj.procedures[proc_idx].code_file_offset;
    machine.pc = entry_pc;
    machine.no_recording = 1;
    machine.service_log = test_service_log;
    for (i = 0; i < n_services; i++) {
        if (ppc_service_enable(&machine, services[i], NULL, 0,
                               err, sizeof(err)) != 0) {
            fprintf(stderr, "enable %s on %s: %s\n", services[i], export_name, err);
            ppc_machine_free(&machine);
            ibmi_obj_free(&obj);
            free(raw);
            return -1;
        }
    }
    /* Prepare (out: varchar, in: varchar) arguments at 0x300000. */
    machine.gpr[3] = 0x00300000u;
    ppc_mark_unknown(&machine, 0x00310000u, 260u);
    ppc_write(&machine, 0x00300010u, 8, 0x8000000000000000ull);
    ppc_write(&machine, 0x00300018u, 8, 0x00310000u);
    ppc_set_tag(&machine, 0x00300010u, 0x8000000000000000ull);
    ppc_write(&machine, 0x00300020u, 8, 0x8000000000000000ull);
    ppc_write(&machine, 0x00300028u, 8, 0x00311000u);
    ppc_set_tag(&machine, 0x00300020u, 0x8000000000000000ull);
    in_buf[0] = (uint8_t)((in_len >> 8) & 0xffu);
    in_buf[1] = (uint8_t)(in_len & 0xffu);
    ascii_to_ebcdic(in_ascii, in_buf + 2, in_len);
    ppc_write_bytes(&machine, 0x00311000u, in_buf, in_len + 2u);

    ppc_run(&machine, 100000u);
    if (!(machine.halted && machine.stop_kind == 0
          && strcmp(machine.halt_reason, "return sentinel") == 0)) {
        fprintf(stderr, "%s('%s') stopped at kind=%d msg='%s' halt='%s' pc=0x%llx\n",
                export_name, in_ascii, machine.stop_kind, machine.stop_msg,
                machine.halt_reason, (unsigned long long)machine.pc);
        ppc_machine_free(&machine);
        ibmi_obj_free(&obj);
        free(raw);
        return -1;
    }
    out_len = (uint16_t)((machine.mem[0x00310000u] << 8)
                         | machine.mem[0x00310001u]);
    ebcdic_to_ascii(machine.mem + 0x00310002u, out_len, out_ascii, out_cap);

    ppc_machine_free(&machine);
    ibmi_obj_free(&obj);
    free(raw);
    return 0;
}

/* 3. SRV_BASE36 direct calls matching live PUB400 BASE36PRB rows 1-4. */
static int test_srv_base36_direct(void)
{
    static const struct { const char *in; const char *want; } cases[] = {
        {"09", "1A"},
        {"1A", "1B"},
        {"1B", "1C"},
        {"99", "AA"}
    };
    static const char *const svcs[] = {"qrnx-xlate"};
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char got[64] = {0};
        CHECK(call_srvpgm_varchar(
                  "../objects/mconsjlennon/ROBKRAUDYB_SRV_BASE36.savf",
                  "SRV_BASE36:SRVPGM", "BASE36ADD", svcs, 1,
                  cases[i].in, strlen(cases[i].in), got, sizeof(got)) == 0,
              "BASE36ADD('%s') failed", cases[i].in);
        CHECK(strcmp(got, cases[i].want) == 0,
              "BASE36ADD('%s') = '%s', expected '%s'",
              cases[i].in, got, cases[i].want);
    }
    printf("PASS test_srv_base36_direct (4 PUB400-verified cases)\n");
    return 0;
}

/* 4. SRV_STR CENTERSTR end-to-end matching live PUB400 row 5 + edge cases
 *    (NOMAIN static TOC fix + binary-to-packed-r4 + packed-div-128 +
 *    packed-to-binary-128). */
static int test_srv_str_direct(void)
{
    static const struct { const char *in; const char *want; } cases[] = {
        /* PUB400 row 5: CenterStr('Inquiry             ') returns VARCHAR
         * pad_left(6) + 'Inquiry'(7) = len 13 (fixed CHAR(20) caller pads 7) */
        {"Inquiry             ", "      Inquiry"},
        /* Even padding: (10 - 4) / 2 = 3 leading spaces + 'TEST' = len 7 */
        {"TEST      ", "   TEST"},
        /* Full-width string (no room to pad) */
        {"ABCDEF", "ABCDEF"},
        /* All spaces: (4 - 0) / 2 = 2 leading spaces */
        {"    ", "  "}
    };
    static const char *const svcs[] = {
        "binary-to-packed-r4",
        "packed-div-128",
        "packed-to-binary-128"
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char got[64] = {0};
        CHECK(call_srvpgm_varchar(
                  "../objects/mconsjlennon/ROBKRAUDYB_SRV_STR.savf",
                  "SRV_STR:SRVPGM", "CENTERSTR", svcs, 3,
                  cases[i].in, strlen(cases[i].in), got, sizeof(got)) == 0,
              "CENTERSTR('%s') failed", cases[i].in);
        CHECK(strcmp(got, cases[i].want) == 0,
              "CENTERSTR('%s') = '%s' (len %zu), expected '%s' (len %zu)",
              cases[i].in, got, strlen(got), cases[i].want,
              strlen(cases[i].want));
    }
    printf("PASS test_srv_str_direct (4 cases including PUB400 row 5 CENTERSTR)\n");
    return 0;
}

/* Write N PEP parameters into machine.gpr[3] (standard 0x80+0x20*i layout). */
static void install_pep_params(PpcMachine *machine, const uint8_t *const *vals,
                               const size_t *lens, size_t count)
{
    uint64_t pep = machine->gpr[3];
    size_t i;
    ppc_write(machine, pep + 4u, 4u, (uint64_t)count);
    for (i = 0; i < count; i++) {
        uint64_t desc = pep + 0x80u + 0x20u * (uint64_t)i;
        uint64_t val = desc + 0x10u;
        ppc_write(machine, pep + 8u * (uint64_t)(i + 1u), 8u, desc);
        ppc_write(machine, desc, 8u, 0x8000000000000000ull);
        ppc_write(machine, desc + 8u, 8u, val);
        ppc_set_tag(machine, desc, 0x8000000000000000ull);
        ppc_write_bytes(machine, val, vals[i], lens[i]);
    }
}

/* 5. DATEADJR end-to-end (6 PEP params, _QRNX_DT_CVT + _QRNX_DT_INC). */
static int test_dateadjr_e2e(void)
{
    static const struct {
        const char *in_date;
        uint8_t adj_packed[3]; /* packed(5,0) */
        const char *adj_type;
        const char *in_fmt;
        const char *out_fmt;
        const char *want_out;
    } cases[] = {
        /* PUB400 row 7 DATEADJR_DAYS */
        {"2026-11-22", {0x00, 0x01, 0x0F}, "*DAYS  ", "*ISO      ", "*ISO      ", "2026-12-02"},
        /* PUB400 row 8 DATEADJR_MON */
        {"2026-11-22", {0x00, 0x00, 0x1D}, "*MONTHS", "*ISO      ", "*EUR      ", "22.10.2026"},
        /* *YEARS leap-day clamping + *USA */
        {"2024-02-29", {0x00, 0x00, 0x1F}, "*YEARS ", "*ISO      ", "*USA      ", "02/28/2025"},
        /* *MONTHS end-of-month clamping */
        {"2026-01-31", {0x00, 0x00, 0x1F}, "*MONTHS", "*ISO      ", "*ISO      ", "2026-02-28"}
    };
    const char *obj_path = "build/mconsjlennon_dateadjr.obj";
    size_t i;

    CHECK(extract_savf_to_path("../objects/mconsjlennon/ROBKRAUDYB_DATEADJR.savf",
                               "DATEADJR:PGM", obj_path, NULL, NULL) == 0,
          "extract DATEADJR");

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PpcMachine machine;
        PpcObjStats stats;
        char err[384];
        uint8_t p0[10], p1[10], p3[7], p4[10], p5[10];
        const uint8_t *vals[6];
        static const size_t lens[6] = {10, 10, 3, 7, 10, 10};
        char got[16] = {0};

        memset(&machine, 0, sizeof(machine));
        memset(&stats, 0, sizeof(stats));
        CHECK(ppc_obj_prepare_multi(NULL, obj_path, NULL, NULL, NULL, "PEP",
                                    NULL, 0, NULL, 0, &machine, &stats,
                                    err, sizeof(err)) == 0,
              "prepare DATEADJR: %s", err);
        machine.no_recording = 1;
        machine.service_log = test_service_log;
        CHECK(ppc_service_enable(&machine, "assoc-ccsid", NULL, 0,
                                 err, sizeof(err)) == 0
              && ppc_service_enable(&machine, "dt-cvt", NULL, 0,
                                    err, sizeof(err)) == 0
              && ppc_service_enable(&machine, "dt-inc", NULL, 0,
                                    err, sizeof(err)) == 0,
              "enable DATEADJR services: %s", err);

        ascii_to_ebcdic(cases[i].in_date, p0, 10);
        memset(p1, 0x40, 10);
        ascii_to_ebcdic(cases[i].adj_type, p3, 7);
        ascii_to_ebcdic(cases[i].in_fmt, p4, 10);
        ascii_to_ebcdic(cases[i].out_fmt, p5, 10);
        vals[0] = p0;
        vals[1] = p1;
        vals[2] = cases[i].adj_packed;
        vals[3] = p3;
        vals[4] = p4;
        vals[5] = p5;
        install_pep_params(&machine, vals, lens, 6);

        ppc_run(&machine, 200000u);
        if (!(machine.halted && machine.stop_kind == 0
              && strcmp(machine.halt_reason, "return sentinel") == 0)) {
            fprintf(stderr, "DATEADJR case %zu stopped at kind=%d msg='%s' halt='%s' pc=0x%llx\n",
                    i, machine.stop_kind, machine.stop_msg,
                    machine.halt_reason, (unsigned long long)machine.pc);
            ppc_machine_free(&machine);
            unlink(obj_path);
            failures++;
            return -1;
        }
        ebcdic_to_ascii(machine.mem + 0x00300000u + 0x80u + 0x20u + 0x10u,
                        10, got, sizeof(got));
        ppc_machine_free(&machine);
        CHECK(strcmp(got, cases[i].want_out) == 0,
              "DATEADJR case %zu: got '%s', want '%s'",
              i, got, cases[i].want_out);
    }
    unlink(obj_path);
    printf("PASS test_dateadjr_e2e (4 cases including PUB400 DAYS/MONTHS/EUR/USA)\n");
    return 0;
}

/* 5b. DATEADJC end-to-end (2 CLLE output PEP params, RTVJOBA + RTVSYSVAL). */
static int test_dateadjc_e2e(void)
{
    const char *obj_path = "build/mconsjlennon_dateadjc.obj";
    int pass;

    CHECK(extract_savf_to_path("../objects/mconsjlennon/ROBKRAUDYB_DATEADJC.savf",
                               "DATEADJC:PGM", obj_path, NULL, NULL) == 0,
          "extract DATEADJC");

    for (pass = 0; pass < 2; pass++) {
        PpcMachine machine;
        PpcObjStats stats;
        IbmiClJob job;
        char err[384];
        uint8_t p0[4] = {0x40, 0x40, 0x40, 0x40};
        uint8_t p1[3] = {0x40, 0x40, 0x40};
        const uint8_t *vals[2] = {p0, p1};
        static const size_t lens[2] = {4, 3};
        char got0[8] = {0};
        char got1[8] = {0};

        memset(&machine, 0, sizeof(machine));
        memset(&stats, 0, sizeof(stats));
        ibmi_cl_job_init(&job);
        CHECK(ppc_obj_prepare_multi(NULL, obj_path, NULL, NULL, NULL, "PEP",
                                    NULL, 0, NULL, 0, &machine, &stats,
                                    err, sizeof(err)) == 0,
              "prepare DATEADJC: %s", err);
        machine.no_recording = 1;
        machine.service_log = test_service_log;
        job.machine = &machine;
        machine.cl_job = &job;
        CHECK(ppc_service_enable(&machine, "cl-command", NULL, 0,
                                 err, sizeof(err)) == 0,
              "enable DATEADJC cl-command: %s", err);
        CHECK(ibmi_cl_install_first_command(&machine, err, sizeof(err)) == 0,
              "install CL first command on DATEADJC: %s", err);

        install_pep_params(&machine, vals, lens, 2);
        if (pass == 1) {
            /* Pass 1: mark output buffers completely unknown to prove
             * RTVJOBA/RTVSYSVAL write output variables without reading them. */
            ppc_mark_unknown(&machine, 0x00300000u + 0x80u + 0x10u, 4u);
            ppc_mark_unknown(&machine, 0x00300000u + 0x80u + 0x20u + 0x10u, 3u);
        }

        ppc_run(&machine, 200000u);
        if (!(machine.halted && machine.stop_kind == 0
              && strcmp(machine.halt_reason, "return sentinel") == 0)) {
            fprintf(stderr, "DATEADJC pass %d stopped at kind=%d msg='%s' halt='%s' pc=0x%llx\n",
                    pass, machine.stop_kind, machine.stop_msg,
                    machine.halt_reason, (unsigned long long)machine.pc);
            ibmi_cl_job_close(&job);
            ppc_machine_free(&machine);
            unlink(obj_path);
            failures++;
            return -1;
        }
        ebcdic_to_ascii(machine.mem + 0x00300000u + 0x80u + 0x10u,
                        4, got0, sizeof(got0));
        ebcdic_to_ascii(machine.mem + 0x00300000u + 0x80u + 0x20u + 0x10u,
                        3, got1, sizeof(got1));
        ibmi_cl_job_close(&job);
        ppc_machine_free(&machine);
        CHECK(strcmp(got0, "*YMD") == 0 && strcmp(got1, "YMD") == 0,
              "DATEADJC pass %d: got ('%s', '%s'), want ('*YMD', 'YMD')",
              pass, got0, got1);
    }
    unlink(obj_path);
    printf("PASS test_dateadjc_e2e (PUB400 row 6 *YMD|YMD, init + unknown outputs)\n");
    return 0;
}

/* Display callback helpers for direct in-process BTIR + BOOTH screen checks. */
static void sync_indds_in(IbmiDspSession *sess, const uint8_t *indds)
{
    unsigned n;
    if (indds == NULL) {
        return;
    }
    for (n = 1; n <= 99; n++) {
        ibmi_dsp_set_indicator(sess, n, indds[n - 1] == 0xF1u);
    }
}

static void sync_indds_out(const IbmiDspSession *sess, uint8_t *indds)
{
    unsigned n;
    if (indds == NULL) {
        return;
    }
    for (n = 1; n <= 99; n++) {
        indds[n - 1] = ibmi_dsp_indicator(sess, n) ? 0xF1u : 0xF0u;
    }
}

static int aid_to_ka_idx(uint8_t aid)
{
    if (aid >= 0x31u && aid <= 0x3Cu) {
        return (int)(aid - 0x31u);
    }
    if (aid >= 0xB1u && aid <= 0xBCu) {
        return (int)(aid - 0xB1u + 12u);
    }
    return -1;
}

static int test_dspf_exfmt_cb(void *session, void *script, size_t *cursor,
                              const char *format, const uint8_t *indds,
                              const uint8_t *out_buf, size_t out_len,
                              uint8_t *out_aid, uint8_t *out_indds,
                              uint8_t *in_buf, size_t in_cap,
                              int *out_ka_ky_idx,
                              char *err, size_t err_size)
{
    IbmiDspSession *sess = (IbmiDspSession *)session;
    uint8_t aid;
    sync_indds_in(sess, indds);
    if (out_buf != NULL && out_len > 0) {
        if (!ibmi_dsp_indara(sess)) {
            const uint8_t *inds = NULL;
            size_t cnt = ibmi_dsp_option_indicators(sess, format, &inds);
            size_t i;
            if (out_len < cnt) {
                snprintf(err, err_size, "short out_buf");
                return -1;
            }
            for (i = 0; i < cnt; i++) {
                ibmi_dsp_set_indicator(sess, inds[i], out_buf[i] == 0xF1u);
            }
            out_buf += cnt;
            out_len -= cnt;
        }
        if (ibmi_dsp_set_buffer(sess, format, out_buf, out_len,
                                err, err_size) != 0) {
            return -1;
        }
    }
    if (ibmi_dsp_script_step_exfmt((IbmiDspScript *)script, cursor,
                                   sess, format, err, err_size) != 0) {
        return -1;
    }
    aid = ibmi_dsp_aid(sess);
    if (out_aid != NULL) {
        *out_aid = aid;
    }
    if (out_ka_ky_idx != NULL) {
        *out_ka_ky_idx = aid_to_ka_idx(aid);
    }
    sync_indds_out(sess, out_indds);
    if (in_buf != NULL && in_cap > 0) {
        uint8_t *dst = in_buf;
        size_t cap = in_cap;
        memset(in_buf, 0x40, in_cap);
        if (!ibmi_dsp_indara(sess)) {
            const uint8_t *inds = NULL;
            size_t cnt = ibmi_dsp_response_indicators(sess, format, &inds);
            size_t i;
            for (i = 0; i < cnt && i < cap; i++) {
                dst[i] = ibmi_dsp_indicator(sess, inds[i]) ? 0xF1u : 0xF0u;
            }
            dst += cnt < cap ? cnt : cap;
            cap -= cnt < cap ? cnt : cap;
        }
        if (cap > 0) {
            (void)ibmi_dsp_copy_input_buffer(sess, format, dst, cap);
        }
    }
    return 0;
}

static void attach_test_dspf(PpcMachine *machine, const char *name,
                             const IbmiDspFile *dspf, IbmiDspSession *sess,
                             IbmiDspScript *script)
{
    PpcJobFile *jf = &machine->job_files[machine->n_job_files++];
    size_t i;
    memset(jf, 0, sizeof(*jf));
    snprintf(jf->name, sizeof(jf->name), "%s", name);
    jf->kind = PPC_FILE_DSPF;
    jf->store = sess;
    jf->dsp_session = sess;
    jf->dsp_script = script;
    jf->dsp_exfmt = test_dspf_exfmt_cb;
    jf->indara = dspf->indara != 0;
    jf->dspf_format_count = dspf->format_count;
    for (i = 0; i < dspf->format_count && i < 8; i++) {
        snprintf(jf->dspf_formats[i], sizeof(jf->dspf_formats[i]), "%s",
                 dspf->formats[i].name);
    }
}

/* 6. BTIR + SRV_BASE36 end-to-end verifying live rolled display fields. */
static int test_btir_e2e(void)
{
    const char *btir_path = "build/mconsjlennon_btir.obj";
    const char *srv_path = "build/mconsjlennon_srv_base36.obj";
    const char *srvs[1];
    PpcMachine machine;
    PpcObjStats stats;
    IbmiDspFile *dspf = calloc(1, sizeof(*dspf));
    IbmiDspSession *sess = NULL;
    IbmiDspScript *script = NULL;
    char err[384];
    char val[32] = {0}, v16[32] = {0}, v17[32] = {0}, v18[32] = {0}, sh_pgm[32] = {0};

    CHECK(dspf != NULL, "oom");
    CHECK(extract_savf_to_path("../objects/mconsjlennon/ROBKRAUDYB_BTIR.savf",
                               "BTIR:PGM", btir_path, NULL, NULL) == 0
          && extract_savf_to_path("../objects/mconsjlennon/ROBKRAUDYB_SRV_BASE36.savf",
                                  "SRV_BASE36:SRVPGM", srv_path, NULL, NULL) == 0,
          "extract BTIR + SRV_BASE36");

    memset(&machine, 0, sizeof(machine));
    memset(&stats, 0, sizeof(stats));
    srvs[0] = srv_path;
    CHECK(ppc_obj_prepare_multi(NULL, btir_path, NULL, NULL, NULL, "PEP",
                                srvs, 1, NULL, 0, &machine, &stats,
                                err, sizeof(err)) == 0,
          "prepare BTIR: %s", err);
    machine.no_recording = 1;
    machine.service_log = test_service_log;
    CHECK(ibmi_dsp_parse_file(dspf, "tests/mconsjlennon/BTID.DSPF.dds",
                              NULL, 0, err, sizeof(err)) == 0,
          "parse BTID.DSPF.dds: %s", err);
    sess = ibmi_dsp_session_create(dspf, err, sizeof(err));
    CHECK(sess != NULL, "create BTID session: %s", err);
    script = ibmi_dsp_script_load("tests/mconsjlennon/btir-roll.script",
                                  err, sizeof(err));
    CHECK(script != NULL, "load btir-roll.script: %s", err);
    attach_test_dspf(&machine, "BTID", dspf, sess, script);

    CHECK(ppc_service_enable(&machine, "db-open", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "ws-exfmt", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "db-close", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "assoc-ccsid", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "qrnx-xlate", NULL, 0, err, sizeof(err)) == 0,
          "enable BTIR services: %s", err);

    ppc_run(&machine, 200000u);
    CHECK(machine.halted && machine.stop_kind == 0
          && strcmp(machine.halt_reason, "return sentinel") == 0,
          "BTIR stopped at kind=%d msg='%s' halt='%s'",
          machine.stop_kind, machine.stop_msg, machine.halt_reason);
    CHECK(ibmi_dsp_get_field(sess, "SCREEN", "SH_PGM", sh_pgm, sizeof(sh_pgm)) == 0
          && ibmi_dsp_get_field(sess, "SCREEN", "VAL", val, sizeof(val)) == 0
          && ibmi_dsp_get_field(sess, "SCREEN", "VAL16", v16, sizeof(v16)) == 0
          && ibmi_dsp_get_field(sess, "SCREEN", "VAL17", v17, sizeof(v17)) == 0
          && ibmi_dsp_get_field(sess, "SCREEN", "VAL18", v18, sizeof(v18)) == 0,
          "read BTID screen fields");
    CHECK(strncmp(val, "1C", 2) == 0
          && strncmp(v16, "09", 2) == 0
          && strncmp(v17, "1A", 2) == 0
          && strncmp(v18, "1B", 2) == 0,
          "BTIR rolled screen fields: SH_PGM='%s' VAL='%s' VAL16='%s' VAL17='%s' VAL18='%s'",
          sh_pgm, val, v16, v17, v18);

    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(sess);
    ibmi_dsp_file_clear(dspf);
    free(dspf);
    ppc_machine_free(&machine);
    unlink(btir_path);
    unlink(srv_path);
    printf("PASS test_btir_e2e (VAL16=09, VAL17=1A, VAL18=1B, VAL=1C)\n");
    return 0;
}

/* 7. BOOTH (SNGCHCFLD, INDARA=0, no INFDS) end-to-end verifying F2/F3/IN01. */
static int test_booth_e2e(void)
{
    const char *booth_path = "build/mconsjlennon_booth.obj";
    PpcMachine machine;
    PpcObjStats stats;
    IbmiDspFile *dspf = calloc(1, sizeof(*dspf));
    IbmiDspSession *sess = NULL;
    IbmiDspScript *script = NULL;
    char err[384];
    char f2[40] = {0}, f3[40] = {0};

    CHECK(dspf != NULL, "oom");
    CHECK(extract_savf_to_path("../objects/mconsjlennon/ROBKRAUDYB_BOOTH.savf",
                               "BOOTH:PGM", booth_path, NULL, NULL) == 0,
          "extract BOOTH");

    memset(&machine, 0, sizeof(machine));
    memset(&stats, 0, sizeof(stats));
    CHECK(ppc_obj_prepare_multi(NULL, booth_path, NULL, NULL, NULL, "PEP",
                                NULL, 0, NULL, 0, &machine, &stats,
                                err, sizeof(err)) == 0,
          "prepare BOOTH: %s", err);
    machine.no_recording = 1;
    machine.service_log = test_service_log;
    CHECK(ibmi_dsp_parse_file(dspf, "tests/mconsjlennon/BOOTH.DSPF.dds",
                              NULL, 0, err, sizeof(err)) == 0,
          "parse BOOTH.DSPF.dds: %s", err);
    sess = ibmi_dsp_session_create(dspf, err, sizeof(err));
    CHECK(sess != NULL, "create BOOTH session: %s", err);
    script = ibmi_dsp_script_load("tests/mconsjlennon/booth-flow.script",
                                  err, sizeof(err));
    CHECK(script != NULL, "load booth-flow.script: %s", err);
    attach_test_dspf(&machine, "BOOTH", dspf, sess, script);

    CHECK(ppc_service_enable(&machine, "resolve-pointer", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "db-open", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "ws-exfmt", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "db-close", NULL, 0, err, sizeof(err)) == 0
          && ppc_service_enable(&machine, "assoc-ccsid", NULL, 0, err, sizeof(err)) == 0,
          "enable BOOTH services: %s", err);

    ppc_run(&machine, 200000u);
    CHECK(machine.halted && machine.stop_kind == 0
          && strcmp(machine.halt_reason, "return sentinel") == 0,
          "BOOTH stopped at kind=%d msg='%s' halt='%s'",
          machine.stop_kind, machine.stop_msg, machine.halt_reason);
    CHECK(ibmi_dsp_get_field(sess, "FMT01", "F2", f2, sizeof(f2)) == 0
          && ibmi_dsp_get_field(sess, "FMT01", "F3", f3, sizeof(f3)) == 0,
          "read BOOTH screen fields");
    CHECK(strncmp(f2, "Last Choice was 0", 17) == 0,
          "BOOTH F2='%s', expected 'Last Choice was 0'", f2);
    CHECK(strncmp(f3, "There is no default Choice", 26) == 0,
          "BOOTH F3='%s', expected 'There is no default Choice'", f3);
    /* Loop ran 3 times, flipping *IN01: off->on (1), on->off (2), off->on (3). */
    CHECK(ibmi_dsp_indicator(sess, 1) == 1,
          "BOOTH inline option indicator *IN01 expected ON on 3rd cycle");

    ibmi_dsp_script_free(script);
    ibmi_dsp_session_destroy(sess);
    ibmi_dsp_file_clear(dspf);
    free(dspf);
    ppc_machine_free(&machine);
    unlink(booth_path);
    printf("PASS test_booth_e2e (F2='%.*s', F3='%.*s', IN01=1)\n",
           17, f2, 26, f3);
    return 0;
}

/* 8. Negative tests for dt-inc and qrnx-xlate (fail closed before writes). */
static int test_negative_dt_inc_and_xlate(void)
{
    PpcMachine m;
    char err[256];
    uint8_t iso_desc[16] = {0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x0a,
                            0x60, 0, 0, 0, 0, 0, 0, 0};
    uint8_t bad_dur[16]  = {0x00, 0x04, 0x00, 0x10, 0x00, 0x00, 0x00, 0x0f,
                            0xff, 0, 0, 0, 0, 0, 0, 0};
    uint8_t days_dur[16] = {0x00, 0x04, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x0f,
                            0xff, 0, 0, 0, 0, 0, 0, 0};
    uint8_t opts[8] = {0x01, 0, 0, 0, 0, 0, 0, 0};
    uint8_t sentinel[10] = {0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                            0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
    uint8_t d9999[10];
    uint8_t bad_packed[8] = {0, 0, 0, 0, 0, 0, 0, 0x00}; /* invalid sign nibble */
    uint8_t plus1[8] = {0, 0, 0, 0, 0, 0, 0, 0x1F};
    int tc;

    ascii_to_ebcdic("9999-12-31", d9999, 10);

    for (tc = 0; tc < 3; tc++) {
        memset(&m, 0, sizeof(m));
        ppc_machine_init(&m, 0x20000u);
        CHECK(m.mem != NULL, "init machine");
        m.stubs = calloc(1, sizeof(*m.stubs));
        CHECK(m.stubs != NULL, "alloc stub");
        m.n_stubs = 1;
        m.stubs[0].site = 0x1000u;
        m.stubs[0].kind = PPC_STUB_BOUNDARY;
        m.stubs[0].rule = -1;
        m.stubs[0].service_rule = -1;
        m.service_log = test_service_log;
        snprintf(m.stubs[0].name, sizeof(m.stubs[0].name), "_QRNX_DT_INC");
        snprintf(m.stubs[0].label, sizeof(m.stubs[0].label), "_QRNX_DT_INC");
        CHECK(ppc_service_enable(&m, "dt-inc", NULL, 0, err, sizeof(err)) == 0,
              "enable dt-inc: %s", err);

        m.pc = 0x1000u;
        m.lr = 0x2000u;
        m.gpr[3] = 0x3000u;
        /* Arg block at 0x3000: +32 dest_desc(0x4000), +48 src_desc(0x4020),
         * +64 dur_desc(0x4040), +80 opts(0x4060). */
        ppc_write(&m, 0x3020u, 8, 0x8000000000000000ull);
        ppc_write(&m, 0x3028u, 8, 0x4000u);
        ppc_set_tag(&m, 0x3020u, 0x8000000000000000ull);
        ppc_write(&m, 0x3030u, 8, 0x8000000000000000ull);
        ppc_write(&m, 0x3038u, 8, 0x4020u);
        ppc_set_tag(&m, 0x3030u, 0x8000000000000000ull);
        ppc_write(&m, 0x3040u, 8, 0x8000000000000000ull);
        ppc_write(&m, 0x3048u, 8, 0x4040u);
        ppc_set_tag(&m, 0x3040u, 0x8000000000000000ull);
        ppc_write(&m, 0x3050u, 8, 0x8000000000000000ull);
        ppc_write(&m, 0x3058u, 8, 0x4060u);
        ppc_set_tag(&m, 0x3050u, 0x8000000000000000ull);

        ppc_write_bytes(&m, 0x4000u, iso_desc, 16);
        ppc_write(&m, 0x4010u, 8, 0x8000000000000000ull);
        ppc_write(&m, 0x4018u, 8, 0x5000u);
        ppc_set_tag(&m, 0x4010u, 0x8000000000000000ull);

        ppc_write_bytes(&m, 0x4020u, iso_desc, 16);
        ppc_write(&m, 0x4030u, 8, 0x8000000000000000ull);
        ppc_write(&m, 0x4038u, 8, 0x5020u);
        ppc_set_tag(&m, 0x4030u, 0x8000000000000000ull);

        ppc_write_bytes(&m, 0x4040u, tc == 0 ? bad_dur : days_dur, 16);
        ppc_write(&m, 0x4050u, 8, 0x8000000000000000ull);
        ppc_write(&m, 0x4058u, 8, 0x5040u);
        ppc_set_tag(&m, 0x4050u, 0x8000000000000000ull);

        ppc_write_bytes(&m, 0x4060u, opts, 8);
        ppc_write_bytes(&m, 0x5000u, sentinel, 10);
        ppc_write_bytes(&m, 0x5020u, d9999, 10);
        ppc_write_bytes(&m, 0x5040u, tc == 1 ? bad_packed : plus1, 8);

        ppc_run(&m, 4u);
        CHECK(m.stop_kind != 0 && m.stop_msg[0] != '\0' && m.pc == 0x1000u,
              "dt-inc negative case %d must fail closed (stop=%s)",
              tc, m.stop_msg);
        CHECK(memcmp(m.mem + 0x5000u, sentinel, 10) == 0,
              "dt-inc negative case %d mutated destination before failing", tc);
        ppc_machine_free(&m);
    }

    /* Negative qrnx-xlate: start position 0 must fail closed without writing. */
    memset(&m, 0, sizeof(m));
    ppc_machine_init(&m, 0x20000u);
    CHECK(m.mem != NULL, "init xlate machine");
    m.stubs = calloc(1, sizeof(*m.stubs));
    CHECK(m.stubs != NULL, "alloc xlate stub");
    m.n_stubs = 1;
    m.stubs[0].site = 0x1000u;
    m.stubs[0].kind = PPC_STUB_BOUNDARY;
    m.stubs[0].rule = -1;
    m.stubs[0].service_rule = -1;
    m.service_log = test_service_log;
    snprintf(m.stubs[0].name, sizeof(m.stubs[0].name), "_QRNX_XLATE_1");
    snprintf(m.stubs[0].label, sizeof(m.stubs[0].label), "_QRNX_XLATE_1");
    CHECK(ppc_service_enable(&m, "qrnx-xlate", NULL, 0, err, sizeof(err)) == 0,
          "enable qrnx-xlate: %s", err);
    m.pc = 0x1000u;
    m.lr = 0x2000u;
    m.gpr[3] = 0x3000u;
    m.gpr[4] = 2u; /* from_len */
    m.gpr[5] = 2u; /* to_len */
    m.gpr[6] = 4u; /* src_len */
    m.gpr[7] = 0u; /* invalid 1-based start == 0 */
    ppc_write_bytes(&m, 0x5000u, sentinel, 4);
    ppc_write(&m, 0x3020u, 8, 0x8000000000000000ull);
    ppc_write(&m, 0x3028u, 8, 0x5000u);
    ppc_set_tag(&m, 0x3020u, 0x8000000000000000ull);
    ppc_run(&m, 4u);
    CHECK(m.stop_kind != 0 && m.stop_msg[0] != '\0' && m.pc == 0x1000u,
          "qrnx-xlate start=0 must fail closed (stop=%s)", m.stop_msg);
    CHECK(memcmp(m.mem + 0x5000u, sentinel, 4) == 0,
          "qrnx-xlate start=0 mutated target");
    ppc_machine_free(&m);

    printf("PASS test_negative_dt_inc_and_xlate (4 fail-closed cases)\n");
    return 0;
}

int main(void)
{
    if (test_savf_type_filter() != 0) return 1;
    if (test_dds_indara0() != 0) return 1;
    if (test_srv_base36_direct() != 0) return 1;
    if (test_srv_str_direct() != 0) return 1;
    if (test_dateadjr_e2e() != 0) return 1;
    if (test_dateadjc_e2e() != 0) return 1;
    if (test_btir_e2e() != 0) return 1;
    if (test_booth_e2e() != 0) return 1;
    if (test_negative_dt_inc_and_xlate() != 0) return 1;
    printf("ALL McOnSJLennon tests passed (0 failures)\n");
    return failures == 0 ? 0 : 1;
}
