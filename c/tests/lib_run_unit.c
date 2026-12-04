/* Unit tests for ibmi_obj_dep_target(), ibmi_lib (*LIBL resolver),
 * ppc_obj_prepare_spec() auto-*SRVPGM binding, and ppc_services_enable_auto(). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ibmi_cl.h"
#include "ibmi_lib.h"
#include "ibmi_name.h"
#include "ibmi_obj.h"
#include "ibmi_savf_dspf.h"
#include "ppc_machine.h"
#include "ppc_run_obj.h"

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", (msg), __FILE__, __LINE__); \
        return 1; \
    } \
} while (0)

static int discard_log(void *ctx, const PpcServiceDesc *svc,
                       const PpcStub *stub, const char *prog,
                       const char *rule)
{
    (void)ctx; (void)svc; (void)stub; (void)prog; (void)rule;
    return 0;
}

static int test_dep_targets(void)
{
    IbmiLibList libl;
    uint8_t *data = NULL;
    size_t size = 0;
    IbmiObj obj;
    IbmiDepTarget dep;
    char err[256];
    int found_farticle = 0, found_fvat = 0, found_fcustomer = 0;
    int found_qrnxie = 0;
    size_t i;

    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, "ROBKRAUDY2=../objects/mcontobi",
                        err, sizeof(err)) == 0, "add mcontobi lib");
    CHECK(ibmi_libl_load_object(&libl, "ROBKRAUDY2", "ORD100",
                                IBMI_RESOLVE_PGM, &data, &size,
                                NULL, 0, NULL, 0, err, sizeof(err)) == 0,
          "load ORD100 from lib");
    CHECK(ibmi_obj_parse(data, size, &obj, err, sizeof(err)) == 0,
          "parse ORD100");
    CHECK(obj.has_activation && obj.activation.ndeps >= 7,
          "ORD100 has >=7 activation deps");
    for (i = 0; i < obj.activation.ndeps; i++) {
        CHECK(ibmi_obj_dep_target(&obj, i, &dep) == 0, "decode ORD100 dep");
        CHECK(dep.obj_type == 0x0203u, "dep is *SRVPGM");
        if (strcmp(dep.name, "FARTICLE") == 0
                && strcmp(dep.library, "ROBKRAUDY2") == 0) {
            found_farticle = 1;
        } else if (strcmp(dep.name, "FVAT") == 0
                && strcmp(dep.library, "ROBKRAUDY2") == 0) {
            found_fvat = 1;
        } else if (strcmp(dep.name, "FCUSTOMER") == 0
                && strcmp(dep.library, "ROBKRAUDY2") == 0) {
            found_fcustomer = 1;
        } else if (strcmp(dep.name, "QRNXIE") == 0
                && strcmp(dep.library, "QSYS") == 0) {
            found_qrnxie = 1;
        }
    }
    CHECK(found_farticle && found_fvat && found_fcustomer && found_qrnxie,
          "ORD100 deps include FARTICLE, FVAT, FCUSTOMER, QSYS/QRNXIE");
    CHECK(ibmi_obj_dep_target(&obj, obj.activation.ndeps, &dep) != 0,
          "out-of-range dep index fails");

    ibmi_obj_free(&obj);
    free(data);

    /* OPM.obj has no activation header -> dep_target returns -1 cleanly. */
    CHECK(ibmi_libl_load_object(&libl, NULL, "OPM", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == 0, "load OPM");
    CHECK(ibmi_obj_parse(data, size, &obj, err, sizeof(err)) == 0, "parse OPM");
    CHECK(ibmi_obj_dep_target(&obj, 0, &dep) != 0, "OPM has no deps");
    ibmi_obj_free(&obj);
    free(data);
    ibmi_libl_free(&libl);
    return 0;
}

static int test_libl_resolution_and_negative(void)
{
    IbmiLibList libl;
    uint8_t *data = NULL;
    size_t size = 0;
    char lib_out[32];
    char path_out[512];
    char err[256];
    const char *bad_savf = "build/lib-run-bad.savf";
    FILE *f;

    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, "", err, sizeof(err)) != 0, "empty spec fails");
    CHECK(ibmi_libl_add(&libl, "=../objects/mcontobi", err, sizeof(err)) != 0,
          "empty lib name fails");
    CHECK(ibmi_libl_add(&libl, "LIB=", err, sizeof(err)) != 0,
          "empty path fails");
    CHECK(ibmi_libl_add(&libl, "/nonexistent/ibmi/lib/path",
                        err, sizeof(err)) != 0, "nonexistent path fails");

    CHECK(ibmi_libl_add(&libl, "ROBKRAUDY2=../objects/mcontobi",
                        err, sizeof(err)) == 0, "add mcontobi");
    CHECK(ibmi_libl_add(&libl, "../objects/mconsjlennon/ROBKRAUDYB_BTIR.savf",
                        err, sizeof(err)) == 0, "add single BTIR savf");
    CHECK(ibmi_libl_add(&libl, "../objects/mconsjlennon",
                        err, sizeof(err)) == 0, "add mconsjlennon dir");
    CHECK(ibmi_libl_add(&libl, "tests/dspf", err, sizeof(err)) == 0,
          "add dspf dir");

    /* Kind filtering: FARTICLE.obj is *SRVPGM, NOT *PGM. */
    CHECK(ibmi_libl_load_object(&libl, NULL, "FARTICLE", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == 1,
          "FARTICLE not resolved as *PGM");
    CHECK(ibmi_libl_load_object(&libl, NULL, "FARTICLE", IBMI_RESOLVE_SRVPGM,
                                &data, &size, lib_out, sizeof(lib_out),
                                path_out, sizeof(path_out),
                                err, sizeof(err)) == 0,
          "FARTICLE resolved as *SRVPGM");
    CHECK(strcmp(lib_out, "ROBKRAUDY2") == 0, "FARTICLE lib_out=ROBKRAUDY2");
    free(data);

    /* Single-SAVF entry caches parsed IbmiSavf across repeated extracts. */
    CHECK(ibmi_libl_load_object(&libl, NULL, "BTIR", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == 0, "load BTIR 1st time");
    CHECK(libl.entries[1].savf != NULL, "SAVF cached on entry");
    free(data);
    CHECK(ibmi_libl_load_object(&libl, NULL, "BTIR", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == 0, "load BTIR 2nd time");
    free(data);

    /* Directory *_<OBJ>.savf resolution for SRV_BASE36:SRVPGM. */
    CHECK(ibmi_libl_load_object(&libl, "ROBKRAUDYB", "SRV_BASE36",
                                IBMI_RESOLVE_SRVPGM, &data, &size,
                                NULL, 0, NULL, 0, err, sizeof(err)) == 0,
          "load SRV_BASE36 from dir SAVF");
    free(data);

    /* Missing object returns 1 cleanly. */
    CHECK(ibmi_libl_load_object(&libl, NULL, "NO_SUCH_PGM", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == 1,
          "missing object returns 1");

    /* DSPF DDS case-insensitive resolution (ORD100D.DSPF.dds & ART301D.dspf.dds). */
    CHECK(ibmi_libl_resolve_path(&libl, NULL, "ORD100D", IBMI_RESOLVE_DSPF,
                                 lib_out, sizeof(lib_out),
                                 path_out, sizeof(path_out),
                                 err, sizeof(err)) == 0, "resolve ORD100D");
    CHECK(ibmi_libl_resolve_path(&libl, NULL, "ART301D", IBMI_RESOLVE_DSPF,
                                 lib_out, sizeof(lib_out),
                                 path_out, sizeof(path_out),
                                 err, sizeof(err)) == 0, "resolve ART301D");
    ibmi_libl_free(&libl);

    /* Corrupt SAVF fails closed with rc == -1. */
    f = fopen(bad_savf, "wb");
    CHECK(f != NULL, "create corrupt savf");
    fwrite("not-a-valid-savf", 1, 16, f);
    fclose(f);
    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, bad_savf, err, sizeof(err)) == 0,
          "add corrupt savf");
    CHECK(ibmi_libl_load_object(&libl, NULL, "ANY", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == -1,
          "corrupt savf fails closed");
    ibmi_libl_free(&libl);
    remove(bad_savf);
    return 0;
}

static int test_auto_bind_and_auto_services(void)
{
    IbmiLibList libl;
    PpcObjPrepareSpec spec;
    PpcMachine machine;
    PpcObjStats stats;
    char err[512];
    int enabled;
    int stop;

    /* 1. ADDNUM via libl + auto-services runs to return sentinel. */
    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, "../objects/mcontobi", err, sizeof(err)) == 0,
          "add mcontobi");
    memset(&spec, 0, sizeof(spec));
    spec.libl = &libl;
    spec.pgm_name = "ADDNUM";
    spec.entry = "PEP";
    spec.no_recording = 1;
    CHECK(ppc_obj_prepare_spec(&spec, &machine, &stats, err, sizeof(err)) == 0,
          "prepare ADDNUM via libl");
    CHECK(machine.n_members == 1, "ADDNUM has 1 member");
    enabled = ppc_services_enable_auto(&machine, 1, 1, err, sizeof(err));
    CHECK(enabled >= 2, "ADDNUM auto-enables >= 2 conversion services");
    /* Second call is idempotent (enables 0 more, no duplicate error). */
    CHECK(ppc_services_enable_auto(&machine, 1, 1, err, sizeof(err)) == 0,
          "auto-enable is idempotent");
    machine.service_log = discard_log;
    stop = ppc_run(&machine, 1000000);
    CHECK(stop == 0, "ADDNUM ends normally");
    ppc_machine_free(&machine);

    /* 2. ORD100 auto-binds exactly 4 members (ORD100 + FARTICLE + FVAT + FCUSTOMER). */
    memset(&spec, 0, sizeof(spec));
    spec.libl = &libl;
    spec.pgm_name = "ORD100";
    spec.entry = "PEP";
    spec.no_recording = 1;
    CHECK(ppc_obj_prepare_spec(&spec, &machine, &stats, err, sizeof(err)) == 0,
          "prepare ORD100 via libl");
    CHECK(machine.n_members == 4, "ORD100 auto-binds 3 *SRVPGMs (4 members)");
    enabled = ppc_services_enable_auto(&machine, 1, 1, err, sizeof(err));
    CHECK(enabled >= 18, "ORD100 auto-enables all needed services");
    ppc_machine_free(&machine);
    ibmi_libl_free(&libl);

    /* 3. BTIR directly from mconsjlennon SAVF dir auto-binds SRV_BASE36. */
    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, "../objects/mconsjlennon",
                        err, sizeof(err)) == 0, "add mconsjlennon");
    memset(&spec, 0, sizeof(spec));
    spec.libl = &libl;
    spec.pgm_name = "BTIR";
    spec.entry = "PEP";
    spec.no_recording = 1;
    CHECK(ppc_obj_prepare_spec(&spec, &machine, &stats, err, sizeof(err)) == 0,
          "prepare BTIR via SAVF libl");
    CHECK(machine.n_members == 2, "BTIR auto-binds SRV_BASE36 (2 members)");
    CHECK(strcmp(machine.members[1].program, "SRV_BASE36") == 0,
          "member 1 is SRV_BASE36");
    ppc_machine_free(&machine);
    ibmi_libl_free(&libl);
    return 0;
}

static int test_dtaara_ehdt_name_and_qtemp(void)
{
    IbmiLibList libl;
    IbmiObj obj;
    PpcMachine m;
    IbmiClJob job;
    uint8_t *data = NULL;
    size_t size = 0;
    char lib_out[32];
    char path_out[512];
    char err[256];
    uint64_t handler_pc = 0;
    struct stat st;
    FILE *f;
    char dtaara_dir[] = "build/lib-run-dtaara";
    char dtaara_file[256];

    /* 1. IBMI_RESOLVE_DTAARA resolution */
    (void)mkdir(dtaara_dir, 0700);
    snprintf(dtaara_file, sizeof(dtaara_file), "%s/LASTORDNO.dtaara", dtaara_dir);
    f = fopen(dtaara_file, "wb");
    CHECK(f != NULL, "create LASTORDNO.dtaara");
    fputs("PACKED:6:0:60719\n", f);
    fclose(f);
    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, "ROBKRAUDY2=build/lib-run-dtaara",
                        err, sizeof(err)) == 0, "add dtaara dir");
    CHECK(ibmi_libl_resolve_path(&libl, NULL, "LASTORDNO", IBMI_RESOLVE_DTAARA,
                                 lib_out, sizeof(lib_out),
                                 path_out, sizeof(path_out),
                                 err, sizeof(err)) == 0,
          "resolve LASTORDNO.dtaara");
    CHECK(strcmp(lib_out, "ROBKRAUDY2") == 0, "dtaara lib_out=ROBKRAUDY2");
    CHECK(ibmi_libl_resolve_path(&libl, NULL, "NO_SUCH_DA", IBMI_RESOLVE_DTAARA,
                                 lib_out, sizeof(lib_out),
                                 path_out, sizeof(path_out),
                                 err, sizeof(err)) == 1,
          "missing dtaara returns 1");
    ibmi_libl_free(&libl);
    remove(dtaara_file);
    rmdir(dtaara_dir);

    /* 2. ILE EHDT + EHMTLA + IRM MONMSG parsing on ORD100C & ORD100C2 */
    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, "../objects/mcontobi", err, sizeof(err)) == 0,
          "add mcontobi for ehdt");
    CHECK(ibmi_libl_load_object(&libl, NULL, "ORD100C", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == 0, "load ORD100C");
    CHECK(ibmi_obj_parse(data, size, &obj, err, sizeof(err)) == 0,
          "parse ORD100C");
    CHECK(obj.nehdt_entries >= 1, "ORD100C parsed ILE MONMSG EHDT");
    CHECK(strcmp(obj.ehdt_entries[0].msg_id, "CPF0000") == 0,
          "ORD100C monitor is CPF0000");
    CHECK(obj.ehdt_entries[0].proc_index == 1u
            && obj.ehdt_entries[0].handler_offset == 0x041cu,
          "ORD100C MONMSG targets proc 1 + 0x41c (0x2fcc)");
    ibmi_obj_free(&obj);
    free(data);

    CHECK(ibmi_libl_load_object(&libl, NULL, "ORD100C2", IBMI_RESOLVE_PGM,
                                &data, &size, NULL, 0, NULL, 0,
                                err, sizeof(err)) == 0, "load ORD100C2");
    CHECK(ibmi_obj_parse(data, size, &obj, err, sizeof(err)) == 0,
          "parse ORD100C2");
    CHECK(obj.nehdt_entries >= 1
            && strcmp(obj.ehdt_entries[0].msg_id, "CPF0000") == 0
            && obj.ehdt_entries[0].proc_index == 1u
            && obj.ehdt_entries[0].handler_offset == 0x047cu,
          "ORD100C2 MONMSG CPF0000 targets proc 1 + 0x47c (0x2f7c)");
    ibmi_obj_free(&obj);
    free(data);
    ibmi_libl_free(&libl);

    /* 3. Scoped exception lookup & IBM i MONMSG specificity precedence */
    ppc_machine_init(&m, 0x10000u);
    CHECK(ppc_exception_add_range(&m, "CPF0000", 0x2000u, 0x1000u, 0x1100u) == 0,
          "add generic CPF0000");
    CHECK(ppc_exception_add_range(&m, "CPF2100", 0x2010u, 0x1000u, 0x1100u) == 0,
          "add generic CPF2100");
    CHECK(ppc_exception_add_range(&m, "CPF2105", 0x2020u, 0x1000u, 0x1100u) == 0,
          "add exact CPF2105");
    CHECK(ppc_exception_lookup_at(&m, 0x1050u, "CPF2105", &handler_pc) == 0
            && handler_pc == 0x2020u, "exact CPF2105 wins");
    CHECK(ppc_exception_lookup_at(&m, 0x1050u, "CPF2130", &handler_pc) == 0
            && handler_pc == 0x2010u, "5-char CPF2100 beats CPF0000");
    CHECK(ppc_exception_lookup_at(&m, 0x1050u, "CPF9999", &handler_pc) == 0
            && handler_pc == 0x2000u, "3-char CPF0000 catches CPF9999");
    CHECK(ppc_exception_lookup_at(&m, 0x1050u, "MCH3601", &handler_pc) != 0,
          "MCH3601 not matched by CPF0000");
    CHECK(ppc_exception_lookup_at(&m, 0x1100u, "CPF2105", &handler_pc) != 0,
          "site outside range not matched");

    /* 4. Self-describing CL block decoding at an unlisted address */
    {
        uint8_t cmd_blk[20] = {
            0x00, 0x00, 0x00, 0x14, 0x82, 0x00, 0x00, 0x00, 0x00, 0x04,
            0xC4, 0xD3, 0xE3, 0xC6, 0x8B, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        uint8_t pgm_blk[23] = {
            0x00, 0x00, 0x14,
            0xD6, 0xD9, 0xC4, 0xF1, 0xF0, 0xF0, 0x40, 0x40, 0x40, 0x40,
            0x5C, 0xD3, 0xC9, 0xC2, 0xD3, 0x40, 0x40, 0x40, 0x40, 0x40
        };
        IbmiName id;
        char nbuf[32];
        ppc_write_bytes(&m, 0x9000u, cmd_blk, sizeof(cmd_blk));
        ppc_write_bytes(&m, 0x9100u, pgm_blk, sizeof(pgm_blk));
        CHECK(ibmi_name_decode_block(m.mem, m.mem_size, 0x9000u,
                                     &id, nbuf, sizeof(nbuf)) == 0
                && id.type == IBMI_NAME_COMMAND
                && strcmp(id.name, "DLTF") == 0,
              "decode *CMD block at unlisted address 0x9000");
        CHECK(ibmi_name_decode_block(m.mem, m.mem_size, 0x9100u,
                                     &id, nbuf, sizeof(nbuf)) == 0
                && id.type == IBMI_NAME_PROGRAM
                && strcmp(id.name, "ORD100") == 0,
              "decode *PGM block at unlisted address 0x9100");
        CHECK(ibmi_name_decode_block(m.mem, m.mem_size, 0x7000u,
                                     &id, nbuf, sizeof(nbuf)) != 0,
              "zeros at 0x7000 rejected");
    }
    ppc_machine_free(&m);

    /* 5. Auto-provisioned QTEMP creation and recursive teardown */
    {
        char saved_qtemp[IBMI_CL_MAX_PATH];
        char sub_dir[IBMI_CL_MAX_PATH + 16];
        char nested_file[IBMI_CL_MAX_PATH + 32];
        ibmi_cl_job_init(&job);
        CHECK(ibmi_cl_job_create_qtemp(&job, err, sizeof(err)) == 0,
              "create auto QTEMP");
        CHECK(job.owns_qtemp == 1 && stat(job.qtemp, &st) == 0
                && S_ISDIR(st.st_mode), "auto QTEMP directory exists");
        snprintf(saved_qtemp, sizeof(saved_qtemp), "%s", job.qtemp);
        snprintf(sub_dir, sizeof(sub_dir), "%s/sub", saved_qtemp);
        CHECK(mkdir(sub_dir, 0700) == 0, "create nested subdir in auto QTEMP");
        snprintf(nested_file, sizeof(nested_file), "%s/nested.dat", sub_dir);
        f = fopen(nested_file, "wb");
        CHECK(f != NULL, "create nested file in auto QTEMP");
        fclose(f);
        ibmi_cl_job_close(&job);
        CHECK(stat(saved_qtemp, &st) != 0,
              "auto QTEMP recursively removed on close");
    }
    return 0;
}

static int test_native_dtaara_savf(void)
{
    static const struct {
        const char *name;
        IbmiDtaaraType type;
        uint16_t length;
        uint8_t digits;
        uint8_t decimals;
        size_t prefix_len;
        const uint8_t prefix[16];
    } expected[] = {
        {"LASTORDNO", IBMI_DTAARA_DEC, 4u, 6u, 0u, 4u,
         {0x00, 0x00, 0x00, 0x0F}},
        {"CUSSEQ", IBMI_DTAARA_CHAR, 2000u, 0u, 0u, 10u,
         {0xD8, 0xE2, 0xD8, 0xD3, 0xE2, 0xC5, 0xD8, 0x40, 0x40, 0x40}},
        {"T_CHAR", IBMI_DTAARA_CHAR, 20u, 0u, 0u, 11u,
         {0xC8, 0xC5, 0xD3, 0xD3, 0xD6, 0x40, 0xC9, 0xC2, 0xD4, 0x40, 0xC9}},
        {"T_CHAR200", IBMI_DTAARA_CHAR, 200u, 0u, 0u, 12u,
         {0xD3, 0xD6, 0xD5, 0xC7, 0x40, 0xD7, 0xC1, 0xE8, 0xD3, 0xD6, 0xC1, 0xC4}},
        {"T_DEC_POS", IBMI_DTAARA_DEC, 4u, 7u, 2u, 4u,
         {0x12, 0x34, 0x56, 0x7F}},
        {"T_DEC_NEG", IBMI_DTAARA_DEC, 5u, 9u, 3u, 5u,
         {0x00, 0x00, 0x42, 0x12, 0x5D}},
        {"T_DEC_6", IBMI_DTAARA_DEC, 4u, 6u, 0u, 4u,
         {0x00, 0x60, 0x71, 0x9F}},
        {"T_DEC_MAX", IBMI_DTAARA_DEC, 13u, 24u, 9u, 13u,
         {0x01, 0x23, 0x45, 0x67, 0x89, 0x01, 0x23, 0x45, 0x12, 0x34, 0x56, 0x78, 0x9F}},
        {"T_LGL_1", IBMI_DTAARA_LGL, 1u, 0u, 0u, 1u, {0xF1}},
        {"T_LGL_0", IBMI_DTAARA_LGL, 1u, 0u, 0u, 1u, {0xF0}}
    };
    IbmiLibList libl;
    IbmiDtaara da;
    int is_native = 0;
    char lib_out[32];
    char path_out[512];
    char err[256];
    size_t i;

    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl,
          "ROBKRAUDY2=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDY2_DTAARA.savf",
          err, sizeof(err)) == 0, "add ROBKRAUDY2_DTAARA.savf");
    CHECK(ibmi_libl_add(&libl,
          "ROBKRAUDYB=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDYB_DTAARA_PROBES.savf",
          err, sizeof(err)) == 0, "add ROBKRAUDYB_DTAARA_PROBES.savf");

    for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        CHECK(ibmi_libl_load_dtaara(&libl, NULL, expected[i].name, &da,
                                    &is_native, lib_out, sizeof(lib_out),
                                    path_out, sizeof(path_out),
                                    err, sizeof(err)) == 0,
              "load native *DTAARA from SAVF");
        CHECK(is_native == 1, "*DTAARA marked native");
        CHECK(strcmp(da.name, expected[i].name) == 0, "*DTAARA name matches");
        CHECK(da.type == expected[i].type, "*DTAARA type matches");
        CHECK(da.length == expected[i].length, "*DTAARA length matches");
        CHECK(da.digits == expected[i].digits, "*DTAARA digits matches");
        CHECK(da.decimals == expected[i].decimals, "*DTAARA decimals matches");
        CHECK(memcmp(da.value, expected[i].prefix, expected[i].prefix_len) == 0,
              "*DTAARA payload matches PUB400 bytes");
    }
    CHECK(ibmi_libl_load_dtaara(&libl, NULL, "NO_SUCH_DA", &da, &is_native,
                                lib_out, sizeof(lib_out),
                                path_out, sizeof(path_out),
                                err, sizeof(err)) == 1,
          "absent native *DTAARA returns 1");

    /* Fail-closed corruption checks on a real extracted *DTAARA buffer. */
    {
        uint8_t *raw = NULL;
        size_t raw_len = 0;
        CHECK(ibmi_libl_load_object(&libl, "ROBKRAUDYB", "T_DEC_6",
                                    IBMI_RESOLVE_DTAARA, &raw, &raw_len,
                                    NULL, 0, NULL, 0, err, sizeof(err)) == 0,
              "extract raw T_DEC_6 bytes");
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) == 0,
              "baseline raw T_DEC_6 parses");
        /* 1. Truncated buffer */
        CHECK(ibmi_dtaara_parse(raw, 0x100u, &da, err, sizeof(err)) != 0,
              "truncated *DTAARA rejected");
        /* 2. Bad SAVF marker */
        raw[0] = 0x00u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "bad SAVF marker rejected");
        raw[0] = 0xFFu;
        /* 3. Wrong item type */
        raw[0x23] = 0x01u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "wrong item type rejected");
        raw[0x23] = 0x0Au;
        /* 4. Unsupported MI payload type tag */
        raw[0x2000] = 0x99u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "unsupported type tag rejected");
        raw[0x2000] = 0x03u;
        /* 5. Invalid *DEC digits=0 and digits=25 and decimals>digits */
        raw[0x2002] = 0u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*DEC digits=0 rejected");
        raw[0x2002] = 25u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*DEC digits=25 rejected");
        raw[0x2002] = 6u; raw[0x2001] = 7u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*DEC decimals>digits rejected");
        raw[0x2001] = 0u;
        /* 6. Invalid BCD nibble and sign nibble */
        raw[0x2004] = 0xA0u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*DEC invalid BCD nibble rejected");
        raw[0x2004] = 0x60u;
        raw[0x2006] = 0x95u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*DEC invalid sign nibble rejected");
        raw[0x2006] = 0x9Fu;
        /* 7. Invalid *CHAR length 0 and > 2000 */
        raw[0x2000] = 0x04u; raw[0x2001] = 0x00u; raw[0x2002] = 0x00u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*CHAR len=0 rejected");
        raw[0x2001] = 0x07u; raw[0x2002] = 0xD1u; /* 2001 */
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*CHAR len=2001 rejected");
        /* 8. Invalid *LGL len != 1 and value != '0'/'1' */
        raw[0x2000] = 0x84u; raw[0x2001] = 0x00u; raw[0x2002] = 0x02u; raw[0x2003] = 0xF1u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*LGL len=2 rejected");
        raw[0x2002] = 0x01u; raw[0x2003] = 0xF2u;
        CHECK(ibmi_dtaara_parse(raw, raw_len, &da, err, sizeof(err)) != 0,
              "*LGL val='2' rejected");
        free(raw);
    }

    ibmi_libl_free(&libl);
    return 0;
}

static int test_native_db_file_savf(void)
{
    static const struct {
        const char *name;
        const char *format;
        const char *pfile;
        int logical;
        int unique;
        uint32_t rlen;
        size_t nfld;
        size_t nkeys;
        size_t active_rows;
        const char *first_key;
        int first_desc;
    } expected[] = {
        {"COUNTRY",   "FCOUN",   "",         0, 1,  41u,  5u, 1u, 0u, "COID",    0},
        {"ARTICLE",   "FARTI",   "",         0, 0, 128u, 14u, 0u, 1u, NULL,      0},
        {"ORDER",     "FORDE",   "",         0, 0,  25u,  6u, 0u, 0u, NULL,      0},
        {"DETORD",    "FDETO",   "",         0, 0,  36u,  9u, 3u, 0u, "ODLINE",  0},
        {"CUSTOMER",  "FCUST",   "",         0, 0, 364u, 18u, 0u, 0u, NULL,      0},
        {"PARAMETER", "FPARAM",  "",         0, 1, 135u,  7u, 2u, 0u, "PACODE",  0},
        {"VATDEF",    "FVAT",    "",         0, 0,  71u,  7u, 1u, 0u, "VATCODE", 0},
        {"ARTICLE1",  "FARTI",   "ARTICLE",  1, 1, 128u, 14u, 1u, 1u, "ARID",    0},
        {"ORDER1",    "FORDE",   "ORDER",    1, 1,  25u,  6u, 1u, 0u, "ORID",    0},
        {"DETORD1",   "FDETO",   "DETORD",   1, 1,  36u,  9u, 2u, 0u, "ODORID",  0},
        {"CUSTOME1",  "FCUST",   "CUSTOMER", 1, 1, 364u, 18u, 1u, 0u, "CUID",    0},
        {"ARTIPRO1",  "FARPR",   "ARTIPROV", 1, 1,  70u,  8u, 2u, 0u, "APARID",  0},
        {"T_DEL",     "T_DEL",   "",         0, 0,  13u,  2u, 0u, 3u, NULL,      0},
        {"T_DEL2",    "T_DEL2",  "",         0, 0,  13u,  2u, 0u, 2u, NULL,      0},
        {"T_TYPES",   "T_TYPES", "",         0, 1,  57u,  6u, 1u, 1u, "K1",      0},
        {"T_DESC",    "T_TYPES", "T_TYPES",  1, 0,  57u,  6u, 2u, 1u, "K1",      1},
    };
    IbmiLibList libl;
    IbmiStore *store = NULL;
    uint8_t *def_row = NULL;
    int is_native = 0;
    char lib_out[32], path_out[512], err[256];
    size_t i;

    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl,
          "ROBKRAUDY2=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDY2_PFS.savf",
          err, sizeof(err)) == 0, "add ROBKRAUDY2_PFS.savf");
    CHECK(ibmi_libl_add(&libl,
          "ROBKRAUDY2=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDY2_LFS.savf",
          err, sizeof(err)) == 0, "add ROBKRAUDY2_LFS.savf");
    CHECK(ibmi_libl_add(&libl,
          "ROBKRAUDYB=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDYB_PF_PROBES.savf",
          err, sizeof(err)) == 0, "add ROBKRAUDYB_PF_PROBES.savf");
    CHECK(ibmi_libl_add(&libl,
          "ROBKRAUDY2=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDY2_DSPFS.savf",
          err, sizeof(err)) == 0, "add ROBKRAUDY2_DSPFS.savf");

    for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        const IbmiStoreLayout *l;
        CHECK(ibmi_libl_load_db_file(&libl, NULL, expected[i].name,
                                     IBMI_STORE_INPUT, &store, &def_row,
                                     &is_native, lib_out, sizeof(lib_out),
                                     path_out, sizeof(path_out),
                                     err, sizeof(err)) == 0,
              "load native *FILE PF/LF from SAVF");
        CHECK(is_native == 1 && store != NULL, "*FILE marked native");
        l = ibmi_store_layout(store);
        CHECK(l != NULL, "native store has layout");
        CHECK(strcmp(l->name, expected[i].name) == 0, "*FILE name matches");
        CHECK(strcmp(l->format, expected[i].format) == 0, "*FILE format matches");
        CHECK(strcmp(l->physical_file, expected[i].pfile) == 0, "*FILE pfile matches");
        CHECK(l->logical == expected[i].logical, "*FILE logical matches");
        CHECK(l->unique == expected[i].unique, "*FILE unique matches");
        CHECK(l->record_length == expected[i].rlen, "*FILE rlen matches");
        CHECK(l->field_count == expected[i].nfld, "*FILE nfld matches");
        CHECK(l->key_count == expected[i].nkeys, "*FILE nkeys matches");
        CHECK(ibmi_store_record_count(store) == expected[i].active_rows,
              "*FILE active row count matches");
        if (expected[i].first_key != NULL) {
            CHECK(strcmp(l->fields[l->keys[0].field_index].name,
                         expected[i].first_key) == 0, "first key name matches");
            CHECK(l->keys[0].descending == expected[i].first_desc,
                  "first key direction matches");
        }
        if (strcmp(expected[i].name, "ARTICLE") == 0) {
            uint8_t row[128];
            /* Verify ARVATCD DFT('2') in native slot[0] default row. */
            CHECK(def_row != NULL && def_row[79] == 0xF2u,
                  "ARTICLE slot[0] default has ARVATCD='2'");
            /* Verify active row is 2026-11-09 (slot 2), not deleted slot 1! */
            CHECK(ibmi_store_read(store, row, sizeof(row), NULL) == IBMI_STORE_OK,
                  "read active ARTICLE row");
            /* ARID = "A001  ", ARCREA = "2026-11-09" EBCDIC */
            CHECK(memcmp(row, "\xC1\xF0\xF0\xF1\x40\x40", 6) == 0,
                  "ARTICLE active ARID == A001");
            CHECK(memcmp(row + 80, "\xF2\xF0\xF2\xF6\x60\xF1\xF1\x60\xF0\xF9", 10) == 0,
                  "ARTICLE active ARCREA == 2026-11-09");
            CHECK(memcmp(row + 90,
                         "\xF2\xF0\xF2\xF6\x60\xF1\xF1\x60\xF0\xF9\x60"
                         "\xF0\xF2\x4B\xF4\xF9\x4B\xF0\xF7\x4B\xF5\xF5\xF0\xF1\xF2\xF5",
                         26) == 0,
                  "ARTICLE active ARMOD == 2026-11-09-02.49.07.550125");
        } else if (strcmp(expected[i].name, "T_DEL") == 0) {
            /* RRNs 1 & 3 deleted; active rows are 2, 4, 5. */
            uint8_t row[13];
            uint64_t ord = 0;
            static const uint8_t want_ids[3] = {0x2Fu, 0x4Fu, 0x5Fu};
            static const uint64_t want_ords[3] = {1u, 3u, 4u};
            size_t r;
            for (r = 0; r < 3u; r++) {
                CHECK(ibmi_store_read(store, row, sizeof(row), &ord) == IBMI_STORE_OK,
                      "T_DEL active read");
                CHECK(row[2] == want_ids[r] && ord == want_ords[r],
                      "T_DEL skipped deleted RRNs and preserved ordinals");
            }
            CHECK(ibmi_store_read(store, row, sizeof(row), NULL) == IBMI_STORE_EOF,
                  "T_DEL EOF after 3 active rows");
        } else if (strcmp(expected[i].name, "T_TYPES") == 0) {
            uint8_t row[57];
            /* Verify default row: 'ABCD', +12.34, -5.50, 0001-01-01, 00.00.00 */
            CHECK(def_row != NULL
                    && memcmp(def_row, "\xC1\xC2\xC3\xC4", 4) == 0
                    && memcmp(def_row + 4, "\x01\x23\x4F", 3) == 0
                    && memcmp(def_row + 7, "\xF0\xF0\xF0\xF5\xF5\xD0", 6) == 0,
                  "T_TYPES slot[0] defaults decoded");
            CHECK(ibmi_store_read(store, row, sizeof(row), NULL) == IBMI_STORE_OK,
                  "T_TYPES active read");
            CHECK(memcmp(row, "\xD2\xF0\xF0\xF1", 4) == 0, "T_TYPES K1='K001'");
            CHECK(memcmp(row + 4, "\x09\x99\x5F", 3) == 0, "T_TYPES K2=99.95");
            CHECK(memcmp(row + 7, "\xF0\xF1\xF2\xF3\xF4\xD5", 6) == 0,
                  "T_TYPES Z1=-123.45");
            CHECK(memcmp(row + 13, "\xF2\xF0\xF2\xF6\x60\xF1\xF1\x60\xF2\xF4", 10) == 0,
                  "T_TYPES D1=2026-11-24");
            CHECK(memcmp(row + 23, "\xF1\xF4\x4B\xF3\xF5\x4B\xF0\xF9", 8) == 0,
                  "T_TYPES T1=14.35.09");
            CHECK(memcmp(row + 31,
                         "\xF2\xF0\xF2\xF6\x60\xF1\xF1\x60\xF2\xF4\x60"
                         "\xF1\xF4\x4B\xF3\xF5\x4B\xF0\xF9\x4B\xF1\xF2\xF3\xF4\xF5\xF6",
                         26) == 0,
                  "T_TYPES TS1=2026-11-24-14.35.09.123456");
        }
        ibmi_store_close(store);
        free(def_row);
        store = NULL;
        def_row = NULL;
    }

    /* Verify in-memory ARTICLE PF enforces dependent UNIQUE LF ARTICLE1 on write! */
    {
        uint8_t dup_row[128];
        CHECK(ibmi_libl_load_db_file(&libl, NULL, "ARTICLE", IBMI_STORE_UPDATE,
                                     &store, &def_row, &is_native,
                                     NULL, 0, NULL, 0, err, sizeof(err)) == 0,
              "open native ARTICLE for update");
        CHECK(ibmi_store_read(store, dup_row, sizeof(dup_row), NULL) == IBMI_STORE_OK,
              "read existing ARTICLE row");
        CHECK(ibmi_store_write(store, dup_row, sizeof(dup_row), NULL)
                == IBMI_STORE_DUPLICATE_KEY,
              "duplicate ARID blocked by dependent UNIQUE LF ARTICLE1 in RAM");
        dup_row[3] = 0xF2u; /* A002 */
        CHECK(ibmi_store_write(store, dup_row, sizeof(dup_row), NULL) == IBMI_STORE_OK,
              "new ARID A002 writes in RAM");
        CHECK(ibmi_store_record_count(store) == 2u, "in-memory count incremented to 2");
        ibmi_store_close(store);
        free(def_row);
        store = NULL;
        def_row = NULL;
    }

    /* Verify standalone DSPF (COU200D) is NOT misidentified as a DB PF/LF (returns 1). */
    CHECK(ibmi_libl_load_db_file(&libl, NULL, "COU200D", IBMI_STORE_INPUT,
                                 &store, NULL, &is_native,
                                 NULL, 0, NULL, 0, err, sizeof(err)) == 1,
          "DSPF COU200D returns not-found for DB loader");

    /* Verify SQL view ORDERCUS fails closed with a clear diagnostic (-1). */
    CHECK(ibmi_libl_load_db_file(&libl, NULL, "ORDERCUS", IBMI_STORE_INPUT,
                                 &store, NULL, &is_native,
                                 NULL, 0, NULL, 0, err, sizeof(err)) == -1
            && strstr(err, "SQL views") != NULL,
          "SQL view ORDERCUS fails closed");

    ibmi_libl_free(&libl);
    return 0;
}

static int find_effect(const IbmiDspFormat *fmt, uint8_t kind,
                       int16_t field_index, uint8_t resp_ind,
                       uint8_t ind_num, uint8_t ind_neg)
{
    size_t i;
    for (i = 0; i < fmt->effect_count; i++) {
        const IbmiDspEffect *e = &fmt->effects[i];
        if (e->kind != kind || e->field_index != field_index
                || e->response_indicator != resp_ind) {
            continue;
        }
        if (ind_num == 0 && e->condition.count == 0) {
            return 1;
        }
        if (ind_num != 0 && e->condition.count == 1
                && e->condition.indicators[0].number == ind_num
                && e->condition.indicators[0].negated == ind_neg) {
            return 1;
        }
    }
    return 0;
}

static int find_key_on_fmt(const IbmiDspFormat *fmt, char kind, uint8_t fn,
                           uint8_t resp_ind)
{
    size_t i;
    for (i = 0; i < fmt->key_count; i++) {
        const IbmiDspCommandKey *k = &fmt->keys[i];
        if (k->kind == kind && k->key == fn
                && k->response_indicator == resp_ind) {
            return 1;
        }
    }
    return 0;
}

static int test_native_dspf_savf(void)
{
    static const char *const pf_refs[] = {
        "tests/dspf/ARTICLE.pf.dds",
        "tests/dspf/ARTIPROV.PF.dds",
        "tests/dspf/COUNTRY.PF.dds",
        "tests/dspf/CUSTOMER.PF.dds",
        "tests/dspf/DETORD.PF.dds",
        "tests/dspf/FAMILLY.PF.dds",
        "tests/dspf/ORDER.PF.dds",
        "tests/dspf/PARAMETER.PF.dds",
        "tests/dspf/PROVIDER.PF.dds",
        "tests/dspf/SAMREF.PF.dds",
        "tests/dspf/vatdef.pf.dds"
    };
    static const struct {
        const char *name;
        const char *dds_path;
    } real_dspfs[] = {
        { "COU200D", "tests/dspf/COU200D.DSPF.dds" },
        { "ORD100D", "tests/dspf/ORD100D.DSPF.dds" },
        { "ORD201D", "tests/dspf/ORD201D.DSPF.dds" },
        { "ORD202D", "tests/dspf/ORD202D.DSPF.dds" },
        { "ART201D", "tests/dspf/ART201D.dspf.dds" }
    };
    IbmiLibList libl;
    char err[256];
    size_t i;

    ibmi_libl_init(&libl);
    CHECK(ibmi_libl_add(&libl, "ROBKRAUDY2=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDY2_DSPFS.savf",
                        err, sizeof(err)) == 0,
          "add ROBKRAUDY2_DSPFS.savf");
    CHECK(ibmi_libl_add(&libl, "ROBKRAUDYB=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDYB_DSPF_PROBES.savf",
                        err, sizeof(err)) == 0,
          "add ROBKRAUDYB_DSPF_PROBES.savf");
    CHECK(ibmi_libl_add(&libl, "PFS=../runtime_dumps/2026-11-24/savf-objects/ROBKRAUDY2_PFS.savf",
                        err, sizeof(err)) == 0,
          "add ROBKRAUDY2_PFS.savf");

    /* Cross-verify all 5 real PUB400 DSPFs against DDS-parsed IbmiDspFile. */
    for (i = 0; i < sizeof(real_dspfs) / sizeof(real_dspfs[0]); i++) {
        IbmiDspFile *bin = NULL;
        IbmiDspFile *dds = ibmi_dsp_file_new();
        int is_native = 0;
        size_t f;
        CHECK(dds != NULL, "alloc dds IbmiDspFile");
        CHECK(ibmi_libl_load_dspf(&libl, NULL, real_dspfs[i].name,
                                  &bin, &is_native,
                                  NULL, 0, NULL, 0, err, sizeof(err)) == 0
                && is_native == 1 && bin != NULL,
              "load native DSPF from SAVF");
        CHECK(ibmi_dsp_parse_file(dds, real_dspfs[i].dds_path,
                                  pf_refs, sizeof(pf_refs) / sizeof(pf_refs[0]),
                                  err, sizeof(err)) == 0,
              "parse reference DDS DSPF");
        CHECK(bin->layout_status == IBMI_DSP_PROVEN, "native DSPF layout proven");
        CHECK(bin->indara == dds->indara && bin->rows == dds->rows
                && bin->cols == dds->cols
                && bin->format_count == dds->format_count,
              "native DSPF file header matches DDS");

        for (f = 0; f < dds->format_count; f++) {
            const IbmiDspFormat *bf = &bin->formats[f];
            const IbmiDspFormat *df = &dds->formats[f];
            size_t bi = 0, di = 0, k;
            if (!(strcmp(bf->name, df->name) == 0
                    && bf->is_sfl == df->is_sfl
                    && bf->is_sflctl == df->is_sflctl
                    && strcmp(bf->sfl_name, df->sfl_name) == 0
                    && strcmp(bf->sflctl_name, df->sflctl_name) == 0
                    && ((!df->is_sfl && !df->is_sflctl)
                        || (bf->sflsiz == df->sflsiz && bf->sflpag == df->sflpag))
                    && bf->overlay == df->overlay
                    && bf->buffer_length == df->buffer_length)) {
                fprintf(stderr,
                        "MISMATCH %s/%s vs %s: sfl=%u/%u ctl=%u/%u sfln=%s/%s ctln=%s/%s siz=%u/%u pag=%u/%u ovl=%u/%u blen=%u/%u\n",
                        real_dspfs[i].name, bf->name, df->name,
                        bf->is_sfl, df->is_sfl, bf->is_sflctl, df->is_sflctl,
                        bf->sfl_name, df->sfl_name, bf->sflctl_name, df->sflctl_name,
                        bf->sflsiz, df->sflsiz, bf->sflpag, df->sflpag,
                        bf->overlay, df->overlay, bf->buffer_length, df->buffer_length);
                return 1;
            }

            /* Compare every data field in exact declaration / RPG buffer order. */
            while (di < df->field_count) {
                const IbmiDspField *dfl = &df->fields[di++];
                const IbmiDspField *bfl = NULL;
                if (dfl->entry_kind != IBMI_DSP_ENTRY_FIELD) {
                    continue;
                }
                while (bi < bf->field_count) {
                    if (bf->fields[bi].entry_kind == IBMI_DSP_ENTRY_FIELD) {
                        bfl = &bf->fields[bi++];
                        break;
                    }
                    bi++;
                }
                CHECK(bfl != NULL
                        && strcmp(bfl->name, dfl->name) == 0
                        && bfl->usage == dfl->usage
                        && bfl->row == dfl->row
                        && bfl->col == dfl->col
                        && bfl->buffer_length == dfl->buffer_length
                        && bfl->buffer_offset == dfl->buffer_offset
                        && bfl->buffer_type == dfl->buffer_type
                        && bfl->digits == dfl->digits
                        && bfl->decimals == dfl->decimals
                        && bfl->sflrcdnbr == dfl->sflrcdnbr,
                      "native DSPF data field matches DDS");
            }

            /* Every file-level and format-level CA/CF key from DDS must appear
             * on non-SFL formats with identical kind/key/response_indicator. */
            if (!df->is_sfl) {
                for (k = 0; k < dds->key_count; k++) {
                    CHECK(find_key_on_fmt(bf, dds->keys[k].kind,
                                          dds->keys[k].key,
                                          dds->keys[k].response_indicator),
                          "file-level CA/CF key present on native format");
                }
                for (k = 0; k < df->key_count; k++) {
                    CHECK(find_key_on_fmt(bf, df->keys[k].kind,
                                          df->keys[k].key,
                                          df->keys[k].response_indicator),
                          "format-level CA/CF key present on native format");
                }
            }

            /* Check core SFL / format effects match DDS. */
            for (k = 0; k < df->effect_count; k++) {
                const IbmiDspEffect *de = &df->effects[k];
                uint8_t inum = de->condition.count ? de->condition.indicators[0].number : 0;
                uint8_t ineg = de->condition.count ? de->condition.indicators[0].negated : 0;
                if (de->kind == IBMI_DSP_EFFECT_SFLDSP
                        || de->kind == IBMI_DSP_EFFECT_SFLDSPCTL
                        || de->kind == IBMI_DSP_EFFECT_SFLCLR
                        || de->kind == IBMI_DSP_EFFECT_SFLNXTCHG
                        || de->kind == IBMI_DSP_EFFECT_SFLEND
                        || de->kind == IBMI_DSP_EFFECT_PAGEDOWN
                        || de->kind == IBMI_DSP_EFFECT_CHANGE) {
                    CHECK(find_effect(bf, de->kind, -1, de->response_indicator,
                                      inum, ineg),
                          "native DSPF effect matches DDS");
                }
            }
        }
        ibmi_dsp_file_free(bin);
        ibmi_dsp_file_free(dds);
    }

    /* Verify isolated probe DSPFs (CA vs CF, INDARA vs non-INDARA, OVERLAY,
     * usage='I', and conditioned DSPATR(ND)). */
    {
        IbmiDspFile *a = NULL, *b = NULL, *c = NULL, *d = NULL;
        int nat = 0;
        const IbmiDspFormat *fa, *fb, *fc, *fd;
        CHECK(ibmi_libl_load_dspf(&libl, NULL, "T_DSPA", &a, &nat,
                                  NULL, 0, NULL, 0, err, sizeof(err)) == 0 && nat == 1,
              "load T_DSPA");
        CHECK(ibmi_libl_load_dspf(&libl, NULL, "T_DSPB", &b, &nat,
                                  NULL, 0, NULL, 0, err, sizeof(err)) == 0 && nat == 1,
              "load T_DSPB");
        CHECK(ibmi_libl_load_dspf(&libl, NULL, "T_DSPC", &c, &nat,
                                  NULL, 0, NULL, 0, err, sizeof(err)) == 0 && nat == 1,
              "load T_DSPC");
        CHECK(ibmi_libl_load_dspf(&libl, NULL, "T_DSPD", &d, &nat,
                                  NULL, 0, NULL, 0, err, sizeof(err)) == 0 && nat == 1,
              "load T_DSPD");
        fa = &a->formats[0];
        fb = &b->formats[0];
        fc = &c->formats[0];
        fd = &d->formats[0];

        /* CA04 vs CF04 */
        CHECK(find_key_on_fmt(fa, 'A', 3, 3) && find_key_on_fmt(fa, 'A', 4, 4),
              "T_DSPA has CA03 + CA04");
        CHECK(find_key_on_fmt(fb, 'A', 3, 3) && find_key_on_fmt(fb, 'F', 4, 4),
              "T_DSPB has CA03 + CF04");
        /* INDARA vs non-INDARA + slot remapping */
        CHECK(a->indara == 1 && c->indara == 0, "INDARA flag proven");
        CHECK(find_key_on_fmt(fc, 'A', 3, 3) && find_key_on_fmt(fc, 'A', 4, 4),
              "non-INDARA T_DSPC maps response slots 0,1 -> IN03,IN04");
        CHECK(fc->option_ind_count == 1 && fc->option_inds[0] == 31
                && fc->response_ind_count == 2
                && fc->response_inds[0] == 3 && fc->response_inds[1] == 4,
              "non-INDARA T_DSPC option_inds/response_inds exact");
        /* OVERLAY vs no-OVERLAY */
        CHECK(fa->overlay == 1 && fd->overlay == 0, "OVERLAY flag proven");
        /* Field usages I, O, B, H and 31 DSPATR(ND) on FO */
        {
            const IbmiDspField *fi = ibmi_dsp_find_field(fa, "FI");
            const IbmiDspField *fo = ibmi_dsp_find_field(fa, "FO");
            const IbmiDspField *f_b = ibmi_dsp_find_field(fa, "FB");
            const IbmiDspField *fh = ibmi_dsp_find_field(fa, "FH");
            int16_t fo_idx = (int16_t)(fo - fa->fields);
            CHECK(fi && fi->usage == IBMI_DSP_USAGE_INPUT && fi->buffer_length == 5,
                  "T_DSPA FI is 5A Input-only");
            CHECK(fo && fo->usage == IBMI_DSP_USAGE_OUTPUT && fo->buffer_length == 5,
                  "T_DSPA FO is 5A Output-only");
            CHECK(f_b && f_b->usage == IBMI_DSP_USAGE_BOTH && f_b->digits == 5
                    && f_b->decimals == 2,
                  "T_DSPA FB is 5Y 2 Both");
            CHECK(fh && fh->usage == IBMI_DSP_USAGE_HIDDEN && fh->digits == 4,
                  "T_DSPA FH is 4S 0 Hidden");
            CHECK(find_effect(fa, IBMI_DSP_EFFECT_DSPATR_ND, fo_idx, 0, 31, 0),
                  "T_DSPA FO has 31 DSPATR(ND)");
            CHECK(find_effect(fc, IBMI_DSP_EFFECT_DSPATR_ND, fo_idx, 0, 31, 0),
                  "non-INDARA T_DSPC FO maps opt slot 0 -> 31 DSPATR(ND)");
        }
        ibmi_dsp_file_free(a);
        ibmi_dsp_file_free(b);
        ibmi_dsp_file_free(c);
        ibmi_dsp_file_free(d);
    }

    /* Negative: DB PF (COUNTRY) returns 1 (not found) from DSPF loader. */
    {
        IbmiDspFile *nf = NULL;
        int nat = 0;
        CHECK(ibmi_libl_load_dspf(&libl, "PFS", "COUNTRY", &nf, &nat,
                                  NULL, 0, NULL, 0, err, sizeof(err)) == 1
                && nf == NULL,
              "DB PF COUNTRY returns not-found for DSPF loader");
    }

    /* Negative: corrupted DSPF ws_total fails closed (-1). */
    {
        IbmiSavf *savf = libl.entries[1].savf;
        IbmiDspFile *bad = ibmi_dsp_file_new();
        size_t item_off = 0, k;
        uint8_t saved[4];
        CHECK(savf != NULL && bad != NULL, "cached probe savf available");
        for (k = 0; k < savf->nitems; k++) {
            if (savf->items[k].item_type == 0x1901u && savf->items[k].length >= 0x2400u) {
                item_off = (size_t)savf->items[k].offset;
                break;
            }
        }
        CHECK(item_off != 0, "found 0x1901 DSPF item to mutate");
        {
            uint32_t off_ws = ((uint32_t)savf->logical[item_off + 0x2004u] << 24)
                              | ((uint32_t)savf->logical[item_off + 0x2005u] << 16)
                              | ((uint32_t)savf->logical[item_off + 0x2006u] << 8)
                              | (uint32_t)savf->logical[item_off + 0x2007u];
            uint8_t *ws_tot = savf->logical + item_off + 0x2000u + off_ws + 8u;
            memcpy(saved, ws_tot, 4);
            ws_tot[0] = 0x7Fu;
            CHECK(ibmi_savf_parse_dspf(savf, "T_DSPA", bad, err, sizeof(err)) == -1,
                  "corrupted ws_total fails closed");
            memcpy(ws_tot, saved, 4);
        }
        ibmi_dsp_file_free(bad);
    }

    ibmi_libl_free(&libl);
    return 0;
}

int main(void)
{
    if (test_dep_targets() != 0) {
        return 1;
    }
    if (test_libl_resolution_and_negative() != 0) {
        return 1;
    }
    if (test_auto_bind_and_auto_services() != 0) {
        return 1;
    }
    if (test_dtaara_ehdt_name_and_qtemp() != 0) {
        return 1;
    }
    if (test_native_dtaara_savf() != 0) {
        return 1;
    }
    if (test_native_db_file_savf() != 0) {
        return 1;
    }
    if (test_native_dspf_savf() != 0) {
        return 1;
    }
    printf("lib-run-unit: PASS\n");
    return 0;
}
