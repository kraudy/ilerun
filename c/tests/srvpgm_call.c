#define _POSIX_C_SOURCE 200809L

#include "ppc_run_obj.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ibmi_image.h"
#include "ppc_sha256.h"

#define SERVICE_MEMORY_SIZE 0x400000u
#define SERVICE_TOC_BASE 0x00100000u
#define SERVICE_DESCRIPTOR_BASE 0x00110000u
#define SERVICE_FD_TABLE_BASE 0x00120000u
#define SERVICE_DESCRIPTOR_POOL_BASE 0x00140000u
#define SERVICE_DATA_POOL_BASE 0x00148000u
#define SERVICE_STUB_BASE 0x00150000u
#define SERVICE_STACK_BASE 0x00180000u
#define SERVICE_LOCAL_BASE 0x00200000u
#define SERVICE_PEP_ADDRESS 0x00300000u
#define SERVICE_INIT_SPACE 0x00320000u
#define CALL_ARGUMENTS 0x00300000u
#define CALL_OUTPUT 0x00310000u
#define CALL_INPUT 0x00311000u

typedef enum {
    ARG_VARYING_OUTPUT,
    ARG_VARYING_INPUT,
    ARG_I32_REFERENCE
} CallArgKind;

typedef enum {
    RESULT_OUTPUT_BUFFER,
    RESULT_I32_R3,
    RESULT_VOID
} CallResultKind;

typedef struct {
    CallArgKind kind;
    uint32_t size;
} CallParameter;

typedef struct {
    const char *export_name;
    const char *object_file;
    const char *object_name;
    CallParameter parameters[2];
    size_t parameter_count;
    CallResultKind result_kind;
} CallDescriptor;

static const CallDescriptor call_descriptors[] = {
    {"BASE36ADD", "srv_base36.obj", "SRV_BASE36",
     {{ARG_VARYING_OUTPUT, 50}, {ARG_VARYING_INPUT, 50}}, 2,
     RESULT_OUTPUT_BUFFER},
    {"ADD", "dclmod_srv.obj", "DCLMOD",
     {{ARG_I32_REFERENCE, 4}, {ARG_I32_REFERENCE, 4}}, 2,
     RESULT_I32_R3},
    {"HELLO", "h2nsrv.obj", "H2NSRV", {{0, 0}, {0, 0}}, 0,
     RESULT_VOID}
};

static int fail(char *err, size_t err_len, const char *fmt, ...)
{
    if (err != NULL && err_len > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, err_len, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static int read_whole(const char *path, uint8_t **out, size_t *out_len,
                      char *err, size_t err_len)
{
    FILE *file = fopen(path, "rb");
    long end;
    uint8_t *bytes;

    if (file == NULL) {
        return fail(err, err_len, "%s: %s", path, strerror(errno));
    }
    if (fseek(file, 0, SEEK_END) != 0 || (end = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return fail(err, err_len, "%s: seek failed", path);
    }
    if ((unsigned long)end > IBMI_MAX_FILE) {
        fclose(file);
        return fail(err, err_len, "%s: file too large", path);
    }
    bytes = malloc(end == 0 ? 1u : (size_t)end);
    if (bytes == NULL) {
        fclose(file);
        return fail(err, err_len, "%s: out of memory", path);
    }
    if (end != 0 && fread(bytes, 1, (size_t)end, file) != (size_t)end) {
        free(bytes);
        fclose(file);
        return fail(err, err_len, "%s: short read", path);
    }
    if (fclose(file) != 0) {
        free(bytes);
        return fail(err, err_len, "%s: close failed", path);
    }
    *out = bytes;
    *out_len = (size_t)end;
    return 0;
}

static int text_equals(const IbmiText *text, const char *ascii)
{
    size_t i;
    size_t length = strlen(ascii);
    if (text == NULL || text->len != length) {
        return 0;
    }
    for (i = 0; i < length; i++) {
        if (text->cp[i] != (unsigned char)ascii[i]) {
            return 0;
        }
    }
    return 1;
}

static int text_copy_ascii(const IbmiText *text, char *dst, size_t capacity)
{
    size_t i;
    if (text == NULL || text->len >= capacity) {
        return -1;
    }
    for (i = 0; i < text->len; i++) {
        if (text->cp[i] < 0x20 || text->cp[i] > 0x7e) {
            return -1;
        }
        dst[i] = (char)text->cp[i];
    }
    dst[text->len] = '\0';
    return 0;
}

static const CallDescriptor *descriptor_for(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(call_descriptors) / sizeof(call_descriptors[0]);
         i++) {
        if (strcmp(call_descriptors[i].export_name, name) == 0) {
            return &call_descriptors[i];
        }
    }
    return NULL;
}

static const IbmiProcedure *procedure_for_export(const IbmiObj *obj,
                                                  const char *name,
                                                  uint32_t *ordinal_out,
                                                  char *err,
                                                  size_t err_len)
{
    const IbmiBindingTable *exports = NULL;
    const IbmiProcedure *procedure = NULL;
    size_t i, row;

    if (obj->kind == NULL || strcmp(obj->kind, "service program") != 0) {
        fail(err, err_len, "%s is not a service program", name);
        return NULL;
    }
    for (i = 0; i < obj->nbinding_tables; i++) {
        if (strcmp(obj->binding_tables[i].label, "exports") == 0) {
            exports = &obj->binding_tables[i];
            break;
        }
    }
    if (exports == NULL || exports->entry_words < 3) {
        fail(err, err_len, "%s has no usable binding export table", name);
        return NULL;
    }
    for (i = 0; i < obj->nprocedures; i++) {
        if (text_equals(obj->procedures[i].name, name)
                && obj->procedures[i].code_file_offset >= 0) {
            procedure = &obj->procedures[i];
            break;
        }
    }
    if (procedure == NULL) {
        fail(err, err_len, "unknown export %s", name);
        return NULL;
    }
    for (row = 0; row < exports->count; row++) {
        uint32_t ordinal = exports->entries[row * exports->entry_words + 2];
        if (ordinal == procedure->index + 1) {
            *ordinal_out = ordinal;
            return procedure;
        }
    }
    fail(err, err_len, "procedure %s is not listed in the object's export "
         "table", name);
    return NULL;
}

static int static_storage(const IbmiObj *obj, uint64_t *address,
                          uint32_t *size, int *initialized,
                          char *err, size_t err_len)
{
    size_t i;
    if (!obj->has_activation) {
        return fail(err, err_len, "service program has no activation header");
    }
    *size = obj->activation.pep_static_size;
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (strcmp(imp->kind, "static") == 0 && imp->target_file >= 0) {
            *address = (uint64_t)imp->target_file;
            *initialized = 1;
            return 0;
        }
    }
    *address = obj->static_base;
    *initialized = 0;
    return obj->static_base != 0
        ? 0 : fail(err, err_len, "object has no static storage target");
}

static int make_setup(const IbmiObj *obj, const char *object_sha,
                      const char *exporter_sha, char *out, size_t out_size,
                      char *err,
                      size_t err_len)
{
    char name[64];
    uint64_t static_address;
    uint32_t static_size;
    int static_initialized;
    int length;

    if (text_copy_ascii(&obj->name, name, sizeof(name)) != 0) {
        return fail(err, err_len, "service program name is not ASCII");
    }
    if (static_storage(obj, &static_address, &static_size,
                       &static_initialized, err, err_len) != 0) {
        return -1;
    }
    length = snprintf(out, out_size,
        "{\"schema_version\":\"1.1\",\"kind\":\"ibmi-image-setup\","
        "\"program\":\"%s\",\"object_sha256\":\"%s\","
        "\"engine\":{\"commit\":\"task130\","
        "\"exporter\":\"c/tests/srvpgm_call.c\","
        "\"exporter_sha256\":\"%s\"},"
        "\"memory\":{\"size\":%u,\"runtime_regions\":["
        "{\"address\":\"0x00100000\",\"label\":\"toc\",\"length\":4096},"
        "{\"address\":\"0x00110000\",\"label\":\"activation-descriptor\",\"length\":256},"
        "{\"address\":\"0x00120000\",\"label\":\"init-descriptor-table\",\"length\":256},"
        "{\"address\":\"0x00140000\",\"label\":\"import-descriptors\",\"length\":4096},"
        "{\"address\":\"0x00148000\",\"label\":\"data-pool\",\"length\":4096},"
        "{\"address\":\"0x00150000\",\"label\":\"import-stubs\",\"length\":4096}],"
        "\"pep_argument\":{\"address\":\"0x00300000\",\"length\":256,"
        "\"register\":3,\"parameter_count\":0,\"parameters\":[]},"
        "\"init_space\":{\"address\":\"0x00320000\",\"length\":4096}},"
        "\"runtime_layout\":{\"mem_size\":\"0x00400000\","
        "\"toc_base\":\"0x00100000\",\"descriptor_base\":\"0x00110000\","
        "\"fd_table_base\":\"0x00120000\","
        "\"descriptor_pool_base\":\"0x00140000\","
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
        "\"stack_save\":{\"register\":1,\"offset\":32,"
        "\"value\":\"0x00100000\"}},"
        "\"unknown_policy\":{\"object_unmapped_header\":true,"
        "\"static_page\":true,\"stacks\":true,"
        "\"pep_argument\":false},"
        "\"activation\":{\"static_address\":\"0x%08" PRIx64 "\","
        "\"static_size\":%u,\"known_static_writes\":[],"
        "\"init_unknown\":[],\"init_resolved\":[],"
        "\"init_space_pointers\":[],\"static_initialized\":%s},"
        "\"startup_flags\":{\"source\":\"object bytes only\",\"flags\":[]},"
        "\"system_constants\":{\"source\":\"none\",\"constants\":[]}}",
        name, object_sha, exporter_sha, SERVICE_MEMORY_SIZE,
        static_address, static_size, static_initialized ? "true" : "false");
    if (length < 0 || (size_t)length >= out_size) {
        return fail(err, err_len, "service setup JSON exceeds buffer");
    }
    return 0;
}

static int set_import_boundaries(PpcMachine *machine, const IbmiObj *obj,
                                 char *err, size_t err_len)
{
    size_t i;
    machine->stubs = calloc(obj->npbv_imports == 0 ? 1 : obj->npbv_imports,
                            sizeof(*machine->stubs));
    if (machine->stubs == NULL) {
        return fail(err, err_len, "out of memory for import boundaries");
    }
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        PpcStub *stub;
        uint64_t address;
        char name[80];
        size_t j;
        int callable = strcmp(imp->kind, "procedure") == 0
                    || imp->reloc_type == 0x0100;
        if (!callable || imp->ordinal <= 0) {
            continue;
        }
        address = SERVICE_STUB_BASE + (uint64_t)imp->ordinal * 16;
        if (text_copy_ascii(imp->name, name, sizeof(name)) != 0) {
            snprintf(name, sizeof(name), "runtime import ordinal %lld",
                     (long long)imp->ordinal);
        }
        for (j = 0; j < machine->n_stubs; j++) {
            if (machine->stubs[j].site == address) {
                if (strcmp(machine->stubs[j].label, name) != 0) {
                    snprintf(machine->stubs[j].label,
                             sizeof(machine->stubs[j].label),
                             "runtime import ordinal %lld",
                             (long long)imp->ordinal);
                }
                break;
            }
        }
        if (j < machine->n_stubs) {
            continue;
        }
        stub = &machine->stubs[machine->n_stubs++];
        stub->site = address;
        stub->kind = PPC_STUB_BOUNDARY;
        stub->rule = -1;
        snprintf(stub->name, sizeof(stub->name), "%s", name);
        snprintf(stub->label, sizeof(stub->label), "%s", name);
    }
    return 0;
}

static void store_descriptor(PpcMachine *machine, uint64_t address,
                             uint64_t target)
{
    ppc_write(machine, address, 8, 0x8000000000000000ull);
    ppc_write(machine, address + 8, 8, target);
    ppc_set_tag(machine, address, 0x8000000000000000ull);
}

static int prepare_arguments(PpcMachine *machine,
                             const CallDescriptor *descriptor,
                             char *err, size_t err_len)
{
    machine->gpr[3] = CALL_ARGUMENTS;
    if (strcmp(descriptor->export_name, "BASE36ADD") == 0) {
        static const uint8_t zero_varying[] = {0x00, 0x01, 0xf0};
        ppc_mark_unknown(machine, CALL_OUTPUT, 52);
        store_descriptor(machine, CALL_ARGUMENTS + 16, CALL_OUTPUT);
        store_descriptor(machine, CALL_ARGUMENTS + 32, CALL_INPUT);
        ppc_write_bytes(machine, CALL_INPUT, zero_varying,
                        sizeof(zero_varying));
    } else if (strcmp(descriptor->export_name, "ADD") == 0) {
        ppc_write(machine, CALL_INPUT, 4, 2);
        ppc_write(machine, CALL_INPUT + 0x100, 4, 3);
        store_descriptor(machine, CALL_ARGUMENTS + 32, CALL_INPUT);
        store_descriptor(machine, CALL_ARGUMENTS + 48, CALL_INPUT + 0x100);
    } else if (strcmp(descriptor->export_name, "HELLO") != 0) {
        return fail(err, err_len, "no argument builder for export %s",
                    descriptor->export_name);
    }
    return 0;
}

static int call_one(const char *root, const CallDescriptor *descriptor,
                    int print_result,
                    int *stop_out, char *stop_msg, size_t stop_msg_len,
                    char *err, size_t err_len)
{
    char object_path[1024];
    char exporter_path[1024];
    char setup_json[8192];
    uint8_t *object_bytes = NULL;
    uint8_t *exporter_bytes = NULL;
    size_t object_size = 0;
    size_t exporter_size = 0;
    IbmiObj obj;
    PpcMachine machine;
    const IbmiProcedure *procedure;
    uint32_t ordinal = 0;
    char digest[65];
    char exporter_digest[65];
    int stop;
    int result = -1;

    memset(&obj, 0, sizeof(obj));
    memset(&machine, 0, sizeof(machine));
    if (snprintf(object_path, sizeof(object_path), "%s/%s", root,
                 descriptor->object_file) >= (int)sizeof(object_path)) {
        return fail(err, err_len, "object path is too long");
    }
    if (read_whole(object_path, &object_bytes, &object_size,
                   err, err_len) != 0
            || ibmi_obj_parse(object_bytes, object_size, &obj,
                              err, err_len) != 0) {
        goto done;
    }
    if (snprintf(exporter_path, sizeof(exporter_path), "%s/c/tests/"
                 "srvpgm_call.c", root) >= (int)sizeof(exporter_path)
            || read_whole(exporter_path, &exporter_bytes, &exporter_size,
                          err, err_len) != 0) {
        goto done;
    }
    if (!text_equals(&obj.name, descriptor->object_name)) {
        fail(err, err_len, "%s object name does not match descriptor %s",
             object_path, descriptor->object_name);
        goto done;
    }
    procedure = procedure_for_export(&obj, descriptor->export_name,
                                     &ordinal, err, err_len);
    if (procedure == NULL) {
        goto done;
    }
    sha256_hex(object_bytes, object_size, digest);
    sha256_hex(exporter_bytes, exporter_size, exporter_digest);
    if (make_setup(&obj, digest, exporter_digest, setup_json,
                   sizeof(setup_json),
                   err, err_len) != 0
            || ppc_obj_prepare_image(&obj, setup_json, strlen(setup_json), 0,
                                    &machine, err, err_len) != 0) {
        goto done;
    }
    machine.pc = (uint64_t)procedure->code_file_offset;
    machine.lr = PPC_SENTINEL;
    machine.gpr[2] = SERVICE_TOC_BASE;
    machine.halted = 0;
    machine.steps = 0;
    snprintf(machine.entry, sizeof(machine.entry), "%s",
             descriptor->export_name);
    snprintf(machine.config, sizeof(machine.config), "service-call");
    if (set_import_boundaries(&machine, &obj, err, err_len) != 0
            || prepare_arguments(&machine, descriptor, err, err_len) != 0) {
        goto done;
    }
    if (print_result) {
        uint64_t static_address = 0;
        uint32_t static_size = 0;
        int initialized = 0;
        if (static_storage(&obj, &static_address, &static_size,
                           &initialized, err, err_len) != 0) {
            goto done;
        }
        printf("export=%s object=%s ordinal=%u pc=0x%llx static=0x%llx "
               "static_size=0x%x static_pbv=%s static_page=unknown\n",
               descriptor->export_name, descriptor->object_name, ordinal,
               (unsigned long long)machine.pc,
               (unsigned long long)static_address, static_size,
               initialized ? "yes" : "no");
    }
    stop = ppc_run(&machine, 1000000);
    *stop_out = stop;
    snprintf(stop_msg, stop_msg_len, "%s",
             stop == 0 ? machine.halt_reason : machine.stop_msg);
    if (print_result) {
        printf("  stop=%d steps=%llu pc=0x%llx reason=%s\n", stop,
               (unsigned long long)machine.steps,
               (unsigned long long)machine.pc, stop_msg);
        if (stop == 0 && machine.halted
                && strcmp(machine.halt_reason, "return sentinel") == 0) {
            if (descriptor->result_kind == RESULT_I32_R3) {
                printf("  result_i32=%" PRId32 " (0x%08" PRIx32 ")\n",
                       (int32_t)(uint32_t)machine.gpr[3],
                       (uint32_t)machine.gpr[3]);
            } else if (descriptor->result_kind == RESULT_OUTPUT_BUFFER) {
                printf("  result_buffer=0x%08x (not decoded by this call)\n",
                       CALL_OUTPUT);
            } else {
                printf("  result=void\n");
            }
        }
    }
    result = 0;

done:
    ppc_machine_free(&machine);
    ibmi_obj_free(&obj);
    free(object_bytes);
    free(exporter_bytes);
    return result;
}

static int validate_shape(const CallDescriptor *descriptor,
                          size_t parameter_count, int override_count,
                          uint32_t override_size, int has_override_size,
                          char *err, size_t err_len)
{
    if (override_count >= 0 && (size_t)override_count != parameter_count) {
        return fail(err, err_len, "export %s expects %zu parameters, got %d",
                    descriptor->export_name, parameter_count, override_count);
    }
    if (has_override_size && parameter_count != 0
            && override_size != descriptor->parameters[0].size) {
        return fail(err, err_len, "parameter 1 size %u, expected %u for %s",
                    override_size, descriptor->parameters[0].size,
                    descriptor->export_name);
    }
    return 0;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s --suite --root DIR\n"
            "       %s --export NAME --root DIR [--argc N] [--size N] "
            "[--missing-evidence]\n", argv0, argv0);
}

int main(int argc, char **argv)
{
    const char *root = "..";
    const char *export_name = NULL;
    int suite = 0;
    int missing_evidence = 0;
    int override_count = -1;
    uint32_t override_size = 0;
    int has_override_size = 0;
    int i;
    char err[512];

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strcmp(argv[i], "--suite") == 0) {
            suite = 1;
        } else if (strcmp(argv[i], "--export") == 0 && i + 1 < argc) {
            export_name = argv[++i];
        } else if (strcmp(argv[i], "--argc") == 0 && i + 1 < argc) {
            char *end;
            long value = strtol(argv[++i], &end, 10);
            if (*end != '\0' || value < 0 || value > 16) {
                usage(argv[0]);
                return 64;
            }
            override_count = (int)value;
        } else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc) {
            char *end;
            unsigned long value = strtoul(argv[++i], &end, 10);
            if (*end != '\0' || value > UINT32_MAX) {
                usage(argv[0]);
                return 64;
            }
            override_size = (uint32_t)value;
            has_override_size = 1;
        } else if (strcmp(argv[i], "--missing-evidence") == 0) {
            missing_evidence = 1;
        } else {
            usage(argv[0]);
            return 64;
        }
    }

    if (suite) {
        size_t i;
        int completed = 0;
        for (i = 0; i < sizeof(call_descriptors) / sizeof(call_descriptors[0]);
             i++) {
            int stop = 0;
            char msg[4112];
            err[0] = '\0';
            if (call_one(root, &call_descriptors[i], 1, &stop, msg,
                         sizeof(msg), err, sizeof(err)) != 0) {
                fprintf(stderr, "srvpgm-call: %s\n", err);
                return 1;
            }
            if (stop == 0 && strcmp(msg, "return sentinel") == 0) {
                completed++;
            }
        }
        printf("service-call suite: %d/%zu exports reached return sentinel\n",
               completed,
               sizeof(call_descriptors) / sizeof(call_descriptors[0]));
        return 0;
    }
    if (export_name == NULL) {
        usage(argv[0]);
        return 64;
    }
    {
        const CallDescriptor *descriptor = descriptor_for(export_name);
        int stop = 0;
        char msg[4112];
        if (descriptor == NULL) {
            fprintf(stderr, "srvpgm-call: unknown export %s\n", export_name);
            return 2;
        }
        err[0] = '\0';
        if (validate_shape(descriptor, descriptor->parameter_count,
                           override_count, override_size,
                           has_override_size, err, sizeof(err)) != 0) {
            fprintf(stderr, "srvpgm-call: %s\n", err);
            return 2;
        }
        if (missing_evidence) {
            fprintf(stderr, "srvpgm-call: missing evidence: activation "
                    "bytes for the service program static page are unknown; "
                    "refusing to enter %s\n", descriptor->export_name);
            return 2;
        }
        if (call_one(root, descriptor, 1, &stop, msg,
                     sizeof(msg), err, sizeof(err)) != 0) {
            fprintf(stderr, "srvpgm-call: %s\n", err);
            return 1;
        }
    }
    return 0;
}
