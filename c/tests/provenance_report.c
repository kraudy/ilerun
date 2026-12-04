/* Write PROVENANCE.txt: where every non-.obj byte comes from.
 *
 * C replacement for tests/provenance_report.py (task 96).  It reads the
 * built image/state JSON and the setup fixture, never the object's
 * runtime_dumps, and reuses the C object parser for module-constant
 * metadata.  The output is deterministic, so `make image-addart` regenerates
 * it and diffs against the committed copy.
 *
 * Usage: provenance_report --obj OBJECT.obj --dir IMAGE_DIR \
 *                           --setup SETUP.json --out PROVENANCE.txt \
 *                           [--mkimage MKIMAGE]
 *
 * With --mkimage the tool builds both entry images through the shared test
 * runner first (the make image-addart path); without it, it reports on the
 * image/state files already in --dir (the negative-test path).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ibmi_obj.h"
#include "ppc_json.h"
#include "ppc_sha256.h"
#include "run_child.h"

typedef struct {
    char *text;
    size_t size;
    Json *json;
} Doc;

typedef struct {
    Doc setup;
    Doc pep;
    Doc addart;
    Doc state_pep;
    Doc state_addart;
    uint8_t *obj_data;
    size_t obj_size;
    IbmiObj obj;
    int have_obj;
    FILE *out;
    char *out_text;
    size_t out_size;
    size_t lines;
} Prov;

static Prov *current;

static void prov_free(Prov *report);

static void __attribute__((noreturn, format(printf, 1, 2)))
fail(const char *fmt, ...)
{
    va_list args;

    fprintf(stderr, "provenance_report: ");
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
    if (current != NULL) {
        prov_free(current);
    }
    exit(1);
}

static void *xmalloc(size_t size)
{
    void *ptr = malloc(size == 0 ? 1 : size);
    if (ptr == NULL) {
        fail("out of memory");
    }
    return ptr;
}

static uint8_t *read_bytes(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *data;

    if (file == NULL) {
        fail("cannot read %s", path);
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        fail("cannot size %s", path);
    }
    if ((unsigned long)length > (64u << 20)) {
        fclose(file);
        fail("%s is too large", path);
    }
    data = xmalloc((size_t)length + 1);
    if ((size_t)length != 0
            && fread(data, 1, (size_t)length, file) != (size_t)length) {
        fclose(file);
        free(data);
        fail("cannot read %s", path);
    }
    fclose(file);
    data[length] = '\0';
    *size = (size_t)length;
    return data;
}

static void read_doc(Doc *doc, const char *path)
{
    char error[256];

    memset(doc, 0, sizeof(*doc));
    doc->text = (char *)read_bytes(path, &doc->size);
    doc->json = json_parse(doc->text, doc->size, error, sizeof(error));
    if (doc->json == NULL) {
        fail("%s: invalid JSON: %s", path, error);
    }
}

static Json *require(Json *value, const char *where)
{
    if (value == NULL) {
        fail("missing %s", where);
    }
    return value;
}

static Json *object(Json *parent, const char *key, const char *where)
{
    Json *value = require(json_object_get(parent, key), where);
    if (json_type(value) != JSON_OBJECT) {
        fail("%s is not an object", where);
    }
    return value;
}

static Json *array(Json *parent, const char *key, const char *where)
{
    Json *value = require(json_object_get(parent, key), where);
    if (json_type(value) != JSON_ARRAY) {
        fail("%s is not an array", where);
    }
    return value;
}

static const char *text(Json *parent, const char *key, const char *where)
{
    Json *value = require(json_object_get(parent, key), where);
    const char *result = json_string(value);

    if (result == NULL) {
        fail("%s is not a string", where);
    }
    return result;
}

static uint64_t number(Json *parent, const char *key, const char *where)
{
    Json *value = require(json_object_get(parent, key), where);

    if (json_type(value) != JSON_NUMBER || json_number(value) < 0) {
        fail("%s is not a non-negative number", where);
    }
    return (uint64_t)json_number(value);
}

static uint64_t parse_hex(const char *value, const char *where)
{
    char *end;
    unsigned long long result;

    if (value == NULL) {
        fail("missing %s", where);
    }
    if (value[0] == '0' && (value[1] == 'x' || value[1] == 'X')) {
        value += 2;
    }
    if (*value == '\0') {
        fail("%s is not hexadecimal", where);
    }
    result = strtoull(value, &end, 16);
    if (*end != '\0') {
        fail("%s is not hexadecimal", where);
    }
    return (uint64_t)result;
}

static const char *address_value(Json *parent, const char *key,
                                 const char *where)
{
    Json *value = require(json_object_get(parent, key), where);

    if (json_type(value) == JSON_OBJECT) {
        return text(value, "value", where);
    }
    if (json_type(value) == JSON_STRING) {
        return json_string(value);
    }
    fail("%s is not an address", where);
}

static uint64_t address_number(Json *parent, const char *key,
                               const char *where)
{
    return parse_hex(address_value(parent, key, where), where);
}

static void line(Prov *report, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    if (vfprintf(report->out, fmt, args) < 0) {
        va_end(args);
        fail("cannot write output");
    }
    va_end(args);
    if (fputc('\n', report->out) == EOF) {
        fail("cannot write output");
    }
    report->lines++;
}

static const char *classify(uint64_t start, const char *entry,
                            uint64_t static_address, uint64_t page_end,
                            uint64_t stack, uint64_t local, uint64_t local_end,
                            uint64_t pep_base, uint64_t pep_end)
{
    if (start == 0) {
        return "object header bytes no page directory entry maps: "
               "copied for address resolution, not data";
    }
    if (static_address <= start && start < page_end) {
        return "static page byte the activation does not establish "
               "(no measured field; INIT/unknown policy)";
    }
    if (stack <= start && start < local) {
        return "system stack: not part of the object, no dump holds it";
    }
    if (local <= start && start < local_end) {
        return "local stack: not part of the object, no dump holds it";
    }
    if (strcmp(entry, "PEP") == 0 && pep_base <= start && start < pep_end) {
        return "PEP argument block: only the count at +4 is written; "
               "the rest is the caller's unknown frame";
    }
    return "unclassified";
}

static void prov_free(Prov *report)
{
    if (report == NULL) {
        return;
    }
    if (report->out != NULL) {
        fclose(report->out);
        report->out = NULL;
    }
    free(report->out_text);
    free(report->setup.text);
    json_free(report->setup.json);
    free(report->pep.text);
    json_free(report->pep.json);
    free(report->addart.text);
    json_free(report->addart.json);
    free(report->state_pep.text);
    json_free(report->state_pep.json);
    free(report->state_addart.text);
    json_free(report->state_addart.json);
    if (report->have_obj) {
        ibmi_obj_free(&report->obj);
    }
    free(report->obj_data);
    memset(report, 0, sizeof(*report));
    if (current == report) {
        current = NULL;
    }
}

/* A successful child can still print a sanitizer report (for example a
 * LeakSanitizer summary on exit).  Treat any such diagnostic as a failure
 * regardless of the child's exit status. */
static const char *sanitizer_marker(const char *text)
{
    static const char *const markers[] = {
        "AddressSanitizer",
        "LeakSanitizer",
        "UndefinedBehaviorSanitizer",
        "runtime error:",
    };
    size_t i;

    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (strstr(text, markers[i]) != NULL) {
            return markers[i];
        }
    }
    return NULL;
}

/* Build one entry image through the shared bounded child runner.  A
 * missing/unexecutable mkimage, a timeout, a signal, a capture overflow, a
 * nonzero exit or a sanitizer diagnostic on stderr is a hard failure; its
 * stderr is shown. */
static void generate_image(const char *mkimage, const char *obj,
                           const char *setup, const char *dir,
                           const char *entry)
{
    const char *argv[11];
    RunChildOptions options;
    RunChildResult result;
    char error[256];
    size_t count = 0;

    argv[count++] = mkimage;
    argv[count++] = "--obj";
    argv[count++] = obj;
    argv[count++] = "--setup";
    argv[count++] = setup;
    argv[count++] = "--entry";
    argv[count++] = entry;
    argv[count++] = "--out";
    argv[count++] = dir;
    argv[count] = NULL;

    memset(&options, 0, sizeof(options));
    options.argv = argv;
    options.timeout_ms = 120000;
    if (run_child(&options, &result, error, sizeof(error)) != 0) {
        fail("cannot run %s: %s", mkimage, error);
    }
    {
        const char *sanitizer = sanitizer_marker(result.err);
        int failed = result.timed_out
                     || result.launch_stage != RUN_CHILD_LAUNCH_NONE
                     || result.output_overflow || result.read_error
                     || result.signaled || !result.exited
                     || result.exit_code != 0;

        if (failed || sanitizer != NULL) {
            char status[160];
            char marker[64];

            run_child_describe(&result, status, sizeof(status));
            marker[0] = '\0';
            if (sanitizer != NULL) {
                snprintf(marker, sizeof(marker), "%s", sanitizer);
            }
            fprintf(stderr, "provenance_report: mkimage stderr: %s\n",
                    result.err);
            run_child_result_free(&result);
            if (marker[0] != '\0') {
                fail("mkimage --entry %s reported a sanitizer diagnostic "
                     "(%s) despite %s", entry, marker, status);
            }
            fail("mkimage --entry %s failed: %s", entry, status);
        }
    }
    run_child_result_free(&result);
}

int main(int argc, char **argv)
{
    const char *obj_path = NULL;
    const char *dir = NULL;
    const char *setup_path = NULL;
    const char *out_path = NULL;
    const char *mkimage_path = NULL;
    Prov report;
    Json *setup;
    Json *activation;
    Json *memory;
    Json *layout;
    Json *pep;
    Json *initial;
    uint64_t setup_size;
    uint64_t static_address;
    uint64_t page_end;
    uint64_t stack;
    uint64_t local;
    uint64_t local_end;
    uint64_t pep_base;
    uint64_t pep_end;
    char setup_sha[65];
    char error[256];
    char path[4096];
    size_t i;
    int arg;

    for (arg = 1; arg < argc; arg++) {
        if (strcmp(argv[arg], "--obj") == 0 && arg + 1 < argc) {
            obj_path = argv[++arg];
        } else if (strcmp(argv[arg], "--dir") == 0 && arg + 1 < argc) {
            dir = argv[++arg];
        } else if (strcmp(argv[arg], "--setup") == 0 && arg + 1 < argc) {
            setup_path = argv[++arg];
        } else if (strcmp(argv[arg], "--out") == 0 && arg + 1 < argc) {
            out_path = argv[++arg];
        } else if (strcmp(argv[arg], "--mkimage") == 0 && arg + 1 < argc) {
            mkimage_path = argv[++arg];
        } else {
            fprintf(stderr, "usage: %s --obj OBJECT.obj --dir IMAGE_DIR "
                    "--setup SETUP.json --out PROVENANCE.txt "
                    "[--mkimage MKIMAGE]\n", argv[0]);
            return 2;
        }
    }
    if (obj_path == NULL || dir == NULL || setup_path == NULL
            || out_path == NULL) {
        fprintf(stderr, "usage: %s --obj OBJECT.obj --dir IMAGE_DIR "
                "--setup SETUP.json --out PROVENANCE.txt "
                "[--mkimage MKIMAGE]\n", argv[0]);
        return 2;
    }

    memset(&report, 0, sizeof(report));
    current = &report;
    if (mkimage_path != NULL) {
        generate_image(mkimage_path, obj_path, setup_path, dir, "PEP");
        generate_image(mkimage_path, obj_path, setup_path, dir, "ADDART");
    }
    read_doc(&report.setup, setup_path);
    setup_size = report.setup.size;
    snprintf(path, sizeof(path), "%s/image-PEP.json", dir);
    read_doc(&report.pep, path);
    snprintf(path, sizeof(path), "%s/image-ADDART.json", dir);
    read_doc(&report.addart, path);
    snprintf(path, sizeof(path), "%s/state-PEP.json", dir);
    read_doc(&report.state_pep, path);
    snprintf(path, sizeof(path), "%s/state-ADDART.json", dir);
    read_doc(&report.state_addart, path);

    report.obj_data = read_bytes(obj_path, &report.obj_size);
    if (ibmi_obj_parse(report.obj_data, report.obj_size, &report.obj,
                       error, sizeof(error)) != 0) {
        fail("%s: %s", obj_path, error);
    }
    report.have_obj = 1;

    report.out = open_memstream(&report.out_text, &report.out_size);
    if (report.out == NULL) {
        fail("out of memory");
    }

    setup = report.setup.json;
    activation = object(setup, "activation", "setup.activation");
    memory = object(setup, "memory", "setup.memory");
    layout = object(setup, "runtime_layout", "setup.runtime_layout");
    pep = report.pep.json;
    initial = object(setup, "initial_state", "setup.initial_state");
    static_address = parse_hex(text(activation, "static_address",
                                    "setup.activation.static_address"),
                               "setup.activation.static_address");
    page_end = address_number(object(pep, "activation", "image.activation"),
                              "page_end", "image.activation.page_end");
    stack = parse_hex(text(layout, "stack_base",
                           "setup.runtime_layout.stack_base"),
                      "setup.runtime_layout.stack_base");
    local = parse_hex(text(layout, "local_base",
                           "setup.runtime_layout.local_base"),
                      "setup.runtime_layout.local_base");
    local_end = local + number(layout, "local_stack_size",
                               "setup.runtime_layout.local_stack_size");
    {
        Json *pep_argument = object(memory, "pep_argument",
                                    "setup.memory.pep_argument");
        pep_base = address_number(pep_argument, "address",
                                  "setup.memory.pep_argument.address");
        pep_end = pep_base + number(pep_argument, "length",
                                    "setup.memory.pep_argument.length");
    }

    sha256_hex(report.setup.text, setup_size, setup_sha);

    line(&report, "ADDART loaded-image and initial-state provenance");
    line(&report, "=============================================");
    line(&report, "");
    line(&report, "Object  objects/mcontobi/ADDART.obj  sha256 %s",
         text(object(pep, "program", "image.program"), "sha256",
              "image.program.sha256"));
    line(&report, "Setup   reference/ADDART/setup.json  sha256 %s "
         "(object binding %s)", setup_sha,
         text(setup, "object_sha256", "setup.object_sha256"));
    line(&report, "Engine  %s (%s)",
         text(object(setup, "engine", "setup.engine"), "commit",
              "setup.engine.commit"),
         text(object(setup, "engine", "setup.engine"), "exporter",
              "setup.engine.exporter"));
    {
        Json *pep_memory = object(pep, "memory", "image.memory");
        line(&report, "Memory  %llu bytes, sha256 %s",
             (unsigned long long)number(pep_memory, "size",
                                        "image.memory.size"),
             text(pep_memory, "sha256", "image.memory.sha256"));
    }
    line(&report, "");
    line(&report, "Bytes at or after 0x100000 (and the object bytes rewritten");
    line(&report, "by relocations or activation writes) are listed below.  All");
    line(&report, "other memory is the object file copied at offset 0.");
    line(&report, "");
    line(&report, "1. Synthetic runtime regions and non-.obj segments");
    line(&report, "-------------------------------------------------");
    line(&report, "%12s %8s  %-24s %s", "start", "length", "provenance",
         "source");
    {
        Json *segments = array(object(pep, "memory", "image.memory"),
                               "segments", "image.memory.segments");
        for (i = 0; i < json_array_size(segments); i++) {
            Json *segment = json_array_get(segments, i);
            const char *provenance = text(segment, "provenance",
                                          "image.memory.segments[].provenance");
            if (strcmp(provenance, "object-file") == 0) {
                continue;
            }
            line(&report, "%12s %8llu  %-24s %s",
                 address_value(segment, "start",
                               "image.memory.segments[].start"),
                 (unsigned long long)number(segment, "length",
                                            "image.memory.segments[].length"),
                 provenance,
                 text(segment, "source", "image.memory.segments[].source"));
        }
    }
    line(&report, "");
    line(&report, "Runtime region policy (tools/export_setup.py, from the");
    line(&report, "reference engine):");
    {
        Json *regions = array(memory, "runtime_regions",
                              "setup.memory.runtime_regions");
        for (i = 0; i < json_array_size(regions); i++) {
            Json *region = json_array_get(regions, i);
            line(&report, "  %s +0x%llx  %s",
                 text(region, "address", "setup.memory.runtime_regions[].address"),
                 (unsigned long long)number(region, "length",
                                            "setup.memory.runtime_regions[].length"),
                 text(region, "label", "setup.memory.runtime_regions[].label"));
        }
    }
    {
        Json *init_space = object(memory, "init_space", "setup.memory.init_space");
        line(&report, "  Init space: %s +0x%llx "
             "(runtime-synthetic; all zero bytes, not marked unknown)",
             text(init_space, "address", "setup.memory.init_space.address"),
             (unsigned long long)number(init_space, "length",
                                        "setup.memory.init_space.length"));
    }
    {
        Json *pep_argument = object(memory, "pep_argument",
                                    "setup.memory.pep_argument");
        line(&report, "  PEP argument block: %s +0x%llx "
             "(runtime-synthetic)",
             text(pep_argument, "address",
                  "setup.memory.pep_argument.address"),
             (unsigned long long)number(pep_argument, "length",
                                        "setup.memory.pep_argument.length"));
    }
    line(&report, "");
    line(&report, "Object module constants: copied from ADDART.obj file "
         "0x%llx..0x%llx to the",
         (unsigned long long)report.obj.module_constants_offset,
         (unsigned long long)(report.obj.module_constants_offset
                              + report.obj.module_constants_size));
    line(&report, "activation-descriptor address (0x110000); these "
         "module_constant_pointers are");
    line(&report, "rewritten to their resolved file offsets first:");
    for (i = 0; i < report.obj.n_module_constant_pointers; i++) {
        const uint32_t offset = report.obj.module_constant_pointers[i].offset;
        int64_t target = report.obj.module_constant_pointers[i].file;
        if (target < 0) {
            fail("module constant pointer +0x%x has no file target",
                 (unsigned)offset);
        }
        line(&report, "  +0x%03x -> 0x%llx", (unsigned)offset,
             (unsigned long long)target);
    }
    line(&report, "");
    line(&report, "2. Object bytes rewritten by loader relocations");
    line(&report, "-----------------------------------------------");
    line(&report, "relocate_static_pointers (ibmi_obj.py:1733-1792): every");
    line(&report, "8-byte static word whose page+offset names a mapped page");
    line(&report, "is rewritten to base+page_base+offset and tagged 0x8000...");
    line(&report, "");
    line(&report, "%10s %11s %18s %11s %s", "file_off", "static_off",
         "new", "overwritten", "activation_write_covers");
    {
        Json *relocations = array(pep, "relocations", "image.relocations");
        for (i = 0; i < json_array_size(relocations); i++) {
            Json *relocation = json_array_get(relocations, i);
            Json *overwritten = require(json_object_get(relocation,
                                                        "overwritten"),
                                        "image.relocations[].overwritten");
            Json *covers = require(json_object_get(relocation,
                                                   "activation_write_covers"),
                                   "image.relocations[].activation_write_covers");
            line(&report, "%10s %11s %18s %11s %s",
                 text(relocation, "file_offset",
                      "image.relocations[].file_offset"),
                 text(relocation, "static_offset",
                      "image.relocations[].static_offset"),
                 address_value(relocation, "new", "image.relocations[].new"),
                 json_bool(overwritten) ? "True" : "False",
                 json_bool(covers) ? "True" : "False");
        }
    }
    line(&report, "");
    line(&report, "Activation writes that overlap a relocation are measured");
    line(&report, "bytes from section 3; they win over the loader value");
    line(&report, "(CONTRACT.md 1.0 section 3, relocation.loaded).");
    line(&report, "");
    line(&report, "3. Measured activation bytes (setup.activation)");
    line(&report, "-----------------------------------------------");
    {
        Json *writes = array(activation, "known_static_writes",
                             "setup.activation.known_static_writes");
        if (json_array_size(writes) != 0) {
            line(&report, "Source: %s",
                 text(json_array_get(writes, 0), "source",
                      "setup.activation.known_static_writes[].source"));
        } else {
            line(&report, "Source: (none)");
        }
        {
            uint64_t bytes = 0;
            for (i = 0; i < json_array_size(writes); i++) {
                bytes += strlen(text(json_array_get(writes, i), "bytes",
                                     "setup.activation.known_static_writes"
                                     "[].bytes")) / 2;
            }
            line(&report, "   = ARTSTR's measured activation "
                 "(runtime_dumps/2026-11-02/artstp/ARTSTR.obj and");
            line(&report, "     activation-static-r30.txt) transferred by "
                 "dictionary id/size/record; ADDART's");
            line(&report, "     startup flags are from "
                 "runtime_dumps/2026-11-08/addarty/dump101.txt,dump102.txt.");
            line(&report, "   Bytes: %llu in %llu writes; each segment above "
                 "is one write.", (unsigned long long)bytes,
                 (unsigned long long)json_array_size(writes));
        }
    }
    line(&report, "");
    line(&report, "4. Unknown memory (state.memory.unknown_ranges)");
    line(&report, "-----------------------------------------------");

    for (i = 0; i < 2; i++) {
        const char *name = i == 0 ? "PEP" : "ADDART";
        Json *state = i == 0 ? report.state_pep.json : report.state_addart.json;
        Json *ranges = array(object(state, "memory", "state.memory"),
                             "unknown_ranges", "state.memory.unknown_ranges");
        size_t j;
        line(&report, "%s:", name);
        for (j = 0; j < json_array_size(ranges); j++) {
            Json *range = json_array_get(ranges, j);
            uint64_t start = address_number(range, "start",
                                            "state.memory.unknown_ranges[].start");
            uint64_t end = address_number(range, "end",
                                          "state.memory.unknown_ranges[].end");
            line(&report, "  0x%06llx..0x%06llx  %s",
                 (unsigned long long)start, (unsigned long long)end,
                 classify(start, name, static_address, page_end, stack,
                          local, local_end, pep_base, pep_end));
        }
    }
    line(&report, "");
    line(&report, "5. Tags (state.memory.tags)");
    line(&report, "----------------------------");
    line(&report, "Every tag is installed by the loader for a relocation "
         "above; a later");
    line(&report, "activation write removes the tag of each block it touches.");
    {
        Json *tags = array(object(report.state_pep.json, "memory",
                                  "state.memory"), "tags",
                           "state.memory.tags");
        for (i = 0; i < json_array_size(tags); i++) {
            Json *tag = json_array_get(tags, i);
            line(&report, "  block %s  tag %s  %s",
                 address_value(tag, "block", "state.memory.tags[].block"),
                 text(tag, "tag", "state.memory.tags[].tag"),
                 text(tag, "provenance", "state.memory.tags[].provenance"));
        }
    }
    line(&report, "");
    line(&report, "6. State-only values (not image bytes)");
    line(&report, "--------------------------------------");
    line(&report, "system_constants (fixed-address; measured or masked):");
    {
        Json *constants = array(report.state_pep.json, "system_constants",
                                "state.system_constants");
        Json *sources = array(object(setup, "system_constants",
                                     "setup.system_constants"),
                              "constants",
                              "setup.system_constants.constants");
        for (i = 0; i < json_array_size(constants); i++) {
            Json *constant = json_array_get(constants, i);
            const char *address = address_value(constant, "address",
                                                "state.system_constants[].address");
            const char *source = "";
            size_t j;
            for (j = 0; j < json_array_size(sources); j++) {
                Json *candidate = json_array_get(sources, j);
                if (strcmp(text(candidate, "address",
                                "setup.system_constants.constants[].address"),
                           address) == 0) {
                    source = text(candidate, "source",
                                  "setup.system_constants.constants[].source");
                    break;
                }
            }
            line(&report, "  %s  value %s  unknown_mask %s  %s", address,
                 text(constant, "value", "state.system_constants[].value"),
                 text(constant, "unknown_mask",
                      "state.system_constants[].unknown_mask"),
                 source);
        }
    }
    line(&report, "");
    line(&report, "initial registers (setup.initial_state; emulator policy):");
    {
        Json *registers = array(initial, "gpr", "setup.initial_state.gpr");
        for (i = 0; i < json_array_size(registers); i++) {
            Json *register_value = json_array_get(registers, i);
            line(&report, "  r%lld=%s",
                 (long long)number(register_value, "reg",
                                   "setup.initial_state.gpr[].reg"),
                 text(register_value, "value",
                      "setup.initial_state.gpr[].value"));
        }
    }
    line(&report, "  lr=%s (return sentinel)",
         text(initial, "lr", "setup.initial_state.lr"));
    line(&report, "  ctr=%s", text(initial, "ctr", "setup.initial_state.ctr"));
    line(&report, "  cr: fields 0-7 unknown; xer bits 32,33,36-39,41-43 "
         "unknown, 34/35/40 unmodelled");
    line(&report, "  r1+32 (system stack) holds the TOC base %s",
         text(object(initial, "stack_save", "setup.initial_state.stack_save"),
              "value", "setup.initial_state.stack_save.value"));
    line(&report, "");
    line(&report, "7. Entry-specific bytes");
    line(&report, "-----------------------");
    line(&report, "PEP: r3 = the PEP argument block and the block is unknown "
         "except the count.");
    line(&report, "ADDART: r3 = 0 and no PEP argument block is written; every "
         "other byte above");
    line(&report, "is identical between the two entry images.");
    line(&report, "");

    if (fclose(report.out) != 0) {
        report.out = NULL;
        fail("cannot write output");
    }
    report.out = NULL;
    {
        FILE *out = fopen(out_path, "wb");
        if (out == NULL) {
            fail("cannot write %s", out_path);
        }
        if (report.out_size != 0
                && fwrite(report.out_text, 1, report.out_size, out)
                   != report.out_size) {
            fclose(out);
            fail("cannot write %s", out_path);
        }
        if (fclose(out) != 0) {
            fail("cannot write %s", out_path);
        }
    }
    printf("wrote %s (%zu lines)\n", out_path, report.lines);
    prov_free(&report);
    return 0;
}
