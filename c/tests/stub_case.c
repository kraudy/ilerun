/* Focused differential harness for runtime stubs.
 *
 * Reads a JSON case (frozen by tools/regen_stub_goldens.py from the Python
 * reference recipes), builds the same machine state as the Python reference,
 * installs one stub or a 1.1 plan, executes max_steps steps and prints a
 * canonical state text.  tests/stub_golden.c links the same executor for the
 * frozen suites; the one-case CLI remains for debugging.  This is
 * test/support code, not part of the ppcrun runtime.
 *
 * A case may carry either the legacy single ``stub`` object or a 1.1
 * ``plan``/``recording`` pair.  The latter is parsed here (not in
 * fixture.c) so phase A can exercise recording-call without wiring the
 * fixture reader.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_json.h"
#include "ppc_machine.h"
#include "ppc_trace.h"
#include "stub_case.h"

static void die(const char *message)
{
    fprintf(stderr, "stub_case: %s\n", message);
    exit(2);
}

static uint64_t parse_hex(const Json *value, const char *field)
{
    const char *text = json_string(value);
    char *end;
    unsigned long long result;
    if (text == NULL) {
        die(field);
    }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text += 2;
    }
    if (*text == '\0') {
        die(field);
    }
    result = strtoull(text, &end, 16);
    if (*end != '\0') {
        die(field);
    }
    return (uint64_t)result;
}

static uint64_t object_hex(const Json *object, const char *key,
                           uint64_t fallback)
{
    Json *value = json_object_get(object, key);
    if (value == NULL) {
        return fallback;
    }
    return parse_hex(value, key);
}

static int64_t object_int(const Json *object, const char *key,
                          int64_t fallback)
{
    Json *value = json_object_get(object, key);
    return value == NULL ? fallback : json_number(value);
}

/* A reference address or return sentinel: {"type": ..., "value": "0x.."}. */
static uint64_t parse_address_object(const Json *value, const char *field,
                                     int *sentinel)
{
    const char *type;
    if (sentinel != NULL) {
        *sentinel = 0;
    }
    if (value == NULL || json_type(value) != JSON_OBJECT) {
        die(field);
    }
    type = json_object_string(value, "type", NULL);
    if (type == NULL) {
        die(field);
    }
    if (strcmp(type, "sentinel") == 0) {
        if (sentinel == NULL) {
            die(field);
        }
        *sentinel = 1;
    } else if (strcmp(type, "address") != 0) {
        die(field);
    }
    return parse_hex(json_object_get(value, "value"), field);
}

static uint64_t parse_static_offset(const Json *value, const char *field)
{
    const char *type;
    if (value == NULL) {
        die(field);
    }
    type = json_object_string(value, "type", NULL);
    if (type == NULL) {
        return parse_hex(value, field);
    }
    if (strcmp(type, "static-offset") != 0) {
        die(field);
    }
    return parse_hex(json_object_get(value, "value"), field);
}

static void parse_hex_bytes(const char *hex, uint8_t *out, size_t capacity,
                            size_t *length, const char *field)
{
    size_t i;
    if (hex == NULL || (strlen(hex) & 1) != 0
            || strlen(hex) / 2 > capacity) {
        die(field);
    }
    *length = strlen(hex) / 2;
    for (i = 0; i < *length; i++) {
        unsigned value;
        if (sscanf(hex + 2 * i, "%2x", &value) != 1) {
            die(field);
        }
        out[i] = (uint8_t)value;
    }
}

static void set_unknown_range(PpcMachine *machine, uint64_t start,
                              uint64_t end)
{
    ppc_mem_unknown_add_range(machine, start, (size_t)(end - start));
}

static int compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static void print_hex(FILE *out, const uint8_t *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++) {
        fprintf(out, "%02x", data[i]);
    }
}

static int compare_counter(const void *left, const void *right)
{
    const PpcCounter *a = left;
    const PpcCounter *b = right;
    return strcmp(a->name, b->name);
}

static void trace_begin_cb(void *context)
{
    ppc_trace_step_begin((PpcTrace *)context);
}

static void trace_end_cb(void *context)
{
    ppc_trace_step_end((PpcTrace *)context);
}

static void print_counters(FILE *out, PpcCounter *counters, size_t count)
{
    size_t i;
    if (count > 1) {
        qsort(counters, count, sizeof(*counters), compare_counter);
    }
    for (i = 0; i < count; i++) {
        fprintf(out, "counter %s %llu\n", counters[i].name,
                (unsigned long long)counters[i].count);
    }
}

static void write_state(FILE *out, PpcMachine *machine, const char *name,
                        int stop)
{
    size_t i;
    int reg;
    int field;
    size_t start;
    uint64_t *addresses;
    size_t count;

    fprintf(out, "name %s\n", name);
    fprintf(out, "stop %d\n", stop);
    fprintf(out, "error %s\n", stop == 0 ? "-" : machine->stop_msg);
    fprintf(out, "steps %llu\n", (unsigned long long)machine->steps);
    fprintf(out, "halted %d\n", machine->halted ? 1 : 0);
    fprintf(out, "pc 0x%016llx\n", (unsigned long long)machine->pc);
    for (reg = 0; reg < 32; reg++) {
        fprintf(out, "gpr %d 0x%016llx 0x%016llx\n", reg,
               (unsigned long long)machine->gpr[reg],
               (unsigned long long)machine->partial[reg]);
    }
    fprintf(out, "lr 0x%016llx\n", (unsigned long long)machine->lr);
    fprintf(out, "ctr 0x%016llx\n", (unsigned long long)machine->ctr);
    for (field = 0; field < 8; field++) {
        fprintf(out, "cr %d %d %d %d\n", field, machine->cr[field],
               (machine->cr_unknown >> field) & 1,
               (machine->cr_so_unknown >> field) & 1);
    }
    fprintf(out, "xer %d %d %d %d %d %d %d %d %d 0x%04x\n",
           machine->xer_so, machine->xer_ov, machine->ca, machine->oc,
           machine->ds, machine->fxcc, machine->xer_41,
           machine->xer_type, machine->xer_tag, machine->xer_unknown);

    fprintf(out, "mem ");
    print_hex(out, machine->mem, machine->mem_size);
    fprintf(out, "\n");

    start = 0;
    while (start < machine->mem_size) {
        if (!ppc_bitset_test(&machine->unknown_mem, start)) {
            start++;
            continue;
        }
        i = start;
        while (i < machine->mem_size
                && ppc_bitset_test(&machine->unknown_mem, i)) {
            i++;
        }
        fprintf(out, "unknown %llu %llu\n", (unsigned long long)start,
               (unsigned long long)i);
        start = i;
    }
    for (i = 0; i < machine->n_blocks; i++) {
        if (machine->tag_known[i]) {
            fprintf(out, "tag %llu 0x%016llx\n", (unsigned long long)i * 16,
                   (unsigned long long)machine->mem_tags[i]);
        }
    }
    for (i = 0; i < machine->n_blocks; i++) {
        if (machine->unknown_tags[i]) {
            fprintf(out, "unknown_tag %llu\n", (unsigned long long)i * 16);
        }
    }
    start = 0;
    while (start < machine->mem_size) {
        if (!ppc_bitset_test(&machine->prot, start)) {
            start++;
            continue;
        }
        i = start;
        while (i < machine->mem_size
                && ppc_bitset_test(&machine->prot, i)) {
            i++;
        }
        fprintf(out, "prot %llu %llu\n", (unsigned long long)start,
               (unsigned long long)i);
        start = i;
    }
    for (i = 0; i < machine->n_blocks; i++) {
        if (machine->opaque[i]) {
            fprintf(out, "opaque %llu\n", (unsigned long long)i * 16);
        }
    }
    count = machine->n_sysconst;
    addresses = calloc(count ? count : 1, sizeof(uint64_t));
    if (addresses == NULL) {
        die("out of memory");
    }
    for (i = 0; i < count; i++) {
        addresses[i] = machine->sysconst[i].address;
    }
    qsort(addresses, count, sizeof(uint64_t), compare_u64);
    for (i = 0; i < count; i++) {
        size_t j;
        for (j = 0; j < machine->n_sysconst; j++) {
            if (machine->sysconst[j].address == addresses[i]) {
                fprintf(out, "sysconst %llu 0x%016llx 0x%016llx\n",
                       (unsigned long long)addresses[i],
                       (unsigned long long)machine->sysconst[j].value,
                       (unsigned long long)machine->sysconst[j].mask);
                break;
            }
        }
    }
    free(addresses);
    print_counters(out, machine->stub_counts, machine->n_stub_counts);
    print_counters(out, machine->opcode_counts, machine->n_opcode_counts);
    for (i = 0; i < machine->n_rule_counts; i++) {
        fprintf(out, "rulecount %s %s %llu\n", machine->rules[i].id,
               machine->config,
               (unsigned long long)machine->rule_counts[i]);
    }
    fprintf(out, "calls %zu\n", machine->n_calls);
    for (i = 0; i < machine->n_calls; i++) {
        PpcCall *call = &machine->calls[i];
        int k;
        fprintf(out, "call %zu %s 0x%016llx %d", i, call->name,
               (unsigned long long)call->site, call->n_args);
        for (k = 0; k < call->n_args; k++) {
            if (call->args[k].kind == PPC_ARG_TEXT) {
                fprintf(out, " text ");
                print_hex(out, (const uint8_t *)call->args[k].value.text.data,
                          call->args[k].value.text.length);
            } else if (call->args[k].kind == PPC_ARG_NULL) {
                printf(" null");
            } else {
                fprintf(out, " num 0x%016llx",
                       (unsigned long long)call->args[k].value.number);
            }
        }
        fprintf(out, "\n");
    }
}

static int stub_kind(const char *name)
{
    const PpcStubKindDesc *desc = ppc_stub_kind_by_name(name);
    if (desc == NULL) {
        die("unknown stub kind");
    }
    return (int)desc->kind;
}

/* ------------------------------------------------------------------ */
/* 1.1 plan/recording subset used by the phase-A differential cases.  */
/* ------------------------------------------------------------------ */

static void parse_inputs(const Json *item, PpcInputs *out)
{
    Json *registers;
    Json *windows;
    size_t i;

    memset(out, 0, sizeof(*out));
    out->site = parse_address_object(json_object_get(item, "site"),
                                     "input site", NULL);
    out->lr = parse_address_object(json_object_get(item, "lr"),
                                   "input lr", &out->lr_sentinel);
    registers = json_object_get(item, "registers");
    if (json_array_size(registers) > 4) {
        die("too many input registers");
    }
    out->n_regs = json_array_size(registers);
    for (i = 0; i < out->n_regs; i++) {
        Json *reg = json_array_get(registers, i);
        Json *value = json_object_get(reg, "value");
        PpcInputReg *entry = &out->regs[i];
        entry->reg = (int)object_int(reg, "reg", -1);
        if (entry->reg < 0 || entry->reg > 31) {
            die("bad input register");
        }
        entry->value.value = parse_hex(json_object_get(value, "value"),
                                       "register value");
        entry->value.mask = parse_hex(
            json_object_get(value, "unknown_mask"), "register mask");
    }
    windows = json_object_get(item, "windows");
    if (json_array_size(windows) > 3) {
        die("too many input windows");
    }
    out->n_windows = json_array_size(windows);
    for (i = 0; i < out->n_windows; i++) {
        Json *window = json_array_get(windows, i);
        PpcInputWindow *entry = &out->windows[i];
        Json *offsets;
        size_t length;
        size_t j;
        int64_t size = object_int(window, "size", -1);
        entry->reg = (int)object_int(window, "register", -1);
        if (entry->reg < 0 || entry->reg > 31 || size < 0 || size > 32) {
            die("bad input window");
        }
        entry->base = parse_address_object(json_object_get(window, "base"),
                                           "window base", NULL);
        entry->size = (uint32_t)size;
        parse_hex_bytes(json_object_string(window, "bytes", NULL),
                        entry->bytes, sizeof(entry->bytes), &length,
                        "window bytes");
        if (length != entry->size) {
            die("window byte length");
        }
        offsets = json_object_get(window, "unknown_offsets");
        if (json_array_size(offsets) > 32) {
            die("too many window unknown offsets");
        }
        entry->n_unknown = json_array_size(offsets);
        for (j = 0; j < entry->n_unknown; j++) {
            int64_t offset = json_number(json_array_get(offsets, j));
            if (offset < 0 || offset >= size) {
                die("bad window unknown offset");
            }
            entry->unknown_offsets[j] = (uint8_t)offset;
        }
    }
}

static void parse_offset_list(const Json *list, PpcOffsetList *out,
                              const char *config, uint64_t static_base)
{
    size_t i;
    snprintf(out->config, sizeof(out->config), "%s", config);
    out->count = json_array_size(list);
    out->items = calloc(out->count ? out->count : 1, sizeof(uint64_t));
    if (out->items == NULL) {
        die("out of memory");
    }
    for (i = 0; i < out->count; i++) {
        uint64_t offset = parse_static_offset(json_array_get(list, i),
                                              "static offset");
        if (offset > PPC_MASK64 - static_base) {
            die("static offset overflow");
        }
        out->items[i] = static_base + offset;
    }
}

static int parse_rule(const Json *item, PpcRule *rule, uint64_t static_base,
                      char *error, size_t error_size)
{
    const char *id = json_object_string(item, "id", NULL);
    const char *kind = json_object_string(item, "kind", "");
    Json *response;
    Json *skip;
    Json *unknown;
    Json *occurrences;
    Json *site;
    size_t i;

    if (id == NULL) {
        die("rule without id");
    }
    snprintf(rule->id, sizeof(rule->id), "%s", id);
    snprintf(rule->mode, sizeof(rule->mode), "%s", kind);
    site = json_object_get(item, "site");
    if (site != NULL && !json_is_null(site)) {
        rule->site = parse_address_object(site, "rule site", NULL);
        rule->has_site = 1;
    }
    response = json_object_get(item, "response");
    rule->n_response = json_array_size(response);
    rule->response = calloc(rule->n_response ? rule->n_response : 1,
                            sizeof(PpcRuleResponse));
    if (rule->response == NULL) {
        die("out of memory");
    }
    for (i = 0; i < rule->n_response; i++) {
        Json *entry = json_array_get(response, i);
        Json *value = json_object_get(entry, "value");
        uint64_t offset = parse_static_offset(
            json_object_get(entry, "static_offset"), "response offset");
        uint64_t byte = parse_hex(json_object_get(value, "value"),
                                  "response byte");
        if (byte > 0xFF || offset > PPC_MASK64 - static_base) {
            die("bad response byte");
        }
        rule->response[i].addr = static_base + offset;
        rule->response[i].value = (uint8_t)byte;
    }
    skip = json_object_get(item, "skip_by_configuration");
    rule->n_skip_by_config = json_object_size(skip);
    rule->skip_by_config = calloc(rule->n_skip_by_config
                                  ? rule->n_skip_by_config : 1,
                                  sizeof(PpcOffsetList));
    if (rule->skip_by_config == NULL) {
        die("out of memory");
    }
    for (i = 0; i < rule->n_skip_by_config; i++) {
        parse_offset_list(json_object_value(skip, i),
                          &rule->skip_by_config[i],
                          json_object_key(skip, i), static_base);
    }
    parse_offset_list(json_object_get(item, "payload_skip"),
                      &rule->payload_skip, "", static_base);
    unknown = json_object_get(item, "unknown_by_configuration");
    rule->n_unknown_by_config = json_object_size(unknown);
    rule->unknown_by_config = calloc(rule->n_unknown_by_config
                                     ? rule->n_unknown_by_config : 1,
                                     sizeof(PpcOffsetList));
    if (rule->unknown_by_config == NULL) {
        die("out of memory");
    }
    for (i = 0; i < rule->n_unknown_by_config; i++) {
        parse_offset_list(json_object_value(unknown, i),
                          &rule->unknown_by_config[i],
                          json_object_key(unknown, i), static_base);
    }
    occurrences = json_object_get(item, "occurrences");
    rule->n_occurrences = json_object_size(occurrences);
    rule->occurrences = calloc(rule->n_occurrences
                               ? rule->n_occurrences : 1,
                               sizeof(PpcOccurrenceList));
    if (rule->occurrences == NULL) {
        die("out of memory");
    }
    for (i = 0; i < rule->n_occurrences; i++) {
        PpcOccurrenceList *list = &rule->occurrences[i];
        const Json *items = json_object_value(occurrences, i);
        size_t j;
        snprintf(list->config, sizeof(list->config), "%s",
                 json_object_key(occurrences, i));
        list->count = json_array_size(items);
        list->items = calloc(list->count ? list->count : 1,
                             sizeof(PpcInputs));
        if (list->items == NULL) {
            die("out of memory");
        }
        for (j = 0; j < list->count; j++) {
            parse_inputs(json_array_get(items, j), &list->items[j]);
        }
    }
    {
        char returns_error[256];
        if (ppc_rule_returns_parse(rule, item, returns_error,
                                   sizeof(returns_error)) != 0) {
            snprintf(error, error_size, "%s", returns_error);
            return -1;
        }
    }
    {
        char buffers_error[256];
        if (ppc_rule_record_buffers_parse(rule, item, buffers_error,
                                          sizeof(buffers_error)) != 0) {
            snprintf(error, error_size, "%s", buffers_error);
            return -1;
        }
    }
    return 0;
}

static int find_rule(const PpcMachine *machine, const char *id)
{
    size_t i;
    for (i = 0; i < machine->n_rules; i++) {
        if (strcmp(machine->rules[i].id, id) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int parse_recording(PpcMachine *machine, const Json *recording,
                           char *error, size_t error_size)
{
    const Json *rules = json_object_get(recording, "rules");
    size_t i;
    machine->n_rules = json_array_size(rules);
    machine->rules = calloc(machine->n_rules ? machine->n_rules : 1,
                            sizeof(PpcRule));
    if (machine->rules == NULL) {
        die("out of memory");
    }
    for (i = 0; i < machine->n_rules; i++) {
        if (parse_rule(json_array_get(rules, i), &machine->rules[i],
                       machine->static_base, error, error_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static void parse_plan(PpcMachine *machine, const Json *plan)
{
    const Json *stubs = json_object_get(plan, "stubs");
    size_t i;
    machine->n_stubs = json_array_size(stubs);
    machine->stubs = calloc(machine->n_stubs ? machine->n_stubs : 1,
                            sizeof(PpcStub));
    if (machine->stubs == NULL) {
        die("out of memory");
    }
    for (i = 0; i < machine->n_stubs; i++) {
        const Json *item = json_array_get(stubs, i);
        PpcStub *stub = &machine->stubs[i];
        const char *kind = json_object_string(item, "kind", NULL);
        const char *name = json_object_string(item, "name", NULL);
        const char *rule = json_object_string(item, "rule", NULL);
        const PpcStubKindDesc *desc;
        if (kind == NULL || name == NULL) {
            die("stub without kind/name");
        }
        desc = ppc_stub_kind_by_name(kind);
        if (desc == NULL) {
            die("unknown stub kind");
        }
        stub->kind = (int)desc->kind;
        snprintf(stub->name, sizeof(stub->name), "%s", name);
        stub->rule = -1;
        stub->site = parse_address_object(json_object_get(item, "site"),
                                          "stub site", NULL);
        if (desc->kind == PPC_STUB_RECORDING_CALL) {
            const char *mode = json_object_string(item, "mode", NULL);
            stub->mode = mode != NULL ? ppc_stub_mode_by_name(mode) : NULL;
            if (stub->mode == NULL) {
                die("unknown stub mode");
            }
        } else if (desc->kind == PPC_STUB_RECORDING_SCV) {
            stub->mode = ppc_stub_mode_by_name("scv-site");
            if (stub->mode == NULL) {
                die("missing scv-site mode");
            }
        }
        if (desc->needs_rule) {
            stub->rule = rule == NULL ? -1 : find_rule(machine, rule);
            if (stub->rule < 0) {
                die("stub rule not found");
            }
        }
    }
}

int stub_case_execute(const Json *doc, const char *trace_override, FILE *out,
                      char *error, size_t error_size)
{
    PpcMachine machine;
    PpcTrace trace;
    const Json *stub;
    const char *trace_out;
    int have_trace = 0;
    const char *name;
    uint64_t mem_size;
    uint64_t site;
    uint64_t max_steps;
    const Json *items;
    size_t i;
    int stop;

    if (error_size != 0) {
        error[0] = '\0';
    }
    memset(&machine, 0, sizeof(machine));
    memset(&trace, 0, sizeof(trace));
    name = json_object_string(doc, "name", "case");
    mem_size = (uint64_t)object_int(doc, "mem_size", 4096);
    if (mem_size == 0 || mem_size > (16u << 20)) {
        die("bad mem_size");
    }
    ppc_machine_init(&machine, (size_t)mem_size);
    snprintf(machine.config, sizeof(machine.config), "%s",
             json_object_string(doc, "config", "stub-case"));
    snprintf(machine.entry, sizeof(machine.entry), "%s",
             json_object_string(doc, "entry", "case"));
    snprintf(machine.program_name, sizeof(machine.program_name), "%s",
             json_object_string(doc, "program", "ADDNUM"));
    snprintf(machine.program_kind, sizeof(machine.program_kind), "%s",
             json_object_string(doc, "program_kind", "program"));
    machine.static_base = object_hex(doc, "static_base", 0);
    site = object_hex(doc, "site", 0x40);
    max_steps = (uint64_t)object_int(doc, "max_steps", 1);
    machine.pc = object_hex(doc, "pc", site);
    machine.lr = object_hex(doc, "lr", PPC_SENTINEL);
    machine.ctr = object_hex(doc, "ctr", 0);

    items = json_object_get(doc, "gpr");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        int reg = (int)object_int(item, "reg", -1);
        if (reg < 0 || reg > 31) {
            die("bad gpr index");
        }
        machine.gpr[reg] = object_hex(item, "value", 0);
        machine.partial[reg] = object_hex(item, "mask", 0);
    }
    items = json_object_get(doc, "cr");
    for (i = 0; i < json_array_size(items) && i < 8; i++) {
        machine.cr[i] = (uint8_t)json_number(json_array_get(items, i));
    }
    items = json_object_get(doc, "cr_unknown");
    for (i = 0; i < json_array_size(items); i++) {
        int field = (int)json_number(json_array_get(items, i));
        machine.cr_unknown |= (uint16_t)(1u << field);
    }
    items = json_object_get(doc, "cr_so_unknown");
    for (i = 0; i < json_array_size(items); i++) {
        int field = (int)json_number(json_array_get(items, i));
        machine.cr_so_unknown |= (uint16_t)(1u << field);
    }
    {
        Json *xer = json_object_get(doc, "xer");
        if (xer != NULL) {
            machine.xer_so = (uint8_t)object_int(xer, "so", 0);
            machine.xer_ov = (uint8_t)object_int(xer, "ov", 0);
            machine.ca = (int8_t)object_int(xer, "ca", 0);
            machine.oc = (int8_t)object_int(xer, "oc", 0);
            machine.ds = (int8_t)object_int(xer, "ds", 0);
            machine.fxcc = (uint8_t)object_int(xer, "fxcc", 0);
            machine.xer_41 = (uint8_t)object_int(xer, "b41", 0);
            machine.xer_type = (uint8_t)object_int(xer, "b42", 0);
            machine.xer_tag = (uint8_t)object_int(xer, "b43", 0);
            items = json_object_get(xer, "unknown");
            for (i = 0; i < json_array_size(items); i++) {
                int bit = (int)json_number(json_array_get(items, i));
                machine.xer_unknown |= (uint16_t)(1u << (bit - 32));
            }
        }
    }
    items = json_object_get(doc, "memory");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t addr = object_hex(item, "addr", 0);
        const char *hex = json_object_string(item, "hex", "");
        size_t count = strlen(hex) / 2;
        size_t k;
        if ((strlen(hex) & 1) != 0 || addr > mem_size
                || count > mem_size - addr) {
            die("bad memory block");
        }
        for (k = 0; k < count; k++) {
            unsigned value;
            if (sscanf(hex + 2 * k, "%2x", &value) != 1) {
                die("bad memory hex");
            }
            machine.mem[addr + k] = (uint8_t)value;
        }
    }
    items = json_object_get(doc, "unknown");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t start = object_hex(item, "start", 0);
        uint64_t end = object_hex(item, "end", 0);
        if (start >= end || end > mem_size) {
            die("bad unknown range");
        }
        set_unknown_range(&machine, start, end);
    }
    items = json_object_get(doc, "unknown_tags");
    for (i = 0; i < json_array_size(items); i++) {
        uint64_t block = parse_hex(json_array_get(items, i), "unknown_tag");
        size_t index = (size_t)(block >> 4);
        if (index >= machine.n_blocks) {
            die("bad unknown tag");
        }
        if (!machine.unknown_tags[index]) {
            machine.unknown_tags[index] = 1;
            machine.unknown_tags_count++;
        }
    }
    items = json_object_get(doc, "tags");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t block = object_hex(item, "block", 0);
        uint64_t tag = object_hex(item, "tag", 0);
        size_t index = (size_t)(block >> 4);
        if (index >= machine.n_blocks) {
            die("bad tag");
        }
        machine.tag_known[index] = 1;
        machine.mem_tags[index] = tag;
    }
    items = json_object_get(doc, "prot");
    for (i = 0; i < json_array_size(items); i++) {
        Json *item = json_array_get(items, i);
        uint64_t start = object_hex(item, "start", 0);
        uint64_t end = object_hex(item, "end", 0);
        if (start >= end || end > mem_size) {
            die("bad prot range");
        }
        ppc_mem_protect_add_range(&machine, start,
                                  (size_t)(end - start));
    }
    items = json_object_get(doc, "opaque");
    for (i = 0; i < json_array_size(items); i++) {
        uint64_t block = parse_hex(json_array_get(items, i), "opaque");
        size_t index = (size_t)(block >> 4);
        if (index >= machine.n_blocks) {
            die("bad opaque block");
        }
        if (!machine.opaque[index]) {
            machine.opaque[index] = 1;
            machine.opaque_count++;
        }
    }
    items = json_object_get(doc, "sysconst");
    machine.n_sysconst = json_array_size(items);
    if (machine.n_sysconst != 0) {
        machine.sysconst = calloc(machine.n_sysconst,
                                  sizeof(PpcSystemConstant));
        if (machine.sysconst == NULL) {
            die("out of memory");
        }
        for (i = 0; i < machine.n_sysconst; i++) {
            Json *item = json_array_get(items, i);
            machine.sysconst[i].address = object_hex(item, "address", 0);
            machine.sysconst[i].value = object_hex(item, "value", 0);
            machine.sysconst[i].mask = object_hex(item, "mask", 0);
        }
        ppc_sysconst_apply_bounds_all(machine.sysconst, machine.n_sysconst);
    }

    {
        const Json *recording = json_object_get(doc, "recording");
        const Json *plan = json_object_get(doc, "plan");
        if (recording != NULL) {
            if (parse_recording(&machine, recording, error,
                                error_size) != 0) {
                ppc_machine_free(&machine);
                return 2;
            }
        }
        if (plan != NULL) {
            parse_plan(&machine, plan);
        } else {
            stub = json_object_get(doc, "stub");
            if (stub == NULL) {
                die("missing stub");
            }
            machine.n_stubs = 1;
            machine.stubs = calloc(1, sizeof(PpcStub));
            if (machine.stubs == NULL) {
                die("out of memory");
            }
            machine.stubs[0].site = site;
            snprintf(machine.stubs[0].name,
                     sizeof(machine.stubs[0].name), "%s",
                     json_object_string(stub, "name", "stub"));
            machine.stubs[0].kind = stub_kind(
                json_object_string(stub, "kind", "transparent"));
            machine.stubs[0].word = (uint32_t)object_hex(stub, "word", 0);
            machine.stubs[0].rule = -1;
        }
    }
    if (machine.n_rules != 0) {
        char prepare_error[256];
        if (ppc_rules_prepare(&machine, prepare_error,
                              sizeof(prepare_error)) != 0) {
            snprintf(error, error_size, "%s", prepare_error);
            ppc_machine_free(&machine);
            return 2;
        }
    }

    trace_out = trace_override != NULL
                    ? trace_override
                    : json_object_string(doc, "trace_out", NULL);
    if (trace_out != NULL) {
        int minor = (int)object_int(doc, "trace_schema", 0);
        ppc_trace_init(&trace, &machine);
        if (ppc_trace_set_schema(&trace, minor) != 0) {
            die("bad trace_schema");
        }
        machine.trace_begin = trace_begin_cb;
        machine.trace_end = trace_end_cb;
        machine.trace_context = &trace;
        have_trace = 1;
    }

    stop = ppc_run(&machine, max_steps);
    write_state(out, &machine, name, stop);
    if (have_trace) {
        char trace_error[256];
        if (ppc_trace_write(&trace, trace_out, "state-case.json",
                            trace_error, sizeof(trace_error)) != 0) {
            snprintf(error, error_size, "%s", trace_error);
            ppc_trace_free(&trace);
            ppc_machine_free(&machine);
            return 2;
        }
        ppc_trace_free(&trace);
    }
    ppc_machine_free(&machine);
    return 0;
}

#ifndef STUB_CASE_NO_MAIN
int main(int argc, char **argv)
{
    FILE *file;
    long length;
    char *text;
    char error[256];
    Json *doc;
    int64_t repeats;
    int64_t repeat;
    int result = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: %s CASE.json\n", argv[0]);
        return 2;
    }
    file = fopen(argv[1], "rb");
    if (file == NULL) {
        fprintf(stderr, "stub_case: cannot open %s\n", argv[1]);
        return 2;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "stub_case: cannot size %s\n", argv[1]);
        fclose(file);
        return 2;
    }
    text = calloc((size_t)length + 1, 1);
    if (text == NULL
            || ((size_t)length != 0
                && fread(text, 1, (size_t)length, file) != (size_t)length)) {
        fprintf(stderr, "stub_case: cannot read %s\n", argv[1]);
        free(text);
        fclose(file);
        return 2;
    }
    fclose(file);
    doc = json_parse(text, (size_t)length, error, sizeof(error));
    free(text);
    if (doc == NULL) {
        fprintf(stderr, "stub_case: JSON error: %s\n", error);
        return 2;
    }
    repeats = object_int(doc, "repeats", 1);
    if (repeats < 1 || repeats > 100) {
        die("bad repeats");
    }
    for (repeat = 0; repeat < repeats; repeat++) {
        result = stub_case_execute(doc, NULL, stdout, error, sizeof(error));
        if (result != 0) {
            if (error[0] != '\0') {
                fprintf(stderr, "stub_case: %s\n", error);
            }
            break;
        }
    }
    json_free(doc);
    return result;
}
#endif /* STUB_CASE_NO_MAIN */
