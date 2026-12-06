#include "ppc_machine.h"
#include "ppc_stubs_internal.h"
#include "ebcdic_tables.h"
#include "ibmi_cl.h"
#include "ibmi_dec.h"
#include "ibmi_dt.h"
#include "ibmi_msgq.h"
#include "ibmi_name.h"
#include "ppc_json.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void *xmalloc(size_t size)
{
    void *ptr = malloc(size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    return ptr;
}

static void *xcalloc(size_t count, size_t size)
{
    void *ptr = calloc(count == 0 ? 1 : count, size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    return ptr;
}

PpcJobFile *ppc_job_file(PpcMachine *machine, const char *name)
{
    size_t i;
    for (i = 0; i < machine->n_job_files; i++) {
        if (strcmp(machine->job_files[i].name, name) == 0) {
            return &machine->job_files[i];
        }
    }
    return NULL;
}

PpcJobFile *ppc_job_file_resolve(PpcMachine *machine, const char *name,
                                 const char *library, int kind_hint,
                                 int writable, char *err_out,
                                 size_t err_size)
{
    PpcJobFile *file;
    int rc;
    if (err_out != NULL && err_size > 0) {
        err_out[0] = '\0';
    }
    if (machine == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    file = ppc_job_file(machine, name);
    if (file != NULL) {
        if (writable && file->kind == PPC_FILE_DISK
                && file->write_record == NULL
                && (!file->open || file->is_store_handle)
                && machine->file_resolver != NULL) {
            PpcJobFile *orig_slot = file;
            int was_last = (orig_slot
                            == &machine->job_files[machine->n_job_files - 1u]);
            int saved_open = orig_slot->open;
            uint64_t saved_in_ptr = orig_slot->guest_in_ptr_slot;
            uint64_t saved_out_ptr = orig_slot->guest_out_ptr_slot;
            uint64_t saved_in_buf = orig_slot->guest_in_buf;
            uint64_t saved_out_buf = orig_slot->guest_out_buf;
            uint32_t saved_in_cap = orig_slot->guest_in_cap;
            uint32_t saved_out_cap = orig_slot->guest_out_cap;
            if (orig_slot->store != NULL && orig_slot->close != NULL) {
                orig_slot->close(orig_slot->store);
            }
            free(orig_slot->default_record);
            memset(orig_slot, 0, sizeof(*orig_slot));
            if (was_last) {
                machine->n_job_files--;
            }
            rc = machine->file_resolver(machine->file_resolver_context, machine,
                                        name, library, kind_hint, writable,
                                        err_out, err_size);
            if (rc == 0) {
                PpcJobFile *resolved = ppc_job_file(machine, name);
                if (resolved != NULL) {
                    if (!was_last && resolved != orig_slot
                            && resolved == &machine->job_files[machine->n_job_files - 1u]) {
                        *orig_slot = *resolved;
                        memset(resolved, 0, sizeof(*resolved));
                        machine->n_job_files--;
                        resolved = orig_slot;
                    }
                    resolved->open = saved_open;
                    resolved->guest_in_ptr_slot = saved_in_ptr;
                    resolved->guest_out_ptr_slot = saved_out_ptr;
                    resolved->guest_in_buf = saved_in_buf;
                    resolved->guest_out_buf = saved_out_buf;
                    resolved->guest_in_cap = saved_in_cap;
                    resolved->guest_out_cap = saved_out_cap;
                }
                return resolved;
            }
            if (rc > 0 && err_out != NULL && err_size > 0) {
                err_out[0] = '\0';
            }
            return NULL;
        }
        return file;
    }
    if (machine->file_resolver == NULL) {
        return NULL;
    }
    rc = machine->file_resolver(machine->file_resolver_context, machine,
                                name, library, kind_hint, writable,
                                err_out, err_size);
    if (rc == 0) {
        return ppc_job_file(machine, name);
    }
    if (rc > 0 && err_out != NULL && err_size > 0) {
        err_out[0] = '\0';
    }
    return NULL;
}

PpcJobDataArea *ppc_job_data_area(PpcMachine *machine, const char *name)
{
    size_t i;
    for (i = 0; i < machine->n_job_data_areas; i++) {
        if (strcmp(machine->job_data_areas[i].name, name) == 0) {
            return &machine->job_data_areas[i];
        }
    }
    return NULL;
}

PpcJobDataArea *ppc_job_data_area_resolve(PpcMachine *machine,
                                          const char *name,
                                          const char *library,
                                          char *err_out, size_t err_size)
{
    PpcJobDataArea *area;
    int rc;
    if (err_out != NULL && err_size > 0) {
        err_out[0] = '\0';
    }
    if (machine == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    area = ppc_job_data_area(machine, name);
    if (area != NULL) {
        return area;
    }
    if (machine->data_area_resolver == NULL) {
        return NULL;
    }
    rc = machine->data_area_resolver(machine->data_area_resolver_context,
                                     machine, name, library,
                                     err_out, err_size);
    if (rc == 0) {
        return ppc_job_data_area(machine, name);
    }
    if (rc > 0 && err_out != NULL && err_size > 0) {
        err_out[0] = '\0';
    }
    return NULL;
}

void ppc_job_state_free(PpcMachine *machine)
{
    size_t i;
    for (i = 0; i < machine->n_job_files; i++) {
        PpcJobFile *file = &machine->job_files[i];
        if (file->store != NULL && file->close != NULL) {
            file->close(file->store);
        }
        free(file->default_record);
        if (file->dsp_session != NULL && file->dsp_session_close != NULL) {
            file->dsp_session_close(file->dsp_session);
        }
        if (file->dsp_script != NULL && file->dsp_script_close != NULL) {
            file->dsp_script_close(file->dsp_script);
        }
        memset(file, 0, sizeof(*file));
    }
    machine->n_job_files = 0;
    for (i = 0; i < machine->n_job_data_areas; i++) {
        free(machine->job_data_areas[i].ext_value);
        machine->job_data_areas[i].ext_value = NULL;
    }
    memset(machine->job_data_areas, 0, sizeof(machine->job_data_areas));
    machine->n_job_data_areas = 0;
    if (!machine->job_msgs_shared) {
        free(machine->job_msgs);
    }
    machine->job_msgs = NULL;
    machine->job_msgs_shared = 0;
    /* Borrowed PG client is owned/disconnected by the run driver after
     * ppc_machine_free(); clear the borrowed pointer after closing handles. */
    machine->pg_client = NULL;
    machine->pg_schema[0] = '\0';
}

int ppc_job_packed_length(unsigned digits)
{
    return (digits == 0u || digits > 15u) ? -1 : ibmi_dec_packed_length(digits);
}

int ppc_job_packed_encode(int64_t value, unsigned digits, uint8_t *out,
                          size_t out_size)
{
    return ibmi_dec_packed_encode_i64(value, digits, out, out_size);
}

int ppc_job_packed_decode(const uint8_t *in, size_t in_size, unsigned digits,
                          int64_t *value)
{
    return ibmi_dec_packed_decode_i64(in, in_size, digits, value);
}

static int compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static int u64_contains(const uint64_t *values, size_t count, uint64_t value)
{
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (values[mid] < value) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < count && values[lo] == value;
}

static PpcCall *next_call(PpcMachine *machine, const char *name,
                          uint64_t site)
{
    PpcCall *call;
    if (machine->n_calls == 0) {
        /* ppc_step resets n_calls at the start of each step; the previous
         * step's text arguments are released here and by machine
         * destruction, so an untraced run ends without owned text. */
        ppc_calls_release(machine);
    }
    if (machine->n_calls
            >= sizeof(machine->calls) / sizeof(machine->calls[0])) {
        ppc_check_failure(machine, "too many calls in one step");
    }
    call = &machine->calls[machine->n_calls++];
    memset(call, 0, sizeof(*call));
    snprintf(call->name, sizeof(call->name), "%s", name);
    call->site = site;
    return call;
}

static void capture_call(PpcMachine *machine, const char *name,
                         const uint64_t *args, int n_args, uint64_t site)
{
    PpcCall *call = next_call(machine, name, site);
    int i;
    call->n_args = n_args;
    for (i = 0; i < n_args; i++) {
        call->args[i].kind = PPC_ARG_NUMBER;
        call->args[i].value.number = args[i];
    }
}

/* Reserve the single text argument for a call and return its buffer; the
 * handler encodes directly into it (no temporary, no second copy). */
static PpcCallArg *capture_text_slot(PpcMachine *machine, const char *name,
                                     size_t capacity, uint64_t site)
{
    PpcCall *call = next_call(machine, name, site);
    PpcCallArg *arg;
    if (capacity > UINT32_MAX) {
        ppc_check_failure(machine, "call text is too long");
    }
    arg = &call->args[0];
    call->n_args = 1;
    arg->kind = PPC_ARG_TEXT;
    arg->value.text.capacity = (uint32_t)capacity;
    arg->value.text.length = 0;
    arg->value.text.data = xmalloc(capacity);
    return arg;
}

void ppc_capture_inputs(const PpcMachine *machine, uint64_t site,
                        PpcInputs *out)
{
    static const int regs[4] = {3, 4, 5, 10};
    int i;
    memset(out, 0, sizeof(*out));
    out->site = site;
    if (machine->lr == PPC_SENTINEL) {
        out->lr_sentinel = 1;
        out->lr = machine->lr;
    } else {
        out->lr = machine->lr;
    }
    out->n_regs = 4;
    for (i = 0; i < 4; i++) {
        int reg = regs[i];
        out->regs[i].reg = reg;
        out->regs[i].value.value = machine->gpr[reg];
        out->regs[i].value.mask = machine->partial[reg];
    }
    out->n_windows = 0;
    for (i = 0; i < 3; i++) {
        int reg = 3 + i;
        uint64_t base = machine->gpr[reg];
        PpcInputWindow *window;
        size_t off;
        if (!(base <= machine->mem_size
              && 32 <= machine->mem_size - (size_t)base)) {
            continue;
        }
        window = &out->windows[out->n_windows++];
        window->reg = reg;
        window->base = base;
        window->size = 32;
        memcpy(window->bytes, machine->mem + base, 32);
        window->n_unknown = 0;
        for (off = 0; off < 32; off++) {
            if (ppc_mem_unknown(machine, base + off)) {
                window->unknown_offsets[window->n_unknown++] =
                    (uint8_t)off;
            }
        }
    }
}

/* The Python reference prints its input schema objects with dict reprs.
 * Expected objects come from a JSON file written with sort_keys=True, while
 * captured objects are built by reference_common.address()/bits(); the two
 * key orders differ and both appear verbatim in Python's mismatch text. */
static void format_actual_address(char *buffer, size_t size, uint64_t value)
{
    snprintf(buffer, size,
             "{'type': 'address', 'space': 'emulator', 'value': '0x%016llx'}",
             (unsigned long long)value);
}

static void format_expected_address(char *buffer, size_t size,
                                    uint64_t value)
{
    snprintf(buffer, size,
             "{'space': 'emulator', 'type': 'address', 'value': '0x%016llx'}",
             (unsigned long long)value);
}

static void format_actual_lr(char *buffer, size_t size, int sentinel,
                             uint64_t value)
{
    if (sentinel) {
        snprintf(buffer, size,
                 "{'type': 'sentinel', 'name': 'return', "
                 "'value': '0x%016llx'}",
                 (unsigned long long)value);
    } else {
        format_actual_address(buffer, size, value);
    }
}

static void format_expected_lr(char *buffer, size_t size, int sentinel,
                               uint64_t value)
{
    if (sentinel) {
        snprintf(buffer, size,
                 "{'name': 'return', 'type': 'sentinel', "
                 "'value': '0x%016llx'}",
                 (unsigned long long)value);
    } else {
        format_expected_address(buffer, size, value);
    }
}

static void format_actual_bits(char *buffer, size_t size, PpcBits bits)
{
    snprintf(buffer, size,
             "{'type': 'bits', 'width': 64, 'value': '0x%016llx', "
             "'unknown_mask': '0x%016llx'}",
             (unsigned long long)bits.value,
             (unsigned long long)bits.mask);
}

static void format_expected_bits(char *buffer, size_t size, PpcBits bits)
{
    snprintf(buffer, size,
             "{'type': 'bits', 'unknown_mask': '0x%016llx', "
             "'value': '0x%016llx', 'width': 64}",
             (unsigned long long)bits.mask,
             (unsigned long long)bits.value);
}

static void format_offset_list(char *buffer, size_t size,
                               const PpcInputWindow *window)
{
    size_t used = 0;
    size_t i;
    if (size == 0) {
        return;
    }
    used += (size_t)snprintf(buffer, size, "[");
    for (i = 0; i < window->n_unknown && used < size; i++) {
        used += (size_t)snprintf(buffer + used, size - used, "%s%u",
                                 i == 0 ? "" : ", ",
                                 (unsigned)window->unknown_offsets[i]);
        if (used >= size) {
            used = size - 1;
        }
    }
    if (used < size) {
        snprintf(buffer + used, size - used, "]");
    }
}

static void append_detail(char *details, size_t details_size, size_t *used,
                          int *first, const char *line)
{
    int wrote;
    if (!*first) {
        wrote = snprintf(details + *used, details_size > *used
                         ? details_size - *used : 0, "\n  ");
        if (wrote > 0) {
            *used += (size_t)wrote;
            if (*used >= details_size) {
                *used = details_size ? details_size - 1 : 0;
            }
        }
    }
    *first = 0;
    wrote = snprintf(details + *used, details_size > *used
                     ? details_size - *used : 0, "%s", line);
    if (wrote > 0) {
        *used += (size_t)wrote;
        if (*used >= details_size) {
            *used = details_size ? details_size - 1 : 0;
        }
    }
}

int ppc_compare_inputs(const PpcInputs *expected, const PpcInputs *actual,
                       char *details, size_t details_size)
{
    size_t used = 0;
    int problems = 0;
    int first = 1;
    size_t i;

    if (details_size) {
        details[0] = '\0';
    }
    if (expected->site != actual->site) {
        char got[128];
        char want[128];
        char line[320];
        int wrote;
        format_actual_address(got, sizeof(got), actual->site);
        format_expected_address(want, sizeof(want), expected->site);
        wrote = snprintf(line, sizeof(line), "site %s != %s", got, want);
        (void)wrote;
        append_detail(details, details_size, &used, &first, line);
        problems++;
    }
    if (expected->lr_sentinel != actual->lr_sentinel
            || expected->lr != actual->lr) {
        char got[128];
        char want[128];
        char line[320];
        format_actual_lr(got, sizeof(got), actual->lr_sentinel, actual->lr);
        format_expected_lr(want, sizeof(want), expected->lr_sentinel,
                           expected->lr);
        snprintf(line, sizeof(line), "lr %s != %s", got, want);
        append_detail(details, details_size, &used, &first, line);
        problems++;
    }
    for (i = 0; i < expected->n_regs; i++) {
        int reg = expected->regs[i].reg;
        size_t j;
        int found = 0;
        for (j = 0; j < actual->n_regs; j++) {
            if (actual->regs[j].reg == reg) {
                char got[128];
                char want[128];
                char line[320];
                found = 1;
                if (actual->regs[j].value.value
                        != expected->regs[i].value.value
                        || actual->regs[j].value.mask
                        != expected->regs[i].value.mask) {
                    format_actual_bits(got, sizeof(got),
                                       actual->regs[j].value);
                    format_expected_bits(want, sizeof(want),
                                         expected->regs[i].value);
                    snprintf(line, sizeof(line), "r%d %s != %s", reg, got,
                             want);
                    append_detail(details, details_size, &used, &first,
                                  line);
                    problems++;
                }
                break;
            }
        }
        if (!found) {
            char want[128];
            char line[192];
            format_expected_bits(want, sizeof(want),
                                 expected->regs[i].value);
            snprintf(line, sizeof(line), "r%d None != %s", reg, want);
            append_detail(details, details_size, &used, &first, line);
            problems++;
        }
    }
    for (i = 0; i < expected->n_windows; i++) {
        const PpcInputWindow *want = &expected->windows[i];
        const PpcInputWindow *got = NULL;
        size_t j;
        for (j = 0; j < actual->n_windows; j++) {
            if (actual->windows[j].reg == want->reg) {
                got = &actual->windows[j];
                break;
            }
        }
        if (got == NULL) {
            char line[96];
            snprintf(line, sizeof(line), "window r%d missing", want->reg);
            append_detail(details, details_size, &used, &first, line);
            problems++;
            continue;
        }
        if (got->base != want->base || got->size != want->size) {
            char line[96];
            snprintf(line, sizeof(line), "window r%d base/size changed",
                     want->reg);
            append_detail(details, details_size, &used, &first, line);
            problems++;
            continue;
        }
        {
            int same = got->n_unknown == want->n_unknown;
            for (j = 0; same && j < want->n_unknown; j++) {
                if (got->unknown_offsets[j] != want->unknown_offsets[j]) {
                    same = 0;
                }
            }
            if (!same) {
                char got_list[160];
                char want_list[160];
                char line[384];
                format_offset_list(got_list, sizeof(got_list), got);
                format_offset_list(want_list, sizeof(want_list), want);
                snprintf(line, sizeof(line),
                         "window r%d unknown mask %s != %s", want->reg,
                         got_list, want_list);
                append_detail(details, details_size, &used, &first, line);
                problems++;
                continue;
            }
        }
        for (j = 0; j < want->size; j++) {
            int unknown = 0;
            size_t k;
            for (k = 0; k < want->n_unknown; k++) {
                if (want->unknown_offsets[k] == j) {
                    unknown = 1;
                    break;
                }
            }
            if (unknown) {
                continue;
            }
            if (want->bytes[j] != got->bytes[j]) {
                char line[128];
                snprintf(line, sizeof(line),
                         "window r%d byte +0x%zx %02x != %02x",
                         want->reg, j, got->bytes[j], want->bytes[j]);
                append_detail(details, details_size, &used, &first, line);
                problems++;
                break;
            }
        }
    }
    return problems;
}

static int holds_pointer(const PpcMachine *machine, uint64_t block)
{
    size_t index = (size_t)(block >> 4);
    if (index >= machine->n_blocks) {
        return 0;
    }
    return (machine->tag_known[index] && machine->mem_tags[index] != 0)
        || machine->opaque[index];
}

static void clobber_volatile(PpcMachine *machine)
{
    static const int regs[] = {3, 0, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    size_t i;
    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        ppc_set_reg(machine, regs[i], 0);
        machine->partial[regs[i]] = PPC_MASK64;
    }
    machine->cr_unknown |= (uint16_t)((1u << 0) | (1u << 1) | (1u << 5)
                                      | (1u << 6) | (1u << 7));
    machine->ca = -1;
    machine->oc = -1;
    machine->ds = -1;
    machine->xer_unknown |= (uint16_t)((1u << (32 - 32)) | (1u << (33 - 32))
        | (1u << (36 - 32)) | (1u << (37 - 32)) | (1u << (38 - 32))
        | (1u << (39 - 32)) | (1u << (41 - 32)) | (1u << (42 - 32))
        | (1u << (43 - 32)));
}

void ppc_scv_return_ok(PpcMachine *machine, uint64_t site)
{
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 0);
    machine->partial[3] = 0;
    machine->pc = (site + 4u) & PPC_MASK64;
}

void ppc_scv_transfer_exception(PpcMachine *machine, uint64_t handler_pc)
{
    /* Normal scv return runs `ld r2,32(r1)` at site+4; when transferring
     * directly to an exception monitor handler (e.g. ILE CL MONMSG), restore
     * the caller TOC from 32(r1) if readable before clobbering volatiles. */
    if (machine->partial[1] == 0) {
        uint64_t r1 = machine->gpr[1];
        if (r1 != 0 && (r1 & 7u) == 0 && r1 < machine->mem_size
                && machine->mem_size - r1 >= 40u
                && !ppc_mem_unknown_any(machine, r1 + 32u, 8u)) {
            ppc_set_reg(machine, 2, ppc_read_u64(machine, r1 + 32u));
            machine->partial[2] = 0;
        }
    }
    clobber_volatile(machine);
    machine->pc = handler_pc & PPC_MASK64;
}

static int compare_rule_byte(const void *left, const void *right)
{
    const PpcRuleByte *a = left;
    const PpcRuleByte *b = right;
    if (a->addr != b->addr) {
        return a->addr < b->addr ? -1 : 1;
    }
    return (int)a->value - (int)b->value;
}

static void set_rule_error(char *err, size_t err_size, const char *fmt, ...)
{
    va_list args;
    if (err_size == 0) {
        return;
    }
    va_start(args, fmt);
    vsnprintf(err, err_size, fmt, args);
    va_end(args);
}

static const PpcOffsetList *offset_list_for(const PpcOffsetList *lists,
                                            size_t count,
                                            const char *config)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (strcmp(lists[i].config, config) == 0) {
            return &lists[i];
        }
    }
    return NULL;
}

static const PpcOccurrenceList *occurrences_for(const PpcRule *rule,
                                                const char *config)
{
    size_t i;
    for (i = 0; i < rule->n_occurrences; i++) {
        if (strcmp(rule->occurrences[i].config, config) == 0) {
            return &rule->occurrences[i];
        }
    }
    return NULL;
}

static int is_tag_block(const uint64_t *blocks, size_t count, uint64_t block)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (blocks[i] == block) {
            return 1;
        }
    }
    return 0;
}

/* Precompute everything that does not depend on the live guest state:
 * sorted response bytes, their 16-byte blocks, the active configuration's
 * skip verdicts and unknown ranges, and the shared bounded scratch. */
int ppc_rules_prepare(PpcMachine *machine, char *err, size_t err_size)
{
    size_t max_bytes = 0;
    size_t max_blocks = 0;
    size_t i;

    if (err_size) {
        err[0] = '\0';
    }
    machine->rules_prepared = 0;
    machine->rules_config[0] = '\0';
    free(machine->rule_counts);
    free(machine->rule_flags);
    free(machine->rule_history);
    free(machine->rule_tags);
    machine->rule_counts = NULL;
    machine->rule_flags = NULL;
    machine->rule_history = NULL;
    machine->rule_tags = NULL;
    machine->n_rule_counts = 0;
    machine->n_rule_flags = 0;
    machine->n_rule_history = 0;
    machine->n_rule_tags = 0;

    if (machine->n_rules != 0) {
        machine->rule_counts = xcalloc(machine->n_rules, sizeof(uint64_t));
        machine->n_rule_counts = machine->n_rules;
    }
    for (i = 0; i < machine->n_rules; i++) {
        PpcRule *rule = &machine->rules[i];
        const PpcOffsetList *config_skip;
        const PpcOffsetList *config_unknown;
        uint64_t *skip;
        uint64_t *unknown;
        size_t n_skip;
        size_t n_unknown;
        size_t j;

        free(rule->bytes);
        free(rule->blocks);
        free(rule->unknown_ranges);
        rule->bytes = NULL;
        rule->blocks = NULL;
        rule->unknown_ranges = NULL;
        rule->n_bytes = 0;
        rule->n_blocks = 0;
        rule->n_unknown_ranges = 0;
        rule->prepared = 0;

        if (rule->mode[0] != '\0'
                && strcmp(rule->mode, "import") != 0
                && strcmp(rule->mode, "scv-site") != 0
                && strcmp(rule->mode, "call-site") != 0) {
            set_rule_error(err, err_size, "recording: rule %s has "
                           "unsupported kind %s", rule->id, rule->mode);
            return -1;
        }

        config_skip = offset_list_for(rule->skip_by_config,
                                      rule->n_skip_by_config,
                                      machine->config);
        n_skip = rule->n_skip + rule->payload_skip.count
                + (config_skip ? config_skip->count : 0);
        skip = xcalloc(n_skip ? n_skip : 1, sizeof(uint64_t));
        n_skip = 0;
        for (j = 0; j < rule->n_skip; j++) {
            skip[n_skip++] = rule->skip[j];
        }
        for (j = 0; j < rule->payload_skip.count; j++) {
            skip[n_skip++] = rule->payload_skip.items[j];
        }
        if (config_skip != NULL) {
            for (j = 0; j < config_skip->count; j++) {
                skip[n_skip++] = config_skip->items[j];
            }
        }
        if (n_skip > 1) {
            qsort(skip, n_skip, sizeof(uint64_t), compare_u64);
        }

        rule->bytes = xcalloc(rule->n_response ? rule->n_response : 1,
                              sizeof(PpcRuleByte));
        for (j = 0; j < rule->n_response; j++) {
            rule->bytes[j].addr = rule->response[j].addr;
            rule->bytes[j].value = rule->response[j].value;
            rule->bytes[j].skip = (uint8_t)u64_contains(
                skip, n_skip, rule->response[j].addr);
        }
        rule->n_bytes = rule->n_response;
        if (rule->n_bytes > 1) {
            qsort(rule->bytes, rule->n_bytes, sizeof(PpcRuleByte),
                  compare_rule_byte);
        }
        rule->blocks = xcalloc(rule->n_bytes ? rule->n_bytes : 1,
                               sizeof(PpcRuleBlock));
        for (j = 0; j < rule->n_bytes; ) {
            PpcRuleBlock *block = &rule->blocks[rule->n_blocks++];
            size_t end = j;
            block->block = rule->bytes[j].addr & ~0xfull;
            block->first = j;
            block->eligible = 0;
            while (end < rule->n_bytes
                    && (rule->bytes[end].addr & ~0xfull)
                       == block->block) {
                if (!rule->bytes[end].skip) {
                    block->eligible = 1;
                }
                end++;
            }
            block->count = end - j;
            j = end;
        }

        config_unknown = offset_list_for(rule->unknown_by_config,
                                         rule->n_unknown_by_config,
                                         machine->config);
        n_unknown = rule->n_unknown
                  + (config_unknown ? config_unknown->count : 0);
        unknown = xcalloc(n_unknown ? n_unknown : 1, sizeof(uint64_t));
        n_unknown = 0;
        for (j = 0; j < rule->n_unknown; j++) {
            unknown[n_unknown++] = rule->unknown[j];
        }
        if (config_unknown != NULL) {
            for (j = 0; j < config_unknown->count; j++) {
                unknown[n_unknown++] = config_unknown->items[j];
            }
        }
        if (n_unknown > 1) {
            qsort(unknown, n_unknown, sizeof(uint64_t), compare_u64);
        }
        rule->unknown_ranges = xcalloc(n_unknown ? n_unknown : 1,
                                       sizeof(PpcRange));
        for (j = 0; j < n_unknown; ) {
            PpcRange *range;
            uint64_t start = unknown[j++];
            uint64_t end = start + 1;
            while (j < n_unknown
                    && (unknown[j] == end || unknown[j] == start)) {
                if (unknown[j] == end) {
                    end++;
                }
                j++;
            }
            range = &rule->unknown_ranges[rule->n_unknown_ranges++];
            range->start = start;
            range->length = end - start;
        }
        free(skip);
        free(unknown);

        if (rule->n_occurrences == 0 && rule->has_inputs) {
            /* 1.0 rules carry one input instead of ordered occurrences. */
            rule->occurrences = xcalloc(1, sizeof(PpcOccurrenceList));
            snprintf(rule->occurrences[0].config,
                     sizeof(rule->occurrences[0].config), "%s",
                     machine->config);
            rule->occurrences[0].items = xcalloc(1, sizeof(PpcInputs));
            rule->occurrences[0].items[0] = rule->inputs;
            rule->occurrences[0].count = 1;
            rule->n_occurrences = 1;
        }
        rule->prepared = 1;
        if (rule->n_bytes > max_bytes) {
            max_bytes = rule->n_bytes;
        }
        if (rule->n_blocks > max_blocks) {
            max_blocks = rule->n_blocks;
        }
    }
    for (i = 0; i < machine->n_stubs; i++) {
        const PpcStub *stub = &machine->stubs[i];
        const PpcRule *rule;
        if (stub->kind != PPC_STUB_RECORDING_CALL
                && stub->kind != PPC_STUB_RECORDING_SCV) {
            continue;
        }
        if (stub->rule < 0 || (size_t)stub->rule >= machine->n_rules) {
            set_rule_error(err, err_size, "plan: stub %s has no recording "
                           "rule", stub->name);
            return -1;
        }
        rule = &machine->rules[stub->rule];
        if (!rule->prepared) {
            set_rule_error(err, err_size, "plan: stub %s references an "
                           "unprepared rule %s", stub->name, rule->id);
            return -1;
        }
        if (stub->mode == NULL) {
            set_rule_error(err, err_size, "plan: stub %s has no mode",
                           stub->name);
            return -1;
        }
        if (rule->mode[0] != '\0'
                && strcmp(rule->mode, stub->mode->rule_kind) != 0) {
            set_rule_error(err, err_size, "plan: stub %s kind %s does not "
                           "match rule %s kind %s", stub->name,
                           stub->kind == PPC_STUB_RECORDING_CALL
                           ? "recording-call" : "recording-scv",
                           rule->id, rule->mode);
            return -1;
        }
    }
    machine->rule_flags = xcalloc(max_bytes ? max_bytes : 1,
                                  sizeof(uint8_t));
    machine->n_rule_flags = max_bytes;
    machine->rule_history = xcalloc(max_bytes ? max_bytes : 1,
                                    sizeof(uint64_t));
    machine->n_rule_history = max_bytes;
    machine->rule_tags = xcalloc(max_blocks ? max_blocks : 1,
                                 sizeof(uint64_t));
    machine->n_rule_tags = max_blocks;
    machine->rules_prepared = 1;
    snprintf(machine->rules_config, sizeof(machine->rules_config), "%s",
             machine->config);
    return 0;
}

/* A new run starts with every (rule, configuration) occurrence at zero.
 * The prepared tables and bounded scratch stay valid for the matching
 * configuration; only the counters are per-run state. */
void ppc_rules_reset(PpcMachine *machine)
{
    if (machine->rule_counts != NULL) {
        memset(machine->rule_counts, 0,
               machine->n_rule_counts * sizeof(uint64_t));
    }
}

/* T86's replay_entry_v11 checks, after a successful run, that every rule's
 * per-(rule, configuration) counter equals its exported occurrence count. */
int ppc_rules_complete(const PpcMachine *machine, char *err, size_t err_size)
{
    size_t i;
    for (i = 0; i < machine->n_rules; i++) {
        const PpcRule *rule = &machine->rules[i];
        const PpcOccurrenceList *occurrences =
            occurrences_for(rule, machine->config);
        uint64_t expected = occurrences != NULL ? occurrences->count : 0;
        uint64_t executed = machine->rule_counts != NULL
                          ? machine->rule_counts[i] : 0;
        size_t j;
        int superseded = rule->superseded;
        for (j = 0; !superseded && j < machine->n_stubs; j++) {
            const PpcStub *stub = &machine->stubs[j];
            if (stub->service != NULL
                    && stub->service_supersedes_recording
                    && stub->service_rule == (int)i) {
                superseded = 1;
                break;
            }
        }
        if (superseded) {
            continue;
        }
        if (executed != expected) {
            set_rule_error(err, err_size, "%s: rule %s executed %llu times, "
                           "%llu inputs exported for %s", machine->entry,
                           rule->id, (unsigned long long)executed,
                           (unsigned long long)expected, machine->config);
            return -1;
        }
    }
    return 0;
}

static size_t apply_rule_response(PpcMachine *machine, const PpcRule *rule)
{
    size_t history = 0;
    size_t tags = 0;
    size_t applied = 0;
    size_t i;

    memset(machine->rule_flags, 0, rule->n_bytes);
    for (i = 0; i < rule->n_blocks; i++) {
        const PpcRuleBlock *block = &rule->blocks[i];
        size_t j;
        if (!block->eligible) {
            continue;
        }
        if (holds_pointer(machine, block->block)) {
            machine->rule_tags[tags++] = block->block;
            for (j = 0; j < block->count; j++) {
                size_t index = block->first + j;
                if (!rule->bytes[index].skip) {
                    machine->rule_flags[index] = 1;
                }
            }
        } else if (machine->prot_count != 0) {
            for (j = 0; j < block->count; j++) {
                size_t index = block->first + j;
                uint64_t addr = rule->bytes[index].addr;
                if (rule->bytes[index].skip) {
                    continue;
                }
                if (addr < machine->mem_size
                        && ppc_mem_protected(machine, addr)) {
                    machine->rule_flags[index] = 1;
                    if (history == 0
                            || machine->rule_history[history - 1] != addr) {
                        machine->rule_history[history++] = addr;
                    }
                }
            }
        }
    }
    for (i = 0; i < rule->n_bytes; i++) {
        uint8_t value = rule->bytes[i].value;
        if (rule->bytes[i].skip || machine->rule_flags[i]) {
            continue;
        }
        ppc_write_bytes(machine, rule->bytes[i].addr, &value, 1);
        applied++;
    }
    for (i = 0; i < rule->n_unknown_ranges; i++) {
        ppc_mark_unknown(machine, rule->unknown_ranges[i].start,
                         (size_t)rule->unknown_ranges[i].length);
    }
    for (i = 0; i < tags; i++) {
        ppc_mark_unknown(machine, machine->rule_tags[i], 16);
    }
    i = 0;
    while (i < history) {
        uint64_t start;
        uint64_t end;
        if (is_tag_block(machine->rule_tags, tags,
                         machine->rule_history[i] & ~0xfull)) {
            i++;
            continue;
        }
        start = machine->rule_history[i];
        end = start + 1;
        i++;
        while (i < history && machine->rule_history[i] == end
                && !is_tag_block(machine->rule_tags, tags,
                                 machine->rule_history[i] & ~0xfull)) {
            end++;
            i++;
        }
        ppc_mark_unknown(machine, start, (size_t)(end - start));
    }
    return applied;
}

static uint64_t read_be64_raw(const PpcMachine *machine, uint64_t addr)
{
    uint64_t value = 0;
    size_t i;
    for (i = 0; i < 8; i++) {
        value = (value << 8) | machine->mem[addr + i];
    }
    return value;
}

/* Python captures a buffer return's validity and destination before the
 * response runs, so a response that overwrites the r3 descriptor cannot
 * change where (or whether) the return is written.  The checks are exactly
 * apply_recording_v11's: a 16-byte window ending inside memory, the 0x80 tag
 * byte and full 0x8000... tag, a known tagged block, no unknown bytes in
 * [desc+16, desc+32) (and the redundant [desc+24, desc+32)), and a
 * destination range that fits. */
static int buffer_return_snapshot(const PpcMachine *machine, uint32_t size,
                                  uint64_t *addr_out)
{
    uint64_t desc = machine->gpr[3];
    uint64_t tag;
    uint64_t addr;
    uint64_t block;
    uint64_t i;
    size_t index;

    if (desc > PPC_MASK64 - 32) {
        return 0;
    }
    if (desc + 32 > machine->mem_size) {
        return 0;
    }
    tag = read_be64_raw(machine, desc + 16);
    addr = read_be64_raw(machine, desc + 24);
    block = (desc + 16) & ~0xfull;
    index = (size_t)(block >> 4);
    if (tag != 0x8000000000000000ULL
            || machine->mem[desc + 16] != 0x80
            || index >= machine->n_blocks
            || !machine->tag_known[index]
            || machine->mem_tags[index] != 0x8000000000000000ULL
            || machine->unknown_tags[index]) {
        return 0;
    }
    for (i = desc + 16; i < desc + 32; i++) {
        if (ppc_mem_unknown(machine, i)) {
            return 0;
        }
    }
    for (i = desc + 24; i < desc + 32; i++) {
        if (ppc_mem_unknown(machine, i)) {
            return 0;
        }
    }
    if (addr >= machine->mem_size) {
        return 0;
    }
    if ((uint64_t)size > machine->mem_size - (size_t)addr) {
        return 0;
    }
    *addr_out = addr;
    return 1;
}

/* The return runs after the response and the clobber.  A register return
 * re-assembles the exported bytes (null bytes become unknown bits); a valid
 * buffer return writes its payload, or marks the whole region unknown when
 * any byte was null.  An invalid buffer descriptor suppresses only this
 * write. */
static void apply_rule_returns(PpcMachine *machine, const PpcRule *rule,
                               int buffer_valid, uint64_t buffer_addr)
{
    const PpcRuleReturn *ret = &rule->returns;
    if (ret->kind == PPC_RETURN_KIND_REGISTER) {
        uint64_t value = 0;
        uint64_t unknown_bits = 0;
        size_t i;
        for (i = 0; i < ret->size; i++) {
            value <<= 8;
            unknown_bits <<= 8;
            if (ret->missing[i]) {
                unknown_bits |= 0xFF;
            } else {
                value |= ret->payload[i];
            }
        }
        ppc_set_reg(machine, ret->reg, value);
        if (unknown_bits != 0) {
            machine->partial[ret->reg] = unknown_bits;
        }
    } else if (ret->kind == PPC_RETURN_KIND_BUFFER && buffer_valid) {
        size_t i;
        int missing = 0;
        for (i = 0; i < ret->size; i++) {
            if (ret->missing[i]) {
                missing = 1;
                break;
            }
        }
        if (missing) {
            ppc_mark_unknown(machine, buffer_addr, ret->size);
        } else {
            ppc_write_bytes(machine, buffer_addr, ret->payload, ret->size);
        }
    }
}

static void put_be64(uint8_t *out, uint64_t value)
{
    size_t i;
    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t)(value >> (56 - 8 * i));
    }
}

static void put_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void put_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static int record_target_matches(const PpcRule *rule,
                                 const PpcRecordTarget *target,
                                 uint64_t call_site)
{
    if (!target->has_name) {
        return 0;
    }
    if (strcmp(target->name, rule->key_name) != 0) {
        return 0;
    }
    return !target->has_site || target->site == call_site;
}

static void bytes_to_hex(const uint8_t *data, size_t size, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < size; i++) {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 0x0f];
    }
    out[2 * size] = '\0';
}

static uint32_t read_be32_raw(const PpcMachine *machine, uint64_t addr)
{
    uint32_t value = 0;
    size_t i;
    for (i = 0; i < 4; i++) {
        value = (value << 8) | machine->mem[addr + i];
    }
    return value;
}

/* Python's reference_common.record_call_key(), check for exact parity.
 * Returns 1 when every input is known and valid and stores the found key
 * bytes; *matches says whether they equal the expected key. */
static int record_call_key(const PpcMachine *machine,
                           uint64_t descriptor_offset,
                           uint64_t length_offset,
                           const uint8_t *expected, size_t expected_size,
                           uint8_t *found, int *matches)
{
    uint64_t desc;
    uint64_t tag;
    uint64_t addr;
    uint64_t need;
    uint64_t length_at;
    uint32_t length_word;
    size_t index;
    size_t i;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        return 0;
    }
    desc = (machine->gpr[3] + descriptor_offset) & PPC_MASK64;
    if ((desc & 0xfull) != 0 || desc > machine->mem_size
            || 16 > machine->mem_size - (size_t)desc) {
        return 0;
    }
    for (i = (size_t)desc; i < (size_t)desc + 16; i++) {
        if (ppc_mem_unknown(machine, i)) {
            return 0;
        }
    }
    index = (size_t)(desc >> 4);
    if (index < machine->n_blocks && machine->unknown_tags[index]) {
        return 0;
    }
    tag = read_be64_raw(machine, desc);
    addr = read_be64_raw(machine, desc + 8);
    if (tag != 0x8000000000000000ULL) {
        return 0;
    }
    if (index >= machine->n_blocks || !machine->tag_known[index]
            || machine->mem_tags[index] != tag) {
        return 0;
    }
    need = expected_size;
    if (length_offset > PPC_MASK64 - 4) {
        return 0;
    }
    if (length_offset + 4 > need) {
        need = length_offset + 4;
    }
    if ((addr & 0xfull) != 0 || addr > machine->mem_size
            || need > machine->mem_size - (size_t)addr) {
        return 0;
    }
    length_at = addr + length_offset;
    for (i = (size_t)length_at; i < (size_t)length_at + 4; i++) {
        if (ppc_mem_unknown(machine, i)) {
            return 0;
        }
    }
    length_word = read_be32_raw(machine, length_at);
    if ((uint64_t)length_word != expected_size
            || machine->gpr[4] != (uint64_t)expected_size) {
        return 0;
    }
    for (i = (size_t)addr; i < (size_t)addr + expected_size; i++) {
        if (ppc_mem_unknown(machine, i)) {
            return 0;
        }
    }
    if (expected_size != 0) {
        memcpy(found, machine->mem + addr, expected_size);
    }
    *matches = memcmp(found, expected, expected_size) == 0;
    return 1;
}

/* All matching payload guards run before the response; a mismatch is a
 * terminal Boundary with Python's exact text, before any recorded effect. */
static void check_record_buffer_keys(PpcMachine *machine,
                                     const PpcRule *rule,
                                     uint64_t call_site)
{
    size_t i;
    for (i = 0; i < rule->n_record_buffers; i++) {
        const PpcRecordBuffer *rb = &rule->record_buffers[i];
        uint8_t found[PPC_MAX_RECORD_KEY];
        char found_hex[2 * PPC_MAX_RECORD_KEY + 1];
        char expected_hex[2 * PPC_MAX_RECORD_KEY + 1];
        int matches = 0;
        if (!record_target_matches(rule, &rb->fill_target, call_site)
                || !rb->has_payload_key) {
            continue;
        }
        if (record_call_key(machine, rb->payload_descriptor_offset,
                            rb->payload_length_offset, rb->payload_key,
                            rb->payload_key_size, found, &matches)) {
            if (matches) {
                continue;
            }
            bytes_to_hex(found, rb->payload_key_size, found_hex);
        } else {
            snprintf(found_hex, sizeof(found_hex), "unknown");
        }
        bytes_to_hex(rb->payload_key, rb->payload_key_size, expected_hex);
        ppc_boundary_stop(machine,
                          "%s: %s key %s is not the row key %s; refusing "
                          "to supply the row",
                          machine->program_name, rb->fill_call_display,
                          found_hex, expected_hex);
    }
}

/* Open then fill for each record buffer, in exported array order.  Open
 * writes the tagged pointer to B0 at the program-static slot; fill writes
 * the tagged B0 descriptor (prefix + B1) and then either the independent
 * payload or the dump-derived parts.  A null part byte stays untouched and
 * every part byte is its own write, preserving partial-failure effects. */
static void apply_record_buffers(PpcMachine *machine, const PpcRule *rule,
                                 uint64_t call_site)
{
    size_t i;
    for (i = 0; i < rule->n_record_buffers; i++) {
        const PpcRecordBuffer *rb = &rule->record_buffers[i];
        uint8_t quad[16];
        if (record_target_matches(rule, &rb->open_target, call_site)) {
            uint64_t pointer = (machine->static_base + rb->pointer)
                             & PPC_MASK64;
            memcpy(quad, rb->prefix, 8);
            put_be64(quad + 8, rb->b0);
            ppc_write_bytes(machine, pointer, quad, 16);
            ppc_set_tag(machine, pointer, 0x8000000000000000ULL);
        }
        if (record_target_matches(rule, &rb->fill_target, call_site)) {
            size_t j;
            memcpy(quad, rb->prefix, 8);
            put_be64(quad + 8, rb->b1);
            ppc_write_bytes(machine, rb->b0, quad, 16);
            ppc_set_tag(machine, rb->b0, 0x8000000000000000ULL);
            if (rb->has_payload) {
                ppc_write_bytes(machine, rb->b1, rb->payload,
                                rb->payload_size);
            } else {
                for (j = 0; j < rb->n_parts; j++) {
                    const PpcRecordPart *part = &rb->parts[j];
                    size_t k;
                    for (k = 0; k < part->width; k++) {
                        if (part->missing[k]) {
                            continue;
                        }
                        ppc_write_bytes(machine,
                                        rb->b1 + part->b1_offset + k,
                                        &part->bytes[k], 1);
                    }
                }
            }
        }
    }
}

void ppc_run_recording_rule(PpcMachine *machine, const PpcStub *stub)
{
    const PpcStubKindDesc *desc = ppc_stub_kind_desc(stub->kind);
    const PpcStubModeDesc *mode = stub->mode;
    const PpcRule *rule;
    const PpcOccurrenceList *occurrences;
    PpcInputs actual;
    char details[4096];
    uint64_t occurrence;
    uint64_t call_site;
    uint64_t return_pc;
    uint64_t buffer_addr = 0;
    int buffer_valid = 0;
    size_t applied;

    if (stub->rule < 0 || (size_t)stub->rule >= machine->n_rules) {
        ppc_check_failure(machine, "plan: stub %s has no recording rule",
                          stub->name);
    }
    rule = &machine->rules[stub->rule];
    if (machine->no_recording) {
        ppc_check_failure(machine, "no-recording: %s at 0x%llx would replay "
                          "recorded rule %s", stub->name,
                          (unsigned long long)stub->site, rule->id);
    }
    if (!rule->prepared) {
        ppc_check_failure(machine, "recording rule %s is not prepared",
                          rule->id);
    }
    if (desc == NULL) {
        ppc_check_failure(machine, "unknown stub kind %d at 0x%llx",
                          stub->kind, (unsigned long long)stub->site);
    }
    if (mode == NULL) {
        ppc_check_failure(machine, "stub %s has no recording mode",
                          stub->name);
    }
    occurrences = occurrences_for(rule, machine->config);
    occurrence = machine->rule_counts[stub->rule];
    if (occurrences == NULL || occurrence >= occurrences->count) {
        ppc_check_failure(machine, "%s: no exported input occurrence "
                          "%llu for configuration %s", rule->id,
                          (unsigned long long)occurrence,
                          machine->config);
    }
    ppc_capture_inputs(machine, stub->site, &actual);
    if (ppc_compare_inputs(&occurrences->items[occurrence], &actual, details,
                           sizeof(details)) != 0) {
        ppc_check_failure(machine, "%s at 0x%llx: call inputs differ from "
                          "the recording:\n  %s", rule->id,
                          (unsigned long long)stub->site, details);
    }
    /* Python advances the occurrence only after input validation. */
    machine->rule_counts[stub->rule] = occurrence + 1;

    call_site = mode->event_site == PPC_EVENT_LR_MINUS_4
              ? (machine->lr - 4) & PPC_MASK64 : stub->site;
    /* Every matching payload guard runs before any recorded effect. */
    check_record_buffer_keys(machine, rule, call_site);

    /* The buffer descriptor is snapshotted before the response may
     * overwrite it. */
    if (rule->returns.kind == PPC_RETURN_KIND_BUFFER) {
        buffer_valid = buffer_return_snapshot(machine, rule->returns.size,
                                              &buffer_addr);
    }
    applied = apply_rule_response(machine, rule);
    {
        uint64_t args[1] = {applied};
        capture_call(machine, stub->name, args, 1, call_site);
    }
    clobber_volatile(machine);
    apply_rule_returns(machine, rule, buffer_valid, buffer_addr);
    /* Record-buffer actions run last, in array order: open, then fill, for
     * each buffer, exactly as Python's _record_buffer_stub wrapper. */
    apply_record_buffers(machine, rule, call_site);
    return_pc = mode->return_pc == PPC_RETURN_LR
              ? machine->lr : (stub->site + 4) & PPC_MASK64;
    machine->pc = return_pc;
    if (mode->writes_lr) {
        machine->lr = machine->pc;
    }
}

static void run_unknown_result_scv(PpcMachine *machine, const PpcStub *stub)
{
    uint64_t number = machine->gpr[10] & 0xFFFFFFFFu;
    int i;
    if (number == 242 && machine->partial[10] == 0
            && machine->partial[3] == 0) {
        uint64_t block = machine->gpr[3];
        uint64_t args[1] = {block};
        capture_call(machine, "scv_242", args, 1, machine->pc);
        {
            size_t index = (size_t)((block & ~0xfull) >> 4);
            if (index >= machine->n_blocks) {
                ppc_check(machine, block, 16);
            }
        }
        ppc_mark_unknown(machine, block, 16);
        {
            size_t index = (size_t)((block & ~0xfull) >> 4);
            if (index < machine->n_blocks && !machine->opaque[index]) {
                machine->opaque[index] = 1;
                machine->opaque_count++;
            }
        }
        clobber_volatile(machine);
        machine->pc = (stub->site + 4) & PPC_MASK64;
        return;
    }
    for (i = 0; i < (int)stub->n_opaque; i++) {
        if (stub->opaque[i] == number && machine->partial[10] == 0) {
            char name[32];
            snprintf(name, sizeof(name), "scv_%llu",
                     (unsigned long long)number);
            capture_call(machine, name, NULL, 0, machine->pc);
            clobber_volatile(machine);
            machine->pc = (stub->site + 4) & PPC_MASK64;
            return;
        }
    }
    {
        size_t size = 0;
        int found = 0;
        for (i = 0; i < (int)stub->n_sizes; i++) {
            if (stub->sizes[i].number == number) {
                size = stub->sizes[i].size;
                found = 1;
                break;
            }
        }
        if (!found || machine->partial[10] != 0
                || machine->partial[3] != 0) {
            if (stub->word == 0x440000E1u) {
                /* 0xE1 is a word-encoded call; r10 is not its number.
                 * The descriptor's captured word decides this message;
                 * image bytes may have changed since the export. */
                ppc_boundary_stop(machine,
                                  "system call scv word 0x%08X (from 0x%llx)",
                                  stub->word,
                                  (unsigned long long)stub->site);
            }
            ppc_boundary_stop(machine, "system call scv r10=%llu",
                              (unsigned long long)number);
        }
        {
            uint64_t buf = machine->gpr[3];
            char name[32];
            uint64_t args[1] = {buf};
            snprintf(name, sizeof(name), "scv_%llu",
                     (unsigned long long)number);
            capture_call(machine, name, args, 1, machine->pc);
            ppc_mark_unknown(machine, buf, size);
            clobber_volatile(machine);
            machine->pc = (stub->site + 4) & PPC_MASK64;
        }
    }
}

static void run_compiler_helper(PpcMachine *machine, const PpcStub *stub)
{
    uint64_t dest = machine->gpr[3];
    uint64_t src = machine->gpr[4];
    uint64_t count = machine->gpr[5] & 0xFFFFFFFFu;
    if (count > stub->max_len || dest > machine->mem_size
            || count > machine->mem_size - (size_t)dest) {
        ppc_trap(machine, "%s at 0x%llx: out of range",
                 stub->helper_copy ? "copy" : "fill",
                 (unsigned long long)stub->site);
    }
    if (stub->helper_copy) {
        if (src > machine->mem_size
                || count > machine->mem_size - (size_t)src) {
            ppc_trap(machine, "copy at 0x%llx: source out of range",
                     (unsigned long long)stub->site);
        }
        if (count != 0 && src < dest + count && dest < src + count) {
            ppc_trap(machine, "copy at 0x%llx: overlap",
                     (unsigned long long)stub->site);
        }
        ppc_check(machine, src, (size_t)count);
        ppc_write_bytes(machine, dest, machine->mem + src, (size_t)count);
        {
            uint64_t args[3] = {dest, src, count};
            char name[80];
            snprintf(name, sizeof(name), "helper_copy");
            capture_call(machine, name, args, 3, stub->site + 4);
        }
    } else {
        uint8_t *buffer;
        size_t i;
        if (count > 0) {
            buffer = xmalloc((size_t)count);
            for (i = 0; i < (size_t)count; i++) {
                buffer[i] = (uint8_t)(src & 0xFF);
            }
            ppc_write_bytes(machine, dest, buffer, (size_t)count);
            free(buffer);
        } else {
            ppc_write_bytes(machine, dest, NULL, 0);
        }
        {
            uint64_t args[3] = {dest, src & 0xFF, count};
            capture_call(machine, "helper_fill", args, 3, stub->site + 4);
        }
    }
    ppc_set_reg(machine, 3, dest);
    machine->lr = (stub->site + 4) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_opaque_init(PpcMachine *machine, const PpcStub *stub)
{
    uint64_t block = machine->gpr[3];
    uint64_t args[1] = {block};
    size_t i;
    capture_call(machine, "_QRNX_INIT", args, 1, machine->lr - 4);
    ppc_mark_unknown(machine, block, stub->argument_size);
    for (i = 0; i < stub->n_written; i++) {
        uint8_t zero = 0;
        uint64_t addr = stub->written[i];
        ppc_write_bytes(machine, addr, &zero, 1);
        ppc_mem_unknown_add(machine, addr);
        ppc_check(machine, addr, 1);
        {
            size_t index = (size_t)((addr & ~0xfull) >> 4);
            if (index < machine->n_blocks
                    && !machine->unknown_tags[index]) {
                machine->unknown_tags[index] = 1;
                machine->unknown_tags_count++;
            }
        }
    }
    for (i = 0; i < stub->n_resolved; i++) {
        ppc_write_bytes(machine, stub->resolved[i].address,
                        &stub->resolved[i].value, 1);
    }
    if (stub->n_space_pointers != 0) {
        ppc_mark_unknown(machine, stub->init_space, stub->init_size);
        for (i = 0; i < stub->n_space_pointers; i++) {
            uint64_t bytes[2];
            uint8_t raw[16];
            int j;
            uint64_t slot = stub->space_pointers[i].slot;
            bytes[0] = 0x8000000000000000ull;
            bytes[1] = stub->init_space + stub->space_pointers[i].offset;
            for (j = 0; j < 8; j++) {
                raw[j] = (uint8_t)(bytes[0] >> (56 - 8 * j));
                raw[8 + j] = (uint8_t)(bytes[1] >> (56 - 8 * j));
            }
            ppc_write_bytes(machine, slot, raw, 16);
            ppc_set_tag(machine, slot, 0x8000000000000000ull);
            if ((slot & 0xF) == 0) {
                size_t index = (size_t)(slot >> 4);
                if (index < machine->n_blocks
                        && machine->unknown_tags[index]) {
                    machine->unknown_tags[index] = 0;
                    machine->unknown_tags_count--;
                }
            }
        }
    }
    if (stub->init_ccsid_addr != 0
            && stub->init_ccsid_addr <= machine->mem_size - 4u) {
        static const uint8_t job_ccsid_273[4] = {0x00u, 0x00u, 0x01u, 0x11u};
        ppc_write_bytes(machine, stub->init_ccsid_addr, job_ccsid_273, 4u);
        if (stub->init_ccsid_addr <= machine->mem_size - 29u) {
            /* Job date format (+0x14: 0x0019=*YMD), date separator (+0x1B:
             * 0x60='-'), and time separator (+0x1C: 0x7A=':').  Preserve any
             * non-zero recorded values (e.g. *DMY 0x0018 from PUB400 dumps). */
            if (ppc_mem_unknown_any(machine, stub->init_ccsid_addr + 20u, 2u)
                    || (machine->mem[stub->init_ccsid_addr + 20u] == 0u
                        && machine->mem[stub->init_ccsid_addr + 21u] == 0u)) {
                static const uint8_t job_datfmt_ymd[2] = {0x00u, 0x19u};
                ppc_write_bytes(machine, stub->init_ccsid_addr + 20u,
                                job_datfmt_ymd, 2u);
            }
            if (ppc_mem_unknown_any(machine, stub->init_ccsid_addr + 27u, 1u)
                    || machine->mem[stub->init_ccsid_addr + 27u] == 0u) {
                static const uint8_t job_datsep_dash[1] = {0x60u};
                ppc_write_bytes(machine, stub->init_ccsid_addr + 27u,
                                job_datsep_dash, 1u);
            }
            if (ppc_mem_unknown_any(machine, stub->init_ccsid_addr + 28u, 1u)
                    || machine->mem[stub->init_ccsid_addr + 28u] == 0u) {
                static const uint8_t job_timsep_colon[1] = {0x7Au};
                ppc_write_bytes(machine, stub->init_ccsid_addr + 28u,
                                job_timsep_colon, 1u);
            }
        }
    }
    clobber_volatile(machine);
    machine->pc = machine->lr;
}

static void run_opaque_epilog(PpcMachine *machine, const PpcStub *stub)
{
    uint64_t block = machine->gpr[3];
    (void)stub;
    uint64_t args[1] = {block};
    capture_call(machine, "Q LE leBdyEpilog2", args, 1, machine->lr - 4);
    ppc_check(machine, block, 64);
    if (machine->mem[block + 48] == 0x80
            && !(machine->unknown_tags[(block + 48) >> 4])
            && !ppc_mem_unknown_any(machine, block + 48, 16)) {
        uint64_t inner = 0;
        int i;
        for (i = 0; i < 8; i++) {
            inner = (inner << 8) | machine->mem[block + 56 + i];
        }
        ppc_mark_unknown(machine, inner, 32);
    }
    ppc_mark_unknown(machine, block, 64);
    clobber_volatile(machine);
    machine->pc = machine->lr;
}

/* Python's int.from_bytes(mem[start:start+8], "big"): a start at or past
 * the image reads nothing (zero); a short tail reads only the bytes that
 * are present.  A start above 2^64-1 is still past the image, not a wrapped
 * address near zero. */
static uint64_t read_short_address(const PpcMachine *machine, uint64_t start)
{
    uint64_t value = 0;
    size_t offset;
    size_t limit;
    if (start >= machine->mem_size) {
        return 0;
    }
    offset = (size_t)start;
    limit = offset + 8;
    while (offset < limit && offset < machine->mem_size) {
        value = (value << 8) | machine->mem[offset];
        offset++;
    }
    return value;
}

/* Python's membership test for block+k .. block+k+7 against its unbounded
 * unknown_mem set.  An address that overflowed 64 bits cannot be in the
 * image, so it is never unknown. */
static int opaque_mi_unknown_bytes(const PpcMachine *machine, uint64_t block,
                                   uint64_t offset, size_t size)
{
    size_t i;
    for (i = 0; i < size; i++) {
        uint64_t step = offset + (uint64_t)i;
        uint64_t addr;
        if (step < offset || block > PPC_MASK64 - step) {
            continue;
        }
        addr = block + step;
        if (addr < machine->mem_size && ppc_mem_unknown(machine, addr)) {
            return 1;
        }
    }
    return 0;
}

/* Python _quad_target(): a known 0x80-prefixed quad that is not covered by
 * unknown tags or unknown bytes.  It deliberately does not require a
 * mem_tags entry: an ordinary image quad is a valid target. */
static int opaque_mi_quad_target(const PpcMachine *machine, uint64_t addr,
                                 uint64_t *target_out)
{
    uint64_t block;
    size_t index;
    size_t i;
    uint64_t target = 0;
    if (addr > machine->mem_size || machine->mem_size - (size_t)addr < 16) {
        return 0;
    }
    block = addr & ~0xfull;
    index = (size_t)(block >> 4);
    if (index < machine->n_blocks && machine->unknown_tags[index]) {
        return 0;
    }
    if (machine->mem[addr] != 0x80) {
        return 0;
    }
    for (i = 0; i < 16; i++) {
        if (ppc_mem_unknown(machine, addr + i)) {
            return 0;
        }
    }
    for (i = 8; i < 16; i++) {
        target = (target << 8) | machine->mem[addr + i];
    }
    *target_out = target;
    return 1;
}

/* opaque-mi-scv: the call event exists before any validation, the +8 target
 * is marked before +16 is read, and each mark is sequential: if the first
 * target overlaps the parameter block, the second descriptor and address are
 * read from the modified bytes.  LR is unchanged. */
static void run_opaque_mi_scv(PpcMachine *machine, const PpcStub *stub)
{
    uint64_t site = stub->site;
    uint64_t block = machine->gpr[3];
    uint64_t args[1] = {block};
    int k;
    capture_call(machine, "scv_mi", args, 1, site);
    if (machine->partial[3] != 0) {
        ppc_trap(machine, "0x%llx: MI system call with a parameter block "
                 "address that holds unknown bits",
                 (unsigned long long)site);
    }
    for (k = 8; k <= 16; k += 8) {
        uint64_t addr;
        uint64_t target;
        int past_end = block > PPC_MASK64 - (uint64_t)k;
        if (!past_end
                && opaque_mi_unknown_bytes(machine, block, (uint64_t)k, 8)) {
            ppc_trap(machine, "0x%llx: MI system call parameter block +%d "
                     "holds unknown bytes", (unsigned long long)site, k);
        }
        /* A 64-bit overflow is a Python address beyond any image; its slice
         * is empty and int.from_bytes returns zero. */
        addr = past_end ? 0 : read_short_address(machine, block + (uint64_t)k);
        if (!opaque_mi_quad_target(machine, addr, &target)
                || target > machine->mem_size
                || machine->mem_size - (size_t)target < 32) {
            ppc_trap(machine, "0x%llx: MI system call parameter block +%d "
                     "does not address a valid pointer",
                     (unsigned long long)site, k);
        }
        ppc_mark_unknown(machine, target, 32);
    }
    ppc_mark_unknown(machine, block, 24);
    clobber_volatile(machine);
    machine->pc = (site + 4) & PPC_MASK64;
}

/* ------------------------------------------------------------------ */
/* Conversion & 128-bit decimal helpers (thin ABI shims -> ibmi_dec)  */
/* ------------------------------------------------------------------ */

typedef PpcServiceRegOut PpcRegOut;

static int packed_digits(uint64_t packed, uint8_t digits[15], int *negative,
                         char *err, size_t err_size)
{
    if (ibmi_dec64_unpack_digits(packed, digits, negative) != IBMI_DEC_OK) {
        snprintf(err, err_size, "not valid packed decimal: 0x%016llx",
                 (unsigned long long)packed);
        return -1;
    }
    return 0;
}

static int encode_packed(int64_t value, uint64_t *packed, char *err,
                         size_t err_size)
{
    if (ibmi_dec64_from_i64(value, packed) != IBMI_DEC_OK) {
        snprintf(err, err_size, "%lld does not fit 15 digits",
                 (long long)value);
        return -1;
    }
    return 0;
}

static int compute_packed_to_binary(uint64_t input, PpcRegOut *out,
                                    size_t *n_out, char *err,
                                    size_t err_size)
{
    int64_t value = 0;
    if (ibmi_dec64_to_i64(input, &value) != IBMI_DEC_OK) {
        snprintf(err, err_size, "not valid packed decimal: 0x%016llx",
                 (unsigned long long)input);
        return -1;
    }
    out[0].reg = 3;
    out[0].value = (uint64_t)value;
    out[0].mask = 0;
    *n_out = 1;
    return 0;
}

static void run_packed_shift_service(PpcMachine *machine, const PpcStub *stub,
                                     const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t in_hi = machine->gpr[3];
    uint64_t in_lo = machine->gpr[4];
    int64_t shift = (int64_t)machine->gpr[5];
    uint8_t digits[15];
    int negative = 0;
    uint64_t out_hi;
    uint64_t out_lo;
    char err[256];
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0) {
        ppc_trap(machine, "packed-shift at 0x%llx: r3/r4/r5 holds unknown bits",
                 (unsigned long long)site);
    }
    if (shift != -10) {
        ppc_check_failure(machine, "packed-shift at 0x%llx: unmeasured shift "
                          "%lld", (unsigned long long)site, (long long)shift);
    }
    if ((in_hi >> 4) != 0 || (in_hi & 0xFULL) > 9u
            || packed_digits(in_lo, digits, &negative, err, sizeof(err)) != 0) {
        ppc_trap(machine, "packed-shift at 0x%llx: invalid packed decimal "
                 "r3=0x%llx r4=0x%llx", (unsigned long long)site,
                 (unsigned long long)in_hi, (unsigned long long)in_lo);
    }
    (void)negative;
    out_hi = ((in_hi & 0xFULL) << 40) | ((in_lo >> 24) & 0x000000FFFFFFFFFFULL);
    out_lo = ((in_lo & ~0xFULL) << 40) | (in_lo & 0xFULL);
    clobber_volatile(machine);
    machine->gpr[3] = out_hi;
    machine->partial[3] = 0;
    machine->gpr[4] = out_lo;
    machine->partial[4] = 0;
    machine->ca = 0;
    machine->pc = (site + 4u) & PPC_MASK64;
}

static void finish_packed128_pair(PpcMachine *machine, uint64_t site,
                                  IbmiDec128 res)
{
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, res.hi);
    machine->partial[3] = 0;
    ppc_set_reg(machine, 4, res.lo);
    machine->partial[4] = 0;
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_arith128_common(PpcMachine *machine, uint64_t site,
                                       IbmiDecArithOp op, const char *label)
{
    IbmiDec128 a, b, res;
    IbmiDecStatus st;
    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0) {
        ppc_trap(machine, "%s at 0x%llx: r3..r6 holds unknown bits",
                 label, (unsigned long long)site);
    }
    a.hi = machine->gpr[3];
    a.lo = machine->gpr[4];
    b.hi = machine->gpr[5];
    b.lo = machine->gpr[6];
    st = ibmi_dec128_arith(op, a, b, &res);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "%s at 0x%llx: %s",
                 label, (unsigned long long)site, ibmi_dec_status_name(st));
    }
    finish_packed128_pair(machine, site, res);
}

static void run_packed_mul64_service(PpcMachine *machine, const PpcStub *stub,
                                     const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    IbmiDec128 a, b, res;
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "packed-mul-64 at 0x%llx: r3/r4 holds unknown bits",
                 (unsigned long long)site);
    }
    a.hi = 0;
    a.lo = machine->gpr[3];
    b.hi = 0;
    b.lo = machine->gpr[4];
    st = ibmi_dec128_arith(IBMI_DEC_OP_MUL, a, b, &res);
    if (st != IBMI_DEC_OK || res.hi != 0) {
        ppc_trap(machine, "packed-mul-64 at 0x%llx: %s",
                 (unsigned long long)site,
                 st != IBMI_DEC_OK ? ibmi_dec_status_name(st) : "overflow");
    }
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, res.lo);
    machine->partial[3] = 0;
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_div64_service(PpcMachine *machine, const PpcStub *stub,
                                     const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    IbmiDec128 a, b, res;
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "packed-div-64 at 0x%llx: r3/r4 holds unknown bits",
                 (unsigned long long)site);
    }
    a.hi = 0;
    a.lo = machine->gpr[3];
    b.hi = 0;
    b.lo = machine->gpr[4];
    st = ibmi_dec128_arith(IBMI_DEC_OP_DIV, a, b, &res);
    if (st != IBMI_DEC_OK || res.hi != 0) {
        ppc_trap(machine, "packed-div-64 at 0x%llx: %s",
                 (unsigned long long)site,
                 st != IBMI_DEC_OK ? ibmi_dec_status_name(st) : "overflow");
    }
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, res.lo);
    machine->partial[3] = 0;
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_mul128_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    (void)service;
    run_packed_arith128_common(machine, stub->site, IBMI_DEC_OP_MUL,
                               "packed-mul-128");
}

static void run_packed_shift_digits128_service(PpcMachine *machine,
                                               const PpcStub *stub,
                                               const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    IbmiDec128 in, out;
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0) {
        ppc_trap(machine, "packed-shift-128 at 0x%llx: r3..r5 holds unknown bits",
                 (unsigned long long)site);
    }
    in.hi = machine->gpr[3];
    in.lo = machine->gpr[4];
    st = ibmi_dec128_shift_digits(in, (int64_t)machine->gpr[5], &out);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-shift-128 at 0x%llx: %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    finish_packed128_pair(machine, site, out);
}

static void run_packed_add128_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    (void)service;
    run_packed_arith128_common(machine, stub->site, IBMI_DEC_OP_ADD,
                               "packed-add-128");
}

static void run_packed_div128_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    (void)service;
    run_packed_arith128_common(machine, stub->site, IBMI_DEC_OP_DIV,
                               "packed-div-128");
}

static void finish_packed256_quad(PpcMachine *machine, uint64_t site,
                                  IbmiDec256 res)
{
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, res.w[0]);
    machine->partial[3] = 0;
    ppc_set_reg(machine, 4, res.w[1]);
    machine->partial[4] = 0;
    ppc_set_reg(machine, 5, res.w[2]);
    machine->partial[5] = 0;
    ppc_set_reg(machine, 6, res.w[3]);
    machine->partial[6] = 0;
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_shift_digits256_service(PpcMachine *machine,
                                               const PpcStub *stub,
                                               const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    IbmiDec256 in, out;
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0
            || machine->partial[7] != 0) {
        ppc_trap(machine, "packed-shift-256 at 0x%llx: r3..r7 holds unknown bits",
                 (unsigned long long)site);
    }
    in.w[0] = machine->gpr[3];
    in.w[1] = machine->gpr[4];
    in.w[2] = machine->gpr[5];
    in.w[3] = machine->gpr[6];
    st = ibmi_dec256_shift_digits(in, (int64_t)machine->gpr[7], &out);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-shift-256 at 0x%llx: %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    finish_packed256_quad(machine, site, out);
}

static void run_packed_div256_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    IbmiDec256 a, b, res;
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0
            || machine->partial[7] != 0 || machine->partial[8] != 0
            || machine->partial[9] != 0 || machine->partial[10] != 0) {
        ppc_trap(machine, "packed-div-256 at 0x%llx: r3..r10 holds unknown bits",
                 (unsigned long long)site);
    }
    a.w[0] = machine->gpr[3];
    a.w[1] = machine->gpr[4];
    a.w[2] = machine->gpr[5];
    a.w[3] = machine->gpr[6];
    b.w[0] = machine->gpr[7];
    b.w[1] = machine->gpr[8];
    b.w[2] = machine->gpr[9];
    b.w[3] = machine->gpr[10];
    st = ibmi_dec256_div(a, b, &res);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-div-256 at 0x%llx: %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    finish_packed256_quad(machine, site, res);
}

static void run_packed_add256_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint8_t a_buf[32], b_buf[32], out_buf[32];
    IbmiDec256 res;
    IbmiDecStatus st;
    int r, i;
    (void)service;

    for (r = 3; r <= 10; r++) {
        if (machine->partial[r] != 0) {
            ppc_trap(machine, "packed-add-256 at 0x%llx: r%d holds unknown bits",
                     (unsigned long long)site, r);
        }
    }
    for (i = 0; i < 4; i++) {
        uint64_t wa = machine->gpr[3 + i];
        uint64_t wb = machine->gpr[7 + i];
        int k;
        for (k = 0; k < 8; k++) {
            a_buf[i * 8 + k] = (uint8_t)(wa >> (56 - k * 8));
            b_buf[i * 8 + k] = (uint8_t)(wb >> (56 - k * 8));
        }
    }
    st = ibmi_dec_buf_addsub(a_buf, 63u, b_buf, 63u, 0, out_buf, 63u);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-add-256 at 0x%llx: %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    for (i = 0; i < 4; i++) {
        uint64_t w = 0u;
        int k;
        for (k = 0; k < 8; k++) {
            w = (w << 8) | out_buf[i * 8 + k];
        }
        res.w[i] = w;
    }
    finish_packed256_quad(machine, site, res);
}

static void read_packed_guest_buf(PpcMachine *machine, uint64_t site,
                                  const char *label, uint64_t addr,
                                  unsigned digits, uint8_t out[64])
{
    unsigned nbytes;
    if (digits == 0u || digits > 127u) {
        ppc_trap(machine, "%s at 0x%llx: invalid digit count %u",
                 label, (unsigned long long)site, digits);
    }
    nbytes = (digits / 2u) + 1u;
    if (addr > machine->mem_size || nbytes > machine->mem_size - addr) {
        ppc_trap(machine, "%s at 0x%llx: guest range 0x%llx+%u out of bounds",
                 label, (unsigned long long)site, (unsigned long long)addr,
                 nbytes);
    }
    if (ppc_mem_unknown_any(machine, addr, nbytes)) {
        ppc_trap(machine, "%s at 0x%llx: guest range 0x%llx+%u has unknown bytes",
                 label, (unsigned long long)site, (unsigned long long)addr,
                 nbytes);
    }
    memcpy(out, machine->mem + addr, nbytes);
}

static void run_packed_mul_mem_service(PpcMachine *machine, const PpcStub *stub,
                                       const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t a_addr, b_addr, dst_addr;
    unsigned a_digits, b_digits, dst_digits, dst_bytes;
    uint8_t a_buf[64], b_buf[64], dst_buf[64];
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0
            || machine->partial[7] != 0 || machine->partial[8] != 0) {
        ppc_trap(machine, "packed-mul-mem at 0x%llx: r3..r8 holds unknown bits",
                 (unsigned long long)site);
    }
    a_addr = machine->gpr[3];
    a_digits = (unsigned)machine->gpr[4];
    b_addr = machine->gpr[5];
    b_digits = (unsigned)machine->gpr[6];
    dst_addr = machine->gpr[7];
    dst_digits = (unsigned)machine->gpr[8];
    if (dst_digits == 0u || dst_digits > 127u) {
        ppc_trap(machine, "packed-mul-mem at 0x%llx: invalid dst digits %u",
                 (unsigned long long)site, dst_digits);
    }
    dst_bytes = (dst_digits / 2u) + 1u;
    if (dst_addr > machine->mem_size || dst_bytes > machine->mem_size - dst_addr) {
        ppc_trap(machine, "packed-mul-mem at 0x%llx: dst range out of bounds",
                 (unsigned long long)site);
    }
    read_packed_guest_buf(machine, site, "packed-mul-mem", a_addr, a_digits, a_buf);
    read_packed_guest_buf(machine, site, "packed-mul-mem", b_addr, b_digits, b_buf);
    st = ibmi_dec_buf_mul(a_buf, a_digits, b_buf, b_digits, dst_buf, dst_digits);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-mul-mem at 0x%llx: %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    ppc_write_bytes(machine, dst_addr, dst_buf, dst_bytes);
    clobber_volatile(machine);
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_shift_mem_service(PpcMachine *machine,
                                         const PpcStub *stub,
                                         const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t src_addr, dst_addr;
    unsigned src_digits, dst_digits, dst_bytes;
    int64_t right_digits;
    uint8_t src_buf[64], dst_buf[64];
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0
            || machine->partial[7] != 0) {
        ppc_trap(machine, "packed-shift-mem at 0x%llx: r3..r7 holds unknown bits",
                 (unsigned long long)site);
    }
    src_addr = machine->gpr[3];
    src_digits = (unsigned)machine->gpr[4];
    dst_addr = machine->gpr[5];
    dst_digits = (unsigned)machine->gpr[6];
    right_digits = (int64_t)machine->gpr[7];
    if (dst_digits == 0u || dst_digits > 127u) {
        ppc_trap(machine, "packed-shift-mem at 0x%llx: invalid dst digits %u",
                 (unsigned long long)site, dst_digits);
    }
    dst_bytes = (dst_digits / 2u) + 1u;
    if (dst_addr > machine->mem_size || dst_bytes > machine->mem_size - dst_addr) {
        ppc_trap(machine, "packed-shift-mem at 0x%llx: dst range out of bounds",
                 (unsigned long long)site);
    }
    read_packed_guest_buf(machine, site, "packed-shift-mem", src_addr, src_digits,
                          src_buf);
    st = ibmi_dec_buf_shift(src_buf, src_digits, dst_buf, dst_digits,
                            right_digits);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-shift-mem at 0x%llx: %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    ppc_write_bytes(machine, dst_addr, dst_buf, dst_bytes);
    clobber_volatile(machine);
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_copy_mem_service(PpcMachine *machine,
                                        const PpcStub *stub,
                                        const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t dst_addr, src_addr;
    unsigned dst_digits, src_digits, dst_bytes;
    uint8_t src_buf[64], dst_buf[64];
    int overflow = 0;
    IbmiDecStatus st;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0) {
        ppc_trap(machine, "packed-copy-mem at 0x%llx: r3..r6 holds unknown bits",
                 (unsigned long long)site);
    }
    dst_addr = machine->gpr[3];
    dst_digits = (unsigned)machine->gpr[4];
    src_addr = machine->gpr[5];
    src_digits = (unsigned)machine->gpr[6];
    if (dst_digits == 0u || dst_digits > 127u) {
        ppc_trap(machine, "packed-copy-mem at 0x%llx: invalid dst digits %u",
                 (unsigned long long)site, dst_digits);
    }
    dst_bytes = (dst_digits / 2u) + 1u;
    if (dst_addr > machine->mem_size || dst_bytes > machine->mem_size - dst_addr) {
        ppc_trap(machine, "packed-copy-mem at 0x%llx: dst range out of bounds",
                 (unsigned long long)site);
    }
    read_packed_guest_buf(machine, site, "packed-copy-mem", src_addr, src_digits,
                          src_buf);
    st = ibmi_dec_buf_copy(src_buf, src_digits, dst_buf, dst_digits, &overflow);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-copy-mem at 0x%llx: %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    ppc_write_bytes(machine, dst_addr, dst_buf, dst_bytes);
    clobber_volatile(machine);
    machine->ca = overflow ? 1 : 0;
    machine->xer_unknown &= (uint16_t)~(1u << (34 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_to_binary128_service(PpcMachine *machine,
                                            const PpcStub *stub,
                                            const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    IbmiDec128 in;
    int64_t value = 0;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "packed-to-binary-128 at 0x%llx: r3/r4 holds unknown "
                 "bits", (unsigned long long)site);
    }
    in.hi = machine->gpr[3];
    in.lo = machine->gpr[4];
    if (ibmi_dec128_to_i64(in, &value) != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-to-binary-128 at 0x%llx: invalid or "
                 "overflowing packed decimal", (unsigned long long)site);
    }
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, (uint64_t)value);
    machine->partial[3] = 0;
    machine->ca = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_to_unsigned_service(PpcMachine *machine,
                                           const PpcStub *stub,
                                           const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t in = machine->gpr[3];
    uint64_t value = 0;
    int negative = 0;
    (void)service;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "packed-to-unsigned-r3 at 0x%llx: r3 holds unknown bits",
                 (unsigned long long)site);
    }
    if (ibmi_dec64_to_u64(in, &value, &negative) != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-to-unsigned-r3 at 0x%llx: not valid packed "
                 "decimal: 0x%016llx", (unsigned long long)site,
                 (unsigned long long)in);
    }
    capture_call(machine, "helper_0x4B800143", &in, 1, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, value);
    machine->partial[3] = 0;
    machine->ca = (negative && value != 0u) ? 1 : 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static int compute_binary_to_packed(uint64_t input, PpcRegOut *out,
                                    size_t *n_out, char *err,
                                    size_t err_size)
{
    uint64_t packed;
    if (encode_packed((int64_t)input, &packed, err, err_size) != 0) {
        return -1;
    }
    out[0].reg = 3;
    out[0].value = packed;
    out[0].mask = 0;
    *n_out = 1;
    return 0;
}

static int compute_unsigned_to_packed(uint64_t input, PpcRegOut *out,
                                      size_t *n_out, char *err,
                                      size_t err_size)
{
    uint64_t packed = 0;
    if (ibmi_dec64_from_u64(input, &packed) != IBMI_DEC_OK) {
        snprintf(err, err_size, "%llu does not fit 15 digits",
                 (unsigned long long)input);
        return -1;
    }
    out[0].reg = 3;
    out[0].value = packed;
    out[0].mask = 0;
    *n_out = 1;
    return 0;
}

static int compute_packed_to_zoned(uint64_t input, PpcRegOut *out,
                                   size_t *n_out, char *err,
                                   size_t err_size)
{
    uint8_t zoned[15];
    uint64_t hi7 = 0;
    uint64_t low8 = 0;
    int i;
    if (ibmi_dec64_to_zoned15(input, zoned) != IBMI_DEC_OK) {
        snprintf(err, err_size, "not valid packed decimal: 0x%016llx",
                 (unsigned long long)input);
        return -1;
    }
    for (i = 0; i < 7; i++) {
        hi7 = (hi7 << 8) | zoned[i];
    }
    for (i = 7; i < 15; i++) {
        low8 = (low8 << 8) | zoned[i];
    }
    out[0].reg = 3;
    out[0].value = hi7;
    out[0].mask = 0xFF00000000000000ULL;
    out[1].reg = 4;
    out[1].value = low8;
    out[1].mask = 0;
    *n_out = 2;
    return 0;
}

static int compute_binary_to_packed_r4(uint64_t input, PpcRegOut *out,
                                       size_t *n_out, char *err,
                                       size_t err_size)
{
    uint64_t packed;
    if (encode_packed((int64_t)input, &packed, err, err_size) != 0) {
        /* Native status for an unmeasured overflow: both results unknown. */
        out[0].reg = 3;
        out[0].value = 0;
        out[0].mask = PPC_MASK64;
        out[1].reg = 4;
        out[1].value = 0;
        out[1].mask = PPC_MASK64;
        *n_out = 2;
        return 0;
    }
    out[0].reg = 3;
    out[0].value = 0;
    out[0].mask = 0;
    out[1].reg = 4;
    out[1].value = packed;
    out[1].mask = 0;
    *n_out = 2;
    return 0;
}

static void run_zoned_to_packed_service(PpcMachine *machine,
                                        const PpcStub *stub,
                                        const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t hi = machine->gpr[3];
    uint64_t lo = machine->gpr[4];
    uint64_t packed = 0;
    uint64_t args[2] = {hi, lo};
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "zoned-to-packed at 0x%llx: r3/r4 holds unknown bits",
                 (unsigned long long)site);
    }
    if (ibmi_dec_zoned15_to_dec64(hi, lo, &packed) != IBMI_DEC_OK) {
        ppc_trap(machine, "zoned-to-packed at 0x%llx: invalid zoned byte",
                 (unsigned long long)site);
    }
    capture_call(machine, "helper_0x4B800243", args, 2, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, packed);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_zoned_to_packed128_service(PpcMachine *machine,
                                           const PpcStub *stub,
                                           const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t regs[4];
    uint8_t z[32];
    IbmiDec128 out;
    int r, b;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0) {
        ppc_trap(machine, "zoned-to-packed-128 at 0x%llx: r3..r6 holds unknown bits",
                 (unsigned long long)site);
    }
    for (r = 0; r < 4; r++) {
        regs[r] = machine->gpr[3 + r];
        for (b = 0; b < 8; b++) {
            z[r * 8 + b] = (uint8_t)((regs[r] >> ((7 - b) * 8)) & 0xFFu);
        }
    }
    if (ibmi_dec_zoned31_to_dec128(z, &out) != IBMI_DEC_OK) {
        ppc_trap(machine, "zoned-to-packed-128 at 0x%llx: invalid zoned byte",
                 (unsigned long long)site);
    }
    capture_call(machine, "helper_0x4B800253", regs, 4, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, out.hi);
    ppc_set_reg(machine, 4, out.lo);
    machine->partial[3] = 0;
    machine->partial[4] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_to_zoned128_service(PpcMachine *machine,
                                           const PpcStub *stub,
                                           const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    IbmiDec128 in;
    uint64_t args[2];
    uint8_t zoned[31];
    uint64_t r3 = 0, r4 = 0, r5 = 0, r6 = 0;
    int i;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "packed-to-zoned-128 at 0x%llx: r3/r4 holds unknown "
                 "bits", (unsigned long long)site);
    }
    in.hi = machine->gpr[3];
    in.lo = machine->gpr[4];
    args[0] = in.hi;
    args[1] = in.lo;
    if (ibmi_dec128_to_zoned31(in, zoned) != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-to-zoned-128 at 0x%llx: invalid packed decimal",
                 (unsigned long long)site);
    }
    for (i = 0; i < 7; i++) r3 = (r3 << 8) | zoned[i];
    for (i = 7; i < 15; i++) r4 = (r4 << 8) | zoned[i];
    for (i = 15; i < 23; i++) r5 = (r5 << 8) | zoned[i];
    for (i = 23; i < 31; i++) r6 = (r6 << 8) | zoned[i];

    capture_call(machine, "helper_0x4B800193", args, 2, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, r3);
    ppc_set_reg(machine, 4, r4);
    ppc_set_reg(machine, 5, r5);
    ppc_set_reg(machine, 6, r6);
    machine->partial[3] = 0;
    machine->partial[4] = 0;
    machine->partial[5] = 0;
    machine->partial[6] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_c_printf_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_qrnx_dsply_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_qrnx_time_dtz_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_qrnx_get_dec_num_service(PpcMachine *machine, const PpcStub *stub,
                                         const PpcServiceDesc *service);
static void run_mi_edit_service(PpcMachine *machine, const PpcStub *stub,
                                const PpcServiceDesc *service);
static void run_packed_cmp128_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_packed_div_mem_service(PpcMachine *machine, const PpcStub *stub,
                                       const PpcServiceDesc *service);
static void run_packed_add192_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_packed_sub192_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_packed_div192_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_packed_shift192_service(PpcMachine *machine, const PpcStub *stub,
                                        const PpcServiceDesc *service);
static void run_mem_fill_byte_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_qrnx_ed_x_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service);

static void run_conversion_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_curruser_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_cl_command_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_cl_message_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_db_open(PpcMachine *machine, const PpcStub *stub,
                        const PpcServiceDesc *service);
static void run_db_setgt(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_db_setposn(PpcMachine *machine, const PpcStub *stub,
                           const PpcServiceDesc *service);
static void run_db_readp(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_db_chain(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_db_read(PpcMachine *machine, const PpcStub *stub,
                        const PpcServiceDesc *service);
static void run_db_reade(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_db_write(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_db_update(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service);
static void run_db_delete(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service);
static void run_db_unlock(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service);
static void run_db_feod(PpcMachine *machine, const PpcStub *stub,
                        const PpcServiceDesc *service);
static void run_ws_write(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_ws_exfmt(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_ws_readc(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_ws_update(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service);
static void run_ws_chain(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_qmhsndpm_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_qmhrmvpm_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_qmhrcvpm_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_db_close(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service);
static void run_data_area(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service);
static void run_quscrtus_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_qusptrus_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_resolve_pointer_service(PpcMachine *machine,
                                        const PpcStub *stub,
                                        const PpcServiceDesc *service);
static void run_dt_cvt_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service);
static void run_dt_chk_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service);
static void run_dt_inc_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service);
static void run_dt_dec_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service);
static void run_dt_ext_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service);
static void run_dt_sub_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service);
static void run_dt_cmp_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service);
static void run_assoc_ccsid_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service);
static void run_conv_setup_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_conv_close_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_assign_gen_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_cee4rage_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_c_runtime_init_service(PpcMachine *machine, const PpcStub *stub,
                                       const PpcServiceDesc *service);
static void run_c_alloc_service(PpcMachine *machine, const PpcStub *stub,
                                const PpcServiceDesc *service);
static void run_c_pgm_name_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_c_memcpy_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_c_main_420_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);
static void run_c_actgrp_rc_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service);
static void run_sql_job_ccsid_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_opm_act_attrs_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_opm_zero_fill_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service);
static void run_opm_pco_ptr_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service);
static void run_qrgxinit_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service);
static void run_opm_dm_open_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service);
static void run_opm_dm_close_service(PpcMachine *machine, const PpcStub *stub,
                                     const PpcServiceDesc *service);
static void run_opm_dm_io_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service);
static void run_qrnx_xlate_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service);

/* A site selector of 0 is every recorded SCV site: the caller row, not the
 * service descriptor, selects the data-area operation. */
#define PPC_SERVICE_ANY_SITE 0u

static const PpcServiceDesc service_descriptors[] = {
    {"packed-to-binary-r3", "fixed-helper", PPC_STUB_CONVERSION_HELPER,
     0x4B800103u, "packed-decimal-r3-v1", "signed-i64-r3-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written",
     "unknown r3 or invalid packed decimal traps before guest outputs",
     compute_packed_to_binary, run_conversion_service, NULL, NULL},
    {"packed-shift", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8002D3u,
     "packed-pair-shift-v1", "packed-pair-shift-v1",
     (1u << 3) | (1u << 4) | (1u << 5), (1u << 3) | (1u << 4),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; scales (r3,r4) by 10^(-r5) digits",
     "unknown r3..r5, unmeasured shift != -10, invalid BCD, or overflow traps",
     NULL, run_packed_shift_service, NULL, NULL},
    {"packed-div-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800493u,
     "packed-pair-div-v1", "packed-pair-r3-r4-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), (1u << 3) | (1u << 4),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; computes (r3:r4)/(r5:r6), clears OV",
     "unknown r3..r6, invalid BCD, or divide-by-zero traps before outputs",
     NULL, run_packed_div128_service, NULL, NULL},
    {"packed-mul-64", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800503u,
     "packed-r3-r4-mul-v1", "packed-decimal-r3-v1",
     (1u << 3) | (1u << 4), 1u << 3,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; computes r3*r4 (15-digit packed), clears OV",
     "unknown r3/r4, invalid BCD, or 15-digit overflow traps before outputs",
     NULL, run_packed_mul64_service, NULL, NULL},
    {"packed-div-64", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8005B3u,
     "packed-r3-r4-div-v1", "packed-decimal-r3-v1",
     (1u << 3) | (1u << 4), 1u << 3,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; computes r3/r4 (15-digit packed), clears OV",
     "unknown r3/r4, invalid BCD, div-by-zero, or 15-digit overflow traps before outputs",
     NULL, run_packed_div64_service, NULL, NULL},
    {"packed-mul-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800513u,
     "packed-pair-mul-v1", "packed-pair-r3-r4-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), (1u << 3) | (1u << 4),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; computes (r3:r4)*(r5:r6), clears OV",
     "unknown r3..r6, invalid BCD, or 31-digit overflow traps before outputs",
     NULL, run_packed_mul128_service, NULL, NULL},
    {"packed-shift-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8004D3u,
     "packed-pair-shift-r5-v1", "packed-pair-r3-r4-v1",
     (1u << 3) | (1u << 4) | (1u << 5), (1u << 3) | (1u << 4),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; shifts (r3:r4) by r5 decimal digits",
     "unknown r3..r5, invalid BCD, or 31-digit overflow traps before outputs",
     NULL, run_packed_shift_digits128_service, NULL, NULL},
    {"packed-add-256", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8003B3u,
     "packed-quad-add-v1", "packed-quad-r3-r6-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8)
     | (1u << 9) | (1u << 10),
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; computes (r3:r6)+(r7:r10), clears OV",
     "unknown r3..r10, invalid BCD, or 63-digit overflow traps before outputs",
     NULL, run_packed_add256_service, NULL, NULL},
    {"packed-div-256", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8004B3u,
     "packed-quad-div-v1", "packed-quad-r3-r6-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8)
     | (1u << 9) | (1u << 10),
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; computes (r3:r6)/(r7:r10), clears OV",
     "unknown r3..r10, invalid BCD, or divide-by-zero traps before outputs",
     NULL, run_packed_div256_service, NULL, NULL},
    {"packed-shift-256", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8004F3u,
     "packed-quad-shift-r7-v1", "packed-quad-r3-r6-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7),
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; shifts (r3:r6) by r7 decimal digits",
     "unknown r3..r7, invalid BCD, or 63-digit overflow traps before outputs",
     NULL, run_packed_shift_digits256_service, NULL, NULL},
    {"packed-mul-mem", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B801CE3u,
     "packed-mem-mul-v1", "packed-mem-write-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8), 0u,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes r8-digit packed product of (r3,r4)*(r5,r6) into guest r7",
     "unknown r3..r8, invalid BCD, out-of-bounds, or overflow traps",
     NULL, run_packed_mul_mem_service, NULL, NULL},
    {"packed-shift-mem", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B801CC3u,
     "packed-mem-shift-v1", "packed-mem-write-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7), 0u,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes r6-digit packed shift of (r3,r4) by r7 digits into guest r5",
     "unknown r3..r7, invalid BCD, out-of-bounds, or overflow traps",
     NULL, run_packed_shift_mem_service, NULL, NULL},
    {"packed-copy-mem", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B801C83u,
     "packed-mem-copy-v1", "packed-mem-write-ca-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), 0u,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes r4-digit packed copy of (r5,r6) into guest r3, sets CA on truncation",
     "unknown r3..r6, invalid BCD, or out-of-bounds traps",
     NULL, run_packed_copy_mem_service, NULL, NULL},
    {"packed-add-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B801183u,
     "packed-pair-add-v1", "packed-pair-r3-r4-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), (1u << 3) | (1u << 4),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; computes (r3:r4)+(r5:r6), clears OV",
     "unknown r3..r6, invalid BCD, or 31-digit overflow traps before outputs",
     NULL, run_packed_add128_service, NULL, NULL},
    {"packed-to-binary-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800113u,
     "packed-pair-r3-r4-v1", "signed-i64-r3-v1",
     (1u << 3) | (1u << 4), 1u << 3,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; converts (r3:r4) to i64 in r3, clears CA",
     "unknown r3/r4, invalid BCD, or i64 overflow traps before outputs",
     NULL, run_packed_to_binary128_service, NULL, NULL},
    {"packed-to-unsigned-r3", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800143u,
     "packed-decimal-r3-v1", "unsigned-u64-r3-v1",
     1u << 3, 1u << 3,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; converts r3 packed to u64 in r3, sets CA if negative",
     "unknown r3 or invalid BCD traps before outputs",
     NULL, run_packed_to_unsigned_service, NULL, NULL},
    {"binary-to-packed-r3", "fixed-helper", PPC_STUB_CONVERSION_HELPER,
     0x4B8001C3u, "signed-i64-r3-v1", "packed-decimal-r3-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written",
     "unknown r3 traps; >15 digits traps before guest outputs",
     compute_binary_to_packed, run_conversion_service, NULL, NULL},
    {"unsigned-to-packed-r3", "fixed-helper", PPC_STUB_CONVERSION_HELPER,
     0x4B800203u, "unsigned-u64-r3-v1", "packed-decimal-r3-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written",
     "unknown r3 traps; >15 digits traps before guest outputs",
     compute_unsigned_to_packed, run_conversion_service, NULL, NULL},
    {"packed-to-zoned-r3", "fixed-helper", PPC_STUB_CONVERSION_HELPER,
     0x4B800183u, "packed-decimal-r3-v1", "zoned-r3-low16-r4-u64-v1",
     1u << 3, (1u << 3) | (1u << 4), 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written",
     "unknown r3 or invalid packed decimal traps before guest outputs",
     compute_packed_to_zoned, run_conversion_service, NULL, NULL},
    {"packed-to-zoned-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER,
     0x4B800193u, "packed-pair-r3-r4-v1", "zoned-quad-r3-r6-v1",
     (1u << 3) | (1u << 4), (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; unpacks (r3:r4) 31-digit packed into r3..r6",
     "unknown r3/r4 or invalid packed decimal traps before guest outputs",
     NULL, run_packed_to_zoned128_service, NULL, NULL},
    {"zoned-to-packed-r3", "boundary-helper", PPC_STUB_BOUNDARY_HELPER,
     0x4B800243u, "zoned-pair-r3-r4-v1", "packed-decimal-r3-v1",
     (1u << 3) | (1u << 4), 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; packs 15-byte zoned (r3:r4) into r3",
     "unknown r3/r4 or invalid zoned digit traps before guest outputs",
     NULL, run_zoned_to_packed_service, NULL, NULL},
    {"zoned-to-packed-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER,
     0x4B800253u, "zoned-quad-r3-r6-v1", "packed-pair-r3-r4-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), (1u << 3) | (1u << 4),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; packs 31-byte zoned (r3..r6) into r3:r4",
     "unknown r3..r6 or invalid zoned digit traps before guest outputs",
     NULL, run_zoned_to_packed128_service, NULL, NULL},
    {"binary-to-packed-r4", "fixed-helper", PPC_STUB_CONVERSION_HELPER,
     0x4B8001D3u, "signed-i64-r3-v1", "status-r3-packed-r4-v1",
     1u << 3, (1u << 3) | (1u << 4), 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written",
     "unknown r3 traps; overflow leaves r3 and r4 fully unknown",
     compute_binary_to_packed_r4, run_conversion_service, NULL, NULL},
    /* Runtime import QSYS/QRNXIE, caller contract in
     * .work/task137/contracts.md.  The caller reads no return register: it
     * reads the 10-byte result from the tagged quad at descriptor +32. */
    {"curruser", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "descriptor-plus32-output-10-v1", "cp037-user-10-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes 10 result bytes at the descriptor +32 pointer; no tags set",
     "no job user traps; >10 characters traps; unknown descriptor or "
     "output pointer traps before any write",
     NULL, run_curruser_service, "_QRNX_GET_CURRUSER", NULL},
    /* CL command transport.  The CL compiler lowers each source command
     * to one scv 0x440000E1 whose caller block (r4) holds the system
     * pointer to the command descriptor.  ibmi_name.c resolves that
     * pointer to an object identity; the handlers are one table in
     * ibmi_cl.c. */
    {"cl-command", "runtime-import", PPC_STUB_UNKNOWN_RESULT_SCV, 0x440000E1u,
     "r4-system-pointer-v1", "cl-command-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no caller feedback, r3 or XER byte is written",
     "no job, unknown r4, unknown block bytes, unmodelled command or "
     "unmeasured feedback stops",
     NULL, run_cl_command_service, NULL, NULL},
    /* QCL message/exception service: the compiled program's MONMSG handler
     * transfer is not evidenced, so reaching the service is a named stop. */
    {"cl-message", "runtime-import", PPC_STUB_UNKNOWN_RESULT_SCV, 0x44000061u,
     "cl-message-v1", "cl-message-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "nothing is written",
     "always stops: exception transfer not modelled",
     NULL, run_cl_message_service, NULL, NULL},
    /* ORD900 caller contracts in .work/task150/report.md: the caller reads
     * the status dword, the ORID work field and the EOF byte, and nothing
     * else.  Status rows are the post-call values the 901/902/903/905
     * dumps show at FCB+0xB4.  The caller-byte and output rows below are
     * data; the handlers address every byte from the call argument
     * (descriptor +32 is the FCB) and never from a program static base or
     * PC. */
    {"db-open", "runtime-import", PPC_STUB_RECORDING_CALL, 0,
     "ord900-open-byte-v1", "file-open-byte-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes only the caller-read output rows (status, open byte, the "
     "data-area descriptor at OPEN); no tags",
     "missing file row, format/key mismatch, unknown descriptor or closed "
     "file stops before any write",
     NULL, run_db_open, "_QRNX_OPEN", NULL},
    {"db-setgt-high", "runtime-import", PPC_STUB_RECORDING_CALL, 0,
     "ord900-anchor-v1", "file-cursor-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), 0,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "moves the store cursor and writes the measured status row",
     "missing file row, unopened file, unsupported SETGT variant, unknown "
     "descriptor operand or store error stops; no status guess",
     NULL, run_db_setgt, "_QRNX_DB_SETLL", NULL},
    {"db-setposn", "runtime-import", PPC_STUB_RECORDING_CALL, 0,
     "db-setposn-v1", "file-cursor-v1",
     (1u << 3) | (1u << 4), 0,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "positions store at *START (r4=0xF0) or *END (r4=0xF1) and writes status",
     "unknown descriptor/r4, unopened file, unsupported selector, or store error stops",
     NULL, run_db_setposn, "_QRNX_DB_SETPOSN", NULL},
    {"db-readp", "runtime-import", PPC_STUB_RECORDING_CALL, 0,
     "ord900-readp-v1", "readp-orid-eof-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the measured status row, the EOF byte and (on a found record "
     "only) the ORID work field; no tags",
     "non-BOF store error, short record or wrong record buffer stops; "
     "no guessed status, EOF byte or ORID",
     NULL, run_db_readp, "_QRNX_DB_READP", NULL},
    {"db-close", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ord900-close-v1", "file-close-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "marks the job file closed and writes the measured status row; "
     "job store closes at teardown",
     "missing file row or unknown descriptor stops before any write",
     NULL, run_db_close, "_QRNX_CLOSE", NULL},
    {"db-chain", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-keyed-chain-v1", "file-chain-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "reads keyed record into F+48 double-indirection buffer and updates "
     "status, format name and %FOUND byte",
     "missing file row, closed file, bad key, bad operand or store error "
     "stops before any write",
     NULL, run_db_chain, "_QRNX_DB_CHAIN", NULL},
    {"db-reade", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-keyed-reade-v1", "file-reade-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), 0,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "reads next equal-key record into F+48 buffer and updates status, "
     "format name and %EOF byte",
     "missing file row, closed file, bad key, bad operand or store error "
     "stops before any write",
     NULL, run_db_reade, "_QRNX_DB_READE", NULL},
    {"db-read", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-seq-read-v1", "file-read-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "reads next sequential record into F+48 buffer and updates status, "
     "format name and %EOF byte",
     "missing file row, closed file, bad operand or store error "
     "stops before any write",
     NULL, run_db_read, "_QRNX_DB_READ", NULL},
    {"db-write", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-write-v1", "file-write-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes F+64 output buffer to disk store and writes FCB status (0 or 1021)",
     "missing/closed/read-only file, bad format/buffer or store error stops "
     "before any write",
     NULL, run_db_write, "_QRNX_DB_WRITE", NULL},
    {"db-update", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-update-v1", "file-update-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "updates current record from F+48 input buffer and writes FCB status "
     "(0 or 1021)",
     "missing/closed/read-only file, bad format/buffer or store error stops "
     "before any write",
     NULL, run_db_update, "_QRNX_DB_UPDATE", NULL},
    {"db-delete", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-delete-v1", "file-delete-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "deletes keyed record and writes FCB status (0 or 12) and %FOUND byte",
     "missing/closed/read-only file, bad key/format or store error stops "
     "before any write",
     NULL, run_db_delete, "_QRNX_DB_DELETE", NULL},
    {"db-unlock", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-unlock-v1", "file-unlock-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "releases current record lock on open disk file and writes FCB status 0",
     "missing or closed file stops before any write",
     NULL, run_db_unlock, "_QRNX_DB_UNLOCK", NULL},
    {"db-feod", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "db-feod-v1", "file-feod-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "flushes open disk file and writes FCB status 0",
     "missing or closed file stops before any write",
     NULL, run_db_feod, "_QRNX_FEOD", NULL},
    {"ws-write", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ws-format-write-v1", "workstation-write-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "syncs INDDS and F+64 output buffer to the DSPF session (including SFL "
     "RRN at F+0x1CC when F+0x1E1=0xF1) and writes INFDS WRITE status",
     "missing file row, closed DSPF, unknown format, bad buffer or script "
     "error stops before any write",
     NULL, run_ws_write, "_QRNX_WS_WRITE", NULL},
    {"ws-exfmt", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ws-format-exfmt-v1", "workstation-exfmt-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes output format, consumes next scripted EXFMT input, writes F+48 "
     "buffer, KA..KY index, INFDS AID/LRRN and response indicators into INDDS",
     "missing file row, closed DSPF, missing/exhausted script, unknown format "
     "or bad buffer stops before any write",
     NULL, run_ws_exfmt, "_QRNX_WS_EXFMT", NULL},
    {"ws-readc", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ws-sfl-readc-v1", "workstation-readc-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "reads next changed SFL row into F+48 buffer and updates F+0x1CC RRN, "
     "F+0x24E EOF, INDDS, INFDS and FCB status",
     "missing file row, closed DSPF, unknown format or bad buffer stops "
     "before any write",
     NULL, run_ws_readc, "_QRNX_WS_READC", NULL},
    {"ws-update", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ws-sfl-update-v1", "workstation-update-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "updates SFL row from F+64 output buffer and INDDS and writes INFDS "
     "UPDAT status",
     "missing file row, closed DSPF, unknown format or bad buffer stops "
     "before any write",
     NULL, run_ws_update, "_QRNX_WS_UPDATE", NULL},
    {"ws-chain", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ws-sfl-chain-v1", "workstation-chain-v1",
     (1u << 3) | (1u << 4), 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "reads SFL row by 1-based RRN in r4 into F+48 buffer and writes F+0x1CC "
     "RRN, %FOUND and FCB status (0 or 12)",
     "missing file row, closed DSPF, unknown format or bad buffer stops "
     "before any write",
     NULL, run_ws_chain, "_QRNX_WS_CHAIN", NULL},
    {"qmhsndpm", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-9-qmhsndpm-v1", "job-message-send-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "enqueues message into job message queue, writes 4B key and clears error "
     "code bytes_available",
     "unknown parameter block or invalid arguments trap before any write",
     NULL, run_qmhsndpm_service, NULL, "QMHSNDPM"},
    {"qmhrmvpm", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-5-qmhrmvpm-v1", "job-message-remove-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "removes matching messages from job message queue and clears error code",
     "unknown parameter block or invalid arguments trap before any write",
     NULL, run_qmhrmvpm_service, NULL, "QMHRMVPM"},
    {"qmhrcvpm", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-10-qmhrcvpm-v1", "job-message-receive-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "receives matching message into RCVM0100/RCVM0200 buffer and clears error",
     "unknown parameter block or invalid arguments trap before any write",
     NULL, run_qmhrcvpm_service, NULL, "QMHRCVPM"},
    {"data-area", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "data-area-argument-v1", "data-area-operation-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "QRNXIOU data-area operations decoded from desc_b+20 (0=IN writes the "
     "evidenced five-byte prefix, packed field and lock byte and invalidates "
     "resolved name/library; 3=OUT updates the run data-area row and "
     "invalidates lock byte; 5=UNLOCK/TERM cleanup); no tags",
     "unsupported QRNXIOU opcode, unknown block, pointer, name, qualifier "
     "or type, missing table row, or an invalid packed value stops before "
     "any write",
     NULL, run_data_area, NULL, "QRNXIOU"},
    /* scv 0x44000141 (selector 242) resolve system pointer.  The caller
     * template is object data, not a program PC. */
    {"resolve-pointer", "scv-site", PPC_STUB_UNKNOWN_RESULT_SCV, 0x44000141u,
     "resolve-template-32-v1", "system-pointer-handle-16-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes a 16-byte emulator-owned system pointer at r3 and sets its tag "
     "when r10 is 242; r10 300 takes the proven unknown-result size",
     "unknown or non-242/300 selector, unknown receiver or template, "
     "unsupported type, QSQROUTE without *LIB QSYS in r5, or a name missing "
     "from the object table stops before any write",
     NULL, run_resolve_pointer_service, NULL, NULL},
    /* scv 0x440000E1 program call whose r4 system pointer names QUSCRTUS.
     * Dispatch is the object identity, never the caller's program counter. */
    {"quscrtus", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-8-quscrtus-v1", "user-space-create-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the created contents and error-code bytes_available; no tags",
     "unknown parameter block or pointers, unsupported attributes, replace "
     "value or size, missing arena, duplicate name with *NO and a full table "
     "stop before any guest write",
     NULL, run_quscrtus_service, NULL, "QUSCRTUS"},
    {"qusptrus", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-2-qusptrus-v1", "user-space-pointer-16-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the 16-byte 0x80-tagged pointer at argument 2 and sets its tag",
     "unknown parameter block or pointers, absent arena or table entry trap "
     "before any write",
     NULL, run_qusptrus_service, NULL, "QUSPTRUS"},
    {"dt-cvt", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "dt-cvt-block-v1", "date-format-output-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes only the destination field bytes; no tags are set",
     "unknown block, descriptor, pointer, format, options or data bytes, "
     "nonzero descriptor bytes +9..+15, an invalid date, or a format pair "
     "with no recorded occurrence stops before any write",
     NULL, run_dt_cvt_service, "_QRNX_DT_CVT", NULL},
    {"dt-chk", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "dt-chk-block-v1", "status-code-8-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the 8-byte status block (0 = valid, 112 = invalid date/time); no tags are set",
     "unknown block, descriptor, pointer, format or data bytes, or an "
     "unsupported format stops before any write",
     NULL, run_dt_chk_service, "_QRNX_DT_CHK", NULL},
    {"dt-inc", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "dt-inc-block-v1", "date-format-output-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the adjusted 10-byte ISO date at the destination descriptor "
     "data pointer; no tags are set",
     "unknown block, descriptor, pointer, options, date or packed duration "
     "bytes, unsupported format or duration unit (not DAYS/MONTHS/YEARS), "
     "invalid packed decimal, or out-of-range result year stops before any write",
     NULL, run_dt_inc_service, "_QRNX_DT_INC", NULL},
    {"dt-dec", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "dt-dec-block-v1", "date-format-output-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the decremented 10-byte ISO date at the destination descriptor "
     "data pointer; no tags are set",
     "unknown block, descriptor, pointer, options, date or packed duration "
     "bytes, unsupported format or duration unit (not DAYS/MONTHS/YEARS), "
     "invalid packed decimal, or out-of-range result year stops before any write",
     NULL, run_dt_dec_service, "_QRNX_DT_DEC", NULL},
    {"dt-ext", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "dt-ext-block-v1", "date-extract-output-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the extracted EBCDIC digits or 15P0 packed value at the "
     "destination descriptor data pointer; no tags are set",
     "unknown block, descriptor, pointer, options or date bytes, unsupported "
     "format/unit/target type, or invalid date stops before any write",
     NULL, run_dt_ext_service, "_QRNX_DT_EXT", NULL},
    {"dt-sub", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "dt-sub-block-v1", "date-diff-packed15-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the signed 15P0 packed date difference at the destination "
     "descriptor data pointer; no tags are set",
     "unknown block, descriptor, pointer, options or date bytes, unsupported "
     "format/unit/target type, or invalid date stops before any write",
     NULL, run_dt_sub_service, "_QRNX_DT_SUB", NULL},
    {"dt-cmp", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "dt-cmp-block-v1", "date-cmp-r3-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "compares two date/time/timestamp descriptors and returns -1, 0, or 1 "
     "in r3; writes no guest memory",
     "unknown block, descriptor, pointer, options or date bytes, unsupported "
     "format, or invalid date stops before return",
     NULL, run_dt_cmp_service, "_QRNX_DT_CMP", NULL},
    {"assoc-ccsid", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ccsid-273-lookup-v1", "status-r3-zero-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "returns 0 in r3; writes no guest memory",
     "unknown r3..r5 or non-evidenced CCSID/flag stops before return",
     NULL, run_assoc_ccsid_service, "_QRNX_GET_ASSOC_CCSID", NULL},
    {"conv-setup", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "conv-setup-block48-52-v1", "conv-entry-52-and-r3-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), 1u << 3,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes the 52-byte conversion entry at block+48 and sets r3=0; no tags",
     "unknown block, pointer, entry bytes or unsupported CCSID stops before "
     "any write",
     NULL, run_conv_setup_service, "_QRNX_CONV_SETUP", NULL},
    {"conv-close", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "conv-close-block32-52-v1", "conv-entry-zero-52-v1",
     (1u << 3) | (1u << 4), 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "zeroes the 52-byte conversion entry at block+32; no tags",
     "unknown block, pointer, count flag or short target stops before any write",
     NULL, run_conv_close_service, "_QRNX_CONV_CLOSE", NULL},
    {"assign-gen", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "assign-gen-block-v1", "assign-gen-dst-rc-trunc-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6), 0,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "copies/pads source bytes into dst and writes int32 rc/trunc statuses; "
     "no tags",
     "unknown block, lengths, pointers or non-single-byte CCSID entry stops "
     "before any write",
     NULL, run_assign_gen_service, "_QRNX_ASSIGN_GEN", NULL},
    {"cee4rage", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "cee4rage-proc-fc-v1", "cee-register-exit-v1",
     1u << 3, 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "validates the exit procedure pointer and omitted/optional feedback; "
     "writes CEE0000 (zeros) only when feedback pointer is supplied",
     "unknown block, invalid 0xA1 procedure pointer or unknown feedback bytes "
     "stops before any write",
     NULL, run_cee4rage_service, "CEE4RAGE", NULL},
    /* scv 0x440000E1 program call whose r4 system pointer names QSQROUTE.
     * Dispatch is the object identity, never the caller's program counter.
     * 1-arg callers pass QSQNOTCA (ART801) or SQLCA with SQLERRD[5] stmt
     * number bound to the object's SQL associated space (ADDART); 2-arg
     * callers (ORD201/FARTICLE/FCUSTOMER) pass SQLCA and SQL_ blocks. */
    {"qsqroute", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-1-qsqroute-v1", "sqlca-and-host-output-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "1-arg QSQNOTCA or bound SQLCA calls execute static SQL (unbound stops); "
     "2-arg SQL calls write SQLCA and SQL_ status/host bytes",
     "unknown parameter block, wrong count, identity other than QSQROUTE, "
     "unbound statement, malformed SQLCA/SQL_ or missing job files stops "
     "before any write",
     NULL, ppc_sql_run_qsqroute_service, NULL, "QSQROUTE"},
    {"qsqlclse", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-2-qsqlclse-v1", "sqlca-close-output-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "closes the open SQL cursor and writes SQLCA close status",
     "unknown parameter block, wrong count, identity other than QSQLCLSE, "
     "short SQLCA/SQL_ or closed cursor stops before any write",
     NULL, ppc_sql_run_qsqlclse_service, NULL, "QSQLCLSE"},
    {"c-runtime-init", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800833u,
     "r3-handle-r4-flags-v1", "status-r3-v1",
     (1u << 3) | (1u << 4), 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written",
     "unknown r3 or r4 traps before return",
     NULL, run_c_runtime_init_service, NULL, NULL},
    {"c-alloc", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800983u,
     "size-r3-v1", "pointer-r3-c-heap-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "zeros and clears unknown bits in the carved c-heap slice",
     "unknown/zero size or exhausted c-heap stops before allocation",
     NULL, run_c_alloc_service, NULL, NULL},
    {"c-pgm-name", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800E53u,
     "name-buffer-80-r3-v1", "cp037-pgm-name-output-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes NUL-terminated CP037 QSYS/<program> at r3+16..+79",
     "unknown pointer/header or capacity < 80 stops before any write",
     NULL, run_c_pgm_name_service, NULL, NULL},
    {"c-memcpy", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800C03u,
     "dst-r3-src-r4-len-r5-v1", "pointer-r3-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "copies len known bytes from r4 to r3",
     "unknown register/source bytes or out-of-range span stops before copy",
     NULL, run_c_memcpy_service, NULL, NULL},
    {"c-main-420", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "c-main-420-block-v1", "argv-table-and-argc-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "builds argv[0], NULL terminator and decrements *argc_out_ptr",
     "unknown block/pointers or invalid alloc_size/argc stops before writes",
     NULL, run_c_main_420_service, "_C_main_420", NULL},
    {"c-actgrp-rc", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "c-actgrp-rc-block-v1", "status-none-v1",
     (1u << 3) | (1u << 4), 0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written",
     "unknown r3/r4 or invalid block stops before capture",
     NULL, run_c_actgrp_rc_service, "Q LE setActGrpUserRC", NULL},
    {"c-printf", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "c-printf-block-v1", "count-r3-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "formats NUL-terminated EBCDIC format string at block+32 and returns length in r3",
     "unknown block/pointer or unterminated format string stops before return",
     NULL, run_c_printf_service, "printf", NULL},
    {"qrnx-dsply", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "qrnx-dsply-block-v1", "status-r3-zero-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "records RPG DSPLY message descriptor at block+32 and returns 0 in r3",
     "unknown block or malformed message descriptor stops before return",
     NULL, run_qrnx_dsply_service, "_QRNX_DSPLY", NULL},
    {"qrnx-dsply-subp", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "qrnx-dsply-block-v1", "status-r3-zero-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "records subprocedure RPG DSPLY message descriptor at block+32 and returns 0 in r3",
     "unknown block or malformed message descriptor stops before return",
     NULL, run_qrnx_dsply_service, "_QRNX_DSPLY_SUBP", NULL},
    {"qrnx-time-dtz", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "qrnx-time-dtz-block-v1", "dtz-output-v1",
     1u << 3, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes current job date/time/timestamp at block+32 per descriptor at block+48",
     "unknown block/descriptor or unsupported format code stops before write",
     NULL, run_qrnx_time_dtz_service, "_QRNX_TIME_DTZ", NULL},
    {"qrnx-get-dec-num", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "qrnx-get-dec-num-block-v1", "zoned-and-rc-r3-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7), 1u << 3,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "parses EBCDIC string at block+32 into zoned decimal at block+64; r3=0 or RPG error",
     "unknown registers/source or invalid target precision stops before write",
     NULL, run_qrnx_get_dec_num_service, "_QRNX_GET_DECIMAL_NUM", NULL},
    {"sql-job-ccsid", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "sql-job-ccsid-none-v1", "ccsid-r3-273-v1",
     0, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "no guest memory or tags written; returns CCSID 273 in r3",
     "stops if host machine state is invalid",
     NULL, run_sql_job_ccsid_service, "SQLRetrieveJobCCSIDOpt", NULL},
    {"opm-act-attrs", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800B73u,
     "r3-actbuf-128-r4-zero-v1", "opm-act-attrs-128-v1",
     (1u << 3) | (1u << 4), 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes 128-byte OPM activation/actgrp attribute block at r3",
     "unknown r3/r4, nonzero r4, or out-of-range buffer stops before write",
     NULL, run_opm_act_attrs_service, NULL, NULL},
    {"opm-zero-fill", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800C53u,
     "dst-r3-len-r4-v1", "pointer-r3-v1",
     (1u << 3) | (1u << 4), 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "zeros r4 bytes at r3 and clears unknown bits/tags across the span",
     "unknown r3/r4 or out-of-range span stops before write",
     NULL, run_opm_zero_fill_service, NULL, NULL},
    {"opm-pco-ptr", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B801633u,
     "opm-pco-none-v1", "pco-ptr-r3-v1",
     0, 1u << 3, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "returns guest address of the 16-byte tagged QINSEPT pointer (PCO+0)",
     "missing CL runtime PCO/SEPT installation stops before return",
     NULL, run_opm_pco_ptr_service, NULL, NULL},
    {"qrgxinit", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-1-qrgxinit-v1", "opm-rpg-sept-ctrl-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "initializes OPM RPG control block DM SEPT pointer (+32) and rc (+144)",
     "unknown parameter block or non-tagged comm pointer stops before write",
     NULL, run_qrgxinit_service, NULL, "QRGXINIT"},
    {"opm-dm-open", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-1-fcb-v1", "opm-dm-odp-feedback-v1",
     (1u << 3) | (1u << 4) | (1u << 5),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "opens OPM DISK/DSPF UFCB and populates ODP, open/io feedback, and DM method vector",
     "unknown FCB/name or missing open file stops before mutation",
     NULL, run_opm_dm_open_service, NULL, "QDM_SLOT_0B"},
    {"opm-dm-close", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-1-fcb-v1", "opm-dm-close-v1",
     (1u << 3) | (1u << 4) | (1u << 5),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "closes an open OPM DISK/DSPF file via its UFCB",
     "unknown FCB or unopened file stops before state change",
     NULL, run_opm_dm_close_service, NULL, "QDM_SLOT_0A"},
    {"opm-dm-io", "scv-site", PPC_STUB_RECORDING_SCV, 0x440000E1u,
     "scv-arglist-dm-io-v1", "opm-dm-io-v1",
     (1u << 3) | (1u << 4) | (1u << 5),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "executes OPM DM I/O calls via SEPT slots QDM_SLOT_0C..6E against backing DISK/DSPF state",
     "unknown FCB/descriptor or unmodeled DM slot stops before mutation",
     NULL, run_opm_dm_io_service, NULL, "QDM_SLOT_*"},
    {"qrnx-xlate", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "xlate-desc-table256-v1", "xlate-dst-bytes-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "translates dst[0..r7-1] from src[0..r7-1] using 256-byte table at descriptor+32 from 1-based position r6",
     "unknown registers/pointers, table length != 256, mode != -1, or invalid position/length stops before write",
     NULL, run_qrnx_xlate_service, "_QRNX_XLATE_1", NULL},
    {"mi-edit", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800583u,
     "mi-edit-packed-mask-v1", "mi-edit-dst-bytes-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "executes IBM i MI EDIT instruction on r6-digit packed decimal at r5 with r8-byte mask at r7 into r4-byte dst at r3",
     "unknown registers, invalid BCD, unknown/out-of-bounds memory, or malformed edit mask stops before write",
     NULL, run_mi_edit_service, NULL, NULL},
    {"packed-cmp-128", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8003D3u,
     "packed-pair-cmp-v1", "cr0-cmp-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6),
     0, 0x1FF9u, 0x00E2u, 0x0EF3u,
     "compares 128-bit packed (r3:r4) against (r5:r6) and sets CR0 (LT/GT/EQ)",
     "unknown r3..r6 or invalid packed BCD traps before modifying CR0",
     NULL, run_packed_cmp128_service, NULL, NULL},
    {"packed-div-mem", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B801CA3u,
     "packed-mem-div-v1", "packed-mem-write-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8)
     | (1u << 9) | (1u << 10),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "writes r8-digit packed quotient (and optional r10-digit rem at r9) of (r3,r4)/(r5,r6) into guest r7",
     "unknown r3..r10, invalid BCD, div-by-zero, out-of-bounds, or overflow traps",
     NULL, run_packed_div_mem_service, NULL, NULL},
    {"packed-sub-192", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800563u,
     "packed-triple-sub-v1", "packed-triple-r3-r5-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8),
     (1u << 3) | (1u << 4) | (1u << 5),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "computes 192-bit (47-digit) packed (r3:r5)-(r6:r8) into (r3:r5), clears OV",
     "unknown r3..r8, invalid BCD, or 47-digit overflow traps",
     NULL, run_packed_sub192_service, NULL, NULL},
    {"packed-add-192", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8003A3u,
     "packed-triple-add-v1", "packed-triple-r3-r5-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8),
     (1u << 3) | (1u << 4) | (1u << 5),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "computes 192-bit (47-digit) packed (r3:r5)+(r6:r8) into (r3:r5), clears OV",
     "unknown r3..r8, invalid BCD, or 47-digit overflow traps",
     NULL, run_packed_add192_service, NULL, NULL},
    {"packed-div-192", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8004A3u,
     "packed-triple-div-v1", "packed-triple-r3-r5-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8),
     (1u << 3) | (1u << 4) | (1u << 5),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "computes 192-bit (47-digit) packed (r3:r5)/(r6:r8) into (r3:r5), clears OV",
     "unknown r3..r8, invalid BCD, or div-by-zero traps",
     NULL, run_packed_div192_service, NULL, NULL},
    {"packed-shift-192", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B8004E3u,
     "packed-triple-shift-r6-v1", "packed-triple-r3-r5-v1",
     (1u << 3) | (1u << 4) | (1u << 5) | (1u << 6),
     (1u << 3) | (1u << 4) | (1u << 5),
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "shifts 192-bit (47-digit) packed (r3:r5) by r6 decimal digits into (r3:r5), clears OV",
     "unknown r3..r6, invalid BCD, or 47-digit overflow traps",
     NULL, run_packed_shift192_service, NULL, NULL},
    {"mem-fill-byte", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800C23u,
     "mem-fill-r3-r4-r5-v1", "mem-write-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 0,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "fills r5 bytes at guest r3 with byte value (uint8_t)r4",
     "unknown r3..r5 or out-of-bounds span stops before write",
     NULL, run_mem_fill_byte_service, NULL, NULL},
    {"mem-copy-short", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800C33u,
     "memcpy-r3-r4-r5-v1", "mem-write-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 0,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "copies r5 bytes from guest r4 to guest r3",
     "unknown r3..r5 or out-of-bounds/unknown source stops before write",
     NULL, run_c_memcpy_service, NULL, NULL},
    {"mem-copy-long", "boundary-helper", PPC_STUB_BOUNDARY_HELPER, 0x4B800C43u,
     "memcpy-r3-r4-r5-v1", "mem-write-v1",
     (1u << 3) | (1u << 4) | (1u << 5), 0,
     0x1FF9u, 0x00E3u, 0x0EF3u,
     "copies r5 bytes from guest r4 to guest r3",
     "unknown r3..r5 or out-of-bounds/unknown source stops before write",
     NULL, run_c_memcpy_service, NULL, NULL},
    {"qrnx-ed-x", "runtime-import", PPC_STUB_BOUNDARY, 0,
     "ed-x-zoned-v1", "ed-x-dst-bytes-v1",
     (1u << 3) | (1u << 4) | (1u << 7) | (1u << 8) | (1u << 9),
     0, 0x1FF9u, 0x00E3u, 0x0EF3u,
     "formats r4-digit zoned decimal at (r8:r9 or r7) with RPG edit code 'X' (unsigned leading zeros) into dst at r3",
     "unknown registers/memory, invalid length, or invalid zoned digits stops before write",
     NULL, run_qrnx_ed_x_service, "_QRNX_ED_X", NULL}
};

/* IBM i ILE RPG FCB (208B), RnfFile_T file_block (656B), MI UFCB, and INFDS
 * ABI offsets.  Proven across compiled ILE RPG programs and service programs
 * (BTIR, BOOTH, ORD900, LOG100, ART201, ART202, ORD100, ORD101, ORD201,
 * ORD202, FARTICLE, FPROVIDER, FCUSTOMER, FVAT) and native PUB400 dumps. */
enum {
    RPG_FCB_FILE_BLOCK_PTR = 0x090u, /* 16B 0x80-tagged ptr -> RnfFile_T */
    RPG_FCB_STATUS         = 0x0B4u, /* 4B BE file status (0=OK, 12=not found) */
    RPG_FCB_SIZE           = 0x0D0u, /* 208B */

    RPG_FB_INFDS_PTR       = 0x000u, /* 16B 0x80-tagged ptr -> INFDS */
    RPG_FB_UFCB_PTR        = 0x020u, /* 16B 0x80-tagged ptr -> MI UFCB */
    RPG_FB_IN_BUF_PTR      = 0x030u, /* 16B 0x80-tagged ptr -> ptr -> in_buf */
    RPG_FB_OUT_BUF_PTR     = 0x040u, /* 16B 0x80-tagged ptr -> ptr -> out_buf */
    RPG_FB_FILE_NAME       = 0x190u, /* 10B EBCDIC file name (0x40-padded) */
    RPG_FB_FORMAT_NAME     = 0x19Au, /* 10B EBCDIC active record format name */
    RPG_FB_OPEN_NAME       = 0x1A4u, /* 10B EBCDIC opened file name (DISK) */
    RPG_FB_DEVICE_CLASS    = 0x1B1u, /* 1B: 0x00=DISK, 0x04=WORKSTN (DSPF) */
    RPG_FB_IND_MODE        = 0x1B4u, /* 1B: 0=DISK, 1=DSPF no INDARA, 2=INDARA */
    RPG_FB_OPEN_FLAG_1B7   = 0x1B7u, /* 1B: 0x01 on DISK OPEN */
    RPG_FB_MAX_KEY_LEN     = 0x1B8u, /* 2B BE: max key byte length (0=unkeyed) */
    RPG_FB_INFDS_LEN       = 0x1BAu, /* 2B BE: declared INFDS size (>= 80) */
    RPG_FB_OPEN_FLAG_1C2   = 0x1C2u, /* 2B BE: 0x0001 on DISK OPEN */
    RPG_FB_BUF_CAP         = 0x1C8u, /* 4B BE: record / max DSPF buffer size */
    RPG_FB_SFL_RRN         = 0x1CCu, /* 4B BE: SFL relative record number */
    RPG_FB_FOUND           = 0x1D4u, /* 1B: %FOUND ('1'=0xF1, '0'=0xF0) */
    RPG_FB_EQUAL_STATUS    = 0x1D6u, /* 1B: 0x00 on CHAIN hit */
    RPG_FB_OPEN_GATE       = 0x1DFu, /* 1B: %OPEN ('1'=0xF1, '0'=0xF0) */
    RPG_FB_CLOSE_FLAG      = 0x1E0u, /* 1B: 0xF1 on DISK CLOSE */
    RPG_FB_SFL_ACTIVE      = 0x1E1u, /* 1B: '1'=0xF1 when SFL RRN active */
    RPG_FB_CHAIN_HIT       = 0x1E2u, /* 1B: 0xF1 on CHAIN/READP */
    RPG_FB_EOF_GATE        = 0x1E3u, /* 1B: %EOF/%BOF ('0'=0xF0, '1'=0xF1) */
    RPG_FB_KA_KY_IDX       = 0x24Au, /* 2B BE signed int16: *INKA..*INKY */
    RPG_FB_WS_EOF          = 0x24Eu, /* 1B: WS READC EOF ('0'=hit, '1'=EOF) */
    RPG_FB_SIZE            = 0x290u, /* 656B */

    RPG_UFCB_INDARA_PTR    = 0x060u, /* 16B 0x80-tagged ptr -> 99B INDDS/IN01 */
    RPG_UFCB_FILE_NAME     = 0x080u, /* 10B EBCDIC file name */
    RPG_UFCB_LIB_SEL       = 0x08Au, /* 2B BE: 0xFFB8=*LIBL, 0xFFB5=*LIBL(OPM) */
    RPG_UFCB_LIB_NAME      = 0x08Cu, /* 10B EBCDIC library name */
    RPG_UFCB_OPEN_OPTS     = 0x0AEu, /* 2B: 0x80 + bitmask(20=IN,10=OUT,08=UPD,04=DEL) */
    RPG_UFCB_PARMS         = 0x0D0u, /* parm list: 0x0007=formats, 0x0001=len */
    RPG_UFCB_PARM_FORMATS  = 0x0007u,
    RPG_UFCB_FMT_ENTRY_LEN = 23u,    /* 10B format name + 13B level-check ID */
    RPG_UFCB_MIN_SIZE      = 0x0D6u,

    RPG_INFDS_OPEN_FLAGS   = 0x008u, /* 2B: "10" on OPEN, "01" on CLOSE */
    RPG_INFDS_OPCODE       = 0x00Fu, /* 5B: "OPEN ", "CLOSE", "WRITE", "EXFMT" */
    RPG_INFDS_FORMAT       = 0x025u, /* 10B: EBCDIC format name */
    RPG_INFDS_STATUS_4C    = 0x04Cu, /* 2B: 0x0000 on DISK CLOSE */
    RPG_INFDS_ODP_TYPE     = 0x050u, /* 2B: "DB" on DISK OPEN */
    RPG_INFDS_FILE_NAME    = 0x052u, /* 10B: file name on DISK OPEN */
    RPG_INFDS_LIB_NAME     = 0x05Cu, /* 10B: library name on DISK OPEN */
    RPG_INFDS_AID          = 0x170u, /* 1B: 5250 AID byte */
    RPG_INFDS_OPBYTE       = 0x176u, /* 1B: 0x04 on EXFMT */
    RPG_INFDS_LRRN         = 0x179u  /* 2B BE: lowest SFL RRN */
};

/* Decoded cold-path metadata from RnfFile_T + MI UFCB, produced once per
 * _QRNX_OPEN, validated against the job file, and distilled into the compact
 * PpcRpgBinding slot cached on PpcMachine. */
typedef struct {
    char file_name[32];
    char library[32];
    uint8_t file_name10[10];
    PpcFileKind kind;
    int indara;
    int writable;
    uint16_t max_key_len;
    uint16_t infds_len;
    uint32_t buf_cap;
    uint64_t infds_addr;
    uint64_t ufcb_addr;
    uint64_t indds_addr;
    unsigned format_count;
    char formats[PPC_MAX_DSPF_FORMATS][32];
    uint8_t rpg_fmt10[10];
} PpcRpgFileMeta;

/* Activation init copies these literals before the first instruction, so
 * their values are known.  They are not native values: at the first native
 * observation the recorded OPEN response writes different bytes.  The
 * response spans entry to the first dump, so it does not name OPEN rather
 * than _QRNX_INIT as the writer; _QRNX_INIT is the first boundary that may
 * modify them.  Each row invalidates the span there and writes no value:
 * a CONST row would claim a writer the evidence does not name.  The spans
 * stay unknown until code or native evidence proves who wrote them.  The
 * rows apply to a run on C services (--no-recording); a recorded replay
 * keeps the native run's own unknown set byte for byte.  Evidence and the
 * removed-row review are in .work/task160/report.md, Fix round 7. */
/* File contracts and QRNXIOU data-area operations are decoded directly from
 * the compiled IBM i control blocks (RnfFile_T / MI UFCB / QRNXIOU desc_b+20);
 * no per-program site tables are needed. */

enum {
    QRNXIOU_BLOCK_OPERANDS = 2u,
    QRNXIOU_DESC_B_OFF = 8u,
    QRNXIOU_DESC_A_OFF = 16u,
    QRNXIOU_OP_OFF = 20u,
    QRNXIOU_OP_IN = 0u,
    QRNXIOU_OP_OUT = 3u,
    QRNXIOU_OP_UNLOCK = 5u,
    QRNXIOU_DIGITS_OFF = 0x20u,
    QRNXIOU_DECIMALS_OFF = 0x22u,
    QRNXIOU_TYPE_OFF = 0x24u,
    QRNXIOU_LOCK_OFF = 0x26u,
    QRNXIOU_LOCK_VAL = 0x64u,
    QRNXIOU_RESOLVED_OFF = 0x2Au,
    QRNXIOU_RESOLVED_LEN = 20u,
    QRNXIOU_NAME_OFF = 0x50u,
    QRNXIOU_NAME_LEN = 10u,
    QRNXIOU_VAL_OFF = 5u,
    QRNXIOU_VAL_LEN = 8u,
    QRNXIOU_LEAD_LEN = 5u,
    QRNXIOU_BUF_LEN = 24u
};

static const PpcServiceDesc *conversion_service_by_word(uint32_t word)
{
    size_t i;
    for (i = 0; i < sizeof(service_descriptors)
                    / sizeof(service_descriptors[0]); i++) {
        if (service_descriptors[i].selector_name == NULL
                && service_descriptors[i].identity_name == NULL
                && service_descriptors[i].selector == word) {
            return &service_descriptors[i];
        }
    }
    return NULL;
}

static uint32_t stub_selector_word(const PpcMachine *machine,
                                   const PpcStub *stub)
{
    if (stub->word != 0) {
        return stub->word;
    }
    if (stub->site >= machine->mem_size
            || machine->mem_size - stub->site < 4
            || ppc_mem_unknown_any(machine, stub->site, 4)) {
        return 0;
    }
    return read_be32_raw(machine, stub->site);
}

/* A word-selected service matches one fixed helper word; a name-selected
 * service matches one runtime-import boundary label.  An identity-dispatch
 * service matches every scv 0x440000E1 recording-scv; the caller's r4
 * pointer selects the row at the call. */
static int service_matches_stub(const PpcMachine *machine,
                                const PpcServiceDesc *service,
                                const PpcStub *stub)
{
    if (service->identity_name != NULL) {
        return (stub->kind == PPC_STUB_RECORDING_SCV
                || stub->kind == PPC_STUB_UNKNOWN_RESULT_SCV)
            && stub_selector_word(machine, stub) == service->selector;
    }
    if (service->stub_kind == PPC_STUB_RECORDING_SCV) {
        /* A recorded SCV carries its caller site, not a boundary word. */
        return stub->kind == (int)service->stub_kind
            && (service->selector == PPC_SERVICE_ANY_SITE
                || stub->site == service->selector);
    }
    if (stub->kind != (int)service->stub_kind) {
        /* A named import handler binds the recorded call, the unreached
         * boundary, and the opaque-file-call trampoline of that import. */
        /* Selector 242 is planned as unknown-result-scv (LOG100) or as a
         * recorded SCV (ADDART 0x3a00/0x3a54).  The word is the call, not
         * the site kind.  Do not generalize to 0x440000E1: that word is
         * identity-dispatched. */
        if (service->selector_name == NULL
                && service->stub_kind == PPC_STUB_UNKNOWN_RESULT_SCV
                && stub->kind == PPC_STUB_RECORDING_SCV
                && service->selector == 0x44000141u
                && stub_selector_word(machine, stub) == service->selector) {
            return 1;
        }
        if (service->selector_name == NULL
                && service->stub_kind == PPC_STUB_CONVERSION_HELPER
                && stub->kind == PPC_STUB_BOUNDARY_HELPER
                && stub_selector_word(machine, stub) == service->selector) {
            return 1;
        }
        /* A recorded import is planned as recording-call at the same
         * boundary; the handler can replace that rule by name. */
        if (service->selector_name == NULL
                || (stub->kind != PPC_STUB_RECORDING_CALL
                    && stub->kind != PPC_STUB_BOUNDARY
                    && stub->kind != PPC_STUB_OPAQUE_FILE_CALL)) {
            return 0;
        }
    }
    if (service->selector_name != NULL) {
        return strcmp(stub->label, service->selector_name) == 0
            || strcmp(stub->name, service->selector_name) == 0;
    }
    return stub_selector_word(machine, stub) == service->selector;
}

/* The plan already links a recording-call stub to its rule; a fixed helper
 * may instead have a rule keyed by the same site.  Two rules for one site
 * are ambiguous: either would change the state observed at the call, so the
 * pre-service loader rejected them instead of picking one.  ``*second`` is
 * the next match, or -1 when the site has at most one; the caller turns it
 * into a named load error before any binding is installed. */
static int stub_rule_index(const PpcMachine *machine, const PpcStub *stub,
                           int *second)
{
    int first = -1;
    size_t r;
    *second = -1;
    for (r = 0; r < machine->n_rules; r++) {
        if (!machine->rules[r].has_site
                || machine->rules[r].site != stub->site) {
            continue;
        }
        if (first < 0) {
            first = (int)r;
        } else {
            *second = (int)r;
            return first;
        }
    }
    if (first < 0 && stub->rule >= 0
            && (size_t)stub->rule < machine->n_rules) {
        first = stub->rule;
    }
    return first;
}

static int service_key_equal(const PpcServiceDesc *a,
                             const PpcServiceDesc *b)
{
    if (a->stub_kind != b->stub_kind || a->selector != b->selector
            || strcmp(a->boundary_kind, b->boundary_kind) != 0) {
        return 0;
    }
    if (a->identity_name != NULL || b->identity_name != NULL) {
        if (a->identity_name == NULL || b->identity_name == NULL) {
            return 0;
        }
        return strcmp(a->identity_name, b->identity_name) == 0;
    }
    if (a->selector_name == NULL || b->selector_name == NULL) {
        return a->selector_name == b->selector_name;
    }
    return strcmp(a->selector_name, b->selector_name) == 0;
}

/* Add any fixed-word SCV site the frozen plan does not list.  The CL
 * message service is the only such word used here: the plan carries the
 * command transport 0xE1 sites but not the per-command 0x61 checks.  The
 * scan is setup-time (one pass over the code page), never on a command
 * path. */
int ppc_stub_add_code_scvs(PpcMachine *machine, uint64_t code_addr,
                           const uint8_t *code, size_t len, uint32_t word,
                           const char *name)
{
    size_t off;
    uint8_t b0 = (uint8_t)(word >> 24);
    uint8_t b1 = (uint8_t)(word >> 16);
    uint8_t b2 = (uint8_t)(word >> 8);
    uint8_t b3 = (uint8_t)word;
    if (machine == NULL || code == NULL) {
        return 0;
    }
    for (off = 0; off + 4 <= len; off += 4) {
        uint64_t address = code_addr + off;
        PpcStub *grown;
        PpcStub *stub;
        if (code[off] != b0 || code[off + 1] != b1
                || code[off + 2] != b2 || code[off + 3] != b3) {
            continue;
        }
        if (ppc_stub_at(machine, address) != NULL) {
            continue;
        }
        grown = realloc(machine->stubs,
                        (machine->n_stubs + 1) * sizeof(*machine->stubs));
        if (grown == NULL) {
            return -1;
        }
        machine->stubs = grown;
        stub = &machine->stubs[machine->n_stubs++];
        machine->stub_hash_ready = 0;
        memset(stub, 0, sizeof(*stub));
        stub->site = address;
        snprintf(stub->name, sizeof(stub->name), "%s",
                 name != NULL ? name : "scv");
        stub->kind = PPC_STUB_UNKNOWN_RESULT_SCV;
        stub->word = word;
        if (word == 0x44000141u) {
            stub->opaque[0] = 46u;
            stub->n_opaque = 1u;
            stub->sizes[0].number = 300u;
            stub->sizes[0].size = 16u;
            stub->n_sizes = 1u;
        }
        stub->rule = -1;
        stub->service_rule = -1;
    }
    return 0;
}

int ppc_stub_add_word_sites(PpcMachine *machine, uint32_t word,
                            const char *name)
{
    uint64_t start = machine->code_base;
    uint64_t end = machine->static_base;
    if (start == 0 || end <= start || end > machine->mem_size) {
        start = 0;
        end = machine->mem_size;
    }
    return ppc_stub_add_code_scvs(machine, start, machine->mem + start,
                                  (size_t)(end - start), word, name);
}

const PpcServiceDesc *ppc_service_by_name(const char *name)
{
    size_t i;
    if (name == NULL) {
        return NULL;
    }
    if (strcmp(name, "db-setll") == 0) {
        name = "db-setgt-high";
    }
    for (i = 0; i < sizeof(service_descriptors)
                    / sizeof(service_descriptors[0]); i++) {
        if (strcmp(service_descriptors[i].name, name) == 0) {
            return &service_descriptors[i];
        }
    }
    return NULL;
}

static int ranges_overlap(uint64_t a, uint64_t a_len, uint64_t b,
                          uint64_t b_len)
{
    if (a_len == 0 || b_len == 0) {
        return 0;
    }
    return a < b + b_len && b < a + a_len;
}

/* Reject an arena that sits on a loaded image/member span, and reserve the
 * traced dirty-tag / unknown-touch lists so a later traced call allocates
 * nothing. */
static int arena_prepare(PpcMachine *machine, uint64_t base, size_t arena_size,
                         int *prepared, const char *label,
                         char *err, size_t err_size)
{
    size_t i;
    size_t arena_blocks;
    if (*prepared) {
        return 0;
    }
    if (arena_size == 0) {
        *prepared = 1;
        return 0;
    }
    for (i = 0; i < machine->n_owned_spans; i++) {
        const PpcRange *span = &machine->owned_spans[i];
        if (ranges_overlap(base, (uint64_t)arena_size,
                           span->start, span->length)) {
            snprintf(err, err_size,
                     "%s arena [0x%llx,0x%llx) overlaps loaded "
                     "image span [0x%llx,0x%llx)",
                     label, (unsigned long long)base,
                     (unsigned long long)(base + arena_size),
                     (unsigned long long)span->start,
                     (unsigned long long)(span->start + span->length));
            return -1;
        }
    }
    arena_blocks = (arena_size + 15u) / 16u;
    ppc_trace_track_init(machine);
    if (ppc_u64_list_reserve(&machine->trace_block_dirty_list,
                             arena_blocks + 16u) != 0
            || ppc_u64_list_reserve(&machine->trace_prot_dirty_list,
                                    machine->dirty_chunk_count) != 0
            || ppc_u64_list_reserve(&machine->unk_touch_list,
                                    arena_size) != 0) {
        snprintf(err, err_size, "%s: cannot reserve traced "
                 "tracking capacity", label);
        return -1;
    }
    *prepared = 1;
    return 0;
}

static int user_space_prepare(PpcMachine *machine, char *err, size_t err_size)
{
    return arena_prepare(machine, machine->user_space_base,
                         machine->user_space_arena_size,
                         &machine->user_space_prepared,
                         "user-space", err, err_size);
}

static int db_buffer_prepare(PpcMachine *machine, char *err, size_t err_size)
{
    return arena_prepare(machine, machine->db_buffer_base,
                         machine->db_buffer_arena_size,
                         &machine->db_buffer_prepared,
                         "db-buffer", err, err_size);
}

static int c_heap_prepare(PpcMachine *machine, char *err, size_t err_size)
{
    return arena_prepare(machine, machine->c_heap_base,
                         machine->c_heap_arena_size,
                         &machine->c_heap_prepared,
                         "c-heap", err, err_size);
}

static int resolve_pointer_bound(const PpcMachine *machine)
{
    size_t i;
    for (i = 0; i < machine->n_stubs; i++) {
        const PpcServiceDesc *bound = machine->stubs[i].service;
        if (bound != NULL && strcmp(bound->name, "resolve-pointer") == 0) {
            return 1;
        }
    }
    return 0;
}

int ppc_populate_qrnxiou_sysptrs(PpcMachine *machine, char *err,
                                 size_t err_size)
{
    const IbmiObject *qrnxiou;
    uint8_t ptr[16];
    size_t i;
    size_t k;

    if (machine == NULL || machine->n_qrnxiou_sysptr_addrs == 0u) {
        return 0;
    }
    qrnxiou = ibmi_object_by_name("QRNXIOU", "*PGM");
    if (qrnxiou == NULL) {
        snprintf(err, err_size, "service-dispatch: object table has no *PGM QRNXIOU");
        return -1;
    }
    memset(ptr, 0, sizeof(ptr));
    for (k = 0; k < 8u; k++) {
        ptr[8u + k] = (uint8_t)(qrnxiou->handle >> (56u - 8u * k));
    }
    for (i = 0; i < machine->n_qrnxiou_sysptr_addrs; i++) {
        uint64_t dest = machine->qrnxiou_sysptr_addrs[i];
        if ((dest & 0xFu) != 0u || dest >= machine->mem_size
                || machine->mem_size - (size_t)dest < sizeof(ptr)) {
            snprintf(err, err_size,
                     "service-dispatch: QRNXIOU system pointer at 0x%llx "
                     "outside image", (unsigned long long)dest);
            return -1;
        }
        ppc_write_bytes(machine, dest, ptr, sizeof(ptr));
        ppc_set_tag(machine, dest, 0u);
    }
    return 0;
}

int ppc_service_enable(PpcMachine *machine, const char *name,
                       const char *argument_descriptor,
                       int supersedes_recording, char *err,
                       size_t err_size)
{
    const PpcServiceDesc *service = ppc_service_by_name(name);
    size_t i;
    size_t matches = 0;
    if (service == NULL) {
        snprintf(err, err_size, "service-dispatch: unknown service name '%s'",
                 name != NULL ? name : "(null)");
        return -1;
    }
    if (argument_descriptor != NULL
            && strcmp(argument_descriptor,
                      service->argument_descriptor) != 0) {
        snprintf(err, err_size, "service-dispatch: handler %s requires "
                 "argument descriptor %s (got %s)", service->name,
                 service->argument_descriptor, argument_descriptor);
        return -1;
    }
    if (service->identity_name != NULL
            || strcmp(service->name, "resolve-pointer") == 0) {
        if (user_space_prepare(machine, err, err_size) != 0) {
            return -1;
        }
    }
    if (strcmp(service->name, "data-area") == 0) {
        if (ppc_populate_qrnxiou_sysptrs(machine, err, err_size) != 0) {
            return -1;
        }
    }
    if (strcmp(service->name, "db-open") == 0) {
        if (db_buffer_prepare(machine, err, err_size) != 0) {
            return -1;
        }
    }
    if (strcmp(service->name, "c-alloc") == 0
            || strcmp(service->name, "qrgxinit") == 0
            || strcmp(service->name, "opm-dm-open") == 0) {
        if (c_heap_prepare(machine, err, err_size) != 0) {
            return -1;
        }
    }
    if (service->identity_name != NULL) {
        size_t k;
        for (k = 0; k < machine->n_identity_services; k++) {
            if (machine->identity_services[k] == service) {
                snprintf(err, err_size, "service-dispatch: duplicate key "
                         "%s/%s/%s", machine->program_name,
                         service->boundary_kind, service->identity_name);
                return -1;
            }
        }
        if (machine->n_identity_services >= PPC_IDENTITY_SERVICE_MAX) {
            snprintf(err, err_size, "service-dispatch: identity-dispatch "
                     "table is full");
            return -1;
        }
    }
    for (i = 0; i < sizeof(service_descriptors)
                    / sizeof(service_descriptors[0]); i++) {
        size_t j;
        for (j = i + 1; j < sizeof(service_descriptors)
                              / sizeof(service_descriptors[0]); j++) {
            if (service_key_equal(&service_descriptors[i],
                                  &service_descriptors[j])) {
                if (service_descriptors[i].selector_name != NULL) {
                    snprintf(err, err_size, "service-dispatch: duplicate "
                             "descriptor key %s/%s",
                             service_descriptors[i].boundary_kind,
                             service_descriptors[i].selector_name);
                } else {
                    snprintf(err, err_size, "service-dispatch: duplicate "
                             "descriptor key %s/0x%08x",
                             service_descriptors[i].boundary_kind,
                             service_descriptors[i].selector);
                }
                return -1;
            }
        }
    }
    /* Validate every concrete key before installing any binding. */
    for (i = 0; i < machine->n_stubs; i++) {
        PpcStub *stub = &machine->stubs[i];
        int rule_index = -1;
        int second_rule = -1;
        if (!service_matches_stub(machine, service, stub)) {
            continue;
        }
        matches++;
        if (service->identity_name == NULL && stub->service != NULL) {
            snprintf(err, err_size, "service-dispatch: duplicate key "
                     "%s/%s/0x%08x at 0x%llx", machine->program_name,
                     service->boundary_kind, service->selector,
                     (unsigned long long)stub->site);
            return -1;
        }
        {
            size_t j;
            for (j = i + 1; j < machine->n_stubs; j++) {
                const PpcStub *other = &machine->stubs[j];
                if (other->kind == stub->kind && other->word == stub->word
                        && other->site == stub->site) {
                    snprintf(err, err_size, "service-dispatch: duplicate key "
                             "%s/%s/0x%08x at 0x%llx", machine->program_name,
                             service->boundary_kind, service->selector,
                             (unsigned long long)stub->site);
                    return -1;
                }
            }
        }
        rule_index = stub_rule_index(machine, stub, &second_rule);
        if (second_rule >= 0) {
            snprintf(err, err_size, "service-dispatch: ambiguous recording "
                     "rules %s and %s at 0x%llx", machine->rules[rule_index].id,
                     machine->rules[second_rule].id,
                     (unsigned long long)stub->site);
            return -1;
        }
        /* Identity services share every E1 site; the caller's r4 pointer
         * selects the row, so a recording at another E1 site is not a
         * conflict for this API.  The matching site is checked at the call. */
        if (service->identity_name == NULL && rule_index >= 0
                && !supersedes_recording) {
            snprintf(err, err_size, "service-dispatch: handler %s at "
                     "0x%llx conflicts with un-superseded recording rule %s",
                     service->name, (unsigned long long)stub->site,
                     machine->rules[rule_index].id);
            return -1;
        }
    }
    if (matches == 0) {
        if (service->selector_name != NULL) {
            snprintf(err, err_size, "service-dispatch: %s has no %s "
                     "import %s in object %s", service->name,
                     service->boundary_kind, service->selector_name,
                     machine->program_name);
        } else if (service->identity_name != NULL) {
            snprintf(err, err_size, "service-dispatch: %s has no %s "
                     "boundary 0x%08x (%s) in object %s", service->name,
                     service->boundary_kind, service->selector,
                     service->identity_name, machine->program_name);
        } else {
            snprintf(err, err_size, "service-dispatch: %s has no %s "
                     "boundary 0x%08x in object %s", service->name,
                     service->boundary_kind, service->selector,
                     machine->program_name);
        }
        return -1;
    }
    for (i = 0; i < machine->n_stubs; i++) {
        PpcStub *stub = &machine->stubs[i];
        int rule_index = -1;
        int second_rule = -1;
        if (!service_matches_stub(machine, service, stub)) continue;
        /* The validation pass rejected every ambiguous site, so this
         * second computation cannot find another rule to install. */
        rule_index = stub_rule_index(machine, stub, &second_rule);
        if (service->identity_name == NULL) {
            stub->service = service;
        }
        stub->service_rule = rule_index;
        stub->service_supersedes_recording = supersedes_recording;
        if (service->identity_name == NULL
                && rule_index >= 0 && (size_t)rule_index < machine->n_rules
                && supersedes_recording) {
            machine->rules[rule_index].superseded = 1;
        }
        snprintf(stub->service_object, sizeof(stub->service_object), "%s",
                 machine->program_name);
    }
    if (service->identity_name != NULL) {
        size_t slot = machine->n_identity_services;
        machine->identity_services[slot] = service;
        machine->identity_service_supersedes[slot] = supersedes_recording;
        machine->n_identity_services++;
        /* Selector 242 materializes the handle the later E1 resolves.
         * A unit fixture with no 242 stub still plants the handle itself. */
        if (!resolve_pointer_bound(machine)) {
            char ignored[256];
            if (ppc_service_enable(machine, "resolve-pointer",
                                   "resolve-template-32-v1", 1, ignored,
                                   sizeof(ignored)) != 0
                    && strstr(ignored, "has no") == NULL
                    && strstr(ignored, "duplicate") == NULL) {
                snprintf(err, err_size, "%s", ignored);
                return -1;
            }
        }
    }
    return 0;
}

static int service_already_bound(const PpcMachine *machine,
                                 const PpcServiceDesc *service)
{
    size_t i;
    if (service->identity_name != NULL) {
        for (i = 0; i < machine->n_identity_services; i++) {
            if (machine->identity_services[i] == service) {
                return 1;
            }
        }
        return 0;
    }
    for (i = 0; i < machine->n_stubs; i++) {
        if (machine->stubs[i].service == service) {
            return 1;
        }
    }
    return 0;
}

int ppc_services_enable_auto(PpcMachine *machine, int include_identity_scvs,
                             int supersedes_recording,
                             char *err, size_t err_size)
{
    size_t i;
    int enabled = 0;

    if (machine == NULL) {
        snprintf(err, err_size, "service-dispatch: auto-enable requires machine");
        return -1;
    }
    for (i = 0; i < sizeof(service_descriptors)
                    / sizeof(service_descriptors[0]); i++) {
        const PpcServiceDesc *service = &service_descriptors[i];
        size_t s;
        int matched = 0;
        if (strcmp(service->name, "cl-command") == 0
                || strcmp(service->name, "cl-message") == 0) {
            continue;
        }
        if (!include_identity_scvs && service->identity_name != NULL
                && service->selector == 0x440000E1u) {
            continue;
        }
        if (service_already_bound(machine, service)) {
            continue;
        }
        for (s = 0; s < machine->n_stubs; s++) {
            const PpcStub *stub = &machine->stubs[s];
            if (service->identity_name == NULL && stub->service != NULL) {
                continue;
            }
            if (service_matches_stub(machine, service, stub)) {
                matched = 1;
                break;
            }
        }
        if (!matched) {
            continue;
        }
        if (ppc_service_enable(machine, service->name, NULL,
                               supersedes_recording, err, err_size) != 0) {
            return -1;
        }
        enabled++;
    }
    return enabled;
}

static int service_log_append(char *line, size_t capacity, size_t *used,
                              const char *value)
{
    const unsigned char *p = (const unsigned char *)value;
    while (*p != '\0') {
        char escaped[6];
        size_t length;
        if (*p == '"' || *p == '\\') {
            escaped[0] = '\\'; escaped[1] = (char)*p; length = 2;
        } else if (*p < 0x20) {
            static const char hex[] = "0123456789abcdef";
            escaped[0] = '\\'; escaped[1] = 'u'; escaped[2] = '0';
            escaped[3] = '0'; escaped[4] = hex[*p >> 4];
            escaped[5] = hex[*p & 15]; length = 6;
        } else { escaped[0] = (char)*p; length = 1; }
        if (*used + length >= capacity) return -1;
        memcpy(line + *used, escaped, length);
        *used += length;
        p++;
    }
    return 0;
}

int ppc_service_log_write(void *context, const PpcServiceDesc *service,
                          const PpcStub *stub, const char *program,
                          const char *superseded_rule)
{
    PpcServiceLog *log = context;
    FILE *file = log->file;
    char line[512];
    size_t used = 0;
    int length;
#define APPEND_LITERAL(s) do { size_t n_ = sizeof(s) - 1; \
    if (used + n_ >= sizeof(line)) return -1; \
    memcpy(line + used, s, n_); used += n_; } while (0)
#define APPEND_STRING(s) do { if (service_log_append(line, sizeof(line), \
    &used, (s)) != 0) return -1; } while (0)
    APPEND_LITERAL("{\"program\":\""); APPEND_STRING(program);
    APPEND_LITERAL("\",\"boundary\":\""); APPEND_STRING(service->boundary_kind);
    APPEND_LITERAL("\",\"selector\":\"");
    if (service->selector_name != NULL) {
        APPEND_STRING(service->selector_name);
    } else {
        APPEND_LITERAL("0x");
        length = snprintf(line + used, sizeof(line) - used, "%08x",
                          service->selector);
        if (length < 0 || (size_t)length >= sizeof(line) - used) return -1;
        used += (size_t)length;
    }
    APPEND_LITERAL("\",\"site\":\"0x");
    length = snprintf(line + used, sizeof(line) - used, "%llx",
                      (unsigned long long)stub->site);
    if (length < 0 || (size_t)length >= sizeof(line) - used) return -1;
    used += (size_t)length; APPEND_LITERAL("\",\"handler\":\"");
    APPEND_STRING(service->name); APPEND_LITERAL("\",\"superseded_rule\":");
    if (superseded_rule == NULL) APPEND_LITERAL("null");
    else { APPEND_LITERAL("\""); APPEND_STRING(superseded_rule); APPEND_LITERAL("\""); }
    APPEND_LITERAL("}\n");
#undef APPEND_LITERAL
#undef APPEND_STRING
    return fwrite(line, 1, used, file) == used ? 0 : -1;
}

static int parse_word_field(const char *text, uint64_t *out)
{
    char tail;
    unsigned long long value;
    if (text == NULL
            || sscanf(text, "%llx%c", &value, &tail) != 1) {
        return -1;
    }
    *out = (uint64_t)value;
    return 0;
}

static int parse_conversion_stub(PpcStub *stub, const Json *item, char *err,
                                 size_t err_size)
{
    Json *word = json_object_get(item, "word");
    uint64_t value = 0;
    if (word == NULL
            || parse_word_field(json_object_string(word, "value", NULL),
                                &value) != 0) {
        snprintf(err, err_size, "plan: conversion-helper at 0x%llx has no "
                 "word", (unsigned long long)stub->site);
        return -1;
    }
    if (value <= UINT32_MAX
            && conversion_service_by_word((uint32_t)value) != NULL) {
        stub->word = (uint32_t)value;
        return 0;
    }
    snprintf(err, err_size, "plan: unimplemented conversion-helper word "
             "0x%08llx at 0x%llx", (unsigned long long)value,
             (unsigned long long)stub->site);
    return -1;
}

static int parse_dsply_stub(PpcStub *stub, const Json *item, char *err,
                            size_t err_size)
{
    int64_t response = json_object_number(item, "response_size", -1);
    if (response != 48) {
        snprintf(err, err_size, "plan: dsply at 0x%llx has response_size "
                 "%lld (expected 48)", (unsigned long long)stub->site,
                 (long long)response);
        return -1;
    }
    return 0;
}

/* Encode the run's job user profile as the 10 CP037 positions the McOnTobi
 * callers copy (`ld` 8 bytes + `lhz` 2 bytes).  Nothing is defaulted: an
 * absent, too long or unencodable user is a loud stop. */
static int curruser_encode(PpcMachine *machine, const PpcStub *stub,
                           uint8_t out[10], char *err, size_t err_size)
{
    size_t length;
    size_t i;
    if (!machine->job_user_set || machine->job_user[0] == '\0') {
        snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: no job user "
                 "configured (pass --job-user NAME)", (unsigned long long)
                 (machine->lr >= 4 ? machine->lr - 4 : stub->site));
        return -1;
    }
    length = strlen(machine->job_user);
    if (length > 10) {
        snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: job user "
                 "'%s' is %zu characters; the RPG field is 10",
                 (unsigned long long)(machine->lr >= 4
                                      ? machine->lr - 4 : stub->site),
                 machine->job_user, length);
        return -1;
    }
    memset(out, 0x40, 10);
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)machine->job_user[i];
        int ebcdic = -1;
        size_t j;
        if (c < 0x20 || c > 0x7e) {
            snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: job user "
                     "byte 0x%02x has no CP037 representation",
                     (unsigned long long)(machine->lr >= 4
                                          ? machine->lr - 4 : stub->site),
                     (unsigned)c);
            return -1;
        }
        for (j = 0; j < 256; j++) {
            if (ibmi_cp037[j] == c) {
                ebcdic = (int)j;
                break;
            }
        }
        if (ebcdic < 0) {
            snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: job user "
                     "character '%c' has no CP037 representation",
                     (unsigned long long)(machine->lr >= 4
                                          ? machine->lr - 4 : stub->site),
                     c);
            return -1;
        }
        out[i] = (uint8_t)ebcdic;
    }
    return 0;
}

/* The caller's only consumed output is the 10 bytes reached from the tagged
 * quad it built at descriptor +32 (the stq at 0x4178 in ART201/ART202). */
static int curruser_output_address(PpcMachine *machine, const PpcStub *stub,
                                   uint64_t *address, char *err,
                                   size_t err_size)
{
    uint64_t descriptor = machine->gpr[3];
    uint64_t target = 0;
    uint64_t site = machine->lr >= 4 ? machine->lr - 4 : stub->site;
    if (machine->partial[3] != 0) {
        snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: r3 holds "
                 "unknown descriptor bits", (unsigned long long)site);
        return -1;
    }
    if (descriptor >= machine->mem_size
            || machine->mem_size - (size_t)descriptor < 48) {
        snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: descriptor "
                 "0x%llx is outside the image", (unsigned long long)site,
                 (unsigned long long)descriptor);
        return -1;
    }
    if (!opaque_mi_quad_target(machine, descriptor + 32, &target)) {
        snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: descriptor "
                 "+32 is not a known tagged pointer", (unsigned long long)site);
        return -1;
    }
    if (target >= machine->mem_size
            || machine->mem_size - (size_t)target < 10) {
        snprintf(err, err_size, "_QRNX_GET_CURRUSER at 0x%llx: output "
                 "pointer 0x%llx cannot hold 10 bytes",
                 (unsigned long long)site, (unsigned long long)target);
        return -1;
    }
    *address = target;
    return 0;
}

/* _QRNX_DT_CVT / _QRNX_DT_INC: thin PowerPC-AS ABI shims delegating to
 * CPU-agnostic ibmi_dt_convert() / ibmi_dt_add_iso10(). */
static const uint8_t dt_options[8] = {0x01, 0, 0, 0, 0, 0, 0, 0};

static int dt_read_format(PpcMachine *machine, uint64_t descriptor,
                          uint64_t site, IbmiDtFormat *format,
                          uint64_t *data, char *err, size_t err_size)
{
    size_t i;
    if (descriptor >= machine->mem_size
            || machine->mem_size - (size_t)descriptor < 32) {
        snprintf(err, err_size, "_QRNX_DT_CVT at 0x%llx: descriptor 0x%llx "
                 "is outside the image", (unsigned long long)site,
                 (unsigned long long)descriptor);
        return -1;
    }
    if (machine->unknown_mem_count != 0
            && ppc_mem_unknown_any(machine, descriptor, 16)) {
        snprintf(err, err_size, "_QRNX_DT_CVT at 0x%llx: descriptor 0x%llx "
                 "holds unknown format bytes", (unsigned long long)site,
                 (unsigned long long)descriptor);
        return -1;
    }
    for (i = 9; i < 16; i++) {
        if (machine->mem[descriptor + i] != 0) {
            snprintf(err, err_size, "_QRNX_DT_CVT at 0x%llx: descriptor "
                     "0x%llx byte +%zu is 0x%02x (only 0x00 is evidenced)",
                     (unsigned long long)site, (unsigned long long)descriptor,
                     i, (unsigned)machine->mem[descriptor + i]);
            return -1;
        }
    }
    format->type = (uint16_t)((machine->mem[descriptor] << 8)
                              | machine->mem[descriptor + 1]);
    format->format = (uint16_t)((machine->mem[descriptor + 2] << 8)
                                | machine->mem[descriptor + 3]);
    format->length = ((uint32_t)machine->mem[descriptor + 4] << 24)
                   | ((uint32_t)machine->mem[descriptor + 5] << 16)
                   | ((uint32_t)machine->mem[descriptor + 6] << 8)
                   | (uint32_t)machine->mem[descriptor + 7];
    format->separator = machine->mem[descriptor + 8];
    if (!opaque_mi_quad_target(machine, descriptor + 16, data)) {
        snprintf(err, err_size, "_QRNX_DT_CVT at 0x%llx: descriptor 0x%llx "
                 "data pointer is not a known 0x80-tagged pointer",
                 (unsigned long long)site, (unsigned long long)descriptor);
        return -1;
    }
    return 0;
}

int ppc_job_valid_iso_timestamp(const char *s)
{
    return ibmi_dt_valid_iso_timestamp(s);
}

static void run_dt_cvt_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service)
{
    uint64_t block = machine->gpr[3];
    uint64_t site = stub->site;
    uint64_t dest_desc = 0;
    uint64_t source_desc = 0;
    uint64_t dest_data = 0;
    uint64_t source_data = 0;
    uint64_t options_data = 0;
    uint64_t args[1];
    IbmiDtFormat in, out;
    const IbmiDtPair *pair;
    uint8_t result[32];
    size_t i;
    char err[256];
    (void)service;
    err[0] = '\0';
    if (stub->mode != NULL && stub->mode->event_site == PPC_EVENT_LR_MINUS_4
            && machine->lr >= 4) {
        site = (machine->lr - 4) & PPC_MASK64;
    }
    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: argument block "
                          "pointer r3 holds unknown bits",
                          (unsigned long long)site);
    }
    if (block >= machine->mem_size
            || machine->mem_size - (size_t)block < 80) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: argument block "
                          "0x%llx cannot hold 80 bytes",
                          (unsigned long long)site,
                          (unsigned long long)block);
    }
    if (!opaque_mi_quad_target(machine, block + 32, &dest_desc)) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: destination "
                          "descriptor pointer is not a known 0x80-tagged "
                          "pointer", (unsigned long long)site);
    }
    if (!opaque_mi_quad_target(machine, block + 48, &source_desc)) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: source "
                          "descriptor pointer is not a known 0x80-tagged "
                          "pointer", (unsigned long long)site);
    }
    if (dt_read_format(machine, dest_desc, site, &out, &dest_data,
                       err, sizeof(err)) != 0
            || dt_read_format(machine, source_desc, site, &in, &source_data,
                              err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (!opaque_mi_quad_target(machine, block + 64, &options_data)) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: options "
                          "pointer is not a known 0x80-tagged pointer",
                          (unsigned long long)site);
    }
    if (options_data >= machine->mem_size
            || machine->mem_size - (size_t)options_data < 8) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: options "
                          "0x%llx is outside the image",
                          (unsigned long long)site,
                          (unsigned long long)options_data);
    }
    if (machine->unknown_mem_count != 0
            && ppc_mem_unknown_any(machine, options_data, 8)) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: options "
                          "hold unknown bytes", (unsigned long long)site);
    }
    for (i = 0; i < 8; i++) {
        if (machine->mem[options_data + i] != dt_options[i]) {
            ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: options "
                              "0x%016llx are not the evidenced 0x0100000000000000",
                              (unsigned long long)site,
                              (unsigned long long)read_be64_raw(machine,
                                                               options_data));
        }
    }
    pair = ibmi_dt_pair_lookup(&in, &out);
    if (pair == NULL) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: date format "
                          "pair %u/%u/%u/0x%02x -> %u/%u/%u/0x%02x has no "
                          "row in the conversion table",
                          (unsigned long long)site, (unsigned)in.type,
                          (unsigned)in.format, (unsigned)in.length,
                          (unsigned)in.separator, (unsigned)out.type,
                          (unsigned)out.format, (unsigned)out.length,
                          (unsigned)out.separator);
    }
    if (pair->op == IBMI_DT_OP_UNSUPPORTED) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: %s: %s",
                          (unsigned long long)site, pair->name,
                          pair->reason);
    }
    if (source_data >= machine->mem_size
            || machine->mem_size - (size_t)source_data < in.length) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: source data "
                          "0x%llx cannot hold %u bytes",
                          (unsigned long long)site,
                          (unsigned long long)source_data,
                          (unsigned)in.length);
    }
    if (machine->unknown_mem_count != 0
            && ppc_mem_unknown_any(machine, source_data, in.length)) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: source date "
                          "holds unknown bytes", (unsigned long long)site);
    }
    if (dest_data >= machine->mem_size
            || machine->mem_size - (size_t)dest_data < out.length) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: destination "
                          "0x%llx cannot hold %u bytes",
                          (unsigned long long)site,
                          (unsigned long long)dest_data,
                          (unsigned)out.length);
    }
    if (ibmi_dt_convert(&in, &machine->mem[source_data], &out, result,
                        err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "_QRNX_DT_CVT at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    args[0] = block;
    capture_call(machine, "_QRNX_DT_CVT", args, 1, site);
    ppc_write_bytes(machine, dest_data, result, out.length);
    clobber_volatile(machine);
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

static void run_dt_chk_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service)
{
    uint64_t block = machine->gpr[3];
    uint64_t site = stub->site;
    uint64_t source_desc = 0;
    uint64_t status_ptr = 0;
    uint64_t source_data = 0;
    uint64_t args[1];
    IbmiDtFormat in;
    IbmiDtFormat iso_out = {1, 3, 10, 0x60};
    const IbmiDtPair *pair;
    uint8_t tmp[32];
    uint8_t status_buf[8];
    uint32_t rc_code = 0u;
    char err[256];
    (void)service;
    err[0] = '\0';
    if (stub->mode != NULL && stub->mode->event_site == PPC_EVENT_LR_MINUS_4
            && machine->lr >= 4) {
        site = (machine->lr - 4) & PPC_MASK64;
    }
    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: argument block "
                          "pointer r3 holds unknown bits",
                          (unsigned long long)site);
    }
    if (block >= machine->mem_size
            || machine->mem_size - (size_t)block < 64) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: argument block "
                          "0x%llx cannot hold 64 bytes",
                          (unsigned long long)site,
                          (unsigned long long)block);
    }
    if (!opaque_mi_quad_target(machine, block + 32, &source_desc)) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: source descriptor "
                          "pointer is not a known 0x80-tagged pointer",
                          (unsigned long long)site);
    }
    if (!opaque_mi_quad_target(machine, block + 48, &status_ptr)) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: status output "
                          "pointer is not a known 0x80-tagged pointer",
                          (unsigned long long)site);
    }
    if (dt_read_format(machine, source_desc, site, &in, &source_data,
                       err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (source_data >= machine->mem_size
            || machine->mem_size - (size_t)source_data < in.length) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: source data "
                          "0x%llx cannot hold %u bytes",
                          (unsigned long long)site,
                          (unsigned long long)source_data,
                          (unsigned)in.length);
    }
    if (machine->unknown_mem_count != 0
            && ppc_mem_unknown_any(machine, source_data, in.length)) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: source date "
                          "holds unknown bytes", (unsigned long long)site);
    }
    if (status_ptr >= machine->mem_size
            || machine->mem_size - (size_t)status_ptr < 8) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: status output "
                          "0x%llx cannot hold 8 bytes",
                          (unsigned long long)site,
                          (unsigned long long)status_ptr);
    }
    pair = ibmi_dt_pair_lookup(&in, &iso_out);
    if (pair == NULL || pair->op == IBMI_DT_OP_UNSUPPORTED) {
        ppc_check_failure(machine, "_QRNX_DT_CHK at 0x%llx: date format "
                          "%u/%u/%u/0x%02x has no validation row",
                          (unsigned long long)site, (unsigned)in.type,
                          (unsigned)in.format, (unsigned)in.length,
                          (unsigned)in.separator);
    }
    if (ibmi_dt_convert(&in, &machine->mem[source_data], &iso_out, tmp,
                        err, sizeof(err)) != 0) {
        rc_code = 112u; /* RPG0112: invalid Date/Time/Timestamp */
    }
    memset(status_buf, 0, sizeof(status_buf));
    status_buf[4] = (uint8_t)((rc_code >> 24) & 0xFFu);
    status_buf[5] = (uint8_t)((rc_code >> 16) & 0xFFu);
    status_buf[6] = (uint8_t)((rc_code >> 8) & 0xFFu);
    status_buf[7] = (uint8_t)(rc_code & 0xFFu);
    args[0] = block;
    capture_call(machine, "_QRNX_DT_CHK", args, 1, site);
    ppc_write_bytes(machine, status_ptr, status_buf, 8);
    clobber_volatile(machine);
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

static void run_dt_inc_dec_service(PpcMachine *machine, const PpcStub *stub,
                                   int is_dec)
{
    const char *op_name = is_dec ? "_QRNX_DT_DEC" : "_QRNX_DT_INC";
    uint64_t block = machine->gpr[3];
    uint64_t site = stub->site;
    uint64_t dest_desc = 0, src_desc = 0, dur_desc = 0, options_data = 0;
    uint64_t dest_data = 0, src_data = 0, dur_data = 0;
    uint64_t args[1];
    IbmiDtFormat out, in, dur;
    uint8_t result[10];
    uint64_t packed;
    int64_t amount = 0;
    size_t i;
    char err[256];
    err[0] = '\0';
    if (stub->mode != NULL && stub->mode->event_site == PPC_EVENT_LR_MINUS_4
            && machine->lr >= 4) {
        site = (machine->lr - 4) & PPC_MASK64;
    }
    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: argument block "
                          "pointer r3 holds unknown bits",
                          (unsigned long long)site);
    }
    if (block >= machine->mem_size
            || machine->mem_size - (size_t)block < 96) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: argument block "
                          "0x%llx cannot hold 96 bytes",
                          (unsigned long long)site,
                          (unsigned long long)block);
    }
    if (!opaque_mi_quad_target(machine, block + 32, &dest_desc)
            || !opaque_mi_quad_target(machine, block + 48, &src_desc)
            || !opaque_mi_quad_target(machine, block + 64, &dur_desc)
            || !opaque_mi_quad_target(machine, block + 80, &options_data)) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: argument block "
                          "pointer is not a known 0x80-tagged pointer",
                          (unsigned long long)site);
    }
    if (dt_read_format(machine, dest_desc, site, &out, &dest_data,
                       err, sizeof(err)) != 0
            || dt_read_format(machine, src_desc, site, &in, &src_data,
                              err, sizeof(err)) != 0
            || dt_read_format(machine, dur_desc, site, &dur, &dur_data,
                              err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (options_data >= machine->mem_size
            || machine->mem_size - (size_t)options_data < 8
            || (machine->unknown_mem_count != 0
                && ppc_mem_unknown_any(machine, options_data, 8))) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: options "
                          "0x%llx outside image or unknown",
                          (unsigned long long)site,
                          (unsigned long long)options_data);
    }
    for (i = 0; i < 8; i++) {
        if (machine->mem[options_data + i] != dt_options[i]) {
            ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: options "
                              "0x%016llx are not the evidenced 0x0100000000000000",
                              (unsigned long long)site,
                              (unsigned long long)read_be64_raw(machine,
                                                                options_data));
        }
    }
    if (!ibmi_dt_is_iso10(&in) || !ibmi_dt_is_iso10(&out)) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: unsupported date "
                          "format %u/%u/%u -> %u/%u/%u (only *ISO 10B)",
                          (unsigned long long)site, (unsigned)in.type,
                          (unsigned)in.format, (unsigned)in.length,
                          (unsigned)out.type, (unsigned)out.format,
                          (unsigned)out.length);
    }
    if (dur.type != 4u || dur.length != 15u || dur.separator != 0xffu
            || (dur.format != IBMI_DT_UNIT_DAYS
                && dur.format != IBMI_DT_UNIT_MONTHS
                && dur.format != IBMI_DT_UNIT_YEARS)) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: unsupported "
                          "duration descriptor %u/0x%x/%u/0x%02x",
                          (unsigned long long)site, (unsigned)dur.type,
                          (unsigned)dur.format, (unsigned)dur.length,
                          (unsigned)dur.separator);
    }
    if (src_data >= machine->mem_size || machine->mem_size - (size_t)src_data < 10
            || dest_data >= machine->mem_size
            || machine->mem_size - (size_t)dest_data < 10
            || dur_data >= machine->mem_size
            || machine->mem_size - (size_t)dur_data < 8) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: operand outside image",
                          (unsigned long long)site);
    }
    if (machine->unknown_mem_count != 0
            && (ppc_mem_unknown_any(machine, src_data, 10)
                || ppc_mem_unknown_any(machine, dur_data, 8))) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: source date or "
                          "duration holds unknown bytes",
                          (unsigned long long)site);
    }
    packed = read_be64_raw(machine, dur_data);
    if (ibmi_dec64_to_i64(packed, &amount) != IBMI_DEC_OK) {
        ppc_check_failure(machine, "_QRNX_DT_INC at 0x%llx: not valid packed "
                          "decimal: 0x%016llx", (unsigned long long)site,
                          (unsigned long long)packed);
    }
    if (ibmi_dt_add_iso10(&machine->mem[src_data], (IbmiDtUnit)dur.format,
                          is_dec ? -amount : amount, result, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s at 0x%llx: %s",
                          op_name, (unsigned long long)site, err);
    }
    args[0] = block;
    capture_call(machine, op_name, args, 1, site);
    ppc_write_bytes(machine, dest_data, result, 10u);
    clobber_volatile(machine);
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

static void run_dt_inc_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service)
{
    (void)service;
    run_dt_inc_dec_service(machine, stub, 0);
}

static void run_dt_dec_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service)
{
    (void)service;
    run_dt_inc_dec_service(machine, stub, 1);
}

/* Evidenced by PUB400 BBS15OR (0x3acc/0x3b84/0x3c3c):
 * 3-arg block at r3: +32=dest_desc (type=5 char digits or type=4 15P0,
 * format=0x0d/0x0e/0x0f, sep=0xff), +48=src_desc (*ISO 10B), +64=options
 * (0x0100000000000000). */
static void run_dt_ext_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service)
{
    static const uint8_t dt_options[8] = {0x01, 0, 0, 0, 0, 0, 0, 0};
    uint64_t block;
    uint64_t dest_desc = 0, src_desc = 0, options_data = 0;
    uint64_t dest_data = 0, src_data = 0;
    uint64_t site = machine->lr >= 4 ? (machine->lr - 4) & PPC_MASK64
                                     : stub->site;
    uint64_t args[1];
    IbmiDtFormat in, out;
    int64_t extracted = 0;
    uint8_t result[16];
    size_t result_len = 0;
    char err[256];
    size_t i;
    (void)service;
    err[0] = '\0';

    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: argument block "
                          "pointer r3 holds unknown bits", (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (!opaque_mi_quad_target(machine, block + 32, &dest_desc)
            || !opaque_mi_quad_target(machine, block + 48, &src_desc)
            || !opaque_mi_quad_target(machine, block + 64, &options_data)) {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: argument block "
                          "pointer is not a known 0x80-tagged pointer",
                          (unsigned long long)site);
    }
    if (dt_read_format(machine, dest_desc, site, &out, &dest_data,
                       err, sizeof(err)) != 0
            || dt_read_format(machine, src_desc, site, &in, &src_data,
                              err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (options_data >= machine->mem_size
            || machine->mem_size - (size_t)options_data < 8
            || (machine->unknown_mem_count != 0
                && ppc_mem_unknown_any(machine, options_data, 8))) {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: options "
                          "0x%llx outside image or unknown",
                          (unsigned long long)site,
                          (unsigned long long)options_data);
    }
    for (i = 0; i < 8; i++) {
        if (machine->mem[options_data + i] != dt_options[i]) {
            ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: options "
                              "0x%016llx are not the evidenced 0x0100000000000000",
                              (unsigned long long)site,
                              (unsigned long long)read_be64_raw(machine,
                                                                options_data));
        }
    }
    if (!ibmi_dt_is_iso10(&in)) {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: unsupported source "
                          "format %u/%u/%u (only *ISO 10B)",
                          (unsigned long long)site, (unsigned)in.type,
                          (unsigned)in.format, (unsigned)in.length);
    }
    if (src_data >= machine->mem_size || machine->mem_size - (size_t)src_data < 10
            || (machine->unknown_mem_count != 0
                && ppc_mem_unknown_any(machine, src_data, 10))) {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: source date "
                          "outside image or unknown", (unsigned long long)site);
    }
    if (ibmi_dt_extract_iso10(&machine->mem[src_data], (IbmiDtUnit)out.format,
                              &extracted, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    if (out.type == 5u && out.separator == 0xffu
            && out.length >= 1u && out.length <= 15u) {
        uint64_t v = extracted < 0 ? 0u : (uint64_t)extracted;
        result_len = (size_t)out.length;
        for (i = result_len; i > 0; i--) {
            result[i - 1] = (uint8_t)(0xF0u + (v % 10u));
            v /= 10u;
        }
    } else if (out.type == 4u && out.length == 15u && out.separator == 0xffu) {
        uint64_t packed = 0;
        if (ibmi_dec64_from_i64(extracted, &packed) != IBMI_DEC_OK) {
            ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: packed overflow",
                              (unsigned long long)site);
        }
        result_len = 8u;
        for (i = 0; i < 8u; i++) {
            result[i] = (uint8_t)((packed >> (56u - i * 8u)) & 0xFFu);
        }
    } else {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: unsupported target "
                          "descriptor %u/0x%x/%u/0x%02x",
                          (unsigned long long)site, (unsigned)out.type,
                          (unsigned)out.format, (unsigned)out.length,
                          (unsigned)out.separator);
    }
    if (dest_data >= machine->mem_size
            || machine->mem_size - (size_t)dest_data < result_len) {
        ppc_check_failure(machine, "_QRNX_DT_EXT at 0x%llx: dest outside image",
                          (unsigned long long)site);
    }
    args[0] = block;
    capture_call(machine, "_QRNX_DT_EXT", args, 1, site);
    ppc_write_bytes(machine, dest_data, result, result_len);
    clobber_volatile(machine);
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

/* Evidenced by PUB400 BBS15OR (0x3eb0):
 * 4-arg block at r3: +32=dest_desc (type=4 15P0, format=0x0d/0x0e/0x0f,
 * sep=0xff), +48=a_desc (*ISO 10B), +64=b_desc (*ISO 10B), +80=options
 * (0x0100000000000000). */
static void run_dt_sub_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service)
{
    static const uint8_t dt_options[8] = {0x01, 0, 0, 0, 0, 0, 0, 0};
    uint64_t block;
    uint64_t dest_desc = 0, a_desc = 0, b_desc = 0, options_data = 0;
    uint64_t dest_data = 0, a_data = 0, b_data = 0;
    uint64_t site = machine->lr >= 4 ? (machine->lr - 4) & PPC_MASK64
                                     : stub->site;
    uint64_t args[1];
    IbmiDtFormat out, fa, fb;
    int64_t diff = 0;
    uint64_t packed = 0;
    uint8_t result[8];
    char err[256];
    size_t i;
    (void)service;
    err[0] = '\0';

    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: argument block "
                          "pointer r3 holds unknown bits", (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (!opaque_mi_quad_target(machine, block + 32, &dest_desc)
            || !opaque_mi_quad_target(machine, block + 48, &a_desc)
            || !opaque_mi_quad_target(machine, block + 64, &b_desc)
            || !opaque_mi_quad_target(machine, block + 80, &options_data)) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: argument block "
                          "pointer is not a known 0x80-tagged pointer",
                          (unsigned long long)site);
    }
    if (dt_read_format(machine, dest_desc, site, &out, &dest_data,
                       err, sizeof(err)) != 0
            || dt_read_format(machine, a_desc, site, &fa, &a_data,
                              err, sizeof(err)) != 0
            || dt_read_format(machine, b_desc, site, &fb, &b_data,
                              err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (options_data >= machine->mem_size
            || machine->mem_size - (size_t)options_data < 8
            || (machine->unknown_mem_count != 0
                && ppc_mem_unknown_any(machine, options_data, 8))) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: options "
                          "0x%llx outside image or unknown",
                          (unsigned long long)site,
                          (unsigned long long)options_data);
    }
    for (i = 0; i < 8; i++) {
        if (machine->mem[options_data + i] != dt_options[i]) {
            ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: options "
                              "0x%016llx are not the evidenced 0x0100000000000000",
                              (unsigned long long)site,
                              (unsigned long long)read_be64_raw(machine,
                                                                options_data));
        }
    }
    if (!ibmi_dt_is_iso10(&fa) || !ibmi_dt_is_iso10(&fb)) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: unsupported date "
                          "format %u/%u/%u - %u/%u/%u (only *ISO 10B)",
                          (unsigned long long)site, (unsigned)fa.type,
                          (unsigned)fa.format, (unsigned)fa.length,
                          (unsigned)fb.type, (unsigned)fb.format,
                          (unsigned)fb.length);
    }
    if (out.type != 4u || out.length != 15u || out.separator != 0xffu) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: unsupported target "
                          "descriptor %u/0x%x/%u/0x%02x",
                          (unsigned long long)site, (unsigned)out.type,
                          (unsigned)out.format, (unsigned)out.length,
                          (unsigned)out.separator);
    }
    if (a_data >= machine->mem_size || machine->mem_size - (size_t)a_data < 10
            || b_data >= machine->mem_size
            || machine->mem_size - (size_t)b_data < 10
            || dest_data >= machine->mem_size
            || machine->mem_size - (size_t)dest_data < 8) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: operand outside image",
                          (unsigned long long)site);
    }
    if (machine->unknown_mem_count != 0
            && (ppc_mem_unknown_any(machine, a_data, 10)
                || ppc_mem_unknown_any(machine, b_data, 10))) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: source date holds "
                          "unknown bytes", (unsigned long long)site);
    }
    if (ibmi_dt_diff_iso10(&machine->mem[a_data], &machine->mem[b_data],
                           (IbmiDtUnit)out.format, &diff,
                           err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    if (ibmi_dec64_from_i64(diff, &packed) != IBMI_DEC_OK) {
        ppc_check_failure(machine, "_QRNX_DT_SUB at 0x%llx: packed overflow",
                          (unsigned long long)site);
    }
    for (i = 0; i < 8u; i++) {
        result[i] = (uint8_t)((packed >> (56u - i * 8u)) & 0xFFu);
    }
    args[0] = block;
    capture_call(machine, "_QRNX_DT_SUB", args, 1, site);
    ppc_write_bytes(machine, dest_data, result, 8u);
    clobber_volatile(machine);
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

static void run_dt_cmp_service(PpcMachine *machine, const PpcStub *stub,
                               const PpcServiceDesc *service)
{
    static const IbmiDtFormat iso_fmt = {1u, 3u, 10u, 0x60u};
    uint64_t block = 0, a_desc = 0, b_desc = 0, options_data = 0;
    uint64_t a_data = 0, b_data = 0;
    uint64_t site = machine->lr >= 4 ? (machine->lr - 4) & PPC_MASK64
                                     : stub->site;
    uint64_t args[1];
    IbmiDtFormat fa, fb;
    uint8_t a_iso[10], b_iso[10];
    int cmp = 0;
    char err[256];
    (void)service;
    err[0] = '\0';

    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "_QRNX_DT_CMP at 0x%llx: argument block "
                          "pointer r3 holds unknown bits", (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (!opaque_mi_quad_target(machine, block + 32, &a_desc)
            || !opaque_mi_quad_target(machine, block + 48, &b_desc)
            || !opaque_mi_quad_target(machine, block + 64, &options_data)) {
        ppc_check_failure(machine, "_QRNX_DT_CMP at 0x%llx: argument block "
                          "pointer is not a known 0x80-tagged pointer",
                          (unsigned long long)site);
    }
    if (dt_read_format(machine, a_desc, site, &fa, &a_data,
                       err, sizeof(err)) != 0
            || dt_read_format(machine, b_desc, site, &fb, &b_data,
                              err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (options_data >= machine->mem_size
            || machine->mem_size - (size_t)options_data < 8
            || (machine->unknown_mem_count != 0
                && ppc_mem_unknown_any(machine, options_data, 8))) {
        ppc_check_failure(machine, "_QRNX_DT_CMP at 0x%llx: options "
                          "0x%llx outside image or unknown",
                          (unsigned long long)site,
                          (unsigned long long)options_data);
    }
    if (fa.length == 0 || a_data >= machine->mem_size
            || machine->mem_size - (size_t)a_data < fa.length
            || fb.length == 0 || b_data >= machine->mem_size
            || machine->mem_size - (size_t)b_data < fb.length) {
        ppc_check_failure(machine, "_QRNX_DT_CMP at 0x%llx: operand outside image",
                          (unsigned long long)site);
    }
    if (machine->unknown_mem_count != 0
            && (ppc_mem_unknown_any(machine, a_data, fa.length)
                || ppc_mem_unknown_any(machine, b_data, fb.length))) {
        ppc_check_failure(machine, "_QRNX_DT_CMP at 0x%llx: source date holds "
                          "unknown bytes", (unsigned long long)site);
    }
    if (ibmi_dt_is_iso10(&fa)) {
        memcpy(a_iso, &machine->mem[a_data], 10u);
    } else if (ibmi_dt_convert(&fa, &machine->mem[a_data], &iso_fmt, a_iso,
                               err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "_QRNX_DT_CMP at 0x%llx: left date %s",
                          (unsigned long long)site, err);
    }
    if (ibmi_dt_is_iso10(&fb)) {
        memcpy(b_iso, &machine->mem[b_data], 10u);
    } else if (ibmi_dt_convert(&fb, &machine->mem[b_data], &iso_fmt, b_iso,
                               err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "_QRNX_DT_CMP at 0x%llx: right date %s",
                          (unsigned long long)site, err);
    }
    cmp = memcmp(a_iso, b_iso, 10u);
    args[0] = block;
    capture_call(machine, "_QRNX_DT_CMP", args, 1, site);
    clobber_volatile(machine);
    machine->gpr[3] = (cmp < 0) ? (uint64_t)(int64_t)-1 : (cmp > 0) ? 1u : 0u;
    machine->partial[3] = 0;
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

static void run_curruser_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    uint8_t result[10];
    uint64_t address = 0;
    uint64_t site = machine->lr >= 4 ? (machine->lr - 4) & PPC_MASK64
                                     : stub->site;
    uint64_t args[1];
    char err[256];
    (void)service;
    err[0] = '\0';

    if (curruser_output_address(machine, stub, &address, err,
                                sizeof(err)) != 0
            || curruser_encode(machine, stub, result, err,
                               sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    args[0] = machine->gpr[3];
    capture_call(machine, "_QRNX_GET_CURRUSER", args, 1, site);
    ppc_write_bytes(machine, address, result, sizeof(result));
    clobber_volatile(machine);
    /* The caller's `bl` already set LR to the instruction after 0x417c; the
     * service returns there and leaves LR alone. */
    machine->pc = machine->lr;
}

static uint64_t runtime_import_site(const PpcMachine *machine,
                                    const PpcStub *stub)
{
    return (stub->mode != NULL && stub->mode->event_site == PPC_EVENT_LR_MINUS_4
            && machine->lr >= 4)
        ? ((machine->lr - 4) & PPC_MASK64)
        : stub->site;
}

static void runtime_import_return(PpcMachine *machine, const PpcStub *stub)
{
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

/* _QRNX_GET_ASSOC_CCSID(block, ccsid, flag): evidenced for CCSID 273 and
 * flag 0 or 1 in ORD201 (*INZSR); returns 0 in r3. */
static void run_assoc_ccsid_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service)
{
    uint64_t site = runtime_import_site(machine, stub);
    uint64_t args[3];
    (void)service;
    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0) {
        ppc_check_failure(machine, "_QRNX_GET_ASSOC_CCSID at 0x%llx: unknown "
                          "input register", (unsigned long long)site);
    }
    if ((machine->gpr[4] != 0ull && machine->gpr[4] != 273ull)
            || (machine->gpr[5] != 0ull && machine->gpr[5] != 1ull)) {
        ppc_check_failure(machine, "_QRNX_GET_ASSOC_CCSID at 0x%llx: "
                          "unsupported CCSID %llu / flag %llu",
                          (unsigned long long)site,
                          (unsigned long long)machine->gpr[4],
                          (unsigned long long)machine->gpr[5]);
    }
    args[0] = machine->gpr[3];
    args[1] = machine->gpr[4];
    args[2] = machine->gpr[5];
    capture_call(machine, "_QRNX_GET_ASSOC_CCSID", args, 3, site);
    clobber_volatile(machine);
    machine->gpr[3] = 0;
    machine->partial[3] = 0;
    runtime_import_return(machine, stub);
}

/* _QRNX_CONV_SETUP(block, to_ccsid, from_ccsid, opt): block+48 holds a
 * 0x80-tagged pointer to a 52-byte conversion entry struct.  ORD201 /
 * dump-sql-701 prove to=273, from=0/273, opt=0 writes +4=273, +8=273,
 * +12=57, +16=1, +20=1, +24..51=0 and returns 0 in r3. */
static void run_conv_setup_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    uint64_t site = runtime_import_site(machine, stub);
    uint64_t block;
    uint64_t entry_addr = 0;
    uint8_t entry[52];
    uint64_t args[4];
    (void)service;
    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0) {
        ppc_check_failure(machine, "_QRNX_CONV_SETUP at 0x%llx: unknown input "
                          "register", (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (block >= machine->mem_size || machine->mem_size - (size_t)block < 64) {
        ppc_check_failure(machine, "_QRNX_CONV_SETUP at 0x%llx: block 0x%llx "
                          "is outside image", (unsigned long long)site,
                          (unsigned long long)block);
    }
    if (!opaque_mi_quad_target(machine, block + 48, &entry_addr)) {
        ppc_check_failure(machine, "_QRNX_CONV_SETUP at 0x%llx: block+48 is "
                          "not a known tagged pointer",
                          (unsigned long long)site);
    }
    if (entry_addr >= machine->mem_size
            || machine->mem_size - (size_t)entry_addr < sizeof(entry)
            || opaque_mi_unknown_bytes(machine, entry_addr, 0, sizeof(entry))) {
        ppc_check_failure(machine, "_QRNX_CONV_SETUP at 0x%llx: conversion "
                          "entry 0x%llx is invalid or unknown",
                          (unsigned long long)site,
                          (unsigned long long)entry_addr);
    }
    if (machine->gpr[4] != 273ull
            || (machine->gpr[5] != 0ull && machine->gpr[5] != 273ull)
            || machine->gpr[6] != 0ull) {
        ppc_check_failure(machine, "_QRNX_CONV_SETUP at 0x%llx: unsupported "
                          "CCSID setup to=%llu from=%llu opt=%llu",
                          (unsigned long long)site,
                          (unsigned long long)machine->gpr[4],
                          (unsigned long long)machine->gpr[5],
                          (unsigned long long)machine->gpr[6]);
    }
    memset(entry, 0, sizeof(entry));
    put_be32(entry + 4, 273u);
    put_be32(entry + 8, 273u);
    put_be32(entry + 12, 57u);
    put_be32(entry + 16, 1u);
    put_be32(entry + 20, 1u);
    args[0] = block;
    args[1] = machine->gpr[4];
    args[2] = machine->gpr[5];
    args[3] = machine->gpr[6];
    capture_call(machine, "_QRNX_CONV_SETUP", args, 4, site);
    ppc_write_bytes(machine, entry_addr, entry, sizeof(entry));
    clobber_volatile(machine);
    machine->gpr[3] = 0;
    machine->partial[3] = 0;
    runtime_import_return(machine, stub);
}

/* _QRNX_CONV_CLOSE(block, count): block+32 holds a 0x80-tagged pointer to the
 * 52-byte conversion entry; zeroes the 52 bytes. */
static void run_conv_close_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    uint64_t site = runtime_import_site(machine, stub);
    uint64_t block;
    uint64_t entry_addr = 0;
    uint8_t zeros[52];
    uint64_t args[2];
    (void)service;
    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_check_failure(machine, "_QRNX_CONV_CLOSE at 0x%llx: unknown input "
                          "register", (unsigned long long)site);
    }
    if (machine->gpr[4] != 1ull) {
        ppc_check_failure(machine, "_QRNX_CONV_CLOSE at 0x%llx: unsupported "
                          "count %llu", (unsigned long long)site,
                          (unsigned long long)machine->gpr[4]);
    }
    block = machine->gpr[3];
    if (block >= machine->mem_size || machine->mem_size - (size_t)block < 48) {
        ppc_check_failure(machine, "_QRNX_CONV_CLOSE at 0x%llx: block 0x%llx "
                          "is outside image", (unsigned long long)site,
                          (unsigned long long)block);
    }
    if (!opaque_mi_quad_target(machine, block + 32, &entry_addr)) {
        ppc_check_failure(machine, "_QRNX_CONV_CLOSE at 0x%llx: block+32 is "
                          "not a known tagged pointer",
                          (unsigned long long)site);
    }
    if (entry_addr >= machine->mem_size
            || machine->mem_size - (size_t)entry_addr < sizeof(zeros)) {
        ppc_check_failure(machine, "_QRNX_CONV_CLOSE at 0x%llx: conversion "
                          "entry 0x%llx cannot hold 52 bytes",
                          (unsigned long long)site,
                          (unsigned long long)entry_addr);
    }
    memset(zeros, 0, sizeof(zeros));
    args[0] = block;
    args[1] = machine->gpr[4];
    capture_call(machine, "_QRNX_CONV_CLOSE", args, 2, site);
    ppc_write_bytes(machine, entry_addr, zeros, sizeof(zeros));
    clobber_volatile(machine);
    runtime_import_return(machine, stub);
}

/* _QRNX_ASSIGN_GEN(block, dst_len, src_len, pad_len): copies min(dst, src)
 * bytes from block+80 into block+32, pads remainder cyclically from block+112,
 * validates CCSID conversion entry at block+144 and options at block+192, and
 * writes int32 rc/trunc to block+160 and block+176. */
static void run_assign_gen_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    uint64_t site = runtime_import_site(machine, stub);
    uint64_t block;
    uint64_t dst_len;
    uint64_t src_len;
    uint64_t pad_len;
    uint64_t dst_addr = 0;
    uint64_t src_addr = 0;
    uint64_t pad_addr = 0;
    uint64_t conv_addr = 0;
    uint64_t rc_addr = 0;
    uint64_t trunc_addr = 0;
    uint64_t opt_addr = 0;
    uint32_t from_ccsid;
    uint32_t to_ccsid;
    uint32_t copy_len;
    uint32_t trunc_flag;
    uint8_t out_buf[4096];
    uint8_t be4[4];
    uint64_t args[4];
    size_t i;
    (void)service;
    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: unknown input "
                          "register", (unsigned long long)site);
    }
    block = machine->gpr[3];
    dst_len = machine->gpr[4];
    src_len = machine->gpr[5];
    pad_len = machine->gpr[6];
    if (dst_len > sizeof(out_buf) || src_len > sizeof(out_buf)
            || pad_len == 0 || pad_len > 64) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: unsupported "
                          "lengths dst=%llu src=%llu pad=%llu",
                          (unsigned long long)site,
                          (unsigned long long)dst_len,
                          (unsigned long long)src_len,
                          (unsigned long long)pad_len);
    }
    if (block >= machine->mem_size || machine->mem_size - (size_t)block < 208) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: block 0x%llx "
                          "is outside image", (unsigned long long)site,
                          (unsigned long long)block);
    }
    if (!opaque_mi_quad_target(machine, block + 32, &dst_addr)
            || !opaque_mi_quad_target(machine, block + 80, &src_addr)
            || !opaque_mi_quad_target(machine, block + 112, &pad_addr)
            || !opaque_mi_quad_target(machine, block + 144, &conv_addr)
            || !opaque_mi_quad_target(machine, block + 160, &rc_addr)
            || !opaque_mi_quad_target(machine, block + 176, &trunc_addr)
            || !opaque_mi_quad_target(machine, block + 192, &opt_addr)) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: descriptor "
                          "holds an invalid tagged pointer",
                          (unsigned long long)site);
    }
    if (dst_addr >= machine->mem_size
            || machine->mem_size - (size_t)dst_addr < (size_t)dst_len
            || src_addr >= machine->mem_size
            || machine->mem_size - (size_t)src_addr < (size_t)src_len
            || pad_addr >= machine->mem_size
            || machine->mem_size - (size_t)pad_addr < (size_t)pad_len
            || conv_addr >= machine->mem_size
            || machine->mem_size - (size_t)conv_addr < 52u
            || rc_addr >= machine->mem_size
            || machine->mem_size - (size_t)rc_addr < 4u
            || trunc_addr >= machine->mem_size
            || machine->mem_size - (size_t)trunc_addr < 4u
            || opt_addr >= machine->mem_size
            || machine->mem_size - (size_t)opt_addr < 4u) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: target buffer "
                          "is outside image", (unsigned long long)site);
    }
    if (opaque_mi_unknown_bytes(machine, src_addr, 0, (size_t)src_len)
            || opaque_mi_unknown_bytes(machine, pad_addr, 0, (size_t)pad_len)
            || opaque_mi_unknown_bytes(machine, conv_addr, 0, 24u)
            || opaque_mi_unknown_bytes(machine, opt_addr, 0, 4u)) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: input bytes "
                          "are unknown", (unsigned long long)site);
    }
    if (read_be32_raw(machine, opt_addr) != 0u) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: unsupported "
                          "options word 0x%08x", (unsigned long long)site,
                          read_be32_raw(machine, opt_addr));
    }
    to_ccsid = read_be32_raw(machine, conv_addr + 4);
    from_ccsid = read_be32_raw(machine, conv_addr + 8);
    if (to_ccsid != 273u || from_ccsid != 273u) {
        ppc_check_failure(machine, "_QRNX_ASSIGN_GEN at 0x%llx: unsupported "
                          "conversion CCSIDs to=%u from=%u",
                          (unsigned long long)site, to_ccsid, from_ccsid);
    }
    copy_len = (uint32_t)(src_len < dst_len ? src_len : dst_len);
    trunc_flag = src_len > dst_len ? 1u : 0u;
    if (copy_len != 0) {
        memcpy(out_buf, machine->mem + src_addr, copy_len);
    }
    for (i = copy_len; i < (size_t)dst_len; i++) {
        out_buf[i] = machine->mem[pad_addr + ((i - copy_len) % (size_t)pad_len)];
    }
    args[0] = block;
    args[1] = dst_len;
    args[2] = src_len;
    args[3] = pad_len;
    capture_call(machine, "_QRNX_ASSIGN_GEN", args, 4, site);
    ppc_write_bytes(machine, dst_addr, out_buf, (size_t)dst_len);
    put_be32(be4, 0u);
    ppc_write_bytes(machine, rc_addr, be4, 4u);
    put_be32(be4, trunc_flag);
    ppc_write_bytes(machine, trunc_addr, be4, 4u);
    clobber_volatile(machine);
    runtime_import_return(machine, stub);
}

/* CEE4RAGE(procedure, fc): validates block+32 holds a 0x80 pointer to a 0xA1
 * procedure pointer and block+48 is either 16 omitted zero bytes or a 0x80
 * pointer to a 12-byte CEE feedback code (zeroed for CEE0000). */
static void run_cee4rage_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    uint64_t site = runtime_import_site(machine, stub);
    uint64_t block;
    uint64_t proc_slot = 0;
    uint64_t fc_addr = 0;
    int has_fc = 0;
    size_t proc_block;
    size_t i;
    uint64_t args[2];
    (void)service;
    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "CEE4RAGE at 0x%llx: unknown descriptor r3",
                          (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (block >= machine->mem_size || machine->mem_size - (size_t)block < 64) {
        ppc_check_failure(machine, "CEE4RAGE at 0x%llx: descriptor 0x%llx is "
                          "outside image", (unsigned long long)site,
                          (unsigned long long)block);
    }
    if (!opaque_mi_quad_target(machine, block + 32, &proc_slot)
            || (proc_slot & 0xfull) != 0
            || proc_slot >= machine->mem_size
            || machine->mem_size - (size_t)proc_slot < 16u
            || opaque_mi_unknown_bytes(machine, proc_slot, 0, 16u)) {
        ppc_check_failure(machine, "CEE4RAGE at 0x%llx: procedure slot "
                          "0x%llx is invalid or unknown",
                          (unsigned long long)site,
                          (unsigned long long)proc_slot);
    }
    proc_block = (size_t)(proc_slot >> 4);
    if (!machine->tag_known[proc_block]
            || machine->mem_tags[proc_block] != 0x8000000000000000ull
            || machine->mem[proc_slot] != 0xA1u) {
        ppc_check_failure(machine, "CEE4RAGE at 0x%llx: procedure pointer at "
                          "0x%llx is not a 0xA1 procedure pointer",
                          (unsigned long long)site,
                          (unsigned long long)proc_slot);
    }
    if (opaque_mi_unknown_bytes(machine, block + 48, 0, 16u)) {
        ppc_check_failure(machine, "CEE4RAGE at 0x%llx: block+48 holds "
                          "unknown bytes", (unsigned long long)site);
    }
    for (i = 0; i < 16u; i++) {
        if (machine->mem[block + 48 + i] != 0u) {
            has_fc = 1;
            break;
        }
    }
    if (has_fc) {
        if (!opaque_mi_quad_target(machine, block + 48, &fc_addr)
                || fc_addr >= machine->mem_size
                || machine->mem_size - (size_t)fc_addr < 12u) {
            ppc_check_failure(machine, "CEE4RAGE at 0x%llx: block+48 feedback "
                              "pointer is invalid", (unsigned long long)site);
        }
    }
    args[0] = proc_slot;
    args[1] = fc_addr;
    capture_call(machine, "CEE4RAGE", args, 2, site);
    if (has_fc) {
        uint8_t zeros[12];
        memset(zeros, 0, sizeof(zeros));
        ppc_write_bytes(machine, fc_addr, zeros, sizeof(zeros));
    }
    clobber_volatile(machine);
    runtime_import_return(machine, stub);
}

static void run_cl_command_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    (void)service;
    ibmi_cl_command(machine, stub, machine->cl_job);
}

static void run_cl_message_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    (void)service;
    ibmi_cl_message(machine, stub, machine->cl_job);
}

/* ------------------------------------------------------------------ */
/* Record-store and data-area services                                */
/*                                                                    */
/* The caller contract is data: one site row, one output row per       */
/* defined byte, one variant row per evidenced operation.  The FCB is  */
/* the tagged target at descriptor +32 and every other caller byte is  */
/* an FCB- or argument-relative offset, so no handler knows a program  */
/* static base or a caller PC.                                        */
/* ------------------------------------------------------------------ */

static uint64_t db_call_site(const PpcMachine *machine, const PpcStub *stub)
{
    if (stub->mode != NULL && stub->mode->event_site == PPC_EVENT_SITE) {
        return stub->site;
    }
    return machine->lr >= 4 ? (machine->lr - 4) & PPC_MASK64 : stub->site;
}

static void db_finish_call(PpcMachine *machine, const PpcStub *stub)
{
    clobber_volatile(machine);
    if (stub->mode != NULL && stub->mode->return_pc == PPC_RETURN_SITE_PLUS_4) {
        machine->pc = (stub->site + 4) & PPC_MASK64;
    } else {
        machine->pc = machine->lr;
    }
}

/* Dynamic FCB / RnfFile_T / MI UFCB ABI decoding below. */

static uint16_t read_be16_raw(const PpcMachine *machine, uint64_t addr)
{
    return (uint16_t)(((uint16_t)machine->mem[addr] << 8)
                      | (uint16_t)machine->mem[addr + 1]);
}

static int da_ebcdic_name(const uint8_t *bytes, size_t length,
                          char *out, size_t out_size);

static void write_space_pointer(PpcMachine *machine, uint64_t pointer_at,
                                uint64_t target)
{
    uint8_t pointer[16];
    put_be64(pointer, 0x8000000000000000ull);
    put_be64(pointer + 8, target);
    ppc_write_bytes(machine, pointer_at, pointer, sizeof(pointer));
    ppc_set_tag(machine, pointer_at, 0x8000000000000000ull);
}

static int db_ascii_to_ebcdic10(const char *ascii, uint8_t out[10],
                                char *err, size_t err_size)
{
    size_t i;
    size_t len = ascii != NULL ? strlen(ascii) : 0;
    if (len == 0 || len > 10) {
        snprintf(err, err_size, "db: invalid format name '%s'",
                 ascii != NULL ? ascii : "(null)");
        return -1;
    }
    memset(out, 0x40, 10);
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)ascii[i];
        int ebcdic = -1;
        size_t j;
        if (c < 0x20 || c > 0x7E) {
            snprintf(err, err_size, "db: format char 0x%02x has no CP037",
                     (unsigned)c);
            return -1;
        }
        for (j = 0; j < 256; j++) {
            if (ibmi_cp037[j] == c) {
                ebcdic = (int)j;
                break;
            }
        }
        if (ebcdic < 0) {
            snprintf(err, err_size, "db: format char '%c' has no CP037", c);
            return -1;
        }
        out[i] = (uint8_t)ebcdic;
    }
    return 0;
}

static int db_bytes_all_val(const PpcMachine *machine, uint64_t addr,
                            size_t len, uint8_t val)
{
    size_t i;
    if (addr >= machine->mem_size || machine->mem_size - (size_t)addr < len
            || ppc_mem_unknown_any(machine, addr, len)) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (machine->mem[addr + i] != val) {
            return 0;
        }
    }
    return 1;
}

static int db_bytes_all_zero(const PpcMachine *machine, uint64_t addr,
                             size_t len)
{
    return db_bytes_all_val(machine, addr, len, 0u);
}

/* Parse the ILE RPG call descriptor: r3+32 -> FCB, FCB+0x90 -> RnfFile_T. */
static int db_parse_fcb_and_fb(const PpcMachine *machine, uint64_t site,
                               uint64_t *fcb_out, uint64_t *fb_out,
                               char *err, size_t err_size)
{
    uint64_t descriptor = machine->gpr[3];
    uint64_t fcb = 0;
    uint64_t f_base = 0;
    if (machine->partial[3] != 0) {
        snprintf(err, err_size, "db at 0x%llx: r3 holds unknown descriptor "
                 "bits", (unsigned long long)site);
        return -1;
    }
    if (descriptor >= machine->mem_size
            || machine->mem_size - (size_t)descriptor < 40u) {
        snprintf(err, err_size, "db at 0x%llx: descriptor 0x%llx is outside "
                 "the image", (unsigned long long)site,
                 (unsigned long long)descriptor);
        return -1;
    }
    if (!opaque_mi_quad_target(machine, descriptor + 32u, &fcb)) {
        snprintf(err, err_size, "db at 0x%llx: descriptor +32 is not a "
                 "known tagged FCB pointer", (unsigned long long)site);
        return -1;
    }
    if (fcb >= machine->mem_size
            || machine->mem_size - (size_t)fcb < RPG_FCB_SIZE) {
        snprintf(err, err_size, "db at 0x%llx: FCB 0x%llx is outside the "
                 "image", (unsigned long long)site, (unsigned long long)fcb);
        return -1;
    }
    if (!opaque_mi_quad_target(machine, fcb + RPG_FCB_FILE_BLOCK_PTR,
                               &f_base)) {
        snprintf(err, err_size, "db at 0x%llx: FCB+0x90 is not a known "
                 "tagged file_block pointer", (unsigned long long)site);
        return -1;
    }
    if (f_base >= machine->mem_size
            || machine->mem_size - (size_t)f_base < RPG_FB_SIZE) {
        snprintf(err, err_size, "db at 0x%llx: file_block 0x%llx is outside "
                 "the image", (unsigned long long)site,
                 (unsigned long long)f_base);
        return -1;
    }
    *fcb_out = fcb;
    *fb_out = f_base;
    return 0;
}

/* Cold-path decoder (called once on _QRNX_OPEN): reads file identity, device
 * class, INDARA/INDDS pointer, INFDS pointer & length, buffer capacity, max
 * key length, and UFCB format list directly from guest RnfFile_T + MI UFCB. */
static int db_decode_file_block(const PpcMachine *machine, uint64_t site,
                                uint64_t f_base, PpcRpgFileMeta *meta,
                                char *err, size_t err_size)
{
    uint8_t dev_class;
    uint8_t ind_mode;
    uint64_t infds = 0;
    uint64_t ufcb = 0;
    uint16_t parm_tag;
    uint16_t fmt_count;
    uint16_t fmt_count2;
    size_t fmt_list_end;
    unsigned i;

    memset(meta, 0, sizeof(*meta));
    if (ppc_mem_unknown_any(machine, f_base + RPG_FB_FILE_NAME, 10u)
            || ppc_mem_unknown_any(machine, f_base + RPG_FB_DEVICE_CLASS, 1u)
            || ppc_mem_unknown_any(machine, f_base + RPG_FB_IND_MODE, 1u)
            || ppc_mem_unknown_any(machine, f_base + RPG_FB_MAX_KEY_LEN, 4u)
            || ppc_mem_unknown_any(machine, f_base + RPG_FB_BUF_CAP, 4u)) {
        snprintf(err, err_size, "db-open at 0x%llx: file_block 0x%llx has "
                 "unknown header bytes", (unsigned long long)site,
                 (unsigned long long)f_base);
        return -1;
    }
    memcpy(meta->file_name10, machine->mem + f_base + RPG_FB_FILE_NAME, 10u);
    if (da_ebcdic_name(meta->file_name10, 10u, meta->file_name,
                       sizeof(meta->file_name)) != 0
            || meta->file_name[0] == '\0') {
        snprintf(err, err_size, "db-open at 0x%llx: file_block+0x190 is not "
                 "a valid EBCDIC file name", (unsigned long long)site);
        return -1;
    }
    dev_class = machine->mem[f_base + RPG_FB_DEVICE_CLASS];
    ind_mode = machine->mem[f_base + RPG_FB_IND_MODE];
    if (dev_class == 0x00u) {
        meta->kind = PPC_FILE_DISK;
        meta->indara = 0;
    } else if (dev_class == 0x04u) {
        meta->kind = PPC_FILE_DSPF;
        if (ind_mode == 0x02u) {
            meta->indara = 1;
        } else if (ind_mode == 0x01u) {
            meta->indara = 0;
        } else {
            snprintf(err, err_size, "db-open at 0x%llx: unsupported DSPF "
                     "INDARA mode 0x%02x for %s", (unsigned long long)site,
                     (unsigned)ind_mode, meta->file_name);
            return -1;
        }
    } else {
        snprintf(err, err_size, "db-open at 0x%llx: unsupported RPG device "
                 "class 0x%02x for %s", (unsigned long long)site,
                 (unsigned)dev_class, meta->file_name);
        return -1;
    }
    meta->max_key_len = read_be16_raw(machine, f_base + RPG_FB_MAX_KEY_LEN);
    meta->infds_len = read_be16_raw(machine, f_base + RPG_FB_INFDS_LEN);
    meta->buf_cap = read_be32_raw(machine, f_base + RPG_FB_BUF_CAP);

    if (opaque_mi_quad_target(machine, f_base + RPG_FB_INFDS_PTR, &infds)) {
        if (infds >= machine->mem_size
                || machine->mem_size - (size_t)infds < meta->infds_len) {
            snprintf(err, err_size, "db-open at 0x%llx: INFDS 0x%llx length "
                     "%u is outside the image", (unsigned long long)site,
                     (unsigned long long)infds, (unsigned)meta->infds_len);
            return -1;
        }
        meta->infds_addr = infds;
    } else if (db_bytes_all_zero(machine, f_base + RPG_FB_INFDS_PTR, 16u)) {
        meta->infds_addr = 0;
        meta->infds_len = 0;
    } else {
        snprintf(err, err_size, "db-open at 0x%llx: file_block+0x00 is not a "
                 "known INFDS pointer for %s", (unsigned long long)site,
                 meta->file_name);
        return -1;
    }

    if (!opaque_mi_quad_target(machine, f_base + RPG_FB_UFCB_PTR, &ufcb)) {
        snprintf(err, err_size, "db-open at 0x%llx: file_block+0x20 is not a "
                 "known tagged UFCB pointer for %s", (unsigned long long)site,
                 meta->file_name);
        return -1;
    }
    if (ufcb >= machine->mem_size
            || machine->mem_size - (size_t)ufcb < RPG_UFCB_MIN_SIZE) {
        snprintf(err, err_size, "db-open at 0x%llx: UFCB 0x%llx is outside "
                 "the image", (unsigned long long)site,
                 (unsigned long long)ufcb);
        return -1;
    }
    meta->ufcb_addr = ufcb;

    if (!ppc_mem_unknown_any(machine, ufcb + RPG_UFCB_LIB_SEL, 12u)) {
        uint16_t lib_sel = read_be16_raw(machine, ufcb + RPG_UFCB_LIB_SEL);
        if (lib_sel != 0xFFB8u && lib_sel != 0xFFB5u) {
            char lib_tmp[32];
            if (da_ebcdic_name(machine->mem + ufcb + RPG_UFCB_LIB_NAME, 10u,
                               lib_tmp, sizeof(lib_tmp)) == 0
                    && lib_tmp[0] != '\0' && lib_tmp[0] != '*') {
                snprintf(meta->library, sizeof(meta->library), "%s", lib_tmp);
            }
        }
    }
    if (!ppc_mem_unknown_any(machine, ufcb + RPG_UFCB_OPEN_OPTS, 2u)
            && machine->mem[ufcb + RPG_UFCB_OPEN_OPTS] == 0x80u) {
        meta->writable =
            (machine->mem[ufcb + RPG_UFCB_OPEN_OPTS + 1u] & 0x1Cu) != 0u ? 1 : 0;
    }

    if (!ppc_mem_unknown_any(machine, ufcb + RPG_UFCB_FILE_NAME, 10u)
            && !db_bytes_all_zero(machine, ufcb + RPG_UFCB_FILE_NAME, 10u)) {
        char ufcb_name[32];
        if (da_ebcdic_name(machine->mem + ufcb + RPG_UFCB_FILE_NAME, 10u,
                           ufcb_name, sizeof(ufcb_name)) != 0
                || strcmp(ufcb_name, meta->file_name) != 0) {
            snprintf(err, err_size, "db-open at 0x%llx: UFCB file name "
                     "mismatch for %s", (unsigned long long)site,
                     meta->file_name);
            return -1;
        }
    }

    if (meta->kind == PPC_FILE_DSPF && meta->indara) {
        uint64_t indds = 0;
        if (!opaque_mi_quad_target(machine, ufcb + RPG_UFCB_INDARA_PTR,
                                   &indds)) {
            snprintf(err, err_size, "db-open at 0x%llx: DSPF %s expects "
                     "INDARA=1 but UFCB+0x60 is not a tagged pointer",
                     (unsigned long long)site, meta->file_name);
            return -1;
        }
        if (indds >= machine->mem_size
                || machine->mem_size - (size_t)indds < 99u) {
            snprintf(err, err_size, "db-open at 0x%llx: INDDS 0x%llx is "
                     "outside the image", (unsigned long long)site,
                     (unsigned long long)indds);
            return -1;
        }
        meta->indds_addr = indds;
    }

    if (ppc_mem_unknown_any(machine, ufcb + RPG_UFCB_PARMS, 6u)) {
        snprintf(err, err_size, "db-open at 0x%llx: UFCB+0xD0 parameter "
                 "header is unknown for %s", (unsigned long long)site,
                 meta->file_name);
        return -1;
    }
    parm_tag = read_be16_raw(machine, ufcb + RPG_UFCB_PARMS);
    fmt_count = read_be16_raw(machine, ufcb + RPG_UFCB_PARMS + 2u);
    fmt_count2 = read_be16_raw(machine, ufcb + RPG_UFCB_PARMS + 4u);
    if (parm_tag != RPG_UFCB_PARM_FORMATS || fmt_count == 0
            || fmt_count != fmt_count2 || fmt_count > PPC_MAX_DSPF_FORMATS) {
        snprintf(err, err_size, "db-open at 0x%llx: invalid UFCB+0xD0 format "
                 "list (tag=0x%04x count=%u/%u) for %s",
                 (unsigned long long)site, (unsigned)parm_tag,
                 (unsigned)fmt_count, (unsigned)fmt_count2, meta->file_name);
        return -1;
    }
    fmt_list_end = (size_t)RPG_UFCB_MIN_SIZE
                 + (size_t)fmt_count * (size_t)RPG_UFCB_FMT_ENTRY_LEN;
    if (machine->mem_size - (size_t)ufcb < fmt_list_end) {
        snprintf(err, err_size, "db-open at 0x%llx: UFCB format list is "
                 "outside the image", (unsigned long long)site);
        return -1;
    }
    for (i = 0; i < fmt_count; i++) {
        uint64_t entry = ufcb + RPG_UFCB_MIN_SIZE
                       + (uint64_t)i * RPG_UFCB_FMT_ENTRY_LEN;
        if (ppc_mem_unknown_any(machine, entry, 10u)
                || da_ebcdic_name(machine->mem + entry, 10u,
                                  meta->formats[i],
                                  sizeof(meta->formats[i])) != 0
                || meta->formats[i][0] == '\0') {
            snprintf(err, err_size, "db-open at 0x%llx: UFCB format %u is "
                     "unknown or non-EBCDIC for %s", (unsigned long long)site,
                     i, meta->file_name);
            return -1;
        }
        if (i == 0) {
            memcpy(meta->rpg_fmt10, machine->mem + entry, 10u);
        }
    }
    meta->format_count = fmt_count;
    return 0;
}

static int db_check_open_contract(const PpcJobFile *file,
                                  const PpcRpgFileMeta *meta,
                                  uint64_t site, char *err, size_t err_size)
{
    unsigned i;
    if (file->kind != meta->kind) {
        snprintf(err, err_size, "db-open at 0x%llx: %s is a %s file, "
                 "program expects a %s file",
                 (unsigned long long)site, meta->file_name,
                 file->kind == PPC_FILE_DSPF ? "display" : "disk",
                 meta->kind == PPC_FILE_DSPF ? "display" : "disk");
        return -1;
    }
    if (meta->kind == PPC_FILE_DSPF) {
        if (file->indara != meta->indara) {
            snprintf(err, err_size, "db-open at 0x%llx: display file %s has "
                     "INDARA=%d, program expects INDARA=%d",
                     (unsigned long long)site, meta->file_name, file->indara,
                     meta->indara);
            return -1;
        }
        if (file->dspf_format_count != meta->format_count) {
            snprintf(err, err_size, "db-open at 0x%llx: display file %s has "
                     "%u record formats, program expects %u",
                     (unsigned long long)site, meta->file_name,
                     file->dspf_format_count, meta->format_count);
            return -1;
        }
        for (i = 0; i < meta->format_count; i++) {
            if (strcmp(file->dspf_formats[i], meta->formats[i]) != 0) {
                snprintf(err, err_size, "db-open at 0x%llx: display file %s "
                         "format %u is %s, program expects %s",
                         (unsigned long long)site, meta->file_name, i,
                         file->dspf_formats[i], meta->formats[i]);
                return -1;
            }
        }
        if (meta->buf_cap == 0 || meta->buf_cap > 4096u
                || meta->buf_cap < file->dspf_max_format_len) {
            snprintf(err, err_size, "db-open at 0x%llx: display file %s "
                     "buffer capacity %u incompatible with DDS max %u",
                     (unsigned long long)site, meta->file_name,
                     meta->buf_cap, file->dspf_max_format_len);
            return -1;
        }
        return 0;
    }
    if (strcmp(file->format, meta->formats[0]) != 0) {
        snprintf(err, err_size, "db-open at 0x%llx: record format "
                 "mismatch: store format %s, program expects %s (native "
                 "CPF4131 -> RNX1216 -> CPF9999 -> CPF2408/CPF2469 -> "
                 "RNX9998 -> CEE9901)", (unsigned long long)site,
                 file->format, meta->formats[0]);
        return -1;
    }
    if (file->record_length == 0 || file->record_length > 4096u
            || file->record_length != meta->buf_cap) {
        snprintf(err, err_size, "db-open at 0x%llx: record length %u, "
                 "program expects %u for %s",
                 (unsigned long long)site, file->record_length,
                 meta->buf_cap, meta->file_name);
        return -1;
    }
    if (meta->max_key_len > 0) {
        uint32_t key_sum = 0;
        for (i = 0; i < file->key_count; i++) {
            key_sum += file->keys[i].length;
        }
        if (file->key_count == 0 || key_sum != meta->max_key_len) {
            snprintf(err, err_size, "db-open at 0x%llx: access path mismatch: "
                     "%s has %u keys totaling %u bytes, program expects %u",
                     (unsigned long long)site, meta->file_name,
                     file->key_count, key_sum, (unsigned)meta->max_key_len);
            return -1;
        }
    }
    return 0;
}

/* Hot-path O(1) lookup of an open RPG file binding by RnfFile_T address. */
static int db_find_binding(PpcMachine *machine, uint64_t site, const char *op,
                           uint64_t *fcb_out, PpcRpgBinding **binding_out,
                           size_t *index_out, char *err, size_t err_size)
{
    uint64_t fcb = 0;
    uint64_t f_base = 0;
    size_t i;
    if (db_parse_fcb_and_fb(machine, site, &fcb, &f_base,
                            err, err_size) != 0) {
        return -1;
    }
    for (i = 0; i < machine->n_rpg_bindings; i++) {
        if (machine->rpg_bindings[i].f_base == f_base) {
            PpcRpgBinding *b = &machine->rpg_bindings[i];
            if (b->file == NULL || b->file->store == NULL || !b->file->open) {
                snprintf(err, err_size, "%s at 0x%llx: file is not open",
                         op, (unsigned long long)site);
                return -1;
            }
            *fcb_out = fcb;
            *binding_out = b;
            if (index_out != NULL) {
                *index_out = i;
            }
            return 0;
        }
    }
    snprintf(err, err_size, "%s at 0x%llx: file_block 0x%llx is not open",
             op, (unsigned long long)site, (unsigned long long)f_base);
    return -1;
}

static int db_buffer_allocate(PpcMachine *machine, size_t size,
                              uint64_t *address, char *err, size_t err_size)
{
    size_t aligned = (size + 15u) & ~(size_t)0xFull;
    if (aligned == 0) {
        aligned = 16u;
    }
    if (machine->db_buffer_arena_size == 0
            || aligned > machine->db_buffer_arena_size
                        - machine->db_buffer_used) {
        snprintf(err, err_size, "db-open: DB buffer arena exhausted "
                 "(need %zu, left %zu)", aligned,
                 machine->db_buffer_arena_size - machine->db_buffer_used);
        return -1;
    }
    *address = machine->db_buffer_base + (uint64_t)machine->db_buffer_used;
    machine->db_buffer_used += aligned;
    return 0;
}

static void db_buffer_fill(PpcMachine *machine, uint64_t address, size_t size,
                           uint8_t fill)
{
    uint8_t chunk[256];
    size_t done = 0;
    memset(chunk, fill, sizeof(chunk));
    while (done < size) {
        size_t take = size - done;
        if (take > sizeof(chunk)) {
            take = sizeof(chunk);
        }
        ppc_write_bytes(machine, address + done, chunk, take);
        done += take;
    }
}

static int db_read_double_ind_buf(const PpcMachine *machine, uint64_t site,
                                  uint64_t slot_addr, uint64_t *buf_out,
                                  const char *what, char *err, size_t err_size)
{
    uint64_t p0 = 0;
    uint64_t p1 = 0;
    if (!opaque_mi_quad_target(machine, slot_addr, &p0)
            || !opaque_mi_quad_target(machine, p0, &p1)) {
        snprintf(err, err_size, "db at 0x%llx: %s pointer is not a known "
                 "double-indirection buffer", (unsigned long long)site, what);
        return -1;
    }
    if (p1 >= machine->mem_size) {
        snprintf(err, err_size, "db at 0x%llx: %s 0x%llx is outside image",
                 (unsigned long long)site, what, (unsigned long long)p1);
        return -1;
    }
    *buf_out = p1;
    return 0;
}

static int db_check_key_fit(const PpcJobFile *file, uint64_t key_len,
                            uint64_t key_fields, uint64_t site,
                            const char *op, char *err, size_t err_size)
{
    uint64_t sum = 0;
    unsigned i;
    if (file->key_count == 0) {
        snprintf(err, err_size, "%s at 0x%llx: %s has no access-path keys",
                 op, (unsigned long long)site, file->name);
        return -1;
    }
    if (key_fields > 0) {
        if (key_fields > file->key_count) {
            snprintf(err, err_size, "%s at 0x%llx: %llu key fields exceeds "
                     "%s key count %u", op, (unsigned long long)site,
                     (unsigned long long)key_fields, file->name,
                     file->key_count);
            return -1;
        }
        for (i = 0; i < (unsigned)key_fields; i++) {
            sum += file->keys[i].length;
        }
        if (key_len == sum) {
            return 0;
        }
        snprintf(err, err_size, "%s at 0x%llx: key length %llu does not match "
                 "%llu %s key fields", op, (unsigned long long)site,
                 (unsigned long long)key_len, (unsigned long long)key_fields,
                 file->name);
        return -1;
    }
    for (i = 0; i < file->key_count; i++) {
        sum += file->keys[i].length;
        if (key_len == sum) {
            return 0;
        }
    }
    snprintf(err, err_size, "%s at 0x%llx: key length %llu does not match "
             "%s key fields", op, (unsigned long long)site,
             (unsigned long long)key_len, file->name);
    return -1;
}

static int db_read_key_arg(const PpcMachine *machine, uint64_t site,
                           const char *op, const PpcJobFile *file,
                           uint64_t r5_max, uint64_t r6_expect,
                           int check_r6, uint64_t *key_ptr_out,
                           uint64_t *key_len_out, char *err, size_t err_size)
{
    int max_r = check_r6 ? 6 : 5;
    int r;
    uint64_t key_ptr = 0;
    uint64_t key_len;
    if (machine->mem_size - (size_t)machine->gpr[3] < 80u) {
        snprintf(err, err_size, "%s at 0x%llx: descriptor 0x%llx cannot hold "
                 "key slot", op, (unsigned long long)site,
                 (unsigned long long)machine->gpr[3]);
        return -1;
    }
    for (r = 4; r <= max_r; r++) {
        if (machine->partial[r] != 0) {
            snprintf(err, err_size, "%s at 0x%llx: r%d holds unknown bits",
                     op, (unsigned long long)site, r);
            return -1;
        }
    }
    key_len = machine->gpr[4];
    if (machine->gpr[5] > r5_max
            || (check_r6 && machine->gpr[6] != r6_expect)) {
        snprintf(err, err_size, "%s at 0x%llx: unsupported operands "
                 "r4=%llu r5=%llu r6=%llu", op, (unsigned long long)site,
                 (unsigned long long)key_len,
                 (unsigned long long)machine->gpr[5],
                 (unsigned long long)machine->gpr[6]);
        return -1;
    }
    if (db_check_key_fit(file, key_len, machine->gpr[5], site, op,
                         err, err_size) != 0) {
        return -1;
    }
    if (!opaque_mi_quad_target(machine, machine->gpr[3] + 64u, &key_ptr)) {
        snprintf(err, err_size, "%s at 0x%llx: descriptor +64 is not a "
                 "known tagged key buffer", op, (unsigned long long)site);
        return -1;
    }
    if (key_ptr >= machine->mem_size
            || machine->mem_size - (size_t)key_ptr < key_len
            || opaque_mi_unknown_bytes(machine, key_ptr, 0, (size_t)key_len)) {
        snprintf(err, err_size, "%s at 0x%llx: %llu-byte key at 0x%llx is "
                 "unknown or outside image", op, (unsigned long long)site,
                 (unsigned long long)key_len, (unsigned long long)key_ptr);
        return -1;
    }
    *key_ptr_out = key_ptr;
    *key_len_out = key_len;
    return 0;
}

static int db_read_format_arg(const PpcMachine *machine, uint64_t site,
                              const char *op, const PpcJobFile *file,
                              char fmt_out[32], char *err, size_t err_size)
{
    uint64_t fmt_ptr = 0;
    unsigned i;
    if (machine->mem_size - (size_t)machine->gpr[3] < 64u) {
        snprintf(err, err_size, "%s at 0x%llx: descriptor 0x%llx too small",
                 op, (unsigned long long)site,
                 (unsigned long long)machine->gpr[3]);
        return -1;
    }
    if (!opaque_mi_quad_target(machine, machine->gpr[3] + 48u, &fmt_ptr)) {
        snprintf(err, err_size, "%s at 0x%llx: descriptor +48 is not a "
                 "known tagged format name", op, (unsigned long long)site);
        return -1;
    }
    if (fmt_ptr >= machine->mem_size
            || machine->mem_size - (size_t)fmt_ptr < 10u
            || opaque_mi_unknown_bytes(machine, fmt_ptr, 0, 10u)) {
        snprintf(err, err_size, "%s at 0x%llx: format name at 0x%llx is "
                 "unknown or outside image", op, (unsigned long long)site,
                 (unsigned long long)fmt_ptr);
        return -1;
    }
    if (da_ebcdic_name(machine->mem + fmt_ptr, 10u, fmt_out, 32u) != 0
            || fmt_out[0] == '\0') {
        snprintf(err, err_size, "%s at 0x%llx: non-EBCDIC or empty format name",
                 op, (unsigned long long)site);
        return -1;
    }
    if (file->kind == PPC_FILE_DISK) {
        if (file->format[0] != '\0' && strcmp(file->format, fmt_out) == 0) {
            return 0;
        }
        snprintf(err, err_size, "%s at 0x%llx: format %s does not match file %s (%s)",
                 op, (unsigned long long)site, fmt_out, file->name, file->format);
        return -1;
    }
    for (i = 0; i < file->dspf_format_count; i++) {
        if (strcmp(file->dspf_formats[i], fmt_out) == 0) {
            return 0;
        }
    }
    snprintf(err, err_size, "%s at 0x%llx: format %s not in display file %s",
             op, (unsigned long long)site, fmt_out, file->name);
    return -1;
}

static void run_db_open(PpcMachine *machine, const PpcStub *stub,
                        const PpcServiceDesc *service)
{
    static const uint8_t open_flags[2] = {0xF1u, 0xF0u};
    static const uint8_t op_open[5] = {0xD6u, 0xD7u, 0xC5u, 0xD5u, 0x40u};
    static const uint8_t odp_db[2] = {0xC4u, 0xC2u};
    static const uint8_t zeros10[10] = {0};
    static const uint8_t status_ok[4] = {0, 0, 0, 0};
    static const uint8_t one_u8 = 0x01u;
    static const uint8_t one_be16[2] = {0x00u, 0x01u};
    static const uint8_t f1 = 0xF1u;
    static const uint8_t f0 = 0xF0u;
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    uint64_t f_base = 0;
    PpcRpgFileMeta meta;
    PpcJobFile *file;
    PpcRpgBinding *slot;
    uint64_t b0_in = 0, b1_in = 0, b0_out = 0, b1_out = 0;
    uint8_t lib10[10];
    int has_lib = 0;
    uint64_t args[1];
    char err[384];
    (void)service;

    if (db_parse_fcb_and_fb(machine, site, &fcb, &f_base,
                            err, sizeof(err)) != 0
            || db_decode_file_block(machine, site, f_base, &meta,
                                    err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = ppc_job_file_resolve(machine, meta.file_name,
                                meta.library[0] ? meta.library : NULL,
                                (int)meta.kind, meta.writable,
                                err, sizeof(err));
    if (file == NULL || file->store == NULL) {
        if (err[0] != '\0') {
            ppc_check_failure(machine, "db at 0x%llx: %s",
                              (unsigned long long)site, err);
        }
        ppc_check_failure(machine, "db at 0x%llx: run job state has no file %s",
                          (unsigned long long)site, meta.file_name);
    }
    if (file->open) {
        ppc_check_failure(machine, "db-open at 0x%llx: %s is already open",
                          (unsigned long long)site, file->name);
    }
    if (db_check_open_contract(file, &meta, site, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->n_rpg_bindings >= PPC_MAX_JOB_FILES) {
        ppc_check_failure(machine, "db-open at 0x%llx: RPG open-file table full",
                          (unsigned long long)site);
    }
    if (meta.kind == PPC_FILE_DISK && meta.infds_addr != 0
            && meta.infds_len >= 0x66u && file->library[0] != '\0') {
        if (db_ascii_to_ebcdic10(file->library, lib10, err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        has_lib = 1;
    }

    /* Reuse previously carved guest buffers on reopen; allocate from the
     * pre-reserved arena on first open (zero host heap allocations). */
    if (file->guest_in_buf == 0 || file->guest_in_cap < meta.buf_cap) {
        if (db_buffer_allocate(machine, 16u, &b0_in, err, sizeof(err)) != 0
                || db_buffer_allocate(machine, meta.buf_cap, &b1_in,
                                      err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        file->guest_in_ptr_slot = b0_in;
        file->guest_in_buf = b1_in;
        file->guest_in_cap = meta.buf_cap;
    } else {
        b0_in = file->guest_in_ptr_slot;
        b1_in = file->guest_in_buf;
    }
    if (meta.kind == PPC_FILE_DSPF || meta.writable) {
        if (file->guest_out_buf == 0 || file->guest_out_cap < meta.buf_cap) {
            if (db_buffer_allocate(machine, 16u, &b0_out,
                                   err, sizeof(err)) != 0
                    || db_buffer_allocate(machine, meta.buf_cap, &b1_out,
                                          err, sizeof(err)) != 0) {
                ppc_check_failure(machine, "%s", err);
            }
            file->guest_out_ptr_slot = b0_out;
            file->guest_out_buf = b1_out;
            file->guest_out_cap = meta.buf_cap;
        } else {
            b0_out = file->guest_out_ptr_slot;
            b1_out = file->guest_out_buf;
        }
    }

    /* Validation complete; commit guest state atomically. */
    db_buffer_fill(machine, b1_in, meta.buf_cap,
                   meta.kind == PPC_FILE_DSPF ? 0x40u : 0x00u);
    write_space_pointer(machine, b0_in, b1_in);
    write_space_pointer(machine, f_base + RPG_FB_IN_BUF_PTR, b0_in);
    if (meta.kind == PPC_FILE_DSPF || meta.writable) {
        db_buffer_fill(machine, b1_out, meta.buf_cap,
                       meta.kind == PPC_FILE_DSPF ? 0x40u : 0x00u);
        write_space_pointer(machine, b0_out, b1_out);
        write_space_pointer(machine, f_base + RPG_FB_OUT_BUF_PTR, b0_out);
    }
    if (meta.kind == PPC_FILE_DSPF) {
        uint8_t be4[4];
        put_be32(be4, meta.buf_cap);
        ppc_write_bytes(machine, f_base + RPG_FB_BUF_CAP, be4, 4u);
        if (meta.infds_addr != 0 && meta.infds_len >= 0x14u) {
            ppc_write_bytes(machine, meta.infds_addr + RPG_INFDS_OPEN_FLAGS,
                            open_flags, 2u);
            ppc_write_bytes(machine, meta.infds_addr + RPG_INFDS_OPCODE,
                            op_open, 5u);
        }
    } else {
        ppc_write_bytes(machine, f_base + RPG_FB_FORMAT_NAME, zeros10, 10u);
        ppc_write_bytes(machine, f_base + RPG_FB_OPEN_NAME,
                        meta.file_name10, 10u);
        ppc_write_bytes(machine, f_base + RPG_FB_OPEN_FLAG_1B7, &one_u8, 1u);
        ppc_write_bytes(machine, f_base + RPG_FB_OPEN_FLAG_1C2, one_be16, 2u);
        ppc_write_bytes(machine, f_base + RPG_FB_EOF_GATE, &f0, 1u);
        if (meta.infds_addr != 0 && meta.infds_len >= 0x5Cu) {
            ppc_write_bytes(machine, meta.infds_addr + RPG_INFDS_ODP_TYPE,
                            odp_db, 2u);
            ppc_write_bytes(machine, meta.infds_addr + RPG_INFDS_FILE_NAME,
                            meta.file_name10, 10u);
        }
        if (has_lib) {
            ppc_write_bytes(machine, meta.infds_addr + RPG_INFDS_LIB_NAME,
                            lib10, 10u);
        }
    }
    ppc_write_bytes(machine, f_base + RPG_FB_OPEN_GATE, &f1, 1u);
    if (fcb <= machine->mem_size - 0xD0u) {
        /* Mark unmodeled OS-owned FCB bytes unknown while preserving
         * FCB+0x90..+0x9F (f_base pointer) and FCB+0xB4..+0xBB (status). */
        ppc_mem_unknown_add_range(machine, fcb, 0x90u);
        ppc_mem_unknown_add_range(machine, fcb + 0xA0u, 0x14u);
        ppc_mem_unknown_add_range(machine, fcb + 0xBCu, 0x14u);
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_ok, 4u);

    slot = &machine->rpg_bindings[machine->n_rpg_bindings++];
    slot->f_base = f_base;
    slot->file = file;
    slot->infds_addr = meta.infds_addr;
    slot->infds_len = meta.infds_len;
    slot->indds_addr = meta.indds_addr;
    slot->buf_cap = meta.buf_cap;
    memcpy(slot->rpg_fmt10, meta.rpg_fmt10, 10u);
    memcpy(slot->file_name10, meta.file_name10, 10u);
    slot->is_dspf = (uint8_t)(meta.kind == PPC_FILE_DSPF);

    file->open = 1;
    args[0] = fcb;
    capture_call(machine, "_QRNX_OPEN", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_db_setgt(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    static const uint8_t status_ok[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t key_ptr = 0;
    uint64_t key_len = 0;
    uint64_t args[1];
    int status;
    int r;
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "db-setgt-high", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    for (r = 4; r <= 6; r++) {
        if (machine->partial[r] != 0) {
            ppc_check_failure(machine, "db-setgt-high at 0x%llx: r%d holds "
                              "unknown bits", (unsigned long long)site, r);
        }
    }
    int found_flag = 0;
    int equal_flag = 0;
    int have_probe = 0;
    if (machine->gpr[6] == 240u) {
        /* SETGT: r6=240 (0xF0). Either SETGT *HIVAL (r5=0, unknown or all-0xFF
         * key buffer) or keyed SETGT (r4=key_len, r5=key_fields, desc+64=key). */
        if (file->key_count == 0
                || (file->setgt_high == NULL && file->setgt == NULL && file->setgt_probe == NULL)) {
            ppc_check_failure(machine, "db-setgt at 0x%llx: %s has no "
                              "key, so a SETGT operation is not defined",
                              (unsigned long long)site, file->name);
        }
        if (!opaque_mi_quad_target(machine, machine->gpr[3] + 64u, &key_ptr)
                || key_ptr >= machine->mem_size
                || machine->gpr[4] == 0u
                || machine->mem_size - (size_t)key_ptr < machine->gpr[4]) {
            ppc_check_failure(machine, "db-setgt at 0x%llx: descriptor "
                              "+64 is not a valid %llu-byte key buffer",
                              (unsigned long long)site,
                              (unsigned long long)machine->gpr[4]);
        }
        if (machine->gpr[5] >= file->key_count) {
            ppc_check_failure(machine, "db-setgt at 0x%llx: unsupported SETGT "
                              "variant (r4=%llu r5=%llu r6=%llu)",
                              (unsigned long long)site,
                              (unsigned long long)machine->gpr[4],
                              (unsigned long long)machine->gpr[5],
                              (unsigned long long)machine->gpr[6]);
        }
        {
            uint64_t want_len = 0;
            unsigned ki;
            for (ki = 0; ki <= (unsigned)machine->gpr[5]; ki++) {
                want_len += file->keys[ki].length;
            }
            if (machine->gpr[4] != want_len) {
                ppc_check_failure(machine, "db-setgt at 0x%llx: unsupported "
                                  "SETGT variant (r4=%llu r5=%llu r6=%llu)",
                                  (unsigned long long)site,
                                  (unsigned long long)machine->gpr[4],
                                  (unsigned long long)machine->gpr[5],
                                  (unsigned long long)machine->gpr[6]);
            }
        }
        if (machine->gpr[5] == 0u && file->setgt_high != NULL
                && ((file->setgt == NULL && file->setgt_probe == NULL)
                    || opaque_mi_unknown_bytes(machine, key_ptr, 0,
                                               (size_t)machine->gpr[4])
                    || db_bytes_all_val(machine, key_ptr,
                                        (size_t)machine->gpr[4], 0xFFu))) {
            status = file->setgt_high(file->store);
            found_flag = 0;
            equal_flag = 0;
            have_probe = 1;
        } else {
            if (file->setgt == NULL && file->setgt_probe == NULL) {
                ppc_check_failure(machine, "db-setgt at 0x%llx: %s has no "
                                  "keyed setgt callback",
                                  (unsigned long long)site, file->name);
            }
            if (opaque_mi_unknown_bytes(machine, key_ptr, 0,
                                        (size_t)machine->gpr[4])) {
                ppc_check_failure(machine, "db-setgt at 0x%llx: key buffer "
                                  "holds unknown bytes",
                                  (unsigned long long)site);
            }
            if (file->setgt_probe != NULL) {
                status = file->setgt_probe(file->store, machine->mem + key_ptr,
                                           (size_t)machine->gpr[4], &found_flag);
                have_probe = 1;
            } else {
                status = file->setgt(file->store, machine->mem + key_ptr,
                                     (size_t)machine->gpr[4]);
                found_flag = (status == PPC_JOB_STORE_OK) ? 1 : 0;
            }
        }
        if (status != PPC_JOB_STORE_OK && status != PPC_JOB_STORE_NOT_FOUND
                && status != PPC_JOB_STORE_EOF) {
            ppc_check_failure(machine, "db-setgt at 0x%llx: store %s "
                              "returned status %d", (unsigned long long)site,
                              file->name, status);
        }
    } else if (machine->gpr[6] == 241u) {
        /* Keyed SETLL: r4=key_len, r5=key_fields, r6=241 (0xF1). */
        if (file->setll == NULL && file->setll_probe == NULL) {
            ppc_check_failure(machine, "db-setll at 0x%llx: %s has no setll",
                              (unsigned long long)site, file->name);
        }
        if (db_read_key_arg(machine, site, "db-setll", file, file->key_count,
                            241u, 1, &key_ptr, &key_len,
                            err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        if (file->setll_probe != NULL) {
            status = file->setll_probe(file->store, machine->mem + key_ptr,
                                       (size_t)key_len, &found_flag, &equal_flag);
            have_probe = 1;
        } else {
            status = file->setll(file->store, machine->mem + key_ptr,
                                 (size_t)key_len);
            found_flag = (status == PPC_JOB_STORE_OK) ? 1 : 0;
        }
        if (status != PPC_JOB_STORE_OK && status != PPC_JOB_STORE_NOT_FOUND
                && status != PPC_JOB_STORE_EOF) {
            ppc_check_failure(machine, "db-setll at 0x%llx: store %s "
                              "returned status %d", (unsigned long long)site,
                              file->name, status);
        }
    } else {
        ppc_check_failure(machine, "db-setgt-high at 0x%llx: unsupported "
                          "SETGT/SETLL selector r4=%llu r5=%llu r6=%llu",
                          (unsigned long long)site,
                          (unsigned long long)machine->gpr[4],
                          (unsigned long long)machine->gpr[5],
                          (unsigned long long)machine->gpr[6]);
    }
    if (have_probe && binding->f_base != 0u
            && binding->f_base + RPG_FB_EQUAL_STATUS < machine->mem_size) {
        uint8_t found_byte = found_flag ? 0xF1u : 0xF0u;
        uint8_t eq_byte = equal_flag ? 0x00u : 0x01u;
        ppc_write_bytes(machine, binding->f_base + RPG_FB_FOUND, &found_byte, 1u);
        if (machine->gpr[6] == 241u) {
            ppc_write_bytes(machine, binding->f_base + RPG_FB_EQUAL_STATUS, &eq_byte, 1u);
        }
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_ok, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_DB_SETLL", args, 1, site);
    db_finish_call(machine, stub);
}

/* _QRNX_DB_SETPOSN: non-keyed *START (r4=0xF0) / *END (r4=0xF1) positioning.
 * Proven by ITMINQR at 0x5ac0 (`*START SETLL ITEMMAS`, r4=240). */
static void run_db_setposn(PpcMachine *machine, const PpcStub *stub,
                           const PpcServiceDesc *service)
{
    static const uint8_t status_ok[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t args[2];
    int status;
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "db-setposn", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (machine->partial[4] != 0) {
        ppc_check_failure(machine, "db-setposn at 0x%llx: r4 holds unknown bits",
                          (unsigned long long)site);
    }
    if (machine->gpr[4] == 0xF0u) {
        if (file->rewind == NULL) {
            ppc_check_failure(machine, "db-setposn at 0x%llx: %s has no rewind",
                              (unsigned long long)site, file->name);
        }
        status = file->rewind(file->store);
    } else if (machine->gpr[4] == 0xF1u) {
        if (file->setgt_high == NULL) {
            ppc_check_failure(machine, "db-setposn at 0x%llx: %s has no *END positioning",
                              (unsigned long long)site, file->name);
        }
        status = file->setgt_high(file->store);
    } else {
        ppc_check_failure(machine, "db-setposn at 0x%llx: unsupported selector r4=0x%llx",
                          (unsigned long long)site, (unsigned long long)machine->gpr[4]);
    }
    if (status != PPC_JOB_STORE_OK && status != PPC_JOB_STORE_NOT_FOUND
            && status != PPC_JOB_STORE_EOF) {
        ppc_check_failure(machine, "db-setposn at 0x%llx: store %s returned status %d",
                          (unsigned long long)site, file->name, status);
    }
    {
        int found_pos = 0;
        if (machine->gpr[4] == 0xF0u && status == PPC_JOB_STORE_OK) {
            found_pos = (file->record_count == NULL
                         || file->record_count(file->store) > 0u) ? 1 : 0;
        }
        if (binding->f_base != 0u
                && binding->f_base + RPG_FB_FOUND < machine->mem_size) {
            uint8_t found_byte = found_pos ? 0xF1u : 0xF0u;
            ppc_write_bytes(machine, binding->f_base + RPG_FB_FOUND, &found_byte, 1u);
        }
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_ok, 4u);
    args[0] = fcb;
    args[1] = machine->gpr[4];
    capture_call(machine, "_QRNX_DB_SETPOSN", args, 2, site);
    db_finish_call(machine, stub);
}

static void run_db_chain(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t f_base;
    uint64_t key_ptr = 0;
    uint64_t key_len = 0;
    uint64_t in_buf = 0;
    uint8_t rec[4096];
    uint64_t args[1];
    int status;
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "db-chain", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    f_base = binding->f_base;
    if (binding->is_dspf || file->chain == NULL) {
        ppc_check_failure(machine, "db-chain at 0x%llx: %s is not an open "
                          "keyed store", (unsigned long long)site, file->name);
    }
    if (file->record_length == 0 || file->record_length > sizeof(rec)) {
        ppc_check_failure(machine, "db-chain at 0x%llx: unsupported record "
                          "length %u", (unsigned long long)site,
                          file->record_length);
    }
    if (db_read_key_arg(machine, site, "db-chain", file, file->key_count, 0u, 0,
                        &key_ptr, &key_len, err, sizeof(err)) != 0
            || db_read_double_ind_buf(machine, site,
                                      f_base + RPG_FB_IN_BUF_PTR, &in_buf,
                                      "input buffer", err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->mem_size - (size_t)in_buf < file->record_length) {
        ppc_check_failure(machine, "db-chain at 0x%llx: buffer 0x%llx too "
                          "small for %u bytes", (unsigned long long)site,
                          (unsigned long long)in_buf, file->record_length);
    }
    status = file->chain(file->store, machine->mem + key_ptr, (size_t)key_len,
                         rec, file->record_length, NULL);
    if (status == PPC_JOB_STORE_OK) {
        uint8_t zero = 0x00u;
        uint8_t f1 = 0xF1u;
        uint8_t status_be[4] = {0, 0, 0, 0};
        ppc_write_bytes(machine, in_buf, rec, file->record_length);
        ppc_write_bytes(machine, f_base + RPG_FB_FORMAT_NAME,
                        binding->rpg_fmt10, 10u);
        ppc_write_bytes(machine, f_base + RPG_FB_FOUND, &f1, 1u);
        ppc_write_bytes(machine, f_base + RPG_FB_EQUAL_STATUS, &zero, 1u);
        ppc_write_bytes(machine, f_base + RPG_FB_CHAIN_HIT, &f1, 1u);
        ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    } else if (status == PPC_JOB_STORE_NOT_FOUND) {
        uint8_t f0 = 0xF0u;
        uint8_t status_be[4] = {0, 0, 0, 12u};
        ppc_write_bytes(machine, f_base + RPG_FB_FOUND, &f0, 1u);
        ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    } else {
        ppc_check_failure(machine, "db-chain at 0x%llx: store %s returned "
                          "status %d", (unsigned long long)site,
                          file->name, status);
    }
    args[0] = fcb;
    capture_call(machine, "_QRNX_DB_CHAIN", args, 1, site);
    db_finish_call(machine, stub);
}

typedef enum {
    PPC_DB_SEQ_READ = 0,
    PPC_DB_SEQ_READE = 1,
    PPC_DB_SEQ_READP = 2,
    PPC_DB_SEQ_READPE = 3
} PpcDbSeqMode;

static void db_read_seq(PpcMachine *machine, const PpcStub *stub,
                        const char *op_name, const char *cap_name,
                        PpcDbSeqMode mode)
{
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t f_base;
    uint64_t key_ptr = 0;
    uint64_t key_len = 0;
    uint64_t in_buf = 0;
    uint64_t ordinal = 0;
    uint8_t rec[4096];
    uint64_t args[2];
    int status;
    char err[384];

    if (db_find_binding(machine, site, op_name, &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    f_base = binding->f_base;
    if (binding->is_dspf
            || (mode == PPC_DB_SEQ_READE && file->reade == NULL)
            || (mode == PPC_DB_SEQ_READPE && file->readpe == NULL)
            || (mode == PPC_DB_SEQ_READ && file->read == NULL)
            || (mode == PPC_DB_SEQ_READP && file->readp == NULL)) {
        ppc_check_failure(machine, "%s at 0x%llx: %s is not an open %sstore",
                          op_name, (unsigned long long)site, file->name,
                          (mode == PPC_DB_SEQ_READE || mode == PPC_DB_SEQ_READPE)
                              ? "keyed " : "");
    }
    if (file->record_length == 0 || file->record_length > sizeof(rec)) {
        ppc_check_failure(machine, "%s at 0x%llx: unsupported record "
                          "length %u", op_name, (unsigned long long)site,
                          file->record_length);
    }
    if (((mode == PPC_DB_SEQ_READE || mode == PPC_DB_SEQ_READPE)
            && db_read_key_arg(machine, site, op_name, file, file->key_count,
                               mode == PPC_DB_SEQ_READPE ? 240u : 241u, 1,
                               &key_ptr, &key_len,
                               err, sizeof(err)) != 0)
            || db_read_double_ind_buf(machine, site,
                                      f_base + RPG_FB_IN_BUF_PTR, &in_buf,
                                      "input buffer", err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->mem_size - (size_t)in_buf < file->record_length) {
        ppc_check_failure(machine, "%s at 0x%llx: buffer 0x%llx too "
                          "small for %u bytes", op_name,
                          (unsigned long long)site,
                          (unsigned long long)in_buf, file->record_length);
    }
    if (mode == PPC_DB_SEQ_READE) {
        status = file->reade(file->store, machine->mem + key_ptr,
                             (size_t)key_len, rec, file->record_length, NULL);
    } else if (mode == PPC_DB_SEQ_READPE) {
        status = file->readpe(file->store, machine->mem + key_ptr,
                              (size_t)key_len, rec, file->record_length, NULL);
    } else if (mode == PPC_DB_SEQ_READP) {
        status = file->readp(file->store, rec, file->record_length, &ordinal);
    } else {
        status = file->read(file->store, rec, file->record_length, NULL);
    }
    if (status == PPC_JOB_STORE_OK) {
        uint8_t eof = 0xF0u;
        uint8_t f1 = 0xF1u;
        uint8_t status_be[4] = {0, 0, 0, 0};
        ppc_write_bytes(machine, in_buf, rec, file->record_length);
        ppc_write_bytes(machine, f_base + RPG_FB_FORMAT_NAME,
                        binding->rpg_fmt10, 10u);
        if (mode == PPC_DB_SEQ_READP) {
            ppc_write_bytes(machine, f_base + RPG_FB_CHAIN_HIT, &f1, 1u);
        }
        ppc_write_bytes(machine, f_base + RPG_FB_EOF_GATE, &eof, 1u);
        ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    } else if (status == PPC_JOB_STORE_EOF || status == PPC_JOB_STORE_BOF) {
        uint8_t eof = 0xF1u;
        uint8_t status_be[4] = {0, 0, 0, 0};
        if (mode == PPC_DB_SEQ_READP) {
            ppc_write_bytes(machine, f_base + RPG_FB_CHAIN_HIT, &eof, 1u);
        }
        ppc_write_bytes(machine, f_base + RPG_FB_EOF_GATE, &eof, 1u);
        ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    } else {
        ppc_check_failure(machine, "%s at 0x%llx: store %s returned "
                          "status %d", op_name, (unsigned long long)site,
                          file->name, status);
    }
    args[0] = fcb;
    args[1] = (uint64_t)status;
    capture_call(machine, cap_name, args,
                 mode == PPC_DB_SEQ_READP ? 2 : 1, site);
    db_finish_call(machine, stub);
}

static void run_db_reade(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    (void)service;
    if (machine->partial[6] == 0 && machine->gpr[6] == 240u) {
        db_read_seq(machine, stub, "db-readpe", "_QRNX_DB_READE",
                    PPC_DB_SEQ_READPE);
    } else {
        db_read_seq(machine, stub, "db-reade", "_QRNX_DB_READE",
                    PPC_DB_SEQ_READE);
    }
}

static void run_db_read(PpcMachine *machine, const PpcStub *stub,
                        const PpcServiceDesc *service)
{
    (void)service;
    db_read_seq(machine, stub, "db-read", "_QRNX_DB_READ", PPC_DB_SEQ_READ);
}

static void run_db_readp(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    (void)service;
    db_read_seq(machine, stub, "db-readp", "_QRNX_DB_READP", PPC_DB_SEQ_READP);
}

static void db_mutate_record(PpcMachine *machine, const PpcStub *stub,
                             const char *op_name, const char *cap_name,
                             int is_update)
{
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t buf_addr = 0;
    uint64_t args[1];
    uint8_t status_be[4];
    char fmt_name[32];
    int status;
    char err[384];

    if (db_find_binding(machine, site, op_name, &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (binding->is_dspf || file->kind != PPC_FILE_DISK
            || (is_update ? file->update_record == NULL
                          : file->write_record == NULL)) {
        ppc_check_failure(machine, "%s at 0x%llx: %s is not an open writable "
                          "disk store", op_name, (unsigned long long)site,
                          file->name);
    }
    if (file->record_length == 0) {
        ppc_check_failure(machine, "%s at 0x%llx: %s has zero record length",
                          op_name, (unsigned long long)site, file->name);
    }
    if (db_read_format_arg(machine, site, op_name, file, fmt_name,
                           err, sizeof(err)) != 0
            || db_read_double_ind_buf(
                   machine, site,
                   binding->f_base + (is_update ? RPG_FB_IN_BUF_PTR
                                                : RPG_FB_OUT_BUF_PTR),
                   &buf_addr, is_update ? "input buffer" : "output buffer",
                   err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->mem_size - (size_t)buf_addr < file->record_length
            || ppc_mem_unknown_any(machine, buf_addr, file->record_length)) {
        ppc_check_failure(machine, "%s at 0x%llx: record buffer 0x%llx (%u B) "
                          "is unknown or outside image", op_name,
                          (unsigned long long)site,
                          (unsigned long long)buf_addr, file->record_length);
    }
    status = is_update
        ? file->update_record(file->store, machine->mem + buf_addr,
                              file->record_length)
        : file->write_record(file->store, machine->mem + buf_addr,
                             file->record_length);
    if (status == PPC_JOB_STORE_OK) {
        put_be32(status_be, 0u);
    } else if (status == PPC_JOB_STORE_DUPLICATE_KEY) {
        put_be32(status_be, 1021u);
    } else {
        ppc_check_failure(machine, "%s at 0x%llx: store %s returned status %d",
                          op_name, (unsigned long long)site, file->name, status);
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    args[0] = fcb;
    capture_call(machine, cap_name, args, 1, site);
    db_finish_call(machine, stub);
}

static void run_db_write(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    (void)service;
    db_mutate_record(machine, stub, "db-write", "_QRNX_DB_WRITE", 0);
}

static void run_db_update(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service)
{
    (void)service;
    db_mutate_record(machine, stub, "db-update", "_QRNX_DB_UPDATE", 1);
}

static void run_db_delete(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service)
{
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t key_ptr = 0;
    uint64_t key_len = 0;
    uint8_t rec[4096];
    uint8_t status_be[4];
    uint8_t found_byte;
    uint64_t args[1];
    char fmt_name[32];
    int status;
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "db-delete", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (binding->is_dspf || file->kind != PPC_FILE_DISK
            || file->delete_record == NULL) {
        ppc_check_failure(machine, "db-delete at 0x%llx: %s is not an open "
                          "writable disk store", (unsigned long long)site,
                          file->name);
    }
    if (db_read_format_arg(machine, site, "db-delete", file, fmt_name,
                           err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->partial[4] != 0) {
        ppc_check_failure(machine, "db-delete at 0x%llx: r4 holds unknown bits",
                          (unsigned long long)site);
    }
    if (machine->gpr[4] == 0u) {
        /* Unkeyed DELETE (proven in T_P2ABI @ 20908): r4=0 and desc+64=16B zero. */
        if (machine->mem_size - (size_t)machine->gpr[3] < 80u
                || !db_bytes_all_zero(machine, machine->gpr[3] + 64u, 16u)) {
            ppc_check_failure(machine, "db-delete at 0x%llx: unkeyed DELETE "
                              "requires zero descriptor +64",
                              (unsigned long long)site);
        }
        status = file->delete_record(file->store);
        if (status == PPC_JOB_STORE_OK) {
            found_byte = 0xF1u;
            put_be32(status_be, 0u);
        } else if (status == PPC_JOB_STORE_NOT_FOUND) {
            found_byte = 0xF0u;
            put_be32(status_be, 12u);
        } else {
            ppc_check_failure(machine, "db-delete at 0x%llx: delete_record on "
                              "%s returned status %d", (unsigned long long)site,
                              file->name, status);
        }
    } else {
        if (file->chain == NULL || file->record_length == 0
                || file->record_length > sizeof(rec)) {
            ppc_check_failure(machine, "db-delete at 0x%llx: %s cannot perform "
                              "keyed delete (rec_len=%u)", (unsigned long long)site,
                              file->name, file->record_length);
        }
        if (db_read_key_arg(machine, site, "db-delete", file, file->key_count,
                            0u, 0, &key_ptr, &key_len, err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        status = file->chain(file->store, machine->mem + key_ptr, (size_t)key_len,
                             rec, file->record_length, NULL);
        if (status == PPC_JOB_STORE_OK) {
            status = file->delete_record(file->store);
            if (status != PPC_JOB_STORE_OK) {
                ppc_check_failure(machine, "db-delete at 0x%llx: delete_record on "
                                  "%s returned status %d", (unsigned long long)site,
                                  file->name, status);
            }
            found_byte = 0xF1u;
            put_be32(status_be, 0u);
        } else if (status == PPC_JOB_STORE_NOT_FOUND) {
            found_byte = 0xF0u;
            put_be32(status_be, 12u);
        } else {
            ppc_check_failure(machine, "db-delete at 0x%llx: chain on %s returned "
                              "status %d", (unsigned long long)site, file->name,
                              status);
        }
    }
    ppc_write_bytes(machine, binding->f_base + RPG_FB_FOUND, &found_byte, 1u);
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_DB_DELETE", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_db_unlock(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service)
{
    static const uint8_t status_ok[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t args[1];
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "db-unlock", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (binding->is_dspf || file->kind != PPC_FILE_DISK) {
        ppc_check_failure(machine, "db-unlock at 0x%llx: %s is not an open "
                          "disk store", (unsigned long long)site, file->name);
    }
    if (file->unlock_record != NULL) {
        int status = file->unlock_record(file->store);
        if (status != PPC_JOB_STORE_OK) {
            ppc_check_failure(machine, "db-unlock at 0x%llx: unlock on %s "
                              "returned status %d", (unsigned long long)site,
                              file->name, status);
        }
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_ok, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_DB_UNLOCK", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_db_feod(PpcMachine *machine, const PpcStub *stub,
                        const PpcServiceDesc *service)
{
    static const uint8_t status_ok[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    uint64_t args[1];
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "db-feod", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->is_dspf || binding->file->kind != PPC_FILE_DISK) {
        ppc_check_failure(machine, "db-feod at 0x%llx: %s is not an open "
                          "disk store", (unsigned long long)site,
                          binding->file->name);
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_ok, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_FEOD", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_ws_write(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    static const uint8_t op_write[5] = {0xE6u, 0xD9u, 0xC9u, 0xE3u, 0xC5u};
    static const uint8_t status_be[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t out_buf = 0;
    uint64_t args[1];
    uint16_t sfl_rrn = 0;
    int sfl_active = 0;
    char fmt_name[32];
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "ws-write", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (!binding->is_dspf || file->kind != PPC_FILE_DSPF
            || file->dsp_write == NULL) {
        ppc_check_failure(machine, "ws-write at 0x%llx: %s is not an open "
                          "display file", (unsigned long long)site,
                          file->name);
    }
    if (db_read_format_arg(machine, site, "ws-write", file, fmt_name,
                           err, sizeof(err)) != 0
            || db_read_double_ind_buf(machine, site,
                                      binding->f_base + RPG_FB_OUT_BUF_PTR,
                                      &out_buf, "output buffer",
                                      err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0
            && ppc_mem_unknown_any(machine, binding->indds_addr, 99u)) {
        ppc_check_failure(machine, "ws-write at 0x%llx: unknown INDDS bytes",
                          (unsigned long long)site);
    }
    if (machine->mem_size - (size_t)out_buf < binding->buf_cap) {
        ppc_check_failure(machine, "ws-write at 0x%llx: output buffer outside "
                          "image", (unsigned long long)site);
    }
    if (!ppc_mem_unknown_any(machine, binding->f_base + RPG_FB_SFL_ACTIVE, 1u)
            && machine->mem[binding->f_base + RPG_FB_SFL_ACTIVE] == 0xF1u) {
        uint32_t rrn32;
        if (ppc_mem_unknown_any(machine, binding->f_base + RPG_FB_SFL_RRN, 4u)) {
            ppc_check_failure(machine, "ws-write at 0x%llx: unknown SFL RRN",
                              (unsigned long long)site);
        }
        rrn32 = read_be32_raw(machine, binding->f_base + RPG_FB_SFL_RRN);
        if (rrn32 == 0u || rrn32 > 9999u) {
            ppc_check_failure(machine, "ws-write at 0x%llx: invalid SFL RRN %u",
                              (unsigned long long)site, (unsigned)rrn32);
        }
        if (file->dsp_write_rrn == NULL) {
            ppc_check_failure(machine, "ws-write at 0x%llx: %s has no "
                              "dsp_write_rrn callback",
                              (unsigned long long)site, file->name);
        }
        sfl_rrn = (uint16_t)rrn32;
        sfl_active = 1;
    }
    if (sfl_active) {
        if (file->dsp_write_rrn(file->dsp_session, file->dsp_script,
                                &file->dsp_script_cursor, fmt_name, sfl_rrn,
                                binding->indds_addr != 0
                                    ? machine->mem + binding->indds_addr : NULL,
                                machine->mem + out_buf, binding->buf_cap,
                                err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "ws-write at 0x%llx: %s",
                              (unsigned long long)site, err);
        }
    } else {
        if (file->dsp_write(file->dsp_session, file->dsp_script,
                            &file->dsp_script_cursor, fmt_name,
                            binding->indds_addr != 0
                                ? machine->mem + binding->indds_addr : NULL,
                            machine->mem + out_buf, binding->buf_cap,
                            err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "ws-write at 0x%llx: %s",
                              (unsigned long long)site, err);
        }
    }
    if (binding->infds_addr != 0 && binding->infds_len >= 0x14u) {
        ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPCODE,
                        op_write, 5u);
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_WS_WRITE", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_ws_readc(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    static const uint8_t op_readc[5] = {0xD9u, 0xC5u, 0xC1u, 0xC4u, 0xC3u};
    static const uint8_t status_be[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t in_buf = 0;
    uint64_t args[1];
    char fmt_name[32];
    uint8_t fmt10[10];
    uint8_t indds_out[99];
    uint8_t in_tmp[4096];
    uint16_t rrn = 0;
    int rc;
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "ws-readc", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (!binding->is_dspf || file->kind != PPC_FILE_DSPF
            || file->dsp_readc == NULL) {
        ppc_check_failure(machine, "ws-readc at 0x%llx: %s is not an open "
                          "display file", (unsigned long long)site,
                          file->name);
    }
    if (binding->buf_cap == 0 || binding->buf_cap > sizeof(in_tmp)) {
        ppc_check_failure(machine, "ws-readc at 0x%llx: unsupported buffer "
                          "capacity %u", (unsigned long long)site,
                          binding->buf_cap);
    }
    if (db_read_format_arg(machine, site, "ws-readc", file, fmt_name,
                           err, sizeof(err)) != 0
            || db_read_double_ind_buf(machine, site,
                                      binding->f_base + RPG_FB_IN_BUF_PTR,
                                      &in_buf, "input buffer",
                                      err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0
            && ppc_mem_unknown_any(machine, binding->indds_addr, 99u)) {
        ppc_check_failure(machine, "ws-readc at 0x%llx: unknown INDDS bytes",
                          (unsigned long long)site);
    }
    if (machine->mem_size - (size_t)in_buf < binding->buf_cap) {
        ppc_check_failure(machine, "ws-readc at 0x%llx: input buffer outside "
                          "image", (unsigned long long)site);
    }
    if (db_ascii_to_ebcdic10(fmt_name, fmt10, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0) {
        memcpy(indds_out, machine->mem + binding->indds_addr, 99u);
    } else {
        memset(indds_out, 0xF0u, sizeof(indds_out));
    }
    rc = file->dsp_readc(file->dsp_session, fmt_name, &rrn,
                         binding->indds_addr != 0 ? indds_out : NULL,
                         in_tmp, binding->buf_cap, err, sizeof(err));
    if (rc == PPC_JOB_DSP_OK) {
        uint8_t eof = 0xF0u;
        uint8_t rrn_be[4];
        put_be32(rrn_be, (uint32_t)rrn);
        ppc_write_bytes(machine, in_buf, in_tmp, binding->buf_cap);
        if (binding->indds_addr != 0) {
            ppc_write_bytes(machine, binding->indds_addr, indds_out, 99u);
        }
        ppc_write_bytes(machine, binding->f_base + RPG_FB_FORMAT_NAME,
                        fmt10, 10u);
        ppc_write_bytes(machine, binding->f_base + RPG_FB_SFL_RRN, rrn_be, 4u);
        ppc_write_bytes(machine, binding->f_base + RPG_FB_WS_EOF, &eof, 1u);
        if (binding->infds_addr != 0) {
            if (binding->infds_len >= 0x14u) {
                ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPCODE,
                                op_readc, 5u);
            }
            if (binding->infds_len >= 0x2Fu) {
                ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_FORMAT,
                                fmt10, 10u);
            }
        }
    } else if (rc == PPC_JOB_DSP_EOF) {
        uint8_t eof = 0xF1u;
        ppc_write_bytes(machine, binding->f_base + RPG_FB_WS_EOF, &eof, 1u);
    } else {
        ppc_check_failure(machine, "ws-readc at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_WS_READC", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_ws_update(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service)
{
    static const uint8_t op_updat[5] = {0xE4u, 0xD7u, 0xC4u, 0xC1u, 0xE3u};
    static const uint8_t status_be[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t out_buf = 0;
    uint64_t args[1];
    uint16_t rrn = 0;
    char fmt_name[32];
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "ws-update", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (!binding->is_dspf || file->kind != PPC_FILE_DSPF
            || file->dsp_update_rrn == NULL) {
        ppc_check_failure(machine, "ws-update at 0x%llx: %s is not an open "
                          "display file", (unsigned long long)site,
                          file->name);
    }
    if (db_read_format_arg(machine, site, "ws-update", file, fmt_name,
                           err, sizeof(err)) != 0
            || db_read_double_ind_buf(machine, site,
                                      binding->f_base + RPG_FB_OUT_BUF_PTR,
                                      &out_buf, "output buffer",
                                      err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0
            && ppc_mem_unknown_any(machine, binding->indds_addr, 99u)) {
        ppc_check_failure(machine, "ws-update at 0x%llx: unknown INDDS bytes",
                          (unsigned long long)site);
    }
    if (machine->mem_size - (size_t)out_buf < binding->buf_cap) {
        ppc_check_failure(machine, "ws-update at 0x%llx: output buffer outside "
                          "image", (unsigned long long)site);
    }
    if (!ppc_mem_unknown_any(machine, binding->f_base + RPG_FB_SFL_ACTIVE, 1u)
            && machine->mem[binding->f_base + RPG_FB_SFL_ACTIVE] == 0xF1u
            && !ppc_mem_unknown_any(machine, binding->f_base + RPG_FB_SFL_RRN, 4u)) {
        uint32_t rrn32 = read_be32_raw(machine, binding->f_base + RPG_FB_SFL_RRN);
        if (rrn32 > 0u && rrn32 <= 9999u) {
            rrn = (uint16_t)rrn32;
        }
    }
    if (file->dsp_update_rrn(file->dsp_session, fmt_name, rrn,
                             binding->indds_addr != 0
                                 ? machine->mem + binding->indds_addr : NULL,
                             machine->mem + out_buf, binding->buf_cap,
                             err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "ws-update at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    if (binding->infds_addr != 0 && binding->infds_len >= 0x14u) {
        ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPCODE,
                        op_updat, 5u);
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_WS_UPDATE", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_ws_chain(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    static const uint8_t op_chain[5] = {0xC3u, 0xC8u, 0xC1u, 0xC9u, 0xD5u};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t in_buf = 0;
    uint64_t args[1];
    uint64_t rrn64;
    char fmt_name[32];
    uint8_t fmt10[10];
    uint8_t indds_out[99];
    uint8_t in_tmp[4096];
    uint8_t status_be[4];
    int rc;
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "ws-chain", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (!binding->is_dspf || file->kind != PPC_FILE_DSPF
            || file->dsp_chain_rrn == NULL) {
        ppc_check_failure(machine, "ws-chain at 0x%llx: %s is not an open "
                          "display file", (unsigned long long)site,
                          file->name);
    }
    if (machine->partial[4] != 0) {
        ppc_check_failure(machine, "ws-chain at 0x%llx: r4 RRN holds unknown "
                          "bits", (unsigned long long)site);
    }
    if (binding->buf_cap == 0 || binding->buf_cap > sizeof(in_tmp)) {
        ppc_check_failure(machine, "ws-chain at 0x%llx: unsupported buffer "
                          "capacity %u", (unsigned long long)site,
                          binding->buf_cap);
    }
    if (db_read_format_arg(machine, site, "ws-chain", file, fmt_name,
                           err, sizeof(err)) != 0
            || db_read_double_ind_buf(machine, site,
                                      binding->f_base + RPG_FB_IN_BUF_PTR,
                                      &in_buf, "input buffer",
                                      err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0
            && ppc_mem_unknown_any(machine, binding->indds_addr, 99u)) {
        ppc_check_failure(machine, "ws-chain at 0x%llx: unknown INDDS bytes",
                          (unsigned long long)site);
    }
    if (machine->mem_size - (size_t)in_buf < binding->buf_cap) {
        ppc_check_failure(machine, "ws-chain at 0x%llx: input buffer outside "
                          "image", (unsigned long long)site);
    }
    if (db_ascii_to_ebcdic10(fmt_name, fmt10, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0) {
        memcpy(indds_out, machine->mem + binding->indds_addr, 99u);
    } else {
        memset(indds_out, 0xF0u, sizeof(indds_out));
    }
    rrn64 = machine->gpr[4];
    if (rrn64 == 0u || rrn64 > 9999u) {
        rc = PPC_JOB_DSP_EOF;
    } else {
        rc = file->dsp_chain_rrn(file->dsp_session, fmt_name, (uint16_t)rrn64,
                                 binding->indds_addr != 0 ? indds_out : NULL,
                                 in_tmp, binding->buf_cap, err, sizeof(err));
    }
    if (rc == PPC_JOB_DSP_OK) {
        uint8_t f1 = 0xF1u;
        uint8_t rrn_be[4];
        put_be32(rrn_be, (uint32_t)rrn64);
        put_be32(status_be, 0u);
        ppc_write_bytes(machine, in_buf, in_tmp, binding->buf_cap);
        if (binding->indds_addr != 0) {
            ppc_write_bytes(machine, binding->indds_addr, indds_out, 99u);
        }
        ppc_write_bytes(machine, binding->f_base + RPG_FB_FORMAT_NAME,
                        fmt10, 10u);
        ppc_write_bytes(machine, binding->f_base + RPG_FB_SFL_RRN, rrn_be, 4u);
        ppc_write_bytes(machine, binding->f_base + RPG_FB_FOUND, &f1, 1u);
        if (binding->infds_addr != 0) {
            if (binding->infds_len >= 0x14u) {
                ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPCODE,
                                op_chain, 5u);
            }
            if (binding->infds_len >= 0x2Fu) {
                ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_FORMAT,
                                fmt10, 10u);
            }
        }
    } else if (rc == PPC_JOB_DSP_EOF) {
        uint8_t f0 = 0xF0u;
        put_be32(status_be, 12u);
        ppc_write_bytes(machine, binding->f_base + RPG_FB_FOUND, &f0, 1u);
    } else {
        ppc_check_failure(machine, "ws-chain at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_WS_CHAIN", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_ws_exfmt(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    static const uint8_t op_exfmt[5] = {0xC5u, 0xE7u, 0xC6u, 0xD4u, 0xE3u};
    static const uint8_t opbyte = 0x04u;
    static const uint8_t status_be[4] = {0, 0, 0, 0};
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    PpcJobFile *file;
    uint64_t in_buf = 0;
    uint64_t out_buf = 0;
    uint64_t args[1];
    char fmt_name[32];
    uint8_t fmt10[10];
    uint8_t indds_out[99];
    uint8_t in_tmp[4096];
    uint8_t aid = 0;
    int ka_ky_idx = -1;
    uint8_t ka_be[2];
    uint8_t lrrn_be[2];
    uint16_t lrrn;
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "ws-exfmt", &fcb, &binding,
                        NULL, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    file = binding->file;
    if (!binding->is_dspf || file->kind != PPC_FILE_DSPF
            || file->dsp_exfmt == NULL) {
        ppc_check_failure(machine, "ws-exfmt at 0x%llx: %s is not an open "
                          "display file", (unsigned long long)site,
                          file->name);
    }
    if (binding->buf_cap == 0 || binding->buf_cap > sizeof(in_tmp)) {
        ppc_check_failure(machine, "ws-exfmt at 0x%llx: unsupported buffer "
                          "capacity %u", (unsigned long long)site,
                          binding->buf_cap);
    }
    if (db_read_format_arg(machine, site, "ws-exfmt", file, fmt_name,
                           err, sizeof(err)) != 0
            || db_read_double_ind_buf(machine, site,
                                      binding->f_base + RPG_FB_IN_BUF_PTR,
                                      &in_buf, "input buffer",
                                      err, sizeof(err)) != 0
            || db_read_double_ind_buf(machine, site,
                                      binding->f_base + RPG_FB_OUT_BUF_PTR,
                                      &out_buf, "output buffer",
                                      err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0
            && ppc_mem_unknown_any(machine, binding->indds_addr, 99u)) {
        ppc_check_failure(machine, "ws-exfmt at 0x%llx: unknown INDDS bytes",
                          (unsigned long long)site);
    }
    if (machine->mem_size - (size_t)in_buf < binding->buf_cap
            || machine->mem_size - (size_t)out_buf < binding->buf_cap) {
        ppc_check_failure(machine, "ws-exfmt at 0x%llx: format buffer outside "
                          "image", (unsigned long long)site);
    }
    if (db_ascii_to_ebcdic10(fmt_name, fmt10, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (binding->indds_addr != 0) {
        memcpy(indds_out, machine->mem + binding->indds_addr, 99u);
    } else {
        memset(indds_out, 0xF0u, sizeof(indds_out));
    }
    if (file->dsp_exfmt(file->dsp_session, file->dsp_script,
                        &file->dsp_script_cursor, fmt_name,
                        binding->indds_addr != 0
                            ? machine->mem + binding->indds_addr : NULL,
                        machine->mem + out_buf, binding->buf_cap,
                        &aid, indds_out, in_tmp, binding->buf_cap,
                        &ka_ky_idx, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "ws-exfmt at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    lrrn = (file->dsp_lowest_rrn != NULL)
           ? file->dsp_lowest_rrn(file->dsp_session, fmt_name)
           : ((indds_out[30] == 0xF1u) ? 1u : 0u);
    put_be16(ka_be, (uint16_t)(int16_t)ka_ky_idx);
    put_be16(lrrn_be, lrrn);
    ppc_write_bytes(machine, in_buf, in_tmp, binding->buf_cap);
    if (binding->indds_addr != 0) {
        ppc_write_bytes(machine, binding->indds_addr, indds_out, 99u);
    }
    ppc_write_bytes(machine, binding->f_base + RPG_FB_FORMAT_NAME, fmt10, 10u);
    ppc_write_bytes(machine, binding->f_base + RPG_FB_KA_KY_IDX, ka_be, 2u);
    if (binding->infds_addr != 0) {
        if (binding->infds_len >= 0x14u) {
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPCODE,
                            op_exfmt, 5u);
        }
        if (binding->infds_len >= 0x2Fu) {
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_FORMAT,
                            fmt10, 10u);
        }
        if (binding->infds_len >= 0x171u) {
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_AID,
                            &aid, 1u);
        }
        if (binding->infds_len >= 0x177u) {
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPBYTE,
                            &opbyte, 1u);
        }
        if (binding->infds_len >= 0x17Bu) {
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_LRRN,
                            lrrn_be, 2u);
        }
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_be, 4u);
    args[0] = fcb;
    capture_call(machine, "_QRNX_WS_EXFMT", args, 1, site);
    db_finish_call(machine, stub);
}

static void run_db_close(PpcMachine *machine, const PpcStub *stub,
                         const PpcServiceDesc *service)
{
    static const uint8_t close_flags[2] = {0xF0u, 0xF1u};
    static const uint8_t op_close[5] = {0xC3u, 0xD3u, 0xD6u, 0xE2u, 0xC5u};
    static const uint8_t zeros2[2] = {0x00u, 0x00u};
    static const uint8_t status_ok[4] = {0, 0, 0, 0};
    static const uint8_t f0 = 0xF0u;
    static const uint8_t f1 = 0xF1u;
    uint64_t site = db_call_site(machine, stub);
    uint64_t fcb = 0;
    PpcRpgBinding *binding = NULL;
    size_t idx = 0;
    uint64_t args[1];
    char err[384];
    (void)service;

    if (db_find_binding(machine, site, "db-close", &fcb, &binding,
                        &idx, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    ppc_write_bytes(machine, binding->f_base + RPG_FB_OPEN_GATE, &f0, 1u);
    if (binding->is_dspf) {
        if (binding->infds_addr != 0 && binding->infds_len >= 0x14u) {
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPEN_FLAGS,
                            close_flags, 2u);
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPCODE,
                            op_close, 5u);
        }
    } else {
        ppc_write_bytes(machine, binding->f_base + RPG_FB_CLOSE_FLAG, &f1, 1u);
        ppc_write_bytes(machine, binding->f_base + RPG_FB_EOF_GATE, &f1, 1u);
        if (binding->infds_addr != 0 && binding->infds_len >= 0x50u) {
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_OPEN_FLAGS,
                            close_flags, 2u);
            ppc_write_bytes(machine, binding->infds_addr + RPG_INFDS_STATUS_4C,
                            zeros2, 2u);
        }
    }
    ppc_write_bytes(machine, fcb + RPG_FCB_STATUS, status_ok, 4u);
    binding->file->open = 0;
    machine->n_rpg_bindings--;
    if (idx < machine->n_rpg_bindings) {
        machine->rpg_bindings[idx] =
            machine->rpg_bindings[machine->n_rpg_bindings];
    }
    args[0] = fcb;
    capture_call(machine, "_QRNX_CLOSE", args, 1, site);
    db_finish_call(machine, stub);
}

static int da_ebcdic_name(const uint8_t *bytes, size_t length,
                          char *out, size_t out_size)
{
    size_t i;
    size_t used = 0;
    for (i = 0; i < length; i++) {
        uint32_t c = ibmi_cp037[bytes[i]];
        if (c < 0x20 || c > 0x7E || used + 1 >= out_size) {
            return -1;
        }
        out[used++] = (char)c;
    }
    while (used != 0 && out[used - 1] == ' ') {
        used--;
    }
    out[used] = '\0';
    return 0;
}

static int da_parse_header(PpcMachine *machine, uint64_t site,
                           uint64_t *block_out, uint64_t *desc_b_out,
                           uint32_t *op_out, char *err, size_t err_size)
{
    uint64_t block = machine->gpr[3];
    uint64_t desc_ptr;
    uint64_t desc_b;
    if (machine->partial[3] != 0) {
        snprintf(err, err_size, "data area at 0x%llx: r3 holds unknown "
                 "block bits", (unsigned long long)site);
        return -1;
    }
    if (block >= machine->mem_size
            || machine->mem_size - (size_t)block < 24
            || ppc_mem_unknown_any(machine, block, 24)) {
        snprintf(err, err_size, "data area at 0x%llx: parameter block 0x%llx "
                 "is not a known 24-byte block", (unsigned long long)site,
                 (unsigned long long)block);
        return -1;
    }
    if (ppc_read_u32(machine, block) != QRNXIOU_BLOCK_OPERANDS
            || ppc_read_u32(machine, block + 4) != QRNXIOU_BLOCK_OPERANDS) {
        snprintf(err, err_size, "data area at 0x%llx: parameter block is "
                 "not the observed %u-operand shape",
                 (unsigned long long)site, (unsigned)QRNXIOU_BLOCK_OPERANDS);
        return -1;
    }
    desc_ptr = read_be64_raw(machine, block + QRNXIOU_DESC_B_OFF);
    if (!opaque_mi_quad_target(machine, desc_ptr, &desc_b)
            || desc_b >= machine->mem_size
            || machine->mem_size - (size_t)desc_b < QRNXIOU_OP_OFF + 4u
            || ppc_mem_unknown_any(machine, desc_b + QRNXIOU_OP_OFF, 4u)) {
        snprintf(err, err_size, "data area at 0x%llx: operand B pointer is "
                 "not a known descriptor", (unsigned long long)site);
        return -1;
    }
    *block_out = block;
    *desc_b_out = desc_b;
    *op_out = (uint32_t)ppc_read_u32(machine, desc_b + QRNXIOU_OP_OFF);
    return 0;
}

static int da_parse_desc_a(PpcMachine *machine, uint64_t block, uint64_t site,
                           uint64_t *desc_a_out, uint64_t *value_addr,
                           PpcJobDataArea **area_out, uint16_t *caller_len_out,
                           char *err, size_t err_size)
{
    static const uint8_t libl[10] = {0x5C, 0xD3, 0xC9, 0xC2, 0xD3,
                                     0x40, 0x40, 0x40, 0x40, 0x40};
    uint64_t desc_ptr;
    uint64_t desc_a;
    uint64_t value = 0;
    uint64_t digits;
    uint64_t decimals;
    uint64_t type;
    PpcJobDataArea *area;
    char name[16];

    desc_ptr = read_be64_raw(machine, block + QRNXIOU_DESC_A_OFF);
    if (!opaque_mi_quad_target(machine, desc_ptr, &desc_a)
            || desc_a >= machine->mem_size
            || machine->mem_size - (size_t)desc_a
                    < QRNXIOU_NAME_OFF + QRNXIOU_NAME_LEN + 20u) {
        snprintf(err, err_size, "data area at 0x%llx: operand A pointer is "
                 "not a known descriptor", (unsigned long long)site);
        return -1;
    }
    if (ppc_mem_unknown_any(machine, desc_a + QRNXIOU_DIGITS_OFF, 6u)
            || ppc_mem_unknown_any(machine, desc_a + QRNXIOU_NAME_OFF,
                                   QRNXIOU_NAME_LEN + 10u)) {
        snprintf(err, err_size, "data area at 0x%llx: descriptor type or "
                 "name is unknown", (unsigned long long)site);
        return -1;
    }
    if (!opaque_mi_quad_target(machine, desc_a, &value)
            || value >= machine->mem_size
            || machine->mem_size - (size_t)value < QRNXIOU_BUF_LEN) {
        snprintf(err, err_size, "data area at 0x%llx: value pointer 0x%llx "
                 "cannot hold %u bytes", (unsigned long long)site,
                 (unsigned long long)value, (unsigned)QRNXIOU_BUF_LEN);
        return -1;
    }
    if (da_ebcdic_name(machine->mem + desc_a + QRNXIOU_NAME_OFF,
                       QRNXIOU_NAME_LEN, name, sizeof(name)) != 0
            || name[0] == '\0') {
        snprintf(err, err_size, "data area at 0x%llx: descriptor name is "
                 "not ASCII", (unsigned long long)site);
        return -1;
    }
    if (memcmp(machine->mem + desc_a + QRNXIOU_NAME_OFF + QRNXIOU_NAME_LEN,
               libl, sizeof(libl)) != 0) {
        char lib_buf[16];
        if (machine->data_area_resolver == NULL
                || da_ebcdic_name(machine->mem + desc_a + QRNXIOU_NAME_OFF
                                  + QRNXIOU_NAME_LEN, QRNXIOU_NAME_LEN,
                                  lib_buf, sizeof(lib_buf)) != 0
                || lib_buf[0] == '\0') {
            snprintf(err, err_size, "data area at 0x%llx: %s is not *LIBL "
                     "qualified; library qualification is not modelled",
                     (unsigned long long)site, name);
            return -1;
        }
        area = ppc_job_data_area_resolve(machine, name, lib_buf,
                                         err, err_size);
    } else {
        area = ppc_job_data_area_resolve(machine, name, "*LIBL",
                                         err, err_size);
    }
    digits = ppc_read_u16(machine, desc_a + QRNXIOU_DIGITS_OFF);
    decimals = ppc_read_u16(machine, desc_a + QRNXIOU_DECIMALS_OFF);
    type = ppc_read_u16(machine, desc_a + QRNXIOU_TYPE_OFF);
    if (area == NULL) {
        if (err[0] == '\0') {
            snprintf(err, err_size, "data area at 0x%llx: run job state has no "
                     "data area %s", (unsigned long long)site, name);
        }
        return -1;
    }
    if (area->type == PPC_JOB_DATA_AREA_PACKED) {
        if (type != 1 || area->digits != digits || area->decimals != decimals
                || area->length != (unsigned)ppc_job_packed_length(digits)) {
            snprintf(err, err_size, "data area at 0x%llx: %s descriptor "
                     "type=%llu digits=%llu decimals=%llu does not match the "
                     "run row", (unsigned long long)site, name,
                     (unsigned long long)type, (unsigned long long)digits,
                     (unsigned long long)decimals);
            return -1;
        }
    } else if (area->type == PPC_JOB_DATA_AREA_CHAR || area->type == PPC_JOB_DATA_AREA_LGL) {
        if (type == 1) {
            snprintf(err, err_size, "data area at 0x%llx: %s is *CHAR/*LGL "
                     "but descriptor expects *DEC", (unsigned long long)site, name);
            return -1;
        }
    } else {
        snprintf(err, err_size, "data area at 0x%llx: unsupported type %d for %s",
                 (unsigned long long)site, area->type, name);
        return -1;
    }
    *desc_a_out = desc_a;
    *value_addr = value;
    *area_out = area;
    if (caller_len_out != NULL) *caller_len_out = (uint16_t)digits;
    return 0;
}

static void da_in(PpcMachine *machine, uint64_t block, uint64_t site)
{
    PpcJobDataArea *area;
    uint64_t desc_a = 0;
    uint64_t value_addr = 0;
    uint16_t caller_digits = 0u;
    uint64_t args[1];
    uint8_t packed[8];
    uint8_t zero[8];
    uint8_t lock = QRNXIOU_LOCK_VAL;
    int64_t value;
    uint64_t scale = 1;
    unsigned i;
    char err[384];
    if (da_parse_desc_a(machine, block, site, &desc_a, &value_addr, &area,
                        &caller_digits, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (area->type == PPC_JOB_DATA_AREA_CHAR || area->type == PPC_JOB_DATA_AREA_LGL) {
        const uint8_t *src = ppc_job_data_area_bytes(area);
        size_t caller_len = (caller_digits > 0u) ? (size_t)caller_digits : area->length;
        size_t copy_len = (caller_len < area->length) ? caller_len : area->length;
        if (value_addr >= machine->mem_size || caller_len > machine->mem_size - (size_t)value_addr) {
            ppc_check_failure(machine, "data-area in at 0x%llx: %s length %zu out of bounds",
                              (unsigned long long)site, area->name, caller_len);
        }
        if (copy_len > 0u) {
            ppc_write_bytes(machine, value_addr, src, copy_len);
        }
        if (caller_len > copy_len) {
            uint8_t pad[64];
            size_t rem = caller_len - copy_len;
            size_t off = copy_len;
            memset(pad, 0x40, sizeof(pad));
            while (rem > 0u) {
                size_t chunk = rem < sizeof(pad) ? rem : sizeof(pad);
                ppc_write_bytes(machine, value_addr + off, pad, chunk);
                off += chunk;
                rem -= chunk;
            }
        }
        ppc_write_bytes(machine, desc_a + QRNXIOU_LOCK_OFF, &lock, 1u);
        ppc_mark_unknown(machine, desc_a + QRNXIOU_RESOLVED_OFF, QRNXIOU_RESOLVED_LEN);
        args[0] = value_addr;
        capture_call(machine, "data-area", args, 1, site);
        return;
    }
    if (area->type != PPC_JOB_DATA_AREA_PACKED) {
        ppc_check_failure(machine, "data-area in at 0x%llx: %s is not *DEC",
                          (unsigned long long)site, area->name);
    }
    if (ppc_job_packed_decode(area->value, area->length, area->digits,
                              &value) != 0) {
        ppc_check_failure(machine, "data-area in at 0x%llx: run value for "
                          "%s is not valid packed decimal",
                          (unsigned long long)site, area->name);
    }
    for (i = area->digits; i < 15; i++) {
        scale *= 10;
    }
    if (value > INT64_MAX / (int64_t)scale
            || value < INT64_MIN / (int64_t)scale
            || ppc_job_packed_encode(value * (int64_t)scale, 15,
                                     packed, sizeof(packed)) != 0) {
        ppc_check_failure(machine, "data-area in at 0x%llx: value %lld "
                          "for %s does not fit the 15-digit caller field",
                          (unsigned long long)site, (long long)value,
                          area->name);
    }
    memset(zero, 0, sizeof(zero));
    ppc_write_bytes(machine, value_addr, zero, QRNXIOU_LEAD_LEN);
    ppc_write_bytes(machine, value_addr + QRNXIOU_VAL_OFF, packed,
                    QRNXIOU_VAL_LEN);
    ppc_write_bytes(machine, desc_a + QRNXIOU_LOCK_OFF, &lock, 1u);
    ppc_mark_unknown(machine, desc_a + QRNXIOU_RESOLVED_OFF,
                     QRNXIOU_RESOLVED_LEN);
    area->last_read = value;
    area->last_read_valid = 1;
    args[0] = value_addr;
    capture_call(machine, "data-area", args, 1, site);
}

static int da_persist_packed(const PpcJobDataArea *area, int64_t value,
                             char *err, size_t err_size)
{
    char tmp_path[560];
    char line[96];
    int n;
    int fd;
    size_t written = 0;
    if (area->path[0] == '\0') {
        return 0;
    }
    n = snprintf(line, sizeof(line), "PACKED:%u:%u:%lld\n",
                 area->digits, area->decimals, (long long)value);
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        snprintf(err, err_size, "data-area persist: format overflow for %s",
                 area->name);
        return -1;
    }
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", area->path)
            >= (int)sizeof(tmp_path)) {
        snprintf(err, err_size, "data-area persist: path too long for %s",
                 area->name);
        return -1;
    }
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        snprintf(err, err_size, "data-area persist: cannot open temp for %s: %s",
                 area->name, strerror(errno));
        return -1;
    }
    while (written < (size_t)n) {
        ssize_t w = write(fd, line + written, (size_t)n - written);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            snprintf(err, err_size, "data-area persist: write failed for %s: %s",
                     area->name, strerror(errno));
            close(fd);
            (void)unlink(tmp_path);
            return -1;
        }
        written += (size_t)w;
    }
    if (close(fd) != 0) {
        snprintf(err, err_size, "data-area persist: close failed for %s: %s",
                 area->name, strerror(errno));
        (void)unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, area->path) != 0) {
        snprintf(err, err_size, "data-area persist: rename failed for %s: %s",
                 area->name, strerror(errno));
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
}

static int da_persist_char(const PpcJobDataArea *area, const uint8_t *bytes,
                           size_t len, char *err, size_t err_size)
{
    char tmp_path[560];
    char hdr[64];
    int n, fd;
    size_t i, written = 0u;
    if (area->path[0] == '\0') return 0;
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", area->path) >= (int)sizeof(tmp_path)) {
        snprintf(err, err_size, "data-area persist: path too long for %s", area->name);
        return -1;
    }
    n = snprintf(hdr, sizeof(hdr), "%s:%zu:",
                 area->type == PPC_JOB_DATA_AREA_LGL ? "LGL" : "CHAR", len);
    if (n <= 0 || (size_t)n >= sizeof(hdr)) return -1;
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        snprintf(err, err_size, "data-area persist: cannot open temp for %s: %s",
                 area->name, strerror(errno));
        return -1;
    }
    while (written < (size_t)n) {
        ssize_t w = write(fd, hdr + written, (size_t)n - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd); (void)unlink(tmp_path); return -1;
        }
        written += (size_t)w;
    }
    for (i = 0u; i < len; i++) {
        uint32_t cp = ibmi_cp037[bytes[i]];
        char ch = (cp >= 0x20u && cp <= 0x7Eu) ? (char)cp : ' ';
        if (write(fd, &ch, 1u) != 1) {
            close(fd); (void)unlink(tmp_path); return -1;
        }
    }
    if (write(fd, "\n", 1u) != 1 || close(fd) != 0 || rename(tmp_path, area->path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
}

static void da_out(PpcMachine *machine, uint64_t block, uint64_t site)
{
    PpcJobDataArea *area;
    uint64_t desc_a = 0;
    uint64_t value_addr = 0;
    uint16_t caller_digits = 0u;
    uint64_t args[1];
    uint8_t raw[16];
    int64_t value;
    int64_t limit = 1;
    uint64_t scale = 1;
    unsigned i;
    char err[384];
    if (da_parse_desc_a(machine, block, site, &desc_a, &value_addr, &area,
                        &caller_digits, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (area->type == PPC_JOB_DATA_AREA_CHAR || area->type == PPC_JOB_DATA_AREA_LGL) {
        size_t caller_len = (caller_digits > 0u) ? (size_t)caller_digits : area->length;
        size_t copy_len = (caller_len < area->length) ? caller_len : area->length;
        uint8_t *dst = area->ext_value != NULL ? area->ext_value : area->value;
        if (value_addr >= machine->mem_size || copy_len > machine->mem_size - (size_t)value_addr
                || ppc_mem_unknown_any(machine, value_addr, copy_len)) {
            ppc_check_failure(machine, "data-area out at 0x%llx: %s caller value invalid/unknown",
                              (unsigned long long)site, area->name);
        }
        if (area->length > 0u) {
            memset(dst, 0x40, area->length);
        }
        if (copy_len > 0u) {
            memcpy(dst, machine->mem + value_addr, copy_len);
        }
        if (area->path[0] != '\0' && da_persist_char(area, dst, area->length, err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        ppc_mark_unknown(machine, desc_a + QRNXIOU_LOCK_OFF, 1u);
        ppc_mark_unknown(machine, desc_a + QRNXIOU_RESOLVED_OFF, QRNXIOU_RESOLVED_LEN);
        args[0] = value_addr;
        capture_call(machine, "data-area", args, 1, site);
        return;
    }
    if (area->type != PPC_JOB_DATA_AREA_PACKED) {
        ppc_check_failure(machine, "data-area out at 0x%llx: %s is not *DEC",
                          (unsigned long long)site, area->name);
    }
    if (ppc_mem_unknown_any(machine, value_addr + QRNXIOU_VAL_OFF,
                            QRNXIOU_VAL_LEN)) {
        ppc_check_failure(machine, "data-area out at 0x%llx: caller value "
                          "field holds unknown bytes",
                          (unsigned long long)site);
    }
    if (ppc_job_packed_decode(machine->mem + value_addr + QRNXIOU_VAL_OFF,
                              QRNXIOU_VAL_LEN, 15, &value) != 0) {
        ppc_check_failure(machine, "data-area out at 0x%llx: caller value "
                          "is not valid packed decimal",
                          (unsigned long long)site);
    }
    for (i = area->digits; i < 15; i++) {
        scale *= 10;
    }
    if (value % (int64_t)scale != 0) {
        ppc_check_failure(machine, "data-area out at 0x%llx: caller "
                          "value %lld has nonzero lower %llu digits for "
                          "%s(%u,%u)", (unsigned long long)site,
                          (long long)value,
                          (unsigned long long)(15 - area->digits),
                          area->name, area->digits, area->decimals);
    }
    value /= (int64_t)scale;
    for (i = 0; i < area->digits; i++) {
        limit *= 10;
    }
    if (value <= -limit || value >= limit) {
        ppc_check_failure(machine, "data-area out at 0x%llx: value %lld "
                          "does not fit %s(%u,%u)",
                          (unsigned long long)site, (long long)value,
                          area->name, area->digits, area->decimals);
    }
    if (ppc_job_packed_encode(value, area->digits, raw, area->length) != 0) {
        ppc_check_failure(machine, "data-area out at 0x%llx: value %lld "
                          "cannot be stored in %s", (unsigned long long)site,
                          (long long)value, area->name);
    }
    memcpy(area->value, raw, area->length);
    if (area->path[0] != '\0'
            && da_persist_packed(area, value, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    ppc_mark_unknown(machine, desc_a + QRNXIOU_LOCK_OFF, 1u);
    args[0] = value_addr;
    capture_call(machine, "data-area", args, 1, site);
}

static void run_data_area(PpcMachine *machine, const PpcStub *stub,
                          const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t block = 0;
    uint64_t desc_b = 0;
    uint32_t op = 0;
    char err[384];
    (void)service;

    if (da_parse_header(machine, site, &block, &desc_b, &op,
                        err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (op == QRNXIOU_OP_IN) {
        da_in(machine, block, site);
    } else if (op == QRNXIOU_OP_OUT) {
        da_out(machine, block, site);
    } else if (op == QRNXIOU_OP_UNLOCK) {
        uint64_t args[1] = {block};
        capture_call(machine, "data-area", args, 1, site);
        ppc_mark_unknown(machine, block, 24u);
    } else {
        ppc_check_failure(machine, "data-area at 0x%llx: unsupported QRNXIOU "
                          "operation %u", (unsigned long long)site,
                          (unsigned)op);
    }
    clobber_volatile(machine);
    machine->pc = (site + 4) & PPC_MASK64;
}

/* r4 is the caller's 16-byte system pointer.  Byte 0 is the MI (0x00) or
 * RPG (0xA2) type; a space pointer (0x80) is invalid.  The second quad is
 * the emulator-owned handle ibmi_name_resolve() maps to a name.  -1 is an
 * invalid pointer; -2 is a well-formed pointer that names no object. */
static int caller_api_identity(const PpcMachine *machine, uint64_t site,
                               const IbmiName **out, uint64_t *pointer_out,
                               char *err, size_t err_size)
{
    uint64_t r4 = machine->gpr[4];
    uint64_t pointer;
    uint8_t type_byte;
    const IbmiName *identity;
    size_t block;
    if (machine->partial[4] != 0) {
        snprintf(err, err_size,
                 "scv 0x440000E1 at 0x%llx: caller r4 holds unknown bits",
                 (unsigned long long)site);
        return -1;
    }
    if (r4 == 0 || (r4 & 7u) != 0 || r4 >= machine->mem_size
            || machine->mem_size - r4 < 16) {
        snprintf(err, err_size,
                 "scv 0x440000E1 at 0x%llx: caller r4 is not a readable "
                 "API pointer", (unsigned long long)site);
        return -1;
    }
    block = (size_t)((r4 & ~0xfull) >> 4);
    if (block < machine->n_blocks && machine->unknown_tags[block]) {
        snprintf(err, err_size,
                 "scv 0x440000E1 at 0x%llx: caller API pointer tag is "
                 "unknown", (unsigned long long)site);
        return -1;
    }
    if (ppc_mem_unknown_any(machine, r4, 16)) {
        snprintf(err, err_size,
                 "scv 0x440000E1 at 0x%llx: caller r4 block holds unknown "
                 "bytes", (unsigned long long)site);
        return -1;
    }
    type_byte = machine->mem[r4];
    if (type_byte != 0x00 && type_byte != 0xA2) {
        snprintf(err, err_size,
                 "scv 0x440000E1 at 0x%llx: caller API pointer has invalid "
                 "type/tag", (unsigned long long)site);
        return -1;
    }
    pointer = read_be64_raw(machine, r4 + 8);
    if (pointer == 0) {
        snprintf(err, err_size,
                 "scv 0x440000E1 at 0x%llx: caller API pointer is not "
                 "supplied", (unsigned long long)site);
        return -1;
    }
    identity = ibmi_name_resolve(pointer);
    if (identity == NULL) {
        snprintf(err, err_size,
                 "scv 0x440000E1 at 0x%llx: caller API pointer 0x%llx is "
                 "not a known object", (unsigned long long)site,
                 (unsigned long long)pointer);
        return -2;
    }
    *out = identity;
    if (pointer_out != NULL) {
        *pointer_out = pointer;
    }
    return 0;
}

static int identity_name_matches_pattern(const char *pattern,
                                         const char *actual)
{
    if (pattern == NULL || actual == NULL) {
        return 0;
    }
    if (strcmp(pattern, actual) == 0) {
        return 1;
    }
    return strcmp(pattern, "QDM_SLOT_*") == 0
        && strncmp(actual, "QDM_SLOT_", 9u) == 0;
}

static const PpcServiceDesc *enabled_identity_service(
    const PpcMachine *machine, const IbmiName *identity)
{
    size_t i;
    if (identity == NULL || identity->type != IBMI_NAME_API
            || identity->name == NULL) {
        return NULL;
    }
    for (i = 0; i < machine->n_identity_services; i++) {
        const PpcServiceDesc *service = machine->identity_services[i];
        if (service->identity_name != NULL
                && strcmp(service->identity_name, identity->name) == 0) {
            return service;
        }
    }
    for (i = 0; i < machine->n_identity_services; i++) {
        const PpcServiceDesc *service = machine->identity_services[i];
        if (identity_name_matches_pattern(service->identity_name,
                                          identity->name)) {
            return service;
        }
    }
    return NULL;
}

static int identity_service_supersedes_recording(
    const PpcMachine *machine, const PpcServiceDesc *service)
{
    size_t i;
    for (i = 0; i < machine->n_identity_services; i++) {
        if (machine->identity_services[i] == service) {
            return machine->identity_service_supersedes[i];
        }
    }
    return 0;
}

static int service_identity_matches(const PpcServiceDesc *service,
                                    const IbmiName *identity, uint64_t site,
                                    char *err, size_t err_size)
{
    if (service->identity_name == NULL) {
        return 0;
    }
    if (identity == NULL || identity->type != IBMI_NAME_API
            || identity->name == NULL
            || !identity_name_matches_pattern(service->identity_name,
                                             identity->name)) {
        snprintf(err, err_size,
                 "%s at 0x%llx: caller API pointer names %s, not %s",
                 service->identity_name, (unsigned long long)site,
                 identity != NULL && identity->name != NULL
                     ? identity->name : "(unknown)",
                 service->identity_name);
        return -1;
    }
    return 0;
}

/* The MI 0xE1 program-call selector passes the argument count twice and one
 * address per argument; each address names a 16-byte 0x80-tagged descriptor
 * whose second quad is the argument value.  Validate the whole chain before
 * the handler reads a byte, so an unknown or malformed block is a named
 * stop rather than a guess. */
static int scv_arglist_read_range(const PpcMachine *machine,
                                  const PpcStub *stub,
                                  const char *service_name,
                                  uint32_t min_args, uint32_t max_args,
                                  PpcScvArgs *args,
                                  char *err, size_t err_size)
{
    uint64_t block;
    uint64_t site = stub->site;
    uint32_t count, count2;
    size_t i;
    if (max_args > PPC_SCV_MAX_ARGS || min_args > max_args
            || machine->partial[3] != 0) {
        snprintf(err, err_size, "%s at 0x%llx: r3 holds an unknown parameter "
                 "block", service_name, (unsigned long long)site);
        return -1;
    }
    block = machine->gpr[3];
    if (block >= machine->mem_size
            || machine->mem_size - (size_t)block < 8u) {
        snprintf(err, err_size, "%s at 0x%llx: parameter block 0x%llx is "
                 "outside the image", service_name,
                 (unsigned long long)site, (unsigned long long)block);
        return -1;
    }
    if (ppc_mem_unknown_any(machine, block, 8u)) {
        snprintf(err, err_size, "%s at 0x%llx: parameter block 0x%llx "
                 "holds unknown bytes", service_name,
                 (unsigned long long)site, (unsigned long long)block);
        return -1;
    }
    count = read_be32_raw(machine, block);
    count2 = read_be32_raw(machine, block + 4);
    if (count != count2 || count < min_args || count > max_args) {
        snprintf(err, err_size, "%s at 0x%llx: parameter count %u/%u is "
                 "outside %u..%u", service_name, (unsigned long long)site,
                 count, count2, min_args, max_args);
        return -1;
    }
    if (machine->mem_size - (size_t)block < 8u + 8u * (size_t)count) {
        snprintf(err, err_size, "%s at 0x%llx: parameter block 0x%llx is "
                 "outside the image", service_name,
                 (unsigned long long)site, (unsigned long long)block);
        return -1;
    }
    if (count > 0 && ppc_mem_unknown_any(machine, block + 8u, 8u * count)) {
        snprintf(err, err_size, "%s at 0x%llx: parameter block 0x%llx "
                 "holds unknown bytes", service_name,
                 (unsigned long long)site, (unsigned long long)block);
        return -1;
    }
    args->block = block;
    args->count = count;
    for (i = 0; i < count; i++) {
        uint64_t slot_address = block + 8u + 8u * i;
        uint64_t descriptor = read_be64_raw(machine, slot_address);
        if ((descriptor & 0xfull) != 0
                || descriptor >= machine->mem_size
                || machine->mem_size - (size_t)descriptor < 16
                || !opaque_mi_quad_target(machine, descriptor,
                                          &args->target[i])) {
            snprintf(err, err_size, "%s at 0x%llx: argument %zu descriptor "
                     "0x%llx is not a known tagged pointer", service_name,
                     (unsigned long long)site, i + 1,
                     (unsigned long long)descriptor);
            return -1;
        }
        args->slot[i] = descriptor;
    }
    return 0;
}

static int scv_arglist_read(const PpcMachine *machine, const PpcStub *stub,
                            const char *service_name, uint32_t expected,
                            PpcScvArgs *args, char *err, size_t err_size)
{
    return scv_arglist_read_range(machine, stub, service_name,
                                  expected, expected, args, err, err_size);
}

void ppc_stub_capture_call(PpcMachine *machine, const char *name,
                           const uint64_t *args, int n_args, uint64_t site)
{
    capture_call(machine, name, args, n_args, site);
}

void ppc_stub_clobber_volatile(PpcMachine *machine)
{
    clobber_volatile(machine);
}

int ppc_stub_opaque_mi_unknown_bytes(const PpcMachine *machine, uint64_t block,
                                     uint64_t offset, size_t size)
{
    return opaque_mi_unknown_bytes(machine, block, offset, size);
}

int ppc_stub_caller_api_identity(const PpcMachine *machine, uint64_t site,
                                 const IbmiName **out, uint64_t *pointer_out,
                                 char *err, size_t err_size)
{
    return caller_api_identity(machine, site, out, pointer_out, err, err_size);
}

int ppc_stub_service_identity_matches(const PpcServiceDesc *service,
                                      const IbmiName *identity, uint64_t site,
                                      char *err, size_t err_size)
{
    return service_identity_matches(service, identity, site, err, err_size);
}

int ppc_stub_scv_arglist_read(const PpcMachine *machine, const PpcStub *stub,
                              const char *service_name, uint32_t expected,
                              PpcScvArgs *args, char *err, size_t err_size)
{
    return scv_arglist_read(machine, stub, service_name, expected, args,
                            err, err_size);
}

static int scv_arg_target(const PpcMachine *machine, const PpcScvArgs *args,
                          size_t index, size_t size, uint64_t *target,
                          const char *service_name, const char *what,
                          uint64_t site, char *err, size_t err_size)
{
    uint64_t address;
    size_t i;
    if (index >= args->count) {
        snprintf(err, err_size, "%s at 0x%llx: no argument %zu (%s)",
                 service_name, (unsigned long long)site, index + 1, what);
        return -1;
    }
    address = args->target[index];
    if (address > machine->mem_size
            || size > machine->mem_size - (size_t)address) {
        snprintf(err, err_size, "%s at 0x%llx: argument %zu (%s) pointer "
                 "0x%llx cannot hold %zu bytes", service_name,
                 (unsigned long long)site, index + 1, what,
                 (unsigned long long)address, size);
        return -1;
    }
    for (i = 0; i < size; i++) {
        if (ppc_mem_unknown(machine, address + i)) {
            snprintf(err, err_size, "%s at 0x%llx: argument %zu (%s) holds "
                     "unknown bytes", service_name,
                     (unsigned long long)site, index + 1, what);
            return -1;
        }
    }
    *target = address;
    return 0;
}

typedef struct {
    uint8_t index;
    uint16_t size;
    const char *what;
} PpcScvArgShape;

static const PpcScvArgShape quscrtus_args[] = {
    {0, PPC_USER_SPACE_NAME, "space name"},
    {1, 10, "extended attribute"},
    {2, 4, "initial size"},
    {3, 1, "initial value"},
    {4, 10, "public authority"},
    {5, 50, "text description"},
    {6, 10, "replace"},
    {7, 8, "error code"}
};

static const PpcScvArgShape qusptrus_args[] = {
    {0, PPC_USER_SPACE_NAME, "space name"},
    {1, 16, "space pointer"}
};

static int scv_args_read(const PpcMachine *machine, const PpcScvArgs *args,
                         const PpcScvArgShape *shape, size_t n_shape,
                         const char *service_name, uint64_t site,
                         uint64_t *targets, char *err, size_t err_size)
{
    size_t i;
    for (i = 0; i < n_shape; i++) {
        if (scv_arg_target(machine, args, shape[i].index, shape[i].size,
                           &targets[shape[i].index], service_name,
                           shape[i].what, site, err, err_size) != 0) {
            return -1;
        }
    }
    return 0;
}

static size_t user_space_index(const PpcMachine *machine,
                               const uint8_t name[PPC_USER_SPACE_NAME])
{
    size_t i;
    for (i = 0; i < machine->n_user_spaces; i++) {
        if (memcmp(machine->user_spaces[i].name, name,
                   PPC_USER_SPACE_NAME) == 0) {
            return i;
        }
    }
    return SIZE_MAX;
}

static void user_space_name_text(const uint8_t name[PPC_USER_SPACE_NAME],
                                 char *out, size_t out_size)
{
    size_t length = PPC_USER_SPACE_NAME;
    size_t i;
    if (out_size == 0) return;
    while (length > 0 && name[length - 1] == 0x40) length--;
    for (i = 0; i < length && i + 1 < out_size; i++) {
        uint32_t c = ibmi_cp037[name[i]];
        out[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    out[i] = '\0';
}

static int user_space_allocate(PpcMachine *machine, uint32_t size,
                               uint64_t *address, char *err, size_t err_size)
{
    uint64_t aligned = ((uint64_t)size + 15u) & ~(uint64_t)0xFull;
    if (size == 0) {
        snprintf(err, err_size, "QUSCRTUS: initial size must be positive");
        return -1;
    }
    if (machine->user_space_arena_size == 0
            || aligned > machine->user_space_arena_size
                        - machine->user_space_used) {
        snprintf(err, err_size, "QUSCRTUS: the job user-space arena has %zu "
                 "bytes left; %u bytes do not fit",
                 machine->user_space_arena_size
                 - machine->user_space_used, size);
        return -1;
    }
    *address = machine->user_space_base
             + (uint64_t)machine->user_space_used;
    machine->user_space_used += (size_t)aligned;
    return 0;
}

static void user_space_fill(PpcMachine *machine, uint64_t address,
                            uint32_t size, uint8_t initial)
{
    uint8_t fill[256];
    uint32_t done = 0;
    memset(fill, initial, sizeof(fill));
    while (done < size) {
        uint32_t take = size - done;
        if (take > sizeof(fill)) take = (uint32_t)sizeof(fill);
        ppc_write_bytes(machine, address + done, fill, take);
        done += take;
    }
}

static int user_space_replace_yes(const PpcMachine *machine, uint64_t target)
{
    static const uint8_t yes[10] = {0x5C, 0xE8, 0xC5, 0xE2, 0x40,
                                    0x40, 0x40, 0x40, 0x40, 0x40};
    return memcmp(machine->mem + target, yes, sizeof(yes)) == 0;
}

static int user_space_replace_no(const PpcMachine *machine, uint64_t target)
{
    static const uint8_t no[10] = {0x5C, 0xD5, 0xD6, 0x40, 0x40,
                                   0x40, 0x40, 0x40, 0x40, 0x40};
    return memcmp(machine->mem + target, no, sizeof(no)) == 0;
}

/* Proven unknown-result-scv 242: the caller template is a readable block
 * that is not a *PGM or *LIB resolve (LOG100 0x3844), so the 16-byte receiver
 * stays unknown.  Unknown or invalid receiver/template stop before this. */
static void resolve_pointer_unknown_result(PpcMachine *machine,
                                           const PpcStub *stub,
                                           uint64_t receiver)
{
    uint64_t args[1] = {receiver};
    size_t index = (size_t)((receiver & ~0xfull) >> 4);
    capture_call(machine, "scv_242", args, 1, machine->pc);
    if (index >= machine->n_blocks) {
        ppc_check(machine, receiver, 16);
    }
    ppc_mark_unknown(machine, receiver, 16);
    if (index < machine->n_blocks && !machine->opaque[index]) {
        machine->opaque[index] = 1;
        machine->opaque_count++;
    }
    clobber_volatile(machine);
    machine->pc = (stub->site + 4) & PPC_MASK64;
}

/* scv 0x44000141.  Dispatch uses the known r10 selector, not the SCV
 * word: 242 is RSLVSP, 300 is the proven unknown-result size on ADDART
 * 0x3504.  The 242 template is object data: type 0x0201 *PGM or 0x0401
 * *LIB at +0, 30-byte EBCDIC name at +2.  Resolving *PGM QSQROUTE reads
 * r5 as the *LIB QSYS receiver from the prior 242; LOG100's *PGM
 * resolves do not (r5 is `ld -32464(r0)`).  An unknown selector, unknown
 * or invalid receiver or template stops before any mutation. */
static void run_resolve_pointer_service(PpcMachine *machine,
                                        const PpcStub *stub,
                                        const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t receiver;
    uint64_t template;
    uint32_t selector;
    uint16_t mi_type;
    uint8_t pointer[16];
    char name[31];
    const char *object_type;
    size_t n;
    size_t i;
    const IbmiObject *object;
    uint64_t call_args[1];
    (void)service;

    if (machine->partial[10] != 0) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: selector r10 "
                          "holds unknown bits", (unsigned long long)site);
    }
    selector = (uint32_t)(machine->gpr[10] & 0xffffffffull);
    if (selector == 300u) {
        run_unknown_result_scv(machine, stub);
        return;
    }
    if (selector == 46u) {
        /* OPM DEACTPG * on *INLR=*ON: r3 holds opaque sysconst 0x8130. */
        call_args[0] = machine->gpr[3];
        capture_call(machine, "scv_46", call_args, 1, site);
        clobber_volatile(machine);
        machine->pc = (site + 4) & PPC_MASK64;
        return;
    }
    if (selector == 108u) {
        uint64_t block;
        if (machine->partial[3] != 0 || machine->partial[4] != 0
                || machine->partial[5] != 0) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: selector "
                              "108 inputs hold unknown bits",
                              (unsigned long long)site);
        }
        block = machine->gpr[4];
        if ((block & 0xfull) != 0 || block >= machine->mem_size
                || machine->mem_size - block < 16
                || ppc_mem_unknown_any(machine, block, 16)) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: selector "
                              "108 block is not a valid 16-byte address",
                              (unsigned long long)site);
        }
        call_args[0] = block;
        capture_call(machine, "scv_108", call_args, 1, site);
        clobber_volatile(machine);
        ppc_set_reg(machine, 3, 0);
        machine->partial[3] = 0;
        machine->pc = (site + 4) & PPC_MASK64;
        return;
    }
    if (selector != 242u) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: selector %u "
                          "is not 242", (unsigned long long)site, selector);
    }

    if (machine->partial[3] != 0) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: receiver r3 "
                          "holds unknown bits", (unsigned long long)site);
    }
    receiver = machine->gpr[3];
    if ((receiver & 0xfull) != 0 || receiver >= machine->mem_size
            || machine->mem_size - receiver < 16) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: receiver is "
                          "not a 16-byte aligned in-range address",
                          (unsigned long long)site);
    }
    if (machine->partial[4] != 0) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: template r4 "
                          "holds unknown bits", (unsigned long long)site);
    }
    template = machine->gpr[4];
    if ((template & 0xfull) != 0 || template >= machine->mem_size
            || machine->mem_size - template < 32) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: template is "
                          "not a 32-byte aligned in-range address",
                          (unsigned long long)site);
    }
    /* A fully known *PGM or *LIB template is resolved.  Unknown template
     * bytes or a readable non-*PGM or non-*LIB block (LOG100 0x3844) keep the
     * proven unknown-result: the recording already captured that window. */
    if (ppc_mem_unknown_any(machine, template, 32)) {
        resolve_pointer_unknown_result(machine, stub, receiver);
        return;
    }
    mi_type = (uint16_t)((machine->mem[template] << 8)
                         | machine->mem[template + 1]);
    if (mi_type == 0x0201) {
        object_type = "*PGM";
    } else if (mi_type == 0x0401) {
        object_type = "*LIB";
    } else {
        resolve_pointer_unknown_result(machine, stub, receiver);
        return;
    }
    n = 30;
    while (n > 0 && machine->mem[template + 2 + n - 1] == 0x40) {
        n--;
    }
    if (n == 0 || n >= sizeof(name)) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: template "
                          "name is empty", (unsigned long long)site);
    }
    for (i = 0; i < n; i++) {
        uint32_t c = ibmi_cp037[machine->mem[template + 2 + i]];
        if (c < 0x20 || c >= 0x7f) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: template "
                              "name byte %zu is not a CP037 graphic",
                              (unsigned long long)site, i);
        }
        name[i] = (char)c;
    }
    name[n] = '\0';
    if ((strcmp(name, "QSQROUTE") == 0 || strcmp(name, "QSQLCLSE") == 0)
            && strcmp(object_type, "*PGM") == 0) {
        uint64_t lib_at;
        uint64_t handle;
        const IbmiObject *lib;
        size_t lib_block;
        if (machine->partial[5] != 0) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: %s "
                              "library r5 holds unknown bits",
                              (unsigned long long)site, name);
        }
        lib_at = machine->gpr[5];
        if ((lib_at & 0xfull) != 0 || lib_at >= machine->mem_size
                || machine->mem_size - lib_at < 16) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: %s "
                              "library r5 is not a 16-byte aligned in-range "
                              "address", (unsigned long long)site, name);
        }
        if (ppc_mem_unknown_any(machine, lib_at, 16)) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: %s "
                              "library pointer holds unknown bytes",
                              (unsigned long long)site, name);
        }
        lib_block = (size_t)(lib_at >> 4);
        if (!machine->tag_known[lib_block]
                || machine->mem_tags[lib_block] != 0) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: %s "
                              "library r5 hardware tag is not a known system "
                              "pointer tag", (unsigned long long)site, name);
        }
        if (machine->mem[lib_at] != 0x00) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: %s "
                              "library r5 pointer type 0x%02x is not a "
                              "system pointer",
                              (unsigned long long)site, name,
                              (unsigned)machine->mem[lib_at]);
        }
        handle = read_be64_raw(machine, lib_at + 8);
        lib = ibmi_object_by_handle(handle);
        if (lib == NULL || strcmp(lib->identity.name, "QSYS") != 0
                || strcmp(lib->object_type, "*LIB") != 0) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: %s "
                              "library r5 is not *LIB QSYS",
                              (unsigned long long)site, name);
        }
    }
    object = ibmi_object_by_name(name, object_type);
    if (object == NULL && machine->program_resolver != NULL) {
        const char *lib_name = NULL;
        char res_err[256];
        int is_lib = (strcmp(object_type, "*LIB") == 0);
        int rc;
        if (!is_lib && machine->partial[5] == 0) {
            uint64_t r5 = machine->gpr[5];
            if (r5 != 0 && (r5 & 0xfull) == 0 && r5 < machine->mem_size
                    && machine->mem_size - r5 >= 16u
                    && !ppc_mem_unknown_any(machine, r5, 16u)
                    && machine->mem[r5] == 0x00u) {
                uint64_t h = read_be64_raw(machine, r5 + 8u);
                const IbmiObject *lib = ibmi_object_by_handle(h);
                if (lib != NULL && strcmp(lib->object_type, "*LIB") == 0) {
                    lib_name = lib->identity.name;
                }
            }
        }
        res_err[0] = '\0';
        rc = machine->program_resolver(machine->program_resolver_context,
                                       name, lib_name, is_lib,
                                       res_err, sizeof(res_err));
        if (rc == 0) {
            uint64_t handle = ibmi_handle_alloc(
                name, is_lib ? IBMI_NAME_API : IBMI_NAME_PROGRAM, object_type);
            if (handle == 0) {
                ppc_check_failure(machine, "resolve-pointer at 0x%llx: object "
                                  "handle table full for %s '%s'",
                                  (unsigned long long)site, object_type, name);
            }
            object = ibmi_object_by_handle(handle);
        } else if (rc < 0) {
            ppc_check_failure(machine, "resolve-pointer at 0x%llx: %s",
                              (unsigned long long)site, res_err);
        }
    }
    if (object == NULL) {
        ppc_check_failure(machine, "resolve-pointer at 0x%llx: object "
                          "table has no %s '%s'",
                          (unsigned long long)site, object_type, name);
    }
    call_args[0] = receiver;
    capture_call(machine, "scv_242", call_args, 1, site);
    memset(pointer, 0, sizeof(pointer));
    pointer[0] = 0x00;
    put_be64(pointer + 8, object->handle);
    ppc_write_bytes(machine, receiver, pointer, sizeof(pointer));
    ppc_set_tag(machine, receiver, 0);
    clobber_volatile(machine);
    machine->pc = (site + 4) & PPC_MASK64;
}

static void run_quscrtus_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    PpcScvArgs args;
    uint8_t name[PPC_USER_SPACE_NAME];
    uint8_t initial;
    uint8_t pointer[16];
    uint64_t site = stub->site;
    uint64_t arg[8];
    uint64_t name_at;
    uint64_t size_at;
    uint64_t initial_at;
    uint64_t replace_at;
    uint64_t errcod_at;
    uint64_t existing;
    uint64_t address;
    PpcUserSpace *space;
    uint32_t size;
    uint32_t provided;
    char display[PPC_USER_SPACE_NAME + 1];
    char err[512];
    uint64_t call_args[1];
    const IbmiName *identity = NULL;

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (scv_arglist_read(machine, stub, "QUSCRTUS", 8, &args, err,
                         sizeof(err)) != 0
            || scv_args_read(machine, &args, quscrtus_args,
                             sizeof(quscrtus_args) / sizeof(quscrtus_args[0]),
                             "QUSCRTUS", site, arg, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    name_at = arg[0];
    size_at = arg[2];
    initial_at = arg[3];
    replace_at = arg[6];
    errcod_at = arg[7];
    memcpy(name, machine->mem + name_at, sizeof(name));
    initial = machine->mem[initial_at];
    size = read_be32_raw(machine, size_at);
    provided = read_be32_raw(machine, errcod_at);
    if (size == 0) {
        snprintf(err, sizeof(err), "QUSCRTUS at 0x%llx: initial size must "
                 "be positive", (unsigned long long)site);
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->user_space_arena_size == 0
            || size > machine->user_space_arena_size) {
        snprintf(err, sizeof(err), "QUSCRTUS at 0x%llx: initial size %u is "
                 "too large for the %zu-byte arena",
                 (unsigned long long)site, size,
                 machine->user_space_arena_size);
        ppc_check_failure(machine, "%s", err);
    }
    if (provided < 8 || provided > 256) {
        snprintf(err, sizeof(err), "QUSCRTUS at 0x%llx: error code provides "
                 "%u bytes; the McOnTobi caller provides 256",
                 (unsigned long long)site, provided);
        ppc_check_failure(machine, "%s", err);
    }
    if (!user_space_replace_yes(machine, replace_at)
            && !user_space_replace_no(machine, replace_at)) {
        snprintf(err, sizeof(err), "QUSCRTUS at 0x%llx: replace argument is "
                 "neither *YES nor *NO", (unsigned long long)site);
        ppc_check_failure(machine, "%s", err);
    }
    user_space_name_text(name, display, sizeof(display));
    existing = user_space_index(machine, name);
    if (existing != SIZE_MAX && !user_space_replace_yes(machine, replace_at)) {
        snprintf(err, sizeof(err), "QUSCRTUS at 0x%llx: space '%s' already "
                 "exists and replace is *NO", (unsigned long long)site,
                 display);
        ppc_check_failure(machine, "%s", err);
    }
    if (existing != SIZE_MAX) {
        space = &machine->user_spaces[existing];
        if (size > space->capacity) {
            if (user_space_allocate(machine, size, &address, err,
                                    sizeof(err)) != 0) {
                ppc_check_failure(machine, "%s", err);
            }
            space->address = address;
            space->capacity = size;
        }
        space->size = size;
        space->initial = initial;
    } else {
        if (machine->n_user_spaces == PPC_USER_SPACE_MAX) {
            snprintf(err, sizeof(err), "QUSCRTUS at 0x%llx: user-space table "
                     "is full (%d rows)", (unsigned long long)site,
                     PPC_USER_SPACE_MAX);
            ppc_check_failure(machine, "%s", err);
        }
        if (user_space_allocate(machine, size, &address, err,
                                sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        space = &machine->user_spaces[machine->n_user_spaces++];
        memcpy(space->name, name, sizeof(space->name));
        space->size = size;
        space->capacity = size;
        space->initial = initial;
        space->address = address;
    }
    call_args[0] = args.block;
    capture_call(machine, "QUSCRTUS", call_args, 1, site);
    /* dump1 and dump2 S01760 are identical: bytes provided 256, bytes
     * available 0.  That is the observed native value, not evidence that
     * QUSCRTUS performed the write.  The handler writes only +4..+7. */
    put_be32(pointer, 0);
    ppc_write_bytes(machine, errcod_at + 4, pointer, 4);
    user_space_fill(machine, space->address, size, initial);
    clobber_volatile(machine);
    machine->pc = (site + 4) & PPC_MASK64;
}

static void run_qusptrus_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    PpcScvArgs args;
    uint8_t name[PPC_USER_SPACE_NAME];
    uint8_t pointer[16];
    uint64_t site = stub->site;
    uint64_t arg[8];
    uint64_t name_at;
    uint64_t pointer_at;
    uint64_t index;
    uint64_t call_args[1];
    char display[PPC_USER_SPACE_NAME + 1];
    char err[512];
    const IbmiName *identity = NULL;

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (scv_arglist_read(machine, stub, "QUSPTRUS", 2, &args, err,
                         sizeof(err)) != 0
            || scv_args_read(machine, &args, qusptrus_args,
                             sizeof(qusptrus_args) / sizeof(qusptrus_args[0]),
                             "QUSPTRUS", site, arg, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    name_at = arg[0];
    pointer_at = arg[1];
    memcpy(name, machine->mem + name_at, sizeof(name));
    user_space_name_text(name, display, sizeof(display));
    index = user_space_index(machine, name);
    if (index == SIZE_MAX) {
        if (machine->user_space_arena_size == 0) {
            snprintf(err, sizeof(err), "QUSPTRUS at 0x%llx: the job has no "
                     "user-space table arena reserved",
                     (unsigned long long)site);
        } else {
            snprintf(err, sizeof(err), "QUSPTRUS at 0x%llx: user-space table "
                     "has no entry for space '%s' (QUSCRTUS did not create it)",
                     (unsigned long long)site, display);
        }
        ppc_check_failure(machine, "%s", err);
    }
    call_args[0] = args.block;
    capture_call(machine, "QUSPTRUS", call_args, 1, site);
    put_be64(pointer, 0x8000000000000000ull);
    put_be64(pointer + 8, machine->user_spaces[index].address);
    ppc_write_bytes(machine, pointer_at, pointer, sizeof(pointer));
    ppc_set_tag(machine, pointer_at, 0x8000000000000000ull);
    clobber_volatile(machine);
    machine->pc = (site + 4) & PPC_MASK64;
}

/* Job message queue APIs: QMHSNDPM, QMHRMVPM, QMHRCVPM.
 * Thin SCV arg-list marshalers delegating all queue semantics and RCVM0100/0200
 * formatting to CPU-agnostic libibmi (ibmi_msgq.h). */
static PpcJobMsgQueue *qmh_ensure_queue(PpcMachine *machine)
{
    if (machine->job_msgs == NULL) {
        machine->job_msgs = (PpcJobMsgQueue *)calloc(1u, sizeof(PpcJobMsgQueue));
        if (machine->job_msgs != NULL) {
            ibmi_msgq_init(machine->job_msgs);
        }
    }
    return machine->job_msgs;
}

static int qmh_clear_err_code(PpcMachine *machine, uint64_t err_at,
                              const char *api, uint64_t site,
                              char *err, size_t err_size)
{
    uint32_t provided;
    uint8_t zero4[4] = {0, 0, 0, 0};
    if (err_at >= machine->mem_size || machine->mem_size - (size_t)err_at < 4u
            || ppc_mem_unknown_any(machine, err_at, 4u)) {
        snprintf(err, err_size, "%s at 0x%llx: error-code bytes_provided at "
                 "0x%llx is unknown or outside image",
                 api, (unsigned long long)site, (unsigned long long)err_at);
        return -1;
    }
    provided = read_be32_raw(machine, err_at);
    if (provided >= 8u) {
        if (machine->mem_size - (size_t)err_at < 8u) {
            snprintf(err, err_size, "%s at 0x%llx: error-code at 0x%llx is "
                     "outside image", api, (unsigned long long)site,
                     (unsigned long long)err_at);
            return -1;
        }
        ppc_write_bytes(machine, err_at + 4u, zero4, 4u);
    }
    return 0;
}

static void run_qmhsndpm_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    PpcScvArgs args;
    uint64_t site = stub->site;
    const IbmiName *identity = NULL;
    char msg_id[8], msg_file[11], msg_lib[11], msg_type[11], stack_entry[11];
    uint32_t data_len;
    int32_t stack_cnt;
    uint64_t data_at, key_at, err_at;
    PpcJobMsgQueue *q;
    uint32_t key = 0;
    uint8_t key_be[4];
    uint64_t call_args[1];
    char err[384];

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0
            || scv_arglist_read_range(machine, stub, "QMHSNDPM", 9u, 13u,
                                      &args, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (args.target[0] + 7u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[0], 7u)
            || da_ebcdic_name(machine->mem + args.target[0], 7u,
                              msg_id, sizeof(msg_id)) != 0
            || args.target[1] + 20u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[1], 20u)
            || da_ebcdic_name(machine->mem + args.target[1], 10u,
                              msg_file, sizeof(msg_file)) != 0
            || da_ebcdic_name(machine->mem + args.target[1] + 10u, 10u,
                              msg_lib, sizeof(msg_lib)) != 0
            || args.target[3] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[3], 4u)
            || args.target[4] + 10u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[4], 10u)
            || da_ebcdic_name(machine->mem + args.target[4], 10u,
                              msg_type, sizeof(msg_type)) != 0
            || args.target[5] + 10u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[5], 10u)
            || da_ebcdic_name(machine->mem + args.target[5], 10u,
                              stack_entry, sizeof(stack_entry)) != 0
            || args.target[6] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[6], 4u)) {
        ppc_check_failure(machine, "QMHSNDPM at 0x%llx: invalid or unknown "
                          "input argument", (unsigned long long)site);
    }
    if (ibmi_msgq_find_send_type(msg_type) == NULL) {
        ppc_check_failure(machine, "QMHSNDPM at 0x%llx: unsupported message "
                          "type '%s'", (unsigned long long)site, msg_type);
    }
    data_at = args.target[2];
    data_len = read_be32_raw(machine, args.target[3]);
    stack_cnt = (int32_t)read_be32_raw(machine, args.target[6]);
    key_at = args.target[7];
    err_at = args.target[8];
    if (data_len > 4096u || data_at > machine->mem_size
            || machine->mem_size - (size_t)data_at < data_len
            || (data_len > 0 && ppc_mem_unknown_any(machine, data_at, data_len))) {
        ppc_check_failure(machine, "QMHSNDPM at 0x%llx: invalid message data "
                          "(len=%u)", (unsigned long long)site,
                          (unsigned)data_len);
    }
    if (key_at >= machine->mem_size || machine->mem_size - (size_t)key_at < 4u) {
        ppc_check_failure(machine, "QMHSNDPM at 0x%llx: message key receiver "
                          "outside image", (unsigned long long)site);
    }
    if (qmh_clear_err_code(machine, err_at, "QMHSNDPM", site,
                           err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    q = qmh_ensure_queue(machine);
    if (q == NULL) {
        ppc_check_failure(machine, "QMHSNDPM at 0x%llx: out of memory",
                          (unsigned long long)site);
    }
    if (ibmi_msgq_send(q, msg_id, msg_file, msg_lib, msg_type, stack_entry,
                       stack_cnt, data_len > 0u ? machine->mem + data_at : NULL,
                       data_len, &key) != 0) {
        ppc_check_failure(machine, "QMHSNDPM at 0x%llx: unsupported message "
                          "type '%s'", (unsigned long long)site, msg_type);
    }
    put_be32(key_be, key);
    ppc_write_bytes(machine, key_at, key_be, 4u);
    call_args[0] = args.block;
    capture_call(machine, "QMHSNDPM", call_args, 1, site);
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

static void run_qmhrmvpm_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    PpcScvArgs args;
    uint64_t site = stub->site;
    const IbmiName *identity = NULL;
    char stack_entry[16], which[16];
    uint32_t target_key = 0;
    uint64_t err_at;
    uint64_t call_args[1];
    char err[384];

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0
            || scv_arglist_read_range(machine, stub, "QMHRMVPM", 5u, 8u,
                                      &args, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (args.target[0] + 10u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[0], 10u)
            || da_ebcdic_name(machine->mem + args.target[0], 10u,
                              stack_entry, sizeof(stack_entry)) != 0
            || args.target[1] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[1], 4u)
            || args.target[2] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[2], 4u)
            || args.target[3] + 10u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[3], 10u)
            || da_ebcdic_name(machine->mem + args.target[3], 10u,
                              which, sizeof(which)) != 0) {
        ppc_check_failure(machine, "QMHRMVPM at 0x%llx: invalid or unknown "
                          "input argument", (unsigned long long)site);
    }
    target_key = read_be32_raw(machine, args.target[2]);
    err_at = args.target[4];
    if (qmh_clear_err_code(machine, err_at, "QMHRMVPM", site,
                           err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (machine->job_msgs != NULL) {
        IbmiMsgRmvScope scope = ibmi_msgq_parse_rmv_scope(which);
        if (scope == IBMI_MSG_RMV_NONE) {
            ppc_check_failure(machine, "QMHRMVPM at 0x%llx: unsupported "
                              "remove scope '%s'", (unsigned long long)site,
                              which);
        }
        (void)ibmi_msgq_remove(machine->job_msgs, scope, target_key);
    }
    call_args[0] = args.block;
    capture_call(machine, "QMHRMVPM", call_args, 1, site);
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

static void run_qmhrcvpm_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    PpcScvArgs args;
    uint64_t site = stub->site;
    const IbmiName *identity = NULL;
    char fmt_name[16], stack_entry[16], msg_type[16], msg_action[16];
    uint64_t out_at, err_at;
    uint32_t out_len, req_key;
    IbmiMsgRcvFmt rcv_fmt;
    IbmiMsgType rcv_kind;
    IbmiMsgRcvAction rcv_act;
    uint8_t out_buf[512];
    uint64_t call_args[1];
    char err[384];

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0
            || scv_arglist_read_range(machine, stub, "QMHRCVPM", 10u, 13u,
                                      &args, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (args.target[1] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[1], 4u)
            || args.target[2] + 8u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[2], 8u)
            || da_ebcdic_name(machine->mem + args.target[2], 8u,
                              fmt_name, sizeof(fmt_name)) != 0
            || args.target[3] + 10u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[3], 10u)
            || da_ebcdic_name(machine->mem + args.target[3], 10u,
                              stack_entry, sizeof(stack_entry)) != 0
            || args.target[4] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[4], 4u)
            || args.target[5] + 10u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[5], 10u)
            || da_ebcdic_name(machine->mem + args.target[5], 10u,
                              msg_type, sizeof(msg_type)) != 0
            || args.target[6] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[6], 4u)
            || args.target[7] + 4u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[7], 4u)
            || args.target[8] + 10u > machine->mem_size
            || ppc_mem_unknown_any(machine, args.target[8], 10u)
            || da_ebcdic_name(machine->mem + args.target[8], 10u,
                              msg_action, sizeof(msg_action)) != 0) {
        ppc_check_failure(machine, "QMHRCVPM at 0x%llx: invalid or unknown "
                          "input argument", (unsigned long long)site);
    }
    rcv_fmt = ibmi_msgq_parse_rcv_fmt(fmt_name);
    rcv_kind = ibmi_msgq_parse_rcv_type(msg_type);
    rcv_act = ibmi_msgq_parse_rcv_action(msg_action);
    if (rcv_fmt == IBMI_MSG_FMT_NONE) {
        ppc_check_failure(machine, "QMHRCVPM at 0x%llx: unsupported format "
                          "'%s'", (unsigned long long)site, fmt_name);
    }
    if (rcv_kind == IBMI_MSG_TYPE_NONE) {
        ppc_check_failure(machine, "QMHRCVPM at 0x%llx: unsupported msg_type "
                          "'%s'", (unsigned long long)site, msg_type);
    }
    if (rcv_act == IBMI_MSG_ACT_NONE) {
        ppc_check_failure(machine, "QMHRCVPM at 0x%llx: unsupported action "
                          "'%s'", (unsigned long long)site, msg_action);
    }
    out_at = args.target[0];
    out_len = read_be32_raw(machine, args.target[1]);
    req_key = read_be32_raw(machine, args.target[6]);
    err_at = args.target[9];
    if (out_len < 8u || out_len > sizeof(out_buf)
            || out_at >= machine->mem_size
            || machine->mem_size - (size_t)out_at < out_len) {
        ppc_check_failure(machine, "QMHRCVPM at 0x%llx: receiver buffer "
                          "(len=%u) invalid", (unsigned long long)site,
                          (unsigned)out_len);
    }
    if (qmh_clear_err_code(machine, err_at, "QMHRCVPM", site,
                           err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    if (ibmi_msgq_receive(machine->job_msgs, rcv_fmt, rcv_kind, req_key,
                          rcv_act, out_buf, out_len, NULL) != 0) {
        ppc_check_failure(machine, "QMHRCVPM at 0x%llx: receive failed",
                          (unsigned long long)site);
    }
    ppc_write_bytes(machine, out_at, out_buf, out_len);
    call_args[0] = args.block;
    capture_call(machine, "QMHRCVPM", call_args, 1, site);
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

/* C / SQL runtime services (ART801 and *SQLPROC C callers). */
static int c_encode_cp037(const char *ascii, uint8_t *out, size_t out_size,
                          size_t *written)
{
    size_t i = 0;
    size_t len = ascii != NULL ? strlen(ascii) : 0;
    if (len >= out_size) {
        return -1;
    }
    memset(out, 0, out_size);
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)ascii[i];
        int ebcdic = -1;
        size_t j;
        if (c < 0x20 || c > 0x7E) {
            return -1;
        }
        for (j = 0; j < 256u; j++) {
            if (ibmi_cp037[j] == c) {
                ebcdic = (int)j;
                break;
            }
        }
        if (ebcdic < 0) {
            return -1;
        }
        out[i] = (uint8_t)ebcdic;
    }
    if (written != NULL) {
        *written = len;
    }
    return 0;
}

static int c_tagged_pointer(PpcMachine *machine, uint64_t ptr_at,
                            const char *op, uint64_t site, uint64_t *target)
{
    size_t block;
    if (ptr_at > machine->mem_size - 16u
            || ppc_mem_unknown_any(machine, ptr_at, 16u)) {
        ppc_check_failure(machine, "%s at 0x%llx: pointer slot 0x%llx is "
                          "unknown or out of bounds", op,
                          (unsigned long long)site,
                          (unsigned long long)ptr_at);
    }
    block = (size_t)((ptr_at & ~0xFull) >> 4);
    if (block < machine->n_blocks && machine->unknown_tags[block]) {
        ppc_check_failure(machine, "%s at 0x%llx: pointer slot 0x%llx tag "
                          "is unknown", op, (unsigned long long)site,
                          (unsigned long long)ptr_at);
    }
    if (read_be64_raw(machine, ptr_at) != 0x8000000000000000ull) {
        ppc_check_failure(machine, "%s at 0x%llx: pointer slot 0x%llx is "
                          "not a valid 0x80 pointer", op,
                          (unsigned long long)site,
                          (unsigned long long)ptr_at);
    }
    *target = read_be64_raw(machine, ptr_at + 8u);
    return 0;
}

static void run_c_runtime_init_service(PpcMachine *machine, const PpcStub *stub,
                                       const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t args[2];
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "c-runtime-init at 0x%llx: r3 or r4 holds unknown "
                 "bits", (unsigned long long)site);
    }
    args[0] = machine->gpr[3];
    args[1] = machine->gpr[4];
    capture_call(machine, "c_runtime_init", args, 2u, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 0);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static uint64_t c_heap_alloc_zero(PpcMachine *machine, uint64_t req,
                                  const char *who, uint64_t site)
{
    uint64_t aligned;
    uint64_t addr;
    uint64_t off;
    static const uint8_t zero[16] = {0};

    if (req == 0 || machine->c_heap_base == 0
            || req > machine->c_heap_arena_size) {
        ppc_check_failure(machine, "%s at 0x%llx: invalid allocation size %llu",
                          who, (unsigned long long)site,
                          (unsigned long long)req);
    }
    aligned = (req + 15ull) & ~15ull;
    if (aligned > machine->c_heap_arena_size - machine->c_heap_used) {
        ppc_check_failure(machine, "%s at 0x%llx: c-heap arena exhausted "
                          "(need %llu bytes)", who, (unsigned long long)site,
                          (unsigned long long)aligned);
    }
    addr = machine->c_heap_base + machine->c_heap_used;
    for (off = 0; off < aligned; off += 16u) {
        ppc_write_bytes(machine, addr + off, zero, 16u);
    }
    machine->c_heap_used += (size_t)aligned;
    return addr;
}

static void write_tagged_ptr(PpcMachine *machine, uint64_t at,
                             uint64_t tag, uint64_t low64)
{
    uint8_t pointer[16];
    /* Space pointers (0x80) carry the 0x80 tag byte in mem[0..7]; MI system
     * pointers (0x20) store 0x00 in mem[0..7] with tag 0x20 in mem_tags. */
    put_be64(pointer, (tag >> 56) == 0x20u ? 0ull : tag);
    put_be64(pointer + 8, low64);
    ppc_write_bytes(machine, at, pointer, sizeof(pointer));
    ppc_set_tag(machine, at, tag);
}

static void run_opm_act_attrs_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t buf;
    uint8_t out[128];
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "opm-act-attrs at 0x%llx: r3 or r4 holds unknown "
                 "bits", (unsigned long long)site);
    }
    if (machine->gpr[4] != 0) {
        ppc_check_failure(machine, "opm-act-attrs at 0x%llx: unsupported "
                          "r4=0x%llx", (unsigned long long)site,
                          (unsigned long long)machine->gpr[4]);
    }
    buf = machine->gpr[3];
    if (buf >= machine->mem_size || machine->mem_size - buf < sizeof(out)) {
        ppc_check_failure(machine, "opm-act-attrs at 0x%llx: buffer 0x%llx "
                          "out of range", (unsigned long long)site,
                          (unsigned long long)buf);
    }
    capture_call(machine, "opm_act_attrs", &buf, 1u, site);
    memset(out, 0, sizeof(out));
    put_be32(out + 0x0Cu, 1u);
    put_be16(out + 0x40u, 0x0006u);
    put_be16(out + 0x42u, 0x0200u);
    put_be32(out + 0x44u, 1u);
    put_be16(out + 0x48u, 0x0001u);
    put_be16(out + 0x4Au, 0x0001u);
    put_be64(out + 0x70u, 1ull);
    put_be64(out + 0x78u, 1ull);
    ppc_write_bytes(machine, buf, out, sizeof(out));
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 0);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_opm_zero_fill_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    static const uint8_t zeros[256] = {0};
    uint64_t site = stub->site;
    uint64_t dst;
    uint64_t len;
    uint64_t done = 0;
    uint64_t args[2];
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "opm-zero-fill at 0x%llx: r3 or r4 holds unknown "
                 "bits", (unsigned long long)site);
    }
    dst = machine->gpr[3];
    len = machine->gpr[4];
    if (len > machine->mem_size || dst > machine->mem_size - len) {
        ppc_check_failure(machine, "opm-zero-fill at 0x%llx: span 0x%llx "
                          "len 0x%llx out of range",
                          (unsigned long long)site, (unsigned long long)dst,
                          (unsigned long long)len);
    }
    args[0] = dst;
    args[1] = len;
    capture_call(machine, "opm_zero_fill", args, 2u, site);
    while (done < len) {
        size_t chunk = (len - done > sizeof(zeros))
                           ? sizeof(zeros)
                           : (size_t)(len - done);
        ppc_write_bytes(machine, dst + done, zeros, chunk);
        done += chunk;
    }
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, dst);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_opm_pco_ptr_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t pco;
    (void)service;

    if (machine->cl_job == NULL || machine->cl_job->chkbi_pco == 0
            || machine->cl_job->chkbi_pco >= machine->mem_size
            || machine->mem_size - machine->cl_job->chkbi_pco < 16u
            || (machine->cl_job->chkbi_pco & 0xfu) != 0) {
        ppc_check_failure(machine, "opm-pco-ptr at 0x%llx: CL runtime PCO "
                          "SEPT pointer not installed",
                          (unsigned long long)site);
    }
    pco = machine->cl_job->chkbi_pco;
    capture_call(machine, "opm_pco_ptr", &pco, 1u, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, pco);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_qrgxinit_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    PpcScvArgs args;
    uint64_t ctrl;
    uint64_t sept;
    uint16_t slot;
    uint8_t zero2[2] = {0, 0};
    char err[256];
    (void)service;

    if (scv_arglist_read(machine, stub, "QRGXINIT", 1u, &args, err,
                         sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    ctrl = args.target[0];
    if (ctrl >= machine->mem_size || machine->mem_size - ctrl < 160u
            || (ctrl & 0xfull) != 0) {
        ppc_check_failure(machine, "QRGXINIT at 0x%llx: control block 0x%llx "
                          "is invalid", (unsigned long long)site,
                          (unsigned long long)ctrl);
    }
    sept = c_heap_alloc_zero(machine, 128u * 16u, "QRGXINIT", site);
    capture_call(machine, "QRGXINIT", &args.block, 1u, site);
    {
        static const struct { uint16_t slot; const char *name; } dm_slots[] = {
            {10u, "QDM_SLOT_0A"}, {11u, "QDM_SLOT_0B"}, {12u, "QDM_SLOT_0C"},
            {13u, "QDM_SLOT_0D"}, {14u, "QDM_SLOT_0E"}, {15u, "QDM_SLOT_0F"},
            {16u, "QDM_SLOT_10"}, {18u, "QDM_SLOT_12"}, {21u, "QDM_SLOT_15"},
            {51u, "QDM_SLOT_33"}, {68u, "QDM_SLOT_44"}, {110u, "QDM_SLOT_6E"},
        };
        for (slot = 0; slot < (uint16_t)(sizeof(dm_slots) / sizeof(dm_slots[0]));
             slot++) {
            uint64_t handle = ibmi_handle_alloc(dm_slots[slot].name,
                                                IBMI_NAME_API, "*PGM");
            if (handle == 0) {
                ppc_check_failure(machine, "QRGXINIT at 0x%llx: object table "
                                  "full for %s", (unsigned long long)site,
                                  dm_slots[slot].name);
            }
            write_tagged_ptr(machine, sept + (uint64_t)dm_slots[slot].slot * 16u,
                             0x2000000000000000ull, handle);
        }
    }
    write_tagged_ptr(machine, ctrl + 32u, 0x8000000000000000ull, sept);
    ppc_write_bytes(machine, ctrl + 144u, zero2, sizeof(zero2));
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

typedef struct {
    uint16_t offset;
    uint16_t slot;
} OpmDmMethodSlot;

static PpcJobFile *opm_dm_require_fcb_file(PpcMachine *machine, uint64_t site,
                                           const char *who, uint64_t fcb)
{
    char file_name[32];
    PpcJobFile *file;
    if (fcb > machine->mem_size - 256u
            || ppc_mem_unknown_any(machine, fcb + 0x80u, 10u)) {
        ppc_check_failure(machine, "%s at 0x%llx: FCB 0x%llx or file name is "
                          "unknown/out of range", who,
                          (unsigned long long)site, (unsigned long long)fcb);
    }
    if (da_ebcdic_name(machine->mem + fcb + 0x80u, 10u, file_name,
                       sizeof(file_name)) != 0 || file_name[0] == '\0') {
        ppc_check_failure(machine, "%s at 0x%llx: invalid EBCDIC file name at "
                          "FCB+0x80", who, (unsigned long long)site);
    }
    {
        char rerr[256];
        int writable = 0;
        if (!ppc_mem_unknown_any(machine, fcb + RPG_UFCB_OPEN_OPTS, 2u)
                && machine->mem[fcb + RPG_UFCB_OPEN_OPTS] == 0x80u) {
            writable = (machine->mem[fcb + RPG_UFCB_OPEN_OPTS + 1u] & 0x1Cu)
                       != 0u ? 1 : 0;
        }
        file = ppc_job_file_resolve(machine, file_name, NULL, -1, writable,
                                    rerr, sizeof(rerr));
        if (file == NULL) {
            if (rerr[0] != '\0') {
                ppc_check_failure(machine, "%s at 0x%llx: %s",
                                  who, (unsigned long long)site, rerr);
            }
            ppc_check_failure(machine, "%s at 0x%llx: job has no file %s",
                              who, (unsigned long long)site, file_name);
        }
    }
    if (file->kind == PPC_FILE_DSPF ? file->dsp_session == NULL
                                    : file->store == NULL) {
        ppc_check_failure(machine, "%s at 0x%llx: file %s has no backing %s",
                          who, (unsigned long long)site, file->name,
                          file->kind == PPC_FILE_DSPF ? "DSPF session"
                                                      : "record store");
    }
    return file;
}

static void run_opm_dm_open_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service)
{
    static const OpmDmMethodSlot db_slots[] = {
        {24u, 16u}, {26u, 14u}, {28u, 15u}, {30u, 69u}, {32u, 69u},
        {34u, 69u}, {36u, 19u}, {38u, 69u}, {40u, 111u}, {42u, 69u},
        {44u, 69u}, {46u, 69u}, {48u, 19u}, {50u, 69u}, {52u, 69u},
        {54u, 69u}, {56u, 13u}, {58u, 17u},
    };
    static const OpmDmMethodSlot dsp_slots[] = {
        {24u, 52u}, {26u, 52u}, {28u, 69u}, {30u, 69u}, {32u, 22u},
        {34u, 22u}, {36u, 22u}, {38u, 69u}, {40u, 69u}, {42u, 69u},
        {44u, 69u}, {46u, 69u}, {48u, 69u}, {50u, 69u}, {52u, 69u},
        {54u, 69u}, {56u, 69u},
    };
    uint64_t site = stub->site;
    const IbmiName *identity = NULL;
    PpcScvArgs args;
    uint64_t fcb = 0;
    PpcJobFile *file;
    uint64_t odp;
    uint64_t inb;
    uint64_t io_fb;
    uint8_t open_fb[160];
    uint8_t odp_hdr[32];
    uint8_t be2[2];
    uint32_t rec_len;
    uint32_t max_fmt;
    uint32_t fmt;
    const OpmDmMethodSlot *table;
    size_t table_len;
    size_t k;
    char err[256];

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0
            || scv_arglist_read(machine, stub, "QDM_SLOT_0B", 1u, &args, err,
                                sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    fcb = args.target[0];
    file = opm_dm_require_fcb_file(machine, site, "opm-dm-open", fcb);
    if (file->open) {
        ppc_check_failure(machine, "opm-dm-open at 0x%llx: %s is already open",
                          (unsigned long long)site, file->name);
    }
    if (file->kind == PPC_FILE_DISK && file->record_length == 0) {
        ppc_check_failure(machine, "opm-dm-open at 0x%llx: %s record length "
                          "is zero", (unsigned long long)site, file->name);
    }
    if (file->kind == PPC_FILE_DISK && file->rewind != NULL
            && file->rewind(file->store) != PPC_JOB_STORE_OK) {
        ppc_check_failure(machine, "opm-dm-open at 0x%llx: %s rewind failed",
                          (unsigned long long)site, file->name);
    }
    odp = c_heap_alloc_zero(machine, 4096u, "opm-dm-open", site);
    inb = c_heap_alloc_zero(machine, 512u, "opm-dm-open", site);
    io_fb = c_heap_alloc_zero(machine, 512u, "opm-dm-open", site);
    capture_call(machine, "QDM_SLOT_0B", &fcb, 1u, site);

    memset(odp_hdr, 0, sizeof(odp_hdr));
    put_be32(odp_hdr + 0x00u,
             file->kind == PPC_FILE_DSPF ? 0x47C04008u : 0x85404000u);
    put_be32(odp_hdr + 0x0Cu, 0x000000B0u);
    put_be32(odp_hdr + 0x10u, 0x00000140u);
    ppc_write_bytes(machine, odp, odp_hdr, sizeof(odp_hdr));

    memset(open_fb, 0, sizeof(open_fb));
    open_fb[0] = 0xC4u;
    open_fb[1] = file->kind == PPC_FILE_DSPF ? 0xE2u : 0xC2u;
    if (db_ascii_to_ebcdic10(file->name, open_fb + 2u, err, sizeof(err)) != 0
            || db_ascii_to_ebcdic10("QGPL", open_fb + 12u,
                                    err, sizeof(err)) != 0
            || db_ascii_to_ebcdic10(file->kind == PPC_FILE_DSPF
                                         ? "QPADEV0010" : "DATABASE",
                                     open_fb + 116u, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    rec_len = file->kind == PPC_FILE_DISK ? file->record_length : 0x00BBu;
    put_be16(open_fb + 44u, (uint16_t)rec_len);
    if (file->kind == PPC_FILE_DISK) {
        if (db_ascii_to_ebcdic10(file->name, open_fb + 48u,
                                 err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
    }
    ppc_write_bytes(machine, odp + 0xB0u, open_fb, sizeof(open_fb));

    table = file->kind == PPC_FILE_DSPF ? dsp_slots : db_slots;
    table_len = file->kind == PPC_FILE_DSPF
        ? sizeof(dsp_slots) / sizeof(dsp_slots[0])
        : sizeof(db_slots) / sizeof(db_slots[0]);
    max_fmt = 1u + (file->kind == PPC_FILE_DSPF
                    ? file->dspf_format_count
                    : (file->format[0] != '\0' ? 1u : 0u));
    if (max_fmt > PPC_MAX_DSPF_FORMATS + 1u) {
        max_fmt = PPC_MAX_DSPF_FORMATS + 1u;
    }
    put_be16(be2, 1u);
    ppc_write_bytes(machine, odp + 0x140u, be2, 2u);
    put_be16(be2, (uint16_t)max_fmt);
    ppc_write_bytes(machine, odp + 0x142u, be2, 2u);
    for (fmt = 0; fmt < max_fmt; fmt++) {
        uint64_t row_base = odp + 0x140u + (uint64_t)fmt * 130u;
        const char *row_name = fmt == 0
            ? (file->kind == PPC_FILE_DSPF ? "QPADEV0010" : "DATABASE")
            : (file->kind == PPC_FILE_DSPF ? file->dspf_formats[fmt - 1u]
                                           : file->format);
        uint8_t row_name_eb[10];
        uint8_t active_flag = 0xA2u;
        if (db_ascii_to_ebcdic10(row_name, row_name_eb, err,
                                 sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        ppc_write_bytes(machine, row_base + 4u, row_name_eb, 10u);
        for (k = 0; k < table_len; k++) {
            put_be16(be2, table[k].slot);
            ppc_write_bytes(machine, row_base + table[k].offset, be2, 2u);
        }
        ppc_write_bytes(machine, row_base + 80u, &active_flag, 1u);
    }

    {
        uint8_t dev_eb[10];
        if (db_ascii_to_ebcdic10(file->kind == PPC_FILE_DSPF
                                     ? "QPADEV0010" : "DATABASE",
                                 dev_eb, err, sizeof(err)) != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        ppc_write_bytes(machine, fcb + 0xA2u, dev_eb, 10u);
    }
    put_be16(be2, 1u);
    ppc_write_bytes(machine, fcb + 0xACu, be2, 2u);
    put_be16(be2, 128u);
    ppc_write_bytes(machine, io_fb, be2, 2u);
    write_tagged_ptr(machine, fcb + 0x00u, 0x8000000000000000ull, odp);
    write_tagged_ptr(machine, fcb + 0x10u, 0x8000000000000000ull, inb);
    write_tagged_ptr(machine, fcb + 0x30u, 0x8000000000000000ull,
                     odp + 0xB0u);
    write_tagged_ptr(machine, fcb + 0x40u, 0x8000000000000000ull, io_fb);
    file->open = 1;
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

static void run_opm_dm_close_service(PpcMachine *machine, const PpcStub *stub,
                                     const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    const IbmiName *identity = NULL;
    PpcScvArgs args;
    uint64_t fcb = 0;
    PpcJobFile *file;
    char err[256];

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0
            || scv_arglist_read(machine, stub, "QDM_SLOT_0A", 1u, &args, err,
                                sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    fcb = args.target[0];
    file = opm_dm_require_fcb_file(machine, site, "opm-dm-close", fcb);
    if (!file->open) {
        ppc_check_failure(machine, "opm-dm-close at 0x%llx: %s is not open",
                          (unsigned long long)site, file->name);
    }
    capture_call(machine, "QDM_SLOT_0A", &fcb, 1u, site);
    file->open = 0;
    clobber_volatile(machine);
    machine->pc = (site + 4u) & PPC_MASK64;
}

static int opm_dm_read_tagged_ptr(const PpcMachine *machine, uint64_t addr,
                                  int allow_null, const char *label,
                                  uint64_t *target_out, char *err,
                                  size_t err_size)
{
    uint64_t hi;
    uint64_t lo;
    if (addr == 0 || machine->mem_size < 16u || addr > machine->mem_size - 16u
            || ppc_mem_unknown_any(machine, addr, 16u)) {
        snprintf(err, err_size, "%s pointer slot 0x%llx invalid or unknown",
                 label, (unsigned long long)addr);
        return -1;
    }
    hi = read_be64_raw(machine, addr);
    lo = read_be64_raw(machine, addr + 8u);
    if (hi == 0 && lo == 0) {
        if (!allow_null) {
            snprintf(err, err_size, "%s pointer is NULL", label);
            return -1;
        }
        *target_out = 0;
        return 0;
    }
    if ((hi >> 56) != 0x80u || lo >= machine->mem_size) {
        snprintf(err, err_size, "%s bad tagged pointer %016llx:%016llx",
                 label, (unsigned long long)hi, (unsigned long long)lo);
        return -1;
    }
    *target_out = lo;
    return 0;
}

static int opm_dm_read_fmt_a2(const PpcMachine *machine, const PpcJobFile *file,
                              uint64_t a2, uint8_t *op_out, char fmt_name[32],
                              uint8_t fmt10_out[10], char *err,
                              size_t err_size)
{
    uint16_t name_len;
    unsigned i;
    if (a2 == 0 || machine->mem_size < 14u || a2 > machine->mem_size - 14u
            || ppc_mem_unknown_any(machine, a2, 14u)) {
        snprintf(err, err_size, "a2 parameter block invalid at 0x%llx",
                 (unsigned long long)a2);
        return -1;
    }
    *op_out = machine->mem[a2];
    name_len = (uint16_t)(((uint16_t)machine->mem[a2 + 1u] << 8)
                          | machine->mem[a2 + 2u]);
    if (name_len == 0 || name_len > 10u) {
        snprintf(err, err_size, "unexpected format name length %u in a2",
                 (unsigned)name_len);
        return -1;
    }
    memset(fmt10_out, 0x40u, 10u);
    memcpy(fmt10_out, machine->mem + a2 + 3u, name_len);
    if (da_ebcdic_name(fmt10_out, 10u, fmt_name, 32u) != 0) {
        snprintf(err, err_size, "empty/invalid format name in a2");
        return -1;
    }
    if (file->kind == PPC_FILE_DSPF) {
        for (i = 0; i < file->dspf_format_count; i++) {
            if (strcmp(file->dspf_formats[i], fmt_name) == 0) {
                return 0;
            }
        }
        snprintf(err, err_size, "format %s not declared in %s",
                 fmt_name, file->name);
        return -1;
    }
    return 0;
}

static void opm_dm_update_feedback(PpcMachine *machine, uint64_t io_fb,
                                   uint64_t open_fb, const uint8_t fmt10[10],
                                   uint32_t data_len, uint8_t io_flag30,
                                   uint8_t aid, uint16_t rrn, uint16_t lrrn,
                                   int has_dev_fb)
{
    if (io_fb != 0) {
        uint8_t dev_off_be[2] = {0x00u, 0x80u};
        uint8_t len_be[4];
        put_be32(len_be, data_len);
        ppc_write_bytes(machine, io_fb, dev_off_be, 2u);
        ppc_write_bytes(machine, io_fb + 5u, len_be, 4u);
        ppc_write_bytes(machine, io_fb + 20u, fmt10, 10u);
        ppc_write_bytes(machine, io_fb + 30u, &io_flag30, 1u);
        if (has_dev_fb) {
            uint8_t rrn_be[2];
            uint8_t lrrn_be[2];
            put_be16(rrn_be, rrn);
            put_be16(lrrn_be, lrrn);
            ppc_write_bytes(machine, io_fb + 128u + 2u, &aid, 1u);
            ppc_write_bytes(machine, io_fb + 128u + 9u, rrn_be, 2u);
            ppc_write_bytes(machine, io_fb + 128u + 11u, lrrn_be, 2u);
        }
    }
    if (open_fb != 0) {
        ppc_write_bytes(machine, open_fb + 48u, fmt10, 10u);
    }
}

typedef struct {
    PpcMachine *machine;
    uint64_t site;
    const char *slot_name;
    PpcJobFile *file;
    uint64_t fcb;
    uint64_t a1;
    uint64_t a2;
    uint64_t in_buf;
    uint64_t out_buf;
    uint64_t open_fb;
    uint64_t io_fb;
    uint64_t ind_ptr;
} OpmDmCtx;

typedef int (*OpmDmHandler)(const OpmDmCtx *ctx, uint64_t *next_pc_out,
                            char *err, size_t err_size);

typedef struct {
    const char *slot_name;
    PpcFileKind kind;
    uint32_t expected_args;
    OpmDmHandler handler;
} OpmDmSlotDesc;

static int opm_dm_raise_exc(const OpmDmCtx *ctx, const char *msg_id,
                            uint64_t *next_pc_out, char *err, size_t err_size)
{
    uint64_t handler_pc = 0;
    if (ppc_opm_exception_lookup(ctx->machine, msg_id, &handler_pc) != 0) {
        snprintf(err, err_size,
                 "unhandled OPM exception %s (no EHDT monitor registered)",
                 msg_id);
        return -1;
    }
    *next_pc_out = handler_pc;
    return 0;
}

static int opm_dm_disk_fmt10(const PpcJobFile *file, uint8_t fmt10[10],
                             char *err, size_t err_size)
{
    const char *name = file->format[0] != '\0' ? file->format : file->name;
    return db_ascii_to_ebcdic10(name, fmt10, err, err_size);
}

static int opm_dm_disk_keyed(const OpmDmCtx *ctx, uint64_t *next_pc_out,
                             char *err, size_t err_size)
{
    PpcMachine *machine = ctx->machine;
    PpcJobFile *file = ctx->file;
    uint8_t fmt10[10];
    uint16_t key_len;
    uint8_t mode;
    uint8_t key_buf[256];

    if (ctx->a2 == 0 || machine->mem_size < 30u
            || ctx->a2 > machine->mem_size - 30u
            || ppc_mem_unknown_any(machine, ctx->a2, 28u)
            || ctx->a1 == 0 || machine->mem_size < 4u
            || ctx->a1 > machine->mem_size - 4u
            || ppc_mem_unknown_any(machine, ctx->a1, 4u)) {
        snprintf(err, err_size, "invalid keyed DM parameter block");
        return -1;
    }
    key_len = (uint16_t)(((uint16_t)machine->mem[ctx->a2 + 26u] << 8)
                         | machine->mem[ctx->a2 + 27u]);
    if (key_len == 0 || key_len > sizeof(key_buf)
            || ctx->a2 + 28u + key_len > machine->mem_size
            || ppc_mem_unknown_any(machine, ctx->a2 + 28u, key_len)) {
        snprintf(err, err_size, "invalid key length %u in keyed DM call",
                 (unsigned)key_len);
        return -1;
    }
    memcpy(key_buf, machine->mem + ctx->a2 + 28u, key_len);
    if (opm_dm_disk_fmt10(file, fmt10, err, err_size) != 0) {
        return -1;
    }
    mode = machine->mem[ctx->a1];
    if (mode == 0x0Cu) {
        /* SETLL position-only (PUB400 static_dump: a1 = 0C 00 11 00). */
        int rc;
        if (file->setll == NULL) {
            snprintf(err, err_size, "file %s has no setll callback",
                     file->name);
            return -1;
        }
        rc = file->setll(file->store, key_buf, key_len);
        if (rc == PPC_JOB_STORE_OK) {
            opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                                   0u, 0x00u, 0, 0, 0, 0);
            if (ctx->io_fb != 0 && ctx->io_fb + 128u + 34u + key_len
                    <= machine->mem_size) {
                ppc_write_bytes(machine, ctx->io_fb + 128u + 34u, key_buf,
                                key_len);
            }
            return 0;
        }
        if (rc == PPC_JOB_STORE_EOF || rc == PPC_JOB_STORE_NOT_FOUND) {
            return opm_dm_raise_exc(ctx, "CPF5006", next_pc_out, err, err_size);
        }
        snprintf(err, err_size, "setll on %s failed (%d)", file->name, rc);
        return -1;
    }
    if (mode == 0x0Bu) {
        /* CHAIN random keyed read (PUB400 static_dump: a1 = 0B 03 00 00). */
        uint8_t rec_buf[4096];
        uint64_t ord = 0;
        int rc;
        if (file->chain == NULL) {
            snprintf(err, err_size, "file %s has no chain callback",
                     file->name);
            return -1;
        }
        if (file->record_length == 0 || file->record_length > sizeof(rec_buf)
                || ctx->in_buf == 0
                || ctx->in_buf + file->record_length > machine->mem_size) {
            snprintf(err, err_size, "invalid input buffer for CHAIN %s",
                     file->name);
            return -1;
        }
        rc = file->chain(file->store, key_buf, key_len, rec_buf,
                         file->record_length, &ord);
        if (rc == PPC_JOB_STORE_OK) {
            uint8_t rrn_be[4];
            put_be32(rrn_be, ord != 0 ? (uint32_t)ord : 1u);
            ppc_write_bytes(machine, ctx->in_buf, rec_buf, file->record_length);
            opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                                   file->record_length, 0x00u, 0, 0, 0, 0);
            if (ctx->io_fb != 0 && ctx->io_fb + 128u + 12u <= machine->mem_size) {
                ppc_write_bytes(machine, ctx->io_fb + 128u + 8u, rrn_be, 4u);
            }
            if (ctx->io_fb != 0 && ctx->io_fb + 128u + 34u + key_len
                    <= machine->mem_size) {
                ppc_write_bytes(machine, ctx->io_fb + 128u + 34u, key_buf,
                                key_len);
            }
            return 0;
        }
        if (rc == PPC_JOB_STORE_NOT_FOUND || rc == PPC_JOB_STORE_EOF) {
            return opm_dm_raise_exc(ctx, "CPF5006", next_pc_out, err, err_size);
        }
        snprintf(err, err_size, "chain on %s failed (%d)", file->name, rc);
        return -1;
    }
    snprintf(err, err_size,
             "unsupported keyed DM mode a1=%02x%02x%02x%02x a2[0]=%02x a2[13]=%02x",
             machine->mem[ctx->a1], machine->mem[ctx->a1 + 1u],
             machine->mem[ctx->a1 + 2u], machine->mem[ctx->a1 + 3u],
             machine->mem[ctx->a2], machine->mem[ctx->a2 + 13u]);
    return -1;
}

static int opm_dm_disk_setll_eof(const OpmDmCtx *ctx, uint64_t *next_pc_out,
                                 char *err, size_t err_size)
{
    return opm_dm_raise_exc(ctx, "CPF5001", next_pc_out, err, err_size);
}

static int opm_dm_disk_read(const OpmDmCtx *ctx, uint64_t *next_pc_out,
                            char *err, size_t err_size)
{
    PpcMachine *machine = ctx->machine;
    PpcJobFile *file = ctx->file;
    uint8_t rec_buf[4096];
    uint8_t fmt10[10];
    uint64_t ord = 0;
    int rc;

    if (file->read == NULL) {
        snprintf(err, err_size, "file %s has no read callback", file->name);
        return -1;
    }
    if (file->record_length == 0 || file->record_length > sizeof(rec_buf)
            || ctx->in_buf == 0
            || ctx->in_buf + file->record_length > machine->mem_size) {
        snprintf(err, err_size, "invalid input buffer for READ %s", file->name);
        return -1;
    }
    if (opm_dm_disk_fmt10(file, fmt10, err, err_size) != 0) {
        return -1;
    }
    rc = file->read(file->store, rec_buf, file->record_length, &ord);
    if (rc == PPC_JOB_STORE_OK) {
        uint8_t rrn_be[4];
        put_be32(rrn_be, ord != 0 ? (uint32_t)ord : 1u);
        ppc_write_bytes(machine, ctx->in_buf, rec_buf, file->record_length);
        opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                               file->record_length, 0x00u, 0, 0, 0, 0);
        if (ctx->io_fb != 0 && ctx->io_fb + 128u + 12u <= machine->mem_size) {
            ppc_write_bytes(machine, ctx->io_fb + 128u + 8u, rrn_be, 4u);
        }
        return 0;
    }
    if (rc == PPC_JOB_STORE_EOF) {
        return opm_dm_raise_exc(ctx, "CPF5001", next_pc_out, err, err_size);
    }
    snprintf(err, err_size, "read on %s failed (%d)", file->name, rc);
    return -1;
}

static int opm_dm_disk_update(const OpmDmCtx *ctx, uint64_t *next_pc_out,
                              char *err, size_t err_size)
{
    PpcMachine *machine = ctx->machine;
    PpcJobFile *file = ctx->file;
    uint8_t fmt10[10];
    int rc;
    (void)next_pc_out;

    if (file->update_record == NULL) {
        snprintf(err, err_size, "file %s has no update_record callback",
                 file->name);
        return -1;
    }
    /* OPM RPG updates the record in place in fcb+0x10 (in_buf). */
    if (file->record_length == 0 || ctx->in_buf == 0
            || ctx->in_buf + file->record_length > machine->mem_size
            || ppc_mem_unknown_any(machine, ctx->in_buf, file->record_length)) {
        snprintf(err, err_size, "invalid/unknown record buffer for UPDAT %s",
                 file->name);
        return -1;
    }
    if (opm_dm_disk_fmt10(file, fmt10, err, err_size) != 0) {
        return -1;
    }
    rc = file->update_record(file->store, machine->mem + ctx->in_buf,
                             file->record_length);
    if (rc != PPC_JOB_STORE_OK) {
        snprintf(err, err_size, "update_record on %s failed (%d)",
                 file->name, rc);
        return -1;
    }
    opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                           file->record_length, 0x00u, 0, 0, 0, 0);
    return 0;
}

static int opm_dm_dspf_io(const OpmDmCtx *ctx, uint64_t *next_pc_out,
                          char *err, size_t err_size)
{
    PpcMachine *machine = ctx->machine;
    PpcJobFile *file = ctx->file;
    uint8_t op = 0;
    char fmt_name[32];
    uint8_t fmt10[10];
    uint8_t a1_mode;
    size_t out_len;
    (void)next_pc_out;

    if (ctx->a1 == 0 || machine->mem_size < 4u
            || ctx->a1 > machine->mem_size - 4u
            || ppc_mem_unknown_any(machine, ctx->a1, 4u)) {
        snprintf(err, err_size, "invalid DSPF a1 control block");
        return -1;
    }
    if (opm_dm_read_fmt_a2(machine, file, ctx->a2, &op, fmt_name, fmt10,
                           err, err_size) != 0) {
        return -1;
    }
    a1_mode = machine->mem[ctx->a1 + 3u];
    out_len = ctx->out_buf != 0 ? machine->mem_size - (size_t)ctx->out_buf : 0;

    if (op == 0x01u && a1_mode == 0x05u) {
        /* WRITE (PUB400 static_dump: a1 = 00 00 00 05; SFL RRN when a2[13]=0x0F). */
        uint16_t rrn = 0;
        if (machine->mem[ctx->a2 + 13u] == 0x0Fu
                && ctx->a2 + 25u <= machine->mem_size
                && !ppc_mem_unknown_any(machine, ctx->a2 + 21u, 4u)) {
            uint32_t rrn32 = read_be32_raw(machine, ctx->a2 + 21u);
            if (rrn32 > 0 && rrn32 <= 9999u) {
                rrn = (uint16_t)rrn32;
            }
        }
        if (file->dsp_write_rrn == NULL) {
            snprintf(err, err_size, "file %s has no dsp_write_rrn callback",
                     file->name);
            return -1;
        }
        if (file->dsp_write_rrn(file->dsp_session, file->dsp_script,
                                &file->dsp_script_cursor, fmt_name, rrn,
                                ctx->ind_ptr != 0 ? machine->mem + ctx->ind_ptr
                                                  : NULL,
                                ctx->out_buf != 0 ? machine->mem + ctx->out_buf
                                                  : NULL,
                                out_len, err, err_size) != 0) {
            return -1;
        }
        opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                               0u, 0x00u, 0, rrn, 0, rrn != 0);
        return 0;
    }
    if (op == 0x01u && a1_mode == 0x07u) {
        /* UPDAT subfile record (PUB400 static_dump: a1 = 00 00 00 07). */
        uint16_t rrn = 0;
        if (file->dsp_update_rrn == NULL) {
            snprintf(err, err_size, "file %s has no dsp_update_rrn callback",
                     file->name);
            return -1;
        }
        if (file->dsp_update_rrn(file->dsp_session, fmt_name, rrn,
                                 ctx->ind_ptr != 0 ? machine->mem + ctx->ind_ptr
                                                   : NULL,
                                 ctx->out_buf != 0 ? machine->mem + ctx->out_buf
                                                   : NULL,
                                 out_len, err, err_size) != 0) {
            return -1;
        }
        opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                               0u, 0x00u, 0, rrn, 0, 0);
        return 0;
    }
    if (op == 0x01u && a1_mode == 0x06u) {
        /* EXFMT (PUB400 static_dump: a1 = 03 00 00 06). */
        uint8_t aid = 0;
        uint8_t ind_out[99];
        uint8_t in_tmp[4096];
        size_t in_cap = 0;
        int ka_ky = 0;
        if (file->dsp_exfmt == NULL) {
            snprintf(err, err_size, "file %s has no dsp_exfmt callback",
                     file->name);
            return -1;
        }
        if (ctx->in_buf != 0 && ctx->in_buf < machine->mem_size) {
            size_t avail = machine->mem_size - (size_t)ctx->in_buf;
            in_cap = avail < sizeof(in_tmp) ? avail : sizeof(in_tmp);
            if (in_cap > 512u) {
                in_cap = 512u;
            }
        }
        if (ctx->ind_ptr != 0) {
            memcpy(ind_out, machine->mem + ctx->ind_ptr, 99u);
        }
        if (file->dsp_exfmt(file->dsp_session, file->dsp_script,
                            &file->dsp_script_cursor, fmt_name,
                            ctx->ind_ptr != 0 ? machine->mem + ctx->ind_ptr
                                              : NULL,
                            ctx->out_buf != 0 ? machine->mem + ctx->out_buf
                                              : NULL,
                            out_len, &aid,
                            ctx->ind_ptr != 0 ? ind_out : NULL,
                            in_cap > 0 ? in_tmp : NULL, in_cap,
                            &ka_ky, err, err_size) != 0) {
            return -1;
        }
        if (ctx->ind_ptr != 0) {
            ppc_write_bytes(machine, ctx->ind_ptr, ind_out, 99u);
        }
        if (in_cap > 0) {
            ppc_write_bytes(machine, ctx->in_buf, in_tmp, in_cap);
        }
        opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                               (uint32_t)in_cap, 0x01u, aid, 0, 1u, 1);
        return 0;
    }
    snprintf(err, err_size,
             "unsupported DSPF QDM_SLOT_15 op=%02x a1=%02x%02x%02x%02x fmt=%s",
             op, machine->mem[ctx->a1], machine->mem[ctx->a1 + 1u],
             machine->mem[ctx->a1 + 2u], machine->mem[ctx->a1 + 3u],
             fmt_name);
    return -1;
}

static int opm_dm_dspf_readc(const OpmDmCtx *ctx, uint64_t *next_pc_out,
                             char *err, size_t err_size)
{
    PpcMachine *machine = ctx->machine;
    PpcJobFile *file = ctx->file;
    uint8_t op = 0;
    char fmt_name[32];
    uint8_t fmt10[10];
    uint16_t rrn = 0;
    uint8_t ind_out[99];
    uint8_t in_tmp[512];
    size_t in_cap = 0;
    int rc;

    if (opm_dm_read_fmt_a2(machine, file, ctx->a2, &op, fmt_name, fmt10,
                           err, err_size) != 0) {
        return -1;
    }
    if (file->dsp_readc == NULL) {
        snprintf(err, err_size, "file %s has no dsp_readc callback",
                 file->name);
        return -1;
    }
    if (ctx->in_buf != 0 && ctx->in_buf < machine->mem_size) {
        size_t avail = machine->mem_size - (size_t)ctx->in_buf;
        in_cap = avail < sizeof(in_tmp) ? avail : sizeof(in_tmp);
    }
    if (ctx->ind_ptr != 0) {
        memcpy(ind_out, machine->mem + ctx->ind_ptr, 99u);
    }
    rc = file->dsp_readc(file->dsp_session, fmt_name, &rrn,
                         ctx->ind_ptr != 0 ? ind_out : NULL,
                         in_cap > 0 ? in_tmp : NULL, in_cap,
                         err, err_size);
    if (rc == PPC_JOB_DSP_EOF) {
        return opm_dm_raise_exc(ctx, "CPF5037", next_pc_out, err, err_size);
    }
    if (rc != PPC_JOB_DSP_OK) {
        return -1;
    }
    if (ctx->ind_ptr != 0) {
        ppc_write_bytes(machine, ctx->ind_ptr, ind_out, 99u);
    }
    if (in_cap > 0) {
        ppc_write_bytes(machine, ctx->in_buf, in_tmp, in_cap);
    }
    opm_dm_update_feedback(machine, ctx->io_fb, ctx->open_fb, fmt10,
                           (uint32_t)in_cap, 0x00u, 0, rrn, 0, 1);
    return 0;
}

static void run_opm_dm_io_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service)
{
    static const OpmDmSlotDesc opm_dm_slots[] = {
        {"QDM_SLOT_0E", PPC_FILE_DISK, 3u, opm_dm_disk_keyed},
        {"QDM_SLOT_6E", PPC_FILE_DISK, 2u, opm_dm_disk_setll_eof},
        {"QDM_SLOT_0F", PPC_FILE_DISK, 3u, opm_dm_disk_read},
        {"QDM_SLOT_12", PPC_FILE_DISK, 3u, opm_dm_disk_update},
        {"QDM_SLOT_15", PPC_FILE_DSPF, 3u, opm_dm_dspf_io},
        {"QDM_SLOT_33", PPC_FILE_DSPF, 3u, opm_dm_dspf_readc},
    };
    uint64_t site = stub->site;
    const IbmiName *identity = NULL;
    const OpmDmSlotDesc *desc = NULL;
    PpcScvArgs args;
    OpmDmCtx ctx;
    uint64_t next_pc = (site + 4u) & PPC_MASK64;
    size_t i;
    char err[384];

    if (caller_api_identity(machine, site, &identity, NULL, err,
                            sizeof(err)) != 0
            || service_identity_matches(service, identity, site, err,
                                        sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    for (i = 0; i < sizeof(opm_dm_slots) / sizeof(opm_dm_slots[0]); i++) {
        if (strcmp(opm_dm_slots[i].slot_name, identity->name) == 0) {
            desc = &opm_dm_slots[i];
            break;
        }
    }
    if (desc == NULL) {
        ppc_check_failure(machine, "opm-dm-io (%s) at 0x%llx: unsupported DM slot",
                          identity->name, (unsigned long long)site);
    }
    if (scv_arglist_read(machine, stub, identity->name, desc->expected_args,
                         &args, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "%s", err);
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.machine = machine;
    ctx.site = site;
    ctx.slot_name = identity->name;
    ctx.fcb = args.target[0];
    ctx.a1 = desc->expected_args >= 2u ? args.target[1] : 0;
    ctx.a2 = desc->expected_args >= 3u ? args.target[2] : 0;
    ctx.file = opm_dm_require_fcb_file(machine, site, "opm-dm-io", ctx.fcb);
    if (!ctx.file->open) {
        ppc_check_failure(machine, "opm-dm-io (%s) at 0x%llx: %s is not open",
                          identity->name, (unsigned long long)site,
                          ctx.file->name);
    }
    if (ctx.file->kind != desc->kind) {
        ppc_check_failure(machine, "opm-dm-io (%s) at 0x%llx: file %s kind "
                          "mismatch", identity->name, (unsigned long long)site,
                          ctx.file->name);
    }
    if (opm_dm_read_tagged_ptr(machine, ctx.fcb + 0x10u, 1, "fcb inb",
                               &ctx.in_buf, err, sizeof(err)) != 0
            || opm_dm_read_tagged_ptr(machine, ctx.fcb + 0x20u, 1, "fcb outb",
                                      &ctx.out_buf, err, sizeof(err)) != 0
            || opm_dm_read_tagged_ptr(machine, ctx.fcb + 0x30u, 1, "fcb open_fb",
                                      &ctx.open_fb, err, sizeof(err)) != 0
            || opm_dm_read_tagged_ptr(machine, ctx.fcb + 0x40u, 1, "fcb io_fb",
                                      &ctx.io_fb, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "opm-dm-io (%s) at 0x%llx: %s",
                          identity->name, (unsigned long long)site, err);
    }
    if (ctx.file->indara) {
        if (opm_dm_read_tagged_ptr(machine, ctx.fcb + 0x60u, 0, "fcb indara",
                                   &ctx.ind_ptr, err, sizeof(err)) != 0
                || ctx.ind_ptr > machine->mem_size - 99u
                || ppc_mem_unknown_any(machine, ctx.ind_ptr, 99u)) {
            ppc_check_failure(machine, "opm-dm-io (%s) at 0x%llx: "
                              "unknown/invalid INDARA",
                              identity->name, (unsigned long long)site);
        }
    }
    if (desc->handler(&ctx, &next_pc, err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "opm-dm-io (%s %s) at 0x%llx: %s",
                          identity->name, ctx.file->name,
                          (unsigned long long)site, err);
    }
    capture_call(machine, identity->name, args.target, desc->expected_args,
                 site);
    clobber_volatile(machine);
    machine->pc = next_pc;
}

static void run_c_alloc_service(PpcMachine *machine, const PpcStub *stub,
                                const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t req;
    uint64_t addr;
    (void)service;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "c-alloc at 0x%llx: r3 holds unknown bits",
                 (unsigned long long)site);
    }
    req = machine->gpr[3];
    addr = c_heap_alloc_zero(machine, req, "c-alloc", site);
    capture_call(machine, "c_alloc", &req, 1u, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, addr);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_c_pgm_name_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t addr;
    uint32_t cap0, cap1;
    char qualified[64];
    uint8_t ebcdic[64];
    (void)service;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "c-pgm-name at 0x%llx: r3 holds unknown bits",
                 (unsigned long long)site);
    }
    addr = machine->gpr[3];
    if (addr > machine->mem_size - 80u
            || ppc_mem_unknown_any(machine, addr, 8u)) {
        ppc_check_failure(machine, "c-pgm-name at 0x%llx: block 0x%llx is "
                          "unknown or too small", (unsigned long long)site,
                          (unsigned long long)addr);
    }
    cap0 = read_be32_raw(machine, addr);
    cap1 = read_be32_raw(machine, addr + 4u);
    if (cap0 < 80u || cap1 < 80u) {
        ppc_check_failure(machine, "c-pgm-name at 0x%llx: header capacities "
                          "(%u, %u) are < 80", (unsigned long long)site,
                          cap0, cap1);
    }
    if (machine->program_name[0] == '\0') {
        ppc_check_failure(machine, "c-pgm-name at 0x%llx: program name is "
                          "not set", (unsigned long long)site);
    }
    snprintf(qualified, sizeof(qualified), "QSYS/%s", machine->program_name);
    if (c_encode_cp037(qualified, ebcdic, sizeof(ebcdic), NULL) != 0) {
        ppc_check_failure(machine, "c-pgm-name at 0x%llx: failed to encode "
                          "program name '%s'", (unsigned long long)site,
                          qualified);
    }
    capture_call(machine, "c_pgm_name", &addr, 1u, site);
    ppc_write_bytes(machine, addr + 16u, ebcdic, sizeof(ebcdic));
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 0);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_c_memcpy_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    uint64_t site = stub->site;
    uint64_t dst, src, len, i;
    uint64_t args[3];
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0) {
        ppc_trap(machine, "c-memcpy at 0x%llx: register holds unknown bits",
                 (unsigned long long)site);
    }
    dst = machine->gpr[3];
    src = machine->gpr[4];
    len = machine->gpr[5];
    if (len > machine->mem_size || dst > machine->mem_size - len
            || src > machine->mem_size - len) {
        ppc_check_failure(machine, "c-memcpy at 0x%llx: copy span out of "
                          "range", (unsigned long long)site);
    }
    if (len != 0 && ppc_mem_unknown_any(machine, src, (size_t)len)) {
        ppc_check_failure(machine, "c-memcpy at 0x%llx: source has unknown "
                          "bytes", (unsigned long long)site);
    }
    args[0] = dst;
    args[1] = src;
    args[2] = len;
    capture_call(machine, "c_memcpy", args, 3u, site);
    if (dst > src && dst < src + len) {
        for (i = len; i > 0u; i--) {
            uint8_t b = machine->mem[src + i - 1u];
            ppc_write_bytes(machine, dst + i - 1u, &b, 1u);
        }
    } else {
        for (i = 0; i < len; i++) {
            uint8_t b = machine->mem[src + i];
            ppc_write_bytes(machine, dst + i, &b, 1u);
        }
    }
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, dst);
    machine->partial[3] = 0;
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_c_main_420_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    uint64_t site = machine->lr - 4u;
    uint64_t block;
    uint64_t alloc_buf = 0;
    uint32_t alloc_size;
    uint64_t argc_ptr = 0;
    uint32_t raw_argc;
    uint32_t argc_out;
    uint64_t argv0_str;
    uint64_t null_slot;
    uint8_t ptr[16];
    static const uint8_t zero16[16] = {0};
    uint8_t argc_bytes[4];
    (void)stub;
    (void)service;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "_C_main_420 at 0x%llx: r3 holds unknown bits",
                 (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (block > machine->mem_size - 80u) {
        ppc_check_failure(machine, "_C_main_420 at 0x%llx: block 0x%llx out "
                          "of bounds", (unsigned long long)site,
                          (unsigned long long)block);
    }
    c_tagged_pointer(machine, block + 32u, "_C_main_420", site, &alloc_buf);
    if (ppc_mem_unknown_any(machine, block + 48u, 4u)) {
        ppc_check_failure(machine, "_C_main_420 at 0x%llx: alloc_size is "
                          "unknown", (unsigned long long)site);
    }
    alloc_size = read_be32_raw(machine, block + 48u);
    if (alloc_size < 32u || alloc_buf > machine->mem_size - alloc_size) {
        ppc_check_failure(machine, "_C_main_420 at 0x%llx: invalid alloc "
                          "buffer 0x%llx size %u", (unsigned long long)site,
                          (unsigned long long)alloc_buf, alloc_size);
    }
    c_tagged_pointer(machine, block + 64u, "_C_main_420", site, &argc_ptr);
    if (argc_ptr > machine->mem_size - 4u
            || ppc_mem_unknown_any(machine, argc_ptr, 4u)) {
        ppc_check_failure(machine, "_C_main_420 at 0x%llx: argc_ptr 0x%llx "
                          "is invalid", (unsigned long long)site,
                          (unsigned long long)argc_ptr);
    }
    raw_argc = read_be32_raw(machine, argc_ptr);
    if (raw_argc < 2u || (uint64_t)raw_argc * 16u >= alloc_size) {
        ppc_check_failure(machine, "_C_main_420 at 0x%llx: raw_argc=%u does "
                          "not fit alloc_size=%u", (unsigned long long)site,
                          raw_argc, alloc_size);
    }
    argc_out = raw_argc - 1u;
    argv0_str = alloc_buf + (uint64_t)raw_argc * 16u;
    null_slot = alloc_buf + (uint64_t)argc_out * 16u;
    capture_call(machine, "_C_main_420", &block, 1u, site);
    put_be64(ptr, 0x8000000000000000ull);
    put_be64(ptr + 8u, argv0_str);
    ppc_write_bytes(machine, alloc_buf, ptr, sizeof(ptr));
    ppc_set_tag(machine, alloc_buf, 0x8000000000000000ull);
    ppc_write_bytes(machine, null_slot, zero16, sizeof(zero16));
    ppc_set_tag(machine, null_slot, 0);
    if ((null_slot & 0xFu) == 0u && (null_slot >> 4) < machine->n_blocks
            && machine->unknown_tags[null_slot >> 4]) {
        machine->unknown_tags[null_slot >> 4] = 0;
        machine->unknown_tags_count--;
    }
    put_be32(argc_bytes, argc_out);
    ppc_write_bytes(machine, argc_ptr, argc_bytes, sizeof(argc_bytes));
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 0);
    machine->partial[3] = 0;
    machine->pc = machine->lr;
}

static void run_c_actgrp_rc_service(PpcMachine *machine, const PpcStub *stub,
                                    const PpcServiceDesc *service)
{
    uint64_t site = machine->lr - 4u;
    uint64_t block;
    uint64_t rc_ptr = 0;
    uint64_t args[2];
    (void)stub;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_trap(machine, "Q LE setActGrpUserRC at 0x%llx: r3 or r4 holds "
                 "unknown bits", (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (block > machine->mem_size - 64u) {
        ppc_check_failure(machine, "Q LE setActGrpUserRC at 0x%llx: block "
                          "0x%llx out of bounds", (unsigned long long)site,
                          (unsigned long long)block);
    }
    c_tagged_pointer(machine, block + 48u, "Q LE setActGrpUserRC",
                     site, &rc_ptr);
    if (rc_ptr > machine->mem_size - 4u
            || ppc_mem_unknown_any(machine, rc_ptr, 4u)) {
        ppc_check_failure(machine, "Q LE setActGrpUserRC at 0x%llx: rc "
                          "target 0x%llx invalid", (unsigned long long)site,
                          (unsigned long long)rc_ptr);
    }
    args[0] = block;
    args[1] = machine->gpr[4];
    capture_call(machine, "Q LE setActGrpUserRC", args, 2u, site);
    clobber_volatile(machine);
    machine->pc = machine->lr;
}

static void run_c_printf_service(PpcMachine *machine, const PpcStub *stub,
                                 const PpcServiceDesc *service)
{
    uint64_t site = machine->lr - 4u;
    uint64_t block;
    uint64_t fmt_ptr = 0;
    uint64_t args[1];
    size_t len = 0;
    (void)stub;
    (void)service;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "printf at 0x%llx: r3 holds unknown bits",
                 (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (block > machine->mem_size - 48u) {
        ppc_check_failure(machine, "printf at 0x%llx: block 0x%llx out of bounds",
                          (unsigned long long)site, (unsigned long long)block);
    }
    c_tagged_pointer(machine, block + 32u, "printf", site, &fmt_ptr);
    if (fmt_ptr >= machine->mem_size) {
        ppc_check_failure(machine, "printf at 0x%llx: format pointer 0x%llx out of bounds",
                          (unsigned long long)site, (unsigned long long)fmt_ptr);
    }
    while (len < 4096u && fmt_ptr + len < machine->mem_size) {
        if (ppc_mem_unknown_any(machine, fmt_ptr + len, 1u)) {
            ppc_check_failure(machine, "printf at 0x%llx: format string holds unknown byte",
                              (unsigned long long)site);
        }
        if (machine->mem[fmt_ptr + len] == 0u) {
            break;
        }
        len++;
    }
    if (fmt_ptr + len >= machine->mem_size || machine->mem[fmt_ptr + len] != 0u) {
        ppc_check_failure(machine, "printf at 0x%llx: unterminated format string",
                          (unsigned long long)site);
    }
    args[0] = fmt_ptr;
    capture_call(machine, "printf", args, 1u, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, (uint64_t)len);
    machine->partial[3] = 0;
    machine->pc = machine->lr;
}

static void run_qrnx_dsply_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    uint64_t site = machine->lr - 4u;
    uint64_t block;
    uint64_t msg_desc = 0;
    uint64_t args[1];
    (void)stub;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "%s at 0x%llx: r3 holds unknown bits",
                 service->selector_name, (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (block > machine->mem_size - 96u) {
        ppc_check_failure(machine, "%s at 0x%llx: block 0x%llx out of bounds",
                          service->selector_name, (unsigned long long)site,
                          (unsigned long long)block);
    }
    c_tagged_pointer(machine, block + 32u, service->selector_name, site, &msg_desc);
    if (msg_desc > machine->mem_size - 40u) {
        ppc_check_failure(machine, "%s at 0x%llx: msg descriptor 0x%llx out of bounds",
                          service->selector_name, (unsigned long long)site,
                          (unsigned long long)msg_desc);
    }
    if (!ppc_mem_unknown_any(machine, msg_desc + 36u, 1u)
            && machine->mem[msg_desc + 36u] != 5u) {
        uint64_t data_ptr = 0;
        uint32_t msg_len;
        c_tagged_pointer(machine, msg_desc, service->selector_name, site, &data_ptr);
        if (ppc_mem_unknown_any(machine, msg_desc + 32u, 4u)) {
            ppc_check_failure(machine, "%s at 0x%llx: msg length unknown",
                              service->selector_name, (unsigned long long)site);
        }
        msg_len = read_be32_raw(machine, msg_desc + 32u);
        if (msg_len > 4096u || data_ptr > machine->mem_size - msg_len
                || ppc_mem_unknown_any(machine, data_ptr, msg_len)) {
            ppc_check_failure(machine, "%s at 0x%llx: msg payload out of bounds/unknown",
                              service->selector_name, (unsigned long long)site);
        }
    }
    args[0] = msg_desc;
    capture_call(machine, service->selector_name, args, 1u, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 0u);
    machine->partial[3] = 0;
    machine->pc = machine->lr;
}

static void run_qrnx_time_dtz_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    uint64_t site = machine->lr - 4u;
    uint64_t block;
    uint64_t out_ptr = 0;
    uint64_t desc_ptr = 0;
    uint32_t out_len;
    uint8_t fmt_code;
    char iso_ts[27];
    uint8_t out_buf[27];
    char err[256];
    uint64_t args[2];
    (void)stub;
    (void)service;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "_QRNX_TIME_DTZ at 0x%llx: r3 holds unknown bits",
                 (unsigned long long)site);
    }
    block = machine->gpr[3];
    if (block > machine->mem_size - 64u) {
        ppc_check_failure(machine, "_QRNX_TIME_DTZ at 0x%llx: block out of bounds",
                          (unsigned long long)site);
    }
    c_tagged_pointer(machine, block + 32u, "_QRNX_TIME_DTZ", site, &out_ptr);
    c_tagged_pointer(machine, block + 48u, "_QRNX_TIME_DTZ", site, &desc_ptr);
    if (desc_ptr > machine->mem_size - 8u
            || ppc_mem_unknown_any(machine, desc_ptr, 5u)) {
        ppc_check_failure(machine, "_QRNX_TIME_DTZ at 0x%llx: format descriptor invalid",
                          (unsigned long long)site);
    }
    out_len = read_be32_raw(machine, desc_ptr);
    fmt_code = machine->mem[desc_ptr + 4u];
    if (out_len == 0u || out_len > 26u
            || out_ptr > machine->mem_size - out_len) {
        ppc_check_failure(machine, "_QRNX_TIME_DTZ at 0x%llx: output len %u invalid",
                          (unsigned long long)site, out_len);
    }
    if (ppc_sql_format_timestamp(machine, iso_ts) != 0) {
        ppc_check_failure(machine, "_QRNX_TIME_DTZ at 0x%llx: cannot read job timestamp",
                          (unsigned long long)site);
    }
    if (ibmi_dt_format_dtz_from_iso_ts(iso_ts, out_len, fmt_code,
                                       out_buf, sizeof(out_buf),
                                       err, sizeof(err)) != 0) {
        ppc_check_failure(machine, "_QRNX_TIME_DTZ at 0x%llx: %s",
                          (unsigned long long)site, err);
    }
    args[0] = out_ptr;
    args[1] = desc_ptr;
    capture_call(machine, "_QRNX_TIME_DTZ", args, 2u, site);
    ppc_write_bytes(machine, out_ptr, out_buf, out_len);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 0u);
    machine->partial[3] = 0;
    machine->pc = machine->lr;
}

static void run_qrnx_get_dec_num_service(PpcMachine *machine,
                                         const PpcStub *stub,
                                         const PpcServiceDesc *service)
{
    uint64_t site = machine->lr - 4u;
    uint64_t block;
    uint64_t src_ptr = 0;
    uint64_t dst_ptr = 0;
    uint32_t src_len, digits, scale, flags;
    uint8_t zoned[64];
    int neg = 0;
    int seen_sign = 0;
    int seen_dot = 0;
    int seen_digit = 0;
    uint8_t int_d[64];
    uint8_t frac_d[64];
    uint32_t n_int = 0, n_frac = 0;
    uint32_t i, j, max_int;
    uint32_t rc = 0;
    uint64_t args[4];
    (void)stub;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0
            || machine->partial[7] != 0) {
        ppc_trap(machine, "_QRNX_GET_DECIMAL_NUM at 0x%llx: unknown register bits",
                 (unsigned long long)site);
    }
    block = machine->gpr[3];
    src_len = (uint32_t)machine->gpr[4];
    digits = (uint32_t)machine->gpr[5];
    scale = (uint32_t)machine->gpr[6];
    flags = (uint32_t)machine->gpr[7];
    if (block > machine->mem_size - 80u || digits == 0u || digits > 63u
            || scale > digits || src_len > 1024u) {
        ppc_check_failure(machine, "_QRNX_GET_DECIMAL_NUM at 0x%llx: invalid args "
                          "(len=%u dig=%u dec=%u)", (unsigned long long)site,
                          src_len, digits, scale);
    }
    c_tagged_pointer(machine, block + 32u, "_QRNX_GET_DECIMAL_NUM", site, &src_ptr);
    c_tagged_pointer(machine, block + 64u, "_QRNX_GET_DECIMAL_NUM", site, &dst_ptr);
    if (src_ptr > machine->mem_size - src_len
            || dst_ptr > machine->mem_size - digits
            || ppc_mem_unknown_any(machine, src_ptr, src_len)) {
        ppc_check_failure(machine, "_QRNX_GET_DECIMAL_NUM at 0x%llx: buffer invalid/unknown",
                          (unsigned long long)site);
    }

    i = 0;
    while (i < src_len && machine->mem[src_ptr + i] == 0x40u) i++;
    while (i < src_len) {
        uint8_t b = machine->mem[src_ptr + i];
        if (b == 0x40u) {
            while (i < src_len && machine->mem[src_ptr + i] == 0x40u) i++;
            if (i != src_len) { rc = 105u; }
            break;
        }
        if ((b == 0x4Eu || b == 0x60u) && !seen_sign && !seen_digit && !seen_dot) {
            neg = (b == 0x60u);
            seen_sign = 1;
            i++;
            continue;
        }
        if ((b == 0x4Eu || b == 0x60u) && !seen_sign && seen_digit) {
            neg = (b == 0x60u);
            seen_sign = 1;
            i++;
            while (i < src_len && machine->mem[src_ptr + i] == 0x40u) i++;
            if (i != src_len) { rc = 105u; }
            break;
        }
        if (b == 0x4Bu && !seen_dot) { /* '.' */
            seen_dot = 1;
            i++;
            continue;
        }
        if (b >= 0xF0u && b <= 0xF9u) {
            uint8_t d = (uint8_t)(b - 0xF0u);
            seen_digit = 1;
            if (!seen_dot) {
                if (n_int > 0u || d != 0u) {
                    if (n_int >= sizeof(int_d)) { rc = 103u; break; }
                    int_d[n_int++] = d;
                }
            } else {
                if (n_frac < sizeof(frac_d)) {
                    frac_d[n_frac++] = d;
                }
            }
            i++;
            continue;
        }
        rc = 105u;
        break;
    }
    if (rc == 0u && !seen_digit) {
        rc = 105u;
    }
    max_int = digits - scale;
    if (rc == 0u && n_int > max_int) {
        rc = 103u;
    }
    if (rc == 0u) {
        int any_nonzero = 0;
        memset(zoned, 0xF0, digits);
        for (j = 0; j < n_int; j++) {
            uint8_t d = int_d[j];
            zoned[max_int - n_int + j] = (uint8_t)(0xF0u | d);
            if (d != 0u) any_nonzero = 1;
        }
        for (j = 0; j < scale && j < n_frac; j++) {
            uint8_t d = frac_d[j];
            zoned[max_int + j] = (uint8_t)(0xF0u | d);
            if (d != 0u) any_nonzero = 1;
        }
        if ((flags & 1u) != 0u && n_frac > scale && frac_d[scale] >= 5u) {
            int carry = 1;
            for (j = digits; j > 0u && carry; j--) {
                uint8_t d = (uint8_t)((zoned[j - 1u] & 0x0Fu) + 1u);
                if (d == 10u) {
                    zoned[j - 1u] = 0xF0u;
                } else {
                    zoned[j - 1u] = (uint8_t)(0xF0u | d);
                    carry = 0;
                    any_nonzero = 1;
                }
            }
            if (carry) rc = 103u;
        }
        if (rc == 0u && neg && any_nonzero) {
            zoned[digits - 1u] = (uint8_t)(0xD0u | (zoned[digits - 1u] & 0x0Fu));
        }
    }
    args[0] = src_ptr;
    args[1] = dst_ptr;
    args[2] = src_len;
    args[3] = ((uint64_t)digits << 16) | scale;
    capture_call(machine, "_QRNX_GET_DECIMAL_NUM", args, 4u, site);
    if (rc == 0u) {
        ppc_write_bytes(machine, dst_ptr, zoned, digits);
    }
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, rc);
    machine->partial[3] = 0;
    machine->pc = machine->lr;
}

static void run_sql_job_ccsid_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    uint64_t site = machine->lr - 4u;
    uint64_t arg = machine->gpr[3];
    (void)stub;
    (void)service;

    capture_call(machine, "SQLRetrieveJobCCSIDOpt", &arg, 1u, site);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, 273u);
    machine->partial[3] = 0;
    machine->pc = machine->lr;
}

int ppc_user_space_write_json(const PpcMachine *machine, const char *path)
{
    FILE *file;
    size_t i;
    size_t b;
    int rc = 0;
    if (machine == NULL || path == NULL) {
        return -1;
    }
    file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    if (fputs("{\"kind\":\"ibmi-user-spaces\",\"user_spaces\":[", file) == EOF) {
        rc = -1;
    }
    for (i = 0; rc == 0 && i < machine->n_user_spaces; i++) {
        const PpcUserSpace *space = &machine->user_spaces[i];
        if (i != 0 && fputc(',', file) == EOF) {
            rc = -1;
            break;
        }
        if (fputs("{\"name_ebcdic\":\"", file) == EOF) {
            rc = -1;
            break;
        }
        for (b = 0; b < PPC_USER_SPACE_NAME; b++) {
            if (fprintf(file, "%02x", space->name[b]) < 0) {
                rc = -1;
                break;
            }
        }
        if (rc != 0) {
            break;
        }
        if (fprintf(file, "\",\"size\":%u,\"initial\":\"0x%02x\","
                    "\"address\":\"0x%016llx\",\"contents\":\"",
                    space->size, space->initial,
                    (unsigned long long)space->address) < 0) {
            rc = -1;
            break;
        }
        for (b = 0; b < space->size; b++) {
            if (fprintf(file, "%02x", machine->mem[space->address + b]) < 0) {
                rc = -1;
                break;
            }
        }
        if (rc != 0 || fputs("\"}", file) == EOF) {
            rc = -1;
        }
    }
    if (rc == 0 && fputs("]}\n", file) == EOF) {
        rc = -1;
    }
    if (fflush(file) != 0 || ferror(file)) {
        rc = -1;
    }
    if (fclose(file) != 0) {
        rc = -1;
    }
    return rc;
}

static void run_conversion_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *desc)
{
    uint64_t input;
    PpcRegOut out[2];
    size_t n_out = 0;
    char err[128];
    char name[32];
    uint64_t args[1];
    size_t i;

    if (machine->partial[3] != 0) {
        ppc_trap(machine, "bla 0x%08X at 0x%llx: r3 holds unknown bits",
                 stub->word, (unsigned long long)stub->site);
    }
    input = machine->gpr[3];
    if (desc->compute(input, out, &n_out, err, sizeof(err)) != 0) {
        ppc_trap(machine, "%s", err);
    }
    if (!machine->no_recording && stub->word == 0x4B800183u && n_out >= 1u) {
        /* Recorded ADDNUM golden trace expects the original low-16-bit r3 mask. */
        out[0].value &= 0xFFFFu;
        out[0].mask = PPC_MASK64 & ~(uint64_t)0xFFFFu;
    }
    snprintf(name, sizeof(name), "helper_0x%08X", stub->word);
    args[0] = input;
    capture_call(machine, name, args, 1, stub->site);
    clobber_volatile(machine);
    for (i = 0; i < n_out; i++) {
        ppc_set_reg(machine, out[i].reg, out[i].value);
        machine->partial[out[i].reg] = out[i].mask;
    }
    machine->lr = (stub->site + 4) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_conversion_helper(PpcMachine *machine, const PpcStub *stub)
{
    const PpcServiceDesc *service = conversion_service_by_word(stub->word);
    if (service == NULL) {
        ppc_check_failure(machine, "conversion-helper 0x%08X at 0x%llx is "
                          "not implemented", stub->word,
                          (unsigned long long)stub->site);
    }
    service->run(machine, stub, service);
}

/* ------------------------------------------------------------------ */
/* DSPLY                                                              */
/* ------------------------------------------------------------------ */

/* ibmi_system.dsply.pointer: a tagged quad whose address is known. */
static uint64_t dsply_pointer(PpcMachine *machine, uint64_t addr,
                              uint64_t site)
{
    uint64_t block = addr & ~(uint64_t)0xF;
    size_t span;
    uint64_t value = 0;
    size_t i;
    if ((block >> 4) < machine->n_blocks
            && machine->unknown_tags[block >> 4]) {
        ppc_trap(machine, "_QRNX_DSPLY at 0x%llx: no valid pointer at 0x%llx",
                 (unsigned long long)site, (unsigned long long)addr);
    }
    if (addr >= machine->mem_size || machine->mem[addr] != 0x80) {
        ppc_trap(machine, "_QRNX_DSPLY at 0x%llx: no valid pointer at 0x%llx",
                 (unsigned long long)site, (unsigned long long)addr);
    }
    span = addr < machine->mem_size ? machine->mem_size - (size_t)addr : 0;
    if (span > 16) {
        span = 16;
    }
    if (span != 0 && machine->unknown_mem_count != 0
            && ppc_mem_unknown_any(machine, addr, span)) {
        ppc_trap(machine,
                 "_QRNX_DSPLY at 0x%llx: unknown pointer at 0x%llx",
                 (unsigned long long)site, (unsigned long long)addr);
    }
    /* Python's int.from_bytes(mem[addr+8:addr+16]) truncates at the end of
     * memory instead of inventing zero bytes. */
    for (i = 8; i < 16; i++) {
        uint64_t byte = addr + i;
        if (byte >= machine->mem_size) {
            break;
        }
        value = (value << 8) | machine->mem[byte];
    }
    return value;
}

static size_t encode_utf8(uint32_t codepoint, char *out)
{
    if (codepoint < 0x80) {
        out[0] = (char)codepoint;
        return 1;
    }
    if (codepoint < 0x800) {
        out[0] = (char)(0xC0 | (codepoint >> 6));
        out[1] = (char)(0x80 | (codepoint & 0x3F));
        return 2;
    }
    if (codepoint < 0x10000) {
        out[0] = (char)(0xE0 | (codepoint >> 12));
        out[1] = (char)(0x80 | ((codepoint >> 6) & 0x3F));
        out[2] = (char)(0x80 | (codepoint & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (codepoint >> 18));
    out[1] = (char)(0x80 | ((codepoint >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((codepoint >> 6) & 0x3F));
    out[3] = (char)(0x80 | (codepoint & 0x3F));
    return 4;
}

static size_t cp037_to_utf8(const PpcMachine *machine, uint64_t addr,
                            size_t length, char *out)
{
    size_t used = 0;
    size_t i;
    for (i = 0; i < length; i++) {
        used += encode_utf8(ibmi_cp037[machine->mem[addr + i]],
                            out + used);
    }
    out[used] = '\0';
    return used;
}

static void run_dsply(PpcMachine *machine, const PpcStub *stub)
{
    uint64_t block = machine->gpr[3];
    uint64_t site = machine->lr - 4;
    uint64_t desc;
    uint64_t text_addr;
    uint64_t length;
    size_t text_length;
    size_t available;
    size_t span;
    PpcCallArg *arg;
    size_t message_length;
    uint64_t response;

    (void)stub;
    desc = dsply_pointer(machine, block + 32, site);
    text_addr = dsply_pointer(machine, desc, site);
    length = ppc_read_u32(machine, desc + 32);
    /* Python slices the message at the end of memory. */
    available = text_addr < machine->mem_size
        ? machine->mem_size - (size_t)text_addr : 0;
    text_length = (size_t)length < available ? (size_t)length : available;
    span = text_addr < machine->mem_size ? available : 0;
    if (span > (size_t)length) {
        span = (size_t)length;
    }
    if (span != 0 && machine->unknown_mem_count != 0
            && ppc_mem_unknown_any(machine, text_addr, span)) {
        ppc_trap(machine, "_QRNX_DSPLY at 0x%llx: message has unknown "
                 "bytes", (unsigned long long)site);
    }
    /* Effect order is Python's: the call event exists before the response
     * pointer is validated, so a failing response keeps the message.  One
     * allocation holds the UTF-8 text (cp037 is one byte -> at most two). */
    arg = capture_text_slot(machine, "_QRNX_DSPLY", text_length * 2 + 1,
                            site);
    message_length = cp037_to_utf8(machine, text_addr, text_length,
                                   arg->value.text.data);
    arg->value.text.length = (uint32_t)message_length;
    response = dsply_pointer(machine, block + 48, site);
    ppc_mark_unknown(machine, response, 48);
    clobber_volatile(machine);
    machine->pc = machine->lr;
}

/* ------------------------------------------------------------------ */
/* Kind descriptors and dispatch                                      */
/* ------------------------------------------------------------------ */

static void run_transparent(PpcMachine *machine, const PpcStub *stub)
{
    capture_call(machine, "system_hook", NULL, 0, stub->site);
    machine->pc = (machine->pc + 4) & PPC_MASK64;
}

static void run_unknown_result_helper(PpcMachine *machine,
                                      const PpcStub *stub)
{
    uint64_t args[2] = {machine->gpr[3], machine->gpr[4]};
    char name[80];
    snprintf(name, sizeof(name), "system_0x%08X", stub->word);
    capture_call(machine, name, args, 2, stub->site);
    clobber_volatile(machine);
    machine->lr = (stub->site + 4) & PPC_MASK64;
    machine->pc = machine->lr;
}

/* ibmi_system._quad_target: a known 0x80 quad at block+32 points somewhere.
 * Python's mem[addr] raises IndexError beyond the image, before the call is
 * appended; this port reports the same invalid access as a check failure so
 * the handler adds no effect.  A short trailing slice is still interpreted
 * (Python's int.from_bytes of a short slice). */
static int quad_target(PpcMachine *machine, uint64_t block, uint64_t *target)
{
    uint64_t addr;
    uint64_t start;
    uint64_t end;
    uint64_t value = 0;
    uint64_t i;
    size_t index;

    if (block > PPC_MASK64 - 32) {
        ppc_check_failure(machine, "opaque-file-call: block 0x%llx + 32 "
                          "overflows the 64-bit address space",
                          (unsigned long long)block);
    }
    addr = block + 32;
    if (addr >= machine->mem_size) {
        ppc_check_failure(machine, "opaque-file-call: block 0x%llx + 32 is "
                          "outside the %zu-byte image",
                          (unsigned long long)block, machine->mem_size);
    }
    index = (size_t)((addr & ~0xfull) >> 4);
    if (index < machine->n_blocks && machine->unknown_tags[index]) {
        return 0;
    }
    if (machine->mem[addr] != 0x80) {
        return 0;
    }
    end = addr + 16;
    if (end > machine->mem_size) {
        end = machine->mem_size;
    }
    for (i = addr; i < end; i++) {
        if (ppc_mem_unknown(machine, i)) {
            return 0;
        }
    }
    start = addr + 8;
    if (start > machine->mem_size) {
        start = machine->mem_size;
    }
    for (i = start; i < end; i++) {
        value = (value << 8) | machine->mem[i];
    }
    *target = value;
    return 1;
}

/* recording.program_field_sizes is keyed by static offset, like Python's
 * field_sizes.get(target - static_value, 0). */
static uint64_t field_size(const PpcMachine *machine, uint64_t target)
{
    uint64_t offset;
    size_t low = 0;
    size_t high = machine->n_field_sizes;

    if (target < machine->static_base) {
        return 0;
    }
    offset = target - machine->static_base;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (machine->field_sizes[mid].offset < offset) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (low < machine->n_field_sizes
            && machine->field_sizes[low].offset == offset) {
        return machine->field_sizes[low].size;
    }
    return 0;
}

/* ibmi_system.opaque_file_call: resolve target -> append the call (target
 * may be null) -> invalidate the static field -> invalidate the block ->
 * clobber -> return.  A trap in either invalidation keeps the earlier
 * effects, including the call event. */
static void run_opaque_file_call(PpcMachine *machine, const PpcStub *stub)
{
    uint64_t block = machine->gpr[3];
    uint64_t target = 0;
    int have_target = quad_target(machine, block, &target);
    PpcCall *call = next_call(machine, stub->name,
                              (machine->lr - 4) & PPC_MASK64);

    call->n_args = 2;
    call->args[0].kind = PPC_ARG_NUMBER;
    call->args[0].value.number = block;
    if (have_target) {
        call->args[1].kind = PPC_ARG_NUMBER;
        call->args[1].value.number = target;
    } else {
        call->args[1].kind = PPC_ARG_NULL;
    }
    if (have_target) {
        uint64_t size = field_size(machine, target);
        if (size != 0) {
            ppc_mark_unknown(machine, target, (size_t)size);
        }
    }
    ppc_mark_unknown(machine, block, 64);
    clobber_volatile(machine);
    machine->pc = machine->lr;
}

static void run_boundary(PpcMachine *machine, const PpcStub *stub)
{
    /* Python formats i.lr - 4 without masking, so an underflow is "0x-<n>". */
    if (machine->lr >= 4) {
        ppc_boundary_stop(machine, "runtime import %s (from 0x%llx)",
                          stub->label,
                          (unsigned long long)(machine->lr - 4));
    }
    ppc_boundary_stop(machine, "runtime import %s (from 0x-%llx)",
                      stub->label, (unsigned long long)(4 - machine->lr));
}

static void run_boundary_helper(PpcMachine *machine, const PpcStub *stub)
{
    ppc_boundary_stop(machine, "system helper bla 0x%08X", stub->word);
}

static void run_recording_scv(PpcMachine *machine, const PpcStub *stub)
{
    ppc_run_recording_rule(machine, stub);
}

static void run_recording_call(PpcMachine *machine, const PpcStub *stub)
{
    ppc_run_recording_rule(machine, stub);
}

/* The import/site behavior of a recording-call stays out of the stub-kind
 * enum: trace.c selects rule ids by PPC_STUB_RECORDING_CALL, and the plan
 * mode picks one of these rows instead.  "scv-site" is the fixed mode of a
 * recording-scv stub. */
static const PpcStubModeDesc stub_modes[] = {
    {"import", "import", PPC_EVENT_LR_MINUS_4, PPC_RETURN_LR, 0},
    {"site", "call-site", PPC_EVENT_SITE, PPC_RETURN_SITE_PLUS_4, 1},
    {"scv-site", "scv-site", PPC_EVENT_SITE, PPC_RETURN_SITE_PLUS_4, 0}
};

const PpcStubModeDesc *ppc_stub_mode_by_name(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(stub_modes) / sizeof(stub_modes[0]); i++) {
        if (strcmp(stub_modes[i].name, name) == 0) {
            return &stub_modes[i];
        }
    }
    return NULL;
}

static const PpcStubKindDesc stub_kinds[] = {
    {"transparent", PPC_STUB_TRANSPARENT, 0, 0, PPC_EVENT_SITE,
     PPC_RETURN_SITE_PLUS_4, 0, NULL, run_transparent},
    {"unknown-result-helper", PPC_STUB_UNKNOWN_RESULT_HELPER, 1, 0,
     PPC_EVENT_SITE, PPC_RETURN_SITE_PLUS_4, 1, NULL,
     run_unknown_result_helper},
    {"unknown-result-scv", PPC_STUB_UNKNOWN_RESULT_SCV, 0, 0, PPC_EVENT_SITE,
     PPC_RETURN_SITE_PLUS_4, 0, NULL, run_unknown_result_scv},
    {"compiler-helper", PPC_STUB_COMPILER_HELPER, 0, 0,
     PPC_EVENT_SITE_PLUS_4, PPC_RETURN_SITE_PLUS_4, 1, NULL,
     run_compiler_helper},
    {"opaque-init", PPC_STUB_OPAQUE_INIT, 0, 0, PPC_EVENT_LR_MINUS_4,
     PPC_RETURN_LR, 0, NULL, run_opaque_init},
    {"opaque-epilog", PPC_STUB_OPAQUE_EPILOG, 0, 0, PPC_EVENT_LR_MINUS_4,
     PPC_RETURN_LR, 0, NULL, run_opaque_epilog},
    {"opaque-mi-scv", PPC_STUB_OPAQUE_MI, 0, 0, PPC_EVENT_SITE,
     PPC_RETURN_SITE_PLUS_4, 0, NULL, run_opaque_mi_scv},
    {"boundary", PPC_STUB_BOUNDARY, 0, 0, PPC_EVENT_NONE,
     PPC_RETURN_NONE, 0, NULL, run_boundary},
    {"recording-scv", PPC_STUB_RECORDING_SCV, 0, 1, PPC_EVENT_SITE,
     PPC_RETURN_SITE_PLUS_4, 0, NULL, run_recording_scv},
    {"recording-call", PPC_STUB_RECORDING_CALL, 0, 1, PPC_EVENT_LR_MINUS_4,
     PPC_RETURN_LR, 0, NULL, run_recording_call},
    {"conversion-helper", PPC_STUB_CONVERSION_HELPER, 1, 0, PPC_EVENT_SITE,
     PPC_RETURN_SITE_PLUS_4, 1, parse_conversion_stub, run_conversion_helper},
    {"dsply", PPC_STUB_DSPLY, 0, 0, PPC_EVENT_LR_MINUS_4, PPC_RETURN_LR, 0,
     parse_dsply_stub, run_dsply},
    {"boundary-helper", PPC_STUB_BOUNDARY_HELPER, 1, 0, PPC_EVENT_NONE,
     PPC_RETURN_NONE, 0, NULL, run_boundary_helper},
    {"opaque-file-call", PPC_STUB_OPAQUE_FILE_CALL, 0, 0,
     PPC_EVENT_LR_MINUS_4, PPC_RETURN_LR, 0, NULL, run_opaque_file_call}
};

const PpcStubKindDesc *ppc_stub_kind_desc(int kind)
{
    size_t i;
    for (i = 0; i < sizeof(stub_kinds) / sizeof(stub_kinds[0]); i++) {
        if ((int)stub_kinds[i].kind == kind) {
            return &stub_kinds[i];
        }
    }
    return NULL;
}

const PpcStubKindDesc *ppc_stub_kind_by_name(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof(stub_kinds) / sizeof(stub_kinds[0]); i++) {
        if (strcmp(stub_kinds[i].name, name) == 0) {
            return &stub_kinds[i];
        }
    }
    return NULL;
}

static void run_qrnx_xlate_service(PpcMachine *machine, const PpcStub *stub,
                                   const PpcServiceDesc *service)
{
    uint64_t site = db_call_site(machine, stub);
    uint64_t desc = machine->gpr[3];
    uint64_t tbl_len = machine->gpr[4];
    int64_t mode = (int64_t)machine->gpr[5];
    int64_t start_pos = (int64_t)machine->gpr[6];
    uint64_t len = machine->gpr[7];
    uint64_t tbl_ptr = 0, src_ptr = 0, dst_ptr = 0;
    uint64_t args[3];
    uint64_t idx;
    int r;
    (void)service;

    for (r = 3; r <= 7; r++) {
        if (machine->partial[r] != 0) {
            ppc_check_failure(machine, "_QRNX_XLATE_1 at 0x%llx: r%d holds "
                              "unknown bits", (unsigned long long)site, r);
        }
    }
    if (desc >= machine->mem_size || machine->mem_size - (size_t)desc < 112) {
        ppc_check_failure(machine, "_QRNX_XLATE_1 at 0x%llx: descriptor "
                          "0x%llx is outside image",
                          (unsigned long long)site, (unsigned long long)desc);
    }
    if (tbl_len != 256 || mode != -1 || len == 0 || len > 65536
            || start_pos < 1 || (uint64_t)start_pos > len) {
        ppc_check_failure(machine, "_QRNX_XLATE_1 at 0x%llx: unsupported "
                          "operands r4=%llu r5=%lld r6=%lld r7=%llu",
                          (unsigned long long)site,
                          (unsigned long long)tbl_len, (long long)mode,
                          (long long)start_pos, (unsigned long long)len);
    }
    if (!opaque_mi_quad_target(machine, desc + 32, &tbl_ptr)
            || !opaque_mi_quad_target(machine, desc + 80, &src_ptr)
            || !opaque_mi_quad_target(machine, desc + 96, &dst_ptr)) {
        ppc_check_failure(machine, "_QRNX_XLATE_1 at 0x%llx: descriptor "
                          "table/source/destination pointer is not a known "
                          "tagged pointer", (unsigned long long)site);
    }
    if (tbl_ptr >= machine->mem_size
            || machine->mem_size - (size_t)tbl_ptr < 256
            || ppc_mem_unknown_any(machine, tbl_ptr, 256)) {
        ppc_check_failure(machine, "_QRNX_XLATE_1 at 0x%llx: 256-byte "
                          "translation table at 0x%llx is unknown or outside "
                          "image", (unsigned long long)site,
                          (unsigned long long)tbl_ptr);
    }
    if (src_ptr >= machine->mem_size
            || machine->mem_size - (size_t)src_ptr < len
            || ppc_mem_unknown_any(machine, src_ptr, (size_t)len)
            || dst_ptr >= machine->mem_size
            || machine->mem_size - (size_t)dst_ptr < len) {
        ppc_check_failure(machine, "_QRNX_XLATE_1 at 0x%llx: source/dest "
                          "buffer is unknown or outside image",
                          (unsigned long long)site);
    }
    for (idx = 0; idx < len; idx++) {
        uint8_t b = machine->mem[src_ptr + idx];
        uint8_t x = (idx + 1 >= (uint64_t)start_pos)
            ? machine->mem[tbl_ptr + b] : b;
        ppc_write_bytes(machine, dst_ptr + idx, &x, 1);
    }
    args[0] = desc;
    args[1] = (uint64_t)start_pos;
    args[2] = len;
    capture_call(machine, "_QRNX_XLATE_1", args, 3, site);
    db_finish_call(machine, stub);
}

static void run_mi_edit_service(PpcMachine *machine, const PpcStub *stub,
                                const PpcServiceDesc *service)
{
    uint64_t site = machine->pc;
    uint64_t dst_ptr = machine->gpr[3];
    uint64_t dst_len = machine->gpr[4];
    uint64_t src_ptr = machine->gpr[5];
    uint64_t src_digits = machine->gpr[6];
    uint64_t mask_ptr = machine->gpr[7];
    uint64_t mask_len = machine->gpr[8];
    uint8_t digits[64];
    uint8_t out[256];
    uint8_t float_pos[32], float_neg[32];
    size_t float_pos_len = 0, float_neg_len = 0;
    size_t src_bytes;
    size_t di, mi, oi;
    uint8_t eos, fill = 0x40u;
    int is_neg = 0, sig = 0, all_zero = 1, r;
    (void)stub;
    (void)service;

    for (r = 3; r <= 8; r++) {
        if (machine->partial[r] != 0) {
            ppc_check_failure(machine, "mi-edit at 0x%llx: r%d holds unknown bits",
                              (unsigned long long)site, r);
        }
    }
    if (dst_len == 0 || dst_len > sizeof(out)
            || src_digits == 0 || src_digits > 63u
            || mask_len == 0 || mask_len > 256u) {
        ppc_check_failure(machine, "mi-edit at 0x%llx: invalid lengths dst=%llu digits=%llu mask=%llu",
                          (unsigned long long)site, (unsigned long long)dst_len,
                          (unsigned long long)src_digits, (unsigned long long)mask_len);
    }
    src_bytes = (size_t)(src_digits / 2u) + 1u;
    if (dst_ptr >= machine->mem_size || machine->mem_size - (size_t)dst_ptr < (size_t)dst_len
            || src_ptr >= machine->mem_size || machine->mem_size - (size_t)src_ptr < src_bytes
            || ppc_mem_unknown_any(machine, src_ptr, src_bytes)
            || mask_ptr >= machine->mem_size || machine->mem_size - (size_t)mask_ptr < (size_t)mask_len
            || ppc_mem_unknown_any(machine, mask_ptr, (size_t)mask_len)) {
        ppc_check_failure(machine, "mi-edit at 0x%llx: operand buffer unknown or out of bounds",
                          (unsigned long long)site);
    }
    {
        uint8_t sign_nib = (uint8_t)(machine->mem[src_ptr + src_bytes - 1u] & 0x0Fu);
        size_t total_nibbles = src_bytes * 2u - 1u;
        size_t start_nib = total_nibbles - (size_t)src_digits;
        if (sign_nib < 0x0Au) {
            ppc_check_failure(machine, "mi-edit at 0x%llx: invalid packed sign nibble 0x%x",
                              (unsigned long long)site, (unsigned)sign_nib);
        }
        is_neg = (sign_nib == 0x0Du || sign_nib == 0x0Bu);
        for (di = 0; di < (size_t)src_digits; di++) {
            size_t nib_idx = start_nib + di;
            uint8_t b = machine->mem[src_ptr + (nib_idx / 2u)];
            uint8_t d = (nib_idx & 1u) == 0u ? (uint8_t)((b >> 4) & 0x0Fu) : (uint8_t)(b & 0x0Fu);
            if (d > 9u) {
                ppc_check_failure(machine, "mi-edit at 0x%llx: invalid packed digit 0x%x",
                                  (unsigned long long)site, (unsigned)d);
            }
            if (d != 0u) all_zero = 0;
            digits[di] = d;
        }
    }

    memset(out, 0x40, (size_t)dst_len);
    eos = machine->mem[mask_ptr];
    mi = 1u;
    di = 0u;
    oi = 0u;
    while (mi < (size_t)mask_len && oi < (size_t)dst_len) {
        uint8_t op = machine->mem[mask_ptr + mi++];
        if (op == 0xB1u) {
            /* Floating string: <fill> <pos_str> <eos> <neg_str> <eos> */
            if (mi >= (size_t)mask_len) break;
            fill = machine->mem[mask_ptr + mi++];
            float_pos_len = 0;
            while (mi < (size_t)mask_len && machine->mem[mask_ptr + mi] != eos) {
                if (float_pos_len < sizeof(float_pos)) {
                    float_pos[float_pos_len++] = machine->mem[mask_ptr + mi];
                }
                mi++;
            }
            if (mi < (size_t)mask_len) mi++;
            float_neg_len = 0;
            while (mi < (size_t)mask_len && machine->mem[mask_ptr + mi] != eos) {
                if (float_neg_len < sizeof(float_neg)) {
                    float_neg[float_neg_len++] = machine->mem[mask_ptr + mi];
                }
                mi++;
            }
            if (mi < (size_t)mask_len) mi++;
        } else if (op == 0xB2u) {
            /* Conditional source digit */
            uint8_t d = (di < (size_t)src_digits) ? digits[di++] : 0u;
            if (!sig && d != 0u) {
                const uint8_t *fs = is_neg ? float_neg : float_pos;
                size_t fl = is_neg ? float_neg_len : float_pos_len;
                sig = 1;
                if (fl > 0u && oi >= fl) {
                    memcpy(&out[oi - fl], fs, fl);
                }
            }
            out[oi++] = sig ? (uint8_t)(0xF0u | d) : fill;
        } else if (op == 0xB3u) {
            /* Unconditional source digit (starts significance) */
            uint8_t d = (di < (size_t)src_digits) ? digits[di++] : 0u;
            if (!sig) {
                const uint8_t *fs = is_neg ? float_neg : float_pos;
                size_t fl = is_neg ? float_neg_len : float_pos_len;
                sig = 1;
                if (fl > 0u && oi >= fl) {
                    memcpy(&out[oi - fl], fs, fl);
                }
            }
            out[oi++] = (uint8_t)(0xF0u | d);
        } else if (op == 0xB0u) {
            /* Conditional string: emit bytes if sig else fill */
            while (mi < (size_t)mask_len && machine->mem[mask_ptr + mi] != eos) {
                uint8_t ch = machine->mem[mask_ptr + mi++];
                if (oi < (size_t)dst_len) out[oi++] = sig ? ch : fill;
            }
            if (mi < (size_t)mask_len) mi++;
        } else if (op == 0xB4u) {
            /* Unconditional string */
            while (mi < (size_t)mask_len && machine->mem[mask_ptr + mi] != eos) {
                uint8_t ch = machine->mem[mask_ptr + mi++];
                if (oi < (size_t)dst_len) out[oi++] = ch;
            }
            if (mi < (size_t)mask_len) mi++;
        } else if (op == 0xB5u) {
            /* Sign/status string: <pos_str> <eos> <neg_str> <eos> */
            size_t p_start = mi, p_len = 0, n_start, n_len = 0;
            while (mi < (size_t)mask_len && machine->mem[mask_ptr + mi] != eos) { p_len++; mi++; }
            if (mi < (size_t)mask_len) mi++;
            n_start = mi;
            while (mi < (size_t)mask_len && machine->mem[mask_ptr + mi] != eos) { n_len++; mi++; }
            if (mi < (size_t)mask_len) mi++;
            {
                size_t s_start = is_neg ? n_start : p_start;
                size_t s_len = is_neg ? n_len : p_len;
                size_t k;
                for (k = 0; k < s_len && oi < (size_t)dst_len; k++) {
                    out[oi++] = machine->mem[mask_ptr + s_start + k];
                }
            }
        } else if (op == 0xB6u) {
            if (mi < (size_t)mask_len) fill = machine->mem[mask_ptr + mi++];
        } else if (op == 0xB7u) {
            sig = 1;
        } else if (op == 0xB8u) {
            if (all_zero) {
                memset(out, fill, (size_t)dst_len);
                oi = (size_t)dst_len;
            }
        } else if (op == 0xB9u) {
            /* Float pad position (no source digit consumed) */
            out[oi++] = fill;
        } else {
            out[oi++] = op;
        }
    }

    ppc_write_bytes(machine, dst_ptr, out, (size_t)dst_len);
    clobber_volatile(machine);
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static int validate_bcd128(uint64_t hi, uint64_t lo, int *is_neg_out, int *is_zero_out)
{
    uint8_t sign = (uint8_t)(lo & 0x0Fu);
    int i, zero = 1;
    if (sign < 0x0Au) return -1;
    for (i = 0; i < 16; i++) {
        uint8_t d = (uint8_t)((hi >> (i * 4)) & 0x0Fu);
        if (d > 9u) return -1;
        if (d != 0u) zero = 0;
    }
    for (i = 1; i < 16; i++) {
        uint8_t d = (uint8_t)((lo >> (i * 4)) & 0x0Fu);
        if (d > 9u) return -1;
        if (d != 0u) zero = 0;
    }
    *is_zero_out = zero;
    *is_neg_out = (!zero && (sign == 0x0Du || sign == 0x0Bu));
    return 0;
}

static void run_packed_cmp128_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    uint64_t site = machine->pc;
    uint64_t a_hi = machine->gpr[3], a_lo = machine->gpr[4];
    uint64_t b_hi = machine->gpr[5], b_lo = machine->gpr[6];
    int a_neg = 0, a_zero = 0, b_neg = 0, b_zero = 0;
    int cmp = 0;
    uint32_t cr0;
    (void)stub;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0 || machine->partial[6] != 0) {
        ppc_trap(machine, "packed-cmp-128 at 0x%llx: r3..r6 holds unknown bits",
                 (unsigned long long)site);
    }
    if (validate_bcd128(a_hi, a_lo, &a_neg, &a_zero) != 0
            || validate_bcd128(b_hi, b_lo, &b_neg, &b_zero) != 0) {
        ppc_trap(machine, "packed-cmp-128 at 0x%llx: invalid packed decimal operand",
                 (unsigned long long)site);
    }
    if (a_neg != b_neg) {
        cmp = a_neg ? -1 : 1;
    } else if (a_zero && b_zero) {
        cmp = 0;
    } else {
        uint64_t am_lo = a_lo >> 4;
        uint64_t bm_lo = b_lo >> 4;
        int mag = 0;
        if (a_hi < b_hi) mag = -1;
        else if (a_hi > b_hi) mag = 1;
        else if (am_lo < bm_lo) mag = -1;
        else if (am_lo > bm_lo) mag = 1;
        cmp = a_neg ? -mag : mag;
    }
    cr0 = (cmp < 0) ? 8u : (cmp > 0) ? 4u : 2u;
    clobber_volatile(machine);
    machine->cr[0] = (uint8_t)cr0;
    machine->cr_unknown &= (uint16_t)~(1u << 0);
    machine->cr_so_unknown &= (uint16_t)~(1u << 0);
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_div_mem_service(PpcMachine *machine, const PpcStub *stub,
                                       const PpcServiceDesc *service)
{
    uint64_t site = machine->pc;
    uint64_t a_addr = machine->gpr[3], a_dig = machine->gpr[4];
    uint64_t b_addr = machine->gpr[5], b_dig = machine->gpr[6];
    uint64_t q_addr = machine->gpr[7], q_dig = machine->gpr[8];
    uint64_t r_addr = machine->gpr[9], r_dig = machine->gpr[10];
    uint8_t a_buf[64], b_buf[64], q_buf[64], r_buf[64];
    size_t a_bytes, b_bytes, q_bytes, r_bytes = 0;
    IbmiDecStatus st;
    int r;
    (void)stub;
    (void)service;

    for (r = 3; r <= 10; r++) {
        if (machine->partial[r] != 0) {
            ppc_trap(machine, "packed-div-mem at 0x%llx: r%d holds unknown bits",
                     (unsigned long long)site, r);
        }
    }
    if (a_dig == 0 || a_dig > 127 || b_dig == 0 || b_dig > 127
            || q_dig == 0 || q_dig > 127 || r_dig > 127) {
        ppc_trap(machine, "packed-div-mem at 0x%llx: invalid digit counts",
                 (unsigned long long)site);
    }
    a_bytes = (size_t)(a_dig / 2u) + 1u;
    b_bytes = (size_t)(b_dig / 2u) + 1u;
    q_bytes = (size_t)(q_dig / 2u) + 1u;
    if (r_addr != 0 && r_dig > 0) r_bytes = (size_t)(r_dig / 2u) + 1u;
    if (a_addr >= machine->mem_size || machine->mem_size - (size_t)a_addr < a_bytes
            || ppc_mem_unknown_any(machine, a_addr, a_bytes)
            || b_addr >= machine->mem_size || machine->mem_size - (size_t)b_addr < b_bytes
            || ppc_mem_unknown_any(machine, b_addr, b_bytes)
            || q_addr >= machine->mem_size || machine->mem_size - (size_t)q_addr < q_bytes
            || (r_bytes > 0 && (r_addr >= machine->mem_size
                                || machine->mem_size - (size_t)r_addr < r_bytes))) {
        ppc_trap(machine, "packed-div-mem at 0x%llx: operand buffer unknown or out of bounds",
                 (unsigned long long)site);
    }
    memcpy(a_buf, &machine->mem[a_addr], a_bytes);
    memcpy(b_buf, &machine->mem[b_addr], b_bytes);
    st = ibmi_dec_buf_div(a_buf, (unsigned)a_dig, b_buf, (unsigned)b_dig,
                          q_buf, (unsigned)q_dig,
                          r_bytes > 0 ? r_buf : NULL, (unsigned)r_dig);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-div-mem at 0x%llx: decimal error %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    ppc_write_bytes(machine, q_addr, q_buf, q_bytes);
    if (r_bytes > 0) {
        ppc_write_bytes(machine, r_addr, r_buf, r_bytes);
    }
    clobber_volatile(machine);
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void dec192_to_buf24(uint64_t w0, uint64_t w1, uint64_t w2, uint8_t buf[24])
{
    uint64_t ws[3];
    int w, b;
    ws[0] = w0; ws[1] = w1; ws[2] = w2;
    for (w = 0; w < 3; w++) {
        for (b = 0; b < 8; b++) {
            buf[w * 8 + b] = (uint8_t)((ws[w] >> ((7 - b) * 8)) & 0xFFu);
        }
    }
}

static void buf24_to_dec192(const uint8_t buf[24], uint64_t *w0, uint64_t *w1, uint64_t *w2)
{
    uint64_t ws[3] = {0, 0, 0};
    int w, b;
    for (w = 0; w < 3; w++) {
        for (b = 0; b < 8; b++) {
            ws[w] = (ws[w] << 8) | (uint64_t)buf[w * 8 + b];
        }
    }
    *w0 = ws[0]; *w1 = ws[1]; *w2 = ws[2];
}

static void run_packed_192_binop(PpcMachine *machine, int op_kind, const char *name)
{
    uint64_t site = machine->pc;
    uint8_t a_buf[24], b_buf[24], out_buf[24];
    uint64_t r3, r4, r5;
    IbmiDecStatus st;
    int r;

    for (r = 3; r <= 8; r++) {
        if (machine->partial[r] != 0) {
            ppc_trap(machine, "%s at 0x%llx: r%d holds unknown bits",
                     name, (unsigned long long)site, r);
        }
    }
    dec192_to_buf24(machine->gpr[3], machine->gpr[4], machine->gpr[5], a_buf);
    dec192_to_buf24(machine->gpr[6], machine->gpr[7], machine->gpr[8], b_buf);
    if (op_kind == 0) {
        st = ibmi_dec_buf_addsub(a_buf, 47u, b_buf, 47u, 0, out_buf, 47u);
    } else if (op_kind == 1) {
        st = ibmi_dec_buf_addsub(a_buf, 47u, b_buf, 47u, 1, out_buf, 47u);
    } else {
        st = ibmi_dec_buf_div(a_buf, 47u, b_buf, 47u, out_buf, 47u, NULL, 0u);
    }
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "%s at 0x%llx: decimal error %s",
                 name, (unsigned long long)site, ibmi_dec_status_name(st));
    }
    buf24_to_dec192(out_buf, &r3, &r4, &r5);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, r3); machine->partial[3] = 0;
    ppc_set_reg(machine, 4, r4); machine->partial[4] = 0;
    ppc_set_reg(machine, 5, r5); machine->partial[5] = 0;
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_packed_add192_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    (void)stub; (void)service;
    run_packed_192_binop(machine, 0, "packed-add-192");
}

static void run_packed_sub192_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    (void)stub; (void)service;
    run_packed_192_binop(machine, 1, "packed-sub-192");
}

static void run_packed_div192_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    (void)stub; (void)service;
    run_packed_192_binop(machine, 2, "packed-div-192");
}

static void run_packed_shift192_service(PpcMachine *machine, const PpcStub *stub,
                                        const PpcServiceDesc *service)
{
    uint64_t site = machine->pc;
    uint8_t in_buf[24], out_buf[24];
    int64_t shift_right;
    uint64_t r3, r4, r5;
    IbmiDecStatus st;
    int r;
    (void)stub; (void)service;

    for (r = 3; r <= 6; r++) {
        if (machine->partial[r] != 0) {
            ppc_trap(machine, "packed-shift-192 at 0x%llx: r%d holds unknown bits",
                     (unsigned long long)site, r);
        }
    }
    dec192_to_buf24(machine->gpr[3], machine->gpr[4], machine->gpr[5], in_buf);
    shift_right = (int64_t)(int32_t)(uint32_t)machine->gpr[6];
    st = ibmi_dec_buf_shift(in_buf, 47u, out_buf, 47u, shift_right);
    if (st != IBMI_DEC_OK) {
        ppc_trap(machine, "packed-shift-192 at 0x%llx: decimal error %s",
                 (unsigned long long)site, ibmi_dec_status_name(st));
    }
    buf24_to_dec192(out_buf, &r3, &r4, &r5);
    clobber_volatile(machine);
    ppc_set_reg(machine, 3, r3); machine->partial[3] = 0;
    ppc_set_reg(machine, 4, r4); machine->partial[4] = 0;
    ppc_set_reg(machine, 5, r5); machine->partial[5] = 0;
    machine->xer_ov = 0;
    machine->xer_unknown &= (uint16_t)~(1u << (33 - 32));
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_mem_fill_byte_service(PpcMachine *machine, const PpcStub *stub,
                                      const PpcServiceDesc *service)
{
    uint64_t site = machine->pc;
    uint64_t dst, len;
    uint8_t fill_b;
    uint8_t chunk[64];
    uint64_t pos;
    (void)stub; (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0
            || machine->partial[5] != 0) {
        ppc_trap(machine, "mem-fill-byte at 0x%llx: register holds unknown bits",
                 (unsigned long long)site);
    }
    dst = machine->gpr[3];
    fill_b = (uint8_t)(machine->gpr[4] & 0xFFu);
    len = machine->gpr[5];
    if (len > machine->mem_size || dst > machine->mem_size - len) {
        ppc_check_failure(machine, "mem-fill-byte at 0x%llx: span out of range",
                          (unsigned long long)site);
    }
    memset(chunk, fill_b, sizeof(chunk));
    for (pos = 0; pos < len; ) {
        size_t n = (len - pos > sizeof(chunk)) ? sizeof(chunk) : (size_t)(len - pos);
        ppc_write_bytes(machine, dst + pos, chunk, n);
        pos += n;
    }
    clobber_volatile(machine);
    machine->lr = (site + 4u) & PPC_MASK64;
    machine->pc = machine->lr;
}

static void run_qrnx_ed_x_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service)
{
    uint64_t site = db_call_site(machine, stub);
    uint64_t dst_ptr = machine->gpr[3];
    uint64_t len = machine->gpr[4];
    uint64_t src_ptr;
    uint8_t out[64];
    uint64_t args[3];
    size_t i;
    (void)service;

    if (machine->partial[3] != 0 || machine->partial[4] != 0) {
        ppc_check_failure(machine, "_QRNX_ED_X at 0x%llx: r3/r4 holds unknown bits",
                          (unsigned long long)site);
    }
    if (dst_ptr < machine->mem_size && machine->mem_size - (size_t)dst_ptr >= 48u
            && opaque_mi_quad_target(machine, dst_ptr + 32u, &src_ptr)) {
        /* Standard ILE RPG _QRNX_ED_X arg block: 16B tagged src ptr at [r3 + 32]. */
    } else if (machine->partial[8] == 0 && machine->partial[9] == 0
            && machine->gpr[8] == 0x8000000000000000ULL) {
        src_ptr = machine->gpr[9];
    } else if (machine->partial[7] == 0) {
        src_ptr = machine->gpr[7];
    } else {
        ppc_check_failure(machine, "_QRNX_ED_X at 0x%llx: source pointer unknown",
                          (unsigned long long)site);
    }
    if (len == 0 || len > sizeof(out)) {
        ppc_check_failure(machine, "_QRNX_ED_X at 0x%llx: invalid digit length %llu",
                          (unsigned long long)site, (unsigned long long)len);
    }
    if (src_ptr >= machine->mem_size || machine->mem_size - (size_t)src_ptr < (size_t)len
            || ppc_mem_unknown_any(machine, src_ptr, (size_t)len)
            || dst_ptr >= machine->mem_size || machine->mem_size - (size_t)dst_ptr < (size_t)len) {
        ppc_check_failure(machine, "_QRNX_ED_X at 0x%llx: source/dest buffer unknown or out of bounds",
                          (unsigned long long)site);
    }
    for (i = 0; i < (size_t)len; i++) {
        uint8_t d = (uint8_t)(machine->mem[src_ptr + i] & 0x0Fu);
        if (d > 9u) {
            ppc_check_failure(machine, "_QRNX_ED_X at 0x%llx: invalid zoned digit 0x%02x",
                              (unsigned long long)site, (unsigned)machine->mem[src_ptr + i]);
        }
        out[i] = (uint8_t)(0xF0u | d);
    }
    ppc_write_bytes(machine, dst_ptr, out, (size_t)len);
    args[0] = dst_ptr;
    args[1] = len;
    args[2] = src_ptr;
    capture_call(machine, "_QRNX_ED_X", args, 3, site);
    db_finish_call(machine, stub);
}

static void run_bound_service(PpcMachine *machine, const PpcStub *stub,
                              const PpcServiceDesc *service)
{
    const char *superseded_rule = NULL;
    if (strcmp(stub->service_object, machine->program_name) != 0) {
        ppc_check_failure(machine, "service-dispatch: object identity "
                          "changed for %s at 0x%llx",
                          service->name, (unsigned long long)stub->site);
    }
    if (machine->service_log == NULL) {
        ppc_check_failure(machine, "service-dispatch: --service-log is "
                          "required when a handler is enabled");
    }
    if (stub->service_rule >= 0
            && (size_t)stub->service_rule < machine->n_rules) {
        superseded_rule = machine->rules[stub->service_rule].id;
    }
    if (machine->service_log(machine->service_log_context, service,
                             stub, machine->program_name,
                             superseded_rule) != 0) {
        ppc_check_failure(machine, "service-dispatch: failed to write "
                          "service log for %s at 0x%llx",
                          service->name, (unsigned long long)stub->site);
    }
    machine->service_calls++;
    if (service->run == NULL) {
        ppc_check_failure(machine, "service-dispatch: handler %s has no "
                          "implementation", service->name);
    }
    /* A handler is terminal for this boundary.  In particular, a trap
     * from it cannot fall through to or consume a recording rule. */
    service->run(machine, stub, service);
}

void ppc_run_stub(PpcMachine *machine, const PpcStub *stub)
{
    const PpcStubKindDesc *desc = ppc_stub_kind_desc(stub->kind);
    if (stub->service != NULL) {
        run_bound_service(machine, stub, stub->service);
        return;
    }
    if ((machine->n_identity_services > 0 || machine->call_program != NULL)
            && (stub->kind == PPC_STUB_RECORDING_SCV
                || stub->kind == PPC_STUB_UNKNOWN_RESULT_SCV)
            && stub_selector_word(machine, stub) == 0x440000E1u) {
        const IbmiName *identity = NULL;
        const PpcServiceDesc *service;
        char err[512];
        int identity_rc = caller_api_identity(machine, stub->site,
                                              &identity, NULL,
                                              err, sizeof(err));
        /* Invalid (-1) and unresolved (-2) identities stop before any
         * recording is consumed.  Fallback is only a positively identified
         * API whose service is not enabled. */
        if (identity_rc != 0) {
            ppc_check_failure(machine, "%s", err);
        }
        if (identity->type == IBMI_NAME_PROGRAM
                && machine->call_program != NULL) {
            PpcScvArgs args;
            uint64_t call_args[1];
            if (scv_arglist_read_range(machine, stub, identity->name, 0u,
                                       PPC_SCV_MAX_ARGS, &args,
                                       err, sizeof(err)) != 0) {
                ppc_check_failure(machine, "%s", err);
            }
            if (machine->call_program(machine->call_program_context, machine,
                                      identity->name, NULL,
                                      args.target, args.count,
                                      err, sizeof(err)) != 0) {
                ppc_check_failure(machine, "pgm-call %s at 0x%llx: %s",
                                  identity->name,
                                  (unsigned long long)stub->site, err);
            }
            call_args[0] = args.block;
            capture_call(machine, identity->name, call_args, 1, stub->site);
            clobber_volatile(machine);
            machine->pc = (stub->site + 4u) & PPC_MASK64;
            return;
        }
        service = enabled_identity_service(machine, identity);
        if (service != NULL) {
            int supersedes = identity_service_supersedes_recording(
                machine, service);
            if (stub->service_rule >= 0
                    && (size_t)stub->service_rule < machine->n_rules) {
                if (!supersedes) {
                    ppc_check_failure(machine, "service-dispatch: handler %s "
                                      "at 0x%llx conflicts with un-superseded "
                                      "recording rule %s", service->name,
                                      (unsigned long long)stub->site,
                                      machine->rules[stub->service_rule].id);
                }
                machine->rules[stub->service_rule].superseded = 1;
            }
            run_bound_service(machine, stub, service);
            return;
        }
    }
    if (desc == NULL || desc->run == NULL) {
        ppc_check_failure(machine, "unknown stub kind %d at 0x%llx",
                          stub->kind, (unsigned long long)stub->site);
    }
    desc->run(machine, stub);
}
