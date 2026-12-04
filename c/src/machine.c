#include "ppc_machine.h"

#include "trace_alloc_hooks.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *xcalloc(size_t count, size_t size)
{
    void *ptr = calloc(count == 0 ? 1 : count, size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    return ptr;
}

static void *xrealloc(void *old, size_t size)
{
    void *ptr = realloc(old, size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    return ptr;
}

static void bitset_init_or_die(PpcBitSet *set, size_t nbits)
{
    if (ppc_bitset_init(set, nbits) != 0) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
}

void ppc_u64_list_free(PpcU64List *list)
{
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

int ppc_u64_list_reserve(PpcU64List *list, size_t capacity)
{
    if (capacity <= list->capacity) {
        return 0;
    }
    if (capacity > SIZE_MAX / sizeof(uint64_t)) {
        return -1;
    }
    if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_MACHINE_LIST)) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    list->items = xrealloc(list->items, capacity * sizeof(uint64_t));
    list->capacity = capacity;
    return 0;
}

int ppc_machine_add_owned_span(PpcMachine *machine, uint64_t start,
                               uint64_t length)
{
    if (length == 0) {
        return 0;
    }
    if (start > UINT64_MAX - length
            || machine->n_owned_spans >= PPC_OWNED_SPAN_MAX) {
        return -1;
    }
    machine->owned_spans[machine->n_owned_spans].start = start;
    machine->owned_spans[machine->n_owned_spans].length = length;
    machine->n_owned_spans++;
    return 0;
}

static int add_occupied_span(PpcMachine *machine, uint64_t start,
                             uint64_t length)
{
    PpcRange *last;
    uint64_t end;
    if (length == 0) {
        return 0;
    }
    end = start + length;
    if (machine->n_owned_spans > 0) {
        last = &machine->owned_spans[machine->n_owned_spans - 1];
        if (start <= last->start + last->length
                || machine->n_owned_spans >= PPC_OWNED_SPAN_MAX) {
            if (end > last->start + last->length) {
                last->length = end - last->start;
            }
            return 0;
        }
    }
    return ppc_machine_add_owned_span(machine, start, length);
}

int ppc_machine_register_occupied_spans(PpcMachine *machine)
{
    uint64_t run_start = 0;
    int in_run = 0;
    size_t i;
    for (i = 0; i < machine->mem_size; ) {
        size_t chunk = 16;
        size_t block = i / 16;
        size_t j;
        int occupied = 0;
        if (i + chunk > machine->mem_size) {
            chunk = machine->mem_size - i;
        }
        for (j = 0; j < chunk; j++) {
            if (machine->mem[i + j] != 0) {
                occupied = 1;
                break;
            }
        }
        if (!occupied && block < machine->n_blocks
                && machine->tag_known[block]) {
            occupied = 1;
        }
        if (occupied) {
            if (!in_run) {
                run_start = (uint64_t)i;
                in_run = 1;
            }
        } else if (in_run) {
            if (add_occupied_span(machine, run_start,
                                  (uint64_t)i - run_start) != 0) {
                return -1;
            }
            in_run = 0;
        }
        i += chunk;
    }
    if (in_run) {
        return add_occupied_span(machine, run_start,
                                 (uint64_t)machine->mem_size - run_start);
    }
    return 0;
}

static void u64_list_push(PpcU64List *list, uint64_t value)
{
    if (list->count == list->capacity) {
        size_t next = list->capacity ? list->capacity * 2 : 64;
        if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_MACHINE_LIST)) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        list->items = xrealloc(list->items, next * sizeof(uint64_t));
        list->capacity = next;
    }
    list->items[list->count++] = value;
}

void ppc_tag_list_add(PpcTagList *list, uint64_t block, uint64_t tag)
{
    if (list->count == list->capacity) {
        size_t next = list->capacity ? list->capacity * 2 : 64;
        if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_MACHINE_LIST)) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        list->items = xrealloc(list->items, next * sizeof(PpcTagEntry));
        list->capacity = next;
    }
    list->items[list->count].block = block;
    list->items[list->count].tag = tag;
    list->count++;
}

void ppc_tag_list_free(PpcTagList *list)
{
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

void ppc_machine_init(PpcMachine *machine, size_t mem_size)
{
    memset(machine, 0, sizeof(*machine));
    machine->mem_size = mem_size;
    machine->n_blocks = (mem_size + 15) / 16;
    machine->mem = xcalloc(mem_size, 1);
    machine->mem_tags = xcalloc(machine->n_blocks, sizeof(uint64_t));
    machine->tag_known = xcalloc(machine->n_blocks, 1);
    machine->unknown_tags = xcalloc(machine->n_blocks, 1);
    bitset_init_or_die(&machine->unknown_mem, mem_size);
    bitset_init_or_die(&machine->prot, mem_size);
    machine->opaque = xcalloc(machine->n_blocks, 1);
    bitset_init_or_die(&machine->gs_flag, mem_size);
    bitset_init_or_die(&machine->unk_touch_known, mem_size);
    bitset_init_or_die(&machine->unk_touch_unknown, mem_size);
    machine->dirty_chunk_count = (mem_size + PPC_DIRTY_CHUNK - 1)
                               / PPC_DIRTY_CHUNK;
    machine->dirty_chunks = xcalloc(machine->dirty_chunk_count, 1);
    machine->ca = 0;
    machine->oc = 0;
    machine->ds = 0;
    machine->nibble_carry_unknown = 0xFFFFu;
    machine->lr = PPC_SENTINEL;
    /* The McOnTobi image layout puts the stack at 0x180000 and the local
     * storage at 0x200000; the top 64 KiB of a 4 MiB run is unused and is
     * reserved once here for user-space contents.  Nothing on the service
     * call path allocates. */
    if (mem_size >= 0x400000u) {
        machine->user_space_arena_size = PPC_USER_SPACE_ARENA_BYTES;
        machine->user_space_base =
            (mem_size - PPC_USER_SPACE_ARENA_BYTES) & ~(uint64_t)0xFull;
        machine->db_buffer_arena_size = PPC_DB_BUFFER_ARENA_BYTES;
        machine->db_buffer_base =
            (machine->user_space_base - PPC_DB_BUFFER_ARENA_BYTES)
            & ~(uint64_t)0xFull;
        machine->c_heap_arena_size = PPC_C_HEAP_ARENA_BYTES;
        machine->c_heap_base =
            (machine->db_buffer_base - PPC_C_HEAP_ARENA_BYTES)
            & ~(uint64_t)0xFull;
        machine->cl_arena_size = PPC_CL_ARENA_BYTES;
        machine->cl_arena_base =
            (machine->c_heap_base - PPC_CL_ARENA_BYTES)
            & ~(uint64_t)0xFull;
    }
}

int ppc_exception_add_range(PpcMachine *machine, const char *msg_id,
                            uint64_t handler_pc, uint64_t range_start,
                            uint64_t range_end)
{
    PpcOpmExceptionHandler *slot;
    if (machine == NULL || msg_id == NULL || strlen(msg_id) != 7u
            || (handler_pc & 3u) != 0 || handler_pc >= machine->mem_size
            || (range_end != 0 && range_end <= range_start)
            || machine->opm_exc_handler_count >= PPC_MAX_OPM_EXC_HANDLERS) {
        return -1;
    }
    slot = &machine->opm_exc_handlers[machine->opm_exc_handler_count++];
    memcpy(slot->msg_id, msg_id, 8u);
    slot->handler_pc = handler_pc;
    slot->range_start = range_start;
    slot->range_end = range_end;
    return 0;
}

int ppc_opm_exception_add(PpcMachine *machine, const char *msg_id,
                          uint64_t handler_pc)
{
    return ppc_exception_add_range(machine, msg_id, handler_pc, 0u, 0u);
}

static int exception_msg_specificity(const char *mon_id, const char *msg_id)
{
    if (strcmp(mon_id, msg_id) == 0) {
        return 3;
    }
    if (mon_id[5] == '0' && mon_id[6] == '0'
            && memcmp(mon_id, msg_id, 5u) == 0) {
        return 2;
    }
    if (memcmp(mon_id + 3, "0000", 4u) == 0
            && memcmp(mon_id, msg_id, 3u) == 0) {
        return 1;
    }
    return 0;
}

int ppc_exception_lookup_at(const PpcMachine *machine, uint64_t site,
                            const char *msg_id, uint64_t *handler_pc_out)
{
    size_t i;
    int best_spec = 0;
    uint64_t best_pc = 0;
    if (machine == NULL || msg_id == NULL || strlen(msg_id) != 7u
            || handler_pc_out == NULL) {
        return -1;
    }
    for (i = 0; i < machine->opm_exc_handler_count; i++) {
        const PpcOpmExceptionHandler *h = &machine->opm_exc_handlers[i];
        int spec;
        if (h->range_end != 0) {
            if (site < h->range_start || site >= h->range_end) {
                continue;
            }
        }
        spec = exception_msg_specificity(h->msg_id, msg_id);
        if (spec > best_spec) {
            best_spec = spec;
            best_pc = h->handler_pc;
        }
    }
    if (best_spec == 0) {
        return -1;
    }
    *handler_pc_out = best_pc;
    return 0;
}

int ppc_opm_exception_lookup(const PpcMachine *machine, const char *msg_id,
                             uint64_t *handler_pc_out)
{
    size_t i;
    if (machine == NULL || msg_id == NULL || handler_pc_out == NULL) {
        return -1;
    }
    for (i = 0; i < machine->opm_exc_handler_count; i++) {
        const PpcOpmExceptionHandler *h = &machine->opm_exc_handlers[i];
        if (h->range_end == 0 && strcmp(h->msg_id, msg_id) == 0) {
            *handler_pc_out = h->handler_pc;
            return 0;
        }
    }
    return -1;
}

static void trace_note_block(PpcMachine *machine, size_t index)
{
    if (machine->trace_block_dirty == NULL || index >= machine->n_blocks
            || machine->trace_block_dirty[index]) {
        return;
    }
    machine->trace_block_dirty[index] = 1;
    u64_list_push(&machine->trace_block_dirty_list, (uint64_t)index);
}

static void trace_note_prot(PpcMachine *machine, uint64_t addr)
{
    size_t chunk;
    if (machine->trace_prot_dirty == NULL || addr >= machine->mem_size) {
        return;
    }
    chunk = (size_t)addr / PPC_DIRTY_CHUNK;
    if (machine->trace_prot_dirty[chunk]) {
        return;
    }
    machine->trace_prot_dirty[chunk] = 1;
    u64_list_push(&machine->trace_prot_dirty_list, (uint64_t)chunk);
}

void ppc_trace_track_init(PpcMachine *machine)
{
    if (machine->trace_block_dirty == NULL) {
        if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_TRACK_MAP)) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        machine->trace_block_dirty = xcalloc(machine->n_blocks, 1);
        if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_TRACK_MAP)) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        machine->trace_prot_dirty = xcalloc(machine->dirty_chunk_count, 1);
    } else {
        ppc_trace_track_clear(machine);
    }
}

void ppc_trace_track_clear(PpcMachine *machine)
{
    if (machine->trace_block_dirty != NULL) {
        memset(machine->trace_block_dirty, 0, machine->n_blocks);
        machine->trace_block_dirty_list.count = 0;
    }
    if (machine->trace_prot_dirty != NULL) {
        memset(machine->trace_prot_dirty, 0, machine->dirty_chunk_count);
        machine->trace_prot_dirty_list.count = 0;
    }
}

void ppc_trace_track_free(PpcMachine *machine)
{
    free(machine->trace_block_dirty);
    free(machine->trace_prot_dirty);
    machine->trace_block_dirty = NULL;
    machine->trace_prot_dirty = NULL;
    ppc_u64_list_free(&machine->trace_block_dirty_list);
    ppc_u64_list_free(&machine->trace_prot_dirty_list);
}

static void release_call_args(PpcCall *call)
{
    int i;
    for (i = 0; i < call->n_args; i++) {
        if (call->args[i].kind == PPC_ARG_TEXT) {
            free(call->args[i].value.text.data);
            call->args[i].value.text.data = NULL;
            call->args[i].value.text.length = 0;
            call->args[i].value.text.capacity = 0;
        }
    }
    call->n_args = 0;
}

void ppc_calls_release(PpcMachine *machine)
{
    size_t i;
    for (i = 0; i < sizeof(machine->calls) / sizeof(machine->calls[0]); i++) {
        release_call_args(&machine->calls[i]);
    }
    machine->n_calls = 0;
}

void ppc_rule_record_buffers_free(PpcRule *rule)
{
    size_t i;
    for (i = 0; i < rule->n_record_buffers; i++) {
        PpcRecordBuffer *rb = &rule->record_buffers[i];
        size_t j;
        free(rb->payload_key);
        free(rb->payload);
        for (j = 0; j < rb->n_parts; j++) {
            free(rb->parts[j].bytes);
            free(rb->parts[j].missing);
        }
        free(rb->parts);
    }
    free(rule->record_buffers);
    rule->record_buffers = NULL;
    rule->n_record_buffers = 0;
    rule->key_name[0] = '\0';
}

void ppc_machine_free(PpcMachine *machine)
{
    size_t i;
    ppc_calls_release(machine);
    ppc_job_state_free(machine);
    for (i = 0; i < PPC_SQL_MAX_CURSORS; i++) {
        free(machine->sql_cursors[i].rows);
    }
    memset(machine->sql_cursors, 0, sizeof(machine->sql_cursors));
    memset(machine->sql_prepared, 0, sizeof(machine->sql_prepared));
    free(machine->mem);
    free(machine->mem_tags);
    free(machine->tag_known);
    free(machine->unknown_tags);
    ppc_bitset_free(&machine->unknown_mem);
    ppc_bitset_free(&machine->prot);
    free(machine->opaque);
    ppc_bitset_free(&machine->gs_flag);
    ppc_bitset_free(&machine->unk_touch_known);
    ppc_bitset_free(&machine->unk_touch_unknown);
    free(machine->dirty_chunks);
    ppc_trace_track_free(machine);
    free(machine->sysconst);
    free(machine->decode_cache);
    machine->decode_cache = NULL;
    ppc_u64_list_free(&machine->gs_written);
    ppc_u64_list_free(&machine->unk_touch_list);
    for (i = 0; i < machine->n_stubs; i++) {
        free(machine->stubs[i].written);
        free(machine->stubs[i].resolved);
    }
    free(machine->stubs);
    for (i = 0; i < machine->n_rules; i++) {
        PpcRule *rule = &machine->rules[i];
        size_t j;
        free(rule->response);
        free(rule->skip);
        free(rule->unknown);
        for (j = 0; j < rule->n_occurrences; j++) {
            free(rule->occurrences[j].items);
        }
        free(rule->occurrences);
        for (j = 0; j < rule->n_skip_by_config; j++) {
            free(rule->skip_by_config[j].items);
        }
        free(rule->skip_by_config);
        for (j = 0; j < rule->n_unknown_by_config; j++) {
            free(rule->unknown_by_config[j].items);
        }
        free(rule->unknown_by_config);
        free(rule->payload_skip.items);
        if (rule->returns.payload != NULL) {
            free(rule->returns.payload);
        }
        if (rule->returns.missing != NULL) {
            free(rule->returns.missing);
        }
        ppc_rule_record_buffers_free(rule);
        free(rule->bytes);
        free(rule->blocks);
        free(rule->unknown_ranges);
    }
    free(machine->rules);
    free(machine->rule_counts);
    free(machine->rule_flags);
    free(machine->rule_history);
    free(machine->rule_tags);
    free(machine->prev_mem);
    memset(machine, 0, sizeof(*machine));
}

uint64_t ppc_reg(const PpcMachine *machine, int reg)
{
    return machine->gpr[reg & 31];
}

uint64_t ppc_reg_or_zero(const PpcMachine *machine, int reg)
{
    return reg == 0 ? 0 : machine->gpr[reg];
}

void ppc_set_reg(PpcMachine *machine, int reg, uint64_t value)
{
    machine->gpr[reg & 31] = value & PPC_MASK64;
    machine->partial[reg & 31] = 0;
    machine->sysconst_src[reg & 31] = 0;
}

int ppc_mem_unknown(const PpcMachine *machine, uint64_t addr)
{
    return addr < machine->mem_size
        && ppc_bitset_test(&machine->unknown_mem, (size_t)addr);
}

PpcTouchState ppc_unk_touch_state(const PpcMachine *machine, uint64_t addr)
{
    if (addr >= machine->mem_size) {
        return PPC_TOUCH_NONE;
    }
    if (ppc_bitset_test(&machine->unk_touch_known, (size_t)addr)) {
        return PPC_TOUCH_KNOWN;
    }
    if (ppc_bitset_test(&machine->unk_touch_unknown, (size_t)addr)) {
        return PPC_TOUCH_UNKNOWN;
    }
    return PPC_TOUCH_NONE;
}

void ppc_unk_touch_set(PpcMachine *machine, uint64_t addr,
                       PpcTouchState state)
{
    PpcTouchState previous;
    if (addr >= machine->mem_size) {
        return;
    }
    previous = ppc_unk_touch_state(machine, addr);
    ppc_bitset_clear(&machine->unk_touch_known, (size_t)addr);
    ppc_bitset_clear(&machine->unk_touch_unknown, (size_t)addr);
    if (state == PPC_TOUCH_KNOWN) {
        ppc_bitset_set(&machine->unk_touch_known, (size_t)addr);
    } else if (state == PPC_TOUCH_UNKNOWN) {
        ppc_bitset_set(&machine->unk_touch_unknown, (size_t)addr);
    }
    if (state != PPC_TOUCH_NONE && previous == PPC_TOUCH_NONE) {
        u64_list_push(&machine->unk_touch_list, addr);
    }
}

void ppc_unk_touch_clear_list(PpcMachine *machine)
{
    size_t i;
    for (i = 0; i < machine->unk_touch_list.count; i++) {
        uint64_t addr = machine->unk_touch_list.items[i];
        if (addr < machine->mem_size) {
            ppc_bitset_clear(&machine->unk_touch_known, (size_t)addr);
            ppc_bitset_clear(&machine->unk_touch_unknown, (size_t)addr);
        }
    }
    machine->unk_touch_list.count = 0;
}

typedef struct {
    PpcMachine *machine;
    PpcTouchState state;
} TouchVisit;

static void touch_visit(size_t index, void *context)
{
    TouchVisit *visit = context;
    if (ppc_unk_touch_state(visit->machine, (uint64_t)index)
            == PPC_TOUCH_NONE) {
        ppc_unk_touch_set(visit->machine, (uint64_t)index, visit->state);
    }
}

void ppc_mem_unknown_add(PpcMachine *machine, uint64_t addr)
{
    if (addr >= machine->mem_size) {
        return;
    }
    if (!ppc_bitset_test(&machine->unknown_mem, (size_t)addr)) {
        ppc_bitset_set(&machine->unknown_mem, (size_t)addr);
        machine->unknown_mem_count++;
        if (machine->prev_mem != NULL
                && ppc_unk_touch_state(machine, addr) == PPC_TOUCH_NONE) {
            ppc_unk_touch_set(machine, addr, PPC_TOUCH_KNOWN);
        }
    }
}

void ppc_mem_unknown_clear(PpcMachine *machine, uint64_t addr)
{
    if (addr >= machine->mem_size) {
        return;
    }
    if (ppc_bitset_test(&machine->unknown_mem, (size_t)addr)) {
        ppc_bitset_clear(&machine->unknown_mem, (size_t)addr);
        machine->unknown_mem_count--;
        if (machine->prev_mem != NULL
                && ppc_unk_touch_state(machine, addr) == PPC_TOUCH_NONE) {
            ppc_unk_touch_set(machine, addr, PPC_TOUCH_UNKNOWN);
        }
    }
}

void ppc_mem_unknown_add_range(PpcMachine *machine, uint64_t start,
                               size_t size)
{
    TouchVisit visit;
    if (size == 0 || start >= machine->mem_size) {
        return;
    }
    if (size > machine->mem_size - (size_t)start) {
        size = machine->mem_size - (size_t)start;
    }
    if (machine->prev_mem == NULL) {
        machine->unknown_mem_count +=
            ppc_bitset_set_range(&machine->unknown_mem, (size_t)start, size);
        return;
    }
    visit.machine = machine;
    visit.state = PPC_TOUCH_KNOWN;
    machine->unknown_mem_count += ppc_bitset_set_range_visit(
        &machine->unknown_mem, (size_t)start, size, touch_visit, &visit);
}

void ppc_mem_unknown_clear_range(PpcMachine *machine, uint64_t start,
                                 size_t size)
{
    TouchVisit visit;
    if (size == 0 || start >= machine->mem_size) {
        return;
    }
    if (size > machine->mem_size - (size_t)start) {
        size = machine->mem_size - (size_t)start;
    }
    if (machine->prev_mem == NULL) {
        size_t cleared = ppc_bitset_clear_range(&machine->unknown_mem,
                                                (size_t)start, size);
        machine->unknown_mem_count -= cleared;
        return;
    }
    visit.machine = machine;
    visit.state = PPC_TOUCH_UNKNOWN;
    {
        size_t cleared = ppc_bitset_clear_range_visit(
            &machine->unknown_mem, (size_t)start, size, touch_visit, &visit);
        machine->unknown_mem_count -= cleared;
    }
}

int ppc_mem_unknown_any(const PpcMachine *machine, uint64_t start,
                        size_t size)
{
    if (size == 0 || start >= machine->mem_size) {
        return 0;
    }
    if (size > machine->mem_size - (size_t)start) {
        size = machine->mem_size - (size_t)start;
    }
    return ppc_bitset_any_range(&machine->unknown_mem, (size_t)start, size);
}

int ppc_mem_protected(const PpcMachine *machine, uint64_t addr)
{
    return addr < machine->mem_size
        && ppc_bitset_test(&machine->prot, (size_t)addr);
}

static void prot_trace_visit(size_t index, void *context)
{
    trace_note_prot((PpcMachine *)context, (uint64_t)index);
}

static void prot_set_range(PpcMachine *machine, uint64_t start, size_t size)
{
    if (size == 0 || start >= machine->mem_size) {
        return;
    }
    if (size > machine->mem_size - (size_t)start) {
        size = machine->mem_size - (size_t)start;
    }
    if (machine->trace_prot_dirty == NULL) {
        machine->prot_count += ppc_bitset_set_range(&machine->prot,
                                                    (size_t)start, size);
    } else {
        machine->prot_count += ppc_bitset_set_range_visit(
            &machine->prot, (size_t)start, size, prot_trace_visit, machine);
    }
}

static void prot_clear_range(PpcMachine *machine, uint64_t start, size_t size)
{
    if (size == 0 || start >= machine->mem_size) {
        return;
    }
    if (size > machine->mem_size - (size_t)start) {
        size = machine->mem_size - (size_t)start;
    }
    if (machine->trace_prot_dirty == NULL) {
        machine->prot_count -= ppc_bitset_clear_range(&machine->prot,
                                                      (size_t)start, size);
    } else {
        size_t cleared = ppc_bitset_clear_range_visit(
            &machine->prot, (size_t)start, size, prot_trace_visit, machine);
        machine->prot_count -= cleared;
    }
}

void ppc_mem_protect_add_range(PpcMachine *machine, uint64_t start,
                               size_t size)
{
    prot_set_range(machine, start, size);
}

void ppc_mem_protect_clear_range(PpcMachine *machine, uint64_t start,
                                 size_t size)
{
    prot_clear_range(machine, start, size);
}

int ppc_gs_flag(const PpcMachine *machine, uint64_t addr)
{
    return addr < machine->mem_size
        && ppc_bitset_test(&machine->gs_flag, (size_t)addr);
}

void ppc_gs_flag_set(PpcMachine *machine, uint64_t addr)
{
    if (addr < machine->mem_size) {
        ppc_bitset_set(&machine->gs_flag, (size_t)addr);
    }
}

void ppc_gs_flag_clear(PpcMachine *machine, uint64_t addr)
{
    if (addr < machine->mem_size) {
        ppc_bitset_clear(&machine->gs_flag, (size_t)addr);
    }
}

void ppc_gs_flag_clear_range(PpcMachine *machine, uint64_t start, size_t size)
{
    if (size == 0 || start >= machine->mem_size) {
        return;
    }
    if (size > machine->mem_size - (size_t)start) {
        size = machine->mem_size - (size_t)start;
    }
    (void)ppc_bitset_clear_range(&machine->gs_flag, (size_t)start, size);
}

static void gs_note_visit(size_t index, void *context)
{
    u64_list_push((PpcU64List *)context, (uint64_t)index);
}

static void tag_clear(PpcMachine *machine, uint64_t block)
{
    size_t index = (size_t)(block >> 4);
    if (index >= machine->n_blocks) {
        return;
    }
    if (machine->tag_known[index]) {
        trace_note_block(machine, index);
        machine->tag_known[index] = 0;
        machine->mem_tags[index] = 0;
    }
}

static void tag_set(PpcMachine *machine, uint64_t block, uint64_t tag)
{
    size_t index = (size_t)(block >> 4);
    uint64_t value;
    if (index >= machine->n_blocks) {
        return;
    }
    value = tag & PPC_MASK64;
    if (!machine->tag_known[index] || machine->mem_tags[index] != value) {
        trace_note_block(machine, index);
    }
    machine->tag_known[index] = 1;
    machine->mem_tags[index] = value;
}

static void untag_add(PpcMachine *machine, uint64_t block)
{
    size_t index = (size_t)(block >> 4);
    if (index >= machine->n_blocks) {
        return;
    }
    if (!machine->unknown_tags[index]) {
        trace_note_block(machine, index);
        machine->unknown_tags[index] = 1;
        machine->unknown_tags_count++;
    }
}

static void untag_clear(PpcMachine *machine, uint64_t block)
{
    size_t index = (size_t)(block >> 4);
    if (index >= machine->n_blocks) {
        return;
    }
    if (machine->unknown_tags[index]) {
        trace_note_block(machine, index);
        machine->unknown_tags[index] = 0;
        machine->unknown_tags_count--;
    }
}

void ppc_check(PpcMachine *machine, uint64_t addr, size_t size)
{
    addr &= PPC_MASK64;
    if (addr > machine->mem_size || size > machine->mem_size - (size_t)addr) {
        ppc_trap(machine, "memory access out of range: 0x%llx+%zu",
                 (unsigned long long)addr, size);
    }
}

static uint64_t read_raw(PpcMachine *machine, uint64_t addr, size_t size)
{
    uint64_t value = 0;
    size_t i;
    ppc_check(machine, addr, size);
    for (i = 0; i < size; i++) {
        value = (value << 8) | machine->mem[addr + i];
    }
    return value;
}

void ppc_read(PpcMachine *machine, uint64_t addr, size_t size,
              uint64_t *out)
{
    uint64_t value = 0;
    size_t i;
    addr &= PPC_MASK64;
    ppc_check(machine, addr, size);
    if (machine->unknown_mem_count != 0
            && ppc_bitset_any_range(&machine->unknown_mem, (size_t)addr,
                                    size)) {
        ppc_trap(machine, "0x%llx: reads 0x%llx+%zu, which holds unknown "
                 "bits", (unsigned long long)machine->pc,
                 (unsigned long long)addr, size);
    }
    for (i = 0; i < size; i++) {
        value = (value << 8) | machine->mem[addr + i];
    }
    *out = value;
}

uint64_t ppc_read_u8(PpcMachine *machine, uint64_t addr)
{
    uint64_t value;
    ppc_read(machine, addr, 1, &value);
    return value;
}

uint64_t ppc_read_u16(PpcMachine *machine, uint64_t addr)
{
    uint64_t value;
    ppc_read(machine, addr, 2, &value);
    return value;
}

uint64_t ppc_read_u32(PpcMachine *machine, uint64_t addr)
{
    uint64_t value;
    ppc_read(machine, addr, 4, &value);
    return value;
}

uint64_t ppc_read_u64(PpcMachine *machine, uint64_t addr)
{
    uint64_t value;
    ppc_read(machine, addr, 8, &value);
    return value;
}

static void note_guest_write(PpcMachine *machine, uint64_t addr, size_t size)
{
    if (!(machine->guest_store && machine->prot_count != 0)) {
        return;
    }
    (void)ppc_bitset_set_range_visit(&machine->gs_flag, (size_t)addr, size,
                                     gs_note_visit, &machine->gs_written);
}

/* The trace writer only needs to rescan chunks a write touched; bytes are
 * still compared against prev_mem so an unchanged write emits nothing. */
static void mark_dirty_chunks(PpcMachine *machine, uint64_t addr, size_t size)
{
    size_t first;
    size_t last;
    size_t i;
    if (machine->prev_mem == NULL || machine->dirty_chunks == NULL
            || size == 0) {
        return;
    }
    first = (size_t)addr / PPC_DIRTY_CHUNK;
    last = ((size_t)addr + size - 1) / PPC_DIRTY_CHUNK;
    for (i = first; i <= last && i < machine->dirty_chunk_count; i++) {
        machine->dirty_chunks[i] = 1;
    }
}

static void write_common(PpcMachine *machine, uint64_t addr, size_t size)
{
    uint64_t first = addr & ~0xfull;
    uint64_t last;
    uint64_t block;
    if (size == 0) {
        return;
    }
    last = (addr + size - 1) & ~0xfull;
    for (block = first; block <= last; block += 16) {
        tag_clear(machine, block);
        untag_clear(machine, block);
    }
    ppc_mem_unknown_clear_range(machine, addr, size);
}

void ppc_write(PpcMachine *machine, uint64_t addr, size_t size,
               uint64_t value)
{
    size_t i;
    addr &= PPC_MASK64;
    ppc_check(machine, addr, size);
    mark_dirty_chunks(machine, addr, size);
    note_guest_write(machine, addr, size);
    write_common(machine, addr, size);
    for (i = 0; i < size; i++) {
        machine->mem[addr + size - 1 - i] = (uint8_t)(value & 0xff);
        value >>= 8;
    }
}

void ppc_write_bytes(PpcMachine *machine, uint64_t addr,
                     const uint8_t *data, size_t length)
{
    addr &= PPC_MASK64;
    ppc_check(machine, addr, length);
    if (length == 0) {
        return;
    }
    mark_dirty_chunks(machine, addr, length);
    note_guest_write(machine, addr, length);
    write_common(machine, addr, length);
    memcpy(machine->mem + addr, data, length);
}

void ppc_set_tag(PpcMachine *machine, uint64_t addr, uint64_t tag)
{
    uint64_t block = addr & ~0xfull;
    tag_set(machine, block, tag);
    if ((block >> 4) >= machine->n_blocks || !machine->guest_store
            || block > machine->mem_size
            || 16 > machine->mem_size - (size_t)block) {
        return;
    }
    ppc_gs_flag_clear_range(machine, block, 16);
    if ((tag & PPC_MASK64) != 0) {
        int has_address = ppc_bitset_any_range(&machine->unknown_mem,
                                               (size_t)block + 8, 8);
        size_t i;
        for (i = 8; i < 16 && !has_address; i++) {
            if (machine->mem[block + i] != 0) {
                has_address = 1;
            }
        }
        if (has_address) {
            ppc_mem_protect_add_range(machine, block, 16);
        } else {
            ppc_mem_protect_clear_range(machine, block, 16);
        }
    } else {
        ppc_mem_protect_clear_range(machine, block, 16);
    }
}

int ppc_machine_set_pep_arg(PpcMachine *machine, const uint8_t *bytes,
                            size_t len, char *err, size_t err_size)
{
    uint64_t pep_addr;
    uint64_t desc;
    uint64_t val;
    size_t clear_len;
    if (machine == NULL || bytes == NULL || len == 0 || len > 8) {
        snprintf(err, err_size, "PEP argument must be 1..8 bytes");
        return -1;
    }
    pep_addr = machine->gpr[3];
    if (pep_addr == 0 || pep_addr > machine->mem_size
            || 0xA0u > machine->mem_size - (size_t)pep_addr) {
        snprintf(err, err_size, "PEP argument block 0x%llx is out of range",
                 (unsigned long long)pep_addr);
        return -1;
    }
    clear_len = 0x100u;
    if (clear_len > machine->mem_size - (size_t)pep_addr) {
        clear_len = 0xA0u;
    }
    ppc_mem_unknown_clear_range(machine, pep_addr, clear_len);
    desc = pep_addr + 0x80u;
    val = desc + 0x10u;
    ppc_write(machine, pep_addr + 4u, 4u, 1u);
    ppc_write(machine, pep_addr + 8u, 8u, desc);
    ppc_write(machine, desc, 8u, 0x8000000000000000ULL);
    ppc_write(machine, desc + 8u, 8u, val);
    ppc_set_tag(machine, desc, 0x8000000000000000ULL);
    ppc_write_bytes(machine, val, bytes, len);
    return 0;
}

void ppc_mark_unknown(PpcMachine *machine, uint64_t start, size_t size)
{
    static const uint8_t zeros[4096] = {0};
    size_t done = 0;
    uint64_t end = start + size;
    uint64_t block;
    ppc_check(machine, start, size);
    while (done < size) {
        size_t take = size - done;
        if (take > sizeof(zeros)) {
            take = sizeof(zeros);
        }
        ppc_write_bytes(machine, start + done, zeros, take);
        done += take;
    }
    ppc_mem_unknown_add_range(machine, start, size);
    for (block = start & ~0xfull; block < end; block += 16) {
        untag_add(machine, block);
    }
}

static int compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

void ppc_mark_unknown_addrs(PpcMachine *machine, const uint64_t *addrs,
                            size_t count)
{
    uint64_t *sorted;
    size_t i;
    if (count == 0) {
        return;
    }
    sorted = xcalloc(count, sizeof(uint64_t));
    memcpy(sorted, addrs, count * sizeof(uint64_t));
    qsort(sorted, count, sizeof(uint64_t), compare_u64);
    i = 0;
    while (i < count) {
        uint64_t start = sorted[i];
        uint64_t end = start + 1;
        i++;
        while (i < count && sorted[i] == end) {
            end++;
            i++;
        }
        while (i < count && sorted[i] == start) {
            i++;
        }
        ppc_mark_unknown(machine, start, (size_t)(end - start));
    }
    free(sorted);
}

/* ------------------------------------------------------------------ */
/* Registers, CR and XER                                              */
/* ------------------------------------------------------------------ */

static void counter_add(PpcCounter *counters, size_t *count, size_t capacity,
                        const char *name)
{
    size_t i;
    for (i = 0; i < *count; i++) {
        if (strcmp(counters[i].name, name) == 0) {
            counters[i].count++;
            return;
        }
    }
    if (*count < capacity) {
        snprintf(counters[*count].name, sizeof(counters[*count].name), "%s",
                 name);
        counters[*count].count = 1;
        (*count)++;
    }
}

static inline int has_partial(const PpcMachine *machine)
{
    uint64_t any = 0;
    int reg;
    for (reg = 0; reg < 32; reg++) {
        any |= machine->partial[reg];
    }
    return any != 0;
}

static inline void opcode_count_add(PpcMachine *machine, const PpcInsn *insn)
{
    uint16_t id = insn->mnem_id;
    if (id < PPC_OP_COUNT) {
        uint8_t slot = machine->opcode_slot[id];
        if (slot != 0 && (size_t)(slot - 1) < machine->n_opcode_counts) {
            machine->opcode_counts[slot - 1].count++;
            return;
        }
        if (machine->n_opcode_counts < sizeof(machine->opcode_counts)
                                       / sizeof(machine->opcode_counts[0])) {
            size_t idx = machine->n_opcode_counts++;
            snprintf(machine->opcode_counts[idx].name,
                     sizeof(machine->opcode_counts[idx].name), "%s",
                     insn->mnemonic);
            machine->opcode_counts[idx].count = 1;
            machine->opcode_slot[id] = (uint8_t)(idx + 1);
            return;
        }
    }
    counter_add(machine->opcode_counts, &machine->n_opcode_counts,
                sizeof(machine->opcode_counts)
                / sizeof(machine->opcode_counts[0]), insn->mnemonic);
}

static int xer_unknown(const PpcMachine *machine, int bit)
{
    if (bit < 32 || bit > 43) {
        return 0;
    }
    return (machine->xer_unknown >> (bit - 32)) & 1;
}

static void xer_unknown_add(PpcMachine *machine, int bit)
{
    machine->xer_unknown |= (uint16_t)(1u << (bit - 32));
}

static void xer_unknown_clear(PpcMachine *machine, int bit)
{
    machine->xer_unknown &= (uint16_t)~(1u << (bit - 32));
}

static uint64_t sext_u(uint64_t value, int bits)
{
    uint64_t sign;
    if (bits == 64) {
        return value;
    }
    sign = 1ull << (bits - 1);
    value &= (1ull << bits) - 1;
    return (value ^ sign) - sign;
}

static uint64_t xer_bit(PpcMachine *machine, int bit)
{
    if (xer_unknown(machine, bit)) {
        ppc_trap(machine, "XER bit %d is unknown (at 0x%llx)", bit,
                 (unsigned long long)machine->pc);
    }
    switch (bit) {
    case 32:
        return machine->xer_so;
    case 33:
        return machine->xer_ov;
    case 34:
        if (machine->ca < 0) {
            ppc_trap(machine, "XER bit 34 depends on unknown constant bits "
                     "(at 0x%llx)", (unsigned long long)machine->pc);
        }
        return (uint64_t)machine->ca;
    case 35:
        if (machine->oc < 0) {
            ppc_trap(machine, "XER bit 35 depends on unknown constant bits "
                     "(at 0x%llx)", (unsigned long long)machine->pc);
        }
        return (uint64_t)machine->oc;
    case 40:
        if (machine->ds < 0) {
            ppc_trap(machine, "XER bit 40 depends on unknown constant bits "
                     "(at 0x%llx)", (unsigned long long)machine->pc);
        }
        return (uint64_t)machine->ds;
    case 41:
        return machine->xer_41;
    case 42:
        return machine->xer_type;
    case 43:
        return machine->xer_tag;
    default:
        if (bit >= 36 && bit <= 39) {
            return (machine->fxcc >> (39 - bit)) & 1;
        }
        ppc_trap(machine, "XER bit %d is not modelled", bit);
    }
}

static uint64_t cr_bit(PpcMachine *machine, int bit_index)
{
    int field = (bit_index / 4) & 7;
    int bit = 3 - (bit_index % 4);
    if (((machine->cr_unknown >> field) & 1)
            || (bit == 3 && ((machine->cr_lt_unknown >> field) & 1))
            || (bit == 0 && ((machine->cr_so_unknown >> field) & 1))) {
        ppc_trap(machine, "0x%llx: reads CR bit %d (CR%d), whose value is "
                 "unknown", (unsigned long long)machine->pc, bit_index,
                 field);
    }
    return (machine->cr[field] >> bit) & 1;
}

static void set_cr_field(PpcMachine *machine, int field, uint64_t a,
                         uint64_t b, int signed_compare)
{
    int lt, gt, eq;
    if (signed_compare) {
        int64_t aa = (int64_t)a;
        int64_t bb = (int64_t)b;
        lt = aa < bb;
        gt = aa > bb;
        eq = aa == bb;
    } else {
        lt = a < b;
        gt = a > b;
        eq = a == b;
    }
    machine->fxcc = (uint8_t)((lt << 3) | (gt << 2) | (eq << 1));
    machine->xer_unknown &= (uint16_t)~(0xFu << 4); /* bits 36..39 */
    machine->cr[field] = (uint8_t)((lt << 3) | (gt << 2) | (eq << 1)
                                   | (machine->xer_so & 1));
    machine->cr_unknown &= (uint16_t)~(1u << field);
    machine->cr_lt_unknown &= (uint16_t)~(1u << field);
    if (xer_unknown(machine, 32)) {
        machine->cr_so_unknown |= (uint16_t)(1u << field);
    } else {
        machine->cr_so_unknown &= (uint16_t)~(1u << field);
    }
}

static void set_ov(PpcMachine *machine, int overflow)
{
    machine->xer_ov = (uint8_t)(overflow != 0);
    xer_unknown_clear(machine, 33);
    if (overflow) {
        machine->xer_so = 1;
        xer_unknown_clear(machine, 32);
    }
}

/* Arithmetic right shift fills the high bits with the source sign.  An
 * unknown sign bit therefore taints those filled bits as well as the
 * shifted unknown mask. */
static uint64_t sradi_unknown_mask(uint64_t mask, int sh)
{
    uint64_t out;
    if (sh >= 64) {
        return (mask & (1ull << 63)) ? PPC_MASK64 : 0;
    }
    out = mask >> sh;
    if (sh > 0 && (mask & (1ull << 63)) != 0) {
        out |= ~((uint64_t)PPC_MASK64 >> sh);
    }
    return out;
}

static int u64_can_equal(uint64_t value, uint64_t mask, uint64_t target)
{
    return (value & ~mask) == (target & ~mask);
}

/* OV is set when the quotient is undefined (zero divisor or INT64_MIN/-1).
 * SO is sticky: it becomes 1 on overflow and otherwise keeps its prior
 * value.  Uncertain operands that could overflow therefore make OV unknown
 * and, when SO was 0, SO unknown. */
static void divdo_apply_ov(PpcMachine *machine, uint64_t a, uint64_t amask,
                           uint64_t b, uint64_t bmask)
{
    int certain = (bmask == 0 && b == 0)
                || (amask == 0 && bmask == 0
                    && a == (uint64_t)INT64_MIN && b == (uint64_t)-1);
    int possible = u64_can_equal(b, bmask, 0)
                || (u64_can_equal(a, amask, (uint64_t)INT64_MIN)
                    && u64_can_equal(b, bmask, (uint64_t)-1));
    if (certain) {
        set_ov(machine, 1);
        return;
    }
    if (possible) {
        xer_unknown_add(machine, 33);
        if (machine->xer_so == 0) {
            xer_unknown_add(machine, 32);
        }
        return;
    }
    set_ov(machine, 0);
}

static int cond_ok(PpcMachine *machine, unsigned bo, unsigned bi)
{
    int ctr_ok = 1;
    int cond = 1;
    if (!(bo & 0x04)) {
        machine->ctr = (machine->ctr - 1) & PPC_MASK64;
        ctr_ok = (bo & 0x02) ? (machine->ctr == 0)
                             : (machine->ctr != 0);
    }
    if (!(bo & 0x10)) {
        uint64_t bit = cr_bit(machine, (int)bi);
        cond = (bo & 0x08) ? (bit != 0) : (bit == 0);
    }
    return ctr_ok && cond;
}

static uint64_t offset_carry(uint64_t a, uint64_t b)
{
    int width = ((a >> 48) == 0) ? 48 : 24;
    uint64_t mask = (1ull << width) - 1;
    return (uint64_t)(((a & mask) + (b & mask)) > mask);
}

static uint16_t compute_nibble_carries(uint64_t a, uint64_t b, uint32_t carry)
{
    uint16_t mask = 0;
    int k;
    for (k = 0; k < 16; k++) {
        uint64_t total = ((a >> (4 * k)) & 0xFu)
                       + ((b >> (4 * k)) & 0xFu) + carry;
        if (total > 0xFu) {
            mask |= (uint16_t)(1u << k);
            carry = 1u;
        } else {
            carry = 0u;
        }
    }
    return mask;
}

/* ------------------------------------------------------------------ */
/* Quad unknownness                                                   */
/* ------------------------------------------------------------------ */

static int quad_unknown(PpcMachine *machine, const char *mnemonic,
                        uint32_t word, int rt, int ra)
{
    uint64_t disp;
    uint64_t ea;
    uint64_t block;
    int k;
    if (rt & 1) {
        return 0;
    }
    disp = sext_u(word & (strcmp(mnemonic, "lq") == 0 ? 0xFFF0u : 0xFFFCu),
                  16);
    ea = ((ra ? machine->gpr[ra] : 0) + disp) & PPC_MASK64;
    if (ea & 0xF) {
        return 0;
    }
    block = ea & ~0xfull;
    if (strcmp(mnemonic, "lq") == 0) {
        int any = 0;
        int tag_unknown = 0;
        for (k = 0; k < 16; k++) {
            if (ea <= PPC_MASK64 - (uint64_t)k
                    && ppc_mem_unknown(machine, ea + (uint64_t)k)) {
                any = 1;
                break;
            }
        }
        if ((block >> 4) < machine->n_blocks) {
            tag_unknown = machine->unknown_tags[block >> 4] != 0;
        }
        if (!any && !tag_unknown) {
            return 0;
        }
        for (k = 0; k < 2; k++) {
            int reg = rt + k;
            uint64_t mask = 0;
            uint64_t known = 0;
            uint64_t half_ea = 0;
            size_t avail = 0;
            int j;
            for (j = 0; j < 8; j++) {
                if (ea <= PPC_MASK64 - (uint64_t)(k * 8 + j)
                        && ppc_mem_unknown(machine, ea + (uint64_t)(k * 8 + j))) {
                    mask |= 0xffull << (8 * (7 - j));
                }
            }
            if (ea <= PPC_MASK64 - (uint64_t)(k * 8)) {
                half_ea = ea + (uint64_t)(k * 8);
                if (half_ea < machine->mem_size) {
                    uint64_t room = (uint64_t)machine->mem_size - half_ea;
                    avail = room < 8 ? (size_t)room : 8;
                }
            }
            if (avail != 0) {
                known = read_raw(machine, half_ea, avail);
            }
            ppc_set_reg(machine, reg, known & ~mask);
            if (mask) {
                machine->partial[reg] = mask;
            }
        }
        xer_unknown_add(machine, 41);
        xer_unknown_add(machine, 42);
        xer_unknown_add(machine, 43);
        machine->pc = (machine->pc + 4) & PPC_MASK64;
        return 1;
    } else {
        uint64_t hi = machine->partial[rt];
        uint64_t lo = machine->partial[rt + 1];
        int tag_known;
        uint64_t tag;
        int half;
        if (!(hi || lo || xer_unknown(machine, 43))) {
            return 0;
        }
        tag_known = !xer_unknown(machine, 43);
        tag = tag_known ? machine->xer_tag : 0;
        ppc_write(machine, ea, 8, machine->gpr[rt]);
        ppc_write(machine, ea + 8, 8, machine->gpr[rt + 1]);
        for (half = 0; half < 2; half++) {
            uint64_t mask = half ? lo : hi;
            int j;
            for (j = 0; j < 8; j++) {
                if ((mask >> (8 * (7 - j))) & 0xFF) {
                    ppc_mem_unknown_add(machine, ea + half * 8 + j);
                }
            }
        }
        if (tag_known) {
            ppc_set_tag(machine, ea, tag ? 0x8000000000000000ull : 0);
        } else {
            untag_add(machine, ea);
        }
        machine->pc = (machine->pc + 4) & PPC_MASK64;
        return 1;
    }
}

/* ------------------------------------------------------------------ */
/* Partial guard                                                      */
/* ------------------------------------------------------------------ */

typedef enum {
    GUARD_NONE,
    GUARD_DONE,
    GUARD_MEM,
    GUARD_REG
} GuardKind;

typedef struct {
    GuardKind kind;
    int reg;
    uint64_t mask;
    uint64_t ea;
    size_t size;
    uint64_t store_mask;
} GuardResult;

static int memory_d_form(const char *m)
{
    static const char *const names[] = {
        "lbz", "lhz", "lha", "lwz", "lwa", "ld", "lq",
        "stb", "sth", "stw", "std", "stq"
    };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcmp(m, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int load_size(const char *m, size_t *size, int *signed_load)
{
    if (strcmp(m, "lbz") == 0) { *size = 1; *signed_load = 0; return 1; }
    if (strcmp(m, "lhz") == 0) { *size = 2; *signed_load = 0; return 1; }
    if (strcmp(m, "lwz") == 0) { *size = 4; *signed_load = 0; return 1; }
    if (strcmp(m, "lwa") == 0) { *size = 4; *signed_load = 1; return 1; }
    if (strcmp(m, "ld") == 0) { *size = 8; *signed_load = 0; return 1; }
    return 0;
}

static int load_indexed_size(const char *m, size_t *size, int *signed_load)
{
    if (strcmp(m, "ldx") == 0) { *size = 8; *signed_load = 0; return 1; }
    if (strcmp(m, "lwzx") == 0) { *size = 4; *signed_load = 0; return 1; }
    if (strcmp(m, "lwax") == 0) { *size = 4; *signed_load = 1; return 1; }
    if (strcmp(m, "lbzx") == 0) { *size = 1; *signed_load = 0; return 1; }
    if (strcmp(m, "lhzx") == 0) { *size = 2; *signed_load = 0; return 1; }
    return 0;
}

static int store_size(const char *m, size_t *size)
{
    if (strcmp(m, "stb") == 0) { *size = 1; return 1; }
    if (strcmp(m, "sth") == 0) { *size = 2; return 1; }
    if (strcmp(m, "stw") == 0) { *size = 4; return 1; }
    if (strcmp(m, "std") == 0) { *size = 8; return 1; }
    return 0;
}

static int store_indexed_size(const char *m, size_t *size)
{
    if (strcmp(m, "stbx") == 0) { *size = 1; return 1; }
    if (strcmp(m, "sthx") == 0) { *size = 2; return 1; }
    if (strcmp(m, "stwx") == 0) { *size = 4; return 1; }
    if (strcmp(m, "stdx") == 0) { *size = 8; return 1; }
    return 0;
}

static uint64_t low_bytes_mask(size_t bytes)
{
    if (bytes >= 8) {
        return PPC_MASK64;
    }
    return (1ull << (8 * bytes)) - 1;
}

static int mnemonic_starts(const char *text, const char *prefix)
{
    return strncmp(text, prefix, strlen(prefix)) == 0;
}

static GuardResult partial_guard(PpcMachine *machine, const PpcInsn *insn)
{
    GuardResult result;
    const char *m = insn->mnemonic;
    uint32_t word = insn->word;
    int rt = (int)((word >> 21) & 31);
    int ra = (int)((word >> 16) & 31);
    int rb = (int)((word >> 11) & 31);

    result.kind = GUARD_NONE;
    result.reg = 0;
    result.mask = 0;
    result.ea = 0;
    result.size = 0;
    result.store_mask = 0;

    if (strcmp(m, "or") == 0) {
        uint64_t ua = machine->partial[rt];
        uint64_t ub = machine->partial[rb];
        uint64_t ones_a = machine->gpr[rt] & ~ua;
        uint64_t ones_b = machine->gpr[rb] & ~ub;
        result.kind = GUARD_REG;
        result.reg = ra;
        result.mask = (ua & ~ones_b) | (ub & ~ones_a);
        return result;
    }
    if (strcmp(m, "ori") == 0) {
        result.kind = GUARD_REG;
        result.reg = ra;
        result.mask = machine->partial[rt] & ~(uint64_t)(word & 0xffffu)
                    & PPC_MASK64;
        return result;
    }
    if ((strcmp(m, "lq") == 0 || strcmp(m, "stq") == 0)
            && !(ra && machine->partial[ra])) {
        if (quad_unknown(machine, m, word, rt, ra)) {
            result.kind = GUARD_DONE;
            return result;
        }
    }
    {
        size_t size;
        int signed_load;
        int is_load = load_size(m, &size, &signed_load);
        int is_indexed = 0;
        if (!is_load) {
            is_indexed = 1;
            is_load = load_indexed_size(m, &size, &signed_load);
        }
        if (is_load && machine->unknown_mem_count != 0
                && !(ra && machine->partial[ra])
                && !(is_indexed && machine->partial[rb])) {
            uint64_t ea;
            int any = 0;
            size_t k;
            if (!is_indexed) {
                uint64_t disp = sext_u(word & ((strcmp(m, "ld") == 0
                                                || strcmp(m, "lwa") == 0)
                                               ? 0xFFFCu : 0xFFFFu), 16);
                ea = ((ra ? machine->gpr[ra] : 0) + disp) & PPC_MASK64;
            } else {
                ea = (ppc_reg_or_zero(machine, ra)
                      + ppc_reg(machine, rb)) & PPC_MASK64;
            }
            for (k = 0; k < size; k++) {
                if (ea <= PPC_MASK64 - (uint64_t)k
                        && ppc_mem_unknown(machine, ea + (uint64_t)k)) {
                    any = 1;
                    break;
                }
            }
            if (any) {
                uint64_t mask = 0;
                uint64_t known = 0;
                size_t avail = 0;
                for (k = 0; k < size; k++) {
                    if (ea <= PPC_MASK64 - (uint64_t)k
                            && ppc_mem_unknown(machine, ea + (uint64_t)k)) {
                        mask |= 0xffull << (8 * (size - 1 - k));
                    }
                }
                if (signed_load && (mask >> (8 * size - 8)) != 0) {
                    mask = PPC_MASK64;
                }
                if (ea < machine->mem_size) {
                    uint64_t room = (uint64_t)machine->mem_size - ea;
                    avail = room < size ? (size_t)room : size;
                }
                if (avail != 0) {
                    known = read_raw(machine, ea, avail);
                }
                known &= ~mask;
                if (signed_load && mask != PPC_MASK64) {
                    known = sext_u(known, (int)(8 * size));
                }
                ppc_set_reg(machine, rt, known);
                machine->partial[rt] = mask;
                machine->pc = (machine->pc + 4) & PPC_MASK64;
                result.kind = GUARD_DONE;
                return result;
            }
        }
    }
    {
        size_t size;
        if (store_size(m, &size) && machine->partial[rt]
                && !(ra && machine->partial[ra])) {
            uint64_t disp = sext_u(word & (strcmp(m, "std") == 0
                                           ? 0xFFFCu : 0xFFFFu), 16);
            uint64_t ea = ((ra ? machine->gpr[ra] : 0) + disp) & PPC_MASK64;
            result.kind = GUARD_MEM;
            result.ea = ea;
            result.size = size;
            result.store_mask = machine->partial[rt] & low_bytes_mask(size);
            return result;
        }
    }
    {
        size_t size;
        if (store_indexed_size(m, &size) && machine->partial[rt]) {
            if (!(ra && machine->partial[ra]) && !machine->partial[rb]) {
                uint64_t ea = (ppc_reg_or_zero(machine, ra)
                               + ppc_reg(machine, rb)) & PPC_MASK64;
                result.kind = GUARD_MEM;
                result.ea = ea;
                result.size = size;
                result.store_mask = machine->partial[rt]
                                  & low_bytes_mask(size);
                return result;
            }
        }
    }
    if (strcmp(m, "rldicl") == 0) {
        int sh = (int)((((word >> 1) & 1) << 5) | ((word >> 11) & 31));
        int mb = (int)((((word >> 5) & 1) << 5) | ((word >> 6) & 31));
        uint64_t mask = machine->partial[rt];
        if (sh) {
            mask = (mask << sh) | (mask >> (64 - sh));
        }
        result.kind = GUARD_REG;
        result.reg = ra;
        result.mask = mask & (PPC_MASK64 >> mb);
        return result;
    }
    if (strcmp(m, "addc") == 0 || strcmp(m, "ld") == 0
            || strcmp(m, "lq") == 0) {
        if (strcmp(m, "addc") != 0 && ra && machine->partial[ra]) {
            ppc_trap(machine, "0x%llx: address base r%d holds unknown "
                     "constant bits", (unsigned long long)machine->pc, ra);
        }
        return result;
    }
    if (strcmp(m, "sradi") == 0 || strcmp(m, "sradi.") == 0) {
        if (machine->partial[rt] != 0) {
            int sh = (int)((((word >> 1) & 1u) << 5)
                           | ((word >> 11) & 31u));
            uint64_t value = machine->gpr[rt];
            uint64_t mask = machine->partial[rt];
            uint64_t out = sh >= 64
                         ? ((value & (1ull << 63)) ? PPC_MASK64 : 0)
                         : (uint64_t)((int64_t)value >> sh);
            uint64_t out_mask = sradi_unknown_mask(mask, sh);
            uint64_t out_bits = sh >= 64 ? PPC_MASK64
                              : sh == 0 ? 0 : ((1ull << sh) - 1);
            ppc_set_reg(machine, ra, out);
            machine->partial[ra] = out_mask;
            if (sh == 0) {
                machine->ca = 0;
                xer_unknown_clear(machine, 34);
            } else if ((mask & (out_bits | (1ull << 63))) != 0) {
                machine->ca = -1;
                xer_unknown_add(machine, 34);
            } else {
                int negative = (int)(value >> 63);
                int any = (value & out_bits) != 0;
                machine->ca = (negative && any) ? 1 : 0;
                xer_unknown_clear(machine, 34);
            }
            if ((word & 1u) != 0) {
                if (out_mask != 0) {
                    machine->cr_unknown |= (uint16_t)(1u << 0);
                } else {
                    set_cr_field(machine, 0, out, 0, 1);
                }
            }
            machine->pc = (machine->pc + 4) & PPC_MASK64;
            result.kind = GUARD_DONE;
            return result;
        }
        return result;
    }
    if (strcmp(m, "divdo") == 0 || strcmp(m, "divdo.") == 0) {
        if (machine->partial[ra] != 0 || machine->partial[rb] != 0) {
            /* Capture both operands before rt is written: rt may alias ra or rb. */
            uint64_t a = machine->gpr[ra], amask = machine->partial[ra];
            uint64_t b = machine->gpr[rb], bmask = machine->partial[rb];
            ppc_set_reg(machine, rt, 0);
            machine->partial[rt] = PPC_MASK64;
            divdo_apply_ov(machine, a, amask, b, bmask);
            if (m[strlen(m) - 1] == '.') {
                machine->cr_unknown |= (uint16_t)(1u << 0);
            }
            machine->pc = (machine->pc + 4) & PPC_MASK64;
            result.kind = GUARD_DONE;
            return result;
        }
        return result;
    }
    {
        uint32_t used = 0;
        if (insn->reads != 0 || insn->writes != 0) {
            used = insn->reads;
        } else if (strcmp(m, "settag") == 0 || strcmp(m, "txer") == 0
                   || strcmp(m, "nop") == 0 || strcmp(m, "mcrf") == 0
                   || strcmp(m, "mcrxrt") == 0
                   || mnemonic_starts(m, "b")) {
            used = 0;
        } else {
            if (rt < 32) used |= 1u << rt;
            if (ra < 32) used |= 1u << ra;
            if (rb < 32) used |= 1u << rb;
        }
        if (ra == 0 && memory_d_form(m)
                && !(mnemonic_starts(m, "st") && rt == 0)) {
            used &= ~(1u << 0);
        }
        {
            int reg;
            for (reg = 0; reg < 32; reg++) {
                if ((used & (1u << reg)) && machine->partial[reg]) {
                    const char *text = insn->text;
                    PpcInsn full;
                    if (text[0] == '\0') {
                        ppc_decode(machine->pc, insn->word, &full);
                        text = full.text;
                    }
                    ppc_trap(machine, "0x%llx: %s reads r%d, which holds "
                             "unknown constant bits (mask 0x%016llx)",
                             (unsigned long long)machine->pc, text,
                             reg, (unsigned long long)machine->partial[reg]);
                }
            }
        }
    }
    return result;
}

/* ------------------------------------------------------------------ */
/* Address helpers                                                    */
/* ------------------------------------------------------------------ */

/* ppc_as.py:1864-1879: a taken branch assigns pc = insn.target, an
 * unbounded Python integer.  ADDART's targets are inside [0, UINT64_MAX];
 * target_negative/target_high mark the two exact cases outside that
 * supported range, and are rejected rather than wrapped or narrowed. */
static void branch_to(PpcMachine *machine, const PpcInsn *insn)
{
    if (insn->target_negative || insn->target_high) {
        ppc_trap(machine, "branch target at 0x%llx is outside the 64-bit "
                 "address space", (unsigned long long)machine->pc);
    }
    machine->pc = insn->target;
}

/* ------------------------------------------------------------------ */
/* Execute                                                            */
/* ------------------------------------------------------------------ */

static void mul_u64(uint64_t left, uint64_t right, uint64_t *low,
                    uint64_t *high)
{
    uint64_t a0 = left & 0xffffffffu;
    uint64_t a1 = left >> 32;
    uint64_t b0 = right & 0xffffffffu;
    uint64_t b1 = right >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t middle = (p00 >> 32) + (p01 & 0xffffffffu)
                    + (p10 & 0xffffffffu);
    *low = (middle << 32) | (p00 & 0xffffffffu);
    *high = p11 + (p01 >> 32) + (p10 >> 32) + (middle >> 32);
}

static uint64_t rotl64(uint64_t value, int shift)
{
    if (shift == 0) {
        return value;
    }
    return (value << shift) | (value >> (64 - shift));
}

static uint64_t rotl32_replicated(uint64_t value, int shift)
{
    uint64_t x = value & 0xffffffffu;
    uint64_t r = shift == 0 ? x : (((x << shift) | (x >> (32 - shift)))
                                   & 0xffffffffu);
    return (r << 32) | r;
}

static uint64_t ones64(int lo, int hi)
{
    if (lo == 0 && hi == 63) {
        return PPC_MASK64;
    }
    return ((1ull << (hi - lo + 1)) - 1) << (63 - hi);
}

static uint64_t mask64(int mb, int me)
{
    if (mb <= me) {
        return ones64(mb, me);
    }
    return ones64(mb, 63) | ones64(0, me);
}

/* Native observations.  Per-nibble bounds are folded from these rows plus
 * the measured value/mask; they are not typed by hand.  A DS observation
 * does not identify which nibble overflowed, so the fold rejects it by
 * site name.  T159BOUND (session 3) probes one nonzero digit d at nibble
 * k per conversion, so a DS there would be attributable to k; all 17
 * conversions were OK (no DS), leaving only upper bounds. */
static const PpcSysconstEvidence sysconst_evidence[] = {
    {
        "ORD900-0x4374-A",
        0xFFFFFFFFFFFF8148ull,
        0x0607190000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "ORD900-0x4374-B",
        0xFFFFFFFFFFFF8148ull,
        0x0607190000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "ORD900-0x4374-C",
        0xFFFFFFFFFFFF8148ull,
        0x0607190000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P1-k15-d8",
        0xFFFFFFFFFFFF8148ull,
        0x8000000000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P2-k15-d9",
        0xFFFFFFFFFFFF8148ull,
        0x9000000000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P3-k14-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0900000000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P4-k13-d8",
        0xFFFFFFFFFFFF8148ull,
        0x0080000000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P5-k13-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0090000000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P6-k12-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0009000000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P7-k11-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0000900000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P8-k9-d8",
        0xFFFFFFFFFFFF8148ull,
        0x0000008000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P9-k9-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0000009000000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P10-k8-d8",
        0xFFFFFFFFFFFF8148ull,
        0x0000000800000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P11-k8-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0000000900000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P12-k7-d8",
        0xFFFFFFFFFFFF8148ull,
        0x0000000080000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P13-k7-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0000000090000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P14-k6-d8",
        0xFFFFFFFFFFFF8148ull,
        0x0000000008000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P15-k6-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0000000009000000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P16-k5-d8",
        0xFFFFFFFFFFFF8148ull,
        0x0000000000800000ull,
        PPC_SYSCONST_NO_DS
    },
    {
        "T159-P17-k5-d9",
        0xFFFFFFFFFFFF8148ull,
        0x0000000000900000ull,
        PPC_SYSCONST_NO_DS
    },
};

static const char evidence_8148[] =
    "ORD900 0x4374 native A-C continue (LASTORDNO 60719, "
    "a=0x0607190000000000, no-DS nibble fold); "
    "T159BOUND session 3 native 17 single-digit probes all no-DS "
    "(c_k=[0,6] for k=5..15); "
    "ARTZONE/ARTZON4 low 20 bits 0x6666A";

static uint64_t nibble_word(const uint8_t n[16])
{
    uint64_t word = 0;
    int k;
    for (k = 0; k < 16; k++) {
        word |= (uint64_t)(n[k] & 0xFu) << (4 * k);
    }
    return word;
}

void ppc_sysconst_nibble_seed(uint8_t lo[16], uint8_t hi[16],
                              uint64_t value, uint64_t mask)
{
    int k;
    if (lo == NULL || hi == NULL) {
        return;
    }
    for (k = 0; k < 16; k++) {
        uint32_t nmask = (uint32_t)((mask >> (4 * k)) & 0xFu);
        uint32_t nval = (uint32_t)((value >> (4 * k)) & 0xFu);
        if (nmask == 0u) {
            lo[k] = (uint8_t)nval;
            hi[k] = (uint8_t)nval;
        } else if (nmask == 0xFu) {
            lo[k] = 0;
            hi[k] = 15;
        } else {
            uint32_t v;
            uint8_t first = 1;
            lo[k] = 0;
            hi[k] = 15;
            for (v = 0; v < 16u; v++) {
                if (((v ^ nval) & ~nmask) == 0u) {
                    if (first || v < lo[k]) {
                        lo[k] = (uint8_t)v;
                    }
                    if (first || v > hi[k]) {
                        hi[k] = (uint8_t)v;
                    }
                    first = 0;
                }
            }
        }
    }
}

int ppc_sysconst_nibble_fold(uint8_t lo[16], uint8_t hi[16],
                             const PpcSysconstEvidence *obs,
                             char *reject, size_t reject_size)
{
    int k;
    uint32_t cin;
    const char *site;
    uint8_t new_hi[16];
    if (lo == NULL || hi == NULL || obs == NULL) {
        if (reject != NULL && reject_size > 0) {
            snprintf(reject, reject_size, "null");
        }
        return -1;
    }
    site = obs->site != NULL ? obs->site : "unnamed";
    if (obs->outcome != PPC_SYSCONST_NO_DS) {
        /* DS=1 means some nibble carried.  Bottom-up cannot name which
         * nibble, so the observation is rejected rather than attributed. */
        if (reject != NULL && reject_size > 0) {
            snprintf(reject, reject_size, "%s", site);
        }
        return -1;
    }
    /* Fold into a copy; the caller's bounds change only when every nibble
     * accepts the observation. */
    memcpy(new_hi, hi, sizeof(new_hi));
    cin = 0;
    for (k = 0; k < 16; k++) {
        uint32_t a = (uint32_t)((obs->operand >> (4 * k)) & 0xFu);
        uint32_t cap;
        uint32_t min_sum;
        uint32_t max_sum;
        if (a + cin > 15u) {
            if (reject != NULL && reject_size > 0) {
                snprintf(reject, reject_size, "%s", site);
            }
            return -1;
        }
        cap = 15u - a - cin;
        if (lo[k] > cap) {
            if (reject != NULL && reject_size > 0) {
                snprintf(reject, reject_size, "%s", site);
            }
            return -1;
        }
        if (new_hi[k] > cap) {
            new_hi[k] = (uint8_t)cap;
        }
        min_sum = (uint32_t)lo[k] + a + cin;
        max_sum = (uint32_t)new_hi[k] + a + cin;
        if (min_sum > 15u) {
            if (reject != NULL && reject_size > 0) {
                snprintf(reject, reject_size, "%s", site);
            }
            return -1;
        }
        /* no-DS: this nibble did not overflow, so cout is 0 for every
         * remaining value (max_sum <= 15 after the cap). */
        (void)max_sum;
        cin = 0;
    }
    memcpy(hi, new_hi, sizeof(new_hi));
    if (reject != NULL && reject_size > 0) {
        reject[0] = '\0';
    }
    return 0;
}

void ppc_sysconst_apply_bounds(PpcSystemConstant *row)
{
    size_t i;
    int folded = 0;
    char reject[160];
    if (row == NULL) {
        return;
    }
    row->lo = 0;
    row->hi = PPC_MASK64;
    row->evidence = NULL;
    ppc_sysconst_nibble_seed(row->nibble_lo, row->nibble_hi,
                             row->value, row->mask);
    for (i = 0; i < sizeof(sysconst_evidence) / sizeof(sysconst_evidence[0]);
         i++) {
        if (sysconst_evidence[i].address != row->address) {
            continue;
        }
        if (ppc_sysconst_nibble_fold(row->nibble_lo, row->nibble_hi,
                                     &sysconst_evidence[i],
                                     reject, sizeof(reject)) != 0) {
            row->evidence = NULL;
            return;
        }
        folded = 1;
    }
    if (folded) {
        row->lo = nibble_word(row->nibble_lo);
        row->hi = nibble_word(row->nibble_hi);
        if (row->address == 0xFFFFFFFFFFFF8148ull) {
            row->evidence = evidence_8148;
        }
    }
}

void ppc_sysconst_apply_bounds_all(PpcSystemConstant *rows, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        ppc_sysconst_apply_bounds(&rows[i]);
    }
}

static const PpcSystemConstant *sysconst_matching(const PpcMachine *machine,
                                                  int reg)
{
    /* Provenance, not value: only a register the ld of the constant wrote
     * (and nothing has written since) carries its bounds.  The value/mask
     * check guards partial-only rewrites. */
    uint64_t value = machine->gpr[reg];
    uint64_t mask = machine->partial[reg];
    size_t src = machine->sysconst_src[reg];
    const PpcSystemConstant *row;
    if (src == 0 || src > machine->n_sysconst) {
        return NULL;
    }
    row = &machine->sysconst[src - 1];
    if (row->mask != mask || ((row->value ^ value) & ~mask) != 0) {
        return NULL;
    }
    return row;
}

/* On addc of a bounded constant and a fully known operand, walk 16 nibbles
 * with carry-in.  Returns 0 and publishes CA/DS when every nibble's
 * carry-out is the same for all values in its bounds. */
static int addc_nibble_decide(const PpcSystemConstant *row, uint64_t known,
                              int *ca, int *ds, uint16_t *ncarry)
{
    int k;
    uint32_t cin;
    int any = 0;
    uint16_t cmask = 0;
    if (row == NULL || row->evidence == NULL || ca == NULL || ds == NULL) {
        return -1;
    }
    cin = 0;
    for (k = 0; k < 16; k++) {
        uint32_t a = (uint32_t)((known >> (4 * k)) & 0xFu);
        uint32_t min_sum = (uint32_t)row->nibble_lo[k] + a + cin;
        uint32_t max_sum = (uint32_t)row->nibble_hi[k] + a + cin;
        int cout_lo = min_sum > 15u;
        int cout_hi = max_sum > 15u;
        if (cout_lo != cout_hi) {
            return -1;
        }
        if (cout_lo) {
            any = 1;
            cmask |= (uint16_t)(1u << k);
            cin = 1;
        } else {
            cin = 0;
        }
    }
    *ca = (int)cin;
    *ds = any;
    if (ncarry != NULL) {
        *ncarry = cmask;
    }
    return 0;
}

static void addc_partial(PpcMachine *machine, int rt, uint64_t a, uint64_t b,
                         uint64_t ua, uint64_t ub, uint64_t total)
{
    uint64_t unknown = ua | ub;
    int k = 0;
    uint64_t tmp = unknown;
    int carry = 0; /* -1 = unknown, 0/1 otherwise */
    int definite = 0;
    int maybe = 0;
    int shift;
    while ((tmp & 1) == 0) {
        k++;
        tmp >>= 1;
    }
    for (shift = 0; shift < 64; shift += 4) {
        uint64_t an = (a >> shift) & 0xFu;
        uint64_t bn = (b >> shift) & 0xFu;
        uint64_t un = (ua >> shift) & 0xFu;
        uint64_t vn = (ub >> shift) & 0xFu;
        uint64_t low = an + bn + (carry == 1 ? 1u : 0u);
        uint64_t high = (an | un) + (bn | vn) + (carry < 0 ? 1u : (uint64_t)carry);
        if (low > 0xFu) {
            carry = 1;
            definite = 1;
        } else if (high > 0xFu) {
            carry = -1;
            maybe = 1;
        } else {
            carry = 0;
        }
    }
    machine->ds = (int8_t)(definite ? 1 : (maybe ? -1 : 0));
    machine->oc = -1;
    machine->ca = -1;
    unknown = PPC_MASK64 & ~((1ull << k) - 1);
    ppc_set_reg(machine, rt, total & ~unknown);
    machine->partial[rt] = unknown;
}

static void execute(PpcMachine *machine, const PpcInsn *insn)
{
    uint32_t word = insn->word;
    int rt = (int)((word >> 21) & 31);
    int ra = (int)((word >> 16) & 31);
    int rb = (int)((word >> 11) & 31);
    int64_t ds = (int64_t)sext_u(word & 0xFFFCu, 16);
    int64_t simm = (int64_t)sext_u(word & 0xFFFFu, 16);
    uint64_t uimm = word & 0xFFFFu;
    int64_t dq = (int64_t)sext_u(word & 0xFFF0u, 16);
    uint64_t next_pc = (machine->pc + 4) & PPC_MASK64;
    uint32_t w1 = word & 1;

    switch ((PpcOpId)insn->mnem_id) {
    case PPC_OP_NOP:
        machine->pc = next_pc;
        return;
    case PPC_OP_TXER: {
        uint64_t to = (word >> 21) & 31;
        int bit = 32 + (int)((word >> 7) & 15);
        uint64_t value = xer_bit(machine, bit);
        if (value == to) {
            ppc_trap(machine, "txer trap at 0x%llx: XER bit %d == TO %llu",
                     (unsigned long long)machine->pc, bit,
                     (unsigned long long)to);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_DTCS: {
        uint64_t src = ppc_reg(machine, rt);
        uint64_t sign = src & 0xF;
        ppc_set_reg(machine, ra, src & ~(uint64_t)0xF);
        machine->ca = 0;
        if (w1) {
            int negative = sign == 0xB || sign == 0xD;
            uint8_t fxcc = negative ? 0x8 : 0x4;
            machine->fxcc = fxcc;
            machine->xer_unknown &= (uint16_t)~(0xFu << 4);
            machine->cr[0] = (uint8_t)(fxcc | (machine->xer_so & 1));
            machine->cr_unknown &= (uint16_t)~1u;
            machine->cr_lt_unknown &= (uint16_t)~1u;
            if (xer_unknown(machine, 32)) {
                machine->cr_so_unknown |= 1u;
            } else {
                machine->cr_so_unknown &= (uint16_t)~1u;
            }
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_SELII:
    case PPC_OP_SELIR:
    case PPC_OP_SELRI:
    case PPC_OP_SELRR: {
        uint64_t cond = xer_bit(machine, 32 + (int)((word >> 7) & 15));
        uint64_t rv = ppc_reg(machine, rt);
        uint64_t bv = ppc_reg(machine, rb);
        uint64_t a;
        uint64_t b;
        uint64_t value;
        if (insn->mnem_id == PPC_OP_SELII) {
            a = sext_u(rt, 5);
            b = sext_u(rb, 5);
        } else if (insn->mnem_id == PPC_OP_SELIR) {
            a = sext_u(rt, 5);
            b = bv;
        } else if (insn->mnem_id == PPC_OP_SELRI) {
            a = rv;
            b = sext_u(rb, 5);
        } else {
            a = rv;
            b = bv;
        }
        value = cond ? a : b;
        ppc_set_reg(machine, ra, value);
        if (w1) {
            set_cr_field(machine, 0, value, 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_SETTAG:
        machine->xer_tag = 1;
        xer_unknown_clear(machine, 43);
        machine->pc = next_pc;
        return;
    case PPC_OP_TCHECK:
    case PPC_OP_CHECK:
        machine->pc = next_pc;
        return;
    case PPC_OP_MCRF: {
        int bf = (int)((word >> 23) & 7);
        int bfa = (int)((word >> 18) & 7);
        machine->cr[bf] = machine->cr[bfa];
        if ((machine->cr_unknown >> bfa) & 1) {
            machine->cr_unknown |= (uint16_t)(1u << bf);
        } else {
            machine->cr_unknown &= (uint16_t)~(1u << bf);
        }
        if ((machine->cr_so_unknown >> bfa) & 1) {
            machine->cr_so_unknown |= (uint16_t)(1u << bf);
        } else {
            machine->cr_so_unknown &= (uint16_t)~(1u << bf);
        }
        if ((machine->cr_lt_unknown >> bfa) & 1) {
            machine->cr_lt_unknown |= (uint16_t)(1u << bf);
        } else {
            machine->cr_lt_unknown &= (uint16_t)~(1u << bf);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_MCRXRT: {
        int bf = (int)((word >> 23) & 7);
        uint8_t ds_bit = (machine->ds > 0) ? 1u : 0u;
        machine->cr[bf] = (uint8_t)((ds_bit << 3)
                                    | ((machine->xer_41 & 1u) << 2)
                                    | ((machine->xer_type & 1u) << 1)
                                    | (machine->xer_tag & 1u));
        if (xer_unknown(machine, 41) || xer_unknown(machine, 42)) {
            machine->cr_unknown |= (uint16_t)(1u << bf);
        } else {
            machine->cr_unknown &= (uint16_t)~(1u << bf);
        }
        if (xer_unknown(machine, 40) || machine->ds < 0) {
            machine->cr_lt_unknown |= (uint16_t)(1u << bf);
        } else {
            machine->cr_lt_unknown &= (uint16_t)~(1u << bf);
        }
        if (xer_unknown(machine, 43)) {
            machine->cr_so_unknown |= (uint16_t)(1u << bf);
        } else {
            machine->cr_so_unknown &= (uint16_t)~(1u << bf);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_MFDC: {
        uint64_t mask = 0;
        int k;
        if (machine->nibble_carry_unknown != 0) {
            ppc_trap(machine, "0x%llx: mfdc reads unknown decimal carries "
                     "(mask 0x%04x)", (unsigned long long)machine->pc,
                     (unsigned)machine->nibble_carry_unknown);
        }
        for (k = 0; k < 16; k++) {
            if (((machine->nibble_carry >> k) & 1u) == 0) {
                mask |= 0x6ull << (4 * k);
            }
        }
        ppc_set_reg(machine, ra, mask);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LI:
        ppc_set_reg(machine, rt, (uint64_t)simm);
        machine->pc = next_pc;
        return;
    case PPC_OP_LIS:
        ppc_set_reg(machine, rt, ((uint64_t)simm << 16) & PPC_MASK64);
        machine->pc = next_pc;
        return;
    case PPC_OP_ADDI:
        ppc_set_reg(machine, rt, ppc_reg_or_zero(machine, ra)
                    + (uint64_t)simm);
        machine->pc = next_pc;
        return;
    case PPC_OP_ADDIS:
        ppc_set_reg(machine, rt, ppc_reg_or_zero(machine, ra)
                    + (((uint64_t)simm << 16) & PPC_MASK64));
        machine->pc = next_pc;
        return;
    case PPC_OP_ADDIC:
    case PPC_OP_ADDIC_DOT: {
        uint64_t a = ppc_reg(machine, ra);
        uint64_t b = (uint64_t)simm;
        uint64_t total = a + b;
        machine->oc = (int8_t)offset_carry(a, b);
        ppc_set_reg(machine, rt, total);
        machine->ca = (total < a) ? 1 : 0;
        if (simm < 0) {
            machine->ca = 0;
        }
        if (insn->mnem_id == PPC_OP_ADDIC_DOT) {
            set_cr_field(machine, 0, ppc_reg(machine, rt), 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_ADDZE:
    case PPC_OP_ADDZE_DOT: {
        uint64_t a = ppc_reg(machine, ra);
        uint64_t c;
        uint64_t total;
        if (machine->ca < 0) {
            ppc_trap(machine, "0x%llx: addze with unknown XER.CA",
                     (unsigned long long)machine->pc);
        }
        c = (uint64_t)(machine->ca & 1);
        total = a + c;
        ppc_set_reg(machine, rt, total);
        machine->ca = (total < a) ? 1 : 0;
        if (insn->mnem_id == PPC_OP_ADDZE_DOT) {
            set_cr_field(machine, 0, ppc_reg(machine, rt), 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_ORI:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt) | uimm);
        machine->pc = next_pc;
        return;
    case PPC_OP_ORIS:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt) | (uimm << 16));
        machine->pc = next_pc;
        return;
    case PPC_OP_XORI:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt) ^ uimm);
        machine->pc = next_pc;
        return;
    case PPC_OP_XORIS:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt) ^ (uimm << 16));
        machine->pc = next_pc;
        return;
    case PPC_OP_ANDI_DOT:
    case PPC_OP_ANDIS_DOT: {
        uint64_t imm = insn->mnem_id == PPC_OP_ANDI_DOT ? uimm : (uimm << 16);
        ppc_set_reg(machine, ra, ppc_reg(machine, rt) & imm);
        set_cr_field(machine, 0, ppc_reg(machine, ra), 0, 0);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LWZ:
        ppc_set_reg(machine, rt, ppc_read_u32(machine,
                    ppc_reg_or_zero(machine, ra) + (uint64_t)simm));
        machine->pc = next_pc;
        return;
    case PPC_OP_LWZU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)simm;
        ppc_set_reg(machine, rt, ppc_read_u32(machine, ea));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LBZ:
        ppc_set_reg(machine, rt, ppc_read_u8(machine,
                    ppc_reg_or_zero(machine, ra) + (uint64_t)simm));
        machine->pc = next_pc;
        return;
    case PPC_OP_LBZU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)simm;
        ppc_set_reg(machine, rt, ppc_read_u8(machine, ea));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LHZ:
        ppc_set_reg(machine, rt, ppc_read_u16(machine,
                    ppc_reg_or_zero(machine, ra) + (uint64_t)simm));
        machine->pc = next_pc;
        return;
    case PPC_OP_LHZU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)simm;
        ppc_set_reg(machine, rt, ppc_read_u16(machine, ea));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LHA:
        ppc_set_reg(machine, rt, sext_u(ppc_read_u16(machine,
                    ppc_reg_or_zero(machine, ra) + (uint64_t)simm), 16));
        machine->pc = next_pc;
        return;
    case PPC_OP_LHAU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)simm;
        ppc_set_reg(machine, rt, sext_u(ppc_read_u16(machine, ea), 16));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LWA:
        ppc_set_reg(machine, rt, sext_u(ppc_read_u32(machine,
                    ppc_reg_or_zero(machine, ra) + (uint64_t)ds), 32));
        machine->pc = next_pc;
        return;
    case PPC_OP_LD: {
        uint64_t ea = (ppc_reg_or_zero(machine, ra) + (uint64_t)ds)
                    & PPC_MASK64;
        size_t i;
        for (i = 0; i < machine->n_sysconst; i++) {
            if (machine->sysconst[i].address == ea) {
                ppc_set_reg(machine, rt, machine->sysconst[i].value);
                if (machine->sysconst[i].mask) {
                    machine->partial[rt] = machine->sysconst[i].mask;
                }
                if (i < UINT16_MAX) {
                    machine->sysconst_src[rt] = (uint16_t)(i + 1);
                }
                machine->pc = next_pc;
                return;
            }
        }
        ppc_set_reg(machine, rt, ppc_read_u64(machine, ea));
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LDU: {
        uint64_t ea;
        if (ra == 0 || ra == rt) {
            ppc_trap(machine, "ldu at 0x%llx: invalid form ra=%d rt=%d",
                     (unsigned long long)machine->pc, ra, rt);
        }
        ea = (ppc_reg(machine, ra) + (uint64_t)ds) & PPC_MASK64;
        ppc_set_reg(machine, rt, ppc_read_u64(machine, ea));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LQ: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)dq;
        uint64_t b;
        uint64_t pt;
        int tagged;
        uint64_t decoded_mask;
        if (rt & 1) {
            ppc_trap(machine, "lq at 0x%llx: odd quad register r%d "
                     "(ISA p.48)", (unsigned long long)machine->pc, rt);
        }
        if (ea & 0x0F) {
            ppc_trap(machine, "lq at 0x%llx: misaligned address 0x%llx "
                     "(ISA p.43)", (unsigned long long)machine->pc,
                     (unsigned long long)ea);
        }
        b = ppc_read_u8(machine, ea);
        pt = word & 0x0F;
        tagged = ((ea & ~0xfull) >> 4) < machine->n_blocks
              && machine->tag_known[(ea & ~0xfull) >> 4]
              && machine->mem_tags[(ea & ~0xfull) >> 4] != 0;
        decoded_mask = 8u >> (b >> 6);
        machine->xer_41 = (uint8_t)(tagged && (b & 0x20) == 0
                                    && (decoded_mask & pt) != 0);
        machine->xer_type = (uint8_t)(tagged && b == (0xA0u | pt));
        machine->xer_tag = (uint8_t)tagged;
        xer_unknown_clear(machine, 41);
        xer_unknown_clear(machine, 42);
        xer_unknown_clear(machine, 43);
        ppc_set_reg(machine, rt, ppc_read_u64(machine, ea));
        ppc_set_reg(machine, (rt + 1) & 31, ppc_read_u64(machine, ea + 8));
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LTPTR: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)dq;
        if ((ea >> 4) < machine->n_blocks
                && machine->unknown_tags[ea >> 4]) {
            ppc_trap(machine, "ltptr at 0x%llx: the quad at 0x%llx has an "
                     "unknown tag", (unsigned long long)machine->pc,
                     (unsigned long long)ea);
        }
        ppc_set_reg(machine, rt, ppc_read_u64(machine, ea + 8));
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LMD: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)ds;
        int r;
        for (r = rt; r < 32; r++) {
            ppc_set_reg(machine, r, ppc_read_u64(machine,
                        ea + (uint64_t)(r - rt) * 8));
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_LDX:
        ppc_set_reg(machine, rt, ppc_read_u64(machine,
                    ppc_reg_or_zero(machine, ra) + ppc_reg(machine, rb)));
        machine->pc = next_pc;
        return;
    case PPC_OP_LWZX:
        ppc_set_reg(machine, rt, ppc_read_u32(machine,
                    ppc_reg_or_zero(machine, ra) + ppc_reg(machine, rb)));
        machine->pc = next_pc;
        return;
    case PPC_OP_LWAX:
        ppc_set_reg(machine, rt, sext_u(ppc_read_u32(machine,
                    ppc_reg_or_zero(machine, ra) + ppc_reg(machine, rb)),
                    32));
        machine->pc = next_pc;
        return;
    case PPC_OP_LBZX:
        ppc_set_reg(machine, rt, ppc_read_u8(machine,
                    ppc_reg_or_zero(machine, ra) + ppc_reg(machine, rb)));
        machine->pc = next_pc;
        return;
    case PPC_OP_LHZX:
        ppc_set_reg(machine, rt, ppc_read_u16(machine,
                    ppc_reg_or_zero(machine, ra) + ppc_reg(machine, rb)));
        machine->pc = next_pc;
        return;
    case PPC_OP_STW:
        ppc_write(machine, ppc_reg_or_zero(machine, ra) + (uint64_t)simm,
                  4, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_STWU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)simm;
        ppc_write(machine, ea, 4, ppc_reg(machine, rt));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_STB:
        ppc_write(machine, ppc_reg_or_zero(machine, ra) + (uint64_t)simm,
                  1, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_STBU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)simm;
        ppc_write(machine, ea, 1, ppc_reg(machine, rt));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_STH:
        ppc_write(machine, ppc_reg_or_zero(machine, ra) + (uint64_t)simm,
                  2, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_STHU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)simm;
        ppc_write(machine, ea, 2, ppc_reg(machine, rt));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_STD:
        ppc_write(machine, ppc_reg_or_zero(machine, ra) + (uint64_t)ds,
                  8, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_STDU: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)ds;
        ppc_write(machine, ea, 8, ppc_reg(machine, rt));
        ppc_set_reg(machine, ra, ea);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_STQ: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)ds;
        uint64_t tag;
        if (rt & 1) {
            ppc_trap(machine, "stq at 0x%llx: odd quad register r%d "
                     "(ISA p.48)", (unsigned long long)machine->pc, rt);
        }
        if (ea & 0x0F) {
            ppc_trap(machine, "stq at 0x%llx: misaligned address 0x%llx "
                     "(ISA p.43)", (unsigned long long)machine->pc,
                     (unsigned long long)ea);
        }
        if (xer_unknown(machine, 43)) {
            ppc_trap(machine, "stq at 0x%llx: the TAG bit it installs "
                     "(XER[43]) is unknown",
                     (unsigned long long)machine->pc);
        }
        tag = machine->xer_tag ? 0x8000000000000000ull : 0;
        ppc_write(machine, ea, 8, ppc_reg(machine, rt));
        ppc_write(machine, ea + 8, 8, ppc_reg(machine, (rt + 1) & 31));
        ppc_set_tag(machine, ea, tag);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_STMD: {
        uint64_t ea = ppc_reg_or_zero(machine, ra) + (uint64_t)ds;
        int r;
        for (r = rt; r < 32; r++) {
            ppc_write(machine, ea + (uint64_t)(r - rt) * 8, 8,
                      ppc_reg(machine, r));
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_STDX:
        ppc_write(machine, ppc_reg_or_zero(machine, ra)
                  + ppc_reg(machine, rb), 8, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_STWX:
        ppc_write(machine, ppc_reg_or_zero(machine, ra)
                  + ppc_reg(machine, rb), 4, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_STBX:
        ppc_write(machine, ppc_reg_or_zero(machine, ra)
                  + ppc_reg(machine, rb), 1, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_STHX:
        ppc_write(machine, ppc_reg_or_zero(machine, ra)
                  + ppc_reg(machine, rb), 2, ppc_reg(machine, rt));
        machine->pc = next_pc;
        return;
    case PPC_OP_CMPLWI:
        set_cr_field(machine, (int)((word >> 23) & 7), ppc_reg(machine, ra),
                     uimm, 0);
        machine->pc = next_pc;
        return;
    case PPC_OP_CMPWI:
        set_cr_field(machine, (int)((word >> 23) & 7), ppc_reg(machine, ra),
                     (uint64_t)simm, 1);
        machine->pc = next_pc;
        return;
    case PPC_OP_CMP:
        set_cr_field(machine, (int)((word >> 23) & 7), ppc_reg(machine, ra),
                     ppc_reg(machine, rb), 1);
        machine->pc = next_pc;
        return;
    case PPC_OP_CMPL:
        set_cr_field(machine, (int)((word >> 23) & 7), ppc_reg(machine, ra),
                     ppc_reg(machine, rb), 0);
        machine->pc = next_pc;
        return;
    case PPC_OP_SLDI: {
        int sh = (int)((((word >> 1) & 1) << 5) | ((word >> 11) & 31));
        ppc_set_reg(machine, ra, ppc_reg(machine, rt) << sh);
        if (w1) {
            set_cr_field(machine, 0, ppc_reg(machine, ra), 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_RLDICL:
    case PPC_OP_RLDICR:
    case PPC_OP_RLDIC:
    case PPC_OP_RLDIMI: {
        int sh = (int)((((word >> 1) & 1) << 5) | ((word >> 11) & 31));
        int mb = (int)((((word >> 5) & 1) << 5) | ((word >> 6) & 31));
        uint64_t v = rotl64(ppc_reg(machine, rt), sh);
        uint64_t mask;
        if (insn->mnem_id == PPC_OP_RLDIMI) {
            int hi = (63 - sh) % 64;
            int b = mb % 64;
            uint64_t old = ppc_reg(machine, ra);
            mask = 0;
            for (;;) {
                mask |= 1ull << (63 - b);
                if (b == hi) {
                    break;
                }
                b = (b + 1) % 64;
            }
            ppc_set_reg(machine, ra, (old & ~mask & PPC_MASK64)
                        | (v & mask));
            if (w1) {
                set_cr_field(machine, 0, ppc_reg(machine, ra), 0, 1);
            }
            machine->pc = next_pc;
            return;
        }
        if (insn->mnem_id == PPC_OP_RLDICR) {
            mask = (PPC_MASK64 << (63 - mb)) & PPC_MASK64;
        } else {
            mask = mb ? (PPC_MASK64 >> mb) : PPC_MASK64;
        }
        ppc_set_reg(machine, ra, v & mask);
        if (w1) {
            set_cr_field(machine, 0, ppc_reg(machine, ra), 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_RLWINM:
    case PPC_OP_RLWIMI:
    case PPC_OP_CLR: {
        int sh = (int)((word >> 11) & 31);
        int mb = (int)((word >> 6) & 31);
        int me = (int)((word >> 1) & 31);
        uint64_t r = rotl32_replicated(ppc_reg(machine, rt), sh);
        uint64_t mask = mask64(mb + 32, me + 32);
        if (insn->mnem_id != PPC_OP_RLWIMI) {
            ppc_set_reg(machine, ra, r & mask);
        } else {
            ppc_set_reg(machine, ra, (r & mask)
                        | (ppc_reg(machine, ra) & ~mask & PPC_MASK64));
        }
        if (w1) {
            set_cr_field(machine, 0, ppc_reg(machine, ra), 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_OR:
    case PPC_OP_MR: {
        uint64_t val = ppc_reg(machine, rt) | ppc_reg(machine, rb);
        ppc_set_reg(machine, ra, val);
        if (w1) {
            set_cr_field(machine, 0, val, 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_AND: {
        uint64_t val = ppc_reg(machine, rt) & ppc_reg(machine, rb);
        ppc_set_reg(machine, ra, val);
        if (w1) {
            set_cr_field(machine, 0, val, 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_XOR: {
        uint64_t val = ppc_reg(machine, rt) ^ ppc_reg(machine, rb);
        ppc_set_reg(machine, ra, val);
        if (w1) {
            set_cr_field(machine, 0, val, 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_ADD:
    case PPC_OP_ADDO: {
        uint64_t a = ppc_reg_or_zero(machine, ra);
        uint64_t b = ppc_reg(machine, rb);
        uint64_t total = (a + b) & PPC_MASK64;
        ppc_set_reg(machine, rt, total);
        if (insn->mnem_id == PPC_OP_ADDO) {
            set_ov(machine, (int)(((a ^ total) & (b ^ total)) >> 63));
        }
        if (w1) {
            set_cr_field(machine, 0, total, 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_MULHD:
    case PPC_OP_MULHDU:
    case PPC_OP_MULHW:
    case PPC_OP_MULHWU: {
        uint64_t a = ppc_reg(machine, ra);
        uint64_t b = ppc_reg(machine, rb);
        uint64_t res;
        if (insn->mnem_id == PPC_OP_MULHD) {
            __int128 p = (__int128)(int64_t)a * (__int128)(int64_t)b;
            res = (uint64_t)((unsigned __int128)p >> 64);
        } else if (insn->mnem_id == PPC_OP_MULHDU) {
            unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b;
            res = (uint64_t)(p >> 64);
        } else if (insn->mnem_id == PPC_OP_MULHW) {
            int64_t p = (int64_t)(int32_t)(uint32_t)a * (int64_t)(int32_t)(uint32_t)b;
            res = (uint64_t)(uint32_t)((uint64_t)p >> 32);
        } else {
            uint64_t p = (uint64_t)(uint32_t)a * (uint64_t)(uint32_t)b;
            res = (uint64_t)(uint32_t)(p >> 32);
        }
        ppc_set_reg(machine, rt, res);
        if (w1) {
            set_cr_field(machine, 0, ppc_reg(machine, rt), 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_MULLI:
        ppc_set_reg(machine, rt, (uint64_t)((int64_t)ppc_reg(machine, ra)
                                            * (int64_t)simm));
        machine->pc = next_pc;
        return;
    case PPC_OP_MULLD:
    case PPC_OP_MULLDO: {
        uint64_t ua = ppc_reg(machine, ra);
        uint64_t ub = ppc_reg(machine, rb);
        int negative = (int)((ua >> 63) ^ (ub >> 63));
        uint64_t ma = (ua >> 63) ? (0 - ua) : ua;
        uint64_t mb = (ub >> 63) ? (0 - ub) : ub;
        uint64_t low;
        uint64_t high;
        uint64_t res;
        mul_u64(ma, mb, &low, &high);
        res = negative ? (0 - low) : low;
        ppc_set_reg(machine, rt, res);
        if (insn->mnem_id == PPC_OP_MULLDO) {
            int overflow;
            if (negative) {
                overflow = high != 0 || low > 0x8000000000000000ull;
            } else {
                overflow = high != 0 || low > 0x7fffffffffffffffull;
            }
            set_ov(machine, overflow);
        }
        if (w1) {
            set_cr_field(machine, 0, res, 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_ADDC: {
        uint64_t a = ppc_reg(machine, ra);
        uint64_t b = ppc_reg(machine, rb);
        uint64_t ua = machine->partial[ra];
        uint64_t ub = machine->partial[rb];
        uint64_t total = a + b;
        if (ua || ub) {
            int decided = 0;
            int dec_ca = -1;
            int dec_ds = -1;
            uint16_t dec_ncarry = 0;
            if ((ua != 0) != (ub != 0)) {
                int preg = ua ? ra : rb;
                uint64_t known = ua ? b : a;
                if (addc_nibble_decide(sysconst_matching(machine, preg),
                                       known, &dec_ca, &dec_ds,
                                       &dec_ncarry) == 0) {
                    decided = 1;
                }
            }
            addc_partial(machine, rt, a, b, ua, ub, total);
            /* When every nibble carry-out is decided, publish DS and CA.
             * Otherwise addc_partial's honest unknown DS/CA stay. */
            if (decided) {
                machine->ca = (int8_t)dec_ca;
                machine->ds = (int8_t)dec_ds;
                machine->nibble_carry = dec_ncarry;
                machine->nibble_carry_unknown = 0;
            } else {
                machine->nibble_carry_unknown = 0xFFFFu;
            }
            machine->pc = next_pc;
            return;
        }
        machine->oc = (int8_t)offset_carry(a, b);
        machine->nibble_carry = compute_nibble_carries(a, b, 0u);
        machine->nibble_carry_unknown = 0;
        machine->ds = machine->nibble_carry != 0 ? 1 : 0;
        ppc_set_reg(machine, rt, total);
        machine->ca = (total < a) ? 1 : 0;
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_CMPPTR: {
        int crfd = (int)((word >> 23) & 7);
        uint64_t a = ppc_reg(machine, ra);
        uint64_t b = ppc_reg(machine, rb);
        set_cr_field(machine, crfd, a, b, 0);
        machine->cr[crfd] = (uint8_t)((machine->cr[crfd] & ~1u)
                        | (((a ^ b) >> 24) != 0 ? 1u : 0u));
        machine->cr_so_unknown &= (uint16_t)~(1u << crfd);
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_DIVDO:
    case PPC_OP_DIVDO_DOT: {
        uint64_t amask = machine->partial[ra];
        uint64_t bmask = machine->partial[rb];
        int64_t a = (int64_t)ppc_reg(machine, ra);
        int64_t b = (int64_t)ppc_reg(machine, rb);
        int record = insn->mnem_id == PPC_OP_DIVDO_DOT;
        if (amask != 0 || bmask != 0) {
            ppc_set_reg(machine, rt, 0);
            machine->partial[rt] = PPC_MASK64;
            divdo_apply_ov(machine, (uint64_t)a, amask, (uint64_t)b, bmask);
            if (record) {
                machine->cr_unknown |= (uint16_t)(1u << 0);
            }
            machine->pc = next_pc;
            return;
        }
        if (b == 0 || (a == INT64_MIN && b == -1)) {
            /* ISA: the quotient is undefined and OV is set. */
            ppc_set_reg(machine, rt, 0);
            machine->partial[rt] = PPC_MASK64;
            set_ov(machine, 1);
            if (record) {
                machine->cr_unknown |= (uint16_t)(1u << 0);
            }
            machine->pc = next_pc;
            return;
        }
        {
            int64_t quotient = a / b;
            ppc_set_reg(machine, rt, (uint64_t)quotient);
            set_ov(machine, 0);
            if (record) {
                set_cr_field(machine, 0, (uint64_t)quotient, 0, 1);
            }
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_SUBF:
    case PPC_OP_SUBFO: {
        uint64_t a = ppc_reg(machine, ra);
        uint64_t b = ppc_reg(machine, rb);
        uint64_t diff = (b - a) & PPC_MASK64;
        ppc_set_reg(machine, rt, diff);
        if (insn->mnem_id == PPC_OP_SUBFO) {
            set_ov(machine, (int)(((a ^ b) & (b ^ diff)) >> 63));
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_SUBFC:
    case PPC_OP_SUBFC_DOT:
    case PPC_OP_SUBFCO:
    case PPC_OP_SUBFCO_DOT: {
        uint64_t a = ppc_reg(machine, ra);
        uint64_t b = ppc_reg(machine, rb);
        uint64_t diff = (b - a) & PPC_MASK64;
        ppc_set_reg(machine, rt, diff);
        machine->ca = (b >= a) ? 1 : 0;
        machine->nibble_carry = compute_nibble_carries(~a, b, 1u);
        machine->nibble_carry_unknown = 0;
        xer_unknown_clear(machine, 34);
        if (insn->mnem_id == PPC_OP_SUBFCO
                || insn->mnem_id == PPC_OP_SUBFCO_DOT) {
            set_ov(machine, (int)(((a ^ b) & (b ^ diff)) >> 63));
        }
        if (insn->mnem_id == PPC_OP_SUBFC_DOT
                || insn->mnem_id == PPC_OP_SUBFCO_DOT) {
            set_cr_field(machine, 0, diff, 0, 1);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_SRADI:
    case PPC_OP_SRADI_DOT: {
        int sh = (int)((((word >> 1) & 1u) << 5) | ((word >> 11) & 31u));
        uint64_t value = ppc_reg(machine, rt);
        uint64_t mask = machine->partial[rt];
        uint64_t result = sh >= 64
                        ? ((value & (1ull << 63)) ? PPC_MASK64 : 0)
                        : (uint64_t)((int64_t)value >> sh);
        uint64_t out_mask = sradi_unknown_mask(mask, sh);
        uint64_t out_bits = sh >= 64 ? PPC_MASK64
                          : sh == 0 ? 0 : ((1ull << sh) - 1);
        ppc_set_reg(machine, ra, result);
        machine->partial[ra] = out_mask;
        /* CA: negative source and at least one 1-bit shifted out. */
        if (sh == 0) {
            machine->ca = 0;
            xer_unknown_clear(machine, 34);
        } else if ((mask & (out_bits | (1ull << 63))) != 0) {
            machine->ca = -1;
            xer_unknown_add(machine, 34);
        } else {
            int negative = (int)(value >> 63);
            int any = (value & out_bits) != 0;
            machine->ca = (negative && any) ? 1 : 0;
            xer_unknown_clear(machine, 34);
        }
        if (insn->mnem_id == PPC_OP_SRADI_DOT) {
            if (out_mask != 0) {
                machine->cr_unknown |= (uint16_t)(1u << 0);
            } else {
                set_cr_field(machine, 0, result, 0, 1);
            }
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_SLW:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt)
                    << (ppc_reg(machine, rb) & 63));
        machine->pc = next_pc;
        return;
    case PPC_OP_SRW:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt)
                    >> (ppc_reg(machine, rb) & 63));
        machine->pc = next_pc;
        return;
    case PPC_OP_SLD:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt)
                    << (ppc_reg(machine, rb) & 63));
        machine->pc = next_pc;
        return;
    case PPC_OP_SRD:
        ppc_set_reg(machine, ra, ppc_reg(machine, rt)
                    >> (ppc_reg(machine, rb) & 63));
        machine->pc = next_pc;
        return;
    case PPC_OP_EXTSW:
        ppc_set_reg(machine, ra, sext_u(ppc_reg(machine, rt) & 0xffffffffu,
                                        32));
        machine->pc = next_pc;
        return;
    case PPC_OP_EXTSB:
        ppc_set_reg(machine, ra, sext_u(ppc_reg(machine, rt) & 0xffu, 8));
        machine->pc = next_pc;
        return;
    case PPC_OP_EXTSH:
        ppc_set_reg(machine, ra, sext_u(ppc_reg(machine, rt) & 0xffffu, 16));
        machine->pc = next_pc;
        return;
    case PPC_OP_MFLR:
        ppc_set_reg(machine, rt, machine->lr);
        machine->pc = next_pc;
        return;
    case PPC_OP_MTLR:
        machine->lr = ppc_reg(machine, rt);
        machine->pc = next_pc;
        return;
    case PPC_OP_MFCTR:
        ppc_set_reg(machine, rt, machine->ctr);
        machine->pc = next_pc;
        return;
    case PPC_OP_MTCTR:
        machine->ctr = ppc_reg(machine, rt);
        machine->pc = next_pc;
        return;
    case PPC_OP_MFSPR: {
        uint32_t spr = ((word >> 16) & 0x1Fu) | ((word >> 6) & 0x3E0u);
        if (spr == 8) {
            ppc_set_reg(machine, rt, machine->lr);
        } else if (spr == 9) {
            ppc_set_reg(machine, rt, machine->ctr);
        } else {
            ppc_set_reg(machine, rt, 0);
            machine->partial[rt] = PPC_MASK64;
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_MTSPR: {
        uint32_t spr = ((word >> 16) & 0x1Fu) | ((word >> 6) & 0x3E0u);
        if (spr == 8) {
            machine->lr = ppc_reg(machine, rt);
        } else if (spr == 9) {
            machine->ctr = ppc_reg(machine, rt);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_TD:
    case PPC_OP_TW:
        machine->pc = next_pc;
        return;
    case PPC_OP_TDI: {
        uint64_t to = (uint64_t)rt;
        uint64_t a = ppc_reg(machine, ra);
        uint64_t b = (uint64_t)simm;
        int64_t sa = (int64_t)a;
        int64_t sb = (int64_t)b;
        if (((to & 16) && sa < sb) || ((to & 8) && sa > sb)
                || ((to & 4) && a == b) || ((to & 2) && a < b)
                || ((to & 1) && a > b)) {
            ppc_trap(machine, "tdi trap at 0x%llx: TO=%llu r%d=0x%llx "
                     "imm=%lld", (unsigned long long)machine->pc,
                     (unsigned long long)to, ra, (unsigned long long)a,
                     (long long)simm);
        }
        machine->pc = next_pc;
        return;
    }
    case PPC_OP_B:
    case PPC_OP_BL:
        if (w1) {
            machine->lr = next_pc;
        }
        branch_to(machine, insn);
        return;
    case PPC_OP_BC:
    case PPC_OP_BCL:
    case PPC_OP_BT:
    case PPC_OP_BTL:
    case PPC_OP_BF:
    case PPC_OP_BFL:
    case PPC_OP_BDNZ:
    case PPC_OP_BDNZL:
    case PPC_OP_BDZ:
    case PPC_OP_BDZL: {
        unsigned bo = (word >> 21) & 31;
        unsigned bi = (word >> 16) & 31;
        if (cond_ok(machine, bo, bi)) {
            if (w1) {
                machine->lr = next_pc;
            }
            branch_to(machine, insn);
        } else {
            machine->pc = next_pc;
        }
        return;
    }
    case PPC_OP_BLR:
    case PPC_OP_BLRL: {
        uint64_t old_lr = machine->lr;
        if (insn->mnem_id == PPC_OP_BLRL) {
            machine->lr = next_pc;
        }
        machine->pc = old_lr;
        return;
    }
    case PPC_OP_BCCTR:
    case PPC_OP_BCCTRL: {
        unsigned bo = (word >> 21) & 31;
        unsigned bi = (word >> 16) & 31;
        if (cond_ok(machine, bo, bi)) {
            if (w1) {
                machine->lr = next_pc;
            }
            machine->pc = machine->ctr;
        } else {
            machine->pc = next_pc;
        }
        return;
    }
    case PPC_OP_SC:
        ppc_trap(machine, "sc at 0x%llx (not modeled)",
                 (unsigned long long)machine->pc);
    case PPC_OP_SCV:
        ppc_trap(machine, "scv at 0x%llx (not modeled)",
                 (unsigned long long)machine->pc);
    default:
        break;
    }
    {
        const char *text = insn->text;
        PpcInsn full;
        if (text[0] == '\0') {
            ppc_decode(machine->pc, insn->word, &full);
            text = full.text;
        }
        ppc_trap(machine, "unimplemented instruction at 0x%llx: %s",
                 (unsigned long long)machine->pc, text);
    }
}

/* ------------------------------------------------------------------ */
/* Stub lookup, stop helpers, step and run                            */
/* ------------------------------------------------------------------ */

static void rebuild_stub_index(PpcMachine *machine)
{
    size_t i;
    uint64_t min_site = UINT64_MAX;
    uint64_t max_site = 0;

    memset(machine->stub_hash, 0, sizeof(machine->stub_hash));
    for (i = 0; i < machine->n_stubs; i++) {
        uint64_t site = machine->stubs[i].site;
        if (site < min_site) {
            min_site = site;
        }
        if (site > max_site) {
            max_site = site;
        }
        if (machine->n_stubs < 96u) {
            size_t slot = (size_t)(((site >> 2) ^ (site >> 11)) & 127u);
            while (machine->stub_hash[slot] != 0) {
                slot = (slot + 1u) & 127u;
            }
            machine->stub_hash[slot] = (uint16_t)(i + 1u);
        }
    }
    machine->stub_min_site = min_site;
    machine->stub_max_site = max_site;
    machine->stub_hash_src = machine->stubs;
    machine->stub_hash_n = machine->n_stubs;
    machine->stub_hash_ready = 1;
}

const PpcStub *ppc_stub_at(const PpcMachine *machine, uint64_t pc)
{
    size_t i;
    if (machine->n_stubs == 0) {
        return NULL;
    }
    if (!machine->stub_hash_ready
            || machine->stub_hash_src != machine->stubs
            || machine->stub_hash_n != machine->n_stubs) {
        rebuild_stub_index((PpcMachine *)machine);
    }
    if (pc < machine->stub_min_site || pc > machine->stub_max_site) {
        return NULL;
    }
    if (machine->n_stubs < 96u) {
        size_t slot = (size_t)(((pc >> 2) ^ (pc >> 11)) & 127u);
        while (machine->stub_hash[slot] != 0) {
            size_t idx = (size_t)machine->stub_hash[slot] - 1u;
            if (machine->stubs[idx].site == pc) {
                return &machine->stubs[idx];
            }
            slot = (slot + 1u) & 127u;
        }
        return NULL;
    }
    for (i = 0; i < machine->n_stubs; i++) {
        if (machine->stubs[i].site == pc) {
            return &machine->stubs[i];
        }
    }
    return NULL;
}

static _Noreturn void stop_with(PpcMachine *machine, int kind,
                                const char *fmt, va_list args)
{
    vsnprintf(machine->stop_msg, sizeof(machine->stop_msg), fmt, args);
    machine->stop_kind = kind;
    if (kind == 1) {
        snprintf(machine->halt_reason, sizeof(machine->halt_reason),
                 "trap: %s", machine->stop_msg);
    } else {
        snprintf(machine->halt_reason, sizeof(machine->halt_reason),
                 "%s", machine->stop_msg);
    }
    if (machine->guest_store) {
        size_t i;
        for (i = 0; i < machine->gs_written.count; i++) {
            ppc_gs_flag_clear(machine, machine->gs_written.items[i]);
        }
        machine->gs_written.count = 0;
        machine->guest_store = 0;
    }
    longjmp(machine->jump, 1);
}

_Noreturn void ppc_trap(PpcMachine *machine, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    stop_with(machine, 1, fmt, args);
    va_end(args);
    abort();
}

_Noreturn void ppc_boundary_stop(PpcMachine *machine, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    stop_with(machine, 2, fmt, args);
    va_end(args);
    abort();
}

_Noreturn void ppc_check_failure(PpcMachine *machine, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    stop_with(machine, 3, fmt, args);
    va_end(args);
    abort();
}

static void commit_guest_store(PpcMachine *machine)
{
    size_t i;
    for (i = 0; i < machine->gs_written.count; i++) {
        uint64_t addr = machine->gs_written.items[i];
        if (ppc_gs_flag(machine, addr)) {
            ppc_mem_protect_clear_range(machine, addr, 1);
        }
    }
}

static void clear_guest_store(PpcMachine *machine)
{
    size_t i;
    for (i = 0; i < machine->gs_written.count; i++) {
        ppc_gs_flag_clear(machine, machine->gs_written.items[i]);
    }
    machine->gs_written.count = 0;
    machine->guest_store = 0;
}

#define PPC_DECODE_CACHE_SIZE 1024u
#define PPC_DECODE_CACHE_MASK (PPC_DECODE_CACHE_SIZE - 1u)

typedef struct {
    uint64_t addr;
    uint32_t word;
    PpcInsn insn;
} PpcDecodeCacheEntry;

void ppc_step(PpcMachine *machine)
{
    const PpcStub *stub;
    uint64_t word_value;
    uint32_t word;
    PpcInsn insn;
    GuardResult guard;
    int store;
    int completed = 0;

    if (machine->pc == PPC_SENTINEL) {
        machine->halted = 1;
        snprintf(machine->halt_reason, sizeof(machine->halt_reason),
                 "return sentinel");
        return;
    }
    machine->n_calls = 0;
    if (machine->trace_begin != NULL) {
        machine->trace_begin(machine->trace_context);
    }
    stub = ppc_stub_at(machine, machine->pc);
    if (stub != NULL) {
        counter_add(machine->stub_counts, &machine->n_stub_counts,
                    sizeof(machine->stub_counts)
                    / sizeof(machine->stub_counts[0]), stub->name);
        ppc_run_stub(machine, stub);
        if (machine->trace_end != NULL) {
            machine->trace_end(machine->trace_context);
        }
        machine->steps++;
        return;
    }
    ppc_read(machine, machine->pc, 4, &word_value);
    word = (uint32_t)word_value;
    if (machine->trace_begin != NULL) {
        ppc_decode(machine->pc, word, &insn);
    } else if (machine->decode_cache != NULL) {
        PpcDecodeCacheEntry *cache =
            (PpcDecodeCacheEntry *)machine->decode_cache;
        PpcDecodeCacheEntry *entry =
            &cache[(machine->pc >> 2) & PPC_DECODE_CACHE_MASK];
        if (entry->addr == machine->pc && entry->word == word
                && entry->insn.mnemonic != NULL) {
            insn = entry->insn;
        } else {
            ppc_decode_exec(machine->pc, word, &insn);
            entry->addr = machine->pc;
            entry->word = word;
            entry->insn = insn;
        }
    } else {
        ppc_decode_exec(machine->pc, word, &insn);
    }
    opcode_count_add(machine, &insn);
    if (insn.step_flags & PPC_STEP_UNKNOWN) {
        machine->unknown_count++;
    }
    if (insn.step_flags & PPC_STEP_BRANCH) {
        machine->branch_count++;
    } else if (insn.step_flags & PPC_STEP_STORE) {
        machine->store_count++;
    } else if (insn.step_flags & PPC_STEP_LOAD) {
        machine->load_count++;
    }
    store = (insn.step_flags & PPC_STEP_STORE) != 0;
    if (store) {
        machine->guest_store = 1;
    }
    if (has_partial(machine) || machine->unknown_mem_count != 0
            || machine->unknown_tags_count != 0
            || (machine->xer_unknown != 0
                && insn.mnem_id == PPC_OP_STQ)) {
        guard = partial_guard(machine, &insn);
        if (guard.kind != GUARD_DONE) {
            execute(machine, &insn);
        }
        if (guard.kind == GUARD_MEM) {
            size_t k;
            for (k = 0; k < guard.size; k++) {
                if ((guard.store_mask >> (8 * (guard.size - 1 - k))) & 0xFF) {
                    ppc_mem_unknown_add(machine, guard.ea + k);
                }
            }
        } else if (guard.kind == GUARD_REG && guard.mask != 0) {
            machine->partial[guard.reg] = guard.mask;
            if ((insn.word & 1) && insn.mnem_id == PPC_OP_RLDICL) {
                machine->cr_unknown |= 1u;
            }
        }
        completed = 1;
    } else {
        execute(machine, &insn);
        completed = 1;
    }
    if (store) {
        if (completed) {
            commit_guest_store(machine);
        }
        clear_guest_store(machine);
    }
    if (machine->trace_end != NULL) {
        machine->trace_end(machine->trace_context);
    }
    machine->steps++;
}

int ppc_run(PpcMachine *machine, uint64_t max_steps)
{
    machine->stop_kind = 0;
    machine->stop_msg[0] = '\0';
    machine->step_limit = max_steps;
    if (machine->trace_begin == NULL && machine->decode_cache == NULL) {
        machine->decode_cache = xcalloc(PPC_DECODE_CACHE_SIZE,
                                        sizeof(PpcDecodeCacheEntry));
    }
    if (machine->n_rules != 0) {
        if (!machine->rules_prepared
                || strcmp(machine->rules_config, machine->config) != 0) {
            char error[256];
            if (ppc_rules_prepare(machine, error, sizeof(error)) != 0) {
                machine->stop_kind = 3;
                snprintf(machine->stop_msg, sizeof(machine->stop_msg), "%s",
                         error);
                return machine->stop_kind;
            }
        }
        ppc_rules_reset(machine);
    }
    if (setjmp(machine->jump) != 0) {
        return machine->stop_kind;
    }
    while (!machine->halted && machine->steps < machine->step_limit) {
        ppc_step(machine);
    }
    if (!machine->halted) {
        snprintf(machine->halt_reason, sizeof(machine->halt_reason),
                 "step limit (%llu) reached at 0x%llx",
                 (unsigned long long)machine->step_limit,
                 (unsigned long long)machine->pc);
    }
    return 0;
}
