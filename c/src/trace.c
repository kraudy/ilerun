#include "ppc_trace.h"

#include "trace_alloc_hooks.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef PpcTraceBuffer Buffer;

#ifndef TRACE_CHUNK_SIZE
#define TRACE_CHUNK_SIZE (64u * 1024u)
#else
#if TRACE_CHUNK_SIZE < 1
#error "TRACE_CHUNK_SIZE must be positive"
#endif
#endif

#ifdef PPC_TRACE_PROFILE
#include <time.h>

/* Test-only stage timers (task 107).  Every bucket is exclusive except the
 * *_total buckets (capture, step_end, write), which contain their named
 * sub-stages; the report subtracts those to show an exclusive json_emit. */
enum {
    PROF_CAPTURE = 0,
    PROF_CAPTURE_SNAPSHOT,
    PROF_CAPTURE_LOOKUP,
    PROF_STEP,
    PROF_MEM_WRITES,
    PROF_SET_DELTA,
    PROF_SKIP_SYNC,
    PROF_COMBINE,
    PROF_INIT,
    PROF_FREE,
    PROF_WRITE,
    PROF_WRITE_SERIALIZE,
    PROF_WRITE_IO,
    PROF_COUNT
};

typedef struct {
    unsigned long long calls;
    double seconds;
    unsigned long long scan_bytes;
    unsigned long long copy_bytes;
    unsigned long long out_bytes;
    unsigned long long alloc_calls;
    unsigned long long alloc_bytes;
    unsigned long long live_peak;
} TraceProfStage;

typedef struct {
    double start;
    unsigned long long alloc_calls;
    unsigned long long alloc_bytes;
} ProfMark;

static TraceProfStage prof_stages[PROF_COUNT];
static unsigned long long prof_pending_scan;
static unsigned long long prof_process_peak_live;

static const char *const prof_stage_names[PROF_COUNT] = {
    "capture", "capture_snapshot", "capture_lookup", "step_end",
    "mem_writes", "set_delta", "skip_sync", "combine",
    "init", "free", "write", "write_serialize", "write_io"
};

#ifdef PPC_TRACE_PROFILE_ALLOC
void prof_alloc_now(unsigned long long *calls, unsigned long long *requested,
                    unsigned long long *live, unsigned long long *peak);
#endif

static double prof_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void prof_begin(ProfMark *mark)
{
    mark->start = prof_now();
#ifdef PPC_TRACE_PROFILE_ALLOC
    unsigned long long live = 0;
    unsigned long long peak = 0;
    prof_alloc_now(&mark->alloc_calls, &mark->alloc_bytes, &live, &peak);
    if (peak > prof_process_peak_live) {
        prof_process_peak_live = peak;
    }
#else
    mark->alloc_calls = 0;
    mark->alloc_bytes = 0;
#endif
    prof_pending_scan = 0;
}

static ProfMark prof_begin_mark(void)
{
    ProfMark mark;
    prof_begin(&mark);
    return mark;
}

static void prof_add(int stage, const ProfMark *mark, unsigned long long scan,
                     unsigned long long copy, unsigned long long out)
{
    TraceProfStage *bucket = &prof_stages[stage];
    bucket->calls++;
    bucket->seconds += prof_now() - mark->start;
    bucket->scan_bytes += scan + prof_pending_scan;
    bucket->copy_bytes += copy;
    bucket->out_bytes += out;
#ifdef PPC_TRACE_PROFILE_ALLOC
    {
        unsigned long long calls = 0;
        unsigned long long requested = 0;
        unsigned long long live = 0;
        unsigned long long peak = 0;
        prof_alloc_now(&calls, &requested, &live, &peak);
        bucket->alloc_calls += calls - mark->alloc_calls;
        bucket->alloc_bytes += requested - mark->alloc_bytes;
        if (peak > prof_process_peak_live) {
            prof_process_peak_live = peak;
        }
        if (live > bucket->live_peak) {
            bucket->live_peak = live;
        }
    }
#endif
    prof_pending_scan = 0;
}

/* Byte-scan accounting for the collect_* helpers: the enclosing mark (init,
 * skip_sync, or a set_delta block) consumes the total. */
static void prof_note_scan(unsigned long long bytes)
{
    prof_pending_scan += bytes;
}

void ppc_trace_profile_report(void)
{
    int i;
    TraceProfStage json = prof_stages[PROF_STEP];
    static const int step_children[] = {
        PROF_MEM_WRITES, PROF_SET_DELTA, PROF_SKIP_SYNC, PROF_COMBINE
    };
    double sub_seconds = 0.0;
    unsigned long long sub_scan = 0;
    unsigned long long sub_copy = 0;
    unsigned long long sub_out = 0;
    size_t k;

    for (k = 0; k < sizeof(step_children) / sizeof(step_children[0]); k++) {
        const TraceProfStage *stage = &prof_stages[step_children[k]];
        sub_seconds += stage->seconds;
        sub_scan += stage->scan_bytes;
        sub_copy += stage->copy_bytes;
        sub_out += stage->out_bytes;
    }
    for (i = 0; i < PROF_COUNT; i++) {
        const TraceProfStage *stage = &prof_stages[i];
        fprintf(stderr,
                "trace-prof stage=%s calls=%llu seconds=%.9f "
                "scan_bytes=%llu copy_bytes=%llu out_bytes=%llu "
                "alloc_calls=%llu alloc_bytes=%llu live_peak=%llu\n",
                prof_stage_names[i], stage->calls, stage->seconds,
                stage->scan_bytes, stage->copy_bytes, stage->out_bytes,
                stage->alloc_calls, stage->alloc_bytes, stage->live_peak);
    }
    json.seconds -= sub_seconds;
    json.scan_bytes -= sub_scan;
    json.copy_bytes -= sub_copy;
    json.out_bytes -= sub_out;
    {
        size_t k;
        for (k = 0; k < sizeof(step_children) / sizeof(step_children[0]);
             k++) {
            json.alloc_calls -= prof_stages[step_children[k]].alloc_calls;
            json.alloc_bytes -= prof_stages[step_children[k]].alloc_bytes;
        }
    }
    if (json.seconds < 0.0) {
        json.seconds = 0.0;
    }
    if (json.scan_bytes > (1ull << 62)) {
        json.scan_bytes = 0;
    }
    if (json.copy_bytes > (1ull << 62)) {
        json.copy_bytes = 0;
    }
    if (json.out_bytes > (1ull << 62)) {
        json.out_bytes = 0;
    }
    fprintf(stderr,
            "trace-prof stage=json_emit calls=%llu seconds=%.9f "
            "scan_bytes=%llu copy_bytes=%llu out_bytes=%llu "
            "alloc_calls=%llu alloc_bytes=%llu live_peak=%llu\n",
            json.calls, json.seconds, json.scan_bytes, json.copy_bytes,
            json.out_bytes, json.alloc_calls, json.alloc_bytes,
            json.live_peak);
    fprintf(stderr, "trace-prof process_peak_live=%llu\n",
            prof_process_peak_live);
}
#endif /* PPC_TRACE_PROFILE */

#ifdef PPC_TRACE_TESTING
long ppc_trace_test_alloc_calls;
int ppc_trace_test_alloc_fail_after = -1;
unsigned char ppc_trace_test_alloc_sites[PPC_TRACE_ALLOC_SITES];

int ppc_trace_test_alloc_should_fail(int site)
{
    if (ppc_trace_test_alloc_calls < PPC_TRACE_ALLOC_SITES) {
        ppc_trace_test_alloc_sites[ppc_trace_test_alloc_calls] =
            (unsigned char)site;
    }
    ppc_trace_test_alloc_calls++;
    if (ppc_trace_test_alloc_fail_after < 0) {
        return 0;
    }
    if (ppc_trace_test_alloc_fail_after == 0) {
        return 1;
    }
    return --ppc_trace_test_alloc_fail_after == 0;
}
#endif

static void *xmalloc_site(size_t size, int site)
{
    void *ptr;
#ifndef PPC_TRACE_TESTING
    (void)site;
#endif
    if (TRACE_TEST_ALLOC(site)) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    ptr = malloc(size == 0 ? 1 : size);
    if (ptr == NULL) {
        fprintf(stderr, "ppcrun: out of memory\n");
        exit(1);
    }
    return ptr;
}

static void buffer_reserve(Buffer *buffer, size_t extra)
{
    if (buffer->length + extra + 1 > buffer->capacity) {
        size_t next = buffer->capacity ? buffer->capacity * 2 : 1024;
        while (next < buffer->length + extra + 1) {
            next *= 2;
        }
        {
            char *grown;
            if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_BUFFER)) {
                fprintf(stderr, "ppcrun: out of memory\n");
                exit(1);
            }
            grown = realloc(buffer->data, next);
            if (grown == NULL) {
                fprintf(stderr, "ppcrun: out of memory\n");
                exit(1);
            }
            buffer->data = grown;
        }
        buffer->capacity = next;
    }
}

static void buffer_putc(Buffer *buffer, char c)
{
    buffer_reserve(buffer, 1);
    buffer->data[buffer->length++] = c;
}

static void buffer_puts(Buffer *buffer, const char *text)
{
    size_t length = strlen(text);
    buffer_reserve(buffer, length);
    memcpy(buffer->data + buffer->length, text, length);
    buffer->length += length;
}

static void buffer_printf(Buffer *buffer, const char *fmt, ...)
{
    char stack[256];
    va_list args;
    int needed;
    va_start(args, fmt);
    needed = vsnprintf(stack, sizeof(stack), fmt, args);
    va_end(args);
    if (needed < 0) {
        return;
    }
    buffer_reserve(buffer, (size_t)needed);
    if ((size_t)needed < sizeof(stack)) {
        memcpy(buffer->data + buffer->length, stack, (size_t)needed);
    } else {
        va_start(args, fmt);
        vsnprintf(buffer->data + buffer->length, (size_t)needed + 1, fmt,
                  args);
        va_end(args);
    }
    buffer->length += (size_t)needed;
}

static void buffer_json_string(Buffer *buffer, const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    buffer_putc(buffer, '"');
    while (*p) {
        unsigned char c = *p++;
        switch (c) {
        case '"': buffer_puts(buffer, "\\\""); break;
        case '\\': buffer_puts(buffer, "\\\\"); break;
        case '\b': buffer_puts(buffer, "\\b"); break;
        case '\f': buffer_puts(buffer, "\\f"); break;
        case '\n': buffer_puts(buffer, "\\n"); break;
        case '\r': buffer_puts(buffer, "\\r"); break;
        case '\t': buffer_puts(buffer, "\\t"); break;
        default:
            if (c < 0x20) {
                buffer_printf(buffer, "\\u%04x", c);
            } else {
                buffer_putc(buffer, (char)c);
            }
            break;
        }
    }
    buffer_putc(buffer, '"');
}

/* Canonical json.dumps(ensure_ascii=True) escaping for UTF-8 text with an
 * explicit length: embedded NULs are kept and every codepoint >= 0x7F is
 * written as \uXXXX (a surrogate pair above U+FFFF).  Never truncates. */
static void buffer_json_text(Buffer *buffer, const char *text, size_t length)
{
    const unsigned char *p = (const unsigned char *)text;
    size_t i = 0;
    buffer_putc(buffer, '"');
    while (i < length) {
        uint32_t codepoint;
        unsigned char c = p[i++];
        if (c < 0x80) {
            codepoint = c;
        } else if (c < 0xE0 && i < length) {
            codepoint = ((uint32_t)(c & 0x1F) << 6)
                      | (uint32_t)(p[i++] & 0x3F);
        } else if (c < 0xF0 && i + 1 < length) {
            codepoint = ((uint32_t)(c & 0x0F) << 12)
                      | ((uint32_t)(p[i] & 0x3F) << 6)
                      | (uint32_t)(p[i + 1] & 0x3F);
            i += 2;
        } else if (i + 2 < length) {
            codepoint = ((uint32_t)(c & 0x07) << 18)
                      | ((uint32_t)(p[i] & 0x3F) << 12)
                      | ((uint32_t)(p[i + 1] & 0x3F) << 6)
                      | (uint32_t)(p[i + 2] & 0x3F);
            i += 3;
        } else {
            /* Not produced by the cp037 encoder; keep the byte visible. */
            codepoint = c;
        }
        switch (codepoint) {
        case '"': buffer_puts(buffer, "\\\""); break;
        case '\\': buffer_puts(buffer, "\\\\"); break;
        case '\b': buffer_puts(buffer, "\\b"); break;
        case '\f': buffer_puts(buffer, "\\f"); break;
        case '\n': buffer_puts(buffer, "\\n"); break;
        case '\r': buffer_puts(buffer, "\\r"); break;
        case '\t': buffer_puts(buffer, "\\t"); break;
        default:
            if (codepoint < 0x20 || codepoint >= 0x7F) {
                if (codepoint <= 0xFFFF) {
                    buffer_printf(buffer, "\\u%04x", codepoint);
                } else {
                    uint32_t value = codepoint - 0x10000;
                    buffer_printf(buffer, "\\u%04x\\u%04x",
                                  0xD800 | (value >> 10),
                                  0xDC00 | (value & 0x3FF));
                }
            } else {
                buffer_putc(buffer, (char)codepoint);
            }
            break;
        }
    }
    buffer_putc(buffer, '"');
}

/* Append bytes to the completed-step chunks, allocating a new fixed-size
 * chunk only when the last one is full. */
static void steps_append(PpcTrace *trace, const char *data, size_t length)
{
    while (length != 0) {
        Buffer *chunk;
        size_t space;
        size_t take;
        if (trace->n_chunks == 0
                || trace->chunks[trace->n_chunks - 1].length
                   == trace->chunks[trace->n_chunks - 1].capacity) {
            if (trace->n_chunks == trace->chunks_capacity) {
                size_t next = trace->chunks_capacity
                    ? trace->chunks_capacity * 2 : 16;
                Buffer *grown;
                if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_CHUNK_ARRAY)) {
                    fprintf(stderr, "ppcrun: out of memory\n");
                    exit(1);
                }
                grown = realloc(trace->chunks, next * sizeof(Buffer));
                if (grown == NULL) {
                    fprintf(stderr, "ppcrun: out of memory\n");
                    exit(1);
                }
                trace->chunks = grown;
                trace->chunks_capacity = next;
            }
            chunk = &trace->chunks[trace->n_chunks];
            chunk->data = xmalloc_site(TRACE_CHUNK_SIZE,
                                       PPC_TRACE_ALLOC_CHUNK_DATA);
            chunk->length = 0;
            chunk->capacity = TRACE_CHUNK_SIZE;
            trace->n_chunks++;
        }
        chunk = &trace->chunks[trace->n_chunks - 1];
        space = chunk->capacity - chunk->length;
        take = length < space ? length : space;
        memcpy(chunk->data + chunk->length, data, take);
        chunk->length += take;
        data += take;
        length -= take;
    }
}

static void append_address(Buffer *buffer, uint64_t value)
{
    buffer_printf(buffer, "{\"space\":\"emulator\",\"type\":\"address\","
                  "\"value\":\"0x%016llx\"}", (unsigned long long)value);
}

static void append_address_or_sentinel(Buffer *buffer, uint64_t value)
{
    if (value == PPC_SENTINEL) {
        buffer_printf(buffer, "{\"name\":\"return\",\"type\":\"sentinel\","
                      "\"value\":\"0x%016llx\"}",
                      (unsigned long long)value);
    } else {
        append_address(buffer, value);
    }
}

static void append_bits(Buffer *buffer, uint64_t value, uint64_t mask)
{
    buffer_printf(buffer, "{\"type\":\"bits\",\"unknown_mask\":"
                  "\"0x%016llx\",\"value\":\"0x%016llx\",\"width\":64}",
                  (unsigned long long)mask, (unsigned long long)value);
}

static void append_word(Buffer *buffer, uint32_t value)
{
    buffer_printf(buffer, "{\"type\":\"word\",\"value\":\"0x%08x\","
                  "\"width\":32}", value);
}

static void append_range(Buffer *buffer, uint64_t start, uint64_t end)
{
    buffer_puts(buffer, "{\"end\":");
    append_address(buffer, end);
    buffer_puts(buffer, ",\"start\":");
    append_address(buffer, start);
    buffer_putc(buffer, '}');
}

/* The stop object, in canonical key order.  The 1.1 writer adds the phase
 * name between ``pc`` and ``reason``. */
static void append_stop(Buffer *buffer, const PpcTrace *trace, int with_phase)
{
    PpcMachine *machine = trace->machine;
    buffer_puts(buffer, "{\"halted\":");
    buffer_puts(buffer, machine->halted ? "true" : "false");
    buffer_puts(buffer, ",\"pc\":");
    append_address_or_sentinel(buffer, machine->pc);
    if (with_phase) {
        buffer_puts(buffer, ",\"phase\":\"main\"");
    }
    buffer_puts(buffer, ",\"reason\":");
    buffer_json_string(buffer, machine->halt_reason);
    buffer_printf(buffer, ",\"steps\":%llu}",
                  (unsigned long long)machine->steps);
}

static uint64_t list_push_site(PpcU64List *list, uint64_t value, int site)
{
    if (list->count == list->capacity) {
        size_t next = list->capacity ? list->capacity * 2 : 64;
        uint64_t *grown;
#ifndef PPC_TRACE_TESTING
        (void)site;
#endif
        if (TRACE_TEST_ALLOC(site)) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        grown = realloc(list->items, next * sizeof(uint64_t));
        if (grown == NULL) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        list->items = grown;
        list->capacity = next;
    }
    list->items[list->count++] = value;
    return value;
}

static uint64_t list_push(PpcU64List *list, uint64_t value)
{
    return list_push_site(list, value, PPC_TRACE_ALLOC_U64_LIST);
}

static int compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

/* ------------------------------------------------------------------ */
/* Incremental set tracking                                           */
/* ------------------------------------------------------------------ */

static void collect_tags(const PpcMachine *machine, PpcTagList *list);
static void collect_blocks(const uint8_t *flags, size_t blocks,
                           PpcU64List *list);
static void collect_protected(const PpcMachine *machine, PpcU64List *list);
static void append_ranges_from_list(Buffer *buffer, PpcU64List *list);
static void append_address_array(Buffer *buffer, const PpcU64List *list);

/* One row per traced set.  The fallback columns are the policy: stubs.c
 * writes opaque results and unknown tags directly, so those two sets are
 * fully reconciled after every stub step; a fault can end a run after any
 * direct mutation, so every set is fully reconciled once at fault
 * finalization.  All other steps update only the elements machine.c marked
 * dirty since the last processed step. */
typedef enum {
    SET_TAGS = 0,
    SET_UNKNOWN_TAGS,
    SET_OPAQUE,
    SET_PROTECTED,
    SET_COUNT
} SetId;

typedef struct {
    const char *name;
    size_t element_size;    /* bytes per element: 16 for a block, 1 a byte */
    int fallback_on_stub;
    int fallback_on_fault;
    void (*snapshot)(PpcTrace *trace, int full); /* collector */
    void (*emit)(PpcTrace *trace, Buffer *entry); /* existing encoder */
} SetDesc;

static const SetDesc set_descs[SET_COUNT];

static int set_full_scan(const PpcTrace *trace, SetId id)
{
    const SetDesc *desc = &set_descs[id];
    if (trace->is_boundary && desc->fallback_on_stub) {
        return 1;
    }
    if (trace->fault_type[0] != '\0' && desc->fallback_on_fault) {
        return 1;
    }
    return 0;
}

static size_t lower_bound_u64(const PpcU64List *list, uint64_t value)
{
    size_t low = 0;
    size_t high = list->count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (list->items[mid] < value) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    return low;
}

static size_t lower_bound_tag(const PpcTagList *list, uint64_t block)
{
    size_t low = 0;
    size_t high = list->count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (list->items[mid].block < block) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    return low;
}

static int contains_u64(const PpcU64List *list, uint64_t value)
{
    size_t at = lower_bound_u64(list, value);
    return at < list->count && list->items[at] == value;
}

static void u64_reserve(PpcU64List *list, size_t needed)
{
    size_t next;
    if (list->capacity >= needed) {
        return;
    }
    next = list->capacity ? list->capacity : 64;
    while (next < needed) {
        next *= 2;
    }
    {
        uint64_t *grown;
        if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_U64_LIST)) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        grown = realloc(list->items, next * sizeof(uint64_t));
        if (grown == NULL) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        list->items = grown;
    }
    list->capacity = next;
}

static void tag_reserve(PpcTagList *list, size_t needed)
{
    size_t next;
    if (list->capacity >= needed) {
        return;
    }
    next = list->capacity ? list->capacity : 64;
    while (next < needed) {
        next *= 2;
    }
    {
        PpcTagEntry *grown;
        if (TRACE_TEST_ALLOC(PPC_TRACE_ALLOC_TAG_LIST)) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        grown = realloc(list->items, next * sizeof(PpcTagEntry));
        if (grown == NULL) {
            fprintf(stderr, "ppcrun: out of memory\n");
            exit(1);
        }
        list->items = grown;
    }
    list->capacity = next;
}

static void u64_insert_at(PpcU64List *list, size_t at, uint64_t value)
{
    u64_reserve(list, list->count + 1);
    if (at < list->count) {
        memmove(&list->items[at + 1], &list->items[at],
                (list->count - at) * sizeof(uint64_t));
    }
    list->items[at] = value;
    list->count++;
}

static void u64_erase_at(PpcU64List *list, size_t at)
{
    if (at + 1 < list->count) {
        memmove(&list->items[at], &list->items[at + 1],
                (list->count - at - 1) * sizeof(uint64_t));
    }
    list->count--;
}

static void tag_insert_at(PpcTagList *list, size_t at, uint64_t block,
                          uint64_t tag)
{
    tag_reserve(list, list->count + 1);
    if (at < list->count) {
        memmove(&list->items[at + 1], &list->items[at],
                (list->count - at) * sizeof(PpcTagEntry));
    }
    list->items[at].block = block;
    list->items[at].tag = tag;
    list->count++;
}

static void tag_erase_at(PpcTagList *list, size_t at)
{
    if (at + 1 < list->count) {
        memmove(&list->items[at], &list->items[at + 1],
                (list->count - at - 1) * sizeof(PpcTagEntry));
    }
    list->count--;
}

static void copy_u64(PpcU64List *dst, const PpcU64List *src)
{
    u64_reserve(dst, src->count);
    if (src->count != 0) {
        memcpy(dst->items, src->items, src->count * sizeof(uint64_t));
    }
    dst->count = src->count;
}

static void copy_tags(PpcTagList *dst, const PpcTagList *src)
{
    tag_reserve(dst, src->count);
    if (src->count != 0) {
        memcpy(dst->items, src->items, src->count * sizeof(PpcTagEntry));
    }
    dst->count = src->count;
}

static void swap_u64(PpcU64List *left, PpcU64List *right)
{
    PpcU64List temp = *left;
    *left = *right;
    *right = temp;
}

static void swap_tags(PpcTagList *left, PpcTagList *right)
{
    PpcTagList temp = *left;
    *left = *right;
    *right = temp;
}

static void apply_block_flags(PpcU64List *after, const uint8_t *flags,
                              size_t n_blocks, const PpcU64List *dirty)
{
    size_t k;
    for (k = 0; k < dirty->count; k++) {
        size_t index = (size_t)dirty->items[k];
        uint64_t addr;
        size_t at;
        int had;
        int present;
        if (index >= n_blocks) {
            continue;
        }
        addr = (uint64_t)index * 16;
        present = flags[index] != 0;
        at = lower_bound_u64(after, addr);
        had = at < after->count && after->items[at] == addr;
        if (present && !had) {
            u64_insert_at(after, at, addr);
        } else if (!present && had) {
            u64_erase_at(after, at);
        }
    }
}

static void apply_tags(const PpcMachine *machine, PpcTagList *after,
                       const PpcU64List *dirty)
{
    size_t k;
    for (k = 0; k < dirty->count; k++) {
        size_t index = (size_t)dirty->items[k];
        uint64_t block;
        uint64_t value;
        size_t at;
        int had;
        int present;
        if (index >= machine->n_blocks) {
            continue;
        }
        block = (uint64_t)index * 16;
        present = machine->tag_known[index] != 0;
        value = present ? machine->mem_tags[index] : 0;
        at = lower_bound_tag(after, block);
        had = at < after->count && after->items[at].block == block;
        if (present && !had) {
            tag_insert_at(after, at, block, value);
        } else if (!present && had) {
            tag_erase_at(after, at);
        } else if (present) {
            after->items[at].tag = value;
        }
    }
}

static void apply_protected(const PpcMachine *machine, PpcU64List *after,
                            const PpcU64List *dirty)
{
    size_t k;
    for (k = 0; k < dirty->count; k++) {
        size_t chunk = (size_t)dirty->items[k];
        size_t start = chunk * PPC_DIRTY_CHUNK;
        size_t end = start + PPC_DIRTY_CHUNK;
        size_t pos;
        size_t offset;
        if (start >= machine->mem_size) {
            continue;
        }
        if (end > machine->mem_size) {
            end = machine->mem_size;
        }
        pos = lower_bound_u64(after, start);
        while (pos < after->count && after->items[pos] < end) {
            if (!ppc_mem_protected(machine, after->items[pos])) {
                u64_erase_at(after, pos);
            } else {
                pos++;
            }
        }
        offset = start;
        while (offset < end) {
            size_t addr;
            if (!ppc_bitset_any_range(&machine->prot, offset, end - offset)) {
#ifdef PPC_TRACE_PROFILE
                prof_note_scan(end - offset);
#endif
                break;
            }
            addr = ppc_bitset_next(&machine->prot, offset);
#ifdef PPC_TRACE_PROFILE
            prof_note_scan((unsigned long long)(addr - offset) + 1);
#endif
            {
                size_t at = lower_bound_u64(after, addr);
                if (at == after->count || after->items[at] != addr) {
                    u64_insert_at(after, at, addr);
                }
                offset = addr + 1;
            }
        }
    }
}

static void emit_u64_delta(Buffer *entry, const char *added_key,
                           const char *removed_key,
                           const PpcU64List *before, const PpcU64List *after,
                           PpcU64List *added, PpcU64List *removed,
                           int ranges)
{
    size_t i;
    added->count = 0;
    removed->count = 0;
    for (i = 0; i < after->count; i++) {
        if (!contains_u64(before, after->items[i])) {
            list_push(added, after->items[i]);
        }
    }
    for (i = 0; i < before->count; i++) {
        if (!contains_u64(after, before->items[i])) {
            list_push(removed, before->items[i]);
        }
    }
    buffer_puts(entry, added_key);
    if (ranges) {
        append_ranges_from_list(entry, added);
    } else {
        append_address_array(entry, added);
    }
    buffer_puts(entry, removed_key);
    if (ranges) {
        append_ranges_from_list(entry, removed);
    } else {
        append_address_array(entry, removed);
    }
}

static void emit_tag_delta(Buffer *entry, const PpcTagList *before,
                           const PpcTagList *after)
{
    size_t i;
    buffer_puts(entry, ",\"tags_cleared\":[");
    {
        int first = 1;
        for (i = 0; i < before->count; i++) {
            size_t at = lower_bound_tag(after, before->items[i].block);
            int present = at < after->count
                && after->items[at].block == before->items[i].block;
            if (!present) {
                if (!first) {
                    buffer_putc(entry, ',');
                }
                first = 0;
                append_address(entry, before->items[i].block);
            }
        }
    }
    buffer_puts(entry, "],\"tags_set\":[");
    {
        int first = 1;
        for (i = 0; i < after->count; i++) {
            size_t at = lower_bound_tag(before, after->items[i].block);
            int present = at < before->count
                && before->items[at].block == after->items[i].block;
            uint64_t old_tag = present ? before->items[at].tag : 0;
            if (!present || old_tag != after->items[i].tag) {
                if (!first) {
                    buffer_putc(entry, ',');
                }
                first = 0;
                buffer_puts(entry, "{\"block\":");
                append_address(entry, after->items[i].block);
                buffer_puts(entry, ",\"provenance\":"
                             "\"guest-or-runtime-set-tag\",\"tag\":");
                buffer_printf(entry, "\"0x%016llx\"}",
                              (unsigned long long)after->items[i].tag);
            }
        }
    }
    buffer_putc(entry, ']');
}

static void snapshot_opaque(PpcTrace *trace, int full)
{
    PpcMachine *machine = trace->machine;
    if (full) {
        collect_blocks(machine->opaque, machine->n_blocks,
                       &trace->after_opaque);
    } else {
        copy_u64(&trace->after_opaque, &trace->before_opaque);
        apply_block_flags(&trace->after_opaque, machine->opaque,
                          machine->n_blocks,
                          &machine->trace_block_dirty_list);
    }
}

static void emit_opaque(PpcTrace *trace, Buffer *entry)
{
    emit_u64_delta(entry, ",\"opaque_pointer_results_added\":",
                   ",\"opaque_pointer_results_removed\":",
                   &trace->before_opaque, &trace->after_opaque,
                   &trace->delta_added, &trace->delta_removed, 0);
    swap_u64(&trace->before_opaque, &trace->after_opaque);
}

static void snapshot_protected(PpcTrace *trace, int full)
{
    PpcMachine *machine = trace->machine;
    if (full) {
        collect_protected(machine, &trace->after_protected);
    } else {
        copy_u64(&trace->after_protected, &trace->before_protected);
        apply_protected(machine, &trace->after_protected,
                        &machine->trace_prot_dirty_list);
    }
}

static void emit_protected(PpcTrace *trace, Buffer *entry)
{
    emit_u64_delta(entry, ",\"pointer_protected_added\":",
                   ",\"pointer_protected_removed\":",
                   &trace->before_protected, &trace->after_protected,
                   &trace->delta_added, &trace->delta_removed, 1);
    swap_u64(&trace->before_protected, &trace->after_protected);
}

static void snapshot_tags(PpcTrace *trace, int full)
{
    PpcMachine *machine = trace->machine;
    if (full) {
        collect_tags(machine, &trace->after_tags);
    } else {
        copy_tags(&trace->after_tags, &trace->before_tags);
        apply_tags(machine, &trace->after_tags,
                   &machine->trace_block_dirty_list);
    }
}

static void emit_tags(PpcTrace *trace, Buffer *entry)
{
    emit_tag_delta(entry, &trace->before_tags, &trace->after_tags);
    swap_tags(&trace->before_tags, &trace->after_tags);
}

static void snapshot_unknown_tags(PpcTrace *trace, int full)
{
    PpcMachine *machine = trace->machine;
    if (full) {
        collect_blocks(machine->unknown_tags, machine->n_blocks,
                       &trace->after_unknown_tags);
    } else {
        copy_u64(&trace->after_unknown_tags, &trace->before_unknown_tags);
        apply_block_flags(&trace->after_unknown_tags, machine->unknown_tags,
                          machine->n_blocks,
                          &machine->trace_block_dirty_list);
    }
}

static void emit_unknown_tags(PpcTrace *trace, Buffer *entry)
{
    emit_u64_delta(entry, ",\"unknown_tags_added\":",
                   ",\"unknown_tags_removed\":",
                   &trace->before_unknown_tags, &trace->after_unknown_tags,
                   &trace->delta_added, &trace->delta_removed, 0);
    swap_u64(&trace->before_unknown_tags, &trace->after_unknown_tags);
}

static void settle_set(PpcTrace *trace, Buffer *entry, SetId id)
{
    const SetDesc *desc = &set_descs[id];
    desc->snapshot(trace, set_full_scan(trace, id));
    desc->emit(trace, entry);
}

/* One row per traced set: element size, fallback policy and the collector
 * and encoder pair.  stubs.c writes opaque results and unknown tags directly,
 * so those two sets fall back to a full scan after every stub step; a fault
 * can end a run after any direct mutation, so every set is reconciled once at
 * fault finalization.  Other steps update only the elements machine.c marked
 * dirty since the last processed step. */
static const SetDesc set_descs[SET_COUNT] = {
    {"tags", 16, 0, 1, snapshot_tags, emit_tags},
    {"unknown_tags", 16, 1, 1, snapshot_unknown_tags, emit_unknown_tags},
    {"opaque", 16, 1, 1, snapshot_opaque, emit_opaque},
    {"protected", 1, 0, 1, snapshot_protected, emit_protected}
};

static void sort_dirty_sets(PpcMachine *machine)
{
    if (machine->trace_block_dirty_list.count > 1) {
        qsort(machine->trace_block_dirty_list.items,
              machine->trace_block_dirty_list.count, sizeof(uint64_t),
              compare_u64);
    }
    if (machine->trace_prot_dirty_list.count > 1) {
        qsort(machine->trace_prot_dirty_list.items,
              machine->trace_prot_dirty_list.count, sizeof(uint64_t),
              compare_u64);
    }
}

static void collect_tags(const PpcMachine *machine, PpcTagList *list)
{
    size_t offset = 0;
    list->count = 0;
    while (offset < machine->n_blocks) {
        const uint8_t *hit;
        size_t index;
        hit = memchr(machine->tag_known + offset, 1,
                     machine->n_blocks - offset);
#ifdef PPC_TRACE_PROFILE
        prof_note_scan(hit == NULL ? machine->n_blocks - offset
                                   : (unsigned long long)
                                     (hit - (machine->tag_known + offset)) + 1);
#endif
        if (hit == NULL) {
            break;
        }
        index = (size_t)(hit - machine->tag_known);
        ppc_tag_list_add(list, (uint64_t)index * 16,
                         machine->mem_tags[index]);
        offset = index + 1;
    }
}

static void collect_blocks(const uint8_t *flags, size_t blocks,
                           PpcU64List *list)
{
    size_t offset = 0;
    list->count = 0;
    while (offset < blocks) {
        const uint8_t *hit;
        size_t index;
        hit = memchr(flags + offset, 1, blocks - offset);
#ifdef PPC_TRACE_PROFILE
        prof_note_scan(hit == NULL ? blocks - offset
                                   : (unsigned long long)
                                     (hit - (flags + offset)) + 1);
#endif
        if (hit == NULL) {
            break;
        }
        index = (size_t)(hit - flags);
        list_push(list, (uint64_t)index * 16);
        offset = index + 1;
    }
}

static void collect_protected(const PpcMachine *machine, PpcU64List *list)
{
    size_t offset = 0;
    list->count = 0;
    if (machine->prot_count == 0) {
        return;
    }
    while (offset < machine->mem_size) {
        size_t index = ppc_bitset_next(&machine->prot, offset);
#ifdef PPC_TRACE_PROFILE
        prof_note_scan(index >= machine->mem_size
                       ? machine->mem_size - offset
                       : (unsigned long long)(index - offset) + 1);
#endif
        if (index >= machine->mem_size) {
            break;
        }
        list_push(list, (uint64_t)index);
        offset = index + 1;
    }
}

/* Replace the before snapshots with the current machine state.  Called once
 * at trace start and after a step that produced no trace entry. */
static void sync_before_sets(PpcTrace *trace)
{
    PpcMachine *machine = trace->machine;
    PpcTagList tags = {0};
    PpcU64List unknown_tags = {0};
    PpcU64List protected = {0};
    PpcU64List opaque = {0};
    collect_tags(machine, &tags);
    collect_blocks(machine->unknown_tags, machine->n_blocks, &unknown_tags);
    collect_blocks(machine->opaque, machine->n_blocks, &opaque);
    collect_protected(machine, &protected);
    ppc_tag_list_free(&trace->before_tags);
    ppc_u64_list_free(&trace->before_unknown_tags);
    ppc_u64_list_free(&trace->before_protected);
    ppc_u64_list_free(&trace->before_opaque);
    trace->before_tags = tags;
    trace->before_unknown_tags = unknown_tags;
    trace->before_protected = protected;
    trace->before_opaque = opaque;
    ppc_trace_track_clear(machine);
}

static void sync_prev_mem(PpcTrace *trace)
{
    PpcMachine *machine = trace->machine;
    memcpy(machine->prev_mem, machine->mem, machine->mem_size);
}

static void append_ranges_from_list(Buffer *buffer, PpcU64List *list)
{
    size_t i;
    buffer_putc(buffer, '[');
    if (list->count > 1) {
        qsort(list->items, list->count, sizeof(uint64_t), compare_u64);
    }
    i = 0;
    {
        int first = 1;
        while (i < list->count) {
            uint64_t start = list->items[i];
            uint64_t end = start + 1;
            i++;
            while (i < list->count && list->items[i] == end) {
                end++;
                i++;
            }
            if (!first) {
                buffer_putc(buffer, ',');
            }
            first = 0;
            append_range(buffer, start, end);
        }
    }
    buffer_putc(buffer, ']');
}

static void append_address_array(Buffer *buffer, const PpcU64List *list)
{
    size_t i;
    buffer_putc(buffer, '[');
    for (i = 0; i < list->count; i++) {
        if (i != 0) {
            buffer_putc(buffer, ',');
        }
        append_address(buffer, list->items[i]);
    }
    buffer_putc(buffer, ']');
}

static void append_known(Buffer *buffer, int known, int value)
{
    if (known) {
        buffer_printf(buffer, "{\"known\":true,\"value\":%d}", value);
    } else {
        buffer_puts(buffer, "{\"known\":false}");
    }
}

static void append_xer(Buffer *buffer, const PpcMachine *machine)
{
    buffer_puts(buffer, "{\"bit32_so\":");
    append_known(buffer, 1, machine->xer_so);
    buffer_puts(buffer, ",\"bit33_ov\":");
    append_known(buffer, 1, machine->xer_ov);
    buffer_puts(buffer, ",\"bit34_ca\":");
    append_known(buffer, machine->ca >= 0, machine->ca);
    buffer_puts(buffer, ",\"bit35_oc\":");
    append_known(buffer, machine->oc >= 0, machine->oc);
    buffer_puts(buffer, ",\"bit40_ds\":");
    append_known(buffer, machine->ds >= 0, machine->ds);
    buffer_puts(buffer, ",\"bit41\":");
    append_known(buffer, 1, machine->xer_41);
    buffer_puts(buffer, ",\"bit42\":");
    append_known(buffer, 1, machine->xer_type);
    buffer_puts(buffer, ",\"bit43\":");
    append_known(buffer, 1, machine->xer_tag);
    buffer_puts(buffer, ",\"fxcc_bits36_39\":");
    append_known(buffer, 1, machine->fxcc);
    buffer_putc(buffer, '}');
}

static void append_unknown_bits(Buffer *buffer, const PpcMachine *machine)
{
    int bit;
    int first = 1;
    buffer_putc(buffer, '[');
    for (bit = 32; bit <= 43; bit++) {
        if ((machine->xer_unknown >> (bit - 32)) & 1) {
            if (!first) {
                buffer_putc(buffer, ',');
            }
            first = 0;
            buffer_printf(buffer, "%d", bit);
        }
    }
    buffer_putc(buffer, ']');
}

static void append_cr_unknown(Buffer *buffer, uint16_t flags)
{
    int field;
    int first = 1;
    buffer_putc(buffer, '[');
    for (field = 0; field < 8; field++) {
        if ((flags >> field) & 1) {
            if (!first) {
                buffer_putc(buffer, ',');
            }
            first = 0;
            buffer_printf(buffer, "%d", field);
        }
    }
    buffer_putc(buffer, ']');
}

static void append_inputs(Buffer *buffer, const PpcInputs *inputs)
{
    size_t i;
    buffer_puts(buffer, "{\"lr\":");
    append_address_or_sentinel(buffer, inputs->lr);
    buffer_puts(buffer, ",\"registers\":[");
    for (i = 0; i < inputs->n_regs; i++) {
        if (i != 0) {
            buffer_putc(buffer, ',');
        }
        buffer_printf(buffer, "{\"reg\":%d,\"value\":", inputs->regs[i].reg);
        append_bits(buffer, inputs->regs[i].value.value,
                    inputs->regs[i].value.mask);
        buffer_putc(buffer, '}');
    }
    buffer_puts(buffer, "],\"site\":");
    append_address(buffer, inputs->site);
    buffer_puts(buffer, ",\"windows\":[");
    for (i = 0; i < inputs->n_windows; i++) {
        const PpcInputWindow *window = &inputs->windows[i];
        size_t k;
        if (i != 0) {
            buffer_putc(buffer, ',');
        }
        buffer_puts(buffer, "{\"base\":");
        append_address(buffer, window->base);
        buffer_puts(buffer, ",\"bytes\":\"");
        for (k = 0; k < window->size; k++) {
            buffer_printf(buffer, "%02x", window->bytes[k]);
        }
        buffer_printf(buffer, "\",\"register\":%d,\"size\":%u,"
                      "\"unknown_offsets\":[", window->reg,
                      (unsigned)window->size);
        for (k = 0; k < window->n_unknown; k++) {
            if (k != 0) {
                buffer_putc(buffer, ',');
            }
            buffer_printf(buffer, "%u", (unsigned)window->unknown_offsets[k]);
        }
        buffer_puts(buffer, "]}");
    }
    buffer_puts(buffer, "]}");
}

void ppc_trace_init(PpcTrace *trace, PpcMachine *machine)
{
#ifdef PPC_TRACE_PROFILE
    ProfMark mark;
    prof_begin(&mark);
#endif
    memset(trace, 0, sizeof(*trace));
    trace->machine = machine;
    trace->initial_pc = machine->pc;
    trace->schema_minor = 0;
    machine->prev_mem = xmalloc_site(machine->mem_size,
                                     PPC_TRACE_ALLOC_PREV_MEM);
    memcpy(machine->prev_mem, machine->mem, machine->mem_size);
    memset(machine->dirty_chunks, 0, machine->dirty_chunk_count);
    ppc_trace_track_init(machine);
    sync_before_sets(trace);
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_INIT, &mark, 0, machine->mem_size, 0);
#endif
}

int ppc_trace_set_schema(PpcTrace *trace, int minor)
{
    if (minor != 0 && minor != 1) {
        return -1;
    }
    trace->schema_minor = minor;
    return 0;
}

void ppc_trace_free(PpcTrace *trace)
{
#ifdef PPC_TRACE_PROFILE
    ProfMark mark;
    prof_begin(&mark);
#endif
    free(trace->entry.data);
    {
        size_t i;
        for (i = 0; i < trace->n_chunks; i++) {
            free(trace->chunks[i].data);
        }
    }
    free(trace->chunks);
    trace->entry.data = NULL;
    trace->entry.length = 0;
    trace->entry.capacity = 0;
    trace->chunks = NULL;
    trace->n_chunks = 0;
    trace->chunks_capacity = 0;
    ppc_tag_list_free(&trace->before_tags);
    ppc_u64_list_free(&trace->before_unknown_tags);
    ppc_u64_list_free(&trace->before_protected);
    ppc_u64_list_free(&trace->before_opaque);
    ppc_tag_list_free(&trace->after_tags);
    ppc_u64_list_free(&trace->after_unknown_tags);
    ppc_u64_list_free(&trace->after_protected);
    ppc_u64_list_free(&trace->after_opaque);
    ppc_u64_list_free(&trace->delta_added);
    ppc_u64_list_free(&trace->delta_removed);
    if (trace->machine != NULL) {
        ppc_trace_track_free(trace->machine);
        free(trace->machine->prev_mem);
        trace->machine->prev_mem = NULL;
    }
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_FREE, &mark, 0, 0, 0);
#endif
}

void ppc_trace_step_begin(PpcTrace *trace)
{
    PpcMachine *machine = trace->machine;
#ifdef PPC_TRACE_PROFILE
    ProfMark mark;
    ProfMark snapshot;
    ProfMark lookup;
    prof_begin(&mark);
    prof_begin(&snapshot);
#endif
    trace->before_pc = machine->pc;
    memcpy(trace->before_gpr, machine->gpr, sizeof(machine->gpr));
    memcpy(trace->before_partial, machine->partial,
           sizeof(machine->partial));
    trace->before_lr = machine->lr;
    trace->before_ctr = machine->ctr;
    memcpy(trace->before_cr, machine->cr, sizeof(machine->cr));
    trace->before_cr_unknown = machine->cr_unknown;
    trace->before_cr_so_unknown = machine->cr_so_unknown;
    trace->before_xer_so = machine->xer_so;
    trace->before_xer_ov = machine->xer_ov;
    trace->before_ca = machine->ca;
    trace->before_oc = machine->oc;
    trace->before_ds = machine->ds;
    trace->before_fxcc = machine->fxcc;
    trace->before_xer_41 = machine->xer_41;
    trace->before_xer_type = machine->xer_type;
    trace->before_xer_tag = machine->xer_tag;
    trace->before_xer_unknown = machine->xer_unknown;
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_CAPTURE_SNAPSHOT, &snapshot,
             sizeof(machine->gpr) + sizeof(machine->partial)
             + sizeof(machine->cr), 0, 0);
    prof_begin(&lookup);
#endif

    ppc_unk_touch_clear_list(machine);
    machine->n_calls = 0;

    {
        const PpcStub *stub;
        trace->is_boundary = 0;
        trace->have_instruction = 0;
        trace->mem_may_change = 0;
        trace->pending = 0;
        trace->fault_type[0] = '\0';
        trace->stub_name[0] = '\0';
        trace->rule_id[0] = '\0';
        trace->has_rule = 0;
        stub = ppc_stub_at(machine, machine->pc);
        if (stub != NULL) {
            trace->is_boundary = 1;
            trace->mem_may_change = 1;
            snprintf(trace->stub_name, sizeof(trace->stub_name), "%s",
                     stub->name);
            if ((stub->kind == PPC_STUB_RECORDING_SCV
                 || stub->kind == PPC_STUB_RECORDING_CALL)
                    && stub->rule >= 0) {
                snprintf(trace->rule_id, sizeof(trace->rule_id), "%s",
                         machine->rules[stub->rule].id);
                trace->has_rule = 1;
            }
            ppc_capture_inputs(machine, machine->pc, &trace->inputs);
        } else if (machine->pc <= machine->mem_size
                   && 4 <= machine->mem_size - (size_t)machine->pc) {
            PpcInsn insn;
            uint64_t raw = ((uint64_t)machine->mem[machine->pc] << 24)
                         | ((uint64_t)machine->mem[machine->pc + 1] << 16)
                         | ((uint64_t)machine->mem[machine->pc + 2] << 8)
                         | (uint64_t)machine->mem[machine->pc + 3];
            trace->word = (uint32_t)raw;
            ppc_decode(machine->pc, trace->word, &insn);
            snprintf(trace->mnemonic, sizeof(trace->mnemonic), "%s",
                     insn.mnemonic);
            trace->have_instruction = 1;
            trace->mem_may_change = trace->mnemonic[0] == 's'
                && trace->mnemonic[1] == 't';
        }
        trace->pending = trace->is_boundary || trace->have_instruction;
    }
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_CAPTURE_LOOKUP, &lookup, 0, 0, 0);
    prof_add(PROF_CAPTURE, &mark, 0, 0, 0);
#endif
}

/* The fault object sits after the step's usual fields: after the delta (and
 * the boundary effects) and before the index, matching CONTRACT.md 7.2. */
static void append_fault(Buffer *entry, const PpcTrace *trace)
{
    if (trace->fault_type[0] == '\0') {
        return;
    }
    buffer_puts(entry, ",\"fault\":{\"reason\":");
    buffer_json_string(entry, trace->machine->halt_reason);
    buffer_puts(entry, ",\"type\":");
    buffer_json_string(entry, trace->fault_type);
    buffer_putc(entry, '}');
}

/* Unknown-memory net delta, shared by the instruction and boundary writers.
 * trace->delta_added/delta_removed are trace-owned scratch, so a warmed run
 * allocates nothing per step; append_ranges_from_list merges ascending
 * addresses exactly as before. */
static void emit_unknown_delta(PpcTrace *trace, Buffer *entry)
{
    PpcMachine *machine = trace->machine;
    PpcU64List *added = &trace->delta_added;
    PpcU64List *removed = &trace->delta_removed;
    size_t i;

    added->count = 0;
    removed->count = 0;
    for (i = 0; i < machine->unk_touch_list.count; i++) {
        uint64_t addr = machine->unk_touch_list.items[i];
        PpcTouchState original = ppc_unk_touch_state(machine, addr);
        int present = ppc_mem_unknown(machine, addr);
        if (original == PPC_TOUCH_KNOWN && present) {
            list_push_site(added, addr, PPC_TRACE_ALLOC_DELTA_LIST);
        } else if (original == PPC_TOUCH_UNKNOWN && !present) {
            list_push_site(removed, addr, PPC_TRACE_ALLOC_DELTA_LIST);
        }
    }
    buffer_puts(entry, ",\"unknown_added\":");
    append_ranges_from_list(entry, added);
    buffer_puts(entry, ",\"unknown_removed\":");
    append_ranges_from_list(entry, removed);
}

static void write_instruction_step(PpcTrace *trace, Buffer *entry)
{
    PpcMachine *machine = trace->machine;
    buffer_puts(entry, "{\"after\":{");
    /* cr_fields first (only when a field value changed) */
    {
        int field;
        int first = 1;
        for (field = 0; field < 8; field++) {
            if (machine->cr[field] != trace->before_cr[field]) {
                if (first) {
                    buffer_puts(entry, "\"cr_fields\":[");
                    first = 0;
                } else {
                    buffer_putc(entry, ',');
                }
                buffer_printf(entry, "{\"field\":%d,\"value\":%d}", field,
                              machine->cr[field]);
            }
        }
        if (!first) {
            buffer_puts(entry, "],");
        }
    }
    buffer_puts(entry, "\"cr_so_unknown\":");
    append_cr_unknown(entry, machine->cr_so_unknown);
    buffer_puts(entry, ",\"cr_unknown\":");
    append_cr_unknown(entry, machine->cr_unknown);
    if (machine->ctr != trace->before_ctr) {
        buffer_puts(entry, ",\"ctr\":");
        append_bits(entry, machine->ctr, 0);
    }
    buffer_puts(entry, ",\"gpr\":[");
    {
        int reg;
        int first = 1;
        for (reg = 0; reg < 32; reg++) {
            if (machine->gpr[reg] != trace->before_gpr[reg]
                    || machine->partial[reg] != trace->before_partial[reg]) {
                if (!first) {
                    buffer_putc(entry, ',');
                }
                first = 0;
                buffer_printf(entry, "{\"reg\":%d,\"value\":", reg);
                append_bits(entry, machine->gpr[reg], machine->partial[reg]);
                buffer_putc(entry, '}');
            }
        }
    }
    buffer_putc(entry, ']');
    if (machine->lr != trace->before_lr) {
        buffer_puts(entry, ",\"lr\":");
        append_address_or_sentinel(entry, machine->lr);
    }
    buffer_puts(entry, ",\"mem_writes\":[");
    if (trace->mem_may_change) {
        size_t chunk = PPC_DIRTY_CHUNK;
        size_t offset;
        int first = 1;
#ifdef PPC_TRACE_PROFILE
        ProfMark mem_mark;
        unsigned long long prof_copy = 0;
        unsigned long long prof_scan = 0;
        prof_begin(&mem_mark);
#endif
        for (offset = 0; offset < machine->mem_size; offset += chunk) {
            size_t end = offset + chunk;
            size_t pos;
            if (end > machine->mem_size) {
                end = machine->mem_size;
            }
            if (machine->dirty_chunks[offset / chunk] == 0) {
                continue;
            }
            machine->dirty_chunks[offset / chunk] = 0;
#ifdef PPC_TRACE_PROFILE
            prof_scan += end - offset;
#endif
            if (memcmp(machine->prev_mem + offset, machine->mem + offset,
                       end - offset) == 0) {
                continue;
            }
            pos = offset;
            while (pos < end) {
                size_t start;
                if (machine->prev_mem[pos] == machine->mem[pos]) {
                    pos++;
                    continue;
                }
                start = pos;
                while (pos < end && machine->prev_mem[pos] != machine->mem[pos]) {
                    pos++;
                }
                if (!first) {
                    buffer_putc(entry, ',');
                }
                first = 0;
                buffer_puts(entry, "{\"hex\":\"");
                {
                    size_t k;
                    for (k = start; k < pos; k++) {
                        buffer_printf(entry, "%02x", machine->mem[k]);
                    }
                }
                buffer_puts(entry, "\",\"start\":");
                append_address(entry, (uint64_t)start);
                buffer_putc(entry, '}');
            }
            memcpy(machine->prev_mem + offset, machine->mem + offset,
                   end - offset);
#ifdef PPC_TRACE_PROFILE
            prof_copy += end - offset;
#endif
        }
#ifdef PPC_TRACE_PROFILE
        prof_add(PROF_MEM_WRITES, &mem_mark, prof_scan, prof_copy, 0);
#endif
    }
    buffer_puts(entry, "]");
    /* opaque set delta */
#ifdef PPC_TRACE_PROFILE
    ProfMark set_mark = prof_begin_mark();
#endif
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_OPAQUE);
    } else {
        buffer_puts(entry, ",\"opaque_pointer_results_added\":[],"
                    "\"opaque_pointer_results_removed\":[]");
    }
    buffer_puts(entry, ",\"pc\":");
    append_address_or_sentinel(entry, machine->pc);
    /* pointer_protected delta */
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_PROTECTED);
    } else {
        buffer_puts(entry, ",\"pointer_protected_added\":[],"
                    "\"pointer_protected_removed\":[]");
    }
    /* tags */
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_TAGS);
    } else {
        buffer_puts(entry, ",\"tags_cleared\":[],\"tags_set\":[]");
    }
    /* unknown_mem net delta */
    emit_unknown_delta(trace, entry);
    /* unknown_tags delta */
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_UNKNOWN_TAGS);
    } else {
        buffer_puts(entry, ",\"unknown_tags_added\":[],"
                    "\"unknown_tags_removed\":[]");
    }
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_SET_DELTA, &set_mark, 0, 0, 0);
#endif
    buffer_puts(entry, ",\"xer\":");
    append_xer(entry, machine);
    buffer_puts(entry, ",\"xer_unknown\":");
    append_unknown_bits(entry, machine);
    buffer_putc(entry, '}');
    append_fault(entry, trace);
    buffer_puts(entry, ",\"index\":");
    buffer_printf(entry, "%llu", (unsigned long long)trace->step_count);
    buffer_puts(entry, ",\"kind\":\"instruction\",\"mnemonic\":");
    buffer_json_string(entry, trace->mnemonic);
    buffer_puts(entry, ",\"pc\":");
    append_address(entry, trace->before_pc);
    buffer_puts(entry, ",\"word\":");
    append_word(entry, trace->word);
    buffer_putc(entry, '}');
}

static void write_boundary_step(PpcTrace *trace, Buffer *entry)
{
    PpcMachine *machine = trace->machine;
    buffer_puts(entry, "{\"after\":{");
    {
        int field;
        int first = 1;
        for (field = 0; field < 8; field++) {
            if (machine->cr[field] != trace->before_cr[field]) {
                if (first) {
                    buffer_puts(entry, "\"cr_fields\":[");
                    first = 0;
                } else {
                    buffer_putc(entry, ',');
                }
                buffer_printf(entry, "{\"field\":%d,\"value\":%d}", field,
                              machine->cr[field]);
            }
        }
        if (!first) {
            buffer_puts(entry, "],");
        }
    }
    buffer_puts(entry, "\"cr_so_unknown\":");
    append_cr_unknown(entry, machine->cr_so_unknown);
    buffer_puts(entry, ",\"cr_unknown\":");
    append_cr_unknown(entry, machine->cr_unknown);
    if (machine->ctr != trace->before_ctr) {
        buffer_puts(entry, ",\"ctr\":");
        append_bits(entry, machine->ctr, 0);
    }
    buffer_puts(entry, ",\"gpr\":[");
    {
        int reg;
        int first = 1;
        for (reg = 0; reg < 32; reg++) {
            if (machine->gpr[reg] != trace->before_gpr[reg]
                    || machine->partial[reg] != trace->before_partial[reg]) {
                if (!first) {
                    buffer_putc(entry, ',');
                }
                first = 0;
                buffer_printf(entry, "{\"reg\":%d,\"value\":", reg);
                append_bits(entry, machine->gpr[reg], machine->partial[reg]);
                buffer_putc(entry, '}');
            }
        }
    }
    buffer_putc(entry, ']');
    if (machine->lr != trace->before_lr) {
        buffer_puts(entry, ",\"lr\":");
        append_address_or_sentinel(entry, machine->lr);
    }
    buffer_puts(entry, ",\"mem_writes\":[");
    if (trace->mem_may_change) {
        size_t chunk = PPC_DIRTY_CHUNK;
        size_t offset;
        int first = 1;
#ifdef PPC_TRACE_PROFILE
        ProfMark mem_mark;
        unsigned long long prof_copy = 0;
        unsigned long long prof_scan = 0;
        prof_begin(&mem_mark);
#endif
        for (offset = 0; offset < machine->mem_size; offset += chunk) {
            size_t end = offset + chunk;
            size_t pos;
            if (end > machine->mem_size) {
                end = machine->mem_size;
            }
            if (machine->dirty_chunks[offset / chunk] == 0) {
                continue;
            }
            machine->dirty_chunks[offset / chunk] = 0;
#ifdef PPC_TRACE_PROFILE
            prof_scan += end - offset;
#endif
            if (memcmp(machine->prev_mem + offset, machine->mem + offset,
                       end - offset) == 0) {
                continue;
            }
            pos = offset;
            while (pos < end) {
                size_t start;
                if (machine->prev_mem[pos] == machine->mem[pos]) {
                    pos++;
                    continue;
                }
                start = pos;
                while (pos < end && machine->prev_mem[pos] != machine->mem[pos]) {
                    pos++;
                }
                if (!first) {
                    buffer_putc(entry, ',');
                }
                first = 0;
                buffer_puts(entry, "{\"hex\":\"");
                {
                    size_t k;
                    for (k = start; k < pos; k++) {
                        buffer_printf(entry, "%02x", machine->mem[k]);
                    }
                }
                buffer_puts(entry, "\",\"start\":");
                append_address(entry, (uint64_t)start);
                buffer_putc(entry, '}');
            }
            memcpy(machine->prev_mem + offset, machine->mem + offset,
                   end - offset);
#ifdef PPC_TRACE_PROFILE
            prof_copy += end - offset;
#endif
        }
#ifdef PPC_TRACE_PROFILE
        prof_add(PROF_MEM_WRITES, &mem_mark, prof_scan, prof_copy, 0);
#endif
    }
    buffer_puts(entry, "]");
#ifdef PPC_TRACE_PROFILE
    ProfMark set_mark = prof_begin_mark();
#endif
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_OPAQUE);
    } else {
        buffer_puts(entry, ",\"opaque_pointer_results_added\":[],"
                    "\"opaque_pointer_results_removed\":[]");
    }
    buffer_puts(entry, ",\"pc\":");
    append_address_or_sentinel(entry, machine->pc);
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_PROTECTED);
    } else {
        buffer_puts(entry, ",\"pointer_protected_added\":[],"
                    "\"pointer_protected_removed\":[]");
    }
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_TAGS);
    } else {
        buffer_puts(entry, ",\"tags_cleared\":[],\"tags_set\":[]");
    }
    emit_unknown_delta(trace, entry);
    if (trace->mem_may_change) {
        settle_set(trace, entry, SET_UNKNOWN_TAGS);
    } else {
        buffer_puts(entry, ",\"unknown_tags_added\":[],"
                    "\"unknown_tags_removed\":[]");
    }
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_SET_DELTA, &set_mark, 0, 0, 0);
#endif
    buffer_puts(entry, ",\"xer\":");
    append_xer(entry, machine);
    buffer_puts(entry, ",\"xer_unknown\":");
    append_unknown_bits(entry, machine);
    buffer_puts(entry, "},\"effects\":{\"applied_bytes\":");
    if (trace->has_rule && machine->n_calls >= 1
            && machine->calls[0].n_args == 1
            && machine->calls[0].args[0].kind == PPC_ARG_NUMBER) {
        buffer_printf(entry, "%llu",
                      (unsigned long long)machine->calls[0].args[0]
                      .value.number);
    } else {
        buffer_puts(entry, "null");
    }
    buffer_puts(entry, ",\"calls_added\":[");
    {
        size_t i;
        for (i = 0; i < machine->n_calls; i++) {
            int k;
            if (i != 0) {
                buffer_putc(entry, ',');
            }
            buffer_puts(entry, "{\"args\":[");
            for (k = 0; k < machine->calls[i].n_args; k++) {
                if (k != 0) {
                    buffer_putc(entry, ',');
                }
                if (machine->calls[i].args[k].kind == PPC_ARG_TEXT) {
                    buffer_json_text(entry,
                                     machine->calls[i].args[k].value.text.data,
                                     machine->calls[i].args[k].value.text
                                     .length);
                } else if (machine->calls[i].args[k].kind == PPC_ARG_NULL) {
                    buffer_puts(entry, "null");
                } else {
                    buffer_printf(entry, "\"0x%llx\"",
                                  (unsigned long long)
                                  machine->calls[i].args[k].value.number);
                }
            }
            buffer_puts(entry, "],\"name\":");
            buffer_json_string(entry, machine->calls[i].name);
            buffer_puts(entry, ",\"site\":");
            append_address(entry, machine->calls[i].site);
            buffer_putc(entry, '}');
        }
    }
    buffer_puts(entry, "]}");
    append_fault(entry, trace);
    buffer_puts(entry, ",\"index\":");
    buffer_printf(entry, "%llu", (unsigned long long)trace->step_count);
    buffer_puts(entry, ",\"inputs\":");
    append_inputs(entry, &trace->inputs);
    buffer_puts(entry, ",\"kind\":\"boundary\",\"name\":");
    buffer_json_string(entry, trace->stub_name);
    buffer_puts(entry, ",\"rule\":");
    if (trace->has_rule) {
        buffer_json_string(entry, trace->rule_id);
    } else {
        buffer_puts(entry, "null");
    }
    buffer_puts(entry, ",\"site\":");
    append_address(entry, trace->before_pc);
    buffer_putc(entry, '}');
}

void ppc_trace_step_end(PpcTrace *trace)
{
    PpcMachine *machine = trace->machine;
    Buffer *entry = &trace->entry;
    entry->length = 0;
#ifdef PPC_TRACE_PROFILE
    ProfMark mark;
    ProfMark skip;
    ProfMark combine;
    prof_begin(&mark);
#endif
    if (trace->mem_may_change) {
        sort_dirty_sets(machine);
    }
    if (trace->is_boundary) {
        write_boundary_step(trace, entry);
    } else if (trace->have_instruction) {
        write_instruction_step(trace, entry);
    } else {
        trace->pending = 0;
        trace->fault_type[0] = '\0';
#ifdef PPC_TRACE_PROFILE
        prof_begin(&skip);
#endif
        sync_before_sets(trace);
        sync_prev_mem(trace);
        ppc_unk_touch_clear_list(machine);
        memset(machine->dirty_chunks, 0, machine->dirty_chunk_count);
#ifdef PPC_TRACE_PROFILE
        prof_add(PROF_SKIP_SYNC, &skip, 0, machine->mem_size, 0);
        prof_add(PROF_STEP, &mark, 0, 0, 0);
#endif
        return;
    }
#ifdef PPC_TRACE_PROFILE
    prof_begin(&combine);
#endif
    if (trace->step_count != 0) {
        steps_append(trace, ",", 1);
    }
    steps_append(trace, entry->data, entry->length);
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_COMBINE, &combine, 0, entry->length, 0);
#endif
    trace->step_count++;
    trace->pending = 0;
    ppc_unk_touch_clear_list(machine);
    ppc_calls_release(machine);
    trace->fault_type[0] = '\0';
    memset(machine->dirty_chunks, 0, machine->dirty_chunk_count);
    if (trace->mem_may_change) {
        ppc_trace_track_clear(machine);
    }
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_STEP, &mark, 0, 0, 0);
#endif
}

int ppc_trace_fault(PpcTrace *trace, int stop_kind)
{
    if (trace == NULL || !trace->pending) {
        return 0;
    }
    if (stop_kind != 1 && stop_kind != 2) {
        /* A check failure never writes a trace; a sentinel or step-limit stop
         * has no attempted step.  Drop the pending marker either way. */
        trace->pending = 0;
        trace->fault_type[0] = '\0';
        return 0;
    }
    snprintf(trace->fault_type, sizeof(trace->fault_type), "%s",
             stop_kind == 1 ? "trap" : "boundary");
    /* A fault can leave a partial store or a stub's writes behind; scan the
     * memory delta exactly as a completed boundary step would. */
    trace->mem_may_change = 1;
    ppc_trace_step_end(trace);
    return 1;
}

static int trace_write_bytes(FILE *file, const char *data, size_t length)
{
    if (length == 0) {
        return 0;
    }
    return fwrite(data, 1, length, file) == length ? 0 : -1;
}

int ppc_trace_write(PpcTrace *trace, const char *path,
                    const char *initial_state, char *err, size_t err_size)
{
    PpcMachine *machine = trace->machine;
    Buffer head = {0};
    Buffer tail = {0};
    FILE *file;
    size_t body = 0;
    size_t total;
    size_t i;
    int failed = 0;
#ifdef PPC_TRACE_PROFILE
    ProfMark mark;
    ProfMark serialize;
    ProfMark io;
    prof_begin(&mark);
    prof_begin(&serialize);
#endif
    buffer_puts(&head, "{\"config\":");
    buffer_json_string(&head, machine->config);
    buffer_puts(&head, ",\"entry\":");
    buffer_json_string(&head, machine->entry);
    buffer_puts(&head, ",\"initial_state\":");
    buffer_json_string(&head, initial_state);
    buffer_puts(&head, ",\"kind\":\"differential-trace\",\"pc\":");
    append_address(&head, trace->initial_pc);
    if (trace->schema_minor >= 1) {
        /* Main-phase metadata is derived from this run, never from an
         * expected trace.  Service-program activation phases are not
         * supported by this writer yet (Phase B rejects them at parse). */
        buffer_puts(&head, ",\"phase_transitions\":[],\"phases\":["
                    "{\"first_step\":0,\"name\":\"main\",\"pc\":");
        append_address(&head, trace->initial_pc);
        buffer_printf(&head, ",\"step_count\":%llu,\"stop\":",
                      (unsigned long long)trace->step_count);
        append_stop(&head, trace, 1);
        buffer_puts(&head, "}]");
    }
    buffer_printf(&head, ",\"schema_version\":\"1.%d\",\"step_count\":%llu,"
                  "\"steps\":[", trace->schema_minor,
                  (unsigned long long)trace->step_count);
    buffer_puts(&tail, "],\"stop\":");
    append_stop(&tail, trace, trace->schema_minor >= 1);
    buffer_puts(&tail, "}\n");
    for (i = 0; i < trace->n_chunks; i++) {
        body += trace->chunks[i].length;
    }
    total = head.length + body + tail.length;
    (void)total;
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_WRITE_SERIALIZE, &serialize, 0, 0, total);
    prof_begin(&io);
#endif
    file = fopen(path, "wb");
    if (file == NULL) {
        if (err != NULL && err_size != 0) {
            snprintf(err, err_size, "%s: cannot create trace", path);
        }
        free(head.data);
        free(tail.data);
#ifdef PPC_TRACE_PROFILE
        prof_add(PROF_WRITE_IO, &io, 0, 0, 0);
        prof_add(PROF_WRITE, &mark, 0, 0, 0);
#endif
        return -1;
    }
    if (trace_write_bytes(file, head.data, head.length) != 0) {
        failed = 1;
    }
    for (i = 0; i < trace->n_chunks && !failed; i++) {
        if (trace_write_bytes(file, trace->chunks[i].data,
                              trace->chunks[i].length) != 0) {
            failed = 1;
        }
    }
    if (!failed
            && trace_write_bytes(file, tail.data, tail.length) != 0) {
        failed = 1;
    }
    /* fclose flushes the buffered tail; a full device can fail here after
     * every fwrite returned the requested length. */
    if (fclose(file) != 0) {
        failed = 1;
    }
    free(head.data);
    free(tail.data);
    if (failed) {
        if (err != NULL && err_size != 0) {
            snprintf(err, err_size, "%s: short write", path);
        }
#ifdef PPC_TRACE_PROFILE
        prof_add(PROF_WRITE_IO, &io, 0, 0, 0);
        prof_add(PROF_WRITE, &mark, 0, 0, 0);
#endif
        return -1;
    }
#ifdef PPC_TRACE_PROFILE
    prof_add(PROF_WRITE_IO, &io, 0, 0, total);
    prof_add(PROF_WRITE, &mark, 0, 0, 0);
#endif
    return 0;
}
