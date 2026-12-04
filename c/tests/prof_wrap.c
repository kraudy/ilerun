/* Instrumentation for tests/prof_t93.c (task 93).
 *
 * Test/support code only.  The harness is linked with -Wl,--wrap for the
 * allocation functions and for the two shared parsing/hash entry points, so
 * production objects are not recompiled and the counters see only calls
 * made by this program (not libc's internal allocations).
 *
 * Every mark prints one line to stderr:
 *   alloc-stage <label> malloc=.. calloc=.. realloc=.. free=..
 *               requested=.. live=.. peak=..
 * where requested is the cumulative bytes requested from this process and
 * live/peak track malloc_usable_size() of pointers returned to us.  A
 * realloc counts as one call and adds its new request to requested; the
 * live figure replaces the old block's usable size with the new one.  Exact
 * requested live bytes cannot be recovered from realloc's API, which is why
 * live/peak use the allocator's usable size and requested is separate.
 */
#include <malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ppc_json.h"
#include "ppc_sha256.h"

/* Provided by the linker for -Wl,--wrap=<name>. */
void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);
void __real_free(void *ptr);
void __real_sha256_hex(const void *data, size_t length, char hex[65]);
Json *__real_json_parse(const char *text, size_t length, char *err,
                        size_t err_size);

enum { ALLOC_MALLOC, ALLOC_CALLOC, ALLOC_REALLOC, ALLOC_FREE, ALLOC_KINDS };

typedef struct {
    unsigned long long calls[ALLOC_KINDS];
    unsigned long long requested;
    unsigned long long live;
    unsigned long long peak_live;
} AllocStats;

static AllocStats total;

static void account(void *ptr, size_t requested)
{
    if (ptr == NULL) {
        return;
    }
    total.requested += requested;
    total.live += malloc_usable_size(ptr);
    if (total.live > total.peak_live) {
        total.peak_live = total.live;
    }
}

void *__wrap_malloc(size_t size)
{
    size_t requested = size == 0 ? 1 : size;
    void *ptr = __real_malloc(requested);
    total.calls[ALLOC_MALLOC]++;
    account(ptr, requested);
    return ptr;
}

void *__wrap_calloc(size_t count, size_t size)
{
    size_t requested;
    void *ptr;
    if (size != 0 && count > SIZE_MAX / size) {
        return NULL;
    }
    requested = (count == 0 ? 1 : count) * (size == 0 ? 1 : size);
    ptr = __real_calloc(count == 0 ? 1 : count, size == 0 ? 1 : size);
    total.calls[ALLOC_CALLOC]++;
    account(ptr, requested);
    return ptr;
}

void *__wrap_realloc(void *old, size_t size)
{
    size_t requested = size == 0 ? 1 : size;
    size_t before = old == NULL ? 0 : malloc_usable_size(old);
    void *ptr = __real_realloc(old, requested);
    total.calls[ALLOC_REALLOC]++;
    if (ptr != NULL) {
        total.requested += requested;
        total.live -= before;
        total.live += malloc_usable_size(ptr);
        if (total.live > total.peak_live) {
            total.peak_live = total.live;
        }
    }
    return ptr;
}

void __wrap_free(void *ptr)
{
    total.calls[ALLOC_FREE]++;
    if (ptr != NULL) {
        total.live -= malloc_usable_size(ptr);
    }
    __real_free(ptr);
}

typedef struct {
    AllocStats stats;
} AllocMark;

static AllocStats last_mark;

void prof_mark(const char *label)
{
    char line[320];
    AllocStats delta;
    int n;
    int i;
    for (i = 0; i < ALLOC_KINDS; i++) {
        delta.calls[i] = total.calls[i] - last_mark.calls[i];
    }
    delta.requested = total.requested - last_mark.requested;
    delta.live = total.live;
    delta.peak_live = total.peak_live;
    n = snprintf(line, sizeof(line),
                 "alloc-stage %s malloc=%llu calloc=%llu realloc=%llu "
                 "free=%llu requested=%llu live=%llu peak=%llu\n",
                 label, delta.calls[ALLOC_MALLOC], delta.calls[ALLOC_CALLOC],
                 delta.calls[ALLOC_REALLOC], delta.calls[ALLOC_FREE],
                 delta.requested, delta.live, delta.peak_live);
    if (n > 0) {
        if (write(2, line, (size_t)n) < 0) {
            /* best-effort stderr summary */
        }
    }
    last_mark = total;
}

/* ---- shared stage timers: sha256_hex and json_parse ---- */

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

typedef struct {
    unsigned long long calls;
    unsigned long long bytes;
    unsigned long long alloc_calls;
    unsigned long long alloc_bytes;
    double seconds;
} AuxStats;

static AuxStats sha_buckets[4];
static AuxStats json_stats;

static int sha_bucket(size_t length)
{
    if (length < 64 * 1024) {
        return 0;
    }
    if (length < 1024 * 1024) {
        return 1;
    }
    if (length < 8 * 1024 * 1024) {
        return 2;
    }
    return 3;
}

void __wrap_sha256_hex(const void *data, size_t length, char hex[65])
{
    double start = now_seconds();
    int bucket = sha_bucket(length);
    __real_sha256_hex(data, length, hex);
    sha_buckets[bucket].calls++;
    sha_buckets[bucket].bytes += length;
    sha_buckets[bucket].seconds += now_seconds() - start;
}

Json *__wrap_json_parse(const char *text, size_t length, char *err,
                        size_t err_size)
{
    unsigned long long calls = total.calls[ALLOC_MALLOC]
                             + total.calls[ALLOC_CALLOC]
                             + total.calls[ALLOC_REALLOC];
    unsigned long long requested = total.requested;
    double start = now_seconds();
    Json *value = __real_json_parse(text, length, err, err_size);
    unsigned long long after = total.calls[ALLOC_MALLOC]
                             + total.calls[ALLOC_CALLOC]
                             + total.calls[ALLOC_REALLOC];
    json_stats.calls++;
    json_stats.bytes += length;
    json_stats.alloc_calls += after - calls;
    json_stats.alloc_bytes += total.requested - requested;
    json_stats.seconds += now_seconds() - start;
    return value;
}

void prof_aux_dump(void)
{
    static const char *names[4] = {"lt64k", "lt1m", "lt8m", "ge8m"};
    char line[256];
    int i;
    int n;
    for (i = 0; i < 4; i++) {
        n = snprintf(line, sizeof(line),
                     "aux sha256_hex %s calls=%llu bytes=%llu seconds=%.9f\n",
                     names[i], sha_buckets[i].calls,
                     sha_buckets[i].bytes, sha_buckets[i].seconds);
        if (n > 0) {
            if (write(2, line, (size_t)n) < 0) {
                /* best-effort stderr summary */
            }
        }
    }
    n = snprintf(line, sizeof(line),
                 "aux json_parse calls=%llu bytes=%llu alloc_calls=%llu "
                 "alloc_bytes=%llu seconds=%.9f\n",
                 json_stats.calls, json_stats.bytes, json_stats.alloc_calls,
                 json_stats.alloc_bytes, json_stats.seconds);
    if (n > 0) {
        if (write(2, line, (size_t)n) < 0) {
            /* best-effort stderr summary */
        }
    }
}

/* Task-107 stage snapshots: the instrumented trace.o asks for the current
 * cumulative counters at each stage boundary. */
void prof_alloc_now(unsigned long long *calls, unsigned long long *requested,
                    unsigned long long *live, unsigned long long *peak)
{
    *calls = total.calls[ALLOC_MALLOC] + total.calls[ALLOC_CALLOC]
           + total.calls[ALLOC_REALLOC];
    *requested = total.requested;
    *live = total.live;
    *peak = total.peak_live;
}
