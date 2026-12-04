/* LD_PRELOAD allocation counter for the task-93 evidence runs.
 *
 * Test/support code only (glibc/Linux).  It interposes the four allocation
 * entry points and prints one line to stderr at process exit:
 *
 *   alloc malloc=N calloc=N realloc=N free=N requested=BYTES live=BYTES
 *         peak_live=BYTES
 *
 * requested is the sum of every size requested (for realloc: the new size);
 * live/peak_live use malloc_usable_size() so a realloc replaces the old
 * block's usable size with the new one.  Exact requested live bytes cannot
 * be recovered from realloc's API, hence the separate usable-size figure.
 * Only calls made by the program are seen; glibc's internal allocations do
 * not go through these symbols.  Run with and without the shim to measure
 * its overhead (reported in .work/task93/profile.md).
 */
#define _GNU_SOURCE
#include <malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern void *__libc_malloc(size_t size);
extern void *__libc_calloc(size_t count, size_t size);
extern void *__libc_realloc(void *ptr, size_t size);
extern void __libc_free(void *ptr);

static unsigned long long calls_malloc;
static unsigned long long calls_calloc;
static unsigned long long calls_realloc;
static unsigned long long calls_free;
static unsigned long long requested;
static unsigned long long live;
static unsigned long long peak_live;

static void account(void *ptr, size_t bytes)
{
    if (ptr == NULL) {
        return;
    }
    requested += bytes;
    live += malloc_usable_size(ptr);
    if (live > peak_live) {
        peak_live = live;
    }
}

void *malloc(size_t size)
{
    size_t bytes = size == 0 ? 1 : size;
    void *ptr = __libc_malloc(bytes);
    calls_malloc++;
    account(ptr, bytes);
    return ptr;
}

void *calloc(size_t count, size_t size)
{
    size_t bytes;
    void *ptr;
    if (size != 0 && count > SIZE_MAX / size) {
        return NULL;
    }
    bytes = (count == 0 ? 1 : count) * (size == 0 ? 1 : size);
    ptr = __libc_calloc(count == 0 ? 1 : count, size == 0 ? 1 : size);
    calls_calloc++;
    account(ptr, bytes);
    return ptr;
}

void *realloc(void *ptr, size_t size)
{
    size_t bytes = size == 0 ? 1 : size;
    size_t before = ptr == NULL ? 0 : malloc_usable_size(ptr);
    void *next = __libc_realloc(ptr, bytes);
    calls_realloc++;
    if (next != NULL) {
        requested += bytes;
        live -= before;
        live += malloc_usable_size(next);
        if (live > peak_live) {
            peak_live = live;
        }
    }
    return next;
}

void free(void *ptr)
{
    calls_free++;
    if (ptr != NULL) {
        live -= malloc_usable_size(ptr);
    }
    __libc_free(ptr);
}

__attribute__((destructor))
static void alloc_report(void)
{
    char line[256];
    int n = snprintf(line, sizeof(line),
                     "alloc malloc=%llu calloc=%llu realloc=%llu free=%llu "
                     "requested=%llu live=%llu peak_live=%llu\n",
                     calls_malloc, calls_calloc, calls_realloc, calls_free,
                     requested, live, peak_live);
    if (n > 0) {
        if (write(2, line, (size_t)n) < 0) {
            /* best-effort stderr summary */
        }
    }
}
