/* Test-only allocation fault injection for the trace writer (task 112 fix).
 *
 * Only included by src/trace.c and src/machine.c when built with
 * -DPPC_TRACE_TESTING, and by tests/trace_alloc_test.c.  Every production
 * build has TRACE_TEST_ALLOC(site) == 0, so no hook code is emitted.
 *
 * Each allocation site is classified so the focused test can prove that its
 * sweep reached tracking maps, snapshot/scratch growth, entry/chunk growth
 * and the write header/footer buffers.
 */
#ifndef PPC_TRACE_ALLOC_HOOKS_H
#define PPC_TRACE_ALLOC_HOOKS_H

enum {
    PPC_TRACE_ALLOC_PREV_MEM = 1,
    PPC_TRACE_ALLOC_TRACK_MAP,
    PPC_TRACE_ALLOC_MACHINE_LIST,
    PPC_TRACE_ALLOC_U64_LIST,
    PPC_TRACE_ALLOC_DELTA_LIST,
    PPC_TRACE_ALLOC_TAG_LIST,
    PPC_TRACE_ALLOC_BUFFER,
    PPC_TRACE_ALLOC_CHUNK_ARRAY,
    PPC_TRACE_ALLOC_CHUNK_DATA
};

#define PPC_TRACE_ALLOC_SITES 8192

#ifdef PPC_TRACE_TESTING
extern long ppc_trace_test_alloc_calls;
extern int ppc_trace_test_alloc_fail_after;
extern unsigned char ppc_trace_test_alloc_sites[PPC_TRACE_ALLOC_SITES];
int ppc_trace_test_alloc_should_fail(int site);
#define TRACE_TEST_ALLOC(site) ppc_trace_test_alloc_should_fail(site)
#else
#define TRACE_TEST_ALLOC(site) 0
#endif

#endif /* PPC_TRACE_ALLOC_HOOKS_H */
