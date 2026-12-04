/* Per-step differential trace capture and CONTRACT.md section 5 output. */
#ifndef PPC_TRACE_H
#define PPC_TRACE_H

#include <stddef.h>
#include <stdint.h>

#include "ppc_machine.h"

/* A growable byte buffer reused by the trace writer.  The per-step entry
 * buffer grows to its high-water size and is then reset per step; completed
 * steps live in fixed-size chunks so steady-state steps allocate nothing. */
typedef struct {
    char *data;
    size_t length;
    size_t capacity;
} PpcTraceBuffer;

typedef struct {
    PpcMachine *machine;
    PpcTraceBuffer entry;   /* reusable per-step JSON buffer */
    PpcTraceBuffer *chunks; /* completed steps, in output order */
    size_t n_chunks;
    size_t chunks_capacity;
    uint64_t step_count;
    uint64_t initial_pc;

    uint64_t before_pc;
    uint64_t before_gpr[32];
    uint64_t before_partial[32];
    uint64_t before_lr;
    uint64_t before_ctr;
    uint8_t before_cr[8];
    uint16_t before_cr_unknown;
    uint16_t before_cr_so_unknown;
    uint8_t before_xer_so;
    uint8_t before_xer_ov;
    int8_t before_ca;
    int8_t before_oc;
    int8_t before_ds;
    uint8_t before_fxcc;
    uint8_t before_xer_41;
    uint8_t before_xer_type;
    uint8_t before_xer_tag;
    uint16_t before_xer_unknown;

    PpcTagList before_tags;
    PpcU64List before_unknown_tags;
    PpcU64List before_protected;
    PpcU64List before_opaque;
    /* Reusable after-state and delta scratch for the incremental set writer;
     * keeping them in the trace makes steady-state steps allocation-free. */
    PpcTagList after_tags;
    PpcU64List after_unknown_tags;
    PpcU64List after_protected;
    PpcU64List after_opaque;
    PpcU64List delta_added;
    PpcU64List delta_removed;

    int is_boundary;
    int have_instruction;
    int mem_may_change; /* store or boundary: set-based deltas may move */
    int pending;        /* an attempted step waits for success or a fault */
    char fault_type[16]; /* empty on a successful step */
    uint32_t word;
    char mnemonic[64];
    char stub_name[80];
    char rule_id[80];
    int has_rule;
    PpcInputs inputs;

    /* Reference schema selected from validated fixture metadata: 0 = 1.0
     * (ADDART bytes unchanged), 1 = 1.1 (main phase).  Default 0. */
    int schema_minor;
} PpcTrace;

void ppc_trace_init(PpcTrace *trace, PpcMachine *machine);
int ppc_trace_set_schema(PpcTrace *trace, int minor);
void ppc_trace_step_begin(PpcTrace *trace);
void ppc_trace_step_end(PpcTrace *trace);
/* Finalize the pending attempted step after ppc_run() stopped on a trap (1)
 * or boundary (2).  Returns 1 when a fault step was written.  Stop kinds 0
 * (sentinel/step limit) and 3 (check failure) write nothing. */
int ppc_trace_fault(PpcTrace *trace, int stop_kind);
int ppc_trace_write(PpcTrace *trace, const char *path,
                    const char *initial_state, char *err, size_t err_size);
void ppc_trace_free(PpcTrace *trace);

#ifdef PPC_TRACE_PROFILE
/* Test-only stage report for the task-107 profiler build; prints one
 * trace-prof line per exclusive bucket to stderr. */
void ppc_trace_profile_report(void);
#endif

#endif /* PPC_TRACE_H */
