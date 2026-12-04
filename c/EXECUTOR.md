# C executor and ADDART fixture playback

`c/bin/ppcrun` is the fixture-driven PowerPC-AS executor for the task-80
reference.  It is a C11 port of the frozen `ppc_as.Interpreter` semantics
(`SEMANTICS.md`) and runs `ADDART` from `reference/ADDART/` alone.  Since
task 89 it can also load the image and initial state from
`objects/mcontobi/ADDART.obj` in memory (`--obj`).

* `include/ppc_machine.h`, `src/machine.c` — GPRs with 64-bit unknown masks,
  CR (whole-field and SO-only unknownness), XER 32..43 and nullable CA/OC/DS,
  LR/CTR/PC, flat memory with byte-granular `unknown_mem`, 16-byte tags,
  unknown tags, pointer protection and opaque pointer results, system
  constants, guest-store commit rules, and the `_partial_guard`/`execute`
  port.  All wrapping arithmetic is unsigned.
* `include/ppc_fixture.h`, `src/fixture.c` — manifest, image, state, stub
  plan and recording reader.  It verifies every non-trace sha256 named by
  `manifest.json` (and the image bin/segment/whole-memory and state hashes)
  before restoring state.  It never opens `trace-*.json`.
* `include/ppc_json.h`, `src/json.c`; `include/ppc_sha256.h`, `src/sha256.c`
  — bounds-checked JSON and SHA-256, no external dependencies.  A parse
  returns one arena-owned document root; accessor results are borrowed, and
  `json_free(root)` releases every node, key, string and child array at once.
  Callers must not free subtrees or keep borrowed pointers past that call.
* `src/stubs.c` — the exported stub plan (transparent, unknown-result,
  compiler-helper, opaque init/epilog, boundary, recording, conversion and
  DSPLY) as one descriptor table, with full per-call input validation
  before any response byte is applied.  Conversion helpers cover
  `bla 0x4B8001C3`, `0x4B800183` and `0x4B8001D3`; DSPLY decodes its
  cp037 message to UTF-8 with an explicit length (embedded NULs kept).
  The same table also carries `curruser`, the runtime import
  `_QRNX_GET_CURRUSER` (QSYS/QRNXIE): its caller contract is
  `.work/task137/contracts.md`, and the handler writes the 10 CP037 bytes
  of the run's job user at the tagged quad the caller built at
  descriptor +32.  No return register is a defined output.  The job user
  is run state (`--job-user NAME`), never a compiled-in default; an absent
  name, more than 10 characters, or an unknown descriptor/output pointer
  stops before any byte is written.  `make curruser-accept` checks the
  native ART201/ORD202 dump bytes, the ART202 new stops and the ART201
  post-call register state; the ART201 recording rule stays because the
  recorded run itself leaves the automatic output field unknown.
  Two identity-dispatch rows implement `quscrtus` and `qusptrus` for the
  MI `scv 0x440000E1` program-call selector, which is shared by every
  program call.  Dispatch is the object identity `ibmi_name_resolve()`
  returns for the caller's r4 system pointer (the second quad of the
  16-byte pointer copied from LOG100 static `+0x220` / `+0x230`), never
  the caller's program counter; an unknown pointer stops before any write.
  The job's user-space table stores the 20-byte EBCDIC name, size, initial
  byte and contents; the 64-KiB contents arena is reserved at machine
  setup above the image's stack/local regions and is rejected if it
  overlaps a loaded image span, so the call path allocates nothing.
  `QUSCRTUS` fills with the caller's initial value and honours `*YES`;
  `QUSPTRUS` writes the native `0x8000000000000000`-tagged 16-byte pointer
  into the caller's receiver.  A missing arena entry is a named stop, never
  a zero pointer.  `make user-space-accept` checks the 1480-step LOG100 PEP
  end, the 5000-byte `SAMLOG    ROBKRAUDY2` contents and the absent-entry
  stop; `--user-space-out FILE` writes the final table as JSON for the
  check.  `--image-out FILE` writes the machine's step-0 state (bytes in
  `FILE.bin` plus the unknown mask) after activation init and all run
  inputs, before the first instruction; the known-in-both check folds the
  all-C trace from it.
* `include/ppc_trace.h`, `src/trace.c` — canonical CONTRACT §5 trace with
  the 8-KiB memory-run splitting, net unknownness deltas and per-step
  register/CR/XER/tag deltas.  `ppc_trace_set_schema()` selects 1.0 (the
  ADDART bytes, unchanged) or 1.1 (main-phase `phases`,
  `phase_transitions` and `stop.phase` derived from the run); text call
  arguments use Python's canonical `ensure_ascii` escaping.
* `src/ppcrun.c`, `src/tracecmp.c`; `bin/ppcrun`, `bin/tracecmp` — the
  runtime and the separate comparison tool.  `tracecmp` verifies the
  expected trace against the manifest, then compares it step by step and
  prints the first divergence with the JSON path and both values.

## Commands

    make
    make addart
    make stub-diff
    make stub-bench

`make addart` runs PEP (742 steps) and ADDART (652 steps), writes
`build/trace-<entry>.c.json`, and compares each against the fixture trace.
The comparison is byte-for-byte in practice (the writer follows the same
canonical JSON rules); `tracecmp` also compares parsed values and reports
the first difference when bytes differ.

    c/bin/ppcrun --fixture reference/ADDART --entry PEP|ADDART [--trace FILE]
    c/bin/ppcrun --fixture reference/ADDART --entry PEP --bench
    c/bin/ppcrun --fixture ../reference-raw/LOG100 --entry PEP \
        --service quscrtus+supersedes --service qusptrus+supersedes \
        --service-log FILE --user-space-out FILE

`--bench` prints the smoke row plus execution-only seconds (trace off) and
peak RSS; it is labelled `ADDART-fixture-execution`.

`make addnum` materializes the T86 1.1 reference once into
`build/reference-raw` (shared by every build variant) and runs PEP and
ADDNUM from `build/reference-raw/ADDNUM`, writing `build/addnum/trace-*.c.json`.
Tracecmp verifies each expected trace against the fixture manifest before
the byte comparison.  `make addnum-negative` covers image integrity, a
`dsply` to `boundary` plan mutation, an unimplemented conversion word,
expected-trace mutation with and without a consistently rehashed manifest,
and unsupported 1.1 rules/activation phases.  `make addnum-bench` reports
per-entry wall seconds and peak RSS with the trace path enabled.

The trace writer keeps sparse before/after sets and scans memory, tags and
pointer protection only on steps that can change them (stores and boundary
stubs), so capture cost follows the emitted deltas instead of the 4 MiB
image.

    c/bin/ppcrun --obj objects/mcontobi/ADDART.obj \
        --setup reference/ADDART/setup.json --recording reference/ADDART \
        --entry PEP|ADDART [--trace FILE] [--print-opens]
    make addart-obj   # both entries via --obj, byte-identical traces

Object mode builds the image and initial state with `src/image.c`, copies
them through the typed adapter in `src/adapter.c` (which verifies memory,
unknownness, tags, GPRs, LR/CTR, CR/XER unknownness, nullable CA/OC/DS,
system constants, entry/static/code addresses and zeroed counters), then
loads the recording and entry plan with `ppc_plan_load`.  Plan metadata must
agree with the object-derived entry pc, static base and program name; it
never replaces the computed initial state.  Fixture-assisted: activation
setup and boundary recording still come from `reference/ADDART`
(`setup.json` is hash-pinned in `src/run_obj.c`; the plan and recording are
verified against `manifest.json`).  `--print-opens` lists the five input
files; `tests/obj_audit.c` confirms externally that no image, state or
trace file is read, with per-run deadlines, a capped capture and a
process-group SIGKILL through the shared `tests/run_child.c` runner, and
plants the defects it must catch.  `make
obj-negative` separates hash-rejection negatives
from consistently rehashed code/relocation mutations that execute
differently.  `make addart-bench` reports fresh-process in-memory load,
execution-only and fork+exec wall seconds plus the child's peak RSS for
both modes.

`make stub-diff` builds `c/tests/stub_golden.c` and runs the frozen
`c/tests/golden/stub/` stream: 464 focused cases compare conversion helpers
and DSPLY against the Python-derived state (complete machine state, call
events, errors), and 12 checks compare canonical 1.0/1.1 traces including the
Python-derived `calls_added`.  `make recording-call-diff` runs 41
recording-call/SCV differential cases plus 4 C-only rejection-policy cases.
Python appears only in `tools/regen_stub_goldens.py`, outside make; the
runtime path never imports Python.

`make stub-bench` runs `c/tests/stub_bench.c` against the same handlers in a
preallocated machine and prints wall seconds, steps/s and peak RSS from
`getrusage`.  Conversion has no heap allocation; DSPLY makes one
right-sized allocation (no temporary copy).  `PpcCallArg` is a compact
24-byte tagged union (the proposed inline `char text[256]` would make the
four-argument call more than 1 KiB), so `PpcCall` is 192 bytes.

## Branch target policy

The decoder separates the textual target from the executor's next PC.  A
relative branch whose exact Python target would be negative or above
`UINT64_MAX` is represented with `target_negative`/`target_high`; the
executor never casts a target back to `int64_t`.  A taken branch does
`pc = insn.target` exactly as `ppc_as.py:1864-1879` does; `bc` forms first
apply `cond_ok` (`ppc_as.py:1007-1020`).  ADDART's targets are all inside
`[0, UINT64_MAX]`, which is the supported address range; outside it the
executor stops with an explicit diagnostic instead of wrapping.

## Bounds and single-instruction tests

Every guest address is checked before a memory, unknown-byte or tag array
is indexed.  The partial-load and quad guards compute their spans with
unsigned arithmetic that does not wrap; a span outside the image follows
the same short-slice or range-trap behaviour as `ppc_as.py` (including the
`memory access out of range: 0x... + size` stop).  `mulld`/`mulldo` use the
magnitude product and two's-complement negation, with the mulldo overflow
and XER.SO rule from `ppc_as.py:932-938,1713-1719`.

`c/tests/exec_case.c` builds a state from a JSON case array, one object or
a `--packed` batch from the frozen stream, runs up to `max_steps` steps
and prints the full contract state.  `c/tests/diff_golden.c` reads the
versioned `c/tests/golden/diff/` set, validates every word with the
current C decoder, and compares the complete state for 23,931 cases (seed
88): 14 fixed edge cases plus 200 seeded random cases for each of the 111
decoded forms, the original 169 Task 85 cases and 8 pinned update-store
cases.  Every case compares GPRs and unknown masks, CR, XER, LR/CTR, PC,
the complete small memory image, unknownness, tags, pointer protection,
system constants, steps, counters and the exact stop text.  The branch
policy is frozen separately: Python's unbounded PC versus the documented C
out-of-range branch stop.  `make diff` runs the C runner; `make asan` and
`make ubsan` run it against their sanitizer builds.
`tools/regen_diff_goldens.py` is the only Python in this path and runs
outside make.

## Scope and tests

`make test` keeps the decoder conformance suite; `make addart` exercises
the executor.  `make asan` and `make ubsan` run both (and build
`exec_case`).  The negative proof (instruction and recording mutations,
terminal stop, unknownness) is in `.work/task85/negative.txt`.
