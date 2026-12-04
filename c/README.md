# C11 Runtime (`libibmi`), ILE Compiler (`ibmic`) & PowerPC-AS Oracle (`ppcrun`)

This directory contains the pure-C11, zero-Python implementation of:

* `libibmi.a` — CPU-agnostic, stateless IBM i ILE runtime (`ibmi_dec`, `ibmi_dt`, `ibmi_msgq`, `ibmi_sql`, `ibmi_store`, `ibmi_store_ops`, `ibmi_dds`, `ibmi_dsp`, `ibmi_ws_*`, `ibmi_lib`, `ibmi_job`, `ibmi_ile_rt`).
* `ibmic` — RPGLE / SQLRPGLE / CLLE compiler (`ibmi_ir`, `ibmi_rpg_fe`, `ibmi_c_emit`) emitting native Linux `.pgm.so` / `.srvpgm.so`.
* `ibmitermd`, `ibmilib`, `ibmistore`, `ibmidsp` — Workstation/HTTP/WS daemon (fail-closed token auth), library/SAVF/SQL CLI, record store CLI, and 5250 display runner.
* `ppcrun`, `ppcdis`, `objdump-json`, `tracecmp` — PowerPC-AS object loader, disassembler, and PUB400 differential execution oracle (`include/ppc_decode.h`, `src/decode.c`, `src/machine.c`, `src/stubs.c`, `src/ppc_sql.c`).

Build and test (requires a C11 compiler, POSIX `sh`, and libc only; optional `libpq` for PostgreSQL backend):

    make                  # builds default `all` target (libibmi.a + all CLI/compiler/daemon/oracle binaries)
    make check-fast       # per-commit decoder, executor, unit & ASan/LSan gate
    make progress         # 30/31 PUB400 native *PGM/*SRVPGM differential progress gate
    make step20-test      # fail-closed compiler, auth, PG session hygiene & collation suite
    make step20-leak      # Step 20 suite under ASan + UBSan + LSan
    make no-python        # enforce zero Python files/references in the build/test tree

## Historical Decoder & Executor Goldens (Archived Reference)

* `include/ppc_decode.h`, `src/decode.c` — PowerPC-AS instruction decoder.
* `src/ppcdis.c` — `ppcdis [-b BASE] [-o OFFSET] [-n LENGTH] FILE` prints
  `"%08x: %08x  text"`, one word per line.  `ppcdis --bench FILE` reports
  decode-only words/s.
* `tests/test_decode.c` — raw `PPCD` fixture reader used for malformed and
  negative fixtures; it compares mnemonic, text, opcode, target, branch
  flags and reads/writes masks, and exercises `ppc_disassemble`.
* `tests/dis_golden.c` — streaming runner for the committed
  `tests/golden/dis/` goldens.  It expands the compact PPCG streams to the
  exact PPCD bytes, verifies MANIFEST sizes/sha256 and compares every field
  of 530 object regions (835,584 words), 83,792 vectors (including INT64/
  UINT64 boundaries) and 1,000,000 random words.  `--materialize DIR`
  publishes raw fixtures only after verification.
* `SEMANTICS.md` — execution state, unknownness/tag rules, per-opcode
  propagation, exact trap/boundary/stop text, ADDART coverage and OPENs.
* `include/ppc_machine.h`, `src/machine.c`, `src/stubs.c` — the executor,
  the stub-kind descriptor table, the conversion/DSPLY handlers and the
  recording application.
* `include/ppc_fixture.h`, `src/fixture.c`, `src/json.c`, `src/sha256.c` —
  manifest/image/state reader with sha256 verification; `ppc_plan_load`
  reads only the recording and the entry plan.
* `include/ibmi_adapter.h`, `src/adapter.c` — typed in-memory adapter from
  the image builder to the machine, with an initial-state equivalence
  check before execution.
* `include/ppc_trace.h`, `src/trace.c` — canonical CONTRACT §5 trace writer.
* `c/bin/ppcrun` — run `--fixture reference/ADDART --entry PEP|ADDART`,
  or `--obj objects/mcontobi/ADDART.obj --setup reference/ADDART/setup.json
  --recording reference/ADDART --entry PEP|ADDART`; `c/bin/tracecmp` —
  compare a C trace with a fixture trace.  The runtime never opens
  `trace-*.json`; `tracecmp` verifies it against the manifest.
  `src/ppcrun.c`, `src/tracecmp.c` are their sources.  See `EXECUTOR.md`.

Build and test (requires a C11 compiler and libc only):

    make
    make test
    make addart

`make test` runs the committed decoder goldens through `tests/dis_golden.c`
(530 object regions / 835,584 words, 83,792 vectors, 1,000,000 random words)
and the tiny `ppcdis` fixture.  A missing or mismatched golden fails; there
is no skip path.  The packed files are 14.2 MB; the goldens pin oracle commit
320edfa and every input/output hash.  `make fixtures` materializes the
verified raw PPCD files under `tests/fixtures/` for inspection. The committed
goldens are frozen at tag `python-reference`; new expectations require native
evidence.

`make addart` runs both ADDART entries from `../reference/ADDART` and
compares each C trace with the fixture trace (PEP 742 / ADDART 652 steps,
return sentinel); it is byte-identical for this fixture.
`make test-negative` runs deliberately wrong text/mnemonic/reads/writes/op/
target/flags fixtures and expects every one to fail with a MISMATCH.
`make exec_case` builds `tests/exec_case.c`, the batch state harness.
`make diff` runs `tests/diff_golden.c` against the frozen
`tests/golden/diff/` set: 23,931 instruction-level cases for every decoded
form the executor implements (seed 88; 14 fixed edge cases and 200 seeded
random cases per opcode, plus the original 169 Task 85 cases and 8 pinned
update-store cases).  The C runner verifies each word with the current
decoder and compares the complete state through exec_case `--packed`
batches.  `make diff-negative` plants missing/reordered/malformed output,
signals, hangs and output overflows.
`make stub-diff` runs `tests/stub_golden.c` over the frozen
`tests/golden/stub/` stream: 464 conversion/DSPLY states and 12 canonical
1.0/1.1 trace checks, all compared byte for byte.  `make
recording-call-diff` runs 41 frozen recording-call/SCV states plus
four C-only rejection-policy cases; `make stub-bench` reports handler wall
time and peak RSS (`getrusage`).
`make addnum` runs PEP (1459) and ADDNUM (1369) from the materialized T86
1.1 fixture in `../reference-raw/ADDNUM` and writes byte-identical
traces to `build/addnum/`; `make addnum-negative` checks the integrity,
plan, conversion, trace and 1.1 feature rejections.  `make addnum-bench`
reports per-entry wall seconds and peak RSS with tracing enabled.
`make log100` runs PEP (1480) and LOG100 (1390) from
`../reference-raw/LOG100` with recording-call/recording-scv rules and
byte-identical traces; `make log100-negative` mutates and rehashes the
fixture to check exact diagnostics, and `make log100-bench` reports the
untraced load/run split.  A traced run's wall time is dominated by trace
serialization, not by the recording handler; isolating that cost is
follow-up work.
`make ord900` runs PEP (1278) and ORD900 (1188) from
`../reference-raw/ORD900` with the `opaque-mi-scv` handler and six
recording rules; both traces are byte-identical.  `make ord900-negative`
runs 19 frozen handler unit expectations plus rehashed fixture mutations for occurrence,
input, response, skip, unknown, prepare-time, manifest and image failures;
it also proves that a SIGKILL helper and a sanitizer-stderr helper are
rejected.  `make ord900-bench` measures untraced, trace-null and trace-file
wall/RSS and allocation counts for both entries; the handler loop reports
zero allocations with tracing off.  All maintained targets use only C and POSIX `sh` (`make no-python` enforces zero Python anywhere in the working tree; the legacy Python reference lives only at the archived git tag `python-reference`).
`make conformance` is strict: it fails if the generated object/random
fixtures are missing and compares every decoder field.  `make asan` builds
with ASan+UBSan; `make ubsan` uses UBSan and `-fno-sanitize-recover=all`.
Both also run `make addart`, `make addnum`, `make log100`, `make ord900`,
`make diff`, `make image-addart`, `make image-all` and
`make image-negative-all` against their own binary.

## Gate tiers

`make check-fast` is the per-commit gate. It builds the normal tools, runs the
focused C unit checks and frozen decoder/trace goldens, runs ADDART, ADDNUM,
LOG100 and ORD900 in fixture and object mode, checks all object-mode stops,
and runs AddressSanitizer leak checks on the main fixture/object success paths
and one rejected-entry path. Its target members are the
`CHECK_FAST_*_TARGETS` data in `Makefile`.

`make check-full` runs those same fast stages, the full acceptance inventory,
the complete leak check, the ASan and UBSan target inventories, and the
Python-free reruns. `tests/check_gates.sh` creates the no-Python PATH inside
the selected build directory using tool symlinks. It runs leak, ASan and UBSan
stages in that order and removes each sanitizer tree before starting the next.
Stage output is logged in `$(BUILD)/check/`; each stage reports its name,
status and elapsed seconds. The final scan rejects sanitizer diagnostics in
any stage log. Temporary files use `TMPDIR=$(BUILD)/tmp`.

| Check family | Fast | Full | Why |
| --- | --- | --- | --- |
| Production build and focused C units | Yes | Yes | Quick compiler and core behavior feedback. |
| Frozen decoder and trace goldens | Yes | Yes | Catches changes to decoded output and canonical traces. |
| ADDART, ADDNUM, LOG100 and ORD900, fixture and object mode | Yes | Yes | Covers the four complete supported programs in both loading modes. |
| Object-mode terminal stops | Yes | Yes | Keeps the exact stop behavior and pinned traces in every commit. |
| Main-path ASan leak check | Yes | Yes | Checks primary success paths and a rejected-entry error cheaply. |
| Full `test`, negative suites, image/object corpus and complete leak check | No | Yes | Broad parser, mutation, allocation and fixture coverage takes longer. |
| ASan, UBSan and Python-free target reruns | No | Yes | These rebuild large target inventories and belong at batch boundaries. |
| Assertion-bearing benchmark targets from `gates18.sh` | No | Yes | Their correctness assertions complement the performance measurements. |

The gate inventories, including the former `gates18.sh` member list, are
Make variables rather than duplicated recipes. Use `BUILD=...` to sample a
fresh directory or keep separate fast and full build trees. To rerun one
stage while diagnosing, set `CHECK_ONLY_STAGE` to its reported stage name.

The fixed-seed decoder comparison in `tools/check_decode.py` remains a
removal blocker pending a C-only implementation; current gate checks use the
committed C goldens.

## Object parser (task 84)

* `include/ibmi_obj.h`, `src/obj.c` — bounds-checked parse of the object
  format into C structs (page directory, strings/messages, headers,
  procedures, PBV/imports, activation/relocs, binding tables, dictionary,
  exports, call sites).  Parsing only: no memory image or executor state.
* `include/ibmi_savf.h`, `src/savf.c` — uncompressed SAVF item chain and
  named extraction.
* `src/objdump_json.c` — canonical JSON (`OBJ_JSON.md`) for an object or a
  named SAVF item; `--extract NAME OUT` writes the extracted bytes.
* `tests/corpus.json`, `tests/compare_obj.py` — fixed valid-corpus manifest
  (sha256) and Python-vs-C comparison; `tests/truncate_tables.py` truncates
  every parsed table mid-record and at its count and requires a normal
  rejection (exit 1, no output, no sanitizer); `tests/fuzz_obj.py` is the
  deterministic negative/fuzz run and fails on missing/zero targeted classes;
  `tests/beyond_eof.c` checks an entry-descriptor pointer past EOF with a
  huge count against a frozen golden; `tests/obj_alloc_fail.c` injects one
  allocation failure at every index; `tests/bench_obj.py` reports C/Python
  speed.

    make test       # decoder tests + canonical JSON + truncated tables
    make fuzz       # truncated/flipped inputs; ASan build recommended
    make alloc-fail # object-parser allocation-failure sweep
    make image-alloc-fail # setup/image JSON arena allocation-failure sweep
    make harness-negative  # crashing substitute must fail the harness
    make fuzz-negative     # disabled targeted class must fail the fuzz run
    make asan
    make ubsan

## ADDART loaded image and initial state (task 87)

* `include/ibmi_image.h`, `src/image.c` — load `ADDART.obj` into the flat
  memory image and build the initial machine state: object bytes with the
  unmapped header unknown, loader relocations and tags, the runtime TOC /
  activation descriptor / init-helper table, module constants over the
  descriptor block, measured activation writes, the stacks, the TOC save
  slot and the PEP argument block (contract 1.0 sections 2-3).
* `src/mkimage.c` — `bin/mkimage --obj FILE --setup FILE [--setup-sha256
  HEX] --entry PEP|NAME --out DIR [--usage]` writes `image-<entry>.json`,
  `image-<entry>.bin` and `state-<entry>.json`.  It reads only the object
  and the setup fixture; the optional digest is a trusted input checked
  before parsing, and `--usage` reports wall time and getrusage peak RSS.
* `../reference/ADDART/setup.json` — the separate, hashed setup-input
  fixture (generated by `../tools/export_setup.py`): runtime layout,
  stacks/sentinel/PEP conventions, measured activation bytes and startup
  flags, INIT effect metadata and system constants.  The loader rejects any
  field outside the whitelist and any object sha mismatch.
* `PROVENANCE.txt` — every non-object byte range and its source.
* `tests/image_compare.c`, `tests/provenance_report.c`,
  `tests/image_suite.c` — byte identity, provenance freshness and the
  relocation/code/setup/truncation negative proof.  The suite drives
  objdump-free C object parsing and every child through `tests/run_child.c`.

    make image-addart    # both entries byte-identical to reference/ADDART
    make image-negative  # mutations show their computed effects

## Generalized setup and image-all (task 92)

The image builder is object-driven; the setup fixture carries the per-program
values.  Three setup documents are accepted: schema 1.0 / kind
`addart-setup` (the committed ADDART fixture), schema 1.1 / kind
`ibmi-image-setup`, and schema 1.2 / the same kind.  The 1.2 whitelist is
the 1.1 list plus optional `memory.record_buffers`: an array of
`{address, length}` regions that start unknown because the program owns
emulator record buffers.  The field is absent (not empty) for unaffected
programs; a present field must be non-empty, inside the image and
non-overlapping.  Only the unknown mark is applied -- the setup carries no
bytes, tags, pointers or B0/B1 contents.  The 1.1 and 1.0 documents remain
valid unchanged.

`src/image.c`'s private setup parser and image/state document writer share
one JSON tree backed by a per-document arena.  Nodes, strings, keys and
child arrays are bump-allocated from never-moving blocks; arrays grow
geometrically and are copied into the arena, so there is no malloc per
node, per member or per array element.  One document is active at a time
and is freed as a whole; the serialized bytes, key order (the writer sorts
object keys) and setup validation are unchanged.  A document-owned sticky
failure flag makes any ignored put/push or helper allocation failure
refuse serialization, so an incomplete tree cannot be returned as
success.  The writer stages image/state/bin in unique temporary files and
renames them only after all three are complete, so a failure before
publication never unlinks or truncates a pre-existing destination.  Each
rename is atomic per file; the three renames are not one transaction, so
a rename failure after the first can leave a partially replaced set.  `make image-alloc-fail`
fails exactly one allocation index at a time in parse -> build -> write,
including arena growth and the parser scratch; every attempt must fail
without leaving any file (temporary or final) or succeed
byte-identically.  The sweep also seeds a valid output set, fails before
the first write and at a late allocation after the image/bin temporaries,
and verifies the destination bytes are unchanged.  An over-long output
path covers the path-construction cleanup.

* `../tools/export_setup.py --name OBJ --out FILE` writes setup.json and
  setup.sha256 from the frozen Python reference; `--all` writes every
  committed setup; `--archival-addart-out` copies the verified committed
  ADDART bytes without re-emitting them.
* `reference/<OBJ>/setup.json` + `setup.sha256` — the loader setup input
  for every program, beside its committed fixtures and out of the manifest
  (T86's per-object loader allow-list).  The object sha inside the setup
  binds it to the `.obj`; ADDART's bytes stay archival.
* `make reference-raw` materializes the packed T86 fixtures into
  `../reference-raw` (gitignored), verified against each manifest; that one
  tree is the expected side for every image comparison.  A stamp over every
  committed reference source makes a changed fixture/manifest force a fresh
  materialization (or fail); an existing raw tree is never reused silently.
  `make reference-raw-check` runs that stale-tree regression in a scratch
  copy and is part of `make test`.  The materializer is C (`build/refmat`);
  `make refmat-negative` drives its failure and cleanup cases.  The
  Reference data is frozen and checked by the native C materializer; new
  expectations come from native evidence. The Python comparison oracle is
  archived at tag `python-reference`.
* `tests/image_compare.c` — absolute document-shape check first, then leaf
  comparison with only the documented 1.1 wrapper projections; every
  projection validates its value and everything else, including the
  module-constants source label, is exact.  Its `--self-test` builds matched
  and malformed pairs to prove missing fields, wrong values, unexpected keys
  and altered masks/tags are rejected before any byte-equality shortcut.
* `tests/image_suite.c`, `tests/export_setup_check.py` — 16-program image
  parity, per-program setup negatives and exporter determinism/ADDART
  archival proof.  `image-all` no longer depends on the producer check.
* `tests/bench_coverage.sh`, `tests/leak_paths.sh` — POSIX sh drivers for
  the paired coverage baseline/candidate timing and the ASan success/error
  path leak gate (new harnesses stay shell/C; Python stays the oracle).

    make setup-export        # deterministic exports; ADDART archival kept
    make reference-raw       # materialize the accepted T86 fixtures
    make image-all           # 8 entries (ADDART, ADDNUM, LOG100, ORD900)
    make image-negative-all  # digest, object-binding and field mutations
    make comparator-negative # comparator shape/value/tag negative proof
    make bench-coverage      # paired byte-array vs bitset coverage timing
    make leak-check          # ASan detect_leaks=1 on success and error paths

## ppcrun --obj: load and run from the .obj (task 89)

`c/bin/ppcrun --obj ADDART.obj --setup reference/ADDART/setup.json
--recording reference/ADDART --entry PEP|ADDART [--trace out.json]` builds
the loaded image and initial state in memory with `src/image.c`, copies it
through the typed `src/adapter.c` (memory, unknownness, tags, registers,
nullable XER fields, constants and counters), verifies the copy against the
image, and only then installs the recording/stub plan and executes.  It
never creates or reads a temporary image/state file.  Fixture-assisted:
activation setup and boundary recording still come from `reference/ADDART`
(`setup.json`, `recording.json`, `entry-<entry>.json`, `manifest.json`).
The setup hash is pinned in `src/run_obj.c` (the task-87 `setup.sha256`
digest); `--setup-sha256` exists only to rehash a deliberately mutated
setup in the semantic negative proof.  `ppc_audit_check` enforces the read
allow-list; `tests/obj_audit.c` proves it externally with an `LD_PRELOAD`
logger.  Every audit child runs through the shared `tests/run_child.c`
runner: its own process group, a deadline that keeps applying until the
child is reaped (SIGKILL to the group), a per-stream capture cap and a
pipe-read error treated as failure.  The same C driver plants the defects
it must catch, and preloads the ASan runtime first when the traced binary
is an ASan build.

    make addart-obj      # both entries via --obj, traces byte-identical
    make obj-negative    # integrity rejections + executed code/reloc changes
    make obj-audit       # no image-*/state-*/trace-* read in --obj mode
    make addart-bench    # fresh-process load/run time and peak RSS
