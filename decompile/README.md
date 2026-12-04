# IBM i decompiling tools

This folder builds standalone object inspection commands for eventual
integration as tools of the reverse-engineer-anything (REA) MCP server. The
target is REA, not MasterCompiler. Build with a C11 compiler and libc:

```sh
make -C decompile
make -C decompile check
make -C decompile check-sanitize
```

Each command is non-interactive, takes input paths as arguments, writes its
machine-readable result to stdout, sends errors to stderr, and uses exit 0 for
success, 1 for invalid/unreadable input or output failure, and 2 for usage
errors. Every tool JSON has `schema_version: 1` and a `not_covered` array of
strings; it contains no timestamps or absolute input paths.
The tools use bounded, input-sized parsing and stream JSON rather than growing
an output buffer. Their compiled binaries need no repository-relative data at
run time.

| Command | Purpose | Arguments | Output schema | Example | Largest McOnTobi input: elapsed / peak RSS |
|---|---|---|---|---|---|
| `objdump-json` | Parse an object and emit parser JSON with explicit limits. | `FILE` or `--savf NAME FILE` | version 1 envelope with `not_covered` and canonical object under `object` | `decompile/build/objdump-json objects/mcontobi/ADDART.obj` | `FCUSTOMER.obj` (659,456 B): 0.0041 s / 11,724 KiB |
| `ppcdis` | Decode big-endian PowerPC words. | `--json [-b BASE] [-o OFFSET] [-n LENGTH] FILE` | version 1: `not_covered`, object basename, base, offset, instruction array | `decompile/build/ppcdis --json --base 0x1000 code.bin` | `FCUSTOMER.obj` (659,456 B): 0.0747 s / 11,692 KiB |
| `ibmi-callsites` | List PBV procedure/data imports and call sites, plus SCV and fixed-address boundaries. | `OBJECT.obj` | version 1: separate `procedure_imports`, `data_imports`, `unresolved_imports`, `other_boundaries`, and `not_covered` | `decompile/build/ibmi-callsites objects/mcontobi/ART201.obj` | `FCUSTOMER.obj` (659,456 B): 0.0025 s / 11,736 KiB |
| `savf-extract` | Extract one uncompressed save-file item. | `NAME FILE.savf` | version 1: `not_covered`, item name, byte length, extracted bytes as lowercase hex | `decompile/build/savf-extract ADDART objects/mcontobi/ROBKRAUDY2_ADDART.savf` | `FCUSTOMER.savf` (696,960 B): 0.0524 s / 11,724 KiB |

Measurements are one run on this host, with stdout redirected to `/dev/null`;
elapsed time is wall time and peak RSS is the child process high-water mark.
`savf-extract` was measured with the save file for the largest object and its
`FCUSTOMER` item. Hex output is streamed, so the JSON expansion does not need
to be retained in memory.

`ppcdis` keeps its original line-oriented output when `--json` is omitted; the
C decoder goldens still exercise that interface unchanged. `ppcdis` rejects
`--json --bench` so a requested JSON stream cannot accidentally become timing
text. `objdump-json` retains `--extract NAME OUTPUT FILE` for the C parser
tests. The REA build wraps the canonical parse result in the documented JSON
envelope; the emulator's C build defines `IBMI_LEGACY_JSON` to preserve its
byte-exact parser goldens.

## Shared implementation

The command mains `objdump_json.c` and `ppcdis.c` moved here. The emulator
continues to own the shared parser, save-file parser, and decoder in
`c/src/obj.c`, `c/src/savf.c`, and `c/src/decode.c`, with public interfaces in
`c/include/ibmi_obj.h`, `c/include/ibmi_savf.h`, and
`c/include/ppc_decode.h`. `decompile/Makefile` compiles those sources by path;
the tools do not need that source tree after linking. A later split can move
the parser and decoder into small reusable libraries, then link both the
emulator and these commands against them without changing either CLI.

## Call-site inventory comparison

`ibmi-callsites` derives imports from PBV/binding metadata, not from the
module-string vector. It reports separate procedure and data imports, their
distinct PBV and binding-symbol ordinal namespaces, object-relative offsets,
containing procedure names, instruction words, and a boundary kind for each
imported call. Unknown ordinals are `null`. It also emits
SCV instruction words (the selector is not inferred from nearby code) and
absolute high-address helper calls. The ordered pattern table in the source
separates SCV selectors, conditional absolute system hooks, and the remaining
fixed-address helpers.

Checked against `.work/task127/inventory.json` over its 21 McOnTobi objects:

| Evidence class | Tool output | Task 127 inventory | Difference |
|---|---:|---:|---:|
| Imported call sites | 429 | 429 | 0 |
| SCV sites | 127 | 127 | 0 |
| Absolute fixed-helper sites, including conditional hooks | 1,264 | 1,264 | 0 |

Every import call-site offset matched the inventory per object, including the
13 imported-data descriptor sites; all 127 SCV and 1,264 helper offsets also
matched. The import-site total includes 416 procedure-import calls and 13
imported-data descriptor calls. The helper split is 261 unconditional calls
and 1,003 conditional system hooks. There are no site-count or offset
differences to explain.

## Still manual from Tasks 127–137

These tools inspect static object bytes; they do not determine runtime
behavior or service contracts. The following analysis still needs evidence or
separate tooling:

* Task 127's trace reachability, current-stop mapping, recording/rule evidence,
  stop ranking, and cross-object runtime-service grouping.
* Task 128's ORD900 workflow and caller/callee service contracts, including
  parameter blocks, field layouts, output effects, and side effects.
* Tasks 130–131's export-table interpretation, binding-source resolution,
  bound-call execution evidence, and the exact unknown bytes that stop a run.
* Tasks 132 and 135's PUB400 capture selection, probe source/driver packaging,
  and result handoff. Static offsets here do not prove which source statement
  reaches a call or which output bytes the caller consumes.
* Task 133's contract-backed handler eligibility and observed handler effects.
* Task 134's logical/physical-file record layouts and store semantics.
* Tasks 136–137's call argument dataflow, post-call consumed-output readers,
  unconsumed volatile state, cross-site contract consistency, and probe-request
  generation.

Those are candidates for later tools after runtime captures and contracts are
available; `ibmi-callsites` deliberately reports static boundaries only.
