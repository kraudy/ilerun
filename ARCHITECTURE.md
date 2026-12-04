# `ilerun` Architecture & Step 3 Compiler Evaluation

## 1. North Star ("Lucky Star")

The goal of `ilerun` is a **stateless, cloud-native IBM i ILE runtime for Linux** that lets organizations run existing RPGLE, SQLRPGLE, CLLE, DDS, and Display File (DSPF) workloads inside **Docker and Kubernetes** without expensive application rewrites.

Core architectural invariants:

1. **Stateless Execution & Explicit Job Contexts**
   - `libibmi` carries **zero hidden process-global mutable state**. Every job's library list (`IbmiLibList`), program message queue (`IbmiMsgQueue`), display session (`IbmiDspSession`), open file handles (`IbmiStore`), and SQL cursor state live in caller-owned context structs with deterministic teardown.
   - Pods scale horizontally behind Kubernetes load balancers or queue workers; ephemeral job state starts fresh per request/session and leaves zero leaks (`hot_allocs == 0` on hot paths; ASan/UBSan/LSan clean).
2. **PostgreSQL Persistence at Scale (Pluggable `IbmiStore` Seam)**
   - Persistent physical/logical files (PF/LF), SQL tables, and shared data areas sit behind the storage seam (`IbmiStore`).
   - Local development, CI, and single-node restores use atomic filesystem generations (`<lib>/<FILE>/`) or zero-copy uncompressed `.savf` containers.
   - Production Kubernetes deployments swap the storage backend to **PostgreSQL** (`libpq`), storing IBM i byte-exact records, keyed indexes, unique constraints, and SQL tables durably outside stateless pods.
3. **Strict Domain Separation & Low Resource Footprint**
   - CPU-agnostic IBM i OS/runtime logic (`libibmi.a`) has **zero dependency** on PowerPC-AS emulator internals.
   - Control flow stays shallow and data-driven (enums + static descriptor tables), written strictly in **C11 and POSIX `sh`** (zero Python anywhere in the build, test, or runtime stack).
4. **Permanent PUB400 Ground-Truth Verification Oracle**
   - Real IBM i binaries (`.obj` / `.savf`) compiled on PUB400 (`ROBKRAUDY2` / `ROBKRAUDYB`) remain our permanent behavioral oracle.
   - Both the PowerPC-AS execution path and future Step 3 Linux-native compiled `.so` modules execute against the **exact same `libibmi` runtime**, ensuring we never drift from real IBM i semantics.

---

## 2. Dual-Target Shared `libibmi` Architecture & Verification Oracle

One stateless `libibmi.a` runtime powers **both** execution targets and **all** storage/terminal adapters:

```text
+--------------------------------------+      +---------------------------------------------+
|  TARGET A: Native PUB400 Oracle      |      |  TARGET B: Step 3 Linux-Native ILE Compiler |
|  (Continuous Ground-Truth Verifier)  |      |  (Production Cloud / Kubernetes Fast Path)  |
|                                      |      |                                             |
|  PUB400 .obj / .savf (*PGM/*SRVPGM)  |      |  RPGLE / SQLRPGLE / CLLE / DDS Source       |
|                |                     |      |                |                            |
|                v                     |      |                v                            |
|  PowerPC-AS Layer (strictly isolated)|      |  ibmic Frontend -> Typed IBM i Mid-IR       |
|   - decode / obj / image / ile_init  |      |                |                            |
|   - machine / run_obj / adapter      |      |                v                            |
|   - Thin ABI shims:                  |      |  Backend Emitter (C11 default; optional .ll)|
|     stubs.c, ppc_sql.c, ppcrun.c     |      |   -> clang/gcc -O2 -> native Linux .so      |
+------------------+-------------------+      +----------------------+----------------------+
                   |                                                 |
                   |  (Same C11 API, same semantics, zero drift)     |
                   +-----------------------+-------------------------+
                                           |
                                           v
+===========================================================================================+
|                    CPU-AGNOSTIC, STATELESS `libibmi.a` RUNTIME                            |
|             (Zero PowerPC-AS headers, zero global mutable state, C11 only)                |
|                                                                                           |
|  +--------------+  +--------------+  +--------------+  +---------------+  +------------+  |
|  |   ibmi_dec   |  |   ibmi_dt    |  |  ibmi_msgq   |  |   ibmi_sql    |  |  ibmi_lib  |  |
|  | 64/128-bit   |  | EBCDIC date/ |  | QMHSNDPM /   |  | Lexer, SQLCA, |  | *LIBL,     |  |
|  | packed/zoned |  | time/dur/DTZ |  | RMVPM/RCVPM  |  | codecs,RUNSQL |  | RSTLIB,    |  |
|  | (stack-only) |  | table-driven |  | RCVM0100/200 |  | DDL/DML exec  |  | WRKOBJ,SAVF|  |
|  +--------------+  +--------------+  +--------------+  +---------------+  +------------+  |
|                                                                                           |
|  +---------------------------------------+   +-----------------------------------------+  |
|  |          ibmi_store + ibmi_dds        |   |         ibmi_dsp + ibmi_ws_*            |  |
|  |  Byte-preserving PF/LF, keys, RRN,    |   |  24x80 screen, SFL, INDDS, AID->KA/KY,  |  |
|  |  DDS parser, atomic generations       |   |  option/response indicators             |  |
|  +-------------------+-------------------+   +--------------------+--------------------+  |
+======================|============================================|=======================+
                       |                                            |
        Pluggable Storage Seam                       Pluggable Terminal Seam
           (`IbmiStore`)                               (`IbmiTerminalOps`)
                       |                                            |
      +----------------+----------------+          +----------------+----------------+
      |                |                |          |        |              |         |
      v                v                v          v        v              v         v
+-----------+   +-------------+   +----------+ +--------+ +-------+  +----------+ +------+
| Local Dir |   | Uncompressed|   |PostgreSQL| |Scripted| |Local  |  |TN5250    | |Web / |
| Atomic Gen|   | .savf (RO / |   |(libpq)   | |Testing | |5250   |  |Server    | |HTTP/ |
| (Dev/CI)  |   |  in-memory) |   |(K8s Prod)| |(CI/E2E)| |TUI    |  |(tn5250rs)| |WS UI |
+-----------+   +-------------+   +----------+ +--------+ +-------+  +----------+ +------+
```

### Continuous Ground-Truth Differential Verification

Because Target A and Target B link against the exact same `libibmi.a`:

1. Compile an RPGLE / SQLRPGLE / CLLE test program on **PUB400** into `.obj`/`.savf` and run it under `ppcrun` (Target A) with deterministic inputs, database fixtures, and DSPF scripts.
2. Compile the **exact same source** with the Step 3 Linux compiler into a native `.so` (Target B) and run it against the identical `IbmiStore` and `IbmiTerminalOps` script.
3. Assert byte-for-byte parity on persisted store rows, screen buffers/AIDs, program message queue entries, return values, and SQLCA state. Any divergence immediately pinpoints a compiler lowering bug rather than a runtime ambiguity.

---

## 3. Domain Map & Module Boundaries

### 3.1 CPU-Agnostic `libibmi.a` Runtime Domains

Every module in `libibmi.a` compiles with `-std=c11 -Wall -Wextra -Werror` and **must never include** `ppc_machine.h`, `ppc_decode.h`, or any PowerPC-AS header. Standalone tools (`ibmilib`, `ibmistore`, `ibmidsp`) and `libibmi_test` link **only** against `libibmi.a` to enforce this isolation at link time.

| Domain | Files | Responsibility | Key Contracts / Invariants |
| :--- | :--- | :--- | :--- |
| **Decimal (`ibmi_dec`)** | `c/include/ibmi_dec.h`, `c/src/ibmi_dec.c` | Fixed-point IBM i packed & zoned decimal (`1..31` digits, 64-bit & 128-bit `ADD`/`SUB`/`MUL`/`DIV`/`SHIFT`, overflow/divzero traps) | 100% stack-only, `hot_allocs == 0`, zero global state |
| **Date/Time (`ibmi_dt`)** | `c/include/ibmi_dt.h`, `c/src/ibmi_dt.c` | Table-driven EBCDIC date/time conversions (`*ISO`/`*USA`/`*EUR`/`*YMD`/`*DMY`), duration arithmetic (`DAYS`/`MONTHS`/`YEARS`, leap-year clamping), DTZ timestamp formatting | Static `dt_pairs[]` table, Howard Hinnant civil-day math, zero heap allocations |
| **Message Queue (`ibmi_msgq`)** | `c/include/ibmi_msgq.h`, `c/src/ibmi_msgq.c` | Program message queue (`QMHSNDPM`, `QMHRMVPM`, `QMHRCVPM`, `RCVM0100`/`RCVM0200`) | Caller-owned `IbmiMsgQueue`, zero heap allocations, strict multi-instance isolation |
| **Storage (`ibmi_store` + `ibmi_dds`)** | `c/include/ibmi_store.h`, `c/src/ibmi_store.c`, `c/src/ibmi_dds.c` | Byte-preserving PF/LF record store, keyed lookups (`SETLL`/`CHAIN`/`READE`/`WRITE`/`UPDATE`/`DELETE`), DDS PF/LF/DSPF parser, atomic symlinked disk generations | Clean seam for future **PostgreSQL (`libpq`)** storage backend (vtable `IbmiStoreOps`) |
| **Display / Workstation (`ibmi_dsp`)** | `c/include/ibmi_dsp.h`, `c/src/ibmi_dsp.c`, `c/src/ibmidsp.c` | 24×80 5250 screen + subfile model, pluggable `IbmiTerminalOps` vtable (`on_write`, `on_exfmt`, `destroy`), CPU-agnostic `ibmi_ws_*` buffer-level ops + INDDS + AID→KA/KY | Decouples screen semantics from transport (scripted / local TUI / `tn5250-rs` / Web) |
| **Library & SAVF (`ibmi_lib` + `ibmi_savf`)** | `c/include/ibmi_lib.h`, `c/src/ibmi_lib.c`, `c/include/ibmi_savf.h`, `c/src/savf.c`, `c/include/ibmi_savf_dspf.h`, `c/src/ibmi_savf_dspf.c`, `c/src/ibmilib.c` | `*LIBL` resolution (directories + `.savf` containers), native 0x1901 DSPF & `*DTAARA` & PF/LF dataspace parsing, `RSTLIB` (`ibmi_lib_restore_savf`), `WRKOBJ` (`ibmi_lib_list_objects`), standalone `ibmilib` CLI | Zero PowerPC-AS dependency; `ibmilib rstlib`/`wrkobj`/`runsql` links only `libibmi.a` |
| **SQL Core (`ibmi_sql`)** | `c/include/ibmi_sql.h`, `c/src/ibmi_sql.c` | CPU-agnostic SQL lexer (`IbmiSqlTokKind`), `SQLCA` builder, CP037/packed/zoned/varchar field codecs, standalone `ibmi_sql_exec_script` (`CREATE TABLE`, `INSERT`, `UPDATE`, `DELETE` against `IbmiStore`) | Zero PowerPC-AS dependency; shared by `ibmilib runsql`, `ppc_sql.c`, and Step 3 `SQLRPGLE` |
| **Job & Runtime Dispatch (`ibmi_job` + `ibmi_ile_rt`)** | `c/include/ibmi_job.h`, `c/src/ibmi_job.c`, `c/include/ibmi_ile_rt.h`, `c/src/ibmi_ile_rt.c` | Job-scoped `*LIBL`, per-job isolated `QTEMP` (private `/tmp/ilerun_qtemp_*` on local storage and unique `qtemp_<pid>_<ptr>_<ns>` schemas on PostgreSQL with deterministic `DROP SCHEMA ... CASCADE` teardown in `ibmi_job_free()`), overrides, data areas, async-signal-safe `IbmiSafeSpawn`, dynamic `*PGM`/`*SRVPGM` `.so` loader, and ILE runtime helpers (`CHGLIBL`, `ADDLIBLE`, `RMVLIBLE`, `CRTDTAARA`, `CHGDTAARA`, `RTVDTAARA`, `OVRDBF`, `DLTOVR`, `CLRPFM`, `CPYF`, `RUNSQL`, `CALL`). | Zero PowerPC-AS dependency; shared by `ibmic`, `ibmitermd`, and `ibmilib` |
| **Identity & Support** | `c/include/ibmi_name.h`, `c/src/ibmi_name.c`, `c/src/json.c`, `c/src/sha256.c`, `c/src/ebcdic_tables.h` | Object identity descriptors & handle lookup, JSON/SHA-256 helpers, CP037↔ASCII translation tables | Shared low-level utilities with zero emulator coupling |

### 3.2 PowerPC-AS Emulator & ABI Adapter Layer (Target A Only)

Strictly isolated from `libibmi.a`. Never linked into `ibmilib` or native `.pgm.so` modules:

| Component | Files | Responsibility |
| :--- | :--- | :--- |
| **ISA Decoder** | `c/include/ppc_decode.h`, `c/src/decode.c` | PowerPC-AS instruction decoding (64-bit PPC + IBM i AS extensions: 128-bit `lq`/`stq`, `selri`, `scv`, `bla 0x4B80xxxx`) |
| **Object & Image Loader** | `c/include/ibmi_obj.h`, `c/src/obj.c`, `c/include/ibmi_image.h`, `c/src/image.c`, `c/include/ppc_ile_init.h`, `c/src/ile_init.c` | Native IBM i `*PGM`/`*SRVPGM` container parser, flat guest image assembly, ILE activation/TOC/static initialization |
| **Guest CPU & Memory** | `c/include/ppc_machine.h`, `c/src/machine.c`, `c/src/run_obj.c`, `c/src/adapter.c` | Guest GPR/FPR/CR/XER/LR/CTR state, 16-byte tagged pointer memory model, execution loop |
| **Thin ABI Shims** | `c/src/stubs.c`, `c/src/ppc_sql.c`, `c/src/ibmi_cl.c`, `c/include/ppc_stubs_internal.h`, `c/src/ppcrun.c` | Marshal PowerPC-AS `scv` / `bla` / `QSQROUTE` / CL / DSPF register & guest-memory contracts directly into `libibmi` (`ibmi_dec`, `ibmi_dt`, `ibmi_msgq`, `ibmi_sql`, `ibmi_ws_*`). Note: `libibmi.a` has zero application-specific overrides; oracle-only helpers (such as McOnTobi's `CRTORD` `*CMD` wrapper in `ibmi_cl.c` and static oracle object descriptors in `ibmi_name.c`) exist solely to run the external PUB400 differential corpus (`IBMI_CORPUS_DIR`). |
| **Oracle & Verification Harnesses** | `c/src/trace.c`, `c/src/tracecmp.c`, `c/src/fixture.c`, `c/src/audit.c`, `c/src/refmat.c` | Golden trace capture/diff, allocation-free hot-path verification, fixture materialization |

### 3.3 Cloud Storage & Workstation Seams (Step 2 → Production K8s)

- **PostgreSQL Backend (`IbmiStore` seam)**:
  - Keep `IbmiStore` callers (both PowerPC-AS DB shims and Step 3 native `.so` modules) oblivious to storage location by routing `open`/`close`/`chain`/`setll`/`read`/`write`/`update`/`delete` through a backend vtable (`IbmiStoreOps`).
  - Map each IBM i physical file to a PostgreSQL table carrying both typed SQL columns (for external analytics and `SQLRPGLE` queries) and deterministic IBM i key collation/RRN ordering, using row-level `SELECT ... FOR UPDATE` for IBM i record locks (`IBMI_STORE_LOCKED`).
- **Workstation / Terminal Backend (`IbmiTerminalOps` seam)**:
  - `IbmiDspSession` delegates screen I/O to `on_write` / `on_exfmt` / `destroy` callbacks while `ibmi_ws_*` handles all IBM i buffer packing, INDDS, inline option/response indicators, and AID→KA/KY translation once in `libibmi.a`.
  - Swap scripted tests, local terminal TUI, `tn5250-rs` TCP sessions, or stateless HTTP/WebSocket frontends without touching a single line of application or emulator logic.

---

## 4. Step 3 Compiler Architecture & LLVM IR vs C11 Evaluation

### 4.1 Compiler Pipeline & Why a Typed IBM i Mid-IR Comes First

Regardless of backend choice (C11 or LLVM IR), IBM i languages share rich domain semantics that **must not** be lowered directly from raw syntax to machine instructions:

```text
  Fixed/Free RPGLE (.rpgle) ──┐
  Embedded SQL (.sqlrpgle) ───┼──> Frontend Parsers ──> Typed IBM i Mid-IR ──> Backend Emitter
  Control Language (.clle) ───┘       (C11 only)         (Canonical IR)          |
  DDS / Copybooks (.dds/.cpy) ─┘                                                 ├──> [Default] Structured C11 (.c + #line)
                                                                                 |       -> clang -O2 / gcc -O2 -> native .so
                                                                                 |
                                                                                 └──> [Optional Future] Textual LLVM IR (.ll)
                                                                                         -> opt/llc or clang -O2 -> native .so
```

Why the **Typed IBM i Mid-IR** is the true heart of Step 3:

1. **Fixed-format + Free-format RPGLE Unification**: Normalizes column-oriented F/D/C/O specs and modern `dcl-f`/`dcl-s`/`dcl-ds`/`dcl-proc` into one typed IR with explicit packed (`Packed(p,s)`), zoned (`Zoned(p,s)`), EBCDIC `Char(n)` (blank-padded `0x40`), `VarChar(n)`, `Date`/`Time`/`Timestamp`, data-structure overlays (`OVERLAY`/`LIKEDS`/`OCCURS`), indicator arrays (`*IN01..*IN99`, `*INLR`), and `EVAL(H)` half-adjust rounding rules.
2. **Embedded SQL (`SQLRPGLE`) Lowering**: Translates `EXEC SQL` statements (`DECLARE CURSOR`, `OPEN`, `FETCH`, `SELECT INTO`, `INSERT`/`UPDATE`/`DELETE`, host variables `:var`) into parameterized `ibmi_sql` / PostgreSQL calls plus exact `SQLCA` (`SQLCOD`, `SQLSTATE`, `SQLERRD`) updates.
3. **Structured Control Flow & Error Trapping**: Lowers RPG `MONITOR`/`ON-ERROR`, `(E)` extender status codes (`%ERROR`, `%STATUS`, `%EOF`, `%FOUND`), and CL `MONMSG` into explicit error-edge CFGs without requiring C++ exceptions or `setjmp`/`longjmp` on hot paths.
4. **Uniform `IbmiJobCtx *` Threading**: Every compiled procedure receives an explicit `IbmiJobCtx *job` pointer holding `*LIBL`, `IbmiMsgQueue`, open `IbmiStore` handles, `IbmiDspSession`, and SQL cursors — preserving 100% statelessness across concurrent threads/pods.

### 4.2 Concrete Evidence-Backed Benchmark: LLVM IR vs C11 on This Machine

#### Test Environment & Methodology

- **Hardware / OS**: AMD Ryzen 7 5700U (16 threads), `x86_64` Linux `7.2.15-1-omarchy`.
- **Toolchain**: `clang 23.1.3`, `LLVM 23.1.3` (`opt`, `llc`, `ld.lld`, `/usr/lib/libLLVM.so.23.1`), `gcc 16.2.1`.
- **Runtime Library**: `c/src/ibmi_dec.c`, `c/src/ibmi_dt.c`, `c/src/ibmi_msgq.c` compiled with `-O2 -std=c11 -fPIC` into a standalone 51 KB archive (`libibmi_mini.a`).
- **Representative RPGLE Workload (`rpg_workload_step`)**: Identical logic written in (A) hand-emitted textual LLVM IR (`.ll`) and (B) C11 (`.c`), executing **10 `libibmi` runtime calls per iteration**:
  1. 128-bit packed decimal sequence: `ibmi_dec128_from_i64` (×2) → `ibmi_dec128_arith(MUL)` → `ibmi_dec128_shift_digits(2)` → `ibmi_dec128_arith(ADD)` → `ibmi_dec128_to_i64`.
  2. Date arithmetic & conversion: `ibmi_dt_add_iso10(DAYS)` → `ibmi_dt_convert(*ISO → *USA)`.
  3. Program message queue round-trip: `ibmi_msgq_send("*INFO")` → `ibmi_msgq_receive(RCVM0100, *FIRST, *REMOVE)`.
  4. All results folded into a checksum to prevent dead-code elimination.
- **Scale Benchmark**: 200 identical-pattern RPG procedures in one compilation unit (`scale_c.c`: 3,008 lines / 132 KB vs `scale_ll.ll`: 15,014 lines / 543 KB — 4.1× larger intermediate text).

#### Table 1: Single-Procedure Representative Workload (Compile Time, Size, Runtime Parity)

| Pipeline | Cold Compile | Warm Compile (median of 5) | Compiler Peak RSS | Output `.so` Size (`.text` fn bytes) | `dlopen` `.so` Runtime (100k iters × 5 trials) | Static Exe Runtime (100k iters × 5 trials) | Checksum Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Textual `.ll` → `clang -O2 -shared`** (`ld.bfd`) | 141.5 ms | 134.1 ms | 88.3 MB | 15,800 B (580 B) | **1,788.6 ns/op** best (1,823.3 avg) | 1,769.1 ns/op best (1,795.8 avg) | `0x564ff5e7dfea2588` (exact) |
| **Textual `.ll` → `clang -O2 -fuse-ld=lld`** | — | 145.1 ms | 88.3 MB | 6,984 B (580 B) | — | — | exact |
| **Textual `.ll` → `opt -O2` + `llc -O2` + `ld.lld`** | 125.0 ms | 101.0 ms | 66.3 MB | 4,288 B\* (580 B) | **1,819.6 ns/op** best (1,853.4 avg) | 1,767.8 ns/op best (1,816.8 avg) | `0x564ff5e7dfea2588` (exact) |
| **C11 `.c` → `clang -O2 -shared`** (`ld.bfd`) | 157.4 ms | 154.8 ms | 105.9 MB | 15,872 B (620 B) | **1,804.1 ns/op** best (1,827.7 avg) | 1,814.2 ns/op best (1,852.6 avg) | `0x564ff5e7dfea2588` (exact) |
| **C11 `.c` → `clang -O2 -fuse-ld=lld`** | — | 160.5 ms | 105.9 MB | 7,200 B (620 B) | — | — | exact |
| **C11 `.c` → `gcc -O2 -shared`** (`ld.bfd`) | 133.6 ms | 128.7 ms | **41.3 MB** | 15,936 B (677 B) | **1,788.5 ns/op** best (1,844.0 avg) | 1,745.1 ns/op best (1,908.1 avg) | `0x564ff5e7dfea2588` (exact) |

*\*`opt + llc + ld.lld -shared` omits CRT startup glue (`crti.o`/`crtn.o`), producing 4,288 B unstripped / 3,536 B stripped vs ~7 KB with `clang -fuse-ld=lld` and ~15.8 KB with default GNU `ld.bfd` page alignment. Machine-code function sizes (`nm -S`) are within ~7–16% (580 B vs 620 B vs 677 B).*

**Key runtime finding**: All four pipelines achieved **bit-exact identical checksums** (`0x564ff5e7dfea2588`) and **<2% runtime variance** (~1.79–1.85 µs per 10-call iteration, i.e., **~550K full RPG business iterations/sec** single-threaded with zero heap allocations). Because real IBM i workloads spend >95% of cycles inside `libibmi` decimal, date, SQL, store, and message-queue kernels, emitting LLVM IR yields **zero measurable runtime advantage** over emitting clean C11 compiled by `clang -O2` or `gcc -O2`.

#### Table 2: Enterprise-Scale Module (200 RPG Procedures, ~1,600 `libibmi` Call Sites)

| Pipeline | Input Size | Warm `-O2` Compile | `-O0` Dev Compile | Peak RSS (`-O2`) | Output `.so` Size |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Textual `.ll` → `clang`** | 15,014 lines (543 KB) | 574.8–714.5 ms | 220.1 ms | 93.2 MB | 117,136 B |
| **Textual `.ll` → `opt` + `llc` + `ld.lld`** | 15,014 lines (543 KB) | 600.1 ms (201.6 + 381.0 + 17.5) | — | 70.1 MB | 107,944 B |
| **C11 `.c` → `clang`** | 3,008 lines (132 KB) | 770.5–798.1 ms | 398.3 ms | 111.3 MB | 121,312 B |
| **C11 `.c` → `gcc`** | 3,008 lines (132 KB) | 1,632.5–1,673.8 ms | 710.6 ms | **70.2 MB** | 125,472 B |

At realistic enterprise module scale (200 procedures), `clang -O2` on C11 finishes in **<0.8 seconds** (only ~195 ms slower than `.ll` → `clang -O2`) and `<0.4 seconds` at `-O0`, while emitting **4.1× smaller, human-readable** intermediate code.

#### Table 3: In-Process `libLLVM-23.so` C API Driver vs Standalone Pure-C Textual Emitter

| Metric | `driver_capi` (links `-lLLVM-23`) | `driver_text` (pure C11, `libc` only) |
| :--- | ---: | ---: |
| Driver compile + link time | 844.5 ms | **139.0 ms** (6.1× faster) |
| Driver binary size | 17,640 B | 16,096 B |
| Transitive shared-library closure (`ldd`) | **13 `.so`s / 207.8 MB** (`libLLVM.so.23.1` 165 MB, `libicudata`, `libicuuc`, `libstdc++`, `libxml2`, `libzstd`, `libedit`, `libncursesw`, `libffi`, …) | **1 `.so` (`libc.so.6`) / 2.5 MB** |
| Driver startup + emit latency (warm) | 28.0 ms (emits `.o`, still needs `ld.lld` ~27 ms) | **1.9 ms** (writes `.c` or `.ll`) |
| Driver peak RSS | **47.3 MB** | **1.5 MB** (31× lower) |
| LLVM version coupling | Hard-pinned to `libLLVM.so.23.1` SONAME | **Zero** (portable across distro toolchains) |

### 4.3 Critical Engineering Trade-Offs (Evidence-Backed)

#### 1. The C Struct-by-Value ABI Trap (`IbmiDec128`) — Proven Across 3 Architectures

`c/include/ibmi_dec.h` currently passes the 16-byte `IbmiDec128` (`struct { uint64_t hi; uint64_t lo; }`) **by value** in `ibmi_dec128_arith`, `ibmi_dec128_shift_digits`, and `ibmi_dec128_to_i64`. Probing `clang -ffreestanding -O2 -S -emit-llvm` on the exact same C header across three Linux architectures reveals that **LLVM IR is NOT portable across C struct-by-value ABIs**:

```llvm
; x86_64-pc-linux-gnu: 16-byte struct split into TWO separate i64 GPRs
declare i32 @ibmi_dec128_arith(i32 noundef, i64, i64, i64, i64, ptr noundef)

; aarch64-unknown-linux-gnu: 16-byte struct coerced to [2 x i64]
declare i32 @ibmi_dec128_arith(i32 noundef, [2 x i64], [2 x i64], ptr noundef)

; riscv64-unknown-linux-gnu: [2 x i64] PLUS mandatory `signext` on i32
declare signext i32 @ibmi_dec128_arith(i32 noundef signext, [2 x i64], [2 x i64], ptr noundef)
```

And for any struct `> 16` bytes (e.g., 24-byte `Big24`), `x86_64` emits `byval(%struct.Big24)` while `aarch64`/`riscv64` require caller-allocated stack copies (`alloca` + `llvm.memcpy`) passed as plain `ptr`.

- **With a C11 backend**: `clang`/`gcc` perform 100% of target-specific SysV / AAPCS64 / RISC-V ABI lowering automatically from `c/include/ibmi_*.h` — including struct padding, alignment, register splitting, and `signext` attributes.
- **With an LLVM IR backend**: Either our compiler must re-implement Clang's target ABI classifier for every supported CPU, OR `libibmi` must expose a strict **pointer-passing / scalar-only ABI** (`const IbmiDec128 *a, const IbmiDec128 *b, IbmiDec128 *out`) for compiler-generated calls. *(Architectural takeaway: even with C11 first, designing any new Step 3 compiler-facing `libibmi` entrypoints around pointer-passing for structs keeps the door cleanly open for a future LLVM IR backend!)*

#### 2. Container & Kubernetes Footprint

- **Runtime Pod Image (Production)**: Regardless of whether Step 3 emits C11 or LLVM IR, production Kubernetes pods use a **multi-stage Docker build** and ship **ONLY** the compiled ILE `.so` modules, `libibmi` (~100–300 KB), `libc`, and optional `libpq` — **zero compiler or LLVM footprint in production pods**.
- **Build Stage / CI Image**:
  - `libLLVM-23.so` C API driver pulls **207.8 MB** of shared libraries pinned to one exact LLVM major SONAME (`libLLVM.so.23.1`), breaking across Alpine/Debian/RHEL/Ubuntu LLVM versions.
  - `clang-23` itself links `libclang-cpp.so.23.1` (74 MB) + `libLLVM.so.23.1` (165 MB) ≈ 239 MB; `gcc` `cc1` is 46 MB.
  - A pure C11 compiler binary (`ibmic`, `<1 MB`, linking only `libc`) invoking whichever system `cc` (`clang` or `gcc`) is installed in the builder container works across **every** Linux distro and CPU architecture (`amd64` and `arm64` Graviton/Ampere nodes) with zero LLVM SONAME lock-in.

#### 3. Debuggability & Developer Experience (`#line` vs `!dbg`)

We tested mapping compiled `.so` machine addresses back to `ORDER_CALC.rpgle:43` and `ORDER_CALC.rpgle:44` using `addr2line`:

- **C11 `#line` (8 source lines total)**:
  - `clang -g -O2` emitted clean DWARF v5 with **zero errors**: `addr2line` resolved straight to `ORDER_CALC.rpgle:43` and `:44`.
  - `gdb`/`lldb` automatically get full local variable inspection, typed `IbmiDec128`/`IbmiJobCtx` structs, stack backtraces, and readable generated `.c` files for auditing compiler bugs.
- **Hand-emitted LLVM `!dbg` (24 lines — 3× boilerplate even before local variables)**:
  - Requires emitting synchronized `!DICompileUnit`, `!DIFile`, `!DISubroutineType`, `!DISubprogram`, `!DILocation`, and `#dbg_value` records (whose textual syntax recently broke across LLVM 21→23's `DbgRecord` migration).
  - Even our minimal 3-instruction DWARF v5 `.ll` module triggered `addr2line: DWARF error: mangled line number section (bad file number)` with GNU binutils before resolving the line!

### 4.4 Concrete Architectural Recommendation

1. **Adopt Structured C11 Emission (`ibmic --emit=c11`) as the Primary Step 3 Backend**, driven by a clean **Typed IBM i Mid-IR** and compiled to native Linux `.so` modules via `clang -O2 -shared -fPIC -fuse-ld=lld` (with `gcc -O2` supported as a drop-in fallback).
   - **Why**: Identical runtime throughput (`~1,800 ns/op`, `<2%` variance), bit-exact output parity, `<0.8 s` compile time for 200-procedure enterprise modules, zero target-ABI re-implementation across `x86_64`/`aarch64`, rock-solid `#line` DWARF debugging, zero LLVM SONAME lock-in, and trivial auditability against PUB400 oracle traces.
2. **Reject In-Process `libLLVM` C API Linking**.
   - Linking `libLLVM` adds a 207.8 MB transitive dependency closure, 6× slower compiler builds, 31× higher driver RSS (47.3 MB vs 1.5 MB), and brittle major-version SONAME lock-in for zero runtime speedup.
3. **Preserve a Clean Seam for an Optional Future Textual `.ll` Backend (`ibmic --emit=llvm-ir`)**.
   - Keep the Typed IBM i Mid-IR strictly decoupled from the C11 printer, and prefer **pointer-passing / scalar-only** signatures on new compiler-facing `libibmi` runtime helpers (e.g., `const IbmiDec128 *` wrappers alongside existing value helpers).
   - Only invest in a textual `.ll` emitter later if real production profiling uncovers a compute-bound RPG workload that requires custom LLVM optimization passes, inline 128-bit packed-decimal lowering, or on-the-fly JIT compilation.

### 4.5 Reproducible End-to-End Native Runtime Benchmark (`make -C c bench-runtime`)

To complement the compiler-pipeline benchmark above, `c/tests/bench_runtime.c` compiles and executes four self-contained RPGLE workloads end-to-end via `ibmic` and `libibmi.a` (measured on `AMD Ryzen 7 5700U`, `gcc -O2`, single-threaded):

| Workload | Measured Latency | Throughput | Notes |
| :--- | ---: | ---: | :--- |
| Packed-Decimal `EVAL(H)` (100k iters) | `96.5 ns/iter` | **10.37 M iters/s** | 128-bit exact BCD, zero heap allocs |
| ISO Date/Time `%DAYS`+`%MONTHS`+`%DIFF` (100k iters) | `216.8 ns/iter` | **4.61 M iters/s** | Pure C11 civil-date kernel, zero allocs |
| Local `IbmiStore` Keyed `CHAIN`+`UPDATE` (10k / 1k rows) | `2.45 µs/op` | **408.6 K ops/s** | `FRCRATIO(*NONE)` ODP buffering + atomic generation publish on close/commit |
| Native `.pgm.so` Dispatch (`ibmi_job_call_native`, 50k) | `p50 3.28 µs` / `p99 4.75 µs` | **215.0 K calls/s** | Cached `dlopen` handle + PEP arg marshalling |

---

## 5. Phased Roadmap Status

| Phase | Focus | Key Deliverables | Verification Gate |
| :--- | :--- | :--- | :--- |
| **Step 1 (Done)** | Stateless `libibmi.a` extraction & local library CLI | `libibmi.a` (`ibmi_dec`, `ibmi_dt`, `ibmi_msgq`, `ibmi_sql`, `ibmi_store`, `ibmi_dsp` + `IbmiTerminalOps` + `ibmi_ws_*`, `ibmi_lib` + `RSTLIB`/`WRKOBJ`), `ppc_sql.c` split, standalone `ibmilib` CLI | Zero `ppc_` symbols in `libibmi.a` / `ibmilib`; ASan/UBSan/LSan + `hot_allocs == 0` green |
| **Step 2 (Done)** | Pluggable Production Backends | PostgreSQL (`libpq`) backend behind `IbmiStoreOps` seam (`ebcdic37` collation, connection pool + session reset); interactive 5250 TUI, `ibmitermd` HTTP/WS daemon, and Qt6 `acs5250` client | Multi-thread TSan (`step6-tsan`), PG integration tests, live 5250 parity |
| **Steps 3–19 (Done)** | Linux-Native ILE Compiler (`ibmic`) & Enterprise Corpus Parity | Fixed/free RPGLE, SQLRPGLE, CLLE frontends → Typed IBM i Mid-IR → Structured C11 + `#line` → native `.pgm.so` / `.srvpgm.so` across real/enterprise corpora plus clean-room MIT `*SRVPGM` (`S19UTL` + `S19OR`) | 32/33 PUB400 `progress.tsv` (`ORD500C` fails closed on `CVTSPLPDF`, when `IBMI_CORPUS_DIR` mounted), side-by-side `ppcrun` == `ibmic` parity |
| **Step 20** | Fail-Closed Compiler & Security Baseline | MIT `LICENSE` + `THIRD_PARTY_NOTICES.md`, fail-closed `ibmic` (`RNF7499`), Bearer/token auth, PG pool `CLOSE ALL` + `pg_advisory_unlock_all()` + column-level `ebcdic37` collation, DDS-driven defaults in `libibmi.a` | `step20-test`, `step20-leak`, `step6-tsan`, CI `test` gate |
| **Steps 21–23 (v1.0.0 Current)** | Concurrency, Security Isolation, Per-Job `QTEMP`, Db2 SQL Truncation & Public Fuzzing | Live PG 18 CI (`pg_try_advisory_xact_lock`, RLA savepoints, `FOR UPDATE NOWAIT`/`55P03`), `--pg-fd` pipe credential handoff + `IbmiSafeSpawn` (`close_range` + secret env scrubbing) + `PQsocket` `FD_CLOEXEC`, `Sec-WebSocket-Protocol` auth, `/api/sql` `BEGIN TRANSACTION READ ONLY` + structural `pg_*`/`information_schema`/subquery/`FINAL TABLE` guards, per-job isolated `QTEMP` (local + PG `qtemp_*` with `DROP SCHEMA ... CASCADE`), Db2 `INSERT`/`UPDATE` decimal truncation + `CHAR` trailing-blank `WHERE` parity (live PUB400 `SQL24OR` oracle), clean-room `fuzz-cleanroom` in CI, reproducible `bench-runtime`, and `AGENT.md` | `step2..step23`, `step21..23-pg-live`, `fuzz-cleanroom` + `fuzz-cleanroom-leak`, `step19..23-leak`, `step6/21/23-tsan`, Clang `-D_FORTIFY_SOURCE=3` |
| **Next** | Concurrent Multi-Job Oracle & Production Pilot Hardening | Multi-job concurrent lock-wait queues & activation-group commitment-control parity under adversarial load, optional textual `.ll` backend only if production profiling justifies it | Concurrent lock/commit parity green |
