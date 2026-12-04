# `ilerun` — Native Linux Offload Runtime & Compiler for IBM i ILE Workloads

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`ilerun` is an open-source, pure-C11 Linux runtime and ahead-of-time ILE compiler (`ibmic` + `libibmi` + `ibmitermd`) for offloading IBM i **RPGLE, SQLRPGLE, CLLE, DDS, and 5250 DSPF** workloads to standard Linux, Docker, and Kubernetes environments without rewriting application source code.

It pairs two execution engines against the **same CPU-agnostic, stateless runtime library (`libibmi.a`)**:

1. **Production Linux-Native Path (`ibmic` + `libibmi`)**: Compiles RPGLE, SQLRPGLE, CLLE, and DDS into native Linux shared objects (`.pgm.so` / `.srvpgm.so`) backed by local atomic record stores or PostgreSQL (`libpq`), served via interactive 5250 (`ibmidsp` / `ibmitermd` / WebSocket) or REST/CLI jobs.
2. **Permanent PUB400 Differential Oracle (`ppcrun`)**: Parses and executes real PowerPC-AS IBM i `*PGM` / `*SRVPGM` / `.savf` binaries directly (`--no-recording`) so `ibmic`-compiled native modules are continuously verified for byte-exact parity against IBM i ground truth.

> **Pure MIT Repository**: 100% of the files in this repository are original code licensed under the [MIT License](LICENSE), with zero bundled third-party sample sources, zero GPL/copyleft code, and zero IBM i binary objects. Optional PUB400 binary differential fixtures (`.savf`/`.obj`/dumps) live out-of-tree and are enabled via `IBMI_CORPUS_DIR` — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for license boundaries and IBM trademark disclaimers.

---

## Quickstart (Pure C11 + POSIX `sh`, Zero Python)

Build all core binaries (`libibmi.a`, `ibmic`, `ibmitermd`, `ibmilib`, `ibmistore`, `ibmidsp`, `ppcrun`, `ppcdis`, `objdump-json`):

```sh
make -C c -j"$(nproc)" all
```

Run the standalone MIT verification gates (zero external fixtures required):

```sh
make -C c no-python           # Verify zero Python files/references in the build/test tree
nm -g c/build/libibmi.a | grep -Ec ' [TD] ppc_'   # Must be 0 (strict runtime/emulator boundary)
make -C decompile check       # Standalone PowerPC-AS objdump/decompile verifier
sh c/tests/k8s_manifest_test.sh
make -C c test-negative fuzz-cleanroom record-store \
  step2-test step3a-test step3b-test step3c-test step4-test \
  step5-test step6-test step8-test step9-test step10-test step11-test step12-test \
  step13-test step14-test step15-test step16-test step17-test step18-test \
  step19-test step20-test step21-test step22-test step23-test
make -C c fuzz-cleanroom-leak step19-leak step20-leak step21-leak step22-leak step23-leak \
  step6-tsan step21-tsan step23-tsan
```

Run the reproducible native runtime benchmark:

```sh
make -C c bench-runtime
```

> **Using pre-built containers or automating with AI agents?** See [`AGENT.md`](AGENT.md) for zero-build GHCR container quickstarts (`ghcr.io/kraudy/ilerun:latest` / `:prod` + `deploy/compose.ghcr.yml`), direct CLI usage, and side-by-side `ibmic` vs `ppcrun` differential comparison instructions.

If you also maintain an out-of-tree PUB400 differential fixture corpus, run the full side-by-side `ppcrun` == `ibmic` verification suite via `IBMI_CORPUS_DIR`:

```sh
IBMI_CORPUS_DIR=/path/to/verify-ppc64-as make -C c \
  materialize-objs libibmi-test dspf-test service-dispatch dt-cvt-accept record-buffers progress check-fast-leak
```

Compile and run an RPGLE program natively on Linux:

```sh
# Compile RPGLE/SQLRPGLE/CLLE to a native Linux shared object
./c/build/ibmic --include-dir c/include -o /tmp/HELLO.pgm.so path/to/HELLO.rpgle

# Serve over HTTP/WebSocket 5250 with mandatory token authentication
IBMI_API_TOKEN="replace-with-strong-secret" \
  ./c/build/ibmitermd --bind 127.0.0.1 --http 8080 --lib APP=/opt/app --curlib APP
```

---

## Architecture Overview

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the full domain map and LLVM-IR-vs-C11 benchmark.

| Layer | Key Binaries / Libraries | Role |
| :--- | :--- | :--- |
| **Stateless Runtime (`libibmi.a`)** | `ibmi_dec`, `ibmi_dt`, `ibmi_msgq`, `ibmi_sql`, `ibmi_store`, `ibmi_store_ops` (Local + PostgreSQL `libpq`), `ibmi_dds`, `ibmi_dsp`, `ibmi_term`, `ibmi_lib`, `ibmi_job`, `ibmi_ile_rt` | CPU-agnostic IBM i OS/ILE runtime. **Zero `ppc_` symbols**, zero hidden process-global mutable state, `hot_allocs == 0` on decimal/date/dispatch hot paths. |
| **Native Compiler (`ibmic`)** | `ibmi_ir`, `ibmi_rpg_fe`, `ibmi_c_emit`, `ibmic` | Fixed/free RPGLE, SQLRPGLE, and CLLE frontends -> Typed IBM i Mid-IR -> Structured C11 + `#line` -> native `.pgm.so` / `.srvpgm.so`. **Fails closed** (`RNF7499`, severity 30) on unsupported constructs unless `--allow-unsupported` is explicitly passed. |
| **Workstation & Daemon** | `ibmidsp`, `ibmitermd`, `ui/acs5250/` | Pluggable `IbmiTerminalOps` (scripted, local TUI, 5250 WebSocket/HTTP, native Qt6 ACS5250 client). `/api/*` fails closed (`401 Unauthorized`) unless `--api-token` (`IBMI_API_TOKEN`) or explicit `--allow-unauthenticated-dev` is configured. |
| **PUB400 Oracle (`ppcrun`)** | `decode`, `obj`, `image`, `ile_init`, `machine`, `stubs`, `ppc_sql`, `ppcrun`, `objdump-json` | Executes raw IBM i PowerPC-AS `*PGM`/`*SRVPGM`/`.savf` binaries directly (`--no-recording`) as a permanent behavioral oracle and source-lost fallback. |

---

## Honest Conformance & Verification Matrix

We explicitly separate **tests reproducible directly from this public MIT repository** from **out-of-tree PUB400 binary differential verification** (which requires external IBM i binaries via `IBMI_CORPUS_DIR` and is not bundled here):

### 1. Reproducible Directly From This Public MIT Repository (Run in Public CI)

Every push runs these suites in GitHub Actions (`.github/workflows/build-and-push.yml`) with **zero external fixtures**:

- **Toolchain & Boundary Invariants**: GCC & Clang `-O2 -D_FORTIFY_SOURCE=3 -std=c11 -Wall -Wextra -Werror`, `make -C c no-python`, `nm -g c/build/libibmi.a | grep -Ec ' [TD] ppc_' == 0`, `make -C decompile check`, and `sh c/tests/k8s_manifest_test.sh` (278+ static/compose checks).
- **Decoder, Machine, Store & Fuzzing Suites**: `test-negative`, `fuzz-cleanroom` + `fuzz-cleanroom-leak` (2,009 deterministic mutated/hostile inputs across `ibmi_obj_parse`, `ibmi_savf_parse`, `ibmi_savf_parse_dspf_bytes`, `ibmi_dtaara_parse`, `ibmi_dds_parse`, and DB2→PG SQL translators under ASan/UBSan/LSan), `json-test`, `sha-test`, `bitset-test`, `machine-mem`, `abi-runtime-test`, `service-dispatch-test`, `service-dispatch-negative`, `tracecmp-negative`, `instruction-focus`, `known-eq-test`, and `record-store`.
- **23 End-to-End Compiler, Runtime, Concurrency & Security Suites (`step2..step23`)**:
  - Clean-room MIT RPGLE/SQLRPGLE/CLLE/DDS/`*SRVPGM` oracles (`step16`..`step19`, `step22`, `step23`), verified against pinned PUB400 IBM i 7.5 expected outputs.
  - **Fail-closed compiler guarantees**: unsupported constructs (`%NULLIND`, `XML-INTO`, `EXCEPT`/O-specs, `FLOAT(4|8)`, F-spec col 18 cycle/table files, dynamic/`>20` `CAT` blanks) reject at compile time with severity-30 `RNF7499` (opt-in `--allow-unsupported` for triage only); unsupported `EXEC SQL SET` rejects with `SQLCODE -104` / `SQLSTATE 42601`.
  - **Per-job isolated `QTEMP` (`step23-test`, `step23-tsan`, `step23-pg-live`)**: each `IbmiJob` lazily provisions its own private local `/tmp/ilerun_qtemp_*` directory or unique PostgreSQL `qtemp_<16hex>` schema (64-bit `/dev/urandom` CSPRNG entropy, zero process-global mutable state) with deterministic recursive removal / `DROP SCHEMA ... CASCADE` in `ibmi_job_free()`.
  - **Live PostgreSQL 18 (`step21-pg-live`, `step22-pg-live`, `step23-pg-live`)**: least-privilege `ibmi_app` (`is_superuser == off`), per-RRN `pg_try_advisory_xact_lock`, RLA savepoints, `FOR UPDATE NOWAIT` (`55P03`), `DEC()` and `INSERT`/`UPDATE` Db2 decimal truncation toward zero, `CHAR(n)` trailing-blank `WHERE` equality, `ebcdic37` collation, per-job `QTEMP` isolation, and `/api/sql` `BEGIN TRANSACTION READ ONLY` fail-closed guards.
  - **Sanitizers**: ASan + UBSan + LSan (`fuzz-cleanroom-leak`, `step19..step23-leak`, incl. live PG 18) and TSan (`step6-tsan`, `step21-tsan`, `step23-tsan`).

### 2. Out-of-Tree PUB400 Binary Differential Suite (`IBMI_CORPUS_DIR` — Not Bundled)

When pointed at an out-of-tree corpus of real IBM i PUB400-compiled `*PGM`/`*SRVPGM`/`.savf` binaries (`IBMI_CORPUS_DIR=/path/to/corpus`), `make -C c progress` executes real PowerPC-AS binaries directly under `ppcrun --no-recording` and cross-checks `ppcrun` == `ibmic` side-by-side (**32/33 passing** in maintainer verification, including live PUB400 `SQL24OR` Db2 SQL truncation & `CHAR` trailing-blank parity; `ORD500C` intentionally fails closed on third-party command `CVTSPLPDF`). Because those binaries contain IBM compiler-generated code and third-party sample apps, they are excluded from this MIT repository and **not** reproducible without providing your own IBM i binaries — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

### 3. Reproducible Native Linux Runtime Benchmark (`make -C c bench-runtime`)

Measured on Linux (`AMD Ryzen 7 5700U`, `gcc -O2`, single-threaded native `.pgm.so` compiled on the fly by `ibmic`):

| Workload (`make -C c bench-runtime`) | Latency | Throughput | Notes |
| :--- | ---: | ---: | :--- |
| Packed-Decimal `EVAL(H)` (100k iters) | `96.5 ns/iter` | **10.37 M iters/s** | 128-bit exact BCD, zero heap allocs |
| ISO Date/Time `%DAYS`+`%MONTHS`+`%DIFF` (100k iters) | `216.8 ns/iter` | **4.61 M iters/s** | Pure C11 civil-date kernel, zero allocs |
| Local `IbmiStore` Keyed `CHAIN`+`UPDATE` (10k / 1k rows) | `2.45 µs/op` | **408.6 K ops/s** | `FRCRATIO(*NONE)` ODP buffering + atomic generation publish on close/commit |
| Native `.pgm.so` Dispatch (`ibmi_job_call_native`, 50k) | `p50 3.28 µs` / `p99 4.75 µs` | **215.0 K calls/s** | Cached `dlopen` handle + PEP arg marshalling |

*(These are Linux host runtime measurements for `ibmic`-compiled native programs, not IBM i hardware comparisons; reproduce locally with `make -C c bench-runtime`.)*

### 4. Known Limitations (Honest Scope Boundaries)

- **Multi-user concurrency & commitment control**: Local stores use `flock` + atomic generations; PostgreSQL backend (`IbmiPgPool`) supports per-RRN `pg_try_advisory_xact_lock`, `SELECT ... FOR UPDATE NOWAIT`, RLA savepoints, `RESET ALL` + `CLOSE ALL` + `pg_advisory_unlock_all()` session reset on pool release, and per-column `ebcdic37` collation on `CHAR` columns, but full multi-job IBM i lock-wait queues and activation-group commitment-control parity under adversarial concurrency are still evolving.
- **Unmodelled RPG / OS / language features**:
  - **RPG program cycle & table files**: F-spec file designation (column 18) other than full-procedural (`F`) fails closed at compile time (`RNF7499`, severity 30).
  - **Unsupported RPG constructs**: `%NULLIND`, `XML-INTO`, `EXCEPT`/O-specs, `FLOAT(4|8)`, and unsupported `CAT` blank-count expressions fail closed (`RNF7499`) rather than approximating silently.
  - **OS & language scope**: User profiles & IBM i object authority (`*USE`/`*CHANGE`/`*ALL`), CCSIDs beyond CP037/500 (e.g., UTF-8/DBCS mixed CCSIDs), data queues (`*DTAQ`), message files (`*MSGF`), printer overrides (`OVRPRTF`), third-party commands (`CVTSPLPDF`), and COBOL are not modeled.
- **Db2 vs PostgreSQL SQL numeric rounding edge cases**: Native RPG decimal arithmetic (`ibmi_dec`, `EVAL(H)`), explicit `DEC()`/`DECIMAL()` SQL casts, and direct `INSERT`/`UPDATE` into `ilerun`-managed tables (registered in `_ibmi_meta`) truncate toward zero matching IBM i Db2; unmanaged ad-hoc PostgreSQL tables without `_ibmi_meta` metadata or raw `INSERT ... SELECT` expressions without explicit `DEC()` still follow PostgreSQL's native `NUMERIC` rounding.
- **Transport, execution & multi-tenant security boundaries**:
  - The native Qt6 `ui/acs5250/` raw TCP client (`:5250`) and TN5250 listener (`:2323`) are **dev-mode-only** (rejected fail-closed unless `--allow-unauthenticated-dev` is enabled on a trusted private network). Production deployments must use authenticated HTTPS/WSS (`IBMI_API_TOKEN`) behind TLS termination. (Qt6 `ui/acs5250/` is MIT source linking LGPLv3 Qt and is not shipped in container images.)
  - Default `init-pg.sql` provisions a single-tenant non-superuser `ibmi_app` role that owns its application schemas (`CREATE` on database) so IBM i DDL (`CRTPF`/`RUNSQL`) works out of the box; a holder of `IBMI_API_TOKEN` can run DDL inside those schemas. Multi-tenant deployments should isolate schemas with separate DML-only runtime roles.
  - **`ppcrun` host execution boundary**: `ppcrun` is a differential oracle for trusted binaries and executes with host process privileges (no seccomp/userns sandbox). Do not run untrusted third-party `*PGM` binaries under `ppcrun` outside an isolated container.

---

## Production Docker & Security Model

The `Dockerfile` defines three stages:

- `builder`: C11 build stage that compiles `libibmi.a`, `ibmilib`, `ibmitermd`, `ibmic`, and `ppcrun`.
- `runtime-prod` (`ghcr.io/kraudy/ilerun:prod`): Minimal production runtime containing **only** `ibmilib`, `ibmitermd`, `ppcrun`, `acs5250.html`, and `libpq5` — **no `gcc`, no `ibmic`, no headers, no compiler toolchain**.
- `runtime` (`ghcr.io/kraudy/ilerun:latest`): Layers `gcc`, `libc6-dev`, `/usr/local/bin/ibmic`, and `/usr/local/include/ibmi/*.h` on top of `runtime-prod` for CI/app build stages or interactive development.

### Recommended Multi-Stage Application Deployment

Compile your RPGLE/SQLRPGLE/CLLE application ahead of time in the `runtime` (`:latest`) stage and copy only `.pgm.so`, `.srvpgm.so`, and `.dspf.dds` artifacts into `runtime-prod` (`:prod`):

```dockerfile
# Stage 1: Ahead-of-time compile IBM i sources to native Linux .pgm.so / .srvpgm.so
FROM ghcr.io/kraudy/ilerun:latest AS app-build
USER root
WORKDIR /src
COPY rpg/ ./rpg/
RUN mkdir -p /out/APP && \
    for f in rpg/*.rpgle rpg/*.sqlrpgle; do \
      [ -f "$f" ] || continue; \
      name=$(basename "$f" | cut -d. -f1 | tr '[:lower:]' '[:upper:]'); \
      /usr/local/bin/ibmic --sql --include-dir /usr/local/include/ibmi \
        -o "/out/APP/${name}.pgm.so" "$f"; \
    done

# Stage 2: Minimal production runtime (zero compiler toolchain)
FROM ghcr.io/kraudy/ilerun:prod
COPY --from=app-build --chown=ibmi:ibmi /out/APP /opt/ibmi/app/APP
```

### Local Development Compose (`docker-compose.yml`)

`docker-compose.yml` uses `target: runtime-prod`, binds ports to `127.0.0.1`, mounts `${IBMI_OBJECTS_HOST_DIR:-./c/build}` and `${IBMI_SRC_HOST_DIR:-./c/tests}` read-only (`:ro`), connects to PostgreSQL as the non-superuser `ibmi_app` role provisioned by `init-pg.sql`, delivers PostgreSQL conninfo to spawned `ppcrun` children via one-shot pipe fd (`--pg-fd 3`, never in `/proc/<pid>/cmdline` or child environment) with async-signal-safe `close_range()`/`FD_CLOEXEC` isolation across all spawned child processes (`ppcrun`, `ibmic`, `cc`), and requires `IBMI_API_TOKEN` (sent as `Authorization: Bearer <token>` or `X-IBMI-Token: <token>` on `/api/*`, or via `Sec-WebSocket-Protocol: ibmi5250, ibmi-auth-b64u.<base64url(token)>` on `/ws` — URL `?token=` is rejected with `401`). Unauthenticated raw TCP `:5250` and TN5250 `:2323` connections are rejected fail-closed unless `--allow-unauthenticated-dev` (`IBMI_ALLOW_UNAUTHENTICATED_DEV=1`, or `docker-compose.test.yml`) is opted into on a trusted local network.

---

## Documentation

- [`AGENT.md`](AGENT.md) — AI agent & automation guide: zero-build GHCR containers, direct CLI/runtime usage, side-by-side `ibmic` vs `ppcrun` comparison, and parity feedback workflow.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Stateless `libibmi.a` domain map, storage/terminal seams, and LLVM-IR-vs-C11 + native runtime benchmarks.
- [`c/README.md`](c/README.md) — C11 build targets, sanitizer gates, and verification suites.
- [`c/SEMANTICS.md`](c/SEMANTICS.md) & [`c/EXECUTOR.md`](c/EXECUTOR.md) — PowerPC-AS execution semantics and `ppcrun` reference.
- [`decompile/`](decompile/) — Native IBM i `*PGM`/`*SRVPGM` page-directory, PBV relocation, TOC, DMT, and `objdump-json` tooling.
- [`deploy/README.md`](deploy/README.md) — Docker Compose, Kubernetes, and Helm production deployment guide.
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — MIT license scope, external differential corpus boundary, and IBM trademark disclaimer.
