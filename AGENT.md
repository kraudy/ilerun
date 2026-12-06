# `AGENT.md` — Guide for AI Agents & Automated Workflows

This guide explains how to use **`ilerun`** immediately via pre-built GHCR containers (no local build needed), how to invoke the runtime/compiler binaries directly, how to run a **side-by-side differential comparison** between a source-compiled program (`ibmic`) and a real IBM i `*PGM` object (`ppcrun`), and how to report structured parity feedback.

---

## 1. Fastest Path: Pre-Built Containers (Zero Local Build)

Pre-built images are published to GitHub Container Registry (GHCR) on every push to `main`:

| Image | Contents | Use Case |
| --- | --- | --- |
| `ghcr.io/kraudy/ilerun:latest` | `ibmic`, `ibmilib`, `ibmitermd`, `ppcrun`, `gcc`, `/usr/local/include/ibmi/*.h`, `libpq5` | **Recommended for agents**: compile RPG/SQLRPGLE/CL/DDS/BND, run `.pgm.so` & `.savf`/`.obj`, run differential comparisons |
| `ghcr.io/kraudy/ilerun:prod` | `ibmilib`, `ibmitermd`, `ppcrun`, `libpq5` (no `gcc`, no `ibmic`, read-only rootfs ready) | Hardened production runtime deployment |
| `ghcr.io/kraudy/ilerun-db:latest` | PostgreSQL 18 + least-privilege `ibmi_app` role + pre-initialized schemas | Backing database for stateful/multi-replica deployments |
| `ghcr.io/kraudy/ilerun-nginx:latest` | Nginx reverse proxy for HTTP/WebSocket `:8080`, NDJSON `:5250`, TN5250 `:2323` | Fronting scaled `ilerun` replicas |

### 1A. Start the Full Stack (Runtime + PostgreSQL 18 + Nginx)

No repository build is required — only `deploy/compose.ghcr.yml`:

```sh
export IBMI_API_TOKEN="$(openssl rand -hex 24)"
docker compose -f deploy/compose.ghcr.yml pull
docker compose -f deploy/compose.ghcr.yml up -d

# Health check through Nginx (bound to 127.0.0.1 by default; backend /healthz & /readyz
# are exposed directly on ibmitermd:8080 inside the container network and blocked at Nginx)
curl -sf http://127.0.0.1:8080/nginx-healthz

# Scale stateless runtime replicas independently of Nginx and PostgreSQL
docker compose -f deploy/compose.ghcr.yml up -d --scale ibmi-runtime=3
```

### 1B. One-Shot CLI Execution via Container (No Host Toolchain Needed)

Mount your local workspace directory into `ghcr.io/kraudy/ilerun:latest` and invoke any tool directly:

```sh
# Pull once
docker pull ghcr.io/kraudy/ilerun:latest

# Compile an RPGLE / SQLRPGLE / CLLE source file to native Linux .pgm.so
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/work" -w /work ghcr.io/kraudy/ilerun:latest \
  ibmic /work/MYPGM.pgm.sqlrpgle \
    --include-dir /usr/local/include/ibmi \
    -o /work/lib/MYPGM.pgm.so

# Run IBM i CL build/runtime commands against a local library directory
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/work" -w /work ghcr.io/kraudy/ilerun:latest \
  ibmilib cl --src-root /work/src /work/lib \
    "CRTPF FILE(MYLIB/CUSTPF) SRCSTMF('CUSTPF.pf.dds')"

# Execute a real IBM i *PGM object from a SAVF directly via ppcrun
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/work" -w /work ghcr.io/kraudy/ilerun:latest \
  ppcrun --lib MYLIB=/work/MYLIB.savf --pgm MYLIB/MYPGM
```

> **Note:** Inside `ghcr.io/kraudy/ilerun:latest`, headers live at `/usr/local/include/ibmi` and binaries are on `PATH` under `/usr/local/bin/` (`ibmic`, `ibmilib`, `ibmitermd`, `ppcrun`).

---

## 2. Using the Runtime Directly (Optional Local Build)

If you prefer building natively on Linux (`gcc` or `clang`, `make`, optional `libpq5` for PostgreSQL):

```sh
make -C c all
# Produces:
#   c/build/libibmi.a    (CPU-agnostic runtime library, zero ppc_ symbols)
#   c/build/ibmic        (RPGLE / SQLRPGLE / CLLE -> C11 -> .pgm.so/.srvpgm.so compiler)
#   c/build/ibmilib      (Library / SAVF / SQL / PG loader / CL command driver)
#   c/build/ibmitermd    (Stateless HTTP/WS Web5250 + JSON RPC + NDJSON + TN5250 server)
#   c/build/ppcrun       (PowerPC-AS native IBM i *PGM/*SRVPGM/.savf execution oracle)
```

### 2A. Compiling Programs (`ibmic`)

```sh
# Compile RPGLE or SQLRPGLE to native Linux shared object (.pgm.so)
c/build/ibmic path/to/MYPGM.pgm.sqlrpgle \
  --include-dir c/include \
  -o /tmp/mylib/MYPGM.pgm.so

# Compile a *MODULE + bind into a *SRVPGM (.srvpgm.so)
c/build/ibmic path/to/UTL.module.rpgle --module \
  --include-dir c/include -o /tmp/mylib/UTL.module.o
c/build/ibmic path/to/UTL.module.rpgle --srvpgm \
  --include-dir c/include -o /tmp/mylib/UTL.srvpgm.so

# Compile a program bound to a service program
c/build/ibmic path/to/CALLER.pgm.rpgle \
  --include-dir c/include \
  --bndsrvpgm /tmp/mylib/UTL.srvpgm.so \
  -o /tmp/mylib/CALLER.pgm.so

# Inspect Typed Mid-IR or emitted C11 (essential when debugging parity)
c/build/ibmic path/to/MYPGM.pgm.sqlrpgle --emit-ir
c/build/ibmic path/to/MYPGM.pgm.sqlrpgle --emit-c
```

> **Fail-closed by default:** `ibmic` emits severity-30 `RNF7499` errors and refuses to produce a binary if it encounters an unimplemented opcode/BIF/keyword. Pass `--allow-unsupported` only for exploratory triage.

### 2B. Managing Libraries, Tables & Running CL (`ibmilib`)

```sh
# Restore a SAVF into a local library directory
c/build/ibmilib rstlib path/to/APP.savf /tmp/applib

# List objects in a library directory or SAVF
c/build/ibmilib wrkobj /tmp/applib

# Execute a DDL/DML SQL script against a local library directory
c/build/ibmilib runsql /tmp/applib c/tests/step23/S24T.sql

# Bulk-load a local library or SAVF into PostgreSQL (using COPY FROM STDIN)
c/build/ibmilib pgload "host=127.0.0.1 port=5432 dbname=ibmi user=ibmi_app password=ibmi_app" \
  applib /tmp/applib

# Run IBM i CL build/runtime commands directly (local or PostgreSQL-backed)
c/build/ibmilib cl --src-root path/to/src /tmp/applib \
  "CRTSQLRPGI OBJ(APPLIB/SQL24OR) SRCSTMF('SQL24OR.pgm.sqlrpgle')"

# Call a compiled native .pgm.so or PowerPC-AS *PGM directly from the CLI
c/build/ibmilib call --lib APPLIB=/tmp/applib --curlib APPLIB APPLIB/MYPGM \
  --arg str:"HELLO" --arg @/tmp/inbuf.bin --print-args

# Run a 2-way (or 3-way with --ref) differential comparison between .pgm.so and *PGM
c/build/ibmilib diff --lib APPLIB=/tmp/applib --curlib APPLIB \
  --timestamp 2026-01-15-12.00.00.000000 --arg str:"HELLO" APPLIB/MYPGM
```

### 2C. Running the Stateless Server & Calling Programs over JSON RPC (`ibmitermd`)

Start `ibmitermd` with either a bearer token (production/CI) or `--allow-unauthenticated-dev` (loopback-only local dev):

```sh
# Start with a local library (add --pg "$IBMI_PG_CONNINFO" --pg-schema applib for PostgreSQL)
c/build/ibmitermd \
  --lib APPLIB=/tmp/applib \
  --curlib APPLIB \
  --bind 127.0.0.1 --http 8080 \
  --api-token "dev-secret-token"

# Call a compiled native .pgm.so via JSON RPC (POST /api/call/<LIB>/<PGM>)
curl -sf -X POST http://127.0.0.1:8080/api/call/APPLIB/SQL24OR \
  -H "Authorization: Bearer dev-secret-token" \
  -H "Content-Type: application/json" \
  -d '{
    "args": [{"type": "char", "len": 96, "value": "", "dir": "out"}]
  }'

# Run a read-only SQL query against the library / PostgreSQL (/api/sql)
curl -sf -X POST http://127.0.0.1:8080/api/sql \
  -H "Authorization: Bearer dev-secret-token" \
  -H "Content-Type: application/json" \
  -d '{"sql": "SELECT ID, AMT, CODE FROM APPLIB/S24T ORDER BY ID"}'
```

> **Security defaults:** WebSocket `/ws` requires the token via `Sec-WebSocket-Protocol: ibmi-auth.<TOKEN>` (or `ibmi-auth-b64u.<BASE64URL>`); query-string tokens are rejected with `401`. In `--allow-unauthenticated-dev` mode, `ibmitermd` binds to `127.0.0.1` by default and validates `/ws` `Origin` and cross-origin `POST /api/*` `Content-Type`. Networked `/api/cl` and `/api/batch` confine file paths and disable host compiler commands (`CRTBNDC`/`CRTBNDRPG`/`CRTSQLRPGI`/etc.) unless `--enable-cl-build` (`IBMI_ENABLE_CL_BUILD=1`) is explicitly set. `/api/sql` executes `SELECT` inside `BEGIN TRANSACTION READ ONLY`, blocks PostgreSQL system catalogs (`pg_*`, `information_schema`) and internal metadata tables (`_ibmi_*`), rejects mutating `FINAL TABLE` queries, and supports `--sql-readonly` (`IBMI_SQL_READONLY=1`) to block all SQL DML/DDL over HTTP.

### 2D. Running Real IBM i `*PGM` / `.savf` Objects (`ppcrun`)

```sh
# Execute a real IBM i *PGM from a SAVF with EBCDIC PEP args (hex, str:TEXT, or @FILE up to 64 KiB)
# and dump post-call output buffers via --print-pep-args
c/build/ppcrun \
  --lib APPLIB=path/to/APP.savf \
  --pgm APPLIB/SQL24OR \
  --pep-arg "$(printf '40%.0s' $(seq 1 96))" \
  --print-pep-args \
  --service-log /tmp/ppc_service.log

# Direct exported *SRVPGM procedure execution (no wrapper *PGM needed)
c/build/ppcrun \
  --lib APPLIB=path/to/APP.savf \
  --pgm APPLIB/MYSRV \
  --entry EXPORTED_PROC \
  --pep-arg str:"INPUT" \
  --print-pep-args

# Interactive or scripted 5250 DSPF program execution
c/build/ppcrun \
  --lib APPLIB=path/to/APP.savf \
  --pgm APPLIB/ORD100 \
  --dspf-script ORD100D=path/to/keys.script \
  --service-log /tmp/dspf_service.log
```

> **Trust boundary:** `ppcrun` runs in-process with host privileges (no seccomp/userns). Only run trusted IBM i objects, or run `ppcrun` inside an isolated container (`docker run --rm --network=none --read-only --cap-drop=ALL ...`).

---

## 3. Comparing a Source-Compiled Program (`ibmic`) vs an IBM i `*PGM` Object (`ppcrun`)

Whenever you test a real IBM i program or validate a compiler/runtime change, **compilation alone is never enough** — always run a **differential oracle check** comparing the native IBM i `*PGM` binary on `ppcrun` against the `ibmic`-compiled Linux `.pgm.so` on **identical inputs and initial data**.

### Step 1 — Prepare Identical Initial State

Create two clean isolated directories (or a clean PostgreSQL schema) seeded from the exact same DDS/SQL schema and initial rows:

```sh
rm -rf /tmp/cmp_ppc /tmp/cmp_ibmic
mkdir -p /tmp/cmp_ppc /tmp/cmp_ibmic

# Option A: Restore tables/objects from your IBM i SAVF into both dirs
c/build/ibmilib rstlib path/to/MYAPP.savf /tmp/cmp_ppc
c/build/ibmilib rstlib path/to/MYAPP.savf /tmp/cmp_ibmic

# Option B: Create identical local tables from SQL DDL
c/build/ibmilib runsql /tmp/cmp_ppc   path/to/TABLE.sql
c/build/ibmilib runsql /tmp/cmp_ibmic path/to/TABLE.sql
```

### Step 2 — Compile the Unmodified Source with `ibmic`

```sh
c/build/ibmic path/to/MYPGM.pgm.sqlrpgle \
  --include-dir c/include \
  --lib-dir /tmp/cmp_ibmic \
  -o /tmp/cmp_ibmic/MYPGM.pgm.so
```

*(If it fails with `RNF7499`, record the exact diagnostic line and unsupported construct — that is already high-value feedback!)*

### Step 3 — Run Both Sides on Identical Inputs

**A. Run the real IBM i `*PGM` object (`ppcrun`):**

```sh
HEX96="$(printf '40%.0s' $(seq 1 96))"
c/build/ppcrun \
  --lib MYLIB=/tmp/cmp_ppc \
  --pgm MYLIB/MYPGM \
  --pep-arg "$HEX96" \
  --trace /tmp/ppc_trace.json \
  --service-log /tmp/ppc_out.log

# Decode PEP arg 0 written at 0x0000000000300280 (EBCDIC CCSID 273/037 -> UTF-8)
jq -r '.steps[].after.mem_writes[]? | select(.start.value=="0x0000000000300280") | .hex' \
  /tmp/ppc_trace.json | tail -n 1 | xxd -r -p | iconv -f IBM273 -t UTF-8
```

Check:
- Exit code (`0` = normal return)
- Final PEP parameter bytes (reported by `ppcrun` / decoded from EBCDIC CP037 to ASCII via `iconv -f IBM037 -t UTF-8`)
- Resulting store rows, `*DTAARA` values, `DSPLY` messages, or 5250 screen dump in `/tmp/ppc_out.log`

**B. Run the `ibmic`-compiled `.pgm.so` (local `IbmiStore` and/or PostgreSQL 18):**

You can invoke it either via `ibmitermd` `/api/call`:

```sh
c/build/ibmitermd --lib MYLIB=/tmp/cmp_ibmic --curlib MYLIB \
  --bind 127.0.0.1 --http 18080 --allow-unauthenticated-dev &
PID=$!
sleep 0.5
curl -sf -X POST http://127.0.0.1:18080/api/call/MYLIB/MYPGM \
  -H "Content-Type: application/json" \
  -d '{"args":[{"type":"char","len":96,"value":"","dir":"out"}]}' \
  > /tmp/ibmic_out.json
kill "$PID"
```

Or via a deterministic C harness linking `c/build/libibmi.a` (`ibmi_job_init`, `ibmi_job_add_lib`, `ibmi_job_call_native`) — see [c/tests/step22_test.c](c/tests/step22_test.c) and [c/tests/step23_test.c](c/tests/step23_test.c) for complete side-by-side `ppcrun` vs `ibmic` (local + PostgreSQL 18) templates.

### Step 4 — Diff Every Observable Output

Compare the two runs across **all** applicable dimensions:

| Dimension | What to Assert Equal |
| --- | --- |
| **PEP parameters** | Exact byte/character parity (after EBCDIC CP037 ↔ ASCII conversion for `CHAR` args; exact digits & scale for `PACKED`/`ZONED`/`INT`) |
| **Database / SQL state** | Row count, column values (watch decimal truncation vs rounding, negative values, `CHAR(n)` trailing blanks), and `SQLCODE`/`SQLSTATE` |
| **Record I/O indicators** | `%FOUND`, `%EOF`, `%EQUAL`, `%ERROR`, RRN order, unique key duplicate behavior |
| **Job & `QTEMP` effects** | `*DTAARA` updates, `DSPLY` / message queue entries, spooled lines, and `QTEMP` isolation across concurrent jobs |
| **5250 Display state** | Screen text rows, field values, indicator states (`*IN03`/`*IN12`), subfile pagination (`SFL`/`SFLCTL`) |

### Step 5 — Diagnose Divergences Quickly

When `ppcrun` and `ibmic` disagree:

1. **Dump IR and C11** from `ibmic`:
   ```sh
   c/build/ibmic path/to/MYPGM.pgm.sqlrpgle --emit-ir > /tmp/mypgm.ir
   c/build/ibmic path/to/MYPGM.pgm.sqlrpgle --emit-c  > /tmp/mypgm.c
   ```
2. **Check whether the bug is backend-specific**:
   - Does `ibmic` (local `IbmiStore`) match `ppcrun`, while `ibmic` (PostgreSQL) differs? → Likely in `c/src/ibmi_store_ops.c` (SQL translation / column codec) or `c/src/ibmi_ile_rt.c` (PG pushdown).
   - Do both local and PG `ibmic` differ from `ppcrun`? → Likely in `c/src/ibmi_rpg_fe.c` (frontend/IR lowering), `c/src/ibmi_c_emit.c` (C11 codegen), or `c/src/ibmi_ile_rt.c` / `c/src/ibmi_sql.c`.
   - Does `ppcrun` itself fail on an unmodeled IBM i runtime service? → Check `/tmp/ppc_out.log` for `unsupported_service` or `unknown_mem` trap details.
3. **Run sanitizer gates** on any reproducer or fix:
   ```sh
   make -C c step23-test step23-leak fuzz-cleanroom fuzz-cleanroom-leak
   ```

---

## 4. How to Provide Structured Parity Feedback

When reporting a gap, compiler diagnostic (`RNF7499`), or `ppcrun` vs `ibmic` divergence (e.g., in a GitHub Issue or PR review), include the following structured block so it can be reproduced and fixed at the root immediately:

```markdown
### Parity Report
- **ilerun version / image**: `<git sha or ghcr.io/kraudy/ilerun:tag>`
- **Mode tested**: `ibmic (local)` / `ibmic (PostgreSQL 18)` / `ppcrun (IBM i *PGM)`
- **Category**: `RNF7499 unsupported construct` | `PEP output mismatch` | `SQL/DB mismatch` | `RLA/indicator mismatch` | `5250 screen mismatch` | `crash/sanitizer`

#### Minimal Reproducer
(Paste the smallest clean-room RPGLE / SQLRPGLE / DDS / CL snippet — do NOT attach proprietary IBM i `.savf`/`.obj` binaries to public issues.)

#### Exact Commands Run
1. `ibmic ...`
2. `ppcrun ...` (or real IBM i ground truth)

#### Observed vs Expected
- **IBM i / `ppcrun` output**: `...`
- **`ibmic` (local) output**: `...`
- **`ibmic` (PostgreSQL) output**: `...`

#### Diagnostic Excerpt
- `RNF7499` message or relevant 10–20 lines from `ibmic --emit-ir` / `--emit-c` or `--service-log`.
```

---

## 5. Repository Invariants for Contributing Agents

If you submit code changes to `ilerun`, enforce all of the following gates:

1. **Zero Python anywhere** — C11, C++17 (`ui/acs5250`), HTML/CSS/JS (`ui/web`), and POSIX `sh` only (`make -C c no-python`).
2. **Strict `libibmi.a` boundary** — zero `ppc_` symbols inside `c/build/libibmi.a` (`nm` gate in CI) and zero hidden process-global mutable state.
3. **Zero external binaries in git** — never commit `.savf`, `.obj`, or proprietary IBM i source/dumps into this MIT repository. Out-of-tree PUB400 differential suites are mounted via `IBMI_CORPUS_DIR`.
4. **Compiler & sanitizer gates** — clean under both GCC and Clang with `-O2 -D_FORTIFY_SOURCE=3 -std=c11 -Wall -Wextra -Werror`, plus ASan/UBSan/LSan (`*-leak`, `fuzz-cleanroom-leak`) and TSan (`step6-tsan`, `step21-tsan`, `step23-tsan`).
