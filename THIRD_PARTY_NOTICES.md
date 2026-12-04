# Third-Party Notices and License Scope

## 1. Pure MIT Repository Scope

The MIT License in [`LICENSE`](LICENSE) covers **100% of the files in this
repository**, including all original C11/C++17/HTML/CSS/JS/POSIX `sh` source
code, headers, build scripts, container definitions, Kubernetes manifests,
documentation, and clean-room verification suites:

- `c/src/`, `c/include/`, `c/Makefile`, `c/tests/*.c`, `c/tests/*.sh`
- Clean-room MIT oracle sources under `c/tests/step16/`, `c/tests/step17/`,
  `c/tests/step18/`, `c/tests/step19/`, `c/tests/step22/`, and `c/tests/step23/`
- `decompile/`
- `ui/`
- `deploy/`, `Dockerfile*`, `docker-compose*.yml`, `init-pg.sql`

This repository bundles **no** GPL or other copyleft-licensed code, **no**
third-party RPG/CL/DDS sample sources, and **no** IBM i compiled binary objects
(`.savf`, `.obj`, `*PGM`, `*SRVPGM`, or memory/trace dumps).

## 2. Trademarks

**IBM**, **IBM i**, **AS/400**, **System i**, **PowerPC**, **ILE**, **RPG**,
**Db2**, and **5250** are trademarks or registered trademarks of International
Business Machines Corporation. This project is an independent, clean-room
open-source runtime and compiler that is **not** affiliated with, endorsed by,
or sponsored by IBM. References to IBM i, RPG, CL, DDS, 5250, and Db2 are
strictly descriptive of interface compatibility.

## 3. Optional External PUB400 Differential Verification Corpus (`IBMI_CORPUS_DIR`)

Maintainers and enterprise adopters who compile their own ground-truth IBM i
`*PGM`/`*SRVPGM`/`.savf` binaries on an IBM i partition (such as PUB400) can
point the differential test harness at an out-of-tree corpus directory via:

```sh
IBMI_CORPUS_DIR=/path/to/external-corpus make -C c progress
```

Any such external `.savf`/`.obj` binaries, runtime dumps, or third-party sample
sources remain outside this repository, are **not** covered by the MIT grant in
`LICENSE`, and remain subject to their respective authors' licenses and IBM's
compiler/object terms.
