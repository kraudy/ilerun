/* Apply ILE observability init_entries at activation, after the image is
 * loaded onto the machine.
 *
 * Init copies are the 28-byte table (count==1, literal-pool source).
 * They are not a program-name seed and are not tied to enabling a
 * service.  The committed image SHA is unchanged: this runs on the
 * machine, not in image_build.
 */
#ifndef PPC_ILE_INIT_H
#define PPC_ILE_INIT_H

#include <stddef.h>

#include "ibmi_obj.h"
#include "ppc_machine.h"

/* Copy validated init_entries into the static page.  An absent init table
 * is a no-op.  A table with an unsupported version/entry encoding or an
 * entry outside its static field/frame or literal-pool extent is a named
 * error.  A literal copy owns exactly its declared bytes and replaces any
 * loader relocation inside them.  A loader-owned (pointer/relocated or
 * zero-flags) entry is never left half-known and its uniformly known bytes
 * are accepted only when an overlapping loader relocation carries the
 * relocated value; a known destination that no relocation covers is stale,
 * so the full destination is invalidated.  A repeated entry's initializer
 * is not applied: its full repeated destination is invalidated regardless
 * of uniform knownness. */
int ppc_ile_init_apply(PpcMachine *machine, const IbmiObj *obj,
                       char *err, size_t err_size);

/* Same pass for a relocated activation at (object_base, static_base). */
int ppc_ile_init_apply_at(PpcMachine *machine, const IbmiObj *obj,
                          uint64_t object_base, uint64_t static_base,
                          char *err, size_t err_size);

/* Same pass for submodule sub_idx (index into obj->submodules) at
 * (object_base, static_base). */
int ppc_ile_init_apply_submodule(PpcMachine *machine, const IbmiObj *obj,
                                 size_t sub_idx, uint64_t object_base,
                                 uint64_t static_base,
                                 char *err, size_t err_size);

/* Load and parse obj_path, then ppc_ile_init_apply.  A missing, unreadable
 * or unparseable object is an error: the caller names the dependency and
 * verifies it before this call. */
int ppc_ile_init_apply_path(PpcMachine *machine, const char *obj_path,
                            char *err, size_t err_size);

/* Apply the fixture's explicit init_object.json entry.  The file names one
 * object path and its SHA-256; the object is read, verified and parsed
 * before any init entry is applied.  A missing object, a digest mismatch or
 * a malformed entry is an error.
 *
 * A fixture without a reference manifest.json is a unit fixture and has no
 * ILE object dependency (return 0).  A fixture that carries manifest.json
 * but no init_object.json is an error: the dependency is never optional for
 * a recorded program. */
int ppc_ile_init_apply_fixture(PpcMachine *machine, const char *fixture_dir,
                               char *err, size_t err_size);

#endif /* PPC_ILE_INIT_H */
