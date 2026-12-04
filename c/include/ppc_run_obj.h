/* ppcrun --obj: build the image and initial state from the .obj in memory.
 *
 * Reads exactly: the .obj, the setup fixture, manifest.json,
 * recording.json and entry-<entry>.json.  It never opens image-*.json,
 * state-*.json or trace-*.json.  The read allow-list is enforced by
 * ppc_audit_check() in every loader read path.
 */
#ifndef PPC_RUN_OBJ_H
#define PPC_RUN_OBJ_H

#include <stddef.h>

#include "ibmi_obj.h"
#include "ibmi_image.h"
#include "ppc_machine.h"

struct IbmiLibList;

typedef struct {
    size_t mem_size;
    size_t unknown_bytes;
    size_t n_tags;
    size_t n_constants;
    int schema_minor; /* validated manifest minor (0 = 1.0, 1 = 1.1) */
    uint64_t pep_arg_addrs[16];
    size_t pep_arg_lens[16];
    size_t n_pep_args;
} PpcObjStats;

typedef struct {
    const IbmiObj *obj;
    const char *setup_json;
    size_t setup_length;
    const char *role;
    uint64_t object_base;
} PpcObjImageMember;

/* On success the caller owns machine and must ppc_machine_free() it.
 * setup_sha256 may be NULL to use the whitelisted ADDART fixture hash. */
int ppc_obj_prepare(const char *obj_path, const char *setup_path,
                    const char *setup_sha256, const char *recording_dir,
                    const char *entry, PpcMachine *machine,
                    PpcObjStats *stats, char *err, size_t err_len);

/* Build an object image from an already parsed object and setup document,
 * transfer it through the same typed adapter, and verify the transfer before
 * returning.  The caller owns machine and must ppc_machine_free() it. */
int ppc_obj_prepare_image(const IbmiObj *obj, const char *setup_json,
                          size_t setup_length, int pep_entry,
                          PpcMachine *machine, char *err, size_t err_len);

/* Load a caller and its explicit bound activations into one shared image,
 * then use the same typed adapter and transfer verification as single-object
 * execution. */
int ppc_obj_prepare_multi_image(const PpcObjImageMember *members,
                                size_t n_members, size_t entry_member,
                                int pep_entry,
                                const IbmiImageBinding *bindings,
                                size_t n_bindings, PpcMachine *machine,
                                char *err, size_t err_len);

/* Full specification for multi-object and *LIBL-backed program preparation. */
typedef struct {
    const char *fixture_dir;
    const char *obj_path;
    const char *setup_path;
    const char *setup_sha256;
    const char *recording_dir;
    const char *entry;
    const char *const *srvpgm_paths;
    size_t n_srvpgms;
    const uint8_t *const *pep_args;
    const size_t *pep_arg_lens;
    size_t n_pep_args;
    int no_recording;
    struct IbmiLibList *libl;   /* optional *LIBL for --pgm and auto-*SRVPGM */
    const char *pgm_name;       /* resolve *PGM from libl when obj_path == NULL */
    const char *pgm_lib;        /* optional library hint for pgm_name */
} PpcObjPrepareSpec;

/* Load a program (from fixture_dir, obj_path, or libl+pgm_name) plus any
 * explicit --srvpgm paths and direct *SRVPGM dependencies discovered via libl,
 * bind procedure imports, build the shared image, and apply ILE init. */
int ppc_obj_prepare_spec(const PpcObjPrepareSpec *spec,
                         PpcMachine *machine, PpcObjStats *stats,
                         char *err, size_t err_len);

/* Load a caller (from fixture_dir or obj_path+setup_path+recording_dir) plus
 * one or more *SRVPGM object files into one shared image, bind procedure
 * imports against *SRVPGM exports, merge the caller's stub plan while
 * keeping *SRVPGM runtime boundaries, and apply ILE init entries to every
 * member's relocated static frame. */
int ppc_obj_prepare_multi_args(const char *fixture_dir,
                               const char *obj_path, const char *setup_path,
                               const char *setup_sha256,
                               const char *recording_dir, const char *entry,
                               const char *const *srvpgm_paths,
                               size_t n_srvpgms,
                               const uint8_t *const *pep_args,
                               const size_t *pep_arg_lens, size_t n_pep_args,
                               int no_recording,
                               PpcMachine *machine, PpcObjStats *stats,
                               char *err, size_t err_len);

int ppc_obj_prepare_multi(const char *fixture_dir,
                          const char *obj_path, const char *setup_path,
                          const char *setup_sha256, const char *recording_dir,
                          const char *entry,
                          const char *const *srvpgm_paths, size_t n_srvpgms,
                          const uint8_t *pep_arg, size_t pep_arg_len,
                          PpcMachine *machine, PpcObjStats *stats,
                          char *err, size_t err_len);

/* Upgrade unbound _QRNX_INIT and Q LE leBdyEpilog2 boundaries for one loaded
 * member using the object's 288-byte ILE RPG control-block dictionary record. */
void ppc_obj_configure_opaque_init(PpcMachine *machine, const IbmiObj *obj,
                                   uint64_t object_base, uint64_t rt_static);

#endif /* PPC_RUN_OBJ_H */
