/* Load and verify a task-80 reference fixture into a PpcMachine. */
#ifndef PPC_FIXTURE_H
#define PPC_FIXTURE_H

#include <stddef.h>

#include "ppc_machine.h"

/* Load image-<entry>, state-<entry>, entry-<entry> and recording from dir.
 * Verifies the manifest and every sha256 named by it, rebuilds memory,
 * restores the initial state and installs the stub/recording plan.  On
 * success *schema_minor is the validated manifest minor (0 = 1.0, 1 = 1.1).
 * Returns 0 on success; on failure fills err and returns -1. */
int ppc_fixture_load(const char *dir, const char *entry, PpcMachine *machine,
                     int *schema_minor, char *err, size_t err_size);

/* Metadata the recording/plan must agree on. */
typedef struct {
    uint64_t plan_pc;
    uint64_t config_pc;
    uint64_t static_base;
    int schema_minor; /* validated manifest minor (0 = 1.0, 1 = 1.1) */
    char config[80];
    char program[64];
    char entry[32];
} PpcPlanInfo;

/* Load only entry-<entry>.json and recording.json from dir, verifying
 * exactly those two files against manifest.json (and nothing else).  The
 * machine must already contain its computed initial state; this installs
 * the recording rules and stub plan and returns the metadata above.
 * It never opens image-*.json, state-*.json or trace-*.json. */
int ppc_plan_load(const char *dir, const char *entry, PpcMachine *machine,
                  PpcPlanInfo *info, char *err, size_t err_size);

/* Same as ppc_plan_load, preserving any already-installed member stubs at
 * site >= preserve_after_site (used when multi-image activation boundaries for
 * *SRVPGM members live above member 0). */
int ppc_plan_load_merge(const char *dir, const char *entry,
                        uint64_t preserve_after_site, PpcMachine *machine,
                        PpcPlanInfo *info, char *err, size_t err_size);
int ppc_plan_apply_srvpgm_opaque_init(const char *srv_fixture_dir,
                                      uint64_t object_base,
                                      uint64_t img_static_base,
                                      uint64_t rt_static_base,
                                      PpcMachine *machine,
                                      char *err, size_t err_size);

#endif /* PPC_FIXTURE_H */
