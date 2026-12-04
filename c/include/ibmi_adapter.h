/* Typed adapter from the task-87 image builder to the ppc_machine.
 *
 * The image owns its buffers; ibmi_machine_from_image() copies every
 * piece of initial state (memory, unknownness, tags, protected ranges,
 * opaque blocks, GPRs, LR/CTR, CR/XER unknownness, system constants,
 * entry/static/code addresses and counters) and verifies the copy against
 * the image view before the machine is allowed to execute.
 *
 * Ownership: the caller owns the returned IbmiMachineOwner and must call
 * ibmi_machine_cleanup() on success.  The image may be freed immediately
 * after this call.
 */
#ifndef IBMI_ADAPTER_H
#define IBMI_ADAPTER_H

#include <stddef.h>

#include "ibmi_image.h"
#include "ppc_machine.h"

typedef struct {
    PpcMachine machine;
    int initialized;
} IbmiMachineOwner;

/* Build a fresh machine from the image view.  Returns 0 on success; on
 * failure the owner is already cleaned up and err is filled. */
int ibmi_machine_from_image(IbmiMachineOwner *owner,
                            const IbmiImageView *view,
                            char *err, size_t err_len);

/* Fill and structurally validate the machine but defer the full
 * field/digest verification to ibmi_machine_matches_image().  The caller
 * must run that check after its last mutation and before execution; the
 * object loader uses this to hash the memory image once, after plan
 * loading, instead of before and after. */
int ibmi_machine_from_image_deferred(IbmiMachineOwner *owner,
                                     const IbmiImageView *view,
                                     char *err, size_t err_len);

/* Verify that every transferred field still equals the image view. */
int ibmi_machine_matches_image(const IbmiMachineOwner *owner,
                               const IbmiImageView *view,
                               char *err, size_t err_len);

void ibmi_machine_cleanup(IbmiMachineOwner *owner);

#endif /* IBMI_ADAPTER_H */
