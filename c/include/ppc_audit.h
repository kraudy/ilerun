/* Read-open allow-list for ppcrun --obj (task 89).
 *
 * mkimage, the fixture loader and the comparator leave the audit inactive.
 * The object mode installs the exact set of input paths it permits, and
 * every loader read goes through ppc_audit_check().  A read of an image,
 * state or expected trace is therefore rejected before open() is reached.
 */
#ifndef PPC_AUDIT_H
#define PPC_AUDIT_H

#include <stddef.h>
#include <stdio.h>

/* Install an allow-list of paths.  Entries are resolved with realpath().
 * Returns 0, or -1 with err filled. */
int ppc_audit_begin(const char *const *paths, size_t count,
                    char *err, size_t err_len);
int ppc_audit_allow(const char *path, char *err, size_t err_len);
void ppc_audit_end(void);
int ppc_audit_active(void);

/* Called immediately before every input file is opened.  With no audit
 * active this is a no-op.  On success the resolved path is recorded. */
int ppc_audit_check(const char *path, char *err, size_t err_len);

/* Print each distinct permitted path that was opened, in first-open order. */
int ppc_audit_report(FILE *out);

#endif /* PPC_AUDIT_H */
