/* In-process interface to the stub/recording case executor (task 105).
 *
 * tests/stub_case.c keeps its one-case CLI for debugging, while
 * tests/stub_golden.c links the same executor so a frozen suite runs in one
 * process instead of one child per case.  The caller supplies the state
 * output stream and an optional trace path override; errors are returned
 * with status 2 and a bounded diagnostic.
 *
 * Test/support code only.
 */
#ifndef STUB_CASE_H
#define STUB_CASE_H

#include <stddef.h>
#include <stdio.h>

#include "ppc_json.h"

/* Execute one case (no repeat loop).  Returns 0 on success, 2 when the case
 * was rejected or its trace could not be written.  On status 2 error holds
 * the diagnostic when it is non-empty. */
int stub_case_execute(const Json *doc, const char *trace_override, FILE *out,
                      char *error, size_t error_size);

#endif /* STUB_CASE_H */
