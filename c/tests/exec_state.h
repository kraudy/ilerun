/* Canonical state text shared by exec_case and the differential runner. */
#ifndef EXEC_STATE_H
#define EXEC_STATE_H

#include <stdio.h>

#include "ppc_machine.h"

void exec_write_state(FILE *out, PpcMachine *machine, const char *name,
                      int stop);

#endif /* EXEC_STATE_H */
