/* Machine-init allocation probe (task 122 measurement support).
 *
 * Allocates one machine, prints its size and frees it.  Run under
 * tests/alloc_count.c's LD_PRELOAD shim to get the exact requested bytes and
 * allocation count of ppc_machine_init().  Not part of make test.
 */
#include <stdio.h>
#include <stdlib.h>

#include "ppc_machine.h"

int main(int argc, char **argv)
{
    size_t size = 4u * 1024u * 1024u;
    PpcMachine machine;

    if (argc > 1) {
        size = (size_t)strtoull(argv[1], NULL, 0);
    }
    ppc_machine_init(&machine, size);
    printf("machine_mem size=%zu\n", size);
    ppc_machine_free(&machine);
    return 0;
}
