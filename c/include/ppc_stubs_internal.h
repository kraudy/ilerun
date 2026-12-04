/* Internal interface shared between c/src/stubs.c and c/src/ppc_sql.c.
 *
 * Keeps PowerPC-AS ABI marshaling helpers in stubs.c while isolating the
 * QSQROUTE / QSQLCLSE / QSQNOTCA embedded SQL engine in ppc_sql.c.
 */
#ifndef PPC_STUBS_INTERNAL_H
#define PPC_STUBS_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "ibmi_name.h"
#include "ppc_machine.h"

#define PPC_SCV_MAX_ARGS 16u

typedef struct {
    uint64_t block;
    uint32_t count;
    uint64_t slot[PPC_SCV_MAX_ARGS];
    uint64_t target[PPC_SCV_MAX_ARGS];
} PpcScvArgs;

static inline void ppc_stub_put_be16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static inline void ppc_stub_put_be32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static inline uint16_t ppc_stub_read_be16_raw(const PpcMachine *machine,
                                              uint64_t addr)
{
    return (uint16_t)(((uint16_t)machine->mem[addr] << 8)
                      | (uint16_t)machine->mem[addr + 1u]);
}

static inline uint32_t ppc_stub_read_be32_raw(const PpcMachine *machine,
                                              uint64_t addr)
{
    return ((uint32_t)machine->mem[addr] << 24)
         | ((uint32_t)machine->mem[addr + 1u] << 16)
         | ((uint32_t)machine->mem[addr + 2u] << 8)
         | (uint32_t)machine->mem[addr + 3u];
}

/* Helpers provided by stubs.c for ppc_sql.c */
void ppc_stub_capture_call(PpcMachine *machine, const char *name,
                           const uint64_t *args, int n_args, uint64_t site);
void ppc_stub_clobber_volatile(PpcMachine *machine);
int ppc_stub_opaque_mi_unknown_bytes(const PpcMachine *machine, uint64_t block,
                                     uint64_t offset, size_t size);
int ppc_stub_caller_api_identity(const PpcMachine *machine, uint64_t site,
                                 const IbmiName **out, uint64_t *pointer_out,
                                 char *err, size_t err_size);
int ppc_stub_service_identity_matches(const PpcServiceDesc *service,
                                      const IbmiName *identity, uint64_t site,
                                      char *err, size_t err_size);
int ppc_stub_scv_arglist_read(const PpcMachine *machine, const PpcStub *stub,
                              const char *service_name, uint32_t expected,
                              PpcScvArgs *args, char *err, size_t err_size);

/* Services and timestamp helper provided by ppc_sql.c for stubs.c */
void ppc_sql_run_qsqroute_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service);
void ppc_sql_run_qsqlclse_service(PpcMachine *machine, const PpcStub *stub,
                                  const PpcServiceDesc *service);
int ppc_sql_format_timestamp(const PpcMachine *machine, char out[27]);

#endif /* PPC_STUBS_INTERNAL_H */
