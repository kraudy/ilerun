/* Resolve a caller's system pointer to the object it names.
 *
 * The CL command path and the user-space API path both receive a pointer in
 * the caller's argument block whose target is one object.  Dispatch is by
 * the returned identity, never by the caller's program counter.
 *
 * ibmi_name_resolve() is the shared lookup: it accepts an emulator-owned
 * handle from the object table, or an object-file address covered by
 * ibmi_name_descriptors.  The handle allocator and the object table live
 * next to that function so branch cl-commands can adopt them without
 * changing the resolve signature.
 *
 * A value the emulator itself assigns (a handle) is legitimate guest state.
 * Native dump address quads are not stored as identities.
 */
#ifndef IBMI_NAME_H
#define IBMI_NAME_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    IBMI_NAME_COMMAND, /* CL command template (0x8200 block) */
    IBMI_NAME_PROGRAM, /* *PGM name block */
    IBMI_NAME_TEXT,    /* CL source text block (CHGVAR) */
    IBMI_NAME_API      /* system API (*PGM or *LIB such as QUSCRTUS, QSQROUTE, QSYS) */
} IbmiNameType;

typedef struct {
    const char *name;
    IbmiNameType type;
} IbmiName;

/* identity pointer: (space << 24) | offset for a native system pointer, or
 * the emulator address of an object module constant.  length is the bytes
 * covered by the descriptor; 0 means the pointer itself only. */
typedef struct {
    uint64_t address;
    uint32_t length;
    IbmiName identity;
} IbmiNameDescriptor;

/* Emulator-owned handles live above the 4 MiB McOnTobi image so they cannot
 * collide with guest memory or with object-file descriptor offsets. */
#define IBMI_HANDLE_BASE 0x0000000100000000ull
#define IBMI_OBJECT_MAX 64

/* One known object: the name and MI type the resolve template carries, and
 * the handle the emulator assigns.  object_type is the MI type string
 * ("*PGM" for template 0x0201, "*LIB" for template 0x0401). */
typedef struct {
    uint64_t handle;
    IbmiName identity;
    const char *object_type;
} IbmiObject;

/* Returns NULL when no descriptor row or object-table handle covers
 * address. */
const IbmiName *ibmi_name_resolve(uint64_t address);

/* Self-describing fallback decoder for CL command blocks (u32 prefix +
 * 0x8200 + u32 name_len + CP037 name) and *PGM name blocks (u24 len +
 * 10B CP037 name + 10B CP037 lib) at any guest address, without needing
 * a hardcoded offset row.  Returns 0 on match (out->name points to
 * name_buf), -1 if the bytes do not form a valid block. */
int ibmi_name_decode_block(const uint8_t *mem, size_t mem_size,
                           uint64_t address, IbmiName *out,
                           char *name_buf, size_t name_buf_size);

/* Look up a compiled-in or previously allocated object. */
const IbmiObject *ibmi_object_by_handle(uint64_t handle);
const IbmiObject *ibmi_object_by_name(const char *name,
                                      const char *object_type);

/* Assign an emulator-owned handle for name+type.  A second call with the
 * same identity returns the existing handle.  Returns 0 when the table is
 * full or an argument is missing.  The table is static; this never
 * allocates. */
uint64_t ibmi_handle_alloc(const char *name, IbmiNameType type,
                           const char *object_type);

#endif /* IBMI_NAME_H */
