/* System-pointer to object-identity resolver (see ibmi_name.h).
 *
 * One resolve function, one object-file descriptor table, one object table
 * of emulator-owned handles.  Rows are object descriptors, not call sites.
 *
 * The CL object segment loads at its file offset: image-PEP.json records
 * `static_address` == `file_offset` (for example 0x6260), so the object
 * offsets below are the addresses the caller's pointer names.  The module
 * constant area is not the synthetic activation segment at 0x110000.
 * Each descriptor row is read from the object bytes:
 *   u32 maximum, 0x8200, u32 name length, EBCDIC name -> *CMD block
 *   u24 length, 10-byte name, 10-byte library  -> *PGM name block
 *   EBCDIC CHGVAR source text                   -> *TEXT block
 * The length is the block through its 0x8b00 terminator (or the name/text
 * payload), not the prefix's maximum size.
 *
 * QUSCRTUS/QUSPTRUS/QSQROUTE (*PGM) and QSYS (*LIB) are rows of the object
 * table, not of the descriptor table: selector 242 reads the caller's
 * resolve template (type 0x0201 *PGM or 0x0401 *LIB at +0, 30-byte EBCDIC
 * name at +2) and writes an emulator-owned handle.  Native dump address
 * quads are never stored as guest identities.
 *
 * Programs are loaded one at a time, so one row set covers every program
 * layout.  When the table has two programs at once (the unit fixture) a
 * span can overlap another program's block; the resolver returns a row
 * only when every matching row agrees on the identity.  An address that is
 * only inside a span is accepted when unambiguous, and an exact block start
 * wins over a span from another layout.  A caller that lands on a
 * coincident address is still checked by the decoder, which requires the
 * block's own name to equal the row's name.
 */
#include "ibmi_name.h"
#include "ebcdic_tables.h"

#include <pthread.h>
#include <stddef.h>
#include <string.h>

static const IbmiNameDescriptor ibmi_name_descriptors[] = {
    /* ORD100C2 object layout. */
    {0x00000000000062c0ull, 65, {"DLTF", IBMI_NAME_COMMAND}},
    {0x0000000000006338ull, 228, {"CRTDUPOBJ", IBMI_NAME_COMMAND}},
    {0x0000000000006450ull, 102, {"OVRDBF", IBMI_NAME_COMMAND}},
    {0x00000000000064f0ull, 25, {"ORD100", IBMI_NAME_PROGRAM}},
    /* ORD100C object layout. */
    {0x00000000000062b0ull, 65, {"DLTF", IBMI_NAME_COMMAND}},
    {0x0000000000006328ull, 228, {"CRTDUPOBJ", IBMI_NAME_COMMAND}},
    {0x0000000000006440ull, 102, {"OVRDBF", IBMI_NAME_COMMAND}},
    {0x00000000000064e0ull, 59, {"CRTORD", IBMI_NAME_COMMAND}},
    /* ORD500C object layout: the CHGVAR text is object 0x1421f. */
    {0x000000000001421full, 111, {"CHGVAR", IBMI_NAME_TEXT}},
    {0x00000000000062e8ull, 330, {"CVTSPLPDF", IBMI_NAME_COMMAND}}
};

/* Compiled-in objects occupy the first slots; ibmi_handle_alloc() appends
 * into the remaining static rows.  Handles are IBMI_HANDLE_BASE + 1, 2, … */
static IbmiObject ibmi_objects[IBMI_OBJECT_MAX] = {
    {IBMI_HANDLE_BASE + 1ull, {"QUSCRTUS", IBMI_NAME_API}, "*PGM"},
    {IBMI_HANDLE_BASE + 2ull, {"QUSPTRUS", IBMI_NAME_API}, "*PGM"},
    {IBMI_HANDLE_BASE + 3ull, {"QSQROUTE", IBMI_NAME_API}, "*PGM"},
    {IBMI_HANDLE_BASE + 4ull, {"QSYS", IBMI_NAME_API}, "*LIB"},
    {IBMI_HANDLE_BASE + 5ull, {"QSQLCLSE", IBMI_NAME_API}, "*PGM"},
    /* Measured Qcl_CHKBI / QINSEPT runtime slot routines:
     * +0x13b0 (QCLRSLV prolog init), +0x1140 (QCADRV CL command runner),
     * +0x1370 (QCLCLCPR OPM CALL / ILE resolve), +0x1380 (QCLRTNE cleanup),
     * +0x1390 (QCLCLNUP exception monitor). */
    {IBMI_HANDLE_BASE + 6ull, {"*QCL_INIT", IBMI_NAME_API}, "*API"},
    {IBMI_HANDLE_BASE + 7ull, {"*QCL_CMD", IBMI_NAME_API}, "*API"},
    {IBMI_HANDLE_BASE + 8ull, {"*QCL_RSLVP", IBMI_NAME_API}, "*API"},
    {IBMI_HANDLE_BASE + 9ull, {"*QCL_CLEAN", IBMI_NAME_API}, "*API"},
    {IBMI_HANDLE_BASE + 10ull, {"*QCL_CLNUP", IBMI_NAME_API}, "*API"},
    {IBMI_HANDLE_BASE + 11ull, {"QRNXIOU", IBMI_NAME_API}, "*PGM"},
    {IBMI_HANDLE_BASE + 12ull, {"QMHSNDPM", IBMI_NAME_API}, "*PGM"},
    {IBMI_HANDLE_BASE + 13ull, {"QMHRMVPM", IBMI_NAME_API}, "*PGM"},
    {IBMI_HANDLE_BASE + 14ull, {"QMHRCVPM", IBMI_NAME_API}, "*PGM"}
};
static char ibmi_object_names[IBMI_OBJECT_MAX][32];
static char ibmi_object_types[IBMI_OBJECT_MAX][16];
static size_t ibmi_object_count = 14;
static uint64_t ibmi_next_handle = IBMI_HANDLE_BASE + 15ull;
static pthread_mutex_t ibmi_object_mu = PTHREAD_MUTEX_INITIALIZER;

static int same_identity(const IbmiName *a, const IbmiName *b)
{
    return a->type == b->type && strcmp(a->name, b->name) == 0;
}

const IbmiObject *ibmi_object_by_handle(uint64_t handle)
{
    size_t i;
    const IbmiObject *found = NULL;
    if (handle < IBMI_HANDLE_BASE) {
        return NULL;
    }
    (void)pthread_mutex_lock(&ibmi_object_mu);
    for (i = 0; i < ibmi_object_count; i++) {
        if (ibmi_objects[i].handle == handle) {
            found = &ibmi_objects[i];
            break;
        }
    }
    (void)pthread_mutex_unlock(&ibmi_object_mu);
    return found;
}

const IbmiObject *ibmi_object_by_name(const char *name,
                                      const char *object_type)
{
    size_t i;
    const IbmiObject *found = NULL;
    if (name == NULL || object_type == NULL) {
        return NULL;
    }
    (void)pthread_mutex_lock(&ibmi_object_mu);
    for (i = 0; i < ibmi_object_count; i++) {
        if (strcmp(ibmi_objects[i].identity.name, name) == 0
                && strcmp(ibmi_objects[i].object_type, object_type) == 0) {
            found = &ibmi_objects[i];
            break;
        }
    }
    (void)pthread_mutex_unlock(&ibmi_object_mu);
    return found;
}

uint64_t ibmi_handle_alloc(const char *name, IbmiNameType type,
                           const char *object_type)
{
    size_t i;
    IbmiObject *row;
    uint64_t h = 0;
    if (name == NULL || name[0] == '\0' || object_type == NULL
            || object_type[0] == '\0') {
        return 0;
    }
    (void)pthread_mutex_lock(&ibmi_object_mu);
    for (i = 0; i < ibmi_object_count; i++) {
        if (strcmp(ibmi_objects[i].identity.name, name) == 0
                && strcmp(ibmi_objects[i].object_type, object_type) == 0) {
            h = (ibmi_objects[i].identity.type == type) ? ibmi_objects[i].handle : 0;
            (void)pthread_mutex_unlock(&ibmi_object_mu);
            return h;
        }
    }
    if (ibmi_object_count >= IBMI_OBJECT_MAX
            || strlen(name) >= sizeof(ibmi_object_names[0])
            || strlen(object_type) >= sizeof(ibmi_object_types[0])) {
        (void)pthread_mutex_unlock(&ibmi_object_mu);
        return 0;
    }
    memcpy(ibmi_object_names[ibmi_object_count], name, strlen(name) + 1);
    memcpy(ibmi_object_types[ibmi_object_count], object_type,
           strlen(object_type) + 1);
    row = &ibmi_objects[ibmi_object_count];
    row->handle = ibmi_next_handle++;
    row->identity.name = ibmi_object_names[ibmi_object_count];
    row->identity.type = type;
    row->object_type = ibmi_object_types[ibmi_object_count];
    ibmi_object_count++;
    h = row->handle;
    (void)pthread_mutex_unlock(&ibmi_object_mu);
    return h;
}

const IbmiName *ibmi_name_resolve(uint64_t address)
{
    const IbmiObject *object = ibmi_object_by_handle(address);
    const IbmiNameDescriptor *found = NULL;
    size_t i;
    if (object != NULL) {
        return &object->identity;
    }
    /* Exact object starts win over a span from another program's loaded
     * layout: the module-constant area is shared across the three CL
     * programs and their block offsets overlap. */
    for (i = 0; i < sizeof(ibmi_name_descriptors)
                    / sizeof(ibmi_name_descriptors[0]); i++) {
        const IbmiNameDescriptor *row = &ibmi_name_descriptors[i];
        if (row->address != address) {
            continue;
        }
        if (found != NULL && !same_identity(&found->identity, &row->identity)) {
            return NULL;
        }
        if (found == NULL) {
            found = row;
        }
    }
    if (found != NULL) {
        return &found->identity;
    }
    for (i = 0; i < sizeof(ibmi_name_descriptors)
                    / sizeof(ibmi_name_descriptors[0]); i++) {
        const IbmiNameDescriptor *row = &ibmi_name_descriptors[i];
        uint64_t length = row->length == 0 ? 1 : row->length;
        if (address < row->address || address - row->address >= length) {
            continue;
        }
        if (found != NULL && !same_identity(&found->identity, &row->identity)) {
            return NULL;
        }
        if (found == NULL) {
            found = row;
        }
    }
    return found == NULL ? NULL : &found->identity;
}

static int decode_cp037_ident(const uint8_t *src, size_t len, int allow_star,
                              char *out, size_t out_size)
{
    size_t i;
    size_t end = len;
    if (len == 0 || out_size == 0) {
        return -1;
    }
    while (end > 0 && src[end - 1] == 0x40u) {
        end--;
    }
    if (end == 0 || end >= out_size) {
        return -1;
    }
    for (i = 0; i < end; i++) {
        uint32_t c = ibmi_cp037[src[i]];
        int ok = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
              || c == '_' || c == '#' || c == '$' || c == '@'
              || (allow_star && i == 0 && c == '*');
        if (!ok) {
            return -1;
        }
        if (i == 0 && (c >= '0' && c <= '9')) {
            return -1;
        }
        out[i] = (char)c;
    }
    out[end] = '\0';
    return 0;
}

int ibmi_name_decode_block(const uint8_t *mem, size_t mem_size,
                           uint64_t address, IbmiName *out,
                           char *name_buf, size_t name_buf_size)
{
    size_t avail;
    if (mem == NULL || out == NULL || name_buf == NULL || name_buf_size < 12u
            || address >= mem_size) {
        return -1;
    }
    avail = (size_t)(mem_size - address);
    /* *CMD token block: u32 prefix, 0x8200, u32 name_len, CP037 command name. */
    if (avail >= 10u) {
        const uint8_t *p = mem + address;
        uint32_t prefix = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
                        | ((uint32_t)p[2] << 8) | p[3];
        uint16_t tag = (uint16_t)(((uint16_t)p[4] << 8) | p[5]);
        uint32_t nlen = ((uint32_t)p[6] << 24) | ((uint32_t)p[7] << 16)
                      | ((uint32_t)p[8] << 8) | p[9];
        if (tag == 0x8200u && prefix >= 10u && prefix <= avail
                && nlen >= 1u && nlen <= 10u && 10u + nlen <= avail
                && decode_cp037_ident(p + 10u, nlen, 0,
                                       name_buf, name_buf_size) == 0) {
            out->name = name_buf;
            out->type = IBMI_NAME_COMMAND;
            return 0;
        }
    }
    /* *PGM name block: u24 length, 10B CP037 name, 10B CP037 library. */
    if (avail >= 23u) {
        const uint8_t *p = mem + address;
        uint32_t len24 = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        char lib_buf[16];
        if (len24 >= 20u && len24 <= 256u && 3u + len24 <= avail
                && decode_cp037_ident(p + 3u, 10u, 0,
                                       name_buf, name_buf_size) == 0
                && decode_cp037_ident(p + 13u, 10u, 1,
                                       lib_buf, sizeof(lib_buf)) == 0) {
            out->name = name_buf;
            out->type = IBMI_NAME_PROGRAM;
            return 0;
        }
    }
    return -1;
}
