#include "ppc_ile_init.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ppc_json.h"
#include "ppc_sha256.h"
#include "ibmi_name.h"
#include "ebcdic_tables.h"

#define ILE_POINTER_INIT 0x8000000000000000ull
#define ILE_STATIC_FRAME 2u
#define ILE_INIT_ENTRY_FILE "init-object.json"
#define ILE_INIT_ENTRY_MAX (64u * 1024u)
#define ILE_INIT_TABLE_VERSION 1u
#define ILE_INIT_TABLE_HEADER 16u
#define ILE_INIT_ENTRY_SIZE 28u
#define ILE_INIT_MAX_ENTRIES 4096u
#define ILE_INIT_LITERAL_HEADER 16u
#define OPM_INIT_MAX_SYSPTRS 256u

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
        | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t be64(const uint8_t *p)
{
    return ((uint64_t)be32(p) << 32) | (uint64_t)be32(p + 4);
}

static int init_fail(char *err, size_t err_size, const char *fmt, ...)
{
    va_list ap;
    if (err != NULL && err_size != 0) {
        va_start(ap, fmt);
        vsnprintf(err, err_size, fmt, ap);
        va_end(ap);
    }
    return -1;
}

/* One byte of a relocated pointer value, most significant first. */
static uint8_t relocated_byte(uint64_t value, size_t index)
{
    return (uint8_t)(value >> (8 * (7 - index)));
}

/* No init destination is left half-known.  The loader owns the whole
 * extent; a mixed known/unknown extent is invalidated in full (an
 * all-unknown extent is already explicit).  A uniformly known extent must
 * carry value evidence: the loader pointer relocation is the only evidence
 * for a loader-owned encoding.  A destination that no relocation overlaps
 * is stale loader data, not the initializer's value, so it is invalidated
 * in full; a relocation that straddles the extent's edge is compared on
 * the bytes inside it (only those bytes are the entry's destination). */
typedef struct {
    const IbmiObj *obj;
    int has_obs_info;
    IbmiObsInfo obs_info;
    int64_t init_table_offset;
    uint32_t init_table_size;
    uint32_t init_table_version;
    const IbmiInitEntry *init_entries;
    size_t ninit_entries;
    const IbmiDictionaryRecord *dictionary_records;
    size_t ndictionary_records;
    const IbmiDictionaryMappingEntry *dictionary_mapping;
    size_t ndictionary_mapping;
    const IbmiPointerRelocation *pointer_relocs;
    size_t npointer_relocs;
    uint64_t pep_static_size;
    int require_activation_pep;
} InitView;

static void settle_loader_extent(PpcMachine *machine, const InitView *view,
                                 uint64_t object_base, uint64_t static_base,
                                 uint64_t dest, size_t len)
{
    size_t i, b;
    int any_known = 0;
    int any_unknown = 0;
    int any_relocation = 0;
    for (i = 0; i < len; i++) {
        if (ppc_mem_unknown(machine, dest + i)) {
            any_unknown = 1;
        } else {
            any_known = 1;
        }
    }
    if (any_known && any_unknown) {
        ppc_mem_unknown_add_range(machine, dest, len);
        return;
    }
    if (!any_known) {
        return;
    }
    for (i = 0; i < view->npointer_relocs; i++) {
        const IbmiPointerRelocation *rel = &view->pointer_relocs[i];
        uint64_t at = static_base + rel->static_offset;
        uint64_t start = at > dest ? at : dest;
        uint64_t end = at + 8 < dest + len ? at + 8 : dest + len;
        if (start >= end) {
            continue;
        }
        any_relocation = 1;
        for (b = (size_t)start; b < (size_t)end; b++) {
            if (machine->mem[b]
                    != relocated_byte(object_base + rel->new,
                                      b - (size_t)at)) {
                ppc_mem_unknown_add_range(machine, dest, len);
                return;
            }
        }
    }
    if (!any_relocation) {
        /* Uniformly known but no relocation carries the value: these are
         * stale bytes left by the loader image, not a proven initializer. */
        ppc_mem_unknown_add_range(machine, dest, len);
        return;
    }
    /* Every retained byte needs its own evidence: one matching relocation
     * proves only the 8 bytes it covers, never a stale tail beside it.
     * Runs once at activation, not on the call path. */
    for (b = 0; b < len; b++) {
        uint64_t addr = dest + b;
        int covered = 0;
        for (i = 0; i < view->npointer_relocs; i++) {
            uint64_t at = static_base
                        + view->pointer_relocs[i].static_offset;
            if (addr >= at && addr < at + 8) {
                covered = 1;
                break;
            }
        }
        if (!covered) {
            ppc_mem_unknown_add_range(machine, dest, len);
            return;
        }
    }
}

/* A literal copy owns exactly the bytes the table names.  A loader pointer
 * relocation inside those bytes is replaced by the literal; a relocation
 * that only partly overlaps them belongs to the loader-owned part of the
 * field and is not the literal's destination.  The activation image loader
 * (image.c) copies the object page, applies the PBV pointer relocations and
 * the setup's known_static writes before this pass.  settle_loader_extent
 * binds a loader-owned entry to the relocation value and invalidates a
 * mixed, uncovered or conflicting destination whole; a repeated entry has
 * no value evidence and is invalidated whole below. */

static const IbmiDictionaryMappingEntry *mapping_for(const InitView *view,
                                                     uint32_t dict_id)
{
    size_t i;
    for (i = 0; i < view->ndictionary_mapping; i++) {
        const IbmiDictionaryMappingEntry *m = &view->dictionary_mapping[i];
        if (m->dictionary_id == dict_id && m->storage_frame == ILE_STATIC_FRAME) {
            return m;
        }
    }
    return NULL;
}

static int apply_no_recording_static_ptrs(PpcMachine *machine,
                                          const InitView *view,
                                          uint64_t static_base,
                                          char *err, size_t err_size);
static int record_qrnxiou_sysptrs(PpcMachine *machine, const InitView *view,
                                  uint64_t static_base,
                                  char *err, size_t err_size);
static int apply_no_recording_fixes(PpcMachine *machine, const InitView *view,
                                    uint64_t object_base, uint64_t static_base,
                                    char *err, size_t err_size);

static int apply_init_entries(PpcMachine *machine, const InitView *view,
                              uint64_t object_base, uint64_t static_base,
                              char *err, size_t err_size)
{
    const IbmiObj *obj = view->obj;
    int64_t lit_off = -1;
    uint32_t lit_size = 0;
    uint64_t frame_end;
    size_t i;

    if (static_base == 0) {
        return init_fail(err, err_size, "ile-init: the machine has no static "
                         "base for the object's init table");
    }
    if (view->ninit_entries == 0) {
        return apply_no_recording_fixes(machine, view, object_base,
                                        static_base, err, err_size);
    }
    if (!view->has_obs_info || view->init_table_offset < 0) {
        return init_fail(err, err_size, "ile-init: the object has %zu init "
                         "entries but no parsed init table",
                         view->ninit_entries);
    }
    if (view->init_table_version != ILE_INIT_TABLE_VERSION) {
        return init_fail(err, err_size, "ile-init: init table version %u is "
                         "not the supported %u", view->init_table_version,
                         ILE_INIT_TABLE_VERSION);
    }
    if (view->ninit_entries > ILE_INIT_MAX_ENTRIES
            || view->init_table_size < ILE_INIT_TABLE_HEADER
            || (uint64_t)view->ninit_entries * ILE_INIT_ENTRY_SIZE
                    + ILE_INIT_TABLE_HEADER != view->init_table_size) {
        return init_fail(err, err_size, "ile-init: init table size %u/count "
                         "%zu is not %u + count * %u", view->init_table_size,
                         view->ninit_entries, ILE_INIT_TABLE_HEADER,
                         ILE_INIT_ENTRY_SIZE);
    }
    if ((uint64_t)view->init_table_offset + view->init_table_size
            > obj->size) {
        return init_fail(err, err_size, "ile-init: init table at 0x%llx "
                         "size %u is outside the object",
                         (unsigned long long)view->init_table_offset,
                         view->init_table_size);
    }
    if (view->require_activation_pep
            && (!obj->has_activation || view->pep_static_size == 0)) {
        return init_fail(err, err_size, "ile-init: the object has no PEP "
                         "static extent");
    }
    frame_end = view->pep_static_size;
    for (i = 0; i < view->ndictionary_mapping; i++) {
        const IbmiDictionaryMappingEntry *m = &view->dictionary_mapping[i];
        uint64_t end;
        if (m->storage_frame != ILE_STATIC_FRAME
                || m->dictionary_id >= view->ndictionary_records
                || view->dictionary_records[m->dictionary_id].words == NULL) {
            continue;
        }
        end = (uint64_t)m->offset
            + view->dictionary_records[m->dictionary_id].words[4];
        if (end > frame_end) {
            frame_end = end;
        }
    }
    if (frame_end > machine->mem_size
            || static_base > machine->mem_size - frame_end) {
        return init_fail(err, err_size, "ile-init: static frame extent "
                         "0x%llx is outside guest memory",
                         (unsigned long long)frame_end);
    }
    if (ibmi_obj_file_offset(obj, view->obs_info.lit_pool_ptr, &lit_off) != 0
            || lit_off < 0 || (uint64_t)lit_off + 4 > obj->size) {
        return init_fail(err, err_size, "ile-init: the literal pool pointer "
                         "does not resolve to the object file");
    }
    lit_size = be32(obj->data + lit_off);
    if (lit_size < ILE_INIT_LITERAL_HEADER
            || (uint64_t)lit_off + lit_size > obj->size) {
        return init_fail(err, err_size, "ile-init: literal pool at 0x%llx "
                         "size %u is outside the object",
                         (unsigned long long)lit_off, lit_size);
    }

    for (i = 0; i < view->ninit_entries; i++) {
        const IbmiInitEntry *entry = &view->init_entries[i];
        const IbmiDictionaryMappingEntry *map;
        uint32_t field_size;
        uint32_t copy_len;
        uint32_t invalid_len;
        uint64_t dest;
        uint64_t source;
        uint64_t lit_index;
        uint64_t repeat;
        int loader_owned;

        if (entry->count == 0 || entry->count > ILE_INIT_MAX_ENTRIES) {
            return init_fail(err, err_size, "ile-init: entry %zu count %u is "
                             "outside 1..%u", i, entry->count,
                             ILE_INIT_MAX_ENTRIES);
        }
        /* For size == 8 (literal-pool copy), the compiler writes only the
         * 32-bit literal index into the high word of entry->value and leaves
         * the trailing 32 bits unchanged from the preceding init record. */
        loader_owned = entry->value == ILE_POINTER_INIT
            || entry->flags == 0
            || (entry->size != 8u && (entry->value & 0xffffffffull) != 0);
        if (entry->init_type >= view->ndictionary_records
                || view->dictionary_records[entry->init_type].words == NULL) {
            return init_fail(err, err_size, "ile-init: entry %zu type %u has "
                             "no dictionary record", i, entry->init_type);
        }
        field_size = view->dictionary_records[entry->init_type].words[4];
        if (field_size == 0) {
            return init_fail(err, err_size, "ile-init: entry %zu type %u has "
                             "a zero-width field", i, entry->init_type);
        }
        map = mapping_for(view, entry->init_type);
        if (map == NULL) {
            return init_fail(err, err_size, "ile-init: entry %zu type %u has "
                             "no static-frame mapping", i, entry->init_type);
        }
        if (entry->offset > field_size) {
            return init_fail(err, err_size, "ile-init: entry %zu offset %u "
                             "is outside its field width %u", i,
                             entry->offset, field_size);
        }
        if (entry->offset == field_size) {
            if (loader_owned) {
                continue;
            }
            return init_fail(err, err_size, "ile-init: entry %zu offset %u "
                             "is at the end of its field width %u", i,
                             entry->offset, field_size);
        }
        if ((uint64_t)map->offset >= frame_end
                || (uint64_t)field_size > frame_end - map->offset) {
            return init_fail(err, err_size, "ile-init: entry %zu field "
                             "0x%x..0x%llx is outside the object's static "
                             "frame 0..0x%llx", i, map->offset,
                             (unsigned long long)map->offset + field_size,
                             (unsigned long long)frame_end);
        }
        dest = static_base + map->offset + entry->offset;
        if (dest < static_base
                || dest >= static_base + frame_end) {
            return init_fail(err, err_size, "ile-init: entry %zu destination "
                             "0x%llx is outside the object's static frame",
                             i, (unsigned long long)dest);
        }
        if (loader_owned) {
            /* Pointer/relocated or zero-flags value: the object has no
             * literal bytes for this entry.  Validate the activation
             * image's declared extent; a mixed, uncovered or conflicting
             * destination is invalidated whole, never half-known.  A
             * repeated loader-owned entry covers its full repeated
             * destination, not just its first element. */
            if (entry->count > 1 && entry->flags != 0) {
                uint64_t repeated = (uint64_t)entry->flags * entry->count;
                invalid_len = repeated > field_size - entry->offset
                    ? field_size - entry->offset : (uint32_t)repeated;
            } else {
                invalid_len = entry->size;
                if (invalid_len == 0) {
                    invalid_len = field_size - entry->offset;
                }
                if (entry->flags != 0 && entry->flags < invalid_len) {
                    invalid_len = entry->flags;
                }
                if (invalid_len > field_size - entry->offset) {
                    invalid_len = field_size - entry->offset;
                }
            }
            if (invalid_len != 0) {
                if (invalid_len > static_base + frame_end - dest) {
                    return init_fail(err, err_size, "ile-init: entry %zu "
                                     "destination 0x%llx + %u is outside the "
                                     "static frame", i,
                                     (unsigned long long)dest, invalid_len);
                }
                settle_loader_extent(machine, view, object_base, static_base,
                                     dest, invalid_len);
            }
            continue;
        }
        if (entry->size == 0 || entry->size > lit_size) {
            return init_fail(err, err_size, "ile-init: entry %zu size %u is "
                             "outside the literal pool extent %u", i,
                             entry->size, lit_size);
        }
        copy_len = entry->flags;
        if ((uint64_t)copy_len * entry->count
                > field_size - entry->offset) {
            return init_fail(err, err_size, "ile-init: entry %zu copy %u x %u "
                             "does not fit field width %u at offset %u", i,
                             copy_len, entry->count, field_size,
                             entry->offset);
        }
        repeat = (uint64_t)copy_len * entry->count;
        if (repeat > static_base + frame_end - dest) {
            return init_fail(err, err_size, "ile-init: entry %zu destination "
                             "0x%llx + %llu is outside the static frame", i,
                             (unsigned long long)dest,
                             (unsigned long long)repeat);
        }
        lit_index = entry->value >> 32;
        if (lit_index > lit_size || copy_len > lit_size - lit_index) {
            return init_fail(err, err_size, "ile-init: entry %zu literal "
                             "0x%llx + %u is outside the literal pool extent "
                             "0x%llx..0x%llx", i,
                             (unsigned long long)lit_index, copy_len,
                             (unsigned long long)lit_off,
                             (unsigned long long)lit_off + lit_size);
        }
        source = (uint64_t)lit_off + lit_index;
        if (source < (uint64_t)lit_off || source + copy_len > obj->size) {
            return init_fail(err, err_size, "ile-init: entry %zu source "
                             "0x%llx + %u is outside the object", i,
                             (unsigned long long)source, copy_len);
        }
        if (entry->count != 1) {
            /* Repeated literal initializer: the table names a literal
             * element and a repetition count.  The emulator does not apply
             * that repeat, and no relocation carries a repeated literal,
             * so the destination has no value evidence of its own.  Its
             * uniformly known bytes are stale loader data, not a proven
             * initializer: invalidate the full repeated destination. */
            ppc_mem_unknown_add_range(machine, dest, (size_t)repeat);
            continue;
        }
        /* A literal copy owns exactly its declared bytes; if the object's
         * init table says to write them, any loader bytes there are
         * replaced, so no half-known destination remains. */
        ppc_write_bytes(machine, dest, obj->data + source, copy_len);
    }
    if (view->obj != NULL && view->require_activation_pep
            && object_base == 0u
            && record_qrnxiou_sysptrs(machine, view, static_base,
                                      err, err_size) != 0) {
        return -1;
    }
    return apply_no_recording_fixes(machine, view, object_base, static_base,
                                    err, err_size);
}

static int text_eq_ascii(const IbmiText *text, const char *lit);

static int resolve_obj_addr(const IbmiObj *obj, IbmiAddr addr, uint64_t *out)
{
    uint64_t page;
    uint64_t off;
    size_t i;

    if (addr.raw == 0) {
        return -1;
    }
    page = (addr.raw >> 24) & 0xFFFFFFFFFFull;
    off = addr.raw & 0xFFFFFFull;
    for (i = 0; i < obj->bases.n; i++) {
        if ((uint64_t)obj->bases.v[i].key == page) {
            *out = obj->bases.v[i].value + off;
            return 0;
        }
    }
    return -1;
}

static int fix_argopt_descriptors(PpcMachine *machine, const IbmiObj *obj,
                                  uint64_t object_base,
                                  char *err, size_t err_size)
{
    uint64_t toc_base = machine->gpr[2];
    uint64_t start;
    uint64_t end;
    uint64_t off;
    uint64_t slot = 0;

    if (toc_base == 0 || obj->code_base >= obj->size) {
        return 0;
    }
    start = obj->code_base;
    end = obj->static_base > start && obj->static_base <= obj->size
        ? obj->static_base : obj->size;
    if (object_base > machine->mem_size || end > machine->mem_size - object_base) {
        return 0;
    }
    for (off = start; off + 20u <= end; off += 4u) {
        uint64_t pc = object_base + off;
        uint32_t w0, w1, w2, w3, w4;
        int16_t disp;
        uint64_t toc_slot;
        uint64_t desc16;
        uint64_t d_toc, d_code;
        uint64_t page_base, slot_addr;

        if (ppc_mem_unknown_any(machine, pc, 20u)) {
            continue;
        }
        w0 = be32(machine->mem + pc);
        if ((w0 & 0xFFFF0003u) != 0xE9820000u) {
            continue;
        }
        w1 = be32(machine->mem + pc + 4u);
        w2 = be32(machine->mem + pc + 8u);
        w3 = be32(machine->mem + pc + 12u);
        w4 = be32(machine->mem + pc + 16u);
        if (w1 != 0xE80C0010u || w2 != 0xE84C0000u
                || w3 != 0x7C0903A6u || w4 != 0x4E800420u) {
            continue;
        }
        disp = (int16_t)(w0 & 0xFFFCu);
        if (disp < 0 || toc_base > machine->mem_size - (uint64_t)disp - 8u) {
            continue;
        }
        toc_slot = toc_base + (uint64_t)disp;
        if (ppc_mem_unknown_any(machine, toc_slot, 8u)) {
            continue;
        }
        desc16 = ppc_read_u64(machine, toc_slot);
        if (desc16 == 0 || (desc16 & 0xFFFull) >= 0x800u
                || desc16 > machine->mem_size - 16u
                || ppc_mem_unknown_any(machine, desc16, 16u)) {
            continue;
        }
        page_base = desc16 & ~0xFFFull;
        slot_addr = page_base + 0x800u + slot * 32u;
        if (slot_addr + 24u > page_base + 0x1000u
                || slot_addr + 24u > machine->mem_size) {
            return init_fail(err, err_size,
                             "ile-init: argopt descriptor pool exhausted");
        }
        d_toc = ppc_read_u64(machine, desc16);
        d_code = ppc_read_u64(machine, desc16 + 8u);
        ppc_write(machine, slot_addr, 8u, d_toc);
        ppc_write(machine, slot_addr + 8u, 8u, d_code);
        ppc_write(machine, slot_addr + 16u, 8u, d_code);
        ppc_write(machine, toc_slot, 8u, slot_addr);
        slot++;
    }
    return 0;
}

static void clear_unknown_tag(PpcMachine *machine, uint64_t dest)
{
    size_t block = (size_t)((dest & ~0xFull) >> 4);
    if ((dest & 0xFu) == 0u && block < machine->n_blocks
            && machine->unknown_tags[block]) {
        machine->unknown_tags[block] = 0;
        machine->unknown_tags_count--;
    }
}

static int find_unrelocated_static_toc(const IbmiObj *obj, uint64_t *toc_off_out)
{
    const IbmiBindingTable *sig_a = NULL;
    size_t i, r;

    for (i = 0; i < obj->nbinding_tables; i++) {
        if (obj->binding_tables[i].label != NULL
                && strcmp(obj->binding_tables[i].label, "signature_a") == 0) {
            sig_a = &obj->binding_tables[i];
            break;
        }
    }
    if (sig_a == NULL || sig_a->entry_words < 5u) {
        return -1;
    }
    for (r = 0; r < sig_a->count; r++) {
        const uint32_t *row = sig_a->entries + r * sig_a->entry_words;
        uint64_t toc_off = 0;
        int found_toc = 0;
        if (row[0] != 1u || (row[1] & 0xFC000003u) != 0xE8000000u) {
            continue;
        }
        for (i = 0; i < obj->pbv_toc_offsets.n; i++) {
            if (obj->pbv_toc_offsets.v[i].key == (int64_t)row[2]) {
                toc_off = obj->pbv_toc_offsets.v[i].value;
                found_toc = 1;
                break;
            }
        }
        if (!found_toc) {
            continue;
        }
        for (i = 0; i < obj->npbv_imports; i++) {
            const IbmiPbvImport *imp = &obj->pbv_imports[i];
            if ((uint64_t)imp->toc_offset == toc_off
                    && imp->kind != NULL
                    && strcmp(imp->kind, "procedure") == 0
                    && imp->name == NULL) {
                *toc_off_out = toc_off;
                return 0;
            }
        }
    }
    return -1;
}

static int fix_unrelocated_static_export(PpcMachine *machine,
                                         const InitView *view,
                                         uint64_t object_base,
                                         char *err, size_t err_size)
{
    const IbmiObj *obj = view->obj;
    uint64_t toc_base = machine->gpr[2];
    uint64_t static_export = 0;
    uint32_t export_size = 0;
    uint64_t toc_off = 0;
    size_t k, i;
    int has_qsqroute = 0;

    if (obj->static_toc_offset >= 0 || obj->nexport_aux_records == 0
            || obj->nexport_records != obj->nexport_aux_records
            || toc_base == 0) {
        return 0;
    }
    for (k = 0; k < obj->nexport_aux_records; k++) {
        uint64_t export_off = 0;
        if (obj->export_aux_records[k].flags != 0x10u) {
            continue;
        }
        if (resolve_obj_addr(obj, obj->export_records[k].code, &export_off)
                != 0) {
            return init_fail(err, err_size,
                             "ile-init: unresolved static export %zu", k);
        }
        static_export = object_base + export_off;
        export_size = obj->export_records[k].size;
        break;
    }
    if (static_export == 0) {
        return 0;
    }
    if (find_unrelocated_static_toc(obj, &toc_off) != 0) {
        return init_fail(err, err_size,
                         "ile-init: no TOC slot for static export at 0x%llx",
                         (unsigned long long)static_export);
    }
    if (toc_base > machine->mem_size - toc_off - 8u) {
        return init_fail(err, err_size,
                         "ile-init: static export TOC slot out of range");
    }
    ppc_write(machine, toc_base + toc_off, 8u, static_export);

    for (i = 0; i < obj->n_module_strings; i++) {
        if (text_eq_ascii(&obj->module_strings[i].text, "QSQROUTE")) {
            has_qsqroute = 1;
            break;
        }
    }
    if (!has_qsqroute) {
        return 0;
    }
    for (i = 0; i < view->ninit_entries; i++) {
        const IbmiInitEntry *entry = &view->init_entries[i];
        const IbmiDictionaryMappingEntry *map;
        const IbmiObject *qsqroute;
        uint8_t ptr[16];
        uint64_t rel_off;
        uint64_t dest;

        if (entry->size != 19u) {
            continue;
        }
        map = mapping_for(view, entry->init_type);
        if (map == NULL) {
            continue;
        }
        rel_off = (uint64_t)map->offset + (uint64_t)entry->offset;
        if (rel_off + 16u > export_size) {
            continue;
        }
        qsqroute = ibmi_object_by_name("QSQROUTE", "*PGM");
        if (qsqroute == NULL) {
            return init_fail(err, err_size,
                             "ile-init: object table has no *PGM QSQROUTE");
        }
        memset(ptr, 0, sizeof(ptr));
        for (k = 0; k < 8u; k++) {
            ptr[8u + k] = (uint8_t)(qsqroute->handle >> (56u - 8u * k));
        }
        dest = static_export + rel_off;
        ppc_write_bytes(machine, dest, ptr, sizeof(ptr));
        ppc_set_tag(machine, dest, 0);
        clear_unknown_tag(machine, dest);
        break;
    }
    return 0;
}

static int opm_resolve_sysptr(const IbmiObj *obj, uint64_t target_raw,
                              uint64_t *handle_out, char *err, size_t err_size)
{
    IbmiAddr addr;
    uint64_t rec_off = 0;
    const uint8_t *tmpl;
    uint16_t mi_type;
    size_t n, i;
    char name[32];
    uint64_t handle;

    addr.raw = target_raw;
    if (resolve_obj_addr(obj, addr, &rec_off) != 0 || rec_off > obj->size
            || obj->size - rec_off < 0x30u) {
        return init_fail(err, err_size,
                         "opm-init: system pointer target outside object");
    }
    tmpl = obj->data + rec_off + 0x10u;
    mi_type = be16(tmpl);
    if (mi_type != 0x0201u) {
        return init_fail(err, err_size,
                         "opm-init: unsupported system pointer MI type 0x%04x",
                         mi_type);
    }
    n = 30u;
    while (n > 0u && tmpl[2u + n - 1u] == 0x40u) {
        n--;
    }
    if (n == 0u || n >= sizeof(name)) {
        return init_fail(err, err_size, "opm-init: empty system pointer name");
    }
    for (i = 0; i < n; i++) {
        uint32_t c = ibmi_cp037[tmpl[2u + i]];
        if (c < 0x20u || c >= 0x7fu) {
            return init_fail(err, err_size,
                             "opm-init: non-graphic EBCDIC byte in name");
        }
        name[i] = (char)c;
    }
    name[n] = '\0';
    handle = ibmi_handle_alloc(name, IBMI_NAME_API, "*PGM");
    if (handle == 0) {
        return init_fail(err, err_size,
                         "opm-init: cannot allocate *PGM handle for %s", name);
    }
    *handle_out = handle;
    return 0;
}

static int apply_opm_static_init(PpcMachine *machine, const IbmiObj *obj,
                                 uint64_t static_base,
                                 char *err, size_t err_size)
{
    uint64_t tbl_off = 0, fill_off = 0, copy_off = 0, ptr80_off = 0,
             sys_off = 0;
    const uint8_t *hdr;
    uint32_t static_size, version_flags, fill_count, copy_count,
             ptr80_count, sys_count, i;
    IbmiAddr fill_ptr, copy_ptr, ptr80_ptr, sys_ptr;

    if (!obj->has_activation || obj->kind == NULL
            || strcmp(obj->kind, "program") != 0
            || obj->ninit_entries != 0 || static_base == 0) {
        return 0;
    }
    if (resolve_obj_addr(obj, obj->activation.export_tbl, &tbl_off) != 0
            || tbl_off > obj->size || obj->size - tbl_off < 0x48u) {
        return 0;
    }
    hdr = obj->data + tbl_off;
    static_size = be32(hdr + 0x00u);
    version_flags = be32(hdr + 0x04u);
    fill_count = be32(hdr + 0x08u);
    copy_count = be32(hdr + 0x0Cu);
    fill_ptr.raw = be64(hdr + 0x10u);
    copy_ptr.raw = be64(hdr + 0x18u);
    ptr80_count = be32(hdr + 0x20u);
    ptr80_ptr.raw = be64(hdr + 0x28u);
    sys_count = be32(hdr + 0x38u);
    sys_ptr.raw = be64(hdr + 0x40u);

    if (version_flags != 0x00010000u || static_size == 0u
            || (fill_count == 0u && copy_count == 0u
                && ptr80_count == 0u && sys_count == 0u)) {
        return 0;
    }
    if (static_size > machine->mem_size
            || static_base > machine->mem_size - static_size) {
        return init_fail(err, err_size,
                         "opm-init: static_size 0x%x outside guest memory",
                         static_size);
    }
    if (fill_count > ILE_INIT_MAX_ENTRIES
            || copy_count > ILE_INIT_MAX_ENTRIES
            || ptr80_count > ILE_INIT_MAX_ENTRIES
            || sys_count > OPM_INIT_MAX_SYSPTRS) {
        return init_fail(err, err_size,
                         "opm-init: static init table count out of range");
    }
    if (copy_count > 0u
            && (resolve_obj_addr(obj, copy_ptr, &copy_off) != 0
                || copy_off > obj->size
                || (uint64_t)copy_count * 16u > obj->size - copy_off)) {
        return init_fail(err, err_size, "opm-init: copy table outside object");
    }
    if (fill_count > 0u
            && (resolve_obj_addr(obj, fill_ptr, &fill_off) != 0
                || fill_off > obj->size
                || (uint64_t)fill_count * 16u > obj->size - fill_off)) {
        return init_fail(err, err_size, "opm-init: fill table outside object");
    }
    if (ptr80_count > 0u
            && (resolve_obj_addr(obj, ptr80_ptr, &ptr80_off) != 0
                || ptr80_off > obj->size
                || (uint64_t)ptr80_count * 12u > obj->size - ptr80_off)) {
        return init_fail(err, err_size,
                         "opm-init: space pointer table outside object");
    }
    if (sys_count > 0u
            && (resolve_obj_addr(obj, sys_ptr, &sys_off) != 0
                || sys_off > obj->size
                || (uint64_t)sys_count * 32u > obj->size - sys_off)) {
        return init_fail(err, err_size,
                         "opm-init: system pointer table outside object");
    }

    for (i = 0; i < copy_count; i++) {
        const uint8_t *e = obj->data + copy_off + (size_t)i * 16u;
        IbmiAddr src;
        uint64_t src_off = 0;
        uint32_t len = be32(e + 8u);
        uint32_t dst_off = be32(e + 12u);
        src.raw = be64(e);
        if (resolve_obj_addr(obj, src, &src_off) != 0 || src_off > obj->size
                || len > obj->size - src_off || dst_off > static_size
                || len > static_size - dst_off) {
            return init_fail(err, err_size,
                             "opm-init: copy entry %u out of range", i);
        }
        if (len != 0u) {
            ppc_write_bytes(machine, static_base + dst_off,
                            obj->data + src_off, len);
        }
    }
    for (i = 0; i < fill_count; i++) {
        const uint8_t *e = obj->data + fill_off + (size_t)i * 16u;
        uint8_t val = e[0];
        uint32_t len = be32(e + 4u);
        uint32_t dst_off = be32(e + 8u);
        uint32_t b;
        if (dst_off > static_size || len > static_size - dst_off) {
            return init_fail(err, err_size,
                             "opm-init: fill entry %u out of range", i);
        }
        for (b = 0; b < len; b++) {
            ppc_write(machine, static_base + dst_off + b, 1u, val);
        }
    }
    for (i = 0; i < ptr80_count; i++) {
        const uint8_t *e = obj->data + ptr80_off + (size_t)i * 12u;
        uint32_t kind = be32(e + 0u);
        uint32_t dst_off = be32(e + 4u);
        uint32_t target_off = be32(e + 8u);
        uint64_t dest = static_base + dst_off;
        if (kind != 0x80000001u || (dst_off & 0xFu) != 0u
                || dst_off > static_size || 16u > static_size - dst_off
                || target_off > static_size) {
            return init_fail(err, err_size,
                             "opm-init: space pointer entry %u invalid", i);
        }
        ppc_write(machine, dest, 8u, ILE_POINTER_INIT);
        ppc_write(machine, dest + 8u, 8u, static_base + target_off);
        ppc_set_tag(machine, dest, ILE_POINTER_INIT);
        clear_unknown_tag(machine, dest);
    }
    for (i = 0; i < sys_count; i++) {
        const uint8_t *e = obj->data + sys_off + (size_t)i * 32u;
        uint32_t dst_off = be32(e + 0u);
        uint64_t handle = 0;
        uint64_t dest = static_base + dst_off;
        if ((dst_off & 0xFu) != 0u || dst_off > static_size
                || 16u > static_size - dst_off) {
            return init_fail(err, err_size,
                             "opm-init: system pointer entry %u invalid", i);
        }
        if (opm_resolve_sysptr(obj, be64(e + 24u), &handle, err, err_size)
                != 0) {
            return -1;
        }
        ppc_write(machine, dest, 8u, 0u);
        ppc_write(machine, dest + 8u, 8u, handle);
        ppc_set_tag(machine, dest, 0u);
        clear_unknown_tag(machine, dest);
    }
    return 0;
}

static void apply_no_recording_sysconst(PpcMachine *machine)
{
    size_t i;
    int has_8150 = 0;
    for (i = 0; i < machine->n_sysconst; i++) {
        if (machine->sysconst[i].address == 0xFFFFFFFFFFFF8140ull
                && machine->sysconst[i].mask == PPC_MASK64
                && machine->sysconst[i].value == 0) {
            /* PUB400 P8140 probe proved 0x8140 supplies 0x6 in every nibble
             * k=0..15 for BCD digit validation (addc) and excess-6 sums. */
            machine->sysconst[i].value = 0x6666666666666666ull;
            machine->sysconst[i].mask = 0;
            ppc_sysconst_apply_bounds(&machine->sysconst[i]);
        }
        if (machine->sysconst[i].address == 0xFFFFFFFFFFFF8150ull) {
            has_8150 = 1;
        }
    }
    if (!has_8150) {
        /* Evidenced by PUB400 AR16OR (0x34a4..0x34bc): %DECH half-adjust BCD
         * rounding loads -32432(r0) = 0xFFFFFFFFFFFF8150, adds it to the
         * right-shifted packed value so low dropped nibble d + 0xB carries iff
         * d >= 5, then applies mfdc + subf + sign restore. */
        PpcSystemConstant *grown = (PpcSystemConstant *)realloc(
            machine->sysconst,
            (machine->n_sysconst + 1u) * sizeof(*machine->sysconst));
        if (grown != NULL) {
            PpcSystemConstant *row = &grown[machine->n_sysconst];
            memset(row, 0, sizeof(*row));
            row->address = 0xFFFFFFFFFFFF8150ull;
            row->value = 0x666666666666666Bull;
            row->mask = 0;
            ppc_sysconst_apply_bounds(row);
            machine->sysconst = grown;
            machine->n_sysconst++;
        }
    }
}

/* Apply ILE init-table kind 20 (static space pointer): value =
 * (target_dict_id << 32) | target_offset.  Writes a 16-byte 0x80-tagged
 * space pointer into static storage (e.g. UFCB+0x60 INDARA/INDDS pointers,
 * FCB internal control-block pointers).  Runs for both main programs and
 * service-program modules in --no-recording mode. */
static int apply_no_recording_static_ptrs(PpcMachine *machine,
                                          const InitView *view,
                                          uint64_t static_base,
                                          char *err, size_t err_size)
{
    size_t i;
    if (static_base == 0 || view->ninit_entries == 0) {
        return 0;
    }
    for (i = 0; i < view->ninit_entries; i++) {
        const IbmiInitEntry *entry = &view->init_entries[i];
        const IbmiDictionaryMappingEntry *map;
        const IbmiDictionaryMappingEntry *target_map;
        uint32_t target_dict;
        uint32_t target_off;
        uint64_t dest;
        uint64_t target;

        if (entry->size != 20u || entry->flags != 16u || entry->count != 1u) {
            continue;
        }
        map = mapping_for(view, entry->init_type);
        target_dict = (uint32_t)(entry->value >> 32);
        target_off = (uint32_t)(entry->value & 0xffffffffull);
        target_map = mapping_for(view, target_dict);
        if (map == NULL || target_map == NULL) {
            continue;
        }
        dest = static_base + (uint64_t)map->offset + (uint64_t)entry->offset;
        target = static_base + (uint64_t)target_map->offset
               + (uint64_t)target_off;
        if ((dest & 0xFu) != 0u || dest >= machine->mem_size
                || machine->mem_size - (size_t)dest < 16u
                || target >= machine->mem_size) {
            return init_fail(err, err_size,
                             "ile-init: static space pointer entry %zu "
                             "dest=0x%llx target=0x%llx outside image",
                             i, (unsigned long long)dest,
                             (unsigned long long)target);
        }
        ppc_write(machine, dest, 8u, 0x8000000000000000ull);
        ppc_write(machine, dest + 8u, 8u, target);
        ppc_set_tag(machine, dest, 0x8000000000000000ull);
        clear_unknown_tag(machine, dest);
    }
    return 0;
}

static int record_qrnxiou_sysptrs(PpcMachine *machine, const InitView *view,
                                  uint64_t static_base,
                                  char *err, size_t err_size)
{
    const IbmiObj *obj = view->obj;
    int has_qrnxiou = 0;
    size_t i;

    if (obj == NULL || static_base == 0 || view->ninit_entries == 0) {
        return 0;
    }
    for (i = 0; i < obj->n_module_strings; i++) {
        if (text_eq_ascii(&obj->module_strings[i].text, "QRNXIOU")) {
            has_qrnxiou = 1;
            break;
        }
    }
    if (!has_qrnxiou) {
        return 0;
    }
    for (i = 0; i < view->ninit_entries; i++) {
        const IbmiInitEntry *entry = &view->init_entries[i];
        const IbmiDictionaryMappingEntry *map;
        uint64_t dest;

        if (entry->size != 19u) {
            continue;
        }
        map = mapping_for(view, entry->init_type);
        if (map == NULL) {
            continue;
        }
        dest = static_base + (uint64_t)map->offset + (uint64_t)entry->offset;
        if ((dest & 0xFu) != 0u || dest >= machine->mem_size
                || machine->mem_size - (size_t)dest < 16u) {
            return init_fail(err, err_size,
                             "ile-init: QRNXIOU system pointer at 0x%llx "
                             "outside image", (unsigned long long)dest);
        }
        if (machine->n_qrnxiou_sysptr_addrs >= PPC_MAX_JOB_DATA_AREAS) {
            return init_fail(err, err_size,
                             "ile-init: too many QRNXIOU system pointer slots");
        }
        machine->qrnxiou_sysptr_addrs[machine->n_qrnxiou_sysptr_addrs++] = dest;
    }
    return 0;
}

static int apply_no_recording_fixes(PpcMachine *machine, const InitView *view,
                                    uint64_t object_base, uint64_t static_base,
                                    char *err, size_t err_size)
{
    if (!machine->no_recording) {
        return 0;
    }
    if (apply_no_recording_static_ptrs(machine, view, static_base,
                                       err, err_size) != 0) {
        return -1;
    }
    if (object_base == 0) {
        apply_no_recording_sysconst(machine);
    }
    if (view->obj == NULL || !view->require_activation_pep
            || object_base != 0) {
        return 0;
    }
    if (ppc_populate_qrnxiou_sysptrs(machine, err, err_size) != 0) {
        return -1;
    }
    if (fix_argopt_descriptors(machine, view->obj, object_base, err, err_size)
            != 0) {
        return -1;
    }
    if (apply_opm_static_init(machine, view->obj, static_base, err, err_size)
            != 0) {
        return -1;
    }
    return fix_unrelocated_static_export(machine, view, object_base,
                                         err, err_size);
}

static int text_eq_ascii(const IbmiText *text, const char *lit)
{
    size_t i;
    size_t len;
    if (text == NULL || text->cp == NULL || lit == NULL) {
        return 0;
    }
    len = strlen(lit);
    if (text->len != len) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        if (text->cp[i] != (uint8_t)lit[i]) {
            return 0;
        }
    }
    return 1;
}

static void record_chkbi_import(PpcMachine *machine, const IbmiObj *obj)
{
    int has_binding = 0;
    size_t matches = 0;
    uint64_t toc_offset = 0;
    size_t i;

    machine->has_chkbi_import = 0;
    machine->chkbi_toc_offset = 0;
    for (i = 0; i < obj->nbinding_imports; i++) {
        if (text_eq_ascii(obj->binding_imports[i].name, "Qcl_CHKBI")) {
            has_binding = 1;
            break;
        }
    }
    if (!has_binding) {
        return;
    }
    for (i = 0; i < obj->npbv_imports; i++) {
        const IbmiPbvImport *imp = &obj->pbv_imports[i];
        if (imp->kind == NULL || strcmp(imp->kind, "data") != 0
                || imp->reloc_type != 0x0100u || imp->addend != 0x200u
                || imp->toc_offset < 0) {
            continue;
        }
        if (imp->name != NULL && !text_eq_ascii(imp->name, "Qcl_CHKBI")) {
            continue;
        }
        toc_offset = (uint64_t)imp->toc_offset;
        matches++;
    }
    if (matches == 1) {
        machine->has_chkbi_import = 1;
        machine->chkbi_toc_offset = toc_offset;
    }
}

static void fill_obj_init_view(const IbmiObj *obj, InitView *view)
{
    memset(view, 0, sizeof(*view));
    view->obj = obj;
    view->has_obs_info = obj->has_obs_info;
    view->obs_info = obj->obs_info;
    view->init_table_offset = obj->init_table_offset;
    view->init_table_size = obj->init_table_size;
    view->init_table_version = obj->init_table_version;
    view->init_entries = obj->init_entries;
    view->ninit_entries = obj->ninit_entries;
    view->dictionary_records = obj->dictionary_records;
    view->ndictionary_records = obj->ndictionary_records;
    view->dictionary_mapping = obj->dictionary_mapping;
    view->ndictionary_mapping = obj->ndictionary_mapping;
    view->pointer_relocs = obj->pointer_relocs;
    view->npointer_relocs = obj->npointer_relocs;
    view->pep_static_size = obj->activation.pep_static_size;
    view->require_activation_pep = 1;
}

static void record_opm_ehdt(PpcMachine *machine, const IbmiObj *obj,
                            uint64_t object_base)
{
    size_t i;
    if (machine == NULL || obj == NULL || obj->nehdt_entries == 0
            || obj->nprocedures == 0) {
        return;
    }
    for (i = 0; i < obj->nehdt_entries; i++) {
        uint32_t p = obj->ehdt_entries[i].proc_index;
        uint64_t proc_base;
        uint64_t target;
        uint64_t rstart = 0u;
        uint64_t rend = 0u;
        if (p >= obj->nprocedures || obj->procedures[p].code_file_offset < 0) {
            continue;
        }
        proc_base = object_base + (uint64_t)obj->procedures[p].code_file_offset;
        target = proc_base + (uint64_t)obj->ehdt_entries[i].handler_offset;
        if (obj->ehdt_entries[i].range_end > obj->ehdt_entries[i].range_start) {
            rstart = proc_base + (uint64_t)obj->ehdt_entries[i].range_start;
            rend = proc_base + (uint64_t)obj->ehdt_entries[i].range_end;
        }
        (void)ppc_exception_add_range(machine, obj->ehdt_entries[i].msg_id,
                                      target, rstart, rend);
    }
}

int ppc_ile_init_apply_at(PpcMachine *machine, const IbmiObj *obj,
                          uint64_t object_base, uint64_t static_base,
                          char *err, size_t err_size)
{
    InitView view;
    if (machine == NULL || obj == NULL || obj->data == NULL) {
        return init_fail(err, err_size, "ile-init: an object and machine are "
                         "required");
    }
    if (object_base == 0u) {
        record_chkbi_import(machine, obj);
    }
    record_opm_ehdt(machine, obj, object_base);
    fill_obj_init_view(obj, &view);
    return apply_init_entries(machine, &view, object_base, static_base,
                              err, err_size);
}

int ppc_ile_init_apply_submodule(PpcMachine *machine, const IbmiObj *obj,
                                 size_t sub_idx, uint64_t object_base,
                                 uint64_t static_base,
                                 char *err, size_t err_size)
{
    const IbmiSubModule *sub;
    InitView view;
    if (machine == NULL || obj == NULL || obj->data == NULL) {
        return init_fail(err, err_size, "ile-init: an object and machine are "
                         "required");
    }
    if (sub_idx >= obj->n_submodules) {
        return init_fail(err, err_size, "ile-init: submodule %zu is out of "
                         "range (count %zu)", sub_idx, obj->n_submodules);
    }
    sub = &obj->submodules[sub_idx];
    if (sub->ninit_entries == 0) {
        return 0;
    }
    memset(&view, 0, sizeof(view));
    view.obj = obj;
    view.has_obs_info = sub->has_obs_info;
    view.obs_info = sub->obs_info;
    view.init_table_offset = sub->init_table_offset;
    view.init_table_size = sub->init_table_size;
    view.init_table_version = sub->init_table_version;
    view.init_entries = sub->init_entries;
    view.ninit_entries = sub->ninit_entries;
    view.dictionary_records = sub->dictionary_records;
    view.ndictionary_records = sub->ndictionary_records;
    view.dictionary_mapping = sub->dictionary_mapping;
    view.ndictionary_mapping = sub->ndictionary_mapping;
    view.pointer_relocs = NULL;
    view.npointer_relocs = 0;
    view.pep_static_size = 0;
    view.require_activation_pep = 0;
    return apply_init_entries(machine, &view, object_base, static_base,
                              err, err_size);
}

int ppc_ile_init_apply(PpcMachine *machine, const IbmiObj *obj,
                       char *err, size_t err_size)
{
    InitView view;
    if (machine == NULL || obj == NULL || obj->data == NULL) {
        return init_fail(err, err_size, "ile-init: an object and machine are "
                         "required");
    }
    record_chkbi_import(machine, obj);
    record_opm_ehdt(machine, obj, 0u);
    fill_obj_init_view(obj, &view);
    return apply_init_entries(machine, &view, 0u, machine->static_base,
                              err, err_size);
}

static int read_whole(const char *path, size_t limit, uint8_t **out,
                      size_t *size, char *err, size_t err_size)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *data;
    if (file == NULL) {
        snprintf(err, err_size, "ile-init: cannot open %s", path);
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        snprintf(err, err_size, "ile-init: cannot size %s", path);
        return -1;
    }
    if ((unsigned long)length > limit) {
        fclose(file);
        snprintf(err, err_size, "ile-init: %s is too large", path);
        return -1;
    }
    data = malloc((size_t)length + 1);
    if (data == NULL) {
        fclose(file);
        snprintf(err, err_size, "ile-init: out of memory reading %s", path);
        return -1;
    }
    data[length] = '\0';
    if ((size_t)length != 0
            && fread(data, 1, (size_t)length, file) != (size_t)length) {
        free(data);
        fclose(file);
        snprintf(err, err_size, "ile-init: cannot read %s", path);
        return -1;
    }
    fclose(file);
    *out = data;
    *size = (size_t)length;
    return 0;
}

int ppc_ile_init_apply_path(PpcMachine *machine, const char *obj_path,
                            char *err, size_t err_size)
{
    uint8_t *data = NULL;
    size_t size = 0;
    IbmiObj obj;
    if (machine == NULL || obj_path == NULL || obj_path[0] == '\0') {
        snprintf(err, err_size, "ile-init: an object path is required");
        return -1;
    }
    memset(&obj, 0, sizeof(obj));
    if (read_whole(obj_path, IBMI_MAX_FILE, &data, &size, err, err_size) != 0) {
        return -1;
    }
    if (ibmi_obj_parse(data, size, &obj, err, err_size) != 0) {
        free(data);
        return -1;
    }
    if (ppc_ile_init_apply(machine, &obj, err, err_size) != 0) {
        ibmi_obj_free(&obj);
        free(data);
        return -1;
    }
    ibmi_obj_free(&obj);
    free(data);
    return 0;
}

static int hex_equal(const char *got, const char *want)
{
    size_t i;
    if (strlen(got) != 64 || strlen(want) != 64) {
        return 0;
    }
    for (i = 0; i < 64; i++) {
        char a = got[i];
        char b = want[i];
        if (a >= 'a' && a <= 'f') {
            a = (char)(a - 'a' + 'A');
        }
        if (b >= 'a' && b <= 'f') {
            b = (char)(b - 'a' + 'A');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

int ppc_ile_init_apply_fixture(PpcMachine *machine, const char *fixture_dir,
                               char *err, size_t err_size)
{
    char manifest_path[512];
    char entry_path[512];
    char object_path[1024];
    uint8_t *entry = NULL;
    size_t entry_size = 0;
    const uint8_t *object = NULL;
    size_t object_size = 0;
    IbmiObj obj;
    Json *doc = NULL;
    Json *root;
    const char *program;
    const char *path;
    const char *sha;
    char actual[65];
    int rc = -1;

    if (machine == NULL || fixture_dir == NULL || fixture_dir[0] == '\0') {
        snprintf(err, err_size, "ile-init: a fixture directory is required");
        return -1;
    }
    if (snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
                 fixture_dir) >= (int)sizeof(manifest_path)
            || snprintf(entry_path, sizeof(entry_path), "%s/%s", fixture_dir,
                        ILE_INIT_ENTRY_FILE) >= (int)sizeof(entry_path)) {
        snprintf(err, err_size, "ile-init: fixture path is too long");
        return -1;
    }
    if (access(entry_path, F_OK) != 0) {
        if (access(manifest_path, F_OK) == 0) {
            snprintf(err, err_size,
                     "ile-init: %s has a reference manifest but no %s "
                     "entry; the ILE object dependency is not optional",
                     fixture_dir, ILE_INIT_ENTRY_FILE);
            return -1;
        }
        /* A unit fixture has neither a reference manifest nor an ILE object;
         * there is no external object dependency to satisfy. */
        return 0;
    }
    if (read_whole(entry_path, ILE_INIT_ENTRY_MAX, &entry, &entry_size, err,
                   err_size) != 0) {
        return -1;
    }
    doc = json_parse((char *)entry, entry_size, err, err_size);
    free(entry);
    if (doc == NULL) {
        return -1;
    }
    root = json_object_get(doc, "init_object");
    if (root == NULL) {
        root = doc;
    }
    program = json_object_string(root, "program", NULL);
    path = json_object_string(root, "path", NULL);
    sha = json_object_string(root, "sha256", NULL);
    if (program == NULL || path == NULL || sha == NULL || path[0] == '\0') {
        snprintf(err, err_size,
                 "ile-init: %s needs program, path and sha256", entry_path);
        goto done;
    }
    if (strcmp(program, machine->program_name) != 0) {
        snprintf(err, err_size,
                 "ile-init: %s names program %s, but the fixture runs %s",
                 entry_path, program, machine->program_name);
        goto done;
    }
    if (path[0] == '/') {
        if (snprintf(object_path, sizeof(object_path), "%s", path)
                >= (int)sizeof(object_path)) {
            snprintf(err, err_size, "ile-init: object path is too long");
            goto done;
        }
    } else if (snprintf(object_path, sizeof(object_path), "%s/%s",
                        fixture_dir, path) >= (int)sizeof(object_path)) {
        snprintf(err, err_size, "ile-init: object path is too long");
        goto done;
    }
    if (read_whole(object_path, IBMI_MAX_FILE, (uint8_t **)&object,
                   &object_size, err, err_size) != 0) {
        goto done;
    }
    sha256_hex(object, object_size, actual);
    if (!hex_equal(actual, sha)) {
        snprintf(err, err_size,
                 "ile-init: %s sha256 %s does not match the pinned %s",
                 object_path, actual, sha);
        goto done;
    }
    memset(&obj, 0, sizeof(obj));
    if (ibmi_obj_parse(object, object_size, &obj, err, err_size) != 0) {
        goto done;
    }
    if (ppc_ile_init_apply(machine, &obj, err, err_size) != 0) {
        ibmi_obj_free(&obj);
        goto done;
    }
    ibmi_obj_free(&obj);
    rc = 0;
done:
    free((void *)object);
    json_free(doc);
    return rc;
}
