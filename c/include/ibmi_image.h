/* Generic loaded image and initial state (task 87, generalized task 92).
 *
 * Builds the flat memory image and the initial machine state from a parsed
 * object (.obj) plus a separate, versioned setup fixture.  The setup fixture
 * carries only what the object cannot: runtime layout, stacks/sentinel/PEP
 * conventions, measured activation bytes and startup flags, INIT effect
 * metadata and system constants.  See reference/CONTRACT.md 1.0 sections
 * 2-3 for the JSON written by ibmi_image_write().
 *
 * The loader never reads the reference image/state or any trace: those are
 * the comparator's inputs only.
 */
#ifndef IBMI_IMAGE_H
#define IBMI_IMAGE_H

#include <stddef.h>
#include <stdint.h>

#include "ibmi_obj.h"

/* The image/state JSON schema written by ibmi_image_write(). */
#define IBMI_IMAGE_SCHEMA "1.0"

/* Accepted setup documents.  The legacy pair is the committed ADDART
 * fixture; the neutral pair is the generalized setup written by
 * tools/export_setup.py for the other image-builder programs. */
#define IBMI_SETUP_SCHEMA_LEGACY "1.0"
#define IBMI_SETUP_KIND_LEGACY "addart-setup"
#define IBMI_SETUP_SCHEMA_NEUTRAL "1.1"
#define IBMI_SETUP_SCHEMA_RECORD_BUFFERS "1.2"
#define IBMI_SETUP_KIND_NEUTRAL "ibmi-image-setup"

typedef struct IbmiSetup IbmiSetup;

typedef struct {
    char name[64];
    uint64_t pc;
    int is_pep;
} IbmiEntry;

typedef struct {
    uint64_t block;
    uint64_t tag;
} IbmiImageTag;

typedef struct {
    uint64_t start;
    uint64_t end;
} IbmiImageRange;

typedef struct {
    uint64_t address;
    uint64_t value;
    uint64_t mask;
} IbmiImageConstant;

typedef struct {
    uint64_t address;
    uint32_t word;
    int kind;
    char name[80];
} IbmiImageBoundary;

/* One activation in a composed image.  object_base relocates every address
 * derived from an object file offset; all runtime addresses in setup remain
 * absolute guest addresses. */
typedef struct {
    const IbmiObj *obj;
    const IbmiSetup *setup;
    const char *role;
    uint64_t object_base;
} IbmiImageMember;

/* An explicit binding-directory decision. Import and export ordinals belong
 * to different namespaces; the export ordinal is checked against the named
 * callee export, while the caller import is resolved by name and TOC slot. */
typedef struct {
    size_t caller_member;
    size_t callee_member;
    const char *import_name;
    const char *export_name;
    uint32_t export_ordinal;
} IbmiImageBinding;

/* Read-only view of everything the builder computed for one entry.
 *
 * Ownership: the image keeps ownership of every pointer here; the view is
 * valid until ibmi_image_free().  The machine adapter copies from the view,
 * so the image may be freed before the machine is run. */
typedef struct {
    const uint8_t *mem;          /* mem_size bytes */
    size_t mem_size;
    const uint8_t *unknown;      /* mem_size bytes, 1 = unknown */
    char mem_sha256[65];         /* sha256 of mem */

    const IbmiImageTag *tags;    /* known 16-byte tags */
    size_t n_tags;
    const uint64_t *unknown_tag_blocks;
    size_t n_unknown_tags;
    const IbmiImageRange *protected;   /* pointer-protected byte ranges */
    size_t n_protected;
    const uint64_t *opaque_blocks;
    size_t n_opaque;

    uint64_t static_base;
    uint64_t static_page_end;
    uint64_t entry_pc;
    uint64_t code_base;
    int pep;

    /* Loader-owned image/member spans (object copy, static page, setup
     * regions, PEP, INIT, stacks, record buffers).  Zero-filled owned
     * storage is still occupied: the adapter registers these instead of
     * inferring occupancy from nonzero bytes or tags. */
    const IbmiImageRange *load_spans;
    size_t n_load_spans;

    /* Initial registers.  GPR unknown masks are all zero, CR fields are
     * all zero, and the XER value bits are zero; only the unknown sets
     * below are non-empty. */
    const uint64_t *gpr;         /* 32 entries */
    uint64_t lr;
    uint64_t ctr;
    uint32_t cr_unknown_mask;
    uint32_t cr_so_unknown_mask;
    uint64_t xer_unknown_mask;
    uint64_t xer_unmodelled_mask;

    const IbmiImageConstant *constants;
    size_t n_constants;
    const IbmiImageBoundary *boundaries;
    size_t n_boundaries;
    size_t build_allocations;
    size_t build_peak_storage_bytes;

    int tag_reg_known;
    uint64_t tag_reg;

    const char *program_name;
    const char *program_kind;
    const char *object_sha256;   /* 64 lowercase hex characters */
} IbmiImageView;

/* Entry points in export order: PEP first, then the first non-PEP user
 * procedure.  Returns the number written (0, 1 or 2). */
size_t ibmi_image_entries(const IbmiObj *obj, IbmiEntry out[2]);

/* Read and validate the setup fixture (strict field whitelist). */
int ibmi_setup_load(const char *path, IbmiSetup **out, char *err, size_t errlen);

/* Parse an already-read setup fixture.  The caller is responsible for
 * authenticating the bytes (ppcrun --obj checks a whitelisted sha256). */
int ibmi_setup_parse(const char *text, size_t length, IbmiSetup **out,
                     char *err, size_t errlen);

/* Read the setup fixture, verify its bytes against a trusted SHA-256
 * digest, then validate it.  trusted_sha256 may be NULL to skip the digest
 * check; otherwise it must be 64 hex digits. */
int ibmi_setup_load_verified(const char *path, const char *trusted_sha256,
                             IbmiSetup **out, char *err, size_t errlen);
void ibmi_setup_free(IbmiSetup *setup);

uint64_t ibmi_setup_memory_size(const IbmiSetup *setup);
int ibmi_setup_set_memory_size(IbmiSetup *setup, uint64_t memory_size,
                               char *err, size_t errlen);
int ibmi_setup_set_pep_arg(IbmiSetup *setup, const uint8_t *bytes, size_t len,
                           char *err, size_t errlen);
int ibmi_setup_set_pep_args(IbmiSetup *setup, const uint8_t *const *args,
                            const size_t *lens, size_t count,
                            char *err, size_t errlen);
int ibmi_setup_pep_arg_layout(const IbmiSetup *setup, size_t index,
                              uint64_t *addr_out, size_t *len_out);

/* Build the loaded image and initial state for one entry. */
int ibmi_image_build(const IbmiObj *obj, const IbmiSetup *setup, int pep_entry,
                     void **out, char *err, size_t errlen);
int ibmi_image_build_at(const IbmiObj *obj, const IbmiSetup *setup,
                        int pep_entry, uint64_t object_base, void **out,
                        char *err, size_t errlen);
/* Build one shared address space and bind the listed imports before the
 * adapter transfers the composed image to the machine.  entry_member owns
 * the initial register state. */
int ibmi_image_build_multi(const IbmiImageMember *members, size_t n_members,
                           size_t entry_member, int pep_entry,
                           const IbmiImageBinding *bindings,
                           size_t n_bindings, void **out,
                           char *err, size_t errlen);
/* Borrowed read-only view; owned by the image. */
const IbmiImageView *ibmi_image_view(const void *image);
void ibmi_image_free(void *image);

/* Write image-<entry>.json, image-<entry>.bin and state-<entry>.json into
 * outdir.  entry_name is "PEP" or the object's own user-procedure name;
 * obj_label is the input file's basename (provenance only). */
int ibmi_image_write(const IbmiObj *obj, const IbmiSetup *setup, void *image,
                     const char *entry_name, const char *obj_label,
                     const char *outdir, char *err, size_t errlen);

#endif /* IBMI_IMAGE_H */
