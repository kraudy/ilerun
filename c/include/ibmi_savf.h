/* Uncompressed IBM i save-file parsing and named extraction. */
#ifndef IBMI_SAVF_H
#define IBMI_SAVF_H

#include <stddef.h>
#include <stdint.h>

#include "ibmi_obj.h"
#include "ibmi_store.h"

typedef struct {
    uint64_t offset;
    uint64_t length;
    uint64_t end;
    IbmiText name;
    uint32_t item_type;
    uint32_t srds_offset;
    uint64_t total_length;
    uint32_t metadata_length;
    uint32_t header_occupation;
} IbmiSavfItem;

typedef struct IbmiSavf {
    uint8_t *physical;          /* owned */
    size_t physical_size;
    uint8_t *logical;           /* owned */
    size_t logical_size;
    IbmiSavfItem *items;
    size_t nitems;
    IbmiText selected;
    uint8_t *extracted;         /* owned */
    size_t extracted_size;
    char err[IBMI_ERR_MAX];
} IbmiSavf;

/* Parse the 528-byte record stream and its item chain.  Returns 0 or -1. */
int ibmi_savf_parse(const uint8_t *physical, size_t size, IbmiSavf *savf,
                    char *err, size_t errlen);

/* First item whose trimmed upper-case name equals NAME.  On success sets
 * out and outlen point at an owned copy; savf->selected is filled. */
int ibmi_savf_extract(IbmiSavf *savf, const char *name,
                      uint8_t **out, size_t *outlen,
                      char *err, size_t errlen);

/* Zero-copy item lookup by NAME[:TYPE] into savf->logical.  Returns 0 on hit,
 * -1 on not found / unsupported type (err populated). */
int ibmi_savf_find_item(const IbmiSavf *savf, const char *name,
                        const IbmiSavfItem **item_out,
                        const uint8_t **bytes_out, size_t *len_out,
                        char *err, size_t errlen);

typedef enum {
    IBMI_DTAARA_DEC  = 0x03, /* *DEC: digits 1..24, decimals 0..9, packed BCD */
    IBMI_DTAARA_CHAR = 0x04, /* *CHAR: length 1..2000, raw EBCDIC/binary */
    IBMI_DTAARA_LGL  = 0x84  /* *LGL: length 1, EBCDIC '0' (0xF0) or '1' (0xF1) */
} IbmiDtaaraType;

#define IBMI_DTAARA_MAX_BYTES 2000u

typedef struct {
    char name[32];
    IbmiDtaaraType type;
    uint16_t length;   /* storage bytes: (digits/2)+1 for *DEC, 1..2000 *CHAR, 1 *LGL */
    uint8_t digits;    /* *DEC only: 1..24 */
    uint8_t decimals;  /* *DEC only: 0..9 */
    uint8_t value[IBMI_DTAARA_MAX_BYTES];
} IbmiDtaara;

/* Parse raw IBM i *DTAARA SAVF item bytes (item_type 0x190A) into *out.
 * Performs zero heap allocations and fails closed on truncated/malformed
 * headers, unsupported type tags, out-of-range lengths, or invalid BCD. */
int ibmi_dtaara_parse(const uint8_t *raw, size_t size, IbmiDtaara *out,
                      char *err, size_t errlen);

typedef struct {
    IbmiStoreLayout layout;
    char base_lib[16];     /* based-on PF library (for LFs) */
    int has_dataspace;     /* 1 if 0x0b90 member rows were decoded */
    int has_default_row;   /* 1 if slot[0] default record was decoded */
    uint8_t *default_row;  /* layout.record_length bytes (owned) */
    uint8_t *records;      /* record_count * layout.record_length bytes (owned) */
    uint8_t *deleted;      /* record_count bytes, 1=deleted RRN slot (owned) */
    size_t record_count;   /* total RRN slots (includes deleted slots) */
    size_t active_count;   /* active (non-deleted) rows */
} IbmiSavfDbFile;

void ibmi_savf_db_file_free(IbmiSavfDbFile *db);

/* Parse a native IBM i database *FILE (PF or LF) from a parsed SAVF's
 * QSRDSSPC.1 descriptor and (for PFs) its matching 0x0b90 dataspace member.
 *
 * Returns:
 *   0  found and parsed (*out populated; caller frees via ibmi_savf_db_file_free)
 *   1  not found (or standalone device file such as DSPF)
 *  -1  malformed/unsupported database *FILE (err populated) */
int ibmi_savf_parse_db_file(const IbmiSavf *savf, const char *file_name,
                            IbmiSavfDbFile *out, char *err, size_t errlen);

/* Decode a PF's 0x0b90 dataspace rows from `savf` into `out` using an
 * already-parsed `layout` (used when an LF in one SAVF resolves its based-on
 * PF member data in another SAVF).
 * Returns 0 on hit, 1 if no matching 0x0b90 dataspace exists, -1 on error. */
int ibmi_savf_parse_dataspace_rows(const IbmiSavf *savf, const char *pf_name,
                                   const IbmiStoreLayout *layout,
                                   IbmiSavfDbFile *out,
                                   char *err, size_t errlen);

/* Collect all dependent LF layouts in `savf` whose based-on physical file
 * matches `pf_name` (used to attach UNIQUE LF constraints to an in-memory PF).
 * Returns 0 on success (*count_out populated), -1 on error. */
int ibmi_savf_list_dependent_lfs(const IbmiSavf *savf, const char *pf_name,
                                 IbmiStoreLayout *out, size_t max_out,
                                 size_t *count_out,
                                 char *err, size_t errlen);

void ibmi_savf_free(IbmiSavf *savf);

#endif /* IBMI_SAVF_H */
