/* IBM i object parser (loader part 1) — parsed structures.
 *
 * This is a C11 port of the parsing half of ibmi_obj.IBMiObject.load
 * (main 320edfa).  It deliberately does not build a memory image, apply
 * relocations to memory, or model activation/state.  The canonical JSON
 * schema is c/OBJ_JSON.md.
 */
#ifndef IBMI_OBJ_H
#define IBMI_OBJ_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define IBMI_ERR_MAX 256
#define IBMI_MAX_FILE (64u * 1024u * 1024u)
#define IBMI_MAX_SAVF_BYTES (512ULL * 1024ULL * 1024ULL)

struct IbmiSavf;

typedef struct {
    uint64_t raw;
} IbmiAddr;

typedef struct {
    const uint8_t *p;
    size_t len;
} IbmiBytes;

/* Decoded text as Unicode code points.  Object metadata is ASCII, but
 * messages are decoded through cp500/cp037 and may contain non-ASCII. */
typedef struct {
    uint32_t *cp;
    size_t len;
} IbmiText;

typedef struct {
    int64_t key;
    uint64_t value;
} IbmiMapEntry;

typedef struct {
    IbmiMapEntry *v;
    size_t n;
} IbmiMap;

typedef struct {
    uint32_t index;
    uint32_t file_base;
    uint32_t length;
    uint64_t page_id;
} IbmiPageEntry;

typedef struct {
    IbmiBytes raw;
    IbmiText text;
    IbmiBytes prefix;
} IbmiStringEntry;

typedef struct {
    uint64_t file_offset;
    IbmiBytes raw;
    IbmiText text;       /* cp500 */
    IbmiText text_cp037;
    uint32_t length;
} IbmiMessage;

typedef struct {
    uint32_t file_offset;
    uint8_t version;
    uint8_t mod_type;
    uint8_t mod_state;
    IbmiAddr program_hdr_ptr;
    IbmiAddr cpyr_tbl_ptr;
    IbmiAddr segment_tbl_ptr;
    IbmiAddr version_tbl_ptr;
    IbmiAddr bind_info_ptr;
    IbmiAddr stat_info_ptr;
    IbmiAddr eol_tbl_ptr;
    IbmiAddr obs_info_ptr;
    IbmiAddr string_dir_ptr;
    IbmiAddr entrypt_tbl_ptr;
    IbmiAddr vlic_tbl_ptr;
    IbmiAddr pkg_info_ptr;
    IbmiAddr proc_tbl_ptr;
    IbmiAddr mod_const_ptr;
    IbmiAddr ehdt_ptr;
    IbmiAddr ehmtla_ptr;
    uint16_t mod_attrs;
    uint16_t mod_obj_aattrs;
    uint32_t pep_dict_id;
    uint32_t pep_string_id;
    uint32_t pep_proc_number;
    uint32_t max_mbv;
} IbmiModuleHeader;

typedef struct {
    uint32_t file_offset;
    IbmiAddr version_tbl_ptr;
    IbmiAddr segment_tbl_ptr;
    IbmiAddr act_hdr_ptr;
    IbmiAddr sig_tbl_ptr;
    IbmiAddr string_dir_ptr;
    IbmiAddr act_grp_inf_ptr;
    IbmiAddr act_str;
    IbmiAddr act_end;
    IbmiAddr act_and_pep_end;
    IbmiAddr module_tbl_ptr;
    IbmiAddr obs_info_ptr;
    IbmiAddr main_hdr_ptr;
    uint8_t program_type;
    uint32_t pep_mod_nbr;
    uint32_t pep_proc_nbr;
    uint32_t pep_string_id;
    uint16_t pep_min;
    uint16_t pep_max;
    uint32_t format;
} IbmiProgramHeader;

typedef struct {
    uint32_t index;
    uint8_t proc_type;
    uint32_t proc_size;
    IbmiAddr entry_point;
    IbmiAddr proc_start;
    IbmiAddr irm_ptr;
    IbmiAddr somv_ptr;
    IbmiAddr st_ptr;
    IbmiAddr bpt_ptr;
    uint32_t string_id;
    uint32_t proc_dict_id;
    uint32_t proc_number;
    const IbmiText *name;      /* NULL or owned by the object arena */
    int64_t code_file_offset;  /* -1 for NULL */
    IbmiBytes code;
} IbmiProcedure;

typedef struct {
    uint32_t file_offset;
    uint8_t version;
    IbmiAddr crtmod_tmpl_ptr;
    IbmiAddr dictionary_ptr;
    IbmiAddr alias_ptr;
    IbmiAddr type_info_ptr;
    IbmiAddr lit_pool_ptr;
    IbmiAddr instruction_ptr;
    IbmiAddr init_ptr;
    IbmiAddr bind_spec_ptr;
    IbmiAddr dmt_ptr;
} IbmiObsInfo;

typedef struct {
    uint32_t index;
    uint16_t reloc_type;
    uint16_t flags;
    uint64_t target_raw;
    int64_t target_file;       /* -1 for NULL */
    IbmiBytes raw;
} IbmiRelocEntry;

typedef struct {
    uint32_t index;
    uint16_t reloc_type;
    int64_t toc_offset;
    const char *kind;
    int64_t ordinal;           /* -1 for None */
    uint32_t addend;
    int64_t target_file;       /* -1 for None */
    const IbmiText *name;      /* NULL or owned by the object arena */
} IbmiPbvImport;

typedef struct {
    uint32_t file_offset;
    IbmiAddr static_ptr;
    uint32_t static_size;
    IbmiAddr code_ptr;
    uint64_t reserved;
    uint32_t pep_type;
    uint32_t pep_count;
    uint64_t pep_tag;
} IbmiPepDescriptor;

typedef struct {
    uint32_t a;
    uint32_t b;
    IbmiAddr addr;
    IbmiBytes raw;
} IbmiDep;

typedef struct {
    IbmiAddr addr;
    uint32_t a;
    uint32_t b;
} IbmiEntryDescRaw;

typedef struct {
    uint32_t file_offset;
    uint64_t field0;
    uint32_t ext_size;
    IbmiAddr pep_desc_ptr;
    IbmiAddr pep_static_ptr;
    uint32_t pep_static_size;
    IbmiAddr reloc_tbl;
    uint32_t reloc_count;
    uint32_t dep_count;
    IbmiAddr dep_tbl;
    IbmiAddr export_tbl;
    IbmiAddr ptr_78;
    IbmiAddr ptr_98;
    IbmiAddr ptr_b8;
    uint32_t count_c8;
    IbmiAddr entry_desc_tbl;
    int has_pep;
    IbmiPepDescriptor pep_desc;
    IbmiRelocEntry *relocs;
    size_t nrelocs;
    IbmiDep *deps;
    size_t ndeps;
    IbmiEntryDescRaw *entry_descs;
    size_t nentry_descs;
} IbmiActivationHeader;

typedef struct {
    uint32_t file_offset;
    uint32_t static_offset;
    uint64_t old;
    uint64_t new;
} IbmiPointerRelocation;

typedef struct {
    uint32_t index;
    uint32_t init_type;
    uint32_t offset;
    uint32_t size;
    uint32_t flags;
    uint32_t count;
    uint64_t value;
} IbmiInitEntry;

typedef struct {
    uint32_t index;
    IbmiAddr self_ptr;
    uint64_t type1;
    uint64_t type2;
    uint32_t reserved;
    uint32_t string_id;
    const IbmiText *name;
} IbmiEntryDescriptor;

typedef struct {
    const char *label;
    uint32_t file_offset;
    uint32_t size;
    uint32_t count;
    uint32_t entry_size;
    uint32_t *entries;         /* count * entry_words, row-major */
    uint32_t entry_words;
    IbmiBytes trailer;
} IbmiBindingTable;

typedef struct {
    uint32_t index;
    uint32_t symbol_ordinal;
    uint32_t flags;
    uint32_t symbol_id;
    uint32_t offset;
    const IbmiText *name;
} IbmiBindingImport;

typedef struct {
    uint32_t index;
    uint32_t tag;
    uint32_t file_offset;
    uint32_t *values;
    size_t nvalues;
} IbmiBindSpecRecord;

typedef struct {
    uint32_t index;
    uint32_t *words;           /* 8 words */
} IbmiDictionaryRecord;

typedef struct {
    uint32_t index;
    uint32_t dictionary_id;
    uint32_t offset;
    uint8_t flags;
    uint16_t storage_frame;
    uint8_t lexscope;
    uint32_t mbv;
    uint32_t pbv;
} IbmiDictionaryMappingEntry;

typedef struct {
    uint32_t index;
    IbmiAddr code;
    uint32_t size;
    uint32_t aux_offset;
} IbmiExportRecord;

typedef struct {
    uint32_t index;
    uint32_t flags;
    uint32_t code_offset;
    uint32_t name_offset;
} IbmiExportAuxRecord;

typedef struct {
    uint32_t a;
    uint32_t b;
    uint64_t c;
} IbmiProcImport;

typedef struct {
    uint64_t start;
    uint64_t end;
} IbmiRange64;

typedef struct {
    uint32_t offset;
    IbmiAddr addr;
    int64_t file;
} IbmiAddrPtr;

typedef struct {
    uint32_t site;
    int64_t ordinal;
    const IbmiText *name;
} IbmiImportCallSite;

typedef struct {
    uint32_t module_index;
    uint32_t static_base;
    IbmiModuleHeader mh;
    int has_obs_info;
    IbmiObsInfo obs_info;
    int has_message;
    IbmiMessage message;

    IbmiStringEntry *module_strings;
    size_t n_module_strings;
    IbmiProcedure *procedures;
    size_t nprocedures;

    int64_t module_constants_offset;
    uint32_t module_constants_size;
    IbmiText *module_constant_strings;
    size_t n_module_constant_strings;
    IbmiAddrPtr *module_constant_pointers;
    size_t n_module_constant_pointers;

    int64_t init_table_offset;
    uint32_t init_table_size;
    uint32_t init_table_version;
    IbmiInitEntry *init_entries;
    size_t ninit_entries;

    int64_t binding_info_offset;
    uint8_t binding_info_version;
    IbmiAddrPtr *binding_info_pointers;
    size_t n_binding_info_pointers;
    IbmiText *binding_info_strings;
    size_t n_binding_info_strings;
    IbmiBindingTable *binding_tables;
    size_t nbinding_tables;
    IbmiBindingImport *binding_imports;
    size_t nbinding_imports;
    IbmiImportCallSite *import_call_sites;
    size_t n_import_call_sites;

    uint32_t bind_spec_size;
    IbmiBindSpecRecord *bind_spec_records;
    size_t nbind_spec_records;
    uint32_t dictionary_size;
    IbmiDictionaryRecord *dictionary_records;
    size_t ndictionary_records;
    uint32_t dictionary_mapping_length;
    IbmiDictionaryMappingEntry *dictionary_mapping;
    size_t ndictionary_mapping;
} IbmiSubModule;

typedef struct {
    /* input is not owned */
    const uint8_t *data;
    size_t size;
    struct IbmiArena *arena;

    IbmiText name;
    uint8_t epa_type;
    uint8_t epa_subtype;
    const char *kind;

    uint32_t code_base;
    uint32_t static_base;
    uint32_t obs_base;
    IbmiMap bases;
    IbmiPageEntry *pages;
    size_t npages;
    IbmiRange64 *mapped_ranges;
    size_t nmapped_ranges;
    IbmiRange64 *unmapped_ranges;
    size_t nunmapped_ranges;
    IbmiPointerRelocation *pointer_relocs;
    size_t npointer_relocs;

    int has_message;
    IbmiMessage message;
    IbmiModuleHeader mh;
    int has_program;
    IbmiProgramHeader ph;
    IbmiStringEntry *module_strings;
    size_t n_module_strings;
    IbmiStringEntry *program_strings;
    size_t n_program_strings;
    IbmiProcedure *procedures;
    size_t nprocedures;
    uint32_t (*entry_points)[4];
    size_t nentry_points;
    uint32_t (*vlics)[4];
    size_t nvlics;
    struct {
        char msg_id[8];          /* ASCII 7-char IBM i message ID, e.g. "CPF5001", "CPF0000" */
        uint32_t handler_offset; /* byte offset from procedure code start */
        uint32_t proc_index;     /* procedure index (0 for OPM, p for ILE) */
        uint32_t range_start;    /* inclusive byte offset in proc (0 = whole proc) */
        uint32_t range_end;      /* exclusive byte offset in proc (0 = whole proc) */
    } *ehdt_entries;
    size_t nehdt_entries;

    int64_t module_constants_offset; /* -1 for None */
    uint32_t module_constants_size;
    IbmiText *module_constant_strings;
    size_t n_module_constant_strings;
    IbmiAddrPtr *module_constant_pointers;
    size_t n_module_constant_pointers;

    int64_t binding_info_offset;
    uint8_t binding_info_version;
    IbmiAddrPtr *binding_info_pointers;
    size_t n_binding_info_pointers;
    IbmiText *binding_info_strings;
    size_t n_binding_info_strings;

    int has_obs_info;
    IbmiObsInfo obs_info;

    int has_activation;
    IbmiActivationHeader activation;

    IbmiText *imports;
    size_t n_imports;

    int32_t pbv_toc_bias;
    IbmiMap pbv_toc_offsets;
    IbmiPbvImport *pbv_imports;
    size_t npbv_imports;

    IbmiImportCallSite *import_call_sites;
    size_t n_import_call_sites;

    int64_t static_toc_offset;
    int64_t descriptor_toc_offset;
    uint32_t *function_descriptor_ordinals;
    size_t n_function_descriptor_ordinals;

    int64_t init_table_offset;
    uint32_t init_table_size;
    uint32_t init_table_version;
    IbmiInitEntry *init_entries;
    size_t ninit_entries;

    int64_t proc_import_code;
    IbmiProcImport *proc_imports;
    size_t nproc_imports;

    IbmiEntryDescriptor *entry_descriptors;
    size_t nentry_descriptors;

    IbmiBindingTable *binding_tables;
    size_t nbinding_tables;
    IbmiBindingImport *binding_imports;
    size_t nbinding_imports;
    IbmiExportRecord *export_records;
    size_t nexport_records;
    IbmiExportAuxRecord *export_aux_records;
    size_t nexport_aux_records;

    uint32_t bind_spec_size;
    IbmiBindSpecRecord *bind_spec_records;
    size_t nbind_spec_records;
    uint32_t dictionary_size;
    IbmiDictionaryRecord *dictionary_records;
    size_t ndictionary_records;
    uint32_t dictionary_mapping_length;
    IbmiDictionaryMappingEntry *dictionary_mapping;
    size_t ndictionary_mapping;

    /* Module 1..n-1 in multi-module objects (kept separate so module-0
     * fields and objdump-json output stay byte-identical), plus merged
     * PBV import names across all modules (length npbv_imports). */
    const IbmiText **pbv_import_names;
    IbmiSubModule *submodules;
    size_t n_submodules;

    char err[IBMI_ERR_MAX];
} IbmiObj;

/* Parse an object byte string.  On failure returns -1 and fills err.
 * On success the caller owns *obj and must call ibmi_obj_free(). */
int ibmi_obj_parse(const uint8_t *data, size_t size, IbmiObj *obj,
                   char *err, size_t errlen);
void ibmi_obj_free(IbmiObj *obj);
const IbmiText *ibmi_obj_pbv_import_name(const IbmiObj *obj, size_t idx);

/* Resolve an object address to a file offset.  *out is -1 when the
 * address is 0 or the page is not in the base map. */
int ibmi_obj_file_offset(const IbmiObj *obj, IbmiAddr addr, int64_t *out);

/* Decoded MI activation dependency descriptor referenced by
 * obj->activation.deps[idx].addr (80-byte resolve-object template). */
typedef struct {
    uint16_t obj_type;   /* e.g. 0x0203 for *SRVPGM */
    char name[32];       /* trimmed ASCII object name */
    uint16_t lib_type;   /* e.g. 0x0401 for *LIB */
    char library[32];    /* trimmed ASCII library name (or "") */
} IbmiDepTarget;

/* Decode activation.deps[dep_index].addr into *out without allocating.
 * Returns 0 on success, -1 if unavailable or malformed. */
int ibmi_obj_dep_target(const IbmiObj *obj, size_t dep_index,
                        IbmiDepTarget *out);

/* Write canonical JSON (schema c/OBJ_JSON.md).  container may be NULL. */
int ibmi_obj_write_json(FILE *out, const IbmiObj *obj,
                        const struct IbmiSavf *container,
                        char *err, size_t errlen);

#endif /* IBMI_OBJ_H */
