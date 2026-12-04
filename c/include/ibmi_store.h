/* Provisional, byte-preserving Linux store for DDS physical/logical files.
 *
 * This is a standalone storage API. It deliberately has no emulator, guest
 * address, or RPG runtime types. Layouts parsed from DDS are marked
 * dds-derived-provisional until IBM i metadata is captured (U21).
 *
 * Linking note: libibmi.a is a self-contained superset of libibmstore.a.
 * Link either libibmi.a alone or libibmstore.a standalone — do not combine
 * both under -Wl,--whole-archive.
 */
#ifndef IBMI_STORE_H
#define IBMI_STORE_H

#include <stddef.h>
#include <stdint.h>

#define IBMI_STORE_MAX_FIELDS 1024
#define IBMI_STORE_MAX_KEYS 32
#define IBMI_STORE_MAX_SO_RULES 16
#define IBMI_STORE_MAX_SO_VALS 8
#define IBMI_STORE_MAX_SO_VAL_LEN 64
#define IBMI_STORE_MAX_NAME 32
#define IBMI_STORE_MAX_RECORD_LENGTH 65535
#define IBMI_STORE_MAX_REFS 64
#define IBMI_STORE_MAX_JFILES 8
#define IBMI_STORE_MAX_JOINS 7
#define IBMI_STORE_MAX_JFLDS 8

typedef enum {
    IBMI_FIELD_CHAR = 'A',
    IBMI_FIELD_BIN = 'B',
    IBMI_FIELD_PACKED = 'P',
    IBMI_FIELD_ZONED = 'S',
    IBMI_FIELD_VARCHAR = 'V',
    IBMI_FIELD_DATE = 'L',
    IBMI_FIELD_TIME = 'T',
    IBMI_FIELD_TIMESTAMP = 'Z'
} IbmiFieldType;

typedef struct {
    char name[IBMI_STORE_MAX_NAME];
    IbmiFieldType type;
    /* `length` is storage bytes. `digits` and `decimals` describe packed or
     * zoned numeric precision; every DDS-derived value remains provisional. */
    uint32_t digits;
    uint32_t decimals;
    uint32_t length;
    uint32_t offset;
    char reference[IBMI_STORE_MAX_NAME];
    char source_name[IBMI_STORE_MAX_NAME]; /* backing PF column name when RENAME(...) is used */
    uint8_t jref_index;                    /* 0-based join_files[] index for Join LF (JFILE) */
    uint8_t has_dft;                       /* 1 when DDS DFT(...) specified */
    char dft_value[64];                    /* unquoted DDS DFT(...) literal */
    unsigned line;
} IbmiStoreField;

typedef struct {
    uint16_t field_index;
    int descending;
} IbmiStoreKeyField;

typedef enum {
    IBMI_SO_OP_EQ = 0,
    IBMI_SO_OP_NE,
    IBMI_SO_OP_GT,
    IBMI_SO_OP_GE,
    IBMI_SO_OP_LT,
    IBMI_SO_OP_LE,
    IBMI_SO_OP_VALUES,
    IBMI_SO_OP_RANGE,
    IBMI_SO_OP_ALL
} IbmiStoreSoOp;

typedef struct {
    int is_omit;          /* 0 = Select ('S'), 1 = Omit ('O') */
    int and_with_prev;    /* 1 = blank col-17 continuation (ANDed with previous rule) */
    uint16_t field_index; /* index into layout->fields (unused for IBMI_SO_OP_ALL) */
    IbmiStoreSoOp op;
    int is_quoted;        /* 1 = string literal(s), 0 = numeric literal(s) */
    size_t val_count;
    char values[IBMI_STORE_MAX_SO_VALS][IBMI_STORE_MAX_SO_VAL_LEN];
} IbmiStoreSelectOmit;

typedef struct {
    uint8_t from_file; /* 0-based index into layout->join_files[] */
    uint8_t to_file;   /* 0-based index into layout->join_files[] */
    size_t jfld_count;
    char jfld_from[IBMI_STORE_MAX_JFLDS][IBMI_STORE_MAX_NAME];
    char jfld_to[IBMI_STORE_MAX_JFLDS][IBMI_STORE_MAX_NAME];
} IbmiStoreJoinSpec;

typedef struct {
    char name[IBMI_STORE_MAX_NAME];
    char format[IBMI_STORE_MAX_NAME];
    char physical_file[IBMI_STORE_MAX_NAME];
    char dds_sha256[65];
    char provenance[32];
    int logical;
    int unique;
    int is_join;        /* 1 = Join Logical File (JFILE) */
    int jdftval;        /* 1 = LEFT JOIN semantics (JDFTVAL) */
    uint32_t record_length;
    size_t field_count;
    IbmiStoreField fields[IBMI_STORE_MAX_FIELDS];
    size_t key_count;
    IbmiStoreKeyField keys[IBMI_STORE_MAX_KEYS];
    size_t so_count;
    IbmiStoreSelectOmit so_rules[IBMI_STORE_MAX_SO_RULES];
    size_t join_file_count;
    char join_files[IBMI_STORE_MAX_JFILES][IBMI_STORE_MAX_NAME];
    size_t join_count;
    IbmiStoreJoinSpec joins[IBMI_STORE_MAX_JOINS];
} IbmiStoreLayout;

typedef enum {
    IBMI_STORE_OK,
    IBMI_STORE_NOT_FOUND,
    IBMI_STORE_EOF,
    IBMI_STORE_BOF,
    IBMI_STORE_DUPLICATE_KEY,
    IBMI_STORE_NOT_OPEN,
    IBMI_STORE_BAD_KEY,
    IBMI_STORE_LOCKED,
    IBMI_STORE_IO_ERROR
} IbmiStoreStatus;

typedef enum {
    IBMI_STORE_INPUT,
    IBMI_STORE_UPDATE,
    IBMI_STORE_OUTPUT
} IbmiStoreMode;

typedef struct IbmiStore IbmiStore;

/* Parse one PF/LF DDS file and its referenced DDS files. The parser rejects
 * unsupported source lines and includes file:line in err. DDS layouts are
 * explicitly provisional until IBM i DSPFFD/DSPFD metadata is imported. */
int ibmi_dds_parse(const char *dds_path, const char *const *ref_paths,
                   size_t ref_count, IbmiStoreLayout *out,
                   char *err, size_t err_size);

/* Create an empty bundle; the final path is atomically published as a
 * symlink to an immutable generation containing manifest/records/index. */
/* Returns IBMI_STORE_LOCKED when another creator owns the destination lock. */
int ibmi_store_create(const IbmiStoreLayout *layout, const char *directory,
                      char *err, size_t err_size);
int ibmi_store_create_with_provenance(const IbmiStoreLayout *layout,
                      const char *directory, const char *provenance,
                      char *err, size_t err_size);
/* Missing stores return not_found. Update/output opens hold one exclusive
 * writer lock; concurrent writers return locked. Invalid/corrupt bundles
 * return io_error. */
IbmiStoreStatus ibmi_store_open(const char *directory, IbmiStoreMode mode,
                                IbmiStore **out, char *err, size_t err_size);
/* Open an in-memory store directly from a parsed IbmiStoreLayout and optional
 * initial record/deleted arrays (e.g., decoded from a native IBM i *FILE SAVF).
 * Performs zero filesystem I/O and shares all read/key/write/update/delete
 * semantics with disk-backed stores. */
IbmiStoreStatus ibmi_store_open_memory(const IbmiStoreLayout *layout,
                                       const uint8_t *records,
                                       const uint8_t *deleted,
                                       size_t record_count,
                                       IbmiStoreMode mode,
                                       IbmiStore **out,
                                       char *err, size_t err_size);
/* Attach a dependent logical-file layout (e.g., a UNIQUE LF over a PF) to an
 * in-memory store so writes/updates enforce dependent unique constraints. */
int ibmi_store_add_memory_dependent(IbmiStore *store,
                                    const IbmiStoreLayout *dep_layout,
                                    char *err, size_t err_size);
/* Temporarily release/re-acquire on-disk locks around a synchronous same-job
 * child program CALL so the child can open the same file.  On resume, if the
 * child published a new generation the store reloads it; otherwise the parent's
 * cursor and buffers are preserved with zero allocations. */
IbmiStoreStatus ibmi_store_suspend(IbmiStore *store);
IbmiStoreStatus ibmi_store_resume(IbmiStore *store, char *err, size_t err_size);

/* IBM i FRCRATIO(*NONE) ODP buffering control for disk-backed mutable stores.
 * Default is 0 (FRCRATIO(1): atomic generation publish + fsync on every op).
 * When enabled (1), write/update/delete still validate all keys and unique
 * constraints immediately in memory and defer atomic generation publication
 * until ibmi_store_flush(), ibmi_store_suspend(), or ibmi_store_close().
 * Calling ibmi_store_set_buffered(store, 0) flushes pending dirty mutations. */
IbmiStoreStatus ibmi_store_set_buffered(IbmiStore *store, int enabled);
IbmiStoreStatus ibmi_store_flush(IbmiStore *store, char *err, size_t err_size);
void ibmi_store_discard_dirty(IbmiStore *store);

IbmiStoreStatus ibmi_store_close(IbmiStore *store);

/* Key operations require the full concatenated key bytes. Character keys
 * compare by byte value; packed/zoned fields compare as signed numerics.
 * *HIVAL is the boundary accepted by SETGT only. Cursor details stay
 * provisional pending U21 and the IBM i runtime-service captures. */
IbmiStoreStatus ibmi_store_setll(IbmiStore *store,
                                 const uint8_t *key, size_t key_size);
IbmiStoreStatus ibmi_store_setll_probe(IbmiStore *store,
                                       const uint8_t *key, size_t key_size,
                                       int *found_out, int *equal_out);
IbmiStoreStatus ibmi_store_setgt(IbmiStore *store,
                                 const uint8_t *key, size_t key_size);
IbmiStoreStatus ibmi_store_setgt_probe(IbmiStore *store,
                                       const uint8_t *key, size_t key_size,
                                       int *found_out);
/* A NULL key and zero size is the *HIVAL boundary for SETGT. */
IbmiStoreStatus ibmi_store_setgt_high(IbmiStore *store);
/* Position past the last active record for both keyed and unkeyed files (O(1)). */
IbmiStoreStatus ibmi_store_seek_end(IbmiStore *store);
IbmiStoreStatus ibmi_store_rewind(IbmiStore *store);
IbmiStoreStatus ibmi_store_read(IbmiStore *store, uint8_t *record,
                                size_t record_capacity, uint64_t *ordinal);
IbmiStoreStatus ibmi_store_readp(IbmiStore *store, uint8_t *record,
                                 size_t record_capacity, uint64_t *ordinal);
IbmiStoreStatus ibmi_store_chain(IbmiStore *store,
                                 const uint8_t *key, size_t key_size,
                                 uint8_t *record, size_t record_capacity,
                                 uint64_t *ordinal);
/* Direct O(1) lookup by 1-based IBM i Relative Record Number (RRN). */
IbmiStoreStatus ibmi_store_chain_rrn(IbmiStore *store, uint64_t rrn,
                                     uint8_t *record, size_t record_capacity,
                                     uint64_t *ordinal);
IbmiStoreStatus ibmi_store_reade(IbmiStore *store,
                                 const uint8_t *key, size_t key_size,
                                 uint8_t *record, size_t record_capacity,
                                 uint64_t *ordinal);
IbmiStoreStatus ibmi_store_readpe(IbmiStore *store,
                                  const uint8_t *key, size_t key_size,
                                  uint8_t *record, size_t record_capacity,
                                  uint64_t *ordinal);
IbmiStoreStatus ibmi_store_write(IbmiStore *store,
                                 const uint8_t *record, size_t record_size,
                                 uint64_t *ordinal);
IbmiStoreStatus ibmi_store_update(IbmiStore *store,
                                  const uint8_t *record, size_t record_size);
IbmiStoreStatus ibmi_store_delete(IbmiStore *store);
IbmiStoreStatus ibmi_store_unlock(IbmiStore *store);

/* Import explicitly replaces the file's rows. Bytes are copied exactly; no
 * character conversion is performed. A logical file resolves its PFILE as a
 * sibling store named by the DDS PFILE object name and shares those records. */
IbmiStoreStatus ibmi_store_import_records(IbmiStore *store,
                                          const uint8_t *records,
                                          size_t record_count);
IbmiStoreStatus ibmi_store_dump(IbmiStore *store, int fd);
IbmiStoreStatus ibmi_store_verify(const char *directory,
                                  char *err, size_t err_size);

/* Duplicate one physical store into a new name.  The source is opened and
 * hash-validated, its exclusive lock is held while the copy is staged, the
 * destination lock is held for the whole publication, and the duplicate is
 * published through the store's own unique generation + atomic link
 * protocol.  An existing destination is rejected without touching it; any
 * failure removes only the staged generation, leaving both stores intact. */
int ibmi_store_duplicate(const char *source, const char *target,
                         char *err, size_t err_size);

/* Delete one physical store.  The store is opened and validated under its
 * exclusive lock.  A physical file with dependent logical files is rejected
 * without touching it.  The logical name is renamed to a tombstone and the
 * parent is synced (the deletion is then durable); generation files are
 * reclaimed afterwards.  The lock inode is kept.  A reclaim failure does
 * not restore the published name: the store is either still fully present
 * (commit did not happen) or fully gone from the logical name.  Missing
 * stores return IBMI_STORE_NOT_FOUND; a locked store returns
 * IBMI_STORE_LOCKED and is unchanged. */
IbmiStoreStatus ibmi_store_delete_bundle(const char *directory,
                                         char *err, size_t err_size);

const IbmiStoreLayout *ibmi_store_layout(const IbmiStore *store);
uint64_t ibmi_store_record_count(const IbmiStore *store);
/* Serialized index bytes on disk and resident index bytes are reported
 * separately; record count excludes deleted slots while returned ordinals
 * remain stable relative record numbers. */
uint64_t ibmi_store_index_size(const IbmiStore *store);
uint64_t ibmi_store_resident_index_size(const IbmiStore *store);
const char *ibmi_store_status_name(IbmiStoreStatus status);
const char *ibmi_store_field_type_name(IbmiFieldType type);

/* Allocation instrumentation is used to prove the read path performs no
 * allocations after open. Failure injection is test-build only. */
uint64_t ibmi_store_allocation_count(void);
void ibmi_store_allocation_reset(void);
#ifdef IBMI_STORE_TESTING
void ibmi_store_test_fail_allocation(uint64_t index);
void ibmi_store_test_clear_failure(void);
void ibmi_store_test_kill_before_publish(int enabled);
void ibmi_store_test_kill_after_rename(int enabled);
void ibmi_store_test_fail_parent_sync(int enabled);
void ibmi_store_test_fail_unlink(int enabled);
#endif

#endif /* IBMI_STORE_H */
