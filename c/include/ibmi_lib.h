/* IBM i library-list (*LIBL) object, file, and display-file resolver.
 *
 * Maps logical library entries (filesystem directories or uncompressed .savf
 * containers) to *PGM, *SRVPGM, database store directories, and DSPF DDS
 * sources.  All resolution stays data-driven and frees every cached SAVF in
 * ibmi_libl_free().
 */
#ifndef IBMI_LIB_H
#define IBMI_LIB_H

#include <stddef.h>
#include <stdint.h>

#include "ibmi_dsp.h"
#include "ibmi_savf.h"
#include "ibmi_store.h"

#define IBMI_MAX_LIBS 16
#define IBMI_MAX_SHARED_STORES 64

typedef enum {
    IBMI_LIB_DIR = 0,
    IBMI_LIB_SAVF = 1
} IbmiLibKind;

typedef struct {
    char name[16];     /* uppercase IBM i library name, or "" for *LIBL-only */
    char path[512];    /* directory or .savf file path */
    IbmiLibKind kind;
    IbmiSavf *savf;    /* lazily parsed & cached when kind == IBMI_LIB_SAVF */
} IbmiLibEntry;

typedef struct {
    char lib[32];
    char name[32];
    char path[512];
    IbmiStore *store;
    uint8_t *default_row;
    uint32_t record_length;
} IbmiLibSharedStore;

typedef struct IbmiLibList {
    IbmiLibEntry entries[IBMI_MAX_LIBS];
    size_t count;
    IbmiLibSharedStore shared_stores[IBMI_MAX_SHARED_STORES];
    size_t shared_store_count;
} IbmiLibList;

typedef enum {
    IBMI_RESOLVE_PGM = 0,
    IBMI_RESOLVE_SRVPGM = 1,
    IBMI_RESOLVE_FILE = 2,
    IBMI_RESOLVE_DSPF = 3,
    IBMI_RESOLVE_DTAARA = 4,
    IBMI_RESOLVE_PGM_SO = 5,
    IBMI_RESOLVE_SRVPGM_SO = 6
} IbmiResolveKind;

void ibmi_libl_init(IbmiLibList *libl);
void ibmi_libl_free(IbmiLibList *libl);

/* Parse "[LIBNAME=]PATH", verify PATH exists (directory or regular .savf
 * file), and append it to *LIBL.  Returns 0 on success, -1 on error. */
int ibmi_libl_add(IbmiLibList *libl, const char *spec,
                  char *err, size_t err_size);

/* Resolve and load *PGM or *SRVPGM object bytes from *LIBL (checking raw
 * .obj files and uncompressed .savf containers).
 *
 * Returns:
 *   0  found (*data_out is malloc'd and owned by caller; lib_out/path_out
 *      filled when non-NULL)
 *   1  not found in any library entry
 *  -1  I/O, SAVF parse, or object-type error (err populated) */
int ibmi_libl_load_object(IbmiLibList *libl, const char *lib_hint,
                          const char *obj_name, IbmiResolveKind kind,
                          uint8_t **data_out, size_t *size_out,
                          char *lib_out, size_t lib_out_size,
                          char *path_out, size_t path_out_size,
                          char *err, size_t err_size);

/* Resolve a database store directory (<dir>/<NAME>/manifest.json) or display
 * file DDS (<dir>/<NAME>.dspf.dds) from *LIBL.
 *
 * Returns:
 *   0  found (path_out and optional lib_out populated)
 *   1  not found
 *  -1  error (err populated) */
int ibmi_libl_resolve_path(const IbmiLibList *libl, const char *lib_hint,
                           const char *obj_name, IbmiResolveKind kind,
                           char *lib_out, size_t lib_out_size,
                           char *path_out, size_t path_out_size,
                           char *err, size_t err_size);

/* Resolve a *DTAARA from *LIBL in strict library order.
 * Checks native binary *DTAARA objects inside .savf libraries (zero-copy via
 * cached IbmiSavf -> ibmi_dtaara_parse, setting *is_native_out = 1) and
 * writable .dtaara sidecar files or SAVFs inside directory entries.
 *
 * Returns:
 *   0  found (when *is_native_out == 1, *out is populated; when 0, path_out
 *      names the .dtaara text file)
 *   1  not found
 *  -1  I/O, SAVF parse, or malformed *DTAARA error (err populated) */
int ibmi_libl_load_dtaara(IbmiLibList *libl, const char *lib_hint,
                          const char *obj_name, IbmiDtaara *out,
                          int *is_native_out,
                          char *lib_out, size_t lib_out_size,
                          char *path_out, size_t path_out_size,
                          char *err, size_t err_size);

/* Resolve a database *FILE (PF or LF) from *LIBL in strict library order.
 * Checks native binary PF/LF objects inside .savf libraries (decoding QSRDSSPC.1
 * FDT, keys, based-on PF dataspace rows across *LIBL, and dependent UNIQUE LFs
 * into an in-memory IbmiStore, setting *is_native_out = 1) as well as disk
 * store directories (<dir>/<NAME>/manifest.json, setting *is_native_out = 0).
 *
 * Returns:
 *   0  found (when *is_native_out == 1, *store_out is caller-owned and optional
 *      *default_row_out receives a malloc'd record_length default row if
 *      decoded from slot[0]; when 0, path_out names the disk store directory)
 *   1  not found
 *  -1  I/O, SAVF parse, or malformed *FILE error (err populated) */
int ibmi_libl_load_db_file(IbmiLibList *libl, const char *lib_hint,
                           const char *obj_name, IbmiStoreMode mode,
                           IbmiStore **store_out, uint8_t **default_row_out,
                           int *is_native_out,
                           char *lib_out, size_t lib_out_size,
                           char *path_out, size_t path_out_size,
                           char *err, size_t err_size);

/* Job-scoped cached variant of ibmi_libl_load_db_file(): native SAVF stores
 * are materialized once in IBMI_STORE_UPDATE mode, owned by libl until
 * ibmi_libl_free(), and shared across parent/child program calls in the same
 * job.  *default_row_out (when non-NULL) receives a caller-owned copy. */
int ibmi_libl_acquire_db_file(IbmiLibList *libl, const char *lib_hint,
                              const char *obj_name, IbmiStoreMode mode,
                              IbmiStore **store_out, uint8_t **default_row_out,
                              int *is_native_out,
                              char *lib_out, size_t lib_out_size,
                              char *path_out, size_t path_out_size,
                              char *err, size_t err_size);

/* Resolve a display file (*FILE DSPF) from *LIBL in strict library order.
 * Checks native binary 0x1901 DSPF objects inside .savf libraries or
 * <dir>/<NAME>.dspf.obj files inside directory libraries (setting
 * *is_native_out = 1 and returning a caller-owned IbmiDspFile in *dspf_out)
 * as well as DDS sidecar files (<dir>/<NAME>.dspf.dds) or per-object .savf
 * files inside directory libraries.
 *
 * Returns:
 *   0  found (when *is_native_out == 1, *dspf_out is caller-owned via
 *      ibmi_dsp_file_free(); when 0, path_out names the .dspf.dds file)
 *   1  not found
 *  -1  I/O, SAVF parse, or malformed DSPF error (err populated) */
int ibmi_libl_load_dspf(IbmiLibList *libl, const char *lib_hint,
                        const char *obj_name, IbmiDspFile **dspf_out,
                        int *is_native_out,
                        char *lib_out, size_t lib_out_size,
                        char *path_out, size_t path_out_size,
                        char *err, size_t err_size);

/* ---- Stateless Local Library Management (RSTLIB / WRKOBJ) ---- */

typedef enum {
    IBMI_OBJ_PGM = 0,
    IBMI_OBJ_SRVPGM = 1,
    IBMI_OBJ_FILE_PF = 2,
    IBMI_OBJ_FILE_LF = 3,
    IBMI_OBJ_FILE_DSPF = 4,
    IBMI_OBJ_DTAARA = 5,
    IBMI_OBJ_PGM_SO = 6,
    IBMI_OBJ_SRVPGM_SO = 7
} IbmiObjKind;

const char *ibmi_obj_kind_name(IbmiObjKind kind);

typedef struct {
    char name[32];
    IbmiObjKind kind;
    uint64_t size_bytes;
    uint64_t record_count;
} IbmiObjInfo;

#define IBMI_RESTORE_MAX_WARNINGS 16u

typedef struct {
    size_t pgms;
    size_t srvpgms;
    size_t pfs;
    size_t lfs;
    size_t dspfs;
    size_t dtaaras;
    size_t skipped;
    size_t warning_count;
    char warnings[IBMI_RESTORE_MAX_WARNINGS][256];
    uint64_t total_rows;
} IbmiRestoreReport;

/* Restore an uncompressed .savf into a persistent writable Linux directory
 * library (creating dest_dir if needed):
 *   *PGM         -> <dest_dir>/<NAME>.pgm.obj
 *   *SRVPGM      -> <dest_dir>/<NAME>.srvpgm.obj
 *   *FILE(DSPF)  -> <dest_dir>/<NAME>.dspf.obj
 *   *DTAARA      -> <dest_dir>/<NAME>.dtaara
 *   *FILE(PF)    -> atomic IbmiStore bundle at <dest_dir>/<NAME>/ (Pass 1)
 *   *FILE(LF)    -> atomic logical IbmiStore at <dest_dir>/<NAME>/ (Pass 2)
 *
 * Returns 0 on success (populating *report when non-NULL), -1 on error. */
int ibmi_lib_restore_savf(const char *savf_path, const char *dest_dir,
                          IbmiRestoreReport *report,
                          char *err, size_t err_size);

/* List IBM i objects in either a local directory library or an uncompressed
 * .savf container (WRKOBJ).  Populates up to max_out entries sorted by
 * (name, kind) and writes the total object count to *count_out.
 *
 * Returns 0 on success, -1 on I/O or parse error (err populated). */
int ibmi_lib_list_objects(const char *lib_path, IbmiObjInfo *out,
                          size_t max_out, size_t *count_out,
                          char *err, size_t err_size);

#endif /* IBMI_LIB_H */
