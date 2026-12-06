/* Pluggable IBM i storage backend vtable (Local IbmiStore + PostgreSQL libpq).
 *
 * CPU-agnostic, stateless design: zero PowerPC-AS dependencies, zero mutable
 * process-global state, zero hot-path allocations on the local backend.
 * PostgreSQL support loads libpq.so.5 (fallback libpq.so) lazily via dlopen()
 * inside caller-owned IbmiPgClient instances so libibmi.a carries no hard
 * link-time dependency on -lpq.
 */
#ifndef IBMI_STORE_OPS_H
#define IBMI_STORE_OPS_H

#include "ibmi_store.h"

#include <stddef.h>
#include <stdint.h>

#define IBMI_PG_MAX_IDENT 64
#define IBMI_PG_MAX_KEY_HEX 4096

typedef enum {
    IBMI_BACKEND_LOCAL = 0,
    IBMI_BACKEND_POSTGRES = 1
} IbmiStoreBackendKind;

typedef struct IbmiStoreOps {
    IbmiStoreStatus (*close)(void *ctx);
    const IbmiStoreLayout *(*layout)(const void *ctx);
    uint64_t (*record_count)(const void *ctx);
    IbmiStoreStatus (*setll)(void *ctx, const uint8_t *key, size_t key_size);
    IbmiStoreStatus (*setll_probe)(void *ctx, const uint8_t *key, size_t key_size,
                                   int *found_out, int *equal_out);
    IbmiStoreStatus (*setgt)(void *ctx, const uint8_t *key, size_t key_size);
    IbmiStoreStatus (*setgt_probe)(void *ctx, const uint8_t *key, size_t key_size,
                                   int *found_out);
    IbmiStoreStatus (*setgt_high)(void *ctx);
    IbmiStoreStatus (*seek_end)(void *ctx);
    IbmiStoreStatus (*rewind)(void *ctx);
    IbmiStoreStatus (*read)(void *ctx, uint8_t *record,
                            size_t record_capacity, uint64_t *ordinal);
    IbmiStoreStatus (*readp)(void *ctx, uint8_t *record,
                             size_t record_capacity, uint64_t *ordinal);
    IbmiStoreStatus (*chain)(void *ctx, const uint8_t *key, size_t key_size,
                             uint8_t *record, size_t record_capacity,
                             uint64_t *ordinal);
    IbmiStoreStatus (*chain_rrn)(void *ctx, uint64_t rrn,
                                 uint8_t *record, size_t record_capacity,
                                 uint64_t *ordinal);
    IbmiStoreStatus (*reade)(void *ctx, const uint8_t *key, size_t key_size,
                             uint8_t *record, size_t record_capacity,
                             uint64_t *ordinal);
    IbmiStoreStatus (*readpe)(void *ctx, const uint8_t *key, size_t key_size,
                              uint8_t *record, size_t record_capacity,
                              uint64_t *ordinal);
    IbmiStoreStatus (*write)(void *ctx, const uint8_t *record,
                             size_t record_size, uint64_t *ordinal);
    IbmiStoreStatus (*update)(void *ctx, const uint8_t *record,
                              size_t record_size);
    IbmiStoreStatus (*delete_rec)(void *ctx);
    IbmiStoreStatus (*unlock)(void *ctx);
    IbmiStoreStatus (*begin_tx)(void *ctx);
    IbmiStoreStatus (*commit_tx)(void *ctx);
    IbmiStoreStatus (*rollback_tx)(void *ctx);
    /* Optional one-shot hint for the next READ/READP/READE/READPE/CHAIN/CHAIN_RRN
     * corresponding to RPG's (N) no-lock extender. Consumed and reset by the
     * next read/chain operation so a subsequent locking op cannot inherit it. */
    IbmiStoreStatus (*set_no_lock)(void *ctx, int no_lock);
} IbmiStoreOps;

typedef struct IbmiStoreHandle {
    const IbmiStoreOps *ops;
    void *ctx;
    IbmiStoreBackendKind kind;
} IbmiStoreHandle;

const char *ibmi_store_backend_name(IbmiStoreBackendKind kind);

/* Close backend resources and free handle h. Safe to call with NULL. */
IbmiStoreStatus ibmi_store_h_close(IbmiStoreHandle *h);

/* Thin zero-overhead dispatch helpers. */
static inline const IbmiStoreLayout *ibmi_store_h_layout(const IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->layout != NULL)
        ? h->ops->layout(h->ctx) : NULL;
}

static inline uint64_t ibmi_store_h_record_count(const IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->record_count != NULL)
        ? h->ops->record_count(h->ctx) : 0u;
}

static inline IbmiStoreStatus ibmi_store_h_setll(IbmiStoreHandle *h,
                                                 const uint8_t *key,
                                                 size_t key_size)
{
    return (h != NULL && h->ops != NULL && h->ops->setll != NULL)
        ? h->ops->setll(h->ctx, key, key_size) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_setll_probe(IbmiStoreHandle *h,
                                                       const uint8_t *key,
                                                       size_t key_size,
                                                       int *found_out,
                                                       int *equal_out)
{
    return (h != NULL && h->ops != NULL && h->ops->setll_probe != NULL)
        ? h->ops->setll_probe(h->ctx, key, key_size, found_out, equal_out)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_setgt(IbmiStoreHandle *h,
                                                 const uint8_t *key,
                                                 size_t key_size)
{
    return (h != NULL && h->ops != NULL && h->ops->setgt != NULL)
        ? h->ops->setgt(h->ctx, key, key_size) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_setgt_probe(IbmiStoreHandle *h,
                                                       const uint8_t *key,
                                                       size_t key_size,
                                                       int *found_out)
{
    return (h != NULL && h->ops != NULL && h->ops->setgt_probe != NULL)
        ? h->ops->setgt_probe(h->ctx, key, key_size, found_out)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_setgt_high(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->setgt_high != NULL)
        ? h->ops->setgt_high(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_seek_end(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->seek_end != NULL)
        ? h->ops->seek_end(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_rewind(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->rewind != NULL)
        ? h->ops->rewind(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_read(IbmiStoreHandle *h,
                                                uint8_t *record,
                                                size_t record_capacity,
                                                uint64_t *ordinal)
{
    return (h != NULL && h->ops != NULL && h->ops->read != NULL)
        ? h->ops->read(h->ctx, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_readp(IbmiStoreHandle *h,
                                                 uint8_t *record,
                                                 size_t record_capacity,
                                                 uint64_t *ordinal)
{
    return (h != NULL && h->ops != NULL && h->ops->readp != NULL)
        ? h->ops->readp(h->ctx, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_chain(IbmiStoreHandle *h,
                                                 const uint8_t *key,
                                                 size_t key_size,
                                                 uint8_t *record,
                                                 size_t record_capacity,
                                                 uint64_t *ordinal)
{
    return (h != NULL && h->ops != NULL && h->ops->chain != NULL)
        ? h->ops->chain(h->ctx, key, key_size, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_chain_rrn(IbmiStoreHandle *h,
                                                     uint64_t rrn,
                                                     uint8_t *record,
                                                     size_t record_capacity,
                                                     uint64_t *ordinal)
{
    return (h != NULL && h->ops != NULL && h->ops->chain_rrn != NULL)
        ? h->ops->chain_rrn(h->ctx, rrn, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_reade(IbmiStoreHandle *h,
                                                 const uint8_t *key,
                                                 size_t key_size,
                                                 uint8_t *record,
                                                 size_t record_capacity,
                                                 uint64_t *ordinal)
{
    return (h != NULL && h->ops != NULL && h->ops->reade != NULL)
        ? h->ops->reade(h->ctx, key, key_size, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_readpe(IbmiStoreHandle *h,
                                                  const uint8_t *key,
                                                  size_t key_size,
                                                  uint8_t *record,
                                                  size_t record_capacity,
                                                  uint64_t *ordinal)
{
    return (h != NULL && h->ops != NULL && h->ops->readpe != NULL)
        ? h->ops->readpe(h->ctx, key, key_size, record, record_capacity, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_write(IbmiStoreHandle *h,
                                                 const uint8_t *record,
                                                 size_t record_size,
                                                 uint64_t *ordinal)
{
    return (h != NULL && h->ops != NULL && h->ops->write != NULL)
        ? h->ops->write(h->ctx, record, record_size, ordinal)
        : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_update(IbmiStoreHandle *h,
                                                  const uint8_t *record,
                                                  size_t record_size)
{
    return (h != NULL && h->ops != NULL && h->ops->update != NULL)
        ? h->ops->update(h->ctx, record, record_size) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_delete_rec(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->delete_rec != NULL)
        ? h->ops->delete_rec(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_unlock(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->unlock != NULL)
        ? h->ops->unlock(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_begin_tx(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->begin_tx != NULL)
        ? h->ops->begin_tx(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_commit_tx(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->commit_tx != NULL)
        ? h->ops->commit_tx(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_rollback_tx(IbmiStoreHandle *h)
{
    return (h != NULL && h->ops != NULL && h->ops->rollback_tx != NULL)
        ? h->ops->rollback_tx(h->ctx) : IBMI_STORE_NOT_OPEN;
}

static inline IbmiStoreStatus ibmi_store_h_set_no_lock(IbmiStoreHandle *h,
                                                       int no_lock)
{
    if (h == NULL || h->ops == NULL) {
        return IBMI_STORE_NOT_OPEN;
    }
    return (h->ops->set_no_lock != NULL)
        ? h->ops->set_no_lock(h->ctx, no_lock) : IBMI_STORE_OK;
}

/* ---- Local Backend (delegates to IbmiStore, zero hot-path allocations) ---- */

IbmiStoreStatus ibmi_store_open_local_handle(const char *directory,
                                             IbmiStoreMode mode,
                                             IbmiStoreHandle **out,
                                             char *err, size_t err_size);

IbmiStoreStatus ibmi_store_wrap_local(IbmiStore *store, int take_ownership,
                                      IbmiStoreHandle **out,
                                      char *err, size_t err_size);

/* Copy the backing directory path if h is a directory-backed IBMI_BACKEND_LOCAL
 * handle. Returns 0 on success, 1 if not directory-backed/not local, -1 if
 * dir_cap is insufficient. */
int ibmi_store_h_local_dir(const IbmiStoreHandle *h,
                           char *dir_out, size_t dir_cap);

/* Close and reopen a directory-backed local IbmiStoreHandle from disk so
 * subsequent reads immediately see externally restored/rolled-back state.
 * Returns 0 on success, 1 if not reloadable (non-local or in-memory), -1 on error. */
int ibmi_store_h_local_reload(IbmiStoreHandle *h, char *err, size_t err_size);

/* Flush pending FRCRATIO(*NONE) buffered mutations on a directory-backed local
 * IbmiStoreHandle via atomic generation publication.
 * Returns 0 on success (or non-local/clean handle), -1 on I/O error. */
int ibmi_store_h_local_flush(IbmiStoreHandle *h, char *err, size_t err_size);

/* Flush dirty buffers and release local flock before same-job child CALL/SQL/CL,
 * then re-acquire lock and reload newer disk generation on resume. */
int ibmi_store_h_local_suspend(IbmiStoreHandle *h, char *err, size_t err_size);
int ibmi_store_h_local_resume(IbmiStoreHandle *h, char *err, size_t err_size);

/* ---- PostgreSQL Backend (lazy dlopen libpq.so.5 / libpq.so) ---- */

typedef struct IbmiPgClient IbmiPgClient;

/* Returns 1 if libpq.so.5 or libpq.so can be loaded on this host, else 0. */
int ibmi_pg_available(void);

/* Load libpq lazily inside *out and connect using conninfo.
 * Applies a safe default connect_timeout (5s) when not explicitly set.
 * Returns 0 on success, -1 on error (err populated). */
int ibmi_pg_connect(const char *conninfo, IbmiPgClient **out,
                    char *err, size_t err_size);

/* Extended connect applying optional default connect_timeout_s (0 = keep as-is)
 * and optional session statement_timeout_ms (0 = disabled). */
int ibmi_pg_connect_ex(const char *conninfo,
                       unsigned connect_timeout_s,
                       unsigned stmt_timeout_ms,
                       IbmiPgClient **out,
                       char *err, size_t err_size);

/* Apply default connect_timeout (in seconds) to a PostgreSQL conninfo string
 * (supporting both key=value and postgres:// / postgresql:// URI syntax)
 * without overriding an explicit caller-supplied connect_timeout.
 * Returns 0 on success, -1 on invalid input or insufficient out_cap. */
int ibmi_pg_apply_conninfo_defaults(const char *conninfo,
                                    unsigned default_connect_timeout_s,
                                    char *out, size_t out_cap);

/* Return 1 if client has an active CONNECTION_OK PostgreSQL handle, else 0. */
int ibmi_pg_is_connected(const IbmiPgClient *client);

/* Return 1 if client currently has an active or aborted SQL transaction
 * (PQTRANS_INTRANS / PQTRANS_INERROR or local in_tx flag), else 0. */
int ibmi_pg_in_transaction(const IbmiPgClient *client);

/* Re-establish a broken PostgreSQL connection via PQreset (re-applying any
 * configured statement_timeout). Resets in_tx to 0. Returns 0 on success. */
int ibmi_pg_reconnect(IbmiPgClient *client, char *err, size_t err_size);

/* Verify connection health (SELECT 1). If broken and NOT inside an active
 * transaction, transparently attempt one ibmi_pg_reconnect() + re-verify.
 * Sets *reconnected_out = 1 when a reconnect succeeded. */
int ibmi_pg_ensure_connected(IbmiPgClient *client, int *reconnected_out,
                             char *err, size_t err_size);

/* Disconnect and dlclose libpq cleanly. Safe to call with NULL. */
void ibmi_pg_disconnect(IbmiPgClient *client);

/* Idempotently create <schema>, <schema>._ibmi_meta, <schema>.<table>,
 * appropriate B-tree/unique index on key_hex COLLATE "C", and upsert
 * layout_json in <schema>._ibmi_meta. Returns 0 on success, -1 on error. */
int ibmi_pg_create_table(IbmiPgClient *client, const char *schema,
                         const char *table, const IbmiStoreLayout *layout,
                         char *err, size_t err_size);

/* Drop <schema>.<table> (and remove its _ibmi_meta entry) on PostgreSQL.
 * Returns 0 on success, 1 if not found (when if_exists == 0), -1 on error. */
int ibmi_pg_drop_table(IbmiPgClient *client, const char *schema,
                       const char *table, int if_exists,
                       char *err, size_t err_size);

/* Create/replace <schema>.<table> and bulk-load all active records from
 * store inside a single PostgreSQL transaction. Returns 0 on success, -1 on error. */
int ibmi_pg_import_store(IbmiPgClient *client, const char *schema,
                         const char *table, IbmiStore *store,
                         uint64_t *rows_loaded_out,
                         char *err, size_t err_size);

/* Load a table's IbmiStoreLayout from <schema>._ibmi_meta (guarded by a
 * savepoint when client is inside an active transaction so missing metadata
 * never poisons the outer transaction).
 * Returns 0 on success (*out populated), 1 if table/meta not found, -1 on error. */
int ibmi_pg_load_meta(IbmiPgClient *client, const char *schema,
                      const char *table, IbmiStoreLayout *out,
                      char *err, size_t err_size);

/* Open a PostgreSQL-backed table handle (loads layout from <schema>._ibmi_meta).
 * The caller retains ownership of client (must outlive the returned handle). */
IbmiStoreStatus ibmi_store_open_pg_handle(IbmiPgClient *client,
                                          const char *schema,
                                          const char *table,
                                          IbmiStoreMode mode,
                                          IbmiStoreHandle **out,
                                          char *err, size_t err_size);

/* ---- Pure Unit-Testable PG Key-Encoding & SQL DDL/Layout Helpers ---- */

/* Encode a full or prefix IBM i key into an order-preserving lowercase hex
 * string whose ASCII (COLLATE "C") order matches IbmiStore key collation
 * across CHAR, BIN, PACKED, ZONED, VARCHAR, DATE, TIME, TIMESTAMP, and
 * ASC/DESC key segments. Returns 0 on success, -1 on invalid key/buffer. */
int ibmi_pg_encode_key_hex(const IbmiStoreLayout *layout,
                           const uint8_t *key, size_t key_size,
                           char *hex_out, size_t hex_cap,
                           size_t *hex_len_out);

/* Extract key bytes from a raw IBM i record and encode via ibmi_pg_encode_key_hex.
 * Returns 0 on success (empty string when layout->key_count == 0), -1 on error. */
int ibmi_pg_encode_record_key_hex(const IbmiStoreLayout *layout,
                                  const uint8_t *record, size_t record_size,
                                  char *hex_out, size_t hex_cap,
                                  size_t *hex_len_out);

/* Serialize/deserialize IbmiStoreLayout JSON stored in <schema>._ibmi_meta. */
int ibmi_pg_layout_to_json(const IbmiStoreLayout *layout,
                           char *json_out, size_t json_cap);

int ibmi_pg_layout_from_json(const char *json_text, IbmiStoreLayout *out,
                             char *err, size_t err_size);

/* Build deterministic canonical PostgreSQL DDL (CREATE SCHEMA, _ibmi_meta,
 * canonical PF table + composite B-tree index, OR LF composite index + view
 * pointing at its backing PF table) without touching a database connection.
 * Canonical columns are the single source of truth (no raw_rec / key_hex).
 * When use_ebcdic37 != 0, TEXT key columns use COLLATE "<schema>"."ebcdic37";
 * otherwise COLLATE "C". Returns 0 on success, -1 on error. */
int ibmi_pg_build_create_sql_ex(const char *schema, const char *table,
                                const IbmiStoreLayout *layout,
                                int use_ebcdic37,
                                char *sql_out, size_t sql_cap);
int ibmi_pg_build_create_sql(const char *schema, const char *table,
                             const IbmiStoreLayout *layout,
                             char *sql_out, size_t sql_cap);

/* Build PostgreSQL boolean WHERE predicate for DDS Logical File Select/Omit
 * (S/O) rules. Sets where_out[0] = '\0' and returns 0 when layout has no S/O
 * rules. Returns 0 on success, -1 on invalid field/value or buffer overflow. */
int ibmi_pg_build_so_where_sql(const IbmiStoreLayout *layout,
                               const char *norm_schema,
                               int use_ebcdic37,
                               char *where_out, size_t where_cap);

/* Create a Logical File on PostgreSQL as a composite index + SQL view over its
 * backing Physical File (layout->physical_file) and register it in _ibmi_meta.
 * Also invoked automatically by ibmi_pg_create_table() when layout->logical != 0. */
int ibmi_pg_create_lf(IbmiPgClient *client, const char *schema,
                      const char *lf_name, const IbmiStoreLayout *layout,
                      char *err, size_t err_size);

/* Pure unit-testable canonical record <-> PostgreSQL column codec.
 * Column order matches non-reserved unique DDS fields in layout order. */
size_t ibmi_pg_canonical_col_count(const IbmiStoreLayout *layout);
int ibmi_pg_pack_record_from_cols(const IbmiStoreLayout *layout,
                                  const char *const *col_vals,
                                  size_t n_cols,
                                  uint8_t *record_out,
                                  size_t record_cap);
int ibmi_pg_unpack_record_to_cols(const IbmiStoreLayout *layout,
                                  const uint8_t *record,
                                  size_t record_size,
                                  char **col_vals_out,
                                  size_t n_cols);
void ibmi_pg_free_col_vals(char **col_vals, size_t n_cols);

/* Pure unit-testable DB2-for-i -> PostgreSQL parameterized DML translator.
 * Translates INSERT INTO, UPDATE ... SET, and physical DELETE FROM with system
 * naming LIB/FILE -> "lib"."file" and `?` -> `$1..$N`.
 * When qtemp_schema is non-NULL/non-empty, maps QTEMP references to that
 * per-job isolated schema. When target_layout is non-NULL, wraps RHS values
 * targeting PACKED/ZONED columns in CAST(TRUNC(CAST(... AS NUMERIC), s) AS
 * NUMERIC(p, s)) for Db2 truncation parity and CHAR columns in RTRIM(...).
 * Returns 0 on pushdown-eligible DML, 1 if fallback needed, -1 on error. */
int ibmi_pg_translate_dml_sql_ex(const char *db2_sql,
                                 const char *default_schema,
                                 const char *qtemp_schema,
                                 const IbmiStoreLayout *target_layout,
                                 char *pg_sql_out, size_t pg_sql_cap,
                                 size_t *param_count_out,
                                 char *err, size_t err_size);

int ibmi_pg_translate_dml_sql(const char *db2_sql,
                              const char *default_schema,
                              char *pg_sql_out, size_t pg_sql_cap,
                              size_t *param_count_out,
                              char *err, size_t err_size);

/* Execute a parameterized DML statement via PQexecParams ($1..$N).
 * When client is inside a transaction (or open non-HOLD cursor), wraps the
 * statement in SAVEPOINT / RELEASE / ROLLBACK TO SAVEPOINT so handled errors
 * (e.g., 23505 / -803) never abort the outer transaction with 25P02.
 * Populates *rows_affected_out and optional sqlstate_out (e.g., "00000", "23505").
 * Returns 0 on success, -1 on error. */
int ibmi_pg_exec_dml(IbmiPgClient *client, const char *pg_sql,
                     const char *const *params, size_t n_params,
                     int64_t *rows_affected_out,
                     char *sqlstate_out, size_t sqlstate_cap,
                     char *err, size_t err_size);

/* ---- Step 9/10: Server-Side Streamed PostgreSQL Cursor (No Full-Table RAM) ---- */

typedef struct IbmiPgCursor IbmiPgCursor;

/* Open a server-side `DECLARE <name> NO SCROLL CURSOR [WITH HOLD] FOR <pg_sql>`
 * bound with $1..$N parameters via PQexecParams, streaming rows in bounded
 * chunks of fetch_batch_size (default 256 when 0).
 * When with_hold != 0, emits WITH HOLD so the cursor survives in-loop COMMIT
 * (and does not require an implicit transaction when outside STRCMTCTL).
 * When with_hold == 0, uses a zero-materialization transaction-scoped cursor. */
int ibmi_pg_cursor_open_ex(IbmiPgClient *client, const char *cursor_name,
                           const char *pg_sql,
                           const char *const *params, size_t n_params,
                           size_t fetch_batch_size, int with_hold,
                           IbmiPgCursor **out,
                           char *err, size_t err_size);

int ibmi_pg_cursor_open(IbmiPgClient *client, const char *cursor_name,
                        const char *pg_sql,
                        const char *const *params, size_t n_params,
                        size_t fetch_batch_size,
                        IbmiPgCursor **out,
                        char *err, size_t err_size);

/* Fetch the next row from a streamed PostgreSQL cursor.
 * Returns: 0 = row ready (vals_out[0..col_count-1], NULL = SQL NULL, valid
 * until the next fetch or close), 1 = EOF, -1 = error. */
int ibmi_pg_cursor_fetch(IbmiPgCursor *cur,
                         const char *const **vals_out,
                         size_t *col_count_out,
                         char *err, size_t err_size);

/* Close server-side cursor, free buffered batch, and commit implicit tx if last. */
void ibmi_pg_cursor_close(IbmiPgCursor *cur);

/* ---- Offline Mockable libpq Ops Hook for Deterministic Testing ---- */

typedef struct {
    void *(*exec)(void *user_ctx, const char *query);
    void *(*exec_params)(void *user_ctx, const char *command, int n_params,
                         const char *const *param_values);
    int (*result_status)(void *user_ctx, const void *res);
    const char *(*result_error_message)(void *user_ctx, const void *res);
    const char *(*result_error_field)(void *user_ctx, const void *res, int fieldcode);
    int (*ntuples)(void *user_ctx, const void *res);
    int (*nfields)(void *user_ctx, const void *res);
    const char *(*fname)(void *user_ctx, const void *res, int col);
    const char *(*getvalue)(void *user_ctx, const void *res, int row, int col);
    int (*getisnull)(void *user_ctx, const void *res, int row, int col);
    const char *(*cmd_tuples)(void *user_ctx, const void *res);
    void (*clear)(void *user_ctx, void *res);
    /* Optional COPY FROM STDIN streaming hooks (NULL -> fallback to INSERT). */
    int (*put_copy_data)(void *user_ctx, const char *buffer, int nbytes);
    int (*put_copy_end)(void *user_ctx, const char *errormsg);
    void *(*get_result)(void *user_ctx);
} IbmiPgMockOps;

/* Create a caller-owned IbmiPgClient backed by deterministic mock libpq ops
 * (no dlopen/network required). Free with ibmi_pg_disconnect(). */
int ibmi_pg_client_create_mock(const IbmiPgMockOps *ops, void *user_ctx,
                               IbmiPgClient **out,
                               char *err, size_t err_size);

/* ---- Step 4: PG Liveness, Query Pushdown, Advisory Locks & ICU EBCDIC ---- */

typedef struct {
    size_t col_count;
    size_t row_count;
    char **col_names;        /* col_count heap strings */
    char ***rows;            /* row_count x col_count heap strings (NULL = SQL NULL) */
} IbmiPgQueryResult;

/* Verify PostgreSQL connection liveness (SELECT 1). Returns 0 if healthy, -1 on error. */
int ibmi_pg_ping(IbmiPgClient *client, char *err, size_t err_size);

/* Execute a non-parameterized SQL control/DDL command (e.g., BEGIN ISOLATION
 * LEVEL ..., COMMIT, ROLLBACK) via PQexec. Fails closed on error.
 * Returns 0 on success (COMMAND_OK or TUPLES_OK), -1 on error. */
int ibmi_pg_exec_simple(IbmiPgClient *client, const char *sql,
                        char *err, size_t err_size);

/* Free all memory inside an IbmiPgQueryResult. Safe on zero-init struct. */
void ibmi_pg_query_result_free(IbmiPgQueryResult *res);

/* Execute a parameterized SQL query via PQexecParams ($1..$N) and return rows.
 * Returns 0 on success (TUPLES_OK or COMMAND_OK), -1 on error. */
int ibmi_pg_query(IbmiPgClient *client, const char *sql,
                  const char *const *params, size_t n_params,
                  IbmiPgQueryResult *out,
                  char *err, size_t err_size);

/* Cross-pod IBM i record locking via PostgreSQL session advisory locks
 * keyed by FNV-1a hash of (schema.table) and RRN.
 * wait_lock != 0 uses pg_advisory_lock; wait_lock == 0 uses pg_try_advisory_lock.
 * Returns 0 on success (*acquired_out = 1 if locked, 0 if contended), -1 on error. */
int ibmi_pg_advisory_lock_rrn(IbmiPgClient *client,
                              const char *schema, const char *table,
                              uint64_t rrn, int wait_lock,
                              int *acquired_out,
                              char *err, size_t err_size);
int ibmi_pg_advisory_xact_lock_rrn(IbmiPgClient *client,
                                   const char *schema, const char *table,
                                   uint64_t rrn,
                                   int *acquired_out,
                                   char *err, size_t err_size);
int ibmi_pg_advisory_unlock_rrn(IbmiPgClient *client,
                                const char *schema, const char *table,
                                uint64_t rrn,
                                char *err, size_t err_size);

/* Build deterministic PostgreSQL ICU CCSID-37 EBCDIC collation DDL for <schema>.
 * Lists all 255 non-NUL CCSID-37 characters in exact EBCDIC byte order
 * (' ' < 'a'..'z' < 'A'..'Z' < '0'..'9'). Returns 0 on success, -1 on error. */
int ibmi_pg_build_ebcdic37_collation_sql(const char *schema,
                                         char *sql_out, size_t sql_cap);

/* Idempotently create "<schema>"."ebcdic37" ICU collation on PostgreSQL.
 * If PostgreSQL lacks ICU support, succeeds gracefully with *created_out = 0. */
int ibmi_pg_ensure_ebcdic37_collation(IbmiPgClient *client,
                                      const char *schema,
                                      int *created_out,
                                      char *err, size_t err_size);

/* Pure unit-testable DB2-for-i -> PostgreSQL SELECT pushdown translator.
 * - Accepts SELECT ... FROM ... (returns 1 if not a SELECT or unsupported construct).
 * - Rejects multi-statement ';' or invalid identifiers (returns -1 fail-closed).
 * - Rewrites system naming LIB/FILE -> "lib"."file" and qualifies bare table names
 *   with default_schema (skipping SYSIBM.SYSDUMMY1).
 * - Injects `deleted = 0` filter for projected IBM i tables (respecting existing
 *   WHERE / GROUP BY / HAVING / ORDER BY / LIMIT / FETCH FIRST clauses, and using
 *   table aliases when present in single-table or JOIN queries).
 * - Rewrites `FETCH FIRST n ROW[S] ONLY` -> `LIMIT n`, `RRN(t)` -> `rrn` (or `t.rrn`),
 *   `CURRENT DATE` -> `CURRENT_DATE`, `CURRENT TIME` -> `CURRENT_TIME`,
 *   `CURRENT TIMESTAMP` -> `CURRENT_TIMESTAMP`, and `?` placeholders outside quotes
 *   -> `$1`, `$2`, ... (*param_count_out set to count).
 * Returns 0 on pushdown-eligible SELECT, 1 if fallback to local scan needed, -1 on error. */
int ibmi_pg_translate_select_sql_dml(const char *db2_sql,
                                     const char *default_schema,
                                     const char *qtemp_schema,
                                     const IbmiStoreLayout *dml_layout,
                                     char *pg_sql_out, size_t pg_sql_cap,
                                     size_t *param_count_out,
                                     char *err, size_t err_size);

int ibmi_pg_translate_select_sql_ex(const char *db2_sql,
                                    const char *default_schema,
                                    const char *qtemp_schema,
                                    char *pg_sql_out, size_t pg_sql_cap,
                                    size_t *param_count_out,
                                    char *err, size_t err_size);

int ibmi_pg_translate_select_sql(const char *db2_sql,
                                 const char *default_schema,
                                 char *pg_sql_out, size_t pg_sql_cap,
                                 size_t *param_count_out,
                                 char *err, size_t err_size);

/* ---- Step 6: Caller-Owned Thread-Safe PostgreSQL Connection Pool ---- */

typedef struct IbmiPgPool IbmiPgPool;

typedef struct {
    size_t max_conns;            /* 1..128, default 16 */
    unsigned connect_timeout_s;  /* default 5 */
    unsigned stmt_timeout_ms;    /* default 30000 (0 = disabled) */
    unsigned acquire_timeout_ms; /* default 5000 */
} IbmiPgPoolConfig;

typedef struct {
    size_t max_conns;
    size_t total_conns;
    size_t in_use;
    size_t idle_conns;
    uint64_t acquires_total;
    uint64_t reconnects_total;
    uint64_t rollbacks_total;
    uint64_t timeouts_total;
    uint64_t errors_total;
} IbmiPgPoolStats;

/* Optional custom connection lifecycle hooks for deterministic offline / TSan
 * testing of IbmiPgPool without requiring a live PostgreSQL server.
 * Production callers pass NULL (or call ibmi_pg_pool_create) for real libpq. */
typedef struct {
    int (*connect)(void *user_ctx, const char *conninfo,
                   unsigned connect_timeout_s, unsigned stmt_timeout_ms,
                   IbmiPgClient **out, char *err, size_t err_size);
    int (*ensure_connected)(void *user_ctx, IbmiPgClient *client,
                            int *reconnected_out, char *err, size_t err_size);
    int (*in_transaction)(void *user_ctx, const IbmiPgClient *client);
    int (*rollback)(void *user_ctx, IbmiPgClient *client,
                    char *err, size_t err_size);
    void (*disconnect)(void *user_ctx, IbmiPgClient *client);
    /* Optional session reset invoked on release (default: CLOSE ALL +
     * SELECT pg_advisory_unlock_all()) to prevent leaked WITH HOLD cursors
     * and dangling session advisory locks across pooled borrowers. */
    int (*reset_session)(void *user_ctx, IbmiPgClient *client,
                         char *err, size_t err_size);
} IbmiPgPoolOps;

int ibmi_pg_pool_create(const char *conninfo,
                        const IbmiPgPoolConfig *cfg,
                        IbmiPgPool **out,
                        char *err, size_t err_size);

int ibmi_pg_pool_create_with_ops(const char *conninfo,
                                 const IbmiPgPoolConfig *cfg,
                                 const IbmiPgPoolOps *ops,
                                 void *user_ctx,
                                 IbmiPgPool **out,
                                 char *err, size_t err_size);

void ibmi_pg_pool_destroy(IbmiPgPool *pool);

/* Lease an exclusive, healthy IbmiPgClient* for the calling thread.
 * Lazily connects up to max_conns, auto-reconnects stale idle handles, and
 * bounds wait time by acquire_timeout_ms. */
int ibmi_pg_pool_acquire(IbmiPgPool *pool, IbmiPgClient **client_out,
                         int *reconnected_out,
                         char *err, size_t err_size);

/* Return a leased IbmiPgClient* to the pool (rolls back any dangling
 * transaction before returning to the idle pool). */
void ibmi_pg_pool_release(IbmiPgPool *pool, IbmiPgClient *client);

void ibmi_pg_pool_stats(IbmiPgPool *pool, IbmiPgPoolStats *out);

#endif /* IBMI_STORE_OPS_H */
