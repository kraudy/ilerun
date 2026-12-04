/* Minimal bounds-checked JSON reader for the C executor.
 *
 * The reference fixture uses JSON with integers, strings, booleans, null,
 * arrays and objects only.  Numbers are parsed as signed 64-bit integers;
 * a fraction or exponent is rejected (the fixture never uses one).  The
 * parser is recursive with an explicit depth limit and never reads past
 * the supplied buffer.
 */
#ifndef PPC_JSON_H
#define PPC_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    JSON_NULL,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} JsonType;

typedef struct Json Json;

/* Parse a complete buffer.  Returns NULL and fills err on failure.
 *
 * The returned root owns one document arena; every node, key and string
 * reachable from it is borrowed from that document.  Accessor results (and
 * json_object_key strings) stay valid only until json_free(root) releases
 * the whole document.  Do not free or mutate accessor results. */
Json *json_parse(const char *text, size_t len, char *err, size_t err_size);
void json_free(Json *value);

JsonType json_type(const Json *value);
bool json_is_null(const Json *value);
bool json_bool(const Json *value);
int64_t json_number(const Json *value);
const char *json_string(const Json *value);

size_t json_array_size(const Json *value);
Json *json_array_get(const Json *value, size_t index);

Json *json_object_get(const Json *value, const char *key);
size_t json_object_size(const Json *value);
const char *json_object_key(const Json *value, size_t index);
Json *json_object_value(const Json *value, size_t index);

/* Convenience: the string/number/bool for a key, or a default. */
const char *json_object_string(const Json *value, const char *key,
                               const char *fallback);
int64_t json_object_number(const Json *value, const char *key,
                           int64_t fallback);

/* Test-only arena counters and allocation-failure injection.  Compiled in
 * only with -DPPC_JSON_TEST_ALLOC; production callers never see them. */
#ifdef PPC_JSON_TEST_ALLOC
typedef struct {
    size_t blocks;
    size_t reserved;
    size_t used;
    size_t requested;
} JsonTestStats;

void json_test_alloc_reset(void);
void json_test_fail_at(size_t index);
size_t json_test_alloc_count(void);
size_t json_test_alloc_bytes(void);
int json_test_doc_stats(const Json *root, JsonTestStats *out);
#endif

#endif /* PPC_JSON_H */
