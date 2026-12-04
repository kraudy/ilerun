/* Mutable JSON document model shared by the C image drivers (task 103).
 *
 * Parsing and hashing stay in src/json.c and src/sha256.c; this module only
 * copies a parsed tree so tests can project/mutate documents and serialize
 * them back.  It is not a parser and has no external dependencies.
 */
#ifndef JSON_EDIT_H
#define JSON_EDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ppc_json.h"

typedef enum {
    JSON_EDIT_NULL,
    JSON_EDIT_BOOL,
    JSON_EDIT_NUMBER,
    JSON_EDIT_STRING,
    JSON_EDIT_ARRAY,
    JSON_EDIT_OBJECT
} JsonEditType;

typedef struct JsonEdit JsonEdit;

struct JsonEdit {
    JsonEditType type;
    bool boolean;
    int64_t number;
    char *string;
    JsonEdit **items;
    size_t item_count;
    size_t item_cap;
    char **keys;
    JsonEdit **values;
    size_t member_count;
    size_t member_cap;
};

JsonEdit *json_edit_new(JsonEditType type);
JsonEdit *json_edit_null(void);
JsonEdit *json_edit_bool(bool value);
JsonEdit *json_edit_number(int64_t value);
JsonEdit *json_edit_string(const char *text);
JsonEdit *json_edit_array(void);
JsonEdit *json_edit_object(void);
JsonEdit *json_edit_from_json(Json *value);
void json_edit_free(JsonEdit *node);
JsonEdit *json_edit_clone(const JsonEdit *node);
JsonEdit *json_edit_object_get(const JsonEdit *object, const char *key);
void json_edit_object_set(JsonEdit *object, const char *key, JsonEdit *value);
bool json_edit_object_del(JsonEdit *object, const char *key);
JsonEdit *json_edit_get_path(JsonEdit *root, const char *first, ...);
void json_edit_array_push(JsonEdit *array, JsonEdit *value);
JsonEdit *json_edit_load(const char *path, char *err, size_t err_size);
char *json_edit_serialize(const JsonEdit *node, size_t *length);
bool json_edit_write(const char *path, const JsonEdit *node);
void json_edit_project_image(JsonEdit *image);
void json_edit_project_state(JsonEdit *state);

#endif /* JSON_EDIT_H */
