#include "json_edit.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buf;

static void *xmalloc(size_t size)
{
    void *p = malloc(size == 0 ? 1 : size);
    if (p == NULL) {
        fprintf(stderr, "json_edit: out of memory\n");
        exit(1);
    }
    return p;
}

static void *xrealloc(void *old, size_t size)
{
    void *p = realloc(old, size == 0 ? 1 : size);
    if (p == NULL) {
        fprintf(stderr, "json_edit: out of memory\n");
        exit(1);
    }
    return p;
}

static void buf_reserve(Buf *b, size_t extra)
{
    size_t need = b->len + extra + 1;
    if (need <= b->cap) {
        return;
    }
    if (b->cap == 0) {
        b->cap = 128;
    }
    while (b->cap < need) {
        b->cap *= 2;
    }
    b->data = xrealloc(b->data, b->cap);
}

static void buf_append(Buf *b, const char *text, size_t length)
{
    buf_reserve(b, length);
    memcpy(b->data + b->len, text, length);
    b->len += length;
    b->data[b->len] = '\0';
}

static void buf_puts(Buf *b, const char *text)
{
    buf_append(b, text, strlen(text));
}

static void buf_putc(Buf *b, char c)
{
    buf_reserve(b, 1);
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
}

static void buf_printf(Buf *b, const char *fmt, ...)
{
    va_list args;
    char stack[512];
    int n;
    va_start(args, fmt);
    n = vsnprintf(stack, sizeof(stack), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    if ((size_t)n < sizeof(stack)) {
        buf_append(b, stack, (size_t)n);
        return;
    }
    buf_reserve(b, (size_t)n);
    va_start(args, fmt);
    vsnprintf(b->data + b->len, b->cap - b->len, fmt, args);
    va_end(args);
    b->len += (size_t)n;
}

static char *xstrdup(const char *text)
{
    size_t n = strlen(text) + 1;
    char *p = xmalloc(n);
    memcpy(p, text, n);
    return p;
}

JsonEdit *json_edit_new(JsonEditType type)
{
    JsonEdit *node = xmalloc(sizeof(*node));
    memset(node, 0, sizeof(*node));
    node->type = type;
    return node;
}

JsonEdit *json_edit_null(void)
{
    return json_edit_new(JSON_EDIT_NULL);
}

JsonEdit *json_edit_bool(bool value)
{
    JsonEdit *node = json_edit_new(JSON_EDIT_BOOL);
    node->boolean = value;
    return node;
}

JsonEdit *json_edit_number(int64_t value)
{
    JsonEdit *node = json_edit_new(JSON_EDIT_NUMBER);
    node->number = value;
    return node;
}

JsonEdit *json_edit_string(const char *text)
{
    JsonEdit *node = json_edit_new(JSON_EDIT_STRING);
    node->string = xstrdup(text);
    return node;
}

JsonEdit *json_edit_array(void)
{
    return json_edit_new(JSON_EDIT_ARRAY);
}

JsonEdit *json_edit_object(void)
{
    return json_edit_new(JSON_EDIT_OBJECT);
}

JsonEdit *json_edit_from_json(Json *value)
{
    JsonEdit *node;
    size_t i;
    switch (json_type(value)) {
    case JSON_NULL:
        return json_edit_null();
    case JSON_BOOL:
        return json_edit_bool(json_bool(value));
    case JSON_NUMBER:
        return json_edit_number(json_number(value));
    case JSON_STRING:
        return json_edit_string(json_string(value) == NULL ? "" : json_string(value));
    case JSON_ARRAY:
        node = json_edit_array();
        for (i = 0; i < json_array_size(value); i++) {
            JsonEdit *item = json_edit_from_json(json_array_get(value, i));
            if (node->item_count == node->item_cap) {
                node->item_cap = node->item_cap == 0 ? 8 : node->item_cap * 2;
                node->items = xrealloc(node->items,
                                       node->item_cap * sizeof(*node->items));
            }
            node->items[node->item_count++] = item;
        }
        return node;
    case JSON_OBJECT:
        node = json_edit_object();
        for (i = 0; i < json_object_size(value); i++) {
            const char *key = json_object_key(value, i);
            JsonEdit *item = json_edit_from_json(json_object_value(value, i));
            if (node->member_count == node->member_cap) {
                node->member_cap = node->member_cap == 0 ? 8
                                                         : node->member_cap * 2;
                node->keys = xrealloc(node->keys,
                                      node->member_cap * sizeof(*node->keys));
                node->values = xrealloc(node->values,
                                        node->member_cap * sizeof(*node->values));
            }
            node->keys[node->member_count] = xstrdup(key == NULL ? "" : key);
            node->values[node->member_count] = item;
            node->member_count++;
        }
        return node;
    }
    return json_edit_null();
}

void json_edit_free(JsonEdit *node)
{
    size_t i;
    if (node == NULL) {
        return;
    }
    switch (node->type) {
    case JSON_EDIT_STRING:
        free(node->string);
        break;
    case JSON_EDIT_ARRAY:
        for (i = 0; i < node->item_count; i++) {
            json_edit_free(node->items[i]);
        }
        free(node->items);
        break;
    case JSON_EDIT_OBJECT:
        for (i = 0; i < node->member_count; i++) {
            free(node->keys[i]);
            json_edit_free(node->values[i]);
        }
        free(node->keys);
        free(node->values);
        break;
    default:
        break;
    }
    free(node);
}

JsonEdit *json_edit_clone(const JsonEdit *node)
{
    JsonEdit *copy;
    size_t i;
    if (node == NULL) {
        return NULL;
    }
    switch (node->type) {
    case JSON_EDIT_NULL: return json_edit_null();
    case JSON_EDIT_BOOL: return json_edit_bool(node->boolean);
    case JSON_EDIT_NUMBER: return json_edit_number(node->number);
    case JSON_EDIT_STRING: return json_edit_string(node->string);
    case JSON_EDIT_ARRAY:
        copy = json_edit_array();
        for (i = 0; i < node->item_count; i++) {
            JsonEdit *item = json_edit_clone(node->items[i]);
            if (copy->item_count == copy->item_cap) {
                copy->item_cap = copy->item_cap == 0 ? 8
                                                     : copy->item_cap * 2;
                copy->items = xrealloc(copy->items,
                                       copy->item_cap * sizeof(*copy->items));
            }
            copy->items[copy->item_count++] = item;
        }
        return copy;
    case JSON_EDIT_OBJECT:
        copy = json_edit_object();
        for (i = 0; i < node->member_count; i++) {
            JsonEdit *item = json_edit_clone(node->values[i]);
            if (copy->member_count == copy->member_cap) {
                copy->member_cap = copy->member_cap == 0 ? 8
                                                         : copy->member_cap * 2;
                copy->keys = xrealloc(copy->keys,
                                      copy->member_cap * sizeof(*copy->keys));
                copy->values = xrealloc(copy->values,
                                        copy->member_cap * sizeof(*copy->values));
            }
            copy->keys[copy->member_count] = xstrdup(node->keys[i]);
            copy->values[copy->member_count] = item;
            copy->member_count++;
        }
        return copy;
    }
    return json_edit_null();
}

JsonEdit *json_edit_object_get(const JsonEdit *object, const char *key)
{
    size_t i;
    if (object == NULL || object->type != JSON_EDIT_OBJECT) {
        return NULL;
    }
    for (i = 0; i < object->member_count; i++) {
        if (strcmp(object->keys[i], key) == 0) {
            return object->values[i];
        }
    }
    return NULL;
}

void json_edit_object_set(JsonEdit *object, const char *key, JsonEdit *value)
{
    size_t i;
    for (i = 0; i < object->member_count; i++) {
        if (strcmp(object->keys[i], key) == 0) {
            json_edit_free(object->values[i]);
            object->values[i] = value;
            return;
        }
    }
    if (object->member_count == object->member_cap) {
        object->member_cap = object->member_cap == 0 ? 8
                                                     : object->member_cap * 2;
        object->keys = xrealloc(object->keys,
                                object->member_cap * sizeof(*object->keys));
        object->values = xrealloc(object->values,
                                  object->member_cap * sizeof(*object->values));
    }
    object->keys[object->member_count] = xstrdup(key);
    object->values[object->member_count] = value;
    object->member_count++;
}

bool json_edit_object_del(JsonEdit *object, const char *key)
{
    size_t i;
    for (i = 0; i < object->member_count; i++) {
        if (strcmp(object->keys[i], key) == 0) {
            size_t j;
            free(object->keys[i]);
            json_edit_free(object->values[i]);
            for (j = i + 1; j < object->member_count; j++) {
                object->keys[j - 1] = object->keys[j];
                object->values[j - 1] = object->values[j];
            }
            object->member_count--;
            return true;
        }
    }
    return false;
}

void json_edit_array_push(JsonEdit *array, JsonEdit *value)
{
    if (array->item_count == array->item_cap) {
        array->item_cap = array->item_cap == 0 ? 8 : array->item_cap * 2;
        array->items = xrealloc(array->items,
                                array->item_cap * sizeof(*array->items));
    }
    array->items[array->item_count++] = value;
}

JsonEdit *json_edit_get_path(JsonEdit *root, const char *first, ...)
{
    va_list args;
    JsonEdit *node = root;
    const char *key = first;
    va_start(args, first);
    while (key != NULL && node != NULL) {
        node = json_edit_object_get(node, key);
        key = va_arg(args, const char *);
    }
    va_end(args);
    return node;
}

static void emit_string(Buf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    buf_putc(b, '"');
    while (*p != '\0') {
        unsigned char c = *p++;
        switch (c) {
        case '"': buf_puts(b, "\\\""); break;
        case '\\': buf_puts(b, "\\\\"); break;
        case '\b': buf_puts(b, "\\b"); break;
        case '\f': buf_puts(b, "\\f"); break;
        case '\n': buf_puts(b, "\\n"); break;
        case '\r': buf_puts(b, "\\r"); break;
        case '\t': buf_puts(b, "\\t"); break;
        default:
            if (c < 0x20) {
                buf_printf(b, "\\u%04x", c);
            } else {
                buf_putc(b, (char)c);
            }
            break;
        }
    }
    buf_putc(b, '"');
}

void json_edit_emit(Buf *b, const JsonEdit *node)
{
    size_t i;
    switch (node->type) {
    case JSON_EDIT_NULL:
        buf_puts(b, "null");
        break;
    case JSON_EDIT_BOOL:
        buf_puts(b, node->boolean ? "true" : "false");
        break;
    case JSON_EDIT_NUMBER:
        buf_printf(b, "%lld", (long long)node->number);
        break;
    case JSON_EDIT_STRING:
        emit_string(b, node->string);
        break;
    case JSON_EDIT_ARRAY:
        buf_putc(b, '[');
        for (i = 0; i < node->item_count; i++) {
            if (i != 0) {
                buf_putc(b, ',');
            }
            json_edit_emit(b, node->items[i]);
        }
        buf_putc(b, ']');
        break;
    case JSON_EDIT_OBJECT:
        buf_putc(b, '{');
        for (i = 0; i < node->member_count; i++) {
            if (i != 0) {
                buf_putc(b, ',');
            }
            emit_string(b, node->keys[i]);
            buf_putc(b, ':');
            json_edit_emit(b, node->values[i]);
        }
        buf_putc(b, '}');
        break;
    }
}

JsonEdit *json_edit_load(const char *path, char *err, size_t err_size)
{
    FILE *file = fopen(path, "rb");
    long length;
    char *raw;
    Json *parsed;
    JsonEdit *node;
    if (file == NULL) {
        snprintf(err, err_size, "%s: cannot open", path);
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        snprintf(err, err_size, "%s: cannot size", path);
        fclose(file);
        return NULL;
    }
    raw = xmalloc((size_t)length + 1);
    if (length != 0 && fread(raw, 1, (size_t)length, file) != (size_t)length) {
        snprintf(err, err_size, "%s: short read", path);
        free(raw);
        fclose(file);
        return NULL;
    }
    fclose(file);
    raw[length] = '\0';
    parsed = json_parse(raw, (size_t)length, err, err_size);
    free(raw);
    if (parsed == NULL) {
        return NULL;
    }
    node = json_edit_from_json(parsed);
    json_free(parsed);
    return node;
}

char *json_edit_serialize(const JsonEdit *node, size_t *length)
{
    Buf b = {0};
    json_edit_emit(&b, node);
    buf_putc(&b, '\n');
    *length = b.len;
    return b.data;
}

bool json_edit_write(const char *path, const JsonEdit *node)
{
    size_t length;
    char *data = json_edit_serialize(node, &length);
    FILE *file = fopen(path, "wb");
    bool ok;
    if (file == NULL) {
        free(data);
        return false;
    }
    ok = length == 0 || fwrite(data, 1, length, file) == length;
    if (fclose(file) != 0) {
        ok = false;
    }
    free(data);
    return ok;
}

void json_edit_project_image(JsonEdit *image)
{
    JsonEdit *activation;
    JsonEdit *program;
    json_edit_object_set(image, "schema_version", json_edit_string("1.0"));
    json_edit_object_del(image, "entry");
    activation = json_edit_object_get(image, "activation");
    if (activation != NULL) {
        json_edit_object_del(activation, "init_static_base");
        json_edit_object_del(activation, "nomain_static_base");
    }
    program = json_edit_object_get(image, "program");
    if (program != NULL) {
        json_edit_object_del(program, "loaded_static_base");
        json_edit_object_del(program, "runtime_imports_called");
    }
}

void json_edit_project_state(JsonEdit *state)
{
    json_edit_object_set(state, "schema_version", json_edit_string("1.0"));
}
