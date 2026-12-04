#include "ibmi_store.h"

#include <stdio.h>
#include <string.h>

static void print_fields(const IbmiStoreLayout *layout)
{
    size_t i;
    for (i = 0; i < layout->field_count; i++) {
        const IbmiStoreField *f = &layout->fields[i];
        const char *type = f->type == IBMI_FIELD_CHAR ? "CHAR" :
            f->type == IBMI_FIELD_PACKED ? "PACKED" :
            f->type == IBMI_FIELD_ZONED ? "ZONED" :
            f->type == IBMI_FIELD_DATE ? "DATE" :
            f->type == IBMI_FIELD_TIME ? "TIME" : "TIMESTAMP";
        const char *source = f->type == IBMI_FIELD_DATE
                || f->type == IBMI_FIELD_TIME
                || f->type == IBMI_FIELD_TIMESTAMP ? "dds-derived" : "native";
        printf("%s\t%u\t%zu\t%s\t%s\t%u\t%u\t%u\t%u\t%s\n",
               layout->name, layout->record_length, i + 1, f->name, type,
               f->digits ? f->digits : f->length, f->decimals, f->length,
               f->type == IBMI_FIELD_CHAR ? 273u : 0u, source);
    }
}

static void print_access_path(const IbmiStoreLayout *layout)
{
    size_t i;
    if (layout->key_count == 0) {
        printf("%s\tA\t\t0\t\t\t\t\t\t\tnative\n", layout->name);
        return;
    }
    for (i = 0; i < layout->key_count; i++) {
        const IbmiStoreKeyField *key = &layout->keys[i];
        const IbmiStoreField *f = &layout->fields[key->field_index];
        int numeric = f->type == IBMI_FIELD_PACKED || f->type == IBMI_FIELD_ZONED;
        printf("%s\tK\t%s\t%zu\t%s\t%s\t%s\t%s\tN\tN\tnative\n",
               layout->name, layout->unique ? "Y" : "N", i + 1, f->name,
               key->descending ? "D" : "A",
               layout->logical ? layout->physical_file : "",
               numeric ? "S" : "N");
    }
}

int main(int argc, char **argv)
{
    const char *refs[IBMI_STORE_MAX_REFS];
    size_t ref_count = 0, i;
    int access_path = 0;
    int first = 1;
    IbmiStoreLayout layout;
    char err[512];
    if (argc > first && strcmp(argv[first], "--access-path") == 0) {
        access_path = 1;
        first++;
    }
    if (argc <= first) {
        fprintf(stderr, "usage: dds_layout_tsv [--access-path] DDS [REF ...]\n");
        return 2;
    }
    for (i = (size_t)first + 1; i < (size_t)argc; i++) {
        if (ref_count == IBMI_STORE_MAX_REFS) return 2;
        refs[ref_count++] = argv[i];
    }
    if (ibmi_dds_parse(argv[first], refs, ref_count, &layout, err, sizeof(err))) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    if (access_path) print_access_path(&layout);
    else print_fields(&layout);
    return 0;
}
