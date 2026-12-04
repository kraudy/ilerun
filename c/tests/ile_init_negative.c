/* Negative cases for the activation init validation in ile_init.c.
 *
 * Error cases mutate one field of the parsed ADDART init table and expect a
 * named error.  Case 7 is an invalidation case: a mixed loader-owned
 * destination must end fully unknown instead of half-known.  Case 8 makes
 * a loader-owned destination's overlapping relocation disagree, so the
 * full extent must also end unknown.  Case 9 is a uniformly known repeated
 * destination with no overlapping relocation: the repeat is not
 * implemented and the known bytes are stale, so the full repeated
 * destination must be invalidated.  Case 10 makes a uniformly known
 * literal destination a pointer initializer with no overlapping
 * relocation: the unsupported loader-owned destination is invalidated as
 * well.  The success case first proves the unmodified object applies.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ibmi_obj.h"
#include "ppc_ile_init.h"
#include "ppc_machine.h"

static uint8_t *read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    uint8_t *data;
    if (file == NULL) return NULL;
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0
            || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    data = malloc((size_t)length);
    if (data == NULL) {
        fclose(file);
        return NULL;
    }
    if ((size_t)length != 0
            && fread(data, 1, (size_t)length, file) != (size_t)length) {
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *size = (size_t)length;
    return data;
}

static int run_case(const uint8_t *data, size_t size, int mutate,
                    size_t entry_index, const char *expect,
                    uint64_t invalidate_off, size_t invalidate_len)
{
    IbmiObj obj;
    PpcMachine machine;
    char err[512];
    int rc;
    memset(&obj, 0, sizeof(obj));
    if (ibmi_obj_parse(data, size, &obj, err, sizeof(err)) != 0) {
        fprintf(stderr, "ile-init-negative: parse: %s\n", err);
        return -1;
    }
    if (mutate == 1) {
        obj.init_table_version = 2;
    } else if (mutate == 2) {
        obj.init_entries[entry_index].value = 0x1000000000000ull;
    } else if (mutate == 3) {
        obj.init_entries[entry_index].offset = 30;
    } else if (mutate == 4) {
        obj.init_entries[entry_index].init_type = 9999;
    } else if (mutate == 5) {
        obj.init_entries[entry_index].size = 0;
    } else if (mutate == 6) {
        obj.init_entries[entry_index].flags = 1000;
    } else if (mutate == 8) {
        /* Entry 57 is a four-byte field with a loader pointer relocation
         * starting at its address.  Treat it as loader-owned and make the
         * relocated value disagree with the known destination, so the
         * overlapping extent must be invalidated. */
        size_t k;
        int found = 0;
        if (obj.ninit_entries <= 57) {
            fprintf(stderr, "ile-init-negative: entry 57 is missing\n");
            ibmi_obj_free(&obj);
            return -1;
        }
        obj.init_entries[57].flags = 0;
        for (k = 0; k < obj.npointer_relocs; k++) {
            if (obj.pointer_relocs[k].static_offset == 112) {
                obj.pointer_relocs[k].new = 0x1122334455667788ull;
                found = 1;
            }
        }
        if (!found) {
            fprintf(stderr, "ile-init-negative: no relocation at static+112\n");
            ibmi_obj_free(&obj);
            return -1;
        }
    } else if (mutate == 11) {
        /* Entry 0 is loader-owned with a 16-byte destination at static+0xA00
         * (known zeros in this machine).  Move one relocation to static+0xA00
         * with a value matching those zeros: it proves bytes 0..7 only.  Bytes
         * 8..15 have no value evidence, so the full extent must be
         * invalidated (a matching relocation does not prove a stale tail). */
        size_t k;
        int moved = 0;
        for (k = 0; k < obj.npointer_relocs; k++) {
            uint32_t off = obj.pointer_relocs[k].static_offset;
            if (!moved && off == 112) {
                obj.pointer_relocs[k].static_offset = 0xA00;
                obj.pointer_relocs[k].new = 0;
                moved = 1;
            } else if (off + 8 > 0xA00 && off < 0xA10) {
                obj.pointer_relocs[k].static_offset = 0x3F000;
            }
        }
        if (!moved) {
            fprintf(stderr, "ile-init-negative: no relocation at static+112\n");
            ibmi_obj_free(&obj);
            return -1;
        }
    } else if (mutate == 10) {
        /* Entry 19 is a four-byte literal at static+0xB64, uniformly known
         * and with no relocation nearby.  Make it a pointer initializer:
         * an unsupported loader-owned destination with no value evidence,
         * so the full destination must be invalidated. */
        if (obj.ninit_entries <= 19) {
            fprintf(stderr, "ile-init-negative: entry 19 is missing\n");
            ibmi_obj_free(&obj);
            return -1;
        }
        obj.init_entries[19].value = 0x8000000000000000ull;
        obj.init_entries[19].size = 4;
    }
    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 0x400000);
    if (machine.mem == NULL) {
        ibmi_obj_free(&obj);
        return -1;
    }
    machine.static_base = 0x7200;
    snprintf(machine.program_name, sizeof(machine.program_name), "ADDART");
    if (mutate == 7) {
        /* Entry 0 is a pointer/relocated initializer at static+0xA00 with a
         * 16-byte destination extent.  Make one byte known and the rest
         * unknown so the loader-extent check must invalidate all 16. */
        ppc_mem_unknown_add_range(&machine, machine.static_base + 0xA01, 15);
        ppc_write(&machine, machine.static_base + 0xA00, 1, 0xAA);
    }
    rc = ppc_ile_init_apply(&machine, &obj, err, sizeof(err));
    if (mutate == 0) {
        if (rc != 0) {
            fprintf(stderr, "ile-init-negative: unmodified object failed: %s\n",
                    err);
            ppc_machine_free(&machine);
            ibmi_obj_free(&obj);
            return -1;
        }
        ppc_machine_free(&machine);
        ibmi_obj_free(&obj);
        return 0;
    }
    if (invalidate_len != 0) {
        size_t i;
        if (rc != 0) {
            fprintf(stderr, "ile-init-negative: case %d expected invalidation, "
                    "got rc=%d '%s'\n", mutate, rc, err);
            ppc_machine_free(&machine);
            ibmi_obj_free(&obj);
            return -1;
        }
        for (i = 0; i < invalidate_len; i++) {
            if (!ppc_mem_unknown(&machine,
                                 machine.static_base + invalidate_off + i)) {
                fprintf(stderr, "ile-init-negative: case %d byte +0x%zx of "
                        "0x%llx is still known\n", mutate, i,
                        (unsigned long long)invalidate_off);
                ppc_machine_free(&machine);
                ibmi_obj_free(&obj);
                return -1;
            }
        }
        printf("ile-init-negative: case %d -> invalidated 0x%llx + %zu\n",
               mutate, (unsigned long long)invalidate_off, invalidate_len);
        ppc_machine_free(&machine);
        ibmi_obj_free(&obj);
        return 0;
    }
    if (rc == 0 || strstr(err, expect) == NULL) {
        fprintf(stderr, "ile-init-negative: case %d expected '%s', got rc=%d "
                "'%s'\n", mutate, expect, rc, err);
        ppc_machine_free(&machine);
        ibmi_obj_free(&obj);
        return -1;
    }
    printf("ile-init-negative: case %d -> %s\n", mutate, err);
    ppc_machine_free(&machine);
    ibmi_obj_free(&obj);
    return 0;
}

int main(int argc, char **argv)
{
    uint8_t *data;
    size_t size = 0;
    size_t entry = 62;
    if (argc != 2) {
        fprintf(stderr, "usage: %s ADDART.obj\n", argv[0]);
        return 2;
    }
    data = read_file(argv[1], &size);
    if (data == NULL) {
        fprintf(stderr, "ile-init-negative: cannot read %s\n", argv[1]);
        return 1;
    }
    if (run_case(data, size, 0, entry, NULL, 0, 0) != 0
            || run_case(data, size, 1, entry, "version 2", 0, 0) != 0
            || run_case(data, size, 2, entry, "literal", 0, 0) != 0
            || run_case(data, size, 3, entry, "offset 30", 0, 0) != 0
            || run_case(data, size, 4, entry, "type 9999", 0, 0) != 0
            || run_case(data, size, 5, entry, "size 0", 0, 0) != 0
            || run_case(data, size, 6, entry, "copy", 0, 0) != 0
            || run_case(data, size, 7, entry, NULL, 0xA00, 16) != 0
            || run_case(data, size, 8, entry, NULL, 0x70, 4) != 0
            || run_case(data, size, 9, entry, NULL, 0xB86, 2) != 0
            || run_case(data, size, 10, entry, NULL, 0xB64, 4) != 0
            || run_case(data, size, 11, entry, NULL, 0xA00, 16) != 0) {
        free(data);
        return 1;
    }
    free(data);
    puts("ile-init-negative: PASS (version, source, field, type, size, copy, "
         "loader mix, relocation mismatch, known repeated destination, "
         "uncovered pointer destination, matching relocation with stale tail)");
    return 0;
}
