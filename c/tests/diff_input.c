#include "diff_input.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const unsigned char *data;
    size_t len;
    size_t pos;
    int bad;
} Reader;

static unsigned char rd8(Reader *reader)
{
    if (reader->pos + 1 > reader->len) {
        reader->bad = 1;
        return 0;
    }
    return reader->data[reader->pos++];
}

static uint16_t rd16(Reader *reader)
{
    uint16_t value;
    if (reader->pos + 2 > reader->len) {
        reader->bad = 1;
        return 0;
    }
    value = (uint16_t)((reader->data[reader->pos] << 8)
                       | reader->data[reader->pos + 1]);
    reader->pos += 2;
    return value;
}

static uint32_t rd32(Reader *reader)
{
    uint32_t value;
    if (reader->pos + 4 > reader->len) {
        reader->bad = 1;
        return 0;
    }
    value = ((uint32_t)reader->data[reader->pos] << 24)
            | ((uint32_t)reader->data[reader->pos + 1] << 16)
            | ((uint32_t)reader->data[reader->pos + 2] << 8)
            | reader->data[reader->pos + 3];
    reader->pos += 4;
    return value;
}

static uint64_t rd64(Reader *reader)
{
    uint64_t value;
    if (reader->pos + 8 > reader->len) {
        reader->bad = 1;
        return 0;
    }
    value = ((uint64_t)reader->data[reader->pos] << 56)
            | ((uint64_t)reader->data[reader->pos + 1] << 48)
            | ((uint64_t)reader->data[reader->pos + 2] << 40)
            | ((uint64_t)reader->data[reader->pos + 3] << 32)
            | ((uint64_t)reader->data[reader->pos + 4] << 24)
            | ((uint64_t)reader->data[reader->pos + 5] << 16)
            | ((uint64_t)reader->data[reader->pos + 6] << 8)
            | reader->data[reader->pos + 7];
    reader->pos += 8;
    return value;
}

static const unsigned char *rd_bytes(Reader *reader, size_t length)
{
    const unsigned char *start;
    if (reader->pos + length > reader->len) {
        reader->bad = 1;
        return NULL;
    }
    start = reader->data + reader->pos;
    reader->pos += length;
    return start;
}

static void set_unknown_range(PpcMachine *machine, uint64_t start, uint64_t end)
{
    ppc_mem_unknown_add_range(machine, start, (size_t)(end - start));
}

static int valid_block(uint64_t block, uint64_t mem_size)
{
    return (block & 15) == 0 && block < mem_size
           && (block >> 4) < (mem_size + 15) / 16;
}

static int set_unknown_tag(PpcMachine *machine, uint64_t block)
{
    size_t index;
    if (!valid_block(block, machine->mem_size)) {
        return -1;
    }
    index = (size_t)(block >> 4);
    if (!machine->unknown_tags[index]) {
        machine->unknown_tags[index] = 1;
        machine->unknown_tags_count++;
    }
    return 0;
}

static int set_tag(PpcMachine *machine, uint64_t block, uint64_t tag)
{
    size_t index;
    if (!valid_block(block, machine->mem_size)) {
        return -1;
    }
    index = (size_t)(block >> 4);
    machine->tag_known[index] = 1;
    machine->mem_tags[index] = tag;
    return 0;
}

static int set_prot(PpcMachine *machine, uint64_t start, uint64_t end)
{
    if (start >= end || end > machine->mem_size) {
        return -1;
    }
    ppc_mem_protect_add_range(machine, start, (size_t)(end - start));
    return 0;
}

static int set_opaque(PpcMachine *machine, uint64_t block)
{
    size_t index;
    if (!valid_block(block, machine->mem_size)) {
        return -1;
    }
    index = (size_t)(block >> 4);
    if (!machine->opaque[index]) {
        machine->opaque[index] = 1;
        machine->opaque_count++;
    }
    return 0;
}

static int walk_record(const unsigned char *data, size_t len, size_t start,
                       DiffMeta *meta, const char **name, size_t *name_len,
                       PpcMachine *machine)
{
    Reader reader;
    const unsigned char *name_bytes;
    const unsigned char *class_bytes;
    uint8_t name_length;
    uint8_t class_length;
    uint8_t mnemonic;
    uint8_t kind;
    uint8_t stop;
    uint16_t mem_size;
    uint64_t pc;
    uint32_t word;
    uint8_t max_steps;
    uint32_t presence;
    uint32_t mask_bits;
    uint64_t values[32];
    uint64_t masks[32];
    uint64_t lr;
    uint64_t ctr;
    uint32_t cr;
    uint8_t cr_unknown;
    uint8_t cr_so_unknown;
    uint16_t xer_bits;
    uint16_t xer_unknown;
    uint8_t i;
    int initialized = 0;

    memset(values, 0, sizeof(values));
    memset(masks, 0, sizeof(masks));
    reader.data = data;
    reader.len = len;
    reader.pos = start;
    reader.bad = 0;

    name_length = rd8(&reader);
    name_bytes = rd_bytes(&reader, name_length);
    mnemonic = rd8(&reader);
    kind = rd8(&reader);
    stop = rd8(&reader);
    class_length = rd8(&reader);
    class_bytes = rd_bytes(&reader, class_length);
    mem_size = rd16(&reader);
    pc = rd64(&reader);
    word = rd32(&reader);
    max_steps = rd8(&reader);
    if (reader.bad) {
        return -1;
    }
    if (mem_size == 0 || pc > mem_size || 4 > mem_size - pc) {
        return -1;
    }
    presence = rd32(&reader);
    for (i = 0; i < 32; i++) {
        if (presence & (1u << i)) {
            values[i] = rd64(&reader);
        }
    }
    mask_bits = rd32(&reader);
    for (i = 0; i < 32; i++) {
        if (mask_bits & (1u << i)) {
            masks[i] = rd64(&reader);
        }
    }
    lr = rd64(&reader);
    ctr = rd64(&reader);
    cr = rd32(&reader);
    cr_unknown = rd8(&reader);
    cr_so_unknown = rd8(&reader);
    xer_bits = rd16(&reader);
    xer_unknown = rd16(&reader);
    if (reader.bad) {
        return -1;
    }

    if (machine != NULL) {
        ppc_machine_init(machine, mem_size);
        initialized = 1;
        machine->pc = pc;
        for (i = 0; i < 32; i++) {
            machine->gpr[i] = values[i];
            machine->partial[i] = masks[i];
        }
        machine->lr = lr;
        machine->ctr = ctr;
        for (i = 0; i < 8; i++) {
            machine->cr[i] = (uint8_t)((cr >> (4 * i)) & 0xF);
        }
        machine->cr_unknown = cr_unknown;
        machine->cr_so_unknown = cr_so_unknown;
        machine->xer_so = (uint8_t)(xer_bits & 1);
        machine->xer_ov = (uint8_t)((xer_bits >> 1) & 1);
        machine->ca = (int8_t)(((xer_bits >> 2) & 3) - 1);
        machine->oc = (int8_t)(((xer_bits >> 4) & 3) - 1);
        machine->ds = (int8_t)(((xer_bits >> 6) & 3) - 1);
        machine->fxcc = (uint8_t)((xer_bits >> 8) & 0xF);
        machine->xer_41 = (uint8_t)((xer_bits >> 12) & 1);
        machine->xer_type = (uint8_t)((xer_bits >> 13) & 1);
        machine->xer_tag = (uint8_t)((xer_bits >> 14) & 1);
        machine->xer_unknown = xer_unknown;
    }

    {
        uint8_t memory_count = rd8(&reader);
        for (i = 0; i < memory_count; i++) {
            uint32_t addr = rd32(&reader);
            uint16_t length = rd16(&reader);
            const unsigned char *bytes = rd_bytes(&reader, length);
            if (reader.bad || addr > mem_size
                    || length > mem_size - addr) {
                goto bad;
            }
            if (machine != NULL) {
                memcpy(machine->mem + addr, bytes, length);
            }
        }
        if (machine != NULL) {
            machine->mem[pc] = (uint8_t)(word >> 24);
            machine->mem[pc + 1] = (uint8_t)(word >> 16);
            machine->mem[pc + 2] = (uint8_t)(word >> 8);
            machine->mem[pc + 3] = (uint8_t)word;
        }
    }
    {
        uint8_t count = rd8(&reader);
        for (i = 0; i < count; i++) {
            uint16_t range_start = rd16(&reader);
            uint16_t range_end = rd16(&reader);
            if (reader.bad || range_start >= range_end
                    || range_end > mem_size) {
                goto bad;
            }
            if (machine != NULL) {
                set_unknown_range(machine, range_start, range_end);
            }
        }
    }
    {
        uint8_t count = rd8(&reader);
        for (i = 0; i < count; i++) {
            uint16_t block = rd16(&reader);
            uint64_t tag = rd64(&reader);
            if (reader.bad || !valid_block(block, mem_size)
                    || (machine != NULL
                        && set_tag(machine, block, tag) != 0)) {
                goto bad;
            }
        }
    }
    {
        uint8_t count = rd8(&reader);
        for (i = 0; i < count; i++) {
            uint16_t block = rd16(&reader);
            if (reader.bad || !valid_block(block, mem_size)
                    || (machine != NULL
                        && set_unknown_tag(machine, block) != 0)) {
                goto bad;
            }
        }
    }
    {
        uint8_t count = rd8(&reader);
        for (i = 0; i < count; i++) {
            uint16_t range_start = rd16(&reader);
            uint16_t range_end = rd16(&reader);
            if (reader.bad || range_start >= range_end
                    || range_end > mem_size
                    || (machine != NULL
                        && set_prot(machine, range_start, range_end) != 0)) {
                goto bad;
            }
        }
    }
    {
        uint8_t count = rd8(&reader);
        for (i = 0; i < count; i++) {
            uint16_t block = rd16(&reader);
            if (reader.bad || !valid_block(block, mem_size)
                    || (machine != NULL
                        && set_opaque(machine, block) != 0)) {
                goto bad;
            }
        }
    }
    {
        uint8_t count = rd8(&reader);
        if (reader.bad) {
            goto bad;
        }
        if (machine != NULL && count != 0) {
            machine->sysconst = calloc(count, sizeof(*machine->sysconst));
            if (machine->sysconst == NULL) {
                goto bad;
            }
            machine->n_sysconst = count;
        }
        for (i = 0; i < count; i++) {
            uint64_t address = rd64(&reader);
            uint64_t value = rd64(&reader);
            uint64_t mask = rd64(&reader);
            if (reader.bad) {
                goto bad;
            }
            if (machine != NULL) {
                machine->sysconst[i].address = address;
                machine->sysconst[i].value = value;
                machine->sysconst[i].mask = mask;
                ppc_sysconst_apply_bounds(&machine->sysconst[i]);
            }
        }
    }
    if (reader.bad) {
        goto bad;
    }
    if (meta != NULL) {
        meta->name = (const char *)name_bytes;
        meta->name_len = name_length;
        meta->mnemonic_id = mnemonic;
        meta->kind = kind;
        meta->stop = stop;
        meta->max_steps = max_steps;
        meta->pc = pc;
        meta->word = word;
        meta->class_name = (const char *)class_bytes;
        meta->class_len = class_length;
        meta->record_start = start;
        meta->record_end = reader.pos;
    }
    if (name != NULL) {
        *name = (const char *)name_bytes;
    }
    if (name_len != NULL) {
        *name_len = name_length;
    }
    return 0;

bad:
    if (initialized) {
        ppc_machine_free(machine);
    }
    return -1;
}

int diff_header(const unsigned char *data, size_t len, uint32_t *count,
                uint16_t *fixed, uint16_t *random, uint32_t *seed)
{
    Reader reader;
    uint16_t version;

    reader.data = data;
    reader.len = len;
    reader.pos = 0;
    reader.bad = 0;
    if (len < 4 || memcmp(data, DIFF_MAGIC, 4) != 0) {
        return -1;
    }
    reader.pos = 4;
    version = rd16(&reader);
    *fixed = rd16(&reader);
    *random = rd16(&reader);
    *seed = rd32(&reader);
    *count = rd32(&reader);
    if (reader.bad || version != DIFF_VERSION) {
        return -1;
    }
    return 0;
}

int diff_scan_record(const unsigned char *data, size_t len, size_t pos,
                     DiffMeta *meta)
{
    return walk_record(data, len, pos, meta, NULL, NULL, NULL);
}

int diff_build_machine(const unsigned char *data, size_t len, size_t pos,
                       const char **name, size_t *name_len,
                       PpcMachine *machine)
{
    return walk_record(data, len, pos, NULL, name, name_len, machine);
}
