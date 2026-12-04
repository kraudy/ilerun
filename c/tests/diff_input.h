/* Compact frozen-case reader for the instruction differential (task 98).
 *
 * The generator writes a big-endian stream:
 *   "DIFG" u16 version u16 fixed u16 random u32 seed u32 count
 * followed by `count` variable-length case records.  This reader is shared
 * by exec_case --packed and the differential golden runner.
 */
#ifndef DIFF_INPUT_H
#define DIFF_INPUT_H

#include <stddef.h>
#include <stdint.h>

#include "ppc_machine.h"

#define DIFF_MAGIC "DIFG"
#define DIFF_VERSION 1
#define DIFF_HEADER_SIZE 18

typedef struct {
    const char *name;
    size_t name_len;
    uint8_t mnemonic_id;
    uint8_t kind;
    uint8_t stop;
    uint8_t max_steps;
    uint64_t pc;
    uint32_t word;
    const char *class_name;
    size_t class_len;
    size_t record_start;
    size_t record_end;
} DiffMeta;

/* Parse and validate the file header.  Returns 0 on success. */
int diff_header(const unsigned char *data, size_t len, uint32_t *count,
                uint16_t *fixed, uint16_t *random, uint32_t *seed);

/* Scan one record without building a machine.  Fills metadata and the
 * record's byte range.  Returns 0 on success. */
int diff_scan_record(const unsigned char *data, size_t len, size_t pos,
                     DiffMeta *meta);

/* Build a PpcMachine from one record.  On success returns 0 and points
 * *name at the record's name (not NUL-terminated).  The caller must
 * ppc_machine_free() the machine. */
int diff_build_machine(const unsigned char *data, size_t len, size_t pos,
                       const char **name, size_t *name_len,
                       PpcMachine *machine);

#endif /* DIFF_INPUT_H */
