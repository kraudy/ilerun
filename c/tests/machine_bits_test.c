/* Machine semantic-set units (task 122).
 *
 * The raw PpcBitSet API has its own units in tests/bitset_test.c.  This
 * driver checks the semantic setters: unknown/protection counts, range any,
 * the two-bit original-state history, its list reset, guest-store flags and
 * tag ordering.  Test/support code only.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_machine.h"
#include "ppc_trace.h"

static int checks;
static int failures;

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        fprintf(stderr, "machine_bits_test: FAIL: %s\n", label);
        failures++;
    }
}

int main(void)
{
    PpcMachine machine;
    PpcTrace trace;
    static const uint8_t bytes[4] = {0x11, 0x22, 0x33, 0x44};

    memset(&machine, 0, sizeof(machine));
    ppc_machine_init(&machine, 256);
    check(machine.mem_size == 256, "init size");
    check(machine.unknown_mem_count == 0 && machine.prot_count == 0,
          "init counts");
    check(ppc_bitset_count(&machine.unknown_mem) == 0,
          "init unknown bitset empty");
    check(ppc_bitset_count(&machine.prot) == 0, "init prot bitset empty");
    check(ppc_bitset_count(&machine.gs_flag) == 0,
          "init guest flags empty");

    /* Unknown range membership, count and boundary checks. */
    ppc_mem_unknown_add_range(&machine, 62, 8);
    check(machine.unknown_mem_count == 8, "unknown range count");
    check(ppc_mem_unknown(&machine, 62) && ppc_mem_unknown(&machine, 69),
          "unknown range endpoints");
    check(!ppc_mem_unknown(&machine, 61) && !ppc_mem_unknown(&machine, 70),
          "unknown range excludes neighbours");
    check(ppc_mem_unknown_any(&machine, 62, 8), "unknown any range");
    check(!ppc_mem_unknown_any(&machine, 58, 4),
          "unknown any outside range");
    ppc_mem_unknown_clear_range(&machine, 63, 4);
    check(machine.unknown_mem_count == 4, "unknown clear range count");
    check(!ppc_mem_unknown_any(&machine, 63, 4), "unknown clear range");
    check(ppc_mem_unknown_any(&machine, 62, 1)
              && ppc_mem_unknown_any(&machine, 67, 2),
          "unknown clear keeps edges");
    ppc_mem_unknown_clear_range(&machine, 62, 8);
    check(machine.unknown_mem_count == 0, "unknown all clear");
    check(ppc_mem_unknown_any(&machine, 0, 256) == 0,
          "unknown empty scan");

    /* Out-of-range and overflow-sized requests are no-ops. */
    ppc_mem_unknown_add_range(&machine, 256, 1);
    ppc_mem_unknown_add_range(&machine, SIZE_MAX, SIZE_MAX);
    ppc_mem_unknown_clear_range(&machine, SIZE_MAX, SIZE_MAX);
    check(machine.unknown_mem_count == 0, "out-of-range ranges no-op");
    check(ppc_mem_unknown_any(&machine, SIZE_MAX, SIZE_MAX) == 0,
          "out-of-range any");

    /* Without a trace there is no original-state history. */
    ppc_mem_unknown_add(&machine, 1);
    check(ppc_unk_touch_state(&machine, 1) == PPC_TOUCH_NONE,
          "untraced add has no history");
    check(machine.unk_touch_list.count == 0, "untraced list empty");
    ppc_mem_unknown_clear(&machine, 1);

    ppc_trace_init(&trace, &machine);
    check(machine.prev_mem != NULL, "trace allocates prev_mem");

    ppc_mem_unknown_add(&machine, 1);
    check(ppc_unk_touch_state(&machine, 1) == PPC_TOUCH_KNOWN,
          "add records originally known");
    check(machine.unk_touch_list.count == 1, "add appends one address");
    ppc_mem_unknown_clear(&machine, 1);
    check(ppc_unk_touch_state(&machine, 1) == PPC_TOUCH_KNOWN,
          "add then clear keeps originally known");
    check(machine.unk_touch_list.count == 1,
          "add then clear does not append twice");
    ppc_mem_unknown_add(&machine, 2);
    check(machine.unk_touch_list.count == 2, "second add appends");
    ppc_unk_touch_clear_list(&machine);
    check(machine.unk_touch_list.count == 0, "history list reset");
    check(ppc_unk_touch_state(&machine, 1) == PPC_TOUCH_NONE
              && ppc_unk_touch_state(&machine, 2) == PPC_TOUCH_NONE,
          "history reset clears both states");

    /* A byte that was already unknown before this step records removal. */
    ppc_mem_unknown_clear(&machine, 2);
    check(ppc_unk_touch_state(&machine, 2) == PPC_TOUCH_UNKNOWN,
          "clear records originally unknown");
    ppc_mem_unknown_add(&machine, 2);
    check(ppc_unk_touch_state(&machine, 2) == PPC_TOUCH_UNKNOWN,
          "re-add keeps first history");
    check(machine.unk_touch_list.count == 1,
          "re-add does not duplicate the list entry");
    ppc_unk_touch_clear_list(&machine);
    ppc_mem_unknown_clear(&machine, 2);
    ppc_unk_touch_clear_list(&machine);

    /* A traced range appends every newly changed address in ascending
       order; a second range over the same bits adds no history. */
    ppc_mem_unknown_add_range(&machine, 10, 10);
    check(machine.unk_touch_list.count == 10, "traced range history count");
    check(machine.unk_touch_list.items[0] == 10
              && machine.unk_touch_list.items[9] == 19,
          "traced range history ascending");
    ppc_mem_unknown_clear_range(&machine, 10, 10);
    check(machine.unk_touch_list.count == 10,
          "clear of known-added range adds no new history");
    ppc_unk_touch_clear_list(&machine);
    ppc_mem_unknown_add_range(&machine, 20, 1);
    ppc_unk_touch_clear_list(&machine);
    ppc_mem_unknown_clear_range(&machine, 20, 1);
    check(ppc_unk_touch_state(&machine, 20) == PPC_TOUCH_UNKNOWN,
          "range clear of unknown records removal");
    ppc_unk_touch_clear_list(&machine);
    ppc_mem_unknown_clear_range(&machine, 20, 1);
    check(ppc_mem_unknown_any(&machine, 0, 256) == 0,
          "all unknown bytes cleared");

    /* Protection counts and range checks. */
    ppc_mem_protect_add_range(&machine, 32, 16);
    check(machine.prot_count == 16, "protect range count");
    check(ppc_mem_protected(&machine, 32)
              && ppc_mem_protected(&machine, 47),
          "protect endpoints");
    check(!ppc_mem_protected(&machine, 31)
              && !ppc_mem_protected(&machine, 48),
          "protect excludes neighbours");
    ppc_mem_protect_clear_range(&machine, 40, 4);
    check(machine.prot_count == 12, "protect clear count");
    check(!ppc_mem_protected(&machine, 40)
              && !ppc_mem_protected(&machine, 43),
          "protect cleared range");
    ppc_mem_protect_add_range(&machine, 30, 20);
    check(machine.prot_count == 20, "overlapping protect union count");
    check(ppc_bitset_count(&machine.prot) == 20,
          "protect count matches bitset");

    /* Guest-store flags: writes inside a protected block flag only new
       bytes; a tag reset clears the flags but not the pending list. */
    ppc_gs_flag_set(&machine, 0);
    check(ppc_gs_flag(&machine, 0), "guest flag set");
    ppc_gs_flag_clear(&machine, 0);
    check(!ppc_gs_flag(&machine, 0), "guest flag clear");
    ppc_mem_protect_add_range(&machine, 0, 16);
    machine.guest_store = 1;
    ppc_write_bytes(&machine, 0, bytes, 4);
    check(machine.gs_written.count == 4, "guest write lists four bytes");
    check(ppc_gs_flag(&machine, 0) && ppc_gs_flag(&machine, 3),
          "guest write flags bytes");
    ppc_gs_flag_clear_range(&machine, 0, 2);
    check(!ppc_gs_flag(&machine, 0) && !ppc_gs_flag(&machine, 1)
              && ppc_gs_flag(&machine, 2) && ppc_gs_flag(&machine, 3),
          "guest flag range clear");
    ppc_set_tag(&machine, 0, 0x8000000000000000ull);
    check(!ppc_gs_flag(&machine, 0) && !ppc_gs_flag(&machine, 3),
          "tag reset clears the block flags");
    check(machine.gs_written.count == 4,
          "tag reset leaves the pending list intact");
    machine.guest_store = 0;

    /* ppc_mark_unknown writes zeroes, adds unknown bytes, clears the block
       tag and marks the touched blocks unknown-tagged. */
    ppc_write_bytes(&machine, 0x80, bytes, 4);
    machine.guest_store = 1;
    ppc_set_tag(&machine, 0x80, 0x8000000000000000ull);
    machine.guest_store = 0;
    check(machine.tag_known[0x80 >> 4] == 1, "tag before mark");
    ppc_mark_unknown(&machine, 0x80, 16);
    check(ppc_mem_unknown(&machine, 0x80)
              && ppc_mem_unknown(&machine, 0x8F),
          "mark unknown covers range");
    check(machine.unknown_mem_count == 16, "mark unknown count");
    check(machine.tag_known[0x80 >> 4] == 0, "mark unknown clears tag");
    check(machine.unknown_tags[0x80 >> 4] == 1,
          "mark unknown sets unknown tag");
    ppc_mem_unknown_clear_range(&machine, 0x80, 16);
    check(machine.unknown_mem_count == 0, "mark unknown cleared");

    ppc_trace_free(&trace);
    ppc_machine_free(&machine);
    check(machine.mem == NULL && machine.mem_size == 0, "free resets");

    if (failures != 0) {
        fprintf(stderr, "machine_bits_test: FAIL (%d/%d checks)\n", failures,
                checks);
        return 1;
    }
    printf("machine_bits_test: PASS (%d checks)\n", checks);
    return 0;
}
