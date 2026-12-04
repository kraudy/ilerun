/* Allocation-failure sweep for the record-buffer parser (task 124 fix).
 *
 * The test links a fixture.c built with -DPPC_FIXTURE_TEST_ALLOC and calls
 * ppc_rule_record_buffers_parse() with each record-buffer allocation index
 * failing once.  Every failure must return an error containing "out of
 * memory" and leave an empty, destructible rule; the parser must free the
 * partial buffers/parts/payload/key arrays it had already built.  A final
 * unimpeded parse verifies the document is otherwise accepted.  Running
 * this under LSan catches a missed ownership path.
 *
 * Test/support code only; not part of the ppcrun runtime.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_json.h"
#include "ppc_machine.h"

static const char RULE_JSON[] =
    "{"
    "\"id\":\"R1\","
    "\"key\":{\"type\":\"name-key\",\"name\":\"R1\"},"
    "\"record_buffers\":["
    "{"
    "\"slot\":0,"
    "\"pointer\":{\"type\":\"static-offset\",\"space\":\"native-reference\","
    "\"reference_only\":true,\"value\":\"0x001800\"},"
    "\"descriptor_prefix\":\"8000000000000000\","
    "\"b0\":{\"type\":\"address\",\"space\":\"emulator\","
    "\"value\":\"0x0000000000003400\"},"
    "\"b1\":{\"type\":\"address\",\"space\":\"emulator\","
    "\"value\":\"0x0000000000003410\"},"
    "\"open_target\":{\"name\":\"R1\",\"site\":null},"
    "\"fill_target\":{\"name\":\"R1\",\"site\":null},"
    "\"fill_call_display\":\"('R1', 5376)\","
    "\"payload_key\":{\"descriptor_offset\":64,\"length_offset\":8,"
    "\"key\":\"0000001f\"},"
    "\"payload\":\"00112233\","
    "\"parts\":["
    "{\"b1_offset\":0,\"bytes\":[1,null,3]},"
    "{\"b1_offset\":8,\"bytes\":[4]}"
    "]"
    "},"
    "{"
    "\"slot\":1,"
    "\"pointer\":{\"type\":\"static-offset\",\"space\":\"native-reference\","
    "\"reference_only\":true,\"value\":\"0x001810\"},"
    "\"descriptor_prefix\":\"8000000000000000\","
    "\"b0\":{\"type\":\"address\",\"space\":\"emulator\","
    "\"value\":\"0x0000000000003440\"},"
    "\"b1\":{\"type\":\"address\",\"space\":\"emulator\","
    "\"value\":\"0x0000000000003450\"},"
    "\"open_target\":{\"name\":\"R1\",\"site\":null},"
    "\"fill_target\":{\"name\":\"R1\",\"site\":null},"
    "\"fill_call_display\":\"('R1', 5376)\","
    "\"payload_key\":null,"
    "\"payload\":null,"
    "\"parts\":[{\"b1_offset\":0,\"bytes\":[5]}]"
    "}"
    "]"
    "}";

static void die(const char *message)
{
    fprintf(stderr, "fixture-record-alloc: %s\n", message);
    exit(2);
}

static void check_baseline(const PpcRule *rule)
{
    const PpcRecordBuffer *first;
    const PpcRecordBuffer *second;
    if (rule->n_record_buffers != 2) {
        die("baseline buffer count");
    }
    if (strcmp(rule->key_name, "R1") != 0) {
        die("baseline key name");
    }
    first = &rule->record_buffers[0];
    second = &rule->record_buffers[1];
    if (!first->has_payload || first->payload_size != 4
            || !first->has_payload_key || first->payload_key_size != 4
            || first->n_parts != 2 || first->parts[0].width != 3
            || first->parts[1].width != 1) {
        die("baseline first buffer");
    }
    if (second->has_payload || second->has_payload_key
            || second->n_parts != 1
            || second->parts[0].width != 1) {
        die("baseline second buffer");
    }
}

int main(void)
{
    char error[256];
    Json *doc;
    PpcRule rule;
    size_t allocations;
    size_t index;
    int result = 1;

    doc = json_parse(RULE_JSON, strlen(RULE_JSON), error, sizeof error);
    if (doc == NULL) {
        die(error);
    }

    memset(&rule, 0, sizeof rule);
    snprintf(rule.id, sizeof rule.id, "%s", "R1");
    ppc_fixture_test_alloc_reset();
    if (ppc_rule_record_buffers_parse(&rule, doc, error, sizeof error) != 0) {
        die(error);
    }
    check_baseline(&rule);
    ppc_rule_record_buffers_free(&rule);
    allocations = ppc_fixture_test_alloc_count();
    if (allocations < 13) {
        fprintf(stderr,
                "fixture-record-alloc: baseline allocation count %zu\n",
                allocations);
        goto done;
    }

    for (index = 0; index < allocations; index++) {
        memset(&rule, 0, sizeof rule);
        snprintf(rule.id, sizeof rule.id, "%s", "R1");
        ppc_fixture_test_alloc_reset();
        ppc_fixture_test_alloc_fail_at(index);
        error[0] = '\0';
        if (ppc_rule_record_buffers_parse(&rule, doc, error,
                                          sizeof error) == 0) {
            fprintf(stderr,
                    "fixture-record-alloc: allocation %zu did not fail\n",
                    index);
            ppc_rule_record_buffers_free(&rule);
            goto done;
        }
        if (strstr(error, "out of memory") == NULL) {
            fprintf(stderr, "fixture-record-alloc: allocation %zu: %s\n",
                    index, error);
            ppc_rule_record_buffers_free(&rule);
            goto done;
        }
        if (rule.record_buffers != NULL || rule.n_record_buffers != 0) {
            fprintf(stderr,
                    "fixture-record-alloc: allocation %zu left partial data\n",
                    index);
            ppc_rule_record_buffers_free(&rule);
            goto done;
        }
        ppc_rule_record_buffers_free(&rule);
    }

    memset(&rule, 0, sizeof rule);
    snprintf(rule.id, sizeof rule.id, "%s", "R1");
    ppc_fixture_test_alloc_reset();
    if (ppc_rule_record_buffers_parse(&rule, doc, error, sizeof error) != 0) {
        die(error);
    }
    check_baseline(&rule);
    ppc_rule_record_buffers_free(&rule);

    printf("fixture-record-alloc: PASS (%zu allocation indices)\n",
           allocations);
    result = 0;
done:
    json_free(doc);
    return result;
}
