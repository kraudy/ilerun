/* Reparse regression for ppc_rule_returns_parse (task 124 fix 2).
 *
 * The replacement path must free the previous payload/missing arrays even
 * when the new return is a valid zero-length buffer (both new pointers are
 * NULL).  This sequence is nonempty -> zero-length -> nonempty; under LSan
 * a missing free on the zero-length commit is reported at exit.
 *
 * Test/support code only; not part of the ppcrun runtime.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ppc_json.h"
#include "ppc_machine.h"

static const char NONEMPTY[] =
    "{\"returns\":{\"kind\":\"buffer\",\"reg\":null,\"size\":4,"
    "\"bytes\":[1,2,3,4]}}";
static const char ZERO[] =
    "{\"returns\":{\"kind\":\"buffer\",\"reg\":null,\"size\":0,"
    "\"bytes\":[]}}";
static const char REGISTER[] =
    "{\"returns\":{\"kind\":\"register\",\"reg\":3,\"size\":2,"
    "\"bytes\":[170,null]}}";

static void die(const char *message)
{
    fprintf(stderr, "returns-reparse: %s\n", message);
    exit(2);
}

static Json *parse_doc(const char *text)
{
    char error[256];
    Json *doc = json_parse(text, strlen(text), error, sizeof error);
    if (doc == NULL) {
        die(error);
    }
    return doc;
}

int main(void)
{
    char error[256];
    PpcRule rule;
    Json *doc;
    size_t i;

    memset(&rule, 0, sizeof rule);
    snprintf(rule.id, sizeof rule.id, "%s", "R1");
    rule.returns.reg = -1;

    doc = parse_doc(NONEMPTY);
    if (ppc_rule_returns_parse(&rule, doc, error, sizeof error) != 0) {
        die(error);
    }
    json_free(doc);
    if (rule.returns.kind != PPC_RETURN_KIND_BUFFER
            || rule.returns.size != 4
            || rule.returns.payload == NULL
            || rule.returns.missing == NULL) {
        die("nonempty parse");
    }
    for (i = 0; i < 4; i++) {
        if (rule.returns.payload[i] != (uint8_t)(i + 1)
                || rule.returns.missing[i] != 0) {
            die("nonempty bytes");
        }
    }

    /* A valid zero-length replacement: both new arrays are NULL. */
    doc = parse_doc(ZERO);
    if (ppc_rule_returns_parse(&rule, doc, error, sizeof error) != 0) {
        die(error);
    }
    json_free(doc);
    if (rule.returns.kind != PPC_RETURN_KIND_BUFFER
            || rule.returns.size != 0
            || rule.returns.payload != NULL
            || rule.returns.missing != NULL) {
        die("zero-length parse");
    }

    doc = parse_doc(REGISTER);
    if (ppc_rule_returns_parse(&rule, doc, error, sizeof error) != 0) {
        die(error);
    }
    json_free(doc);
    if (rule.returns.kind != PPC_RETURN_KIND_REGISTER
            || rule.returns.reg != 3
            || rule.returns.size != 2
            || rule.returns.payload == NULL
            || rule.returns.payload[0] != 0xAA
            || rule.returns.missing[0] != 0
            || rule.returns.missing[1] != 1) {
        die("register parse");
    }
    free(rule.returns.payload);
    free(rule.returns.missing);

    printf("returns-reparse: PASS (nonempty -> zero-length -> nonempty)\n");
    return 0;
}
