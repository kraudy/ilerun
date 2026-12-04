/* C pinning tests for the JSON reader (task 101).
 *
 * These cases encode the behavior of the pre-arena parser: duplicate keys,
 * Unicode/surrogate quirks, embedded NUL bytes, integer limits, nesting
 * boundaries, escaped strings and every diagnostic.  With
 * -DPPC_JSON_TEST_ALLOC the same binary also sweeps allocation failure over
 * every backing-block allocation and reports arena reserved/used bytes.
 */
#include "ppc_json.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);             \
            fprintf(stderr, __VA_ARGS__);                                    \
            fputc('\n', stderr);                                             \
        }                                                                    \
    } while (0)

static Json *parse_text(const char *text, char *err, size_t err_size)
{
    return json_parse(text, strlen(text), err, err_size);
}

static Json *must_parse(const char *label, const char *text)
{
    char err[256];
    Json *value = parse_text(text, err, sizeof(err));
    if (value == NULL) {
        failures++;
        fprintf(stderr, "FAIL %s: expected success, got [%s]\n", label, err);
    }
    return value;
}

static void expect_error(const char *label, const char *text,
                         const char *message)
{
    char err[256];
    Json *value = parse_text(text, err, sizeof(err));
    if (value != NULL) {
        failures++;
        fprintf(stderr, "FAIL %s: expected [%s], got success\n", label,
                message);
        json_free(value);
        return;
    }
    if (strcmp(err, message) != 0) {
        failures++;
        fprintf(stderr, "FAIL %s: expected [%s], got [%s]\n", label, message,
                err);
    }
}

static void expect_bytes(const char *label, const char *text,
                         const unsigned char *expected, size_t length)
{
    Json *value = must_parse(label, text);
    const char *actual;
    if (value == NULL) {
        return;
    }
    actual = json_string(value);
    CHECK(actual != NULL, "%s: not a string", label);
    if (actual != NULL) {
        CHECK(memcmp(actual, expected, length) == 0, "%s: byte mismatch",
              label);
        CHECK(actual[length] == '\0', "%s: missing terminator", label);
    }
    json_free(value);
}

static char *make_nested(int depth)
{
    size_t size = (size_t)depth * 2 + 2;
    char *text = malloc(size);
    size_t at = 0;
    int i;
    if (text == NULL) {
        return NULL;
    }
    for (i = 0; i < depth; i++) {
        text[at++] = '[';
    }
    text[at++] = '0';
    for (i = 0; i < depth; i++) {
        text[at++] = ']';
    }
    text[at] = '\0';
    return text;
}

static char *make_big_array(size_t count)
{
    size_t size = count * 2 + 2;
    char *text = malloc(size);
    size_t at = 0;
    size_t i;
    if (text == NULL) {
        return NULL;
    }
    text[at++] = '[';
    for (i = 0; i < count; i++) {
        if (i != 0) {
            text[at++] = ',';
        }
        text[at++] = '0';
    }
    text[at++] = ']';
    text[at] = '\0';
    return text;
}

static char *make_long_escaped(size_t count)
{
    static const char unit[] = "\\n\\u00e9";
    size_t unit_len = sizeof(unit) - 1;
    size_t size = count * unit_len + 3;
    char *text = malloc(size);
    size_t at = 0;
    size_t i;
    if (text == NULL) {
        return NULL;
    }
    text[at++] = '"';
    for (i = 0; i < count; i++) {
        memcpy(text + at, unit, unit_len);
        at += unit_len;
    }
    text[at++] = '"';
    text[at] = '\0';
    return text;
}

static void test_literals_and_numbers(void)
{
    Json *value;
    value = must_parse("null", "null");
    CHECK(json_is_null(value), "null: is_null");
    CHECK(json_type(value) == JSON_NULL, "null: type");
    json_free(value);

    value = must_parse("true", "true");
    CHECK(json_bool(value), "true: bool");
    json_free(value);

    value = must_parse("false", "false");
    CHECK(!json_bool(value), "false: bool");
    json_free(value);

    value = must_parse("int-max", "9223372036854775807");
    CHECK(json_number(value) == INT64_MAX, "int-max: value");
    json_free(value);

    value = must_parse("int-min", "-9223372036854775808");
    CHECK(json_number(value) == INT64_MIN, "int-min: value");
    json_free(value);

    expect_error("int-over", "9223372036854775808", "number out of range");
    expect_error("int-under", "-9223372036854775809", "number out of range");
    expect_error("u64-max", "18446744073709551615", "number out of range");
    expect_error("u64-over", "18446744073709551616", "number is too large");
    expect_error("fraction", "1.5", "non-integer number");
    expect_error("exponent", "1e3", "non-integer number");
    expect_error("minus-only", "-", "expected number");
}

static void test_strings(void)
{
    static const unsigned char escaped[] = {
        '"', '\\', '/', '\b', '\f', '\n', '\r', '\t'
    };
    static const unsigned char e_acute[] = {0xC3, 0xA9};
    static const unsigned char euro[] = {0xE2, 0x82, 0xAC};
    static const unsigned char emoji[] = {0xF0, 0x9F, 0x98, 0x80};
    static const unsigned char high_alone[] = {0xED, 0xA0, 0xBD};
    static const unsigned char low_alone[] = {0xED, 0xB8, 0x80};
    static const unsigned char pair_min[] = {0xF0, 0x90, 0x80, 0x80};
    static const unsigned char embedded_nul[] = {'a', '\0', 'b'};
    Json *value;

    expect_bytes("escapes", "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"", escaped,
                 sizeof(escaped));
    expect_bytes("unicode-2", "\"\\u00e9\"", e_acute, sizeof(e_acute));
    expect_bytes("unicode-3", "\"\\u20ac\"", euro, sizeof(euro));
    expect_bytes("surrogate", "\"\\uD83D\\uDE00\"", emoji, sizeof(emoji));
    expect_bytes("surrogate-min", "\"\\uD800\\uDC00\"", pair_min,
                 sizeof(pair_min));
    /* The frozen parser emits a lone surrogate as its 3-byte UTF-8 form. */
    expect_bytes("high-alone", "\"\\uD83D\"", high_alone,
                 sizeof(high_alone));
    expect_bytes("low-alone", "\"\\uDE00\"", low_alone, sizeof(low_alone));

    expect_error("bad-pair", "\"\\uD83D\\u0041\"", "bad surrogate pair");
    /* A closing quote is a bad hex digit, not end of input; only a buffer
     * that really ends inside the escape is "truncated". */
    expect_error("truncated-u", "\"\\u12", "truncated \\u escape");
    expect_error("bad-u", "\"\\u12\"", "bad \\u escape");
    expect_error("bad-u-four", "\"\\u12g4\"", "bad \\u escape");
    expect_error("bad-escape", "\"\\q\"", "bad escape");
    expect_error("truncated-escape", "\"\\", "truncated escape");
    expect_error("unterminated", "\"abc", "unterminated string");
    expect_error("control", "\"a\nb\"", "control byte in string");

    value = must_parse("embedded-nul", "\"a\\u0000b\"");
    if (value != NULL) {
        const char *text = json_string(value);
        CHECK(text != NULL, "embedded-nul: not a string");
        if (text != NULL) {
            CHECK(memcmp(text, embedded_nul, sizeof(embedded_nul)) == 0,
                  "embedded-nul: bytes");
            CHECK(text[sizeof(embedded_nul)] == '\0',
                  "embedded-nul: terminator");
            CHECK(strcmp(text, "a") == 0, "embedded-nul: C string");
        }
        json_free(value);
    }
}

static void test_containers(void)
{
    Json *value = must_parse("duplicate", "{\"a\":1,\"a\":2}");
    if (value != NULL) {
        CHECK(json_object_size(value) == 2, "duplicate: size");
        CHECK(strcmp(json_object_key(value, 0), "a") == 0,
              "duplicate: key 0");
        CHECK(strcmp(json_object_key(value, 1), "a") == 0,
              "duplicate: key 1");
        CHECK(json_number(json_object_get(value, "a")) == 1,
              "duplicate: first value wins");
        CHECK(json_number(json_object_value(value, 1)) == 2,
              "duplicate: ordered value");
        json_free(value);
    }

    value = must_parse("mixed", "{\"b\":[true,false,null],\"n\":-7}");
    if (value != NULL) {
        Json *array = json_object_get(value, "b");
        CHECK(json_array_size(array) == 3, "mixed: array size");
        CHECK(json_bool(json_array_get(array, 0)), "mixed: true");
        CHECK(!json_bool(json_array_get(array, 1)), "mixed: false");
        CHECK(json_is_null(json_array_get(array, 2)), "mixed: null");
        CHECK(json_object_number(value, "n", 0) == -7, "mixed: number");
        CHECK(json_object_string(value, "missing", "fallback") != NULL
              && strcmp(json_object_string(value, "missing", "fallback"),
                        "fallback") == 0, "mixed: fallback");
        CHECK(json_array_get(array, 3) == NULL, "mixed: bounds");
        CHECK(json_object_get(value, "missing") == NULL, "mixed: no key");
        json_free(value);
    }
}

static void test_errors(void)
{
    expect_error("empty", "", "unexpected end of input");
    expect_error("open-object", "{", "expected string");
    expect_error("close-object", "}", "unexpected byte '}'");
    expect_error("array-unterminated", "[1", "unterminated array");
    expect_error("array-trailing-comma", "[1,]", "unexpected byte ']'");
    expect_error("object-no-colon", "{\"a\"}", "expected ':'");
    expect_error("object-no-value", "{\"a\":}", "unexpected byte '}'");
    expect_error("object-unterminated", "{\"a\":1", "unterminated object");
    expect_error("bad-literal", "tru", "bad literal");
    expect_error("bad-literal-null", "nul", "bad literal");
    expect_error("trailing", "123x", "trailing data at byte 3");
    expect_error("two-objects", "{} {}", "trailing data at byte 3");
    expect_error("plus", "+1", "unexpected byte '+'");
}

static void test_nesting(void)
{
    char *text;
    Json *value;
    int depth;

    text = make_nested(255);
    CHECK(text != NULL, "nest-255: allocation");
    value = must_parse("nest-255", text);
    if (value != NULL) {
        Json *cursor = value;
        for (depth = 0; depth < 255; depth++) {
            CHECK(cursor != NULL && json_array_size(cursor) == 1,
                  "nest-255: level %d", depth);
            cursor = json_array_get(cursor, 0);
        }
        CHECK(cursor != NULL && json_number(cursor) == 0,
              "nest-255: innermost");
        json_free(value);
    }
    free(text);

    text = make_nested(256);
    CHECK(text != NULL, "nest-256: allocation");
    expect_error("nest-256", text, "JSON nesting too deep");
    free(text);
}

static void test_long_inputs(void)
{
    char *text;
    Json *value;

    text = make_big_array(50000);
    CHECK(text != NULL, "big-array: allocation");
    value = must_parse("big-array", text);
    if (value != NULL) {
        size_t i;
        CHECK(json_array_size(value) == 50000, "big-array: size");
        CHECK(json_number(json_array_get(value, 0)) == 0,
              "big-array: first");
        CHECK(json_number(json_array_get(value, 49999)) == 0,
              "big-array: last");
        for (i = 0; i < 50000; i += 997) {
            CHECK(json_number(json_array_get(value, i)) == 0,
                  "big-array: index %zu", i);
        }
        json_free(value);
    }
    free(text);

    text = make_long_escaped(200000);
    CHECK(text != NULL, "long-string: allocation");
    value = must_parse("long-string", text);
    if (value != NULL) {
        const char *decoded = json_string(value);
        size_t i;
        CHECK(decoded != NULL, "long-string: string");
        if (decoded != NULL) {
            CHECK(strlen(decoded) == 200000 * 3, "long-string: length");
            for (i = 0; i < 200000; i += 997) {
                CHECK(decoded[i * 3] == '\n', "long-string: newline %zu", i);
                CHECK((unsigned char)decoded[i * 3 + 1] == 0xC3
                      && (unsigned char)decoded[i * 3 + 2] == 0xA9,
                      "long-string: e-acute %zu", i);
            }
        }
        json_free(value);
    }
    free(text);
}

#ifdef PPC_JSON_TEST_ALLOC
static void test_stats(const char *label, const char *text, size_t min_blocks,
                       size_t max_ratio)
{
    Json *value;
    JsonTestStats stats;
    json_test_alloc_reset();
    value = must_parse(label, text);
    if (value == NULL) {
        return;
    }
    CHECK(json_test_doc_stats(value, &stats) == 0, "%s: stats", label);
    CHECK(stats.blocks >= min_blocks, "%s: blocks %zu < %zu", label,
          stats.blocks, min_blocks);
    CHECK(stats.reserved >= stats.used, "%s: reserved %zu < used %zu", label,
          stats.reserved, stats.used);
    CHECK(stats.used >= stats.requested, "%s: used %zu < requested %zu",
          label, stats.used, stats.requested);
    CHECK(stats.requested > 0, "%s: requested is zero", label);
    CHECK(stats.reserved <= stats.requested * max_ratio,
          "%s: waste %zu/%zu exceeds %zux", label, stats.reserved,
          stats.requested, max_ratio);
    printf("json-arena %s blocks=%zu requested=%zu used=%zu reserved=%zu\n",
           label, stats.blocks, stats.requested, stats.used, stats.reserved);
    json_free(value);
}

static void test_alloc_failure_sweep(const char *label, const char *text)
{
    char err[256];
    Json *value;
    size_t total;
    size_t bytes;
    size_t i;

    json_test_alloc_reset();
    value = parse_text(text, err, sizeof(err));
    CHECK(value != NULL, "%s: base parse failed [%s]", label, err);
    if (value == NULL) {
        return;
    }
    total = json_test_alloc_count();
    bytes = json_test_alloc_bytes();
    json_free(value);
    CHECK(total >= 2, "%s: expected doc + block allocations, got %zu", label,
          total);
    /* Arena bytes are decoded DOM bytes, not input bytes: escaped text can
     * be much smaller after decoding. */
    CHECK(bytes > 0, "%s: no arena bytes recorded", label);

    for (i = 0; i < total; i++) {
        json_test_alloc_reset();
        json_test_fail_at(i);
        value = parse_text(text, err, sizeof(err));
        CHECK(value == NULL, "%s: allocation %zu failure was ignored", label,
              i);
        if (value != NULL) {
            json_free(value);
        } else {
            CHECK(strcmp(err, "out of memory") == 0,
                  "%s: allocation %zu diagnostic [%s]", label, i, err);
        }
    }

    json_test_alloc_reset();
    value = parse_text(text, err, sizeof(err));
    CHECK(value != NULL, "%s: parse after failure sweep [%s]", label, err);
    if (value != NULL) {
        json_free(value);
    }
    printf("json-alloc-sweep %s allocations=%zu failures=%zu\n", label, total,
           total);
}
#endif

int main(void)
{
    test_literals_and_numbers();
    test_strings();
    test_containers();
    test_errors();
    test_nesting();
    test_long_inputs();

#ifdef PPC_JSON_TEST_ALLOC
    {
        char *big = make_big_array(50000);
        char *escaped = make_long_escaped(200000);
        CHECK(big != NULL && escaped != NULL, "stats: allocation");
        if (big != NULL) {
            test_stats("big-array", big, 2, 4);
        }
        if (escaped != NULL) {
            test_stats("long-string", escaped, 1, 2);
        }
        if (big != NULL) {
            test_alloc_failure_sweep("big-array", big);
        }
        if (escaped != NULL) {
            test_alloc_failure_sweep("long-string", escaped);
        }
        free(big);
        free(escaped);
    }
#endif

    if (failures != 0) {
        fprintf(stderr, "json_test: FAIL (%d failure(s))\n", failures);
        return 1;
    }
    printf("json_test: PASS\n");
    return 0;
}
