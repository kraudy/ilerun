#!/bin/sh
set -eu
BIN=${1:?binary directory required}
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
CORPUS=${IBMI_CORPUS_DIR:-$ROOT}
TMP=${TMPDIR:-/tmp}/decompile-check-$$
mkdir "$TMP"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

expect_status() {
    expected=$1
    label=$2
    output=$3
    shift 3
    status=0
    "$@" > "$output" 2> "$TMP/err" || status=$?
    # A sanitizer report is a failure even when the exit status is the expected one.
    if grep -E 'Sanitizer|runtime error' "$TMP/err" >&2; then
        echo "$label: sanitizer diagnostic" >&2
        exit 1
    fi
    if [ "$status" -ne "$expected" ]; then
        echo "$label: expected exit $expected, got $status" >&2
        cat "$TMP/err" >&2
        exit 1
    fi
}

expect_status 1 objdump-malformed "$TMP/out" \
    "$BIN/objdump-json" "$ROOT/c/tests/malformed/truncated.bin"
test ! -s "$TMP/out"

expect_status 0 ppcdis-golden "$TMP/dis.json" \
    "$BIN/ppcdis" --json --base 0x1000 "$ROOT/c/tests/tiny.bin"
cmp "$TMP/dis.json" "$(dirname -- "$0")/golden/ppcdis.json"
expect_status 1 ppcdis-malformed "$TMP/out" \
    "$BIN/ppcdis" --offset 99 "$ROOT/c/tests/tiny.bin"
test ! -s "$TMP/out"
expect_status 2 ppcdis-json-bench-usage "$TMP/out" \
    "$BIN/ppcdis" --json --bench "$ROOT/c/tests/tiny.bin"
test ! -s "$TMP/out"
expect_status 1 ppcdis-output-failure /dev/full \
    "$BIN/ppcdis" --json "$ROOT/c/tests/tiny.bin"

expect_status 1 callsites-malformed "$TMP/out" \
    "$BIN/ibmi-callsites" "$ROOT/c/tests/malformed/truncated.bin"
test ! -s "$TMP/out"

expect_status 1 savf-malformed "$TMP/out" \
    "$BIN/savf-extract" ADDART "$ROOT/c/tests/malformed/truncated.bin"
test ! -s "$TMP/out"

if [ -f "$CORPUS/objects/mcontobi/ORD900.obj" ]; then
    if [ -f "$CORPUS/hello2nent.obj" ]; then
        expect_status 0 objdump-golden "$TMP/obj.json" \
            "$BIN/objdump-json" "$CORPUS/hello2nent.obj"
        cmp "$TMP/obj.json" "$CORPUS/decompile/tests/golden/objdump-json.json"
        expect_status 1 objdump-output-failure /dev/full \
            "$BIN/objdump-json" "$CORPUS/hello2nent.obj"
    else
        expect_status 0 objdump-ord900 "$TMP/obj.json" \
            "$BIN/objdump-json" "$CORPUS/objects/mcontobi/ORD900.obj"
        grep -F '"kind":"program"' "$TMP/obj.json" >/dev/null
        expect_status 1 objdump-output-failure /dev/full \
            "$BIN/objdump-json" "$CORPUS/objects/mcontobi/ORD900.obj"
    fi

    expect_status 0 callsites-golden "$TMP/calls.json" \
        "$BIN/ibmi-callsites" "$CORPUS/objects/mcontobi/ORD900.obj"
    cmp "$TMP/calls.json" "$CORPUS/decompile/tests/golden/ibmi-callsites.json"
    grep -F '"kind":"procedure","pbv_ordinal":7,"data_import_ordinal":null,"toc_offset":104,"binding_import_index":2,"binding_symbol_ordinal":2,"name":"_QRNX_INIT"' "$TMP/calls.json" >/dev/null
    grep -F '"kind":"data","pbv_ordinal":null,"data_import_ordinal":' "$TMP/calls.json" >/dev/null
    expect_status 1 callsites-output-failure /dev/full \
        "$BIN/ibmi-callsites" "$CORPUS/objects/mcontobi/ORD900.obj"

    expect_status 0 savf-golden "$TMP/extract.json" \
        "$BIN/savf-extract" ADDART "$CORPUS/objects/mcontobi/ROBKRAUDY2_ADDART.savf"
    cmp "$TMP/extract.json" "$CORPUS/decompile/tests/golden/savf-extract.json"
    expect_status 1 savf-output-failure /dev/full \
        "$BIN/savf-extract" ADDART "$CORPUS/objects/mcontobi/ROBKRAUDY2_ADDART.savf"

    # Native binding table: regenerated from the objects and the PUB400 catalog
    # capture, must equal the committed file; an export removed from the capture
    # must turn its import unresolved.
    CAP=$CORPUS/runtime_dumps/2026-11-15/sql-catalog
    sh "$ROOT/decompile/bindings.sh" "$BIN/objdump-json" "$CORPUS/objects/mcontobi" "$CAP" > "$TMP/bindings.tsv"
    cmp "$TMP/bindings.tsv" "$CORPUS/reference/native/bindings.tsv"
    test "$(cut -f4 "$TMP/bindings.tsv" | grep -c -v -e resolved -e status)" -eq 0
    mkdir "$TMP/cap" && cp "$CAP"/*.json "$TMP/cap/"
    jq '.data.rows |= map(select(.[3] != "_QRNX_OPEN"))' "$CAP/sysexp-QRNXIO.json" > "$TMP/cap/sysexp-QRNXIO.json"
    sh "$ROOT/decompile/bindings.sh" "$BIN/objdump-json" "$CORPUS/objects/mcontobi" "$TMP/cap" > "$TMP/bindings-neg.tsv"
    grep -q "^ORD900	7	_QRNX_OPEN	unresolved" "$TMP/bindings-neg.tsv"
    echo "decompile tools: golden, malformed-input, output-failure and native-binding checks passed (full corpus)"
else
    echo "decompile tools: standalone MIT checks passed (set IBMI_CORPUS_DIR for PUB400 binary goldens)"
fi
