#!/bin/sh
# Negative gates for task 110: boundary-helper, opaque-file-call and P1.
#
# Every fixture case copies the materialized raw tree, applies one mutation,
# rehashes the mutated file into manifest.json, and runs the C binaries.  A
# case fails on a wrong exit status, a missing diagnostic, a timeout, or any
# sanitizer text.  Frozen handler units run first.
#
# POSIX sh + standard tools only; no Python driver.

set -u

PPCRUN=
TRACECMP=
STUB_KINDS=
REFERENCE_ROOT=
WORK=
TIMEOUT=240
SELF_TEST=0
UNITS_ONLY=0

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --stub-kinds FILE" \
         "--reference-root DIR --work DIR [--timeout SECONDS]" \
         "[--self-test] [--units-only]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --stub-kinds) STUB_KINDS=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        --self-test) SELF_TEST=1; shift ;;
        --units-only) UNITS_ONLY=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$STUB_KINDS" ] \
    && [ -n "$REFERENCE_ROOT" ] && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "stub-kinds-negative: FAIL: jq is required" >&2
    exit 1
}

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
GOLDEN="$ROOT/tests/golden/stub-kinds"
rm -rf "$WORK"
mkdir -p "$WORK"

cases=0
failures=0

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

run() {
    label=$1
    expected=$2
    shift 2
    needles=""
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do
        needles="$needles
$1"
        shift
    done
    if [ $# -gt 0 ]; then
        shift
    fi
    cases=$((cases + 1))
    out="$WORK/$label.out"
    err="$WORK/$label.err"
    if command -v timeout >/dev/null 2>&1; then
        timeout "$TIMEOUT" "$@" >"$out" 2>"$err"
    else
        "$@" >"$out" 2>"$err"
    fi
    rc=$?
    if sanitizer "$out" || sanitizer "$err"; then
        failures=$((failures + 1))
        echo "stub-kinds-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "stub-kinds-negative $label: FAIL: exit $rc, expected $expected"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    printf '%s\n' "$needles" | while IFS= read -r needle; do
        [ -n "$needle" ] || continue
        if ! grep -F "$needle" "$out" "$err" >/dev/null 2>&1; then
            echo "MISSING:$needle"
        fi
    done >"$WORK/$label.needles"
    if [ -s "$WORK/$label.needles" ]; then
        failures=$((failures + 1))
        echo "stub-kinds-negative $label: FAIL: $(tr '\n' ' ' <"$WORK/$label.needles")"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    echo "stub-kinds-negative $label: OK"
}

no_trace() {
    if [ -e "$2" ]; then
        failures=$((failures + 1))
        echo "stub-kinds-negative $1: FAIL: wrote a trace after a load failure"
        return 1
    fi
    echo "stub-kinds-negative $1: no trace, OK"
}

copy_fixture() {
    root="$WORK/$1"
    cp -R "$REFERENCE_ROOT/$2" "$root"
    printf '%s\n' "$root"
}

fix_manifest() {
    dir=$1
    name=$2
    sha=$(sha256sum "$dir/$name" | cut -d' ' -f1)
    size=$(wc -c <"$dir/$name" | tr -d ' ')
    jq -c --arg n "$name" --arg s "$sha" --argjson z "$size" \
        '(.files[] | select(.name == $n) | .sha256) = $s
         | (.files[] | select(.name == $n) | .size) = $z' \
        "$dir/manifest.json" >"$dir/manifest.tmp"
    mv "$dir/manifest.tmp" "$dir/manifest.json"
}

edit_entry() {
    root=$1
    name=$2
    filter=$3
    jq -c "$filter" "$root/$name" >"$root/$name.tmp"
    mv "$root/$name.tmp" "$root/$name"
    fix_manifest "$root" "$name"
}

edit_recording() {
    root=$1
    filter=$2
    jq -c "$filter" "$root/recording.json" >"$root/recording.json.tmp"
    mv "$root/recording.json.tmp" "$root/recording.json"
    fix_manifest "$root" recording.json
}

# ---- frozen handler and field-table units ------------------------------
# The harness table is the inventory: every listed name must have a golden,
# and the golden directory may not contain extras.
"$STUB_KINDS" --list >"$WORK/unit-cases" 2>"$WORK/unit-cases.err"
cases=$((cases + 1))
if [ "$(wc -l <"$WORK/unit-cases" | tr -d ' ')" -ne 19 ]; then
    failures=$((failures + 1))
    echo "stub-kinds-negative unit-inventory: FAIL: $(wc -l <"$WORK/unit-cases") cases"
elif [ "$(ls "$GOLDEN"/*.json | wc -l | tr -d ' ')" -ne 19 ]; then
    failures=$((failures + 1))
    echo "stub-kinds-negative unit-inventory: FAIL: golden count differs"
else
    echo "stub-kinds-negative unit-inventory: OK"
fi
while IFS= read -r name; do
    golden="$GOLDEN/$name.json"
    actual="$WORK/unit-$name.json"
    cases=$((cases + 1))
    if [ ! -f "$golden" ]; then
        failures=$((failures + 1))
        echo "stub-kinds-negative unit-$name: FAIL: missing $golden"
        continue
    fi
    if command -v timeout >/dev/null 2>&1; then
        timeout "$TIMEOUT" "$STUB_KINDS" "$name" "$actual" \
            >"$WORK/unit-$name.out" 2>"$WORK/unit-$name.err"
    else
        "$STUB_KINDS" "$name" "$actual" \
            >"$WORK/unit-$name.out" 2>"$WORK/unit-$name.err"
    fi
    rc=$?
    if sanitizer "$WORK/unit-$name.out" || sanitizer "$WORK/unit-$name.err"; then
        failures=$((failures + 1))
        echo "stub-kinds-negative unit-$name: FAIL: sanitizer output"
        continue
    fi
    if [ "$rc" -ne 0 ]; then
        failures=$((failures + 1))
        echo "stub-kinds-negative unit-$name: FAIL: exit $rc"
        sed -n '1,4p' "$WORK/unit-$name.err" | sed 's/^/  /'
        continue
    fi
    if ! cmp -s "$golden" "$actual"; then
        failures=$((failures + 1))
        echo "stub-kinds-negative unit-$name: FAIL: canonical bytes differ"
        continue
    fi
    echo "stub-kinds-negative unit-$name: OK"
done <"$WORK/unit-cases"
cases=$((cases + 1))
"$STUB_KINDS" field-table "$WORK/fields.out" \
    >"$WORK/fields.txt" 2>"$WORK/fields.err"
if ! cmp -s "$GOLDEN/fields-field-table.txt" "$WORK/fields.txt"; then
    failures=$((failures + 1))
    echo "stub-kinds-negative fields: FAIL: canonical bytes differ"
else
    echo "stub-kinds-negative fields: OK"
fi
run field-table-bad 1 "program_field_sizes must be an array" -- \
    "$STUB_KINDS" field-table-bad "$WORK/fields-bad.out"

if [ "$UNITS_ONLY" -eq 0 ]; then
    # ---- baselines ------------------------------------------------------
    run baseline-art801 1 "system helper bla 0x4B800833" -- \
        "$PPCRUN" --fixture "$REFERENCE_ROOT/ART801" --entry PEP \
        --trace "$WORK/trace-art801.c.json"
    run baseline-art801-cmp 0 "" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART801/trace-PEP.json" \
        "$WORK/trace-art801.c.json"
    run baseline-art202 1 "runtime import _QRNX_GET_CURRUSER" -- \
        "$PPCRUN" --fixture "$REFERENCE_ROOT/ART202" --entry PEP \
        --trace "$WORK/trace-art202.c.json"
    run baseline-art202-cmp 0 "" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART202/trace-PEP.json" \
        "$WORK/trace-art202.c.json"

    # ---- boundary-helper parser ----------------------------------------
    root=$(copy_fixture boundary-helper-no-word ART801)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.kind == "boundary-helper")) |= del(.word)'
    run boundary-helper-no-word 1 "has no word" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-bh-no-word.json"
    no_trace boundary-helper-no-word "$WORK/trace-bh-no-word.json"

    root=$(copy_fixture boundary-helper-bad-word ART801)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.kind == "boundary-helper") | .word.value) = "zz"'
    run boundary-helper-bad-word 1 "plan: bad word at" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-bh-bad-word.json"
    no_trace boundary-helper-bad-word "$WORK/trace-bh-bad-word.json"

    root=$(copy_fixture helper-no-word ADDART)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.kind == "unknown-result-helper")) |= del(.word)'
    run helper-no-word 1 "has no word" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-helper-no-word.json"
    no_trace helper-no-word "$WORK/trace-helper-no-word.json"

    root=$(copy_fixture boundary-helper-wide ART801)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.kind == "boundary-helper") | .word.value) = "0x100000001"'
    run boundary-helper-wide 1 "plan: bad word at" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-bh-wide.json"
    no_trace boundary-helper-wide "$WORK/trace-bh-wide.json"

    # ---- program_field_sizes parser ------------------------------------
    root=$(copy_fixture field-sizes-not-array ART202)
    edit_recording "$root" '.program_field_sizes = {}'
    run field-sizes-not-array 1 \
        "recording: program_field_sizes must be an array" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-field-not-array.json"
    no_trace field-sizes-not-array "$WORK/trace-field-not-array.json"

    root=$(copy_fixture field-size-negative ART202)
    edit_recording "$root" '.program_field_sizes[0].size = -1'
    run field-size-negative 1 "program field size is negative" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-field-negative.json"
    no_trace field-size-negative "$WORK/trace-field-negative.json"

    root=$(copy_fixture field-sizes-null ART202)
    edit_recording "$root" '.program_field_sizes = null'
    run field-sizes-null 1 \
        "recording: program_field_sizes must be an array" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-field-null.json"
    no_trace field-sizes-null "$WORK/trace-field-null.json"

    # ---- terminal fault object must be present and exact ---------------
    jq 'del(.steps[-1].fault)' \
        "$REFERENCE_ROOT/ART801/trace-PEP.json" >"$WORK/trace-dropped.json"
    run dropped-fault 1 "missing field at \$/steps" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART801/trace-PEP.json" \
        "$WORK/trace-dropped.json"
    jq '.steps[-1].fault.reason = "system helper bla 0x00000000"' \
        "$REFERENCE_ROOT/ART801/trace-PEP.json" >"$WORK/trace-wrong.json"
    run wrong-boundary-text 1 "value differs at \$/steps" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART801/trace-PEP.json" \
        "$WORK/trace-wrong.json"
fi

# ---- driver self-tests -------------------------------------------------
self_test() {
    mode=$1
    fake="$WORK/fake-$mode"
    case "$mode" in
        kill)
            printf '#!/bin/sh\nkill -KILL $$\n' >"$fake"
            ;;
        sanitizer)
            printf '#!/bin/sh\necho "LeakSanitizer: planted leak" >&2\nexit 0\n' >"$fake"
            ;;
        *) echo "stub-kinds-negative: bad self-test mode $mode" >&2; exit 2 ;;
    esac
    chmod +x "$fake"
    cases=$((cases + 1))
    if sh "$0" --ppcrun "$PPCRUN" --tracecmp "$TRACECMP" \
            --stub-kinds "$fake" --reference-root "$REFERENCE_ROOT" \
            --work "$WORK/self-$mode" --timeout 30 --units-only \
            >"$WORK/self-$mode.out" 2>"$WORK/self-$mode.err"; then
        failures=$((failures + 1))
        echo "stub-kinds-negative self-$mode: FAIL: accepted the substitute"
    else
        echo "stub-kinds-negative self-$mode: OK (rejected)"
    fi
}

if [ "$SELF_TEST" -eq 1 ]; then
    self_test kill
    self_test sanitizer
fi

if [ "$failures" -ne 0 ]; then
    echo "stub-kinds-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "stub-kinds-negative: PASS ($cases cases)"
