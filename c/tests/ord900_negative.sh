#!/bin/sh
# Negative gates for the ORD900 1.1 fixture and the opaque-mi-scv handler.
#
# Fixture cases copy the materialized raw tree, apply one mutation, rehash
# the mutated file into manifest.json (unless the case is about a stale
# manifest), and run the C binaries.  The unit cases are frozen Python
# expectations generated outside make by tests/ord900_units.py; stub_case
# executes one handler step and prints the state left after a trap.
#
# POSIX sh + standard tools only; no Python and no live recording-call
# oracle in this driver.

set -u

PPCRUN=
TRACECMP=
STUB_CASE=
REFERENCE=
WORK=
TIMEOUT=120
SELF_TEST=0

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --stub-case FILE" \
         "--reference DIR --work DIR [--timeout SECONDS] [--self-test]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --stub-case) STUB_CASE=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        --self-test) SELF_TEST=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$STUB_CASE" ] \
    && [ -n "$REFERENCE" ] && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "ord900-negative: FAIL: jq is required" >&2
    exit 1
}

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
UNIT="$ROOT/tests/golden/ord900-unit"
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
        echo "ord900-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "ord900-negative $label: FAIL: exit $rc, expected $expected"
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
        echo "ord900-negative $label: FAIL: $(tr '\n' ' ' <"$WORK/$label.needles")"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    echo "ord900-negative $label: OK"
}

unit() {
    name=$1
    case_file="$UNIT/cases/$name.json"
    expected_file="$UNIT/expected/$name.txt"
    cases=$((cases + 1))
    out="$WORK/unit-$name.out"
    err="$WORK/unit-$name.err"
    if command -v timeout >/dev/null 2>&1; then
        timeout "$TIMEOUT" "$STUB_CASE" "$case_file" >"$out" 2>"$err"
    else
        "$STUB_CASE" "$case_file" >"$out" 2>"$err"
    fi
    rc=$?
    if sanitizer "$out" || sanitizer "$err"; then
        failures=$((failures + 1))
        echo "ord900-negative unit-$name: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne 0 ]; then
        failures=$((failures + 1))
        echo "ord900-negative unit-$name: FAIL: exit $rc"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    if ! diff -u "$expected_file" "$out" >"$WORK/unit-$name.diff"; then
        failures=$((failures + 1))
        echo "ord900-negative unit-$name: FAIL: state differs"
        sed -n '1,8p' "$WORK/unit-$name.diff" | sed 's/^/  /'
        return
    fi
    echo "ord900-negative unit-$name: OK"
}

copy_fixture() {
    root="$WORK/$1"
    cp -R "$REFERENCE" "$root"
    printf '%s\n' "$root"
}

fix_manifest() {
    dir=$1
    name=$2
    sha=$(sha256sum "$dir/$name" | cut -d' ' -f1)
    size=$(wc -c < "$dir/$name" | tr -d ' ')
    jq -c --arg n "$name" --arg s "$sha" --argjson z "$size" \
        '(.files[] | select(.name == $n) | .sha256) = $s
         | (.files[] | select(.name == $n) | .size) = $z' \
        "$dir/manifest.json" >"$dir/manifest.tmp"
    mv "$dir/manifest.tmp" "$dir/manifest.json"
}

edit_recording() {
    root=$1
    filter=$2
    jq -c "$filter" "$root/recording.json" >"$root/recording.json.tmp"
    mv "$root/recording.json.tmp" "$root/recording.json"
    fix_manifest "$root" recording.json
}

edit_entry() {
    root=$1
    name=$2
    filter=$3
    jq -c "$filter" "$root/$name" >"$root/$name.tmp"
    mv "$root/$name.tmp" "$root/$name"
    fix_manifest "$root" "$name"
}

# ---- frozen handler units (no trace: the call event must still exist) ----
for case_file in "$UNIT"/cases/*.json; do
    unit "$(basename "$case_file" .json)"
done

# ---- fixture baselines --------------------------------------------------
run baseline 0 "return sentinel" -- \
    "$PPCRUN" --fixture "$REFERENCE" --entry PEP
run baseline-ord900 0 "return sentinel" -- \
    "$PPCRUN" --fixture "$REFERENCE" --entry ORD900

# ---- unsupported rule features -----------------------------------------
root=$(copy_fixture returns)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .returns) = {"kind":"register","reg":3,"size":8,"bytes":[]}'
run returns 1 \
    "recording: rule _QRNX_OPEN: returns.bytes must be an array of 8 byte(s)" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture record-buffers)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .record_buffers) = [{}]'
run record-buffers 1 \
    "recording: rule _QRNX_OPEN: record_buffers[0].pointer: expected a static offset" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- occurrence and input validation ------------------------------------
root=$(copy_fixture occurrence-missing)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .occurrences) |= del(.["ord900-PEP"])'
run occurrence-missing 1 \
    "_QRNX_OPEN: no exported input occurrence 0 for configuration ord900-PEP" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture occurrence-r3)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .occurrences["ord900-PEP"][0].registers[0].value.value) = "0x00000000002080a1"'
run occurrence-r3 1 "call inputs differ from the recording:" "r3 " -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture occurrence-window-mask)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .occurrences["ord900-PEP"][0].windows[0].unknown_offsets) = [0]'
run occurrence-window-mask 1 "window r3 unknown mask" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- response / skip / unknown mutations --------------------------------
root=$(copy_fixture response-byte)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .response[0].value.value) = "0x01"'
run response-byte 0 "" -- "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/response-byte.c.json"
run response-byte-trace 1 "first difference" -- \
    "$TRACECMP" "$REFERENCE/trace-PEP.json" "$WORK/response-byte.c.json"

root=$(copy_fixture skip-byte)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .skip_by_configuration["ord900-PEP"][0]) = {"reference_only":true,"space":"native-reference","type":"static-offset","value":"0x000000"}'
run skip-byte 0 "" -- "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/skip-byte.c.json"
run skip-byte-trace 1 "first difference" -- \
    "$TRACECMP" "$REFERENCE/trace-PEP.json" "$WORK/skip-byte.c.json"

root=$(copy_fixture unknown-range)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_CLOSE") | .unknown_by_configuration["ord900-PEP"][0].value) = "0x0002f0"'
run unknown-range 0 "" -- "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/unknown-range.c.json"
run unknown-range-trace 1 "first difference" -- \
    "$TRACECMP" "$REFERENCE/trace-PEP.json" "$WORK/unknown-range.c.json"

# ---- manifest and image integrity ---------------------------------------
root=$(copy_fixture manifest-tamper)
jq -c '.files |= map(if .name == "recording.json" then (.sha256 = ("0" * 64)) else . end)' \
    "$root/manifest.json" >"$root/manifest.tmp"
mv "$root/manifest.tmp" "$root/manifest.json"
run manifest-tamper 1 "sha256" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture image-tamper)
printf '\001' | dd of="$root/image-PEP.bin" bs=1 seek=100 conv=notrunc 2>/dev/null
fix_manifest "$root" image-PEP.bin
run image-tamper 1 "image-PEP.bin: sha256" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- driver self-tests ---------------------------------------------------
# A helper that dies by SIGKILL (never SIGSEGV) must be rejected, and a
# helper that prints sanitizer text and exits zero must also be rejected.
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
        *) echo "ord900-negative: bad self-test mode $mode" >&2; exit 2 ;;
    esac
    chmod +x "$fake"
    cases=$((cases + 1))
    if sh "$0" --ppcrun "$fake" --tracecmp "$TRACECMP" \
            --stub-case "$STUB_CASE" --reference "$REFERENCE" \
            --work "$WORK/self-$mode" --timeout 30 >"$WORK/self-$mode.out" \
            2>"$WORK/self-$mode.err"; then
        failures=$((failures + 1))
        echo "ord900-negative self-$mode: FAIL: driver accepted the substitute"
    else
        echo "ord900-negative self-$mode: OK (rejected)"
    fi
}

if [ "$SELF_TEST" -eq 1 ]; then
    self_test kill
    self_test sanitizer
fi

if [ "$failures" -ne 0 ]; then
    echo "ord900-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "ord900-negative: PASS ($cases cases)"
