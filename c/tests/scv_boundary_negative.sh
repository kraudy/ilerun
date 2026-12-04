#!/bin/sh
# Negative and frozen-unit gates for task 109: the terminal fault row and the
# unknown-result-scv fallback message.
#
# Fixture cases use the materialized ORD100C family and a mutated ORD900
# recording for the check-failure path.  Unit cases are the frozen Python
# traces under tests/golden/fault-trace/; trace_fault runs the C writer and
# cmp proves the canonical JSON bytes are identical.
#
# POSIX sh + standard tools only; no Python driver.

set -u

PPCRUN=
TRACECMP=
TRACE_FAULT=
SCV_ROOT=
CHECK_REFERENCE=
GOLDEN=
WORK=
TIMEOUT=240
SELF_TEST=0
UNITS_ONLY=0

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --trace-fault FILE" \
         "--scv-root DIR --check-reference DIR --golden DIR --work DIR" \
         "[--timeout SECONDS] [--self-test] [--units-only]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --trace-fault) TRACE_FAULT=$2; shift 2 ;;
        --scv-root) SCV_ROOT=$2; shift 2 ;;
        --check-reference) CHECK_REFERENCE=$2; shift 2 ;;
        --golden) GOLDEN=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        --self-test) SELF_TEST=1; shift ;;
        --units-only) UNITS_ONLY=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$TRACE_FAULT" ] \
    && [ -n "$SCV_ROOT" ] && [ -n "$GOLDEN" ] && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "scv-boundary-negative: FAIL: jq is required" >&2
    exit 1
}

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
        echo "scv-boundary-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "scv-boundary-negative $label: FAIL: exit $rc, expected $expected"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    printf '%s\n' "$needles" | while IFS= read -r needle; do
        [ -n "$needle" ] || continue
        case "$needle" in
            !*)
                text=${needle#!}
                if grep -F "$text" "$out" "$err" >/dev/null 2>&1; then
                    echo "PRESENT:$text"
                fi
                ;;
            *)
                if ! grep -F "$needle" "$out" "$err" >/dev/null 2>&1; then
                    echo "MISSING:$needle"
                fi
                ;;
        esac
    done >"$WORK/$label.needles"
    if [ -s "$WORK/$label.needles" ]; then
        failures=$((failures + 1))
        echo "scv-boundary-negative $label: FAIL: $(tr '\n' ' ' <"$WORK/$label.needles")"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    echo "scv-boundary-negative $label: OK"
}

no_trace() {
    if [ -e "$2" ]; then
        failures=$((failures + 1))
        echo "scv-boundary-negative $1: FAIL: wrote a trace after a non-fault stop"
        return 1
    fi
    echo "scv-boundary-negative $1: no trace, OK"
}

copy_fixture() {
    root="$WORK/$1"
    cp -R "$2" "$root"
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

# ---- frozen terminal-fault units ---------------------------------------
# The C table is the exact inventory.  Never discover cases from the golden
# directory: a missing golden must fail, not silently shrink coverage.
"$TRACE_FAULT" --list | cut -f1 >"$WORK/unit-names"
unit_cases=0
while IFS= read -r name; do
    [ -n "$name" ] || continue
    unit_cases=$((unit_cases + 1))
    expected="$GOLDEN/$name.json"
    actual="$WORK/unit-$name.json"
    cases=$((cases + 1))
    if [ ! -f "$expected" ]; then
        failures=$((failures + 1))
        echo "scv-boundary-negative unit-$name: FAIL: missing golden $expected"
        continue
    fi
    if command -v timeout >/dev/null 2>&1; then
        timeout "$TIMEOUT" "$TRACE_FAULT" "$name" "$actual" \
            >"$WORK/unit-$name.out" 2>"$WORK/unit-$name.err"
    else
        "$TRACE_FAULT" "$name" "$actual" \
            >"$WORK/unit-$name.out" 2>"$WORK/unit-$name.err"
    fi
    rc=$?
    if sanitizer "$WORK/unit-$name.out" || sanitizer "$WORK/unit-$name.err"; then
        failures=$((failures + 1))
        echo "scv-boundary-negative unit-$name: FAIL: sanitizer output"
        continue
    fi
    if [ "$rc" -ne 0 ]; then
        failures=$((failures + 1))
        echo "scv-boundary-negative unit-$name: FAIL: exit $rc"
        sed -n '1,4p' "$WORK/unit-$name.err" | sed 's/^/  /'
        continue
    fi
    if ! cmp -s "$expected" "$actual"; then
        failures=$((failures + 1))
        echo "scv-boundary-negative unit-$name: FAIL: canonical bytes differ"
        continue
    fi
    echo "scv-boundary-negative unit-$name: OK"
done <"$WORK/unit-names"
if [ "$unit_cases" -ne 8 ]; then
    failures=$((failures + 1))
    echo "scv-boundary-negative: FAIL: $unit_cases unit names, expected 8"
fi
if [ "$(ls "$GOLDEN"/*.json | wc -l)" -ne 8 ]; then
    failures=$((failures + 1))
    echo "scv-boundary-negative: FAIL: golden directory is not the exact 8 units"
fi

if [ "$UNITS_ONLY" -eq 0 ]; then
    # ---- baseline traces and their pinned fault rows -------------------
    for program in ORD100C ORD100C2 ORD500C; do
        ref="$SCV_ROOT/$program"
        run "baseline-$program-PEP" 1 "system call scv word 0x440000E1" -- \
            "$PPCRUN" --fixture "$ref" --entry PEP
        run "baseline-$program-PEP-trace" 1 "system call scv word 0x440000E1" -- \
            "$PPCRUN" --fixture "$ref" --entry PEP \
            --trace "$WORK/trace-$program-PEP.c.json"
        run "baseline-$program-PEP-cmp" 0 "" -- \
            "$TRACECMP" "$ref/trace-PEP.json" \
            "$WORK/trace-$program-PEP.c.json"
    done
    run "baseline-ORD100C-ord100c" 1 "system call scv word 0x440000E1" -- \
        "$PPCRUN" --fixture "$SCV_ROOT/ORD100C" --entry ORD100C \
        --trace "$WORK/trace-ORD100C-ord100c.c.json"
    run "baseline-ORD100C-ord100c-cmp" 0 "" -- \
        "$TRACECMP" "$SCV_ROOT/ORD100C/trace-ORD100C.json" \
        "$WORK/trace-ORD100C-ord100c.c.json"

    # ---- the descriptor word, not mutable image bytes, decides ---------
    # The image at 0x2d60 still holds 0x440000E1; only the captured
    # descriptor word changes.  The message must follow the descriptor.
    root=$(copy_fixture scv-descriptor-generic "$SCV_ROOT/ORD100C")
    jq -c '.stubs |= map(if .site.value == "0x0000000000002d60"
        then .word.value = "0x44000141" else . end)' \
        "$root/entry-PEP.json" >"$root/entry-PEP.tmp"
    mv "$root/entry-PEP.tmp" "$root/entry-PEP.json"
    fix_manifest "$root" entry-PEP.json
    run scv-descriptor-generic 1 "system call scv r10=" \
        "!system call scv word" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-scv-descriptor-generic.json"

    # A descriptor without word.value falls back to the r10 form even though
    # the image still holds the word-encoded scv.
    root=$(copy_fixture scv-word-absent "$SCV_ROOT/ORD100C")
    jq -c '.stubs |= map(if .site.value == "0x0000000000002d60"
        then del(.word) else . end)' \
        "$root/entry-PEP.json" >"$root/entry-PEP.tmp"
    mv "$root/entry-PEP.tmp" "$root/entry-PEP.json"
    fix_manifest "$root" entry-PEP.json
    run scv-word-absent 1 "system call scv r10=" \
        "!system call scv word" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-scv-word-absent.json"

    # ---- a dropped or wrong fault object must be rejected --------------
    jq 'del(.steps[-1].fault)' \
        "$SCV_ROOT/ORD100C/trace-PEP.json" >"$WORK/trace-dropped.json"
    run dropped-fault 1 "missing field at \$/steps" -- \
        "$TRACECMP" "$SCV_ROOT/ORD100C/trace-PEP.json" \
        "$WORK/trace-dropped.json"
    jq '.steps[-1].fault.type = "exception"' \
        "$SCV_ROOT/ORD100C/trace-PEP.json" >"$WORK/trace-wrong-type.json"
    run wrong-fault-type 1 "value differs at \$/steps" -- \
        "$TRACECMP" "$SCV_ROOT/ORD100C/trace-PEP.json" \
        "$WORK/trace-wrong-type.json"
    jq '.steps[-1].fault.reason = "system call scv r10=1"' \
        "$SCV_ROOT/ORD100C/trace-PEP.json" >"$WORK/trace-wrong-reason.json"
    run wrong-fault-reason 1 "value differs at \$/steps" -- \
        "$TRACECMP" "$SCV_ROOT/ORD100C/trace-PEP.json" \
        "$WORK/trace-wrong-reason.json"

    # ---- load failure: no fault row, no trace file ---------------------
    mkdir -p "$WORK/empty-fixture"
    run load-failure 1 "manifest.json" -- \
        "$PPCRUN" --fixture "$WORK/empty-fixture" --entry PEP \
        --trace "$WORK/trace-load-failure.json"
    no_trace load-failure "$WORK/trace-load-failure.json"

    # ---- check failure (prepare rejects a rule): no fault row ----------
    root=$(copy_fixture check-failure "$CHECK_REFERENCE")
    jq -c '(.rules[] | select(.id == "_QRNX_OPEN") | .returns) =
           {"kind":"register","reg":3,"size":8,"bytes":[]}' \
        "$root/recording.json" >"$root/recording.tmp"
    mv "$root/recording.tmp" "$root/recording.json"
    fix_manifest "$root" recording.json
    run check-failure 1 \
        "recording: rule _QRNX_OPEN: returns.bytes must be an array of 8 byte(s)" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-check-failure.json"
    no_trace check-failure "$WORK/trace-check-failure.json"

    # ---- manifest integrity -------------------------------------------
    root=$(copy_fixture manifest-tamper "$SCV_ROOT/ORD100C")
    jq -c '.files |= map(if .name == "recording.json"
        then (.sha256 = ("0" * 64)) else . end)' \
        "$root/manifest.json" >"$root/manifest.tmp"
    mv "$root/manifest.tmp" "$root/manifest.json"
    run manifest-tamper 1 "sha256" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-manifest-tamper.json"
    no_trace manifest-tamper "$WORK/trace-manifest-tamper.json"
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
        *) echo "scv-boundary-negative: bad self-test mode $mode" >&2; exit 2 ;;
    esac
    chmod +x "$fake"
    cases=$((cases + 1))
    if sh "$0" --ppcrun "$PPCRUN" --tracecmp "$TRACECMP" \
            --trace-fault "$fake" --scv-root "$SCV_ROOT" \
            --check-reference "$CHECK_REFERENCE" --golden "$GOLDEN" \
            --work "$WORK/self-$mode" --timeout 30 --units-only \
            >"$WORK/self-$mode.out" 2>"$WORK/self-$mode.err"; then
        failures=$((failures + 1))
        echo "scv-boundary-negative self-$mode: FAIL: accepted the substitute"
    else
        echo "scv-boundary-negative self-$mode: OK (rejected)"
    fi
}

if [ "$SELF_TEST" -eq 1 ]; then
    self_test kill
    self_test sanitizer
fi

if [ "$failures" -ne 0 ]; then
    echo "scv-boundary-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "scv-boundary-negative: PASS ($cases cases)"
