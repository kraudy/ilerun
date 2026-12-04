#!/bin/sh
# Negative gates for task 121: structured returns and call-site rules.
#
# Every fixture case copies the materialized raw tree, applies one mutation,
# rehashes the mutated file into manifest.json, and runs the C binaries.  A
# case fails on a wrong exit status, a missing diagnostic, a timeout, a
# written trace after a load failure, or any sanitizer text.  The two PEP
# acceptance traces are replayed first so a load failure cannot pass as
# acceptance.
#
# POSIX sh + standard tools only; no Python driver.

set -u

PPCRUN=
TRACECMP=
REFERENCE_ROOT=
WORK=
TIMEOUT=240
SELF_TEST=0

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --reference-root DIR" \
         "--work DIR [--timeout SECONDS] [--self-test]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        --self-test) SELF_TEST=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$REFERENCE_ROOT" ] \
    && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "structured-rules-negative: FAIL: jq is required" >&2
    exit 1
}

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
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
        echo "structured-rules-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "structured-rules-negative $label: FAIL: exit $rc, expected $expected"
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
        echo "structured-rules-negative $label: FAIL: $(tr '\n' ' ' <"$WORK/$label.needles")"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    echo "structured-rules-negative $label: OK"
}

no_trace() {
    if [ -e "$2" ]; then
        failures=$((failures + 1))
        echo "structured-rules-negative $1: FAIL: wrote a trace after a load failure"
        return 1
    fi
    echo "structured-rules-negative $1: no trace, OK"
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

# A malformed return must fail before a trace exists; each helper names the
# rule so the diagnostic is specific.
bad_returns() {
    label=$1
    program=$2
    rule=$3
    value=$4
    needle=$5
    root=$(copy_fixture "$label" "$program")
    edit_recording "$root" \
        "(.rules[] | select(.id == \"$rule\") | .returns) = $value"
    run "$label" 1 "$needle" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-$label.json"
    no_trace "$label" "$WORK/trace-$label.json"
}

# ---- acceptance baselines ---------------------------------------------
run baseline-art201 1 \
    "trap: 0x47d8: selri r3,r7,0,xer41 reads r7" -- \
    "$PPCRUN" --fixture "$REFERENCE_ROOT/ART201" --entry PEP \
    --trace "$WORK/trace-art201.c.json"
run baseline-art201-cmp 0 "" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ART201/trace-PEP.json" \
    "$WORK/trace-art201.c.json"
run baseline-ord100 1 \
    "trap: 0xf720: cmpwi cr4,r10,100 reads r10" -- \
    "$PPCRUN" --fixture "$REFERENCE_ROOT/ORD100" --entry PEP \
    --trace "$WORK/trace-ord100.c.json"
run baseline-ord100-cmp 0 "" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ORD100/trace-PEP.json" \
    "$WORK/trace-ord100.c.json"

# ---- malformed return descriptors -------------------------------------
bad_returns returns-not-object ORD100 GETCUSNAME '[]' \
    "recording: rule GETCUSNAME: returns must be an object"
bad_returns returns-kind-missing ORD100 GETCUSNAME \
    '{"reg":null,"size":8,"bytes":[0]}' \
    "recording: rule GETCUSNAME: returns.kind is missing or not a string"
bad_returns returns-kind-unknown ORD100 GETCUSNAME \
    '{"kind":"bytes","reg":null,"size":8,"bytes":[0]}' \
    "recording: rule GETCUSNAME: returns.kind bytes is not buffer or register"
bad_returns returns-size-missing ORD100 GETCUSNAME \
    '{"kind":"buffer","reg":null,"bytes":[]}' \
    "recording: rule GETCUSNAME: returns.size is missing or not a number"
bad_returns returns-size-negative ORD100 GETCUSNAME \
    '{"kind":"buffer","reg":null,"size":-1,"bytes":[]}' \
    "recording: rule GETCUSNAME: returns.size -1 is negative"
bad_returns returns-size-wide ORD100 GETCUSNAME \
    '{"kind":"buffer","reg":null,"size":65537,"bytes":[]}' \
    "recording: rule GETCUSNAME: returns.size 65537 exceeds 65536"
bad_returns returns-register-wide ORD100 SLTCUSTOMER \
    '{"kind":"register","reg":3,"size":9,"bytes":[0,0,0,0,0,0,0,0,0]}' \
    "recording: rule SLTCUSTOMER: returns.size 9 exceeds 8 for a register return"
bad_returns returns-reg-missing ORD100 SLTCUSTOMER \
    '{"kind":"register","size":3,"bytes":[0,0,15]}' \
    "recording: rule SLTCUSTOMER: returns.reg is missing or not a number"
bad_returns returns-reg-wide ORD100 SLTCUSTOMER \
    '{"kind":"register","reg":32,"size":3,"bytes":[0,0,15]}' \
    "recording: rule SLTCUSTOMER: returns.reg 32 is not 0..31"
bad_returns returns-buffer-reg ORD100 GETCUSNAME \
    '{"kind":"buffer","reg":3,"size":30,"bytes":[]}' \
    "recording: rule GETCUSNAME: returns.reg must be null for a buffer return"
bad_returns returns-bytes-mismatch ORD100 GETCUSNAME \
    '{"kind":"buffer","reg":null,"size":30,"bytes":[]}' \
    "recording: rule GETCUSNAME: returns.bytes must be an array of 30 byte(s)"
bad_returns returns-byte-string ART201 GETARTDESC \
    '{"kind":"buffer","reg":null,"size":3,"bytes":["x",0,0]}' \
    "recording: rule GETARTDESC: returns.bytes[0] is not a byte or null"
bad_returns returns-byte-wide ART201 GETARTDESC \
    '{"kind":"buffer","reg":null,"size":3,"bytes":[256,0,0]}' \
    "recording: rule GETARTDESC: returns.bytes[0] is not a byte or null"

# ---- mode and rule-kind mismatches ------------------------------------
root=$(copy_fixture mode-unknown ART201)
edit_entry "$root" entry-PEP.json \
    '(.stubs[] | select(.kind == "recording-call") | .mode) = "bogus"'
run mode-unknown 1 "plan: stub _QRNX_WS_WRITE mode bogus is not supported" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-mode-unknown.json"
no_trace mode-unknown "$WORK/trace-mode-unknown.json"

root=$(copy_fixture mode-missing ART201)
edit_entry "$root" entry-PEP.json \
    '(.stubs[] | select(.kind == "recording-call") | .mode) = null'
run mode-missing 1 \
    "plan: stub _QRNX_WS_WRITE mode (missing) is not supported" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-mode-missing.json"
no_trace mode-missing "$WORK/trace-mode-missing.json"

root=$(copy_fixture mode-site-import-rule ORD100)
edit_entry "$root" entry-PEP.json \
    '(.stubs[] | select(.rule == "GETCUSNAME") | .mode) = "site"'
run mode-site-import-rule 1 \
    "does not match rule GETCUSNAME kind import" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-mode-site-import.json"
no_trace mode-site-import-rule "$WORK/trace-mode-site-import.json"

root=$(copy_fixture mode-import-site-rule ART201)
edit_entry "$root" entry-PEP.json \
    '(.stubs[] | select(.rule == "_QRNX_WS_WRITE@0x58dc") | .mode) = "import"'
run mode-import-site-rule 1 \
    "does not match rule _QRNX_WS_WRITE@0x58dc kind call-site" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-mode-import-site.json"
no_trace mode-import-site-rule "$WORK/trace-mode-import-site.json"

root=$(copy_fixture rule-kind-unknown ART201)
edit_recording "$root" \
    '(.rules[] | select(.id == "GETARTDESC") | .kind) = "bogus"'
run rule-kind-unknown 1 \
    "recording: rule GETARTDESC has unsupported kind bogus" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-rule-kind-unknown.json"
no_trace rule-kind-unknown "$WORK/trace-rule-kind-unknown.json"

# ---- malformed record-buffer descriptors ------------------------------
root=$(copy_fixture record-buffers ART201)
edit_recording "$root" \
    '(.rules[] | select(.id == "GETARTDESC") | .record_buffers) = [{}]'
run record-buffers 1 \
    "recording: rule GETARTDESC: record_buffers[0].pointer: expected a static offset" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-record-buffers.json"
no_trace record-buffers "$WORK/trace-record-buffers.json"

# ---- exact trace rows: fault and call events --------------------------
jq 'del(.steps[-1].fault)' \
    "$REFERENCE_ROOT/ART201/trace-PEP.json" >"$WORK/trace-dropped.json"
run dropped-fault 1 "missing field at \$/steps" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ART201/trace-PEP.json" \
    "$WORK/trace-dropped.json"
jq '.steps[-1].fault.reason = "trap: wrong reason"' \
    "$REFERENCE_ROOT/ART201/trace-PEP.json" >"$WORK/trace-reason.json"
run wrong-fault-reason 1 "value differs at \$/steps" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ART201/trace-PEP.json" \
    "$WORK/trace-reason.json"
jq '(.steps[] | select(.effects.calls_added[0]) | .effects.calls_added[0].name) = "WRONG"' \
    "$REFERENCE_ROOT/ART201/trace-PEP.json" >"$WORK/trace-call.json"
run wrong-call-event 1 "value differs at \$/steps" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ART201/trace-PEP.json" \
    "$WORK/trace-call.json"
jq '(.steps[] | select(.effects.calls_added[0]) | .effects.applied_bytes) = 9999' \
    "$REFERENCE_ROOT/ORD100/trace-PEP.json" >"$WORK/trace-applied.json"
run wrong-applied-bytes 1 "first difference at \$/steps" "applied_bytes" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ORD100/trace-PEP.json" \
    "$WORK/trace-applied.json"

# ---- driver self-tests -------------------------------------------------
self_test() {
    mode=$1
    fake="$WORK/fake-$mode"
    case "$mode" in
        kill)
            printf '#!/bin/sh\nkill -KILL $$\n' >"$fake"
            ;;
        sanitizer)
            printf '#!/bin/sh\necho "LeakSanitizer: planted leak" >&2\nexit 1\n' >"$fake"
            ;;
        *) echo "structured-rules-negative: bad self-test mode $mode" >&2; exit 2 ;;
    esac
    chmod +x "$fake"
    cases=$((cases + 1))
    if sh "$0" --ppcrun "$fake" --tracecmp "$TRACECMP" \
            --reference-root "$REFERENCE_ROOT" \
            --work "$WORK/self-$mode" --timeout 30 \
            >"$WORK/self-$mode.out" 2>"$WORK/self-$mode.err"; then
        failures=$((failures + 1))
        echo "structured-rules-negative self-$mode: FAIL: accepted the substitute"
    else
        echo "structured-rules-negative self-$mode: OK (rejected)"
    fi
}

if [ "$SELF_TEST" -eq 1 ]; then
    self_test kill
    self_test sanitizer
fi

if [ "$failures" -ne 0 ]; then
    echo "structured-rules-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "structured-rules-negative: PASS ($cases cases)"
