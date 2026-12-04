#!/bin/sh
# Negative gates for the LOG100 1.1 fixture path.
#
# Every case copies the materialized raw fixture into a scratch tree, applies
# one mutation, rehashes the mutated file into manifest.json (unless the case
# is about a stale manifest), and runs the C binaries.  A case fails on a
# wrong exit status, a missing diagnostic, a timeout, or any sanitizer text.
#
# POSIX sh + standard tools only; no Python driver.

set -u

PPCRUN=
TRACECMP=
REFERENCE=
WORK=
TIMEOUT=120

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --reference DIR" \
         "--work DIR [--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$REFERENCE" ] \
    && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "log100-negative: FAIL: jq is required" >&2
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

# run LABEL EXPECTED_EXIT NEEDLE... -- COMMAND...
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
        echo "log100-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "log100-negative $label: FAIL: exit $rc, expected $expected"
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
        echo "log100-negative $label: FAIL: $(tr '\n' ' ' <"$WORK/$label.needles")"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    echo "log100-negative $label: OK"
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

# edit RECORDING|ENTRY ROOT JQ-FILTER
edit() {
    kind=$1
    root=$2
    filter=$3
    case "$kind" in
        recording) name=recording.json ;;
        entry) name=entry-PEP.json ;;
        *) echo "log100-negative: bad edit target $kind" >&2; exit 1 ;;
    esac
    jq -c "$filter" "$root/$name" >"$root/$name.tmp"
    mv "$root/$name.tmp" "$root/$name"
    fix_manifest "$root" "$name"
}

# A clean baseline proves the fixture tree copied into the scratch area is
# accepted before any mutation.
run baseline 0 "return sentinel" -- \
    "$PPCRUN" --fixture "$REFERENCE" --entry PEP
run baseline-log100 0 "return sentinel" -- \
    "$PPCRUN" --fixture "$REFERENCE" --entry LOG100

# ---- rule-array shape ---------------------------------------------------
for shape in missing null object string; do
    root=$(copy_fixture "rules-$shape")
    case "$shape" in
        missing) filter='del(.rules)' ;;
        null) filter='.rules = null' ;;
        object) filter='.rules = {}' ;;
        string) filter='.rules = "rules"' ;;
    esac
    edit recording "$root" "$filter"
    run "rules-$shape" 1 "recording: 1.1 rules must be an array" -- \
        "$PPCRUN" --fixture "$root" --entry PEP
done

# ---- unsupported rule features -----------------------------------------
root=$(copy_fixture returns)
edit recording "$root" \
    '.rules[0].returns = {"kind":"register","reg":3,"size":8,"bytes":[]}'
run returns 1 "recording: rule _QRNX_CLOSE: returns.bytes must be an array of 8 byte(s)" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture record-buffers)
edit recording "$root" '.rules[0].record_buffers = [{}]'
run record-buffers 1 \
    "recording: rule _QRNX_CLOSE: record_buffers[0].pointer: expected a static offset" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture call-site)
edit recording "$root" '.rules[0].kind = "call-site"'
run call-site 1 \
    "does not match rule _QRNX_CLOSE kind call-site" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture stub-site)
edit entry "$root" \
    '(.stubs[] | select(.kind == "recording-call") | .mode) = "site"'
run stub-site 1 \
    "does not match rule _QRNX_CLOSE kind import" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- malformed 1.1 field types -----------------------------------------
for shape in object null string; do
    root=$(copy_fixture "response-$shape")
    case "$shape" in
        object) value='{}' ;;
        null) value='null' ;;
        string) value='"bytes"' ;;
    esac
    edit recording "$root" ".rules[0].response = $value"
    run "response-$shape" 1 \
        "recording: rule _QRNX_CLOSE: response must be an array" -- \
        "$PPCRUN" --fixture "$root" --entry PEP
done

root=$(copy_fixture record-buffers-object)
edit recording "$root" '.rules[0].record_buffers = {}'
run record-buffers-object 1 \
    "recording: rule _QRNX_CLOSE: record_buffers must be an array" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture occurrences-string)
edit recording "$root" '.rules[0].occurrences = "occurrence"'
run occurrences-string 1 \
    "recording: rule _QRNX_CLOSE: occurrences must be an object" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture occurrences-object)
edit recording "$root" '.rules[0].occurrences["log100-PEP"] = {}'
run occurrences-object 1 \
    "recording: rule _QRNX_CLOSE: occurrences[log100-PEP] must be an array" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture skip-string)
edit recording "$root" \
    '.rules[0].skip_by_configuration["log100-PEP"] = "offsets"'
run skip-string 1 \
    "recording: rule _QRNX_CLOSE: skip_by_configuration[log100-PEP] must be an array" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture unknown-string)
edit recording "$root" '.rules[0].unknown_by_configuration = "offsets"'
run unknown-string 1 \
    "recording: rule _QRNX_CLOSE: unknown_by_configuration must be an object" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture payload-skip-object)
edit recording "$root" '.rules[0].payload_skip = {}'
run payload-skip-object 1 \
    "recording: rule _QRNX_CLOSE: payload_skip must be an array" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- occurrences --------------------------------------------------------
root=$(copy_fixture occurrence-missing)
edit recording "$root" 'del(.rules[0].occurrences["log100-PEP"])'
run occurrence-missing 1 \
    "_QRNX_CLOSE: no exported input occurrence 0 for configuration log100-PEP" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture occurrence-exhausted)
edit recording "$root" '.rules[0].occurrences["log100-PEP"] = []'
run occurrence-exhausted 1 \
    "_QRNX_CLOSE: no exported input occurrence 0 for configuration log100-PEP" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture unconsumed)
edit recording "$root" \
    '.rules += [(.rules[0] | .id = "never" | .key.name = "never")]'
run unconsumed 1 \
    "PEP: rule never executed 0 times, 1 inputs exported for log100-PEP" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture wrong-configuration)
edit recording "$root" \
    '(.configurations[] | select(.entry == "PEP") | .id) = "log100-NOPE"'
run wrong-configuration 1 \
    "recording: configuration log100-NOPE does not match plan config log100-PEP" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- input mismatches ---------------------------------------------------
root=$(copy_fixture mismatch-site)
edit recording "$root" \
    '.rules[0].occurrences["log100-PEP"][0].site.value = "0x0000000000150051"'
run mismatch-site 1 "site " -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture mismatch-lr)
edit recording "$root" \
    '.rules[0].occurrences["log100-PEP"][0].lr.value = "0x0000000000004df1"'
run mismatch-lr 1 "lr " -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture mismatch-register)
edit recording "$root" \
    '.rules[0].occurrences["log100-PEP"][0].registers[0].value.value = "0x00000000002081b1"'
run mismatch-register 1 "r3 " -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture mismatch-window)
edit recording "$root" \
    '.rules[0].occurrences["log100-PEP"][0].windows[2].bytes = "01" + (.rules[0].occurrences["log100-PEP"][0].windows[2].bytes[2:])'
run mismatch-window 1 "window r5 byte +0x0" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- response / unknown bounds -----------------------------------------
root=$(copy_fixture bounds-response)
edit recording "$root" \
    '.rules[0].response += [{"static_offset":{"reference_only":true,"space":"native-reference","type":"static-offset","value":"0x800000"},"value":{"type":"byte","value":"0x11"}}]'
run bounds-response 1 "memory access out of range: 0x809200+1" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

root=$(copy_fixture bounds-unknown)
edit recording "$root" \
    '.rules[0].unknown_by_configuration["log100-PEP"] += [{"reference_only":true,"space":"native-reference","type":"static-offset","value":"0x800000"}]'
run bounds-unknown 1 "memory access out of range: 0x809200+1" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# A skip entry only masks a response byte; an out-of-range skip is therefore
# inert, exactly as in the Python rule (it never writes and never marks).
root=$(copy_fixture skip-outside)
edit recording "$root" \
    '.rules[0].skip_by_configuration["log100-PEP"] += [{"reference_only":true,"space":"native-reference","type":"static-offset","value":"0x800000"}]'
run skip-outside 0 "return sentinel" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

# ---- trace and manifest integrity ---------------------------------------
trace_root=$(copy_fixture trace-source)
run trace-baseline-generate 0 "return sentinel" -- \
    "$PPCRUN" --fixture "$trace_root" --entry PEP \
    --trace "$WORK/valid-trace.json"
run trace-baseline 0 "byte-identical" -- \
    "$TRACECMP" "$trace_root/trace-PEP.json" "$WORK/valid-trace.json"

root=$(copy_fixture trace-semantic)
cp "$WORK/valid-trace.json" "$root/trace-PEP.json"
fix_manifest "$root" trace-PEP.json
jq -c '.steps[10].index = 999999' "$root/trace-PEP.json" >"$root/trace-PEP.json.tmp"
mv "$root/trace-PEP.json.tmp" "$root/trace-PEP.json"
fix_manifest "$root" trace-PEP.json
run trace-semantic 1 "first difference" -- \
    "$TRACECMP" "$root/trace-PEP.json" "$WORK/valid-trace.json"

root=$(copy_fixture trace-integrity)
cp "$WORK/valid-trace.json" "$root/trace-PEP.json"
jq -c '.steps[10].index = 11' "$root/trace-PEP.json" >"$root/trace-PEP.json.tmp"
mv "$root/trace-PEP.json.tmp" "$root/trace-PEP.json"
run trace-integrity 2 "sha256" -- \
    "$TRACECMP" "$root/trace-PEP.json" "$WORK/valid-trace.json"

root=$(copy_fixture manifest-tamper)
jq -c '.files |= map(if .name == "recording.json" then (.sha256 = ("0" * 64)) else . end)' \
    "$root/manifest.json" >"$root/manifest.tmp"
mv "$root/manifest.tmp" "$root/manifest.json"
run manifest-tamper 1 "sha256" -- \
    "$PPCRUN" --fixture "$root" --entry PEP

if [ "$failures" -ne 0 ]; then
    echo "log100-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "log100-negative: PASS ($cases cases)"
