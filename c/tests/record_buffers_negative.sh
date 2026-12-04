#!/bin/sh
# Negative gates for task 124: record_buffers recording rules.
#
# Every fixture case copies the materialized raw tree, applies one mutation,
# rehashes the mutated file into manifest.json, and runs the C binaries.  A
# case fails on a wrong exit status, a missing diagnostic, a timeout, a
# written trace after a load failure, or any sanitizer text.  The four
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
    echo "record-buffers-negative: FAIL: jq is required" >&2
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
        echo "record-buffers-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "record-buffers-negative $label: FAIL: exit $rc, expected $expected"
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
        echo "record-buffers-negative $label: FAIL: $(tr '\n' ' ' <"$WORK/$label.needles")"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    echo "record-buffers-negative $label: OK"
}

no_trace() {
    if [ -e "$2" ]; then
        failures=$((failures + 1))
        echo "record-buffers-negative $1: FAIL: wrote a trace after a load failure"
        return 1
    fi
    echo "record-buffers-negative $1: no trace, OK"
}

trace_check() {
    label=$1
    file=$2
    filter=$3
    cases=$((cases + 1))
    if ! jq -e "$filter" "$file" >/dev/null 2>"$WORK/$label.jq"; then
        failures=$((failures + 1))
        echo "record-buffers-negative $label: FAIL: $(cat "$WORK/$label.jq")"
        return
    fi
    echo "record-buffers-negative $label: OK"
}

copy_fixture() {
    root="$WORK/$1"
    if [ ! -e "$(dirname "$WORK")/objects" ]; then
        ln -sfn "$(CDPATH= cd "$REFERENCE_ROOT/.." && pwd)/objects" "$(dirname "$WORK")/objects"
    fi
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

edit_recording() {
    root=$1
    filter=$2
    jq -c "$filter" "$root/recording.json" >"$root/recording.json.tmp"
    mv "$root/recording.json.tmp" "$root/recording.json"
    fix_manifest "$root" recording.json
}

guard_case() {
    label=$1
    rule=$2
    path=$3
    value=$4
    needle=$5
    root=$(copy_fixture "$label" ORD101)
    edit_recording "$root" \
        "(.rules[] | select(.id == \"$rule\") | .record_buffers[0]$path) = $value"
    run "$label" 1 "$needle" -- \
        "$PPCRUN" --fixture "$root" --entry PEP \
        --trace "$WORK/trace-$label.json"
    trace_check "$label-fault" "$WORK/trace-$label.json" \
        '.steps[-1].fault.type == "boundary"
         and (.steps[-1].fault.reason | contains("refusing to supply the row"))
         and .steps[-1].effects.calls_added == []
         and .steps[-1].effects.applied_bytes == null
         and .steps[-1].after.mem_writes == []'
}

# ---- acceptance baselines ---------------------------------------------
run baseline-ord101-pep 1 \
    "trap: 0x6828: add r6,r5,r10 reads r10, which holds unknown constant bits" -- \
    "$PPCRUN" --fixture "$REFERENCE_ROOT/ORD101" --entry PEP \
    --trace "$WORK/trace-ord101-pep.c.json"
run baseline-ord101-pep-cmp 0 "" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ORD101/trace-PEP.json" \
    "$WORK/trace-ord101-pep.c.json"
run baseline-ord101-program 1 \
    "trap: 0xa7a4: selri r10,r5,0,xer41 reads r5" -- \
    "$PPCRUN" --fixture "$REFERENCE_ROOT/ORD101" --entry ORD101 \
    --trace "$WORK/trace-ord101-program.c.json"
run baseline-ord101-program-cmp 0 "" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ORD101/trace-ORD101.json" \
    "$WORK/trace-ord101-program.c.json"
run baseline-ord202-pep 1 \
    "_QRNX_DT_CVT@0x62bc: no exported input occurrence 0" -- \
    "$PPCRUN" --fixture "$REFERENCE_ROOT/ORD202" --entry PEP \
    --trace "$WORK/trace-ord202-pep.c.json"
run baseline-ord202-program 1 \
    "trap: 0x5d78: selri r10,r7,0,xer41 reads r7" -- \
    "$PPCRUN" --fixture "$REFERENCE_ROOT/ORD202" --entry ORD202 \
    --trace "$WORK/trace-ord202-program.c.json"
run baseline-ord202-program-cmp 0 "" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ORD202/trace-ORD202.json" \
    "$WORK/trace-ord202-program.c.json"

# ---- payload-key guard (descriptor/tag/unknown/length/r4) -------------
guard_case guard-key-mismatch "_QRNX_DB_READE@0x66d0" \
    ".payload_key.key" "\"deadbeef\"" \
    "ORD101: ('_QRNX_DB_READE', 26320) key 0000001f is not the row key deadbeef; refusing to supply the row"
guard_case guard-descriptor-offset "_QRNX_DB_READE@0x66d0" \
    ".payload_key.descriptor_offset" "0" \
    "key unknown is not the row key 0000001f"
guard_case guard-descriptor-unaligned "_QRNX_DB_READE@0x66d0" \
    ".payload_key.descriptor_offset" "65" \
    "key unknown is not the row key 0000001f"
guard_case guard-length-offset "_QRNX_DB_READE@0x66d0" \
    ".payload_key.length_offset" "1048576" \
    "key unknown is not the row key 0000001f"
guard_case guard-key-length "_QRNX_DB_READE@0x66d0" \
    ".payload_key.key" "\"0000001f00\"" \
    "key unknown is not the row key 0000001f00"

# ---- malformed descriptors (load failures, no trace) ------------------
root=$(copy_fixture prefix-short ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers[0].descriptor_prefix) = "80000000000000"'
run prefix-short 1 \
    "record_buffers[0].descriptor_prefix must be 8 bytes" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-prefix-short.json"
no_trace prefix-short "$WORK/trace-prefix-short.json"

root=$(copy_fixture prefix-odd ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers[0].descriptor_prefix) = "800000000000000"'
run prefix-odd 1 "hex string has an odd length" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-prefix-odd.json"
no_trace prefix-odd "$WORK/trace-prefix-odd.json"

root=$(copy_fixture parts-too-many ORD202)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_CHAIN@0x5e30") | .record_buffers[0].parts) = [range(40) | {"b1_offset": 0, "static_offset": {"type": "static-offset", "space": "native-reference", "reference_only": true, "value": "0x000000"}, "width": 1, "bytes": [0]}]'
run parts-too-many 1 "parts has 40 entries, at most 32" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-parts-too-many.json"
no_trace parts-too-many "$WORK/trace-parts-too-many.json"

root=$(copy_fixture payload-too-large ORD101)
head -c 131074 /dev/zero | tr '\0' '0' >"$WORK/payload.hex"
jq -c --rawfile p "$WORK/payload.hex" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers[0].payload) = $p' \
    "$root/recording.json" >"$root/recording.json.tmp"
mv "$root/recording.json.tmp" "$root/recording.json"
fix_manifest "$root" recording.json
run payload-too-large 1 "payload: 65537 bytes exceed 65536" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-payload-too-large.json"
no_trace payload-too-large "$WORK/trace-payload-too-large.json"

root=$(copy_fixture key-missing ORD101)
jq -c '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .key) = null' \
    "$root/recording.json" >"$root/recording.json.tmp"
mv "$root/recording.json.tmp" "$root/recording.json"
fix_manifest "$root" recording.json
run key-missing 1 "record_buffers needs key.name" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-key-missing.json"
no_trace key-missing "$WORK/trace-key-missing.json"

root=$(copy_fixture part-byte-string ORD202)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_CHAIN@0x5e30") | .record_buffers[0].parts[1].bytes[0]) = "x"'
run part-byte-string 1 \
    "record_buffers[0].parts[1].bytes[0] is not a byte or null" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-part-byte-string.json"
no_trace part-byte-string "$WORK/trace-part-byte-string.json"

root=$(copy_fixture part-negative-offset ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers[0].parts[0].b1_offset) = -1'
run part-negative-offset 1 "b1_offset: -1 is negative" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-part-negative-offset.json"
no_trace part-negative-offset "$WORK/trace-part-negative-offset.json"

root=$(copy_fixture payload-key-bad-hex ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers[0].payload_key.key) = "zz"'
run payload-key-bad-hex 1 "payload_key.key: bad hex digit at byte 0" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-payload-key-bad-hex.json"
no_trace payload-key-bad-hex "$WORK/trace-payload-key-bad-hex.json"

root=$(copy_fixture record-buffers-object ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers) = {}'
run record-buffers-object 1 "record_buffers must be an array" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-record-buffers-object.json"
no_trace record-buffers-object "$WORK/trace-record-buffers-object.json"

root=$(copy_fixture record-buffers-null ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers) = null'
run record-buffers-null 1 \
    "recording: rule _QRNX_DB_READE@0x66d0: record_buffers must be an array" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-record-buffers-null.json"
no_trace record-buffers-null "$WORK/trace-record-buffers-null.json"

root=$(copy_fixture parts-null ORD202)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_CHAIN@0x5e30") | .record_buffers[0].parts) = null'
run parts-null 1 \
    "recording: rule _QRNX_DB_CHAIN@0x5e30: record_buffers[0].parts must be an array" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-parts-null.json"
no_trace parts-null "$WORK/trace-parts-null.json"

# ---- target and effect mismatches (a differing trace is the failure) --
root=$(copy_fixture open-target-mismatch ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_OPEN") | .record_buffers[0].open_target.site.value) = "0x0000000000004889"'
run open-target-mismatch 1 "" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-open-target.json"
run open-target-diff 1 "first difference" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ORD101/trace-PEP.json" \
    "$WORK/trace-open-target.json"

root=$(copy_fixture fill-target-mismatch ORD202)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_CHAIN@0x5e30") | .record_buffers[0].fill_target.site.value) = "0x0000000000005e31"'
run fill-target-mismatch 1 "trap: 0x4fd4" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-fill-target.json"
run fill-target-diff 1 "first difference" -- \
    "$TRACECMP" "$REFERENCE_ROOT/ORD202/trace-PEP.json" \
    "$WORK/trace-fill-target.json"

root=$(copy_fixture payload-bounds ORD101)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_READE@0x66d0") | .record_buffers[0].b1.value) = "0x00000000fffffff0"'
run payload-bounds 1 "memory access out of range: 0xfffffff0+36" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-payload-bounds.json"
trace_check payload-bounds-fault "$WORK/trace-payload-bounds.json" \
    '.steps[-1].fault.type == "trap"
     and (.steps[-1].fault.reason | contains("memory access out of range"))
     and .steps[-1].effects.calls_added[0].name == "_QRNX_DB_READE"'

root=$(copy_fixture parts-bounds ORD202)
edit_recording "$root" \
    '(.rules[] | select(.id == "_QRNX_DB_CHAIN@0x5e30") | .record_buffers[0].parts[0].b1_offset) = 4294967295'
run parts-bounds 1 "memory access out of range: 0x10033000f+1" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-parts-bounds.json"
trace_check parts-bounds-fault "$WORK/trace-parts-bounds.json" \
    '.steps[-1].fault.type == "trap"
     and (.steps[-1].fault.reason | contains("memory access out of range"))'

# ---- manifest integrity ------------------------------------------------
root=$(copy_fixture manifest-tamper ORD101)
jq -c '.files |= map(if .name == "recording.json"
    then (.sha256 = ("0" * 64)) else . end)' \
    "$root/manifest.json" >"$root/manifest.tmp"
mv "$root/manifest.tmp" "$root/manifest.json"
run manifest-tamper 1 "sha256" -- \
    "$PPCRUN" --fixture "$root" --entry PEP \
    --trace "$WORK/trace-manifest-tamper.json"
no_trace manifest-tamper "$WORK/trace-manifest-tamper.json"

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
        *) echo "record-buffers-negative: bad self-test mode $mode" >&2; exit 2 ;;
    esac
    chmod +x "$fake"
    cases=$((cases + 1))
    if sh "$0" --ppcrun "$fake" --tracecmp "$TRACECMP" \
            --reference-root "$REFERENCE_ROOT" \
            --work "$WORK/self-$mode" --timeout 30 \
            >"$WORK/self-$mode.out" 2>"$WORK/self-$mode.err"; then
        failures=$((failures + 1))
        echo "record-buffers-negative self-$mode: FAIL: accepted the substitute"
    else
        echo "record-buffers-negative self-$mode: OK (rejected)"
    fi
}

if [ "$SELF_TEST" -eq 1 ]; then
    self_test kill
    self_test sanitizer
fi

if [ "$failures" -ne 0 ]; then
    echo "record-buffers-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "record-buffers-negative: PASS ($cases cases)"
