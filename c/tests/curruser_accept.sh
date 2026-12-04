#!/bin/sh
# Task 147: _QRNX_GET_CURRUSER as a C service.
#
# ART202 is the first object that reaches the runtime import after the call
# was modeled: its recorded trace ends at the boundary, so the run is
# compared against that trace up to the call (--prefix-steps) and the new
# terminal stop is pinned separately.  ART201 keeps its name-keyed recording
# rule because the recorded run does not itself define the automatic 10-byte
# output at the call; the handler is checked against the native dump value
# and the unchanged terminal stop with the rule superseded.
#
# POSIX sh + jq only.
set -eu

PPCRUN=
TRACECMP=
REFERENCE=
REFERENCE_ROOT=
OBJECT_ROOT=
WORK=

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --reference DIR" \
         "--reference-root DIR --object-root DIR --work DIR" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --object-root) OBJECT_ROOT=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -x "$PPCRUN" ] && [ -x "$TRACECMP" ] && [ -n "$WORK" ] \
    && [ -d "$REFERENCE/ART201" ] && [ -d "$REFERENCE/ART202" ] \
    && [ -d "$REFERENCE_ROOT/ART201" ] && [ -d "$REFERENCE_ROOT/ART202" ] \
    && [ -f "$OBJECT_ROOT/ART201.obj" ] && [ -f "$OBJECT_ROOT/ART202.obj" ] \
    || usage
command -v jq >/dev/null 2>&1 || {
    echo "curruser: jq is required" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK"

SERVICE='curruser@descriptor-plus32-output-10-v1'
NATIVE='d9d6c2d2d9c1e4c4e840'
NATIVE_HEAD='d9d6c2d2d9c1e4c4'
NATIVE_TAIL='e840'
JOB_USER='ROBKRAUDY'
AUTO=0x208010
STATIC=0x10320

setup_sha() {
    cut -d' ' -f1 "$REFERENCE/$1/setup.sha256"
}

fail() {
    echo "curruser: $1" >&2
    exit 1
}

# The service step must write exactly the 10 native bytes at the caller's
# automatic return field and make exactly one call event.
check_service_step() {
    trace=$1
    label=$2
    idx=$(jq -r '[.steps | to_entries[]
        | select([.value.effects.calls_added[]?.name]
                 | index("_QRNX_GET_CURRUSER")) | .key] | .[0] // empty' \
        "$trace")
    [ -n "$idx" ] || fail "$label: no _QRNX_GET_CURRUSER call"
    [ "$(jq -r '[.steps | to_entries[]
        | select([.value.effects.calls_added[]?.name]
                 | index("_QRNX_GET_CURRUSER"))] | length' "$trace")" -eq 1 ] \
        || fail "$label: more than one _QRNX_GET_CURRUSER call"
    jq -e --arg native "$NATIVE" --argjson idx "$idx" '
        .steps[$idx].after.mem_writes as $w
        | ($w | length) == 1 and $w[0].hex == $native' "$trace" >/dev/null \
        || fail "$label: service did not write the 10 native bytes"
    printf '%s\n' "$idx"
}

# The two caller copies must land the 8+2 value in static +0x120.
check_static_copy() {
    trace=$1
    label=$2
    jq -e --arg head "$NATIVE_HEAD" --arg tail "$NATIVE_TAIL" '
        ([.steps[].after.mem_writes[]?
          | select(.start.value == "0x0000000000010328")] | last | .hex) as $t
        | ([.steps[].after.mem_writes[]?
            | select(.start.value == "0x0000000000010320")] | last | .hex)
              == $head
          and ($t == $tail or ($t == "e8"
            and ([.steps[].after.mem_writes[]?
                  | select(.start.value == "0x0000000000010328")
                  | select(.hex == "4040")] | length) > 0))' \
        "$trace" >/dev/null \
        || fail "$label: static +0x120 copy is not $NATIVE"
}

# ART202 continues past the call to the next unmodelled import.  Only the
# PEP entry: the direct ART202 entry reads the PEP block the harness leaves
# zero (task 151), so it tests a state native never reaches.
for spec in "PEP 1132 1199"; do
    set -- $spec
    entry=$1
    prefix=$2
    steps=$3
    trace="$WORK/ART202-$entry.c.json"
    log="$WORK/ART202-$entry.service.jsonl"
    rc=0
    "$PPCRUN" --obj "$OBJECT_ROOT/ART202.obj" \
        --setup "$REFERENCE/ART202/setup.json" \
        --setup-sha256 "$(setup_sha ART202)" \
        --recording "$REFERENCE_ROOT/ART202" --entry "$entry" \
        --service "$SERVICE" --job-user "$JOB_USER" \
        --service-log "$log" --trace "$trace" >/dev/null 2>"$WORK/err" \
        || rc=$?
    [ "$rc" -eq 1 ] || fail "ART202/$entry exit $rc, expected 1"
    "$TRACECMP" --prefix-steps "$prefix" \
        "$REFERENCE_ROOT/ART202/trace-$entry.json" "$trace" >/dev/null \
        || fail "ART202/$entry prefix of $prefix steps"
    jq -e --argjson steps "$steps" '
        .stop.pc.value == "0x00000000001500b0"
        and .stop.steps == $steps
        and .stop.reason == "runtime import _QRNX_OPEN (from 0x4248)"' \
        "$trace" >/dev/null || fail "ART202/$entry new stop"
    [ "$(wc -l <"$log")" -eq 1 ] || fail "ART202/$entry service log count"
    grep -q '"handler":"curruser"' "$log" \
        || fail "ART202/$entry service log handler"
    idx=$(check_service_step "$trace" "ART202/$entry")
    check_static_copy "$trace" "ART202/$entry"
    echo "curruser: ART202/$entry passed the call at step $idx; new stop $steps"
done

# No user: loud stop, no write, no default.
rc=0
"$PPCRUN" --obj "$OBJECT_ROOT/ART202.obj" \
    --setup "$REFERENCE/ART202/setup.json" \
    --setup-sha256 "$(setup_sha ART202)" \
    --recording "$REFERENCE_ROOT/ART202" --entry ART202 \
    --service "$SERVICE" --service-log "$WORK/no-user.log" \
    >"$WORK/no-user.out" 2>"$WORK/no-user.err" || rc=$?
[ "$rc" -eq 1 ] || fail "no-user run exit $rc, expected 1"
grep -q "no job user configured" "$WORK/no-user.err" \
    || fail "no-user run did not report a missing job user"

# A name longer than the RPG field is rejected, not truncated.
rc=0
"$PPCRUN" --obj "$OBJECT_ROOT/ART202.obj" \
    --setup "$REFERENCE/ART202/setup.json" \
    --setup-sha256 "$(setup_sha ART202)" \
    --recording "$REFERENCE_ROOT/ART202" --entry ART202 \
    --service "$SERVICE" --job-user 12345678901 \
    --service-log "$WORK/long-user.log" \
    >"$WORK/long-user.out" 2>"$WORK/long-user.err" || rc=$?
[ "$rc" -eq 1 ] || fail "long-user run exit $rc, expected 1"
grep -q "is 11 characters; the RPG field is 10" "$WORK/long-user.err" \
    || fail "long-user run did not reject the 11-character name"

# ART201: handler in place of the rule (superseded for this run).  The
# native 10 bytes, the caller's two loads and all post-call unknown masks
# must match, and the terminal stop must be unchanged.
for entry in ART201 PEP; do
    trace="$WORK/ART201-$entry.c.json"
    log="$WORK/ART201-$entry.service.jsonl"
    rc=0
    "$PPCRUN" --obj "$OBJECT_ROOT/ART201.obj" \
        --setup "$REFERENCE/ART201/setup.json" \
        --setup-sha256 "$(setup_sha ART201)" \
        --recording "$REFERENCE_ROOT/ART201" --entry "$entry" \
        --service "$SERVICE+supersedes" --job-user "$JOB_USER" \
        --service-log "$log" --trace "$trace" >/dev/null 2>"$WORK/err" \
        || rc=$?
    [ "$rc" -eq 1 ] || fail "ART201/$entry exit $rc, expected 1"
    [ "$(wc -l <"$log")" -eq 1 ] || fail "ART201/$entry service log count"
    grep -q '"superseded_rule":"_QRNX_GET_CURRUSER"' "$log" \
        || fail "ART201/$entry did not name the superseded rule"
    idx=$(check_service_step "$trace" "ART201/$entry")
    check_static_copy "$trace" "ART201/$entry"
    jq -e '[.steps[]
        | select(any(.after.gpr[]?; .reg == 7
                     and .value.value == "0xd9d6c2d2d9c1e4c4"))]
        | length == 1' "$trace" >/dev/null \
        || fail "ART201/$entry caller ld r7 does not hold the first 8 bytes"
    jq -e '[.steps[]
        | select(any(.after.gpr[]?; .reg == 5
                     and .value.value == "0x000000000000e840"))]
        | length == 1' "$trace" >/dev/null \
        || fail "ART201/$entry caller lhz r5 does not hold the last 2 bytes"
    ref_idx=$(jq -r '[.steps | to_entries[]
        | select([.value.effects.calls_added[]?.name]
                 | index("_QRNX_GET_CURRUSER")) | .key] | .[0]' \
        "$REFERENCE_ROOT/ART201/trace-$entry.json")
    jq -S --argjson i "$idx" \
        '.steps[$i].after | {cr_unknown, cr_so_unknown, gpr, xer_unknown, xer}' \
        "$trace" >"$WORK/ART201-$entry.after.json"
    jq -S --argjson i "$ref_idx" \
        '.steps[$i].after | {cr_unknown, cr_so_unknown, gpr, xer_unknown, xer}' \
        "$REFERENCE_ROOT/ART201/trace-$entry.json" \
        >"$WORK/ART201-$entry.ref-after.json"
    cmp "$WORK/ART201-$entry.after.json" "$WORK/ART201-$entry.ref-after.json" \
        || fail "ART201/$entry post-call register state differs"
    jq -S '.stop' "$REFERENCE_ROOT/ART201/trace-$entry.json" \
        >"$WORK/ART201-$entry.ref-stop.json"
    jq -S '.stop' "$trace" >"$WORK/ART201-$entry.stop.json"
    cmp "$WORK/ART201-$entry.ref-stop.json" "$WORK/ART201-$entry.stop.json" \
        || fail "ART201/$entry terminal stop changed"
    echo "curruser: ART201/$entry handler matches the native 10 bytes and" \
         "the recorded post-call register state; stop unchanged"
done

# The recorded ART201 trace does not define the automatic output field
# (its name-keyed rule is a static snapshot), so the strict state-after-call
# comparison against the recording does not hold; keep the rule.
jq -e '.rules[] | select(.id == "_QRNX_GET_CURRUSER")' \
    "$REFERENCE_ROOT/ART201/recording.json" >/dev/null \
    || fail "ART201 recording rule was removed without a full equivalence"
echo "curruser: PASS (ART202 past the call; ART201 native-value equivalence;" \
     "recording rule kept)"
