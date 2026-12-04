#!/bin/sh
# Task 154: LOG100's QUSCRTUS/QUSPTRUS calls as C services.
#
# One positive row runs the native LOG100 PEP fixture with the two recorded
# scv rules replaced by the handlers.  The run must end exactly where the
# recorded native run does (1480 steps, return sentinel), the service log
# must name both superseded rules, and the user-space table must hold the
# 20-byte SAMLOG name and 5000 bytes: pos=7 at offset 0 and EBCDIC '***' at
# offset 4, everything else the initial X'00'.
#
# One negative row enables QUSPTRUS alone.  Selector 242 still writes an
# emulator-owned QUSCRTUS handle, so the QUSCRTUS E1 is a positively
# identified API whose service is not enabled.  Its recording cannot apply
# (r4 is a proven 16-byte pointer, not the unknown window the dump captured)
# and the run stops there instead of inventing a space pointer.
#
# POSIX sh + jq only.
set -eu

PPCRUN=
REFERENCE=
WORK=

usage() {
    echo "usage: $0 --ppcrun FILE --reference DIR --work DIR" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -x "$PPCRUN" ] && [ -d "$REFERENCE" ] && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "user-space: jq is required" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK"

OUT="$WORK/out"
LOG="$WORK/service.jsonl"
TRACE="$WORK/trace.json"
SPACES="$WORK/spaces.json"

# Native LOG100 name: 'SAMLOG    ' + the INFDS library field 'ROBKRAUDY2'.
NAME=e2c1d4d3d6c740404040d9d6c2d2d9c1e4c4e8f2
P1_SITE=0x00000000000093e0

fail() {
    echo "user-space: $1" >&2
    exit 1
}

# Baseline: the recording still runs to the native return sentinel.
rc=0
"$PPCRUN" --fixture "$REFERENCE" --entry PEP \
    >"$OUT.baseline" 2>"$WORK/baseline.err" || rc=$?
[ "$rc" -eq 0 ] || fail "baseline exit $rc"
grep -q "1480  0xfffffff0: return sentinel" "$OUT.baseline" \
    || fail "baseline did not end at the native sentinel"

# Positive row: both scv rules replaced by the C handlers.
rc=0
"$PPCRUN" --fixture "$REFERENCE" --entry PEP \
    --service quscrtus+supersedes --service qusptrus+supersedes \
    --service-log "$LOG" --trace "$TRACE" --user-space-out "$SPACES" \
    >"$OUT" 2>"$WORK/err" || rc=$?
[ "$rc" -eq 0 ] || fail "service run exit $rc: $(sed -n 1p "$WORK/err")"
grep -q "1480  0xfffffff0: return sentinel" "$OUT" \
    || fail "service run did not end at the native sentinel"
jq -e '.stop.reason == "return sentinel"
       and .stop.steps == 1480
       and .stop.pc.name == "return"' "$TRACE" >/dev/null \
    || fail "trace stop is not the native sentinel"

[ "$(wc -l <"$LOG")" -eq 5 ] || fail "service log count is not five"
jq -s -e 'length == 5
    and (.[0].handler == "resolve-pointer" and .[0].site == "0x3844")
    and (.[1].handler == "resolve-pointer" and .[1].site == "0x41cc")
    and (.[2].handler == "quscrtus" and .[2].site == "0x431c"
         and .[2].superseded_rule == "scv@0x431c")
    and (.[3].handler == "resolve-pointer" and .[3].site == "0x43e8")
    and (.[4].handler == "qusptrus" and .[4].site == "0x445c"
         and .[4].superseded_rule == "scv@0x445c")' "$LOG" >/dev/null \
    || fail "service log does not name resolve-pointer and both API handlers"

jq -e --arg name "$NAME" '
    (.user_spaces | length) == 1
    and .user_spaces[0].name_ebcdic == $name
    and .user_spaces[0].size == 5000
    and .user_spaces[0].initial == "0x00"
    and (.user_spaces[0].contents | length) == 10000
    and (.user_spaces[0].contents
         | test("^000000075c5c5c0*$"))' "$SPACES" >/dev/null \
    || fail "space contents are not pos=7, '***' and X'00' fill"

address=$(jq -r '.user_spaces[0].address' "$SPACES")
[ "$address" = "0x00000000003f0000" ] \
    || fail "space address $address is not the reserved arena start"

# The service step and the caller's own stores must be concrete.
jq -e '
    ([.steps | to_entries[]
      | select([.value.effects.calls_added[]?.name] | index("QUSCRTUS"))
      ] | length) == 1
    and ([.steps | to_entries[]
      | select([.value.effects.calls_added[]?.name] | index("QUSPTRUS"))
      ] | length) == 1' "$TRACE" >/dev/null \
    || fail "trace does not contain exactly one QUSCRTUS and one QUSPTRUS"

jq -e --arg site "$P1_SITE" '
    [.steps[].after.mem_writes[]?
     | select(.start.value == $site and .hex == "80")] | length == 1' \
    "$TRACE" >/dev/null \
    || fail "QUSPTRUS did not write the native 0x80 tag at p1"

# QUSCRTUS returns bytes available 0 in the caller's errcod and leaves the
# provided word (already 256) alone.
jq -e '
    ([.steps[].after.mem_writes[]?
      | select(.start.value == "0x00000000000097e4"
               and .hex == "00000000")] | length) == 1
    and ([.steps[].after.mem_writes[]?
      | select(.start.value == "0x00000000000097e0")] | length) == 0' \
    "$TRACE" >/dev/null \
    || fail "QUSCRTUS did not return bytes available 0 in the errcod"

# The caller's stores land in the space.  The trace records only changed
# bytes: pos=7 at +0 leaves bytes 0..2 zero and changes byte 3 to 0x07.
address_plus3=$(printf '0x%016x' $((address + 3)))
jq -e --arg a "$address_plus3" '
    ([.steps[].after.mem_writes[]?
      | select(.start.value == $a and .hex == "07")] | length) == 1' \
    "$TRACE" >/dev/null \
    || fail "the caller's pos=7 store is not at the space buffer"
address_plus4=$(printf '0x%016x' $((address + 4)))
jq -e --arg a "$address_plus4" '
    ([.steps[].after.mem_writes[]?
      | select(.start.value == $a and (.hex | startswith("5c")))] | length)
    >= 1' "$TRACE" >/dev/null \
    || fail "the caller's '***' store is not at the space buffer"

# Negative row: QUSCRTUS is identified and not enabled; recording cannot
# consume the proven 242 pointer.
rc=0
"$PPCRUN" --fixture "$REFERENCE" --entry PEP \
    --service qusptrus+supersedes --service-log "$WORK/no-create.jsonl" \
    >"$WORK/no-create.out" 2>"$WORK/no-create.err" || rc=$?
[ "$rc" -eq 1 ] || fail "no-create run exit $rc, expected 1"
grep -q "scv@0x431c at 0x431c: call inputs differ from the recording" \
    "$WORK/no-create.err" \
    || fail "no-create run did not stop at the unenabled QUSCRTUS E1"
grep -q "window r4 unknown mask" "$WORK/no-create.err" \
    || fail "no-create stop does not name the r4 window"

echo "user-space: PASS (LOG100 PEP 1480 steps, 5000-byte SAMLOG contents;" \
     "unenabled QUSCRTUS E1 is a named stop)"
