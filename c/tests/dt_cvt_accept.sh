#!/bin/sh
# Task 168: the ORD202 recording-backed run with _QRNX_DT_CVT served in C.
#
# Before the service the run stopped at 0x62bc step 3131 with
# "_QRNX_DT_CVT@0x62bc: no exported input occurrence 0".  The service
# replaces the three *inzsr import occurrences and the 0x62bc call-site rule;
# the run now reaches 0x8840 step 3412, where the destination format
# (type 1, format 0x18, length 8, separator 0x61) has no recorded occurrence
# and the handler stops before writing.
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
[ -x "$PPCRUN" ] && [ -d "$REFERENCE/ORD202" ] && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "dt-cvt-accept: jq is required" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK"

fail() {
    echo "dt-cvt-accept: $1" >&2
    exit 1
}

# The old stop, with no service: the call-site rule has no exported input.
rc=0
"$PPCRUN" --fixture "$REFERENCE/ORD202" --entry PEP \
    >"$WORK/without.out" 2>"$WORK/without.err" || rc=$?
[ "$rc" -eq 1 ] || fail "recording run without the service exit $rc != 1"
grep -q '3131  0x62bc: _QRNX_DT_CVT@0x62bc: no exported input occurrence 0' \
    "$WORK/without.out" \
    || fail "the old 0x62bc stop is not the recorded baseline"

# The service run: seven date conversions served (three *inzsr copies, the
# 0x62bc numeric conversion and the three s01prp *ISO -> *DMY/ conversions),
# then the first unserviced boundary at 0x67dc (_QRNX_WS_WRITE).
rc=0
"$PPCRUN" --fixture "$REFERENCE/ORD202" --entry PEP \
    --service 'dt-cvt@dt-cvt-block-v1+supersedes' \
    --service-log "$WORK/service.jsonl" \
    >"$WORK/with.out" 2>"$WORK/with.err" || rc=$?
[ "$rc" -eq 1 ] || fail "service run exit $rc != 1"
stop=$(tail -n 1 "$WORK/with.out")
printf '%s\n' "$stop" | grep -q ' 3591  0x150070: ' \
    || fail "new stop is not _QRNX_WS_WRITE at 3591 steps: $stop"
printf '%s\n' "$stop" | grep -q 'runtime import _QRNX_WS_WRITE (from 0x67dc)' \
    || fail "new stop does not name 0x67dc _QRNX_WS_WRITE: $stop"

# The seven served calls: three import *inzsr, 0x62bc numeric, three s01prp *DMY/.
jq -s -e '([.[] | select(.handler == "dt-cvt")] | length) == 7' \
    "$WORK/service.jsonl" >/dev/null \
    || fail "expected seven dt-cvt service calls"
jq -s -e '([.[] | select(.handler == "dt-cvt"
                          and .superseded_rule == "_QRNX_DT_CVT@0x62bc")]
           | length) == 1' "$WORK/service.jsonl" >/dev/null \
    || fail "the 0x62bc call-site rule was not superseded"
jq -s -e '([.[] | select(.handler == "dt-cvt"
                          and .superseded_rule == "_QRNX_DT_CVT")]
           | length) == 6' "$WORK/service.jsonl" >/dev/null \
    || fail "expected six import rule dt-cvt calls (three *inzsr and three s01prp)"

echo "dt-cvt-accept: PASS (old 0x62bc/3131 -> new 0x67dc/3591; seven" \
     "conversions served through iso10-to-date18)"
