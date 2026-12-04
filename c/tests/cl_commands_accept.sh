#!/bin/sh
# Acceptance: --cl-job installs an emulator-owned Qcl_CHKBI origin.
# Native bytes at origin+0x13b0 are not in the object, so each PEP stops
# at its first scv 0x440000E1 with that slot unmeasured.  The recorded
# prefix is the path through the TOC+40 ld; the following lq reads the
# installed origin pointer.  Command handlers are exercised by
# c/tests/cl_commands_unit.c.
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
[ -x "$PPCRUN" ] && [ -x "$TRACECMP" ] && [ -n "$REFERENCE" ] \
    && [ -n "$REFERENCE_ROOT" ] && [ -n "$OBJECT_ROOT" ] \
    && [ -n "$WORK" ] || usage

trap 'exit 1' HUP INT TERM
root=$(CDPATH= cd "$(dirname "$0")/../.." && pwd)
sh "$root/c/tests/cl_jobs.sh" --work "$WORK" >/dev/null

fail() {
    echo "cl-commands: FAIL: $*" >&2
    exit 1
}

run_one() {
    program=$1
    stop_pc=$2
    stop_steps=$3
    stop_reason=$4
    prefix=$5
    setup_sha=$(cut -d' ' -f1 "$REFERENCE/$program/setup.sha256")
    trace="$WORK/$program.trace.json"
    rc=0
    "$PPCRUN" --obj "$OBJECT_ROOT/$program.obj" \
        --setup "$REFERENCE/$program/setup.json" \
        --setup-sha256 "$setup_sha" \
        --recording "$REFERENCE_ROOT/$program" --entry PEP \
        --cl-job "$WORK/jobs/$program.job" --trace "$trace" \
        >"$WORK/$program.out" 2>"$WORK/$program.err" || rc=$?
    [ "$rc" -eq 1 ] || fail "$program exit $rc, expected a named stop"
    jq -e --arg pc "$stop_pc" --argjson steps "$stop_steps" \
        --arg reason "$stop_reason" \
        '.stop.pc.value == $pc and .stop.steps == $steps
         and .stop.reason == $reason' "$trace" >/dev/null || {
        echo "--- $program stop" >&2
        jq -c '.stop' "$trace" >&2
        fail "$program stop is not $stop_pc / $stop_steps / $stop_reason"
    }
    # Every step before the first command site must equal the recorded
    # reference: the run consumed the same bytes and nothing else.
    "$TRACECMP" --prefix-steps "$prefix" \
        "$REFERENCE_ROOT/$program/trace-PEP.json" "$trace" >/dev/null \
        || fail "$program trace prefix differs from the reference"
}

run_one ORD100C2 0x0000000000002d24 183 \
    "cl-command site 0x2d24: Qcl_CHKBI slot +0x13b0 unmeasured" 161
run_one ORD100C 0x0000000000002d60 186 \
    "cl-command site 0x2d60: Qcl_CHKBI slot +0x13b0 unmeasured" 164
run_one ORD500C 0x0000000000002da0 222 \
    "cl-command site 0x2da0: Qcl_CHKBI slot +0x13b0 unmeasured" 200

# Negative: a non-CL program whose TOC+40 holds a procedure descriptor must
# be rejected cleanly rather than overwritten as Qcl_CHKBI.
addnum_sha=$(cut -d' ' -f1 "$REFERENCE/ADDNUM/setup.sha256")
neg_rc=0
"$PPCRUN" --obj "$OBJECT_ROOT/ADDNUM.obj" \
    --setup "$REFERENCE/ADDNUM/setup.json" \
    --setup-sha256 "$addnum_sha" \
    --recording "$REFERENCE_ROOT/ADDNUM" --entry PEP \
    --cl-job "$WORK/jobs/ORD100C2.job" \
    --trace "$WORK/ADDNUM-cl-job.trace.json" \
    >"$WORK/ADDNUM-cl-job.out" 2>"$WORK/ADDNUM-cl-job.err" || neg_rc=$?
[ "$neg_rc" -ne 0 ] || fail "ADDNUM accepted --cl-job despite lacking Qcl_CHKBI"
grep -q "not a verified Qcl_CHKBI import" "$WORK/ADDNUM-cl-job.err" \
    || fail "ADDNUM rejection did not report missing Qcl_CHKBI import"

echo "cl-commands: PASS (ORD100C2/ORD100C/ORD500C stop at the unmeasured Qcl_CHKBI slot)"
