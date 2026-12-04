#!/bin/sh
# Task 147 fix: --prefix-steps counting rules.
#
# The prefix mode must reject a count that is empty, non-numeric, overflowing
# or zero before it reads any trace, and both traces must hold every prefix
# step before the byte-identical fast path.  The normal mode keeps comparing
# the whole trace, including a step just outside a prefix that would be
# accepted in prefix mode.  One row per rule; POSIX sh + jq only.
set -eu

TRACECMP=
WORK=

usage() {
    echo "usage: $0 --tracecmp FILE --work DIR" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -x "$TRACECMP" ] && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "tracecmp-negative: jq is required" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK"

TRACE="$WORK/trace.json"
CHANGED_PREFIX="$WORK/changed-prefix.json"
CHANGED_SUFFIX="$WORK/changed-suffix.json"
jq -n '{schema_version: 1, kind: "trace", entry: "T147", config: {a: 1},
        initial_state: {},
        steps: [{n: 0, after: {x: 0}}, {n: 1, after: {x: 1}},
                {n: 2, after: {x: 2}}],
        stop: {n: 2}}' >"$TRACE"
jq '.steps[1].after.x = 9' "$TRACE" >"$CHANGED_PREFIX"
jq '.steps[2].after.x = 9' "$TRACE" >"$CHANGED_SUFFIX"

OVERFLOW=99999999999999999999999999
cases=0
failures=0

# label | expected exit | required diagnostic | command...
row() {
    label=$1
    want=$2
    needle=$3
    shift 3
    cases=$((cases + 1))
    rc=0
    "$@" >"$WORK/$label.out" 2>"$WORK/$label.err" || rc=$?
    if [ "$rc" -ne "$want" ]; then
        failures=$((failures + 1))
        echo "tracecmp-negative $label: FAIL (exit $rc, expected $want)" >&2
        sed -n '1,4p' "$WORK/$label.err" | sed 's/^/  /' >&2
        return
    fi
    if ! grep -F -- "$needle" "$WORK/$label.out" "$WORK/$label.err" \
            >/dev/null 2>&1; then
        failures=$((failures + 1))
        echo "tracecmp-negative $label: FAIL (missing '$needle')" >&2
        return
    fi
    echo "tracecmp-negative $label: OK"
}

row invalid-empty 2 "invalid prefix step count ''" \
    "$TRACECMP" --prefix-steps "" "$TRACE" "$CHANGED_PREFIX"
row invalid-text 2 "invalid prefix step count 'abc'" \
    "$TRACECMP" --prefix-steps abc "$TRACE" "$CHANGED_PREFIX"
row invalid-zero 2 "invalid prefix step count '0'" \
    "$TRACECMP" --prefix-steps 0 "$TRACE" "$CHANGED_PREFIX"
row invalid-overflow 2 "invalid prefix step count '$OVERFLOW'" \
    "$TRACECMP" --prefix-steps "$OVERFLOW" "$TRACE" "$CHANGED_PREFIX"
row oversized-identical 1 "prefix 4 exceeds steps" \
    "$TRACECMP" --prefix-steps 4 "$TRACE" "$TRACE"
row changed-inside-prefix 1 '$/steps[1]/after/x' \
    "$TRACECMP" --prefix-steps 2 "$TRACE" "$CHANGED_PREFIX"
row prefix-ignores-suffix 0 "prefix of 2 steps matches" \
    "$TRACECMP" --prefix-steps 2 "$TRACE" "$CHANGED_SUFFIX"
row normal-rejects-suffix 1 '$/steps[2]/after/x' \
    "$TRACECMP" "$TRACE" "$CHANGED_SUFFIX"

if [ "$failures" -ne 0 ]; then
    echo "tracecmp-negative: FAIL ($failures of $cases rows)" >&2
    exit 1
fi
echo "tracecmp-negative: PASS ($cases rows)"
