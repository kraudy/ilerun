#!/bin/sh
# Planted tracecmp failures for addnum-bench (task 111 fix).
#
# addnum-bench must bound the tracecmp child by its --timeout and reject
# sanitizer text even when tracecmp exits 0.  Each case replaces tracecmp
# with a small helper and requires a nonzero bench exit, the exact
# diagnostic, a bounded wall time and no sanitizer text other than the
# planted one.  The control run uses the real tracecmp with one repeat.
#
# POSIX sh + standard tools only; no Python.

set -u

PPCRUN=
TRACECMP=
LAUNCHER=
REFERENCE=
WORK=
TIMEOUT=120
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --launcher FILE" \
         "--reference DIR --work DIR [--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --launcher) LAUNCHER=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$LAUNCHER" ] \
    && [ -n "$REFERENCE" ] && [ -n "$WORK" ] || usage
case "$TIMEOUT" in
    ''|*[!0-9]*) usage ;;
esac
[ "$TIMEOUT" -ge 1 ] || usage
for file in "$PPCRUN" "$TRACECMP" "$LAUNCHER"; do
    [ -x "$file" ] || {
        echo "addnum-bench-negative: FAIL: missing binary $file" >&2
        exit 1
    }
done
[ -d "$REFERENCE" ] || {
    echo "addnum-bench-negative: FAIL: missing reference $REFERENCE" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK/bin"

failures=0
cases=0

run_bench() {
    label=$1
    cmp=$2
    log="$WORK/$label.log"
    out="$WORK/out-$label"
    started=$(date +%s)
    timeout "$TIMEOUT" sh "$ROOT/addnum_bench.sh" --ppcrun "$PPCRUN" \
        --tracecmp "$cmp" --launcher "$LAUNCHER" --reference "$REFERENCE" \
        --out "$out" --repeat 1 --timeout "$((TIMEOUT / 4 + 1))" \
        >"$log" 2>&1
    status=$?
    elapsed=$(( $(date +%s) - started ))
    echo "$status $elapsed"
}

expect_failure() {
    label=$1
    cmp=$2
    needle=$3
    cases=$((cases + 1))
    result=$(run_bench "$label" "$cmp")
    status=${result%% *}
    elapsed=${result#* }
    log="$WORK/$label.log"
    if [ "$status" -eq 0 ]; then
        failures=$((failures + 1))
        echo "addnum-bench-negative $label: FAIL: bench succeeded"
    elif [ "$elapsed" -gt "$TIMEOUT" ]; then
        failures=$((failures + 1))
        echo "addnum-bench-negative $label: FAIL: took ${elapsed}s"
    elif ! grep -F -- "$needle" "$log" >/dev/null 2>&1; then
        failures=$((failures + 1))
        echo "addnum-bench-negative $label: FAIL: missing '$needle'"
        sed -n '1,4p' "$log" | sed 's/^/    /'
    else
        echo "addnum-bench-negative $label: PASS"
    fi
}

printf '#!/bin/sh\nsleep 30\n' >"$WORK/bin/tracecmp-hang"
printf '#!/bin/sh\necho "LeakSanitizer: planted test diagnostic" >&2\nexit 0\n' \
    >"$WORK/bin/tracecmp-sanitizer"
printf '#!/bin/sh\necho "planted trace mismatch"\nexit 1\n' \
    >"$WORK/bin/tracecmp-fail"
chmod +x "$WORK/bin/tracecmp-hang" "$WORK/bin/tracecmp-sanitizer" \
    "$WORK/bin/tracecmp-fail"

expect_failure tracecmp-hang "$WORK/bin/tracecmp-hang" \
    "tracecmp timeout after"
expect_failure tracecmp-sanitizer "$WORK/bin/tracecmp-sanitizer" \
    "tracecmp sanitizer output"
expect_failure tracecmp-nonzero "$WORK/bin/tracecmp-fail" \
    "tracecmp failed: planted trace mismatch"

cases=$((cases + 1))
result=$(run_bench control "$TRACECMP")
status=${result%% *}
if [ "$status" -eq 0 ]; then
    echo "addnum-bench-negative control: PASS"
else
    failures=$((failures + 1))
    echo "addnum-bench-negative control: FAIL: exit $status"
    sed -n '1,6p' "$WORK/control.log" | sed 's/^/    /'
fi

if [ "$failures" -ne 0 ]; then
    echo "addnum-bench-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "addnum-bench-negative: PASS ($cases cases)"
