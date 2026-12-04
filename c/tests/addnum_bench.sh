#!/bin/sh
# ADDNUM speed and memory measurement (C/sh replacement for bench_addnum.py).
#
# Every sample is a fresh ppcrun process that loads the ADDNUM fixture,
# executes the entry and writes its trace.  bench_launch forks and execs the
# child, so wait4() yields the child's own wall time and peak RSS (including
# trace capture and serialization).
#
# Output columns are unchanged from the Python harness:
#   addnum-bench entry=E runs=N steps=S wall_seconds_min=... \
#       wall_seconds_median=... wall_seconds_max=... peak_rss_kb=R sha256=...
#
# POSIX sh + standard tools only; no Python.

set -u

PPCRUN=
TRACECMP=
LAUNCHER=
REFERENCE=
OUT=
REPEAT=5
TIMEOUT=240

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --launcher FILE" \
         "--reference DIR --out DIR [--repeat N] [--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --launcher) LAUNCHER=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --repeat) REPEAT=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$LAUNCHER" ] \
    && [ -n "$REFERENCE" ] && [ -n "$OUT" ] || usage
case "$REPEAT" in
    ''|*[!0-9]*) usage ;;
esac
[ "$REPEAT" -ge 1 ] || {
    echo "addnum-bench: FAIL: invalid repeat count $REPEAT" >&2
    exit 2
}
case "$TIMEOUT" in
    ''|*[!0-9]*) usage ;;
esac
[ "$TIMEOUT" -ge 1 ] || usage
for file in "$PPCRUN" "$TRACECMP" "$LAUNCHER"; do
    [ -x "$file" ] || {
        echo "addnum-bench: FAIL: missing binary $file" >&2
        exit 1
    }
done
[ -d "$REFERENCE" ] || {
    echo "addnum-bench: FAIL: missing reference $REFERENCE" >&2
    exit 1
}

rm -rf "$OUT"
mkdir -p "$OUT"

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

entry_failed=0
failed=0

for entry in PEP ADDNUM; do
    trace="$OUT/trace-$entry.c.json"
    walls="$OUT/walls-$entry.txt"
    : >"$walls"
    rss=0
    steps=0
    sample=0
    while [ "$sample" -lt "$REPEAT" ]; do
        sample=$((sample + 1))
        out="$OUT/$entry-$sample.out"
        err="$OUT/$entry-$sample.err"
        timeout "$TIMEOUT" "$LAUNCHER" "$PPCRUN" \
            --fixture "$REFERENCE" --entry "$entry" --trace "$trace" \
            >"$out" 2>"$err"
        rc=$?
        if sanitizer "$out" || sanitizer "$err"; then
            echo "addnum-bench: $entry: sanitizer output" >&2
            exit 1
        fi
        if [ "$rc" -eq 124 ]; then
            echo "addnum-bench: $entry: timeout after ${TIMEOUT}s" >&2
            exit 1
        fi
        if [ "$rc" -ne 0 ]; then
            echo "addnum-bench: $entry: exit $rc: $(cat "$out" "$err" 2>/dev/null | tail -c 800)"
            exit 1
        fi
        wall=$(sed -n 's/^launch wall_seconds=\([0-9.]*\) .*/\1/p' "$err" \
            | head -n 1)
        peak=$(sed -n 's/^launch .*child_maxrss_kb=\([0-9]*\)$/\1/p' "$err" \
            | head -n 1)
        [ -n "$wall" ] && [ -n "$peak" ] || {
            echo "addnum-bench: $entry: missing launch report" >&2
            exit 1
        }
        echo "$wall" >>"$walls"
        if [ "$peak" -gt "$rss" ]; then
            rss=$peak
        fi
        value=$(awk -v name="$entry" 'NF >= 4 && $3 == name { steps = $4 }
            END { if (steps != "") print steps }' "$out")
        if [ -n "$value" ]; then
            steps=$value
        fi
    done
    if [ "$steps" -le 0 ]; then
        echo "addnum-bench: $entry: no step count in the run output" >&2
        exit 1
    fi
    timeout "$TIMEOUT" "$TRACECMP" "$REFERENCE/trace-$entry.json" "$trace" \
        >"$OUT/tracecmp-$entry.out" 2>"$OUT/tracecmp-$entry.err"
    cmp_rc=$?
    if sanitizer "$OUT/tracecmp-$entry.out" \
            || sanitizer "$OUT/tracecmp-$entry.err"; then
        echo "addnum-bench: $entry: tracecmp sanitizer output" >&2
        failed=1
        continue
    fi
    if [ "$cmp_rc" -eq 124 ]; then
        echo "addnum-bench: $entry: tracecmp timeout after ${TIMEOUT}s" >&2
        failed=1
        continue
    fi
    if [ "$cmp_rc" -ne 0 ]; then
        echo "addnum-bench: $entry: tracecmp failed: $(cat "$OUT/tracecmp-$entry.out" "$OUT/tracecmp-$entry.err" 2>/dev/null)"
        failed=1
        continue
    fi
    timing=$(sort -g "$walls" | awk '
        { sample[NR] = $1 }
        END {
            count = NR;
            low = sample[1];
            high = sample[count];
            if (count % 2 == 1) {
                median = sample[(count + 1) / 2];
            } else {
                median = (sample[count / 2] + sample[count / 2 + 1]) / 2;
            }
            printf "%.9f %.9f %.9f", low, median, high;
        }')
    set -- $timing
    low=$1
    median=$2
    high=$3
    digest=$(sha256sum "$trace" | cut -d' ' -f1)
    echo "addnum-bench entry=$entry runs=$REPEAT steps=$steps" \
         "wall_seconds_min=$low wall_seconds_median=$median" \
         "wall_seconds_max=$high peak_rss_kb=$rss sha256=$digest"
done

[ "$failed" -eq 0 ]
