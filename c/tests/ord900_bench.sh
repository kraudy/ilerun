#!/bin/sh
# ORD900 speed, memory and allocation measurement.
#
# Every sample is a fresh ppcrun process.  Runs alternate PEP/ORD900 and
# cover three settings with identical fixture flags:
#
#   untraced     --bench                      (the real execution path)
#   trace-null   --bench --trace /dev/null    (capture + serialization)
#   trace-file   --bench --trace FILE         (serialization + file output)
#
# The LD_PRELOAD shim reports whole-process allocation counts.  The delta
# between untraced and trace-null is the trace overhead (the unknown-touch
# lists can allocate there); the handler-only loop in recording_bench reports
# its own allocation count with tracing off.
#
# POSIX sh + awk only; no Python.

set -u

PPCRUN=
HANDLER_BENCH=
ALLOC_SHIM=
TRACECMP=
REFERENCE=
OUT=
RUNS=14
TIMEOUT=120

usage() {
    echo "usage: $0 --ppcrun FILE --handler-bench FILE --alloc-shim FILE" \
         "--tracecmp FILE --reference DIR --out DIR [--runs N]" \
         "[--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --handler-bench) HANDLER_BENCH=$2; shift 2 ;;
        --alloc-shim) ALLOC_SHIM=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$HANDLER_BENCH" ] && [ -n "$ALLOC_SHIM" ] \
    && [ -n "$TRACECMP" ] && [ -n "$REFERENCE" ] && [ -n "$OUT" ] || usage
[ -r "$PPCRUN" ] && [ -r "$HANDLER_BENCH" ] && [ -r "$ALLOC_SHIM" ] || {
    echo "ord900-bench: FAIL: missing binary" >&2
    exit 1
}

rm -rf "$OUT"
mkdir -p "$OUT"
TSV="$OUT/samples.tsv"
printf 'mode\tentry\twall\tload\trun\ttotal\trss\talloc\tsteps\n' >"$TSV"

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

expected_steps() {
    case "$1" in
        PEP) echo 1278 ;;
        ORD900) echo 1188 ;;
        *) echo 0 ;;
    esac
}

measure() {
    mode=$1
    entry=$2
    args=""
    trace_arg=""
    case "$mode" in
        untraced)
            args="--bench"
            ;;
        trace-null)
            args="--bench"
            trace_arg="/dev/null"
            ;;
        trace-file)
            args="--bench"
            trace_arg="$OUT/trace-$entry.c.json"
            ;;
        *) echo "ord900-bench: bad mode $mode" >&2; exit 1 ;;
    esac
    out="$OUT/$mode-$entry.out"
    err="$OUT/$mode-$entry.err"
    start=$(date +%s%N)
    if [ -n "$trace_arg" ]; then
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --fixture "$REFERENCE" --entry "$entry" $args \
            --trace "$trace_arg" >"$out" 2>"$err"
    else
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --fixture "$REFERENCE" --entry "$entry" $args \
            >"$out" 2>"$err"
    fi
    rc=$?
    end=$(date +%s%N)
    if sanitizer "$out" || sanitizer "$err"; then
        echo "ord900-bench: FAIL: sanitizer output in $mode/$entry" >&2
        exit 1
    fi
    if [ "$rc" -ne 0 ]; then
        echo "ord900-bench: FAIL: $mode/$entry exit $rc" >&2
        sed -n '1,4p' "$err" >&2
        exit 1
    fi
    bench=$(sed -n 's/^bench //p' "$out" | head -n 1)
    [ -n "$bench" ] || {
        echo "ord900-bench: FAIL: no bench row in $mode/$entry" >&2
        exit 1
    }
    values=$(printf '%s\n' "$bench" | awk '{
        for (i = 1; i <= NF; i++) {
            split($i, a, "=");
            if (a[1] == "entry") entry = a[2];
            if (a[1] == "steps") steps = a[2];
            if (a[1] == "load_seconds") load = a[2];
            if (a[1] == "run_seconds") run = a[2];
            if (a[1] == "total_seconds") total = a[2];
            if (a[1] == "peak_rss_kb") rss = a[2];
        }
        print steps, load, run, total, rss;
    }')
    set -- $values
    steps=$1
    load=$2
    run=$3
    total=$4
    rss=$5
    [ "$steps" = "$(expected_steps "$entry")" ] || {
        echo "ord900-bench: FAIL: $mode/$entry steps=$steps" >&2
        exit 1
    }
    alloc=$(sed -n 's/^alloc //p' "$err" | head -n 1)
    [ -n "$alloc" ] || {
        echo "ord900-bench: FAIL: no alloc row in $mode/$entry" >&2
        exit 1
    }
    alloc_total=$(printf '%s\n' "$alloc" | awk '{
        for (i = 1; i <= NF; i++) {
            split($i, a, "=");
            if (a[1] == "malloc" || a[1] == "calloc" || a[1] == "realloc")
                n += a[2];
        }
        print n;
    }')
    wall=$(awk -v a="$start" -v b="$end" \
        'BEGIN { printf "%.9f", (b - a) / 1000000000 }')
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$mode" "$entry" "$wall" "$load" "$run" "$total" "$rss" \
        "$alloc_total" "$steps" >>"$TSV"
}

i=0
while [ "$i" -lt "$RUNS" ]; do
    i=$((i + 1))
    if [ $((i % 2)) -eq 1 ]; then
        order="PEP ORD900"
    else
        order="ORD900 PEP"
    fi
    for mode in untraced trace-null trace-file; do
        for entry in $order; do
            measure "$mode" "$entry"
        done
    done
done

for entry in PEP ORD900; do
    "$TRACECMP" "$REFERENCE/trace-$entry.json" \
        "$OUT/trace-$entry.c.json" >/dev/null || {
        echo "ord900-bench: FAIL: tracecmp $entry" >&2
        exit 1
    }
done

stats() {
    mode=$1
    entry=$2
    column=$3
    awk -v mode="$mode" -v entry="$entry" -v column="$column" '
        $1 == mode && $2 == entry {
            n++;
            values[n] = $column;
        }
        END {
            if (n == 0) {
                print "none";
                exit;
            }
            for (i = 2; i <= n; i++) {
                value = values[i];
                j = i - 1;
                while (j >= 1 && values[j] > value) {
                    values[j + 1] = values[j];
                    j--;
                }
                values[j + 1] = value;
            }
            if (n % 2)
                median = values[(n + 1) / 2];
            else
                median = (values[n / 2] + values[n / 2 + 1]) / 2;
            sum = 0;
            for (i = 1; i <= n; i++)
                sum += values[i];
            printf "%.9f/%.9f/%.9f/%.9f", median, values[1], values[n],
                   sum / n;
        }' "$TSV"
}

echo "ord900-bench runs=$RUNS fresh_process=yes trace_off=--bench"
for mode in untraced trace-null trace-file; do
    for entry in PEP ORD900; do
        wall=$(stats "$mode" "$entry" 3)
        load=$(stats "$mode" "$entry" 4)
        run=$(stats "$mode" "$entry" 5)
        rss=$(stats "$mode" "$entry" 7)
        alloc=$(stats "$mode" "$entry" 8)
        echo "ord900-bench mode=$mode entry=$entry " \
             "wall(median/min/max/mean)=$wall load=$load run=$run " \
             "rss_kb=$rss alloc_total=$alloc"
    done
done

for entry in PEP ORD900; do
    plain=$(awk -v e="$entry" \
        '$1 == "untraced" && $2 == e { if (n == 0 || $8 < n) n = $8 }
         END { print n + 0 }' "$TSV")
    trace=$(awk -v e="$entry" \
        '$1 == "trace-null" && $2 == e { if (n == 0 || $8 < n) n = $8 }
         END { print n + 0 }' "$TSV")
    echo "ord900-bench trace-overhead entry=$entry " \
         "untraced_alloc_min=$plain trace_null_alloc_min=$trace " \
         "extra_alloc=$((trace - plain))"
done

handler=$("$HANDLER_BENCH" opaque-mi) || {
    echo "ord900-bench: FAIL: handler benchmark" >&2
    exit 1
}
echo "ord900-bench handler=$handler"
case "$handler" in
    *hot_allocations=0*) ;;
    *) echo "ord900-bench: FAIL: opaque-mi allocated" >&2; exit 1 ;;
esac

echo "ord900-bench: PASS"
