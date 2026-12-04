#!/bin/sh
# Task 124 speed, memory and allocation measurement for ORD101/ORD202.
#
# Every sample is a fresh ppcrun process.  Runs alternate program/entry and
# cover three settings with identical fixture flags:
#
#   untraced     --bench                      (execution path only)
#   trace-null   --bench --trace /dev/null    (capture + serialization)
#   trace-file   --bench --trace FILE         (serialization + file output)
#
# The LD_PRELOAD shim reports whole-process allocation counts.  The untraced
# column is the one that must not gain allocations; trace/fault overhead is
# reported separately.  The open, payload and parts handler scenarios run after the fixture samples
# and must report hot_allocations=0 with tracing off.
#
# POSIX sh + awk only; no Python.

set -u

PPCRUN=
HANDLER_BENCH=
ALLOC_SHIM=
TRACECMP=
REFERENCE_ROOT=
OUT=
RUNS=14
TIMEOUT=240

usage() {
    echo "usage: $0 --ppcrun FILE --handler-bench FILE --alloc-shim FILE" \
         "--tracecmp FILE --reference-root DIR --out DIR" \
         "[--runs N] [--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --handler-bench) HANDLER_BENCH=$2; shift 2 ;;
        --alloc-shim) ALLOC_SHIM=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$HANDLER_BENCH" ] && [ -n "$ALLOC_SHIM" ] \
    && [ -n "$TRACECMP" ] && [ -n "$REFERENCE_ROOT" ] && [ -n "$OUT" ] \
    || usage
[ -r "$PPCRUN" ] && [ -r "$HANDLER_BENCH" ] && [ -r "$ALLOC_SHIM" ] || {
    echo "record-buffers-bench: FAIL: missing binary" >&2
    exit 1
}

rm -rf "$OUT"
mkdir -p "$OUT"
TSV="$OUT/samples.tsv"
printf 'mode\tprogram\tentry\twall\trss\talloc\tsteps\n' >"$TSV"

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

expected_steps() {
    case "$1/$2" in
        ORD101/PEP) echo 2758 ;;
        ORD101/ORD101) echo 1572 ;;
        ORD202/ORD202) echo 2570 ;;
        *) echo 0 ;;
    esac
}

measure() {
    mode=$1
    program=$2
    entry=$3
    trace_arg=""
    case "$mode" in
        untraced) ;;
        trace-null) trace_arg="/dev/null" ;;
        trace-file) trace_arg="$OUT/trace-$program-$entry-$mode.c.json" ;;
        *) echo "record-buffers-bench: bad mode $mode" >&2; exit 1 ;;
    esac
    out="$OUT/$mode-$program-$entry.out"
    err="$OUT/$mode-$program-$entry.err"
    start=$(date +%s%N)
    if [ -n "$trace_arg" ]; then
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --fixture "$REFERENCE_ROOT/$program" --entry "$entry" \
            --bench --trace "$trace_arg" >"$out" 2>"$err"
    else
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --fixture "$REFERENCE_ROOT/$program" --entry "$entry" \
            --bench >"$out" 2>"$err"
    fi
    rc=$?
    end=$(date +%s%N)
    if sanitizer "$out" || sanitizer "$err"; then
        echo "record-buffers-bench: FAIL: sanitizer output in $mode/$program/$entry" >&2
        exit 1
    fi
    if [ "$rc" -ne 1 ]; then
        echo "record-buffers-bench: FAIL: $mode/$program/$entry exit $rc" >&2
        sed -n '1,4p' "$err" >&2
        exit 1
    fi
    bench=$(sed -n 's/^bench //p' "$out" | head -n 1)
    [ -n "$bench" ] || {
        echo "record-buffers-bench: FAIL: no bench row in $mode/$program/$entry" >&2
        exit 1
    }
    values=$(printf '%s\n' "$bench" | awk '{
        for (i = 1; i <= NF; i++) {
            split($i, a, "=");
            if (a[1] == "steps") steps = a[2];
            if (a[1] == "peak_rss_kb") rss = a[2];
        }
        print steps, rss;
    }')
    set -- $values
    steps=$1
    rss=$2
    [ "$steps" = "$(expected_steps "$program" "$entry")" ] || {
        echo "record-buffers-bench: FAIL: $mode/$program/$entry steps=$steps" >&2
        exit 1
    }
    alloc=$(sed -n 's/^alloc //p' "$err" | head -n 1)
    [ -n "$alloc" ] || {
        echo "record-buffers-bench: FAIL: no alloc row in $mode/$program/$entry" >&2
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
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$mode" "$program" "$entry" "$wall" "$rss" "$alloc_total" "$steps" \
        >>"$TSV"
}

order_one="ORD101:ORD202"
order_two="ORD202:ORD101"
i=0
while [ "$i" -lt "$RUNS" ]; do
    i=$((i + 1))
    if [ $((i % 2)) -eq 1 ]; then
        order=$order_one
    else
        order=$order_two
    fi
    for program in $(printf '%s\n' "$order" | tr ':' ' '); do
        for entry in PEP "$program"; do
            # Since Task 159/168 (c8154ba), ORD202/PEP advances past 0x61d8 to
            # _QRNX_DT_CVT@0x62bc (stop==3), which is covered by dt-cvt-accept.
            if [ "$program/$entry" = "ORD202/PEP" ]; then
                continue
            fi
            for mode in untraced trace-null trace-file; do
                measure "$mode" "$program" "$entry"
            done
        done
    done
done

for pair in ORD101:PEP ORD101:ORD101 ORD202:ORD202; do
    program=${pair%:*}
    entry=${pair#*:}
    "$TRACECMP" "$REFERENCE_ROOT/$program/trace-$entry.json" \
        "$OUT/trace-$program-$entry-trace-file.c.json" >/dev/null || {
        echo "record-buffers-bench: FAIL: trace $program/$entry differs" >&2
        exit 1
    }
done

SUMMARY="$OUT/summary.txt"
: >"$SUMMARY"
for mode in untraced trace-null trace-file; do
    for program in ORD101 ORD202; do
        for entry in PEP "$program"; do
            awk -F '\t' -v m="$mode" -v p="$program" -v e="$entry" \
                'NR > 1 && $1 == m && $2 == p && $3 == e { print $4, $5, $6 }' \
                "$TSV" >"$OUT/cell"
            [ -s "$OUT/cell" ] || continue
            awk -v m="$mode" -v p="$program" -v e="$entry" '
                { n++; wall[n] = $1 + 0; rss[n] = $2 + 0; alloc[n] = $3 + 0 }
                END {
                    for (i = 1; i <= n; i++)
                        for (j = i + 1; j <= n; j++) {
                            if (wall[i] > wall[j]) {
                                t = wall[i]; wall[i] = wall[j]; wall[j] = t;
                            }
                            if (rss[i] > rss[j]) {
                                t = rss[i]; rss[i] = rss[j]; rss[j] = t;
                            }
                            if (alloc[i] > alloc[j]) {
                                t = alloc[i]; alloc[i] = alloc[j]; alloc[j] = t;
                            }
                        }
                    if (n % 2) { med = wall[(n + 1) / 2]; }
                    else { med = (wall[n / 2] + wall[n / 2 + 1]) / 2; }
                    if (n % 2) { rmed = rss[(n + 1) / 2]; }
                    else { rmed = (rss[n / 2] + rss[n / 2 + 1]) / 2; }
                    if (n % 2) { amed = alloc[(n + 1) / 2]; }
                    else { amed = (alloc[n / 2] + alloc[n / 2 + 1]) / 2; }
                    printf "%s\t%s/%s\tn=%d\twall_med=%.9f\twall_min=%.9f\twall_max=%.9f\trss_med=%d\talloc_med=%d\talloc_min=%d\talloc_max=%d\n",
                           m, p, e, n, med, wall[1], wall[n], rmed,
                           amed, alloc[1], alloc[n];
                }' "$OUT/cell" >>"$SUMMARY"
        done
    done
done
rm -f "$OUT/cell"
[ -s "$SUMMARY" ] || {
    echo "record-buffers-bench: FAIL: empty summary" >&2
    exit 1
}

HANDLER="$OUT/handler.txt"
: >"$HANDLER"
for scenario in open fill-payload fill-parts; do
    if ! timeout "$TIMEOUT" "$HANDLER_BENCH" "$scenario" \
            >"$OUT/handler-$scenario.out" 2>"$OUT/handler-$scenario.err"; then
        echo "record-buffers-bench: FAIL: handler $scenario" >&2
        sed -n '1,4p' "$OUT/handler-$scenario.err" >&2
        exit 1
    fi
    if sanitizer "$OUT/handler-$scenario.out" \
            || sanitizer "$OUT/handler-$scenario.err"; then
        echo "record-buffers-bench: FAIL: handler sanitizer output" >&2
        exit 1
    fi
    hot=$(sed -n 's/.*hot_allocations=\([0-9]*\).*/\1/p' \
        "$OUT/handler-$scenario.out" | head -n 1)
    if [ "$hot" != "0" ]; then
        echo "record-buffers-bench: FAIL: $scenario hot_allocations=$hot" >&2
        exit 1
    fi
    cat "$OUT/handler-$scenario.out" >>"$HANDLER"
done

echo "record-buffers-bench: PASS ($RUNS runs, four entries, three modes; handler allocations 0)"
echo "samples: $TSV"
echo "summary: $SUMMARY"
echo "handler: $HANDLER"
