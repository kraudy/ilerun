#!/bin/sh
# Task 109 speed, memory and allocation measurement for the three ORD100C
# family fixtures (six entries).
#
# Every sample is a fresh ppcrun process.  Runs alternate PEP/program and
# cover three settings with identical fixture flags:
#
#   untraced     --bench                      (execution path only)
#   trace-null   --bench --trace /dev/null    (capture + serialization)
#   trace-file   --bench --trace FILE         (serialization + file output)
#
# The LD_PRELOAD shim reports whole-process allocation counts.  The untraced
# column is the one that must not gain allocations from task 109; the
# trace-null delta is the trace overhead and is reported separately.
#
# POSIX sh + awk only; no Python.

set -u

PPCRUN=
ALLOC_SHIM=
TRACECMP=
SCV_ROOT=
OUT=
RUNS=14
TIMEOUT=240

usage() {
    echo "usage: $0 --ppcrun FILE --alloc-shim FILE --tracecmp FILE" \
         "--scv-root DIR --out DIR [--runs N] [--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --alloc-shim) ALLOC_SHIM=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --scv-root) SCV_ROOT=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$ALLOC_SHIM" ] && [ -n "$TRACECMP" ] \
    && [ -n "$SCV_ROOT" ] && [ -n "$OUT" ] || usage
[ -r "$PPCRUN" ] && [ -r "$ALLOC_SHIM" ] || {
    echo "scv-boundary-bench: FAIL: missing binary" >&2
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
        ORD100C/PEP) echo 186 ;;
        ORD100C/ORD100C) echo 108 ;;
        ORD100C2/PEP) echo 183 ;;
        ORD100C2/ORD100C2) echo 137 ;;
        ORD500C/PEP) echo 222 ;;
        ORD500C/ORD500C) echo 120 ;;
        *) echo 0 ;;
    esac
}

measure() {
    mode=$1
    program=$2
    entry=$3
    args="--bench"
    trace_arg=""
    case "$mode" in
        untraced) ;;
        trace-null) trace_arg="/dev/null" ;;
        trace-file) trace_arg="$OUT/trace-$program-$entry.c.json" ;;
        *) echo "scv-boundary-bench: bad mode $mode" >&2; exit 1 ;;
    esac
    out="$OUT/$mode-$program-$entry.out"
    err="$OUT/$mode-$program-$entry.err"
    start=$(date +%s%N)
    if [ -n "$trace_arg" ]; then
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --fixture "$SCV_ROOT/$program" --entry "$entry" $args \
            --trace "$trace_arg" >"$out" 2>"$err"
    else
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --fixture "$SCV_ROOT/$program" --entry "$entry" $args \
            >"$out" 2>"$err"
    fi
    rc=$?
    end=$(date +%s%N)
    if sanitizer "$out" || sanitizer "$err"; then
        echo "scv-boundary-bench: FAIL: sanitizer output in $mode/$program/$entry" >&2
        exit 1
    fi
    if [ "$rc" -ne 1 ]; then
        echo "scv-boundary-bench: FAIL: $mode/$program/$entry exit $rc" >&2
        sed -n '1,4p' "$err" >&2
        exit 1
    fi
    bench=$(sed -n 's/^bench //p' "$out" | head -n 1)
    [ -n "$bench" ] || {
        echo "scv-boundary-bench: FAIL: no bench row in $mode/$program/$entry" >&2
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
        echo "scv-boundary-bench: FAIL: $mode/$program/$entry steps=$steps" >&2
        exit 1
    }
    alloc=$(sed -n 's/^alloc //p' "$err" | head -n 1)
    [ -n "$alloc" ] || {
        echo "scv-boundary-bench: FAIL: no alloc row in $mode/$program/$entry" >&2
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

i=0
while [ "$i" -lt "$RUNS" ]; do
    i=$((i + 1))
    if [ $((i % 2)) -eq 1 ]; then
        order="ORD100C:ORD100C2:ORD500C"
    else
        order="ORD500C:ORD100C2:ORD100C"
    fi
    for spec in $(printf '%s\n' "$order" | tr ':' ' '); do
        for entry in PEP "$spec"; do
            for mode in untraced trace-null trace-file; do
                measure "$mode" "$spec" "$entry"
            done
        done
    done
done

for program in ORD100C ORD100C2 ORD500C; do
    for entry in PEP "$program"; do
        "$TRACECMP" "$SCV_ROOT/$program/trace-$entry.json" \
            "$OUT/trace-$program-$entry.c.json" >/dev/null || {
            echo "scv-boundary-bench: FAIL: trace $program/$entry differs" >&2
            exit 1
        }
    done
done

SUMMARY="$OUT/summary.txt"
: >"$SUMMARY"
for mode in untraced trace-null trace-file; do
    for program in ORD100C ORD100C2 ORD500C; do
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
                                t = alloc[i]; alloc[i] = alloc[j];
                                alloc[j] = t;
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
    echo "scv-boundary-bench: FAIL: empty summary" >&2
    exit 1
}

echo "scv-boundary-bench: PASS ($RUNS runs, six entries, three modes)"
echo "samples: $TSV"
echo "summary: $SUMMARY"
