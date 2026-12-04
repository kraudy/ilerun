#!/bin/sh
# Task 115: object-mode vs fixture-mode wall/RSS/allocation measurement.
#
# Every sample is a fresh ppcrun process with the same flags in both modes
# (untraced).  Alternate-ordered pairs keep load/run conditions comparable.
# The LD_PRELOAD shim reports whole-process allocation counts; --bench reports
# load/run/total and peak RSS.  Medians over 14 runs.
#
# POSIX sh + awk only; no Python.

set -u

PPCRUN=
ALLOC_SHIM=
REFERENCE_ROOT=
REFERENCE=
OBJECT_ROOT=
OUT=
RUNS=14
TIMEOUT=120

usage() {
    echo "usage: $0 --ppcrun FILE --alloc-shim FILE --reference-root DIR" \
         "--reference DIR --object-root DIR --out DIR [--runs N]" \
         "[--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --alloc-shim) ALLOC_SHIM=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --object-root) OBJECT_ROOT=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$ALLOC_SHIM" ] && [ -n "$REFERENCE_ROOT" ] \
    && [ -n "$REFERENCE" ] && [ -n "$OBJECT_ROOT" ] && [ -n "$OUT" ] \
    || usage
[ -r "$PPCRUN" ] && [ -r "$ALLOC_SHIM" ] || {
    echo "obj11-bench: FAIL: missing binary" >&2
    exit 1
}

rm -rf "$OUT"
mkdir -p "$OUT"
TSV="$OUT/samples.tsv"
printf 'run\tprogram\tentry\tmode\twall\ttotal\tload\trun\trss\talloc\n' >"$TSV"

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

measure() {
    run=$1
    program=$2
    entry=$3
    mode=$4
    out="$OUT/$mode-$program-$entry.out"
    err="$OUT/$mode-$program-$entry.err"
    setup_sha=$(cut -d' ' -f1 "$REFERENCE/$program/setup.sha256")
    start=$(date +%s%N)
    if [ "$mode" = object ]; then
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --obj "$OBJECT_ROOT/$program.obj" \
            --setup "$REFERENCE/$program/setup.json" \
            --setup-sha256 "$setup_sha" \
            --recording "$REFERENCE_ROOT/$program" --entry "$entry" \
            --bench >"$out" 2>"$err"
    else
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" \
            --fixture "$REFERENCE_ROOT/$program" --entry "$entry" \
            --bench >"$out" 2>"$err"
    fi
    rc=$?
    end=$(date +%s%N)
    if sanitizer "$out" || sanitizer "$err"; then
        echo "obj11-bench: FAIL: sanitizer output in $mode/$program/$entry" >&2
        exit 1
    fi
    if [ "$rc" -ne 0 ]; then
        echo "obj11-bench: FAIL: $mode/$program/$entry exit $rc" >&2
        sed -n '1,4p' "$err" >&2
        exit 1
    fi
    bench=$(sed -n 's/^bench //p' "$out" | head -n 1)
    [ -n "$bench" ] || {
        echo "obj11-bench: FAIL: no bench row in $mode/$program/$entry" >&2
        exit 1
    }
    wall=$(( (end - start) / 1000 ))
    total=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
        split($i, a, "="); if (a[1] == "total_seconds") print a[2]; } }')
    load=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
        split($i, a, "="); if (a[1] == "load_seconds") print a[2]; } }')
    run_seconds=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
        split($i, a, "="); if (a[1] == "run_seconds") print a[2]; } }')
    rss=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
        split($i, a, "="); if (a[1] == "peak_rss_kb") print a[2]; } }')
    alloc=$(sed -n 's/^alloc //p' "$err" | head -n 1 | awk '{
        for (i = 1; i <= NF; i++) { split($i, a, "=");
            if (a[1] == "malloc" || a[1] == "calloc" || a[1] == "realloc")
                n += a[2]; } print n; }')
    [ -n "$total" ] && [ -n "$rss" ] && [ -n "$alloc" ] || {
        echo "obj11-bench: FAIL: incomplete sample $mode/$program/$entry" >&2
        exit 1
    }
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$run" "$program" "$entry" "$mode" "$wall" "$total" "$load" \
        "$run_seconds" "$rss" "$alloc" >>"$TSV"
}

for program in ADDNUM LOG100 ORD900; do
    for entry in PEP "$program"; do
        run=1
        while [ "$run" -le "$RUNS" ]; do
            if [ $((run % 2)) -eq 0 ]; then
                measure "$run" "$program" "$entry" object
                measure "$run" "$program" "$entry" fixture
            else
                measure "$run" "$program" "$entry" fixture
                measure "$run" "$program" "$entry" object
            fi
            run=$((run + 1))
        done
    done
done

# Median wall (ms), total (s), RSS (KB) and allocations per group.
printf 'program/entry/mode\tn\twall_ms_med\ttotal_s_med\trss_kb_med\talloc_med\n'     >"$OUT/summary.txt"
awk -F'\t' '
    NR == 1 { next }
    {
        key = $2 "/" $3 "/" $4;
        n[key]++;
        wall[key, n[key]] = $5;
        total[key, n[key]] = $6;
        rss[key, n[key]] = $9;
        alloc[key, n[key]] = $10;
        keys[key] = 1;
    }
    function median(a, count,    i, j, v) {
        for (i = 2; i <= count; i++) {
            v = a[i];
            for (j = i - 1; j >= 1 && a[j] > v; j--)
                a[j + 1] = a[j];
            a[j + 1] = v;
        }
        if (count % 2)
            return a[(count + 1) / 2];
        return (a[count / 2] + a[count / 2 + 1]) / 2;
    }
    END {
        for (key in keys) {
            for (i = 1; i <= n[key]; i++) {
                w[i] = wall[key, i] + 0;
                t[i] = total[key, i] + 0;
                r[i] = rss[key, i] + 0;
                a[i] = alloc[key, i] + 0;
            }
            printf "%s\t%d\t%.3f\t%.6f\t%.0f\t%.0f\n", key, n[key],
                median(w, n[key]), median(t, n[key]),
                median(r, n[key]), median(a, n[key]);
        }
    }
' "$TSV" | sort >>"$OUT/summary.txt"

echo "obj11-bench: PASS ($RUNS runs, three programs, object and fixture)"
echo "samples: $TSV"
echo "summary: $OUT/summary.txt"
