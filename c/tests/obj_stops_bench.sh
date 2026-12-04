#!/bin/sh
# Task 119: object-mode vs fixture-mode measurement for the terminal-stop
# entries.
#
# The timed pass runs with no LD_PRELOAD, so wall time and peak RSS are not
# distorted by allocation instrumentation; wall, total, load, run and RSS are
# recorded there.  A second pass with the allocation shim records the
# whole-process malloc/calloc/realloc count in a separate file.  Both passes
# use the same command line per mode and the same (disabled) trace settings;
# every sample is a fresh process, alternating object/fixture order.
#
# POSIX sh + awk only; no Python.

set -u

PPCRUN=
ALLOC_SHIM=
TRACECMP=
REFERENCE_ROOT=
REFERENCE=
OBJECT_ROOT=
ENTRIES=
OUT=
RUNS=14
TIMEOUT=120
MODES=untraced

usage() {
    echo "usage: $0 --ppcrun FILE --alloc-shim FILE --reference-root DIR" \
         "--reference DIR --object-root DIR --entries FILE --out DIR" \
         "[--tracecmp FILE] [--modes LIST] [--runs N]" \
         "[--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --alloc-shim) ALLOC_SHIM=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --object-root) OBJECT_ROOT=$2; shift 2 ;;
        --entries) ENTRIES=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --modes) MODES=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$ALLOC_SHIM" ] && [ -n "$REFERENCE_ROOT" ] \
    && [ -n "$REFERENCE" ] && [ -n "$OBJECT_ROOT" ] && [ -n "$ENTRIES" ] \
    && [ -n "$OUT" ] || usage
[ -r "$PPCRUN" ] && [ -r "$ALLOC_SHIM" ] && [ -r "$ENTRIES" ] || {
    echo "obj-stops-bench: FAIL: missing input" >&2
    exit 1
}

rm -rf "$OUT"
mkdir -p "$OUT"
WALL="$OUT/wall.tsv"
ALLOC="$OUT/alloc.tsv"
printf 'run\tprogram\tentry\ttrace\tmode\twall\ttotal\tload\trun\trss\n' >"$WALL"
printf 'run\tprogram\tentry\ttrace\tmode\talloc\n' >"$ALLOC"

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

run_ppcrun() {
    if [ "$pass" = alloc ]; then
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" "$@"
    else
        timeout "$TIMEOUT" "$PPCRUN" "$@"
    fi
}

run_one() {
    run=$1
    program=$2
    entry=$3
    tracemode=$4
    mode=$5
    pass=$6
    tag="$pass-$tracemode-$mode-$program-$entry"
    out="$OUT/$tag.out"
    err="$OUT/$tag.err"
    setup_sha=$(cut -d' ' -f1 "$REFERENCE/$program/setup.sha256")
    trace_arg=
    case "$tracemode" in
        untraced) ;;
        trace-null) trace_arg=/dev/null ;;
        trace-file)
            trace_arg="$OUT/trace-$program-$entry-$mode.c.json" ;;
        *)
            echo "obj-stops-bench: FAIL: bad trace mode $tracemode" >&2
            exit 1 ;;
    esac
    start=$(date +%s%N)
    if [ "$mode" = object ]; then
        if [ -n "$trace_arg" ]; then
            run_ppcrun \
                --obj "$OBJECT_ROOT/$program.obj" \
                --setup "$REFERENCE/$program/setup.json" \
                --setup-sha256 "$setup_sha" \
                --recording "$REFERENCE_ROOT/$program" --entry "$entry" \
                --bench --trace "$trace_arg" >"$out" 2>"$err"
        else
            run_ppcrun \
                --obj "$OBJECT_ROOT/$program.obj" \
                --setup "$REFERENCE/$program/setup.json" \
                --setup-sha256 "$setup_sha" \
                --recording "$REFERENCE_ROOT/$program" --entry "$entry" \
                --bench >"$out" 2>"$err"
        fi
    else
        if [ -n "$trace_arg" ]; then
            run_ppcrun \
                --fixture "$REFERENCE_ROOT/$program" --entry "$entry" \
                --bench --trace "$trace_arg" >"$out" 2>"$err"
        else
            run_ppcrun \
                --fixture "$REFERENCE_ROOT/$program" --entry "$entry" \
                --bench >"$out" 2>"$err"
        fi
    fi
    rc=$?
    end=$(date +%s%N)
    if sanitizer "$out" || sanitizer "$err"; then
        echo "obj-stops-bench: FAIL: sanitizer output in $mode/$program/$entry" >&2
        exit 1
    fi
    if [ "$rc" -ne "$expected_status" ]; then
        echo "obj-stops-bench: FAIL: $mode/$program/$entry exit $rc, expected $expected_status" >&2
        sed -n '1,4p' "$err" >&2
        exit 1
    fi
    bench=$(sed -n 's/^bench //p' "$out" | head -n 1)
    [ -n "$bench" ] || {
        echo "obj-stops-bench: FAIL: no bench row in $mode/$program/$entry" >&2
        exit 1
    }
    if [ "$pass" = wall ]; then
        wall=$(( (end - start) / 1000 ))
        total=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
            split($i, a, "="); if (a[1] == "total_seconds") print a[2]; } }')
        load=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
            split($i, a, "="); if (a[1] == "load_seconds") print a[2]; } }')
        run_seconds=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
            split($i, a, "="); if (a[1] == "run_seconds") print a[2]; } }')
        rss=$(printf '%s\n' "$bench" | awk '{ for (i = 1; i <= NF; i++) {
            split($i, a, "="); if (a[1] == "peak_rss_kb") print a[2]; } }')
        [ -n "$total" ] && [ -n "$rss" ] || {
            echo "obj-stops-bench: FAIL: incomplete wall sample $mode/$program/$entry" >&2
            exit 1
        }
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$run" "$program" "$entry" "$tracemode" "$mode" "$wall" \
            "$total" "$load" "$run_seconds" "$rss" >>"$WALL"
    else
        alloc=$(sed -n 's/^alloc //p' "$err" | head -n 1 | awk '{
            for (i = 1; i <= NF; i++) { split($i, a, "=");
                if (a[1] == "malloc" || a[1] == "calloc" || a[1] == "realloc")
                    n += a[2]; } print n; }')
        [ -n "$alloc" ] || {
            echo "obj-stops-bench: FAIL: incomplete alloc sample $mode/$program/$entry" >&2
            exit 1
        }
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$run" "$program" "$entry" "$tracemode" "$mode" \
            "$alloc" >>"$ALLOC"
    fi
}

# Both passes see the same entries.  The wall pass is the one that reports
# wall/RSS; the alloc pass reports counts only.
mode_list=$(printf '%s\n' "$MODES" | tr ',' ' ')
pass=wall
while [ "$pass" != done ]; do
    for tracemode in $mode_list; do
        while IFS=' ' read -r program entry expected_status; do
            [ -n "$program" ] || continue
            run=1
            while [ "$run" -le "$RUNS" ]; do
                if [ $((run % 2)) -eq 0 ]; then
                    run_one "$run" "$program" "$entry" "$tracemode" object "$pass"
                    run_one "$run" "$program" "$entry" "$tracemode" fixture "$pass"
                else
                    run_one "$run" "$program" "$entry" "$tracemode" fixture "$pass"
                    run_one "$run" "$program" "$entry" "$tracemode" object "$pass"
                fi
                run=$((run + 1))
            done
        done <"$ENTRIES"
    done
    if [ "$pass" = wall ]; then
        pass=alloc
    else
        pass=done
    fi
done

if [ -n "$TRACECMP" ]; then
    case " $mode_list " in
        *" trace-file "*) ;;
        *) echo "obj-stops-bench: --tracecmp requires trace-file mode" >&2
           exit 1 ;;
    esac
    while IFS=' ' read -r program entry expected_status; do
        [ -n "$program" ] || continue
        for mode in object fixture; do
            "$TRACECMP" "$REFERENCE_ROOT/$program/trace-$entry.json" \
                "$OUT/trace-$program-$entry-$mode.c.json" >/dev/null || {
                echo "obj-stops-bench: FAIL: $mode trace $program/$entry differs" >&2
                exit 1
            }
        done
    done <"$ENTRIES"
fi

printf 'program/entry/trace/mode\tn\twall_us_med\ttotal_s_med\trss_kb_med\n' \
    >"$OUT/summary.txt"
awk -F'\t' '
    NR == 1 { next }
    {
        key = $2 "/" $3 "/" $4 "/" $5;
        n[key]++;
        wall[key, n[key]] = $6;
        total[key, n[key]] = $7;
        rss[key, n[key]] = $10;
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
            }
            printf "%s\t%d\t%.3f\t%.6f\t%.0f\n", key, n[key],
                median(w, n[key]), median(t, n[key]), median(r, n[key]);
        }
    }
' "$WALL" | sort >>"$OUT/summary.txt"

printf 'program/entry/trace/mode\tn\talloc_med\n' >"$OUT/alloc-summary.txt"
awk -F'\t' '
    NR == 1 { next }
    {
        key = $2 "/" $3 "/" $4 "/" $5;
        n[key]++;
        alloc[key, n[key]] = $6;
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
            for (i = 1; i <= n[key]; i++) a[i] = alloc[key, i] + 0;
            printf "%s\t%d\t%.0f\n", key, n[key], median(a, n[key]);
        }
    }
' "$ALLOC" | sort >>"$OUT/alloc-summary.txt"

entries=$(grep -c . "$ENTRIES")
echo "obj-stops-bench: PASS ($RUNS runs, $entries entries, modes: $MODES, wall/RSS and allocation passes separate)"
echo "samples: $WALL $ALLOC"
echo "summary: $OUT/summary.txt $OUT/alloc-summary.txt"
