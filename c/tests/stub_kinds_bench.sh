#!/bin/sh
# Task 110 speed, memory and allocation measurement.
#
# Three settings, identical fixture flags, 14 alternating fresh runs:
#   untraced     --bench
#   trace-null   --bench --trace /dev/null
#   trace-file   --bench --trace FILE
#
# The base commit rejects the new entries at load, so this script does
# not compare new-entry rejection with execution.  It reports:
#   * new-entry absolute load/run/RSS/allocation costs on the new build;
#   * existing-entry regressions by running the same entries on a base build
#     when --base-ppcrun is supplied;
#   * a separate handler loop with tracing off, which must allocate zero.
#
# POSIX sh + awk only; no Python.

set -u

PPCRUN=
HANDLER_BENCH=
ALLOC_SHIM=
TRACECMP=
REFERENCE_ROOT=
BASE_PPCRUN=
OUT=
RUNS=14
TIMEOUT=240

usage() {
    echo "usage: $0 --ppcrun FILE --handler-bench FILE --alloc-shim FILE" \
         "--tracecmp FILE --reference-root DIR --out DIR [--runs N]" \
         "[--base-ppcrun FILE] [--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --handler-bench) HANDLER_BENCH=$2; shift 2 ;;
        --alloc-shim) ALLOC_SHIM=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --base-ppcrun) BASE_PPCRUN=$2; shift 2 ;;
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
    echo "stub-kinds-bench: FAIL: missing binary" >&2
    exit 1
}

rm -rf "$OUT"
mkdir -p "$OUT"
TSV="$OUT/samples.tsv"
printf 'build\tmode\tprogram\tentry\twall\trss\talloc\tsteps\n' >"$TSV"

NEW_ENTRIES="ART801:PEP ART801:main COU200:PEP OPM:PEP ART202:PEP ORD201:PEP ORD201:ORD201"
EXISTING_ENTRIES="ORD100C:PEP ORD100C:ORD100C"

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

expected_steps() {
    case "$1/$2" in
        ART801/PEP) echo 40 ;;
        ART801/main) echo 31 ;;
        COU200/PEP) echo 77 ;;
        OPM/PEP) echo 28 ;;
        ART202/PEP) echo 1132 ;;
        ORD201/PEP) echo 2482 ;;
        ORD201/ORD201) echo 2420 ;;
        ORD100C/PEP) echo 186 ;;
        ORD100C/ORD100C) echo 108 ;;
        *) echo 0 ;;
    esac
}

measure() {
    build=$1
    mode=$2
    program=$3
    entry=$4
    exe=$5
    args="--bench"
    trace_arg=""
    case "$mode" in
        untraced) ;;
        trace-null) trace_arg="/dev/null" ;;
        trace-file) trace_arg="$OUT/trace-$build-$mode-$program-$entry.c.json" ;;
        *) echo "stub-kinds-bench: bad mode $mode" >&2; exit 1 ;;
    esac
    out="$OUT/$build-$mode-$program-$entry.out"
    err="$OUT/$build-$mode-$program-$entry.err"
    start=$(date +%s%N)
    if [ -n "$trace_arg" ]; then
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$exe" \
            --fixture "$REFERENCE_ROOT/$program" --entry "$entry" $args \
            --trace "$trace_arg" >"$out" 2>"$err"
    else
        timeout "$TIMEOUT" env LD_PRELOAD="$ALLOC_SHIM" "$exe" \
            --fixture "$REFERENCE_ROOT/$program" --entry "$entry" $args \
            >"$out" 2>"$err"
    fi
    rc=$?
    end=$(date +%s%N)
    if sanitizer "$out" || sanitizer "$err"; then
        echo "stub-kinds-bench: FAIL: sanitizer output in $build/$mode/$program/$entry" >&2
        exit 1
    fi
    if [ "$rc" -ne 1 ]; then
        echo "stub-kinds-bench: FAIL: $build/$mode/$program/$entry exit $rc" >&2
        sed -n '1,4p' "$err" >&2
        exit 1
    fi
    bench=$(sed -n 's/^bench //p' "$out" | head -n 1)
    [ -n "$bench" ] || {
        echo "stub-kinds-bench: FAIL: no bench row in $build/$mode/$program/$entry" >&2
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
        echo "stub-kinds-bench: FAIL: $build/$mode/$program/$entry steps=$steps" >&2
        exit 1
    }
    alloc=$(sed -n 's/^alloc //p' "$err" | head -n 1)
    [ -n "$alloc" ] || {
        echo "stub-kinds-bench: FAIL: no alloc row in $build/$mode/$program/$entry" >&2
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
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$build" "$mode" "$program" "$entry" "$wall" "$rss" "$alloc_total" \
        "$steps" >>"$TSV"
}

i=0
while [ "$i" -lt "$RUNS" ]; do
    i=$((i + 1))
    if [ $((i % 2)) -eq 1 ]; then
        order=$NEW_ENTRIES
    else
        order=$(printf '%s\n' "$NEW_ENTRIES" | awk '{a[NR]=$0} END {for (i=NR;i>=1;i--) print a[i]}')
    fi
    for spec in $order; do
        program=${spec%%:*}
        entry=${spec#*:}
        for mode in untraced trace-null trace-file; do
            measure new "$mode" "$program" "$entry" "$PPCRUN"
        done
    done
    if [ -n "$BASE_PPCRUN" ]; then
        for spec in $EXISTING_ENTRIES; do
            program=${spec%%:*}
            entry=${spec#*:}
            for mode in untraced trace-null trace-file; do
                measure base "$mode" "$program" "$entry" "$BASE_PPCRUN"
                measure new "$mode" "$program" "$entry" "$PPCRUN"
            done
        done
    fi
done

for spec in $NEW_ENTRIES; do
    program=${spec%%:*}
    entry=${spec#*:}
    "$TRACECMP" "$REFERENCE_ROOT/$program/trace-$entry.json" \
        "$OUT/trace-new-trace-file-$program-$entry.c.json" >/dev/null || {
        echo "stub-kinds-bench: FAIL: trace $program/$entry differs" >&2
        exit 1
    }
done
if [ -n "$BASE_PPCRUN" ]; then
    for spec in $EXISTING_ENTRIES; do
        program=${spec%%:*}
        entry=${spec#*:}
        "$TRACECMP" "$REFERENCE_ROOT/$program/trace-$entry.json" \
            "$OUT/trace-new-trace-file-$program-$entry.c.json" >/dev/null || {
            echo "stub-kinds-bench: FAIL: trace $program/$entry differs" >&2
            exit 1
        }
    done
fi

SUMMARY="$OUT/summary.txt"
: >"$SUMMARY"
for build in base new; do
    [ "$build" = base ] && [ -z "$BASE_PPCRUN" ] && continue
    for mode in untraced trace-null trace-file; do
        for spec in $NEW_ENTRIES $EXISTING_ENTRIES; do
            program=${spec%%:*}
            entry=${spec#*:}
            awk -F '\t' -v b="$build" -v m="$mode" -v p="$program" -v e="$entry" \
                'NR > 1 && $1 == b && $2 == m && $3 == p && $4 == e {
                    print $5, $6, $7 }' "$TSV" >"$OUT/cell"
            [ -s "$OUT/cell" ] || continue
            awk -v b="$build" -v m="$mode" -v p="$program" -v e="$entry" '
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
                    printf "%s\t%s\t%s/%s\tn=%d\twall_med=%.9f\twall_min=%.9f\twall_max=%.9f\trss_med=%d\talloc_med=%d\talloc_min=%d\talloc_max=%d\n",
                           b, m, p, e, n, med, wall[1], wall[n], rmed,
                           amed, alloc[1], alloc[n];
                }' "$OUT/cell" >>"$SUMMARY"
        done
    done
done
rm -f "$OUT/cell"
[ -s "$SUMMARY" ] || {
    echo "stub-kinds-bench: FAIL: empty summary" >&2
    exit 1
}

HANDLER="$OUT/handler.txt"
: >"$HANDLER"
for kind in opaque-file-call boundary-helper boundary; do
    line=$("$HANDLER_BENCH" "$kind") || {
        echo "stub-kinds-bench: FAIL: handler $kind" >&2
        exit 1
    }
    printf '%s\n' "$line" >>"$HANDLER"
    alloc=$(printf '%s\n' "$line" | sed -n 's/.*alloc=\([0-9]*\).*/\1/p')
    [ "$alloc" = "0" ] || {
        echo "stub-kinds-bench: FAIL: handler $kind allocated $alloc" >&2
        exit 1
    }
done

echo "stub-kinds-bench: PASS ($RUNS runs, seven new entries, three modes)"
echo "samples: $TSV"
echo "summary: $SUMMARY"
echo "handler: $HANDLER"
