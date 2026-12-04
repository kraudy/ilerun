#!/bin/sh
# Task 155 measurements: fresh-process wall, CPU seconds, peak RSS and
# whole-process malloc/calloc/realloc counts, median of RUNS runs.
#
# Three modes per program:
#   before  no --cl-job: stops at the first scv 0x440000E1
#   after   full CL job: reads r4 at the first command site and stops with
#           the named unresolved-transport reason
#   setup   the same job loaded with the services enabled.  before/after/
#           setup isolates the job-load and service-enable path; with r4
#           unresolved no command handler runs, so after - setup is 0.
set -eu

PPCRUN=
ALLOC_SHIM=
REFERENCE=
REFERENCE_ROOT=
OBJECT_ROOT=
JOBS=
WORK=
RUNS=12

usage() {
    echo "usage: $0 --ppcrun FILE --alloc-shim FILE --reference DIR" \
         "--reference-root DIR --object-root DIR --jobs DIR --work DIR" \
         "[--runs N]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --alloc-shim) ALLOC_SHIM=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --object-root) OBJECT_ROOT=$2; shift 2 ;;
        --jobs) JOBS=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -x "$PPCRUN" ] && [ -r "$ALLOC_SHIM" ] && [ -n "$REFERENCE" ] \
    && [ -n "$REFERENCE_ROOT" ] && [ -n "$OBJECT_ROOT" ] \
    && [ -n "$JOBS" ] && [ -n "$WORK" ] || usage

mkdir -p "$WORK/empty"
for program in ORD100C2 ORD100C ORD500C; do
    cp "$JOBS/$program.job" "$WORK/empty/$program.job"
done

wall_tsv="$WORK/wall.tsv"
alloc_tsv="$WORK/alloc.tsv"
printf 'program\tmode\trun\twall_us\trun_s\tcpu_s\trss_kb\n' >"$wall_tsv"
printf 'program\tmode\trun\talloc\n' >"$alloc_tsv"

run_once() {
    program=$1
    mode=$2
    run=$3
    shift 3
    setup_sha=$(cut -d' ' -f1 "$REFERENCE/$program/setup.sha256")
    case "$mode" in
        before) job_args= ;;
        after) job_args="--cl-job $JOBS/$program.job" ;;
        setup) job_args="--cl-job $WORK/empty/$program.job" ;;
        *) exit 1 ;;
    esac
    out="$WORK/$program-$mode-$run.out"
    err="$WORK/$program-$mode-$run.err"
    start=$(date +%s%N)
    # shellcheck disable=SC2086
    rc=0; "$PPCRUN" --obj "$OBJECT_ROOT/$program.obj" \
        --setup "$REFERENCE/$program/setup.json" \
        --setup-sha256 "$setup_sha" \
        --recording "$REFERENCE_ROOT/$program" --entry PEP \
        --bench $job_args >"$out" 2>"$err" || rc=$?; [ "$rc" -eq 1 ] || {
            echo "cl-commands-bench: FAIL: $program/$mode run $run exit $rc" >&2
            cat "$err" >&2
            exit 1
        }
    end=$(date +%s%N)
    wall_us=$(( (end - start) / 1000 ))
    run_s=$(awk '{ for (i = 1; i <= NF; i++) { split($i, a, "=");
        if (a[1] == "run_seconds") print a[2]; } }' "$out")
    cpu_s=$(awk '{ for (i = 1; i <= NF; i++) { split($i, a, "=");
        if (a[1] == "cpu_seconds") print a[2]; } }' "$out")
    rss_kb=$(awk '{ for (i = 1; i <= NF; i++) { split($i, a, "=");
        if (a[1] == "peak_rss_kb") print a[2]; } }' "$out")
    [ -n "$run_s" ] && [ -n "$cpu_s" ] && [ -n "$rss_kb" ] || {
        echo "cl-commands-bench: FAIL: incomplete $program/$mode sample" >&2
        exit 1
    }
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$program" "$mode" "$run" \
        "$wall_us" "$run_s" "$cpu_s" "$rss_kb" >>"$wall_tsv"
}

run_alloc() {
    program=$1
    mode=$2
    run=$3
    setup_sha=$(cut -d' ' -f1 "$REFERENCE/$program/setup.sha256")
    case "$mode" in
        before) job_args= ;;
        after) job_args="--cl-job $JOBS/$program.job" ;;
        setup) job_args="--cl-job $WORK/empty/$program.job" ;;
        *) exit 1 ;;
    esac
    err="$WORK/$program-$mode-alloc-$run.err"
    # shellcheck disable=SC2086
    rc=0; LD_PRELOAD="$ALLOC_SHIM" "$PPCRUN" --obj "$OBJECT_ROOT/$program.obj" \
        --setup "$REFERENCE/$program/setup.json" \
        --setup-sha256 "$setup_sha" \
        --recording "$REFERENCE_ROOT/$program" --entry PEP \
        --bench $job_args >/dev/null 2>"$err" || rc=$?; [ "$rc" -eq 1 ] || {
            echo "cl-commands-bench: FAIL: alloc $program/$mode run $run exit $rc" >&2
            exit 1
        }
    alloc=$(sed -n 's/^alloc //p' "$err" | head -n 1 | awk '{
        for (i = 1; i <= NF; i++) { split($i, a, "=");
            if (a[1] == "malloc" || a[1] == "calloc" || a[1] == "realloc")
                n += a[2]; } print n; }')
    [ -n "$alloc" ] || {
        echo "cl-commands-bench: FAIL: no alloc line for $program/$mode" >&2
        exit 1
    }
    printf '%s\t%s\t%s\t%s\n' "$program" "$mode" "$run" "$alloc" >>"$alloc_tsv"
}

run=1
while [ "$run" -le "$RUNS" ]; do
    for program in ORD100C2 ORD100C ORD500C; do
        if [ $((run % 2)) -eq 0 ]; then
            run_once "$program" after "$run"
            run_once "$program" before "$run"
            run_once "$program" setup "$run"
        else
            run_once "$program" setup "$run"
            run_once "$program" before "$run"
            run_once "$program" after "$run"
        fi
        run_alloc "$program" after "$run"
        run_alloc "$program" before "$run"
        run_alloc "$program" setup "$run"
    done
    run=$((run + 1))
done

median_tsv() {
    file=$1
    columns=$2
    printf 'program\tmode\tn\trun_us_med\trun_s_med\tcpu_s_med\trss_kb_med\n'
    awk -F'\t' -v cols="$columns" '
        NR == 1 { next }
        function median(a, n,    i, j, v) {
            for (i = 2; i <= n; i++) {
                v = a[i];
                for (j = i - 1; j >= 1 && a[j] > v; j--) a[j + 1] = a[j];
                a[j + 1] = v;
            }
            return n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2;
        }
        {
            key = $1 "/" $2; n[key]++;
            wall[key, n[key]] = $4 + 0;
            run[key, n[key]] = $5 + 0;
            cpu[key, n[key]] = $6 + 0;
            rss[key, n[key]] = $7 + 0;
            keys[key] = 1;
        }
        END {
            for (k in keys) {
                for (i = 1; i <= n[k]; i++) {
                    w[i] = wall[k, i]; r[i] = run[k, i];
                    c[i] = cpu[k, i]; s[i] = rss[k, i];
                }
                printf "%s\t%s\t%d\t%.0f\t%.9f\t%.6f\t%.0f\n",
                    substr(k, 1, index(k, "/") - 1),
                    substr(k, index(k, "/") + 1), n[k],
                    median(w, n[k]), median(r, n[k]),
                    median(c, n[k]), median(s, n[k]);
            }
        }' "$file" | sort
}

median_alloc_tsv() {
    file=$1
    printf 'program\tmode\tn\talloc_med\n'
    awk -F'\t' '
        NR == 1 { next }
        function median(a, n,    i, j, v) {
            for (i = 2; i <= n; i++) {
                v = a[i];
                for (j = i - 1; j >= 1 && a[j] > v; j--) a[j + 1] = a[j];
                a[j + 1] = v;
            }
            return n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2;
        }
        { key = $1 "/" $2; n[key]++; alloc[key, n[key]] = $4 + 0; keys[key] = 1 }
        END {
            for (k in keys) {
                for (i = 1; i <= n[k]; i++) a[i] = alloc[k, i];
                printf "%s\t%s\t%d\t%.0f\n",
                    substr(k, 1, index(k, "/") - 1),
                    substr(k, index(k, "/") + 1), n[k], median(a, n[k]);
            }
        }' "$file" | sort
}

median_tsv "$wall_tsv" 4 >"$WORK/summary.tsv"
median_alloc_tsv "$alloc_tsv" >"$WORK/alloc-summary.tsv"
echo "cl-commands-bench: PASS ($RUNS fresh-process runs per mode)"
echo "summary: $WORK/summary.tsv $WORK/alloc-summary.tsv"
