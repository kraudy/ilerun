#!/bin/sh

# Bounded coordinator for the native C gates. Target bodies and assertions
# remain in Make and the existing C/shell checks.
set -u

usage() {
    echo "usage: $0 fast|full BUILD_DIR MAKE FAST_BUILD FAST_UNITS FAST_GOLDENS FAST_PROGRAMS FAST_LEAK [FULL_ACCEPT FULL_SANITIZER] [STAGE]" >&2
    exit 2
}

[ "$#" -ge 8 ] || usage
TIER=$1
BUILD_DIR=$2
MAKE_CMD=$3
shift 3
case "$TIER" in
    fast)
        { [ "$#" -eq 5 ] || [ "$#" -eq 6 ]; } || usage
        FAST_BUILD=$1 FAST_UNITS=$2 FAST_GOLDENS=$3 FAST_PROGRAMS=$4 FAST_LEAK=$5
        STAGE_ONLY=${6-}
        FULL_ACCEPT= FULL_SANITIZER=
        ;;
    full)
        { [ "$#" -eq 7 ] || [ "$#" -eq 8 ]; } || usage
        FAST_BUILD=$1 FAST_UNITS=$2 FAST_GOLDENS=$3 FAST_PROGRAMS=$4 FAST_LEAK=$5
        FULL_ACCEPT=$6 FULL_SANITIZER=$7
        shift 7
        STAGE_ONLY=${1-}
        ;;
    *) usage ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
C_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
CHECK_DIR=$BUILD_DIR/check
STAGES=$BUILD_DIR/stages
LOGS=$CHECK_DIR/logs
SAMPLES=$CHECK_DIR/du-samples.txt
MONITOR=$CHECK_DIR/du-monitor-active
CASE_MANIFEST=$SCRIPT_DIR/leakcheck_cases.txt
mkdir -p "$CHECK_DIR" "$STAGES" "$LOGS"
rm -f "$CHECK_DIR"/*.status "$CHECK_DIR"/*.metrics "$SAMPLES"

cpu_cap=${GATE_CPU_CAP:-4}
job_rss=${GATE_JOB_RSS_KIB:-1572864}
reserve=${GATE_MEMORY_RESERVE_KIB:-8388608}
cpu_count=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
available=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo 2>/dev/null)
[ -n "$available" ] || available=$((job_rss + reserve))
memory_jobs=$(((available - reserve) / job_rss))
[ "$memory_jobs" -ge 1 ] || memory_jobs=1
total_jobs=$cpu_cap
[ "$total_jobs" -le "$cpu_count" ] || total_jobs=$cpu_count
[ "$total_jobs" -le "$memory_jobs" ] || total_jobs=$memory_jobs
[ "$total_jobs" -ge 1 ] || total_jobs=1
echo "resource-cap: jobs=$total_jobs (cpu=$cpu_count, memory=$memory_jobs, available_kib=$available, reserve_kib=$reserve, job_rss_kib=$job_rss)"

GATE_STAGE_JOBS=${GATE_STAGE_JOBS:-fast:1,full-normal:1,full-sanitizer:1}
jobs_for() {
    wanted=$1
    result=1
    old_ifs=$IFS
    IFS=,
    for pair in $GATE_STAGE_JOBS; do
        key=${pair%%:*}
        value=${pair#*:}
        if [ "$key" = "$wanted" ]; then result=$value; break; fi
    done
    IFS=$old_ifs
    [ "$result" -ge 1 ] 2>/dev/null || result=1
    [ "$result" -le "$total_jobs" ] || result=$total_jobs
    printf '%s' "$result"
}

: > "$SAMPLES"
: > "$MONITOR"
sample_disk() {
    while [ -f "$MONITOR" ]; do
        blocks=$(du -s "$BUILD_DIR" 2>/dev/null | awk '{print $1}')
        [ -n "$blocks" ] && printf '%s\n' "$blocks" >> "$SAMPLES"
        sleep 1
    done
}
sample_disk &
MONITOR_PID=$!


make_stage() {
    name=$1 build=$2 jobs=$3 targets=$4 mode=$5 smoke=$6
    log=$LOGS/$name.log
    metrics=$LOGS/$name.metrics
    status_file=$CHECK_DIR/$name.status
    start=$(date +%s)
    if [ -z "$targets" ]; then
        printf '%s PASS 0 seconds\n' "$name" > "$status_file"
        return 0
    fi
    mkdir -p "$build/tmp"
    (
        export TMPDIR="$build/tmp"
        if [ "$mode" = sanitizer ]; then
            export ASAN_OPTIONS=detect_leaks=1
            export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
        fi
        set -f
        set -- $targets
        set -- "$@"
        if [ "$smoke" = yes ]; then
            "$MAKE_CMD" -C "$C_DIR" -j"$jobs" --output-sync=target \
                BUILD="$build" MKIMAGE="$build/mkimage" \
                BENCH_RUNS=1 BENCH_ADDNUM_RUNS=1 "$@"
        else
            if [ "$mode" = sanitizer ]; then
                "$MAKE_CMD" -C "$C_DIR" -j"$jobs" --output-sync=target \
                    BUILD="$build" LEAK="$build" MKIMAGE="$build/mkimage" \
                    CFLAGS='-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer' \
                    LEAKCHECK_CFLAGS='-O2 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer' \
                    LDFLAGS='-fsanitize=address,undefined' "$@"
            else
                "$MAKE_CMD" -C "$C_DIR" -j"$jobs" --output-sync=target \
                    BUILD="$build" MKIMAGE="$build/mkimage" "$@"
            fi
        fi
    ) > "$log" 2>&1
    rc=$?
    end=$(date +%s)
    elapsed=$((end - start))
    printf 'wall_seconds=%s\n' "$elapsed" > "$metrics"
    if [ "$rc" -eq 0 ]; then
        printf '%s PASS %s seconds\n' "$name" "$elapsed" > "$status_file"
    else
        printf '%s FAIL %s seconds\n' "$name" "$elapsed" > "$status_file"
    fi
    return "$rc"
}

clean_stage() {
    name=$1 build=$2 jobs=$3 targets=$4 mode=$5 smoke=$6
    make_stage "$name" "$build" "$jobs" "$targets" "$mode" "$smoke"
    rc=$?
    [ "$rc" -eq 0 ] && rm -rf "$build"
    return "$rc"
}

run_normal() {
    build=$STAGES/full-normal
    rm -rf "$build"
    mkdir -p "$build"
    normal_targets="$FAST_BUILD $FAST_UNITS $FAST_GOLDENS $FAST_PROGRAMS $FULL_ACCEPT"
    jobs=$(jobs_for full-normal)
    make_stage full-normal "$build" "$jobs" "$normal_targets" normal yes
    rc=$?
    [ "$rc" -eq 0 ] && rm -rf "$build"
    return "$rc"
}

run_leak_pool() {
    name=full-sanitizer
    build=$STAGES/$name
    log=$LOGS/$name.log
    status_file=$CHECK_DIR/$name.status
    case_root=$LOGS/$name-cases
    rm -rf "$case_root"
    mkdir -p "$build/tmp" "$case_root"
    jobs=1
    start=$(date +%s)
    cases=$(awk 'NF {n++} END {print n+0}' "$CASE_MANIFEST")
    if [ "$cases" -ne 335 ]; then
        echo "leakcheck inventory: FAIL: expected 335, got $cases" >> "$log"
        printf '%s FAIL 0 seconds\n' "$name" > "$status_file"
        rm -rf "$build"; return 1
    fi
    i=0
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        worker=0
        printf '%s\n' "$label" >> "$case_root/worker-$worker.list"
        i=$((i + 1))
    done < "$CASE_MANIFEST"
    i=0
    pids=
    while [ "$i" -lt "$jobs" ]; do
        case_list=$case_root/worker-$i.list
        if [ -s "$case_list" ]; then
            (
                export TMPDIR="$build/tmp"
                export ASAN_OPTIONS=detect_leaks=1
                export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
                "$MAKE_CMD" -C "$C_DIR" -j1 --output-sync=target \
                    BUILD="$build" LEAK="$build" MKIMAGE="$build/mkimage" \
                    LEAK_ONLY_FILE="$case_list" \
                    LEAK_WORK="$build/cases/worker-$i" leakcheck-run-cases
            ) > "$case_root/worker-$i.log" 2>&1 &
            pids="$pids $!"
        fi
        i=$((i + 1))
    done
    pool_rc=0
    for pid in $pids; do wait "$pid" || pool_rc=1; done
    for case_log in "$case_root"/worker-*.log; do
        [ -f "$case_log" ] || continue
        cat "$case_log" >> "$log"
        grep -E 'leakcheck .*: FAIL|FAIL: no case named' "$case_log" >> "$log" || :
    done
    if [ "$pool_rc" -eq 0 ]; then
        negative_list=$case_root/nonexistent-label.list
        negative_log=$case_root/nonexistent-label.log
        IFS= read -r first_label < "$CASE_MANIFEST"
        printf '%s\n%s\n' "$first_label" \
            'task142-nonexistent-leak-label' > "$negative_list"
        (
            export TMPDIR="$build/tmp"
            export ASAN_OPTIONS=detect_leaks=1
            export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
            "$MAKE_CMD" -C "$C_DIR" -j1 --output-sync=target \
                BUILD="$build" LEAK="$build" MKIMAGE="$build/mkimage" \
                LEAK_ONLY_FILE="$negative_list" \
                LEAK_WORK="$build/cases/nonexistent-label" leakcheck-run-cases
        ) > "$negative_log" 2>&1
        negative_rc=$?
        missing_line='leakcheck: FAIL: requested label did not execute: task142-nonexistent-leak-label'
        if [ "$negative_rc" -eq 0 ] || ! grep -Fq "$missing_line" "$negative_log"; then
            echo "leakcheck inventory negative: FAIL: missing-label list was accepted or unnamed" >> "$log"
            cat "$negative_log" >> "$log"
            pool_rc=1
        else
            echo "leakcheck inventory negative: PASS: $missing_line" >> "$log"
        fi
        cat "$negative_log" >> "$log"
    fi
    (
        export TMPDIR="$build/tmp"
        export ASAN_OPTIONS=detect_leaks=1
        export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
        "$MAKE_CMD" -C "$C_DIR" -j1 --output-sync=target \
            BUILD="$build" LEAK="$build" MKIMAGE="$build/mkimage" \
            LEAK_WORK="$build/selftest" leakcheck-run-selftest
    ) > "$case_root/self-test.log" 2>&1 || pool_rc=1
    cat "$case_root/self-test.log" >> "$log"
    end=$(date +%s)
    elapsed=$((end - start))
    printf 'wall_seconds=%s\n' "$elapsed" > "$LOGS/$name.metrics"
    if [ "$pool_rc" -eq 0 ]; then
        printf '%s PASS %s seconds\n' "$name" "$elapsed" > "$status_file"
        return 0
    fi
    grep -E 'leakcheck .*: FAIL|FAIL: no case named' "$log" || \
        echo "FAIL TARGET leakcheck-worker"
    printf '%s FAIL %s seconds\n' "$name" "$elapsed" > "$status_file"
    return 1
}

prune_passed_sanitizer_outputs() {
    build=$1
    # These acceptance outputs are logged and verified before leak cases run.
    # The leak runner rebuilds only its own inputs, so release their large
    # generated corpora before the next stage starts.
    rm -rf "$build/record-buffers" "$build/structured-rules"
}

run_selected() {
    case "$STAGE_ONLY" in
        fast-build) clean_stage fast-build "$STAGES/fast-build" "$total_jobs" "$FAST_BUILD" normal no ;;
        fast-unit) clean_stage fast-unit "$STAGES/fast-unit" "$total_jobs" "$FAST_UNITS" normal no ;;
        fast-golden) clean_stage fast-golden "$STAGES/fast-golden" "$total_jobs" "$FAST_GOLDENS" normal no ;;
        fast-programs) clean_stage fast-programs "$STAGES/fast-programs" "$total_jobs" "$FAST_PROGRAMS" normal no ;;
        fast-leak) clean_stage fast-leak "$STAGES/fast-leak" "$(jobs_for fast)" "$FAST_LEAK" normal no ;;
        full-normal) [ "$TIER" = full ] || usage; run_normal ;;
        full-accept) [ "$TIER" = full ] || usage; clean_stage full-accept "$STAGES/full-accept" "$(jobs_for full-normal)" "$FULL_ACCEPT" normal yes ;;
        full-sanitizer)
            [ "$TIER" = full ] || usage
            build=$STAGES/full-sanitizer
            rm -rf "$build"
            mkdir -p "$build"
            make_stage full-sanitizer "$build" "$(jobs_for full-sanitizer)" "$FULL_SANITIZER" sanitizer no || return 1
            prune_passed_sanitizer_outputs "$build"
            run_leak_pool
            rc=$?
            [ "$rc" -eq 0 ] && rm -rf "$build"
            return "$rc"
            ;;
        *) usage ;;
    esac
}

failed=0
if [ -n "$STAGE_ONLY" ]; then
    run_selected || failed=1
elif [ "$TIER" = fast ]; then
    fast_targets="$FAST_BUILD $FAST_UNITS $FAST_GOLDENS $FAST_PROGRAMS $FAST_LEAK"
    run_make_name=fast
    clean_stage "$run_make_name" "$STAGES/fast" "$(jobs_for fast)" \
        "$fast_targets" normal no || failed=1
else
    run_normal || failed=1
    sanitizer_build=$STAGES/full-sanitizer
    rm -rf "$sanitizer_build"
    mkdir -p "$sanitizer_build"
    make_stage full-sanitizer "$sanitizer_build" "$(jobs_for full-sanitizer)" \
        "$FULL_SANITIZER" sanitizer no || failed=1
    if [ "$failed" -eq 0 ]; then
        prune_passed_sanitizer_outputs "$sanitizer_build"
        run_leak_pool || failed=1
        [ "$failed" -eq 0 ] && rm -rf "$sanitizer_build"
    fi
fi

rm -f "$MONITOR"
wait "$MONITOR_PID" 2>/dev/null || :
peak=$(awk 'BEGIN {m=0} $1>m {m=$1} END {print m+0}' "$SAMPLES")
printf '%s\n' "$peak" > "$CHECK_DIR/peak-du-blocks.txt"
hits=$CHECK_DIR/sanitizer-hits.txt
: > "$hits"
for stage_log in "$LOGS"/*.log; do
    [ -f "$stage_log" ] || continue
    grep -n -E 'LeakSanitizer|AddressSanitizer|runtime error' "$stage_log" >> "$hits" || :
done
if [ -s "$hits" ]; then failed=1; fi
for name in full-normal full-sanitizer fast fast-build fast-unit fast-golden fast-programs fast-leak; do
    [ -f "$CHECK_DIR/$name.status" ] || continue
    cat "$CHECK_DIR/$name.status"
    case "$(cat "$CHECK_DIR/$name.status")" in
        *FAIL*)
            grep -E '\*\*\* \[|FAIL TARGET|leakcheck .*: FAIL' \
                "$LOGS/$name.log" 2>/dev/null || :
            ;;
    esac
done
printf 'log-scan %s 0 seconds; peak_disk_blocks=%s\n' \
    "$( [ -s "$hits" ] && echo FAIL || echo PASS )" "$peak"
exit "$failed"
