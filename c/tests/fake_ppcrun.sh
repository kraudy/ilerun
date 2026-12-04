#!/bin/sh
# Test/support: fake ppcrun for bench_modes mutation proof (task 96).
# It emits a valid bench row or one planted defect selected by
# BENCH_FAKE_MODE.  A crash is a SIGKILL so the launcher sees a signal.
set -u

mode=obj
entry=PEP
while [ $# -gt 0 ]; do
    case "$1" in
        --fixture)
            mode=fixture
            shift
            ;;
        --obj)
            mode=obj
            shift
            ;;
        --entry)
            entry=${2:-PEP}
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done
case "$entry" in
    ADDART) steps=652 ;;
    *) steps=742 ;;
esac
support="ADDART-$mode-execution"

emit() {
    echo "bench mode=$1 entry=$2 steps=$3 load_seconds=0.001 run_seconds=0.001 total_seconds=0.002 steps_per_second=742000 peak_rss_kb=1234 support=$4 trace=off comparison=off"
}

fake=${BENCH_FAKE_MODE:-ok}
case "$fake" in
    ok)
        emit "$mode" "$entry" "$steps" "$support"
        ;;
    missing)
        exit 0
        ;;
    duplicate)
        emit "$mode" "$entry" "$steps" "$support"
        emit "$mode" "$entry" "$steps" "$support"
        ;;
    wrong-mode)
        other=fixture
        [ "$mode" = fixture ] && other=obj
        emit "$other" "$entry" "$steps" "ADDART-$other-execution"
        ;;
    wrong-entry)
        emit "$mode" NOPE "$steps" "$support"
        ;;
    wrong-steps)
        emit "$mode" "$entry" 0 "$support"
        ;;
    nonfinite)
        echo "bench mode=$mode entry=$entry steps=$steps load_seconds=nan run_seconds=0.001 total_seconds=0.002 steps_per_second=742000 peak_rss_kb=1234 support=$support trace=off comparison=off"
        ;;
    crash)
        kill -KILL $$
        ;;
    timeout)
        sleep 30
        ;;
    *)
        echo "fake_ppcrun: bad mode $fake" >&2
        exit 2
        ;;
esac
