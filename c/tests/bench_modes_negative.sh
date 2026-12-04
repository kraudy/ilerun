#!/bin/sh
# Mutation proof for the C bench_modes driver (task 96).
#
# Each planted defect must fail with the named diagnostic.  The crash helper
# dies by SIGKILL only; the timeout helper is killed by the driver's
# process-group SIGKILL.  Run from c/.
set -u

driver=${1:?driver}
launcher=${2:?launcher}
work=${3:?work directory}
status=0

rm -rf "$work"
mkdir -p "$work"

sanitizer_check() {
    if grep -q -E 'LeakSanitizer|AddressSanitizer|runtime error' "$1"; then
        echo "bench-modes-negative: sanitizer output in $1"
        cat "$1"
        status=1
    fi
}

run_with_fake() {
    label=$1
    fake_mode=$2
    needle=$3
    fake_launcher=${4:-$launcher}
    launch_mode=${5:-missing}
    log=$work/$label.log
    if BENCH_FAKE_MODE=$fake_mode BENCH_FAKE_LAUNCH=$launch_mode \
        "$driver" --ppcrun tests/fake_ppcrun.sh --launcher "$fake_launcher" \
        --obj ../objects/mcontobi/ADDART.obj \
        --setup ../reference/ADDART/setup.json \
        --recording ../reference/ADDART --fixture ../reference/ADDART \
        --entries PEP --repeat 1 --timeout 1 >"$log" 2>&1; then
        echo "bench-modes-negative: $label was accepted"
        cat "$log"
        status=1
        return
    fi
    if ! grep -q "$needle" "$log"; then
        echo "bench-modes-negative: $label did not report '$needle'"
        cat "$log"
        status=1
        return
    fi
    sanitizer_check "$log"
}

# Sanity: the fake's correct row passes through the real launcher.
if ! BENCH_FAKE_MODE=ok "$driver" --ppcrun tests/fake_ppcrun.sh \
    --launcher "$launcher" --obj ../objects/mcontobi/ADDART.obj \
    --setup ../reference/ADDART/setup.json \
    --recording ../reference/ADDART --fixture ../reference/ADDART \
    --entries PEP --repeat 1 --timeout 2 >"$work/ok.log" 2>&1; then
    echo "bench-modes-negative: correct fake row was rejected"
    cat "$work/ok.log"
    status=1
fi
sanitizer_check "$work/ok.log"

run_with_fake missing missing 'bench row missing'
run_with_fake duplicate duplicate 'duplicate bench row'
run_with_fake wrong-mode wrong-mode 'row mode fixture, wanted obj'
run_with_fake wrong-entry wrong-entry 'row entry NOPE'
run_with_fake wrong-steps wrong-steps 'bad steps 0'
run_with_fake nonfinite nonfinite 'non-finite or invalid timing'
run_with_fake crash crash 'launcher exit 1'
run_with_fake timeout timeout 'timed out after 1 s'

run_with_fake missing-launch ok 'launch row missing' tests/fake_launcher.sh missing
run_with_fake duplicate-launch ok 'duplicate launch row' tests/fake_launcher.sh duplicate

# Missing launcher executable: the shared runner reports the launch failure.
if BENCH_FAKE_MODE=ok "$driver" --ppcrun tests/fake_ppcrun.sh \
    --launcher "$work/no-such-launcher" \
    --obj ../objects/mcontobi/ADDART.obj \
    --setup ../reference/ADDART/setup.json \
    --recording ../reference/ADDART --fixture ../reference/ADDART \
    --entries PEP --repeat 1 --timeout 1 >"$work/launch.log" 2>&1; then
    echo "bench-modes-negative: missing launcher was accepted"
    status=1
elif ! grep -q 'cannot start launcher' "$work/launch.log"; then
    echo "bench-modes-negative: missing launcher diagnostic"
    cat "$work/launch.log"
    status=1
fi
sanitizer_check "$work/launch.log"

if [ "$status" -ne 0 ]; then
    exit 1
fi
echo "bench-modes-negative: 8 row/child defects, 2 launch-row defects and a missing launcher rejected"
