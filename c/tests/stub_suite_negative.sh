#!/bin/sh
# Regression for the bounded suite wrapper (task 105 fix).
#
# stub_golden executes a whole suite in one process, so its own stderr can
# carry a recovering sanitizer report while the process still exits 0.  The
# wrapper must reject that text in either stream regardless of status, and it
# must still forward a clean suite and fail loudly on a nonzero status, a
# SIGKILL and a timeout.  Run from c/:
#
#   sh tests/stub_suite_negative.sh build/suite_run
set -u

wrapper=${1:?wrapper}
work=${2:-build/stub-suite-negative}
fake=tests/fake_stub_suite.sh
status=0

rm -rf "$work"
mkdir -p "$work"

run_reject() {
    label=$1
    needle=$2
    shift 2
    log=$work/$label.log
    if "$@" >"$log" 2>&1; then
        echo "stub-suite-negative: $label was accepted"
        cat "$log"
        status=1
        return
    fi
    if ! grep -q "$needle" "$log"; then
        echo "stub-suite-negative: $label did not report '$needle'"
        cat "$log"
        status=1
    fi
}

run_accept() {
    label=$1
    needle=$2
    shift 2
    log=$work/$label.log
    if ! "$@" >"$log" 2>&1; then
        echo "stub-suite-negative: $label failed"
        cat "$log"
        status=1
        return
    fi
    if ! grep -q "$needle" "$log"; then
        echo "stub-suite-negative: $label lost the suite output"
        cat "$log"
        status=1
    fi
}

# A status-0 UBSan report is the regression this wrapper exists for.
run_reject sanitizer-stderr "sanitizer diagnostic" \
    "$wrapper" --label planted -- sh "$fake" sanitizer-stderr
run_reject sanitizer-stdout "sanitizer diagnostic" \
    "$wrapper" --label planted -- sh "$fake" sanitizer-stdout
# Other bounded-runner classes must not collapse into a passing status.
run_reject status "exit 2" "$wrapper" --label planted -- sh "$fake" status
run_reject signal "signal" "$wrapper" --label planted -- sh "$fake" kill
run_reject timeout "timed out" "$wrapper" --label planted \
    --timeout-ms 100 -- sh "$fake" sleep
# A clean suite keeps its output and passes.
run_accept clean "clean suite output" \
    "$wrapper" --label planted -- sh "$fake" clean

if [ "$status" -eq 0 ]; then
    echo "stub-suite-negative: PASS (status-0 sanitizer text rejected)"
fi
exit "$status"
