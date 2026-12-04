#!/bin/sh
# Suite-wrapper regression helper (task 105 fix).
#
# The frozen stub runner executes each suite in one child process, so a
# recovering UBSan report can accompany exit status 0.  The bounded wrapper
# must reject sanitizer text in either stream regardless of that status.
# These modes also pin the other bounded-runner failure classes so the
# wrapper cannot collapse them into a generic status check.
set -u

mode=${1:-sanitizer-stderr}

case "$mode" in
    sanitizer-stderr)
        echo "runtime error: planted test diagnostic" >&2
        exit 0
        ;;
    sanitizer-stdout)
        echo "AddressSanitizer: planted test diagnostic"
        exit 0
        ;;
    clean)
        echo "golden planted: PASS (clean suite output)"
        exit 0
        ;;
    status)
        echo "golden planted: FAIL: planted status" >&2
        exit 2
        ;;
    kill)
        kill -KILL $$
        ;;
    sleep)
        sleep 30
        ;;
    *)
        echo "fake_stub_suite: bad mode $mode" >&2
        exit 2
        ;;
esac
