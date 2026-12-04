#!/bin/sh
# Test/support: fake bench launcher for missing/duplicate launch rows.
set -u

case "${BENCH_FAKE_LAUNCH:-missing}" in
    missing)
        exec "$@"
        ;;
    duplicate)
        echo "launch wall_seconds=0.001 child_maxrss_kb=1234" >&2
        echo "launch wall_seconds=0.001 child_maxrss_kb=1234" >&2
        exec "$@"
        ;;
    *)
        echo "fake_launcher: bad mode" >&2
        exit 2
        ;;
esac
