#!/bin/sh

set -u

BIN=
ROOT=
while [ $# -gt 0 ]; do
    case "$1" in
        --bin) BIN=$2; shift 2 ;;
        --root) ROOT=$2; shift 2 ;;
        *) echo "usage: $0 --bin FILE --root DIR" >&2; exit 2 ;;
    esac
done
[ -n "$BIN" ] && [ -n "$ROOT" ] || {
    echo "usage: $0 --bin FILE --root DIR" >&2
    exit 2
}

TMP=$(mktemp "${TMPDIR:-/tmp}/srvpgm-call-negative.XXXXXX") || exit 1
trap 'rm -f "$TMP"' EXIT HUP INT TERM

expect_failure() {
    label=$1
    expected=$2
    needle=$3
    shift 3
    if "$BIN" --root "$ROOT" "$@" >/dev/null 2>"$TMP"; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -ne "$expected" ] || ! grep -F "$needle" "$TMP" >/dev/null; then
        echo "srvpgm-call negative $label: FAIL (exit $rc)" >&2
        cat "$TMP" >&2
        return 1
    fi
    echo "srvpgm-call negative $label: PASS"
}

expect_failure unknown-export 2 "unknown export NO_SUCH_EXPORT" \
    --export NO_SUCH_EXPORT || exit 1
expect_failure wrong-count 2 "expects 2 parameters, got 1" \
    --export ADD --argc 1 || exit 1
expect_failure wrong-size 2 "parameter 1 size 8, expected 4" \
    --export ADD --size 8 || exit 1
