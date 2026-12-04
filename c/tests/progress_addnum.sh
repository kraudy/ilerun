#!/bin/sh
# ADDNUM direct-object effect check: verify the _QRNX_DSPLY output matches
# the native PUB400 message ("Sum of 5 and 7 is 12") and both conversion
# helper services fired.
#
# prepare WORK PROGRAM
# check   WORK PROGRAM
set -eu

cmd=${1:-}
work=${2:-}
program=${3:-}

usage() {
    echo "usage: $0 prepare|check WORK PROGRAM" >&2
    exit 2
}

[ -n "$cmd" ] && [ -n "$work" ] && [ -n "$program" ] || usage

case "$cmd" in
prepare)
    exit 0
    ;;
check)
    trace=$work/$program-c.json
    services=$work/$program.services.jsonl
    [ -f "$trace" ] || {
        echo "progress_addnum: missing $trace" >&2
        exit 1
    }
    [ -f "$services" ] || {
        echo "progress_addnum: missing $services" >&2
        exit 1
    }
    command -v jq >/dev/null 2>&1 || {
        echo "progress_addnum: jq is required" >&2
        exit 1
    }
    if ! jq -e '
            [.steps[] | .effects.calls_added[]?
             | select(.name == "_QRNX_DSPLY") | .args[0]]
            == ["Sum of 5 and 7 is 12"]' "$trace" >/dev/null; then
        echo "progress_addnum: _QRNX_DSPLY output != 'Sum of 5 and 7 is 12'" >&2
        exit 1
    fi
    for h in binary-to-packed-r3 packed-to-zoned-r3; do
        if ! jq -s -e --arg h "$h" '[.[] | select(.handler == $h)] | length >= 1' \
                "$services" >/dev/null; then
            echo "progress_addnum: handler $h did not run" >&2
            exit 1
        fi
    done
    ;;
*)
    usage
    ;;
esac
