#!/bin/sh
# LOG100 direct-object effect check: verify the SAMLOG user space contents
# (native name 'SAMLOG    ROBKRAUDY2', size 5000, pos=7, '***', X'00' fill)
# and that all four C services (db-open, quscrtus, qusptrus, db-close) ran.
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
    spaces=$work/$program.spaces.json
    services=$work/$program.services.jsonl
    [ -f "$spaces" ] || {
        echo "progress_log100: missing $spaces" >&2
        exit 1
    }
    [ -f "$services" ] || {
        echo "progress_log100: missing $services" >&2
        exit 1
    }
    command -v jq >/dev/null 2>&1 || {
        echo "progress_log100: jq is required for the user-space check" >&2
        exit 1
    }
    # Native name: 'SAMLOG    ' + INFDS library 'ROBKRAUDY2'.
    # Contents match user-space-accept: pos=7, EBCDIC '***', X'00' fill.
    if ! jq -e --arg name e2c1d4d3d6c740404040d9d6c2d2d9c1e4c4e8f2 '
            (.user_spaces | length) == 1
            and .user_spaces[0].name_ebcdic == $name
            and .user_spaces[0].size == 5000
            and .user_spaces[0].initial == "0x00"
            and (.user_spaces[0].contents | length) == 10000
            and (.user_spaces[0].contents
                 | test("^000000075c5c5c0*$"))' \
            "$spaces" >/dev/null; then
        echo "progress_log100: user-space contents are not pos=7, ***" >&2
        exit 1
    fi
    for h in db-open quscrtus qusptrus db-close; do
        if ! jq -s -e --arg h "$h" '[.[] | select(.handler == $h)] | length >= 1' \
                "$services" >/dev/null; then
            echo "progress_log100: handler $h did not run" >&2
            exit 1
        fi
    done
    ;;
*)
    usage
    ;;
esac
