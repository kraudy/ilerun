#!/bin/sh
# ORD900 progress effect check: the run's inputs are the captured PUB400
# case C contents (ORDER rows 7/14/31, ORDER1 logical file over it,
# LASTORDNO 60719), so the effect must equal the native case C image.
#
#   progress_ord900.sh prepare WORK PROGRAM   store equals native before
#   progress_ord900.sh check   WORK PROGRAM   LASTORDNO and ORDER equal native after
#
# POSIX sh only.  The progress gate exports IBMISTORE, CASE_TOOL and
# ORD900_PROGRESS_STORE; the case dump directory is the tracked capture.
set -eu

phase=${1:-}
work=${2:-}
program=${3:-}
corpus_root=${IBMI_CORPUS_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)}
dump=$corpus_root/runtime_dumps/2026-11-16/ord900-cases
store=${ORD900_PROGRESS_STORE:-}
ibmistore=${IBMISTORE:-build/ibmistore}
case_tool=${CASE_TOOL:-build/ord900_case}

[ -n "$phase" ] && [ -n "$work" ] && [ -n "$program" ] || {
    echo "usage: progress_ord900.sh prepare|check WORK PROGRAM" >&2
    exit 2
}
[ "$program" = ORD900 ] || {
    echo "progress_ord900: unexpected program $program" >&2
    exit 1
}
[ -n "$store" ] && [ -d "$store" ] || {
    echo "progress_ord900: missing store $store" >&2
    exit 1
}
for tool in "$ibmistore" "$case_tool"; do
    [ -x "$tool" ] || { echo "progress_ord900: missing $tool" >&2; exit 1; }
done

# Physical ORDER records compare in arrival order, not access-path order.
compare_orders() {
    sort "$1" > "$2.expected"
    sort "$3" > "$2.actual"
    cmp -s "$2.expected" "$2.actual"
}

case $phase in
    prepare)
        "$ibmistore" dump --store "$store" \
            > "$work/$program.orders.prepare.hex"
        "$case_tool" records "$dump/order-C-before-S20261115B.bin" \
            > "$work/$program.orders.native-before.hex"
        compare_orders "$work/$program.orders.native-before.hex" \
            "$work/$program.before" "$work/$program.orders.prepare.hex" \
            || { echo "progress_ord900: store is not the captured case C" >&2
                 exit 1; }
        ;;
    check)
        grep -q '"handler":"data-area"' "$work/$program.services.jsonl" \
            || { echo "progress_ord900: IN *LOCK did not run" >&2
                 exit 1; }
        before=$("$case_tool" dataarea \
            "$dump/lastordno-C-before-S20261115B.bin" | cut -f2)
        after=$("$case_tool" dataarea \
            "$dump/lastordno-C-after-S20261115B.bin" | cut -f1)
        got=$(cut -f2 "$work/$program.dataarea")
        [ "$got" = "$after" ] || {
            echo "progress_ord900: LASTORDNO $got != native $after" \
                 "(input $before)" >&2
            exit 1
        }
        "$ibmistore" dump --store "$store" \
            > "$work/$program.orders.after.hex"
        "$case_tool" records "$dump/order-C-after-S20261115B.bin" \
            > "$work/$program.orders.native-after.hex"
        compare_orders "$work/$program.orders.native-after.hex" \
            "$work/$program.after" "$work/$program.orders.after.hex" \
            || { echo "progress_ord900: ORDER after the run != native case C" >&2
                 exit 1; }
        ;;
    *)
        echo "usage: progress_ord900.sh prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
