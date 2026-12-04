#!/bin/sh
# Effect-check hook for clean-room MIT Step 23 Db2 SQL Decimal Truncation &
# CHAR Trailing-Blank PUB400 *PGM ground-truth differential oracle (SQL24OR)
# in c/tests/progress.tsv.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/step23/ROBKRAUDYB_S24_ORACLE.savf"
obj_dir="$work/step23"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_step23: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            SQL24OR)
                "$OBJDUMP" --extract "SQL24OR:PGM" "$obj_dir/SQL24OR.obj" \
                    "$savf" >/dev/null
                rm -rf "$obj_dir/S24T"
                "${IBMILIB:-./build/ibmilib}" runsql "$obj_dir" tests/step23/S24T.sql >/dev/null
                ;;
            *)
                echo "progress_step23: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_step23: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_step23: missing $trace" >&2
            exit 1
        }
        case "$program" in
            SQL24OR)
                test "$(grep -c '"handler":"qsqroute"' "$log")" -ge 10
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CCSID 273/037 string: "1.23|-1.23|4.55|9.99"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f14bf2f3bb60f14bf2f3bbf44bf5f5bbf94bf9f9' "$trace"
                ;;
            *)
                echo "progress_step23: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "progress_step23: unknown mode $mode" >&2
        exit 1
        ;;
esac
