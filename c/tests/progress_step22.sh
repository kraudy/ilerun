#!/bin/sh
# Effect-check hook for clean-room MIT Step 22 Money-Math PUB400 *PGM
# ground-truth differential oracle (MON22OR) in c/tests/progress.tsv.
# Extracts real PUB400-compiled MON22OR (*PGM) from
# objects/step22/ROBKRAUDYB_S22_ORACLE.savf via $OBJDUMP and verifies both
# 256-bit/64-bit packed-decimal services and exact IBM i PEP output bytes.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/step22/ROBKRAUDYB_S22_ORACLE.savf"
obj_dir="$work/step22"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_step22: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            MON22OR)
                "$OBJDUMP" --extract "MON22OR:PGM" "$obj_dir/MON22OR.obj" \
                    "$savf" >/dev/null
                ;;
            *)
                echo "progress_step22: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_step22: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_step22: missing $trace" >&2
            exit 1
        }
        case "$program" in
            MON22OR)
                test "$(grep -c '"handler":"packed-add-256"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-div-64"' "$log")" -ge 2
                test "$(grep -c '"handler":"packed-div-256"' "$log")" -ge 1
                test "$(grep -c '"handler":"qrnx-get-dec-num"' "$log")" -ge 7
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CCSID 273 string:
                # "100.00|99.99|.333333|.1667|.1666|1.24|-1.24|1.23|1.23|3,-3,2|333333.33"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f1f0f04bf0f0bbf9f94bf9f9bb4bf3f3f3f3f3f3bb4bf1f6f6f7bb4bf1f6f6f6bbf14bf2f4bb60f14bf2f4bbf14bf2f3bbf14bf2f3bbf36b60f36bf2bbf3f3f3f3f3f34bf3f3' "$trace"
                ;;
            *)
                echo "progress_step22: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
