#!/bin/sh
# Effect-check hook for ChrisSchild9__BCBS_Test_Insurance_System Step 18 PUB400
# ground-truth differential oracles in c/tests/progress.tsv. Extracts real
# PUB400-compiled *PGM objects from objects/step18/ROBKRAUDYB_S18_ORACLE.savf
# via $OBJDUMP and verifies both service calls and exact IBM i PEP output bytes
# in the trace.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/step18/ROBKRAUDYB_S18_ORACLE.savf"
obj_dir="$work/step18"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_step18: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            BCBS18DT|BCBS18OR)
                "$OBJDUMP" --extract "${program}:PGM" "$obj_dir/${program}.obj" \
                    "$savf" >/dev/null
                ;;
            *)
                echo "progress_step18: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_step18: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_step18: missing $trace" >&2
            exit 1
        }
        case "$program" in
            BCBS18DT)
                test "$(grep -c '"handler":"qrnx-ed-x"' "$log")" -ge 20
                test "$(grep -c '"handler":"dt-chk"' "$log")" -ge 3
                test "$(grep -c '"handler":"dt-cvt"' "$log")" -ge 20
                test "$(grep -c '"handler":"dt-inc"' "$log")" -ge 4
                test "$(grep -c '"handler":"dt-dec"' "$log")" -ge 2
                test "$(grep -c '"handler":"dt-sub"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-div-256"' "$log")" -ge 2
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CP037/273 string:
                # "100-1240229-1250228-1240229-366-1240229-1125.49-1175.52"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f1f0f060f1f2f4f0f2f2f960f1f2f5f0f2f2f860f1f2f4f0f2f2f960f3f6f660f1f2f4f0f2f2f960f1f1f2f54bf4f960f1f1f7f54bf5f2' "$trace"
                ;;
            BCBS18OR)
                test "$(grep -c '"handler":"mi-edit"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-cmp-128"' "$log")" -ge 5
                test "$(grep -c '"handler":"packed-div-mem"' "$log")" -ge 5
                test "$(grep -c '"handler":"packed-add-192"' "$log")" -ge 5
                test "$(grep -c '"handler":"packed-sub-192"' "$log")" -ge 5
                test "$(grep -c '"handler":"packed-div-192"' "$log")" -ge 5
                test "$(grep -c '"handler":"packed-shift-192"' "$log")" -ge 10
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CCSID 273 string: "8/26/26|125.50|890.25|70|120.00|Y"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f861f2f661f2f6bbf1f2f54bf5f0bbf8f9f04bf2f5bbf7f0bbf1f2f04bf0f0bbe8' "$trace"
                # Verify PEP param 1 (pZoned 9S2 at 0x3000b0..0x3000b8): 000088475 (884.75)
                grep -q '"0x00000000003000b4"' "$trace"
                grep -q 'f8f8f4f7f5' "$trace"
                ;;
            *)
                echo "progress_step18: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
