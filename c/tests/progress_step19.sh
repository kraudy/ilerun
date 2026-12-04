#!/bin/sh
# Effect-check hook for clean-room MIT Step 19 PUB400 *PGM + *SRVPGM
# ground-truth differential oracle in c/tests/progress.tsv.
# Extracts real PUB400-compiled S19OR (*PGM) and S19UTL (*SRVPGM) objects from
# objects/step19/ROBKRAUDYB_S19_ORACLE.savf via $OBJDUMP and verifies both
# service calls (including _QRNX_DT_CMP inside the bound *SRVPGM) and exact
# IBM i PEP output bytes in the trace.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/step19/ROBKRAUDYB_S19_ORACLE.savf"
obj_dir="$work/step19"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_step19: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            S19OR)
                "$OBJDUMP" --extract "S19OR:PGM" "$obj_dir/S19OR.obj" \
                    "$savf" >/dev/null
                "$OBJDUMP" --extract "S19UTL:SRVPGM" "$obj_dir/S19UTL.obj" \
                    "$savf" >/dev/null
                ;;
            *)
                echo "progress_step19: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_step19: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_step19: missing $trace" >&2
            exit 1
        }
        case "$program" in
            S19OR)
                test "$(grep -c '"handler":"dt-chk"' "$log")" -ge 2
                test "$(grep -c '"handler":"dt-cvt"' "$log")" -ge 3
                test "$(grep -c '"handler":"dt-cmp"' "$log")" -ge 2
                test "$(grep -c '"handler":"dt-inc"' "$log")" -ge 5
                test "$(grep -c '"handler":"dt-sub"' "$log")" -ge 5
                test "$(grep -c '"handler":"packed-div-256"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-mul-mem"' "$log")" -ge 1
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CCSID 273 string:
                # "1111|12.37,162.32|2026-07-22|140.50:2|INV-0042/TAG-0007"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f1f1f1f1bbf1f24bf3f76bf1f6f24bf3f2bbf2f0f2f660f0f760f2f2bbf1f4f04bf5f07af2bbc9d5e560f0f0f4f261e3c1c760f0f0f0f7' "$trace"
                ;;
            *)
                echo "progress_step19: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
