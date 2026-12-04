#!/bin/sh
# Effect-check hook for WAOmaster__fc-food-chain-ibmi & Anandhexa__InsurancePro
# Step 17 PUB400 oracle programs in c/tests/progress.tsv. Extracts real
# PUB400-compiled *PGM objects from objects/step17/ROBKRAUDYB_S17_ORACLE.savf
# via $OBJDUMP and verifies both service calls and exact IBM i PEP output bytes
# in the trace.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/step17/ROBKRAUDYB_S17_ORACLE.savf"
obj_dir="$work/step17"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_step17: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            FC17OR|INS17OR)
                "$OBJDUMP" --extract "${program}:PGM" "$obj_dir/${program}.obj" \
                    "$savf" >/dev/null
                ;;
            *)
                echo "progress_step17: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_step17: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_step17: missing $trace" >&2
            exit 1
        }
        case "$program" in
            FC17OR)
                test "$(grep -c '"handler":"dt-inc"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-mul-128"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-to-zoned-r3"' "$log")" -ge 2
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CP037/273 string: "FC-DAIRY-042-100-435.00-2026-04-15"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'c6c360c4c1c9d9e860f0f4f260f1f0f060f4f3f54bf0f060f2f0f2f660f0f460f1f5' "$trace"
                ;;
            INS17OR)
                test "$(grep -c '"handler":"packed-mul-64"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-mul-128"' "$log")" -ge 2
                test "$(grep -c '"handler":"packed-div-128"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-div-256"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-shift-256"' "$log")" -ge 2
                test "$(grep -c '"handler":"packed-to-zoned-r3"' "$log")" -ge 3
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CP037/273 string: "2549.53-1200.00-47.07-WATCH"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f2f5f4f94bf5f360f1f2f0f04bf0f060f4f74bf0f760e6c1e3c3c8' "$trace"
                ;;
            *)
                echo "progress_step17: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
