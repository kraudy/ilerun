#!/bin/sh
# Effect-check hook for beshenyi-kaban__arpost & dodikibmi__ibmi-inventory
# Step 16 PUB400 oracle programs in c/tests/progress.tsv. Extracts real
# PUB400-compiled *PGM objects from objects/step16/ROBKRAUDYB_S16_ORACLE.savf
# via $OBJDUMP and verifies both service calls and exact IBM i PEP output bytes
# in the trace.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/step16/ROBKRAUDYB_S16_ORACLE.savf"
obj_dir="$work/step16"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_step16: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            AR16OR|INV16OR)
                "$OBJDUMP" --extract "${program}:PGM" "$obj_dir/${program}.obj" \
                    "$savf" >/dev/null
                ;;
            *)
                echo "progress_step16: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_step16: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_step16: missing $trace" >&2
            exit 1
        }
        case "$program" in
            AR16OR)
                test "$(grep -c '"handler":"packed-mul-128"' "$log")" -ge 3
                test "$(grep -c '"handler":"packed-div-256"' "$log")" -ge 4
                test "$(grep -c '"handler":"packed-shift-256"' "$log")" -ge 4
                test "$(grep -c '"handler":"packed-mul-mem"' "$log")" -ge 2
                test "$(grep -c '"handler":"packed-shift-mem"' "$log")" -ge 2
                test "$(grep -c '"handler":"packed-copy-mem"' "$log")" -ge 2
                test "$(grep -c '"handler":"dt-sub"' "$log")" -ge 2
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CP037/273 string: "1481.25-221.92-15.00-5-52-102"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f1f4f8f14bf2f560f2f2f14bf9f260f1f54bf0f060f560f5f260f1f0f2' "$trace"
                ;;
            INV16OR)
                test "$(grep -c '"handler":"dt-inc"' "$log")" -ge 5
                test "$(grep -c '"handler":"dt-dec"' "$log")" -ge 1
                test "$(grep -c '"handler":"dt-cvt"' "$log")" -ge 1
                test "$(grep -c '"handler":"packed-to-zoned-r3"' "$log")" -ge 2
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CP037/273 string: "2026-03-04-DN100-BOLT10-65-2-INV_OK"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'f2f0f2f660f0f360f0f460c4d5f1f0f060c2d6d3e3f1f060f6f560f260c9d5e56dd6d2' "$trace"
                ;;
            *)
                echo "progress_step16: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
