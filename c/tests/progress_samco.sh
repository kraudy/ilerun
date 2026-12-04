#!/bin/sh
# Effect-check hook for SAMCO & Step 14 PUB400 oracle programs in c/tests/progress.tsv.
# Extracts real PUB400-compiled *PGM objects from objects/samco/ROBKRAUDYB_SAMCO_ORACLE.savf
# via $OBJDUMP and verifies both service calls and exact IBM i PEP output bytes in the trace.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/samco/ROBKRAUDYB_SAMCO_ORACLE.savf"
obj_dir="$work/samco"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_samco: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            DAT002|STEP14OR)
                "$OBJDUMP" --extract "${program}:PGM" "$obj_dir/${program}.obj" \
                    "$savf" >/dev/null
                ;;
            *)
                echo "progress_samco: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_samco: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_samco: missing $trace" >&2
            exit 1
        }
        case "$program" in
            DAT002)
                test "$(grep -c '"handler":"dt-cvt"' "$log")" -ge 1
                # Verify PEP param 1 (date at 0x3000b0) received CP037/273 "1940-01-01"
                # (f1f9f4f060f0f160f0f1) and SQL_State received "00000" (f0f0f0f0f0).
                grep -q '"0x00000000003000b0"' "$trace"
                grep -q 'f1f9f4f060f0f160f0f1' "$trace"
                grep -q 'f0f0f0f0f0' "$trace"
                ;;
            STEP14OR)
                test "$(grep -c '"handler":"packed-to-zoned-r3"' "$log")" -ge 4
                # Verify PEP param 0 (pOut at 0x300090) received the exact 68-byte IBM i
                # CCSID 273 string:
                # "ART001:49.95|ART002:12.50|.00|&=amp;,<=lt;,>=gt;|50.00|ORIG_TAG|ORIG"
                grep -q '"0x0000000000300090"' "$trace"
                grep -q 'c1d9e3f0f0f17af4f94bf9f5bbc1d9e3f0f0f27af1f24bf5f0bb4bf0f0bb507e8194975e6b4c7e93a35e6b6e7e87a35ebbf5f04bf0f0bbd6d9c9c76de3c1c7bbd6d9c9c7' "$trace"
                ;;
            *)
                echo "progress_samco: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
