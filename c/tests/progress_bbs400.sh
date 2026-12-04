#!/bin/sh
# Effect-check hook for worksofliam__BBS400 & Step 15 PUB400 oracle programs in
# c/tests/progress.tsv. Extracts real PUB400-compiled *PGM objects from
# objects/bbs400/ROBKRAUDYB_BBS400_ORACLE.savf via $OBJDUMP and verifies both
# service calls and exact IBM i PEP output bytes in the trace.
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf="$root/objects/bbs400/ROBKRAUDYB_BBS400_ORACLE.savf"
obj_dir="$work/bbs400"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_bbs400: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            BBSWINYNR|BBS15OR)
                "$OBJDUMP" --extract "${program}:PGM" "$obj_dir/${program}.obj" \
                    "$savf" >/dev/null
                ;;
            *)
                echo "progress_bbs400: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        trace="$work/$program-c.json"
        [ -f "$log" ] || {
            echo "progress_bbs400: missing $log" >&2
            exit 1
        }
        [ -f "$trace" ] || {
            echo "progress_bbs400: missing $trace" >&2
            exit 1
        }
        case "$program" in
            BBSWINYNR)
                test "$(grep -c '"handler":"db-open"' "$log")" -ge 1
                test "$(grep -c '"handler":"ws-exfmt"' "$log")" -ge 1
                test "$(grep -c '"handler":"db-close"' "$log")" -ge 1
                # Verify PEP param 1 (pAnswer at 0x3000b0) received CP037 'Y' (0xe8)
                grep -q '"0x00000000003000b0"' "$trace"
                grep -q '"hex":"e8"' "$trace"
                ;;
            BBS15OR)
                test "$(grep -c '"handler":"dt-ext"' "$log")" -ge 3
                test "$(grep -c '"handler":"dt-cvt"' "$log")" -ge 1
                test "$(grep -c '"handler":"dt-sub"' "$log")" -ge 1
                test "$(grep -c '"handler":"dt-inc"' "$log")" -ge 1
                # Verify PEP param 0 (pOut at 0x300280) received exact IBM i
                # CP037/273 string: "GYC-A1B2C3-23-2020-05-16-07-OK"
                grep -q '"0x0000000000300280"' "$trace"
                grep -q 'c7e8c360c1f1c2f2c3f360f2f360f2f0f2f060f0f560f1f660f0f760d6d2' "$trace"
                ;;
            *)
                echo "progress_bbs400: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
