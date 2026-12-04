#!/bin/sh
# Effect-check hook for McOnSJLennon programs in c/tests/progress.tsv.
# Extracts objects from committed objects/mconsjlennon/*.savf via $OBJDUMP
# and verifies service calls (and DATEADJR's computed poOutDate in the trace).
set -eu

mode=$1
work=$2
program=$3

root=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
savf_dir="$root/objects/mconsjlennon"
obj_dir="$work/mconsjlennon"

case "$mode" in
    prepare)
        [ -x "${OBJDUMP:-}" ] || {
            echo "progress_mconsjlennon: OBJDUMP not set" >&2
            exit 1
        }
        mkdir -p "$obj_dir"
        case "$program" in
            BTIR)
                "$OBJDUMP" --extract BTIR:PGM "$obj_dir/BTIR.obj" \
                    "$savf_dir/ROBKRAUDYB_BTIR.savf" >/dev/null
                "$OBJDUMP" --extract SRV_BASE36:SRVPGM \
                    "$obj_dir/SRV_BASE36.obj" \
                    "$savf_dir/ROBKRAUDYB_SRV_BASE36.savf" >/dev/null
                ;;
            BOOTH)
                "$OBJDUMP" --extract BOOTH:PGM "$obj_dir/BOOTH.obj" \
                    "$savf_dir/ROBKRAUDYB_BOOTH.savf" >/dev/null
                ;;
            DATEADJR)
                "$OBJDUMP" --extract DATEADJR:PGM "$obj_dir/DATEADJR.obj" \
                    "$savf_dir/ROBKRAUDYB_DATEADJR.savf" >/dev/null
                ;;
            DATEADJC)
                "$OBJDUMP" --extract DATEADJC:PGM "$obj_dir/DATEADJC.obj" \
                    "$savf_dir/ROBKRAUDYB_DATEADJC.savf" >/dev/null
                mkdir -p "$work/jobs" "$obj_dir/dateadjc-qtemp"
                printf 'qtemp %s\n' "$obj_dir/dateadjc-qtemp" \
                    >"$work/jobs/DATEADJC.job"
                ;;
            *)
                echo "progress_mconsjlennon: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    check)
        log="$work/$program.services.jsonl"
        [ -f "$log" ] || {
            echo "progress_mconsjlennon: missing $log" >&2
            exit 1
        }
        case "$program" in
            BTIR)
                test "$(grep -c '"handler":"db-open"' "$log")" -eq 1
                test "$(grep -c '"handler":"ws-exfmt"' "$log")" -eq 4
                test "$(grep -c '"handler":"qrnx-xlate"' "$log")" -eq 4
                test "$(grep -c '"handler":"db-close"' "$log")" -eq 1
                ;;
            BOOTH)
                test "$(grep -c '"handler":"resolve-pointer"' "$log")" -eq 1
                test "$(grep -c '"handler":"db-open"' "$log")" -eq 1
                test "$(grep -c '"handler":"ws-exfmt"' "$log")" -eq 3
                test "$(grep -c '"handler":"db-close"' "$log")" -eq 1
                ;;
            DATEADJR)
                test "$(grep -c '"handler":"dt-cvt"' "$log")" -ge 2
                test "$(grep -c '"handler":"dt-inc"' "$log")" -eq 1
                # Verify poOutDate (PEP param 1 at 0x3000b0) received
                # CP037 "2026-12-02" (f2f0f2f660f1f260f0f2) in the trace.
                trace="$work/$program-c.json"
                [ -f "$trace" ]
                grep -q '"0x00000000003000b0"' "$trace"
                grep -q 'f2f0f2f660f1f260f0f2' "$trace"
                ;;
            DATEADJC)
                test "$(grep -c '"handler":"cl-command"' "$log")" -ge 4
                # Verify PEP param 0 (&JOBFMT at 0x300090) = "*YMD" (5ce8d4c4)
                # and PEP param 1 (&SYSVALFMT at 0x3000b0) = "YMD" (e8d4c4).
                trace="$work/$program-c.json"
                [ -f "$trace" ]
                grep -q '5ce8d4c4' "$trace"
                grep -q 'e8d4c4' "$trace"
                ;;
            *)
                echo "progress_mconsjlennon: unknown program $program" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "usage: $0 prepare|check WORK PROGRAM" >&2
        exit 2
        ;;
esac
