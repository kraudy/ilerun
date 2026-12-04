#!/bin/sh
# OPM (OPM CLP) prepare & effect check for progress.sh:
# - prepare delegates ORD100C/ORD100 store setup into an isolated child work
#   directory ($work/opm-child) via progress_ord100c.sh, writes $work/jobs/OPM.job,
#   $work/opm-child/jobs/ORD100C.job, and $work/OPM-ord100c.args so OPM calls
#   ORD100C passing &CUID (00000f) and ORD100C calls ORD100.
# - check verifies OPM's CALL ORD100C/*LIBL, ORD100C's recreated QTEMP/DETORD
#   and CL command report (DLTF, CRTDUPOBJ, OVRDBF, CRTORD, CALL ORD100), and
#   all expected service counts across OPM -> ORD100C -> ORD100.
set -eu

cmd=${1:-}
work=${2:-}
program=${3:-}

usage() {
    echo "usage: $0 prepare|check WORK PROGRAM" >&2
    exit 2
}

[ -n "$cmd" ] && [ -n "$work" ] && [ -n "$program" ] || usage

c_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
repo_root=${IBMI_CORPUS_DIR:-$(CDPATH= cd -- "$c_root/.." && pwd)}
corpus_c=$repo_root/c
ref_root=${REFERENCE:-$repo_root/reference-raw}
child_work=$work/opm-child
qtemp_opm=$work/qtemp-$program
qtemp_child=$child_work/qtemp-ORD100C

case "$cmd" in
prepare)
    rm -rf "$child_work" "$qtemp_opm"
    mkdir -p "$work/jobs" "$qtemp_opm" "$child_work/jobs" "$child_work/lib"
    sh "$c_root/tests/progress_ord100c.sh" prepare "$child_work" ORD100C

    cat >"$work/jobs/$program.job" <<EOF
qtemp $qtemp_opm
lib ROBKRAUDY2 $child_work/lib
var CUID 00000
report $work/report-$program.txt
EOF

    cat >"$child_work/jobs/ORD100C.job" <<EOF
qtemp $qtemp_child
lib ROBKRAUDY2 $child_work/lib
var CUID 00000
report $child_work/report-ORD100C.txt
EOF

    cat >"$work/$program-ord100c.args" <<EOF
--obj $repo_root/objects/mcontobi/ORD100C.obj
--entry PEP
--no-recording
--cl-job $child_work/jobs/ORD100C.job
--child-pgm ORD100=$child_work/ORD100C-ord100.args
--service cl-command
EOF
    ;;
check)
    opm_report=$work/report-$program.txt
    child_report=$child_work/report-ORD100C.txt
    services=$work/$program.services.jsonl
    [ -f "$qtemp_child/DETORD/manifest.json" ] || {
        echo "progress_opm: missing recreated $qtemp_child/DETORD/manifest.json" >&2
        exit 1
    }
    [ -f "$opm_report" ] || {
        echo "progress_opm: missing $opm_report" >&2
        exit 1
    }
    [ -f "$child_report" ] || {
        echo "progress_opm: missing $child_report" >&2
        exit 1
    }
    [ -f "$services" ] || {
        echo "progress_opm: missing $services" >&2
        exit 1
    }
    grep -q "command CALL ORD100C/\\*LIBL" "$opm_report" || {
        echo "progress_opm: $opm_report missing command CALL ORD100C/*LIBL" >&2
        exit 1
    }
    grep -q "command DLTF DETORD/QTEMP deleted" "$child_report" || {
        echo "progress_opm: $child_report missing DLTF DETORD/QTEMP deleted" >&2
        exit 1
    }
    grep -q "command CRTDUPOBJ DETORD/.* -> QTEMP/DETORD duplicated" "$child_report" || {
        echo "progress_opm: $child_report missing CRTDUPOBJ DETORD -> QTEMP/DETORD" >&2
        exit 1
    }
    grep -q "override TMPDETORD -> QTEMP/DETORD" "$child_report" || {
        echo "progress_opm: $child_report missing override TMPDETORD -> QTEMP/DETORD" >&2
        exit 1
    }
    grep -q "user command CRTORD PGM(ORD100) CUID(00000)" "$child_report" || {
        echo "progress_opm: $child_report missing CRTORD PGM(ORD100) CUID(00000)" >&2
        exit 1
    }
    grep -q "command CALL ORD100/\\*LIBL" "$child_report" || {
        echo "progress_opm: $child_report missing command CALL ORD100/*LIBL" >&2
        exit 1
    }
    check_count() {
        svc=$1
        want=$2
        got=$(jq -s --arg h "$svc" '[.[] | select(.handler == $h)] | length' "$services")
        [ "$got" -eq "$want" ] || {
            echo "progress_opm: $svc count=$got, expected $want" >&2
            exit 1
        }
    }
    check_count opm-zero-fill 1
    check_count opm-pco-ptr 1
    check_count cl-command 9
    check_count db-open 6
    check_count db-close 4
    check_count qsqroute 5
    check_count ws-write 3
    check_count ws-exfmt 1
    ;;
*)
    usage
    ;;
esac
