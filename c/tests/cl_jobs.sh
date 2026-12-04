#!/bin/sh
# Generate the CL job files for the three stopped CL programs.
#
# The job supplies only run state: QTEMP, the library list, CL parameter
# values and the explicit variable field bindings.  The command block is
# NOT named here: the service reads the caller's r4 at each scv 0x440000E1
# and resolves that pointer through ibmi_name.c.  No Python.
set -eu

WORK=

usage() {
    echo "usage: $0 --work DIR" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --work) WORK=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$WORK" ] || usage

mkdir -p "$WORK/jobs" "$WORK/lib" "$WORK/out"
for program in ORD100C2 ORD100C ORD500C; do
    qtemp="$WORK/qtemp-$program"
    mkdir -p "$qtemp"
    find "$qtemp" -mindepth 1 -delete
done

# DLTF FILE(DETORD/QTEMP) is the first command of ORD100C2/ORD100C.  A
# QTEMP store is the success-path run input; missing DETORD is the unit
# CPF2105 row.  ibmistore is optional so a job-only caller still works.
ibmistore=$(CDPATH= cd "$(dirname "$0")/../build" && pwd)/ibmistore
corpus=${IBMI_CORPUS_DIR:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
dds=$corpus/dds
if [ -x "$ibmistore" ] && [ -f "$dds/DETORD.PF.dds" ] \
        && [ -f "$dds/SAMREF.PF.dds" ]; then
    for program in ORD100C2 ORD100C; do
        "$ibmistore" create --dds "$dds/DETORD.PF.dds" \
            --ref "$dds/SAMREF.PF.dds" \
            --out "$WORK/qtemp-$program/DETORD"
    done
fi

cat >"$WORK/jobs/ORD100C2.job" <<EOF
qtemp $WORK/qtemp-ORD100C2
lib ROBKRAUDY2 $WORK/lib
var CUID 00001
report $WORK/report-ORD100C2.txt
EOF

cat >"$WORK/jobs/ORD100C.job" <<EOF
qtemp $WORK/qtemp-ORD100C
lib ROBKRAUDY2 $WORK/lib
var CUID 00001
report $WORK/report-ORD100C.txt
EOF

cat >"$WORK/jobs/ORD500C.job" <<EOF
qtemp $WORK/qtemp-ORD500C
lib ROBKRAUDY2 $WORK/lib
var ORD 00001
var PATH $WORK/out
varaddr FILENAME -144 50
report $WORK/report-ORD500C.txt
EOF

echo "cl-jobs: $(ls "$WORK"/jobs/*.job | wc -l) job files"
