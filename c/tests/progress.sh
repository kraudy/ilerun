#!/bin/sh
# Progress gate: how many programs end normally on C services alone.
#
# Each row of progress.tsv runs the program's PEP with --no-recording, so
# replaying any recorded rule is a named stop.  A program counts only when
# the run reaches the return sentinel and its effect check passes.  Every
# other row prints its stop, so the next blocker per program is visible.
# The gate fails when the count drops below --expect (a regression); a
# higher count is reported.
#
# POSIX sh only.
set -eu

PPCRUN=
REFERENCE=
IBMISTORE=
CASE_TOOL=
TABLE=
WORK=
EXPECT=0
KNOWN_EQ=
OBJDUMP=

usage() {
    echo "usage: $0 --ppcrun FILE --reference DIR --table FILE --work DIR" \
         "[--expect N] [--ibmistore FILE] [--case-tool FILE]" \
         "[--known-eq FILE] [--objdump FILE]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --table) TABLE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --expect) EXPECT=$2; shift 2 ;;
        --ibmistore) IBMISTORE=$2; shift 2 ;;
        --case-tool) CASE_TOOL=$2; shift 2 ;;
        --known-eq) KNOWN_EQ=$2; shift 2 ;;
        --objdump) OBJDUMP=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -x "$PPCRUN" ] && [ -d "$REFERENCE" ] && [ -f "$TABLE" ] && [ -n "$WORK" ] \
    || usage
export PPCRUN REFERENCE
[ -n "$IBMISTORE" ] && export IBMISTORE
[ -n "$CASE_TOOL" ] && export CASE_TOOL
[ -n "$KNOWN_EQ" ] && export KNOWN_EQ
[ -n "$OBJDUMP" ] && export OBJDUMP

rm -rf "$WORK"
mkdir -p "$WORK"

# --cl-job in column 3 is the generated job for this program.  QTEMP and
# the library list are run inputs; the command block comes from r4.
root=$(CDPATH= cd "$(dirname "$0")/../.." && pwd)
CORPUS=${IBMI_CORPUS_DIR:-$root}
export IBMI_CORPUS_DIR="$CORPUS"
sh "$root/c/tests/cl_jobs.sh" --work "$WORK" >/dev/null

count=0
total=0
ended=
# Strip comments first so the read loop sees data rows only.
grep -v '^#' "$TABLE" | grep -v '^[[:space:]]*$' >"$WORK/rows"
while IFS='	' read -r program services args inputs effect; do
    total=$((total + 1))
    [ -n "$inputs" ] || inputs=native
    [ -n "$effect" ] || effect=-
    if [ -n "$args" ] && [ "$args" != "-" ]; then
        args=$(printf '%s\n' "$args" | sed \
            -e "s|\$WORK|$WORK|g" \
            -e "s|\.\./objects/|$CORPUS/objects/|g" \
            -e "s|tests/dspf|$CORPUS/c/tests/dspf|g" \
            -e "s|tests/mconsjlennon/|$CORPUS/c/tests/mconsjlennon/|g" \
            -e "s|tests/bbs400/|$CORPUS/c/tests/bbs400/|g")
    fi
    if [ "$effect" != "-" ]; then
        if ! sh "$effect" prepare "$WORK" "$program"; then
            printf 'progress: %-9s stops  effect prepare failed\n' "$program"
            continue
        fi
    fi
    case " $args " in
        *" --obj "*)
            set -- --entry PEP --no-recording
            ;;
        *)
            set -- --fixture "$REFERENCE/$program" --entry PEP --no-recording
            ;;
    esac
    if [ -n "$args" ] && [ "$args" != "-" ]; then
        case " $args " in
            *" --cl-job "*)
                args=$(printf '%s\n' "$args" | sed "s|--cl-job|--cl-job $WORK/jobs/$program.job|")
                ;;
        esac
        # Unquoted on purpose: column 3 is whitespace-separated words.
        # shellcheck disable=SC2086
        set -- "$@" $args
    fi
    if [ "$services" != "-" ]; then
        old_ifs=$IFS
        IFS=,
        for service in $services; do
            set -- "$@" --service "$service"
        done
        IFS=$old_ifs
        set -- "$@" --service-log "$WORK/$program.services.jsonl"
    fi
    if [ "$program" = LOG100 ]; then
        set -- "$@" --user-space-out "$WORK/$program.spaces.json"
    fi
    if [ "$effect" != "-" ]; then
        # The known-in-both check folds the all-C trace from the machine's
        # actual step-0 state, not from the loader image: ppcrun writes the
        # bytes and unknown mask after activation init here.
        set -- "$@" --trace "$WORK/$program-c.json" \
            --image-out "$WORK/$program-post-init.json"
    fi
    set -- "$@" --data-area-out "$WORK/$program.dataarea"
    rc=0
    "$PPCRUN" "$@" >"$WORK/$program.out" 2>"$WORK/$program.err" || rc=$?
    last=$(tail -n 1 "$WORK/$program.out" 2>/dev/null || true)
    if [ "$rc" -eq 0 ] && printf '%s\n' "$last" \
            | grep -q '0xfffffff0: return sentinel$'; then
        if [ "$effect" != "-" ] && ! sh "$effect" check "$WORK" "$program"
        then
            printf 'progress: %-9s stops  effect check failed\n' "$program"
        else
            count=$((count + 1))
            ended="$ended $program"
            printf 'progress: %-9s ENDS   %s steps inputs=%s\n' "$program" \
                "$(printf '%s' "$last" | awk '{print $(NF-3)}')" "$inputs"
        fi
    else
        reason=$(printf '%s' "$last" | sed 's/^.*PEP *//')
        [ -n "$reason" ] || reason=$(sed -n 1p "$WORK/$program.err")
        printf 'progress: %-9s stops  %s\n' "$program" "$reason" \
            | cut -c1-160
    fi
done <"$WORK/rows"

echo "progress: $count of $total programs end normally on C services" \
     "(no recorded rule replayed):${ended:- none}"
if [ "$count" -lt "$EXPECT" ]; then
    echo "progress: FAIL count $count below expected $EXPECT" >&2
    exit 1
fi
