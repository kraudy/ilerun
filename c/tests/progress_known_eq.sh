#!/bin/sh
# Data-driven known-in-both effect check: compare the all-C trace with the
# frozen reference trace of the recorded run, with no service enabled in the
# baseline.  The baseline is the committed trace, not a second run through
# this branch's handlers.  KNOWN_EQ_BASELINE may name another frozen trace
# (LOG100 uses its committed recorded-OPEN trace).
#
# Each side is folded from its own initial state.  By default both use the
# fixture's committed image-PEP.  KNOWN_EQ_A_IMAGE_JSON/.BIN name the
# baseline's own step-0 image (LOG100's recorded run applied activation init,
# so its frozen image is the post-init one), and KNOWN_EQ_B_IMAGE_JSON/.BIN
# name the all-C run's step-0 image, which ppcrun writes after activation
# init and before the first instruction.  No address is listed here.
#
# prepare WORK PROGRAM
# check  WORK PROGRAM
set -eu

cmd=${1:-}
work=${2:-}
program=${3:-}

usage() {
    echo "usage: $0 prepare|check WORK PROGRAM" >&2
    exit 2
}

[ -n "$cmd" ] && [ -n "$work" ] && [ -n "$program" ] || usage

case "$cmd" in
prepare)
    exit 0
    ;;
check)
    allc=$work/$program-c.json
    ref=${KNOWN_EQ_BASELINE:-$REFERENCE/$program/trace-PEP.json}
    a_image_json=${KNOWN_EQ_A_IMAGE_JSON:-$REFERENCE/$program/image-PEP.json}
    a_image_bin=${KNOWN_EQ_A_IMAGE_BIN:-$REFERENCE/$program/image-PEP.bin}
    b_image_json=${KNOWN_EQ_B_IMAGE_JSON:-$a_image_json}
    b_image_bin=${KNOWN_EQ_B_IMAGE_BIN:-$a_image_bin}
    [ -n "${KNOWN_EQ:-}" ] || {
        echo "progress_known_eq: KNOWN_EQ is not set" >&2
        exit 1
    }
    for file in "$allc" "$ref" "$a_image_json" "$a_image_bin" \
            "$b_image_json" "$b_image_bin"; do
        [ -f "$file" ] || {
            echo "progress_known_eq: missing $file" >&2
            exit 1
        }
    done
    eq_out=0
    "$KNOWN_EQ" --image-json "$a_image_json" --image-bin "$a_image_bin" \
        --b-image-json "$b_image_json" --b-image-bin "$b_image_bin" \
        --a "$ref" --b "$allc" >"$work/$program-eq.txt" 2>&1 || eq_out=$?
    eq_line=$(grep 'known-eq:' "$work/$program-eq.txt" | tail -n 1 || true)
    both=$(printf '%s\n' "$eq_line" | awk '{print $3}')
    miss=$(printf '%s\n' "$eq_line" | awk '{print $5}')
    if [ "$eq_out" -ne 0 ] || [ -z "$both" ] || [ "$both" -eq 0 ] \
            || [ "$miss" != 0 ]; then
        echo "progress_known_eq: known-in-both ${both:-?} mismatches ${miss:-?} against frozen $ref" >&2
        cat "$work/$program-eq.txt" >&2
        exit 1
    fi
    printf 'progress: %-9s known-in-both %s mismatches 0 (frozen %s)\n' \
        "$program" "$both" "$ref"
    ;;
*)
    usage
    ;;
esac
