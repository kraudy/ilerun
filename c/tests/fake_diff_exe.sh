#!/bin/sh
# Deliberately broken exec_case substitute for the differential runner.
# DIFF_FAKE_MODE selects the defect; DIFF_REAL_EXE is the real binary.
set -u

: "${DIFF_REAL_EXE:?DIFF_REAL_EXE must name exec_case}"
: "${DIFF_FAKE_MODE:?DIFF_FAKE_MODE must select a defect}"

out=$(mktemp)
first=$(mktemp)
rest=$(mktemp)
trap 'rm -f "$out" "$first" "$rest"' EXIT

case "${DIFF_FAKE_MODE}" in
    signal)
        kill -KILL $$
        ;;
    hang)
        exec 1>&-
        sleep 10
        ;;
    overflow)
        yes x | head -c 5000000
        exit 0
        ;;
esac

"${DIFF_REAL_EXE}" "$@" > "$out"
rc=$?
if [ "$rc" -ne 0 ]; then
    cat "$out"
    exit "$rc"
fi

case "${DIFF_FAKE_MODE}" in
    missing)
        last=$(grep -n '^== case ' "$out" | tail -1 | cut -d: -f1)
        if [ -n "$last" ]; then
            head -n $((last - 1)) "$out"
        else
            cat "$out"
        fi
        ;;
    extra)
        second=$(grep -n '^== case ' "$out" | sed -n '2p' | cut -d: -f1)
        if [ -n "$second" ]; then
            head -n $((second - 1)) "$out" > "$first"
            cat "$out" "$first"
        else
            cat "$out"
        fi
        ;;
    reorder)
        first_mark=$(grep -n '^== case ' "$out" | sed -n '1p' | cut -d: -f1)
        second_mark=$(grep -n '^== case ' "$out" | sed -n '2p' | cut -d: -f1)
        third_mark=$(grep -n '^== case ' "$out" | sed -n '3p' | cut -d: -f1)
        if [ -n "$third_mark" ]; then
            head -n $((first_mark - 1)) "$out" > "$first"
            sed -n "${second_mark},$((third_mark - 1))p" "$out" > "$rest"
            cat "$first" "$rest"
            sed -n "${first_mark},$((second_mark - 1))p" "$out"
            tail -n +"$third_mark" "$out"
        else
            cat "$out"
        fi
        ;;
    malformed)
        sed '1s/^== case 0 /== case OOPS /' "$out"
        ;;
    sanitizer)
        cat "$out"
        printf 'AddressSanitizer: planted oversized stderr\n' >&2
        ;;
    *)
        echo "fake_diff_exe: unknown mode ${DIFF_FAKE_MODE}" >&2
        exit 2
        ;;
esac
exit "$rc"
