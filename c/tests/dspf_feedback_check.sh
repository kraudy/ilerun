#!/bin/sh
# Verify every row of tests/dspf/native-feedback.tsv against the session-3
# DUMPST files.  The dumps are EBCDIC text with an S<offset> <hex> row per
# 32 bytes; iconv/xxd reconstruct the 16 KiB image.
#
# Usage: dspf_feedback_check.sh DUMP_DIR [TSV]
set -eu

DUMP_DIR=${1:-../runtime_dumps/2026-11-16/session3/dumps}
TSV=${2:-tests/dspf/native-feedback.tsv}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/dspf-feedback-XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

[ -r "$TSV" ] || { echo "missing $TSV" >&2; exit 1; }
tab=$(printf '\t')

decode() {
    probe=$1
    [ -f "$TMP/$probe.bin" ] && return 0
    [ -r "$DUMP_DIR/dump-S163-$probe.txt" ] || {
        echo "missing dump for $probe" >&2
        return 1
    }
    iconv -f IBM037 -t UTF-8 "$DUMP_DIR/dump-S163-$probe.txt" \
        > "$TMP/$probe.txt"
    sed -n '2,513p' "$TMP/$probe.txt" | cut -c8- | tr -d '\n' \
        | xxd -r -p > "$TMP/$probe.bin"
    [ "$(wc -c < "$TMP/$probe.bin" | tr -d ' ')" -eq 16384 ]
}

rows=0
fail=0
while IFS="$tab" read -r program probe kind name offset length expected a1 a2; do
    case "$program" in ''|\#*) continue ;; esac
    [ "$program" = program ] && continue
    decode "$probe" || { fail=$((fail + 1)); continue; }
    off=$((offset))
    actual=$(xxd -s "$off" -l "$length" -p "$TMP/$probe.bin" | tr -d '\n')
    expected=$(printf '%s' "$expected" | tr 'a-f' 'A-F')
    actual=$(printf '%s' "$actual" | tr 'a-f' 'A-F')
    rows=$((rows + 1))
    if [ "$actual" != "$expected" ]; then
        echo "FAIL $program $probe $name @$offset: got $actual want $expected" >&2
        echo "     anchors: $a1 ; $a2" >&2
        fail=$((fail + 1))
    fi
done < "$TSV"

echo "dspf-feedback: $rows rows verified, $fail failures"
[ "$fail" -eq 0 ] && [ "$rows" -gt 0 ]
