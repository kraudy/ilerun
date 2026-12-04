#!/bin/sh
# ADDART prepare & effect check for progress.sh:
# - prepare creates an empty build/progress-files/addart/ARTICLE store using
#   native layouts/keys and ARTICLE.pf.dds.
# - check verifies:
#   1. All 128 bytes of the inserted ARTICLE row match the live PUB400
#      ROBKRAUDY2/ARTICLE row 0 (runtime_dumps/2026-11-22/addart/addart_probe.txt)
#      bit-for-bit (ARID, ARDESC, packed zeros, ARVATCD='2' from SAMREF DFT('2'),
#      ARCREA ISO date, ARMOD ISO timestamp, ARMODID/ARDEL spaces).
#   2. Service log recorded resolve-pointer (3) and qsqroute (1).
#   3. Re-running ADDART against the already-populated ARTICLE store takes the
#      duplicate-key SQLCODE -803 / SQLSTATE 23505 path, exits cleanly at the
#      return sentinel, and leaves ARTICLE unchanged (still 1 identical row).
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
ibmistore=${IBMISTORE:-$c_root/build/ibmistore}
ppcrun=${PPCRUN:-$c_root/build/ppcrun}
reference=${REFERENCE:-$repo_root/reference-raw}
store_dir=$c_root/build/progress-files/addart
layouts=$repo_root/reference/native/layouts.tsv
keys=$repo_root/reference/native/keys.tsv

# Live PUB400 ROBKRAUDY2/ARTICLE row 0 (2026-11-09-02.49.07.550125) from
# runtime_dumps/2026-11-22/addart/addart_probe.txt (128 bytes = 256 hex chars).
expected_row="c1f0f0f14040e3c1d3c1c4d9d640c2d6e2c3c840f5f0f0e640404040404040404040404040404040404040404040404040404040404040400000000f0000000f40404000000f00000f00000f00000ff2f2f0f2f660f1f160f0f9f2f0f2f660f1f160f0f960f0f24bf4f94bf0f74bf5f5f0f1f2f5404040404040404040404040"

case "$cmd" in
prepare)
    [ -x "$ibmistore" ] || {
        echo "progress_addart: missing $ibmistore" >&2
        exit 1
    }
    rm -rf "$store_dir"
    mkdir -p "$store_dir"
    "$ibmistore" create --native-layouts "$layouts" \
        --native-keys "$keys" \
        --dds "$corpus_c/tests/dspf/ARTICLE.pf.dds" \
        --ref "$corpus_c/tests/dspf/SAMREF.PF.dds" \
        --out "$store_dir/ARTICLE" >/dev/null
    "$ibmistore" create --native-layouts "$layouts" \
        --native-keys "$keys" \
        --dds "$corpus_c/tests/native_layout/ARTICLE1.lf.dds" \
        --ref "$corpus_c/tests/dspf/ARTICLE.pf.dds" \
        --ref "$corpus_c/tests/dspf/SAMREF.PF.dds" \
        --out "$store_dir/ARTICLE1" >/dev/null
    ;;
check)
    services=$work/$program.services.jsonl
    [ -f "$services" ] || {
        echo "progress_addart: missing $services" >&2
        exit 1
    }
    command -v jq >/dev/null 2>&1 || {
        echo "progress_addart: jq is required" >&2
        exit 1
    }
    for pair in resolve-pointer:3 qsqroute:1; do
        h=${pair%:*}
        want=${pair#*:}
        got=$(jq -s --arg h "$h" '[.[] | select(.handler == $h)] | length' \
            "$services")
        [ "$got" -eq "$want" ] || {
            echo "progress_addart: handler $h count=$got, expected $want" >&2
            exit 1
        }
    done

    exp_art=$work/$program.expected.ARTICLE.hex
    got_art=$work/$program.actual.ARTICLE.hex
    printf '%s\n' "$expected_row" >"$exp_art"
    "$ibmistore" dump --store "$store_dir/ARTICLE" >"$got_art"
    cmp -s "$exp_art" "$got_art" || {
        echo "progress_addart: ARTICLE row mismatch after insert" >&2
        diff -u "$exp_art" "$got_art" >&2 || true
        exit 1
    }

    # Duplicate-key re-run: must finish cleanly without appending a second row.
    "$ppcrun" --obj "$repo_root/objects/mcontobi/$program.obj" --entry PEP \
        --no-recording \
        --service resolve-pointer \
        --service qsqroute \
        --file "ARTICLE=$store_dir/ARTICLE:update" \
        --job-timestamp 2026-11-22-15.08.08.811397 \
        --service-log "$work/$program.dup.services.jsonl" \
        >"$work/$program.dup.out" 2>"$work/$program.dup.err"
    tail -n 1 "$work/$program.dup.out" \
        | grep -q '0xfffffff0: return sentinel$' || {
        echo "progress_addart: duplicate-key re-run did not reach return sentinel" >&2
        cat "$work/$program.dup.out" "$work/$program.dup.err" >&2
        exit 1
    }
    got_dup=$work/$program.dup.ARTICLE.hex
    "$ibmistore" dump --store "$store_dir/ARTICLE" >"$got_dup"
    cmp -s "$exp_art" "$got_dup" || {
        echo "progress_addart: duplicate-key re-run mutated ARTICLE store" >&2
        diff -u "$exp_art" "$got_dup" >&2 || true
        exit 1
    }
    ;;
*)
    usage
    ;;
esac
