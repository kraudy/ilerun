#!/bin/sh
# COU200 prepare & effect check for progress.sh:
# - prepare creates and seeds build/progress-files/cou200/COUNTRY with MX and US
#   using the native COUNTRY layout (COID 2, COUNTR 30, COISO 3, COISO5 3, COISO1 3).
# - check verifies every expected OPM service boundary fired and that COU200's
#   Option-2 edit mutated MX in COUNTRY to "MEXICO UPDATED" / "MXN" while
#   leaving US untouched.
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
ibmistore=$c_root/build/ibmistore
store_dir=$c_root/build/progress-files/cou200
layouts=$repo_root/reference/native/layouts.tsv
keys=$repo_root/reference/native/keys.tsv

hex_cp037() {
    printf '%s' "$1" | iconv -f ASCII -t IBM037 | xxd -p -c 999 | tr -d '\n'
}

hex_rep() {
    val=$1
    count=$2
    out=
    i=0
    while [ "$i" -lt "$count" ]; do
        out="$out$val"
        i=$((i + 1))
    done
    printf '%s' "$out"
}

hex_pad_cp037() {
    text=$1
    width=$2
    h=$(hex_cp037 "$text")
    len=$((${#h} / 2))
    printf '%s%s' "$h" "$(hex_rep 40 $((width - len)))"
}

case "$cmd" in
prepare)
    [ -x "$ibmistore" ] || {
        echo "progress_cou200: missing $ibmistore" >&2
        exit 1
    }
    rm -rf "$store_dir"
    mkdir -p "$store_dir"

    "$ibmistore" create --native-layouts "$layouts" --native-keys "$keys" \
        --dds "$corpus_c/tests/dspf/COUNTRY.PF.dds" \
        --ref "$corpus_c/tests/dspf/SAMREF.PF.dds" \
        --out "$store_dir/COUNTRY" >/dev/null

    rec_mx="$(hex_pad_cp037 'MX' 2)$(hex_pad_cp037 'MEXICO' 30)$(hex_pad_cp037 'MEX' 3)$(hex_rep 40 6)"
    rec_us="$(hex_pad_cp037 'US' 2)$(hex_pad_cp037 'UNITED STATES' 30)$(hex_pad_cp037 'USA' 3)$(hex_rep 40 6)"

    "$ibmistore" write --store "$store_dir/COUNTRY" --mode output \
        --record "$rec_mx" >/dev/null
    "$ibmistore" write --store "$store_dir/COUNTRY" --mode output \
        --record "$rec_us" >/dev/null
    ;;
check)
    services=$work/$program.services.jsonl
    [ -f "$services" ] || {
        echo "progress_cou200: missing $services" >&2
        exit 1
    }
    command -v jq >/dev/null 2>&1 || {
        echo "progress_cou200: jq is required" >&2
        exit 1
    }
    for svc in opm-act-attrs qrgxinit resolve-pointer opm-dm-open \
               opm-dm-io opm-dm-close packed-shift packed-to-binary-r3 \
               binary-to-packed-r3; do
        if ! jq -s -e --arg s "$svc" 'map(select(.handler == $s)) | length > 0' \
                "$services" >/dev/null; then
            echo "progress_cou200: missing expected service '$svc' in $services" >&2
            exit 1
        fi
    done

    want_mx="$(hex_pad_cp037 'MX' 2)$(hex_pad_cp037 'MEXICO UPDATED' 30)$(hex_pad_cp037 'MXN' 3)$(hex_rep 40 6)"
    want_us="$(hex_pad_cp037 'US' 2)$(hex_pad_cp037 'UNITED STATES' 30)$(hex_pad_cp037 'USA' 3)$(hex_rep 40 6)"
    dump=$("$ibmistore" dump --store "$store_dir/COUNTRY")
    got_mx=$(printf '%s\n' "$dump" | sed -n '1p')
    got_us=$(printf '%s\n' "$dump" | sed -n '2p')
    if [ "$got_mx" != "$want_mx" ]; then
        echo "progress_cou200: MX record mismatch" >&2
        echo "  want: $want_mx" >&2
        echo "  got:  $got_mx" >&2
        exit 1
    fi
    if [ "$got_us" != "$want_us" ]; then
        echo "progress_cou200: US record mismatch" >&2
        echo "  want: $want_us" >&2
        echo "  got:  $got_us" >&2
        exit 1
    fi
    ;;
*)
    usage
    ;;
esac
