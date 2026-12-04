#!/bin/sh
# ORD100 prepare & effect check for progress.sh:
# - prepare creates and seeds build/progress-files/ord100 stores using real
#   native record layouts (CUSTOMER seeded with CUID=1 "PROBE CUSTOMER" so
#   FCUSTOMER/CUS301 executes dynamic SQL PREPARE/OPEN/FETCH/FETCH-EOF/CLOSE
#   and writes CUS301D CTL01/SFL01/KEY01 before AID=F3 returns to ORD100).
# - check verifies the C-service run closed cleanly and logged every expected
#   service, DB, WS, CCSID/conv, MI pointer-resolve and SQL boundary.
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
store_dir=$c_root/build/progress-files/ord100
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
        echo "progress_ord100: missing $ibmistore" >&2
        exit 1
    }
    rm -rf "$store_dir"
    mkdir -p "$store_dir"

    create_pf() {
        "$ibmistore" create --native-layouts "$layouts" \
            --native-keys "$keys" --dds "$1" --out "$store_dir/$2" >/dev/null
    }
    create_pf_ref() {
        "$ibmistore" create --native-layouts "$layouts" \
            --native-keys "$keys" --dds "$1" --ref "$2" \
            --out "$store_dir/$3" >/dev/null
    }

    create_pf "$corpus_c/tests/ord900/ORDER.pf.dds" ORDER
    create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" DETORD
    create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" TMPDETORD
    create_pf_ref "$corpus_c/tests/dspf/vatdef.pf.dds" \
        "$corpus_c/tests/dspf/SAMREF.PF.dds" VATDEF
    create_pf "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE
    create_pf "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" CUSTOMER

    cust_rec="00001f$(hex_pad_cp037 'PROBE CUSTOMER' 30)$(hex_rep 40 237)$(hex_pad_cp037 'ZURICH' 30)$(hex_pad_cp037 'CH' 2)000000000f000000000f000000000f$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_rep 40 11)"
    "$ibmistore" write --store "$store_dir/CUSTOMER" --mode output \
        --record "$cust_rec" >/dev/null

    create_pf_ref "$corpus_c/tests/native_layout/ARTICLE1.lf.dds" \
        "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE1
    create_pf_ref "$corpus_c/tests/native_layout/CUSTOME1.lf.dds" \
        "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" CUSTOME1
    ;;
check)
    services=$work/$program.services.jsonl
    [ -f "$services" ] || {
        echo "progress_ord100: missing $services" >&2
        exit 1
    }
    count=$(jq -s 'length' "$services")
    [ "$count" -gt 0 ] || {
        echo "progress_ord100: empty service log" >&2
        exit 1
    }
    for req in assoc-ccsid cee4rage conv-setup assign-gen packed-to-zoned-r3 \
               binary-to-packed-r4 binary-to-packed-r3 resolve-pointer \
               qsqroute db-open ws-write ws-exfmt db-close; do
        if ! jq -s -e --arg h "$req" 'any(.[]; .handler == $h)' \
                "$services" >/dev/null; then
            echo "progress_ord100: missing $req service call" >&2
            exit 1
        fi
    done
    opens=$(jq -s '[.[] | select(.handler == "db-open")] | length' "$services")
    closes=$(jq -s '[.[] | select(.handler == "db-close")] | length' "$services")
    [ "$opens" -eq 6 ] && [ "$closes" -eq 4 ] || {
        echo "progress_ord100: open=$opens close=$closes, expected 6/4" >&2
        exit 1
    }
    routes=$(jq -s '[.[] | select(.handler == "qsqroute")] | length' "$services")
    [ "$routes" -eq 5 ] || {
        echo "progress_ord100: qsqroute=$routes, expected 5 (PREPARE + OPEN + 2 FETCH + CLOSE)" >&2
        exit 1
    }
    writes=$(jq -s '[.[] | select(.handler == "ws-write")] | length' "$services")
    exfmts=$(jq -s '[.[] | select(.handler == "ws-exfmt")] | length' "$services")
    [ "$writes" -eq 3 ] && [ "$exfmts" -eq 1 ] || {
        echo "progress_ord100: ws-write=$writes ws-exfmt=$exfmts, expected 3/1" >&2
        exit 1
    }
    ;;
*)
    usage
    ;;
esac
