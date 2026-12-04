#!/bin/sh
# ORD201 prepare & effect check for progress.sh:
# - prepare creates and seeds build/progress-files/ord201 stores using real
#   native record layouts (ORDER1=1 with 20261108/20261109/20261110 dates,
#   CUSTOME1=1, DETORD1=1/line 1 with ODTOTVAT=20.00, ARTICLE1=A001).
# - check verifies the C-service run closed cleanly and logged every expected
#   DB, WS, CCSID/conv, date-cvt, MI pointer-resolve and SQL boundary.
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
store_dir=$c_root/build/progress-files/ord201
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
        echo "progress_ord201: missing $ibmistore" >&2
        exit 1
    }
    rm -rf "$store_dir"
    mkdir -p "$store_dir"

    create_pf() {
        "$ibmistore" create --native-layouts "$layouts" \
            --native-keys "$keys" --dds "$1" --out "$store_dir/$2" >/dev/null
    }
    create_lf() {
        "$ibmistore" create --native-layouts "$layouts" \
            --native-keys "$keys" --dds "$1" --ref "$2" \
            --out "$store_dir/$3" >/dev/null
    }

    create_pf "$corpus_c/tests/ord900/ORDER.pf.dds" ORDER
    create_pf "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" CUSTOMER
    create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" DETORD
    create_pf "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE

    order_rec="0000001f02026f00001f020261108f020261109f020261110f"
    cust_rec="00001f$(hex_pad_cp037 'PROBE CUSTOMER' 30)$(hex_rep 40 269)000000000f000000000f000000000f$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_rep 40 11)"
    detord_rec="0000001f02026f00001f$(hex_pad_cp037 'A001' 6)00002f00000f0010000f000020000f000020000f"
    article_rec="$(hex_pad_cp037 'A001' 6)$(hex_pad_cp037 'TALADRO BOSCH 500W' 50)0010000f0005000f$(hex_rep 40 3)00000f00000f00000f00000f40$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_rep 40 12)"

    "$ibmistore" write --store "$store_dir/ORDER" --mode output \
        --record "$order_rec" >/dev/null
    "$ibmistore" write --store "$store_dir/CUSTOMER" --mode output \
        --record "$cust_rec" >/dev/null
    "$ibmistore" write --store "$store_dir/DETORD" --mode output \
        --record "$detord_rec" >/dev/null
    "$ibmistore" write --store "$store_dir/ARTICLE" --mode output \
        --record "$article_rec" >/dev/null

    create_lf "$corpus_c/tests/ord900/ORDER1.lf.dds" \
        "$corpus_c/tests/ord900/ORDER.pf.dds" ORDER1
    create_lf "$corpus_c/tests/native_layout/CUSTOME1.lf.dds" \
        "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" CUSTOME1
    create_lf "$corpus_c/tests/native_layout/DETORD1.lf.dds" \
        "$corpus_c/tests/native_layout/DETORD.pf.dds" DETORD1
    create_lf "$corpus_c/tests/native_layout/ARTICLE1.lf.dds" \
        "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE1
    ;;
check)
    services=$work/$program.services.jsonl
    [ -f "$services" ] || {
        echo "progress_ord201: missing $services" >&2
        exit 1
    }
    count=$(jq -s 'length' "$services")
    [ "$count" -gt 0 ] || {
        echo "progress_ord201: empty service log" >&2
        exit 1
    }
    for req in curruser assoc-ccsid conv-setup assign-gen cee4rage \
               resolve-pointer qsqroute conv-close dt-cvt \
               binary-to-packed-r4 db-open ws-write ws-exfmt db-close; do
        if ! jq -s -e --arg h "$req" 'any(.[]; .handler == $h)' \
                "$services" >/dev/null; then
            echo "progress_ord201: missing $req service call" >&2
            exit 1
        fi
    done
    opens=$(jq -s '[.[] | select(.handler == "db-open")] | length' "$services")
    closes=$(jq -s '[.[] | select(.handler == "db-close")] | length' "$services")
    [ "$opens" -eq 5 ] && [ "$closes" -eq 5 ] || {
        echo "progress_ord201: open=$opens close=$closes, expected 5/5" >&2
        exit 1
    }
    routes=$(jq -s '[.[] | select(.handler == "qsqroute")] | length' "$services")
    [ "$routes" -eq 4 ] || {
        echo "progress_ord201: qsqroute=$routes, expected 4 (OPEN + 2 FETCH + CLOSE)" >&2
        exit 1
    }
    ;;
*)
    usage
    ;;
esac
