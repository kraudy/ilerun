#!/bin/sh
# ART801 prepare & effect check for progress.sh:
# - prepare creates and seeds build/progress-files/art801 stores (ARTICLE,
#   CUSTOMER, ORDER, DETORD) covering open orders, multiple DETORD lines per
#   order, closed orders (ORDATCLO != 0), open orders with no DETORD lines, and
#   unmatched rows.
# - check verifies the updated ARTICLE/CUSTOMER packed totals/dates, that
#   unmatched/closed-only rows remain unchanged, and that all C/SQL runtime
#   boundary services were logged.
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
store_dir=$c_root/build/progress-files/art801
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

art_row() {
    arid=$1
    desc=$2
    cusqty_hex=$3
    printf '%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n' \
        "$(hex_pad_cp037 "$arid" 6)" \
        "$(hex_pad_cp037 "$desc" 50)" \
        "0000000f" \
        "0000000f" \
        "$(hex_rep 40 3)" \
        "00000f" \
        "00000f" \
        "$cusqty_hex" \
        "00000f" \
        "40" \
        "$(hex_cp037 '2026-11-08')" \
        "$(hex_cp037 '2026-11-08-00.00.00.000000')" \
        "$(hex_pad_cp037 'ART801' 11)" \
        "40"
}

cust_row() {
    cuid_hex=$1
    name=$2
    credit_hex=$3
    lastord_hex=$4
    printf '%s%s%s%s%s%s%s%s%s%s%s\n' \
        "$cuid_hex" \
        "$(hex_pad_cp037 "$name" 30)" \
        "$(hex_rep 40 237)" \
        "$(hex_pad_cp037 'ZURICH' 30)" \
        "$(hex_pad_cp037 'CH' 2)" \
        "000000000f" \
        "$credit_hex" \
        "$lastord_hex" \
        "$(hex_cp037 '2026-11-08')" \
        "$(hex_cp037 '2026-11-08-00.00.00.000000')" \
        "$(hex_rep 40 11)"
}

ord_row() {
    orid_hex=$1
    cuid_hex=$2
    ordate_hex=$3
    ordatclo_hex=$4
    printf '%s02026f%s%s000000000f%s' \
        "$orid_hex" "$cuid_hex" "$ordate_hex" "$ordatclo_hex"
}

det_row() {
    orid_hex=$1
    line_hex=$2
    arid=$3
    qty_hex=$4
    qtyliv_hex=$5
    totvat_hex=$6
    printf '%s02026f%s%s%s%s0000100f000000000f%s' \
        "$orid_hex" "$line_hex" "$(hex_pad_cp037 "$arid" 6)" \
        "$qty_hex" "$qtyliv_hex" "$totvat_hex"
}

case "$cmd" in
prepare)
    [ -x "$ibmistore" ] || {
        echo "progress_art801: missing $ibmistore" >&2
        exit 1
    }
    rm -rf "$store_dir"
    mkdir -p "$store_dir"

    create_pf() {
        "$ibmistore" create --native-layouts "$layouts" \
            --native-keys "$keys" --dds "$1" --out "$store_dir/$2" >/dev/null
    }

    create_pf "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE
    create_pf "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" CUSTOMER
    create_pf "$corpus_c/tests/ord900/ORDER.pf.dds" ORDER
    create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" DETORD

    write_row() {
        "$ibmistore" write --store "$store_dir/$1" --mode output \
            --record "$2" >/dev/null
    }

    write_row ARTICLE "$(art_row 'A00001' 'OPEN+CLOSED ITEM' '00000f')"
    write_row ARTICLE "$(art_row 'A00002' 'CLOSED-ONLY ITEM' '00099f')"
    write_row ARTICLE "$(art_row 'A00003' 'UNMATCHED ITEM' '00007f')"

    write_row CUSTOMER "$(cust_row '00001f' 'CUST ONE' '000000000f' '000000000f')"
    write_row CUSTOMER "$(cust_row '00002f' 'CUST TWO' '000000000f' '000000000f')"
    write_row CUSTOMER "$(cust_row '00003f' 'CUST THREE' '000012345f' '020260101f')"
    write_row CUSTOMER "$(cust_row '00004f' 'CUST FOUR' '000005000f' '020251231f')"

    write_row ORDER "$(ord_row '0000001f' '00001f' '020261101f' '000000000f')"
    write_row ORDER "$(ord_row '0000002f' '00002f' '020261105f' '000000000f')"
    write_row ORDER "$(ord_row '0000003f' '00001f' '020261120f' '020261121f')"
    write_row ORDER "$(ord_row '0000004f' '00001f' '020261115f' '000000000f')"
    write_row ORDER "$(ord_row '0000006f' '00003f' '020261118f' '000000000f')"

    write_row DETORD "$(det_row '0000001f' '00001f' 'A00001' '00010f' '00003f' '000001250f')"
    write_row DETORD "$(det_row '0000001f' '00002f' 'A00001' '00002f' '00002f' '000000750f')"
    write_row DETORD "$(det_row '0000002f' '00001f' 'A00001' '00005f' '00001f' '000000525f')"
    write_row DETORD "$(det_row '0000003f' '00001f' 'A00001' '00008f' '00000f' '000009999f')"
    write_row DETORD "$(det_row '0000003f' '00002f' 'A00002' '00004f' '00000f' '000001200f')"
    ;;
check)
    services=$work/$program.services.jsonl
    [ -f "$services" ] || {
        echo "progress_art801: missing $services" >&2
        exit 1
    }
    command -v jq >/dev/null 2>&1 || {
        echo "progress_art801: jq is required" >&2
        exit 1
    }
    for pair in c-runtime-init:2 c-alloc:1 c-pgm-name:1 c-main-420:1 \
                sql-job-ccsid:1 qsqroute:3 c-actgrp-rc:1; do
        h=${pair%:*}
        want=${pair#*:}
        got=$(jq -s --arg h "$h" '[.[] | select(.handler == $h)] | length' \
            "$services")
        [ "$got" -eq "$want" ] || {
            echo "progress_art801: handler $h count=$got, expected $want" >&2
            exit 1
        }
    done

    exp_art=$work/$program.expected.ARTICLE.hex
    got_art=$work/$program.actual.ARTICLE.hex
    {
        art_row 'A00001' 'OPEN+CLOSED ITEM' '00011f'
        art_row 'A00002' 'CLOSED-ONLY ITEM' '00099f'
        art_row 'A00003' 'UNMATCHED ITEM' '00007f'
    } >"$exp_art"
    "$ibmistore" dump --store "$store_dir/ARTICLE" >"$got_art"
    cmp -s "$exp_art" "$got_art" || {
        echo "progress_art801: ARTICLE mismatch after run" >&2
        diff -u "$exp_art" "$got_art" >&2 || true
        exit 1
    }

    exp_cust=$work/$program.expected.CUSTOMER.hex
    got_cust=$work/$program.actual.CUSTOMER.hex
    {
        cust_row '00001f' 'CUST ONE' '000002000f' '020261120f'
        cust_row '00002f' 'CUST TWO' '000000525f' '020261105f'
        cust_row '00003f' 'CUST THREE' '000012345f' '020261118f'
        cust_row '00004f' 'CUST FOUR' '000005000f' '020251231f'
    } >"$exp_cust"
    "$ibmistore" dump --store "$store_dir/CUSTOMER" >"$got_cust"
    cmp -s "$exp_cust" "$got_cust" || {
        echo "progress_art801: CUSTOMER mismatch after run" >&2
        diff -u "$exp_cust" "$got_cust" >&2 || true
        exit 1
    }
    ;;
*)
    usage
    ;;
esac
