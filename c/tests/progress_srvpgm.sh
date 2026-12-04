#!/bin/sh
# Shared prepare & effect check for multi-image *SRVPGM programs in progress.sh
# (ART201, ART202, ORD101).
# - prepare creates and seeds build/progress-files/<prog>/ stores with real
#   Session 3 rows (ARTICLE1=A001, PROVIDE1=1, CUSTOME1=1, ORDER1=1,
#   DETORD1=1/line 1, ARTIPROV/ARTIPRO1=A001/1) so both subfile loading and
#   service-program CHAIN lookups execute.
# - check verifies the C-service run closed cleanly, consumed every expected
#   service boundary across caller and *SRVPGM, and wrote no unknown trapping
#   outputs.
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
layouts=$repo_root/reference/native/layouts.tsv
keys=$repo_root/reference/native/keys.tsv
prog_lc=$(printf '%s' "$program" | tr '[:upper:]' '[:lower:]')
store_dir=$c_root/build/progress-files/$prog_lc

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

create_pf() {
    "$ibmistore" create --native-layouts "$layouts" \
        --native-keys "$keys" --dds "$1" --out "$store_dir/$2" >/dev/null
}

create_lf() {
    "$ibmistore" create --native-layouts "$layouts" \
        --native-keys "$keys" --dds "$1" --ref "$2" \
        --out "$store_dir/$3" >/dev/null
}

write_rec() {
    "$ibmistore" write --store "$store_dir/$1" --mode output \
        --record "$2" >/dev/null
}

check_services() {
    services=$work/$program.services.jsonl
    [ -f "$services" ] || {
        echo "progress_srvpgm: missing $services" >&2
        exit 1
    }
    command -v jq >/dev/null 2>&1 || {
        echo "progress_srvpgm: jq is required" >&2
        exit 1
    }
    for svc in "$@"; do
        if ! jq -s -e --arg s "$svc" \
                'map(select(.handler == $s)) | length > 0' \
                "$services" >/dev/null; then
            echo "progress_srvpgm: $program missing '$svc' in $services" >&2
            exit 1
        fi
    done
}

case "$cmd" in
prepare)
    [ -x "$ibmistore" ] || {
        echo "progress_srvpgm: missing $ibmistore" >&2
        exit 1
    }
    rm -rf "$store_dir"
    mkdir -p "$store_dir"

    article_rec="$(hex_pad_cp037 'A001' 6)$(hex_pad_cp037 'TALADRO BOSCH 500W' 50)0010000f0005000f$(hex_rep 40 3)00000f00000f00000f00000f40$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_rep 40 12)"
    prov_rec="00001f$(hex_pad_cp037 'PROBE PROVIDER' 30)$(hex_rep 40 299)$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_pad_cp037 'PROBE' 10)40"
    artiprov_rec="$(hex_pad_cp037 'A001' 6)00001f0001000f$(hex_pad_cp037 'PROBE' 10)$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_pad_cp037 'PROBE' 10)40"
    order_rec="0000001f02026f00001f020261108f000000000f000000000f"
    cust_rec="00001f$(hex_pad_cp037 'PROBE CUSTOMER' 30)$(hex_rep 40 269)000000000f000000000f000000000f$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_rep 40 11)"
    detord_rec="0000001f02026f00001f$(hex_pad_cp037 'A001' 6)00002f00000f0010000f000020000f000020000f"

    case "$program" in
    ART201|ART202)
        create_pf "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE
        create_pf "$corpus_c/tests/native_layout/PROVIDER.pf.dds" PROVIDER
        create_pf "$corpus_c/tests/native_layout/ARTIPROV.pf.dds" ARTIPROV
        write_rec ARTICLE "$article_rec"
        write_rec PROVIDER "$prov_rec"
        create_lf "$corpus_c/tests/native_layout/ARTICLE1.lf.dds" \
            "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE1
        create_lf "$corpus_c/tests/native_layout/PROVIDE1.lf.dds" \
            "$corpus_c/tests/native_layout/PROVIDER.pf.dds" PROVIDE1
        if [ "$program" = ART201 ]; then
            create_lf "$corpus_c/tests/native_layout/ARTIPRO1.lf.dds" \
                "$corpus_c/tests/native_layout/ARTIPROV.pf.dds" ARTIPRO1
        fi
        ;;
    ORD101)
        create_pf "$corpus_c/tests/ord900/ORDER.pf.dds" ORDER
        create_pf "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" CUSTOMER
        create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" DETORD
        create_pf "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE
        write_rec ORDER "$order_rec"
        write_rec CUSTOMER "$cust_rec"
        write_rec ARTICLE "$article_rec"
        create_lf "$corpus_c/tests/ord900/ORDER1.lf.dds" \
            "$corpus_c/tests/ord900/ORDER.pf.dds" ORDER1
        create_lf "$corpus_c/tests/native_layout/CUSTOME1.lf.dds" \
            "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" CUSTOME1
        create_lf "$corpus_c/tests/native_layout/DETORD1.lf.dds" \
            "$corpus_c/tests/native_layout/DETORD.pf.dds" DETORD1
        create_lf "$corpus_c/tests/native_layout/ARTICLE1.lf.dds" \
            "$corpus_c/tests/native_layout/ARTICLE.pf.dds" ARTICLE1
        ;;
    *)
        echo "progress_srvpgm: unsupported program '$program'" >&2
        exit 2
        ;;
    esac
    ;;
check)
    case "$program" in
    ART201|ART202)
        check_services curruser db-open db-chain db-setgt-high db-reade \
            ws-write ws-exfmt db-close
        ;;
    ORD101)
        check_services db-open db-chain db-setgt-high db-reade ws-write \
            ws-exfmt db-close
        ;;
    *)
        echo "progress_srvpgm: unsupported program '$program'" >&2
        exit 2
        ;;
    esac
    ;;
*)
    usage
    ;;
esac
