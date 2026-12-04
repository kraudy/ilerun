#!/bin/sh
# ORD100C / ORD100C2 prepare & effect check for progress.sh:
# - prepare creates $work/lib/DETORD and $work/qtemp-$program/DETORD with
#   native record layouts, prepares $work/ord100c/$program stores (with
#   CUSTOMER seeded with CUID=1 "PROBE CUSTOMER" and WITHOUT TMPDETORD so
#   the parent CL OVRDBF TMPDETORD -> QTEMP/DETORD provides it), and writes
#   the child ORD100 CLI argument file $work/$program-ord100.args.
# - check verifies $work/qtemp-$program/DETORD, the CL command report
#   (DLTF, CRTDUPOBJ, OVRDBF, CALL / CRTORD), and child ORD100 services.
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
ref_root=${REFERENCE:-$repo_root/reference-raw}
ibmistore=$c_root/build/ibmistore
store_dir=$work/ord100c/$program
qtemp_detord=$work/qtemp-$program/DETORD
lib_detord=$work/lib/DETORD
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
        echo "progress_ord100c: missing $ibmistore" >&2
        exit 1
    }
    rm -rf "$store_dir" "$qtemp_detord" "$lib_detord"
    mkdir -p "$store_dir" "$work/qtemp-$program" "$work/lib"

    create_pf() {
        "$ibmistore" create --native-layouts "$layouts" \
            --native-keys "$keys" --dds "$1" --out "$2" >/dev/null
    }
    create_pf_ref() {
        "$ibmistore" create --native-layouts "$layouts" \
            --native-keys "$keys" --dds "$1" --ref "$2" \
            --out "$3" >/dev/null
    }

    create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" "$lib_detord"
    create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" "$qtemp_detord"

    create_pf "$corpus_c/tests/ord900/ORDER.pf.dds" "$store_dir/ORDER"
    create_pf "$corpus_c/tests/native_layout/DETORD.pf.dds" "$store_dir/DETORD"
    create_pf_ref "$corpus_c/tests/dspf/vatdef.pf.dds" \
        "$corpus_c/tests/dspf/SAMREF.PF.dds" "$store_dir/VATDEF"
    create_pf "$corpus_c/tests/native_layout/ARTICLE.pf.dds" "$store_dir/ARTICLE"
    create_pf "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" "$store_dir/CUSTOMER"

    cust_rec="00001f$(hex_pad_cp037 'PROBE CUSTOMER' 30)$(hex_rep 40 237)$(hex_pad_cp037 'ZURICH' 30)$(hex_pad_cp037 'CH' 2)000000000f000000000f000000000f$(hex_cp037 '2026-11-08')$(hex_cp037 '2026-11-08-00.00.00.000000')$(hex_rep 40 11)"
    "$ibmistore" write --store "$store_dir/CUSTOMER" --mode output \
        --record "$cust_rec" >/dev/null

    create_pf_ref "$corpus_c/tests/native_layout/ARTICLE1.lf.dds" \
        "$corpus_c/tests/native_layout/ARTICLE.pf.dds" "$store_dir/ARTICLE1"
    create_pf_ref "$corpus_c/tests/native_layout/CUSTOME1.lf.dds" \
        "$corpus_c/tests/native_layout/CUSTOMER.pf.dds" "$store_dir/CUSTOME1"

    ord100d_script="$corpus_c/tests/dspf/ord202-f3.script"
    if [ "$program" = "ORD100C" ] && [ -f "$work/jobs/ORD100C.job" ]; then
        awk '{ if ($1 == "var" && $2 == "CUID") print "var CUID 00000"; else print }' \
            "$work/jobs/ORD100C.job" >"$work/jobs/ORD100C.job.tmp"
        mv "$work/jobs/ORD100C.job.tmp" "$work/jobs/ORD100C.job"
    fi

    cat >"$work/$program-ord100.args" <<EOF
--obj $repo_root/objects/mcontobi/ORD100.obj
--entry PEP
--no-recording
--job-user ROBKRAUDY
--srvpgm $repo_root/objects/mcontobi/FCUSTOMER.obj
--srvpgm $repo_root/objects/mcontobi/FARTICLE.obj
--srvpgm $repo_root/objects/mcontobi/FVAT.obj
--file ORDER=$store_dir/ORDER
--file DETORD=$store_dir/DETORD
--file VATDEF=$store_dir/VATDEF
--file ARTICLE=$store_dir/ARTICLE
--file ARTICLE1=$store_dir/ARTICLE1
--file CUSTOMER=$store_dir/CUSTOMER
--file CUSTOME1=$store_dir/CUSTOME1
--dspf-ref $corpus_c/tests/dspf
--dspf ORD100D=$corpus_c/tests/dspf/ORD100D.DSPF.dds
--dspf ART301D=$corpus_c/tests/dspf/ART301D.dspf.dds
--dspf CUS301D=$corpus_c/tests/dspf/CUS301D.dspf.dds
--dspf-script ORD100D=$ord100d_script
--dspf-script ART301D=$corpus_c/tests/dspf/ord202-f3.script
--dspf-script CUS301D=$corpus_c/tests/dspf/ord201-f3.script
--service binary-to-packed-r3
--service binary-to-packed-r4
--service packed-to-zoned-r3
--service cee4rage
--service conv-setup
--service conv-close
--service assign-gen
--service assoc-ccsid
--service resolve-pointer
--service qsqroute
--service data-area
--service db-open
--service db-close
--service db-chain
--service db-setll
--service db-read
--service ws-write
--service ws-exfmt
--service dt-cvt
EOF
    ;;
check)
    report=$work/report-$program.txt
    services=$work/$program.services.jsonl
    [ -f "$qtemp_detord/manifest.json" ] || {
        echo "progress_ord100c: missing recreated $qtemp_detord/manifest.json" >&2
        exit 1
    }
    [ -f "$report" ] || {
        echo "progress_ord100c: missing $report" >&2
        exit 1
    }
    [ -f "$services" ] || {
        echo "progress_ord100c: missing $services" >&2
        exit 1
    }
    grep -q "command DLTF DETORD/QTEMP deleted" "$report" || {
        echo "progress_ord100c: $report missing DLTF DETORD/QTEMP deleted" >&2
        exit 1
    }
    grep -q "command CRTDUPOBJ DETORD/.* -> QTEMP/DETORD duplicated" "$report" || {
        echo "progress_ord100c: $report missing CRTDUPOBJ DETORD -> QTEMP/DETORD duplicated" >&2
        exit 1
    }
    grep -q "override TMPDETORD -> QTEMP/DETORD" "$report" || {
        echo "progress_ord100c: $report missing override TMPDETORD -> QTEMP/DETORD" >&2
        exit 1
    }
    grep -q "command CALL ORD100/\\*LIBL" "$report" || {
        echo "progress_ord100c: $report missing command CALL ORD100/*LIBL" >&2
        exit 1
    }
    if [ "$program" = "ORD100C" ]; then
        grep -q "user command CRTORD PGM(ORD100) CUID(00000)" "$report" || {
            echo "progress_ord100c: $report missing user command CRTORD" >&2
            exit 1
        }
    fi
    for svc in cl-command db-open db-close qsqroute ws-write ws-exfmt; do
        cnt=$(jq -s --arg h "$svc" '[.[] | select(.handler == $h)] | length' "$services")
        [ "$cnt" -ge 1 ] || {
            echo "progress_ord100c: $program missing handler $svc in $services" >&2
            exit 1
        }
    done
    opens=$(jq -s '[.[] | select(.handler == "db-open")] | length' "$services")
    closes=$(jq -s '[.[] | select(.handler == "db-close")] | length' "$services")
    [ "$opens" -eq 6 ] && [ "$closes" -eq 4 ] || {
        echo "progress_ord100c: $program open=$opens close=$closes, expected 6/4" >&2
        exit 1
    }
    routes=$(jq -s '[.[] | select(.handler == "qsqroute")] | length' "$services")
    [ "$routes" -eq 5 ] || {
        echo "progress_ord100c: $program qsqroute=$routes, expected 5" >&2
        exit 1
    }
    writes=$(jq -s '[.[] | select(.handler == "ws-write")] | length' "$services")
    exfmts=$(jq -s '[.[] | select(.handler == "ws-exfmt")] | length' "$services")
    [ "$writes" -eq 3 ] && [ "$exfmts" -eq 1 ] || {
        echo "progress_ord100c: $program ws-write=$writes ws-exfmt=$exfmts, expected 3/1" >&2
        exit 1
    }
    ;;
*)
    usage
    ;;
esac
