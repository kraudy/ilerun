#!/bin/sh
# Build the empty native-verified stores the progress gate passes with --file.
# Each store is created from a tracked DDS fixture and the native layout/key
# tables; no record bytes are invented.
set -eu

usage() {
    echo "usage: $0 --ibmistore FILE --out DIR --native-layouts TSV --native-keys TSV" >&2
    exit 2
}

ibmistore=
out=
native_layouts=
native_keys=

while [ $# -gt 0 ]; do
    case $1 in
        --ibmistore) ibmistore=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --native-layouts) native_layouts=$2; shift 2 ;;
        --native-keys) native_keys=$2; shift 2 ;;
        *) usage ;;
    esac
done

[ -n "$ibmistore" ] && [ -n "$out" ] \
    && [ -n "$native_layouts" ] && [ -n "$native_keys" ] || usage
[ -x "$ibmistore" ] || { echo "progress-files: missing $ibmistore" >&2; exit 1; }

repo_root=${IBMI_CORPUS_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)}
root=$repo_root/c
layout=$root/tests/native_layout
ord900=$root/tests/ord900
dspf=$root/tests/dspf
rm -rf "$out"
mkdir -p "$out"

create() {
    "$ibmistore" create --native-layouts "$native_layouts" \
        --native-keys "$native_keys" "$@"
}

create --dds "$layout/PARAMETER.pf.dds" --out "$out/PARAMETER"
create --dds "$ord900/ORDER.pf.dds" --out "$out/ORDER"
create --dds "$ord900/ORDER1.lf.dds" --ref "$ord900/ORDER.pf.dds" \
    --out "$out/ORDER1"
create --dds "$layout/DETORD.pf.dds" --out "$out/DETORD"
create --dds "$layout/DETORD.pf.dds" --out "$out/TMPDETORD"
create --dds "$layout/DETORD1.lf.dds" --ref "$layout/DETORD.pf.dds" \
    --out "$out/DETORD1"
create --dds "$dspf/ARTICLE.pf.dds" --ref "$dspf/SAMREF.PF.dds" --out "$out/ARTICLE"
create --dds "$layout/ARTICLE1.lf.dds" --ref "$dspf/ARTICLE.pf.dds" \
    --ref "$dspf/SAMREF.PF.dds" --out "$out/ARTICLE1"
create --dds "$layout/ARTIPROV.pf.dds" --out "$out/ARTIPROV"
create --dds "$layout/ARTIPRO1.lf.dds" --ref "$layout/ARTIPROV.pf.dds" \
    --out "$out/ARTIPRO1"
create --dds "$layout/CUSTOMER.pf.dds" --out "$out/CUSTOMER"
create --dds "$layout/CUSTOME1.lf.dds" --ref "$layout/CUSTOMER.pf.dds" \
    --out "$out/CUSTOME1"
create --dds "$layout/PROVIDER.pf.dds" --out "$out/PROVIDER"
create --dds "$layout/PROVIDE1.lf.dds" --ref "$layout/PROVIDER.pf.dds" \
    --out "$out/PROVIDE1"
create --dds "$dspf/vatdef.pf.dds" --ref "$dspf/SAMREF.PF.dds" \
    --out "$out/VATDEF"
