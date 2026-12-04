#!/bin/sh
# Materialize objects/mcontobi/*.obj from the Git-tracked ROBKRAUDY2_*.savf
# archives when running on a fresh git clone (where *.obj are gitignored).
set -eu

objdump=${1:?usage: $0 OBJDUMP_JSON [OBJECTS_DIR]}
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
corpus=${IBMI_CORPUS_DIR:-$root}
dir=${2:-$corpus/objects/mcontobi}

[ -x "$objdump" ] || {
    echo "materialize_mcontobi_objs: missing executable $objdump" >&2
    exit 1
}

if [ ! -d "$dir" ]; then
    echo "materialize_mcontobi_objs: skipped (external PUB400 corpus not present; set IBMI_CORPUS_DIR)"
    exit 0
fi

for savf in "$dir"/ROBKRAUDY2_*.savf; do
    [ -f "$savf" ] || continue
    base=$(basename "$savf" .savf)
    name=${base#ROBKRAUDY2_}
    out="$dir/$name.obj"
    [ -f "$out" ] && continue
    case "$name" in
        FARTICLE|FCUSTOMER|FFAMILLY|FPROVIDER|FVAT)
            kind=SRVPGM
            ;;
        *)
            kind=PGM
            ;;
    esac
    "$objdump" --extract "${name}:${kind}" "$out" "$savf" >/dev/null
done
