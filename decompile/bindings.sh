#!/bin/sh
# Resolve every named import of each object to the service program that
# exports it, using only the PUB400 catalog capture (bound service programs
# per object + export lists).  Never guesses: one exporter among the bound
# service programs = resolved, several = ambiguous, none = unresolved.
# usage: bindings.sh OBJDUMP_JSON OBJECT_DIR CAPTURE_DIR  (TSV on stdout)
set -eu
LC_ALL=C; export LC_ALL  # object order must not depend on the caller locale
objdump=$1; objdir=$2; cap=$3
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# symbol <TAB> library/srvpgm, for every captured export list
for f in "$cap"/sysexp-*.json "$cap"/expimp-*.json; do
    jq -r '.data.rows[] | select(.[4] | test("EXP")) | [.[3], .[0] + "/" + .[1]] | @tsv' "$f"
done | sort -u > "$tmp/exports.tsv"
printf 'object\timport_index\tsymbol\tstatus\tservice_program\tsignature\n'
for obj in "$objdir"/*.obj; do
    name=$(basename "$obj" .obj)
    bsrv=$cap/bsrv-$name.json
    [ -f "$bsrv" ] || { echo "bindings: no capture for $name" >&2; exit 1; }
    jq -r '.data.rows[] | [.[3] + "/" + .[4], .[5]] | @tsv' "$bsrv" > "$tmp/bound.tsv"
    "$objdump" "$obj" | jq -r 'select(type == "object") | .object.binding_imports[]? | [.[0], .[5]] | @tsv' |
    while IFS="$(printf '\t')" read -r idx sym; do
        hits=$(awk -F'\t' -v s="$sym" 'NR == FNR { b[$1] = $2; next } $1 == s && ($2 in b) { print $2 "\t" b[$2] }' \
            "$tmp/bound.tsv" "$tmp/exports.tsv")
        n=$(printf '%s' "$hits" | grep -c . || :)
        case $n in
            0) printf '%s\t%s\t%s\tunresolved\t-\t-\n' "$name" "$idx" "$sym" ;;
            1) printf '%s\t%s\t%s\tresolved\t%s\n' "$name" "$idx" "$sym" "$hits" ;;
            *) printf '%s\t%s\t%s\tambiguous\t%s\t-\n' "$name" "$idx" "$sym" \
                   "$(printf '%s\n' "$hits" | cut -f1 | paste -sd, -)" ;;
        esac
    done
done
