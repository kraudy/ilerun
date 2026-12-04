#!/bin/sh
# Stale raw-reference regression (task 92 fix).
#
# reference-raw is a derived tree.  A committed reference change must force
# a fresh, manifest-verified materialization; an existing raw tree must
# never be reused silently.  This copies reference/ to a scratch tree and
# drives the real make target with REFERENCE/REF_RAW overrides:
#
#   1. first run materializes the scratch tree;
#   2. a changed committed loader file is copied through on the next run;
#   3. a changed packed fixture with its old manifest fails the target
#      instead of leaving the previous raw tree in place.
#
# POSIX sh + standard tools only.
set -u

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
work=
build=

usage() {
    echo "usage: $0 [--root DIR] [--work DIR] [--build DIR]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --root) root=$2; shift 2 ;;
        --work) work=$2; shift 2 ;;
        --build) build=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage ;;
    esac
done
[ -n "$work" ] || work=$root/c/build/reference-raw-check
root=$(CDPATH= cd -- "$root" && pwd)
rm -rf "$work"
mkdir -p "$work/reference" "$work/raw"
reference=$work/reference
raw=$work/raw
cp -a "$root/reference/." "$reference/"

flip_byte() {
    source=$1
    offset=$2
    value=$(od -An -tu1 -j "$offset" -N1 "$source" | tr -d ' ')
    flipped=$(( (value ^ 1) & 255 ))
    printf "\\$(printf '%03o' "$flipped")" \
        | dd of="$source" bs=1 seek="$offset" conv=notrunc 2>/dev/null
}

run_make() {
    if [ -n "$build" ]; then
        make -s -C "$root/c" reference-raw \
            REFERENCE="$reference" REF_RAW="$raw" BUILD="$build"
    else
        make -s -C "$root/c" reference-raw \
            REFERENCE="$reference" REF_RAW="$raw"
    fi
}

if ! run_make >"$work/initial.log" 2>&1; then
    echo "reference-raw-check: FAIL, initial materialization failed"
    sed -n '1,10p' "$work/initial.log"
    exit 1
fi
if [ ! -f "$raw/ADDNUM/manifest.json" ] \
        || [ ! -f "$raw/.reference-stamp" ]; then
    echo "reference-raw-check: FAIL, the raw tree or its stamp is missing"
    exit 1
fi

# A committed loader source change must be materialized again.
printf '\n# stale-tree regression\n' >>"$reference/ADDNUM/setup.json"
if ! run_make >"$work/rematerialize.log" 2>&1; then
    echo "reference-raw-check: FAIL, re-materialization failed"
    sed -n '1,10p' "$work/rematerialize.log"
    exit 1
fi
if ! cmp -s "$reference/ADDNUM/setup.json" \
        "$raw/ADDNUM/setup.json"; then
    echo "reference-raw-check: FAIL, the old raw tree survived a" \
         "committed source change"
    exit 1
fi

# A changed packed fixture whose manifest is stale must fail, not reuse.
flip_byte "$reference/ADDNUM/image-PEP.bin.gz" 100
if run_make >"$work/tampered.log" 2>&1; then
    echo "reference-raw-check: FAIL, the target accepted a changed fixture" \
         "and reused the old raw tree"
    exit 1
fi
if ! grep -q "packed sha256 mismatch" "$work/tampered.log"; then
    echo "reference-raw-check: FAIL, unexpected error for a changed fixture"
    sed -n '1,10p' "$work/tampered.log"
    exit 1
fi

run_consumer() {
    if [ -n "$build" ]; then
        make -s -C "$root/c" comparator-negative \
            REFERENCE="$reference" REF_RAW="$raw" BUILD="$build"
    else
        make -s -C "$root/c" comparator-negative \
            REFERENCE="$reference" REF_RAW="$raw"
    fi
}

# A real consumer must fail too: comparator-negative has no C dependency, so
# success here would mean it compared against the old raw tree.
if run_consumer >"$work/consumer.log" 2>&1; then
    echo "reference-raw-check: FAIL, comparator-negative used the old raw" \
         "tree after a committed fixture change"
    exit 1
fi
if ! grep -q "packed sha256 mismatch" "$work/consumer.log"; then
    echo "reference-raw-check: FAIL, consumer failed for another reason"
    sed -n '1,10p' "$work/consumer.log"
    exit 1
fi

echo "reference-raw-check: PASS (re-materializes committed changes; fails" \
     "on a stale manifest; never silently reuses the old tree)"
