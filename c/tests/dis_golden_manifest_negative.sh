#!/bin/sh
# Focused malformed-manifest regressions for the decoder goldens (task 113
# fix).  Every case copies the committed MANIFEST and object inventory into
# a scratch directory, applies one metadata or inventory defect, and runs
# dis_golden --manifest-only.  A case fails on a wrong exit status, a
# missing diagnostic, a timeout or any sanitizer text.
#
# POSIX sh + standard tools only; no Python.

set -u

GD=
GOLDEN=
WORK=
TIMEOUT=240

usage() {
    echo "usage: $0 --dis-golden FILE --golden DIR --work DIR" \
         "[--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dis-golden) GD=$2; shift 2 ;;
        --golden) GOLDEN=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$GD" ] && [ -n "$GOLDEN" ] && [ -n "$WORK" ] || usage
[ -x "$GD" ] || {
    echo "dis-golden-manifest-negative: FAIL: $GD is not executable" >&2
    exit 1
}
[ -f "$GOLDEN/MANIFEST" ] && [ -f "$GOLDEN/objects.sha256" ] || {
    echo "dis-golden-manifest-negative: FAIL: missing golden inputs" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK/base"
cp "$GOLDEN/MANIFEST" "$GOLDEN/objects.sha256" "$WORK/base/"

cases=0
failures=0

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

run() {
    label=$1
    expected=$2
    needle=$3
    dir=$4
    cases=$((cases + 1))
    out="$WORK/$label.out"
    err="$WORK/$label.err"
    if command -v timeout >/dev/null 2>&1; then
        timeout "$TIMEOUT" "$GD" --golden "$dir" --manifest-only \
            >"$out" 2>"$err"
    else
        "$GD" --golden "$dir" --manifest-only >"$out" 2>"$err"
    fi
    rc=$?
    if sanitizer "$out" || sanitizer "$err"; then
        failures=$((failures + 1))
        echo "dis-golden-manifest-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "dis-golden-manifest-negative $label: FAIL: exit $rc, expected $expected"
        sed -n '1,3p' "$err" | sed 's/^/  /'
        return
    fi
    if ! grep -F "$needle" "$out" "$err" >/dev/null 2>&1; then
        failures=$((failures + 1))
        echo "dis-golden-manifest-negative $label: FAIL: missing '$needle'"
        sed -n '1,3p' "$err" | sed 's/^/  /'
        return
    fi
    echo "dis-golden-manifest-negative $label: OK"
}

newcase() {
    mkdir -p "$WORK/$1"
    cp "$WORK/base/MANIFEST" "$WORK/base/objects.sha256" "$WORK/$1/"
}

dup_exact() {
    dir=$1
    text=$2
    awk -v p="$text" '$0 == p && !done { print; print; done = 1; next }
                      { print }' "$WORK/base/MANIFEST" >"$dir/MANIFEST"
}

dup_prefix() {
    dir=$1
    prefix=$2
    awk -v p="$prefix" 'index($0, p) == 1 && !done { print; print;
                          done = 1; next } { print }' \
        "$WORK/base/MANIFEST" >"$dir/MANIFEST"
}

fix_inventory_hash() {
    dir=$1
    sha=$(sha256sum "$dir/objects.sha256" | cut -d' ' -f1)
    sed "s|^objects-inventory objects\.sha256 [0-9a-f]*\$|objects-inventory objects.sha256 $sha|" \
        "$dir/MANIFEST" >"$dir/MANIFEST.tmp"
    mv "$dir/MANIFEST.tmp" "$dir/MANIFEST"
}

run baseline 0 "manifest PASS" "$WORK/base"

# ---- duplicate metadata records ---------------------------------------
for spec in \
    "duplicate-schema|schema dis-goldens-v1|duplicate schema line" \
    "duplicate-encoding|encoding ppcg-1|duplicate encoding line" \
    "duplicate-commit|oracle-commit 320edfa85703b9a0934de590cd974e945c7ed8bc|duplicate oracle commit"; do
    label=${spec%%|*}
    rest=${spec#*|}
    line=${rest%%|*}
    needle=${rest#*|}
    newcase "$label"
    dup_exact "$WORK/$label" "$line"
    run "$label" 1 "$needle" "$WORK/$label"
done

newcase duplicate-script
dup_prefix "$WORK/duplicate-script" "oracle-script tools/export_disasm.py "
run duplicate-script 1 "duplicate oracle script" "$WORK/duplicate-script"

newcase duplicate-module
dup_prefix "$WORK/duplicate-module" "oracle-module ppc_as.py "
run duplicate-module 1 "duplicate oracle module ppc_as.py" \
    "$WORK/duplicate-module"

newcase duplicate-generator
dup_exact "$WORK/duplicate-generator" "generator-args seed=81 random-count=1000000"
run duplicate-generator 1 "duplicate generator arguments" \
    "$WORK/duplicate-generator"

newcase duplicate-inventory
dup_prefix "$WORK/duplicate-inventory" "objects-inventory objects.sha256 "
run duplicate-inventory 1 "duplicate objects inventory" \
    "$WORK/duplicate-inventory"

# ---- unknown metadata names -------------------------------------------
newcase unknown-script
sed 's|^oracle-script tools/export_disasm.py |oracle-script tools/other.py |' \
    "$WORK/base/MANIFEST" >"$WORK/unknown-script/MANIFEST"
run unknown-script 1 "unknown oracle script tools/other.py" \
    "$WORK/unknown-script"

newcase unknown-module
sed 's|^oracle-module ppc_as.py |oracle-module other.py |' \
    "$WORK/base/MANIFEST" >"$WORK/unknown-module/MANIFEST"
run unknown-module 1 "unknown oracle module other.py" \
    "$WORK/unknown-module"

newcase inventory-name
sed 's|^objects-inventory objects.sha256 |objects-inventory other.sha256 |' \
    "$WORK/base/MANIFEST" >"$WORK/inventory-name/MANIFEST"
run inventory-name 1 "unexpected objects inventory other.sha256" \
    "$WORK/inventory-name"

# ---- object inventory shape -------------------------------------------
newcase inventory-duplicate
awk 'NR == 1 { print; print; next } { print }' \
    "$WORK/base/objects.sha256" >"$WORK/inventory-duplicate/objects.sha256"
fix_inventory_hash "$WORK/inventory-duplicate"
run inventory-duplicate 1 "duplicate object path:" \
    "$WORK/inventory-duplicate"

newcase inventory-short
sed '$d' "$WORK/base/objects.sha256" >"$WORK/inventory-short/objects.sha256"
fix_inventory_hash "$WORK/inventory-short"
run inventory-short 1 "inventory has 53 object entries, expected 54" \
    "$WORK/inventory-short"

newcase inventory-long
zero=$(printf '%064d' 0)
cp "$WORK/base/objects.sha256" "$WORK/inventory-long/objects.sha256"
printf '%s  extra.obj  regions=0 words=0\n' "$zero" \
    >>"$WORK/inventory-long/objects.sha256"
fix_inventory_hash "$WORK/inventory-long"
run inventory-long 1 "inventory has more than 54 object entries" \
    "$WORK/inventory-long"

newcase inventory-totals
awk 'NR == 1 { sub(/regions=[0-9]+/, "regions=1") } { print }' \
    "$WORK/base/objects.sha256" >"$WORK/inventory-totals/objects.sha256"
fix_inventory_hash "$WORK/inventory-totals"
run inventory-totals 1 "inventory totals" "$WORK/inventory-totals"

if [ "$failures" -ne 0 ]; then
    echo "dis-golden-manifest-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "dis-golden-manifest-negative: PASS ($cases cases)"
