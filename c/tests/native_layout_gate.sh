#!/bin/sh
set -eu
catalog=$1 descriptor=$2 keys=$3 tool=$4 samples=$5 worktree=$6
tmp=$(mktemp -d "${TMPDIR:-/tmp}/native-layout.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
qddssrc=$worktree/QDDSSRC
common=$worktree/common
functionsvat=$worktree/functionsVAT
source_dir() {
    case "$1" in
      SAMREF) printf '%s\n' "$common" ;;
      VATDEF) printf '%s\n' "$functionsvat" ;;
      *) printf '%s\n' "$qddssrc" ;;
    esac
}
full=1
for table in $(cut -f1 "$descriptor" | sort -u); do
    dir=$(source_dir "$table")
    source=$(find "$dir" -maxdepth 1 -type f -iname "$table.*.dds" -print -quit 2>/dev/null || true)
    [ -n "$source" ] || { full=0; break; }
done
if [ "$full" -eq 1 ]; then
    refs=$(find "$qddssrc" "$common" "$functionsvat" -maxdepth 1 -type f -iname '*.dds' -print)
    set -- $refs
else
    set --
fi
parse_compare() {
    table=$1 source=$2
    shift 2
    out=$tmp/$table.tsv expected=$tmp/$table.expected
    key_out=$tmp/$table.keys.tsv key_expected=$tmp/$table.keys.expected
    "$tool" "$source" "$@" >"$out"
    "$tool" --access-path "$source" "$@" >"$key_out"
    awk -F '\t' -v t="$table" '$1==t' "$descriptor" >"$expected"
    awk -F '\t' -v t="$table" '$1==t' "$keys" >"$key_expected"
    if ! cmp -s "$out" "$expected"; then
        echo "native-layout-check: parser/descriptor mismatch for $table" >&2
        diff -u "$expected" "$out" >&2 || true
        return 1
    fi
    if ! cmp -s "$key_out" "$key_expected"; then
        echo "native-layout-check: parser access-path mismatch for $table" >&2
        diff -u "$key_expected" "$key_out" >&2 || true
        return 1
    fi
}
if [ "$full" -eq 1 ]; then
    for table in $(cut -f1 "$descriptor" | sort -u); do
        source=$(find "$(source_dir "$table")" -maxdepth 1 -type f \
            -iname "$table.*.dds" -print -quit)
        parse_compare "$table" "$source" "$@"
    done
else
    parse_compare ORDER "$samples/ORDER.pf.dds"
    parse_compare ARTICLE "$samples/ARTICLE.pf.dds"
    parse_compare PARAMETER "$samples/PARAMETER.pf.dds"
    parse_compare ORDER3 "$samples/ORDER3.LF.dds" "$samples/ORDER.pf.dds"
fi
sed 's/^ORID 6P 0$/ORID 7P 0/' "$samples/ORDER.pf.dds" >"$tmp/ORDER-bad.pf.dds"
"$tool" "$tmp/ORDER-bad.pf.dds" >"$tmp/ORDER-bad.tsv"
awk -F '\t' '$1=="ORDER"' "$descriptor" >"$tmp/ORDER.expected"
if cmp -s "$tmp/ORDER-bad.tsv" "$tmp/ORDER.expected"; then
    echo "native-layout-check: negative DDS field-length change was accepted" >&2
    exit 1
fi
if ! diff -u "$tmp/ORDER.expected" "$tmp/ORDER-bad.tsv" | grep -q 'ORDER.*ORID.*PACKED.*7.*4.*native'; then
    echo "native-layout-check: negative failed for an unexpected parser difference" >&2
    exit 1
fi
echo "native-layout-check: negative rejected by parser comparison (ORDER.ORID length 6 -> 7)"
mkdir "$tmp/negative"
cp "$samples/PARAMETER.pf.dds" "$tmp/negative/PARAMETER.pf.dds"
awk '
    $0 == "K PACODE" { print "K PASUBCODE"; next }
    $0 == "K PASUBCODE" { print "K PACODE"; next }
    { print }
' "$tmp/negative/PARAMETER.pf.dds" >"$tmp/negative/PARAMETER.new"
mv "$tmp/negative/PARAMETER.new" "$tmp/negative/PARAMETER.pf.dds"
"$tool" --access-path "$tmp/negative/PARAMETER.pf.dds" >"$tmp/PARAMETER-swapped.keys.tsv"
awk -F '\t' '$1=="PARAMETER"' "$keys" >"$tmp/PARAMETER.keys.expected"
if cmp -s "$tmp/PARAMETER-swapped.keys.tsv" "$tmp/PARAMETER.keys.expected"; then
    echo "native-layout-check: negative DDS key-field swap was accepted" >&2
    exit 1
fi
LC_ALL=C awk -F '\t' 'BEGIN{OFS="\t"} {$4=""; print}' "$tmp/PARAMETER.keys.expected" \
    | LC_ALL=C sort >"$tmp/PARAMETER.keys.expected.sorted"
LC_ALL=C awk -F '\t' 'BEGIN{OFS="\t"} {$4=""; print}' "$tmp/PARAMETER-swapped.keys.tsv" \
    | LC_ALL=C sort >"$tmp/PARAMETER.keys.actual.sorted"
if ! cmp -s "$tmp/PARAMETER.keys.expected.sorted" "$tmp/PARAMETER.keys.actual.sorted"; then
    echo "native-layout-check: negative failed for an unexpected parser difference (not only the key order)" >&2
    diff -u "$tmp/PARAMETER.keys.expected.sorted" "$tmp/PARAMETER.keys.actual.sorted" >&2 || true
    exit 1
fi
expected_order=$(awk -F '\t' '$1=="PARAMETER"{printf "%s%s", sep, $5; sep=", "}' \
    "$tmp/PARAMETER.keys.expected")
actual_order=$(awk -F '\t' '$1=="PARAMETER"{printf "%s%s", sep, $5; sep=", "}' \
    "$tmp/PARAMETER-swapped.keys.tsv")
if [ "$expected_order" != "PACODE, PASUBCODE" ] \
        || [ "$actual_order" != "PASUBCODE, PACODE" ]; then
    echo "native-layout-check: negative reported an unexpected key order ($expected_order -> $actual_order)" >&2
    exit 1
fi
echo "native-layout-check: negative rejected by parser access-path comparison (PARAMETER key order $expected_order -> $actual_order)"
awk -F '\t' 'BEGIN{OFS="\t"} $1=="ORDER1" && $4==1 {$8="A"} {print}' \
    "$keys" >"$tmp/keys-unsupported.tsv"
if sh "$(dirname "$0")/native_layout_check.sh" "$catalog" "$descriptor" \
        "$tmp/keys-unsupported.tsv" >"$tmp/keys-unsupported.out" 2>&1; then
    echo "native-layout-check: unsupported key mode was accepted" >&2
    exit 1
fi
if ! grep -q 'unsupported key mode: ORDER1.ORID APKSIN=A' "$tmp/keys-unsupported.out"; then
    echo "native-layout-check: unsupported key mode failed for an unexpected reason" >&2
    cat "$tmp/keys-unsupported.out" >&2
    exit 1
fi
echo "native-layout-check: unsupported key mode rejected (ORDER1.ORID APKSIN=A)"
sh "$(dirname "$0")/native_layout_check.sh" "$catalog" "$descriptor" "$keys"
if [ "$full" -eq 1 ]; then
    echo "native-layout-check: parsed full DDS set, checked 20 worktree files"
else
    echo "native-layout-check: full DDS set not present, checked 4 committed files"
fi
