#!/bin/sh
set -eu

bin=$1
build=$2
work=$(mktemp -d "$build/record-store-cli.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
root=$(CDPATH= cd "$(dirname "$0")/../.." && pwd)
corpus=${IBMI_CORPUS_DIR:-$root}
native=$corpus/reference/native/layouts.tsv
native_keys=$corpus/reference/native/keys.tsv
samples=$corpus/c/tests/native_layout

"$bin" create --dds tests/record_store_cli.pf.dds --out "$work/store"
printf '%s\n' 4001020304 4105060708 >"$work/rows.hex"
"$bin" import --store "$work/store" --hex "$work/rows.hex" >"$work/import.out"
printf '%s\n' 40 >"$work/wrong-length.hex"
if "$bin" import --store "$work/store" --hex "$work/wrong-length.hex" \
		>"$work/wrong-length.out" 2>&1; then
	echo "CLI accepted a short record row" >&2
	exit 1
fi
grep -q 'expected exactly 5 bytes of hex' "$work/wrong-length.out"
"$bin" verify --store "$work/store" >"$work/verify.out"
"$bin" dump --store "$work/store" >"$work/dump.hex"
cmp "$work/rows.hex" "$work/dump.hex"
grep -q '^import status=ok$' "$work/import.out"
grep -q '^verify status=ok$' "$work/verify.out"
"$bin" chain --store "$work/store" --key 40 >"$work/chain.out"
grep -q '^chain status=ok ordinal=0 record_hex=4001020304$' "$work/chain.out"
cat >"$work/session.txt" <<'EOF'
setll 40
read
read
read
setgt *HIVAL
readp
close
EOF
"$bin" session --store "$work/store" --script "$work/session.txt" >"$work/session.out"
grep -q '^read status=eof$' "$work/session.out"
grep -q '^readp status=ok ordinal=1 record_hex=4105060708$' "$work/session.out"
if [ ! -f "$native" ] || [ ! -d "$samples" ]; then
	echo "record-store-cli: skipped native-layout corpus checks (set IBMI_CORPUS_DIR)"
	exit 0
fi
"$bin" create --dds "$samples/ORDER.pf.dds" --native-layouts "$native" \
	--native-keys "$native_keys" --out "$work/native-match" >"$work/native-match.out"
jq -e '.layout_provenance == "native-verified-layout"' \
	"$(realpath "$work/native-match")/manifest.json" >/dev/null
jq -e '.layout_provenance_note == "fields, record length and access path native-verified; temporal widths and offsets DDS-derived and consistent with the record length; record bytes unconfirmed"' \
	"$(realpath "$work/native-match")/manifest.json" >/dev/null
"$bin" create --dds "$samples/PARAMETER.pf.dds" --native-layouts "$native" \
	--native-keys "$native_keys" --out "$work/native-keys-match" \
	>"$work/native-keys-match.out"
jq -e '.layout_provenance == "native-verified-layout"' \
	"$(realpath "$work/native-keys-match")/manifest.json" >/dev/null
"$bin" verify --store "$work/native-keys-match" >"$work/native-keys-verify.out"
grep -q '^verify status=ok$' "$work/native-keys-verify.out"
mkdir "$work/native-logical"
"$bin" create --dds "$samples/ORDER.pf.dds" --out "$work/native-logical/ORDER" >/dev/null
"$bin" create --dds "$samples/ORDER3.LF.dds" --ref "$samples/ORDER.pf.dds" \
	--native-layouts "$native" --native-keys "$native_keys" \
	--out "$work/native-logical/ORDER3" >/dev/null
jq -e '.layout_provenance == "native-verified-layout"' \
	"$(realpath "$work/native-logical/ORDER3")/manifest.json" >/dev/null
mkdir "$work/native-alias"
sed 's/^R ORDER$/R ORDX/' "$samples/ORDER.pf.dds" >"$work/native-alias/ORDX.pf.dds"
"$bin" create --dds "$work/native-alias/ORDX.pf.dds" \
	--out "$work/native-alias/ORDER" >/dev/null
"$bin" create --dds "$samples/ORDER3.LF.dds" --ref "$samples/ORDER.pf.dds" \
	--native-layouts "$native" --native-keys "$native_keys" \
	--out "$work/native-alias/ORDER3" >/dev/null
jq -e '.layout_provenance == "native-verified-fields"' \
	"$(realpath "$work/native-alias/ORDER3")/manifest.json" >/dev/null
jq -e '.file.pfile.identity.name == "ORDX"' \
	"$(realpath "$work/native-alias/ORDER3")/manifest.json" >/dev/null
awk -F '\t' 'BEGIN{OFS="\t"} $1=="PARAMETER" {
	if ($4==1) $5="PASUBCODE"; else if ($4==2) $5="PACODE"
} {print}' "$native_keys" >"$work/native-keys-swapped.tsv"
"$bin" create --dds "$samples/PARAMETER.pf.dds" --native-layouts "$native" \
	--native-keys "$work/native-keys-swapped.tsv" --out "$work/native-keys-mismatch" \
	>"$work/native-keys-mismatch.out"
jq -e '.layout_provenance == "native-verified-fields"' \
	"$(realpath "$work/native-keys-mismatch")/manifest.json" >/dev/null
jq -e '.layout_provenance_note == "fields and record length native-verified; temporal widths and offsets DDS-derived and consistent with the record length; keys, uniqueness and record bytes unconfirmed"' \
	"$(realpath "$work/native-keys-mismatch")/manifest.json" >/dev/null
awk -F '\t' 'BEGIN{OFS="\t"} $1=="PARAMETER" {
	if ($4==1) $8="S"; else if ($4==2) { $9="Y"; $10="Y" }
} {print}' "$native_keys" >"$work/native-keys-unsupported.tsv"
"$bin" create --dds "$samples/PARAMETER.pf.dds" --native-layouts "$native" \
	--native-keys "$work/native-keys-unsupported.tsv" \
	--out "$work/native-keys-unsupported" >"$work/native-keys-unsupported.out" \
	2>"$work/native-keys-unsupported.err"
jq -e '.layout_provenance == "native-verified-fields"' \
	"$(realpath "$work/native-keys-unsupported")/manifest.json" >/dev/null
grep -q 'unsupported key mode for PARAMETER.PACODE: APKSIN=S APKZD=N APKASQ=N' \
	"$work/native-keys-unsupported.err"
grep -q 'unsupported key mode for PARAMETER.PASUBCODE: APKSIN=N APKZD=Y APKASQ=Y' \
	"$work/native-keys-unsupported.err"
awk -F '\t' 'BEGIN{OFS="\t"} $1=="ORDER"{$2=$2+1} {print}' "$native" \
	>"$work/native-length-changed.tsv"
"$bin" create --dds "$samples/ORDER.pf.dds" \
	--native-layouts "$work/native-length-changed.tsv" --out "$work/native-mismatch" \
	>"$work/native-mismatch.out"
jq -e '.layout_provenance == "dds-derived-provisional"' \
	"$(realpath "$work/native-mismatch")/manifest.json" >/dev/null
mkdir "$work/temporal"
sed -e 's/^ARCREA L$/ARCREA 8L/' -e 's/^ARMOD Z$/ARMOD 28Z/' \
	"$samples/ARTICLE.pf.dds" >"$work/temporal/ARTICLE.pf.dds"
"$bin" create --dds "$work/temporal/ARTICLE.pf.dds" --native-layouts "$native" \
	--out "$work/temporal-mismatch" >"$work/temporal-mismatch.out"
awk -F '\t' '$1=="ARTICLE" && $3==128{ok=1} END{exit !ok}' "$work/temporal-mismatch.out"
jq -e '.layout_provenance == "dds-derived-provisional"' \
	"$(realpath "$work/temporal-mismatch")/manifest.json" >/dev/null
echo "record-store CLI commands: OK"
