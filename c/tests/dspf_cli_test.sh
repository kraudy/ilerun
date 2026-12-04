#!/bin/sh
# dspf_cli_test.sh BIN [FIXTURE_DIR]
set -eu

BIN=$1
DIR=${2:-}
if [ -n "$DIR" ] && [ ! -d "$DIR" ]; then
    DIR=
fi
if [ -z "$DIR" ]; then
    for candidate in tests/dspf c/tests/dspf; do
        if [ -f "$candidate/ORD100D.DSPF.dds" ]; then
            DIR=$candidate
            break
        fi
    done
fi
if [ -z "$DIR" ] || [ ! -f "$DIR/ORD100D.DSPF.dds" ]; then
    echo "DSPF fixtures missing under tests/dspf" >&2
    exit 1
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ibmi-dspf-cli-XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

refs=""
for file in $(find "$DIR" -iname '*.pf.dds' | sort); do
    refs="$refs --ref $file"
done

"$BIN" all --dir "$DIR" >"$TMP/all.tsv"
grep -q '^ORD100D	5	27	36	4	284	4	' "$TMP/all.tsv"
grep -q '^ORD201D	3	10	21	2	92	4	' "$TMP/all.tsv"
grep -q '	provisional$' "$TMP/all.tsv"
test "$(grep -c . "$TMP/all.tsv")" -eq 12

"$BIN" table --dds "$DIR/ORD100D.DSPF.dds" $refs >"$TMP/table.tsv"
grep -q 'ORD100D	CTL01	field	RRB01	0	0	4	S	S	H	0	4' "$TMP/table.tsv"
grep -q 'ORD100D	SFL01	field	ARTDESC	7	19	30	A	A	O	13	30' "$TMP/table.tsv"
grep -q 'ORD100D	SFL01	field	ODTOT	7	66	12	P	S	O	48	9' "$TMP/table.tsv"
grep -q 'ORD100D	SFL01	field	ODPRICE	7	56	9	P	S	O	57	7' "$TMP/table.tsv"
grep -q 'ORD100D	FMT02	field	VATRATE	8	23	6	P	S	O	45	4' "$TMP/table.tsv"
grep -q 'ORD100D	FMT02	field	MODE	3	65	3	A	A	O	119	3' "$TMP/table.tsv"
grep -q 'provisional' "$TMP/table.tsv"

"$BIN" table --dds "$DIR/ORD100D.DSPF.dds" $refs \
    --native "$DIR/native-screens.tsv" >"$TMP/table-native.tsv"
grep -q 'ORD100D	SFL01	field	ODTOT	7	66	12	P	S	O	48	9	DETORD/ODTOT			21	proven' \
    "$TMP/table-native.tsv"
grep -q 'ORD100D	FMT03	field' "$TMP/table-native.tsv"
"$BIN" summary --dds "$DIR/ART201D.dspf.dds" $refs \
    --native "$DIR/native-screens.tsv" >"$TMP/summary-native.tsv"
grep -q 'file	ART201D	.*layout=proven' "$TMP/summary-native.tsv"
"$BIN" summary --dds "$DIR/ORD100D.DSPF.dds" $refs \
    --native "$DIR/native-screens.tsv" >"$TMP/summary-ord100.tsv"
grep -q 'file	ORD100D	.*layout=provisional' "$TMP/summary-ord100.tsv"

"$BIN" run --dds "$DIR/ORD100D.DSPF.dds" $refs \
    --script "$DIR/ord100d-exfmt.script" --render "$TMP/exfmt.screen" \
    >"$TMP/exfmt.out" 2>"$TMP/exfmt.err"
grep -q 'exfmt CTL01 aid=F8 ind=08' "$TMP/exfmt.out"
grep -q 'PROBE CUSTOMER' "$TMP/exfmt.screen"
grep -q 'run_allocations=0' "$TMP/exfmt.err"

"$BIN" run --dds "$DIR/ORD100D.DSPF.dds" $refs \
    --script "$DIR/ord100d-subfile.script" --render "$TMP/subfile.screen" \
    >"$TMP/subfile.out" 2>"$TMP/subfile.err"
grep -q 'readc SFL01 rrn=1 .*OPT01=2 .*LINE=1 .*ODARID=A001' "$TMP/subfile.out"
grep -q 'readc SFL01 rrn=3 .*OPT01=2 .*LINE=3 .*ODARID=A003' "$TMP/subfile.out"
grep -q 'readc SFL01 eof' "$TMP/subfile.out"
grep -q 'SIERRA CIRCULAR' "$TMP/subfile.screen"
grep -q 'run_allocations=0' "$TMP/subfile.err"

if "$BIN" run --dds "$DIR/ORD100D.DSPF.dds" $refs \
    --script "$DIR/negative-format.script" >"$TMP/negative.out" \
    2>"$TMP/negative.err"; then
    echo "negative script unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'format-mismatch: script expects FMT02, program writes CTL01' \
    "$TMP/negative.err"

echo "dspf-cli: ok"
