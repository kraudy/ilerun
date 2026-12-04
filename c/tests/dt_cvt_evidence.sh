#!/bin/sh
# Task 168: check the _QRNX_DT_CVT unit rows against native evidence.
#
# The recording carries three import occurrences for ORD202's *inzsr calls
# (ISO date copy) and one call-site response at 0x62bc (numeric ORDATE to
# ISO).  The rows in rows.tsv must carry exactly those descriptors, options,
# source data and expected destination bytes.  Everything is read from
# reference-raw/ORD202/recording.json, the archived probe README and the
# object's module constants; no value is typed twice.
#
# POSIX sh + jq + od + iconv only.
set -eu

REFERENCE_ROOT=
OBJECT=
IMAGE=
OBJECT_JSON=
ROWS=
PROBE=
WORK=

usage() {
    echo "usage: $0 --reference-root DIR --object FILE --image FILE" \
         "--object-json FILE --rows FILE --probe FILE --work DIR" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --object) OBJECT=$2; shift 2 ;;
        --image) IMAGE=$2; shift 2 ;;
        --object-json) OBJECT_JSON=$2; shift 2 ;;
        --rows) ROWS=$2; shift 2 ;;
        --probe) PROBE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$REFERENCE_ROOT" ] && [ -f "$OBJECT" ] && [ -f "$IMAGE" ] \
    && [ -f "$OBJECT_JSON" ] && [ -f "$ROWS" ] && [ -f "$PROBE" ] \
    && [ -n "$WORK" ] || usage
command -v jq >/dev/null 2>&1 || {
    echo "dt-cvt-evidence: jq is required" >&2
    exit 1
}

JSON=$REFERENCE_ROOT/ORD202/recording.json
[ -f "$JSON" ] || {
    echo "dt-cvt-evidence: missing $JSON" >&2
    exit 1
}
rm -rf "$WORK"
mkdir -p "$WORK"

fail() {
    echo "dt-cvt-evidence: $1" >&2
    exit 1
}

hex_at() { # file offset length
    od -An -v -tx1 -j "$2" -N "$3" "$1" | tr -d ' \n'
}

for config in ord202-PEP ord202-ORD202; do
    count=$(jq -r --arg cfg "$config" \
        '[.rules[] | select(.id == "_QRNX_DT_CVT")
          | .occurrences[$cfg] | length] | .[0] // 0' "$JSON")
    [ "$count" -eq 3 ] \
        || fail "$config has $count _QRNX_DT_CVT occurrences, not 3"
done

window() { # config index
    jq -r --arg cfg "$1" --argjson i "$2" '
        .rules[] | select(.id == "_QRNX_DT_CVT")
        | .occurrences[$cfg][$i].windows[]
        | select(.register == 5) | .bytes' "$JSON"
}

LR0=$(jq -r '.rules[] | select(.id == "_QRNX_DT_CVT")
             | .occurrences["ord202-PEP"][0].lr.value' "$JSON")
LR1=$(jq -r '.rules[] | select(.id == "_QRNX_DT_CVT")
             | .occurrences["ord202-PEP"][1].lr.value' "$JSON")
LR2=$(jq -r '.rules[] | select(.id == "_QRNX_DT_CVT")
             | .occurrences["ord202-PEP"][2].lr.value' "$JSON")
[ "$LR0" = "0x0000000000007f34" ] \
    && [ "$LR1" = "0x0000000000007fe8" ] \
    && [ "$LR2" = "0x000000000000809c" ] \
    || fail "unexpected occurrence return addresses $LR0/$LR1/$LR2"

W0=$(window ord202-PEP 0)
W1=$(window ord202-PEP 1)
W2=$(window ord202-PEP 2)
[ ${#W0} -eq 64 ] && [ ${#W1} -eq 64 ] && [ ${#W2} -eq 64 ] \
    || fail "occurrence windows are not 32 bytes"

SRC_DESC=$(printf '%s' "$W0" | cut -c1-32)
DST_DESC=$(printf '%s' "$W2" | cut -c1-32)
OPTIONS=$(printf '%s' "$W1" | cut -c1-16)
[ "$OPTIONS" = "0100000000000000" ] \
    || fail "options word is $OPTIONS, not the evidenced 0100000000000000"

response() { # rule start count
    rule_id=$1
    first=$2
    last=$((first + $3))
    start_hex=$(printf '0x%06x' "$first")
    end_hex=$(printf '0x%06x' "$last")
    jq -r --arg id "$rule_id" --arg a "$start_hex" --arg b "$end_hex" '
        .rules[] | select(.id == $id) | .response[]
        | select(.static_offset.value >= $a and .static_offset.value < $b)
        | .value.value | sub("^0x"; "")' "$JSON" | tr -d '\n'
}
EXPECTED_ISO=$(response "_QRNX_DT_CVT" 0x180 10)
[ ${#EXPECTED_ISO} -eq 20 ] \
    || fail "response +0x180 is not 10 bytes"
EXPECTED_NUM=$(response "_QRNX_DT_CVT@0x62bc" 0x190 10)
[ ${#EXPECTED_NUM} -eq 20 ] \
    || fail "call-site response +0x190 is not 10 bytes"
EXPECTED_ISO_190=$(response "_QRNX_DT_CVT" 0x190 10)
[ ${#EXPECTED_ISO_190} -eq 20 ] \
    || fail "response +0x190 is not 10 bytes"
EXPECTED_ISO_170=$(response "_QRNX_DT_CVT" 0x170 10)
[ ${#EXPECTED_ISO_170} -eq 20 ] \
    || fail "response +0x170 is not 10 bytes"

# Source data of the ISO copy: the occurrence's data pointer addresses the
# module constant region.  r28 is the image descriptor_base; the object's
# module constants start at module_constants_offset.
DESC_BASE=$(jq -r '.runtime_layout.descriptor_base.value' "$IMAGE")
CHUNK=$(jq -r '.module_constants_offset' "$OBJECT_JSON")
SRC_PTR_HEX=$(printf '%s' "$W0" | cut -c49-64)
SRC_PTR=$((0x$SRC_PTR_HEX))
DELTA=$((SRC_PTR - DESC_BASE))
[ "$DELTA" -ge 0 ] || fail "source pointer is below descriptor_base"
SRC_DATA=$(hex_at "$OBJECT" $((CHUNK + DELTA)) 10)

# Numeric row: descriptors are the two module constants the 0x62bc caller
# copies to static+0x5f0/+0x610; the source value is the probe's ORDATE.
SRC_FMT=$(hex_at "$OBJECT" $((CHUNK + 0x400)) 16)
DST_FMT=$(hex_at "$OBJECT" $((CHUNK + 0x410)) 16)
ORDATE=$(sed -n 's/.*ORDATE \([0-9][0-9]*\).*/\1/p' "$PROBE" | head -n 1)
[ "$ORDATE" = "20261108" ] \
    || fail "probe README does not name ORDATE 20261108"
ORDATE_HEX=$(printf '%s' "$ORDATE" | iconv -f UTF-8 -t IBM037 \
    | od -An -v -tx1 | tr -d ' \n')

check_row() { # name in-format in-data out-format options expected
    row=$(awk -F'\t' -v name="$1" '$1 == name {
        print $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 }' "$ROWS")
    want="$2	$3	$4	$5	$6"
    [ "$row" = "$want" ] \
        || fail "row $1 is '$row', evidence says '$want'"
}

check_row iso-copy-180 "$SRC_DESC" "$SRC_DATA" "$DST_DESC" "$OPTIONS" \
    "$EXPECTED_ISO"
check_row iso-copy-190 "$SRC_DESC" "$SRC_DATA" "$DST_DESC" "$OPTIONS" \
    "$EXPECTED_ISO_190"
check_row iso-copy-170 "$SRC_DESC" "$SRC_DATA" "$DST_DESC" "$OPTIONS" \
    "$EXPECTED_ISO_170"
check_row numeric-to-iso-190 "$SRC_FMT" "$ORDATE_HEX" "$DST_FMT" "$OPTIONS" \
    "$EXPECTED_NUM"

echo "dt-cvt-evidence: PASS (3 import occurrences and the 0x62bc call-site" \
     "response; ISO copy $EXPECTED_ISO, numeric $ORDATE -> $EXPECTED_NUM)"
