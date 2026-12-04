#!/bin/sh
# Extract the T159BOUND session-3 constant conversions from the PUB400
# dumps into the evidence table the per-nibble fold is built from.
#
# The dumps are EBCDIC (IBM037) byte for byte; each row is
# "S<offset> <32 bytes as hex>".  The C module DUMPST writes 16 KiB of
# static storage starting at its tag; the T159BOUND module's static follows
# at dump offset 0xE0.  The fields used here (verified by the packed,
# zoned and msg cross-checks below) are:
#   ckhi    int(10)      0x228
#   cklo    int(10)      0x22c
#   d       int(10)      0x230
#   k       int(10)      0x238
#   nprobe  int(10)      0x23c
#   pk      packed(15:0) 0x240
#   zn      zoned(15:0)  0x255
#   msg     char(52)     0x740
# (0x254 is the pad byte before the zoned field.)  The extractor does
# not trust those offsets alone: it cross-checks k/d against the packed
# operand, the zoned digits against the packed digits, and each dump's
# msg against the previous conversion's outcome.  Dump 1501 is taken
# before the first msg assignment; dump 1500+n is taken after conversion
# n and before its msg is written, so dump n shows the result in zn and
# dump n+1 shows Pn's text.
#
# Usage: t159-session3.sh [--dumps DIR] [--table FILE] [--check]
#   no mode     print the table to stdout
#   --check     regenerate and compare with the committed table
#
# POSIX sh only: iconv, xxd, od, awk, sed, sha256sum.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
dumps=$root/runtime_dumps/2026-11-16/session3/dumps
table=$root/c/tests/sysconst/t159-session3.tsv
mode=print

usage() {
    echo "usage: $0 [--dumps DIR] [--table FILE] [--check]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dumps) [ $# -ge 2 ] || usage; dumps=$2; shift 2 ;;
        --table) [ $# -ge 2 ] || usage; table=$2; shift 2 ;;
        --check) mode=check; shift ;;
        *) usage ;;
    esac
done

[ -d "$dumps" ] || { echo "t159-session3: no dump dir $dumps" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/t159-session3.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM

# be32 FILE OFFSET: four big-endian bytes at OFFSET as an unsigned value.
be32() {
    set -- $(od -An -v -tu1 -j "$2" -N 4 "$1")
    echo $(($1 * 16777216 + $2 * 65536 + $3 * 256 + $4))
}

# hex_at FILE OFFSET COUNT: COUNT bytes as lowercase hex.
hex_at() {
    od -An -v -tx1 -j "$2" -N "$3" "$1" | tr -d ' \n'
}

# operand_a DIGIT NIBBLE: a = digit << (4 * nibble), printed as 0x + 16
# hex digits without relying on shell signed-shift overflow.
operand_a() {
    zeros=000000000000000
    left=$((15 - $2))
    if [ "$left" -eq 0 ]; then
        pre=
    else
        pre=$(printf '%s' "$zeros" | cut -c1-"$left")
    fi
    post=$(printf '%s' "$zeros" | cut -c1-"$2")
    printf '0x%s%s%s' "$pre" "$1" "$post"
}

# zoned_value HEX30: low nibble of each zoned byte as a decimal string.
# The last byte carries the sign in its high nibble; the caller removes
# leading zeros and checks the digits against the packed operand.
zoned_value() {
    printf '%s' "$1" | sed 's/../& /g' \
        | awk '{ for (i = 1; i <= NF; i++) printf "%s", substr($i, 2, 1) }'
}

# msg_at FILE: the 52-byte char deck decoded from IBM037, right-trimmed.
msg_at() {
    hex_at "$1" "$((0x740))" 52 | xxd -r -p \
        | iconv -f IBM037 -t UTF-8 | sed 's/ *$//'
}

# dump_bin DUMP: rebuild the 16 KiB image from the S<offset> rows.
dump_bin() {
    iconv -f IBM037 -t UTF-8 "$1" \
        | awk '$1 ~ /^S[0-9][0-9][0-9][0-9][0-9]$/ { print $2 }' \
        | tr -d '\n' | xxd -r -p > "$work/dump.bin"
    size=$(wc -c < "$work/dump.bin")
    [ "$size" -eq 16384 ] \
        || { echo "t159-session3: $1 image is $size bytes, want 16384" >&2; exit 1; }
}

# row PROBE K D OPERAND OUTCOME DUMP SHA
row() {
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@"
}

emit() {
    cat <<'EOF'
# T159BOUND PUB400 session 3 (2026-11-16): 17 native packed(15,0) ->
# zoned(15,0) conversions.  Each operand has one nonzero nibble d at k
# (a = d << 4k); every other operand nibble is 0 and carry-in is 0, so
# an outcome is attributable to nibble k alone.  The compiled conversion
# is the ORD900 0x4364..0x4374 family (ld -32440(r0) / xori 15 / addc /
# txer 1,0,40).  OK = no DS (txer continues), DS = MCH1202 (txer traps).
# Source dumps: runtime_dumps/2026-11-16/session3/dumps/dump-S163-NNNN.txt,
# EBCDIC IBM037, rows "S<offset> <hex>".  Regenerate with
#   sh c/tests/sysconst/t159-session3.sh --check
# Static offsets (dump bytes): ckhi 0x228, cklo 0x22c, d 0x230, k 0x238,
# nprobe 0x23c, packed N 0x240, zoned result 0x255, msg 0x740.
# Columns: probe nibble digit operand outcome dump sha256
EOF
    n=1501
    prev_probe=
    prev_outcome=
    while [ "$n" -le 1517 ]; do
        f=$dumps/dump-S163-$n.txt
        [ -f "$f" ] || { echo "t159-session3: missing $f" >&2; exit 1; }
        sha=$(sha256sum "$f" | cut -d' ' -f1)
        dump_bin "$f"

        probe=$(be32 "$work/dump.bin" $((0x23c)))
        k=$(be32 "$work/dump.bin" $((0x238)))
        d=$(be32 "$work/dump.bin" $((0x230)))
        cklo=$(be32 "$work/dump.bin" $((0x22c)))
        ckhi=$(be32 "$work/dump.bin" $((0x228)))
        pk=$(hex_at "$work/dump.bin" $((0x240)) 8)
        zn=$(hex_at "$work/dump.bin" $((0x255)) 15)
        msg=$(msg_at "$work/dump.bin")

        [ "$probe" -eq $((n - 1500)) ] \
            || { echo "t159-session3: dump $n nprobe=$probe" >&2; exit 1; }
        [ "$k" -ge 0 ] && [ "$k" -le 15 ] \
            || { echo "t159-session3: dump $n k=$k" >&2; exit 1; }
        [ "$d" -ge 1 ] && [ "$d" -le 9 ] \
            || { echo "t159-session3: dump $n d=$d" >&2; exit 1; }

        # The packed operand is N = d * 10^(k-1): one nonzero nibble
        # followed by zeros.  Its digit position must agree with k and d.
        pk_digits=$(printf '%s' "$pk" | cut -c1-15)
        pk_digit=$(printf '%s' "$pk_digits" | sed 's/^0*//' | cut -c1)
        pk_zeros=$(printf '%s' "$pk_digits" | sed 's/[1-9].*$//')
        [ -n "$pk_digit" ] \
            || { echo "t159-session3: dump $n packed $pk is all zero" >&2; exit 1; }
        pk_rest=$(printf '%s' "$pk_digits" | sed 's/^0*[1-9]//')
        case "$pk_rest" in
            *[!0]*) echo "t159-session3: dump $n packed $pk is not one digit" >&2; exit 1 ;;
        esac
        pk_k=$((15 - ${#pk_zeros}))
        [ "$pk_digit" -eq "$d" ] && [ "$pk_k" -eq "$k" ] \
            || { echo "t159-session3: dump $n packed $pk disagrees with k=$k d=$d" >&2; exit 1; }

        # zn holds the conversion result; MCH1202 leaves the zero written
        # before the monitored assignment.  A successful conversion must
        # reproduce the packed digits.
        zv=$(zoned_value "$zn")
        zv=$(printf '%s' "$zv" | sed 's/^0*//')
        if [ -n "$zv" ]; then
            outcome=OK
            zpad=$(printf '%015s' "$zv" | tr ' ' 0)
            [ "$zpad" = "$pk_digits" ] \
                || { echo "t159-session3: dump $n zoned $zn != packed $pk" >&2; exit 1; }
        else
            outcome=DS
        fi

        # Dump n+1 may carry Pn's message in msg; a nibble summary can
        # overwrite it first.  When the P<n> text is present, cross-check
        # its outcome word against zn.  Dump 1501 precedes the first
        # message.
        if [ -n "$prev_probe" ]; then
            case "$msg" in
                "P$prev_probe N="*" OK "*) msg_outcome=OK ;;
                "P$prev_probe N="*" ERR "*) msg_outcome=DS ;;
                "NIB "*) msg_outcome=$prev_outcome ;;
                *) echo "t159-session3: dump $n unexpected msg: $msg" >&2; exit 1 ;;
            esac
            [ "$msg_outcome" = "$prev_outcome" ] \
                || { echo "t159-session3: dump $n msg says $msg_outcome for P$prev_probe, zn says $prev_outcome" >&2; exit 1; }
        else
            [ -z "$msg" ] \
                || { echo "t159-session3: dump $n has unexpected first msg: $msg" >&2; exit 1; }
        fi

        row "$probe" "$k" "$d" "$(operand_a "$d" "$k")" "$outcome" "$n" "$sha"
        prev_probe=$probe
        prev_outcome=$outcome
        n=$((n + 1))
    done

    f=$dumps/dump-S163-1599.txt
    [ -f "$f" ] || { echo "t159-session3: missing $f" >&2; exit 1; }
    sha=$(sha256sum "$f" | cut -d' ' -f1)
    dump_bin "$f"
    msg=$(msg_at "$work/dump.bin")
    k=$(be32 "$work/dump.bin" $((0x238)))
    cklo=$(be32 "$work/dump.bin" $((0x22c)))
    ckhi=$(be32 "$work/dump.bin" $((0x228)))
    case "$msg" in
        *"T159BOUND done probes=17"*) ;;
        *) echo "t159-session3: final msg: $msg" >&2; exit 1 ;;
    esac
    # The for loop leaves k = 4 and the last searched nibble's bounds.
    [ "$k" -eq 4 ] && [ "$cklo" -eq 0 ] && [ "$ckhi" -eq 6 ] \
        || { echo "t159-session3: final k=$k ck=[$cklo,$ckhi]" >&2; exit 1; }
    printf '# final 1599 %s %s\n' "$sha" "$msg"
}

emit > "$work/generated.tsv"

if [ "$mode" = check ]; then
    cmp -s "$work/generated.tsv" "$table" || {
        echo "t159-session3: $table is stale" >&2
        diff -u "$table" "$work/generated.tsv" >&2 || true
        exit 1
    }
    echo "t159-session3: table reproduces from 18 dumps"
else
    cat "$work/generated.tsv"
fi
