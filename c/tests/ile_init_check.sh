#!/bin/sh
# Focused activation-init evidence test.
#
# For LOG100 and ADDART, compare the bytes ppcrun/ile_init applies to the
# static page against two independent readings:
#   * the object's literal pool, read through the existing objdump-json
#     parser (not through ile_init.c);
#   * the native dumps archived in runtime_dumps/ (the probe's static layout
#     is +0x20 from the object for these fields, as the ADDART SQLCA shift
#     and the LOG100 field map show).
# It also keeps the ORD900 data-area descriptor area at its activation
# values: the native data-area name is written by the program, not by init.
#
# The native dumps are taken after the PEP's first statement (the ADDART
# probe calls dumpst before its INSERT).  They prove the values at the dump
# point, not that init made the bytes known before the first guest read.
# No native pre-statement dump and no native read-window capture exists in
# the repository, so init timing is unproven and is not claimed here.
#
# POSIX sh + jq + dd/xxd + awk.
set -eu

test_bin=
reference=
object_root=
dump_root=
work=
while [ $# -gt 0 ]; do
    case "$1" in
        --test) test_bin=$2; shift 2 ;;
        --reference) reference=$2; shift 2 ;;
        --object-root) object_root=$2; shift 2 ;;
        --dump-root) dump_root=$2; shift 2 ;;
        --work) work=$2; shift 2 ;;
        *) echo "usage: $0 --test FILE --reference DIR --object-root DIR --dump-root DIR --work DIR" >&2; exit 2 ;;
    esac
done
[ -x "$test_bin" ] && [ -d "$reference" ] && [ -d "$object_root" ] \
    && [ -d "$dump_root" ] && [ -n "$work" ] || {
    echo "usage: $0 --test FILE --reference DIR --object-root DIR --dump-root DIR --work DIR" >&2
    exit 2
}
mkdir -p "$work"

objdump=build/objdump-json
[ -x "$objdump" ] || objdump=decompile/build/objdump-json
[ -x "$objdump" ] || {
    echo "ile_init_check: objdump-json is missing" >&2
    exit 1
}

# literal_file OBJECT -> file offset of the literal pool header
literal_file() {
    obj=$1
    parsed=$("$objdump" "$obj")
    lit_addr=$(printf '%s' "$parsed" | jq -r '(.object // .) | .obs_info[6] | "\(.[1]) \(.[2])"')
    page=$(printf '%s' "$lit_addr" | awk '{print $1}')
    off=$(printf '%s' "$lit_addr" | awk '{print $2}')
    base=$(printf '%s' "$parsed" | jq -r --argjson p "$page" \
        '(.object // .) | .page_entries[] | select(.[3] == $p) | .[1]')
    echo $((base + off))
}

# literal_hex OBJECT TYPE LENGTH
literal_hex() {
    obj=$1
    type=$2
    len=$3
    parsed=$("$objdump" "$obj")
    index=$(printf '%s' "$parsed" | jq -r --argjson t "$type" \
        '(.object // .) | .init_entries[] | select(.[1] == $t) | ((.[6] / 4294967296) | floor)')
    lit=$(literal_file "$obj")
    dd if="$obj" bs=1 skip=$((lit + index)) count="$len" 2>/dev/null \
        | xxd -p | tr -d '\n'
}

# dump_hex FILE OFFSET LENGTH
dump_hex() {
    file=$1
    offset=$2
    len=$3
    hex=
    while [ "$len" -gt 0 ]; do
        line=$(( (offset / 32) * 32 ))
        col=$(( offset % 32 ))
        take=$(( 32 - col ))
        [ "$take" -gt "$len" ] && take=$len
        label=$(printf 'S%05d' "$line")
        line_hex=$(awk -v L="$label" '$1 == L { print $2 }' "$file")
        [ -n "$line_hex" ] || {
            echo "ile_init_check: no $label in $file" >&2
            exit 1
        }
        part=$(printf '%s' "$line_hex" \
            | cut -c$((col * 2 + 1))-$((col * 2 + take * 2)))
        [ "${#part}" -eq $((take * 2)) ] || {
            echo "ile_init_check: short $label in $file" >&2
            exit 1
        }
        hex=$hex$part
        offset=$((offset + take))
        len=$((len - take))
    done
    printf '%s' "$hex"
}

check_anchor() {
    obj=$1
    type=$2
    static_off=$3
    len=$4
    dump=$5
    dump_off=$6
    label=$7
    want=$(literal_hex "$obj" "$type" "$len")
    native=$(dump_hex "$dump" "$dump_off" "$len" | tr 'A-F' 'a-f')
    if [ "$want" != "$native" ]; then
        echo "ile_init_check: $label literal $want != native $native" >&2
        exit 1
    fi
    "$test_bin" --fixture "$reference/$program" --entry PEP \
        --anchor "$static_off=$want" >"$work/$label.out" 2>&1 || {
        cat "$work/$label.out" >&2
        exit 1
    }
    printf 'ile-init: %s static+%s = %s (literal pool and native dump)\n' \
        "$label" "$static_off" "$want"
}

# check_native_read was removed in fix round 5: the committed traces are
# regenerated C traces, not native evidence.  The native dumps below are
# later than the PEP's first statement and cannot establish init timing.

program=LOG100
obj=$object_root/LOG100.obj
check_anchor "$obj" 277 0x9B0 30 "$dump_root/2026-11-07/log100y/dump1.txt" 0xAB0 LOG100-QUSCRTUS
check_anchor "$obj" 278 0x9D0 30 "$dump_root/2026-11-07/log100y/dump1.txt" 0xAD0 LOG100-LIBL-1
check_anchor "$obj" 280 0x9F0 30 "$dump_root/2026-11-07/log100y/dump1.txt" 0xAF0 LOG100-QUSPTRUS
check_anchor "$obj" 281 0xA10 30 "$dump_root/2026-11-07/log100y/dump1.txt" 0xB10 LOG100-LIBL-2
check_anchor "$obj" 288 0xA30 128 "$dump_root/2026-11-07/log100y/dump1.txt" 0xB30 LOG100-0201
"$test_bin" --fixture "$reference/LOG100" --entry PEP \
    --unknown 0xEA8:0x8 --known 0xEB0:0x6 >"$work/LOG100-known.out" 2>&1 || {
    cat "$work/LOG100-known.out" >&2
    exit 1
}
printf 'ile-init: LOG100 repeated array at static+0xea8 is invalidated; its non-init tail stays known\n'

program=ADDART
obj=$object_root/ADDART.obj
check_anchor "$obj" 267 0x6C0 30 "$dump_root/2026-11-08/addarty/dump101.txt" 0x7C0 ADDART-QSQROUTE
check_anchor "$obj" 268 0x6E0 30 "$dump_root/2026-11-08/addarty/dump101.txt" 0x7E0 ADDART-QSYS
check_anchor "$obj" 275 0x700 128 "$dump_root/2026-11-08/addarty/dump101.txt" 0x800 ADDART-PGM-TYPE
check_anchor "$obj" 276 0x780 128 "$dump_root/2026-11-08/addarty/dump101.txt" 0x880 ADDART-LIB-TYPE
"$test_bin" --fixture "$reference/ADDART" --entry PEP \
    --unknown 0xB86:0x2 --known 0xB88:0xE --unknown 0xA00:0x10 \
    >"$work/ADDART-ranges.out" 2>&1 || {
    cat "$work/ADDART-ranges.out" >&2
    exit 1
}
printf 'ile-init: ADDART repeated array at 0xb86 is invalidated; pointer init at 0xa00 unknown\n'

# An anchor whose byte value happens to match but whose bytes are unknown is
# not evidence.  The anchor check must reject it (knownness is asserted).
if "$test_bin" --fixture "$reference/ADDART" --entry PEP \
        --anchor 0xA00=00 >"$work/ADDART-unknown-anchor.out" 2>&1; then
    echo "ile_init_check: unknown anchor 0xa00=00 was accepted" >&2
    exit 1
fi
grep -q "unknown byte" "$work/ADDART-unknown-anchor.out" || {
    cat "$work/ADDART-unknown-anchor.out" >&2
    exit 1
}
printf 'ile-init: ADDART anchor 0xa00=00 is rejected while its byte is unknown\n'

# ORD900: the data-area descriptor/name area is activation zero; the
# program writes LASTORDNO there later (native dump1 shows the written name).
program=ORD900
"$test_bin" --fixture "$reference/ORD900" --entry PEP \
    --anchor 0x7E0=00000000000000000000000000000000 \
    >"$work/ORD900.out" 2>&1 || {
    cat "$work/ORD900.out" >&2
    exit 1
}
printf 'ile-init: ORD900 static+0x7e0 = activation zero (program-owned name)\n'

# ART801 entry 1 is a loader-owned value at static+0 with no overlapping
# relocation: its uniformly known byte is stale, so it is invalidated.  The
# repeated loader-owned entry 2 is invalidated whole (0x2..0x4).  Entry 0's
# pointer extent 0x16..0x1F is only partly covered by its relocation: it
# proves only the bytes it covers, so the whole extent is invalidated
# (0x20.. belongs to the next field and stays known).
"$test_bin" --fixture "$reference/ART801" --entry PEP \
    --unknown 0x0:1 --unknown 0x2:2 --unknown 0x16:0xA --known 0x20:0x6 \
    >"$work/ART801-known.out" 2>&1 || {
    cat "$work/ART801-known.out" >&2
    exit 1
}
printf 'ile-init: ART801 uncovered entries at 0x0, 0x2 and the partly relocated pointer at 0x16 are invalidated\n'

# ORD201: init entry 173 (type 385) writes 0x01 at static+0x228.  The guest
# tests it at 0x4818; native agreement for the resulting path is not known
# (no native ORD201 capture), but the C change is causally checked here.
program=ORD201
ord201_want=$(literal_hex "$object_root/ORD201.obj" 385 1)
"$test_bin" --fixture "$reference/ORD201" --entry PEP \
    --anchor "0x228=$ord201_want" --known 0x228:1 \
    >"$work/ORD201-init.out" 2>&1 || {
    cat "$work/ORD201-init.out" >&2
    exit 1
}
printf 'ile-init: ORD201 static+0x228 = %s (type 385 literal; guest branch at 0x4818)\n' \
    "$ord201_want"

echo "ile_init_check: PASS (LOG100/ADDART literal anchors at the native dump point; repeated destinations invalidated; uncovered pointer invalidated; ORD900/ORD201 evidence)"
echo "ile_init_check: init timing before the first guest read is UNPROVEN (no native pre-statement dump or native read windows)"
