#!/bin/sh
# Task 150 acceptance: ORD900 runs on the C record store and the run-supplied
# data-area table.  One row per native case; the expected ORDER records and
# LASTORDNO bytes come from runtime_dumps/2026-11-16/ord900-cases/.  The
# native A-C runs fix the service results that have mapped evidence.  Task
# 165 fills the data-area descriptor from the post-OPEN checkpoints, so
# IN *LOCK at 0x433c runs; the const-bounds fold then decides the packed
# conversions and A-C reach the return sentinel with their native LASTORDNO
# and ORDER.  Each pass row also runs the checkpoint gate: the 16 KiB
# native dumps 901-905 are mapped onto ORD900's static at the matching C
# steps and every C-known mapped byte is compared (mismatches must be 0).
set -eu

ppcrun=
ibmistore=
case_tool=
checkpoint_tool=
dump=../runtime_dumps/2026-11-16/ord900-cases
checkpoint_dump=../runtime_dumps/2026-11-16/session3/dumps
obj=../objects/mcontobi/ORD900.obj
recording=../reference-raw/ORD900
setup_sha=
work=build/ord900-store
base_dir=

usage() {
    echo "usage: $0 --ppcrun FILE --ibmistore FILE --case-tool FILE" >&2
    echo "          --checkpoint-tool FILE" >&2
    echo "          [--dump DIR] [--checkpoint-dump DIR] [--obj FILE]" >&2
    echo "          [--recording DIR] [--work DIR]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case $1 in
        --ppcrun) ppcrun=$2; shift 2;;
        --ibmistore) ibmistore=$2; shift 2;;
        --case-tool) case_tool=$2; shift 2;;
        --checkpoint-tool) checkpoint_tool=$2; shift 2;;
        --dump) dump=$2; shift 2;;
        --checkpoint-dump) checkpoint_dump=$2; shift 2;;
        --obj) obj=$2; shift 2;;
        --recording) recording=$2; shift 2;;
        --work) work=$2; shift 2;;
        *) usage;;
    esac
done

[ -n "$ppcrun" ] && [ -n "$ibmistore" ] && [ -n "$case_tool" ] \
    && [ -n "$checkpoint_tool" ] || usage
for path in "$ppcrun" "$ibmistore" "$case_tool" "$checkpoint_tool" "$obj" \
            "$recording/setup.json" "$recording/recording.json" \
            "$recording/image-PEP.json" "$recording/image-PEP.bin"; do
    [ -r "$path" ] || { echo "ord900-store: missing $path" >&2; exit 1; }
done
base_dir=$(pwd)

rm -rf "$work"
mkdir -p "$work"

# The native checkpoints are the 16 KiB DUMPST windows; decode the EBCDIC
# rows once and keep the binary image each comparison reads.
native_dir=$work/native
for case_name in A B C; do
    mkdir -p "$native_dir/$case_name"
    for n in 901 902 903 904 905; do
        src=$checkpoint_dump/dump-S163-$n-$case_name.txt
        [ -r "$src" ] || { echo "ord900-store: missing $src" >&2; exit 1; }
        iconv -f IBM037 -t UTF-8 "$src" \
            | awk '/^S[0-9]/{print substr($0,8)}' \
            | tr -d '\n' | xxd -r -p > "$native_dir/$case_name/$n.bin"
        size=$(wc -c < "$native_dir/$case_name/$n.bin")
        [ "$size" -eq 16384 ] || {
            echo "ord900-store: $src decoded to $size bytes" >&2
            exit 1
        }
    done
done

# The frozen setup keeps the measured native TOC constant 0xFFFF...8148 with
# only its low 20 bits known.  OPEN writes the post-OPEN descriptor the
# 901-A/B/C dumps evidence, so IN *LOCK at 0x433c runs; the next stop is
# whichever packed conversion the known constant bits decide.
setup_file=$recording/setup.json
setup_sha=$(sha256sum "$setup_file" | cut -d' ' -f1)

fail=0
report() {
    printf '%s\n' "$1"
    fail=1
}

# Raw record lines in the store's physical order are sorted before compare;
# the native image is serialized in ORDER1 access-path order, not arrival
# order.
compare_orders() {
    expected=$1
    actual=$2
    sort "$expected" > "$actual.expected.sorted"
    sort "$actual" > "$actual.sorted"
    if ! cmp -s "$actual.expected.sorted" "$actual.sorted"; then
        echo "ord900-store: ORDER records differ" >&2
        diff -u "$actual.expected.sorted" "$actual.sorted" >&2 || true
        return 1
    fi
    return 0
}

while IFS='|' read -r name order_before area_before area_after order_after store_kind expect want_steps; do
    case $name in ''|'#'*) continue;; esac
    dir=$work/$name
    mkdir -p "$dir"

    if ! "$ibmistore" create --dds tests/ord900/ORDER.pf.dds \
            --native-layouts ../reference/native/layouts.tsv \
            --native-keys ../reference/native/keys.tsv \
            --out "$dir/ORDER" > "$dir/create-order.out"; then
        fail=1
        echo "case $name: cannot create ORDER store" >&2
        continue
    fi
    "$case_tool" records "$dump/$order_before" > "$dir/rows.before.hex"
    if [ -s "$dir/rows.before.hex" ]; then
        "$ibmistore" import --store "$dir/ORDER" --hex "$dir/rows.before.hex" \
            > "$dir/import.out"
    fi
    if ! "$ibmistore" create --dds tests/ord900/ORDER1.lf.dds \
            --ref tests/ord900/ORDER.pf.dds \
            --native-layouts ../reference/native/layouts.tsv \
            --native-keys ../reference/native/keys.tsv \
            --out "$dir/ORDER1" > "$dir/create-order1.out"; then
        fail=1
        echo "case $name: cannot create ORDER1 store" >&2
        continue
    fi

    store=$dir/ORDER1
    if [ "$store_kind" = bad ]; then
        if ! "$ibmistore" create --dds tests/native_layout/ARTICLE.pf.dds \
                --native-layouts ../reference/native/layouts.tsv \
                --native-keys ../reference/native/keys.tsv \
                --out "$dir/BAD" > "$dir/create-bad.out"; then
            fail=1
            echo "case $name: cannot create incompatible store" >&2
            continue
        fi
        store=$dir/BAD
    fi

    before_hex=$("$case_tool" dataarea "$dump/$area_before" | cut -f1)
    before_dec=$("$case_tool" dataarea "$dump/$area_before" | cut -f2)
    after_hex=$("$case_tool" dataarea "$dump/$area_after" | cut -f1)

    if "$ppcrun" --obj "$obj" --setup "$setup_file" \
            --setup-sha256 "$setup_sha" --recording "$recording" \
            --entry PEP --trace "$dir/trace.json" \
            --static-start "$dir/static-start.bin" \
            --file "ORDER1=$base_dir/$store" \
            --data-area "LASTORDNO=PACKED:6:0:$before_dec" \
            --data-area-out "$dir/dataarea.out" \
            --service db-open+supersedes \
            --service db-setgt-high+supersedes \
            --service db-readp+supersedes \
            --service db-close+supersedes \
            --service data-area+supersedes \
            --service-log "$dir/service.log" \
            > "$dir/run.out" 2>&1; then
        run_status=0
    else
        run_status=$?
    fi

    got_hex=$(cut -f2 "$dir/dataarea.out")

    if [ "$expect" = pass ]; then
        if [ "$run_status" -ne 0 ] || ! grep -q 'return sentinel' "$dir/run.out"; then
            fail=1
            echo "case $name: run did not end normally" >&2
            sed -n '1,20p' "$dir/run.out" >&2
            continue
        fi
        for handler in db-open db-setgt-high db-readp db-close data-area; do
            if ! grep -q "\"handler\":\"$handler\"" "$dir/service.log"; then
                fail=1
                echo "case $name: service log lacks $handler" >&2
                continue 2
            fi
        done
        stop_line=$(grep -E '^ORD900 ' "$dir/run.out" | tail -n 1)
        stop_steps=$(printf '%s\n' "$stop_line" | awk '{print $4}')
        if [ "$stop_steps" != "$want_steps" ]; then
            fail=1
            echo "case $name: end steps $stop_steps != $want_steps" >&2
            printf '%s\n' "$stop_line" >&2
            continue
        fi
        if [ "$got_hex" != "$after_hex" ]; then
            fail=1
            echo "case $name: LASTORDNO $got_hex != native $after_hex" >&2
            continue
        fi
        "$ibmistore" dump --store "$store" > "$dir/orders.after.hex"
        "$case_tool" records "$dump/$order_after" > "$dir/orders.native.hex"
        if ! compare_orders "$dir/orders.native.hex" "$dir/orders.after.hex"; then
            fail=1
            echo "case $name: ORDER store does not match the native image" >&2
            continue
        fi
        if ! "$checkpoint_tool" --image-json "$recording/image-PEP.json" \
                --image-bin "$recording/image-PEP.bin" \
                --start-bin "$dir/static-start.bin" \
                --trace "$dir/trace.json" \
                --native "$native_dir/$name" --case "$name"; then
            fail=1
            echo "case $name: checkpoint comparison failed" >&2
            continue
        fi
        printf 'case %s: PASS  LASTORDNO %s -> %s\n' "$name" "$before_dec" "$got_hex"
    else
        if [ "$run_status" -eq 0 ]; then
            fail=1
            echo "case $name: expected the format-mismatch stop" >&2
            continue
        fi
        case_ok=1
        for needle in 'record format mismatch' 'CPF4131' 'RNX1216' \
                      'CPF9999' 'CPF2408' 'CPF2469' 'RNX9998' 'CEE9901'; do
            if ! grep -q "$needle" "$dir/run.out"; then
                fail=1
                case_ok=0
                echo "case $name: stop reason lacks $needle" >&2
                sed -n '1,20p' "$dir/run.out" >&2
                break
            fi
        done
        stop_line=$(grep -E '^ORD900 ' "$dir/run.out" | tail -n 1)
        stop_steps=$(printf '%s\n' "$stop_line" | awk '{print $4}')
        if [ "$stop_steps" != "$want_steps" ]; then
            fail=1
            case_ok=0
            echo "case $name: stop steps $stop_steps != $want_steps" >&2
            printf '%s\n' "$stop_line" >&2
        fi
        if [ "$got_hex" != "$before_hex" ]; then
            fail=1
            case_ok=0
            echo "case $name: LASTORDNO changed on a failed open" >&2
        fi
        "$ibmistore" dump --store "$dir/ORDER1" > "$dir/orders.after.hex"
        "$case_tool" records "$dump/$order_after" > "$dir/orders.native.hex"
        if ! compare_orders "$dir/orders.native.hex" "$dir/orders.after.hex"; then
            fail=1
            echo "case $name: ORDER store changed on a failed open" >&2
            case_ok=0
        fi
        if [ "$case_ok" -eq 1 ]; then
            printf 'case %s: PASS  LASTORDNO %s unchanged; step %s CPF4131 -> RNX1216 -> CPF9999 -> CPF2408/CPF2469 -> RNX9998 -> CEE9901\n' "$name" "$before_dec" "$stop_steps"
        fi
    fi
done <<'TABLE'
A|order-A-before-S20261115B.bin|lastordno-A-before-S20261115B.bin|lastordno-A-after-S20261115B.bin|order-A-after-S20261115B.bin|normal|pass|1278
B|order-B-before-S20261115B.bin|lastordno-B-before-S20261115B.bin|lastordno-B-after-S20261115B.bin|order-B-after-S20261115B.bin|normal|pass|1363
C|order-C-before-S20261115B.bin|lastordno-C-before-S20261115B.bin|lastordno-C-after-S20261115B.bin|order-C-after-S20261115B.bin|normal|pass|1363
D|order-D-before-S20261115B.bin|lastordno-D-before-S20261115B.bin|lastordno-D-after-S20261115B.bin|order-D-after-S20261115B.bin|bad|stop|637
TABLE

if [ "$fail" -ne 0 ]; then
    echo "ord900-store: FAIL" >&2
    exit 1
fi
echo "ord900-store: PASS (A-C end with the native LASTORDNO and ORDER, D format stop)"
