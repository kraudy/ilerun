#!/bin/sh
# Job-state argument validation: an empty data-area VALUE or empty numeric
# metadata must be rejected, not silently read as zero.  One row per bad
# spec; every row needs a nonzero exit and the named reason.
set -eu

ppcrun=
obj=../objects/mcontobi/ORD900.obj
setup=../reference-raw/ORD900/setup.json
recording=../reference-raw/ORD900
work=build/jobargs-negative

usage() {
    echo "usage: $0 --ppcrun FILE [--obj FILE] [--setup FILE]" >&2
    echo "          [--recording DIR] [--work DIR]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case $1 in
        --ppcrun) ppcrun=$2; shift 2;;
        --obj) obj=$2; shift 2;;
        --setup) setup=$2; shift 2;;
        --recording) recording=$2; shift 2;;
        --work) work=$2; shift 2;;
        *) usage;;
    esac
done

[ -n "$ppcrun" ] || usage
for path in "$ppcrun" "$obj" "$setup" "$recording"; do
    [ -r "$path" ] || { echo "jobargs-negative: missing $path" >&2; exit 1; }
done
rm -rf "$work"
mkdir -p "$work"
sha=$(sha256sum "$setup" | cut -d' ' -f1)

fail=0
row() {
    name=$1
    spec=$2
    needle=$3
    if "$ppcrun" --obj "$obj" --setup "$setup" --setup-sha256 "$sha" \
            --recording "$recording" --entry PEP \
            --data-area "$spec" \
            --service-log "$work/$name.log" \
            > "$work/$name.out" 2>&1; then
        echo "jobargs-negative: $name: bad spec was accepted" >&2
        fail=1
        return
    fi
    if ! grep -q "$needle" "$work/$name.out"; then
        echo "jobargs-negative: $name: reason lacks '$needle'" >&2
        sed -n '1,5p' "$work/$name.out" >&2
        fail=1
        return
    fi
    printf 'jobargs-negative %s: PASS\n' "$name"
}

row empty-value 'LASTORDNO=PACKED:6:0:' 'bad VALUE'
row empty-digits 'LASTORDNO=PACKED::0:1' 'bad DIGITS:DECIMALS'
row empty-decimals 'LASTORDNO=PACKED:6::1' 'bad DIGITS:DECIMALS'
row junk-value 'LASTORDNO=PACKED:6:0:1x' 'bad VALUE'
row junk-digits 'LASTORDNO=PACKED:6x:0:1' 'bad DIGITS:DECIMALS'

ts_row() {
    name=$1
    ts=$2
    if "$ppcrun" --obj "$obj" --setup "$setup" --setup-sha256 "$sha" \
            --recording "$recording" --entry PEP \
            --job-timestamp "$ts" \
            --service-log "$work/$name.log" \
            > "$work/$name.out" 2>&1; then
        echo "jobargs-negative: $name: bad timestamp was accepted" >&2
        fail=1
        return
    fi
    if ! grep -q 'YYYY-MM-DD-HH.MM.SS.MMMMMM' "$work/$name.out"; then
        echo "jobargs-negative: $name: reason lacks format hint" >&2
        sed -n '1,5p' "$work/$name.out" >&2
        fail=1
        return
    fi
    printf 'jobargs-negative %s: PASS\n' "$name"
}

ts_row ts-short '2026-11-22'
ts_row ts-bad-date '2026-02-30-00.00.00.000000'
ts_row ts-bad-hour '2026-11-22-25.00.00.000000'

if [ "$fail" -ne 0 ]; then
    echo "jobargs-negative: FAIL" >&2
    exit 1
fi
echo "jobargs-negative: PASS (empty value and metadata rejected)"
