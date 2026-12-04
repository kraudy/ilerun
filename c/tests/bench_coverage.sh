#!/bin/sh
# Paired baseline/candidate benchmark for segment-coverage storage.
#
# The baseline binary is built with IBMI_COVERAGE_BYTE_ARRAY (one byte per
# image byte); the candidate uses the default one-bit-per-byte Coverage.
# Both run through tests/bench_launch.c, which forks+execs from a tiny
# parent so wait4() reports the child's own peak RSS instead of inheriting
# the interpreter's high-water mark.
#
# The coverage allocation difference is calculated from the image size and
# printed separately from the measured peak RSS.  A zero measured RSS delta
# is a valid result: the allocator only charges pages that are touched, and
# segment ranges are sparse in the image.
set -u

candidate=
baseline=
launcher=
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
work=
program=ADDNUM
entry=PEP
runs=15
warmups=2

usage() {
    echo "usage: $0 --candidate FILE --baseline FILE --launcher FILE" >&2
    echo "          [--root DIR] [--program OBJ] [--entry NAME]" >&2
    echo "          [--runs N] [--warmups N] [--work DIR]" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --candidate) candidate=$2; shift 2 ;;
        --baseline) baseline=$2; shift 2 ;;
        --launcher) launcher=$2; shift 2 ;;
        --root) root=$2; shift 2 ;;
        --program) program=$2; shift 2 ;;
        --entry) entry=$2; shift 2 ;;
        --runs) runs=$2; shift 2 ;;
        --warmups) warmups=$2; shift 2 ;;
        --work) work=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage; exit 2 ;;
    esac
done

if [ -z "$candidate" ] || [ -z "$baseline" ] || [ -z "$launcher" ]; then
    usage
    exit 2
fi
[ -n "$work" ] || work=$root/c/build/bench-coverage
root=$(CDPATH= cd -- "$root" && pwd)
work=$(mkdir -p "$work" && CDPATH= cd -- "$work" && pwd)
setup=$root/reference/$program/setup.json
sha_file=$root/reference/$program/setup.sha256
if [ ! -f "$setup" ] || [ ! -f "$sha_file" ]; then
    echo "bench-coverage: FAIL, missing setup for $program" >&2
    exit 1
fi
want=$(cut -d' ' -f1 "$sha_file")
have=$(sha256sum "$setup" | cut -d' ' -f1)
if [ "$want" != "$have" ]; then
    echo "bench-coverage: FAIL, setup does not match its pin" >&2
    exit 1
fi
sha=$want
obj=$root/objects/mcontobi/$program.obj

out_base=$work/baseline/out
out_cand=$work/candidate/out
samples=$work/samples.txt
: > "$samples"
printf '%s\n' "side wall_s maxrss_kib" >> "$samples"
rm -rf "$out_base" "$out_cand"
mkdir -p "$out_base" "$out_cand"

fail() {
    echo "bench-coverage: FAIL, $*" >&2
    exit 1
}

run_one() {
    side=$1
    binary=$2
    out=$3
    if ! "$launcher" "$binary" --obj "$obj" --setup "$setup" \
            --setup-sha256 "$sha" --entry "$entry" --out "$out" \
            >"$work/$side.stdout" 2>"$work/$side.stderr"; then
        echo "bench-coverage: FAIL, $side run failed:" >&2
        cat "$work/$side.stderr" >&2
        exit 1
    fi
    line=$(grep '^launch ' "$work/$side.stderr" | tail -1)
    if [ -z "$line" ]; then
        fail "no launcher line for $side"
    fi
    wall=$(printf '%s\n' "$line" | \
        sed -n 's/.*wall_seconds=\([0-9][0-9.]*\).*/\1/p')
    rss=$(printf '%s\n' "$line" | \
        sed -n 's/.*child_maxrss_kb=\([0-9][0-9]*\).*/\1/p')
    if [ -z "$wall" ] || [ -z "$rss" ]; then
        fail "cannot parse launcher line: $line"
    fi
    printf '%s %s %s\n' "$side" "$wall" "$rss" >> "$samples"
}

echo "bench-coverage: baseline $baseline"
echo "bench-coverage: candidate $candidate"
echo "bench-coverage: $program $entry, $runs paired runs, $warmups warmups"

i=0
while [ "$i" -lt "$warmups" ]; do
    run_one baseline "$baseline" "$out_base"
    run_one candidate "$candidate" "$out_cand"
    i=$((i + 1))
done

for name in "image-$entry.bin" "image-$entry.json" "state-$entry.json"; do
    if ! cmp -s "$out_base/$name" "$out_cand/$name"; then
        fail "$name differs between baseline and candidate"
    fi
done

i=0
while [ "$i" -lt "$runs" ]; do
    if [ $((i % 2)) -eq 0 ]; then
        run_one baseline "$baseline" "$out_base"
        run_one candidate "$candidate" "$out_cand"
    else
        run_one candidate "$candidate" "$out_cand"
        run_one baseline "$baseline" "$out_base"
    fi
    i=$((i + 1))
done

awk '$1 == "baseline" {print $2, $3}' "$samples" > "$work/baseline.dat"
awk '$1 == "candidate" {print $2, $3}' "$samples" > "$work/candidate.dat"
awk '{print $1}' "$work/baseline.dat" > "$work/baseline.wall"
awk '{print $2}' "$work/baseline.dat" > "$work/baseline.rss"
awk '{print $1}' "$work/candidate.dat" > "$work/candidate.wall"
awk '{print $2}' "$work/candidate.dat" > "$work/candidate.rss"
paste "$work/baseline.wall" "$work/candidate.wall" | \
    awk '{print $2 - $1}' > "$work/wall.delta"
paste "$work/baseline.rss" "$work/candidate.rss" | \
    awk '{print $2 - $1}' > "$work/rss.delta"

image_bytes=$(grep -o '"size":[0-9][0-9]*' "$out_cand/image-$entry.json" | \
    head -1 | cut -d: -f2)
if [ -z "$image_bytes" ]; then
    fail "cannot read memory.size from image-$entry.json"
fi
coverage_bytes=$((image_bytes / 8))
if [ $((image_bytes % 8)) -ne 0 ]; then
    coverage_bytes=$((coverage_bytes + 1))
fi
saved_bytes=$((image_bytes - coverage_bytes))

echo "image bytes $image_bytes"
echo "coverage allocation, calculated (not measured):"
echo "  baseline $image_bytes B ($((image_bytes / 1024)) KiB)"
echo "  candidate $coverage_bytes B ($((coverage_bytes / 1024)) KiB)"
echo "  saved $saved_bytes B ($((saved_bytes / 1024)) KiB)"

stats_line() {
    label=$1
    unit=$2
    fmt=$3
    file=$4
    sort -n "$file" | awk -v label="$label" -v unit="$unit" -v fmt="$fmt" '
        {
            a[NR] = $1
            sum += $1
            sumsq += $1 * $1
        }
        END {
            n = NR
            if (n == 0) { print "  " label ": no samples"; exit 1 }
            min = a[1]
            max = a[n]
            if (n % 2 == 1) {
                median = a[(n + 1) / 2]
            } else {
                median = (a[n / 2] + a[n / 2 + 1]) / 2
            }
            mean = sum / n
            if (n > 1) {
                variance = (sumsq - sum * sum / n) / (n - 1)
            } else {
                variance = 0
            }
            if (variance < 0) variance = 0
            line = "  %-9s %s min " fmt " median " fmt " mean " fmt
            line = line " max " fmt " sd " fmt "\n"
            printf(line, label, unit, min, median, mean, max, sqrt(variance))
        }' || fail "cannot summarize $label"
}

echo "wall time, fork+exec+run via bench_launch:"
stats_line baseline s "%.6f" "$work/baseline.wall"
stats_line candidate s "%.6f" "$work/candidate.wall"
stats_line delta s "%+.6f" "$work/wall.delta"
echo "peak RSS, wait4 child rusage (clean post-exec peak):"
stats_line baseline KiB "%.1f" "$work/baseline.rss"
stats_line candidate KiB "%.1f" "$work/candidate.rss"
stats_line delta KiB "%+.1f" "$work/rss.delta"

echo "raw samples: $samples"
exit 0
