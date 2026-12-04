#!/bin/sh
set -eu

bin=$1
output=$2
runs=12
tmp=$(mktemp -d "${TMPDIR:-/tmp}/record-store-bench.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$(dirname "$output")"
printf 'records\trun\topen_plus_1000_chains_ns\tfull_scan_ns\tpeak_rss_kib\tread_allocations\tserialized_index_bytes\tserialized_bytes_per_record\tresident_index_bytes\n' >"$output"
for size in 0 1 1000 100000; do
	store=$tmp/store-$size
	"$bin" --prepare "$store" "$size"
	run=1
	while [ "$run" -le "$runs" ]; do
		row=$("$bin" --run "$store" "$size")
		fields=$(printf '%s\n' "$row" | awk -F '\t' '{print NF}')
		[ "$fields" -eq 8 ] || { echo "bad benchmark row: $row" >&2; exit 1; }
		set -- $row
		[ "$1" -eq "$size" ] && [ "$5" -eq 0 ] || {
			echo "read-path check failed for $size rows: $row" >&2; exit 1;
		}
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"$size" "$run" "$2" "$3" "$4" "$5" "$6" "$7" "$8" >>"$tmp/raw.tsv"
		run=$((run + 1))
	done
	printf 'benchmark rows=%s: %s store-process runs complete\n' "$size" "$runs"
done
cat "$tmp/raw.tsv" >>"$output"
awk -F '\t' '
function triple(column, scale, n, values, i, tmp, med) {
  n=0
  for (i=1; i<=NR; i++) if (size[i]==current) values[++n]=data[i,column]
  for (i=2; i<=n; i++) { tmp=values[i]; j=i-1; while (j>=1 && values[j]>tmp) { values[j+1]=values[j]; j-- } values[j+1]=tmp }
  med=(n%2) ? values[(n+1)/2] : (values[n/2]+values[n/2+1])/2
  return sprintf("%.3f/%.3f/%.3f", values[1]/scale, med/scale, values[n]/scale)
}
BEGIN { print "records\topen+1000 chains ms (min/median/max)\tfull scan ms (min/median/max)\tpeak RSS MiB (min/median/max)\tread allocations/op\tserialized index bytes/record\tresident index bytes" }
{ size[NR]=$1; for(i=2;i<=NF;i++) data[NR,i]=$i }
END {
  for (s=1;s<=4;s++) {
    current=(s==1?0:s==2?1:s==3?1000:100000)
    chains=triple(3,1000000); scans=triple(4,1000000); rss=triple(5,1024)
    for(i=2;i<=NR;i++) if(size[i]==current) { alloc=data[i,6]; per=data[i,8]; resident=data[i,9]; break }
    split(rss, rp, "/")
    printf "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", current,chains,scans,rss,alloc,per,resident
  }
}' "$tmp/raw.tsv"
printf 'raw measurements: %s\n' "$output"
