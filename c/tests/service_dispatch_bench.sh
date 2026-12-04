#!/bin/sh
set -u

PPCRUN=
REFERENCE=
OUT=
RUNS=12

usage() {
    echo "usage: $0 --ppcrun FILE --reference DIR" \
         "--out DIR [--runs N]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -x "$PPCRUN" ] && [ -d "$REFERENCE/ADDNUM" ] \
    && [ -n "$OUT" ] || usage

rm -rf "$OUT"
mkdir -p "$OUT"
printf 'iteration\tmode\trun_seconds\tpeak_rss_kb\tprocess_allocations\tservice_calls\n' \
    >"$OUT/samples.tsv"

run_one() {
    iteration=$1
    mode=$2
    out="$OUT/$mode-$iteration.out"
    err="$OUT/$mode-$iteration.err"
    log="$OUT/$mode-$iteration.jsonl"
    if [ "$mode" = services-on ]; then
        "$PPCRUN" \
            --fixture "$REFERENCE/ADDNUM" --entry ADDNUM --bench \
            --service binary-to-packed-r3 --service packed-to-zoned-r3 \
            --service-log "$log" >"$out" 2>"$err"
    else
        "$PPCRUN" \
            --fixture "$REFERENCE/ADDNUM" --entry ADDNUM --bench \
            >"$out" 2>"$err"
    fi
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "service-dispatch-bench: $mode run $iteration failed ($rc)" >&2
        sed -n '1,4p' "$err" >&2
        return 1
    fi
    if grep -q -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
            "$out" "$err"; then
        echo "service-dispatch-bench: sanitizer output in $mode run $iteration" >&2
        return 1
    fi
    bench=$(sed -n 's/^bench //p' "$out" | head -n 1)
    [ -n "$bench" ] || {
        echo "service-dispatch-bench: missing measurement row" >&2
        return 1
    }
    run=$(printf '%s\n' "$bench" | awk '{for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]=="run_seconds")print a[2]}}')
    rss=$(printf '%s\n' "$bench" | awk '{for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]=="peak_rss_kb")print a[2]}}')
    allocations=not-measured
    calls=0
    if [ "$mode" = services-on ]; then
        calls=$(wc -l <"$log")
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$iteration" "$mode" "$run" \
        "$rss" "$allocations" "$calls" >>"$OUT/samples.tsv"
}

i=1
while [ "$i" -le "$RUNS" ]; do
    if [ $((i % 2)) -eq 1 ]; then
        run_one "$i" services-off || exit 1
        run_one "$i" services-on || exit 1
    else
        run_one "$i" services-on || exit 1
        run_one "$i" services-off || exit 1
    fi
    i=$((i + 1))
done

median() {
    mode=$1
    column=$2
    awk -F '\t' -v mode="$mode" -v column="$column" '
        NR > 1 && $2 == mode { values[++n] = $column }
        END {
            for (i = 2; i <= n; i++) {
                value = values[i]; j = i - 1
                while (j > 0 && values[j] > value) {
                    values[j + 1] = values[j]; j--
                }
                values[j + 1] = value
            }
            if (n % 2) print values[(n + 1) / 2]
            else printf "%.9f\n", (values[n / 2] + values[n / 2 + 1]) / 2
        }
    ' "$OUT/samples.tsv"
}

off_run=$(median services-off 3)
on_run=$(median services-on 3)
off_rss=$(median services-off 4)
on_rss=$(median services-on 4)
off_alloc='not measured'
on_alloc='not measured'
dispatch_ms=$(awk -v off="$off_run" -v on="$on_run" \
    'BEGIN { printf "%.6f", ((on - off) / 6) * 1000 }')
rss_delta=$(awk -v off="$off_rss" -v on="$on_rss" \
    'BEGIN { printf "%.0f", on - off }')
printf 'service-dispatch-bench: median-run-off=%ss on=%ss; median-RSS-off=%skB on=%skB delta=%skB; process-allocations-off=%s on=%s; dispatch-delta-per-helper-call=%sms (12 alternating fresh-process samples per mode; 6 service calls/run)\n' \
    "$off_run" "$on_run" "$off_rss" "$on_rss" "$rss_delta" \
    "$off_alloc" "$on_alloc" "$dispatch_ms"
