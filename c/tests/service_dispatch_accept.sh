#!/bin/sh
set -eu

PPCRUN=
TRACECMP=
SERVICE_TEST=
REFERENCE=
WORK=

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --service-test FILE" \
         "--reference DIR --work DIR" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --service-test) SERVICE_TEST=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -x "$PPCRUN" ] && [ -x "$TRACECMP" ] && [ -x "$SERVICE_TEST" ] \
    && [ -d "$REFERENCE/ADDNUM" ] && [ -n "$WORK" ] || usage

rm -rf "$WORK"
mkdir -p "$WORK"
"$SERVICE_TEST"
"$PPCRUN" --fixture "$REFERENCE/ADDNUM" --entry ADDNUM \
    --trace "$WORK/services-off.json" >"$WORK/off.out" 2>"$WORK/off.err"
"$PPCRUN" --fixture "$REFERENCE/ADDNUM" --entry ADDNUM \
    --trace "$WORK/services-on.json" \
    --service binary-to-packed-r3 --service packed-to-zoned-r3 \
    --service-log "$WORK/service-log.jsonl" \
    >"$WORK/on.out" 2>"$WORK/on.err"
"$TRACECMP" "$WORK/services-off.json" "$WORK/services-on.json" >/dev/null
cmp "$REFERENCE/ADDNUM/trace-ADDNUM.json" "$WORK/services-on.json"
for handler in binary-to-packed-r3 packed-to-zoned-r3; do
    count=$(grep -Fc "\"handler\":\"$handler\"" \
        "$WORK/service-log.jsonl" || true)
    [ "$count" -eq 3 ] || {
        echo "service-dispatch: $handler logged $count calls, expected 3" >&2
        exit 1
    }
done
[ "$(wc -l <"$WORK/service-log.jsonl")" -eq 6 ]
grep -q '"superseded_rule":null' "$WORK/service-log.jsonl"
echo "service-dispatch-provisional-ADDNUM: PASS (trace/state match; 6 logged calls; no matching recording rule consumed)"

# --dspf / --dspf-ref CLI positive & negative validation (ART201)
if "$PPCRUN" --fixture "$REFERENCE/ART201" --entry PEP --dspf ART201D \
        >"$WORK/dspf-bad-eq.out" 2>"$WORK/dspf-bad-eq.err"; then
    echo "service-dispatch: --dspf without = unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'NAME=DDS' "$WORK/dspf-bad-eq.err"
if "$PPCRUN" --fixture "$REFERENCE/ART201" --entry PEP \
        --dspf ART201D="$WORK/missing.dds" \
        >"$WORK/dspf-missing.out" 2>"$WORK/dspf-missing.err"; then
    echo "service-dispatch: --dspf missing file unexpectedly succeeded" >&2
    exit 1
fi
CORPUS_ROOT=${IBMI_CORPUS_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)}
DSPF_DIR=$CORPUS_ROOT/c/tests/dspf
if "$PPCRUN" --fixture "$REFERENCE/ART201" --entry PEP \
        --dspf ART201D="$DSPF_DIR/ART201D.dspf.dds" \
        >"$WORK/dspf-noref.out" 2>"$WORK/dspf-noref.err"; then
    echo "service-dispatch: --dspf without --dspf-ref unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'REFFLD file ARTIPROV' "$WORK/dspf-noref.err"
if "$PPCRUN" --fixture "$REFERENCE/ART201" --entry PEP --no-recording \
        --dspf-ref "$DSPF_DIR" \
        --dspf ART201D="$DSPF_DIR/ART201D.dspf.dds" \
        --job-user ROBKRAUDY --service db-open+supersedes --service curruser+supersedes \
        --service-log "$WORK/art201-dspf.jsonl" \
        >"$WORK/art201-dspf.out" 2>"$WORK/art201-dspf.err"; then
    echo "service-dispatch: ART201 without ARTIPRO1 unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'no file ARTIPRO1' "$WORK/art201-dspf.err"
grep -q '"handler":"curruser"' "$WORK/art201-dspf.jsonl"
# --dspf-script positive & negative CLI validation
if "$PPCRUN" --fixture "$REFERENCE/ORD202" --entry PEP \
        --dspf-ref "$DSPF_DIR" --dspf ORD202D="$DSPF_DIR/ORD202D.DSPF.dds" \
        --dspf-script "" >"$WORK/script-empty.out" 2>"$WORK/script-empty.err"; then
    echo "service-dispatch: empty --dspf-script unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'empty --dspf-script' "$WORK/script-empty.err"
if "$PPCRUN" --fixture "$REFERENCE/ORD202" --entry PEP \
        --dspf-ref "$DSPF_DIR" --dspf ORD202D="$DSPF_DIR/ORD202D.DSPF.dds" \
        --dspf-script NOFILE="$DSPF_DIR/ord202-f3.script" \
        >"$WORK/script-badname.out" 2>"$WORK/script-badname.err"; then
    echo "service-dispatch: unknown NAME= --dspf-script unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'no display file NOFILE' "$WORK/script-badname.err"
if "$PPCRUN" --fixture "$REFERENCE/ORD202" --entry PEP \
        --dspf-ref "$DSPF_DIR" --dspf ORD202D="$DSPF_DIR/ORD202D.DSPF.dds" \
        --dspf-script "$WORK/missing.script" \
        >"$WORK/script-missing.out" 2>"$WORK/script-missing.err"; then
    echo "service-dispatch: missing --dspf-script file unexpectedly succeeded" >&2
    exit 1
fi
if "$PPCRUN" --fixture "$REFERENCE/ORD202" --entry PEP \
        --dspf-ref "$DSPF_DIR" --dspf ORD202D="$DSPF_DIR/ORD202D.DSPF.dds" \
        --dspf-script "$DSPF_DIR/ord202-f3.script" \
        --dspf-script ORD202D="$DSPF_DIR/ord202-f3.script" \
        >"$WORK/script-dup.out" 2>"$WORK/script-dup.err"; then
    echo "service-dispatch: duplicate --dspf-script unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'duplicate script' "$WORK/script-dup.err"
# --pep-arg / --srvpgm negative CLI validation
if "$PPCRUN" --fixture "$REFERENCE/ORD202" --entry PEP \
        --pep-arg 00001f >"$WORK/peparg-nosrv.out" 2>"$WORK/peparg-nosrv.err"; then
    echo "service-dispatch: --pep-arg without --srvpgm unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'requires --srvpgm' "$WORK/peparg-nosrv.err"
CORPUS_ROOT=${IBMI_CORPUS_DIR:-$REFERENCE/..}
if "$PPCRUN" --fixture "$REFERENCE/ART202" --entry PEP \
        --srvpgm "$CORPUS_ROOT/objects/mcontobi/FPROVIDER.obj" \
        --pep-arg zz >"$WORK/peparg-badhex.out" 2>"$WORK/peparg-badhex.err"; then
    echo "service-dispatch: invalid --pep-arg hex unexpectedly succeeded" >&2
    exit 1
fi
grep -q 'invalid --pep-arg hex' "$WORK/peparg-badhex.err"
if "$PPCRUN" --fixture "$REFERENCE/ART202" --entry PEP \
        --srvpgm "$WORK/no-such.obj" >"$WORK/srvpgm-missing.out" 2>"$WORK/srvpgm-missing.err"; then
    echo "service-dispatch: missing --srvpgm unexpectedly succeeded" >&2
    exit 1
fi
echo "service-dispatch-dspf-cli: PASS (--dspf/--dspf-ref/--dspf-script/--srvpgm CLI validation)"
