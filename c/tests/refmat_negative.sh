#!/bin/sh
# Negative and self-test gates for the C reference materializer (refmat).
#
# Every failure case starts from a valid materialized tree and an existing
# stamp, mutates one input or the environment, drives the real make target,
# and requires: a nonzero exit, the exact diagnostic, an untouched stamp and
# no leftover temporary file.  The success cases prove raw-file precedence,
# concatenated gzip members, the empty-packed special case, retry after a
# failure, and the failure-layer re-pinning needed to reach gzip errors.
#
# The four planted-child self-tests are a helper killed by SIGKILL (never
# SIGSEGV), a helper that prints sanitizer text and exits 0, a marker after
# 200,000 bytes of stderr (beyond the first read) and a marker split across
# two reads.
#
# POSIX sh + C only; no Python and no jq.
set -u

REFMAT=
EDITOR=
REFERENCE=
WORK=
TIMEOUT=240
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPO=$(CDPATH= cd -- "$ROOT/.." && pwd)

usage() {
    echo "usage: $0 --refmat FILE --editor FILE --reference DIR" \
         "--work DIR [--timeout SECONDS]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --refmat) REFMAT=$2; shift 2 ;;
        --editor) EDITOR=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$REFMAT" ] && [ -n "$EDITOR" ] && [ -n "$REFERENCE" ] \
    && [ -n "$WORK" ] || usage
[ -x "$REFMAT" ] || {
    echo "refmat-negative: FAIL: missing refmat $REFMAT" >&2
    exit 1
}
[ -x "$EDITOR" ] || {
    echo "refmat-negative: FAIL: missing manifest editor $EDITOR" >&2
    exit 1
}
[ -d "$REFERENCE/ADDNUM" ] || {
    echo "refmat-negative: FAIL: missing reference $REFERENCE" >&2
    exit 1
}
command -v gzip >/dev/null 2>&1 || {
    echo "refmat-negative: FAIL: gzip is required" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK"
BASE="$WORK/base"
mkdir -p "$BASE/ref/ADDNUM"
cp -a "$REFERENCE/ADDNUM/." "$BASE/ref/ADDNUM/"
printf '{"objects":[{"directory":"ADDNUM"}]}\n' >"$BASE/ref/INDEX.json"

cases=0
failures=0
CASE=
REF=
OUT=
STAMP=

new_case() {
    CASE="$WORK/$1"
    REF="$CASE/ref"
    OUT="$CASE/out"
    STAMP="$OUT/.reference-stamp"
    rm -rf "$CASE"
    mkdir -p "$CASE"
    cp -a "$BASE/ref" "$REF"
}

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

run_make() {
    timeout "$TIMEOUT" make -s -C "$ROOT" reference-raw \
        REFERENCE="$REF" REF_RAW="$OUT" REFMAT="$REFMAT"
}

run_refmat() {
    timeout "$TIMEOUT" "$@"
}

# Seed a successful tree and stamp for the cases that require one.
seed_out() {
    log="$CASE/initial.log"
    if ! run_make >"$log" 2>&1; then
        echo "refmat-negative: FAIL: initial materialization: $(tail -c 200 "$log")"
        failures=$((failures + 1))
        return 1
    fi
    [ -f "$STAMP" ] || {
        echo "refmat-negative: FAIL: initial run did not publish a stamp"
        failures=$((failures + 1))
        return 1
    }
    return 0
}

stamp_state() {
    stat -c '%y:%s' "$STAMP" 2>/dev/null
}

no_temporaries() {
    found=$(find "$OUT" -name '.refmat-tmp-*' -print 2>/dev/null | wc -l)
    if [ "$found" -ne 0 ]; then
        echo "refmat-negative: FAIL: $found temporary file(s) left in $OUT"
        return 1
    fi
    return 0
}

# fail_case LABEL NEEDLE COMMAND...: nonzero exit, exact message, stamp and
# temporaries checked separately by the caller helpers below.
fail_case() {
    label=$1
    needle=$2
    shift 2
    cases=$((cases + 1))
    log="$CASE/$label.log"
    before=$(stamp_state)
    "$@" >"$log" 2>&1
    rc=$?
    detail=""
    if [ "$rc" -eq 0 ]; then
        detail="command succeeded"
    elif [ "$rc" -eq 124 ]; then
        detail="timeout"
    elif ! grep -F -- "$needle" "$log" >/dev/null 2>&1; then
        detail="missing diagnostic '$needle'"
    elif sanitizer "$log"; then
        detail="sanitizer output"
    elif [ -n "$before" ] && [ "$before" != "$(stamp_state)" ]; then
        detail="stamp changed"
    elif ! no_temporaries; then
        detail="temporary file left"
    fi
    if [ -n "$detail" ]; then
        failures=$((failures + 1))
        echo "refmat-negative $label: FAIL: $detail"
        sed -n '1,4p' "$log" | sed 's/^/    /'
    else
        echo "refmat-negative $label: PASS"
    fi
}

ok_case() {
    label=$1
    shift
    cases=$((cases + 1))
    log="$CASE/$label.log"
    "$@" >"$log" 2>&1
    rc=$?
    if [ "$rc" -ne 0 ]; then
        failures=$((failures + 1))
        echo "refmat-negative $label: FAIL: exit $rc"
        sed -n '1,6p' "$log" | sed 's/^/    /'
    elif sanitizer "$log"; then
        failures=$((failures + 1))
        echo "refmat-negative $label: FAIL: sanitizer output"
    elif ! no_temporaries; then
        failures=$((failures + 1))
        echo "refmat-negative $label: FAIL: temporary file left"
    else
        echo "refmat-negative $label: PASS"
    fi
}

entry=entry-ADDNUM.json
packed=$REF/ADDNUM/$entry.gz

# ---- metadata and decoded checks ---------------------------------------
new_case packed-size
if seed_out; then
    packed=$REF/ADDNUM/$entry.gz
    size=$(wc -c <"$packed" | tr -d ' ')
    "$EDITOR" set-number "$REF/ADDNUM/manifest.json" "$entry" \
        packed_size "$((size + 1))"
    fail_case packed-size "$packed: packed size mismatch" run_make
fi

new_case packed-sha
if seed_out; then
    packed=$REF/ADDNUM/$entry.gz
    zero=0000000000000000000000000000000000000000000000000000000000000000
    "$EDITOR" set-string "$REF/ADDNUM/manifest.json" "$entry" \
        packed_sha256 "$zero"
    fail_case packed-sha "$packed: packed sha256 mismatch" run_make
fi

new_case decoded-size
if seed_out; then
    "$EDITOR" set-number "$REF/ADDNUM/manifest.json" "$entry" size 1
    fail_case decoded-size "$entry: decoded size mismatch" run_make
fi

new_case decoded-sha
if seed_out; then
    zero=0000000000000000000000000000000000000000000000000000000000000000
    "$EDITOR" set-string "$REF/ADDNUM/manifest.json" "$entry" \
        sha256 "$zero"
    fail_case decoded-sha "$entry: decoded sha256 mismatch" run_make
fi

# ---- missing files ------------------------------------------------------
new_case missing-packed
if seed_out; then
    packed=$REF/ADDNUM/$entry.gz
    rm -f "$packed"
    touch "$REF/ADDNUM/manifest.json"
    fail_case missing-packed "missing $packed" run_make
fi

new_case missing-manifest
if seed_out; then
    rm -f "$REF/ADDNUM/manifest.json"
    touch "$REF/INDEX.json"
    fail_case missing-manifest "$REF/ADDNUM/manifest.json: cannot open" \
        run_make
fi

# ---- gzip layer (packed metadata re-pinned so it is reached) -----------
new_case corrupt-gzip
if seed_out; then
    printf 'this is not a gzip stream\n' >"$REF/ADDNUM/$entry.gz"
    "$EDITOR" repin "$REF/ADDNUM/manifest.json" "$entry" \
        "$REF/ADDNUM/$entry.gz"
    fail_case corrupt-gzip "$REF/ADDNUM/$entry.gz: gzip failed: exit status 1" \
        run_make
fi

new_case truncated-gzip
if seed_out; then
    cp "$REF/ADDNUM/$entry.gz" "$CASE/original.gz"
    head -c 20 "$CASE/original.gz" >"$REF/ADDNUM/$entry.gz"
    "$EDITOR" repin "$REF/ADDNUM/manifest.json" "$entry" \
        "$REF/ADDNUM/$entry.gz"
    fail_case truncated-gzip "$REF/ADDNUM/$entry.gz: gzip failed: exit status 1" \
        run_make
fi

# ---- filesystem failures ------------------------------------------------
new_case unwritable-output
if seed_out; then
    chmod 0555 "$OUT"
    touch "$REF/ADDNUM/manifest.json"
    fail_case unwritable-output "cannot create temporary file" \
        run_make
    chmod 0755 "$OUT"
fi

new_case rename-failure
if seed_out; then
    rm -f "$OUT/ADDNUM/$entry"
    mkdir "$OUT/ADDNUM/$entry"
    fail_case rename-failure "cannot rename temporary file" \
        run_refmat "$REFMAT" --reference "$REF" --out "$OUT"
fi

# ---- gzip child failures and the two planted-child self-tests ----------
new_case missing-gzip
mkdir -p "$CASE/nogzip"
fail_case missing-gzip "gzip exec failed: No such file or directory" \
    run_refmat env PATH="$CASE/nogzip" \
        "$REFMAT" --reference "$REF" --out "$OUT"
[ -e "$STAMP" ] && {
    failures=$((failures + 1))
    echo "refmat-negative missing-gzip: FAIL: stamp was published"
}

new_case stalled-child
mkdir -p "$CASE/bin"
printf '#!/bin/sh\nsleep 30\n' >"$CASE/bin/gzip"
chmod +x "$CASE/bin/gzip"
started=$(date +%s)
fail_case stalled-child "gzip timed out" \
    run_refmat env PATH="$CASE/bin:$PATH" REFMAT_TIMEOUT=2 \
        "$REFMAT" --reference "$REF" --out "$OUT"
elapsed=$(( $(date +%s) - started ))
if [ "$elapsed" -gt 20 ]; then
    failures=$((failures + 1))
    echo "refmat-negative stalled-child: FAIL: deadline took ${elapsed}s"
fi

new_case killed-child
mkdir -p "$CASE/bin"
printf '#!/bin/sh\nkill -9 $$\n' >"$CASE/bin/gzip"
chmod +x "$CASE/bin/gzip"
fail_case killed-child "gzip killed by signal 9" \
    run_refmat env PATH="$CASE/bin:$PATH" \
        "$REFMAT" --reference "$REF" --out "$OUT"

new_case sanitizer-child
mkdir -p "$CASE/bin"
printf '#!/bin/sh\n/usr/bin/gzip -dc\necho "LeakSanitizer: planted test diagnostic" >&2\nexit 0\n' \
    >"$CASE/bin/gzip"
chmod +x "$CASE/bin/gzip"
fail_case sanitizer-child "gzip stderr reports a sanitizer failure" \
    run_refmat env PATH="$CASE/bin:$PATH" \
        "$REFMAT" --reference "$REF" --out "$OUT"

# The stderr scan must cover every byte, not only the first 4 KiB of a read.
new_case sanitizer-late
mkdir -p "$CASE/bin"
printf '#!/bin/sh\n/usr/bin/gzip -dc\nhead -c 200000 /dev/zero | tr "\\0" x >&2\necho "LeakSanitizer: planted late diagnostic" >&2\nexit 0\n' \
    >"$CASE/bin/gzip"
chmod +x "$CASE/bin/gzip"
fail_case sanitizer-late "gzip stderr reports a sanitizer failure" \
    run_refmat env PATH="$CASE/bin:$PATH" \
        "$REFMAT" --reference "$REF" --out "$OUT"

# A marker split across two reads must survive the carry boundary.
new_case sanitizer-split
mkdir -p "$CASE/bin"
cat >"$CASE/bin/gzip" <<'EOF'
#!/bin/sh
/usr/bin/gzip -dc
head -c 65530 /dev/zero | tr '\0' x >&2
printf 'LeakSan' >&2
sleep 1
printf 'itizer: planted split diagnostic\n' >&2
exit 0
EOF
chmod +x "$CASE/bin/gzip"
fail_case sanitizer-split "gzip stderr reports a sanitizer failure" \
    run_refmat env PATH="$CASE/bin:$PATH" \
        "$REFMAT" --reference "$REF" --out "$OUT"

# ---- success cases ------------------------------------------------------
new_case raw-precedence
cp "$REF/ADDNUM/$entry.gz" "$CASE/original.gz"
gzip -dc <"$CASE/original.gz" >"$REF/ADDNUM/$entry"
printf 'packed copy is deliberately corrupt\n' >"$REF/ADDNUM/$entry.gz"
ok_case raw-precedence run_make
if ! cmp -s "$REF/ADDNUM/$entry" "$OUT/ADDNUM/$entry"; then
    failures=$((failures + 1))
    echo "refmat-negative raw-precedence: FAIL: raw file was not preferred"
fi
[ -f "$STAMP" ] || {
    failures=$((failures + 1))
    echo "refmat-negative raw-precedence: FAIL: no stamp"
}

new_case concatenated-gzip
cp "$REF/ADDNUM/$entry.gz" "$CASE/original.gz"
gzip -dc <"$CASE/original.gz" >"$CASE/decoded"
total=$(wc -c <"$CASE/decoded" | tr -d ' ')
half=$((total / 2))
head -c "$half" "$CASE/decoded" | gzip -c >"$CASE/part1.gz"
tail -c "+$((half + 1))" "$CASE/decoded" | gzip -c >"$CASE/part2.gz"
cat "$CASE/part1.gz" "$CASE/part2.gz" >"$REF/ADDNUM/$entry.gz"
"$EDITOR" repin "$REF/ADDNUM/manifest.json" "$entry" \
    "$REF/ADDNUM/$entry.gz"
ok_case concatenated-gzip run_make
if ! cmp -s "$CASE/decoded" "$OUT/ADDNUM/$entry"; then
    failures=$((failures + 1))
    echo "refmat-negative concatenated-gzip: FAIL: members were not joined"
fi

new_case empty-gzip
: >"$REF/ADDNUM/empty.bin.gz"
"$EDITOR" append-empty "$REF/ADDNUM/manifest.json"
ok_case empty-gzip run_make
if [ ! -f "$OUT/ADDNUM/empty.bin" ] \
        || [ "$(wc -c <"$OUT/ADDNUM/empty.bin" | tr -d ' ')" -ne 0 ]; then
    failures=$((failures + 1))
    echo "refmat-negative empty-gzip: FAIL: empty decoded file is missing"
fi

new_case retry-after-failure
if seed_out; then
    cp "$REF/ADDNUM/$entry.gz" "$CASE/original.gz"
    rm -f "$REF/ADDNUM/$entry.gz"
    touch "$REF/ADDNUM/manifest.json"
    fail_case retry-first "missing $REF/ADDNUM/$entry.gz" \
        run_make
    cp "$CASE/original.gz" "$REF/ADDNUM/$entry.gz"
    touch "$REF/ADDNUM/manifest.json"
    ok_case retry-second run_make
    if ! gzip -dc <"$CASE/original.gz" \
            | cmp -s - "$OUT/ADDNUM/$entry"; then
        failures=$((failures + 1))
        echo "refmat-negative retry-second: FAIL: retry output differs"
    fi
fi

if [ "$failures" -ne 0 ]; then
    echo "refmat-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "refmat-negative: PASS ($cases cases)"
