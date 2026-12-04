#!/bin/sh
# Leak gate for task 93.
#
# Every C binary is run with -fsanitize=address and
# ASAN_OPTIONS=detect_leaks=1 on success paths and on error/negative paths.
# Negative cases exit nonzero by design, so the gate fails on any sanitizer
# text in stderr regardless of the exit status.  The object-negative harness
# is the C binary negative_obj; it runs the same ASan binaries and rejects
# sanitizer output itself.  The object-parser and beyond-EOF
# checks run C golden drivers, and the C image comparator and image suite are
# exercised on success, negative, malformed-input and planted-child-failure
# paths; all of them reject sanitizer output from their children.
#
# --self-test plants a leak in a scratch copy of ppcrun.c, links it against
# the ASan objects and requires the gate to reject it.
#
# POSIX sh + standard tools only; no new Python driver.

set -u

BUILD=
OBJ=
SETUP=
RECORDING=
ADDNUM=
LOG100=
ORD900=
SCV_ROOT=
CHECK_REFERENCE=
FAULT_TRACE=
STUB_KINDS_ROOT=
STUB_KINDS_BIN=
STUB_KINDS_BENCH_BIN=
REFERENCE=
GZ_CHILD_TEST=
TRACE_SETS=
TRACE_ALLOC_TEST=
BITSET_TEST=
BITSET_ALLOC_TEST=
BITSET_MMAP_TEST=
MACHINE_BITS_TEST=
STRUCTURED_ROOT=
STRUCTURED_BENCH_BIN=
RECBUF_ROOT=
RECBUF_BENCH_BIN=
SRVPGM_CALL=
BOUND_CALL=
BOUND_CALL_ALLOC=
SERVICE_ROOT=
SERVICE_DISPATCH_BIN=
ORD900_STORE_TEST=
WORK=
CC=cc
LINK_OBJS=
SELF_TEST=0
SELF_TEST_ONLY=0
ONLY=
ONLY_FILE=

usage() {
    echo "usage: $0 --build DIR --obj FILE --setup FILE --recording DIR" \
         "--reference DIR --work DIR [--addnum DIR] [--log100 DIR] [--ord900 DIR]" \
         "[--scv-root DIR] [--check-reference DIR] [--fault-trace FILE]" \
         "[--stub-kinds-root DIR] [--stub-kinds-bin FILE]" \
         "[--stub-kinds-bench FILE]" \
         "[--gz-child-test FILE]" \
         "[--trace-sets FILE] [--trace-alloc-test FILE]" \
         "[--bitset-test FILE] [--bitset-alloc-test FILE]" \
         "[--bitset-mmap-test FILE] [--machine-bits-test FILE]" \
         "[--structured-root DIR] [--structured-bench FILE]" \
         "[--recbuf-root DIR] [--recbuf-bench FILE]" \
         "[--srvpgm-call FILE] [--bound-call FILE] [--bound-call-alloc FILE]" \
         "[--service-root DIR]" \
         "[--service-dispatch FILE]" \
         "[--ord900-store-test FILE]" \
         "[--cc CC] [--link-objs OBJS] [--only LABEL] [--only-file FILE] [--self-test] [--self-test-only]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --build) BUILD=$2; shift 2 ;;
        --obj) OBJ=$2; shift 2 ;;
        --setup) SETUP=$2; shift 2 ;;
        --recording) RECORDING=$2; shift 2 ;;
        --addnum) ADDNUM=$2; shift 2 ;;
        --log100) LOG100=$2; shift 2 ;;
        --ord900) ORD900=$2; shift 2 ;;
        --scv-root) SCV_ROOT=$2; shift 2 ;;
        --check-reference) CHECK_REFERENCE=$2; shift 2 ;;
        --fault-trace) FAULT_TRACE=$2; shift 2 ;;
        --stub-kinds-root) STUB_KINDS_ROOT=$2; shift 2 ;;
        --stub-kinds-bin) STUB_KINDS_BIN=$2; shift 2 ;;
        --stub-kinds-bench) STUB_KINDS_BENCH_BIN=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --gz-child-test) GZ_CHILD_TEST=$2; shift 2 ;;
        --trace-sets) TRACE_SETS=$2; shift 2 ;;
        --trace-alloc-test) TRACE_ALLOC_TEST=$2; shift 2 ;;
        --bitset-test) BITSET_TEST=$2; shift 2 ;;
        --bitset-alloc-test) BITSET_ALLOC_TEST=$2; shift 2 ;;
        --bitset-mmap-test) BITSET_MMAP_TEST=$2; shift 2 ;;
        --machine-bits-test) MACHINE_BITS_TEST=$2; shift 2 ;;
        --structured-root) STRUCTURED_ROOT=$2; shift 2 ;;
        --structured-bench) STRUCTURED_BENCH_BIN=$2; shift 2 ;;
        --recbuf-root) RECBUF_ROOT=$2; shift 2 ;;
        --recbuf-bench) RECBUF_BENCH_BIN=$2; shift 2 ;;
        --srvpgm-call) SRVPGM_CALL=$2; shift 2 ;;
        --bound-call) BOUND_CALL=$2; shift 2 ;;
        --bound-call-alloc) BOUND_CALL_ALLOC=$2; shift 2 ;;
        --service-root) SERVICE_ROOT=$2; shift 2 ;;
        --service-dispatch) SERVICE_DISPATCH_BIN=$2; shift 2 ;;
        --ord900-store-test) ORD900_STORE_TEST=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --cc) CC=$2; shift 2 ;;
        --link-objs) LINK_OBJS=$2; shift 2 ;;
        --only) ONLY=$2; shift 2 ;;
        --only-file) ONLY_FILE=$2; shift 2 ;;
        --self-test) SELF_TEST=1; shift ;;
        --self-test-only) SELF_TEST=1; SELF_TEST_ONLY=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$BUILD" ] && [ -n "$OBJ" ] && [ -n "$SETUP" ] \
    && [ -n "$RECORDING" ] && [ -n "$REFERENCE" ] && [ -n "$WORK" ] || usage
ONLY_SET=
if [ -n "$ONLY_FILE" ]; then
    [ -r "$ONLY_FILE" ] || usage
    ONLY_SET=$(tr '\n' '|' < "$ONLY_FILE")
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPO=$(CDPATH= cd -- "$ROOT/.." && pwd)
rm -rf "$WORK"
mkdir -p "$WORK"
EXECUTED_FILE=$WORK/executed-labels.txt
: > "$EXECUTED_FILE"

P="$BUILD/ppcrun"
CMP="$BUILD/tracecmp"
DIS="$BUILD/ppcdis"
OD="$BUILD/objdump-json"
MK="$BUILD/mkimage"
T="$BUILD/ppcdec_test"
EC="$BUILD/exec_case"
AS="$BUILD/adapter_sets"
AF="$BUILD/obj_alloc_fail"
IAF="$BUILD/image_alloc_fail"
SH="$BUILD/sha256_test"
JT="$BUILD/json_test"
BL="$BUILD/bench_launch"
OG="$BUILD/obj_golden"
SC="$BUILD/stub_case"
SG="$BUILD/stub_golden"
OA="$BUILD/obj_audit"
IC="$BUILD/image_compare"
IS="$BUILD/image_suite"
DG="$BUILD/diff_golden"
GD="$BUILD/dis_golden"
BE="$BUILD/beyond_eof"
RC="$BUILD/run_child_test"
NO="$BUILD/negative_obj"
TS="$BUILD/trace_sets"
SR="$BUILD/suite_run"
RM="$BUILD/refmat"
SB="$BUILD/structured_rules_bench"
RB="$BUILD/record_buffers_bench"
FA="$BUILD/fixture_record_alloc"
RR="$BUILD/returns_reparse"
SCALL=${SRVPGM_CALL:-"$BUILD/srvpgm_call"}
BND=${BOUND_CALL:-"$BUILD/bound_call"}
BNDA=${BOUND_CALL_ALLOC:-"$BUILD/bound_call_alloc"}
SROOT=${SERVICE_ROOT:-"$REPO"}

for binary in "$P" "$CMP" "$DIS" "$OD" "$MK" "$T" "$EC" "$AS" "$AF" "$IAF" "$SH" \
        "$JT" "$BL" "$SC" "$SG" "$OA" "$IC" "$IS" "$BE" "$RC" "$OG" \
        "$DG" "$GD" "$NO" "$SR" "$RM" "$SB" "$RB" "$FA" "$RR" "$TS"; do
    if [ ! -x "$binary" ]; then
        echo "leakcheck: FAIL: missing binary $binary"
        exit 1
    fi
done
if [ -n "$GZ_CHILD_TEST" ] && [ ! -x "$GZ_CHILD_TEST" ]; then
    echo "leakcheck: FAIL: missing binary $GZ_CHILD_TEST"
    exit 1
fi
if [ -n "$TRACE_SETS" ] && [ ! -x "$TRACE_SETS" ]; then
    echo "leakcheck: FAIL: missing binary $TRACE_SETS"
    exit 1
fi
if [ -n "$TRACE_ALLOC_TEST" ] && [ ! -x "$TRACE_ALLOC_TEST" ]; then
    echo "leakcheck: FAIL: missing binary $TRACE_ALLOC_TEST"
    exit 1
fi
if [ -n "$BITSET_TEST" ] && [ ! -x "$BITSET_TEST" ]; then
    echo "leakcheck: FAIL: missing binary $BITSET_TEST"
    exit 1
fi
if [ -n "$BITSET_ALLOC_TEST" ] && [ ! -x "$BITSET_ALLOC_TEST" ]; then
    echo "leakcheck: FAIL: missing binary $BITSET_ALLOC_TEST"
    exit 1
fi
if [ -n "$BITSET_MMAP_TEST" ] && [ ! -x "$BITSET_MMAP_TEST" ]; then
    echo "leakcheck: FAIL: missing binary $BITSET_MMAP_TEST"
    exit 1
fi
if [ -n "$MACHINE_BITS_TEST" ] && [ ! -x "$MACHINE_BITS_TEST" ]; then
    echo "leakcheck: FAIL: missing binary $MACHINE_BITS_TEST"
    exit 1
fi
if [ -n "$SRVPGM_CALL" ] && [ ! -x "$SRVPGM_CALL" ]; then
    echo "leakcheck: FAIL: missing binary $SRVPGM_CALL"
    exit 1
fi
if [ -n "$BOUND_CALL" ] && [ ! -x "$BOUND_CALL" ]; then
    echo "leakcheck: FAIL: missing binary $BOUND_CALL"
    exit 1
fi
if [ -n "$BOUND_CALL_ALLOC" ] && [ ! -x "$BOUND_CALL_ALLOC" ]; then
    echo "leakcheck: FAIL: missing binary $BOUND_CALL_ALLOC"
    exit 1
fi
if [ -n "$SERVICE_DISPATCH_BIN" ] && [ ! -x "$SERVICE_DISPATCH_BIN" ]; then
    echo "leakcheck: FAIL: missing binary $SERVICE_DISPATCH_BIN"
    exit 1
fi
if [ -n "$ORD900_STORE_TEST" ] && [ ! -x "$ORD900_STORE_TEST" ]; then
    echo "leakcheck: FAIL: missing binary $ORD900_STORE_TEST"
    exit 1
fi

if command -v timeout >/dev/null 2>&1; then
    RUNNER="timeout 300"
else
    RUNNER=
fi

cases=0
failures=0

# A label is selected when --only is absent or names it exactly.  Every case,
# including the content/cleanup assertions, goes through this filter so an
# unrelated --only selection neither runs nor asserts another case's output.
want() {
    if [ -n "$ONLY_FILE" ]; then
        case "|$ONLY_SET|" in *"|$1|"*) return 0 ;; esac
        return 1
    fi
    [ -z "$ONLY" ] || [ "$ONLY" = "$1" ]
}

record_case() {
    printf '%s\n' "$1" >> "$EXECUTED_FILE"
    cases=$((cases + 1))
}

check() {
    label=$1
    expect=$2
    shift 2
    want "$label" || return 0
    record_case "$label"
    err="$WORK/$label.err"
    rm -f "$err"
    # shellcheck disable=SC2086
    $RUNNER env ASAN_OPTIONS=detect_leaks=1 "$@" >/dev/null 2>"$err"
    rc=$?
    if grep -q -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' "$err" 2>/dev/null; then
        failures=$((failures + 1))
        found=$(grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' "$err" | head -n 1 | cut -c1-100)
        echo "leakcheck $label: FAIL: sanitizer report ($found)"
    elif [ "$rc" -ne "$expect" ]; then
        failures=$((failures + 1))
        detail=$(head -c 160 "$err" 2>/dev/null | tr '\n' ' ')
        echo "leakcheck $label: FAIL: exit $rc, expected $expect: $detail"
    else
        echo "leakcheck $label: PASS"
    fi
}

# A child that exits 0 after printing sanitizer text must still be rejected.
# The driver reports the child's diagnostic back, so ignore exactly the
# planted lines when checking the driver itself for unexpected sanitizer
# output.
check_child_rejection() {
    label=$1
    expect=$2
    shift 2
    want "$label" || return 0
    record_case "$label"
    err="$WORK/$label.err"
    rm -f "$err"
    # shellcheck disable=SC2086
    $RUNNER env ASAN_OPTIONS=detect_leaks=1 "$@" >/dev/null 2>"$err"
    rc=$?
    if grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' "$err" 2>/dev/null \
        | grep -v -F 'LeakSanitizer: planted test diagnostic' \
        | grep -v -F 'AddressSanitizer: planted test diagnostic' \
        | grep -q .; then
        failures=$((failures + 1))
        found=$(grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' "$err" | head -n 1 | cut -c1-100)
        echo "leakcheck $label: FAIL: sanitizer report ($found)"
    elif [ "$rc" -ne "$expect" ]; then
        failures=$((failures + 1))
        detail=$(head -c 160 "$err" 2>/dev/null | tr '\n' ' ')
        echo "leakcheck $label: FAIL: exit $rc, expected $expect: $detail"
    elif ! grep -q 'sanitizer diagnostic' "$err"; then
        failures=$((failures + 1))
        echo "leakcheck $label: FAIL: the planted diagnostic was not reported"
    else
        echo "leakcheck $label: PASS"
    fi
}

# A labelled case whose command must exit with `expect` and leave `target`
# byte-identical to `source`.  It runs its own producer, so --only can select
# it without relying on another case's side effects.
check_capture() {
    label=$1
    expect=$2
    source=$3
    target=$4
    shift 4
    want "$label" || return 0
    record_case "$label"
    err="$WORK/$label.err"
    rm -f "$err"
    # shellcheck disable=SC2086
    $RUNNER env ASAN_OPTIONS=detect_leaks=1 "$@" >/dev/null 2>"$err"
    rc=$?
    if grep -q -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' "$err" 2>/dev/null; then
        failures=$((failures + 1))
        echo "leakcheck $label: FAIL: sanitizer report"
    elif [ "$rc" -ne "$expect" ]; then
        failures=$((failures + 1))
        detail=$(head -c 160 "$err" 2>/dev/null | tr '\n' ' ')
        echo "leakcheck $label: FAIL: exit $rc, expected $expect: $detail"
    elif ! cmp -s "$source" "$target"; then
        failures=$((failures + 1))
        echo "leakcheck $label: FAIL: decoded file differs"
    else
        echo "leakcheck $label: PASS"
    fi
}

# refmat rename failure plus the temporary-file assertion, both under the
# same filter.  It builds its own successful tree first, so --only works.
check_cleanup() {
    label=refmat-cleanup
    want "$label" || return 0
    record_case "$label"
    out="$WORK/refmat-cleanup"
    err="$WORK/$label.err"
    rm -rf "$out"
    rm -f "$err"
    # shellcheck disable=SC2086
    $RUNNER env ASAN_OPTIONS=detect_leaks=1 "$RM" --reference "$REFROOT" \
        --out "$out" >/dev/null 2>"$err"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        failures=$((failures + 1))
        echo "leakcheck $label: FAIL: setup run exit $rc"
    elif grep -q -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' "$err" 2>/dev/null; then
        failures=$((failures + 1))
        echo "leakcheck $label: FAIL: sanitizer report in setup run"
    else
        rm -f "$out/OBJ/data.bin"
        mkdir "$out/OBJ/data.bin"
        # shellcheck disable=SC2086
        $RUNNER env ASAN_OPTIONS=detect_leaks=1 "$RM" \
            --reference "$REFROOT" --out "$out" >/dev/null 2>"$err"
        rc=$?
        if [ "$rc" -ne 1 ]; then
            failures=$((failures + 1))
            echo "leakcheck $label: FAIL: rename run exit $rc, expected 1"
        elif grep -q -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' "$err" 2>/dev/null; then
            failures=$((failures + 1))
            echo "leakcheck $label: FAIL: sanitizer report in rename run"
        elif find "$out" -name '.refmat-tmp-*' | grep -q .; then
            failures=$((failures + 1))
            echo "leakcheck $label: FAIL: temporary file left"
        else
            echo "leakcheck $label: PASS"
        fi
    fi
}

# Copy one byte offset and flip its low bit (setup/plan tampering).
flip_byte() {
    source=$1
    target=$2
    offset=$3
    value=$(od -An -tu1 -j "$offset" -N1 "$source" | tr -d ' ')
    flipped=$(( (value ^ 1) & 255 ))
    cp "$source" "$target"
    printf "\\$(printf '%03o' "$flipped")" \
        | dd of="$target" bs=1 seek="$offset" conv=notrunc 2>/dev/null
}

run_self_test() {
    scratch="$WORK/leak-selftest"
    mkdir -p "$scratch"
    awk '
        inmain == 1 {
            print;
            print "    { void *volatile planted = malloc(4096); (void)planted; }";
            inmain = 0;
            next;
        }
        { print }
        /^int main\(int argc, char \*\*argv\)$/ { inmain = 1 }
    ' "$ROOT/src/ppcrun.c" > "$scratch/ppcrun-planted.c"
    # shellcheck disable=SC2086
    if ! $CC -Iinclude -D_POSIX_C_SOURCE=200809L -O1 -g -std=c11 \
            -fsanitize=address,undefined -fno-omit-frame-pointer \
            -o "$scratch/ppcrun-planted" "$scratch/ppcrun-planted.c" \
            $LINK_OBJS -fsanitize=address,undefined; then
        echo "leakcheck self-test: FAIL: scratch build failed"
        return 1
    fi
    err="$scratch/planted.err"
    # shellcheck disable=SC2086
    $RUNNER env ASAN_OPTIONS=detect_leaks=1 \
        "$scratch/ppcrun-planted" --fixture "$RECORDING" --entry PEP \
        >/dev/null 2>"$err"
    rc=$?
    if grep -q 'LeakSanitizer' "$err" 2>/dev/null; then
        echo "leakcheck self-test-planted-leak: PASS: gate rejected the" \
             "planted leak (exit $rc)"
        return 0
    fi
    echo "leakcheck self-test-planted-leak: FAIL: gate missed the" \
         "planted leak (exit $rc)"
    return 1
}

if [ "$SELF_TEST_ONLY" -eq 1 ]; then
    run_self_test || exit 1
    echo "leakcheck: PASS (self-test only)"
    exit 0
fi

# ---- success paths -------------------------------------------------------
for entry in PEP ADDART; do
    check "ppcrun-fixture-$entry" 0 "$P" --fixture "$RECORDING" \
        --entry "$entry" --trace "$WORK/trace-fixture-$entry.json"
    check "ppcrun-obj-$entry" 0 "$P" --obj "$OBJ" --setup "$SETUP" \
        --recording "$RECORDING" --entry "$entry" \
        --trace "$WORK/trace-obj-$entry.json"
    check "tracecmp-generated-$entry" 0 "$CMP" \
        "$RECORDING/trace-$entry.json" "$WORK/trace-obj-$entry.json"
done
check "ppcrun-print-opens" 0 "$P" --obj "$OBJ" --setup "$SETUP" \
    --recording "$RECORDING" --entry PEP --print-opens
check "ppcdis-success" 0 "$DIS" "$ROOT/tests/tiny.bin" --base 0x1000
check "objdump-success" 0 "$OD" "$OBJ"
check "dis-golden-all" 0 "$GD" --golden "$ROOT/tests/golden/dis" \
    --suite all
check "dis-golden-manifest-negative" 0 sh \
    "$ROOT/tests/dis_golden_manifest_negative.sh" --dis-golden "$GD" \
    --golden "$ROOT/tests/golden/dis" \
    --work "$WORK/dis-golden-manifest-negative" --timeout 240
printf '{"name":"leakcheck","mem_size":64,"pc":"0x10","word":"0x60000000"}\n' \
    > "$WORK/exec-case.json"
check "exec_case-success" 0 "$EC" "$WORK/exec-case.json"
check "adapter_sets" 0 "$AS"
check "sha-test" 0 "$SH"
check "json-test" 0 "$JT"

# ---- refmat: C reference materializer (task 111) -------------------------
# A tiny packed fixture exercises the success path and every failure path
# with LeakSanitizer enabled.  Refmat streams through gzip children; a child
# that prints sanitizer text and exits 0 is rejected by refmat itself.
REFROOT="$WORK/refmat-ref"
mkdir -p "$REFROOT/OBJ"
printf '{"objects":[{"directory":"OBJ"}]}\n' >"$REFROOT/INDEX.json"
printf 'refmat leak-check fixture\n' >"$WORK/refmat-data.bin"
GZIP=$(command -v gzip)
"$GZIP" -c "$WORK/refmat-data.bin" >"$REFROOT/OBJ/data.bin.gz"
ref_data_size=$(wc -c <"$WORK/refmat-data.bin" | tr -d ' ')
ref_data_sha=$(sha256sum "$WORK/refmat-data.bin" | cut -d' ' -f1)
ref_packed_size=$(wc -c <"$REFROOT/OBJ/data.bin.gz" | tr -d ' ')
ref_packed_sha=$(sha256sum "$REFROOT/OBJ/data.bin.gz" | cut -d' ' -f1)
write_refmat_manifest() {
    printf '{"files":[{"encoding":"gzip","name":"data.bin","packed":"data.bin.gz","packed_sha256":"%s","packed_size":%s,"sha256":"%s","size":%s}]}\n' \
        "$1" "$2" "$3" "$4" >"$REFROOT/OBJ/manifest.json"
}
write_refmat_manifest "$ref_packed_sha" "$ref_packed_size" \
    "$ref_data_sha" "$ref_data_size"
check "refmat-success" 0 "$RM" --reference "$REFROOT" \
    --out "$WORK/refmat-ok"
check_capture "refmat-content" 0 "$WORK/refmat-data.bin" \
    "$WORK/refmat-content/OBJ/data.bin" "$RM" --reference "$REFROOT" \
    --out "$WORK/refmat-content"
zero_sha=0000000000000000000000000000000000000000000000000000000000000000
write_refmat_manifest "$zero_sha" "$ref_packed_size" \
    "$ref_data_sha" "$ref_data_size"
check "refmat-packed-sha" 1 "$RM" --reference "$REFROOT" \
    --out "$WORK/refmat-packed-sha"
rm -f "$REFROOT/OBJ/data.bin.gz"
check "refmat-missing-packed" 1 "$RM" --reference "$REFROOT" \
    --out "$WORK/refmat-missing-packed"
printf 'not a gzip stream\n' >"$REFROOT/OBJ/data.bin.gz"
ref_packed_size=$(wc -c <"$REFROOT/OBJ/data.bin.gz" | tr -d ' ')
ref_packed_sha=$(sha256sum "$REFROOT/OBJ/data.bin.gz" | cut -d' ' -f1)
write_refmat_manifest "$ref_packed_sha" "$ref_packed_size" \
    "$ref_data_sha" "$ref_data_size"
check "refmat-corrupt-gzip" 1 "$RM" --reference "$REFROOT" \
    --out "$WORK/refmat-corrupt-gzip"
"$GZIP" -c "$WORK/refmat-data.bin" >"$REFROOT/OBJ/data.bin.gz"
ref_packed_size=$(wc -c <"$REFROOT/OBJ/data.bin.gz" | tr -d ' ')
ref_packed_sha=$(sha256sum "$REFROOT/OBJ/data.bin.gz" | cut -d' ' -f1)
write_refmat_manifest "$ref_packed_sha" "$ref_packed_size" \
    "$ref_data_sha" "$ref_data_size"
mkdir -p "$WORK/no-tools"
check "refmat-missing-gzip" 1 env PATH="$WORK/no-tools" "$RM" \
    --reference "$REFROOT" --out "$WORK/refmat-no-gzip"
mkdir -p "$WORK/refmat-fake"
printf '#!/bin/sh\nsleep 30\n' >"$WORK/refmat-fake/gzip"
chmod +x "$WORK/refmat-fake/gzip"
check "refmat-stalled-gzip" 1 env PATH="$WORK/refmat-fake:$PATH" \
    REFMAT_TIMEOUT=1 "$RM" --reference "$REFROOT" \
    --out "$WORK/refmat-stalled"
printf '#!/bin/sh\n%s -dc\necho "LeakSanitizer: planted test diagnostic" >&2\nexit 0\n' \
    "$GZIP" >"$WORK/refmat-fake/gzip"
chmod +x "$WORK/refmat-fake/gzip"
check "refmat-sanitizer-child" 1 env PATH="$WORK/refmat-fake:$PATH" "$RM" \
    --reference "$REFROOT" --out "$WORK/refmat-sanitizer"
check_cleanup
check "fixture-record-alloc" 0 "$FA"
check "returns-reparse" 0 "$RR"
if [ -n "$SRVPGM_CALL" ]; then
    check "srvpgm-call-suite" 0 "$SCALL" --suite --root "$SROOT"
    check "srvpgm-call-unknown-export" 2 "$SCALL" --root "$SROOT" \
        --export NO_SUCH_EXPORT
    check "srvpgm-call-wrong-count" 2 "$SCALL" --root "$SROOT" \
        --export ADD --argc 1
    check "srvpgm-call-wrong-size" 2 "$SCALL" --root "$SROOT" \
        --export ADD --size 8
fi
if [ -n "$BOUND_CALL" ]; then
    check "bound-call-suite" 0 "$BND" --suite --root "$SROOT"
fi
if [ -n "$BOUND_CALL_ALLOC" ]; then
    check "bound-call-allocation-failures" 0 "$BNDA" --suite --root "$SROOT"
fi
check "obj_alloc_fail" 0 "$AF" "$OBJ"
mkdir -p "$WORK/image-alloc-fail/ADDART" "$WORK/image-alloc-fail/ORD101"
check "image_alloc_fail-addart" 0 "$IAF" --obj "$OBJ" \
    --setup "$REPO/reference/ADDART/setup.json" \
    --out "$WORK/image-alloc-fail/ADDART"
check "image_alloc_fail-ord101" 0 "$IAF" \
    --obj "$REPO/objects/mcontobi/ORD101.obj" \
    --setup "$REPO/reference/ORD101/setup.json" \
    --out "$WORK/image-alloc-fail/ORD101"
# Every program builds both entries with its trusted setup digest and
# rejects a bad setup digest or an object its setup does not name.
mkdir -p "$WORK/image-truncated"
for name in ADDART ADDNUM LOG100 ORD900; do
    image_obj="$REPO/objects/mcontobi/$name.obj"
    image_setup="$REPO/reference/$name/setup.json"
    image_sha=$(cut -d' ' -f1 "$REPO/reference/$name/setup.sha256")
    mkdir -p "$WORK/image-$name"
    for entry in PEP "$name"; do
        check "mkimage-$name-$entry" 0 "$MK" --obj "$image_obj" \
            --setup "$image_setup" --setup-sha256 "$image_sha" \
            --entry "$entry" --out "$WORK/image-$name"
    done
    check "mkimage-$name-bad-digest" 1 "$MK" --obj "$image_obj" \
        --setup "$image_setup" --setup-sha256 "$zero_sha" --entry PEP \
        --out "$WORK/reject-$name-digest"
    other="$REPO/objects/mcontobi/ADDART.obj"
    [ "$name" = ADDART ] && other="$REPO/objects/mcontobi/ADDNUM.obj"
    check "mkimage-$name-wrong-object" 1 "$MK" --obj "$other" \
        --setup "$image_setup" --entry PEP \
        --out "$WORK/reject-$name-object"
done
# ---- image comparator: exact, projected, self-test, error paths ----------
check "image-compare-exact" 0 "$IC" --expected "$RECORDING" \
    --actual "$WORK/image-ADDART" --entries PEP,ADDART
check "image-compare-projected" 0 "$IC" --projected --expected "$ADDNUM" \
    --actual "$WORK/image-ADDNUM" --program ADDNUM --entries PEP,ADDNUM \
    --manifest "$ADDNUM/manifest.json"
check "image-compare-self-test" 0 "$IC" --self-test --root "$REPO" \
    --reference-raw "${ADDNUM%/*}" --work "$WORK/image-compare-self"
check "image-compare-no-diff" 1 "$IC" --expected "$RECORDING" \
    --actual "$WORK/image-ADDART" --entries PEP --expect-diff
check "image-compare-missing" 1 "$IC" --expected "$RECORDING" \
    --actual "$WORK/no-such-image" --entries PEP --expect-diff
mkdir -p "$WORK/image-bad"
cp "$WORK/image-ADDART/state-PEP.json" "$WORK/image-bad/"
cp "$WORK/image-ADDART/image-PEP.bin" "$WORK/image-bad/"
printf '{' > "$WORK/image-bad/image-PEP.json"
check "image-compare-bad-json" 1 "$IC" --expected "$RECORDING" \
    --actual "$WORK/image-bad" --entries PEP --expect-diff
mkdir -p "$WORK/image-diff"
cp "$WORK/image-ADDART/image-PEP.json" "$WORK/image-diff/"
cp "$WORK/image-ADDART/state-PEP.json" "$WORK/image-diff/"
flip_byte "$WORK/image-ADDART/image-PEP.bin" \
    "$WORK/image-diff/image-PEP.bin" 100
check "image-compare-expect-diff" 0 "$IC" --expected "$RECORDING" \
    --actual "$WORK/image-diff" --entries PEP --expect-diff
printf '{"files":[{"name":"no-such.bin","size":1,"sha256":"%s"}]}\n' \
    "$zero_sha" > "$WORK/bad-manifest.json"
check "image-compare-manifest-missing" 1 "$IC" --projected \
    --expected "$ADDNUM" --actual "$WORK/image-ADDNUM" --program ADDNUM \
    --entries PEP --manifest "$WORK/bad-manifest.json"
check "bench_launch-success" 0 "$BL" "$DIS" "$ROOT/tests/tiny.bin" \
    --base 0x1000
check "obj-audit" 0 "$OA" --ppcrun "$P" --obj "$OBJ" --setup "$SETUP" \
    --recording "$RECORDING" --cc "$CC" --openlog "$ROOT/tests/openlog.c" \
    --work "$WORK/obj-audit"
check "obj-audit-self-test" 0 "$OA" --self-test --ppcrun "$P" --obj "$OBJ" \
    --setup "$SETUP" --recording "$RECORDING" --cc "$CC" \
    --openlog "$ROOT/tests/openlog.c" --work "$WORK/obj-audit-self-test"
check "diff-delta-test" 0 "$DG" --delta-test
check "diff-golden" 0 "$DG" --exe "$EC" --limit 40 \
    --work "$WORK/diff-golden"
check "diff-branch-policy" 0 "$DG" --exe "$EC" --branch-policy \
    --work "$WORK/diff-branch"
check "diff-golden-missing" 1 env DIFF_REAL_EXE="$EC" \
    DIFF_FAKE_MODE=missing "$DG" --exe "$ROOT/tests/fake_diff_exe.sh" \
    --limit 3 --output-cap 100000 --work "$WORK/diff-golden-missing"
check "diff-golden-signal" 1 env DIFF_REAL_EXE="$EC" \
    DIFF_FAKE_MODE=signal "$DG" --exe "$ROOT/tests/fake_diff_exe.sh" \
    --limit 1 --work "$WORK/diff-golden-signal"
check "diff-golden-hang" 1 env DIFF_REAL_EXE="$EC" \
    DIFF_FAKE_MODE=hang "$DG" --exe "$ROOT/tests/fake_diff_exe.sh" \
    --limit 1 --timeout-ms 300 --work "$WORK/diff-golden-hang"

# ---- error and negative paths -------------------------------------------
check "ppcrun-no-args" 2 "$P"
# Entries are manifest-selected since task 91, so an unknown name is a
# fixture error (exit 1), not a command-line usage error.
check "ppcrun-bad-entry" 1 "$P" --fixture "$RECORDING" --entry NOPE
check "ppcrun-mode-conflict" 2 "$P" --fixture "$RECORDING" --obj "$OBJ" \
    --setup "$SETUP" --recording "$RECORDING" --entry PEP
check "ppcrun-missing-fixture" 1 "$P" --fixture "$WORK/no-such-dir" \
    --entry PEP
check "ppcrun-missing-obj" 1 "$P" --obj "$WORK/no-such.obj" \
    --setup "$SETUP" --recording "$RECORDING" --entry PEP

size=$(wc -c < "$OBJ")
dd if="$OBJ" of="$WORK/ADDART-truncated.obj" bs=1 \
    count=$((size / 2)) 2>/dev/null
check "ppcrun-truncated-obj" 1 "$P" --obj "$WORK/ADDART-truncated.obj" \
    --setup "$SETUP" --recording "$RECORDING" --entry PEP

flip_byte "$SETUP" "$WORK/setup-mutated.json" 100
check "ppcrun-mutated-setup" 1 "$P" --obj "$OBJ" \
    --setup "$WORK/setup-mutated.json" --recording "$RECORDING" --entry PEP

cp -R "$RECORDING" "$WORK/recording-tampered"
flip_byte "$WORK/recording-tampered/entry-PEP.json" \
    "$WORK/recording-tampered/entry-PEP.json.tmp" 50
mv "$WORK/recording-tampered/entry-PEP.json.tmp" \
    "$WORK/recording-tampered/entry-PEP.json"
check "ppcrun-tampered-plan" 1 "$P" --obj "$OBJ" --setup "$SETUP" \
    --recording "$WORK/recording-tampered" --entry PEP

check "tracecmp-mismatch" 1 "$CMP" "$RECORDING/trace-PEP.json" \
    "$RECORDING/trace-ADDART.json"
check "tracecmp-missing" 2 "$CMP" "$WORK/no-such.json" \
    "$RECORDING/trace-PEP.json"
check "ppcdis-missing" 1 "$DIS" "$WORK/no-such.bin"
check "objdump-missing" 1 "$OD" "$WORK/no-such.obj"
check "ppcdec_test-malformed" 0 "$T" --expect-reject \
    "$ROOT/tests/malformed/truncated.bin"
printf '{' > "$WORK/bad.json"
check "exec_case-bad-json" 2 "$EC" "$WORK/bad.json"
check "mkimage-truncated" 1 "$MK" --obj "$WORK/ADDART-truncated.obj" \
    --setup "$SETUP" --entry PEP --out "$WORK/image-truncated"
check "bench_launch-missing" 127 "$BL" "$WORK/no-such-program"
check "run-child-test" 0 "$RC"
if [ -n "$GZ_CHILD_TEST" ]; then
    check "gz-child-test" 0 "$GZ_CHILD_TEST"
fi

# ---- ADDNUM 1.1 fixture --------------------------------------------------
# Both entries traced and untraced: the untraced runs end right after the
# DSPLY call, so machine destruction owns (and must free) its text.
if [ -n "$ADDNUM" ]; then
    for entry in PEP ADDNUM; do
        check "ppcrun-addnum-$entry" 0 "$P" --fixture "$ADDNUM" \
            --entry "$entry" --trace "$WORK/trace-addnum-$entry.json"
        check "ppcrun-addnum-untraced-$entry" 0 "$P" \
            --fixture "$ADDNUM" --entry "$entry"
        check "tracecmp-addnum-$entry" 0 "$CMP" \
            "$ADDNUM/trace-$entry.json" "$WORK/trace-addnum-$entry.json"
    done
    check "ppcrun-addnum-bad-entry" 1 "$P" --fixture "$ADDNUM" \
        --entry NOPE
    cp -R "$ADDNUM" "$WORK/addnum-tampered"
    flip_byte "$WORK/addnum-tampered/image-PEP.bin" \
        "$WORK/addnum-tampered/image-PEP.bin.tmp" 100
    mv "$WORK/addnum-tampered/image-PEP.bin.tmp" \
        "$WORK/addnum-tampered/image-PEP.bin"
    check "ppcrun-addnum-tampered" 1 "$P" \
        --fixture "$WORK/addnum-tampered" --entry PEP
    # Frozen DSPLY cleanup cases and all other stub cases run in one
    # process; the call text stays owned by the machine and LSan at exit
    # fails the gate if production destruction misses it.
    check "stub-golden-stub" 0 "$SG" --golden "$ROOT/tests/golden/stub" \
        --work "$WORK/stub-golden" --suite stub
    check "stub-golden-recording" 0 "$SG" \
        --golden "$ROOT/tests/golden/stub" \
        --work "$WORK/stub-golden-recording" --suite recording
    check "stub-golden-reject" 0 "$SG" --golden "$ROOT/tests/golden/stub" \
        --work "$WORK/stub-golden-reject" --suite recording --select reject
    # The wrapper owns the suite's own stderr: a status-0 sanitizer report
    # must fail, and the clean path must be leak-free for both processes.
    check "stub-suite-stub" 0 "$SR" --label leak-stub \
        -- "$SG" --golden "$ROOT/tests/golden/stub" \
        --work "$WORK/stub-suite" --suite stub
    check_child_rejection "stub-suite-sanitizer" 1 "$SR" --label planted \
        -- sh "$ROOT/tests/fake_stub_suite.sh" sanitizer-stderr
fi

# ---- converted image suite ----------------------------------------------
check "image-suite-negative" 0 "$IS" image-negative --mkimage "$MK" \
    --comparator "$IC" --obj "$OBJ" --setup "$SETUP" \
    --expected "$RECORDING" --work "$WORK/image-negative"
check "image-suite-negative-all" 0 "$IS" image-negative-all \
    --mkimage "$MK" --comparator "$IC" --root "$REPO" \
    --reference-raw "${ADDNUM%/*}" --work "$WORK/image-negative-all"
check "image-suite-usage" 2 "$IS"
check "image-suite-missing-comparator" 1 "$IS" image-all --mkimage "$MK" \
    --comparator "$WORK/no-such-comparator" --root "$REPO" \
    --reference-raw "${ADDNUM%/*}" --out "$WORK/image-suite-missing"
# Exit-0 sanitizer text from either child kind, and SIGKILL substitutes
# (never SIGSEGV), must all fail the suite with status 1.
check_child_rejection "image-suite-mkimage-sanitizer" 1 "$IS" image-all \
    --mkimage "$ROOT/tests/fake_mkimage_sanitizer.sh" --comparator "$IC" \
    --root "$REPO" --reference-raw "${ADDNUM%/*}" \
    --out "$WORK/image-suite-mkimage-sanitizer"
check_child_rejection "image-suite-comparator-sanitizer" 1 "$IS" image-all \
    --mkimage "$MK" --comparator "$ROOT/tests/fake_comparator_sanitizer.sh" \
    --root "$REPO" --reference-raw "${ADDNUM%/*}" \
    --out "$WORK/image-suite-comparator-sanitizer"
check "image-suite-mkimage-signal" 1 env FAKE_CHILD_MODE=kill "$IS" image-all \
    --mkimage "$ROOT/tests/fake_mkimage_sanitizer.sh" --comparator "$IC" \
    --root "$REPO" --reference-raw "${ADDNUM%/*}" \
    --out "$WORK/image-suite-mkimage-signal"
check "image-suite-comparator-signal" 1 env FAKE_CHILD_MODE=kill "$IS" \
    image-all --mkimage "$MK" \
    --comparator "$ROOT/tests/fake_comparator_sanitizer.sh" --root "$REPO" \
    --reference-raw "${ADDNUM%/*}" \
    --out "$WORK/image-suite-comparator-signal"

# ---- comparator malformed-input negatives -------------------------------
# Both documents can be byte-identical and still malformed: exact mode must
# parse before its byte shortcut, and projected shape errors are integrity
# failures, not --expect-diff successes.
mkdir -p "$WORK/image-malformed/expected" "$WORK/image-malformed/actual"
printf '{"schema_version":' > "$WORK/image-malformed/expected/image-PEP.json"
cp "$WORK/image-malformed/expected/image-PEP.json" \
    "$WORK/image-malformed/actual/image-PEP.json"
cp "$RECORDING/state-PEP.json" "$WORK/image-malformed/expected/"
cp "$RECORDING/image-PEP.bin" "$WORK/image-malformed/expected/"
cp "$WORK/image-malformed/expected/state-PEP.json" \
    "$WORK/image-malformed/expected/image-PEP.bin" \
    "$WORK/image-malformed/actual/"
check "image-compare-identical-malformed" 1 "$IC" \
    --expected "$WORK/image-malformed/expected" \
    --actual "$WORK/image-malformed/actual" --entries PEP --expect-diff
mkdir -p "$WORK/image-shape/expected" "$WORK/image-shape/actual"
cp "$WORK/image-ADDNUM/image-PEP.json" \
    "$WORK/image-ADDNUM/state-PEP.json" "$WORK/image-ADDNUM/image-PEP.bin" \
    "$WORK/image-shape/expected/"
cp "$WORK/image-shape/expected/image-PEP.json" \
    "$WORK/image-shape/expected/state-PEP.json" \
    "$WORK/image-shape/expected/image-PEP.bin" \
    "$WORK/image-shape/actual/"
check "image-compare-projected-shape" 1 "$IC" --projected --program ADDNUM \
    --expected "$WORK/image-shape/expected" \
    --actual "$WORK/image-shape/actual" --entries PEP --expect-diff
# ---- LOG100 1.1 recording-call/SCV rules --------------------------------
# Success paths traced and untraced, then the whole negative driver under
# ASan; the driver itself rejects sanitizer text from every invocation.
if [ -n "$LOG100" ]; then
    for entry in PEP LOG100; do
        check "ppcrun-log100-$entry" 0 "$P" --fixture "$LOG100" \
            --entry "$entry" --trace "$WORK/trace-log100-$entry.json"
        check "ppcrun-log100-untraced-$entry" 0 "$P" \
            --fixture "$LOG100" --entry "$entry"
        check "tracecmp-log100-$entry" 0 "$CMP" \
            "$LOG100/trace-$entry.json" "$WORK/trace-log100-$entry.json"
    done
    check "ppcrun-log100-bad-entry" 1 "$P" --fixture "$LOG100" \
        --entry NOPE
    cp -R "$LOG100" "$WORK/log100-tampered"
    flip_byte "$WORK/log100-tampered/image-PEP.bin" \
        "$WORK/log100-tampered/image-PEP.bin.tmp" 100
    mv "$WORK/log100-tampered/image-PEP.bin.tmp" \
        "$WORK/log100-tampered/image-PEP.bin"
    check "ppcrun-log100-tampered" 1 "$P" \
        --fixture "$WORK/log100-tampered" --entry PEP
    check "log100-negative" 0 sh "$ROOT/tests/log100_negative.sh" \
        --ppcrun "$P" --tracecmp "$CMP" --reference "$LOG100" \
        --work "$WORK/log100-negative" --timeout 240
fi

# ---- ORD900 opaque-mi-scv and recording rules ---------------------------
# Success paths traced and untraced, then the unit cases and the whole
# fixture negative driver under ASan.  The driver rejects sanitizer text
# from every invocation, including the frozen handler units.
if [ -n "$SCV_ROOT" ] && [ -n "$FAULT_TRACE" ]; then
    for program in ORD100C ORD100C2 ORD500C; do
        for entry in PEP "$program"; do
            check "ppcrun-scv-$program-$entry" 1 "$P" \
                --fixture "$SCV_ROOT/$program" --entry "$entry" \
                --trace "$WORK/trace-scv-$program-$entry.json"
            check "ppcrun-scv-untraced-$program-$entry" 1 "$P" \
                --fixture "$SCV_ROOT/$program" --entry "$entry"
            check "tracecmp-scv-$program-$entry" 0 "$CMP" \
                "$SCV_ROOT/$program/trace-$entry.json" \
                "$WORK/trace-scv-$program-$entry.json"
        done
    done
    mkdir -p "$WORK/fault-trace"
    for golden in "$ROOT/tests/golden/fault-trace"/*.json; do
        case_name=$(basename "$golden" .json)
        check "fault-trace-$case_name" 0 "$FAULT_TRACE" "$case_name" \
            "$WORK/fault-trace/$case_name.json"
        check "fault-trace-cmp-$case_name" 0 "$CMP" "$golden" \
            "$WORK/fault-trace/$case_name.json"
    done
    if [ -n "$CHECK_REFERENCE" ]; then
        check "scv-boundary-negative" 0 sh \
            "$ROOT/tests/scv_boundary_negative.sh" --ppcrun "$P" \
            --tracecmp "$CMP" --trace-fault "$FAULT_TRACE" \
            --scv-root "$SCV_ROOT" --check-reference "$CHECK_REFERENCE" \
            --golden "$ROOT/tests/golden/fault-trace" \
            --work "$WORK/scv-boundary-negative" --timeout 240
    fi
fi

if [ -n "$STUB_KINDS_ROOT" ] && [ -n "$STUB_KINDS_BIN" ]; then
    for spec in \
        "ART801 PEP" "ART801 main" "COU200 PEP" "OPM PEP" \
        "ART202 PEP" "ART202 ART202" "ORD201 PEP" "ORD201 ORD201"; do
        set -- $spec
        check "ppcrun-stubk-$1-$2" 1 "$P" \
            --fixture "$STUB_KINDS_ROOT/$1" --entry "$2" \
            --trace "$WORK/trace-stubk-$1-$2.json"
        check "ppcrun-stubk-untraced-$1-$2" 1 "$P" \
            --fixture "$STUB_KINDS_ROOT/$1" --entry "$2"
        check "tracecmp-stubk-$1-$2" 0 "$CMP" \
            "$STUB_KINDS_ROOT/$1/trace-$2.json" \
            "$WORK/trace-stubk-$1-$2.json"
    done
    check "stub-kinds-negative" 0 sh \
        "$ROOT/tests/stub_kinds_negative.sh" --ppcrun "$P" \
        --tracecmp "$CMP" --stub-kinds "$STUB_KINDS_BIN" \
        --reference-root "$STUB_KINDS_ROOT" \
        --work "$WORK/stub-kinds-negative" --timeout 240
    if [ -n "$STUB_KINDS_BENCH_BIN" ]; then
        check "stub-kinds-handler-opaque" 0 "$STUB_KINDS_BENCH_BIN" \
            opaque-file-call
        check "stub-kinds-handler-boundary-helper" 0 \
            "$STUB_KINDS_BENCH_BIN" boundary-helper
        check "stub-kinds-handler-boundary" 0 "$STUB_KINDS_BENCH_BIN" \
            boundary
    fi
fi

# ---- task 112: focused set-delta units under ASan/LSan ----------------
# The same exact inventory as `make trace-sets`, with the frozen bytes from
# the pre-task-112 writer; every case also runs its free/retry paths.
if [ -n "$TRACE_SETS" ]; then
    mkdir -p "$WORK/trace-sets"
    for case_name in $("$TRACE_SETS" --list); do
        check "trace-sets-$case_name" 0 "$TRACE_SETS" "$case_name" \
            "$WORK/trace-sets/$case_name.json"
        check "trace-sets-cmp-$case_name" 0 "$CMP" \
            "$ROOT/tests/golden/trace-sets/$case_name.json" \
            "$WORK/trace-sets/$case_name.json"
    done
fi

# Every trace allocation index fails once in a child; each child must exit
# through the OOM path with no leak/sanitizer text and no output file.
if [ -n "$TRACE_ALLOC_TEST" ]; then
    check "trace-alloc-test" 0 "$TRACE_ALLOC_TEST"
fi
if [ -n "$BITSET_TEST" ]; then
    check "bitset-test" 0 "$BITSET_TEST"
fi
if [ -n "$BITSET_ALLOC_TEST" ]; then
    check "bitset-alloc-test" 0 "$BITSET_ALLOC_TEST"
fi
if [ -n "$BITSET_MMAP_TEST" ]; then
    check "bitset-mmap-test" 0 "$BITSET_MMAP_TEST"
fi
if [ -n "$MACHINE_BITS_TEST" ]; then
    check "machine-bits-test" 0 "$MACHINE_BITS_TEST"
fi
if [ -n "$SERVICE_DISPATCH_BIN" ]; then
    check "service-dispatch-success" 0 "$SERVICE_DISPATCH_BIN"
    check "service-dispatch-realloc-failure" 0 "$SERVICE_DISPATCH_BIN" \
        --realloc-failure
    if [ -n "$ADDNUM" ]; then
        check "service-dispatch-cli-success" 0 "$P" --fixture "$ADDNUM" \
            --entry ADDNUM --service binary-to-packed-r3 \
            --service packed-to-zoned-r3 \
            --service-log "$WORK/service-dispatch.jsonl"
        check "service-dispatch-cli-unknown-name" 1 "$P" \
            --fixture "$ADDNUM" --entry ADDNUM --service not-a-service \
            --service-log "$WORK/service-dispatch-unknown.jsonl"
        check "service-dispatch-cli-wrong-descriptor" 1 "$P" \
            --fixture "$ADDNUM" --entry ADDNUM \
            --service binary-to-packed-r3@pointer-r3-v1 \
            --service-log "$WORK/service-dispatch-wrong.jsonl"
        if [ -e /dev/full ]; then
            check "service-dispatch-log-flush-failure" 1 "$P" \
                --fixture "$ADDNUM" --entry ADDNUM \
                --service binary-to-packed-r3 --service packed-to-zoned-r3 \
                --service-log /dev/full
        fi
    fi
fi

# The record-store and data-area services and their job-state cleanup.  The
# unit test also drives the case-D format stop; the ppcrun rows cover the
# job-argument error path under the same LSan gate.
if [ -n "$ORD900_STORE_TEST" ]; then
    check "ord900-store-test" 0 "$ORD900_STORE_TEST"
fi
if [ -n "$ORD900" ]; then
    check "ppcrun-jobargs-empty-value" 1 "$P" --fixture "$ORD900" \
        --entry PEP --data-area "LASTORDNO=PACKED:6:0:" \
        --service-log "$WORK/jobargs-empty-value.log"
    check "ppcrun-jobargs-empty-digits" 1 "$P" --fixture "$ORD900" \
        --entry PEP --data-area "LASTORDNO=PACKED::0:1" \
        --service-log "$WORK/jobargs-empty-digits.log"
fi

if [ -n "$STRUCTURED_ROOT" ]; then
    for spec in \
        "ART201 PEP" "ART201 ART201" "ORD100 PEP" "ORD100 ORD100"; do
        set -- $spec
        check "ppcrun-struct-$1-$2" 1 "$P" \
            --fixture "$STRUCTURED_ROOT/$1" --entry "$2" \
            --trace "$WORK/trace-struct-$1-$2.json"
        check "ppcrun-struct-untraced-$1-$2" 1 "$P" \
            --fixture "$STRUCTURED_ROOT/$1" --entry "$2"
        check "tracecmp-struct-$1-$2" 0 "$CMP" \
            "$STRUCTURED_ROOT/$1/trace-$2.json" \
            "$WORK/trace-struct-$1-$2.json"
    done
    check "structured-rules-negative" 0 sh \
        "$ROOT/tests/structured_rules_negative.sh" --ppcrun "$P" \
        --tracecmp "$CMP" --reference-root "$STRUCTURED_ROOT" \
        --work "$WORK/structured-rules-negative" --timeout 240
    if [ -n "$STRUCTURED_BENCH_BIN" ]; then
        for scenario in returns-buffer returns-register call-site; do
            check "structured-rules-handler-$scenario" 0 \
                "$STRUCTURED_BENCH_BIN" "$scenario"
        done
    fi
fi

if [ -n "$RECBUF_ROOT" ]; then
    for spec in \
        "ORD101 PEP" "ORD101 ORD101" "ORD202 PEP" "ORD202 ORD202"; do
        set -- $spec
        check "ppcrun-recbuf-$1-$2" 1 "$P" \
            --fixture "$RECBUF_ROOT/$1" --entry "$2" \
            --trace "$WORK/trace-recbuf-$1-$2.json"
        check "ppcrun-recbuf-untraced-$1-$2" 1 "$P" \
            --fixture "$RECBUF_ROOT/$1" --entry "$2"
        check "tracecmp-recbuf-$1-$2" 0 "$CMP" \
            "$RECBUF_ROOT/$1/trace-$2.json" \
            "$WORK/trace-recbuf-$1-$2.json"
    done
    check "record-buffers-negative" 0 sh \
        "$ROOT/tests/record_buffers_negative.sh" --ppcrun "$P" \
        --tracecmp "$CMP" --reference-root "$RECBUF_ROOT" \
        --work "$WORK/record-buffers-negative" --timeout 240
    if [ -n "$RECBUF_BENCH_BIN" ]; then
        for scenario in open fill-payload fill-parts; do
            check "record-buffers-handler-$scenario" 0 \
                "$RECBUF_BENCH_BIN" "$scenario"
        done
    fi
fi

if [ -n "$ORD900" ]; then
    for entry in PEP ORD900; do
        check "ppcrun-ord900-$entry" 0 "$P" --fixture "$ORD900" \
            --entry "$entry" --trace "$WORK/trace-ord900-$entry.json"
        check "ppcrun-ord900-untraced-$entry" 0 "$P" \
            --fixture "$ORD900" --entry "$entry"
        check "tracecmp-ord900-$entry" 0 "$CMP" \
            "$ORD900/trace-$entry.json" "$WORK/trace-ord900-$entry.json"
    done
    check "ppcrun-ord900-bad-entry" 1 "$P" --fixture "$ORD900" \
        --entry NOPE
    cp -R "$ORD900" "$WORK/ord900-tampered"
    flip_byte "$WORK/ord900-tampered/image-PEP.bin" \
        "$WORK/ord900-tampered/image-PEP.bin.tmp" 100
    mv "$WORK/ord900-tampered/image-PEP.bin.tmp" \
        "$WORK/ord900-tampered/image-PEP.bin"
    check "ppcrun-ord900-tampered" 1 "$P" \
        --fixture "$WORK/ord900-tampered" --entry PEP
    check "ord900-negative" 0 sh "$ROOT/tests/ord900_negative.sh" \
        --ppcrun "$P" --tracecmp "$CMP" --stub-case "$SC" \
        --reference "$ORD900" --work "$WORK/ord900-negative" \
        --timeout 240
fi

# ---- decoder goldens: integrity, decompression and publication ----------
golden="$ROOT/tests/golden/dis"
golden_work="$WORK/golden"
mkdir -p "$golden_work/missing" "$golden_work/badsha" "$golden_work/truncated"
mkdir -p "$golden_work/partial" "$golden_work/fakebin"
for dir in missing badsha truncated partial; do
    cp "$golden/MANIFEST" "$golden/objects.sha256" \
        "$golden_work/$dir/"
    cp "$golden/vectors.ppcg.gz" "$golden_work/$dir/"
done
rm "$golden_work/missing/vectors.ppcg.gz"
flip_byte "$golden/vectors.ppcg.gz" "$golden_work/badsha/vectors.ppcg.gz" 64
truncate -s 400000 "$golden_work/truncated/vectors.ppcg.gz"
size=$(wc -c < "$golden_work/truncated/vectors.ppcg.gz" | tr -d ' ')
sha=$(sha256sum "$golden_work/truncated/vectors.ppcg.gz" | cut -d' ' -f1)
sed "/^suite vectors /s/packed-size=[0-9]* packed-sha256=[0-9a-f]*/packed-size=$size packed-sha256=$sha/" \
    "$golden_work/truncated/MANIFEST" > "$golden_work/truncated/MANIFEST.new"
mv "$golden_work/truncated/MANIFEST.new" "$golden_work/truncated/MANIFEST"
gzip -dc "$golden/vectors.ppcg.gz" | head -c 1000 | gzip -9 -c \
    > "$golden_work/partial/vectors.ppcg.gz"
size=$(wc -c < "$golden_work/partial/vectors.ppcg.gz" | tr -d ' ')
sha=$(sha256sum "$golden_work/partial/vectors.ppcg.gz" | cut -d' ' -f1)
sed "/^suite vectors /s/packed-size=[0-9]* packed-sha256=[0-9a-f]*/packed-size=$size packed-sha256=$sha/" \
    "$golden_work/partial/MANIFEST" > "$golden_work/partial/MANIFEST.new"
mv "$golden_work/partial/MANIFEST.new" "$golden_work/partial/MANIFEST"
check "dis-golden-missing-packed" 1 "$GD" --golden "$golden_work/missing" \
    --suite vectors
check "dis-golden-bad-packed-sha" 1 "$GD" --golden "$golden_work/badsha" \
    --suite vectors
check "dis-golden-truncated-packed" 1 "$GD" \
    --golden "$golden_work/truncated" --suite vectors
check "dis-golden-partial-stream" 1 "$GD" \
    --golden "$golden_work/partial" --suite vectors
printf 'not a directory\n' > "$WORK/not-a-directory"
check "dis-golden-publish-not-dir" 1 "$GD" --golden "$golden" \
    --suite vectors --materialize "$WORK/not-a-directory"
mkdir -p "$WORK/publish-target/vectors.bin"
check "dis-golden-publish-target-dir" 1 "$GD" --golden "$golden" \
    --suite vectors --materialize "$WORK/publish-target"
if want "dis-golden-publish-target-dir"; then
    if [ -n "$(find "$WORK/publish-target" -maxdepth 1 -name '.dis-golden-*' -print -quit)" ]; then
        failures=$((failures + 1))
        echo "leakcheck dis-golden-publish-target-dir: FAIL: temporary remains"
    fi
fi
cat > "$golden_work/fakebin/gzip" <<'EOF'
#!/bin/sh
kill -9 $$
EOF
chmod +x "$golden_work/fakebin/gzip"
check "dis-golden-gzip-sigkill" 1 env PATH="$golden_work/fakebin:$PATH" \
    "$GD" --golden "$golden" --suite vectors
if want "dis-golden-gzip-sigkill"; then
    if ! grep -q "killed by signal 9" "$WORK/dis-golden-gzip-sigkill.err"; then
        failures=$((failures + 1))
        echo "leakcheck dis-golden-gzip-sigkill: FAIL: not reported as a signal"
    fi
fi
cat > "$golden_work/fakebin/gzip" <<'EOF'
#!/bin/sh
printf 'LeakSanitizer: planted test diagnostic\n' >&2
exit 0
EOF
chmod +x "$golden_work/fakebin/gzip"
check "dis-golden-gzip-sanitizer" 1 env PATH="$golden_work/fakebin:$PATH" \
    "$GD" --golden "$golden" --suite vectors
if want "dis-golden-gzip-sanitizer"; then
    if ! grep -q "sanitizer failure" "$WORK/dis-golden-gzip-sanitizer.err"; then
        failures=$((failures + 1))
        echo "leakcheck dis-golden-gzip-sanitizer: FAIL: not reported"
    fi
fi
cat > "$golden_work/fakebin/gzip" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod +x "$golden_work/fakebin/gzip"
check "dis-golden-gzip-status" 1 env PATH="$golden_work/fakebin:$PATH" \
    "$GD" --golden "$golden" --suite vectors
# ---- object-mode 1.1 traces (task 115) -----------------------------------
# Success on both entries for the three new targets, one load-failure path
# each, and the whole negative driver under ASan.
for spec in "ADDNUM $ADDNUM" "LOG100 $LOG100" "ORD900 $ORD900"; do
    set -- $spec
    program=$1
    raw=$2
    [ -n "$raw" ] || continue
    obj="$REPO/objects/mcontobi/$program.obj"
    setup="$REPO/reference/$program/setup.json"
    setup_sha=$(cut -d' ' -f1 "$REPO/reference/$program/setup.sha256")
    for entry in PEP "$program"; do
        check "ppcrun-obj11-$program-$entry" 0 "$P" --obj "$obj" \
            --setup "$setup" --setup-sha256 "$setup_sha" \
            --recording "$raw" --entry "$entry" \
            --trace "$WORK/trace-obj11-$program-$entry.json"
        check "tracecmp-obj11-$program-$entry" 0 "$CMP" \
            "$raw/trace-$entry.json" \
            "$WORK/trace-obj11-$program-$entry.json"
    done
    check "ppcrun-obj11-$program-bad-digest" 1 "$P" --obj "$obj" \
        --setup "$setup" --setup-sha256 "$zero_sha" --recording "$raw" \
        --entry PEP --trace "$WORK/trace-obj11-$program-bad.json"
done
if [ -n "$LOG100" ]; then
    check "obj11-negative" 0 sh "$ROOT/tests/obj11_negative.sh" \
        --ppcrun "$P" --tracecmp "$CMP" \
        --reference-root "${LOG100%/*}" --reference "$REPO/reference" \
        --object-root "$REPO/objects/mcontobi" \
        --work "$WORK/obj11-negative" --timeout 240 --self-test
fi

# ---- object-mode terminal stops (task 119/125) --------------------------
# Every listed entry is a fault stop (exit 1) with a byte-identical trace.
if [ -n "$SCV_ROOT" ]; then
    for spec in \
        "ORD100C PEP" "ORD100C ORD100C" \
        "ORD100C2 PEP" "ORD100C2 ORD100C2" \
        "ORD500C PEP" "ORD500C ORD500C" \
        "COU200 PEP" "ART202 PEP" "ART202 ART202" \
        "ORD201 PEP" "ORD201 ORD201" \
        "ART801 PEP" "ART801 main" "OPM PEP" \
        "ART201 PEP" "ART201 ART201" \
        "ORD100 PEP" "ORD100 ORD100"; do
        set -- $spec
        program=$1
        entry=$2
        obj="$REPO/objects/mcontobi/$program.obj"
        setup="$REPO/reference/$program/setup.json"
        setup_sha=$(cut -d' ' -f1 "$REPO/reference/$program/setup.sha256")
        raw="$SCV_ROOT/$program"
        check "ppcrun-obj-stops-$program-$entry" 1 "$P" --obj "$obj" \
            --setup "$setup" --setup-sha256 "$setup_sha" \
            --recording "$raw" --entry "$entry" \
            --trace "$WORK/trace-obj-stops-$program-$entry.json"
        check "tracecmp-obj-stops-$program-$entry" 0 "$CMP" \
            "$raw/trace-$entry.json" \
            "$WORK/trace-obj-stops-$program-$entry.json"
    done
fi

# ---- existing harnesses, unchanged, running the ASan binaries -----------
check "harness-negative-obj" 0 "$NO" --ppcrun "$P" --obj "$OBJ" \
    --setup "$SETUP" --recording "$RECORDING" --work "$WORK/obj-negative"
# Startup failures must not leak: the object is read before the setup, and
# the later init steps run after both reads, so each exit path is exercised
# under LSan.  A bare-name invocation makes argv[0] unresolvable and leaves
# the last init step (work creation) under a regular file.
check "obj-negative-missing-setup" 1 "$NO" --ppcrun "$P" --obj "$OBJ" \
    --setup "$WORK/no-such-setup.json" --recording "$RECORDING" \
    --work "$WORK/obj-negative-missing-setup"
check "obj-negative-unreadable-object" 1 "$NO" --ppcrun "$P" \
    --obj "$WORK/no-such.obj" --setup "$SETUP" --recording "$RECORDING" \
    --work "$WORK/obj-negative-unreadable-object"
check "obj-negative-self-path" 1 env PATH="$BUILD:$PATH" negative_obj \
    --ppcrun "$P" --obj "$OBJ" --setup "$SETUP" --recording "$RECORDING" \
    --work "$WORK/obj-negative-self-path"
: > "$WORK/not-a-directory"
check "obj-negative-work-failure" 1 "$NO" --ppcrun "$P" --obj "$OBJ" \
    --setup "$SETUP" --recording "$RECORDING" \
    --work "$WORK/not-a-directory/child"
check "obj-golden-mini-alloc" 0 "$OG" mini-alloc
check "harness-truncate" 0 "$OG" truncate --objdump "$OD" \
    --root "$ROOT/.." --work "$WORK/obj-golden-truncate"
check "harness-valid" 0 "$OG" valid --objdump "$OD" \
    --root "$ROOT/.." --work "$WORK/obj-golden-valid"
check "harness-fuzz" 0 "$OG" fuzz --objdump "$OD" \
    --root "$ROOT/.." --limit 300 --invariant 10 \
    --work "$WORK/obj-golden-fuzz"
check "harness-fuzz-disabled" 1 "$OG" fuzz --objdump "$OD" \
    --root "$ROOT/.." --limit 0 --invariant 0 --disable-class vlics \
    --work "$WORK/obj-golden-disabled"
check "harness-truncate-crash" 1 "$OG" truncate \
    --objdump "$ROOT/tests/fake_crash_objdump.sh" --root "$ROOT/.." \
    --work "$WORK/obj-golden-crash"
check "harness-beyond-eof" 0 "$BE" --objdump "$OD" --obj "$OBJ" \
    --golden "$ROOT/tests/golden/beyond_eof-761d344a8409/meta.json"

# ---- planted-leak proof in a scratch build ------------------------------
 self_ok=0
if [ "$SELF_TEST" -eq 1 ] && run_self_test; then
    self_ok=1
fi

if [ "$failures" -ne 0 ]; then
    status=FAIL
elif [ "$SELF_TEST" -eq 1 ] && [ "$self_ok" -ne 1 ]; then
    status=FAIL
else
    status=PASS
fi
if { [ -n "$ONLY" ] || [ -n "$ONLY_FILE" ]; } \
        && [ "$cases" -eq 0 ] && [ "$SELF_TEST_ONLY" -eq 0 ]; then
    if [ -n "$ONLY_FILE" ]; then
        while IFS= read -r requested; do
            [ -n "$requested" ] || continue
            echo "leakcheck: FAIL: requested label did not execute: $requested"
        done < "$ONLY_FILE"
    else
        echo "leakcheck: FAIL: no case named $ONLY"
    fi
    exit 1
fi
if [ -n "$ONLY_FILE" ]; then
    requested_sorted=$WORK/requested-labels.sorted
    executed_sorted=$WORK/executed-labels.sorted
    LC_ALL=C sort "$ONLY_FILE" > "$requested_sorted"
    LC_ALL=C sort "$EXECUTED_FILE" > "$executed_sorted"
    duplicate_requested=$(LC_ALL=C uniq -d "$requested_sorted")
    duplicate_executed=$(LC_ALL=C uniq -d "$executed_sorted")
    if [ -n "$duplicate_requested" ]; then
        while IFS= read -r label; do
            [ -n "$label" ] || continue
            echo "leakcheck: FAIL: duplicate requested label: $label"
            failures=$((failures + 1))
        done <<EOF_DUP_REQUESTED
$duplicate_requested
EOF_DUP_REQUESTED
    fi
    if [ -n "$duplicate_executed" ]; then
        while IFS= read -r label; do
            [ -n "$label" ] || continue
            echo "leakcheck: FAIL: duplicate executed label: $label"
            failures=$((failures + 1))
        done <<EOF_DUP_EXECUTED
$duplicate_executed
EOF_DUP_EXECUTED
    fi
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        echo "leakcheck: FAIL: requested label did not execute: $label"
        failures=$((failures + 1))
    done <<EOF_MISSING
$(comm -23 "$requested_sorted" "$executed_sorted")
EOF_MISSING
    while IFS= read -r label; do
        [ -n "$label" ] || continue
        echo "leakcheck: FAIL: unexpected executed label: $label"
        failures=$((failures + 1))
    done <<EOF_UNEXPECTED
$(comm -13 "$requested_sorted" "$executed_sorted")
EOF_UNEXPECTED
fi
if [ "$failures" -ne 0 ]; then status=FAIL; fi
echo "leakcheck: $status ($cases cases, $failures failure(s))"
[ "$status" = PASS ]
