#!/bin/sh
# Mutation proof for the C beyond-EOF driver (task 96).
#
# Every planted defect must be rejected with the named diagnostic.  The
# crash helper dies by SIGKILL only.  Run from c/.
set -u

driver=${1:?driver}
golden=${2:?golden meta.json}
expected=${3:?expected.json}
work=${4:?work directory}
obj=${5:-../objects/mcontobi/ADDART.obj}
fake=tests/fake_beyond_objdump.sh
status=0

rm -rf "$work"
mkdir -p "$work"

sanitizer_check() {
    if grep -q -E 'LeakSanitizer|AddressSanitizer|runtime error' "$1"; then
        echo "beyond-eof-negative: sanitizer output in $1"
        cat "$1"
        status=1
    fi
}

expect() {
    mode=$1
    needle=$2
    log=$work/$mode.log
    if BEYOND_FAKE_MODE=$mode BEYOND_EXPECTED=$expected \
        "$driver" --objdump "$fake" --golden "$golden" --obj "$obj" \
        --timeout 2 >"$log" 2>&1; then
        echo "beyond-eof-negative: $mode was accepted"
        cat "$log"
        status=1
        return
    fi
    if ! grep -q "$needle" "$log"; then
        echo "beyond-eof-negative: $mode did not report '$needle'"
        cat "$log"
        status=1
        return
    fi
    sanitizer_check "$log"
}

if ! BEYOND_FAKE_MODE=ok BEYOND_EXPECTED=$expected \
    "$driver" --objdump "$fake" --golden "$golden" --obj "$obj" \
    --timeout 2 >"$work/ok.log" 2>&1; then
    echo "beyond-eof-negative: correct fake output was rejected"
    cat "$work/ok.log"
    status=1
fi
sanitizer_check "$work/ok.log"

expect reject 'exit 1, wanted 0'
expect fabricated 'stdout differs'
expect wrong-json 'stdout differs'
expect wrong-status 'exit 7, wanted 0'
expect underflow 'exit 1, wanted 0'
expect crash 'died by signal 9'
expect timeout 'timed out after 2 s'

# Missing and tampered goldens are failures, never skips.
if "$driver" --objdump "$fake" --golden "$work/missing.json" \
    --obj "$obj" --timeout 2 >"$work/missing.log" 2>&1; then
    echo "beyond-eof-negative: missing golden was accepted"
    status=1
elif ! grep -q 'cannot read' "$work/missing.log"; then
    echo "beyond-eof-negative: missing golden diagnostic"
    cat "$work/missing.log"
    status=1
fi
sanitizer_check "$work/missing.log"

mkdir -p "$work/tampered"
cp "$expected" "$work/tampered/expected.json"
sed 's/d4fe73fa654c6ca97e77688a2142d1c11db976a78c92a42229aad5f249914522/0000000000000000000000000000000000000000000000000000000000000000/' \
    "$golden" > "$work/tampered/meta.json"
if "$driver" --objdump "$fake" --golden "$work/tampered/meta.json" \
    --obj "$obj" --timeout 2 >"$work/tampered.log" 2>&1; then
    echo "beyond-eof-negative: tampered expected hash was accepted"
    status=1
elif ! grep -q 'expected_stdout_sha256 mismatch' "$work/tampered.log"; then
    echo "beyond-eof-negative: tampered expected hash diagnostic"
    cat "$work/tampered.log"
    status=1
fi
sanitizer_check "$work/tampered.log"

mkdir -p "$work/tampered-source"
cp "$expected" "$work/tampered-source/expected.json"
sed 's/a5ef52de00d598c30693efb741cfa3ef4ec20ea5eac1106857c0bbcf85d416f9/0000000000000000000000000000000000000000000000000000000000000000/' \
    "$golden" > "$work/tampered-source/meta.json"
if "$driver" --objdump "$fake" --golden "$work/tampered-source/meta.json" \
    --obj "$obj" --timeout 2 >"$work/tampered-source.log" 2>&1; then
    echo "beyond-eof-negative: tampered source hash was accepted"
    status=1
elif ! grep -q 'source sha256 mismatch' "$work/tampered-source.log"; then
    echo "beyond-eof-negative: tampered source hash diagnostic"
    cat "$work/tampered-source.log"
    status=1
fi
sanitizer_check "$work/tampered-source.log"

# Missing objdump executable: the driver must report the launch failure.
if "$driver" --objdump "$work/no-such-objdump" --golden "$golden" \
    --obj "$obj" >"$work/launch.log" 2>&1; then
    echo "beyond-eof-negative: missing objdump was accepted"
    status=1
elif ! grep -q 'cannot start objdump' "$work/launch.log"; then
    echo "beyond-eof-negative: missing objdump diagnostic"
    cat "$work/launch.log"
    status=1
fi
sanitizer_check "$work/launch.log"

if [ "$status" -ne 0 ]; then
    exit 1
fi
echo "beyond-eof-negative: 8 planted defects, 3 golden failures and a missing objdump rejected"
