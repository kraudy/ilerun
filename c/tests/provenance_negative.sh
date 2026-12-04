#!/bin/sh
# Mutation proof for the C provenance driver (task 96).
#
# A changed byte range or a changed source must change the generated report
# (so the committed-file diff fails); missing or malformed inputs must fail
# loudly.  Run from c/.
set -u

tool=${1:?tool}
image=${2:?image directory}
setup=${3:?setup.json}
committed=${4:?committed PROVENANCE.txt}
work=${5:?work directory}
obj=${6:-../objects/mcontobi/ADDART.obj}
status=0

rm -rf "$work"
mkdir -p "$work"

sanitizer_check() {
    if grep -q -E 'LeakSanitizer|AddressSanitizer|runtime error' "$1"; then
        echo "provenance-negative: sanitizer output in $1"
        cat "$1"
        status=1
    fi
}

run_ok() {
    label=$1
    dir=$2
    setup_path=$3
    out=$work/$label.txt
    if ! "$tool" --obj "$obj" --dir "$dir" --setup "$setup_path" \
        --out "$out" >"$work/$label.log" 2>&1; then
        echo "provenance-negative: $label failed"
        cat "$work/$label.log"
        status=1
        return
    fi
    sanitizer_check "$work/$label.log"
}

run_fail() {
    label=$1
    dir=$2
    setup_path=$3
    needle=$4
    if "$tool" --obj "$obj" --dir "$dir" --setup "$setup_path" \
        --out "$work/$label.txt" >"$work/$label.log" 2>&1; then
        echo "provenance-negative: $label was accepted"
        status=1
        return
    fi
    if ! grep -q "$needle" "$work/$label.log"; then
        echo "provenance-negative: $label did not report '$needle'"
        cat "$work/$label.log"
        status=1
    fi
    sanitizer_check "$work/$label.log"
}

# Sanity: the untouched inputs reproduce the committed report exactly.
run_ok baseline "$image" "$setup"
if [ "$status" -eq 0 ] && ! cmp -s "$committed" "$work/baseline.txt"; then
    echo "provenance-negative: baseline differs from $committed"
    status=1
fi

# Changed byte range: the first synthetic segment length 4096 -> 4095.
mkdir -p "$work/range"
cp -a "$image"/. "$work/range/"
sed '0,/"length":4096/s//"length":4095/' \
    "$work/range/image-PEP.json" > "$work/range/image-PEP.json.new"
mv "$work/range/image-PEP.json.new" "$work/range/image-PEP.json"
run_ok range "$work/range" "$setup"
if [ "$status" -eq 0 ]; then
    if ! grep -q ' 4095 ' "$work/range.txt"; then
        echo "provenance-negative: changed length 4095 is missing"
        status=1
    fi
    if cmp -s "$committed" "$work/range.txt"; then
        echo "provenance-negative: changed byte range did not change report"
        status=1
    fi
fi

# Changed source: the activation write source string must appear verbatim.
mkdir -p "$work/source"
cp -a "$image"/. "$work/source/"
sed '0,/"source":"ibmi_activation.known_static"/s//"source":"ibmi_activation.changed_source"/' \
    "$setup" > "$work/source-setup.json"
run_ok source "$work/source" "$work/source-setup.json"
if [ "$status" -eq 0 ]; then
    if ! grep -q 'changed_source' "$work/source.txt"; then
        echo "provenance-negative: changed source is missing"
        status=1
    fi
    if cmp -s "$committed" "$work/source.txt"; then
        echo "provenance-negative: changed source did not change report"
        status=1
    fi
fi

# Missing image input.
mkdir -p "$work/missing"
cp -a "$image"/. "$work/missing/"
rm -f "$work/missing/image-ADDART.json"
run_fail missing "$work/missing" "$setup" 'cannot read'

# Malformed setup JSON.
mkdir -p "$work/malformed"
cp -a "$image"/. "$work/malformed/"
head -c 64 "$setup" > "$work/malformed-setup.json"
run_fail malformed "$work/malformed" "$work/malformed-setup.json" 'invalid JSON'

# Missing mkimage executable: the shared runner reports the launch failure.
if "$tool" --mkimage "$work/no-such-mkimage" --obj "$obj" \
    --dir "$work/mkimage" --setup "$setup" --out "$work/mkimage.txt" \
    >"$work/mkimage.log" 2>&1; then
    echo "provenance-negative: missing mkimage was accepted"
    status=1
elif ! grep -q 'cannot execute' "$work/mkimage.log"; then
    echo "provenance-negative: missing mkimage diagnostic"
    cat "$work/mkimage.log"
    status=1
fi
sanitizer_check "$work/mkimage.log"

# A successful mkimage that prints LeakSanitizer output is still a failure.
# Ignore exactly the planted line when checking for unexpected sanitizer
# output from the driver itself.
if "$tool" --mkimage tests/fake_mkimage_sanitizer.sh --obj "$obj" \
    --dir "$work/sanitizer" --setup "$setup" --out "$work/sanitizer.txt" \
    >"$work/sanitizer.log" 2>&1; then
    echo "provenance-negative: successful sanitizer output was accepted"
    status=1
elif ! grep -q 'sanitizer diagnostic' "$work/sanitizer.log"; then
    echo "provenance-negative: sanitizer diagnostic missing"
    cat "$work/sanitizer.log"
    status=1
fi
if grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
    "$work/sanitizer.log" \
    | grep -v -F 'LeakSanitizer: planted test diagnostic' \
    | grep -v -F 'reported a sanitizer diagnostic' | grep -q .; then
    echo "provenance-negative: unexpected sanitizer output"
    cat "$work/sanitizer.log"
    status=1
fi

if [ "$status" -ne 0 ]; then
    exit 1
fi
echo "provenance-negative: changed range/source detected; missing/malformed inputs, missing mkimage and sanitizer output rejected"
