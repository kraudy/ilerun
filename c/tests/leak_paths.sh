#!/bin/sh
# Leak gate for mkimage: success and error paths under LeakSanitizer.
#
# Every case runs with ASAN_OPTIONS=detect_leaks=1 and requires an exact
# exit status plus no AddressSanitizer/LeakSanitizer/UBSan diagnostic in
# stderr.  Negative cases expect nonzero exits, so the stderr check is what
# keeps a leak report from hiding behind the expected failure.
#
# Included in `make asan`, which runs it against build/asan/mkimage.
set -u

mkimage=
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
work=

usage() {
    echo "usage: $0 --mkimage FILE [--root DIR] [--work DIR]" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --mkimage) mkimage=$2; shift 2 ;;
        --root) root=$2; shift 2 ;;
        --work) work=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage; exit 2 ;;
    esac
done

if [ -z "$mkimage" ]; then
    usage
    exit 2
fi
[ -n "$work" ] || work=$root/c/build/leak-check
root=$(CDPATH= cd -- "$root" && pwd)
work=$(mkdir -p "$work" && CDPATH= cd -- "$work" && pwd)
mkimage_dir=$(CDPATH= cd -- "$(dirname -- "$mkimage")" && pwd)
mkimage=$mkimage_dir/$(basename -- "$mkimage")
if [ ! -f "$mkimage" ]; then
    echo "leak-check: FAIL, no mkimage at $mkimage" >&2
    exit 1
fi

objects=$root/objects/mcontobi
reference=$root/reference
addnum_obj=$objects/ADDNUM.obj
addnum_setup=$reference/ADDNUM/setup.json
sha=$(cut -d' ' -f1 "$reference/ADDNUM/setup.sha256")
zero_sha=0000000000000000000000000000000000000000000000000000000000000000

failures=0
cases=0
check() {
    cases=$((cases + 1))
    label=$1
    expected=$2
    marker=$3
    shift 3
    ASAN_OPTIONS=detect_leaks=1 "$@" >"$work/$label.out" 2>"$work/$label.err"
    rc=$?
    sanitizer=$(grep -E -e AddressSanitizer -e LeakSanitizer \
        -e UndefinedBehaviorSanitizer -e 'runtime error:' \
        "$work/$label.err" || true)
    ok=1
    if [ "$rc" -ne "$expected" ]; then
        ok=0
    fi
    if [ -n "$sanitizer" ]; then
        ok=0
    fi
    if [ -n "$marker" ]; then
        if ! grep -q -F -- "$marker" "$work/$label.err"; then
            ok=0
        fi
    fi
    if [ "$ok" -eq 1 ]; then
        echo "leak-path/$label: PASS (exit $rc, expected $expected)"
    else
        echo "leak-path/$label: FAIL (exit $rc, expected $expected," \
             "sanitizer=[$sanitizer])"
        sed -n '1,5p' "$work/$label.err"
        failures=$((failures + 1))
    fi
}

# Every program builds both entries with its trusted setup digest, and
# rejects a bad digest or an object the setup does not name.
for name in ADDART ADDNUM LOG100 ORD900; do
    obj=$objects/$name.obj
    setup=$reference/$name/setup.json
    digest=$(cut -d' ' -f1 "$reference/$name/setup.sha256")
    for entry in PEP "$name"; do
        check "success-$name-$entry" 0 "" "$mkimage" \
            --obj "$obj" --setup "$setup" --setup-sha256 "$digest" \
            --entry "$entry" --out "$work/success-$name-$entry"
    done
    check "bad-digest-$name" 1 "setup sha256 does not match" "$mkimage" \
        --obj "$obj" --setup "$setup" --setup-sha256 "$zero_sha" \
        --entry PEP --out "$work/bad-digest-$name"
    other=$objects/ADDART.obj
    [ "$name" = ADDART ] && other=$addnum_obj
    check "wrong-object-$name" 1 "object_sha256 does not match" "$mkimage" \
        --obj "$other" --setup "$setup" --entry PEP \
        --out "$work/wrong-object-$name"
done
check unknown-entry 1 "is not one of" "$mkimage" \
    --obj "$addnum_obj" --setup "$addnum_setup" --setup-sha256 "$sha" \
    --entry NOPE --out "$work/unknown-entry"
check missing-setup 1 "cannot open" "$mkimage" \
    --obj "$addnum_obj" --setup "$work/missing.json" --entry PEP \
    --out "$work/missing-setup"

printf '{' > "$work/bad.json"
bad_sha=$(sha256sum "$work/bad.json" | cut -d' ' -f1)
check malformed-setup 1 "mkimage:" "$mkimage" \
    --obj "$addnum_obj" --setup "$work/bad.json" \
    --setup-sha256 "$bad_sha" --entry PEP --out "$work/malformed-setup"

sed 's/"static_size":[0-9][0-9]*/"static_size":"bad"/' "$addnum_setup" \
    > "$work/bad-size.json"
size_sha=$(sha256sum "$work/bad-size.json" | cut -d' ' -f1)
check semantic-setup-error 1 "mkimage:" "$mkimage" \
    --obj "$addnum_obj" --setup "$work/bad-size.json" \
    --setup-sha256 "$size_sha" --entry PEP --out "$work/semantic-setup"

sed 's/"program":"ADDNUM"/"program":"OTHER"/' "$addnum_setup" \
    > "$work/wrong-program.json"
program_sha=$(sha256sum "$work/wrong-program.json" | cut -d' ' -f1)
check program-mismatch 1 "does not match the object" "$mkimage" \
    --obj "$addnum_obj" --setup "$work/wrong-program.json" \
    --setup-sha256 "$program_sha" --entry PEP --out "$work/program-mismatch"

: > "$work/write-failure"
check write-failure 1 "mkimage:" "$mkimage" \
    --obj "$addnum_obj" --setup "$addnum_setup" --setup-sha256 "$sha" \
    --entry PEP --out "$work/write-failure"

dd if=/dev/zero of="$work/bad.obj" bs=8448 count=1 2>/dev/null
check malformed-object 1 "missing 0xffffffff object prefix" "$mkimage" \
    --obj "$work/bad.obj" --setup "$addnum_setup" --setup-sha256 "$sha" \
    --entry PEP --out "$work/malformed-object"

check bad-arguments 2 "usage:" "$mkimage" --bogus
check help 0 "usage:" "$mkimage" --help

if [ "$failures" -ne 0 ]; then
    echo "leak-check: FAIL"
    exit 1
fi
echo "leak-check: PASS ($cases paths, exact statuses, no sanitizer diagnostics)"
exit 0
