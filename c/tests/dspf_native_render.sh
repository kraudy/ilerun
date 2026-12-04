#!/bin/sh
# Compare the scripted workstation's 24x80 render with the native screens
# decoded from the task 163 recording.
#
# Usage: dspf_native_render.sh BIN [FIXTURE_DIR]
#
# The native DATE/TIME text and the uninitialized ORD100/ORD101 VATRATE
# value are documented limits; the columns they occupy are masked on both
# sides.  ORD202D CTL01 writes with MAPVAL(('01/01/40' *BLANK)) blanking
# DATLIV/DATCLO while keeping DATORD intact.
set -eu

BIN=$1
DIR=${2:-tests/dspf}
NATIVE=$DIR/native
TMP=$(mktemp -d "${TMPDIR:-/tmp}/dspf-native-render-XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

refs=""
for file in "$DIR"/*; do
    case "$file" in
        *.pf.dds|*.PF.dds|*.lf.dds) refs="$refs --ref $file" ;;
    esac
done

mask() {
    awk -v spec="$1" '
        BEGIN {
            n = split(spec, parts, ",")
            for (i = 1; i <= n; i++) {
                split(parts[i], at, ":")
                split(at[2], range, "-")
                start[at[1]] = range[1]
                end[at[1]] = range[2]
            }
        }
        {
            line = $0
            if (NR in start) {
                for (j = start[NR]; j <= end[NR]; j++)
                    line = substr(line, 1, j - 1) " " substr(line, j + 1)
            }
            sub(/[ ]+$/, "", line)
            print line
        }
    ' "$2"
}

run_screen() {
    screen=$1
    dds=$2
    spec=$3
    "$BIN" run --dds "$DIR/$dds" $refs \
        --script "$NATIVE/$screen.script" --render "$TMP/$screen.got" \
        >"$TMP/$screen.log" 2>&1 || {
        echo "render failed: $screen" >&2
        cat "$TMP/$screen.log" >&2
        exit 1
    }
    mask "$spec" "$TMP/$screen.got" >"$TMP/$screen.got.masked"
    mask "$spec" "$NATIVE/$screen.screen" >"$TMP/$screen.want.masked"
    if ! cmp -s "$TMP/$screen.want.masked" "$TMP/$screen.got.masked"; then
        echo "native render mismatch: $screen" >&2
        diff -u "$TMP/$screen.want.masked" "$TMP/$screen.got.masked" >&2 || true
        exit 1
    fi
    matched=$((matched + 1))
}

matched=0
run_screen ART201-1 ART201D.dspf.dds "1:68-77,2:68-77"
run_screen ART201-2 ART201D.dspf.dds ""
run_screen ART202-1 ART202D.dspf.dds "1:68-77,2:68-77"
run_screen ART202-2 ART202D.dspf.dds ""
run_screen ORD100-1 ORD100D.DSPF.dds "1:69-78,2:69-78"
run_screen ORD100-2 ORD100D.DSPF.dds "1:65-74,2:65-74,8:23-28"
run_screen ORD101-1 ORD101D.DSPF.dds "1:69-78,2:69-78"
run_screen ORD101-2 ORD101D.DSPF.dds "1:65-74,2:65-74,9:23-28"

cat >"$TMP/ord202.script" <<'EOF'
write CTL01 ORID=1 ORYEAR=2026 CUID=1 CUSTNM="PROBE CUSTOMER" DATORD=08-11-26 DATLIV=01/01/40 DATCLO=01/01/40 *IN32=1
EOF
"$BIN" run --dds "$DIR/ORD202D.DSPF.dds" $refs \
        --script "$TMP/ord202.script" --render "$TMP/ord202.got" \
        >"$TMP/ord202.log" 2>&1 || {
    echo "ORD202D MAPVAL render failed" >&2
    cat "$TMP/ord202.log" >&2
    exit 1
}
grep -q '08-11-26' "$TMP/ord202.got" || {
    echo "ORD202D missing DATORD=08-11-26" >&2
    cat "$TMP/ord202.got" >&2
    exit 1
}
! grep -q '01/01/40' "$TMP/ord202.got" || {
    echo "ORD202D MAPVAL failed to blank sentinel 01/01/40" >&2
    cat "$TMP/ord202.got" >&2
    exit 1
}

echo "dspf-native-render: $matched screens match the recording;" \
     "ORD202D MAPVAL verified"
