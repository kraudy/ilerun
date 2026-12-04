#!/bin/sh
set -eu
catalog=$1
descriptor=$2
keys=$3
columns=$catalog/columns.json
tables=$catalog/tables.json
access=$catalog/access-paths.json
[ -r "$columns" ] && [ -r "$tables" ] && [ -r "$access" ] \
    && [ -r "$descriptor" ] && [ -r "$keys" ] || exit 2
tab=$(printf '\t')
tmp=$(mktemp -d "${TMPDIR:-/tmp}/native-layout-records.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
check_field() {
    jq -e --arg t "$1" --arg n "$2" --arg ty "$3" --arg d "$4" \
        --arg s "$5" --arg b "$6" --arg c "$7" --arg i "$8" '
      .data as $x |
      ($x.columns|index("TABLE_NAME")) as $ti |
      ($x.columns|index("ORDINAL_POSITION")) as $ii |
      ($x.columns|index("SYSTEM_COLUMN_NAME")) as $ni |
      ($x.columns|index("DATA_TYPE")) as $yi |
      ($x.columns|index("LENGTH")) as $li |
      ($x.columns|index("NUMERIC_SCALE")) as $si |
      ($x.columns|index("STORAGE")) as $bi |
      ($x.columns|index("CCSID")) as $ci |
      any($x.rows[]; .[$ti]==$t and .[$ii]==$i and .[$ni]==$n and
        .[$yi]==(if $ty=="TIMESTAMP" then "TIMESTMP" else $ty end) and
        (if ($ty=="DATE" or $ty=="TIME" or $ty=="TIMESTAMP") then true
         else .[$li]==$d and ((.[ $si ] // "0")==$s) and .[$bi]==$b and
           ($ty!="CHAR" or ((.[ $ci ] // "0")==$c)) end))' "$columns" >/dev/null
}
check_record() {
    jq -e --arg t "$1" --arg r "$2" '
      .data as $x | ($x.columns|index("TABLE_NAME")) as $ti |
      ($x.columns|index("ROW_LENGTH")) as $ri |
      any($x.rows[]; .[$ti]==$t and .[$ri]==$r)' "$tables" >/dev/null
}
expected_access_path() {
    jq -r --arg t "$1" '
      .data as $x |
      ($x.columns|index("APFILE")) as $fi |
      ($x.columns|index("APACCP")) as $ai |
      ($x.columns|index("APUNIQ")) as $ui |
      ($x.columns|index("APKEYN")) as $ni |
      ($x.columns|index("APKEYF")) as $ki |
      ($x.columns|index("APKSEQ")) as $qi |
      ($x.columns|index("APBOF")) as $bi |
      ($x.columns|index("APKSIN")) as $si |
      ($x.columns|index("APKZD")) as $zi |
      ($x.columns|index("APKASQ")) as $ui2 |
      [$x.rows[]|select(.[$fi]==$t)] as $rows |
      if ($rows|length)==0 then empty
      elif ($rows[0][$ai])=="A" then
        "\($t)\tA\t\t0\t\t\t\t\t\t\tnative"
      else
        ($rows|sort_by(.[$ni]|tonumber)[] |
          "\($t)\tK\t\(.[$ui])\t\(.[$ni])\t\(.[$ki])\t\(.[$qi])\t\(.[$bi])\t\(.[$si])\t\(.[$zi])\t\(.[$ui2])\tnative")
      end' "$access"
}
while IFS="$tab" read -r table record ordinal name type digits decimals bytes ccsid source; do
    case "$table" in ''|\#*) continue;; esac
    case "$type" in
      PACKED|ZONED) native_type=DECIMAL ;;
      CHAR) native_type=CHAR ;;
      DATE) native_type=DATE ;;
      TIME) native_type=TIME ;;
      TIMESTAMP) native_type=TIMESTAMP ;;
      *) echo "unknown type $type for $table.$name" >&2; exit 1;;
    esac
    case "$type:$source" in
      DATE:dds-derived|TIME:dds-derived|TIMESTAMP:dds-derived) ;;
      DATE:*|TIME:*|TIMESTAMP:*) echo "temporal source must be dds-derived: $table.$name" >&2; exit 1;;
      *:native) ;;
      *) echo "non-temporal source must be native: $table.$name" >&2; exit 1;;
    esac
    check_field "$table" "$name" "$native_type" "$digits" "$decimals" "$bytes" "$ccsid" "$ordinal" || {
      echo "native layout mismatch: $table.$name" >&2; exit 1;
    }
    check_record "$table" "$record" || { echo "native record length mismatch: $table $record" >&2; exit 1; }
done < "$descriptor"
table_count=$(cut -f1 "$descriptor" | sort -u | wc -l)
[ "$table_count" -eq 20 ] || { echo "expected 20 DDS-backed files, got $table_count" >&2; exit 1; }
for table in $(cut -f1 "$descriptor" | sort -u); do
    native_count=$(jq -r --arg t "$table" '.data as $x | ($x.columns|index("TABLE_NAME")) as $i | [$x.rows[]|select(.[ $i ]==$t)]|length' "$columns")
    derived_count=$(awk -F '\t' -v t="$table" '$1==t{n++} END{print n+0}' "$descriptor")
    [ "$native_count" -eq "$derived_count" ] || {
      echo "field coverage mismatch: $table native=$native_count derived=$derived_count" >&2; exit 1;
    }
done
awk -F '\t' '
    NR == FNR {
        if (NF >= 4 && $1 != "" && $1 !~ /^#/) layout[$1 SUBSEP $4] = $5
        next
    }
    $0 == "" || $1 ~ /^#/ { next }
    NF != 11 {
        printf "access path row needs 11 columns: %s\n", $0 > "/dev/stderr"
        exit 1
    }
    $11 != "native" {
        printf "access-path source must be native: %s\n", $1 > "/dev/stderr"
        exit 1
    }
    $2 == "A" {
        if ($3 != "" || $4 != "0" || $5 != "" || $6 != "" || $7 != "" \
                || $8 != "" || $9 != "" || $10 != "") {
            printf "invalid arrival access path: %s\n", $1 > "/dev/stderr"
            exit 1
        }
        next
    }
    $2 == "K" {
        if ($3 !~ /^[YN]$/ || $4 !~ /^[0-9]+$/ || $4 == "0" \
                || $5 == "" || $6 !~ /^[AD]$/) {
            printf "invalid keyed access path: %s\n", $1 > "/dev/stderr"
            exit 1
        }
        if (!(($1 SUBSEP $5) in layout)) {
            printf "key field not in layout: %s.%s\n", $1, $5 > "/dev/stderr"
            exit 1
        }
        type = layout[$1 SUBSEP $5]
        apsin = (type == "PACKED" || type == "ZONED") ? "S" : "N"
        if ($8 != apsin || $9 != "N" || $10 != "N") {
            printf "unsupported key mode: %s.%s APKSIN=%s APKZD=%s APKASQ=%s (store implements APKSIN=%s on %s, APKZD=N, APKASQ=N)\n", \
                $1, $5, $8, $9, $10, apsin, type > "/dev/stderr"
            exit 1
        }
        next
    }
    {
        printf "unknown access path kind %s: %s\n", $2, $1 > "/dev/stderr"
        exit 1
    }
' "$descriptor" "$keys"
cut -f1 "$keys" | sort -u > "$tmp/key-tables"
jq -r '.data as $x | ($x.columns|index("APFILE")) as $i | $x.rows[][$i]' \
    "$access" | sort -u > "$tmp/access-tables"
if ! cmp -s "$tmp/key-tables" "$tmp/access-tables"; then
    echo "access-path table coverage differs from the native capture" >&2
    diff -u "$tmp/access-tables" "$tmp/key-tables" >&2 || true
    exit 1
fi
key_table_count=$(wc -l < "$tmp/key-tables")
[ "$key_table_count" -eq 20 ] || {
    echo "expected 20 access paths, got $key_table_count" >&2; exit 1;
}
for table in $(cat "$tmp/key-tables"); do
    awk -F '\t' -v t="$table" '$1==t' "$keys" > "$tmp/actual"
    expected_access_path "$table" > "$tmp/expected"
    if ! cmp -s "$tmp/expected" "$tmp/actual"; then
        echo "native access-path mismatch: $table" >&2
        diff -u "$tmp/expected" "$tmp/actual" >&2 || true
        exit 1
    fi
done
echo "native-layout-check: PASS"
