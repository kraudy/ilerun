#!/bin/sh
# Negative gates for task 115: object-mode 1.1 schema propagation, task 119:
# terminal fault rows and stop-text mutations, and task 125: structured
# returns, call-site rules and the ART201 PEP parameter.
#
# Every case copies the materialized LOG100 tree, applies one mutation,
# rehashes it into manifest.json, and runs the object-mode path.  A case fails
# on a wrong exit status, a missing diagnostic, a timeout, a stray trace, or
# any sanitizer text.  The unused-occurrence case proves that propagating the
# manifest minor makes ppcrun run ppc_rules_complete() in object mode.
#
# POSIX sh + standard tools only; no Python driver.

set -u

PPCRUN=
TRACECMP=
REFERENCE_ROOT=
REFERENCE=
OBJECT_ROOT=
WORK=
TIMEOUT=240
SELF_TEST=0
ONLY=

usage() {
    echo "usage: $0 --ppcrun FILE --tracecmp FILE --reference-root DIR" \
         "--reference DIR --object-root DIR --work DIR" \
         "[--timeout SECONDS] [--only LABEL] [--self-test]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --tracecmp) TRACECMP=$2; shift 2 ;;
        --reference-root) REFERENCE_ROOT=$2; shift 2 ;;
        --reference) REFERENCE=$2; shift 2 ;;
        --object-root) OBJECT_ROOT=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        --only) ONLY=$2; shift 2 ;;
        --self-test) SELF_TEST=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$PPCRUN" ] && [ -n "$TRACECMP" ] && [ -n "$REFERENCE_ROOT" ] \
    && [ -n "$REFERENCE" ] && [ -n "$OBJECT_ROOT" ] && [ -n "$WORK" ] \
    || usage
command -v jq >/dev/null 2>&1 || {
    echo "obj11-negative: FAIL: jq is required" >&2
    exit 1
}

rm -rf "$WORK"
mkdir -p "$WORK"

PROGRAM=LOG100
ENTRY=PEP
SETUP="$REFERENCE/$PROGRAM/setup.json"
SETUP_SHA=$(cut -d' ' -f1 "$REFERENCE/$PROGRAM/setup.sha256")
OBJ="$OBJECT_ROOT/$PROGRAM.obj"

cases=0
failures=0

sanitizer() {
    grep -E 'LeakSanitizer|AddressSanitizer|UndefinedBehaviorSanitizer|runtime error' \
        "$1" >/dev/null 2>&1
}

skip() {
    if [ -n "$ONLY" ] && [ "$1" != "$ONLY" ] && [ "$1" != baseline ]; then
        return 0
    fi
    return 1
}

run_case() {
    label=$1
    expected=$2
    shift 2
    needles=""
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do
        needles="$needles
$1"
        shift
    done
    if [ $# -gt 0 ]; then
        shift
    fi
    cases=$((cases + 1))
    out="$WORK/$label.out"
    err="$WORK/$label.err"
    if command -v timeout >/dev/null 2>&1; then
        timeout "$TIMEOUT" "$@" >"$out" 2>"$err"
    else
        "$@" >"$out" 2>"$err"
    fi
    rc=$?
    if sanitizer "$out" || sanitizer "$err"; then
        failures=$((failures + 1))
        echo "obj11-negative $label: FAIL: sanitizer output"
        return
    fi
    if [ "$rc" -ne "$expected" ]; then
        failures=$((failures + 1))
        echo "obj11-negative $label: FAIL: exit $rc, expected $expected"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    printf '%s\n' "$needles" | while IFS= read -r needle; do
        [ -n "$needle" ] || continue
        if ! grep -F "$needle" "$out" "$err" >/dev/null 2>&1; then
            echo "MISSING:$needle"
        fi
    done >"$WORK/$label.needles"
    if [ -s "$WORK/$label.needles" ]; then
        failures=$((failures + 1))
        echo "obj11-negative $label: FAIL: $(tr '\n' ' ' <"$WORK/$label.needles")"
        sed -n '1,4p' "$err" | sed 's/^/  /'
        return
    fi
    echo "obj11-negative $label: OK"
}

run() {
    if skip "$1"; then
        return 0
    fi
    run_case "$@"
}

no_trace() {
    if skip "$1"; then
        return 0
    fi
    if [ -e "$2" ]; then
        failures=$((failures + 1))
        echo "obj11-negative $1: FAIL: wrote a trace after a rejected load"
        return 1
    fi
    echo "obj11-negative $1: no trace, OK"
}

copy_tree() {
    root="$WORK/$1"
    cp -R "$REFERENCE_ROOT/$PROGRAM" "$root"
    printf '%s\n' "$root"
}

fix_manifest() {
    dir=$1
    name=$2
    sha=$(sha256sum "$dir/$name" | cut -d' ' -f1)
    size=$(wc -c <"$dir/$name" | tr -d ' ')
    jq -c --arg n "$name" --arg s "$sha" --argjson z "$size" \
        '(.files[] | select(.name == $n) | .sha256) = $s
         | (.files[] | select(.name == $n) | .size) = $z' \
        "$dir/manifest.json" >"$dir/manifest.tmp"
    mv "$dir/manifest.tmp" "$dir/manifest.json"
}

edit_entry() {
    root=$1
    name=$2
    filter=$3
    jq -c "$filter" "$root/$name" >"$root/$name.tmp"
    mv "$root/$name.tmp" "$root/$name"
    fix_manifest "$root" "$name"
}

edit_recording() {
    root=$1
    filter=$2
    jq -c "$filter" "$root/recording.json" >"$root/recording.tmp"
    mv "$root/recording.tmp" "$root/recording.json"
    fix_manifest "$root" recording.json
}

object_run() {
    label=$1
    root=$2
    trace=$3
    needle=$4
    shift 4
    run "$label" 1 "$needle" -- \
        "$PPCRUN" --obj "$OBJ" --setup "$SETUP" --recording "$root" \
        --entry "$ENTRY" --trace "$trace" "$@"
}

enabled() {
    [ -z "$ONLY" ] && return 0
    [ "$1" = "$ONLY" ] && return 0
    return 1
}

copy_program_tree() {
    root="$WORK/$1"
    cp -R "$REFERENCE_ROOT/$2" "$root"
    printf '%s\n' "$root"
}

program_object_run() {
    label=$1
    program=$2
    entry=$3
    root=$4
    trace=$5
    want=$6
    needle=$7
    shift 7
    run_case "$label" "$want" "$needle" -- \
        "$PPCRUN" --obj "$OBJECT_ROOT/$program.obj" \
        --setup "$REFERENCE/$program/setup.json" \
        --setup-sha256 "$(cut -d' ' -f1 "$REFERENCE/$program/setup.sha256")" \
        --recording "$root" --entry "$entry" --trace "$trace" "$@"
}

program_object_run_setup() {
    label=$1
    program=$2
    entry=$3
    root=$4
    trace=$5
    want=$6
    setup=$7
    setup_sha=$8
    needle=$9
    shift 9
    run_case "$label" "$want" "$needle" -- \
        "$PPCRUN" --obj "$OBJECT_ROOT/$program.obj" \
        --setup "$setup" --setup-sha256 "$setup_sha" \
        --recording "$root" --entry "$entry" --trace "$trace" "$@"
}

expect_fault() {
    label=$1
    trace=$2
    type=$3
    reason=$4
    steps=$5
    cases=$((cases + 1))
    if [ ! -f "$trace" ]; then
        failures=$((failures + 1))
        echo "obj11-negative $label: FAIL: missing trace"
        return
    fi
    got_type=$(jq -r '.steps[-1].fault.type // ""' "$trace")
    got_reason=$(jq -r '.steps[-1].fault.reason // ""' "$trace")
    got_stop=$(jq -r '.stop.reason // ""' "$trace")
    got_count=$(jq -r '.step_count // -1' "$trace")
    got_steps=$(jq -r '.stop.steps // -1' "$trace")
    if [ "$got_type" != "$type" ] || [ "$got_reason" != "$reason" ] \
            || [ "$got_stop" != "$reason" ] \
            || [ "$got_count" -ne "$steps" ] \
            || [ "$got_steps" -ne $((steps - 1)) ]; then
        failures=$((failures + 1))
        echo "obj11-negative $label: FAIL: fault row $got_type/$got_count/$got_steps stops at $got_stop"
        return
    fi
    echo "obj11-negative $label: exact fault row, OK"
}

# ---- baseline: the real object-mode 1.1 trace --------------------------
run baseline 0 "" -- \
    "$PPCRUN" --obj "$OBJ" --setup "$SETUP" \
    --setup-sha256 "$SETUP_SHA" --recording "$REFERENCE_ROOT/$PROGRAM" \
    --entry "$ENTRY" --trace "$WORK/baseline.c.json"
run baseline-cmp 0 "" -- \
    "$TRACECMP" "$REFERENCE_ROOT/$PROGRAM/trace-$ENTRY.json" \
    "$WORK/baseline.c.json"

# ---- plan/recording schema ---------------------------------------------
root=$(copy_tree plan-1.0)
edit_entry "$root" "entry-$ENTRY.json" '.schema_version = "1.0"'
object_run plan-1.0 "$root" "$WORK/trace-plan-1.0.json" \
    "plan: wrong schema/kind" --setup-sha256 "$SETUP_SHA"
no_trace plan-1.0 "$WORK/trace-plan-1.0.json"

root=$(copy_tree plan-missing-phases)
edit_entry "$root" "entry-$ENTRY.json" 'del(.phases)'
object_run plan-missing-phases "$root" "$WORK/trace-plan-phases.json" \
    "plan: activation phases are not supported" --setup-sha256 "$SETUP_SHA"
no_trace plan-missing-phases "$WORK/trace-plan-phases.json"

root=$(copy_tree recording-wrong-phase)
jq -c '.configurations[0].phases = ["init"]' "$root/recording.json" \
    >"$root/recording.tmp"
mv "$root/recording.tmp" "$root/recording.json"
fix_manifest "$root" recording.json
object_run recording-wrong-phase "$root" "$WORK/trace-rec-phase.json" \
    "recording: activation phases are not supported" \
    --setup-sha256 "$SETUP_SHA"
no_trace recording-wrong-phase "$WORK/trace-rec-phase.json"

# ---- setup digest ------------------------------------------------------
zero_sha=0000000000000000000000000000000000000000000000000000000000000000
object_run setup-digest-missing "$REFERENCE_ROOT/$PROGRAM" \
    "$WORK/trace-setup-missing.json" "setup fixture integrity"
no_trace setup-digest-missing "$WORK/trace-setup-missing.json"

object_run setup-digest-wrong "$REFERENCE_ROOT/$PROGRAM" \
    "$WORK/trace-setup-wrong.json" "setup fixture integrity" \
    --setup-sha256 "$zero_sha"
no_trace setup-digest-wrong "$WORK/trace-setup-wrong.json"

# ---- ppc_rules_complete() runs in object mode --------------------------
# LOG100's _QRNX_CLOSE executes once per entry.  Exporting a second occurrence
# leaves it unused; only a 1.1 plan reaches the completion check.
root=$(copy_tree unused-occurrence)
jq -c '.rules[0].occurrences["log100-PEP"] +=
       [.rules[0].occurrences["log100-PEP"][0]]' \
    "$root/recording.json" >"$root/recording.tmp"
mv "$root/recording.tmp" "$root/recording.json"
fix_manifest "$root" recording.json
object_run unused-occurrence "$root" "$WORK/trace-unused.json" \
    "inputs exported" --setup-sha256 "$SETUP_SHA"
no_trace unused-occurrence "$WORK/trace-unused.json"

# ---- task 119: terminal fault and stop-text mutations -------------------
# Every input mutation is a rehashed scratch copy.  A verdict checks the exact
# exit status, the exact trace fault row and step counts, trace presence and
# the comparator result, so a load failure cannot pass as the intended stop.

if enabled fault-row; then
    program_object_run fault-row-baseline COU200 PEP \
        "$REFERENCE_ROOT/COU200" "$WORK/fault-row-baseline.c.json" 1 ""
    expect_fault fault-row-baseline "$WORK/fault-row-baseline.c.json" trap \
        "trap: 0xc22c: rlwimi r3,r8,4,24,27 reads r3, which holds unknown constant bits (mask 0x000000000000000f)" \
        78
    jq -c 'del(.steps[-1].fault)' "$WORK/fault-row-baseline.c.json" \
        >"$WORK/fault-row-dropped.json"
    run_case fault-row-dropped 1 "missing field at \$/steps[77]/fault" -- \
        "$TRACECMP" "$REFERENCE_ROOT/COU200/trace-PEP.json" \
        "$WORK/fault-row-dropped.json"
fi

if enabled scv-fallback; then
    root=$(copy_program_tree scv-fallback ORD100C)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.kind == "unknown-result-scv") | .word.value) = "0x440000e2"'
    program_object_run scv-fallback ORD100C PEP "$root" \
        "$WORK/scv-fallback.c.json" 1 "system call scv r10=1604976"
    expect_fault scv-fallback "$WORK/scv-fallback.c.json" boundary \
        "system call scv r10=1604976" 187
    run_case scv-fallback-cmp 1 "value differs at \$/phases[0]/stop/reason" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ORD100C/trace-PEP.json" \
        "$WORK/scv-fallback.c.json"
fi

if enabled boundary-helper; then
    root=$(copy_program_tree boundary-helper ART801)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.kind == "boundary-helper") | select(.word.value == "0x4b800833") | .word.value) = "0x4b800834"'
    program_object_run boundary-helper ART801 PEP "$root" \
        "$WORK/boundary-helper.c.json" 1 "system helper bla 0x4B800834"
    expect_fault boundary-helper "$WORK/boundary-helper.c.json" boundary \
        "system helper bla 0x4B800834" 41
    run_case boundary-helper-cmp 1 \
        "value differs at \$/phases[0]/stop/reason" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART801/trace-PEP.json" \
        "$WORK/boundary-helper.c.json"
fi

if enabled boundary-text; then
    root=$(copy_program_tree boundary-text ART202)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.kind == "boundary") | select(.import == "_QRNX_GET_CURRUSER") | .import) = "_QRNX_GET_CURRUSER_X"'
    program_object_run boundary-text ART202 PEP "$root" \
        "$WORK/boundary-text.c.json" 1 \
        "runtime import _QRNX_GET_CURRUSER_X (from 0x417c)"
    expect_fault boundary-text "$WORK/boundary-text.c.json" boundary \
        "runtime import _QRNX_GET_CURRUSER_X (from 0x417c)" 1133
    run_case boundary-text-cmp 1 \
        "value differs at \$/phases[0]/stop/reason" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART202/trace-PEP.json" \
        "$WORK/boundary-text.c.json"
fi

# ---- task 125: structured returns, call sites and the ART201 parameter --
# The buffer-return and call-site mutations are valid semantic changes: they
# run to a trace and assert that trace's fault row, then assert the first
# comparator difference and its exact expected/actual row.  The occurrence-LR
# mutation is a recording mismatch and must fail before a trace exists.  The
# scratch ART201 setups are copied and rehashed with an explicit digest.

if enabled structured-return-ord100; then
    root=$(copy_program_tree structured-return-ord100 ORD100)
    edit_recording "$root" \
        '(.rules[] | select(.id == "GETCUSNAME") | .returns.bytes[0]) = 65'
    program_object_run structured-return-ord100 ORD100 PEP "$root" \
        "$WORK/structured-return-ord100.c.json" 1 ""
    expect_fault structured-return-ord100 \
        "$WORK/structured-return-ord100.c.json" trap \
        "trap: 0xf720: cmpwi cr4,r10,100 reads r10, which holds unknown constant bits (mask 0xffffffffffffffff)" \
        2395
    run_case structured-return-ord100-cmp 1 \
        "value differs at \$/steps[2086]/after/mem_writes[0]/hex" \
        "expected: \"404040404040404040404040404040404040404040404040404040404040\"" \
        "actual:   \"414040404040404040404040404040404040404040404040404040404040\"" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ORD100/trace-PEP.json" \
        "$WORK/structured-return-ord100.c.json"
fi

if enabled structured-return-art201; then
    root=$(copy_program_tree structured-return-art201 ART201)
    edit_recording "$root" \
        '(.rules[] | select(.id == "GETARTDESC") | .returns.bytes[0]) = 228'
    program_object_run structured-return-art201 ART201 PEP "$root" \
        "$WORK/structured-return-art201.c.json" 1 ""
    expect_fault structured-return-art201 \
        "$WORK/structured-return-art201.c.json" trap \
        "trap: 0x47d8: selri r3,r7,0,xer41 reads r7, which holds unknown constant bits (mask 0xffffffffffffffff)" \
        2124
    run_case structured-return-art201-cmp 1 \
        "value differs at \$/steps[1653]/after/mem_writes[5]/hex" \
        "expected: \"e3c1d3c1c4d9d640c2d6e2c3c840f5f0f0e64040404040404040404040404040404040404040404040404040404040404040\"" \
        "actual:   \"e4c1d3c1c4d9d640c2d6e2c3c840f5f0f0e64040404040404040404040404040404040404040404040404040404040404040\"" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART201/trace-PEP.json" \
        "$WORK/structured-return-art201.c.json"
fi

if enabled call-site; then
    root=$(copy_program_tree call-site ART201)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.rule == "_QRNX_WS_WRITE@0x58dc") | .site.value) = "0x00000000000058e0"'
    program_object_run call-site ART201 PEP "$root" \
        "$WORK/call-site.c.json" 1 \
        "runtime import _QRNX_WS_WRITE (from 0x58dc)"
    expect_fault call-site "$WORK/call-site.c.json" boundary \
        "runtime import _QRNX_WS_WRITE (from 0x58dc)" 1599
    run_case call-site-cmp 1 \
        "value differs at \$/phases[0]/step_count" \
        "expected: 2124" "actual:   1599" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART201/trace-PEP.json" \
        "$WORK/call-site.c.json"
fi

if enabled call-site-lr; then
    root=$(copy_program_tree call-site-lr ART201)
    edit_recording "$root" \
        '(.rules[] | select(.id == "_QRNX_WS_WRITE@0x58dc") | .occurrences["art201-PEP"][0].lr.value) = "0x0000000000009238"'
    run_case call-site-lr 1 \
        "call inputs differ from the recording:" "0x0000000000009238" -- \
        "$PPCRUN" --obj "$OBJECT_ROOT/ART201.obj" \
        --setup "$REFERENCE/ART201/setup.json" \
        --setup-sha256 "$(cut -d' ' -f1 "$REFERENCE/ART201/setup.sha256")" \
        --recording "$root" --entry PEP --trace "$WORK/call-site-lr.c.json"
    no_trace call-site-lr "$WORK/call-site-lr.c.json"
fi

if enabled site-mode-mismatch; then
    root=$(copy_program_tree site-mode-mismatch ART201)
    edit_entry "$root" entry-PEP.json \
        '(.stubs[] | select(.rule == "_QRNX_WS_WRITE@0x58dc") | .mode) = "import"'
    run_case site-mode-mismatch 1 \
        "does not match rule _QRNX_WS_WRITE@0x58dc kind call-site" -- \
        "$PPCRUN" --obj "$OBJECT_ROOT/ART201.obj" \
        --setup "$REFERENCE/ART201/setup.json" \
        --setup-sha256 "$(cut -d' ' -f1 "$REFERENCE/ART201/setup.sha256")" \
        --recording "$root" --entry PEP --trace "$WORK/site-mode-mismatch.c.json"
    no_trace site-mode-mismatch "$WORK/site-mode-mismatch.c.json"
fi

if enabled param-removed; then
    setup="$WORK/art201-param-removed.json"
    cp "$REFERENCE/ART201/setup.json" "$setup"
    jq -c '.memory.pep_argument.parameters = []
           | .memory.pep_argument.parameter_count = 0' "$setup" >"$setup.tmp"
    mv "$setup.tmp" "$setup"
    setup_sha=$(sha256sum "$setup" | cut -d' ' -f1)
    program_object_run_setup param-removed ART201 PEP "$REFERENCE_ROOT/ART201" \
        "$WORK/param-removed.c.json" 1 "$setup" "$setup_sha" \
        "trap: 0x5960: rldimi r4,r5,16,0 reads r4, which holds unknown constant bits (mask 0x000000000000ffff)"
    expect_fault param-removed "$WORK/param-removed.c.json" trap \
        "trap: 0x5960: rldimi r4,r5,16,0 reads r4, which holds unknown constant bits (mask 0x000000000000ffff)" \
        1603
    run_case param-removed-cmp 1 \
        "value differs at \$/phases[0]/step_count" "expected: 2124" \
        "actual:   1603" -- \
        "$TRACECMP" "$REFERENCE_ROOT/ART201/trace-PEP.json" \
        "$WORK/param-removed.c.json"
fi

if enabled param-changed; then
    setup="$WORK/art201-param-changed.json"
    cp "$REFERENCE/ART201/setup.json" "$setup"
    jq -c '.memory.pep_argument.parameters[0] = "c1f0f0f14041"' \
        "$setup" >"$setup.tmp"
    mv "$setup.tmp" "$setup"
    setup_sha=$(sha256sum "$setup" | cut -d' ' -f1)
    run_case param-changed 1 "call inputs differ from the recording:" \
        "c1f0f0f14041" -- \
        "$PPCRUN" --obj "$OBJECT_ROOT/ART201.obj" --setup "$setup" \
        --setup-sha256 "$setup_sha" --recording "$REFERENCE_ROOT/ART201" \
        --entry PEP --trace "$WORK/param-changed.c.json"
    no_trace param-changed "$WORK/param-changed.c.json"
fi

# The builder must construct the PEP argument descriptor, parameter bytes and
# unknown region only for PEP; the user entry keeps its own r3=0 start.
expect_param_scope() {
    label=$1
    trace=$2
    kind=$3
    cases=$((cases + 1))
    if [ ! -f "$trace" ]; then
        failures=$((failures + 1))
        echo "obj11-negative $label: FAIL: missing trace"
        return
    fi
    if [ "$kind" = pep ]; then
        count=$(grep -o c1f0f0f14040 "$trace" | wc -l | tr -d ' ')
        windows=$(jq -r '[.steps[] | select(.inputs.windows != null)
            | .inputs.windows[] | select(.base.value == "0x0000000000300000")]
            | length' "$trace")
        r3=$(jq -r '[.steps[] | select(.kind == "boundary")
            | .inputs.registers[]? | select(.reg == 3) | .value.value][0]' "$trace")
        unknown=$(jq -r '[.steps[] | select(.inputs.windows != null)
            | .inputs.windows[] | select(.base.value == "0x0000000000300000")
            | .unknown_offsets[]] | unique | length' "$trace")
        if [ "$count" = 0 ] || [ "$windows" = 0 ] || [ "$r3" != "0x0000000000300000" ] \
                || [ "$unknown" -lt 16 ]; then
            failures=$((failures + 1))
            echo "obj11-negative $label: FAIL: param count=$count windows=$windows r3=$r3 unknown=$unknown"
            return
        fi
        echo "obj11-negative $label: PEP descriptor/bytes/unknownness, OK"
    else
        count=$(grep -o c1f0f0f14040 "$trace" | wc -l | tr -d ' ')
        windows=$(jq -r '[.steps[] | select(.inputs.windows != null)
            | .inputs.windows[] | select(.base.value == "0x0000000000300000")]
            | length' "$trace")
        r3=$(jq -r '[.steps[] | select(.kind == "boundary")
            | .inputs.registers[]? | select(.reg == 3) | .value.value][0]' "$trace")
        if [ "$count" -ne 0 ] || [ "$windows" -ne 0 ] \
                || [ "$r3" != "0x0000000000000000" ]; then
            failures=$((failures + 1))
            echo "obj11-negative $label: FAIL: user param count=$count windows=$windows r3=$r3"
            return
        fi
        echo "obj11-negative $label: user entry keeps its own initialization, OK"
    fi
}

if enabled param-scope; then
    program_object_run param-scope-pep ART201 PEP "$REFERENCE_ROOT/ART201" \
        "$WORK/param-scope-pep.c.json" 1 ""
    expect_param_scope param-scope-pep "$WORK/param-scope-pep.c.json" pep
    program_object_run param-scope-user ART201 ART201 \
        "$REFERENCE_ROOT/ART201" "$WORK/param-scope-user.c.json" 1 ""
    expect_param_scope param-scope-user "$WORK/param-scope-user.c.json" user
fi

# ---- comparator: dropped step and wrong phase --------------------------
jq -c 'del(.steps[3])' "$WORK/baseline.c.json" >"$WORK/dropped.json"
run trace-dropped-row 1 "array length differs at \$/steps" -- \
    "$TRACECMP" "$REFERENCE_ROOT/$PROGRAM/trace-$ENTRY.json" \
    "$WORK/dropped.json"
jq -c '.stop.phase = "service"' "$WORK/baseline.c.json" \
    >"$WORK/wrong-phase.json"
run trace-wrong-stop-phase 1 "value differs at \$/stop/phase" -- \
    "$TRACECMP" "$REFERENCE_ROOT/$PROGRAM/trace-$ENTRY.json" \
    "$WORK/wrong-phase.json"

# ---- driver self-tests -------------------------------------------------
self_test() {
    mode=$1
    fake="$WORK/fake-$mode"
    case "$mode" in
        kill)
            printf '#!/bin/sh\nkill -KILL $$\n' >"$fake"
            ;;
        sanitizer)
            printf '#!/bin/sh\necho "LeakSanitizer: planted leak" >&2\nexit 1\n' >"$fake"
            ;;
        *) echo "obj11-negative: bad self-test mode $mode" >&2; exit 2 ;;
    esac
    chmod +x "$fake"
    cases=$((cases + 1))
    if sh "$0" --ppcrun "$fake" --tracecmp "$TRACECMP" \
            --reference-root "$REFERENCE_ROOT" --reference "$REFERENCE" \
            --object-root "$OBJECT_ROOT" --work "$WORK/self-$mode" \
            --timeout 30 --only plan-1.0 \
            >"$WORK/self-$mode.out" 2>"$WORK/self-$mode.err"; then
        failures=$((failures + 1))
        echo "obj11-negative self-$mode: FAIL: accepted the substitute"
    else
        echo "obj11-negative self-$mode: OK (rejected)"
    fi
}

if [ "$SELF_TEST" -eq 1 ]; then
    self_test kill
    self_test sanitizer
fi

if [ "$failures" -ne 0 ]; then
    echo "obj11-negative: FAIL ($cases cases, $failures failure(s))"
    exit 1
fi
echo "obj11-negative: PASS ($cases cases)"
