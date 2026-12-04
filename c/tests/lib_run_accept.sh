#!/bin/sh
# End-to-end and negative acceptance tests for:
#   ppcrun --lib [LIB=]DIR|SAVF --pgm [LIB/]NAME
# Verifies all 18 passing programs run with zero --service, zero --srvpgm,
# zero --file, zero --dspf, zero --dspf-ref, and zero --child-pgm flags.
set -eu

PPCRUN=
WORK=
IBMISTORE=

while [ $# -gt 0 ]; do
    case "$1" in
        --ppcrun) PPCRUN=$2; shift 2 ;;
        --work) WORK=$2; shift 2 ;;
        --ibmistore) IBMISTORE=$2; shift 2 ;;
        *)
            echo "usage: $0 --ppcrun BIN --work DIR --ibmistore BIN" >&2
            exit 2
            ;;
    esac
done
[ -x "$PPCRUN" ] && [ -n "$WORK" ] && [ -x "$IBMISTORE" ] || {
    echo "usage: $0 --ppcrun BIN --work DIR --ibmistore BIN" >&2
    exit 2
}

c_root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
repo_root=$(CDPATH= cd "$c_root/.." && pwd)
mcontobi="$repo_root/objects/mcontobi"
mconsj="$repo_root/objects/mconsjlennon"
layouts="$repo_root/reference/native/layouts.tsv"
keys="$repo_root/reference/native/keys.tsv"

rm -rf "$WORK"
mkdir -p "$WORK"

run_expect_ok() {
    label=$1
    shift
    out="$WORK/$label.out"
    err="$WORK/$label.err"
    if ! "$PPCRUN" "$@" >"$out" 2>"$err"; then
        echo "FAIL [$label]: ppcrun exited non-zero:" >&2
        cat "$err" >&2
        cat "$out" >&2
        exit 1
    fi
    if ! grep -q "0xfffffff0: return sentinel" "$out"; then
        echo "FAIL [$label]: did not reach return sentinel:" >&2
        cat "$out" >&2
        exit 1
    fi
}

run_expect_fail() {
    label=$1
    want_rc=$2
    want_msg=$3
    shift 3
    out="$WORK/neg_$label.out"
    err="$WORK/neg_$label.err"
    rc=0
    "$PPCRUN" "$@" >"$out" 2>"$err" || rc=$?
    if [ "$rc" -ne "$want_rc" ]; then
        echo "FAIL [neg:$label]: rc=$rc, expected $want_rc" >&2
        cat "$err" >&2
        exit 1
    fi
    if ! grep -q -- "$want_msg" "$err"; then
        echo "FAIL [neg:$label]: stderr missing '$want_msg':" >&2
        cat "$err" >&2
        exit 1
    fi
}

# Prepare all test stores via the existing prepare hooks so lib-run-test is
# self-contained even from a clean build directory.
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_addart.sh" prepare "$WORK" ADDART >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_srvpgm.sh" prepare "$WORK" ART201 >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_srvpgm.sh" prepare "$WORK" ART202 >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_art801.sh" prepare "$WORK" ART801 >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_cou200.sh" prepare "$WORK" COU200 >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_ord100.sh" prepare "$WORK" ORD100 >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_srvpgm.sh" prepare "$WORK" ORD101 >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_ord201.sh" prepare "$WORK" ORD201 >/dev/null
IBMISTORE="$IBMISTORE" sh "$c_root/tests/progress_ord202.sh" prepare "$WORK" ORD202 >/dev/null
mkdir -p "$WORK/addart" "$WORK/art801" "$WORK/cou200" "$WORK/cl_files" "$WORK/ord900"
cp -a "$c_root/build/progress-files/addart/." "$WORK/addart/"
cp -a "$c_root/build/progress-files/art801/." "$WORK/art801/"
cp -a "$c_root/build/progress-files/cou200/." "$WORK/cou200/"
cp -a "$c_root/build/progress-files/ord100/." "$WORK/cl_files/"
cp -a "$c_root/build/progress-files/ord900/." "$WORK/ord900/"
printf 'PACKED:6:0:60719\n' >"$WORK/ord900/LASTORDNO.dtaara"
rm -rf "$WORK/cl_files/TMPDETORD"

# 1. Simple RPG + qualified LIB/PGM + IBMI_LIBL zero-flag invocation
run_expect_ok ADDNUM \
    --lib "ROBKRAUDY2=$mcontobi" --pgm ROBKRAUDY2/ADDNUM
IBMI_LIBL="ROBKRAUDY2=$mcontobi" "$PPCRUN" --pgm ADDNUM >"$WORK/ADDNUM_ENV.out" 2>"$WORK/ADDNUM_ENV.err"
grep -q "0xfffffff0: return sentinel" "$WORK/ADDNUM_ENV.out"

# 2. ADDART (auto SQL INSERT on writable ARTICLE, default wall-clock timestamp)
run_expect_ok ADDART \
    --lib "$mcontobi" --lib "$WORK/addart" \
    --pgm ADDART

# 3. ART201 & ART202 (auto *SRVPGM + files + DSPF + refs + services + default job user)
run_expect_ok ART201 \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/art201" \
    --lib "$c_root/tests/dspf" \
    --pgm ART201 --pep-arg c1f0f0f14040 \
    --dspf-script "ART201D=$c_root/tests/dspf/ord202-f3.script"

run_expect_ok ART202 \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/art202" \
    --lib "$c_root/tests/dspf" \
    --pgm ART202 --pep-arg 00001f \
    --dspf-script "ART202D=$c_root/tests/dspf/ord202-f3.script"

# 4. ART801 (auto C runtime + SQL UPDATE)
run_expect_ok ART801 \
    --lib "$mcontobi" --lib "$WORK/art801" --pgm ART801

# 5. COU200 (auto OPM RPG + writable COUNTRY + COU200D)
run_expect_ok COU200 \
    --lib "$mcontobi" --lib "$WORK/cou200" --lib "$c_root/tests/dspf" \
    --pgm COU200 --dspf-script "COU200D=$c_root/tests/dspf/cou200-edit.script"

# 6. LOG100 (ROBKRAUDY2 library propagated to INFDS+0x5C + user space SAMLOG/ROBKRAUDY2)
run_expect_ok LOG100 \
    --lib "$mcontobi" --lib "ROBKRAUDY2=$c_root/build/progress-files" \
    --pgm LOG100 --user-space-out "$WORK/LOG100.spaces.json"
grep -q 'e2c1d4d3d6c740404040d9d6c2d2d9c1e4c4e8f2' "$WORK/LOG100.spaces.json"

# 7. ORD100 (auto 3 *SRVPGMs + 8 DB files + 3 DSPFs + 19 services + default job user)
run_expect_ok ORD100 \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/ord100" \
    --lib "$c_root/tests/dspf" \
    --pgm ORD100 --pep-arg 00000f \
    --dspf-script "ORD100D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "ART301D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "CUS301D=$c_root/tests/dspf/ord201-f3.script"

# 8. ORD101, ORD201, ORD202
run_expect_ok ORD101 \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/ord101" \
    --lib "$c_root/tests/dspf" \
    --pgm ORD101 --pep-arg 0000001f \
    --dspf-script "ORD101D=$c_root/tests/dspf/ord202-f3.script"

run_expect_ok ORD201 \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/ord201" \
    --lib "$c_root/tests/dspf" \
    --pgm ORD201 \
    --dspf-script "ORD201D=$c_root/tests/dspf/ord201-f3.script"

run_expect_ok ORD202 \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/ord202" \
    --lib "$c_root/tests/dspf" \
    --pgm ORD202 --pep-arg 0000001f \
    --dspf-script "ORD202D=$c_root/tests/dspf/ord202-f3.script"

# 9. ORD900 (zero --data-area: resolves persistent LASTORDNO.dtaara from *LIBL and writes back 31)
IBMI_LIBL="$mcontobi:$WORK/ord900" "$PPCRUN" --pgm ORD900 \
    --data-area-out "$WORK/ORD900.da" >"$WORK/ORD900.out" 2>"$WORK/ORD900.err"
grep -q "0xfffffff0: return sentinel" "$WORK/ORD900.out"
grep -q "LASTORDNO	0000031f" "$WORK/ORD900.da"
grep -qx "PACKED:6:0:31" "$WORK/ord900/LASTORDNO.dtaara"

# 9b. ORD900 with native binary *DTAARA directly from IBM i SAVF (zero .dtaara sidecar!)
mkdir -p "$WORK/ord900_native"
cp -a "$c_root/build/progress-files/ord900/." "$WORK/ord900_native/"
rm -f "$WORK/ord900_native/LASTORDNO.dtaara"
IBMI_LIBL="$mcontobi:$repo_root/runtime_dumps/2026-11-24/savf-objects/ROBKRAUDY2_DTAARA.savf:$WORK/ord900_native" \
    "$PPCRUN" --pgm ORD900 \
    --data-area-out "$WORK/ORD900_native.da" >"$WORK/ORD900_native.out" 2>"$WORK/ORD900_native.err"
grep -q "0xfffffff0: return sentinel" "$WORK/ORD900_native.out"
grep -q "LASTORDNO	0000031f" "$WORK/ORD900_native.da"

# 9c. Pure native SAVF execution (zero .dds, zero .dtaara, zero pre-built store dirs!)
SAVF_DIR="$repo_root/runtime_dumps/2026-11-24/savf-objects"
run_expect_ok ADDART_NATIVE_SAVF \
    --lib "$mcontobi" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_PFS.savf" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_LFS.savf" \
    --pgm ADDART --job-timestamp 2026-11-24-21.00.00.000000

run_expect_ok ART801_NATIVE_SAVF \
    --lib "$mcontobi" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_PFS.savf" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_LFS.savf" \
    --pgm ART801 --pep-arg c1f0f0f14040

IBMI_LIBL="$mcontobi:ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_PFS.savf:ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_LFS.savf:ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_DTAARA.savf" \
    "$PPCRUN" --pgm ORD900 \
    --data-area-out "$WORK/ORD900_pure_savf.da" >"$WORK/ORD900_pure_savf.out" 2>"$WORK/ORD900_pure_savf.err"
grep -q "0xfffffff0: return sentinel" "$WORK/ORD900_pure_savf.out"
grep -q "LASTORDNO	0000000f" "$WORK/ORD900_pure_savf.da"

# 9d. Pure native DSPF SAVF execution (zero .dspf.dds, zero --dspf-ref PF DDS!)
mkdir -p "$WORK/cou200_native_dspf"
cp -a "$c_root/build/progress-files/cou200/." "$WORK/cou200_native_dspf/"
run_expect_ok COU200_NATIVE_DSPF \
    --lib "$mcontobi" --lib "$WORK/cou200_native_dspf" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_DSPFS.savf" \
    --pgm COU200 --dspf-script "COU200D=$c_root/tests/dspf/cou200-edit.script"

run_expect_ok ORD201_NATIVE_DSPF \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/ord201" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_DSPFS.savf" \
    --pgm ORD201 --dspf-script "ORD201D=$c_root/tests/dspf/ord201-f3.script"

run_expect_ok ORD202_NATIVE_DSPF \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/ord202" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_DSPFS.savf" \
    --pgm ORD202 --pep-arg 0000001f \
    --dspf-script "ORD202D=$c_root/tests/dspf/ord202-f3.script"

run_expect_ok ART201_NATIVE_DSPF \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/art201" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_DSPFS.savf" \
    --pgm ART201 --pep-arg c1f0f0f14040 \
    --dspf-script "ART201D=$c_root/tests/dspf/ord202-f3.script"

run_expect_ok COU200_PURE_SAVF \
    --lib "$mcontobi" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_PFS.savf" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_DSPFS.savf" \
    --pgm COU200 --dspf-script "COU200D=$c_root/tests/dspf/ord202-f3.script"

run_expect_ok ORD201_PURE_SAVF \
    --lib "$mcontobi" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_PFS.savf" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_LFS.savf" \
    --lib "ROBKRAUDY2=$SAVF_DIR/ROBKRAUDY2_DSPFS.savf" \
    --pgm ORD201 --dspf-script "ORD201D=$c_root/tests/dspf/ord202-f3.script"

# 9e. Phase 2 end-to-end: RPG->RPG dynamic CALL (ORD201 opt 5 -> ORD202 -> return)
#     and mixed-object native SAVF (T_P2ABI: PF+DSPF+PGM in one SAVF).
printf 'input SFL01 RRN=1 OPT01=5\nexfmt CTL01 AID=Enter\nexfmt CTL01 AID=F3\n' \
    >"$WORK/ord201-call-ord202.script"
printf 'exfmt CTL01 AID=F3\n' >"$WORK/ord202-exit.script"
run_expect_ok ORD201_CALL_ORD202 \
    --lib "$mcontobi" --lib "$c_root/build/progress-files/ord201" \
    --lib "$c_root/tests/dspf" --pgm ORD201 \
    --dspf-script "ORD201D=$WORK/ord201-call-ord202.script" \
    --dspf-script "ORD202D=$WORK/ord202-exit.script" \
    --service-log "$WORK/ord201_call_ord202.jsonl"
grep -q '"program":"ORD202"' "$WORK/ord201_call_ord202.jsonl"
grep -q '"handler":"ws-readc"' "$WORK/ord201_call_ord202.jsonl"
grep -q '"handler":"ws-update"' "$WORK/ord201_call_ord202.jsonl"
grep -q '"handler":"zoned-to-packed-r3"' "$WORK/ord201_call_ord202.jsonl"

run_expect_ok T_P2ABI_PURE_SAVF \
    --lib "$repo_root/runtime_dumps/2026-11-25/phase2-abi/ROBKRAUDYB_PHASE2_ABI.savf" \
    --pgm T_P2ABI \
    --dspf-script "T_P2DSP=$c_root/tests/dspf/ord202-f3.script" \
    --service-log "$WORK/t_p2abi.jsonl"
grep -q '"handler":"db-feod"' "$WORK/t_p2abi.jsonl"
grep -q '"handler":"ws-chain"' "$WORK/t_p2abi.jsonl"
grep -q '"handler":"qmhrcvpm"' "$WORK/t_p2abi.jsonl"

# 10. ORD100C2 -> ORD100 (zero --cl-job, zero --qtemp, zero --job-user; MONMSG CPF0000 handles empty QTEMP!)
run_expect_ok ORD100C2 \
    --lib "ROBKRAUDY2=$mcontobi" --lib "ROBKRAUDY2=$WORK/cl_files" \
    --lib "$c_root/tests/dspf" \
    --pgm ORD100C2 \
    --dspf-script "ORD100D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "ART301D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "CUS301D=$c_root/tests/dspf/ord201-f3.script"

# 11. ORD100C -> ORD100 (zero --cl-job, zero var CUID, zero --qtemp, zero --job-user; live &CUID + MONMSG!)
run_expect_ok ORD100C \
    --lib "ROBKRAUDY2=$mcontobi" --lib "ROBKRAUDY2=$WORK/cl_files" \
    --lib "$c_root/tests/dspf" --pgm ORD100C --pep-arg 00000f \
    --service-log "$WORK/ord100c.services.jsonl" \
    --dspf-script "ORD100D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "ART301D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "CUS301D=$c_root/tests/dspf/ord201-f3.script"
grep -q '"handler":"ws-exfmt"' "$WORK/ord100c.services.jsonl"

# 12. OPM -> ORD100C -> ORD100 (3-level CALL via IBMI_LIBL, zero --cl-job, zero --qtemp, zero --job-user!)
IBMI_LIBL="ROBKRAUDY2=$mcontobi:ROBKRAUDY2=$WORK/cl_files:$c_root/tests/dspf" \
    IBMI_USER=ROBKRAUDY "$PPCRUN" --pgm OPM --pep-arg 00000f \
    --service-log "$WORK/opm.services.jsonl" \
    --dspf-script "ORD100D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "ART301D=$c_root/tests/dspf/ord202-f3.script" \
    --dspf-script "CUS301D=$c_root/tests/dspf/ord201-f3.script" \
    >"$WORK/OPM.out" 2>"$WORK/OPM.err"
grep -q "0xfffffff0: return sentinel" "$WORK/OPM.out"
grep -q '"handler":"ws-exfmt"' "$WORK/opm.services.jsonl"

# 13. McOnSJLennon directly from SAVFs (zero extracted .obj files!)
run_expect_ok BTIR \
    --lib "$mconsj" --lib "$c_root/tests/mconsjlennon" \
    --pgm BTIR --dspf-script "BTID=$c_root/tests/mconsjlennon/btir-roll.script"

run_expect_ok BOOTH \
    --lib "$mconsj" --lib "$c_root/tests/mconsjlennon" \
    --pgm BOOTH --dspf-script "BOOTH=$c_root/tests/mconsjlennon/booth-flow.script"

run_expect_ok DATEADJR_SAVF \
    --lib "$mconsj/ROBKRAUDYB_DATEADJR.savf" --pgm DATEADJR \
    --pep-arg f2f0f2f660f1f160f2f2 --pep-arg 40404040404040404040 \
    --pep-arg 00010f --pep-arg 5cc4c1e8e24040 \
    --pep-arg 5cc9e2d6404040404040 --pep-arg 5cc9e2d6404040404040

run_expect_ok DATEADJR_DIR \
    --lib "$mconsj" --pgm DATEADJR \
    --pep-arg f2f0f2f660f1f160f2f2 --pep-arg 40404040404040404040 \
    --pep-arg 00010f --pep-arg 5cc4c1e8e24040 \
    --pep-arg 5cc9e2d6404040404040 --pep-arg 5cc9e2d6404040404040

run_expect_ok DATEADJC_SAVF \
    --lib "$mconsj" --pgm DATEADJC \
    --pep-arg 40404040 --pep-arg 404040

# 13b. ORD500C runs live through CHGVAR to step 671 and stops cleanly at third-party CVTSPLPDF
rc=0
"$PPCRUN" --lib "$mcontobi" --pgm ORD500C \
    --pep-arg f0f0f0f0f1 --pep-arg 61a3949761404040 \
    >"$WORK/ORD500C.out" 2>"$WORK/ORD500C.err" || rc=$?
if [ "$rc" -ne 1 ] || ! grep -q "third-party command not modelled: CVTSPLPDF" "$WORK/ORD500C.out"; then
    echo "FAIL [ORD500C]: expected clean stop at CVTSPLPDF (rc=$rc):" >&2
    cat "$WORK/ORD500C.out" >&2
    cat "$WORK/ORD500C.err" >&2
    exit 1
fi

# 14. --services auto with --obj
run_expect_ok ADDNUM_OBJ_AUTO \
    --obj "$mcontobi/ADDNUM.obj" --entry PEP --no-recording --services auto

# 15. Wave 1 corpus: IBM__ibmi-company_system (MIT, pure SAVF with seeded Db2 tables)
#     4 programs (MYPGM, DEPTS, EMPLOYEES, NEWEMP) + *SRVPGM EMPDET + full multi-PGM chain
csys_savf="$repo_root/objects/company_system/COMPANY_SYS.savf"
run_expect_ok CSYS_MYPGM \
    --lib "$csys_savf" --pgm MYPGM

run_expect_ok CSYS_EMPLOYEES \
    --lib "$csys_savf" --pgm EMPLOYEES --pep-arg c1f0f0 \
    --dspf-script "EMPS=$c_root/tests/dspf/company-emps-f12.script"

run_expect_ok CSYS_NEWEMP \
    --lib "$csys_savf" --pgm NEWEMP --pep-arg c1f0f0 \
    --dspf-script "NEMP=$c_root/tests/dspf/company-newemp-create.script"

run_expect_ok CSYS_DEPTS_CHAIN \
    --lib "$csys_savf" --pgm DEPTS \
    --dspf-script "DEPTS=$c_root/tests/dspf/company-depts-full.script" \
    --dspf-script "NEMP=$c_root/tests/dspf/company-newemp-create.script" \
    --dspf-script "EMPS=$c_root/tests/dspf/company-emps-dsply.script" \
    --service-log "$WORK/csys_depts_chain.jsonl"
grep -q '"program":"NEWEMP"' "$WORK/csys_depts_chain.jsonl"
grep -q '"program":"EMPLOYEES"' "$WORK/csys_depts_chain.jsonl"

# 16. Wave 2 corpus: ScottKlement__invoice (BSD-2-Clause, pure SAVF with 6 seeded tables)
#     6 programs (ITMINQR, CUSTINQR, INVINQR, INVENTR, INVINQ2R, INVENT2R) + 2.1MB *SRVPGM INVOICE
inv_savf="$repo_root/objects/invoice/INVOICE.savf"
run_expect_ok INV_ITMINQR \
    --lib "$inv_savf" --pgm ITMINQR \
    --dspf-script "ITMINQD=$c_root/tests/dspf/invoice-itminqr-f3.script"

run_expect_ok INV_CUSTINQR \
    --lib "$inv_savf" --pgm CUSTINQR \
    --dspf-script "CUSTINQD=$c_root/tests/dspf/invoice-custinqr-f3.script"

run_expect_ok INV_INVINQR \
    --lib "$inv_savf" --pgm INVINQR \
    --dspf-script "INVINQD=$c_root/tests/dspf/invoice-invinqr-10001.script"

run_expect_ok INV_INVENTR \
    --lib "$inv_savf" --pgm INVENTR \
    --dspf-script "INVENTD=$c_root/tests/dspf/invoice-inventr-f3.script"

run_expect_ok INV_INVINQ2R \
    --lib "$inv_savf" --pgm INVINQ2R \
    --dspf-script "INVINQ2D=$c_root/tests/dspf/invoice-invinq2r-10001.script"

run_expect_ok INV_INVENT2R \
    --lib "$inv_savf" --pgm INVENT2R \
    --dspf-script "INVENTD=$c_root/tests/dspf/invoice-inventr-f3.script"

# Negative tests (fail-closed checks)
unset IBMI_LIBL || true
unset IBMI_USER || true
run_expect_fail pgm_no_lib 2 "--pgm requires at least one --lib" \
    --pgm ADDNUM
run_expect_fail pgm_conflict_obj 2 "conflicts with" \
    --lib "$mcontobi" --pgm ADDNUM --obj "$mcontobi/ADDNUM.obj"
run_expect_fail bad_services_val 2 "--services only accepts 'auto'" \
    --lib "$mcontobi" --pgm ADDNUM --services bogus
run_expect_fail bad_pgm_slash 2 "malformed --pgm" \
    --lib "$mcontobi" --pgm A/B/C
run_expect_fail bad_lib_path 1 "cannot stat" \
    --lib /nonexistent/ibmi/lib --pgm ADDNUM
run_expect_fail missing_pgm 1 "not found in \*LIBL" \
    --lib "$mcontobi" --pgm NO_SUCH_PGM
printf 'corrupt-savf-data' >"$WORK/corrupt.savf"
run_expect_fail corrupt_savf 1 "SAVF size must be" \
    --lib "$WORK/corrupt.savf" --pgm ANY

# Negative env + malformed .dtaara checks
rc=0
IBMI_USER=TOO_LONG_USER_NAME "$PPCRUN" --lib "$mcontobi" --pgm ADDNUM \
    >"$WORK/neg_env_user.out" 2>"$WORK/neg_env_user.err" || rc=$?
[ "$rc" -eq 2 ] && grep -q "exceeds 10 characters" "$WORK/neg_env_user.err"
rc=0
IBMI_LIBL=/nonexistent/ibmi/env/lib "$PPCRUN" --pgm ADDNUM \
    >"$WORK/neg_env_libl.out" 2>"$WORK/neg_env_libl.err" || rc=$?
[ "$rc" -eq 1 ] && grep -q "cannot stat" "$WORK/neg_env_libl.err"
mkdir -p "$WORK/bad_da"
cp -a "$c_root/build/progress-files/ord900/." "$WORK/bad_da/"
printf 'PACKED:6:0:notanumber\n' >"$WORK/bad_da/LASTORDNO.dtaara"
run_expect_fail bad_dtaara 1 "bad VALUE" \
    --lib "$mcontobi" --lib "$WORK/bad_da" --pgm ORD900

echo "lib-run-accept: PASS (29/29 programs + ORD500C CVTSPLPDF stop + 10 negative checks)"
