#!/bin/sh
# Enterprise IBM i Corpus Verification Harness (Pure POSIX sh, ZERO Python).
#
# Compiles and executes 4 realistic multi-component enterprise IBM i workloads
# end-to-end using c/build/ibmilib, c/build/ibmic, and c/build/ibmitermd:
#   1. Company System HR/Payroll Batch (DDS DEPT + EMP PF, SQLRPGLE batch raise
#      under STRCMTCTL + ROLBK dry-run + COMMIT live-run)
#   2. Northwind Order Processing (OVRDBF staging redirect + QCMDEXC dynamic
#      override + RPGLE exact packed decimal order total calculation)
#   3. RPGUnit-style *SRVPGM Test Suite (*SRVPGM business-rule assertions
#      invoked by a bound test driver program with pass/fail counts)
#   4. ORD500C-style Order Report to PDF Pipeline (RPGLE reading ORDHDR PF ->
#      externally-described ORDPRTF -> CVTSPLPDF -> valid PDF-1.4 validation)
#
# Optional operator flag:
#   --fetch-external   (disabled by default; never hits network unless passed)
#                      Lists/clones unvendored upstream IBM i reference repos
#                      into a scratch directory for manual operator smoke tests.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)
BUILD_DIR="$REPO_ROOT/c/build"
CC_BIN="${CC:-cc}"
FETCH_EXTERNAL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --root)
            REPO_ROOT="$2"
            shift 2
            ;;
        --build)
            BUILD_DIR="$2"
            shift 2
            ;;
        --cc)
            CC_BIN="$2"
            shift 2
            ;;
        --fetch-external)
            FETCH_EXTERNAL=1
            shift
            ;;
        -h|--help)
            printf 'usage: %s [--root DIR] [--build DIR] [--cc CC] [--fetch-external]\n' "$0"
            exit 0
            ;;
        *)
            printf 'enterprise_corpus_test: unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

IBMILIB="$BUILD_DIR/ibmilib"
IBMIC="$BUILD_DIR/ibmic"
IBMITERMD="$BUILD_DIR/ibmitermd"
INC_DIR="$REPO_ROOT/c/include"

fail() {
    printf 'enterprise_corpus_test: FAIL: %s\n' "$1" >&2
    exit 1
}

for bin in "$IBMILIB" "$IBMIC" "$IBMITERMD"; do
    [ -x "$bin" ] || fail "missing executable: $bin (run make -C c all)"
done
[ -d "$INC_DIR" ] || fail "missing include dir: $INC_DIR"

TMP_ROOT=$(mktemp -d /tmp/ibmi_corpus_XXXXXX)
cleanup() {
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT INT TERM

# =========================================================================
# Workload 1: Company System HR/Payroll Batch (DDS + SQLRPGLE + STRCMTCTL)
# =========================================================================

W1_LIB="$TMP_ROOT/w1_cohr"
W1_SRC="$TMP_ROOT/w1_src"
mkdir -p "$W1_LIB" "$W1_SRC"

cat >"$W1_SRC/DEPT.pf" <<'EOF'
     A                                      UNIQUE
     A          R DEPTREC
     A            DEPTNO         3A
     A            DEPTNM        20A
     A          K DEPTNO
EOF

cat >"$W1_SRC/EMP.pf" <<'EOF'
     A                                      UNIQUE
     A          R EMPREC
     A            EMPNO          6A
     A            DEPTNO         3A
     A            EMPNAME       20A
     A            SALARY         9P 2
     A          K EMPNO
EOF

"$IBMILIB" cl --src-root "$W1_SRC" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    "COHR=$W1_LIB" "CRTPF FILE(COHR/DEPT) SRCSTMF('DEPT.pf')" >/dev/null \
    || fail "W1: CRTPF DEPT failed"
"$IBMILIB" cl --src-root "$W1_SRC" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    "COHR=$W1_LIB" "CRTPF FILE(COHR/EMP) SRCSTMF('EMP.pf')" >/dev/null \
    || fail "W1: CRTPF EMP failed"

cat >"$W1_SRC/seed_hr.sql" <<'EOF'
INSERT INTO DEPT (DEPTNO, DEPTNM) VALUES ('D01', 'ENGINEERING');
INSERT INTO DEPT (DEPTNO, DEPTNM) VALUES ('D02', 'OPERATIONS');
INSERT INTO EMP (EMPNO, DEPTNO, EMPNAME, SALARY) VALUES ('E00001', 'D01', 'ADA LOVELACE', 100000.00);
INSERT INTO EMP (EMPNO, DEPTNO, EMPNAME, SALARY) VALUES ('E00002', 'D01', 'GRACE HOPPER', 120000.00);
INSERT INTO EMP (EMPNO, DEPTNO, EMPNAME, SALARY) VALUES ('E00003', 'D02', 'ALAN TURING', 90000.00);
EOF

"$IBMILIB" runsql "$W1_LIB" "$W1_SRC/seed_hr.sql" >/dev/null \
    || fail "W1: runsql seed_hr.sql failed"

cat >"$W1_SRC/PAYRAISE.sqlrpgle" <<'EOF'
**FREE
ctl-opt dftactgrp(*no) actgrp(*new);
dcl-f EMP disk usage(*input:*update) keyed commit;
dcl-s newSal packed(9:2) inz(0);
dcl-s total packed(11:2) inz(0);

setll *start EMP;
read EMP;
dow not %eof(EMP);
  if DEPTNO = 'D01';
    newSal = %dech(SALARY * 1.10 : 9 : 2);
    SALARY = newSal;
    update EMP;
  endif;
  total += SALARY;
  read EMP;
enddo;
dsply ('W1_RAISE_TOT=' + %char(total));
*inlr = *on;
return;
EOF

cat >"$W1_SRC/PAYCHK.sqlrpgle" <<'EOF'
**FREE
ctl-opt dftactgrp(*no) actgrp(*new);
dcl-f EMP disk usage(*input) keyed;
dcl-s total packed(11:2) inz(0);
setll *start EMP;
read EMP;
dow not %eof(EMP);
  total += SALARY;
  read EMP;
enddo;
dsply ('W1_CHK_TOT=' + %char(total));
*inlr = *on;
return;
EOF

"$IBMIC" --sql --lib-dir "$W1_LIB" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    -o "$W1_LIB/PAYRAISE.pgm.so" "$W1_SRC/PAYRAISE.sqlrpgle" \
    || fail "W1: ibmic PAYRAISE.sqlrpgle failed"
"$IBMIC" --sql --lib-dir "$W1_LIB" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    -o "$W1_LIB/PAYCHK.pgm.so" "$W1_SRC/PAYCHK.sqlrpgle" \
    || fail "W1: ibmic PAYCHK.sqlrpgle failed"

# Dry-run under STRCMTCTL + ROLBK -> total must remain 310000.00
W1_DRY=$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"1"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"STRCMTCTL LCKLVL(*CHG) CMTSCOPE(*JOB)"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"CALL COHR/PAYRAISE"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"ROLBK"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"ENDCMTCTL"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"CALL COHR/PAYCHK"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"SIGNOFF"}}' \
    | "$IBMITERMD" --headless --lib "COHR=$W1_LIB" --curlib COHR --src-dir "$W1_SRC") \
    || fail "W1: dry-run ibmitermd failed"

printf '%s\n' "$W1_DRY" | grep -q 'W1_RAISE_TOT=332000.00' \
    || fail "W1: dry-run expected W1_RAISE_TOT=332000.00"
printf '%s\n' "$W1_DRY" | grep -q 'W1_CHK_TOT=310000.00' \
    || fail "W1: dry-run ROLBK did not restore W1_CHK_TOT=310000.00"

# Live-run under STRCMTCTL + COMMIT -> total persists as 332000.00
W1_LIVE=$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"1"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"STRCMTCTL LCKLVL(*CHG) CMTSCOPE(*JOB)"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"CALL COHR/PAYRAISE"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"COMMIT"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"ENDCMTCTL"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"CALL COHR/PAYCHK"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"SIGNOFF"}}' \
    | "$IBMITERMD" --headless --lib "COHR=$W1_LIB" --curlib COHR --src-dir "$W1_SRC") \
    || fail "W1: live-run ibmitermd failed"

printf '%s\n' "$W1_LIVE" | grep -q 'W1_CHK_TOT=332000.00' \
    || fail "W1: live-run COMMIT did not persist W1_CHK_TOT=332000.00"

printf 'enterprise_corpus_test: [1/4] Company System HR/Payroll Batch (STRCMTCTL+ROLBK+COMMIT) PASS\n'

# =========================================================================
# Workload 2: Northwind Order Processing (OVRDBF + QCMDEXC + Packed Decimal)
# =========================================================================

W2_LIB="$TMP_ROOT/w2_nw"
W2_SRC="$TMP_ROOT/w2_src"
mkdir -p "$W2_LIB" "$W2_SRC"

cat >"$W2_SRC/seed_nw.sql" <<'EOF'
CREATE TABLE ORDLIVE (ORDID CHAR(6) PRIMARY KEY, ITEM CHAR(16), QTY DECIMAL(5,0), PRICE DECIMAL(9,2));
INSERT INTO ORDLIVE VALUES ('L10001', 'CHAI', 2, 18.00);
CREATE TABLE ORDSTG (ORDID CHAR(6) PRIMARY KEY, ITEM CHAR(16), QTY DECIMAL(5,0), PRICE DECIMAL(9,2));
INSERT INTO ORDSTG VALUES ('S20001', 'CHANG', 10, 19.50);
INSERT INTO ORDSTG VALUES ('S20002', 'ANISEED SYRUP', 7, 10.25);
INSERT INTO ORDSTG VALUES ('S20003', 'CAJUN SEASONING', 3, 22.15);
EOF

"$IBMILIB" runsql "$W2_LIB" "$W2_SRC/seed_nw.sql" >/dev/null \
    || fail "W2: runsql seed_nw.sql failed"

cat >"$W2_SRC/NWPROC.rpgle" <<'EOF'
**FREE
ctl-opt dftactgrp(*no) actgrp(*new);
dcl-pr QCMDEXC extpgm('QCMDEXC');
  cmd char(200) const;
  len packed(15:5) const;
end-pr;
dcl-f ORDLIVE disk usage(*input) keyed usropn;
dcl-s cmdStr varchar(200);
dcl-s cmdLen packed(15:5);
dcl-s lineTot packed(11:2) inz(0);
dcl-s grandTot packed(11:2) inz(0);
dcl-s rowCnt int(10) inz(0);

cmdStr = 'OVRDBF FILE(ORDLIVE) TOFILE(NWLIB/ORDSTG) OVRSCOPE(*JOB)';
cmdLen = %len(cmdStr);
QCMDEXC(cmdStr: cmdLen);

open ORDLIVE;
setll *start ORDLIVE;
read ORDLIVE;
dow not %eof(ORDLIVE);
  lineTot = %dech(QTY * PRICE : 11 : 2);
  grandTot += lineTot;
  rowCnt += 1;
  read ORDLIVE;
enddo;
close ORDLIVE;

cmdStr = 'DLTOVR FILE(ORDLIVE) LVL(*JOB)';
cmdLen = %len(cmdStr);
QCMDEXC(cmdStr: cmdLen);

// 10*19.50 (195.00) + 7*10.25 (71.75) + 3*22.15 (66.45) = 333.20
dsply ('W2_NW_ROWS=' + %char(rowCnt) + ':TOTAL=' + %char(grandTot));
*inlr = *on;
return;
EOF

"$IBMIC" --lib-dir "$W2_LIB" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    -o "$W2_LIB/NWPROC.pgm.so" "$W2_SRC/NWPROC.rpgle" \
    || fail "W2: ibmic NWPROC.rpgle failed"

W2_OUT=$(printf '%s\n%s\n%s\n' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"1"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"CALL NWLIB/NWPROC"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"SIGNOFF"}}' \
    | "$IBMITERMD" --headless --lib "NWLIB=$W2_LIB" --curlib NWLIB --src-dir "$W2_SRC") \
    || fail "W2: ibmitermd NWPROC failed"

printf '%s\n' "$W2_OUT" | grep -q 'W2_NW_ROWS=3:TOTAL=333.20' \
    || fail "W2: expected W2_NW_ROWS=3:TOTAL=333.20"

printf 'enterprise_corpus_test: [2/4] Northwind Order Processing (OVRDBF+QCMDEXC+Packed) PASS\n'

# =========================================================================
# Workload 3: RPGUnit-style *SRVPGM Test Suite
# =========================================================================

W3_LIB="$TMP_ROOT/w3_unit"
W3_SRC="$TMP_ROOT/w3_src"
mkdir -p "$W3_LIB" "$W3_SRC"

cat >"$W3_SRC/BIZRULES.rpgle" <<'EOF'
**FREE
ctl-opt nomain;

dcl-proc CalcDiscount export;
  dcl-pi *n packed(9:2);
    pAmount packed(9:2) const;
    pPct packed(5:2) const;
  end-pi;
  dcl-s disc packed(9:2);
  disc = %dech(pAmount * pPct / 100 : 9 : 2);
  return disc;
end-proc;

dcl-proc CalcTax export;
  dcl-pi *n packed(9:2);
    pSubTotal packed(9:2) const;
    pRate packed(5:2) const;
  end-pi;
  dcl-s tax packed(9:2);
  tax = %dech(pSubTotal * pRate / 100 : 9 : 2);
  return tax;
end-proc;

dcl-proc CalcNetTotal export;
  dcl-pi *n packed(9:2);
    pAmount packed(9:2) const;
    pDiscPct packed(5:2) const;
    pTaxPct packed(5:2) const;
  end-pi;
  dcl-s disc packed(9:2);
  dcl-s sub packed(9:2);
  dcl-s tax packed(9:2);
  disc = CalcDiscount(pAmount: pDiscPct);
  sub = pAmount - disc;
  tax = CalcTax(sub: pTaxPct);
  return sub + tax;
end-proc;
EOF

cat >"$W3_SRC/TESTRUN.rpgle" <<'EOF'
**FREE
ctl-opt dftactgrp(*no) actgrp(*new);

dcl-pr CalcDiscount packed(9:2);
  pAmount packed(9:2) const;
  pPct packed(5:2) const;
end-pr;
dcl-pr CalcTax packed(9:2);
  pSubTotal packed(9:2) const;
  pRate packed(5:2) const;
end-pr;
dcl-pr CalcNetTotal packed(9:2);
  pAmount packed(9:2) const;
  pDiscPct packed(5:2) const;
  pTaxPct packed(5:2) const;
end-pr;

dcl-s passCnt int(10) inz(0);
dcl-s failCnt int(10) inz(0);
dcl-s got packed(9:2);

// Test 1: 10% discount on 250.00 = 25.00
got = CalcDiscount(250.00: 10.00);
if got = 25.00;
  passCnt += 1;
else;
  failCnt += 1;
endif;

// Test 2: 12.5% discount on 199.99 = 25.00 (half-adjusted)
got = CalcDiscount(199.99: 12.50);
if got = 25.00;
  passCnt += 1;
else;
  failCnt += 1;
endif;

// Test 3: 8.25% tax on 200.00 = 16.50
got = CalcTax(200.00: 8.25);
if got = 16.50;
  passCnt += 1;
else;
  failCnt += 1;
endif;

// Test 4: Net total on 1000.00 with 15% disc (850.00) + 10% tax (85.00) = 935.00
got = CalcNetTotal(1000.00: 15.00: 10.00);
if got = 935.00;
  passCnt += 1;
else;
  failCnt += 1;
endif;

// Test 5: Zero discount + 7.5% tax on 40.00 = 43.00
got = CalcNetTotal(40.00: 0.00: 7.50);
if got = 43.00;
  passCnt += 1;
else;
  failCnt += 1;
endif;

dsply ('W3_RPGUNIT=PASS:' + %char(passCnt) + ':FAIL:' + %char(failCnt));
*inlr = *on;
return;
EOF

"$IBMIC" --srvpgm --lib-dir "$W3_LIB" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    -o "$W3_LIB/BIZRULES.srvpgm.so" "$W3_SRC/BIZRULES.rpgle" \
    || fail "W3: ibmic --srvpgm BIZRULES.rpgle failed"
"$IBMIC" --lib-dir "$W3_LIB" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    --bndsrvpgm "$W3_LIB/BIZRULES.srvpgm.so" \
    -o "$W3_LIB/TESTRUN.pgm.so" "$W3_SRC/TESTRUN.rpgle" \
    || fail "W3: ibmic TESTRUN.rpgle failed"

W3_OUT=$(printf '%s\n%s\n%s\n' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"1"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"CALL UNITLIB/TESTRUN"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"SIGNOFF"}}' \
    | "$IBMITERMD" --headless --lib "UNITLIB=$W3_LIB" --curlib UNITLIB --src-dir "$W3_SRC") \
    || fail "W3: ibmitermd TESTRUN failed"

printf '%s\n' "$W3_OUT" | grep -q 'W3_RPGUNIT=PASS:5:FAIL:0' \
    || fail "W3: expected W3_RPGUNIT=PASS:5:FAIL:0"

printf 'enterprise_corpus_test: [3/4] RPGUnit-style *SRVPGM Test Suite (5/5 assertions) PASS\n'

# =========================================================================
# Workload 4: ORD500C-style Order Report to PDF Pipeline
# =========================================================================

W4_LIB="$TMP_ROOT/w4_ord"
W4_SRC="$TMP_ROOT/w4_src"
W4_SPOOL="$TMP_ROOT/w4_spool"
W4_TXT="$TMP_ROOT/ord500_report.txt"
W4_PDF="$TMP_ROOT/ord500_report.pdf"
mkdir -p "$W4_LIB" "$W4_SRC" "$W4_SPOOL"

cat >"$W4_SRC/seed_ord.sql" <<'EOF'
CREATE TABLE ORDHDR (ORDNO CHAR(8) PRIMARY KEY, CUSTNM CHAR(20), ORDTOT DECIMAL(9,2));
INSERT INTO ORDHDR VALUES ('ORD00001', 'ACME LOGISTICS', 1450.75);
INSERT INTO ORDHDR VALUES ('ORD00002', 'GLOBEX CORP', 2890.50);
INSERT INTO ORDHDR VALUES ('ORD00003', 'INITECH SYSTEMS', 750.25);
INSERT INTO ORDHDR VALUES ('ORD00004', 'SOYLENT FOODS', 3100.00);
INSERT INTO ORDHDR VALUES ('ORD00005', 'UMBRELLA PHARMA', 980.00);
INSERT INTO ORDHDR VALUES ('ORD00006', 'WAYNE ENTERPRISES', 4250.50);
EOF

"$IBMILIB" runsql "$W4_LIB" "$W4_SRC/seed_ord.sql" >/dev/null \
    || fail "W4: runsql seed_ord.sql failed"

cat >"$W4_SRC/ORDPRTF.prtf" <<'EOF'
A* ORD500C-style Order Summary Printer File
A          PAGSIZE(12 132)
A          OVRFLW(7)
A          R ORDHDRF                   SKIPB(1)
A                                    2 'ORD500 ORDER SUMMARY REPORT'
A                                   45 'PAGE:'
A                                   51 PAGNBR
A          R ORDDTLF                   SPACEB(1)
A            PORDNO         8A       2
A            PCUSTNM       20A      12
A            PORDTOT        9P 2    35 EDTCDE(1)
A          R ORDTOTF                   SPACEB(2)
A                                    2 'TOTAL ORDERS:'
A            PGRAND        11P 2    33 EDTCDE(1)
EOF

"$IBMILIB" cl --src-root "$W4_SRC" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    "ORDLIB=$W4_LIB" "CRTPRTF FILE(ORDLIB/ORDPRTF) SRCSTMF('ORDPRTF.prtf')" >/dev/null \
    || fail "W4: CRTPRTF ORDPRTF failed"

cat >"$W4_SRC/ORD500R.rpgle" <<'EOF'
**FREE
ctl-opt dftactgrp(*no) actgrp(*new);
dcl-f ORDHDR disk usage(*input) keyed;
dcl-f ORDPRTF printer oflind(*inof);
dcl-s grand packed(11:2) inz(0);

write ORDHDRF;
setll *start ORDHDR;
read ORDHDR;
dow not %eof(ORDHDR);
  if *inof = *on;
    *inof = *off;
    write ORDHDRF;
  endif;
  PORDNO = ORDNO;
  PCUSTNM = CUSTNM;
  PORDTOT = ORDTOT;
  grand += ORDTOT;
  write ORDDTLF;
  read ORDHDR;
enddo;
PGRAND = grand;
write ORDTOTF;
dsply ('W4_ORD500_GRAND=' + %char(grand));
*inlr = *on;
return;
EOF

"$IBMIC" --lib-dir "$W4_LIB" --include-dir "$INC_DIR" --cc "$CC_BIN" \
    -o "$W4_LIB/ORD500R.pgm.so" "$W4_SRC/ORD500R.rpgle" \
    || fail "W4: ibmic ORD500R.rpgle failed"

W4_OUT=$(printf '%s\n%s\n%s\n%s\n%s\n%s\n' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"1"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"CALL ORDLIB/ORD500R"}}' \
    '{"type":"input","aid":"Enter","fields":{"CMD":"WRKSPLF SELECT(*ALL)"}}' \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CPYSPLF FILE(ORDPRTF) TOSTMF('$W4_TXT')\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CVTSPLPDF FROMFILE(ORDPRTF) TOSTMF('$W4_PDF')\"}}" \
    '{"type":"input","aid":"Enter","fields":{"CMD":"SIGNOFF"}}' \
    | "$IBMITERMD" --headless --lib "ORDLIB=$W4_LIB" --curlib ORDLIB \
        --src-dir "$W4_SRC" --spool-dir "$W4_SPOOL") \
    || fail "W4: ibmitermd ORD500R pipeline failed"

# 1450.75 + 2890.50 + 750.25 + 3100.00 + 980.00 + 4250.50 = 13422.00
printf '%s\n' "$W4_OUT" | grep -q 'W4_ORD500_GRAND=13422.00' \
    || fail "W4: expected W4_ORD500_GRAND=13422.00"

[ -s "$W4_TXT" ] || fail "W4: CPYSPLF output file missing: $W4_TXT"
grep -q 'ORD500 ORDER SUMMARY REPORT' "$W4_TXT" \
    || fail "W4: report text missing header"
grep -q 'ACME LOGISTICS' "$W4_TXT" \
    || fail "W4: report text missing ACME LOGISTICS"
grep -q '13,422.00' "$W4_TXT" \
    || fail "W4: report text missing EDTCDE(1) grand total 13,422.00"

[ -s "$W4_PDF" ] || fail "W4: CVTSPLPDF output file missing: $W4_PDF"
head -c 8 "$W4_PDF" | grep -q '%PDF-1.4' \
    || fail "W4: PDF missing %PDF-1.4 header"
grep -aq '/Type /Page' "$W4_PDF" \
    || fail "W4: PDF missing /Type /Page"
grep -aq '/Courier' "$W4_PDF" \
    || fail "W4: PDF missing /Courier font"
grep -aq 'ORD500 ORDER SUMMARY REPORT' "$W4_PDF" \
    || fail "W4: PDF missing report title text"
grep -aq '13,422.00' "$W4_PDF" \
    || fail "W4: PDF missing formatted total 13,422.00"
grep -aq '^xref' "$W4_PDF" \
    || fail "W4: PDF missing xref table"
grep -aq '^startxref' "$W4_PDF" \
    || fail "W4: PDF missing startxref"
tail -n 2 "$W4_PDF" | grep -aq '%%EOF' \
    || fail "W4: PDF missing %%EOF trailer"

printf 'enterprise_corpus_test: [4/4] ORD500C-style Order Report to PDF Pipeline PASS\n'

# =========================================================================
# Optional --fetch-external Operator Smoke-Test Hook (disabled by default)
# =========================================================================

if [ "$FETCH_EXTERNAL" = 1 ]; then
    EXT_DIR="$TMP_ROOT/external_repos"
    mkdir -p "$EXT_DIR"
    printf 'enterprise_corpus_test: --fetch-external enabled; checking upstream reference repos...\n'
    for repo in \
        "https://github.com/IBM/ibmi-company_system.git" \
        "https://github.com/ZodandSons/northwind-ibmi-rpgle-application.git" \
        "https://github.com/tools-400/RPGUnit.git" \
        "https://github.com/IBM/tobi-example.git"; do
        name=$(basename "$repo" .git)
        printf '  upstream corpus repo: %s\n' "$repo"
        if command -v git >/dev/null 2>&1; then
            git clone --depth 1 "$repo" "$EXT_DIR/$name" >/dev/null 2>&1 \
                && printf '    cloned -> %s/%s\n' "$EXT_DIR" "$name" \
                || printf '    WARN: could not fetch %s (offline or network restricted)\n' "$repo"
        fi
    done
fi

printf 'enterprise_corpus_test: PASS (all 4 enterprise IBM i workloads verified)\n'
