**FREE
// Clean-room MIT-licensed Step 18 Differential Oracle 1 (BCBS18DT).
// Authored from scratch to verify 7-digit CYYMMDD date packing, ISO date
// conversion/arithmetic (%DATE, %DAYS, %MONTHS, %DIFF, %SUBDT, %EDITC),
// leap-year century handling, and pro-rata half-adjust fee calculations
// identically on PUB400 ppcrun and ibmic.
ctl-opt dftactgrp(*no) actgrp(*new) option(*srcstmt) datfmt(*iso) timfmt(*iso);

dcl-pi *n;
  pOut char(80);
end-pi;

dcl-s okLeap  ind;
dcl-s okCent  ind;
dcl-s okBad   ind;
dcl-s c1      packed(7:0);
dcl-s c2      packed(7:0);
dcl-s c3      packed(7:0);
dcl-s span    int(10);
dcl-s monthEnd packed(7:0);
dcl-s feeStd  packed(11:2);
dcl-s feeCap  packed(11:2);
dcl-s flg     char(3);

// 1) Century leap-year checks via TEST(DE) + ISO date conversion
okLeap = chkCymd(1240229);
okCent = chkCymd(0000229);
okBad  = chkCymd(1250431);

flg = '';
if okLeap;
  flg = %trimr(flg) + '1';
else;
  flg = %trimr(flg) + '0';
endif;
if okCent;
  flg = %trimr(flg) + '1';
else;
  flg = %trimr(flg) + '0';
endif;
if okBad;
  flg = %trimr(flg) + '1';
else;
  flg = %trimr(flg) + '0';
endif;

// 2) CYMD arithmetic using native RPG DATE BIFs
c1 = shiftCymdDays(1240228 : 1);
c2 = shiftCymdMonths(1250131 : 1);
c3 = shiftCymdMonths(1240131 : 1);
span = deltaCymdDays(1240101 : 1250101);
monthEnd = lastDayCymd(1240210);

// 3) Pro-rata cancellation payout: 1250.55 with 10% standard vs 6% capped fee
feeStd = calcProrataNet(1250.55 : 10.00 : 0.00);
feeCap = calcProrataNet(1250.55 : 10.00 : 6.00);

pOut = flg + '-'
     + %editc(c1 : 'X') + '-'
     + %editc(c2 : 'X') + '-'
     + %editc(c3 : 'X') + '-'
     + %trim(%char(span)) + '-'
     + %editc(monthEnd : 'X') + '-'
     + %trim(%char(feeStd)) + '-'
     + %trim(%char(feeCap));

*inlr = *on;
return;

dcl-proc cymdToIso;
  dcl-pi *n char(10);
    pCymd packed(7:0) const;
  end-pi;
  dcl-s raw  char(7);
  dcl-s yr   int(10);
  raw = %editc(pCymd : 'X');
  yr  = 1900 + (%int(%subst(raw : 1 : 1)) * 100) + %int(%subst(raw : 2 : 2));
  return %editc(%dec(yr : 4 : 0) : 'X') + '-'
       + %subst(raw : 4 : 2) + '-'
       + %subst(raw : 6 : 2);
end-proc;

dcl-proc isoToCymd;
  dcl-pi *n packed(7:0);
    pDt date const;
  end-pi;
  dcl-s y int(10);
  dcl-s m int(10);
  dcl-s d int(10);
  y = %subdt(pDt : *years);
  m = %subdt(pDt : *months);
  d = %subdt(pDt : *days);
  return ((y - 1900) * 10000) + (m * 100) + d;
end-proc;

dcl-proc chkCymd;
  dcl-pi *n ind;
    pCymd packed(7:0) const;
  end-pi;
  dcl-s isoBuf char(10);
  if pCymd < 101 or pCymd > 1991231;
    return *off;
  endif;
  isoBuf = cymdToIso(pCymd);
  test(de) *iso isoBuf;
  if %error;
    return *off;
  endif;
  return *on;
end-proc;

dcl-proc shiftCymdDays;
  dcl-pi *n packed(7:0);
    pCymd packed(7:0) const;
    pDays int(10)     const;
  end-pi;
  dcl-s dt date;
  dt = %date(cymdToIso(pCymd) : *iso);
  dt += %days(pDays);
  return isoToCymd(dt);
end-proc;

dcl-proc shiftCymdMonths;
  dcl-pi *n packed(7:0);
    pCymd packed(7:0) const;
    pMons int(10)     const;
  end-pi;
  dcl-s dt date;
  dt = %date(cymdToIso(pCymd) : *iso);
  dt += %months(pMons);
  return isoToCymd(dt);
end-proc;

dcl-proc deltaCymdDays;
  dcl-pi *n int(10);
    pStart packed(7:0) const;
    pEnd   packed(7:0) const;
  end-pi;
  dcl-s dA date;
  dcl-s dB date;
  dA = %date(cymdToIso(pStart) : *iso);
  dB = %date(cymdToIso(pEnd) : *iso);
  return %diff(dB : dA : *days);
end-proc;

dcl-proc lastDayCymd;
  dcl-pi *n packed(7:0);
    pCymd packed(7:0) const;
  end-pi;
  dcl-s dt    date;
  dcl-s first date;
  dcl-s nextM date;
  dt    = %date(cymdToIso(pCymd) : *iso);
  first = dt - %days(%subdt(dt : *days) - 1);
  nextM = first + %months(1);
  return isoToCymd(nextM - %days(1));
end-proc;

dcl-proc calcProrataNet;
  dcl-pi *n packed(11:2);
    pAmt     packed(11:2) const;
    pRatePct packed(5:2)  const;
    pMaxPct  packed(5:2)  const;
  end-pi;
  dcl-s effPct packed(5:2);
  dcl-s fee    packed(11:2);
  effPct = pRatePct;
  if pMaxPct > 0 and effPct > pMaxPct;
    effPct = pMaxPct;
  endif;
  eval(h) fee = pAmt * (effPct / 100);
  return pAmt - fee;
end-proc;
