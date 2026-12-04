**FREE
ctl-opt dftactgrp(*no) actgrp(*new);

dcl-c DAYS_PER_YR 365;

dcl-pi *n;
  pOut char(48);
end-pi;

dcl-s fc1 packed(11:2);
dcl-s fc2 packed(11:2);
dcl-s base packed(13:2);
dcl-s dow int(5);
dcl-s u1 uns(5) inz(245);
dcl-s u2 uns(5) inz(60);
dcl-s u3 uns(5) inz(90);
dcl-s b1 uns(5);
dcl-s b2 uns(5);

// Real arpost ARMONEY + ARCALC financial logic:
// 1) Foreign currency conversion: 1250.50 * 1.184525 -> 1481.25 (half-adjust)
base = arToBase(1250.50 : 1.184525);
// 2) Finance charge above min: 10000.00 * 18.0000% * 45d / 365 = 221.92
fc1 = arFinChg(10000.00 : d'2026-01-01' : d'2026-02-15' : 18.0000 : 15.00);
// 3) Finance charge floored to minChg: 100.00 * 12.0000% * 10d / 365 = 0.33 -> 15.00
fc2 = arFinChg(100.00 : d'2026-02-01' : d'2026-02-11' : 12.0000 : 15.00);
// 4) Variable named 'dow' + bitwise %bitand / %bitxor
eval dow = 5;
b1 = %bitand(u1 : u2);
b2 = %bitxor(u3 : u2);

pOut = %trim(%char(base)) + '-'
     + %trim(%char(fc1)) + '-'
     + %trim(%char(fc2)) + '-'
     + %trim(%char(dow)) + '-'
     + %trim(%char(b1)) + '-'
     + %trim(%char(b2));
*inlr = *on;
return;

dcl-proc arRound2;
  dcl-pi *n packed(13:2);
    v packed(15:6) const;
  end-pi;
  return %dech(v:13:2);
end-proc;

dcl-proc arToBase;
  dcl-pi *n packed(13:2);
    amt  packed(11:2) const;
    rate packed(9:6)  const;
  end-pi;
  dcl-s raw packed(15:6);
  raw = amt * rate;
  return arRound2(raw);
end-proc;

dcl-proc arFinChg;
  dcl-pi *n packed(11:2);
    openAmt packed(11:2) const;
    dueDt   date         const;
    asOf    date         const;
    apr     packed(7:4)  const;
    minChg  packed(11:2) const;
  end-pi;
  dcl-s days   int(10);
  dcl-s charge packed(15:6);
  dcl-s out    packed(11:2);

  days = %diff(asOf : dueDt : *days);
  if days <= 0;
    return 0;
  endif;
  charge = openAmt * apr / 100 * days / DAYS_PER_YR;
  eval out = arRound2(charge);
  if out > 0 and out < minChg;
    eval out = minChg;
  endif;
  return out;
end-proc;
