**free
// Step 22 Money-Math & Half-Adjust Ground-Truth Differential Oracle (MIT)
// Compiled on PUB400 (IBM i 7.5) and compared byte-for-byte against ibmic.
ctl-opt dftactgrp(*no) actgrp(*new) option(*srcstmt);

dcl-pi *n;
  pOut char(96);
end-pi;

dcl-s amtH packed(9:2);
dcl-s amtT packed(9:2);
dcl-s rate packed(15:6);
dcl-s d6h  packed(7:4);
dcl-s d6t  packed(7:4);
dcl-s s1   packed(5:2);
dcl-s s2   packed(5:2);
dcl-s s3   packed(5:2);
dcl-s s4   packed(5:2);
dcl-s i1   int(10);
dcl-s i2   int(10);
dcl-s i3   int(10);
dcl-s big  packed(15:2);

// 1) Intermediate division precision before multiplication + EVAL(H) vs EVAL
eval(h) amtH = (1 / 3) * 300;
eval    amtT = (1 / 3) * 300;

// 2) Direct division into high-scale target (6 decimal places)
rate = 1 / 3;

// 3) %DECH vs %DEC on repeating division (1 / 6 = 0.166666...)
d6h = %dech(1 / 6 : 7 : 4);
d6t = %dec(1 / 6 : 7 : 4);

// 4) %DECH vs %DEC on string operands (positive, negative, tie, non-tie)
s1 = %dech('1.235' : 5 : 2);
s2 = %dech('-1.235' : 5 : 2);
s3 = %dech('1.2349' : 5 : 2);
s4 = %dec('1.239' : 5 : 2);

// 5) %INTH vs %INT on string operands
i1 = %inth('2.5');
i2 = %inth('-2.5');
i3 = %int('2.9');

// 6) Large product after division (verifies 256-bit intermediate mul without overflow)
big = %dech((1 / 3) * 1000000.00 : 15 : 2);

pOut = %trim(%char(amtH)) + '|'
     + %trim(%char(amtT)) + '|'
     + %trim(%char(rate)) + '|'
     + %trim(%char(d6h)) + '|'
     + %trim(%char(d6t)) + '|'
     + %trim(%char(s1)) + '|'
     + %trim(%char(s2)) + '|'
     + %trim(%char(s3)) + '|'
     + %trim(%char(s4)) + '|'
     + %trim(%char(i1)) + ','
     + %trim(%char(i2)) + ','
     + %trim(%char(i3)) + '|'
     + %trim(%char(big));

*inlr = *on;
return;
