**FREE
// Step 18 Differential Oracle 2: BCBS Step 18 Language Constructs
// Exercises %EDITW, %MIN, %MAX, %SQRT, FOR ... TO ... BY, linear-main ZONED
// PEP output write-back, and IND by-ref helper mutation on both PUB400 and ibmic.
ctl-opt dftactgrp(*no) actgrp(*new) option(*srcstmt) main(bcbs18or);

dcl-pr bcbs18or extpgm('BCBS18OR');
  pOut   char(64);
  pZoned zoned(9:2);
end-pr;

dcl-proc bcbs18or;
  dcl-pi *n;
    pOut   char(64);
    pZoned zoned(9:2);
  end-pi;

  dcl-s mdy    packed(6:0)  inz(082626);
  dcl-s edMdy  char(8);
  dcl-s a      packed(9:2)  inz(450.75);
  dcl-s b      packed(9:2)  inz(125.50);
  dcl-s c      packed(9:2)  inz(890.25);
  dcl-s lo     packed(9:2);
  dcl-s hi     packed(9:2);
  dcl-s i      int(10);
  dcl-s stepSum int(10)     inz(0);
  dcl-s sq     packed(7:2);
  dcl-s flag   ind          inz(*off);
  dcl-s flgCh  char(1);

  // 1) %EDITW('  /  /  ') - BCBS §7.2 display date format
  edMdy = %editw(mdy : '  /  /  ');

  // 2) %MIN and %MAX over 3 packed decimals
  lo = %min(a : b : c);
  hi = %max(a : b : c);

  // 3) FOR ... TO ... BY step loop (AGY810B pattern): 1+4+7+10+13+16+19 = 70
  for i = 1 to 19 by 3;
    stepSum += i;
  endfor;

  // 4) %SQRT of exact square (14400 -> 120.00)
  sq = %dec(%sqrt(14400) : 7 : 2);

  // 5) By-reference IND mutation (CUS100R/CUS200R/CUS810R fail() pattern)
  setErrFlag(flag);
  if flag;
    flgCh = 'Y';
  else;
    flgCh = 'N';
  endif;

  // 6) Linear-main ZONED(9:2) PEP write-back (CLM940R/CLM930R pattern)
  pZoned = hi - lo + sq;

  pOut = %trim(edMdy) + '|'
       + %trim(%char(lo)) + '|'
       + %trim(%char(hi)) + '|'
       + %trim(%char(stepSum)) + '|'
       + %trim(%char(sq)) + '|'
       + flgCh;
end-proc;

dcl-proc setErrFlag;
  dcl-pi *n;
    pFlag ind;
  end-pi;
  pFlag = *on;
end-proc;
