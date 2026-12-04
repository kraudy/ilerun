**free
// Clean-room MIT-licensed Step 19 PUB400 Differential Oracle *PGM (S19OR).
// Bound against S19UTL *SRVPGM to assert exact ppcrun == ibmic parity across
// LIKEDS by-ref, DATE MONITOR + business-day arithmetic, DIM(6) array passing,
// PACKED half-adjust, and VARCHAR return values.
ctl-opt dftactgrp(*no) actgrp(*new) bnddir('S19BD') datfmt(*iso);

/copy S19UTLPR.rpgleinc

dcl-pi *n;
  pOut char(96);
end-pi;

dcl-ds tax1 likeds(S19Tax_t) inz;
dcl-ds taxBad likeds(S19Tax_t) inz;
dcl-s okTax1 ind;
dcl-s okTaxBad ind;
dcl-s dOut date inz(d'2020-01-01');
dcl-s dBad date inz(d'2022-05-05');
dcl-s okWork ind;
dcl-s okBadDate ind;
dcl-ds buckets likeds(S19Bucket_t) dim(6) inz;
dcl-s clipped int(10) inz(0);
dcl-s sumVal packed(11:2) inz(0);
dcl-s tag1 varchar(32);
dcl-s tag2 varchar(32);
dcl-s flags char(4);

// 1. Tax breakdown: 149.95 @ 8.25% -> tax 12.370875 -> 12.37, gross 162.32
okTax1 = S19_computeTax(149.95 : 8.25 : tax1);
okTaxBad = S19_computeTax(-5.00 : 8.25 : taxBad);

// 2. Business days: 2026-07-17 (Fri) + 3 work days -> 2026-07-22 (Wed)
okWork = S19_addWorkDays('2026-07-17' : 3 : dOut);
okBadDate = S19_addWorkDays('2026-02-30' : 2 : dBad);

// 3. Bucket cap sum: {10.50, 55.00, -4.00, 30.25, 80.00, 19.75} cap=40.00
//    -> 10.50 + 40.00 + 0 + 30.25 + 40.00 + 19.75 = 140.50, clipped=2
buckets(1).amt = 10.50;
buckets(2).amt = 55.00;
buckets(3).amt = -4.00;
buckets(4).amt = 30.25;
buckets(5).amt = 80.00;
buckets(6).amt = 19.75;
sumVal = S19_sumBuckets(buckets : 40.00 : clipped);

// 4. Tag formatting
tag1 = S19_formatTag('INV' : 42);
tag2 = S19_formatTag('   ' : 7);

flags = '';
if okTax1;
  flags = %trimr(flags) + '1';
else;
  flags = %trimr(flags) + '0';
endif;
if not okTaxBad;
  flags = %trimr(flags) + '1';
else;
  flags = %trimr(flags) + '0';
endif;
if okWork;
  flags = %trimr(flags) + '1';
else;
  flags = %trimr(flags) + '0';
endif;
if not okBadDate and dBad = d'2022-05-05';
  flags = %trimr(flags) + '1';
else;
  flags = %trimr(flags) + '0';
endif;

pOut = %trim(flags) + '|'
     + %trim(%char(tax1.taxAmt)) + ',' + %trim(%char(tax1.grossAmt)) + '|'
     + %char(dOut : *iso) + '|'
     + %trim(%char(sumVal)) + ':' + %trim(%char(clipped)) + '|'
     + tag1 + '/' + tag2;

*inlr = *on;
return;
