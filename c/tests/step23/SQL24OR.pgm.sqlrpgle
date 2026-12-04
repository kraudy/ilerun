**free
// Step 23 Db2 SQL Decimal Truncation & CHAR Trailing-Blank Oracle (MIT)
// Compiled on PUB400 (IBM i 7.5) and compared byte-for-byte against ibmic
// on both local IbmiStore and live PostgreSQL 18.
ctl-opt dftactgrp(*no) actgrp(*new) option(*srcstmt);

dcl-pi *n;
  pOut char(96);
end-pi;

dcl-s hDec  packed(9:3) inz(4.569);
dcl-s hCode char(8)     inz('GHI     ');
dcl-s r1    packed(7:2) inz(0);
dcl-s r2    packed(7:2) inz(0);
dcl-s r3    packed(7:2) inz(0);
dcl-s r4    packed(7:2) inz(0);

exec sql set option commit = *none;

exec sql delete from s24t;

// 1) INSERT decimal truncation toward zero (positive, negative, host var)
//    + CHAR(8) trailing-blank normalization
exec sql insert into s24t (id, amt, code) values (1, 1.239, 'ABC     ');
exec sql insert into s24t (id, amt, code) values (2, -1.239, 'DEF');
exec sql insert into s24t (id, amt, code) values (3, :hDec, :hCode);

// 2) UPDATE arithmetic decimal truncation toward zero (must NOT round!)
//    1.23 + 0.009 = 1.239 -> 1.23 (PG native NUMERIC rounds to 1.24!)
//   -1.23 - 0.009 = -1.239 -> -1.23 (PG native NUMERIC rounds to -1.24!)
//    4.56 - 0.009 = 4.551 -> 4.55 (genuine step-down after truncation)
exec sql update s24t set amt = amt + 0.009 where id = 1;
exec sql update s24t set amt = amt - 0.009 where id = 2;
exec sql update s24t set amt = amt - 0.009 where id = 3;

// 3) SELECT WHERE CHAR(8) trailing-blank equality (short literal, padded literal, host var)
exec sql select amt into :r1 from s24t where code = 'ABC';
exec sql select amt into :r2 from s24t where code = 'DEF     ';
exec sql select amt into :r3 from s24t where code = :hCode;

// 4) UPDATE WHERE CHAR(8) trailing-blank equality + decimal truncation
exec sql update s24t set amt = 9.999 where code = 'DEF     ';
exec sql select amt into :r4 from s24t where id = 2;

pOut = %trim(%char(r1)) + '|'
     + %trim(%char(r2)) + '|'
     + %trim(%char(r3)) + '|'
     + %trim(%char(r4));

*inlr = *on;
return;
