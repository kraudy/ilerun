     HDFTACTGRP(*NO) ACTGRP(*NEW) DATFMT(*ISO)
     DINV16OR          PR                  EXTPGM('INV16OR')
     D   pOut                        48A
     D   pOpt                         5A   CONST OPTIONS(*NOPASS)
     DINV16OR          PI
     D   pOut                        48A
     D   pOpt                         5A   CONST OPTIONS(*NOPASS)
     DLineT            DS                  QUALIFIED TEMPLATE
     D  item                         10A
     D  quantity                      9P 0
     DNote             DS                  QUALIFIED
     D  number                       10A
     D  num_line                      5I 0
     D  line                               LIKEDS(LineT) DIM(5)
     D  WkDate         S               D   INZ(D'2026-03-01')
     D  WkStep         S             10I 0 INZ(1)
     D  WkI            S              5I 0
     D  WkTotal        S              9P 0 INZ(0)
     D  WkTag          S             20A
     D  WkPnum         S              5I 0
      /free
         // 1. dateutil-style compound date += %days(...) / -= %days(...)
         for WkI = 1 to 5;
            WkDate += %days(WkStep);
         endfor;
         WkDate -= %days(2);

         // 2. Fixed-format nested LIKEDS(LineT) DIM(5)
         clear Note;
         Note.number = 'DN100';
         Note.num_line = 2;
         Note.line(1).item = 'BOLT10';
         Note.line(1).quantity = 25;
         Note.line(2).item = 'NUT10';
         Note.line(2).quantity = 40;
         for WkI = 1 to Note.num_line;
            WkTotal += Note.line(WkI).quantity;
         endfor;

         // 3. %PARMNUM + multi-line '+' continued string literal + MONITOR
         WkPnum = %parmnum(pOpt);
         monitor;
            WkTag = 'INV+
                     _OK';
         on-error;
            WkTag = 'ERR';
         endmon;

         pOut = %char(WkDate) + '-'
              + %trim(Note.number) + '-'
              + %trim(Note.line(1).item) + '-'
              + %trim(%char(WkTotal)) + '-'
              + %trim(%char(WkPnum)) + '-'
              + %trim(WkTag);
         *inlr = *on;
         return;
      /end-free
