**free
// Clean-room MIT-licensed Step 19 ILE *SRVPGM (S19UTL).
// Authored from scratch for cross-*SRVPGM ABI, LIKEDS, DIM, MONITOR,
// DATE arithmetic, PACKED half-adjust, and VARCHAR return verification.
ctl-opt nomain option(*srcstmt) datfmt(*iso);

/copy S19UTLPR.rpgleinc

// 1. Tax breakdown with half-adjust rounding and bounds validation.
dcl-proc S19_computeTax export;
  dcl-pi *n ind;
    base     packed(11:2) const;
    ratePct  packed(5:2)  const;
    outBreak likeds(S19Tax_t);
  end-pi;

  clear outBreak;
  if base < 0 or ratePct < 0 or ratePct > 100;
    return *off;
  endif;

  outBreak.netAmt = base;
  eval(h) outBreak.taxAmt = base * (ratePct / 100);
  outBreak.grossAmt = outBreak.netAmt + outBreak.taxAmt;
  return *on;
end-proc;

// 2. Advance an ISO date by nDays business days (Mon-Fri), rejecting
//    invalid calendar dates via MONITOR/ON-ERROR without clobbering outDate.
dcl-proc S19_addWorkDays export;
  dcl-pi *n ind;
    startIso char(10) const;
    nDays    int(10)  const;
    outDate  date;
  end-pi;

  dcl-s isoBuf   char(10);
  dcl-s cur      date;
  dcl-s epochMon date inz(d'2024-01-01');
  dcl-s remDays  int(10);
  dcl-s delta    int(10);
  dcl-s wkDay    int(10);

  if nDays < 0;
    return *off;
  endif;

  isoBuf = %trim(startIso);
  test(de) *iso isoBuf;
  if %error;
    return *off;
  endif;

  cur = %date(isoBuf : *iso);

  if cur < d'1900-01-01';
    return *off;
  endif;

  remDays = nDays;
  dow remDays > 0;
    cur += %days(1);
    delta = %diff(cur : epochMon : *days);
    wkDay = %rem(delta : 7);
    if wkDay < 0;
      wkDay += 7;
    endif;
    if wkDay < 5;
      remDays -= 1;
    endif;
  enddo;

  outDate = cur;
  return *on;
end-proc;

// 3. Sum positive buckets capped at a per-bucket ceiling, counting clips.
dcl-proc S19_sumBuckets export;
  dcl-pi *n packed(11:2);
    vals    likeds(S19Bucket_t) dim(6) const;
    cap     packed(9:2) const;
    clipped int(10);
  end-pi;

  dcl-s i   int(10);
  dcl-s acc packed(11:2) inz(0);

  clipped = 0;
  for i = 1 to 6;
    if vals(i).amt > cap;
      acc += cap;
      clipped += 1;
    elseif vals(i).amt > 0;
      acc += vals(i).amt;
    endif;
  endfor;

  return acc;
end-proc;

// 4. Build a zero-padded batch tag like 'INV-0042'.
dcl-proc S19_formatTag export;
  dcl-pi *n varchar(32);
    prefix varchar(16) const;
    seq    int(10)     const;
  end-pi;

  dcl-s pfx varchar(16);
  dcl-s num varchar(16);
  dcl-s tag varchar(32);

  pfx = %trim(prefix);
  if %len(pfx) = 0;
    pfx = 'TAG';
  endif;

  if seq < 0;
    num = '0000';
  else;
    num = %trim(%char(seq));
    dow %len(num) < 4;
      num = '0' + num;
    enddo;
  endif;

  tag = pfx + '-' + num;
  return tag;
end-proc;
