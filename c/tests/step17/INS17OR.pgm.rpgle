**FREE
ctl-opt dftactgrp(*no) actgrp(*new) option(*srcstmt);

dcl-pi *n;
  pOut char(48);
end-pi;

// Real Anandhexa__InsurancePro policy premium, claim payout & loss-ratio logic:
dcl-s basePrem  packed(11:2) inz(2450.00);
dcl-s riskMult  packed(5:3)  inz(1.125);
dcl-s discPct   packed(5:2)  inz(7.50);
dcl-s netPrem   packed(11:2);

dcl-s claimAmt  packed(11:2) inz(1850.00);
dcl-s deduct    packed(11:2) inz(500.00);
dcl-s capLimit  packed(11:2) inz(1200.00);
dcl-s payout    packed(11:2);
dcl-s lossRatio packed(7:2);
dcl-s tier      char(8);

// 1) Gross = 2450.00 * 1.125 = 2756.25; Net = 2756.25 * (1 - 7.50/100) = 2549.53
netPrem = calcNetPrem(basePrem : riskMult : discPct);

// 2) Claim payout = min(max(1850 - 500, 0), 1200) = 1200.00
payout = calcPayout(claimAmt : deduct : capLimit);

// 3) Loss ratio = 1200.00 * 100 / 2549.53 = 47.0675... -> 47.07 (half-adjust)
lossRatio = %dech(payout * 100 / netPrem : 7 : 2);

if lossRatio >= 75.00;
  tier = 'HIGH';
elseif lossRatio >= 40.00;
  tier = 'WATCH';
else;
  tier = 'STD';
endif;

pOut = %trim(%char(netPrem)) + '-'
     + %trim(%char(payout)) + '-'
     + %trim(%char(lossRatio)) + '-'
     + %trim(tier);

*inlr = *on;
return;

dcl-proc calcNetPrem;
  dcl-pi *n packed(11:2);
    pBase packed(11:2) const;
    pMult packed(5:3)  const;
    pDisc packed(5:2)  const;
  end-pi;
  dcl-s gross packed(13:4);
  dcl-s disc  packed(13:4);
  gross = pBase * pMult;
  disc  = gross * pDisc / 100;
  return %dech(gross - disc : 11 : 2);
end-proc;

dcl-proc calcPayout;
  dcl-pi *n packed(11:2);
    pClaim packed(11:2) const;
    pDed   packed(11:2) const;
    pCap   packed(11:2) const;
  end-pi;
  dcl-s adj packed(11:2);
  adj = pClaim - pDed;
  if adj <= 0;
    return 0;
  endif;
  if adj > pCap;
    return pCap;
  endif;
  return adj;
end-proc;
