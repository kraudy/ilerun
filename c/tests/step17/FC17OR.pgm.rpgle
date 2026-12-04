**FREE
ctl-opt dftactgrp(*no) actgrp(*new) option(*srcstmt:*nodebugio);

dcl-pi *n;
  pOut char(48);
end-pi;

// Real WAOmaster__fc-food-chain-ibmi ERP logic:
// 1) %LEFT / %RIGHT SKU & Warehouse code extraction (FCPOMNT / FCSOMNT / FCSTKIQ)
dcl-s sku      varchar(20) inz('FC-DAIRY-MILK-042');
dcl-s pref     varchar(10);
dcl-s suf      varchar(10);
// 2) Auto-PO reorder calculation (FCBATCH):
//    onHand=18, minLvl=50, ordQty=100, unitCost=4.35 -> reorder=100, ext=435.00
dcl-s onHand   packed(9:0) inz(18);
dcl-s minLvl   packed(9:0) inz(50);
dcl-s stdOrder packed(9:0) inz(100);
dcl-s unitCost packed(9:2) inz(4.35);
dcl-s poQty    packed(9:0) inz(0);
dcl-s poTotal  packed(11:2) inz(0);
dcl-s ordDate  date inz(d'2026-04-10');
dcl-s etaDate  date;

pref = %left(sku : 8);
suf  = %right(sku : 3);

if onHand < minLvl;
  poQty = stdOrder;
  poTotal = %dech(poQty * unitCost : 11 : 2);
endif;

etaDate = ordDate + %days(5);

pOut = pref + '-' + suf + '-'
     + %trim(%char(poQty)) + '-'
     + %trim(%char(poTotal)) + '-'
     + %char(etaDate);

*inlr = *on;
return;
