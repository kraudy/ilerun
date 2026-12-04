**free
ctl-opt dftactgrp(*no) actgrp(*new) main(main) option(*srcstmt:*nodebugio);

dcl-proc main;
  dcl-pi main;
  end-pi;
  dsply 'DCLTST pure DCL-PROC';
  return;
end-proc;
