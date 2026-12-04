**free
ctl-opt nomain option(*srcstmt:*nodebugio);

dcl-proc add export;
  dcl-pi *n int(10);
    a int(10);
    b int(10);
  end-pi;
  return a + b;
end-proc;

dcl-proc mul export;
  dcl-pi *n int(10);
    a int(10);
    b int(10);
  end-pi;
  return a * b;
end-proc;
