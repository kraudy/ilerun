-- Step 23 Db2 SQL Decimal Truncation & CHAR Trailing-Blank Oracle Table (MIT)
CREATE TABLE S24T (
  ID   INTEGER       NOT NULL,
  AMT  DECIMAL(7, 2) NOT NULL,
  CODE CHAR(8)       NOT NULL,
  PRIMARY KEY (ID)
);
