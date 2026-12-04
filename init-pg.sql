-- IBM i Stateless Runtime - PostgreSQL Initialization Script
--
-- Pre-creates default IBM i library schemas and the per-schema `_ibmi_meta`
-- layout catalog matching `c/include/ibmi_store_ops.h` (`ibmi_pg_create_table`,
-- `ibmi_pg_import_store`, and `ibmilib pgload`).
--
-- Per-table physical/logical file schema created on demand by `ibmi_pg_create_table`:
--   CREATE TABLE IF NOT EXISTS "<schema>"."<pf>" (
--       rrn      BIGSERIAL PRIMARY KEY,
--       "<col1>" TEXT / NUMERIC(p,s) / SMALLINT / INTEGER / BIGINT NOT NULL DEFAULT ...
--   );
--   CREATE [UNIQUE] INDEX IF NOT EXISTS "<pf>_key_[u]idx"
--       ON "<schema>"."<pf>" ("<k1>" COLLATE "<schema>"."ebcdic37" ASC, ...);
--   -- Logical Files (CRTLF): composite (or partial S/O) index + explicit-column view:
--   CREATE [UNIQUE] INDEX IF NOT EXISTS "<lf>_lf_[u]idx"
--       ON "<schema>"."<pf>" ("<k1>" ..., ...) [WHERE <select_omit_pred>];
--   CREATE OR REPLACE VIEW "<schema>"."<lf>" AS
--       SELECT "<col1>", ... FROM "<schema>"."<pf>" [WHERE <select_omit_pred>];
--   (Physical DELETE preserves surviving rows' BIGSERIAL RRNs with zero tombstones.)
--
-- All schema and table identifiers are normalized to lowercase ASCII
-- (`[a-z_][a-z0-9_]*`). This script is idempotent and safe to re-run.

CREATE SCHEMA IF NOT EXISTS qtemp;
CREATE TABLE IF NOT EXISTS qtemp._ibmi_meta (
    table_name  TEXT PRIMARY KEY,
    layout_json TEXT NOT NULL
);

CREATE SCHEMA IF NOT EXISTS qgpl;
CREATE TABLE IF NOT EXISTS qgpl._ibmi_meta (
    table_name  TEXT PRIMARY KEY,
    layout_json TEXT NOT NULL
);

CREATE SCHEMA IF NOT EXISTS company;
CREATE TABLE IF NOT EXISTS company._ibmi_meta (
    table_name  TEXT PRIMARY KEY,
    layout_json TEXT NOT NULL
);

CREATE SCHEMA IF NOT EXISTS invoice;
CREATE TABLE IF NOT EXISTS invoice._ibmi_meta (
    table_name  TEXT PRIMARY KEY,
    layout_json TEXT NOT NULL
);

-- Least-privilege non-superuser application role (`ibmi_app`).
-- Runtime containers connect as `ibmi_app` (NOSUPERUSER NOCREATEDB NOCREATEROLE)
-- so application SQL / /api/sql can NEVER execute superuser filesystem or
-- admin functions (`pg_read_file`, `lo_import`, `COPY TO PROGRAM`, `pg_authid`).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ibmi_app') THEN
        CREATE ROLE ibmi_app
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION
            LOGIN PASSWORD 'ibmi_app';
    END IF;
    EXECUTE format('GRANT CONNECT, TEMP, CREATE ON DATABASE %I TO ibmi_app',
                   current_database());
END
$$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

ALTER SCHEMA qtemp OWNER TO ibmi_app;
ALTER TABLE qtemp._ibmi_meta OWNER TO ibmi_app;
ALTER SCHEMA qgpl OWNER TO ibmi_app;
ALTER TABLE qgpl._ibmi_meta OWNER TO ibmi_app;
ALTER SCHEMA company OWNER TO ibmi_app;
ALTER TABLE company._ibmi_meta OWNER TO ibmi_app;
ALTER SCHEMA invoice OWNER TO ibmi_app;
ALTER TABLE invoice._ibmi_meta OWNER TO ibmi_app;

GRANT USAGE, CREATE ON SCHEMA qtemp, qgpl, company, invoice TO ibmi_app;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA qtemp, qgpl, company, invoice TO ibmi_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA qtemp, qgpl, company, invoice TO ibmi_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA qtemp, qgpl, company, invoice
    GRANT ALL PRIVILEGES ON TABLES TO ibmi_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA qtemp, qgpl, company, invoice
    GRANT ALL PRIVILEGES ON SEQUENCES TO ibmi_app;
