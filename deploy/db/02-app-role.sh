#!/bin/sh
# Configure custom least-privilege application role / password if DB_APP_USER or
# DB_APP_PASSWORD are overridden in docker-compose.yml / container environment.
# Runs after /docker-entrypoint-initdb.d/01-init.sql during PostgreSQL bootstrap.
set -eu

APP_USER="${DB_APP_USER:-ibmi_app}"
APP_PASS="${DB_APP_PASSWORD:-ibmi_app}"

# Validate role identifier (lowercase ASCII identifier matching PostgreSQL rules)
case "$APP_USER" in
    *[!a-z0-9_]*|""|[0-9]*)
        echo "02-app-role.sh: invalid DB_APP_USER '$APP_USER' (must match [a-z_][a-z0-9_]*)" >&2
        exit 1
        ;;
esac

psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" \
     -v app_user="$APP_USER" \
     -v app_pass="$APP_PASS" <<'EOSQL'
SELECT format(
    'CREATE ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION LOGIN PASSWORD %L',
    :'app_user', :'app_pass'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')\gexec

SELECT format('ALTER ROLE %I WITH PASSWORD %L', :'app_user', :'app_pass')\gexec
SELECT format('GRANT CONNECT, TEMP, CREATE ON DATABASE %I TO %I', current_database(), :'app_user')\gexec
SELECT format('ALTER SCHEMA qtemp OWNER TO %I', :'app_user')\gexec
SELECT format('ALTER TABLE qtemp._ibmi_meta OWNER TO %I', :'app_user')\gexec
SELECT format('ALTER SCHEMA qgpl OWNER TO %I', :'app_user')\gexec
SELECT format('ALTER TABLE qgpl._ibmi_meta OWNER TO %I', :'app_user')\gexec
SELECT format('ALTER SCHEMA company OWNER TO %I', :'app_user')\gexec
SELECT format('ALTER TABLE company._ibmi_meta OWNER TO %I', :'app_user')\gexec
SELECT format('ALTER SCHEMA invoice OWNER TO %I', :'app_user')\gexec
SELECT format('ALTER TABLE invoice._ibmi_meta OWNER TO %I', :'app_user')\gexec
SELECT format('GRANT USAGE, CREATE ON SCHEMA qtemp, qgpl, company, invoice TO %I', :'app_user')\gexec
SELECT format('GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA qtemp, qgpl, company, invoice TO %I', :'app_user')\gexec
SELECT format('GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA qtemp, qgpl, company, invoice TO %I', :'app_user')\gexec
SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA qtemp, qgpl, company, invoice GRANT ALL PRIVILEGES ON TABLES TO %I', :'app_user')\gexec
SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA qtemp, qgpl, company, invoice GRANT ALL PRIVILEGES ON SEQUENCES TO %I', :'app_user')\gexec

-- When DB_APP_USER is customized away from bootstrap ibmi_app, lock down the
-- default-password ibmi_app role so it cannot log in or access app schemas.
SELECT 'REVOKE ALL ON SCHEMA qtemp, qgpl, company, invoice FROM ibmi_app'
WHERE :'app_user' <> 'ibmi_app' AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ibmi_app')\gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM ibmi_app', current_database())
WHERE :'app_user' <> 'ibmi_app' AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ibmi_app')\gexec
SELECT 'ALTER ROLE ibmi_app NOLOGIN PASSWORD NULL'
WHERE :'app_user' <> 'ibmi_app' AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ibmi_app')\gexec
EOSQL
