#!/bin/sh
# POSIX sh validation & live E2E test for the Docker + PostgreSQL sandbox.
#
# Phase 1 (always runs, even without a Docker daemon):
#   - Validates root Dockerfile, docker-compose.yml, init-pg.sql, .dockerignore,
#     and ui/web/acs5250.html against the IbmiStoreOps PG & ibmitermd contracts.
#   - Runs `docker compose -f docker-compose.yml config` when the docker CLI
#     is installed.
#
# Phase 2 (runs when Docker daemon AND compose services are reachable):
#   - Verifies default schemas (qtemp, qgpl, company, invoice) + `_ibmi_meta`.
#   - Runs `ibmilib pgload` from `ibmi-runtime` on COMPANY_SYS.savf into a
#     scratch schema (`pgtest`), verifies loaded metadata & rows, exercises a
#     PostgreSQL CRUD + logical-delete round-trip, and drops `pgtest` cleanly.
#   - Set PG_TEST_AUTO_UP=1 to auto-start containers when Docker is available.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)
COMPOSE_FILE="$REPO_ROOT/docker-compose.yml"
COMPOSE_TEST_FILE="$REPO_ROOT/docker-compose.test.yml"
DOCKERFILE="$REPO_ROOT/Dockerfile"
INIT_SQL="$REPO_ROOT/init-pg.sql"
DOCKERIGNORE="$REPO_ROOT/.dockerignore"
WEB_FILE="$REPO_ROOT/ui/web/acs5250.html"

fail() {
    printf 'pg_store_test: FAIL: %s\n' "$1" >&2
    exit 1
}

# ---- Phase 1: Static artifact & contract validation ----

for f in "$DOCKERFILE" "$COMPOSE_FILE" "$COMPOSE_TEST_FILE" "$INIT_SQL" "$DOCKERIGNORE" "$WEB_FILE"; do
    [ -s "$f" ] || fail "missing or empty file: $f"
done

# Validate multi-stage Dockerfile contract.
grep -qE '^FROM[[:space:]].*[[:space:]]AS[[:space:]]+builder$' "$DOCKERFILE" \
    || fail "Dockerfile missing builder stage"
grep -qE '^FROM[[:space:]].*[[:space:]]AS[[:space:]]+runtime$' "$DOCKERFILE" \
    || fail "Dockerfile missing runtime stage"
grep -q 'libpq5' "$DOCKERFILE" \
    || fail "Dockerfile runtime stage missing libpq5 for dlopen PG backend"
grep -q -- '-O2 -std=c11' "$DOCKERFILE" \
    || fail "Dockerfile builder missing -O2 -std=c11 flags"
for bin in ibmilib ibmitermd ibmic ppcrun; do
    grep -q "/usr/local/bin/$bin" "$DOCKERFILE" \
        || fail "Dockerfile missing runtime binary: $bin"
done
grep -q 'ibmi_ile_rt.h' "$DOCKERFILE" \
    || fail "Dockerfile missing ibmi_ile_rt.h header for Step 3B compiled modules"
grep -q 'ibmi_rpc.h' "$DOCKERFILE" \
    || fail "Dockerfile missing ibmi_rpc.h header for Step 4 HTTP RPC ingress"
grep -q 'ibmi_splf.h' "$DOCKERFILE" \
    || fail "Dockerfile missing ibmi_splf.h header for Step 5 spooled files"
grep -q 'ibmi_batch.h' "$DOCKERFILE" \
    || fail "Dockerfile missing ibmi_batch.h header for Step 5 batch job queues"
grep -q 'ui/web/acs5250.html /usr/local/share/ibmi/acs5250.html' "$DOCKERFILE" \
    || fail "Dockerfile missing ui/web/acs5250.html copy"
grep -q '/usr/local/include/ibmi' "$DOCKERFILE" \
    || fail "Dockerfile missing /usr/local/include/ibmi headers for in-container builds"
grep -q 'IBMI_SRC_DIR' "$DOCKERFILE" \
    || fail "Dockerfile missing IBMI_SRC_DIR"
grep -q -- '--http' "$DOCKERFILE" \
    || fail "Dockerfile default CMD missing --http"
grep -q -- '--web-file' "$DOCKERFILE" \
    || fail "Dockerfile default CMD missing --web-file"
grep -qE '^USER[[:space:]]+ibmi$' "$DOCKERFILE" \
    || fail "Dockerfile missing non-root USER ibmi"
grep -qE '^EXPOSE[[:space:]].*2323' "$DOCKERFILE" \
    || fail "Dockerfile missing EXPOSE 2323"
grep -qE '^EXPOSE[[:space:]].*5250' "$DOCKERFILE" \
    || fail "Dockerfile missing EXPOSE 5250"
grep -qE '^EXPOSE[[:space:]].*8080' "$DOCKERFILE" \
    || fail "Dockerfile missing EXPOSE 8080"

# Validate init-pg.sql schemas and _ibmi_meta layout table contract.
for schema in qtemp qgpl company invoice; do
    grep -q "CREATE SCHEMA IF NOT EXISTS $schema;" "$INIT_SQL" \
        || fail "init-pg.sql missing schema $schema"
    grep -q "CREATE TABLE IF NOT EXISTS $schema._ibmi_meta" "$INIT_SQL" \
        || fail "init-pg.sql missing $schema._ibmi_meta"
done
grep -q 'table_name[[:space:]]*TEXT PRIMARY KEY' "$INIT_SQL" \
    || fail "init-pg.sql missing table_name TEXT PRIMARY KEY"
grep -q 'layout_json[[:space:]]*TEXT NOT NULL' "$INIT_SQL" \
    || fail "init-pg.sql missing layout_json TEXT NOT NULL"

# Validate x-logging journald anchor in docker-compose.yml.
grep -qE '^x-logging:[[:space:]]*&logging$' "$COMPOSE_FILE" \
    || fail "docker-compose.yml missing x-logging: &logging anchor"
grep -qE '^[[:space:]]+driver:[[:space:]]*journald$' "$COMPOSE_FILE" \
    || fail "docker-compose.yml missing driver: journald"
grep -q 'tag: "{{.Name}}"' "$COMPOSE_FILE" \
    || fail "docker-compose.yml missing journald tag: \"{{.Name}}\""

# Validate docker-compose.yml via docker compose CLI when available.
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    RENDERED=$(docker compose -f "$COMPOSE_FILE" config) \
        || fail "docker compose config failed for $COMPOSE_FILE"
    docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" config >/dev/null \
        || fail "docker compose config failed for $COMPOSE_FILE + $COMPOSE_TEST_FILE"
    printf '%s\n' "$RENDERED" | grep -q 'postgres:18-alpine' \
        || fail "compose config missing postgres:18-alpine"
    printf '%s\n' "$RENDERED" | grep -q 'target: /var/lib/postgresql$' \
        || fail "compose config missing PostgreSQL 18 /var/lib/postgresql data volume"
    printf '%s\n' "$RENDERED" | grep -q 'pg_isready' \
        || fail "compose config missing pg_isready healthcheck"
    printf '%s\n' "$RENDERED" | grep -q 'IBMI_PG_CONNINFO' \
        || fail "compose config missing IBMI_PG_CONNINFO"
    printf '%s\n' "$RENDERED" | grep -q 'read_only: true' \
        || fail "compose config missing read_only: true on ibmi-runtime"
    JOURNALD_COUNT=$(printf '%s\n' "$RENDERED" | grep -c 'driver: journald' || true)
    [ "$JOURNALD_COUNT" -ge 3 ] \
        || fail "compose config expected driver: journald on db, ibmi-runtime, and nginx (found $JOURNALD_COUNT)"
    TAG_COUNT=$(printf '%s\n' "$RENDERED" | grep -c 'tag:.*{{\.Name}}' || true)
    [ "$TAG_COUNT" -ge 3 ] \
        || fail "compose config expected tag: {{.Name}} on all 3 services (found $TAG_COUNT)"
    printf '%s\n' "$RENDERED" | grep -q 'nginxinc/nginx-unprivileged:1.27-alpine' \
        || fail "compose config missing independent unprivileged nginx edge service"
    printf '%s\n' "$RENDERED" | grep -q 'target: 2323' \
        || fail "compose config missing port 2323"
    printf '%s\n' "$RENDERED" | grep -q 'target: 5250' \
        || fail "compose config missing port 5250"
    printf '%s\n' "$RENDERED" | grep -q 'target: 8080' \
        || fail "compose config missing port 8080"
    printf 'pg_store_test: compose config validation PASS (journald logging verified on %s services)\n' "$JOURNALD_COUNT"
else
    printf 'pg_store_test: SKIPPED docker compose CLI check (docker compose not installed)\n'
    printf 'pg_store_test: static checks PASS\n'
    exit 0
fi

# ---- Phase 2A: Docker-free local initdb/pg_ctl PostgreSQL fallback ----

run_local_pg_roundtrip() {
    LOCAL_PG_DIR=$(mktemp -d /tmp/ibmi_pg_local_XXXXXX)
    LOCAL_PG_SOCK="$LOCAL_PG_DIR/sock"
    LOCAL_PG_DATA="$LOCAL_PG_DIR/data"
    LOCAL_PG_LOG="$LOCAL_PG_DIR/pg.log"
    mkdir -p "$LOCAL_PG_SOCK"

    local_pg_cleanup() {
        if [ -d "$LOCAL_PG_DATA" ]; then
            pg_ctl -D "$LOCAL_PG_DATA" -m immediate stop >/dev/null 2>&1 || true
        fi
        rm -rf "$LOCAL_PG_DIR"
    }
    trap local_pg_cleanup EXIT INT TERM

    initdb -D "$LOCAL_PG_DATA" -U ibmi --auth=trust --encoding=UTF8 --no-locale \
        >/dev/null 2>&1 || fail "local initdb failed"
    pg_ctl -D "$LOCAL_PG_DATA" -l "$LOCAL_PG_LOG" \
        -o "-k $LOCAL_PG_SOCK -h '' -c fsync=off" start >/dev/null \
        || { cat "$LOCAL_PG_LOG" >&2; fail "local pg_ctl start failed"; }

    createdb -h "$LOCAL_PG_SOCK" -U ibmi ibmi || fail "local createdb failed"
    psql -h "$LOCAL_PG_SOCK" -U ibmi -d ibmi -v ON_ERROR_STOP=1 -f "$INIT_SQL" >/dev/null \
        || fail "local init-pg.sql failed"

    LOCAL_CONN="host=$LOCAL_PG_SOCK user=ibmi dbname=ibmi"
    for schema in qtemp qgpl company invoice; do
        META_EXISTS=$(psql -h "$LOCAL_PG_SOCK" -U ibmi -d ibmi -At -v ON_ERROR_STOP=1 \
            -c "SELECT to_regclass('$schema._ibmi_meta') IS NOT NULL;")
        [ "$META_EXISTS" = "t" ] || fail "local PG missing $schema._ibmi_meta"
    done

    if [ -x "$REPO_ROOT/c/build/ibmilib" ] && [ -f "$REPO_ROOT/objects/company_system/COMPANY_SYS.savf" ]; then
        "$REPO_ROOT/c/build/ibmilib" pgload "$LOCAL_CONN" pgtest \
            "$REPO_ROOT/objects/company_system/COMPANY_SYS.savf" \
            || fail "local PG ibmilib pgload failed"
        META_COUNT=$(psql -h "$LOCAL_PG_SOCK" -U ibmi -d ibmi -At -v ON_ERROR_STOP=1 \
            -c 'SELECT count(*) FROM pgtest._ibmi_meta;')
        [ "$META_COUNT" -ge 1 ] || fail "local PG expected >=1 table in pgtest._ibmi_meta"
    else
        META_COUNT=0
        psql -h "$LOCAL_PG_SOCK" -U ibmi -d ibmi -v ON_ERROR_STOP=1 \
            -c 'CREATE SCHEMA IF NOT EXISTS pgtest;' >/dev/null
    fi

    CRUD_OUT=$(psql -h "$LOCAL_PG_SOCK" -U ibmi -d ibmi -At -v ON_ERROR_STOP=1 <<'SQL'
CREATE TABLE pgtest.crud_probe (
    rrn     BIGSERIAL PRIMARY KEY,
    code    TEXT      NOT NULL DEFAULT '',
    amount  NUMERIC(9,2) NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX crud_probe_key_uidx ON pgtest.crud_probe (code COLLATE "C");
CREATE OR REPLACE VIEW pgtest.crud_probe1 AS
    SELECT rrn, code, amount FROM pgtest.crud_probe;
INSERT INTO pgtest.crud_probe (code, amount) VALUES ('ABC', 123.45);
UPDATE pgtest.crud_probe SET amount = 678.90 WHERE code = 'ABC';
SELECT amount FROM pgtest.crud_probe1 WHERE code = 'ABC';
DELETE FROM pgtest.crud_probe WHERE code = 'ABC';
SELECT count(*) FROM pgtest.crud_probe1;
SQL
    )
    printf '%s\n' "$CRUD_OUT" | grep -qx '678.90' \
        || fail "local PG CRUD update/read mismatch: $CRUD_OUT"
    printf '%s\n' "$CRUD_OUT" | tail -n 1 | grep -qx '0' \
        || fail "local PG CRUD delete mismatch: $CRUD_OUT"

    printf 'pg_store_test: PASS (Docker-free local initdb/pg_ctl PostgreSQL verified: %s tables loaded + CRUD/view/delete)\n' \
        "$META_COUNT"
    exit 0
}

# ---- Phase 2B: Live Docker + PostgreSQL + ibmilib pgload round-trip ----

if [ "${PG_TEST_LOCAL_PG:-0}" = 1 ] || ! docker info >/dev/null 2>&1; then
    if command -v initdb >/dev/null 2>&1 && command -v pg_ctl >/dev/null 2>&1 \
            && command -v psql >/dev/null 2>&1 && command -v createdb >/dev/null 2>&1; then
        run_local_pg_roundtrip
    fi
    printf 'pg_store_test: SKIPPED live PostgreSQL round-trip (Docker daemon unavailable and initdb/pg_ctl not installed; run: docker compose up -d --build)\n'
    exit 0
fi

PG_DB=${DB_NAME:-ibmi}
PG_USER=${DB_USER:-ibmi}
STARTED_STACK=0

cleanup() {
    if docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" ps --status running --services 2>/dev/null | grep -qx 'db'; then
        docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
            psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
            -c 'DROP SCHEMA IF EXISTS pgtest CASCADE;' >/dev/null 2>&1 || true
    fi
    if [ "$STARTED_STACK" = 1 ]; then
        docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" down >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

RUNNING=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" ps --status running --services 2>/dev/null || true)
if ! printf '%s\n' "$RUNNING" | grep -qx 'db' \
   || ! printf '%s\n' "$RUNNING" | grep -qx 'ibmi-runtime'; then
    if [ "${PG_TEST_AUTO_UP:-0}" = 1 ]; then
        docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" up -d --build --wait \
            || fail "failed to start docker compose stack"
        STARTED_STACK=1
    else
        printf 'pg_store_test: SKIPPED live PostgreSQL round-trip (services not running; start with: docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build, or set PG_TEST_AUTO_UP=1)\n'
        exit 0
    fi
fi

# 1. Verify initialized default schemas & _ibmi_meta tables exist.
for schema in qtemp qgpl company invoice; do
    META_EXISTS=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
        psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
        -c "SELECT to_regclass('$schema._ibmi_meta') IS NOT NULL;")
    [ "$META_EXISTS" = "t" ] || fail "missing initialized table $schema._ibmi_meta in db"
done

# 2. Load real PUB400 COMPANY_SYS.savf physical files into scratch schema `pgtest`.
docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c 'DROP SCHEMA IF EXISTS pgtest CASCADE;' >/dev/null

docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime \
    /bin/sh -c 'ibmilib pgload "$IBMI_PG_CONNINFO" pgtest /opt/ibmi/objects/company_system/COMPANY_SYS.savf' \
    || fail "ibmilib pgload failed on COMPANY_SYS.savf"

# 3. Verify metadata catalog populated and at least one physical file loaded.
META_COUNT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c 'SELECT count(*) FROM pgtest._ibmi_meta;')
[ "$META_COUNT" -ge 1 ] || fail "expected >=1 table in pgtest._ibmi_meta, got $META_COUNT"

# 4. Verify canonical column CRUD + LF view/index + physical delete round-trip.
CRUD_OUT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" <<'SQL'
CREATE TABLE pgtest.crud_probe (
    rrn     BIGSERIAL PRIMARY KEY,
    code    TEXT      NOT NULL DEFAULT '',
    amount  NUMERIC(9,2) NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX crud_probe_key_uidx
    ON pgtest.crud_probe (code COLLATE "C");
CREATE OR REPLACE VIEW pgtest.crud_probe1 AS
    SELECT code, amount FROM pgtest.crud_probe;
INSERT INTO pgtest.crud_probe (code, amount)
    VALUES ('ABC', 123.45);
UPDATE pgtest.crud_probe
    SET amount = 678.90
    WHERE code = 'ABC';
SELECT amount
    FROM pgtest.crud_probe1
    WHERE code = 'ABC';
DELETE FROM pgtest.crud_probe
    WHERE code = 'ABC';
SELECT count(*)
    FROM pgtest.crud_probe1;
SQL
)

printf '%s\n' "$CRUD_OUT" | grep -qx '678.90' \
    || fail "PG canonical CRUD update/read mismatch: $CRUD_OUT"
printf '%s\n' "$CRUD_OUT" | tail -n 1 | grep -qx '0' \
    || fail "PG canonical CRUD physical delete visibility mismatch: $CRUD_OUT"

# 5. Run unmodified PUB400 PowerPC-AS .obj programs via `ppcrun --pg` directly
#    against PostgreSQL (`pgtest` schema populated from COMPANY_SYS.savf).
EMP_BEFORE=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c 'SELECT count(*) FROM pgtest.employee;')

MYPGM_OUT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime \
    /bin/sh -c 'ppcrun --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest --lib /opt/ibmi/objects/company_system/COMPANY_SYS.savf --pgm MYPGM') \
    || fail "ppcrun --pg MYPGM failed against PostgreSQL"
printf '%s\n' "$MYPGM_OUT" | grep -q '0xfffffff0: return sentinel' \
    || fail "ppcrun --pg MYPGM missing return sentinel"

NEWEMP_INPUT='{"type":"input","aid":"Enter","fields":{"XFIRST":"ADA","XINIT":"L","XLAST":"LOVELACE","XJOB":"ENGINEER","XSAL":"95000.50","XTEL":"4321"}}'
printf '%s\n' "$NEWEMP_INPUT" | docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime \
    /bin/sh -c 'ppcrun --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest --lib /opt/ibmi/objects/company_system/COMPANY_SYS.savf --pgm NEWEMP --pep-arg c1f0f0 --dspf-headless' \
    >/dev/null || fail "ppcrun --pg NEWEMP failed against PostgreSQL"

EMP_AFTER=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c 'SELECT count(*) FROM pgtest.employee;')
[ "$EMP_AFTER" -eq "$((EMP_BEFORE + 1))" ] \
    || fail "ppcrun --pg NEWEMP did not persist row in PostgreSQL (before=$EMP_BEFORE after=$EMP_AFTER)"

# 6. Step 3B: Compile an SQLRPGLE program in-container via CRTSQLRPGI and run
#    the Linux-native .pgm.so against PostgreSQL (`pgtest` schema) via ibmitermd.
PG3B_OUT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime /bin/sh -eu -c '
TMP3B=$(mktemp -d /opt/ibmi/work/pg_step3b_XXXXXX)
trap '\''rm -rf "$TMP3B"'\'' EXIT
mkdir -p "$TMP3B/lib" "$TMP3B/src"
cat >"$TMP3B/src/PGSQL3B.sqlrpgle" <<'\''EOF'\''
**FREE
ctl-opt dftactgrp(*no);
dcl-s cnt int(10) inz(0);
exec sql set option commit = *none;
exec sql insert into DEPARTMENT (DEPTNO, DEPTNAME, MGRNO, ADMRDEPT, LOCATION)
  values ('\''Z99'\'', '\''CLOUD STEP3B'\'', '\''000150'\'', '\''A00'\'', '\''K8S'\'');
exec sql select count(*) into :cnt from DEPARTMENT;
dsply ('\''PG_DEPT_CNT='\'' + %char(cnt));
*inlr = *on;
return;
EOF
ibmilib cl --src-root "$TMP3B/src" --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
    "PGTEST=$TMP3B/lib" "CRTSQLRPGI OBJ(PGTEST/PGSQL3B) SRCSTMF('\''PGSQL3B.sqlrpgle'\'')"
printf "%s\n%s\n%s\n" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"1\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CALL PGTEST/PGSQL3B\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"SIGNOFF\"}}" \
    | ibmitermd --headless --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
        --lib "PGTEST=$TMP3B/lib" --src-dir "$TMP3B/src"
') || fail "Step 3B PostgreSQL compiled SQLRPGLE round-trip failed"

printf '%s\n' "$PG3B_OUT" | grep -q 'PG_DEPT_CNT=' \
    || fail "Step 3B PGSQL3B did not emit expected PG_DEPT_CNT DSPLY output"

DEPT_Z99=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SELECT count(*) FROM pgtest.department WHERE deptno = 'Z99';")
[ "$DEPT_Z99" -eq 1 ] \
    || fail "Step 3B PGSQL3B INSERT into pgtest.department not persisted (count=$DEPT_Z99)"

# 7. Step 3C: Compile & run an RPGLE program using LIKEREC byte-preserving DS
#    overlay (CHAIN + UPDATE EMPLOYEE via DS) + named ACTGRP('PGAG') + RCLACTGRP
#    against PostgreSQL (`pgtest` schema) via ibmitermd, and verify raw_rec BYTEA.
PG3C_OUT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime /bin/sh -eu -c '
TMP3C=$(mktemp -d /opt/ibmi/work/pg_step3c_XXXXXX)
trap '\''rm -rf "$TMP3C"'\'' EXIT
mkdir -p "$TMP3C/lib" "$TMP3C/src"
cat >"$TMP3C/src/PGDS3C.rpgle" <<'\''EOF'\''
**FREE
ctl-opt actgrp('\''PGAG'\'');
dcl-f EMPLOYEE disk usage(*input:*update) keyed;
dcl-ds empDS likerec(EMPLOYEE:*all);
dcl-s calls int(10) inz(0);

calls += 1;
chain ('\''000010'\'') EMPLOYEE empDS;
if %found(EMPLOYEE);
  if calls = 1 and empDS.SALARY <> 160000.25;
    empDS.SALARY = 160000.25;
    update EMPLOYEE empDS;
    dsply ('\''PG3C_C1='\'' + %char(calls) + '\'':'\'' + %trim(empDS.LASTNAME) + '\'':'\'' + %char(empDS.SALARY));
  elseif calls = 1;
    dsply ('\''PG3C_RCL='\'' + %char(calls) + '\'':'\'' + %trim(empDS.LASTNAME) + '\'':'\'' + %char(empDS.SALARY));
  else;
    dsply ('\''PG3C_C2='\'' + %char(calls) + '\'':'\'' + %trim(empDS.LASTNAME) + '\'':'\'' + %char(empDS.SALARY));
  endif;
endif;
*inlr = *off;
return;
EOF
ibmilib cl --src-root "$TMP3C/src" --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
    "PGTEST=$TMP3C/lib" "CRTBNDRPG PGM(PGTEST/PGDS3C) SRCSTMF('\''PGDS3C.rpgle'\'')"
printf "%s\n%s\n%s\n%s\n%s\n%s\n" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"1\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CALL PGTEST/PGDS3C\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CALL PGTEST/PGDS3C\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"RCLACTGRP ACTGRP(PGAG)\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CALL PGTEST/PGDS3C\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"SIGNOFF\"}}" \
    | ibmitermd --headless --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
        --lib "PGTEST=$TMP3C/lib" --src-dir "$TMP3C/src"
') || fail "Step 3C PostgreSQL compiled ActGrp + DS-overlay round-trip failed"

printf '%s\n' "$PG3C_OUT" | grep -q 'PG3C_C1=1:HAAS:160000.25' \
    || fail "Step 3C PGDS3C call 1 output mismatch"
printf '%s\n' "$PG3C_OUT" | grep -q 'PG3C_C2=2:HAAS:160000.25' \
    || fail "Step 3C PGDS3C call 2 (warm ACTGRP PGAG) output mismatch"
printf '%s\n' "$PG3C_OUT" | grep -q 'PG3C_RCL=1:HAAS:160000.25' \
    || fail "Step 3C PGDS3C post-RCLACTGRP call output mismatch"

EMP_SAL_DEC=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SELECT salary FROM pgtest.employee WHERE empno = '000010';")
[ "$EMP_SAL_DEC" = "160000.25" ] \
    || fail "Step 3C PGDS3C canonical SALARY mismatch (want=160000.25 got=$EMP_SAL_DEC)"

# 8. Step 4: Verify PG canonical typed columns (empno, firstnme, lastname,
#    salary) via native psql, plus ibmitermd --http
#    /healthz, /readyz, /metrics, and POST /api/sql native PG SQL pushdown.
PROJ_ROWS=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SELECT empno, lastname, salary FROM pgtest.employee WHERE salary > 50000 ORDER BY empno;")
printf '%s\n' "$PROJ_ROWS" | grep -q '000010|HAAS|160000.25' \
    || fail "Step 4 PG projected columns missing updated 000010|HAAS|160000.25: $PROJ_ROWS"
printf '%s\n' "$PROJ_ROWS" | grep -q '|LOVELACE|95000.50' \
    || fail "Step 4 PG projected columns missing NEWEMP LOVELACE|95000.50: $PROJ_ROWS"

PROJ_FIRST=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SELECT empno, firstnme, lastname, salary FROM pgtest.employee WHERE empno = '000010';")
[ "$PROJ_FIRST" = "000010|CHRISTINE|HAAS|160000.25" ] \
    || fail "Step 4 PG projected firstnme/lastname/salary mismatch: $PROJ_FIRST"

PG4_HTTP=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime /bin/sh -eu -c '
TMP4=$(mktemp -d /opt/ibmi/work/pg_step4_XXXXXX)
TPID=""
cleanup4() {
    if [ -n "$TPID" ]; then
        kill "$TPID" 2>/dev/null || true
        wait "$TPID" 2>/dev/null || true
    fi
    rm -rf "$TMP4"
}
trap cleanup4 EXIT INT TERM

cat >"$TMP4/http_req.c" <<'\''EOF'\''
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int fd;
    struct sockaddr_in sa;
    char req[4096];
    char buf[8192];
    int nreq;
    ssize_t n;
    const char *method;
    const char *path;
    const char *body = "";
    int port;

    if (argc < 4) return 2;
    port = atoi(argv[1]);
    method = argv[2];
    path = argv[3];
    if (argc >= 5) body = argv[4];

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return 1;
    }
    nreq = snprintf(req, sizeof(req),
                    "%s %s HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: %zu\r\n"
                    "Connection: close\r\n\r\n%s",
                    method, path, strlen(body), body);
    if (nreq < 0 || (size_t)nreq >= sizeof(req)) {
        close(fd);
        return 1;
    }
    if (write(fd, req, (size_t)nreq) != (ssize_t)nreq) {
        close(fd);
        return 1;
    }
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (fwrite(buf, 1u, (size_t)n, stdout) != (size_t)n) break;
    }
    close(fd);
    return 0;
}
EOF
gcc -O2 -std=c11 -Wall -Wextra -Werror -o "$TMP4/http_req" "$TMP4/http_req.c"

ibmitermd --bind 127.0.0.1 --http 0 --allow-unauthenticated-dev --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
    --lib "PGTEST=/opt/ibmi/objects/company_system/COMPANY_SYS.savf" \
    --curlib PGTEST >"$TMP4/out" 2>"$TMP4/err" &
TPID=$!

PORT=""
i=0
while [ "$i" -lt 50 ]; do
    if [ -s "$TMP4/err" ]; then
        PORT=$(sed -n '\''s/.*http=\([0-9][0-9]*\).*/\1/p'\'' "$TMP4/err" | head -n 1)
        if [ -n "$PORT" ] && [ "$PORT" != "0" ]; then
            break
        fi
    fi
    i=$((i + 1))
    sleep 0.1
done
[ -n "$PORT" ] && [ "$PORT" != "0" ] || { cat "$TMP4/err" >&2; exit 1; }

printf "===HEALTHZ===\n"
"$TMP4/http_req" "$PORT" GET /healthz
printf "\n===READYZ===\n"
"$TMP4/http_req" "$PORT" GET /readyz
printf "\n===SQL===\n"
"$TMP4/http_req" "$PORT" POST /api/sql '\''{"sql":"SELECT EMPNO, LASTNAME, SALARY FROM EMPLOYEE WHERE SALARY > 50000 ORDER BY EMPNO"}'\''
printf "\n===METRICS===\n"
"$TMP4/http_req" "$PORT" GET /metrics
printf "\n"
') || fail "Step 4 ibmitermd --http PG probe failed"

printf '%s\n' "$PG4_HTTP" | awk '/===HEALTHZ===/,/===READYZ===/' | grep -q 'HTTP/1.1 200' \
    || fail "Step 4 /healthz did not return 200: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===READYZ===/,/===SQL===/' | grep -q 'HTTP/1.1 200' \
    || fail "Step 4 /readyz did not return 200: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===READYZ===/,/===SQL===/' | grep -q '"backend":"postgres"' \
    || fail "Step 4 /readyz missing backend=postgres: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===READYZ===/,/===SQL===/' | grep -q '"pg":"ok"' \
    || fail "Step 4 /readyz missing pg=ok: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===SQL===/,/===METRICS===/' | grep -q 'HTTP/1.1 200' \
    || fail "Step 4 POST /api/sql did not return 200: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===SQL===/,/===METRICS===/' | grep -q 'HAAS' \
    || fail "Step 4 POST /api/sql missing HAAS row: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===SQL===/,/===METRICS===/' | grep -q '160000.25' \
    || fail "Step 4 POST /api/sql missing updated salary 160000.25: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===SQL===/,/===METRICS===/' | grep -q 'LOVELACE' \
    || fail "Step 4 POST /api/sql missing LOVELACE row: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===METRICS===/,0' | grep -q 'HTTP/1.1 200' \
    || fail "Step 4 /metrics did not return 200: $PG4_HTTP"
printf '%s\n' "$PG4_HTTP" | awk '/===METRICS===/,0' | grep -q 'ibmi_rpc_sql_total{status="ok"} 1' \
    || fail "Step 4 /metrics missing ibmi_rpc_sql_total{status=\"ok\"} 1: $PG4_HTTP"

# 9. Step 5: Verify PostgreSQL commitment control (STRCMTCTL / ROLBK / COMMIT),
#    _ibmi_jobq + _ibmi_splf tables, and /api/batch/* + /api/splf/* HTTP endpoints.
PG5_CMT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime /bin/sh -eu -c '
TMP5=$(mktemp -d /opt/ibmi/work/pg_step5_cmt_XXXXXX)
trap '\''rm -rf "$TMP5"'\'' EXIT
mkdir -p "$TMP5/lib" "$TMP5/src"
cat >"$TMP5/src/PGCMT5.sqlrpgle" <<'\''EOF'\''
**FREE
ctl-opt dftactgrp(*no);
exec sql update DEPARTMENT set LOCATION = '\''ROLLED'\'' where DEPTNO = '\''Z99'\'';
rolbk;
exec sql update DEPARTMENT set LOCATION = '\''COMMIT5'\'' where DEPTNO = '\''Z99'\'';
commit;
dsply '\''PGCMT5_OK'\'';
*inlr = *on;
return;
EOF
ibmilib cl --src-root "$TMP5/src" --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
    "PGTEST=$TMP5/lib" "CRTSQLRPGI OBJ(PGTEST/PGCMT5) SRCSTMF('\''PGCMT5.sqlrpgle'\'')"
printf "%s\n%s\n%s\n%s\n%s\n%s\n" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"1\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"STRCMTCTL LCKLVL(*CHG) CMTSCOPE(*JOB)\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"CALL PGTEST/PGCMT5\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"ENDCMTCTL\"}}" \
    "{\"type\":\"input\",\"aid\":\"Enter\",\"fields\":{\"CMD\":\"SIGNOFF\"}}" \
    "" \
    | ibmitermd --headless --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
        --lib "PGTEST=$TMP5/lib" --src-dir "$TMP5/src"
') || fail "Step 5 PostgreSQL STRCMTCTL/ROLBK/COMMIT round-trip failed"

printf '%s\n' "$PG5_CMT" | grep -q 'PGCMT5_OK' \
    || fail "Step 5 PGCMT5 did not emit PGCMT5_OK"

DEPT_LOC=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SELECT trim(location) FROM pgtest.department WHERE deptno = 'Z99';")
[ "$DEPT_LOC" = "COMMIT5" ] \
    || fail "Step 5 PG commitment control expected LOCATION=COMMIT5, got '$DEPT_LOC'"

PG5_HTTP=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T ibmi-runtime /bin/sh -eu -c '
TMP5H=$(mktemp -d /opt/ibmi/work/pg_step5_http_XXXXXX)
TPID=""
cleanup5() {
    if [ -n "$TPID" ]; then
        kill "$TPID" 2>/dev/null || true
        wait "$TPID" 2>/dev/null || true
    fi
    rm -rf "$TMP5H"
}
trap cleanup5 EXIT INT TERM
mkdir -p "$TMP5H/lib" "$TMP5H/src"

cat >"$TMP5H/src/PGRPT5.rpgle" <<'\''EOF'\''
**FREE
ctl-opt dftactgrp(*no);
dcl-f QSYSPRT printer(132) oflind(inof);
dcl-s inof ind inz(*off);
dcl-s line char(132);
line = '\''STEP5 PG BATCH REPORT - Z99 COMMIT5'\'';
write QSYSPRT line;
*inlr = *on;
return;
EOF
ibmilib cl --src-root "$TMP5H/src" --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
    "PGTEST=$TMP5H/lib" "CRTBNDRPG PGM(PGTEST/PGRPT5) SRCSTMF('\''PGRPT5.rpgle'\'')"

cat >"$TMP5H/http_req.c" <<'\''EOF'\''
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int fd;
    struct sockaddr_in sa;
    char req[4096];
    char buf[8192];
    int nreq;
    ssize_t n;
    const char *method;
    const char *path;
    const char *body = "";
    int port;

    if (argc < 4) return 2;
    port = atoi(argv[1]);
    method = argv[2];
    path = argv[3];
    if (argc >= 5) body = argv[4];

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return 1;
    }
    nreq = snprintf(req, sizeof(req),
                    "%s %s HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: %zu\r\n"
                    "Connection: close\r\n\r\n%s",
                    method, path, strlen(body), body);
    if (nreq < 0 || (size_t)nreq >= sizeof(req)) {
        close(fd);
        return 1;
    }
    if (write(fd, req, (size_t)nreq) != (ssize_t)nreq) {
        close(fd);
        return 1;
    }
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (fwrite(buf, 1u, (size_t)n, stdout) != (size_t)n) break;
    }
    close(fd);
    return 0;
}
EOF
gcc -O2 -std=c11 -Wall -Wextra -Werror -o "$TMP5H/http_req" "$TMP5H/http_req.c"

ibmitermd --bind 127.0.0.1 --http 0 --allow-unauthenticated-dev --pg "$IBMI_PG_CONNINFO" --pg-schema pgtest \
    --lib "PGTEST=$TMP5H/lib" --curlib PGTEST >"$TMP5H/out" 2>"$TMP5H/err" &
TPID=$!

PORT=""
i=0
while [ "$i" -lt 50 ]; do
    if [ -s "$TMP5H/err" ]; then
        PORT=$(sed -n '\''s/.*http=\([0-9][0-9]*\).*/\1/p'\'' "$TMP5H/err" | head -n 1)
        if [ -n "$PORT" ] && [ "$PORT" != "0" ]; then
            break
        fi
    fi
    i=$((i + 1))
    sleep 0.1
done
[ -n "$PORT" ] && [ "$PORT" != "0" ] || { cat "$TMP5H/err" >&2; exit 1; }

printf "===SUBMIT===\n"
"$TMP5H/http_req" "$PORT" POST /api/batch/submit '\''{"cmd":"CALL PGTEST/PGRPT5","job":"PGRPTJOB","jobq":"QBATCH"}'\''
printf "\n===JOBS_BEFORE===\n"
"$TMP5H/http_req" "$PORT" GET /api/batch/jobs
printf "\n===RUN===\n"
"$TMP5H/http_req" "$PORT" POST /api/batch/run '\''{"max":1}'\''
printf "\n===SPLF_LIST===\n"
SPLF_JSON=$("$TMP5H/http_req" "$PORT" GET /api/splf)
printf "%s\n" "$SPLF_JSON"
SPLF_ID=$(printf "%s\n" "$SPLF_JSON" | sed -n '\''s/.*"id":"\([^"]*\)".*/\1/p'\'' | head -n 1)
printf "\n===SPLF_PDF===\n"
"$TMP5H/http_req" "$PORT" GET "/api/splf/$SPLF_ID/pdf"
printf "\n===METRICS5===\n"
"$TMP5H/http_req" "$PORT" GET /metrics
printf "\n"
') || fail "Step 5 ibmitermd --http PG batch/splf probe failed"

printf '%s\n' "$PG5_HTTP" | awk '/===SUBMIT===/,/===JOBS_BEFORE===/' | grep -q 'HTTP/1.1 202' \
    || fail "Step 5 POST /api/batch/submit did not return 202"
printf '%s\n' "$PG5_HTTP" | awk '/===JOBS_BEFORE===/,/===RUN===/' | grep -q '"status":"JOBQ"' \
    || fail "Step 5 GET /api/batch/jobs missing JOBQ entry"
printf '%s\n' "$PG5_HTTP" | awk '/===RUN===/,/===SPLF_LIST===/' | grep -q '"status":"OUTQ"' \
    || fail "Step 5 POST /api/batch/run missing OUTQ completion"
printf '%s\n' "$PG5_HTTP" | awk '/===SPLF_LIST===/,/===SPLF_PDF===/' | grep -q 'QSYSPRT' \
    || fail "Step 5 GET /api/splf missing QSYSPRT spooled file"
printf '%s\n' "$PG5_HTTP" | awk '/===SPLF_PDF===/,/===METRICS5===/' | grep -q 'application/pdf' \
    || fail "Step 5 GET /api/splf/<id>/pdf missing application/pdf Content-Type"
printf '%s\n' "$PG5_HTTP" | awk '/===SPLF_PDF===/,/===METRICS5===/' | grep -q '%PDF-1.4' \
    || fail "Step 5 GET /api/splf/<id>/pdf missing %PDF-1.4 header"
printf '%s\n' "$PG5_HTTP" | awk '/===METRICS5===/,0' | grep -q 'ibmi_rpc_batch_submit_total 1' \
    || fail "Step 5 /metrics missing ibmi_rpc_batch_submit_total 1"
printf '%s\n' "$PG5_HTTP" | awk '/===METRICS5===/,0' | grep -q 'ibmi_rpc_batch_run_total 1' \
    || fail "Step 5 /metrics missing ibmi_rpc_batch_run_total 1"

PG_JOBQ_CNT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SELECT count(*) FROM pgtest._ibmi_jobq WHERE status = 'OUTQ';")
[ "$PG_JOBQ_CNT" -ge 1 ] \
    || fail "Step 5 pgtest._ibmi_jobq missing OUTQ row (count=$PG_JOBQ_CNT)"

PG_SPLF_CNT=$(docker compose -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" exec -T db \
    psql -At -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB" \
    -c "SELECT count(*) FROM pgtest._ibmi_splf WHERE file_name = 'QSYSPRT';")
[ "$PG_SPLF_CNT" -ge 1 ] \
    || fail "Step 5 pgtest._ibmi_splf missing QSYSPRT row (count=$PG_SPLF_CNT)"

printf 'pg_store_test: PASS (live Docker PostgreSQL + ibmilib pgload loaded %s tables + CRUD + ppcrun --pg MYPGM & NEWEMP %s->%s rows + Step 3B SQLRPGLE + Step 3C ActGrp/DS-overlay + Step 4 PG dual-projection & HTTP RPC + Step 5 CMTCTL/_ibmi_jobq/_ibmi_splf/PDF verified)\n' \
    "$META_COUNT" "$EMP_BEFORE" "$EMP_AFTER"
