#!/bin/sh
# @@License : MIT
# Run the database timestamp compatibility suite against disposable local engines.

set -eu

command -v docker >/dev/null 2>&1 || {
  echo 'ERROR: docker not found' >&2
  exit 69
}
command -v timeout >/dev/null 2>&1 || {
  echo 'ERROR: timeout not found' >&2
  exit 69
}
command -v od >/dev/null 2>&1 || {
  echo 'ERROR: od not found' >&2
  exit 69
}
docker info >/dev/null 2>&1 || {
  echo 'ERROR: Docker daemon is unavailable' >&2
  exit 69
}

PROJECT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
PROJECT_NAME=caslink
PROJECT_ORG=webappsgo
INTERNAL_NAME=caslink
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME"
TIMEOUT_SECONDS=${CASLINK_DATABASE_COMPAT_TIMEOUT:-14400}

case "$TIMEOUT_SECONDS" in
  '' | *[!0-9]*)
    echo 'ERROR: CASLINK_DATABASE_COMPAT_TIMEOUT must be a positive integer' >&2
    exit 64
    ;;
esac
if [ "$TIMEOUT_SECONDS" -lt 1 ]; then
  echo 'ERROR: CASLINK_DATABASE_COMPAT_TIMEOUT must be a positive integer' >&2
  exit 64
fi

umask 077
mkdir -p "$PROJECT_TMP_DIR/runs"
chmod 0700 "$PROJECT_TMP_DIR" "$PROJECT_TMP_DIR/runs"
RUN_DIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXXXX")
chmod 0700 "$RUN_DIR"
RUN_ID=$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)
NETWORK_NAME="$PROJECT_NAME-$RUN_ID"
POSTGRES_NAME="$PROJECT_NAME-postgres-$RUN_ID"
MYSQL_NAME="$PROJECT_NAME-mysql-$RUN_ID"
MARIADB_NAME="$PROJECT_NAME-mariadb-$RUN_ID"
LIBSQL_NAME="$PROJECT_NAME-libsql-$RUN_ID"
MSSQL_NAME="$PROJECT_NAME-mssql-$RUN_ID"
RUNNER_NAME="$PROJECT_NAME-test-$RUN_ID"
MSSQL_PASSWORD="Aa9!$(od -An -N14 -tx1 /dev/urandom | tr -d ' \n')"

cleanup() {
  status=$?
  trap - EXIT HUP INT TERM
  for container_name in "$RUNNER_NAME" "$MSSQL_NAME" "$LIBSQL_NAME" "$MARIADB_NAME" "$MYSQL_NAME" "$POSTGRES_NAME"; do
    if docker container inspect "$container_name" >/dev/null 2>&1; then
      if ! docker container rm --force "$container_name" >/dev/null 2>&1; then
        echo "ERROR: failed to remove task container $container_name" >&2
        status=1
      fi
    fi
  done
  if docker network inspect "$NETWORK_NAME" >/dev/null 2>&1; then
    if ! docker network rm "$NETWORK_NAME" >/dev/null 2>&1; then
      echo "ERROR: failed to remove task network $NETWORK_NAME" >&2
      status=1
    fi
  fi
  if [ -d "$RUN_DIR" ] && ! rm -r -- "$RUN_DIR"; then
    echo "ERROR: failed to remove temporary run directory $RUN_DIR" >&2
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$RUN_DIR/mod" "$RUN_DIR/build" "$RUN_DIR/test"
timeout -k 30 "$TIMEOUT_SECONDS" docker network create "$NETWORK_NAME" >/dev/null

start_engine() {
  engine_name=$1
  network_alias=$2
  shift
  shift
  timeout -k 30 "$TIMEOUT_SECONDS" docker run -d \
    --no-healthcheck \
    --name "$engine_name" \
    --network "$NETWORK_NAME" \
    --network-alias "$network_alias" \
    --memory=4g --cpus=2 --cpu-shares=256 \
    "$@" >/dev/null
}

wait_for_engine() {
  engine_name=$1
  probe=$2
  deadline=$(($(date +%s) + 180))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if docker exec "$engine_name" sh -c "$probe" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "ERROR: database engine $engine_name did not become ready within 180 seconds" >&2
  return 1
}

run_target() {
  target_name=$1
  engine_name=$2
  readiness_probe=$3
  shift 3
  engine_ip=
  if [ -n "$engine_name" ]; then
    start_engine "$engine_name" "$target_name" "$@"
    wait_for_engine "$engine_name" "$readiness_probe"
    engine_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$engine_name")
    if [ -z "$engine_ip" ]; then
      echo "ERROR: database engine $engine_name has no network address" >&2
      return 1
    fi
  fi
  timeout -k 30 "$TIMEOUT_SECONDS" docker run --rm --no-healthcheck \
    --name "$RUNNER_NAME" \
    --network "$NETWORK_NAME" \
    --memory=8g --cpus=2 --cpu-shares=256 \
    -v "$PROJECT_DIR:/app:ro" \
    -v "$RUN_DIR:/project-tmp" \
    -w /app \
    -e CGO_ENABLED=0 \
    -e GOFLAGS=-buildvcs=false \
    -e GOMODCACHE=/project-tmp/mod \
    -e GOCACHE=/project-tmp/build \
    -e TMPDIR=/project-tmp/test \
    -e "CASLINK_DATABASE_COMPAT_TARGET=$target_name" \
    -e "CASLINK_DATABASE_COMPAT_HOST=$engine_ip" \
    -e "CASLINK_DATABASE_COMPAT_MSSQL_PASSWORD=$MSSQL_PASSWORD" \
    casjaysdev/go:latest \
    go test -tags=databasecompat -count=1 ./tests/database_compatibility
  if [ -n "$engine_name" ]; then
    docker container rm --force "$engine_name" >/dev/null
  fi
}

run_target sqlite '' ''
run_target postgres "$POSTGRES_NAME" 'pg_isready -U postgres' \
  -e POSTGRES_HOST_AUTH_METHOD=trust \
  postgres:17
run_target mysql "$MYSQL_NAME" 'mysqladmin ping -h 127.0.0.1 -uroot' \
  -e MYSQL_ALLOW_EMPTY_PASSWORD=yes \
  mysql:8.4
run_target mariadb "$MARIADB_NAME" 'mariadb-admin ping -h 127.0.0.1 -uroot' \
  -e MYSQL_ALLOW_EMPTY_PASSWORD=yes \
  mariadb:11
run_target libsql "$LIBSQL_NAME" 'bash -c "echo > /dev/tcp/127.0.0.1/8080"' \
  ghcr.io/tursodatabase/libsql-server:latest \
  sqld --http-listen-addr 0.0.0.0:8080 --db-path /var/lib/sqld/data.db
run_target mssql "$MSSQL_NAME" "(/opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P \"\$MSSQL_SA_PASSWORD\" -Q \"SELECT 1\" >/dev/null 2>&1) || (/opt/mssql-tools/bin/sqlcmd -S localhost -U sa -P \"\$MSSQL_SA_PASSWORD\" -Q \"SELECT 1\" >/dev/null 2>&1)" \
  -e ACCEPT_EULA=Y \
  -e MSSQL_PID=Developer \
  -e "MSSQL_SA_PASSWORD=$MSSQL_PASSWORD" \
  mcr.microsoft.com/mssql/server:2022-latest
