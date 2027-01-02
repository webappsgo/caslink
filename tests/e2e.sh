#!/bin/sh
# @@License : MIT
# On-demand browser E2E runner per AI.md PART 29.

set -eu
command -v docker >/dev/null 2>&1 || {
  echo 'ERROR: docker not found' >&2
  exit 69
}
command -v timeout >/dev/null 2>&1 || {
  echo 'ERROR: timeout not found' >&2
  exit 69
}
command -v script >/dev/null 2>&1 || {
  echo 'ERROR: script (util-linux) not found' >&2
  exit 69
}
docker info >/dev/null 2>&1 || {
  echo 'ERROR: Docker daemon is unavailable' >&2
  exit 69
}
if [ -n "${CASLINK_E2E_PROJECT_DIR:-}" ]; then
  PROJECT_DIR="$CASLINK_E2E_PROJECT_DIR"
else
  PROJECT_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo 'ERROR: not in a Git worktree' >&2
    exit 69
  }
fi
__idea_value() {
  awk -v key="$1" '
    {
      separator = index($0, ":")
      if (!found && separator > 0 && substr($0, 1, separator - 1) == key) {
        value = substr($0, separator + 1)
        sub(/^[[:space:]]*/, "", value)
        found = 1
      }
    }
    END { print value }
  ' "$PROJECT_DIR/IDEA.md" | tr -d '\"' | tr -d "'"
}
PROJECT_NAME="$(__idea_value project_name)"
PROJECT_ORG="$(__idea_value project_org)"
INTERNAL_NAME="$(__idea_value internal_name)"
ADMIN_PATH="$(__idea_value admin_path)"
PROJECT_NAME="${PROJECT_NAME:-${PROJECT_DIR##*/}}"
PROJECT_PARENT="${PROJECT_DIR%/*}"
PROJECT_ORG="${PROJECT_ORG:-${PROJECT_PARENT##*/}}"
unset PROJECT_PARENT
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
ADMIN_PATH="${ADMIN_PATH:-administration}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME}"
TEST_DOMAIN="${CASLINK_E2E_DOMAIN:-$PROJECT_NAME.localhost}"
BIN_DIR="${BINDIR:-$PROJECT_TMP_DIR/go/bin}"
case "$BIN_DIR" in
  /*) ;;
  *) BIN_DIR="$PROJECT_TMP_DIR/$BIN_DIR" ;;
esac
SERVER_CONTAINER="${PROJECT_NAME}-server-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
CHROME_CONTAINER="${PROJECT_NAME}-browser-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
RUNNER_CONTAINER="${PROJECT_NAME}-test-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
DEPENDENCY_CONTAINER="${PROJECT_NAME}-dependency-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
NETWORK="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
umask 077
mkdir -p "$PROJECT_TMP_DIR/runs"
chmod 0700 "$PROJECT_TMP_DIR/runs"
if [ -n "${CASLINK_E2E_ARTIFACT_DIR:-}" ]; then
  ARTIFACT_DIR="$CASLINK_E2E_ARTIFACT_DIR"
  mkdir -p "$ARTIFACT_DIR"
else
  ARTIFACT_DIR="$(mktemp -d "$PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")"
fi
SOURCE_DIR="$ARTIFACT_DIR/source"
mkdir -p "$SOURCE_DIR"
git -C "$PROJECT_DIR" ls-files -co --exclude-standard -z >"$ARTIFACT_DIR/source-files.list"
tar -C "$PROJECT_DIR" --ignore-failed-read --warning=no-failed-read -cf - --null -T "$ARTIFACT_DIR/source-files.list" | tar -C "$SOURCE_DIR" -xf -
__cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && docker inspect "$SERVER_CONTAINER" >/dev/null 2>&1; then
    mkdir -p "$ARTIFACT_DIR/e2e"
    docker cp "$SERVER_CONTAINER:/testdata/log/server.log" "$ARTIFACT_DIR/e2e/server.log" >/dev/null 2>&1 || true
    if [ -f "$ARTIFACT_DIR/e2e/server.log" ]; then
      sed -E -i \
        -e 's/[[:xdigit:]]{32}/[REDACTED]/g' \
        -e 's/adm_[[:alnum:]]{32}/[REDACTED]/g' \
        "$ARTIFACT_DIR/e2e/server.log"
      chmod 0600 "$ARTIFACT_DIR/e2e/server.log"
    fi
  fi
  if [ "$status" -ne 0 ] && docker inspect "$CHROME_CONTAINER" >/dev/null 2>&1; then
    docker logs "$CHROME_CONTAINER" >"$ARTIFACT_DIR/e2e/chromium.log" 2>&1 || true
    chmod 0600 "$ARTIFACT_DIR/e2e/chromium.log"
  fi
  if [ "$status" -ne 0 ] && [ -f "$ARTIFACT_DIR/e2e/runner.log" ]; then
    sed -E -i \
      -e 's/([Bb]earer[[:space:]]+)[[:alnum:]_.=-]+/\1[REDACTED]/g' \
      -e 's/(X-Setup-Token:[[:space:]]*)[[:alnum:]_.=-]+/\1[REDACTED]/g' \
      -e 's/adm_[[:alnum:]]+|usr_[[:alnum:]]+/[REDACTED]/g' \
      -e 's/E2E-Only-Admin-2026!|E2E-Only-Password-2026!/[REDACTED]/g' \
      -e 's/[[:xdigit:]]{32}/[REDACTED]/g' \
      "$ARTIFACT_DIR/e2e/runner.log"
    chmod 0600 "$ARTIFACT_DIR/e2e/runner.log"
  fi
  docker rm -f "$RUNNER_CONTAINER" "$CHROME_CONTAINER" "$SERVER_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [ "$status" -eq 0 ]; then
    if ! rm -r -- "$ARTIFACT_DIR"; then
      echo "ERROR: could not remove E2E run directory $ARTIFACT_DIR" >&2
      exit 1
    fi
  else
    echo "E2E failure artifacts retained at $ARTIFACT_DIR" >&2
  fi
}
trap __cleanup 0 INT TERM

[ -x "$BIN_DIR/$PROJECT_NAME" ] || {
  echo "ERROR: missing server binary $BIN_DIR/$PROJECT_NAME; run make build first" >&2
  exit 1
}
mkdir -p "$ARTIFACT_DIR/config" "$ARTIFACT_DIR/data" "$ARTIFACT_DIR/cache" "$ARTIFACT_DIR/backup" "$ARTIFACT_DIR/log"
cat >"$ARTIFACT_DIR/config/server.yml" <<'EOF'
server:
  features:
    billing:
      enabled: true
    custom_domains:
      enabled: true
    federation:
      enabled: true
  orgs:
    enabled: true
    creation:
      mode: open
  users:
    enabled: true
    registration:
      enabled: true
      mode: open
limit:
  read: { requests: 1000000, window: 60 }
  write: { requests: 1000000, window: 60 }
  health: { requests: 1000000, window: 60 }
  strict: { requests: 1000000, window: 900 }
  file_upload: { requests: 1000000, window: 3600 }
  auth_failures:
    requests: 1000000
    window: 900
    prefix_requests: 1000000
    global_requests: 1000000
  global_burst: 1000000
EOF
SERVER_PORT="${CASLINK_E2E_PORT:-64581}"
network_created=0
for _ in $(seq 1 32); do
  subnet_first="$(od -An -N1 -tu1 /dev/urandom | tr -d ' ')"
  subnet_second="$(od -An -N1 -tu1 /dev/urandom | tr -d ' ')"
  subnet="10.$((240 + subnet_first % 16)).$((subnet_second % 256)).0/24"
  if docker network create --internal --subnet "$subnet" "$NETWORK" >/dev/null 2>&1; then
    network_created=1
    break
  fi
done
if [ "$network_created" -ne 1 ]; then
  echo 'ERROR: could not allocate an isolated Docker subnet for E2E' >&2
  exit 1
fi
cat >>"$ARTIFACT_DIR/config/server.yml" <<EOF
proxy:
  trusted:
    - "$subnet"
EOF
SERVER_START_COMMAND="if ! id caslink >/dev/null 2>&1; then adduser -S -D -H -h /nonexistent -s /sbin/nologin caslink; fi && chown -R caslink /testdata && exec \"/app/$PROJECT_NAME\""
SERVER_START_COMMAND="$SERVER_START_COMMAND --config /testdata/config"
SERVER_START_COMMAND="$SERVER_START_COMMAND --data /testdata/data"
SERVER_START_COMMAND="$SERVER_START_COMMAND --cache /testdata/cache"
SERVER_START_COMMAND="$SERVER_START_COMMAND --backup /testdata/backup"
SERVER_START_COMMAND="$SERVER_START_COMMAND --log /testdata/log"
SERVER_START_COMMAND="$SERVER_START_COMMAND --pid /testdata/server.pid"
SERVER_START_COMMAND="$SERVER_START_COMMAND --address 0.0.0.0"
SERVER_START_COMMAND="$SERVER_START_COMMAND --port $SERVER_PORT --debug"
SERVER_START_COMMAND="$SERVER_START_COMMAND > /testdata/log/server.log 2>&1"
timeout -k 30s "${CASLINK_E2E_CONTAINER_TIMEOUT:-3600}s" docker run -d --rm --no-healthcheck --name "$SERVER_CONTAINER" \
  --network "$NETWORK" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  --network-alias "$PROJECT_NAME-server" \
  --network-alias "$TEST_DOMAIN" \
  -e SERVER_PORT="$SERVER_PORT" \
  -e PROJECT_NAME="$PROJECT_NAME" \
  -e MODE=development \
  -e DOMAIN="$TEST_DOMAIN" \
  -e PROJECT_TMP_DIR=/testdata/cache/tmp/webappsgo/caslink \
  -v "$BIN_DIR:/app:ro" \
  -v "$ARTIFACT_DIR:/testdata" \
  casjaysdev/go:latest sh -c "$SERVER_START_COMMAND" \
  >/dev/null
unset SERVER_START_COMMAND
docker exec "$SERVER_CONTAINER" sh -c "echo $SERVER_PORT > /testdata/port"
SERVER_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SERVER_CONTAINER")"
printf '%s %s\n' "$SERVER_IP" "$TEST_DOMAIN" >"$ARTIFACT_DIR/hosts"
CHROME_IP=""
timeout -k 30s "${CASLINK_E2E_CONTAINER_TIMEOUT:-3600}s" docker run -d --rm --no-healthcheck --name "$CHROME_CONTAINER" --network "$NETWORK" \
  --memory=4g --cpus=2 --cpu-shares=256 \
  --network-alias chromium --add-host "$TEST_DOMAIN:$SERVER_IP" \
  --entrypoint /bin/bash chromedp/headless-shell:latest \
  -c 'exec socat TCP4-LISTEN:9222,fork TCP4:127.0.0.1:9223 &
    exec /headless-shell/headless-shell --no-sandbox --use-gl=angle \
      --use-angle=swiftshader --remote-debugging-address=0.0.0.0 \
      --remote-debugging-port=9223 "$@"' \
  caslink-chrome --disable-dev-shm-usage "--host-resolver-rules=MAP $TEST_DOMAIN $SERVER_IP" >/dev/null
CHROME_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CHROME_CONTAINER")"
if [ -z "$SERVER_IP" ] || [ -z "$CHROME_IP" ]; then
  echo 'ERROR: Docker did not assign internal addresses to the E2E containers' >&2
  exit 1
fi
chrome_ready=0
for _ in $(seq 1 "${CASLINK_E2E_CHROME_WAIT:-90}"); do
  if docker exec "$SERVER_CONTAINER" curl -q -LSsf --max-time 2 "http://$CHROME_IP:9222/json/version" >/dev/null 2>&1; then
    chrome_ready=1
    break
  fi
  sleep 1
done
if [ "$chrome_ready" -ne 1 ]; then
  docker logs "$CHROME_CONTAINER" >&2 || true
  echo 'ERROR: headless Chromium did not expose its CDP endpoint' >&2
  exit 1
fi

ready=0
for _ in $(seq 1 "${CASLINK_E2E_SERVER_WAIT:-90}"); do
  if docker exec "$SERVER_CONTAINER" sh -c "curl -q -LSsf --max-time 2 http://127.0.0.1:$SERVER_PORT/server/healthz >/dev/null" 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  docker exec "$SERVER_CONTAINER" sed -E \
    -e 's/[[:xdigit:]]{32}/[REDACTED]/g' \
    -e 's/adm_[[:alnum:]]{32}/[REDACTED]/g' \
    /testdata/log/server.log >&2 || true
  echo 'ERROR: E2E server did not become ready' >&2
  exit 1
fi

# Rotate and capture the setup token through a TTY, keeping it in memory only.
SETUP_TOKEN_COMMAND="docker exec --user 0:0 -it $SERVER_CONTAINER /app/$PROJECT_NAME \
  --config /testdata/config \
  --data /testdata/data \
  --cache /testdata/cache \
  --backup /testdata/backup \
  --log /testdata/log \
  --pid /testdata/server.pid \
  --maintenance setup-token"
SETUP_TOKEN_OUTPUT="$(
  timeout 15 script -q -c "$SETUP_TOKEN_COMMAND" /dev/null |
    tr -cd '[:print:]\n'
)"
unset SETUP_TOKEN_COMMAND
SETUP_TOKEN="$(printf '%s\n' "$SETUP_TOKEN_OUTPUT" | sed -nE 's/.*Setup token \(shown once\): ([[:xdigit:]]{32}).*/\1/p' | head -n 1)"
if [ -z "$SETUP_TOKEN" ]; then
  printf '%s\n' "$SETUP_TOKEN_OUTPUT" | sed -E 's/(Setup token \(shown once\): ).*/\1[REDACTED]/' >&2
  echo 'ERROR: server did not disclose a replacement setup token through the TTY' >&2
  exit 1
fi
unset SETUP_TOKEN_OUTPUT
API="http://127.0.0.1:$SERVER_PORT/api/v1/server/$ADMIN_PATH/setup"
__setup_curl() {
  printf 'header = "Authorization: Bearer %s"\n' "$SETUP_TOKEN" |
    docker exec -i "$SERVER_CONTAINER" curl -q -LSsf --config - "$@"
}
__setup_curl --max-time 10 -X POST -H 'Content-Type: application/json' "$API/verify" >/dev/null
docker exec "$SERVER_CONTAINER" sh -c '
  umask 077
  printf "%s\n" \
    "{\"username\":\"e2e-admin\",\"password\":\"E2E-Only-Admin-2026!\",\"confirm_password\":\"E2E-Only-Admin-2026!\",\"email\":\"e2e-admin@example.test\"}" \
    > /testdata/setup-account.json
  printf "%s\n" "{}" > /testdata/setup-config.json
  printf "%s\n" "{\"enable_2fa\":false}" > /testdata/setup-security.json
  printf "%s\n" "{}" > /testdata/setup-services.json
'
__setup_curl --max-time 15 -X POST \
  -H 'Content-Type: application/json' \
  --data-binary @/testdata/setup-account.json \
  "$API/account" >/dev/null
__setup_curl --max-time 15 -X POST -H 'Content-Type: application/json' "$API/token" >/dev/null
__setup_curl --max-time 15 -X POST -H 'Content-Type: application/json' --data-binary @/testdata/setup-config.json "$API/config" >/dev/null
__setup_curl --max-time 15 -X POST -H 'Content-Type: application/json' --data-binary @/testdata/setup-security.json "$API/security" >/dev/null
__setup_curl --max-time 15 -X POST -H 'Content-Type: application/json' --data-binary @/testdata/setup-services.json "$API/services" >/dev/null
__setup_curl --max-time 15 -X POST "$API/complete" >/dev/null
unset SETUP_TOKEN

GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
mkdir -p "$GO_CACHE" "$GO_BUILD"
mkdir -p "$ARTIFACT_DIR/e2e"
mkdir -p "$ARTIFACT_DIR/tmp"
timeout -k 30s "${CASLINK_E2E_DEPENDENCY_TIMEOUT:-600}s" docker run --rm --no-healthcheck --name "$DEPENDENCY_CONTAINER" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  -v "$SOURCE_DIR:/app:ro" -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" -w /app \
  -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  casjaysdev/go:latest go mod download
if [ -n "${CASLINK_E2E_TEST_BINARY:-}" ]; then
  [ -f "$CASLINK_E2E_TEST_BINARY" ] || {
    echo "ERROR: missing prebuilt E2E test binary $CASLINK_E2E_TEST_BINARY" >&2
    exit 1
  }
  set -- -test.timeout="${CASLINK_E2E_TEST_TIMEOUT:-110m}" -test.v
  if [ -n "${CASLINK_E2E_TEST_FILTER:-}" ]; then set -- "$@" -test.run "$CASLINK_E2E_TEST_FILTER"; fi
else
  set -- -tags=e2e -timeout "${CASLINK_E2E_TEST_TIMEOUT:-110m}" -v
  if [ -n "${CASLINK_E2E_TEST_FILTER:-}" ]; then set -- "$@" -run "$CASLINK_E2E_TEST_FILTER"; fi
fi
runner_log="$ARTIFACT_DIR/e2e/runner.log"
test_status=0
if [ -n "${CASLINK_E2E_TEST_BINARY:-}" ]; then
  timeout -k 30s "${CASLINK_E2E_TIMEOUT:-7200}s" docker run --rm --no-healthcheck --name "$RUNNER_CONTAINER" --network "$NETWORK" \
    --memory=8g --cpus=2 --cpu-shares=256 --add-host "$TEST_DOMAIN:$SERVER_IP" \
    -v "$CASLINK_E2E_TEST_BINARY:/e2e.test:ro" -v "$SOURCE_DIR:/app:ro" -v "$ARTIFACT_DIR/hosts:/usr/local/etc/hosts:ro" \
    -v "$ARTIFACT_DIR:/e2e-artifacts" -v "$ARTIFACT_DIR/config:/e2e-config:ro" \
    -w /app/tests/e2e -e TMPDIR=/e2e-artifacts/tmp \
    -e E2E_BASE_URL="http://$TEST_DOMAIN:$SERVER_PORT" -e E2E_CDP_URL="http://$CHROME_IP:9222" -e E2E_ADMIN_PATH="$ADMIN_PATH" \
    -e E2E_ARTIFACT_DIR=/e2e-artifacts/e2e -e E2E_CONFIG_DIR=/e2e-config -e E2E_DATA_DIR=/e2e-artifacts/data \
    alpine:latest timeout -k 30 "${CASLINK_E2E_TIMEOUT:-7200}s" /e2e.test "$@" \
    >"$runner_log" 2>&1 || test_status=$?
else
  timeout -k 30s "${CASLINK_E2E_TIMEOUT:-7200}s" docker run --rm --no-healthcheck --name "$RUNNER_CONTAINER" --network "$NETWORK" \
    --memory=8g --cpus=2 --cpu-shares=256 --add-host "$TEST_DOMAIN:$SERVER_IP" \
    -v "$SOURCE_DIR:/app" -v "$ARTIFACT_DIR/hosts:/usr/local/etc/hosts:ro" -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
    -v "$ARTIFACT_DIR:/e2e-artifacts" -v "$ARTIFACT_DIR/config:/e2e-config:ro" -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e TMPDIR=/e2e-artifacts/tmp \
    -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
    -e E2E_BASE_URL="http://$TEST_DOMAIN:$SERVER_PORT" -e E2E_CDP_URL="http://$CHROME_IP:9222" -e E2E_ADMIN_PATH="$ADMIN_PATH" \
    -e E2E_ARTIFACT_DIR=/e2e-artifacts/e2e -e E2E_CONFIG_DIR=/e2e-config -e E2E_DATA_DIR=/e2e-artifacts/data \
    casjaysdev/go:latest timeout -k 30s "${CASLINK_E2E_TIMEOUT:-7200}s" go test "$@" ./tests/e2e/... \
    >"$runner_log" 2>&1 || test_status=$?
fi
sed -E \
  -e 's/([Bb]earer[[:space:]]+)[[:alnum:]_.=-]+/\1[REDACTED]/g' \
  -e 's/(X-Setup-Token:[[:space:]]*)[[:alnum:]_.=-]+/\1[REDACTED]/g' \
  -e 's/adm_[[:alnum:]]+|usr_[[:alnum:]]+/[REDACTED]/g' \
  -e 's/E2E-Only-Admin-2026!|E2E-Only-Password-2026!/[REDACTED]/g' \
  -e 's/[[:xdigit:]]{32}/[REDACTED]/g' \
  "$runner_log" >"$runner_log.sanitized"
mv "$runner_log.sanitized" "$runner_log"
chmod 0600 "$runner_log"
cat "$runner_log"
if [ "$test_status" -ne 0 ]; then exit "$test_status"; fi
