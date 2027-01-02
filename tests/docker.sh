#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612071349-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  MIT
# @@ReadME            :  tests/docker.sh (non-interactive test runner)
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Tuesday, December 01, 2026 09:30 EST
# @@File             :  tests/docker.sh
# @@Description      :  Validate caslink binaries in an isolated Alpine container.
# @@Changelog        :  2026-12-07: Check Tor/I2P settings after the health snapshot refresh.
# @@TODO             :  None
# @@Other            :  Implements the PART 29 binary-validation tier.
# @@Resource         :  AI.md PART 29
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
VERSION="202612071349-git"

# Docker binary validation per AI.md PART 29.

set -eo pipefail
if [ "$#" -ne 0 ]; then
  echo "ERROR: usage: $0" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo 'ERROR: docker not found' >&2
  exit 69
fi
if ! command -v timeout >/dev/null 2>&1; then
  echo 'ERROR: timeout not found' >&2
  exit 69
fi
if ! docker info >/dev/null 2>&1; then
  echo 'ERROR: Docker daemon is unavailable' >&2
  exit 69
fi
PROJECT_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo 'ERROR: not in a Git worktree' >&2
  exit 69
}

__idea_value() {
  local value
  value="$(awk -v key="$1" '
    {
      separator = index($0, ":")
      if (!found && separator > 0 && substr($0, 1, separator - 1) == key) {
        value = substr($0, separator + 1)
        sub(/^[[:space:]]*/, "", value)
        found = 1
      }
    }
    END { print value }
  ' "$PROJECT_DIR/IDEA.md" 2>/dev/null)"
  value="${value#\"}"
  value="${value%\"}"
  value="${value#\'}"
  value="${value%\'}"
  printf '%s' "$value"
}

REMOTE_URL="$(git -C "$PROJECT_DIR" remote get-url origin 2>/dev/null || true)"
PROJECT_NAME="$(__idea_value project_name)"
PROJECT_ORG="$(__idea_value project_org)"
INTERNAL_NAME="$(__idea_value internal_name)"
API_VERSION="$(__idea_value api_version)"
ADMIN_PATH="$(__idea_value admin_path)"
if [ -z "$PROJECT_NAME" ] && [ -n "$REMOTE_URL" ]; then PROJECT_NAME="$(basename "${REMOTE_URL%.git}")"; fi
if [ -z "$PROJECT_ORG" ] && [ -n "$REMOTE_URL" ]; then PROJECT_ORG="$(basename "$(dirname "$REMOTE_URL")")"; fi
PROJECT_NAME="${PROJECT_NAME:-$(basename "$PROJECT_DIR")}"
PROJECT_ORG="${PROJECT_ORG:-$(basename "$(dirname "$PROJECT_DIR")")}"
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
API_VERSION="${API_VERSION:-v1}"
ADMIN_PATH="${ADMIN_PATH:-administration}"
CASLINK_PROJECT_TMP_DIR="${CASLINK_PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME}"
BIN_DIR="${BINDIR:-$CASLINK_PROJECT_TMP_DIR/go/bin}"
[[ "$BIN_DIR" = /* ]] || BIN_DIR="$CASLINK_PROJECT_TMP_DIR/$BIN_DIR"
BIN_PATH="$BIN_DIR"
CASLINK_GO_CACHE="${CASLINK_GO_CACHE:-$CASLINK_PROJECT_TMP_DIR/go/mod}"
CASLINK_GO_BUILD="${CASLINK_GO_BUILD:-$CASLINK_PROJECT_TMP_DIR/go/build}"
SERVER_PORT="${CASLINK_TEST_PORT:-64580}"
CASLINK_DOCKER_TIMEOUT="${CASLINK_DOCKER_TIMEOUT:-3600}"
case "$CASLINK_DOCKER_TIMEOUT" in
  '' | *[!0-9]* | 0)
    echo 'ERROR: CASLINK_DOCKER_TIMEOUT must be a positive integer' >&2
    exit 64
    ;;
esac

umask 077
mkdir -p "$CASLINK_PROJECT_TMP_DIR/runs"
chmod 0700 "$CASLINK_PROJECT_TMP_DIR/runs"
TEST_DIR="$(mktemp -d "$CASLINK_PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")"
SOURCE_DIR="$TEST_DIR/source"
mkdir -p "$SOURCE_DIR"
git -C "$PROJECT_DIR" ls-files -co --exclude-standard -z >"$TEST_DIR/source-files.list"
tar -C "$PROJECT_DIR" --ignore-failed-read --warning=no-failed-read -cf - --null -T "$TEST_DIR/source-files.list" | tar -C "$SOURCE_DIR" -xf -
CONTAINER="${PROJECT_NAME}-app-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
NETWORK="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
FAILURES=0
trap 'docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; docker network rm "$NETWORK" >/dev/null 2>&1 || true; if [ -d "$TEST_DIR" ]; then rm -r -- "$TEST_DIR" || exit 1; fi' EXIT INT TERM
__fail() {
  echo "ERROR: $*" >&2
  FAILURES=$((FAILURES + 1))
}
__pass() { echo "PASS: $*"; }
__check() {
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then __pass "$label"; else __fail "$label"; fi
}
__in_container() { docker exec "$CONTAINER" "$@"; }
__status() {
  local url="$1"
  shift
  __in_container curl -q -LSs --max-time 10 -o /dev/null -w '%{http_code}' "$@" "$url"
}
__healthz() { __in_container curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$API_BASE/server/healthz"; }
__container_jq() { docker exec -i "$CONTAINER" jq "$@"; }
__overlay() { __healthz | __container_jq -r ".features.$1.$2"; }
__overlay_check() { __healthz | __container_jq -r ".checks.$1 // \"omitted\""; }
__health_json_valid() { __healthz | __container_jq -e '.status | IN("healthy", "degraded", "restart_required", "unhealthy", "maintenance", "shutting_down")' >/dev/null; }
__health_matches_fixture_state() {
  local response
  response="$(__healthz)" || return 1
  if printf '%s\n' "$response" | __container_jq -e --arg allow_unavailable_overlay "${REQUIRE_OVERLAY:-0}" '
    def overlay_matches($name):
      if .features[$name].enabled then
        ((.features[$name].status == "starting" or .features[$name].status == "healthy") and .checks[$name] == "ok") or
        (.features[$name].status == "unavailable" and .checks[$name] == "degraded")
      else
        .features[$name].status == "disabled" and (.checks | has($name) | not)
      end;
    . as $health
    | ($health.features.tor.status == "unavailable" or $health.features.i2p.status == "unavailable") as $overlay_degraded
    | overlay_matches("tor") and overlay_matches("i2p")
    and all($health.checks | to_entries[];
      if .key == "tor" then
        (.value == "ok" or (.value == "degraded" and $health.features.tor.status == "unavailable"))
      elif .key == "i2p" then
        (.value == "ok" or (.value == "degraded" and $health.features.i2p.status == "unavailable"))
      elif (.key | startswith("geoip_")) then
        (.value == "ok" or .value == "degraded")
      elif .key == "blocklist_firehol_level1" then
        (.value == "ok" or .value == "degraded")
      elif .key == "cve_nvd" then
        (.value == "ok" or .value == "degraded" or .value == "error")
      else
        .value == "ok"
      end
    )
    and (($health.degraded_reasons // []) | length) == 0
    and ($health.checks | has("geoip_country") and has("geoip_city_ipv4") and has("geoip_city_ipv6") and has("geoip_asn") and has("blocklist_firehol_level1") and has("cve_nvd"))
    and (
      if $overlay_degraded or
          any($health.checks | to_entries[];
            ((.key | startswith("geoip_")) and .value == "degraded") or
            (.key == "blocklist_firehol_level1" and .value == "degraded") or
            (.key == "cve_nvd" and .value != "ok")) then
        $health.status == "degraded"
        and (($overlay_degraded | not) or $allow_unavailable_overlay == "0")
      else
        $health.status == "healthy"
      end
    )
  ' >/dev/null; then
    if printf '%s\n' "$response" | __container_jq -e 'any(.checks | to_entries[]; ((.key | startswith("geoip_")) and .value == "degraded") or (.key == "blocklist_firehol_level1" and .value == "degraded") or (.key == "cve_nvd" and .value != "ok"))' >/dev/null; then
      echo 'SKIP: full-health assertion; clean Docker fixture lacks external data, and degraded status/checks were verified' >&2
    fi
    return 0
  fi
  printf 'health state diagnostic: ' >&2
  printf '%s\n' "$response" | __container_jq -c '{status, pending_restart, restart_reason, degraded_reasons, checks, features: {tor: {enabled: .features.tor.enabled, status: .features.tor.status}, i2p: {enabled: .features.i2p.enabled, status: .features.i2p.status}}}' >&2
  return 1
}
__tor_hostname_valid() { [[ "$(__overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]]; }
__i2p_hostname_valid() { [[ "$(__overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]]; }
__overlay_hostname_valid() {
  case "$1" in
    tor) __tor_hostname_valid ;;
    i2p) __i2p_hostname_valid ;;
    *) return 1 ;;
  esac
}
__i2p_key_persisted() { __in_container sh -c 'find /testdata/data/i2p/site -type f -size +0 | grep -- . >/dev/null'; }
__check_overlay_contract() {
  local network="$1" state enabled running hostname check
  state="$(__overlay "$network" status)"
  enabled="$(__overlay "$network" enabled)"
  running="$(__overlay "$network" running)"
  hostname="$(__overlay "$network" hostname)"
  check="$(__overlay_check "$network")"
  case "$state" in
    disabled) [ "$enabled" = false ] && [ "$running" = false ] && [ -z "$hostname" ] && [ "$check" = omitted ] ;;
    starting) [ "$enabled" = true ] && [ "$running" = false ] && [ -z "$hostname" ] && [ "$check" = ok ] ;;
    healthy) [ "$enabled" = true ] && [ "$running" = true ] && [ "$check" = ok ] && { [ -z "$hostname" ] || __overlay_hostname_valid "$network"; } ;;
    unavailable) [ "$enabled" = true ] && [ "$running" = false ] && [ -z "$hostname" ] && [ "$check" = degraded ] ;;
    *) return 1 ;;
  esac
}

mkdir -p "$BIN_PATH" "$CASLINK_GO_CACHE" "$CASLINK_GO_BUILD"
build_name="${PROJECT_NAME}-build-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
build_args=(
  --rm --no-healthcheck --name "$build_name"
  --memory=8g --cpus=2 --cpu-shares=256
  --memory=8g --cpus=2 --cpu-shares=256
  -v "$SOURCE_DIR:/app"
  -v "$BIN_PATH:/out"
  -v "$CASLINK_GO_CACHE:/usr/local/share/go/pkg/mod"
  -v "$CASLINK_GO_BUILD:/usr/local/share/go/cache"
  -w /app
  -e CGO_ENABLED=0
  -e GOFLAGS=-buildvcs=false
  -e GOMODCACHE=/usr/local/share/go/pkg/mod
  -e GOCACHE=/usr/local/share/go/cache
)
echo "Building $PROJECT_NAME host-platform binaries with Docker..."
timeout -k 30 "$CASLINK_DOCKER_TIMEOUT" docker run "${build_args[@]}" casjaysdev/go:latest sh -c '
set -e
go build -buildvcs=false -gcflags "all=-N -l" -o "/out/$1" ./src
if [ -d src/client ]; then go build -buildvcs=false -gcflags "all=-N -l" -o "/out/$1-cli" ./src/client; fi
if [ -d src/agent ]; then go build -buildvcs=false -gcflags "all=-N -l" -o "/out/$1-agent" ./src/agent; fi
' sh "$PROJECT_NAME"
if [ ! -x "$BIN_PATH/$PROJECT_NAME" ]; then
  echo "ERROR: server binary not found at $BIN_PATH/$PROJECT_NAME" >&2
  exit 1
fi
GO_ARCH="$(uname -m)"
case "$GO_ARCH" in
  x86_64) GO_ARCH=amd64 ;;
  aarch64 | arm64) GO_ARCH=arm64 ;;
esac
CLIENT_BIN="$PROJECT_NAME-cli"
AGENT_BIN="$PROJECT_NAME-agent"
if [ ! -x "$BIN_PATH/$CLIENT_BIN" ] && [ -x "$BIN_PATH/$CLIENT_BIN-linux-$GO_ARCH" ]; then CLIENT_BIN="$CLIENT_BIN-linux-$GO_ARCH"; fi
if [ ! -x "$BIN_PATH/$AGENT_BIN" ] && [ -x "$BIN_PATH/$AGENT_BIN-linux-$GO_ARCH" ]; then AGENT_BIN="$AGENT_BIN-linux-$GO_ARCH"; fi

mkdir -p "$TEST_DIR/config/server.d" "$TEST_DIR/data" "$TEST_DIR/cache" "$TEST_DIR/backup" "$TEST_DIR/log"
cat >"$TEST_DIR/config/server.d/security.yml" <<'YAML'
limit:
  read: {requests: 100000, window: 60}
  write: {requests: 100000, window: 60}
  health: {requests: 100000, window: 60}
  strict: {requests: 100000, window: 900}
  file_upload: {requests: 100000, window: 3600}
  auth_failures: {requests: 100000, window: 60, prefix_requests: 100000, global_requests: 100000}
  global_burst: 200000
YAML
server_args=(
  --config /testdata/config
  --data /testdata/data
  --cache /testdata/cache
  --backup /testdata/backup
  --log /testdata/log
  --pid /testdata/server.pid
  --address 0.0.0.0
  --port "$SERVER_PORT"
)
timeout -k 30 "$CASLINK_DOCKER_TIMEOUT" docker network create "$NETWORK" >/dev/null
echo 'Starting isolated Alpine server test container...'
timeout -k 30 "$CASLINK_DOCKER_TIMEOUT" docker run -d --rm --no-healthcheck --name "$CONTAINER" \
  --network "$NETWORK" \
  --memory=8g --cpus=2 --cpu-shares=256 \
  -v "$BIN_PATH:/app:ro" \
  -v "$TEST_DIR:/testdata" \
  alpine:latest sh -c \
  'apk add --no-cache curl bash file jq tor i2pd tzdata ca-certificates util-linux >/dev/null && exec "$@" > /testdata/log/server.log 2>&1' sh \
  "/app/$PROJECT_NAME" "${server_args[@]}" \
  >/dev/null
for _ in $(seq 1 60); do
  if __in_container sh -c 'command -v curl >/dev/null && command -v file >/dev/null && command -v jq >/dev/null' >/dev/null 2>&1; then break; fi
  sleep 1
done
__in_container sh -c 'command -v curl >/dev/null && command -v file >/dev/null && command -v jq >/dev/null' || {
  echo 'ERROR: Alpine test utilities did not become ready' >&2
  exit 1
}
__check 'server --version' __in_container "/app/$PROJECT_NAME" --version
__check 'server --help' __in_container "/app/$PROJECT_NAME" --help
__check 'server binary info' __in_container file "/app/$PROJECT_NAME"
if [ -x "$BIN_PATH/$CLIENT_BIN" ]; then
  __check 'CLI --version' __in_container "/app/$CLIENT_BIN" --version
  __check 'CLI --help' __in_container "/app/$CLIENT_BIN" --help
fi
if [ -x "$BIN_PATH/$AGENT_BIN" ]; then
  __check 'agent --version' __in_container "/app/$AGENT_BIN" --version
  __check 'agent --help' __in_container "/app/$AGENT_BIN" --help
fi

__rename_check() {
  local binary="$1" renamed="/testdata/renamed-$1"
  local output
  if ! __in_container cp "/app/$binary" "$renamed" || ! __in_container chmod 0755 "$renamed"; then
    __fail "$binary rename appears in help"
    return 0
  fi
  if output="$(__in_container "$renamed" --help 2>&1)" && [[ "$output" == *"renamed-$binary"* ]]; then
    __pass "$binary rename appears in help"
  else
    __fail "$binary rename appears in help"
  fi
}
__rename_check "$PROJECT_NAME"
if [ -x "$BIN_PATH/$CLIENT_BIN" ]; then __rename_check "$CLIENT_BIN"; fi
if [ -x "$BIN_PATH/$AGENT_BIN" ]; then __rename_check "$AGENT_BIN"; fi

BASE_URL="http://127.0.0.1:$SERVER_PORT"
API_BASE="$BASE_URL/api/$API_VERSION"
ready=0
for _ in $(seq 1 60); do
  if __in_container curl -q -LSsf --max-time 2 "$BASE_URL/server/healthz" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -eq 1 ]; then __pass 'server starts and answers health check'; else
  __fail 'server starts and answers health check'
  __in_container sed -E 's/[[:xdigit:]]{32}/[REDACTED]/g; s/adm_[[:alnum:]]{32}/[REDACTED]/g' /testdata/log/server.log >&2 || true
fi

if [ "$ready" -eq 1 ]; then
  __check 'server --status' __in_container "/app/$PROJECT_NAME" \
    "${server_args[@]}" --status
  for route in /server/healthz /server/about /server/help /server/privacy /server/terms; do
    code="$(__status "$BASE_URL$route" -H 'Accept: text/html' || true)"
    if [ "$code" = 200 ]; then __pass "$route HTML"; else __fail "$route HTML HTTP ${code:-unavailable}"; fi
    code="$(__status "$BASE_URL$route" -H 'Accept: text/plain' || true)"
    if [ "$code" = 200 ]; then __pass "$route text"; else __fail "$route text HTTP ${code:-unavailable}"; fi
  done
  code="$(__status "$API_BASE/server/healthz" -H 'Accept: application/json' || true)"
  if [ "$code" = 200 ]; then __pass 'API health JSON'; else __fail "API health JSON HTTP ${code:-unavailable}"; fi
  code="$(__status "$API_BASE/server/healthz" -H 'Accept: text/plain' || true)"
  if [ "$code" = 200 ]; then __pass 'API health text'; else __fail "API health text HTTP ${code:-unavailable}"; fi
  __check 'well-known security.txt' __in_container curl -q -LSsf --max-time 10 "$BASE_URL/.well-known/security.txt"
  __check 'robots.txt' __in_container curl -q -LSsf --max-time 10 "$BASE_URL/robots.txt"
  code="$(__status "$BASE_URL/server/$ADMIN_PATH" || true)"
  if [ "$code" = 200 ]; then __pass 'setup page is reachable before initialization'; else __fail "setup page HTTP ${code:-unavailable}"; fi
  code="$(__status "$API_BASE/server/$ADMIN_PATH/setup" || true)"
  if [ "$code" = 401 ]; then __pass 'setup status API rejects missing token'; else __fail "setup status API missing-token HTTP ${code:-unavailable}"; fi
  token_ready="$(
    __in_container sh -c '
      umask 077
      token=$(script -qefc \
        "/app/'"$PROJECT_NAME"' --config /testdata/config \
        --data /testdata/data --cache /testdata/cache \
        --backup /testdata/backup --log /testdata/log \
        --pid /testdata/server.pid --maintenance setup-token" \
        /dev/null | sed -n "s/^Setup token (shown once): //p" | tr -d "\\r")
      case "$token" in *[!0-9a-f]*|"") exit 1 ;; esac
      [ "${#token}" -eq 32 ] || exit 1
      printf "header = \"Authorization: Bearer %s\"\n" "$token" > /testdata/setup.curl
    ' 2>/dev/null && echo yes || true
  )"
  if [ "$token_ready" = yes ]; then
    __pass 'pending setup token rotated through root-only TTY command'
    code="$(__status "$API_BASE/server/$ADMIN_PATH/setup" --config /testdata/setup.curl || true)"
    if [ "$code" = 200 ]; then __pass 'setup status API accepts Bearer token'; else __fail "setup status API token HTTP ${code:-unavailable}"; fi
    code="$(__status "$API_BASE/server/$ADMIN_PATH/setup/verify" \
      -X POST \
      --config /testdata/setup.curl || true)"
    if [ "$code" = 200 ]; then
      __pass 'setup token verifies'
      printf '%s\n' 'cookie = "/testdata/setup.cookies"' | docker exec -i "$CONTAINER" sh -c 'cat >> /testdata/setup.curl'
    else
      __fail "setup verification HTTP ${code:-unavailable}"
    fi
    code="$(__status "$API_BASE/server/$ADMIN_PATH/setup/verify" -X POST -H 'Authorization: Bearer invalid' || true)"
    if [ "$code" = 401 ] || [ "$code" = 403 ]; then __pass 'invalid setup token rejected'; else __fail "invalid setup token HTTP ${code:-unavailable}"; fi
    docker exec -i "$CONTAINER" sh -c \
      'umask 077; cat > /testdata/setup-account.json' <<'JSON'
{"username":"testadmin","email":"testadmin@example.test","password":"Test-Only-Admin-2026!","confirm_password":"Test-Only-Admin-2026!"}
JSON
    code="$(__status "$API_BASE/server/$ADMIN_PATH/setup/account" \
      -X POST --config /testdata/setup.curl \
      -H 'Content-Type: application/json' \
      --data-binary @/testdata/setup-account.json -o /dev/null || true)"
    if [ "$code" = 200 ] || [ "$code" = 201 ]; then __pass 'setup creates primary admin'; else __fail "setup account HTTP ${code:-unavailable}"; fi
    printf '%s' '{"name":"phase2-test"}' | docker exec -i "$CONTAINER" sh -c 'umask 077; cat > /testdata/setup-token.json'
    code="$(__in_container curl -q -LSs --max-time 10 \
      --config /testdata/setup.curl \
      -H 'Content-Type: application/json' \
      --data-binary @/testdata/setup-token.json \
      -o /testdata/setup-token-response.json -w '%{http_code}' \
      "$API_BASE/server/$ADMIN_PATH/setup/token" || true)"
    if [ "$code" = 200 ] || [ "$code" = 201 ]; then __pass 'setup generates admin API token'; else __fail "setup API token HTTP ${code:-unavailable}"; fi
    token_saved="$(
      __in_container sh -c '
        umask 077
        jq -er ".data.token // .token // .data.api_token" \
          /testdata/setup-token-response.json > /testdata/admin-token 2>/dev/null
        if [ -s /testdata/admin-token ]; then printf yes; fi
      ' || true
    )"
    if [ "$token_saved" = yes ]; then
      # This program is quoted for execution by the container's shell.
      # shellcheck disable=SC2016
      code="$(__status "$API_BASE/server/$ADMIN_PATH/users" -H "Authorization: Bearer $(__in_container cat /testdata/admin-token)" || true)"
      if [ "$code" = 200 ]; then __pass 'admin API accepts valid admin token'; else __fail "admin API token HTTP ${code:-unavailable}"; fi
      if __in_container curl -q -LSsf --max-time 10 \
        -H "Authorization: Bearer $(__in_container cat /testdata/admin-token)" \
        -H 'Accept: application/json' \
        "$API_BASE/server/$ADMIN_PATH/security/ratelimit" |
        __container_jq -e '
          .data.limit.auth_failures.requests == 100000 and
          .data.limit.auth_failures.global_requests == 100000 and
          .data.limit.global_burst == 200000
        ' >/dev/null; then
        __pass 'configured rate limits are active in the running server'
      else
        __fail 'configured rate limits are active in the running server'
      fi
      code="$(__status "$API_BASE/server/$ADMIN_PATH/users" || true)"
      if [ "$code" = 401 ]; then __pass 'admin API rejects missing token'; else __fail "admin API missing-token HTTP ${code:-unavailable}"; fi
      code="$(__status "$API_BASE/server/$ADMIN_PATH/users" -H 'Authorization: Bearer invalid' || true)"
      if [ "$code" = 401 ]; then __pass 'admin API rejects invalid token'; else __fail "admin API invalid-token HTTP ${code:-unavailable}"; fi
      code="$(__status "$API_BASE/server/$ADMIN_PATH/users" -H 'Authorization: Bearer invalid' || true)"
      if [ "$code" = 401 ]; then __pass 'operator route rejects an invalid token'; else __fail "operator route invalid-token HTTP ${code:-unavailable}"; fi
      # This program is quoted for execution by the container's shell.
      # shellcheck disable=SC2016
      operator_saved="$(
        __in_container sh -c '
          umask 077
          awk "/^server:[[:space:]]*$/ {inside=1; next}
            /^[^[:space:]#]/ {inside=0}
            inside && /^[[:space:]]+operator_token:[[:space:]]/ {
              sub(/^[[:space:]]+operator_token:[[:space:]]*/, \"\")
              gsub(/[\"\047]/, \"\")
              print
              exit
            }" /testdata/config/secrets.yml > /testdata/operator-token
          if test -s /testdata/operator-token; then
            chmod 0600 /testdata/operator-token
            echo yes
          fi
        '
      )"
      if [ "$operator_saved" = yes ]; then
        code="$(__status "$API_BASE/server/$ADMIN_PATH/users" -H "Authorization: Bearer $(__in_container cat /testdata/operator-token)" || true)"
        if [ "$code" = 200 ]; then __pass 'operator route accepts server.operator_token from secrets.yml'; else __fail "operator-token HTTP ${code:-unavailable}"; fi
        code="$(__status "$API_BASE/server/$ADMIN_PATH/users?token=$(__in_container cat /testdata/operator-token)" || true)"
        if [ "$code" = 401 ]; then __pass 'operator route rejects a query-string token'; else __fail "operator route query-token HTTP ${code:-unavailable}"; fi
      else
        __fail 'server.operator_token is stored in the test secrets.yml'
      fi
      code="$(__status "$API_BASE/server/auth/check" || true)"
      if [ "$code" = 401 ]; then __pass 'token check rejects missing credentials'; else __fail "token-check unauthenticated HTTP ${code:-unavailable}"; fi
      code="$(__status "$API_BASE/server/auth/check" -H 'Authorization: Bearer invalid' || true)"
      if [ "$code" = 401 ]; then __pass 'token check rejects invalid credentials'; else __fail "token-check invalid HTTP ${code:-unavailable}"; fi

      registration_code="$(__in_container curl -q -LSs --max-time 10 -H 'Accept: text/html' -c /testdata/user.cookies "$BASE_URL/server/auth/register" -o /testdata/register.html -w '%{http_code}')"
      register_csrf="$(__in_container sed -nE 's/.*name="csrf-token" content="([^"]+)".*/\1/p' /testdata/register.html | awk 'NR == 1 { first = $0 } END { print first }')"
      if [ "$registration_code" = 200 ] && [ -n "$register_csrf" ]; then
        docker exec -i "$CONTAINER" sh -c \
          'umask 077; cat > /testdata/register.json' <<'JSON'
{"username":"testuser","email":"testuser@example.test","password":"Test-Only-User-2026!"}
JSON
        code="$(__status "$API_BASE/server/auth/register" \
          -X POST -b /testdata/user.cookies -c /testdata/user.cookies \
          -H "X-CSRF-Token: $register_csrf" \
          -H 'Content-Type: application/json' \
          --data-binary @/testdata/register.json || true)"
        if [ "$code" = 201 ]; then __pass 'regular user registration API'; else __fail "regular user registration HTTP ${code:-unavailable}"; fi
        token_page_code="$(__in_container curl -q -LsS --max-time 10 \
          -H 'Accept: text/html' \
          -b /testdata/user.cookies -c /testdata/user.cookies \
          -o /testdata/user-tokens.html -w '%{http_code}' \
          "$BASE_URL/users/tokens" || true)"
        if [ "$token_page_code" != 200 ]; then __fail "user API token page HTTP ${token_page_code:-unavailable}"; fi
        user_csrf="$(
          __in_container sed -nE 's/.*name="csrf-token" content="([^"]+)".*/\1/p' \
            /testdata/user-tokens.html 2>/dev/null |
            awk 'NR == 1 { first = $0 } END { print first }'
        )"
        if [ -n "$user_csrf" ]; then
          code="$(__in_container curl -q -LSs --max-time 10 -X POST \
            -b /testdata/user.cookies -c /testdata/user.cookies \
            -H "X-CSRF-Token: $user_csrf" \
            --data-urlencode 'action=create' \
            --data-urlencode 'token_name=e2e-cli' \
            --data-urlencode 'expires_in=0' \
            -o /testdata/user-token-created.html -w '%{http_code}' \
            "$BASE_URL/users/tokens" || true)"
          if [ "$code" = 200 ]; then __pass 'user API token creation form'; else __fail "user API token creation HTTP ${code:-unavailable}"; fi
          user_token_saved="$(
            __in_container sh -c '
              umask 077
              sed -nE "s/.*<code[^>]*id=\"new-token\"[^>]*>([^<]+)<\/code>.*/\\1/p" \
                /testdata/user-token-created.html | awk "NR == 1 { first = \$0 } END { print first }" > /testdata/user-token
              if test -s /testdata/user-token; then
                chmod 0600 /testdata/user-token
                echo yes
              fi
            '
          )"
          if [ "$user_token_saved" = yes ]; then
            code="$(__status "$API_BASE/server/$ADMIN_PATH/users" -H "Authorization: Bearer $(__in_container cat /testdata/user-token)" || true)"
            if [ "$code" = 403 ]; then __pass 'operator route rejects a user-scoped token'; else __fail "operator route user-token HTTP ${code:-unavailable}"; fi
            code="$(__status "$API_BASE/server/auth/check" -H "Authorization: Bearer $(__in_container cat /testdata/user-token)" || true)"
            if [ "$code" = 200 ]; then __pass 'token check accepts user-scoped token'; else __fail "token-check user token HTTP ${code:-unavailable}"; fi
            if [ -x "$BIN_PATH/$CLIENT_BIN" ]; then
              if __in_container sh -c "
                /app/$CLIENT_BIN --server '$BASE_URL' \
                  --token-file /testdata/user-token --output json \
                  create https://example.test/e2e-cli --code e2ecli \
                  > /testdata/cli-create.json 2>&1
              "; then
                __pass 'CLI create short link with user token'
              else
                __fail 'CLI create short link with user token'
                __in_container sed -E 's/(adm|usr|org|mtr)_[[:alnum:]]{32}/[REDACTED]/g' /testdata/cli-create.json >&2
              fi
              if __in_container sh -c "
                /app/$CLIENT_BIN --server '$BASE_URL' \
                  --token-file /testdata/user-token --output json get e2ecli \
                  > /testdata/cli-get.json 2>&1 &&
                  grep -q -- e2ecli /testdata/cli-get.json
              "; then
                __pass 'CLI reads created short link'
              else
                __fail 'CLI reads created short link'
                __in_container sed -E 's/(adm|usr|org|mtr)_[[:alnum:]]{32}/[REDACTED]/g' /testdata/cli-get.json >&2
              fi
              if __in_container sh -c "
                /app/$CLIENT_BIN --server '$BASE_URL' \
                  --token-file /testdata/user-token --output json list \
                  > /testdata/cli-list.json 2>&1 &&
                  grep -q -- e2ecli /testdata/cli-list.json
              "; then
                __pass 'CLI lists owned short links'
              else
                __fail 'CLI lists owned short links'
                __in_container sed -E 's/(adm|usr|org|mtr)_[[:alnum:]]{32}/[REDACTED]/g' /testdata/cli-list.json >&2
              fi
              if __in_container sh -c "
                /app/$CLIENT_BIN --server '$BASE_URL' \
                  --token-file /testdata/user-token delete e2ecli \
                  > /testdata/cli-delete.txt 2>&1
              "; then
                __pass 'CLI deletes short link'
              else
                __fail 'CLI deletes short link'
                __in_container sed -E 's/(adm|usr|org|mtr)_[[:alnum:]]{32}/[REDACTED]/g' /testdata/cli-delete.txt >&2
              fi
              if __in_container sh -c "
                /app/$CLIENT_BIN --server '$BASE_URL' \
                  --token invalid list > /testdata/cli-invalid.out 2>&1
              "; then
                __fail 'CLI rejects invalid API token'
              elif __in_container grep -Eqi -- \
                'unauthorized|invalid|forbidden' /testdata/cli-invalid.out; then
                __pass 'CLI reports invalid API token'
              else
                __fail 'CLI invalid-token failure message'
                __in_container sed -E 's/(adm|usr|org|mtr)_[[:alnum:]]{32}/[REDACTED]/g' /testdata/cli-invalid.out >&2
              fi
            fi
          else
            __fail 'regular user API token generated'
          fi
        else
          __fail 'user API token form is missing CSRF or submit ID'
        fi
      else
        __fail 'regular user registration form is available'
      fi
    else
      __fail 'setup API token response contains an admin token'
    fi
    for step in config security services complete; do
      printf '{}' | docker exec -i "$CONTAINER" sh -c "umask 077; cat > /testdata/setup-$step.json"
      code="$(__status "$API_BASE/server/$ADMIN_PATH/setup/$step" \
        -X POST --config /testdata/setup.curl \
        -H 'Content-Type: application/json' \
        --data-binary "@/testdata/setup-$step.json" -o /dev/null || true)"
      if [ "$code" = 200 ] || [ "$code" = 201 ]; then __pass "setup $step step"; else __fail "setup $step HTTP ${code:-unavailable}"; fi
    done
  else
    __fail 'one-time setup token logged'
  fi
  code="$(__status "$API_BASE/urls" || true)"
  if [ "$code" = 401 ] || [ "$code" = 403 ]; then __pass 'URL API rejects missing credentials'; else __fail "URL API missing-token HTTP ${code:-unavailable}"; fi
  __check 'health API returns a documented JSON status' __health_json_valid
  __check 'Tor binary is installed in the application container' __in_container sh -c 'command -v tor'
  for overlay_name in tor i2p; do
    wait_seconds="${TOR_WAIT:-300}"
    [ "$overlay_name" = tor ] || wait_seconds="${I2P_WAIT:-600}"
    for _ in $(seq 1 "$wait_seconds"); do
      [ "$(__overlay "$overlay_name" status)" = healthy ] && break
      sleep 1
    done
    __check "$overlay_name health contract" __check_overlay_contract "$overlay_name"
    if [ "$(__overlay "$overlay_name" status)" = healthy ]; then
      if [ "$overlay_name" = tor ]; then
        __check 'Tor is enabled when its binary is present' test "$(__overlay tor enabled)" = true
        if [ -n "$(__overlay tor hostname)" ]; then
          __check 'Tor hostname is a v3 onion address' __tor_hostname_valid
        else
          __pass 'Tor hostname is withheld when exposure is disabled'
        fi
        __check 'Tor hostname file is persisted' test -s "$TEST_DIR/data/tor/site/hostname"
      else
        __check 'I2P is enabled in the application container' test "$(__overlay i2p enabled)" = true
        if [ -n "$(__overlay i2p hostname)" ]; then
          __check 'I2P hostname is a b32 address' __i2p_hostname_valid
        else
          __pass 'I2P hostname is withheld when exposure is disabled'
        fi
        __check 'I2P destination key is persisted' __i2p_key_persisted
      fi
    elif [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then
      __fail "$overlay_name did not become healthy within ${wait_seconds}s"
    else
      echo "SKIP: $overlay_name bootstrap unavailable within ${wait_seconds}s; contract checks passed" >&2
    fi
    if [ "$overlay_name" = i2p ]; then
      __check 'I2P provider is i2pd' test "$(__overlay i2p provider)" = i2pd
    fi
  done
  if __health_matches_fixture_state; then
    __pass 'health state matches overlay and external dataset checks'
  else
    __fail 'health state matches overlay and external dataset checks'
  fi
  if __healthz | grep -Eq -- '/(etc|var|home|config|data)/'; then __fail 'health response leaks a filesystem path'; else __pass 'health response carries no filesystem path'; fi
fi

if [ "$FAILURES" -gt 0 ]; then
  echo "ERROR: $FAILURES Docker check(s) failed" >&2
  exit 1
fi
echo 'All Docker binary-validation checks passed.'
