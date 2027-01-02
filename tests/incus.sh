#!/usr/bin/env bash
##@Version           :  202612040000-git
# @@License          :  MIT
# @@Description      :  Validate service installation lifecycle in Incus system containers.
# @@ReadME            :  tests/incus.sh
# @@Resource         :  AI.md PART 29

# shellcheck disable=SC2034
VERSION="202612040000-git"

# @@License : MIT
# Full service lifecycle tests in Incus system containers per AI.md PART 29.

set -eo pipefail

MODE="${1:-all}"
case "$MODE" in
  systemd | openrc) MODES=("$MODE") ;;
  all) MODES=(systemd openrc) ;;
  *)
    echo "Usage: $0 [systemd|openrc|all]" >&2
    exit 2
    ;;
esac
command -v incus >/dev/null 2>&1 || {
  echo 'ERROR: incus not found' >&2
  exit 69
}
command -v timeout >/dev/null 2>&1 || {
  echo 'ERROR: timeout not found' >&2
  exit 69
}
command -v docker >/dev/null 2>&1 || {
  echo 'ERROR: docker not found; Incus tests build with casjaysdev/go' >&2
  exit 69
}
docker info >/dev/null 2>&1 || {
  echo 'ERROR: Docker daemon is unavailable; Incus tests build with casjaysdev/go' >&2
  exit 69
}
incus info >/dev/null 2>&1 || {
  echo 'ERROR: Incus daemon is unavailable' >&2
  exit 69
}
PROJECT_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo 'ERROR: not in a Git worktree' >&2
  exit 69
}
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
PROJECT_NAME="${PROJECT_NAME:-$(basename "$PROJECT_DIR")}"
PROJECT_ORG="${PROJECT_ORG:-$(basename "$(dirname "$PROJECT_DIR")")}"
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
CASLINK_PROJECT_TMP_DIR="${CASLINK_PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME}"
BIN_DIR="${BINDIR:-$CASLINK_PROJECT_TMP_DIR/go/bin}"
[[ "$BIN_DIR" = /* ]] || BIN_DIR="$CASLINK_PROJECT_TMP_DIR/$BIN_DIR"
CASLINK_GO_CACHE="${CASLINK_GO_CACHE:-$CASLINK_PROJECT_TMP_DIR/go/mod}"
CASLINK_GO_BUILD="${CASLINK_GO_BUILD:-$CASLINK_PROJECT_TMP_DIR/go/build}"
__name_suffix() { head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8; }
BUILD_CONTAINER="${PROJECT_NAME}-build-$(__name_suffix)"
CONTAINERS=()
CASLINK_INCUS_OP_TIMEOUT="${CASLINK_INCUS_OP_TIMEOUT:-60}"
CASLINK_INCUS_INSTALL_TIMEOUT="${CASLINK_INCUS_INSTALL_TIMEOUT:-900}"
CASLINK_INCUS_RUN_TIMEOUT="${CASLINK_INCUS_RUN_TIMEOUT:-3600}"
umask 077
mkdir -p "$CASLINK_PROJECT_TMP_DIR/runs"
chmod 0700 "$CASLINK_PROJECT_TMP_DIR/runs"
TEST_DIR="$(mktemp -d "$CASLINK_PROJECT_TMP_DIR/runs/$INTERNAL_NAME-XXXXXX")"
SOURCE_DIR="$TEST_DIR/source"
mkdir -p "$SOURCE_DIR"
git -C "$PROJECT_DIR" ls-files -co --exclude-standard -z >"$TEST_DIR/source-files.list"
tar -C "$PROJECT_DIR" --ignore-failed-read -cf - --null -T "$TEST_DIR/source-files.list" | tar -C "$SOURCE_DIR" -xf -
__cleanup() {
  local container
  for container in "${CONTAINERS[@]}"; do timeout "$CASLINK_INCUS_OP_TIMEOUT" incus delete "$container" --force >/dev/null 2>&1 || true; done
  if [ -d "$TEST_DIR" ]; then rm -r -- "$TEST_DIR" || exit 1; fi
}
trap __cleanup EXIT INT TERM

mkdir -p "$BIN_DIR" "$CASLINK_GO_CACHE" "$CASLINK_GO_BUILD"
build_args=(--rm --no-healthcheck --name "$BUILD_CONTAINER" --memory=8g --cpus=2 --cpu-shares=256 -v "$SOURCE_DIR:/app" -v "$BIN_DIR:/out" -v "$CASLINK_GO_CACHE:/usr/local/share/go/pkg/mod" -v "$CASLINK_GO_BUILD:/usr/local/share/go/cache" -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache)
# shellcheck disable=SC2016
timeout -k 30 "$CASLINK_INCUS_RUN_TIMEOUT" docker run "${build_args[@]}" casjaysdev/go:latest sh -c '
set -e
go build -buildvcs=false -gcflags "all=-N -l" -o "/out/$1" ./src
if [ -d src/client ]; then go build -buildvcs=false -gcflags "all=-N -l" -o "/out/$1-cli" ./src/client; fi
if [ -d src/agent ]; then go build -buildvcs=false -gcflags "all=-N -l" -o "/out/$1-agent" ./src/agent; fi
' sh "$PROJECT_NAME"
SERVER="$BIN_DIR/$PROJECT_NAME"
[ -x "$SERVER" ] || {
  echo "ERROR: missing built server $SERVER" >&2
  exit 1
}

__wait_boot() {
  local container="$1" mode="$2"
  for _ in $(seq 1 90); do
    timeout 5 incus exec "$container" -- true >/dev/null 2>&1 && break
    sleep 1
  done
  timeout 5 incus exec "$container" -- true >/dev/null 2>&1 || {
    echo "ERROR: $container did not boot" >&2
    return 1
  }
  if [ "$mode" = systemd ]; then
    timeout "$CASLINK_INCUS_OP_TIMEOUT" incus exec "$container" -- sh -c 'systemctl is-system-running 2>/dev/null | grep -Ev -- "^(starting|stopping)$"' >/dev/null || true
  else
    timeout "$CASLINK_INCUS_OP_TIMEOUT" incus exec "$container" -- test -d /run/openrc || true
  fi
}

__run_mode() {
  local mode="$1" image container
  if [ "$mode" = systemd ]; then image=images:debian/trixie; else image=images:alpine/3.24; fi
  container="${PROJECT_NAME}-$(__name_suffix)"
  CONTAINERS+=("$container")
  timeout "$CASLINK_INCUS_OP_TIMEOUT" incus launch "$image" "$container" -c limits.cpu="${CASLINK_INCUS_CPUS:-2}" -c limits.memory="${CASLINK_INCUS_MEM:-4GiB}" -c limits.cpu.priority="${CASLINK_INCUS_CPU_PRIORITY:-2}"
  __wait_boot "$container" "$mode"
  __install_packages() {
    local command="$1" attempt
    for ((attempt = 1; attempt <= 3; attempt++)); do
      if timeout "$CASLINK_INCUS_INSTALL_TIMEOUT" incus exec "$container" -- sh -c "$command"; then return 0; fi
      if [ "$attempt" -lt 3 ]; then sleep "$attempt"; fi
    done
    echo "ERROR: package installation failed after three attempts in $container" >&2
    return 1
  }
  if [ "$mode" = systemd ]; then
    __install_packages 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq file tor i2pd' >/dev/null
    timeout "$CASLINK_INCUS_OP_TIMEOUT" incus exec "$container" -- systemctl disable --now tor.service tor@default.service i2pd.service >/dev/null 2>&1 || true
  else
    __install_packages 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates' >/dev/null
    timeout "$CASLINK_INCUS_OP_TIMEOUT" incus exec "$container" -- sh -c 'rc-service tor stop >/dev/null 2>&1 || true; rc-service i2pd stop >/dev/null 2>&1 || true; rc-update del tor >/dev/null 2>&1 || true; rc-update del i2pd >/dev/null 2>&1 || true'
  fi
  timeout "$CASLINK_INCUS_OP_TIMEOUT" incus file push "$SERVER" "$container/usr/local/bin/$PROJECT_NAME"
  timeout "$CASLINK_INCUS_OP_TIMEOUT" incus exec "$container" -- chmod 0755 "/usr/local/bin/$PROJECT_NAME"
  for component in cli agent; do
    local candidate="$BIN_DIR/$PROJECT_NAME-$component"
    [ -x "$candidate" ] || continue
    timeout "$CASLINK_INCUS_OP_TIMEOUT" incus file push "$candidate" "$container/usr/local/bin/$(basename "$candidate")"
    timeout "$CASLINK_INCUS_OP_TIMEOUT" incus exec "$container" -- chmod 0755 "/usr/local/bin/$(basename "$candidate")"
  done
  timeout "$CASLINK_INCUS_RUN_TIMEOUT" incus exec "$container" -- env PROJECT_NAME="$PROJECT_NAME" INTERNAL_NAME="$INTERNAL_NAME" PROJECT_ORG="$PROJECT_ORG" INIT_MODE="$mode" REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s <<'REMOTE'
set -eo pipefail
failures=0
__fail() { echo "FAIL: $*" >&2; failures=$((failures+1)); }
__check() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS: $label"; else __fail "$label"; fi; }
if [ "$INIT_MODE" = systemd ]; then unit="/etc/systemd/system/${INTERNAL_NAME}.service"; __active(){ systemctl is-active --quiet "$INTERNAL_NAME"; }; __enabled(){ systemctl is-enabled --quiet "$INTERNAL_NAME"; }; __pid(){ systemctl show -p MainPID --value "$INTERNAL_NAME"; }; __check 'PID 1 is systemd' test "$(cat /proc/1/comm)" = systemd;
else unit="/etc/init.d/${INTERNAL_NAME}"; __active(){ rc-service "$INTERNAL_NAME" status 2>&1 | grep -- started >/dev/null; }; __enabled(){ [ "$(rc-update show default | awk -v service="$INTERNAL_NAME" '$1 == service && $3 == "default" {found=1} END {print found+0}')" = 1 ]; }; __pid(){ cat "/var/run/$PROJECT_ORG/$INTERNAL_NAME/$INTERNAL_NAME.pid"; }; __check 'OpenRC is active' test -d /run/openrc; __check 'systemd is absent' test ! -d /run/systemd/system; fi
__wait_for(){ local max="$1"; shift; local i; for i in $(seq 1 "$max"); do "$@" && return 0; sleep 1; done; return 1; }
__port(){ awk '
    /^server:[[:space:]]*($|#)/ { in_server=1; child_indent=0; next }
    /^[^[:space:]#]/ { in_server=0 }
    in_server {
        line=$0
        indent=length(line)
        sub(/^[[:space:]]*/, "", line)
        indent-=length(line)
        if (!child_indent && line !~ /^($|#)/) child_indent=indent
        if (indent==child_indent && line ~ /^port:[[:space:]]*/) {
            split(line, fields, /[[:space:]]+/)
            value=fields[2]
            gsub(/[^0-9,]/, "", value)
            sub(/,.*/, "", value)
            print value
            exit
        }
    }
' "/etc/$PROJECT_ORG/$INTERNAL_NAME/server.yml"; }
__health(){ curl -q -LSsf --max-time 8 -H 'Accept: application/json' "http://127.0.0.1:$(__port)/api/v1/server/healthz"; }
__health_state_matches_checks(){
    local allow_unavailable_overlay="${REQUIRE_OVERLAY:-0}" response
    response="$(__health)" || return 1
    printf '%s\n' "$response" | jq -e --arg allow_unavailable_overlay "$allow_unavailable_overlay" '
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
        and ($health.checks | has("geoip_country") and has("geoip_city_ipv4") and has("geoip_city_ipv6") and has("geoip_asn") and has("blocklist_firehol_level1") and has("cve_nvd"))
        and ($health.checks.geoip_country != "error")
        and ($health.checks.geoip_city_ipv4 != "error")
        and ($health.checks.geoip_city_ipv6 != "error")
        and ($health.checks.geoip_asn != "error")
        and (
            if $overlay_degraded or
                any($health.checks | to_entries[];
                    ((.key | startswith("geoip_")) and .value == "degraded") or
                    (.key == "blocklist_firehol_level1" and .value == "degraded") or
                    (.key == "cve_nvd" and .value != "ok")) then
                ($overlay_degraded | not or $allow_unavailable_overlay == "0")
                and $health.status == "degraded"
                and (($health.degraded_reasons // []) | length) == 0
            else
                $health.status == "healthy"
                and (($health.degraded_reasons // []) | length) == 0
            end
        )
    ' >/dev/null
}
__overlay(){ __health | jq -r ".features.$1.$2"; }
__overlay_enabled(){ test "$( __overlay "$1" enabled )" = true; }
__overlay_provider(){ test "$( __overlay "$1" provider )" = "$2"; }
__overlay_contract(){
    local network="$1" state __enabled running hostname __check
    state="$(__overlay "$network" status)"
    __enabled="$(__overlay "$network" enabled)"
    running="$(__overlay "$network" running)"
    hostname="$(__overlay "$network" hostname)"
    __check="$(__health | jq -r ".checks.$network // \"omitted\"")"
    case "$state" in
        disabled) test "$__enabled" = false && test "$running" = false && test -z "$hostname" && test "$__check" = omitted ;;
        starting) test "$__enabled" = true && test "$running" = false && test -z "$hostname" && test "$__check" = ok ;;
        healthy) test "$__enabled" = true && test "$running" = true && test -z "$hostname" && test "$__check" = ok ;;
        unavailable) test "$__enabled" = true && test "$running" = false && test -z "$hostname" && test "$__check" = degraded ;;
        *) return 1 ;;
    esac
}
if [ "$INIT_MODE" = systemd ]; then __check 'PID 1 is systemd' test "$(cat /proc/1/comm)" = systemd; else __check 'OpenRC is running' test -d /run/openrc; __check 'systemd is absent' test ! -d /run/systemd/system; fi
/usr/local/bin/$PROJECT_NAME --version
/usr/local/bin/$PROJECT_NAME --help >/dev/null
__check 'server binary rename' sh -c '
base="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/runs"
mkdir -p "$base" && chmod 0700 "$base" || exit 1
dir="$(mktemp -d "$base/$INTERNAL_NAME-rename-XXXXXX")" || exit 1
if cp "/usr/local/bin/$PROJECT_NAME" "$dir/renamed-server" \
  && chmod +x "$dir/renamed-server" \
  && "$dir/renamed-server" --help 2>&1 | grep -- renamed-server >/dev/null; then
  result=0
else
  result=1
fi
if [ -d "$dir" ]; then
  rm -r -- "$dir" || exit 1
fi
exit "$result"
'
/usr/local/bin/$PROJECT_NAME --service --install
__check 'service file installed' test -f "$unit"
__check 'service enabled' __enabled
__check 'service active' __wait_for 30 __active
__check 'health state matches checks after install' __wait_for 60 __health_state_matches_checks
if __health | jq -e '
  any(.checks | to_entries[];
    ((.key | startswith("geoip_")) and .value == "degraded") or
    (.key == "blocklist_firehol_level1" and .value == "degraded") or
    (.key == "cve_nvd" and .value != "ok"))
' >/dev/null; then
  echo 'SKIP: full-health assertion; clean Incus fixture lacks external data, and degraded status/checks were verified'
fi
config="/etc/$PROJECT_ORG/$INTERNAL_NAME"; data="/var/lib/$PROJECT_ORG/$INTERNAL_NAME"
__check_private_dir(){ __check "$1 private mode and owner" sh -c 'test "$(stat -c %a "$1")" = 700 && test "$(stat -c %U:%G "$1")" = "$2:$2"' _ "$1" "$INTERNAL_NAME"; }
__check_private_file(){ __check "$1 private mode and owner" sh -c 'test "$(stat -c %a "$1")" = 600 && test "$(stat -c %U:%G "$1")" = "$2:$2"' _ "$1" "$INTERNAL_NAME"; }
for path in "$config/server.d" "$config/assets" "$config/ssl" "$config/tor" "$config/i2p" "$data/security" "$data/tor" "$data/tor/site" "$data/i2p" "$data/db"; do __check_private_dir "$path"; done
__check_private_file "$config/server.yml"
__check_private_file "$config/secrets.yml"
old="$(__pid)"
if ! /usr/local/bin/$PROJECT_NAME --service restart; then
    echo 'FAIL: service restart command returned nonzero' >&2
    if [ "$INIT_MODE" = openrc ]; then rc-service "$INTERNAL_NAME" status >&2 || true; fi
    exit 1
fi
__check 'service active after restart' __wait_for 30 __active
__check 'health state matches checks after restart' __wait_for 60 __health_state_matches_checks
__check 'restart changes PID' test "$(__pid)" != "$old"
/usr/local/bin/$PROJECT_NAME --service stop
__check 'service stopped' __wait_for 30 sh -c '! __active'
__check 'port closes on stop' sh -c '! curl -q -LSsf --max-time 3 "http://127.0.0.1:$(__port)/api/v1/server/healthz"'
/usr/local/bin/$PROJECT_NAME --service start
__check 'service starts' __wait_for 30 __active
__check 'health state matches checks after start' __wait_for 60 __health_state_matches_checks
__check 'API health text negotiation' sh -c 'curl -q -LSsf --max-time 8 -H "Accept: text/plain" -o /dev/null -w "%{content_type}" "http://127.0.0.1:'"$(__port)"'/api/v1/server/healthz" | grep -- "^text/plain" >/dev/null'
__check 'frontend health text negotiation' sh -c 'curl -q -LSsf --max-time 8 -H "Accept: text/plain" -o /dev/null -w "%{content_type}" "http://127.0.0.1:'"$(__port)"'/server/healthz" | grep -- "^text/plain" >/dev/null'
__check 'Tor installed' command -v tor
for i in $(seq 1 "$TOR_WAIT"); do [ "$(__overlay tor status)" = healthy ] && break; sleep 1; done
__check 'Tor health contract' __overlay_contract tor
if [ "$(__overlay tor status)" = healthy ]; then __check 'Tor hostname withheld while exposure is disabled' test -z "$(__overlay tor hostname)"; __check 'Tor key persisted' test -s "$data/tor/site/hs_ed25519_secret_key"; for d in "$config/tor" "$data/tor" "$data/tor/site"; do __check "$d mode 700" test "$(stat -c %a "$d")" = 700; done; elif [ "$REQUIRE_OVERLAY" = 1 ]; then __fail 'Tor bootstrap required but unavailable'; else echo 'SKIP: Tor did not bootstrap (network unavailable); contract checks continue'; fi
TOR_CANDIDATES=()
__hide_tor_binaries(){
    for candidate in /usr/sbin/tor /usr/local/bin/tor /usr/bin/tor; do
        if [ -e "$candidate" ] || [ -L "$candidate" ]; then
            mv "$candidate" "$candidate.e2e-hidden"
            TOR_CANDIDATES+=("$candidate")
        fi
    done
}
__restore_tor_binaries(){
    for ((index=${#TOR_CANDIDATES[@]}-1; index>=0; index--)); do
        candidate="${TOR_CANDIDATES[$index]}"
        mv "$candidate.e2e-hidden" "$candidate" 2>/dev/null || true
    done
    TOR_CANDIDATES=()
}
__hide_tor_binaries
trap '__restore_tor_binaries' EXIT
/usr/local/bin/$PROJECT_NAME --service restart
__check 'health state matches checks after disabling missing Tor provider' __wait_for 60 __health_state_matches_checks
__check 'Tor missing-provider contract' __overlay_contract tor
__check 'Tor disabled without binary' test "$(__overlay tor enabled)" = false
__check 'Tor status disabled without binary' test "$(__overlay tor status)" = disabled
__check 'Tor hostname empty without binary' test -z "$(__overlay tor hostname)"
__check 'Tor checks omitted without binary' test "$(__health | jq '(.checks | has("tor"))')" = false
__restore_tor_binaries; trap - EXIT
/usr/local/bin/$PROJECT_NAME --service restart; __check 'health state matches checks after restoring Tor provider' __wait_for 60 __health_state_matches_checks
__check 'i2pd installed' command -v i2pd
__check 'I2P disabled contract by default' __overlay_contract i2p
__check 'I2P off by default in system container' test "$(__overlay i2p enabled)" = false
__check 'I2P omitted from checks by default' test "$(__health | jq '(.checks | has("i2p"))')" = false
mkdir -p "$config/server.d"; printf 'i2p:\n  enabled: true\n' > "$config/server.d/50-i2p.yml"; chown "$INTERNAL_NAME:$INTERNAL_NAME" "$config/server.d" "$config/server.d/50-i2p.yml"; chmod 0700 "$config/server.d"; chmod 0600 "$config/server.d/50-i2p.yml"
/usr/local/bin/$PROJECT_NAME --service restart; __check 'health state matches checks with I2P enabled' __wait_for 60 __health_state_matches_checks; __check 'I2P enabled by drop-in' __wait_for 60 __overlay_enabled i2p; __check 'I2P provider' __wait_for 60 __overlay_provider i2p i2pd
__i2p_health_resolved(){ local status; status="$(__overlay i2p status)"; [ "$status" = healthy ] || { [ "$REQUIRE_OVERLAY" != 1 ] && [ "$status" = unavailable ]; }; }
__wait_for "$I2P_WAIT" __i2p_health_resolved
__check 'I2P enabled health contract' __overlay_contract i2p
if [ "$(__overlay i2p status)" = healthy ]; then __check 'I2P hostname withheld while exposure is disabled' test -z "$(__overlay i2p hostname)"; elif [ "$REQUIRE_OVERLAY" = 1 ]; then __fail 'I2P bootstrap required but unavailable'; else echo 'SKIP: I2P did not bootstrap (network unavailable); contract checks continue'; fi
__check 'health state matches checks after overlay readiness' __health_state_matches_checks
__check 'health does not leak paths' sh -c '! __health | grep -Eq "/(etc|var|home|config|data)/"'
I2PD_BIN="$(command -v i2pd)"
mv "$I2PD_BIN" "${I2PD_BIN}.e2e-hidden"; trap 'mv "${I2PD_BIN}.e2e-hidden" "$I2PD_BIN" 2>/dev/null || true' EXIT
/usr/local/bin/$PROJECT_NAME --service restart
__check 'health state matches checks without I2P provider' __wait_for 60 __health_state_matches_checks
__check 'I2P missing-provider contract' __overlay_contract i2p
__check 'I2P disabled without provider' test "$(__overlay i2p enabled)" = false
__check 'I2P provider none without binary' test "$(__overlay i2p provider)" = none
__check 'I2P checks omitted without provider' test "$(__health | jq '(.checks | has("i2p"))')" = false
mv "${I2PD_BIN}.e2e-hidden" "$I2PD_BIN"; trap - EXIT
rm -f "$config/server.d/50-i2p.yml"; /usr/local/bin/$PROJECT_NAME --service restart
__check 'health state matches checks after removing I2P opt-in' __wait_for 60 __health_state_matches_checks
__check 'I2P disabled health contract after opt-out' __overlay_contract i2p
__check 'I2P disabled after removing opt-in' test "$(__overlay i2p enabled)" = false
if [ "$failures" -gt 0 ]; then
    printf 'FAIL: %s service-lifecycle assertion(s) failed\n' "$failures" >&2
    exit 1
fi
REMOTE
  timeout "$CASLINK_INCUS_OP_TIMEOUT" incus restart "$container"
  __wait_boot "$container" "$mode"
  timeout "$CASLINK_INCUS_RUN_TIMEOUT" incus exec "$container" -- env PROJECT_NAME="$PROJECT_NAME" INTERNAL_NAME="$INTERNAL_NAME" PROJECT_ORG="$PROJECT_ORG" INIT_MODE="$mode" bash -s <<'REMOTE'
set -eo pipefail
if [ "$INIT_MODE" = systemd ]; then __active(){ systemctl is-active --quiet "$INTERNAL_NAME"; }; __enabled(){ systemctl is-enabled --quiet "$INTERNAL_NAME"; }; unit="/etc/systemd/system/$INTERNAL_NAME.service"; else __active(){ rc-service "$INTERNAL_NAME" status 2>&1 | grep -- started >/dev/null; }; __enabled(){ [ "$(rc-update show default | awk -v service="$INTERNAL_NAME" '$1 == service && $3 == "default" {found=1} END {print found+0}')" = 1 ]; }; unit="/etc/init.d/$INTERNAL_NAME"; fi
__wait_for(){ local max="$1"; shift; local i; for i in $(seq 1 "$max"); do "$@" && return 0; sleep 1; done; return 1; }
__port(){ awk '
    /^server:[[:space:]]*($|#)/ { in_server=1; child_indent=0; next }
    /^[^[:space:]#]/ { in_server=0 }
    in_server {
        line=$0
        indent=length(line)
        sub(/^[[:space:]]*/, "", line)
        indent-=length(line)
        if (!child_indent && line !~ /^($|#)/) child_indent=indent
        if (indent==child_indent && line ~ /^port:[[:space:]]*/) {
            split(line, fields, /[[:space:]]+/)
            value=fields[2]
            gsub(/[^0-9,]/, "", value)
            sub(/,.*/, "", value)
            print value
            exit
        }
    }
' "/etc/$PROJECT_ORG/$INTERNAL_NAME/server.yml"; }
__health(){ curl -q -LSsf --max-time 8 -H 'Accept: application/json' "http://127.0.0.1:$(__port)/api/v1/server/healthz" | jq -e '.status | IN("healthy", "degraded", "restart_required", "unhealthy", "maintenance", "shutting_down")' >/dev/null; }
__wait_for 120 __enabled; __wait_for 120 __active; __wait_for 120 __health
/usr/local/bin/$PROJECT_NAME --service --disable
! __enabled && ! __active
/usr/local/bin/$PROJECT_NAME --service --install
__enabled; __wait_for 60 __active; __wait_for 60 __health
printf 'y\n' | /usr/local/bin/$PROJECT_NAME --service --uninstall
test ! -e "$unit"; ! __enabled; ! __active; test ! -d "/var/lib/$PROJECT_ORG/$INTERNAL_NAME"
REMOTE
  echo "PASS: $mode service lifecycle and reboot persistence"
}

for init in "${MODES[@]}"; do __run_mode "$init"; done
echo "Incus tests completed: ${MODES[*]}"
