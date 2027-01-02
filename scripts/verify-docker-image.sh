#!/usr/bin/env sh
# @@License : MIT
##@Version           :  202612201953-git
# shellcheck disable=SC2034
VERSION="202612201953-git"
set -eu

if [ "$#" -ne 1 ]; then
	printf 'Usage: %s IMAGE\n' "${0##*/}" >&2
	exit 2
fi

image="$1"
if ! command -v docker >/dev/null 2>&1; then
	printf 'Required command is missing: docker\n' >&2
	exit 1
fi
if ! command -v timeout >/dev/null 2>&1; then
	printf 'Required command is missing: timeout\n' >&2
	exit 1
fi
docker_timeout="${CASLINK_DOCKER_TIMEOUT:-3600}"
case "$docker_timeout" in
'' | *[!0-9]* | 0)
	printf 'CASLINK_DOCKER_TIMEOUT must be a positive integer.\n' >&2
	exit 2
	;;
esac
container_port="$(timeout -k 30 "$docker_timeout" docker image inspect --format '{{json .Config.ExposedPorts}}' "$image" | sed -n 's/.*"\([0-9][0-9]*\)\/tcp".*/\1/p')"
if [ -z "$container_port" ]; then
	printf 'Image does not expose a TCP port for health checks.\n' >&2
	exit 1
fi
require_overlay="${REQUIRE_OVERLAY:-0}"
bootstrap_timeout="${CASLINK_TOR_BOOTSTRAP_TIMEOUT:-180}"
case "$bootstrap_timeout" in
'' | *[!0-9]* | 0)
	printf 'CASLINK_TOR_BOOTSTRAP_TIMEOUT must be a positive integer.\n' >&2
	exit 2
	;;
esac

suffix="$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
network="caslink-${suffix}"
image_container="caslink-image-${suffix}"
container="caslink-health-${suffix}"
# shellcheck disable=SC2329
__cleanup() {
	status=$?
	trap - EXIT HUP INT TERM
	docker rm -f "$container" "$image_container" >/dev/null 2>&1 || true
	docker network rm "$network" >/dev/null 2>&1 || true
	exit "$status"
}
trap __cleanup EXIT HUP INT TERM
timeout -k 30 "$docker_timeout" docker network create "$network" >/dev/null
# shellcheck disable=SC2016
timeout -k 30 "$docker_timeout" docker run --rm --no-healthcheck --name "$image_container" \
	--network "$network" --memory=2g --cpus=1 --cpu-shares=256 \
	--entrypoint sh "$image" -c 'for command in bash curl tor i2pd tini; do command -v "$command" >/dev/null || exit 1; done'

timeout -k 30 "$docker_timeout" docker run --detach --rm --no-healthcheck --name "$container" \
	--network "$network" --memory=4g --cpus=2 --cpu-shares=256 "$image" >/dev/null
health_url="http://127.0.0.1:${container_port}/api/v1/server/healthz"
elapsed=0
tor_status=""
health_response_seen=0
while [ "$elapsed" -lt "$bootstrap_timeout" ]; do
	if ! docker inspect "$container" >/dev/null 2>&1; then
		printf 'Image container exited before the health endpoint became available.\n' >&2
		exit 1
	fi
	response="$(docker exec "$container" curl -q --silent --show-error --max-time 5 --header 'Accept: application/json' "$health_url" 2>/dev/null || true)"
	if [ -n "$response" ]; then
		health_response_seen=1
	fi
	tor_status="$(printf '%s' "$response" | tr -d '\r\n' | sed -n 's/.*"features"[[:space:]]*:[[:space:]]*{.*"tor"[[:space:]]*:[[:space:]]*{[^}]*"status"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
	if [ "$tor_status" = healthy ]; then
		printf 'Image command and Tor health checks passed.\n'
		exit 0
	fi
	if [ "$tor_status" = error ]; then
		printf 'Tor reported an error in the image runtime health response.\n' >&2
		exit 1
	fi
	sleep 2
	elapsed=$((elapsed + 2))
done

if [ "$require_overlay" != 1 ] && [ "$health_response_seen" = 1 ]; then
	case "$tor_status" in
	starting | unavailable)
		if ! docker exec "$container" curl -q --silent --show-error --fail --location --max-time 8 https://check.torproject.org/ >/dev/null 2>&1; then
			printf 'SKIP: no outbound network (Tor status: %s)\n' "$tor_status" >&2
			exit 0
		fi
		;;
	esac
fi

printf 'Tor did not become healthy within %s seconds (status: %s).\n' "$bootstrap_timeout" "${tor_status:-unavailable}" >&2
exit 1
# vim: set filetype=sh:
