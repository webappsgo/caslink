#!/usr/bin/env bash
# @@License : MIT
set -euo pipefail

APP_NAME="caslink"
APP_BIN="/usr/local/bin/${APP_NAME}"

export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/${APP_NAME}}"
export DATA_DIR="${DATA_DIR:-/data/${APP_NAME}}"

FLAGS=(--address "${LISTEN:-[::]}" --port "${PORT:-80}")
case "${DEBUG:-false,,}" in
	1|true|yes|on|enable|enabled) FLAGS+=(--debug) ;;
esac

exec "$APP_BIN" "${FLAGS[@]}" "$@"
