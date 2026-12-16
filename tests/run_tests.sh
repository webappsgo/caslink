#!/usr/bin/env bash
# @@License : MIT
# Run the basic Docker binary-validation tier. Incus, VM, and browser suites
# remain explicit developer-invoked commands.

set -eo pipefail

if [ "$#" -gt 0 ]; then
  echo "ERROR: usage: $0" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker not found; tests/run_tests.sh requires Docker" >&2
  exit 69
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/docker.sh"
