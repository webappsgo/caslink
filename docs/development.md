# Development Guide

## Prerequisites

- Docker (for building - Go runs in containers)
- Make

## Building

```bash
make build                  # Debug binaries for all eight supported platforms
make release                # Optimized release binaries for all eight platforms
make test                   # Linters, vulnerability scan, unit tests, coverage, and binary checks
tests/run_tests.sh          # Docker-based binary and integration suite
tests/incus.sh              # Explicit full service-lifecycle suite
tests/e2e.sh                # On-demand browser checks; builds in Docker
make docker                 # Current-machine image build and local tags; does not push
```

## Project Structure

```
src/
├── main.go               # Server entry point
├── client/               # caslink-cli, configuration, setup, and TUI
├── common/               # Shared crypto, display, i18n, and utilities
├── config/               # Server configuration and path handling
├── server/               # HTTP server, middleware, handlers, services, and stores
└── ...                   # Scheduler, backup, updater, and supporting packages
```

## SPEC Compliance

This project follows a strict specification in `AI.md`. All changes must comply with the spec.

## Testing

Go builds and tests run in Docker containers. Never run project binaries directly on the machine outside those containers.

```bash
make test                 # Linters, vulnerability scan, unit tests, coverage, and binary checks
tests/run_tests.sh        # Docker-based binary and integration suite
tests/incus.sh            # Explicit full service-lifecycle suite
tests/e2e.sh              # On-demand browser checks: SSR, no-JS, and full-JS tiers
```

The browser suite is an on-demand developer beta check, not part of `make test`
or a required CI check. Run `tests/e2e.sh`; it builds and runs the suite inside
Docker, starts an isolated app and headless Chromium sidecar, checks user flows
and page conformance, and removes the containers on exit. On failure, redacted
server logs and browser artifacts are retained in the project-scoped system
temporary directory printed by the script.

### Database timestamp compatibility

Run `tests/database_compatibility.sh` manually when a database driver, schema,
or date/time mapping changes. It checks SQLite, PostgreSQL, MySQL, MariaDB,
MSSQL, and libSQL against the project's initialized schema, including the
year-2038 and year-9999 timestamp values from `AI.md`. The script is separate
from `make test` and the ordinary push and pull request gates. It requires a
Docker daemon and starts disposable local containers for each database engine;
no remote DSNs, database accounts, CI secrets, or managed-service credentials
are used. MSSQL gets a password generated for that run, which is not printed.
The optional `CASLINK_DATABASE_COMPAT_TIMEOUT` value sets the timeout in
seconds; the default is 14400.

GitHub, Gitea, and Forgejo run the standalone suite on an additional quarterly
schedule (`0 6 1 1,4,7,10 *`); manually dispatching the CI workflow runs it too.
For GitLab, create a quarterly pipeline schedule with the non-secret variable
`RUN_DATABASE_COMPATIBILITY=true`. Jenkins' daily timer enables the job only on
the first day of each quarter. Each job runs on the host runner and needs no
secrets. The script removes its containers, private network, and project-scoped
temporary run directory on exit.

`make docker` loads the current-machine image into the local Docker image store,
checks the required runtime commands, then starts the image and waits up to 180
seconds for Tor to become healthy. If the container has no outbound network,
the check reports a skip while Tor is `starting` or `unavailable`. Set
`REQUIRE_OVERLAY=1` to require successful Tor bootstrap. The Docker workflows
run the same check against the published standard, development, and AIO images.
