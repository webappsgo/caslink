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
MSSQL, and libSQL against the year-2038 and year-9999 timestamp values from
`AI.md`. The script is separate from `make test` and the ordinary push and pull
request gates.

The local run requires Docker and these environment variables for remote
databases: `CASLINK_DB_COMPAT_POSTGRES_DSN`, `CASLINK_DB_COMPAT_MYSQL_DSN`,
`CASLINK_DB_COMPAT_MARIADB_DSN`, `CASLINK_DB_COMPAT_MSSQL_DSN`, and
`CASLINK_DB_COMPAT_LIBSQL_URL`. `CASLINK_DB_COMPAT_LIBSQL_TOKEN` supplies the
libSQL authentication token. Each SQL account needs permission to create and
drop a uniquely named compatibility table in its selected database. Keep DSNs
and tokens in the provider's secret store; do not put credentials in the
repository.

GitHub, Gitea, and Forgejo run the suite from their scheduled CI workflow and
allow a manual workflow dispatch. Configure the six `CASLINK_DB_COMPAT_*`
secret values listed above in each provider. GitLab runs it in scheduled
pipelines, using the same names as masked CI/CD variables. Jenkins runs it on
the first day of January, April, July, and October during its existing scheduled
build; add Jenkins Secret Text credentials with IDs `caslink-db-compat-postgres-dsn`,
`caslink-db-compat-mysql-dsn`, `caslink-db-compat-mariadb-dsn`,
`caslink-db-compat-mssql-dsn`, `caslink-db-compat-libsql-url`, and
`caslink-db-compat-libsql-token`.

The test scripts place runtime data in the project-scoped system temporary
directory and clean up the containers and successful-run artifacts they create.
Failure diagnostics may be retained there for troubleshooting.

`make docker` loads the current-machine image into the local Docker image store,
checks the required runtime commands, then starts the image and waits up to 180
seconds for Tor to become healthy. If the container has no outbound network,
the check reports a skip while Tor is `starting` or `unavailable`. Set
`REQUIRE_OVERLAY=1` to require successful Tor bootstrap. The Docker workflows
run the same check against the published standard, development, and AIO images.
