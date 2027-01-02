# Contributing to Caslink

Thank you for your interest in contributing to Caslink!

## Local Setup

```bash
# Clone the repository
git clone https://github.com/webappsgo/caslink.git
cd caslink

# Build debug binaries for all supported platforms (uses Docker internally)
make build

# Run unit tests
make test

# Run the basic Docker validation tier
./tests/run_tests.sh

# Run full service-lifecycle checks in Incus
./tests/incus.sh

# Preview Read the Docs in an isolated Python container
docker run --rm --name "caslink-docs-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
  -p 8000:8000 -v "$PWD:/workspace:ro" --tmpfs /site:rw,exec,size=1g \
  -w /workspace python:3.14-slim \
  sh -c 'pip install --disable-pip-version-check -r docs/requirements.txt && mkdocs serve --dev-addr=0.0.0.0:8000 --site-dir=/site'
```

## Branch and PR Workflow

1. Fork the repository
2. Create a feature branch from `main`: `git checkout -b feature/my-feature`
3. Make your changes
4. Run tests: `make test`
5. Run full service-lifecycle checks with `./tests/incus.sh` when available
6. Update documentation if applicable
7. Submit a pull request against `main`

## Code Requirements

- All code changes must include tests
- Documentation must be updated when behavior changes
- All 8 build platforms must continue to compile
- CI must pass (build, test, lint, security scan)
- `CGO_ENABLED=0` always - no CGO dependencies
- Argon2id for all password hashing - never bcrypt

## Documentation Updates

When changing user-facing behavior, API endpoints, admin settings, or security features, update the relevant file in `docs/`:

- `docs/api.md` - REST API changes
- `docs/configuration.md` - Config option changes
- `docs/admin.md` - Admin panel changes
- `docs/security.md` - Security-related changes
- `docs/integrations.md` - External integration changes

## Reporting Security Vulnerabilities

**Do not open public issues for security vulnerabilities.**

See [SECURITY.md](.github/SECURITY.md) for the responsible disclosure process.

## Code of Conduct

See [CODE_OF_CONDUCT.md](.github/CODE_OF_CONDUCT.md).
