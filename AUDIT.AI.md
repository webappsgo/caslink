# AI.md Alignment Audit

Status: in progress. AI.md remains authoritative; detailed implementation
requirements and remaining verification are recorded in TODO.AI.md.

## Verification completed on 2026-12-03

- Wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=1800`: pass, 61.1% coverage,
  route/page conformance, and Docker smoke checks.
- Wrapped `make --trace build DOCKER_MEM=8g DOCKER_TIMEOUT=1800
  SHELL=/bin/bash`: pass for server and CLI on all eight supported targets.
- Wrapped `golangci-lint run ./...`: pass, 0 issues.
- Strict MkDocs build: pass.
- Focused scheduler, maintenance recovery, health-status, and configured-SMTP
  tests: pass.

## Open findings

Each finding remains open until its implementation and the remaining checks in
the referenced TODO.AI.md entries are complete.

1. **Browser and provider CI verification** — the standalone browser E2E and
   actionlint commands were rejected by the configured test/lint gate; provider
   workflow jobs and temporary-artifact behavior remain unverified. See
   TODO.AI.md items 9 and 50.
2. **Updater lifecycle** — Windows elevated/manual installation, readiness and
   rollback are incomplete; supported-platform restart behavior needs runtime
   verification. See TODO.AI.md item 10.
3. **MFA and identity providers** — successful WebAuthn flows and complete
   OIDC/LDAP/SAML onboarding, mapping, browser, and logout behavior need further
   implementation or end-to-end verification. See TODO.AI.md items 12–14.
4. **Cluster lifecycle** — shared database-backed configuration sync, lagging
   node secret reload, identity settings, conversion, restart/rejoin, and
   cross-node ownership behavior remain incomplete. See TODO.AI.md item 15.
5. **Tor, I2P, billing, and federation** — live/runtime and full contract
   verification remains open across these features. See TODO.AI.md items 16–19.
6. **Account and notification behavior** — several regular-user preference,
   notification delivery, contact reporting, public privacy, and account
   lifecycle flows require further implementation or verification. See
   TODO.AI.md items 20–23 and 37, 45–48, 62.
7. **Configuration, localization, and UI conformance** — full locale parity,
   browser privacy signals, page/component coverage, tracking, CSRF, and shared
   formatting adoption remain open. See TODO.AI.md items 24–31, 33, and 63.
8. **Startup, storage, services, and platform support** — startup degradation,
   SQL portability, service-manager behavior, SSL contracts, and supported
   database-mode migration checks remain open. Manual CLI update-result
   persistence and cached `--status` reporting now pass focused tests. See
   TODO.AI.md items 32, 34, 35, 49, and 60.
9. **Routes, backups, and compliance** — individual server-rendered actions,
   restore behavior, compliance controls, audit details, breach workflows, and
   GeoIP public-request behavior still need completion or verification. See
   TODO.AI.md items 36, 38, 40, 42, 47–49, 56–59.
10. **Maintenance recovery delivery** — entry/self-healing emails, live status,
    SMTP retry retention, and durable restart state are implemented and tested;
    operator-restart recovery still needs end-to-end verification. See
    TODO.AI.md item 54.

AI.md-only contradictions and underspecified template behavior belong in the
user-designated `/root/Projects/github/webappsgo/TODO.SERVER.md` inbox, not in
TODO.AI.md.
