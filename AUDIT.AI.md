# AI.md Alignment Audit

Status: in progress. AI.md remains authoritative; detailed implementation
requirements and remaining verification are recorded in TODO.AI.md.

## Verification completed on 2026-12-06

- Wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600`: pass, 61.1% coverage,
  route/page conformance, and Docker binary/HTTP smoke checks after the latest
  admin and public page-shell updates. The run first
  exposed a scheduler shutdown-state race; the targeted regression and the
  subsequent full run passed after the fix.
- The full wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` gate passed
  again after shared admin-card normalization, including all packages and the
  Docker binary/HTTP smoke checks.
- Wrapped `make build DOCKER_MEM=10g DOCKER_CPUS=4 DOCKER_TIMEOUT=3600`: pass
  for server and CLI on all eight supported targets.
- Wrapped `golangci-lint run ./...`: pass, 0 issues after the test run's small
  tagged-switch lint cleanup.
- Wrapped focused public-page route conformance: pass after adding the shared
  shell assertions and correcting page/card markup on informational,
  documentation, federation, and anonymous authentication pages.
- Wrapped focused locale, template, and handler tests: pass, including all
  locale files and the affected registration, login, recovery, invite,
  activation, OIDC, LDAP, Help, Privacy, and Preferences flows.
- Wrapped focused admin dashboard, I2P, and Web settings render tests: pass
  after correcting admin card labels and shell markup.
- Wrapped admin user-directory and passkey security-page render tests: pass
  after moving security status copy into its labelled card and adding the
  translated user-directory card in all eight locales.
- Wrapped complete `src/server/handler` package: pass in 311.6 seconds after
  admin-card normalization and public page-shell updates through 2026-12-06.
- Wrapped public setup and security-report-status render tests: pass after
  labelling the no-JavaScript setup card and report-details card.
- Wrapped `golangci-lint run ./...`: pass, 0 issues after the admin handler
  changes.
- Strict Docker MkDocs build: pass.
- The standalone browser E2E runner was rejected by the configured test gate
  before execution; browser verification remains open.

## Open findings

Each finding remains open until its implementation and the remaining checks in
the referenced TODO.AI.md entries are complete.

1. **Browser and provider CI verification** — the standalone browser E2E and
   actionlint commands were rejected by the configured test/lint gate; provider
   workflow jobs and temporary-artifact behavior remain unverified. See
   TODO.AI.md items 14 and 55.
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
   formatting adoption remain open. The admin renderer now converts legacy
   dynamic `.card` fragments into labelled section cards, with focused tests.
   Route-specific loose content and heading checks remain, and backup/audit
   pages retain English-only copy. See
   TODO.AI.md items 6, 24–31, 33, and 63.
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
