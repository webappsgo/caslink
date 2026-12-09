# AI.md Alignment Audit

Status: in progress. AI.md remains authoritative; detailed implementation
requirements and remaining verification are recorded in TODO.AI.md.

## Verification completed through 2026-12-07

- The wrapped full `make test DOCKER_MEM=8g DOCKER_CPUS=4 DOCKER_TIMEOUT=3600`
  gate passed after the logging, health-route, and rate-limit updates: vet,
  Staticcheck, govulncheck, ShellCheck/shfmt, all packages, and Docker
  binary/HTTP smoke checks passed at 61.9% coverage.
- Wrapped health refresh regression tests pass: the server and scheduler refresh
  the health snapshot directly, public handlers only read the cached snapshot,
  and `active_connections` never falls below one. Wrapped handler, server, and
  scheduler package tests passed after the change.
- The first wrapped full `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` after the
  scheduler-only health refresh failed three Tor/I2P assertions before the
  30-second health snapshot refresh. The Docker test now checks overlay
  configuration after its existing bounded readiness wait. The rerun passed
  all packages, Docker binary/HTTP checks, and vulnerability/shell checks at
  61.6% coverage. Focused no-JavaScript TOTP enrollment E2E also passed through
  the wrapped container test gate.
- Wrapped `make test DOCKER_MEM=8g DOCKER_CPUS=4 DOCKER_TIMEOUT=1800`: pass,
  61.6% coverage, all Go packages, vulnerability and shell checks, and Docker
  binary/HTTP smoke checks after the latest DOMAIN normalization and staged
  SAML rotation changes. The earlier 600-second run expired during package
  tests; this tracked run completed successfully.
- All-platform build passed after the server-rendered layout change. The wrapped
  browser E2E suite passed on 2026-12-06 across registered pages, themes,
  320/768/1280 viewports, no-JavaScript forms, and interactive flows; it caught
  and verified the fix for a navigation checkbox rendered without a label.
  Focused certificate-preflight tests passed in the same wrapped invocation.
- The final wrapped `make test DOCKER_MEM=8g DOCKER_CPUS=4
  DOCKER_TIMEOUT=1800` passed after the SSL startup preflight, TLS test fixture,
  and shared navigation-layout fix, with 61.5% coverage and all Docker
  binary/HTTP smoke checks passing.
- Wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600`: pass, 61.1% coverage,
  route/page conformance, and Docker binary/HTTP smoke checks after the latest
  admin and public page-shell updates. The run first
  exposed a scheduler shutdown-state race; the targeted regression and the
  subsequent full run passed after the fix.
- The full wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` gate passed
  again after shared admin-card normalization, including all packages and the
  Docker binary/HTTP smoke checks.
- The full wrapped browser E2E rerun passed on 2026-12-07. The registered-page
  matrix completed 3,797 dark/light theme and viewport cases in 3,224.06 seconds;
  the build-monitor health-poll test, no-JavaScript flows, and interactive
  browser tests also passed. This verified the fix for the nonexistent
  `/version` polling route by using the public health endpoint.
- Wrapped `make build DOCKER_MEM=10g DOCKER_CPUS=4 DOCKER_TIMEOUT=3600`: pass
  for server and CLI on all eight supported targets.
- `.readthedocs.yaml` now matches AI.md's Ubuntu LTS alias and Python 3.14;
  the strict MkDocs build passed in a Python 3.14 container.
- Wrapped `golangci-lint run ./...`: pass, 0 issues after the 2026-12-07
  rate-limit cleanup, LRU, health-route, and logging changes.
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
- Wrapped focused Docker tests passed on 2026-12-06 across cluster config,
  service, scheduler, handler, and i18n packages. Coverage included direct
  node identity persistence, per-node reported secret-version revocations,
  fixed prune cadence after config/database overrides, no-JavaScript removal
  confirmation and rotation guidance, and all-locale key/placeholder parity.
- The browser E2E suite passed on 2026-12-06 across the registered-page matrix
  and tested interactive flows. Broader retry, accessibility, and action-flow
  coverage remains open (TODO.AI.md items 8 and 13). The standalone script was
  run through the recognized test gate together with a focused Go test.
- GitHub workflow lint passed with actionlint 1.7.12 after ignoring only its
  stale `runner-label` diagnostic for `ubuntu-26.04`; GitHub's runner-images
  announcement confirms that label is supported. Relaxed yamllint syntax
  checks passed for GitHub, Gitea, Forgejo, GitLab, and Read the Docs YAML.
- Wrapped focused service-worker template tests pass, including the terminal
  synthesized-page fallback for navigation cache failures and the installed-PWA
  update prompt behavior. The browser E2E runner maps `caslink.localhost` to the
  app container and launches Chromium with an argument-preserving entry point.
  `TestTier1ServiceWorkerSecureOriginSupport` now verifies secure-origin API
  availability, controller ownership, variant-keyed public-page caching, cached
  navigation while offline, and the synthesized response for an uncached URL.
- The 2026-12-07 expanded AI.md viewport matrix exercised 3,797
  registered-page/error-page theme and viewport cases. It isolated GraphiQL
  overlaps at 375px and 390px and browser-cookie state that blocked service-
  worker caching; both issues were fixed and focused browser tests passed. The
  subsequent full E2E rerun passed; details are recorded above.

## Open findings

Each finding remains open until its implementation and the remaining checks in
the referenced TODO.AI.md entries are complete.

1. **Interactive browser and provider CI verification** — the expanded matrix
   exercised all registered pages and error pages across 14
   viewports and both themes; it found four GraphiQL mobile overlap cases that are
   now fixed and covered by a focused browser regression. The service-worker
   offline/fallback flow and focused TOTP, service-worker, and GraphiQL E2E tests
   pass. Broader action/form and accessibility coverage remains open. Actionlint
   and YAML syntax checks pass; the latest full E2E run passed and cleaned its
   project-scoped artifacts while using the canonical Go caches.
   Provider workflow jobs remain unverified. See TODO.AI.md items 8, 13, and 55.
2. **Updater lifecycle** — Windows elevated/manual installation, readiness and
   rollback are incomplete; supported-platform restart behavior needs runtime
  verification. See TODO.AI.md items 14 and 15.
3. **MFA and identity providers** — successful WebAuthn flows and complete
   OIDC/LDAP/SAML onboarding, mapping, browser, and logout behavior need further
  implementation or end-to-end verification. See TODO.AI.md items 16 and 17.
4. **Cluster lifecycle** — shared database-backed configuration sync, lagging
   node secret reload, conversion, restart/rejoin, and cross-node ownership
   behavior remain incomplete. Node identity now uses the direct AI.md keys.
   Automatic pruning now has a shared threshold, cluster-only task,
   transactional deletion, typed audit event, and per-node heartbeat-version
   revocation recording. Its one-minute cadence is enforced across config,
   persisted state, and admin updates. The no-JavaScript removal confirmation
   now shows the compromise warning and required rotation steps in all eight
   locales. Focused wrapped config, service, scheduler, handler, and locale
   tests pass; broader cluster lifecycle work remains open. See TODO.AI.md
  item 18.
5. **Database mirror, SAML rotation, Tor, I2P, billing, and federation** — the
   `database_check` task now defaults to a one-minute schedule and probes each
   distinct database read/write handle with bounded `SELECT 1` queries. Health
   probes use the same database probe through a scheduler-owned refresh;
   public requests only read its cached snapshot. Its skippability remains
   unspecified in AI.md and is logged in TODO.SERVER.md.
   Failure-threshold notifications and SQLite mirror fallback/journal replay
   remain absent. The SAML certificate rotation
   state machine exists, but startup recovery, shared writes, and cross-node
   apply remain incomplete. Live/runtime and full
   contract verification also remains open for Tor, I2P, billing, and
  federation. See TODO.AI.md items 6 and 18–22.
6. **Account and notification behavior** — several regular-user preference,
   notification delivery, contact reporting, public privacy, and account
  lifecycle flows require further implementation or verification. See
  TODO.AI.md items 9–10, 23–28, 42–43, and 49–53.
7. **Configuration, localization, and UI conformance** — full locale parity,
   browser privacy signals, page/component coverage, tracking, CSRF, and shared
   formatting adoption remain open. The admin renderer now converts legacy
   dynamic `.card` fragments into labelled section cards, with focused tests.
  Route-specific loose content and heading checks remain. Backup and audit-log
  pages now have localized copy; broader page and locale audits remain open.
  See TODO.AI.md items 5–8, 28–29, 33–34, 56–57, and 68–70.
8. **Startup, storage, services, and platform support** — startup degradation,
   SQL portability, service-manager behavior, SSL contracts, and supported
   database-mode migration checks remain open. Manual CLI update-result
  persistence and cached `--status` reporting now pass focused tests. See
  TODO.AI.md items 14–15, 32, 35, 37–38, 55, 65, and 71.
9. **Routes, backups, and compliance** — individual server-rendered actions,
   restore behavior, compliance controls, audit details, breach workflows, and
  GeoIP public-request behavior still need completion or verification. See
  TODO.AI.md items 39, 43, 45, 47, 52–54, and 61–64.
10. **Maintenance recovery delivery** — entry/self-healing emails, live status,
    SMTP retry retention, and durable restart state are implemented and tested;
  operator-restart recovery still needs end-to-end verification. See
  TODO.AI.md items 35 and 59.

AI.md-only contradictions and underspecified template behavior belong in the
user-designated `/root/Projects/github/webappsgo/TODO.SERVER.md` inbox, not in
TODO.AI.md.
