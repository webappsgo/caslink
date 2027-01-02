# AI.md Alignment Audit

Status: in progress. AI.md remains authoritative; detailed implementation
requirements and remaining verification are recorded in TODO.AI.md.

## Current worktree status — 2026-12-31

The working tree has active changes across AI.md, source, documentation,
build and CI files. The dated verification below is historical evidence and
does not verify this current worktree. Current full verification remains
pending; keep the open findings below until their implementation and required
checks are complete and committed.

## Verification completed through 2026-12-25
- Current-source wrapped `make test DOCKER_TIMEOUT=3600` passed all packages, vet/static/security analysis, Docker binary/HTTP smoke checks, and 62.4% coverage.
- Current-source `make build DOCKER_TIMEOUT=3600` passed for server and CLI on linux, darwin, windows and freebsd, amd64 and arm64.
- Focused `golangci-lint run ./src/server/service ./src/server/store ./src/scheduler` passes with 0 issues after the Mixed Mode and URL event-capture changes.
- Click recording now captures the inserted click row in the same transaction; generated IDs use `RETURNING`, SQL Server `OUTPUT INSERTED.id`, or the driver result as supported. The focused click persistence and URL event-path tests pass.
- URL creation, update and deletion now emit complete transactional row events for the URL and its click statistics/QR children. Deletion orders child events before the parent. Focused URL service tests pass; event capture for other application writes remains open in TODO.AI.md.
- URL creation for anonymous, user-owned and organization-owned links now uses the row-event transaction wrapper and captures the complete stored row when Mixed Mode replication is active. Focused URL service tests pass; other application mutations remain open in TODO.AI.md.
- Store and scheduler package suites pass after adding typed complete-row capture from the mutating transaction. The capture helper preserves nullable values, booleans, timestamps, large integers and binary data; wiring application mutation paths remains open in TODO.AI.md.
- Mixed Mode retention now locks replica registration against pruning, retains all history while any registered replica has an empty acknowledgement, removes outbox rows and Valkey Stream entries strictly below the slowest acknowledged sequence, and runs as a daily global scheduler task. The focused store/scheduler tests and a Valkey-backed stream-retention integration test passed. Application-write row capture and live cross-engine conformance remain open in TODO.AI.md.

- This pass corrected the setup services wizard to expose only the existing
  TLS/ACME settings allowed by PART 5 and to return to login without creating
  a session. It also fixed the unread notification badge's missing ARIA role
  and localized live-update label, narrowed the build-stream E2E interception
  to its exact URL, and routed CLI health requests through the shared retry
  helper with body-read error handling.
- The wrapped full `make test DOCKER_TIMEOUT=3600` gate passed at 62.4%
  coverage, including vet, Staticcheck, govulncheck, shell checks, all packages,
  and Docker binary/HTTP checks. The all-platform server/CLI build passed for
  Linux, Darwin, Windows, and FreeBSD on amd64/arm64. The full wrapped browser
  E2E suite passed in 3,667.552 seconds, including the registered-page/theme/
  viewport matrix and interactive, security, and no-JavaScript flows. Wrapped
  `golangci-lint run` reported 0 issues. The earlier E2E failures in notification
  badge accessibility and stream interception are resolved.
- AI.md was not changed. Its API/SSE build-stamp response-header behavior is
  covered by the server middleware test and build-change browser checks. Open
  findings below remain open, including mixed-mode row-event capture, SQL
  portability, and the broader feature and page audits recorded in TODO.AI.md.

## Verification completed through 2026-12-24

- PART 6 debug routes now match AI.md: `/debug/vars` omits `cmdline`; custom
  debug and pprof GET routes require the operator token; disabled-debug access
  returns 404. The authenticated component-gallery E2E covers all four theme/
  direction combinations, the catalog, and required states. Focused E2E checks
  passed for the gallery, all ten custom debug endpoints, and all eleven pprof
  GET routes. The full wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600`
  gate passed at 62.6% coverage, full wrapped `golangci-lint run` passed with
  0 issues, and `make build DOCKER_MEM=8g DOCKER_TIMEOUT=3600` built server and
  CLI binaries for all eight platforms. The AI.md-required API/SSE build-stamp
  response test and focused build-change E2E also passed.

## Verification completed through 2026-12-23

- The full wrapped browser E2E suite passed in 6,399.103 seconds on
  2026-12-23, including registered-page/theme/viewport conformance,
  server-rendered and interactive flows, and both security-disclosure review
  flows. The full-source `golangci-lint run ./...` gate passed with 0 issues;
  the all-platform `make build DOCKER_TIMEOUT=3600` completed server and CLI
  builds for Linux, Darwin, Windows, and FreeBSD on amd64/arm64; and strict
  MkDocs passed. The full wrapped `make test` gate had passed earlier in this
  implementation pass at 62.5% coverage. The latest AI.md changes came from a
  separate session and were not authored here. Provider CI still requires a
  pushed commit.

## Verification completed through 2026-12-22

- On 2026-12-22, the PART 16/17 frontend follow-up removed page polling from
  Tor vanity status and notification history. Notification history now loads
  once after the WebSocket reconnects; the rendered page remains the no-JS
  fallback. The restart client no longer creates an undocumented endpoint or
  a health-poll loop: it compares build stamps on same-origin responses and
  shows an accessible reconnect status when requests or the notification
  WebSocket fail. Page-specific passkey, recovery-key, and debug-gallery
  scripts are scoped under `static/js/pages/`. Focused wrapped Go tests and
  browser E2E checks passed; the linux/amd64 build passed; scoped
  `golangci-lint` reported 0 issues; JavaScript syntax and `git diff --check`
  passed. A package-wide `go test` run exceeded its 10-minute bound without
  completion evidence. Broader PART 16/17 page and locale conformance remains
  open below.

## Verification completed through 2026-12-19

- On 2026-12-19, the current runtime source passed the wrapped full browser
  E2E suite in 2,533.618 seconds, including 5,318 registered-page/theme/
  viewport cases plus SSR, no-JavaScript, interactive, and security flows.
  The passkey flow verified registration, recovery-key acknowledgement,
  active credential persistence, logout, and primary sign-in.
  The wrapped full `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` gate passed
  at 62.2% coverage, including vet, Staticcheck, govulncheck, shell checks,
  all packages, and Docker binary/HTTP checks. Direct wrapped
  `golangci-lint run ./...` passed with 0 issues. The wrapped all-platform
  build passed for server and client on linux, darwin, windows, and freebsd
  (amd64/arm64). The E2E runner removed its containers and project run dir.
  Provider CI remains pending until the changes are pushed.
- After the provider-retention registry entries were added on 2026-12-19,
  focused privacy ownership tests passed, the full wrapped `make test`
  gate passed at 62.2% coverage, all eight platform builds passed, and
  wrapped `golangci-lint run ./...` reported 0 issues. Strict MkDocs passed;
  `act --validate --list`, workflow YAML parsing, action SHA pinning, and the
  `pull_request_target` policy check passed. No temporary directories were
  found in the checkout. Provider CI still requires a pushed commit.
- After the historical `two_fa_secret`/`two_fa_enabled` migration was added,
  its focused TEXT-account-ID regression and the full wrapped `make test`
  gate passed. The all-platform server/client build passed for all eight
  targets and wrapped `golangci-lint run ./...` reported 0 issues. The
  historical WebAuthn credential mapping remains unresolved because the old
  runtime's referenced table has no DDL in repository history and stored raw
  public keys rather than the complete canonical credential payload.

## Verification completed through 2026-12-15

- Current-task verification (2026-12-15): the on-disk AI.md fingerprint is
  `12f4a38cf9384998526e9125d6eee5b16042616f36c62767afb2c52ab00ecee7`.
  Strict MkDocs passed after the `docs/api.md` correction. The wrapped full
  test attempt was stopped before tests began after concurrent project `make`
  runs were detected, so that attempt produced no test result. TODO.AI.md's
  PART 11 personal-data export/deletion entry records a later wrapped full
  test pass at 62.6% after the account-deletion cleanup and rollback tests
  were added; that task record is the available evidence for the later pass.
  The latest full E2E run recorded in TODO.AI.md predates that service change
  and does not verify it.

- On 2026-12-15, the wrapped full test gate passed all packages, vet, Staticcheck, govulncheck, ShellCheck/shfmt, Docker binary/HTTP checks, and 62.6% coverage. Direct wrapped golangci-lint passed with 0 issues; the all-platform build passed for server/client on linux, darwin, windows, and freebsd (amd64/arm64). A full browser E2E run passed in 2,836.650 seconds after the forced ACME renewal change. TODO.AI.md records a later full E2E run in 2,790.732 seconds after the legacy organization-token migration. Forced and scheduled HTTP-01/TLS-ALPN-01 renewal now use persistent lego account state and challenge handlers on the existing server listeners; focused tests cover challenge presentation, cleanup, and private app-certificate persistence. The staging flag now selects the staging directory for autocert and lego, with a focused selector test. Strict MkDocs passed in the Python 3.14 container. Live staging issuance and failure-notification behavior remain open.

- The final wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` passed on 2026-12-14: vet, Staticcheck, govulncheck, ShellCheck/shfmt, all Go packages, Docker binary/HTTP checks, and 62.7% coverage. Direct wrapped golangci-lint passed with 0 issues; `make build` completed both binaries for linux, darwin, windows, and freebsd on amd64 and arm64. The full `./tests/e2e.sh` suite passed in 2,626.358 seconds after the ACME certificate persistence change, including the 3,797-case page/error-page theme/viewport matrix and all SSR, no-JavaScript, interactive, and security flows. The E2E script removed its containers and project-scoped run directory.

- After the 2026-12-15 ACME and moderator-deletion changes, focused wrapped tests passed for `src/ssl`, `src/server`, `src/server/service`, and `src/server/handler` (256.922s for the handler package); targeted concurrency and ownership-transfer regressions passed again. The app-managed certificate pair read/write lock prevents readers from observing a partially replaced pair, and the shared server lock serializes server/DNS renewal paths. Moderator deletion of organization owners now returns the specified `409` with slugs and no state changes; after ownership transfer, deletion and retention purge succeed while preserving the organization. `docs/admin.md` and `docs/api.md` now describe the rejection contract.

- At the time of the config-reference review, AI.md had fingerprint
  `ec85e5621fbd445a7ea5c26ad4f303f8b8a8643ab9d6c9d5b48d66f19e76d6e8`.
  All 545 concrete PART 5 paths are represented (the two `{name}` content
  patterns resolve to project content entries); the 226 supplemental defaults
  match AI.md exactly, grouped paths have no duplicates, and the restart
  classifications match PART 12 apart from the already logged
  `cli.binary_download.dir` contradiction. Strict MkDocs passed after the
  documentation corrections. The current PART 5 webhook URL rows now state that both each URL and its generated signing secret are stored in `secrets.yml`; the strict documentation build passed after this edit. A further row review removed non-configurable Tor fields from the key table and documented the fixed values; the AI.md conflict with PART 32.1’s editable UI/torrc sketch is recorded in TODO.SERVER.md. Strict MkDocs passed after this correction.
- The 2026-12-14 workflow verification parsed all 19 GitHub/Gitea/Forgejo/GitLab workflow YAML files with yq; all six GitHub workflows passed act schema/job-graph validation, and the GitHub workflow-policy job passed through act. GitLab and Jenkins policy scripts passed POSIX shell syntax checks, wrapped ShellCheck, and execution in the Go toolchain container. act rejects Gitea/Forgejo-specific contexts, so those provider workflows received YAML and shared action-pin checks only; real provider CI remains pending.
- The wrapped Docker `src/server/routecontract` package passed. Focused wrapped
  handler tests passed for French I2P validation errors, French Tor vanity
  status with its machine state preserved, and French health-page values. The
  Go convention agent's proposed `dev` and `local` targets were rejected after
  checking PART 26, which requires exactly six Makefile targets and forbids
  those two targets.
- The current full page matrix reached all 3,797 registered-page, error-page,
  theme, and viewport cases. It found a swapped-format-argument defect on the
  admin API-token page: localized revoke confirmation text was emitted as the
  CSRF hidden-field value, producing a browser `Uncaught` error. The handler now
  places the confirmation only in `data-confirm`; a handler regression checks
  localization and rejects the confirmation string as a CSRF value. The
  wrapped focused handler test and focused browser rerun of the failing
  1440x900 light-theme page passed. The complete wrapped E2E suite then passed
  in 4,076.746 seconds after the fix, including the full page matrix, error
  pages, no-JavaScript flows, and interactive/security tests. The focused
  wrapped locale E2E pass now covers every registered public, registry,
  user, organization, and admin page plus both error pages in all eight
  supported locales, checking page/form shell conformance and exact
  document language. Broader action-flow and provider CI audits remain
  open.
- The wrapped full `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` gate passed
  after the handler change: vet, Staticcheck, govulncheck, ShellCheck/shfmt,
  all Go packages at 62.3% coverage, and Docker binary/HTTP smoke tests passed.
- `golangci-lint run` passed with 0 issues; the all-platform Docker build
  passed for server and CLI across Linux, Darwin, Windows, and FreeBSD on
  amd64 and arm64. Strict MkDocs passed in Python 3.14, and relaxed YAML
  lint passed for all five CI providers and Read the Docs. GitHub actionlint
  passed with only the stale runner-label diagnostic ignored, as allowed by
  the current `ubuntu-26.04` AI.md runner contract.

## Earlier verification completed through 2026-12-07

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
  the build-change recovery test, no-JavaScript flows, and interactive browser
  tests also passed. Build changes are detected from normal same-origin
  response headers without a background polling endpoint.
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
  coverage remains open (see the TODO.AI.md entries “Complete PART 29 browser
  E2E coverage for every IDEA” and “Complete PART 29 temporary artifact, cache,
  and CI validation”). The standalone script was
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
   exercised all registered pages and error pages across 14 viewports and both
   themes, and four GraphiQL mobile overlap cases are fixed with a focused
   browser regression. The full E2E run on 2027-01-02 found stale Clear-Site-Data
   settings assertions, RTL header overflow, a no-JavaScript logout test that
   clicked a form inside a closed details menu, and a database test using a
   nonexistent username field selector. The settings assertions were removed
   because AI.md defines these values as constants; focused browser reruns now
   pass for the other three cases. A fresh full E2E run and provider CI
   verification remain open. See the TODO.AI.md entries for PART 29 browser E2E
   coverage and temporary-artifact/cache/CI validation.
2. **Updater lifecycle** — Windows elevated/manual installation, readiness and
   rollback are incomplete; supported-platform restart behavior needs runtime
  verification. See the TODO.AI.md entries for PART 23 update lifecycle and
  PART 33 client distribution/update behavior.
3. **MFA and identity providers** — successful WebAuthn flows and complete
   OIDC/LDAP/SAML onboarding, mapping, browser, and logout behavior need further
  implementation or end-to-end verification. See the TODO.AI.md entries for
  PART 34 MFA and external identity-provider flows.
4. **Cluster lifecycle** — shared database-backed configuration sync, lagging
   node secret reload, conversion, restart/rejoin, and cross-node ownership
   behavior remain incomplete. Node identity now uses the direct AI.md keys.
   Automatic pruning now has a shared threshold, cluster-only task,
   transactional deletion, typed audit event, and per-node heartbeat-version
   revocation recording. Its one-minute cadence is enforced across config,
   persisted state, and admin updates. The no-JavaScript removal confirmation
   now shows the compromise warning and required rotation steps in all eight
   locales. Focused wrapped config, service, scheduler, handler, and locale
  tests pass; broader cluster lifecycle work remains open. See the TODO.AI.md
  entries for PART 10/PART 34 cluster verification and PART 5/PART 12/PART 34
  configuration management.
5. **Database mirror, SAML rotation, Tor, I2P, billing, and federation** — the
   `database_check` task now defaults to a one-minute schedule and probes each
   distinct database read/write handle with bounded `SELECT 1` queries. Health
   probes use the same database probe through a scheduler-owned refresh;
   public requests only read its cached snapshot. Current AI.md PART 19 marks
   `database_check` non-skippable (`No` in the task table); an earlier note
   treating its skippability as unspecified is stale.
   Local database-error alerts now use the configured consecutive-failure
   threshold, repeat interval, credential-redacted last-error detail, one-minute schedule key,
   and recovery log; focused wrapped tests pass. Remote outage failover now uses
   an always-on SQLite mirror with an atomic replay journal, idempotent recovery,
   conflict audit, incremental normal sync, full-sync recovery gating, degraded
   health/UI state, immediate alerts, and rotation refusal. Focused wrapped store,
   scheduler, and server tests pass; full project gates and cross-node recovery
   verification remain open. The SAML certificate rotation
   state machine exists, but startup recovery, shared writes, and cross-node
   apply remain incomplete. Live/runtime and full
   contract verification also remains open for Tor, I2P, billing, and
   federation. See the open TODO.AI.md entries for PART 5 database/mirror
   contracts, PART 34 cluster verification, SAML rotation, Tor, I2P, billing,
   and federation.
6. **Account and notification behavior** — several regular-user preference,
   notification delivery, contact reporting, public privacy, and account
  lifecycle flows require further implementation or verification. See the
  TODO.AI.md entries for regular-user account settings and email, notification
  behavior, contact reporting, account privacy/export/deletion, invitations,
  and organization member management.
7. **Configuration, localization, and UI conformance** — full locale parity,
   browser privacy signals, page/component coverage, tracking, CSRF, and shared
   formatting adoption remain open. This pass removed Tor status and
   notification-history polling, scoped page-specific scripts, and restored
   the PART 16 reconnect status in the shared shell. The admin renderer now
   converts legacy dynamic `.card` fragments into labelled section cards,
   with focused tests.
  Route-specific loose content and heading checks remain. Backup and audit-log
  pages now have localized copy; broader page and locale audits remain open.
  See the TODO.AI.md entries for PART 16 template/page/component conformance,
  PART 5 configuration and localization, privacy signals, tracking, CSRF,
  formatting, and submit behavior.
8. **Startup, storage, services, and platform support** — startup degradation,
   SQL portability, service-manager behavior, and SSL contracts remain open.
   Migration checks are closed: SPEC.md enables the AI.md-required startup reset,
   legacy migration files and compatibility paths are removed, and only the
   required empty migration runner and fixture test remain. Manual CLI update-result
  persistence and cached `--status` reporting now pass focused tests. See the
  TODO.AI.md entries for startup degradation, configuration/storage, SQL
  portability, setup/SSL/update persistence, service-manager support, and
  degraded-secret startup behavior.
9. **Routes, backups, and compliance** — individual server-rendered actions,
   restore behavior, compliance controls, audit details, breach workflows, and
  GeoIP public-request behavior still need completion or verification. See the
  TODO.AI.md entries for route contracts, backup/restore, compliance controls,
  invitations, personal-data export/deletion, breach reporting, and GeoIP.
10. **Maintenance recovery delivery** — entry/self-healing emails, live status,
    SMTP retry retention, and durable restart state are implemented and tested;
  operator-restart recovery still needs end-to-end verification. See the
  TODO.AI.md entry for PART 18 recovery-key and maintenance-recovery email
  delivery.

AI.md-only contradictions and underspecified template behavior belong in the
user-designated `/root/Projects/github/webappsgo/TODO.SERVER.md` inbox, not in
TODO.AI.md.

## Verification update — 2026-12-26

- The current full browser E2E run completed after 3,541 seconds and failed
  only in `TestTier3BuildChangeWaitsForMutationAndStreamConsumption/stream_waits_until_EOF`.
  The fixture's CDP `Fetch.fulfillRequest` returned `Invalid InterceptionId`;
  the remaining E2E cases passed.
- Re-running all cases in that focused test through `tests/e2e.sh` passed in
  3.496 seconds. The full browser gate remains open until a current full run
  passes after implementation changes.
- The current build-change browser fixture no longer intercepts mutation or
  raw-stream requests through CDP. Browser-native synthetic responses now
  exercise body consumption and EOF, and the focused current test passes;
  rerun the full browser gate after implementation changes.
- After that fixture change, the unfiltered browser suite passed in
  4,376.633 seconds, including all 5,318 registered-page theme/viewport
  cases and the build-stamp, mutation-body, EOF, and SSE flows. The current
  wrapped `make test` gate passed at 62.7% coverage, and full-project
  `golangci-lint run ./...` passed with 0 issues. The all-platform build
  remains valid because this follow-up changed only E2E test and tracking
  files; the production source is unchanged from its successful build.
- PART 8/18 remote-database recovery now has a two-node regression covering
  independent local journals, first-replay remote-wins conflict handling,
  journal clearing, and conflict auditing. Its focused store test and the
  full wrapped project test gate pass. The corresponding implementation
  checklist item is complete.
- Before the token lifecycle edits, full `make test` and all eight platform
  builds passed; this token change was checked with the wrapped service/store
  package suites and focused lint. AI.md remains unchanged.
- Token lifecycle Mixed Mode capture now covers the token table's application
  writes across creation, activity updates, rotation, revocation, SAML binding,
  recovery, organization cleanup, and account removal. The wrapped service and
  store package suites pass, and focused `golangci-lint` reports zero issues.
  Mixed Mode still lacks capture for the rest of the application's tables.
- PART 9 retry review found every shared `DoWithResponse` caller returns typed
  `HTTPStatusError` values for non-success responses. Added a regression for
  response-body loss after a POST: the request retries only with an
  idempotency key, and each attempt replays the full body. The retry test matrix
  covers the complete retryable status set and final `500`, `501`, and `404`
  statuses. Raw `http.Client.Do` scanning found only the shared helper and the
  bounded local readiness probe. CLI QR and TUI JSON callers now consume
  response bodies inside the retry helper, with regressions for truncated GET
  bodies retrying successfully. Wrapped CLI, TUI and retry package tests pass;
  scoped lint reports zero issues. The complete outbound
  idempotency/context inventory remains open.
- Added `DoRequestWithResponse` for existing request objects and moved Paddle
  and PayPal subscription GET body consumption inside the shared retry loop.
  Truncated-body regressions pass in the wrapped helper and service tests;
  `golangci-lint` reports zero issues for those packages.
- Stripe charge and checkout response decoding now runs inside the retry loop;
  the requests reuse their receiver-honored idempotency keys when a response
  body is lost. The full wrapped helper/service package suites pass, and
  scoped lint reports zero issues after the change.
- The shared retry classifier now recognizes PayPal's `PayPal-Request-Id` as
  an idempotency key. PayPal checkout response decoding runs inside the retry
  loop and a truncated-body regression verifies the same key is reused. These
  regressions pass in the full wrapped `httpretry` and service package suites;
  scoped lint reports zero issues.
- PART 19 task deadlines previously started after primary election and lock
  acquisition, and the initial running-state update used unbounded `Exec`.
  The deadline now covers election, lock acquisition, task execution, and a
  five-second-capped `ExecContext` state update; lock acquisition inherits the
  run context. A cancellation regression was added. Scheduler package checks
  pass through the wrapped Docker test gate, and scoped `golangci-lint` reports
  zero issues. Child-call timeout auditing remains open.
- The current wrapped `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` gate passed
  at 62.4% coverage, including vet, Staticcheck, govulncheck, shell checks, all
  packages, and Docker binary/HTTP/setup smoke tests. The scanner reported no
  vulnerabilities in code paths reachable from the application.
- The current `make build DOCKER_MEM=8g DOCKER_TIMEOUT=3600` passed for server
  and CLI binaries on linux, darwin, windows, and freebsd for amd64 and arm64.
  The latest full browser E2E remains outstanding after the current source
  changes.
- Current full-project `golangci-lint run ./...` passed through the wrapped
  Docker lint gate with 0 issues.
- PART 9 outbound-call review confirmed that the scheduler dataset download
  uses the task context with a 30-second request timeout, and Tor/I2P health
  checks queue manager-owned restarts without waiting through restart backoff.
  Paddle's public API reference sitemap has no idempotency-specific page, so
  transaction creation remains non-replayable after response-body failure
  until receiver support is confirmed. No speculative retry change was kept.
  The final source passed the wrapped focused retry/provider tests and scoped
  `golangci-lint` (`0 issues`) after that change was removed.
- PART 19 disk alerts now keep separate in-app and email repeat timestamps and
  update each only after successful delivery. A wrapped scheduler regression
  verifies a failed email is retried; the full scheduler package suite passes,
  and scoped `golangci-lint` reports zero issues. The SSL-renewal comment was
  corrected to the current fixed 30-day threshold from AI.md.
- PART 19 global task locks now release immediately after task execution,
  before scheduler state updates and failure notifications; post-run
  notifications and audit writes use a shared five-second context. A wrapped
  regression holds failure email delivery open and verifies the lock is already
  clear. The focused regression and scheduler lint pass; rerun the full project
  gate after the current scheduler changes.

## Verification update — 2027-01-02

- The wrapped all-platform server and CLI build passed after the mobile header
  wrap fix.
- Focused wrapped E2E passed for Arabic layout stress at 320px, 768px and
  1280px in dark and light themes; admin login/logout without JavaScript; and
  database connection testing with JavaScript disabled and enabled.
- The logout test now opens the native profile menu before submitting its
  form. Database browser tests now target the actual `#database-user` field.
  The stale settings-page assertions were removed because AI.md defines
  Clear-Site-Data behavior as project constants, not settings.
- The full unfiltered browser E2E suite passed in 4,284.598 seconds, including
  the registered-page matrix and both previously failing no-JavaScript TOTP
  flows. The wrapped full `make test DOCKER_MEM=8g DOCKER_TIMEOUT=3600` gate
  passed at 63.3% coverage, including vulnerability scanning, all Go package
  tests, and Docker binary/runtime checks. The wrapped eight-platform `make
  build`, `make lint`, and full-project `golangci-lint run ./...` (0 issues)
  passed. Strict MkDocs build passed in the Python 3.14 container.
- Provider CI remains open until the commit is pushed and its run is checked.
