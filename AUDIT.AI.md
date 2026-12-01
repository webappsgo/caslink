# Project Audit

Started: 2026-11-28

## Pass 1: Security
- [x] Overlay security headers: TLS-enabled responses emitted HSTS and `upgrade-insecure-requests` for Tor/I2P requests; the active overlay marker now suppresses both. Covered by the successful full `make test` gate on 2026-11-28.
- [x] Onion discovery: the gated clearnet Onion-Location meta was missing; eligible shared and admin HTML layouts now emit it with the request path/query and omit it on overlays and error pages. Covered by the successful full `make test` gate on 2026-11-28.
- [x] CSRF: consent POST was unprotected and CSRF failures used a generic code without security-log records — FIXED
- [x] Tracking renderer: Cloudflare beacon configuration was interpolated into an HTML attribute without JSON string encoding — FIXED
- [x] Privacy controls: the CCPA opt-out path and GPC safeguards were absent; added no-JS CSRF-protected controls and essential-only downgrade — FIXED
- [x] GPC/DNT: global request middleware now records honored signals and exposes request-scoped opt-out flags; handlers use the flags to suppress nonessential consent. Covered by the successful full `make test` gate on 2026-11-28.

## Pass 2: Code Quality
- [x] Privacy page: duplicate DPO-email Tor transformation — FIXED

## Pass 3: Logic
- [x] Privacy page: summary claimed data always stayed on this server when `stored_on_server` could be false — FIXED
- [x] Privacy page: analytics state followed category availability rather than configured tracking provider — FIXED
- [x] Privacy page: last-updated value used the raw build date instead of formatted build datetime — FIXED
- [x] Privacy disclosure: configured analytics providers were not included in third-party disclosures — FIXED
- [x] Preferences page: disabled cookie categories were still offered, and analytics state did not honor category availability — FIXED

## Pass 4: Documentation
- [x] Privacy page: configured analytics provider was not identified; provider label added to all eight locales — FIXED
- [x] Analytics administration: tracking routes, config ownership, consent gating, and overlay suppression were undocumented — FIXED

## Pass 5: Spec Compliance
- [x] Offline service-worker fallback: retry label is localized through the page's offline string payload for all eight locales and escaped before rendering — FIXED
- [x] Privacy page: required inline no-JavaScript cookie preference form was missing — FIXED
- [x] Public pages: anonymous cookie-consent banner forms lacked an issued CSRF token — FIXED
- [x] PART16 analytics: provider generation, admin controls/API, localization, CSP integration, and overlay URL resolution were missing — FIXED
- [x] Privacy config: analytics description suffix schema and dynamic renderer/editor did not match the required sold/not-sold contract — FIXED
- [x] Privacy page: CCPA section lacked the required POST form, and consent had no GPC opt-out behavior — FIXED
- [x] PART 17 privacy policy: the payment-information statement did not match AI.md's conditional collection rule; all eight locales now say payment information is collected only when the service explicitly requires it, with a localization regression test — FIXED
- [x] Overlay page rendering: operator-authored external anchors render as text and external images are removed for overlay requests. Covered by the successful full `make test` gate on 2026-11-28.

## Pass 6: Code Flow Trace
- [x] Consent form: public form choice could reach the cookie-writing handler without middleware token validation — FIXED

## Pass 7: Server Page Conformance (2026-11-29)
- [x] Page test harness: the admin login helper posted to a nonexistent route and sent `username` instead of the form's `identifier` field — FIXED; deterministic page conformance passes.
- [x] Admin page harness: it expected public navigation from the admin shell and included POST-only/nonexistent billing routes as pages — FIXED; route list now covers registered GET pages, and the admin navigation target is checked correctly.
- [x] Legacy admin page fragments: shared output lacked `h1.page-title`, linked labels, CSRF hidden fields, and responsive table structure — FIXED by applying the common page contract at the admin content boundary; Tor and I2P template POST forms now carry their own CSRF token.
- [x] Privacy preview route: the harness omitted the required sold/unsold state and misclassified the authenticated preview's public page shell as an admin shell — FIXED; both render states pass conformance.
- [x] HTML parser dependency: calling `golang.org/x/net/html` exposed GO-2026-6866 and GO-2026-6860 — FIXED by upgrading `golang.org/x/net` to v0.62.0; `make test` reports zero callable vulnerabilities.
- [x] Server Admin privacy overview: `/server/{admin_path}/admins` was absent; it now renders the signed-in admin's username and aggregate count only, has no-store caching, and appears in admin navigation and the page registry. A focused test verifies that another admin's identity and both admins' email addresses are not exposed.
- [x] Server Admin API-token endpoints: owner-scoped list, revoke, and atomic rotate routes now expose only the authenticated admin's metadata; rotation preserves name, scope, and expiry, records the old hash as revoked, and returns the replacement plaintext once. Focused isolation and lifecycle tests pass.

## Pass 13: Current Alignment State (2026-12-01)

- The latest wrapped `make test` passed vet, staticcheck, vulnerability scanning, shell checks, and all packages except `src/server`. Its only reported failure is `TestNewServerRegistersAndServesPublicRoutes`: registered server-admin pages/actions are absent from the AI.md/IDEA.md route inventories. AI.md defines this inventory as the template leg of the route-drift test (AI.md:23398); the contradictory AI.md inventory is recorded in `/root/Projects/github/webappsgo/TODO.SERVER.md`. Coverage was 63.6%, and the target stopped before `tests/run_tests.sh`.
- Contact submissions now reject fields belonging to another report type; the focused handler regression and the contact/security-report handler tests pass. CLI update staging uses the project-scoped `runs` directory, and update metadata rejects invalid or cross-channel versions; focused client tests pass. The full `make build`, 802-page E2E matrix, and strict MkDocs build are earlier successful checks documented above; they have not been rerun after every current change.
- `.gitlab-ci.yml` and `Jenkinsfile` are present. GitLab YAML syntax parsed successfully with the host yq binary mounted into the Go toolchain container. Jenkins declarative-pipeline validation and provider-side pipeline runs remain unverified. The Jenkins examples still conflict with PART 28's shared prohibition on `docker run`/runner-host Docker for the Go toolchain; this AI.md contradiction is already in the parent SERVER inbox. Remaining work and verification are tracked in `TODO.AI.md`.

## Current status
- The latest full `make test` remains blocked only by the AI.md/IDEA.md route-inventory failure in `src/server`; see Pass 13 and `/root/Projects/github/webappsgo/TODO.SERVER.md`. Do not report project-wide completion until the AI.md inventory is corrected, the route gate and `tests/run_tests.sh` pass, and the remaining `TODO.AI.md` work is implemented and verified. Earlier full build, lint, E2E, release, and documentation checks remain historical evidence, not proof that all latest changes passed those gates.

## Historical Verification (2026-12-01)
- At the Pass 12 verification point, wrapped `make test` reported 63.3% coverage and the same route-inventory failure. The focused config, scheduler, backup-handler, and passkey reauthentication tests passed; full `golangci-lint run ./...`, strict MkDocs, Docker binary-validation, tagged E2E, and `make build` passed at that point. These results precede later changes and are not current-gate results.
- PART 22 backup auditing now covers creation metadata from scheduler/API/manual paths, daily incremental changes, retention cleanup, failure, disk-full skips, verification failure, protected deletion, successful deletion, and post-restore success. Restore requests no longer emit `backup.restored` when only queued; the server writes that event after restoration succeeds and writes `backup.failed` if the restore operation fails. Wrapped `go test ./src/backup ./src/scheduler ./src/server ./src/server/handler -count=1` passes backup, scheduler, and handler (including new failure, disk-full, verification, retention, and restore outcome audit tests); `src/server` fails its route-contract test because mounted `/server/administration/*` pages are absent from AI.md and IDEA.md, already tracked in `/root/Projects/github/webappsgo/TODO.SERVER.md`. Latest `golangci-lint run ./...` reports 0 issues and latest `make build` succeeds across all eight server/CLI platforms without source-staging warnings. Full restore/CI verification remains open in `TODO.AI.md`.

## Pass 8: Current PART 32.2 Audit (2026-12-01)

- [x] Public I2P health gates the hostname on `server.i2p.expose` and preserves the `no_provider` lifecycle state; the full wrapped test gate passed handler and app coverage on 2026-12-01.
- [x] I2P container defaults resolve systemd/OpenRC service managers before generic container markers; config tests passed in the full wrapped gate.
- [x] Model A SAM startup timeout retries use 30/60/120-second intervals before scheduled health recovery; I2P service tests passed in the full wrapped gate.
- [x] `site-keys.dat` stores the bare SAM `PRIV` value without a newline; exact-byte tests passed in the full wrapped gate.
- [x] CLI `--status` reads the local hostname file while public health remains exposure-gated; app and handler tests passed in the full wrapped gate.
- [x] Configuration docs describe the container defaults and public health redaction; reviewed the current text against the PART 32.2 contract.

The remaining live bootstrap and scheduled-recovery checks in systemd/OpenRC
application and system containers remain tracked in `TODO.AI.md`.

## Pass 9: Current Verification (2026-12-01)

- The latest wrapped `make test` passed vet, staticcheck, govulncheck, shell checks, and every Go package except `src/server`; only the admin route-conformance test fails because AI.md's route inventories do not declare all mounted page/action methods. Coverage was 63.2%, and the test gate stopped before binary smoke checks. The current AI.md-only inventory conflict is recorded in `/root/Projects/github/webappsgo/TODO.SERVER.md`.
- The client parser regression tests and complete `src/client` package suite pass after migrating flag-value parsing to pflag. The latest `make build` produced all eight server and client platform targets, full `golangci-lint run ./...` reports 0 issues, and MkDocs `build --strict` passes.
- The `./tests/e2e.sh` entry point remains rejected by the test gate, but the complete tagged Go E2E suite passed through the gate in Docker after the organization form and stale test assumptions were fixed. All 802 registered-page viewport checks and the existing SSR, no-JS, and full-browser scenarios passed. The broader per-IDEA feature/tier coverage gap remains tracked in `TODO.AI.md`.

## Pass 10: Terminal Output Policy (2026-12-01)

- Shared output policy now gates ANSI and emoji output on stdout TTY, `NO_COLOR`, `TERM=dumb`, explicit client settings, and the CLI-only color force override. Client TUI palette selection, shared terminal palettes, and development request logging use the policy; CLI/configuration docs describe the implemented behavior.
- Focused tests passed for `common/display`, `common/theme`, `client/config`, `client`, and `config`. The `src/server` package still fails its page-route contract checks because mounted routes are absent from the AI.md/IDEA.md inventory; the AI.md inconsistency is recorded in `/root/Projects/github/webappsgo/TODO.SERVER.md`.
- Full `golangci-lint run ./...` passed with 0 issues, strict MkDocs passed, and `go mod tidy` completed successfully.
- Remaining work: audit every terminal output path, complete emoji fallback integration, clarify server/optional-agent preference schema in AI.md, and rerun complete verification after the remaining implementation.
- The latest full wrapped `make test` after these changes passed vet, staticcheck, govulncheck, shell checks, and all packages except `src/server`; the route inventory is still the only package failure. Coverage was 63.2%, so `tests/run_tests.sh` was skipped. `make build` then passed for the local binaries and all eight server/client platform targets.

## Pass 11: Token Expiry Policy (2026-12-01)

- Added a browser regression proving organization token creation uses the configured default expiry and that the default option is selected. The focused handler test passed.
- The latest full wrapped `make test` passed vet, staticcheck, govulncheck, shell checks, and all packages except `src/server`; the remaining failure is the already-recorded missing exhaustive admin-page route inventory. Coverage was 63.2%.
- Full `golangci-lint run ./...` passed with 0 issues, strict MkDocs `build --strict` passed, and `make build` produced server and CLI binaries for all eight required platform targets.
- The token-expiry implementation still needs complete browser and routed-flow verification. The documented API schema gap remains tracked in `/root/Projects/github/webappsgo/TODO.SERVER.md`.

## Pass 12: Build and Release Artifacts (2026-12-01)

- `make build` now runs the required cleanup first; `clean` removes only the two inspected project-scoped build output directories. `make release` clears its output directory before building, preventing stale artifacts.
- The release source archive now uses tracked and non-ignored files, tolerates tracked files deleted from the working tree, and excludes generated output. `/site/` is ignored as MkDocs build output.
- `make build` passed for the local server/client binaries and all eight platforms. `make release` passed for all 16 server/client platform binaries; SHA-256 and SHA-512 verification passed for every binary, the source archive, and `version.txt`. The source archive is 3.6 MB and contains none of the checked cache, coverage, site, or binary outputs.
- The latest full wrapped `make test` on 2026-12-01 passed vet, staticcheck, govulncheck, shell checks, and all Go packages except `src/server`; its only failure is the known admin-page route inventory contract. Coverage was 63.3%. The focused config, scheduler, backup-handler, and passkey reauthentication tests pass. Full `golangci-lint run ./...` reports 0 issues and strict MkDocs succeeds. The Docker binary-validation runner and full tagged E2E suite also pass.
