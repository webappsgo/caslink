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

## Current status
- The full wrapped `make test` on 2026-11-30 passed `go vet`, `staticcheck`, `govulncheck` (zero callable vulnerabilities), shell lint, and all Go packages except `src/server`; total coverage was 63.0%. The rerun after invite-expiry changes produced the same result: `src/server` fails its route-contract check because mounted `/server/administration/*` routes are absent from AI.md and IDEA.md; this AI.md inventory gap is tracked in `/root/Projects/github/webappsgo/TODO.SERVER.md`. The rerun passed handler and service packages, including org invite expiry/acceptance tests. Strict MkDocs `build --strict` passed after the API documentation update. Full `golangci-lint run ./...` reported 0 issues before the latest audit sanitizer changes; lint of the changed packages reports 0 issues. `make build` and the corrected `make release` both produced all eight server/CLI platform targets; both release checksum manifests verify. The Makefile's later binary smoke stage was skipped after the route-contract failure; a separate wrapped `./tests/run_tests.sh` passed the Docker binary-validation matrix. The earlier missing `common.status` translation failure has been fixed. YAML parsing and the repository's action-pin/`pull_request_target` workflow-policy checks pass after provider workflow edits. The PageRegistry E2E matrix last passed before username-reminder and roles pages were added; rerun it against the current registry. Provider CI, current full E2E coverage, end-to-end profile/invite revocation, the remaining AI.md route inventory, and registry-driven text/`llms.txt` output remain open and are tracked in TODO.AI.md. Browser invitation audit failures now leave the invite record persisted; neither browser nor API responses expose the acceptance token. The API reports `sent` or `unavailable` today; the AI.md `queued` state and explicit expiry maximum remain unresolved AI.md contract issues in `/root/Projects/github/webappsgo/TODO.SERVER.md`. Latest on 2026-12-01: the full wrapped `make test` passed vet, staticcheck, govulncheck, shell checks, and every package except `src/server`; the only failure is the existing admin page route inventory omission recorded in `/root/Projects/github/webappsgo/TODO.SERVER.md`. Coverage was 63.2%, and the gate stopped before binary smoke checks. Focused audit tests and changed-package lint pass, strict MkDocs passes, and `make build` produced all eight platform targets.
- PART 22 backup auditing now covers creation metadata from scheduler/API/manual paths, daily incremental changes, retention cleanup, failure, disk-full skips, verification failure, protected deletion, successful deletion, and post-restore success. Restore requests no longer emit `backup.restored` when only queued; the server writes that event after restoration succeeds and writes `backup.failed` if the restore operation fails. Wrapped `go test ./src/backup ./src/scheduler ./src/server ./src/server/handler -count=1` passes backup, scheduler, and handler (including new failure, disk-full, verification, retention, and restore outcome audit tests); `src/server` fails its route-contract test because mounted `/server/administration/*` pages are absent from AI.md and IDEA.md, already tracked in `/root/Projects/github/webappsgo/TODO.SERVER.md`. Latest `golangci-lint run ./...` reports 0 issues and latest `make build` succeeds across all eight server/CLI platforms without source-staging warnings. Full restore/CI verification remains open in `TODO.AI.md`.
