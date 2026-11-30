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

## Current status
- The wrapped `make test` on 2026-11-30 passed vet, staticcheck, govulncheck (zero callable vulnerabilities), shell lint, and package tests except `src/server`; total coverage was 62.1%. `src/server` fails `TestNewServerRegistersAndServesPublicRoutes` because required AI.md routes are absent from the router/OpenAPI. The Makefile's later binary smoke suite did not run after that failure. Focused compliance dashboard and standard-toggle tests pass. Strict MkDocs passes after the admin docs update. `make build` passed on 2026-11-30 and produced the server and client for all eight required OS/architecture targets. The wrapped `golangci-lint run` passed with zero issues after the compliance handler changes on 2026-11-30. `act --list -W` parsed the workflow successfully after its page-conformance changes. The latest staged-source route-contract run still fails on missing AI.md routes; the new admin status/stats tests pass and those two routes are no longer reported missing. The global registry subtest for rendered public and authentication pages passes, including the new username-reminder page; the username-reminder API and managed email template focused tests pass. The Server Admin invite-create API passes validation/persistence tests, including the explicit unlimited-use case and no-store response; its route no longer appears among missing router operations. The public invite-validation API passes non-consuming and generic invalid/revoked response tests; admin invite completion and browser acceptance remain absent. The AI.md payment-information privacy statement now matches all eight locale copies, verified by the locale policy regression test and the handler content test. ShellCheck passes for all test scripts, and the focused privacy localization regression passes from a staged source snapshot. The page-conformance E2E matrix passed on 2026-11-30 before the latest username-reminder page was added; rerun it to verify the current registered-page set. The previous run covered the debug pprof route, help Markdown mobile wrapping/focusability, admin card spacing, and table-wrapper keyboard focus. The CSS architecture regression test and table-wrapper focus regression test pass. Provider CI remains outstanding. Route metadata is still inferred. The global PageRegistry composes enabled Help and Preferences child-page registries and their roots, and contains metadata for rendered public information, security, DPO, Contact, enabled Federation, authentication, account, organization, billing, domain, and mounted admin pages. `/users` is mounted as the current-user profile page per AI.md. AI.md-required routes, account flow verification, and registry-driven text/llms output remain unfinished. The source snapshot includes the required Go package under `src/server/binaries/`. PART 34 direct-create activation remains open; the public email-verification API now follows the AI.md contract and its focused test passes. Compliance score/finding evaluation and breach/report workflows remain incomplete; unresolved AI.md compliance matrix and endpoint schema defects are tracked in the SERVER template inbox. The `src/server` status/stats and username-reminder code pass focused tests; the latest touched-package `golangci-lint run --verbose` reports zero issues, and `make build` passes all eight target platforms after the privacy/auth updates. The full route-contract test still fails on the remaining missing route families.
- The staged-source `TestNewServerRegistersAndServesPublicRoutes/global_page_registry_composes_rendered_public_and_auth_pages` subtest passes with public, authentication, mounted admin, and account page metadata; its required list includes `/users/settings/privacy`, `/orgs/{slug}/tokens`, and `/orgs/{slug}/members/invite`. Organization member GET tests confirm only owners see the admin invitation option; browser/API tests cover pending invites, membership-after-acceptance behavior, role/email rejection, admin-role enforcement, and preserving the one-time link after audit failure. The full page-conformance E2E matrix passed before the current username-reminder page was added; rerun it against the current registry. The latest full router/OpenAPI check still fails on missing AI.md routes recorded in `TODO.AI.md`; end-to-end profile and invite acceptance/revocation flows remain unfinished.
