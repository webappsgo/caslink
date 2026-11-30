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
- Since AI.md was updated, the latest live `TestNewServerRegistersAndServesPublicRoutes` comparison still fails on required routes missing from the router/OpenAPI and registered routes absent from AI.md/IDEA.md. Its exact mismatch count must be refreshed after further route reconciliation. The latest full Docker-backed `go test ./... -count=1` passed every package except `src/server`, whose route-contract comparison still fails; that full run predates the newest invite acceptance handlers, whose focused tests pass. Focused Docker tests pass for invite persistence/handler behavior (including username binding, fixed single-use user tokens, admin API creation, private registration 404, username-locked web acceptance, atomic API acceptance, replay rejection, duplicate-email rejection, and email verification), config/mode env handling, localized privacy page/API text, locale key parity, OpenAPI visibility, routecontract cases, template/CSS, and app/updater packages; Windows test binaries for app/updater cross-compile. The strict MkDocs build passes after the invite acceptance documentation update. Docker `go build ./...`, `go vet ./...`, and `staticcheck ./...` pass after the invite code changes. Full Docker-backed `make test` remains unable to start while other repositories have active `make test` invocations; rerun after route reconciliation. Tagged E2E was invoked without its harness and therefore did not verify browser behavior. Manual Unix and Windows updates now stage the verified candidate and request a service-manager restart, but their real service/manual restart and rollback behavior remains unverified. The admin-count route is implemented and tested. Route metadata is still inferred, PageRegistry is not populated from rendered pages, and registry-driven text/llms output remains incomplete. PART 34 direct-create activation links and the email-verification API remain open, and are tracked in `TODO.AI.md` and the SERVER template issue inbox.
